package security.encrypt;

import java.io.Console;
import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Locale;

import lombok.extern.slf4j.Slf4j;
import security.encrypt.tink.CrossMachineEncryption;

/**
 * Command-line utility for secure file transfer between machines.
 * 
 * Usage examples:
 * - Generate keyset: java SecureFileTransfer generate-keyset
 * - Encrypt file: java SecureFileTransfer encrypt document.pdf
 * - Decrypt file: java SecureFileTransfer decrypt document.pdf.enc
 * The password must be at least 32 characters long, it will be prompted
 * interactively.
 */
@Slf4j
//@SuppressWarnings("PMD.CommentSize")
public final class SecureFileTransfer {
    /** Default keyset file name for cross-machine encryption. */
    private static final String DEFAULT_KEYSET = "secure-keyset.json";
    /** Associated data for encryption, used to ensure integrity. */
    private static final String ASSOCIATED_DATA = "secure-transfer";

    private SecureFileTransfer() {
        // Prevent instantiation
    }

    /**
     * Main entry point for the Secure File Transfer utility.
     * 
     * @param args command-line arguments
     */
    // @SuppressWarnings({ "PMD.AvoidLiteralsInIfCondition" })
    public static void main(final String[] args) {
        if (args.length < 1) {
            printUsage();
            System.exit(1);
        }

        final String command = args[0].toLowerCase(Locale.getDefault());
        final String password = getPassword(command);

        try {
            switch (command) {
                case "generate-keyset":
                    generateKeyset(password);
                    break;
                case "encrypt":
                    if (args.length < 2) {
                        log.error("Encrypt requires: encrypt <file>");
                        System.exit(1);
                    }
                    encryptFile(args[1], password);
                    break;
                case "decrypt":
                    if (args.length < 2) {
                        log.error("Decrypt requires: decrypt <encrypted-file>");
                        System.exit(1);
                    }
                    decryptFile(args[1], password);
                    break;
                default:
                    log.error("Unknown command: {}", command);
                    printUsage();
                    System.exit(1);
            }
        } catch (final Exception e) { // NOPMD AvoidCatchingGenericException
            if(log.isErrorEnabled()) {
                log.error("Operation failed: {}", e.getMessage());
            }
            System.exit(1);
        } finally {
            // Ensure password is cleared from memory
            if (password != null) {
                clearPassword(password);
            }
        }
    }

    private static String getPassword(final String command) {
        String password = null;
        if ("generate-keyset".equals(command) || "encrypt".equals(command) || "decrypt".equals(command)) {
            final Console console = System.console();
            if (console == null) {
                log.error("No console available. Run from a terminal window.");
                System.exit(1); // NOPMD DoNotTerminateVM
            }
            final char[] pwdChars = console.readPassword("Enter password: ");
            if (pwdChars == null || pwdChars.length == 0) {
                log.error("Password cannot be empty.");
                System.exit(1); // NOPMD DoNotTerminateVM
            }
            password = new String(pwdChars);
        }
        return password;
    }

    private static void generateKeyset(final String password) throws GeneralSecurityException, IOException {
        final Path keysetFile = Paths.get(DEFAULT_KEYSET);
        
        if (Files.exists(keysetFile)) {
            log.error("Keyset file already exists: {}", keysetFile);
            log.info("Delete the existing file first or use a different name.");
            return;
        }

        CrossMachineEncryption.generatePortableKeyset(keysetFile, password);
        
        if(log.isInfoEnabled()) {
            log.info("✓ Keyset generated successfully!");
            log.info("Files created:");
            log.info("  - {}", keysetFile.toAbsolutePath());
            log.info("  - {}.salt", keysetFile.toAbsolutePath());
            log.info("Keep these files and the password secure!");
        }
    }

    // @SuppressWarnings("PMD.OnlyOneReturn")
    private static void encryptFile(final String filename, final String password) 
            throws GeneralSecurityException, IOException {
        final Path inputFile = Paths.get(filename);
        final Path keysetFile = Paths.get(DEFAULT_KEYSET);
        final Path outputFile = Paths.get(filename + ".enc");

        if (!Files.exists(inputFile)) {
            log.error("Input file not found: {}", inputFile);
            return;
        }

        if (!Files.exists(keysetFile)) {
            log.error("Keyset not found: {}", keysetFile);
            log.info("Run 'generate-keyset' first.");
            return;
        }

        CrossMachineEncryption.encryptFile(inputFile, outputFile, keysetFile, password, ASSOCIATED_DATA);

        if(log.isInfoEnabled()) {
            log.info("✓ File encrypted successfully!");
            log.info("📧 EMAIL PACKAGE READY:");
            log.info("   1. Encrypted file: {}", outputFile.toAbsolutePath());
            log.info("   2. Keyset: {}", keysetFile.toAbsolutePath());
            log.info("   3. Salt: {}.salt", keysetFile.toAbsolutePath());
            log.info("   4. 🔐 Password: [REDACTED] (share securely!)");
            log.info("   5. 📝 Associated data: [REDACTED]");
        }
    }

    private static void decryptFile(final String encryptedFilename, final String password) 
            throws GeneralSecurityException, IOException {
        final Path encryptedFile = Paths.get(encryptedFilename);
        final Path keysetFile = Paths.get(DEFAULT_KEYSET);

        // Generate output filename by removing .enc extension
        String outputFilename = encryptedFilename;
        if (outputFilename.endsWith(".enc")) {
            outputFilename = outputFilename.substring(0, outputFilename.length() - 4);
        } else {
            outputFilename += ".decrypted";
        }
        final Path outputFile = Paths.get(outputFilename);

        CrossMachineEncryption.decryptFile(encryptedFile, outputFile, keysetFile, password, ASSOCIATED_DATA);
        if (log.isInfoEnabled()) {
            log.info("✓ File decrypted successfully!");
            log.info("📄 Decrypted file: {}", outputFile.toAbsolutePath());
        }
    }

    private static void printUsage() {
        log.info("Secure File Transfer Utility");
        log.info("Usage:");
        log.info("  java SecureFileTransfer generate-keyset");
        log.info("  java SecureFileTransfer encrypt <file>");
        log.info("  java SecureFileTransfer decrypt <encrypted-file>");
        log.info("");
        log.info("Examples:");
        log.info("  # Machine A: Generate keyset and encrypt file");
        log.info("  java SecureFileTransfer generate-keyset");
        log.info("  java SecureFileTransfer encrypt document.pdf");
        log.info("");
        log.info("  # Machine B: Decrypt received file");
        log.info("  java SecureFileTransfer decrypt document.pdf.enc");
        log.info("");
        log.info("Security Notes:");
        log.info("  • Password must be at least 32 characters");
        log.info("  • You will be prompted for the password interactively");
        log.info("  • Share password through a secure channel (not email)");
        log.info("  • Include both .json and .json.salt files when sharing");
    }

    // Clear password string from memory immediately after use
    private static void clearPassword(final String password) {
        // Use reflection to clear the underlying char array
        try {
            final Field valueField = String.class.getDeclaredField("value");
            valueField.setAccessible(true); // NOSONAR S3011
            final char[] chars = (char[]) valueField.get(password);
            Arrays.fill(chars, '\0');
        } catch (final Exception e) {
            // Fallback - create many dummy strings to push password out of memory
            for (int i = 0; i < 10000; i++) {
                new String(new char[password.length()]);
            }
            System.gc(); // NOSONAR S1215
        }
    }

}