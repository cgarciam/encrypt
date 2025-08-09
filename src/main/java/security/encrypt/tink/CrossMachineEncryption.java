package security.encrypt.tink;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.aead.PredefinedAeadParameters;

import lombok.extern.slf4j.Slf4j;
import security.encrypt.KeysetUtils;

/**
 * Utility class for cross-machine encryption using Tink's proper key derivation
 * capabilities. This implementation generates a portable encrypted keyset and
 * uses it to encrypt/decrypt files securely.
 * 
 * <p>
 * This class provides methods to generate a portable keyset, encrypt files,
 * and decrypt files using the generated keyset.
 * </p>
 */
@Slf4j
//@SuppressWarnings({"PMD.CommentSize", "PMD.GuardLogStatement", "PMD.LongVariable"})
public final class CrossMachineEncryption {

    static {
        try {
            AeadConfig.register();
        } catch (final GeneralSecurityException e) {
            log.error("Failed to register Tink Aead configuration", e);
            System.exit(1); // NOPMD DoNotTerminateVM
        }
    }

    private CrossMachineEncryption() {
        // Prevent instantiation
    }

    /**
     * Step 1: Generate a portable encrypted key-set for cross-machine use.
     * Uses proper Tink key derivation instead of manual key-set construction.
     * 
     * @param keysetPath the path where to save the encrypted key-set.
     * @param password   the password to encrypt the key-set (must be shared securely).
     * @throws GeneralSecurityException if there's an error generating the key-set.
     * @throws IOException              if there's an error writing files.
     */
//    @SuppressWarnings({"PMD.CommentSize", "PMD.GuardLogStatement", "PMD.LongVariable"})
    public static void generatePortableKeyset(final Path keysetPath, final String password) 
            throws GeneralSecurityException, IOException {        
        log.info("Generating portable encrypted keyset using proper Tink key derivation: {}", keysetPath.getFileName());

        // Generate a standard AES-GCM keyset for file encryption
        final KeysetHandle fileEncryptionKeyset = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM);

        // Generate or read salt for key derivation
        final byte[] salt = KeysetUtils.generateOrReadSalt(keysetPath);

        // Derive master AEAD directly from password using proper Tink key derivation
        final Aead masterAead = KeyDerivationUtil.deriveAeadFromPassword(password, salt);

        // Encrypt the file encryption keyset with the master key
        final String encryptedKeysetJson = 
                TinkJsonProtoKeysetFormat.serializeEncryptedKeyset(
                        fileEncryptionKeyset, masterAead, new byte[0]);

        // Write encrypted keyset to file
        Files.write(keysetPath, encryptedKeysetJson.getBytes());

        if (log.isInfoEnabled()) {
            log.info("Portable keyset generated successfully using proper Tink key derivation!");
            log.info("Files to share:");
            log.info("  - Keyset: {}", keysetPath.getFileName());
            log.info("  - Salt: {}.salt", keysetPath.getFileName());
            log.info("Both files are needed for decryption on the target machine.");
        }
    }

    /**
     * Step 2: Encrypt a file using the portable key-set.
     * 
     * @param inputFile      the file to encrypt.
     * @param outputFile     the encrypted output file.
     * @param keysetFile     the encrypted key-set file.
     * @param password       the key-set password.
     * @param associatedData optional associated data (can be empty).
     * @throws GeneralSecurityException if there's an error during encryption.
     * @throws IOException              if there's an error reading/writing files.
     */
    public static void encryptFile(final Path inputFile, final Path outputFile, 
            final Path keysetFile, final String password, final String associatedData) 
            throws GeneralSecurityException, IOException {
        
        log.info("Encrypting file {} -> {}", inputFile.getFileName(), outputFile.getFileName());
        log.info("Using keyset: {}", keysetFile.getFileName());
        
        // Load the encrypted keyset and decrypt it
        final KeysetHandle fileEncryptionKeyset = loadEncryptedKeyset(keysetFile, password);
        final Aead aead = fileEncryptionKeyset.getPrimitive(RegistryConfiguration.get(), Aead.class);
        
        // Read input file
        final byte[] plaintext = Files.readAllBytes(inputFile);
        
        // Encrypt the file
        final byte[] ciphertext = aead.encrypt(plaintext, 
                associatedData != null ? associatedData.getBytes() : new byte[0]);
        
        // Write encrypted file
        Files.write(outputFile, ciphertext);
        
        log.info("File encrypted successfully!");
        log.info("Send via email:");
        log.info("  - Encrypted file: {}", outputFile.getFileName());
        log.info("  - Keyset: {}", keysetFile.getFileName());
        log.info("  - Salt: {}.salt", keysetFile.getFileName());
        log.info("Share password securely through a separate channel!");
    }

    /**
     * Loads and decrypts a key-set using proper Tink key derivation.
     */
    private static KeysetHandle loadEncryptedKeyset(final Path keysetFile, final String password)
            throws GeneralSecurityException, IOException {
        // Read the encrypted key-set:
        final String encryptedKeysetJson = Files.readString(keysetFile);
        // Read the salt:
        final Path saltFile = Paths.get(keysetFile.toString() + ".salt");
        final byte[] salt = Files.readAllBytes(saltFile);
        // Derive master AEAD directly from password using proper Tink key derivation:
        final Aead masterAead = KeyDerivationUtil.deriveAeadFromPassword(password, salt);
        // Decrypt and load the file encryption keyset:
        return TinkJsonProtoKeysetFormat.parseEncryptedKeyset(encryptedKeysetJson, masterAead, new byte[0]);
    }

    /**
     * Step 3: Decrypt a file received from another machine.
     * 
     * @param encryptedFile  the encrypted file received.
     * @param outputFile     where to save the decrypted file.
     * @param keysetFile     the encrypted key-set file (received).
     * @param password       the key-set password (shared securely).
     * @param associatedData the associated data used during encryption.
     * @throws GeneralSecurityException if there's an error during decryption.
     * @throws IOException              if there's an error reading/writing files.
     */
    public static void decryptFile(final Path encryptedFile, final Path outputFile, 
            final Path keysetFile, final String password, final String associatedData) 
            throws GeneralSecurityException, IOException {
        
        log.info("Decrypting file {} -> {}", encryptedFile.getFileName(), outputFile.getFileName());
        log.info("Using keyset: {}", keysetFile.getFileName());
        
        // Verify required files exist
        validateFilesExist(encryptedFile, keysetFile);
        
        // Load the encrypted keyset and decrypt it
        final KeysetHandle fileEncryptionKeyset = loadEncryptedKeyset(keysetFile, password);
        final Aead aead = fileEncryptionKeyset.getPrimitive(RegistryConfiguration.get(), Aead.class);
        
        // Read encrypted file
        final byte[] ciphertext = Files.readAllBytes(encryptedFile);
        
        // Decrypt the file
        final byte[] plaintext = aead.decrypt(ciphertext, 
                associatedData != null ? associatedData.getBytes() : new byte[0]);
        
        // Write decrypted file
        Files.write(outputFile, plaintext);
        
        log.info("File decrypted successfully!");
    }


    /**
     * Validates that all required files exist for decryption.
     */
    private static void validateFilesExist(final Path encryptedFile, final Path keysetFile) throws IOException {
        if (!Files.exists(encryptedFile)) {
            throw new IOException("Encrypted file not found: " + encryptedFile);
        }
        
        if (!Files.exists(keysetFile)) {
            throw new IOException("Keyset file not found: " + keysetFile);
        }
        
        final Path saltFile = Paths.get(keysetFile.toString() + ".salt");
        if (!Files.exists(saltFile)) {
            throw new IOException("Salt file not found: " + saltFile + 
                ". This file is required and should be shared along with the keyset.");
        }
    }

}