package security.encrypt;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.SecureRandom;

import lombok.extern.slf4j.Slf4j;

/**
 * Utility class for generating and managing encrypted keysets.<p/>
 * 
 * This class provides methods to generate a new encrypted keyset file, ensuring
 * that the keyset is securely encrypted with a password.
 */
@Slf4j
public final class KeysetUtils {

    /** Salt length for key derivation. */
    private static final int SALT_LENGTH = 32;

    private KeysetUtils() {
        // Private constructor to prevent instantiation
    }

    /**
     * Generates or reads a salt for key derivation.
     * 
     * @param keyFile the keyset file path (used to derive salt file path)
     * @return the salt bytes
     * @throws IOException if there's an error reading/writing the salt file
     */
    public static byte[] generateOrReadSalt(final Path keyFile) throws IOException {
        final Path saltFile = Paths.get(keyFile.toString() + ".salt");

        final byte[] salt;
        if (Files.exists(saltFile)) {
            if (log.isDebugEnabled()) {
                log.debug("Reading existing salt from {}.", saltFile.getFileName());
            }
            salt = Files.readAllBytes(saltFile);
        } else {
            if (log.isDebugEnabled()) {
                log.debug("Generating new salt and saving to {}.", saltFile.getFileName());
            }
            salt = new byte[SALT_LENGTH];
            new SecureRandom().nextBytes(salt);
            Files.write(saltFile, salt);
        }
        return salt;
    }

}