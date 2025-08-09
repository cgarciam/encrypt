package security.encrypt.tink;

import static org.apache.commons.lang3.StringUtils.isBlank;

import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.Arrays;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.subtle.AesGcmJce;

import lombok.extern.slf4j.Slf4j;
import org.passay.CharacterRule;
import org.passay.EnglishCharacterData;
import org.passay.LengthRule;
import org.passay.PasswordData;
import org.passay.PasswordValidator;
import org.passay.RuleResult;

/**
 * Utility class for secure key derivation using Tink's proper key derivation
 * capabilities. This implementation uses PBKDF2 for password-based key
 * derivation and creates an AEAD directly.
 */
@Slf4j
public final class KeyDerivationUtil {
    /** PBKDF2 algorithm identifier. */
    private static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256";
    /** Default iteration count for PBKDF2. */
    private static final int PBKDF2_ITERATIONS = 100_000;
    /** Key length in bits for AES-256. */
    private static final int KEY_LENGTH_BITS = 256;

    static {
        try {
            AeadConfig.register();
        } catch (final GeneralSecurityException e) {
            if (log.isErrorEnabled()) {
                log.error("Failed to register Tink Aead configuration", e);
            }
            System.exit(1); // NOPMD DoNotTerminateVM
        }
    }

    private KeyDerivationUtil() {
        // Private constructor
    }

    /**
     * Derives an AEAD directly from a password using proper key derivation. This
     * method uses PBKDF2 to derive a deterministic key, then creates an AES-GCM
     * AEAD.
     * 
     * @param password   the password to derive from
     * @param salt       the salt for key derivation
     * @param iterations the number of PBKDF2 iterations
     * @return an Aead that can be used for encryption/decryption
     * @throws GeneralSecurityException if there's an error in key derivation
     */
//    @SuppressWarnings("PMD.CommentSize")
    public static Aead deriveAeadFromPassword(final String password, final byte[] salt, final int iterations)
            throws GeneralSecurityException {
        validate(password, salt, iterations);

        log.debug("Deriving AEAD using PBKDF2 with {} iterations", iterations);

        // Use PBKDF2 to derive a deterministic key from password
        final byte[] derivedKey = deriveKeyUsingPBKDF2(password, salt, iterations);

        try {
            // Create AES-GCM AEAD directly from the derived key
            return new AesGcmJce(derivedKey);

        } finally {
            // Clear sensitive data
            Arrays.fill(derivedKey, (byte) 0);
        }
    }

    /** Derives a deterministic key from password using PBKDF2. */
    private static byte[] deriveKeyUsingPBKDF2(final String password, final byte[] salt, final int iterations)
            throws GeneralSecurityException {
        final char[] passwordChars = password.toCharArray();

        try {
            final KeySpec keySpec = new PBEKeySpec(passwordChars, salt, iterations, KEY_LENGTH_BITS);
            final SecretKeyFactory factory = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM);
            return factory.generateSecret(keySpec).getEncoded();

        } catch (final NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new GeneralSecurityException("Failed to derive key using PBKDF2", e);
        } finally {
            Arrays.fill(passwordChars, '\0');
        }
    }

    /**
     * Derives an AEAD from a password using default iterations.
     * 
     * @param password the password to derive from
     * @param salt     the salt for key derivation
     * @return an Aead that can be used for encryption/decryption
     * @throws GeneralSecurityException if there's an error in key derivation
     */
    public static Aead deriveAeadFromPassword(final String password, final byte[] salt)
            throws GeneralSecurityException {
        return deriveAeadFromPassword(password, salt, PBKDF2_ITERATIONS);
    }

    private static void validate(final String password, final byte[] salt, final int iterations) { // NOPMD CyclomaticComplexity
        if (isBlank(password)) {
            throw new IllegalArgumentException("Password cannot be null or empty.");
        }
        if (salt == null || salt.length < 16) {
            throw new IllegalArgumentException("Salt must be at least 16 bytes.");
        }
        if (iterations < 10_000 && log.isWarnEnabled()) {
            log.warn("Low iteration count ({}). Consider using at least 100,000 iterations for production.",
                    iterations);
        }
        // Password strength check using Passay:
        final PasswordValidator validator = new PasswordValidator(
            new LengthRule(16, 64),
            new CharacterRule(EnglishCharacterData.UpperCase, 2),
            new CharacterRule(EnglishCharacterData.LowerCase, 2),
            new CharacterRule(EnglishCharacterData.Digit, 2),
            new CharacterRule(EnglishCharacterData.Special, 2)
        );
        final RuleResult result = validator.validate(new PasswordData(password));
        if (log.isDebugEnabled()) {
			log.debug("Password strength validation result: {}", result.isValid());
		}
        if (!result.isValid()) {
        	if (log.isErrorEnabled()) {
				log.error("Password does not meet strength requirements: {}", validator.getMessages(result));
			}
            throw new IllegalArgumentException("Password does not meet strength requirements: " + validator.getMessages(result));
        }
    }

}