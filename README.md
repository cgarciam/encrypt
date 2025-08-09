# Secure File Transfer

A Java command-line utility for secure file encryption and decryption using Google Tink cryptographic library. This tool enables secure file transfer between machines by generating portable encrypted keysets and providing strong encryption capabilities.

## Features

- **Password-based encryption**: Uses strong password-based key derivation for security
- **Cross-machine compatibility**: Generate portable keysets that work across different machines
- **Google Tink integration**: Leverages Google's Tink cryptographic library for robust security
- **Command-line interface**: Simple CLI for easy integration into scripts and workflows
- **Secure memory handling**: Automatically clears passwords from memory after use

## Prerequisites

- Java 17 or higher
- Maven (for building from source)

## Dependencies

- **Google Tink 1.18.0**: Cryptographic library
- **Lombok**: Code generation
- **Logback**: Logging framework
- **Apache Commons Lang3**: Utility functions
- **Passay**: Password validation

## Building

```bash
mvn clean package
```

## Usage

The utility supports three main operations:

### 1. Generate Keyset

Generate a new encrypted keyset file that can be used for encryption/decryption:

```bash
java -jar target/encrypt-0.0.1-SNAPSHOT.jar generate-keyset
```

You'll be prompted to enter a password (minimum 32 characters required).

### 2. Encrypt File

Encrypt a file using the generated keyset:

```bash
java -jar target/encrypt-0.0.1-SNAPSHOT.jar encrypt document.pdf
```

This will create an encrypted file (e.g., `document.pdf.enc`).

### 3. Decrypt File

Decrypt a previously encrypted file:

```bash
java -jar target/encrypt-0.0.1-SNAPSHOT.jar decrypt document.pdf.enc
```

This will restore the original file.

## Security Features

- **Strong Key Derivation**: Uses proper key derivation functions for password-based encryption
- **Authenticated Encryption**: Provides both confidentiality and integrity
- **Secure Random Generation**: Uses cryptographically secure random number generation
- **Memory Safety**: Automatically clears sensitive data from memory

## Project Structure

```
src/
├── main/java/security/encrypt/
│   ├── SecureFileTransfer.java      # Main CLI application
│   ├── KeysetUtils.java             # Keyset generation utilities
│   └── tink/
│       ├── CrossMachineEncryption.java  # Core encryption logic
│       └── KeyDerivationUtil.java       # Password-based key derivation
```

## Configuration

- Default keyset file: `secure-keyset.json`
- Minimum password length: 32 characters
- Salt length for key derivation: 32 bytes

## Error Handling

The application includes comprehensive error handling for:
- Invalid command-line arguments
- Missing or invalid files
- Incorrect passwords
- Cryptographic operation failures

## Logging

The application uses SLF4J with Logback for logging. Log levels can be configured through standard Logback configuration files.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## License

This project is provided as-is for educational and development purposes.

## Security Considerations

- Always use strong passwords (minimum 32 characters)
- Keep your keyset files secure and backed up
- Use the same password for keyset generation and file operations
- Regularly update dependencies to ensure security patches are applied

## Troubleshooting

### "No console available" error
- Ensure you're running the application from a terminal/command prompt
- The application requires interactive password input

### Password too short
- Passwords must be at least 32 characters long for security reasons

### File not found errors
- Ensure the keyset file exists before attempting encryption/decryption
- Check file permissions and paths