using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.DataEncryption.Tools;

/// <summary>
/// DI-friendly file-to-file facade over the four core stream-encryption services
/// (<see cref="Pbkdf2DataEncryptionService"/>, <see cref="Argon2DataEncryptionService"/>,
/// <see cref="RsaDataEncryptionService"/>, <see cref="MLKemDataEncryptionService"/>). Encryption selects a
/// method + cipher explicitly; decryption reads the method and cipher from the file header.
/// </summary>
public interface IDataEncryptionService
{
    /// <summary>
    /// Encrypts <paramref name="inputPath"/> to <paramref name="outputPath"/> with the given method and cipher.
    /// Validates that the credential the method needs is present (a password for
    /// <see cref="EncryptionType.Pbkdf2"/>/<see cref="EncryptionType.Argon2"/>; a public key PEM path for
    /// <see cref="EncryptionType.Rsa"/>/<see cref="EncryptionType.MLKem"/>), then delegates to the matching
    /// per-method method.
    /// </summary>
    /// <param name="method">The key-derivation / key-exchange method to use.</param>
    /// <param name="cipher">The symmetric cipher (all in GCM mode).</param>
    /// <param name="inputPath">Path to the plaintext input file.</param>
    /// <param name="outputPath">Path to write the encrypted output file (created/overwritten).</param>
    /// <param name="password">The password, required for PBKDF2 and Argon2.</param>
    /// <param name="pbkdf2Iterations">PBKDF2 iteration count; defaults to <see cref="DataEncryptionService.DefaultPbkdf2Iterations"/> when null.</param>
    /// <param name="publicKeyPemPath">Path to a PEM public key, required for RSA and ML-KEM.</param>
    /// <param name="progress">Optional progress reporter (percent).</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>A task representing the asynchronous encryption operation.</returns>
    /// <exception cref="ArgumentException">Thrown when the credential required by <paramref name="method"/> is missing.</exception>
    Task EncryptFileAsync(EncryptionType method, Cipher cipher, string inputPath, string outputPath,
        string? password = null, int? pbkdf2Iterations = null, string? publicKeyPemPath = null,
        IProgress<int>? progress = null, CancellationToken cancellationToken = default);

    /// <summary>
    /// Decrypts <paramref name="inputPath"/> to <paramref name="outputPath"/>. The method and cipher are read
    /// from the file header; the caller supplies whichever credential that method needs — a password (PBKDF2/Argon2)
    /// or a private key PEM path with an optional key password (RSA/ML-KEM).
    /// </summary>
    /// <param name="inputPath">Path to the encrypted input file.</param>
    /// <param name="outputPath">Path to write the decrypted output file (created/overwritten).</param>
    /// <param name="password">The password, required when the file was encrypted with PBKDF2 or Argon2.</param>
    /// <param name="privateKeyPemPath">Path to a PEM private key, required when the file was encrypted with RSA or ML-KEM.</param>
    /// <param name="keyPassword">Optional password protecting an encrypted private key PEM.</param>
    /// <param name="progress">Optional progress reporter (percent).</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>A task representing the asynchronous decryption operation.</returns>
    /// <exception cref="ArgumentException">Thrown when the supplied credential does not match the file's method.</exception>
    /// <exception cref="DataDecryptionException">Thrown when the credential is wrong or the payload has been tampered with.</exception>
    /// <exception cref="InvalidDataException">Thrown when the file header is corrupt or unsupported.</exception>
    Task DecryptFileAsync(string inputPath, string outputPath, string? password = null,
        string? privateKeyPemPath = null, string? keyPassword = null, IProgress<int>? progress = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Encrypts a file using PBKDF2 password-based key derivation.
    /// </summary>
    /// <param name="inputPath">Path to the plaintext input file.</param>
    /// <param name="outputPath">Path to write the encrypted output file.</param>
    /// <param name="cipher">The symmetric cipher (GCM mode).</param>
    /// <param name="password">The password to derive the key from.</param>
    /// <param name="iterations">The PBKDF2 iteration count.</param>
    /// <param name="progress">Optional progress reporter (percent).</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>A task representing the asynchronous encryption operation.</returns>
    Task EncryptWithPbkdf2Async(string inputPath, string outputPath, Cipher cipher, string password,
        int iterations, IProgress<int>? progress = null, CancellationToken cancellationToken = default);

    /// <summary>
    /// Encrypts a file using Argon2id password-based key derivation.
    /// </summary>
    /// <param name="inputPath">Path to the plaintext input file.</param>
    /// <param name="outputPath">Path to write the encrypted output file.</param>
    /// <param name="cipher">The symmetric cipher (GCM mode).</param>
    /// <param name="password">The password bytes (UTF-8) to derive the key from.</param>
    /// <param name="iterations">The Argon2 iteration count (default 10).</param>
    /// <param name="parallelism">The Argon2 parallelism factor (default 4).</param>
    /// <param name="memoryPowOfTwo">The Argon2 memory cost as a power of two (default 16 → 64 MiB).</param>
    /// <param name="progress">Optional progress reporter (percent).</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>A task representing the asynchronous encryption operation.</returns>
    Task EncryptWithArgon2Async(string inputPath, string outputPath, Cipher cipher, byte[] password,
        int iterations = 10, int parallelism = 4, int memoryPowOfTwo = 16, IProgress<int>? progress = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Encrypts a file using an RSA public key to protect a random symmetric key.
    /// </summary>
    /// <param name="inputPath">Path to the plaintext input file.</param>
    /// <param name="outputPath">Path to write the encrypted output file.</param>
    /// <param name="cipher">The symmetric cipher (GCM mode).</param>
    /// <param name="publicKey">The RSA public key.</param>
    /// <param name="progress">Optional progress reporter (percent).</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>A task representing the asynchronous encryption operation.</returns>
    Task EncryptWithRsaAsync(string inputPath, string outputPath, Cipher cipher, AsymmetricKeyParameter publicKey,
        IProgress<int>? progress = null, CancellationToken cancellationToken = default);

    /// <summary>
    /// Encrypts a file using an ML-KEM-1024 public key to encapsulate a shared secret.
    /// </summary>
    /// <param name="inputPath">Path to the plaintext input file.</param>
    /// <param name="outputPath">Path to write the encrypted output file.</param>
    /// <param name="cipher">The symmetric cipher (GCM mode).</param>
    /// <param name="publicKey">The ML-KEM public key.</param>
    /// <param name="progress">Optional progress reporter (percent).</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>A task representing the asynchronous encryption operation.</returns>
    // ReSharper disable once InconsistentNaming
    Task EncryptWithMlKemAsync(string inputPath, string outputPath, Cipher cipher, AsymmetricKeyParameter publicKey,
        IProgress<int>? progress = null, CancellationToken cancellationToken = default);

    /// <summary>
    /// Reads the encryption method from the header of an encrypted stream, then rewinds the stream to its start.
    /// </summary>
    /// <param name="input">A seekable stream positioned at the start of an encrypted blob.</param>
    /// <returns>The <see cref="EncryptionType"/> recorded in the header.</returns>
    /// <exception cref="InvalidDataException">Thrown when the header identifier is missing/invalid or the type byte is unknown.</exception>
    EncryptionType DetectEncryptionType(Stream input);
}
