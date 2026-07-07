using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.DataEncryption.Tools;

/// <summary>
/// Generates RSA / ML-KEM key pairs, persists them to PEM, and loads public/private keys back from PEM.
/// </summary>
public interface IKeyGenerationService
{
    /// <summary>
    /// Generates a new key pair for the given algorithm. This is a synchronous, CPU-bound operation;
    /// callers on a UI thread should wrap it in a background task.
    /// </summary>
    /// <param name="algorithm">The algorithm to generate a key pair for.</param>
    /// <param name="rsaKeySize">The RSA key size; ignored for <see cref="KeyAlgorithm.MlKem"/> (fixed to ML-KEM-1024).</param>
    /// <returns>The generated key pair.</returns>
    AsymmetricCipherKeyPair GenerateKeyPair(KeyAlgorithm algorithm, RsaKeySize rsaKeySize = RsaKeySize.Rsa3072);

    /// <summary>
    /// Saves a key pair to the given output streams in PEM format. The public key is always written
    /// unencrypted; the private key is encrypted with AES-256-CBC when <paramref name="privateKeyPassword"/>
    /// is non-empty, otherwise written unencrypted. The caller's streams are left open.
    /// </summary>
    /// <param name="keyPair">The key pair to save.</param>
    /// <param name="publicKeyOutput">The stream to write the public key to.</param>
    /// <param name="privateKeyOutput">The stream to write the private key to.</param>
    /// <param name="privateKeyPassword">Optional password; when non-empty the private key is encrypted.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>A task representing the asynchronous save operation.</returns>
    Task SaveKeyPairAsync(AsymmetricCipherKeyPair keyPair, Stream publicKeyOutput, Stream privateKeyOutput,
        string? privateKeyPassword = null, CancellationToken cancellationToken = default);

    /// <summary>
    /// Generates a key pair and saves it to the given file paths. Owns and disposes its own file streams.
    /// </summary>
    /// <param name="algorithm">The algorithm to generate a key pair for.</param>
    /// <param name="publicKeyPath">The file path to write the public key to.</param>
    /// <param name="privateKeyPath">The file path to write the private key to.</param>
    /// <param name="rsaKeySize">The RSA key size; ignored for ML-KEM.</param>
    /// <param name="privateKeyPassword">Optional password; when non-empty the private key is encrypted.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task GenerateAndSaveKeyPairAsync(KeyAlgorithm algorithm, string publicKeyPath, string privateKeyPath,
        RsaKeySize rsaKeySize = RsaKeySize.Rsa3072, string? privateKeyPassword = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Loads a public key from a PEM stream. The caller's stream is left open.
    /// </summary>
    /// <param name="input">The stream to read the PEM-encoded public key from.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>The loaded public key.</returns>
    Task<AsymmetricKeyParameter> LoadPublicKeyAsync(Stream input, CancellationToken cancellationToken = default);

    /// <summary>
    /// Loads a private key from a PEM stream. Handles both plain and password-encrypted private key PEMs.
    /// The caller's stream is left open.
    /// </summary>
    /// <param name="input">The stream to read the PEM-encoded private key from.</param>
    /// <param name="password">The password for an encrypted private key; ignored for a plain private key.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>The loaded private key.</returns>
    Task<AsymmetricKeyParameter> LoadPrivateKeyAsync(Stream input, string? password = null,
        CancellationToken cancellationToken = default);
}
