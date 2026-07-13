using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Cryptography.PQC;
using Enigma.Cryptography.PublicKey;
using Enigma.Cryptography.Utils;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.DataEncryption.Tools;

/// <summary>
/// Default <see cref="IKeyGenerationService"/> implementation backed by <c>Enigma.Cryptography</c>.
/// </summary>
public sealed class KeyGenerationService : IKeyGenerationService
{
    /// <summary>
    /// The symmetric algorithm used to encrypt private keys that are saved with a password.
    /// </summary>
    public const string PrivateKeyEncryptionAlgorithm = "AES-256-CBC";

    private readonly PublicKeyServiceFactory _publicKeyServiceFactory = new();
    private readonly MLKemServiceFactory _mlKemServiceFactory = new();

    /// <inheritdoc />
    public AsymmetricCipherKeyPair GenerateKeyPair(KeyAlgorithm algorithm,
        RsaKeySize rsaKeySize = RsaKeySize.Rsa3072)
        => algorithm switch
        {
            // ML-KEM is fixed to level 1024 — the only level the core MLKemDataEncryptionService uses.
            KeyAlgorithm.Rsa => _publicKeyServiceFactory.CreateRsaService().GenerateKeyPair((int)rsaKeySize),
            KeyAlgorithm.MlKem => _mlKemServiceFactory.CreateKem1024Service().GenerateKeyPair(),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Unsupported key algorithm.")
        };

    /// <inheritdoc />
    public async Task SaveKeyPairAsync(AsymmetricCipherKeyPair keyPair, Stream publicKeyOutput,
        Stream privateKeyOutput, string? privateKeyPassword = null, CancellationToken cancellationToken = default)
    {
        if (keyPair is null) throw new ArgumentNullException(nameof(keyPair));
        if (publicKeyOutput is null) throw new ArgumentNullException(nameof(publicKeyOutput));
        if (privateKeyOutput is null) throw new ArgumentNullException(nameof(privateKeyOutput));

        // Public key: always unencrypted.
        await WritePemAsync(publicKeyOutput,
            buffer => PemUtils.SaveKey(keyPair.Public, buffer), cancellationToken).ConfigureAwait(false);

        // Private key: encrypted only when a non-empty password is supplied.
        await WritePemAsync(privateKeyOutput, buffer =>
        {
            if (string.IsNullOrWhiteSpace(privateKeyPassword))
                PemUtils.SaveKey(keyPair.Private, buffer);
            else
                PemUtils.SavePrivateKey(keyPair.Private, buffer, privateKeyPassword!, PrivateKeyEncryptionAlgorithm);
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task GenerateAndSaveKeyPairAsync(KeyAlgorithm algorithm, string publicKeyPath,
        string privateKeyPath, RsaKeySize rsaKeySize = RsaKeySize.Rsa3072, string? privateKeyPassword = null,
        CancellationToken cancellationToken = default)
    {
        var keyPair = GenerateKeyPair(algorithm, rsaKeySize);

        using var publicKeyStream = new FileStream(publicKeyPath, FileMode.Create, FileAccess.Write,
            FileShare.None, bufferSize: 4096, useAsync: true);
        using var privateKeyStream = new FileStream(privateKeyPath, FileMode.Create, FileAccess.Write,
            FileShare.None, bufferSize: 4096, useAsync: true);

        await SaveKeyPairAsync(keyPair, publicKeyStream, privateKeyStream, privateKeyPassword, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<AsymmetricKeyParameter> LoadPublicKeyAsync(Stream input,
        CancellationToken cancellationToken = default)
    {
        if (input is null) throw new ArgumentNullException(nameof(input));

        // PemUtils is synchronous; buffer the bytes with async I/O, then parse on the caller's thread.
        var buffer = await ReadToMemoryAsync(input, cancellationToken).ConfigureAwait(false);
        using (buffer)
            return PemUtils.LoadKey(buffer);
    }

    /// <inheritdoc />
    public async Task<AsymmetricKeyParameter> LoadPrivateKeyAsync(Stream input, string? password = null,
        CancellationToken cancellationToken = default)
    {
        if (input is null) throw new ArgumentNullException(nameof(input));

        // Always use LoadPrivateKey: a plain (unencrypted) private key PEM decodes to an
        // AsymmetricCipherKeyPair, which PemUtils.LoadKey rejects — LoadPrivateKey unwraps it and only
        // consults the password when the PEM is actually encrypted, so this handles plain and encrypted keys.
        var buffer = await ReadToMemoryAsync(input, cancellationToken).ConfigureAwait(false);
        using (buffer)
            return PemUtils.LoadPrivateKey(buffer, password ?? string.Empty);
    }

    /// <summary>
    /// PEM-encodes into an in-memory buffer (the synchronous <see cref="PemUtils"/> API), then copies the
    /// bytes to <paramref name="destination"/> asynchronously so file I/O is genuinely async. The
    /// destination stream is left open.
    /// </summary>
    private static async Task WritePemAsync(Stream destination, Action<Stream> writePem,
        CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream();
        writePem(buffer);
        buffer.Position = 0;
        await buffer.CopyToAsync(destination, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Copies <paramref name="input"/> into a rewound <see cref="MemoryStream"/> using async I/O, so the
    /// synchronous <see cref="PemUtils"/> parsing can run against an in-memory buffer.
    /// </summary>
    private static async Task<MemoryStream> ReadToMemoryAsync(Stream input, CancellationToken cancellationToken)
    {
        var buffer = new MemoryStream();
        await input.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
        buffer.Position = 0;
        return buffer;
    }
}
