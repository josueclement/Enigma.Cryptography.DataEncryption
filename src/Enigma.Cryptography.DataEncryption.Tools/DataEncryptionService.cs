using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.DataEncryption.Tools;

/// <summary>
/// Default <see cref="IDataEncryptionService"/> implementation. Wraps the four core stream-encryption
/// services with file-to-file, async I/O, and header-driven decryption. The core services are stateless
/// plain classes, newed up per call; PEM key loading is delegated to <see cref="IKeyGenerationService"/>.
/// </summary>
/// <param name="keyGenerationService">Loads PEM public/private keys for the RSA and ML-KEM paths.</param>
public sealed class DataEncryptionService(IKeyGenerationService keyGenerationService) : IDataEncryptionService
{
    /// <summary>
    /// The PBKDF2 iteration count used when the caller does not specify one.
    /// </summary>
    public const int DefaultPbkdf2Iterations = 600_000;

    private readonly IKeyGenerationService _keyGenerationService =
        keyGenerationService ?? throw new ArgumentNullException(nameof(keyGenerationService));

    /// <inheritdoc />
    public async Task EncryptFileAsync(EncryptionType method, Cipher cipher, string inputPath, string outputPath,
        string? password = null, int? pbkdf2Iterations = null, string? publicKeyPemPath = null,
        IProgress<int>? progress = null, CancellationToken cancellationToken = default)
    {
        switch (method)
        {
            case EncryptionType.Pbkdf2:
                RequirePassword(password, method);
                await EncryptWithPbkdf2Async(inputPath, outputPath, cipher, password!,
                    pbkdf2Iterations ?? DefaultPbkdf2Iterations, progress, cancellationToken).ConfigureAwait(false);
                break;

            case EncryptionType.Argon2:
                RequirePassword(password, method);
                await EncryptWithArgon2Async(inputPath, outputPath, cipher, Encoding.UTF8.GetBytes(password!),
                    progress: progress, cancellationToken: cancellationToken).ConfigureAwait(false);
                break;

            case EncryptionType.Rsa:
            case EncryptionType.MLKem:
                var publicKey = await LoadPublicKeyForEncryptAsync(publicKeyPemPath, method, cancellationToken)
                    .ConfigureAwait(false);
                if (method == EncryptionType.Rsa)
                    await EncryptWithRsaAsync(inputPath, outputPath, cipher, publicKey, progress, cancellationToken)
                        .ConfigureAwait(false);
                else
                    await EncryptWithMlKemAsync(inputPath, outputPath, cipher, publicKey, progress, cancellationToken)
                        .ConfigureAwait(false);
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(method), method, "Unsupported encryption method.");
        }
    }

    /// <inheritdoc />
    public async Task DecryptFileAsync(string inputPath, string outputPath, string? password = null,
        string? privateKeyPemPath = null, string? keyPassword = null, IProgress<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        using var input = OpenInput(inputPath);
        var method = DetectEncryptionType(input);

        // Resolve and validate the required credential up front, so usage errors (wrong credential type) and
        // key-loading/format errors surface unwrapped — outside the InvalidOperationException catch below,
        // which is reserved for the core services' key-fingerprint-mismatch signal.
        AsymmetricKeyParameter? privateKey = null;
        switch (method)
        {
            case EncryptionType.Pbkdf2:
            case EncryptionType.Argon2:
                RequirePassword(password, method);
                break;
            case EncryptionType.Rsa:
            case EncryptionType.MLKem:
                privateKey = await LoadPrivateKeyForDecryptAsync(privateKeyPemPath, keyPassword, method,
                    cancellationToken).ConfigureAwait(false);
                break;
            default:
                throw new InvalidDataException($"Unsupported encryption type: 0x{(byte)method:x2}");
        }

        using var output = OpenOutput(outputPath);
        try
        {
            switch (method)
            {
                case EncryptionType.Pbkdf2:
                    await new Pbkdf2DataEncryptionService()
                        .DecryptAsync(input, output, password!, progress, cancellationToken).ConfigureAwait(false);
                    break;
                case EncryptionType.Argon2:
                    await new Argon2DataEncryptionService()
                        .DecryptAsync(input, output, Encoding.UTF8.GetBytes(password!), progress, cancellationToken)
                        .ConfigureAwait(false);
                    break;
                case EncryptionType.Rsa:
                    await new RsaDataEncryptionService()
                        .DecryptAsync(input, output, privateKey!, progress, cancellationToken).ConfigureAwait(false);
                    break;
                case EncryptionType.MLKem:
                    await new MLKemDataEncryptionService()
                        .DecryptAsync(input, output, privateKey!, progress, cancellationToken).ConfigureAwait(false);
                    break;
            }
        }
        catch (InvalidCipherTextException ex)
        {
            // GCM authentication-tag mismatch from Enigma.Cryptography.BlockCiphers: wrong password / tampered data.
            throw new DataDecryptionException(
                "Decryption failed: the password is incorrect or the data has been tampered with.", ex);
        }
        catch (InvalidOperationException ex)
        {
            // The RSA/ML-KEM core services throw this when the private key does not match the header fingerprint.
            throw new DataDecryptionException(
                "Decryption failed: the private key does not match this file.", ex);
        }
    }

    /// <inheritdoc />
    public async Task EncryptWithPbkdf2Async(string inputPath, string outputPath, Cipher cipher, string password,
        int iterations, IProgress<int>? progress = null, CancellationToken cancellationToken = default)
    {
        if (password is null) throw new ArgumentNullException(nameof(password));

        using var input = OpenInput(inputPath);
        using var output = OpenOutput(outputPath);
        await new Pbkdf2DataEncryptionService()
            .EncryptAsync(input, output, cipher, password, iterations, progress, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task EncryptWithArgon2Async(string inputPath, string outputPath, Cipher cipher, byte[] password,
        int iterations = 10, int parallelism = 4, int memoryPowOfTwo = 16, IProgress<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (password is null) throw new ArgumentNullException(nameof(password));

        using var input = OpenInput(inputPath);
        using var output = OpenOutput(outputPath);
        await new Argon2DataEncryptionService()
            .EncryptAsync(input, output, cipher, password, iterations, parallelism, memoryPowOfTwo, progress,
                cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task EncryptWithRsaAsync(string inputPath, string outputPath, Cipher cipher,
        AsymmetricKeyParameter publicKey, IProgress<int>? progress = null, CancellationToken cancellationToken = default)
    {
        if (publicKey is null) throw new ArgumentNullException(nameof(publicKey));

        using var input = OpenInput(inputPath);
        using var output = OpenOutput(outputPath);
        await new RsaDataEncryptionService()
            .EncryptAsync(input, output, cipher, publicKey, progress, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    // ReSharper disable once InconsistentNaming
    public async Task EncryptWithMlKemAsync(string inputPath, string outputPath, Cipher cipher,
        AsymmetricKeyParameter publicKey, IProgress<int>? progress = null, CancellationToken cancellationToken = default)
    {
        if (publicKey is null) throw new ArgumentNullException(nameof(publicKey));

        using var input = OpenInput(inputPath);
        using var output = OpenOutput(outputPath);
        await new MLKemDataEncryptionService()
            .EncryptAsync(input, output, cipher, publicKey, progress, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public EncryptionType DetectEncryptionType(Stream input)
    {
        if (input is null) throw new ArgumentNullException(nameof(input));

        // Read the 4-byte common prefix's leading 3 bytes: identifier (0xec 0xde) + type.
        var prefix = new byte[3];
        var read = 0;
        while (read < prefix.Length)
        {
            var n = input.Read(prefix, read, prefix.Length - read);
            if (n == 0) break;
            read += n;
        }

        if (read < prefix.Length || prefix[0] != 0xec || prefix[1] != 0xde)
            throw new InvalidDataException("Invalid header: not an Enigma data-encryption file.");

        var typeByte = prefix[2];
        if (!Enum.IsDefined(typeof(EncryptionType), typeByte))
            throw new InvalidDataException($"Unknown encryption type: 0x{typeByte:x2}");

        input.Seek(0, SeekOrigin.Begin);
        return (EncryptionType)typeByte;
    }

    private static void RequirePassword(string? password, EncryptionType method)
    {
        if (string.IsNullOrEmpty(password))
            throw new ArgumentException($"A password is required for {method}.", nameof(password));
    }

    private async Task<AsymmetricKeyParameter> LoadPublicKeyForEncryptAsync(string? publicKeyPemPath,
        EncryptionType method, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(publicKeyPemPath))
            throw new ArgumentException($"A public key PEM path is required for {method}.", nameof(publicKeyPemPath));

        using var keyStream = OpenInput(publicKeyPemPath!);
        return await _keyGenerationService.LoadPublicKeyAsync(keyStream, cancellationToken).ConfigureAwait(false);
    }

    private async Task<AsymmetricKeyParameter> LoadPrivateKeyForDecryptAsync(string? privateKeyPemPath,
        string? keyPassword, EncryptionType method, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(privateKeyPemPath))
            throw new ArgumentException(
                $"A private key PEM path is required to decrypt a {method} file.", nameof(privateKeyPemPath));

        using var keyStream = OpenInput(privateKeyPemPath!);
        return await _keyGenerationService.LoadPrivateKeyAsync(keyStream, keyPassword, cancellationToken)
            .ConfigureAwait(false);
    }

    private static FileStream OpenInput(string path)
        => new(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 4096, useAsync: true);

    private static FileStream OpenOutput(string path)
        => new(path, FileMode.Create, FileAccess.Write, FileShare.None, bufferSize: 4096, useAsync: true);
}
