using Enigma.Cryptography.DataEncryption;
using Enigma.Cryptography.DataEncryption.Tools;
using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace UnitTests;

public sealed class DataEncryptionServiceTests : IDisposable
{
    private static readonly byte[] Data = Encoding.UTF8.GetBytes("This is a secret message that spans a little more than one buffer.");
    private const string Password = "correct horse battery staple";
    private const int FastPbkdf2Iterations = 1000;

    private readonly string _tempDir;
    private readonly KeyGenerationService _keyGen = new();
    private readonly DataEncryptionService _service;

    public DataEncryptionServiceTests()
    {
        _service = new DataEncryptionService(_keyGen);
        _tempDir = Path.Combine(Path.GetTempPath(), "enigma-encrypt-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }
        catch (IOException)
        {
            // Best-effort cleanup of the temp directory.
        }
    }

    [Fact]
    public async Task Pbkdf2_FileRoundtrip_Aes()
    {
        var ct = TestContext.Current.CancellationToken;
        var input = WritePlaintext();
        var encrypted = TempPath(".enc");
        var decrypted = TempPath(".dec");

        await _service.EncryptFileAsync(EncryptionType.Pbkdf2, Cipher.Aes256Gcm, input, encrypted,
            password: Password, pbkdf2Iterations: FastPbkdf2Iterations, cancellationToken: ct);
        await _service.DecryptFileAsync(encrypted, decrypted, password: Password, cancellationToken: ct);

        Assert.Equal(Data, await File.ReadAllBytesAsync(decrypted, ct));
    }

    [Fact]
    public async Task Argon2_FileRoundtrip_Aes()
    {
        var ct = TestContext.Current.CancellationToken;
        var input = WritePlaintext();
        var encrypted = TempPath(".enc");
        var decrypted = TempPath(".dec");

        await _service.EncryptFileAsync(EncryptionType.Argon2, Cipher.Aes256Gcm, input, encrypted,
            password: Password, cancellationToken: ct);
        await _service.DecryptFileAsync(encrypted, decrypted, password: Password, cancellationToken: ct);

        Assert.Equal(Data, await File.ReadAllBytesAsync(decrypted, ct));
    }

    [Fact]
    public async Task Rsa_FileRoundtrip_Aes()
    {
        var ct = TestContext.Current.CancellationToken;
        var (pub, priv) = await GenerateKeysAsync(KeyAlgorithm.Rsa, ct);
        var input = WritePlaintext();
        var encrypted = TempPath(".enc");
        var decrypted = TempPath(".dec");

        await _service.EncryptFileAsync(EncryptionType.Rsa, Cipher.Aes256Gcm, input, encrypted,
            publicKeyPemPath: pub, cancellationToken: ct);
        await _service.DecryptFileAsync(encrypted, decrypted, privateKeyPemPath: priv, cancellationToken: ct);

        Assert.Equal(Data, await File.ReadAllBytesAsync(decrypted, ct));
    }

    [Fact]
    public async Task MlKem_FileRoundtrip_Aes()
    {
        var ct = TestContext.Current.CancellationToken;
        var (pub, priv) = await GenerateKeysAsync(KeyAlgorithm.MlKem, ct);
        var input = WritePlaintext();
        var encrypted = TempPath(".enc");
        var decrypted = TempPath(".dec");

        await _service.EncryptFileAsync(EncryptionType.MLKem, Cipher.Aes256Gcm, input, encrypted,
            publicKeyPemPath: pub, cancellationToken: ct);
        await _service.DecryptFileAsync(encrypted, decrypted, privateKeyPemPath: priv, cancellationToken: ct);

        Assert.Equal(Data, await File.ReadAllBytesAsync(decrypted, ct));
    }

    [Fact]
    public async Task Pbkdf2_FileRoundtrip_Serpent_NonAesCipher()
    {
        var ct = TestContext.Current.CancellationToken;
        var input = WritePlaintext();
        var encrypted = TempPath(".enc");
        var decrypted = TempPath(".dec");

        await _service.EncryptFileAsync(EncryptionType.Pbkdf2, Cipher.Serpent256Gcm, input, encrypted,
            password: Password, pbkdf2Iterations: FastPbkdf2Iterations, cancellationToken: ct);
        await _service.DecryptFileAsync(encrypted, decrypted, password: Password, cancellationToken: ct);

        Assert.Equal(Data, await File.ReadAllBytesAsync(decrypted, ct));
    }

    [Fact]
    public async Task Decrypt_WrongPassword_ThrowsDataDecryptionException()
    {
        var ct = TestContext.Current.CancellationToken;
        var input = WritePlaintext();
        var encrypted = TempPath(".enc");
        var decrypted = TempPath(".dec");

        await _service.EncryptFileAsync(EncryptionType.Pbkdf2, Cipher.Aes256Gcm, input, encrypted,
            password: Password, pbkdf2Iterations: FastPbkdf2Iterations, cancellationToken: ct);

        await Assert.ThrowsAsync<DataDecryptionException>(() =>
            _service.DecryptFileAsync(encrypted, decrypted, password: "wrong-password", cancellationToken: ct));
    }

    [Fact]
    public async Task Decrypt_WrongPrivateKey_ThrowsDataDecryptionException()
    {
        var ct = TestContext.Current.CancellationToken;
        var (pub, _) = await GenerateKeysAsync(KeyAlgorithm.Rsa, ct);
        var (_, otherPriv) = await GenerateKeysAsync(KeyAlgorithm.Rsa, ct);
        var input = WritePlaintext();
        var encrypted = TempPath(".enc");
        var decrypted = TempPath(".dec");

        await _service.EncryptFileAsync(EncryptionType.Rsa, Cipher.Aes256Gcm, input, encrypted,
            publicKeyPemPath: pub, cancellationToken: ct);

        await Assert.ThrowsAsync<DataDecryptionException>(() =>
            _service.DecryptFileAsync(encrypted, decrypted, privateKeyPemPath: otherPriv, cancellationToken: ct));
    }

    [Fact]
    public async Task Decrypt_PasswordFile_WithoutPassword_ThrowsArgumentException()
    {
        var ct = TestContext.Current.CancellationToken;
        var input = WritePlaintext();
        var encrypted = TempPath(".enc");
        var decrypted = TempPath(".dec");

        await _service.EncryptFileAsync(EncryptionType.Pbkdf2, Cipher.Aes256Gcm, input, encrypted,
            password: Password, pbkdf2Iterations: FastPbkdf2Iterations, cancellationToken: ct);

        // Supplying no password (or only a private key) for a password-based file is a usage error.
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _service.DecryptFileAsync(encrypted, decrypted, cancellationToken: ct));
    }

    [Fact]
    public async Task Decrypt_KeyFile_WithoutPrivateKey_ThrowsArgumentException()
    {
        var ct = TestContext.Current.CancellationToken;
        var (pub, _) = await GenerateKeysAsync(KeyAlgorithm.Rsa, ct);
        var input = WritePlaintext();
        var encrypted = TempPath(".enc");
        var decrypted = TempPath(".dec");

        await _service.EncryptFileAsync(EncryptionType.Rsa, Cipher.Aes256Gcm, input, encrypted,
            publicKeyPemPath: pub, cancellationToken: ct);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            _service.DecryptFileAsync(encrypted, decrypted, password: Password, cancellationToken: ct));
    }

    [Theory]
    [InlineData(EncryptionType.Pbkdf2)]
    [InlineData(EncryptionType.Argon2)]
    public async Task DetectEncryptionType_ReturnsHeaderType_AndRewinds(EncryptionType method)
    {
        var ct = TestContext.Current.CancellationToken;
        var input = WritePlaintext();
        var encrypted = TempPath(".enc");

        await _service.EncryptFileAsync(method, Cipher.Aes256Gcm, input, encrypted,
            password: Password, pbkdf2Iterations: FastPbkdf2Iterations, cancellationToken: ct);

        using var stream = new FileStream(encrypted, FileMode.Open, FileAccess.Read);
        var detected = _service.DetectEncryptionType(stream);

        Assert.Equal(method, detected);
        Assert.Equal(0, stream.Position);
    }

    [Fact]
    public void DetectEncryptionType_InvalidHeader_ThrowsInvalidDataException()
    {
        using var stream = new MemoryStream([0x00, 0x01, 0x02, 0x03]);
        Assert.Throws<InvalidDataException>(() => _service.DetectEncryptionType(stream));
    }

    private async Task<(string publicKeyPath, string privateKeyPath)> GenerateKeysAsync(
        KeyAlgorithm algorithm, CancellationToken ct)
    {
        var pub = TempPath(".pub.pem");
        var priv = TempPath(".priv.pem");
        await _keyGen.GenerateAndSaveKeyPairAsync(algorithm, pub, priv, RsaKeySize.Rsa2048, cancellationToken: ct);
        return (pub, priv);
    }

    private string WritePlaintext()
    {
        var path = TempPath(".txt");
        File.WriteAllBytes(path, Data);
        return path;
    }

    private string TempPath(string suffix)
        => System.IO.Path.Combine(_tempDir, Guid.NewGuid().ToString("N") + suffix);
}
