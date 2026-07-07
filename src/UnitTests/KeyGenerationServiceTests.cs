using Enigma.Cryptography.DataEncryption;
using Enigma.Cryptography.DataEncryption.Tools;
using Org.BouncyCastle.Crypto;
using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace UnitTests;

public sealed class KeyGenerationServiceTests : IDisposable
{
    private static readonly byte[] Data = Encoding.UTF8.GetBytes("This is a secret message");
    private const string KeyPassword = "key-pass-1234";

    private readonly string _tempDir;
    private readonly KeyGenerationService _service = new();

    public KeyGenerationServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "enigma-keygen-tests-" + Guid.NewGuid().ToString("N"));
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
    public async Task Rsa2048_PlainPrivateKey_SaveLoad_Roundtrips()
    {
        var ct = TestContext.Current.CancellationToken;
        var (pubPath, privPath) = await GenerateAndSaveAsync(KeyAlgorithm.Rsa, RsaKeySize.Rsa2048, password: null, ct);

        var publicKey = await LoadPublicAsync(pubPath, ct);
        var privateKey = await LoadPrivateAsync(privPath, password: null, ct);

        Assert.False(publicKey.IsPrivate);
        Assert.True(privateKey.IsPrivate);
        await AssertRsaPairRoundtripsAsync(publicKey, privateKey, ct);
    }

    [Fact]
    public async Task Rsa2048_EncryptedPrivateKey_SaveLoad_Roundtrips()
    {
        var ct = TestContext.Current.CancellationToken;
        var (pubPath, privPath) = await GenerateAndSaveAsync(KeyAlgorithm.Rsa, RsaKeySize.Rsa2048, KeyPassword, ct);

        var publicKey = await LoadPublicAsync(pubPath, ct);
        var privateKey = await LoadPrivateAsync(privPath, KeyPassword, ct);

        await AssertRsaPairRoundtripsAsync(publicKey, privateKey, ct);
    }

    [Fact]
    public async Task MlKem1024_PlainPrivateKey_SaveLoad_Roundtrips()
    {
        // This is the gate for the ML-KEM PEM support risk documented in the plan.
        var ct = TestContext.Current.CancellationToken;
        var (pubPath, privPath) = await GenerateAndSaveAsync(KeyAlgorithm.MlKem, RsaKeySize.Rsa3072, password: null, ct);

        var publicKey = await LoadPublicAsync(pubPath, ct);
        var privateKey = await LoadPrivateAsync(privPath, password: null, ct);

        Assert.False(publicKey.IsPrivate);
        Assert.True(privateKey.IsPrivate);
        await AssertMlKemPairRoundtripsAsync(publicKey, privateKey, ct);
    }

    [Fact]
    public async Task MlKem1024_EncryptedPrivateKey_SaveLoad_Roundtrips()
    {
        var ct = TestContext.Current.CancellationToken;
        var (pubPath, privPath) = await GenerateAndSaveAsync(KeyAlgorithm.MlKem, RsaKeySize.Rsa3072, KeyPassword, ct);

        var publicKey = await LoadPublicAsync(pubPath, ct);
        var privateKey = await LoadPrivateAsync(privPath, KeyPassword, ct);

        await AssertMlKemPairRoundtripsAsync(publicKey, privateKey, ct);
    }

    [Fact]
    public void GenerateKeyPair_UnknownAlgorithm_ThrowsArgumentOutOfRange()
        => Assert.Throws<ArgumentOutOfRangeException>(() => _service.GenerateKeyPair((KeyAlgorithm)0xFF));

    private async Task<(string publicKeyPath, string privateKeyPath)> GenerateAndSaveAsync(
        KeyAlgorithm algorithm, RsaKeySize rsaKeySize, string? password, CancellationToken ct)
    {
        var pubPath = Path.Combine(_tempDir, Guid.NewGuid().ToString("N") + ".pub.pem");
        var privPath = Path.Combine(_tempDir, Guid.NewGuid().ToString("N") + ".priv.pem");
        await _service.GenerateAndSaveKeyPairAsync(algorithm, pubPath, privPath, rsaKeySize, password, ct);
        return (pubPath, privPath);
    }

    private async Task<AsymmetricKeyParameter> LoadPublicAsync(string path, CancellationToken ct)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read);
        return await _service.LoadPublicKeyAsync(stream, ct);
    }

    private async Task<AsymmetricKeyParameter> LoadPrivateAsync(string path, string? password, CancellationToken ct)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read);
        return await _service.LoadPrivateKeyAsync(stream, password, ct);
    }

    private static async Task AssertRsaPairRoundtripsAsync(AsymmetricKeyParameter publicKey,
        AsymmetricKeyParameter privateKey, CancellationToken ct)
    {
        var service = new RsaDataEncryptionService();

        // The core services dispose the stream they wrap (input on decrypt, output on encrypt) via the
        // BouncyCastle CipherStream, so capture bytes with ToArray and feed a fresh stream to the next stage.
        using var input = new MemoryStream(Data);
        using var encrypted = new MemoryStream();
        await service.EncryptAsync(input, encrypted, Cipher.Aes256Gcm, publicKey, cancellationToken: ct);

        using var toDecrypt = new MemoryStream(encrypted.ToArray());
        using var decrypted = new MemoryStream();
        await service.DecryptAsync(toDecrypt, decrypted, privateKey, cancellationToken: ct);
        Assert.Equal(Data, decrypted.ToArray());
    }

    private static async Task AssertMlKemPairRoundtripsAsync(AsymmetricKeyParameter publicKey,
        AsymmetricKeyParameter privateKey, CancellationToken ct)
    {
        var service = new MLKemDataEncryptionService();

        using var input = new MemoryStream(Data);
        using var encrypted = new MemoryStream();
        await service.EncryptAsync(input, encrypted, Cipher.Aes256Gcm, publicKey, cancellationToken: ct);

        using var toDecrypt = new MemoryStream(encrypted.ToArray());
        using var decrypted = new MemoryStream();
        await service.DecryptAsync(toDecrypt, decrypted, privateKey, cancellationToken: ct);
        Assert.Equal(Data, decrypted.ToArray());
    }
}
