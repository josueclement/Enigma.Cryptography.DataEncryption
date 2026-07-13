using Enigma.Cryptography.DataEncryption;
using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace UnitTests;

/// <summary>
/// Cross-version backward-compatibility guard for the Enigma.Cryptography 4.3.0 -> 5.0.0 upgrade (FEATURE-004).
///
/// The encrypted header does NOT persist the Argon2 variant/version or the PBKDF2 PRF; on decrypt they are
/// re-derived from the crypto library's defaults. If 5.0.0 changed any of those defaults, a file produced by
/// 4.3.0 would silently fail to decrypt even though same-version round-trips still pass.
///
/// The blobs below are REAL ciphertexts produced by Enigma.Cryptography 4.3.0 (frozen while the solution still
/// referenced 4.3.0) for a known plaintext and known passwords. These tests decrypt them under the CURRENT
/// (5.0.0) library and assert the original plaintext comes back. If any of them fails after the bump, a KDF
/// default drifted and the upgrade is NOT backward-compatible — treat it as a release-version gate.
/// </summary>
public class GoldenVectorTests
{
    // Plaintext that all frozen blobs below encrypt (UTF-8).
    private const string Plaintext =
        "FEATURE-004 golden vector - Enigma.Cryptography 4.3.0 -> 5.0.0 cross-version decrypt.";

    private const string AsciiPassword = "test1234";

    // Non-ASCII password: Latin diacritics + emoji + Cyrillic — exercises multi-byte UTF-8 password handling,
    // the highest-risk backward-compat scenario for PBKDF2 across the upgrade.
    private const string NonAsciiPassword = "Ĉafé-Pëtïtpierré-🔐-Ключ";

    // --- Frozen Enigma.Cryptography 4.3.0 ciphertexts (Cipher.Aes256Gcm), base64 ---
    private const string Argon2AsciiBlob =
        "7N4CAQEgn0eshBwSdCZ6R1MexELE6Fm8DlEb9t8WptopCgAAAAQAAAAQAAAAnfLuwDtn2srMuUq5Hu7ww+qlzRWMgwKszPXvxOnvC1ZMCLGKu1QcBn0WXWRUWxYF7YAsumc0yEvFybn2zK4Fv3IVPIg2aZfo90MpnX3D7MTIM1syTAVukb7NBH5zqqVg3A+dLD4=";

    private const string Argon2NonAsciiBlob =
        "7N4CAQE2x7IM01IiFON5r/0jaTlFbJZYaP4I3HnMS3t7CgAAAAQAAAAQAAAAYnNbNQYanMXcV/YTuOfjWqNUy19gAfh2ZCn/ZcOaRe92Pa/xc0/pMfBzDoc8WIEgph9ZPfmIGRPLymowdFTZpprTbcQQ/yN6dWxB14MFWhZZMCtV8K626ol/NtBr9vD4PSMi1c4=";

    private const string Pbkdf2AsciiBlob =
        "7N4BAQHHUvc8MfJZdI/sN2GzJgd1m0H/2QzUBOA4VIAZoIYBANlEw7Itom893Mn52IqWbHMC5yDTxMAqaixMajg6IBoFmjvyOPG+Yn8W3nb2d8vwgmfELFZjb8mBzMwiKg5RdjjHMtoErA6gVr0mAgaavLpvcFfJIbR7Id5KuuNf8MX2U0Q6TBBn";

    private const string Pbkdf2NonAsciiBlob =
        "7N4BAQHQpklcssv3z96DnPSms97GrVoflEv/r+chxIlPoIYBAEuBy2sasg53brD8U8kyfV4NRwHwrdEaOrfesPyPgP0M0qarPGjmRwN80M2M+7HmNue2Yg2a20nTIX3ShDFQdLw1zEZr/Ll7B7yEVWSRZOys1vyNJN5w4kt4Hr+eL/WF8ngyjDN8";

    private static byte[] Expected => Encoding.UTF8.GetBytes(Plaintext);

    [Fact]
    public async Task Argon2_Ascii_4_3_0_Blob_DecryptsToOriginal()
    {
        var dec = await DecryptArgon2(Argon2AsciiBlob, AsciiPassword);
        Assert.Equal(Expected, dec);
    }

    [Fact]
    public async Task Argon2_NonAscii_4_3_0_Blob_DecryptsToOriginal()
    {
        var dec = await DecryptArgon2(Argon2NonAsciiBlob, NonAsciiPassword);
        Assert.Equal(Expected, dec);
    }

    [Fact]
    public async Task Pbkdf2_Ascii_4_3_0_Blob_DecryptsToOriginal()
    {
        var dec = await DecryptPbkdf2(Pbkdf2AsciiBlob, AsciiPassword);
        Assert.Equal(Expected, dec);
    }

    [Fact]
    public async Task Pbkdf2_NonAscii_4_3_0_Blob_DecryptsToOriginal()
    {
        var dec = await DecryptPbkdf2(Pbkdf2NonAsciiBlob, NonAsciiPassword);
        Assert.Equal(Expected, dec);
    }

    // Smoke test — a same-version (current library) encrypt->decrypt round-trip. This is NOT a cross-version
    // regression guard (the frozen-blob tests above are); it only proves the current build round-trips cleanly.
    [Fact]
    public async Task Smoke_Argon2_SameVersion_RoundTrip()
    {
        var ct = TestContext.Current.CancellationToken;
        var service = new Argon2DataEncryptionService();
        using var input = new MemoryStream(Expected);
        using var output = new MemoryStream();
        await service.EncryptAsync(input, output, Cipher.Aes256Gcm, Encoding.UTF8.GetBytes(NonAsciiPassword),
            cancellationToken: ct);

        var dec = await DecryptArgon2(Convert.ToBase64String(output.ToArray()), NonAsciiPassword);
        Assert.Equal(Expected, dec);
    }

    [Fact]
    public async Task Smoke_Pbkdf2_SameVersion_RoundTrip()
    {
        var ct = TestContext.Current.CancellationToken;
        var service = new Pbkdf2DataEncryptionService();
        using var input = new MemoryStream(Expected);
        using var output = new MemoryStream();
        await service.EncryptAsync(input, output, Cipher.Aes256Gcm, NonAsciiPassword, 100_000,
            cancellationToken: ct);

        var dec = await DecryptPbkdf2(Convert.ToBase64String(output.ToArray()), NonAsciiPassword);
        Assert.Equal(Expected, dec);
    }

    private static async Task<byte[]> DecryptArgon2(string base64Blob, string password)
    {
        var ct = TestContext.Current.CancellationToken;
        var service = new Argon2DataEncryptionService();
        using var input = new MemoryStream(Convert.FromBase64String(base64Blob));
        using var output = new MemoryStream();
        await service.DecryptAsync(input, output, Encoding.UTF8.GetBytes(password), cancellationToken: ct);
        return output.ToArray();
    }

    private static async Task<byte[]> DecryptPbkdf2(string base64Blob, string password)
    {
        var ct = TestContext.Current.CancellationToken;
        var service = new Pbkdf2DataEncryptionService();
        using var input = new MemoryStream(Convert.FromBase64String(base64Blob));
        using var output = new MemoryStream();
        await service.DecryptAsync(input, output, password, cancellationToken: ct);
        return output.ToArray();
    }
}
