namespace Enigma.Cryptography.DataEncryption.Cli;

/// <summary>
/// Process exit codes returned by the CLI. <c>0</c> means success; any non-zero value means failure — so
/// the tool is usable in scripts and CI gates. The <c>1</c> / <c>2</c> split lets a caller distinguish a
/// genuine decryption/authentication failure (wrong credential or tampered ciphertext) from a usage or
/// I/O error.
/// </summary>
internal static class ExitCodes
{
    /// <summary>The operation succeeded.</summary>
    public const int Success = 0;

    /// <summary>
    /// Decryption failed because the supplied credential is wrong (wrong password / wrong private key) or
    /// the ciphertext has been tampered with (GCM authentication-tag failure). Surfaced from
    /// <see cref="Enigma.Cryptography.DataEncryption.Tools.DataDecryptionException"/>.
    /// </summary>
    public const int DecryptionFailed = 1;

    /// <summary>
    /// A usage/validation error, a missing or unreadable file, a corrupt or unsupported header, or any
    /// other unexpected failure.
    /// </summary>
    public const int Error = 2;
}
