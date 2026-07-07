namespace Enigma.Cryptography.DataEncryption.Tools;

/// <summary>
/// Identifies the asymmetric algorithm used to generate a key pair for hybrid data encryption.
/// </summary>
public enum KeyAlgorithm
{
    /// <summary>RSA key pair (classical public-key cryptography).</summary>
    Rsa,

    /// <summary>
    /// ML-KEM (Module-Lattice-Based Key Encapsulation Mechanism) post-quantum key pair. Restricted to
    /// ML-KEM-1024 — the only level the core <see cref="MLKemDataEncryptionService"/> uses.
    /// </summary>
    // ReSharper disable once InconsistentNaming
    MlKem
}
