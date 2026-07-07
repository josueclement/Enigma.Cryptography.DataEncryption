using System;

namespace Enigma.Cryptography.DataEncryption.Tools;

/// <summary>
/// Thrown when a decryption operation fails because the supplied credential is wrong or the payload has
/// been tampered with — a wrong password (PBKDF2/Argon2), a private key that does not match the file
/// (RSA/ML-KEM), or a corrupted GCM authentication tag.
/// </summary>
/// <remarks>
/// This exception is <em>not</em> thrown for format or usage errors. A corrupt or unsupported header
/// (<see cref="System.IO.InvalidDataException"/>), an incorrect credential type for the file
/// (<see cref="ArgumentException"/>), or a cancellation (<see cref="OperationCanceledException"/>)
/// propagate unwrapped so callers can map them to distinct outcomes.
/// </remarks>
public sealed class DataDecryptionException : Exception
{
    /// <summary>
    /// Initializes a new instance of the <see cref="DataDecryptionException"/> class with a message.
    /// </summary>
    /// <param name="message">The message that describes the error.</param>
    public DataDecryptionException(string message)
        : base(message)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="DataDecryptionException"/> class with a message and
    /// the underlying exception that caused the failure.
    /// </summary>
    /// <param name="message">The message that describes the error.</param>
    /// <param name="innerException">The exception that is the cause of the current exception.</param>
    public DataDecryptionException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
