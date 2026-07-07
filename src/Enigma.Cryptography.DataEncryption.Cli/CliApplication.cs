using System;
using System.CommandLine;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Cryptography.DataEncryption.Tools;

namespace Enigma.Cryptography.DataEncryption.Cli;

/// <summary>
/// Builds the System.CommandLine command tree and maps parsed arguments onto the shared
/// <see cref="Enigma.Cryptography.DataEncryption.Tools"/> services. The class is intentionally thin: it does
/// argument parsing, console output, and exit-code mapping only — all cryptographic, PEM, and file
/// orchestration logic lives in the Tools layer (already covered by its unit tests).
/// </summary>
public sealed class CliApplication
{
    // Accepted --algorithm / --method / --cipher tokens (validated at parse time via AcceptOnlyFromAmong).
    private const string RsaToken = "rsa";
    private const string MlKemToken = "ml-kem";
    private const string Pbkdf2Token = "pbkdf2";
    private const string Argon2Token = "argon2";
    private const string AesCipherToken = "aes";
    private const string TwofishCipherToken = "twofish";
    private const string SerpentCipherToken = "serpent";
    private const string CamelliaCipherToken = "camellia";

    private readonly IKeyGenerationService _keyGeneration;
    private readonly IDataEncryptionService _dataEncryption;

    /// <summary>
    /// Initializes a new instance backed by the given Tools services (registered via
    /// <c>AddDataEncryptionTools</c>).
    /// </summary>
    public CliApplication(IKeyGenerationService keyGeneration, IDataEncryptionService dataEncryption)
    {
        _keyGeneration = keyGeneration ?? throw new ArgumentNullException(nameof(keyGeneration));
        _dataEncryption = dataEncryption ?? throw new ArgumentNullException(nameof(dataEncryption));
    }

    /// <summary>
    /// Builds the root command with its <c>keygen</c>, <c>encrypt</c> and <c>decrypt</c> subcommands.
    /// System.CommandLine supplies <c>--help</c> and <c>--version</c> automatically.
    /// </summary>
    public RootCommand BuildRootCommand()
    {
        var root = new RootCommand(
            "Enigma data encryption — generate keys, encrypt and decrypt files.");
        root.Subcommands.Add(BuildKeygenCommand());
        root.Subcommands.Add(BuildEncryptCommand());
        root.Subcommands.Add(BuildDecryptCommand());
        return root;
    }

    private Command BuildKeygenCommand()
    {
        var algorithmOption = new Option<string>("--algorithm", "-a")
        {
            Description = "Key-pair algorithm: 'rsa' or 'ml-kem' (ML-KEM is level 1024).",
            Required = true
        };
        algorithmOption.AcceptOnlyFromAmong(RsaToken, MlKemToken);

        var rsaSizeOption = new Option<int>("--rsa-size")
        {
            Description = "RSA key size in bits (RSA only; ignored for ml-kem). One of 2048, 3072, 4096, 8192.",
            DefaultValueFactory = _ => (int)RsaKeySize.Rsa3072
        };
        rsaSizeOption.AcceptOnlyFromAmong("2048", "3072", "4096", "8192");

        var publicOption = new Option<string>("--public")
        {
            Description = "Output path for the public key (PEM, unencrypted).",
            Required = true
        };
        var privateOption = new Option<string>("--private")
        {
            Description = "Output path for the private key (PEM).",
            Required = true
        };
        var passwordOption = new Option<string?>("--password")
        {
            Description = "Optional password; when set, the private key is encrypted (AES-256-CBC)."
        };

        var command = new Command("keygen", "Generate an RSA or ML-KEM key pair and save it as PEM.");
        command.Options.Add(algorithmOption);
        command.Options.Add(rsaSizeOption);
        command.Options.Add(publicOption);
        command.Options.Add(privateOption);
        command.Options.Add(passwordOption);

        command.SetAction((parseResult, cancellationToken) => RunKeygenAsync(
            ParseKeyAlgorithm(parseResult.GetValue(algorithmOption)!),
            (RsaKeySize)parseResult.GetValue(rsaSizeOption),
            parseResult.GetValue(publicOption)!,
            parseResult.GetValue(privateOption)!,
            parseResult.GetValue(passwordOption),
            cancellationToken));

        return command;
    }

    private Command BuildEncryptCommand()
    {
        var methodOption = new Option<string>("--method")
        {
            Description = "Key derivation / exchange method: 'pbkdf2', 'argon2', 'rsa' or 'ml-kem'.",
            Required = true
        };
        methodOption.AcceptOnlyFromAmong(Pbkdf2Token, Argon2Token, RsaToken, MlKemToken);

        var cipherOption = new Option<string>("--cipher")
        {
            Description = "Symmetric cipher (GCM): 'aes', 'twofish', 'serpent' or 'camellia'.",
            DefaultValueFactory = _ => AesCipherToken
        };
        cipherOption.AcceptOnlyFromAmong(AesCipherToken, TwofishCipherToken, SerpentCipherToken, CamelliaCipherToken);

        var inOption = new Option<string>("--in")
        {
            Description = "Path to the plaintext input file.",
            Required = true
        };
        var outOption = new Option<string>("--out")
        {
            Description = "Path to write the encrypted output file (created/overwritten).",
            Required = true
        };
        var passwordOption = new Option<string?>("--password")
        {
            Description = "Password to derive the key from. Required for 'pbkdf2' and 'argon2'."
        };
        var iterationsOption = new Option<int?>("--iterations")
        {
            Description = "PBKDF2 iteration count. PBKDF2 only; ignored for other methods. Defaults to the Tools default."
        };
        var keyOption = new Option<string?>("--key")
        {
            Description = "Path to the public key (PEM). Required for 'rsa' and 'ml-kem'."
        };

        var command = new Command("encrypt", "Encrypt a file.");
        command.Options.Add(methodOption);
        command.Options.Add(cipherOption);
        command.Options.Add(inOption);
        command.Options.Add(outOption);
        command.Options.Add(passwordOption);
        command.Options.Add(iterationsOption);
        command.Options.Add(keyOption);

        command.SetAction((parseResult, cancellationToken) => RunEncryptAsync(
            ParseEncryptionType(parseResult.GetValue(methodOption)!),
            ParseCipher(parseResult.GetValue(cipherOption)!),
            parseResult.GetValue(inOption)!,
            parseResult.GetValue(outOption)!,
            parseResult.GetValue(passwordOption),
            parseResult.GetValue(iterationsOption),
            parseResult.GetValue(keyOption),
            cancellationToken));

        return command;
    }

    private Command BuildDecryptCommand()
    {
        var inOption = new Option<string>("--in")
        {
            Description = "Path to the encrypted input file.",
            Required = true
        };
        var outOption = new Option<string>("--out")
        {
            Description = "Path to write the decrypted output file (created/overwritten).",
            Required = true
        };
        var passwordOption = new Option<string?>("--password")
        {
            Description = "Password for a password-based file (PBKDF2/Argon2)."
        };
        var keyOption = new Option<string?>("--key")
        {
            Description = "Path to the private key (PEM) for an RSA/ML-KEM file."
        };
        var keyPasswordOption = new Option<string?>("--key-password")
        {
            Description = "Password protecting an encrypted private key PEM."
        };

        var command = new Command("decrypt",
            "Decrypt a file. The method and cipher are read from the file header.");
        command.Options.Add(inOption);
        command.Options.Add(outOption);
        command.Options.Add(passwordOption);
        command.Options.Add(keyOption);
        command.Options.Add(keyPasswordOption);

        command.SetAction((parseResult, cancellationToken) => RunDecryptAsync(
            parseResult.GetValue(inOption)!,
            parseResult.GetValue(outOption)!,
            parseResult.GetValue(passwordOption),
            parseResult.GetValue(keyOption),
            parseResult.GetValue(keyPasswordOption),
            cancellationToken));

        return command;
    }

    private async Task<int> RunKeygenAsync(KeyAlgorithm algorithm, RsaKeySize rsaKeySize,
        string publicKeyPath, string privateKeyPath, string? password, CancellationToken cancellationToken)
    {
        try
        {
            await _keyGeneration.GenerateAndSaveKeyPairAsync(algorithm, publicKeyPath, privateKeyPath,
                rsaKeySize, password, cancellationToken).ConfigureAwait(false);
            Console.WriteLine("Key pair generated:");
            Console.WriteLine($"  public:  {publicKeyPath}");
            Console.WriteLine($"  private: {privateKeyPath}");
            return ExitCodes.Success;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return ExitCodes.Error;
        }
    }

    private async Task<int> RunEncryptAsync(EncryptionType method, Cipher cipher, string inputPath,
        string outputPath, string? password, int? iterations, string? keyPath, CancellationToken cancellationToken)
    {
        // System.CommandLine cannot declaratively require an option based on another's value, so the
        // method-specific credential requirement is validated here and reported as a usage error (Error/2).
        if (IsPasswordMethod(method) && string.IsNullOrEmpty(password))
        {
            Console.Error.WriteLine($"Error: --password is required for method '{MethodToken(method)}'.");
            return ExitCodes.Error;
        }
        if (IsKeyMethod(method) && string.IsNullOrEmpty(keyPath))
        {
            Console.Error.WriteLine($"Error: --key (public key PEM) is required for method '{MethodToken(method)}'.");
            return ExitCodes.Error;
        }

        try
        {
            await _dataEncryption.EncryptFileAsync(method, cipher, inputPath, outputPath, password, iterations,
                keyPath, progress: null, cancellationToken).ConfigureAwait(false);
            Console.WriteLine($"Encrypted: {outputPath}");
            return ExitCodes.Success;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return ExitCodes.Error;
        }
    }

    private async Task<int> RunDecryptAsync(string inputPath, string outputPath, string? password,
        string? keyPath, string? keyPassword, CancellationToken cancellationToken)
    {
        // The header carries the method and cipher; Tools picks the service and requires the matching
        // credential. Exit-code contract: a genuine decryption/auth failure is 1; everything else is 2.
        try
        {
            await _dataEncryption.DecryptFileAsync(inputPath, outputPath, password, keyPath, keyPassword,
                progress: null, cancellationToken).ConfigureAwait(false);
            Console.WriteLine($"Decrypted: {outputPath}");
            return ExitCodes.Success;
        }
        catch (DataDecryptionException ex)
        {
            // Wrong password / wrong private key / tampered ciphertext (GCM auth-tag failure).
            Console.Error.WriteLine($"Decryption failed: {ex.Message}");
            return ExitCodes.DecryptionFailed;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            // Missing/unreadable file, corrupt/unsupported header, wrong credential type, or anything else.
            Console.Error.WriteLine($"Error: {ex.Message}");
            return ExitCodes.Error;
        }
    }

    private static bool IsPasswordMethod(EncryptionType method)
        => method is EncryptionType.Pbkdf2 or EncryptionType.Argon2;

    private static bool IsKeyMethod(EncryptionType method)
        => method is EncryptionType.Rsa or EncryptionType.MLKem;

    /// <summary>
    /// Maps the validated <c>--algorithm</c> token onto a <see cref="KeyAlgorithm"/>. The option is
    /// restricted to the accepted values at parse time, so the default arm is defensive only.
    /// </summary>
    private static KeyAlgorithm ParseKeyAlgorithm(string value) => value switch
    {
        RsaToken => KeyAlgorithm.Rsa,
        MlKemToken => KeyAlgorithm.MlKem,
        _ => throw new ArgumentException($"Unsupported algorithm '{value}'.", nameof(value))
    };

    /// <summary>
    /// Maps the validated <c>--method</c> token onto an <see cref="EncryptionType"/>. Restricted at parse
    /// time; the default arm is defensive only.
    /// </summary>
    private static EncryptionType ParseEncryptionType(string value) => value switch
    {
        Pbkdf2Token => EncryptionType.Pbkdf2,
        Argon2Token => EncryptionType.Argon2,
        RsaToken => EncryptionType.Rsa,
        MlKemToken => EncryptionType.MLKem,
        _ => throw new ArgumentException($"Unsupported method '{value}'.", nameof(value))
    };

    /// <summary>
    /// Maps the validated <c>--cipher</c> token onto a <see cref="Cipher"/>. Restricted at parse time; the
    /// default arm is defensive only.
    /// </summary>
    private static Cipher ParseCipher(string value) => value switch
    {
        AesCipherToken => Cipher.Aes256Gcm,
        TwofishCipherToken => Cipher.Twofish256Gcm,
        SerpentCipherToken => Cipher.Serpent256Gcm,
        CamelliaCipherToken => Cipher.Camellia256Gcm,
        _ => throw new ArgumentException($"Unsupported cipher '{value}'.", nameof(value))
    };

    /// <summary>Renders the CLI token for an <see cref="EncryptionType"/>, for user-facing error messages.</summary>
    private static string MethodToken(EncryptionType method) => method switch
    {
        EncryptionType.Pbkdf2 => Pbkdf2Token,
        EncryptionType.Argon2 => Argon2Token,
        EncryptionType.Rsa => RsaToken,
        EncryptionType.MLKem => MlKemToken,
        _ => method.ToString()
    };
}
