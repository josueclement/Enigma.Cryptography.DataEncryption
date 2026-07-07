# FEATURE-003 — CLI app

**Status:** TODO  
**Type:** FEATURE  
**Branch (created at /build time, from current HEAD):** `feature/feature-003-cli-app`

## Objective
Add a cross-platform command-line front end, `Enigma.Cryptography.DataEncryption.Cli` (assembly `enigma-encrypt`), that exposes key generation, encryption, and decryption from the shell. It is a thin System.CommandLine adapter over the `Enigma.Cryptography.DataEncryption.Tools` library (FEATURE-002 PHASE01): the CLI parses arguments, prints output, and maps results to script-friendly exit codes, while all crypto and file orchestration stays in Tools. It mirrors the blueprint CLI in `/home/jo/Dev/JCL/Enigma.LicenseManager/src/Enigma.LicenseManager.Cli`.

## Scope
**In scope:**
- New project `src/Enigma.Cryptography.DataEncryption.Cli` (`net10.0`, `Exe`, `AssemblyName=enigma-encrypt`, `RootNamespace=Enigma.Cryptography.DataEncryption.Cli`, `IsPackable=false`).
- `Program.cs` (IHost + DI bootstrap via `AddDataEncryptionTools`), `CliApplication.cs` (command tree), `ExitCodes.cs`.
- Three subcommands: `keygen`, `encrypt`, `decrypt` with the option sets below.
- Exit-code contract: `0` success, `1` decryption/auth failure, `2` general error.
- Add the new project to `Enigma.Cryptography.DataEncryption.slnx` under the `/src/` folder.
- README section documenting CLI usage and per-RID `dotnet publish` (win-x64 / linux-x64 / osx-arm64).

**Out of scope:**
- Any cryptographic or PEM logic (lives entirely in Tools / core lib).
- Interactive prompts, shell completion scripts, CI, packaging/installers, self-contained single-file publish profiles (document the commands only).
- New encryption methods, ciphers, or header versions.
- Changes to the Desktop app or the four core services.

## Design / Approach

### Prerequisites (hard dependencies)
- **FEATURE-001** merged: `src/` layout, `.slnx`, main lib on `LangVersion 14` / `Enigma.Cryptography 4.3.0`, fixed pack paths.
- **FEATURE-002 PHASE01** merged: `Enigma.Cryptography.DataEncryption.Tools` with `AddDataEncryptionTools()` (namespace `Microsoft.Extensions.DependencyInjection`), `IKeyGenerationService`, `IDataEncryptionService` (the pinned facade `EncryptFileAsync`/`DecryptFileAsync` and `GenerateAndSaveKeyPairAsync`), `DataDecryptionException`, `DefaultPbkdf2Iterations`, and enums `KeyAlgorithm { Rsa, MlKem }`, `RsaKeySize`. The CLI is thin over these and does not touch the four core services directly. It **references the core lib** for the `Cipher` / `EncryptionType` enums used by `--cipher` / `--method`.

### Project file — `src/Enigma.Cryptography.DataEncryption.Cli/Enigma.Cryptography.DataEncryption.Cli.csproj`
Mirror the blueprint csproj (`/home/jo/Dev/JCL/Enigma.LicenseManager/src/Enigma.LicenseManager.Cli/Enigma.LicenseManager.Cli.csproj`):
```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <LangVersion>14</LangVersion>
    <Nullable>enable</Nullable>
    <ImplicitUsings>disable</ImplicitUsings>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <RootNamespace>Enigma.Cryptography.DataEncryption.Cli</RootNamespace>
    <AssemblyName>enigma-encrypt</AssemblyName>
    <Version>1.0.0</Version>
    <Authors>Josué Clément</Authors>
    <Copyright>Copyright © 2026 Josué Clément</Copyright>
    <IsPackable>false</IsPackable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="System.CommandLine" Version="2.0.9" />
    <PackageReference Include="Microsoft.Extensions.Hosting" Version="10.0.9" />
  </ItemGroup>
  <ItemGroup>
    <ProjectReference Include="..\Enigma.Cryptography.DataEncryption\Enigma.Cryptography.DataEncryption.csproj" />
    <ProjectReference Include="..\Enigma.Cryptography.DataEncryption.Tools\Enigma.Cryptography.DataEncryption.Tools.csproj" />
  </ItemGroup>
</Project>
```
Notes: the core reference is needed for the `Cipher` enum (`Enigma.Cryptography.DataEncryption/Cipher.cs`) and `EncryptionType` used by `--cipher`/`--method` (matches the blueprint referencing both core and Tools). `TreatWarningsAsErrors=true` makes "build 0 warnings" a build gate.

### `Program.cs` (internal static, `Main` returns `Task<int>`)
Mirror blueprint `Program.cs`:
```csharp
using System.CommandLine;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Enigma.Cryptography.DataEncryption.Tools; // service interfaces

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        var builder = Host.CreateApplicationBuilder(args);
        builder.Services.AddDataEncryptionTools();
        using var host = builder.Build();

        var app = new CliApplication(
            host.Services.GetRequiredService<IKeyGenerationService>(),
            host.Services.GetRequiredService<IDataEncryptionService>());

        return await app.BuildRootCommand().Parse(args).InvokeAsync().ConfigureAwait(false);
    }
}
```
`Host.CreateApplicationBuilder` (not a web host) is used purely for DI; no long-running host is started. `System.CommandLine` supplies `--help`/`--version` automatically.

### `ExitCodes.cs` (internal static)
```csharp
public const int Success = 0;          // operation succeeded
public const int DecryptionFailed = 1; // wrong key / wrong password / tampered ciphertext (auth/tag failure)
public const int Error = 2;            // usage error, missing file, bad header, unexpected failure
```
(Blueprint names the code-1 constant `LicenseInvalid`; renamed to `DecryptionFailed` for this domain.)

### `CliApplication.cs` — command tree (System.CommandLine 2.0.9 style)
`public sealed class CliApplication`, ctor takes `IKeyGenerationService` + `IDataEncryptionService` (null-guarded like the blueprint). `BuildRootCommand()` returns a `RootCommand("Enigma data encryption — generate keys, encrypt and decrypt files.")` with three subcommands added via `root.Subcommands.Add(...)`. Use the exact blueprint idioms: `new Option<T>("--name", "-a") { Description = ..., Required = ..., DefaultValueFactory = _ => ... }`, `option.AcceptOnlyFromAmong(...)`, `command.Options.Add(option)`, `command.SetAction((parseResult, cancellationToken) => RunXAsync(parseResult.GetValue(option)!, ..., cancellationToken))`. Map validated string tokens to Tools/core enums with `private static` switch helpers (defensive default arm throwing `ArgumentException`), exactly like blueprint `ParseAlgorithm`.

Constants for accepted tokens: `rsa`, `ml-kem`, `pbkdf2`, `argon2`, `aes`, `twofish`, `serpent`, `camellia`.

**`keygen` — "Generate an RSA or ML-KEM key pair and save it as PEM."**
| Option | Type | Required | Notes |
|---|---|---|---|
| `--algorithm` / `-a` | string | yes | `AcceptOnlyFromAmong("rsa","ml-kem")` → `KeyAlgorithm` |
| `--rsa-size` | int | no | default `3072`; `AcceptOnlyFromAmong("2048","3072","4096","8192")` → `RsaKeySize`; ignored for ml-kem |
| `--public` | string | yes | output path for public key (PEM, unencrypted) |
| `--private` | string | yes | output path for private key (PEM) |
| `--password` | string? | no | when set, private key encrypted AES-256-CBC via Tools |

Handler → `_keyGeneration.GenerateAndSaveKeyPairAsync(algorithm, publicPath, privatePath, rsaSize, password, ct)` (pinned Tools signature). Print the two output paths on success.

**`encrypt` — "Encrypt a file."**
| Option | Type | Required | Notes |
|---|---|---|---|
| `--method` | string | yes | `AcceptOnlyFromAmong("pbkdf2","argon2","rsa","ml-kem")` → `EncryptionType` |
| `--cipher` | string | no | default `aes`; `AcceptOnlyFromAmong("aes","twofish","serpent","camellia")` → `Cipher` (`Aes256Gcm`/`Twofish256Gcm`/`Serpent256Gcm`/`Camellia256Gcm`) |
| `--in` | string | yes | input file path |
| `--out` | string | yes | output file path |
| `--password` | string? | no | required for `pbkdf2`/`argon2` (validated in handler) |
| `--iterations` | int? | no | **PBKDF2 only** — iteration count; if omitted, Tools uses `DefaultPbkdf2Iterations`. Ignored for `argon2` (which uses Tools defaults 10/4/16); document this. |
| `--key` | string? | no | public key PEM path; required for `rsa`/`ml-kem` (validated in handler) |

Method-specific required options cannot be enforced declaratively by System.CommandLine, so the handler validates: password methods need `--password` (else print usage error → `Error`); key methods need `--key` (else `Error`). Handler calls the pinned facade `_dataEncryption.EncryptFileAsync(method, cipher, inPath, outPath, password, iterations, publicKeyPemPath, progress, ct)` — Tools loads the public key and applies defaults. Progress may be ignored for v1 (or wired to a simple `IProgress<int>` writing percent to stderr — optional).

**`decrypt` — "Decrypt a file. Method and cipher are read from the file header."**
| Option | Type | Required | Notes |
|---|---|---|---|
| `--in` | string | yes | input file path |
| `--out` | string | yes | output file path |
| `--password` | string? | no | for password-based files (PBKDF2/Argon2) |
| `--key` | string? | no | private key PEM path (RSA/ML-KEM) |
| `--key-password` | string? | no | password for an encrypted private key PEM |

No `--method`/`--cipher`: the header carries the `EncryptionType` byte and cipher byte. The pinned facade `_dataEncryption.DecryptFileAsync(inPath, outPath, password, privateKeyPemPath, keyPassword, progress, ct)` peeks the header type byte, dispatches to the correct service, and requires the matching credential. CLI passes whatever was supplied; Tools decides. If Tools throws `ArgumentException` (required credential missing / wrong credential type for the detected method), that is a usage error → `Error`.

### Exit-code mapping (the load-bearing contract)
Each handler is a `private async Task<int> RunXAsync(...)` returning an `ExitCodes` value:
- **`DecryptionFailed` (1):** catch `DataDecryptionException` (Tools wraps GCM auth-tag failure and RSA/ML-KEM fingerprint mismatch into this single type — see FEATURE-002 PHASE01). The CLI does **not** reference BouncyCastle types.
- **`Error` (2):** usage/validation errors, missing/unreadable files, corrupt/unsupported header (`InvalidDataException`), `ArgumentException`, and any other unexpected exception.
- **`OperationCanceledException`** is rethrown / not mapped to an error (matches blueprint `catch (... when ex is not OperationCanceledException)`).

Catch order per decrypt handler: `catch (DataDecryptionException) → DecryptionFailed(1)` → `catch (OperationCanceledException) → rethrow` → `catch (Exception) → Error(2)`.

### Solution + docs
- Add the project to `Enigma.Cryptography.DataEncryption.slnx` inside the `<Folder Name="/src/">` group (created in FEATURE-001).
- README: add a "Command line (enigma-encrypt)" section with a `keygen → encrypt → decrypt` example and per-RID `dotnet publish -c Release -r <rid> --self-contained` for `win-x64`, `linux-x64`, `osx-arm64`.

### Cross-platform
Portable code only: file paths from arguments, `Console`/`Console.Error`, no Windows-only APIs. No hard-coded `~/.config`; the CLI is stateless (no config file) — all paths come from options.

## Acceptance criteria
- [ ] `src/Enigma.Cryptography.DataEncryption.Cli` project exists with the csproj settings above (`net10.0`, `Exe`, `AssemblyName=enigma-encrypt`, `RootNamespace=Enigma.Cryptography.DataEncryption.Cli`, `IsPackable=false`, `System.CommandLine 2.0.9`, `Microsoft.Extensions.Hosting 10.0.9`) and is added to the `.slnx` under `/src/`.
- [ ] Solution builds with **0 warnings** (`TreatWarningsAsErrors=true`); `dotnet build src/Enigma.Cryptography.DataEncryption.Cli/Enigma.Cryptography.DataEncryption.Cli.csproj` succeeds.
- [ ] All existing tests still pass via `dotnet run --project src/UnitTests/UnitTests.csproj` (xUnit v3, not `dotnet test`).
- [ ] `enigma-encrypt --help`, `keygen --help`, `encrypt --help`, `decrypt --help` render the documented option sets; `keygen`/`encrypt` reject invalid `--algorithm`/`--method`/`--cipher`/`--rsa-size` tokens via `AcceptOnlyFromAmong`.
- [ ] End-to-end from the shell (built `enigma-encrypt` binary): a **password method** roundtrip — `encrypt --method pbkdf2 --in <plain> --out <enc> --password <pw>` then `decrypt --in <enc> --out <dec> --password <pw>` — produces `<dec>` byte-identical to `<plain>` and both commands exit `0`.
- [ ] End-to-end from the shell for a **key method** — `keygen --algorithm rsa --rsa-size 3072 --public pub.pem --private priv.pem` (exit `0`), then `encrypt --method rsa --key pub.pem --in <plain> --out <enc>` and `decrypt --key priv.pem --in <enc> --out <dec>` — roundtrips byte-identically, both exit `0`. (ML-KEM if PEM support confirmed in PHASE01; otherwise document the fallback.)
- [ ] Exit codes verified: success `0`; wrong password / wrong private key / a byte-corrupted ciphertext on `decrypt` returns `1` (via `DataDecryptionException`); a missing input file or an unsupported/corrupt header returns `2`; missing method-specific credential (`--password` for pbkdf2/argon2, `--key` for rsa/ml-kem) returns `2`.
- [ ] CLI contains no cryptographic or PEM logic — only parsing, console output, and exit-code mapping over Tools (`IKeyGenerationService` / `IDataEncryptionService`).
- [ ] README documents `enigma-encrypt` usage and per-RID `dotnet publish` for win-x64 / linux-x64 / osx-arm64.
- [ ] `docs/roadmap.md` FEATURE-003 row set to `DONE` and completion doc `docs/done/FEATURE-003.md` written.

## Risks / open items
- **Hard dependency ordering.** FEATURE-001 and FEATURE-002 PHASE01 must land first; the exact Tools method signatures used by handlers (`GenerateAndSaveKeyPairAsync` / `EncryptFileAsync` / `DecryptFileAsync`) and `DataDecryptionException` are pinned in FEATURE-002 and consumed verbatim here.
- **ML-KEM PEM.** `keygen`/`decrypt` for ML-KEM depend on `PemUtils` supporting ML-KEM keys; if PHASE01 falls back to DER/raw, the key-method acceptance test uses RSA and the ML-KEM path follows the fallback — flag in the completion doc.
- **Conditional required options.** System.CommandLine can't declaratively require an option based on another's value; method-specific validation is hand-rolled in handlers and returns `Error(2)`. Keep messages clear so scripts can diagnose misuse.
- **Argon2 parameters.** Spec lists only generic `--password`/`--iterations`/`--key`; Argon2 also has parallelism/memory. v1 uses Tools defaults for Argon2 tuning (no CLI flags) and `--iterations` applies to PBKDF2 only. Note if extra Argon2 flags are wanted later.
