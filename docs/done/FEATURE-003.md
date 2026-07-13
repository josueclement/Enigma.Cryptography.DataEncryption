# FEATURE-003 — CLI app (`enigma-encrypt`) — DONE

## Summary
Added `Enigma.Cryptography.DataEncryption.Cli` (assembly `enigma-encrypt`, `net10.0`, `Exe`), a cross-platform command-line front end for key generation, encryption, and decryption. It is a thin [System.CommandLine](https://learn.microsoft.com/dotnet/standard/commandline/) adapter over the `Enigma.Cryptography.DataEncryption.Tools` layer (FEATURE-002 PHASE01): it parses arguments, prints console output, and maps outcomes to script-friendly exit codes. All cryptographic, PEM, and file orchestration stays in Tools; the CLI references the core library only for the `Cipher` / `EncryptionType` enums used by `--cipher` / `--method`. Built to mirror the `Enigma.LicenseManager.Cli` blueprint idioms.

## Files / modules touched
**Created**
- `src/Enigma.Cryptography.DataEncryption.Cli/Enigma.Cryptography.DataEncryption.Cli.csproj` — `net10.0`, `Exe`, `AssemblyName=enigma-encrypt`, `RootNamespace=Enigma.Cryptography.DataEncryption.Cli`, `LangVersion 14`, `Nullable enable`, `ImplicitUsings disable`, `TreatWarningsAsErrors=true`, `IsPackable=false`; `System.CommandLine 2.0.9` + `Microsoft.Extensions.Hosting 10.0.9`; project references to core + Tools.
- `src/Enigma.Cryptography.DataEncryption.Cli/Program.cs` — `internal static Program`, `Main` returns `Task<int>`; `Host.CreateApplicationBuilder` + `AddDataEncryptionTools()` for DI only (no long-running host); resolves `IKeyGenerationService` / `IDataEncryptionService` and invokes the root command.
- `src/Enigma.Cryptography.DataEncryption.Cli/ExitCodes.cs` — `internal static`; `Success=0`, `DecryptionFailed=1`, `Error=2`.
- `src/Enigma.Cryptography.DataEncryption.Cli/CliApplication.cs` — `public sealed`; builds the `keygen` / `encrypt` / `decrypt` command tree; `AcceptOnlyFromAmong` on `--algorithm`/`--method`/`--cipher`/`--rsa-size`; hand-rolled method-specific credential validation on `encrypt`; per-handler exit-code mapping; `private static` token→enum switch helpers with defensive default arms.

**Modified**
- `Enigma.Cryptography.DataEncryption.slnx` — added the CLI project under the `/src/` folder.
- `README.md` — new top-level "Command line (`enigma-encrypt`)" section: per-command option tables, exit-code table, a `keygen → encrypt → decrypt` example, and per-RID self-contained `dotnet publish` commands (win-x64 / linux-x64 / osx-arm64).

## Deviations & follow-ups
- **No deviations from the plan.** Implemented exactly as specified; the pinned Tools signatures (`GenerateAndSaveKeyPairAsync` / `EncryptFileAsync` / `DecryptFileAsync`) and `DataDecryptionException` were consumed verbatim.
- **ML-KEM path fully exercised (not just documented).** PHASE01 resolved ML-KEM PEM support via the standard PEM path, so the key-method roundtrip was verified end-to-end for **both** RSA-3072 (the plan's primary) and ML-KEM-1024 (bonus). No DER/raw fallback was needed.
- **Argon2 tuning:** v1 uses Tools defaults (10/4/16); `--iterations` applies to PBKDF2 only and is silently ignored for Argon2 (confirmed in `DataEncryptionService.EncryptFileAsync`). Extra Argon2 flags (parallelism/memory) can be added later if wanted.
- **`encrypt` credential validation is hand-rolled** in the handler (System.CommandLine can't declaratively require an option based on another's value): missing `--password` for pbkdf2/argon2 or missing `--key` for rsa/ml-kem prints a clear usage error and returns `Error(2)`. `decrypt` defers to Tools (passes whatever was supplied; Tools' `ArgumentException` → `Error(2)`).
- **Line endings:** all touched/created files are LF, consistent with the existing tree; no `.gitattributes` present and no CRLF churn observed — no action taken (recommendation-only per workflow).
- Follow-up (out of scope, not acted on): shell completion scripts, an optional stderr progress reporter, and CI/packaging were explicitly out of scope.

## Build / test evidence
- **Build (0 warnings):** `dotnet build src/Enigma.Cryptography.DataEncryption.Cli/...csproj` → *Build succeeded. 0 Warning(s), 0 Error(s)* (with `TreatWarningsAsErrors=true`). Full solution `dotnet build Enigma.Cryptography.DataEncryption.slnx` → *Build succeeded. 0 Warning(s), 0 Error(s)* (all 5 projects incl. the new CLI).
- **Existing test suite:** `dotnet run --project src/UnitTests/UnitTests.csproj` (xUnit v3) → **Total: 64, Failed: 0, Skipped: 0**.
- **End-to-end (compiled `enigma-encrypt` binary), 30/30 assertions passed:**
  - `--help` for root + `keygen`/`encrypt`/`decrypt` render (exit 0); documented options present.
  - Invalid `--algorithm`/`--method`/`--cipher`/`--rsa-size` tokens rejected (non-zero) via `AcceptOnlyFromAmong`.
  - **PBKDF2** roundtrip (`encrypt` → `decrypt`) byte-identical, both exit `0`.
  - **RSA-3072** roundtrip (`keygen` → `encrypt` → `decrypt`) byte-identical, all exit `0`.
  - **ML-KEM-1024** roundtrip byte-identical, all exit `0` (bonus).
  - Exit code **1**: wrong password, wrong private key, byte-tampered ciphertext.
  - Exit code **2**: missing input file, corrupt/unsupported header, missing `--password` (pbkdf2), missing `--key` (rsa).
- **Publish verified:** `dotnet publish ... -r linux-x64 --self-contained` produced a runnable native `enigma-encrypt`; `--version` → `1.0.0`, exit `0`.
