# FEATURE-002-PHASE01 — Tools library — DONE

## Summary
Created `src/Enigma.Cryptography.DataEncryption.Tools`, a DI-friendly, non-packable orchestration layer over the four core stream-encryption services, modeled on the `Enigma.LicenseManager.Tools` blueprint but adapted from the signing domain (RSA / ML-DSA) to the encryption domain (RSA / ML-KEM + password KDFs). It exposes:
- **`IKeyGenerationService` / `KeyGenerationService`** — generates RSA {2048/3072/4096/8192} and ML-KEM-1024 key pairs, saves them to PEM (public always plain; private optionally AES-256-CBC-encrypted), and loads public/private keys back from PEM.
- **`IDataEncryptionService` / `DataEncryptionService`** — a file→file facade: `EncryptFileAsync` (explicit method + cipher) and `DecryptFileAsync` (method + cipher read from the header), plus four granular `EncryptWith*Async` methods and a `DetectEncryptionType` header peek.
- **`DataDecryptionException`** — wraps wrong-credential / tampered-payload failures; format/usage/cancellation errors propagate unwrapped.
- **`AddDataEncryptionTools()`** — registers both services as singletons in the `Microsoft.Extensions.DependencyInjection` namespace.

The pinned Tools API contract (consumed verbatim by PHASE02/PHASE03 and FEATURE-003) is implemented exactly as specified.

## Files/modules touched
**Created (`src/Enigma.Cryptography.DataEncryption.Tools/`):**
- `Enigma.Cryptography.DataEncryption.Tools.csproj` — net8.0, LangVersion 14, Nullable enable, ImplicitUsings disable, `TreatWarningsAsErrors`, `GenerateDocumentationFile`, `IsPackable=false`; PackageReferences `Enigma.Cryptography` 4.3.0 + `Microsoft.Extensions.DependencyInjection.Abstractions` 8.0.2 (no `Ulid`); ProjectReference to the core lib.
- `KeyAlgorithm.cs` — `{ Rsa, MlKem }`.
- `RsaKeySize.cs` — `{ Rsa2048=2048, Rsa3072=3072, Rsa4096=4096, Rsa8192=8192 }` (verbatim from the blueprint).
- `IKeyGenerationService.cs` / `KeyGenerationService.cs` — keygen, PEM save, generate-and-save, and the new PEM load helpers (`LoadPublicKeyAsync` → `PemUtils.LoadKey`; `LoadPrivateKeyAsync` → `PemUtils.LoadPrivateKey`, always, per the plan).
- `IDataEncryptionService.cs` / `DataEncryptionService.cs` — facade + granular encrypt + header-driven decrypt; `DefaultPbkdf2Iterations = 600_000`.
- `DataDecryptionException.cs` — `sealed`, message + inner-exception constructors.
- `ServiceCollectionExtensions.cs` — `AddDataEncryptionTools()` in `namespace Microsoft.Extensions.DependencyInjection`.

**Created (`src/UnitTests/`):**
- `KeyGenerationServiceTests.cs` — RSA-2048 and ML-KEM-1024 keygen + PEM save/load roundtrip, plain and password-encrypted private keys; unknown-algorithm guard. (ML-KEM PEM roundtrip = the risk gate.)
- `DataEncryptionServiceTests.cs` — file roundtrips for all four methods (AES) + a non-AES cipher (PBKDF2/Serpent); wrong-password and wrong-key → `DataDecryptionException`; missing-credential → `ArgumentException`; `DetectEncryptionType` type detection + rewind + invalid-header.
- `AddDataEncryptionToolsTests.cs` — DI registration resolves both services and returns singletons.

**Modified:**
- `Enigma.Cryptography.DataEncryption.slnx` — added the Tools project to the `/src/` folder.
- `src/UnitTests/UnitTests.csproj` — ProjectReference to Tools; added `Microsoft.Extensions.DependencyInjection` 9.0.8 (concrete DI container needed for the registration test; unifies cleanly with Tools' Abstractions 8.0.2 — no downgrade).
- `docs/roadmap.md` — FEATURE-002 → IN PROGRESS; PHASE01 → IN PROGRESS → DONE.
- `docs/plan/FEATURE-002.md` — header + PHASE01 status → DONE; PHASE01 acceptance boxes checked.

## Deviations & follow-ups
- **ML-KEM PEM support (primary risk) — RESOLVED via the standard PEM path.** `PemUtils.SaveKey`/`LoadKey`/`SavePrivateKey`/`LoadPrivateKey` (BouncyCastle `PemWriter`/`PemReader` over `AsymmetricKeyParameter`) work for ML-KEM-1024, both plain and password-encrypted private keys, confirmed by passing roundtrip tests plus a full file-based ML-KEM encrypt/decrypt roundtrip. **No DER/raw fallback was needed.**
- **GCM auth-failure exception type — confirmed by decompilation.** Read `Enigma.Cryptography` 4.3.0 (`BlockCipherService.Decrypt/EncryptAsync`) with `ilspycmd`: it does not catch or rewrap, so a bad GCM tag surfaces as `Org.BouncyCastle.Crypto.InvalidCipherTextException`. `DecryptFileAsync` catches that (→ `DataDecryptionException`, "password incorrect / tampered") and `InvalidOperationException` (the RSA/ML-KEM fingerprint-mismatch signal → `DataDecryptionException`, "private key does not match"). Key loading and credential validation run *before* the `try`, so PEM/format/usage errors are never mis-wrapped.
- **`DataEncryptionService` injects `IKeyGenerationService`** to reuse its PEM load helpers (single source of the "always `LoadPrivateKey`" rule) — a clean one-directional DI dependency; both remain singletons. The four core services are still newed up internally per call, as the plan specifies.
- **`DetectEncryptionType(Stream)`** kept the plan's name and is synchronous (a 3-byte header peek + rewind); it requires a seekable stream (always a `FileStream` in the facade path). Exposed on the interface so it is testable/reusable.
- **RSA key-size coverage:** tests exercise RSA-2048 (the plan's "2048 minimum", chosen for speed). 3072/4096/8192 use the identical code path (`GenerateKeyPair((int)rsaKeySize)`) and are supported by the enum; not separately tested.
- **Encoding (BOM) — recommendation only, no action taken.** New `.cs` files are UTF-8 **without** BOM; existing repo `.cs` files are UTF-8 **with** BOM. Line endings are consistent (all LF — no CRLF issue this run). If BOM consistency is desired, normalize as a separate chore. (The FEATURE-001 doc's standing recommendation — add a root `.gitattributes` `* text=auto eol=lf` — still applies.)

## Build/test evidence
- **Build (Tools project):** `dotnet build src/Enigma.Cryptography.DataEncryption.Tools/...csproj` → `Build succeeded. 0 Warning(s), 0 Error(s)` (net8.0, `TreatWarningsAsErrors` + `GenerateDocumentationFile` — no missing-XML-doc/nullable warnings).
- **Build (whole solution):** `dotnet build Enigma.Cryptography.DataEncryption.slnx` → `Build succeeded. 0 Warning(s), 0 Error(s)` across core (netstandard2.0 + net8.0), Tools (net8.0), UnitTests (net10.0).
- **Tests:** `dotnet run --project src/UnitTests/UnitTests.csproj` (xUnit v3) → `Total: 64, Errors: 0, Failed: 0, Skipped: 0, Not Run: 0`. (45 pre-existing + 19 new.)
- **New-test coverage:** keygen+PEM roundtrip (RSA + ML-KEM, plain + encrypted private key); encrypt→decrypt file roundtrip per method + a non-AES cipher; wrong-password and wrong-key → `DataDecryptionException`; missing-credential → `ArgumentException`; header type detection; DI registration + singleton lifetimes.
