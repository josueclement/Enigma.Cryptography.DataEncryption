# Release Notes

## v1.3.0

### Dependencies

- `Enigma.Cryptography` upgraded **4.3.0 → 5.0.0** (a breaking release of the underlying crypto library). The only API change reaching this library was the ML-KEM factory rename `CreateKem1024()` → `CreateKem1024Service()`; the PBKDF2 and Argon2 key-derivation call sites stayed source-compatible (the new `Argon2Variant` / `Argon2Version` / `Pbkdf2Prf` parameters are optional).
- Transitive `BouncyCastle.Cryptography` is **unchanged: 2.6.2 → 2.6.2**. The public API that exposes BouncyCastle's `AsymmetricKeyParameter` (RSA service) is unaffected — no consumer-breaking movement.
- The version-coupled Avalonia desktop ecosystem (`Avalonia.*`, `Carbon.Avalonia.Desktop`, `PhosphorIconsAvalonia`, `CommunityToolkit.Mvvm`) was **deliberately held** at its current versions. It moves as a unit in a future release and is not part of this library package.

### Compatibility

- Target frameworks: **`netstandard2.0;net8.0` → `netstandard2.0;net8.0;net10.0`**. `net10.0` was added; **no framework was dropped** — existing `netstandard2.0` and `net8.0` consumers are unaffected.
- **Data encrypted by earlier versions of this library still decrypts.** The Argon2id defaults (variant Argon2id, version 19) and the PBKDF2 default PRF are unchanged in 5.0.0. Because the encrypted header does not persist these KDF parameters (they are re-derived from the library defaults on decrypt), a changed default would have silently broken old files — this was the critical risk of the upgrade. It is guarded by golden-vector tests that decrypt real pre-upgrade (4.3.0) ciphertexts — Argon2 and PBKDF2, ASCII and non-ASCII passwords — under 5.0.0.

### Compatibility warning — PBKDF2, non-ASCII password, pre-5.0.0 .NET Framework / netstandard2.0 producer

Cross-version decryption is **verified on .NET**: the golden-vector tests run on the `net8.0` / `net10.0` assembly and confirm that data produced by 4.3.0 decrypts correctly under 5.0.0.

One narrow path is **documented but not exercised** in this release's test environment: data that was encrypted with **PBKDF2** using a **non-ASCII password** by a **pre-5.0.0 build running on the `netstandard2.0` / .NET Framework target**. The UTF-8 handling of the password on that legacy runtime path was not re-verified here. If you have such data, verify a decrypt round-trip before relying on it.

### Desktop application

- First packaged, installable release of the **Enigma Data Encryption** desktop app (Avalonia), versioned and shipped **together with the library** at 1.3.0 under one bare-SemVer tag.
- Ships with a real embedded application icon (accent badge + Phosphor lock glyph) and a WixSharp MSI installer profile (`msiProfiles/EnigmaDataEncryption.msiprofile.1.3.0.json`, `PerMachine`, `High` compression).
- The build output assembly/executable is now **`EnigmaDataEncryption.exe`**; the NLog log file follows as `EnigmaDataEncryption.log` (via `${processname}`).
- The MSI is **framework-dependent** — the target machine needs the **.NET 10 Desktop Runtime** installed.

## v1.2.0

### Security Improvements

- Key material is now guaranteed to be cleared via try/finally blocks in all encryption services
- Constant-time comparison used for fingerprint matching in RSA and ML-KEM services (prevents timing attacks)
- Cipher byte validated against `Enum.IsDefined` during header parsing to reject unknown values
- Safe cast patterns (`is not`) used for key type validation in RSA and ML-KEM services

### Code Quality

- New shared `CryptoHelpers` class consolidates duplicated factory instances, cipher validation, fingerprint computation, and constant-time comparison
- Input validation (guard clauses) added to all public `EncryptAsync`/`DecryptAsync` methods
- Removed unused `Encrypt` helper from `RsaDataEncryptionServiceTests`

### Testing

- Added Serpent-256-GCM and Camellia-256-GCM round-trip tests for RSA and ML-KEM services
- Added empty-data round-trip tests for RSA and ML-KEM services
- Added negative/boundary tests: null arguments, invalid cipher, truncated ciphertext, pre-cancelled tokens
- Test project updated to target net10.0

### Documentation

- Updated CLAUDE.md: removed ConsoleApp1 references, added test command, corrected target frameworks and version field
- Updated LICENSE.md copyright year to 2026
