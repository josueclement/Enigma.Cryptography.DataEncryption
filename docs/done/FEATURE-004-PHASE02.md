# FEATURE-004 PHASE02 — Upgrade Enigma.Cryptography 4.3.0 → 5.0.0 — DONE

## Summary
Bumped the core `Enigma.Cryptography` dependency **4.3.0 → 5.0.0** (centrally, via CPM) and adapted the only hard compile break it introduces for this codebase: the ML-KEM `MLKemServiceFactory.CreateKem1024()` → `CreateKem1024Service()` rename, applied at all **12** call sites. The Argon2 (6-arg) and PBKDF2 (4-arg) `GenerateKey` calls stayed source-compatible (the new `Argon2Variant`/`Argon2Version`/`Pbkdf2Prf` parameters are optional), so no KDF call-site changes were needed.

The single highest risk of this upgrade is a **silent backward-compat break**: the encrypted header does not persist the Argon2 variant/version or the PBKDF2 PRF — they are re-derived from the crypto library's defaults on decrypt. If any of those defaults changed in 5.0.0, files produced by 4.3.0 would silently fail to decrypt. To guard this, real 4.3.0-produced ciphertexts were **frozen** (while the solution still referenced 4.3.0) and are now decrypted under 5.0.0 by new golden-vector tests.

**Version gate result: not triggered.** All golden vectors decrypt correctly under 5.0.0, and the transitive BouncyCastle version is unchanged (2.6.2 → 2.6.2). The upgrade is backward-compatible; the release stays on **1.3.0** (no escalation to 2.0.0).

## Files / modules touched
**Created**
- `src/UnitTests/GoldenVectorTests.cs` — cross-version backward-compat guard. Embeds 4 real 4.3.0 ciphertexts (base64) for a known plaintext:
  - `Argon2_Ascii_4_3_0_Blob_DecryptsToOriginal`, `Argon2_NonAscii_4_3_0_Blob_DecryptsToOriginal`
  - `Pbkdf2_Ascii_4_3_0_Blob_DecryptsToOriginal`, `Pbkdf2_NonAscii_4_3_0_Blob_DecryptsToOriginal`
  - `Smoke_Argon2_SameVersion_RoundTrip`, `Smoke_Pbkdf2_SameVersion_RoundTrip` — same-version round-trips, explicitly **not** cross-version regression tests.
  - The non-ASCII password (`Ĉafé-Pëtïtpierré-🔐-Ключ`) mixes Latin diacritics, an emoji, and Cyrillic to exercise multi-byte UTF-8 password handling.

**Modified**
- `Directory.Packages.props` — `Enigma.Cryptography` `PackageVersion` 4.3.0 → 5.0.0 (comment updated).
- `src/Enigma.Cryptography.DataEncryption/MLKemDataEncryptionService.cs` — 2 sites (`:122` encrypt, `:247` decrypt): `CreateKem1024()` → `CreateKem1024Service()`.
- `src/Enigma.Cryptography.DataEncryption.Tools/KeyGenerationService.cs` — 1 site (`:32`, key-pair generation).
- `src/UnitTests/MLKemDataEncryptionServiceTests.cs` — 9 sites.
- `docs/roadmap.md`, `docs/plan/FEATURE-004.md` — PHASE02 → DONE; plan header → `IN PROGRESS (PHASE03)`; PHASE02 acceptance criteria checked with evidence.

**Temporary (created then deleted, not committed)**
- `src/UnitTests/_GoldenVectorGenerator.cs` — throwaway `[Fact]` run once on the 4.3.0 build to emit the frozen ciphertexts, then removed. Its output is baked into `GoldenVectorTests.cs`.

## KDF-default findings & BouncyCastle delta (for RELEASENOTES — PHASE03)
- **Argon2:** defaults (`Argon2Variant.Argon2id`, `Argon2Version` = 19 / 0x13) are **unchanged** 4.3.0 → 5.0.0 — proven empirically: the frozen 4.3.0 Argon2 blobs decrypt under 5.0.0. Neither value is persisted in the header.
- **PBKDF2:** default `Pbkdf2Prf` is **unchanged** — the frozen 4.3.0 PBKDF2 blobs (ASCII **and** non-ASCII password) decrypt under 5.0.0.
- **BouncyCastle:** `BouncyCastle.Cryptography` transitive version is **2.6.2 → 2.6.2 (no change)**. The public API exposing BC `AsymmetricKeyParameter` is unaffected; no consumer-breaking BC movement.

## Deviations & follow-ups
- **No deviations from the plan.** The one hard break (KEM rename) was the only code change; Argon2/PBKDF2 were rebuild-only as predicted.
- **Framework-path caveat (flag for PHASE03 release-notes wording):** the golden vectors were generated and verified on the **net10.0 test host**, which loads the library's **net8.0** assembly. The `netstandard2.0` / .NET Framework code path was **not** exercised in this environment. The plan's PBKDF2 non-ASCII-password concern is specifically about a producer running the pre-5.0.0 `netstandard2.0` build; that exact cross-framework scenario is unverified here. PHASE03 must word the compatibility note to reflect that same-framework (.NET) cross-version decrypt is verified, while the netstandard2.0-producer path is documented-but-untested.
- **`CreateKem512`/`CreateKem768`** remain unused in this codebase; only the 1024 factory is renamed.
- **Line endings (recommendation only, no action taken):** the working tree arrived with repo-wide CRLF↔LF churn (61 files, `6536 insertions / 6536 deletions`, zero content delta under `git diff --ignore-cr-at-eol` — worktree CRLF vs HEAD LF). With the customer's explicit go-ahead the churn was discarded (`git restore .`) to cut a clean PHASE02 branch; no line-ending normalization was performed. **Recommendation (unchanged from PHASE01):** add a `.gitattributes` rule (`* text=auto eol=lf`) + `git add --renormalize .` in a dedicated commit owned by the customer.

## Build / test evidence
- **Baseline (before any change, on 4.3.0):** `dotnet build Enigma.Cryptography.DataEncryption.slnx -c Debug` → *0 Warning(s), 0 Error(s)*; test suite → **64 pass**; transitive `BouncyCastle.Cryptography 2.6.2`.
- **Golden constants validated on 4.3.0:** with the new tests added (generator removed), the suite ran **70 pass** on 4.3.0 — confirming the embedded blobs/passwords are transcribed correctly, so any post-bump failure would be pure 5.0.0 drift.
- **After bump to 5.0.0:** `dotnet build Enigma.Cryptography.DataEncryption.slnx -c Debug` restored 5.0.0 for all 5 projects → *Build succeeded. 0 Warning(s), 0 Error(s)* (confirms the KEM rename compiles and Argon2/PBKDF2 arg-lists stay source-compatible).
- **Test suite on 5.0.0:** `dotnet run --project src/UnitTests/UnitTests.csproj` (xUnit v3) → **Total: 70, Errors: 0, Failed: 0, Skipped: 0** (64 prior + 4 golden + 2 smoke). All 4 cross-version golden vectors pass ⇒ KDF defaults unchanged.
- **BouncyCastle delta:** `dotnet list … package --include-transitive` under 5.0.0 → `BouncyCastle.Cryptography 2.6.2` (identical to 4.3.0).
- **Rename completeness:** `grep` confirms **0** remaining bare `CreateKem1024()` and exactly **12** `CreateKem1024Service()` call sites.
