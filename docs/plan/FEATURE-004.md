# FEATURE-004 — Upgrade Enigma.Cryptography 5.0.0, modernize solution config, release library + Desktop app (v1.3.0)

**Status:** DONE (all 4 phases complete)
**Type:** FEATURE (4 phases)
**Branches (created at /build time, from current HEAD):** `feature/feature-004-phase01-solution-config`, `feature/feature-004-phase02-enigma-5-upgrade`, `feature/feature-004-phase03-library-release`, `feature/feature-004-phase04-desktop-release`

## Objective

Three coordinated deliverables under one work item:
1. Upgrade the `Enigma.Cryptography` NuGet dependency **4.3.0 → 5.0.0** (breaking release) and fix everything it affects in the library, the Tools layer, the CLI, and the Avalonia Desktop app.
2. Release the library `Enigma.Cryptography.DataEncryption` at **1.3.0** on NuGet with house best practices applied (shared MSBuild props, Central Package Management, `.editorconfig`, TFM refresh, package metadata, release docs).
3. Release the Avalonia Desktop app at **1.3.0** — a real embedded icon (there is none today) and a WixSharp MSI profile.

Library and Desktop app are versioned and shipped **together** at 1.3.0 under one bare-SemVer tag. This plan was hardened by a 5-critic adversarial review against the actual code before approval.

## Scope

**In scope:**
- `Enigma.Cryptography` 4.3.0 → 5.0.0 across all projects; the `CreateKem1024()` → `CreateKem1024Service()` rename; KDF-default + backward-compat verification with golden-vector tests.
- Solution-root config: `Directory.Build.props`, `Directory.Packages.props` (CPM), `.editorconfig` (full house style, generated code exempt); solution-wide `TreatWarningsAsErrors` + `EnforceCodeStyleInBuild`.
- Library release: TFMs → `netstandard2.0;net8.0;net10.0`, `<Version>1.3.0`, `<PackageReleaseNotes>`, `GeneratePackageOnBuild` off, README badges + callout + TFM line, `RELEASENOTES.md` section, `docs/RELEASE.md`, printed pack/tag/push runbook.
- Desktop release: multi-res `.ico` + `<ApplicationIcon>`, `<AssemblyName>EnigmaDataEncryption</AssemblyName>`, `<Version>1.3.0`, `<Company>`, MSI JSON profile under `msiProfiles/`, README Desktop section, RELEASENOTES app note.

**Out of scope:**
- Releasing the CLI (`enigma-encrypt`): it is upgraded + CPM-migrated and must keep building/passing, but **no version bump, no release, no tag** (stays 1.0.0).
- Building the actual `.msi` (WixSharp invocation) — the JSON profile only.
- New ciphers, header versions, or crypto behavior changes.
- The Downloads README badge and `global.json` (explicitly excluded by the customer).
- The untracked repo-root `CODE-REVIEW.md` (not registered; flagged as a follow-up only).

## Design / Approach — verified facts feeding the plan

- **Current state:** library `Enigma.Cryptography.DataEncryption` 1.2.0 (`netstandard2.0;net8.0`, packable, `GeneratePackageOnBuild=true`, no `PackageReleaseNotes`); Tools (`net8.0`, not packable); Desktop (`net10.0`, **no `<Version>`**, no `<ApplicationIcon>`, no `.ico` anywhere); CLI `enigma-encrypt` 1.0.0 (`net10.0`); UnitTests (`net10.0`, xUnit v3, 64 tests). `Enigma.Cryptography` 4.3.0 pinned inline in 4 csproj. No `Directory.Build.props`, `Directory.Packages.props`, `.editorconfig`, `docs/RELEASE.md`. Tags bare SemVer (→1.2.0), default branch `main`, work on `develop`.
- **5.0.0 breaking changes (web-verified from the maintainer's RELEASENOTES; treat build as the real proof gate):** the only hard compile break hitting this code is ML-KEM `CreateKem1024()` → `CreateKem1024Service()`. Argon2 `GenerateKey` int params become `Argon2Variant`/`Argon2Version` enums, and PBKDF2 gains an optional `Pbkdf2Prf` — both source-compatible for the arg lists this code uses (Argon2 6-arg, PBKDF2 4-arg), so rebuild-only **iff** the changed params remain optional. Sealed types, removed sync `WriteByte`/`ReadByte` extensions, and new GCM tag-size validation do **not** bite this codebase (no subclassing; async-only extensions; 2-arg `CreateGcmParameters` everywhere). 5.0.0 also adds a `net10.0` target.
- **`CreateKem1024()` call sites (12):** `MLKemDataEncryptionService.cs:122,247`; `KeyGenerationService.cs:32`; `MLKemDataEncryptionServiceTests.cs:21,40,59,78,97,117,135,154,177`. `CreateKem512/768` unused.
- **Backward-compat risk:** the encrypted header does **not** persist the Argon2 variant/version or the PBKDF2 PRF (`Argon2DataEncryptionService.cs` WriteHeaderAsync ~:34-72; `Pbkdf2DataEncryptionService.cs` similarly) — they are re-derived from library defaults on decrypt (`DecryptV1Async` ~:238). If 5.0.0's defaults differ from 4.3.0's (Argon2id / version 19 / PBKDF2 PRF), **old files silently fail to decrypt** even though same-version round-trips pass. This is the single highest risk and is what the golden vectors guard.
- **CPM:** no package id is declared at two different versions today. The mixed `Microsoft.Extensions.*` majors (DI 9.0.8 / DI.Abstractions 8.0.2 / Hosting 10.0.9) are **distinct ids** and coexist under CPM; leave `CentralPackageTransitivePinningEnabled` OFF (turning it on forces an NU1605 downgrade on DI.Abstractions under Hosting 10.x). `AvaloniaUI.DiagnosticsSupport` (2.2.3) stays on its own version line, not grouped with the Avalonia 12.0.5 set; its conditional `IncludeAssets/PrivateAssets` stay on the `PackageReference`.
- **Style enforcement is net-new for Desktop:** Desktop sets neither `TreatWarningsAsErrors` nor `EnforceCodeStyleInBuild` today; Tools/CLI/UnitTests have TWAE but not code-style enforcement; only the core library (FEATURE-001) was ever built under enforcement. Turning both on solution-wide over an Avalonia project (compiled bindings, MVVM source-gen, third-party controls) has an **unknown, potentially non-trivial** fix count.
- **AssemblyName rename effects:** NLog `NLog.config` uses `${processname}`, so the log file simply **becomes** `EnigmaDataEncryption.log` — expected/desirable, no config edit. `ConfigurationSetup.cs` derives the per-user config dir from the hardcoded literal `"EnigmaDataEncryption"` (not the assembly name) → unaffected.
- **Icon needs new compositing:** `AppIconHelper` renders the `lock_key` glyph on a **transparent** background; the accent-badge `.ico` requires a new composite (accent rounded-square + white `IconType.fill` glyph, sizes 16-256). Avalonia `RenderTargetBitmap` needs Skia/fontconfig (absent on the WSL2 box), so generate on Windows via the (background-extended) helper, or via ImageMagick/rsvg from Phosphor's `lock-key-fill.svg`.
- **TFM refresh is safe:** library has only a `#if NETSTANDARD2_0` branch; `net10.0` takes the `CryptographicOperations.FixedTimeEquals` path — no net10-specific work. README/LICENSE already packed (`PackageReadmeFile`/`PackageLicenseFile` + `None Pack` items present). Desktop app has no `PackageId` → the runbook packs the **library only**.

### PHASE01 — Solution shared config + code-style adoption
Files: new root `Directory.Build.props`, `Directory.Packages.props`, `.editorconfig`; edit all 5 `.csproj`; fix flagged code.
- **CPM migration:** move every inline `<PackageReference Version=…>` into central `<PackageVersion>`; group Avalonia 12.0.5 + Carbon.Avalonia.Desktop + PhosphorIconsAvalonia + CommunityToolkit.Mvvm (held together); `AvaloniaUI.DiagnosticsSupport` on its own `2.2.3` line; keep its conditional assets on the `PackageReference`. `CentralPackageTransitivePinningEnabled` OFF.
- **Props consolidation:** move LangVersion 14 / Nullable enable / TreatWarningsAsErrors / EnforceCodeStyleInBuild / Authors / Copyright into `Directory.Build.props`; delete redundant per-csproj copies where present. This **adds** TWAE + code-style enforcement to Desktop for the first time. Keep genuinely per-project props local (OutputType, TargetFramework(s), IsPackable, AssemblyName, package metadata, `ImplicitUsings=disable`).
- **Style adoption:** full house `.editorconfig` with `generated_code = true` exemptions for generated/designer files. **Trial-build Desktop first** to size fallout; fix hand-written violations; **report the count**. If Avalonia fallout is large, split into sub-phases (config vs fixes). No `global.json`.

Acceptance criteria:
- [x] `Directory.Build.props`, `Directory.Packages.props`, `.editorconfig` created at the solution root; CPM on; transitive pinning off.
- [x] Every csproj references packages **without** a `Version` attribute; all versions centralized; coupled Avalonia set grouped; `AvaloniaUI.DiagnosticsSupport` on its own line with its conditional assets intact.
- [x] Shared props (LangVersion/Nullable/TWAE/EnforceCodeStyleInBuild/Authors/Copyright) live only in `Directory.Build.props`; redundant per-csproj copies removed.
- [x] `dotnet build` (Debug) → **0 warnings / 0 errors**; `dotnet run --project src/UnitTests/UnitTests.csproj` → 64 pass.
- [x] The number of style violations fixed is reported in the completion doc. (1 — IDE0040 in `Desktop/Program.cs`.)
- [x] Roadmap + this file's PHASE01 status set to DONE; `docs/done/FEATURE-004-PHASE01.md` written.

### PHASE02 — Upgrade Enigma.Cryptography 4.3.0 → 5.0.0
Files: `Directory.Packages.props` (bump); `MLKemDataEncryptionService.cs`, `KeyGenerationService.cs`, `MLKemDataEncryptionServiceTests.cs`; new golden-vector + smoke tests in `UnitTests`.
- Bump central `Enigma.Cryptography` → **5.0.0**; rename all 12 `CreateKem1024()` → `CreateKem1024Service()` sites.
- Confirm on the restored 5.0.0 assembly that the changed Argon2/PBKDF2 params stay **optional** (else fix the extra compile break here).
- **KDF-default verification:** confirm 5.0.0 defaults still equal 4.3.0's — Argon2 `Argon2Variant.Argon2id`, `Argon2Version` = 19 (0x13), PBKDF2 default `Pbkdf2Prf`.
- **Golden-vector tests:** freeze real 4.3.0-produced ciphertexts (Argon2 **and** PBKDF2, incl. a non-ASCII password) and assert 5.0.0 decrypts them to the original plaintext. Keep a same-version encrypt→decrypt as a **smoke** test (explicitly not a cross-version regression test).
- **Transitive BouncyCastle check:** record the BC version delta 4.3.0 vs 5.0.0 for RELEASENOTES (the public API exposes BC `AsymmetricKeyParameter`).
- **Version gate:** if a golden vector fails, a KDF default changed, or BC moved in a consumer-breaking way → **STOP and escalate to the customer** (may require 2.0.0 + a loud breaking note instead of 1.3.0).

Acceptance criteria:
- [x] `Enigma.Cryptography` = 5.0.0 centrally; all `CreateKem1024Service()` call sites compile. (12 sites renamed: 2 + 1 + 9.)
- [x] `dotnet build` clean across all projects (incl. CLI, which is upgraded but not released). (Debug solution build → 0 warnings / 0 errors.)
- [x] Golden-vector decrypt tests (Argon2 + PBKDF2, incl. non-ASCII password) pass; the smoke round-trip passes; all 64 prior tests still pass. (70 total pass; 4 golden + 2 smoke net-new.)
- [x] KDF-default findings and the BouncyCastle delta are recorded (for RELEASENOTES); no unaddressed backward-compat break. (Argon2id/v19 + PBKDF2 PRF defaults unchanged — proven by golden vectors; BouncyCastle 2.6.2 → 2.6.2, no change.)
- [x] Roadmap + PHASE02 status DONE; `docs/done/FEATURE-004-PHASE02.md` written.

### PHASE03 — Library release v1.3.0 (NuGet)
Files: `Enigma.Cryptography.DataEncryption.csproj`; `RELEASENOTES.md`; `README.md`; new `docs/RELEASE.md`.
- TFMs → `netstandard2.0;net8.0;net10.0`; `<Version>1.3.0`; add `<PackageReleaseNotes>` (mirrors the RELEASENOTES top, ends "See RELEASENOTES.md…"); `GeneratePackageOnBuild` **false**.
- README: NuGet + License badges (no Downloads); one what's-new callout; update the "Target frameworks" line.
- RELEASENOTES `## v1.3.0`: *Dependencies* (`Enigma.Cryptography 4.3.0 → 5.0.0`; BouncyCastle delta; coupled Avalonia set held); *Compatibility* (`netstandard2.0;net8.0 → netstandard2.0;net8.0;net10.0`, none dropped); an **explicit Breaking/Compatibility warning** on the PBKDF2 non-ASCII-password UTF-8 behavior (name the scenario: non-ASCII password + PBKDF2 + data produced by a pre-5.0.0 build on netstandard2.0/.NET Framework), wording finalized from PHASE02.
- `docs/RELEASE.md` from the house template, using the repo's test convention (`dotnet run --project src/UnitTests/UnitTests.csproj -c Release`, not `dotnet test`); document (a) the lib+app version coupling + single bare-SemVer tag, (b) the MSI `upgradeCode` is fixed forever / only `productId` rotates, (c) the .NET 10 Desktop Runtime prerequisite for the framework-dependent MSI, (d) that `dotnet list package --outdated` was run.
- **Print** the pack/tag/push runbook (Release build+test → merge to `main` → tag `1.3.0` → `dotnet pack` library only → `dotnet nuget push`). Do **not** run it. API key never committed/echoed.

Acceptance criteria:
- [x] Library TFMs, `<Version>1.3.0`, `<PackageReleaseNotes>`, `GeneratePackageOnBuild=false` set. (TFMs `netstandard2.0;net8.0;net10.0`; PackageReleaseNotes mirrors RELEASENOTES top, ends "See RELEASENOTES.md…".)
- [x] `dotnet build -c Release` + `dotnet pack -c Release` clean; the nupkg carries all three TFMs and embeds README + LICENSE. (Build 0W/0E; nupkg carries `lib/netstandard2.0`+`net8.0`+`net10.0`, README.md, LICENSE.md; nuspec version 1.3.0, dep `Enigma.Cryptography 5.0.0`.)
- [x] README badges (NuGet + License) + what's-new callout + updated TFM line present; RELEASENOTES v1.3.0 section (Dependencies/Compatibility/Breaking) present; `docs/RELEASE.md` created. (Downloads badge omitted per scope.)
- [x] The pack/tag/push runbook is printed to the console (not executed); tag format is bare `1.3.0`. (Printed at end of PHASE03 build; nothing executed.)
- [x] Roadmap + PHASE03 status DONE; `docs/done/FEATURE-004-PHASE03.md` written.

### PHASE04 — Desktop app release v1.3.0 (icon + MSI profile) — DONE
Files: Desktop `.csproj`; new `Assets/app.ico`; new `msiProfiles/EnigmaDataEncryption.msiprofile.1.3.0.json`; `RELEASENOTES.md`; `README.md`. (Icon generated here via a throwaway SkiaSharp tool from the genuine Phosphor `lock-key-fill.svg`; `AppIconHelper.cs` left unchanged.)
- **Icon:** composite the accent rounded-square + white `IconType.fill` `lock_key` glyph into a multi-res `.ico` (16-256) under `Assets/`; set `<ApplicationIcon>`; accent color derived from the app's Fluent/Carbon accent (customer can tweak). Generate on Windows via the background-extended `AppIconHelper`, or ImageMagick/rsvg from `lock-key-fill.svg`. **DoD fallback:** if the `.ico` cannot be produced in the build environment, mark PHASE04 **blocked** and hand icon generation to the customer — do not leave acceptance silently unmet.
- Desktop csproj: `<AssemblyName>EnigmaDataEncryption</AssemblyName>`, `<Version>1.3.0`, add `<Company>`; leave `<RootNamespace>`. Record in the done doc that the NLog log becomes `EnigmaDataEncryption.log` (via `${processname}`) — expected, no config edit.
- MSI profile (JSON only, **framework-dependent**): `appName="Enigma Data Encryption"`, `installPath=%ProgramFiles%\Enigma Data Encryption`, `scope=PerMachine`, `version=1.3.0`, **new `upgradeCode` + new `productId`** (first profile — both generated locally via `uuidgen`/`[guid]::NewGuid()`), `manufacturer=Josué Clément`, `productIcon=Assets\app.ico`, `compression=High`, shortcuts `%Desktop%` + `%ProgramMenu%` → `[INSTALLDIR]\EnigmaDataEncryption.exe`, `releasePath=…\bin\Release\net10.0`. Generate via the dotnet-release skill for the authoritative field schema.
- RELEASENOTES: app note (first packaged/installable release at 1.3.0, ships with the library). README: add a "Desktop app" section (what it is, install via the MSI, the .NET 10 Desktop Runtime prerequisite) mirroring the CLI section.

Acceptance criteria:
- [x] `dotnet build -c Release` clean; the built `EnigmaDataEncryption.exe` embeds the icon. (Solution Release build 0W/0E; the `win-x64` PE apphost `EnigmaDataEncryption.exe` embeds all 7 icon PNG frames — icon produced here, not blocked.)
- [x] Desktop csproj has `AssemblyName=EnigmaDataEncryption`, `Version=1.3.0`, `Company`; `RootNamespace` unchanged. (`<RootNamespace>` never present → still defaults to the project name.)
- [x] `msiProfiles/EnigmaDataEncryption.msiprofile.1.3.0.json` is valid JSON honoring the GUID contract (new `upgradeCode` + `productId`, distinct GUIDs; `targetPath` uses the assembly output name). (`upgradeCode 8caf7fc5-…`, `productId 56def162-…`, distinct; shortcuts target `[INSTALLDIR]\EnigmaDataEncryption.exe`.)
- [x] README "Desktop app" section + RELEASENOTES app note added.
- [~] Customer verifies GUI launch on Windows (WSL2 lacks `libfontconfig` — documented caveat, not a blocker). **Pending customer** — cannot run the Avalonia GUI in this WSL2 environment; documented caveat, does not block DONE.
- [x] Roadmap + PHASE04 status DONE; `docs/done/FEATURE-004-PHASE04.md` written; FEATURE-004 base row flips to DONE.

## Risks / open items
- **KDF-default drift (PHASE02, highest):** a changed 5.0.0 Argon2/PBKDF2 default silently breaks old files; golden vectors catch it and gate the version (escalate to 2.0.0 if triggered).
- **PHASE01 style fallout (unknown):** Desktop has never built under enforcement; trial-build to size, exempt generated code, split if large.
- **Icon rasterization on WSL2:** no fontconfig — use the Windows/ImageMagick path; explicit blocked-branch in the DoD.
- **MSI runtime prerequisite:** framework-dependent → the target needs the .NET 10 Desktop Runtime (documented in `docs/RELEASE.md` + README).
- **Line endings:** if PHASE01 surfaces LF/CRLF churn, note it in the completion doc and defer to a `.gitattributes` rule (recommendation only).

## Follow-ups (not in scope)
- Untracked repo-root `CODE-REVIEW.md` is not registered in the roadmap — flag only.
- Repo `CLAUDE.md` build/test commands reference pre-`src/` paths — let the build-time doc-freshness sweep correct them.
