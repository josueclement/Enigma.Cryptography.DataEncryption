# FEATURE-001 — Adopt solution standard (src/ layout, .slnx, csproj modernization)

**Status:** DONE  
**Type:** FEATURE  
**Branch (created at /build time, from current HEAD):** `feature/feature-001-solution-restructure`

## Objective
Restructure the repository to match the Enigma.LicenseManager house standard so the coming Tools/Desktop/CLI projects have a place to live and a modern solution to hang from. This moves both existing projects under a new `src/` directory, replaces the classic `.sln` with a `.slnx`, modernizes the two existing csprojs to the house defaults (LangVersion 14, `TreatWarningsAsErrors`, `ImplicitUsings` disable), fixes the pack paths that break after the move, and bumps the `Enigma.Cryptography` dependency to 4.3.0.

## Scope
**In scope:**
- Create `src/` and `git mv` both existing projects into it (`src/Enigma.Cryptography.DataEncryption/`, `src/UnitTests/`).
- Author `Enigma.Cryptography.DataEncryption.slnx` at the repo root mirroring the blueprint shape; delete the old `.sln`.
- Modernize `src/Enigma.Cryptography.DataEncryption/Enigma.Cryptography.DataEncryption.csproj` and `src/UnitTests/UnitTests.csproj`: `LangVersion` 14, `TreatWarningsAsErrors` true, `ImplicitUsings` disable (Nullable already enabled).
- Fix the two `<None Include="..\README.md">` / `<None Include="..\LICENSE.md">` pack paths (now one level deeper).
- Bump `Enigma.Cryptography` 4.2.1 → 4.3.0 in BOTH the main library and UnitTests.
- Verify a 0-warning build and a green test run from the new paths.

**Out of scope:**
- Any new project (Tools/Desktop/CLI) — those are FEATURE-002/003.
- `docs/plan/`, `docs/done/` scaffolding — already created during planning; FEATURE-001 does not create the `docs/` tree (it only flips its own roadmap/plan status at build time and writes its completion doc).
- No source-code changes inside the library or tests (only csproj/solution/path moves). No API changes, no README rewrite (README content updates belong to later features).
- No CI, packaging pipeline, or installer work.

## Design / Approach

### Current state (verified)
- Root solution: `Enigma.Cryptography.DataEncryption.sln` (classic, "Format Version 12.00"), two projects: the library and `UnitTests`. No `.slnx` present.
- `Enigma.Cryptography.DataEncryption/Enigma.Cryptography.DataEncryption.csproj`:
  - `TargetFrameworks` = `netstandard2.0;net8.0`, `Nullable` enable, `LangVersion` **13**, `Version` 1.2.0, `GeneratePackageOnBuild` True, `GenerateDocumentationFile` True.
  - `<PackageReadmeFile>README.md</PackageReadmeFile>` / `<PackageLicenseFile>LICENSE.md</PackageLicenseFile>` — bare filenames, unaffected by the move.
  - `<None Include="..\README.md" Pack="true" PackagePath="\" />` and `<None Include="..\LICENSE.md" Pack="true" PackagePath="\" />` — **these break** after moving under `src/`.
  - `<PackageReference Include="Enigma.Cryptography" Version="4.2.1" />`.
  - No `ImplicitUsings` element (defaults to disabled for these SDK projects; will be made explicit).
- `UnitTests/UnitTests.csproj`: `TargetFramework` net10.0, `Nullable` enable, `IsPackable` false; packages `xunit.v3` 3.2.2, `Enigma.Cryptography` **4.2.1**, `Microsoft.NET.Test.Sdk` 18.3.0; `ProjectReference` to `..\Enigma.Cryptography.DataEncryption\...`. No `LangVersion`/`ImplicitUsings`/`TreatWarningsAsErrors` set.
- Root `README.md` and `LICENSE.md` stay at the repo root (do not move).

### Steps
1. **Create `src/` and move projects** (preserve history — use `git mv`, run from repo root `/mnt/c/Dev/JCL/Enigma.Cryptography.DataEncryption`):
   - `mkdir src`
   - `git mv Enigma.Cryptography.DataEncryption src/Enigma.Cryptography.DataEncryption`
   - `git mv UnitTests src/UnitTests`
   - The `UnitTests` `ProjectReference` (`..\Enigma.Cryptography.DataEncryption\Enigma.Cryptography.DataEncryption.csproj`) still resolves after the move since both projects move together as siblings — **no change needed** to that path.

2. **Author the `.slnx`** at repo root as `Enigma.Cryptography.DataEncryption.slnx`, mirroring `Enigma.LicenseManager.slnx` (`<Solution>` → `<Folder Name="/src/">` → repo-relative `Path="src/..."` entries):
   ```xml
   <Solution>
     <Folder Name="/src/">
       <Project Path="src/Enigma.Cryptography.DataEncryption/Enigma.Cryptography.DataEncryption.csproj" />
       <Project Path="src/UnitTests/UnitTests.csproj" />
     </Folder>
   </Solution>
   ```
   (Only two projects for now; FEATURE-002/003 will add `.Tools`, `.Desktop`, `.Cli` entries under the same `/src/` folder.)

3. **Delete the old solution:** `git rm Enigma.Cryptography.DataEncryption.sln`.

4. **Modernize the main library csproj** (`src/Enigma.Cryptography.DataEncryption/...csproj`):
   - `<LangVersion>13</LangVersion>` → `14`.
   - Add `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`.
   - Add `<ImplicitUsings>disable</ImplicitUsings>` (explicit; matches house convention).
   - Keep `TargetFrameworks` = `netstandard2.0;net8.0` unchanged.
   - **Pack-path fix:** `..\README.md` → `..\..\README.md` and `..\LICENSE.md` → `..\..\LICENSE.md` (the `<None Include>` lines). Leave `PackageReadmeFile`/`PackageLicenseFile` bare filenames untouched.
   - Bump `<PackageReference Include="Enigma.Cryptography" Version="4.2.1" />` → `4.3.0`.

5. **Modernize the UnitTests csproj** (`src/UnitTests/UnitTests.csproj`):
   - Add `<LangVersion>14</LangVersion>`, `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, `<ImplicitUsings>disable</ImplicitUsings>`.
   - Keep `TargetFramework` net10.0.
   - Bump `<PackageReference Include="Enigma.Cryptography" Version="4.2.1" />` → `4.3.0` (keep in lockstep with the library — otherwise the test project drags in a second, older copy of the package).
   - Leave `xunit.v3` 3.2.2 and `Microsoft.NET.Test.Sdk` 18.3.0 as-is.

6. **Verify build and tests** from the new paths:
   - `dotnet build src/Enigma.Cryptography.DataEncryption/Enigma.Cryptography.DataEncryption.csproj -c Release` — must be 0 warnings / 0 errors (with `TreatWarningsAsErrors`, any warning fails the build; resolve any XML-doc/nullable warnings the netstandard2.0 target surfaces).
   - `dotnet run --project src/UnitTests/UnitTests.csproj` (xUnit v3 — NOT `dotnet test`) — all tests pass.
   - Sanity-check packing: `dotnet pack src/Enigma.Cryptography.DataEncryption/...csproj -c Release` produces a `.nupkg` that contains `README.md` and `LICENSE.md` at the package root (confirms the `..\..\` fix).

### Gotchas
- `git mv` on WSL against a `/mnt/c` working tree preserves rename history; verify with `git status` that both trees show as renames, not delete+add.
- `TreatWarningsAsErrors` is newly enabled — the netstandard2.0 target with `GenerateDocumentationFile` may surface pre-existing CS1591 (missing XML doc) or nullable warnings that were previously silent; these must be fixed (or narrowly suppressed with justification) to reach 0 warnings, not waved through.
- The `.slnx` `Path` attributes are repo-relative and use forward slashes (matches the blueprint); the `<Folder Name="/src/">` value keeps leading+trailing slashes exactly as the blueprint.

## Acceptance criteria
- [ ] `src/` exists; `src/Enigma.Cryptography.DataEncryption/` and `src/UnitTests/` contain the moved projects; `git log --follow` shows preserved history (renames, not add/delete).
- [ ] Root `Enigma.Cryptography.DataEncryption.slnx` exists with a `<Folder Name="/src/">` containing both `src/...` project paths; old `Enigma.Cryptography.DataEncryption.sln` is deleted.
- [ ] Main library csproj: `LangVersion` 14, `TreatWarningsAsErrors` true, `ImplicitUsings` disable, `Nullable` enable; `TargetFrameworks` still `netstandard2.0;net8.0`.
- [ ] UnitTests csproj: `LangVersion` 14, `TreatWarningsAsErrors` true, `ImplicitUsings` disable; `TargetFramework` still net10.0.
- [ ] Both csprojs reference `Enigma.Cryptography` 4.3.0 (no lingering 4.2.1 anywhere).
- [ ] The `<None Include>` pack paths read `..\..\README.md` and `..\..\LICENSE.md`.
- [ ] `dotnet build src/Enigma.Cryptography.DataEncryption/Enigma.Cryptography.DataEncryption.csproj -c Release` completes with **0 warnings, 0 errors**.
- [ ] `dotnet run --project src/UnitTests/UnitTests.csproj` runs and **all existing tests pass** (no tests removed or weakened).
- [ ] `dotnet pack` on the library yields a `.nupkg` whose root contains `README.md` and `LICENSE.md` (pack-path fix confirmed).
- [ ] `docs/roadmap.md` FEATURE-001 row set to `DONE` and completion doc `docs/done/FEATURE-001.md` written (Definition of Done).

## Risks / open items
- **`TreatWarningsAsErrors` may expose latent warnings** in the netstandard2.0 build (XML doc / nullable) that were previously tolerated; fixing them is in-scope to reach a 0-warning build and could touch source comments. If any require actual code changes beyond doc comments, pause and confirm.
- **Enigma.Cryptography 4.2.1 → 4.3.0 may introduce API or behavioral changes** used by the four services or the tests. Mitigation: the test suite must stay green on 4.3.0; if a breaking change surfaces, it is resolved within this feature (minimal adaptation) or escalated.
- **`.slnx` tooling support:** `.slnx` requires a recent SDK/VS; confirmed as the house standard via the blueprint. `dotnet build`/`run` against the `.slnx` or directly against the csproj paths both work; individual-project commands above avoid any `.slnx` resolver edge cases.
