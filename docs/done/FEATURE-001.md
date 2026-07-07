# FEATURE-001 — Adopt solution standard (src/ layout, .slnx, csproj modernization) — DONE

## Summary
Restructured the repository to the house standard so the coming Tools/Desktop/CLI projects have a home. Both existing projects were moved under a new `src/` directory (history-preserving `git mv`), the classic `.sln` was replaced with a root `.slnx`, both csprojs were modernized to house defaults (LangVersion 14, `TreatWarningsAsErrors`, explicit `ImplicitUsings disable`), the pack paths that break after the move were fixed, and the `Enigma.Cryptography` dependency was bumped 4.2.1 → 4.3.0 in both projects. No source code changed.

## Files/modules touched
**Moved (renames, history preserved):**
- `Enigma.Cryptography.DataEncryption/` → `src/Enigma.Cryptography.DataEncryption/` (9 files: 8 `.cs` + csproj)
- `UnitTests/` → `src/UnitTests/` (5 files: 4 test `.cs` + csproj)

**Created:**
- `Enigma.Cryptography.DataEncryption.slnx` (repo root) — `<Solution>` → `<Folder Name="/src/">` with both `src/...` project paths.
- `docs/done/FEATURE-001.md` (this file).

**Modified:**
- `src/Enigma.Cryptography.DataEncryption/Enigma.Cryptography.DataEncryption.csproj` — `LangVersion` 13→14; added `<ImplicitUsings>disable</ImplicitUsings>` and `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`; pack paths `..\README.md`→`..\..\README.md`, `..\LICENSE.md`→`..\..\LICENSE.md`; `Enigma.Cryptography` 4.2.1→4.3.0.
- `src/UnitTests/UnitTests.csproj` — added `<ImplicitUsings>disable</ImplicitUsings>`, `<LangVersion>14</LangVersion>`, `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`; `Enigma.Cryptography` 4.2.1→4.3.0.
- `docs/roadmap.md` — FEATURE-001 status TODO→IN PROGRESS→DONE.
- `docs/plan/FEATURE-001.md` — status TODO→IN PROGRESS→DONE.

**Deleted:**
- `Enigma.Cryptography.DataEncryption.sln` (classic solution).

## Deviations & follow-ups
- **No deviations from the plan.** All steps executed as written; the two csprojs matched the plan's "current state (verified)" exactly.
- **`git log --follow` verification:** confirmed via staged rename detection — `git status --porcelain` reports all 14 moved files as `R` (renames), not add/delete. `git log --follow` output is empty *only because the rename is not yet committed* (commits are left to the user); it will show the preserved history once this branch is committed.
- **`Enigma.Cryptography` 4.3.0** restored and built cleanly with zero warnings/errors and a green test suite — no API or behavioral breaks surfaced in the four services or the tests. `TreatWarningsAsErrors` exposed no latent CS1591/nullable warnings on the netstandard2.0 target.
- **Package `Version` still 1.2.0** — unchanged, as the plan scoped no version bump for the package itself (only the `Enigma.Cryptography` dependency). The build-produced `.nupkg` is `Enigma.Cryptography.DataEncryption.1.2.0.nupkg`.
- **Line-ending recommendation (CRLF, recommendation-only):** the working tree arrived at build time with a whole-repo CRLF↔LF flip (every tracked file, zero content changes). It was cleared before building (user ran `git restore .`). This recurs because there is no normalization rule — recommend adding a root `.gitattributes` with `* text=auto eol=lf` to stop the churn. No action taken here per house rules.

## Build/test evidence
- **Build (Release, library):** `dotnet build src/Enigma.Cryptography.DataEncryption/Enigma.Cryptography.DataEncryption.csproj -c Release` → `Build succeeded. 0 Warning(s), 0 Error(s)` for both `netstandard2.0` and `net8.0`.
- **Build (Release, via `.slnx`):** `dotnet build Enigma.Cryptography.DataEncryption.slnx -c Release` → `Build succeeded. 0 Warning(s), 0 Error(s)`.
- **Tests:** `dotnet run --project src/UnitTests/UnitTests.csproj -c Release` (xUnit v3) → `Total: 45, Errors: 0, Failed: 0, Skipped: 0, Not Run: 0`.
- **Pack:** `dotnet pack` on the library → `.nupkg` whose root contains both `README.md` and `LICENSE.md` (confirms the `..\..\` pack-path fix).
- **Dependency:** `git grep "4.2.1"` over tracked `*.csproj`/`*.slnx` → no matches; restore graph resolves `Enigma.Cryptography/4.3.0`.
