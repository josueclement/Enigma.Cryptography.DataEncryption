# FEATURE-004 PHASE01 — Solution shared config + code-style adoption — DONE

## Summary
Added the three solution-root config files (`Directory.Build.props`, `Directory.Packages.props`, `.editorconfig`) and migrated all five projects onto Central Package Management (CPM). Every package version now lives once in `Directory.Packages.props`; every `<PackageReference>` is version-less. The C# language level (`LangVersion 14`), `Nullable`, `TreatWarningsAsErrors`, the new `EnforceCodeStyleInBuild`, and `Authors`/`Copyright` moved into `Directory.Build.props` — the single source of truth — and their redundant per-csproj copies were removed. This is the first time the Avalonia **Desktop** project builds under both `TreatWarningsAsErrors` and code-style enforcement.

**Style fallout was minimal: exactly 1 violation across the whole solution** — `IDE0040` (accessibility modifier required) on `Desktop/Program.cs:13` (`sealed class Program` → `internal sealed class Program`). No sub-phase split was needed.

## Files / modules touched
**Created**
- `Directory.Build.props` — solution-wide `Authors`/`Copyright` (Josué Clément / © 2026), `LangVersion 14`, `Nullable enable`, `TreatWarningsAsErrors=true`, `EnforceCodeStyleInBuild=true`.
- `Directory.Packages.props` — CPM on (`ManagePackageVersionsCentrally=true`); `CentralPackageTransitivePinningEnabled=false` (explicit, with the NU1605-on-DI.Abstractions rationale). Version groups: core `Enigma.Cryptography 4.3.0` (bumped in PHASE02); `Microsoft.Extensions.*` (Hosting 10.0.9 / DI 9.0.8 / DI.Abstractions 8.0.2 — distinct ids on different majors); CLI (`System.CommandLine 2.0.9`); the coupled Avalonia set (`Avalonia`/`Avalonia.Desktop`/`Avalonia.Themes.Fluent`/`Avalonia.Fonts.Inter 12.0.5`, `CommunityToolkit.Mvvm 8.4.2`, `Carbon.Avalonia.Desktop 0.2.0`, `PhosphorIconsAvalonia 1.2.0`); Desktop standalones (`AvaloniaUI.DiagnosticsSupport 2.2.3`, `NLog`/`NLog.Extensions.Logging 6.1.3`); Tests (`xunit.v3 3.2.2`, `Microsoft.NET.Test.Sdk 18.3.0`).
- `.editorconfig` — full house C# style / naming / analyzer severities + LF/charset, plus a `generated_code = true` exemption block for `*.{g,g.i,designer,generated}.cs` and `**/obj/**/*.cs` (Avalonia XAML output, MVVM Toolkit source-gen).

**Modified**
- `src/Enigma.Cryptography.DataEncryption/Enigma.Cryptography.DataEncryption.csproj` — dropped `Nullable`/`LangVersion`/`TreatWarningsAsErrors`/`Authors`/`Copyright`; `Enigma.Cryptography` ref made version-less. Kept per-project: `OutputType`, `TargetFrameworks`, `ImplicitUsings=disable`, all package metadata, `GeneratePackageOnBuild=True` (PHASE03 turns it off), `GenerateDocumentationFile=True`, `Version 1.2.0`.
- `src/Enigma.Cryptography.DataEncryption.Tools/...csproj` — dropped the same shared props; both refs version-less. Kept `TargetFramework net8.0`, `ImplicitUsings=disable`, `GenerateDocumentationFile`, `IsPackable=false`, and the net8.0-rationale comment.
- `src/Enigma.Cryptography.DataEncryption.Cli/...csproj` — dropped shared props; both refs version-less. Kept `OutputType`, `TargetFramework net10.0`, `ImplicitUsings=disable`, `RootNamespace`, `AssemblyName=enigma-encrypt`, `Version 1.0.0`, `IsPackable=false`.
- `src/Enigma.Cryptography.DataEncryption.Desktop/...csproj` — dropped `Nullable`/`LangVersion`/`Authors`/`Copyright`; all refs version-less; **`AvaloniaUI.DiagnosticsSupport` kept on its own line with its conditional `IncludeAssets`/`PrivateAssets` children intact**. Kept `OutputType WinExe`, `TargetFramework net10.0`, `AvaloniaUseCompiledBindingsByDefault`, the NLog copy item. (Now inherits TWAE + code-style enforcement from the root props for the first time.)
- `src/UnitTests/UnitTests.csproj` — dropped shared props; all refs version-less. Kept `TargetFramework net10.0`, `ImplicitUsings=disable`, `IsPackable=false`.
- `src/Enigma.Cryptography.DataEncryption.Desktop/Program.cs` — the one style fix: `sealed class Program` → `internal sealed class Program` (IDE0040).
- `docs/roadmap.md`, `docs/plan/FEATURE-004.md` — PHASE01 → DONE; FEATURE-004 base row → IN PROGRESS; PHASE01 acceptance criteria checked.

## Deviations & follow-ups
- **No deviations from the plan.** CPM grouping, the DiagnosticsSupport carve-out, transitive-pinning-off, and the props consolidation match the plan exactly. `global.json` was correctly left out (out of scope).
- **`CentralPackageTransitivePinningEnabled` set explicitly to `false`** rather than omitted — it defaults to false, but the plan flagged it as a decision point (turning it on triggers NU1605), so an explicit line + comment documents the intent for reviewers.
- **Style fallout = 1** (reported above). The low count is because the hand-written code was already written to LangVersion-14 conventions and the generated Avalonia/MVVM code is exempted; only the top-level `Program` class lacked an explicit accessibility modifier.
- **Line endings (recommendation only, no action taken):** the working tree was already dominated by CRLF↔LF churn before this dev began — 66 files showed as modified with `6696 insertions / 6696 deletions` and a `git diff -w` delta of **zero** (pure line-ending noise; worktree CRLF vs HEAD LF). The build was cut from that dirty tree with the customer's explicit go-ahead. The files created/rewritten in this dev are LF, so their diffs are content-only. **Recommendation:** add a `.gitattributes` rule (`* text=auto eol=lf`) and `git add --renormalize .` in a dedicated, separate commit to stop the churn — owned by the customer, per the workflow's line-endings rule. `Program.cs` carries this dev's one content edit on top of the pre-existing CRLF churn; stage it deliberately.
- **CLI is CPM-migrated but not released** (stays 1.0.0) — as scoped; it builds and passes.

## Build / test evidence
- **Full solution build (Debug), 0 warnings:** `dotnet restore Enigma.Cryptography.DataEncryption.slnx` → all 5 projects restored (CPM valid, no duplicate/missing `PackageVersion`). `dotnet build Enigma.Cryptography.DataEncryption.slnx -c Debug` → *Build succeeded. 0 Warning(s), 0 Error(s)*.
- **Desktop trial-build (the enforcement-sensitive project):** first build surfaced 1 error (`IDE0040`); after the fix → *Build succeeded. 0 Warning(s), 0 Error(s)*.
- **Test suite:** `dotnet run --project src/UnitTests/UnitTests.csproj` (xUnit v3) → **Total: 64, Errors: 0, Failed: 0, Skipped: 0**.
- **Migration sanity checks:** `grep` confirms no `<PackageReference>` retains a `Version=` attribute and no `LangVersion`/`TreatWarningsAsErrors`/`Authors`/`Copyright`/`Nullable`/`EnforceCodeStyleInBuild` remains in any csproj.
