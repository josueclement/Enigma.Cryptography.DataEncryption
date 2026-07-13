# FEATURE-004 PHASE03 — Library release v1.3.0 (NuGet) — DONE

## Summary
Prepared the `Enigma.Cryptography.DataEncryption` library for its **1.3.0** NuGet release — the in-repo edits
only (version, target frameworks, package release notes, README, RELEASENOTES, release runbook). The outward
pack/tag/push commands are **printed, not executed** (dev-workflow + dotnet-release print-don't-run boundary);
the customer runs them.

The substance of this release is the PHASE02 upgrade of `Enigma.Cryptography` 4.3.0 → 5.0.0. Backward
compatibility was already proven there by golden vectors, so the release stays **1.3.0** (no 2.0.0 escalation).
`net10.0` is added to the library's TFM set alongside the preserved `netstandard2.0` and `net8.0`.

## Files / modules touched
**Created**
- `docs/RELEASE.md` — house release runbook, adapted to this repo: bare-SemVer tags, the **xUnit v3 test command**
  (`dotnet run --project src/UnitTests/UnitTests.csproj -c Release`, not `dotnet test`), and a "Release
  conventions" section documenting (a) library+Desktop shipped together under one bare-SemVer tag, (b) the MSI
  `upgradeCode` is fixed forever / only `productId` rotates, (c) the .NET 10 Desktop Runtime prerequisite for the
  framework-dependent MSI, (d) that `dotnet list package --outdated` is run at pre-release.
- `docs/done/FEATURE-004-PHASE03.md` — this record.

**Modified**
- `src/Enigma.Cryptography.DataEncryption/Enigma.Cryptography.DataEncryption.csproj`:
  - `<TargetFrameworks>`: `netstandard2.0;net8.0` → `netstandard2.0;net8.0;net10.0`.
  - `<Version>`: `1.2.0` → `1.3.0`.
  - `<GeneratePackageOnBuild>`: `True` → `False` (packed explicitly at release time).
  - Added `<PackageReleaseNotes>` (mirrors the RELEASENOTES top, ends "See RELEASENOTES.md for the full details.").
- `RELEASENOTES.md` — prepended a `## v1.3.0` section: *Dependencies* (Enigma.Cryptography 4.3.0→5.0.0;
  BouncyCastle 2.6.2→2.6.2 unchanged; coupled Avalonia set held), *Compatibility* (TFM set + backward-compat
  guarantee), and a *Compatibility warning* naming the PBKDF2 / non-ASCII-password / pre-5.0.0 netstandard2.0
  producer path (verified on .NET, documented-but-untested for the legacy-runtime producer).
- `README.md` — NuGet + License badges under the title (Downloads badge omitted per scope), a "What's new in 1.3"
  callout, and the "Target frameworks" line updated to include `net10.0`.
- `docs/roadmap.md`, `docs/plan/FEATURE-004.md` — PHASE03 → DONE; plan header → `IN PROGRESS (PHASE04)`; PHASE03
  acceptance criteria checked with evidence. (FEATURE-004 base row stays IN PROGRESS — PHASE04 remains.)
- `CLAUDE.md` — doc-freshness sweep: Architecture line now lists `netstandard2.0`, `net8.0`, `net10.0` (net10.0
  added by this release). Accepted by the customer; folded into this commit.

## Dependency audit (`dotnet list package --outdated`)
Run against the solution at pre-release. **The released library itself has no outdated packages** — its only
dependency, `Enigma.Cryptography 5.0.0`, is current. Every outdated item is in a **non-released** project and is
out of scope for this library release (left untouched):
- **Desktop:** Avalonia coupled set `12.0.5 → 12.1.0` (`Avalonia`, `Avalonia.Desktop`, `Avalonia.Fonts.Inter`,
  `Avalonia.Themes.Fluent`) — **held as a unit** by design; NLog / NLog.Extensions.Logging `6.1.3 → 6.1.4`.
- **Tools:** `Microsoft.Extensions.DependencyInjection.Abstractions` 8.0.2 (latest 10.0.9) — deliberately mixed
  majors per the PHASE01 CPM decision (bumping it forces the NU1605 downgrade documented in `Directory.Packages.props`).
- **Tests:** `Microsoft.Extensions.DependencyInjection` 9.0.8, `Microsoft.NET.Test.Sdk` 18.3.0 → 18.7.0.

## Deviations & follow-ups
- **No deviations from the plan.** All PHASE03 acceptance criteria met.
- **TFM confirmation:** the dotnet-release skill normally proposes/confirms a TFM change interactively; here the
  change (`+net10.0`) was already fixed and adversarially validated in the plan, so it was implemented as
  specified without re-asking.
- **Follow-up (out of scope):** the non-released projects have outdated packages (see audit above). Worth a
  separate maintenance item — especially the coupled Avalonia `12.0.5 → 12.1.0` bump and `Microsoft.NET.Test.Sdk`.
- **Line endings (recommendation only, no action taken):** unchanged from PHASE01/PHASE02 — the repo has no
  `.gitattributes`; recommend a `* text=auto eol=lf` rule + `git add --renormalize .` in a dedicated
  customer-owned commit. Not touched here.

## Build / test evidence
- **Build:** `dotnet build Enigma.Cryptography.DataEncryption.slnx -c Release` → **Build succeeded. 0 Warning(s),
  0 Error(s)**. Library emitted for all three TFMs (`netstandard2.0`, `net8.0`, `net10.0`).
- **Pack:** `dotnet pack …csproj -c Release` → `Enigma.Cryptography.DataEncryption.1.3.0.nupkg` created clean.
  Contents: `lib/netstandard2.0` + `lib/net8.0` + `lib/net10.0` DLLs (+ XML docs), `README.md`, `LICENSE.md`.
  nuspec: `<version>1.3.0</version>`, `<releaseNotes>` present, `<dependency id="Enigma.Cryptography"
  version="5.0.0" />` per TFM group.
- **Tests:** `dotnet run --project src/UnitTests/UnitTests.csproj -c Release` (xUnit v3) → **Total: 70, Errors: 0,
  Failed: 0, Skipped: 0**.
- **Dependency audit:** `dotnet list … package --outdated` reviewed (findings above); the released library has no
  updates pending.
