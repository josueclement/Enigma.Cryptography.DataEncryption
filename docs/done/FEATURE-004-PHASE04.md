# FEATURE-004 PHASE04 — Desktop app release v1.3.0 (icon + MSI profile) — DONE

## Summary
Prepared the **Enigma Data Encryption** Avalonia desktop app for its **1.3.0** release — its first
packaged, installable release, shipped together with the library under one bare-SemVer tag. This phase
delivered a real embedded application icon (there was none before), the Desktop csproj release metadata,
a WixSharp MSI installer profile (JSON only), and the README / RELEASENOTES documentation. This is the
final phase of FEATURE-004, so the base item flips to **DONE**.

The icon was **produced in-repo** (not deferred to the customer). The plan anticipated that WSL2 might not
be able to rasterize it and provided a "blocked → hand to customer" fallback; that fallback was **not
needed**. See *Deviations* for how.

## Files / modules touched
**Created**
- `src/Enigma.Cryptography.DataEncryption.Desktop/Assets/app.ico` — multi-resolution icon
  (16/24/32/48/64/128/256), accent `#0078D4` rounded-square badge behind the white Phosphor `lock-key`
  (fill) glyph. 7 PNG frames, ~10.6 KB.
- `msiProfiles/EnigmaDataEncryption.msiprofile.1.3.0.json` — first MSI profile for the app (WixSharp,
  framework-dependent). `upgradeCode 8caf7fc5-8f35-4c7a-aedc-651f9f48bded` (stable app identity, reused
  verbatim in future releases), `productId 56def162-0ad1-4475-b559-683b8c01606f` (rotates every version);
  both generated locally via `uuidgen`. `PerMachine`, `%ProgramFiles%\Enigma Data Encryption`, `High`
  compression, Desktop + Start-menu shortcuts targeting `[INSTALLDIR]\EnigmaDataEncryption.exe`.
- `docs/done/FEATURE-004-PHASE04.md` — this record.

**Modified**
- `src/Enigma.Cryptography.DataEncryption.Desktop/Enigma.Cryptography.DataEncryption.Desktop.csproj`:
  - `<AssemblyName>EnigmaDataEncryption</AssemblyName>` (was defaulting to the dotted project name).
  - `<Version>1.3.0</Version>` (was unset).
  - `<Company>Josué Clément</Company>` (added).
  - `<ApplicationIcon>Assets\app.ico</ApplicationIcon>` (added).
  - `<RootNamespace>` intentionally left untouched (still defaults to the project name).
- `RELEASENOTES.md` — added a *Desktop application* sub-section under `## v1.3.0`: first packaged/installable
  release shipped with the library, embedded icon + MSI profile, output exe/log renamed to
  `EnigmaDataEncryption.exe` / `EnigmaDataEncryption.log`, framework-dependent MSI needs the .NET 10 Desktop Runtime.
- `README.md` — added a "Desktop application (Enigma Data Encryption)" section (what it is, install via the
  MSI, .NET 10 Desktop Runtime prerequisite, run-from-source command), mirroring the CLI section.
- `docs/roadmap.md`, `docs/plan/FEATURE-004.md` — PHASE04 → DONE; FEATURE-004 base row → DONE; plan header
  → `DONE (all 4 phases complete)`; PHASE04 acceptance criteria checked with evidence.

## Icon generation (how it was produced)
- The genuine `lock-key-fill.svg` was extracted **by resource name** from the `PhosphorIconsAvalonia` 1.2.0
  assembly (`PhosphorIconsAvalonia.Icons.fill.lock-key-fill.svg`, a 256-viewBox single-path fill glyph) — the
  glyph was **not** hand-authored or fabricated.
- A throwaway console tool (SkiaSharp 3.119.2 + `SkiaSharp.NativeAssets.Linux.NoDependencies` — the Skia
  build that renders paths/shapes headless **without** system `libfontconfig`) composited the accent badge +
  white glyph, rendered each size to PNG, and assembled the `.ico` using the same byte layout as the app's
  existing `Helpers/AppIconHelper.WriteIco`.
- The tool lives **only in the scratchpad** (not committed). Regenerating the icon (e.g. a different accent)
  means re-running that tool or the plan's Windows/`AppIconHelper` path. The committed artifact is the
  `.ico` itself.

## Deviations & follow-ups
- **Icon generation path deviated from the plan's named tools (outcome identical).** The plan named two
  generation routes — the background-extended `AppIconHelper` on Windows, or ImageMagick/rsvg from the SVG —
  and provided a blocked fallback if neither worked in-environment. Neither tool is installed on this WSL2
  box, but `libSkiaSharp` (nodependencies) *is* present via the NuGet cache, so a SkiaSharp generator produced
  the same artifact locally. Confirmed with the customer before building. `Helpers/AppIconHelper.cs` was left
  unchanged (the plan listed it as "possibly" touched).
- **`AppIconHelper` runtime window icon unchanged (in scope-discipline).** `App.axaml.cs:42` still sets the
  runtime `WindowIcon` to the white-on-transparent glyph. The accent-badge composite applies only to the app
  `.ico` (taskbar/exe/installer), as the plan scoped it. Making the runtime window icon match the badge is a
  possible follow-up, not requested.
- **GUI-launch verification is pending the customer (not a blocker).** The Avalonia GUI cannot run in this
  WSL2 environment (no `libfontconfig`); the plan explicitly frames on-Windows launch verification as a
  customer step and a documented caveat, not a DoD blocker. Marked `[~]` in the plan.
- **`outputPath` in the MSI profile** was not specified by the plan; defaulted to `msiOutput` (relative). The
  customer can retune it (and the accent color) freely.
- **Line endings (recommendation only, no action taken):** unchanged from earlier phases — the repo still has
  no `.gitattributes`; recommend a `* text=auto eol=lf` rule + `git add --renormalize .` in a dedicated
  customer-owned commit. The new `app.ico` is binary and unaffected.

## Build / test evidence
- **Build (solution, Release):** `dotnet build Enigma.Cryptography.DataEncryption.slnx -c Release` →
  **Build succeeded. 0 Warning(s), 0 Error(s)**. Desktop output assembly is now `EnigmaDataEncryption.dll`.
- **Icon embedding proven:** `dotnet build …Desktop.csproj -c Release -r win-x64 --self-contained false` built
  the Windows PE apphost `…/win-x64/EnigmaDataEncryption.exe` (PE32+ GUI), which embeds **all 7 icon PNG
  frames** (verified by scanning the PE for PNG signatures). The default Linux build produces an ELF apphost
  with no Win32 icon slot, which is why the `win-x64` apphost was built to verify embedding.
- **Tests:** `dotnet run --project src/UnitTests/UnitTests.csproj -c Release` (xUnit v3) → **Total: 70,
  Errors: 0, Failed: 0, Skipped: 0**. (No new tests — icon/MSI/docs have no unit-test surface.)
- **MSI profile:** validated as well-formed JSON; `upgradeCode` ≠ `productId`; both shortcut `targetPath`s end
  in `EnigmaDataEncryption.exe` (the assembly output name).
