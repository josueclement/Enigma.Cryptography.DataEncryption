# Release runbook

Reusable checklist for publishing a new **Enigma.Cryptography.DataEncryption** version to NuGet. Only the
packable library project (`src/Enigma.Cryptography.DataEncryption/`) is published; the Tools, CLI, and Desktop
projects in the solution ship as source (the Desktop app is distributed separately via its MSI — see below).

Replace `X.Y.Z` with the version being released (e.g. `1.3.0`) throughout. The version lives in
`src/Enigma.Cryptography.DataEncryption/Enigma.Cryptography.DataEncryption.csproj` (`<Version>`). The CLI
(`enigma-encrypt`) carries its own independent `<Version>` and is **not** published to NuGet.

## Release conventions for this repository

- **Library and Desktop app are versioned and shipped together** under a single bare-SemVer tag (e.g. `1.3.0`,
  not `v1.3.0` — match the existing tags). The library goes to NuGet; the Desktop app ships as an MSI built from
  its `msiProfiles/` profile. One tag covers both.
- **Test convention:** the test project is xUnit v3 on the Microsoft Testing Platform, so it runs via
  `dotnet run` — **not** `dotnet test`:
  ```bash
  dotnet run --project src/UnitTests/UnitTests.csproj -c Release
  ```
- **MSI GUID contract** (Desktop app, `msiProfiles/`): the `upgradeCode` is the app's stable identity and is
  **fixed forever** — the same in every version's profile. Only the `productId` rotates: a **new GUID for every
  release**. Never regenerate `upgradeCode`.
- **MSI runtime prerequisite:** the MSI is **framework-dependent**, so the target machine must have the **.NET 10
  Desktop Runtime** installed. This is a self-contained-vs-framework-dependent trade-off (smaller installer, shared
  runtime); document it wherever the MSI is offered for download.
- **Dependency audit:** run `dotnet list <solution> package --outdated` as part of pre-release and record every
  `old → new` transition (and any coupled set held back) in `RELEASENOTES.md`. The Avalonia ecosystem
  (`Avalonia.*`, `Carbon.Avalonia.Desktop`, `PhosphorIconsAvalonia`, `CommunityToolkit.Mvvm`) is version-coupled:
  bump it as a unit or hold the whole set — never one package at a time.

## 1. Pre-release checks

Run from the repository root, on the branch that will be merged:

- [ ] `<Version>X.Y.Z</Version>` set in `src/Enigma.Cryptography.DataEncryption/Enigma.Cryptography.DataEncryption.csproj`.
- [ ] `RELEASENOTES.md` has a top `X.Y.Z` section describing the release (newest-first).
- [ ] `<PackageReleaseNotes>` in the library csproj summarizes the release and points to `RELEASENOTES.md`.
- [ ] README badges and the "what's new" callout reflect `X.Y.Z`.
- [ ] `<TargetFrameworks>` reflect the `net8.0` + `net10.0` policy (`netstandard2.0` preserved); any change was
      logged in `RELEASENOTES.md` *Compatibility*.
- [ ] `dotnet list Enigma.Cryptography.DataEncryption.slnx package --outdated` reviewed; transitions recorded in `RELEASENOTES.md`.
- [ ] Clean, warning-free build across all TFMs:
      ```bash
      dotnet build Enigma.Cryptography.DataEncryption.slnx -c Release
      ```
- [ ] Full test suite green (xUnit v3 — `dotnet run`, not `dotnet test`):
      ```bash
      dotnet run --project src/UnitTests/UnitTests.csproj -c Release
      # If the test apphost can't find the runtime, prefix: DOTNET_ROOT=~/.dotnet
      ```
- [ ] README samples and the CLI reference verified against the built version.

## 2. Merge to the default branch

Merge the release branch into the default (published) branch — `main` — via a pull request (or fast-forward),
then check it out locally:

```bash
git switch main
git pull
```

## 3. Tag the release

Tags in this repo are **bare `X.Y.Z`** (run `git tag` to confirm). Tag the merge commit and push the tag:

```bash
git tag X.Y.Z
git push origin X.Y.Z
```

## 4. Pack

`GeneratePackageOnBuild` is **off** for this library, so no `.nupkg` is produced on an ordinary build — pack
explicitly in Release to get the artifact you publish:

```bash
dotnet pack src/Enigma.Cryptography.DataEncryption/Enigma.Cryptography.DataEncryption.csproj -c Release -o ./artifacts
```

This writes `./artifacts/Enigma.Cryptography.DataEncryption.X.Y.Z.nupkg`. Confirm the version in the filename
matches the tag, and (optionally) inspect the package — it should carry all three TFMs
(`netstandard2.0`, `net8.0`, `net10.0`) and bundle `README.md` and `LICENSE.md`.

## 5. Push to NuGet

Publish with a NuGet API key that has push rights for the `Enigma.Cryptography.DataEncryption` package:

```bash
dotnet nuget push ./artifacts/Enigma.Cryptography.DataEncryption.X.Y.Z.nupkg \
  --api-key <NUGET_API_KEY> \
  --source https://api.nuget.org/v3/index.json
```

`dotnet pack` also emits a `.snupkg` symbols package alongside the `.nupkg`; pushing the `.nupkg` uploads the
matching symbols automatically. The API key is a secret — **never commit or echo it**.

## 6. Post-publish verification

- [ ] The package page shows the new version: <https://www.nuget.org/packages/Enigma.Cryptography.DataEncryption>
      (indexing can take a few minutes).
- [ ] The README NuGet badge resolves to `X.Y.Z` (shields.io caches briefly).
- [ ] A scratch project can restore the new version:
      ```bash
      dotnet add package Enigma.Cryptography.DataEncryption --version X.Y.Z
      ```
- [ ] The GitHub release/tag is present and its notes match `RELEASENOTES.md`.
