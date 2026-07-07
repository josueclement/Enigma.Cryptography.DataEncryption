# FEATURE-002 PHASE02 — Desktop shell — Completion record

## Summary
Created `src/Enigma.Cryptography.DataEncryption.Desktop`, the Avalonia 12 desktop host for the
data-encryption tooling. This phase delivers the shell only: IHost/DI bootstrap, the Carbon
`NavigationView` shell with a persisted theme toggle, per-user JSON config, the shared
control/helper infrastructure, and three empty placeholder pages so the shell builds and
navigates. Full page behavior lands in PHASE03.

The project is a faithful port of the `src/Enigma.LicenseManager.Desktop` blueprint, adapted to
the encryption domain with three deliberate changes (see *Deviations* below): drop `Ulid`, use
`SpecialFolder.ApplicationData` for config, and swap the nav items/icons (Generate Keys / Encrypt
/ Decrypt).

## Files / modules touched
**Created** (all under `src/Enigma.Cryptography.DataEncryption.Desktop/`):
- `Enigma.Cryptography.DataEncryption.Desktop.csproj` — net10.0 WinExe; Avalonia 12.0.5, Carbon.Avalonia.Desktop 0.2.0, CommunityToolkit.Mvvm 8.4.2, Microsoft.Extensions.Hosting 10.0.9, NLog 6.1.3, PhosphorIconsAvalonia 1.2.0; ProjectReferences to the core lib and Tools. No `Ulid`.
- `Program.cs` — `[STAThread] Main`, Linux DBus `TaskCanceledException` swallow, config bootstrap, `Host.CreateDefaultBuilder` → `AddLogging(NLog)` + `AddAppConfiguration` + `AddCarbonServices` + **`AddDataEncryptionTools()`** + `AddPagesAndViewModels`, `AppHost.Start()`, `BuildAvaloniaApp().StartWithClassicDesktopLifetime`, sync-context reset + `StopAsync`/`Dispose`.
- `ConfigurationSetup.cs` — config at `SpecialFolder.ApplicationData/EnigmaDataEncryption/config.json`; `EnsureConfigFileExists` seeds `DefaultPaths { Keys, Files, Theme:"Dark" }`; `SaveTheme`.
- `Models/DefaultPathsOptions.cs` — `SectionName="DefaultPaths"`, `Keys`, `Files`, `Theme`.
- `ServiceCollectionExtensions.cs` — C# 14 `extension(IServiceCollection)` block: `AddAppConfiguration`, `AddCarbonServices`, `AddPagesAndViewModels` (MainWindow singleton; page Views transient; page VMs singleton).
- `App.axaml` / `App.axaml.cs` — FluentTheme + Carbon Fluent + ProgressOverlayCard merged dicts; resolves from `Program.AppHost.Services` (designer fallback provider); theme from config; window icon `Icon.lock_key`; registers Carbon dialog/overlay/infobar hosts + storage provider.
- `Views/MainWindow.axaml` / `.cs` — Carbon `NavigationView` DockPanel shell, footer theme-toggle button, named `HostDialog`/`HostOverlay`/`HostInfoBar`; quit-confirmation dialog on close.
- `ViewModels/MainWindowViewModel.cs` — injects `IServiceProvider` + Carbon services; `Navigation.PageFactory` resolves page + VM from DI; three nav items — Generate Keys (`Icon.key`), Encrypt (`Icon.lock_key`), Decrypt (`Icon.lock_key_open`); `ToggleThemeCommand` flips theme and persists via `ConfigurationSetup.SaveTheme`.
- `Controls/ProgressOverlayCard.axaml` / `.cs` — copied (namespace only).
- `Helpers/AppIconHelper.cs`, `Helpers/FileDropHelper.cs` — copied (namespace only).
- `NLog.config` — copied verbatim; `PreserveNewest`.
- Placeholder pages: `Views/GenerateKeysPageView`, `Views/EncryptPageView`, `Views/DecryptPageView` (+ `.axaml.cs`) and `ViewModels/{GenerateKeys,Encrypt,Decrypt}PageViewModel.cs` — skeleton `ObservableObject` VMs, minimal compiled-binding (`x:DataType`) views.

**Modified:**
- `Enigma.Cryptography.DataEncryption.slnx` — added the Desktop project to the `/src/` folder.
- `docs/roadmap.md`, `docs/plan/FEATURE-002.md` — PHASE02 status flips (IN PROGRESS → DONE).

## Deviations & follow-ups
- **`INavigationService` is registered.** The plan's PHASE02 step-5 parenthetical cautioned against registering `INavigationService` "unless the blueprint actually does". The blueprint's `AddCarbonServices` **does** register it and `MainWindowViewModel` injects it (its `Navigation` property *is* that service, which drives `PageFactory`/`Items`/`NavigateToAsync`). Per the plan's governing instruction ("register exactly the set the blueprint registers"), it is registered. No parallel/injected navigation abstraction beyond Carbon's own service was added.
- **Deliberate blueprint divergences (per plan):** dropped the `Ulid` package; config uses `SpecialFolder.ApplicationData` (not `UserProfile/.config`) → on Linux this resolves to `~/.config/EnigmaDataEncryption/`; window title "Enigma Data Encryption"; nav items adapted to the encryption domain.
- **GUI visual launch could not be verified in this environment (environment blocker, not a code defect).** Launching the built app on this WSL2 box aborts at Avalonia's SkiaSharp initialization because the native system library `libfontconfig.so.1` is not installed (`ldconfig -p` confirms fontconfig is absent). What *was* verified at runtime before the render backend loads: the IHost builds and **starts cleanly** (NLog logs `Hosting started` / `Application started`), and `ConfigurationSetup` creates `~/.config/EnigmaDataEncryption/config.json` with the correct `DefaultPaths` schema. **Manual check left to the user:** run the app on Windows (fontconfig native) or after `sudo apt install -y libfontconfig1` on Linux, and confirm the window shows the three nav items and that the theme toggle persists across restarts. The shell is an unchanged-pattern port of the working blueprint.
- **Line endings:** not assessed as part of this dev; no CRLF normalization performed (per house policy, recommendation-only). No action taken.

## Build / test evidence
- `dotnet build src/Enigma.Cryptography.DataEncryption.Desktop/Enigma.Cryptography.DataEncryption.Desktop.csproj` → **Build succeeded, 0 Warning(s), 0 Error(s)** (net10.0).
- `dotnet build Enigma.Cryptography.DataEncryption.slnx` (full solution) → **Build succeeded, 0 Warning(s), 0 Error(s)** — core lib (netstandard2.0 + net8.0), Tools (net8.0), Desktop (net10.0), UnitTests (net10.0).
- `dotnet run --project src/UnitTests/UnitTests.csproj` → **Total: 64, Failed: 0, Skipped: 0** (all PHASE01 tests still pass; no new tests required for the shell).
- Runtime host-boot proof (time-boxed launch): NLog `Hosting starting` → `Application started` → `Hosting started`; config file created at the ApplicationData path with the expected schema.
