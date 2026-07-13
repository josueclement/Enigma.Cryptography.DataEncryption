# FEATURE-002 — Tools library + Avalonia Desktop app

**Status:** DONE (PHASE01 DONE; PHASE02 DONE; PHASE03 DONE)  
**Type:** FEATURE  
**Branch (created at /build time, from current HEAD):** `feature/feature-002-phase01-tools-library` (phase 1; each phase has its own branch — see below)

## Objective
Build a DI-friendly `Enigma.Cryptography.DataEncryption.Tools` orchestration library and an Avalonia 12 desktop GUI on top of the existing stream-encryption core, mirroring the restructuring of the `Enigma.LicenseManager` blueprint but adapting the signing domain (RSA / ML-DSA) to the encryption domain (RSA + ML-KEM + password KDFs). Delivered in three phases: (1) Tools library with key generation + a wrapper over the four encryption services, (2) the Carbon desktop shell with IHost bootstrapping, (3) the three functional pages (Generate Keys / Encrypt / Decrypt).

## Scope
**In scope:** New `src/Enigma.Cryptography.DataEncryption.Tools` project (net8.0, not packable); new `src/Enigma.Cryptography.DataEncryption.Desktop` project (net10.0, WinExe, Avalonia 12); `IKeyGenerationService` + `IDataEncryptionService` + `AddDataEncryptionTools()`; Carbon NavigationView shell with theme toggle and per-user JSON config; Generate Keys, Encrypt, Decrypt pages exposing all four methods (PBKDF2/Argon2/RSA/ML-KEM) and all four ciphers (AES/Twofish/Serpent/Camellia-256-GCM) with progress + cancel; unit tests under `src/UnitTests`.

**Out of scope:** The CLI app (FEATURE-003); the solution restructure into `src/` + `.slnx` (FEATURE-001 — this feature assumes projects already live under `src/`); any change to the four core encryption services or the binary format; CI, installers, code signing; publishing the Desktop/Tools projects to NuGet.

## Prerequisites
- FEATURE-001 completed: projects already under `src/`, solution is `Enigma.Cryptography.DataEncryption.slnx` with a `/src/` folder, core lib and UnitTests on `Enigma.Cryptography` 4.3.0. Each new project below must also be added to the `.slnx` `/src/` folder.

## Pinned Tools API contract (authoritative — FEATURE-003 depends on these exact shapes)
Defined in PHASE01 and consumed verbatim by the Desktop pages and the CLI. Namespace `Enigma.Cryptography.DataEncryption.Tools` unless noted.

- **Method discriminator:** reuse the core enum `Enigma.Cryptography.DataEncryption.EncryptionType` (`Pbkdf2`/`Argon2`/`Rsa`/`MLKem`) as the method selector — no parallel enum.
- **PBKDF2 default:** `public const int DataEncryptionService.DefaultPbkdf2Iterations = 600_000;` (used when the caller omits an iteration count).
- **Typed decryption failure:** `public sealed class DataDecryptionException : Exception` — thrown by the decrypt paths for all wrong-credential / tampered-payload failures (see mapping below). Not thrown for format/usage errors.
- **`IKeyGenerationService`:**
  - `AsymmetricCipherKeyPair GenerateKeyPair(KeyAlgorithm algorithm, RsaKeySize rsaKeySize = RsaKeySize.Rsa3072)`
  - `Task SaveKeyPairAsync(AsymmetricCipherKeyPair keyPair, Stream publicKeyOutput, Stream privateKeyOutput, string? privateKeyPassword = null, CancellationToken cancellationToken = default)`
  - `Task GenerateAndSaveKeyPairAsync(KeyAlgorithm algorithm, string publicKeyPath, string privateKeyPath, RsaKeySize rsaKeySize = RsaKeySize.Rsa3072, string? privateKeyPassword = null, CancellationToken cancellationToken = default)`
  - `Task<AsymmetricKeyParameter> LoadPublicKeyAsync(Stream input, CancellationToken cancellationToken = default)`
  - `Task<AsymmetricKeyParameter> LoadPrivateKeyAsync(Stream input, string? password = null, CancellationToken cancellationToken = default)`
- **`IDataEncryptionService`** — unified facade (primary entry points for both front-ends):
  - `Task EncryptFileAsync(EncryptionType method, Cipher cipher, string inputPath, string outputPath, string? password = null, int? pbkdf2Iterations = null, string? publicKeyPemPath = null, IProgress<int>? progress = null, CancellationToken cancellationToken = default)`
  - `Task DecryptFileAsync(string inputPath, string outputPath, string? password = null, string? privateKeyPemPath = null, string? keyPassword = null, IProgress<int>? progress = null, CancellationToken cancellationToken = default)`
  - Plus the granular per-method methods below (the facade delegates to them; Desktop pages with strongly-typed inputs may call them directly).

## Phases

### PHASE01 — Tools library  (Status: DONE)
**Branch:** `feature/feature-002-phase01-tools-library`

Create `src/Enigma.Cryptography.DataEncryption.Tools/` — an internal, non-packable orchestration layer consumed by the Desktop app (PHASE02) and the CLI (FEATURE-003). Modeled on `src/Enigma.LicenseManager.Tools`.

**Steps**
1. **csproj** (`Enigma.Cryptography.DataEncryption.Tools.csproj`), mirroring the blueprint Tools csproj:
   - `<TargetFramework>net8.0</TargetFramework>`, `<LangVersion>14</LangVersion>`, `<Nullable>enable</Nullable>`, `<ImplicitUsings>disable</ImplicitUsings>`, `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, `<GenerateDocumentationFile>true</GenerateDocumentationFile>`, `<IsPackable>false</IsPackable>`.
   - PackageReferences: `Enigma.Cryptography` 4.3.0, `Microsoft.Extensions.DependencyInjection.Abstractions` 8.0.2. (Do NOT add `Ulid` — the blueprint uses it for license IDs; the encryption domain has none.)
   - ProjectReference to `..\Enigma.Cryptography.DataEncryption\Enigma.Cryptography.DataEncryption.csproj`.
   - Add the project to the `.slnx` `/src/` folder.
2. **Enums** (namespace `Enigma.Cryptography.DataEncryption.Tools`):
   - `KeyAlgorithm { Rsa, MlKem }` — adapts the blueprint's `LicenseAlgorithm { Rsa, MlDsa }`.
   - `RsaKeySize { Rsa2048 = 2048, Rsa3072 = 3072, Rsa4096 = 4096, Rsa8192 = 8192 }` — copy verbatim from `src/Enigma.LicenseManager.Tools/RsaKeySize.cs` (enum value == bit size passed to the generator).
   - (Method selection reuses the core `EncryptionType` enum — no new enum.)
3. **`IKeyGenerationService` + `KeyGenerationService`** — adapt from the blueprint (`IKeyGenerationService.cs` / `KeyGenerationService.cs`), signatures per the pinned contract above:
   - `GenerateKeyPair` — `switch`: `Rsa => new PublicKeyServiceFactory().CreateRsaService().GenerateKeyPair((int)rsaKeySize)`; `MlKem => new MLKemServiceFactory().CreateKem1024().GenerateKeyPair()`. Both return `Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair` (`.Public`/`.Private` are `AsymmetricKeyParameter`).
   - `SaveKeyPairAsync` — public key always `PemUtils.SaveKey(key, stream)`; private key `PemUtils.SavePrivateKey(key, stream, password, "AES-256-CBC")` when password non-empty else `PemUtils.SaveKey`. Reuse the blueprint's `WritePemAsync` helper (PEM-encode to `MemoryStream`, then `CopyToAsync`), `const string PrivateKeyEncryptionAlgorithm = "AES-256-CBC"`.
   - `GenerateAndSaveKeyPairAsync` — owns its own async `FileStream`s (`useAsync: true`), calls `SaveKeyPairAsync`. Exact signature per the pinned contract.
   - **Key-loading helpers** (new vs blueprint, needed by the Decrypt path): `LoadPublicKeyAsync(Stream)` → `PemUtils.LoadKey`; `LoadPrivateKeyAsync(Stream, string? password)` → `PemUtils.LoadPrivateKey(stream, password ?? string.Empty)`. **Always use `LoadPrivateKey` for private keys** — a plain RSA private PEM decodes to a keypair that `LoadKey` rejects (blueprint `LicenseGenerationService.cs:84-88`). `PemUtils` methods are synchronous; read on the caller's thread and keep file I/O async. (Verified `PemUtils` surface, all typed on `AsymmetricKeyParameter`: `SaveKey(key, Stream)`, `SavePrivateKey(key, Stream, password, algorithm)`, `LoadKey(Stream)`, `LoadPrivateKey(Stream, password)`.)
4. **`IDataEncryptionService` + `DataEncryptionService`** — DI-friendly file→file wrapper over the four core services (`Pbkdf2/Argon2/Rsa/MLKemDataEncryptionService`, plain classes newed up internally, each instantiating the `Enigma.Cryptography` factories itself — the wrapper does not inject them). Progress is `IProgress<int>` (percent) to match the core services.
   - **Unified facade (pinned contract):**
     - `EncryptFileAsync(EncryptionType method, Cipher cipher, string inputPath, string outputPath, string? password = null, int? pbkdf2Iterations = null, string? publicKeyPemPath = null, IProgress<int>? progress = null, CT)` — validates that the credential required by `method` is present (password for PBKDF2/Argon2; `publicKeyPemPath` for RSA/ML-KEM, loaded via `LoadPublicKeyAsync`), then delegates to the matching per-method method. PBKDF2 uses `pbkdf2Iterations ?? DefaultPbkdf2Iterations`. Argon2 uses its default params (10/4/16) and UTF-8-encodes the password to `byte[]`.
     - `DecryptFileAsync(string inputPath, string outputPath, string? password = null, string? privateKeyPemPath = null, string? keyPassword = null, IProgress<int>? progress = null, CT)` — see decrypt dispatch below.
   - **Granular per-method methods** (facade + Desktop pages call these):
     - `EncryptWithPbkdf2Async(string inPath, string outPath, Cipher cipher, string password, int iterations, IProgress<int>?, CT)`
     - `EncryptWithArgon2Async(string inPath, string outPath, Cipher cipher, byte[] password, int iterations = 10, int parallelism = 4, int memoryPowOfTwo = 16, IProgress<int>?, CT)`
     - `EncryptWithRsaAsync(string inPath, string outPath, Cipher cipher, AsymmetricKeyParameter publicKey, IProgress<int>?, CT)`
     - `EncryptWithMlKemAsync(string inPath, string outPath, Cipher cipher, AsymmetricKeyParameter publicKey, IProgress<int>?, CT)`
   - **Decrypt dispatch:** each core `DecryptAsync` validates the header's type byte against its own `EncryptionType`, so the wrapper must **peek the file's 3rd byte** (index 2, after the `0xec 0xde` identifier) to select the service, then seek back to 0. Provide a `DetectEncryptionType(Stream)` helper returning the `EncryptionType`. `DecryptFileAsync` uses it to require the matching credential (password `string` for PBKDF2/Argon2 — UTF-8 to `byte[]` for Argon2; private key loaded via `LoadPrivateKeyAsync(stream, keyPassword)` for RSA/ML-KEM) and delegate to the correct core `DecryptAsync`. If the supplied credential type does not match the detected method, throw `ArgumentException` (a usage error, NOT `DataDecryptionException`).
   - Each method opens async `FileStream`s (`useAsync: true`) for input/output and delegates to the matching core service.
5. **`DataDecryptionException` + failure mapping (pinned):** define `public sealed class DataDecryptionException : Exception` (message + inner). The decrypt paths catch and wrap the following into it: the GCM authentication-tag failure thrown by `Enigma.Cryptography.BlockCiphers` on a wrong password / tampered ciphertext (expected `Org.BouncyCastle.Crypto.InvalidCipherTextException` — **confirm the exact type by reading the resolved package before implementing**), and the RSA/ML-KEM fingerprint-mismatch `InvalidOperationException` (verified in-repo: `RsaDataEncryptionService.cs:238`, `MLKemDataEncryptionService.cs`). **Do NOT wrap** `InvalidDataException` (corrupt/unsupported header — a format error), `ArgumentException` (usage), or `OperationCanceledException` — these propagate as-is so the CLI can map them to a general error / cancellation. Cover the wrapping with a wrong-credential test.
6. **`ServiceCollectionExtensions`** — `namespace Microsoft.Extensions.DependencyInjection` (ReSharper `CheckNamespace` disable comment), `public static IServiceCollection AddDataEncryptionTools(this IServiceCollection services)` registering `IKeyGenerationService`/`IDataEncryptionService` as singletons (both are stateless). Adapts blueprint `AddLicenseTools`.
7. **Unit tests** in `src/UnitTests` (xUnit v3): keygen + PEM roundtrip for RSA (2048 minimum) and ML-KEM-1024, unencrypted and password-encrypted private keys; encrypt→decrypt file roundtrip for each of the four methods against at least one cipher, plus one test covering a non-AES cipher; a wrong-password/wrong-key decrypt test asserting `DataDecryptionException`. **ML-KEM PEM roundtrip test is the gate for the risk below.**

**Acceptance criteria**
- [x] `dotnet build src/Enigma.Cryptography.DataEncryption.Tools/Enigma.Cryptography.DataEncryption.Tools.csproj` succeeds with **0 warnings** (TreatWarningsAsErrors).
- [x] `IKeyGenerationService` generates RSA {2048,3072,4096,8192} and ML-KEM-1024 pairs and exposes the pinned load/save/generate-and-save signatures; `IDataEncryptionService` exposes the unified `EncryptFileAsync`/`DecryptFileAsync` facade, the four granular encrypt methods, and header-driven decrypt.
- [x] `DataDecryptionException` is defined and thrown for wrong-credential / tampered-payload failures; `InvalidDataException`/`ArgumentException`/`OperationCanceledException` propagate unwrapped. `DefaultPbkdf2Iterations` constant defined.
- [x] `AddDataEncryptionTools()` lives in `Microsoft.Extensions.DependencyInjection` and registers both services.
- [x] Tests pass via `dotnet run --project src/UnitTests/UnitTests.csproj`, including: keygen+PEM roundtrip (RSA + ML-KEM, plain + encrypted private key), encrypt/decrypt roundtrip per method, and a wrong-credential test asserting `DataDecryptionException`.
- [x] The project is added to the `.slnx` `/src/` folder.
- [x] ML-KEM PEM support is either proven by a passing roundtrip test OR the DER/raw fallback (see Risks) is implemented and covered by tests, with the chosen path documented in the completion doc. **(Proven — standard `PemUtils` PEM path works for ML-KEM-1024; no DER fallback needed.)**
- [x] `docs/roadmap.md` PHASE01 row set to `DONE` and completion doc `docs/done/FEATURE-002-PHASE01.md` written.

### PHASE02 — Desktop shell  (Status: DONE)
**Branch:** `feature/feature-002-phase02-desktop-shell`

Create `src/Enigma.Cryptography.DataEncryption.Desktop/` — the Avalonia 12 host, DI wiring, Carbon shell, config, and empty page placeholders. Modeled on `src/Enigma.LicenseManager.Desktop`.

**Steps**
1. **csproj**, mirroring the blueprint Desktop csproj exactly except names and dropping `Ulid`:
   - `<OutputType>WinExe</OutputType>`, `<TargetFramework>net10.0</TargetFramework>`, `<Nullable>enable</Nullable>`, `<LangVersion>14</LangVersion>`, `<AvaloniaUseCompiledBindingsByDefault>true</AvaloniaUseCompiledBindingsByDefault>`.
   - Packages: `Avalonia`, `Avalonia.Desktop`, `Avalonia.Themes.Fluent`, `Avalonia.Fonts.Inter` all **12.0.5**; `AvaloniaUI.DiagnosticsSupport` **2.2.3** (Debug-gated `IncludeAssets`/`PrivateAssets` as in the blueprint); `CommunityToolkit.Mvvm` **8.4.2**; `Carbon.Avalonia.Desktop` **0.2.0**; `Enigma.Cryptography` **4.3.0**; `Microsoft.Extensions.Hosting` **10.0.9**; `NLog` **6.1.3**; `NLog.Extensions.Logging` **6.1.3**; `PhosphorIconsAvalonia` **1.2.0**. (No `Ulid`.)
   - ProjectReferences to core lib and `..\Enigma.Cryptography.DataEncryption.Tools\...`.
   - `NLog.config` copied `PreserveNewest`.
   - Add to `.slnx` `/src/` folder.
2. **`Program.cs`** — copy the blueprint pattern: `internal static IHost? AppHost`, `[STAThread] Main`, the Linux DBus `TaskCanceledException` swallow, `ConfigurationSetup.GetConfigFilePath()/EnsureConfigFileExists`, `Host.CreateDefaultBuilder(args)` → `ConfigureAppConfiguration(AddJsonFile(configPath, optional:true))` → `ConfigureServices`: `AddLogging(ClearProviders + AddNLog)`, `AddAppConfiguration`, `AddCarbonServices`, **`AddDataEncryptionTools()`**, `AddPagesAndViewModels`; `AppHost.Start()`; `BuildAvaloniaApp().StartWithClassicDesktopLifetime(args)`; then the Windows sync-context reset + `StopAsync`/`Dispose`. `BuildAvaloniaApp`: `AppBuilder.Configure<App>().UsePlatformDetect()` + `#if DEBUG .WithDeveloperTools()` + `.WithInterFont().LogToTrace()`.
3. **`ConfigurationSetup.cs`** — adapt from the blueprint but **use `Environment.SpecialFolder.ApplicationData`** (not `UserProfile` + `.config`) → `Path.Combine(GetFolderPath(ApplicationData), "EnigmaDataEncryption", "config.json")` for tri-platform correctness. Keep `EnsureConfigFileExists` (seed default JSON) and `SaveTheme`. Default JSON section `DefaultPaths` with `Keys`, `Files` (output/target dir for encrypted/decrypted files), `Theme: "Dark"`.
4. **`Models/DefaultPathsOptions.cs`** — `SectionName = "DefaultPaths"`, `string Keys`, `string Files`, `string Theme = "Dark"`.
5. **`ServiceCollectionExtensions.cs`** — C# 14 `extension(IServiceCollection services)` block with `AddAppConfiguration(IConfiguration)` (Configure `DefaultPathsOptions`), `AddCarbonServices()`, `AddPagesAndViewModels()` (MainWindow singleton; page **Views transient**, page **VMs singleton**; register the three pages: GenerateKeys, Encrypt, Decrypt). **`AddCarbonServices` must register exactly the Carbon services the blueprint's `AddCarbonServices` registers — verify against `src/Enigma.LicenseManager.Desktop/ServiceCollectionExtensions.cs` and register that set (e.g. `IFileDialogService`, `IFolderDialogService`, `IContentDialogService`, `IInfoBarService`, `IOverlayService`). Do NOT register `INavigationService` unless the blueprint actually does — navigation is driven by the Carbon `NavigationView`'s own `Navigation` object and `MainWindowViewModel.Navigation.PageFactory`, not an injected navigation service.**
6. **`App.axaml`** — `FluentTheme` + merged `avares://Carbon.Avalonia.Desktop/Themes/Fluent.axaml` and `/Controls/ProgressOverlayCard.axaml`.
7. **`App.axaml.cs`** — copy blueprint: resolve `Program.AppHost?.Services ?? BuildDesignerServices()`; set `RequestedThemeVariant` from `IOptions<DefaultPathsOptions>.Theme`; resolve `MainWindow` + `MainWindowViewModel`; set window icon via `AppIconHelper` (choose an encryption-appropriate Phosphor icon, e.g. `Icon.lock_key`); register Carbon hosts: `IContentDialogService.RegisterHost(HostDialog)`, `IOverlayService.RegisterHost(HostOverlay)`, `IInfoBarService.RegisterHost(HostInfoBar)`, `IFileDialogService.SetStorageProvider(StorageProvider)`, `IFolderDialogService.SetStorageProvider(StorageProvider)`.
8. **`Views/MainWindow.axaml(.cs)`** — Carbon `NavigationView` shell (DockPanel; left nav bound to `Navigation.Items`/`SelectedItem`, `ContentControl` for `CurrentPage`, footer theme-toggle `Button` bound to `ToggleThemeCommand` with `ThemeToggleIcon`). Named elements `HostDialog`, `HostOverlay`, `HostInfoBar` must exist for the App registration above.
9. **`ViewModels/MainWindowViewModel.cs`** — adapt blueprint: inject `IServiceProvider` + Carbon services; set `Navigation.PageFactory` to resolve `PageType`/`PageViewModelType` from DI; add three `NavigationItem`s with Phosphor icons via `IconService.CreateGeometry` — "Generate Keys" (`Icon.key`), "Encrypt" (`Icon.lock_key`), "Decrypt" (`Icon.lock_key_open`); `ToggleThemeCommand` flips `RequestedThemeVariant` and calls `ConfigurationSetup.SaveTheme`.
10. **`Controls/ProgressOverlayCard.axaml(.cs)`** and **`Helpers/AppIconHelper.cs`**, **`Helpers/FileDropHelper.cs`** — copy from the blueprint (adjust namespaces only).
11. **Placeholder pages** — create empty `GenerateKeysPageView/ViewModel`, `EncryptPageView/ViewModel`, `DecryptPageView/ViewModel` (skeleton `ObservableObject` VMs, minimal axaml) so the shell builds and navigates; full behavior lands in PHASE03.
12. **`NLog.config`** — copy from the blueprint.

**Acceptance criteria**
- [x] `dotnet build src/Enigma.Cryptography.DataEncryption.Desktop/...csproj` succeeds with **0 warnings**. (Also full-solution build: 0 warnings.)
- [~] App launches, shows the Carbon NavigationView with three nav items and a working theme toggle that persists to the per-user config under `SpecialFolder.ApplicationData/EnigmaDataEncryption/config.json`. **Host boot + config bootstrap verified at runtime; visible GUI render could not be exercised on this WSL2 box (native `libfontconfig1` absent — SkiaSharp init aborts). Manual visual check left to the user; see completion doc.**
- [x] IHost is built and started in `Program.cs` before `BuildAvaloniaApp()`; `App.axaml.cs` resolves from `Program.AppHost.Services` and registers all Carbon hosts + storage provider. **(Host start proven by NLog `Hosting started`; App-side host registration is a faithful port of the working blueprint.)**
- [x] `AddDataEncryptionTools()` is invoked in the host and the Tools services are resolvable from the container.
- [x] Views are transient, page VMs singleton; compiled bindings (`x:DataType`) used on all axaml.
- [x] Project added to the `.slnx` `/src/` folder; existing PHASE01 tests still pass via `dotnet run --project src/UnitTests/UnitTests.csproj` (64 passed).
- [x] `docs/roadmap.md` PHASE02 row set to `DONE` and completion doc `docs/done/FEATURE-002-PHASE02.md` written.

### PHASE03 — Desktop pages  (Status: DONE)
**Branch:** `feature/feature-002-phase03-desktop-pages`

Implement the three functional pages. All CPU/IO-bound work goes through `IDataEncryptionService`/`IKeyGenerationService` on `Task.Run`/async, behind a `ProgressOverlayCard`, with results surfaced via `IInfoBarService`. Follow the blueprint `GenerateKeysPageViewModel` structure: hand-rolled properties (not `[ObservableProperty]`), `AsyncRelayCommand`s, `IsBusy` guard, `ValidateInputs`, browse via `IFileDialogService`.

**Steps**
1. **GenerateKeysPageViewModel / View** — adapt the blueprint `GenerateKeysPageViewModel` from RSA+ML-DSA to **RSA+ML-KEM**:
   - Inject `IKeyGenerationService`, `IFileDialogService`, `IInfoBarService`, `IOverlayService`, `IOptions<DefaultPathsOptions>`.
   - `AlgorithmOptions = ["RSA", "ML-KEM"]`; `UpdateParameterOptions()` → index 0: `["2048","3072","4096","8192"]`, index 1: `["ML-KEM-1024"]`.
   - `Password`/`ConfirmPassword` (+ `HasPasswordMismatch`/`PasswordMismatchMessage`), `PublicKeyPath`/`PrivateKeyPath` (+ error flags), `IsBusy`.
   - Browse via `IFileDialogService.ShowSaveFileDialogAsync(..., ".pem", ...)`; `GenerateKeysAsync`: guard `IsBusy`/`ValidateInputs`, show overlay, `KeyAlgorithm` from index, `RsaKeySize` parsed from `ParameterOptions[SelectedParameterIndex]` (ignored for ML-KEM), keygen on `Task.Run`, save via `SaveKeyPairAsync(keyPair, pub, priv, Password)`, result via InfoBar.
2. **EncryptPageView / ViewModel** — expose **all four methods and all four ciphers**:
   - Inputs: input file path + output file path (browse via `IFileDialogService`); `Cipher` dropdown (`AES-256-GCM` default, plus Twofish/Serpent/Camellia — bind to the core `Cipher` enum values); method dropdown (PBKDF2 / Argon2 / RSA / ML-KEM).
   - Method-specific parameter panels (visibility driven by selected method): PBKDF2 → password + iterations (default `DefaultPbkdf2Iterations`); Argon2 → password + iterations/parallelism/memoryPowOfTwo (defaults 10/4/16); RSA → public-key PEM path (browse, load via `IKeyGenerationService.LoadPublicKeyAsync`); ML-KEM → public-key PEM path (load).
   - `EncryptAsync` command: guard/validate, `IProgress<int>` bound to `ProgressOverlayCard` percent, cancel via a `CancellationTokenSource` (overlay cancel button), delegate to the matching `IDataEncryptionService.EncryptWith*Async` (or the `EncryptFileAsync` facade); success/error via InfoBar. Password strings converted to `byte[]` (UTF-8) for Argon2.
3. **DecryptPageView / ViewModel** — method/cipher come from the header, so no method picker:
   - Inputs: input (encrypted) file + output file; credential area offering **password** (string; used for both PBKDF2 and Argon2 — Argon2 password converted to bytes) OR **private-key PEM path + optional key password** (loaded via `LoadPrivateKeyAsync`, used for RSA/ML-KEM).
   - `DecryptAsync` command: use the Tools `DecryptFileAsync` facade (it peeks the type and requires the matching credential), progress + cancel as above; a `DataDecryptionException` (wrong password/key or tampered data) surfaces a distinct error InfoBar rather than crashing; an `ArgumentException` (wrong credential type supplied) surfaces a clear "wrong credential for this file" message.
4. **Config integration** — seed browse dialogs' start dir from `DefaultPathsOptions.Keys` (keys) / `DefaultPathsOptions.Files` (encrypt/decrypt I/O).
5. **Tests** — no new UI tests required (VMs are thin over already-tested Tools); if any non-trivial VM logic is added (e.g. param parsing), add focused unit tests in `src/UnitTests`.

**Acceptance criteria**
- [x] `dotnet build src/Enigma.Cryptography.DataEncryption.Desktop/...csproj` succeeds with **0 warnings**. (Also full-solution build: 0 warnings.)
- [x] Generate Keys page produces RSA {2048,3072,4096,8192} and ML-KEM-1024 PEM pairs, with optional AES-256-CBC private-key encryption, and reports success/failure via InfoBar. (Implemented; keygen/PEM paths proven by PHASE01 tests. Visible GUI render not exercised — see below.)
- [x] Encrypt page exposes **all four methods** (PBKDF2/Argon2/RSA/ML-KEM) and **all four ciphers** (AES/Twofish/Serpent/Camellia-256-GCM, AES default), with method-specific parameters, a live progress bar, and working cancel.
- [x] Decrypt page reads method+cipher from the header, accepts a password or a private-key PEM (+ key password), shows progress + cancel, and surfaces wrong-credential/tampered failures as a clear error (no crash). (`DataDecryptionException`/`ArgumentException`/`InvalidDataException`/`OperationCanceledException` each mapped to a distinct info bar.)
- [~] End-to-end manual check: keys generated on the Generate page decrypt a file encrypted with RSA and with ML-KEM on the Encrypt/Decrypt pages; a password-encrypted file roundtrips. **Could not be exercised on this WSL2 box (native `libfontconfig1` absent — SkiaSharp/font init aborts, so no window renders). Underlying crypto roundtrips for every method are covered by the PHASE01 test suite; the interactive walkthrough is left to the user. See completion doc.**
- [x] All existing tests still pass via `dotnet run --project src/UnitTests/UnitTests.csproj` (64 passed).
- [x] `docs/roadmap.md` PHASE03 row + the FEATURE-002 item row set to `DONE`; completion doc `docs/done/FEATURE-002-PHASE03.md` written.

## Risks / open items
- **ML-KEM PEM support (primary risk).** `PemUtils` (Enigma.Cryptography 4.3.0) exposes only generic `AsymmetricKeyParameter`-typed `SaveKey`/`SavePrivateKey`/`LoadKey`/`LoadPrivateKey`; the blueprint exercises these only for RSA and ML-DSA, never ML-KEM. Whether the underlying BouncyCastle PEM/SPKI/PKCS8 encoders accept `MLKemPublicKeyParameters`/`MLKemPrivateKeyParameters` is **unverified** (the generic typing is encouraging but not proof). PHASE01 must include an ML-KEM PEM save→load roundtrip test as the gate. If it fails: fall back to a DER/raw export (`SubjectPublicKeyInfoFactory`/`PrivateKeyInfoFactory` `.GetEncoded()`, or the parameters' own `GetEncoded()`), persist to a `.key`/`.der` file, and document the deviation in the completion doc.
- **GCM auth-failure exception type.** The exact type thrown on a wrong password / tampered ciphertext comes from `Enigma.Cryptography.BlockCiphers` (expected `Org.BouncyCastle.Crypto.InvalidCipherTextException`); confirm by reading the resolved package before wrapping it in `DataDecryptionException`. RSA/ML-KEM wrong-key is the in-repo fingerprint-mismatch `InvalidOperationException`; corrupt header is `InvalidDataException` (not wrapped).
- **Private-key PEM loading.** Must use `PemUtils.LoadPrivateKey(stream, password ?? "")` (never `LoadKey`) for RSA/ML-KEM private keys — a plain private-key PEM decodes to an `AsymmetricCipherKeyPair` that `LoadKey` rejects (blueprint `LicenseGenerationService.cs:84-88`).
- **Cross-platform config path.** Deliberately using `Environment.SpecialFolder.ApplicationData` (not the blueprint's `UserProfile/.config`) so Windows/macOS/Linux each get an idiomatic location.
- **Carbon.Avalonia.Desktop 0.2.0** is an early-version library; API names (`RegisterHost`, `SetStorageProvider`, `IFileDialogService.ShowSaveFileDialogAsync` signature, `NavigationItem.PageType/PageViewModelType`, the exact `AddCarbonServices` set) are taken from the blueprint's working usage — reconcile against the blueprint's actual calls before building the shell.
- **Argon2 password type.** UI collects a string; Argon2 core API takes `byte[]` — convert via UTF-8 consistently on both encrypt and decrypt so roundtrips match.
- **Cancellation semantics.** GCM decryption authenticates only after processing; cancel should abort the stream copy but the InfoBar messaging must distinguish user-cancel from auth failure.
