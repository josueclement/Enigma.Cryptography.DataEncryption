# FEATURE-002 PHASE03 — Desktop pages — Completion record

## Summary
Implemented the three functional pages of the Avalonia desktop app on top of the PHASE02 shell,
turning the empty placeholder view models into working UI over the PHASE01 Tools library:

- **Generate Keys** — RSA {2048/3072/4096/8192} or ML-KEM-1024 key-pair generation with optional
  AES-256-CBC private-key encryption, saved to PEM. A near-verbatim port of the blueprint
  `GenerateKeysPageViewModel`, adapted from RSA+ML-DSA to **RSA+ML-KEM**.
- **Encrypt** — all four methods (PBKDF2 / Argon2 / RSA / ML-KEM) and all four ciphers
  (AES / Twofish / Serpent / Camellia-256-GCM, AES default), with method-specific parameter panels,
  a determinate progress bar and a working cancel button.
- **Decrypt** — header-driven (no method picker); accepts a password *or* a private-key PEM
  (+ optional key password), with progress + cancel, and maps each failure mode to a distinct
  info bar.

Each page follows the blueprint VM shape: hand-rolled `SetProperty` properties (no
`[ObservableProperty]`), `AsyncRelayCommand`s, an `IsBusy` guard, `ValidateInputs()`, browse via
`IFileDialogService`, overlay via `IOverlayService`, results via `IInfoBarService`. All CPU/IO work
runs on `Task.Run` behind the overlay so the UI thread stays responsive.

## Files / modules touched
**Modified** (all under `src/Enigma.Cryptography.DataEncryption.Desktop/`):
- `ViewModels/GenerateKeysPageViewModel.cs` — full VM. `AlgorithmOptions = ["RSA","ML-KEM"]`;
  `UpdateParameterOptions()` → index 0 `["2048","3072","4096","8192"]`, index 1 `["ML-KEM-1024"]`;
  `Password`/`ConfirmPassword` (+ mismatch), key paths (+ error flags), `IsBusy`. `GenerateKeysAsync`
  maps index→`KeyAlgorithm`, parses `RsaKeySize` from the selected parameter (ignored for ML-KEM),
  runs `GenerateKeyPair` on `Task.Run`, saves via `SaveKeyPairAsync(keyPair, pub, priv, Password)`
  behind an **indeterminate** overlay, reports via InfoBar.
- `Views/GenerateKeysPageView.axaml` — `SettingsCardExpander` sections (Algorithm / Private Key
  Protection / Output Files), `TextEditor` fields with `FileDropHelper.IsEnabled`, Browse buttons in
  `ActionContent`, compiled bindings (`x:DataType`).
- `ViewModels/EncryptPageViewModel.cs` — full VM. `CipherOptions` (4) + `MethodOptions` (4) with
  index→enum maps; `Show*` visibility flags drive the method-specific panels; password + confirm,
  PBKDF2 iterations, Argon2 iterations/parallelism/memory, public-key path — each with inline
  validation flags. `EncryptAsync` shows a **determinate** overlay with a Cancel button, binds an
  `IProgress<int>` to the card, and dispatches: PBKDF2 & RSA & ML-KEM via the `EncryptFileAsync`
  facade, **Argon2 via the granular `EncryptWithArgon2Async`** (the facade only uses Argon2's default
  params). All on `Task.Run` with the cancellation token.
- `Views/EncryptPageView.axaml` — Files / Algorithm / (Password | PBKDF2 | Argon2 | Public Key)
  panels toggled by the `Show*` flags, `TextEditor` fields + validation, Encrypt button.
- `ViewModels/DecryptPageViewModel.cs` — full VM. Input/output paths, `Password`, `PrivateKeyPath`,
  `KeyPassword`; `ValidateInputs` requires the file to exist, an output path, and at least one
  credential. `DecryptAsync` calls the `DecryptFileAsync` facade (which peeks the header type and
  validates the credential) behind a determinate overlay + cancel, and maps:
  `OperationCanceledException` → "Cancelled" (warning); `DataDecryptionException` → "Decryption
  failed" (wrong password/key or tampered); `ArgumentException` → "Wrong credential"; `InvalidDataException`
  → "Unsupported file"; anything else → "Error".
- `Views/DecryptPageView.axaml` — Files + Credential (password *or* private key + key password)
  panels, a credential-missing hint, Decrypt button.

**Created:**
- `Helpers/ProgressOverlayFactory.cs` — small static factory that builds a determinate
  `ProgressOverlayCard` whose `Content` is a Cancel button wired to a `CancellationTokenSource`.
  Shared by the Encrypt and Decrypt pages (see *Deviations*).

**Modified (docs):**
- `docs/roadmap.md` — PHASE03 row and the FEATURE-002 item row → `DONE`.
- `docs/plan/FEATURE-002.md` — PHASE03 header, top-of-file status, and acceptance checkboxes.

## Deviations & follow-ups
- **`ProgressOverlayFactory` helper (new, beyond the blueprint).** The blueprint has *no* page that
  streams a file with **determinate** progress + cancel — its only overlay use is the indeterminate
  keygen spinner. Encrypt and Decrypt both need the determinate-progress-plus-cancel card, so the
  wiring was factored into one small helper rather than duplicated. The card (and its Cancel button)
  is built in the VM because the overlay host lives in `MainWindow` and does not share the page's
  data context, so the button's command is bound imperatively — consistent with how the blueprint
  already `new`s up a `ProgressOverlayCard` inside its VM.
- **Confirm-password field added on the Encrypt page (PBKDF2/Argon2), beyond the plan's literal
  input list.** A typo'd *encryption* password yields a permanently unrecoverable file, so the page
  mirrors the blueprint keygen's password/confirm pair. Low cost, prevents data loss. (The Decrypt
  page has no confirm field — a wrong password there simply fails to decrypt.)
- **Encrypt dispatch is mixed (facade + granular) by necessity.** PBKDF2 (custom iteration count),
  RSA and ML-KEM (public key loaded from the path by the facade) use `EncryptFileAsync`; Argon2 uses
  the granular `EncryptWithArgon2Async` because the facade hard-codes Argon2's default 10/4/16 and the
  page exposes those as editable parameters.
- **No new automated tests** (per plan step 5: "no new UI tests required — VMs are thin over
  already-tested Tools"). The added VM logic is limited to switch-expression enum maps and
  `int.TryParse` validation; the crypto paths every command invokes are already covered by the 64
  PHASE01 tests (per-method encrypt→decrypt roundtrips + wrong-credential). No Desktop→UnitTests
  reference was introduced (would mean referencing a `WinExe` and adding Avalonia to the test host).
- **End-to-end GUI walkthrough not exercised here (environment blocker, not a code defect).** As in
  PHASE02, the app cannot render on this WSL2 box: the native `libfontconfig.so.1` is absent
  (`ldconfig -p` confirms), so Avalonia's SkiaSharp/font init aborts before a window is shown. The
  Desktop project **builds with 0 warnings** and — because `AvaloniaUseCompiledBindingsByDefault` is
  on — the build compiles and validates every `{Binding}` against each view's `x:DataType`, so all
  bindings and Carbon control properties (`SettingsCardExpander`, `TextEditor.ActionContent /
  HasValidationError / ValidationErrorMessage`, etc.) are confirmed to resolve. **Manual check left
  to the user:** on Windows (fontconfig native) or after `sudo apt install -y libfontconfig1` on
  Linux, generate an RSA and an ML-KEM key pair, then confirm a file encrypted with each (and one
  password-encrypted file) roundtrips through the Encrypt/Decrypt pages, and that cancel + the
  wrong-credential info bars behave.
- **Line endings:** not assessed as part of this dev; no CRLF normalization performed (house policy
  is recommendation-only). No action taken.

## Build / test evidence
- `dotnet build src/Enigma.Cryptography.DataEncryption.Desktop/Enigma.Cryptography.DataEncryption.Desktop.csproj`
  → **Build succeeded, 0 Warning(s), 0 Error(s)** (net10.0; `TreatWarningsAsErrors`).
- `dotnet build Enigma.Cryptography.DataEncryption.slnx` (full solution) → **Build succeeded,
  0 Warning(s), 0 Error(s)** — core lib (netstandard2.0 + net8.0), Tools (net8.0), Desktop (net10.0),
  UnitTests (net10.0).
- `dotnet run --project src/UnitTests/UnitTests.csproj` → **Total: 64, Failed: 0, Skipped: 0**
  (all existing tests still pass; no new tests added).
- Compiled-binding validation: passes as part of the Desktop build (bindings checked against
  `x:DataType`), covering the Carbon control usage on all three pages.
