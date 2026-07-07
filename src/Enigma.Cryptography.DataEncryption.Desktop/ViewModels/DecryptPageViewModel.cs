using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Carbon.Avalonia.Desktop.Controls.InfoBar;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.DataEncryption.Desktop.Helpers;
using Enigma.Cryptography.DataEncryption.Desktop.Models;
using Enigma.Cryptography.DataEncryption.Tools;
using Microsoft.Extensions.Options;

namespace Enigma.Cryptography.DataEncryption.Desktop.ViewModels;

/// <summary>
/// Decrypts a file. The method and cipher are read from the file header, so there is no method picker;
/// the user supplies whichever credential the file needs — a password (PBKDF2 / Argon2) or a private-key
/// PEM (RSA / ML-KEM, with an optional key password). Work is delegated to
/// <see cref="IDataEncryptionService.DecryptFileAsync"/> on a background thread behind a determinate
/// progress overlay with a cancel button. Wrong-credential, wrong-format and cancellation cases are
/// surfaced as distinct info bars rather than crashing.
/// </summary>
public class DecryptPageViewModel : ObservableObject
{
    private readonly IDataEncryptionService _dataEncryptionService;
    private readonly IFileDialogService _fileDialogService;
    private readonly IInfoBarService _infoBarService;
    private readonly IOverlayService _overlayService;
    private readonly DefaultPathsOptions _defaultPaths;

    public DecryptPageViewModel(
        IDataEncryptionService dataEncryptionService,
        IFileDialogService fileDialogService,
        IInfoBarService infoBarService,
        IOverlayService overlayService,
        IOptions<DefaultPathsOptions> defaultPaths)
    {
        _dataEncryptionService = dataEncryptionService;
        _fileDialogService = fileDialogService;
        _infoBarService = infoBarService;
        _overlayService = overlayService;
        _defaultPaths = defaultPaths.Value;

        BrowseInputCommand = new AsyncRelayCommand(BrowseInputAsync);
        BrowseOutputCommand = new AsyncRelayCommand(BrowseOutputAsync);
        BrowsePrivateKeyCommand = new AsyncRelayCommand(BrowsePrivateKeyAsync);
        DecryptCommand = new AsyncRelayCommand(DecryptAsync);
    }

    public AsyncRelayCommand BrowseInputCommand { get; }
    public AsyncRelayCommand BrowseOutputCommand { get; }
    public AsyncRelayCommand BrowsePrivateKeyCommand { get; }
    public AsyncRelayCommand DecryptCommand { get; }

    private string? _inputFilePath;
    public string? InputFilePath
    {
        get => _inputFilePath;
        set
        {
            if (SetProperty(ref _inputFilePath, value))
                InputFilePathHasError = false;
        }
    }

    private string? _outputFilePath;
    public string? OutputFilePath
    {
        get => _outputFilePath;
        set
        {
            if (SetProperty(ref _outputFilePath, value))
                OutputFilePathHasError = false;
        }
    }

    private string? _password;
    public string? Password
    {
        get => _password;
        set
        {
            if (SetProperty(ref _password, value))
                HasCredentialError = false;
        }
    }

    private string? _privateKeyPath;
    public string? PrivateKeyPath
    {
        get => _privateKeyPath;
        set
        {
            if (SetProperty(ref _privateKeyPath, value))
                HasCredentialError = false;
        }
    }

    private string? _keyPassword;
    public string? KeyPassword
    {
        get => _keyPassword;
        set => SetProperty(ref _keyPassword, value);
    }

    // --- Validation error flags ---

    private bool _inputFilePathHasError;
    public bool InputFilePathHasError
    {
        get => _inputFilePathHasError;
        set => SetProperty(ref _inputFilePathHasError, value);
    }

    private bool _outputFilePathHasError;
    public bool OutputFilePathHasError
    {
        get => _outputFilePathHasError;
        set => SetProperty(ref _outputFilePathHasError, value);
    }

    private bool _hasCredentialError;
    public bool HasCredentialError
    {
        get => _hasCredentialError;
        set => SetProperty(ref _hasCredentialError, value);
    }

    private bool _isBusy;
    public bool IsBusy
    {
        get => _isBusy;
        set => SetProperty(ref _isBusy, value);
    }

    private async Task BrowseInputAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Select File to Decrypt", false, _defaultPaths.Files, "", null);
        if (paths.Any())
            InputFilePath = paths.First();
    }

    private async Task BrowseOutputAsync()
    {
        var path = await _fileDialogService.ShowSaveFileDialogAsync(
            "Save Decrypted File", _defaultPaths.Files, "decrypted.out", "", true, null);
        if (path is not null)
            OutputFilePath = path;
    }

    private async Task BrowsePrivateKeyAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Select Private Key", false, _defaultPaths.Keys, "", null);
        if (paths.Any())
            PrivateKeyPath = paths.First();
    }

    private bool ValidateInputs()
    {
        InputFilePathHasError = string.IsNullOrWhiteSpace(InputFilePath) || !File.Exists(InputFilePath);
        OutputFilePathHasError = string.IsNullOrWhiteSpace(OutputFilePath);

        // The method is only known once the header is read, so require at least one credential up front;
        // DecryptFileAsync validates that the supplied credential actually matches the file's method.
        HasCredentialError = string.IsNullOrEmpty(Password) && string.IsNullOrWhiteSpace(PrivateKeyPath);

        return !(InputFilePathHasError || OutputFilePathHasError || HasCredentialError);
    }

    private async Task DecryptAsync()
    {
        if (IsBusy) return;
        if (!ValidateInputs()) return;

        IsBusy = true;
        using var cts = new CancellationTokenSource();
        var card = ProgressOverlayFactory.CreateCancellable("Decrypting", cts);
        await _overlayService.ShowAsync(card);
        var progress = new Progress<int>(p => card.Progress = p);

        try
        {
            var input = InputFilePath!;
            var output = OutputFilePath!;
            var password = string.IsNullOrEmpty(Password) ? null : Password;
            var privateKeyPemPath = string.IsNullOrWhiteSpace(PrivateKeyPath) ? null : PrivateKeyPath;
            var keyPassword = string.IsNullOrEmpty(KeyPassword) ? null : KeyPassword;

            await Task.Run(() => _dataEncryptionService.DecryptFileAsync(
                input, output, password, privateKeyPemPath, keyPassword, progress, cts.Token));

            await _overlayService.HideAsync();
            await _infoBarService.ShowAsync(bar =>
            {
                bar.Title = "Success";
                bar.Message = "File decrypted successfully.";
                bar.Severity = InfoBarSeverity.Success;
            });
        }
        catch (OperationCanceledException)
        {
            await _overlayService.HideAsync();
            await _infoBarService.ShowAsync(bar =>
            {
                bar.Title = "Cancelled";
                bar.Message = "Decryption was cancelled.";
                bar.Severity = InfoBarSeverity.Warning;
            });
        }
        catch (DataDecryptionException ex)
        {
            // Wrong password / wrong key / tampered payload.
            await _overlayService.HideAsync();
            await _infoBarService.ShowAsync(bar =>
            {
                bar.Title = "Decryption failed";
                bar.Message = ex.Message;
                bar.Severity = InfoBarSeverity.Error;
            });
        }
        catch (ArgumentException ex)
        {
            // The supplied credential type does not match the file's method (e.g. a password for an
            // RSA file, or a private key for a password-based file).
            await _overlayService.HideAsync();
            await _infoBarService.ShowAsync(bar =>
            {
                bar.Title = "Wrong credential";
                bar.Message = ex.Message;
                bar.Severity = InfoBarSeverity.Error;
            });
        }
        catch (InvalidDataException ex)
        {
            // Corrupt or unsupported header — not an Enigma data-encryption file.
            await _overlayService.HideAsync();
            await _infoBarService.ShowAsync(bar =>
            {
                bar.Title = "Unsupported file";
                bar.Message = ex.Message;
                bar.Severity = InfoBarSeverity.Error;
            });
        }
        catch (Exception ex)
        {
            await _overlayService.HideAsync();
            await _infoBarService.ShowAsync(bar =>
            {
                bar.Title = "Error";
                bar.Message = ex.Message;
                bar.Severity = InfoBarSeverity.Error;
            });
        }
        finally
        {
            IsBusy = false;
        }
    }
}
