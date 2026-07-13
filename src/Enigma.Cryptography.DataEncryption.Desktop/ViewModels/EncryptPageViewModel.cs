using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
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
/// Encrypts a file with one of the four methods (PBKDF2 / Argon2 / RSA / ML-KEM) and one of the four
/// ciphers (AES / Twofish / Serpent / Camellia-256-GCM). All work is delegated to
/// <see cref="IDataEncryptionService"/> on a background thread behind a determinate progress overlay
/// with a cancel button; results are surfaced via the info bar.
/// </summary>
public class EncryptPageViewModel : ObservableObject
{
    private readonly IDataEncryptionService _dataEncryptionService;
    private readonly IFileDialogService _fileDialogService;
    private readonly IInfoBarService _infoBarService;
    private readonly IOverlayService _overlayService;
    private readonly DefaultPathsOptions _defaultPaths;

    // Parsed numeric parameters, populated by ValidateInputs so the command does not re-parse.
    private int _pbkdf2Iterations = DataEncryptionService.DefaultPbkdf2Iterations;
    private int _argon2Iterations = 10;
    private int _argon2Parallelism = 4;
    private int _argon2Memory = 16;

    public EncryptPageViewModel(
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
        BrowsePublicKeyCommand = new AsyncRelayCommand(BrowsePublicKeyAsync);
        EncryptCommand = new AsyncRelayCommand(EncryptAsync);
    }

    public AsyncRelayCommand BrowseInputCommand { get; }
    public AsyncRelayCommand BrowseOutputCommand { get; }
    public AsyncRelayCommand BrowsePublicKeyCommand { get; }
    public AsyncRelayCommand EncryptCommand { get; }

    // Display order matches the Cipher enum values used by CipherFromIndex.
    public string[] CipherOptions { get; } =
        ["AES-256-GCM", "Twofish-256-GCM", "Serpent-256-GCM", "Camellia-256-GCM"];

    private int _selectedCipherIndex;
    public int SelectedCipherIndex
    {
        get => _selectedCipherIndex;
        set => SetProperty(ref _selectedCipherIndex, value);
    }

    // Display order matches the EncryptionType values used by MethodFromIndex.
    public string[] MethodOptions { get; } = ["PBKDF2", "Argon2", "RSA", "ML-KEM"];

    private int _selectedMethodIndex;
    public int SelectedMethodIndex
    {
        get => _selectedMethodIndex;
        set
        {
            if (SetProperty(ref _selectedMethodIndex, value))
            {
                OnPropertyChanged(nameof(ShowPasswordParams));
                OnPropertyChanged(nameof(ShowPbkdf2Params));
                OnPropertyChanged(nameof(ShowArgon2Params));
                OnPropertyChanged(nameof(ShowPublicKey));
            }
        }
    }

    /// <summary>True for the password-based methods (PBKDF2 / Argon2).</summary>
    public bool ShowPasswordParams => SelectedMethodIndex is 0 or 1;

    /// <summary>True only for PBKDF2 (iteration count).</summary>
    public bool ShowPbkdf2Params => SelectedMethodIndex == 0;

    /// <summary>True only for Argon2 (iterations / parallelism / memory).</summary>
    public bool ShowArgon2Params => SelectedMethodIndex == 1;

    /// <summary>True for the public-key methods (RSA / ML-KEM).</summary>
    public bool ShowPublicKey => SelectedMethodIndex is 2 or 3;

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
            {
                PasswordHasError = false;
                OnPropertyChanged(nameof(HasPasswordMismatch));
                OnPropertyChanged(nameof(PasswordMismatchMessage));
            }
        }
    }

    private string? _confirmPassword;
    public string? ConfirmPassword
    {
        get => _confirmPassword;
        set
        {
            if (SetProperty(ref _confirmPassword, value))
            {
                OnPropertyChanged(nameof(HasPasswordMismatch));
                OnPropertyChanged(nameof(PasswordMismatchMessage));
            }
        }
    }

    public bool HasPasswordMismatch =>
        !string.IsNullOrEmpty(Password) &&
        !string.IsNullOrEmpty(ConfirmPassword) &&
        Password != ConfirmPassword;

    public string? PasswordMismatchMessage =>
        HasPasswordMismatch ? "Passwords do not match" : null;

    private string _pbkdf2IterationsText =
        DataEncryptionService.DefaultPbkdf2Iterations.ToString(CultureInfo.InvariantCulture);
    public string Pbkdf2IterationsText
    {
        get => _pbkdf2IterationsText;
        set
        {
            if (SetProperty(ref _pbkdf2IterationsText, value))
                Pbkdf2IterationsHasError = false;
        }
    }

    private string _argon2IterationsText = "10";
    public string Argon2IterationsText
    {
        get => _argon2IterationsText;
        set
        {
            if (SetProperty(ref _argon2IterationsText, value))
                Argon2IterationsHasError = false;
        }
    }

    private string _argon2ParallelismText = "4";
    public string Argon2ParallelismText
    {
        get => _argon2ParallelismText;
        set
        {
            if (SetProperty(ref _argon2ParallelismText, value))
                Argon2ParallelismHasError = false;
        }
    }

    private string _argon2MemoryText = "16";
    public string Argon2MemoryText
    {
        get => _argon2MemoryText;
        set
        {
            if (SetProperty(ref _argon2MemoryText, value))
                Argon2MemoryHasError = false;
        }
    }

    private string? _publicKeyPath;
    public string? PublicKeyPath
    {
        get => _publicKeyPath;
        set
        {
            if (SetProperty(ref _publicKeyPath, value))
                PublicKeyPathHasError = false;
        }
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

    private bool _passwordHasError;
    public bool PasswordHasError
    {
        get => _passwordHasError;
        set => SetProperty(ref _passwordHasError, value);
    }

    private bool _pbkdf2IterationsHasError;
    public bool Pbkdf2IterationsHasError
    {
        get => _pbkdf2IterationsHasError;
        set => SetProperty(ref _pbkdf2IterationsHasError, value);
    }

    private bool _argon2IterationsHasError;
    public bool Argon2IterationsHasError
    {
        get => _argon2IterationsHasError;
        set => SetProperty(ref _argon2IterationsHasError, value);
    }

    private bool _argon2ParallelismHasError;
    public bool Argon2ParallelismHasError
    {
        get => _argon2ParallelismHasError;
        set => SetProperty(ref _argon2ParallelismHasError, value);
    }

    private bool _argon2MemoryHasError;
    public bool Argon2MemoryHasError
    {
        get => _argon2MemoryHasError;
        set => SetProperty(ref _argon2MemoryHasError, value);
    }

    private bool _publicKeyPathHasError;
    public bool PublicKeyPathHasError
    {
        get => _publicKeyPathHasError;
        set => SetProperty(ref _publicKeyPathHasError, value);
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
            "Select File to Encrypt", false, _defaultPaths.Files, "", null);
        if (paths.Any())
            InputFilePath = paths.First();
    }

    private async Task BrowseOutputAsync()
    {
        var path = await _fileDialogService.ShowSaveFileDialogAsync(
            "Save Encrypted File", _defaultPaths.Files, "encrypted.enc", ".enc", true, null);
        if (path is not null)
            OutputFilePath = path;
    }

    private async Task BrowsePublicKeyAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Select Public Key", false, _defaultPaths.Keys, "", null);
        if (paths.Any())
            PublicKeyPath = paths.First();
    }

    private bool ValidateInputs()
    {
        InputFilePathHasError = string.IsNullOrWhiteSpace(InputFilePath) || !File.Exists(InputFilePath);
        OutputFilePathHasError = string.IsNullOrWhiteSpace(OutputFilePath);

        // Reset the conditional flags; only the ones relevant to the selected method are re-checked below.
        PasswordHasError = false;
        Pbkdf2IterationsHasError = false;
        Argon2IterationsHasError = false;
        Argon2ParallelismHasError = false;
        Argon2MemoryHasError = false;
        PublicKeyPathHasError = false;

        switch (MethodFromIndex(SelectedMethodIndex))
        {
            case EncryptionType.Pbkdf2:
                PasswordHasError = string.IsNullOrEmpty(Password);
                Pbkdf2IterationsHasError = !TryParsePositive(Pbkdf2IterationsText, out _pbkdf2Iterations);
                break;
            case EncryptionType.Argon2:
                PasswordHasError = string.IsNullOrEmpty(Password);
                Argon2IterationsHasError = !TryParsePositive(Argon2IterationsText, out _argon2Iterations);
                Argon2ParallelismHasError = !TryParsePositive(Argon2ParallelismText, out _argon2Parallelism);
                Argon2MemoryHasError = !TryParsePositive(Argon2MemoryText, out _argon2Memory);
                break;
            case EncryptionType.Rsa:
            case EncryptionType.MLKem:
                PublicKeyPathHasError = string.IsNullOrWhiteSpace(PublicKeyPath) || !File.Exists(PublicKeyPath);
                break;
        }

        return !(InputFilePathHasError || OutputFilePathHasError || HasPasswordMismatch ||
                 PasswordHasError || Pbkdf2IterationsHasError || Argon2IterationsHasError ||
                 Argon2ParallelismHasError || Argon2MemoryHasError || PublicKeyPathHasError);
    }

    private async Task EncryptAsync()
    {
        if (IsBusy) return;
        if (!ValidateInputs()) return;

        IsBusy = true;
        using var cts = new CancellationTokenSource();
        var card = ProgressOverlayFactory.CreateCancellable("Encrypting", cts);
        await _overlayService.ShowAsync(card);
        var progress = new Progress<int>(p => card.Progress = p);

        try
        {
            var cipher = CipherFromIndex(SelectedCipherIndex);
            var method = MethodFromIndex(SelectedMethodIndex);
            var input = InputFilePath!;
            var output = OutputFilePath!;

            switch (method)
            {
                case EncryptionType.Pbkdf2:
                    await Task.Run(() => _dataEncryptionService.EncryptFileAsync(
                        EncryptionType.Pbkdf2, cipher, input, output,
                        password: Password, pbkdf2Iterations: _pbkdf2Iterations,
                        progress: progress, cancellationToken: cts.Token));
                    break;
                case EncryptionType.Argon2:
                    // The facade only uses Argon2's default params; the granular method honors the custom ones.
                    var argon2Password = Encoding.UTF8.GetBytes(Password!);
                    await Task.Run(() => _dataEncryptionService.EncryptWithArgon2Async(
                        input, output, cipher, argon2Password,
                        _argon2Iterations, _argon2Parallelism, _argon2Memory,
                        progress, cts.Token));
                    break;
                case EncryptionType.Rsa:
                    await Task.Run(() => _dataEncryptionService.EncryptFileAsync(
                        EncryptionType.Rsa, cipher, input, output,
                        publicKeyPemPath: PublicKeyPath, progress: progress, cancellationToken: cts.Token));
                    break;
                case EncryptionType.MLKem:
                    await Task.Run(() => _dataEncryptionService.EncryptFileAsync(
                        EncryptionType.MLKem, cipher, input, output,
                        publicKeyPemPath: PublicKeyPath, progress: progress, cancellationToken: cts.Token));
                    break;
            }

            await _overlayService.HideAsync();
            await _infoBarService.ShowAsync(bar =>
            {
                bar.Title = "Success";
                bar.Message = "File encrypted successfully.";
                bar.Severity = InfoBarSeverity.Success;
            });
        }
        catch (OperationCanceledException)
        {
            await _overlayService.HideAsync();
            await _infoBarService.ShowAsync(bar =>
            {
                bar.Title = "Cancelled";
                bar.Message = "Encryption was cancelled.";
                bar.Severity = InfoBarSeverity.Warning;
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

    private static EncryptionType MethodFromIndex(int index) => index switch
    {
        0 => EncryptionType.Pbkdf2,
        1 => EncryptionType.Argon2,
        2 => EncryptionType.Rsa,
        _ => EncryptionType.MLKem
    };

    private static Cipher CipherFromIndex(int index) => index switch
    {
        0 => Cipher.Aes256Gcm,
        1 => Cipher.Twofish256Gcm,
        2 => Cipher.Serpent256Gcm,
        _ => Cipher.Camellia256Gcm
    };

    private static bool TryParsePositive(string? text, out int value)
        => int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out value) && value > 0;
}
