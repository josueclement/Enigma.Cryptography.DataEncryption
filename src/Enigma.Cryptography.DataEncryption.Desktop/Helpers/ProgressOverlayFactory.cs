using System.Threading;
using Avalonia.Controls;
using Avalonia.Layout;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.DataEncryption.Desktop.Controls;

namespace Enigma.Cryptography.DataEncryption.Desktop.Helpers;

/// <summary>
/// Builds a determinate <see cref="ProgressOverlayCard"/> whose content is a Cancel button wired to a
/// <see cref="CancellationTokenSource"/>. Used by the Encrypt and Decrypt pages, which stream a file with
/// percent progress and support user cancellation. The card is created in the view model because the
/// overlay host lives in the main window and does not share the page's data context, so its Cancel button
/// is bound imperatively rather than through XAML.
/// </summary>
public static class ProgressOverlayFactory
{
    public static ProgressOverlayCard CreateCancellable(string title, CancellationTokenSource cts)
        => new()
        {
            Title = title,
            Message = "Working...",
            IsIndeterminate = false,
            Minimum = 0,
            Maximum = 100,
            Content = new Button
            {
                Content = "Cancel",
                HorizontalAlignment = HorizontalAlignment.Center,
                Command = new RelayCommand(() =>
                {
                    if (!cts.IsCancellationRequested)
                        cts.Cancel();
                })
            }
        };
}
