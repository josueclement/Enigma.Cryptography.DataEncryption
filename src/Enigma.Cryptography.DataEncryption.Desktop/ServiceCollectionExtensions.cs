using Carbon.Avalonia.Desktop.Services;
using Enigma.Cryptography.DataEncryption.Desktop.Models;
using Enigma.Cryptography.DataEncryption.Desktop.ViewModels;
using Enigma.Cryptography.DataEncryption.Desktop.Views;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Enigma.Cryptography.DataEncryption.Desktop;

public static class ServiceCollectionExtensions
{
    extension(IServiceCollection services)
    {
        public void AddAppConfiguration(IConfiguration configuration)
        {
            _ = services.Configure<DefaultPathsOptions>(
                configuration.GetSection(DefaultPathsOptions.SectionName));
        }

        public void AddCarbonServices()
        {
            _ = services.AddSingleton<IFileDialogService, FileDialogService>();
            _ = services.AddSingleton<IFolderDialogService, FolderDialogService>();
            _ = services.AddSingleton<INavigationService, NavigationService>();
            _ = services.AddSingleton<IContentDialogService, ContentDialogService>();
            _ = services.AddSingleton<IInfoBarService, InfoBarService>();
            _ = services.AddSingleton<IOverlayService, OverlayService>();
        }

        public void AddPagesAndViewModels()
        {
            _ = services.AddSingleton<MainWindow>();
            _ = services.AddTransient<GenerateKeysPageView>();
            _ = services.AddTransient<EncryptPageView>();
            _ = services.AddTransient<DecryptPageView>();

            _ = services.AddSingleton<MainWindowViewModel>();
            _ = services.AddSingleton<GenerateKeysPageViewModel>();
            _ = services.AddSingleton<EncryptPageViewModel>();
            _ = services.AddSingleton<DecryptPageViewModel>();
        }
    }
}
