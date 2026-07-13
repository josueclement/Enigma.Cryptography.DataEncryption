using System.CommandLine;
using System.Threading.Tasks;
using Enigma.Cryptography.DataEncryption.Tools;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Enigma.Cryptography.DataEncryption.Cli;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        // IHost + DI: register the shared Tools services, then resolve them for the command handlers.
        // Host.CreateApplicationBuilder is used purely for DI; no long-running host is started.
        var builder = Host.CreateApplicationBuilder(args);
        builder.Services.AddDataEncryptionTools();
        using var host = builder.Build();

        var app = new CliApplication(
            host.Services.GetRequiredService<IKeyGenerationService>(),
            host.Services.GetRequiredService<IDataEncryptionService>());

        return await app.BuildRootCommand().Parse(args).InvokeAsync().ConfigureAwait(false);
    }
}
