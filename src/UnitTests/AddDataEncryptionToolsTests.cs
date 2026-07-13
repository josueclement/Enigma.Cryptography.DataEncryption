using Enigma.Cryptography.DataEncryption.Tools;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace UnitTests;

public class AddDataEncryptionToolsTests
{
    [Fact]
    public void AddDataEncryptionTools_RegistersBothServices()
    {
        var services = new ServiceCollection();

        services.AddDataEncryptionTools();

        using var provider = services.BuildServiceProvider();
        Assert.NotNull(provider.GetService<IKeyGenerationService>());
        Assert.NotNull(provider.GetService<IDataEncryptionService>());
    }

    [Fact]
    public void AddDataEncryptionTools_RegistersServicesAsSingletons()
    {
        var services = new ServiceCollection();

        services.AddDataEncryptionTools();

        using var provider = services.BuildServiceProvider();
        Assert.Same(provider.GetRequiredService<IKeyGenerationService>(),
            provider.GetRequiredService<IKeyGenerationService>());
        Assert.Same(provider.GetRequiredService<IDataEncryptionService>(),
            provider.GetRequiredService<IDataEncryptionService>());
    }
}
