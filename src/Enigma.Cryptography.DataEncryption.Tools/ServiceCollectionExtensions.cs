using System;
using Enigma.Cryptography.DataEncryption.Tools;

// ReSharper disable once CheckNamespace — intentionally placed in the DI namespace for discoverability.
namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Dependency-injection registration for the Enigma data-encryption tools.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers the data-encryption tooling services — <see cref="IKeyGenerationService"/> and
    /// <see cref="IDataEncryptionService"/> — as singletons. Both are stateless.
    /// </summary>
    /// <param name="services">The service collection to add the registrations to.</param>
    /// <returns>The same service collection, for chaining.</returns>
    public static IServiceCollection AddDataEncryptionTools(this IServiceCollection services)
    {
        if (services is null) throw new ArgumentNullException(nameof(services));

        services.AddSingleton<IKeyGenerationService, KeyGenerationService>();
        services.AddSingleton<IDataEncryptionService, DataEncryptionService>();
        return services;
    }
}
