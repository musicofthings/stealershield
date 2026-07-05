using Microsoft.Extensions.DependencyInjection;
using StealerShield.Core.Abstractions;
using StealerShield.Core.Security;
using StealerShield.Platform.MacOS.Monitoring;
using StealerShield.Platform.MacOS.Security;
using StealerShield.Platform.MacOS.Services;

namespace StealerShield.Platform.MacOS;

/// <summary>
/// One-call registration of the macOS platform implementations against the Core abstractions.
/// The Agent/Api composition roots call this on macOS; the Windows equivalents register the
/// in-tree Windows classes.
/// </summary>
public static class MacPlatformModule
{
    public static IServiceCollection AddStealerShieldMacOS(this IServiceCollection services, string? esfSocketPath = null)
    {
        services.AddSingleton<IPathClassifier, MacPathClassifier>();
        services.AddSingleton<IPrivilegeChecker, MacPrivilegeChecker>();
        services.AddSingleton<ISignerVerifier, MacSignerVerifier>();

        // Single shared EndpointSecurity stream feeding both the process and credential monitors.
        services.AddSingleton(new EndpointSecurityStream(esfSocketPath));

        services.AddSingleton<IHardeningAssessor, MacHardeningAssessmentService>();
        services.AddSingleton<IProcessMonitor, MacProcessMonitor>();
        services.AddSingleton<ICredentialStoreMonitor, MacKeychainCredentialMonitor>();
        services.AddSingleton<IPersistenceMonitor, MacPersistenceMonitor>();
        return services;
    }
}
