using System.Runtime.Versioning;
using Microsoft.Extensions.DependencyInjection;
using StealerShield.Core.Abstractions;
using StealerShield.Core.Security;
using StealerShield.Platform.Windows.Monitoring;
using StealerShield.Platform.Windows.Security;
using StealerShield.Platform.Windows.Services;

namespace StealerShield.Platform.Windows;

/// <summary>
/// One-call registration of the Windows implementations (WMI process sensor, registry persistence,
/// Authenticode signer, Defender/ASR hardening) against the Core abstractions. Symmetric with
/// StealerShield.Platform.MacOS.MacPlatformModule.
/// </summary>
[SupportedOSPlatform("windows")]
public static class WindowsPlatformModule
{
    public static IServiceCollection AddStealerShieldWindows(this IServiceCollection services)
    {
        services.AddSingleton<IPathClassifier, PathClassifier>();
        services.AddSingleton<IPrivilegeChecker, WindowsPrivilegeChecker>();
        services.AddSingleton<ISignerVerifier, SignerVerifier>();

        services.AddSingleton<IHardeningAssessor, HardeningAssessmentService>();
        services.AddSingleton<IProcessMonitor, ProcessMonitor>();
        services.AddSingleton<ICredentialStoreMonitor, BrowserCredentialStoreMonitor>();
        services.AddSingleton<IPersistenceMonitor, PersistenceMonitor>();
        return services;
    }
}
