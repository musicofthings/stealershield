using System.Runtime.Versioning;
using System.Security.Principal;
using StealerShield.Core.Abstractions;

namespace StealerShield.Platform.Windows.Services;

[SupportedOSPlatform("windows")]
public sealed class WindowsPrivilegeChecker : IPrivilegeChecker
{
    public bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public string Describe() => IsElevated() ? "Local administrator" : "Standard user";
}
