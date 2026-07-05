using StealerShield.Core.Abstractions;
using StealerShield.Core.Models;

namespace StealerShield.Platform.MacOS.Services;

/// <summary>
/// macOS posture assessment. Mirrors the Windows hardening service but checks the macOS controls
/// that blunt infostealer chains: System Integrity Protection, Gatekeeper, FileVault, the
/// application firewall, XProtect presence, and whether daily work runs as an admin/root user.
/// </summary>
public sealed class MacHardeningAssessmentService : IHardeningAssessor
{
    public async Task<IReadOnlyList<HardeningFinding>> AssessAsync(CancellationToken ct = default)
    {
        var findings = new List<HardeningFinding>
        {
            await CheckSipAsync(ct),
            await CheckGatekeeperAsync(ct),
            await CheckFileVaultAsync(ct),
            await CheckFirewallAsync(ct),
            CheckXProtect(),
            await CheckPrivilegeAsync(ct),
            await CheckRemoteLoginAsync(ct)
        };
        return findings;
    }

    private static async Task<HardeningFinding> CheckSipAsync(CancellationToken ct)
    {
        var res = await ShellRunner.RunAsync("/usr/bin/csrutil", new[] { "status" }, ct);
        var enabled = res.StdOut.Contains("enabled", StringComparison.OrdinalIgnoreCase);
        return new("SS-MAC-SIP-001", enabled ? Severity.Info : Severity.High, "System Integrity Protection",
            enabled ? "SIP enabled" : "SIP disabled or unknown",
            "SIP prevents tampering with system files and protected persistence locations.",
            "Re-enable SIP from Recovery: csrutil enable.", false, "Recovery > Terminal > csrutil enable");
    }

    private static async Task<HardeningFinding> CheckGatekeeperAsync(CancellationToken ct)
    {
        var res = await ShellRunner.RunAsync("/usr/sbin/spctl", new[] { "--status" }, ct);
        var enabled = res.StdOut.Contains("assessments enabled", StringComparison.OrdinalIgnoreCase);
        return new("SS-MAC-GK-001", enabled ? Severity.Info : Severity.High, "Gatekeeper",
            enabled ? "Gatekeeper enabled" : "Gatekeeper disabled or unknown",
            "Gatekeeper blocks unsigned/unnotarized apps — the primary delivery vector for macOS stealers.",
            "Enable Gatekeeper: sudo spctl --master-enable.", true, "sudo spctl --master-enable");
    }

    private static async Task<HardeningFinding> CheckFileVaultAsync(CancellationToken ct)
    {
        var res = await ShellRunner.RunAsync("/usr/bin/fdesetup", new[] { "status" }, ct);
        var on = res.StdOut.Contains("FileVault is On", StringComparison.OrdinalIgnoreCase);
        return new("SS-MAC-FV-001", on ? Severity.Info : Severity.Medium, "FileVault",
            on ? "FileVault On" : "FileVault Off or unknown",
            "Full-disk encryption protects data at rest if the device is lost or the disk is imaged.",
            "Enable FileVault in System Settings > Privacy & Security > FileVault.", false, "System Settings > FileVault");
    }

    private static async Task<HardeningFinding> CheckFirewallAsync(CancellationToken ct)
    {
        var res = await ShellRunner.RunAsync("/usr/libexec/ApplicationFirewall/socketfilterfw", new[] { "--getglobalstate" }, ct);
        var on = res.StdOut.Contains("enabled", StringComparison.OrdinalIgnoreCase);
        return new("SS-MAC-FW-001", on ? Severity.Info : Severity.Low, "Application Firewall",
            on ? "Application firewall enabled" : "Application firewall disabled or unknown",
            "The application firewall limits unsolicited inbound connections to local processes.",
            "Enable it: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on.", true,
            "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on");
    }

    private static HardeningFinding CheckXProtect()
    {
        var present = Directory.Exists("/Library/Apple/System/Library/CoreServices/XProtect.bundle")
                   || Directory.Exists("/System/Library/CoreServices/XProtect.bundle");
        return new("SS-MAC-XP-001", present ? Severity.Info : Severity.Medium, "XProtect",
            present ? "XProtect present" : "XProtect not detected",
            "XProtect / XProtect Remediator provides Apple's built-in signature and behavioral malware coverage.",
            "Ensure automatic security responses and system data files are enabled in Software Update.", true,
            "System Settings > General > Software Update > Automatic Updates");
    }

    private static async Task<HardeningFinding> CheckPrivilegeAsync(CancellationToken ct)
    {
        var res = await ShellRunner.RunAsync("/usr/bin/id", new[] { "-Gn" }, ct);
        var isAdmin = res.StdOut.Split(new[] { ' ', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                                 .Any(g => g.Equals("admin", StringComparison.OrdinalIgnoreCase));
        return new("SS-MAC-USER-001", isAdmin ? Severity.High : Severity.Info, "Identity",
            isAdmin ? "Current user is an administrator" : "Current user is standard",
            "Running daily as an admin increases the blast radius when a stealer executes.",
            "Use a standard account for daily work and a separate admin account for elevation.", false,
            "System Settings > Users & Groups");
    }

    private static async Task<HardeningFinding> CheckRemoteLoginAsync(CancellationToken ct)
    {
        var res = await ShellRunner.RunAsync("/usr/sbin/systemsetup", new[] { "-getremotelogin" }, ct);
        var on = res.StdOut.Contains("On", StringComparison.OrdinalIgnoreCase);
        return new("SS-MAC-SSH-001", on ? Severity.Medium : Severity.Info, "Remote Login",
            on ? "Remote Login (SSH) enabled" : "Remote Login off or unknown",
            "Remote Login broadens the attack surface and can be abused for remote data staging.",
            "Disable if unused: System Settings > General > Sharing > Remote Login.", true,
            "sudo systemsetup -setremotelogin off");
    }
}
