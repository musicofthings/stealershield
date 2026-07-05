using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32;
using StealerShield.Core.Abstractions;
using StealerShield.Core.Models;

namespace StealerShield.Platform.Windows.Services;

[SupportedOSPlatform("windows")]
public sealed class HardeningAssessmentService : IHardeningAssessor
{
    private static readonly string[] AsrRuleIds =
    [
        "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550", "D4F940AB-401B-4EFC-AADC-AD5F3C50688A", "3B576869-A4EC-4529-8536-B80A7769E899",
        "D3E037E1-3EB8-44C8-A917-57927947596D", "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2", "C1DB55AB-C21A-4637-BB3F-A12568109D35",
        "56A863A9-875E-4185-98A7-B882C64B5CE5", "E6DB77E5-3DF2-4CF1-B95A-636979351E5B", "D1E49AAC-8F56-4280-B9BA-993A6D77406C"
    ];

    public async Task<IReadOnlyList<HardeningFinding>> AssessAsync(CancellationToken ct = default)
    {
        var findings = new List<HardeningFinding>();
        var defender = await RunPowerShellAsync("Get-MpComputerStatus | ConvertTo-Json -Compress", ct);
        findings.Add(FlagFromText("SS-DEF-001", "Defender", defender.Contains("\"RealTimeProtectionEnabled\":true", StringComparison.OrdinalIgnoreCase), Severity.Critical, "Microsoft Defender real-time protection disabled or unavailable.", "Enable Defender real-time protection in Windows Security or via Set-MpPreference -DisableRealtimeMonitoring $false."));
        findings.Add(FlagFromText("SS-DEF-003", "Defender", defender.Contains("\"IsTamperProtected\":true", StringComparison.OrdinalIgnoreCase), Severity.High, "Defender tamper protection is disabled or unavailable.", "Enable Tamper Protection in Windows Security settings."));
        findings.Add(FlagFromText("SS-DEF-004", "Defender", defender.Contains("\"CloudProtectionEnabled\":true", StringComparison.OrdinalIgnoreCase) || defender.Contains("\"MAPSReporting\":", StringComparison.OrdinalIgnoreCase), Severity.Medium, "Cloud-delivered protection status could not be confirmed.", "Enable cloud-delivered protection in Windows Security."));
        findings.Add(CheckLocalAdmin());
        findings.Add(CheckUac());
        findings.Add(await CheckPowerShellExecutionPolicyAsync(ct));
        findings.Add(CheckDisableMsi());
        findings.Add(CheckSmartScreen());
        findings.Add(CheckAppControl());
        findings.AddRange(CheckScriptHosts());
        findings.Add(await CheckAsrAsync(ct));
        return findings;
    }

    private static HardeningFinding CheckLocalAdmin()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        var isAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator);
        return new("SS-USER-001", isAdmin ? Severity.High : Severity.Info, "Identity", isAdmin ? "Current user is local administrator" : "Current user is standard user", "Daily administration from a local admin account increases blast radius of stealer execution.", "Use a standard user account for daily work and separate admin credentials for elevation.", false, "Local Users and Groups / Entra ID / Intune policy");
    }

    private static HardeningFinding CheckUac()
    {
        var value = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 1);
        var enabled = Convert.ToInt32(value ?? 0) == 1;
        return new("SS-UAC-001", enabled ? Severity.Info : Severity.High, "Windows Security", enabled ? "UAC enabled" : "UAC disabled", "UAC prompts reduce silent high-integrity execution.", "Enable UAC via policy and reboot.", true, @"HKLM\...\Policies\System\EnableLUA=1");
    }

    private static async Task<HardeningFinding> CheckPowerShellExecutionPolicyAsync(CancellationToken ct)
    {
        var policy = (await RunPowerShellAsync("Get-ExecutionPolicy -Scope LocalMachine", ct)).Trim();
        var risky = policy.Equals("Unrestricted", StringComparison.OrdinalIgnoreCase) || policy.Equals("Bypass", StringComparison.OrdinalIgnoreCase);
        return new("SS-PS-001", risky ? Severity.Medium : Severity.Info, "PowerShell", string.IsNullOrWhiteSpace(policy) ? "Unknown" : policy, "Unrestricted or Bypass execution policy lowers friction for script-based lures.", "Prefer RemoteSigned or AllSigned with script block logging and ASR rules.", true, "Set-ExecutionPolicy RemoteSigned -Scope LocalMachine");
    }

    private static HardeningFinding CheckDisableMsi()
    {
        var value = Registry.GetValue(@"HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Installer", "DisableMSI", 0);
        var disableMsi = Convert.ToInt32(value ?? 0);
        return new("SS-MSI-001", disableMsi == 0 ? Severity.Medium : Severity.Info, "Installer Policy", $"DisableMSI={disableMsi}", "Unrestricted MSI installs can be abused by fake installer lures.", "Consider blocking unmanaged MSI installs (DisableMSI=1) before fully disabling MSI (DisableMSI=2).", true, @"HKLM\Software\Policies\Microsoft\Windows\Installer\DisableMSI");
    }

    private static HardeningFinding CheckSmartScreen()
    {
        var value = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled", "Unknown")?.ToString() ?? "Unknown";
        var enabled = value.Contains("RequireAdmin", StringComparison.OrdinalIgnoreCase) || value.Contains("Warn", StringComparison.OrdinalIgnoreCase);
        return new("SS-SMART-001", enabled ? Severity.Info : Severity.High, "SmartScreen", value, "SmartScreen warns on untrusted downloaded executables.", "Enable Microsoft Defender SmartScreen by policy or Windows Security app.", true, "Computer Configuration > Windows Defender SmartScreen");
    }

    private static HardeningFinding CheckAppControl()
    {
        var appId = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Srp\Gp", "RuleCount", null);
        var wdac = Directory.Exists(@"C:\Windows\System32\CodeIntegrity\CiPolicies\Active");
        var enabled = appId is not null || wdac;
        return new("SS-AC-001", enabled ? Severity.Info : Severity.Medium, "Application Control", enabled ? "AppLocker or WDAC indicators present" : "No AppLocker/WDAC indicators found", "Application control blocks many user-writable payload launches.", "Deploy WDAC or AppLocker allow rules for managed endpoints.", false, "WDAC / AppLocker policy");
    }

    private static IEnumerable<HardeningFinding> CheckScriptHosts()
    {
        foreach (var host in new[] { "mshta.exe", "wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe", "regsvr32.exe", "rundll32.exe" })
        {
            var path = Environment.GetEnvironmentVariable("PATH")?.Split(Path.PathSeparator).Select(p => Path.Combine(p, host)).FirstOrDefault(File.Exists);
            yield return new($"SS-HOST-{host.ToUpperInvariant()}", Severity.Low, "Script Hosts", path is null ? $"{host} not found in PATH" : $"{host} present", "Legitimate Windows script hosts are frequently abused by lures and droppers.", "Use ASR, WDAC/AppLocker, and monitoring rather than deleting system binaries.", false, "ASR / WDAC / AppLocker policy");
        }
    }

    private static async Task<HardeningFinding> CheckAsrAsync(CancellationToken ct)
    {
        var prefs = await RunPowerShellAsync("$p=Get-MpPreference; $p.AttackSurfaceReductionRules_Ids -join ','", ct);
        var configured = AsrRuleIds.Any(id => prefs.Contains(id, StringComparison.OrdinalIgnoreCase));
        return new("SS-DEF-002", configured ? Severity.Info : Severity.High, "Defender ASR", configured ? "At least one recommended ASR rule configured" : "Recommended ASR rules not configured", "ASR rules disrupt common stealer infection chains before credential access.", "Run scripts/enable-defender-asr-audit.ps1 first, then move to block after validation.", true, "Add-MpPreference -AttackSurfaceReductionRules_Ids <GUID> -AttackSurfaceReductionRules_Actions AuditMode");
    }

    private static HardeningFinding FlagFromText(string id, string category, bool ok, Severity severity, string risk, string remediation) => new(id, ok ? Severity.Info : severity, category, ok ? "Enabled" : "Disabled or unknown", risk, remediation, true, null);

    private static async Task<string> RunPowerShellAsync(string command, CancellationToken ct)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("powershell.exe", $"-NoProfile -Command \"{command}\"") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true });
            if (p is null) return string.Empty;
            var output = await p.StandardOutput.ReadToEndAsync(ct);
            await p.WaitForExitAsync(ct);
            return output;
        }
        catch { return string.Empty; }
    }
}
