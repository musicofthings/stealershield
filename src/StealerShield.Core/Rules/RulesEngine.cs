using System.Text.Json;
using System.Text.Json.Serialization;
using StealerShield.Core.Abstractions;
using StealerShield.Core.Models;
using StealerShield.Core.Monitoring;
using StealerShield.Core.Security;

namespace StealerShield.Core.Rules;

public sealed class RulesEngine
{
    private readonly IPathClassifier _paths;
    public RulesEngine(IPathClassifier? paths = null) => _paths = paths ?? new PathClassifier();

    public IReadOnlyList<RuleDefinition> LoadRules(string jsonPath)
    {
        if (!File.Exists(jsonPath)) return Array.Empty<RuleDefinition>();
        var json = File.ReadAllText(jsonPath);
        return JsonSerializer.Deserialize<List<RuleDefinition>>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true, Converters = { new JsonStringEnumConverter() } }) ?? [];
    }

    public IReadOnlyList<SuspiciousEvent> EvaluateProcess(ProcessTelemetry telemetry)
    {
        var events = new List<SuspiciousEvent>();
        var zone = _paths.Classify(telemetry.ProcessPath);
        var parent = Path.GetFileName(telemetry.ParentProcessName ?? telemetry.ParentProcessPath ?? string.Empty).ToLowerInvariant();
        var name = telemetry.ProcessName.ToLowerInvariant();
        var command = telemetry.CommandLine ?? string.Empty;

        if (zone == PathZone.Downloads && telemetry.SignerStatus is SignerStatus.Unsigned or SignerStatus.Unknown)
            events.Add(ToEvent(telemetry, "SS-PROC-001", "Unsigned executable from Downloads", Severity.High, "Unsigned code launched from Downloads is a common stealer entry point.", "Verify source, scan with Defender, and quarantine if unexpected."));
        if (zone == PathZone.Temp)
            events.Add(ToEvent(telemetry, "SS-PROC-002", "Executable from Temp", Severity.High, "Execution from Temp is frequently used by droppers and unpacked payloads.", "Terminate if unknown and quarantine from the event details."));
        if (parent == "msiexec.exe" && IsScriptOrLolbin(name))
            events.Add(ToEvent(telemetry, "SS-PROC-003", "msiexec spawning script host", Severity.High, "Installer child process chain resembles script-based payload launch.", "Review installer origin and block unmanaged MSI where practical."));
        if (name.StartsWith("powershell", StringComparison.OrdinalIgnoreCase) && ContainsEncodedCommand(command))
            events.Add(ToEvent(telemetry, "SS-PROC-004", "PowerShell encoded command", Severity.Critical, "Encoded PowerShell obscures command intent and is common in malware loaders.", "Stop the process and review the full command line."));
        if (IsBrowser(parent) && IsScriptOrLolbin(name))
            events.Add(ToEvent(telemetry, "SS-PROC-005", "Browser spawning script host", Severity.Critical, "A browser launched a script host or LOLBin; this can indicate drive-by or lure execution.", "Disconnect network if unexpected and investigate the parent browser tab/download."));
        if (name.StartsWith("powershell", StringComparison.OrdinalIgnoreCase) && ContainsDownloadCradle(command))
            events.Add(ToEvent(telemetry, "SS-PROC-006", "PowerShell downloading content", Severity.Critical, "PowerShell attempted network content retrieval from command line.", "Stop process, preserve evidence, and run Defender full scan."));
        if (name == "cmd.exe" && _paths.IsUserWritable(PersistencePathParser.ExtractPath(command)))
            events.Add(ToEvent(telemetry, "SS-PROC-007", "cmd launching from user-writable path", Severity.Medium, "cmd.exe referenced a user-writable path in its command line.", "Validate the referenced script or executable."));
        return events;
    }

    /// <param name="accessorAttributed">
    /// True only when the sensor can actually name the accessing process (Windows ETW/minifilter,
    /// macOS EndpointSecurity). A bare FileSystemWatcher cannot, and must pass false so the browser's
    /// own routine writes are not reported as Critical (docs/code-review.md #2).
    /// </param>
    public SuspiciousEvent EvaluateCredentialAccess(string browserFamily, string accessorProcess, string targetPath, bool accessorAttributed = true)
    {
        var accessorLower = accessorProcess.ToLowerInvariant();
        var isKnownBrowser = IsBrowser(accessorLower);
        var id = browserFamily.Equals("Edge", StringComparison.OrdinalIgnoreCase) ? "SS-CRED-002" : "SS-CRED-001";

        // Severity model:
        //  - attributed + known browser        -> Info  (expected self-access)
        //  - attributed + non-browser process  -> Critical (a real stealer signal)
        //  - unattributed (FSW only)           -> Low  (context for correlation, not an alarm)
        var (severity, title, action) = (accessorAttributed, isKnownBrowser) switch
        {
            (true, true)  => (Severity.Info, "Browser credential store access", "No action required."),
            (true, false) => (Severity.Critical, $"Non-browser process accessing {browserFamily} credential store", "Investigate the process and consider quarantine if linked to a suspicious event."),
            _             => (Severity.Low, $"{browserFamily} credential store changed (accessor unattributed)", "Correlate with recent process events; enable the ETW/EndpointSecurity sensor for accessor attribution.")
        };

        return new SuspiciousEvent(Guid.NewGuid().ToString("n"), DateTimeOffset.UtcNow, accessorProcess, null, null, null, null, null, SignerStatus.Unknown, null,
            severity, id, title,
            $"{accessorProcess} touched {Path.GetFileName(targetPath)}. StealerShield records metadata only and never reads secrets.",
            action, "CredentialStore");
    }

    public SuspiciousEvent? EvaluatePersistence(PersistenceEntry entry)
    {
        if (_paths.IsUserWritable(entry.TargetPath))
            return new SuspiciousEvent(Guid.NewGuid().ToString("n"), entry.Timestamp, Path.GetFileName(entry.TargetPath), entry.TargetPath, null, null, null, null, entry.SignerStatus, null,
                Severity.High, "SS-PERSIST-001", "Run key points to user-writable executable", "Persistence references AppData/Temp/Downloads/Desktop, which is risky for stealer persistence.", "Remove the autorun entry if unauthorized and quarantine the target.", "Persistence");
        if (entry.Location.Contains("Startup", StringComparison.OrdinalIgnoreCase) && entry.SignerStatus is SignerStatus.Unsigned or SignerStatus.Unknown)
            return new SuspiciousEvent(Guid.NewGuid().ToString("n"), entry.Timestamp, Path.GetFileName(entry.TargetPath), entry.TargetPath, null, null, null, null, entry.SignerStatus, null,
                Severity.Medium, "SS-PERSIST-002", "Startup folder executable is unsigned", "Unsigned startup item can preserve malware across reboot.", "Validate business need and remove if unauthorized.", "Persistence");
        return null;
    }

    private static SuspiciousEvent ToEvent(ProcessTelemetry t, string id, string rule, Severity severity, string explanation, string action) =>
        new(Guid.NewGuid().ToString("n"), t.Timestamp, t.ProcessName, t.ProcessPath, t.CommandLine, t.ParentProcessName, t.ParentProcessPath, t.Sha256, t.SignerStatus, t.User, severity, rule, explanation, action, "Process", t.ProcessId);
    private static bool IsBrowser(string name) => name is "chrome.exe" or "msedge.exe" or "brave.exe" or "firefox.exe";
    private static bool IsScriptOrLolbin(string name) => name is "powershell.exe" or "pwsh.exe" or "cmd.exe" or "mshta.exe" or "wscript.exe" or "cscript.exe" or "regsvr32.exe" or "rundll32.exe";
    private static bool ContainsEncodedCommand(string command) => command.Contains("-enc", StringComparison.OrdinalIgnoreCase) || command.Contains("-encodedcommand", StringComparison.OrdinalIgnoreCase);
    private static bool ContainsDownloadCradle(string command) => command.Contains("Invoke-WebRequest", StringComparison.OrdinalIgnoreCase) || command.Contains("iwr ", StringComparison.OrdinalIgnoreCase) || command.Contains("WebClient", StringComparison.OrdinalIgnoreCase) || command.Contains("DownloadString", StringComparison.OrdinalIgnoreCase) || command.Contains("curl ", StringComparison.OrdinalIgnoreCase);
}
