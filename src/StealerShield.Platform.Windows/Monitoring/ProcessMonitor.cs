using System.Management;
using System.Runtime.Versioning;
using StealerShield.Core.Abstractions;
using StealerShield.Core.Data;
using StealerShield.Core.Models;
using StealerShield.Core.Rules;
using StealerShield.Core.Security;

namespace StealerShield.Platform.Windows.Monitoring;

[SupportedOSPlatform("windows")]
public sealed class ProcessMonitor : IProcessMonitor
{
    private readonly StealerShieldStore _store;
    private readonly RulesEngine _rules;
    private readonly IFileHasher _hasher;
    private readonly ISignerVerifier _signer;
    private ManagementEventWatcher? _watcher;
    public event Func<SuspiciousEvent, Task>? SuspiciousEventDetected;
    public ProcessMonitor(StealerShieldStore store, RulesEngine rules, IFileHasher hasher, ISignerVerifier signer) { _store = store; _rules = rules; _hasher = hasher; _signer = signer; }

    public void Start()
    {
        if (!OperatingSystem.IsWindows()) return;
        // __InstanceCreationEvent carries the full Win32_Process instance (ExecutablePath,
        // CommandLine, parent PID) inline, so we no longer race a follow-up query against
        // short-lived droppers for the path/command line (docs/code-review.md #4).
        _watcher = new ManagementEventWatcher(new WqlEventQuery(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'"));
        _watcher.EventArrived += (_, e) => _ = HandleAsync(e.NewEvent);
        _watcher.Start();
    }

    private async Task HandleAsync(ManagementBaseObject ev)
    {
        try
        {
            if (ev["TargetInstance"] is not ManagementBaseObject proc) return;
            var pid = ToInt(proc["ProcessId"]);
            var ppid = ToInt(proc["ParentProcessId"]);
            var name = proc["Name"]?.ToString() ?? "unknown";
            var path = proc["ExecutablePath"]?.ToString();
            var cmd = proc["CommandLine"]?.ToString();
            var owner = proc is ManagementObject mo ? TryGetOwner(mo) : null;
            var parentName = TryGetProcessProperty(ppid, "Name");
            var parentPath = TryGetProcessProperty(ppid, "ExecutablePath");
            var telemetry = new ProcessTelemetry(
                DateTimeOffset.UtcNow, name, path, cmd, parentName, parentPath, owner,
                pid, ppid, await _hasher.TrySha256Async(path), _signer.GetSignerStatus(path), HasMotw(path));
            foreach (var finding in _rules.EvaluateProcess(telemetry))
            {
                await _store.AddEventAsync(finding);
                if (SuspiciousEventDetected is not null) await SuspiciousEventDetected(finding);
            }
        }
        catch { /* Never allow telemetry collection errors to crash the service. */ }
    }

    private static int? ToInt(object? value) => value is null ? null : Convert.ToInt32(value);

    // GetOwner is a WMI *method*, not a property — the previous obj["GetOwner"] always returned null.
    private static string? TryGetOwner(ManagementObject proc)
    {
        try
        {
            var args = new object?[2];
            var rc = Convert.ToInt32(proc.InvokeMethod("GetOwner", args));
            if (rc != 0) return null;
            var user = args[0]?.ToString();
            var domain = args[1]?.ToString();
            return string.IsNullOrEmpty(domain) ? user : $"{domain}\\{user}";
        }
        catch { return null; }
    }

    private static string? TryGetProcessProperty(int? pid, string property)
    {
        if (pid is null or 0) return null;
        try
        {
            using var searcher = new ManagementObjectSearcher($"SELECT {property} FROM Win32_Process WHERE ProcessId={pid}");
            foreach (ManagementObject obj in searcher.Get()) return obj[property]?.ToString();
        }
        catch { }
        return null;
    }

    private static bool HasMotw(string? path)
    {
        // Mark-of-the-Web lives in the Zone.Identifier alternate data stream. File.Exists on an
        // ADS path is unreliable; open it and confirm we can read a byte.
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return false;
        try
        {
            using var s = new FileStream(path + ":Zone.Identifier", FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return true;
        }
        catch { return false; }
    }

    public void Dispose() { _watcher?.Stop(); _watcher?.Dispose(); }
}
