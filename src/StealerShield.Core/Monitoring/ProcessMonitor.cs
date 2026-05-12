using System.Management;
using StealerShield.Core.Data;
using StealerShield.Core.Models;
using StealerShield.Core.Rules;
using StealerShield.Core.Security;

namespace StealerShield.Core.Monitoring;

public sealed class ProcessMonitor : IDisposable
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
        _watcher = new ManagementEventWatcher(new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace"));
        _watcher.EventArrived += async (_, e) => await HandleAsync(e.NewEvent);
        _watcher.Start();
    }

    private async Task HandleAsync(ManagementBaseObject ev)
    {
        try
        {
            var pid = Convert.ToInt32(ev["ProcessID"] ?? 0);
            var ppid = Convert.ToInt32(ev["ParentProcessID"] ?? 0);
            var name = ev["ProcessName"]?.ToString() ?? "unknown";
            var path = TryGetProcessProperty(pid, "ExecutablePath");
            var cmd = TryGetProcessProperty(pid, "CommandLine");
            var parentName = TryGetProcessName(ppid);
            var telemetry = new ProcessTelemetry(DateTimeOffset.UtcNow, name, path, cmd, parentName, TryGetProcessProperty(ppid, "ExecutablePath"), TryGetProcessProperty(pid, "GetOwner"), pid, ppid, await _hasher.TrySha256Async(path), _signer.GetSignerStatus(path), HasMotw(path));
            foreach (var finding in _rules.EvaluateProcess(telemetry))
            {
                await _store.AddEventAsync(finding);
                if (SuspiciousEventDetected is not null) await SuspiciousEventDetected(finding);
            }
        }
        catch { /* Never allow telemetry collection errors to crash the service. */ }
    }

    private static string? TryGetProcessName(int pid) => TryGetProcessProperty(pid, "Name");
    private static string? TryGetProcessProperty(int pid, string property)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher($"SELECT * FROM Win32_Process WHERE ProcessId={pid}");
            foreach (ManagementObject obj in searcher.Get()) return obj[property]?.ToString();
        }
        catch { }
        return null;
    }
    private static bool HasMotw(string? path) => !string.IsNullOrWhiteSpace(path) && File.Exists(path + ":Zone.Identifier");
    public void Dispose() { _watcher?.Stop(); _watcher?.Dispose(); }
}
