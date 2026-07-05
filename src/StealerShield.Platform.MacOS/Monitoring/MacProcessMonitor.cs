using StealerShield.Core.Abstractions;
using StealerShield.Core.Data;
using StealerShield.Core.Models;
using StealerShield.Core.Security;
using StealerShield.Platform.MacOS.Monitoring;
using StealerShield.Platform.MacOS.Rules;

namespace StealerShield.Platform.MacOS.Monitoring;

/// <summary>
/// macOS process monitor. Consumes EndpointSecurity exec (and task-port) events from the native
/// sensor, normalizes them into ProcessTelemetry, and runs the macOS rule set. This is the
/// counterpart to the Windows WMI ProcessMonitor.
/// </summary>
public sealed class MacProcessMonitor : IProcessMonitor
{
    private readonly StealerShieldStore _store;
    private readonly EndpointSecurityStream _stream;
    private readonly MacProcessRules _rules;
    private readonly IFileHasher _hasher;

    public event Func<SuspiciousEvent, Task>? SuspiciousEventDetected;

    public MacProcessMonitor(StealerShieldStore store, EndpointSecurityStream stream, IPathClassifier paths, IFileHasher hasher)
    {
        _store = store; _stream = stream; _hasher = hasher;
        _rules = new MacProcessRules(paths);
    }

    public void Start()
    {
        _stream.ExecObserved += OnExec;
        _stream.TaskAccessObserved += OnTaskAccess;
        _stream.Start();
    }

    private void OnExec(EsExecEvent e) => _ = HandleExecAsync(e);

    private async Task HandleExecAsync(EsExecEvent e)
    {
        try
        {
            var telemetry = new ProcessTelemetry(
                Timestamp: e.TimestampUtc,
                ProcessName: Path.GetFileName(e.Path),
                ProcessPath: e.Path,
                CommandLine: e.Args.Count > 0 ? string.Join(' ', e.Args) : e.Path,
                ParentProcessName: e.OriginalName is null ? null : Path.GetFileName(e.OriginalName),
                ParentProcessPath: e.OriginalName,
                User: e.User,
                ProcessId: e.Pid,
                ParentProcessId: e.Ppid,
                Sha256: await _hasher.TrySha256Async(e.Path),
                SignerStatus: DeriveSigner(e),
                HasMarkOfTheWeb: false);

            foreach (var finding in _rules.Evaluate(telemetry))
            {
                await _store.AddEventAsync(finding);
                if (SuspiciousEventDetected is not null) await SuspiciousEventDetected(finding);
            }
        }
        catch { /* never let a sensor event crash the service */ }
    }

    private void OnTaskAccess(EsTaskEvent e) => _ = HandleTaskAsync(e);

    private async Task HandleTaskAsync(EsTaskEvent e)
    {
        try
        {
            var ev = new SuspiciousEvent(Guid.NewGuid().ToString("n"), e.TimestampUtc,
                Path.GetFileName(e.AccessorPath), e.AccessorPath, null,
                Path.GetFileName(e.TargetPath), e.TargetPath, null, SignerStatus.Unknown, null,
                Severity.High, "SS-MAC-PROC-008", "Process acquired another process's task port",
                $"{Path.GetFileName(e.AccessorPath)} obtained the task port of {Path.GetFileName(e.TargetPath)} (pid {e.TargetPid}) — a route to reading process memory / secrets.",
                "Investigate the accessing process; this is abnormal outside debuggers.", "Process", e.Pid);
            await _store.AddEventAsync(ev);
            if (SuspiciousEventDetected is not null) await SuspiciousEventDetected(ev);
        }
        catch { }
    }

    // Map EndpointSecurity code-signing flags to the shared SignerStatus vocabulary.
    private static SignerStatus DeriveSigner(EsExecEvent e)
    {
        if (e.IsPlatformBinary && e.CodeSignatureValid) return SignerStatus.AppleSigned;
        if (e.CodeSignatureValid) return SignerStatus.Valid;         // valid third-party signature
        if (!string.IsNullOrEmpty(e.SigningId)) return SignerStatus.SignedUnverified; // adhoc/broken signature
        return SignerStatus.Unsigned;
    }

    public void Dispose()
    {
        _stream.ExecObserved -= OnExec;
        _stream.TaskAccessObserved -= OnTaskAccess;
    }
}
