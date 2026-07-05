using StealerShield.Core.Models;
using StealerShield.Core.Security;

namespace StealerShield.Core.Abstractions;

/// <summary>
/// Platform-neutral contracts implemented by StealerShield.Platform.Windows (in-tree for now)
/// and StealerShield.Platform.MacOS. The Core rules/scoring/store/report layers depend only on
/// these interfaces, which is what lets the same detection and reporting logic run on both OSes.
/// </summary>

public interface IPathClassifier
{
    PathZone Classify(string? path);
    bool IsUserWritable(string? path);
}

public interface IPrivilegeChecker
{
    /// <summary>True when the current process runs elevated (local admin on Windows, root/uid 0 on macOS).</summary>
    bool IsElevated();
    string Describe();
}

/// <summary>Point-in-time host hardening posture (Defender/ASR on Windows; SIP/Gatekeeper/FileVault/XProtect on macOS).</summary>
public interface IHardeningAssessor
{
    Task<IReadOnlyList<HardeningFinding>> AssessAsync(CancellationToken cancellationToken = default);
}

/// <summary>Streams process-execution telemetry and raises detections. Windows: WMI/ETW. macOS: EndpointSecurity.</summary>
public interface IProcessMonitor : IDisposable
{
    event Func<SuspiciousEvent, Task>? SuspiciousEventDetected;
    void Start();
}

/// <summary>Polls autostart locations (Run keys / Startup on Windows; LaunchAgents/Daemons/login items on macOS).</summary>
public interface IPersistenceMonitor
{
    Task PollAsync(CancellationToken cancellationToken = default);
}

/// <summary>Watches browser credential stores (and, on macOS, the login Keychain) for metadata-only access signals.</summary>
public interface ICredentialStoreMonitor : IDisposable
{
    void Start();
}

/// <summary>Best-effort association of outbound network activity with a suspicious process event.</summary>
public interface INetworkCorrelator
{
    Task CorrelateAsync(SuspiciousEvent suspiciousEvent, CancellationToken cancellationToken = default);
}
