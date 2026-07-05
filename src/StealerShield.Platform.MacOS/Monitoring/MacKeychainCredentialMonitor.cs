using StealerShield.Core.Abstractions;
using StealerShield.Core.Data;
using StealerShield.Core.Models;
using StealerShield.Platform.MacOS.Monitoring;

namespace StealerShield.Platform.MacOS.Monitoring;

/// <summary>
/// macOS credential-store monitor. Unlike the Windows FileSystemWatcher (which cannot name the
/// accessor and therefore emits low-severity context), this consumes EndpointSecurity OPEN events
/// that include the *accessing process*. That attribution is exactly what turns "a file changed"
/// into "a non-browser process read Chrome's Login Data" — the core stealer signal
/// (docs/code-review.md #2). Still metadata-only: never reads the files themselves.
/// </summary>
public sealed class MacKeychainCredentialMonitor : ICredentialStoreMonitor
{
    // macOS browser app bundles / executables that are expected to touch their own stores.
    private static readonly string[] KnownBrowserMarkers =
    {
        "Google Chrome.app", "Brave Browser.app", "Microsoft Edge.app", "Firefox.app",
        "Safari.app", "Chromium.app", "Arc.app", "Opera.app", "Vivaldi.app"
    };

    private readonly StealerShieldStore _store;
    private readonly EndpointSecurityStream _stream;

    public MacKeychainCredentialMonitor(StealerShieldStore store, EndpointSecurityStream stream)
    {
        _store = store; _stream = stream;
    }

    public void Start()
    {
        _stream.SensitiveOpenObserved += OnOpen;
        _stream.Start();
    }

    private void OnOpen(EsOpenEvent e) => _ = HandleAsync(e);

    private async Task HandleAsync(EsOpenEvent e)
    {
        try
        {
            var family = FamilyFromPath(e.Path);
            var accessorName = Path.GetFileName(e.AccessorPath);
            var isKnownBrowser = KnownBrowserMarkers.Any(m => e.AccessorPath.Contains(m, StringComparison.OrdinalIgnoreCase))
                                 || e.IsPlatformBinary && family == "Keychain"; // e.g. securityd/keychain daemons

            // Attributed access: browser touching its own store is expected; anything else is a strong signal.
            var (severity, title, action) = isKnownBrowser
                ? (Severity.Info, $"{family} store access by {accessorName}", "No action required.")
                : (Severity.Critical, $"Non-browser process accessed {family} store",
                   "Investigate the accessing process immediately and quarantine if it is not a trusted application.");

            var id = family == "Keychain" ? "SS-MAC-CRED-002" : "SS-MAC-CRED-001";
            var ev = new SuspiciousEvent(Guid.NewGuid().ToString("n"), e.TimestampUtc,
                accessorName, e.AccessorPath, null, null, null, null, SignerStatus.Unknown, null,
                severity, id, title,
                $"{accessorName} (pid {e.Pid}) opened {Path.GetFileName(e.Path)}. StealerShield records metadata only and never reads secrets.",
                action, "CredentialStore", e.Pid);

            await _store.AddEventAsync(ev);
        }
        catch { }
    }

    private static string FamilyFromPath(string path)
    {
        if (path.Contains("/Chrome/", StringComparison.OrdinalIgnoreCase)) return "Chrome";
        if (path.Contains("/BraveSoftware/", StringComparison.OrdinalIgnoreCase)) return "Brave";
        if (path.Contains("/Microsoft Edge/", StringComparison.OrdinalIgnoreCase)) return "Edge";
        if (path.Contains("/Firefox/", StringComparison.OrdinalIgnoreCase)) return "Firefox";
        if (path.Contains(".keychain-db", StringComparison.OrdinalIgnoreCase) || path.Contains("/Keychains/", StringComparison.OrdinalIgnoreCase)) return "Keychain";
        return "Credential";
    }

    public void Dispose() => _stream.SensitiveOpenObserved -= OnOpen;
}
