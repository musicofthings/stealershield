using System.Collections.Concurrent;
using StealerShield.Core.Abstractions;
using StealerShield.Core.Data;
using StealerShield.Core.Rules;

namespace StealerShield.Platform.Windows.Monitoring;

/// <summary>
/// Windows browser credential-store watcher. FileSystemWatcher cannot attribute the accessing
/// process, so events here are emitted as low-severity, de-duplicated context (accessorAttributed:false)
/// rather than Critical alarms (docs/code-review.md #2). Real attribution comes from the ETW/minifilter
/// sensor (future) — the same role EndpointSecurity plays on macOS.
/// </summary>
public sealed class BrowserCredentialStoreMonitor : ICredentialStoreMonitor
{
    private static readonly string[] TargetFiles = { "Login Data", "Cookies", "Web Data", "logins.json", "key4.db" };
    private static readonly TimeSpan Debounce = TimeSpan.FromSeconds(30);

    private readonly StealerShieldStore _store;
    private readonly RulesEngine _rules;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastSeen = new(StringComparer.OrdinalIgnoreCase);

    public BrowserCredentialStoreMonitor(StealerShieldStore store, RulesEngine rules) { _store = store; _rules = rules; }

    public void Start()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        AddWatcher(Path.Combine(local, "Google", "Chrome", "User Data"), "Chrome");
        AddWatcher(Path.Combine(local, "Microsoft", "Edge", "User Data"), "Edge");
        AddWatcher(Path.Combine(local, "BraveSoftware", "Brave-Browser", "User Data"), "Brave");
        AddWatcher(Path.Combine(roaming, "Mozilla", "Firefox", "Profiles"), "Firefox");
    }

    private void AddWatcher(string root, string browser)
    {
        if (!Directory.Exists(root)) return;
        var watcher = new FileSystemWatcher(root)
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime,
            InternalBufferSize = 64 * 1024 // default 8 KB drops events under bursts (docs/code-review.md #12)
        };
        watcher.Changed += (_, e) => _ = OnTouched(browser, e.FullPath);
        watcher.Created += (_, e) => _ = OnTouched(browser, e.FullPath);
        watcher.Renamed += (_, e) => _ = OnTouched(browser, e.FullPath);
        watcher.Error += (_, e) => { /* buffer overflow / handle loss: watcher auto-recovers on next change */ };
        watcher.EnableRaisingEvents = true;
        _watchers.Add(watcher);
    }

    private async Task OnTouched(string browser, string path)
    {
        try
        {
            var file = Path.GetFileName(path);
            if (!TargetFiles.Any(t => file.Equals(t, StringComparison.OrdinalIgnoreCase))) return;

            // De-dupe: a single browser save touches these files repeatedly.
            var now = DateTimeOffset.UtcNow;
            if (_lastSeen.TryGetValue(path, out var last) && now - last < Debounce) return;
            _lastSeen[path] = now;

            var ev = _rules.EvaluateCredentialAccess(browser, "unknown-process", path, accessorAttributed: false);
            await _store.AddEventAsync(ev);
        }
        catch { /* never let a watcher callback crash the service */ }
    }

    public void Dispose() { foreach (var w in _watchers) w.Dispose(); }
}
