using StealerShield.Core.Data;
using StealerShield.Core.Rules;

namespace StealerShield.Core.Monitoring;

public sealed class BrowserCredentialStoreMonitor : IDisposable
{
    private readonly StealerShieldStore _store;
    private readonly RulesEngine _rules;
    private readonly List<FileSystemWatcher> _watchers = [];
    public BrowserCredentialStoreMonitor(StealerShieldStore store, RulesEngine rules) { _store = store; _rules = rules; }

    public void Start()
    {
        AddWatcher(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Google", "Chrome", "User Data"), "Chrome");
        AddWatcher(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "Edge", "User Data"), "Edge");
        AddWatcher(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BraveSoftware", "Brave-Browser", "User Data"), "Brave");
        AddWatcher(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Mozilla", "Firefox", "Profiles"), "Firefox");
    }

    private void AddWatcher(string root, string browser)
    {
        if (!Directory.Exists(root)) return;
        var watcher = new FileSystemWatcher(root) { IncludeSubdirectories = true, NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime, Filter = "*" };
        watcher.Changed += async (_, e) => await OnTouched(browser, e.FullPath);
        watcher.Created += async (_, e) => await OnTouched(browser, e.FullPath);
        watcher.Renamed += async (_, e) => await OnTouched(browser, e.FullPath);
        watcher.EnableRaisingEvents = true;
        _watchers.Add(watcher);
    }

    private async Task OnTouched(string browser, string path)
    {
        var file = Path.GetFileName(path);
        if (!file.Equals("Login Data", StringComparison.OrdinalIgnoreCase) && !file.Equals("Cookies", StringComparison.OrdinalIgnoreCase) && browser != "Firefox") return;
        // FileSystemWatcher cannot always identify the accessor process without a minifilter/ETW provider. MVP stores metadata only and treats unknown access as suspicious for review.
        var ev = _rules.EvaluateCredentialAccess(browser, "unknown-process", path);
        await _store.AddEventAsync(ev);
    }

    public void Dispose() { foreach (var w in _watchers) w.Dispose(); }
}
