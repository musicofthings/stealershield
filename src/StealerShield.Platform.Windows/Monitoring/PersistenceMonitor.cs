using System.Runtime.Versioning;
using Microsoft.Win32;
using StealerShield.Core.Abstractions;
using StealerShield.Core.Data;
using StealerShield.Core.Models;
using StealerShield.Core.Rules;
using StealerShield.Core.Monitoring;
using StealerShield.Core.Security;

namespace StealerShield.Platform.Windows.Monitoring;

[SupportedOSPlatform("windows")]
public sealed class PersistenceMonitor : IPersistenceMonitor
{
    private readonly StealerShieldStore _store; private readonly RulesEngine _rules; private readonly ISignerVerifier _signer;
    public PersistenceMonitor(StealerShieldStore store, RulesEngine rules, ISignerVerifier signer) { _store = store; _rules = rules; _signer = signer; }
    public async Task PollAsync(CancellationToken ct = default)
    {
        foreach (var entry in EnumerateRunKeys().Concat(EnumerateStartupFolders()))
        {
            var ev = _rules.EvaluatePersistence(entry);
            if (ev is not null) await _store.AddEventAsync(ev, ct);
        }
    }
    private IEnumerable<PersistenceEntry> EnumerateRunKeys()
    {
        foreach (var item in new[] { (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run"), (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"), (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run"), (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\RunOnce") })
        {
            using var key = item.Item1.OpenSubKey(item.Item2); if (key is null) continue;
            foreach (var name in key.GetValueNames()) { var target = PersistencePathParser.ExtractPath(key.GetValue(name)?.ToString()); if (target is not null) yield return new PersistenceEntry(item.Item2, name, target, _signer.GetSignerStatus(target), DateTimeOffset.UtcNow); }
        }
    }
    private IEnumerable<PersistenceEntry> EnumerateStartupFolders()
    {
        foreach (var dir in new[] { Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) })
            if (Directory.Exists(dir)) foreach (var file in Directory.EnumerateFiles(dir)) yield return new PersistenceEntry("StartupFolder", Path.GetFileName(file), file, _signer.GetSignerStatus(file), DateTimeOffset.UtcNow);
    }
    // Kept as a thin forwarder for source/test compatibility; canonical logic is PersistencePathParser.
    public static string? ExtractPath(string? command) => PersistencePathParser.ExtractPath(command);
}
