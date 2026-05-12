using Microsoft.Win32;
using StealerShield.Core.Data;
using StealerShield.Core.Models;
using StealerShield.Core.Rules;
using StealerShield.Core.Security;

namespace StealerShield.Core.Monitoring;

public sealed class PersistenceMonitor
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
            foreach (var name in key.GetValueNames()) { var target = ExtractPath(key.GetValue(name)?.ToString()); if (target is not null) yield return new PersistenceEntry(item.Item2, name, target, _signer.GetSignerStatus(target), DateTimeOffset.UtcNow); }
        }
    }
    private IEnumerable<PersistenceEntry> EnumerateStartupFolders()
    {
        foreach (var dir in new[] { Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) })
            if (Directory.Exists(dir)) foreach (var file in Directory.EnumerateFiles(dir)) yield return new PersistenceEntry("StartupFolder", Path.GetFileName(file), file, _signer.GetSignerStatus(file), DateTimeOffset.UtcNow);
    }
    public static string? ExtractPath(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        command = Environment.ExpandEnvironmentVariables(command.Trim());
        if (command.StartsWith('"')) { var end = command.IndexOf('"', 1); if (end > 1) return command[1..end]; }
        var parts = command.Split(' ', StringSplitOptions.RemoveEmptyEntries); return parts.FirstOrDefault();
    }
}
