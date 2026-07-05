using System.Text.Json;
using StealerShield.Core.Abstractions;
using StealerShield.Core.Data;
using StealerShield.Core.Models;
using StealerShield.Core.Security;
using StealerShield.Platform.MacOS.Services;

namespace StealerShield.Platform.MacOS.Monitoring;

/// <summary>
/// macOS persistence poller. Enumerates the autostart surfaces stealers abuse — user and system
/// LaunchAgents/LaunchDaemons and the user crontab — and flags jobs whose target lives in a
/// user-writable location or is unsigned/unverified. Counterpart to the Windows Run-key/Startup poller.
/// </summary>
public sealed class MacPersistenceMonitor : IPersistenceMonitor
{
    private readonly StealerShieldStore _store;
    private readonly ISignerVerifier _signer;
    private readonly IPathClassifier _paths;

    public MacPersistenceMonitor(StealerShieldStore store, ISignerVerifier signer, IPathClassifier paths)
    {
        _store = store; _signer = signer; _paths = paths;
    }

    public async Task PollAsync(CancellationToken ct = default)
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var launchDirs = new[]
        {
            Path.Combine(home, "Library", "LaunchAgents"),
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons"
            // /System/Library/Launch* is SIP-protected and Apple-managed; intentionally excluded.
        };

        foreach (var dir in launchDirs)
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var plist in SafeEnumerate(dir, "*.plist"))
            {
                ct.ThrowIfCancellationRequested();
                var target = await ResolveTargetAsync(plist, ct);
                if (target is null) continue;
                var ev = EvaluateLaunchItem(dir, plist, target);
                if (ev is not null) await _store.AddEventAsync(ev, ct);
            }
        }

        await PollCrontabAsync(ct);
    }

    private SuspiciousEvent? EvaluateLaunchItem(string dir, string plistPath, string target)
    {
        var location = dir.Contains("LaunchDaemons", StringComparison.OrdinalIgnoreCase) ? "LaunchDaemon" : "LaunchAgent";
        var signer = File.Exists(target) ? _signer.GetSignerStatus(target) : SignerStatus.Unknown;

        if (_paths.IsUserWritable(target))
            return Persist("SS-MAC-PERSIST-001", Severity.High, location, plistPath, target, signer,
                $"{location} target is in a user-writable location ({target}); stealers persist here to survive reboot.",
                "Remove the plist if unauthorized and quarantine the target.");

        if (signer is SignerStatus.Unsigned or SignerStatus.Invalid or SignerStatus.SignedUnverified)
            return Persist("SS-MAC-PERSIST-002", Severity.Medium, location, plistPath, target, signer,
                $"{location} target is unsigned or fails signature verification.",
                "Validate the business need and remove if unauthorized.");

        return null;
    }

    private async Task PollCrontabAsync(CancellationToken ct)
    {
        var res = await ShellRunner.RunAsync("/usr/bin/crontab", new[] { "-l" }, ct);
        if (res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut)) return;
        foreach (var line in res.StdOut.Split('\n'))
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#')) continue;
            if (trimmed.Contains("curl", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains("wget", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains("/tmp/", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains("base64", StringComparison.OrdinalIgnoreCase))
            {
                var ev = Persist("SS-MAC-PERSIST-003", Severity.High, "Crontab", "user crontab", trimmed, SignerStatus.Unknown,
                    "A user crontab entry downloads content or runs from a temp path — a persistence + re-infection pattern.",
                    "Review and remove the crontab entry if unauthorized (crontab -e).");
                await _store.AddEventAsync(ev, ct);
            }
        }
    }

    private static async Task<string?> ResolveTargetAsync(string plistPath, CancellationToken ct)
    {
        // plutil -> JSON is the robust way to read Program / ProgramArguments across binary+xml plists.
        var res = await ShellRunner.RunAsync("/usr/bin/plutil", new[] { "-convert", "json", "-o", "-", plistPath }, ct);
        if (res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut)) return null;
        try
        {
            using var doc = JsonDocument.Parse(res.StdOut);
            var root = doc.RootElement;
            if (root.TryGetProperty("Program", out var prog) && prog.ValueKind == JsonValueKind.String)
                return prog.GetString();
            if (root.TryGetProperty("ProgramArguments", out var args) && args.ValueKind == JsonValueKind.Array && args.GetArrayLength() > 0)
                return args[0].GetString();
        }
        catch (JsonException) { }
        return null;
    }

    private static IEnumerable<string> SafeEnumerate(string dir, string pattern)
    {
        try { return Directory.EnumerateFiles(dir, pattern); }
        catch { return Array.Empty<string>(); }
    }

    private static SuspiciousEvent Persist(string id, Severity severity, string location, string source, string target, SignerStatus signer, string explanation, string action) =>
        new(Guid.NewGuid().ToString("n"), DateTimeOffset.UtcNow, Path.GetFileName(target), target, source,
            null, null, null, signer, null, severity, id, $"{location}: {explanation}", action, "Persistence");
}
