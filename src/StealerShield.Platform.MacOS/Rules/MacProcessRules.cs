using StealerShield.Core.Abstractions;
using StealerShield.Core.Models;
using StealerShield.Core.Security;

namespace StealerShield.Platform.MacOS.Rules;

/// <summary>
/// macOS-specific behavioral detections for commodity infostealers (Atomic/AMOS, Poseidon,
/// Banshee, Cthulhu). These families lean on AppleScript password phishing, the `security`
/// binary for Keychain theft, curl|bash download cradles, and unsigned apps run from
/// Downloads / mounted DMGs. Rules operate on the normalized ProcessTelemetry produced from
/// EndpointSecurity exec events.
/// </summary>
public sealed class MacProcessRules
{
    private readonly IPathClassifier _paths;
    public MacProcessRules(IPathClassifier paths) => _paths = paths;

    public IReadOnlyList<SuspiciousEvent> Evaluate(ProcessTelemetry t)
    {
        var events = new List<SuspiciousEvent>();
        var name = Path.GetFileName(t.ProcessPath ?? t.ProcessName).ToLowerInvariant();
        var cmd = t.CommandLine ?? string.Empty;
        var cmdLower = cmd.ToLowerInvariant();
        var zone = _paths.Classify(t.ProcessPath);

        // SS-MAC-PROC-001: AppleScript phishing for the login/Keychain password.
        // AMOS/Poseidon pop a fake "macOS needs your password" dialog via osascript.
        if (name == "osascript" && cmdLower.Contains("display dialog") &&
            (cmdLower.Contains("password") || cmdLower.Contains("passphrase") || cmdLower.Contains("keychain")))
            events.Add(Event(t, "SS-MAC-PROC-001", "AppleScript password prompt", Severity.Critical,
                "osascript is showing a dialog that asks for a password — the signature move of macOS stealer credential phishing.",
                "Do not enter your password. Terminate the process and investigate the parent application/download."));

        // SS-MAC-PROC-002: osascript requesting administrator privileges from a script host chain.
        if (name == "osascript" && cmdLower.Contains("with administrator privileges"))
            events.Add(Event(t, "SS-MAC-PROC-002", "AppleScript requesting admin privileges", Severity.High,
                "osascript is escalating with administrator privileges, often to disable protections or write persistence.",
                "Confirm the requesting app is trusted; deny elevation if unexpected."));

        // SS-MAC-PROC-003: Keychain theft via the `security` CLI.
        if (name == "security" &&
            (cmdLower.Contains("dump-keychain") || cmdLower.Contains("find-generic-password") || cmdLower.Contains("find-internet-password")))
            events.Add(Event(t, "SS-MAC-PROC-003", "Keychain access via security CLI", Severity.Critical,
                "The `security` tool is being used to read Keychain secrets — common in scripted credential theft.",
                "Investigate the parent process; rotate credentials if this was not user-initiated."));

        // SS-MAC-PROC-004: curl/wget download cradle piped to a shell.
        if ((name is "sh" or "bash" or "zsh") &&
            (cmdLower.Contains("curl") || cmdLower.Contains("wget")) &&
            (cmdLower.Contains("| sh") || cmdLower.Contains("| bash") || cmdLower.Contains("|sh") || cmdLower.Contains("|bash") || cmdLower.Contains("eval")))
            events.Add(Event(t, "SS-MAC-PROC-004", "Shell download-and-execute cradle", Severity.Critical,
                "A shell is fetching remote content and piping it straight to execution — a classic stealer installer pattern.",
                "Stop the process, preserve the command line, and inspect the remote URL."));

        // SS-MAC-PROC-005: unsigned/unverified Mach-O launched from an untrusted zone.
        var untrusted = zone is PathZone.Downloads or PathZone.Temp or PathZone.UserWritable;
        if (untrusted && t.SignerStatus is SignerStatus.Unsigned or SignerStatus.Invalid or SignerStatus.SignedUnverified && !t.IsPlatformBinaryHint())
            events.Add(Event(t, "SS-MAC-PROC-005", "Unsigned executable from untrusted location", Severity.High,
                $"An unsigned/unverified binary ran from {zone} (Downloads, temp, or a mounted DMG) — typical of fake-installer lures.",
                "Verify provenance, check the quarantine flag, and quarantine if unexpected."));

        // SS-MAC-PROC-006: launchctl loading a plist from a user-writable path (CLI persistence).
        if (name == "launchctl" && (cmdLower.Contains("load") || cmdLower.Contains("bootstrap")) && ReferencesUserWritablePlist(cmd))
            events.Add(Event(t, "SS-MAC-PROC-006", "launchctl loading user-writable job", Severity.Medium,
                "launchctl is registering a LaunchAgent/Daemon whose plist lives in a user-writable location.",
                "Confirm the job is authorized; remove it and its target if not."));

        // SS-MAC-PROC-007: execution directly from a mounted disk image.
        if (t.ProcessPath is not null && t.ProcessPath.StartsWith("/Volumes/", StringComparison.OrdinalIgnoreCase) &&
            t.SignerStatus is not (SignerStatus.Notarized or SignerStatus.AppleSigned))
            events.Add(Event(t, "SS-MAC-PROC-007", "Unnotarized binary run from mounted image", Severity.High,
                "A non-notarized binary executed straight from a mounted DMG/volume — how most macOS stealers are delivered.",
                "Eject the volume and investigate the download it came from."));

        return events;
    }

    private bool ReferencesUserWritablePlist(string cmd)
    {
        foreach (var token in cmd.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            if (token.EndsWith(".plist", StringComparison.OrdinalIgnoreCase) && _paths.IsUserWritable(token))
                return true;
        return false;
    }

    // DetectionRuleName carries the stable SS-MAC-* id; the human-readable title leads the explanation.
    private static SuspiciousEvent Event(ProcessTelemetry t, string id, string title, Severity severity, string explanation, string action) =>
        new(Guid.NewGuid().ToString("n"), t.Timestamp, t.ProcessName, t.ProcessPath, t.CommandLine,
            t.ParentProcessName, t.ParentProcessPath, t.Sha256, t.SignerStatus, t.User, severity, id, $"{title}: {explanation}", action, "Process", t.ProcessId);
}

internal static class TelemetryExtensions
{
    // Platform binaries carry a valid, Apple-managed signature; used to suppress FP on Apple tooling.
    public static bool IsPlatformBinaryHint(this ProcessTelemetry t) =>
        t.SignerStatus is SignerStatus.AppleSigned or SignerStatus.Notarized;
}
