using StealerShield.Core.Models;
using StealerShield.Core.Security;
using StealerShield.Platform.MacOS.Services;

namespace StealerShield.Platform.MacOS.Security;

/// <summary>
/// macOS code-signature verifier using codesign + spctl (Gatekeeper). Distinguishes
/// unsigned / invalid / valid third-party / Apple-signed / notarized. This shells out and is
/// therefore used for lower-volume checks (persistence, quarantine); high-volume exec signing
/// status comes inline from the EndpointSecurity sensor.
/// </summary>
public sealed class MacSignerVerifier : ISignerVerifier
{
    public SignerStatus GetSignerStatus(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) return SignerStatus.Unknown;
        return GetSignerStatusAsync(filePath).GetAwaiter().GetResult();
    }

    public async Task<SignerStatus> GetSignerStatusAsync(string filePath, CancellationToken ct = default)
    {
        // 1. Verify the signature is intact and chains.
        var verify = await ShellRunner.RunAsync("/usr/bin/codesign", new[] { "--verify", "--deep", "--strict", "--verbose=2", filePath }, ct);
        if (verify.TimedOut) return SignerStatus.Unknown;
        if (verify.ExitCode != 0)
        {
            var err = verify.StdErr.ToLowerInvariant();
            if (err.Contains("not signed") || err.Contains("code object is not signed")) return SignerStatus.Unsigned;
            return SignerStatus.Invalid; // signature present but failed verification
        }

        // 2. Inspect the signing authority.
        var display = await ShellRunner.RunAsync("/usr/bin/codesign", new[] { "-dv", "--verbose=4", filePath }, ct);
        var info = (display.StdOut + display.StdErr);
        var isApple = info.Contains("Authority=Apple Root CA", StringComparison.OrdinalIgnoreCase)
                   || info.Contains("Software Signing", StringComparison.OrdinalIgnoreCase);

        // 3. Ask Gatekeeper whether it would allow execution (notarization / accepted).
        var assess = await ShellRunner.RunAsync("/usr/sbin/spctl", new[] { "--assess", "--type", "execute", "--verbose=4", filePath }, ct);
        var accepted = assess.ExitCode == 0
            && (assess.StdErr.Contains("accepted", StringComparison.OrdinalIgnoreCase)
             || assess.StdOut.Contains("accepted", StringComparison.OrdinalIgnoreCase));

        if (isApple) return SignerStatus.AppleSigned;
        return accepted ? SignerStatus.Notarized : SignerStatus.Valid;
    }
}
