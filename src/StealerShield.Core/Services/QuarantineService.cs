using StealerShield.Core.Abstractions;
using StealerShield.Core.Data;
using StealerShield.Core.Models;
using StealerShield.Core.Security;

namespace StealerShield.Core.Services;

/// <summary>
/// Cross-platform quarantine with defensive guardrails. Depends on abstractions only
/// (IPathClassifier, ISignerVerifier, IPrivilegeChecker) so it runs unchanged on Windows and macOS.
/// The signer guard is only as strong as the verifier — it now refuses files that are *verified*
/// OS-signed (Microsoft/Apple/Notarized), not merely "a cert is present" (docs/code-review.md #1).
/// </summary>
public sealed class QuarantineService
{
    private static readonly SignerStatus[] TrustedOsSigned =
        { SignerStatus.MicrosoftSigned, SignerStatus.AppleSigned, SignerStatus.Notarized };

    private static readonly PathZone[] ProtectedZones =
        { PathZone.Windows, PathZone.ProgramFiles, PathZone.SystemArea, PathZone.Applications };

    private readonly StealerShieldStore _store;
    private readonly IFileHasher _hasher;
    private readonly ISignerVerifier _signer;
    private readonly IPathClassifier _paths;
    private readonly IPrivilegeChecker _privilege;
    private readonly string _quarantineRoot;

    public QuarantineService(StealerShieldStore store, IFileHasher hasher, ISignerVerifier signer, IPathClassifier paths, IPrivilegeChecker privilege, string? quarantineRoot = null)
    {
        _store = store; _hasher = hasher; _signer = signer; _paths = paths; _privilege = privilege;
        _quarantineRoot = quarantineRoot ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "StealerShield", "Quarantine");
    }

    public async Task<QuarantineRecord> QuarantineAsync(SuspiciousEvent sourceEvent, string reason, CancellationToken ct = default)
    {
        var path = sourceEvent.ProcessPath ?? throw new InvalidOperationException("Event does not contain a file path to quarantine.");
        if (!File.Exists(path)) throw new FileNotFoundException("File is no longer present.", path);
        if (ProtectedZones.Contains(_paths.Classify(path))) throw new InvalidOperationException("Refusing to quarantine system or application-bundle content by default.");
        if (TrustedOsSigned.Contains(_signer.GetSignerStatus(path))) throw new InvalidOperationException("Refusing to quarantine verified OS-signed binaries by default.");
        if (!_privilege.IsElevated() && Path.GetPathRoot(path) == Path.GetPathRoot(Environment.SystemDirectory)) throw new UnauthorizedAccessException("Elevated rights are required for this quarantine action.");

        var sha = await _hasher.TrySha256Async(path, ct) ?? Guid.NewGuid().ToString("n");
        Directory.CreateDirectory(_quarantineRoot);
        var dest = Path.Combine(_quarantineRoot, sha + ".quarantine");
        File.Move(path, dest, overwrite: true);
        var record = new QuarantineRecord(Guid.NewGuid().ToString("n"), DateTimeOffset.UtcNow, path, dest, sha, reason);
        await _store.AddQuarantineRecordAsync(record, ct);
        return record;
    }

    public async Task RestoreAsync(QuarantineRecord record, bool adminConfirmed, CancellationToken ct = default)
    {
        if (!adminConfirmed) throw new InvalidOperationException("Restore requires explicit admin confirmation.");
        if (!File.Exists(record.QuarantinePath)) throw new FileNotFoundException("Quarantined file missing.", record.QuarantinePath);
        if (File.Exists(record.OriginalPath)) throw new IOException("Original path already exists; refusing overwrite.");

        // Re-verify integrity before returning a file to its original location (docs/code-review.md, minor).
        var currentSha = await _hasher.TrySha256Async(record.QuarantinePath, ct);
        if (currentSha is not null && !currentSha.Equals(record.Sha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Quarantined file hash does not match the recorded hash; refusing restore.");

        Directory.CreateDirectory(Path.GetDirectoryName(record.OriginalPath)!);
        File.Move(record.QuarantinePath, record.OriginalPath);
        await _store.AddQuarantineRecordAsync(record with { Restored = true }, ct);
    }
}
