using System.Security.Principal;
using StealerShield.Core.Data;
using StealerShield.Core.Models;
using StealerShield.Core.Security;

namespace StealerShield.Core.Services;

public sealed class QuarantineService
{
    private readonly StealerShieldStore _store;
    private readonly IFileHasher _hasher;
    private readonly ISignerVerifier _signer;
    private readonly PathClassifier _paths;
    private readonly string _quarantineRoot;
    public QuarantineService(StealerShieldStore store, IFileHasher hasher, ISignerVerifier signer, PathClassifier paths, string? quarantineRoot = null)
    {
        _store = store; _hasher = hasher; _signer = signer; _paths = paths;
        _quarantineRoot = quarantineRoot ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "StealerShield", "Quarantine");
    }

    public async Task<QuarantineRecord> QuarantineAsync(SuspiciousEvent sourceEvent, string reason, CancellationToken ct = default)
    {
        var path = sourceEvent.ProcessPath ?? throw new InvalidOperationException("Event does not contain a file path to quarantine.");
        if (!File.Exists(path)) throw new FileNotFoundException("File is no longer present.", path);
        if (_paths.Classify(path) is PathZone.Windows or PathZone.ProgramFiles) throw new InvalidOperationException("Refusing to quarantine Windows or Program Files content by default.");
        if (_signer.GetSignerStatus(path) == SignerStatus.MicrosoftSigned) throw new InvalidOperationException("Refusing to quarantine Microsoft-signed binaries by default.");
        if (!IsAdmin() && Path.GetPathRoot(path) == Path.GetPathRoot(Environment.SystemDirectory)) throw new UnauthorizedAccessException("Administrator rights are required for this quarantine action.");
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
        Directory.CreateDirectory(Path.GetDirectoryName(record.OriginalPath)!);
        File.Move(record.QuarantinePath, record.OriginalPath);
        await _store.AddQuarantineRecordAsync(record with { Restored = true }, ct);
    }

    private static bool IsAdmin()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
