namespace StealerShield.Core.Models;

public enum Severity { Info = 0, Low = 1, Medium = 2, High = 3, Critical = 4 }

// Signature trust. Note the distinction between "a signature exists" (SignedUnverified) and
// "the signature chain was actually verified" (Valid / MicrosoftSigned / AppleSigned / Notarized).
// See docs/code-review.md #1 — treating the former as trusted is a bypass.
public enum SignerStatus
{
    Unknown,           // could not be determined (I/O error, file gone)
    Unsigned,          // no signature present
    SignedUnverified,  // a signer certificate is present but the chain/signature was not validated
    Valid,             // signature verified, chains to a trusted root
    Invalid,           // signature present but failed verification (tampered/revoked/expired)
    MicrosoftSigned,   // verified and chains to Microsoft (Windows)
    AppleSigned,       // verified Apple code signature (macOS)
    Notarized          // Apple-signed and notarized / accepted by Gatekeeper (macOS)
}
public enum RiskLabel { Protected, ModerateRisk, HighRisk, CriticalRisk }

public sealed record HardeningFinding(
    string Id,
    Severity Severity,
    string Category,
    string CurrentStatus,
    string RiskExplanation,
    string RecommendedRemediation,
    bool CanAutomateRemediation,
    string? RemediationCommandOrPolicyPath);

public sealed record SuspiciousEvent(
    string Id,
    DateTimeOffset Timestamp,
    string ProcessName,
    string? ProcessPath,
    string? CommandLine,
    string? ParentProcessName,
    string? ParentProcessPath,
    string? Sha256,
    SignerStatus SignerStatus,
    string? User,
    Severity RiskSeverity,
    string DetectionRuleName,
    string Explanation,
    string RecommendedAction,
    string EventType = "Process",
    int? ProcessId = null);

public sealed record NetworkCorrelation(
    string Id,
    DateTimeOffset Timestamp,
    string ProcessName,
    int ProcessId,
    string RemoteIp,
    int RemotePort,
    string CorrelatedSuspiciousEventId);

public sealed record QuarantineRecord(
    string Id,
    DateTimeOffset Timestamp,
    string OriginalPath,
    string QuarantinePath,
    string Sha256,
    string Reason,
    bool Restored = false);

public sealed record RiskScoreResult(int Score, RiskLabel Label, IReadOnlyList<string> TopReasons);

public sealed record RuleDefinition(
    string Id,
    string Name,
    string Description,
    Severity Severity,
    string Category,
    Dictionary<string, string> Conditions,
    string RecommendedAction);

public sealed record ProcessTelemetry(
    DateTimeOffset Timestamp,
    string ProcessName,
    string? ProcessPath,
    string? CommandLine,
    string? ParentProcessName,
    string? ParentProcessPath,
    string? User,
    int? ProcessId = null,
    int? ParentProcessId = null,
    string? Sha256 = null,
    SignerStatus SignerStatus = SignerStatus.Unknown,
    bool HasMarkOfTheWeb = false);

public sealed record PersistenceEntry(
    string Location,
    string Name,
    string TargetPath,
    SignerStatus SignerStatus,
    DateTimeOffset Timestamp);
