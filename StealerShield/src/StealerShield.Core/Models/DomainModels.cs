namespace StealerShield.Core.Models;

public enum Severity { Info = 0, Low = 1, Medium = 2, High = 3, Critical = 4 }
public enum SignerStatus { Unknown, Unsigned, Valid, Invalid, MicrosoftSigned }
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
