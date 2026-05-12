using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using StealerShield.Core.Data;
using StealerShield.Core.Models;
using StealerShield.Core.Services;

namespace StealerShield.Core.Reports;

public sealed class IncidentReportService
{
    private readonly StealerShieldStore _store;
    private readonly RiskScoringEngine _risk;
    public IncidentReportService(StealerShieldStore store, RiskScoringEngine risk) { _store = store; _risk = risk; }

    public async Task<(string HtmlPath, string JsonPath)> GenerateAsync(string outputDirectory, CancellationToken ct = default)
    {
        Directory.CreateDirectory(outputDirectory);
        var findings = await _store.GetFindingsAsync(ct);
        var events = await _store.GetEventsAsync(500, ct);
        var quarantine = await _store.GetQuarantineRecordsAsync(ct);
        var score = _risk.Calculate(findings, events);
        var report = new
        {
            MachineName = Environment.MachineName,
            OSVersion = Environment.OSVersion.VersionString,
            TimestampUtc = DateTimeOffset.UtcNow,
            RiskScore = score,
            HardeningFindings = findings,
            SuspiciousEventsTimeline = events.OrderBy(e => e.Timestamp),
            QuarantinedFiles = quarantine,
            RecommendedRemediationChecklist = findings.Where(f => f.Severity >= Severity.Medium).Select(f => f.RecommendedRemediation).Distinct(),
            PostInfostealerResponseChecklist = ResponseChecklist
        };
        var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss");
        var jsonPath = Path.Combine(outputDirectory, $"stealershield-incident-{stamp}.json");
        var htmlPath = Path.Combine(outputDirectory, $"stealershield-incident-{stamp}.html");
        await File.WriteAllTextAsync(jsonPath, JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } }), ct);
        await File.WriteAllTextAsync(htmlPath, RenderHtml(report.MachineName, report.OSVersion, report.TimestampUtc, score, findings, events, quarantine), ct);
        return (htmlPath, jsonPath);
    }

    private static readonly string[] ResponseChecklist =
    [
        "Disconnect from the network if active compromise is suspected.", "Run Microsoft Defender full scan and consider Microsoft Defender Offline scan.",
        "Reset important passwords from a clean device.", "Revoke browser sessions and saved sessions.", "Revoke cloud sessions.",
        "Rotate API keys, tokens, SSH keys, and application secrets.", "Move crypto wallet funds if wallet compromise is suspected.", "Review banking, email, and identity-provider activity."
    ];

    private static string RenderHtml(string machine, string os, DateTimeOffset ts, RiskScoreResult score, IReadOnlyList<HardeningFinding> findings, IReadOnlyList<SuspiciousEvent> events, IReadOnlyList<QuarantineRecord> quarantine)
    {
        var sb = new StringBuilder();
        sb.Append("<html><head><meta charset='utf-8'><title>StealerShield Incident Report</title><style>body{font-family:Segoe UI,Arial;margin:2rem}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ddd;padding:.45rem}.Critical{color:#b00020}.High{color:#c45100}</style></head><body>");
        sb.Append($"<h1>StealerShield Incident Report</h1><p><b>Machine:</b> {E(machine)}<br><b>OS:</b> {E(os)}<br><b>Generated:</b> {ts:O}</p><h2>Risk: {score.Score}/100 - {score.Label}</h2>");
        sb.Append("<h2>Top reasons</h2><ul>"); foreach (var r in score.TopReasons) sb.Append($"<li>{E(r)}</li>"); sb.Append("</ul>");
        sb.Append("<h2>Hardening findings</h2><table><tr><th>ID</th><th>Severity</th><th>Status</th><th>Remediation</th></tr>");
        foreach (var f in findings) sb.Append($"<tr><td>{E(f.Id)}</td><td class='{f.Severity}'>{f.Severity}</td><td>{E(f.CurrentStatus)}</td><td>{E(f.RecommendedRemediation)}</td></tr>");
        sb.Append("</table><h2>Suspicious event timeline</h2><table><tr><th>Time</th><th>Rule</th><th>Process</th><th>Explanation</th></tr>");
        foreach (var ev in events.OrderBy(e => e.Timestamp)) sb.Append($"<tr><td>{ev.Timestamp:O}</td><td>{E(ev.DetectionRuleName)}</td><td>{E(ev.ProcessName)}</td><td>{E(ev.Explanation)}</td></tr>");
        sb.Append("</table><h2>Quarantine</h2><table><tr><th>Time</th><th>Original path</th><th>SHA256</th><th>Reason</th></tr>");
        foreach (var q in quarantine) sb.Append($"<tr><td>{q.Timestamp:O}</td><td>{E(q.OriginalPath)}</td><td>{E(q.Sha256)}</td><td>{E(q.Reason)}</td></tr>");
        sb.Append("</table><h2>Post-infostealer response checklist</h2><ul>"); foreach (var item in ResponseChecklist) sb.Append($"<li>{E(item)}</li>"); sb.Append("</ul></body></html>");
        return sb.ToString();
    }
    private static string E(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);
}
