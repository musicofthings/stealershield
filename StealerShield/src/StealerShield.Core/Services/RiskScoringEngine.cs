using StealerShield.Core.Models;

namespace StealerShield.Core.Services;

public sealed class RiskScoringEngine
{
    public RiskScoreResult Calculate(IEnumerable<HardeningFinding> findings, IEnumerable<SuspiciousEvent> events)
    {
        var reasons = new List<(int Weight, string Reason)>();
        foreach (var finding in findings)
        {
            var weight = finding.Severity switch { Severity.Critical => 35, Severity.High => 22, Severity.Medium => 12, Severity.Low => 5, _ => 0 };
            if (weight > 0) reasons.Add((weight, $"{finding.Id}: {finding.RiskExplanation}"));
        }
        foreach (var ev in events.OrderByDescending(e => e.Timestamp).Take(20))
        {
            var weight = ev.RiskSeverity switch { Severity.Critical => 40, Severity.High => 24, Severity.Medium => 12, Severity.Low => 5, _ => 0 };
            if (weight > 0) reasons.Add((weight, $"{ev.DetectionRuleName}: {ev.Explanation}"));
        }
        var score = Math.Clamp(reasons.Sum(r => r.Weight), 0, 100);
        var label = score switch { < 25 => RiskLabel.Protected, < 55 => RiskLabel.ModerateRisk, < 80 => RiskLabel.HighRisk, _ => RiskLabel.CriticalRisk };
        return new RiskScoreResult(score, label, reasons.OrderByDescending(r => r.Weight).Select(r => r.Reason).Distinct().Take(5).ToList());
    }
}
