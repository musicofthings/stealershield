using StealerShield.Core.Data;
using StealerShield.Core.Models;
using StealerShield.Core.Monitoring;
using StealerShield.Core.Reports;
using StealerShield.Core.Rules;
using StealerShield.Core.Security;
using StealerShield.Core.Services;
using Xunit;

namespace StealerShield.Tests;

public sealed class CoreTests
{
    [Fact]
    public void RiskScoring_WeightsCriticalEvents()
    {
        var findings = new[] { new HardeningFinding("SS-DEF-001", Severity.Critical, "Defender", "Off", "Defender off", "Enable Defender", true, null) };
        var events = new[] { new SuspiciousEvent("1", DateTimeOffset.UtcNow, "powershell.exe", null, "-enc", null, null, null, SignerStatus.Unknown, null, Severity.Critical, "SS-PROC-004", "Encoded PowerShell", "Stop") };
        var result = new RiskScoringEngine().Calculate(findings, events);
        Assert.Equal(RiskLabel.CriticalRisk, result.Label);
        Assert.True(result.Score >= 75);
        Assert.Contains(result.TopReasons, r => r.Contains("SS-PROC-004"));
    }

    [Fact]
    public void RulesEngine_DetectsEncodedPowerShell()
    {
        var engine = new RulesEngine(new PathClassifier());
        var telemetry = new ProcessTelemetry(DateTimeOffset.UtcNow, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -EncodedCommand AAA=", "explorer.exe", null, "user", 100, 10, null, SignerStatus.MicrosoftSigned);
        var events = engine.EvaluateProcess(telemetry);
        Assert.Contains(events, e => e.DetectionRuleName == "PowerShell encoded command");
    }

    [Theory]
    [InlineData(@"C:\Users\Alice\AppData\Local\Temp\drop.exe", PathZone.Temp)]
    [InlineData(@"C:\Users\Alice\AppData\Roaming\bad.exe", PathZone.AppData)]
    [InlineData(@"C:\Users\Alice\AppData\Local\bad.exe", PathZone.LocalAppData)]
    [InlineData(@"C:\Users\Alice\Downloads\setup.exe", PathZone.Downloads)]
    [InlineData(@"C:\Program Files\Vendor\app.exe", PathZone.ProgramFiles)]
    [InlineData(@"C:\Windows\System32\notepad.exe", PathZone.Windows)]
    public void PathClassifier_ClassifiesCommonWindowsPaths(string path, PathZone expected)
    {
        var classifier = new PathClassifier();
        if (!OperatingSystem.IsWindows()) return;
        Assert.Equal(expected, classifier.Classify(path));
    }

    [Fact]
    public void SignerStatus_AbstractionCanBeMocked()
    {
        ISignerVerifier verifier = new FakeSignerVerifier(SignerStatus.Unsigned);
        Assert.Equal(SignerStatus.Unsigned, verifier.GetSignerStatus("anything.exe"));
    }

    [Fact]
    public void PersistenceDetection_FlagsRunKeyToAppData()
    {
        var ev = new RulesEngine().EvaluatePersistence(new PersistenceEntry("Run", "Bad", @"C:\Users\Alice\AppData\Roaming\bad.exe", SignerStatus.Unsigned, DateTimeOffset.UtcNow));
        Assert.NotNull(ev);
        Assert.Equal("SS-PERSIST-001", ev!.DetectionRuleName);
    }

    [Fact]
    public async Task IncidentReport_GeneratesHtmlAndJson()
    {
        var dir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("n"));
        var store = new StealerShieldStore(Path.Combine(dir, "test.db"));
        await store.InitializeAsync();
        await store.UpsertFindingsAsync(new[] { new HardeningFinding("SS-DEF-002", Severity.High, "Defender", "Missing", "ASR missing", "Enable ASR", true, null) });
        await store.AddEventAsync(new SuspiciousEvent("e1", DateTimeOffset.UtcNow, "bad.exe", @"C:\Users\Alice\Downloads\bad.exe", null, null, null, "abc", SignerStatus.Unsigned, "Alice", Severity.High, "SS-PROC-001", "Unsigned download", "Quarantine"));
        var report = await new IncidentReportService(store, new RiskScoringEngine()).GenerateAsync(Path.Combine(dir, "reports"));
        Assert.True(File.Exists(report.HtmlPath));
        Assert.True(File.Exists(report.JsonPath));
    }

    [Fact]
    public void PersistenceExtractPath_HandlesQuotedCommands()
    {
        Assert.Equal(@"C:\Users\Alice\AppData\Roaming\bad.exe", PersistencePathParser.ExtractPath("\"C:\\Users\\Alice\\AppData\\Roaming\\bad.exe\" --arg"));
    }

    private sealed class FakeSignerVerifier(SignerStatus status) : ISignerVerifier
    {
        public SignerStatus GetSignerStatus(string? filePath) => status;
    }
}
