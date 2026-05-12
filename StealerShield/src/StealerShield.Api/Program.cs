using System.Text.Json.Serialization;
using Serilog;
using StealerShield.Core.Data;
using StealerShield.Core.Reports;
using StealerShield.Core.Security;
using StealerShield.Core.Services;

var builder = WebApplication.CreateBuilder(args);
builder.Host.UseSerilog((ctx, lc) => lc.WriteTo.Console().WriteTo.File(Path.Combine(AppContext.BaseDirectory, "logs", "api-.log"), rollingInterval: RollingInterval.Day));
var dataRoot = builder.Configuration["StealerShield:DataRoot"] ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "StealerShield");
var dbPath = Path.Combine(dataRoot, "stealershield.db");
builder.WebHost.UseUrls(builder.Configuration["StealerShield:ApiUrl"] ?? "http://127.0.0.1:5127");
builder.Services.AddSingleton(new StealerShieldStore(dbPath));
builder.Services.AddSingleton<RiskScoringEngine>();
builder.Services.AddSingleton<HardeningAssessmentService>();
builder.Services.AddSingleton<IFileHasher, FileHasher>();
builder.Services.AddSingleton<ISignerVerifier, SignerVerifier>();
builder.Services.AddSingleton<PathClassifier>();
builder.Services.AddSingleton<IncidentReportService>();
builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));
builder.Services.AddDirectoryBrowser();
var app = builder.Build();
await app.Services.GetRequiredService<StealerShieldStore>().InitializeAsync();
app.UseDefaultFiles();
app.UseStaticFiles();

app.MapGet("/api/health", () => Results.Ok(new { product = "StealerShield", status = "ok", localOnly = true }));
app.MapGet("/api/dashboard", async (StealerShieldStore store, RiskScoringEngine risk, CancellationToken ct) =>
{
    var findings = await store.GetFindingsAsync(ct);
    var events = await store.GetEventsAsync(100, ct);
    var quarantine = await store.GetQuarantineRecordsAsync(ct);
    var network = await store.GetNetworkCorrelationsAsync(ct);
    return Results.Ok(new { risk = risk.Calculate(findings, events), findings, events, quarantine, network });
});
app.MapPost("/api/assess", async (HardeningAssessmentService assessor, StealerShieldStore store, CancellationToken ct) =>
{
    var findings = await assessor.AssessAsync(ct);
    await store.UpsertFindingsAsync(findings, ct);
    return Results.Ok(findings);
});
app.MapPost("/api/reports", async (IncidentReportService reports, CancellationToken ct) =>
{
    var output = Path.Combine(dataRoot, "Reports");
    var result = await reports.GenerateAsync(output, ct);
    return Results.Ok(new { htmlPath = result.HtmlPath, jsonPath = result.JsonPath });
});
app.MapGet("/api/settings", () => Results.Ok(new { apiBind = "127.0.0.1", telemetry = "local-only", dataRoot }));
app.Run();
