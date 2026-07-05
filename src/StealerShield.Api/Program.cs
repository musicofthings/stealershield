using System.Text.Json.Serialization;
using Serilog;
using StealerShield.Core.Abstractions;
using StealerShield.Core.Data;
using StealerShield.Core.Reports;
using StealerShield.Core.Security;
using StealerShield.Core.Services;
#if WINDOWS
using StealerShield.Platform.Windows;
#else
using StealerShield.Platform.MacOS;
#endif

var builder = WebApplication.CreateBuilder(args);
builder.Host.UseSerilog((ctx, lc) => lc.WriteTo.Console().WriteTo.File(Path.Combine(AppContext.BaseDirectory, "logs", "api-.log"), rollingInterval: RollingInterval.Day));
var dataRoot = builder.Configuration["StealerShield:DataRoot"] ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "StealerShield");
var dbPath = Path.Combine(dataRoot, "stealershield.db");
builder.WebHost.UseUrls(builder.Configuration["StealerShield:ApiUrl"] ?? "http://127.0.0.1:5127");

builder.Services.AddSingleton(new StealerShieldStore(dbPath));
builder.Services.AddSingleton<RiskScoringEngine>();
builder.Services.AddSingleton<IFileHasher, FileHasher>();
builder.Services.AddSingleton<IncidentReportService>();

// Platform module supplies IHardeningAssessor + IPathClassifier + ISignerVerifier + IPrivilegeChecker.
#if WINDOWS
builder.Services.AddStealerShieldWindows();
#else
builder.Services.AddStealerShieldMacOS();
#endif

builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));
var app = builder.Build();
await app.Services.GetRequiredService<StealerShieldStore>().InitializeAsync();

// Reject cross-origin / DNS-rebinding requests: the dashboard is localhost-only (docs/code-review.md #11).
app.Use(async (context, next) =>
{
    var host = context.Request.Host.Host;
    if (host is "127.0.0.1" or "localhost" or "::1") { await next(); return; }
    context.Response.StatusCode = StatusCodes.Status403Forbidden;
    await context.Response.WriteAsync("StealerShield dashboard is localhost-only.");
});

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
app.MapPost("/api/assess", async (IHardeningAssessor assessor, StealerShieldStore store, CancellationToken ct) =>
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
