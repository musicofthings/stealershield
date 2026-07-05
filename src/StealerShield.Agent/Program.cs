using Serilog;
using StealerShield.Agent;
using StealerShield.Core.Abstractions;
using StealerShield.Core.Data;
using StealerShield.Core.Monitoring;
using StealerShield.Core.Rules;
using StealerShield.Core.Security;
#if WINDOWS
using StealerShield.Platform.Windows;
#else
using StealerShield.Platform.MacOS;
#endif

var dataRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "StealerShield");
Directory.CreateDirectory(dataRoot);
Log.Logger = new LoggerConfiguration().MinimumLevel.Information().WriteTo.Console()
    .WriteTo.File(Path.Combine(dataRoot, "Logs", "agent-.log"), rollingInterval: RollingInterval.Day).CreateLogger();

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddSerilog();

// --- Shared, platform-neutral services (Core) ---
builder.Services.AddSingleton(new StealerShieldStore(Path.Combine(dataRoot, "stealershield.db")));
builder.Services.AddSingleton<IFileHasher, FileHasher>();
builder.Services.AddSingleton<RulesEngine>();
builder.Services.AddSingleton<INetworkCorrelator, NetworkCorrelationService>();

// --- Platform module: registers IPathClassifier, ISignerVerifier, IPrivilegeChecker,
//     IHardeningAssessor, IProcessMonitor, ICredentialStoreMonitor, IPersistenceMonitor ---
#if WINDOWS
builder.Services.AddWindowsService(o => o.ServiceName = "StealerShield Agent");
builder.Services.AddStealerShieldWindows();
#else
// macOS: the EndpointSecurity sensor daemon must be installed and streaming (see native/StealerShieldESF).
builder.Services.AddStealerShieldMacOS();
#endif

builder.Services.AddHostedService<Worker>();
await builder.Build().RunAsync();
