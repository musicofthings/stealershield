using StealerShield.Core.Data;
using StealerShield.Core.Monitoring;
using StealerShield.Core.Services;

namespace StealerShield.Agent;

public sealed class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;
    private readonly StealerShieldStore _store;
    private readonly HardeningAssessmentService _assessment;
    private readonly ProcessMonitor _processMonitor;
    private readonly BrowserCredentialStoreMonitor _credentialMonitor;
    private readonly PersistenceMonitor _persistenceMonitor;
    private readonly NetworkCorrelationService _network;
    public Worker(ILogger<Worker> logger, StealerShieldStore store, HardeningAssessmentService assessment, ProcessMonitor processMonitor, BrowserCredentialStoreMonitor credentialMonitor, PersistenceMonitor persistenceMonitor, NetworkCorrelationService network)
    { _logger = logger; _store = store; _assessment = assessment; _processMonitor = processMonitor; _credentialMonitor = credentialMonitor; _persistenceMonitor = persistenceMonitor; _network = network; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await _store.InitializeAsync(stoppingToken);
        _processMonitor.SuspiciousEventDetected += ev => _network.CorrelateAsync(ev, stoppingToken);
        _processMonitor.Start(); _credentialMonitor.Start();
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var findings = await _assessment.AssessAsync(stoppingToken);
                await _store.UpsertFindingsAsync(findings, stoppingToken);
                await _persistenceMonitor.PollAsync(stoppingToken);
                _logger.LogInformation("StealerShield assessment and persistence poll completed at {Time}", DateTimeOffset.UtcNow);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
            catch (Exception ex) { _logger.LogWarning(ex, "StealerShield worker iteration failed safely"); }
            await Task.Delay(TimeSpan.FromMinutes(5), stoppingToken);
        }
    }
    public override void Dispose() { _processMonitor.Dispose(); _credentialMonitor.Dispose(); base.Dispose(); }
}
