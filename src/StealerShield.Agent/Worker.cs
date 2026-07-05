using StealerShield.Core.Abstractions;
using StealerShield.Core.Data;

namespace StealerShield.Agent;

/// <summary>
/// Platform-agnostic background service. It depends only on the Core abstractions, so the same
/// loop drives the Windows (WMI/registry) and macOS (EndpointSecurity) sensors depending on which
/// platform module was registered at startup.
/// </summary>
public sealed class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;
    private readonly StealerShieldStore _store;
    private readonly IHardeningAssessor _assessment;
    private readonly IProcessMonitor _processMonitor;
    private readonly ICredentialStoreMonitor _credentialMonitor;
    private readonly IPersistenceMonitor _persistenceMonitor;
    private readonly INetworkCorrelator _network;

    public Worker(ILogger<Worker> logger, StealerShieldStore store, IHardeningAssessor assessment,
        IProcessMonitor processMonitor, ICredentialStoreMonitor credentialMonitor,
        IPersistenceMonitor persistenceMonitor, INetworkCorrelator network)
    {
        _logger = logger; _store = store; _assessment = assessment; _processMonitor = processMonitor;
        _credentialMonitor = credentialMonitor; _persistenceMonitor = persistenceMonitor; _network = network;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await _store.InitializeAsync(stoppingToken);
        _processMonitor.SuspiciousEventDetected += ev => _network.CorrelateAsync(ev, stoppingToken);
        _processMonitor.Start();
        _credentialMonitor.Start();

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

    public override void Dispose()
    {
        _processMonitor.Dispose();
        _credentialMonitor.Dispose();
        base.Dispose();
    }
}
