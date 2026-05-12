using System.Net.NetworkInformation;
using StealerShield.Core.Data;
using StealerShield.Core.Models;

namespace StealerShield.Core.Monitoring;

public sealed class NetworkCorrelationService
{
    private readonly StealerShieldStore _store;
    public NetworkCorrelationService(StealerShieldStore store) => _store = store;
    public async Task CorrelateAsync(SuspiciousEvent ev, CancellationToken ct = default)
    {
        if (ev.ProcessId is null) return;
        try
        {
            var props = IPGlobalProperties.GetIPGlobalProperties();
            foreach (var conn in props.GetActiveTcpConnections().Where(c => c.State == TcpState.Established && !Equals(c.RemoteEndPoint.Address, System.Net.IPAddress.Loopback)))
            {
                // The managed API does not expose owning PID; MVP stores best-effort connection context correlated by time and process name.
                var item = new NetworkCorrelation(Guid.NewGuid().ToString("n"), DateTimeOffset.UtcNow, ev.ProcessName, ev.ProcessId.Value, conn.RemoteEndPoint.Address.ToString(), conn.RemoteEndPoint.Port, ev.Id);
                await _store.AddNetworkCorrelationAsync(item, ct);
            }
        }
        catch { }
    }
}
