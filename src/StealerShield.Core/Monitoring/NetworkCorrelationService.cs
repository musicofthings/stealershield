using System.Net;
using System.Net.NetworkInformation;
using StealerShield.Core.Abstractions;
using StealerShield.Core.Data;
using StealerShield.Core.Models;

namespace StealerShield.Core.Monitoring;

/// <summary>
/// Best-effort outbound-connection context for a suspicious process event. The managed TCP API
/// does not expose the owning PID, so this records host-wide external endpoints as *context*, not
/// as attributed connections (docs/code-review.md #6). To de-noise, private/link-local/multicast
/// destinations are dropped and the set is de-duplicated. A production build should resolve the
/// owning PID via GetExtendedTcpTable (Windows) / libproc (macOS) before attributing.
/// </summary>
public sealed class NetworkCorrelationService : INetworkCorrelator
{
    private readonly StealerShieldStore _store;
    public NetworkCorrelationService(StealerShieldStore store) => _store = store;

    public async Task CorrelateAsync(SuspiciousEvent suspiciousEvent, CancellationToken ct = default)
    {
        if (suspiciousEvent.ProcessId is null) return;
        try
        {
            var props = IPGlobalProperties.GetIPGlobalProperties();
            var seen = new HashSet<string>();
            foreach (var conn in props.GetActiveTcpConnections())
            {
                if (conn.State != TcpState.Established) continue;
                var remote = conn.RemoteEndPoint.Address;
                if (!IsExternal(remote)) continue;
                var key = $"{remote}:{conn.RemoteEndPoint.Port}";
                if (!seen.Add(key)) continue;

                var item = new NetworkCorrelation(Guid.NewGuid().ToString("n"), DateTimeOffset.UtcNow,
                    suspiciousEvent.ProcessName, suspiciousEvent.ProcessId.Value,
                    remote.ToString(), conn.RemoteEndPoint.Port, suspiciousEvent.Id);
                await _store.AddNetworkCorrelationAsync(item, ct);
            }
        }
        catch { }
    }

    private static bool IsExternal(IPAddress address)
    {
        if (IPAddress.IsLoopback(address)) return false;
        var b = address.GetAddressBytes();
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            if (b[0] == 10) return false;                          // 10.0.0.0/8
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false; // 172.16.0.0/12
            if (b[0] == 192 && b[1] == 168) return false;         // 192.168.0.0/16
            if (b[0] == 169 && b[1] == 254) return false;         // link-local
            if (b[0] >= 224) return false;                        // multicast/reserved
        }
        else if (address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.IsIPv6SiteLocal)
        {
            return false;
        }
        return true;
    }
}
