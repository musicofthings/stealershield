using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace StealerShield.Platform.MacOS.Monitoring;

// DTOs mirroring the NDJSON emitted by native/StealerShieldESF (see its README wire format).
public sealed record EsExecEvent(
    [property: JsonPropertyName("timestampUtc")] DateTimeOffset TimestampUtc,
    [property: JsonPropertyName("pid")] int Pid,
    [property: JsonPropertyName("ppid")] int Ppid,
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("args")] IReadOnlyList<string> Args,
    [property: JsonPropertyName("signingId")] string? SigningId,
    [property: JsonPropertyName("teamId")] string? TeamId,
    [property: JsonPropertyName("isPlatformBinary")] bool IsPlatformBinary,
    [property: JsonPropertyName("codeSignatureValid")] bool CodeSignatureValid,
    [property: JsonPropertyName("originalName")] string? OriginalName,
    [property: JsonPropertyName("user")] string? User);

public sealed record EsOpenEvent(
    [property: JsonPropertyName("timestampUtc")] DateTimeOffset TimestampUtc,
    [property: JsonPropertyName("pid")] int Pid,
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("accessorPath")] string AccessorPath,
    [property: JsonPropertyName("signingId")] string? SigningId,
    [property: JsonPropertyName("isPlatformBinary")] bool IsPlatformBinary);

public sealed record EsTaskEvent(
    [property: JsonPropertyName("timestampUtc")] DateTimeOffset TimestampUtc,
    [property: JsonPropertyName("pid")] int Pid,
    [property: JsonPropertyName("accessorPath")] string AccessorPath,
    [property: JsonPropertyName("targetPid")] int TargetPid,
    [property: JsonPropertyName("targetPath")] string TargetPath);

/// <summary>
/// Connects to the native EndpointSecurity daemon's UNIX socket and dispatches parsed NDJSON
/// events. Shared by MacProcessMonitor and MacKeychainCredentialMonitor — Start() is idempotent,
/// so whichever monitor starts first opens the stream and both receive events. Reconnects with
/// backoff if the daemon restarts.
/// </summary>
public sealed class EndpointSecurityStream : IDisposable
{
    public const string DefaultSocketPath = "/var/run/stealershield-esf.sock";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly string _socketPath;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private int _started;

    public event Action<EsExecEvent>? ExecObserved;
    public event Action<EsOpenEvent>? SensitiveOpenObserved;
    public event Action<EsTaskEvent>? TaskAccessObserved;
    public event Action<Exception>? StreamError;

    public EndpointSecurityStream(string? socketPath = null) => _socketPath = socketPath ?? DefaultSocketPath;

    public void Start()
    {
        if (Interlocked.Exchange(ref _started, 1) == 1) return; // idempotent
        _cts = new CancellationTokenSource();
        _loop = Task.Run(() => RunAsync(_cts.Token));
    }

    private async Task RunAsync(CancellationToken ct)
    {
        var backoff = TimeSpan.FromSeconds(1);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                await socket.ConnectAsync(new UnixDomainSocketEndPoint(_socketPath), ct);
                backoff = TimeSpan.FromSeconds(1);
                await using var stream = new NetworkStream(socket, ownsSocket: false);
                using var reader = new StreamReader(stream);
                while (!ct.IsCancellationRequested)
                {
                    var line = await reader.ReadLineAsync(ct);
                    if (line is null) break;          // daemon closed the connection
                    if (line.Length == 0) continue;
                    Dispatch(line);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (Exception ex)
            {
                StreamError?.Invoke(ex);
            }
            // The daemon may not be up yet (entitlement/FDA pending) — retry with capped backoff.
            try { await Task.Delay(backoff, ct); } catch { return; }
            backoff = TimeSpan.FromSeconds(Math.Min(30, backoff.TotalSeconds * 2));
        }
    }

    private void Dispatch(string line)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            if (!doc.RootElement.TryGetProperty("type", out var typeEl)) return;
            switch (typeEl.GetString())
            {
                case "exec":
                    var ex = JsonSerializer.Deserialize<EsExecEvent>(line, JsonOptions);
                    if (ex is not null) ExecObserved?.Invoke(ex);
                    break;
                case "open":
                    var op = JsonSerializer.Deserialize<EsOpenEvent>(line, JsonOptions);
                    if (op is not null) SensitiveOpenObserved?.Invoke(op);
                    break;
                case "get_task":
                    var tk = JsonSerializer.Deserialize<EsTaskEvent>(line, JsonOptions);
                    if (tk is not null) TaskAccessObserved?.Invoke(tk);
                    break;
            }
        }
        catch (JsonException) { /* skip malformed line */ }
    }

    public void Dispose()
    {
        try { _cts?.Cancel(); } catch { }
        try { _loop?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        _cts?.Dispose();
    }
}
