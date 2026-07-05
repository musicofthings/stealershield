using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;
using StealerShield.Core.Models;

namespace StealerShield.Core.Data;

public sealed class StealerShieldStore
{
    private readonly string _connectionString;
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { Converters = { new JsonStringEnumConverter() } };
    public StealerShieldStore(string databasePath)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(databasePath)!);
        _connectionString = new SqliteConnectionStringBuilder { DataSource = databasePath }.ToString();
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(ct);
        await ApplyPragmasAsync(connection, includeWal: true, ct);
        var command = connection.CreateCommand();
        command.CommandText = """
        CREATE TABLE IF NOT EXISTS hardening_findings(id TEXT PRIMARY KEY, json TEXT NOT NULL, updated_utc TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS suspicious_events(id TEXT PRIMARY KEY, timestamp_utc TEXT NOT NULL, event_type TEXT NOT NULL, severity TEXT NOT NULL, json TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS network_correlations(id TEXT PRIMARY KEY, timestamp_utc TEXT NOT NULL, json TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS quarantine_records(id TEXT PRIMARY KEY, timestamp_utc TEXT NOT NULL, sha256 TEXT NOT NULL, json TEXT NOT NULL);
        """;
        await command.ExecuteNonQueryAsync(ct);
    }

    public Task UpsertFindingsAsync(IEnumerable<HardeningFinding> findings, CancellationToken ct = default) => WithConnectionAsync(async c =>
    {
        foreach (var finding in findings)
        {
            var cmd = c.CreateCommand();
            cmd.CommandText = "INSERT OR REPLACE INTO hardening_findings(id,json,updated_utc) VALUES($id,$json,$updated)";
            cmd.Parameters.AddWithValue("$id", finding.Id);
            cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(finding, JsonOptions));
            cmd.Parameters.AddWithValue("$updated", DateTimeOffset.UtcNow.ToString("O"));
            await cmd.ExecuteNonQueryAsync(ct);
        }
    }, ct);

    public Task AddEventAsync(SuspiciousEvent ev, CancellationToken ct = default) => WithConnectionAsync(async c =>
    {
        var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO suspicious_events(id,timestamp_utc,event_type,severity,json) VALUES($id,$ts,$type,$sev,$json)";
        cmd.Parameters.AddWithValue("$id", ev.Id); cmd.Parameters.AddWithValue("$ts", ev.Timestamp.ToString("O")); cmd.Parameters.AddWithValue("$type", ev.EventType); cmd.Parameters.AddWithValue("$sev", ev.RiskSeverity.ToString()); cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(ev, JsonOptions));
        await cmd.ExecuteNonQueryAsync(ct);
    }, ct);

    public Task AddNetworkCorrelationAsync(NetworkCorrelation item, CancellationToken ct = default) => WithConnectionAsync(async c =>
    {
        var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO network_correlations(id,timestamp_utc,json) VALUES($id,$ts,$json)";
        cmd.Parameters.AddWithValue("$id", item.Id); cmd.Parameters.AddWithValue("$ts", item.Timestamp.ToString("O")); cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(item, JsonOptions));
        await cmd.ExecuteNonQueryAsync(ct);
    }, ct);

    public Task AddQuarantineRecordAsync(QuarantineRecord item, CancellationToken ct = default) => WithConnectionAsync(async c =>
    {
        var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO quarantine_records(id,timestamp_utc,sha256,json) VALUES($id,$ts,$sha,$json)";
        cmd.Parameters.AddWithValue("$id", item.Id); cmd.Parameters.AddWithValue("$ts", item.Timestamp.ToString("O")); cmd.Parameters.AddWithValue("$sha", item.Sha256); cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(item, JsonOptions));
        await cmd.ExecuteNonQueryAsync(ct);
    }, ct);

    public Task<IReadOnlyList<HardeningFinding>> GetFindingsAsync(CancellationToken ct = default) => QueryJsonAsync<HardeningFinding>("SELECT json FROM hardening_findings ORDER BY id", ct);
    public Task<IReadOnlyList<SuspiciousEvent>> GetEventsAsync(int limit = 200, CancellationToken ct = default) => QueryJsonAsync<SuspiciousEvent>($"SELECT json FROM suspicious_events ORDER BY timestamp_utc DESC LIMIT {limit}", ct);
    public Task<IReadOnlyList<NetworkCorrelation>> GetNetworkCorrelationsAsync(CancellationToken ct = default) => QueryJsonAsync<NetworkCorrelation>("SELECT json FROM network_correlations ORDER BY timestamp_utc DESC LIMIT 200", ct);
    public Task<IReadOnlyList<QuarantineRecord>> GetQuarantineRecordsAsync(CancellationToken ct = default) => QueryJsonAsync<QuarantineRecord>("SELECT json FROM quarantine_records ORDER BY timestamp_utc DESC", ct);

    private async Task<IReadOnlyList<T>> QueryJsonAsync<T>(string sql, CancellationToken ct)
    {
        var result = new List<T>();
        await WithConnectionAsync(async c =>
        {
            var cmd = c.CreateCommand(); cmd.CommandText = sql;
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                var item = JsonSerializer.Deserialize<T>(reader.GetString(0), JsonOptions);
                if (item is not null) result.Add(item);
            }
        }, ct);
        return result;
    }

    private async Task WithConnectionAsync(Func<SqliteConnection, Task> action, CancellationToken ct)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(ct);
        await ApplyPragmasAsync(connection, includeWal: false, ct);
        await action(connection);
    }

    // WAL + a busy timeout let the several concurrent monitor writers coexist without
    // SQLITE_BUSY errors (docs/code-review.md #7). journal_mode persists in the db file,
    // so it only needs to be set at init; busy_timeout is per-connection.
    private static async Task ApplyPragmasAsync(SqliteConnection connection, bool includeWal, CancellationToken ct)
    {
        var cmd = connection.CreateCommand();
        cmd.CommandText = includeWal
            ? "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;"
            : "PRAGMA busy_timeout=5000;";
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
