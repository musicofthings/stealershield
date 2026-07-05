namespace StealerShield.Core.Monitoring;

/// <summary>
/// Neutral helper to pull the executable/target token out of an autostart command line.
/// Lives in Core (compiled on every target) so both the Windows and macOS persistence
/// monitors — and the process rules (docs/code-review.md #8) — can reuse it instead of
/// feeding a whole command line into a path classifier.
/// </summary>
public static class PersistencePathParser
{
    public static string? ExtractPath(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        command = Environment.ExpandEnvironmentVariables(command.Trim());
        if (command.StartsWith('"'))
        {
            var end = command.IndexOf('"', 1);
            if (end > 1) return command[1..end];
        }
        var parts = command.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.FirstOrDefault();
    }
}
