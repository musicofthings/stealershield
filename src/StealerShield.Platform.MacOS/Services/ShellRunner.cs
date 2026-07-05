using System.Diagnostics;

namespace StealerShield.Platform.MacOS.Services;

/// <summary>Small helper to run a macOS CLI tool and capture stdout with a hard timeout.</summary>
public static class ShellRunner
{
    public sealed record ShellResult(int ExitCode, string StdOut, string StdErr, bool TimedOut);

    public static async Task<ShellResult> RunAsync(string fileName, IEnumerable<string> args, CancellationToken ct = default, int timeoutMs = 8000)
    {
        var psi = new ProcessStartInfo(fileName)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        try
        {
            using var p = Process.Start(psi);
            if (p is null) return new ShellResult(-1, "", "", false);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeoutMs);

            var stdOutTask = p.StandardOutput.ReadToEndAsync();
            var stdErrTask = p.StandardError.ReadToEndAsync();
            try
            {
                await p.WaitForExitAsync(timeoutCts.Token);
            }
            catch (OperationCanceledException)
            {
                try { p.Kill(entireProcessTree: true); } catch { }
                return new ShellResult(-1, await SafeAsync(stdOutTask), await SafeAsync(stdErrTask), true);
            }
            return new ShellResult(p.ExitCode, await SafeAsync(stdOutTask), await SafeAsync(stdErrTask), false);
        }
        catch (Exception ex)
        {
            return new ShellResult(-1, "", ex.Message, false);
        }
    }

    private static async Task<string> SafeAsync(Task<string> t)
    {
        try { return await t; } catch { return ""; }
    }
}
