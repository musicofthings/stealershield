using StealerShield.Core.Abstractions;
using StealerShield.Core.Security;

namespace StealerShield.Platform.MacOS.Security;

/// <summary>
/// macOS zone classification. Maps POSIX/HFS paths to the shared PathZone vocabulary so the
/// rules engine and quarantine guardrails behave the same as on Windows.
/// </summary>
public sealed class MacPathClassifier : IPathClassifier
{
    private readonly string _home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

    public PathZone Classify(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return PathZone.Unknown;
        var p = Normalize(path);
        var home = Normalize(_home);

        if (p.StartsWith("/private/tmp") || p.StartsWith("/tmp") || p.StartsWith("/private/var/folders") || p.StartsWith("/var/folders"))
            return PathZone.Temp;
        if (p.StartsWith("/volumes"))                      return PathZone.UserWritable; // mounted DMG / removable — untrusted
        if (p.StartsWith(home + "/downloads"))             return PathZone.Downloads;
        if (p.StartsWith(home + "/desktop"))               return PathZone.Desktop;
        if (p.StartsWith(home + "/library"))               return PathZone.UserLibrary;
        if (p.StartsWith(home + "/applications") || p.StartsWith("/applications")) return PathZone.Applications;
        if (p.StartsWith("/system") || p.StartsWith("/usr") || p.StartsWith("/bin") || p.StartsWith("/sbin") || p.StartsWith("/library"))
            return PathZone.SystemArea;
        if (p.StartsWith(home))                            return PathZone.UserWritable; // anything else under the user's home
        return PathZone.Unknown;
    }

    public bool IsUserWritable(string? path) =>
        Classify(path) is PathZone.Temp or PathZone.Downloads or PathZone.Desktop or PathZone.UserLibrary or PathZone.UserWritable;

    private static string Normalize(string path)
    {
        try { path = Path.GetFullPath(path); } catch { /* keep raw */ }
        return path.TrimEnd('/').ToLowerInvariant();
    }
}
