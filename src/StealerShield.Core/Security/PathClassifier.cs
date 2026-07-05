using StealerShield.Core.Abstractions;

namespace StealerShield.Core.Security;

// Shared zone vocabulary across platforms. Windows uses Temp/AppData/.../Windows/ProgramData;
// macOS uses Temp/Downloads/Desktop/UserLibrary/Applications/SystemArea. Overlapping names
// (Temp, Downloads, Desktop, UserWritable) keep the rules engine platform-agnostic.
public enum PathZone { Unknown, Temp, AppData, LocalAppData, Downloads, Desktop, RecycleBin, ProgramFiles, Windows, ProgramData, UserWritable, UserLibrary, Applications, SystemArea }

public sealed class PathClassifier : IPathClassifier
{
    public PathZone Classify(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return PathZone.Unknown;
        var full = Normalize(path);
        var temp = Normalize(Path.GetTempPath());
        var appData = Normalize(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
        var localAppData = Normalize(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
        var desktop = Normalize(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
        var windows = Normalize(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        var programFiles = Normalize(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        var programFilesX86 = Normalize(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        var programData = Normalize(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        var downloads = Normalize(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"));

        if (IsUnder(full, temp) || full.Contains(@"\appdata\local\temp\", StringComparison.OrdinalIgnoreCase)) return PathZone.Temp;
        if (IsUnder(full, downloads) || full.Contains(@"\downloads\", StringComparison.OrdinalIgnoreCase)) return PathZone.Downloads;
        if (IsUnder(full, desktop) || full.Contains(@"\desktop\", StringComparison.OrdinalIgnoreCase)) return PathZone.Desktop;
        if (full.Contains(@"\$recycle.bin\", StringComparison.OrdinalIgnoreCase)) return PathZone.RecycleBin;
        if (IsUnder(full, localAppData) || full.Contains(@"\appdata\local\", StringComparison.OrdinalIgnoreCase)) return PathZone.LocalAppData;
        if (IsUnder(full, appData) || full.Contains(@"\appdata\roaming\", StringComparison.OrdinalIgnoreCase)) return PathZone.AppData;
        if (IsUnder(full, programFiles) || IsUnder(full, programFilesX86) || full.StartsWith(@"c:\program files", StringComparison.OrdinalIgnoreCase)) return PathZone.ProgramFiles;
        if (IsUnder(full, windows) || full.StartsWith(@"c:\windows", StringComparison.OrdinalIgnoreCase)) return PathZone.Windows;
        if (IsUnder(full, programData) || full.StartsWith(@"c:\programdata", StringComparison.OrdinalIgnoreCase)) return PathZone.ProgramData;
        return PathZone.Unknown;
    }

    public bool IsUserWritable(string? path) => Classify(path) is PathZone.Temp or PathZone.AppData or PathZone.LocalAppData or PathZone.Downloads or PathZone.Desktop or PathZone.RecycleBin or PathZone.UserWritable;
    public static string Normalize(string path) => Path.GetFullPath(Environment.ExpandEnvironmentVariables(path)).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).ToLowerInvariant();
    private static bool IsUnder(string path, string root) => !string.IsNullOrWhiteSpace(root) && (path.Equals(root, StringComparison.OrdinalIgnoreCase) || path.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
}
