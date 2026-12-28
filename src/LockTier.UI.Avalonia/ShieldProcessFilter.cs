// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using LockTier.Core.Protection;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Desktop view of <see cref="ProtectedProcesses"/>. The list itself lives in LockTier.Core so the
/// service enforces exactly the same set (it refuses LockTier Shield block decisions for these
/// executables, whatever the IPC caller sends).
/// </summary>
internal static class ShieldProcessFilter
{
    private const int MaxUiSignatureCacheEntries = 2048;
    private static readonly TimeSpan UiSignatureCacheTtl = TimeSpan.FromMinutes(5);

    private static readonly string WindowsRoot =
        Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    private static readonly string ProgramFiles =
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);

    private static readonly string ProgramFilesX86 =
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

    private static readonly string ProgramData = OperatingSystem.IsWindows()
        ? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
        : string.Empty;

    private static readonly string LocalAppData =
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

    private static readonly string? OwnBundleRoot =
        OperatingSystem.IsMacOS() ? ProtectedProcesses.BundleRootOf(AppContext.BaseDirectory) : null;

    private static readonly ConcurrentDictionary<string, (bool IsIgnored, long ExpiresUtcTicks)> UiSignatureCache =
        new(StringComparer.OrdinalIgnoreCase);

    private static readonly ConcurrentDictionary<string, byte> UiSignatureInFlight =
        new(StringComparer.OrdinalIgnoreCase);

    private static readonly object UiSignatureCacheEvictionSync = new();

    internal const string MacHelperDirectory = ProtectedProcesses.MacHelperDirectory;

    internal const string MacInstalledBundle = ProtectedProcesses.MacInstalledBundle;

    internal const string MacFilterExtensionBundle = ProtectedProcesses.MacFilterExtensionBundle;

    /// <summary>
    /// Non-blocking desktop check: known OS and LockTier install roots are resolved immediately
    /// without disk I/O, while Windows Authenticode checks for arbitrary paths read from a
    /// non-blocking cache and queue <see cref="ProtectedProcesses.IsIgnored"/> on a background
    /// thread on cache miss so the 1s UI tick never blocks on <c>WinVerifyTrust</c>.
    /// </summary>
    public static bool IsIgnored(string? appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath))
        {
            return false;
        }

        string path;
        try
        {
            path = Path.GetFullPath(appPath);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        if (IsFastPathIgnored(path))
        {
            return true;
        }

        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        var nowTicks = DateTimeOffset.UtcNow.Ticks;
        if (UiSignatureCache.TryGetValue(path, out var cached) && cached.ExpiresUtcTicks > nowTicks)
        {
            return cached.IsIgnored;
        }

        if (UiSignatureInFlight.TryAdd(path, 0))
        {
            _ = Task.Run(() =>
            {
                try
                {
                    var ignored = ProtectedProcesses.IsIgnored(path);
                    UpdateUiSignatureCache(path, ignored);
                }
                catch
                {
                    UpdateUiSignatureCache(path, ignored: false);
                }
                finally
                {
                    UiSignatureInFlight.TryRemove(path, out _);
                }
            });
        }

        return false;
    }

    internal static void UpdateUiSignatureCache(string path, bool ignored)
    {
        var nowUtc = DateTimeOffset.UtcNow;
        var expiresTicks = nowUtc.Add(UiSignatureCacheTtl).Ticks;

        if (UiSignatureCache.Count >= MaxUiSignatureCacheEntries)
        {
            lock (UiSignatureCacheEvictionSync)
            {
                if (UiSignatureCache.Count >= MaxUiSignatureCacheEntries)
                {
                    var cutoff = nowUtc.Ticks;
                    foreach (var kvp in UiSignatureCache)
                    {
                        if (kvp.Value.ExpiresUtcTicks <= cutoff)
                        {
                            UiSignatureCache.TryRemove(kvp.Key, out _);
                        }
                    }

                    if (UiSignatureCache.Count >= MaxUiSignatureCacheEntries)
                    {
                        UiSignatureCache.Clear();
                    }
                }
            }
        }

        UiSignatureCache[path] = (ignored, expiresTicks);
    }

    internal static void ClearUiSignatureCacheForTests()
    {
        lock (UiSignatureCacheEvictionSync)
        {
            UiSignatureCache.Clear();
            UiSignatureInFlight.Clear();
        }
    }

    private static bool IsFastPathIgnored(string path) =>
        IsFastPathIgnoredForPlatform(
            path,
            isWindows: OperatingSystem.IsWindows(),
            isMacOs: OperatingSystem.IsMacOS(),
            isLinux: OperatingSystem.IsLinux(),
            macBundleRoot: OwnBundleRoot);

    internal static bool IsFastPathIgnoredForPlatform(
        string path,
        bool isWindows,
        bool isMacOs,
        bool isLinux,
        string? macBundleRoot)
    {
        if (isMacOs)
        {
            return ProtectedProcesses.IsMacSystemPath(path) ||
                   ProtectedProcesses.IsMacOwnPath(path, macBundleRoot) ||
                   (!string.IsNullOrWhiteSpace(LocalAppData) &&
                    (IsUnder(path, Path.Combine(LocalAppData, "Programs", "LockTier")) ||
                     IsUnder(path, Path.Combine(LocalAppData, "LockTier", "modules"))));
        }

        if (isLinux)
        {
            return ProtectedProcesses.IsLinuxOwnPath(path) ||
                   (!string.IsNullOrWhiteSpace(LocalAppData) &&
                    (IsUnder(path, Path.Combine(LocalAppData, "Programs", "LockTier")) ||
                     IsUnder(path, Path.Combine(LocalAppData, "LockTier", "modules"))));
        }

        if (!isWindows)
        {
            return false;
        }

        return (IsUnder(path, WindowsRoot) && !IsWritableWindowsSubpath(path)) ||
               (!string.IsNullOrWhiteSpace(ProgramFiles) && IsUnder(path, Path.Combine(ProgramFiles, "Microsoft"))) ||
               (!string.IsNullOrWhiteSpace(ProgramFilesX86) && IsUnder(path, Path.Combine(ProgramFilesX86, "Microsoft"))) ||
               (!string.IsNullOrWhiteSpace(LocalAppData) && IsUnder(path, Path.Combine(LocalAppData, "Programs", "LockTier"))) ||
               (!string.IsNullOrWhiteSpace(LocalAppData) && IsUnder(path, Path.Combine(LocalAppData, "LockTier", "modules"))) ||
               (!string.IsNullOrWhiteSpace(ProgramFiles) && IsUnder(path, Path.Combine(ProgramFiles, "LockTier"))) ||
               (!string.IsNullOrWhiteSpace(ProgramFilesX86) && IsUnder(path, Path.Combine(ProgramFilesX86, "LockTier")));
    }

    private static bool IsWritableWindowsSubpath(string path) =>
        !string.IsNullOrWhiteSpace(WindowsRoot) &&
        (IsUnder(path, Path.Combine(WindowsRoot, "Temp")) ||
         IsUnder(path, Path.Combine(WindowsRoot, "Tasks")) ||
         IsUnder(path, Path.Combine(WindowsRoot, "Tracing")) ||
         IsUnder(path, Path.Combine(WindowsRoot, "System32", "Tasks")) ||
         IsUnder(path, Path.Combine(WindowsRoot, "SysWOW64", "Tasks")));

    private static bool IsUnder(string path, string root)
    {
        if (string.IsNullOrWhiteSpace(root))
        {
            return false;
        }

        var prefix = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                     + Path.DirectorySeparatorChar;
        return path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(
                   path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                   root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                   StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsCriticalSystemProcess(string? appName, string? appPath) =>
        ProtectedProcesses.IsCriticalSystemProcess(appName, appPath);

    internal static bool IsMacSystemPath(string path) => ProtectedProcesses.IsMacSystemPath(path);

    internal static bool IsInOwnBundle(string path, string? bundleRoot) =>
        ProtectedProcesses.IsInOwnBundle(path, bundleRoot);

    internal static string? BundleRootOf(string baseDirectory) => ProtectedProcesses.BundleRootOf(baseDirectory);

    internal static bool IsMacOwnPath(string path, string? runningBundleRoot) =>
        ProtectedProcesses.IsMacOwnPath(path, runningBundleRoot);

    internal static bool IsLinuxOwnPath(string path) => ProtectedProcesses.IsLinuxOwnPath(path);
}
