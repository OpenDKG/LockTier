// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Text.Json;

namespace LockTier.Contracts.Blackbox;

/// <summary>One copied file, stored relative to the user's local application data.</summary>
public sealed record UpgradeDataEntry(string RelativePath, long Length);

/// <summary>A completed pre-upgrade backup of the data an update must never lose.</summary>
public sealed record UpgradeDataBackup(
    string Directory,
    IReadOnlyList<UpgradeDataEntry> Entries,
    IReadOnlyList<string> Notes)
{
    public long TotalBytes => Entries.Sum(entry => entry.Length);
}

/// <summary>What the post-upgrade check found: what it put back, what shrank, what failed.</summary>
public sealed record UpgradeDataRestoreResult(
    IReadOnlyList<string> Restored,
    IReadOnlyList<string> Shrunk,
    IReadOnlyList<string> Failed)
{
    public bool Ok => Failed.Count == 0;
}

/// <summary>
/// Keeps the findings, threat history and reporter/node identity across an upgrade.
///
/// A complete install re-runs the vendor Blackbox installer. That installer owns its own tree,
/// and LockTier's user-state snapshot deliberately excludes <c>hermes\blackbox</c> as an installer
/// path, so nothing today would notice if an update dropped the findings log, the reporter key or
/// the DKG identity. This guard copies the small, irreplaceable data before the installer runs and
/// restores anything that disappeared or was left empty. It never truncates or rewrites a file that
/// grew, because new findings are the point of keeping history.
/// </summary>
public static class UpgradeDataGuard
{
    /// <summary>How many timestamped backups stay on disk.</summary>
    public const int KeepBackups = 3;

    private const string ManifestName = "manifest.json";
    private const string ReportName = "guard-report.json";

    /// <summary>Rebuildable rule data, not history. Excluded to keep the backup small.</summary>
    private static readonly string[] SkipNames = ["privacy-shield-rules.json"];

    /// <summary>
    /// Rebuildable or very large vendor data that must not be copied on every upgrade: the
    /// Oxigraph store/logs, node_modules and Python venvs. A lab upgrade copied 8.3 GB / 116k
    /// files and froze the machine because these were included.
    /// </summary>
    private static readonly string[] SkipDirectories =
        ["oxigraph-data", "oxigraph", "swm-public-snapshots", "rfc64-sync", "node_modules", "venv", ".git", "__pycache__", "cache"];

    private static readonly string[] SkipExtensions = [".log", ".tmp", ".etl", ".exe", ".dll"];

    /// <summary>Individual files above this size are regenerable data, not findings or identity.</summary>
    private const long MaxFileBytes = 32L * 1024 * 1024;

    private static readonly string[] LockTierTopLevelPatterns = ["*.json", "*.jsonl", "*.db", "*.db-wal", "*.db-shm"];

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    /// <summary>
    /// Copies the Blackbox data, the LockTier history files and the DKG identity to a timestamped
    /// folder. Returns null when there is nothing to protect (a first install).
    /// </summary>
    public static UpgradeDataBackup? Capture(
        string? localAppData = null,
        string? backupRoot = null,
        DateTimeOffset? now = null)
    {
        var local = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var root = backupRoot ?? Path.Combine(local, "LockTier", "backups");
        var sources = Collect(local);
        if (sources.Count == 0)
        {
            return null;
        }

        var stamp = (now ?? DateTimeOffset.UtcNow).ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture);
        var directory = Path.Combine(root, "upgrade-" + stamp);
        CreatePrivateDirectory(root);
        CreatePrivateDirectory(directory);

        var normalizedLocal = EnsureTrailingSeparator(Path.GetFullPath(local));
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var normalizedHome = string.IsNullOrWhiteSpace(home)
            ? null
            : EnsureTrailingSeparator(Path.GetFullPath(home));

        var entries = new List<UpgradeDataEntry>();
        var notes = new List<string>();
        foreach (var source in sources)
        {
            if (IsReparsePointInPath(source))
            {
                notes.Add($"skipped symlink/reparse source: {Path.GetFileName(source)}");
                continue;
            }

            if (!TryMakeBucketedRelativePath(source, local, normalizedLocal, home, normalizedHome, out var relative))
            {
                notes.Add($"skipped out-of-root source: {Path.GetFileName(source)}");
                continue;
            }

            var target = Path.Combine(directory, relative);
            if (!TryResolveContainedPath(directory, EnsureTrailingSeparator(Path.GetFullPath(directory)), relative, out var safeTarget))
            {
                notes.Add($"skipped unsafe backup target: {relative}");
                continue;
            }

            try
            {
                CreatePrivateDirectory(Path.GetDirectoryName(safeTarget)!);
                CopyFilePrivate(source, safeTarget);
                entries.Add(new UpgradeDataEntry(relative, new FileInfo(safeTarget).Length));
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                notes.Add($"skipped {relative}: {exception.GetType().Name}");
            }
        }

        if (entries.Count == 0)
        {
            TryDelete(directory);
            return null;
        }

        var manifest = new BackupManifest((now ?? DateTimeOffset.UtcNow), entries);
        WriteTextAtomically(Path.Combine(directory, ManifestName), JsonSerializer.Serialize(manifest, JsonOptions));
        Prune(root);
        return new UpgradeDataBackup(directory, entries, notes);
    }

    /// <summary>
    /// Restores every backed-up file that is gone or empty. A file that shrank is reported but left
    /// alone; a file that grew is left alone. Writes <c>guard-report.json</c> next to the backup.
    /// </summary>
    public static UpgradeDataRestoreResult VerifyAndRestore(string backupDirectory, string? localAppData = null)
    {
        var local = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var restored = new List<string>();
        var shrunk = new List<string>();
        var failed = new List<string>();

        var manifestPath = Path.Combine(backupDirectory, ManifestName);
        if (!File.Exists(manifestPath))
        {
            failed.Add("the backup manifest is missing");
            return new UpgradeDataRestoreResult(restored, shrunk, failed);
        }

        BackupManifest? manifest;
        try
        {
            manifest = JsonSerializer.Deserialize<BackupManifest>(File.ReadAllText(manifestPath), JsonOptions);
        }
        catch (JsonException)
        {
            failed.Add("the backup manifest is unreadable");
            return new UpgradeDataRestoreResult(restored, shrunk, failed);
        }

        if (manifest is null)
        {
            failed.Add("the backup manifest is empty");
            return new UpgradeDataRestoreResult(restored, shrunk, failed);
        }

        var normalizedBackupRoot = EnsureTrailingSeparator(Path.GetFullPath(backupDirectory));
        var normalizedLocalRoot = EnsureTrailingSeparator(Path.GetFullPath(local));
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var normalizedHomeRoot = string.IsNullOrWhiteSpace(home)
            ? null
            : EnsureTrailingSeparator(Path.GetFullPath(home));

        foreach (var entry in manifest.Entries)
        {
            var relativePath = entry.RelativePath;
            if (string.IsNullOrWhiteSpace(relativePath) ||
                !TryResolveContainedPath(backupDirectory, normalizedBackupRoot, relativePath, out var source) ||
                !TryResolveRestoreTarget(relativePath, local, normalizedLocalRoot, home, normalizedHomeRoot, out var target))
            {
                failed.Add(relativePath ?? string.Empty);
                continue;
            }

            if (IsReparsePointInPath(source) || IsReparsePointInPath(target))
            {
                failed.Add(relativePath);
                continue;
            }

            if (!File.Exists(source))
            {
                failed.Add(relativePath);
                continue;
            }

            var current = File.Exists(target) ? new FileInfo(target).Length : -1;
            if (current > 0)
            {
                if (current < entry.Length)
                {
                    shrunk.Add(relativePath);
                }

                continue;
            }

            try
            {
                CreatePrivateDirectory(Path.GetDirectoryName(target)!);
                CopyFilePrivate(source, target);
                restored.Add(relativePath);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                failed.Add(relativePath);
            }
        }

        var report = new
        {
            checkedUtc = DateTimeOffset.UtcNow,
            restored,
            shrunk,
            failed,
        };
        try
        {
            WriteTextAtomically(Path.Combine(backupDirectory, ReportName), JsonSerializer.Serialize(report, JsonOptions));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // The report is diagnostic; a read-only backup folder must not fail the restore.
        }

        return new UpgradeDataRestoreResult(restored, shrunk, failed);
    }

    private static void WriteTextAtomically(string path, string content)
    {
        var tempPath = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tempPath, content, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tempPath, path, overwrite: true);
            tempPath = null;
        }
        finally
        {
            if (tempPath is not null)
            {
                try { File.Delete(tempPath); } catch { }
            }
        }
    }

    /// <summary>Removes old upgrade backups, keeping the newest <paramref name="keep"/>.</summary>
    public static IReadOnlyList<string> Prune(string backupRoot, int keep = KeepBackups)
    {
        var removed = new List<string>();
        if (!Directory.Exists(backupRoot))
        {
            return removed;
        }

        List<string> directories;
        try
        {
            directories = Directory.GetDirectories(backupRoot, "upgrade-*")
                .OrderByDescending(path => Path.GetFileName(path), StringComparer.Ordinal)
                .ToList();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return removed;
        }

        foreach (var directory in directories.Skip(Math.Max(1, keep)))
        {
            if (TryDelete(directory))
            {
                removed.Add(directory);
            }
        }

        return removed;
    }

    private static List<string> Collect(string local)
    {
        var files = new List<string>();

        var blackbox = Path.Combine(local, "hermes", "blackbox");
        if (Directory.Exists(blackbox))
        {
            files.AddRange(Enumerate(blackbox, "*", SearchOption.AllDirectories));
        }

        var hermesConfig = Path.Combine(local, "hermes", "config.yaml");
        if (File.Exists(hermesConfig))
        {
            files.Add(hermesConfig);
        }

        var locktier = Path.Combine(local, "LockTier");
        if (Directory.Exists(locktier))
        {
            foreach (var pattern in LockTierTopLevelPatterns)
            {
                files.AddRange(Enumerate(locktier, pattern, SearchOption.TopDirectoryOnly));
            }
        }

        // Every DKG home an install can leave behind: the bundled Blackbox home, LockTier's optional
        // standalone home, and the managed path. Backing up only one of them loses the node
        // identity and the local graph as soon as the install layout changes.
        foreach (var dkg in DkgHomeResolver.CandidateHomes(local))
        {
            if (Directory.Exists(dkg))
            {
                files.AddRange(Enumerate(dkg, "*", SearchOption.AllDirectories));
            }
        }

        return files
            .Where(path => !SkipNames.Contains(Path.GetFileName(path), StringComparer.OrdinalIgnoreCase))
            .Where(path => !SkipExtensions.Contains(Path.GetExtension(path), StringComparer.OrdinalIgnoreCase))
            .Where(path => !InSkippedDirectory(path))
            .Where(path => FileSize(path) <= MaxFileBytes)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static bool InSkippedDirectory(string path)
    {
        foreach (var segment in path.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (Array.Exists(SkipDirectories, name => string.Equals(name, segment, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    private static long FileSize(string path)
    {
        try
        {
            return new FileInfo(path).Length;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return long.MaxValue;
        }
    }

    private static string[] Enumerate(string path, string pattern, SearchOption option)
    {
        try
        {
            return Directory.EnumerateFiles(path, pattern, option).ToArray();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    private static bool TryDelete(string directory)
    {
        try
        {
            Directory.Delete(directory, recursive: true);
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static string EnsureTrailingSeparator(string fullPath) =>
        fullPath.EndsWith(Path.DirectorySeparatorChar) || fullPath.EndsWith(Path.AltDirectorySeparatorChar)
            ? fullPath
            : fullPath + Path.DirectorySeparatorChar;

    private static bool TryMakeBucketedRelativePath(
        string sourcePath,
        string localRoot,
        string normalizedLocalRoot,
        string? homeRoot,
        string? normalizedHomeRoot,
        out string bucketedRelativePath)
    {
        bucketedRelativePath = string.Empty;
        string fullSource;
        try
        {
            fullSource = Path.GetFullPath(sourcePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (fullSource.StartsWith(normalizedLocalRoot, comparison))
        {
            var rel = Path.GetRelativePath(localRoot, fullSource);
            if (!ContainsParentTraversal(rel))
            {
                bucketedRelativePath = Path.Combine("local", rel);
                return true;
            }
        }

        if (!string.IsNullOrWhiteSpace(homeRoot) &&
            !string.IsNullOrWhiteSpace(normalizedHomeRoot) &&
            fullSource.StartsWith(normalizedHomeRoot, comparison))
        {
            var rel = Path.GetRelativePath(homeRoot, fullSource);
            if (!ContainsParentTraversal(rel))
            {
                bucketedRelativePath = Path.Combine("home", rel);
                return true;
            }
        }

        return false;
    }

    private static bool TryResolveRestoreTarget(
        string relativePath,
        string localRoot,
        string normalizedLocalRoot,
        string? homeRoot,
        string? normalizedHomeRoot,
        out string targetPath)
    {
        targetPath = string.Empty;
        if (ContainsParentTraversal(relativePath))
        {
            return false;
        }

        var normalized = relativePath.Replace('\\', '/');
        if (normalized.StartsWith("local/", StringComparison.Ordinal))
        {
            return TryResolveContainedPath(localRoot, normalizedLocalRoot, normalized["local/".Length..], out targetPath);
        }

        if (normalized.StartsWith("home/", StringComparison.Ordinal))
        {
            return !string.IsNullOrWhiteSpace(homeRoot) &&
                   !string.IsNullOrWhiteSpace(normalizedHomeRoot) &&
                   TryResolveContainedPath(homeRoot, normalizedHomeRoot, normalized["home/".Length..], out targetPath);
        }

        // Backward compatibility with legacy unprefixed backups under localAppData.
        return TryResolveContainedPath(localRoot, normalizedLocalRoot, relativePath, out targetPath);
    }

    private static bool ContainsParentTraversal(string relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath) || Path.IsPathRooted(relativePath))
        {
            return true;
        }

        return relativePath.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries)
            .Any(seg => seg == "..");
    }

    private static bool IsReparsePointInPath(string path)
    {
        try
        {
            var current = Path.GetFullPath(path);
            while (!string.IsNullOrEmpty(current))
            {
                try
                {
                    if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    {
                        if (!OperatingSystem.IsMacOS() || current is not ("/var" or "/tmp" or "/etc"))
                        {
                            return true;
                        }
                    }
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                }

                var parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                current = parent;
            }

            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return true;
        }
    }

    private static void CreatePrivateDirectory(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(path);
            return;
        }

        if (!Directory.Exists(path))
        {
            Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        else
        {
            try
            {
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    private static void CopyFilePrivate(string source, string destination)
    {
        if (OperatingSystem.IsWindows())
        {
            File.Copy(source, destination, overwrite: true);
            return;
        }

        var tmp = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
            };
            using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var output = new FileStream(tmp, options))
            {
                input.CopyTo(output);
                output.Flush(flushToDisk: true);
            }

            File.Move(tmp, destination, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp))
            {
                try { File.Delete(tmp); } catch { }
            }
        }
    }

    private static bool TryResolveContainedPath(
        string root,
        string normalizedRoot,
        string? relativePath,
        out string fullPath)
    {
        fullPath = string.Empty;
        if (string.IsNullOrWhiteSpace(relativePath) || Path.IsPathRooted(relativePath) || ContainsParentTraversal(relativePath))
        {
            return false;
        }

        try
        {
            var candidate = Path.GetFullPath(Path.Combine(root, relativePath));
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (!candidate.StartsWith(normalizedRoot, comparison))
            {
                return false;
            }

            fullPath = candidate;
            return true;
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private sealed record BackupManifest(DateTimeOffset CreatedUtc, IReadOnlyList<UpgradeDataEntry> Entries);
}
