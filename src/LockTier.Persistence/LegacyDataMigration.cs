// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using LockTier.Contracts;
using LockTier.Contracts.NetworkRecovery;

namespace LockTier.Persistence;

/// <summary>
/// One-time migration from the old public name to LockTier. It is the only runtime code allowed to
/// know the old path, database, service, startup and feed names. User data is moved or merged, never
/// discarded because of a failed migration.
/// </summary>
public static class LegacyDataMigration
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public static void Migrate(bool stopLegacyProcesses = false)
    {
        if (stopLegacyProcesses)
        {
            StopProcess(LegacyIdentity.ProductName + ".Desktop");
            StopProcess(LegacyIdentity.ProductName + ".Service");
            StopProcess("Ironshroud.Desktop");
            StopProcess("Ironshroud.Service");
        }

        // Migrate previous public names (Axiom/Netpetra and Ironshroud v1.0–v1.1) into LockTier.
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var local = LockTierPaths.UserBaseDirectory;
        var common = LockTierPaths.MachineBaseDirectory;
        foreach (var legacyDir in new[] { LegacyIdentity.DataDirectoryName, "Axiom", "Ironshroud" })
        {
            MigrateDirectory(
                Path.Combine(local, legacyDir),
                Path.Combine(local, DatabasePaths.DataDirectoryName));
            MigrateDirectory(
                Path.Combine(common, legacyDir),
                Path.Combine(common, DatabasePaths.DataDirectoryName),
                requireTrustedOwner: true);
        }

        RemoveLegacyAutostart();
    }

    private static void MigrateDirectory(string oldDirectory, string newDirectory, bool requireTrustedOwner = false)
    {
        // Never follow a junction a standard user could have planted for the legacy name.
        if (PathSafety.IsReparsePointInPath(oldDirectory) ||
            PathSafety.IsReparsePointInPath(newDirectory))
        {
            return;
        }

        if (!Directory.Exists(oldDirectory))
        {
            return;
        }

        // Machine-wide legacy content is configuration/state input consumed by the SYSTEM service,
        // while the legacy folder sits in the user-writable ProgramData root (BUILTIN\Users may
        // create folders there). Only import it when the source and every imported entry are owned
        // by SYSTEM or Administrators; an unprivileged user planting C:\ProgramData\Netpetra must
        // not be able to inject trusted settings, snapshots or databases into ProgramData\LockTier.
        if (requireTrustedOwner && !IsTrustedOwner(oldDirectory, isDirectory: true))
        {
            TryLog(newDirectory, new InvalidOperationException(
                "Refused machine-wide legacy data: source directory is not owned by SYSTEM or Administrators."));
            return;
        }

        try
        {
            if (!Directory.Exists(newDirectory) && !requireTrustedOwner)
            {
                Directory.Move(oldDirectory, newDirectory);
            }
            else
            {
                if (!Directory.Exists(newDirectory))
                {
                    Directory.CreateDirectory(newDirectory);
                }

                MergeDirectory(oldDirectory, newDirectory, requireTrustedOwner);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // A locked database or running agent must not cause data loss. Keep the old tree and
            // retry on the next launch.
            TryLog(newDirectory, exception);
            return;
        }

        RenameDatabaseFiles(newDirectory, requireTrustedOwner);
        MigrateStarterFeed(newDirectory);
        UpgradeLegacyNetworkRecoveryHeader(newDirectory);
    }

    private static void UpgradeLegacyNetworkRecoveryHeader(string directory)
    {
        var path = Path.Combine(directory, NetworkRecoverySnapshotStore.FileName);
        if (!File.Exists(path) || PathSafety.IsReparsePointInPath(path))
        {
            return;
        }

        try
        {
            const long maxBytes = 1024 * 1024;
            var info = new FileInfo(path);
            if (info.Length <= 0 || info.Length > maxBytes)
            {
                return;
            }

            var raw = File.ReadAllText(path);
            if (raw.StartsWith("locktier-network-recovery=2", StringComparison.Ordinal))
            {
                return;
            }

            var read = NetworkRecoverySnapshotStore.Read(path);
            if (read.Status == NetworkRecoverySnapshotReadStatus.Valid && read.Snapshot is not null)
            {
                _ = NetworkRecoverySnapshotStore.TryWrite(path, read.Snapshot, out _);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            TryLog(directory, exception);
        }
    }

    private static void MergeDirectory(string source, string destination, bool requireTrustedOwner = false)
    {
        // Move non-conflicting content into the new tree so the old name disappears after a
        // successful migration. Conflicting files stay in the old tree for manual recovery.
        foreach (var directory in Directory.EnumerateDirectories(source))
        {
            if (IsReparsePoint(directory) ||
                (requireTrustedOwner && !IsTrustedOwner(directory, isDirectory: true)))
            {
                continue;
            }

            var target = Path.Combine(destination, Path.GetFileName(directory));
            if (PathSafety.IsReparsePointInPath(target))
            {
                continue;
            }

            try
            {
                if (!requireTrustedOwner && !Directory.Exists(target))
                {
                    Directory.Move(directory, target);
                }
                else
                {
                    if (!Directory.Exists(target))
                    {
                        Directory.CreateDirectory(target);
                    }

                    MergeDirectory(directory, target, requireTrustedOwner);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                TryLog(destination, exception);
            }
        }

        foreach (var file in Directory.EnumerateFiles(source))
        {
            if (IsReparsePoint(file) ||
                (requireTrustedOwner && !IsTrustedOwner(file, isDirectory: false)))
            {
                continue;
            }

            var target = Path.Combine(destination, Path.GetFileName(file));
            try
            {
                if (!File.Exists(target))
                {
                    File.Move(file, target);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                TryLog(destination, exception);
            }
        }

        MergeJsonLines(source, destination, "agent-evidence.jsonl", requireTrustedOwner);
        MergeJsonLines(source, destination, "privacy-shield-blocked.jsonl", requireTrustedOwner);

        try
        {
            if (!Directory.EnumerateFileSystemEntries(source).Any())
            {
                Directory.Delete(source);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            TryLog(destination, exception);
        }
    }

    private static void MergeJsonLines(string sourceDirectory, string destinationDirectory, string fileName, bool requireTrustedOwner)
    {
        var source = Path.Combine(sourceDirectory, fileName);
        var destination = Path.Combine(destinationDirectory, fileName);
        if (!File.Exists(source))
        {
            return;
        }

        // Apply the same reparse-point and trusted-owner checks as every other migrated entry,
        // so an unprivileged user cannot inject or link JSONL lines into ProgramData\LockTier.
        if (IsReparsePointInPath(source) ||
            IsReparsePointInPath(destination) ||
            (requireTrustedOwner && !IsTrustedOwner(source, isDirectory: false)))
        {
            return;
        }

        try
        {
            const int maxLines = 100_000;
            const long maxBytes = 16 * 1024 * 1024;
            if (new FileInfo(source).Length > maxBytes ||
                (File.Exists(destination) && new FileInfo(destination).Length > maxBytes))
            {
                return;
            }

            var lines = new HashSet<string>(StringComparer.Ordinal);
            if (File.Exists(destination))
            {
                foreach (var line in File.ReadLines(destination))
                {
                    if (!string.IsNullOrWhiteSpace(line) && lines.Count < maxLines)
                    {
                        lines.Add(line);
                    }
                }
            }

            foreach (var line in File.ReadLines(source))
            {
                if (!string.IsNullOrWhiteSpace(line) && lines.Count < maxLines)
                {
                    lines.Add(line);
                }
            }

            var tmp = destination + ".tmp-" + Guid.NewGuid().ToString("N");
            try
            {
                File.WriteAllLines(tmp, lines.OrderBy(line => line, StringComparer.Ordinal));
                File.Move(tmp, destination, overwrite: true);
            }
            finally
            {
                if (File.Exists(tmp))
                {
                    try { File.Delete(tmp); } catch { }
                }
            }

            File.Delete(source);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            TryLog(destinationDirectory, exception);
        }
    }

    private static void RenameDatabaseFiles(string directory, bool requireTrustedOwner)
    {
        var destDb = Path.Combine(directory, DatabasePaths.DatabaseFileName);
        if (File.Exists(destDb) || PathSafety.IsReparsePointInPath(destDb))
        {
            // Never pair -wal/-shm from a different legacy database onto an already-migrated DB.
            return;
        }

        foreach (var legacyDb in new[] { LegacyIdentity.DatabaseFileName, "axiom.db", "ironshroud.db" })
        {
            var srcDb = Path.Combine(directory, legacyDb);
            if (!File.Exists(srcDb))
            {
                continue;
            }

            if (!RenameIfNeeded(srcDb, destDb, requireTrustedOwner))
            {
                continue;
            }

            _ = RenameIfNeeded(
                Path.Combine(directory, legacyDb + "-wal"),
                Path.Combine(directory, DatabasePaths.DatabaseFileName + "-wal"),
                requireTrustedOwner);
            _ = RenameIfNeeded(
                Path.Combine(directory, legacyDb + "-shm"),
                Path.Combine(directory, DatabasePaths.DatabaseFileName + "-shm"),
                requireTrustedOwner);
            return;
        }
    }

    private static bool RenameIfNeeded(string source, string destination, bool requireTrustedOwner)
    {
        if (!File.Exists(source))
        {
            return false;
        }

        if (PathSafety.IsReparsePointInPath(source) ||
            PathSafety.IsReparsePointInPath(destination) ||
            (requireTrustedOwner && !IsTrustedOwner(source, isDirectory: false)))
        {
            return false;
        }

        if (!File.Exists(destination))
        {
            File.Move(source, destination);
            return true;
        }

        return false;
    }

    private static void MigrateStarterFeed(string directory)
    {
        var path = Path.Combine(directory, "community-feed.json");
        if (!File.Exists(path) || IsReparsePointInPath(path))
        {
            return;
        }

        try
        {
            var info = new FileInfo(path);
            if (info.Length <= 0 || info.Length > 1024 * 1024)
            {
                return;
            }

            var text = File.ReadAllText(path);
            var updated = text
                .Replace(LegacyIdentity.StarterFeedUrl, "locktier://starter", StringComparison.OrdinalIgnoreCase)
                .Replace("axiom://starter", "locktier://starter", StringComparison.OrdinalIgnoreCase)
                .Replace("ironshroud://starter", "locktier://starter", StringComparison.OrdinalIgnoreCase);
            if (!string.Equals(text, updated, StringComparison.Ordinal))
            {
                var tmp = path + ".tmp-" + Guid.NewGuid().ToString("N");
                try
                {
                    File.WriteAllText(tmp, updated);
                    File.Move(tmp, path, overwrite: true);
                }
                finally
                {
                    if (File.Exists(tmp))
                    {
                        try { File.Delete(tmp); } catch { }
                    }
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            TryLog(directory, exception);
        }
    }

    private static bool IsReparsePointInPath(string fullPath)
    {
        try
        {
            var current = Path.GetFullPath(fullPath);
            while (!string.IsNullOrEmpty(current))
            {
                if ((File.Exists(current) || Directory.Exists(current)) && IsReparsePoint(current))
                {
                    return true;
                }

                var parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.Ordinal))
                {
                    break;
                }

                current = parent;
            }

            return false;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return true;
        }
    }

    private static void RemoveLegacyAutostart()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true);
            key?.DeleteValue(LegacyIdentity.AutostartValueName, throwOnMissingValue: false);
            key?.DeleteValue("Axiom", throwOnMissingValue: false);
            key?.DeleteValue("IronShroud", throwOnMissingValue: false);
            key?.DeleteValue("Ironshroud", throwOnMissingValue: false);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
        }
    }

    private static void StopProcess(string processName)
    {
        try
        {
            foreach (var process in Process.GetProcessesByName(processName))
            {
                using (process)
                {
                    string? imagePath = null;
                    try { imagePath = process.MainModule?.FileName; } catch { }
                    if (!IsExpectedLegacyInstallPath(imagePath))
                    {
                        continue;
                    }

                    process.Kill(entireProcessTree: true);
                    process.WaitForExit(5_000);
                }
            }
        }
        catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
        }
    }

    private static bool IsExpectedLegacyInstallPath(string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return false;
        }

        try
        {
            var full = Path.GetFullPath(imagePath);
            var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var roots = new[]
            {
                string.IsNullOrWhiteSpace(programFiles) ? null : Path.Combine(programFiles, "LockTier"),
                string.IsNullOrWhiteSpace(programFiles) ? null : Path.Combine(programFiles, "Axiom"),
                string.IsNullOrWhiteSpace(programFiles) ? null : Path.Combine(programFiles, "Ironshroud"),
                string.IsNullOrWhiteSpace(programFiles) ? null : Path.Combine(programFiles, LegacyIdentity.ProductName),
                string.IsNullOrWhiteSpace(localAppData) ? null : Path.Combine(localAppData, "Programs", "LockTier"),
                string.IsNullOrWhiteSpace(localAppData) ? null : Path.Combine(localAppData, "Programs", "Axiom"),
                string.IsNullOrWhiteSpace(localAppData) ? null : Path.Combine(localAppData, "Programs", "Ironshroud"),
                string.IsNullOrWhiteSpace(localAppData) ? null : Path.Combine(localAppData, "Programs", LegacyIdentity.ProductName),
            };
            foreach (var root in roots)
            {
                if (!string.IsNullOrWhiteSpace(root) &&
                    full.StartsWith(Path.GetFullPath(root) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private static bool IsReparsePoint(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    private static bool IsTrustedOwner(string path, bool isDirectory)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        return IsTrustedOwnerWindows(path, isDirectory);
    }

    [SupportedOSPlatform("windows")]
    private static bool IsTrustedOwnerWindows(string path, bool isDirectory)
    {
        try
        {
            SecurityIdentifier? owner;
            if (isDirectory)
            {
                owner = new DirectoryInfo(path)
                    .GetAccessControl(AccessControlSections.Owner)
                    .GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            }
            else
            {
                owner = new FileInfo(path)
                    .GetAccessControl(AccessControlSections.Owner)
                    .GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            }

            return owner is not null &&
                   (owner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                    owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or System.Security.SecurityException or
                     InvalidOperationException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    private static void TryLog(string directory, Exception exception)
    {
        try
        {
            Directory.CreateDirectory(directory);
            File.AppendAllText(
                Path.Combine(directory, "migration.log"),
                $"{DateTimeOffset.UtcNow:O} {exception.GetType().Name}: {exception.Message}{Environment.NewLine}");
        }
        catch
        {
        }
    }
}
