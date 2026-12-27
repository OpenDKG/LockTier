// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;

namespace LockTier.Presentation;

/// <summary>Read-only filesystem safety checks used before an explicitly approved agent-hook write.</summary>
public static class StorageSafety
{
    public static bool IsReparsePoint(string path) =>
        LockTier.Contracts.PathSafety.IsReparsePoint(path);

    /// <summary>
    /// Returns true when the path itself or any existing parent is a junction or symbolic link
    /// (including dangling links). This prevents installers and cleanup scripts from following a
    /// user-created link into data outside the LockTier-owned directory.
    /// </summary>
    public static bool IsReparsePointInPath(string path) =>
        LockTier.Contracts.PathSafety.IsReparsePointInPath(path);

    public static string? BackupFile(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            var directory = Path.GetDirectoryName(path);
            if (string.IsNullOrEmpty(directory))
            {
                return null;
            }

            var backup = Path.Combine(
                directory,
                $"{Path.GetFileName(path)}.locktier-backup-{DateTimeOffset.UtcNow:yyyyMMddHHmmssfff}");
            File.Copy(path, backup, overwrite: false);
            return backup;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
