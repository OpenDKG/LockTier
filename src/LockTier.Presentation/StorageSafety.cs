// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;

namespace LockTier.Presentation;

/// <summary>Read-only filesystem safety checks used before an explicitly approved agent-hook write.</summary>
public static class StorageSafety
{
    public static bool IsReparsePoint(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                return true;
            }

            return File.ResolveLinkTarget(path, returnFinalTarget: false) is not null;
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            try
            {
                return File.ResolveLinkTarget(path, returnFinalTarget: false) is not null;
            }
            catch (Exception linkException) when (linkException is FileNotFoundException or DirectoryNotFoundException)
            {
                return false;
            }
            catch (Exception linkException) when (linkException is IOException or UnauthorizedAccessException)
            {
                return true;
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    /// <summary>
    /// Returns true when the path itself or any existing parent is a junction or symbolic link
    /// (including dangling links). This prevents installers and cleanup scripts from following a
    /// user-created link into data outside the LockTier-owned directory.
    /// </summary>
    public static bool IsReparsePointInPath(string path)
    {
        try
        {
            var current = Path.GetFullPath(path);
            while (!string.IsNullOrEmpty(current))
            {
                try
                {
                    var isLink = (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0 ||
                                 File.ResolveLinkTarget(current, returnFinalTarget: false) is not null;
                    if (isLink && !IsMacOsSystemSymlink(current))
                    {
                        return true;
                    }
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    // File.GetAttributes may throw on a dangling symlink on some platforms;
                    // verify via ResolveLinkTarget before assuming the segment does not exist.
                    try
                    {
                        if (File.ResolveLinkTarget(current, returnFinalTarget: false) is not null &&
                            !IsMacOsSystemSymlink(current))
                        {
                            return true;
                        }
                    }
                    catch (Exception linkEx) when (linkEx is FileNotFoundException or DirectoryNotFoundException)
                    {
                        // Segment does not exist yet; continue walking parents.
                    }
                }

                var parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) ||
                    string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                current = parent;
            }

            return false;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return true;
        }
    }

    private static bool IsMacOsSystemSymlink(string path)
    {
        if (!OperatingSystem.IsMacOS())
        {
            return false;
        }

        string? expectedTarget = path switch
        {
            "/var" => "private/var",
            "/tmp" => "private/tmp",
            "/etc" => "private/etc",
            _ => null,
        };
        if (expectedTarget is null)
        {
            return false;
        }

        var target = new DirectoryInfo(path).LinkTarget;
        return string.Equals(target, expectedTarget, StringComparison.Ordinal) ||
               string.Equals(target, "/" + expectedTarget, StringComparison.Ordinal);
    }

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
