// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Contracts;

/// <summary>
/// Canonical filesystem path-safety helpers for detecting junctions, symbolic links (including
/// dangling symlinks), and reparse points along a path hierarchy.
/// </summary>
public static class PathSafety
{
    /// <summary>
    /// Returns true when <paramref name="path"/> itself is a junction or symbolic link
    /// (including dangling links), or when its attributes cannot be inspected (fail closed).
    /// Returns false when the path is null/whitespace or does not exist and is not a dangling link.
    /// </summary>
    public static bool IsReparsePoint(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                return true;
            }

            // On Windows, GetFileAttributesEx never follows symlinks/junctions and always sets
            // FileAttributes.ReparsePoint for every symlink, junction, or mount point. Calling
            // ResolveLinkTarget on an existing non-reparse directory (e.g. C:\ or an ACL-hardened
            // C:\ProgramData\LockTier) opens a handle via CreateFile and falsely throws
            // UnauthorizedAccessException for non-elevated callers.
            if (OperatingSystem.IsWindows())
            {
                return false;
            }

            return File.ResolveLinkTarget(path, returnFinalTarget: false) is not null;
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            if (OperatingSystem.IsWindows())
            {
                return false;
            }

            // On Unix, File.GetAttributes uses stat() which throws on a dangling symlink;
            // verify via ResolveLinkTarget (lstat/readlink) before assuming the entry is absent.
            try
            {
                return File.ResolveLinkTarget(path, returnFinalTarget: false) is not null;
            }
            catch (Exception linkException) when (linkException is FileNotFoundException or DirectoryNotFoundException)
            {
                return false;
            }
            catch (Exception linkException) when (linkException is IOException or UnauthorizedAccessException or NotSupportedException)
            {
                return true;
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or PathTooLongException)
        {
            return true;
        }
    }

    /// <summary>
    /// Returns true when <paramref name="path"/> itself or any existing ancestor is a junction or
    /// symbolic link (including dangling links). On macOS, verified SIP-protected system root
    /// symlinks (<c>/var</c>, <c>/tmp</c>, <c>/etc</c> pointing to <c>private/...</c>) are allowed
    /// so paths under <see cref="Path.GetTempPath"/> or <c>/etc/locktier</c> are not falsely
    /// rejected. Fails closed (returns true) on I/O, permission, or malformed-path errors.
    /// Returns false when <paramref name="path"/> is null or whitespace.
    /// </summary>
    public static bool IsReparsePointInPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        try
        {
            var current = Path.GetFullPath(path);
            while (!string.IsNullOrEmpty(current))
            {
                if (IsReparsePoint(current) && !IsMacOsSystemSymlink(current))
                {
                    return true;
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
                     IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or PathTooLongException)
        {
            return true;
        }
    }

    /// <summary>
    /// On macOS, SIP-protected root directories <c>/var</c>, <c>/tmp</c>, and <c>/etc</c> are OS
    /// symlinks to <c>private/var</c>, <c>private/tmp</c>, and <c>private/etc</c>. Allowing only
    /// those verified root OS symlinks preserves full reparse-point blocking on every user-writable
    /// ancestor below them.
    /// </summary>
    public static bool IsMacOsSystemSymlink(string path)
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

        try
        {
            var target = new DirectoryInfo(path).LinkTarget;
            return string.Equals(target, expectedTarget, StringComparison.Ordinal) ||
                   string.Equals(target, "/" + expectedTarget, StringComparison.Ordinal);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return false;
        }
    }
}
