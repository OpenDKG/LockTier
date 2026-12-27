// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;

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
                if (OperatingSystem.IsWindows())
                {
                    return IsDisallowedWindowsReparsePoint(path);
                }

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
                if (IsReparsePoint(current) && !IsMacOsSystemSymlink(current) && !IsLinuxSystemSymlink(current))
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

    /// <summary>
    /// On Linux (including Fedora Silverblue/Kinoite immutable OSTree desktops and merged-/usr
    /// distributions), OS root directories <c>/home</c>, <c>/bin</c>, <c>/lib</c>, <c>/lib64</c>,
    /// <c>/sbin</c>, and <c>/var/run</c> are standard OS symlinks. Allowing only those verified
    /// OS root symlinks preserves full symlink blocking on every user-writable ancestor below them.
    /// </summary>
    public static bool IsLinuxSystemSymlink(string path)
    {
        if (!OperatingSystem.IsLinux())
        {
            return false;
        }

        var normalized = path.TrimEnd('/');
        string[]? expectedTargets = normalized switch
        {
            "/home" => ["var/home", "/var/home"],
            "/bin" => ["usr/bin", "/usr/bin"],
            "/lib" => ["usr/lib", "/usr/lib"],
            "/lib64" => ["usr/lib64", "/usr/lib64"],
            "/sbin" => ["usr/sbin", "/usr/sbin"],
            "/var/run" => ["/run", "../run", "run"],
            _ => null,
        };
        if (expectedTargets is null)
        {
            return false;
        }

        try
        {
            var target = new DirectoryInfo(normalized).LinkTarget;
            if (string.IsNullOrEmpty(target))
            {
                return false;
            }

            foreach (var expected in expectedTargets)
            {
                if (string.Equals(target, expected, StringComparison.Ordinal))
                {
                    return true;
                }
            }

            return false;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return false;
        }
    }

    private const uint IoReparseTagMountPoint = 0xA0000003;
    private const uint IoReparseTagSymlink = 0xA000000C;
    private const uint IoReparseTagWof = 0x80000017;
    private const uint IoReparseTagAppExecLink = 0x8000001B;
    private const uint IoReparseTagProjFs = 0x9000001C;
    private const uint IoReparseTagCloudMask = 0xFFFF0FFF;
    private const uint IoReparseTagCloudBase = 0x9000001A;
    private static readonly IntPtr InvalidHandleValue = new(-1);

    private static bool IsBenignWindowsReparseTag(uint tag) =>
        tag is IoReparseTagWof or IoReparseTagAppExecLink or IoReparseTagProjFs ||
        (tag & IoReparseTagCloudMask) == IoReparseTagCloudBase;

    private static bool IsDisallowedWindowsReparsePoint(string path)
    {
        var queryPath = path;
        if (queryPath.Length > 3)
        {
            queryPath = queryPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }

        var handle = FindFirstFileW(queryPath, out var findData);
        if (handle == InvalidHandleValue)
        {
            // Fail closed when the reparse tag cannot be inspected.
            return true;
        }

        try
        {
            var tag = findData.dwReserved0;
            if (IsBenignWindowsReparseTag(tag))
            {
                return false;
            }

            return tag is IoReparseTagSymlink or IoReparseTagMountPoint;
        }
        finally
        {
            FindClose(handle);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Win32FindDataW
    {
        public uint dwFileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint dwReserved0;
        public uint dwReserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string cFileName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
        public string cAlternateFileName;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstFileW(string lpFileName, out Win32FindDataW lpFindFileData);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindClose(IntPtr hFindFile);
}
