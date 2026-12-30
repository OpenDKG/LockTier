// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Runtime.InteropServices;
using LockTier.Contracts;
using Microsoft.Win32.SafeHandles;

namespace LockTier.Core.RuntimeGuards;

/// <summary>
/// Shared file-opening and path-safety guard for Layers 5–8 runtime watchers running under
/// elevated service/daemon privileges (SYSTEM on Windows, root on Linux/macOS).
/// Blocks full-path symlinks/junctions/reparse points, Windows cloud placeholders (to avoid
/// triggering hydration), offline/device/directory attributes, and Unix FIFOs/special files.
/// </summary>
internal static class RuntimeGuardFileSafety
{
    internal const uint WindowsCloudPlaceholderFlags = 0x00440000u; // FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS

    private const FileAttributes DisallowedAttributes =
        FileAttributes.ReparsePoint |
        FileAttributes.Offline |
        FileAttributes.Device |
        FileAttributes.Directory;

    private const uint FileTypeDisk = 1;

    /// <summary>
    /// Returns true if <paramref name="fullPath"/> is empty, fails full-path reparse-point checks,
    /// carries disallowed attributes (ReparsePoint, Offline, Device, Directory), carries Windows
    /// cloud placeholder attributes (<c>0x00440000</c>), or cannot be inspected (fail closed).
    /// </summary>
    public static bool IsUnsafeOrCloudPlaceholderPath(string? fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath))
        {
            return true;
        }

        try
        {
            if (PathSafety.IsReparsePointInPath(fullPath))
            {
                return true;
            }

            var attrs = File.GetAttributes(fullPath);
            if ((attrs & DisallowedAttributes) != 0)
            {
                return true;
            }

            if (OperatingSystem.IsWindows() && (((uint)attrs & WindowsCloudPlaceholderFlags) != 0))
            {
                return true;
            }

            if (!OperatingSystem.IsWindows())
            {
                var info = new FileInfo(fullPath);
                if (!info.Exists || info.LinkTarget is not null)
                {
                    return true;
                }
            }

            return false;
        }
        catch
        {
            return true;
        }
    }

    /// <summary>
    /// Safely opens an untrusted user file for read-only inspection without following symlinks,
    /// triggering cloud placeholder hydration, or blocking on Unix FIFOs/special files.
    /// Returns <see langword="null"/> if the file is unsafe, missing, empty (when
    /// <paramref name="allowEmpty"/> is false), or exceeds <paramref name="maxBytes"/>.
    /// </summary>
    public static FileStream? TryOpenSafeReadStream(
        string? fullPath,
        long maxBytes,
        bool allowEmpty = false,
        int bufferSize = 4096,
        bool useAsync = false)
    {
        if (IsUnsafeOrCloudPlaceholderPath(fullPath))
        {
            return null;
        }

        try
        {
            var info = new FileInfo(fullPath!);
            if (!info.Exists)
            {
                return null;
            }

            if ((!allowEmpty && info.Length == 0) || info.Length > maxBytes)
            {
                return null;
            }

            if (OperatingSystem.IsWindows())
            {
                return TryOpenSafeWindowsStream(fullPath!, maxBytes, allowEmpty, bufferSize, useAsync);
            }

            return TryOpenSafeUnixStream(fullPath!, maxBytes, allowEmpty, bufferSize);
        }
        catch
        {
            return null;
        }
    }

    private static FileStream? TryOpenSafeWindowsStream(
        string fullPath,
        long maxBytes,
        bool allowEmpty,
        int bufferSize,
        bool useAsync)
    {
        FileStream? stream = null;
        try
        {
            stream = new FileStream(
                fullPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize,
                useAsync);

            var handle = stream.SafeFileHandle;
            if (handle.IsInvalid || handle.IsClosed)
            {
                stream.Dispose();
                return null;
            }

            // Post-open verification: must be a regular disk file without reparse/offline/device/cloud-placeholder flags.
            if (GetFileType(handle) != FileTypeDisk ||
                !GetFileInformationByHandle(handle, out var fileInfo))
            {
                stream.Dispose();
                return null;
            }

            const uint forbiddenMask = (uint)DisallowedAttributes | WindowsCloudPlaceholderFlags;
            if ((fileInfo.dwFileAttributes & forbiddenMask) != 0)
            {
                stream.Dispose();
                return null;
            }

            if (PathSafety.IsReparsePointInPath(fullPath))
            {
                stream.Dispose();
                return null;
            }

            var len = stream.Length;
            if ((!allowEmpty && len == 0) || len > maxBytes)
            {
                stream.Dispose();
                return null;
            }

            return stream;
        }
        catch
        {
            stream?.Dispose();
            return null;
        }
    }

    private static FileStream? TryOpenSafeUnixStream(
        string fullPath,
        long maxBytes,
        bool allowEmpty,
        int bufferSize)
    {
        // Open with O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC so FIFOs never deadlock
        // and leaf symlinks fail atomically with ELOOP.
        int flags;
        if (OperatingSystem.IsMacOS())
        {
            // macOS (x64 & arm64): O_RDONLY=0, O_NONBLOCK=0x0004, O_NOFOLLOW=0x0100, O_CLOEXEC=0x1000000
            flags = 0x0004 | 0x0100 | 0x1000000;
        }
        else if (OperatingSystem.IsLinux())
        {
            // Linux: O_RDONLY=0, O_NONBLOCK=0x0800, O_CLOEXEC=0x80000,
            // O_NOFOLLOW=0x10000 on arm64 vs 0x20000 on x64.
            var oNoFollow = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 0x10000 : 0x20000;
            flags = 0x0800 | oNoFollow | 0x80000;
        }
        else
        {
            return null;
        }

        var pathBytes = System.Text.Encoding.UTF8.GetBytes(fullPath + '\0');
        var fd = UnixOpen(pathBytes, flags, 0);
        if (fd < 0)
        {
            return null;
        }

        SafeFileHandle? handle = null;
        FileStream? stream = null;
        try
        {
            handle = new SafeFileHandle((nint)fd, ownsHandle: true);
            stream = new FileStream(handle, FileAccess.Read, bufferSize, isAsync: false);

            // FIFOs, pipes, sockets, and non-seekable devices report CanSeek == false (ESPIPE).
            if (!stream.CanSeek)
            {
                stream.Dispose();
                return null;
            }

            if (PathSafety.IsReparsePointInPath(fullPath))
            {
                stream.Dispose();
                return null;
            }

            var len = stream.Length;
            if ((!allowEmpty && len == 0) || len > maxBytes)
            {
                stream.Dispose();
                return null;
            }

            return stream;
        }
        catch
        {
            if (stream is not null)
            {
                stream.Dispose();
            }
            else if (handle is not null)
            {
                handle.Dispose();
            }
            else
            {
                _ = UnixClose(fd);
            }

            return null;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint dwFileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
        public uint dwVolumeSerialNumber;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint nNumberOfLinks;
        public uint nFileIndexHigh;
        public uint nFileIndexLow;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetFileType(SafeFileHandle hFile);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle hFile,
        out ByHandleFileInformation lpFileInformation);

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int UnixOpen(
        byte[] pathname,
        int flags,
        int mode);

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int UnixClose(int fd);
}
