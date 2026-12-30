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
    private const uint GenericRead = 0x80000000u;
    private const uint FileShareAll = 0x00000001u | 0x00000002u | 0x00000004u;
    private const uint OpenExisting = 3u;
    private const uint FileFlagOpenReparsePoint = 0x00200000u;
    private const uint FileFlagBackupSemantics = 0x02000000u;
    private const uint FileFlagOverlapped = 0x40000000u;
    private const uint FileNameNormalized = 0x0u;

    private const uint UnixModeTypeMask = 0xF000u;
    private const uint UnixModeRegularFile = 0x8000u;

    /// <summary>
    /// Returns true if <paramref name="path"/> starts with two slashes in any combination
    /// (<c>\\</c>, <c>//</c>, <c>\/</c>, <c>/\</c>) or an NT object namespace prefix (<c>\??\</c>, <c>/??/</c>),
    /// covering UNC network shares and Windows device/NT paths that could trigger outbound SMB
    /// Net-NTLMv2 authentication or bypass path validation.
    /// </summary>
    internal static bool IsDisallowedUncOrDevicePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return true;
        }

        var trimmed = path.Trim();
        if (trimmed.Length >= 2 && (trimmed[0] is '\\' or '/') && (trimmed[1] is '\\' or '/'))
        {
            return true;
        }

        if (trimmed.Length >= 3 && (trimmed[0] is '\\' or '/') && trimmed[1] == '?' && trimmed[2] == '?')
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Returns true if <paramref name="fullPath"/> is empty, is a UNC/device path, fails full-path
    /// reparse-point checks, carries disallowed attributes (ReparsePoint, Offline, Device, Directory),
    /// carries Windows cloud placeholder attributes (<c>0x00440000</c>), or cannot be inspected (fail closed).
    /// </summary>
    public static bool IsUnsafeOrCloudPlaceholderPath(string? fullPath)
    {
        if (IsDisallowedUncOrDevicePath(fullPath))
        {
            return true;
        }

        try
        {
            if (PathSafety.IsReparsePointInPath(fullPath))
            {
                return true;
            }

            var attrs = File.GetAttributes(fullPath!);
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
                var info = new FileInfo(fullPath!);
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
    /// <paramref name="allowEmpty"/> is false), exceeds <paramref name="maxBytes"/>, escapes
    /// <paramref name="expectedRootDir"/>, or (on Unix) is not a regular file owned by
    /// <paramref name="expectedUserUid"/> when specified.
    /// </summary>
    public static FileStream? TryOpenSafeReadStream(
        string? fullPath,
        long maxBytes,
        bool allowEmpty = false,
        int bufferSize = 4096,
        bool useAsync = false,
        string? expectedRootDir = null,
        uint? expectedUserUid = null)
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
                return TryOpenSafeWindowsStream(fullPath!, maxBytes, allowEmpty, bufferSize, useAsync, expectedRootDir);
            }

            return TryOpenSafeUnixStream(fullPath!, maxBytes, allowEmpty, bufferSize, expectedRootDir, expectedUserUid);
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
        bool useAsync,
        string? expectedRootDir)
    {
        SafeFileHandle? handle = null;
        FileStream? stream = null;
        try
        {
            // Open directly with CreateFileW + FILE_FLAG_OPEN_REPARSE_POINT so a leaf symlink
            // swapped in after pre-checks is opened as the reparse point itself (never followed)
            // and rejected by GetFileInformationByHandle below.
            var flags = FileFlagOpenReparsePoint | (useAsync ? FileFlagOverlapped : 0u);
            handle = CreateFileW(
                fullPath,
                GenericRead,
                FileShareAll,
                nint.Zero,
                OpenExisting,
                flags,
                nint.Zero);

            if (handle.IsInvalid || handle.IsClosed)
            {
                handle.Dispose();
                return null;
            }

            // Post-open verification: must be a regular disk file without reparse/offline/device/cloud-placeholder flags.
            if (GetFileType(handle) != FileTypeDisk ||
                !GetFileInformationByHandle(handle, out var fileInfo))
            {
                handle.Dispose();
                return null;
            }

            const uint forbiddenMask = (uint)DisallowedAttributes | WindowsCloudPlaceholderFlags;
            if ((fileInfo.dwFileAttributes & forbiddenMask) != 0)
            {
                handle.Dispose();
                return null;
            }

            // Resolve the kernel's authoritative final path for the opened handle.
            // This atomically catches ancestor symlink/junction TOCTOU swaps and UNC redirects.
            if (!TryGetFinalPathNameByHandle(handle, out var finalPath))
            {
                handle.Dispose();
                return null;
            }

            if (!string.IsNullOrWhiteSpace(expectedRootDir))
            {
                if (!TryGetCanonicalWindowsDirectoryPath(expectedRootDir, out var canonicalRoot))
                {
                    handle.Dispose();
                    return null;
                }

                var rootPrefix = canonicalRoot.TrimEnd('\\') + "\\";
                if (!finalPath.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    handle.Dispose();
                    return null;
                }
            }
            else if (PathSafety.IsReparsePointInPath(fullPath) || PathSafety.IsReparsePointInPath(finalPath))
            {
                handle.Dispose();
                return null;
            }

            stream = new FileStream(handle, FileAccess.Read, bufferSize, isAsync: useAsync);
            handle = null; // Ownership transferred to FileStream.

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
            else
            {
                handle?.Dispose();
            }

            return null;
        }
    }

    private static bool TryGetCanonicalWindowsDirectoryPath(string dirPath, out string canonicalPath)
    {
        canonicalPath = string.Empty;
        if (IsDisallowedUncOrDevicePath(dirPath))
        {
            return false;
        }

        using var dirHandle = CreateFileW(
            dirPath,
            0u, // Query metadata only
            FileShareAll,
            nint.Zero,
            OpenExisting,
            FileFlagBackupSemantics | FileFlagOpenReparsePoint,
            nint.Zero);

        if (dirHandle.IsInvalid || dirHandle.IsClosed)
        {
            return false;
        }

        if (!GetFileInformationByHandle(dirHandle, out var dirInfo))
        {
            return false;
        }

        if ((dirInfo.dwFileAttributes & (uint)FileAttributes.Directory) == 0 ||
            (dirInfo.dwFileAttributes & (uint)FileAttributes.ReparsePoint) != 0)
        {
            return false;
        }

        return TryGetFinalPathNameByHandle(dirHandle, out canonicalPath);
    }

    private static bool TryGetFinalPathNameByHandle(SafeFileHandle handle, out string normalizedPath)
    {
        normalizedPath = string.Empty;
        var required = GetFinalPathNameByHandleW(handle, null, 0, FileNameNormalized);
        if (required == 0 || required > 32768)
        {
            return false;
        }

        var buffer = new char[required + 1];
        var written = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, FileNameNormalized);
        if (written == 0 || written >= buffer.Length)
        {
            return false;
        }

        var raw = new string(buffer, 0, (int)written);
        // Reject UNC final paths (e.g. \\?\UNC\server\share\file).
        if (raw.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (raw.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            raw = raw[4..];
        }

        if (IsDisallowedUncOrDevicePath(raw))
        {
            return false;
        }

        normalizedPath = raw;
        return true;
    }

    private static FileStream? TryOpenSafeUnixStream(
        string fullPath,
        long maxBytes,
        bool allowEmpty,
        int bufferSize,
        string? expectedRootDir,
        uint? expectedUserUid)
    {
        int oNonBlock;
        int oNoFollow;
        int oDirectory;
        int oCloExec;
        if (OperatingSystem.IsMacOS())
        {
            // macOS (x64 & arm64): O_RDONLY=0, O_NONBLOCK=0x0004, O_NOFOLLOW=0x0100,
            // O_DIRECTORY=0x100000, O_CLOEXEC=0x1000000
            oNonBlock = 0x0004;
            oNoFollow = 0x0100;
            oDirectory = 0x100000;
            oCloExec = 0x1000000;
        }
        else if (OperatingSystem.IsLinux())
        {
            // Linux: O_RDONLY=0, O_NONBLOCK=0x0800, O_CLOEXEC=0x80000;
            // arm64 asm-generic: O_DIRECTORY=0x4000, O_NOFOLLOW=0x10000;
            // x64: O_DIRECTORY=0x10000, O_NOFOLLOW=0x20000.
            var isArm64 = RuntimeInformation.ProcessArchitecture == Architecture.Arm64;
            oNonBlock = 0x0800;
            oDirectory = isArm64 ? 0x4000 : 0x10000;
            oNoFollow = isArm64 ? 0x10000 : 0x20000;
            oCloExec = 0x80000;
        }
        else
        {
            return null;
        }

        var fd = OpenUnixPathComponentByComponent(
            fullPath,
            expectedRootDir,
            oDirectory | oNoFollow | oCloExec,
            oDirectory | oCloExec,
            oNonBlock | oNoFollow | oCloExec);
        if (fd < 0)
        {
            return null;
        }

        SafeFileHandle? handle = null;
        FileStream? stream = null;
        try
        {
            // Verify S_ISREG(st_mode) and optional st_uid on the opened descriptor itself.
            if (!TryFstatUnixFd(fd, out var stMode, out var stUid))
            {
                _ = UnixClose(fd);
                return null;
            }

            if ((stMode & UnixModeTypeMask) != UnixModeRegularFile)
            {
                _ = UnixClose(fd);
                return null;
            }

            if (expectedUserUid.HasValue && stUid != expectedUserUid.Value)
            {
                _ = UnixClose(fd);
                return null;
            }

            handle = new SafeFileHandle((nint)fd, ownsHandle: true);
            stream = new FileStream(handle, FileAccess.Read, bufferSize, isAsync: false);

            // FIFOs, pipes, sockets, and non-seekable devices report CanSeek == false (ESPIPE).
            if (!stream.CanSeek)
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

    private static int OpenUnixPathComponentByComponent(
        string fullPath,
        string? expectedRootDir,
        int dirNoFollowFlags,
        int dirSystemSymlinkFlags,
        int leafFlags)
    {
        var normalizedTarget = Path.GetFullPath(fullPath);
        if (!normalizedTarget.StartsWith('/'))
        {
            return -1;
        }

        int lockedRootDepth = 0;
        if (!string.IsNullOrWhiteSpace(expectedRootDir))
        {
            var normalizedRoot = Path.GetFullPath(expectedRootDir).TrimEnd('/');
            if (string.IsNullOrEmpty(normalizedRoot))
            {
                normalizedRoot = "/";
            }

            var rootPrefix = normalizedRoot == "/" ? "/" : normalizedRoot + "/";
            if (!normalizedTarget.StartsWith(rootPrefix, StringComparison.Ordinal))
            {
                return -1;
            }

            lockedRootDepth = normalizedRoot == "/"
                ? 0
                : normalizedRoot.Split('/', StringSplitOptions.RemoveEmptyEntries).Length;
        }

        var segments = normalizedTarget.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return -1;
        }

        foreach (var seg in segments)
        {
            if (seg is "." or "..")
            {
                return -1;
            }
        }

        var rootBytes = System.Text.Encoding.UTF8.GetBytes("/\0");
        var currentDirFd = UnixOpen(rootBytes, dirNoFollowFlags);
        if (currentDirFd < 0)
        {
            return -1;
        }

        try
        {
            var accumulated = string.Empty;
            for (var i = 0; i < segments.Length - 1; i++)
            {
                var segment = segments[i];
                accumulated += "/" + segment;
                var segBytes = System.Text.Encoding.UTF8.GetBytes(segment + '\0');

                var nextDirFd = UnixOpenAt(currentDirFd, segBytes, dirNoFollowFlags);
                if (nextDirFd < 0)
                {
                    // Allow verified OS-owned root symlinks (/var, /tmp, /etc on macOS;
                    // /home, /var/run on immutable Linux) strictly ABOVE expectedRootDir.
                    var canAllowOsSymlink = (lockedRootDepth == 0 || i < lockedRootDepth) &&
                                            (PathSafety.IsMacOsSystemSymlink(accumulated) ||
                                             PathSafety.IsLinuxSystemSymlink(accumulated));
                    if (!canAllowOsSymlink)
                    {
                        return -1;
                    }

                    nextDirFd = UnixOpenAt(currentDirFd, segBytes, dirSystemSymlinkFlags);
                    if (nextDirFd < 0)
                    {
                        return -1;
                    }
                }

                _ = UnixClose(currentDirFd);
                currentDirFd = nextDirFd;
            }

            var leafBytes = System.Text.Encoding.UTF8.GetBytes(segments[^1] + '\0');
            return UnixOpenAt(currentDirFd, leafBytes, leafFlags);
        }
        finally
        {
            if (currentDirFd >= 0)
            {
                _ = UnixClose(currentDirFd);
            }
        }
    }

    private static bool TryFstatUnixFd(int fd, out uint stMode, out uint stUid)
    {
        stMode = 0;
        stUid = 0;
        var buf = new byte[256];

        if (OperatingSystem.IsMacOS())
        {
            var rc = RuntimeInformation.ProcessArchitecture == Architecture.X64
                ? UnixFstatMacOsX64(fd, buf)
                : UnixFstat(fd, buf);
            if (rc != 0)
            {
                return false;
            }

            // macOS 64-bit struct stat: st_mode is uint16 at offset 4, st_uid is uint32 at offset 16.
            stMode = BitConverter.ToUInt16(buf, 4);
            stUid = BitConverter.ToUInt32(buf, 16);
            return true;
        }

        if (OperatingSystem.IsLinux())
        {
            int rc;
            try
            {
                rc = UnixFstat(fd, buf);
            }
            catch (EntryPointNotFoundException)
            {
                var ver = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 0 : 1;
                rc = UnixFxstat(ver, fd, buf);
            }

            if (rc != 0)
            {
                return false;
            }

            if (RuntimeInformation.ProcessArchitecture == Architecture.Arm64)
            {
                // Linux arm64 asm-generic struct stat: st_mode is uint32 at offset 16, st_uid is uint32 at offset 24.
                stMode = BitConverter.ToUInt32(buf, 16);
                stUid = BitConverter.ToUInt32(buf, 24);
            }
            else
            {
                // Linux x86_64 struct stat: st_mode is uint32 at offset 24, st_uid is uint32 at offset 28.
                stMode = BitConverter.ToUInt32(buf, 24);
                stUid = BitConverter.ToUInt32(buf, 28);
            }

            return true;
        }

        return false;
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
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        [Out] char[]? lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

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
        int flags);

    [DllImport("libc", EntryPoint = "openat", SetLastError = true)]
    private static extern int UnixOpenAt(
        int dirfd,
        byte[] pathname,
        int flags);

    [DllImport("libc", EntryPoint = "fstat", SetLastError = true)]
    private static extern int UnixFstat(
        int fd,
        [Out] byte[] statBuf);

    [DllImport("libc", EntryPoint = "fstat$INODE64", SetLastError = true)]
    private static extern int UnixFstatMacOsX64(
        int fd,
        [Out] byte[] statBuf);

    [DllImport("libc", EntryPoint = "__fxstat", SetLastError = true)]
    private static extern int UnixFxstat(
        int ver,
        int fd,
        [Out] byte[] statBuf);

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int UnixClose(int fd);
}
