// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Runtime.InteropServices;
using LockTier.Infrastructure.Unix.Interop;
using Microsoft.Win32.SafeHandles;

namespace LockTier.Infrastructure.Unix.Install;

/// <summary>
/// What the root-owned copy of the daemon must look like, on any Unix. The init system trusts the
/// job definition's owner, not the program, so a daemon that runs from a user-writable location
/// could be replaced by any process of that user. <c>--install-service</c> therefore copies the
/// published daemon into a root-owned directory (<c>/Library/PrivilegedHelperTools/com.locktier.service</c>
/// on macOS, <c>/usr/libexec/locktier</c> on Linux; 0755 dirs, 0644 files, 0755 executables) and
/// refuses to start it unless <see cref="Audit"/> passes. This is the Unix twin of upstream's
/// Windows <c>ServiceImageProtection</c>.
/// </summary>
public static class ProtectedImageLayout
{
    public const string DaemonFileName = "locktierd";

    public const UnixFileMode DirectoryMode =
        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
        UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherExecute;

    public const UnixFileMode ExecutableMode = DirectoryMode;

    public const UnixFileMode FileMode =
        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;

    public const UnixFileMode AnyExecute = UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute;

    /// <summary>Mode a copied entry gets: directories and anything executable 0755, data 0644.</summary>
    public static UnixFileMode ModeFor(bool isDirectory, UnixFileMode sourceMode) =>
        isDirectory || (sourceMode & AnyExecute) != 0 ? ExecutableMode : FileMode;

    /// <summary>
    /// Pure check of a file listing: every entry must be uid 0 and neither group- nor
    /// world-writable, the directory and the daemon must be present, and the daemon executable.
    /// Returns the problems found (empty = pass).
    /// </summary>
    public static IReadOnlyList<string> Audit(string imageDirectory, IReadOnlyList<UnixFileEntry> entries)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(imageDirectory);
        ArgumentNullException.ThrowIfNull(entries);

        var problems = new List<string>();
        var daemonPath = Path.Combine(imageDirectory, DaemonFileName);
        var directory = entries.FirstOrDefault(entry => entry.Path == imageDirectory);
        if (directory is null)
        {
            problems.Add($"{imageDirectory} is missing from the listing.");
        }
        else if (!directory.IsDirectory)
        {
            problems.Add($"{imageDirectory} is not a directory.");
        }

        var daemon = entries.FirstOrDefault(entry => entry.Path == daemonPath);
        if (daemon is null)
        {
            problems.Add($"{daemonPath} is missing from the listing.");
        }
        else if ((daemon.Permissions & 0x49) == 0)
        {
            problems.Add($"{daemonPath} is not executable ({daemon.Describe()}).");
        }

        foreach (var entry in entries)
        {
            if (!entry.IsRootOwned)
            {
                problems.Add($"{entry.Path} is owned by uid {entry.Uid.ToString(CultureInfo.InvariantCulture)}, not root ({entry.Describe()}).");
            }

            if (entry.IsGroupOrWorldWritable)
            {
                problems.Add($"{entry.Path} is group- or world-writable ({entry.Describe()}).");
            }
        }

        return problems;
    }

    /// <summary>Every path under <paramref name="directory"/> including itself (depth first, sorted).</summary>
    public static IReadOnlyList<string> EnumerateTree(string directory)
    {
        var paths = new List<string> { directory };
        paths.AddRange(Directory
            .EnumerateFileSystemEntries(directory, "*", SearchOption.AllDirectories)
            .Order(StringComparer.Ordinal));
        return paths;
    }

    /// <summary>
    /// Enumerates regular entries under <paramref name="directory"/> without following symlinks,
    /// junctions or other reparse points. Installer staging must never import an external file
    /// through a link planted in the user-controlled publish directory.
    /// </summary>
    public static IReadOnlyList<string> EnumerateRegularEntriesNoReparse(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        var entries = new List<string>();
        var pending = new Stack<string>();
        pending.Push(directory);
        while (pending.Count > 0)
        {
            var current = pending.Pop();
            foreach (var entry in Directory.EnumerateFileSystemEntries(current))
            {
                FileAttributes attributes;
                try
                {
                    attributes = File.GetAttributes(entry);
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                    continue;
                }

                if ((attributes & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                if ((attributes & FileAttributes.Directory) != 0)
                {
                    entries.Add(entry);
                    pending.Push(entry);
                }
                else
                {
                    entries.Add(entry);
                }
            }
        }

        return entries;
    }

    /// <summary>
    /// Copies a single regular file into the root-owned staging directory without following symlinks
    /// (O_NOFOLLOW on Unix) so a concurrent symlink swap between enumeration and copy cannot leak
    /// arbitrary root-readable files into a 0644 staged image.
    /// </summary>
    public static void CopyRegularFileNoFollow(string sourcePath, string destinationPath, UnixFileMode targetMode)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);

        if (OperatingSystem.IsWindows())
        {
            if ((File.GetAttributes(sourcePath) & FileAttributes.ReparsePoint) != 0)
            {
                throw new IOException($"Refusing to copy reparse point '{sourcePath}'.");
            }

            File.Copy(sourcePath, destinationPath, overwrite: false);
            return;
        }

        // O_RDONLY = 0. O_NOFOLLOW is 0x00020000 on Linux (x86_64/arm64) and 0x00000100 on macOS.
        // Linux ARM64 uses 0x00020000 as well? Note: on Linux arm64 O_NOFOLLOW is 0x100000 (0400000 octal),
        // whereas on Linux x86_64 O_NOFOLLOW is 0x20000 (0400000 octal). Check architecture explicitly.
        int openFlags = OperatingSystem.IsMacOS()
            ? 0x00000100
            : (RuntimeInformation.ProcessArchitecture is Architecture.Arm64 or Architecture.Arm
                ? 0x00010000
                : 0x00020000);

        var utf8Path = System.Text.Encoding.UTF8.GetBytes(sourcePath + '\0');
        var fd = PosixOpen(utf8Path, openFlags);
        if (fd < 0)
        {
            var errno = Marshal.GetLastPInvokeError();
            throw new IOException($"Refusing to open '{sourcePath}' without following symlinks (errno={errno}).");
        }

        using var handle = new SafeFileHandle((nint)fd, ownsHandle: true);
        // Verify source is still not a symlink or directory before copying its bytes.
        var attrs = File.GetAttributes(sourcePath);
        if ((attrs & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
        {
            throw new IOException($"Refusing to copy non-regular file '{sourcePath}'.");
        }

        var outOptions = new FileStreamOptions
        {
            Mode = System.IO.FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            UnixCreateMode = targetMode,
        };
        using var input = new FileStream(handle, FileAccess.Read);
        using var output = new FileStream(destinationPath, outOptions);
        input.CopyTo(output);
        output.Flush(flushToDisk: true);
    }

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int PosixOpen(byte[] pathname, int flags);

    /// <summary>
    /// Same check as the Windows installer after the copy to Program Files: the installed daemon
    /// must be byte-identical (SHA-256) to the image the administrator prompt ran.
    /// </summary>
    public static bool FilesMatch(string left, string right)
    {
        try
        {
            return string.Equals(Hash(left), Hash(right), StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static string Hash(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream));
    }
}
