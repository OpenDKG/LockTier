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
            if (IsReparsePointInPath(path) || !File.Exists(path))
            {
                return null;
            }

            var directory = Path.GetDirectoryName(path);
            if (string.IsNullOrEmpty(directory) || IsReparsePointInPath(directory))
            {
                return null;
            }

            var backup = Path.Combine(
                directory,
                $"{Path.GetFileName(path)}.locktier-backup-{DateTimeOffset.UtcNow:yyyyMMddHHmmssfff}");
            if (IsReparsePointInPath(backup))
            {
                return null;
            }

            File.Copy(path, backup, overwrite: false);
            return backup;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public static void WriteTextAtomically(string path, string content)
    {
        if (IsReparsePointInPath(path))
        {
            throw new IOException($"Refusing to write through a symbolic link or reparse point: {path}");
        }

        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
            if (IsReparsePointInPath(directory))
            {
                throw new IOException($"Refusing to write inside a symbolic link or reparse point directory: {directory}");
            }
        }

        var tmp = path + $".locktier-tmp-{Guid.NewGuid():N}";
        try
        {
            var bytes = new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(content);
            using (var stream = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(flushToDisk: true);
            }

            if (IsReparsePointInPath(path))
            {
                throw new IOException($"Target became a symbolic link or reparse point before atomic move: {path}");
            }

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

    public const int DefaultMaxConfigReadBytes = 512 * 1024;

    /// <summary>
    /// Reads a UTF-8 text file safely: refuses symlinks/junctions anywhere along the path and
    /// bounds memory allocation to <paramref name="maxBytes"/> (default 512 KiB).
    /// </summary>
    public static string ReadTextBounded(string path, int maxBytes = DefaultMaxConfigReadBytes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (IsReparsePointInPath(path))
        {
            throw new IOException($"Refusing to read through a symbolic link or reparse point: {path}");
        }

        var info = new FileInfo(path);
        if (!info.Exists)
        {
            throw new FileNotFoundException("File not found.", path);
        }

        if (info.Length > maxBytes)
        {
            throw new IOException($"File '{path}' exceeds maximum safe read size of {maxBytes} bytes.");
        }

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var ms = new MemoryStream((int)Math.Min(info.Length, maxBytes));
        var buffer = new byte[8192];
        var total = 0;
        int read;
        while ((read = stream.Read(buffer, 0, Math.Min(buffer.Length, maxBytes - total + 1))) > 0)
        {
            total += read;
            if (total > maxBytes)
            {
                throw new IOException($"File '{path}' grew beyond maximum safe read size of {maxBytes} bytes while reading.");
            }

            ms.Write(buffer, 0, read);
        }

        return System.Text.Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length).TrimStart('\uFEFF');
    }
}
