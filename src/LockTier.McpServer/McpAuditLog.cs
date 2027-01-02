// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace LockTier.McpServer;

/// <summary>
/// Bounded, thread-safe, tamper-evident local JSONL audit log for read-only MCP tool invocations.
/// Each entry chains a SHA-256 hash to the previous line's hash so post-hoc edits or deletions
/// by a same-user process are cryptographically detectable via <see cref="VerifyChain"/>.
/// </summary>
internal static class McpAuditLog
{
    private const long MaxBytes = 512 * 1024;
    private const string GenesisHash = "GENESIS";
    private static readonly Lock WriteLock = new();
    private static readonly Dictionary<string, (long Length, long LastWriteTicks, string Hash)> LastHashCache =
        new(StringComparer.OrdinalIgnoreCase);
    private static readonly AsyncLocal<Func<string?>?> AsyncAuditPathResolver = new();

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
    };

    internal static Func<string?> AuditPathResolver
    {
        get => AsyncAuditPathResolver.Value ?? DefaultAuditPath;
        set => AsyncAuditPathResolver.Value = value;
    }

    internal static string? DefaultAuditPath()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            return null;
        }

        return Path.Combine(localAppData, "LockTier", "mcp-audit.jsonl");
    }

    internal static void Record(string toolName, string outcome, long durationMs)
    {
        if (string.IsNullOrWhiteSpace(toolName))
        {
            return;
        }

        try
        {
            var path = AuditPathResolver();
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }

            var directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(directory))
            {
                if (LockTier.Contracts.PathSafety.IsReparsePointInPath(directory))
                {
                    return;
                }

                Directory.CreateDirectory(directory);
            }

            var timestamp = DateTimeOffset.UtcNow;
            var safeDuration = Math.Max(0, durationMs);

            lock (WriteLock)
            {
                if (LockTier.Contracts.PathSafety.IsReparsePointInPath(path))
                {
                    return;
                }

                using var crossProcessLock = AcquireCrossProcessLock(path);
                if (crossProcessLock is null)
                {
                    return;
                }

                if (File.Exists(path) && new FileInfo(path).Length > MaxBytes)
                {
                    var archivePath = path + ".prev";
                    if (!LockTier.Contracts.PathSafety.IsReparsePointInPath(archivePath))
                    {
                        File.Move(path, archivePath, overwrite: true);
                        LastHashCache.Remove(path);
                    }
                }

                var prevHash = ReadLastEntryHash(path);
                var entryHash = ComputeEntryHashV2(prevHash, timestamp, toolName, outcome, safeDuration);
                var entry = JsonSerializer.Serialize(new McpAuditEntry(
                    timestamp,
                    toolName,
                    outcome,
                    safeDuration,
                    prevHash,
                    entryHash,
                    ChainVersion: 2), JsonOptions);

                var encoded = Encoding.UTF8.GetBytes(entry + Environment.NewLine);
                using (var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.None))
                {
                    stream.Write(encoded, 0, encoded.Length);
                    stream.Flush();
                    LastHashCache[path] = (stream.Length, File.GetLastWriteTimeUtc(path).Ticks, entryHash);
                }
            }
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or NotSupportedException or JsonException)
        {
            // Audit logging must never disrupt or fail the read-only MCP stdio channel.
        }
    }

    /// <summary>
    /// Verifies that every line in the audit log has an intact SHA-256 hash chain.
    /// Returns false if any line was modified, forged, or removed out of sequence.
    /// </summary>
    internal static bool VerifyChain(string path)
    {
        if (string.IsNullOrWhiteSpace(path) ||
            !File.Exists(path) ||
            LockTier.Contracts.PathSafety.IsReparsePointInPath(path))
        {
            return false;
        }

        const int maxLineChars = 16 * 1024;
        const long maxVerifyBytes = MaxBytes * 2;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length <= 0 || info.Length > maxVerifyBytes)
            {
                return false;
            }

            var expectedPrev = GenesisHash;
            var checkedCount = 0;

            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            var lineBuilder = new StringBuilder(256);
            while (true)
            {
                lineBuilder.Clear();
                var sawAny = false;
                while (true)
                {
                    var ch = reader.Read();
                    if (ch < 0)
                    {
                        break;
                    }

                    sawAny = true;
                    if (ch == '\n')
                    {
                        break;
                    }

                    if (ch != '\r')
                    {
                        if (lineBuilder.Length >= maxLineChars)
                        {
                            return false;
                        }

                        lineBuilder.Append((char)ch);
                    }
                }

                if (!sawAny && lineBuilder.Length == 0)
                {
                    break;
                }

                var rawLine = lineBuilder.ToString();
                if (string.IsNullOrWhiteSpace(rawLine))
                {
                    continue;
                }

                var entry = JsonSerializer.Deserialize<McpAuditEntry>(rawLine, JsonOptions);
                if (entry is null ||
                    string.IsNullOrWhiteSpace(entry.PrevHash) ||
                    string.IsNullOrWhiteSpace(entry.EntryHash))
                {
                    return false;
                }

                if (!string.Equals(entry.PrevHash, expectedPrev, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                var recomputed = entry.ChainVersion >= 2
                    ? ComputeEntryHashV2(entry.PrevHash, entry.TimestampUtc, entry.Tool, entry.Outcome, entry.DurationMs)
                    : ComputeEntryHashV1(entry.PrevHash, entry.TimestampUtc, entry.Tool, entry.Outcome, entry.DurationMs);
                if (!string.Equals(entry.EntryHash, recomputed, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                expectedPrev = entry.EntryHash;
                checkedCount++;
            }

            return checkedCount > 0;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    private static string ReadLastEntryHash(string path)
    {
        if (!File.Exists(path))
        {
            return GenesisHash;
        }

        var info = new FileInfo(path);
        if (LastHashCache.TryGetValue(path, out var cached) &&
            cached.Length == info.Length &&
            cached.LastWriteTicks == info.LastWriteTimeUtc.Ticks)
        {
            return cached.Hash;
        }

        var hash = GenesisHash;
        try
        {
            var tailLength = (int)Math.Min(info.Length, 16384);
            if (tailLength > 0)
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                stream.Seek(-tailLength, SeekOrigin.End);
                var buffer = new byte[tailLength];
                var read = 0;
                while (read < tailLength)
                {
                    var n = stream.Read(buffer, read, tailLength - read);
                    if (n <= 0)
                    {
                        break;
                    }

                    read += n;
                }

                var text = Encoding.UTF8.GetString(buffer, 0, read);
                var lines = text.Split('\n');
                for (var i = lines.Length - 1; i >= 0; i--)
                {
                    var candidate = lines[i].TrimEnd('\r');
                    if (string.IsNullOrWhiteSpace(candidate))
                    {
                        continue;
                    }

                    try
                    {
                        var last = JsonSerializer.Deserialize<McpAuditEntry>(candidate, JsonOptions);
                        if (!string.IsNullOrWhiteSpace(last?.EntryHash))
                        {
                            hash = last.EntryHash;
                            break;
                        }
                    }
                    catch (JsonException)
                    {
                        break;
                    }
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
        {
            hash = GenesisHash;
        }

        LastHashCache[path] = (info.Length, info.LastWriteTimeUtc.Ticks, hash);
        return hash;
    }

    private static readonly Dictionary<string, Mutex> NamedMutexCache = new(StringComparer.Ordinal);

    private static IDisposable? AcquireCrossProcessLock(string auditPath)
    {
        if (OperatingSystem.IsWindows())
        {
            var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(auditPath.ToLowerInvariant())))[..24];
            if (!NamedMutexCache.TryGetValue(hash, out var mutex))
            {
                mutex = new Mutex(initiallyOwned: false, name: $"Local\\LockTier_McpAudit_{hash}");
                NamedMutexCache[hash] = mutex;
            }

            var acquired = false;
            try
            {
                acquired = mutex.WaitOne(TimeSpan.FromMilliseconds(250));
            }
            catch (AbandonedMutexException)
            {
                acquired = true;
            }

            return acquired ? new MutexReleaser(mutex) : null;
        }

        var lockPath = auditPath + ".lock";
        if (LockTier.Contracts.PathSafety.IsReparsePointInPath(lockPath))
        {
            return null;
        }

        for (var attempt = 0; attempt < 20; attempt++)
        {
            try
            {
                return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException)
            {
                Thread.Sleep(5);
            }
        }

        return null;
    }

    private sealed class MutexReleaser(Mutex mutex) : IDisposable
    {
        public void Dispose()
        {
            try { mutex.ReleaseMutex(); } catch { }
        }
    }

    private static string ComputeEntryHashV1(
        string prevHash,
        DateTimeOffset timestampUtc,
        string tool,
        string outcome,
        long durationMs)
    {
        var payload = string.Create(
            CultureInfo.InvariantCulture,
            $"{prevHash}|{timestampUtc:O}|{tool}|{outcome}|{durationMs}");
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(payload));
        return Convert.ToHexStringLower(bytes);
    }

    private static string ComputeEntryHashV2(
        string prevHash,
        DateTimeOffset timestampUtc,
        string tool,
        string outcome,
        long durationMs)
    {
        var payload = JsonSerializer.Serialize(new object[]
        {
            prevHash,
            timestampUtc.ToString("O", CultureInfo.InvariantCulture),
            tool,
            outcome,
            durationMs,
        });
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(payload));
        return Convert.ToHexStringLower(bytes);
    }

    internal sealed record McpAuditEntry(
        DateTimeOffset TimestampUtc,
        string Tool,
        string Outcome,
        long DurationMs,
        string PrevHash = GenesisHash,
        string EntryHash = "",
        int ChainVersion = 1);
}
