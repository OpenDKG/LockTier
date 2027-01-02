// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace LockTier.Presentation;

public sealed record QuarantinedFileEntry(
    string Id,
    string OriginalPath,
    string FileName,
    string Sha256,
    string Reason,
    DateTimeOffset QuarantinedUtc,
    long SizeBytes,
    int? OriginalUnixFileMode = null)
{
    public string TimeLabel => QuarantinedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
    public string ShortSha256 => Sha256.Length > 14 ? Sha256[..14] + "…" : Sha256;
    public string SizeLabel => SizeBytes >= 1024 * 1024
        ? $"{(SizeBytes / (1024.0 * 1024.0)).ToString("F1", CultureInfo.InvariantCulture)} MB"
        : $"{Math.Max(1, SizeBytes / 1024)} KB";
}

public sealed record AllowedHashEntry(
    string Sha256,
    string FileName,
    DateTimeOffset AllowedUtc)
{
    public string ShortSha256 => Sha256.Length > 14 ? Sha256[..14] + "…" : Sha256;
    public string TimeLabel => AllowedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
}

public sealed record QuarantineResult(bool Success, string Message, QuarantinedFileEntry? Entry = null);

/// <summary>
/// Safe, user-initiated cross-platform file quarantine for LockTier.
/// Never auto-deletes files: moves confirmed suspicious files into a locked quarantine folder
/// with a non-executable <c>.quar</c> extension so the user can always Restore or Delete permanently.
/// Strictly refuses to quarantine OS system directories or LockTier's own install folder.
/// </summary>
public sealed class LocalQuarantineStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    private static readonly string[] ProtectedPrefixes =
    [
        @"c:\windows\",
        @"c:\program files\locktier\",
        @"c:\program files (x86)\locktier\",
        @"c:\programdata\locktier\",
        "/system/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/etc/",
    ];

    // Guard and Neural and Total Scan each construct their own LocalQuarantineStore over the same
    // directory. Sharing one gate per directory and reloading the index/allowlist under the gate
    // keeps a later write from one view model from dropping entries created by another.
    private static readonly ConcurrentDictionary<string, object> SharedGates = new(
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    private readonly object _gate;
    private readonly List<QuarantinedFileEntry> _entries = new();
    private readonly List<AllowedHashEntry> _allowedHashes = new();
    private (bool Exists, long Ticks, long Length) _lastIndexStamp = (false, -1, -1);
    private (bool Exists, long Ticks, long Length) _lastAllowlistStamp = (false, -1, -1);

    public LocalQuarantineStore(string? localAppData = null)
    {
        var baseDir = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".local",
                "share");
        }

        QuarantineDirectory = Path.Combine(baseDir, "LockTier", "Quarantine");
        IndexPath = Path.Combine(QuarantineDirectory, "quarantine-index.json");
        AllowlistPath = Path.Combine(QuarantineDirectory, "allowlist.json");
        var gateKey = Path.GetFullPath(QuarantineDirectory)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        _gate = SharedGates.GetOrAdd(gateKey, static _ => new object());
        lock (_gate)
        {
            ReloadLocked();
        }
    }

    public string QuarantineDirectory { get; }

    public string IndexPath { get; }

    public string AllowlistPath { get; }

    public event EventHandler? Updated;

    public IReadOnlyList<QuarantinedFileEntry> GetEntries()
    {
        lock (_gate)
        {
            ReloadLocked();
            return _entries.ToArray();
        }
    }

    public IReadOnlyList<AllowedHashEntry> GetAllowedHashes()
    {
        lock (_gate)
        {
            ReloadLocked();
            return _allowedHashes.ToArray();
        }
    }

    private readonly Dictionary<string, int> _pendingRestoreHashes = new(StringComparer.OrdinalIgnoreCase);

    public bool IsAllowedHash(string? sha256)
    {
        var clean = NormalizeSha256(sha256);
        if (string.IsNullOrEmpty(clean))
        {
            return false;
        }

        lock (_gate)
        {
            if (_pendingRestoreHashes.TryGetValue(clean, out var pendingCount) && pendingCount > 0)
            {
                return true;
            }

            ReloadLocked();
            return _allowedHashes.Any(e => string.Equals(e.Sha256, clean, StringComparison.OrdinalIgnoreCase));
        }
    }

    public void AllowHash(string sha256, string fileName)
    {
        var clean = NormalizeSha256(sha256);
        if (string.IsNullOrEmpty(clean))
        {
            return;
        }

        lock (_gate)
        {
            ReloadLocked();
            _allowedHashes.RemoveAll(e => string.Equals(e.Sha256, clean, StringComparison.OrdinalIgnoreCase));
            _allowedHashes.Insert(0, new AllowedHashEntry(clean, string.IsNullOrWhiteSpace(fileName) ? "Trusted file" : fileName.Trim(), DateTimeOffset.UtcNow));
            SaveAllowlistLocked();
        }

        Updated?.Invoke(this, EventArgs.Empty);
    }

    public bool RevokeAllowedHash(string sha256)
    {
        var clean = NormalizeSha256(sha256);
        if (string.IsNullOrEmpty(clean))
        {
            return false;
        }

        bool removed;
        lock (_gate)
        {
            ReloadLocked();
            removed = _allowedHashes.RemoveAll(e => string.Equals(e.Sha256, clean, StringComparison.OrdinalIgnoreCase)) > 0;
            if (removed)
            {
                SaveAllowlistLocked();
            }
        }

        if (removed)
        {
            Updated?.Invoke(this, EventArgs.Empty);
        }

        return removed;
    }

    private static string NormalizeSha256(string? raw)
    {
        var s = (raw ?? string.Empty).Trim().ToLowerInvariant();
        if (s.StartsWith("ioc:hash:", StringComparison.Ordinal))
        {
            s = s["ioc:hash:".Length..];
        }

        if (s.StartsWith("sha256:", StringComparison.Ordinal))
        {
            s = s["sha256:".Length..];
        }

        return s.Length == 64 && s.All(Uri.IsHexDigit) ? s : string.Empty;
    }

    private static bool IsValidEntryId(string? id) =>
        !string.IsNullOrEmpty(id) &&
        id.Length <= 64 &&
        id.All(character => char.IsAsciiLetterOrDigit(character) || character == '-');

    private static bool IsReparsePointInPath(string path) =>
        LockTier.Contracts.PathSafety.IsReparsePointInPath(path);

    private bool IsContainedQuarantineFile(string entryId, out string quarPath)
    {
        quarPath = string.Empty;
        if (!IsValidEntryId(entryId))
        {
            return false;
        }

        var root = Path.GetFullPath(QuarantineDirectory).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var candidate = Path.GetFullPath(Path.Combine(QuarantineDirectory, entryId + ".quar"));
        if (!candidate.StartsWith(root, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        quarPath = candidate;
        return true;
    }

    private static bool IsWindowsDevicePath(string path) =>
        OperatingSystem.IsWindows() &&
        (path.StartsWith(@"\\?\", StringComparison.Ordinal) ||
         path.StartsWith(@"\\.\", StringComparison.Ordinal));

    private static bool IsWindowsAlternateDataStreamPath(string fullPath) =>
        OperatingSystem.IsWindows() && fullPath.IndexOf(':', 2) >= 0;

    public static bool IsProtectedSystemPath(string path)
    {
        var candidate = (path ?? string.Empty).Trim();

        // Windows device / extended-length namespace paths (\\?\GLOBALROOT, \\?\Volume{GUID},
        // \\.\PIPE, ...) and \\?\UNC cannot be proven to be ordinary local user files.
        if (IsWindowsDevicePath(candidate))
        {
            return true;
        }

        // UNC shares (\\localhost\c$\Windows, \\server\share) cannot be proven local and safe.
        if (candidate.StartsWith(@"\\", StringComparison.Ordinal) ||
            candidate.StartsWith("//", StringComparison.Ordinal) ||
            candidate.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var full = Path.GetFullPath(candidate).Replace('/', Path.DirectorySeparatorChar);
        if (LockTier.Core.Protection.ProtectedProcesses.IsOwnLockTierBinary(full))
        {
            return true;
        }

        var lower = full.ToLowerInvariant();
        if (ProtectedPrefixes.Any(p => lower.StartsWith(p.Replace('/', Path.DirectorySeparatorChar), StringComparison.Ordinal)))
        {
            return true;
        }

        // LockTier's per-user data folder (%LocalAppData%\LockTier: quarantine index, allowlist,
        // settings, audit stores) must never be moved into quarantine by any UI path.
        try
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                var lockTierDataRoot = Path.GetFullPath(Path.Combine(localAppData, "LockTier"))
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                    .ToLowerInvariant() + Path.DirectorySeparatorChar;
                if (lower.StartsWith(lockTierDataRoot, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }
        catch
        {
            // Fall through to the remaining checks.
        }

        var selfDir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar).ToLowerInvariant();
        return !string.IsNullOrEmpty(selfDir) && lower.StartsWith(selfDir + Path.DirectorySeparatorChar, StringComparison.Ordinal);
    }

    private bool IsInsideQuarantineDirectory(string fullPath)
    {
        try
        {
            var root = Path.GetFullPath(QuarantineDirectory)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var candidate = Path.GetFullPath(fullPath)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            return string.Equals(candidate, root, StringComparison.OrdinalIgnoreCase) ||
                   candidate.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return true;
        }
    }

    public QuarantineResult QuarantineFile(string filePath, string reason, bool killRunningProcess = true)
    {
        var raw = (filePath ?? string.Empty).Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new QuarantineResult(false, "File path is required.");
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(raw);
        }
        catch (Exception ex)
        {
            return new QuarantineResult(false, $"Invalid file path: {ex.Message}");
        }

        if (IsWindowsDevicePath(fullPath))
        {
            return new QuarantineResult(false, "Refused: device or extended-length paths cannot be quarantined.");
        }

        if (IsWindowsAlternateDataStreamPath(fullPath))
        {
            return new QuarantineResult(false, "Refused: alternate data stream paths cannot be quarantined.");
        }

        if (IsInsideQuarantineDirectory(fullPath))
        {
            return new QuarantineResult(false, "Refused: cannot quarantine LockTier Safe Quarantine Vault files.");
        }

        if (IsProtectedSystemPath(fullPath))
        {
            return new QuarantineResult(false, "Refused: cannot quarantine protected OS or LockTier system files.");
        }

        if (!File.Exists(fullPath))
        {
            return new QuarantineResult(false, $"File not found: {fullPath}");
        }

        if (IsReparsePointInPath(fullPath))
        {
            return new QuarantineResult(false, "Refused: cannot quarantine symbolic links or reparse points.");
        }

        try
        {
            if (killRunningProcess)
            {
                TryStopMatchingProcesses(fullPath);
            }

            var info = new FileInfo(fullPath);
            var size = info.Length;
            int? originalUnixFileMode = null;
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    originalUnixFileMode = (int)File.GetUnixFileMode(fullPath);
                }
                catch
                {
                    // Best-effort Unix mode capture.
                }
            }

            string sha256;
            var stream = LockTier.Core.RuntimeGuards.RuntimeGuardFileSafety.TryOpenSafeReadStream(fullPath, maxBytes: long.MaxValue, allowEmpty: true);
            if (stream is null)
            {
                return new QuarantineResult(false, "Refused: cannot safely open source file (symlink, FIFO, or non-regular file).");
            }

            using (stream)
            {
                sha256 = Convert.ToHexStringLower(SHA256.HashData(stream));
            }

            if (IsReparsePointInPath(QuarantineDirectory) || IsReparsePointInPath(fullPath))
            {
                return new QuarantineResult(false, "Refused: source or quarantine directory contains a symbolic link or reparse point.");
            }

            Directory.CreateDirectory(QuarantineDirectory);
            var id = $"{DateTimeOffset.UtcNow:yyyyMMddHHmmss}-{Guid.NewGuid():N}"[..24];
            var quarPath = Path.Combine(QuarantineDirectory, id + ".quar");
            if (IsReparsePointInPath(quarPath))
            {
                return new QuarantineResult(false, "Refused: quarantine target path contains a symbolic link or reparse point.");
            }

            File.Move(fullPath, quarPath, overwrite: true);
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(quarPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch
                {
                    // Best-effort permission strip on Unix.
                }
            }

            var entry = new QuarantinedFileEntry(
                id,
                fullPath,
                Path.GetFileName(fullPath),
                sha256,
                string.IsNullOrWhiteSpace(reason) ? "User-initiated quarantine" : reason.Trim(),
                DateTimeOffset.UtcNow,
                size,
                originalUnixFileMode);

            lock (_gate)
            {
                ReloadLocked();
                _entries.Insert(0, entry);
                SaveIndexLocked();
            }

            Updated?.Invoke(this, EventArgs.Empty);
            return new QuarantineResult(true, $"Quarantined '{entry.FileName}' ({entry.ShortSha256}).", entry);
        }
        catch (Exception ex)
        {
            return new QuarantineResult(false, $"Could not quarantine file: {ex.Message}");
        }
    }

    public QuarantineResult RestoreFile(string id, bool trustHash = true)
    {
        QuarantinedFileEntry? entry;
        lock (_gate)
        {
            ReloadLocked();
            entry = _entries.FirstOrDefault(e => string.Equals(e.Id, id, StringComparison.OrdinalIgnoreCase));
        }

        if (entry is null)
        {
            return new QuarantineResult(false, "Quarantine entry not found.");
        }

        if (!IsContainedQuarantineFile(entry.Id, out var quarPath))
        {
            return new QuarantineResult(false, "Refused: invalid quarantine entry id.");
        }

        if (IsReparsePointInPath(QuarantineDirectory) || IsReparsePointInPath(quarPath))
        {
            return new QuarantineResult(false, "Refused: quarantine vault or payload path is a symbolic link or reparse point.");
        }

        if (!File.Exists(quarPath))
        {
            RemoveEntry(entry.Id);
            return new QuarantineResult(false, "Quarantined payload file is missing; removed stale index entry.");
        }

        try
        {
            var dest = (entry.OriginalPath ?? string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(dest) ||
                !Path.IsPathFullyQualified(dest) ||
                IsWindowsDevicePath(dest) ||
                IsWindowsAlternateDataStreamPath(dest) ||
                IsInsideQuarantineDirectory(dest) ||
                IsProtectedSystemPath(dest) ||
                IsReparsePointInPath(dest))
            {
                return new QuarantineResult(false, "Refused: restore destination is not allowed.");
            }

            var expectedSha = NormalizeSha256(entry.Sha256);
            if (string.IsNullOrEmpty(expectedSha))
            {
                return new QuarantineResult(false, "Refused: quarantine entry has no valid SHA-256 digest.");
            }

            string actualSha;
            var payloadStream = LockTier.Core.RuntimeGuards.RuntimeGuardFileSafety.TryOpenSafeReadStream(quarPath, maxBytes: long.MaxValue, allowEmpty: true);
            if (payloadStream is null)
            {
                return new QuarantineResult(false, "Refused: quarantined payload cannot be safely opened.");
            }

            using (payloadStream)
            {
                actualSha = Convert.ToHexStringLower(SHA256.HashData(payloadStream));
            }

            if (!string.Equals(actualSha, expectedSha, StringComparison.OrdinalIgnoreCase))
            {
                return new QuarantineResult(false, "Refused: quarantined payload failed integrity verification.");
            }

            var destDir = Path.GetDirectoryName(dest);
            if (!string.IsNullOrWhiteSpace(destDir))
            {
                if (IsReparsePointInPath(destDir))
                {
                    return new QuarantineResult(false, "Refused: restore destination directory contains a symbolic link or reparse point.");
                }

                Directory.CreateDirectory(destDir);
            }

            // Hold a transient in-memory suppression token for expectedSha during File.Move so
            // realtime watchers cannot re-quarantine the file mid-restore, while only persisting
            // AllowHash to disk AFTER File.Move succeeds (no permanent allowlist on crash).
            if (trustHash)
            {
                lock (_gate)
                {
                    _pendingRestoreHashes[expectedSha] = _pendingRestoreHashes.TryGetValue(expectedSha, out var c) ? c + 1 : 1;
                }
            }

            string? restoreDest = null;
            try
            {
                for (var attempt = 0; attempt < 64; attempt++)
                {
                    var candidate = attempt switch
                    {
                        0 => dest,
                        1 => dest + ".restored",
                        _ => dest + ".restored." + (attempt - 1),
                    };
                    if (IsReparsePointInPath(quarPath) ||
                        IsReparsePointInPath(candidate) ||
                        IsProtectedSystemPath(candidate) ||
                        IsInsideQuarantineDirectory(candidate))
                    {
                        return new QuarantineResult(false, "Refused: restore destination is not allowed.");
                    }

                    if (File.Exists(candidate) || Directory.Exists(candidate))
                    {
                        continue;
                    }

                    try
                    {
                        File.Move(quarPath, candidate, overwrite: false);
                        restoreDest = candidate;
                        break;
                    }
                    catch (IOException) when (attempt < 63)
                    {
                        // Another file appeared at this name; try the next suffix without overwriting.
                    }
                }

                if (restoreDest is not null && trustHash)
                {
                    AllowHash(expectedSha, entry.FileName);
                }
            }
            finally
            {
                if (trustHash)
                {
                    lock (_gate)
                    {
                        if (_pendingRestoreHashes.TryGetValue(expectedSha, out var c) && c > 1)
                        {
                            _pendingRestoreHashes[expectedSha] = c - 1;
                        }
                        else
                        {
                            _pendingRestoreHashes.Remove(expectedSha);
                        }
                    }
                }
            }

            if (restoreDest is null)
            {
                return new QuarantineResult(false, "Restore failed: could not find an unused destination file name.");
            }

            dest = restoreDest;

            if (!OperatingSystem.IsWindows() && entry.OriginalUnixFileMode is { } savedMode)
            {
                try
                {
                    const UnixFileMode UnsafeRestoreBits =
                        UnixFileMode.SetUser |
                        UnixFileMode.SetGroup |
                        UnixFileMode.StickyBit |
                        UnixFileMode.OtherWrite;
                    var safeMode = (UnixFileMode)savedMode & ~UnsafeRestoreBits;
                    File.SetUnixFileMode(dest, safeMode);
                }
                catch
                {
                    // Best-effort Unix mode restore.
                }
            }

            RemoveEntry(entry.Id);
            var suffix = trustHash ? " (SHA-256 permanently trusted locally)." : ".";
            return new QuarantineResult(true, $"Restored '{entry.FileName}' to {dest}{suffix}");
        }
        catch (Exception ex)
        {
            return new QuarantineResult(false, $"Restore failed: {ex.Message}");
        }
    }

    public QuarantineResult DeletePermanently(string id)
    {
        QuarantinedFileEntry? entry;
        lock (_gate)
        {
            ReloadLocked();
            entry = _entries.FirstOrDefault(e => string.Equals(e.Id, id, StringComparison.OrdinalIgnoreCase));
        }

        if (entry is null)
        {
            return new QuarantineResult(false, "Quarantine entry not found.");
        }

        try
        {
            if (!IsContainedQuarantineFile(entry.Id, out var quarPath))
            {
                return new QuarantineResult(false, "Refused: invalid quarantine entry id.");
            }

            if (IsReparsePointInPath(QuarantineDirectory) || IsReparsePointInPath(quarPath))
            {
                return new QuarantineResult(false, "Refused: quarantine vault or payload path is a symbolic link or reparse point.");
            }

            if (File.Exists(quarPath))
            {
                File.Delete(quarPath);
            }

            RemoveEntry(entry.Id);
            return new QuarantineResult(true, $"Permanently deleted '{entry.FileName}'.");
        }
        catch (Exception ex)
        {
            return new QuarantineResult(false, $"Delete failed: {ex.Message}");
        }
    }

    private void RemoveEntry(string id)
    {
        lock (_gate)
        {
            ReloadLocked();
            _entries.RemoveAll(e => string.Equals(e.Id, id, StringComparison.OrdinalIgnoreCase));
            SaveIndexLocked();
        }

        Updated?.Invoke(this, EventArgs.Empty);
    }

    private static void TryStopMatchingProcesses(string fullPath)
    {
        try
        {
            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    var modulePath = proc.MainModule?.FileName;
                    if (!string.IsNullOrWhiteSpace(modulePath) &&
                        string.Equals(Path.GetFullPath(modulePath), fullPath, StringComparison.OrdinalIgnoreCase))
                    {
                        proc.Kill(entireProcessTree: true);
                        proc.WaitForExit(2000);
                    }
                }
                catch
                {
                    // Access denied on unrelated/system processes is normal.
                }
                finally
                {
                    proc.Dispose();
                }
            }
        }
        catch
        {
            // Best-effort process stop.
        }
    }

    private static (bool Exists, long Ticks, long Length) GetFileStamp(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists ? (true, info.LastWriteTimeUtc.Ticks, info.Length) : default;
        }
        catch
        {
            return default;
        }
    }

    private void ReloadLocked()
    {
        var indexStamp = GetFileStamp(IndexPath);
        if (indexStamp != _lastIndexStamp)
        {
            if (!indexStamp.Exists)
            {
                _entries.Clear();
                _lastIndexStamp = indexStamp;
            }
            else if (!StorageSafety.IsReparsePointInPath(IndexPath))
            {
                try
                {
                    var raw = File.ReadAllText(IndexPath);
                    if (string.IsNullOrWhiteSpace(raw))
                    {
                        _entries.Clear();
                        _lastIndexStamp = indexStamp;
                    }
                    else
                    {
                        var list = JsonSerializer.Deserialize<List<QuarantinedFileEntry>>(raw, JsonOptions);
                        if (list is not null)
                        {
                            var loaded = list.Where(entry =>
                                entry is not null &&
                                IsValidEntryId(entry.Id) &&
                                !string.IsNullOrWhiteSpace(entry.OriginalPath)).ToList();
                            _entries.Clear();
                            _entries.AddRange(loaded);
                            _lastIndexStamp = indexStamp;
                        }
                        else
                        {
                            PreserveCorruptFile(IndexPath, "deserialized to null");
                            _entries.Clear();
                            _lastIndexStamp = GetFileStamp(IndexPath);
                        }
                    }
                }
                catch (JsonException ex)
                {
                    PreserveCorruptFile(IndexPath, ex.Message);
                    _entries.Clear();
                    _lastIndexStamp = GetFileStamp(IndexPath);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Preserve last known in-memory state and stamp so transient read errors
                    // never wipe quarantine metadata or cause the next write to overwrite disk.
                }
            }
        }

        var allowStamp = GetFileStamp(AllowlistPath);
        if (allowStamp != _lastAllowlistStamp)
        {
            if (!allowStamp.Exists)
            {
                _allowedHashes.Clear();
                _lastAllowlistStamp = allowStamp;
            }
            else if (!StorageSafety.IsReparsePointInPath(AllowlistPath))
            {
                try
                {
                    var raw = File.ReadAllText(AllowlistPath);
                    if (string.IsNullOrWhiteSpace(raw))
                    {
                        _allowedHashes.Clear();
                        _lastAllowlistStamp = allowStamp;
                    }
                    else
                    {
                        var allowed = JsonSerializer.Deserialize<List<AllowedHashEntry>>(raw, JsonOptions);
                        if (allowed is not null)
                        {
                            _allowedHashes.Clear();
                            _allowedHashes.AddRange(allowed);
                            _lastAllowlistStamp = allowStamp;
                        }
                        else
                        {
                            PreserveCorruptFile(AllowlistPath, "deserialized to null");
                            _allowedHashes.Clear();
                            _lastAllowlistStamp = GetFileStamp(AllowlistPath);
                        }
                    }
                }
                catch (JsonException ex)
                {
                    PreserveCorruptFile(AllowlistPath, ex.Message);
                    _allowedHashes.Clear();
                    _lastAllowlistStamp = GetFileStamp(AllowlistPath);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Preserve last known in-memory allowlist on transient read failure.
                }
            }
        }
    }

    private static void PreserveCorruptFile(string path, string reason)
    {
        try
        {
            if (!File.Exists(path) || StorageSafety.IsReparsePointInPath(path))
            {
                return;
            }

            var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddTHHmmssZ", CultureInfo.InvariantCulture);
            var backupPath = $"{path}.corrupt-{stamp}";
            if (!StorageSafety.IsReparsePointInPath(backupPath))
            {
                File.Move(path, backupPath, overwrite: true);
                Trace.TraceWarning(
                    $"[LockTier] Preserved corrupt quarantine store '{Path.GetFileName(path)}' as '{Path.GetFileName(backupPath)}' ({reason}).");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Trace.TraceWarning($"[LockTier] Failed to preserve corrupt quarantine store '{Path.GetFileName(path)}': {ex.Message}");
        }
    }

    private static void WriteTextAtomically(string targetPath, string content)
    {
        if (StorageSafety.IsReparsePointInPath(targetPath))
        {
            return;
        }

        var dir = Path.GetDirectoryName(targetPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            if (StorageSafety.IsReparsePointInPath(dir))
            {
                return;
            }

            Directory.CreateDirectory(dir);
            if (StorageSafety.IsReparsePointInPath(dir))
            {
                return;
            }
        }

        string? tmpPath = $"{targetPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            var bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(content);
            using (var stream = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(flushToDisk: true);
            }

            if (StorageSafety.IsReparsePointInPath(targetPath))
            {
                return;
            }

            File.Move(tmpPath, targetPath, overwrite: true);
            tmpPath = null;
        }
        finally
        {
            if (tmpPath is not null)
            {
                try
                {
                    if (File.Exists(tmpPath))
                    {
                        File.Delete(tmpPath);
                    }
                }
                catch
                {
                }
            }
        }
    }

    public string? LastPersistenceError { get; private set; }

    private bool SaveIndexLocked()
    {
        try
        {
            var json = JsonSerializer.Serialize(_entries, JsonOptions);
            WriteTextAtomically(IndexPath, json + "\n");
            _lastIndexStamp = GetFileStamp(IndexPath);
            LastPersistenceError = null;
            return true;
        }
        catch (Exception ex)
        {
            LastPersistenceError = $"Failed to persist quarantine index: {ex.Message}";
            System.Diagnostics.Trace.TraceWarning($"LocalQuarantineStore: {LastPersistenceError}");
            return false;
        }
    }

    private bool SaveAllowlistLocked()
    {
        try
        {
            var json = JsonSerializer.Serialize(_allowedHashes, JsonOptions);
            WriteTextAtomically(AllowlistPath, json + "\n");
            _lastAllowlistStamp = GetFileStamp(AllowlistPath);
            LastPersistenceError = null;
            return true;
        }
        catch (Exception ex)
        {
            LastPersistenceError = $"Failed to persist quarantine allowlist: {ex.Message}";
            System.Diagnostics.Trace.TraceWarning($"LocalQuarantineStore: {LastPersistenceError}");
            return false;
        }
    }
}
