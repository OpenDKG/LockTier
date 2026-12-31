// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography;
using LockTier.Contracts;
using LockTier.Core.RuntimeGuards;

namespace LockTier.Presentation;

/// <summary>
/// Lightweight cross-platform (Windows, macOS, Linux) realtime watcher for the user's
/// Downloads folder. Computes SHA-256 asynchronously for newly downloaded executables,
/// installers, scripts, and archives so LockTier can verify them against LockTierGuard's
/// local Bloom filter before the user launches them.
/// </summary>
public sealed class DownloadsThreatWatcher : IDisposable
{
    private const long MaxFileSizeBytes = 150L * 1024 * 1024; // Skip huge ISOs/installers > 150 MB
    private const int MaxConcurrentHashes = 2;
    private static readonly TimeSpan PerFileHashTimeout = TimeSpan.FromSeconds(15);

    private static readonly HashSet<string> WatchedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".msi", ".dll", ".com", ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".vbs", ".vbe",
        ".js", ".jse", ".wsf", ".wsh", ".scr", ".hta", ".lnk", ".cpl", ".msc", ".reg", ".jar",
        ".dmg", ".pkg", ".appimage", ".deb", ".rpm", ".sh", ".zip", ".7z", ".rar",
    };

    /// <summary>Standard EICAR anti-malware test file SHA-256 (68-byte standard test string).</summary>
    public const string EicarTestSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    private readonly Func<string, string, Task> _onFileHashed;
    private readonly ConcurrentDictionary<string, long> _versions = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _hashSemaphore = new(MaxConcurrentHashes, MaxConcurrentHashes);
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly uint? _expectedUserUid;
    private long _nextVersion;
    private readonly FileSystemWatcher? _watcher;
    private volatile bool _disposed;

    public DownloadsThreatWatcher(
        Func<string, string, Task> onFileHashed,
        string? downloadsPath = null,
        uint? expectedUserUid = null)
    {
        _onFileHashed = onFileHashed ?? throw new ArgumentNullException(nameof(onFileHashed));
        _expectedUserUid = expectedUserUid;
        WatchedPath = ResolveDownloadsPath(downloadsPath);
        if (string.IsNullOrWhiteSpace(WatchedPath) ||
            !Directory.Exists(WatchedPath) ||
            PathSafety.IsReparsePointInPath(WatchedPath))
        {
            return;
        }

        try
        {
            _watcher = new FileSystemWatcher(WatchedPath)
            {
                IncludeSubdirectories = false,
                InternalBufferSize = 65536,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.Size | NotifyFilters.LastWrite,
                EnableRaisingEvents = true,
            };
            _watcher.Created += OnFileEvent;
            _watcher.Changed += OnFileEvent;
            _watcher.Renamed += OnRenamedEvent;
            _watcher.Error += OnWatcherError;
            IsWatching = true;
        }
        catch
        {
            // Fail gracefully on restricted or headless environments.
            IsWatching = false;
        }
    }

    public string? WatchedPath { get; }

    public bool IsWatching { get; }

    public static bool IsWatchedFile(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || PathSafety.IsReparsePointInPath(path))
        {
            return false;
        }

        var ext = Path.GetExtension(path);
        if (string.IsNullOrEmpty(ext))
        {
            return false;
        }

        if (WatchedExtensions.Contains(ext))
        {
            return true;
        }

        // Also inspect tiny .txt files (<= 1 KB) so standard 68-byte EICAR test files are caught immediately.
        if (string.Equals(ext, ".txt", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                if (RuntimeGuardFileSafety.IsUnsafeOrCloudPlaceholderPath(path))
                {
                    return false;
                }

                var info = new FileInfo(path);
                return info.Exists && info.Length > 0 && info.Length <= 1024;
            }
            catch
            {
                return false;
            }
        }

        return false;
    }

    public static Task<string?> ComputeSha256Async(string filePath, CancellationToken cancellationToken = default) =>
        ComputeSha256Async(filePath, expectedRootDir: null, expectedUserUid: null, cancellationToken);

    internal static async Task<string?> ComputeSha256Async(
        string filePath,
        string? expectedRootDir,
        uint? expectedUserUid,
        CancellationToken cancellationToken = default)
    {
        try
        {
            await using var stream = RuntimeGuardFileSafety.TryOpenSafeReadStream(
                filePath,
                MaxFileSizeBytes,
                allowEmpty: false,
                bufferSize: 65536,
                useAsync: true,
                expectedRootDir: expectedRootDir,
                expectedUserUid: expectedUserUid);
            if (stream is null)
            {
                return null;
            }

            var hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
            return Convert.ToHexStringLower(hash);
        }
        catch
        {
            return null;
        }
    }

    private void OnFileEvent(object sender, FileSystemEventArgs e) => ScheduleInspect(e.FullPath);

    private void OnRenamedEvent(object sender, RenamedEventArgs e) => ScheduleInspect(e.FullPath);

    private void OnWatcherError(object sender, ErrorEventArgs e)
    {
        if (_disposed || _watcher is null) return;
        try
        {
            _watcher.EnableRaisingEvents = false;
            _watcher.EnableRaisingEvents = true;
        }
        catch
        {
            // Keep downloads watcher resilient after internal buffer overflow.
        }
    }

    private void ScheduleInspect(string fullPath)
    {
        if (_disposed || !IsWatchedFile(fullPath))
        {
            return;
        }

        // Every Created/Changed/Renamed notification starts a new per-file generation so a
        // slow write (partial hash, then appended/modified bytes) or rename-away-and-back is
        // re-hashed after the stream settles. Superseded generations skip stale callbacks.
        var version = Interlocked.Increment(ref _nextVersion);
        _versions[fullPath] = version;
        if (_versions.Count > 512)
        {
            foreach (var pair in _versions)
            {
                if (pair.Value != version && _versions.TryGetValue(pair.Key, out var current) &&
                    current < version - 256)
                {
                    _versions.TryRemove(pair.Key, out _);
                }
            }
        }

        CancellationToken disposeToken;
        try
        {
            disposeToken = _disposeCts.Token;
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            Interlocked.Increment(ref _activeHashTasks);
            var acquired = false;
            try
            {
                // Brief settle delay so browsers finish flushing/renaming the download.
                await Task.Delay(450, disposeToken).ConfigureAwait(false);
                if (_disposed || !IsCurrentVersion(fullPath, version) || RuntimeGuardFileSafety.IsUnsafeOrCloudPlaceholderPath(fullPath))
                {
                    return;
                }

                await _hashSemaphore.WaitAsync(disposeToken).ConfigureAwait(false);
                acquired = true;

                if (_disposed || !IsCurrentVersion(fullPath, version))
                {
                    return;
                }

                using var fileTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(disposeToken);
                fileTimeoutCts.CancelAfter(PerFileHashTimeout);

                var sha256 = await ComputeSha256Async(
                    fullPath,
                    expectedRootDir: WatchedPath,
                    expectedUserUid: _expectedUserUid,
                    fileTimeoutCts.Token).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(sha256) && !_disposed && IsCurrentVersion(fullPath, version))
                {
                    await _onFileHashed(fullPath, sha256).ConfigureAwait(false);
                }
            }
            catch
            {
                // Never crash background watcher.
            }
            finally
            {
                if (acquired)
                {
                    try { _hashSemaphore.Release(); } catch { }
                }

                if (Interlocked.Decrement(ref _activeHashTasks) == 0 && _disposed)
                {
                    TryDisposeHashSemaphore();
                }
            }
        }, disposeToken);
    }

    private bool IsCurrentVersion(string fullPath, long version) =>
        _versions.TryGetValue(fullPath, out var current) && current == version;

    private static string? ResolveDownloadsPath(string? overridePath)
    {
        if (!string.IsNullOrWhiteSpace(overridePath))
        {
            return overridePath;
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return string.IsNullOrWhiteSpace(home) ? null : Path.Combine(home, "Downloads");
    }

    private int _activeHashTasks;
    private int _hashSemaphoreDisposed;

    private void TryDisposeHashSemaphore()
    {
        if (Interlocked.Exchange(ref _hashSemaphoreDisposed, 1) == 0)
        {
            try { _hashSemaphore.Dispose(); } catch { }
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_watcher is not null)
        {
            try { _watcher.EnableRaisingEvents = false; } catch { }
            _watcher.Created -= OnFileEvent;
            _watcher.Changed -= OnFileEvent;
            _watcher.Renamed -= OnRenamedEvent;
            _watcher.Error -= OnWatcherError;
            try { _watcher.Dispose(); } catch { }
        }

        try { _disposeCts.Cancel(); } catch { }
        try { _disposeCts.Dispose(); } catch { }
        if (Volatile.Read(ref _activeHashTasks) == 0)
        {
            TryDisposeHashSemaphore();
        }
    }
}
