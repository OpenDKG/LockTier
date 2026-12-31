// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using LockTier.Contracts.Privacy;

namespace LockTier.Service;

/// <summary>
/// Bounded local blocked-query history. Only blocked domains, category, time and the app identity
/// the UI groups by are stored; allowed queries, clients and endpoints are not. New events are kept
/// in memory and flushed atomically every 30 seconds (or when the buffer hits the flush threshold)
/// outside the hot lock so a busy resolver never blocks on disk I/O.
/// </summary>
public sealed class PrivacyShieldBlockedHistoryStore : IDisposable
{
    public const int MaxEntries = 1_000;

    private const int FlushThreshold = 32;

    private static readonly TimeSpan FlushInterval = TimeSpan.FromSeconds(30);

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    private readonly object _gate = new();

    private readonly object _flushGate = new();

    private readonly string _path;

    private readonly List<PrivacyShieldBlockedEvent> _pending = [];

    private readonly List<PrivacyShieldBlockedEvent> _persisted = [];

    private readonly Timer _flushTimer;

    private bool _disposed;

    private int _flushScheduled;

    public PrivacyShieldBlockedHistoryStore(string? path = null)
    {
        // History is deliberately kept in the service account's local profile: blocked domains
        // reveal browsing habits, so the file is not shared machine-wide like the settings.
        // On a Unix daemon this resolves to the machine data directory; the file is created
        // owner-only (0600) there so other local users cannot read it.
        _path = path ?? Path.Combine(
            LockTier.Contracts.LockTierPaths.ServicePrivateDataDirectory,
            "privacy-shield-blocked.jsonl");
        _persisted.AddRange(ReadPersistedFromDisk());
        _flushTimer = new Timer(_ => Flush(), null, FlushInterval, FlushInterval);
    }

    public string HistoryPath => _path;

    public void Append(PrivacyShieldBlockedEvent blocked)
    {
        var flush = false;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _pending.Add(blocked);
            // Cap pending queue in RAM so repeated disk failures never leak memory unboundedly.
            if (_pending.Count > MaxEntries)
            {
                _pending.RemoveRange(0, _pending.Count - MaxEntries);
            }

            flush = _pending.Count >= FlushThreshold;
        }

        if (flush && Interlocked.CompareExchange(ref _flushScheduled, 1, 0) == 0)
        {
            _ = Task.Run(() =>
            {
                try
                {
                    Flush();
                }
                finally
                {
                    Interlocked.Exchange(ref _flushScheduled, 0);
                }
            });
        }
    }

    public void Flush()
    {
        lock (_flushGate)
        {
            List<PrivacyShieldBlockedEvent> batch;
            List<PrivacyShieldBlockedEvent> combined;
            lock (_gate)
            {
                if (_pending.Count == 0)
                {
                    return;
                }

                batch = _pending
                    .Where(item => !string.IsNullOrWhiteSpace(item.Domain))
                    .ToList();
                _pending.Clear();

                if (batch.Count == 0)
                {
                    return;
                }

                if (batch.Count > MaxEntries)
                {
                    batch = batch.Skip(batch.Count - MaxEntries).ToList();
                }

                combined = new List<PrivacyShieldBlockedEvent>(Math.Min(MaxEntries, _persisted.Count + batch.Count));
                combined.AddRange(_persisted);
                combined.AddRange(batch);
                if (combined.Count > MaxEntries)
                {
                    combined.RemoveRange(0, combined.Count - MaxEntries);
                }
            }

            // Perform serialization and atomic temp-file + File.Move outside the hot _gate lock.
            string? tempPath = null;
            try
            {
                var directory = Path.GetDirectoryName(_path)
                    ?? throw new InvalidOperationException("Privacy Shield history path has no directory.");
                Directory.CreateDirectory(directory);

                var lines = combined.Select(item => JsonSerializer.Serialize(item, JsonOptions)).ToArray();
                tempPath = _path + ".tmp-" + Guid.NewGuid().ToString("N");
                WriteLinesOwnerOnly(tempPath, lines);

                File.Move(tempPath, _path, overwrite: true);
                tempPath = null;

                lock (_gate)
                {
                    _persisted.Clear();
                    _persisted.AddRange(combined);
                }
            }
            catch (Exception exception) when (exception is
                         IOException or UnauthorizedAccessException or JsonException)
            {
                // Re-queue the unflushed batch (capped to MaxEntries) so transient disk errors
                // don't lose recent events or grow RAM unboundedly.
                lock (_gate)
                {
                    if (!_disposed)
                    {
                        var requeued = new List<PrivacyShieldBlockedEvent>(batch.Count + _pending.Count);
                        requeued.AddRange(batch);
                        requeued.AddRange(_pending);
                        if (requeued.Count > MaxEntries)
                        {
                            requeued.RemoveRange(0, requeued.Count - MaxEntries);
                        }

                        _pending.Clear();
                        _pending.AddRange(requeued);
                    }
                }
            }
            finally
            {
                if (tempPath is not null)
                {
                    try
                    {
                        File.Delete(tempPath);
                    }
                    catch (Exception)
                    {
                    }
                }
            }
        }
    }

    public IReadOnlyList<PrivacyShieldBlockedEvent> LoadRecent(int max = MaxEntries)
    {
        lock (_gate)
        {
            var limit = Math.Clamp(max, 1, MaxEntries);
            var startIndex = Math.Max(0, _persisted.Count - limit);
            var events = new List<PrivacyShieldBlockedEvent>((_persisted.Count - startIndex) + _pending.Count);
            for (var i = startIndex; i < _persisted.Count; i++)
            {
                events.Add(_persisted[i]);
            }

            // Newly blocked entries are still in RAM; show them before the periodic flush.
            foreach (var item in _pending)
            {
                if (!string.IsNullOrWhiteSpace(item.Domain))
                {
                    events.Add(item);
                }
            }

            return events
                .OrderByDescending(item => item.BlockedUtc)
                .Take(limit)
                .ToArray();
        }
    }

    public void Clear()
    {
        lock (_flushGate)
        {
            lock (_gate)
            {
                _pending.Clear();
                _persisted.Clear();
            }

            try
            {
                if (File.Exists(_path))
                {
                    File.Delete(_path);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    public void Dispose()
    {
        _flushTimer.Dispose();
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
        }

        Flush();
    }

    private List<PrivacyShieldBlockedEvent> ReadPersistedFromDisk()
    {
        var events = new List<PrivacyShieldBlockedEvent>();
        var corruptLineCount = 0;
        try
        {
            if (!File.Exists(_path))
            {
                return events;
            }

            foreach (var line in File.ReadLines(_path).TakeLast(MaxEntries))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                try
                {
                    var item = JsonSerializer.Deserialize<PrivacyShieldBlockedEvent>(line, JsonOptions);
                    if (item is not null && !string.IsNullOrWhiteSpace(item.Domain))
                    {
                        events.Add(item);
                    }
                    else
                    {
                        corruptLineCount++;
                    }
                }
                catch (JsonException)
                {
                    corruptLineCount++;
                }
            }

            if (corruptLineCount > 0)
            {
                PreserveCorruptFile();
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }

        return events;
    }

    private void PreserveCorruptFile()
    {
        try
        {
            if (!File.Exists(_path))
            {
                return;
            }

            var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddTHHmmssfffZ", CultureInfo.InvariantCulture);
            var corruptPath = $"{_path}.corrupt-{stamp}";
            var dstOptions = new FileStreamOptions
            {
                Mode = FileMode.Create,
                Access = FileAccess.Write,
                Share = FileShare.None,
            };
            if (!OperatingSystem.IsWindows())
            {
                dstOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (var src = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var dst = new FileStream(corruptPath, dstOptions))
            {
                src.CopyTo(dst);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static void WriteLinesOwnerOnly(string path, string[] lines)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.Create,
            Access = FileAccess.Write,
            Share = FileShare.None,
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using var stream = new FileStream(path, options);
        using var writer = new StreamWriter(stream, Utf8NoBom);
        foreach (var line in lines)
        {
            writer.WriteLine(line);
        }
    }
}
