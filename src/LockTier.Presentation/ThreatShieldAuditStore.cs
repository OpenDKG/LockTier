// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;

namespace LockTier.Presentation;

public sealed record ThreatShieldHitRecord(
    DateTimeOffset TimestampUtc,
    string Indicator,
    string Category,
    string Decision,
    string ProcessOrSource,
    string Detail,
    string? FilePath = null)
{
    public string TimeLabel => TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);

    public string DateTimeLabel => TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    public bool IsBlocked => string.Equals(Decision, "BLOCKED", StringComparison.OrdinalIgnoreCase);
    public bool IsFlagged => string.Equals(Decision, "FLAGGED", StringComparison.OrdinalIgnoreCase);
    public bool CanQuarantine => !string.IsNullOrWhiteSpace(FilePath);
}

public sealed record ThreatShieldSnapshot(
    int TotalChecked,
    int BlockedCount,
    int AuditedCount,
    int FlaggedCount,
    IReadOnlyList<ThreatShieldHitRecord> RecentHits,
    IReadOnlyList<AgentBlockBar> CategoryBars);

/// <summary>
/// Lightweight cross-platform local audit store for Cloud Threat Shield hits and checks.
/// Persists recent hits to <c>threatshield-audit.jsonl</c> in LockTier's app-data folder.
/// </summary>
public sealed class ThreatShieldAuditStore
{
    private const int MaxInMemoryHits = 2000;
    private const int MaxPendingAuditLines = 2000;
    private const int MaxAuditLineChars = 16 * 1024;
    private const long MaxAuditFileBytes = 16L * 1024 * 1024;
    private const long MaxTrustedFileBytes = 4L * 1024 * 1024;
    private const int MaxIndicatorChars = 512;
    private const int MaxDetailChars = 1024;
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly object _gate = new();
    private readonly object _diskGate = new();
    private readonly List<ThreatShieldHitRecord> _hits = new();
    private readonly Queue<string> _pendingAuditLines = new();
    private readonly HashSet<string> _trustedIndicators = new(StringComparer.OrdinalIgnoreCase);
    private int _totalChecked;
    private int _blockedCount;
    private int _auditedCount;
    private int _flaggedCount;
    private long _hitsVersion;

    public int TotalChecked
    {
        get
        {
            lock (_gate)
            {
                return _totalChecked;
            }
        }
    }

    public long HitsVersion
    {
        get
        {
            lock (_gate)
            {
                return _hitsVersion;
            }
        }
    }

    public ThreatShieldAuditStore(string? localAppData = null)
    {
        var baseDir = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".local",
                "share");
        }

        AuditPath = Path.Combine(baseDir, "LockTier", "threatshield-audit.jsonl");
        TrustedPath = Path.Combine(baseDir, "LockTier", "trusted-indicators.json");
        LoadTrusted();
        LoadExisting();
    }

    public string AuditPath { get; }

    public string TrustedPath { get; }

    public int TrustedCount
    {
        get
        {
            lock (_gate)
            {
                return _trustedIndicators.Count;
            }
        }
    }

    public bool IsTrusted(string? indicator)
    {
        var key = (indicator ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(key))
        {
            return false;
        }

        lock (_gate)
        {
            return _trustedIndicators.Contains(key);
        }
    }

    public bool TrustIndicator(string? indicator)
    {
        var key = (indicator ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(key))
        {
            return false;
        }

        lock (_diskGate)
        {
            ThreatShieldHitRecord[]? rewriteSnapshot = null;
            string[]? trustedSnapshot = null;

            lock (_gate)
            {
                var added = _trustedIndicators.Add(key);
                var removed = _hits.RemoveAll(h => string.Equals(h.Indicator, key, StringComparison.OrdinalIgnoreCase));
                if (removed > 0)
                {
                    RecalculateCountsLocked();
                    _pendingAuditLines.Clear();
                    rewriteSnapshot = _hits.ToArray();
                }

                if (added)
                {
                    trustedSnapshot = _trustedIndicators.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray();
                }

                if (!added && removed == 0)
                {
                    return false;
                }

                _hitsVersion++;
            }

            if (rewriteSnapshot is not null)
            {
                RewriteAuditToDiskUnlocked(rewriteSnapshot);
            }

            if (trustedSnapshot is not null)
            {
                SaveTrustedSnapshotUnlocked(trustedSnapshot);
            }
        }

        HitsUpdated?.Invoke(this, EventArgs.Empty);
        Updated?.Invoke(this, EventArgs.Empty);
        return true;
    }

    public void ClearTrustedIndicators()
    {
        lock (_diskGate)
        {
            lock (_gate)
            {
                if (_trustedIndicators.Count == 0)
                {
                    return;
                }

                _trustedIndicators.Clear();
                _hitsVersion++;
            }

            SaveTrustedSnapshotUnlocked(Array.Empty<string>());
        }

        HitsUpdated?.Invoke(this, EventArgs.Empty);
        Updated?.Invoke(this, EventArgs.Empty);
    }

    public event EventHandler? Updated;

    /// <summary>
    /// Raised only when hits or trusted indicators change (not on clean connection counter ticks),
    /// so hit-list subscribers avoid unnecessary snapshot clones on clean network traffic.
    /// </summary>
    public event EventHandler? HitsUpdated;

    public void RecordCleanCheck() => RecordCleanChecks(1);

    public void RecordCleanChecks(int count)
    {
        if (count <= 0)
        {
            return;
        }

        lock (_gate)
        {
            _totalChecked += count;
        }

        Updated?.Invoke(this, EventArgs.Empty);
    }

    public void RecordHit(
        string indicator,
        string category,
        string decision,
        string processOrSource,
        string detail,
        string? filePath = null)
    {
        var normalizedIndicator = Truncate((indicator ?? string.Empty).Trim(), MaxIndicatorChars);
        if (string.IsNullOrEmpty(normalizedIndicator))
        {
            return;
        }

        var normalizedCategory = Truncate(NormalizeCategoryLabel(category), 64);
        var normalizedDecision = Truncate((decision ?? "AUDITED").Trim(), 16).ToUpperInvariant();
        var record = new ThreatShieldHitRecord(
            DateTimeOffset.UtcNow,
            normalizedIndicator,
            normalizedCategory,
            normalizedDecision,
            Truncate(string.IsNullOrWhiteSpace(processOrSource) ? "LockTier Threat Shield" : processOrSource.Trim(), 256),
            Truncate((detail ?? string.Empty).Trim(), MaxDetailChars),
            string.IsNullOrWhiteSpace(filePath) ? null : Truncate(filePath.Trim(), 512));

        lock (_gate)
        {
            if (_trustedIndicators.Contains(normalizedIndicator))
            {
                _totalChecked++;
                return;
            }

            _totalChecked++;
            if (normalizedDecision == "BLOCKED")
            {
                _blockedCount++;
            }
            else if (normalizedDecision == "FLAGGED")
            {
                _flaggedCount++;
            }
            else
            {
                _auditedCount++;
            }

            _hits.Insert(0, record);
            if (_hits.Count > MaxInMemoryHits)
            {
                _hits.RemoveRange(MaxInMemoryHits, _hits.Count - MaxInMemoryHits);
            }

            if (_pendingAuditLines.Count >= MaxPendingAuditLines)
            {
                _pendingAuditLines.Dequeue();
            }

            _pendingAuditLines.Enqueue(JsonSerializer.Serialize(record, JsonOptions) + "\n");
            _hitsVersion++;
        }

        FlushPendingAuditLines();
        HitsUpdated?.Invoke(this, EventArgs.Empty);
        Updated?.Invoke(this, EventArgs.Empty);
    }

    public ThreatShieldSnapshot GetSnapshot()
    {
        lock (_gate)
        {
            var byCategory = _hits
                .GroupBy(h => h.Category, StringComparer.OrdinalIgnoreCase)
                .Select(g => new AgentBlockBar(g.Key, g.Count()))
                .OrderByDescending(b => b.Count)
                .ThenBy(b => b.Label, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            return new ThreatShieldSnapshot(
                _totalChecked,
                _blockedCount,
                _auditedCount,
                _flaggedCount,
                _hits.ToArray(),
                byCategory);
        }
    }

    public void Clear()
    {
        lock (_diskGate)
        {
            lock (_gate)
            {
                _hits.Clear();
                _pendingAuditLines.Clear();
                _totalChecked = 0;
                _blockedCount = 0;
                _auditedCount = 0;
                _flaggedCount = 0;
                _hitsVersion++;
            }

            try
            {
                if (File.Exists(AuditPath) && !StorageSafety.IsReparsePointInPath(AuditPath))
                {
                    File.Delete(AuditPath);
                }
            }
            catch
            {
                // Best-effort cleanup.
            }
        }

        HitsUpdated?.Invoke(this, EventArgs.Empty);
        Updated?.Invoke(this, EventArgs.Empty);
    }

    public static string NormalizeCategoryLabel(string? raw)
    {
        var key = (raw ?? string.Empty).Trim().ToLowerInvariant();
        return key switch
        {
            "security:malware" or "malware" => "Malware",
            "security:phishing" or "phishing" => "Phishing",
            "security:spyware" or "spyware" => "Spyware",
            "security:ai_supply_chain" or "security:ai-agent" or "ai_supply_chain" => "AI Supply Chain",
            "privacy:tracker" or "tracker" or "trackers" => "Trackers",
            "privacy:ad" or "privacy:adblock" or "ads" or "adblock" => "Ads",
            "" => "Malware",
            _ => key.Contains(':') ? Capitalize(key[(key.LastIndexOf(':') + 1)..]) : Capitalize(key),
        };
    }

    private static string Capitalize(string s)
    {
        if (string.IsNullOrWhiteSpace(s))
        {
            return "Threats";
        }

        var clean = s.Replace('_', ' ').Replace('-', ' ').Trim();
        if (string.IsNullOrEmpty(clean))
        {
            return "Unknown";
        }

        return char.ToUpperInvariant(clean[0]) + clean[1..];
    }

    private void LoadExisting()
    {
        try
        {
            if (!File.Exists(AuditPath) || StorageSafety.IsReparsePointInPath(AuditPath))
            {
                return;
            }

            var lines = ReadTailLinesBounded(AuditPath, MaxInMemoryHits, MaxAuditLineChars);
            foreach (var rawLine in lines)
            {
                var line = rawLine.Trim();
                if (string.IsNullOrEmpty(line))
                {
                    continue;
                }

                try
                {
                    var rec = JsonSerializer.Deserialize<ThreatShieldHitRecord>(line, JsonOptions);
                    if (rec is null ||
                        string.IsNullOrWhiteSpace(rec.Indicator) ||
                        string.IsNullOrWhiteSpace(rec.Category))
                    {
                        continue;
                    }

                    // Auto-prune legacy false-positive Community Live Flags for protected CDN/Telegram infrastructure,
                    // user-trusted indicators, and legacy unclean-termination noise logged as Spyware.
                    if (_trustedIndicators.Contains(rec.Indicator) ||
                        string.Equals(rec.Indicator, "ioc:behavior:locktier-unclean-termination", StringComparison.OrdinalIgnoreCase) ||
                        (rec.IsFlagged &&
                         rec.ProcessOrSource.StartsWith("Community Live Flag", StringComparison.OrdinalIgnoreCase) &&
                         LocalThreatHeuristics.IsProtectedInfrastructureIndicator(rec.Indicator)))
                    {
                        continue;
                    }

                    _hits.Insert(0, rec);
                    _totalChecked++;
                    if (rec.IsBlocked)
                    {
                        _blockedCount++;
                    }
                    else if (rec.IsFlagged)
                    {
                        _flaggedCount++;
                    }
                    else
                    {
                        _auditedCount++;
                    }
                }
                catch
                {
                    // Skip malformed line.
                }
            }
        }
        catch
        {
            // Start with empty store if file cannot be read.
        }
    }

    private void FlushPendingAuditLines()
    {
        lock (_diskGate)
        {
            List<string> batch;
            lock (_gate)
            {
                if (_pendingAuditLines.Count == 0)
                {
                    return;
                }

                batch = new List<string>(_pendingAuditLines.Count);
                while (_pendingAuditLines.Count > 0)
                {
                    batch.Add(_pendingAuditLines.Dequeue());
                }
            }

            try
            {
                if (StorageSafety.IsReparsePointInPath(AuditPath))
                {
                    return;
                }

                var dir = Path.GetDirectoryName(AuditPath);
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

                if (StorageSafety.IsReparsePointInPath(AuditPath))
                {
                    return;
                }

                var payload = string.Concat(batch);
                var bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(payload);
                if (!OperatingSystem.IsWindows())
                {
                    var options = new FileStreamOptions
                    {
                        Mode = FileMode.Append,
                        Access = FileAccess.Write,
                        Share = FileShare.Read,
                        UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                    };
                    using var stream = new FileStream(AuditPath, options);
                    stream.Write(bytes, 0, bytes.Length);
                }
                else
                {
                    using var stream = new FileStream(AuditPath, FileMode.Append, FileAccess.Write, FileShare.Read);
                    stream.Write(bytes, 0, bytes.Length);
                }

                if (new FileInfo(AuditPath).Length > MaxAuditFileBytes)
                {
                    ThreatShieldHitRecord[] snapshot;
                    lock (_gate)
                    {
                        snapshot = _hits.ToArray();
                    }

                    RewriteAuditToDiskUnlocked(snapshot);
                }
            }
            catch
            {
                // Re-queue bounded tail on transient disk failure without leaking memory.
                lock (_gate)
                {
                    var combined = new List<string>(batch.Count + _pendingAuditLines.Count);
                    combined.AddRange(batch);
                    while (_pendingAuditLines.Count > 0)
                    {
                        combined.Add(_pendingAuditLines.Dequeue());
                    }

                    var start = Math.Max(0, combined.Count - MaxPendingAuditLines);
                    for (var i = start; i < combined.Count; i++)
                    {
                        _pendingAuditLines.Enqueue(combined[i]);
                    }
                }
            }
        }
    }

    private static string Truncate(string value, int maxChars) =>
        value.Length <= maxChars ? value : value[..maxChars];

    /// <summary>Reads at most the last <paramref name="maxLines"/> JSONL lines with bounded memory.</summary>
    private static string[] ReadTailLinesBounded(string path, int maxLines, int maxLineChars)
    {
        var tail = new Queue<string>(maxLines);
        var builder = new StringBuilder(Math.Min(maxLineChars, 4096));
        var overlong = false;
        using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 8192,
            FileOptions.SequentialScan);
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 8192);
        var buffer = new char[8192];

        void EndLine()
        {
            if (!overlong && builder.Length > 0)
            {
                tail.Enqueue(builder.ToString().TrimEnd('\r'));
                if (tail.Count > maxLines)
                {
                    tail.Dequeue();
                }
            }

            builder.Clear();
            overlong = false;
        }

        int read;
        while ((read = reader.Read(buffer, 0, buffer.Length)) > 0)
        {
            for (var index = 0; index < read; index++)
            {
                var ch = buffer[index];
                if (ch == '\n')
                {
                    EndLine();
                }
                else if (!overlong)
                {
                    if (builder.Length < maxLineChars)
                    {
                        builder.Append(ch);
                    }
                    else
                    {
                        overlong = true;
                        builder.Clear();
                    }
                }
            }
        }

        if (!overlong && builder.Length > 0)
        {
            EndLine();
        }

        return tail.ToArray();
    }

    private void RecalculateCountsLocked()
    {
        _blockedCount = 0;
        _flaggedCount = 0;
        _auditedCount = 0;
        foreach (var h in _hits)
        {
            if (h.IsBlocked)
            {
                _blockedCount++;
            }
            else if (h.IsFlagged)
            {
                _flaggedCount++;
            }
            else
            {
                _auditedCount++;
            }
        }
    }

    private void RewriteAuditToDiskUnlocked(ThreatShieldHitRecord[] snapshot)
    {
        try
        {
            // Persist oldest-first to match LoadExisting() insertion order.
            var sb = new StringBuilder();
            for (var i = snapshot.Length - 1; i >= 0; i--)
            {
                sb.AppendLine(JsonSerializer.Serialize(snapshot[i], JsonOptions));
            }

            WriteTextAtomically(AuditPath, sb.ToString());
        }
        catch
        {
            // Fallback rotation so the audit log never grows unbounded if atomic rewrite fails.
            try
            {
                var archivePath = AuditPath + ".prev";
                if (!StorageSafety.IsReparsePointInPath(AuditPath) &&
                    !StorageSafety.IsReparsePointInPath(archivePath) &&
                    File.Exists(AuditPath))
                {
                    File.Move(AuditPath, archivePath, overwrite: true);
                }
            }
            catch
            {
                // Best-effort fallback rotation.
            }
        }
    }

    private void LoadTrusted()
    {
        try
        {
            if (!File.Exists(TrustedPath) || StorageSafety.IsReparsePointInPath(TrustedPath))
            {
                return;
            }

            var info = new FileInfo(TrustedPath);
            if (!info.Exists || info.Length == 0 || info.Length > MaxTrustedFileBytes)
            {
                return;
            }

            using var stream = new FileStream(TrustedPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var ms = new MemoryStream();
            var buf = new byte[8192];
            int read;
            long total = 0;
            while ((read = stream.Read(buf, 0, buf.Length)) > 0)
            {
                total += read;
                if (total > MaxTrustedFileBytes)
                {
                    return;
                }

                ms.Write(buf, 0, read);
            }

            if (total == 0)
            {
                return;
            }

            var json = Encoding.UTF8.GetString(ms.ToArray()).TrimStart('\uFEFF');
            var list = JsonSerializer.Deserialize<string[]>(json, JsonOptions);
            if (list is null)
            {
                PreserveCorruptTrustedFile("deserialized to null");
                return;
            }

            foreach (var item in list)
            {
                var trimmed = (item ?? string.Empty).Trim();
                if (!string.IsNullOrEmpty(trimmed))
                {
                    _trustedIndicators.Add(trimmed);
                }
            }
        }
        catch (JsonException ex)
        {
            PreserveCorruptTrustedFile(ex.Message);
        }
        catch
        {
            // Ignore unreadable trusted file.
        }
    }

    private void PreserveCorruptTrustedFile(string reason)
    {
        try
        {
            if (!File.Exists(TrustedPath) || StorageSafety.IsReparsePointInPath(TrustedPath))
            {
                return;
            }

            var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddTHHmmssZ", CultureInfo.InvariantCulture);
            var backupPath = $"{TrustedPath}.corrupt-{stamp}";
            if (!StorageSafety.IsReparsePointInPath(backupPath))
            {
                File.Move(TrustedPath, backupPath, overwrite: true);
                Trace.TraceWarning(
                    $"[LockTier] Preserved corrupt trusted-indicators store as '{Path.GetFileName(backupPath)}' ({reason}).");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Trace.TraceWarning($"[LockTier] Failed to preserve corrupt trusted-indicators store: {ex.Message}");
        }
    }

    private void SaveTrustedSnapshotUnlocked(string[] sorted)
    {
        try
        {
            var json = JsonSerializer.Serialize(sorted, JsonOptions);
            WriteTextAtomically(TrustedPath, json);
        }
        catch
        {
            // Best-effort persistence.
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
            if (!OperatingSystem.IsWindows())
            {
                var options = new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                };
                using var stream = new FileStream(tmpPath, options);
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(flushToDisk: true);
            }
            else
            {
                using var stream = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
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
}
