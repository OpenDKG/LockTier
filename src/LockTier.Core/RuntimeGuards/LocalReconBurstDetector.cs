// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Net;

namespace LockTier.Core.RuntimeGuards;

/// <summary>
/// Categories of local host reconnaissance correlated by <see cref="LocalReconBurstDetector"/>.
/// </summary>
public enum ReconCategory
{
    RegistryFingerprint = 0,
    WmiRecon = 1,
    DnsRecon = 2,
}

/// <summary>
/// Normalized local reconnaissance telemetry event (from Windows ETW or unit tests).
/// </summary>
public sealed record ReconEvent(
    int Pid,
    string ProcessName,
    string ProcessPath,
    ReconCategory Category,
    string Target,
    DateTimeOffset TimestampUtc = default);

/// <summary>
/// High-confidence alert emitted when a non-excluded process performs a local reconnaissance burst
/// (e.g., <c>umber-finch</c>-class multi-category host fingerprinting).
/// Advisory only — never auto-terminates benign IDEs or runtimes.
/// </summary>
public sealed record LocalReconBurstAlert(
    int Pid,
    string ProcessName,
    string ProcessPath,
    int DistinctQueryCount,
    IReadOnlyList<ReconCategory> Categories,
    IReadOnlyList<string> SampleTargets,
    bool IsAiHarnessOrRuntime,
    string Severity,
    string Summary,
    DateTimeOffset TimestampUtc);

/// <summary>
/// Cross-platform abstraction for the real-time local reconnaissance sentinel.
/// Implemented via native Win32 ETW on Windows and as a clean no-op <see cref="UnavailableLocalReconSentinel"/>
/// on non-Windows hosts or unprivileged sessions.
/// </summary>
public interface ILocalReconSentinel : IDisposable
{
    bool IsAvailable { get; }
    bool IsRunning { get; }
    string StatusText { get; }

    void Start();
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1716:Identifiers should not match keywords", Justification = "Explicit ILocalReconSentinel lifecycle contract (Start/Stop).")]
    void Stop();

    event Action<LocalReconBurstAlert>? AlertRaised;
}

/// <summary>
/// Clean cross-platform no-op implementation used on non-Windows platforms or when ETW is unavailable.
/// </summary>
public sealed class UnavailableLocalReconSentinel : ILocalReconSentinel
{
    public UnavailableLocalReconSentinel(string statusText = "Unavailable (Windows ETW only)")
    {
        StatusText = string.IsNullOrWhiteSpace(statusText)
            ? "Unavailable (Windows ETW only)"
            : statusText.Trim();
    }

    public bool IsAvailable => false;
    public bool IsRunning => false;
    public string StatusText { get; }

    public event Action<LocalReconBurstAlert>? AlertRaised
    {
        add { }
        remove { }
    }

    public void Start()
    {
    }

    public void Stop()
    {
    }

    public void Dispose()
    {
    }
}

/// <summary>
/// Deterministic, cross-platform sliding-window correlator for local host reconnaissance bursts
/// (<c>umber-finch</c>-class fingerprinting across Registry, WMI, and direct DNS).
/// <para>
/// Zero-FP design:
/// <list type="bullet">
///   <item>10-second sliding window per PID (bounded to 512 PIDs with LRU eviction).</item>
///   <item>10-minute alert cooldown per <c>(Pid, ProcessPath)</c>.</item>
///   <item>Fires ONLY when a non-excluded process hits &gt;= 12 distinct sensitive queries across &gt;= 2
///   distinct categories, OR &gt;= 25 distinct sensitive queries in RegistryFingerprint + WmiRecon.</item>
///   <item>Never alerts on normal 1–5 startup registry/WMI queries or OS/LockTier binaries.</item>
/// </list>
/// </para>
/// </summary>
public sealed class LocalReconBurstDetector
{
    public static readonly TimeSpan SlidingWindow = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan AlertCooldown = TimeSpan.FromMinutes(10);
    public const int MaxTrackedPids = 512;
    public const int MultiCategoryDistinctQueryThreshold = 12;
    public const int MultiCategoryDistinctCategoryThreshold = 2;
    public const int MinRegistryAndWmiForMultiCategory = 5;
    public const int RegistryAndWmiDistinctQueryThreshold = 25;

    private const int MaxEventsPerPid = 512;
    private const int MaxCooldownEntries = 1024;

    private static readonly string[] SensitiveRegistryMarkers =
    [
        @"cryptography\machineguid",
        @"\software\microsoft\cryptography",
        @"sqmclient\machineid",
        @"\software\microsoft\sqmclient",
        @"hardware\description\system\bios",
        "bitlocker",
        "windows defender",
        "secureboot",
        @"\control\secureboot",
    ];

    private static readonly string[] SensitiveRegistryValueNames =
    [
        "machineguid",
        "machineid",
        "systembiosversion",
        "baseboardproduct",
    ];

    private static readonly string[] SensitiveWmiMarkers =
    [
        "win32_computersystemproduct",
        "win32_bios",
        "win32_baseboard",
        "win32_tpm",
        "antivirusproduct",
        "win32_operatingsystem",
        "win32_process",
        "win32_networkadapterconfiguration",
    ];

    private static readonly HashSet<string> CanonicalSystem32HostNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost",
        "wmiprvse",
        "searchindexer",
        "msiexec",
        "taskmgr",
        "perfmon",
    };

    private static readonly string[] CanonicalWindowsDirs = BuildCanonicalDirs(
        @"c:\windows\",
        TryGetSpecialFolder(Environment.SpecialFolder.Windows));

    private static readonly string[] CanonicalSystem32Dirs = BuildCanonicalDirs(
        @"c:\windows\system32\",
        TryGetSpecialFolder(Environment.SpecialFolder.System));

    private static readonly string[] CanonicalWbemDirs = BuildCanonicalSubdirs(CanonicalSystem32Dirs, @"wbem\");
    private static readonly string[] CanonicalServicingDirs = BuildCanonicalSubdirs(CanonicalWindowsDirs, @"servicing\");
    private static readonly string[] CanonicalWinSxSDirs = BuildCanonicalSubdirs(CanonicalWindowsDirs, @"winsxs\");

    private static readonly string[] CanonicalDefenderPlatformDirs = BuildCanonicalSubdirs(
        BuildCanonicalDirs(@"c:\programdata\", TryGetSpecialFolder(Environment.SpecialFolder.CommonApplicationData)),
        @"microsoft\windows defender\platform\");

    private static readonly string[] CanonicalDefenderProgramFilesDirs = BuildCanonicalSubdirs(
        BuildCanonicalDirs(@"c:\program files\", TryGetSpecialFolder(Environment.SpecialFolder.ProgramFiles)),
        @"windows defender\");

    private static readonly string[] CanonicalLockTierDirs = BuildCanonicalLockTierDirs();

    private static readonly HashSet<string> AiHarnessOrRuntimeProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "node",
        "bun",
        "deno",
        "python",
        "python3",
        "pythonw",
        "electron",
        "code",
        "cursor",
        "windsurf",
        "claude",
        "codex",
        "copilot",
        "aider",
        "cline",
        "roo",
        "openclaw",
        "antigravity",
        "goose",
        "opencode",
        "kiro",
        "trae",
        "zed",
        "pearai",
        "void",
    };

    private static readonly string[] AiHarnessOrRuntimePathMarkers =
    [
        @"\cursor\",
        @"\vscode\",
        @"\microsoft vs code\",
        @"\windsurf\",
        @"\claude\",
        @"\node_modules\",
        @"\.bun\",
        @"\electron\",
        @"\antigravity\",
        @"\python",
        @"\anaconda",
        @"\miniconda",
    ];

    private readonly object _sync = new();
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly Dictionary<int, LinkedListNode<PidWindowState>> _pidIndex = new();
    private readonly LinkedList<PidWindowState> _lruList = new();
    private readonly Dictionary<CooldownKey, DateTimeOffset> _cooldowns = new();

    public LocalReconBurstDetector(Func<DateTimeOffset>? utcNow = null)
    {
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>Current number of tracked PIDs in the bounded LRU table (always &lt;= <see cref="MaxTrackedPids"/>).</summary>
    public int TrackedPidCount
    {
        get
        {
            lock (_sync)
            {
                return _pidIndex.Count;
            }
        }
    }

    /// <summary>Checks whether a tracked PID is currently present in the LRU table.</summary>
    public bool IsTrackingPid(int pid)
    {
        lock (_sync)
        {
            return _pidIndex.ContainsKey(pid);
        }
    }

    /// <summary>
    /// Records a single reconnaissance event and returns a <see cref="LocalReconBurstAlert"/> if the
    /// process crossed the zero-FP burst threshold and is not in its 10-minute cooldown window.
    /// </summary>
    public LocalReconBurstAlert? RecordEvent(ReconEvent? reconEvent)
    {
        if (reconEvent is null)
        {
            return null;
        }

        if (IsExcludedProcess(reconEvent.Pid, reconEvent.ProcessName, reconEvent.ProcessPath))
        {
            return null;
        }

        if (!IsSensitiveTarget(reconEvent.Category, reconEvent.Target))
        {
            return null;
        }

        var now = reconEvent.TimestampUtc == default ? _utcNow() : reconEvent.TimestampUtc;
        var processName = NormalizeDisplayProcessName(reconEvent.ProcessName, reconEvent.ProcessPath);
        var processPath = (reconEvent.ProcessPath ?? string.Empty).Trim();
        var normalizedPath = NormalizePathForComparison(processPath);
        var normalizedTarget = NormalizeTarget(reconEvent.Category, reconEvent.Target);

        lock (_sync)
        {
            var state = GetOrCreatePidStateLocked(reconEvent.Pid, processName, processPath, normalizedPath);
            PruneExpiredEntriesLocked(state, now);

            state.Entries.Add(new WindowEntry(now, reconEvent.Category, normalizedTarget, reconEvent.Target.Trim()));
            if (state.Entries.Count > MaxEventsPerPid)
            {
                state.Entries.RemoveRange(0, state.Entries.Count - MaxEventsPerPid);
            }

            var distinctAll = new HashSet<(ReconCategory Category, string Target)>();
            var distinctCategories = new HashSet<ReconCategory>();
            var distinctRegWmiCount = 0;
            var sampleTargets = new List<string>(5);

            foreach (var entry in state.Entries)
            {
                if (distinctAll.Add((entry.Category, entry.NormalizedTarget)))
                {
                    distinctCategories.Add(entry.Category);
                    if (entry.Category is ReconCategory.RegistryFingerprint or ReconCategory.WmiRecon)
                    {
                        distinctRegWmiCount++;
                    }

                    if (sampleTargets.Count < 5)
                    {
                        sampleTargets.Add(entry.RawTarget);
                    }
                }
            }

            // Require >= 5 distinct Registry/WMI recon queries before DnsRecon can contribute
            // to a multi-category burst (prevents noisy browser/IDE DNS + 1-2 reg reads from firing).
            var multiCategoryHit = distinctRegWmiCount >= MinRegistryAndWmiForMultiCategory &&
                                   distinctAll.Count >= MultiCategoryDistinctQueryThreshold &&
                                   distinctCategories.Count >= MultiCategoryDistinctCategoryThreshold;
            var regWmiHit = distinctRegWmiCount >= RegistryAndWmiDistinctQueryThreshold;
            if (!multiCategoryHit && !regWmiHit)
            {
                return null;
            }

            var cooldownKey = new CooldownKey(reconEvent.Pid, normalizedPath);
            if (_cooldowns.TryGetValue(cooldownKey, out var cooldownUntil) && cooldownUntil > now)
            {
                return null;
            }

            PruneCooldownsIfNeededLocked(now);
            _cooldowns[cooldownKey] = now + AlertCooldown;

            var orderedCategories = distinctCategories.OrderBy(static c => (int)c).ToArray();
            var isAiRuntime = IsAiHarnessOrRuntimeProcess(processName, processPath);
            var severity = isAiRuntime ? "high" : "medium";
            var summary = BuildSummary(
                processName,
                reconEvent.Pid,
                distinctAll.Count,
                orderedCategories,
                sampleTargets,
                isAiRuntime);

            return new LocalReconBurstAlert(
                Pid: reconEvent.Pid,
                ProcessName: processName,
                ProcessPath: processPath,
                DistinctQueryCount: distinctAll.Count,
                Categories: orderedCategories,
                SampleTargets: sampleTargets,
                IsAiHarnessOrRuntime: isAiRuntime,
                Severity: severity,
                Summary: summary,
                TimestampUtc: now);
        }
    }

    public static bool IsSensitiveTarget(ReconCategory category, string? target) =>
        category switch
        {
            ReconCategory.RegistryFingerprint => IsSensitiveRegistryPath(target),
            ReconCategory.WmiRecon => IsSensitiveWmiQuery(target),
            ReconCategory.DnsRecon => IsSensitiveDnsQuery(target),
            _ => false,
        };

    public static bool IsSensitiveRegistryPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        var normalized = path.Trim().Replace('/', '\\');
        foreach (var marker in SensitiveRegistryMarkers)
        {
            if (normalized.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (ContainsRegistrySegment(normalized, @"\fve"))
        {
            return true;
        }

        foreach (var valueName in SensitiveRegistryValueNames)
        {
            if (MatchesRegistryValueName(normalized, valueName))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Zero-allocation ASCII case-insensitive UTF-16LE marker pre-filter for raw ETW spans so
    /// non-matching events never allocate managed <see cref="string"/> instances.
    /// </summary>
    public static bool ContainsSensitiveMarkerUtf16Le(ReconCategory category, ReadOnlySpan<byte> utf16LeBytes)
    {
        if (utf16LeBytes.Length < 6)
        {
            return false;
        }

        if (category == ReconCategory.RegistryFingerprint)
        {
            foreach (var marker in SensitiveRegistryMarkers)
            {
                if (ContainsAsciiCaseInsensitiveUtf16Le(utf16LeBytes, marker, normalizeSlash: true))
                {
                    return true;
                }
            }

            if (ContainsRegistrySegmentUtf16Le(utf16LeBytes, @"\fve"))
            {
                return true;
            }

            foreach (var valueName in SensitiveRegistryValueNames)
            {
                if (ContainsAsciiCaseInsensitiveUtf16Le(utf16LeBytes, valueName, normalizeSlash: true))
                {
                    return true;
                }
            }

            return false;
        }

        if (category == ReconCategory.WmiRecon)
        {
            foreach (var marker in SensitiveWmiMarkers)
            {
                if (ContainsAsciiCaseInsensitiveUtf16Le(utf16LeBytes, marker, normalizeSlash: false))
                {
                    return true;
                }
            }

            return false;
        }

        return false;
    }

    public static bool IsSensitiveWmiQuery(string? queryOrClass)
    {
        if (string.IsNullOrWhiteSpace(queryOrClass))
        {
            return false;
        }

        var trimmed = queryOrClass.Trim();
        foreach (var marker in SensitiveWmiMarkers)
        {
            if (trimmed.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsSensitiveDnsQuery(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            return false;
        }

        var trimmed = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (trimmed.Length < 4 || !trimmed.Contains('.', StringComparison.Ordinal))
        {
            return false;
        }

        if (IPAddress.TryParse(trimmed, out _))
        {
            return false;
        }

        if (trimmed == "localhost" ||
            trimmed.EndsWith(".localhost", StringComparison.Ordinal) ||
            trimmed.EndsWith(".local", StringComparison.Ordinal) ||
            trimmed.EndsWith(".arpa", StringComparison.Ordinal) ||
            trimmed.StartsWith("127.", StringComparison.Ordinal) ||
            trimmed == "0.0.0.0")
        {
            return false;
        }

        return true;
    }

    public static bool IsExcludedProcess(int pid, string? processName, string? processPath)
    {
        if (pid <= 4)
        {
            return true;
        }

        // Never exclude by filename alone when path is missing or outside canonical OS/LockTier dirs.
        if (string.IsNullOrWhiteSpace(processPath))
        {
            return false;
        }

        var normalizedPath = NormalizePathForComparison(processPath);
        if (normalizedPath.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            normalizedPath = normalizedPath[4..];
        }

        if (ContainsParentDirectoryTraversalSegment(normalizedPath))
        {
            return false;
        }

        var lastSlash = normalizedPath.LastIndexOf('\\');
        if (lastSlash < 0 || lastSlash + 1 >= normalizedPath.Length)
        {
            return false;
        }

        var dirWithSlash = normalizedPath[..(lastSlash + 1)];
        var fileBaseName = StripExeExtension(normalizedPath[(lastSlash + 1)..]);
        if (string.IsNullOrEmpty(fileBaseName))
        {
            return false;
        }

        // 1. Explicit verified OS host binaries directly under %SystemRoot%\System32\
        //    (and %SystemRoot%\System32\wbem\ for WmiPrvSE.exe).
        //    LOLBins (powershell, cmd, wmic, reg, cscript, wscript, mshta, rundll32) are NEVER excluded.
        if (CanonicalSystem32HostNames.Contains(fileBaseName))
        {
            if (IsExactDir(dirWithSlash, CanonicalSystem32Dirs))
            {
                return true;
            }

            if (string.Equals(fileBaseName, "wmiprvse", StringComparison.OrdinalIgnoreCase) &&
                IsExactDir(dirWithSlash, CanonicalWbemDirs))
            {
                return true;
            }

            return false;
        }

        // 2. explorer.exe directly under %SystemRoot%\
        if (string.Equals(fileBaseName, "explorer", StringComparison.OrdinalIgnoreCase))
        {
            return IsExactDir(dirWithSlash, CanonicalWindowsDirs);
        }

        // 3. MsMpEng.exe under %ProgramData%\Microsoft\Windows Defender\Platform\ or %ProgramFiles%\Windows Defender\
        if (string.Equals(fileBaseName, "msmpeng", StringComparison.OrdinalIgnoreCase))
        {
            return StartsWithAnyDir(dirWithSlash, CanonicalDefenderPlatformDirs) ||
                   IsExactDir(dirWithSlash, CanonicalDefenderProgramFilesDirs);
        }

        // 4. TrustedInstaller.exe / TiWorker.exe under %SystemRoot%\servicing\ or %SystemRoot%\WinSxS\
        if (string.Equals(fileBaseName, "trustedinstaller", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(fileBaseName, "tiworker", StringComparison.OrdinalIgnoreCase))
        {
            return IsExactDir(dirWithSlash, CanonicalServicingDirs) ||
                   StartsWithAnyDir(dirWithSlash, CanonicalWinSxSDirs);
        }

        // 5. LockTier binaries verified strictly under canonical LockTier install/service paths
        //    (NEVER bare locktier* filenames in C:\Temp\ or user Downloads).
        if (IsLockTierBinaryName(fileBaseName))
        {
            return StartsWithAnyDir(dirWithSlash, CanonicalLockTierDirs);
        }

        return false;
    }

    public static bool IsAiHarnessOrRuntimeProcess(string? processName, string? processPath)
    {
        var baseName = StripExeExtension(processName);
        if (string.IsNullOrEmpty(baseName) && !string.IsNullOrWhiteSpace(processPath))
        {
            baseName = StripExeExtension(ExtractFileName(processPath));
        }

        if (!string.IsNullOrEmpty(baseName) && AiHarnessOrRuntimeProcessNames.Contains(baseName))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(processPath))
        {
            var normalizedPath = NormalizePathForComparison(processPath);
            foreach (var marker in AiHarnessOrRuntimePathMarkers)
            {
                if (normalizedPath.Contains(marker, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private PidWindowState GetOrCreatePidStateLocked(
        int pid,
        string processName,
        string processPath,
        string normalizedPath)
    {
        if (_pidIndex.TryGetValue(pid, out var existingNode))
        {
            _lruList.Remove(existingNode);
            _lruList.AddFirst(existingNode);

            var existing = existingNode.Value;
            if (!string.Equals(existing.NormalizedPath, normalizedPath, StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrEmpty(existing.NormalizedPath) &&
                !string.IsNullOrEmpty(normalizedPath))
            {
                // PID was recycled for a different binary -> reset its window cleanly.
                existing.Entries.Clear();
                existing.ProcessName = processName;
                existing.ProcessPath = processPath;
                existing.NormalizedPath = normalizedPath;
            }
            else
            {
                if (string.IsNullOrEmpty(existing.ProcessPath) && !string.IsNullOrEmpty(processPath))
                {
                    existing.ProcessPath = processPath;
                    existing.NormalizedPath = normalizedPath;
                }

                if (!string.IsNullOrEmpty(processName))
                {
                    existing.ProcessName = processName;
                }
            }

            return existing;
        }

        var created = new PidWindowState(pid, processName, processPath, normalizedPath);
        var node = new LinkedListNode<PidWindowState>(created);
        _lruList.AddFirst(node);
        _pidIndex[pid] = node;

        while (_pidIndex.Count > MaxTrackedPids && _lruList.Last is { } oldest)
        {
            _lruList.RemoveLast();
            _pidIndex.Remove(oldest.Value.Pid);
        }

        return created;
    }

    private static void PruneExpiredEntriesLocked(PidWindowState state, DateTimeOffset now)
    {
        var cutoff = now - SlidingWindow;
        var removeCount = 0;
        while (removeCount < state.Entries.Count && state.Entries[removeCount].TimestampUtc < cutoff)
        {
            removeCount++;
        }

        if (removeCount > 0)
        {
            state.Entries.RemoveRange(0, removeCount);
        }
    }

    private void PruneCooldownsIfNeededLocked(DateTimeOffset now)
    {
        if (_cooldowns.Count < MaxCooldownEntries)
        {
            return;
        }

        var expired = _cooldowns
            .Where(kv => kv.Value <= now)
            .Select(kv => kv.Key)
            .ToArray();
        foreach (var key in expired)
        {
            _cooldowns.Remove(key);
        }

        if (_cooldowns.Count >= MaxCooldownEntries)
        {
            var oldest = _cooldowns
                .OrderBy(kv => kv.Value)
                .Take(_cooldowns.Count / 2)
                .Select(kv => kv.Key)
                .ToArray();
            foreach (var key in oldest)
            {
                _cooldowns.Remove(key);
            }
        }
    }

    private static string BuildSummary(
        string processName,
        int pid,
        int distinctQueryCount,
        ReconCategory[] categories,
        List<string> sampleTargets,
        bool isAiRuntime)
    {
        var categoryText = string.Join(", ", categories.Select(FormatCategoryLabel));
        var actorPrefix = isAiRuntime ? "AI harness/runtime" : "Process";
        var sampleText = sampleTargets.Count > 0
            ? $" (e.g. {string.Join(", ", sampleTargets.Take(3))})"
            : string.Empty;

        return string.Create(
            CultureInfo.InvariantCulture,
            $"{actorPrefix} '{processName}' (PID {pid}) performed {distinctQueryCount} sensitive local recon queries within 10s across {categoryText}{sampleText}.");
    }

    private static string FormatCategoryLabel(ReconCategory category) =>
        category switch
        {
            ReconCategory.RegistryFingerprint => "Registry fingerprinting",
            ReconCategory.WmiRecon => "WMI host recon",
            ReconCategory.DnsRecon => "direct DNS recon",
            _ => category.ToString(),
        };

    private static string NormalizeTarget(ReconCategory category, string target)
    {
        var trimmed = target.Trim();
        return category switch
        {
            ReconCategory.RegistryFingerprint => trimmed.Replace('/', '\\').ToLowerInvariant(),
            ReconCategory.DnsRecon => trimmed.TrimEnd('.').ToLowerInvariant(),
            _ => trimmed.ToLowerInvariant(),
        };
    }

    private static string NormalizeDisplayProcessName(string? processName, string? processPath)
    {
        var trimmed = (processName ?? string.Empty).Trim();
        if (!string.IsNullOrEmpty(trimmed))
        {
            return trimmed;
        }

        if (!string.IsNullOrWhiteSpace(processPath))
        {
            var fileName = ExtractFileName(processPath);
            if (!string.IsNullOrEmpty(fileName))
            {
                return fileName;
            }
        }

        return "unknown";
    }

    private static string StripExeExtension(string? name)
    {
        var trimmed = (name ?? string.Empty).Trim();
        if (trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed[..^4];
        }

        return trimmed;
    }

    private static string ExtractFileName(string path)
    {
        var normalized = path.Trim().Replace('/', '\\');
        var idx = normalized.LastIndexOf('\\');
        return idx >= 0 && idx + 1 < normalized.Length ? normalized[(idx + 1)..] : normalized;
    }

    private static string NormalizePathForComparison(string path) =>
        path.Trim().Replace('/', '\\').ToLowerInvariant();

    private static bool ContainsParentDirectoryTraversalSegment(string normalizedPath)
    {
        var start = 0;
        while (start < normalizedPath.Length)
        {
            var nextSlash = normalizedPath.IndexOf('\\', start);
            var end = nextSlash < 0 ? normalizedPath.Length : nextSlash;
            if (end - start == 2 &&
                normalizedPath[start] == '.' &&
                normalizedPath[start + 1] == '.')
            {
                return true;
            }

            if (nextSlash < 0)
            {
                break;
            }

            start = nextSlash + 1;
        }

        return false;
    }

    private static bool ContainsRegistrySegment(string normalizedPath, string segmentWithLeadingBackslash)
    {
        var idx = normalizedPath.IndexOf(segmentWithLeadingBackslash, StringComparison.OrdinalIgnoreCase);
        while (idx >= 0)
        {
            var end = idx + segmentWithLeadingBackslash.Length;
            if (end == normalizedPath.Length || normalizedPath[end] == '\\')
            {
                return true;
            }

            idx = normalizedPath.IndexOf(segmentWithLeadingBackslash, idx + 1, StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static bool MatchesRegistryValueName(string normalizedPath, string valueName)
    {
        if (normalizedPath.Equals(valueName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var idx = normalizedPath.IndexOf(valueName, StringComparison.OrdinalIgnoreCase);
        while (idx >= 0)
        {
            var startBoundary = idx == 0 || normalizedPath[idx - 1] == '\\';
            var end = idx + valueName.Length;
            var endBoundary = end == normalizedPath.Length || normalizedPath[end] == '\\';
            if (startBoundary && endBoundary)
            {
                return true;
            }

            idx = normalizedPath.IndexOf(valueName, idx + 1, StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static bool ContainsRegistrySegmentUtf16Le(ReadOnlySpan<byte> utf16LeBytes, string segment)
    {
        var charCount = utf16LeBytes.Length / 2;
        var needleLen = segment.Length;
        if (charCount < needleLen)
        {
            return false;
        }

        for (var i = 0; i <= charCount - needleLen; i++)
        {
            var matched = true;
            for (var j = 0; j < needleLen; j++)
            {
                var ch = ReadNormalizedAsciiLowerUtf16Le(utf16LeBytes, i + j, normalizeSlash: true);
                if (ch != segment[j])
                {
                    matched = false;
                    break;
                }
            }

            if (matched)
            {
                var endIdx = i + needleLen;
                if (endIdx == charCount || ReadNormalizedAsciiLowerUtf16Le(utf16LeBytes, endIdx, normalizeSlash: true) == '\\')
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool ContainsAsciiCaseInsensitiveUtf16Le(ReadOnlySpan<byte> utf16LeBytes, string lowerAsciiNeedle, bool normalizeSlash)
    {
        var charCount = utf16LeBytes.Length / 2;
        var needleLen = lowerAsciiNeedle.Length;
        if (charCount < needleLen)
        {
            return false;
        }

        for (var i = 0; i <= charCount - needleLen; i++)
        {
            var matched = true;
            for (var j = 0; j < needleLen; j++)
            {
                if (ReadNormalizedAsciiLowerUtf16Le(utf16LeBytes, i + j, normalizeSlash) != lowerAsciiNeedle[j])
                {
                    matched = false;
                    break;
                }
            }

            if (matched)
            {
                return true;
            }
        }

        return false;
    }

    private static char ReadNormalizedAsciiLowerUtf16Le(ReadOnlySpan<byte> utf16LeBytes, int charIndex, bool normalizeSlash)
    {
        var b0 = utf16LeBytes[charIndex * 2];
        var b1 = utf16LeBytes[(charIndex * 2) + 1];
        if (b1 != 0)
        {
            return '\0';
        }

        var ch = (char)b0;
        if (ch >= 'A' && ch <= 'Z')
        {
            ch = (char)(ch + 32);
        }
        else if (normalizeSlash && ch == '/')
        {
            ch = '\\';
        }

        return ch;
    }

    private static bool IsLockTierBinaryName(string baseName) =>
        baseName.Equals("locktier", StringComparison.OrdinalIgnoreCase) ||
        baseName.Equals("locktierd", StringComparison.OrdinalIgnoreCase) ||
        baseName.Equals("locktier-neurald", StringComparison.OrdinalIgnoreCase) ||
        baseName.StartsWith("locktier.", StringComparison.OrdinalIgnoreCase) ||
        baseName.StartsWith("locktier-", StringComparison.OrdinalIgnoreCase);

    private static bool IsExactDir(string dirWithSlash, string[] canonicalDirs)
    {
        foreach (var candidate in canonicalDirs)
        {
            if (dirWithSlash.Equals(candidate, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool StartsWithAnyDir(string dirWithSlash, string[] canonicalDirs)
    {
        foreach (var candidate in canonicalDirs)
        {
            if (dirWithSlash.StartsWith(candidate, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string? TryGetSpecialFolder(Environment.SpecialFolder folder)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            var dir = Environment.GetFolderPath(folder);
            return string.IsNullOrWhiteSpace(dir) ? null : NormalizeDirWithSlash(dir);
        }
        catch
        {
            return null;
        }
    }

    private static string NormalizeDirWithSlash(string dir)
    {
        var normalized = dir.Trim().Replace('/', '\\').TrimEnd('\\') + @"\";
        return normalized.ToLowerInvariant();
    }

    private static string[] BuildCanonicalDirs(string defaultWindowsDir, string? resolvedDir)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            NormalizeDirWithSlash(defaultWindowsDir),
        };
        if (!string.IsNullOrWhiteSpace(resolvedDir))
        {
            set.Add(NormalizeDirWithSlash(resolvedDir));
        }

        return [.. set];
    }

    private static string[] BuildCanonicalSubdirs(string[] parentDirs, string relativeSubdir)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var normalizedSub = relativeSubdir.Trim().Replace('/', '\\').Trim('\\') + @"\";
        foreach (var parent in parentDirs)
        {
            set.Add((parent + normalizedSub).ToLowerInvariant());
        }

        return [.. set];
    }

    private static string[] BuildCanonicalLockTierDirs()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            @"c:\program files\locktier\",
            @"c:\program files (x86)\locktier\",
            @"c:\programdata\locktier\",
            @"\usr\local\bin\",
            @"\usr\bin\",
            @"\opt\locktier\",
            @"\applications\locktier.app\",
        };

        var pf = TryGetSpecialFolder(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(pf))
        {
            set.Add(pf + @"locktier\");
        }

        var pf86 = TryGetSpecialFolder(Environment.SpecialFolder.ProgramFilesX86);
        if (!string.IsNullOrWhiteSpace(pf86))
        {
            set.Add(pf86 + @"locktier\");
        }

        var pd = TryGetSpecialFolder(Environment.SpecialFolder.CommonApplicationData);
        if (!string.IsNullOrWhiteSpace(pd))
        {
            set.Add(pd + @"locktier\");
        }

        return [.. set];
    }

    private readonly record struct WindowEntry(
        DateTimeOffset TimestampUtc,
        ReconCategory Category,
        string NormalizedTarget,
        string RawTarget);

    private readonly record struct CooldownKey(int Pid, string NormalizedPath);

    private sealed class PidWindowState(int pid, string processName, string processPath, string normalizedPath)
    {
        public int Pid { get; } = pid;
        public string ProcessName { get; set; } = processName;
        public string ProcessPath { get; set; } = processPath;
        public string NormalizedPath { get; set; } = normalizedPath;
        public List<WindowEntry> Entries { get; } = new(32);
    }
}
