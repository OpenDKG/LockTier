// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading.Channels;
using LockTier.Contracts;
using LockTier.Core.RuntimeGuards;

namespace LockTier.Presentation;

public sealed record RansomwareAlert(
    string Indicator,
    string Detail,
    string FilePath,
    string Reason);

/// <summary>
/// Lightweight cross-platform Anti-Ransomware behavioral watcher for user document folders.
/// Detects:
/// 1. Known ransomware file extensions (.lockbit, .akira, .blackcat, .alphv, .royal, .play, .rhysida, .clop, etc.).
/// 2. Ransom note drops (README_FOR_DECRYPT.txt, HOW_TO_DECRYPT.txt, RESTORE_FILES.txt, etc.).
/// 3. High-velocity mass-rename / mass-encryption bursts (&gt;= 8 renames in &lt;= 3 seconds).
/// Zero kernel driver required; low CPU footprint.
/// </summary>
public sealed class AntiRansomwareWatcher : IDisposable
{
    private const int BurstRenameThreshold = 8;
    private const int InPlaceBurstThreshold = 12;
    private const int MassDeleteUncorrelatedThreshold = 60;
    private const int GenericExtensionBurstThreshold = 3;
    private const double CorrelatedWriteEntropyFloor = 7.5;
    private const int EntropyProbeBytes = 4096;
    private const int MinEntropyFileBytes = 64;
    private const double HighEntropyThreshold = 7.6;
    private const double UnbaselinedHighEntropyThreshold = 7.75;
    private const double EntropyJumpFloor = 7.6;
    private const double MaxPlaintextBaselineEntropy = 6.0;
    private const double MaxBenignDevFileEntropy = 6.2;
    private const double MinEntropyJumpDelta = 1.5;
    private const int MaxEntropyBaselineEntries = 4096;
    private const int ChangedDebounceMs = 300;
    private const int MaxChangedDebounceEntries = 4096;
    private const int MaxAlertCooldownEntries = 2048;
    private const uint WindowsCloudPlaceholderFlags = 0x00440000u; // FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
    private static readonly TimeSpan BurstWindow = TimeSpan.FromSeconds(3);

    private static readonly HashSet<string> GenericBurstOnlyExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".enc", ".crypt", ".encrypted", ".play", ".hive",
        ".inc", ".fog", ".locked", ".stop", ".vice", ".royal", ".lynx", ".cactus",
    };

    private static readonly string[] UnmistakableRansomNoteMarkers =
    [
        "readme_for_decrypt",
        "readme_decrypt",
        "readme-decrypt",
        "how_to_decrypt",
        "how_to_recover_your_files",
        "decrypt_instructions",
        "lockbit_readme",
        "akira_readme",
        "your_files_are_encrypted",
    ];

    private static readonly Regex RansomNoteExtortionPaymentRegex = new(
        @"(?i)(?:\b(?:ransom|ransomware|extortion|pay\s+(?:us|the\s+ransom|within)|bitcoin|btc|monero|xmr|tor\s+browser|decryptor|decryption\s+(?:key|tool|software)|leak\s+site|data\s+will\s+be\s+(?:leaked|published))\b|\.onion\b)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex RansomNoteDecryptCueRegex = new(
        @"(?i)(?:\b(?:decrypt|decryption|private\s+key|encrypted)\b|(?:recover|restore)\s+your\s+files|all\s+your\s+files)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(200));

    private static readonly ConcurrentDictionary<string, byte> RansomwareExtensions = CreateDefaultExtensions();

    private static readonly ConcurrentDictionary<string, byte> RansomNoteMarkers = CreateDefaultNoteMarkers();

    private static ConcurrentDictionary<string, byte> CreateDefaultExtensions()
    {
        var map = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        // Ambiguous short extensions (.inc, .play, .fog, .stop, .vice) are checked with plaintext/source-code
        // filtering in EvaluateFileEvents so PHP header.inc or media files without a burst never false-positive.
        string[] defaults =
        [
            ".lockbit", ".akira", ".alphv", ".blackcat", ".blackbasta", ".basta",
            ".royal", ".play", ".rhysida", ".clop", ".medusa", ".bianlian",
            ".qilin", ".hunters", ".inc", ".dragonforce", ".fog", ".lynx",
            ".ransom", ".locked", ".crypted", ".crypt", ".encrypted", ".enc",
            ".wannacry", ".wncry", ".wnry", ".ryuk", ".conti", ".hive",
            ".maze", ".revil", ".sodinokibi", ".cerber", ".locky", ".zepto",
            ".dharma", ".phobos", ".stop", ".djvu", ".makop", ".mallox",
            ".8base", ".cactus", ".trigona", ".vice", ".nokoyawa", ".karakurt",
        ];
        foreach (var ext in defaults) map[ext] = 0;
        return map;
    }

    private static ConcurrentDictionary<string, byte> CreateDefaultNoteMarkers()
    {
        var map = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        string[] defaults =
        [
            "readme_for_decrypt",
            "readme_decrypt",
            "readme-decrypt",
            "how_to_decrypt",
            "decrypt_instructions",
            "restore_files",
            "restore-my-files",
            "how_to_recover",
            "recovery_instructions",
            "lockbit_readme",
            "akira_readme",
            "your_files_are_encrypted",
        ];
        foreach (var marker in defaults) map[marker] = 0;
        return map;
    }

    public static void RegisterDynamicExtensions(IEnumerable<string> extensions)
    {
        if (extensions is null) return;
        foreach (var raw in extensions)
        {
            var ext = raw?.Trim().ToLowerInvariant();
            if (!string.IsNullOrWhiteSpace(ext) && ext.StartsWith('.') && ext.Length is >= 3 and <= 24)
            {
                RansomwareExtensions[ext] = 0;
            }
        }
    }

    public static void RegisterDynamicNoteMarkers(IEnumerable<string> markers)
    {
        if (markers is null) return;
        foreach (var raw in markers)
        {
            var marker = raw?.Trim().ToLowerInvariant();
            if (!string.IsNullOrWhiteSpace(marker) && marker.Length is >= 6 and <= 64)
            {
                RansomNoteMarkers[marker] = 0;
            }
        }
    }

    private readonly Action<RansomwareAlert> _onAlert;
    private readonly uint? _expectedUserUid;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly ConcurrentQueue<DateTimeOffset> _renameTimestamps = new();
    private readonly ConcurrentQueue<DateTimeOffset> _genericExtTimestamps = new();
    private readonly ConcurrentQueue<(string Path, DateTimeOffset Timestamp)> _inPlaceModifyEvents = new();
    private readonly ConcurrentQueue<(string Path, DateTimeOffset Timestamp)> _recentCreateOrModifyEvents = new();
    private readonly ConcurrentQueue<(string Path, DateTimeOffset Timestamp)> _deleteEvents = new();
    private readonly ConcurrentDictionary<string, double> _fileEntropyBaseline = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _alertCooldown = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, long> _lastChangedTicks = new(StringComparer.OrdinalIgnoreCase);
    private readonly Channel<string> _changedChannel = Channel.CreateBounded<string>(new BoundedChannelOptions(512)
    {
        FullMode = BoundedChannelFullMode.DropOldest,
        SingleReader = true,
        SingleWriter = false,
    });
    private readonly CancellationTokenSource _changedWorkerCts = new();
    private readonly Task? _changedWorkerTask;
    private bool _disposed;

    public AntiRansomwareWatcher(
        Action<RansomwareAlert> onAlert,
        IEnumerable<string>? watchedPaths = null,
        uint? expectedUserUid = null)
    {
        _onAlert = onAlert ?? throw new ArgumentNullException(nameof(onAlert));
        _expectedUserUid = expectedUserUid;
        var isDefaultRoots = watchedPaths is null;
        var roots = NormalizeAndDeduplicateRoots(
            watchedPaths ?? ResolveDefaultProtectedPaths(),
            excludeHomeRoot: isDefaultRoots || !OperatingSystem.IsWindows());

        WatchedPaths = roots;
        foreach (var root in roots)
        {
            try
            {
                var watcher = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = true,
                    InternalBufferSize = 65536,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.CreationTime | NotifyFilters.LastWrite | NotifyFilters.Size,
                    EnableRaisingEvents = true,
                };
                watcher.Created += OnCreated;
                watcher.Renamed += OnRenamed;
                watcher.Changed += OnChanged;
                watcher.Deleted += OnDeleted;
                watcher.Error += OnWatcherError;
                _watchers.Add(watcher);
            }
            catch
            {
                // Fail gracefully on restricted paths.
            }
        }

        if (_watchers.Count > 0)
        {
            _changedWorkerTask = Task.Run(() => ProcessChangedQueueAsync(_changedWorkerCts.Token));
        }
    }

    public IReadOnlyList<string> WatchedPaths { get; }

    public bool IsWatching => _watchers.Count > 0;

    public static bool IsKnownRansomwareExtension(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return false;
        }

        var ext = Path.GetExtension(filePath);
        return !string.IsNullOrEmpty(ext) && RansomwareExtensions.ContainsKey(ext);
    }

    public static bool IsRansomNoteFileName(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return false;
        }

        var fullName = Path.GetFileName(filePath).ToLowerInvariant();
        var name = Path.GetFileNameWithoutExtension(filePath).ToLowerInvariant();
        if (string.IsNullOrEmpty(name))
        {
            return false;
        }

        foreach (var marker in RansomNoteMarkers.Keys)
        {
            if (name.Contains(marker, StringComparison.Ordinal) || fullName.Contains(marker, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public RansomwareAlert? EvaluateFileEvent(string fullPath, bool isRename, DateTimeOffset? nowUtc = null, string? oldFullPath = null)
    {
        var all = EvaluateFileEvents(fullPath, isRename, nowUtc, oldFullPath);
        return all.Count > 0 ? all[0] : null;
    }

    internal static bool IsUnmistakableRansomNoteFileName(string fullPath)
    {
        var fullName = Path.GetFileName(fullPath).ToLowerInvariant();
        var name = Path.GetFileNameWithoutExtension(fullPath).ToLowerInvariant();
        foreach (var marker in UnmistakableRansomNoteMarkers)
        {
            if (name.Contains(marker, StringComparison.Ordinal) || fullName.Contains(marker, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private string? FindWatchedRootForPath(string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath) || WatchedPaths.Count == 0)
        {
            return null;
        }

        try
        {
            var normalized = Path.GetFullPath(fullPath);
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            foreach (var root in WatchedPaths)
            {
                if (string.IsNullOrWhiteSpace(root))
                {
                    continue;
                }

                var trimmedRoot = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                var prefix = trimmedRoot + Path.DirectorySeparatorChar;
                if (normalized.StartsWith(prefix, comparison))
                {
                    return trimmedRoot;
                }
            }
        }
        catch
        {
        }

        return null;
    }

    private bool IsLikelyBenignRecoveryDoc(string fullPath)
    {
        if (IsUnmistakableRansomNoteFileName(fullPath))
        {
            return false;
        }

        var ext = Path.GetExtension(fullPath);
        if (!string.Equals(ext, ".md", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(ext, ".txt", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        try
        {
            if (!File.Exists(fullPath) || ShouldSkipUnsafeOrCloudPlaceholderFile(fullPath))
            {
                return false;
            }

            var info = new FileInfo(fullPath);
            if (info.Length > 65_536)
            {
                return true;
            }

            if (info.Length == 0)
            {
                return true;
            }

            using var fs = RuntimeGuardFileSafety.TryOpenSafeReadStream(
                fullPath,
                maxBytes: 65_536,
                allowEmpty: false,
                expectedRootDir: FindWatchedRootForPath(fullPath),
                expectedUserUid: _expectedUserUid);
            if (fs is null)
            {
                return false;
            }

            using var reader = new StreamReader(fs, detectEncodingFromByteOrderMarks: true);
            var content = reader.ReadToEnd();
            var indicators = 0;
            if (RansomNoteExtortionPaymentRegex.IsMatch(content)) indicators++;
            if (RansomNoteDecryptCueRegex.IsMatch(content)) indicators++;
            return indicators < 2;
        }
        catch
        {
            return false;
        }
    }

    private static readonly HashSet<string> AmbiguousDevExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".inc", ".play", ".fog", ".stop", ".vice", ".enc", ".locked",
    };

    private void PruneRenameTimestamps(DateTimeOffset now)
    {
        while (_renameTimestamps.TryPeek(out var oldest) && now - oldest > BurstWindow)
        {
            _renameTimestamps.TryDequeue(out _);
        }
    }

    private bool IsValidDjvuDocument(string fullPath)
    {
        try
        {
            if (!File.Exists(fullPath) || ShouldSkipUnsafeOrCloudPlaceholderFile(fullPath))
            {
                return false;
            }

            Span<byte> magic = stackalloc byte[8];
            using var fs = RuntimeGuardFileSafety.TryOpenSafeReadStream(
                fullPath,
                maxBytes: long.MaxValue,
                allowEmpty: false,
                expectedRootDir: FindWatchedRootForPath(fullPath),
                expectedUserUid: _expectedUserUid);
            if (fs is null)
            {
                return false;
            }

            var read = fs.Read(magic);
            return read == 8 &&
                   magic[0] == (byte)'A' && magic[1] == (byte)'T' && magic[2] == (byte)'&' && magic[3] == (byte)'T' &&
                   magic[4] == (byte)'F' && magic[5] == (byte)'O' && magic[6] == (byte)'R' && magic[7] == (byte)'M';
        }
        catch
        {
            return false;
        }
    }

    private bool IsLikelyBenignPlaintextDevFile(string fullPath, string ext, DateTimeOffset now)
    {
        if (!AmbiguousDevExtensions.Contains(ext))
        {
            return false;
        }

        // Only suppress when it's a single-file create or atomic editor rename of an ambiguous
        // extension without an active rename burst, and up to 4 KB of the file is valid
        // printable UTF-8/UTF-16 text with Shannon entropy < 6.2.
        PruneRenameTimestamps(now);
        if (_renameTimestamps.Count >= 3)
        {
            return false;
        }

        try
        {
            if (!File.Exists(fullPath))
            {
                return true;
            }

            if (ShouldSkipUnsafeOrCloudPlaceholderFile(fullPath))
            {
                return true;
            }

            var info = new FileInfo(fullPath);
            if (info.Length == 0)
            {
                return true;
            }

            var toRead = (int)Math.Min(info.Length, EntropyProbeBytes);
            var probe = new byte[toRead];
            using var fs = RuntimeGuardFileSafety.TryOpenSafeReadStream(
                fullPath,
                maxBytes: long.MaxValue,
                allowEmpty: false,
                expectedRootDir: FindWatchedRootForPath(fullPath),
                expectedUserUid: _expectedUserUid);
            if (fs is null)
            {
                return true;
            }

            var read = fs.Read(probe, 0, toRead);
            if (read == 0)
            {
                return true;
            }

            var span = probe.AsSpan(0, read);
            if (!IsValidPrintableUtf8OrUtf16(span, isTruncatedProbe: info.Length > read))
            {
                return false;
            }

            var entropy = ComputeShannonEntropy(span);
            return entropy < MaxBenignDevFileEntropy;
        }
        catch
        {
            return false;
        }
    }

    public IReadOnlyList<RansomwareAlert> EvaluateFileEvents(string fullPath, bool isRename, DateTimeOffset? nowUtc = null, string? oldFullPath = null)
    {
        if (string.IsNullOrWhiteSpace(fullPath))
        {
            return Array.Empty<RansomwareAlert>();
        }

        var alerts = new List<RansomwareAlert>(2);
        var now = nowUtc ?? DateTimeOffset.UtcNow;
        PruneRenameTimestamps(now);

        var isAppendedExt = isRename && IsAppendedExtensionRename(oldFullPath, fullPath);
        if (isAppendedExt && !IsBenignBuildOrVcsPath(fullPath))
        {
            RecordBurstAndCountDistinct(_recentCreateOrModifyEvents, fullPath, now);
        }
        else if (!isRename && !IsBenignDevOrTempRename(fullPath))
        {
            if (IsKnownRansomwareExtension(fullPath) ||
                (TrySampleFileEntropy(fullPath, out var createEntropy, out var createHeader, out var createHeaderLen, out _, FindWatchedRootForPath(fullPath), _expectedUserUid) &&
                 createEntropy >= CorrelatedWriteEntropyFloor &&
                 !IsNaturallyCompressedWithValidHeader(fullPath, createHeader.AsSpan(0, createHeaderLen))))
            {
                RecordBurstAndCountDistinct(_recentCreateOrModifyEvents, fullPath, now);
            }
        }

        if (IsKnownRansomwareExtension(fullPath))
        {
            var ext = Path.GetExtension(fullPath).ToLowerInvariant();
            if (string.Equals(ext, ".djvu", StringComparison.OrdinalIgnoreCase) &&
                _renameTimestamps.Count < GenericExtensionBurstThreshold &&
                IsValidDjvuDocument(fullPath))
            {
                // Legitimate DjVu document with valid AT&TFORM magic header and no active rename burst.
            }
            else if (GenericBurstOnlyExtensions.Contains(ext))
            {
                _genericExtTimestamps.Enqueue(now);
                while (_genericExtTimestamps.TryPeek(out var oldestGeneric) && now - oldestGeneric > BurstWindow)
                {
                    _genericExtTimestamps.TryDequeue(out _);
                }

                if (_genericExtTimestamps.Count >= GenericExtensionBurstThreshold || _renameTimestamps.Count >= GenericExtensionBurstThreshold)
                {
                    alerts.Add(new RansomwareAlert(
                        $"ioc:behavior:ransomware-ext:{ext.TrimStart('.')}",
                        $"Known ransomware extension '{ext}' burst ({_genericExtTimestamps.Count} files in <= 3s) detected on {Path.GetFileName(fullPath)}",
                        fullPath,
                        "Ransomware Extension Guard"));
                }
            }
            else if (!IsLikelyBenignPlaintextDevFile(fullPath, ext, now))
            {
                alerts.Add(new RansomwareAlert(
                    $"ioc:behavior:ransomware-ext:{ext.TrimStart('.')}",
                    $"Known ransomware extension '{ext}' detected on {Path.GetFileName(fullPath)}",
                    fullPath,
                    "Ransomware Extension Guard"));
            }
        }
        else if (IsRansomNoteFileName(fullPath) && !IsLikelyBenignRecoveryDoc(fullPath))
        {
            alerts.Add(new RansomwareAlert(
                $"ioc:behavior:ransomware-note:{Path.GetFileName(fullPath).ToLowerInvariant()}",
                $"Suspected ransomware ransom note dropped: {Path.GetFileName(fullPath)}",
                fullPath,
                "Ransomware Note Guard"));
        }

        // Always track rename velocity independently of extension/note matches so mass-renaming
        // files to .locked/.wncry also triggers the mass-rename burst detector.
        // Skip benign developer build/VCS directories, atomic temp-to-target renames, and renames
        // that keep the same benign extension (e.g. .jpg -> .jpg, .ts -> .ts), EXCEPT never exempt
        // appended-extension renames (e.g. report.docx -> report.docx.txt/.zip/.tmp/.bak).
        if (isRename &&
            !IsBenignBuildOrVcsPath(fullPath) &&
            (isAppendedExt || !IsBenignDevOrTempRename(fullPath)) &&
            !IsAtomicTempToTargetRename(oldFullPath, fullPath) &&
            !IsBenignNonEncryptingRename(oldFullPath, fullPath))
        {
            _renameTimestamps.Enqueue(now);
            while (_renameTimestamps.TryPeek(out var oldest) && now - oldest > BurstWindow)
            {
                _renameTimestamps.TryDequeue(out _);
            }

            if (_renameTimestamps.Count >= BurstRenameThreshold)
            {
                alerts.Add(new RansomwareAlert(
                    "ioc:behavior:ransomware-mass-rename-burst",
                    $"Rapid mass-rename burst ({_renameTimestamps.Count} files in <= 3s) near {Path.GetFileName(fullPath)}",
                    fullPath,
                    "Ransomware Burst Guard"));
            }
        }

        return alerts;
    }

    private static readonly string[] BenignBuildOrVcsSegments =
    [
        @"\.git\", "/.git/", @"\node_modules\", "/node_modules/",
        @"\obj\", "/obj/", @"\bin\", "/bin/", @"\.vs\", "/.vs/",
        @"\target\", "/target/", @"\__pycache__\", "/__pycache__/", @"\.cache\", "/.cache/",
        @"\.venv\", "/.venv/", @"\venv\", "/venv/", @"\dist\", "/dist/", @"\build\", "/build/",
        @"\.next\", "/.next/", @"\.nuxt\", "/.nuxt/", @"\.cargo\", "/.cargo/",
        @"\.gradle\", "/.gradle/", @"\.idea\", "/.idea/", @"\.terraform\", "/.terraform/",
        @"\vendor\", "/vendor/",
        @"\.pnpm-store\", "/.pnpm-store/", @"\.vscode\", "/.vscode/",
        @"\.pytest_cache\", "/.pytest_cache/", @"\.turbo\", "/.turbo/",
        @"\.yarn\", "/.yarn/", @"\.nuget\", "/.nuget/", @"\out\", "/out/",
        @"\Monero\wallets\", "/Monero/wallets/",
        @"\artifacts\", "/artifacts/", @"\test-ledger\", "/test-ledger/",
        @"\chainstate\", "/chainstate/", @"\blocks\", "/blocks/",
        @"\.obsidian\", "/.obsidian/", @"\.trash\", "/.trash/",
        @"\.svelte-kit\", "/.svelte-kit/", @"\.vite\", "/.vite/",
        @"\.parcel-cache\", "/.parcel-cache/", @"\.angular\", "/.angular/",
        @"\.expo\", "/.expo/", @"\.dart_tool\", "/.dart_tool/",
        @"\.pub-cache\", "/.pub-cache/", @"\.build\", "/.build/",
        @"\_build\", "/_build/", @"\zig-cache\", "/zig-cache/",
        @"\zig-out\", "/zig-out/", @"\Pods\", "/Pods/",
        @"\DerivedData\", "/DerivedData/", @"\.mypy_cache\", "/.mypy_cache/",
        @"\.ruff_cache\", "/.ruff_cache/", @"\coverage\", "/coverage/",
    ];

    private static readonly HashSet<string> BenignTempExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".tmp", ".temp", ".crdownload", ".part", ".download", ".partial", ".bak", ".swp",
        ".!qb", ".!ut", ".bc!", ".aria2", ".fdmdownload", ".lrcat.lock", ".lrcat-wal", ".lrcat-shm",
    };

    private static bool HasBenignTempExtension(string path)
    {
        var ext = Path.GetExtension(path);
        return (!string.IsNullOrEmpty(ext) && BenignTempExtensions.Contains(ext)) ||
               path.EndsWith(".lrcat.lock", StringComparison.OrdinalIgnoreCase);
    }

    private static readonly HashSet<string> BenignKnownFileExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".txt", ".md", ".csv", ".json", ".xml", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".log",
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".odp", ".rtf",
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".svg", ".ico", ".heic", ".tiff", ".tif",
        ".mp4", ".mkv", ".mov", ".avi", ".webm", ".mp3", ".wav", ".flac", ".ogg", ".m4a",
        ".html", ".htm", ".css", ".scss", ".less", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
        ".cs", ".fs", ".vb", ".py", ".rs", ".go", ".java", ".kt", ".swift", ".c", ".cpp", ".cc", ".h", ".hpp",
        ".rb", ".php", ".pl", ".lua", ".sql", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
        ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
    };

    private static bool IsAtomicTempToTargetRename(string? oldFullPath, string newFullPath)
    {
        if (string.IsNullOrWhiteSpace(oldFullPath) || string.IsNullOrWhiteSpace(newFullPath))
        {
            return false;
        }

        if (IsKnownRansomwareExtension(newFullPath))
        {
            return false;
        }

        var oldFileName = Path.GetFileName(oldFullPath);
        var newFileName = Path.GetFileName(newFullPath);

        // macOS iCloud Drive hydration/eviction renames (.report.pdf.icloud <-> report.pdf)
        if (IsIcloudHydrationRename(oldFileName, newFileName))
        {
            return true;
        }

        // Syncthing atomic temp renames: ~syncthing~report.pdf.tmp -> report.pdf or .syncthing.report.pdf.tmp -> report.pdf
        if (IsSyncthingTempName(oldFileName, newFileName))
        {
            return true;
        }

        // Qt QSaveFile (report.pdf.XXXXXX -> report.pdf) and rsync (.report.pdf.XXXXXX -> report.pdf)
        if (IsQtOrRsyncTempName(oldFileName, newFileName))
        {
            return true;
        }

        var isTempSource = HasBenignTempExtension(oldFullPath) ||
                           oldFileName.StartsWith("~$", StringComparison.Ordinal) ||
                           oldFileName.StartsWith(".~", StringComparison.Ordinal);
        if (!isTempSource)
        {
            return false;
        }

        // e.g. report.pdf.crdownload -> report.pdf, report.pdf.part -> report.pdf,
        // doc.docx.tmp -> doc.docx, .notes.txt.swp -> notes.txt
        var oldWithoutExt = Path.GetFileNameWithoutExtension(oldFileName).TrimStart('.');
        var newWithoutExt = Path.GetFileNameWithoutExtension(newFileName);
        return string.Equals(oldWithoutExt, newFileName, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(oldWithoutExt, newWithoutExt, StringComparison.OrdinalIgnoreCase) ||
               oldFileName.StartsWith(newFileName + ".", StringComparison.OrdinalIgnoreCase) ||
               oldFileName.TrimStart('.').StartsWith(newFileName + ".", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsIcloudHydrationRename(string oldFileName, string newFileName)
    {
        if (oldFileName.StartsWith('.') &&
            oldFileName.EndsWith(".icloud", StringComparison.OrdinalIgnoreCase) &&
            oldFileName.Length > 8)
        {
            var target = oldFileName[1..^7];
            if (string.Equals(target, newFileName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (newFileName.StartsWith('.') &&
            newFileName.EndsWith(".icloud", StringComparison.OrdinalIgnoreCase) &&
            newFileName.Length > 8)
        {
            var source = newFileName[1..^7];
            if (string.Equals(source, oldFileName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsSyncthingTempName(string oldFileName, string newFileName)
    {
        string? stripped = null;
        if (oldFileName.StartsWith("~syncthing~", StringComparison.OrdinalIgnoreCase))
        {
            stripped = oldFileName["~syncthing~".Length..];
        }
        else if (oldFileName.StartsWith(".syncthing.", StringComparison.OrdinalIgnoreCase))
        {
            stripped = oldFileName[".syncthing.".Length..];
        }

        if (stripped is null || !stripped.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var target = stripped[..^4];
        return string.Equals(target, newFileName, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsQtOrRsyncTempName(string oldFileName, string newFileName)
    {
        var candidate = oldFileName.StartsWith('.') && !newFileName.StartsWith('.')
            ? oldFileName[1..]
            : oldFileName;
        if (!candidate.StartsWith(newFileName + ".", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var suffix = candidate[(newFileName.Length + 1)..];
        if (suffix.Length is < 6 or > 16)
        {
            return false;
        }

        foreach (var ch in suffix)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('_' or '-'))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsAppendedExtensionRename(string? oldFullPath, string newFullPath)
    {
        if (string.IsNullOrWhiteSpace(oldFullPath) || string.IsNullOrWhiteSpace(newFullPath))
        {
            return false;
        }

        var oldFileName = Path.GetFileName(oldFullPath);
        var newFileName = Path.GetFileName(newFullPath);
        var oldExt = Path.GetExtension(oldFileName);
        if (string.IsNullOrEmpty(oldExt))
        {
            return false;
        }

        // e.g. report.docx -> report.docx.txt / report.docx.zip / report.docx.tmp / report.docx.bak
        return newFileName.StartsWith(oldFileName + ".", StringComparison.OrdinalIgnoreCase) &&
               newFileName.Length > oldFileName.Length + 1;
    }

    private static bool IsBenignNonEncryptingRename(string? oldFullPath, string newFullPath)
    {
        if (string.IsNullOrWhiteSpace(oldFullPath) || IsKnownRansomwareExtension(newFullPath))
        {
            return false;
        }

        // Never exempt appended extensions (report.docx -> report.docx.txt/.zip/.tmp/.bak).
        if (IsAppendedExtensionRename(oldFullPath, newFullPath))
        {
            return false;
        }

        var oldExt = Path.GetExtension(oldFullPath);
        var newExt = Path.GetExtension(newFullPath);

        var isSameExt = !string.IsNullOrEmpty(newExt) && string.Equals(oldExt, newExt, StringComparison.OrdinalIgnoreCase);
        var isKnownBenignExt = !string.IsNullOrEmpty(newExt) && BenignKnownFileExtensions.Contains(newExt);
        if (!isSameExt && !isKnownBenignExt)
        {
            return false;
        }

        // Sample entropy/magic on existing files during same-ext/benign-ext renames so ransomware
        // that encrypts in-place and renames with the same extension (e.g. a.docx -> b.docx) is caught.
        if (TrySampleFileEntropy(newFullPath, out var entropy, out var header, out var headerLen, out var isValidText))
        {
            var isCompressedExt = NaturallyCompressedExtensions.Contains(newExt);
            if (isCompressedExt)
            {
                if (!IsNaturallyCompressedWithValidHeader(newFullPath, header.AsSpan(0, headerLen)) &&
                    entropy >= HighEntropyThreshold)
                {
                    return false;
                }
            }
            else if (entropy >= HighEntropyThreshold && !isValidText)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsBenignBuildOrVcsPath(string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath)) return false;
        foreach (var seg in BenignBuildOrVcsSegments)
        {
            if (fullPath.Contains(seg, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsBenignDevOrTempRename(string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath)) return false;
        var fileName = Path.GetFileName(fullPath);
        if (fileName.StartsWith("~$", StringComparison.Ordinal) ||
            fileName.StartsWith(".~", StringComparison.Ordinal) ||
            fileName.StartsWith("~syncthing~", StringComparison.OrdinalIgnoreCase) ||
            fileName.StartsWith(".syncthing.", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (HasBenignTempExtension(fullPath))
        {
            return true;
        }

        return IsBenignBuildOrVcsPath(fullPath);
    }

    private static readonly HashSet<string> PlaintextExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".log", ".rtf",
        ".html", ".htm", ".css", ".scss", ".less", ".svg", ".tex",
        ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
        ".cs", ".fs", ".vb", ".py", ".rs", ".go", ".java", ".kt", ".swift", ".c", ".cpp", ".cc", ".h", ".hpp",
        ".rb", ".php", ".pl", ".lua", ".sql", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
    };

    private static readonly HashSet<string> NaturallyCompressedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".ico", ".avif", ".tiff", ".tif",
        ".cr2", ".cr3", ".nef", ".arw", ".dng", ".psd", ".blend",
        ".mp4", ".mkv", ".mov", ".avi", ".webm", ".mp3", ".flac", ".ogg", ".m4a",
        ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".zst",
        ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp",
        ".epub", ".cbz", ".cbr", ".pages", ".numbers", ".key",
        ".kdbx", ".hc", ".dmg", ".iso", ".parquet", ".whl", ".vsix",
        ".opus", ".aac", ".mxf", ".glb", ".xcf", ".kra", ".lz4", ".br",
        ".woff", ".woff2", ".wasm", ".nupkg", ".jar", ".apk",
        ".exe", ".dll", ".so", ".db", ".sqlite", ".sqlite3", ".onnx", ".safetensors", ".gguf",
    };

    public RansomwareAlert? EvaluateFileChanged(string fullPath, DateTimeOffset? nowUtc = null)
    {
        if (string.IsNullOrWhiteSpace(fullPath) || IsBenignDevOrTempRename(fullPath))
        {
            return null;
        }

        if (!TrySampleFileEntropy(fullPath, out var entropy, out var headerBytes, out var headerLen, out var isValidText, FindWatchedRootForPath(fullPath), _expectedUserUid))
        {
            return null;
        }

        var now = nowUtc ?? DateTimeOffset.UtcNow;
        var hasBaseline = _fileEntropyBaseline.TryGetValue(fullPath, out var previousEntropy);
        if (_fileEntropyBaseline.Count >= MaxEntropyBaselineEntries && !hasBaseline)
        {
            _fileEntropyBaseline.Clear();
        }

        var ext = Path.GetExtension(fullPath);
        var isCompressedExt = !string.IsNullOrEmpty(ext) && NaturallyCompressedExtensions.Contains(ext);
        var isPlaintextExt = !string.IsNullOrEmpty(ext) && PlaintextExtensions.Contains(ext);
        var isNaturallyCompressed = IsNaturallyCompressedWithValidHeader(fullPath, headerBytes.AsSpan(0, headerLen));

        // Baselined files: require low-entropy baseline (< 6.0) jumping to high entropy (>= 7.6).
        // Unbaselined files: detect plaintext extensions with entropy >= 7.75 + non-UTF8/UTF16 text,
        // OR compressed extensions with broken magic header + entropy >= 7.75.
        var isHighEntropyJump = hasBaseline
            ? !isNaturallyCompressed &&
              previousEntropy < MaxPlaintextBaselineEntropy &&
              entropy >= EntropyJumpFloor &&
              (entropy - previousEntropy) >= MinEntropyJumpDelta
            : (isPlaintextExt && entropy >= UnbaselinedHighEntropyThreshold && !isValidText) ||
              (isCompressedExt && !isNaturallyCompressed && entropy >= UnbaselinedHighEntropyThreshold);

        _fileEntropyBaseline[fullPath] = entropy;

        if (!isHighEntropyJump)
        {
            if (entropy >= CorrelatedWriteEntropyFloor && !isNaturallyCompressed)
            {
                RecordBurstAndCountDistinct(_recentCreateOrModifyEvents, fullPath, now);
            }

            return null;
        }

        var distinctCount = RecordBurstAndCountDistinct(_inPlaceModifyEvents, fullPath, now);
        if (distinctCount >= InPlaceBurstThreshold)
        {
            return new RansomwareAlert(
                "ioc:behavior:ransomware-inplace-encrypt-burst",
                $"Rapid in-place encryption burst ({distinctCount} distinct high-entropy files modified in <= 3s) near {Path.GetFileName(fullPath)}",
                fullPath,
                "Ransomware Burst Guard");
        }

        return null;
    }

    public RansomwareAlert? EvaluateFileDeleted(string fullPath, DateTimeOffset? nowUtc = null)
    {
        if (string.IsNullOrWhiteSpace(fullPath) || IsBenignDevOrTempRename(fullPath))
        {
            return null;
        }

        _fileEntropyBaseline.TryRemove(fullPath, out _);

        var now = nowUtc ?? DateTimeOffset.UtcNow;
        var (distinctCount, distinctDirs) = RecordBurstAndCountDistinctWithDirs(_deleteEvents, fullPath, now);

        var hasCorrelatedActivity = HasRecentCorrelatedActivity(now);
        var shouldAlert =
            (distinctCount >= InPlaceBurstThreshold && hasCorrelatedActivity) ||
            (distinctCount >= MassDeleteUncorrelatedThreshold && distinctDirs >= 2);

        if (shouldAlert)
        {
            return new RansomwareAlert(
                "ioc:behavior:ransomware-mass-delete-burst",
                $"Rapid mass-deletion burst ({distinctCount} distinct files across {distinctDirs} folder(s) deleted in <= 3s) near {Path.GetFileName(fullPath)}",
                fullPath,
                "Ransomware Burst Guard");
        }

        return null;
    }

    private bool HasRecentCorrelatedActivity(DateTimeOffset now)
    {
        foreach (var entry in _inPlaceModifyEvents)
        {
            if (now - entry.Timestamp <= BurstWindow)
            {
                return true;
            }
        }

        foreach (var ts in _renameTimestamps)
        {
            if (now - ts <= BurstWindow)
            {
                return true;
            }
        }

        var recentWrites = 0;
        foreach (var entry in _recentCreateOrModifyEvents)
        {
            if (now - entry.Timestamp <= BurstWindow)
            {
                recentWrites++;
                if (recentWrites >= 3)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private (int DistinctFiles, int DistinctDirs) RecordBurstAndCountDistinctWithDirs(
        ConcurrentQueue<(string Path, DateTimeOffset Timestamp)> queue,
        string fullPath,
        DateTimeOffset now)
    {
        queue.Enqueue((fullPath, now));
        while (queue.TryPeek(out var oldest) && now - oldest.Timestamp > BurstWindow)
        {
            queue.TryDequeue(out _);
        }

        var distinct = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in queue)
        {
            if (now - entry.Timestamp <= BurstWindow)
            {
                distinct.Add(entry.Path);
                var topLevelDir = GetTopLevelSubdirectoryKey(entry.Path);
                if (!string.IsNullOrEmpty(topLevelDir))
                {
                    dirs.Add(topLevelDir);
                }
            }
        }

        return (distinct.Count, Math.Max(1, dirs.Count));
    }

    private string? GetTopLevelSubdirectoryKey(string fullPath)
    {
        var normalizedPath = fullPath.Replace('\\', '/');
        foreach (var root in WatchedPaths)
        {
            if (string.IsNullOrWhiteSpace(root))
            {
                continue;
            }

            var normalizedRoot = root.Replace('\\', '/').TrimEnd('/');
            var prefix = normalizedRoot + "/";
            if (normalizedPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                var remainder = normalizedPath[prefix.Length..];
                var firstSep = remainder.IndexOf('/');
                return firstSep > 0
                    ? prefix + remainder[..firstSep]
                    : normalizedRoot;
            }
        }

        var lastSep = fullPath.LastIndexOfAny(['\\', '/']);
        return lastSep > 0 ? fullPath[..lastSep] : Path.GetDirectoryName(fullPath);
    }

    private static int RecordBurstAndCountDistinct(
        ConcurrentQueue<(string Path, DateTimeOffset Timestamp)> queue,
        string fullPath,
        DateTimeOffset now)
    {
        queue.Enqueue((fullPath, now));
        while (queue.TryPeek(out var oldest) && now - oldest.Timestamp > BurstWindow)
        {
            queue.TryDequeue(out _);
        }

        var distinct = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in queue)
        {
            if (now - entry.Timestamp <= BurstWindow)
            {
                distinct.Add(entry.Path);
            }
        }

        return distinct.Count;
    }

    private static bool ShouldSkipUnsafeOrCloudPlaceholderFile(string fullPath) =>
        RuntimeGuardFileSafety.IsUnsafeOrCloudPlaceholderPath(fullPath);

    internal static bool TrySampleFileEntropyForContainment(string fullPath, out double entropy)
    {
        return TrySampleFileEntropy(fullPath, out entropy, out _, out _, out _);
    }

    internal static bool TrySampleFileEntropyForContainment(
        string fullPath,
        out double entropy,
        out bool isNaturallyCompressedWithValidHeader)
    {
        isNaturallyCompressedWithValidHeader = false;
        if (!TrySampleFileEntropy(fullPath, out entropy, out var header, out var headerLen, out _))
        {
            return false;
        }

        isNaturallyCompressedWithValidHeader = IsNaturallyCompressedWithValidHeader(fullPath, header.AsSpan(0, headerLen));
        return true;
    }

    private static double ComputeShannonEntropy(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length == 0)
        {
            return 0;
        }

        Span<int> counts = stackalloc int[256];
        for (var i = 0; i < buffer.Length; i++)
        {
            counts[buffer[i]]++;
        }

        double h = 0;
        double len = buffer.Length;
        for (var i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            var p = counts[i] / len;
            h -= p * Math.Log2(p);
        }

        return h;
    }

    private static bool IsValidPrintableUtf8OrUtf16(ReadOnlySpan<byte> data, bool isTruncatedProbe)
    {
        if (data.Length == 0)
        {
            return true;
        }

        // UTF-16 LE BOM (FF FE) or UTF-16 BE BOM (FE FF)
        if (data.Length >= 2 && ((data[0] == 0xFF && data[1] == 0xFE) || (data[0] == 0xFE && data[1] == 0xFF)))
        {
            var bigEndian = data[0] == 0xFE;
            var body = data[2..];
            var evenLen = body.Length & ~1;
            if (evenLen == 0)
            {
                return true;
            }

            try
            {
                var enc = new System.Text.UnicodeEncoding(bigEndian, byteOrderMark: false, throwOnInvalidBytes: true);
                var text = enc.GetString(body[..evenLen]);
                return IsPrintableText(text);
            }
            catch
            {
                return false;
            }
        }

        // Strip UTF-8 BOM if present
        var utf8Body = data;
        if (utf8Body.Length >= 3 && utf8Body[0] == 0xEF && utf8Body[1] == 0xBB && utf8Body[2] == 0xBF)
        {
            utf8Body = utf8Body[3..];
        }

        // Trim up to 3 trailing incomplete UTF-8 sequence bytes when the probe cut mid-character.
        if (isTruncatedProbe && utf8Body.Length > 3)
        {
            var trim = 0;
            while (trim < 3 && utf8Body.Length - trim > 0 && (utf8Body[utf8Body.Length - 1 - trim] & 0xC0) == 0x80)
            {
                trim++;
            }

            if (utf8Body.Length - trim > 0 && (utf8Body[utf8Body.Length - 1 - trim] & 0xC0) == 0xC0)
            {
                trim++;
            }

            if (trim > 0 && trim <= 3 && trim < utf8Body.Length)
            {
                utf8Body = utf8Body[..^trim];
            }
        }

        try
        {
            var enc = new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
            var text = enc.GetString(utf8Body);
            return IsPrintableText(text);
        }
        catch
        {
            return false;
        }
    }

    private static bool IsPrintableText(string text)
    {
        foreach (var ch in text)
        {
            if (ch == '\0')
            {
                return false;
            }

            if (char.IsControl(ch) && ch is not ('\r' or '\n' or '\t' or '\f' or '\v'))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TrySampleFileEntropy(
        string fullPath,
        out double entropy,
        out byte[] header,
        out int headerLen,
        out bool isValidText,
        string? expectedRootDir = null,
        uint? expectedUserUid = null)
    {
        entropy = 0;
        header = Array.Empty<byte>();
        headerLen = 0;
        isValidText = false;
        try
        {
            if (!File.Exists(fullPath) || ShouldSkipUnsafeOrCloudPlaceholderFile(fullPath))
            {
                return false;
            }

            var info = new FileInfo(fullPath);
            if (info.Length < MinEntropyFileBytes)
            {
                return false;
            }

            var toRead = (int)Math.Min(info.Length, EntropyProbeBytes);
            var buffer = new byte[toRead];
            using var fs = RuntimeGuardFileSafety.TryOpenSafeReadStream(
                fullPath,
                maxBytes: long.MaxValue,
                allowEmpty: false,
                expectedRootDir: expectedRootDir,
                expectedUserUid: expectedUserUid);
            if (fs is null)
            {
                return false;
            }

            var read = fs.Read(buffer, 0, toRead);
            if (read < MinEntropyFileBytes)
            {
                return false;
            }

            var span = buffer.AsSpan(0, read);
            entropy = ComputeShannonEntropy(span);
            isValidText = IsValidPrintableUtf8OrUtf16(span, isTruncatedProbe: info.Length > read);
            headerLen = Math.Min(read, 16);
            header = new byte[headerLen];
            Buffer.BlockCopy(buffer, 0, header, 0, headerLen);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsNaturallyCompressedWithValidHeader(string fullPath, ReadOnlySpan<byte> header)
    {
        var ext = Path.GetExtension(fullPath);
        if (string.IsNullOrEmpty(ext) || !NaturallyCompressedExtensions.Contains(ext))
        {
            return false;
        }

        if (header.Length < 4)
        {
            return false;
        }

        // Verify magic signatures fail-closed so encrypted files masquerading under compressed extensions are still caught.
        return ext.ToLowerInvariant() switch
        {
            ".pdf" => header.Length >= 5 &&
                header[0] == (byte)'%' && header[1] == (byte)'P' && header[2] == (byte)'D' && header[3] == (byte)'F' && header[4] == (byte)'-',
            ".docx" or ".xlsx" or ".pptx"
                => (header[0] == 0x50 && header[1] == 0x4B && (header[2] == 0x03 || header[2] == 0x05 || header[2] == 0x07)) ||
                   (header.Length >= 8 &&
                    header[0] == 0xD0 && header[1] == 0xCF && header[2] == 0x11 && header[3] == 0xE0 &&
                    header[4] == 0xA1 && header[5] == 0xB1 && header[6] == 0x1A && header[7] == 0xE1),
            ".zip" or ".odt" or ".ods" or ".odp" or ".nupkg" or ".jar" or ".apk" or ".epub" or ".cbz" or ".pages" or ".numbers" or ".key" or ".whl" or ".vsix" or ".kra"
                => header[0] == 0x50 && header[1] == 0x4B && (header[2] == 0x03 || header[2] == 0x05 || header[2] == 0x07),
            ".cbr" => (header[0] == (byte)'R' && header[1] == (byte)'a' && header[2] == (byte)'r' && header[3] == (byte)'!') ||
                      (header[0] == 0x50 && header[1] == 0x4B && (header[2] == 0x03 || header[2] == 0x05 || header[2] == 0x07)),
            ".kdbx" => header[0] == 0x03 && header[1] == 0xD9 && header[2] == 0xA2 && header[3] == 0x9A,
            ".parquet" => header[0] == (byte)'P' && header[1] == (byte)'A' && header[2] == (byte)'R' && header[3] == (byte)'1',
            ".glb" => header[0] == (byte)'g' && header[1] == (byte)'l' && header[2] == (byte)'T' && header[3] == (byte)'F',
            ".lz4" => header[0] == 0x04 && header[1] == 0x22 && header[2] == 0x4D && header[3] == 0x18,
            ".xcf" => header.Length >= 9 &&
                header[0] == (byte)'g' && header[1] == (byte)'i' && header[2] == (byte)'m' && header[3] == (byte)'p' &&
                header[4] == (byte)' ' && header[5] == (byte)'x' && header[6] == (byte)'c' && header[7] == (byte)'f' &&
                header[8] == (byte)' ',
            ".png" => header[0] == 0x89 && header[1] == 0x50 && header[2] == 0x4E && header[3] == 0x47,
            ".jpg" or ".jpeg" => header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF,
            ".gif" => header[0] == (byte)'G' && header[1] == (byte)'I' && header[2] == (byte)'F',
            ".webp" => header.Length >= 12 &&
                header[0] == (byte)'R' && header[1] == (byte)'I' && header[2] == (byte)'F' && header[3] == (byte)'F' &&
                header[8] == (byte)'W' && header[9] == (byte)'E' && header[10] == (byte)'B' && header[11] == (byte)'P',
            ".ico" => header[0] == 0x00 && header[1] == 0x00 && (header[2] == 0x01 || header[2] == 0x02) && header[3] == 0x00,
            ".tiff" or ".tif" or ".cr2" or ".nef" or ".arw" or ".dng"
                => (header[0] == 0x49 && header[1] == 0x49 && (header[2] == 0x2A || header[2] == 0x2B) && header[3] == 0x00) ||
                   (header[0] == 0x4D && header[1] == 0x4D && header[2] == 0x00 && (header[3] == 0x2A || header[3] == 0x2B)),
            ".avi" => header.Length >= 12 &&
                header[0] == (byte)'R' && header[1] == (byte)'I' && header[2] == (byte)'F' && header[3] == (byte)'F' &&
                header[8] == (byte)'A' && header[9] == (byte)'V' && header[10] == (byte)'I' && header[11] == (byte)' ',
            ".gz" or ".tgz" => header[0] == 0x1F && header[1] == 0x8B,
            ".bz2" => header[0] == (byte)'B' && header[1] == (byte)'Z' && header[2] == (byte)'h',
            ".xz" => header.Length >= 6 &&
                header[0] == 0xFD && header[1] == 0x37 && header[2] == 0x7A &&
                header[3] == 0x58 && header[4] == 0x5A && header[5] == 0x00,
            ".zst" => header[0] == 0x28 && header[1] == 0xB5 && header[2] == 0x2F && header[3] == 0xFD,
            ".7z" => header[0] == 0x37 && header[1] == 0x7A && header[2] == 0xBC && header[3] == 0xAF,
            ".rar" => header[0] == (byte)'R' && header[1] == (byte)'a' && header[2] == (byte)'r' && header[3] == (byte)'!',
            ".mp4" or ".mov" or ".m4a" or ".heic" or ".avif" or ".cr3" => header.Length >= 8 &&
                ((header[4] == (byte)'f' && header[5] == (byte)'t' && header[6] == (byte)'y' && header[7] == (byte)'p') ||
                 (header[4] == (byte)'m' && header[5] == (byte)'o' && header[6] == (byte)'o' && header[7] == (byte)'v') ||
                 (header[4] == (byte)'m' && header[5] == (byte)'d' && header[6] == (byte)'a' && header[7] == (byte)'t') ||
                 (header[4] == (byte)'f' && header[5] == (byte)'r' && header[6] == (byte)'e' && header[7] == (byte)'e')),
            ".mkv" or ".webm" => header[0] == 0x1A && header[1] == 0x45 && header[2] == 0xDF && header[3] == 0xA3,
            ".mp3" => (header[0] == (byte)'I' && header[1] == (byte)'D' && header[2] == (byte)'3') ||
                      (header[0] == 0xFF && (header[1] & 0xE0) == 0xE0),
            ".flac" => header[0] == (byte)'f' && header[1] == (byte)'L' && header[2] == (byte)'a' && header[3] == (byte)'C',
            ".ogg" or ".opus" => header[0] == (byte)'O' && header[1] == (byte)'g' && header[2] == (byte)'g' && header[3] == (byte)'S',
            ".aac" => (header[0] == 0xFF && (header[1] & 0xF6) == 0xF0) ||
                      (header[0] == (byte)'A' && header[1] == (byte)'D' && header[2] == (byte)'I' && header[3] == (byte)'F'),
            ".mxf" => header[0] == 0x06 && header[1] == 0x0E && header[2] == 0x2B && header[3] == 0x34,
            ".sqlite" or ".sqlite3" or ".db" => header.Length >= 15 &&
                header[0] == (byte)'S' && header[1] == (byte)'Q' && header[2] == (byte)'L' && header[3] == (byte)'i' &&
                header[4] == (byte)'t' && header[5] == (byte)'e' && header[6] == (byte)' ' && header[7] == (byte)'f' &&
                header[8] == (byte)'o' && header[9] == (byte)'r' && header[10] == (byte)'m' && header[11] == (byte)'a' &&
                header[12] == (byte)'t' && header[13] == (byte)' ' && header[14] == (byte)'3',
            ".psd" => header[0] == (byte)'8' && header[1] == (byte)'B' && header[2] == (byte)'P' && header[3] == (byte)'S',
            ".blend" => (header.Length >= 7 &&
                         header[0] == (byte)'B' && header[1] == (byte)'L' && header[2] == (byte)'E' &&
                         header[3] == (byte)'N' && header[4] == (byte)'D' && header[5] == (byte)'E' && header[6] == (byte)'R') ||
                        (header[0] == 0x1F && header[1] == 0x8B) ||
                        (header[0] == 0x28 && header[1] == 0xB5 && header[2] == 0x2F && header[3] == 0xFD),
            ".woff" => header[0] == (byte)'w' && header[1] == (byte)'O' && header[2] == (byte)'F' && header[3] == (byte)'F',
            ".woff2" => header[0] == (byte)'w' && header[1] == (byte)'O' && header[2] == (byte)'F' && header[3] == (byte)'2',
            ".wasm" => header[0] == 0x00 && header[1] == 0x61 && header[2] == 0x73 && header[3] == 0x6D,
            ".exe" or ".dll" => header[0] == (byte)'M' && header[1] == (byte)'Z',
            ".so" => header[0] == 0x7F && header[1] == 0x45 && header[2] == 0x4C && header[3] == 0x46,
            ".gguf" => header[0] == (byte)'G' && header[1] == (byte)'G' && header[2] == (byte)'U' && header[3] == (byte)'F',
            ".safetensors" => header.Length >= 9 &&
                header[8] == (byte)'{' &&
                IsValidSafetensorsHeaderLength(header),
            ".onnx" => header[0] == 0x08 && header[1] is >= 0x01 and <= 0x20,
            _ => false,
        };
    }

    private static bool IsValidSafetensorsHeaderLength(ReadOnlySpan<byte> header)
    {
        var headerLen = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(header[..8]);
        return headerLen is > 0 and <= 100_000_000UL;
    }

    private void OnCreated(object sender, FileSystemEventArgs e)
    {
        if (_disposed) return;
        foreach (var alert in EvaluateFileEvents(e.FullPath, isRename: false))
        {
            DispatchIfAlert(alert);
        }
    }

    private void OnRenamed(object sender, RenamedEventArgs e)
    {
        if (_disposed) return;
        foreach (var alert in EvaluateFileEvents(e.FullPath, isRename: true, oldFullPath: e.OldFullPath))
        {
            DispatchIfAlert(alert);
        }
    }

    private void OnChanged(object sender, FileSystemEventArgs e)
    {
        if (_disposed || string.IsNullOrWhiteSpace(e.FullPath)) return;
        var nowTicks = Environment.TickCount64;
        if (_lastChangedTicks.Count >= MaxChangedDebounceEntries)
        {
            _lastChangedTicks.Clear();
        }

        if (_lastChangedTicks.TryGetValue(e.FullPath, out var lastTicks) && (nowTicks - lastTicks) < ChangedDebounceMs)
        {
            return;
        }

        _lastChangedTicks[e.FullPath] = nowTicks;
        _changedChannel.Writer.TryWrite(e.FullPath);
    }

    private async Task ProcessChangedQueueAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var path in _changedChannel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                if (_disposed) break;
                try
                {
                    DispatchIfAlert(EvaluateFileChanged(path));
                }
                catch
                {
                    // Never crash background sampling worker.
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void OnDeleted(object sender, FileSystemEventArgs e)
    {
        if (_disposed) return;
        DispatchIfAlert(EvaluateFileDeleted(e.FullPath));
    }

    private void OnWatcherError(object sender, ErrorEventArgs e)
    {
        if (_disposed || sender is not FileSystemWatcher watcher) return;
        try
        {
            watcher.EnableRaisingEvents = false;
            watcher.EnableRaisingEvents = true;
        }
        catch
        {
            // Keep watcher resilient across buffer overflows or transient drive errors.
        }
    }

    private void DispatchIfAlert(RansomwareAlert? alert)
    {
        if (alert is null) return;
        var now = DateTimeOffset.UtcNow;
        if (_alertCooldown.TryGetValue(alert.Indicator, out var until) && until > now)
        {
            return;
        }

        if (_alertCooldown.Count >= MaxAlertCooldownEntries)
        {
            foreach (var kv in _alertCooldown)
            {
                if (kv.Value <= now)
                {
                    _alertCooldown.TryRemove(kv.Key, out _);
                }
            }

            if (_alertCooldown.Count >= MaxAlertCooldownEntries)
            {
                _alertCooldown.Clear();
            }
        }

        _alertCooldown[alert.Indicator] = now.AddSeconds(15);
        try
        {
            _onAlert(alert);
        }
        catch
        {
            // Never crash watcher thread.
        }
    }

    public static IEnumerable<string> ResolveDefaultProtectedPaths()
    {
        if (OperatingSystem.IsWindows())
        {
            var docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            if (!string.IsNullOrWhiteSpace(docs)) yield return docs;
            var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            if (!string.IsNullOrWhiteSpace(desktop)) yield return desktop;
            yield break;
        }

        var home = NormalizeRootPath(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        var xdgDocs = ResolveUnixUserDir("XDG_DOCUMENTS_DIR", home, "Documents");
        if (!string.IsNullOrWhiteSpace(xdgDocs) && !IsSamePath(xdgDocs, home))
        {
            yield return xdgDocs;
        }

        var xdgDesktop = ResolveUnixUserDir("XDG_DESKTOP_DIR", home, "Desktop");
        if (!string.IsNullOrWhiteSpace(xdgDesktop) && !IsSamePath(xdgDesktop, home))
        {
            yield return xdgDesktop;
        }
    }

    private static string? ResolveUnixUserDir(string xdgKey, string? home, string fallbackSubdir)
    {
        var envVal = Environment.GetEnvironmentVariable(xdgKey)?.Trim();
        if (!string.IsNullOrWhiteSpace(envVal))
        {
            return ExpandHomePlaceholder(envVal, home);
        }

        if (!string.IsNullOrWhiteSpace(home))
        {
            var xdgConfig = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
            var configDir = !string.IsNullOrWhiteSpace(xdgConfig) ? xdgConfig : Path.Combine(home, ".config");
            var userDirsPath = Path.Combine(configDir, "user-dirs.dirs");
            try
            {
                if (File.Exists(userDirsPath))
                {
                    foreach (var rawLine in File.ReadLines(userDirsPath))
                    {
                        var line = rawLine.Trim();
                        if (line.Length == 0 || line.StartsWith('#')) continue;
                        var prefix = xdgKey + "=";
                        if (line.StartsWith(prefix, StringComparison.Ordinal))
                        {
                            var val = line[prefix.Length..].Trim().Trim('"');
                            var expanded = ExpandHomePlaceholder(val, home);
                            if (!string.IsNullOrWhiteSpace(expanded))
                            {
                                return expanded;
                            }
                        }
                    }
                }
            }
            catch
            {
                // Fall back to ~/Documents or ~/Desktop below.
            }

            return Path.Combine(home, fallbackSubdir);
        }

        return null;
    }

    private static string? ExpandHomePlaceholder(string value, string? home)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        if (!string.IsNullOrWhiteSpace(home))
        {
            if (value == "$HOME" || value == "~")
            {
                return home;
            }

            if (value.StartsWith("$HOME/", StringComparison.Ordinal))
            {
                return Path.Combine(home, value["$HOME/".Length..]);
            }

            if (value.StartsWith("~/", StringComparison.Ordinal))
            {
                return Path.Combine(home, value["~/".Length..]);
            }
        }

        return value;
    }

    private static string[] NormalizeAndDeduplicateRoots(IEnumerable<string> rawPaths, bool excludeHomeRoot)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var home = excludeHomeRoot
            ? NormalizeRootPath(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))
            : null;

        var candidates = new List<string>();
        foreach (var raw in rawPaths)
        {
            if (string.IsNullOrWhiteSpace(raw) || !Directory.Exists(raw))
            {
                continue;
            }

            var normalized = NormalizeRootPath(raw);
            if (string.IsNullOrWhiteSpace(normalized) || PathSafety.IsReparsePointInPath(normalized))
            {
                continue;
            }

            if (excludeHomeRoot && !string.IsNullOrWhiteSpace(home) && string.Equals(normalized, home, comparison))
            {
                continue;
            }

            candidates.Add(normalized);
        }

        candidates.Sort((a, b) => a.Length.CompareTo(b.Length));
        var deduped = new List<string>(candidates.Count);
        foreach (var candidate in candidates)
        {
            var isNested = false;
            foreach (var existing in deduped)
            {
                if (string.Equals(candidate, existing, comparison))
                {
                    isNested = true;
                    break;
                }

                var parentPrefix = existing.EndsWith(Path.DirectorySeparatorChar)
                    ? existing
                    : existing + Path.DirectorySeparatorChar;
                if (candidate.StartsWith(parentPrefix, comparison))
                {
                    isNested = true;
                    break;
                }
            }

            if (!isNested)
            {
                deduped.Add(candidate);
            }
        }

        return deduped.ToArray();
    }

    private static string? NormalizeRootPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        try
        {
            var full = Path.GetFullPath(path.Trim());
            var root = Path.GetPathRoot(full);
            if (!string.IsNullOrEmpty(root) && string.Equals(full, root, StringComparison.Ordinal))
            {
                return full;
            }

            return full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
        catch
        {
            return null;
        }
    }

    private static bool IsSamePath(string? a, string? b)
    {
        var na = NormalizeRootPath(a);
        var nb = NormalizeRootPath(b);
        if (string.IsNullOrWhiteSpace(na) || string.IsNullOrWhiteSpace(nb)) return false;
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return string.Equals(na, nb, comparison);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _changedChannel.Writer.TryComplete();
        try
        {
            _changedWorkerCts.Cancel();
        }
        catch
        {
        }
        try
        {
            _changedWorkerTask?.Wait(TimeSpan.FromMilliseconds(500));
        }
        catch
        {
        }
        try
        {
            _changedWorkerCts.Dispose();
        }
        catch
        {
        }
        foreach (var w in _watchers)
        {
            try
            {
                w.EnableRaisingEvents = false;
                w.Created -= OnCreated;
                w.Renamed -= OnRenamed;
                w.Changed -= OnChanged;
                w.Deleted -= OnDeleted;
                w.Error -= OnWatcherError;
                w.Dispose();
            }
            catch
            {
                // Ignore disposal exceptions.
            }
        }

        _watchers.Clear();
    }
}
