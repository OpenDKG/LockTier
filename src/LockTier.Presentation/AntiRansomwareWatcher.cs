// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading.Channels;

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
    private const int GenericExtensionBurstThreshold = 3;
    private const int EntropyProbeBytes = 4096;
    private const int MinEntropyFileBytes = 64;
    private const double HighEntropyThreshold = 7.6;
    private const double EntropyJumpFloor = 7.6;
    private const double MaxPlaintextBaselineEntropy = 6.0;
    private const double MinEntropyJumpDelta = 1.5;
    private const int MaxEntropyBaselineEntries = 4096;
    private const int ChangedDebounceMs = 300;
    private const int MaxChangedDebounceEntries = 4096;
    private const uint WindowsCloudPlaceholderFlags = 0x00440000u; // FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
    private static readonly TimeSpan BurstWindow = TimeSpan.FromSeconds(3);

    private static readonly HashSet<string> GenericBurstOnlyExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".enc", ".crypt", ".encrypted", ".play",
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

    private static readonly Regex RansomNoteContentKeywordRegex = new(
        @"(?i)(?:\b(?:ransom|bitcoin|btc|monero|tor|decrypt|private\s+key|encrypted)\b|recover\s+your\s+files|\.onion\b)",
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
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly ConcurrentQueue<DateTimeOffset> _renameTimestamps = new();
    private readonly ConcurrentQueue<DateTimeOffset> _genericExtTimestamps = new();
    private readonly ConcurrentQueue<(string Path, DateTimeOffset Timestamp)> _inPlaceModifyEvents = new();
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

    public AntiRansomwareWatcher(Action<RansomwareAlert> onAlert, IEnumerable<string>? watchedPaths = null)
    {
        _onAlert = onAlert ?? throw new ArgumentNullException(nameof(onAlert));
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

    private static bool IsUnmistakableRansomNoteFileName(string fullPath)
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

    private static bool IsLikelyBenignRecoveryDoc(string fullPath)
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
                return false;
            }

            if (info.Length == 0)
            {
                return true;
            }

            using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(fs);
            var content = reader.ReadToEnd();
            return !RansomNoteContentKeywordRegex.IsMatch(content);
        }
        catch
        {
            return false;
        }
    }

    private static readonly HashSet<string> AmbiguousDevExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".inc", ".play", ".fog", ".stop", ".vice", ".royal", ".cactus", ".enc", ".locked",
    };

    private bool IsLikelyBenignPlaintextDevFile(string fullPath, string ext)
    {
        if (!AmbiguousDevExtensions.Contains(ext))
        {
            return false;
        }

        // Only suppress when it's a single-file create or atomic editor rename of an ambiguous
        // extension without an active rename burst, and the file either doesn't exist yet or
        // starts with non-binary plaintext (0-byte or UTF-8/ASCII text without NUL bytes).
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

            Span<byte> probe = stackalloc byte[(int)Math.Min(info.Length, 256)];
            using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var read = fs.Read(probe);
            for (var i = 0; i < read; i++)
            {
                if (probe[i] == 0)
                {
                    return false; // binary/encrypted content -> still alert
                }
            }

            return true;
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

        if (IsKnownRansomwareExtension(fullPath))
        {
            var ext = Path.GetExtension(fullPath).ToLowerInvariant();
            if (GenericBurstOnlyExtensions.Contains(ext))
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
            else if (!IsLikelyBenignPlaintextDevFile(fullPath, ext))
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
        // that keep the same benign extension (e.g. .jpg -> .jpg, .ts -> .ts).
        if (isRename &&
            !IsBenignDevOrTempRename(fullPath) &&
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
        var isTempSource = HasBenignTempExtension(oldFullPath) ||
                           oldFileName.StartsWith("~$", StringComparison.Ordinal) ||
                           oldFileName.StartsWith(".~", StringComparison.Ordinal);
        if (!isTempSource)
        {
            return false;
        }

        // e.g. report.pdf.crdownload -> report.pdf, doc.docx.tmp -> doc.docx, .notes.txt.swp -> notes.txt
        var oldWithoutExt = Path.GetFileNameWithoutExtension(oldFileName).TrimStart('.');
        var newWithoutExt = Path.GetFileNameWithoutExtension(newFileName);
        return string.Equals(oldWithoutExt, newFileName, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(oldWithoutExt, newWithoutExt, StringComparison.OrdinalIgnoreCase) ||
               oldFileName.StartsWith(newFileName + ".", StringComparison.OrdinalIgnoreCase) ||
               oldFileName.TrimStart('.').StartsWith(newFileName + ".", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsBenignNonEncryptingRename(string? oldFullPath, string newFullPath)
    {
        if (string.IsNullOrWhiteSpace(oldFullPath) || IsKnownRansomwareExtension(newFullPath))
        {
            return false;
        }

        var oldExt = Path.GetExtension(oldFullPath);
        var newExt = Path.GetExtension(newFullPath);

        // Same extension preserved (e.g. photo1.jpg -> vacation_01.jpg, foo.ts -> bar.ts) is not ransomware encryption.
        if (!string.IsNullOrEmpty(newExt) && string.Equals(oldExt, newExt, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Renaming to another well-known benign document/media/code extension (e.g. .js -> .ts, .jpeg -> .jpg).
        if (!string.IsNullOrEmpty(newExt) && BenignKnownFileExtensions.Contains(newExt))
        {
            return true;
        }

        return false;
    }

    private static bool IsBenignDevOrTempRename(string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath)) return false;
        var fileName = Path.GetFileName(fullPath);
        if (fileName.StartsWith("~$", StringComparison.Ordinal) ||
            fileName.StartsWith(".~", StringComparison.Ordinal))
        {
            return true;
        }

        if (HasBenignTempExtension(fullPath))
        {
            return true;
        }

        foreach (var seg in BenignBuildOrVcsSegments)
        {
            if (fullPath.Contains(seg, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static readonly HashSet<string> NaturallyCompressedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".ico", ".avif", ".tiff", ".tif",
        ".cr2", ".cr3", ".nef", ".arw", ".dng", ".psd", ".blend",
        ".mp4", ".mkv", ".mov", ".avi", ".webm", ".mp3", ".flac", ".ogg", ".m4a",
        ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".zst",
        ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp",
        ".woff", ".woff2", ".wasm", ".nupkg", ".jar", ".apk",
        ".exe", ".dll", ".so", ".db", ".sqlite", ".sqlite3", ".onnx", ".safetensors", ".gguf",
    };

    public RansomwareAlert? EvaluateFileChanged(string fullPath, DateTimeOffset? nowUtc = null)
    {
        if (string.IsNullOrWhiteSpace(fullPath) || IsBenignDevOrTempRename(fullPath))
        {
            return null;
        }

        if (!TrySampleFileEntropy(fullPath, out var entropy, out var headerBytes, out var headerLen))
        {
            return null;
        }

        var hasBaseline = _fileEntropyBaseline.TryGetValue(fullPath, out var previousEntropy);
        if (_fileEntropyBaseline.Count >= MaxEntropyBaselineEntries && !hasBaseline)
        {
            _fileEntropyBaseline.Clear();
        }

        var isNaturallyCompressed = IsNaturallyCompressedWithValidHeader(fullPath, headerBytes.AsSpan(0, headerLen));

        // Require an existing low-entropy baseline (< 6.0) jumping to high entropy (>= 7.6)
        // and apply !isNaturallyCompressed in both branches so freshly created high-entropy files
        // (e.g. downloads, archives, camera RAWs, ML weights) never trigger in-place encryption alerts.
        var isHighEntropyJump = hasBaseline
            ? !isNaturallyCompressed &&
              previousEntropy < MaxPlaintextBaselineEntropy &&
              entropy >= EntropyJumpFloor &&
              (entropy - previousEntropy) >= MinEntropyJumpDelta
            : !isNaturallyCompressed && false;

        _fileEntropyBaseline[fullPath] = entropy;

        if (!isHighEntropyJump)
        {
            return null;
        }

        var now = nowUtc ?? DateTimeOffset.UtcNow;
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
        var distinctCount = RecordBurstAndCountDistinct(_deleteEvents, fullPath, now);
        if (distinctCount >= InPlaceBurstThreshold)
        {
            return new RansomwareAlert(
                "ioc:behavior:ransomware-mass-delete-burst",
                $"Rapid mass-deletion burst ({distinctCount} distinct files deleted in <= 3s) near {Path.GetFileName(fullPath)}",
                fullPath,
                "Ransomware Burst Guard");
        }

        return null;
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

    private static bool ShouldSkipUnsafeOrCloudPlaceholderFile(string fullPath)
    {
        try
        {
            var attrs = File.GetAttributes(fullPath);
            const FileAttributes SkipAttributes =
                FileAttributes.ReparsePoint |
                FileAttributes.Offline |
                FileAttributes.Device |
                FileAttributes.Directory;
            if ((attrs & SkipAttributes) != 0)
            {
                return true;
            }

            if (OperatingSystem.IsWindows() && (((uint)attrs & WindowsCloudPlaceholderFlags) != 0))
            {
                return true;
            }

            return false;
        }
        catch
        {
            return true;
        }
    }

    private static bool TrySampleFileEntropy(string fullPath, out double entropy, out byte[] header, out int headerLen)
    {
        entropy = 0;
        header = Array.Empty<byte>();
        headerLen = 0;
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
            using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var read = fs.Read(buffer, 0, toRead);
            if (read < MinEntropyFileBytes)
            {
                return false;
            }

            Span<int> counts = stackalloc int[256];
            for (var i = 0; i < read; i++)
            {
                counts[buffer[i]]++;
            }

            double h = 0;
            double len = read;
            for (var i = 0; i < 256; i++)
            {
                if (counts[i] == 0) continue;
                var p = counts[i] / len;
                h -= p * Math.Log2(p);
            }

            entropy = h;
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

        // Verify common magic signatures so encrypted .pdf/.docx/.jpg/.png/.zip are still caught.
        return ext.ToLowerInvariant() switch
        {
            ".pdf" => header[0] == (byte)'%' && header[1] == (byte)'P' && header[2] == (byte)'D' && header[3] == (byte)'F',
            ".zip" or ".docx" or ".xlsx" or ".pptx" or ".odt" or ".ods" or ".odp" or ".nupkg" or ".jar" or ".apk"
                => header[0] == 0x50 && header[1] == 0x4B && (header[2] == 0x03 || header[2] == 0x05 || header[2] == 0x07),
            ".png" => header[0] == 0x89 && header[1] == 0x50 && header[2] == 0x4E && header[3] == 0x47,
            ".jpg" or ".jpeg" => header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF,
            ".gif" => header[0] == (byte)'G' && header[1] == (byte)'I' && header[2] == (byte)'F',
            ".gz" or ".tgz" => header[0] == 0x1F && header[1] == 0x8B,
            ".7z" => header[0] == 0x37 && header[1] == 0x7A && header[2] == 0xBC && header[3] == 0xAF,
            ".rar" => header[0] == (byte)'R' && header[1] == (byte)'a' && header[2] == (byte)'r' && header[3] == (byte)'!',
            _ => true,
        };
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

    private static IEnumerable<string> ResolveDefaultProtectedPaths()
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
            if (string.IsNullOrWhiteSpace(normalized))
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
        _changedWorkerCts.Dispose();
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
