// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Neural;
using LockTier.Contracts.Threat;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Full Cloud Threat Shield Dashboard powered by LockTierGuard (Verified Bloom Sync +
/// Cloudflare Thin Relay + Local Threat Heuristics + Live Hit Feed).
/// </summary>
public sealed partial class ThreatShieldPageViewModel : PageViewModel, IDisposable
{
    private readonly LockTierGuardModeStore _modeStore;
    private readonly ThreatShieldAuditStore _auditStore;
    private readonly ClipboardShieldSettingsStore _clipboardSettingsStore;
    private readonly object _clipboardRestoreGate = new();
    private ClipboardShieldSettings _clipboardSettings;
    private string? _lastClearedClipboardText;
    private string? _lastClearedClipboardRuleId;
    private DateTimeOffset _lastClearedClipboardUtc = DateTimeOffset.MinValue;
    private string? _allowedOnceClipboardText;
    private DateTimeOffset _allowedOnceClipboardUntilUtc = DateTimeOffset.MinValue;

    internal ThreatShieldAuditStore AuditStore => _auditStore;

    public bool ClipboardShieldEnabled
    {
        get => _clipboardSettings.Enabled;
        set => UpdateClipboardSettings(_clipboardSettings with { Enabled = value });
    }

    public bool ClipboardClickFixEnabled
    {
        get => _clipboardSettings.ClickFixEnabled;
        set => UpdateClipboardSettings(_clipboardSettings with { ClickFixEnabled = value });
    }

    public bool ClipboardCryptoClipperEnabled
    {
        get => _clipboardSettings.CryptoClipperEnabled;
        set => UpdateClipboardSettings(_clipboardSettings with { CryptoClipperEnabled = value });
    }

    public bool ClipboardAutoClearOnThreat
    {
        get => _clipboardSettings.AutoClearOnThreat;
        set => UpdateClipboardSettings(_clipboardSettings with { AutoClearOnThreat = value });
    }

    public bool ClipboardStrictRemotePipeBlock
    {
        get => _clipboardSettings.StrictRemotePipeBlock;
        set => UpdateClipboardSettings(_clipboardSettings with { StrictRemotePipeBlock = value });
    }

    public bool ClipboardSecretAutoClearEnabled
    {
        get => _clipboardSettings.SecretAutoClearEnabled;
        set => UpdateClipboardSettings(_clipboardSettings with { SecretAutoClearEnabled = value });
    }

    public int ClipboardSecretClearSeconds
    {
        get => _clipboardSettings.SecretClearSeconds;
        set => UpdateClipboardSettings(_clipboardSettings with { SecretClearSeconds = value });
    }

    public bool HasRestorableClipboardPayload
    {
        get
        {
            lock (_clipboardRestoreGate)
            {
                return !string.IsNullOrEmpty(_lastClearedClipboardText) &&
                       DateTimeOffset.UtcNow - _lastClearedClipboardUtc <= TimeSpan.FromMinutes(5);
            }
        }
    }

    internal Action<string>? OnClipboardAlertSelected { get; set; }

    public event EventHandler? ClipboardRestoreStateChanged;

    private void UpdateClipboardSettings(ClipboardShieldSettings next)
    {
        if (next == _clipboardSettings)
        {
            return;
        }

        _clipboardSettings = next;
        _ = _clipboardSettingsStore.Save(next);
    }

    internal void RememberClearedClipboardPayload(string payload, string ruleId)
    {
        lock (_clipboardRestoreGate)
        {
            _lastClearedClipboardText = payload;
            _lastClearedClipboardRuleId = ruleId;
            _lastClearedClipboardUtc = DateTimeOffset.UtcNow;
        }

        ClipboardRestoreStateChanged?.Invoke(this, EventArgs.Empty);
    }

    internal string? ConsumeRestorableClipboardPayload(out string? ruleId)
    {
        string? restored;
        lock (_clipboardRestoreGate)
        {
            if (string.IsNullOrEmpty(_lastClearedClipboardText) ||
                DateTimeOffset.UtcNow - _lastClearedClipboardUtc > TimeSpan.FromMinutes(5))
            {
                _lastClearedClipboardText = null;
                _lastClearedClipboardRuleId = null;
                ruleId = null;
                return null;
            }

            restored = _lastClearedClipboardText;
            ruleId = _lastClearedClipboardRuleId;
            _allowedOnceClipboardText = restored;
            _allowedOnceClipboardUntilUtc = DateTimeOffset.UtcNow.AddSeconds(60);
            _lastClearedClipboardText = null;
            _lastClearedClipboardRuleId = null;
        }

        ClipboardRestoreStateChanged?.Invoke(this, EventArgs.Empty);
        return restored;
    }

    private bool IsTemporarilyAllowedClipboardPayload(string current)
    {
        lock (_clipboardRestoreGate)
        {
            if (string.IsNullOrEmpty(_allowedOnceClipboardText))
            {
                return false;
            }

            if (DateTimeOffset.UtcNow > _allowedOnceClipboardUntilUtc)
            {
                _allowedOnceClipboardText = null;
                _allowedOnceClipboardUntilUtc = DateTimeOffset.MinValue;
                return false;
            }

            if (!string.Equals(_allowedOnceClipboardText, current, StringComparison.Ordinal))
            {
                return false;
            }

            // Allow-Once is single-use: consume it on the first observed paste so the same
            // malicious payload cannot bypass auto-clear again later in the 60-second window.
            _allowedOnceClipboardText = null;
            _allowedOnceClipboardUntilUtc = DateTimeOffset.MinValue;
            return true;
        }
    }
    private readonly LocalQuarantineStore _quarantineStore;
    private readonly HttpClient _http;
    private readonly string _relayBaseUrl;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seenEndpoints = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _liveCommunityFlags = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _communityFlagCooldown = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _pushedFlagsSession = new(StringComparer.OrdinalIgnoreCase);
    private readonly IServiceRequestClient? _serviceClient;
    private readonly string? _downloadsPathOverride;
    private DownloadsThreatWatcher? _downloadsWatcher;
    private AntiRansomwareWatcher? _ransomwareWatcher;
    private readonly LocalMcpAgentGuard _mcpAgentGuard;
    private readonly LocalExtensionGuard _extensionGuard = new();
    private readonly PersistenceAndHostsGuard _persistenceAndHostsGuard;
    private readonly WormLateralMovementGuard _wormLateralMovementGuard = new();
    internal const int MaxSeenLanAttemptsEntries = 2048;

    private readonly ConcurrentDictionary<string, DateTimeOffset> _seenLanAttempts = new(StringComparer.OrdinalIgnoreCase);

    internal int PruneSeenLanAttempts(DateTimeOffset now)
    {
        var removed = 0;
        foreach (var entry in _seenLanAttempts)
        {
            if (entry.Value <= now && _seenLanAttempts.TryRemove(entry.Key, out _))
            {
                removed++;
            }
        }

        if (_seenLanAttempts.Count > MaxSeenLanAttemptsEntries)
        {
            var excess = _seenLanAttempts.Count - (MaxSeenLanAttemptsEntries / 2);
            foreach (var oldest in _seenLanAttempts.OrderBy(static kv => kv.Value).Take(excess))
            {
                if (_seenLanAttempts.TryRemove(oldest.Key, out _))
                {
                    removed++;
                }
            }
        }

        return removed;
    }
    private readonly ConcurrentDictionary<string, DateTimeOffset> _wormAlertCooldown = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, bool> _authenticodeCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly RuntimeShieldsCatalog _runtimeShields = new();
    private readonly object _localWatchersGate = new();
    private readonly object _ingestedEventsGate = new();
    private readonly HashSet<string> _ingestedRuntimeGuardEventKeys = new(StringComparer.Ordinal);
    private readonly Queue<string> _ingestedRuntimeGuardEventOrder = new();
    private readonly SemaphoreSlim _serviceRuntimeGuardsProbeGate = new(1, 1);
    private readonly SemaphoreSlim _serviceRuntimeGuardsPollGate = new(1, 1);
    private CancellationTokenSource? _localWatchersCts;
    private Task _runtimeGuardsInitTask = Task.CompletedTask;
    private Task _runtimeGuardsReconnectTask = Task.CompletedTask;
    private Guid _serviceRuntimeGuardsInstanceId;
    private long _lastRuntimeGuardSequence;
    private int _consecutiveRuntimeGuardPollFailures;
    private int _serviceRuntimeGuardsLoopStarted;
    private RuntimeGuardsStatusDto? _lastServiceRuntimeGuardsStatus;
    private volatile bool _isServiceRuntimeGuardsActive;
    private volatile bool _isServiceRuntimeGuardsAiOnly;
    private volatile bool _serviceDownloadsWatching;

    internal Task RuntimeGuardsInitializationTask => _runtimeGuardsInitTask;
    internal Task RuntimeGuardsReconnectTask => _runtimeGuardsReconnectTask;
    internal DownloadsThreatWatcher? DownloadsWatcherForTests => _downloadsWatcher;
    internal AntiRansomwareWatcher? RansomwareWatcherForTests => _ransomwareWatcher;

    /// <summary>
    /// Optional non-blocking observer wired by <see cref="ShellViewModel"/> to feed watched
    /// LOLBin / script command lines into Layer 13 Neural Guard (<c>process_spawn</c> surface).
    /// </summary>
    internal Action<string, int, string?, string>? NeuralProcessSpawnObserver { get; set; }
    private static readonly ConcurrentDictionary<int, byte> OwnHelperPids = new();
    private static readonly SemaphoreSlim CmdLineQueryGate = new(1, 1);
    private readonly TamperSentinel _tamperSentinel;
    private readonly Func<string, string?, string, Task<bool>>? _onBlockThreatEndpoint;
    private readonly Func<(bool BlackboxActive, bool DkgActive)>? _getEcosystemStatus;
    private readonly Func<int>? _getDetectedAgentCount;
    private readonly object _ecosystemHeaderGate = new();
    private readonly IUserInteraction? _ui;
    private readonly CancellationTokenSource _backgroundCts = new();
    private readonly ConcurrentDictionary<int, long> _inspectedPids = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _hashedOutboundPaths = new(StringComparer.OrdinalIgnoreCase);
    private volatile LockTierGuardBloomFilter? _bloom;

    internal LockTierGuardBloomFilter? CurrentBloom => _bloom;
    private readonly bool _enableBackgroundGuards;
    private int _mcpAuditRan;
    private volatile bool _disposed;
    private string _mode;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsGuardsTab))]
    [NotifyPropertyChangedFor(nameof(IsQuarantineTab))]
    [NotifyPropertyChangedFor(nameof(IsClipboardTab))]
    [NotifyPropertyChangedFor(nameof(IsThreatDbTab))]
    private int _activeSubTabIndex;

    public bool IsGuardsTab => ActiveSubTabIndex == 0;

    public bool IsQuarantineTab => ActiveSubTabIndex == 1;

    public bool IsClipboardTab => ActiveSubTabIndex == 2;

    public bool IsThreatDbTab => ActiveSubTabIndex == 3;

    [RelayCommand]
    private void SelectSubTab(object? indexParam)
    {
        if (indexParam is int idx)
        {
            ActiveSubTabIndex = Math.Clamp(idx, 0, 3);
        }
        else if (indexParam is string text && int.TryParse(text, CultureInfo.InvariantCulture, out var parsed))
        {
            ActiveSubTabIndex = Math.Clamp(parsed, 0, 3);
        }
    }

    [ObservableProperty]
    private string _statusBadge = "CHECKING";

    [ObservableProperty]
    private string _verificationBadge = "SYNCING";

    [ObservableProperty]
    private bool _isConnected;

    [ObservableProperty]
    private bool _isVerifiedSync;

    [ObservableProperty]
    private bool _isChecking = true;

    [ObservableProperty]
    private string _statusSummary = "Verifying LockTierGuard Thin Relay and Bloom index…";

    [ObservableProperty]
    private string _corpusDetail = "260k+ open-license indicators · ~314 KB local Bloom filter (~0.01 ms local check)";

    [ObservableProperty]
    private string _syncedIndicatorsText = "—";

    [ObservableProperty]
    private int _syncedIndicatorsCount;

    [ObservableProperty]
    private string _bloomFingerprintText = "Waiting for Bloom verification…";

    [ObservableProperty]
    private int _totalCheckedCount;

    [ObservableProperty]
    private int _blockedHitCount;

    [ObservableProperty]
    private int _auditedFlaggedCount;

    [ObservableProperty]
    private IReadOnlyDictionary<string, int>? _graphCategoryTotals;

    [ObservableProperty]
    private IReadOnlyList<AgentBlockBar> _hitCategoryBars = Array.Empty<AgentBlockBar>();

    [ObservableProperty]
    private string _hitSummaryText = "No Threat Shield hits recorded yet. Click Test Shield to verify end-to-end detection.";

    [ObservableProperty]
    private string _lookupInput = string.Empty;

    [ObservableProperty]
    private string _lookupResult = string.Empty;

    [ObservableProperty]
    private bool _hasLookupResult;

    [ObservableProperty]
    private string _quarantinePathInput = string.Empty;

    [ObservableProperty]
    private string _quarantineStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasQuarantineStatus;

    [ObservableProperty]
    private string _dlpFolderInput = string.Empty;

    [ObservableProperty]
    private string _dlpFolderResultText = string.Empty;

    [ObservableProperty]
    private bool _hasDlpFolderResult;

    [ObservableProperty]
    private string _dlpBreachInput = string.Empty;

    [ObservableProperty]
    private string _dlpBreachResultText = string.Empty;

    [ObservableProperty]
    private bool _hasDlpBreachResult;

    [ObservableProperty]
    private bool _isFullScanRunning;

    [ObservableProperty]
    private string _fullScanStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasFullScanStatus;

    [ObservableProperty]
    private string _activitySearchText = string.Empty;

    [ObservableProperty]
    private string _selectedActionFilter = "All";

    [ObservableProperty]
    private string _selectedCategoryFilter = "All";

    [ObservableProperty]
    private ThreatShieldHitRecord? _selectedHit;

    [ObservableProperty]
    private string _copyStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasCopyStatus;

    [ObservableProperty]
    private string _selectedHitVerifyText = string.Empty;

    [ObservableProperty]
    private bool _hasSelectedHitVerify;

    [ObservableProperty]
    private int _trustedIndicatorCount;

    public bool HasTrustedIndicators => TrustedIndicatorCount > 0;

    public string ResetTrustedLabel => $"Reset Trusted ({TrustedIndicatorCount})";

    partial void OnTrustedIndicatorCountChanged(int value)
    {
        OnPropertyChanged(nameof(HasTrustedIndicators));
        OnPropertyChanged(nameof(ResetTrustedLabel));
    }

    public IReadOnlyList<string> ActionFilterOptions { get; } = ["All", "Blocked", "Flagged", "Audited"];

    public IReadOnlyList<string> CategoryFilterOptions { get; } = ["All", "Malware", "Ransomware", "Phishing", "Spyware", "AI Supply Chain"];

    public ObservableCollection<ThreatShieldHitRecord> FilteredHits { get; } = new();

    public bool HasFilteredHits => FilteredHits.Count > 0;

    public bool HasNoFilteredHits => HasHits && FilteredHits.Count == 0;

    public string FilteredHitsCountText => HasHits
        ? $"Showing {FilteredHits.Count} of {LiveHits.Count} hit(s)"
        : "0 hits";

    public bool HasSelectedHit => SelectedHit is not null;

    public bool HasNoSelectedHit => SelectedHit is null;

    public bool SelectedHitHasFilePath => !string.IsNullOrWhiteSpace(SelectedHit?.FilePath);

    public bool SelectedHitCanVerifyRelay => CanVerifyInCloudRelay(SelectedHit);

    private static readonly string[] LocalOnlyIndicatorPrefixes =
    [
        "cmd.",
        "command.",
        "dlp:",
        "persistence:",
        "ext:",
        "skill:",
        "clipboard:",
        "clipboard.",
        "clipboard-test:",
        "ransomware:",
        "worm:",
        "local:",
        "neural:",
        "ioc:ransomware:",
        "ioc:local:",
    ];

    private static readonly HashSet<string> LocalFileExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".msi", ".scr",
        ".sh", ".py", ".txt", ".json", ".yml", ".yaml", ".env", ".log", ".quar",
        ".lnk", ".sys", ".drv", ".cpl", ".hta", ".jar", ".zip", ".rar", ".7z",
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".tmp",
    };

    public static bool CanVerifyInCloudRelay(ThreatShieldHitRecord? hit) =>
        hit is not null && IsRelayVerifiableIndicator(hit.Indicator);

    internal static bool IsClipboardShieldHit(ThreatShieldHitRecord hit) =>
        hit.Indicator.StartsWith("clipboard.", StringComparison.OrdinalIgnoreCase) ||
        hit.Indicator.StartsWith("clipboard:", StringComparison.OrdinalIgnoreCase) ||
        hit.Indicator.StartsWith("clipboard-test:", StringComparison.OrdinalIgnoreCase) ||
        hit.ProcessOrSource.Contains("Clipboard Shield", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(hit.Category, "Clickfix", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(hit.Category, "Clickfix pipe", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(hit.Category, "Crypto clipper", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(hit.Category, "Crypto-Clipper", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(hit.Category, "Clipboard secret", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(hit.Category, "Clipboard", StringComparison.OrdinalIgnoreCase);

    internal static bool IsRelayVerifiableIndicator(string? indicator)
    {
        if (string.IsNullOrWhiteSpace(indicator))
        {
            return false;
        }

        var trimmed = indicator.Trim();
        foreach (var prefix in LocalOnlyIndicatorPrefixes)
        {
            if (trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        // SHA-256 hex hash (bare or sha256:-prefixed)
        var hashCandidate = trimmed.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase)
            ? trimmed["sha256:".Length..].Trim()
            : trimmed;
        if (hashCandidate.Length == 64 && hashCandidate.All(Uri.IsHexDigit))
        {
            return true;
        }

        // Reject local/UNC/POSIX file paths
        if (trimmed.Contains('\\', StringComparison.Ordinal) ||
            trimmed.StartsWith('/') ||
            trimmed.StartsWith("~/", StringComparison.Ordinal) ||
            (trimmed.Length >= 2 && char.IsLetter(trimmed[0]) && trimmed[1] == ':'))
        {
            return false;
        }

        // HTTP/HTTPS URLs: only if host is a public domain or public IP
        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            return Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) &&
                   !string.IsNullOrWhiteSpace(uri.Host) &&
                   IsPublicRelayHost(uri.Host);
        }

        // Reject other scheme/prefix notations (not URLs or hashes)
        if (trimmed.Contains(':', StringComparison.Ordinal) && !IPAddress.TryParse(trimmed, out _))
        {
            return false;
        }

        if (trimmed.Contains(' ', StringComparison.Ordinal))
        {
            return false;
        }

        // Public IP literal
        if (IPAddress.TryParse(trimmed, out var ip))
        {
            return IsPublicIpAddress(ip);
        }

        // Domain name (exclude local file names like suspect.exe and local-only TLDs)
        return IsPublicRelayDomain(trimmed);
    }

    private static bool IsPublicRelayHost(string host)
    {
        var clean = host.Trim().Trim('[', ']').TrimEnd('.');
        if (string.IsNullOrWhiteSpace(clean))
        {
            return false;
        }

        if (IPAddress.TryParse(clean, out var ip))
        {
            return IsPublicIpAddress(ip);
        }

        return IsPublicRelayDomain(clean);
    }

    private static bool IsPublicIpAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            return false;
        }

        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            if (b[0] == 10 ||
                b[0] == 127 ||
                b[0] == 0 ||
                (b[0] == 172 && b[1] is >= 16 and <= 31) ||
                (b[0] == 192 && b[1] == 168) ||
                (b[0] == 169 && b[1] == 254) ||
                (b[0] == 100 && b[1] is >= 64 and <= 127) ||
                b[0] >= 224)
            {
                return false;
            }

            return true;
        }

        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || (b[0] & 0xFE) == 0xFC)
            {
                return false;
            }

            return true;
        }

        return false;
    }

    private static bool IsPublicRelayDomain(string candidate)
    {
        var host = candidate.Trim().TrimEnd('.');
        if (host.Length < 4 || host.Length > 253 || !host.Contains('.', StringComparison.Ordinal))
        {
            return false;
        }

        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".lan", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".home.arpa", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var lastDot = host.LastIndexOf('.');
        if (lastDot <= 0 || lastDot >= host.Length - 2)
        {
            return false;
        }

        var ext = host[lastDot..];
        if (LocalFileExtensions.Contains(ext))
        {
            return false;
        }

        var tld = host[(lastDot + 1)..];
        if (!tld.All(char.IsLetter))
        {
            return false;
        }

        foreach (var ch in host)
        {
            if (!char.IsLetterOrDigit(ch) && ch is not ('-' or '.'))
            {
                return false;
            }
        }

        return true;
    }

    public string SelectedHitExplanationText => SelectedHit is null
        ? "Select any activity entry on the left to inspect its indicator, category, detection engine, and recommended action."
        : BuildHitExplanation(SelectedHit);

    partial void OnActivitySearchTextChanged(string value) => ApplyHitFilters();

    partial void OnSelectedActionFilterChanged(string value) => ApplyHitFilters();

    partial void OnSelectedCategoryFilterChanged(string value) => ApplyHitFilters();

    private string? _pinnedHitKey;
    private bool _syncingHits;

    partial void OnSelectedHitChanged(ThreatShieldHitRecord? value)
    {
        if (!_syncingHits)
        {
            _pinnedHitKey = value is null ? null : HitIdentityKey(value);
        }

        SelectedHitVerifyText = string.Empty;
        HasSelectedHitVerify = false;
        HasCopyStatus = false;
        OnPropertyChanged(nameof(HasSelectedHit));
        OnPropertyChanged(nameof(HasNoSelectedHit));
        OnPropertyChanged(nameof(SelectedHitHasFilePath));
        OnPropertyChanged(nameof(SelectedHitCanVerifyRelay));
        OnPropertyChanged(nameof(SelectedHitExplanationText));
        OnPropertyChanged(nameof(IsSelectedHitQuarantineArmed));
        OnPropertyChanged(nameof(SelectedHitQuarantineButtonText));
        InspectSelectedHitInRelayCommand.NotifyCanExecuteChanged();
    }

    private static string HitIdentityKey(ThreatShieldHitRecord hit) =>
        $"{hit.TimestampUtc.UtcTicks}|{hit.Decision}|{hit.Indicator}|{hit.ProcessOrSource}|{hit.Detail}";

    public ThreatShieldPageViewModel(
        LockTierGuardModeStore? modeStore = null,
        ThreatShieldAuditStore? auditStore = null,
        bool enableDownloadsWatcher = true,
        string? downloadsPath = null,
        LocalQuarantineStore? quarantineStore = null,
        Func<string, string?, string, Task<bool>>? onBlockThreatEndpoint = null,
        IUserInteraction? ui = null,
        Func<(bool BlackboxActive, bool DkgActive)>? getEcosystemStatus = null,
        Func<int>? getDetectedAgentCount = null,
        ClipboardShieldSettingsStore? clipboardSettingsStore = null,
        IServiceRequestClient? serviceClient = null)
        : base("Guard Dashboard", "Threat shield, verified sync & live hit dashboard", "T")
    {
        _modeStore = modeStore ?? new LockTierGuardModeStore();
        _auditStore = auditStore ?? new ThreatShieldAuditStore();
        _clipboardSettingsStore = clipboardSettingsStore ?? new ClipboardShieldSettingsStore();
        _clipboardSettings = _clipboardSettingsStore.Load();
        _quarantineStore = quarantineStore ?? new LocalQuarantineStore();
        _onBlockThreatEndpoint = onBlockThreatEndpoint;
        _getEcosystemStatus = getEcosystemStatus;
        _getDetectedAgentCount = getDetectedAgentCount;
        _ui = ui;
        _serviceClient = serviceClient;
        _downloadsPathOverride = downloadsPath;
        _mode = _modeStore.GetMode();
        RefreshCommunitySharingState();
        _relayBaseUrl = (Environment.GetEnvironmentVariable("LOCKTIER_GUARD_URL")
            ?? Environment.GetEnvironmentVariable("LOCKTIER_GUARD_RELAY_URL")
            ?? LockTierGuardModeStore.DefaultRelayBaseUrl).Trim().TrimEnd('/');

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(2),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        };
        _http = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(5),
        };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("LockTier-LockTierGuard/2.2");
        // Privacy guarantee: never send a persistent machine/node ID or installed-tool fingerprint headers,
        // and purge any legacy anon-node-id.txt left behind by installations prior to v2.2.2.
        _ = LockTierGuardModeStore.TryPurgeLegacyNodeIdFile();

        _enableBackgroundGuards = enableDownloadsWatcher;
        _mcpAgentGuard = new LocalMcpAgentGuard();
        _persistenceAndHostsGuard = new PersistenceAndHostsGuard();

        _tamperSentinel = new TamperSentinel();
        _ = _tamperSentinel.MarkStartedAndCheckUncleanPrevious(out _);

        _auditStore.Updated += OnAuditStoreUpdated;
        _quarantineStore.Updated += OnQuarantineStoreUpdated;
        RefreshAuditSnapshot();
        RefreshQuarantineList();
        _ = RefreshStatusAsync();
        if (_enableBackgroundGuards)
        {
            _ = RunPeriodicSyncLoopAsync(_backgroundCts.Token);
            _ = RunProcessCommandGuardLoopAsync(_backgroundCts.Token);
            // ClipboardClickFixGuard ALWAYS stays in Desktop/Tray (interactive Session 1).
            _ = RunClipboardClickFixGuardLoopAsync(_backgroundCts.Token);

            if (_serviceClient is not null)
            {
                // Probe locktierd for 24/7 Layers 5–8 runtime guards before starting any local watchers
                // to guarantee zero duplicate watchers when the service owns them.
                _runtimeGuardsInitTask = InitializeServiceRuntimeGuardsAsync(_backgroundCts.Token);
            }
            else
            {
                StartLocalRuntimeGuardWatchers();
            }
        }
    }

    public ObservableCollection<QuarantinedFileEntry> QuarantinedItems { get; } = new();

    public ObservableCollection<AllowedHashEntry> AllowedHashes { get; } = new();

    public bool HasQuarantinedItems => QuarantinedItems.Count > 0;

    public bool HasNoQuarantinedItems => QuarantinedItems.Count == 0;

    public bool HasAllowedHashes => AllowedHashes.Count > 0;

    public bool IsServiceRuntimeGuardsActive => _isServiceRuntimeGuardsActive;

    public bool IsServiceRuntimeGuardsAiOnly => _isServiceRuntimeGuardsAiOnly;

    public string RuntimeGuardsHostBadge => _isServiceRuntimeGuardsAiOnly
        ? "AI-Only Profile (Host Guards Off)"
        : _isServiceRuntimeGuardsActive
            ? "24/7 Service Active"
            : "Local Session Fallback";

    public bool IsDownloadsWatching => _isServiceRuntimeGuardsAiOnly
        ? false
        : _isServiceRuntimeGuardsActive
            ? _serviceDownloadsWatching
            : (_downloadsWatcher?.IsWatching ?? false);

    public string RealtimeGuardBadge => IsDownloadsWatching
        ? "REALTIME: CONNECTIONS + DOWNLOADS + CLIPBOARD"
        : "REALTIME: CONNECTIONS";


    public ObservableCollection<ThreatShieldHitRecord> LiveHits { get; } = new();

    public bool HasHits => LiveHits.Count > 0;

    public bool HasNoHits => LiveHits.Count == 0;

    public string RelayEndpoint => _relayBaseUrl;

    public string Mode => _mode;

    public bool IsAuditMode => string.Equals(_mode, LockTierGuardModeStore.AuditMode, StringComparison.OrdinalIgnoreCase);

    public bool IsBlockMode => string.Equals(_mode, LockTierGuardModeStore.BlockMode, StringComparison.OrdinalIgnoreCase);

    public string ModeBadge => IsBlockMode ? "BLOCK" : "AUDIT";

    public string ModeDescription => IsBlockMode
        ? "Enforcing: matched malware packages, phishing domains, spyware & malicious hashes are actively blocked."
        : "Audit (Monitor): matched threats are logged and surfaced without blocking traffic or installs.";

    public string CompactSummaryText => IsConnected
        ? $"{VerificationBadge} · {ModeBadge} mode · {BlockedHitCount} blocked · {AuditedFlaggedCount} audited/flagged"
        : $"Offline · {ModeBadge} mode · {BlockedHitCount} blocked · {AuditedFlaggedCount} audited/flagged";

    public bool IsDisconnected => !IsConnected && !IsChecking;

    public bool IsVerificationToneFail =>
        IsDisconnected ||
        VerificationBadge.Contains("REJECTED", StringComparison.OrdinalIgnoreCase) ||
        VerificationBadge.Contains("BLOCKED", StringComparison.OrdinalIgnoreCase) ||
        VerificationBadge.Contains("FAILED", StringComparison.OrdinalIgnoreCase);

    public bool IsVerificationToneWarn =>
        !IsVerificationToneFail &&
        !IsVerifiedSync &&
        !IsChecking &&
        (string.Equals(VerificationBadge, "DEGRADED", StringComparison.OrdinalIgnoreCase) ||
         string.Equals(VerificationBadge, "OFFLINE", StringComparison.OrdinalIgnoreCase));

    partial void OnIsConnectedChanged(bool value)
    {
        OnPropertyChanged(nameof(IsDisconnected));
        OnPropertyChanged(nameof(IsVerificationToneFail));
        OnPropertyChanged(nameof(IsVerificationToneWarn));
        OnPropertyChanged(nameof(CompactSummaryText));
    }

    partial void OnIsCheckingChanged(bool value)
    {
        OnPropertyChanged(nameof(IsDisconnected));
        OnPropertyChanged(nameof(IsVerificationToneFail));
        OnPropertyChanged(nameof(IsVerificationToneWarn));
    }

    partial void OnIsVerifiedSyncChanged(bool value)
    {
        OnPropertyChanged(nameof(IsVerificationToneFail));
        OnPropertyChanged(nameof(IsVerificationToneWarn));
    }

    partial void OnVerificationBadgeChanged(string value)
    {
        OnPropertyChanged(nameof(IsVerificationToneFail));
        OnPropertyChanged(nameof(IsVerificationToneWarn));
        OnPropertyChanged(nameof(CompactSummaryText));
    }

    partial void OnBlockedHitCountChanged(int value) => OnPropertyChanged(nameof(CompactSummaryText));

    partial void OnAuditedFlaggedCountChanged(int value) => OnPropertyChanged(nameof(CompactSummaryText));

    public (bool Success, string Message) TryQuarantineExternalFile(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return (false, "File not found or path is empty.");
        }

        var result = _quarantineStore.QuarantineFile(filePath, "Deep Scanner manual quarantine", killRunningProcess: false);
        return (result.Success, result.Message);
    }

    public void AllowBenignHash(string sha256, string? fileName = null)
    {
        if (string.IsNullOrWhiteSpace(sha256))
        {
            return;
        }

        _quarantineStore.AllowHash(sha256, string.IsNullOrWhiteSpace(fileName) ? "Deep Scanner benign allowlist" : fileName);
    }

    public bool IsAllowedBenignHash(string? sha256) => _quarantineStore.IsAllowedHash(sha256);

    public void Dispose()
    {
        _disposed = true;
        StopLocalRuntimeGuardWatchers();
        try { _backgroundCts.Cancel(); } catch { }
        _backgroundCts.Dispose();
        _tamperSentinel.MarkCleanShutdown();
        _auditStore.Updated -= OnAuditStoreUpdated;
        _quarantineStore.Updated -= OnQuarantineStoreUpdated;
        _seenLanAttempts.Clear();
        _wormAlertCooldown.Clear();
        _communityFlagCooldown.Clear();
        _pushedFlagsSession.Clear();
        _hashedOutboundPaths.Clear();
        _seenEndpoints.Clear();
        _authenticodeCache.Clear();
        _inspectedPids.Clear();
        _serviceRuntimeGuardsProbeGate.Dispose();
        _serviceRuntimeGuardsPollGate.Dispose();
        _http.Dispose();
    }
}
