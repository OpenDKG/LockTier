// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts;
using LockTier.Contracts.Agents;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Modules;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Threat;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Agent protection page. It owns the focused Blackbox control-center reads (settings, health,
/// audit) and keeps the existing SecurityViewModel probe/timer for module installation state.
/// Polling is active only while this page is selected.
/// </summary>
public sealed partial class AgentsPageViewModel : PageViewModel, IActivatablePage, IDisposable
{
    private const int ActivityPageSize = 500;

    private const int ActivityMax = 20_000;

    private const int VerifiedGraphPageSize = 80;

    private const int VerifiedGraphPreviewSize = 12;

    private static readonly TimeSpan ActivityRefreshInterval = TimeSpan.FromSeconds(15);

    private static readonly TimeSpan VerifiedGraphRefreshInterval = TimeSpan.FromSeconds(60);

    private static readonly TimeSpan BlackboxLockedBackoffInterval = TimeSpan.FromMinutes(5);

    private bool _blackboxApiLocked;

    private DateTimeOffset _blackboxLockedUntilUtc = DateTimeOffset.MinValue;

    private static bool IsSessionLockedException(Exception exception) =>
        exception is BlackboxSessionLockedException ||
        (exception is HttpRequestException httpEx &&
         httpEx.StatusCode is System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden);

    private void MarkBlackboxApiLocked(DateTimeOffset now)
    {
        _blackboxApiLocked = true;
        _blackboxLockedUntilUtc = now + BlackboxLockedBackoffInterval;
    }

    private void ClearBlackboxApiLocked()
    {
        _blackboxApiLocked = false;
        _blackboxLockedUntilUtc = DateTimeOffset.MinValue;
    }

    private bool IsBlackboxApiLockedActive(DateTimeOffset now)
    {
        if (Security.IsBlackboxApiLocked && !_blackboxApiLocked)
        {
            MarkBlackboxApiLocked(now);
        }

        return _blackboxApiLocked && now < _blackboxLockedUntilUtc;
    }

    private static readonly JsonSerializerOptions IndentedJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private static readonly Regex SecretPattern = new(
        @"(?i)\b(token|secret|password|passwd|api[_-]?key|authorization)\b\s*[:=]\s*(""[^""]*""|'[^']*'|[^\s,}\]]+)",
        RegexOptions.Compiled);

    private static readonly Regex BearerPattern = new(
        @"(?i)\bBearer\s+[A-Za-z0-9._~+/\-]+=*",
        RegexOptions.Compiled);

    private static readonly Regex LongHexPattern = new(
        @"\b[A-Fa-f0-9]{32,}\b",
        RegexOptions.Compiled);

    private static readonly Regex WindowsJsonEscapedUserPathPattern = new(
        @"(?i)\b([A-Za-z]:)\\\\Users\\\\([^\\/\s""'`,;}\]]+)",
        RegexOptions.Compiled);

    private static readonly Regex WindowsUserPathPattern = new(
        @"(?i)\b([A-Za-z]:)[\\/]Users[\\/]([^\\/\s""'`,;}\]]+)",
        RegexOptions.Compiled);

    private static readonly Regex MacUserPathPattern = new(
        @"(?<![A-Za-z0-9_:\\/])/Users/([^\\/\s""'`,;}\]]+)",
        RegexOptions.Compiled);

    private static readonly Regex LinuxHomePathPattern = new(
        @"(?<![A-Za-z0-9_:\\/])/home/([^\\/\s""'`,;}\]]+)",
        RegexOptions.Compiled);

    private static readonly HttpClient PooledRelayHttpClient = CreatePooledRelayHttpClient();

    private static HttpClient CreatePooledRelayHttpClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectTimeout = TimeSpan.FromSeconds(4),
        };
        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(15),
        };
    }

    private long _nextMembridgeProbeAtMs;
    private int _consecutiveMembridgeMisses;

    private readonly BlackboxDashboardClient _client;

    private readonly BlackboxAutoSyncStore _autoSyncStore;

    private readonly AgentEvidenceStore _agentEvidence = new();

    private readonly VerifiedGraphPeerRelay _peerRelay = new();

    private readonly IAgentSessionSource? _agentSessions;

    private DateTimeOffset _lastSessionRefresh = DateTimeOffset.MinValue;

    private readonly IUiTimer _timer;
    private readonly IUserInteraction _ui;
    private readonly IBlackboxDialogService _dialogs;
    private readonly IServiceRequestClient? _serviceClient;
    private readonly ThreatShareCli _cli;
    private const string ThreatShareOfflineMessage =
        "Strict Offline Mode is active — ThreatShare reporting and retraction are disabled and nothing was sent.";
    private ThreatShareQueueStatus? _threatShareStatus;
    private bool _threatShareSubmitting;

    private readonly List<BlackboxAuditEntry> _allActivity = [];

    private readonly AgentBlockAlertPolicy _blockAlerts = new();

    private readonly List<BlackboxFinding> _allFindings = [];

    private bool _refreshing;

    private bool _preservingActivitySelection;

    private bool _preservingFindingSelection;

    private bool _preservingHookEvidenceSelection;

    private string? _selectedActivityIdentity;

    private bool _activityInitialized;

    private int _activityTotal;

    private DateTimeOffset _lastActivityRefresh = DateTimeOffset.MinValue;

    private DateTimeOffset _lastVerifiedGraphRefresh = DateTimeOffset.MinValue;

    private bool _verifiedGraphInitialized;

    private readonly CancellationTokenSource _lifetime = new();
    private bool _pageActive;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSetupSection))]
    [NotifyPropertyChangedFor(nameof(IsGraphSection))]
    [NotifyPropertyChangedFor(nameof(IsSharingSection))]
    private int _selectedSectionIndex;

    public bool IsSetupSection => SelectedSectionIndex == 0;
    public bool IsGraphSection => SelectedSectionIndex == 1;
    public bool IsSharingSection => SelectedSectionIndex == 2;

    [RelayCommand]
    private void SelectSetupSection() => SelectedSectionIndex = 0;

    [RelayCommand]
    private void SelectGraphSection() => SelectedSectionIndex = 1;

    [RelayCommand]
    private void SelectSharingSection() => SelectedSectionIndex = 2;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsCommunitySharingDisabled))]
    [NotifyPropertyChangedFor(nameof(CommunitySharingBadgeText))]
    [NotifyPropertyChangedFor(nameof(CommunitySharingDetailText))]
    private bool _isCommunitySharingEnabled;

    private bool _isEnterpriseLicensed;

    public bool IsCommunitySharingDisabled => !IsCommunitySharingEnabled;

    public string CommunitySharingBadgeText => IsCommunitySharingEnabled
        ? "SHARING ON (OPT-IN)"
        : "SHARING OFF (DEFAULT)";

    public string CommunitySharingDetailText => IsCommunitySharingEnabled
        ? "Opt-in active — sharing anonymized non-PII AI agent & MCP threat indicators with LockTierGuard helps protect every LockTier user faster against new agent attacks (zero prompts, code, or private files ever leave your device)."
        : "OFF by default (strict opt-in). Turn on to contribute anonymized non-PII AI agent & MCP threat indicators that improve protection for all LockTier users — local hooks and MCP Guard stay 100% active either way.";

    public void RefreshCommunitySharingState()
    {
        _isEnterpriseLicensed = LockTier.Core.LockTierLicenseVerifier.LoadFromMachineOrEnvironment().IsValid;
        IsCommunitySharingEnabled = ThreatSharingConsent.IsCommunitySharingEnabled(_isEnterpriseLicensed);
        OnPropertyChanged(nameof(CommunitySharingBadgeText));
        OnPropertyChanged(nameof(CommunitySharingDetailText));
        RefreshAllowlistCollections();
    }

    [RelayCommand]
    private void SetCommunitySharingOn()
    {
        if (ThreatSharingConsent.TrySetCommunitySharing(true))
        {
            IsCommunitySharingEnabled = true;
            UpdateThreatSharingPermission();
        }
    }

    [RelayCommand]
    private void SetCommunitySharingOff()
    {
        if (ThreatSharingConsent.TrySetCommunitySharing(false))
        {
            IsCommunitySharingEnabled = false;
            UpdateThreatSharingPermission();
        }
    }
    private bool _trayMonitoring;
    private bool _disposed;

    private bool _autoSyncRunning;

    private DateTimeOffset _lastAutoSyncAttempt = DateTimeOffset.MinValue;

    private DateTimeOffset? _latestEvidenceUtc;

    private DateTimeOffset? _latestSessionUtc;

    private bool _hasLiveSession;

    private readonly bool _useLightweightFallback;

    public AgentsPageViewModel(
        SecurityPageViewModel security,
        IAgentSessionSource? agentSessions,
        IUserInteraction ui,
        IBlackboxDialogService dialogs,
        IUiTimerFactory timers,
        IServiceRequestClient? serviceClient = null,
        BlackboxDashboardClient? blackboxClient = null,
        ILoopbackListenerInspector? listenerInspector = null,
        ThreatShareCli? threatShareCli = null,
        BlackboxAutoSyncStore? autoSyncStore = null,
        NeuralGuardSettingsStore? neuralGuardSettingsStore = null)
        : base("Agent Protection", "Hooks, DKG and Blackbox protection for local AI agents", "\uE99A")
    {
        _autoSyncStore = autoSyncStore ?? new BlackboxAutoSyncStore();
        NeuralGuardStore = neuralGuardSettingsStore ?? new NeuralGuardSettingsStore();
        _cli = threatShareCli ?? new ThreatShareCli();
        Security = security ?? throw new ArgumentNullException(nameof(security));
        Security.GuardModeChanged += OnSecurityGuardModeChanged;
        Security.PropertyChanged += OnSecurityPropertyChanged;
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(dialogs);
        ArgumentNullException.ThrowIfNull(timers);
        _agentSessions = agentSessions;
        _ui = ui;
        _dialogs = dialogs;
        _serviceClient = serviceClient;
        _useLightweightFallback = blackboxClient is null;
        _client = blackboxClient ?? new BlackboxDashboardClient(listenerInspector: listenerInspector);
        if (!IsAvailable)
        {
            _threatShareQueueText = "Indicator preview is unavailable in Store builds.";
        }

        var autoSync = _autoSyncStore.Load();
        _isAutoSyncEnabled = autoSync.Enabled;
        _lastAutoSyncAttempt = autoSync.LastAttemptUtc;
        _autoSyncStatusText = autoSync.Enabled
            ? BlackboxAutoSyncSchedule.EnabledStatusAfterLoad(autoSync.LastStatus)
            : "Auto-sync is off.";

        _timer = timers.Create(TimeSpan.FromSeconds(8));
        _timer.Tick += async (_, _) =>
        {
            if (_disposed)
            {
                return;
            }

            try
            {
                if (_pageActive)
                {
                    await RefreshAsync().ConfigureAwait(true);
                }
                else if (_trayMonitoring)
                {
                    await RefreshTrayActivityAsync().ConfigureAwait(true);
                }

                await MaybeAutoSyncAsync().ConfigureAwait(true);
            }
            catch (Exception exception) when (_disposed && exception is OperationCanceledException or ObjectDisposedException)
            {
            }
            catch (Exception)
            {
                // Never allow a transient polling fault in an async void timer tick to terminate the desktop UI.
            }
        };
    }

    public SecurityPageViewModel Security { get; }

    internal NeuralGuardSettingsStore NeuralGuardStore { get; set; }

    public bool IsAvailable => !DistributionContext.IsStorePackage;

    /// <summary>Truthful enforcement status shown above the host list.</summary>
    [ObservableProperty]
    private EnforcementSurfaceState _enforcement = EnforcementSurfaceState.Current;

    [ObservableProperty]
    private bool _isFailClosedMode = AgentGuardFailurePolicyStore.IsFailClosed();

    public string GuardFailurePolicyStatusText => IsFailClosedMode
        ? "Fail-closed (Strict) · Local Fallback Active"
        : "Fail-open (Default) · Local Fallback Active";

    public string GuardFailurePolicyButtonText => IsFailClosedMode
        ? "Switch to Fail-open"
        : "Enable Fail-closed (Strict)";

    public string GuardFailurePolicyDetailText => IsFailClosedMode
        ? "Strict Fail-Closed active: if a native hook or guard encounters an unexpected error, LockTier refuses unverified tool calls."
        : "Default Fail-Open mode: LockTier's built-in Python-free rules run locally on every call; if an unexpected hook error occurs, tool calls pass through so your IDE never locks up.";

    partial void OnIsFailClosedModeChanged(bool value)
    {
        OnPropertyChanged(nameof(GuardFailurePolicyStatusText));
        OnPropertyChanged(nameof(GuardFailurePolicyButtonText));
        OnPropertyChanged(nameof(GuardFailurePolicyDetailText));
    }

    [RelayCommand]
    private void ToggleGuardFailurePolicy()
    {
        var target = !IsFailClosedMode;
        if (AgentGuardFailurePolicyStore.SetFailClosed(target))
        {
            IsFailClosedMode = target;
        }
    }

    private bool _enforcementReported;

    private bool _blackboxSharingKnown;

    public IReadOnlyList<string> ActivityFilters { get; } =
        ["All Activity", "Sessions", "API calls", "Tool calls", "Installs", "File access", "Threats"];

    public IReadOnlyList<string> AgentFilters { get; } =
        ["All agents", "Hermes", "OpenClaw", "OpenCode", "Codex", "Claude", "Antigravity", "Cursor", "Copilot", "Gemini", "Windsurf", "Cline", "ZCode", "DeepSeek", "T3 Code", "Unknown"];

    public IReadOnlyList<string> SeverityFilters { get; } =
        ["All severities", "Info", "Low", "Medium", "High", "Critical"];

    public ObservableCollection<BlackboxAuditEntry> Activity { get; } = [];

    public ObservableCollection<BlackboxFinding> Findings { get; } = [];

    public ObservableCollection<AgentEvidenceEvent> HookEvidence { get; } = [];

    public ObservableCollection<AgentSessionGroup> SessionGroups { get; } = [];

    public ObservableCollection<ActivityDetailRow> SelectedActivityDetails { get; } = [];

    public ObservableCollection<ActivityDetailRow> SelectedHookEvidenceDetails { get; } = [];

    [ObservableProperty]
    private BlackboxAuditEntry? _selectedActivity;

    [ObservableProperty]
    private BlackboxFinding? _selectedFinding;

    [ObservableProperty]
    private bool _hasSelectedFinding;

    [ObservableProperty]
    private AgentEvidenceEvent? _selectedHookEvidence;

    [ObservableProperty]
    private bool _hasSelectedHookEvidence;

    [ObservableProperty]
    private string _selectedHookEvidenceTitle = "Select a hook evidence row to see what was evaluated or blocked.";

    [ObservableProperty]
    private bool _isSelectedHookEvidenceBlocked;

    [ObservableProperty]
    private bool _isSelectedHookEvidenceAllowed;

    [ObservableProperty]
    private string _selectedActivityTitle = "Select an activity row to see details.";

    [ObservableProperty]
    private string _selectedActivityRawText = string.Empty;

    [ObservableProperty]
    private bool _hasSelectedActivity;

    [ObservableProperty]
    private bool _canLoadMoreActivity;

    [ObservableProperty]
    private string _activityBreakdownText = "No activity loaded.";

    [ObservableProperty]
    private int _sessionCount;

    [ObservableProperty]
    private int _apiCallCount;

    [ObservableProperty]
    private int _toolCallCount;

    [ObservableProperty]
    private int _installCount;

    [ObservableProperty]
    private int _fileAccessCount;

    [ObservableProperty]
    private int _threatCount;

    /// <summary>Blocked guard decisions by agent, built from the local evidence store.</summary>
    [ObservableProperty]
    private AgentBlockSummary _blockSummary = AgentBlockSummary.Empty;

    public string BlockSummaryText => BlockSummary.HasBlocks
        ? $"{BlockSummary.Blocked:N0} blocked tool calls of {BlockSummary.TotalEvents:N0} guard decisions across {BlockSummary.HarnessCount} agent(s)"
        : "No blocked guard decisions recorded yet.";

    partial void OnBlockSummaryChanged(AgentBlockSummary value) =>
        OnPropertyChanged(nameof(BlockSummaryText));

    [ObservableProperty]
    private int _findingCount;

    [ObservableProperty]
    private int _blockedFindingCount;

    [ObservableProperty]
    private int _flaggedFindingCount;

    [ObservableProperty]
    private string _selectedActivityFilter = "All Activity";

    [ObservableProperty]
    private string _selectedAgentFilter = "All agents";

    [ObservableProperty]
    private string _selectedSeverityFilter = "All severities";

    [ObservableProperty]
    private bool _showSelfTests;

    [ObservableProperty]
    private string _activitySearchQuery = string.Empty;

    public string LastFalsePositiveIssueUrl { get; private set; } = string.Empty;

    [ObservableProperty]
    private string _activityStatusText = "Select the Agents page to load local Blackbox activity.";

    [ObservableProperty]
    private bool _hasStaleAgentActivity;

    [ObservableProperty]
    private string _activityFreshnessText = string.Empty;

    [ObservableProperty]
    private string _healthStatusText = "Blackbox health is not loaded yet.";

    [ObservableProperty]
    private string _blackboxHealthText = "Dashboard: unknown";

    [ObservableProperty]
    private string _threatSharingStatusText = "checking…";

    [ObservableProperty]
    private bool _threatSharingEnabled;

    [ObservableProperty]
    private bool _canToggleThreatSharing = !DistributionContext.IsStorePackage;

    [ObservableProperty]
    private bool _blackboxAutomaticSharing;

    [ObservableProperty]
    private bool _canDisableBlackboxAutomaticSharing;

    [ObservableProperty]
    private bool _canToggleBlackboxAutomaticSharing;

    public string BlackboxAutomaticSharingButtonText =>
        BlackboxAutomaticSharing
            ? "Turn off Blackbox automatic sharing"
            : "Turn on Blackbox automatic sharing";

    public string BlackboxAutomaticSharingStatusText =>
        BlackboxAutomaticSharing
            ? "Blackbox automatic sharing is active. Blackbox can publish eligible sightings and weekly digests independently of the LockTier queue (local custom rules and secrets never leave the machine)."
            : "Blackbox automatic sharing is off. Turn it back on here for automatic Blackbox reports, or use LockTier manual reporting below.";

    partial void OnBlackboxAutomaticSharingChanged(bool value)
    {
        OnPropertyChanged(nameof(BlackboxAutomaticSharingButtonText));
        OnPropertyChanged(nameof(BlackboxAutomaticSharingStatusText));
    }

    public string ThreatSharingButtonText =>
        ThreatSharingEnabled ? "Turn off manual reporting" : "Allow manual reports";

    partial void OnThreatSharingEnabledChanged(bool value) =>
        OnPropertyChanged(nameof(ThreatSharingButtonText));

    /// <summary>Indicators LockTier proposes to share; nothing is sent until sharing is on.</summary>
    public ObservableCollection<ThreatShareItem> ThreatShareCandidates { get; } = [];

    /// <summary>Recently shared reports that the operator may explicitly retract.</summary>
    public ObservableCollection<ThreatShareItem> SubmittedThreatShares { get; } = [];

    [ObservableProperty]
    private string _threatShareQueueText = "Loading the indicator preview...";

    [ObservableProperty]
    private string _threatShareReporterText = string.Empty;

    [ObservableProperty]
    private bool _hasThreatShareCandidates;

    [ObservableProperty]
    private bool _hasSubmittedThreatShares;

    [ObservableProperty]
    private bool _canSubmitThreatShare;

    [ObservableProperty]
    private bool _canAddThreatShareIndicator;

    /// <summary>Per-row action availability; an unverified row must still be retryable on purpose.</summary>
    [ObservableProperty]
    private bool _canShareThreatShareItem;

    [ObservableProperty]
    private string _threatShareActionText = string.Empty;

    [ObservableProperty]
    private string _dkgHealthText = "DKG: unknown";

    [ObservableProperty]
    private bool _isBlackboxDkgReachable;

    [ObservableProperty]
    private string _lockTierDkgHealthText = "LockTier DKG: unknown";

    [ObservableProperty]
    private string _graphHealthText = "Verified graph: unknown";

    [ObservableProperty]
    private string _verifiedSyncState = "Unknown";

    [ObservableProperty]
    private string _verifiedSyncStateDetail = "Verified graph sync has not been loaded yet.";

    [ObservableProperty]
    private double _verifiedSyncPercent;

    [ObservableProperty]
    private string _verifiedSyncProgressText = "—";

    [ObservableProperty]
    private string _verifiedSyncCountsText = "Downloaded — · compiled — · verified rules —";

    [ObservableProperty]
    private string _verifiedSyncLookupText = "Verified-answer lookups: unknown";

    [ObservableProperty]
    private string _verifiedGraphListStatus = "No verified threats loaded.";

    [ObservableProperty]
    private IReadOnlyList<BlackboxGraphThreat> _verifiedGraphThreats = [];

    [ObservableProperty]
    private IReadOnlyList<BlackboxGraphThreat> _verifiedGraphPreview = [];

    [ObservableProperty]
    private IReadOnlyDictionary<string, int> _verifiedGraphCategoryTotals =
        new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

    [ObservableProperty]
    private int _verifiedGraphTotal;

    [ObservableProperty]
    private BlackboxGraphThreat? _selectedThreat;

    [ObservableProperty]
    private string _selectedThreatTitle = "Select a verified threat to see details.";

    [ObservableProperty]
    private string _selectedThreatDetail = string.Empty;

    partial void OnSelectedThreatChanged(BlackboxGraphThreat? value)
    {
        if (value is null)
        {
            SelectedThreatTitle = "Select a verified threat to see details.";
            SelectedThreatDetail = string.Empty;
            return;
        }

        SelectedThreatTitle = value.DisplayName;
        SelectedThreatDetail =
            $"Identifier: {value.Identifier}\n" +
            $"Category: {value.CategoryLabel}\n" +
            $"Severity: {value.SeverityLabel}\n" +
            $"Ecosystems: {(string.IsNullOrWhiteSpace(value.Ecosystems) ? "unknown" : value.Ecosystems)}\n" +
            $"Source: {(string.IsNullOrWhiteSpace(value.Source) ? "unknown" : value.Source)}";
    }

    [ObservableProperty]
    private bool _isVerifiedSyncRunning;

    [ObservableProperty]
    private bool _isAutoSyncEnabled;

    [ObservableProperty]
    private string _autoSyncStatusText = "Auto-sync is off.";

    [ObservableProperty]
    private string _summaryText = "No activity has been loaded.";

    [ObservableProperty]
    private string _lastBlockedText = "No blocked action observed.";

    [ObservableProperty]
    private string _protectedPathViolationsText = "0 protected-path findings";

    [ObservableProperty]
    private string _unresolvedText = "0 unresolved findings";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasProtectionTestResult))]
    private string _protectionTestText = "Protection test has not run.";

    public bool HasProtectionTestResult =>
        !string.IsNullOrWhiteSpace(ProtectionTestText) &&
        !string.Equals(ProtectionTestText, "Protection test has not run.", StringComparison.Ordinal);

    [ObservableProperty]
    private string _sessionStatusText = "No host session data loaded.";

    [ObservableProperty]
    private string _activeRulesCountText = "—";

    [ObservableProperty]
    private string _syncedIndicatorsSubtext = "synced Blackbox rules";

    public void Activate()
    {
        if (!IsAvailable || _disposed)
        {
            return;
        }

        _pageActive = true;
        RefreshCommunitySharingState();
        UpdatePollTimer();
        _lastSessionRefresh = DateTimeOffset.MinValue;
        _lastActivityRefresh = DateTimeOffset.MinValue;
        _ = RefreshAsync();
    }

    public void Deactivate()
    {
        _pageActive = false;
        UpdatePollTimer();
    }

    internal void SetTrayMonitoring(bool enabled)
    {
        _trayMonitoring = enabled && IsAvailable && !_disposed;
        UpdatePollTimer();
    }

    private void UpdatePollTimer()
    {
        if (!_disposed && IsAvailable && (_pageActive || _trayMonitoring || IsAutoSyncEnabled))
        {
            _timer.Interval = TimeSpan.FromSeconds(_pageActive ? 8 : 30);
            _timer.Start();
        }
        else
        {
            _timer.StopTimer();
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Security.GuardModeChanged -= OnSecurityGuardModeChanged;
        Security.PropertyChanged -= OnSecurityPropertyChanged;
        _pageActive = false;
        _trayMonitoring = false;
        _timer.StopTimer();
        _timer.Dispose();
        _lifetime.Cancel();
        _lifetime.Dispose();
        _client.Dispose();
        _peerRelay.Dispose();
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        if (_disposed)
        {
            return;
        }

        IsFailClosedMode = AgentGuardFailurePolicyStore.IsFailClosed();

        if (!IsAvailable)
        {
            ThreatShareQueueText = "Indicator preview is unavailable in Store builds.";
            _threatShareStatus = null;
            HasThreatShareCandidates = false;
            UpdateThreatShareActions();
            return;
        }

        if (_refreshing)
        {
            return;
        }

        _refreshing = true;
        var token = _lifetime.Token;
        var now = DateTimeOffset.UtcNow;
        try
        {
            if (IsBlackboxApiLockedActive(now))
            {
                await RefreshLightweightModeAsync(
                    "Blackbox v1.10+ dashboard API is locked by session_gate (401/403). LockTier Native Guard, local Bloom filter, and OpenDKG Relay remain fully active.",
                    token).ConfigureAwait(true);
                if (!_disposed)
                {
                    await RefreshThreatShareAsync().ConfigureAwait(true);
                }

                return;
            }

            try
            {
                var shouldRefreshActivity = !_activityInitialized ||
                                           now - _lastActivityRefresh >= ActivityRefreshInterval;
                var shouldRefreshVerifiedGraph = !_verifiedGraphInitialized ||
                                                now - _lastVerifiedGraphRefresh >= VerifiedGraphRefreshInterval;
                var settingsTask = _client.GetSettingsAsync(token);
                var graphTask = _client.GetGraphStatusAsync(token);
                var verifiedSyncTask = TryGetVerifiedSyncAsync(token);
                var verifiedGraphTask = shouldRefreshVerifiedGraph
                    ? TryGetVerifiedGraphAsync(token)
                    : Task.FromResult<BlackboxGraphPage?>(null);
                var auditTask = shouldRefreshActivity
                    ? LoadActivityAsync(full: !_activityInitialized, token)
                    : Task.FromResult<BlackboxAuditPage?>(null);
                var findingsTask = _client.GetFindingsAsync(100, 0, token);

                // These two are optional dashboard reads. Apply them independently so a slow audit
                // history or a missing endpoint cannot hide the verified-graph state.
                var verifiedSync = await verifiedSyncTask.ConfigureAwait(true);
                var graphPage = await verifiedGraphTask.ConfigureAwait(true);
                if (_disposed)
                {
                    return;
                }

                var localRules = verifiedSync?.VerifiedRules ?? 0;
                if (localRules > 0 && graphPage is { Threats.Count: > 0 })
                {
                    _peerRelay.PublishInMemory(verifiedSync!, graphPage);
                }

                if (localRules == 0 ||
                    (shouldRefreshVerifiedGraph && (verifiedSync?.IsSyncing == true || graphPage?.Threats.Count == 0)))
                {
                    if (await _peerRelay.TryFetchFromPeersAsync(localRules, token).ConfigureAwait(true) is { } peerSnapshot)
                    {
                        verifiedSync = peerSnapshot.Sync;
                        graphPage = peerSnapshot.Graph;
                    }
                }

                if (_disposed)
                {
                    return;
                }

                if (verifiedSync is not null)
                {
                    ApplyVerifiedSync(verifiedSync);
                }

                if (graphPage is not null)
                {
                    ApplyVerifiedGraph(graphPage);
                    _lastVerifiedGraphRefresh = now;
                    _verifiedGraphInitialized = true;
                }

                await Task.WhenAll(
                    settingsTask,
                    graphTask,
                    auditTask,
                    findingsTask).ConfigureAwait(true);
                if (_disposed)
                {
                    return;
                }

                if (verifiedSync is null)
                {
                    ApplyVerifiedSync(null);
                }

                if (auditTask.Result is { } auditPage)
                {
                    if (_useLightweightFallback && auditPage.Entries.Count == 0 && _agentEvidence.ReadRecent(1).Count > 0)
                    {
                        var (localAudit, localFindings) = BuildLightweightAuditAndFindings();
                        ApplyPolledActivity(localAudit, now);
                        if (findingsTask.Result.Findings.Count == 0 && localFindings.Findings.Count > 0)
                        {
                            ApplyFindings(localFindings);
                        }
                        else
                        {
                            ApplyFindings(findingsTask.Result);
                        }
                    }
                    else
                    {
                        var (mergedAudit, mergedFindings) = MergeNativeBlockedEvidence(auditPage, findingsTask.Result);
                        ApplyPolledActivity(mergedAudit, now);
                        ApplyFindings(mergedFindings);
                    }
                }
                else
                {
                    ApplyFindings(findingsTask.Result);
                }
                var effectiveSettings = settingsTask.Result;
                if (BlackboxAutomaticSharingProvisioner.IsPending())
                {
                    var alreadyEnabled = effectiveSettings["report"] is JsonValue reportVal &&
                                         reportVal.TryGetValue<bool>(out var reportEnabled) &&
                                         reportEnabled;
                    if (alreadyEnabled)
                    {
                        BlackboxAutomaticSharingProvisioner.TryMarkApplied();
                    }
                    else if (await BlackboxAutomaticSharingProvisioner
                                 .TryApplyToDashboardAsync(_client, token)
                                 .ConfigureAwait(true))
                    {
                        effectiveSettings = await _client.GetSettingsAsync(token).ConfigureAwait(true);
                    }
                }

                ClearBlackboxApiLocked();
                ApplyHealth(effectiveSettings, graphTask.Result);
                ApplyHookEvidence();
                await RefreshEnforcementAsync(
                    guardAvailable: true,
                    ReadString(settingsTask.Result, "mode")).ConfigureAwait(true);
                if (_disposed)
                {
                    return;
                }

                await RefreshSessionsAsync().ConfigureAwait(true);
            }
            catch (Exception exception) when (_disposed && exception is OperationCanceledException or ObjectDisposedException)
            {
                return;
            }
            catch (Exception exception) when (exception is
                HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
            {
                if (_disposed)
                {
                    return;
                }

                if (IsSessionLockedException(exception))
                {
                    MarkBlackboxApiLocked(now);
                }

                await RefreshLightweightModeAsync(exception.Message, token).ConfigureAwait(true);
            }

            if (!_disposed)
            {
                await RefreshThreatShareAsync().ConfigureAwait(true);
            }
        }
        finally
        {
            _refreshing = false;
        }
    }

    private async Task RefreshLightweightModeAsync(string fallbackError, CancellationToken token)
    {
        if (!_useLightweightFallback)
        {
            ApplyVerifiedSync(null);
            ActivityStatusText = $"Blackbox is unavailable: {fallbackError}";
            HealthStatusText = "Blackbox dashboard is offline or not responding.";
            IsBlackboxDkgReachable = false;
            SummaryText = "No live Blackbox data is available.";
            _blackboxSharingKnown = false;
            CanDisableBlackboxAutomaticSharing = false;
            CanToggleBlackboxAutomaticSharing = false;
            UpdateThreatSharingPermission();
            ApplyHookEvidence();
            await RefreshEnforcementAsync(guardAvailable: false, hookMode: null).ConfigureAwait(true);
            return;
        }

        var mode = LiteModuleRuntime.GetLocalGuardMode();
        var isOffline = IsStrictOfflineActive();
        var (mcpGuardPresent, nativeGuardPresent, membridgeUp) = await Task.Run(() =>
        {
            var mcp = !string.IsNullOrWhiteSpace(LiteModuleRuntime.FindMcpGuardExecutable());
            var native = mcp || LiteModuleRuntime.IsNativeAgentGuardAvailable();
            var nowMs = Environment.TickCount64;
            var up = false;
            if (nowMs >= Interlocked.Read(ref _nextMembridgeProbeAtMs))
            {
                up = LocalModuleRuntime.IsPortListening(LiteModuleRuntime.DefaultMembridgePort, timeoutMilliseconds: 200);
                if (!up && !isOffline)
                {
                    _ = LiteModuleRuntime.TryEnsureMembridgedStarted();
                    up = LocalModuleRuntime.IsPortListening(LiteModuleRuntime.DefaultMembridgePort, timeoutMilliseconds: 250);
                }

                if (up)
                {
                    Interlocked.Exchange(ref _consecutiveMembridgeMisses, 0);
                    Interlocked.Exchange(ref _nextMembridgeProbeAtMs, 0);
                }
                else
                {
                    var misses = Interlocked.Increment(ref _consecutiveMembridgeMisses);
                    var backoffSec = Math.Min(120, 30 * (1 << Math.Min(misses - 1, 2)));
                    Interlocked.Exchange(ref _nextMembridgeProbeAtMs, nowMs + (backoffSec * 1000L));
                }
            }

            return (mcp, native, up);
        }, token).ConfigureAwait(true);

        LockTier.Contracts.Dkg.OpenDkgRelayHealthResult? relayHealth = null;
        LockTier.Contracts.Dkg.OpenDkgRelayFindingsResult? relayFindings = null;
        if (!IsStrictOfflineActive() && ThreatSharingConsent.HasConsent())
        {
            try
            {
                using var relay = new LockTier.Contracts.Dkg.OpenDkgRelayClient(httpClient: PooledRelayHttpClient);
                relayHealth = await relay.GetHealthAsync(token).ConfigureAwait(true);
                if (relayHealth.Ok)
                {
                    relayFindings = await relay.GetFindingsAsync(250, token).ConfigureAwait(true);
                }
            }
            catch (Exception exception) when (exception is
                         HttpRequestException or TaskCanceledException or OperationCanceledException or IOException or System.Text.Json.JsonException)
            {
            }
        }

        if (_disposed)
        {
            return;
        }

        var relayOk = relayHealth?.Ok == true;
        var nativeActive = nativeGuardPresent || membridgeUp || relayOk;
        if (!nativeActive)
        {
            ApplyVerifiedSync(null);
            ActivityStatusText = $"Blackbox is unavailable: {fallbackError}";
            HealthStatusText = "Blackbox dashboard is offline or not responding.";
            IsBlackboxDkgReachable = false;
            SummaryText = "No live Blackbox data is available.";
            _blackboxSharingKnown = false;
            CanDisableBlackboxAutomaticSharing = false;
            CanToggleBlackboxAutomaticSharing = false;
            UpdateThreatSharingPermission();
            ApplyHookEvidence();
            await RefreshEnforcementAsync(guardAvailable: false, hookMode: null).ConfigureAwait(true);
            return;
        }

        var communityCount = relayHealth?.FindingsCount ?? 0;
        var syntheticSettings = new JsonObject
        {
            ["mode"] = mode,
            ["report"] = false,
        };
        var syntheticGraph = new JsonObject
        {
            ["dkg_url"] = relayOk
                ? LockTier.Contracts.Dkg.OpenDkgRelayClient.DefaultRelayUrl
                : $"http://127.0.0.1:{LiteModuleRuntime.DefaultMembridgePort}",
            ["node_reachable"] = relayOk || membridgeUp,
            ["community"] = communityCount,
            ["last_sync"] = DateTimeOffset.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture),
        };

        ApplyHealth(syntheticSettings, syntheticGraph);
        BlackboxHealthText = mcpGuardPresent
            ? $"Native Agent Guard ({mode}) & LockTier MCP Guard active · manual sharing via OpenDKG Relay"
            : $"Native Agent Guard ({mode}) active · manual sharing via OpenDKG Relay";
        DkgHealthText = relayOk
            ? $"OpenDKG Relay ({LockTier.Contracts.Dkg.OpenDkgRelayClient.DefaultRelayUrl}) · reachable ({communityCount} shared)"
            : $"DKG Edge Lite (127.0.0.1:{LiteModuleRuntime.DefaultMembridgePort}) · local encrypted store";
        HealthStatusText = relayOk
            ? $"Native Agent Guard ({mode}), MCP Guard, and OpenDKG Relay are online."
            : $"Native Agent Guard ({mode}) and DKG Edge Lite are online locally.";
        ActivityStatusText = relayOk
            ? $"Native mode ({mode}) · {communityCount} community finding(s) on OpenDKG Relay · local hook evidence active."
            : $"Native mode ({mode}) · local hook evidence active.";
        SummaryText = $"Native protection ({mode}) · {(relayOk ? "OpenDKG Relay connected" : "local DKG Edge Lite")}";

        var threats = relayFindings is { Ok: true, Items.Count: > 0 }
            ? relayFindings.Items.Select(item => new BlackboxGraphThreat(
                Identifier: item.Indicator,
                Name: item.Summary,
                Category: item.Category,
                Severity: item.Severity,
                Ecosystems: item.IndicatorType,
                Source: "OpenDKG Relay")).ToArray()
            : Array.Empty<BlackboxGraphThreat>();
        ApplyLightweightVerifiedSync(relayOk, membridgeUp, Math.Max(communityCount, threats.Length), threats, relayHealth?.NetworkStats);

        _blackboxSharingKnown = true;
        BlackboxAutomaticSharing = false;
        CanDisableBlackboxAutomaticSharing = false;
        CanToggleBlackboxAutomaticSharing = false;
        UpdateThreatSharingPermission();
        ApplyHookEvidence();
        ApplyLightweightActivityAndFindings(DateTimeOffset.UtcNow);
        await RefreshEnforcementAsync(guardAvailable: true, hookMode: mode).ConfigureAwait(true);
        if (!_disposed)
        {
            await RefreshSessionsAsync().ConfigureAwait(true);
        }
    }

    internal void ApplyLightweightActivityAndFindings(DateTimeOffset checkedAt, AgentEvidenceStore? evidenceStore = null)
    {
        var (auditPage, findingPage) = BuildLightweightAuditAndFindings(evidenceStore);
        if (auditPage.Entries.Count > 0)
        {
            ApplyPolledActivity(auditPage, checkedAt);
            ApplyFindings(findingPage);
        }
        else if (Activity.Count == 0 && Findings.Count == 0)
        {
            ApplyPolledActivity(auditPage, checkedAt);
            ApplyFindings(findingPage);
        }
    }

    internal (BlackboxAuditPage Audit, BlackboxFindingPage Findings) MergeNativeBlockedEvidence(
        BlackboxAuditPage auditPage,
        BlackboxFindingPage findingPage,
        AgentEvidenceStore? evidenceStore = null)
    {
        var (localAudit, localFindings) = BuildLightweightAuditAndFindings(evidenceStore);
        var localBlocks = localAudit.Entries
            .Where(e => string.Equals(e.Decision, "block", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (localBlocks.Count == 0)
        {
            return (auditPage, findingPage);
        }

        var existingKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in auditPage.Entries)
        {
            var tsKey = e.Timestamp?.ToUnixTimeSeconds() ?? 0;
            existingKeys.Add($"{tsKey}|{e.Agent}|{e.Decision}");
        }

        var mergedEntries = new List<BlackboxAuditEntry>(auditPage.Entries.Count + localBlocks.Count);
        mergedEntries.AddRange(auditPage.Entries);
        foreach (var block in localBlocks)
        {
            var tsKey = block.Timestamp?.ToUnixTimeSeconds() ?? 0;
            if (existingKeys.Add($"{tsKey}|{block.Agent}|{block.Decision}"))
            {
                mergedEntries.Add(block);
            }
        }

        mergedEntries = mergedEntries
            .OrderByDescending(e => e.Timestamp ?? DateTimeOffset.MinValue)
            .Take(ActivityMax)
            .ToList();

        var existingFindingKeys = new HashSet<string>(
            findingPage.Findings.Select(f => $"{f.Timestamp?.ToUnixTimeSeconds() ?? 0}|{f.Identifier}|{f.Agent}"),
            StringComparer.OrdinalIgnoreCase);
        var mergedFindings = new List<BlackboxFinding>(findingPage.Findings.Count + localFindings.Findings.Count);
        mergedFindings.AddRange(findingPage.Findings);
        foreach (var f in localFindings.Findings)
        {
            var key = $"{f.Timestamp?.ToUnixTimeSeconds() ?? 0}|{f.Identifier}|{f.Agent}";
            if (existingFindingKeys.Add(key))
            {
                mergedFindings.Add(f);
            }
        }

        mergedFindings = mergedFindings
            .OrderByDescending(f => f.Timestamp ?? DateTimeOffset.MinValue)
            .Take(ActivityMax)
            .ToList();

        return (
            auditPage with { Entries = mergedEntries, Total = Math.Max(auditPage.Total, mergedEntries.Count) },
            findingPage with { Findings = mergedFindings, Total = Math.Max(findingPage.Total, mergedFindings.Count) });
    }

    internal (BlackboxAuditPage Audit, BlackboxFindingPage Findings) BuildLightweightAuditAndFindings(AgentEvidenceStore? evidenceStore = null)
    {
        var evidence = (evidenceStore ?? _agentEvidence).ReadRecent(ActivityMax)
            .OrderByDescending(entry => entry.Timestamp)
            .ToList();
        var entries = new List<BlackboxAuditEntry>(evidence.Count);
        var findings = new List<BlackboxFinding>();

        foreach (var ev in evidence)
        {
            var agent = string.IsNullOrWhiteSpace(ev.Framework) ? "agent" : ev.Framework.Trim();
            var tool = string.IsNullOrWhiteSpace(ev.Tool) ? "tool" : ev.Tool.Trim();
            var channel = ev.EffectiveChannel;
            var isBlocked = string.Equals(ev.EventType, "GUARD_BLOCKED", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(ev.Decision, "block", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(channel, "HOST_DENY_SENT", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(channel, "FAILED_CLOSED", StringComparison.OrdinalIgnoreCase);
            var isFlagged = !isBlocked && (
                            string.Equals(ev.Decision, "flag", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(ev.Decision, "audit", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(ev.GuardStatus, "audit", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(ev.GuardStatus, "audited", StringComparison.OrdinalIgnoreCase) ||
                            ev.IsFailure);
            var decision = isBlocked ? "block" : isFlagged ? "flag" : "allow";
            var severity = isBlocked ? "high" : isFlagged ? "medium" : "info";
            var identifier = !string.IsNullOrWhiteSpace(ev.ErrorCode) ? ev.ErrorCode : ev.EventType;
            var timestamp = ev.Timestamp == DateTimeOffset.MinValue ? (DateTimeOffset?)null : ev.Timestamp;
            var session = !string.IsNullOrWhiteSpace(ev.Session)
                ? ev.Session
                : timestamp is { } ts
                    ? $"{agent}-{ts.ToLocalTime():yyyyMMdd-HH}"
                    : agent;
            var neuralTag = string.Empty;
            if (!string.IsNullOrWhiteSpace(ev.NeuralFamily))
            {
                var confText = ev.NeuralConfidence is { } c
                    ? $" ({Math.Round(c <= 1.0 ? c * 100.0 : c):0}%)"
                    : string.Empty;
                var errorPrefix = string.IsNullOrWhiteSpace(ev.ErrorCode) ? "neural-preexec" : ev.ErrorCode.Trim();
                neuralTag = $"{errorPrefix} · {ev.NeuralFamily.Trim()}{confText}";
            }

            var action = !string.IsNullOrWhiteSpace(neuralTag)
                ? $"{tool} · {neuralTag}"
                : !string.IsNullOrWhiteSpace(ev.ErrorCode)
                    ? $"{tool} · {ev.ErrorCode}"
                    : $"{tool} ({(string.IsNullOrWhiteSpace(ev.GuardStatus) ? decision : ev.GuardStatus)})";
            var details = !string.IsNullOrWhiteSpace(neuralTag)
                ? $"Native Agent Guard · {neuralTag} · {channel} · {ev.DurationMs} ms"
                : $"Native Agent Guard · {channel} · {ev.DurationMs} ms";
            var findingTitle = isBlocked
                ? !string.IsNullOrWhiteSpace(neuralTag)
                    ? $"Blocked {tool} ({neuralTag})"
                    : $"Blocked {tool} ({channel})"
                : isFlagged
                    ? !string.IsNullOrWhiteSpace(neuralTag)
                        ? $"Flagged {tool} ({neuralTag})"
                        : $"Flagged {tool} ({channel})"
                    : string.Empty;
            var rawJson = JsonSerializer.Serialize(ev, IndentedJsonOptions);

            entries.Add(new BlackboxAuditEntry(
                Timestamp: timestamp,
                Event: "pre_tool_call",
                Agent: agent,
                Session: session,
                Tool: tool,
                Action: action,
                Decision: decision,
                Severity: severity,
                Identifier: identifier,
                Details: details)
            {
                RawJson = rawJson,
                Detail = new BlackboxActivityDetail(
                    SessionId: session,
                    ToolCallId: ev.Call,
                    TaskId: string.Empty,
                    Workspace: string.Empty,
                    Model: string.Empty,
                    Provider: string.Empty,
                    Command: string.Empty,
                    Path: string.Empty,
                    Mode: string.Empty,
                    Url: string.Empty,
                    Query: string.Empty,
                    Ecosystem: string.Empty,
                    Package: string.Empty,
                    Version: string.Empty,
                    ResultStatus: string.IsNullOrWhiteSpace(ev.GuardStatus) ? decision : ev.GuardStatus,
                    ResultText: string.Empty,
                    DurationMs: ev.DurationMs > 0 ? ev.DurationMs : null,
                    FindingTitle: findingTitle,
                    FindingIdentifier: isBlocked || isFlagged ? identifier : string.Empty,
                    FindingCategory: isBlocked || isFlagged
                        ? (ev.ErrorCode.Contains("path", StringComparison.OrdinalIgnoreCase) ? "fileaccess" : ev.IsFailure ? "guard-failure" : "command")
                        : string.Empty,
                    FindingEvidence: details,
                    FindingSource: "Native Agent Guard",
                    Confirmed: isBlocked),
            });

            if (isBlocked || isFlagged)
            {
                var category = ev.ErrorCode.Contains("path", StringComparison.OrdinalIgnoreCase)
                    ? "fileaccess"
                    : ev.IsFailure
                        ? "guard-failure"
                        : "command";
                var title = isBlocked
                    ? !string.IsNullOrWhiteSpace(neuralTag)
                        ? $"Blocked {tool} ({neuralTag})"
                        : $"Blocked {tool} ({channel})"
                    : ev.IsFailure
                        ? $"Guard error on {tool} ({identifier})"
                        : !string.IsNullOrWhiteSpace(neuralTag)
                            ? $"Flagged {tool} ({neuralTag})"
                            : $"Flagged {tool} ({ev.GuardStatus})";
                findings.Add(new BlackboxFinding(
                    Timestamp: timestamp,
                    Identifier: identifier,
                    Category: category,
                    Severity: severity,
                    Title: title,
                    Agent: agent,
                    Session: session,
                    Tool: tool,
                    Decision: decision,
                    Source: "Native Agent Guard",
                    Confirmed: isBlocked));
            }
        }

        return (
            new BlackboxAuditPage(entries, entries.Count),
            new BlackboxFindingPage(findings, findings.Count));
    }

    private async Task RefreshTrayActivityAsync()
    {
        if (_disposed || _refreshing)
        {
            return;
        }

        _refreshing = true;
        var token = _lifetime.Token;
        var now = DateTimeOffset.UtcNow;
        try
        {
            if (IsBlackboxApiLockedActive(now))
            {
                if (!_disposed && _trayMonitoring && _useLightweightFallback)
                {
                    ApplyHookEvidence();
                    ApplyLightweightActivityAndFindings(now);
                }

                return;
            }

            var audit = await LoadActivityAsync(full: false, token).ConfigureAwait(true);
            if (!_disposed && _trayMonitoring && audit is not null)
            {
                ApplyPolledActivity(audit, DateTimeOffset.UtcNow);
            }
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or
                     InvalidDataException or System.Text.Json.JsonException ||
                     (_disposed && exception is OperationCanceledException or ObjectDisposedException) ||
                     (exception is ObjectDisposedException && !_trayMonitoring))
        {
            if (IsSessionLockedException(exception))
            {
                MarkBlackboxApiLocked(now);
            }

            if (!_disposed && _trayMonitoring && _useLightweightFallback)
            {
                ApplyHookEvidence();
                ApplyLightweightActivityAndFindings(DateTimeOffset.UtcNow);
            }
        }
        finally
        {
            _refreshing = false;
        }
    }

    private void ApplyPolledActivity(BlackboxAuditPage audit, DateTimeOffset checkedAt)
    {
        if (_activityInitialized)
        {
            MergeActivity(audit);
        }
        else
        {
            ApplyActivity(audit);
            _activityInitialized = true;
        }

        _lastActivityRefresh = checkedAt;
    }

    [RelayCommand]
    private async Task RefreshAllAsync()
    {
        ClearBlackboxApiLocked();
        await Security.RefreshCommand.ExecuteAsync(null).ConfigureAwait(true);
        _activityInitialized = false;
        _lastActivityRefresh = DateTimeOffset.MinValue;
        await RefreshAsync().ConfigureAwait(true);
    }

    private void ApplyHealth(JsonObject settings, JsonObject graph)
    {
        var mode = ReadString(settings, "mode") ?? "unknown";
        UpdateBlackboxSharing(settings);
        BlackboxHealthText = _blackboxSharingKnown
            ? $"Dashboard online · mode {mode} · Blackbox automatic sharing {(BlackboxAutomaticSharing ? "ON" : "off")}"
            : $"Dashboard online · mode {mode} · Blackbox sharing status unavailable";

        var dkgUrl = ReadString(graph, "dkg_url") ?? "unknown";
        var reachable = ReadBool(graph, "node_reachable", false);
        IsBlackboxDkgReachable = reachable;
        DkgHealthText = $"Blackbox DKG: {dkgUrl} · {(reachable ? "reachable" : "offline")}";

        var dkgModule = Security.Modules.FirstOrDefault(module => module.Name == "OriginTrail DKG");
        LockTierDkgHealthText = dkgModule is null
            ? "DKG: unknown"
            : $"DKG: {dkgModule.Status} · {dkgModule.Detail}";

        var ruleset = graph["ruleset"] as JsonObject;
        var verified = ReadInt(ruleset, "injection") + ReadInt(ruleset, "escalation") +
                       ReadInt(ruleset, "dependency") + ReadInt(ruleset, "fileaccess") +
                       ReadInt(ruleset, "skill") + ReadInt(ruleset, "ioc");
        var community = ReadInt(graph, "community");
        GraphHealthText = $"Verified graph: {verified} rule(s) · community: {community}";

        var lastSync = ReadString(graph, "last_sync");
        HealthStatusText = reachable
            ? $"Blackbox dashboard and DKG are reachable. Last sync: {lastSync ?? "not reported"}."
            : "Dashboard is online, but its configured DKG node is offline. Local rules may still protect; verified graph coverage is not synchronized.";
    }

}

public sealed record AgentSessionRow(
    string Provider,
    string Title,
    string Workspace,
    string LastSeen,
    bool Live)
{
    public string LiveText => Live ? "live" : "not running";

    public string LiveTooltip => Live
        ? "Session data was updated within the last 5 minutes, or its host process is running."
        : "Historical session: no update in the last 5 minutes and no visible host process. The session data is kept.";
}

public sealed record AgentSessionGroup(string Provider, IReadOnlyList<AgentSessionRow> Sessions);

public sealed record ActivityDetailRow(string Label, string Value);
