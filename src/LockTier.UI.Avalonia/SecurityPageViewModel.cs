// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using LockTier.Contracts;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Community;
using LockTier.Contracts.Files;
using LockTier.Contracts.Firewall;
using LockTier.Contracts.Modules;
using LockTier.Contracts.Reputation;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>One loopback probe sample for the activity strip.</summary>
public sealed record ModuleActivity(DateTimeOffset At, bool DkgConnected, bool BlackboxConnected);

/// <summary>One square in the module health strip; placeholders keep the 30-check window visible.</summary>
public sealed record ModuleHealthSlot(bool HasSample, bool DkgConnected, bool BlackboxConnected)
{
    public bool DkgOn => HasSample && DkgConnected;

    public bool DkgOff => HasSample && !DkgConnected;

    public bool BlackboxOn => HasSample && BlackboxConnected;

    public bool BlackboxOff => HasSample && !BlackboxConnected;

    public bool IsPlaceholder => !HasSample;
}

/// <summary>Status of one optional security or intelligence module.</summary>
public sealed record SecurityModule(
    string Name,
    string Status,
    string Detail,
    string Glyph,
    bool IsConnected = false,
    bool CanAct = false,
    string ActionLabel = "Install",
    bool CanUninstall = false,
    bool CanSetMode = false,
    bool CanRepair = false)
{
    public bool IsAgentModule => Name is "Blackbox" or "OriginTrail DKG";

    public bool IsSecurityModule => Name is "Reputation provider" or "Community feed";

    public bool IsIntegrationsTabModule => IsAgentModule || IsSecurityModule;

    /// <summary>
    /// The Segoe MDL2 glyph on Windows. Other platforms have no font with those private-use code
    /// points (they render as boxes), so they show the module's initial instead.
    /// </summary>
    public string DisplayGlyph =>
        OperatingSystem.IsWindows() || Glyph.Length == 0 || Glyph[0] < '\uE000' || Glyph[0] > '\uF8FF'
            ? Glyph
            : Name.Length > 0 ? Name[..1] : string.Empty;

    public bool IsBlackbox => Name == "Blackbox";

    public bool IsChecking => string.Equals(Status, "CHECKING", StringComparison.OrdinalIgnoreCase);

    public bool IsDisconnected => !IsConnected && !IsChecking && !string.Equals(Status, "CONFIGURED", StringComparison.OrdinalIgnoreCase);
}

public sealed partial class FileScanRow : ObservableObject
{
    public FileScanRow(FileScanEntry entry)
    {
        Path = entry.Path;
        Name = System.IO.Path.GetFileName(entry.Path);
        SizeBytes = entry.SizeBytes;
        Sha256 = entry.Sha256;
        SkippedReason = entry.SkippedReason;
        _verdictText = entry.Sha256 is null ? "Skipped" : "VT: Not checked";
    }

    public string Path { get; }

    public string Name { get; }

    public long SizeBytes { get; }

    public string? Sha256 { get; }

    public string? SkippedReason { get; }

    public bool HasHash => Sha256 is not null;

    public string SizeText => $"{SizeBytes:N0} B";

    public string HashText => Sha256 ?? SkippedReason ?? "—";

    public string StatusText => Sha256 is null ? "SKIPPED" : "HASHED";

    [ObservableProperty]
    private string _verdictText;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanBlockFromCommunity))]
    private bool _isCommunityMatch;

    [ObservableProperty]
    private string _communityText = string.Empty;

    public bool CanBlockFromCommunity =>
        IsCommunityMatch &&
        (OperatingSystem.IsWindows()
            ? Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            : System.IO.Path.IsPathRooted(Path));
}

public sealed record CommunityFeedRow(string Sha256, string Name, string Verdict, string Source);

/// <summary>One Hermes/OpenClaw workspace reported by the local Blackbox dashboard.</summary>
public sealed record ProtectedAgent(string Kind, string Target, string Status, string Detail)
{
    public string KindText => Kind.ToLowerInvariant() switch
    {
        "hermes" => "Hermes",
        "openclaw" => "OpenClaw",
        "opencode" => "OpenCode",
        "openchamber" => "OpenChamber",
        "codex" => "Codex",
        "claude" => "Claude Code",
        "antigravity" => "Antigravity",
        "cursor" => "Cursor",
        "copilot" => "GitHub Copilot CLI",
        "gemini" => "Gemini CLI",
        "windsurf" => "Windsurf Cascade",
        "cline" => "Cline",
        "zcode" => "ZCode",
        "deepseek" => "DeepSeek Harness",
        "t3code" => "T3 Code",
        _ => Kind,
    };

    public string TargetText => string.IsNullOrWhiteSpace(Target) ? "No workspace detected" : Target;

    /// <summary>
    /// Human-readable state. A configured hook is "HOOKED" until runtime evidence proves that it
    /// reached the local guard; it then becomes "CONNECTED". Blackbox-attached Hermes/OpenClaw
    /// workspaces keep the stronger "PROTECTED" label.
    /// </summary>
    public string DisplayStatus => Status switch
    {
        "HOOK INSTALLED" => "HOOKED",
        "HOOK LOADED" => "CONNECTED",
        "VERIFIED BLOCKING" => "VERIFIED",
        _ => Status,
    };

    public bool IsProtected => Status == "PROTECTED";

    /// <summary>
    /// Traffic-light tone for the status badge. Green means the hook is loaded or verified,
    /// orange means it is installed but still needs trust or a test, red means the guard failed.
    /// </summary>
    public bool ToneOk => Status is "PROTECTED" or "VERIFIED BLOCKING" or "HOOK LOADED" or "HOOK INSTALLED";

    public bool ToneWarn => Status is "DEGRADED" or "TRUST REQUIRED" or "DETECTED" or "AUDIT ONLY" or "TESTING";

    public bool ToneFail => Status is "OFFLINE" or "FAIL" or "NOT CONNECTED";

    public bool ToneIdle => !ToneOk && !ToneWarn && !ToneFail;

    public string ToneHint => Status switch
    {
        "PROTECTED" or "VERIFIED BLOCKING" or "HOOK LOADED" => "Hooked and reachable; the guard answered the canary test.",
        "HOOK INSTALLED" => "Hook installed but not proven. Run Test hook; a passing test turns this green.",
        "TRUST REQUIRED" => "Installed but not trusted by the host yet. Trust it, then test.",
        "DETECTED" => "Agent detected without an LockTier hook. Install/repair hooks.",
        "AUDIT ONLY" => "The hook answered but nothing was blocked. Use block mode, then test again.",
        "DEGRADED" => "The hook reached the guard but the guard failed. Fail-open means no protection.",
        "OFFLINE" => "Blackbox is offline, so the hook cannot answer.",
        "TESTING" => "Hook test is running.",
        _ => "Not detected on this machine.",
    };

    public bool CanTest => Kind is "opencode" or "openchamber" or "codex" or "claude" or "antigravity" or "cursor" or "copilot" or "gemini" or "windsurf" or "cline" or "zcode" or "deepseek" or "t3code";

    public string TestResult { get; init; } = string.Empty;

    public bool ProcessRunning { get; init; }

    public bool TrustRequired { get; init; }
}

/// <summary>
/// Security page. Optional modules are read-only status probes; install buttons launch the official
/// third-party installer only after an explicit warning. LockTier does not stop or control a module.
/// </summary>
public sealed partial class SecurityPageViewModel : PageViewModel, IDisposable
{
    private readonly OptionalModuleProbe _probe;

    private bool _blackboxRelayEnabled = LoadRelayEnabled("blackbox", defaultValue: true) && !IsStrictOfflineActive();

    private bool _dkgRelayEnabled = LoadRelayEnabled("dkg", defaultValue: true) && !IsStrictOfflineActive();

    private readonly OptionalModuleInstaller _installer = new();

    private readonly OptionalModuleUninstaller _uninstaller = new();

    private readonly BlackboxModeStore _blackboxMode = new();

    private readonly BoundedHistory<ModuleActivity> _activityHistory = new(30);

    private readonly ReputationSettingsStore _reputationStore;

    private readonly VirusTotalClient _virusTotal = new();

    private readonly CommunityFeedSettingsStore _communityStore;

    private readonly CommunityFeedClient _communityClient = new();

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

    private static long _nextMembridgeProbeAtMs;
    private static int _consecutiveMembridgeMisses;

    private readonly HttpClient _blackboxClient = OptionalModuleProbe.CreateLoopbackHttpClient(TimeSpan.FromSeconds(4));

    private readonly OpenCodeProtection _openCodeProtection = new();

    private readonly CodexProtection _codexProtection = new();

    private readonly ClaudeProtection _claudeProtection = new();

    private readonly AntigravityProtection _antigravityProtection = new();

    private readonly CursorProtection _cursorProtection = new();

    private readonly CopilotProtection _copilotProtection = new();

    private readonly GeminiProtection _geminiProtection = new();

    private readonly WindsurfProtection _windsurfProtection = new();

    private readonly ClineProtection _clineProtection = new();

    private readonly ZCodeProtection _zCodeProtection = new();

    private readonly DeepSeekProtection _deepSeekProtection = new();

    private readonly T3CodeProtection _t3CodeProtection = new();

    private readonly AgentHookProbe _agentHookProbe = new();

    private readonly UserStateProtection _userStateProtection = new();

    private readonly AgentEvidenceStore _agentEvidence = new();

    private static readonly TimeSpan EvidenceLifetime = TimeSpan.FromMinutes(5);

    private readonly HashSet<string> _verifiedBlockingAgents = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Agents whose last manual hook test did not run or failed; kept red until a test passes.</summary>
    private readonly HashSet<string> _failedHookTests = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Agents whose test proved the hook reaches the guard; kept green as CONNECTED.</summary>
    private readonly HashSet<string> _loadedHookAgents = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>True when the local Blackbox probe detected v1.10+ session_gate (HTTP 401/403 on graph-status with /api/health 200).</summary>
    public bool IsBlackboxApiLocked { get; private set; }

    private bool IsAuditOnly => string.Equals(BlackboxModeText, "audit", StringComparison.OrdinalIgnoreCase);

    private bool IsGuardOff => string.Equals(BlackboxModeText, "off", StringComparison.OrdinalIgnoreCase);

    /// <summary>True when the DKG CLI exists and its <c>config.json</c> has been initialized.</summary>
    private bool IsDkgRuntimeReady => _installer.IsDkgAvailable && _installer.IsDkgInitialized();

    private ReputationSettings _reputationSettings = new(false, string.Empty);

    private CommunityFeedSettings _communitySettings = new(false, string.Empty, string.Empty);

    private bool _communityConnected;
    private Task? _communityLoadTask;
    private readonly HashSet<string> _notifiedCommunityHashes = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>How often a module that is installed but down is started again this session.</summary>
    private static readonly TimeSpan AutoStartRetryInterval = TimeSpan.FromMinutes(3);

    private const int MaxAutoStartAttempts = 5;

    private DateTimeOffset _lastDkgStartAttempt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastBlackboxStartAttempt = DateTimeOffset.MinValue;
    private int _dkgStartAttempts;
    private int _blackboxStartAttempts;
    private const string StartingDkg = "Starting the installed DKG node...";
    private const string StartingBlackbox = "Starting the installed Blackbox dashboard...";
    private readonly CancellationTokenSource _lifetime = new();
    private readonly IUiTimer _moduleTimer;
    private bool _presentationVisible = true;
    private Action? _openDeepScanner;
    private NeuralGuardClient? _neuralClient;

    public void AttachOpenDeepScanner(Action openDeepScanner) => _openDeepScanner = openDeepScanner;

    public void AttachNeuralClient(NeuralGuardClient? neuralClient)
    {
        _neuralClient = neuralClient;
        NotifyFeedStatuses();
    }

    [ObservableProperty]
    private int _selectedIntegrationsTab;

    public bool IsModulesTab => SelectedIntegrationsTab == 0;
    public bool IsFeedsTab => SelectedIntegrationsTab == 1;

    partial void OnSelectedIntegrationsTabChanged(int value)
    {
        OnPropertyChanged(nameof(IsModulesTab));
        OnPropertyChanged(nameof(IsFeedsTab));
        if (value == 1)
        {
            NotifyFeedStatuses();
        }
    }

    [RelayCommand]
    private void ShowModulesTab() => SelectedIntegrationsTab = 0;

    [RelayCommand]
    private void ShowFeedsTab() => SelectedIntegrationsTab = 1;

    [RelayCommand]
    private void OpenDeepScanner() => _openDeepScanner?.Invoke();

    public string YaraForgeStatusText
    {
        get
        {
            if (_neuralClient is { IsRunning: true })
            {
                var source = string.IsNullOrWhiteSpace(_neuralClient.LastYaraRulesSource)
                    ? "built-in"
                    : _neuralClient.LastYaraRulesSource;
                return $"Active via locktier-neurald (YARA-X · rules source: {source}) · 0 API keys.";
            }

            if (HasLocalYaraBundle())
            {
                return "Local YARA-X rules bundle found on disk · sidecar idle (starts on demand for Deep Scanner, 0 API keys).";
            }

            return "YARA-X built-in high-signal rules ready (sidecar idle) · optional signed YARA Forge Core supported in local data directory (0 API keys).";
        }
    }

    public string Ember2024StatusText
    {
        get
        {
            if (_neuralClient?.LastEmberLoaded == true)
            {
                return "Active in memory — EMBER2024 ONNX loaded in locktier-neurald (auto-unloads to 0 MB idle after 60s).";
            }

            if (HasLocalEmberBundle())
            {
                return "Installed locally (0 MB idle RSS — lazy-loaded on demand during Deep Scanner runs).";
            }

            return "Not installed locally (0 MB idle RSS; optional signed EMBER2024 ONNX bundle supported at guard.opendkg.org/v1/scanner/ember2024/).";
        }
    }

    public string CirclNsrlStatusText => IsStrictOfflineActive()
        ? "Paused — Strict Offline Mode is active (zero outbound CIRCL NSRL hash lookups)."
        : "Active — CIRCL Hashlookup (NSRL) zero-key hash-only known-good FP killer (strictly honors LOCKTIER_OFFLINE=1 & MDM ForceStrictOffline).";

    public string OsvFeedStatusText => IsStrictOfflineActive()
        ? "Paused — Strict Offline Mode is active (zero outbound OSV.dev advisory queries)."
        : "Active — OSV.dev Batch API zero-key lockfile CVE scanner (package name + version only, Strict-Offline safe).";

    private void NotifyFeedStatuses()
    {
        OnPropertyChanged(nameof(YaraForgeStatusText));
        OnPropertyChanged(nameof(Ember2024StatusText));
        OnPropertyChanged(nameof(CirclNsrlStatusText));
        OnPropertyChanged(nameof(OsvFeedStatusText));
    }

    internal static IReadOnlyList<string> GetLocalLockTierDataRoots(
        string? localAppDataOverride = null,
        string? homeOverride = null,
        bool? isMacOsOverride = null)
    {
        var roots = new List<string>(2);
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

        var localAppData = localAppDataOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            roots.Add(Path.Combine(localAppData, "LockTier"));
        }

        var isMacOs = isMacOsOverride ?? OperatingSystem.IsMacOS();
        if (isMacOs)
        {
            var home = homeOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (string.IsNullOrWhiteSpace(home))
            {
                home = Environment.GetEnvironmentVariable("HOME");
            }

            if (!string.IsNullOrWhiteSpace(home))
            {
                var macRoot = Path.Combine(home, "Library", "Application Support", "LockTier");
                if (!roots.Any(r => string.Equals(r, macRoot, comparison)))
                {
                    roots.Add(macRoot);
                }
            }
        }

        return roots;
    }

    internal bool HasLocalYaraBundle(
        string? localAppDataOverride = null,
        string? homeOverride = null,
        bool? isMacOsOverride = null)
    {
        try
        {
            var roots = GetLocalLockTierDataRoots(localAppDataOverride, homeOverride, isMacOsOverride);
            foreach (var root in roots)
            {
                var yaraDirs = new[]
                {
                    Path.Combine(root, "yara-rules"),
                    Path.Combine(root, "yara"),
                    Path.Combine(root, "scanner", "yara"),
                };

                foreach (var dir in yaraDirs)
                {
                    if (Directory.Exists(dir) &&
                        (Directory.EnumerateFiles(dir, "*.yar", SearchOption.TopDirectoryOnly).Any() ||
                         Directory.EnumerateFiles(dir, "*.yara", SearchOption.TopDirectoryOnly).Any()))
                    {
                        return true;
                    }
                }
            }
        }
        catch
        {
        }

        return false;
    }

    internal bool HasLocalEmberBundle(
        string? localAppDataOverride = null,
        string? homeOverride = null,
        bool? isMacOsOverride = null)
    {
        try
        {
            var candidates = new List<string>();
            foreach (var root in GetLocalLockTierDataRoots(localAppDataOverride, homeOverride, isMacOsOverride))
            {
                candidates.Add(Path.Combine(root, "scanner", "ember2024", "ember2024.onnx"));
                candidates.Add(Path.Combine(root, "models", "ember2024", "ember2024.onnx"));
            }

            var modelDir = _neuralClient?.ResolveModelDirectory();
            if (!string.IsNullOrWhiteSpace(modelDir))
            {
                candidates.Add(Path.Combine(modelDir, "ember2024.onnx"));
                candidates.Add(Path.Combine(modelDir, "ember2024", "ember2024.onnx"));
            }

            return candidates.Any(File.Exists);
        }
        catch
        {
            return false;
        }
    }

    private bool _disposed;
    private readonly IUserInteraction _ui;
    private readonly ISecurityDialogService _dialogs;
    private readonly IShellActions _shell;
    private readonly ConnectionActionService _actions;

    public SecurityPageViewModel(
        IUserInteraction ui,
        ISecurityDialogService dialogs,
        IApiKeyProtector protector,
        IUiTimerFactory timers,
        IShellActions shell,
        IServiceRequestClient? serviceClient = null,
        ILoopbackListenerInspector? listenerInspector = null)
        : base("Integrations", "Optional modules, API keys and integration health", "\uE8D7")
    {
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(dialogs);
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentNullException.ThrowIfNull(timers);
        ArgumentNullException.ThrowIfNull(shell);
        _ui = ui;
        _dialogs = dialogs;
        _shell = shell;
        _actions = new ConnectionActionService(serviceClient, _ui, new UnsupportedProcessActions());
        _probe = new OptionalModuleProbe(listenerInspector: listenerInspector);
        _reputationStore = new ReputationSettingsStore(protector);
        _communityStore = new CommunityFeedSettingsStore(protector);

        _reputationSettings = _reputationStore.Load();
        _communitySettings = _communityStore.Load();
        _communityConnected = IsBundledStarterAvailable();
        _blackboxModeText = ResolveEffectiveGuardMode(legacyBlackboxConnected: false);
        Modules = [];
        SeedCheckingState();

        if (_communitySettings.Enabled && !string.IsNullOrWhiteSpace(_communitySettings.Url))
        {
            _ = RefreshCommunityAsync();
        }

        _moduleTimer = timers.Create(TimeSpan.FromSeconds(15));
        _moduleTimer.Tick += (_, _) => _ = RefreshCoreAsync(includeAgentDetails: _presentationVisible);
        if (!DistributionContext.IsStorePackage)
        {
            _moduleTimer.Start();
        }

        SyncModuleHealth();
        _ = RefreshAsync();
    }

    /// <summary>Fixed window of module health squares, oldest on the left.</summary>
    public const int ModuleHealthWindow = 30;

    public ObservableCollection<ModuleHealthSlot> ModuleHealthSlots { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DkgChecking))]
    [NotifyPropertyChangedFor(nameof(DkgDisconnected))]
    private string _dkgBrandLabel = "OriginTrail DKG · checking";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(BlackboxChecking))]
    [NotifyPropertyChangedFor(nameof(BlackboxDisconnected))]
    private string _blackboxBrandLabel = "Umanitek Blackbox · checking";

    private const int ModuleTransientFailureThreshold = 3;
    private int _consecutiveDkgFailures;
    private int _consecutiveBlackboxFailures;
    private OptionalModuleStatus? _lastConnectedDkg;
    private OptionalModuleStatus? _lastConnectedBlackbox;
    private bool _blackboxLegacyConnected;
    private bool _dkgLegacyConnected;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DkgHealthLabel))]
    [NotifyPropertyChangedFor(nameof(DkgChecking))]
    [NotifyPropertyChangedFor(nameof(DkgDisconnected))]
    private bool _dkgConnected;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(BlackboxHealthLabel))]
    [NotifyPropertyChangedFor(nameof(BlackboxChecking))]
    [NotifyPropertyChangedFor(nameof(BlackboxDisconnected))]
    private bool _blackboxConnected;

    [ObservableProperty]
    private string _moduleActivitySummary = "No health samples yet.";

    public string DkgHealthLabel => DkgConnected ? "CONNECTED" : "NOT CONNECTED";

    public string BlackboxHealthLabel => BlackboxConnected ? "CONNECTED" : "NOT CONNECTED";

    public bool DkgChecking => !DkgConnected && DkgBrandLabel.Contains("checking", StringComparison.OrdinalIgnoreCase);

    public bool DkgDisconnected => !DkgConnected && !DkgChecking;

    public bool BlackboxChecking => !BlackboxConnected && BlackboxBrandLabel.Contains("checking", StringComparison.OrdinalIgnoreCase);

    public bool BlackboxDisconnected => !BlackboxConnected && !BlackboxChecking;

    public ObservableCollection<SecurityModule> Modules { get; }

    public ObservableCollection<ModuleActivity> Activity { get; } = [];

    public ObservableCollection<FileScanRow> FileScanResults { get; } = [];

    public ObservableCollection<CommunityFeedRow> CommunityEntries { get; } = [];

    public ObservableCollection<ProtectedAgent> ProtectedAgents { get; } = [];

    public bool IsAgentProtectionAvailable => !DistributionContext.IsStorePackage;

    [ObservableProperty]
    private string _fileScanStatus = "No folder scanned.";

    [ObservableProperty]
    private bool _hasCommunityMatches;

    [ObservableProperty]
    private bool _hasScanCommunityNotice;

    [ObservableProperty]
    private string _communityMatchesText = "No community feed matches in the scanned files.";

    [ObservableProperty]
    private string _communityStatusText = "Not configured.";

    [ObservableProperty]
    private string _agentsStatusText = "Blackbox is not connected; no agent protection status is available.";

    [ObservableProperty]
    private bool _isScanning;

    [ObservableProperty]
    private bool _isFetchingCommunity;

    [ObservableProperty]
    private bool _isCheckingHash;

    public bool IsReputationConfigured =>
        _reputationSettings.Enabled && !string.IsNullOrWhiteSpace(_reputationSettings.ApiKey);

    public string ReputationDropHint => IsReputationConfigured
        ? "Drop a file or folder here — SHA-256 hashed locally and auto-checked on VirusTotal & Community feed (zero files uploaded)."
        : "Drop a file or folder here — SHA-256 hashed locally and checked on Community feed (zero files uploaded; add a free VirusTotal API key above for online lookup).";

    private string ReputationStatus => IsReputationConfigured
        ? "CONFIGURED"
        : "NOT CONFIGURED";

    public string ReputationDetail => IsReputationConfigured
        ? $"Hash-only VirusTotal lookups enabled; the API key is stored with {PlatformText.SecretStore}."
        : "Optional hash-only VirusTotal lookups. You can get a free personal API key at virustotal.com and paste it via Configure.";

    private bool IsCommunityConfigured =>
        _communitySettings.Enabled && !string.IsNullOrWhiteSpace(_communitySettings.Url);

    private bool IsStarterFeed =>
        string.Equals(_communitySettings.Url, CommunityFeedSettingsStore.StarterFeedUrl, StringComparison.OrdinalIgnoreCase);

    private bool IsBundledStarterAvailable() =>
        IsCommunityConfigured &&
        IsStarterFeed &&
        File.Exists(Path.Combine(AppContext.BaseDirectory, "community", "feed.json"));

    private string CommunityStatus => IsCommunityConfigured && _communityConnected
        ? "CONNECTED"
        : IsCommunityConfigured ? "CONFIGURED" : "NOT CONFIGURED";

    private string CommunityDetail => IsCommunityConfigured && _communityConnected
        ? IsStarterFeed
            ? "Bundled starter feed loaded; entries are evidence, not a verdict."
            : "HTTPS feed loaded; entries are evidence, not a verdict."
        : IsCommunityConfigured
            ? IsStarterFeed
                ? "Bundled starter feed configured; waiting for the first refresh."
                : "HTTPS feed configured; entries are evidence, not a verdict."
            : "No community report is fetched, verified or published.";

    [ObservableProperty]
    private bool _isBusy;

    /// <summary>One install/repair/start flow at a time, so module port checks stay meaningful.</summary>
    private bool _moduleActionRunning;

    [ObservableProperty]
    private string _lastCheckedText = "Not checked yet";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasInstallStatus))]
    private string _installStatusText = string.Empty;

    public bool HasInstallStatus => !string.IsNullOrWhiteSpace(InstallStatusText);

    [ObservableProperty]
    private string _blackboxModeText = "audit";

    /// <summary>Block is the only mode that refuses an action; the card shows it as the active one.</summary>
    public bool BlackboxModeIsBlock => !IsAuditOnly && !IsGuardOff;

    public bool BlackboxModeIsAudit => IsAuditOnly;

    public bool BlackboxModeIsOff => IsGuardOff;

    public string BlackboxModeExplanation => IsGuardOff
        ? "Agent Guard is paused (Off). Native hooks and Neural Pre-Exec pass tool calls through without blocking until you switch back to Block or Audit."
        : IsAuditOnly
            ? "Audit records every guarded action but blocks nothing. Switch to Block before you rely on agent protection."
            : "Block refuses proven prompt injection, tool escalation and protected credential/file reads. Local blocking works without the DKG node.";

    public string ModuleDependencyNote =>
        "Blackbox blocks locally on its own. The DKG node adds shared-graph evidence: indicators corroborated " +
        "by other nodes, and publishing your signed, redacted sightings. If DKG is down, local blocking keeps " +
        "working but the graph stays offline and new verified indicators are not received.";

    partial void OnBlackboxModeTextChanged(string value)
    {
        OnPropertyChanged(nameof(BlackboxModeIsBlock));
        OnPropertyChanged(nameof(BlackboxModeIsAudit));
        OnPropertyChanged(nameof(BlackboxModeIsOff));
        OnPropertyChanged(nameof(BlackboxModeExplanation));
    }

    public string StatusTitle
    {
        get
        {
            var connected = Modules.Count(module => module.IsConnected);
            return connected switch
            {
                0 => "Optional modules are off by design",
                1 => "1 optional module connected",
                _ => $"{connected} optional modules connected",
            };
        }
    }

    public string StatusBadge => Modules.Any(module => module.IsConnected) ? "CONNECTED" : "OFFLINE";

    public string StatusText => DistributionContext.IsStorePackage
        ? "Microsoft Store build: optional third-party modules and agent hooks are not included. Core local security features remain available."
        : Modules.Any(module => module.IsConnected)
            ? "LockTier reads loopback status. Install buttons open the official third-party installer only after confirmation."
            : "The standard build is local and offline. Use Install to open the official third-party installer after confirmation.";

    public string AgentStatusTitle
    {
        get
        {
            if (DistributionContext.IsStorePackage)
            {
                return "Agent protection is not included";
            }

            var connected = Modules.Count(module => module.IsAgentModule && module.IsConnected);
            return connected switch
            {
                0 => "No agents connected",
                1 => "1 agent connected",
                _ => $"{connected} agents connected",
            };
        }
    }

    public bool IsAgentConnected => Modules.Any(module => module.IsAgentModule && module.IsConnected);

    public string AgentStatusBadge => DistributionContext.IsStorePackage
        ? "NOT INCLUDED"
        : IsAgentConnected
            ? "CONNECTED"
            : "OFFLINE";

    public string AgentStatusText => DistributionContext.IsStorePackage
        ? "Microsoft Store build: optional DKG/Blackbox modules and agent hooks are excluded."
        : "DKG and Blackbox status, install actions and the workspaces they report. " +
          "OpenCode, OpenChamber, Codex, Claude Code, Cursor, GitHub Copilot CLI, Gemini CLI, Windsurf Cascade, Cline, ZCode, DeepSeek Harness and Hermes are listed below; an installed hook is not proof of runtime blocking.";

    public string AgentHookInstallHint => DistributionContext.IsStorePackage
        ? "Agent hook installation is not available in the Microsoft Store build."
        : "Status refresh is read-only. LockTier provisions LockTier-managed hooks for detected harnesses at startup; " +
          "Install/Repair hooks can force a repair. Partial installation leaves all agent hook files unchanged.";

    public string SecurityStatusTitle
    {
        get
        {
            var connected = Modules.Count(module => module.IsIntegrationsTabModule && module.IsConnected);
            return connected switch
            {
                0 => "Optional integrations are offline",
                1 => "1 integration connected",
                _ => $"{connected} integrations connected",
            };
        }
    }

    public bool IsSecurityConnected => Modules.Any(module => module.IsIntegrationsTabModule && module.IsConnected);

    public string SecurityStatusBadge => IsSecurityConnected
        ? "CONNECTED"
        : "OFFLINE";

    public string SecurityStatusText => DistributionContext.IsStorePackage
        ? "Optional threat feeds and hash-only API keys. Local file, process & dependency scanning lives in Deep Scanner; agent protection is not included in the Microsoft Store build."
        : "Optional modules, relays, threat feeds and hash-only API keys. Local file, process & dependency scanning lives in Deep Scanner.";

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _moduleTimer.StopTimer();
        _moduleTimer.Dispose();
        try { _lifetime.Cancel(); } catch (ObjectDisposedException) { }
        try { _lifetime.Dispose(); } catch (ObjectDisposedException) { }
        _probe.Dispose();
        _virusTotal.Dispose();
        _communityClient.Dispose();
        _blackboxClient.Dispose();
    }

    internal void SetPresentationVisible(bool visible)
    {
        if (_presentationVisible == visible || _disposed)
        {
            return;
        }

        _presentationVisible = visible;
        _moduleTimer.Interval = TimeSpan.FromSeconds(visible ? 15 : 60);
        if (visible)
        {
            _ = RefreshAsync();
        }
    }

    [RelayCommand]
    private Task RefreshAsync() => RefreshCoreAsync(includeAgentDetails: true);

    private async Task RefreshCoreAsync(bool includeAgentDetails)
    {
        if (IsBusy || _disposed)
        {
            return;
        }

        CancellationToken cancellationToken;
        try
        {
            cancellationToken = _lifetime.Token;
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        IsBusy = true;

        try
        {
            if (IsStrictOfflineActive())
            {
                _blackboxRelayEnabled = false;
                _dkgRelayEnabled = false;
            }

            if (DistributionContext.IsStorePackage)
            {
                Rebuild(
                    StoreModule("DKG is not included in the Microsoft Store build."),
                    StoreModule("Blackbox is not included in the Microsoft Store build."));
                ProtectedAgents.Clear();
                AgentsStatusText = AgentStatusText;
                LastCheckedText = $"Checked {DateTimeOffset.Now:HH:mm:ss}";
                Activity.Clear();
                return;
            }

            // Avoid blind TCP SynSent loops to 127.0.0.1:9200/9320/9700 when heavy local nodes are not installed.
            var dkgTask = _installer.IsDkgAvailable
                ? _probe.ProbeDkgAsync(cancellationToken)
                : Task.FromResult(new OptionalModuleStatus
                {
                    Status = "NOT RUNNING",
                    Detail = "Local heavy DKG node is not installed.",
                    IsConnected = false,
                });
            var blackboxDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier",
                "modules",
                "blackbox",
                "agent-blackbox");
            var blackboxTask = Directory.Exists(blackboxDir)
                ? _probe.ProbeBlackboxAsync(cancellationToken)
                : Task.FromResult(new OptionalModuleStatus
                {
                    Status = "NOT RUNNING",
                    Detail = "Local heavy Blackbox node is not installed.",
                    IsConnected = false,
                });

            await Task.WhenAll(dkgTask, blackboxTask).ConfigureAwait(true);

            cancellationToken.ThrowIfCancellationRequested();
            var dkg = dkgTask.Result;
            var blackbox = blackboxTask.Result;

            var legacyBlackboxConnected = blackbox.IsConnected;
            var legacyDkgConnected = dkg.IsConnected;
            _blackboxLegacyConnected = legacyBlackboxConnected;
            _dkgLegacyConnected = legacyDkgConnected;
            IsBlackboxApiLocked = string.Equals(blackbox.Status, "LOCKED_API", StringComparison.Ordinal);
            if (!_blackboxRelayEnabled)
            {
                _consecutiveBlackboxFailures = 0;
                _lastConnectedBlackbox = null;
                blackbox = new OptionalModuleStatus
                {
                    Status = "Disconnected",
                    Detail = "Blackbox Light Relay disconnected. Click Connect to reconnect.",
                    IsConnected = false,
                };
            }
            else if (!legacyBlackboxConnected)
            {
                blackbox = ResolveNativeGuardModuleStatus(blackbox);
            }

            if (_blackboxRelayEnabled)
            {
                if (blackbox.IsConnected)
                {
                    _consecutiveBlackboxFailures = 0;
                    _lastConnectedBlackbox = blackbox;
                }
                else if (_lastConnectedBlackbox is not null && ++_consecutiveBlackboxFailures < ModuleTransientFailureThreshold)
                {
                    blackbox = _lastConnectedBlackbox;
                }
                else if (!blackbox.IsConnected)
                {
                    _lastConnectedBlackbox = null;
                }
            }

            BlackboxModeText = ResolveEffectiveGuardMode(legacyBlackboxConnected);

            if (!_dkgRelayEnabled)
            {
                _consecutiveDkgFailures = 0;
                _lastConnectedDkg = null;
                dkg = new OptionalModuleStatus
                {
                    Status = "Disconnected",
                    Detail = "DKG Light Relay disconnected. Click Connect to reconnect.",
                    IsConnected = false,
                };
            }
            else if (!dkg.IsConnected)
            {
                dkg = await ResolveLightweightDkgModuleStatusAsync(dkg, cancellationToken).ConfigureAwait(true);
            }

            if (_dkgRelayEnabled)
            {
                if (dkg.IsConnected)
                {
                    _consecutiveDkgFailures = 0;
                    _lastConnectedDkg = dkg;
                }
                else if (_lastConnectedDkg is not null && ++_consecutiveDkgFailures < ModuleTransientFailureThreshold)
                {
                    dkg = _lastConnectedDkg;
                }
                else if (!dkg.IsConnected)
                {
                    _lastConnectedDkg = null;
                }
            }

            Rebuild(dkg, blackbox);
            if ((dkg.IsConnected && InstallStatusText == StartingDkg) ||
                (blackbox.IsConnected && InstallStatusText == StartingBlackbox))
            {
                InstallStatusText = string.Empty;
            }

            if (!_moduleActionRunning)
            {
                await TryStartInstalledDkgOnLaunchAsync(dkg).ConfigureAwait(true);
                cancellationToken.ThrowIfCancellationRequested();
            }

            if (!_moduleActionRunning)
            {
                await TryStartInstalledBlackboxOnLaunchAsync(blackbox).ConfigureAwait(true);
                cancellationToken.ThrowIfCancellationRequested();
            }

            LastCheckedText = $"Checked {DateTimeOffset.Now:HH:mm:ss}";
            if (includeAgentDetails)
            {
                await RefreshAgentsAsync(blackbox.IsConnected, cancellationToken).ConfigureAwait(true);
                ApplyHookTestStates();
            }

            AppendHealthSample(dkg.IsConnected, blackbox.IsConnected);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            IsBusy = false;
            if (!_disposed)
            {
                NotifyStatusProperties();
            }
        }
    }

    private static OptionalModuleStatus ResolveNativeGuardModuleStatus(OptionalModuleStatus fallback)
    {
        var mcpGuard = LiteModuleRuntime.FindMcpGuardExecutable();
        if (!string.IsNullOrWhiteSpace(mcpGuard))
        {
            LiteModuleRuntime.EnsureLocalGuardModeInitialized();
            var mode = LiteModuleRuntime.GetLocalGuardMode();
            return new OptionalModuleStatus
            {
                Status = "Connected",
                Detail = $"Native Agent Guard ({mode}) & LockTier MCP Guard active (lightweight mode — no legacy Python node needed).",
                IsConnected = true,
                Endpoint = "local (native)",
            };
        }

        if (LiteModuleRuntime.IsNativeAgentGuardAvailable())
        {
            LiteModuleRuntime.EnsureLocalGuardModeInitialized();
            var mode = LiteModuleRuntime.GetLocalGuardMode();
            return new OptionalModuleStatus
            {
                Status = "Connected",
                Detail = $"Native Agent Guard ({mode}), Layer 13 Neural Pre-Execution & Blackbox Light Relay active (zero heavy local server needed).",
                IsConnected = true,
                Endpoint = "local (native relay)",
            };
        }

        return fallback;
    }

    private static async Task<OptionalModuleStatus> ResolveLightweightDkgModuleStatusAsync(
        OptionalModuleStatus fallback,
        CancellationToken cancellationToken)
    {
        var offline = LiteModuleRuntime.IsStrictOfflineActive();
        var membridgeUp = false;
        var nowMs = Environment.TickCount64;
        if (nowMs >= Interlocked.Read(ref _nextMembridgeProbeAtMs))
        {
            membridgeUp = await LocalModuleRuntime
                .IsPortListeningAsync(LiteModuleRuntime.DefaultMembridgePort, timeoutMilliseconds: 500, cancellationToken)
                .ConfigureAwait(false);
            if (!membridgeUp && !offline)
            {
                _ = await Task.Run(() => LiteModuleRuntime.TryEnsureMembridgedStarted(), cancellationToken).ConfigureAwait(false);
                membridgeUp = await LocalModuleRuntime
                    .IsPortListeningAsync(LiteModuleRuntime.DefaultMembridgePort, timeoutMilliseconds: 500, cancellationToken)
                    .ConfigureAwait(false);
            }

            if (membridgeUp)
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

        if (offline)
        {
            return membridgeUp
                ? new OptionalModuleStatus
                {
                    Status = "Connected",
                    Detail = $"DKG Edge Lite (membridged) running locally on port {LiteModuleRuntime.DefaultMembridgePort}. Strict Offline Mode is active; relay checks are disabled.",
                    IsConnected = true,
                    Endpoint = $"http://127.0.0.1:{LiteModuleRuntime.DefaultMembridgePort}",
                }
                : fallback;
        }

        if (!ThreatSharingConsent.HasConsent())
        {
            return membridgeUp
                ? new OptionalModuleStatus
                {
                    Status = "Connected",
                    Detail = $"DKG Edge Lite (membridged) running locally on port {LiteModuleRuntime.DefaultMembridgePort}. OpenDKG Relay polling is off until opt-in sharing is enabled.",
                    IsConnected = true,
                    Endpoint = $"http://127.0.0.1:{LiteModuleRuntime.DefaultMembridgePort}",
                }
                : fallback;
        }

        try
        {
            using var relay = new LockTier.Contracts.Dkg.OpenDkgRelayClient(httpClient: PooledRelayHttpClient);
            var health = await relay.GetHealthAsync(cancellationToken).ConfigureAwait(false);
            if (health.Ok)
            {
                var detail = membridgeUp
                    ? $"DKG Edge Lite (port {LiteModuleRuntime.DefaultMembridgePort}) + OpenDKG Relay connected ({health.FindingsCount} shared finding(s))."
                    : $"OpenDKG Relay connected ({health.FindingsCount} shared finding(s); lightweight mode — no local Node.js node needed).";
                return new OptionalModuleStatus
                {
                    Status = "Connected",
                    Detail = detail,
                    IsConnected = true,
                    Endpoint = LockTier.Contracts.Dkg.OpenDkgRelayClient.DefaultRelayUrl,
                };
            }
        }
        catch (Exception exception) when (exception is
                     HttpRequestException or TaskCanceledException or OperationCanceledException or IOException or System.Text.Json.JsonException)
        {
        }

        if (membridgeUp)
        {
            return new OptionalModuleStatus
            {
                Status = "Connected",
                Detail = $"DKG Edge Lite (membridged) running locally on port {LiteModuleRuntime.DefaultMembridgePort}.",
                IsConnected = true,
                Endpoint = $"http://127.0.0.1:{LiteModuleRuntime.DefaultMembridgePort}",
            };
        }

        return fallback;
    }

    /// <summary>
    /// Starts an installed local DKG node once per session so the verified graph does not stay
    /// offline after LockTier restarts. A node that already answers is left untouched.
    /// </summary>
    private async Task TryStartInstalledDkgOnLaunchAsync(OptionalModuleStatus dkg)
    {
        if (IsStrictOfflineActive())
        {
            _dkgRelayEnabled = false;
            return;
        }

        if (dkg.IsConnected || DistributionContext.IsStorePackage || !IsDkgRuntimeReady)
        {
            return;
        }

        if (_dkgStartAttempts >= MaxAutoStartAttempts ||
            DateTimeOffset.UtcNow - _lastDkgStartAttempt < AutoStartRetryInterval)
        {
            return;
        }

        _lastDkgStartAttempt = DateTimeOffset.UtcNow;
        _dkgStartAttempts++;
        if (await Task.Run(_installer.StartDkg).ConfigureAwait(true) && !_disposed && !_moduleActionRunning)
        {
            InstallStatusText = StartingDkg;
            DkgBrandLabel = "OriginTrail DKG – starting";
        }
    }

    /// <summary>
    /// Starts an installed local Blackbox dashboard silently once per retry window so agent graph
    /// status does not stay offline after a restart, a crash or a power loss. A dashboard that
    /// already answers, or a port that is still binding, is left untouched.
    /// </summary>
    private async Task TryStartInstalledBlackboxOnLaunchAsync(OptionalModuleStatus blackbox)
    {
        if (IsStrictOfflineActive())
        {
            _blackboxRelayEnabled = false;
            return;
        }

        if (blackbox.IsConnected || DistributionContext.IsStorePackage ||
            !_uninstaller.IsBlackboxRuntimeInstalled)
        {
            return;
        }

        // Do not auto-spawn a half-installed legacy Blackbox/Hermes venv (which lacks DKG config
        // and immediately crashes with a flashing console window) when lightweight native guard is available.
        var blackboxDkgConfig = Path.Combine(_installer.BlackboxRoot, "agent-blackbox", ".dkg", "config.json");
        if (LiteModuleRuntime.IsNativeAgentGuardAvailable() && !File.Exists(blackboxDkgConfig))
        {
            return;
        }

        if (_blackboxStartAttempts >= MaxAutoStartAttempts ||
            DateTimeOffset.UtcNow - _lastBlackboxStartAttempt < AutoStartRetryInterval)
        {
            return;
        }

        _lastBlackboxStartAttempt = DateTimeOffset.UtcNow;
        _blackboxStartAttempts++;
        if (await Task.Run(_installer.StartBlackboxDashboard).ConfigureAwait(true) && !_disposed && !_moduleActionRunning)
        {
            InstallStatusText = StartingBlackbox;
            BlackboxBrandLabel = "Umanitek Blackbox – starting";
        }
    }

    public async Task<bool> TryEnsureBlackboxDashboardRunningAsync(CancellationToken cancellationToken = default)
    {
        if (IsStrictOfflineActive())
        {
            _blackboxRelayEnabled = false;
            return false;
        }

        if (await LocalModuleRuntime
                .IsPortListeningAsync(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 500, cancellationToken)
                .ConfigureAwait(true))
        {
            return true;
        }

        var started = await Task.Run(_installer.StartBlackboxDashboard, cancellationToken).ConfigureAwait(true);
        if (!started)
        {
            return false;
        }

        for (var i = 0; i < 15 && !cancellationToken.IsCancellationRequested; i++)
        {
            await Task.Delay(250, cancellationToken).ConfigureAwait(true);
            if (await LocalModuleRuntime
                    .IsPortListeningAsync(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 500, cancellationToken)
                    .ConfigureAwait(true))
            {
                return true;
            }
        }

        return await LocalModuleRuntime
            .IsPortListeningAsync(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 500, cancellationToken)
            .ConfigureAwait(true);
    }

    private void AppendHealthSample(bool dkgConnected, bool blackboxConnected)
    {
        // Manual refreshes can arrive between timer ticks without adding a second nearby sample.
        if (_activityHistory.Count > 0 &&
            DateTimeOffset.Now - _activityHistory.Items[^1].At < TimeSpan.FromSeconds(3))
        {
            return;
        }

        _activityHistory.Add(new ModuleActivity(DateTimeOffset.Now, dkgConnected, blackboxConnected));
        SyncModuleHealth();
    }

    private void SyncModuleHealth()
    {
        Activity.Clear();
        foreach (var sample in _activityHistory.Items)
        {
            Activity.Add(sample);
        }

        ModuleHealthSlots.Clear();
        foreach (var sample in _activityHistory.Items)
        {
            ModuleHealthSlots.Add(new ModuleHealthSlot(true, sample.DkgConnected, sample.BlackboxConnected));
        }

        for (var index = _activityHistory.Count; index < ModuleHealthWindow; index++)
        {
            ModuleHealthSlots.Add(new ModuleHealthSlot(false, false, false));
        }

        ModuleActivitySummary = Activity.Count == 0
            ? $"0/{ModuleHealthWindow} checks · waiting for the first probe"
            : $"{Activity.Count}/{ModuleHealthWindow} checks · DKG up {Activity.Count(sample => sample.DkgConnected)} · " +
              $"Blackbox up {Activity.Count(sample => sample.BlackboxConnected)} · " +
              $"last {Activity[^1].At.ToLocalTime():HH:mm:ss}";
    }

    private void ApplyBrandLabels(bool dkgConnected, bool blackboxConnected)
    {
        DkgConnected = dkgConnected;
        BlackboxConnected = blackboxConnected;
        DkgBrandLabel = dkgConnected
            ? (_dkgLegacyConnected
                ? "Powered by OriginTrail · DKG connected"
                : "OriginTrail DKG · Light Relay connected")
            : "OriginTrail DKG · not connected";
        BlackboxBrandLabel = blackboxConnected
            ? (_blackboxLegacyConnected
                ? "Blackbox by Umanitek · dashboard connected"
                : "Blackbox Light Relay · Native Guard connected")
            : "Umanitek Blackbox · not connected";
    }

    private void SetModuleActionLabel(string moduleName, string label)
    {
        for (var index = 0; index < Modules.Count; index++)
        {
            if (Modules[index].Name == moduleName)
            {
                Modules[index] = Modules[index] with { ActionLabel = label };
                return;
            }
        }
    }

    private async Task<bool> WaitForModuleStartAsync(string moduleName, int attempts = 12)
    {
        var token = _disposed ? CancellationToken.None : _lifetime.Token;
        for (var attempt = 0; attempt < attempts && !_disposed; attempt++)
        {
            try
            {
                await Task.Delay(2000, token).ConfigureAwait(true);
            }
            catch (OperationCanceledException)
            {
                return false;
            }

            if (_disposed)
            {
                return false;
            }

            await RefreshAsync().ConfigureAwait(true);

            var module = Modules.FirstOrDefault(item => item.Name == moduleName);
            if (module?.IsConnected == true)
            {
                return true;
            }

            // RefreshAsync rebuilds the module list, so keep the visible action label honest
            // while the external process is still starting.
            SetModuleActionLabel(moduleName, "Starting...");
        }

        SetModuleActionLabel(moduleName, "Start");
        return false;
    }

    private async Task<bool> EnsureModulePrerequisitesAsync(bool includeVcRedist, string moduleName)
    {
        var report = ModulePrerequisites.Probe();
        var missingVc = includeVcRedist && !OptionalModuleInstaller.HasVcRuntime();
        if (report.IsSatisfied && !missingVc)
        {
            return true;
        }

        var missingParts = new List<string>();
        if (!string.IsNullOrWhiteSpace(report.MissingSummary))
        {
            missingParts.Add(report.MissingSummary);
        }

        if (missingVc)
        {
            missingParts.Add("Visual C++ 2015-2022 Redistributable");
        }

        var summary = string.Join(", ", missingParts);
        InstallStatusText = $"Missing prerequisites: {summary}.";

        var rejectedPython = report.RejectedPythonVersions.Count == 0
            ? string.Empty
            : $"\n\nFound Python {string.Join(", ", report.RejectedPythonVersions)}, but Blackbox supports 3.11-3.13 only. " +
              "LockTier installs Python 3.12 and puts it first on the installer PATH.";

        var installNow = await _ui.ConfirmAsync(
            "Install prerequisites",
            $"The optional module installers need: {summary}.{rejectedPython}\n\n" +
            (OperatingSystem.IsWindows()
                ? $"Install them automatically now? LockTier uses winget when available and falls back to pinned, SHA-256 verified official installers (Node.js, Python 3.12, Git, VC++), then continues setting up {moduleName}."
                : $"Install them automatically now? LockTier installs pinned Node.js LTS (SHA-256 verified) and missing system tools via your package manager or official installers, then continues setting up {moduleName}."),
            "Install automatically",
            destructive: false,
            CancellationToken.None).ConfigureAwait(true);
        if (!installNow || _disposed)
        {
            if (!_disposed)
            {
                InstallStatusText = $"Prerequisites required before installing {moduleName}: {summary}.";
            }

            return false;
        }

        var fallbackLabel = moduleName.Equals("Blackbox", StringComparison.Ordinal)
            ? (_uninstaller.HasBlackboxFiles ? "Repair" : "Install")
            : (_uninstaller.HasDkgFiles ? "Repair" : "Install");
        SetModuleActionLabel(moduleName, "Installing tools...");
        InstallStatusText = $"Installing prerequisites ({summary})...";

        IProgress<string> progress = new Progress<string>(line =>
        {
            if (!_disposed && !string.IsNullOrWhiteSpace(line))
            {
                InstallStatusText = line;
            }
        });

        await Task.Run(
            () => _installer.InstallPrerequisitesAndWait(report, missingVc, line => progress.Report(line)),
            CancellationToken.None).ConfigureAwait(true);

        if (_disposed)
        {
            return false;
        }

        var refreshed = ModulePrerequisites.Probe();
        if (refreshed.IsSatisfied)
        {
            SetModuleActionLabel(moduleName, fallbackLabel);
            InstallStatusText = "Prerequisites installed. Continuing module setup...";
            return true;
        }

        SetModuleActionLabel(moduleName, fallbackLabel);
        InstallStatusText = _installer.LastError
            ?? $"Prerequisites still missing: {refreshed.MissingSummary}. Check internet access and try again.";
        return false;
    }

    [RelayCommand]
    private void Restart() => _shell.Restart();

}
