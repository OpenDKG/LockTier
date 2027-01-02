// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.IO;
using System.Net.Http;
using Avalonia.Controls;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts;
using LockTier.Contracts.Agents;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.Modules;
using LockTier.Contracts.NetworkRecovery;
using LockTier.Contracts.Protection;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Avalonia shell for the first migration slice. The WPF shell remains the reference until every
/// page is ported; this shell deliberately exposes only the pages that have real implementations.
/// </summary>
public sealed partial class ShellViewModel : ObservableObject, IDisposable
{
    private readonly ConnectionMonitor _monitor;
    private readonly TrafficEngine _traffic;
    private readonly ServiceStatusProbe? _serviceProbe;
    private readonly IServiceRequestClient? _serviceClient;
    private readonly IUserInteraction _ui;
    private readonly IShellActions _shellActions;
    private readonly IThemeService _theme;
    private readonly IUiModeService _uiMode;
    private readonly IVisualEffectsService _visualEffects;
    private readonly UpdateCheckService _updateChecker;
    private readonly bool _ownsUpdateChecker;
    private readonly IUiTimer _updateTimer;
    internal static readonly TimeSpan TrayProtectionPollInterval = TimeSpan.FromSeconds(15);
    private readonly IUiTimer _trayProtectionTimer;
    private readonly CancellationTokenSource _cancellation = new();
    private string? _announcedUpdateVersion;
    private DateTimeOffset _lastProbeUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _lastProtectionProbeUtc = DateTimeOffset.MinValue;
    private const int TransientProbeFailureThreshold = 3;
    private Task? _inFlightServiceProbe;
    private long _serviceProbeGeneration;
    private Task? _inFlightProtectionProbe;
    private int _consecutiveProtectionFailures;
    private int _consecutiveServiceFailures;
    private readonly ServiceReachabilityClient? _reachability;
    private bool _serviceUnreachable;
    private bool _updatingTheme;
    private bool _updatingFontPreset;
    private bool _updatingUiScale;
    private bool _disposed;
    private ProtectionStatus? _protection;
    private readonly HashSet<string> _notifiedPendingApps = new(StringComparer.OrdinalIgnoreCase);

    public ShellViewModel(
        IConnectionSnapshotSource source,
        IUiTimerFactory timers,
        ServiceStatusProbe? serviceProbe = null,
        IServiceRequestClient? serviceClient = null,
        IUserInteraction? userInteraction = null,
        IProcessActions? processActions = null,
        IThemeService? themeService = null,
        IAutostartService? autostartService = null,
        IApiKeyProtector? apiKeyProtector = null,
        IDnsAdapterHelper? dnsAdapterHelper = null,
        ISecurityDialogService? securityDialogs = null,
        IShellActions? shellActions = null,
        IBlackboxDialogService? blackboxDialogs = null,
        IAgentSessionSource? agentSessions = null,
        IVisualEffectsService? visualEffects = null,
        Func<CancellationToken, Task<NetworkRecoveryRestoreResult>>? restoreNetwork = null,
        ILoopbackListenerInspector? listenerInspector = null,
        UpdateCheckService? updateChecker = null,
        IUiModeService? uiModeService = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(timers);
        _monitor = new ConnectionMonitor(source, timers);
        _traffic = new TrafficEngine(timers);
        _serviceProbe = serviceProbe;
        if (!OperatingSystem.IsWindows() && serviceClient is not null)
        {
            // One shared reachability signal: every page's service call reports through it.
            _reachability = new ServiceReachabilityClient(serviceClient);
            serviceClient = _reachability;
        }

        _serviceClient = serviceClient;
        _onboardingProtector = apiKeyProtector ?? new UnsupportedApiKeyProtector();
        _listenerInspector = listenerInspector;
        IsServiceMode = source is ServiceSnapshotSource;
        var interaction = userInteraction ?? new NullUserInteraction();
        _ui = interaction;
        _shellActions = shellActions ?? new UnsupportedShellActions();
        _theme = themeService ?? new FixedThemeService();
        _uiMode = uiModeService ?? new FixedUiModeService();
        _visualEffects = visualEffects ?? new FixedVisualEffectsService();
        _ownsUpdateChecker = updateChecker is null;
        _updateChecker = updateChecker ?? new UpdateCheckService(
            typeof(ShellViewModel).Assembly.GetName().Version ?? new Version(0, 0, 0));
        _updateTimer = timers.Create(UpdateCheckService.MinimumCheckInterval);
        _trayProtectionTimer = timers.Create(TrayProtectionPollInterval);
        var processes = processActions ?? new UnsupportedProcessActions();
        PrivacyShield = new PrivacyShieldPageViewModel(
            IsServiceMode ? serviceClient : null,
            interaction,
            dnsAdapterHelper ?? new UnsupportedDnsAdapterHelper(),
            timers);
        PrivacyOverview = new PrivacyOverviewPageViewModel(
            PrivacyShield,
            openSettings: () => NavigateContextual(PrivacyShield),
            traderShield: new TraderShieldSectionViewModel(),
            openAgents: () => { if (AgentHealth is not null) NavigateContextual(AgentHealth); },
            gatewayBaseUrlProvider: () => DeviceShield?.GatewayListenUrl);
        Connections = new ConnectionsPageViewModel(
            _monitor,
            interaction,
            IsServiceMode ? serviceClient : null,
            processes);
        Apps = new AppsPageViewModel(
            _monitor,
            IsServiceMode ? serviceClient : null,
            interaction,
            processes);
        Events = new EventsPageViewModel(
            IsServiceMode ? serviceClient : null,
            timers,
            interaction,
            processes,
            startActive: false);
        Overview = new OverviewPageViewModel(
            _monitor,
            _traffic,
            interaction,
            IsServiceMode ? serviceClient : null,
            processes,
            PrivacyShield,
            openPrivacyOverview: () => SelectedPage = PrivacyOverview,
            openPrivacySettings: () => SelectedPage = PrivacyShield,
            connectionsTab: Connections,
            appsTab: Apps,
            eventsTab: Events,
            timers: timers);
        Firewall = new FirewallPageViewModel(IsServiceMode ? serviceClient : null, interaction, _monitor);
        Overview.AttachFirewall(Firewall);
        if (_serviceClient is null)
        {
            // No service to ask: the shield is simply unavailable (off), not unknown.
            Firewall.ProtectionKnown = true;
        }

        // "Check protection" re-reads through the shell probe, so every surface takes the same answer.
        Firewall.RecheckProtection = () => ProbeProtectionAsync(force: true);
        Firewall.PropertyChanged += OnFirewallStateChanged;
        // Review #25: the Overview line follows the same state as the "SHIELD ON" badge.
        Overview.ProtectionState = () => new OverviewProtectionState(
            // The service-reported write gate, not the UI toggle: Shield on does not imply writes.
            FirewallWritesEnabled: _protection?.WriteGateOpen == true,
            FirewallProtectionActive: _protection is { Enabled: true },
            PrivacyShieldActive: PrivacyShield.IsResolverActive,
            Enforcement: OperatingSystem.IsWindows() ? null : Firewall.Enforcement);
        Security = new SecurityPageViewModel(
            interaction,
            securityDialogs ?? new UnsupportedSecurityDialogs(),
            apiKeyProtector ?? new UnsupportedApiKeyProtector(),
            timers,
            _shellActions,
            serviceClient,
            listenerInspector);
        ThreatShield = new ThreatShieldPageViewModel(
            onBlockThreatEndpoint: (appPath, remoteIp, reason) =>
                Firewall.TryAutoBlockThreatEndpointAsync(appPath, remoteIp, reason),
            ui: _ui,
            getEcosystemStatus: () => (Security.BlackboxConnected, Security.DkgConnected),
            getDetectedAgentCount: () => Security.ProtectedAgents.Count(a =>
                !string.Equals(a.Status, "NOT DETECTED", StringComparison.OrdinalIgnoreCase)),
            serviceClient: IsServiceMode ? serviceClient : null);
        DeviceShield = new DeviceShieldPageViewModel(
            interaction,
            ThreatShield,
            openDeviceDashboard: () =>
            {
                if (DeviceDashboard is not null)
                {
                    NavigateToTarget(DeviceDashboard);
                }
            });
        DeviceDashboard = new DeviceDashboardPageViewModel(
            DeviceShield,
            openDeviceShield: () => NavigateToTarget(DeviceShield),
            openQuarantine: () => NavigateToTarget(ThreatShield));
        ThreatShield.OnClipboardAlertSelected = ruleId => DeviceDashboard.SelectLatestMatchingClipboardEvent(ruleId);
        LockTierNeural = new LockTierNeuralDashboardPageViewModel(interaction);
        LockTierNeural.AttachOutboundBlockHandler(appPath =>
            Firewall.TryBlockOutboundAppAsync(appPath, "LockTier Neural behavioral shield"));
        DeepScanner = new DeepScannerPageViewModel(
            ui: interaction,
            neuralClient: LockTierNeural.NeuralClientForDeepScan,
            quarantineHandler: path => Task.Run(() => ThreatShield.TryQuarantineExternalFile(path)),
            blockOutboundHandler: appPath => Firewall.TryBlockOutboundAppAsync(appPath, "LockTier Deep Scanner"),
            allowBenignFileHandler: (sha, name) => ThreatShield.AllowBenignHash(sha, name),
            vtHashLookupHandler: sha => Security.LookupHashOnVirusTotalAsync(sha),
            isAllowedSha256: ThreatShield.IsAllowedBenignHash);
        LockTierNeural.AttachDeepScanHandler((path, pid, procName, entityId, processStartTimeUtc) =>
        {
            NavigateToTarget(DeepScanner);
            _ = DeepScanner.ScanSingleFileAsync(path, pid, procName, entityId, processStartTimeUtc);
        });
        Security.AttachOpenDeepScanner(() => NavigateToTarget(DeepScanner));
        Security.AttachNeuralClient(LockTierNeural.NeuralClientForDeepScan);
        Agents = new AgentsPageViewModel(
            Security,
            agentSessions,
            interaction,
            blackboxDialogs ?? new UnsupportedBlackboxDialogs(),
            timers,
            serviceClient,
            listenerInspector: listenerInspector);
        AiAnalyst = new AiAnalystPageViewModel(
            _monitor,
            apiKeyProtector ?? new UnsupportedApiKeyProtector(),
            timers,
            interaction,
            IsServiceMode ? serviceClient : null);
        OnShellInitialized();
        Support = new SupportPageViewModel(interaction);
        Settings = new SettingsPageViewModel(
            _monitor,
            IsServiceMode,
            _theme,
            autostartService ?? new UnsupportedAutostartService(),
            Firewall,
            interaction,
            _visualEffects,
            restoreNetwork,
            _updateChecker);
        Settings.AttachUpgradeToFull(UpgradeInstallProfileToFullAsync);
        AgentStats = new AgentStatsPageViewModel(Agents);
        AgentDashboard = new AgentDashboardPageViewModel(Agents, LockTierNeural);
        AgentHealth = new AgentHealthPageViewModel(Agents, Security, PrivacyShield.AiHarnessPrivacy);
        AiPrivacy = new AiPrivacyPageViewModel(
            PrivacyShield,
            Agents,
            gatewayBaseUrlProvider: () => DeviceShield?.GatewayListenUrl);
        VaultGateway = new VaultGatewayPageViewModel(Agents, DeviceShield, Settings);
        AboutLockTier = new AboutLockTierPageViewModel(VersionText);
        EnterpriseGuide = new EnterpriseGuidePageViewModel(interaction);
        EnterpriseHowTo = new EnterpriseHowToPageViewModel();
        Enterprise = new EnterprisePageViewModel(
            getLivePosture: () => (
                Firewall.ShieldEnabled,
                PrivacyShield.IsProtectionOn,
                ThreatShield.IsBlockMode,
                ThreatShield.BlockedHitCount),
            ui: interaction,
            apiKeyProtector: apiKeyProtector ?? new UnsupportedApiKeyProtector(),
            timers: timers,
            openDeploymentKit: () => NavigatePreservingUiMode(EnterpriseGuide));
        PlansAndPricing = new PlansAndPricingPageViewModel(
            interaction,
            openLicenseActivation: () => NavigatePreservingUiMode(Enterprise));
        EnterpriseCompliance = new EnterpriseCompliancePageViewModel(
            interaction,
            Enterprise,
            DeviceShield,
            () => (
                Firewall.ShieldEnabled,
                PrivacyShield.IsProtectionOn,
                ThreatShield.IsBlockMode,
                ThreatShield.BlockedHitCount));
        SimpleHome = new SimpleHomePageViewModel(
            Overview,
            Firewall,
            PrivacyShield,
            Agents,
            openFirewall: () => NavigateToTarget(Firewall),
            openPrivacyOverview: () => NavigateToTarget(PrivacyOverview),
            openNetworkAdvanced: () => NavigateContextual(Overview),
            switchToAdvanced: () => _uiMode.Apply(UiMode.Advanced),
            openAgentsAdvanced: () => NavigateContextual(AgentDashboard),
            threatShield: ThreatShield,
            openThreatShield: () => NavigateContextual(ThreatShield),
            deviceShield: DeviceShield,
            openDeviceShield: () => NavigateToTarget(DeviceDashboard));
        MiniHome = new MiniHomePageViewModel(
            Overview,
            Firewall,
            PrivacyShield,
            Agents,
            VersionText,
            openNetworkOverview: () => NavigateContextual(Overview),
            openPrivacy: () => NavigateContextual(PrivacyOverview),
            openAgents: () => NavigateContextual(AgentDashboard),
            openSettings: () => NavigateContextual(Settings),
            openSupport: () => OpenSupportCommand.Execute(null),
            openWebsite: () => OpenWebsiteCommand.Execute(null),
            openGitHub: OpenGitHubAsync,
            expandView: () => _uiMode.Apply(UiMode.Advanced),
            threatShield: ThreatShield,
            openThreatShield: () => NavigateContextual(ThreatShield),
            deviceShield: DeviceShield,
            openDeviceShield: () => NavigateContextual(DeviceDashboard),
            openFirewall: () => NavigateContextual(Firewall));
        MiniHome.AttachOpenDeepScanner(() => NavigateContextual(DeepScanner));
        NanoHome = new NanoHomePageViewModel(
            MiniHome,
            openFullApp: () =>
            {
                if (IsNanoMode)
                {
                    _uiMode.Apply(UiMode.Mini);
                }

                RequestShowMainWindow?.Invoke();
            },
            switchToMini: () => _uiMode.Apply(UiMode.Mini),
            switchToSimple: () => _uiMode.Apply(UiMode.Simple),
            switchToAdvanced: () => _uiMode.Apply(UiMode.Advanced),
            prepareForInspect: () =>
            {
                if (IsNanoMode)
                {
                    _uiMode.Apply(UiMode.Mini);
                }

                RequestShowMainWindow?.Invoke();
            });
        var allPages = new List<PageViewModel>
        {
            AgentDashboard,
            AiPrivacy,
            VaultGateway,
            ThreatShield,
            DeepScanner,
            LockTierNeural,
            DeviceDashboard,
            PrivacyOverview,
            Overview,
            Agents,
            AgentHealth,
            AiAnalyst,
            Firewall,
            PrivacyShield,
            DeviceShield,
            Security,
            Settings,
            Support,
            AboutLockTier,
            Enterprise,
            EnterpriseCompliance,
            EnterpriseGuide,
            EnterpriseHowTo,
        };
        MiniHome.AttachNeural(LockTierNeural, () => NavigateContextual(LockTierNeural));
        SimpleHome.AttachNeural(LockTierNeural, () => NavigateToTarget(LockTierNeural));
        LockTierNeural.PropertyChanged += OnNeuralPropertyChanged;
        ThreatShield.NeuralProcessSpawnObserver = (procName, pid, exePath, cmdLine) =>
            LockTierNeural.ObserveProcessSpawn(procName, pid, exePath, cmdLine);
        RegisterOverviewExtensionPages(allPages, interaction);
        Pages = new ObservableCollection<PageViewModel>(allPages);

        ApplyNavigationMode(_uiMode.Current, initialSetup: true);
        _selectedPage = NavigationPages[0];
        _activePage = NavigationPages[0];
        SyncActiveDomainSubTabs(_selectedPage);
        _selectedTheme = ThemeLabel(_theme.Current);
        _selectedFontPreset = FontPresetStore.Load();
        _selectedUiScale = Settings.CurrentUiScaleLabel;
        FontPresetStore.Changed += OnFontPresetStoreChanged;
        Settings.UiScaleChanged += OnSettingsUiScaleChanged;
        _theme.Changed += OnThemeChanged;
        _uiMode.Changed += OnUiModeChanged;
        _monitor.Updated += OnMonitorUpdated;
        if (_reachability is not null)
        {
            _reachability.Answered += OnServiceAnswered;
            _reachability.Unreachable += OnServiceUnreachable;
            Firewall.ProtectionStatusApplied += OnFirewallProtectionApplied;
        }

        AlertCenter.Changed += OnAlertCenterChanged;
        NotificationSettingsStore.Changed += OnNotificationSettingsChanged;
        _updateChecker.Changed += OnUpdateCheckerChanged;
        _updateTimer.Tick += OnUpdateTimerTick;
        _trayProtectionTimer.Tick += OnTrayProtectionTimerTick;
        PrivacyShield.PropertyChanged += OnDefenseLayerPropertyChanged;
        ThreatShield.PropertyChanged += OnDefenseLayerPropertyChanged;
        Agents.Security.PropertyChanged += OnDefenseLayerPropertyChanged;
        LockTierNeural.PropertyChanged += OnDefenseLayerPropertyChanged;
        DeviceShield.PropertyChanged += OnDeviceShieldGatewayStateChanged;
        Enterprise.PropertyChanged += OnEnterpriseStateChanged;
        SyncYoloModeFromCurrentState();
    }

    /// <summary>
    /// Active defense layers for the current install profile. In <c>ai-only</c> mode, OS Firewall and
    /// system Privacy DNS are intentionally omitted (zero EDR conflict), so the defense indicator tracks
    /// AI Agent Guard, Threat Shield, and LockTier Neural AI instead.
    /// </summary>
    public int ActiveDefenseLayerCount => IsAiOnlyInstallProfile
        ? (Agents.Security.BlackboxModeIsBlock ? 1 : 0)
          + (ThreatShield.IsBlockMode ? 1 : 0)
          + (LockTierNeural.IsNeuralOn ? 1 : 0)
        : (Firewall.ShieldEnabled ? 1 : 0)
          + (PrivacyShield.IsProtectionOn ? 1 : 0)
          + (ThreatShield.IsBlockMode ? 1 : 0);

    /// <summary>
    /// Three-state visual indicator for taskbar and system tray icons:
    /// 2 = All active (green core), 1 = Partial/degraded (orange core), 0 = Off (red core).
    /// </summary>
    public int DefenseVisualState => ActiveDefenseLayerCount switch
    {
        3 => 2,
        > 0 => 1,
        _ => 0,
    };

    public bool IsAllDefensesActive => ActiveDefenseLayerCount == 3;

    public bool IsPartialDefensesActive => DefenseVisualState == 1;

    public bool IsAllDefensesOff => DefenseVisualState == 0;

    public string MasterDefenseLabel => DefenseVisualState switch
    {
        2 => "DEFENSE ON",
        1 => "PARTIAL",
        _ => "DEFENSE OFF",
    };

    public string MasterDefenseTooltip => IsAiOnlyInstallProfile
        ? (IsAllDefensesActive
            ? "All AI-Only defenses are active (AI Agent Guard, Threat Shield, Neural AI; OS Firewall & DNS intentionally omitted). Click to turn all OFF."
            : $"One or more AI-Only defenses are off (Agent Guard: {(Agents.Security.BlackboxModeIsBlock ? "BLOCK" : "OFF/AUDIT")}, Threat Shield: {(ThreatShield.IsBlockMode ? "BLOCK" : "AUDIT")}, Neural AI: {(LockTierNeural.IsNeuralOn ? "ON" : "OFF")}). Click to turn all ON.")
        : (IsAllDefensesActive
            ? "All LockTier defenses are active (Firewall Shield, Privacy Shield, Threat Shield). Click to turn all OFF."
            : $"One or more defenses are off (Firewall: {(Firewall.ShieldEnabled ? "ON" : "OFF")}, Privacy: {(PrivacyShield.IsProtectionOn ? "ON" : "OFF")}, Threat Shield: {(ThreatShield.IsBlockMode ? "BLOCK" : "AUDIT")}). Click to turn all ON.");

    [ObservableProperty]
    private bool _isTogglingMasterDefense;

    [RelayCommand]
    private async Task ToggleMasterDefenseAsync()
    {
        if (IsTogglingMasterDefense || _disposed)
        {
            return;
        }

        IsTogglingMasterDefense = true;
        try
        {
            var turnOn = !IsAllDefensesActive;
            if (IsAiOnlyInstallProfile)
            {
                if (turnOn)
                {
                    if (!Agents.Security.BlackboxModeIsBlock && Agents.Security.SetBlackboxModeCommand.CanExecute("block"))
                    {
                        await Agents.Security.SetBlackboxModeCommand.ExecuteAsync("block");
                    }

                    if (_disposed) return;

                    if (!ThreatShield.IsBlockMode && ThreatShield.SetBlockModeCommand.CanExecute(null))
                    {
                        ThreatShield.SetBlockModeCommand.Execute(null);
                    }

                    if (!LockTierNeural.IsNeuralOn && LockTierNeural.SetNeuralOnCommand.CanExecute(null))
                    {
                        LockTierNeural.SetNeuralOnCommand.Execute(null);
                    }
                }
                else
                {
                    if (!Agents.Security.BlackboxModeIsOff && Agents.Security.SetBlackboxModeCommand.CanExecute("off"))
                    {
                        await Agents.Security.SetBlackboxModeCommand.ExecuteAsync("off");
                    }

                    if (_disposed) return;

                    if (ThreatShield.IsBlockMode && ThreatShield.SetAuditModeCommand.CanExecute(null))
                    {
                        ThreatShield.SetAuditModeCommand.Execute(null);
                    }

                    if (LockTierNeural.IsNeuralOn && LockTierNeural.SetNeuralOffCommand.CanExecute(null))
                    {
                        LockTierNeural.SetNeuralOffCommand.Execute(null);
                    }
                }

                return;
            }

            if (turnOn)
            {
                if (!Firewall.ShieldEnabled && Firewall.ToggleShieldCommand.CanExecute(null))
                {
                    await Firewall.ToggleShieldCommand.ExecuteAsync(null);
                }

                if (_disposed) return;

                if (!PrivacyShield.IsProtectionOn && PrivacyShield.SetProtectionOnCommand.CanExecute(null))
                {
                    await PrivacyShield.SetProtectionOnCommand.ExecuteAsync(null);
                }

                if (_disposed) return;

                if (!ThreatShield.IsBlockMode && ThreatShield.SetBlockModeCommand.CanExecute(null))
                {
                    ThreatShield.SetBlockModeCommand.Execute(null);
                }
            }
            else
            {
                if (Firewall.ShieldEnabled && Firewall.ToggleShieldCommand.CanExecute(null))
                {
                    await Firewall.ToggleShieldCommand.ExecuteAsync(null);
                }

                if (_disposed) return;

                if (PrivacyShield.IsProtectionOn && PrivacyShield.SetProtectionOffCommand.CanExecute(null))
                {
                    await PrivacyShield.SetProtectionOffCommand.ExecuteAsync(null);
                }

                if (_disposed) return;

                if (ThreatShield.IsBlockMode && ThreatShield.SetAuditModeCommand.CanExecute(null))
                {
                    ThreatShield.SetAuditModeCommand.Execute(null);
                }
            }
        }
        finally
        {
            IsTogglingMasterDefense = false;
            if (!_disposed)
            {
                NotifyDefenseVisualStateChanged();
            }
        }
    }

    private void OnDeviceShieldGatewayStateChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName is null or nameof(DeviceShieldPageViewModel.IsGatewayRunning))
        {
            _ = PrivacyShield.AiHarnessPrivacy.RefreshGatewayPrivacyCountersAsync(DeviceShield.GatewayListenUrl);
        }
    }

    private void OnDefenseLayerPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName is null
            or nameof(PrivacyShieldPageViewModel.IsProtectionOn)
            or nameof(PrivacyShieldPageViewModel.Enabled)
            or nameof(PrivacyShieldPageViewModel.IsResolverActive)
            or nameof(ThreatShieldPageViewModel.IsBlockMode)
            or nameof(SecurityPageViewModel.BlackboxModeIsBlock)
            or nameof(SecurityPageViewModel.BlackboxModeIsOff)
            or nameof(LockTierNeuralDashboardPageViewModel.IsNeuralOn))
        {
            NotifyDefenseVisualStateChanged();
        }
    }

    public string HeaderLicenseBadgeText => Enterprise.HeaderLicenseBadgeText;

    public string HeaderLicenseTooltip => Enterprise.HeaderLicenseTooltip;

    public bool IsHeaderLicensePaid => Enterprise.IsEnterpriseUnlocked && !Enterprise.IsExpiringSoon;

    public bool IsHeaderLicenseWarning => Enterprise.IsEnterpriseUnlocked && Enterprise.IsExpiringSoon;

    [RelayCommand]
    private void OpenLicenseTab() => NavigatePreservingUiMode(Enterprise);

    private void OnEnterpriseStateChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        OnPropertyChanged(nameof(HeaderLicenseBadgeText));
        OnPropertyChanged(nameof(HeaderLicenseTooltip));
        OnPropertyChanged(nameof(IsHeaderLicensePaid));
        OnPropertyChanged(nameof(IsHeaderLicenseWarning));
        LockTierNeural.NotifyLicenseStateChanged();
    }

    private void OnNotificationSettingsChanged(object? sender, EventArgs e)
    {
        void NotifyAll()
        {
            if (_disposed)
            {
                return;
            }

            foreach (var page in Pages)
            {
                page.NotifyNotificationStateChanged();
            }

            SimpleHome.NotifyNotificationStateChanged();
            MiniHome.NotifyNotificationStateChanged();
        }

        if (global::Avalonia.Threading.Dispatcher.UIThread.CheckAccess())
        {
            NotifyAll();
        }
        else
        {
            global::Avalonia.Threading.Dispatcher.UIThread.Post(NotifyAll);
        }
    }

    private void NotifyDefenseVisualStateChanged()
    {
        OnPropertyChanged(nameof(ActiveDefenseLayerCount));
        OnPropertyChanged(nameof(DefenseVisualState));
        OnPropertyChanged(nameof(IsAllDefensesActive));
        OnPropertyChanged(nameof(IsPartialDefensesActive));
        OnPropertyChanged(nameof(IsAllDefensesOff));
        OnPropertyChanged(nameof(MasterDefenseLabel));
        OnPropertyChanged(nameof(MasterDefenseTooltip));
    }

    public IReadOnlyList<string> Themes { get; } =
        ["Sovereign Platinum", "Sovereign Light", "Glass Dark", "Glass Light", "Dark", "Light", "Dark Midnight", "Light Warm", "Matte Carbon", "Brushed Platinum"];

    public IReadOnlyList<string> FontPresets => FontPresetStore.AllPresets;

    [ObservableProperty]
    private string _selectedFontPreset = FontPresetStore.Auto;

    partial void OnSelectedFontPresetChanged(string value)
    {
        if (_updatingFontPreset || string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        FontPresetStore.Save(value);
    }

    public IReadOnlyList<string> UiScales { get; } = ["Compact", "Comfortable", "Large"];

    [ObservableProperty]
    private string _selectedUiScale = "Comfortable";

    partial void OnSelectedUiScaleChanged(string value)
    {
        OnPropertyChanged(nameof(IsCompactScale));
        OnPropertyChanged(nameof(IsComfortableScale));
        OnPropertyChanged(nameof(IsLargeScale));
        if (_updatingUiScale || string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        Settings.ApplyUiScaleLabel(value);
    }

    /// <summary>Visual-effects preference plus the backdrop the host confirmed.</summary>
    public IVisualEffectsService VisualEffects => _visualEffects;

    /// <summary>True only for the two LockTier Glass palettes; the window requests blur for these.</summary>
    public bool IsGlassTheme => _theme.Current is UiTheme.GlassDark or UiTheme.GlassLight;

    /// <summary>True for the dark glass palette.</summary>
    public bool IsGlassDarkTheme => _theme.Current == UiTheme.GlassDark;

    /// <summary>True for the light glass palette, which uses a softer shadow.</summary>
    public bool IsGlassLight => _theme.Current == UiTheme.GlassLight;

    /// <summary>True for the default Dark Obsidian Liquid Horizon theme.</summary>
    public bool IsDarkTheme => _theme.Current == UiTheme.Dark;

    /// <summary>True for the default Light Apple HIG theme.</summary>
    public bool IsLightTheme => _theme.Current == UiTheme.Light;

    /// <summary>True for the Dark Midnight 2030 spatial theme.</summary>
    public bool IsMidnightTheme => _theme.Current == UiTheme.DarkMidnight;

    /// <summary>True for the Light Warm 2030 golden-hour sandstone theme.</summary>
    public bool IsWarmTheme => _theme.Current == UiTheme.LightWarm;

    /// <summary>True for the Matte Carbon tactile theme.</summary>
    public bool IsMatteCarbonTheme => _theme.Current == UiTheme.MatteCarbon;

    /// <summary>True for the Brushed Platinum tactile theme.</summary>
    public bool IsBrushedPlatinumTheme => _theme.Current == UiTheme.BrushedPlatinum;

    /// <summary>True for the bespoke Sovereign Platinum obsidian/horological luxury theme.</summary>
    public bool IsSovereignPlatinumTheme => _theme.Current == UiTheme.SovereignPlatinum;

    /// <summary>True for the bespoke Sovereign Light warm travertine/cashmere Italian luxury theme.</summary>
    public bool IsSovereignLightTheme => _theme.Current == UiTheme.SovereignLight;

    /// <summary>Concise human-readable status label for the top header protection pill.</summary>
    public string HeaderProtectionStatusText =>
        Firewall.ShieldEnabled || PrivacyShield.IsProtectionOn || Agents.Security.BlackboxModeIsBlock
            ? "Protected"
            : "Ready";

    [ObservableProperty]
    private string _selectedTheme;

    partial void OnSelectedThemeChanged(string value)
    {
        if (_updatingTheme)
        {
            return;
        }

        _theme.Apply(value switch
        {
            "Light" => UiTheme.Light,
            "Dark Midnight" => UiTheme.DarkMidnight,
            "Light Warm" => UiTheme.LightWarm,
            "Glass Light" or "LockTier Glass Light" => UiTheme.GlassLight,
            "Glass Dark" or "LockTier Glass Dark" => UiTheme.GlassDark,
            "Matte Carbon" => UiTheme.MatteCarbon,
            "Brushed Platinum" => UiTheme.BrushedPlatinum,
            "Sovereign Platinum" => UiTheme.SovereignPlatinum,
            "Sovereign Light" => UiTheme.SovereignLight,
            _ => UiTheme.Dark,
        });
    }

    [RelayCommand]
    private Task OpenGitHubAsync() =>
        OpenExternalUrlAsync(ProjectLinks.Repository);

    [RelayCommand]
    private Task OpenContactAsync() =>
        OpenExternalUrlAsync("mailto:contact@opendkg.org");

    [RelayCommand]
    private Task OpenWebsiteAsync() =>
        OpenExternalUrlAsync(ProjectLinks.Website);

    [RelayCommand]
    private Task OpenSupportAsync() =>
        OpenExternalUrlAsync(ProjectLinks.Support);

    public bool UpdateAvailable => _updateChecker.IsUpdateAvailable;

    public string LatestVersion => _updateChecker.LatestVersion;

    public string UpdateTooltip => UpdateAvailable
        ? $"Update to version {LatestVersion}"
        : string.Empty;

    public string UpdateReleaseDateText => _updateChecker.ReleaseDateText;

    public string UpdateSummaryText => _updateChecker.SummaryText;

    public string UpdateReleaseNotesText => !string.IsNullOrWhiteSpace(_updateChecker.ReleaseNotesText)
        ? _updateChecker.ReleaseNotesText
        : _updateChecker.SummaryText;

    public bool HasUpdateReleaseDate => !string.IsNullOrWhiteSpace(UpdateReleaseDateText);

    public bool HasUpdateSummary => !string.IsNullOrWhiteSpace(UpdateSummaryText);

    public bool HasUpdateReleaseNotes => !string.IsNullOrWhiteSpace(UpdateReleaseNotesText);

    [RelayCommand]
    private Task OpenReleasePageAsync() => OpenExternalUrlAsync(_updateChecker.ReleaseUrl);

    public string UpdateActionText => _updateChecker.HasDirectInstaller ? "Update now" : "View release";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasUpdateDownloadStatus))]
    private string _updateDownloadStatus = string.Empty;

    public bool HasUpdateDownloadStatus => !string.IsNullOrWhiteSpace(UpdateDownloadStatus);

    [ObservableProperty]
    private bool _isDownloadingUpdate;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsUpdateDownloadIndeterminate))]
    private int _updateDownloadProgress;

    public bool IsUpdateDownloadIndeterminate => UpdateDownloadProgress == 0;

    [RelayCommand]
    private async Task OpenUpdateAsync()
    {
        if (IsDownloadingUpdate || _disposed)
        {
            return;
        }

        if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
        {
            UpdateDownloadStatus = "Strict Offline Mode is active; the update download was blocked.";
            return;
        }

        if (!_updateChecker.HasDirectInstaller)
        {
            await OpenExternalUrlAsync(_updateChecker.ReleaseUrl).ConfigureAwait(true);
            return;
        }

        CancellationToken token;
        try
        {
            token = _cancellation.Token;
        }
        catch (ObjectDisposedException)
        {
            return;
        }
        UpdateDownloadProgress = 0;
        IsDownloadingUpdate = true;
        UpdateDownloadStatus = "Downloading LockTier update…";
        var progress = new Progress<int>(percent =>
        {
            if (!IsDownloadingUpdate)
            {
                return;
            }

            UpdateDownloadProgress = percent;
            if (percent == 100)
            {
                UpdateDownloadStatus = "Verifying package integrity…";
            }
        });
        try
        {
            var installer = await _updateChecker.DownloadPlatformInstallerAsync(token, progress).ConfigureAwait(true);
            token.ThrowIfCancellationRequested();
            await _ui.OpenExternalAsync(installer, token).ConfigureAwait(true);
            if (OperatingSystem.IsWindows())
            {
                UpdateDownloadStatus = "Starting installer — LockTier is closing to complete the update…";
                _shellActions.Shutdown();
            }
            else if (OperatingSystem.IsLinux())
            {
                UpdateDownloadStatus = "Package verified and opened. Confirm the installer prompt to complete the update.";
            }
            else
            {
                UpdateDownloadStatus = "Update archive verified and opened. Move LockTier.app into Applications to finish updating.";
            }
        }
        catch (OperationCanceledException) when (_disposed || token.IsCancellationRequested)
        {
        }
        catch (ObjectDisposedException) when (_disposed)
        {
        }
        catch (OperationCanceledException)
        {
            UpdateDownloadStatus = "Download timed out. Please try again in a moment.";
        }
        catch (Exception exception) when (exception is
                     IOException or HttpRequestException or UnauthorizedAccessException or
                     InvalidOperationException or NotSupportedException or ArgumentException or
                     System.ComponentModel.Win32Exception)
        {
            UpdateDownloadStatus = $"Could not start the update: {exception.Message}";
        }
        finally
        {
            IsDownloadingUpdate = false;
        }
    }

    private async Task OpenExternalUrlAsync(string url)
    {
        try
        {
            await _ui.OpenExternalAsync(url, CancellationToken.None)
                .ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
                     InvalidOperationException or NotSupportedException or System.ComponentModel.Win32Exception)
        {
            // No browser handler is available; leave the shell usable.
        }
    }

    [RelayCommand]
    private void DismissUpdate() => _updateChecker.Dismiss();

    /// <summary>Runs a silent update check if opted in and the 30-minute cooldown has elapsed.</summary>
    public async Task<bool> CheckForUpdatesAsync()
    {
        if (_disposed)
        {
            return false;
        }

        var token = _cancellation.Token;
        try
        {
            return await _updateChecker.CheckIfDueAsync(token).ConfigureAwait(true);
        }
        catch (OperationCanceledException) when (_disposed || token.IsCancellationRequested)
        {
            return false;
        }
    }

    private async Task<bool> CheckForUpdatesOnStartupAsync()
    {
        if (_disposed)
        {
            return false;
        }

        var token = _cancellation.Token;
        try
        {
            return await _updateChecker.CheckOnStartupAsync(token).ConfigureAwait(true);
        }
        catch (OperationCanceledException) when (_disposed || token.IsCancellationRequested)
        {
            return false;
        }
    }

    private void OnUpdateTimerTick(object? sender, EventArgs e) =>
        _ = CheckForUpdatesAsync();

    private void OnTrayProtectionTimerTick(object? sender, EventArgs e)
    {
        if (!_presentationVisible && !_disposed)
        {
            _ = ProbeProtectionAsync(force: true);
            if (ThreatShield.IsServiceRuntimeGuardsActive)
            {
                _ = PollTrayRuntimeGuardsSafeAsync();
            }
        }
    }

    private async Task PollTrayRuntimeGuardsSafeAsync()
    {
        try
        {
            await ThreatShield.PollServiceRuntimeGuardEventsOnceAsync(_cancellation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_disposed || _cancellation.IsCancellationRequested)
        {
        }
#pragma warning disable CA1031 // Background tray poll must never surface an unobserved exception.
        catch (Exception)
#pragma warning restore CA1031
        {
        }
    }

    private void OnUpdateCheckerChanged(object? sender, EventArgs e)
    {
        if (global::Avalonia.Threading.Dispatcher.UIThread.CheckAccess())
        {
            RaiseUpdatePropertiesChanged();
        }
        else
        {
            global::Avalonia.Threading.Dispatcher.UIThread.Post(RaiseUpdatePropertiesChanged);
        }
    }

    private void RaiseUpdatePropertiesChanged()
    {
        if (_disposed)
        {
            return;
        }

        OnPropertyChanged(nameof(UpdateAvailable));
        OnPropertyChanged(nameof(LatestVersion));
        OnPropertyChanged(nameof(UpdateTooltip));
        OnPropertyChanged(nameof(UpdateActionText));
        OnPropertyChanged(nameof(UpdateReleaseDateText));
        OnPropertyChanged(nameof(UpdateSummaryText));
        OnPropertyChanged(nameof(UpdateReleaseNotesText));
        OnPropertyChanged(nameof(HasUpdateReleaseDate));
        OnPropertyChanged(nameof(HasUpdateSummary));
        OnPropertyChanged(nameof(HasUpdateReleaseNotes));

        if (_updateChecker.IsUpdateAvailable &&
            !string.IsNullOrWhiteSpace(_updateChecker.LatestVersion) &&
            !string.Equals(_announcedUpdateVersion, _updateChecker.LatestVersion, StringComparison.OrdinalIgnoreCase))
        {
            _announcedUpdateVersion = _updateChecker.LatestVersion;
            LockTierAlertService.Show(
                "Update available",
                $"LockTier v{_updateChecker.LatestVersion} is ready to install. Click the update icon in the top bar whenever convenient.",
                page: typeof(SettingsPageViewModel));
        }
    }

    public UiMode CurrentUiMode => _uiMode.Current;

    public bool IsNanoMode => _uiMode.Current == UiMode.Nano;

    public bool IsMiniMode => _uiMode.Current == UiMode.Mini;

    public bool IsCompactShellMode => IsNanoMode || IsMiniMode;

    public bool IsSimpleMode => _uiMode.Current == UiMode.Simple;

    public bool IsAdvancedMode => _uiMode.Current == UiMode.Advanced;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NanoPinTooltip))]
    private bool _isNanoPinnedTopmost;

    public string NanoPinTooltip => IsNanoPinnedTopmost
        ? "Pinned on top (click to unpin)"
        : "Pin Nano window always on top";

    /// <summary>Optional host callback used by Nano / tray actions to restore and focus the main window.</summary>
    public Action? RequestShowMainWindow { get; set; }

    [RelayCommand]
    private void ToggleNanoPinnedTopmost()
    {
        if (!IsNanoMode)
        {
            IsNanoPinnedTopmost = false;
            return;
        }

        IsNanoPinnedTopmost = !IsNanoPinnedTopmost;
    }

    [RelayCommand]
    private void SwitchToNanoMode()
    {
        if (_uiMode.Current != UiMode.Nano)
        {
            _uiMode.Apply(UiMode.Nano);
            return;
        }

        ReturnToModeHome(NanoHome);
    }

    [RelayCommand]
    private void SwitchToMiniMode()
    {
        if (_uiMode.Current != UiMode.Mini)
        {
            _uiMode.Apply(UiMode.Mini);
            return;
        }

        ReturnToModeHome(MiniHome);
    }

    [RelayCommand]
    private void SwitchToSimpleMode()
    {
        if (_uiMode.Current != UiMode.Simple)
        {
            _uiMode.Apply(UiMode.Simple);
            return;
        }

        ReturnToModeHome(SimpleHome);
    }

    [RelayCommand]
    private void SwitchToAdvancedMode() => _uiMode.Apply(UiMode.Advanced);

    private void ReturnToModeHome(PageViewModel homePage)
    {
        _contextualReturnStack.Clear();
        _explicitActiveSubTab = null;
        if (!ReferenceEquals(SelectedPage, homePage))
        {
            SelectedPage = homePage;
        }

        RaiseNavigationStateChanged();
    }

    private void OnUiModeChanged(object? sender, EventArgs e)
    {
        if (_uiMode.Current != UiMode.Nano && IsNanoPinnedTopmost)
        {
            IsNanoPinnedTopmost = false;
        }

        ApplyNavigationMode(_uiMode.Current, initialSetup: false);
        OnPropertyChanged(nameof(CurrentUiMode));
        OnPropertyChanged(nameof(IsNanoMode));
        OnPropertyChanged(nameof(IsMiniMode));
        OnPropertyChanged(nameof(IsCompactShellMode));
        OnPropertyChanged(nameof(IsSimpleMode));
        OnPropertyChanged(nameof(IsAdvancedMode));
        OnPropertyChanged(nameof(IsSidebarExpanded));
        SyncActiveDomainSubTabs(SelectedPage);
    }

    private void ApplyNavigationMode(UiMode mode, bool initialSetup)
    {
        var previous = initialSetup ? null : SelectedPage;

        foreach (var page in Pages)
        {
            page.GroupLabel = null;
            page.NavDisplayTitle = string.Empty;
        }
        SimpleHome.GroupLabel = null;
        SimpleHome.NavDisplayTitle = string.Empty;
        MiniHome.GroupLabel = null;
        MiniHome.NavDisplayTitle = string.Empty;
        NanoHome.GroupLabel = null;
        NanoHome.NavDisplayTitle = string.Empty;

        _contextualReturnStack.Clear();
        _explicitActiveSubTab = null;
        NavigationPages.Clear();
        if (mode == UiMode.Nano)
        {
            NavigationPages.Add(NanoHome);
        }
        else if (mode == UiMode.Mini)
        {
            NavigationPages.Add(MiniHome);
        }
        else if (mode == UiMode.Simple)
        {
            // Clean Simple sidebar organized by subtle section dividers (HOME, AI DEFENSE, ENDPOINT, NETWORK).
            SimpleHome.GroupLabel = "HOME";
            SimpleHome.NavDisplayTitle = "Home";
            ThreatShield.GroupLabel = "ENDPOINT";
            ThreatShield.NavDisplayTitle = "Threats & Quarantine";
            DeepScanner.NavDisplayTitle = "Deep Scanner";
            LockTierNeural.NavDisplayTitle = "Neural AI";
            DeviceDashboard.NavDisplayTitle = "Device & Vault";
            PrivacyOverview.GroupLabel = "NETWORK";
            PrivacyOverview.NavDisplayTitle = "Privacy & DNS";
            Firewall.NavDisplayTitle = "Firewall & Network";

            NavigationPages.Add(SimpleHome);
            if (!IsSlimInstallProfile)
            {
                AgentDashboard.GroupLabel = "AI DEFENSE";
                AgentDashboard.NavDisplayTitle = "AI Agents";
                AiPrivacy.NavDisplayTitle = "AI Privacy";
                VaultGateway.NavDisplayTitle = "Vault & Gateway";
                NavigationPages.Add(AgentDashboard);
                NavigationPages.Add(AiPrivacy);
                NavigationPages.Add(VaultGateway);
            }

            NavigationPages.Add(ThreatShield);
            NavigationPages.Add(LockTierNeural);
            NavigationPages.Add(DeviceDashboard);
            NavigationPages.Add(DeepScanner);
            NavigationPages.Add(PrivacyOverview);
            NavigationPages.Add(Firewall);
        }
        else
        {
            // Clean Advanced sidebar organized by subtle section dividers (AI DEFENSE, ENDPOINT, NETWORK, SYSTEM).
            if (IsSlimInstallProfile)
            {
                ThreatShield.GroupLabel = "ENDPOINT";
                ThreatShield.NavDisplayTitle = "Threat Guard";
                LockTierNeural.NavDisplayTitle = "Neural AI";
                DeviceDashboard.NavDisplayTitle = "Device Shield";
                DeepScanner.NavDisplayTitle = "Deep Scanner";
                PrivacyOverview.GroupLabel = "NETWORK";
                PrivacyOverview.NavDisplayTitle = "Privacy DNS";
                Overview.NavDisplayTitle = "Network";
                Security.GroupLabel = "SYSTEM";
                Security.NavDisplayTitle = "Integrations";
                NavigationPages.Add(ThreatShield);
                NavigationPages.Add(LockTierNeural);
                NavigationPages.Add(DeviceDashboard);
                NavigationPages.Add(DeepScanner);
                NavigationPages.Add(PrivacyOverview);
                NavigationPages.Add(Overview);
                NavigationPages.Add(Security);
            }
            else
            {
                AgentDashboard.GroupLabel = "AI DEFENSE";
                AgentDashboard.NavDisplayTitle = "AI Agents";
                AiPrivacy.NavDisplayTitle = "AI Privacy";
                VaultGateway.NavDisplayTitle = "Vault & Gateway";
                ThreatShield.GroupLabel = "ENDPOINT";
                ThreatShield.NavDisplayTitle = "Threat Guard";
                LockTierNeural.NavDisplayTitle = "Neural AI";
                DeviceDashboard.NavDisplayTitle = "Device Shield";
                DeepScanner.NavDisplayTitle = "Deep Scanner";
                PrivacyOverview.GroupLabel = "NETWORK";
                PrivacyOverview.NavDisplayTitle = "Privacy DNS";
                Overview.NavDisplayTitle = "Network";
                Security.GroupLabel = "SYSTEM";
                Security.NavDisplayTitle = "Integrations";
                Enterprise.NavDisplayTitle = "Enterprise";
                NavigationPages.Add(AgentDashboard);
                NavigationPages.Add(AiPrivacy);
                NavigationPages.Add(VaultGateway);
                NavigationPages.Add(ThreatShield);
                NavigationPages.Add(LockTierNeural);
                NavigationPages.Add(DeviceDashboard);
                NavigationPages.Add(DeepScanner);
                NavigationPages.Add(PrivacyOverview);
                NavigationPages.Add(Overview);
                NavigationPages.Add(Security);
                NavigationPages.Add(Enterprise);
            }
        }

        if (!initialSetup)
        {
            if (mode is UiMode.Nano or UiMode.Mini)
            {
                SelectedPage = NavigationPages[0];
            }
            else if (mode == UiMode.Simple)
            {
                var mappedSimple = MapPageToSimpleMode(previous);
                if (mappedSimple is not null)
                {
                    if (!ReferenceEquals(SelectedPage, mappedSimple))
                    {
                        SelectedPage = mappedSimple;
                    }
                }
                else
                {
                    SelectedPage = NavigationPages[0];
                }
            }
            else
            {
                // Switching to Advanced: keep the active module/utility page when it maps cleanly.
                var keepInAdvanced = previous is not null && (
                    ResolveDomainRootPage(previous) is not null ||
                    ReferenceEquals(previous, Settings) ||
                    ReferenceEquals(previous, Support) ||
                    ReferenceEquals(previous, AboutLockTier) ||
                    ReferenceEquals(previous, PlansAndPricing));
                if (!keepInAdvanced)
                {
                    SelectedPage = NavigationPages[0];
                }
            }
        }

        _lastNavigationPage = ResolveDomainRootPage(SelectedPage) ?? NavigationPages[0];
        foreach (var page in NavigationPages)
        {
            page.IsGroupExpanded = true;
            page.IsNavItemVisible = true;
        }
        RebuildQuickJumpCatalog();
        SyncActiveDomainSubTabs(SelectedPage);
        RaiseNavigationStateChanged();
    }

    private PageViewModel? MapPageToSimpleMode(PageViewModel? previous)
    {
        if (previous is null ||
            ReferenceEquals(previous, SimpleHome) ||
            ReferenceEquals(previous, MiniHome) ||
            ReferenceEquals(previous, NanoHome))
        {
            return null;
        }

        if (NavigationPages.Contains(previous) ||
            ReferenceEquals(previous, Settings) ||
            ReferenceEquals(previous, Support) ||
            ReferenceEquals(previous, AboutLockTier) ||
            ReferenceEquals(previous, PlansAndPricing))
        {
            return previous;
        }

        if (ReferenceEquals(previous, Agents) ||
            ReferenceEquals(previous, AgentHealth) ||
            ReferenceEquals(previous, AiAnalyst))
        {
            return NavigationPages.Contains(AgentDashboard) ? AgentDashboard : null;
        }

        if (ReferenceEquals(previous, DeviceShield))
        {
            return NavigationPages.Contains(DeviceDashboard) ? DeviceDashboard : null;
        }

        if (ReferenceEquals(previous, PrivacyShield))
        {
            return NavigationPages.Contains(PrivacyOverview) ? PrivacyOverview : null;
        }

        if (ReferenceEquals(previous, Overview) ||
            ReferenceEquals(previous, Connections) ||
            ReferenceEquals(previous, Apps) ||
            ReferenceEquals(previous, Events))
        {
            return NavigationPages.Contains(Firewall) ? Firewall : null;
        }

        return null;
    }

    private InstallProfileSnapshot _installProfileSnapshot = InstallProfileStore.Load();

    public bool IsSlimInstallProfile => _installProfileSnapshot.IsSlim;

    public bool IsAiOnlyInstallProfile => _installProfileSnapshot.IsAiOnly;

    internal void RefreshInstallProfile(InstallProfileSnapshot? snapshot = null)
    {
        _installProfileSnapshot = snapshot ?? InstallProfileStore.Load();
        OnPropertyChanged(nameof(IsSlimInstallProfile));
        OnPropertyChanged(nameof(IsAiOnlyInstallProfile));
        Settings.RefreshInstallProfile(_installProfileSnapshot);
        MiniHome.RefreshInstallProfile(_installProfileSnapshot);
        SimpleHome.RefreshInstallProfile(_installProfileSnapshot);
        NotifyDefenseVisualStateChanged();
        ApplyNavigationMode(_uiMode.Current, initialSetup: false);
    }

    private async Task<string> UpgradeInstallProfileToFullAsync()
    {
        if (!InstallProfileStore.TryUpgradeToFull())
        {
            return "Could not update install-profile.json; check permissions on %LocalAppData%\\LockTier.";
        }

        try
        {
            await Agents.Security.SetBlackboxModeCommand.ExecuteAsync("block").ConfigureAwait(true);
        }
        catch
        {
        }

        RefreshInstallProfile(InstallProfileStore.Load());
        return "Upgraded to LockTier Full Protection — AI Agent Guard, MCP Firewall & Enterprise tabs are now unlocked (all history preserved).";
    }

    [RelayCommand]
    private void ToggleNavGroup(string? groupLabel)
    {
        if (string.IsNullOrWhiteSpace(groupLabel))
        {
            return;
        }

        var startIndex = -1;
        for (var i = 0; i < NavigationPages.Count; i++)
        {
            if (string.Equals(NavigationPages[i].GroupLabel, groupLabel, StringComparison.Ordinal))
            {
                startIndex = i;
                break;
            }
        }

        if (startIndex < 0)
        {
            return;
        }

        var expanded = !NavigationPages[startIndex].IsGroupExpanded;
        NavigationPages[startIndex].IsGroupExpanded = expanded;
        NavigationPages[startIndex].IsNavItemVisible = expanded;

        for (var i = startIndex + 1; i < NavigationPages.Count; i++)
        {
            if (NavigationPages[i].HasGroupLabel)
            {
                break;
            }
            NavigationPages[i].IsNavItemVisible = expanded;
        }
    }

    private void OnSettingsUiScaleChanged(object? sender, double factor)
    {
        void Apply()
        {
            if (_disposed) return;
            var label = Settings.CurrentUiScaleLabel;
            if (string.Equals(SelectedUiScale, label, StringComparison.Ordinal))
            {
                return;
            }

            _updatingUiScale = true;
            try
            {
                SelectedUiScale = label;
            }
            finally
            {
                _updatingUiScale = false;
            }
        }

        if (global::Avalonia.Threading.Dispatcher.UIThread.CheckAccess()) Apply();
        else global::Avalonia.Threading.Dispatcher.UIThread.Post(Apply);
    }

    private void OnFontPresetStoreChanged()
    {
        void Apply()
        {
            if (_disposed) return;
            var loaded = FontPresetStore.Load();
            if (string.Equals(SelectedFontPreset, loaded, StringComparison.Ordinal))
            {
                return;
            }

            _updatingFontPreset = true;
            try
            {
                SelectedFontPreset = loaded;
            }
            finally
            {
                _updatingFontPreset = false;
            }
        }

        if (global::Avalonia.Threading.Dispatcher.UIThread.CheckAccess()) Apply();
        else global::Avalonia.Threading.Dispatcher.UIThread.Post(Apply);
    }

    private void OnThemeChanged(object? sender, EventArgs e)
    {
        void Apply()
        {
            if (_disposed) return;
            _updatingTheme = true;
            try
            {
                SelectedTheme = ThemeLabel(_theme.Current);
            }
            finally
            {
                _updatingTheme = false;
            }

            OnPropertyChanged(nameof(IsGlassTheme));
            OnPropertyChanged(nameof(IsGlassDarkTheme));
            OnPropertyChanged(nameof(IsGlassLight));
            OnPropertyChanged(nameof(IsDarkTheme));
            OnPropertyChanged(nameof(IsLightTheme));
            OnPropertyChanged(nameof(IsMidnightTheme));
            OnPropertyChanged(nameof(IsWarmTheme));
            OnPropertyChanged(nameof(IsMatteCarbonTheme));
            OnPropertyChanged(nameof(IsBrushedPlatinumTheme));
            OnPropertyChanged(nameof(IsSovereignPlatinumTheme));
            OnPropertyChanged(nameof(IsSovereignLightTheme));
        }

        if (global::Avalonia.Threading.Dispatcher.UIThread.CheckAccess()) Apply();
        else global::Avalonia.Threading.Dispatcher.UIThread.Post(Apply);
    }

    private static string ThemeLabel(UiTheme theme) => theme switch
    {
        UiTheme.Light => "Light",
        UiTheme.DarkMidnight => "Dark Midnight",
        UiTheme.LightWarm => "Light Warm",
        UiTheme.GlassDark => "Glass Dark",
        UiTheme.GlassLight => "Glass Light",
        UiTheme.MatteCarbon => "Matte Carbon",
        UiTheme.BrushedPlatinum => "Brushed Platinum",
        UiTheme.SovereignPlatinum => "Sovereign Platinum",
        UiTheme.SovereignLight => "Sovereign Light",
        _ => "Dark",
    };

    public NanoHomePageViewModel NanoHome { get; }

    public MiniHomePageViewModel MiniHome { get; }

    public SimpleHomePageViewModel SimpleHome { get; }

    public AgentDashboardPageViewModel AgentDashboard { get; }

    public OverviewPageViewModel Overview { get; }

    public PrivacyOverviewPageViewModel PrivacyOverview { get; }

    public ConnectionsPageViewModel Connections { get; }

    public AppsPageViewModel Apps { get; }

    public EventsPageViewModel Events { get; }

    public FirewallPageViewModel Firewall { get; }

    public PrivacyShieldPageViewModel PrivacyShield { get; }

    public ThreatShieldPageViewModel ThreatShield { get; }

    public DeepScannerPageViewModel DeepScanner { get; }

    public void OpenDeepScanner() => NavigateContextual(DeepScanner);

    public LockTierNeuralDashboardPageViewModel LockTierNeural { get; }

    public DeviceDashboardPageViewModel DeviceDashboard { get; }

    partial void OnShellInitialized();

    partial void RegisterOverviewExtensionPages(List<PageViewModel> pages, IUserInteraction interaction);

    partial void RegisterSimpleExtensionPages(ObservableCollection<PageViewModel> navPages);

    partial void DisposeExtensionPages();

    public DeviceShieldPageViewModel DeviceShield { get; }

    public SecurityPageViewModel Security { get; }

    public AgentsPageViewModel Agents { get; }

    public AgentStatsPageViewModel AgentStats { get; }

    public AgentHealthPageViewModel AgentHealth { get; }

    public AiPrivacyPageViewModel AiPrivacy { get; }

    public VaultGatewayPageViewModel VaultGateway { get; }

    public AiAnalystPageViewModel AiAnalyst { get; }

    public SupportPageViewModel Support { get; }

    public AboutLockTierPageViewModel AboutLockTier { get; }

    public PlansAndPricingPageViewModel PlansAndPricing { get; }

    public EnterprisePageViewModel Enterprise { get; }

    public EnterpriseCompliancePageViewModel EnterpriseCompliance { get; }

    public EnterpriseGuidePageViewModel EnterpriseGuide { get; }

    public EnterpriseHowToPageViewModel EnterpriseHowTo { get; }

    public SettingsPageViewModel Settings { get; }

    public ObservableCollection<PageViewModel> Pages { get; }

    public ObservableCollection<PageViewModel> NavigationPages { get; } = [];

    [ObservableProperty]
    private PageViewModel _selectedPage;

    partial void OnSelectedPageChanged(PageViewModel value)
    {
        if (NavigationPages.Contains(value))
        {
            _lastNavigationPage = value;
            _contextualReturnStack.Clear();
        }

        SyncActiveDomainSubTabs(value);
        OnPropertyChanged(nameof(SelectedNavigationPage));
        OnPropertyChanged(nameof(HasContextualReturn));
        OnPropertyChanged(nameof(ContextualReturnText));
        OnPropertyChanged(nameof(IsSettingsPageSelected));
        OnPropertyChanged(nameof(IsSupportPageSelected));
        OnPropertyChanged(nameof(IsAboutPageSelected));
        OnPropertyChanged(nameof(IsPlansPricingPageSelected));

        if (ReferenceEquals(value, PrivacyShield) || ReferenceEquals(value, PrivacyOverview))
        {
            PrivacyShield.RefreshCommunitySharingState();
        }

        if (_presentationVisible)
        {
            (_activePage as IActivatablePage)?.Deactivate();
            (value as IActivatablePage)?.Activate();
        }

        _activePage = value;
    }

    private readonly IApiKeyProtector _onboardingProtector;

    private readonly ILoopbackListenerInspector? _listenerInspector;
    private PageViewModel? _activePage;
    private readonly Stack<PageViewModel> _contextualReturnStack = new();
    private PageViewModel? _lastNavigationPage;
    private bool _presentationVisible = true;
    private bool _trayFlyoutVisible;

    public bool IsTrayFlyoutVisible => _trayFlyoutVisible;

    /// <summary>True while a Simple/Mini surface shows a page outside its sidebar.</summary>
    public bool HasContextualReturn => _contextualReturnStack.Count > 0;

    /// <summary>Label for the contextual back control.</summary>
    public string ContextualReturnText =>
        _contextualReturnStack.Count == 0 ? string.Empty : $"Back to {_contextualReturnStack.Peek().Title}";

    /// <summary>
    /// Sidebar selection. A contextual sub-page keeps its parent section highlighted instead of
    /// clearing the ListBox selection.
    /// </summary>
    public PageViewModel? SelectedNavigationPage
    {
        get => ResolveDomainRootPage(SelectedPage) ??
               (ReferenceEquals(SelectedPage, Settings) || ReferenceEquals(SelectedPage, Support) || ReferenceEquals(SelectedPage, AboutLockTier) || ReferenceEquals(SelectedPage, PlansAndPricing)
                   ? null
                   : _lastNavigationPage);
        set
        {
            if (value is not null && !ReferenceEquals(value, SelectedPage))
            {
                _explicitActiveSubTab = null;
                SelectedPage = value;
            }
        }
    }

    private void NavigateToTarget(PageViewModel page)
    {
        if (!IsAdvancedMode)
        {
            NavigateContextual(page);
        }
        else
        {
            SelectedPage = page;
        }
    }

    internal void ReturnToDomainRoot(PageViewModel page)
    {
        if (page is null)
        {
            return;
        }

        if (ReferenceEquals(SelectedNavigationPage, page) && !ReferenceEquals(SelectedPage, page))
        {
            _explicitActiveSubTab = null;
            _contextualReturnStack.Clear();
            SelectedPage = page;
            RaiseNavigationStateChanged();
        }
    }

    /// <summary>
    /// Opens a page without persisting a different UI mode. When the page is not in the current
    /// sidebar the previous page is offered as a direct return path.
    /// </summary>
    private void NavigateContextual(PageViewModel page)
    {
        ArgumentNullException.ThrowIfNull(page);
        if (NavigationPages.Contains(SelectedPage))
        {
            _lastNavigationPage = SelectedPage;
        }

        if (_contextualReturnStack.Count > 0 && ReferenceEquals(_contextualReturnStack.Peek(), page))
        {
            _contextualReturnStack.Pop();
            SelectedPage = page;
            RaiseNavigationStateChanged();
            return;
        }

        var previous = SelectedPage;
        var fromHome = ReferenceEquals(previous, SimpleHome) || ReferenceEquals(previous, MiniHome) || ReferenceEquals(previous, NanoHome);
        var shouldPushReturn = !ReferenceEquals(page, previous) &&
            (!NavigationPages.Contains(page) || fromHome);
        SelectedPage = page;
        if (shouldPushReturn && (_contextualReturnStack.Count == 0 || !ReferenceEquals(_contextualReturnStack.Peek(), previous)))
        {
            _contextualReturnStack.Push(previous);
        }

        RaiseNavigationStateChanged();
    }

    [RelayCommand]
    private void GoBack()
    {
        if (_contextualReturnStack.Count > 0)
        {
            var target = _contextualReturnStack.Pop();
            SelectedPage = target;
        }

        RaiseNavigationStateChanged();
    }

    private void RaiseNavigationStateChanged()
    {
        OnPropertyChanged(nameof(HasContextualReturn));
        OnPropertyChanged(nameof(ContextualReturnText));
        OnPropertyChanged(nameof(SelectedNavigationPage));
    }

    public void SetPresentationVisible(bool visible)
    {
        if (_presentationVisible == visible)
        {
            return;
        }

        _presentationVisible = visible;
        ThreatShield.SetPresentationVisible(visible);
        if (visible)
        {
            LockTierAlertService.DismissPendingOnWindowShown();
            _trayProtectionTimer.StopTimer();
            _monitor.Start();
            Agents.SetTrayMonitoring(false);
            _traffic.Start();
            (_activePage as IActivatablePage)?.Activate();
            RefreshStatus();
            _ = CheckForUpdatesAsync();
        }
        else
        {
            Agents.SetTrayMonitoring(true);
            if (!_trayFlyoutVisible)
            {
                (_activePage as IActivatablePage)?.Deactivate();
                _traffic.Stop();
                _monitor.Stop();
                _trayProtectionTimer.Start();
            }
        }

        Security.SetPresentationVisible(visible);
        ThreatShield.SetDesktopWindowVisible(visible);
    }

    /// <summary>
    /// Wakes up <see cref="MiniHome"/> and live monitoring while the borderless system-tray Nano
    /// popover is open over a hidden/minimized main window, then restores low-power mode on close.
    /// </summary>
    public void SetTrayFlyoutVisible(bool visible)
    {
        if (_trayFlyoutVisible == visible)
        {
            return;
        }

        _trayFlyoutVisible = visible;
        OnPropertyChanged(nameof(IsTrayFlyoutVisible));

        if (visible)
        {
            if (!_presentationVisible)
            {
                _trayProtectionTimer.StopTimer();
                _monitor.Start();
            }

            // Always activate & sync MiniHome when opening the tray Nano flyout — even when
            // the main window is currently visible in Simple or Advanced mode (where MiniHome
            // is inactive and would otherwise render stale shield states).
            MiniHome.Activate();
            RefreshStatus();
        }
        else if (!_presentationVisible)
        {
            MiniHome.Deactivate();
            if (!ReferenceEquals(_activePage, MiniHome) && !ReferenceEquals(_activePage, NanoHome))
            {
                (_activePage as IActivatablePage)?.Deactivate();
            }

            _traffic.Stop();
            _monitor.Stop();
            _trayProtectionTimer.Start();
        }
        else if (!ReferenceEquals(_activePage, MiniHome) && !ReferenceEquals(_activePage, NanoHome))
        {
            MiniHome.Deactivate();
        }
    }

    [ObservableProperty]
    private string _statusMonitoringText = "Monitoring: starting";

    [ObservableProperty]
    private string _statusSourceText = "Data source: starting";

    [ObservableProperty]
    private string _statusIpcText = "IPC: not connected";

    [ObservableProperty]
    private string _statusStorageText = "Database: not connected";

    [ObservableProperty]
    private string _statusFirewallText = "Firewall writes: read-only";

    [ObservableProperty]
    private string _footerText = "Local only · no driver · no telemetry · no remote access.";

    [ObservableProperty]
    private string _statusModeText = "In-process monitor";







    [ObservableProperty]
    private string _statusFirewallBadgeText = "READ-ONLY";

    /// <summary>Neutral lamp colour while the service has not reported the protection state.</summary>
    internal const string UnknownLampColor = ShieldProtection.UnknownColor;

    /// <summary>Amber lamp: shield on, but the network filter has not verified the rules (non-Windows).</summary>
    internal const string UnverifiedLampColor = ShieldProtection.DegradedColor;

    [ObservableProperty]
    private IBrush _statusFirewallBadgeBrush = new SolidColorBrush(Color.Parse("#FB7185"));

    public bool IsServiceMode { get; }

    public ServiceStatusSnapshot? ServiceStatus { get; private set; }

    public string VersionText =>
        $"v{typeof(ShellViewModel).Assembly.GetName().Version?.ToString(3) ?? "0.0.0"}";

    public void Start()
    {
        if (_presentationVisible)
        {
            _monitor.Start();
            _traffic.Start();
        }
        else
        {
            _trayProtectionTimer.Start();
        }

        Overview.Refresh();
        if (!ReferenceEquals(SimpleHome, SelectedPage))
        {
            (SimpleHome as IActivatablePage).Deactivate();
        }

        if (!ReferenceEquals(MiniHome, SelectedPage) && !ReferenceEquals(NanoHome, SelectedPage))
        {
            (MiniHome as IActivatablePage).Deactivate();
        }

        foreach (var page in Pages)
        {
            if (!ReferenceEquals(page, SelectedPage))
            {
                (page as IActivatablePage)?.Deactivate();
            }
        }

        _activePage = SelectedPage;
        if (_presentationVisible)
        {
            (SelectedPage as IActivatablePage)?.Activate();
        }
        else
        {
            (_activePage as IActivatablePage)?.Deactivate();
        }
        RefreshStatus();
        _updateTimer.Start();
        _ = ProbeServiceAsync(force: true);
        _ = CheckForUpdatesOnStartupAsync();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _updateTimer.StopTimer();
        _updateTimer.Tick -= OnUpdateTimerTick;
        if (_updateTimer is IDisposable d1)
        {
            d1.Dispose();
        }
        _trayProtectionTimer.StopTimer();
        _trayProtectionTimer.Tick -= OnTrayProtectionTimerTick;
        if (_trayProtectionTimer is IDisposable d2)
        {
            d2.Dispose();
        }
        _updateChecker.Changed -= OnUpdateCheckerChanged;
        _monitor.Updated -= OnMonitorUpdated;
        LockTierNeural.PropertyChanged -= OnNeuralPropertyChanged;
        LockTierNeural.PropertyChanged -= OnDefenseLayerPropertyChanged;
        Agents.Security.PropertyChanged -= OnDefenseLayerPropertyChanged;
        LockTierNeural.Dispose();
        DisposeExtensionPages();
        if (_reachability is not null)
        {
            _reachability.Answered -= OnServiceAnswered;
            _reachability.Unreachable -= OnServiceUnreachable;
            Firewall.ProtectionStatusApplied -= OnFirewallProtectionApplied;
        }

        Firewall.PropertyChanged -= OnFirewallStateChanged;
        PrivacyShield.PropertyChanged -= OnDefenseLayerPropertyChanged;
        ThreatShield.PropertyChanged -= OnDefenseLayerPropertyChanged;
        DeviceShield.PropertyChanged -= OnDeviceShieldGatewayStateChanged;
        Enterprise.PropertyChanged -= OnEnterpriseStateChanged;
        Settings.UiScaleChanged -= OnSettingsUiScaleChanged;
        FontPresetStore.Changed -= OnFontPresetStoreChanged;
        _theme.Changed -= OnThemeChanged;
        _uiMode.Changed -= OnUiModeChanged;
        AlertCenter.Changed -= OnAlertCenterChanged;
        NotificationSettingsStore.Changed -= OnNotificationSettingsChanged;
        _cancellation.Cancel();
        _cancellation.Dispose();
        if (_ownsUpdateChecker)
        {
            _updateChecker.Dispose();
        }
        NanoHome.Dispose();
        MiniHome.Dispose();
        SimpleHome.Dispose();
        Overview.Dispose();
        Connections.Dispose();
        Apps.Dispose();
        Events.Dispose();
        Firewall.Dispose();
        PrivacyShield.Dispose();
        Security.Dispose();
        AgentDashboard.Dispose();
        AiPrivacy.Dispose();
        VaultGateway.Dispose();
        Agents.Dispose();
        DeviceDashboard.Dispose();
        DeviceShield.Dispose();
        ThreatShield.Dispose();
        DeepScanner.Dispose();
        AiAnalyst.Dispose();
        Settings.Dispose();
        Enterprise.Dispose();
        EnterpriseCompliance.Dispose();
        _traffic.Dispose();
        _monitor.Dispose();
    }

    private void OnMonitorUpdated(object? sender, EventArgs e)
    {
        if (_disposed)
        {
            return;
        }

        if (_reachability is not null && IsServiceMode)
        {
            // In service mode the monitor reads the same daemon: a transport failure there is
            // the same "unreachable" as any other call; an error the daemon answered is not.
            if (_monitor.LastException is null)
            {
                OnServiceAnswered(this, EventArgs.Empty);
            }
            else if (_monitor.LastException is not ServiceUnavailableException { ServiceResponded: true })
            {
                MarkServiceUnreachable();
            }
        }

        if (_presentationVisible)
        {
            RefreshStatus();
        }

        ThreatShield.InspectConnections(_monitor.Connections);
        LockTierNeural.ObserveConnections(_monitor.Connections);
        _ = ProbeServiceAsync();
        _ = ProbeProtectionAsync();
    }

    /// <summary>
    /// Off Windows the header (Overview.StatusText) and the footer read the filter enforcement
    /// summary that Network Control re-reads on its own schedule. Re-render them in the same
    /// update as the page, so the three never state two different answers (the page saying
    /// "generation N verified" while the header still says it is not acknowledged).
    /// </summary>
    private void OnFirewallStateChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName is null
            or nameof(FirewallPageViewModel.ShieldEnabled)
            or nameof(FirewallPageViewModel.ShieldLevel)
            or nameof(FirewallPageViewModel.ProtectionKnown))
        {
            NotifyDefenseVisualStateChanged();
        }

        if (OperatingSystem.IsWindows())
        {
            return;
        }

        if (e.PropertyName is nameof(FirewallPageViewModel.Enforcement) or nameof(FirewallPageViewModel.ProtectionKnown))
        {
            RefreshStatus();
        }
    }

    /// <summary>
    /// Off Windows: the first service call (from any page, the monitor or a probe) that cannot
    /// reach the daemon turns the header, footer lamp, Network Control, Simple home and Mini to
    /// unknown together, without waiting for each page's own poll (maintainer ruling: unreachable
    /// is unknown, never protected).
    /// </summary>
    private void OnServiceUnreachable(object? sender, EventArgs e)
    {
        if (global::Avalonia.Threading.Dispatcher.UIThread.CheckAccess())
        {
            MarkServiceUnreachable();
        }
        else
        {
            global::Avalonia.Threading.Dispatcher.UIThread.Post(MarkServiceUnreachable);
        }
    }

    private void MarkServiceUnreachable()
    {
        if (_disposed || _reachability is null)
        {
            return;
        }

        if (_serviceUnreachable && _protection is null && !Firewall.ProtectionKnown)
        {
            return; // Already unknown everywhere; do not rebuild the rows on every failed tick.
        }

        _serviceUnreachable = true;
        _protection = null;
        Firewall.ApplyProtectionUnavailable("Protection status unknown: the local service did not answer.");
        RefreshStatus();
    }

    /// <summary>
    /// The first answer after the daemon was unreachable: an older "offline" probe result no
    /// longer describes it, and the shell re-reads status at once so the header, the footer and
    /// the pages return from the same answer instead of one probe interval apart.
    /// </summary>
    private void OnServiceAnswered(object? sender, EventArgs e)
    {
        if (Volatile.Read(ref _serviceUnreachable))
        {
            Interlocked.Increment(ref _serviceProbeGeneration);
        }

        if (global::Avalonia.Threading.Dispatcher.UIThread.CheckAccess())
        {
            HandleServiceAnswered();
        }
        else
        {
            global::Avalonia.Threading.Dispatcher.UIThread.Post(HandleServiceAnswered);
        }
    }

    private void HandleServiceAnswered()
    {
        if (_disposed || !_serviceUnreachable)
        {
            return;
        }

        _serviceUnreachable = false;
        if (ServiceStatus is { IsConnected: false })
        {
            ServiceStatus = null;
        }

        RefreshStatus();
        ThreatShield.OnServiceReconnected();
        _ = ProbeServiceAsync(force: true);
        _ = ProbeProtectionAsync(force: true);
    }

    /// <summary>A protection answer read by Network Control itself feeds the header and footer too.</summary>
    private void OnFirewallProtectionApplied(object? sender, ProtectionStatus status)
    {
        _serviceUnreachable = false;
        _protection = status;
        RefreshStatus();
        NotifyDefenseVisualStateChanged();
    }

    internal async Task ProbeProtectionAsync(bool force = false)
    {
        if (_disposed || _serviceClient is null)
        {
            return;
        }

        while (_inFlightProtectionProbe is { IsCompleted: false } existing)
        {
            if (!force)
            {
                return;
            }

            try
            {
                await existing.ConfigureAwait(true);
            }
#pragma warning disable CA1031
            catch (Exception)
#pragma warning restore CA1031
            {
            }

            if (_disposed)
            {
                return;
            }
        }

        if (!force && DateTimeOffset.UtcNow - _lastProtectionProbeUtc < TimeSpan.FromSeconds(5))
        {
            return;
        }

        var probeTask = RunProtectionProbeCoreAsync(force);
        _inFlightProtectionProbe = probeTask;
        try
        {
            await probeTask.ConfigureAwait(true);
        }
        finally
        {
            if (ReferenceEquals(_inFlightProtectionProbe, probeTask))
            {
                _inFlightProtectionProbe = null;
            }
        }
    }

    private async Task RunProtectionProbeCoreAsync(bool force)
    {
        if (_disposed || _serviceClient is null)
        {
            return;
        }

        _lastProtectionProbeUtc = DateTimeOffset.UtcNow;
        var token = _cancellation.Token;

        try
        {
            var protection = await _serviceClient
                .SendAsync<ProtectionStatus>(IpcCommandTypes.ProtectionStatus, null, token)
                .ConfigureAwait(true);
            if (_disposed)
            {
                return;
            }

            _consecutiveProtectionFailures = 0;
            _protection = protection;
            RefreshStatus();
            NotifyNewPendingApps(_protection);
            // The Home page and the global header read the same service authority; the cache must
            // be fed even when another page is selected, or a change made by another client sticks.
            if (_protection is not null)
            {
                Firewall.UpdateProtectionStatus(_protection);
            }

            // Re-read the lamp after the shield/enforcement state was applied above.
            RefreshStatus();
        }
        catch (ServiceUnavailableException)
        {
            HandleProtectionProbeFailure(force);
        }
#pragma warning disable CA1031 // An older service build simply does not expose the shield yet.
        catch (Exception)
#pragma warning restore CA1031
        {
            HandleProtectionProbeFailure(force);
        }
    }

    private void HandleProtectionProbeFailure(bool force)
    {
        _consecutiveProtectionFailures++;
        // On loaded or slower machines a single transient IPC timeout must not flip an active
        // shield to UNKNOWN/OFF and back on the next poll; hold the last confirmed state until
        // consecutive polls fail (or a manual forced check fails).
        if (!force && _protection is not null && _consecutiveProtectionFailures < TransientProbeFailureThreshold)
        {
            return;
        }

        _protection = null;
        Firewall.ApplyProtectionUnavailable("Protection status unknown: the local service did not answer.");
        RefreshStatus();
    }

    /// <summary>
    /// Raises the tray toast when LockTier Shield starts waiting on new applications. A burst of
    /// pending sockets is aggregated into one alert so the notification area cannot be flooded.
    /// </summary>
    private void NotifyNewPendingApps(ProtectionStatus? protection)
    {
        if (protection is not { Enabled: true } || protection.Pending.Count == 0)
        {
            _notifiedPendingApps.Clear();
            return;
        }

        var pending = protection.Pending
            .Where(app => !ShieldProcessFilter.IsIgnored(app.AppPath))
            .ToList();
        if (pending.Count == 0)
        {
            _notifiedPendingApps.Clear();
            return;
        }

        var current = new HashSet<string>(
            pending.Select(app => app.AppPath),
            StringComparer.OrdinalIgnoreCase);
        var newApps = pending
            .Where(app => !_notifiedPendingApps.Contains(app.AppPath))
            .Select(app => ProtectionAlertContext.Enrich(app, _monitor.Connections))
            .ToList();

        // Decisions already made drop out, so an application that appears again can alert again.
        _notifiedPendingApps.IntersectWith(current);
        foreach (var app in newApps)
        {
            _notifiedPendingApps.Add(app.AppPath);
        }

        if (newApps.Count == 0)
        {
            return;
        }

        var names = string.Join(", ", newApps.Take(3).Select(app => app.AppName));
        var suffix = newApps.Count > 3 ? $" (+{newApps.Count - 3} more)" : string.Empty;
        var message = newApps.Count == 1
            ? $"{newApps[0].AppName} opened an outbound connection to {RemoteSummary(newApps[0])} and has no Block/Allow decision yet. " +
              "This is not a malware verdict and nothing is blocked. Open Firewall to review the connection and decide."
            : $"{newApps.Count} new outbound applications have no Block/Allow decision yet: {names}{suffix}. " +
              "This is not a malware verdict and nothing is blocked. Open Firewall to review them.";

        LockTierAlertService.Show(
            "LockTier Shield decision needed",
            message,
            page: typeof(FirewallPageViewModel),
            focusApps: newApps.Select(app => app.AppPath).ToList());
    }

    private static string RemoteSummary(ProtectionPendingApp app) =>
        app.RemoteEndpoints.Count == 0
            ? "an unreported remote endpoint"
            : string.Join(", ", app.RemoteEndpoints);

    private void NavigatePreservingUiMode(PageViewModel page)
    {
        ArgumentNullException.ThrowIfNull(page);

        if (IsNanoMode)
        {
            _uiMode.Apply(UiMode.Mini);
            NavigateContextual(page);
            return;
        }

        if (IsMiniMode || IsSimpleMode)
        {
            NavigateContextual(page);
            return;
        }

        if (NavigationPages.Contains(page))
        {
            SelectedPage = page;
        }
        else
        {
            NavigateContextual(page);
        }
    }

    /// <summary>
    /// Selects the page a tray alert points at and highlights the applications it was about.
    /// Called from the alert's Open action or the notification history on the UI thread.
    /// </summary>
    public void NavigateToPage(Type pageViewModelType, IReadOnlyList<string>? focusApps = null)
    {
        ArgumentNullException.ThrowIfNull(pageViewModelType);
        if (pageViewModelType == typeof(NanoHomePageViewModel))
        {
            SelectedPage = NanoHome;
            return;
        }

        if (pageViewModelType == typeof(MiniHomePageViewModel))
        {
            SelectedPage = MiniHome;
            return;
        }

        if (pageViewModelType == typeof(SimpleHomePageViewModel))
        {
            SelectedPage = SimpleHome;
            return;
        }

        if (pageViewModelType == typeof(ConnectionsPageViewModel))
        {
            Overview.SelectedMonitoringTabIndex = 0;
            NavigatePreservingUiMode(Overview);
            return;
        }

        if (pageViewModelType == typeof(AppsPageViewModel))
        {
            Overview.SelectedMonitoringTabIndex = 1;
            NavigatePreservingUiMode(Overview);
            return;
        }

        if (pageViewModelType == typeof(EventsPageViewModel))
        {
            Overview.SelectedMonitoringTabIndex = 2;
            NavigatePreservingUiMode(Overview);
            return;
        }

        if (pageViewModelType == typeof(AgentStatsPageViewModel))
        {
            pageViewModelType = typeof(AgentDashboardPageViewModel);
        }

        foreach (var page in Pages)
        {
            if (!pageViewModelType.IsInstanceOfType(page))
            {
                continue;
            }

            NavigatePreservingUiMode(page);
            if (focusApps is { Count: > 0 } && page == Firewall)
            {
                Firewall.FocusPendingApps(focusApps);
            }

            return;
        }
    }

    public ObservableCollection<AlertRecord> Alerts => AlertCenter.Items;

    public string AppVersionText { get; } = ResolveAppVersionText();

    private static string ResolveAppVersionText()
    {
        var info = typeof(ShellViewModel).Assembly
            .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>()
            .FirstOrDefault()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
        {
            var clean = info.Split('+', 2)[0].Trim();
            return clean.StartsWith('v') ? clean : $"v{clean}";
        }

        var ver = typeof(ShellViewModel).Assembly.GetName().Version;
        return ver is not null ? $"v{ver.Major}.{ver.Minor}.{ver.Build}" : "v1.5.6";
    }

    public int UnreadAlertCount => AlertCenter.UnreadCount;

    public bool HasUnreadAlerts => UnreadAlertCount > 0;

    public bool HasAlerts => Alerts.Count > 0;

    [RelayCommand]
    private void MarkAllAlertsRead() => AlertCenter.MarkAllRead();

    [RelayCommand]
    private void ClearAlerts() => AlertCenter.Clear();

    /// <summary>Opens the page an alert belongs to and highlights what it was about.</summary>
    /// <summary>
    /// Reopens the optional-module onboarding dialog (for example after "Skip for now"), from
    /// Settings in any UI mode.
    /// </summary>
    public Task RunOnboardingAsync(Window owner)
    {
        ArgumentNullException.ThrowIfNull(owner);
        return FirstRunDialog.ShowAsync(owner, _onboardingProtector, _listenerInspector);
    }

    public void OpenAlert(AlertRecord alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        AlertCenter.MarkRead(alert);
        if (alert.Page is not null)
        {
            LockTierAlertService.InvokeAlertAction(() => NavigateToPage(alert.Page, alert.FocusApps));
        }

        LockTierAlertService.InvokeAlertAction(alert.OnOpen);
    }

    private void OnAlertCenterChanged(object? sender, EventArgs e)
    {
        OnPropertyChanged(nameof(UnreadAlertCount));
        OnPropertyChanged(nameof(HasUnreadAlerts));
        OnPropertyChanged(nameof(HasAlerts));
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, IBrush> CachedStatusBadgeBrushes = new(StringComparer.OrdinalIgnoreCase);

    private static IBrush GetCachedStatusBadgeBrush(string hex) =>
        CachedStatusBadgeBrushes.GetOrAdd(hex, static key => new global::Avalonia.Media.Immutable.ImmutableSolidColorBrush(Color.Parse(key)));

    private void RefreshStatus()
    {
        StatusMonitoringText = _monitor.LastError is null
            ? $"Monitoring: live · {_monitor.PollInterval.TotalSeconds:0} s"
            : $"Monitoring: unavailable · {_monitor.LastError}";

        StatusSourceText = _protection is { Enabled: true }
            ? OperatingSystem.IsWindows()
                ? "Engine: WFP"
                : Firewall.Enforcement.IsEnforcementVerified
                    ? $"Engine: {Firewall.Enforcement.VerifiedStatusText}"
                    : "Engine: blocks not verified"
            : IsServiceMode
                ? "Engine: read-only"
                : "Engine: in-process IP Helper";

        if (IsServiceMode && (ServiceStatus is { IsConnected: false } || _protection is null))
        {
            // A disconnected or unread service cannot confirm whether protection is active.
            StatusFirewallText = "Protection: unknown · service did not answer";
            StatusFirewallBadgeText = "UNKNOWN";
            StatusFirewallBadgeBrush = GetCachedStatusBadgeBrush(ShieldProtection.LampColor(null));
        }
        else if (_protection is { Enabled: true } protection)
        {
            var awaiting = protection.Pending.Count(app => !ShieldProcessFilter.IsIgnored(app.AppPath));
            // Off Windows the count follows the daemon's rules.query answer; none while unknown.
            var rules = Firewall.ShieldRuleCount(protection.OwnedRuleCount) is { } count
                ? $" · {count} rule(s)"
                : string.Empty;
            StatusFirewallText = awaiting > 0
                ? $"Protection: ON{rules} · {awaiting} pending"
                : $"Protection: ON{rules}";
            StatusFirewallBadgeText = "SHIELD ON";
            // Shield on is green only when the platform filter proved enforcement (Windows: not
            // reported, upstream green); otherwise the Degraded tone, never a verified-looking lamp.
            var level = ShieldProtection.Level(
                known: true,
                enabled: true,
                OperatingSystem.IsWindows() ? null : Firewall.Enforcement.IsEnforcementVerified);
            if (level == EnforcementLevel.Degraded)
            {
                StatusFirewallText += " · blocks not verified";
            }

            StatusFirewallBadgeBrush = GetCachedStatusBadgeBrush(ShieldProtection.LampColor(level));
        }
        else if (ServiceStatus?.Capabilities?.FirewallWrites == true)
        {
            StatusFirewallText = "Firewall writes: enabled";
            StatusFirewallBadgeText = "WRITES ON";
            StatusFirewallBadgeBrush = GetCachedStatusBadgeBrush("#FBBF24");
        }
        else
        {
            StatusFirewallText = "Protection: off";
            StatusFirewallBadgeText = "READ-ONLY";
            StatusFirewallBadgeBrush = GetCachedStatusBadgeBrush("#FB7185");
        }
        StatusModeText = IsServiceMode ? "Service" : "In-process";

        StatusStorageText = ServiceStatus?.IsConnected == true
            ? "Database: ready"
            : "Database: offline";

        StatusIpcText = ServiceStatus switch
        {
            { IsConnected: true, Capabilities: { } capabilities } =>
                $"IPC: local service · contract v{capabilities.ProtocolVersion}",
            { IsConnected: false } => "IPC: service offline",
            _ => IsServiceMode ? "IPC: probing" : "IPC: not connected",
        };

        FooterText = IsServiceMode
            ? "Local service · no driver · no telemetry · no remote access."
            : "In-process monitor · no service · no driver · no telemetry.";
        RefreshHeaderStatus();
    }

    /// <summary>
    /// The global header is bound to Overview.StatusText while other pages are shown. Update that
    /// one line from the service authority without activating the dashboard or its polling.
    /// </summary>
    private void RefreshHeaderStatus()
    {
        if (_monitor.LastError is not null)
        {
            // Off Windows the monitor reads the same daemon: when the protection state is not
            // known either, the header says so first, not only that the monitor is unavailable.
            Overview.SetHeaderStatus(!OperatingSystem.IsWindows() && IsServiceMode && _protection is null
                ? $"Protection status unknown: the local service did not answer. Monitor unavailable: {_monitor.LastError}"
                : $"Monitor unavailable: {_monitor.LastError}");
            return;
        }

        if (_serviceUnreachable)
        {
            // Same signal as the footer lamp and the pages (off Windows only; see the client wrapper).
            Overview.SetHeaderStatus("Protection status unknown: the local service did not answer.");
            return;
        }

        if (IsServiceMode && ServiceStatus is { IsConnected: false })
        {
            Overview.SetHeaderStatus("Protection status unknown: the local service is offline.");
            return;
        }

        if (IsServiceMode && _protection is null)
        {
            Overview.SetHeaderStatus("Protection status unknown: waiting for the local service.");
            return;
        }

        Overview.SetHeaderStatus(OverviewPageViewModel.ComposeStatus(Overview.ProtectionState?.Invoke()));
    }

    private async Task ProbeServiceAsync(bool force = false)
    {
        if (_disposed || _serviceProbe is null)
        {
            return;
        }

        while (_inFlightServiceProbe is { IsCompleted: false } existing)
        {
            if (!force)
            {
                return;
            }

            try
            {
                await existing.ConfigureAwait(true);
            }
            catch
            {
            }

            if (_disposed)
            {
                return;
            }
        }

        // The monitor ticks every second; probing the pipe at the same rate would double the
        // request load for a status string that rarely changes.
        if (!force && DateTimeOffset.UtcNow - _lastProbeUtc < TimeSpan.FromSeconds(5))
        {
            return;
        }

        var probeTask = RunServiceProbeCoreAsync(force);
        _inFlightServiceProbe = probeTask;
        try
        {
            await probeTask.ConfigureAwait(true);
        }
        finally
        {
            if (ReferenceEquals(_inFlightServiceProbe, probeTask))
            {
                _inFlightServiceProbe = null;
            }
        }
    }

    private async Task RunServiceProbeCoreAsync(bool force)
    {
        if (_disposed || _serviceProbe is null)
        {
            return;
        }

        _lastProbeUtc = DateTimeOffset.UtcNow;
        var generation = Interlocked.Increment(ref _serviceProbeGeneration);
        CancellationToken token;
        try
        {
            token = _cancellation.Token;
        }
        catch (ObjectDisposedException)
        {
            return;
        }
        try
        {
            var status = await _serviceProbe.ProbeAsync(token).ConfigureAwait(true);
            if (_disposed || generation != Volatile.Read(ref _serviceProbeGeneration))
            {
                return;
            }

            if (status.IsConnected)
            {
                _consecutiveServiceFailures = 0;
            }
            else if (!force && ServiceStatus is { IsConnected: true } && !status.ServiceResponded)
            {
                _consecutiveServiceFailures++;
                if (_consecutiveServiceFailures < TransientProbeFailureThreshold)
                {
                    return;
                }
            }

            if (_reachability is not null && IsServiceMode && !status.IsConnected)
            {
                // Off Windows the probe's failure joins the shared reachability signal. An error the
                // daemon itself answered (a command an older build lacks) means it is reachable: it
                // is not "offline", so the earlier status line stays and nothing turns unknown.
                if (status.ServiceResponded)
                {
                    OnServiceAnswered(this, EventArgs.Empty);
                    RefreshStatus();
                    return;
                }

                ServiceStatus = status;
                MarkServiceUnreachable();
                RefreshStatus();
                return;
            }

            ServiceStatus = status;
            RefreshStatus();
        }
        catch (OperationCanceledException) when (_disposed || token.IsCancellationRequested)
        {
            // Shutting down.
        }
        finally
        {
        }
    }
}
