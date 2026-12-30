// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using LockTier.Contracts.Blackbox;
using LockTier.Presentation;
using CommunityToolkit.Mvvm.Input;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Streamlined home page for Simple mode: presents protection status, one-click Firewall/Privacy
/// controls, pending app requests, currently online apps, and live AI agent activity without technical jargon.
/// </summary>
public sealed partial class SimpleHomePageViewModel : PageViewModel, IActivatablePage, IDisposable
{
    private const int MaxRecentAgentEntries = 15;
    private bool _isActive = true;
    private bool _agentActivitySyncQueued;
    private InstallProfileSnapshot _installProfile = InstallProfileStore.Load();

    private readonly Action _openFirewall;
    private readonly Action _openPrivacyOverview;
    private readonly Action _openNetworkAdvanced;
    private readonly Action _switchToAdvanced;
    private readonly Action _openAgentsAdvanced;
    private readonly Action _openThreatShield;
    private readonly Action _openDeviceShield;

    public SimpleHomePageViewModel(
        OverviewPageViewModel overview,
        FirewallPageViewModel firewall,
        PrivacyShieldPageViewModel privacyShield,
        AgentsPageViewModel agents,
        Action openFirewall,
        Action openPrivacyOverview,
        Action openNetworkAdvanced,
        Action switchToAdvanced,
        Action? openAgentsAdvanced = null,
        ThreatShieldPageViewModel? threatShield = null,
        Action? openThreatShield = null,
        DeviceShieldPageViewModel? deviceShield = null,
        Action? openDeviceShield = null)
        : base("Home", "Essential firewall, privacy blocker, network, and AI agent overview", "H")
    {
        Overview = overview ?? throw new ArgumentNullException(nameof(overview));
        Firewall = firewall ?? throw new ArgumentNullException(nameof(firewall));
        PrivacyShield = privacyShield ?? throw new ArgumentNullException(nameof(privacyShield));
        Agents = agents ?? throw new ArgumentNullException(nameof(agents));
        ThreatShield = threatShield;
        DeviceShield = deviceShield;
        _openFirewall = openFirewall ?? throw new ArgumentNullException(nameof(openFirewall));
        _openPrivacyOverview = openPrivacyOverview ?? throw new ArgumentNullException(nameof(openPrivacyOverview));
        _openNetworkAdvanced = openNetworkAdvanced ?? throw new ArgumentNullException(nameof(openNetworkAdvanced));
        _switchToAdvanced = switchToAdvanced ?? throw new ArgumentNullException(nameof(switchToAdvanced));
        _openAgentsAdvanced = openAgentsAdvanced ?? switchToAdvanced;
        _openThreatShield = openThreatShield ?? switchToAdvanced;
        _openDeviceShield = openDeviceShield ?? switchToAdvanced;

        Firewall.PropertyChanged += OnChildPropertyChanged;
        PrivacyShield.PropertyChanged += OnChildPropertyChanged;
        Overview.PropertyChanged += OnChildPropertyChanged;
        Agents.PropertyChanged += OnChildPropertyChanged;
        Agents.Security.PropertyChanged += OnChildPropertyChanged;
        if (ThreatShield is not null)
        {
            ThreatShield.PropertyChanged += OnChildPropertyChanged;
        }
        if (DeviceShield is not null)
        {
            DeviceShield.PropertyChanged += OnChildPropertyChanged;
        }
        Overview.TopApps.CollectionChanged += OnTopAppsCollectionChanged;
        Agents.Activity.CollectionChanged += OnAgentActivityCollectionChanged;
        Agents.Security.ProtectedAgents.CollectionChanged += OnProtectedAgentsCollectionChanged;

        SyncRecentAgentActivity();
    }

    public OverviewPageViewModel Overview { get; }

    public FirewallPageViewModel Firewall { get; }

    public PrivacyShieldPageViewModel PrivacyShield { get; }

    public AgentsPageViewModel Agents { get; }

    public ThreatShieldPageViewModel? ThreatShield { get; }

    public bool HasThreatShield => ThreatShield is not null;

    public DeviceShieldPageViewModel? DeviceShield { get; }

    public bool HasDeviceShield => DeviceShield is not null;

    [RelayCommand]
    private void OpenThreatShield() => _openThreatShield();

    [RelayCommand]
    private void OpenDeviceShield() => _openDeviceShield();

    public ObservableCollection<AppRow> TopApps => Overview.TopApps;

    public ObservableCollection<BlackboxAuditEntry> RecentAgentActivity { get; } = [];

    public bool HasOnlineApps => TopApps.Count > 0;

    public string OnlineAppsSummaryText => HasOnlineApps
        ? $"{Overview.ConnectionsText} active connection(s) · ↓ {Overview.DownloadText} · ↑ {Overview.UploadText}"
        : "No applications have open internet sockets right now.";

    public bool HasAgentActivity => RecentAgentActivity.Count > 0;

    public bool IsSlimInstallProfile => _installProfile.IsSlim;

    public bool IsAiOnlyInstallProfile => _installProfile.IsAiOnly;

    public bool ShowAgentShieldCard => !IsSlimInstallProfile;

    public bool ShowFirewallAndPrivacyCards => !IsAiOnlyInstallProfile;

    internal void RefreshInstallProfile(InstallProfileSnapshot? snapshot = null)
    {
        _installProfile = snapshot ?? InstallProfileStore.Load();
        OnPropertyChanged(nameof(IsSlimInstallProfile));
        OnPropertyChanged(nameof(IsAiOnlyInstallProfile));
        OnPropertyChanged(nameof(ShowAgentShieldCard));
        OnPropertyChanged(nameof(ShowFirewallAndPrivacyCards));
        if (IsSlimInstallProfile && string.Equals(SelectedShieldId, "agent", StringComparison.OrdinalIgnoreCase))
        {
            SelectedShieldId = null;
        }
        else if (IsAiOnlyInstallProfile &&
                 (string.Equals(SelectedShieldId, "firewall", StringComparison.OrdinalIgnoreCase) ||
                  string.Equals(SelectedShieldId, "privacy", StringComparison.OrdinalIgnoreCase)))
        {
            SelectedShieldId = null;
        }

        BroadcastAllChildProperties();
    }

    public bool IsShieldActive => Firewall.ProtectionKnown && Firewall.ShieldEnabled;

    public bool IsFullyProtected => IsAiOnlyInstallProfile
        ? Agents.Security.BlackboxModeIsBlock &&
          (ThreatShield is null || ThreatShield.IsBlockMode) &&
          (Neural is null || Neural.IsNeuralOn)
        : Firewall.ShieldLevel == EnforcementLevel.Protected && PrivacyShield.Enabled;

    /// <summary>Shield on, but the platform filter has not proven enforcement (off Windows only).</summary>
    public bool IsShieldUnverified => !IsAiOnlyInstallProfile && Firewall.ShieldLevel == EnforcementLevel.Degraded;

    public string HeroBadgeText => IsAiOnlyInstallProfile
        ? (IsFullyProtected ? "AI-ONLY ACTIVE" : RingActiveCount > 0 ? "AI-ONLY PARTIAL" : "AI-ONLY PAUSED")
        : !Firewall.ProtectionKnown
            ? "STATUS UNKNOWN"
            : IsShieldUnverified
                ? "NOT VERIFIED"
                : Firewall.ShieldEnabled
                    ? ShieldOnTitle(Firewall.VerifiedByOs, PrivacyShield.Enabled).Badge
                    : "MONITORING ONLY";

    public string HeroHeadlineText => IsAiOnlyInstallProfile
        ? (IsFullyProtected
            ? "AI Security Suite is active"
            : RingActiveCount > 0
                ? "AI-Only protection is partially active"
                : "AI-Only protection is paused")
        : !Firewall.ProtectionKnown
            ? "Protection status is unknown"
            : IsShieldUnverified
                ? "Shield is on, blocking is not verified"
                : Firewall.ShieldEnabled
                    ? ShieldOnTitle(Firewall.VerifiedByOs, PrivacyShield.Enabled).Headline
                    : "Firewall protection is off";

    /// <summary>Badge and headline while the shield is on. "Protected" needs a verified OS result.</summary>
    internal static (string Badge, string Headline) ShieldOnTitle(bool? verified, bool privacyShield) =>
        verified == true
            ? privacyShield
                ? ("PROTECTED", "Your computer is protected")
                : ("SHIELD ACTIVE", "Firewall Shield is protecting your apps")
            : (privacyShield ? "SETTINGS ON" : "SHIELD ACTIVE", "Protection settings on");

    public string HeroSummaryText => IsAiOnlyInstallProfile
        ? (IsFullyProtected
            ? "AI-Only profile is active: AI Agent Guard, Threat Guard, Neural AI, and Device Shield are protecting your workstation. OS Firewall and system DNS edits remain disabled for zero EDR conflict."
            : "AI-Only profile omits OS Firewall and system DNS edits for zero EDR conflict. Enable AI Agent Guard, Threat Guard, and Neural AI below for full AI-Only protection.")
        : !Firewall.ProtectionKnown
            ? "LockTier could not read the local service, so it cannot confirm whether Shield is on. Open Firewall to check."
            : IsShieldUnverified
                ? $"LockTier Shield is on, but {PlatformText.FilterName} has not confirmed enforcement yet ({Firewall.Enforcement.NotVerifiedReason}). Open Firewall to check."
                : Firewall.ShieldEnabled
                    ? (PrivacyShield.Enabled
                        ? "LockTier Shield monitors outbound apps (blocked apps stay blocked on future attempts) and Privacy Shield is actively filtering ads and trackers."
                        : "LockTier Shield monitors outbound apps and enforces your Allow or Block rules. You can also turn on the Ad & Tracker Blocker below.")
                    : "LockTier is monitoring internet usage in read-only mode. Turn on Firewall Shield to control which apps may connect.";

    public string ShieldButtonText => !Firewall.ProtectionKnown
        ? "Check Firewall"
        : Firewall.ShieldEnabled ? "Turn Shield Off" : "Turn Shield On";

    public string FirewallStatusText => !Firewall.ProtectionKnown
        ? "Unknown — the local service did not answer"
        : Firewall.ShieldEnabled
            ? (Firewall.PendingCount > 0
                ? $"Active — {Firewall.PendingCount} app(s) waiting for your decision"
                : "Active — monitoring and guarding outbound apps")
            : Firewall.ShieldStatusText;

    public string PrivacyStatusText => PrivacyShield.Enabled
        ? $"Blocking {PrivacyShield.BlockedCountText} trackers & ads ({PrivacyShield.QueriesCountText} checks)"
        : PrivacyShield.IsSupported
            ? "Off — turn on to filter trackers, telemetry, and ads locally"
            : "Requires LockTier local service (--service) to filter DNS";

    public string PrivacyActionText => PrivacyShield.Enabled ? "Turn Off" : "Turn On";

    public bool CanTogglePrivacy => PrivacyShield.IsSupported && !PrivacyShield.IsBusy;

    public string AiGuardSummaryText =>
        Agents.Security.BlackboxConnected
            ? "AI Agent Guard is active and monitoring coding-assistant sessions locally."
            : "AI Agent modules are optional — switch to Advanced mode to inspect or configure them.";

    /// <summary>
    /// Off Windows no Blackbox host hook is proven yet, so agent protection is not verified: the
    /// tile never says READY there, and it never reads the firewall or BPF state (network
    /// enforcement is not agent protection). Only a verified host/OS deny reported by the
    /// enforcement controller may say ACTIVE. Windows keeps its wording.
    /// </summary>
    private static bool AgentGuardUnproven => false;

    public string AgentGuardBadgeText =>
        AgentGuardUnproven
            ? Agents.Enforcement.CanClaimVerifiedBlocking ? "ACTIVE" : "NOT VERIFIED"
            : Agents.Security.BlackboxConnected || Agents.Enforcement.CanClaimVerifiedBlocking
            ? "ACTIVE"
            : !Firewall.ProtectionKnown && Agents.Security.ProtectedAgents.Count == 0
                ? "OFFLINE"
                : Agents.Security.ProtectedAgents.Count > 0
                    ? "DETECTED"
                    : "READY";

    public string AgentGuardStatusText =>
        AgentGuardUnproven && !Agents.Enforcement.CanClaimVerifiedBlocking
            ? Agents.Security.BlackboxConnected
                ? $"Blackbox guard connected · {Agents.Security.ProtectedAgents.Count} AI tool(s) watched · blocking is not verified on {PlatformText.OsName}"
                : $"Unsupported on {PlatformText.OsName} for now: Blackbox host hooks are not verified here, so AI agents are not protected"
            : Agents.Security.BlackboxConnected
            ? $"{Agents.Security.ProtectedAgents.Count} AI tool(s) watched · {Agents.BlockedFindingCount} blocked threat(s)"
            : !Firewall.ProtectionKnown && Agents.Security.ProtectedAgents.Count == 0
                ? "Local service unavailable — connect LockTier service to verify agent protection"
                : Agents.Security.ProtectedAgents.Count > 0
                    ? $"{Agents.Security.ProtectedAgents.Count} local AI tool(s) found · {Agents.BlockedFindingCount} blocked"
                    : "Watches AI coding tools and blocks risky commands or secret reads";

    public string AgentActivityCountText => $"{Agents.Activity.Count} events";

    public string AgentActivitySummaryText =>
        Agents.Activity.Count > 0
            ? $"{Agents.ToolCallCount} tool call(s) · {Agents.FileAccessCount} file check(s) · {Agents.BlockedFindingCount} blocked"
            : Agents.Security.BlackboxConnected
                ? "Agent Guard is listening — tool calls, file checks, and blocks will appear here."
                : "No recent AI agent activity has been recorded yet.";

    public void Activate()
    {
        _isActive = true;
        Overview.ActivateSummary();
        (PrivacyShield as IActivatablePage).Activate();
        (Agents as IActivatablePage).Activate();
        SyncRecentAgentActivity();
        BroadcastAllChildProperties();
    }

    public void Deactivate()
    {
        _isActive = false;
        (Overview as IActivatablePage).Deactivate();
        (PrivacyShield as IActivatablePage).Deactivate();
        (Agents as IActivatablePage).Deactivate();
    }

    private string _actionErrorText = string.Empty;

    /// <summary>Inline failure text for a Shield or Privacy toggle; empty when the last action worked.</summary>
    public string ActionErrorText => _actionErrorText;

    public bool HasActionError => !string.IsNullOrEmpty(_actionErrorText);

    private void SetActionError(string text)
    {
        if (_actionErrorText == text)
        {
            return;
        }

        _actionErrorText = text;
        OnPropertyChanged(nameof(ActionErrorText));
        OnPropertyChanged(nameof(HasActionError));
    }

    [RelayCommand]
    private async Task ToggleShieldAsync()
    {
        SetActionError(string.Empty);
        if (!Firewall.ProtectionKnown)
        {
            _openFirewall();
            return;
        }

        if (Firewall.ToggleShieldCommand.CanExecute(null))
        {
            await Firewall.ToggleShieldCommand.ExecuteAsync(null);
        }

        if (!string.IsNullOrWhiteSpace(Firewall.ShieldActionError))
        {
            SetActionError(Firewall.ShieldActionError);
        }
    }

    [RelayCommand]
    private async Task TogglePrivacyAsync()
    {
        SetActionError(string.Empty);
        if (!PrivacyShield.IsSupported || PrivacyShield.IsBusy)
        {
            return;
        }

        var turnOn = !PrivacyShield.Enabled;
        if (!await PrivacyShield.SetEnabledFromHomeAsync(turnOn))
        {
            var reason = string.IsNullOrWhiteSpace(PrivacyShield.StatusText) ? "the local service did not apply it" : PrivacyShield.StatusText;
            SetActionError($"Could not turn {(turnOn ? "on" : "off")} Privacy Shield: {reason}");
        }
    }

    [RelayCommand]
    private void OpenFirewall() => _openFirewall();

    [RelayCommand]
    private void OpenPrivacy() => _openPrivacyOverview();

    [RelayCommand]
    private void OpenNetworkAdvanced() => _openNetworkAdvanced();

    [RelayCommand]
    private void OpenAgents() => _openAgentsAdvanced();

    [RelayCommand]
    private void SwitchToAdvanced() => _switchToAdvanced();

    public void Dispose()
    {
        _isActive = false;
        Firewall.PropertyChanged -= OnChildPropertyChanged;
        PrivacyShield.PropertyChanged -= OnChildPropertyChanged;
        Overview.PropertyChanged -= OnChildPropertyChanged;
        Agents.PropertyChanged -= OnChildPropertyChanged;
        Agents.Security.PropertyChanged -= OnChildPropertyChanged;
        if (ThreatShield is not null)
        {
            ThreatShield.PropertyChanged -= OnChildPropertyChanged;
        }
        if (DeviceShield is not null)
        {
            DeviceShield.PropertyChanged -= OnChildPropertyChanged;
        }
        if (Neural is not null)
        {
            Neural.PropertyChanged -= OnNeuralPropertyChanged;
        }
        Overview.TopApps.CollectionChanged -= OnTopAppsCollectionChanged;
        Agents.Activity.CollectionChanged -= OnAgentActivityCollectionChanged;
        Agents.Security.ProtectedAgents.CollectionChanged -= OnProtectedAgentsCollectionChanged;
    }

    private void OnTopAppsCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!_isActive) return;
        OnPropertyChanged(nameof(HasOnlineApps));
        OnPropertyChanged(nameof(OnlineAppsSummaryText));
    }

    private void OnAgentActivityCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!_isActive)
        {
            return;
        }

        if (e.Action == NotifyCollectionChangedAction.Reset)
        {
            RecentAgentActivity.Clear();
            OnPropertyChanged(nameof(HasAgentActivity));
        }
        else if (e.Action == NotifyCollectionChangedAction.Add && e.NewItems is not null)
        {
            if (e.NewStartingIndex >= 0 && e.NewStartingIndex < MaxRecentAgentEntries)
            {
                if (e.NewStartingIndex == RecentAgentActivity.Count)
                {
                    foreach (var item in e.NewItems)
                    {
                        if (RecentAgentActivity.Count >= MaxRecentAgentEntries)
                        {
                            break;
                        }

                        if (item is BlackboxAuditEntry entry)
                        {
                            RecentAgentActivity.Add(entry);
                        }
                    }

                    OnPropertyChanged(nameof(HasAgentActivity));
                }
                else
                {
                    SyncRecentAgentActivity();
                }
            }
        }
        else
        {
            SyncRecentAgentActivity();
        }

        if (global::Avalonia.Application.Current is null)
        {
            FlushAgentActivityCollectionChanged();
            return;
        }

        if (_agentActivitySyncQueued)
        {
            return;
        }

        _agentActivitySyncQueued = true;
        global::Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            _agentActivitySyncQueued = false;
            if (_isActive)
            {
                FlushAgentActivityCollectionChanged();
            }
        }, global::Avalonia.Threading.DispatcherPriority.Background);
    }

    private void FlushAgentActivityCollectionChanged()
    {
        OnPropertyChanged(nameof(AgentActivityCountText));
        OnPropertyChanged(nameof(AgentActivitySummaryText));
    }

    private void OnProtectedAgentsCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!_isActive) return;
        OnPropertyChanged(nameof(AgentGuardBadgeText));
        OnPropertyChanged(nameof(AgentGuardStatusText));
        OnPropertyChanged(nameof(AgentPrimaryMetric));
    }

    private void SyncRecentAgentActivity()
    {
        RecentAgentActivity.Clear();
        var count = Math.Min(MaxRecentAgentEntries, Agents.Activity.Count);
        for (var i = 0; i < count; i++)
        {
            RecentAgentActivity.Add(Agents.Activity[i]);
        }

        OnPropertyChanged(nameof(HasAgentActivity));
    }

    private void BroadcastAllChildProperties()
    {
        OnPropertyChanged(nameof(IsShieldActive));
        OnPropertyChanged(nameof(IsFullyProtected));
        OnPropertyChanged(nameof(IsShieldUnverified));
        OnPropertyChanged(nameof(HeroBadgeText));
        OnPropertyChanged(nameof(HeroHeadlineText));
        OnPropertyChanged(nameof(HeroSummaryText));
        OnPropertyChanged(nameof(ShieldButtonText));
        OnPropertyChanged(nameof(FirewallStatusText));
        OnPropertyChanged(nameof(PrivacyStatusText));
        OnPropertyChanged(nameof(PrivacyActionText));
        OnPropertyChanged(nameof(CanTogglePrivacy));
        OnPropertyChanged(nameof(HasOnlineApps));
        OnPropertyChanged(nameof(OnlineAppsSummaryText));
        OnPropertyChanged(nameof(AiGuardSummaryText));
        OnPropertyChanged(nameof(AgentGuardBadgeText));
        OnPropertyChanged(nameof(AgentGuardStatusText));
        OnPropertyChanged(nameof(AgentActivityCountText));
        OnPropertyChanged(nameof(AgentActivitySummaryText));
        NotifyUxRedesignStateChanged();
    }

    private void OnChildPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (!_isActive)
        {
            return;
        }

        var name = e.PropertyName;
        if (ReferenceEquals(sender, Overview))
        {
            if (name is null or nameof(OverviewPageViewModel.ConnectionsText)
                or nameof(OverviewPageViewModel.DownloadText)
                or nameof(OverviewPageViewModel.UploadText))
            {
                OnPropertyChanged(nameof(OnlineAppsSummaryText));
            }

            return;
        }

        if (ReferenceEquals(sender, Firewall))
        {
            if (name is not null and not (nameof(FirewallPageViewModel.ShieldEnabled)
                or nameof(FirewallPageViewModel.ProtectionKnown)
                or nameof(FirewallPageViewModel.ShieldLevel)
                or nameof(FirewallPageViewModel.VerifiedByOs)
                or nameof(FirewallPageViewModel.PendingCount)
                or nameof(FirewallPageViewModel.HasPending)
                or nameof(FirewallPageViewModel.ShieldStatusText)
                or nameof(FirewallPageViewModel.ShieldBadgeText)))
            {
                return;
            }

            OnPropertyChanged(nameof(IsShieldActive));
            OnPropertyChanged(nameof(IsFullyProtected));
            OnPropertyChanged(nameof(IsShieldUnverified));
            OnPropertyChanged(nameof(HeroBadgeText));
            OnPropertyChanged(nameof(HeroHeadlineText));
            OnPropertyChanged(nameof(HeroSummaryText));
            OnPropertyChanged(nameof(ShieldButtonText));
            OnPropertyChanged(nameof(FirewallStatusText));
            OnPropertyChanged(nameof(FirewallToggleText));
            OnPropertyChanged(nameof(FirewallPrimaryMetric));
            OnPropertyChanged(nameof(HasNoPendingDecisions));
            OnPropertyChanged(nameof(IsHeroToneSuccess));
            OnPropertyChanged(nameof(IsHeroToneWarning));
            OnPropertyChanged(nameof(IsHeroToneCritical));
            OnPropertyChanged(nameof(IsPendingSectionAllClear));
            OnPropertyChanged(nameof(IsPendingSectionWarning));
            OnPropertyChanged(nameof(PendingEmptyHeadlineText));
            OnPropertyChanged(nameof(PendingEmptyDetailText));
            InvalidateRingCache();
            return;
        }

        if (ReferenceEquals(sender, PrivacyShield))
        {
            if (name is not null and not (nameof(PrivacyShieldPageViewModel.Enabled)
                or nameof(PrivacyShieldPageViewModel.IsSupported)
                or nameof(PrivacyShieldPageViewModel.IsBusy)
                or nameof(PrivacyShieldPageViewModel.BlockedCountText)
                or nameof(PrivacyShieldPageViewModel.QueriesCountText)))
            {
                return;
            }

            OnPropertyChanged(nameof(IsFullyProtected));
            OnPropertyChanged(nameof(HeroBadgeText));
            OnPropertyChanged(nameof(HeroHeadlineText));
            OnPropertyChanged(nameof(HeroSummaryText));
            OnPropertyChanged(nameof(PrivacyStatusText));
            OnPropertyChanged(nameof(PrivacyActionText));
            OnPropertyChanged(nameof(CanTogglePrivacy));
            OnPropertyChanged(nameof(PrivacyToggleText));
            OnPropertyChanged(nameof(PrivacyPrimaryMetric));
            OnPropertyChanged(nameof(PrivacyAiTelemetryNote));
            OnPropertyChanged(nameof(IsHeroToneSuccess));
            OnPropertyChanged(nameof(IsHeroToneWarning));
            OnPropertyChanged(nameof(IsHeroToneCritical));
            InvalidateRingCache();
            return;
        }

        if (ReferenceEquals(sender, Agents) || ReferenceEquals(sender, Agents.Security))
        {
            if (name is not null and not (nameof(SecurityPageViewModel.BlackboxModeIsBlock)
                or nameof(SecurityPageViewModel.BlackboxModeIsAudit)
                or nameof(SecurityPageViewModel.BlackboxModeIsOff)
                or nameof(SecurityPageViewModel.BlackboxConnected)
                or nameof(AgentsPageViewModel.BlockedFindingCount)
                or nameof(AgentsPageViewModel.ToolCallCount)
                or nameof(AgentsPageViewModel.FileAccessCount)
                or nameof(AgentsPageViewModel.Enforcement)))
            {
                return;
            }

            OnPropertyChanged(nameof(AiGuardSummaryText));
            OnPropertyChanged(nameof(AgentGuardBadgeText));
            OnPropertyChanged(nameof(AgentGuardStatusText));
            OnPropertyChanged(nameof(AgentActivityCountText));
            OnPropertyChanged(nameof(AgentActivitySummaryText));
            OnPropertyChanged(nameof(IsAgentGuardOn));
            OnPropertyChanged(nameof(IsAgentGuardAudit));
            OnPropertyChanged(nameof(AgentToggleText));
            OnPropertyChanged(nameof(AgentPrimaryMetric));
            InvalidateRingCache();
            return;
        }

        if (ReferenceEquals(sender, ThreatShield))
        {
            if (name is not null and not (nameof(ThreatShieldPageViewModel.IsBlockMode)
                or nameof(ThreatShieldPageViewModel.IsAuditMode)
                or nameof(ThreatShieldPageViewModel.BlockedHitCount)
                or nameof(ThreatShieldPageViewModel.ModeBadge)))
            {
                return;
            }

            OnPropertyChanged(nameof(IsThreatGuardBlock));
            OnPropertyChanged(nameof(ThreatToggleText));
            OnPropertyChanged(nameof(ThreatPrimaryMetric));
            OnPropertyChanged(nameof(IsHeroToneSuccess));
            OnPropertyChanged(nameof(IsHeroToneWarning));
            OnPropertyChanged(nameof(IsHeroToneCritical));
            InvalidateRingCache();
            return;
        }

        if (ReferenceEquals(sender, DeviceShield))
        {
            if (name is not null and not (nameof(DeviceShieldPageViewModel.ClipboardShieldEnabled)
                or nameof(DeviceShieldPageViewModel.OsPostureScoreBadge)
                or nameof(DeviceShieldPageViewModel.VaultSummaryBadge)))
            {
                return;
            }

            OnPropertyChanged(nameof(IsDeviceShieldOn));
            OnPropertyChanged(nameof(DeviceToggleText));
            OnPropertyChanged(nameof(DevicePrimaryMetric));
            OnPropertyChanged(nameof(IsHeroToneSuccess));
            OnPropertyChanged(nameof(IsHeroToneWarning));
            OnPropertyChanged(nameof(IsHeroToneCritical));
            InvalidateRingCache();
            return;
        }

        BroadcastAllChildProperties();
    }
}
