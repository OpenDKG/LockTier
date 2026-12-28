// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Globalization;
using LockTier.Contracts.Blackbox;
using LockTier.Presentation;
using LockTier.UI.Avalonia.Controls;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace LockTier.UI.Avalonia;

public sealed record MiniBlockedNetworkItem(string Title, string Detail, string Badge);

public sealed record MiniMetricTile(
    string Label,
    string Value,
    string Tone = "default",
    string? TargetShieldId = null,
    string? TargetAgentFilter = null)
{
    public bool IsToneOk => string.Equals(Tone, "ok", StringComparison.OrdinalIgnoreCase);
    public bool IsToneWarn => string.Equals(Tone, "warn", StringComparison.OrdinalIgnoreCase);
    public bool IsToneCritical => string.Equals(Tone, "critical", StringComparison.OrdinalIgnoreCase);
    public bool IsToneAccent => string.Equals(Tone, "accent", StringComparison.OrdinalIgnoreCase);
    public bool IsToneDefault => !IsToneOk && !IsToneWarn && !IsToneCritical && !IsToneAccent;
}

public sealed class MiniAgentActivityRow : ObservableObject
{
    private bool _isExpanded;

    public MiniAgentActivityRow(BlackboxAuditEntry entry)
    {
        Entry = entry ?? throw new ArgumentNullException(nameof(entry));
        NeuralScoreText = FormatSeverityTag(entry.Severity);
        ToolOrAction = BuildToolOrAction(entry);
        DetailLine = BuildDetailLine(entry);
    }

    public BlackboxAuditEntry Entry { get; }

    public string TimeText => Entry.TimeText;

    public string DateTimeText => Entry.DateTimeText;

    public string Agent => string.IsNullOrWhiteSpace(Entry.Agent) ? "Agent" : Entry.Agent;

    public string ToolOrAction { get; }

    public string NeuralScoreText { get; }

    public bool HasNeuralScore => !string.IsNullOrEmpty(NeuralScoreText);

    public string SecurityOutcome => Entry.SecurityOutcome;

    public bool IsBlocked => string.Equals(SecurityOutcome, "BLOCKED", StringComparison.OrdinalIgnoreCase);

    public bool IsFlagged => string.Equals(SecurityOutcome, "FLAGGED", StringComparison.OrdinalIgnoreCase);

    public bool IsPassed => !IsBlocked && !IsFlagged;

    public string DetailLine { get; }

    public bool IsExpanded
    {
        get => _isExpanded;
        set => SetProperty(ref _isExpanded, value);
    }

    private static string BuildToolOrAction(BlackboxAuditEntry entry)
    {
        var tool = entry.Tool?.Trim();
        var summary = entry.ActionSummary?.Trim();
        if (!string.IsNullOrEmpty(tool) && !string.IsNullOrEmpty(summary))
        {
            return summary.StartsWith(tool, StringComparison.OrdinalIgnoreCase)
                ? summary
                : $"{tool}: {summary}";
        }

        if (!string.IsNullOrEmpty(summary))
        {
            return summary;
        }

        return !string.IsNullOrEmpty(tool) ? tool : entry.EventLabel;
    }

    private static string BuildDetailLine(BlackboxAuditEntry entry)
    {
        var parts = new List<string>(4);
        if (!string.IsNullOrWhiteSpace(entry.EventLabel))
        {
            parts.Add(entry.EventLabel);
        }

        if (!string.IsNullOrWhiteSpace(entry.Identifier))
        {
            parts.Add(entry.Identifier.Trim());
        }

        if (!string.IsNullOrWhiteSpace(entry.Details))
        {
            parts.Add(entry.Details.Trim());
        }
        else if (!string.IsNullOrWhiteSpace(entry.SecurityOutcomeDetail))
        {
            parts.Add(entry.SecurityOutcomeDetail);
        }

        return string.Join(" · ", parts);
    }

    private static string FormatSeverityTag(string? severity)
    {
        if (string.IsNullOrWhiteSpace(severity))
        {
            return string.Empty;
        }

        return severity.Trim().ToLowerInvariant() switch
        {
            "critical" or "crit" => "CRIT",
            "high" => "HIGH",
            "medium" or "med" => "MED",
            "low" => "LOW",
            "info" or "none" => string.Empty,
            var other => other.Length <= 6 ? other.ToUpperInvariant() : other[..6].ToUpperInvariant(),
        };
    }
}

public sealed record MiniAttentionItem(
    string Severity,
    string Title,
    string Detail,
    string TargetRoute)
{
    public bool IsCritical => string.Equals(Severity, "CRITICAL", StringComparison.OrdinalIgnoreCase);
    public bool IsWarning => !IsCritical;
}

/// <summary>
/// Compact widget-like home page for Mini mode showing only blocked/pending items across
/// Network, AI Agents, and Privacy alongside quick protection toggles and core links.
/// </summary>
public sealed partial class MiniHomePageViewModel : PageViewModel, IActivatablePage, IDisposable
{
    private const int MaxItemsPerSection = 8;

    public const int MaxRecentAgentEntries = 20;

    private bool _isActive = true;
    private bool _firewallSyncQueued;
    private bool _agentsSyncQueued;
    private bool _privacySyncQueued;

    private string? _selectedShieldId;
    private string _agentActivityFilter = "all";
    private IReadOnlyList<MiniRingSegment> _defenseRingSegments = [];

    private readonly Action _openNetworkOverview;
    private readonly Action _openFirewall;
    private readonly Action _openPrivacy;
    private readonly Action _openAgents;
    private readonly Action _openSettings;
    private readonly Action _openSupport;
    private readonly Action _openWebsite;
    private readonly Func<Task> _openGitHub;
    private readonly Action _expandView;
    private readonly Action _openThreatShield;
    private readonly Action _openDeviceShield;

    public MiniHomePageViewModel(
        OverviewPageViewModel overview,
        FirewallPageViewModel firewall,
        PrivacyShieldPageViewModel privacyShield,
        AgentsPageViewModel agents,
        string versionText,
        Action openNetworkOverview,
        Action openPrivacy,
        Action openAgents,
        Action openSettings,
        Action openSupport,
        Action openWebsite,
        Func<Task> openGitHub,
        Action expandView,
        ThreatShieldPageViewModel? threatShield = null,
        Action? openThreatShield = null,
        DeviceShieldPageViewModel? deviceShield = null,
        Action? openDeviceShield = null,
        Action? openFirewall = null)
        : base("Mini", "Compact blocked activity monitor", "M")
    {
        Overview = overview ?? throw new ArgumentNullException(nameof(overview));
        Firewall = firewall ?? throw new ArgumentNullException(nameof(firewall));
        PrivacyShield = privacyShield ?? throw new ArgumentNullException(nameof(privacyShield));
        Agents = agents ?? throw new ArgumentNullException(nameof(agents));
        ThreatShield = threatShield;
        DeviceShield = deviceShield;
        VersionText = versionText ?? string.Empty;
        _openNetworkOverview = openNetworkOverview ?? throw new ArgumentNullException(nameof(openNetworkOverview));
        _openFirewall = openFirewall ?? _openNetworkOverview;
        _openPrivacy = openPrivacy ?? throw new ArgumentNullException(nameof(openPrivacy));
        _openAgents = openAgents ?? throw new ArgumentNullException(nameof(openAgents));
        _openSettings = openSettings ?? throw new ArgumentNullException(nameof(openSettings));
        _openSupport = openSupport ?? throw new ArgumentNullException(nameof(openSupport));
        _openWebsite = openWebsite ?? throw new ArgumentNullException(nameof(openWebsite));
        _openGitHub = openGitHub ?? throw new ArgumentNullException(nameof(openGitHub));
        _expandView = expandView ?? throw new ArgumentNullException(nameof(expandView));
        _openThreatShield = openThreatShield ?? expandView;
        _openDeviceShield = openDeviceShield ?? expandView;

        Overview.PropertyChanged += OnChildPropertyChanged;
        Firewall.PropertyChanged += OnChildPropertyChanged;
        PrivacyShield.PropertyChanged += OnChildPropertyChanged;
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
        Firewall.Rules.CollectionChanged += OnFirewallCollectionChanged;
        Firewall.Decisions.CollectionChanged += OnFirewallCollectionChanged;
        Firewall.Pending.CollectionChanged += OnFirewallCollectionChanged;
        Agents.Activity.CollectionChanged += OnAgentsCollectionChanged;
        PrivacyShield.RecentBlockedGroups.CollectionChanged += OnPrivacyCollectionChanged;

        SyncBlockedNetwork();
        SyncBlockedAgents();
        SyncBlockedPrivacy();
        SyncRecentAgentActivity();
        SyncAttentionItems();
        SyncRadialCockpitState();
    }

    public FirewallPageViewModel Firewall { get; }

    public PrivacyShieldPageViewModel PrivacyShield { get; }

    public AgentsPageViewModel Agents { get; }

    public OverviewPageViewModel Overview { get; }

    public ThreatShieldPageViewModel? ThreatShield { get; }

    public bool HasThreatShield => ThreatShield is not null;

    public DeviceShieldPageViewModel? DeviceShield { get; }

    public bool HasDeviceShield => DeviceShield is not null;

    public bool IsDeviceShieldOn => DeviceShield?.ClipboardShieldEnabled ?? false;

    public string DeviceShieldButtonText => IsDeviceShieldOn ? "Device: ON" : "Device: OFF";

    [RelayCommand]
    private void OpenThreatShield() => _openThreatShield();

    [RelayCommand]
    private void OpenDeviceShield() => _openDeviceShield();

    [RelayCommand]
    private void ToggleDeviceShield()
    {
        if (DeviceShield is null)
        {
            return;
        }

        DeviceShield.ToggleClipboardShieldCommand.Execute(null);
        OnPropertyChanged(nameof(IsDeviceShieldOn));
        OnPropertyChanged(nameof(DeviceShieldButtonText));
        OnPropertyChanged(nameof(DeviceModeShort));
        SyncRadialCockpitState();
    }

    public string VersionText { get; }

    public IReadOnlyList<MiniRingSegment> DefenseRingSegments => _defenseRingSegments;

    public int ActiveShieldsCount { get; private set; }

    public int TotalBlockedCount { get; private set; }

    public double ActivityPulseRatio { get; private set; } = 0.25;

    public string? SelectedShieldId
    {
        get => _selectedShieldId;
        set
        {
            var normalized = string.IsNullOrWhiteSpace(value) ? null : value.Trim().ToLowerInvariant();
            if (string.Equals(_selectedShieldId, normalized, StringComparison.Ordinal))
            {
                return;
            }

            _selectedShieldId = normalized;
            OnPropertyChanged();
            OnPropertyChanged(nameof(HasSelectedShield));
            OnPropertyChanged(nameof(SelectedShieldTitle));
            OnPropertyChanged(nameof(OpenSelectedShieldButtonText));
            RaiseRightPanelProperties();
            SyncSelectedShieldMetrics();
        }
    }

    public bool IsRightPanelAgent => _selectedShieldId is null or "agent";
    public bool IsRightPanelFirewall => string.Equals(_selectedShieldId, "firewall", StringComparison.Ordinal);
    public bool IsRightPanelPrivacy => string.Equals(_selectedShieldId, "privacy", StringComparison.Ordinal);
    public bool IsRightPanelNeural => string.Equals(_selectedShieldId, "neural", StringComparison.Ordinal);
    public bool IsRightPanelGuard => string.Equals(_selectedShieldId, "guard", StringComparison.Ordinal);
    public bool IsRightPanelDevice => string.Equals(_selectedShieldId, "device", StringComparison.Ordinal);

    public string RightPanelHeaderTitle => _selectedShieldId switch
    {
        "firewall" => "FIREWALL · PENDING & APPS",
        "privacy" => "PRIVACY DNS BLOCKED",
        "neural" => "NEURAL AI DETECTIONS",
        "guard" => "THREAT GUARD HITS",
        "device" => "DEVICE SHIELD & CLIPBOARD",
        _ => "LIVE AGENT ACTIVITY",
    };

    public string RightPanelFooterSummary => _selectedShieldId switch
    {
        "firewall" => Firewall.Pending.Count > 0
            ? $"{Firewall.Pending.Count} pending · {Overview.TopApps.Count} online"
            : $"{Overview.TopApps.Count} active apps · {Overview.ConnectionsText} sockets",
        "privacy" => $"{PrivacyShield.BlockedCountText} blocked · {PrivacyShield.QueriesCountText} queries",
        "neural" => Neural is null
            ? "Neural AI offline"
            : $"{Neural.Findings.Count} detections · {Neural.EventsScoredText} scored",
        "guard" => ThreatShield is null
            ? "Threat Guard offline"
            : $"{ThreatShield.LiveHits.Count} recent hits · {ThreatShield.BlockedHitCount} blocked",
        "device" => DeviceShield is null
            ? "Device Shield offline"
            : $"{DeviceShield.ClipboardEvents.Count} clipboard events · OS {DeviceShield.OsPostureScoreBadge}",
        _ => FilteredAgentActivityCountText,
    };

    public string RightPanelOpenButtonText => _selectedShieldId switch
    {
        "firewall" => "Open Firewall",
        "privacy" => "Open Privacy",
        "neural" => "Open Neural",
        "guard" => "Open Guard",
        "device" => "Open Device",
        _ => "Open Agents",
    };

    public bool HasMiniFirewallPending => Firewall.Pending.Count > 0;
    public bool HasMiniPrivacyBlocked => BlockedPrivacy.Count > 0;
    public bool HasMiniNeuralFindings => Neural?.Findings.Count > 0;
    public bool HasMiniNeuralScoredOnly => !HasMiniNeuralFindings && Neural?.RecentScoredEvents.Count > 0;
    public bool HasMiniNeuralEmpty => !HasMiniNeuralFindings && !HasMiniNeuralScoredOnly;
    public bool HasMiniGuardHits => ThreatShield?.LiveHits.Count > 0;
    public bool HasMiniDeviceEvents => DeviceShield?.ClipboardEvents.Count > 0;

    [RelayCommand]
    private void ClickMetricTile(MiniMetricTile? tile)
    {
        if (tile is null)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(tile.TargetShieldId))
        {
            SelectedShieldId = tile.TargetShieldId;
        }

        if (!string.IsNullOrWhiteSpace(tile.TargetAgentFilter))
        {
            SetAgentActivityFilter(tile.TargetAgentFilter);
        }
    }

    [RelayCommand]
    private void OpenRightPanelCategory()
    {
        if (HasSelectedShield)
        {
            OpenSelectedShield();
        }
        else
        {
            OpenAgents();
        }
    }

    private void RaiseRightPanelProperties()
    {
        OnPropertyChanged(nameof(IsRightPanelAgent));
        OnPropertyChanged(nameof(IsRightPanelFirewall));
        OnPropertyChanged(nameof(IsRightPanelPrivacy));
        OnPropertyChanged(nameof(IsRightPanelNeural));
        OnPropertyChanged(nameof(IsRightPanelGuard));
        OnPropertyChanged(nameof(IsRightPanelDevice));
        OnPropertyChanged(nameof(RightPanelHeaderTitle));
        OnPropertyChanged(nameof(RightPanelFooterSummary));
        OnPropertyChanged(nameof(RightPanelOpenButtonText));
        OnPropertyChanged(nameof(HasMiniFirewallPending));
        OnPropertyChanged(nameof(HasMiniPrivacyBlocked));
        OnPropertyChanged(nameof(HasMiniNeuralFindings));
        OnPropertyChanged(nameof(HasMiniNeuralScoredOnly));
        OnPropertyChanged(nameof(HasMiniNeuralEmpty));
        OnPropertyChanged(nameof(HasMiniGuardHits));
        OnPropertyChanged(nameof(HasMiniDeviceEvents));
    }

    public bool HasSelectedShield => !string.IsNullOrEmpty(_selectedShieldId);

    public string SelectedShieldTitle => _selectedShieldId switch
    {
        "agent" => "AGENT GUARD",
        "guard" => "LOCKTIER GUARD",
        "neural" => "NEURAL AI",
        "firewall" => "FIREWALL",
        "privacy" => "PRIVACY DNS",
        "device" => "DEVICE SHIELD",
        _ => "ALL 6 SHIELDS",
    };

    public string OpenSelectedShieldButtonText => _selectedShieldId switch
    {
        "agent" => "Open Agent",
        "guard" => "Open Guard",
        "neural" => "Open Neural",
        "firewall" => "Open Firewall",
        "privacy" => "Open Privacy",
        "device" => "Open Device",
        _ => "Expand",
    };

    public ObservableCollection<MiniMetricTile> SelectedShieldMetrics { get; } = [];

    [RelayCommand]
    private void ClearSelectedShield() => SelectedShieldId = null;

    [RelayCommand]
    private void OpenSelectedShield()
    {
        switch (_selectedShieldId)
        {
            case "agent":
                OpenAgents();
                break;
            case "guard":
                OpenThreatShield();
                break;
            case "neural":
                OpenNeural();
                break;
            case "firewall":
                OpenFirewall();
                break;
            case "privacy":
                OpenPrivacy();
                break;
            case "device":
                OpenDeviceShield();
                break;
            default:
                Expand();
                break;
        }
    }

    public string AgentActivityFilter
    {
        get => _agentActivityFilter;
        set
        {
            var normalized = NormalizeAgentFilter(value);
            if (string.Equals(_agentActivityFilter, normalized, StringComparison.Ordinal))
            {
                return;
            }

            _agentActivityFilter = normalized;
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsAgentFilterAll));
            OnPropertyChanged(nameof(IsAgentFilterBlocked));
            OnPropertyChanged(nameof(IsAgentFilterFlagged));
            OnPropertyChanged(nameof(FilteredAgentActivityEmptyText));
            SyncFilteredAgentActivity();
        }
    }

    public bool IsAgentFilterAll => string.Equals(_agentActivityFilter, "all", StringComparison.Ordinal);

    public bool IsAgentFilterBlocked => string.Equals(_agentActivityFilter, "blocked", StringComparison.Ordinal);

    public bool IsAgentFilterFlagged => string.Equals(_agentActivityFilter, "flagged", StringComparison.Ordinal);

    [RelayCommand]
    private void SetAgentActivityFilter(string? filter) => AgentActivityFilter = NormalizeAgentFilter(filter);

    public ObservableCollection<MiniAgentActivityRow> FilteredAgentActivity { get; } = [];

    public bool HasFilteredAgentActivity => FilteredAgentActivity.Count > 0;

    public string FilteredAgentActivityEmptyText => _agentActivityFilter switch
    {
        "blocked" => "No blocked agent actions in recent activity.",
        "flagged" => "No flagged agent actions in recent activity.",
        _ => "No agent actions recorded yet.",
    };

    public string FilteredAgentActivityCountText => FilteredAgentActivity.Count == 1
        ? "1 event"
        : $"{FilteredAgentActivity.Count} events";

    [RelayCommand]
    private void ToggleAgentActivityRow(MiniAgentActivityRow? row)
    {
        if (row is not null)
        {
            row.IsExpanded = !row.IsExpanded;
        }
    }

    [RelayCommand]
    private void InspectAgentActivityRow(MiniAgentActivityRow? row)
    {
        if (row is not null)
        {
            Agents.SelectedActivity = row.Entry;
        }

        OpenAgents();
    }

    public string AgentGuardModeShort => Agents.Security.BlackboxModeIsOff
        ? "OFF"
        : IsAgentGuardBlock ? "BLK" : "AUD";

    public bool IsAgentGuardToneOk => IsAgentGuardBlock && !Agents.Enforcement.IsUnprotected;

    public bool IsAgentGuardToneWarn => !IsAgentGuardToneOk && !Agents.Enforcement.IsUnprotected && !Agents.Security.BlackboxModeIsOff;

    public bool IsAgentGuardToneFail => Agents.Enforcement.IsUnprotected;

    public bool IsAgentGuardToneIdle => !IsAgentGuardToneOk && !IsAgentGuardToneWarn && !IsAgentGuardToneFail;

    public string ThreatShieldModeShort => ThreatShield is null
        ? "OFF"
        : ThreatShield.IsBlockMode ? "BLK" : "AUD";

    public bool IsThreatShieldToneOk => ThreatShield?.IsBlockMode == true;

    public bool IsThreatShieldToneWarn => ThreatShield is not null && !ThreatShield.IsBlockMode;

    public bool IsThreatShieldToneIdle => ThreatShield is null;

    public string NeuralModeShort => IsNeuralOn ? "ON" : "OFF";

    public string FirewallModeShort => !Firewall.ProtectionKnown
        ? "..."
        : Firewall.ShieldEnabled ? "ON" : "OFF";

    public string PrivacyModeShort => PrivacyShield.Enabled ? "ON" : "OFF";

    public string DeviceModeShort => IsDeviceShieldOn ? "ON" : "OFF";

    public ObservableCollection<MiniBlockedNetworkItem> BlockedNetwork { get; } = [];

    public ObservableCollection<BlackboxAuditEntry> BlockedAgents { get; } = [];

    /// <summary>The last few guard-observed actions, shown under the throughput chart.</summary>
    public ObservableCollection<BlackboxAuditEntry> RecentAgentActivity { get; } = [];

    public bool HasAgentActivity => RecentAgentActivity.Count > 0;

    public ObservableCollection<RecentBlockedGroup> BlockedPrivacy { get; } = [];

    public ObservableCollection<MiniAttentionItem> AttentionItems { get; } = [];

    private bool _isAttentionExpanded;

    public bool IsAttentionExpanded
    {
        get => _isAttentionExpanded;
        set
        {
            if (_isAttentionExpanded != value)
            {
                _isAttentionExpanded = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(ShowAttentionList));
                OnPropertyChanged(nameof(AttentionToggleText));
            }
        }
    }

    public bool HasAttentionItems => AttentionItems.Count > 0;

    public bool HasNoAttentionItems => AttentionItems.Count == 0;

    public bool ShowAttentionList => HasAttentionItems && IsAttentionExpanded;

    public string AttentionSummaryText => AttentionItems.Count switch
    {
        0 => "All clear — nothing needs your attention",
        1 => "1 item needs your attention",
        _ => $"{AttentionItems.Count} items need your attention",
    };

    public string AttentionToggleText => IsAttentionExpanded ? "Hide ▴" : "Review ▾";

    [RelayCommand]
    private void ToggleAttentionExpanded() => IsAttentionExpanded = !IsAttentionExpanded;

    [RelayCommand]
    private void OpenAttentionItem(MiniAttentionItem? item)
    {
        if (item is null)
        {
            Expand();
            return;
        }

        switch (item.TargetRoute)
        {
            case "firewall":
                OpenFirewall();
                break;
            case "neural":
                OpenNeural();
                break;
            case "guard":
                OpenThreatShield();
                break;
            case "device":
                OpenDeviceShield();
                break;
            case "agents":
                OpenAgents();
                break;
            case "privacy":
                OpenPrivacy();
                break;
            default:
                Expand();
                break;
        }
    }

    public bool HasBlockedNetwork => BlockedNetwork.Count > 0;

    public bool HasBlockedAgents => BlockedAgents.Count > 0;

    public bool HasBlockedPrivacy => BlockedPrivacy.Count > 0;

    // While the service has not answered the shield state is unknown, not OFF.
    public string ShieldButtonText => !Firewall.ProtectionKnown
        ? "Firewall: ..."
        : Firewall.ShieldEnabled ? "Firewall: ON" : "Firewall: OFF";

    /// <summary>Shield entry of the module health row, same model as the header lamp.</summary>
    public string ShieldLevelText => ShieldProtection.ShieldText(Firewall.ShieldLevel, Firewall.VerifiedByOs);

    public bool IsShieldToneOk => ShieldProtection.Tone(Firewall.ShieldLevel) == "ok";

    public bool IsShieldToneWarn => ShieldProtection.Tone(Firewall.ShieldLevel) == "warn";

    public bool IsShieldToneFail => ShieldProtection.Tone(Firewall.ShieldLevel) == "fail";

    public bool IsShieldToneIdle => ShieldProtection.Tone(Firewall.ShieldLevel) == "idle";

    public string PrivacyButtonText => PrivacyShield.Enabled ? "Privacy DNS: ON" : "Privacy DNS: OFF";

    public bool CanTogglePrivacy => PrivacyShield.IsSupported && !PrivacyShield.IsBusy;

    public string ThreatShieldButtonText => ThreatShield is null
        ? "Guard: OFF"
        : ThreatShield.IsBlockMode ? "Guard: BLOCK" : "Guard: AUDIT";

    public bool IsThreatShieldBlock => ThreatShield?.IsBlockMode == true;

    public string AgentGuardButtonText => Agents.Security.BlackboxModeIsOff
        ? "Agent Guard: OFF"
        : Agents.Security.BlackboxModeIsBlock
            ? "Agent Guard: BLOCK"
            : "Agent Guard: AUDIT";

    public bool IsAgentGuardBlock => Agents.Security.BlackboxModeIsBlock;

    public string NetworkBlockedCountText
    {
        get
        {
            var count = Math.Max(
                BlockedNetwork.Count,
                Firewall.Rules.Count(r => r.IsBlock) + Firewall.Decisions.Count(d => d.IsBlock));
            return count.ToString(CultureInfo.InvariantCulture) + " blocked";
        }
    }

    public string AgentsBlockedCountText =>
        Math.Max(Agents.BlockSummary.Blocked, BlockedAgents.Count).ToString("N0", CultureInfo.InvariantCulture) + " blocked";

    public string PrivacyBlockedCountText => PrivacyShield.BlockedCountText + " blocked";

    public void Activate()
    {
        _isActive = true;
        Overview.ActivateSummary();
        (PrivacyShield as IActivatablePage).Activate();
        (Agents as IActivatablePage).Activate();
        SyncBlockedNetwork();
        SyncBlockedAgents();
        SyncBlockedPrivacy();
        SyncRecentAgentActivity();
        SyncAttentionItems();
        SyncRadialCockpitState();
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
    private void ToggleThreatShieldMode()
    {
        SetActionError(string.Empty);
        if (ThreatShield is null)
        {
            return;
        }

        if (ThreatShield.IsBlockMode)
        {
            if (ThreatShield.SetAuditModeCommand.CanExecute(null))
            {
                ThreatShield.SetAuditModeCommand.Execute(null);
            }
        }
        else if (ThreatShield.SetBlockModeCommand.CanExecute(null))
        {
            ThreatShield.SetBlockModeCommand.Execute(null);
        }
    }

    [RelayCommand]
    private void ToggleAgentGuardMode()
    {
        SetActionError(string.Empty);
        var nextMode = Agents.Security.BlackboxModeIsBlock ? "audit" : "block";
        if (Agents.Security.SetBlackboxModeCommand.CanExecute(nextMode))
        {
            Agents.Security.SetBlackboxModeCommand.Execute(nextMode);
        }
    }

    [RelayCommand]
    private void OpenNetworkOverview() => _openNetworkOverview();

    [RelayCommand]
    private void OpenFirewall() => _openFirewall();

    [RelayCommand]
    private void OpenPrivacy() => _openPrivacy();

    [RelayCommand]
    private void OpenAgents() => _openAgents();

    [RelayCommand]
    private void OpenSettings() => _openSettings();

    [RelayCommand]
    private void OpenSupport() => _openSupport();

    [RelayCommand]
    private Task OpenGitHubAsync() => _openGitHub();

    [RelayCommand]
    private void Expand() => _expandView();

    public void Dispose()
    {
        _isActive = false;
        Overview.PropertyChanged -= OnChildPropertyChanged;
        Firewall.PropertyChanged -= OnChildPropertyChanged;
        PrivacyShield.PropertyChanged -= OnChildPropertyChanged;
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
        Firewall.Rules.CollectionChanged -= OnFirewallCollectionChanged;
        Firewall.Decisions.CollectionChanged -= OnFirewallCollectionChanged;
        Firewall.Pending.CollectionChanged -= OnFirewallCollectionChanged;
        Agents.Activity.CollectionChanged -= OnAgentsCollectionChanged;
        PrivacyShield.RecentBlockedGroups.CollectionChanged -= OnPrivacyCollectionChanged;
    }

    private void OnFirewallCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!_isActive)
        {
            return;
        }

        if (global::Avalonia.Application.Current is null)
        {
            FlushFirewallCollectionChanged();
            return;
        }

        if (_firewallSyncQueued)
        {
            return;
        }

        _firewallSyncQueued = true;
        global::Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            _firewallSyncQueued = false;
            if (_isActive)
            {
                FlushFirewallCollectionChanged();
            }
        }, global::Avalonia.Threading.DispatcherPriority.Background);
    }

    private void FlushFirewallCollectionChanged()
    {
        SyncBlockedNetwork();
        SyncAttentionItems();
        SyncRadialCockpitState();
        OnPropertyChanged(nameof(NetworkBlockedCountText));
    }

    private void OnAgentsCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!_isActive)
        {
            return;
        }

        if (e.Action == NotifyCollectionChangedAction.Reset)
        {
            RecentAgentActivity.Clear();
            FilteredAgentActivity.Clear();
            OnPropertyChanged(nameof(HasAgentActivity));
            OnPropertyChanged(nameof(HasFilteredAgentActivity));
            OnPropertyChanged(nameof(FilteredAgentActivityCountText));
            OnPropertyChanged(nameof(RightPanelFooterSummary));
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
                            if (MatchesAgentFilter(entry))
                            {
                                FilteredAgentActivity.Add(new MiniAgentActivityRow(entry));
                            }
                        }
                    }

                    OnPropertyChanged(nameof(HasAgentActivity));
                    OnPropertyChanged(nameof(HasFilteredAgentActivity));
                    OnPropertyChanged(nameof(FilteredAgentActivityCountText));
                    OnPropertyChanged(nameof(RightPanelFooterSummary));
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
            FlushAgentsCollectionChanged();
            return;
        }

        if (_agentsSyncQueued)
        {
            return;
        }

        _agentsSyncQueued = true;
        global::Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            _agentsSyncQueued = false;
            if (_isActive)
            {
                FlushAgentsCollectionChanged();
            }
        }, global::Avalonia.Threading.DispatcherPriority.Background);
    }

    private void FlushAgentsCollectionChanged()
    {
        SyncBlockedAgents();
        SyncAttentionItems();
        SyncRadialCockpitState();
        OnPropertyChanged(nameof(AgentsBlockedCountText));
    }

    [RelayCommand]
    private void OpenWebsite() => _openWebsite();

    private void SyncRecentAgentActivity()
    {
        RecentAgentActivity.Clear();
        var count = Math.Min(MaxRecentAgentEntries, Agents.Activity.Count);
        for (var i = 0; i < count; i++)
        {
            RecentAgentActivity.Add(Agents.Activity[i]);
        }

        OnPropertyChanged(nameof(HasAgentActivity));
        SyncFilteredAgentActivity();
    }

    private void SyncFilteredAgentActivity()
    {
        var expandedKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var existing in FilteredAgentActivity)
        {
            if (existing.IsExpanded)
            {
                expandedKeys.Add(AgentRowKey(existing));
            }
        }

        FilteredAgentActivity.Clear();
        foreach (var entry in RecentAgentActivity)
        {
            if (MatchesAgentFilter(entry))
            {
                var row = new MiniAgentActivityRow(entry);
                if (expandedKeys.Contains(AgentRowKey(row)))
                {
                    row.IsExpanded = true;
                }

                FilteredAgentActivity.Add(row);
            }
        }

        OnPropertyChanged(nameof(HasFilteredAgentActivity));
        OnPropertyChanged(nameof(FilteredAgentActivityCountText));
        OnPropertyChanged(nameof(RightPanelFooterSummary));
    }

    private bool MatchesAgentFilter(BlackboxAuditEntry entry) =>
        _agentActivityFilter switch
        {
            "blocked" => entry.IsBlocked || string.Equals(entry.SecurityOutcome, "BLOCKED", StringComparison.OrdinalIgnoreCase),
            "flagged" => entry.IsFlagged || string.Equals(entry.SecurityOutcome, "FLAGGED", StringComparison.OrdinalIgnoreCase),
            _ => true,
        };

    private static string AgentRowKey(MiniAgentActivityRow row) =>
        $"{row.DateTimeText}|{row.Agent}|{row.ToolOrAction}|{row.DetailLine}|{row.SecurityOutcome}";

    private static string NormalizeAgentFilter(string? filter) =>
        (filter ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "blocked" => "blocked",
            "flagged" => "flagged",
            _ => "all",
        };

    private void OnPrivacyCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!_isActive)
        {
            return;
        }

        if (global::Avalonia.Application.Current is null)
        {
            FlushPrivacyCollectionChanged();
            return;
        }

        if (_privacySyncQueued)
        {
            return;
        }

        _privacySyncQueued = true;
        global::Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            _privacySyncQueued = false;
            if (_isActive)
            {
                FlushPrivacyCollectionChanged();
            }
        }, global::Avalonia.Threading.DispatcherPriority.Background);
    }

    private void FlushPrivacyCollectionChanged()
    {
        SyncBlockedPrivacy();
        SyncRadialCockpitState();
        OnPropertyChanged(nameof(PrivacyBlockedCountText));
    }

    private void BroadcastAllChildProperties()
    {
        OnPropertyChanged(nameof(ShieldButtonText));
        OnPropertyChanged(nameof(ShieldLevelText));
        OnPropertyChanged(nameof(IsShieldToneOk));
        OnPropertyChanged(nameof(IsShieldToneWarn));
        OnPropertyChanged(nameof(IsShieldToneFail));
        OnPropertyChanged(nameof(IsShieldToneIdle));
        OnPropertyChanged(nameof(PrivacyButtonText));
        OnPropertyChanged(nameof(CanTogglePrivacy));
        OnPropertyChanged(nameof(ThreatShieldButtonText));
        OnPropertyChanged(nameof(IsThreatShieldBlock));
        OnPropertyChanged(nameof(AgentGuardButtonText));
        OnPropertyChanged(nameof(IsAgentGuardBlock));
        OnPropertyChanged(nameof(IsDeviceShieldOn));
        OnPropertyChanged(nameof(DeviceShieldButtonText));
        OnPropertyChanged(nameof(AgentGuardModeShort));
        OnPropertyChanged(nameof(IsAgentGuardToneOk));
        OnPropertyChanged(nameof(IsAgentGuardToneWarn));
        OnPropertyChanged(nameof(IsAgentGuardToneFail));
        OnPropertyChanged(nameof(IsAgentGuardToneIdle));
        OnPropertyChanged(nameof(ThreatShieldModeShort));
        OnPropertyChanged(nameof(IsThreatShieldToneOk));
        OnPropertyChanged(nameof(IsThreatShieldToneWarn));
        OnPropertyChanged(nameof(IsThreatShieldToneIdle));
        OnPropertyChanged(nameof(IsNeuralOn));
        OnPropertyChanged(nameof(NeuralButtonText));
        OnPropertyChanged(nameof(NeuralModeShort));
        OnPropertyChanged(nameof(FirewallModeShort));
        OnPropertyChanged(nameof(PrivacyModeShort));
        OnPropertyChanged(nameof(DeviceModeShort));
        OnPropertyChanged(nameof(NetworkBlockedCountText));
        OnPropertyChanged(nameof(AgentsBlockedCountText));
        OnPropertyChanged(nameof(PrivacyBlockedCountText));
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
                or nameof(OverviewPageViewModel.ProcessesText)
                or nameof(OverviewPageViewModel.DownloadText)
                or nameof(OverviewPageViewModel.UploadText))
            {
                if (_selectedShieldId is null or "firewall")
                {
                    OnPropertyChanged(nameof(RightPanelFooterSummary));
                    SyncSelectedShieldMetrics();
                }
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
                or nameof(FirewallPageViewModel.ShieldStatusText)
                or nameof(FirewallPageViewModel.ShieldBadgeText)))
            {
                return;
            }

            OnPropertyChanged(nameof(ShieldButtonText));
            OnPropertyChanged(nameof(ShieldLevelText));
            OnPropertyChanged(nameof(IsShieldToneOk));
            OnPropertyChanged(nameof(IsShieldToneWarn));
            OnPropertyChanged(nameof(IsShieldToneFail));
            OnPropertyChanged(nameof(IsShieldToneIdle));
            OnPropertyChanged(nameof(FirewallModeShort));
            OnPropertyChanged(nameof(NetworkBlockedCountText));
            SyncAttentionItems();
            SyncRadialCockpitState();
            return;
        }

        if (ReferenceEquals(sender, PrivacyShield))
        {
            if (name is not null and not (nameof(PrivacyShieldPageViewModel.Enabled)
                or nameof(PrivacyShieldPageViewModel.IsSupported)
                or nameof(PrivacyShieldPageViewModel.IsBusy)
                or nameof(PrivacyShieldPageViewModel.BlockedCountText)
                or nameof(PrivacyShieldPageViewModel.QueriesCountText)
                or nameof(PrivacyShieldPageViewModel.RuleCountText)))
            {
                return;
            }

            OnPropertyChanged(nameof(PrivacyButtonText));
            OnPropertyChanged(nameof(CanTogglePrivacy));
            OnPropertyChanged(nameof(PrivacyModeShort));
            OnPropertyChanged(nameof(PrivacyBlockedCountText));
            SyncRadialCockpitState();
            return;
        }

        if (ReferenceEquals(sender, Agents) || ReferenceEquals(sender, Agents.Security))
        {
            if (name is not null and not (nameof(SecurityPageViewModel.BlackboxModeIsBlock)
                or nameof(SecurityPageViewModel.BlackboxModeIsAudit)
                or nameof(SecurityPageViewModel.BlackboxModeIsOff)
                or nameof(SecurityPageViewModel.BlackboxConnected)
                or nameof(AgentsPageViewModel.BlockSummary)
                or nameof(AgentsPageViewModel.ToolCallCount)
                or nameof(AgentsPageViewModel.FlaggedFindingCount)
                or nameof(AgentsPageViewModel.ActiveRulesCountText)
                or nameof(AgentsPageViewModel.Enforcement)))
            {
                return;
            }

            OnPropertyChanged(nameof(AgentGuardButtonText));
            OnPropertyChanged(nameof(IsAgentGuardBlock));
            OnPropertyChanged(nameof(AgentGuardModeShort));
            OnPropertyChanged(nameof(IsAgentGuardToneOk));
            OnPropertyChanged(nameof(IsAgentGuardToneWarn));
            OnPropertyChanged(nameof(IsAgentGuardToneFail));
            OnPropertyChanged(nameof(IsAgentGuardToneIdle));
            OnPropertyChanged(nameof(AgentsBlockedCountText));
            SyncAttentionItems();
            SyncRadialCockpitState();
            return;
        }

        if (ReferenceEquals(sender, ThreatShield))
        {
            if (name is not null and not (nameof(ThreatShieldPageViewModel.IsBlockMode)
                or nameof(ThreatShieldPageViewModel.IsAuditMode)
                or nameof(ThreatShieldPageViewModel.BlockedHitCount)
                or nameof(ThreatShieldPageViewModel.AuditedFlaggedCount)
                or nameof(ThreatShieldPageViewModel.TotalCheckedCount)
                or nameof(ThreatShieldPageViewModel.SyncedIndicatorsText)
                or nameof(ThreatShieldPageViewModel.IsConnected)))
            {
                return;
            }

            OnPropertyChanged(nameof(ThreatShieldButtonText));
            OnPropertyChanged(nameof(IsThreatShieldBlock));
            OnPropertyChanged(nameof(ThreatShieldModeShort));
            OnPropertyChanged(nameof(IsThreatShieldToneOk));
            OnPropertyChanged(nameof(IsThreatShieldToneWarn));
            OnPropertyChanged(nameof(IsThreatShieldToneIdle));
            SyncAttentionItems();
            SyncRadialCockpitState();
            return;
        }

        if (ReferenceEquals(sender, DeviceShield))
        {
            if (name is not null and not (nameof(DeviceShieldPageViewModel.ClipboardShieldEnabled)
                or nameof(DeviceShieldPageViewModel.ClipboardBlockedCount)
                or nameof(DeviceShieldPageViewModel.OsPostureScoreBadge)
                or nameof(DeviceShieldPageViewModel.VaultSummaryBadge)))
            {
                return;
            }

            OnPropertyChanged(nameof(IsDeviceShieldOn));
            OnPropertyChanged(nameof(DeviceShieldButtonText));
            OnPropertyChanged(nameof(DeviceModeShort));
            SyncAttentionItems();
            SyncRadialCockpitState();
            return;
        }

        BroadcastAllChildProperties();
        SyncAttentionItems();
        SyncRadialCockpitState();
    }

    internal void SyncRadialCockpitState()
    {
        var agentTone = IsAgentGuardToneFail ? "fail" : IsAgentGuardToneOk ? "ok" : Agents.Security.BlackboxModeIsOff ? "idle" : "warn";
        var guardTone = ThreatShield is null ? "idle" : ThreatShield.IsBlockMode ? "ok" : "warn";
        var neuralTone = IsNeuralOn ? "ok" : "idle";
        var firewallTone = IsShieldToneOk ? "ok" : IsShieldToneWarn ? "warn" : IsShieldToneFail ? "fail" : "idle";
        var privacyTone = PrivacyShield.Enabled ? "ok" : "idle";
        var deviceTone = IsDeviceShieldOn ? "ok" : "idle";

        var segments = new MiniRingSegment[]
        {
            new("agent", "Agent", Agents.Security.BlackboxModeIsOff ? "OFF" : IsAgentGuardBlock ? "BLOCK" : "AUDIT", agentTone, IsAgentGuardBlock),
            new("guard", "Guard", ThreatShield is null ? "OFF" : (ThreatShield.IsBlockMode ? "BLOCK" : "AUDIT"), guardTone, ThreatShield?.IsBlockMode == true),
            new("neural", "Neural", IsNeuralOn ? "ON" : "OFF", neuralTone, IsNeuralOn),
            new("firewall", "Firewall", FirewallModeShort, firewallTone, Firewall.ShieldEnabled),
            new("privacy", "Privacy", PrivacyModeShort, privacyTone, PrivacyShield.Enabled),
            new("device", "Device", DeviceModeShort, deviceTone, IsDeviceShieldOn),
        };

        _defenseRingSegments = segments;
        ActiveShieldsCount = segments.Count(s => s.IsActive);

        var networkBlocked = Math.Max(
            BlockedNetwork.Count,
            Firewall.Rules.Count(r => r.IsBlock) + Firewall.Decisions.Count(d => d.IsBlock));
        var agentBlocked = Math.Max(Agents.BlockSummary.Blocked, BlockedAgents.Count);
        var guardBlocked = ThreatShield?.BlockedHitCount ?? 0;
        var deviceBlocked = DeviceShield?.ClipboardBlockedCount ?? 0;
        var privacyBlocked = ParseMetricCount(PrivacyShield.BlockedCountText);

        TotalBlockedCount = networkBlocked + agentBlocked + guardBlocked + deviceBlocked + privacyBlocked;
        ActivityPulseRatio = Math.Clamp(ActiveShieldsCount / 6.0, 0.08, 1.0);

        OnPropertyChanged(nameof(DefenseRingSegments));
        OnPropertyChanged(nameof(ActiveShieldsCount));
        OnPropertyChanged(nameof(TotalBlockedCount));
        OnPropertyChanged(nameof(ActivityPulseRatio));
        RaiseRightPanelProperties();
        SyncSelectedShieldMetrics();
    }

    private readonly object _radialSyncLock = new();

    private void SyncSelectedShieldMetrics()
    {
        lock (_radialSyncLock)
        {
            SyncSelectedShieldMetricsCore();
        }
    }

    private void SyncSelectedShieldMetricsCore()
    {
        MiniMetricTile[] tiles = _selectedShieldId switch
        {
            "agent" =>
            [
                new("Mode", Agents.Security.BlackboxModeIsOff ? "OFF" : (IsAgentGuardBlock ? "BLOCK" : "AUDIT"), IsAgentGuardBlock ? "ok" : (Agents.Security.BlackboxModeIsOff ? "default" : "warn"), "agent", "all"),
                new("Active rules", Agents.ActiveRulesCountText, "default", "agent", "all"),
                new("Tool calls", Agents.ToolCallCount.ToString("N0", CultureInfo.InvariantCulture), "default", "agent", "all"),
                new("Blocked", Agents.BlockSummary.Blocked.ToString("N0", CultureInfo.InvariantCulture), Agents.BlockSummary.Blocked > 0 ? "critical" : "default", "agent", "blocked"),
                new("Flagged", Agents.FlaggedFindingCount.ToString("N0", CultureInfo.InvariantCulture), Agents.FlaggedFindingCount > 0 ? "warn" : "default", "agent", "flagged"),
                new("Enforcement", Agents.Enforcement.LevelText, Agents.Enforcement.IsProtected ? "ok" : Agents.Enforcement.IsUnprotected ? "critical" : "warn", "agent", "all"),
            ],
            "guard" =>
            [
                new("Mode", ThreatShield is null ? "OFF" : (ThreatShield.IsBlockMode ? "BLOCK" : "AUDIT"), ThreatShield?.IsBlockMode == true ? "ok" : "warn", "guard"),
                new("Indicators", ThreatShield?.SyncedIndicatorsText ?? "0", "default", "guard"),
                new("Checked", (ThreatShield?.TotalCheckedCount ?? 0).ToString("N0", CultureInfo.InvariantCulture), "default", "guard"),
                new("Blocked", (ThreatShield?.BlockedHitCount ?? 0).ToString("N0", CultureInfo.InvariantCulture), (ThreatShield?.BlockedHitCount ?? 0) > 0 ? "critical" : "default", "guard"),
                new("Audited", (ThreatShield?.AuditedFlaggedCount ?? 0).ToString("N0", CultureInfo.InvariantCulture), (ThreatShield?.AuditedFlaggedCount ?? 0) > 0 ? "warn" : "default", "guard"),
                new("Engine", ThreatShield?.IsConnected == true ? "Online" : "Offline", ThreatShield?.IsConnected == true ? "ok" : "warn", "guard"),
            ],
            "neural" =>
            [
                new("AI Engine", IsNeuralOn ? "ON" : "OFF", IsNeuralOn ? "ok" : "warn", "neural"),
                new("Status", Neural?.StatusBadge ?? "Offline", "accent", "neural"),
                new("Checked", Neural?.EventsScoredText ?? "0", "default", "neural"),
                new("Alerts", (Neural?.HighConfCount ?? 0).ToString("N0", CultureInfo.InvariantCulture), (Neural?.HighConfCount ?? 0) > 0 ? "critical" : "default", "neural"),
                new("Neural p50", Neural?.LatencyP50Text ?? "—", "ok", "neural"),
                new("Pipeline", IsNeuralOn ? "Behavioral" : "Paused", "default", "neural"),
            ],
            "firewall" =>
            [
                new("Shield", FirewallModeShort, Firewall.ShieldEnabled ? "ok" : "warn", "firewall"),
                new("Posture", ShieldLevelText, IsShieldToneOk ? "ok" : IsShieldToneFail ? "critical" : "warn", "firewall"),
                new("Pending", Firewall.Pending.Count.ToString("N0", CultureInfo.InvariantCulture), Firewall.Pending.Count > 0 ? "warn" : "default", "firewall"),
                new("Active sockets", Overview.ConnectionsText, "default", "firewall"),
                new("Processes", Overview.ProcessesText, "default", "firewall"),
                new("Download", Overview.DownloadText, "accent", "firewall"),
            ],
            "privacy" =>
            [
                new("DNS Shield", PrivacyModeShort, PrivacyShield.Enabled ? "ok" : "warn", "privacy"),
                new("Active rules", PrivacyShield.RuleCountText, "default", "privacy"),
                new("Queries", PrivacyShield.QueriesCountText, "default", "privacy"),
                new("DNS blocked", PrivacyShield.BlockedCountText, ParseMetricCount(PrivacyShield.BlockedCountText) > 0 ? "critical" : "default", "privacy"),
                new("State", PrivacyShield.IsBusy ? "Applying" : (PrivacyShield.Enabled ? "Filtering" : "Idle"), PrivacyShield.Enabled ? "ok" : "default", "privacy"),
                new("Support", PrivacyShield.IsSupported ? "Ready" : "Unavailable", "default", "privacy"),
            ],
            "device" =>
            [
                new("Clipboard", DeviceModeShort, IsDeviceShieldOn ? "ok" : "warn", "device"),
                new("Intercepts", (DeviceShield?.ClipboardBlockedCount ?? 0).ToString("N0", CultureInfo.InvariantCulture), (DeviceShield?.ClipboardBlockedCount ?? 0) > 0 ? "critical" : "default", "device"),
                new("OS posture", DeviceShield?.OsPostureScoreBadge ?? "—", "ok", "device"),
                new("Vault", DeviceShield?.VaultSummaryBadge ?? "—", "accent", "device"),
                new("Checks pass", DeviceShield is null ? "0" : $"{DeviceShield.OsPostureChecks.Count(c => c.IsPass)}/{DeviceShield.OsPostureChecks.Count}", "default", "device"),
                new("Warnings", DeviceShield is null ? "0" : DeviceShield.OsPostureChecks.Count(c => !c.IsPass).ToString("N0", CultureInfo.InvariantCulture), DeviceShield?.OsPostureChecks.Any(c => !c.IsPass) == true ? "warn" : "ok", "device"),
            ],
            _ =>
            [
                new("Blocked", TotalBlockedCount.ToString("N0", CultureInfo.InvariantCulture), TotalBlockedCount > 0 ? "critical" : "ok", "agent", "blocked"),
                new("Agent calls", Agents.ToolCallCount.ToString("N0", CultureInfo.InvariantCulture), "default", "agent", "all"),
                new("Neural p50", Neural?.LatencyP50Text ?? "—", "ok", "neural"),
                new("DNS blocked", PrivacyShield.BlockedCountText, ParseMetricCount(PrivacyShield.BlockedCountText) > 0 ? "warn" : "default", "privacy"),
                new("Active sockets", Overview.ConnectionsText, "default", "firewall"),
                new("OS posture", DeviceShield?.OsPostureScoreBadge ?? "—", "ok", "device"),
            ],
        };

        if (SelectedShieldMetrics.Count == tiles.Length)
        {
            var unchanged = true;
            for (var i = 0; i < tiles.Length; i++)
            {
                if (SelectedShieldMetrics[i] != tiles[i])
                {
                    unchanged = false;
                    break;
                }
            }

            if (unchanged)
            {
                return;
            }
        }

        SelectedShieldMetrics.Clear();
        foreach (var tile in tiles)
        {
            SelectedShieldMetrics.Add(tile);
        }
    }

    private static int ParseMetricCount(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return 0;
        }

        var trimmed = text.Trim().Replace(",", string.Empty, StringComparison.Ordinal);
        double multiplier = 1.0;
        if (trimmed.EndsWith("k", StringComparison.OrdinalIgnoreCase))
        {
            multiplier = 1_000.0;
            trimmed = trimmed[..^1];
        }
        else if (trimmed.EndsWith("m", StringComparison.OrdinalIgnoreCase))
        {
            multiplier = 1_000_000.0;
            trimmed = trimmed[..^1];
        }
        else if (trimmed.EndsWith("b", StringComparison.OrdinalIgnoreCase))
        {
            multiplier = 1_000_000_000.0;
            trimmed = trimmed[..^1];
        }

        var numChars = new string(trimmed.Where(c => char.IsDigit(c) || c == '.').ToArray());
        if (double.TryParse(numChars, NumberStyles.Float, CultureInfo.InvariantCulture, out var val) && val >= 0)
        {
            var scaled = Math.Round(val * multiplier);
            return scaled >= int.MaxValue ? int.MaxValue : (int)scaled;
        }

        return 0;
    }

    internal void SyncAttentionItems()
    {
        var items = new List<MiniAttentionItem>();

        if (Firewall.Pending.Count > 0)
        {
            var first = Firewall.Pending[0];
            items.Add(new MiniAttentionItem(
                "WARN",
                $"{Firewall.Pending.Count} app{(Firewall.Pending.Count == 1 ? string.Empty : "s")} awaiting Firewall decision",
                $"Latest: {first.AppName} → {first.RemoteSummary}",
                "firewall"));
        }

        if (Neural is { HighConfCount: > 0 })
        {
            items.Add(new MiniAttentionItem(
                "CRITICAL",
                $"{Neural.HighConfCount} high-confidence Neural AI alert{(Neural.HighConfCount == 1 ? string.Empty : "s")}",
                "Inspect behavioral signals, quarantine, or allowlist.",
                "neural"));
        }

        if (ThreatShield is { BlockedHitCount: > 0 })
        {
            items.Add(new MiniAttentionItem(
                "CRITICAL",
                $"{ThreatShield.BlockedHitCount} LockTier Guard block{(ThreatShield.BlockedHitCount == 1 ? string.Empty : "s")}",
                "Malware, ransomware, or IOC activity blocked.",
                "guard"));
        }

        if (DeviceShield is { ClipboardBlockedCount: > 0 })
        {
            items.Add(new MiniAttentionItem(
                "WARN",
                $"{DeviceShield.ClipboardBlockedCount} Clipboard Shield intercept{(DeviceShield.ClipboardBlockedCount == 1 ? string.Empty : "s")}",
                "ClickFix lure, crypto-clipper, or secret auto-clear.",
                "device"));
        }

        if (Firewall.ProtectionKnown && !Firewall.ShieldEnabled)
        {
            items.Add(new MiniAttentionItem(
                "WARN",
                "OS Firewall Shield is OFF",
                "Outbound application Ask/Block enforcement is paused.",
                "firewall"));
        }

        if (Agents.Enforcement.IsUnprotected)
        {
            items.Add(new MiniAttentionItem(
                "WARN",
                "AI Agent Guard needs attention",
                Agents.Enforcement.Summary,
                "agents"));
        }

        if (DeviceShield is not null &&
            DeviceShield.OsPostureChecks.Any(c => !c.IsPass))
        {
            var warnCount = DeviceShield.OsPostureChecks.Count(c => !c.IsPass);
            items.Add(new MiniAttentionItem(
                "WARN",
                $"{warnCount} OS Hardening recommendation{(warnCount == 1 ? string.Empty : "s")}",
                "Open Device Shield → OS Hardening for 1-click fixes.",
                "device"));
        }

        AttentionItems.Clear();
        foreach (var item in items.Take(MaxItemsPerSection))
        {
            AttentionItems.Add(item);
        }

        OnPropertyChanged(nameof(HasAttentionItems));
        OnPropertyChanged(nameof(HasNoAttentionItems));
        OnPropertyChanged(nameof(ShowAttentionList));
        OnPropertyChanged(nameof(AttentionSummaryText));
    }

    private void SyncBlockedNetwork()
    {
        BlockedNetwork.Clear();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rule in Firewall.Rules)
        {
            if (rule is null || !rule.HasRuleSpec)
            {
                continue;
            }

            if (!rule.IsBlock || !seen.Add(rule.Application + "|" + rule.DirectionText))
            {
                continue;
            }

            BlockedNetwork.Add(new MiniBlockedNetworkItem(
                rule.Application,
                $"{rule.DirectionText} · {rule.ProtocolText} · ports {rule.PortsText}",
                "BLOCKED"));
            if (BlockedNetwork.Count >= MaxItemsPerSection)
            {
                break;
            }
        }

        if (BlockedNetwork.Count < MaxItemsPerSection)
        {
            foreach (var decision in Firewall.Decisions)
            {
                if (!decision.IsBlock || !seen.Add(decision.AppName + "|Out"))
                {
                    continue;
                }

                BlockedNetwork.Add(new MiniBlockedNetworkItem(
                    decision.AppName,
                    $"Shield rule · {decision.DecidedText}",
                    "BLOCKED"));
                if (BlockedNetwork.Count >= MaxItemsPerSection)
                {
                    break;
                }
            }
        }

        OnPropertyChanged(nameof(HasBlockedNetwork));
    }

    private void SyncBlockedAgents()
    {
        BlockedAgents.Clear();
        foreach (var entry in Agents.Activity)
        {
            if (!entry.IsBlocked && !entry.IsThreat)
            {
                continue;
            }

            BlockedAgents.Add(entry);
            if (BlockedAgents.Count >= MaxItemsPerSection)
            {
                break;
            }
        }

        OnPropertyChanged(nameof(HasBlockedAgents));
    }

    private void SyncBlockedPrivacy()
    {
        BlockedPrivacy.Clear();
        foreach (var group in PrivacyShield.RecentBlockedGroups)
        {
            BlockedPrivacy.Add(group);
            if (BlockedPrivacy.Count >= MaxItemsPerSection)
            {
                break;
            }
        }

        OnPropertyChanged(nameof(HasBlockedPrivacy));
    }
}
