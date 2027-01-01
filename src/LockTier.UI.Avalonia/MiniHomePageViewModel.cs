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

public sealed record MiniBlockedNetworkItem(
    string Title,
    string Detail,
    string Badge,
    FirewallRuleRow? SourceRule = null,
    ShieldDecisionRow? SourceDecision = null)
{
    public bool CanUnblock => (SourceRule?.CanUnblock == true) || (SourceDecision?.CanUnblock == true);
    public string? AppPath => SourceRule?.AppPath ?? SourceDecision?.AppPath;
}

public sealed record MiniMetricTile(
    string Label,
    string Value,
    string Tone = "default",
    string? TargetShieldId = null,
    string? TargetAgentFilter = null,
    string? TargetSubView = null,
    bool IsClickable = false,
    string? OpenRoute = null)
{
    public bool IsToneOk => string.Equals(Tone, "ok", StringComparison.OrdinalIgnoreCase);
    public bool IsToneWarn => string.Equals(Tone, "warn", StringComparison.OrdinalIgnoreCase);
    public bool IsToneCritical => string.Equals(Tone, "critical", StringComparison.OrdinalIgnoreCase);
    public bool IsToneAccent => string.Equals(Tone, "accent", StringComparison.OrdinalIgnoreCase);
    public bool IsToneDefault => !IsToneOk && !IsToneWarn && !IsToneCritical && !IsToneAccent;
    public string ClickTooltip => !string.IsNullOrWhiteSpace(OpenRoute)
        ? $"Click to open {Label}"
        : "Click to view these findings on the right panel";
}

public sealed record MiniGuardHitRow(ThreatShieldHitRecord Hit)
{
    public string Decision => Hit.Decision;
    public string Indicator => Hit.Indicator;
    public string Detail => Hit.Detail;
    public string TimeLabel => Hit.TimeLabel;

    public bool IsCritical => ClassifyVerdict(Hit.Decision) == "critical";
    public bool IsWarn => ClassifyVerdict(Hit.Decision) == "warn";
    public bool IsOk => ClassifyVerdict(Hit.Decision) == "ok";
    public bool CanQuarantine => !string.IsNullOrWhiteSpace(Hit.FilePath);

    public static string ClassifyVerdict(string? decision)
    {
        var normalized = (decision ?? string.Empty).Trim().ToUpperInvariant();
        if (normalized is "BLOCKED" or "BLOCK" or "DENIED" or "QUARANTINED" or "CRITICAL")
        {
            return "critical";
        }

        if (normalized is "ALLOW" or "ALLOWED" or "PASS" or "PASSED" or "SAFE" or "CLEAN")
        {
            return "ok";
        }

        return "warn";
    }
}

public sealed record MiniDeviceClipboardRow(ClipboardEventRow Event)
{
    public string VerdictText => Event.VerdictText;
    public string Indicator => Event.Indicator;
    public string Detail => Event.Detail;
    public string TimeText => Event.TimeText;

    public bool IsCritical => ClassifyVerdict(Event.VerdictText, Event.IsBlocked) == "critical";
    public bool IsWarn => ClassifyVerdict(Event.VerdictText, Event.IsBlocked) == "warn";
    public bool IsOk => ClassifyVerdict(Event.VerdictText, Event.IsBlocked) == "ok";

    public static string ClassifyVerdict(string? verdict, bool isBlocked = false)
    {
        var normalized = (verdict ?? string.Empty).Trim().ToUpperInvariant();
        if (isBlocked || normalized is "BLOCKED" or "BLOCK" or "DENIED" or "QUARANTINED" or "CRITICAL")
        {
            return "critical";
        }

        if (normalized is "PASS" or "PASSED" or "ALLOW" or "ALLOWED" or "SAFE" or "CLEAN" or "INFO")
        {
            return "ok";
        }

        return "warn";
    }
}

public sealed record MiniDevicePostureRow(DeviceOsPostureRow Check)
{
    public string Id => Check.Id;
    public string Title => Check.Title;
    public string Status => Check.Status;
    public string Detail => Check.Detail;

    public bool IsPass => Check.IsPass;
    public bool IsFail => !IsPass && (
        string.Equals(Check.Status, "FAIL", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(Check.Status, "CRITICAL", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(Check.Status, "ERROR", StringComparison.OrdinalIgnoreCase));
    public bool IsWarn => !IsPass && !IsFail;
    public bool CanApplyFix => Check.CanApplyFix;
    public bool HasCommand => Check.HasCommand;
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

    public bool CanAllowOrReport => IsBlocked || IsFlagged;

    public bool ShowQuickActionBar => IsExpanded || IsBlocked || IsFlagged;

    public string DetailLine { get; }

    public bool IsExpanded
    {
        get => _isExpanded;
        set
        {
            if (SetProperty(ref _isExpanded, value))
            {
                OnPropertyChanged(nameof(ShowQuickActionBar));
            }
        }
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
    private string? _autoFocusedShieldId;
    private string _autoFocusBannerText = string.Empty;
    private string _agentActivityFilter = "all";
    private string _deviceSubView = "all";
    private bool _devicePostureWarningsOnly;
    private string _guardHitFilter = "all";
    private string _neuralSubView = "all";
    private string _firewallSubView = "all";
    private string _privacySubView = "all";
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
    private Action? _openDeepScanner;

    public void AttachOpenDeepScanner(Action openDeepScanner) => _openDeepScanner = openDeepScanner;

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
        PrivacyShield.AiHarnessPrivacy.PropertyChanged += OnAiHarnessPrivacyPropertyChanged;
        Agents.PropertyChanged += OnChildPropertyChanged;
        Agents.Security.PropertyChanged += OnChildPropertyChanged;
        if (ThreatShield is not null)
        {
            ThreatShield.PropertyChanged += OnChildPropertyChanged;
            ThreatShield.LiveHits.CollectionChanged += OnGuardCollectionChanged;
        }
        if (DeviceShield is not null)
        {
            DeviceShield.PropertyChanged += OnChildPropertyChanged;
            DeviceShield.ClipboardEvents.CollectionChanged += OnDeviceCollectionChanged;
            DeviceShield.OsPostureChecks.CollectionChanged += OnDeviceCollectionChanged;
            DeviceShield.VaultEntries.CollectionChanged += OnDeviceCollectionChanged;
        }
        Overview.TopApps.CollectionChanged += OnOverviewTopAppsCollectionChanged;
        Firewall.Rules.CollectionChanged += OnFirewallCollectionChanged;
        Firewall.Decisions.CollectionChanged += OnFirewallCollectionChanged;
        Firewall.Pending.CollectionChanged += OnFirewallCollectionChanged;
        Agents.Activity.CollectionChanged += OnAgentsCollectionChanged;
        PrivacyShield.RecentBlockedGroups.CollectionChanged += OnPrivacyCollectionChanged;

        SyncBlockedNetwork();
        SyncBlockedAgents();
        SyncBlockedPrivacy();
        SyncRecentAgentActivity();
        SyncFilteredGuardHits();
        SyncDeviceCollections();
        SyncAttentionItems();
        SyncRadialCockpitState();
    }

    private InstallProfileSnapshot _installProfile = InstallProfileStore.Load();

    public bool IsSlimInstallProfile => _installProfile.IsSlim;

    public bool IsAiOnlyInstallProfile => _installProfile.IsAiOnly;

    public bool HasBinaryWatchAdvisory => PrivacyShield.AiHarnessPrivacy.HasBinaryAdvisory;

    public string BinaryWatchSummaryText => PrivacyShield.AiHarnessPrivacy.BinaryWatchSummaryText;

    internal void RefreshInstallProfile(InstallProfileSnapshot? snapshot = null)
    {
        _installProfile = snapshot ?? InstallProfileStore.Load();
        OnPropertyChanged(nameof(IsSlimInstallProfile));
        OnPropertyChanged(nameof(IsAiOnlyInstallProfile));
        if (IsSlimInstallProfile && string.Equals(_selectedShieldId, "agent", StringComparison.OrdinalIgnoreCase))
        {
            SelectedShieldId = null;
        }
        else if (IsAiOnlyInstallProfile &&
                 (string.Equals(_selectedShieldId, "firewall", StringComparison.OrdinalIgnoreCase) ||
                  string.Equals(_selectedShieldId, "privacy", StringComparison.OrdinalIgnoreCase)))
        {
            SelectedShieldId = null;
        }

        SyncAttentionItems();
        SyncRadialCockpitState();
    }

    private void OnAiHarnessPrivacyPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is null
            or nameof(AiHarnessPrivacySectionViewModel.HasBinaryAdvisory)
            or nameof(AiHarnessPrivacySectionViewModel.BinaryWatchSummaryText))
        {
            OnPropertyChanged(nameof(HasBinaryWatchAdvisory));
            OnPropertyChanged(nameof(BinaryWatchSummaryText));
            SyncAttentionItems();
        }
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

    public bool CanRestoreDeviceClipboard => DeviceShield?.HasRestorableClipboardPayload ?? false;

    public string DeviceShieldButtonText => IsDeviceShieldOn ? "Device: ON" : "Device: OFF";

    [RelayCommand]
    private void OpenThreatShield() => _openThreatShield();

    [RelayCommand]
    private void OpenDeepScanner() => (_openDeepScanner ?? _openThreatShield)();

    [RelayCommand]
    private void OpenDeviceShield()
    {
        if (DeviceShield is not null)
        {
            DeviceShield.SelectedTabIndex = _deviceSubView switch
            {
                "vault" => 1,
                "posture" => 2,
                _ => 0,
            };
        }

        _openDeviceShield();
    }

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

    public int TotalShieldsCount { get; private set; } = 6;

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

            var previousAutoFocused = _autoFocusedShieldId;
            _selectedShieldId = normalized;
            _autoFocusedShieldId = null;
            _autoFocusBannerText = string.Empty;
            if (!string.IsNullOrEmpty(previousAutoFocused) &&
                string.Equals(previousAutoFocused, normalized, StringComparison.Ordinal))
            {
                switch (normalized)
                {
                    case "guard":
                        GuardHitFilter = "all";
                        break;
                    case "device":
                        ApplyDeviceSubView("all");
                        break;
                    case "firewall":
                        FirewallSubView = "all";
                        break;
                    case "neural":
                        NeuralSubView = "all";
                        break;
                }
            }
            OnPropertyChanged();
            OnPropertyChanged(nameof(HasSelectedShield));
            OnPropertyChanged(nameof(SelectedShieldTitle));
            OnPropertyChanged(nameof(OpenSelectedShieldButtonText));
            OnPropertyChanged(nameof(HasAutoFocusBanner));
            OnPropertyChanged(nameof(AutoFocusBannerText));
            OnPropertyChanged(nameof(ShowAutoFocusViewBlockedButton));
            RaiseRightPanelProperties();
            SyncSelectedShieldMetrics();
        }
    }

    public bool HasAutoFocusBanner => _selectedShieldId is null && !string.IsNullOrEmpty(_autoFocusBannerText);

    public string AutoFocusBannerText => _autoFocusBannerText;

    public bool ShowAutoFocusViewBlockedButton =>
        HasAutoFocusBanner &&
        string.Equals(EffectiveRightPanelShieldId, "agent", StringComparison.Ordinal) &&
        !IsAgentFilterBlocked;

    [RelayCommand]
    private void ClearAutoFocus()
    {
        if (_autoFocusedShieldId is null && string.IsNullOrEmpty(_autoFocusBannerText))
        {
            return;
        }

        _autoFocusedShieldId = null;
        _autoFocusBannerText = string.Empty;
        OnPropertyChanged(nameof(HasAutoFocusBanner));
        OnPropertyChanged(nameof(AutoFocusBannerText));
        OnPropertyChanged(nameof(ShowAutoFocusViewBlockedButton));
        RaiseRightPanelProperties();
        SyncSelectedShieldMetrics();
    }

    [RelayCommand]
    private void FocusAutoFocusedBlocked()
    {
        SetAgentActivityFilter("blocked");
        OnPropertyChanged(nameof(ShowAutoFocusViewBlockedButton));
    }

    internal void TryAutoFocusNewFinding(string shieldId, string bannerText, string? subView = null)
    {
        if (!_isActive || _selectedShieldId is not null)
        {
            return;
        }

        var normalized = shieldId.Trim().ToLowerInvariant();
        if (IsSlimInstallProfile && string.Equals(normalized, "agent", StringComparison.Ordinal))
        {
            return;
        }

        if (IsAiOnlyInstallProfile && (string.Equals(normalized, "firewall", StringComparison.Ordinal) ||
                                       string.Equals(normalized, "privacy", StringComparison.Ordinal)))
        {
            return;
        }

        _autoFocusedShieldId = normalized;
        _autoFocusBannerText = bannerText;

        if (!string.IsNullOrWhiteSpace(subView))
        {
            switch (normalized)
            {
                case "guard":
                    GuardHitFilter = subView;
                    break;
                case "neural":
                    NeuralSubView = subView;
                    break;
                case "firewall":
                    FirewallSubView = subView;
                    break;
                case "device":
                    ApplyDeviceSubView(subView);
                    break;
                case "privacy":
                    PrivacySubView = subView;
                    break;
            }
        }

        OnPropertyChanged(nameof(HasAutoFocusBanner));
        OnPropertyChanged(nameof(AutoFocusBannerText));
        OnPropertyChanged(nameof(ShowAutoFocusViewBlockedButton));
        RaiseRightPanelProperties();
        SyncSelectedShieldMetrics();
    }

    private string EffectiveRightPanelShieldId =>
        _selectedShieldId ?? _autoFocusedShieldId ?? (IsSlimInstallProfile ? "firewall" : "agent");

    public bool IsRightPanelAgent => string.Equals(EffectiveRightPanelShieldId, "agent", StringComparison.Ordinal);
    public bool IsRightPanelFirewall => string.Equals(EffectiveRightPanelShieldId, "firewall", StringComparison.Ordinal);
    public bool IsRightPanelPrivacy => string.Equals(EffectiveRightPanelShieldId, "privacy", StringComparison.Ordinal);
    public bool IsRightPanelNeural => string.Equals(EffectiveRightPanelShieldId, "neural", StringComparison.Ordinal);
    public bool IsRightPanelGuard => string.Equals(EffectiveRightPanelShieldId, "guard", StringComparison.Ordinal);
    public bool IsRightPanelDevice => string.Equals(EffectiveRightPanelShieldId, "device", StringComparison.Ordinal);

    private string RightPanelTone => EffectiveRightPanelShieldId switch
    {
        "firewall" => IsShieldToneOk
            ? "ok"
            : IsShieldToneFail
                ? "fail"
                : IsShieldToneWarn
                    ? "warn"
                    : Firewall.ShieldEnabled ? "ok" : "idle",
        "privacy" => PrivacyShield.Enabled ? "ok" : "idle",
        "neural" => IsNeuralOn ? "ok" : "idle",
        "guard" => ThreatShield is null
            ? "idle"
            : ThreatShield.IsBlockMode
                ? "ok"
                : "warn",
        "device" => IsDeviceShieldOn ? "ok" : "idle",
        _ => IsAgentGuardToneFail
            ? "fail"
            : IsAgentGuardToneOk || Agents.Security.BlackboxConnected
                ? "ok"
                : IsAgentGuardToneWarn
                    ? "warn"
                    : "idle",
    };

    public bool IsRightPanelToneOk => string.Equals(RightPanelTone, "ok", StringComparison.Ordinal);
    public bool IsRightPanelToneWarn => string.Equals(RightPanelTone, "warn", StringComparison.Ordinal);
    public bool IsRightPanelToneFail => string.Equals(RightPanelTone, "fail", StringComparison.Ordinal);
    public bool IsRightPanelToneIdle => string.Equals(RightPanelTone, "idle", StringComparison.Ordinal);

    public string RightPanelHeaderTitle => EffectiveRightPanelShieldId switch
    {
        "firewall" => _firewallSubView switch
        {
            "pending" => "FIREWALL · PENDING",
            "blocked" => "FIREWALL · BLOCKED",
            _ => "FIREWALL · ACTIVITY",
        },
        "privacy" => _privacySubView switch
        {
            "blocked" => "PRIVACY DNS · BLOCKED",
            _ => "PRIVACY DNS",
        },
        "neural" => _neuralSubView switch
        {
            "high" => "NEURAL AI · HIGH CONF",
            "advisory" => "NEURAL AI · ADVISORY",
            _ => "NEURAL AI · ACTIVITY",
        },
        "guard" => _guardHitFilter switch
        {
            "blocked" => "THREAT GUARD · BLOCKED",
            "flagged" => "THREAT GUARD · FLAGGED",
            _ => "THREAT GUARD HITS",
        },
        "device" => _deviceSubView switch
        {
            "blocked" => "DEVICE · BLOCKED",
            "flagged" => "DEVICE · FLAGGED",
            "posture" => _devicePostureWarningsOnly ? "DEVICE · OS WARNINGS" : "DEVICE · OS POSTURE",
            "vault" => "DEVICE · SECRET VAULT",
            _ => "DEVICE · CLIPBOARD",
        },
        _ => "LIVE AGENT ACTIVITY",
    };

    public string RightPanelFooterSummary => EffectiveRightPanelShieldId switch
    {
        "firewall" => _firewallSubView switch
        {
            "pending" => $"{Firewall.Pending.Count} pending approval{(Firewall.Pending.Count == 1 ? string.Empty : "s")}",
            "blocked" => $"{BlockedNetwork.Count} blocked · {NetworkBlockedCountText}",
            _ => Firewall.Pending.Count > 0
                ? $"{Firewall.Pending.Count} pending · {Overview.TopApps.Count} online"
                : $"{Overview.TopApps.Count} active apps · {Overview.ConnectionsText} sockets",
        },
        "privacy" => $"{PrivacyShield.BlockedCountText} blocked · {PrivacyShield.QueriesCountText} queries",
        "neural" => Neural is null
            ? "Neural AI offline"
            : _neuralSubView switch
            {
                "high" => $"{FilteredNeuralFindings.Count} high-conf · {Neural.EventsScoredText} scored",
                "advisory" => $"{FilteredNeuralFindings.Count} advisory · {Neural.EventsScoredText} scored",
                _ => $"{Neural.Findings.Count} detections · {Neural.EventsScoredText} scored",
            },
        "guard" => ThreatShield is null
            ? "Threat Guard offline"
            : $"{FilteredGuardHits.Count} shown · {ThreatShield.BlockedHitCount} blocked · {ThreatShield.AuditedFlaggedCount} flagged",
        "device" => DeviceShield is null
            ? "Device Shield offline"
            : _deviceSubView switch
            {
                "posture" => $"{FilteredDevicePostureChecks.Count} checks shown · OS {DeviceShield.OsPostureScoreBadge}",
                "vault" => $"{DeviceShield.VaultSummaryBadge} · encrypted local vault",
                _ => $"{FilteredDeviceClipboardEvents.Count} shown · {DeviceShield.ClipboardBlockedCount} blocked · {DeviceShield.ClipboardFlaggedCount} flagged",
            },
        _ => FilteredAgentActivityCountText,
    };

    public string RightPanelOpenButtonText => EffectiveRightPanelShieldId switch
    {
        "firewall" => "Open Firewall",
        "privacy" => "Open Privacy",
        "neural" => "Open Neural",
        "guard" => "Open Guard",
        "device" => _deviceSubView == "vault" ? "Open Vault" : "Open Device",
        _ => "Open Agents",
    };

    public bool HasMiniFirewallPending => Firewall.Pending.Count > 0;
    public bool ShowMiniFirewallPendingSection => IsFirewallSubViewPending || (IsFirewallSubViewAll && Firewall.Pending.Count > 0);
    public bool ShowMiniFirewallPendingEmpty => IsFirewallSubViewPending && Firewall.Pending.Count == 0;
    public bool ShowMiniFirewallAppsSection => IsFirewallSubViewAll;
    public bool ShowMiniFirewallAppsEmpty => IsFirewallSubViewAll && Overview.TopApps.Count == 0;
    public bool ShowMiniFirewallBlockedSection => IsFirewallSubViewBlocked;
    public bool ShowMiniFirewallBlockedEmpty => IsFirewallSubViewBlocked && BlockedNetwork.Count == 0;

    public bool HasMiniPrivacyBlocked => BlockedPrivacy.Count > 0;
    public bool HasMiniNeuralFindings => Neural?.Findings.Count > 0;
    public bool HasMiniNeuralScoredOnly => !HasMiniNeuralFindings && Neural?.RecentScoredEvents.Count > 0;
    public bool HasMiniNeuralEmpty => !HasMiniNeuralFindings && !HasMiniNeuralScoredOnly;
    public bool ShowMiniNeuralFindings => FilteredNeuralFindings.Count > 0;
    public bool ShowMiniNeuralScored => IsNeuralSubViewAll && (Neural?.RecentScoredEvents.Count > 0);
    public bool ShowMiniNeuralEmpty => !ShowMiniNeuralFindings && !ShowMiniNeuralScored;

    public string MiniNeuralEmptyText => _neuralSubView switch
    {
        "high" => "No high-confidence Neural AI detections.",
        "advisory" => "No advisory Neural AI findings.",
        _ => "No Neural AI detections or scored events yet.",
    };

    public bool HasMiniGuardHits => FilteredGuardHits.Count > 0;
    public bool HasMiniDeviceEvents => FilteredDeviceClipboardEvents.Count > 0;
    public bool HasFilteredDevicePostureChecks => FilteredDevicePostureChecks.Count > 0;
    public bool HasMiniDeviceVaultEntries => DeviceShield?.VaultEntries.Count > 0;
    public string DeviceVaultSummaryText => DeviceShield is null
        ? "Secret Vault offline."
        : $"{DeviceShield.VaultSummaryBadge} · Zero-knowledge local agent secret store";

    public ObservableCollection<MiniGuardHitRow> FilteredGuardHits { get; } = [];
    public ObservableCollection<MiniDeviceClipboardRow> FilteredDeviceClipboardEvents { get; } = [];
    public ObservableCollection<MiniDevicePostureRow> FilteredDevicePostureChecks { get; } = [];
    public ObservableCollection<NeuralFindingRow> FilteredNeuralFindings { get; } = [];

    public string DeviceSubView
    {
        get => _deviceSubView;
        set => ApplyDeviceSubView(value);
    }

    public bool DevicePostureWarningsOnly => _devicePostureWarningsOnly;
    public bool IsDeviceSubViewAll => string.Equals(_deviceSubView, "all", StringComparison.Ordinal);
    public bool IsDeviceSubViewBlocked => string.Equals(_deviceSubView, "blocked", StringComparison.Ordinal);
    public bool IsDeviceSubViewFlagged => string.Equals(_deviceSubView, "flagged", StringComparison.Ordinal);
    public bool IsDeviceSubViewIntercepts => IsDeviceSubViewAll || IsDeviceSubViewBlocked || IsDeviceSubViewFlagged;
    public bool IsDeviceSubViewPosture => string.Equals(_deviceSubView, "posture", StringComparison.Ordinal);
    public bool IsDeviceSubViewVault => string.Equals(_deviceSubView, "vault", StringComparison.Ordinal);

    public string DeviceClipboardEmptyText => _deviceSubView switch
    {
        "blocked" => "No blocked clipboard intercepts recorded.",
        "flagged" => "No flagged or cleared clipboard events recorded.",
        _ => "No clipboard or device shield alerts yet.",
    };

    public string DevicePostureEmptyText => _devicePostureWarningsOnly
        ? "No OS posture warnings — all checks passing."
        : "No OS posture checks loaded yet.";

    [RelayCommand]
    private void SetDeviceSubView(string? view) => ApplyDeviceSubView(view);

    private void ApplyDeviceSubView(string? view)
    {
        var raw = (view ?? string.Empty).Trim().ToLowerInvariant();
        var nextWarningsOnly = raw == "warnings";
        var nextSubView = raw switch
        {
            "blocked" => "blocked",
            "flagged" => "flagged",
            "posture" or "warnings" => "posture",
            "vault" => "vault",
            _ => "all",
        };

        if (string.Equals(_deviceSubView, nextSubView, StringComparison.Ordinal) &&
            _devicePostureWarningsOnly == nextWarningsOnly)
        {
            return;
        }

        _deviceSubView = nextSubView;
        _devicePostureWarningsOnly = nextWarningsOnly;
        OnPropertyChanged(nameof(DeviceSubView));
        OnPropertyChanged(nameof(DevicePostureWarningsOnly));
        OnPropertyChanged(nameof(IsDeviceSubViewAll));
        OnPropertyChanged(nameof(IsDeviceSubViewBlocked));
        OnPropertyChanged(nameof(IsDeviceSubViewFlagged));
        OnPropertyChanged(nameof(IsDeviceSubViewIntercepts));
        OnPropertyChanged(nameof(IsDeviceSubViewPosture));
        OnPropertyChanged(nameof(IsDeviceSubViewVault));
        OnPropertyChanged(nameof(DeviceClipboardEmptyText));
        OnPropertyChanged(nameof(DevicePostureEmptyText));
        SyncDeviceCollections();
        RaiseRightPanelProperties();
    }

    public string GuardHitFilter
    {
        get => _guardHitFilter;
        set
        {
            var normalized = NormalizeGuardFilter(value);
            if (string.Equals(_guardHitFilter, normalized, StringComparison.Ordinal))
            {
                return;
            }

            _guardHitFilter = normalized;
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsGuardFilterAll));
            OnPropertyChanged(nameof(IsGuardFilterBlocked));
            OnPropertyChanged(nameof(IsGuardFilterFlagged));
            OnPropertyChanged(nameof(IsGuardFilterAudited));
            OnPropertyChanged(nameof(FilteredGuardHitsEmptyText));
            SyncFilteredGuardHits();
            RaiseRightPanelProperties();
        }
    }

    public bool IsGuardFilterAll => string.Equals(_guardHitFilter, "all", StringComparison.Ordinal);
    public bool IsGuardFilterBlocked => string.Equals(_guardHitFilter, "blocked", StringComparison.Ordinal);
    public bool IsGuardFilterFlagged => string.Equals(_guardHitFilter, "flagged", StringComparison.Ordinal);
    public bool IsGuardFilterAudited => IsGuardFilterFlagged;

    public string FilteredGuardHitsEmptyText => _guardHitFilter switch
    {
        "blocked" => "No blocked Threat Guard hits recorded.",
        "flagged" => "No flagged or audited Threat Guard hits recorded.",
        _ => "No Threat Guard hits recorded yet.",
    };

    [RelayCommand]
    private void SetGuardHitFilter(string? filter) => GuardHitFilter = NormalizeGuardFilter(filter);

    public string NeuralSubView
    {
        get => _neuralSubView;
        set
        {
            var normalized = NormalizeNeuralSubView(value);
            if (string.Equals(_neuralSubView, normalized, StringComparison.Ordinal))
            {
                return;
            }

            _neuralSubView = normalized;
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsNeuralSubViewAll));
            OnPropertyChanged(nameof(IsNeuralSubViewHighConf));
            OnPropertyChanged(nameof(IsNeuralSubViewAdvisory));
            OnPropertyChanged(nameof(MiniNeuralEmptyText));
            SyncFilteredNeuralFindings();
            RaiseRightPanelProperties();
        }
    }

    public bool IsNeuralSubViewAll => string.Equals(_neuralSubView, "all", StringComparison.Ordinal);
    public bool IsNeuralSubViewHighConf => string.Equals(_neuralSubView, "high", StringComparison.Ordinal);
    public bool IsNeuralSubViewAdvisory => string.Equals(_neuralSubView, "advisory", StringComparison.Ordinal);

    [RelayCommand]
    private void SetNeuralSubView(string? view) => NeuralSubView = NormalizeNeuralSubView(view);

    public string FirewallSubView
    {
        get => _firewallSubView;
        set
        {
            var normalized = NormalizeFirewallSubView(value);
            if (string.Equals(_firewallSubView, normalized, StringComparison.Ordinal))
            {
                return;
            }

            _firewallSubView = normalized;
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsFirewallSubViewAll));
            OnPropertyChanged(nameof(IsFirewallSubViewPending));
            OnPropertyChanged(nameof(IsFirewallSubViewBlocked));
            RaiseRightPanelProperties();
        }
    }

    public bool IsFirewallSubViewAll => string.Equals(_firewallSubView, "all", StringComparison.Ordinal);
    public bool IsFirewallSubViewPending => string.Equals(_firewallSubView, "pending", StringComparison.Ordinal);
    public bool IsFirewallSubViewBlocked => string.Equals(_firewallSubView, "blocked", StringComparison.Ordinal);

    [RelayCommand]
    private void SetFirewallSubView(string? view) => FirewallSubView = NormalizeFirewallSubView(view);

    public string PrivacySubView
    {
        get => _privacySubView;
        set
        {
            var normalized = NormalizePrivacySubView(value);
            if (string.Equals(_privacySubView, normalized, StringComparison.Ordinal))
            {
                return;
            }

            _privacySubView = normalized;
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsPrivacySubViewAll));
            OnPropertyChanged(nameof(IsPrivacySubViewBlocked));
            RaiseRightPanelProperties();
        }
    }

    public bool IsPrivacySubViewAll => string.Equals(_privacySubView, "all", StringComparison.Ordinal);
    public bool IsPrivacySubViewBlocked => string.Equals(_privacySubView, "blocked", StringComparison.Ordinal);

    [RelayCommand]
    private void SetPrivacySubView(string? view) => PrivacySubView = NormalizePrivacySubView(view);

    [RelayCommand]
    private void ClickMetricTile(MiniMetricTile? tile)
    {
        if (tile is null || !tile.IsClickable)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(tile.OpenRoute))
        {
            OpenRouteByKey(tile.OpenRoute);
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

        if (!string.IsNullOrWhiteSpace(tile.TargetSubView))
        {
            switch (EffectiveRightPanelShieldId)
            {
                case "device":
                    ApplyDeviceSubView(tile.TargetSubView);
                    break;
                case "guard":
                    GuardHitFilter = tile.TargetSubView;
                    break;
                case "neural":
                    NeuralSubView = tile.TargetSubView;
                    break;
                case "firewall":
                    FirewallSubView = tile.TargetSubView;
                    break;
                case "privacy":
                    PrivacySubView = tile.TargetSubView;
                    break;
            }
        }
    }

    private void OpenRouteByKey(string route)
    {
        switch (route.Trim().ToLowerInvariant())
        {
            case "agent" or "agents":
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
            case "network":
                OpenNetworkOverview();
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

    [RelayCommand]
    private void OpenRightPanelCategory() => OpenShieldById(EffectiveRightPanelShieldId);

    private void RaiseRightPanelProperties()
    {
        SyncFilteredNeuralFindings();
        OnPropertyChanged(nameof(IsRightPanelAgent));
        OnPropertyChanged(nameof(IsRightPanelFirewall));
        OnPropertyChanged(nameof(IsRightPanelPrivacy));
        OnPropertyChanged(nameof(IsRightPanelNeural));
        OnPropertyChanged(nameof(IsRightPanelGuard));
        OnPropertyChanged(nameof(IsRightPanelDevice));
        OnPropertyChanged(nameof(IsRightPanelToneOk));
        OnPropertyChanged(nameof(IsRightPanelToneWarn));
        OnPropertyChanged(nameof(IsRightPanelToneFail));
        OnPropertyChanged(nameof(IsRightPanelToneIdle));
        OnPropertyChanged(nameof(RightPanelHeaderTitle));
        OnPropertyChanged(nameof(RightPanelFooterSummary));
        OnPropertyChanged(nameof(RightPanelOpenButtonText));
        OnPropertyChanged(nameof(HasMiniFirewallPending));
        OnPropertyChanged(nameof(ShowMiniFirewallPendingSection));
        OnPropertyChanged(nameof(ShowMiniFirewallPendingEmpty));
        OnPropertyChanged(nameof(ShowMiniFirewallAppsSection));
        OnPropertyChanged(nameof(ShowMiniFirewallAppsEmpty));
        OnPropertyChanged(nameof(ShowMiniFirewallBlockedSection));
        OnPropertyChanged(nameof(ShowMiniFirewallBlockedEmpty));
        OnPropertyChanged(nameof(HasMiniPrivacyBlocked));
        OnPropertyChanged(nameof(HasMiniNeuralFindings));
        OnPropertyChanged(nameof(HasMiniNeuralScoredOnly));
        OnPropertyChanged(nameof(HasMiniNeuralEmpty));
        OnPropertyChanged(nameof(ShowMiniNeuralFindings));
        OnPropertyChanged(nameof(ShowMiniNeuralScored));
        OnPropertyChanged(nameof(ShowMiniNeuralEmpty));
        OnPropertyChanged(nameof(MiniNeuralEmptyText));
        OnPropertyChanged(nameof(HasMiniGuardHits));
        OnPropertyChanged(nameof(HasMiniDeviceEvents));
        OnPropertyChanged(nameof(HasFilteredDevicePostureChecks));
        OnPropertyChanged(nameof(HasMiniDeviceVaultEntries));
        OnPropertyChanged(nameof(DeviceVaultSummaryText));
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
        _ => $"ALL {TotalShieldsCount} SHIELDS",
    };

    public string ClearSelectedShieldButtonText => $"← All {TotalShieldsCount}";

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
    private void ClearSelectedShield()
    {
        SelectedShieldId = null;
        ClearAutoFocus();
    }

    [RelayCommand]
    private void OpenSelectedShield() => OpenShieldById(_selectedShieldId);

    private void OpenShieldById(string? shieldId)
    {
        switch (shieldId)
        {
            case "agent":
                Agents.SetActivityFilterCommand.Execute(_agentActivityFilter switch
                {
                    "blocked" => "Blocked",
                    "flagged" => "Flagged",
                    _ => "All Activity",
                });
                OpenAgents();
                break;
            case "guard":
                if (ThreatShield is not null)
                {
                    ThreatShield.SelectedActionFilter = _guardHitFilter switch
                    {
                        "blocked" => "Blocked",
                        "flagged" => "Flagged",
                        _ => "All",
                    };
                }

                OpenThreatShield();
                break;
            case "neural":
                if (Neural is not null)
                {
                    switch (_neuralSubView)
                    {
                        case "high":
                            Neural.ShowHighConfDetectionsCommand.Execute(null);
                            break;
                        case "advisory":
                            Neural.ShowAdvisoryDetectionsCommand.Execute(null);
                            break;
                        default:
                            Neural.ShowDetectionsTabCommand.Execute(null);
                            break;
                    }
                }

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
            OnPropertyChanged(nameof(ShowAutoFocusViewBlockedButton));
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
            Agents.SetActivityFilterCommand.Execute("All Activity");
            Agents.SelectedActivity = row.Entry;
        }

        OpenAgents();
    }

    [RelayCommand]
    private void AllowAgentActivityRow(MiniAgentActivityRow? row)
    {
        if (row is null)
        {
            return;
        }

        SetActionError(string.Empty);
        if (Agents.AllowSelectedActivityToolInNeuralCommand.CanExecute(row.Entry))
        {
            Agents.AllowSelectedActivityToolInNeuralCommand.Execute(row.Entry);
        }
    }

    [RelayCommand]
    private async Task ReportAgentActivityFalsePositiveAsync(MiniAgentActivityRow? row)
    {
        if (row is null)
        {
            return;
        }

        SetActionError(string.Empty);
        if (Agents.ReportSelectedActivityFalsePositiveCommand.CanExecute(row.Entry))
        {
            await Agents.ReportSelectedActivityFalsePositiveCommand.ExecuteAsync(row.Entry);
        }
    }

    [RelayCommand]
    private void CopyAgentActivityRow(MiniAgentActivityRow? row)
    {
        if (row is null)
        {
            return;
        }

        if (Agents.CopyActivityEventCommand.CanExecute(row.Entry))
        {
            Agents.CopyActivityEventCommand.Execute(row.Entry);
        }
    }

    [RelayCommand]
    private async Task AllowOnlineAppAsync(AppRow? app)
    {
        if (app is null || !app.HasPath || string.IsNullOrWhiteSpace(app.Path))
        {
            return;
        }

        SetActionError(string.Empty);

        var pending = Firewall.Pending.FirstOrDefault(p =>
            string.Equals(p.AppPath, app.Path, StringComparison.OrdinalIgnoreCase));
        if (pending is not null && Firewall.AllowPendingCommand.CanExecute(pending))
        {
            await Firewall.AllowPendingCommand.ExecuteAsync(pending);
            return;
        }

        var blockedDecision = Firewall.Decisions.FirstOrDefault(d =>
            d.CanUnblock && string.Equals(d.AppPath, app.Path, StringComparison.OrdinalIgnoreCase));
        if (blockedDecision is not null && Firewall.ToggleDecisionCommand.CanExecute(blockedDecision))
        {
            await Firewall.ToggleDecisionCommand.ExecuteAsync(blockedDecision);
            return;
        }

        var blockedRule = Firewall.Rules.FirstOrDefault(r =>
            r.CanUnblock && string.Equals(r.AppPath, app.Path, StringComparison.OrdinalIgnoreCase));
        if (blockedRule is not null && Firewall.UnblockRuleCommand.CanExecute(blockedRule))
        {
            await Firewall.UnblockRuleCommand.ExecuteAsync(blockedRule);
            return;
        }

        Firewall.NewRulePath = app.Path;
        Firewall.NewRuleDirectionText = "Outbound";
        Firewall.NewRuleActionText = "Allow";
        Firewall.NewRuleEnabled = true;

        if (Firewall.ApplyNewRuleCommand.CanExecute(null))
        {
            await Firewall.ApplyNewRuleCommand.ExecuteAsync(null);
        }
        else if (!Firewall.WritesEnabled)
        {
            SetActionError("Enable Firewall Shield to apply allow rules.");
        }
    }

    [RelayCommand]
    private async Task UnblockNetworkItemAsync(MiniBlockedNetworkItem? item)
    {
        if (item is null)
        {
            return;
        }

        SetActionError(string.Empty);
        if (item.SourceRule is { CanUnblock: true } rule && Firewall.UnblockRuleCommand.CanExecute(rule))
        {
            await Firewall.UnblockRuleCommand.ExecuteAsync(rule);
            return;
        }

        if (item.SourceDecision is { CanUnblock: true } decision && Firewall.ToggleDecisionCommand.CanExecute(decision))
        {
            await Firewall.ToggleDecisionCommand.ExecuteAsync(decision);
        }
    }

    [RelayCommand]
    private async Task CopyBlockedNetworkItemAsync(MiniBlockedNetworkItem? item)
    {
        if (item is null)
        {
            return;
        }

        if (item.SourceRule is { } rule && Firewall.CopyRulePathCommand.CanExecute(rule))
        {
            await Firewall.CopyRulePathCommand.ExecuteAsync(rule);
            return;
        }

        if (item.SourceDecision is { } decision && Firewall.CopyDecisionPathCommand.CanExecute(decision))
        {
            await Firewall.CopyDecisionPathCommand.ExecuteAsync(decision);
        }
    }

    [RelayCommand]
    private void InspectBlockedNetworkItem(MiniBlockedNetworkItem? item) => OpenFirewall();

    [RelayCommand]
    private async Task AllowPrivacyDomainAsync(RecentBlockedGroup? group)
    {
        if (group is null || !group.CanAllow)
        {
            return;
        }

        SetActionError(string.Empty);
        if (PrivacyShield.AllowBlockedDomainCommand.CanExecute(group.Latest))
        {
            await PrivacyShield.AllowBlockedDomainCommand.ExecuteAsync(group.Latest);
        }
    }

    [RelayCommand]
    private async Task CopyPrivacyDomainAsync(RecentBlockedGroup? group)
    {
        if (group is null)
        {
            return;
        }

        if (PrivacyShield.CopyBlockedDomainCommand.CanExecute(group))
        {
            await PrivacyShield.CopyBlockedDomainCommand.ExecuteAsync(group);
        }
    }

    [RelayCommand]
    private void InspectPrivacyBlockedDomain(RecentBlockedGroup? group) => OpenPrivacy();

    [RelayCommand]
    private void InspectNeuralFinding(NeuralFindingRow? finding)
    {
        if (Neural is not null && finding is not null)
        {
            Neural.ShowDetectionsTabCommand.Execute(null);
            Neural.SelectedFinding = finding;
        }

        OpenNeural();
    }

    [RelayCommand]
    private async Task BlockNeuralFindingAsync(NeuralFindingRow? finding)
    {
        if (Neural is null || finding is null)
        {
            return;
        }

        SetActionError(string.Empty);
        if (Neural.BlockFindingOutboundCommand.CanExecute(finding))
        {
            await Neural.BlockFindingOutboundCommand.ExecuteAsync(finding);
        }
    }

    [RelayCommand]
    private async Task MarkNeuralFindingBenignAsync(NeuralFindingRow? finding)
    {
        if (Neural is null || finding is null)
        {
            return;
        }

        SetActionError(string.Empty);
        if (Neural.MarkFindingBenignCommand.CanExecute(finding))
        {
            await Neural.MarkFindingBenignCommand.ExecuteAsync(finding);
        }
    }

    [RelayCommand]
    private async Task CopyNeuralFindingAsync(NeuralFindingRow? finding)
    {
        if (Neural is null || finding is null)
        {
            return;
        }

        if (Neural.CopyFindingSummaryCommand.CanExecute(finding))
        {
            await Neural.CopyFindingSummaryCommand.ExecuteAsync(finding);
        }
    }

    [RelayCommand]
    private void InspectNeuralScoredEvent(NeuralScoredEventRow? scored)
    {
        if (Neural is not null && scored is not null)
        {
            Neural.ShowScoredEventsTabCommand.Execute(null);
            Neural.SelectedScoredEvent = scored;
        }

        OpenNeural();
    }

    [RelayCommand]
    private async Task AllowNeuralScoredEventAsync(NeuralScoredEventRow? scored)
    {
        if (Neural is null || scored is null)
        {
            return;
        }

        SetActionError(string.Empty);
        if (Neural.AllowlistScoredEventCommand.CanExecute(scored))
        {
            await Neural.AllowlistScoredEventCommand.ExecuteAsync(scored);
        }
    }

    [RelayCommand]
    private async Task CopyNeuralScoredEventAsync(NeuralScoredEventRow? scored)
    {
        if (Neural is null || scored is null)
        {
            return;
        }

        if (Neural.CopyScoredEventSummaryCommand.CanExecute(scored))
        {
            await Neural.CopyScoredEventSummaryCommand.ExecuteAsync(scored);
        }
    }

    [RelayCommand]
    private void InspectGuardHit(MiniGuardHitRow? row)
    {
        if (ThreatShield is not null && row is not null)
        {
            ThreatShield.SelectedActionFilter = "All";
            ThreatShield.SelectedHit = row.Hit;
        }

        OpenThreatShield();
    }

    [RelayCommand]
    private void AllowGuardHit(MiniGuardHitRow? row)
    {
        if (ThreatShield is null || row is null)
        {
            return;
        }

        SetActionError(string.Empty);
        if (ThreatShield.TrustSelectedHitCommand.CanExecute(row.Hit))
        {
            ThreatShield.TrustSelectedHitCommand.Execute(row.Hit);
        }
    }

    [RelayCommand]
    private void QuarantineGuardHit(MiniGuardHitRow? row)
    {
        if (ThreatShield is null || row is null || !row.CanQuarantine)
        {
            return;
        }

        SetActionError(string.Empty);
        if (ThreatShield.QuarantineHitCommand.CanExecute(row.Hit))
        {
            ThreatShield.QuarantineHitCommand.Execute(row.Hit);
        }
    }

    [RelayCommand]
    private async Task CopyGuardHitAsync(MiniGuardHitRow? row)
    {
        if (ThreatShield is null || row is null)
        {
            return;
        }

        if (ThreatShield.CopySelectedHitCommand.CanExecute(row.Hit))
        {
            await ThreatShield.CopySelectedHitCommand.ExecuteAsync(row.Hit);
        }
    }

    [RelayCommand]
    private void InspectDeviceClipboardRow(MiniDeviceClipboardRow? row)
    {
        if (DeviceShield is not null)
        {
            DeviceShield.SelectedTabIndex = 0;
        }

        _openDeviceShield();
    }

    [RelayCommand]
    private async Task RestoreDeviceClipboardAsync()
    {
        if (DeviceShield is null)
        {
            return;
        }

        SetActionError(string.Empty);
        if (DeviceShield.RestoreLastClearedClipboardCommand.CanExecute(null))
        {
            await DeviceShield.RestoreLastClearedClipboardCommand.ExecuteAsync(null);
            OnPropertyChanged(nameof(CanRestoreDeviceClipboard));
        }
    }

    [RelayCommand]
    private void CopyDeviceClipboardRow(MiniDeviceClipboardRow? row)
    {
        if (row is null)
        {
            return;
        }

        var text = $"{row.VerdictText} | {row.Indicator} | {row.Detail}";
        if (Agents.CopyTextCommand.CanExecute(text))
        {
            Agents.CopyTextCommand.Execute(text);
        }
    }

    [RelayCommand]
    private void InspectDevicePostureRow(MiniDevicePostureRow? row)
    {
        if (DeviceShield is not null)
        {
            DeviceShield.SelectedTabIndex = 2;
        }

        _openDeviceShield();
    }

    [RelayCommand]
    private async Task ApplyDevicePostureFixAsync(MiniDevicePostureRow? row)
    {
        if (DeviceShield is null || row is null || !row.CanApplyFix)
        {
            return;
        }

        SetActionError(string.Empty);
        if (DeviceShield.ApplyOsPostureFixCommand.CanExecute(row.Check))
        {
            await DeviceShield.ApplyOsPostureFixCommand.ExecuteAsync(row.Check);
        }
    }

    [RelayCommand]
    private async Task CopyDevicePostureCommandAsync(MiniDevicePostureRow? row)
    {
        if (DeviceShield is null || row is null || !row.HasCommand)
        {
            return;
        }

        if (DeviceShield.CopyOsPostureCommandCommand.CanExecute(row.Check))
        {
            await DeviceShield.CopyOsPostureCommandCommand.ExecuteAsync(row.Check);
        }
    }

    [RelayCommand]
    private void InspectDeviceVaultRow(VaultEntryRow? row)
    {
        if (DeviceShield is not null)
        {
            DeviceShield.SelectedTabIndex = 1;
        }

        _openDeviceShield();
    }

    [RelayCommand]
    private async Task CopyDeviceVaultPlaceholderAsync(VaultEntryRow? row)
    {
        if (DeviceShield is null || row is null)
        {
            return;
        }

        if (DeviceShield.CopyVaultPlaceholderCommand.CanExecute(row))
        {
            await DeviceShield.CopyVaultPlaceholderCommand.ExecuteAsync(row);
        }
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
                Neural?.ShowHighConfDetectionsCommand.Execute(null);
                OpenNeural();
                break;
            case "guard":
                if (ThreatShield is not null)
                {
                    ThreatShield.SelectedActionFilter = "Blocked";
                }

                OpenThreatShield();
                break;
            case "device":
                if (DeviceShield is not null)
                {
                    DeviceShield.SelectedTabIndex = item.Title.Contains("OS Hardening", StringComparison.OrdinalIgnoreCase)
                        ? 2
                        : 0;
                }

                _openDeviceShield();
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

    private bool _suppressChildNotifications;

    public void Activate()
    {
        _isActive = true;
        _suppressChildNotifications = true;
        try
        {
            Overview.ActivateSummary();
            (PrivacyShield as IActivatablePage).Activate();
            (Agents as IActivatablePage).Activate();
        }
        finally
        {
            _suppressChildNotifications = false;
        }

        SyncBlockedNetwork();
        SyncBlockedAgents();
        SyncBlockedPrivacy();
        SyncRecentAgentActivity();
        SyncFilteredGuardHits();
        SyncDeviceCollections();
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
        PrivacyShield.AiHarnessPrivacy.PropertyChanged -= OnAiHarnessPrivacyPropertyChanged;
        Agents.PropertyChanged -= OnChildPropertyChanged;
        Agents.Security.PropertyChanged -= OnChildPropertyChanged;
        if (ThreatShield is not null)
        {
            ThreatShield.PropertyChanged -= OnChildPropertyChanged;
            ThreatShield.LiveHits.CollectionChanged -= OnGuardCollectionChanged;
        }
        if (DeviceShield is not null)
        {
            DeviceShield.PropertyChanged -= OnChildPropertyChanged;
            DeviceShield.ClipboardEvents.CollectionChanged -= OnDeviceCollectionChanged;
            DeviceShield.OsPostureChecks.CollectionChanged -= OnDeviceCollectionChanged;
            DeviceShield.VaultEntries.CollectionChanged -= OnDeviceCollectionChanged;
        }
        if (Neural is not null)
        {
            Neural.PropertyChanged -= OnNeuralPropertyChanged;
            Neural.Findings.CollectionChanged -= OnNeuralFindingsCollectionChanged;
        }
        Overview.TopApps.CollectionChanged -= OnOverviewTopAppsCollectionChanged;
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

        if (e.Action == NotifyCollectionChangedAction.Add && e.NewItems is not null)
        {
            if (ReferenceEquals(sender, Firewall.Pending))
            {
                foreach (var item in e.NewItems)
                {
                    if (item is PendingAppRow pending)
                    {
                        TryAutoFocusNewFinding("firewall", $"New Firewall approval needed: {pending.AppName}", "pending");
                        break;
                    }
                }
            }
            else if (ReferenceEquals(sender, Firewall.Rules))
            {
                foreach (var item in e.NewItems)
                {
                    if (item is FirewallRuleRow { HasRuleSpec: true, IsBlock: true } rule)
                    {
                        TryAutoFocusNewFinding("firewall", $"New Firewall block: {rule.Application}", "blocked");
                        break;
                    }
                }
            }
            else if (ReferenceEquals(sender, Firewall.Decisions))
            {
                foreach (var item in e.NewItems)
                {
                    if (item is ShieldDecisionRow { IsBlock: true } decision)
                    {
                        TryAutoFocusNewFinding("firewall", $"New Firewall block: {decision.AppName}", "blocked");
                        break;
                    }
                }
            }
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

            foreach (var item in e.NewItems)
            {
                if (item is BlackboxAuditEntry entry && (entry.IsBlocked || entry.IsThreat))
                {
                    var agentLabel = string.IsNullOrWhiteSpace(entry.Agent) ? "Agent" : entry.Agent;
                    TryAutoFocusNewFinding("agent", $"New blocked agent action: {agentLabel}");
                    break;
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

    private static string NormalizeGuardFilter(string? filter) =>
        (filter ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "blocked" => "blocked",
            "flagged" or "audited" => "flagged",
            _ => "all",
        };

    private static string NormalizeNeuralSubView(string? view) =>
        (view ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "high" or "highconf" or "blocked" => "high",
            "advisory" or "flagged" => "advisory",
            _ => "all",
        };

    private static string NormalizeFirewallSubView(string? view) =>
        (view ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "pending" => "pending",
            "blocked" => "blocked",
            _ => "all",
        };

    private static string NormalizePrivacySubView(string? view) =>
        (view ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "blocked" => "blocked",
            _ => "all",
        };

    private void OnGuardCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!_isActive)
        {
            return;
        }

        if (e.Action == NotifyCollectionChangedAction.Add && e.NewItems is not null)
        {
            foreach (var item in e.NewItems)
            {
                if (item is ThreatShieldHitRecord hit &&
                    MiniGuardHitRow.ClassifyVerdict(hit.Decision) == "critical")
                {
                    TryAutoFocusNewFinding("guard", $"New LockTier Guard block: {hit.Indicator}", "blocked");
                    break;
                }
            }
        }

        SyncFilteredGuardHits();
        RaiseRightPanelProperties();
        SyncRadialCockpitState();
    }

    private void OnDeviceCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!_isActive)
        {
            return;
        }

        if (e.Action == NotifyCollectionChangedAction.Add &&
            ReferenceEquals(sender, DeviceShield?.ClipboardEvents) &&
            e.NewItems is not null)
        {
            foreach (var item in e.NewItems)
            {
                if (item is ClipboardEventRow ev &&
                    MiniDeviceClipboardRow.ClassifyVerdict(ev.VerdictText, ev.IsBlocked) == "critical")
                {
                    TryAutoFocusNewFinding("device", $"New Clipboard Shield block: {ev.Indicator}", "blocked");
                    break;
                }
            }
        }

        OnPropertyChanged(nameof(CanRestoreDeviceClipboard));
        SyncDeviceCollections();
        SyncAttentionItems();
        SyncRadialCockpitState();
    }

    private void OnOverviewTopAppsCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!_isActive)
        {
            return;
        }

        if (_selectedShieldId is null or "firewall")
        {
            RaiseRightPanelProperties();
        }
    }

    private const int MaxMiniGuardHits = 50;

    private void SyncFilteredGuardHits()
    {
        FilteredGuardHits.Clear();
        if (ThreatShield is not null)
        {
            var added = 0;
            foreach (var hit in ThreatShield.LiveHits)
            {
                var row = new MiniGuardHitRow(hit);
                var include = _guardHitFilter switch
                {
                    "blocked" => row.IsCritical,
                    "flagged" => row.IsWarn,
                    _ => true,
                };
                if (include)
                {
                    FilteredGuardHits.Add(row);
                    if (++added >= MaxMiniGuardHits)
                    {
                        break;
                    }
                }
            }
        }

        OnPropertyChanged(nameof(HasMiniGuardHits));
        OnPropertyChanged(nameof(RightPanelFooterSummary));
    }

    private void SyncFilteredNeuralFindings()
    {
        var desired = new List<NeuralFindingRow>();
        if (Neural is not null)
        {
            foreach (var finding in Neural.Findings)
            {
                var include = _neuralSubView switch
                {
                    "high" => finding.HighConfidence,
                    "advisory" => finding.IsAdvisory,
                    _ => true,
                };
                if (include)
                {
                    desired.Add(finding);
                }
            }
        }

        if (FilteredNeuralFindings.Count == desired.Count)
        {
            var same = true;
            for (var i = 0; i < desired.Count; i++)
            {
                if (!ReferenceEquals(FilteredNeuralFindings[i], desired[i]))
                {
                    same = false;
                    break;
                }
            }

            if (same)
            {
                return;
            }
        }

        FilteredNeuralFindings.Clear();
        foreach (var item in desired)
        {
            FilteredNeuralFindings.Add(item);
        }
    }

    private void SyncDeviceCollections()
    {
        FilteredDeviceClipboardEvents.Clear();
        FilteredDevicePostureChecks.Clear();

        if (DeviceShield is not null)
        {
            foreach (var ev in DeviceShield.ClipboardEvents)
            {
                var row = new MiniDeviceClipboardRow(ev);
                var include = _deviceSubView switch
                {
                    "blocked" => row.IsCritical,
                    "flagged" => row.IsWarn,
                    _ => true,
                };
                if (include)
                {
                    FilteredDeviceClipboardEvents.Add(row);
                }
            }

            foreach (var check in DeviceShield.OsPostureChecks)
            {
                if (_devicePostureWarningsOnly && check.IsPass)
                {
                    continue;
                }

                FilteredDevicePostureChecks.Add(new MiniDevicePostureRow(check));
            }
        }

        OnPropertyChanged(nameof(HasMiniDeviceEvents));
        OnPropertyChanged(nameof(HasFilteredDevicePostureChecks));
        OnPropertyChanged(nameof(HasMiniDeviceVaultEntries));
        OnPropertyChanged(nameof(DeviceVaultSummaryText));
        OnPropertyChanged(nameof(RightPanelFooterSummary));
    }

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
        OnPropertyChanged(nameof(IsRightPanelToneOk));
        OnPropertyChanged(nameof(IsRightPanelToneWarn));
        OnPropertyChanged(nameof(IsRightPanelToneFail));
        OnPropertyChanged(nameof(IsRightPanelToneIdle));
    }

    private void OnChildPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (!_isActive || _suppressChildNotifications)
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
                or nameof(DeviceShieldPageViewModel.ClipboardFlaggedCount)
                or nameof(DeviceShieldPageViewModel.ClipboardPassedCount)
                or nameof(DeviceShieldPageViewModel.OsPostureScoreBadge)
                or nameof(DeviceShieldPageViewModel.VaultSummaryBadge)
                or nameof(DeviceShieldPageViewModel.VaultSecretsCount)
                or nameof(DeviceShieldPageViewModel.HasVaultEntries)
                or nameof(DeviceShieldPageViewModel.HasRestorableClipboardPayload)))
            {
                return;
            }

            OnPropertyChanged(nameof(IsDeviceShieldOn));
            OnPropertyChanged(nameof(CanRestoreDeviceClipboard));
            OnPropertyChanged(nameof(DeviceShieldButtonText));
            OnPropertyChanged(nameof(DeviceModeShort));
            SyncDeviceCollections();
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

        var segmentList = new List<MiniRingSegment>(6);
        if (!IsSlimInstallProfile)
        {
            segmentList.Add(new("agent", "Agent", Agents.Security.BlackboxModeIsOff ? "OFF" : IsAgentGuardBlock ? "BLOCK" : "AUDIT", agentTone, IsAgentGuardBlock));
        }

        segmentList.Add(new("guard", "Guard", ThreatShield is null ? "OFF" : (ThreatShield.IsBlockMode ? "BLOCK" : "AUDIT"), guardTone, ThreatShield?.IsBlockMode == true));
        segmentList.Add(new("neural", "Neural", IsNeuralOn ? "ON" : "OFF", neuralTone, IsNeuralOn));
        if (!IsAiOnlyInstallProfile)
        {
            segmentList.Add(new("firewall", "Firewall", FirewallModeShort, firewallTone, Firewall.ShieldEnabled));
            segmentList.Add(new("privacy", "Privacy", PrivacyModeShort, privacyTone, PrivacyShield.Enabled));
        }

        segmentList.Add(new("device", "Device", DeviceModeShort, deviceTone, IsDeviceShieldOn));

        var segments = segmentList.ToArray();

        _defenseRingSegments = segments;
        ActiveShieldsCount = segments.Count(s => s.IsActive);
        TotalShieldsCount = Math.Max(1, segments.Length);

        var networkBlocked = IsAiOnlyInstallProfile
            ? 0
            : Math.Max(
                BlockedNetwork.Count,
                Firewall.Rules.Count(r => r.IsBlock) + Firewall.Decisions.Count(d => d.IsBlock));
        var agentBlocked = Math.Max(Agents.BlockSummary.Blocked, BlockedAgents.Count);
        var guardBlocked = ThreatShield?.BlockedHitCount ?? 0;
        var deviceBlocked = DeviceShield?.ClipboardBlockedCount ?? 0;
        var privacyBlocked = IsAiOnlyInstallProfile ? 0 : ParseMetricCount(PrivacyShield.BlockedCountText);

        TotalBlockedCount = networkBlocked + agentBlocked + guardBlocked + deviceBlocked + privacyBlocked;
        ActivityPulseRatio = Math.Clamp(ActiveShieldsCount / (double)Math.Max(1, TotalShieldsCount), 0.08, 1.0);

        OnPropertyChanged(nameof(DefenseRingSegments));
        OnPropertyChanged(nameof(ActiveShieldsCount));
        OnPropertyChanged(nameof(TotalShieldsCount));
        OnPropertyChanged(nameof(SelectedShieldTitle));
        OnPropertyChanged(nameof(ClearSelectedShieldButtonText));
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

    private (string ShieldId, string? AgentFilter, string? SubView) ResolveAllViewBlockedTarget()
    {
        var networkBlocked = IsAiOnlyInstallProfile
            ? 0
            : Math.Max(
                BlockedNetwork.Count,
                Firewall.Rules.Count(r => r.IsBlock) + Firewall.Decisions.Count(d => d.IsBlock));
        var agentBlocked = IsSlimInstallProfile ? 0 : Math.Max(Agents.BlockSummary.Blocked, BlockedAgents.Count);
        var guardBlocked = ThreatShield?.BlockedHitCount ?? 0;
        var neuralHigh = Neural?.HighConfCount ?? 0;
        var deviceBlocked = DeviceShield?.ClipboardBlockedCount ?? 0;
        var privacyBlocked = IsAiOnlyInstallProfile ? 0 : ParseMetricCount(PrivacyShield.BlockedCountText);

        if (!string.IsNullOrEmpty(_autoFocusedShieldId))
        {
            var focusedHasItems = _autoFocusedShieldId switch
            {
                "agent" => agentBlocked > 0,
                "guard" => guardBlocked > 0,
                "neural" => neuralHigh > 0,
                "firewall" => networkBlocked > 0 || Firewall.Pending.Count > 0,
                "device" => deviceBlocked > 0,
                "privacy" => privacyBlocked > 0,
                _ => false,
            };

            if (focusedHasItems)
            {
                return _autoFocusedShieldId switch
                {
                    "agent" => ("agent", "blocked", null),
                    "guard" => ("guard", null, "blocked"),
                    "neural" => ("neural", null, "high"),
                    "firewall" => ("firewall", null, networkBlocked > 0 ? "blocked" : "pending"),
                    "device" => ("device", null, "blocked"),
                    "privacy" => ("privacy", null, "blocked"),
                    _ => IsSlimInstallProfile ? ("firewall", null, "blocked") : ("agent", "blocked", null),
                };
            }
        }

        if (agentBlocked > 0)
        {
            return ("agent", "blocked", null);
        }

        if (guardBlocked > 0)
        {
            return ("guard", null, "blocked");
        }

        if (networkBlocked > 0)
        {
            return ("firewall", null, "blocked");
        }

        if (neuralHigh > 0)
        {
            return ("neural", null, "high");
        }

        if (deviceBlocked > 0)
        {
            return ("device", null, "blocked");
        }

        if (privacyBlocked > 0)
        {
            return ("privacy", null, "blocked");
        }

        return IsSlimInstallProfile
            ? ("firewall", null, "blocked")
            : ("agent", "blocked", null);
    }

    private void SyncSelectedShieldMetricsCore()
    {
        var (allBlockedShield, allBlockedAgentFilter, allBlockedSubView) = ResolveAllViewBlockedTarget();

        MiniMetricTile[] tiles = _selectedShieldId switch
        {
            "agent" =>
            [
                new("Mode", Agents.Security.BlackboxModeIsOff ? "OFF" : (IsAgentGuardBlock ? "BLOCK" : "AUDIT"), IsAgentGuardBlock ? "ok" : (Agents.Security.BlackboxModeIsOff ? "default" : "warn"), IsClickable: true, OpenRoute: "agent"),
                new("Active rules", Agents.ActiveRulesCountText, "default", IsClickable: true, OpenRoute: "agent"),
                new("Tool calls", Agents.ToolCallCount.ToString("N0", CultureInfo.InvariantCulture), "default", "agent", "all", IsClickable: true),
                new("Blocked", Agents.BlockSummary.Blocked.ToString("N0", CultureInfo.InvariantCulture), Agents.BlockSummary.Blocked > 0 ? "critical" : "default", "agent", "blocked", IsClickable: true),
                new("Flagged", Agents.FlaggedFindingCount.ToString("N0", CultureInfo.InvariantCulture), Agents.FlaggedFindingCount > 0 ? "warn" : "default", "agent", "flagged", IsClickable: true),
                new("Enforcement", Agents.Enforcement.LevelText, Agents.Enforcement.IsProtected ? "ok" : Agents.Enforcement.IsUnprotected ? "critical" : "warn", IsClickable: true, OpenRoute: "agent"),
            ],
            "guard" =>
            [
                new("Mode", ThreatShield is null ? "OFF" : (ThreatShield.IsBlockMode ? "BLOCK" : "AUDIT"), ThreatShield?.IsBlockMode == true ? "ok" : "warn", IsClickable: true, OpenRoute: "guard"),
                new("Indicators", ThreatShield?.SyncedIndicatorsText ?? "0", "default", IsClickable: true, OpenRoute: "guard"),
                new("Checked", (ThreatShield?.TotalCheckedCount ?? 0).ToString("N0", CultureInfo.InvariantCulture), "default", "guard", TargetSubView: "all", IsClickable: true),
                new("Blocked", (ThreatShield?.BlockedHitCount ?? 0).ToString("N0", CultureInfo.InvariantCulture), (ThreatShield?.BlockedHitCount ?? 0) > 0 ? "critical" : "default", "guard", TargetSubView: "blocked", IsClickable: true),
                new("Audited", (ThreatShield?.AuditedFlaggedCount ?? 0).ToString("N0", CultureInfo.InvariantCulture), (ThreatShield?.AuditedFlaggedCount ?? 0) > 0 ? "warn" : "default", "guard", TargetSubView: "flagged", IsClickable: true),
                new("Engine", ThreatShield?.IsConnected == true ? "Online" : "Offline", ThreatShield?.IsConnected == true ? "ok" : "warn", IsClickable: true, OpenRoute: "guard"),
            ],
            "neural" =>
            [
                new("AI Engine", IsNeuralOn ? "ON" : "OFF", IsNeuralOn ? "ok" : "warn", IsClickable: true, OpenRoute: "neural"),
                new("Status", Neural?.StatusBadge ?? "Offline", "accent", IsClickable: true, OpenRoute: "neural"),
                new("Checked", Neural?.EventsScoredText ?? "0", "default", "neural", TargetSubView: "all", IsClickable: true),
                new("Alerts", (Neural?.HighConfCount ?? 0).ToString("N0", CultureInfo.InvariantCulture), (Neural?.HighConfCount ?? 0) > 0 ? "critical" : "default", "neural", TargetSubView: "high", IsClickable: true),
                new("Neural p50", Neural?.LatencyP50Text ?? "—", "ok", "neural", TargetSubView: "all", IsClickable: true),
                new("Pipeline", IsNeuralOn ? "Behavioral" : "Paused", "default", IsClickable: true, OpenRoute: "neural"),
            ],
            "firewall" =>
            [
                new("Shield", FirewallModeShort, Firewall.ShieldEnabled ? "ok" : "warn", IsClickable: true, OpenRoute: "firewall"),
                new("Posture", ShieldLevelText, IsShieldToneOk ? "ok" : IsShieldToneFail ? "critical" : "warn", IsClickable: true, OpenRoute: "firewall"),
                new("Pending", Firewall.Pending.Count.ToString("N0", CultureInfo.InvariantCulture), Firewall.Pending.Count > 0 ? "warn" : "default", "firewall", TargetSubView: "pending", IsClickable: true),
                new("Active sockets", Overview.ConnectionsText, "default", "firewall", TargetSubView: "all", IsClickable: true),
                new("Processes", Overview.ProcessesText, "default", IsClickable: true, OpenRoute: "network"),
                new("Download", Overview.DownloadText, "accent", IsClickable: true, OpenRoute: "network"),
            ],
            "privacy" =>
            [
                new("DNS Shield", PrivacyModeShort, PrivacyShield.Enabled ? "ok" : "warn", IsClickable: true, OpenRoute: "privacy"),
                new("Active rules", PrivacyShield.RuleCountText, "default", IsClickable: true, OpenRoute: "privacy"),
                new("Queries", PrivacyShield.QueriesCountText, "default", "privacy", TargetSubView: "all", IsClickable: true),
                new("DNS blocked", PrivacyShield.BlockedCountText, ParseMetricCount(PrivacyShield.BlockedCountText) > 0 ? "critical" : "default", "privacy", TargetSubView: "blocked", IsClickable: true),
                new("State", PrivacyShield.IsBusy ? "Applying" : (PrivacyShield.Enabled ? "Filtering" : "Idle"), PrivacyShield.Enabled ? "ok" : "default", IsClickable: true, OpenRoute: "privacy"),
                new("Support", PrivacyShield.IsSupported ? "Ready" : "Unavailable", "default", IsClickable: true, OpenRoute: "privacy"),
            ],
            "device" =>
            [
                new("Clipboard", DeviceModeShort, IsDeviceShieldOn ? "ok" : "warn", "device", TargetSubView: "all", IsClickable: true),
                new("Intercepts", (DeviceShield?.ClipboardBlockedCount ?? 0).ToString("N0", CultureInfo.InvariantCulture), (DeviceShield?.ClipboardBlockedCount ?? 0) > 0 ? "critical" : "default", "device", TargetSubView: "blocked", IsClickable: true),
                new("OS posture", DeviceShield?.OsPostureScoreBadge ?? "—", "ok", "device", TargetSubView: "posture", IsClickable: true),
                new("Vault", DeviceShield?.VaultSummaryBadge ?? "—", "accent", "device", TargetSubView: "vault", IsClickable: true),
                new("Checks pass", DeviceShield is null ? "0" : $"{DeviceShield.OsPostureChecks.Count(c => c.IsPass)}/{DeviceShield.OsPostureChecks.Count}", "default", "device", TargetSubView: "posture", IsClickable: true),
                new("Warnings", DeviceShield is null ? "0" : DeviceShield.OsPostureChecks.Count(c => !c.IsPass).ToString("N0", CultureInfo.InvariantCulture), DeviceShield?.OsPostureChecks.Any(c => !c.IsPass) == true ? "warn" : "ok", "device", TargetSubView: "warnings", IsClickable: true),
            ],
            _ => IsSlimInstallProfile
                ? [
                    new("Blocked", TotalBlockedCount.ToString("N0", CultureInfo.InvariantCulture), TotalBlockedCount > 0 ? "critical" : "ok", allBlockedShield, allBlockedAgentFilter, allBlockedSubView, IsClickable: true),
                    new("Firewall", FirewallModeShort, Firewall.ShieldEnabled ? "ok" : "warn", "firewall", TargetSubView: "all", IsClickable: true),
                    new("Neural p50", Neural?.LatencyP50Text ?? "—", "ok", "neural", TargetSubView: "all", IsClickable: true),
                    new("DNS blocked", PrivacyShield.BlockedCountText, ParseMetricCount(PrivacyShield.BlockedCountText) > 0 ? "warn" : "default", "privacy", TargetSubView: "blocked", IsClickable: true),
                    new("Active sockets", Overview.ConnectionsText, "default", "firewall", TargetSubView: "all", IsClickable: true),
                    new("OS posture", DeviceShield?.OsPostureScoreBadge ?? "—", "ok", "device", TargetSubView: "posture", IsClickable: true),
                ]
                : [
                    new("Blocked", TotalBlockedCount.ToString("N0", CultureInfo.InvariantCulture), TotalBlockedCount > 0 ? "critical" : "ok", allBlockedShield, allBlockedAgentFilter, allBlockedSubView, IsClickable: true),
                    new("Agent calls", Agents.ToolCallCount.ToString("N0", CultureInfo.InvariantCulture), "default", "agent", "all", IsClickable: true),
                    new("Neural p50", Neural?.LatencyP50Text ?? "—", "ok", "neural", TargetSubView: "all", IsClickable: true),
                    new("DNS blocked", PrivacyShield.BlockedCountText, ParseMetricCount(PrivacyShield.BlockedCountText) > 0 ? "warn" : "default", "privacy", TargetSubView: "blocked", IsClickable: true),
                    new("Active sockets", Overview.ConnectionsText, "default", "firewall", TargetSubView: "all", IsClickable: true),
                    new("OS posture", DeviceShield?.OsPostureScoreBadge ?? "—", "ok", "device", TargetSubView: "posture", IsClickable: true),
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

        if (!IsAiOnlyInstallProfile && Firewall.Pending.Count > 0)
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

        if (!IsAiOnlyInstallProfile && Firewall.ProtectionKnown && !Firewall.ShieldEnabled)
        {
            items.Add(new MiniAttentionItem(
                "WARN",
                "OS Firewall Shield is OFF",
                "Outbound application Ask/Block enforcement is paused.",
                "firewall"));
        }

        if (!IsSlimInstallProfile && Agents.Enforcement.IsUnprotected)
        {
            items.Add(new MiniAttentionItem(
                "WARN",
                "AI Agent Guard needs attention",
                Agents.Enforcement.Summary,
                "agents"));
        }

        if (!IsAiOnlyInstallProfile && PrivacyShield.AiHarnessPrivacy.HasBinaryAdvisory)
        {
            items.Add(new MiniAttentionItem(
                "WARN",
                "AI Harness Binary Watch advisory",
                PrivacyShield.AiHarnessPrivacy.BinaryWatchSummaryText,
                "privacy"));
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
                "BLOCKED",
                SourceRule: rule));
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
                    "BLOCKED",
                    SourceDecision: decision));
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
