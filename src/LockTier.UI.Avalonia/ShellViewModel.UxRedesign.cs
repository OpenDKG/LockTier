// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

public sealed partial class ShellViewModel
{
    public sealed partial class DomainSubTabItem : ObservableObject
    {
        public DomainSubTabItem(string label, PageViewModel targetPage, Action? onSelect = null)
        {
            Label = label;
            TargetPage = targetPage;
            OnSelect = onSelect;
        }

        public string Label { get; }

        public PageViewModel TargetPage { get; }

        public Action? OnSelect { get; }

        [ObservableProperty]
        private bool _isActive;
    }

    public sealed record QuickJumpItem(
        string Domain,
        string Label,
        string Subtitle,
        PageViewModel TargetPage,
        Action? OnSelect = null)
    {
        public string DisplayText => string.IsNullOrEmpty(Domain) ? Label : $"{Domain} · {Label}";
    }

    public ObservableCollection<DomainSubTabItem> ActiveDomainSubTabs { get; } = [];

    public bool HasActiveDomainSubTabs => IsAdvancedMode && ActiveDomainSubTabs.Count > 1;

    private DomainSubTabItem? _explicitActiveSubTab;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSidebarExpanded))]
    [NotifyPropertyChangedFor(nameof(SidebarCollapseChevron))]
    [NotifyPropertyChangedFor(nameof(SidebarCollapseTooltip))]
    private bool _isSidebarCollapsed = true;

    public bool IsSidebarExpanded => !IsSidebarCollapsed;

    public string SidebarCollapseChevron => IsSidebarCollapsed ? "›" : "‹";

    public string SidebarCollapseTooltip => IsSidebarCollapsed
        ? "Expand sidebar (224 px)"
        : "Collapse sidebar to icons (56 px)";

    [RelayCommand]
    private void ToggleSidebarCollapsed()
    {
        if (IsCompactShellMode)
        {
            return;
        }

        IsSidebarCollapsed = !IsSidebarCollapsed;
    }

    public bool IsSettingsPageSelected => ReferenceEquals(SelectedPage, Settings);

    public bool IsSupportPageSelected => ReferenceEquals(SelectedPage, Support);

    public bool IsAboutPageSelected => ReferenceEquals(SelectedPage, AboutLockTier);

    public bool IsPlansPricingPageSelected => ReferenceEquals(SelectedPage, PlansAndPricing);

    [RelayCommand]
    private void OpenSettingsPage()
    {
        _explicitActiveSubTab = null;
        SelectedPage = Settings;
    }

    [RelayCommand]
    private void OpenSupportPage()
    {
        _explicitActiveSubTab = null;
        SelectedPage = Support;
    }

    [RelayCommand]
    private void OpenAboutPage()
    {
        _explicitActiveSubTab = null;
        SelectedPage = AboutLockTier;
    }

    [RelayCommand]
    private void OpenPlansPricingPage()
    {
        _explicitActiveSubTab = null;
        SelectedPage = PlansAndPricing;
    }

    public bool IsCompactScale => string.Equals(SelectedUiScale, "Compact", StringComparison.OrdinalIgnoreCase);

    public bool IsComfortableScale => string.Equals(SelectedUiScale, "Comfortable", StringComparison.OrdinalIgnoreCase);

    public bool IsLargeScale => string.Equals(SelectedUiScale, "Large", StringComparison.OrdinalIgnoreCase);

    [RelayCommand]
    private void ApplyUiScale(string? label)
    {
        if (!string.IsNullOrWhiteSpace(label))
        {
            SelectedUiScale = label;
        }
    }

    [RelayCommand]
    private void SelectDomainSubTab(DomainSubTabItem? tab)
    {
        if (tab is null)
        {
            return;
        }

        _explicitActiveSubTab = tab;
        if (!ReferenceEquals(SelectedPage, tab.TargetPage))
        {
            SelectedPage = tab.TargetPage;
        }
        else
        {
            foreach (var item in ActiveDomainSubTabs)
            {
                item.IsActive = ReferenceEquals(item, tab);
            }
        }

        tab.OnSelect?.Invoke();
    }

    private readonly List<QuickJumpItem> _allQuickJumpItems = [];

    public ObservableCollection<QuickJumpItem> FilteredQuickJumpItems { get; } = [];

    [ObservableProperty]
    private QuickJumpItem? _selectedQuickJumpItem;

    [ObservableProperty]
    private string _quickJumpQuery = string.Empty;

    partial void OnQuickJumpQueryChanged(string value) => FilterQuickJumpItems();

    [RelayCommand]
    private void ExecuteQuickJump(QuickJumpItem? item)
    {
        var target = item ?? FilteredQuickJumpItems.FirstOrDefault();
        if (target is null)
        {
            return;
        }

        if (!IsAdvancedMode)
        {
            _uiMode.Apply(UiMode.Advanced);
        }

        _explicitActiveSubTab = null;
        SelectedPage = target.TargetPage;
        target.OnSelect?.Invoke();
        QuickJumpQuery = string.Empty;
    }

    private void RebuildQuickJumpCatalog()
    {
        _allQuickJumpItems.Clear();

        if (!IsSlimInstallProfile)
        {
            _allQuickJumpItems.Add(new QuickJumpItem("AI Agents", "Dashboard", "Guard decisions, agent activity and inspector", AgentDashboard));
            _allQuickJumpItems.Add(new QuickJumpItem("AI Agents", "Agent Protection (12)", "Native hooks for all 12 AI coding harnesses", Agents));
            _allQuickJumpItems.Add(new QuickJumpItem("AI Agents", "Agent Health", "Protected workspaces, hook status & relays", AgentHealth));
            _allQuickJumpItems.Add(new QuickJumpItem("AI Agents", "AI Analyst", "Evidence-based local security investigation", AiAnalyst));
            _allQuickJumpItems.Add(new QuickJumpItem("AI Privacy", "Telemetry DNS & Harness Opt-Out", "Block AI telemetry DNS, reversible 15-tool opt-out, canary audit & binary watch", AiPrivacy));
            _allQuickJumpItems.Add(new QuickJumpItem("Vault & Gateway", "Connect AI Tool Wizard & Secret Vault", "1-click .env Vault migration, lt_vault_* keys, AI Gateway, Kill Switch & Payment Guard", VaultGateway));
        }

        _allQuickJumpItems.Add(new QuickJumpItem("Threat Guard", "Dashboard", "Threat shield, verified sync, scans & quarantine", ThreatShield));
        _allQuickJumpItems.Add(new QuickJumpItem("Threat Guard", "Safe Quarantine Vault", "Isolate, restore, or delete quarantined files", ThreatShield));
        _allQuickJumpItems.Add(new QuickJumpItem("Threat Guard", "Threat Graph", "Interactive Threat Observatory graph", ThreatShield, () => ThreatShield.OpenThreatGraphCommand.Execute(null)));
        _allQuickJumpItems.Add(new QuickJumpItem("Deep Scanner", "Deep File & Process Scanner", "Zero-key local YARA-X, EMBER2024, NSRL, OS AV & OSV.dev scanner", DeepScanner));
        _allQuickJumpItems.Add(new QuickJumpItem("Threat Guard", "Self-Verification (locktier verify)", "Offline purple-team verification of all 13 layers", Security));

        _allQuickJumpItems.Add(new QuickJumpItem("Neural AI", "Detections", "Layer 13 local ONNX behavioral detections", LockTierNeural, () => LockTierNeural.ShowDetectionsTabCommand.Execute(null)));
        _allQuickJumpItems.Add(new QuickJumpItem("Neural AI", "Scored Events", "Live behavioral events scored by locktier-neurald", LockTierNeural, () => LockTierNeural.ShowScoredEventsTabCommand.Execute(null)));
        _allQuickJumpItems.Add(new QuickJumpItem("Neural AI", "Tracked Entities", "Processes & agents with active GRU state", LockTierNeural, () => LockTierNeural.ShowTrackedEntitiesTabCommand.Execute(null)));

        _allQuickJumpItems.Add(new QuickJumpItem("Device Shield", "Dashboard", "Clipboard detections, Secret Vault and OS posture", DeviceDashboard));
        _allQuickJumpItems.Add(new QuickJumpItem("Device Shield", "Configuration", "Clipboard Shield, Vault, Persistence & OS Hardening", DeviceShield));

        _allQuickJumpItems.Add(new QuickJumpItem("Privacy DNS", "Dashboard", "Live DNS filtering metrics and blocked queries", PrivacyOverview));
        _allQuickJumpItems.Add(new QuickJumpItem("Privacy DNS", "AI Harness Privacy", "Zero-MITM AI telemetry DNS, reversible opt-out flags & canary audit", PrivacyOverview));
        _allQuickJumpItems.Add(new QuickJumpItem("Privacy DNS", "Configuration & Blocklists", "DNS blocklist profiles, DoH and custom rules", PrivacyShield));

        _allQuickJumpItems.Add(new QuickJumpItem("Network", "Dashboard", "Throughput, live connections and apps", Overview));
        _allQuickJumpItems.Add(new QuickJumpItem("Network", "Network Control", "LockTier-owned firewall rules and pending apps", Firewall));
        _allQuickJumpItems.Add(new QuickJumpItem("Network", "Connections", "Live host TCP/UDP sockets", Connections));
        _allQuickJumpItems.Add(new QuickJumpItem("Network", "Applications", "Observed executables and socket counts", Apps));
        _allQuickJumpItems.Add(new QuickJumpItem("Network", "Network Events", "Unified timeline of firewall and socket events", Events));

        _allQuickJumpItems.Add(new QuickJumpItem("Integrations", "Integrations", "Optional modules, API keys and relay health", Security));

        if (!IsSlimInstallProfile)
        {
            _allQuickJumpItems.Add(new QuickJumpItem("Enterprise", "Overview", "Offline ECDSA license activation & fleet status", Enterprise));
            _allQuickJumpItems.Add(new QuickJumpItem("Enterprise", "Compliance", "2-Way PII DLP, industry packs and evidence export", EnterpriseCompliance));
            _allQuickJumpItems.Add(new QuickJumpItem("Enterprise", "Deployment Kit", "MDM policy generator (Intune/Jamf/GPO)", EnterpriseGuide));
            _allQuickJumpItems.Add(new QuickJumpItem("Enterprise", "Enterprise Guide", "Team walkthrough: licensing, SIEM and rollout", EnterpriseHowTo));
        }

        _allQuickJumpItems.Add(new QuickJumpItem("General", "Settings", "Appearance, updates, install profile and license", Settings));
        _allQuickJumpItems.Add(new QuickJumpItem("General", "Community Guide", "Visual walkthrough of LockTier's 13 free layers", Support));
        _allQuickJumpItems.Add(new QuickJumpItem("General", "About LockTier", "Core architecture and version details", AboutLockTier));
        _allQuickJumpItems.Add(new QuickJumpItem("General", "Plans & Pricing", "Compare Free, Pro, Team and Enterprise plans", PlansAndPricing));

        FilterQuickJumpItems();
    }

    private void FilterQuickJumpItems()
    {
        var query = QuickJumpQuery?.Trim() ?? string.Empty;
        FilteredQuickJumpItems.Clear();

        foreach (var item in _allQuickJumpItems)
        {
            if (string.IsNullOrEmpty(query) ||
                item.Domain.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                item.Label.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                item.Subtitle.Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                FilteredQuickJumpItems.Add(item);
            }
        }

        SelectedQuickJumpItem = FilteredQuickJumpItems.Count > 0 ? FilteredQuickJumpItems[0] : null;
    }

    internal PageViewModel? ResolveDomainRootPage(PageViewModel? page)
    {
        if (page is null)
        {
            return null;
        }

        if (NavigationPages.Contains(page))
        {
            return page;
        }

        if (!IsAdvancedMode)
        {
            return null;
        }

        if (ReferenceEquals(page, Agents) || ReferenceEquals(page, AgentHealth) ||
            ReferenceEquals(page, AiAnalyst) || ReferenceEquals(page, AgentStats))
        {
            return NavigationPages.Contains(AgentDashboard) ? AgentDashboard : null;
        }

        if (ReferenceEquals(page, DeviceShield))
        {
            return NavigationPages.Contains(DeviceDashboard) ? DeviceDashboard : null;
        }

        if (ReferenceEquals(page, PrivacyShield))
        {
            return NavigationPages.Contains(PrivacyOverview) ? PrivacyOverview : null;
        }

        if (ReferenceEquals(page, Firewall) || ReferenceEquals(page, Connections) ||
            ReferenceEquals(page, Apps) || ReferenceEquals(page, Events))
        {
            return NavigationPages.Contains(Overview) ? Overview : null;
        }

        if (ReferenceEquals(page, EnterpriseCompliance) || ReferenceEquals(page, EnterpriseGuide) ||
            ReferenceEquals(page, EnterpriseHowTo))
        {
            return NavigationPages.Contains(Enterprise) ? Enterprise : null;
        }

        return null;
    }

    private void SyncActiveDomainSubTabs(PageViewModel? page)
    {
        ActiveDomainSubTabs.Clear();

        if (!IsAdvancedMode || page is null)
        {
            _explicitActiveSubTab = null;
            OnPropertyChanged(nameof(HasActiveDomainSubTabs));
            return;
        }

        var root = ResolveDomainRootPage(page);
        if (root is null)
        {
            _explicitActiveSubTab = null;
            OnPropertyChanged(nameof(HasActiveDomainSubTabs));
            return;
        }

        if (ReferenceEquals(root, AgentDashboard))
        {
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Dashboard", AgentDashboard));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Agent Protection (12)", Agents));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Agent Health", AgentHealth));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("AI Analyst", AiAnalyst));
        }
        else if (ReferenceEquals(root, ThreatShield))
        {
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Dashboard", ThreatShield));
        }
        else if (ReferenceEquals(root, LockTierNeural))
        {
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Detections", LockTierNeural, () => LockTierNeural.ShowDetectionsTabCommand.Execute(null)));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Scored Events", LockTierNeural, () => LockTierNeural.ShowScoredEventsTabCommand.Execute(null)));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Tracked Entities", LockTierNeural, () => LockTierNeural.ShowTrackedEntitiesTabCommand.Execute(null)));
        }
        else if (ReferenceEquals(root, DeviceDashboard))
        {
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Dashboard", DeviceDashboard));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Configuration", DeviceShield));
        }
        else if (ReferenceEquals(root, PrivacyOverview))
        {
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Dashboard", PrivacyOverview));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Configuration & Blocklists", PrivacyShield));
        }
        else if (ReferenceEquals(root, Overview))
        {
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Dashboard", Overview));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Network Control", Firewall));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Connections", Connections));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Apps", Apps));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Events", Events));
        }
        else if (ReferenceEquals(root, Enterprise))
        {
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Overview", Enterprise));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Compliance", EnterpriseCompliance));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Deployment Kit", EnterpriseGuide));
            ActiveDomainSubTabs.Add(new DomainSubTabItem("Enterprise Guide", EnterpriseHowTo));
        }

        // Highlight the matching sub-tab (prefer explicit selection when multiple sub-tabs share a target page).
        var matched = false;
        if (_explicitActiveSubTab is not null && ReferenceEquals(_explicitActiveSubTab.TargetPage, page))
        {
            foreach (var item in ActiveDomainSubTabs)
            {
                if (string.Equals(item.Label, _explicitActiveSubTab.Label, StringComparison.Ordinal))
                {
                    item.IsActive = true;
                    matched = true;
                    break;
                }
            }
        }

        if (!matched)
        {
            _explicitActiveSubTab = null;
            if (ReferenceEquals(root, LockTierNeural))
            {
                SyncNeuralSubTabSelection();
            }
            else
            {
                foreach (var item in ActiveDomainSubTabs)
                {
                    if (ReferenceEquals(item.TargetPage, page))
                    {
                        item.IsActive = true;
                        break;
                    }
                }
            }
        }

        OnPropertyChanged(nameof(HasActiveDomainSubTabs));
    }

    private void OnNeuralPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName is null or nameof(LockTierNeuralDashboardPageViewModel.ActiveActivityTab) &&
            ReferenceEquals(SelectedPage, LockTierNeural))
        {
            SyncNeuralSubTabSelection();
        }
    }

    private void SyncNeuralSubTabSelection()
    {
        var activeLabel = LockTierNeural.ActiveActivityTab switch
        {
            "ScoredEvents" => "Scored Events",
            "TrackedEntities" => "Tracked Entities",
            _ => "Detections",
        };

        foreach (var item in ActiveDomainSubTabs)
        {
            item.IsActive = string.Equals(item.Label, activeLabel, StringComparison.Ordinal);
        }
    }
}
