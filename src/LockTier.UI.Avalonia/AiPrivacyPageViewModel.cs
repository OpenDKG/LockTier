// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts.Privacy;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Dedicated AI Privacy page uniting Layer 02 AI Telemetry DNS blocking, live blocked AI telemetry
/// domains, Layer 08 reversible harness opt-out flags (all supported AI tools), passive 15s canary
/// audit, and Layer 04/09 passive binary supply-chain watch.
/// </summary>
public sealed partial class AiPrivacyPageViewModel : PageViewModel, IActivatablePage, IDisposable
{
    private static readonly PrivacyShieldPolicy AiTelemetryPolicy = PrivacyShieldPolicy.Create(
        new PrivacyShieldSettings
        {
            Enabled = true,
            Profile = PrivacyShieldProfile.Balanced,
            Categories = PrivacyCategory.AiTelemetry,
        });

    private readonly Func<string?>? _gatewayBaseUrlProvider;
    private bool _disposed;

    public AiPrivacyPageViewModel(
        PrivacyShieldPageViewModel privacyShield,
        AgentsPageViewModel agents,
        Func<string?>? gatewayBaseUrlProvider = null)
        : base("AI Privacy", "Zero-MITM AI telemetry DNS blocking, harness opt-out flags, canary audit & binary watch", "P")
    {
        ArgumentNullException.ThrowIfNull(privacyShield);
        ArgumentNullException.ThrowIfNull(agents);
        PrivacyShield = privacyShield;
        Agents = agents;
        _gatewayBaseUrlProvider = gatewayBaseUrlProvider;

        PrivacyShield.PropertyChanged += OnPrivacyShieldPropertyChanged;
        PrivacyShield.RecentBlockedGroups.CollectionChanged += OnRecentBlockedGroupsChanged;

        RefreshBlockedAiTelemetry();
    }

    public PrivacyShieldPageViewModel PrivacyShield { get; }

    public AgentsPageViewModel Agents { get; }

    public AiHarnessPrivacySectionViewModel AiHarnessPrivacy => PrivacyShield.AiHarnessPrivacy;

    public ObservableCollection<RecentBlockedGroup> BlockedAiTelemetryDomains { get; } = [];

    public int BlockedAiTelemetryCount => BlockedAiTelemetryDomains.Sum(static item => item.Count);

    public int BlockedAiTelemetryDomainCount => BlockedAiTelemetryDomains.Count;

    public bool HasBlockedAiTelemetry => BlockedAiTelemetryDomains.Count > 0;

    public bool HasNoBlockedAiTelemetry => BlockedAiTelemetryDomains.Count == 0;

    public string BlockedAiTelemetrySummary => BlockedAiTelemetryDomains.Count == 0
        ? "No AI telemetry DNS queries blocked in the live window yet."
        : $"{BlockedAiTelemetryCount} blocked query hit(s) across {BlockedAiTelemetryDomainCount} AI telemetry domain(s).";

    public bool IsAiTelemetryActive => PrivacyShield.IsProtectionOn && PrivacyShield.AiTelemetry;

    public string AiTelemetryStatusBadge => PrivacyShield.AiTelemetry
        ? (PrivacyShield.IsProtectionOn ? "BLOCKING ACTIVE" : "ARMED · DNS OFF")
        : "PAUSED";

    public string AiTelemetryStatusDetail => PrivacyShield.AiTelemetry
        ? (PrivacyShield.IsProtectionOn
            ? "DNS resolver is actively sinkholing curated 3P AI telemetry hosts while keeping all LLM inference & auth routes open."
            : "AI Telemetry category is enabled, but Privacy Shield DNS resolver is currently stopped. Enable Privacy Shield DNS to enforce.")
        : "AI Telemetry DNS category is currently off. Click 'Block All AI Telemetry' to enable.";

    [RelayCommand]
    private void ApplyAllDetectedHarnesses()
    {
        var applied = 0;
        foreach (var row in AiHarnessPrivacy.HygieneRows.ToList())
        {
            if (row.CanApply)
            {
                AiHarnessPrivacy.ApplyHarnessCommand.Execute(row);
                applied++;
            }
        }

        if (applied == 0)
        {
            AiHarnessPrivacy.RefreshHygiene();
        }
    }

    public void Activate()
    {
        PrivacyShield.Activate();
        AiHarnessPrivacy.RefreshHygiene();
        RefreshBlockedAiTelemetry();
        _ = AiHarnessPrivacy.RefreshGatewayPrivacyCountersAsync(_gatewayBaseUrlProvider?.Invoke());
    }

    public void Deactivate() => PrivacyShield.Deactivate();

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        PrivacyShield.PropertyChanged -= OnPrivacyShieldPropertyChanged;
        PrivacyShield.RecentBlockedGroups.CollectionChanged -= OnRecentBlockedGroupsChanged;
    }

    private void OnPrivacyShieldPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_disposed)
        {
            return;
        }

        if (e.PropertyName is null
            or nameof(PrivacyShieldPageViewModel.AiTelemetry)
            or nameof(PrivacyShieldPageViewModel.IsProtectionOn)
            or nameof(PrivacyShieldPageViewModel.Enabled)
            or nameof(PrivacyShieldPageViewModel.IsResolverActive))
        {
            OnPropertyChanged(nameof(IsAiTelemetryActive));
            OnPropertyChanged(nameof(AiTelemetryStatusBadge));
            OnPropertyChanged(nameof(AiTelemetryStatusDetail));
        }
    }

    private void OnRecentBlockedGroupsChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!_disposed)
        {
            RefreshBlockedAiTelemetry();
        }
    }

    private void RefreshBlockedAiTelemetry()
    {
        BlockedAiTelemetryDomains.Clear();
        foreach (var group in PrivacyShield.RecentBlockedGroups)
        {
            if (IsAiTelemetryGroup(group))
            {
                BlockedAiTelemetryDomains.Add(group);
            }
        }

        OnPropertyChanged(nameof(BlockedAiTelemetryCount));
        OnPropertyChanged(nameof(BlockedAiTelemetryDomainCount));
        OnPropertyChanged(nameof(HasBlockedAiTelemetry));
        OnPropertyChanged(nameof(HasNoBlockedAiTelemetry));
        OnPropertyChanged(nameof(BlockedAiTelemetrySummary));
    }

    private static bool IsAiTelemetryGroup(RecentBlockedGroup group)
    {
        if (group is null)
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(group.CategoryText) &&
            (group.CategoryText.Contains("AiTelemetry", StringComparison.OrdinalIgnoreCase) ||
             group.CategoryText.Contains("AI Telemetry", StringComparison.OrdinalIgnoreCase) ||
             group.CategoryText.Contains("ai-telemetry", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(group.Domain))
        {
            try
            {
                return AiTelemetryPolicy.Evaluate(group.Domain).Blocked;
            }
            catch
            {
                return false;
            }
        }

        return false;
    }
}
