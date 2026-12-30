// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Presentation;
using CommunityToolkit.Mvvm.Input;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Live DNS filtering overview and monitoring dashboard. Reuses the single-owner
/// <see cref="PrivacyShieldPageViewModel"/> so resolver polling, blocked history,
/// adapter checks and allow/block mutations stay consistent with Privacy Shield settings.
/// </summary>
public sealed partial class PrivacyOverviewPageViewModel : PageViewModel, IActivatablePage
{
    private readonly Action? _openSettings;
    private readonly Action? _openAgents;
    private readonly Func<string?>? _gatewayBaseUrlProvider;

    public PrivacyOverviewPageViewModel(
        PrivacyShieldPageViewModel privacyShield,
        Action? openSettings = null,
        TraderShieldSectionViewModel? traderShield = null,
        Action? openAgents = null,
        Func<string?>? gatewayBaseUrlProvider = null)
        : base("Privacy Dashboard", "Live DNS filtering metrics, blocked activity and resolver health", "\uE72E")
    {
        PrivacyShield = privacyShield ?? throw new ArgumentNullException(nameof(privacyShield));
        TraderShield = traderShield ?? new TraderShieldSectionViewModel();
        _openSettings = openSettings;
        _openAgents = openAgents;
        _gatewayBaseUrlProvider = gatewayBaseUrlProvider;
    }

    public PrivacyShieldPageViewModel PrivacyShield { get; }

    public AiHarnessPrivacySectionViewModel AiHarnessPrivacy => PrivacyShield.AiHarnessPrivacy;

    public TraderShieldSectionViewModel TraderShield { get; }

    public void Activate()
    {
        PrivacyShield.Activate();
        _ = AiHarnessPrivacy.RefreshGatewayPrivacyCountersAsync(_gatewayBaseUrlProvider?.Invoke());
    }

    public void Deactivate() => PrivacyShield.Deactivate();

    [RelayCommand]
    private void OpenSettings() => _openSettings?.Invoke();

    [RelayCommand]
    private void OpenAgents() => _openAgents?.Invoke();
}
