// SPDX-License-Identifier: GPL-3.0-or-later
using CommunityToolkit.Mvvm.Input;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Dedicated Plans &amp; Pricing page placed in the bottom sidebar utility rail directly beneath
/// About LockTier. Mirrors opendkg.org/locktier#pricing with zero-phone-home offline activation
/// details and direct links to purchase, compare plans, contact Enterprise sales, or activate a key.
/// </summary>
public sealed partial class PlansAndPricingPageViewModel : PageViewModel
{
    private readonly IUserInteraction _ui;
    private readonly Action? _openLicenseActivation;

    public PlansAndPricingPageViewModel(IUserInteraction ui, Action? openLicenseActivation = null)
        : base("Plans & Pricing", "Compare Free, Pro, Team, and Enterprise — zero-phone-home offline licensing", "\uE8C7")
    {
        _ui = ui ?? throw new ArgumentNullException(nameof(ui));
        _openLicenseActivation = openLicenseActivation;
    }

    [RelayCommand]
    private Task OpenBuyProTeamAsync() =>
        _ui.OpenExternalAsync("https://opendkg.org/locktier/enterprise", CancellationToken.None);

    [RelayCommand]
    private Task OpenWebsitePricingAsync() =>
        _ui.OpenExternalAsync("https://opendkg.org/locktier/enterprise.html#plans", CancellationToken.None);

    [RelayCommand]
    private Task OpenNeuralModelLicenseAsync() =>
        _ui.OpenExternalAsync("https://github.com/OpenDKG/LockTier/blob/main/docs/NEURAL_MODEL_LICENSE.md", CancellationToken.None);

    [RelayCommand]
    private Task ContactEnterpriseSalesAsync() =>
        _ui.OpenExternalAsync("mailto:corporate@m3vc.org?subject=LockTier%20Enterprise%20License%20Inquiry", CancellationToken.None);

    [RelayCommand]
    private void OpenLicenseActivation() =>
        _openLicenseActivation?.Invoke();
}
