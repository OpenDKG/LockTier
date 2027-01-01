// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Dedicated Vault &amp; Gateway page uniting the 1-Click Connect AI Tool Wizard (.env Vault migration
/// &amp; rollback), the Zero-Knowledge Agent Secret Vault (<c>lt_vault_*</c>, 24h TTL sessions, host
/// &amp; HTTP method policies), the Local AI Security Gateway (127.0.0.1:8787), Global AI Kill Switch,
/// and Payment / x402 Guard controls.
/// </summary>
public sealed partial class VaultGatewayPageViewModel : PageViewModel, IActivatablePage, IDisposable
{
    private bool _disposed;

    public VaultGatewayPageViewModel(
        AgentsPageViewModel agents,
        DeviceShieldPageViewModel deviceShield,
        SettingsPageViewModel settings)
        : base("Vault & Gateway", "1-Click Connect AI Tool Wizard, Zero-Knowledge Secret Vault, Local AI Gateway & Payment Guard", "\uE83D")
    {
        ArgumentNullException.ThrowIfNull(agents);
        ArgumentNullException.ThrowIfNull(deviceShield);
        ArgumentNullException.ThrowIfNull(settings);

        Agents = agents;
        DeviceShield = deviceShield;
        Settings = settings;

        Settings.PropertyChanged += OnSettingsPropertyChanged;
    }

    public AgentsPageViewModel Agents { get; }

    public DeviceShieldPageViewModel DeviceShield { get; }

    public SettingsPageViewModel Settings { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(GlobalAiKillSwitchButtonText))]
    [NotifyPropertyChangedFor(nameof(GlobalAiKillSwitchBadgeText))]
    private bool _isGlobalAiKillSwitchActive;

    [ObservableProperty]
    private string _globalAiKillSwitchStatusText =
        "Ready — click Engage Kill Switch to immediately stop the Local AI Gateway, lock Agent Guard in BLOCK mode, and enforce Payment Guard.";

    public string GlobalAiKillSwitchButtonText => IsGlobalAiKillSwitchActive
        ? "Release AI Kill Switch"
        : "Engage Global AI Kill Switch";

    public string GlobalAiKillSwitchBadgeText => IsGlobalAiKillSwitchActive
        ? "FREEZE ACTIVE"
        : "STANDBY";

    public bool IsPaymentGuardEnabled => Settings.PaymentGuardEnabled;

    public bool IsPaymentGuardDisabled => !Settings.PaymentGuardEnabled;

    public string PaymentGuardBadgeText => Settings.PaymentGuardEnabled ? "ENFORCED" : "PAUSED";

    [RelayCommand]
    private void SetPaymentGuardOn()
    {
        Settings.PaymentGuardEnabled = true;
    }

    [RelayCommand]
    private void SetPaymentGuardOff()
    {
        Settings.PaymentGuardEnabled = false;
    }

    [RelayCommand]
    private async Task ToggleGlobalAiKillSwitchAsync()
    {
        if (!IsGlobalAiKillSwitchActive)
        {
            if (DeviceShield.IsGatewayRunning && DeviceShield.ToggleLocalGatewayCommand.CanExecute(null))
            {
                DeviceShield.ToggleLocalGatewayCommand.Execute(null);
            }

            if (!Agents.Security.BlackboxModeIsBlock && Agents.Security.SetBlackboxModeCommand.CanExecute("block"))
            {
                await Agents.Security.SetBlackboxModeCommand.ExecuteAsync("block").ConfigureAwait(true);
            }

            Settings.PaymentGuardEnabled = true;
            IsGlobalAiKillSwitchActive = true;
            GlobalAiKillSwitchStatusText =
                "EMERGENCY FREEZE ACTIVE — Local AI Gateway stopped, Agent Guard locked in BLOCK mode, and Payment / x402 Guard enforced.";
        }
        else
        {
            IsGlobalAiKillSwitchActive = false;
            GlobalAiKillSwitchStatusText =
                "Kill Switch released — Agent Guard remains in BLOCK mode; you may restart the Local AI Gateway whenever ready.";
        }
    }

    public void Activate() => Agents.Activate();

    public void Deactivate() => Agents.Deactivate();

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Settings.PropertyChanged -= OnSettingsPropertyChanged;
    }

    private void OnSettingsPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_disposed)
        {
            return;
        }

        if (e.PropertyName is null or nameof(SettingsPageViewModel.PaymentGuardEnabled))
        {
            OnPropertyChanged(nameof(IsPaymentGuardEnabled));
            OnPropertyChanged(nameof(IsPaymentGuardDisabled));
            OnPropertyChanged(nameof(PaymentGuardBadgeText));
        }
    }
}
