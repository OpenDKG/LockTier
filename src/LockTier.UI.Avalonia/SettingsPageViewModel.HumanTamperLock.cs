// SPDX-License-Identifier: GPL-3.0-or-later
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Core;

namespace LockTier.UI.Avalonia;

public sealed partial class SettingsPageViewModel
{
    private readonly HumanTamperLockStore _humanTamperLock = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HumanTamperLockBadgeText))]
    [NotifyPropertyChangedFor(nameof(CanEnableHumanTamperLock))]
    private bool _isHumanTamperLockEnabled;

    [ObservableProperty]
    private string _humanTamperPinInput = string.Empty;

    [ObservableProperty]
    private string _humanTamperLockStatusText =
        "Requires your Tamper PIN or a 60-second one-time human override code before CLI/agent commands can disable LockTier.";

    [ObservableProperty]
    private string _activeHumanOverrideCodeText = string.Empty;

    public string HumanTamperLockBadgeText => IsHumanTamperLockEnabled ? "LOCKED (PIN ACTIVE)" : "OFF";

    public bool CanEnableHumanTamperLock => !IsHumanTamperLockEnabled;

    internal void RefreshHumanTamperLockState()
    {
        IsHumanTamperLockEnabled = _humanTamperLock.IsEnabled();
    }

    [RelayCommand]
    private void EnableHumanTamperLock()
    {
        var pin = (HumanTamperPinInput ?? string.Empty).Trim();
        if (pin.Length < 4)
        {
            HumanTamperLockStatusText = "Enter a Tamper PIN of at least 4 digits/characters to enable Human Tamper Lock.";
            return;
        }

        try
        {
            _humanTamperLock.EnableWithPin(pin);
            HumanTamperPinInput = string.Empty;
            ActiveHumanOverrideCodeText = string.Empty;
            RefreshHumanTamperLockState();
            HumanTamperLockStatusText = "Human Tamper Lock is ON. Only your PIN or a 60s single-use override code can authorize disabling guards.";
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            HumanTamperLockStatusText = $"Could not enable Human Tamper Lock: {ex.Message}";
        }
    }

    [RelayCommand]
    private void DisableHumanTamperLock()
    {
        var pin = (HumanTamperPinInput ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(pin))
        {
            HumanTamperLockStatusText = "Enter your current Tamper PIN to disable Human Tamper Lock.";
            return;
        }

        try
        {
            if (!_humanTamperLock.DisableWithPin(pin))
            {
                HumanTamperLockStatusText = "Incorrect Tamper PIN. Human Tamper Lock remains ON.";
                return;
            }

            HumanTamperPinInput = string.Empty;
            ActiveHumanOverrideCodeText = string.Empty;
            RefreshHumanTamperLockState();
            HumanTamperLockStatusText = "Human Tamper Lock disabled.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            HumanTamperLockStatusText = $"Could not disable Human Tamper Lock: {ex.Message}";
        }
    }

    [RelayCommand]
    private void IssueHumanOverrideCode()
    {
        if (!IsHumanTamperLockEnabled)
        {
            HumanTamperLockStatusText = "Enable Human Tamper Lock first before issuing an override code.";
            return;
        }

        try
        {
            var receipt = _humanTamperLock.IssueOverrideCode(HumanTamperLockStore.DefaultOverrideTtl);
            ActiveHumanOverrideCodeText =
                $"One-time override code: {receipt.Code} (expires in 60s at {receipt.ExpiresUtc.ToLocalTime():HH:mm:ss} — pass --human-code {receipt.Code})";
            HumanTamperLockStatusText =
                "Issued single-use 60s override code. Only its PBKDF2 hash is stored on disk; it expires automatically after one use or 60 seconds.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            HumanTamperLockStatusText = $"Could not issue override code: {ex.Message}";
        }
    }
}
