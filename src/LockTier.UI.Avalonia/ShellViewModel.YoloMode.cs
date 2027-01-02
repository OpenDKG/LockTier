// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json.Nodes;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts;
using LockTier.Contracts.Threat;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

public sealed partial class ShellViewModel
{
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(YoloModeButtonText))]
    [NotifyPropertyChangedFor(nameof(YoloModeTooltip))]
    private bool _isYoloModeOn;

    [ObservableProperty]
    private bool _isTogglingYoloMode;

    public string YoloModeButtonText => IsYoloModeOn ? "MAX Shield: ON" : "MAX Shield: OFF";

    public string YoloModeTooltip => IsYoloModeOn
        ? "MAX Shield is ON — 100% shields, Neural Edge Judge, Auto-Sync, Strict ClickFix & Bloom Threat Sharing are active. Click to turn off opt-in extras."
        : "Enable MAX Shield (100% maximum protection + opt-in Neural Edge Judge, Auto-Sync & Bloom Threat Sharing — asks for your explicit consent first).";

    internal void SyncYoloModeFromCurrentState()
    {
        IsYoloModeOn =
            IsAllDefensesActive &&
            LockTierNeural.IsNeuralOn &&
            LockTierNeural.EdgeJudgeEnabled &&
            LockTierNeural.AutoBlockUntrustedHighConf &&
            LockTierNeural.SharingEnabled &&
            ThreatShield.IsBlockMode &&
            ThreatShield.ClipboardStrictRemotePipeBlock &&
            PrivacyShield.AiTelemetry &&
            ThreatSharingConsent.HasConsent();
    }

    [RelayCommand]
    private async Task ToggleYoloModeAsync()
    {
        if (IsTogglingYoloMode || _disposed)
        {
            return;
        }

        IsTogglingYoloMode = true;
        try
        {
            if (!IsYoloModeOn)
            {
                if (StrictOfflineGate.IsActive())
                {
                    _ = await _ui.ConfirmAsync(
                        "Strict Offline Mode Active",
                        "Strict Offline Mode (LOCKTIER_OFFLINE / MDM) is active. Disable Strict Offline Mode before enabling MAX Shield cloud sharing & Neural Edge Judge.",
                        "OK",
                        destructive: false,
                        CancellationToken.None).ConfigureAwait(true);
                    return;
                }

                const string consentText =
                    "MAX Shield turns ON 100% of LockTier's protections, automated defenses, and opt-in threat intelligence sharing in one click:\n\n" +
                    "• All Core Shields ON — Firewall Shield, Privacy Shield DNS, 24/7 Service Runtime Guards (Anti-Ransomware, WORM, Persistence, Downloads Watcher, ETW Recon), and AI Agent Protection (Block mode).\n" +
                    "• Neural AI Max Power — Local Neural Guard ON, Automatic Signed Model Sync ON, Hybrid Edge Neural Judge escalation ON, and Auto-Block Untrusted High-Confidence Threats ON.\n" +
                    "• Strict Clipboard & ClickFix Shield — Strict remote-pipe auto-block & auto-clear enabled.\n" +
                    "• Threat Sharing & Bloom Filter Sync — Community threat indicator sharing enabled (anonymized malicious indicators only; your private files, API keys, and prompts never leave this device).\n\n" +
                    "You can click 'MAX Shield: ON' at any time to turn off the opt-in sharing and aggressive extras while keeping your core shields running.";

                var agreed = await _ui.ConfirmAsync(
                    "Enable MAX Shield — 100% Protection & Sharing",
                    consentText,
                    "I Agree — Enable MAX Shield",
                    destructive: false,
                    CancellationToken.None).ConfigureAwait(true);

                if (!agreed || _disposed)
                {
                    return;
                }

                // 1. Ensure all core shields are ON
                if (!IsAllDefensesActive && ToggleMasterDefenseCommand.CanExecute(null))
                {
                    await ToggleMasterDefenseCommand.ExecuteAsync(null).ConfigureAwait(true);
                }

                if (_disposed)
                {
                    return;
                }

                // 2. Enable Neural AI Auto-Sync, Hybrid Edge Judge, Auto-Block Untrusted, and Anonymous Neural Sharing
                LockTierNeural.AutoSyncModel = true;
                LockTierNeural.EdgeJudgeEnabled = true;
                LockTierNeural.AutoBlockUntrustedHighConf = true;
                LockTierNeural.SharingEnabled = true;
                if (!LockTierNeural.IsNeuralOn && LockTierNeural.SetNeuralOnCommand.CanExecute(null))
                {
                    LockTierNeural.SetNeuralOnCommand.Execute(null);
                }

                // 3. Enable Strict Clipboard ClickFix blocking + Threat Shield Block mode + AI Telemetry DNS blocking
                ThreatShield.ClipboardStrictRemotePipeBlock = true;
                if (!ThreatShield.IsBlockMode && ThreatShield.SetBlockModeCommand.CanExecute(null))
                {
                    ThreatShield.SetBlockModeCommand.Execute(null);
                }

                if (!PrivacyShield.AiTelemetry)
                {
                    if (PrivacyShield.SetAiTelemetryOnCommand.CanExecute(null))
                    {
                        await PrivacyShield.SetAiTelemetryOnCommand.ExecuteAsync(null).ConfigureAwait(true);
                    }
                    else
                    {
                        PrivacyShield.AiTelemetry = true;
                        if (PrivacyShield.ApplyCommand.CanExecute(null))
                        {
                            await PrivacyShield.ApplyCommand.ExecuteAsync(null).ConfigureAwait(true);
                        }
                    }
                }

                // 4. Enable ALL Threat Sharing, Community Sharing, Verified Graph Auto-Sync & Bloom Relay sync
                Agents.IsAutoSyncEnabled = true;
                await Agents.ApplyYoloThreatSharingAsync(enable: true).ConfigureAwait(true);
                ThreatShield.RefreshCommunitySharingState();
                PrivacyShield.RefreshCommunitySharingState();

                // 5. Refresh Neural health & Bloom state in background
                if (LockTierNeural.RefreshHealthCommand.CanExecute(null))
                {
                    _ = LockTierNeural.RefreshHealthCommand.ExecuteAsync(null);
                }

                SyncYoloModeFromCurrentState();
            }
            else
            {
                var confirmOff = await _ui.ConfirmAsync(
                    "Turn MAX Shield Off?",
                    "This will disable the opt-in MAX Shield extras (Hybrid Edge Neural Judge, Auto-Block Untrusted High-Confidence, Strict ClickFix remote-pipe block, and Threat Sharing) while keeping your core shields active.",
                    "Turn MAX Shield Off",
                    destructive: false,
                    CancellationToken.None).ConfigureAwait(true);

                if (!confirmOff || _disposed)
                {
                    return;
                }

                // Return cleanly to default Full Install state: ALL opt-in sharing and aggressive extras OFF,
                // while keeping all core local shields running.
                LockTierNeural.EdgeJudgeEnabled = false;
                LockTierNeural.AutoBlockUntrustedHighConf = false;
                LockTierNeural.SharingEnabled = false;
                ThreatShield.ClipboardStrictRemotePipeBlock = false;
                Agents.IsAutoSyncEnabled = false;
                await Agents.ApplyYoloThreatSharingAsync(enable: false).ConfigureAwait(true);
                ThreatShield.RefreshCommunitySharingState();
                PrivacyShield.RefreshCommunitySharingState();

                IsYoloModeOn = false;
            }
        }
        finally
        {
            IsTogglingYoloMode = false;
        }
    }
}
