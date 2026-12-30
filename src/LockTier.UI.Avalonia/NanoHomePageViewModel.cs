// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Specialized;
using System.ComponentModel;
using System.Globalization;
using CommunityToolkit.Mvvm.Input;
using LockTier.Presentation;
using LockTier.UI.Avalonia.Controls;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Thin wrapper over <see cref="MiniHomePageViewModel"/> powering both <c>UiMode.Nano</c>
/// (compact desktop ring window) and the borderless system-tray Nano popover.
/// Owns zero polling timers — all live state comes directly from <see cref="Mini"/>.
/// </summary>
public sealed partial class NanoHomePageViewModel : PageViewModel, IActivatablePage, IDisposable
{
    private readonly Action _openFullApp;
    private readonly Action _switchToMini;
    private readonly Action _switchToSimple;
    private readonly Action _switchToAdvanced;
    private readonly Action? _prepareForInspect;
    private bool _disposed;
    private bool _isTogglingPauseAll;
    private bool _clipboardWasEnabledBeforePause;

    public NanoHomePageViewModel(
        MiniHomePageViewModel mini,
        Action openFullApp,
        Action switchToMini,
        Action switchToSimple,
        Action switchToAdvanced,
        Action? prepareForInspect = null)
        : base("Nano", "Compact radial defense ring", "N")
    {
        Mini = mini ?? throw new ArgumentNullException(nameof(mini));
        _openFullApp = openFullApp ?? throw new ArgumentNullException(nameof(openFullApp));
        _switchToMini = switchToMini ?? throw new ArgumentNullException(nameof(switchToMini));
        _switchToSimple = switchToSimple ?? throw new ArgumentNullException(nameof(switchToSimple));
        _switchToAdvanced = switchToAdvanced ?? throw new ArgumentNullException(nameof(switchToAdvanced));
        _prepareForInspect = prepareForInspect;

        Mini.PropertyChanged += OnMiniPropertyChanged;
        Mini.AttentionItems.CollectionChanged += OnAttentionItemsChanged;
    }

    public MiniHomePageViewModel Mini { get; }

    public IReadOnlyList<MiniRingSegment> DefenseRingSegments => Mini.DefenseRingSegments;

    public int ActiveShieldsCount => Mini.ActiveShieldsCount;

    public int TotalBlockedCount => Mini.TotalBlockedCount;

    public string TotalBlockedText => $"{TotalBlockedCount.ToString("N0", CultureInfo.InvariantCulture)} blocked";

    public double ActivityPulseRatio => Mini.ActivityPulseRatio;

    public string? SelectedShieldId
    {
        get => Mini.SelectedShieldId;
        set
        {
            if (string.Equals(Mini.SelectedShieldId, value, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            Mini.SelectedShieldId = value;
            RaiseSummaryProperties();
        }
    }

    public int IssueCount => Mini.AttentionItems.Count;

    public bool HasCriticalIssue
    {
        get
        {
            for (var i = 0; i < Mini.AttentionItems.Count; i++)
            {
                if (Mini.AttentionItems[i].IsCritical)
                {
                    return true;
                }
            }

            var segments = Mini.DefenseRingSegments;
            for (var i = 0; i < segments.Count; i++)
            {
                if (string.Equals(segments[i].Tone, "fail", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }
    }

    public int TotalShieldsCount => Math.Max(1, DefenseRingSegments.Count);

    public bool HasWarningIssue => !HasCriticalIssue && (IssueCount > 0 || (ActiveShieldsCount > 0 && ActiveShieldsCount < TotalShieldsCount));

    public bool IsHealthy => !HasCriticalIssue && IssueCount == 0 && ActiveShieldsCount >= TotalShieldsCount;

    /// <summary>
    /// Per-shield status dot for the bottom status pill in Nano mode: when a specific shield segment
    /// is selected, reflects that shield's own ON/degraded/OFF state (green = ON &amp; healthy,
    /// amber = problem/degraded/audit, red = OFF/failed); otherwise reflects global health.
    /// </summary>
    public bool PrimaryStatusIsCritical
    {
        get
        {
            var selected = GetSelectedSegment();
            if (selected is not null)
            {
                return !selected.IsActive ||
                       string.Equals(selected.Tone, "fail", StringComparison.OrdinalIgnoreCase);
            }

            return HasCriticalIssue || IsAllPaused;
        }
    }

    public bool PrimaryStatusIsWarning
    {
        get
        {
            var selected = GetSelectedSegment();
            if (selected is not null)
            {
                return selected.IsActive &&
                       string.Equals(selected.Tone, "warn", StringComparison.OrdinalIgnoreCase);
            }

            return !PrimaryStatusIsCritical && HasWarningIssue;
        }
    }

    public bool PrimaryStatusIsHealthy
    {
        get
        {
            var selected = GetSelectedSegment();
            if (selected is not null)
            {
                return selected.IsActive &&
                       !string.Equals(selected.Tone, "fail", StringComparison.OrdinalIgnoreCase) &&
                       !string.Equals(selected.Tone, "warn", StringComparison.OrdinalIgnoreCase);
            }

            return !PrimaryStatusIsCritical && !PrimaryStatusIsWarning && IsHealthy;
        }
    }

    public bool IsAllPaused => ActiveShieldsCount == 0;

    public string PauseAllButtonText => IsAllPaused ? "Resume all" : "Pause all";

    public bool IsTogglingPauseAll
    {
        get => _isTogglingPauseAll;
        private set
        {
            if (SetProperty(ref _isTogglingPauseAll, value))
            {
                OnPropertyChanged(nameof(CanTogglePauseAll));
            }
        }
    }

    public bool CanTogglePauseAll => !_isTogglingPauseAll;

    private MiniRingSegment? GetSelectedSegment()
    {
        var id = SelectedShieldId;
        if (string.IsNullOrWhiteSpace(id))
        {
            return null;
        }

        var segments = DefenseRingSegments;
        for (var i = 0; i < segments.Count; i++)
        {
            if (string.Equals(segments[i].Id, id, StringComparison.OrdinalIgnoreCase))
            {
                return segments[i];
            }
        }

        return null;
    }

    public string PrimaryStatusText
    {
        get
        {
            var selected = GetSelectedSegment();
            if (selected is not null)
            {
                return $"{selected.Label} · {selected.ModeText}";
            }

            if (IsAllPaused)
            {
                return "All shields paused";
            }

            if (Mini.AttentionItems.Count > 0)
            {
                return Mini.AttentionItems[0].Title;
            }

            if (ActiveShieldsCount < TotalShieldsCount)
            {
                return $"{ActiveShieldsCount}/{TotalShieldsCount} shields active";
            }

            return $"All {TotalShieldsCount} shields protected";
        }
    }

    public string PrimaryActionLabel
    {
        get
        {
            var selected = GetSelectedSegment();
            if (selected is not null)
            {
                return selected.IsActive ? "Inspect" : "Enable";
            }

            if (IsAllPaused)
            {
                return "Resume";
            }

            if (Mini.AttentionItems.Count > 0)
            {
                return "Inspect";
            }

            return "Open";
        }
    }

    [RelayCommand]
    private async Task PrimaryActionAsync()
    {
        var selected = GetSelectedSegment();
        if (selected is not null)
        {
            if (!selected.IsActive)
            {
                await EnableSelectedShieldAsync(selected.Id).ConfigureAwait(true);
                RaiseSummaryProperties();
                return;
            }

            _prepareForInspect?.Invoke();
            Mini.OpenSelectedShieldCommand.Execute(null);
            return;
        }

        if (IsAllPaused)
        {
            await TogglePauseAllAsync().ConfigureAwait(true);
            return;
        }

        if (Mini.AttentionItems.Count > 0)
        {
            var first = Mini.AttentionItems[0];
            _prepareForInspect?.Invoke();
            Mini.OpenAttentionItemCommand.Execute(first);
            return;
        }

        _openFullApp();
    }

    private async Task EnableSelectedShieldAsync(string shieldId)
    {
        switch (shieldId.ToLowerInvariant())
        {
            case "firewall":
                if (!Mini.IsAiOnlyInstallProfile && !Mini.Firewall.ShieldEnabled && Mini.ToggleShieldCommand.CanExecute(null))
                {
                    await Mini.ToggleShieldCommand.ExecuteAsync(null).ConfigureAwait(true);
                }
                break;

            case "privacy":
                if (!Mini.IsAiOnlyInstallProfile && !Mini.PrivacyShield.Enabled && Mini.TogglePrivacyCommand.CanExecute(null))
                {
                    await Mini.TogglePrivacyCommand.ExecuteAsync(null).ConfigureAwait(true);
                }
                break;

            case "agent":
                if (!Mini.IsAgentGuardBlock && Mini.ToggleAgentGuardModeCommand.CanExecute(null))
                {
                    Mini.ToggleAgentGuardModeCommand.Execute(null);
                }
                break;

            case "guard":
                if (Mini.ThreatShield is { IsBlockMode: false } && Mini.ToggleThreatShieldModeCommand.CanExecute(null))
                {
                    Mini.ToggleThreatShieldModeCommand.Execute(null);
                }
                break;

            case "neural":
                if (Mini.HasNeural && !Mini.IsNeuralOn && Mini.ToggleNeuralCommand.CanExecute(null))
                {
                    Mini.ToggleNeuralCommand.Execute(null);
                }
                break;

            case "device":
                if (Mini.HasDeviceShield && !Mini.IsDeviceShieldOn && Mini.ToggleDeviceShieldCommand.CanExecute(null))
                {
                    Mini.ToggleDeviceShieldCommand.Execute(null);
                }
                break;
        }
    }

    [RelayCommand]
    private async Task TogglePauseAllAsync()
    {
        if (IsTogglingPauseAll)
        {
            return;
        }

        IsTogglingPauseAll = true;
        try
        {
            var resume = IsAllPaused;
            if (resume)
            {
                if (!Mini.IsAiOnlyInstallProfile && !Mini.Firewall.ShieldEnabled && Mini.ToggleShieldCommand.CanExecute(null))
                {
                    await Mini.ToggleShieldCommand.ExecuteAsync(null).ConfigureAwait(true);
                }

                if (!Mini.IsAiOnlyInstallProfile && !Mini.PrivacyShield.Enabled && Mini.CanTogglePrivacy && Mini.TogglePrivacyCommand.CanExecute(null))
                {
                    await Mini.TogglePrivacyCommand.ExecuteAsync(null).ConfigureAwait(true);
                }

                if (Mini.ThreatShield is { IsBlockMode: false } && Mini.ToggleThreatShieldModeCommand.CanExecute(null))
                {
                    Mini.ToggleThreatShieldModeCommand.Execute(null);
                }

                if (!Mini.IsSlimInstallProfile && !Mini.IsAgentGuardBlock)
                {
                    if (Mini.Agents.Security.SetBlackboxModeCommand.CanExecute("block"))
                    {
                        await Mini.Agents.Security.SetBlackboxModeCommand.ExecuteAsync("block").ConfigureAwait(true);
                    }
                    else if (Mini.ToggleAgentGuardModeCommand.CanExecute(null))
                    {
                        Mini.ToggleAgentGuardModeCommand.Execute(null);
                    }
                }

                if (Mini.HasNeural && !Mini.IsNeuralOn && Mini.ToggleNeuralCommand.CanExecute(null))
                {
                    Mini.ToggleNeuralCommand.Execute(null);
                }

                if (Mini.HasDeviceShield && !Mini.IsDeviceShieldOn && Mini.ToggleDeviceShieldCommand.CanExecute(null))
                {
                    Mini.ToggleDeviceShieldCommand.Execute(null);
                }
                else if (_clipboardWasEnabledBeforePause && Mini.ThreatShield is { ClipboardShieldEnabled: false })
                {
                    Mini.ThreatShield.ClipboardShieldEnabled = true;
                }

                _clipboardWasEnabledBeforePause = false;
            }
            else
            {
                _clipboardWasEnabledBeforePause = Mini.ThreatShield?.ClipboardShieldEnabled == true;

                if (!Mini.IsAiOnlyInstallProfile && Mini.Firewall.ShieldEnabled && Mini.ToggleShieldCommand.CanExecute(null))
                {
                    await Mini.ToggleShieldCommand.ExecuteAsync(null).ConfigureAwait(true);
                    // If the user clicked Cancel on the confirmation dialog (or MDM locked the shield),
                    // abort Pause All immediately instead of shutting down the remaining shields into Partial Defense.
                    if (Mini.Firewall.ShieldEnabled)
                    {
                        Mini.SyncRadialCockpitState();
                        return;
                    }
                }

                if (!Mini.IsAiOnlyInstallProfile)
                {
                    if (Mini.PrivacyShield.Enabled && Mini.CanTogglePrivacy && Mini.TogglePrivacyCommand.CanExecute(null))
                    {
                        await Mini.TogglePrivacyCommand.ExecuteAsync(null).ConfigureAwait(true);
                        if (Mini.PrivacyShield.Enabled)
                        {
                            Mini.SyncRadialCockpitState();
                            return;
                        }
                    }
                    else if (Mini.PrivacyShield.IsProtectionOn && Mini.PrivacyShield.SetProtectionOffCommand.CanExecute(null))
                    {
                        await Mini.PrivacyShield.SetProtectionOffCommand.ExecuteAsync(null).ConfigureAwait(true);
                        if (Mini.PrivacyShield.IsProtectionOn)
                        {
                            Mini.SyncRadialCockpitState();
                            return;
                        }
                    }
                }

                if (Mini.ThreatShield is { IsBlockMode: true } && Mini.ToggleThreatShieldModeCommand.CanExecute(null))
                {
                    Mini.ToggleThreatShieldModeCommand.Execute(null);
                }

                if (!Mini.IsSlimInstallProfile && !Mini.Agents.Security.BlackboxModeIsOff)
                {
                    if (Mini.Agents.Security.SetBlackboxModeCommand.CanExecute("off"))
                    {
                        await Mini.Agents.Security.SetBlackboxModeCommand.ExecuteAsync("off").ConfigureAwait(true);
                    }
                    else if (Mini.IsAgentGuardBlock && Mini.ToggleAgentGuardModeCommand.CanExecute(null))
                    {
                        Mini.ToggleAgentGuardModeCommand.Execute(null);
                    }
                }

                if (Mini.HasNeural && Mini.IsNeuralOn && Mini.ToggleNeuralCommand.CanExecute(null))
                {
                    Mini.ToggleNeuralCommand.Execute(null);
                }

                if (Mini.HasDeviceShield && Mini.IsDeviceShieldOn && Mini.ToggleDeviceShieldCommand.CanExecute(null))
                {
                    Mini.ToggleDeviceShieldCommand.Execute(null);
                }

                if (Mini.ThreatShield is { ClipboardShieldEnabled: true })
                {
                    Mini.ThreatShield.ClipboardShieldEnabled = false;
                }
            }

            Mini.SyncRadialCockpitState();
        }
        finally
        {
            IsTogglingPauseAll = false;
            RaiseSummaryProperties();
        }
    }

    [RelayCommand]
    private void OpenFullApp() => _openFullApp();

    [RelayCommand]
    private void SwitchToMini() => _switchToMini();

    [RelayCommand]
    private void SwitchToSimple() => _switchToSimple();

    [RelayCommand]
    private void SwitchToAdvanced() => _switchToAdvanced();

    public void Activate() => Mini.Activate();

    public void Deactivate() => Mini.Deactivate();

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Mini.PropertyChanged -= OnMiniPropertyChanged;
        Mini.AttentionItems.CollectionChanged -= OnAttentionItemsChanged;
    }

    private void OnMiniPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_disposed)
        {
            return;
        }

        switch (e.PropertyName)
        {
            case null or "":
            case nameof(MiniHomePageViewModel.DefenseRingSegments):
            case nameof(MiniHomePageViewModel.ActiveShieldsCount):
            case nameof(MiniHomePageViewModel.TotalShieldsCount):
            case nameof(MiniHomePageViewModel.IsSlimInstallProfile):
            case nameof(MiniHomePageViewModel.TotalBlockedCount):
            case nameof(MiniHomePageViewModel.ActivityPulseRatio):
            case nameof(MiniHomePageViewModel.SelectedShieldId):
            case nameof(MiniHomePageViewModel.HasAttentionItems):
            case nameof(MiniHomePageViewModel.AttentionSummaryText):
                RaiseSummaryProperties();
                break;
        }
    }

    private void OnAttentionItemsChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!_disposed)
        {
            RaiseSummaryProperties();
        }
    }

    private void RaiseSummaryProperties()
    {
        OnPropertyChanged(nameof(DefenseRingSegments));
        OnPropertyChanged(nameof(ActiveShieldsCount));
        OnPropertyChanged(nameof(TotalShieldsCount));
        OnPropertyChanged(nameof(TotalBlockedCount));
        OnPropertyChanged(nameof(TotalBlockedText));
        OnPropertyChanged(nameof(ActivityPulseRatio));
        OnPropertyChanged(nameof(SelectedShieldId));
        OnPropertyChanged(nameof(IssueCount));
        OnPropertyChanged(nameof(HasCriticalIssue));
        OnPropertyChanged(nameof(HasWarningIssue));
        OnPropertyChanged(nameof(IsHealthy));
        OnPropertyChanged(nameof(PrimaryStatusIsCritical));
        OnPropertyChanged(nameof(PrimaryStatusIsWarning));
        OnPropertyChanged(nameof(PrimaryStatusIsHealthy));
        OnPropertyChanged(nameof(IsAllPaused));
        OnPropertyChanged(nameof(PauseAllButtonText));
        OnPropertyChanged(nameof(PrimaryStatusText));
        OnPropertyChanged(nameof(PrimaryActionLabel));
    }
}
