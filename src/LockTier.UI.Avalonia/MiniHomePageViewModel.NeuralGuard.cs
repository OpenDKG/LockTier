// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Specialized;
using System.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace LockTier.UI.Avalonia;

public sealed partial class MiniHomePageViewModel
{
    private Action? _openNeural;

    public LockTierNeuralDashboardPageViewModel? Neural { get; private set; }

    public bool HasNeural => Neural is not null;

    public bool IsNeuralOn => Neural?.IsNeuralOn ?? false;

    public string NeuralButtonText => IsNeuralOn ? "Neural: ON" : "Neural: OFF";

    internal void AttachNeural(LockTierNeuralDashboardPageViewModel neural, Action openNeural)
    {
        if (Neural is not null)
        {
            Neural.PropertyChanged -= OnNeuralPropertyChanged;
            Neural.Findings.CollectionChanged -= OnNeuralFindingsCollectionChanged;
        }

        Neural = neural;
        _openNeural = openNeural;
        Neural.PropertyChanged += OnNeuralPropertyChanged;
        Neural.Findings.CollectionChanged += OnNeuralFindingsCollectionChanged;
        OnPropertyChanged(nameof(Neural));
        OnPropertyChanged(nameof(HasNeural));
        OnPropertyChanged(nameof(IsNeuralOn));
        OnPropertyChanged(nameof(NeuralButtonText));
        OnPropertyChanged(nameof(NeuralModeShort));
        SyncFilteredNeuralFindings();
        SyncAttentionItems();
        SyncRadialCockpitState();
    }

    private void OnNeuralFindingsCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!_isActive)
        {
            return;
        }

        if (e.Action == NotifyCollectionChangedAction.Add && e.NewItems is not null)
        {
            foreach (var item in e.NewItems)
            {
                if (item is NeuralFindingRow finding && (finding.HighConfidence || finding.WasBlocked))
                {
                    var label = string.IsNullOrWhiteSpace(finding.Family) ? finding.AppFamily : finding.Family;
                    TryAutoFocusNewFinding("neural", $"New Neural high-risk alert: {label}", "high");
                    break;
                }
            }
        }

        SyncFilteredNeuralFindings();
        SyncAttentionItems();
        SyncRadialCockpitState();
    }

    private void OnNeuralPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (!_isActive)
        {
            return;
        }

        switch (e.PropertyName)
        {
            case null or "":
            case nameof(LockTierNeuralDashboardPageViewModel.IsNeuralOn):
            case nameof(LockTierNeuralDashboardPageViewModel.NeuralEnabled):
            case nameof(LockTierNeuralDashboardPageViewModel.StatusBadge):
            case nameof(LockTierNeuralDashboardPageViewModel.EventsScoredText):
            case nameof(LockTierNeuralDashboardPageViewModel.HighConfCount):
            case nameof(LockTierNeuralDashboardPageViewModel.LatencyP50Text):
            case nameof(LockTierNeuralDashboardPageViewModel.HasFindings):
            case nameof(LockTierNeuralDashboardPageViewModel.HasRecentScoredEvents):
                break;
            default:
                return;
        }

        OnPropertyChanged(nameof(IsNeuralOn));
        OnPropertyChanged(nameof(NeuralButtonText));
        OnPropertyChanged(nameof(NeuralModeShort));
        SyncAttentionItems();
        SyncRadialCockpitState();
    }

    [RelayCommand]
    private void ToggleNeural() => Neural?.ToggleNeuralCommand.Execute(null);

    [RelayCommand]
    private void OpenNeural() => _openNeural?.Invoke();
}
