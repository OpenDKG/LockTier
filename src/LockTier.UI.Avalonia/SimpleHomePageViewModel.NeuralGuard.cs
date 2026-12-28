// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace LockTier.UI.Avalonia;

public sealed partial class SimpleHomePageViewModel
{
    private Action? _openNeural;

    public LockTierNeuralDashboardPageViewModel? Neural { get; private set; }

    public bool HasNeural => Neural is not null;

    internal void AttachNeural(LockTierNeuralDashboardPageViewModel neural, Action openNeural)
    {
        if (Neural is not null)
        {
            Neural.PropertyChanged -= OnNeuralPropertyChanged;
        }

        Neural = neural;
        _openNeural = openNeural;
        Neural.PropertyChanged += OnNeuralPropertyChanged;
        OnPropertyChanged(nameof(Neural));
        OnPropertyChanged(nameof(HasNeural));
        NotifyUxRedesignStateChanged();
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
            case nameof(LockTierNeuralDashboardPageViewModel.SimpleStatusBadge):
            case nameof(LockTierNeuralDashboardPageViewModel.StatusBadge):
                break;
            default:
                return;
        }

        OnPropertyChanged(nameof(Neural));
        NotifyUxRedesignStateChanged();
    }

    [RelayCommand]
    private void OpenNeural() => _openNeural?.Invoke();
}
