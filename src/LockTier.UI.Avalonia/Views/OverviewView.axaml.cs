// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace LockTier.UI.Avalonia.Views;

public partial class OverviewView : UserControl
{
    public OverviewView()
    {
        InitializeComponent();
    }

    private void OnKpiTabClicked(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string raw } &&
            int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var tabIndex) &&
            DataContext is OverviewPageViewModel vm)
        {
            vm.SelectedMonitoringTabIndex = tabIndex;
        }
    }
}
