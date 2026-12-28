// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace LockTier.UI.Avalonia.Views;

public partial class ThreatShieldView : UserControl
{
    public ThreatShieldView()
    {
        InitializeComponent();
    }

    private void OnKpiFilterClicked(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string filter } && DataContext is ThreatShieldPageViewModel vm)
        {
            vm.SelectedActionFilter = filter;
        }
    }
}
