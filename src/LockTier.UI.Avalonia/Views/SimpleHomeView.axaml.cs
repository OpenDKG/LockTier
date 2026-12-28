// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace LockTier.UI.Avalonia.Views;

public partial class SimpleHomeView : UserControl
{
    public SimpleHomeView()
    {
        InitializeComponent();
    }

    private void OnHeroTotalScanClicked(object? sender, RoutedEventArgs e)
    {
        if (TopLevel.GetTopLevel(this) is MainWindow window)
        {
            window.OpenTotalScanFromHome();
        }
    }
}
