// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.VisualTree;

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

    private void OnShieldCardPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (e.Source is Visual visual && visual.FindAncestorOfType<Button>() is not null)
        {
            return;
        }

        if (sender is Border { Tag: string shieldId } && DataContext is SimpleHomePageViewModel vm)
        {
            vm.OpenShieldByIdCommand.Execute(shieldId);
        }
    }
}
