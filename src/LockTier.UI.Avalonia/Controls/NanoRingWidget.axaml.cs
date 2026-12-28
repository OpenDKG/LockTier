// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia;
using Avalonia.Controls;

namespace LockTier.UI.Avalonia.Controls;

/// <summary>
/// Shared radial defense ring + 1-line status/action bar used in both <c>NanoHomeView</c>
/// (Nano desktop window) and <c>TrayNanoFlyoutWindow</c> (borderless system-tray popover).
/// </summary>
public partial class NanoRingWidget : UserControl
{
    public static readonly StyledProperty<bool> IsCompactProperty =
        AvaloniaProperty.Register<NanoRingWidget, bool>(nameof(IsCompact), false);

    public NanoRingWidget()
    {
        InitializeComponent();
    }

    public bool IsCompact
    {
        get => GetValue(IsCompactProperty);
        set => SetValue(IsCompactProperty, value);
    }
}
