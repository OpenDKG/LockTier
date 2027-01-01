// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;

namespace LockTier.UI.Avalonia.Views;

public partial class VaultGatewayView : UserControl
{
    public VaultGatewayView()
    {
        InitializeComponent();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);

        if (PageScroll is null)
        {
            return;
        }

        PageScroll.Offset = default;
        Dispatcher.UIThread.Post(() =>
        {
            if (PageScroll is not null)
            {
                PageScroll.Offset = default;
            }
        }, DispatcherPriority.Loaded);
    }
}
