// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Specialized;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using Avalonia.VisualTree;

namespace LockTier.UI.Avalonia.Views;

public partial class AgentDashboardView : UserControl
{
    private ScrollViewer? _activityScroll;
    private INotifyCollectionChanged? _activityCollection;
    private bool _attached;

    public AgentDashboardView()
    {
        InitializeComponent();
        SizeChanged += OnViewSizeChanged;
    }

    private void OnViewSizeChanged(object? sender, SizeChangedEventArgs e)
    {
        if (GuardControlCard is null || RelayControlCard is null)
        {
            return;
        }

        // Stack cards vertically below ~960px content width (window ~1100px with sidebar).
        var stack = e.NewSize.Width > 0 && e.NewSize.Width < 960;
        if (stack)
        {
            Grid.SetRow(GuardControlCard, 0);
            Grid.SetColumn(GuardControlCard, 0);
            Grid.SetColumnSpan(GuardControlCard, 3);
            Grid.SetRow(RelayControlCard, 1);
            Grid.SetColumn(RelayControlCard, 0);
            Grid.SetColumnSpan(RelayControlCard, 3);
            RelayControlCard.Margin = new Thickness(0, 12, 0, 0);
        }
        else
        {
            Grid.SetRow(GuardControlCard, 0);
            Grid.SetColumn(GuardControlCard, 0);
            Grid.SetColumnSpan(GuardControlCard, 1);
            Grid.SetRow(RelayControlCard, 0);
            Grid.SetColumn(RelayControlCard, 2);
            Grid.SetColumnSpan(RelayControlCard, 1);
            RelayControlCard.Margin = new Thickness(0);
        }
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _attached = true;

        if (PageScroll is not null)
        {
            PageScroll.Offset = default;
        }

        Dispatcher.UIThread.Post(() =>
        {
            if (!_attached)
            {
                return;
            }

            if (PageScroll is not null)
            {
                PageScroll.Offset = default;
            }

            _activityScroll = AgentActivityList?
                .GetVisualDescendants()
                .OfType<ScrollViewer>()
                .FirstOrDefault();
            if (_activityScroll is not null)
            {
                _activityScroll.Offset = default;
            }

            SubscribeActivity();
        }, DispatcherPriority.Loaded);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _attached = false;
        UnsubscribeActivity();
        _activityScroll = null;
        base.OnDetachedFromVisualTree(e);
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_attached)
        {
            SubscribeActivity();
        }
    }

    private void SubscribeActivity()
    {
        if (!_attached)
        {
            return;
        }

        var collection = (DataContext as AgentDashboardPageViewModel)?.AgentActivity?.Activity as INotifyCollectionChanged;
        if (ReferenceEquals(collection, _activityCollection))
        {
            return;
        }

        UnsubscribeActivity();
        _activityCollection = collection;

        if (_activityCollection is not null)
        {
            _activityCollection.CollectionChanged += OnActivityCollectionChanged;
        }
    }

    private void UnsubscribeActivity()
    {
        if (_activityCollection is not null)
        {
            _activityCollection.CollectionChanged -= OnActivityCollectionChanged;
            _activityCollection = null;
        }
    }

    private void OnActivityCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (_attached && _activityScroll is not null && _activityScroll.Offset.Y <= 8)
            {
                _activityScroll.Offset = default;
            }
        }, DispatcherPriority.Loaded);
    }
}
