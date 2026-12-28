// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia;
using Avalonia.Controls;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using LockTier.Contracts.Monitoring;
using LockTier.Presentation;
using LockTier.UI.Avalonia.Controls;
using LockTier.UI.Avalonia.Views;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class NanoModeAndTrayFlyoutTests
{
    private static readonly MiniRingSegment[] AllHealthySegments =
    [
        new("agent", "Agent", "BLOCK", "ok", true),
        new("guard", "Guard", "BLOCK", "ok", true),
        new("neural", "Neural", "ON", "ok", true),
        new("firewall", "Firewall", "ON", "ok", true),
        new("privacy", "Privacy", "ON", "ok", true),
        new("device", "Device", "ON", "ok", true),
    ];

    [Fact]
    public void ResolveCenterStatus_enforces_strict_priority_order()
    {
        // 1. PAUSED always wins when 0 shields are active, even if issues exist
        Assert.Equal(("PAUSED", "fail"), MiniDefenseRingControl.ResolveCenterStatus(0, 6, AllHealthySegments, 2, true));
        Assert.Equal(("PAUSED", "fail"), MiniDefenseRingControl.ResolveCenterStatus(0, 6, AllHealthySegments, 0, false));

        // 2. ISSUE / N ISSUES wins over PARTIAL and PROTECTED
        var withFailSeg = new MiniRingSegment[]
        {
            new("agent", "Agent", "ERR", "fail", true),
            new("guard", "Guard", "BLOCK", "ok", true),
            new("neural", "Neural", "ON", "ok", true),
            new("firewall", "Firewall", "ON", "ok", true),
            new("privacy", "Privacy", "ON", "ok", true),
            new("device", "Device", "ON", "ok", true),
        };
        Assert.Equal(("ISSUE", "fail"), MiniDefenseRingControl.ResolveCenterStatus(6, 6, withFailSeg, 0, false));
        Assert.Equal(("ISSUE", "fail"), MiniDefenseRingControl.ResolveCenterStatus(6, 6, AllHealthySegments, 1, true));
        Assert.Equal(("3 ISSUES", "fail"), MiniDefenseRingControl.ResolveCenterStatus(6, 6, AllHealthySegments, 3, true));
        Assert.Equal(("ISSUE", "warn"), MiniDefenseRingControl.ResolveCenterStatus(6, 6, AllHealthySegments, 1, false));
        Assert.Equal(("2 ISSUES", "warn"), MiniDefenseRingControl.ResolveCenterStatus(4, 6, AllHealthySegments, 2, false));

        // 3. PARTIAL when active < total and no issues
        Assert.Equal(("PARTIAL", "warn"), MiniDefenseRingControl.ResolveCenterStatus(4, 6, AllHealthySegments, 0, false));

        // 4. PROTECTED only when all active and zero issues
        Assert.Equal(("PROTECTED", "ok"), MiniDefenseRingControl.ResolveCenterStatus(6, 6, AllHealthySegments, 0, false));
    }

    [Fact]
    public void ComputeOuterRadius_prevents_label_overlap_at_compact_232x232_bounds()
    {
        var compactRadius = MiniDefenseRingControl.ComputeOuterRadius(232, 232, isCompact: true);
        Assert.True(compactRadius >= 26.0);
        // Must leave at least 42 px horizontal label padding per side so "Firewall"/"Privacy" never overlap arcs
        Assert.True(compactRadius + 42.0 <= 232.0 / 2.0, $"Expected {compactRadius} + 42 <= 116");

        var normalRadius = MiniDefenseRingControl.ComputeOuterRadius(268, 268, isCompact: false);
        Assert.True(normalRadius >= 26.0);
        Assert.True(normalRadius + 50.0 <= 268.0 / 2.0, $"Expected {normalRadius} + 50 <= 134");
    }

    [Theory]
    [InlineData(1.0, TrayAnchorEdge.BottomRight)]
    [InlineData(1.5, TrayAnchorEdge.BottomRight)]
    [InlineData(1.0, TrayAnchorEdge.TopRight)]
    [InlineData(1.5, TrayAnchorEdge.TopRight)]
    [InlineData(1.0, TrayAnchorEdge.Left)]
    [InlineData(1.5, TrayAnchorEdge.Left)]
    [InlineData(1.0, TrayAnchorEdge.Top)]
    [InlineData(1.5, TrayAnchorEdge.Top)]
    public void TrayFlyoutPositioner_clamps_inside_workArea_at_100_and_150_dpi(double scaling, TrayAnchorEdge edge)
    {
        var workArea = new PixelRect(0, 32, (int)(1920 * scaling), (int)(1008 * scaling));
        var size = new PixelSize((int)Math.Ceiling(268 * scaling), (int)Math.Ceiling(316 * scaling));

        var pos = TrayFlyoutPositioner.ComputePosition(workArea, size, scaling, edge);

        Assert.InRange(pos.X, workArea.X, workArea.Right - size.Width);
        Assert.InRange(pos.Y, workArea.Y, workArea.Bottom - size.Height);

        // Even with an out-of-bounds cursor hint, coordinates remain strictly clamped inside workArea
        var extremeCursor = new PixelPoint(workArea.Right + 500, workArea.Bottom + 500);
        var clamped = TrayFlyoutPositioner.ComputePosition(workArea, size, scaling, edge, extremeCursor);
        Assert.InRange(clamped.X, workArea.X, workArea.Right - size.Width);
        Assert.InRange(clamped.Y, workArea.Y, workArea.Bottom - size.Height);
    }

    [Fact]
    public void ShouldSuppressToggleAfterDeactivate_enforces_300ms_debounce()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

        Assert.False(TrayNanoFlyoutWindow.ShouldSuppressToggleAfterDeactivate(DateTimeOffset.MinValue, t0));
        Assert.True(TrayNanoFlyoutWindow.ShouldSuppressToggleAfterDeactivate(t0, t0.AddMilliseconds(0)));
        Assert.True(TrayNanoFlyoutWindow.ShouldSuppressToggleAfterDeactivate(t0, t0.AddMilliseconds(150)));
        Assert.True(TrayNanoFlyoutWindow.ShouldSuppressToggleAfterDeactivate(t0, t0.AddMilliseconds(299)));
        Assert.False(TrayNanoFlyoutWindow.ShouldSuppressToggleAfterDeactivate(t0, t0.AddMilliseconds(300)));
        Assert.False(TrayNanoFlyoutWindow.ShouldSuppressToggleAfterDeactivate(t0, t0.AddMilliseconds(1000)));
    }

    [Fact]
    public async Task ShellViewModel_SetTrayFlyoutVisible_and_Nano_mode_topmost_reset_work()
    {
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            var uiMode = new MutableUiModeService(UiMode.Mini);
            using var shell = NewShell(uiMode);
            shell.Start();

            // Hide main window, then open tray flyout -> wakes up MiniHome & tracks visibility
            shell.SetPresentationVisible(false);
            Assert.False(shell.IsTrayFlyoutVisible);

            shell.SetTrayFlyoutVisible(true);
            Assert.True(shell.IsTrayFlyoutVisible);

            shell.SetTrayFlyoutVisible(false);
            Assert.False(shell.IsTrayFlyoutVisible);

            // Switch to Nano mode and pin Topmost
            shell.SwitchToNanoModeCommand.Execute(null);
            Assert.True(shell.IsNanoMode);
            Assert.Equal(UiMode.Nano, shell.CurrentUiMode);
            Assert.Same(shell.NanoHome, shell.SelectedPage);

            shell.ToggleNanoPinnedTopmostCommand.Execute(null);
            Assert.True(shell.IsNanoPinnedTopmost);

            // Leaving Nano mode MUST reset IsNanoPinnedTopmost to false
            shell.SwitchToMiniModeCommand.Execute(null);
            Assert.False(shell.IsNanoMode);
            Assert.True(shell.IsMiniMode);
            Assert.False(shell.IsNanoPinnedTopmost);
            Assert.Same(shell.MiniHome, shell.SelectedPage);
        });
    }

    [Fact]
    public void MainWindow_resets_Topmost_when_leaving_Nano_mode()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var uiMode = new MutableUiModeService(UiMode.Nano);
            using var shell = NewShell(uiMode);
            var window = new MainWindow { DataContext = shell };
            window.Show();
            Dispatcher.UIThread.RunJobs();

            Assert.True(shell.IsNanoMode);
            shell.ToggleNanoPinnedTopmostCommand.Execute(null);
            Dispatcher.UIThread.RunJobs();
            Assert.True(window.Topmost);

            shell.SwitchToMiniModeCommand.Execute(null);
            Dispatcher.UIThread.RunJobs();
            Assert.False(window.Topmost);
            Assert.False(shell.IsNanoPinnedTopmost);

            window.Close();
        });
    }

    [Fact]
    public void NanoHomeView_and_TrayNanoFlyoutWindow_render_cleanly_across_themes()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var uiMode = new MutableUiModeService(UiMode.Nano);
            using var shell = NewShell(uiMode);

            var nanoView = new NanoHomeView { DataContext = shell.NanoHome };
            var host = new Window { Width = 320, Height = 384, Content = nanoView };
            host.Show();
            Dispatcher.UIThread.RunJobs();

            var ring = nanoView.GetVisualDescendants().OfType<MiniDefenseRingControl>().Single();
            Assert.False(ring.IsCompact);

            host.RequestedThemeVariant = LockTierThemeVariants.SovereignLight;
            Dispatcher.UIThread.RunJobs();
            Assert.True(ring.IsSovereignTheme);
            host.Close();

            var flyout = new TrayNanoFlyoutWindow(shell, () => { });
            flyout.ShowFlyout();
            Dispatcher.UIThread.RunJobs();
            Assert.True(shell.IsTrayFlyoutVisible);

            var flyoutRing = flyout.GetVisualDescendants().OfType<MiniDefenseRingControl>().Single();
            Assert.True(flyoutRing.IsCompact);

            flyout.CloseForShutdown();
            Dispatcher.UIThread.RunJobs();
            Assert.False(shell.IsTrayFlyoutVisible);
        });
    }

    private static ShellViewModel NewShell(IUiModeService uiModeService) =>
        new(new EmptySource(), new NoopTimerFactory(), uiModeService: uiModeService);

    private sealed class MutableUiModeService(UiMode initial) : IUiModeService
    {
        public UiMode Current { get; private set; } = initial;

        public event EventHandler? Changed;

        public void Apply(UiMode mode)
        {
            if (Current == mode)
            {
                return;
            }

            Current = mode;
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    private sealed class EmptySource : IConnectionSnapshotSource
    {
        public string Name => "test";

        public TimeSpan PollInterval => TimeSpan.FromSeconds(1);

        public Task<ConnectionSnapshot> CaptureAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new ConnectionSnapshot
            {
                CapturedUtc = DateTimeOffset.UtcNow,
                Connections = [],
                ProcessCount = 0,
                SourceName = "test",
            });
    }

    private sealed class NoopTimerFactory : IUiTimerFactory
    {
        public IUiTimer Create(TimeSpan interval) => new NoopTimer(interval);

        private sealed class NoopTimer(TimeSpan interval) : IUiTimer
        {
            public TimeSpan Interval { get; set; } = interval;

            public bool IsEnabled { get; private set; }

            public event EventHandler? Tick
            {
                add { }
                remove { }
            }

            public void Start() => IsEnabled = true;

            public void StopTimer() => IsEnabled = false;

            public void Dispose()
            {
            }
        }
    }
}
