// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia;
using Avalonia.Controls;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Monitoring;
using LockTier.Presentation;
using LockTier.UI.Avalonia.Controls;
using LockTier.UI.Avalonia.Views;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class MiniHomeRadialCockpitTests
{
    private static readonly string[] ExpectedShieldIds =
        ["agent", "guard", "neural", "firewall", "privacy", "device"];

    [Fact]
    public void MaxRecentAgentEntries_is_20()
    {
        Assert.Equal(20, MiniHomePageViewModel.MaxRecentAgentEntries);
    }

    [Fact]
    public async Task SelectedShieldId_toggles_between_all_six_and_per_shield_metrics()
    {
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            using var shell = NewShell();
            var mini = shell.MiniHome;

            Assert.Null(mini.SelectedShieldId);
            Assert.False(mini.HasSelectedShield);
            Assert.Equal("ALL 6 SHIELDS", mini.SelectedShieldTitle);
            Assert.Equal(6, mini.SelectedShieldMetrics.Count);
            Assert.Equal("Blocked", mini.SelectedShieldMetrics[0].Label);
            Assert.Equal("OS posture", mini.SelectedShieldMetrics[5].Label);

            foreach (var (id, expectedTitle, expectedFirstLabel) in new[]
            {
                ("agent", "AGENT GUARD", "Mode"),
                ("guard", "LOCKTIER GUARD", "Mode"),
                ("neural", "NEURAL AI", "AI Engine"),
                ("firewall", "FIREWALL", "Shield"),
                ("privacy", "PRIVACY DNS", "DNS Shield"),
                ("device", "DEVICE SHIELD", "Clipboard"),
            })
            {
                mini.SelectedShieldId = id;
                Assert.True(mini.HasSelectedShield);
                Assert.Equal(expectedTitle, mini.SelectedShieldTitle);
                Assert.Equal(6, mini.SelectedShieldMetrics.Count);
                Assert.Equal(expectedFirstLabel, mini.SelectedShieldMetrics[0].Label);
            }

            mini.ClearSelectedShieldCommand.Execute(null);
            Assert.Null(mini.SelectedShieldId);
            Assert.False(mini.HasSelectedShield);
            Assert.Equal("ALL 6 SHIELDS", mini.SelectedShieldTitle);
            Assert.Equal(6, mini.SelectedShieldMetrics.Count);
            Assert.Equal("Blocked", mini.SelectedShieldMetrics[0].Label);
        });
    }

    [Fact]
    public async Task AgentActivityFilter_and_row_expand_work_up_to_20_entries()
    {
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            using var shell = NewShell();
            var mini = shell.MiniHome;
            var now = DateTimeOffset.UtcNow;

            for (var i = 0; i < 25; i++)
            {
                var decision = i % 3 == 0 ? "block" : i % 3 == 1 ? "flag" : "allow";
                var evt = decision == "block" ? "blocked" : decision == "flag" ? "flagged" : "pre_tool_call";
                var severity = decision == "block" ? "high" : decision == "flag" ? "medium" : "info";
                shell.Agents.Activity.Add(new BlackboxAuditEntry(
                    now.AddSeconds(-i),
                    evt,
                    "Codex",
                    $"sess-{i}",
                    "shell",
                    $"run-cmd-{i}",
                    decision,
                    severity,
                    $"id-{i}",
                    $"detail-{i}"));
            }

            Assert.Equal(20, mini.RecentAgentActivity.Count);
            Assert.Equal(20, mini.FilteredAgentActivity.Count);
            Assert.True(mini.IsAgentFilterAll);

            mini.SetAgentActivityFilterCommand.Execute("blocked");
            Assert.True(mini.IsAgentFilterBlocked);
            Assert.NotEmpty(mini.FilteredAgentActivity);
            Assert.All(mini.FilteredAgentActivity, row => Assert.True(row.IsBlocked));

            mini.SetAgentActivityFilterCommand.Execute("flagged");
            Assert.True(mini.IsAgentFilterFlagged);
            Assert.NotEmpty(mini.FilteredAgentActivity);
            Assert.All(mini.FilteredAgentActivity, row => Assert.True(row.IsFlagged));

            mini.SetAgentActivityFilterCommand.Execute("all");
            Assert.Equal(20, mini.FilteredAgentActivity.Count);

            var firstRow = mini.FilteredAgentActivity[0];
            Assert.False(firstRow.IsExpanded);
            mini.ToggleAgentActivityRowCommand.Execute(firstRow);
            Assert.True(firstRow.IsExpanded);
            mini.ToggleAgentActivityRowCommand.Execute(firstRow);
            Assert.False(firstRow.IsExpanded);
        });
    }

    [Fact]
    public void MiniDefenseRingControl_hit_tests_all_six_segments_and_toggles_selection()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var ring = new MiniDefenseRingControl
            {
                Width = 240,
                Height = 180,
            };

            var size = new Size(240, 180);
            var center = new Point(120, 90);
            var radius = 64.0;

            for (var i = 0; i < ExpectedShieldIds.Length; i++)
            {
                // Midpoint angle of segment i (0° at 12 o'clock clockwise)
                var deg = -90.0 + i * 60.0 + 30.0;
                var rad = deg * Math.PI / 180.0;
                var pt = new Point(center.X + Math.Cos(rad) * radius, center.Y + Math.Sin(rad) * radius);

                Assert.Equal(ExpectedShieldIds[i], ring.HitTestSegment(pt, size));

                ring.ApplyClickAt(pt, size);
                Assert.Equal(ExpectedShieldIds[i], ring.SelectedShieldId);

                // Clicking the same arc again clears back to null
                ring.ApplyClickAt(pt, size);
                Assert.Null(ring.SelectedShieldId);
            }

            // Clicking an arc then clicking center clears back to null
            var topRight = new Point(center.X + Math.Cos(-60.0 * Math.PI / 180.0) * radius,
                                     center.Y + Math.Sin(-60.0 * Math.PI / 180.0) * radius);
            ring.ApplyClickAt(topRight, size);
            Assert.Equal("agent", ring.SelectedShieldId);
            ring.ApplyClickAt(center, size);
            Assert.Null(ring.SelectedShieldId);
        });
    }

    [Fact]
    public void MiniHomeView_and_MiniDefenseRingControl_render_across_all_10_LockTier_themes()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var themes = new[]
            {
                ThemeVariant.Dark,
                ThemeVariant.Light,
                LockTierThemeVariants.DarkMidnight,
                LockTierThemeVariants.LightWarm,
                LockTierThemeVariants.GlassDark,
                LockTierThemeVariants.GlassLight,
                LockTierThemeVariants.MatteCarbon,
                LockTierThemeVariants.BrushedPlatinum,
                LockTierThemeVariants.SovereignPlatinum,
                LockTierThemeVariants.SovereignLight,
            };

            using var shell = NewShell();
            var view = new MiniHomeView { DataContext = shell.MiniHome };
            var window = new Window
            {
                Width = 840,
                Height = 620,
                Content = view,
            };

            window.Show();
            Dispatcher.UIThread.RunJobs();

            var ring = view.GetVisualDescendants().OfType<MiniDefenseRingControl>().Single();
            Assert.Equal(6, shell.MiniHome.DefenseRingSegments.Count);

            foreach (var variant in themes)
            {
                window.RequestedThemeVariant = variant;
                Dispatcher.UIThread.RunJobs();
                ring.InvalidateVisual();
                Dispatcher.UIThread.RunJobs();

                var expectSovereign = variant.Equals(LockTierThemeVariants.SovereignPlatinum)
                    || variant.Equals(LockTierThemeVariants.SovereignLight);
                var expectGlass = variant.Equals(LockTierThemeVariants.GlassDark)
                    || variant.Equals(LockTierThemeVariants.GlassLight);

                Assert.Equal(expectSovereign, ring.IsSovereignTheme);
                Assert.Equal(expectGlass, ring.IsGlassTheme);
            }

            window.Close();
        });
    }

    private static ShellViewModel NewShell() =>
        new(new EmptySource(), new NoopTimerFactory(), uiModeService: new FixedUiModeService(UiMode.Mini));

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
