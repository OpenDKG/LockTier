// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Controls;
using Avalonia.Threading;
using LockTier.Contracts.Monitoring;
using LockTier.Presentation;
using LockTier.UI.Avalonia.Views;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class MiniModeUxV138Tests
{
    private static readonly string[] DeviceSubViews = ["all", "blocked", "flagged", "posture", "vault"];
    private static readonly string[] GuardFilters = ["all", "blocked", "flagged"];
    private static readonly string[] NeuralFilters = ["all", "high", "advisory"];
    private static readonly string[] FirewallFilters = ["all", "pending", "blocked"];
    private static readonly string[] PrivacyFilters = ["all", "blocked"];
    [Fact]
    public void Device_verdict_classification_separates_blocked_warn_and_ok()
    {
        var blocked = new MiniDeviceClipboardRow(new ClipboardEventRow(
            "12:00:00", "2026-12-28 12:00:00", "BLOCKED", "security:clickfix",
            "powershell -enc", "Clipboard Shield", "Blocked ClickFix", true, false, false));
        Assert.True(blocked.IsCritical);
        Assert.False(blocked.IsWarn);
        Assert.False(blocked.IsOk);

        var cleared = new MiniDeviceClipboardRow(new ClipboardEventRow(
            "12:00:01", "2026-12-28 12:00:01", "CLEARED", "security:secret",
            "sk-live-***", "Clipboard Shield", "Auto-cleared secret", false, true, false));
        Assert.False(cleared.IsCritical);
        Assert.True(cleared.IsWarn);
        Assert.False(cleared.IsOk);

        var flagged = new MiniDeviceClipboardRow(new ClipboardEventRow(
            "12:00:02", "2026-12-28 12:00:02", "FLAGGED", "security:clickfix",
            "curl | bash", "Clipboard Shield", "Flagged pipe", false, true, false));
        Assert.False(flagged.IsCritical);
        Assert.True(flagged.IsWarn);
        Assert.False(flagged.IsOk);

        var safe = new MiniDeviceClipboardRow(new ClipboardEventRow(
            "12:00:03", "2026-12-28 12:00:03", "PASS", "security:clipboard",
            "benign text", "Clipboard Shield", "Clean", false, false, true));
        Assert.False(safe.IsCritical);
        Assert.False(safe.IsWarn);
        Assert.True(safe.IsOk);
    }

    [Fact]
    public void Guard_verdict_classification_separates_blocked_audited_and_allow()
    {
        var now = DateTimeOffset.UtcNow;

        var blocked = new MiniGuardHitRow(new ThreatShieldHitRecord(
            now, "evil.example", "security:malware", "BLOCKED", "Guard", "Blocked IOC"));
        Assert.True(blocked.IsCritical);
        Assert.False(blocked.IsWarn);
        Assert.False(blocked.IsOk);

        var flagged = new MiniGuardHitRow(new ThreatShieldHitRecord(
            now, "suspect.example", "security:phishing", "FLAGGED", "Guard", "Flagged IOC"));
        Assert.False(flagged.IsCritical);
        Assert.True(flagged.IsWarn);
        Assert.False(flagged.IsOk);

        var audited = new MiniGuardHitRow(new ThreatShieldHitRecord(
            now, "audit.example", "security:malware", "AUDITED", "Guard", "Audited IOC"));
        Assert.False(audited.IsCritical);
        Assert.True(audited.IsWarn);
        Assert.False(audited.IsOk);

        var allowed = new MiniGuardHitRow(new ThreatShieldHitRecord(
            now, "safe.example", "security:clean", "ALLOW", "Guard", "Allowed"));
        Assert.False(allowed.IsCritical);
        Assert.False(allowed.IsWarn);
        Assert.True(allowed.IsOk);
    }

    [Fact]
    public void Device_posture_row_classifies_pass_warn_and_fail()
    {
        var pass = new MiniDevicePostureRow(new DeviceOsPostureRow(
            "fw", "Firewall", "PASS", "Enabled", "", "", false, null, false));
        Assert.True(pass.IsPass);
        Assert.False(pass.IsWarn);
        Assert.False(pass.IsFail);

        var warn = new MiniDevicePostureRow(new DeviceOsPostureRow(
            "rdp", "RDP", "WARN", "Open", "", "", false, null, false));
        Assert.False(warn.IsPass);
        Assert.True(warn.IsWarn);
        Assert.False(warn.IsFail);

        var fail = new MiniDevicePostureRow(new DeviceOsPostureRow(
            "av", "Defender", "FAIL", "Disabled", "", "", false, null, false));
        Assert.False(fail.IsPass);
        Assert.False(fail.IsWarn);
        Assert.True(fail.IsFail);
    }

    [Fact]
    public async Task Device_tile_clicks_and_segments_filter_clipboard_posture_and_vault()
    {
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            using var shell = NewShell();
            var mini = shell.MiniHome;
            Assert.NotNull(mini.DeviceShield);

            mini.DeviceShield!.ClipboardEvents.Clear();
            mini.DeviceShield.ClipboardEvents.Add(new ClipboardEventRow(
                "12:00:00", "2026-12-28 12:00:00", "BLOCKED", "security:clickfix",
                "powershell -enc", "Clipboard Shield", "Blocked ClickFix", true, false, false));
            mini.DeviceShield.ClipboardEvents.Add(new ClipboardEventRow(
                "12:00:01", "2026-12-28 12:00:01", "CLEARED", "security:secret",
                "sk-live-***", "Clipboard Shield", "Cleared secret", false, true, false));

            mini.DeviceShield.OsPostureChecks.Clear();
            mini.DeviceShield.OsPostureChecks.Add(new DeviceOsPostureRow(
                "c1", "BitLocker", "PASS", "Encrypted", "", "", false, null, false));
            mini.DeviceShield.OsPostureChecks.Add(new DeviceOsPostureRow(
                "c2", "SMBv1", "WARN", "Enabled", "", "", false, null, false));
            mini.DeviceShield.OsPostureChecks.Add(new DeviceOsPostureRow(
                "c3", "Secure Boot", "FAIL", "Disabled", "", "", false, null, false));

            mini.SelectedShieldId = "device";
            Assert.True(mini.IsRightPanelDevice);
            Assert.True(mini.IsDeviceSubViewAll);
            Assert.Equal(2, mini.FilteredDeviceClipboardEvents.Count);

            // Click Intercepts tile -> Blocked pill highlighted, only BLOCKED row shown
            var interceptsTile = mini.SelectedShieldMetrics.Single(t => t.Label == "Intercepts");
            mini.ClickMetricTileCommand.Execute(interceptsTile);
            Assert.True(mini.IsDeviceSubViewBlocked);
            Assert.Single(mini.FilteredDeviceClipboardEvents);
            Assert.True(mini.FilteredDeviceClipboardEvents[0].IsCritical);

            // Switch to Flagged pill -> only CLEARED/FLAGGED row shown
            mini.SetDeviceSubViewCommand.Execute("flagged");
            Assert.True(mini.IsDeviceSubViewFlagged);
            Assert.Single(mini.FilteredDeviceClipboardEvents);
            Assert.True(mini.FilteredDeviceClipboardEvents[0].IsWarn);

            // Click OS posture tile -> Posture pill highlighted, all 3 checks shown
            var postureTile = mini.SelectedShieldMetrics.Single(t => t.Label == "OS posture");
            mini.ClickMetricTileCommand.Execute(postureTile);
            Assert.True(mini.IsDeviceSubViewPosture);
            Assert.False(mini.DevicePostureWarningsOnly);
            Assert.Equal(3, mini.FilteredDevicePostureChecks.Count);

            // Click Warnings tile -> Posture pill highlighted, filtered to !IsPass (2 checks)
            var warningsTile = mini.SelectedShieldMetrics.Single(t => t.Label == "Warnings");
            mini.ClickMetricTileCommand.Execute(warningsTile);
            Assert.True(mini.IsDeviceSubViewPosture);
            Assert.True(mini.DevicePostureWarningsOnly);
            Assert.Equal(2, mini.FilteredDevicePostureChecks.Count);
            Assert.All(mini.FilteredDevicePostureChecks, c => Assert.False(c.IsPass));

            // Static readout tiles (Checks pass, Clipboard) are NOT clickable
            var checksPassTile = mini.SelectedShieldMetrics.Single(t => t.Label == "Checks pass");
            Assert.False(checksPassTile.IsClickable);
            mini.ClickMetricTileCommand.Execute(checksPassTile);
            Assert.True(mini.DevicePostureWarningsOnly);

            // Switch via Posture pill -> resets warnings-only filter to all 3 checks
            mini.SetDeviceSubViewCommand.Execute("posture");
            Assert.True(mini.IsDeviceSubViewPosture);
            Assert.False(mini.DevicePostureWarningsOnly);
            Assert.Equal(3, mini.FilteredDevicePostureChecks.Count);

            // Click Vault tile -> Vault pill highlighted
            var vaultTile = mini.SelectedShieldMetrics.Single(t => t.Label == "Vault");
            Assert.True(vaultTile.IsClickable);
            mini.ClickMetricTileCommand.Execute(vaultTile);
            Assert.True(mini.IsDeviceSubViewVault);
            Assert.Equal("Open Vault", mini.RightPanelOpenButtonText);

            // Clipboard tile is a static status readout (not clickable); use All pill to return
            var clipboardTile = mini.SelectedShieldMetrics.Single(t => t.Label == "Clipboard");
            Assert.False(clipboardTile.IsClickable);
            mini.SetDeviceSubViewCommand.Execute("all");
            Assert.True(mini.IsDeviceSubViewAll);
            Assert.Equal(2, mini.FilteredDeviceClipboardEvents.Count);
        });
    }

    [Fact]
    public async Task Guard_tile_clicks_and_filter_commands_filter_live_hits()
    {
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            using var shell = NewShell();
            var mini = shell.MiniHome;
            Assert.NotNull(mini.ThreatShield);

            var now = DateTimeOffset.UtcNow;
            mini.ThreatShield!.LiveHits.Clear();
            mini.ThreatShield.LiveHits.Add(new ThreatShieldHitRecord(
                now, "bad1.example", "security:malware", "BLOCKED", "Guard", "Blocked C2"));
            mini.ThreatShield.LiveHits.Add(new ThreatShieldHitRecord(
                now.AddSeconds(-1), "warn1.example", "security:phishing", "AUDITED", "Guard", "Audited domain"));
            mini.ThreatShield.LiveHits.Add(new ThreatShieldHitRecord(
                now.AddSeconds(-2), "warn2.example", "security:spyware", "FLAGGED", "Guard", "Flagged beacon"));

            mini.SelectedShieldId = "guard";
            Assert.True(mini.IsRightPanelGuard);
            Assert.True(mini.IsGuardFilterAll);
            Assert.Equal(3, mini.FilteredGuardHits.Count);

            var blockedTile = mini.SelectedShieldMetrics.Single(t => t.Label == "Blocked");
            mini.ClickMetricTileCommand.Execute(blockedTile);
            Assert.True(mini.IsGuardFilterBlocked);
            Assert.Single(mini.FilteredGuardHits);
            Assert.True(mini.FilteredGuardHits[0].IsCritical);

            var auditedTile = mini.SelectedShieldMetrics.Single(t => t.Label == "Audited");
            mini.ClickMetricTileCommand.Execute(auditedTile);
            Assert.True(mini.IsGuardFilterFlagged);
            Assert.Equal(2, mini.FilteredGuardHits.Count);
            Assert.All(mini.FilteredGuardHits, h => Assert.True(h.IsWarn));

            var modeTile = mini.SelectedShieldMetrics.Single(t => t.Label == "Mode");
            Assert.False(modeTile.IsClickable);
            mini.ClickMetricTileCommand.Execute(modeTile);
            Assert.True(mini.IsGuardFilterFlagged);

            mini.SetGuardHitFilterCommand.Execute("all");
            Assert.True(mini.IsGuardFilterAll);
            Assert.Equal(3, mini.FilteredGuardHits.Count);
        });
    }

    [Fact]
    public async Task Neural_firewall_and_privacy_tile_clicks_and_segments_switch_sub_views()
    {
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            using var shell = NewShell();
            var mini = shell.MiniHome;

            // Neural: All | High Conf | Advisory
            mini.SelectedShieldId = "neural";
            Assert.True(mini.IsRightPanelNeural);
            Assert.True(mini.IsNeuralSubViewAll);

            var alertsTile = mini.SelectedShieldMetrics.Single(t => t.Label == "Alerts");
            mini.ClickMetricTileCommand.Execute(alertsTile);
            Assert.True(mini.IsNeuralSubViewHighConf);

            mini.SetNeuralSubViewCommand.Execute("advisory");
            Assert.True(mini.IsNeuralSubViewAdvisory);

            var checkedTile = mini.SelectedShieldMetrics.Single(t => t.Label == "Checked");
            mini.ClickMetricTileCommand.Execute(checkedTile);
            Assert.True(mini.IsNeuralSubViewAll);

            // Firewall: All | Pending | Blocked
            mini.SelectedShieldId = "firewall";
            Assert.True(mini.IsRightPanelFirewall);
            Assert.True(mini.IsFirewallSubViewAll);

            var pendingTile = mini.SelectedShieldMetrics.Single(t => t.Label == "Pending");
            mini.ClickMetricTileCommand.Execute(pendingTile);
            Assert.True(mini.IsFirewallSubViewPending);
            Assert.True(mini.ShowMiniFirewallPendingSection);
            Assert.True(mini.ShowMiniFirewallPendingEmpty);
            Assert.False(mini.ShowMiniFirewallAppsSection);

            mini.SetFirewallSubViewCommand.Execute("blocked");
            Assert.True(mini.IsFirewallSubViewBlocked);
            Assert.True(mini.ShowMiniFirewallBlockedSection);
            Assert.False(mini.ShowMiniFirewallAppsSection);

            var socketsTile = mini.SelectedShieldMetrics.Single(t => t.Label == "Active sockets");
            mini.ClickMetricTileCommand.Execute(socketsTile);
            Assert.True(mini.IsFirewallSubViewAll);
            Assert.True(mini.ShowMiniFirewallAppsSection);

            // Privacy: All | Blocked
            mini.SelectedShieldId = "privacy";
            Assert.True(mini.IsRightPanelPrivacy);
            Assert.True(mini.IsPrivacySubViewAll);

            var dnsBlockedTile = mini.SelectedShieldMetrics.Single(t => t.Label == "DNS blocked");
            mini.ClickMetricTileCommand.Execute(dnsBlockedTile);
            Assert.True(mini.IsPrivacySubViewBlocked);
        });
    }

    [Fact]
    public void MiniHomeView_renders_all_six_sector_filters_without_binding_errors()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            using var shell = NewShell();
            var mini = shell.MiniHome;
            var view = new MiniHomeView { DataContext = mini };
            var window = new Window
            {
                Width = 840,
                Height = 620,
                Content = view,
            };

            window.Show();
            Dispatcher.UIThread.RunJobs();

            mini.SelectedShieldId = "device";
            foreach (var sub in DeviceSubViews)
            {
                mini.SetDeviceSubViewCommand.Execute(sub);
                Dispatcher.UIThread.RunJobs();
            }

            mini.SelectedShieldId = "guard";
            foreach (var f in GuardFilters)
            {
                mini.SetGuardHitFilterCommand.Execute(f);
                Dispatcher.UIThread.RunJobs();
            }

            mini.SelectedShieldId = "neural";
            foreach (var f in NeuralFilters)
            {
                mini.SetNeuralSubViewCommand.Execute(f);
                Dispatcher.UIThread.RunJobs();
            }

            mini.SelectedShieldId = "firewall";
            foreach (var f in FirewallFilters)
            {
                mini.SetFirewallSubViewCommand.Execute(f);
                Dispatcher.UIThread.RunJobs();
            }

            mini.SelectedShieldId = "privacy";
            foreach (var f in PrivacyFilters)
            {
                mini.SetPrivacySubViewCommand.Execute(f);
                Dispatcher.UIThread.RunJobs();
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
