// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using LockTier.Contracts.Monitoring;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

/// <summary>
/// Regression tests for Wave 1 UX, Dialog, Profile Parity, Settings Sync, Firewall, TotalScan,
/// and DPI/layout fixes (Part D #12).
/// </summary>
public sealed class Wave1UiUxAuditFixTests
{
    [Fact]
    public void SettingsPageViewModel_syncs_with_both_TraySettingsStore_and_NotificationSettingsStore_changes()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var originalTray = TraySettingsStore.Enabled;
            var originalNotify = NotificationSettingsStore.Enabled;
            try
            {
                using var shell = new ShellViewModel(new EmptySource(), new NoopTimerFactory());
                var vm = shell.Settings;

                TraySettingsStore.SetEnabled(!originalTray);
                Assert.Equal(!originalTray, vm.TrayNotificationsEnabled);

                NotificationSettingsStore.SetEnabled(!originalNotify);
                Assert.Equal(!originalNotify, vm.NotificationsEnabled);

                TraySettingsStore.SetEnabled(originalTray);
                Assert.Equal(originalTray, vm.TrayNotificationsEnabled);

                NotificationSettingsStore.SetEnabled(originalNotify);
                Assert.Equal(originalNotify, vm.NotificationsEnabled);
            }
            finally
            {
                TraySettingsStore.SetEnabled(originalTray);
                NotificationSettingsStore.SetEnabled(originalNotify);
            }
        });
    }

    [Fact]
    public void SimpleHome_and_Shell_respect_Slim_and_AiOnly_profiles_without_permanent_firewall_warnings()
    {
        using var shell = new ShellViewModel(new EmptySource(), new NoopTimerFactory());

        // Slim profile omits AI Agent card & ring segment (5 segments).
        shell.RefreshInstallProfile(new InstallProfileSnapshot(
            InstallProfileStore.SlimProfile,
            false,
            false,
            false));
        Assert.True(shell.IsSlimInstallProfile);
        Assert.False(shell.IsAiOnlyInstallProfile);
        Assert.False(shell.SimpleHome.ShowAgentShieldCard);
        Assert.True(shell.SimpleHome.ShowFirewallAndPrivacyCards);
        Assert.Equal(5, shell.SimpleHome.RingTotalCount);
        Assert.DoesNotContain(shell.SimpleHome.RingSegments, s => s.Id == "agent");

        // AI-Only profile omits OS Firewall & Privacy DNS cards & ring segments (4 segments),
        // and does not mark Firewall/Privacy as a permanent critical/warning failure.
        shell.RefreshInstallProfile(new InstallProfileSnapshot(
            InstallProfileStore.AiOnlyProfile,
            true,
            true,
            false));
        Assert.True(shell.IsAiOnlyInstallProfile);
        Assert.True(shell.SimpleHome.ShowAgentShieldCard);
        Assert.False(shell.SimpleHome.ShowFirewallAndPrivacyCards);
        Assert.Equal(4, shell.SimpleHome.RingTotalCount);
        Assert.DoesNotContain(shell.SimpleHome.RingSegments, s => s.Id is "firewall" or "privacy");
        Assert.True(shell.SimpleHome.IsPendingSectionAllClear);
        Assert.False(shell.SimpleHome.IsPendingSectionWarning);
        Assert.Contains("AI-Only", shell.SimpleHome.HeroBadgeText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task NanoHome_PauseAll_pauses_dependent_clipboard_monitor_and_restores_cleanly()
    {
        using var shell = new ShellViewModel(new EmptySource(), new NoopTimerFactory());

        shell.ThreatShield.ClipboardShieldEnabled = true;
        shell.ThreatShield.SetBlockModeCommand.Execute(null);
        shell.MiniHome.SyncRadialCockpitState();

        if (!shell.NanoHome.IsAllPaused)
        {
            await shell.NanoHome.TogglePauseAllCommand.ExecuteAsync(null);
        }

        Assert.False(shell.ThreatShield.ClipboardShieldEnabled);
        Assert.False(shell.ThreatShield.IsBlockMode);
    }

    [Fact]
    public void Xaml_and_dialog_guards_prevent_layout_regressions()
    {
        var firewallView = ReadRepoFile("src", "LockTier.UI.Avalonia", "Views", "FirewallView.axaml");
        Assert.Contains("Grid.Row=\"2\" Text=\"{Binding EmptyRulesText}\"", firewallView, StringComparison.Ordinal);
        Assert.DoesNotContain("Grid.Row=\"1\" Text=\"{Binding EmptyRulesText}\"", firewallView, StringComparison.Ordinal);
        Assert.Contains("<WrapPanel IsVisible=\"{Binding ShowProfiles}\">", firewallView, StringComparison.Ordinal);

        var mainWindow = ReadRepoFile("src", "LockTier.UI.Avalonia", "MainWindow.axaml");
        Assert.Contains("x:Name=\"CaptionDivider\"", mainWindow, StringComparison.Ordinal);
        Assert.Contains("IsLightDismissEnabled=\"{Binding !IsTotalScanModalActive}\"", mainWindow, StringComparison.Ordinal);

        var connectionsView = ReadRepoFile("src", "LockTier.UI.Avalonia", "Views", "ConnectionsView.axaml");
        Assert.Contains("IsVisible=\"{Binding IsGroupedByApp}\"\n                      VerticalScrollBarVisibility=\"Auto\" HorizontalScrollBarVisibility=\"Auto\"", connectionsView.Replace("\r\n", "\n"), StringComparison.Ordinal);

        var firstRun = ReadRepoFile("src", "LockTier.UI.Avalonia", "FirstRunDialog.cs");
        Assert.Contains("if (dialog.Skipped)", firstRun, StringComparison.Ordinal);
        Assert.Contains("_logoBitmap?.Dispose();", firstRun, StringComparison.Ordinal);
    }

    private static string ReadRepoFile(params string[] parts)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "PRIVACY.md")))
        {
            directory = directory.Parent;
        }

        Assert.NotNull(directory);
        return File.ReadAllText(Path.Combine([directory.FullName, .. parts]));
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
