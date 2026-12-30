// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class Wave1PreReleaseBootTrayNeuralTests
{
    private static string ResolveRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "LockTier.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Could not locate LockTier.sln above test output directory.");
    }

    [Fact]
    public void Neural_crash_restart_backoff_is_exponential_and_missing_binary_messages_are_permanent()
    {
        Assert.Equal(3, LockTierNeuralDashboardPageViewModel.MaxConsecutiveCrashRestarts);
        Assert.Equal(TimeSpan.FromSeconds(2), LockTierNeuralDashboardPageViewModel.GetCrashRestartBackoff(1));
        Assert.Equal(TimeSpan.FromSeconds(4), LockTierNeuralDashboardPageViewModel.GetCrashRestartBackoff(2));
        Assert.Equal(TimeSpan.FromSeconds(8), LockTierNeuralDashboardPageViewModel.GetCrashRestartBackoff(3));
        Assert.Equal(TimeSpan.FromSeconds(8), LockTierNeuralDashboardPageViewModel.GetCrashRestartBackoff(99));

        Assert.True(LockTierNeuralDashboardPageViewModel.IsPermanentUnavailableMessage("Neural sidecar binary not found."));
        Assert.True(LockTierNeuralDashboardPageViewModel.IsPermanentUnavailableMessage("Signed bundle is missing."));
        Assert.True(LockTierNeuralDashboardPageViewModel.IsPermanentUnavailableMessage("Model bundle signature invalid."));
        Assert.False(LockTierNeuralDashboardPageViewModel.IsPermanentUnavailableMessage("Transient pipe timeout."));
    }

    [Fact]
    public void Neural_StartNeuralAsync_does_not_call_RefreshHealthAsync_on_failed_start()
    {
        var root = ResolveRepoRoot();
        var vmSource = File.ReadAllText(Path.Combine(root, "src", "LockTier.UI.Avalonia", "LockTierNeuralDashboardPageViewModel.cs"));

        var startIdx = vmSource.IndexOf("private async Task StartNeuralAsync()", StringComparison.Ordinal);
        Assert.True(startIdx > 0);
        var nextMethodIdx = vmSource.IndexOf("private async Task CheckAndAutoSyncModelAsync", startIdx, StringComparison.Ordinal);
        Assert.True(nextMethodIdx > startIdx);

        var startMethodBody = vmSource[startIdx..nextMethodIdx];
        Assert.Contains("if (!started)", startMethodBody, StringComparison.Ordinal);
        Assert.Contains("StatusBadge = \"UNAVAILABLE\";", startMethodBody, StringComparison.Ordinal);
        Assert.Contains("_sidecarUnavailableForSession = true;", startMethodBody, StringComparison.Ordinal);

        // Ensure the early return inside if (!started) happens BEFORE RefreshHealthAsync().
        var failedStartReturnIdx = startMethodBody.IndexOf("return;", startMethodBody.IndexOf("if (!started)", StringComparison.Ordinal), StringComparison.Ordinal);
        var refreshCallIdx = startMethodBody.IndexOf("await RefreshHealthAsync()", StringComparison.Ordinal);
        Assert.True(failedStartReturnIdx > 0 && refreshCallIdx > failedStartReturnIdx,
            "StartNeuralAsync must return immediately when started == false instead of calling RefreshHealthAsync().");
    }

    [Fact]
    public void NotificationSettingsStore_and_TraySettingsStore_are_independent()
    {
        var origNotif = NotificationSettingsStore.Enabled;
        var origTray = TraySettingsStore.Enabled;
        try
        {
            TraySettingsStore.SetEnabled(true);
            NotificationSettingsStore.SetEnabled(false);

            Assert.False(NotificationSettingsStore.Enabled);
            Assert.True(TraySettingsStore.Enabled);

            NotificationSettingsStore.SetEnabled(true);
            TraySettingsStore.SetEnabled(false);

            Assert.True(NotificationSettingsStore.Enabled);
            Assert.False(TraySettingsStore.Enabled);
        }
        finally
        {
            NotificationSettingsStore.SetEnabled(origNotif);
            TraySettingsStore.SetEnabled(origTray);
        }
    }

    [Theory]
    [InlineData("LockTier.Desktop.Avalonia.Windows")]
    [InlineData("LockTier.Desktop.Avalonia.MacOS")]
    [InlineData("LockTier.Desktop.Avalonia.Linux")]
    public void Desktop_hosts_use_explicit_shutdown_60s_tray_backoff_and_NotificationSettingsStore(string hostProject)
    {
        var root = ResolveRepoRoot();
        var appPath = Path.Combine(root, "src", hostProject, "App.axaml.cs");
        var source = File.ReadAllText(appPath);

        Assert.Contains("ShutdownMode.OnExplicitShutdown", source, StringComparison.Ordinal);
        Assert.Contains("TrayRetryBackoffSeconds = [1, 2, 4, 8, 15, 15, 15]", source, StringComparison.Ordinal);
        Assert.Contains("EnsureMainWindow(desktop)", source, StringComparison.Ordinal);
        Assert.Contains("allowWhenWindowNull: true", source, StringComparison.Ordinal);
        Assert.Contains("NotificationSettingsStore.Enabled", source, StringComparison.Ordinal);
        Assert.Contains("var next = !NotificationSettingsStore.Enabled;", source, StringComparison.Ordinal);
        Assert.Contains("notificationsItem.IsChecked = next;", source, StringComparison.Ordinal);
        Assert.Contains("NotificationSettingsStore.SetEnabled(next);", source, StringComparison.Ordinal);
        Assert.DoesNotContain("TraySettingsStore.SetEnabled(notificationsItem.IsChecked)", source, StringComparison.Ordinal);

        if (!hostProject.EndsWith(".Windows", StringComparison.Ordinal))
        {
            Assert.Contains("typeof(AboutLockTierPageViewModel)", source, StringComparison.Ordinal);
            Assert.Contains("locktier-tray-partial.png", source, StringComparison.Ordinal);
            Assert.Contains("locktier-tray-inactive.png", source, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void PrivacyShieldView_and_DeviceShieldView_labels_are_truthful_and_cross_platform()
    {
        var root = ResolveRepoRoot();
        var privacyAxaml = File.ReadAllText(Path.Combine(root, "src", "LockTier.UI.Avalonia", "Views", "PrivacyShieldView.axaml"));

        Assert.DoesNotContain("Look up this domain in the local Blackbox graph", privacyAxaml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Check in Blackbox graph", privacyAxaml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Verify via LockTierGuard Relay (sends domain to guard.opendkg.org)", privacyAxaml, StringComparison.Ordinal);
        Assert.Contains("Content=\"Verify via Relay\"", privacyAxaml, StringComparison.Ordinal);

        var deviceAxaml = File.ReadAllText(Path.Combine(root, "src", "LockTier.UI.Avalonia", "Views", "DeviceShieldView.axaml"));
        Assert.DoesNotContain("DPAPI", deviceAxaml, StringComparison.Ordinal);
        Assert.Contains("{Binding VaultDescriptionText}", deviceAxaml, StringComparison.Ordinal);
        Assert.Contains("{Binding VaultTooltipText}", deviceAxaml, StringComparison.Ordinal);
    }

    [Fact]
    public void Linux_clipboard_poll_delay_backs_off_when_idle_or_minimized()
    {
        Assert.Equal(TimeSpan.FromSeconds(1), ThreatShieldPageViewModel.GetLinuxClipboardPollDelay(isWindowVisible: true, consecutiveUnchangedReads: 0));
        Assert.True(ThreatShieldPageViewModel.GetLinuxClipboardPollDelay(isWindowVisible: true, consecutiveUnchangedReads: 10) >= TimeSpan.FromSeconds(2));
        Assert.True(ThreatShieldPageViewModel.GetLinuxClipboardPollDelay(isWindowVisible: true, consecutiveUnchangedReads: 35) >= TimeSpan.FromSeconds(5));
        Assert.Equal(TimeSpan.FromSeconds(5), ThreatShieldPageViewModel.GetLinuxClipboardPollDelay(isWindowVisible: false, consecutiveUnchangedReads: 0));
        Assert.Equal(TimeSpan.FromSeconds(10), ThreatShieldPageViewModel.GetLinuxClipboardPollDelay(isWindowVisible: false, consecutiveUnchangedReads: 5));
    }

    [Fact]
    public void Windows_BundledServiceHost_uses_registry_lookup_instead_of_sc_exe()
    {
        var root = ResolveRepoRoot();
        var source = File.ReadAllText(Path.Combine(root, "src", "LockTier.Desktop.Avalonia.Windows", "BundledServiceHost.cs"));

        Assert.DoesNotContain("\"sc.exe\"", source, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("query LockTier", source, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Registry.LocalMachine.OpenSubKey", source, StringComparison.Ordinal);
        Assert.Contains("ShouldUseServicePipeWhenNotYetRunning", source, StringComparison.Ordinal);
        Assert.Contains("FallbackNotice", source, StringComparison.Ordinal);
    }

    [Fact]
    public void PrivacyOverviewView_matches_PrivacyShieldView_relay_labels()
    {
        var root = ResolveRepoRoot();
        var overviewAxaml = File.ReadAllText(Path.Combine(root, "src", "LockTier.UI.Avalonia", "Views", "PrivacyOverviewView.axaml"));

        Assert.Contains("Verify via LockTierGuard Relay", overviewAxaml, StringComparison.Ordinal);
        Assert.Contains("Content=\"Verify via Relay\"", overviewAxaml, StringComparison.Ordinal);
        Assert.Contains("Verify via LockTierGuard Relay (sends domain to guard.opendkg.org)", overviewAxaml, StringComparison.Ordinal);
    }
}
