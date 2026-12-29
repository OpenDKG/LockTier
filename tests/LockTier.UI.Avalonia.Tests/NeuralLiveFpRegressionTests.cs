// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Core.Protection;
using LockTier.UI.Avalonia;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class NeuralLiveFpRegressionTests
{
    [Fact]
    public void IsOwnLockTierPath_matches_known_binaries_in_app_base_dir_and_rejects_temp_or_userdata_spoofs()
    {
        var ownDesktopInBaseDir = Path.Combine(AppContext.BaseDirectory, "LockTier.Desktop.exe");
        var ownNeuraldInBaseDir = Path.Combine(AppContext.BaseDirectory, "locktier-neurald.exe");
        var unknownInBaseDir = Path.Combine(AppContext.BaseDirectory, "random-dropper.exe");
        var spoofInTemp = Path.Combine(Path.GetTempPath(), "LockTier.Desktop.exe");

        Assert.True(ProtectedProcesses.IsOwnLockTierPath(ownDesktopInBaseDir));
        Assert.True(ProtectedProcesses.IsOwnLockTierPath(ownNeuraldInBaseDir));
        Assert.True(ShieldProcessFilter.IsOwnLockTierPath(ownDesktopInBaseDir));

        // Adversarial TP retention: arbitrary executables or Temp spoofs are NEVER exempted.
        Assert.False(ProtectedProcesses.IsOwnLockTierPath(unknownInBaseDir));
        Assert.False(ProtectedProcesses.IsOwnLockTierPath(spoofInTemp));

        if (OperatingSystem.IsWindows())
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                var installedDesktop = Path.Combine(localAppData, "Programs", "LockTier", "LockTier.Desktop.exe");
                var userDataDropper = Path.Combine(localAppData, "LockTier", "evil.exe");
                Assert.True(ProtectedProcesses.IsOwnLockTierPath(installedDesktop));
                Assert.False(ProtectedProcesses.IsOwnLockTierPath(userDataDropper));
            }
        }
    }

    [Fact]
    public void Antigravity_language_server_https_flow_is_classified_as_trusted_ai_agent()
    {
        var ev = LockTierNeuralDashboardPageViewModel.BuildObservedNetworkFlowEvent(
            appName: "language_server.exe",
            appPath: @"C:\Users\dev\AppData\Local\Programs\antigravity\resources\bin\language_server.exe",
            host: "172.217.112.4",
            port: 443,
            isLocalOrPrivate: false);

        Assert.Equal("ai_agent", ev.ParentClass);
        Assert.True(ev.IsSignedBinary);
        Assert.True(ev.UserTrustedApp);
        Assert.False(ev.DestIsNewEndpoint);
        Assert.False(ev.IsTempOrDownloads);
    }

    [Fact]
    public void Installed_user_space_ide_helper_on_https_is_trusted_but_c2_port_stays_flagged()
    {
        var benign = LockTierNeuralDashboardPageViewModel.BuildObservedNetworkFlowEvent(
            appName: "custom_helper.exe",
            appPath: @"C:\Users\dev\AppData\Local\Programs\antigravity\resources\bin\custom_helper.exe",
            host: "172.217.112.4",
            port: 443,
            isLocalOrPrivate: false);

        Assert.Equal("ai_agent", benign.ParentClass);
        Assert.True(benign.IsSignedBinary);
        Assert.False(benign.DestIsNewEndpoint);

        // Adversarial TP retention: touching a high-risk C2 port is NOT treated as benign HTTPS.
        var c2 = LockTierNeuralDashboardPageViewModel.BuildObservedNetworkFlowEvent(
            appName: "custom_helper.exe",
            appPath: @"C:\Users\dev\AppData\Local\Programs\antigravity\resources\bin\custom_helper.exe",
            host: "198.51.100.42",
            port: 4444,
            isLocalOrPrivate: false);

        Assert.True(c2.DestIsNewEndpoint);
        Assert.False(c2.UserTrustedApp);
    }

    [Theory]
    [InlineData(@"C:\Users\dev\AppData\Local\Temp\language_server.exe")]
    [InlineData(@"C:\Users\dev\Downloads\language_server.exe")]
    [InlineData("/tmp/language_server")]
    public void Temp_or_downloads_spoofed_language_server_stays_untrusted_and_flagged(string spoofPath)
    {
        var ev = LockTierNeuralDashboardPageViewModel.BuildObservedNetworkFlowEvent(
            appName: "language_server.exe",
            appPath: spoofPath,
            host: "198.51.100.77",
            port: 443,
            isLocalOrPrivate: false);

        Assert.Equal("unknown", ev.ParentClass);
        Assert.False(ev.IsSignedBinary);
        Assert.False(ev.UserTrustedApp);
        Assert.True(ev.DestIsNewEndpoint);
        Assert.True(ev.IsTempOrDownloads);
    }

    [Fact]
    public void Self_test_session_filter_recognizes_both_self_test_and_legacy_hook_test_tags()
    {
        Assert.True(AgentsPageViewModel.IsSelfTestSession("locktier-self-test"));
        Assert.True(AgentsPageViewModel.IsSelfTestSession("locktier-hook-test"));
        Assert.False(AgentsPageViewModel.IsSelfTestSession("pid-10432"));
        Assert.False(AgentsPageViewModel.IsSelfTestSession("sess_abc123"));
    }
}
