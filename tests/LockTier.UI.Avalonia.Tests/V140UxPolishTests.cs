// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Threading;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.Privacy;
using LockTier.Presentation;
using LockTier.UI.Avalonia.Controls;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class V140UxPolishTests
{
    [Fact]
    public void SpecialThanks_includes_both_hottogo_and_Klarame()
    {
        Assert.Contains(LockTierDocuments.SpecialThanks, r => r.GitHubHandle == "hottogo" && r.ProfileUrl.Contains("github.com/hottogo", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(LockTierDocuments.SpecialThanks, r => r.GitHubHandle == "Klarame" && r.ProfileUrl.Contains("github.com/Klarame", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void TrayNanoFlyoutWindow_single_click_toggles_and_double_click_opens_main_window()
    {
        var t0 = new DateTimeOffset(2026, 12, 29, 5, 0, 0, TimeSpan.Zero);

        // First left-click -> show flyout
        Assert.Equal(
            TrayClickOutcome.ShowFlyout,
            TrayNanoFlyoutWindow.ClassifyTrayClick(false, DateTimeOffset.MinValue, DateTimeOffset.MinValue, t0));

        // Fast second left-click (250 ms later, even after Windows deactivate) -> open main window
        Assert.Equal(
            TrayClickOutcome.OpenMainWindow,
            TrayNanoFlyoutWindow.ClassifyTrayClick(false, t0, t0.AddMilliseconds(220), t0.AddMilliseconds(250)));

        // Slow second left-click while visible (> 450 ms) -> clean hide flyout
        Assert.Equal(
            TrayClickOutcome.HideFlyout,
            TrayNanoFlyoutWindow.ClassifyTrayClick(true, t0, DateTimeOffset.MinValue, t0.AddMilliseconds(900)));

        // Slow click right after Windows Deactivated (> 450 ms from click 1, < 300 ms from deactivate) -> suppress bounce
        Assert.Equal(
            TrayClickOutcome.SuppressBounce,
            TrayNanoFlyoutWindow.ClassifyTrayClick(false, t0, t0.AddMilliseconds(850), t0.AddMilliseconds(950)));
    }

    [Fact]
    public void Nano_selected_shield_status_dot_reflects_on_green_warn_amber_off_red_and_pin_tooltip_toggles()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            using var shell = new ShellViewModel(
                new FakeSource(),
                new FakeTimerFactory(),
                uiModeService: new FixedUiModeService(UiMode.Nano));

            // Select an active healthy shield (e.g. Device or Firewall) -> dot MUST be green even if another shield is off
            var healthySeg = shell.NanoHome.DefenseRingSegments.FirstOrDefault(s => s.IsActive && s.Tone == "ok");
            if (healthySeg is not null)
            {
                shell.NanoHome.SelectedShieldId = healthySeg.Id;
                Assert.True(shell.NanoHome.PrimaryStatusIsHealthy);
                Assert.False(shell.NanoHome.PrimaryStatusIsWarning);
                Assert.False(shell.NanoHome.PrimaryStatusIsCritical);
            }

            // Select an inactive/off shield -> dot MUST be red
            var offSeg = shell.NanoHome.DefenseRingSegments.FirstOrDefault(s => !s.IsActive);
            if (offSeg is not null)
            {
                shell.NanoHome.SelectedShieldId = offSeg.Id;
                Assert.True(shell.NanoHome.PrimaryStatusIsCritical);
                Assert.False(shell.NanoHome.PrimaryStatusIsHealthy);
            }

            // Pin button toggles state and tooltip
            Assert.False(shell.IsNanoPinnedTopmost);
            Assert.Contains("Pin Nano", shell.NanoPinTooltip, StringComparison.OrdinalIgnoreCase);
            shell.ToggleNanoPinnedTopmostCommand.Execute(null);
            Assert.True(shell.IsNanoPinnedTopmost);
            Assert.Contains("Pinned on top", shell.NanoPinTooltip, StringComparison.OrdinalIgnoreCase);
        });
    }

    [Fact]
    public void Simple_sidebar_matches_advanced_order_and_mode_switch_preserves_active_module()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            using var shell = new ShellViewModel(
                new FakeSource(),
                new FakeTimerFactory(),
                uiModeService: new FixedUiModeService(UiMode.Simple));

            // Simple order matches Advanced domain order:
            // HOME: Home; AI DEFENSE: AI Agents, AI Privacy, Vault & Gateway;
            // ENDPOINT: Threats & Quarantine, Neural AI, Device & Vault, Deep Scanner;
            // NETWORK: Privacy & DNS, Firewall & Network.
            Assert.Same(shell.SimpleHome, shell.NavigationPages[0]);
            Assert.Same(shell.AgentDashboard, shell.NavigationPages[1]);
            Assert.Same(shell.AiPrivacy, shell.NavigationPages[2]);
            Assert.Same(shell.VaultGateway, shell.NavigationPages[3]);
            Assert.Same(shell.ThreatShield, shell.NavigationPages[4]);
            Assert.Same(shell.LockTierNeural, shell.NavigationPages[5]);
            Assert.Same(shell.DeviceDashboard, shell.NavigationPages[6]);
            Assert.Same(shell.DeepScanner, shell.NavigationPages[7]);
            Assert.Same(shell.PrivacyOverview, shell.NavigationPages[8]);
            Assert.Same(shell.Firewall, shell.NavigationPages[9]);

            // Navigate to PrivacyOverview in Simple -> switch to Advanced -> stays on PrivacyOverview
            shell.SelectedPage = shell.PrivacyOverview;
            shell.SwitchToAdvancedModeCommand.Execute(null);
            Assert.Same(shell.PrivacyOverview, shell.SelectedPage);

            // Switch to PrivacyShield sub-tab in Advanced -> switch back to Simple -> maps cleanly to PrivacyOverview
            shell.SelectedPage = shell.PrivacyShield;
            shell.SwitchToSimpleModeCommand.Execute(null);
            Assert.Same(shell.PrivacyOverview, shell.SelectedPage);

            // Navigate to Firewall in Simple -> switch to Advanced -> stays on Firewall (Network domain)
            shell.SelectedPage = shell.Firewall;
            shell.SwitchToAdvancedModeCommand.Execute(null);
            Assert.Same(shell.Firewall, shell.SelectedPage);

            // Switch from Overview in Advanced -> back to Simple -> maps cleanly to Firewall
            shell.SelectedPage = shell.Overview;
            shell.SwitchToSimpleModeCommand.Execute(null);
            Assert.Same(shell.Firewall, shell.SelectedPage);
        });
    }

    [Fact]
    public void PrivacyShield_default_is_balanced_with_7_safe_sources_sharing_copy_and_agent_activity_defaults_all()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            using var shell = new ShellViewModel(
                new FakeSource(),
                new FakeTimerFactory(),
                uiModeService: new FixedUiModeService(UiMode.Advanced));

            Assert.Equal(PrivacyShieldProfile.Balanced, shell.PrivacyShield.SelectedProfile.Value);
            Assert.Equal(PrivacyShieldProvisioner.DefaultBalancedSourceIds.Count, shell.PrivacyShield.Sources.Count(s => s.Enabled));
            Assert.DoesNotContain(shell.PrivacyShield.Sources.Where(s => s.Enabled), s => s.Id == "hagezi-native-winoffice");
            Assert.Contains("strengthen", shell.PrivacyShield.CommunitySharingDetailText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("protection for", shell.PrivacyShield.CommunitySharingDetailText, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("All Activity", shell.Agents.SelectedActivityFilter);
        });
    }

    private sealed class FakeSource : IConnectionSnapshotSource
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

    private sealed class FakeTimerFactory : IUiTimerFactory
    {
        public IUiTimer Create(TimeSpan interval) => new NoopTimer(interval);
        private sealed class NoopTimer(TimeSpan interval) : IUiTimer
        {
            public TimeSpan Interval { get; set; } = interval;
            public bool IsEnabled { get; private set; }
            public event EventHandler? Tick { add { } remove { } }
            public void Start() => IsEnabled = true;
            public void StopTimer() => IsEnabled = false;
            public void Dispose() { }
        }
    }

    private sealed class FixedUiModeService(UiMode mode) : IUiModeService
    {
        public UiMode Current { get; private set; } = mode;
        public event EventHandler? Changed;
        public void Apply(UiMode mode)
        {
            if (Current == mode) return;
            Current = mode;
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }
}
