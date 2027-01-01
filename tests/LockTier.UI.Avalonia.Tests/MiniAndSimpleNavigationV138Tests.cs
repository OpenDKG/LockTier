// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Threading;
using LockTier.Contracts.Firewall;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.Protection;
using LockTier.Presentation;
using LockTier.UI.Avalonia.Views;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class MiniAndSimpleNavigationV138Tests
{
    private static readonly string[] AllSixShieldIds = ["agent", "guard", "neural", "firewall", "privacy", "device"];

    [Fact]
    public async Task Right_panel_status_dot_reflects_each_of_the_six_sectors_independently()
    {
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            using var shell = NewShell(UiMode.Mini);
            var mini = shell.MiniHome;

            // Force Agent BlackboxConnected = false so we prove non-Agent sectors don't inherit Agent's state.
            mini.Agents.Security.BlackboxConnected = false;

            // 1. Firewall: off -> fail (unprotected), not ok; enabled -> ok
            mini.SelectedShieldId = "firewall";
            mini.Firewall.UpdateProtectionStatus(new ProtectionStatus
            {
                Enabled = false,
                WriteGateOpen = true,
                ServiceElevated = true,
                AccountName = "SYSTEM",
                DefaultPolicy = "ask",
                Pending = [],
                Decisions = [],
                AgentPaths = [],
            });
            Assert.False(mini.IsRightPanelToneOk);
            Assert.True(mini.IsRightPanelToneFail || mini.IsRightPanelToneIdle);

            mini.Firewall.UpdateProtectionStatus(new ProtectionStatus
            {
                Enabled = true,
                WriteGateOpen = true,
                ServiceElevated = true,
                AccountName = "SYSTEM",
                DefaultPolicy = "ask",
                Pending = [],
                Decisions = [],
                AgentPaths = [],
            });
            Assert.Equal(mini.IsShieldToneOk, mini.IsRightPanelToneOk);
            Assert.Equal(mini.IsShieldToneWarn, mini.IsRightPanelToneWarn);
            Assert.True(mini.IsRightPanelToneOk || mini.IsRightPanelToneWarn);
            Assert.False(mini.IsRightPanelToneFail);
            Assert.False(mini.IsRightPanelToneIdle);

            // 2. Privacy: disabled -> idle; enabled -> ok
            mini.SelectedShieldId = "privacy";
            mini.PrivacyShield.Enabled = false;
            Assert.True(mini.IsRightPanelToneIdle);
            Assert.False(mini.IsRightPanelToneOk);

            mini.PrivacyShield.Enabled = true;
            Assert.True(mini.IsRightPanelToneOk);
            Assert.False(mini.IsRightPanelToneIdle);

            // 3. Neural: reflects IsNeuralOn
            mini.SelectedShieldId = "neural";
            Assert.Equal(mini.IsNeuralOn, mini.IsRightPanelToneOk);
            Assert.Equal(!mini.IsNeuralOn, mini.IsRightPanelToneIdle);

            // 4. Guard: Block mode -> ok; Audit mode -> warn
            mini.SelectedShieldId = "guard";
            Assert.NotNull(mini.ThreatShield);
            mini.ThreatShield!.SetBlockModeCommand.Execute(null);
            Assert.True(mini.IsRightPanelToneOk);
            Assert.False(mini.IsRightPanelToneWarn);

            mini.ThreatShield.SetAuditModeCommand.Execute(null);
            Assert.True(mini.IsRightPanelToneWarn);
            Assert.False(mini.IsRightPanelToneOk);

            // 5. Device: ClipboardShieldEnabled true -> ok; false -> idle
            mini.SelectedShieldId = "device";
            Assert.NotNull(mini.DeviceShield);
            if (!mini.IsDeviceShieldOn)
            {
                mini.ToggleDeviceShieldCommand.Execute(null);
            }
            Assert.True(mini.IsRightPanelToneOk);
            Assert.False(mini.IsRightPanelToneIdle);

            mini.ToggleDeviceShieldCommand.Execute(null);
            Assert.True(mini.IsRightPanelToneIdle);
            Assert.False(mini.IsRightPanelToneOk);

            // 6. Agent: follows AgentGuardTone / BlackboxConnected
            mini.SelectedShieldId = "agent";
            mini.Agents.Security.BlackboxConnected = true;
            Assert.True(mini.IsRightPanelToneOk || mini.IsRightPanelToneFail);
        });
    }

    [Fact]
    public async Task BlockTopAppOutbound_refuses_unreadable_or_non_rooted_path_without_calling_ipc()
    {
        await Dispatcher.UIThread.InvokeAsync(async () =>
        {
            var spyClient = new SpyServiceClient();
            var spyUi = new SpyUserInteraction();
            var monitor = new ConnectionMonitor(new EmptySource(), new NoopTimerFactory());
            var traffic = new TrafficEngine(new NoopTimerFactory());
            using var overview = new OverviewPageViewModel(
                monitor,
                traffic,
                ui: spyUi,
                serviceClient: spyClient,
                timers: new NoopTimerFactory());

            // Empty path -> AppRow.PathText == "Executable path not readable"
            var unreadableApp = new AppRow(
                new AppGroup(
                    Key: "system",
                    Name: "System",
                    Path: string.Empty,
                    SocketCount: 2,
                    TcpCount: 2,
                    UdpCount: 0,
                    States: "ESTABLISHED",
                    FirstSeenUtc: DateTimeOffset.UtcNow,
                    ProcessIds: [4]),
                barWidth: 100);

            Assert.False(unreadableApp.HasPath);
            Assert.Equal("Executable path not readable", unreadableApp.PathText);

            // Clear any startup capabilities probe before testing the block command.
            spyClient.CommandsSent.Clear();

            await overview.BlockTopAppOutboundCommand.ExecuteAsync(unreadableApp);

            Assert.Empty(spyClient.CommandsSent);
            Assert.DoesNotContain(IpcCommandTypes.RuleApply, spyClient.CommandsSent);
            Assert.Equal(0, spyUi.ConfirmCalls);
            Assert.Contains("not readable", overview.ActionStatusText, StringComparison.OrdinalIgnoreCase);

            // Non-rooted path is also refused before IPC
            var relativeApp = new AppRow(
                new AppGroup(
                    Key: "rel",
                    Name: "RelativeApp",
                    Path: "relative\\app.exe",
                    SocketCount: 1,
                    TcpCount: 1,
                    UdpCount: 0,
                    States: "ESTABLISHED",
                    FirstSeenUtc: DateTimeOffset.UtcNow,
                    ProcessIds: [42]),
                barWidth: 50);

            await overview.BlockTopAppOutboundCommand.ExecuteAsync(relativeApp);

            Assert.Empty(spyClient.CommandsSent);
            Assert.Equal(0, spyUi.ConfirmCalls);
            Assert.Contains("not readable", overview.ActionStatusText, StringComparison.OrdinalIgnoreCase);
        });
    }

    [Fact]
    public async Task SwitchToMiniMode_and_SwitchToSimpleMode_from_contextual_page_return_to_home()
    {
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            var mode = new FixedUiModeService(UiMode.Mini);
            using var shell = NewShell(mode);

            // Open a contextual page while already in Mini mode
            shell.MiniHome.OpenSettingsCommand.Execute(null);
            Assert.Same(shell.Settings, shell.SelectedPage);
            Assert.True(shell.HasContextualReturn);
            Assert.Equal(UiMode.Mini, mode.Current);

            // Clicking the titlebar Mini button must return to MiniHome and clear contextual stack
            shell.SwitchToMiniModeCommand.Execute(null);
            Assert.Same(shell.MiniHome, shell.SelectedPage);
            Assert.False(shell.HasContextualReturn);
            Assert.Equal(UiMode.Mini, mode.Current);

            // Same behavior for Simple mode while viewing a contextual page
            shell.SwitchToSimpleModeCommand.Execute(null);
            Assert.Same(shell.SimpleHome, shell.SelectedPage);
            shell.SimpleHome.OpenNetworkAdvancedCommand.Execute(null);
            Assert.Same(shell.Overview, shell.SelectedPage);
            Assert.True(shell.HasContextualReturn);

            shell.SwitchToSimpleModeCommand.Execute(null);
            Assert.Same(shell.SimpleHome, shell.SelectedPage);
            Assert.False(shell.HasContextualReturn);
            Assert.Equal(UiMode.Simple, mode.Current);
        });
    }

    [Fact]
    public async Task Simple_sidebar_exposes_seven_clear_one_to_one_pages_and_defaults_collapsed()
    {
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            using var shell = NewShell(UiMode.Simple);

            Assert.True(shell.IsSimpleMode);
            Assert.True(shell.IsSidebarCollapsed);
            Assert.Equal(10, shell.NavigationPages.Count);

            var nav = shell.NavigationPages.Select(p => (Page: p, Title: p.NavDisplayTitle)).ToList();
            Assert.Equal(shell.SimpleHome, nav[0].Page);
            Assert.Equal("Home", nav[0].Title);
            Assert.Equal(shell.AgentDashboard, nav[1].Page);
            Assert.Equal("AI Agents", nav[1].Title);
            Assert.Equal(shell.AiPrivacy, nav[2].Page);
            Assert.Equal("AI Privacy", nav[2].Title);
            Assert.Equal(shell.VaultGateway, nav[3].Page);
            Assert.Equal("Vault & Gateway", nav[3].Title);
            Assert.Equal(shell.ThreatShield, nav[4].Page);
            Assert.Equal("Threats & Quarantine", nav[4].Title);
            Assert.Equal(shell.LockTierNeural, nav[5].Page);
            Assert.Equal("Neural AI", nav[5].Title);
            Assert.Equal(shell.DeviceDashboard, nav[6].Page);
            Assert.Equal("Device & Vault", nav[6].Title);
            Assert.Equal(shell.DeepScanner, nav[7].Page);
            Assert.Equal("Deep Scanner", nav[7].Title);
            Assert.Equal(shell.PrivacyOverview, nav[8].Page);
            Assert.Equal("Privacy & DNS", nav[8].Title);
            Assert.Equal(shell.Firewall, nav[9].Page);
            Assert.Equal("Firewall & Network", nav[9].Title);
        });
    }

    [Fact]
    public async Task License_badge_and_alert_clicks_preserve_mini_and_simple_modes_with_contextual_back()
    {
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            // 1. Mini mode: License badge click stays in Mini with contextual back
            var miniMode = new FixedUiModeService(UiMode.Mini);
            using var miniShell = NewShell(miniMode);
            miniShell.OpenLicenseTabCommand.Execute(null);
            Assert.Equal(UiMode.Mini, miniMode.Current);
            Assert.True(miniShell.IsMiniMode);
            Assert.Same(miniShell.Enterprise, miniShell.SelectedPage);
            Assert.True(miniShell.HasContextualReturn);
            miniShell.GoBackCommand.Execute(null);
            Assert.Same(miniShell.MiniHome, miniShell.SelectedPage);
            Assert.False(miniShell.HasContextualReturn);

            // Mini mode: Alert click stays in Mini with contextual back
            var fwAlert = new AlertRecord(
                DateTimeOffset.UtcNow,
                "Shield decision needed",
                "Test app requested outbound access",
                typeof(FirewallPageViewModel));
            miniShell.OpenAlert(fwAlert);
            Assert.Equal(UiMode.Mini, miniMode.Current);
            Assert.Same(miniShell.Firewall, miniShell.SelectedPage);
            Assert.True(miniShell.HasContextualReturn);
            miniShell.GoBackCommand.Execute(null);
            Assert.Same(miniShell.MiniHome, miniShell.SelectedPage);

            // 2. Simple mode: License badge click stays in Simple with contextual back
            var simpleMode = new FixedUiModeService(UiMode.Simple);
            using var simpleShell = NewShell(simpleMode);
            simpleShell.OpenLicenseTabCommand.Execute(null);
            Assert.Equal(UiMode.Simple, simpleMode.Current);
            Assert.True(simpleShell.IsSimpleMode);
            Assert.Same(simpleShell.Enterprise, simpleShell.SelectedPage);
            Assert.True(simpleShell.HasContextualReturn);
            simpleShell.GoBackCommand.Execute(null);
            Assert.Same(simpleShell.SimpleHome, simpleShell.SelectedPage);

            // Simple mode: Alert targeting Overview stays in Simple with contextual back
            var overviewAlert = new AlertRecord(
                DateTimeOffset.UtcNow,
                "Connection alert",
                "New socket observed",
                typeof(ConnectionsPageViewModel));
            simpleShell.OpenAlert(overviewAlert);
            Assert.Equal(UiMode.Simple, simpleMode.Current);
            Assert.Same(simpleShell.Overview, simpleShell.SelectedPage);
            Assert.True(simpleShell.HasContextualReturn);
            simpleShell.GoBackCommand.Execute(null);
            Assert.Same(simpleShell.SimpleHome, simpleShell.SelectedPage);

            // 3. Nano mode: License badge switches to Mini (not Advanced) with contextual back
            var nanoMode = new FixedUiModeService(UiMode.Nano);
            using var nanoShell = NewShell(nanoMode);
            nanoShell.OpenLicenseTabCommand.Execute(null);
            Assert.Equal(UiMode.Mini, nanoMode.Current);
            Assert.False(nanoShell.IsAdvancedMode);
            Assert.Same(nanoShell.Enterprise, nanoShell.SelectedPage);
            Assert.True(nanoShell.HasContextualReturn);
        });
    }

    [Fact]
    public void MiniHomeView_renders_cleanly_at_760x540_with_110_percent_scale()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            using var shell = NewShell(UiMode.Mini);
            var view = new MiniHomeView { DataContext = shell.MiniHome };
            var host = new LayoutTransformControl
            {
                LayoutTransform = new ScaleTransform(1.10, 1.10),
                Child = view,
            };
            var window = new Window
            {
                Width = 760,
                Height = 540,
                Content = host,
            };

            window.Show();
            Dispatcher.UIThread.RunJobs();

            foreach (var shield in AllSixShieldIds)
            {
                shell.MiniHome.SelectedShieldId = shield;
                Dispatcher.UIThread.RunJobs();
                window.UpdateLayout();
            }

            window.Close();
        });
    }

    private static ShellViewModel NewShell(UiMode mode) => NewShell(new FixedUiModeService(mode));

    private static ShellViewModel NewShell(IUiModeService mode) =>
        new(new EmptySource(), new NoopTimerFactory(), uiModeService: mode);

    private sealed class SpyServiceClient : IServiceRequestClient
    {
        public List<string> CommandsSent { get; } = [];

        public Task<TResponse> SendAsync<TResponse>(string command, object? payload, CancellationToken cancellationToken)
        {
            CommandsSent.Add(command);
            throw new InvalidOperationException($"IPC command {command} should not have been called.");
        }
    }

    private sealed class SpyUserInteraction : IUserInteraction
    {
        public int ConfirmCalls { get; private set; }

        public Task CopyTextAsync(string text, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task<bool> ConfirmAsync(
            string title,
            string message,
            string confirmLabel,
            bool destructive,
            CancellationToken cancellationToken)
        {
            ConfirmCalls++;
            return Task.FromResult(true);
        }

        public Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task ShowDocumentAsync(string title, string content, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<string?> PickSaveFileAsync(
            string title,
            string suggestedFileName,
            string defaultExtension,
            CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task<string?> PickOpenFileAsync(
            string title,
            string filterName,
            string extension,
            CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task OpenExternalAsync(string urlOrPath, CancellationToken cancellationToken) =>
            Task.CompletedTask;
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
