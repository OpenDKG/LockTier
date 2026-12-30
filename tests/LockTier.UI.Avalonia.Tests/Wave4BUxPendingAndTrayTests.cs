// SPDX-License-Identifier: GPL-3.0-or-later
using System.Reflection;
using Avalonia.Threading;
using LockTier.Contracts.Firewall;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.Protection;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class Wave4BUxPendingAndTrayTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 30, 22, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task PendingSummaryText_and_HasInactivePending_reflect_active_and_inactive_counts()
    {
        var client = new PendingFirewallClient(
        [
            Pending("active1.exe", isConnected: true),
            Pending("active2.exe", isConnected: true),
            Pending("ended1.exe", isConnected: false),
        ]);
        var ui = new RecordingInteraction(confirmResult: true);
        using var page = new FirewallPageViewModel(client, ui);

        await WaitUntilAsync(() => page.PendingCount == 3);

        Assert.Equal(2, page.ActivePendingCount);
        Assert.Equal(1, page.InactivePendingCount);
        Assert.True(page.HasInactivePending);
        Assert.Equal("2 active · 3 pending", page.PendingSummaryText);
        Assert.True(page.DismissInactivePendingCommand.CanExecute(null));
        Assert.True(page.DismissAllPendingCommand.CanExecute(null));

        // When all pending rows are active, summary simplifies to "{PendingCount} pending"
        client.ReplacePending([Pending("active1.exe", isConnected: true)]);
        await page.RefreshCommand.ExecuteAsync(null);

        Assert.Equal(1, page.PendingCount);
        Assert.Equal(1, page.ActivePendingCount);
        Assert.Equal(0, page.InactivePendingCount);
        Assert.False(page.HasInactivePending);
        Assert.Equal("1 pending", page.PendingSummaryText);
        Assert.False(page.DismissInactivePendingCommand.CanExecute(null));
        Assert.True(page.DismissAllPendingCommand.CanExecute(null));
    }

    [Fact]
    public async Task DismissInactivePendingCommand_dismisses_only_disconnected_rows_without_confirmation()
    {
        var client = new PendingFirewallClient(
        [
            Pending("active.exe", isConnected: true),
            Pending("ended1.exe", isConnected: false),
            Pending("ended2.exe", isConnected: false),
        ]);
        var ui = new RecordingInteraction(confirmResult: true);
        using var page = new FirewallPageViewModel(client, ui);

        await WaitUntilAsync(() => page.PendingCount == 3);

        await page.DismissInactivePendingCommand.ExecuteAsync(null);

        Assert.Equal(0, ui.ConfirmCalls);
        Assert.Equal(2, client.DismissedPaths.Count);
        Assert.Contains(@"C:\Tools\ended1.exe", client.DismissedPaths, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(@"C:\Tools\ended2.exe", client.DismissedPaths, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(@"C:\Tools\active.exe", client.DismissedPaths, StringComparer.OrdinalIgnoreCase);

        Assert.Equal(1, page.PendingCount);
        Assert.Equal(1, page.ActivePendingCount);
        Assert.Equal(0, page.InactivePendingCount);
        Assert.False(page.HasInactivePending);
        Assert.Equal("1 pending", page.PendingSummaryText);
    }

    [Fact]
    public async Task DismissAllPendingCommand_confirms_only_when_more_than_five_items()
    {
        var sixPending = Enumerable.Range(1, 6)
            .Select(i => Pending($"app{i}.exe", isConnected: i <= 2))
            .ToList();
        var client = new PendingFirewallClient(sixPending);
        var ui = new RecordingInteraction(confirmResult: false);
        using var page = new FirewallPageViewModel(client, ui);

        await WaitUntilAsync(() => page.PendingCount == 6);

        // Cancel confirmation -> nothing dismissed
        await page.DismissAllPendingCommand.ExecuteAsync(null);
        Assert.Equal(1, ui.ConfirmCalls);
        Assert.Empty(client.DismissedPaths);
        Assert.Equal(6, page.PendingCount);

        // Approve confirmation -> all 6 dismissed
        ui.ConfirmResult = true;
        await page.DismissAllPendingCommand.ExecuteAsync(null);
        Assert.Equal(2, ui.ConfirmCalls);
        Assert.Equal(6, client.DismissedPaths.Count);
        Assert.Equal(0, page.PendingCount);
        Assert.False(page.HasPending);
    }

    [Fact]
    public async Task ShellViewModel_SetPresentationVisible_false_enables_Agents_tray_monitoring_from_Firewall_and_Settings()
    {
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            var timers = new RecordingTimerFactory();
            using var shell = new ShellViewModel(
                new EmptySource(),
                timers,
                uiModeService: new FixedUiModeService());
            shell.Start();

            Assert.Equal(TimeSpan.FromSeconds(15), ShellViewModel.TrayProtectionPollInterval);
            Assert.Contains(timers.Timers, t => t.Interval == TimeSpan.FromSeconds(15));

            var trayMonitoringField = typeof(AgentsPageViewModel).GetField(
                "_trayMonitoring",
                BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(trayMonitoringField);

            // Minimize while on Firewall tab
            shell.SelectedPage = shell.Firewall;
            shell.SetPresentationVisible(false);
            Assert.True((bool)trayMonitoringField!.GetValue(shell.Agents)!);

            // Restore window -> tray monitoring turns off
            shell.SetPresentationVisible(true);
            Assert.False((bool)trayMonitoringField.GetValue(shell.Agents)!);

            // Minimize while on Settings tab
            shell.SelectedPage = shell.Settings;
            shell.SetPresentationVisible(false);
            Assert.True((bool)trayMonitoringField.GetValue(shell.Agents)!);
        });
    }

    private static ProtectionPendingApp Pending(string name, bool isConnected) => new()
    {
        AppPath = @"C:\Tools\" + name,
        AppName = name,
        SocketCount = 1,
        FirstObservedUtc = Now.AddMinutes(-5),
        IsConnected = isConnected,
        LastSeenUtc = Now.AddMinutes(-1),
        LatestConnectionFirstObservedUtc = Now.AddMinutes(-5),
    };

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!condition() && DateTime.UtcNow < deadline)
        {
            await Task.Delay(10);
        }

        Assert.True(condition(), "condition was not reached before the deadline");
    }

    private sealed class PendingFirewallClient(IEnumerable<ProtectionPendingApp> initialPending) : IServiceRequestClient
    {
        private List<ProtectionPendingApp> _pending = initialPending.ToList();

        public List<string> DismissedPaths { get; } = [];

        public void ReplacePending(IEnumerable<ProtectionPendingApp> items) =>
            _pending = items.ToList();

        public Task<TResponse> SendAsync<TResponse>(string commandType, object? payload, CancellationToken cancellationToken)
        {
            object response = commandType switch
            {
                IpcCommandTypes.RulesQuery => new FirewallRulesSnapshot
                {
                    Capability = new FirewallCapabilityReport
                    {
                        Status = FirewallCapabilityStatus.Available,
                        ManagedRulesReadable = true,
                        ManagedRuleCount = 0,
                        Reason = "Test firewall ready.",
                    },
                    WritesEnabled = true,
                    Rules = [],
                },
                IpcCommandTypes.ProtectionStatus => BuildStatus(),
                IpcCommandTypes.ProtectionDismiss => HandleDismiss((ProtectionDismissRequest)payload!),
                _ => throw new InvalidOperationException($"Unexpected command: {commandType}"),
            };

            return Task.FromResult((TResponse)response);
        }

        private ProtectionStatus HandleDismiss(ProtectionDismissRequest request)
        {
            DismissedPaths.Add(request.AppPath);
            _pending.RemoveAll(item => string.Equals(item.AppPath, request.AppPath, StringComparison.OrdinalIgnoreCase));
            return BuildStatus();
        }

        private ProtectionStatus BuildStatus() => new()
        {
            Enabled = true,
            ServiceElevated = true,
            WriteGateOpen = true,
            AccountName = "LocalSystem",
            DefaultPolicy = "ask",
            Pending = _pending.ToArray(),
            Decisions = [],
            AgentPaths = [],
        };
    }

    private sealed class RecordingInteraction(bool confirmResult) : IUserInteraction
    {
        public bool ConfirmResult { get; set; } = confirmResult;

        public int ConfirmCalls { get; private set; }

        public Task<bool> ConfirmAsync(string title, string message, string confirmLabel, bool destructive, CancellationToken cancellationToken)
        {
            ConfirmCalls++;
            return Task.FromResult(ConfirmResult);
        }

        public Task<string?> PickOpenFileAsync(string title, string defaultExtension, string filterLabel, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task<string?> PickSaveFileAsync(string suggestedFileName, string defaultExtension, string filterLabel, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task ShowDocumentAsync(string title, string markdown, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task CopyTextAsync(string text, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task OpenExternalAsync(string url, CancellationToken cancellationToken) => Task.CompletedTask;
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

    private sealed class RecordingTimerFactory : IUiTimerFactory
    {
        public List<RecordingTimer> Timers { get; } = [];

        public IUiTimer Create(TimeSpan interval)
        {
            var timer = new RecordingTimer(interval);
            Timers.Add(timer);
            return timer;
        }

        public sealed class RecordingTimer(TimeSpan interval) : IUiTimer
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
