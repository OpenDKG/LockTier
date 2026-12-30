// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using LockTier.Contracts.Ipc;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class Wave2BServiceRuntimeGuardsUiTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "locktier-ui-w2b-" + Guid.NewGuid().ToString("N"));

    public Wave2BServiceRuntimeGuardsUiTests()
    {
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_dir))
            {
                Directory.Delete(_dir, recursive: true);
            }
        }
        catch
        {
        }
    }

    [Fact]
    public async Task ServiceMode_enters_ipc_consumer_mode_with_zero_local_watchers_and_ingests_and_acks_events()
    {
        var fakeClient = new FakeRuntimeGuardsServiceClient();
        fakeClient.PendingEvents.Add(new RuntimeGuardEventDto(
            Id: "rg-1",
            TimestampUtc: DateTimeOffset.UtcNow,
            Guard: "worm",
            Indicator: "ioc:behavior:lan-lateral:dropper",
            Category: "security:malware",
            Decision: "FLAGGED",
            SourceLabel: "Worm Guard (dropper)",
            Detail: "Suspected LAN lateral movement across 3 hosts.",
            FilePath: @"C:\Users\alice\AppData\Local\Temp\dropper.exe",
            Sha256: null,
            Severity: "critical",
            Acknowledged: false));

        var modeStore = new LockTierGuardModeStore(Path.Combine(_dir, "mode.json"));
        var auditStore = new ThreatShieldAuditStore(Path.Combine(_dir, "audit.json"));
        var quarantineStore = new LocalQuarantineStore(Path.Combine(_dir, "quarantine"));
        var clipboardStore = new ClipboardShieldSettingsStore(Path.Combine(_dir, "clipboard.json"));

        using var vm = new ThreatShieldPageViewModel(
            modeStore: modeStore,
            auditStore: auditStore,
            enableDownloadsWatcher: true,
            downloadsPath: _dir,
            quarantineStore: quarantineStore,
            clipboardSettingsStore: clipboardStore,
            serviceClient: fakeClient);

        await vm.RuntimeGuardsInitializationTask;

        Assert.True(vm.IsServiceRuntimeGuardsActive);
        Assert.Equal("24/7 Service Active", vm.RuntimeGuardsHostBadge);
        Assert.Null(vm.DownloadsWatcherForTests);
        Assert.Null(vm.RansomwareWatcherForTests);
        Assert.True(vm.IsDownloadsWatching);

        // Verify Desktop pushed configuration, polled events, recorded the hit, and acknowledged it.
        Assert.Contains(IpcCommandTypes.RuntimeGuardsStatus, fakeClient.CommandsSent);
        Assert.Contains(IpcCommandTypes.RuntimeGuardsConfigure, fakeClient.CommandsSent);
        Assert.Contains(IpcCommandTypes.RuntimeGuardsEvents, fakeClient.CommandsSent);
        Assert.Contains(IpcCommandTypes.RuntimeGuardsAcknowledge, fakeClient.CommandsSent);
        Assert.Contains("rg-1", fakeClient.AcknowledgedIds);

        var snapshot = auditStore.GetSnapshot();
        Assert.Contains(snapshot.RecentHits, h =>
            string.Equals(h.Indicator, "ioc:behavior:lan-lateral:dropper", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(h.Decision, "FLAGGED", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void PortableMode_without_service_client_runs_local_fallback_watchers_normally()
    {
        var modeStore = new LockTierGuardModeStore(Path.Combine(_dir, "mode-local.json"));
        var auditStore = new ThreatShieldAuditStore(Path.Combine(_dir, "audit-local.json"));
        var quarantineStore = new LocalQuarantineStore(Path.Combine(_dir, "quarantine-local"));
        var clipboardStore = new ClipboardShieldSettingsStore(Path.Combine(_dir, "clipboard-local.json"));

        using var vm = new ThreatShieldPageViewModel(
            modeStore: modeStore,
            auditStore: auditStore,
            enableDownloadsWatcher: true,
            downloadsPath: _dir,
            quarantineStore: quarantineStore,
            clipboardSettingsStore: clipboardStore,
            serviceClient: null);

        Assert.False(vm.IsServiceRuntimeGuardsActive);
        Assert.Equal("Local Session Fallback", vm.RuntimeGuardsHostBadge);
        Assert.NotNull(vm.DownloadsWatcherForTests);
        Assert.NotNull(vm.RansomwareWatcherForTests);
        Assert.True(vm.IsDownloadsWatching);
    }

    private sealed class FakeRuntimeGuardsServiceClient : IServiceRequestClient
    {
        public ConcurrentQueue<string> CommandsSent { get; } = new();
        public List<RuntimeGuardEventDto> PendingEvents { get; } = new();
        public ConcurrentBag<string> AcknowledgedIds { get; } = new();

        public Task<T> SendAsync<T>(string command, object? payload, CancellationToken cancellationToken)
        {
            CommandsSent.Enqueue(command);

            if (command == IpcCommandTypes.RuntimeGuardsStatus)
            {
                var status = new RuntimeGuardsStatusDto(
                    Active: true,
                    IsAiOnly: false,
                    Mode: "audit",
                    AntiRansomwareWatching: true,
                    DownloadsWatching: true,
                    PersistenceActive: true,
                    WormGuardActive: true,
                    WatchedPaths: [],
                    DownloadsPath: null,
                    UnacknowledgedCount: PendingEvents.Count,
                    LatestSequence: PendingEvents.Count,
                    LastPersistenceCheckUtc: DateTimeOffset.UtcNow,
                    LastError: null);
                return Task.FromResult((T)(object)status);
            }

            if (command == IpcCommandTypes.RuntimeGuardsConfigure)
            {
                var cfg = payload as RuntimeGuardsConfigDto;
                var status = new RuntimeGuardsStatusDto(
                    Active: true,
                    IsAiOnly: false,
                    Mode: cfg?.Mode ?? "audit",
                    AntiRansomwareWatching: true,
                    DownloadsWatching: true,
                    PersistenceActive: true,
                    WormGuardActive: true,
                    WatchedPaths: cfg?.WatchedPaths ?? [],
                    DownloadsPath: cfg?.DownloadsPath,
                    UnacknowledgedCount: PendingEvents.Count,
                    LatestSequence: PendingEvents.Count,
                    LastPersistenceCheckUtc: DateTimeOffset.UtcNow,
                    LastError: null);
                return Task.FromResult((T)(object)status);
            }

            if (command == IpcCommandTypes.RuntimeGuardsEvents)
            {
                var response = new RuntimeGuardsEventsResponse(
                    LatestSequence: PendingEvents.Count,
                    Events: PendingEvents.ToArray());
                return Task.FromResult((T)(object)response);
            }

            if (command == IpcCommandTypes.RuntimeGuardsAcknowledge)
            {
                if (payload is RuntimeGuardsAcknowledgeRequest ack && ack.EventIds is not null)
                {
                    foreach (var id in ack.EventIds)
                    {
                        AcknowledgedIds.Add(id);
                    }
                }

                var status = new RuntimeGuardsStatusDto(
                    Active: true,
                    IsAiOnly: false,
                    Mode: "audit",
                    AntiRansomwareWatching: true,
                    DownloadsWatching: true,
                    PersistenceActive: true,
                    WormGuardActive: true,
                    WatchedPaths: [],
                    DownloadsPath: null,
                    UnacknowledgedCount: 0,
                    LatestSequence: PendingEvents.Count,
                    LastPersistenceCheckUtc: DateTimeOffset.UtcNow,
                    LastError: null);
                return Task.FromResult((T)(object)status);
            }

            throw new NotSupportedException($"Unexpected command '{command}'.");
        }
    }
}
