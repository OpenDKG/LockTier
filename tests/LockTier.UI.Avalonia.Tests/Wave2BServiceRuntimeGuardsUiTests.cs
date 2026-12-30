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
            Acknowledged: false,
            Sequence: 1));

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

    [Fact]
    public async Task Pagination_drains_multiple_batches_without_skipping_sequences()
    {
        var fakeClient = new FakeRuntimeGuardsServiceClient();
        for (var i = 1; i <= 250; i++)
        {
            fakeClient.PendingEvents.Add(new RuntimeGuardEventDto(
                Id: $"evt-{i}",
                TimestampUtc: DateTimeOffset.UtcNow,
                Guard: "persistence",
                Indicator: $"persistence:startup:item-{i}",
                Category: "info:startup",
                Decision: "AUDITED",
                SourceLabel: "Persistence Guard",
                Detail: $"Item {i}",
                FilePath: null,
                Sha256: null,
                Severity: "low",
                Acknowledged: false,
                Sequence: i));
        }

        var modeStore = new LockTierGuardModeStore(Path.Combine(_dir, "mode-page.json"));
        var auditStore = new ThreatShieldAuditStore(Path.Combine(_dir, "audit-page.json"));
        var quarantineStore = new LocalQuarantineStore(Path.Combine(_dir, "quarantine-page"));
        var clipboardStore = new ClipboardShieldSettingsStore(Path.Combine(_dir, "clipboard-page.json"));

        using var vm = new ThreatShieldPageViewModel(
            modeStore: modeStore,
            auditStore: auditStore,
            enableDownloadsWatcher: true,
            downloadsPath: _dir,
            quarantineStore: quarantineStore,
            clipboardSettingsStore: clipboardStore,
            serviceClient: fakeClient);

        await vm.RuntimeGuardsInitializationTask;

        // Batch 1 fetched 1..200 (SinceSequence=null), batch 2 fetched 201..250 (SinceSequence=200).
        Assert.Equal(2, fakeClient.EventRequests.Count);
        Assert.Null(fakeClient.EventRequests[0].SinceSequence);
        Assert.Equal(200L, fakeClient.EventRequests[1].SinceSequence);
        Assert.Equal(250, fakeClient.AcknowledgedIds.Distinct().Count());
        Assert.Contains("evt-1", fakeClient.AcknowledgedIds);
        Assert.Contains("evt-200", fakeClient.AcknowledgedIds);
        Assert.Contains("evt-201", fakeClient.AcknowledgedIds);
        Assert.Contains("evt-250", fakeClient.AcknowledgedIds);
    }

    [Fact]
    public async Task ServiceRestart_with_new_InstanceId_resets_cursor_and_deduplicates_replays()
    {
        var instanceA = Guid.NewGuid();
        var instanceB = Guid.NewGuid();
        var fakeClient = new FakeRuntimeGuardsServiceClient { InstanceId = instanceA };
        fakeClient.PendingEvents.Add(new RuntimeGuardEventDto(
            Id: "old-1",
            TimestampUtc: DateTimeOffset.UtcNow,
            Guard: "worm",
            Indicator: "ioc:behavior:lan-lateral:old",
            Category: "security:malware",
            Decision: "FLAGGED",
            SourceLabel: "Worm Guard (old)",
            Detail: "Old lateral movement.",
            FilePath: null,
            Sha256: null,
            Severity: "medium",
            Acknowledged: false,
            Sequence: 50));

        var modeStore = new LockTierGuardModeStore(Path.Combine(_dir, "mode-restart.json"));
        var auditStore = new ThreatShieldAuditStore(Path.Combine(_dir, "audit-restart.json"));
        var quarantineStore = new LocalQuarantineStore(Path.Combine(_dir, "quarantine-restart"));
        var clipboardStore = new ClipboardShieldSettingsStore(Path.Combine(_dir, "clipboard-restart.json"));

        using var vm = new ThreatShieldPageViewModel(
            modeStore: modeStore,
            auditStore: auditStore,
            enableDownloadsWatcher: true,
            downloadsPath: _dir,
            quarantineStore: quarantineStore,
            clipboardSettingsStore: clipboardStore,
            serviceClient: fakeClient);

        await vm.RuntimeGuardsInitializationTask;

        // Simulate service restart: new InstanceId and sequence reset back to 1..2.
        fakeClient.InstanceId = instanceB;
        fakeClient.PendingEvents.Clear();
        fakeClient.PendingEvents.Add(new RuntimeGuardEventDto(
            Id: "post-restart-1",
            TimestampUtc: DateTimeOffset.UtcNow,
            Guard: "worm",
            Indicator: "ioc:behavior:lan-lateral:post1",
            Category: "security:malware",
            Decision: "FLAGGED",
            SourceLabel: "Worm Guard (post1)",
            Detail: "Post-restart event 1.",
            FilePath: null,
            Sha256: null,
            Severity: "medium",
            Acknowledged: false,
            Sequence: 1));
        fakeClient.PendingEvents.Add(new RuntimeGuardEventDto(
            Id: "post-restart-2",
            TimestampUtc: DateTimeOffset.UtcNow,
            Guard: "worm",
            Indicator: "ioc:behavior:lan-lateral:post2",
            Category: "security:malware",
            Decision: "FLAGGED",
            SourceLabel: "Worm Guard (post2)",
            Detail: "Post-restart event 2.",
            FilePath: null,
            Sha256: null,
            Severity: "medium",
            Acknowledged: false,
            Sequence: 2));

        await vm.PollServiceRuntimeGuardEventsOnceAsync(CancellationToken.None);

        var hits = auditStore.GetSnapshot().RecentHits;
        Assert.Equal(1, hits.Count(h => h.Indicator == "ioc:behavior:lan-lateral:post1"));
        Assert.Equal(1, hits.Count(h => h.Indicator == "ioc:behavior:lan-lateral:post2"));

        // Replay the same InstanceId + Id (e.g., if service re-delivers it): must deduplicate.
        fakeClient.ForceReplayPendingEvents = true;
        await vm.PollServiceRuntimeGuardEventsOnceAsync(CancellationToken.None);

        hits = auditStore.GetSnapshot().RecentHits;
        Assert.Equal(1, hits.Count(h => h.Indicator == "ioc:behavior:lan-lateral:post1"));
        Assert.Equal(1, hits.Count(h => h.Indicator == "ioc:behavior:lan-lateral:post2"));
    }

    [Fact]
    public async Task Consecutive_poll_failures_trigger_local_fallback_and_OnServiceReconnected_hands_back_cleanly()
    {
        var fakeClient = new FakeRuntimeGuardsServiceClient();
        var modeStore = new LockTierGuardModeStore(Path.Combine(_dir, "mode-fallback.json"));
        var auditStore = new ThreatShieldAuditStore(Path.Combine(_dir, "audit-fallback.json"));
        var quarantineStore = new LocalQuarantineStore(Path.Combine(_dir, "quarantine-fallback"));
        var clipboardStore = new ClipboardShieldSettingsStore(Path.Combine(_dir, "clipboard-fallback.json"));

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
        Assert.Null(vm.DownloadsWatcherForTests);
        Assert.Null(vm.RansomwareWatcherForTests);

        // Simulate IPC outage: first 2 poll failures stay in service mode; 3rd triggers local fallback.
        fakeClient.FailEventsCalls = true;
        await vm.PollServiceRuntimeGuardEventsOnceAsync(CancellationToken.None);
        Assert.True(vm.IsServiceRuntimeGuardsActive);
        Assert.Null(vm.DownloadsWatcherForTests);

        await vm.PollServiceRuntimeGuardEventsOnceAsync(CancellationToken.None);
        Assert.True(vm.IsServiceRuntimeGuardsActive);
        Assert.Null(vm.DownloadsWatcherForTests);

        await vm.PollServiceRuntimeGuardEventsOnceAsync(CancellationToken.None);
        Assert.False(vm.IsServiceRuntimeGuardsActive);
        Assert.Equal("Local Session Fallback", vm.RuntimeGuardsHostBadge);
        Assert.NotNull(vm.DownloadsWatcherForTests);
        Assert.NotNull(vm.RansomwareWatcherForTests);

        // Service recovers and Shell notifies ThreatShield -> local watchers disposed, service active again.
        fakeClient.FailEventsCalls = false;
        vm.OnServiceReconnected();
        await vm.RuntimeGuardsReconnectTask;

        Assert.True(vm.IsServiceRuntimeGuardsActive);
        Assert.Equal("24/7 Service Active", vm.RuntimeGuardsHostBadge);
        Assert.Null(vm.DownloadsWatcherForTests);
        Assert.Null(vm.RansomwareWatcherForTests);
    }

    [Fact]
    public async Task AiOnly_profile_displays_honest_non_active_badge_and_does_not_poll_events_or_start_local_watchers()
    {
        var fakeClient = new FakeRuntimeGuardsServiceClient { IsAiOnly = true };
        var modeStore = new LockTierGuardModeStore(Path.Combine(_dir, "mode-aionly.json"));
        var auditStore = new ThreatShieldAuditStore(Path.Combine(_dir, "audit-aionly.json"));
        var quarantineStore = new LocalQuarantineStore(Path.Combine(_dir, "quarantine-aionly"));
        var clipboardStore = new ClipboardShieldSettingsStore(Path.Combine(_dir, "clipboard-aionly.json"));

        using var vm = new ThreatShieldPageViewModel(
            modeStore: modeStore,
            auditStore: auditStore,
            enableDownloadsWatcher: true,
            downloadsPath: _dir,
            quarantineStore: quarantineStore,
            clipboardSettingsStore: clipboardStore,
            serviceClient: fakeClient);

        await vm.RuntimeGuardsInitializationTask;

        Assert.True(vm.IsServiceRuntimeGuardsAiOnly);
        Assert.False(vm.IsServiceRuntimeGuardsActive);
        Assert.Equal("AI-Only Profile (Host Guards Off)", vm.RuntimeGuardsHostBadge);
        Assert.NotEqual("24/7 Service Active", vm.RuntimeGuardsHostBadge);
        Assert.Null(vm.DownloadsWatcherForTests);
        Assert.Null(vm.RansomwareWatcherForTests);
        Assert.False(vm.IsDownloadsWatching);
        Assert.DoesNotContain(IpcCommandTypes.RuntimeGuardsEvents, fakeClient.CommandsSent);
        Assert.DoesNotContain(IpcCommandTypes.RuntimeGuardsConfigure, fakeClient.CommandsSent);
    }

    [Fact]
    public async Task AiOnly_profile_polls_and_ingests_recon_events_when_etw_recon_sentinel_is_running()
    {
        var fakeClient = new FakeRuntimeGuardsServiceClient
        {
            IsAiOnly = true,
            EtwReconSentinelAvailable = true,
            EtwReconSentinelRunning = true,
            EtwReconSentinelStatus = "Active (ETW real-time)",
        };
        fakeClient.PendingEvents.Add(new RuntimeGuardEventDto(
            Id: "recon-ai-1",
            TimestampUtc: DateTimeOffset.UtcNow,
            Guard: "recon",
            Indicator: "ioc:behavior:local-recon:node.exe",
            Category: "recon",
            Decision: "FLAGGED",
            SourceLabel: "ETW Recon Sentinel (AI Runtime: node.exe)",
            Detail: "AI harness/runtime 'node.exe' (PID 4242) performed 14 sensitive local recon queries within 10s.",
            FilePath: @"C:\Users\dev\.cursor\node.exe",
            Sha256: null,
            Severity: "high",
            Acknowledged: false,
            Sequence: 1));

        var modeStore = new LockTierGuardModeStore(Path.Combine(_dir, "mode-aionly-etw.json"));
        var auditStore = new ThreatShieldAuditStore(Path.Combine(_dir, "audit-aionly-etw.json"));
        var quarantineStore = new LocalQuarantineStore(Path.Combine(_dir, "quarantine-aionly-etw"));
        var clipboardStore = new ClipboardShieldSettingsStore(Path.Combine(_dir, "clipboard-aionly-etw.json"));

        using var vm = new ThreatShieldPageViewModel(
            modeStore: modeStore,
            auditStore: auditStore,
            enableDownloadsWatcher: true,
            downloadsPath: _dir,
            quarantineStore: quarantineStore,
            clipboardSettingsStore: clipboardStore,
            serviceClient: fakeClient);

        await vm.RuntimeGuardsInitializationTask;

        Assert.True(vm.IsServiceRuntimeGuardsAiOnly);
        Assert.False(vm.IsServiceRuntimeGuardsActive);
        Assert.True(vm.EtwReconSentinelRunning);
        Assert.Contains("Active (ETW real-time)", vm.EtwReconSentinelStatusText, StringComparison.Ordinal);
        Assert.Null(vm.DownloadsWatcherForTests);
        Assert.Null(vm.RansomwareWatcherForTests);
        Assert.DoesNotContain(IpcCommandTypes.RuntimeGuardsConfigure, fakeClient.CommandsSent);
        Assert.Contains(IpcCommandTypes.RuntimeGuardsEvents, fakeClient.CommandsSent);
        Assert.Contains("recon-ai-1", fakeClient.AcknowledgedIds);

        var snapshot = auditStore.GetSnapshot();
        Assert.Contains(snapshot.RecentHits, h =>
            string.Equals(h.Indicator, "ioc:behavior:local-recon:node.exe", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(h.Decision, "FLAGGED", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Service_ransomware_event_dispatches_through_OnRansomwareAlert_and_contains_ransom_note_in_block_mode()
    {
        var notePath = Path.Combine(_dir, "README_FOR_DECRYPT.txt");
        File.WriteAllText(notePath, "All your files have been encrypted.");

        var fakeClient = new FakeRuntimeGuardsServiceClient();
        fakeClient.PendingEvents.Add(new RuntimeGuardEventDto(
            Id: "ransom-1",
            TimestampUtc: DateTimeOffset.UtcNow,
            Guard: "ransomware",
            Indicator: "ioc:behavior:ransomware-note:readme_for_decrypt.txt",
            Category: "security:ransomware",
            Decision: "DETECTED",
            SourceLabel: "Anti-Ransomware Guard (Ransom Note)",
            Detail: "Ransom note dropped in protected folder.",
            FilePath: notePath,
            Sha256: null,
            Severity: "critical",
            Acknowledged: false,
            Sequence: 1));

        var modeStore = new LockTierGuardModeStore(Path.Combine(_dir, "mode-ransom.json"));
        modeStore.SetMode(LockTierGuardModeStore.BlockMode);
        var auditStore = new ThreatShieldAuditStore(Path.Combine(_dir, "audit-ransom.json"));
        var quarantineStore = new LocalQuarantineStore(Path.Combine(_dir, "quarantine-ransom"));
        var clipboardStore = new ClipboardShieldSettingsStore(Path.Combine(_dir, "clipboard-ransom.json"));

        using var vm = new ThreatShieldPageViewModel(
            modeStore: modeStore,
            auditStore: auditStore,
            enableDownloadsWatcher: true,
            downloadsPath: _dir,
            quarantineStore: quarantineStore,
            clipboardSettingsStore: clipboardStore,
            serviceClient: fakeClient);

        await vm.RuntimeGuardsInitializationTask;

        // OnRansomwareAlert ran RansomwareContainment.TryContain in Block mode and quarantined the dropped note.
        Assert.False(File.Exists(notePath));
        Assert.NotEmpty(quarantineStore.GetEntries());
        var snapshot = auditStore.GetSnapshot();
        Assert.Contains(snapshot.RecentHits, h =>
            string.Equals(h.Indicator, "ioc:behavior:ransomware-note:readme_for_decrypt.txt", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(h.Category, "Ransomware", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(h.Decision, "BLOCKED", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task PushUserRuntimeGuardsConfig_does_not_clobber_admin_customized_service_paths()
    {
        var fakeClient = new FakeRuntimeGuardsServiceClient
        {
            PreconfiguredWatchedPaths = [@"D:\AdminProtectedDocs"],
            PreconfiguredDownloadsPath = @"D:\AdminDownloads",
        };
        var modeStore = new LockTierGuardModeStore(Path.Combine(_dir, "mode-admin.json"));
        var auditStore = new ThreatShieldAuditStore(Path.Combine(_dir, "audit-admin.json"));
        var quarantineStore = new LocalQuarantineStore(Path.Combine(_dir, "quarantine-admin"));
        var clipboardStore = new ClipboardShieldSettingsStore(Path.Combine(_dir, "clipboard-admin.json"));

        using var vm = new ThreatShieldPageViewModel(
            modeStore: modeStore,
            auditStore: auditStore,
            enableDownloadsWatcher: true,
            downloadsPath: _dir,
            quarantineStore: quarantineStore,
            clipboardSettingsStore: clipboardStore,
            serviceClient: fakeClient);

        await vm.RuntimeGuardsInitializationTask;

        Assert.NotNull(fakeClient.LastConfigurePayload);
        Assert.Null(fakeClient.LastConfigurePayload!.WatchedPaths);
        Assert.Null(fakeClient.LastConfigurePayload.DownloadsPath);
        Assert.Null(fakeClient.LastConfigurePayload.StartupDirs);
    }

    [Fact]
    public async Task PollServiceRuntimeGuardEventsOnceAsync_serializes_concurrent_polls()
    {
        var fakeClient = new FakeRuntimeGuardsServiceClient
        {
            EventsDelayMs = 80,
        };
        fakeClient.PendingEvents.Add(new RuntimeGuardEventDto(
            Id: "conc-1",
            TimestampUtc: DateTimeOffset.UtcNow,
            Guard: "worm",
            Indicator: "ioc:behavior:lan-lateral:concurrent",
            Category: "security:malware",
            Decision: "FLAGGED",
            SourceLabel: "Worm Guard (concurrent)",
            Detail: "Serialized poll verification.",
            FilePath: null,
            Sha256: null,
            Severity: "medium",
            Acknowledged: false,
            Sequence: 1));

        var modeStore = new LockTierGuardModeStore(Path.Combine(_dir, "mode-conc.json"));
        var auditStore = new ThreatShieldAuditStore(Path.Combine(_dir, "audit-conc.json"));
        var quarantineStore = new LocalQuarantineStore(Path.Combine(_dir, "quarantine-conc"));
        var clipboardStore = new ClipboardShieldSettingsStore(Path.Combine(_dir, "clipboard-conc.json"));

        using var vm = new ThreatShieldPageViewModel(
            modeStore: modeStore,
            auditStore: auditStore,
            enableDownloadsWatcher: true,
            downloadsPath: _dir,
            quarantineStore: quarantineStore,
            clipboardSettingsStore: clipboardStore,
            serviceClient: fakeClient);

        await vm.RuntimeGuardsInitializationTask;

        // Add a second event and trigger 5 concurrent polls simultaneously.
        fakeClient.PendingEvents.Add(new RuntimeGuardEventDto(
            Id: "conc-2",
            TimestampUtc: DateTimeOffset.UtcNow,
            Guard: "worm",
            Indicator: "ioc:behavior:lan-lateral:concurrent-2",
            Category: "security:malware",
            Decision: "FLAGGED",
            SourceLabel: "Worm Guard (concurrent-2)",
            Detail: "Serialized poll verification 2.",
            FilePath: null,
            Sha256: null,
            Severity: "medium",
            Acknowledged: false,
            Sequence: 2));

        fakeClient.ResetConcurrencyCounters();
        var tasks = Enumerable.Range(0, 5)
            .Select(_ => vm.PollServiceRuntimeGuardEventsOnceAsync(CancellationToken.None))
            .ToArray();
        await Task.WhenAll(tasks);

        Assert.Equal(1, fakeClient.MaxConcurrentEventsCalls);
        var hits = auditStore.GetSnapshot().RecentHits;
        Assert.Equal(1, hits.Count(h => h.Indicator == "ioc:behavior:lan-lateral:concurrent-2"));
    }

    private sealed class FakeRuntimeGuardsServiceClient : IServiceRequestClient
    {
        public Guid InstanceId { get; set; } = Guid.NewGuid();
        public bool IsAiOnly { get; set; }
        public bool EtwReconSentinelAvailable { get; set; }
        public bool EtwReconSentinelRunning { get; set; }
        public string EtwReconSentinelStatus { get; set; } = "Unavailable";
        public bool FailEventsCalls { get; set; }
        public bool ForceReplayPendingEvents { get; set; }
        public IReadOnlyList<string> PreconfiguredWatchedPaths { get; set; } = [];
        public string? PreconfiguredDownloadsPath { get; set; }
        public RuntimeGuardsConfigDto? LastConfigurePayload { get; private set; }
        public int EventsDelayMs { get; set; }
        public int MaxConcurrentEventsCalls => _maxConcurrentEventsCalls;
        private int _inFlightEventsCalls;
        private int _maxConcurrentEventsCalls;

        public void ResetConcurrencyCounters()
        {
            Interlocked.Exchange(ref _inFlightEventsCalls, 0);
            Interlocked.Exchange(ref _maxConcurrentEventsCalls, 0);
        }

        public ConcurrentQueue<string> CommandsSent { get; } = new();
        public List<RuntimeGuardsEventsRequest> EventRequests { get; } = new();
        public List<RuntimeGuardEventDto> PendingEvents { get; } = new();
        public ConcurrentBag<string> AcknowledgedIds { get; } = new();

        public Task<T> SendAsync<T>(string command, object? payload, CancellationToken cancellationToken)
        {
            CommandsSent.Enqueue(command);

            if (command == IpcCommandTypes.RuntimeGuardsStatus)
            {
                var latest = PendingEvents.Count > 0 ? PendingEvents.Max(e => e.Sequence) : 0;
                var status = new RuntimeGuardsStatusDto(
                    Active: !IsAiOnly,
                    IsAiOnly: IsAiOnly,
                    Mode: "audit",
                    AntiRansomwareWatching: !IsAiOnly,
                    DownloadsWatching: !IsAiOnly,
                    PersistenceActive: !IsAiOnly,
                    WormGuardActive: !IsAiOnly,
                    WatchedPaths: PreconfiguredWatchedPaths,
                    DownloadsPath: PreconfiguredDownloadsPath,
                    UnacknowledgedCount: PendingEvents.Count,
                    LatestSequence: latest,
                    LastPersistenceCheckUtc: DateTimeOffset.UtcNow,
                    LastError: null,
                    InstanceId: InstanceId,
                    EtwReconSentinelAvailable: EtwReconSentinelAvailable,
                    EtwReconSentinelRunning: EtwReconSentinelRunning,
                    EtwReconSentinelStatus: EtwReconSentinelStatus);
                return Task.FromResult((T)(object)status);
            }

            if (command == IpcCommandTypes.RuntimeGuardsConfigure)
            {
                var cfg = payload as RuntimeGuardsConfigDto;
                LastConfigurePayload = cfg;
                var latest = PendingEvents.Count > 0 ? PendingEvents.Max(e => e.Sequence) : 0;
                var status = new RuntimeGuardsStatusDto(
                    Active: !IsAiOnly,
                    IsAiOnly: IsAiOnly,
                    Mode: cfg?.Mode ?? "audit",
                    AntiRansomwareWatching: !IsAiOnly,
                    DownloadsWatching: !IsAiOnly,
                    PersistenceActive: !IsAiOnly,
                    WormGuardActive: !IsAiOnly,
                    WatchedPaths: cfg?.WatchedPaths ?? PreconfiguredWatchedPaths,
                    DownloadsPath: cfg?.DownloadsPath ?? PreconfiguredDownloadsPath,
                    UnacknowledgedCount: PendingEvents.Count,
                    LatestSequence: latest,
                    LastPersistenceCheckUtc: DateTimeOffset.UtcNow,
                    LastError: null,
                    InstanceId: InstanceId);
                return Task.FromResult((T)(object)status);
            }

            if (command == IpcCommandTypes.RuntimeGuardsEvents)
            {
                if (FailEventsCalls)
                {
                    throw new IOException("Simulated IPC disconnect.");
                }

                if (EventsDelayMs > 0)
                {
                    return HandleDelayedEventsAsync<T>(payload, cancellationToken);
                }

                var req = payload as RuntimeGuardsEventsRequest ?? new RuntimeGuardsEventsRequest();
                EventRequests.Add(req);
                var since = req.SinceSequence ?? 0;
                var limit = req.Limit > 0 ? req.Limit : 200;
                var latest = PendingEvents.Count > 0 ? PendingEvents.Max(e => e.Sequence) : 0;

                var batch = ForceReplayPendingEvents
                    ? PendingEvents.Take(limit).ToArray()
                    : PendingEvents.Where(e => e.Sequence > since).Take(limit).ToArray();

                var response = new RuntimeGuardsEventsResponse(
                    LatestSequence: latest,
                    Events: batch,
                    InstanceId: InstanceId);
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

                var latest = PendingEvents.Count > 0 ? PendingEvents.Max(e => e.Sequence) : 0;
                var status = new RuntimeGuardsStatusDto(
                    Active: !IsAiOnly,
                    IsAiOnly: IsAiOnly,
                    Mode: "audit",
                    AntiRansomwareWatching: !IsAiOnly,
                    DownloadsWatching: !IsAiOnly,
                    PersistenceActive: !IsAiOnly,
                    WormGuardActive: !IsAiOnly,
                    WatchedPaths: PreconfiguredWatchedPaths,
                    DownloadsPath: PreconfiguredDownloadsPath,
                    UnacknowledgedCount: 0,
                    LatestSequence: latest,
                    LastPersistenceCheckUtc: DateTimeOffset.UtcNow,
                    LastError: null,
                    InstanceId: InstanceId);
                return Task.FromResult((T)(object)status);
            }

            throw new NotSupportedException($"Unexpected command '{command}'.");
        }

        private async Task<T> HandleDelayedEventsAsync<T>(object? payload, CancellationToken cancellationToken)
        {
            var active = Interlocked.Increment(ref _inFlightEventsCalls);
            while (true)
            {
                var currentMax = Volatile.Read(ref _maxConcurrentEventsCalls);
                if (active <= currentMax || Interlocked.CompareExchange(ref _maxConcurrentEventsCalls, active, currentMax) == currentMax)
                {
                    break;
                }
            }

            try
            {
                await Task.Delay(EventsDelayMs, cancellationToken).ConfigureAwait(false);
                var req = payload as RuntimeGuardsEventsRequest ?? new RuntimeGuardsEventsRequest();
                lock (EventRequests)
                {
                    EventRequests.Add(req);
                }

                var since = req.SinceSequence ?? 0;
                var limit = req.Limit > 0 ? req.Limit : 200;
                var latest = PendingEvents.Count > 0 ? PendingEvents.Max(e => e.Sequence) : 0;
                var batch = ForceReplayPendingEvents
                    ? PendingEvents.Take(limit).ToArray()
                    : PendingEvents.Where(e => e.Sequence > since).Take(limit).ToArray();
                var response = new RuntimeGuardsEventsResponse(
                    LatestSequence: latest,
                    Events: batch,
                    InstanceId: InstanceId);
                return (T)(object)response;
            }
            finally
            {
                Interlocked.Decrement(ref _inFlightEventsCalls);
            }
        }
    }
}
