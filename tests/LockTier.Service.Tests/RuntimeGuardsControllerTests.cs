// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.IO.Pipelines;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;
using LockTier.Core;
using LockTier.Presentation;
using LockTier.Service;
using LockTier.Service.Hosting.Ipc;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class RuntimeGuardsControllerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "locktier-rg-" + Guid.NewGuid().ToString("N"));

    public RuntimeGuardsControllerTests()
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
    public void RingBuffer_tracks_monotonic_sequence_bounds_capacity_and_acknowledges_events()
    {
        using var controller = new RuntimeGuardsController(
            logger: NullLogger<RuntimeGuardsController>.Instance,
            stateDirectory: _dir,
            loadManagedPolicy: () => EnterpriseManagedPolicy.Inactive(),
            isAiOnlyOverride: () => false);
        controller.StartWatchers();

        // Fill past MaxBufferedEvents (500) to verify bounded ring buffer + monotonic sequence.
        for (var i = 1; i <= RuntimeGuardsController.MaxBufferedEvents + 25; i++)
        {
            controller.RecordEvent(
                guard: "worm",
                indicator: $"ioc:behavior:test-{i}",
                category: "security:malware",
                decision: "FLAGGED",
                sourceLabel: "Test",
                detail: $"Event {i}",
                filePath: null,
                sha256: null,
                severity: "high");
        }

        var status = controller.GetStatus();
        Assert.Equal(RuntimeGuardsController.MaxBufferedEvents + 25, status.LatestSequence);
        Assert.Equal(RuntimeGuardsController.MaxBufferedEvents, status.UnacknowledgedCount);

        // Poll since sequence 520 -> should return 5 events (521..525)
        var page = controller.GetEvents(new RuntimeGuardsEventsRequest(SinceSequence: 520, Limit: 200, IncludeAcknowledged: false));
        Assert.Equal(525, page.LatestSequence);
        Assert.Equal(5, page.Events.Count);
        Assert.Equal("rg-521", page.Events[0].Id);
        Assert.Equal("rg-525", page.Events[^1].Id);

        // Acknowledge two specific IDs
        var afterPartialAck = controller.Acknowledge(
            new RuntimeGuardsAcknowledgeRequest(EventIds: ["rg-521", "rg-522"], AcknowledgeAll: false),
            "S-1-5-21-test");
        Assert.Equal(RuntimeGuardsController.MaxBufferedEvents - 2, afterPartialAck.UnacknowledgedCount);

        var remaining = controller.GetEvents(new RuntimeGuardsEventsRequest(SinceSequence: 520, Limit: 200, IncludeAcknowledged: false));
        Assert.Equal(3, remaining.Events.Count);
        Assert.Equal(["rg-523", "rg-524", "rg-525"], remaining.Events.Select(e => e.Id).ToArray());

        // Acknowledge all
        var afterAllAck = controller.Acknowledge(
            new RuntimeGuardsAcknowledgeRequest(AcknowledgeAll: true),
            "S-1-5-21-test");
        Assert.Equal(0, afterAllAck.UnacknowledgedCount);
    }

    [Fact]
    public void InspectSnapshot_detects_worm_lateral_movement_and_skips_own_locktier_binary()
    {
        using var controller = new RuntimeGuardsController(
            logger: NullLogger<RuntimeGuardsController>.Instance,
            stateDirectory: _dir,
            loadManagedPolicy: () => EnterpriseManagedPolicy.Inactive(),
            isAiOnlyOverride: () => false);
        controller.StartWatchers();

        var now = DateTimeOffset.UtcNow;

        // 1. Own LockTier binary (current PID) hitting 4 RFC1918 hosts on SMB 445 -> MUST be skipped.
        var ownSnapshot = new ConnectionSnapshot
        {
            CapturedUtc = now,
            ProcessCount = 1,
            SourceName = "Test",
            Connections =
            [
                MakeOutboundConn("LockTier.Service", Path.Combine(AppContext.BaseDirectory, "LockTier.Service.exe"), Environment.ProcessId, "192.168.1.10:445", now),
                MakeOutboundConn("LockTier.Service", Path.Combine(AppContext.BaseDirectory, "LockTier.Service.exe"), Environment.ProcessId, "192.168.1.11:445", now),
                MakeOutboundConn("LockTier.Service", Path.Combine(AppContext.BaseDirectory, "LockTier.Service.exe"), Environment.ProcessId, "192.168.1.12:445", now),
                MakeOutboundConn("LockTier.Service", Path.Combine(AppContext.BaseDirectory, "LockTier.Service.exe"), Environment.ProcessId, "192.168.1.13:445", now),
            ],
        };
        controller.InspectSnapshot(ownSnapshot);
        Assert.Empty(controller.GetEvents().Events);

        // 2. Unsigned rogue executable in Temp hitting 3 distinct RFC1918 hosts on SMB 445 -> MUST alert.
        var roguePath = @"C:\Users\alice\AppData\Local\Temp\worm-dropper.exe";
        var rogueSnapshot = new ConnectionSnapshot
        {
            CapturedUtc = now.AddSeconds(1),
            ProcessCount = 1,
            SourceName = "Test",
            Connections =
            [
                MakeOutboundConn("worm-dropper", roguePath, 424242, "10.0.0.10:445", now.AddSeconds(1), "SynSent"),
                MakeOutboundConn("worm-dropper", roguePath, 424242, "10.0.0.11:445", now.AddSeconds(1), "SynSent"),
                MakeOutboundConn("worm-dropper", roguePath, 424242, "10.0.0.12:445", now.AddSeconds(1), "SynSent"),
            ],
        };
        controller.InspectSnapshot(rogueSnapshot);

        var events = controller.GetEvents().Events;
        var wormEvent = Assert.Single(events);
        Assert.Equal("worm", wormEvent.Guard);
        Assert.Equal("FLAGGED", wormEvent.Decision);
        Assert.Equal("ioc:behavior:lan-lateral:worm-dropper", wormEvent.Indicator);
        Assert.Equal(roguePath, wormEvent.FilePath);
    }

    [Fact]
    public async Task OnDownloadedFileHashed_detects_eicar_offline_deterministically()
    {
        using var controller = new RuntimeGuardsController(
            logger: NullLogger<RuntimeGuardsController>.Instance,
            stateDirectory: _dir,
            loadManagedPolicy: () => EnterpriseManagedPolicy.Inactive(),
            isAiOnlyOverride: () => false);
        controller.StartWatchers();

        var fakeFile = Path.Combine(_dir, "eicar.txt");
        await controller.OnDownloadedFileHashedAsync(fakeFile, DownloadsThreatWatcher.EicarTestSha256);

        var ev = Assert.Single(controller.GetEvents().Events);
        Assert.Equal("downloads", ev.Guard);
        Assert.Equal("security:malware", ev.Category);
        Assert.Equal(DownloadsThreatWatcher.EicarTestSha256, ev.Sha256);
        Assert.Equal(fakeFile, ev.FilePath);
    }

    [Fact]
    public void AiOnly_profile_disables_os_wide_guards_and_reports_IsAiOnly_true_Active_false()
    {
        var docsDir = Path.Combine(_dir, "Documents");
        var dlDir = Path.Combine(_dir, "Downloads");
        Directory.CreateDirectory(docsDir);
        Directory.CreateDirectory(dlDir);

        using var controller = new RuntimeGuardsController(
            logger: NullLogger<RuntimeGuardsController>.Instance,
            stateDirectory: _dir,
            loadManagedPolicy: () => new EnterpriseManagedPolicy
            {
                IsEnforced = true,
                DeploymentProfile = "ai-only",
            },
            isAiOnlyOverride: null);

        controller.Configure(
            new RuntimeGuardsConfigDto(
                Enabled: true,
                Mode: "block",
                WatchedPaths: [docsDir],
                DownloadsPath: dlDir),
            "S-1-5-21-test");
        controller.StartWatchers();

        var status = controller.GetStatus();
        Assert.True(status.IsAiOnly);
        Assert.False(status.Active);
        Assert.False(status.AntiRansomwareWatching);
        Assert.False(status.DownloadsWatching);
        Assert.False(status.PersistenceActive);
        Assert.False(status.WormGuardActive);

        // Snapshots must not trigger alerts in ai-only mode.
        var now = DateTimeOffset.UtcNow;
        var roguePath = @"C:\Users\alice\AppData\Local\Temp\worm-ai-only.exe";
        controller.InspectSnapshot(new ConnectionSnapshot
        {
            CapturedUtc = now,
            ProcessCount = 1,
            SourceName = "Test",
            Connections =
            [
                MakeOutboundConn("worm-ai-only", roguePath, 424243, "10.0.0.20:445", now, "SynSent"),
                MakeOutboundConn("worm-ai-only", roguePath, 424243, "10.0.0.21:445", now, "SynSent"),
                MakeOutboundConn("worm-ai-only", roguePath, 424243, "10.0.0.22:445", now, "SynSent"),
            ],
        });
        Assert.Empty(controller.GetEvents().Events);
    }

    [Fact]
    public async Task IpcRequestDispatcher_roundtrips_all_four_runtimeGuards_commands_and_advertises_capabilities()
    {
        var docsDir = Path.Combine(_dir, "Docs");
        var dlDir = Path.Combine(_dir, "Downloads");
        Directory.CreateDirectory(docsDir);
        Directory.CreateDirectory(dlDir);

        using var controller = new RuntimeGuardsController(
            logger: NullLogger<RuntimeGuardsController>.Instance,
            stateDirectory: _dir,
            loadManagedPolicy: () => EnterpriseManagedPolicy.Inactive(),
            isAiOnlyOverride: () => false);
        controller.StartWatchers();

        var handlers = new IpcRequestHandlers
        {
            SnapshotProvider = () => null,
            HealthProvider = () => new ServiceHealth
            {
                Status = "running",
                UptimeSeconds = 1,
                SourceName = "Test",
                PollIntervalSeconds = 1,
                ConnectionCount = 0,
                ProcessCount = 0,
            },
            RuntimeGuardsStatus = _ => Task.FromResult(controller.GetStatus()),
            RuntimeGuardsEvents = (req, _) => Task.FromResult(controller.GetEvents(req)),
            RuntimeGuardsConfigure = (cfg, actor, _) => Task.FromResult(controller.Configure(cfg, actor)),
            RuntimeGuardsAcknowledge = (req, actor, _) => Task.FromResult(controller.Acknowledge(req, actor)),
        };

        var dispatcher = new IpcRequestDispatcher(handlers, () => false);
        var caller = new IpcCaller("S-1-5-21-test", CanWrite: true, CanReadPrivate: true);

        // 1. Capabilities advertises all 4 commands
        var caps = await SendAsync<ServiceCapabilities>(dispatcher, caller, IpcCommandTypes.Capabilities, null);
        Assert.Contains(IpcCommandTypes.RuntimeGuardsStatus, caps.Commands);
        Assert.Contains(IpcCommandTypes.RuntimeGuardsEvents, caps.Commands);
        Assert.Contains(IpcCommandTypes.RuntimeGuardsConfigure, caps.Commands);
        Assert.Contains(IpcCommandTypes.RuntimeGuardsAcknowledge, caps.Commands);

        // 2. runtimeGuards.configure
        var configured = await SendAsync<RuntimeGuardsStatusDto>(
            dispatcher,
            caller,
            IpcCommandTypes.RuntimeGuardsConfigure,
            new RuntimeGuardsConfigDto(
                Enabled: true,
                Mode: "block",
                WatchedPaths: [docsDir],
                DownloadsPath: dlDir));
        Assert.True(configured.Active);
        Assert.Equal("block", configured.Mode);
        Assert.True(configured.AntiRansomwareWatching);
        Assert.True(configured.DownloadsWatching);

        // 3. runtimeGuards.status
        var status = await SendAsync<RuntimeGuardsStatusDto>(dispatcher, caller, IpcCommandTypes.RuntimeGuardsStatus, null);
        Assert.True(status.Active);
        Assert.Equal("block", status.Mode);

        // 4. runtimeGuards.events + runtimeGuards.acknowledge
        controller.RecordEvent("ransomware", "ioc:behavior:ransomware-ext:lockbit", "security:ransomware", "DETECTED", "Ransomware Extension Guard", "Test alert", Path.Combine(docsDir, "a.lockbit"), null, "critical");

        var eventsResp = await SendAsync<RuntimeGuardsEventsResponse>(
            dispatcher,
            caller,
            IpcCommandTypes.RuntimeGuardsEvents,
            new RuntimeGuardsEventsRequest(SinceSequence: null, Limit: 50, IncludeAcknowledged: false));
        Assert.Equal(1, eventsResp.LatestSequence);
        var single = Assert.Single(eventsResp.Events);
        Assert.Equal("ransomware", single.Guard);

        var ackStatus = await SendAsync<RuntimeGuardsStatusDto>(
            dispatcher,
            caller,
            IpcCommandTypes.RuntimeGuardsAcknowledge,
            new RuntimeGuardsAcknowledgeRequest(EventIds: [single.Id], AcknowledgeAll: false));
        Assert.Equal(0, ackStatus.UnacknowledgedCount);
    }

    private static LiveConnection MakeOutboundConn(
        string appName,
        string appPath,
        int pid,
        string remoteEndpoint,
        DateTimeOffset observedUtc,
        string state = "Established") =>
        new()
        {
            AppDisplayName = appName,
            AppPath = appPath,
            ProcessId = pid,
            Protocol = TransportProtocol.Tcp,
            LocalEndpoint = "192.168.1.2:54321",
            RemoteEndpoint = remoteEndpoint,
            State = state,
            Direction = ConnectionDirection.Outbound,
            InterfaceName = "Ethernet",
            FirstObservedUtc = observedUtc,
        };

    private static async Task<T> SendAsync<T>(
        IpcRequestDispatcher dispatcher,
        IpcCaller caller,
        string commandType,
        object? payload)
    {
        var envelope = new IpcEnvelope
        {
            Version = IpcProtocol.CurrentVersion,
            Id = Guid.NewGuid(),
            Type = commandType,
            Payload = payload is null ? null : JsonSerializer.SerializeToElement(payload, IpcJson.Options),
        };
        var requestLine = JsonSerializer.Serialize(envelope, IpcJson.Options) + "\n";

        var clientToServer = new Pipe();
        var serverToClient = new Pipe();

        await using var duplex = new DuplexPipeStream(clientToServer.Reader.AsStream(), serverToClient.Writer.AsStream());
        var serverTask = dispatcher.HandleConnectionAsync(duplex, caller, CancellationToken.None);

        var bytes = Encoding.UTF8.GetBytes(requestLine);
        await clientToServer.Writer.WriteAsync(bytes);
        await clientToServer.Writer.CompleteAsync();

        using var reader = new StreamReader(serverToClient.Reader.AsStream(), Encoding.UTF8);
        var responseLine = await reader.ReadLineAsync();
        await serverTask;

        Assert.False(string.IsNullOrWhiteSpace(responseLine));
        var response = JsonSerializer.Deserialize<IpcResponse>(responseLine!, IpcJson.Options);
        Assert.NotNull(response);
        Assert.True(response!.Ok, response.Error?.Message);
        Assert.True(response.Result.HasValue);
        var value = response.Result!.Value.Deserialize<T>(IpcJson.Options);
        Assert.NotNull(value);
        return value!;
    }

    [Fact]
    public void Corrupt_runtime_guards_config_is_backed_up_and_restores_defaults()
    {
        var stateDir = Path.Combine(_dir, "corrupt-state");
        Directory.CreateDirectory(stateDir);
        var configPath = Path.Combine(stateDir, "runtime-guards.json");
        File.WriteAllText(configPath, "{ not valid json");

        using var controller = new RuntimeGuardsController(
            stateDirectory: stateDir,
            loadManagedPolicy: () => EnterpriseManagedPolicy.Inactive(),
            isAiOnlyOverride: () => false);

        var backups = Directory.GetFiles(stateDir, "runtime-guards.json.corrupt-*");
        Assert.Single(backups);
        Assert.Equal("audit", controller.GetStatus().Mode);
    }

    [Fact]
    public void Enforced_mdm_standard_policy_cannot_be_disabled_by_local_install_profile()
    {
        var stateDir = Path.Combine(_dir, "mdm-standard-state");
        Directory.CreateDirectory(stateDir);
        File.WriteAllText(Path.Combine(stateDir, "install-profile.json"), "{\"profile\":\"ai-only\"}");

        using var controller = new RuntimeGuardsController(
            stateDirectory: stateDir,
            loadManagedPolicy: () => new EnterpriseManagedPolicy
            {
                IsEnforced = true,
                DeploymentProfile = "standard",
            });

        var status = controller.GetStatus();
        Assert.False(status.IsAiOnly);
    }

    private sealed class DuplexPipeStream(Stream readStream, Stream writeStream) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => writeStream.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => writeStream.FlushAsync(cancellationToken);
        public override int Read(byte[] buffer, int offset, int count) => readStream.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => readStream.ReadAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => writeStream.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => writeStream.WriteAsync(buffer, cancellationToken);
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                readStream.Dispose();
                writeStream.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
