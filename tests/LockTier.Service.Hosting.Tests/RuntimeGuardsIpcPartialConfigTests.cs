// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.IO.Pipelines;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;
using LockTier.Service.Hosting.Ipc;
using Xunit;

namespace LockTier.Service.Hosting.Tests;

public sealed class RuntimeGuardsIpcPartialConfigTests
{
    [Fact]
    public async Task Partial_json_runtimeGuards_configure_preserves_omitted_booleans_and_mode()
    {
        var currentStatus = new RuntimeGuardsStatusDto(
            Active: true,
            IsAiOnly: false,
            Mode: "audit",
            AntiRansomwareWatching: true,
            DownloadsWatching: false,
            PersistenceActive: false,
            WormGuardActive: true,
            WatchedPaths: [@"C:\Users\Alice\Documents"],
            DownloadsPath: @"C:\Users\Alice\Downloads",
            UnacknowledgedCount: 0,
            LatestSequence: 0,
            LastPersistenceCheckUtc: null,
            LastError: null,
            InstanceId: Guid.NewGuid());

        RuntimeGuardsConfigDto? received = null;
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
            RuntimeGuardsStatus = _ => Task.FromResult(currentStatus),
            RuntimeGuardsConfigure = (cfg, _, _) =>
            {
                received = cfg;
                return Task.FromResult(currentStatus with { Mode = cfg.Mode });
            },
        };

        var dispatcher = new IpcRequestDispatcher(handlers, () => false);
        var caller = new IpcCaller("S-1-5-21-test", CanWrite: true, CanReadPrivate: true);

        // Partial JSON specifying only {"mode":"block"} must preserve omitted booleans
        // instead of resetting them to RuntimeGuardsConfigDto defaults (all true).
        var resp = await SendRawAsync(
            dispatcher,
            caller,
            IpcCommandTypes.RuntimeGuardsConfigure,
            JsonDocument.Parse("{\"mode\":\"block\"}").RootElement);

        Assert.True(resp.Ok, resp.Error?.Message);
        Assert.NotNull(received);
        Assert.Equal("block", received!.Mode);
        Assert.True(received.Enabled);
        Assert.True(received.AntiRansomwareEnabled);
        Assert.True(received.WormGuardEnabled);
        Assert.False(received.PersistenceGuardEnabled);
        Assert.False(received.DownloadsWatcherEnabled);
    }

    [Fact]
    public async Task Partial_json_runtimeGuards_configure_preserves_disabled_state_when_enabled_omitted()
    {
        var disabledStatus = new RuntimeGuardsStatusDto(
            Active: false,
            IsAiOnly: false,
            Mode: "audit",
            AntiRansomwareWatching: false,
            DownloadsWatching: false,
            PersistenceActive: false,
            WormGuardActive: false,
            WatchedPaths: [],
            DownloadsPath: null,
            UnacknowledgedCount: 0,
            LatestSequence: 0,
            LastPersistenceCheckUtc: null,
            LastError: null,
            InstanceId: Guid.NewGuid());

        RuntimeGuardsConfigDto? received = null;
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
            RuntimeGuardsStatus = _ => Task.FromResult(disabledStatus),
            RuntimeGuardsConfigure = (cfg, _, _) =>
            {
                received = cfg;
                return Task.FromResult(disabledStatus with { Mode = cfg.Mode });
            },
        };

        var dispatcher = new IpcRequestDispatcher(handlers, () => false);
        var caller = new IpcCaller("S-1-5-21-test", CanWrite: true, CanReadPrivate: true);

        var resp = await SendRawAsync(
            dispatcher,
            caller,
            IpcCommandTypes.RuntimeGuardsConfigure,
            JsonDocument.Parse("{\"mode\":\"block\"}").RootElement);

        Assert.True(resp.Ok, resp.Error?.Message);
        Assert.NotNull(received);
        Assert.Equal("block", received!.Mode);
        Assert.False(received.Enabled);
    }

    [Fact]
    public async Task RuntimeGuardsConfigure_maps_ArgumentException_to_InvalidRequest()
    {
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
            RuntimeGuardsConfigure = (_, _, _) => throw new ArgumentException("Invalid watchedPath."),
        };

        var dispatcher = new IpcRequestDispatcher(handlers, () => false);
        var caller = new IpcCaller("S-1-5-21-test", CanWrite: true, CanReadPrivate: true);

        var resp = await SendRawAsync(
            dispatcher,
            caller,
            IpcCommandTypes.RuntimeGuardsConfigure,
            JsonDocument.Parse("{\"mode\":\"audit\"}").RootElement);

        Assert.False(resp.Ok);
        Assert.Equal(IpcErrorCodes.InvalidRequest, resp.Error?.Code);
    }

    private static async Task<IpcResponse> SendRawAsync(
        IpcRequestDispatcher dispatcher,
        IpcCaller caller,
        string commandType,
        JsonElement? payload)
    {
        var envelope = new IpcEnvelope
        {
            Version = IpcProtocol.CurrentVersion,
            Id = Guid.NewGuid(),
            Type = commandType,
            Payload = payload,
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
        return response!;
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
