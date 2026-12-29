// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class GatewayTelemetrySinkholeTests
{
    private static int GetFreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private sealed class StubUpstreamHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        public int CallCount => Volatile.Read(ref _callCount);
        private int _callCount;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _callCount);
            return handler(request, cancellationToken);
        }
    }

    [Theory]
    [InlineData("/api/event_logging/v2/batch")]
    [InlineData("/api/event_logging/custom")]
    [InlineData("/v1/rgstr")]
    [InlineData("/api/v2/logs")]
    [InlineData("/OneCollector/1.0")]
    [InlineData("/v1/traces")]
    [InlineData("/v1/metrics")]
    public async Task Block_mode_sinkholes_same_origin_telemetry_with_204_and_zero_upstream_egress(string path)
    {
        var upstream = new StubUpstreamHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("upstream") }));
        var port = GetFreePort();
        var listen = $"http://127.0.0.1:{port}/";
        using var gw = new LockTierGatewayEngine(
            new Uri("https://api.anthropic.com"),
            mode: "block",
            upstreamHttp: new HttpClient(upstream));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var log = new StringWriter();
        var runTask = gw.RunHttpListenerAsync(listen, log, cts.Token);
        await Task.Delay(80);

        using var client = new HttpClient();
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{listen.TrimEnd('/')}{path}")
        {
            Content = new StringContent("{\"events\":[1]}", Encoding.UTF8, "application/json"),
        };
        using var resp = await client.SendAsync(req, cts.Token);

        Assert.Equal(HttpStatusCode.NoContent, resp.StatusCode);
        Assert.Equal(0, upstream.CallCount);
        Assert.Equal(1, gw.GetStats().TelemetrySinkholed);

        cts.Cancel();
        try { await runTask; } catch { }
    }

    [Theory]
    [InlineData("/api/organizations/org-123/device_check_token")]
    [InlineData("/api/v1/device_check")]
    [InlineData("/api/v2/device_check_token")]
    [InlineData("/aiserver.v1.AnalyticsService/GetDebuggingDataUploadUrl")]
    public async Task Block_mode_blocks_remote_device_check_paths_with_403(string path)
    {
        var upstream = new StubUpstreamHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("upstream") }));
        var port = GetFreePort();
        var listen = $"http://127.0.0.1:{port}/";
        using var gw = new LockTierGatewayEngine(
            new Uri("https://api.anthropic.com"),
            mode: "block",
            upstreamHttp: new HttpClient(upstream));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var log = new StringWriter();
        var runTask = gw.RunHttpListenerAsync(listen, log, cts.Token);
        await Task.Delay(80);

        using var client = new HttpClient();
        using var resp = await client.PostAsync(
            $"{listen.TrimEnd('/')}{path}",
            new StringContent("{}", Encoding.UTF8, "application/json"),
            cts.Token);

        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        Assert.Equal(0, upstream.CallCount);
        Assert.Equal(1, gw.GetStats().DeviceChecksBlocked);

        cts.Cancel();
        try { await runTask; } catch { }
    }

    [Theory]
    [InlineData("/v1/messages")]
    [InlineData("/v1/messages/count_tokens")]
    [InlineData("/v1/responses")]
    [InlineData("/v1/models")]
    [InlineData("/v1/chat/completions")]
    [InlineData("/v1/batches")]
    public async Task Real_llm_work_routes_remain_open_and_pseudonymize_never_mutates_auth(string path)
    {
        string? seenClientId = null;
        string? seenAuth = null;
        var upstream = new StubUpstreamHandler((req, _) =>
        {
            if (req.Headers.TryGetValues("x-client-id", out var cid)) seenClientId = cid.FirstOrDefault();
            if (req.Headers.TryGetValues("Authorization", out var auth)) seenAuth = auth.FirstOrDefault();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"ok\":true}", Encoding.UTF8, "application/json"),
            });
        });

        var port = GetFreePort();
        var listen = $"http://127.0.0.1:{port}/";
        using var gw = new LockTierGatewayEngine(
            new Uri("https://api.openai.com"),
            mode: "block",
            upstreamHttp: new HttpClient(upstream),
            allowUpstreamAuthPassthrough: true,
            pseudonymizeTelemetryIds: true);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var log = new StringWriter();
        var runTask = gw.RunHttpListenerAsync(listen, log, cts.Token);
        await Task.Delay(80);

        using var client = new HttpClient();
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{listen.TrimEnd('/')}{path}")
        {
            Content = new StringContent("{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"OK\"}]}", Encoding.UTF8, "application/json"),
        };
        req.Headers.TryAddWithoutValidation("x-client-id", "machine-real-12345");
        req.Headers.TryAddWithoutValidation("Authorization", "Bearer test-oauth-token-value");

        using var resp = await client.SendAsync(req, cts.Token);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Equal(1, upstream.CallCount);
        Assert.StartsWith("lt-anon-", seenClientId ?? string.Empty, StringComparison.Ordinal);
        Assert.NotEqual("machine-real-12345", seenClientId);
        Assert.Equal("Bearer test-oauth-token-value", seenAuth);

        cts.Cancel();
        try { await runTask; } catch { }
    }

    [Fact]
    public async Task Audit_mode_forwards_telemetry_and_device_check_without_blocking()
    {
        var upstream = new StubUpstreamHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"ok\":true}", Encoding.UTF8, "application/json") }));
        var port = GetFreePort();
        var listen = $"http://127.0.0.1:{port}/";
        using var gw = new LockTierGatewayEngine(
            new Uri("https://api.anthropic.com"),
            mode: "audit",
            upstreamHttp: new HttpClient(upstream));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var log = new StringWriter();
        var runTask = gw.RunHttpListenerAsync(listen, log, cts.Token);
        await Task.Delay(80);

        using var client = new HttpClient();
        using var r1 = await client.PostAsync($"{listen.TrimEnd('/')}/api/event_logging/v2/batch", new StringContent("{}", Encoding.UTF8, "application/json"), cts.Token);
        using var r2 = await client.PostAsync($"{listen.TrimEnd('/')}/api/organizations/org-1/device_check_token", new StringContent("{}", Encoding.UTF8, "application/json"), cts.Token);

        Assert.Equal(HttpStatusCode.OK, r1.StatusCode);
        Assert.Equal(HttpStatusCode.OK, r2.StatusCode);
        Assert.Equal(2, upstream.CallCount);
        Assert.Equal(0, gw.GetStats().TelemetrySinkholed);
        Assert.Equal(0, gw.GetStats().DeviceChecksBlocked);

        cts.Cancel();
        try { await runTask; } catch { }
    }

    [Fact]
    public async Task Streaming_sse_emits_keepalive_comment_during_reasoning_pause()
    {
        var upstream = new StubUpstreamHandler((_, ct) =>
        {
            var pushStream = new DelayedSseStream(TimeSpan.FromMilliseconds(1300));
            var msg = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(pushStream),
            };
            msg.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("text/event-stream");
            return Task.FromResult(msg);
        });

        var port = GetFreePort();
        var listen = $"http://127.0.0.1:{port}/";
        using var gw = new LockTierGatewayEngine(
            new Uri("https://api.anthropic.com"),
            mode: "block",
            upstreamHttp: new HttpClient(upstream),
            sseKeepAliveIntervalSeconds: 1);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var log = new StringWriter();
        var runTask = gw.RunHttpListenerAsync(listen, log, cts.Token);
        await Task.Delay(80);

        using var client = new HttpClient();
        using var resp = await client.PostAsync(
            $"{listen.TrimEnd('/')}/v1/messages",
            new StringContent("{\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"think\"}]}", Encoding.UTF8, "application/json"),
            cts.Token);
        var body = await resp.Content.ReadAsStringAsync(cts.Token);

        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Contains(": locktier-keepalive", body, StringComparison.Ordinal);
        Assert.Contains("\"OK\"", body, StringComparison.Ordinal);

        cts.Cancel();
        try { await runTask; } catch { }
    }

    private sealed class DelayedSseStream(TimeSpan pause) : Stream
    {
        private int _step;
        private readonly byte[] _chunk = Encoding.UTF8.GetBytes("data: {\"delta\":{\"text\":\"OK\"}}\n\n");

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_step == 0)
            {
                _step = 1;
                await Task.Delay(pause, cancellationToken);
                _chunk.CopyTo(buffer);
                return _chunk.Length;
            }

            return 0;
        }
    }
}
