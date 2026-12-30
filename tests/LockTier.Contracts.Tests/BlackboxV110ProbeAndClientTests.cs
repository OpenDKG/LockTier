// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Text;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Modules;
using Xunit;

namespace LockTier.Contracts.Tests;

public sealed class BlackboxV110ProbeAndClientTests
{
    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    public async Task Probe_reports_locked_api_when_graph_status_returns_401_or_403_and_health_returns_200(
        HttpStatusCode graphStatusCode)
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath switch
        {
            "/api/graph-status" => new HttpResponseMessage(graphStatusCode),
            "/api/health" => Json(HttpStatusCode.OK, """{"ok":true,"version":"1.10.0"}"""),
            "/api/session" => Json(HttpStatusCode.OK, """{"token":"","pair":"needed"}"""),
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        });

        using var http = new HttpClient(handler);
        using var probe = new OptionalModuleProbe(
            httpClient: http,
            blackboxUrl: "http://127.0.0.1:9700",
            listenerInspector: BlackboxOwnedListener.Instance);

        var status = await probe.ProbeBlackboxAsync(CancellationToken.None);

        Assert.Equal("LOCKED_API", status.Status);
        Assert.False(status.IsConnected);
        Assert.Contains("session_gate", status.Detail, StringComparison.Ordinal);
        Assert.Contains("LockTier Native Guard", status.Detail, StringComparison.Ordinal);
        Assert.Contains("OpenDKG Relay", status.Detail, StringComparison.Ordinal);
        Assert.Equal(ModuleEndpointIdentityLevel.ProcessObserved, status.Identity?.Level);
        Assert.False(status.CanReceivePrivilegedSettings);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    public async Task Probe_still_rejects_process_mismatch_even_when_health_returns_200(
        HttpStatusCode graphStatusCode)
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath switch
        {
            "/api/graph-status" => new HttpResponseMessage(graphStatusCode),
            "/api/health" => Json(HttpStatusCode.OK, """{"ok":true}"""),
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        });

        using var http = new HttpClient(handler);
        using var probe = new OptionalModuleProbe(
            httpClient: http,
            blackboxUrl: "http://127.0.0.1:9700",
            listenerInspector: new ForeignProcessListener());

        var status = await probe.ProbeBlackboxAsync(CancellationToken.None);

        Assert.Equal("UNKNOWN", status.Status);
        Assert.False(status.IsConnected);
        Assert.Equal(ModuleEndpointIdentityLevel.ProcessMismatch, status.Identity?.Level);
    }

    [Fact]
    public async Task Probe_returns_unknown_when_graph_status_is_401_and_health_is_not_200()
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath switch
        {
            "/api/graph-status" => new HttpResponseMessage(HttpStatusCode.Unauthorized),
            "/api/health" => new HttpResponseMessage(HttpStatusCode.NotFound),
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        });

        using var http = new HttpClient(handler);
        using var probe = new OptionalModuleProbe(
            httpClient: http,
            blackboxUrl: "http://127.0.0.1:9700",
            listenerInspector: BlackboxOwnedListener.Instance);

        var status = await probe.ProbeBlackboxAsync(CancellationToken.None);

        Assert.Equal("UNKNOWN", status.Status);
        Assert.False(status.IsConnected);
    }

    [Fact]
    public async Task Dashboard_client_throws_BlackboxSessionLockedException_when_session_returns_pair_needed()
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath switch
        {
            "/api/session" => Json(HttpStatusCode.OK, """{"token":"","pair":"needed"}"""),
            _ => new HttpResponseMessage(HttpStatusCode.Unauthorized),
        });

        using var http = new HttpClient(handler);
        using var client = new BlackboxDashboardClient(http, listenerInspector: BlackboxOwnedListener.Instance);

        var ex = await Assert.ThrowsAsync<BlackboxSessionLockedException>(
            () => client.GetSessionTokenAsync(CancellationToken.None));

        Assert.IsAssignableFrom<HttpRequestException>(ex);
        Assert.Contains("session_gate", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    public async Task Dashboard_client_throws_BlackboxSessionLockedException_when_session_returns_401_or_403(
        HttpStatusCode statusCode)
    {
        var handler = new StubHandler(_ => new HttpResponseMessage(statusCode));

        using var http = new HttpClient(handler);
        using var client = new BlackboxDashboardClient(http, listenerInspector: BlackboxOwnedListener.Instance);

        var ex = await Assert.ThrowsAsync<BlackboxSessionLockedException>(
            () => client.GetSessionTokenAsync(CancellationToken.None));

        Assert.Equal(statusCode, ex.StatusCode);
    }

    private static HttpResponseMessage Json(HttpStatusCode status, string json) => new(status)
    {
        Content = new StringContent(json, Encoding.UTF8, "application/json"),
    };

    private sealed class ForeignProcessListener : ILoopbackListenerInspector
    {
        public ModuleListenerOwner? FindOwner(Uri endpoint) =>
            new(9999, "unrelated.exe", @"C:\Program Files\Other\unrelated.exe", "unrelated.exe --serve");
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }
}
