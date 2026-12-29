// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using LockTier.Contracts.Privacy;
using LockTier.Service.Hosting.Dns;
using Xunit;

namespace LockTier.Service.Hosting.Tests;

[Collection("PreservedSystemResolvers")]
public sealed class Wave3DnsProxyAndProtocolTests
{
    private static byte[] BuildRawQuery(string[] labels, ushort qtype = 1, ushort qclass = 1, ushort id = 0x2233)
    {
        var bytes = new List<byte>
        {
            (byte)(id >> 8), (byte)id,
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0, 0, 0, 0, 0, 0,
        };
        foreach (var label in labels)
        {
            var raw = Encoding.Latin1.GetBytes(label);
            bytes.Add((byte)raw.Length);
            bytes.AddRange(raw);
        }

        bytes.Add(0);
        bytes.Add((byte)(qtype >> 8));
        bytes.Add((byte)qtype);
        bytes.Add((byte)(qclass >> 8));
        bytes.Add((byte)qclass);
        return bytes.ToArray();
    }

    [Fact]
    public void DnsProtocol_allows_airprint_space_and_root_query_while_rejecting_control_and_embedded_dot()
    {
        // FP-CRITICAL: AirPrint / Bonjour DNS-SD name with ASCII space (0x20) parses and passes through policy.
        var bonjourPacket = BuildRawQuery(["Office Printer", "_ipp", "_tcp", "local"], qtype: 12);
        Assert.True(DnsProtocol.TryParseQuery(bonjourPacket, out var bonjour));
        Assert.Equal("office printer._ipp._tcp.local", bonjour!.Domain);
        var policy = PrivacyShieldPolicy.Create(new PrivacyShieldSettings { Categories = PrivacyCategory.Ads });
        var bonjourDecision = policy.Evaluate(bonjour.Domain);
        Assert.False(bonjourDecision.InvalidDomain);
        Assert.False(bonjourDecision.Blocked);

        // FP-CRITICAL: Root zone "." query parses and passes through policy.
        var rootPacket = BuildRawQuery([], qtype: 2);
        Assert.True(DnsProtocol.TryParseQuery(rootPacket, out var root));
        Assert.Equal(".", root!.Domain);
        var rootDecision = policy.Evaluate(root.Domain);
        Assert.False(rootDecision.InvalidDomain);
        Assert.False(rootDecision.Blocked);

        // TP retention: control char, literal '.' inside a label, and non-ASCII are still rejected.
        Assert.False(DnsProtocol.TryParseQuery(BuildRawQuery(["evil\u0001label", "example", "com"]), out _));
        Assert.False(DnsProtocol.TryParseQuery(BuildRawQuery(["evil.dot", "example", "com"]), out _));
        Assert.False(DnsProtocol.TryParseQuery(BuildRawQuery(["evil\u0080byte", "example", "com"]), out _));
    }

    [Theory]
    [InlineData("desktop.mshome.net", true)]
    [InlineData("fritz.box", true)]
    [InlineData("nas.fritz.box", true)]
    [InlineData("app.private", true)]
    [InlineData("mysite.ddev.site", false)] // DNS-1: *.ddev.site resolves via public wildcard DNS to 127.0.0.1
    [InlineData("api.test", true)]
    [InlineData("example.box", false)]
    [InlineData("my.box", false)]
    [InlineData("example.com", false)]
    [InlineData("cloudflare.net", false)]
    public void PrivateDomainSuffixes_includes_wave3_local_suffixes_and_excludes_public_domains(string domain, bool expectedPrivate)
    {
        Assert.Equal(expectedPrivate, DnsUpstream.IsLocalOrPrivateDomain(domain));
    }

    [Fact]
    public async Task UpstreamRediscovery_refreshes_and_clears_preserved_resolvers_even_with_explicit_upstream()
    {
        DnsUpstream.ClearPreservedSystemResolvers();
        var settings = new PrivacyShieldSettings
        {
            Categories = PrivacyCategory.None,
            UpstreamDns = "https://1.1.1.1/dns-query",
        };
        Assert.True(DnsUpstream.TryParseTargets(settings.UpstreamDns, out var targets));
        await using var server = new DnsProxyServer(PrivacyShieldPolicy.Create(settings), targets, port: 0);
        var platform = new StubPlatform { Upstreams = [new IPEndPoint(IPAddress.Parse("10.0.0.53"), 53)] };

        Assert.True(UpstreamRediscovery.ShouldWatch(platform, settings));
        Assert.False(UpstreamRediscovery.Rediscover(server, platform, _ => { }, settings));
        Assert.Equal("https://1.1.1.1/dns-query (DoH)", server.Upstream);
        Assert.Equal([new IPEndPoint(IPAddress.Parse("10.0.0.53"), 53)], DnsUpstream.PreservedSystemResolvers);

        // Switching to a public-only Wi-Fi clears stale corporate local resolvers.
        platform.Upstreams = [new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53)];
        Assert.False(UpstreamRediscovery.Rediscover(server, platform, _ => { }, settings));
        Assert.Empty(DnsUpstream.PreservedSystemResolvers);
        Assert.Equal("https://1.1.1.1/dns-query (DoH)", server.Upstream);
    }

    [Fact]
    public async Task Private_suffix_query_never_leaks_to_public_doh_when_local_resolvers_missing_or_fail()
    {
        DnsUpstream.ClearPreservedSystemResolvers();
        var dohRequests = new List<byte[]>();
        using var dohHandler = new RecordingDohHandler(body =>
        {
            dohRequests.Add(body);
            var reply = (byte[])body.Clone();
            reply[2] |= 0x80; // QR=1, NOERROR
            return reply;
        });

        var policy = PrivacyShieldPolicy.Create(new PrivacyShieldSettings { Categories = PrivacyCategory.None });
        var dohTargets = DnsUpstream.DefaultDohTargets();
        await using var server = new DnsProxyServer(policy, dohTargets, port: 0, dohHandler: dohHandler);

        using var udp = new UdpClient();
        var endpoint = new IPEndPoint(IPAddress.Loopback, server.Port);

        // 1. No local resolvers -> NXDOMAIN (3) or SERVFAIL (2), ZERO DoH leaks.
        var privateQuery = BuildRawQuery(["secret", "corp"], id: 0x3344);
        await udp.SendAsync(privateQuery, endpoint);
        var privateReply = (await udp.ReceiveAsync()).Buffer;
        Assert.True((privateReply[3] & 0x0F) is 2 or 3);
        Assert.Empty(dohRequests);

        // 2. Local resolvers configured (unreachable) -> SERVFAIL (rcode 2), ZERO DoH leaks.
        DnsUpstream.CapturePreservedSystemResolvers([new IPEndPoint(IPAddress.Parse("10.255.255.254"), 53)]);
        var privateQuery2 = BuildRawQuery(["printer", "mshome", "net"], id: 0x3345);
        await udp.SendAsync(privateQuery2, endpoint);
        var privateReply2 = (await udp.ReceiveAsync()).Buffer;
        Assert.Equal(2, privateReply2[3] & 0x0F); // SERVFAIL
        Assert.Empty(dohRequests);

        // 3. TP/FP parity: public domain STILL forwards to DoH normally.
        var publicQuery = BuildRawQuery(["example", "com"], id: 0x3346);
        await udp.SendAsync(publicQuery, endpoint);
        var publicReply = (await udp.ReceiveAsync()).Buffer;
        Assert.Equal(0, publicReply[3] & 0x0F); // NOERROR
        Assert.Single(dohRequests);

        DnsUpstream.ClearPreservedSystemResolvers();
    }

    private sealed class StubPlatform : IPrivacyDnsPlatform
    {
        public IReadOnlyList<IPEndPoint> Upstreams { get; set; } = [];
        public bool RediscoversUpstreams => true;
        public string NoUpstreamWarning => string.Empty;
        public IDnsAppAttributor? Attributor => null;
        public IReadOnlyList<IPEndPoint> DiscoverUpstreams() => Upstreams;
        public string? OnResolverStarted(int port) => null;
        public bool RestoreIfNeeded() => false;
    }

    private sealed class RecordingDohHandler(Func<byte[], byte[]> respond) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = await request.Content!.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            var reply = respond(body);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(reply),
            };
        }
    }
}
