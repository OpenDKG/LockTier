// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using LockTier.Contracts.Privacy;
using LockTier.Service.Hosting.Dns;
using Xunit;

namespace LockTier.Service.Hosting.Tests;

public sealed class DnsRfc2308NegativeCacheTests
{
    [Fact]
    public void BuildBlockedNxDomainWithSoa_produces_valid_rfc2308_soa_authority_record()
    {
        var query = BuildQueryPacket(0x4242, "mobile.events.data.microsoft.com");
        Assert.True(DnsProtocol.TryParseQuery(query, out var parsed));
        Assert.NotNull(parsed);

        var response = DnsProtocol.BuildBlockedNxDomainWithSoa(query, parsed!.QuestionEnd);

        // Header checks: QR=1, RA=1, RCODE=3 (NXDOMAIN), QDCOUNT=1, ANCOUNT=0, NSCOUNT=1, ARCOUNT=0
        Assert.Equal(0x4242, BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(0, 2)));
        var flags = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(2, 2));
        Assert.Equal(0x8000, flags & 0x8000); // QR
        Assert.Equal(0x0080, flags & 0x0080); // RA
        Assert.Equal(3, flags & 0x000F);      // RCODE = NXDOMAIN
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(4, 2))); // QDCOUNT
        Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(6, 2))); // ANCOUNT
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(8, 2))); // NSCOUNT
        Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(10, 2))); // ARCOUNT

        // Parse Authority SOA record cleanly starting at QuestionEnd
        var pos = parsed.QuestionEnd;
        Assert.Equal(0x00, response[pos++]); // Root owner "."
        Assert.Equal(6, BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(pos, 2))); pos += 2;  // TYPE = SOA
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(pos, 2))); pos += 2;  // CLASS = IN
        Assert.Equal(60u, BinaryPrimitives.ReadUInt32BigEndian(response.AsSpan(pos, 4))); pos += 4; // TTL = 60s
        var rdLength = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(pos, 2)); pos += 2;
        Assert.Equal(response.Length - pos, rdLength);

        var mname = ReadWireDomain(response, ref pos);
        var rname = ReadWireDomain(response, ref pos);
        Assert.Equal("locktier.blocked.", mname);
        Assert.Equal("hostmaster.locktier.blocked.", rname);

        var serial = BinaryPrimitives.ReadUInt32BigEndian(response.AsSpan(pos, 4)); pos += 4;
        var refresh = BinaryPrimitives.ReadUInt32BigEndian(response.AsSpan(pos, 4)); pos += 4;
        var retry = BinaryPrimitives.ReadUInt32BigEndian(response.AsSpan(pos, 4)); pos += 4;
        var expire = BinaryPrimitives.ReadUInt32BigEndian(response.AsSpan(pos, 4)); pos += 4;
        var minimum = BinaryPrimitives.ReadUInt32BigEndian(response.AsSpan(pos, 4)); pos += 4;

        Assert.Equal(1u, serial);
        Assert.Equal(3600u, refresh);
        Assert.Equal(600u, retry);
        Assert.Equal(86400u, expire);
        Assert.Equal(60u, minimum);
        Assert.Equal(response.Length, pos);
    }

    [Fact]
    public async Task DnsProxyServer_returns_rfc2308_soa_nxdomain_for_blocked_queries()
    {
        var policy = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
        {
            Enabled = true,
            Categories = PrivacyCategory.None,
            BlockedDomains = ["tracker.blocked.example"],
        });

        await using var server = new DnsProxyServer(
            policy,
            [new DnsUpstreamTarget(new IPEndPoint(IPAddress.Loopback, 5353), null)],
            port: 0);

        using var udp = new UdpClient();
        var query = BuildQueryPacket(0x1337, "tracker.blocked.example");
        await udp.SendAsync(query, new IPEndPoint(IPAddress.Loopback, server.Port));
        var recv = await udp.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(5));
        var resp = recv.Buffer;

        Assert.Equal(3, BinaryPrimitives.ReadUInt16BigEndian(resp.AsSpan(2, 2)) & 0x000F); // NXDOMAIN
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(resp.AsSpan(8, 2)));          // NSCOUNT = 1 (SOA)
    }

    private static byte[] BuildQueryPacket(ushort id, string domain)
    {
        using var ms = new MemoryStream();
        Span<byte> hdr = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(hdr[0..2], id);
        BinaryPrimitives.WriteUInt16BigEndian(hdr[2..4], 0x0100); // RD=1
        BinaryPrimitives.WriteUInt16BigEndian(hdr[4..6], 1);      // QDCOUNT=1
        ms.Write(hdr);
        foreach (var label in domain.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0);
        ms.Write([0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        return ms.ToArray();
    }

    private static string ReadWireDomain(byte[] packet, ref int offset)
    {
        var labels = new List<string>();
        while (offset < packet.Length)
        {
            var len = packet[offset++];
            if (len == 0)
            {
                break;
            }
            labels.Add(Encoding.ASCII.GetString(packet, offset, len));
            offset += len;
        }
        return string.Join('.', labels) + ".";
    }
}
