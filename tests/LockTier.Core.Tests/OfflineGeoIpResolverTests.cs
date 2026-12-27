// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Core;
using Xunit;

namespace LockTier.Core.Tests;

public sealed class OfflineGeoIpResolverTests
{
    [Theory]
    [InlineData("1.1.1.1:443")]
    [InlineData("1.0.0.1:53")]
    [InlineData("8.8.8.8:53")]
    [InlineData("8.8.4.4:443")]
    [InlineData("9.9.9.9:853")]
    [InlineData("149.112.112.112:853")]
    public void Well_known_anycast_dns_resolvers_classify_as_anycast(string endpoint)
    {
        var origin = OfflineGeoIpResolver.Resolve(endpoint);
        Assert.Equal("ANYCAST", origin.Code);
    }

    [Theory]
    [InlineData("100.64.0.1:443")]
    [InlineData("100.100.100.100:53")]
    [InlineData("100.127.255.254:8080")]
    public void Cgnat_and_tailscale_range_classifies_as_cgnat(string endpoint)
    {
        var origin = OfflineGeoIpResolver.Resolve(endpoint);
        Assert.Equal("CGNAT", origin.Code);
    }

    [Theory]
    [InlineData("224.0.0.251:5353")]
    [InlineData("239.255.255.250:1900")]
    [InlineData("[ff02::1]:5353")]
    [InlineData("[ff00::fb]:5353")]
    public void Ipv4_and_ipv6_multicast_classify_as_multicast(string endpoint)
    {
        var origin = OfflineGeoIpResolver.Resolve(endpoint);
        Assert.Equal("MULTICAST", origin.Code);
    }

    [Theory]
    [InlineData("[2a00:1450:4001:81a::200e]:443", "EU")]
    [InlineData("[2a0f:85c1:b60::1]:443", "EU")]
    [InlineData("[2001:67c:2e8:22::c100:68b]:443", "EU")]
    [InlineData("[2001:4000::1]:443", "EU")]
    [InlineData("[2400:cb00:2048:1::6814:155]:443", "APAC")]
    [InlineData("[240f:31:3402:1::1]:443", "APAC")]
    [InlineData("[2600:1406:bc00::1]:443", "US")]
    [InlineData("[260f:ff00::1]:443", "US")]
    [InlineData("[2800:3f0:4001:800::200e]:443", "LATAM")]
    [InlineData("[2c0f:f248::1]:443", "AF")]
    [InlineData("[2001:db8::1]:443", "—")]
    public void Ipv6_rir_prefixes_are_accurately_mapped_without_blanket_us_fallback(string endpoint, string expectedCode)
    {
        var origin = OfflineGeoIpResolver.Resolve(endpoint);
        Assert.Equal(expectedCode, origin.Code);
    }
}
