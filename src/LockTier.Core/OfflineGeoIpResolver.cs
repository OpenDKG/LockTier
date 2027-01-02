// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Sockets;

namespace LockTier.Core;

public readonly record struct GeoOrigin(string Code, string Flag, string Name)
{
    public string ShortLabel =>
        string.Equals(Code, "—", StringComparison.Ordinal) ? "—"
        : string.Equals(Code, "LAN", StringComparison.Ordinal) ? "LAN · Local"
        : $"{Code} · {CompactName(Name)}";

    public string FullLabel =>
        string.Equals(Code, "—", StringComparison.Ordinal) ? "Unknown"
        : $"{Name} ({Code})";

    private static string CompactName(string fullName)
    {
        var paren = fullName.IndexOf('(', StringComparison.Ordinal);
        var baseName = (paren > 0 ? fullName[..paren] : fullName).Trim();
        return baseName switch
        {
            "United States" => "USA",
            "United Kingdom" => "UK",
            "North America" => "USA/NA",
            "Europe" => "Europe",
            "Asia-Pacific" => "Asia-Pac",
            "Latin America" => "LatAm",
            "Bosnia & Herzegovina" => "BiH",
            "United Arab Emirates" => "UAE",
            _ => baseName,
        };
    }
}

/// <summary>
/// 100% offline, zero-telemetry IP/Hostname Geo-Origin resolver.
/// Resolves LAN/loopback, major global cloud/CDN/AI infrastructure CIDRs, country-code TLDs,
/// and IANA Regional Internet Registry (RIR) IPv4 allocations in &lt;1 microsecond with zero
/// outbound network lookups and zero external database dependencies.
/// </summary>
public static class OfflineGeoIpResolver
{
    private static readonly GeoOrigin LocalLan = new("LAN", "🏠", "Local Network");
    private static readonly GeoOrigin Cgnat = new("CGNAT", "🔒", "CGNAT / Tailscale");
    private static readonly GeoOrigin Multicast = new("MULTICAST", "📡", "Multicast");
    private static readonly GeoOrigin Reserved = new("RESERVED", "🚫", "Reserved / Broadcast");
    private static readonly GeoOrigin Unknown = new("—", "", "Unknown");

    private static readonly Dictionary<IPAddress, GeoOrigin> ExactIpv6Origins = new()
    {
        [IPAddress.Parse("2606:4700:4700::1111")] = new("ANYCAST", "🌐", "Anycast DNS (Cloudflare)"),
        [IPAddress.Parse("2606:4700:4700::1001")] = new("ANYCAST", "🌐", "Anycast DNS (Cloudflare)"),
        [IPAddress.Parse("2001:4860:4860::8888")] = new("ANYCAST", "🌐", "Anycast DNS (Google)"),
        [IPAddress.Parse("2001:4860:4860::8844")] = new("ANYCAST", "🌐", "Anycast DNS (Google)"),
        [IPAddress.Parse("2620:fe::fe")] = new("ANYCAST", "🌐", "Anycast DNS (Quad9)"),
        [IPAddress.Parse("2620:fe::9")] = new("ANYCAST", "🌐", "Anycast DNS (Quad9)"),
    };

    private static readonly (uint Network, uint Mask, GeoOrigin Origin)[] ExactCidrs =
    [
        // Well-known Anycast DNS resolvers
        Cidr(1, 1, 1, 0, 24, "ANYCAST", "🌐", "Anycast DNS (Cloudflare)"),
        Cidr(1, 0, 0, 0, 24, "ANYCAST", "🌐", "Anycast DNS (Cloudflare)"),
        Cidr(8, 8, 8, 0, 24, "ANYCAST", "🌐", "Anycast DNS (Google)"),
        Cidr(8, 8, 4, 0, 24, "ANYCAST", "🌐", "Anycast DNS (Google)"),
        Cidr(9, 9, 9, 0, 24, "ANYCAST", "🌐", "Anycast DNS (Quad9)"),
        Cidr(149, 112, 112, 0, 24, "ANYCAST", "🌐", "Anycast DNS (Quad9)"),
        Cidr(13, 64, 0, 0, 11, "US", "🇺🇸", "United States (Azure)"),
        Cidr(13, 104, 0, 0, 14, "US", "🇺🇸", "United States (Microsoft)"),
        Cidr(18, 184, 0, 0, 15, "DE", "🇩🇪", "Germany (AWS Frankfurt)"),
        Cidr(18, 192, 0, 0, 14, "DE", "🇩🇪", "Germany (AWS Frankfurt)"),
        Cidr(20, 0, 0, 0, 8, "US", "🇺🇸", "United States (Azure)"),
        Cidr(23, 0, 0, 0, 8, "US", "🇺🇸", "United States (Akamai CDN)"),
        Cidr(34, 0, 0, 0, 8, "US", "🇺🇸", "United States (Google Cloud)"),
        Cidr(35, 184, 0, 0, 13, "US", "🇺🇸", "United States (Google Cloud)"),
        Cidr(35, 198, 64, 0, 18, "DE", "🇩🇪", "Germany (Google Cloud)"),
        Cidr(40, 64, 0, 0, 10, "US", "🇺🇸", "United States (Microsoft)"),
        Cidr(49, 12, 0, 0, 15, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(51, 15, 0, 0, 16, "FR", "🇫🇷", "France (Scaleway)"),
        Cidr(51, 38, 0, 0, 16, "FR", "🇫🇷", "France (OVH)"),
        Cidr(52, 0, 0, 0, 10, "US", "🇺🇸", "United States (AWS)"),
        Cidr(54, 144, 0, 0, 12, "US", "🇺🇸", "United States (AWS)"),
        Cidr(65, 21, 0, 0, 16, "FI", "🇫🇮", "Finland (Hetzner)"),
        Cidr(65, 108, 0, 0, 15, "FI", "🇫🇮", "Finland (Hetzner)"),
        Cidr(78, 46, 0, 0, 15, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(88, 99, 0, 0, 16, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(91, 198, 174, 0, 24, "NL", "🇳🇱", "Netherlands (Wikimedia)"),
        Cidr(95, 216, 0, 0, 15, "FI", "🇫🇮", "Finland (Hetzner)"),
        Cidr(104, 16, 0, 0, 12, "US", "🇺🇸", "United States (Cloudflare)"),
        Cidr(104, 64, 0, 0, 10, "US", "🇺🇸", "United States (Akamai CDN)"),
        Cidr(116, 202, 0, 0, 15, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(138, 201, 0, 0, 16, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(140, 82, 112, 0, 20, "US", "🇺🇸", "United States (GitHub)"),
        Cidr(142, 250, 0, 0, 15, "US", "🇺🇸", "United States (Google)"),
        Cidr(148, 251, 0, 0, 16, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(151, 101, 0, 0, 16, "US", "🇺🇸", "United States (Fastly)"),
        Cidr(155, 133, 224, 0, 19, "US", "🇺🇸", "United States (Valve / Steam)"),
        Cidr(160, 79, 104, 0, 23, "US", "🇺🇸", "United States (Anthropic)"),
        Cidr(162, 159, 0, 0, 16, "US", "🇺🇸", "United States (Cloudflare)"),
        Cidr(162, 254, 192, 0, 21, "US", "🇺🇸", "United States (Valve / Steam)"),
        Cidr(172, 64, 0, 0, 13, "US", "🇺🇸", "United States (Cloudflare)"),
        Cidr(172, 217, 0, 0, 16, "US", "🇺🇸", "United States (Google)"),
        Cidr(178, 63, 0, 0, 16, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(185, 25, 180, 0, 22, "NL", "🇳🇱", "Netherlands (Valve / Steam EU)"),
        Cidr(185, 199, 108, 0, 22, "US", "🇺🇸", "United States (GitHub)"),
        Cidr(188, 114, 96, 0, 22, "US", "🇺🇸", "United States (Cloudflare)"),
        Cidr(192, 30, 252, 0, 22, "US", "🇺🇸", "United States (GitHub)"),
        Cidr(195, 201, 0, 0, 16, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(199, 232, 0, 0, 16, "US", "🇺🇸", "United States (Fastly CDN)"),
        Cidr(216, 58, 192, 0, 19, "US", "🇺🇸", "United States (Google)"),
        Cidr(216, 239, 32, 0, 19, "US", "🇺🇸", "United States (Google)"),
    ];

    private static readonly Dictionary<string, GeoOrigin> CountryTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        ["rs"] = new("RS", "🇷🇸", "Serbia"),
        ["de"] = new("DE", "🇩🇪", "Germany"),
        ["nl"] = new("NL", "🇳🇱", "Netherlands"),
        ["uk"] = new("GB", "🇬🇧", "United Kingdom"),
        ["fr"] = new("FR", "🇫🇷", "France"),
        ["it"] = new("IT", "🇮🇹", "Italy"),
        ["ch"] = new("CH", "🇨🇭", "Switzerland"),
        ["at"] = new("AT", "🇦🇹", "Austria"),
        ["es"] = new("ES", "🇪🇸", "Spain"),
        ["pl"] = new("PL", "🇵🇱", "Poland"),
        ["se"] = new("SE", "🇸🇪", "Sweden"),
        ["fi"] = new("FI", "🇫🇮", "Finland"),
        ["ie"] = new("IE", "🇮🇪", "Ireland"),
        ["no"] = new("NO", "🇳🇴", "Norway"),
        ["cz"] = new("CZ", "🇨🇿", "Czechia"),
        ["hr"] = new("HR", "🇭🇷", "Croatia"),
        ["ba"] = new("BA", "🇧🇦", "Bosnia & Herzegovina"),
        ["me"] = new("ME", "🇲🇪", "Montenegro"),
        ["si"] = new("SI", "🇸🇮", "Slovenia"),
        ["us"] = new("US", "🇺🇸", "United States"),
        ["ca"] = new("CA", "🇨🇦", "Canada"),
        ["jp"] = new("JP", "🇯🇵", "Japan"),
        ["kr"] = new("KR", "🇰🇷", "South Korea"),
        ["sg"] = new("SG", "🇸🇬", "Singapore"),
        ["au"] = new("AU", "🇦🇺", "Australia"),
        ["in"] = new("IN", "🇮🇳", "India"),
        ["br"] = new("BR", "🇧🇷", "Brazil"),
        ["cn"] = new("CN", "🇨🇳", "China"),
        ["ru"] = new("RU", "🇷🇺", "Russia"),
        ["ae"] = new("AE", "🇦🇪", "United Arab Emirates"),
        ["tr"] = new("TR", "🇹🇷", "Turkey"),
        ["za"] = new("ZA", "🇿🇦", "South Africa"),
        ["eu"] = new("EU", "🇪🇺", "European Union"),
    };

    public static GeoOrigin Resolve(string? remoteEndpoint, string? hostName = null)
    {
        var ip = ExtractIp(remoteEndpoint);
        if (ip is null)
        {
            return TryResolveCountryTld(hostName) ?? Unknown;
        }

        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            return LocalLan;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            Span<byte> v6Bytes = stackalloc byte[16];
            if (!ip.TryWriteBytes(v6Bytes, out var v6Len) || v6Len != 16)
            {
                return Unknown;
            }
            if (ip.IsIPv6Multicast || v6Bytes[0] == 0xFF)
            {
                return Multicast;
            }
            if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || (v6Bytes[0] & 0xFE) == 0xFC)
            {
                return LocalLan;
            }
            if (ExactIpv6Origins.TryGetValue(ip, out var exactV6Origin))
            {
                return exactV6Origin;
            }
            return ResolveIpv6Rir(v6Bytes);
        }

        Span<byte> b = stackalloc byte[4];
        if (!ip.TryWriteBytes(b, out var v4Len) || v4Len != 4)
        {
            return Unknown;
        }
        if ((b[0] & 0xF0) == 0xE0)
        {
            return Multicast;
        }

        if ((b[0] & 0xF0) == 0xF0)
        {
            return Reserved;
        }

        if (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
        {
            return Cgnat;
        }

        if (b[0] == 10 || b[0] == 127 || b[0] == 0
            || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
            || (b[0] == 192 && b[1] == 168)
            || (b[0] == 169 && b[1] == 254))
        {
            return LocalLan;
        }

        var ipVal = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        foreach (var (net, mask, origin) in ExactCidrs)
        {
            if ((ipVal & mask) == net)
            {
                return origin;
            }
        }

        // Accurate IANA /8 RIR regional fallback (zero external lookups)
        var rir = ResolveIpv4Rir(b[0]);
        return rir.Code != Unknown.Code ? rir : (TryResolveCountryTld(hostName) ?? Unknown);
    }

    private static GeoOrigin? TryResolveCountryTld(string? hostName)
    {
        if (string.IsNullOrWhiteSpace(hostName))
        {
            return null;
        }

        var trimmedHost = hostName.Trim().TrimEnd('.');
        var lastDot = trimmedHost.LastIndexOf('.');
        if (lastDot > 0 && lastDot < trimmedHost.Length - 1)
        {
            var tld = trimmedHost[(lastDot + 1)..];
            if (CountryTlds.TryGetValue(tld, out var tldOrigin))
            {
                return tldOrigin;
            }
        }

        return null;
    }

    private static GeoOrigin ResolveIpv4Rir(byte firstOctet) => firstOctet switch
    {
        // RIPE NCC (Europe, Middle East, Central Asia)
        2 or 5 or 31 or 37 or 46 or 51 or 62 or (>= 77 and <= 95) or 109 or 141 or 145
            or 176 or 178 or 185 or 188 or (>= 193 and <= 195) or (>= 212 and <= 213) or 217
            => new("EU", "🇪🇺", "Europe (RIPE)"),

        // APNIC (Asia-Pacific)
        1 or 14 or 27 or 36 or 39 or 42 or 43 or 49 or (>= 58 and <= 61) or 101 or 103 or 106
            or (>= 110 and <= 126) or 150 or 153 or 163 or 171 or 175 or 180 or 182 or 183
            or 202 or 203 or (>= 210 and <= 211) or (>= 218 and <= 223)
            => new("APAC", "🌏", "Asia-Pacific (APNIC)"),

        // LACNIC (Latin America & Caribbean)
        177 or 179 or 181 or 186 or 187 or 189 or 190 or 191 or 200 or 201
            => new("LATAM", "🌎", "Latin America (LACNIC)"),

        // AFRINIC (Africa)
        41 or 102 or 105 or 154 or 196 or 197
            => new("AF", "🌍", "Africa (AFRINIC)"),

        // ARIN (North America / Global US clouds — explicit IANA allocations only)
        3 or 4 or (>= 6 and <= 9) or (>= 11 and <= 13) or (>= 15 and <= 26) or (>= 28 and <= 30)
            or (>= 32 and <= 35) or 38 or 40 or 44 or 45 or 47 or 48 or 50 or (>= 52 and <= 57)
            or (>= 63 and <= 76) or (>= 96 and <= 100) or 104 or 107 or 108
            or (>= 128 and <= 140) or (>= 142 and <= 144) or (>= 146 and <= 149)
            or 151 or 152 or (>= 155 and <= 162) or (>= 164 and <= 170)
            or 172 or 173 or 174 or 184 or 192 or 198 or 199 or (>= 204 and <= 209)
            or 214 or 215 or 216
            => new("US", "🇺🇸", "North America (ARIN)"),

        // Reserved / unallocated /8 blocks (0/8, 224-255/8, etc.)
        _ => Unknown,
    };

    private static GeoOrigin ResolveIpv6Rir(ReadOnlySpan<byte> bytes)
    {
        var prefix = ((ushort)bytes[0] << 8) | bytes[1];
        var prefix12 = prefix & 0xFFF0;

        if (prefix12 is 0x2A00 or 0x2A10)
        {
            return new("EU", "🇪🇺", "Europe (RIPE)");
        }

        if (prefix12 == 0x2400)
        {
            return new("APAC", "🌏", "Asia-Pacific (APNIC)");
        }

        if (prefix12 == 0x2600 || prefix is 0x2610 or 0x2620)
        {
            return new("US", "🇺🇸", "North America (ARIN)");
        }

        if (prefix12 == 0x2800)
        {
            return new("LATAM", "🌎", "Latin America (LACNIC)");
        }

        if (prefix12 == 0x2C00)
        {
            return new("AF", "🌍", "Africa (AFRINIC)");
        }

        if (prefix == 0x2001)
        {
            var sub = ((ushort)bytes[2] << 8) | bytes[3];
            if (sub == 0x0DB8)
            {
                return Unknown; // RFC 3849 documentation prefix
            }

            return sub switch
            {
                // RIPE NCC (2001:600::/23 .. 2001:4000::/23, plus 2001:4600::/23, 2001:4a00::/22, 2001:5000::/20)
                (>= 0x0600 and <= 0x0BFF) or
                (>= 0x1400 and <= 0x17FF) or
                (>= 0x1A00 and <= 0x3BFF) or
                (>= 0x4000 and <= 0x41FF) or
                (>= 0x4600 and <= 0x47FF) or
                (>= 0x4A00 and <= 0x4DFF) or
                (>= 0x5000 and <= 0x5FFF)
                    => new("EU", "🇪🇺", "Europe (RIPE)"),

                // APNIC
                (>= 0x0200 and <= 0x03FF) or
                (>= 0x0C00 and <= 0x0FFF) or
                (>= 0x4400 and <= 0x45FF) or
                (>= 0x8000 and <= 0xBFFF)
                    => new("APAC", "🌏", "Asia-Pacific (APNIC)"),

                // ARIN
                (>= 0x0400 and <= 0x05FF) or
                (>= 0x1800 and <= 0x19FF) or
                (>= 0x4800 and <= 0x49FF)
                    => new("US", "🇺🇸", "North America (ARIN)"),

                // LACNIC
                >= 0x1200 and <= 0x13FF
                    => new("LATAM", "🌎", "Latin America (LACNIC)"),

                // AFRINIC
                >= 0x4200 and <= 0x43FF
                    => new("AF", "🌍", "Africa (AFRINIC)"),

                _ => Unknown,
            };
        }

        return Unknown;
    }

    private static IPAddress? ExtractIp(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint)) return null;
        var text = endpoint.Trim();
        if (text == "*" || text == "*:*" || text == "0.0.0.0:0" || text == "[::]:0") return null;

        if (text.StartsWith('['))
        {
            var close = text.IndexOf(']');
            if (close > 1) text = text[1..close];
        }
        else
        {
            var colon = text.LastIndexOf(':');
            if (colon > 0 && text.IndexOf(':') == colon)
            {
                text = text[..colon];
            }
        }

        var pct = text.IndexOf('%');
        if (pct > 0) text = text[..pct];

        return IPAddress.TryParse(text, out var parsed) ? parsed : null;
    }

    private static (uint Network, uint Mask, GeoOrigin Origin) Cidr(
        byte a, byte b, byte c, byte d, int prefixLen, string code, string flag, string name)
    {
        var ip = ((uint)a << 24) | ((uint)b << 16) | ((uint)c << 8) | d;
        var mask = prefixLen == 0 ? 0u : ~((1u << (32 - prefixLen)) - 1u);
        return (ip & mask, mask, new GeoOrigin(code, flag, name));
    }
}
