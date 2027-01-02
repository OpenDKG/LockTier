// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text;
using LockTier.Contracts.Firewall;

namespace LockTier.Infrastructure.Linux.Nft;

/// <summary>One rule the compiler could not express in nftables, with the reason (never widened to "any").</summary>
public sealed record NftRejectedRule(Guid RuleId, string Reason);

/// <summary>One accepted rule: the nft rule lines emitted for it and the cgroup it is keyed on.</summary>
public sealed record NftCompiledRule(Guid RuleId, string CgroupPath, IReadOnlyList<string> Lines);

/// <summary>Result of compiling one generation: the atomic <c>nft -f</c> script plus the report.</summary>
public sealed record NftCompilation
{
    public required long Generation { get; init; }

    public required string Script { get; init; }

    public required IReadOnlyList<NftCompiledRule> Applied { get; init; }

    public required IReadOnlyList<NftRejectedRule> Rejected { get; init; }
}

/// <summary>Where a rule's application lives in the cgroup tree; the compiler asks this per app path.</summary>
public interface IAppCgroupResolver
{
    /// <summary>
    /// Returns the cgroup path (relative to the cgroup root, e.g. <c>locktier.slice/a-0123…</c>) that
    /// holds the app's processes, or null with a reason when the app cannot be keyed on a cgroup
    /// (unreachable binary, cgroup creation failed).
    /// </summary>
    bool TryResolve(string appPath, out string cgroupPath, out string reason);
}

/// <summary>
/// Turns LockTier <see cref="RuleSpec"/>s into one atomic nftables batch for <c>table inet locktier</c>.
/// <para>
/// Semantics follow docs/MACOS_ARCHITECTURE.md section 3.1 (Windows-like): an enabled matching block
/// rule wins over any allow rule (block rules are emitted first; nft stops at the first terminal
/// verdict), no match means accept (chain policy accept), loopback destinations are exempt unless a
/// rule names a loopback address (an early accept guard; the loopback part of such rules is emitted
/// above the guard), and anything the engine cannot express is rejected with a reason instead of
/// being widened.
/// </para>
/// <para>
/// Every rule is keyed on a daemon-owned cgroup via <c>socket cgroupv2 level N "path"</c> (level =
/// path depth). Block verdicts are <c>reject with tcp reset</c> for TCP and <c>drop</c> for UDP and
/// other protocols; block rules carry <c>meta nftrace set 1</c> so <c>nft monitor trace</c> reports
/// each blocked attempt (see <see cref="NftTraceParser"/>). Every rule has a <c>counter</c> and a
/// <c>comment "locktier:&lt;ruleId&gt;:&lt;n&gt;"</c> so hits can be attributed from <c>nft -j list</c>.
/// </para>
/// </summary>
public static class NftRuleCompiler
{
    public const string TableName = "locktier";
    public const string OutputChain = "locktier_out";
    public const string InputChain = "locktier_in";
    public const string CommentPrefix = "locktier:";

    private static readonly string[] WindowsAddressKeywords =
    [
        "localsubnet", "dns", "dhcp", "wins", "defaultgateway", "internet", "intranet", "ply2renders", "remoteaccess", "any",
    ];

    private static readonly HashSet<string> ExemptPort853SystemUsers = new(StringComparer.OrdinalIgnoreCase)
    {
        "root",
        "locktier",
        "locktierd",
        "systemd-resolve",
        "dnsmasq",
        "unbound",
        "bind",
        "named",
        "openvpn",
        "nm-openvpn",
        "wireguard",
        "tailscale",
        "tailscaled",
        "mullvad",
        "nordvpn",
        "protonvpn",
        "warp",
        "zerotier-one",
        "windscribe",
    };

    public static NftCompilation Compile(
        IEnumerable<RuleSpec> specs,
        long generation,
        IAppCgroupResolver cgroups,
        IReadOnlyCollection<uint>? exemptPort853Uids = null)
    {
        ArgumentNullException.ThrowIfNull(specs);
        ArgumentNullException.ThrowIfNull(cgroups);

        var applied = new List<NftCompiledRule>();
        var rejected = new List<NftRejectedRule>();
        var outAbove = new List<string>();
        var outBelow = new List<string>();
        var inAbove = new List<string>();
        var inBelow = new List<string>();

        // Block rules first so a block always wins over an allow of the same app (first match is final).
        var ordered = specs
            .Where(spec => spec.Enabled)
            .OrderBy(spec => spec.Action == FirewallAction.Block ? 0 : 1)
            .ThenBy(spec => spec.ManagedRuleId.ToString("D", CultureInfo.InvariantCulture), StringComparer.Ordinal)
            .ToList();

        foreach (var spec in ordered)
        {
            if (!TryCompileRule(spec, cgroups, exemptPort853Uids, out var compiled, out var reason, out var loopbackLines))
            {
                rejected.Add(new NftRejectedRule(spec.ManagedRuleId, reason));
                continue;
            }

            applied.Add(compiled);
            if (spec.Direction == FirewallDirection.Inbound)
            {
                inAbove.AddRange(loopbackLines);
                inBelow.AddRange(compiled.Lines.Except(loopbackLines, StringComparer.Ordinal));
            }
            else
            {
                outAbove.AddRange(loopbackLines);
                outBelow.AddRange(compiled.Lines.Except(loopbackLines, StringComparer.Ordinal));
            }
        }

        var script = new StringBuilder();
        script.Append("add table inet ").Append(TableName).Append('\n');
        script.Append("delete table inet ").Append(TableName).Append('\n');
        script.Append("table inet ").Append(TableName).Append(" {\n");
        script.Append("\tcomment \"locktier generation ").Append(generation.ToString(CultureInfo.InvariantCulture)).Append("\"\n");
        script.Append('\t').Append("chain ").Append(OutputChain).Append(" {\n");
        script.Append("\t\ttype filter hook output priority filter; policy accept;\n");
        script.Append("\t\tct direction reply accept\n");
        foreach (var line in outAbove)
        {
            script.Append("\t\t").Append(line).Append('\n');
        }

        script.Append("\t\tip daddr 127.0.0.0/8 accept\n");
        script.Append("\t\tip6 daddr ::1 accept\n");
        foreach (var line in outBelow)
        {
            script.Append("\t\t").Append(line).Append('\n');
        }

        script.Append("\t}\n");
        script.Append('\t').Append("chain ").Append(InputChain).Append(" {\n");
        script.Append("\t\ttype filter hook input priority filter; policy accept;\n");
        script.Append("\t\tct direction reply accept\n");
        foreach (var line in inAbove)
        {
            script.Append("\t\t").Append(line).Append('\n');
        }

        script.Append("\t\tip saddr 127.0.0.0/8 accept\n");
        script.Append("\t\tip6 saddr ::1 accept\n");
        foreach (var line in inBelow)
        {
            script.Append("\t\t").Append(line).Append('\n');
        }

        script.Append("\t}\n");
        script.Append("}\n");

        return new NftCompilation
        {
            Generation = generation,
            Script = script.ToString(),
            Applied = applied,
            Rejected = rejected,
        };
    }

    /// <summary>Validates a spec without a cgroup (pure); used by the adapter for early feedback.</summary>
    public static string? Validate(RuleSpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if (spec.ManagedRuleId == Guid.Empty)
        {
            return "managed rule id is empty";
        }

        if (LockTier.Core.Protection.EncryptedDnsBypassPolicy.IsEncryptedDnsBypassRule(spec))
        {
            return null;
        }

        var appPath = spec.AppPath?.Trim() ?? string.Empty;
        if (appPath.Length == 0 || appPath == "*")
        {
            return "appPath is empty; Linux rules are keyed on one application cgroup";
        }

        if (!appPath.StartsWith('/'))
        {
            return $"appPath is not absolute: {appPath}";
        }

        if (spec.Profiles == FirewallProfile.None)
        {
            return "profiles is None: the rule applies to no network profile";
        }

        if (!NftPortSet.TryParse(spec.RemotePorts, out _, out var portError))
        {
            return portError;
        }

        if (!NftAddressSet.TryParse(spec.RemoteAddresses ?? [], out _, out var addressError))
        {
            return addressError;
        }

        return null;
    }

    private static bool TryCompileRule(
        RuleSpec spec,
        IAppCgroupResolver cgroups,
        IReadOnlyCollection<uint>? exemptPort853Uids,
        out NftCompiledRule compiled,
        out string reason,
        out List<string> loopbackLines)
    {
        compiled = null!;
        loopbackLines = [];
        var validation = Validate(spec);
        if (validation is not null)
        {
            reason = validation;
            return false;
        }

        if (LockTier.Core.Protection.EncryptedDnsBypassPolicy.IsEncryptedDnsBypassRule(spec))
        {
            var proto = spec.Protocol == NetworkProtocol.Udp ? "udp" : "tcp";
            var verdict = spec.Protocol == NetworkProtocol.Tcp ? "reject with tcp reset" : "drop";
            var ruleId = spec.ManagedRuleId.ToString("D", CultureInfo.InvariantCulture);
            var exemptUids = exemptPort853Uids is { Count: > 0 }
                ? NormalizeExemptUids(exemptPort853Uids)
                : ResolvePort853ExemptUids();
            var uidMatch = FormatExemptUidMatch(exemptUids);
            var line = string.Create(
                CultureInfo.InvariantCulture,
                $"{uidMatch} {proto} dport {LockTier.Core.Protection.EncryptedDnsBypassPolicy.EncryptedDnsPort} counter meta nftrace set 1 {verdict} comment \"{CommentPrefix}{ruleId}:1\"");
            compiled = new NftCompiledRule(spec.ManagedRuleId, "*", [line]);
            reason = string.Empty;
            return true;
        }

        if (!cgroups.TryResolve(spec.AppPath.Trim(), out var cgroupPath, out reason))
        {
            return false;
        }

        _ = NftPortSet.TryParse(spec.RemotePorts, out var ports, out _);
        _ = NftAddressSet.TryParse(spec.RemoteAddresses ?? [], out var addresses, out _);

        var level = cgroupPath.Count(c => c == '/') + 1;
        var key = string.Create(CultureInfo.InvariantCulture, $"socket cgroupv2 level {level} \"{cgroupPath}\"");
        var id = spec.ManagedRuleId.ToString("D", CultureInfo.InvariantCulture);
        var inbound = spec.Direction == FirewallDirection.Inbound;
        var addressField = inbound ? "saddr" : "daddr";
        var portField = inbound ? "sport" : "dport";
        var lines = new List<string>();
        var n = 0;

        string Comment() => string.Create(CultureInfo.InvariantCulture, $"comment \"{CommentPrefix}{id}:{++n}\"");

        // Each (family, protocol) combination is one nft rule; a rule without addresses matches both families.
        var families = new List<(string? Family, string? Match, bool Loopback)>();
        if (addresses.IsAny)
        {
            families.Add((null, null, false));
        }
        else
        {
            if (addresses.V4.Count > 0)
            {
                families.Add(("ip", $"ip {addressField} {{ {string.Join(", ", addresses.V4)} }}", false));
            }

            if (addresses.V6.Count > 0)
            {
                families.Add(("ip6", $"ip6 {addressField} {{ {string.Join(", ", addresses.V6)} }}", false));
            }

            if (addresses.LoopbackV4.Count > 0)
            {
                families.Add(("ip", $"ip {addressField} {{ {string.Join(", ", addresses.LoopbackV4)} }}", true));
            }

            if (addresses.LoopbackV6)
            {
                families.Add(("ip6", $"ip6 {addressField} ::1", true));
            }
        }

        foreach (var (_, addressMatch, loopback) in families)
        {
            var protocols = spec.Protocol switch
            {
                NetworkProtocol.Tcp => new[] { "tcp" },
                NetworkProtocol.Udp => ["udp"],
                _ => ports.IsAny ? ["tcp", "udp", "other"] : ["tcp", "udp"],
            };

            foreach (var protocol in protocols)
            {
                var parts = new List<string>();
                parts.Add(protocol == "other" ? "meta l4proto != { tcp, udp }" : $"meta l4proto {protocol}");
                parts.Add(key);
                if (addressMatch is not null)
                {
                    parts.Add(addressMatch);
                }

                if (!ports.IsAny)
                {
                    parts.Add($"{protocol} {portField} {{ {ports.Text} }}");
                }

                parts.Add("counter");
                if (spec.Action == FirewallAction.Block)
                {
                    parts.Add("meta nftrace set 1");
                    parts.Add(protocol == "tcp" ? "reject with tcp reset" : "drop");
                }
                else
                {
                    parts.Add("accept");
                }

                parts.Add(Comment());
                var line = string.Join(' ', parts);
                lines.Add(line);
                if (loopback)
                {
                    loopbackLines.Add(line);
                }
            }
        }

        compiled = new NftCompiledRule(spec.ManagedRuleId, cgroupPath, lines);
        reason = string.Empty;
        return true;
    }

    /// <summary>Parsed <c>remotePorts</c> (<c>80,443,1000-2000</c>) as an nft anonymous-set body.</summary>
    public sealed record NftPortSet(bool IsAny, string Text)
    {
        public static bool TryParse(string? ports, out NftPortSet result, out string error)
        {
            error = string.Empty;
            if (string.IsNullOrWhiteSpace(ports) || ports.Trim() == "*")
            {
                result = new NftPortSet(true, string.Empty);
                return true;
            }

            var items = new List<string>();
            foreach (var raw in ports.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var dash = raw.IndexOf('-', StringComparison.Ordinal);
                if (dash < 0)
                {
                    if (!TryPort(raw, out var port))
                    {
                        error = $"invalid port '{raw}' (Windows port keywords are not supported on Linux)";
                        result = new NftPortSet(true, string.Empty);
                        return false;
                    }

                    items.Add(port.ToString(CultureInfo.InvariantCulture));
                    continue;
                }

                if (!TryPort(raw[..dash], out var from) || !TryPort(raw[(dash + 1)..], out var to) || from > to)
                {
                    error = $"invalid port range '{raw}'";
                    result = new NftPortSet(true, string.Empty);
                    return false;
                }

                items.Add(from == to
                    ? from.ToString(CultureInfo.InvariantCulture)
                    : string.Create(CultureInfo.InvariantCulture, $"{from}-{to}"));
            }

            if (items.Count == 0)
            {
                error = "remotePorts contains no port";
                result = new NftPortSet(true, string.Empty);
                return false;
            }

            result = new NftPortSet(false, string.Join(", ", items));
            return true;
        }

        private static bool TryPort(string text, out int port) =>
            int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out port) && port is >= 0 and <= 65535;
    }

    /// <summary>
    /// Parsed <c>remoteAddresses</c>: IPs, CIDRs and <c>a-b</c> ranges, split by family and with the
    /// loopback entries (127.0.0.0/8, ::1) separated so they can be emitted above the loopback guard.
    /// <c>0.0.0.0/0</c> and <c>::/0</c> do not count as naming loopback (section 3.1).
    /// </summary>
    public sealed record NftAddressSet(
        bool IsAny,
        IReadOnlyList<string> V4,
        IReadOnlyList<string> V6,
        IReadOnlyList<string> LoopbackV4,
        bool LoopbackV6)
    {
        private readonly record struct AddressInterval(UInt128 Start, UInt128 End, string Text);

        public static bool TryParse(IReadOnlyList<string> entries, out NftAddressSet result, out string error)
        {
            ArgumentNullException.ThrowIfNull(entries);
            error = string.Empty;
            var v4 = new List<AddressInterval>();
            var v6 = new List<AddressInterval>();
            var loopback4 = new List<AddressInterval>();
            var loopback6 = false;
            var any = false;
            var seen = 0;
            foreach (var raw in entries)
            {
                var entry = raw?.Trim() ?? string.Empty;
                if (entry.Length == 0)
                {
                    continue;
                }

                seen++;
                if (entry == "*")
                {
                    any = true;
                    continue;
                }

                if (WindowsAddressKeywords.Contains(entry.ToLowerInvariant()))
                {
                    error = $"address keyword '{entry}' is Windows-only and not supported on Linux";
                    result = Any();
                    return false;
                }

                if (!TryParseEntry(entry, out var interval, out var family, out var isLoopback))
                {
                    error = $"invalid address '{entry}' (IP, CIDR or a-b range expected; hostnames are not supported)";
                    result = Any();
                    return false;
                }

                if (family == AddressFamily.InterNetwork)
                {
                    (isLoopback ? loopback4 : v4).Add(interval);
                }
                else if (isLoopback)
                {
                    loopback6 = true;
                }
                else
                {
                    v6.Add(interval);
                }
            }

            if (seen == 0 || any)
            {
                result = Any();
                return true;
            }

            result = new NftAddressSet(
                false,
                CoalesceIntervals(v4, isV4: true),
                CoalesceIntervals(v6, isV4: false),
                CoalesceIntervals(loopback4, isV4: true),
                loopback6);
            return true;
        }

        private static NftAddressSet Any() => new(true, [], [], [], false);

        /// <summary>
        /// Coalesces overlapping/duplicate CIDRs, IPs, and ranges (equivalent to nft <c>auto-merge</c>)
        /// so inline anonymous sets never fail <c>nft -f</c> with "interval overlaps with an existing one".
        /// </summary>
        private static List<string> CoalesceIntervals(List<AddressInterval> items, bool isV4)
        {
            if (items.Count <= 1)
            {
                return items.Count == 0 ? [] : [items[0].Text];
            }

            var hasOverlap = false;
            var sorted = items
                .OrderBy(item => item.Start)
                .ThenByDescending(item => item.End)
                .ToList();
            for (var i = 1; i < sorted.Count; i++)
            {
                if (sorted[i].Start <= sorted[i - 1].End)
                {
                    hasOverlap = true;
                    break;
                }
            }

            if (!hasOverlap)
            {
                return items.Select(item => item.Text).ToList();
            }

            var merged = new List<(UInt128 Start, UInt128 End, string? OriginalText)>(sorted.Count);
            var currentStart = sorted[0].Start;
            var currentEnd = sorted[0].End;
            string? currentText = sorted[0].Text;

            for (var i = 1; i < sorted.Count; i++)
            {
                var next = sorted[i];
                if (next.Start <= currentEnd)
                {
                    if (next.End > currentEnd)
                    {
                        currentEnd = next.End;
                        currentText = null;
                    }
                }
                else
                {
                    merged.Add((currentStart, currentEnd, currentText));
                    currentStart = next.Start;
                    currentEnd = next.End;
                    currentText = next.Text;
                }
            }

            merged.Add((currentStart, currentEnd, currentText));
            return merged.Select(m => m.OriginalText ?? FormatInterval(m.Start, m.End, isV4)).ToList();
        }

        private static string FormatInterval(UInt128 start, UInt128 end, bool isV4)
        {
            if (start == end)
            {
                return FromUInt128(start, isV4).ToString();
            }

            var bits = isV4 ? 32 : 128;
            var maxMask = isV4 ? (UInt128)uint.MaxValue : UInt128.MaxValue;
            var diff = end - start;
            if (diff == maxMask && start == 0)
            {
                return isV4 ? "0.0.0.0/0" : "::/0";
            }

            var size = diff + 1;
            if ((size & (size - 1)) == 0 && (start & (size - 1)) == 0)
            {
                var hostBits = (int)UInt128.TrailingZeroCount(size);
                var prefix = bits - hostBits;
                return string.Create(CultureInfo.InvariantCulture, $"{FromUInt128(start, isV4)}/{prefix}");
            }

            return string.Create(CultureInfo.InvariantCulture, $"{FromUInt128(start, isV4)}-{FromUInt128(end, isV4)}");
        }

        private static UInt128 ToUInt128(IPAddress address)
        {
            var bytes = address.GetAddressBytes();
            return bytes.Length == 4
                ? BinaryPrimitives.ReadUInt32BigEndian(bytes)
                : BinaryPrimitives.ReadUInt128BigEndian(bytes);
        }

        private static IPAddress FromUInt128(UInt128 value, bool isV4)
        {
            if (isV4)
            {
                Span<byte> bytes = stackalloc byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(bytes, (uint)value);
                return new IPAddress(bytes);
            }
            else
            {
                Span<byte> bytes = stackalloc byte[16];
                BinaryPrimitives.WriteUInt128BigEndian(bytes, value);
                return new IPAddress(bytes);
            }
        }

        private static bool TryParseEntry(string entry, out AddressInterval interval, out AddressFamily family, out bool isLoopback)
        {
            interval = default;
            family = AddressFamily.Unspecified;
            isLoopback = false;
            var slash = entry.IndexOf('/', StringComparison.Ordinal);
            if (slash >= 0)
            {
                var rawNetwork = entry[..slash];
                if (!TryStrictAddress(rawNetwork, out var network) ||
                    !int.TryParse(entry[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix))
                {
                    return false;
                }

                // An IPv4-mapped IPv6 CIDR (e.g. "::ffff:10.0.0.0/104") was normalised to IPv4.
                if (rawNetwork.Contains(':', StringComparison.Ordinal) &&
                    network.AddressFamily == AddressFamily.InterNetwork)
                {
                    prefix -= 96;
                }

                var bits = network.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
                if (prefix < 0 || prefix > bits)
                {
                    return false;
                }

                var masked = Mask(network, prefix);
                family = network.AddressFamily;
                var start = ToUInt128(masked);
                var end = prefix == 0
                    ? (bits == 32 ? (UInt128)uint.MaxValue : UInt128.MaxValue)
                    : start | ((UInt128.One << (bits - prefix)) - 1);
                var text = string.Create(CultureInfo.InvariantCulture, $"{masked}/{prefix}");
                interval = new AddressInterval(start, end, text);
                // Mark as loopback if the CIDR supernet overlaps loopback at all (e.g. 126.0.0.0/7 or ::/127)
                // so a Block rule covering loopback is never silently shadowed by the loopback accept guard.
                isLoopback = prefix > 0 && (IsLoopback(masked) || OverlapsLoopback(family, start, end));
                return true;
            }

            var dash = entry.IndexOf('-', StringComparison.Ordinal);
            if (dash >= 0)
            {
                if (!TryStrictAddress(entry[..dash], out var from) ||
                    !TryStrictAddress(entry[(dash + 1)..], out var to) ||
                    from.AddressFamily != to.AddressFamily ||
                    Compare(from, to) > 0)
                {
                    return false;
                }

                family = from.AddressFamily;
                var start = ToUInt128(from);
                var end = ToUInt128(to);
                var text = string.Create(CultureInfo.InvariantCulture, $"{from}-{to}");
                interval = new AddressInterval(start, end, text);
                isLoopback = OverlapsLoopback(family, start, end);
                return true;
            }

            if (!TryStrictAddress(entry, out var address))
            {
                return false;
            }

            family = address.AddressFamily;
            var single = ToUInt128(address);
            interval = new AddressInterval(single, single, address.ToString());
            isLoopback = IsLoopback(address);
            return true;
        }

        /// <summary>Like <c>inet_pton</c>: four dotted decimal octets for IPv4 (the BCL accepts "1.2.3").</summary>
        private static bool TryStrictAddress(string text, out IPAddress address)
        {
            address = IPAddress.None;
            if (text.Length == 0 || text.Contains('%', StringComparison.Ordinal))
            {
                return false;
            }

            if (!text.Contains(':', StringComparison.Ordinal))
            {
                var octets = text.Split('.');
                if (octets.Length != 4 ||
                    octets.Any(octet => octet.Length == 0 || octet.Length > 3 ||
                                        !int.TryParse(octet, NumberStyles.None, CultureInfo.InvariantCulture, out var value) ||
                                        value > 255))
                {
                    return false;
                }
            }

            if (!IPAddress.TryParse(text, out var parsed) ||
                parsed.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            {
                return false;
            }

            address = parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4() : parsed;
            return true;
        }

        private static IPAddress Mask(IPAddress address, int prefix)
        {
            var bytes = address.GetAddressBytes();
            for (var i = 0; i < bytes.Length; i++)
            {
                var keep = Math.Clamp(prefix - (i * 8), 0, 8);
                bytes[i] = (byte)(bytes[i] & (byte)(0xFF << (8 - keep)));
            }

            return new IPAddress(bytes);
        }

        private static int Compare(IPAddress a, IPAddress b)
        {
            var x = a.GetAddressBytes();
            var y = b.GetAddressBytes();
            for (var i = 0; i < x.Length; i++)
            {
                if (x[i] != y[i])
                {
                    return x[i].CompareTo(y[i]);
                }
            }

            return 0;
        }

        private static bool IsLoopback(IPAddress address) =>
            address.AddressFamily == AddressFamily.InterNetwork
                ? address.GetAddressBytes()[0] == 127
                : address.Equals(IPAddress.IPv6Loopback);

        private static bool OverlapsLoopback(AddressFamily family, UInt128 start, UInt128 end)
        {
            if (family == AddressFamily.InterNetwork)
            {
                const ulong lbStart = 0x7F000000UL; // 127.0.0.0
                const ulong lbEnd = 0x7FFFFFFFUL;   // 127.255.255.255
                return start <= lbEnd && end >= lbStart;
            }

            // IPv6 loopback is ::1 (value 1)
            return start <= UInt128.One && end >= UInt128.One;
        }
    }

    /// <summary>
    /// Resolves system UIDs that must be exempt from port-853 DoT/DoQ bypass blocking:
    /// root (UID 0), locktierd, non-root DNS resolvers (<c>systemd-resolve</c>, <c>dnsmasq</c>,
    /// <c>unbound</c>, <c>bind</c>/<c>named</c>), and known VPN daemon service accounts.
    /// </summary>
    public static IReadOnlyList<uint> ResolvePort853ExemptUids(string? passwdPath = null)
    {
        var uids = new SortedSet<uint> { 0 };
        var path = string.IsNullOrWhiteSpace(passwdPath) ? "/etc/passwd" : passwdPath;
        try
        {
            if (File.Exists(path))
            {
                foreach (var line in File.ReadLines(path))
                {
                    if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#'))
                    {
                        continue;
                    }

                    var parts = line.Split(':');
                    if (parts.Length < 3)
                    {
                        continue;
                    }

                    var user = parts[0].Trim();
                    if (!ExemptPort853SystemUsers.Contains(user))
                    {
                        continue;
                    }

                    if (uint.TryParse(parts[2].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var uid))
                    {
                        uids.Add(uid);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Keep root UID 0 exemption if /etc/passwd cannot be read.
        }

        return uids.ToList();
    }

    private static List<uint> NormalizeExemptUids(IReadOnlyCollection<uint> uids)
    {
        var set = new SortedSet<uint>(uids) { 0 };
        return set.ToList();
    }

    public static string FormatExemptUidMatch(IReadOnlyCollection<uint> exemptUids)
    {
        var normalized = NormalizeExemptUids(exemptUids);
        if (normalized.Count == 1)
        {
            return "meta skuid != 0";
        }

        return $"meta skuid != {{ {string.Join(", ", normalized.Select(u => u.ToString(CultureInfo.InvariantCulture)))} }}";
    }
}
