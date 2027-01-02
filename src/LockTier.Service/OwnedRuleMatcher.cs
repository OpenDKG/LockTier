// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using LockTier.Contracts.Firewall;
using LockTier.Contracts.Monitoring;

namespace LockTier.Service;

public sealed class OwnedRuleIndex
{
    internal static readonly StringComparer AppPathComparer =
        OperatingSystem.IsLinux() ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase;

    internal static readonly OwnedRuleIndex Empty = new(new Dictionary<string, OwnedRuleMatcher.CompiledRule[]>(AppPathComparer));

    internal Dictionary<string, OwnedRuleMatcher.CompiledRule[]> ByAppPath { get; }

    internal OwnedRuleIndex(Dictionary<string, OwnedRuleMatcher.CompiledRule[]> byAppPath)
    {
        ByAppPath = byAppPath;
    }
}

/// <summary>
/// Preserves verdicts reported by a platform filter and matches other flows against the firewall
/// rules LockTier owns. The rule list alone does not establish the OS default or third-party policy.
/// </summary>
public static class OwnedRuleMatcher
{
    internal readonly record struct PortRange(int From, int To);

    internal readonly record struct CompiledCidr(byte[] NetworkBytes, int Prefix);

    internal sealed class CompiledRule
    {
        public required FirewallAction Action { get; init; }
        public required ConnectionDirection Direction { get; init; }
        public required bool MatchAnyProtocol { get; init; }
        public required TransportProtocol Protocol { get; init; }
        public required PortRange[]? Ports { get; init; }
        public required bool MatchAnyAddress { get; init; }
        public required IPAddress[]? ExactAddresses { get; init; }
        public required CompiledCidr[]? Cidrs { get; init; }
    }

    public static OwnedRuleIndex BuildIndex(IReadOnlyList<ManagedRule> rules)
    {
        if (rules.Count == 0)
        {
            return OwnedRuleIndex.Empty;
        }

        var buckets = new Dictionary<string, List<CompiledRule>>(OwnedRuleIndex.AppPathComparer);
        foreach (var managed in rules)
        {
            if (!managed.Spec.Enabled || managed.State != RuleState.Applied)
            {
                continue;
            }

            var appPath = managed.Spec.AppPath?.Trim();
            if (string.IsNullOrWhiteSpace(appPath))
            {
                continue;
            }

            var compiled = CompileRule(managed.Spec);
            if (!buckets.TryGetValue(appPath, out var list))
            {
                list = [];
                buckets[appPath] = list;
            }

            list.Add(compiled);
        }

        if (buckets.Count == 0)
        {
            return OwnedRuleIndex.Empty;
        }

        var finalized = new Dictionary<string, CompiledRule[]>(buckets.Count, OwnedRuleIndex.AppPathComparer);
        foreach (var (key, list) in buckets)
        {
            finalized[key] = list.ToArray();
        }

        return new OwnedRuleIndex(finalized);
    }

    public static ConnectionRuleStatus Evaluate(
        OwnedRuleIndex index,
        LiveConnection connection)
    {
        if (connection.RuleStatus is ConnectionRuleStatus.BlockedByOwnedRule or ConnectionRuleStatus.BlockedByExternalPolicy)
        {
            return connection.RuleStatus;
        }

        if (index.ByAppPath.Count == 0 || string.IsNullOrWhiteSpace(connection.AppPath))
        {
            return ConnectionRuleStatus.NoOwnedRule;
        }

        var appKey = connection.AppPath.Trim();
        if (!index.ByAppPath.TryGetValue(appKey, out var rules))
        {
            return ConnectionRuleStatus.NoOwnedRule;
        }

        var allow = false;
        var block = false;
        var portParsed = false;
        var hasPort = false;
        var remotePort = 0;
        var addrParsed = false;
        var hasAddr = false;
        IPAddress remoteAddr = IPAddress.None;
        Span<byte> remoteAddrBytes = stackalloc byte[16];
        var remoteAddrLen = 0;

        foreach (var rule in rules)
        {
            if (connection.Direction != rule.Direction)
            {
                continue;
            }

            if (!rule.MatchAnyProtocol && connection.Protocol != rule.Protocol)
            {
                continue;
            }

            if (rule.Ports is not null)
            {
                if (!portParsed)
                {
                    hasPort = TryGetRemotePort(connection.RemoteEndpoint, out remotePort);
                    portParsed = true;
                }

                if (!hasPort || !MatchesCompiledPorts(rule.Ports, remotePort))
                {
                    continue;
                }
            }

            if (!rule.MatchAnyAddress)
            {
                if (!addrParsed)
                {
                    hasAddr = TryGetRemoteAddress(connection.RemoteEndpoint, out remoteAddr);
                    if (hasAddr)
                    {
                        remoteAddr.TryWriteBytes(remoteAddrBytes, out remoteAddrLen);
                    }

                    addrParsed = true;
                }

                if (!hasAddr || !MatchesCompiledAddresses(rule, remoteAddr, remoteAddrBytes[..remoteAddrLen]))
                {
                    continue;
                }
            }

            if (rule.Action == FirewallAction.Block)
            {
                block = true;
                break; // Block always wins over Allow
            }

            allow = true;
        }

        return block
            ? ConnectionRuleStatus.BlockedByOwnedRule
            : allow
                ? ConnectionRuleStatus.AllowedByOwnedRule
                : ConnectionRuleStatus.NoOwnedRule;
    }

    private static CompiledRule CompileRule(RuleSpec spec)
    {
        var direction = spec.Direction == FirewallDirection.Outbound
            ? ConnectionDirection.Outbound
            : ConnectionDirection.Inbound;

        var matchAnyProtocol = spec.Protocol == NetworkProtocol.Any;
        var protocol = spec.Protocol switch
        {
            NetworkProtocol.Tcp => TransportProtocol.Tcp,
            NetworkProtocol.Udp => TransportProtocol.Udp,
            _ => TransportProtocol.Tcp,
        };

        PortRange[]? ports = null;
        if (!string.IsNullOrWhiteSpace(spec.RemotePorts))
        {
            var portList = new List<PortRange>();
            foreach (var part in spec.RemotePorts.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var range = part.Split('-', StringSplitOptions.TrimEntries);
                if (range.Length == 1 &&
                    int.TryParse(range[0], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var single) &&
                    single is >= 1 and <= 65535)
                {
                    portList.Add(new PortRange(single, single));
                }
                else if (range.Length == 2 &&
                         int.TryParse(range[0], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var from) &&
                         int.TryParse(range[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var to) &&
                         from is >= 1 and <= 65535 &&
                         to is >= 1 and <= 65535 &&
                         from <= to)
                {
                    portList.Add(new PortRange(from, to));
                }
            }

            ports = portList.ToArray();
        }

        var matchAnyAddr = spec.RemoteAddresses.Count == 0;
        List<IPAddress>? exact = null;
        List<CompiledCidr>? cidrs = null;
        if (!matchAnyAddr)
        {
            foreach (var address in spec.RemoteAddresses)
            {
                if (string.IsNullOrWhiteSpace(address) ||
                    address is "*" or "any" ||
                    string.Equals(address, "Any", StringComparison.OrdinalIgnoreCase))
                {
                    matchAnyAddr = true;
                    break;
                }

                if (TryParseCidr(address, out var net, out var prefix))
                {
                    cidrs ??= [];
                    cidrs.Add(new CompiledCidr(net.GetAddressBytes(), prefix));
                }
                else if (IPAddress.TryParse(address, out var single))
                {
                    exact ??= [];
                    exact.Add(NormalizeAddress(single));
                }
            }
        }

        return new CompiledRule
        {
            Action = spec.Action,
            Direction = direction,
            MatchAnyProtocol = matchAnyProtocol,
            Protocol = protocol,
            Ports = ports,
            MatchAnyAddress = matchAnyAddr,
            ExactAddresses = matchAnyAddr ? null : exact?.ToArray(),
            Cidrs = matchAnyAddr ? null : cidrs?.ToArray(),
        };
    }

    private static bool MatchesCompiledPorts(PortRange[] ports, int port)
    {
        foreach (var range in ports)
        {
            if (port >= range.From && port <= range.To)
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesCompiledAddresses(CompiledRule rule, IPAddress remote, ReadOnlySpan<byte> remoteBytes)
    {
        if (rule.Cidrs is not null)
        {
            foreach (var cidr in rule.Cidrs)
            {
                if (IsInNetworkSpan(remoteBytes, cidr.NetworkBytes, cidr.Prefix))
                {
                    return true;
                }
            }
        }

        if (rule.ExactAddresses is not null)
        {
            foreach (var exact in rule.ExactAddresses)
            {
                if (exact.Equals(remote))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool IsInNetworkSpan(ReadOnlySpan<byte> addressBytes, ReadOnlySpan<byte> networkBytes, int prefix)
    {
        if (addressBytes.Length != networkBytes.Length)
        {
            return false;
        }

        var fullBytes = prefix / 8;
        var remainingBits = prefix % 8;
        for (var i = 0; i < fullBytes; i++)
        {
            if (addressBytes[i] != networkBytes[i])
            {
                return false;
            }
        }

        if (remainingBits == 0)
        {
            return true;
        }

        var mask = (byte)(0xFF << (8 - remainingBits));
        return (addressBytes[fullBytes] & mask) == (networkBytes[fullBytes] & mask);
    }

    public static ConnectionRuleStatus Evaluate(
        IReadOnlyList<ManagedRule> rules,
        LiveConnection connection)
    {
        // An observed denial describes what happened, even if the rule cache is stale or the
        // process path cannot be resolved. The current rules cannot override that verdict.
        if (connection.RuleStatus is ConnectionRuleStatus.BlockedByOwnedRule or ConnectionRuleStatus.BlockedByExternalPolicy)
        {
            return connection.RuleStatus;
        }

        var allow = false;
        var block = false;

        foreach (var rule in rules)
        {
            if (!rule.Spec.Enabled || rule.State != RuleState.Applied)
            {
                continue;
            }

            if (!Matches(rule.Spec, connection))
            {
                continue;
            }

            if (rule.Spec.Action == FirewallAction.Block)
            {
                block = true;
            }
            else
            {
                allow = true;
            }
        }

        return block
            ? ConnectionRuleStatus.BlockedByOwnedRule
            : allow
                ? ConnectionRuleStatus.AllowedByOwnedRule
                : ConnectionRuleStatus.NoOwnedRule;
    }

    private static bool Matches(RuleSpec rule, LiveConnection connection)
    {
        if (string.IsNullOrWhiteSpace(rule.AppPath) ||
            string.IsNullOrWhiteSpace(connection.AppPath))
        {
            return false;
        }

        if (!string.Equals(
                rule.AppPath.Trim(),
                connection.AppPath.Trim(),
                StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var ruleDirection = rule.Direction == FirewallDirection.Outbound
            ? ConnectionDirection.Outbound
            : ConnectionDirection.Inbound;
        if (connection.Direction != ruleDirection)
        {
            return false;
        }

        if (rule.Protocol != NetworkProtocol.Any &&
            rule.Protocol.ToString() != connection.Protocol.ToString())
        {
            return false;
        }

        if (!MatchesPort(rule.RemotePorts, connection.RemoteEndpoint))
        {
            return false;
        }

        return MatchesAddress(rule.RemoteAddresses, connection.RemoteEndpoint);
    }

    private static bool MatchesPort(string? ports, string remoteEndpoint)
    {
        if (string.IsNullOrWhiteSpace(ports))
        {
            return true;
        }

        if (!TryGetRemotePort(remoteEndpoint, out var port))
        {
            return false;
        }

        foreach (var part in ports.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var range = part.Split('-', StringSplitOptions.TrimEntries);
            if (range.Length == 1 &&
                int.TryParse(range[0], out var single) &&
                single == port)
            {
                return true;
            }

            if (range.Length == 2 &&
                int.TryParse(range[0], out var from) &&
                int.TryParse(range[1], out var to) &&
                port >= from && port <= to)
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesAddress(IReadOnlyList<string> addresses, string remoteEndpoint)
    {
        if (addresses.Count == 0)
        {
            return true;
        }

        if (!TryGetRemoteAddress(remoteEndpoint, out var remote))
        {
            return false;
        }

        foreach (var address in addresses)
        {
            if (string.IsNullOrWhiteSpace(address) ||
                address is "*" or "any" ||
                string.Equals(address, "Any", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (TryParseCidr(address, out var network, out var prefix) &&
                IsInNetwork(remote, network, prefix))
            {
                return true;
            }

            if (IPAddress.TryParse(address, out var single) && single.Equals(remote))
            {
                return true;
            }
        }

        return false;
    }

    private static IPAddress NormalizeAddress(IPAddress ip) =>
        ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    private static bool TryParseCidr(string value, out IPAddress network, out int prefix)
    {
        network = IPAddress.None;
        prefix = 0;
        var slash = value.IndexOf('/');
        if (slash <= 0)
        {
            return false;
        }

        if (!IPAddress.TryParse(value[..slash], out var parsedNetwork) ||
            !int.TryParse(value[(slash + 1)..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out prefix) ||
            prefix < 0 ||
            prefix > (parsedNetwork.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128))
        {
            return false;
        }

        if (parsedNetwork.IsIPv4MappedToIPv6 && prefix >= 96)
        {
            parsedNetwork = parsedNetwork.MapToIPv4();
            prefix -= 96;
        }

        network = parsedNetwork;
        return true;
    }

    private static bool IsInNetwork(IPAddress address, IPAddress network, int prefix)
    {
        address = NormalizeAddress(address);
        network = NormalizeAddress(network);
        if (address.AddressFamily != network.AddressFamily)
        {
            return false;
        }

        var addressBytes = address.GetAddressBytes();
        var networkBytes = network.GetAddressBytes();
        var fullBytes = prefix / 8;
        var remainingBits = prefix % 8;

        for (var index = 0; index < fullBytes; index++)
        {
            if (addressBytes[index] != networkBytes[index])
            {
                return false;
            }
        }

        if (remainingBits == 0)
        {
            return true;
        }

        var mask = (byte)(0xFF << (8 - remainingBits));
        return (addressBytes[fullBytes] & mask) == (networkBytes[fullBytes] & mask);
    }

    private static bool TryGetRemotePort(string endpoint, out int port)
    {
        port = 0;
        var separator = endpoint.LastIndexOf(':');
        return separator >= 0 &&
               int.TryParse(endpoint[(separator + 1)..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out port) &&
               port is >= 1 and <= 65535;
    }

    private static bool TryGetRemoteAddress(string endpoint, out IPAddress address)
    {
        address = IPAddress.None;
        if (string.IsNullOrWhiteSpace(endpoint) || endpoint is "unknown" or "—")
        {
            return false;
        }

        var value = endpoint.Trim();
        if (IPAddress.TryParse(value, out var bareParsed))
        {
            address = NormalizeAddress(bareParsed);
            return true;
        }

        if (value.StartsWith('['))
        {
            var closing = value.IndexOf(']');
            if (closing <= 1)
            {
                return false;
            }

            value = value[1..closing];
        }
        else
        {
            var separator = value.LastIndexOf(':');
            if (separator > 0)
            {
                value = value[..separator];
            }
        }

        if (!IPAddress.TryParse(value, out var parsed))
        {
            return false;
        }

        address = NormalizeAddress(parsed);
        return true;
    }
}
