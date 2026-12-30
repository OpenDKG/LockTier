// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using LockTier.Contracts.Firewall;

namespace LockTier.Core.Protection;

/// <summary>
/// Cross-platform policy and firewall rule builder for optional outbound DoT/DoQ (TCP/UDP port 853)
/// bypass blocking while Privacy Shield is active. Exempts <c>locktierd</c>, OS DNS resolvers, and
/// active VPN processes, and strictly NEVER blocks UDP/TCP 443 (HTTP/3 / HTTPS).
/// </summary>
public static class EncryptedDnsBypassPolicy
{
    public const int EncryptedDnsPort = 853;
    public const string EncryptedDnsPortText = "853";
    public const string GlobalAppPathMarker = "*";

    public static readonly Guid OutboundTcpRuleId = new("85300001-4c4f-434b-5449-4552444f5431");
    public static readonly Guid OutboundUdpRuleId = new("85300002-4c4f-434b-5449-4552444f5132");

    /// <summary>
    /// Returns true strictly for LockTier's deterministic outbound DoT/DoQ (port 853) rule IDs.
    /// </summary>
    public static bool IsEncryptedDnsBypassRuleId(Guid managedRuleId) =>
        managedRuleId == OutboundTcpRuleId || managedRuleId == OutboundUdpRuleId;

    /// <summary>
    /// Returns true strictly for LockTier's deterministic outbound DoT/DoQ (port 853) bypass block rules.
    /// </summary>
    public static bool IsEncryptedDnsBypassRule(RuleSpec? spec) =>
        spec is not null &&
        IsEncryptedDnsBypassRuleId(spec.ManagedRuleId) &&
        string.Equals(spec.AppPath?.Trim(), GlobalAppPathMarker, StringComparison.Ordinal) &&
        spec.Direction == FirewallDirection.Outbound &&
        spec.Action == FirewallAction.Block &&
        spec.Protocol is (NetworkProtocol.Tcp or NetworkProtocol.Udp) &&
        string.Equals(spec.RemotePorts?.Trim(), EncryptedDnsPortText, StringComparison.Ordinal);

    private static readonly HashSet<string> ExemptProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        // OS DNS resolvers
        "svchost",
        "svchost.exe",
        "dnscache",
        "systemd-resolved",
        "mdnsresponder",
        "dnsmasq",
        "unbound",
        "named",
        // Active VPN daemons / clients (matches Privacy Shield's 11-VPN coexistence matrix)
        "wireguard",
        "wireguard.exe",
        "wg-quick",
        "openvpn",
        "openvpn.exe",
        "tailscaled",
        "tailscaled.exe",
        "tailscale",
        "tailscale.exe",
        "mullvad-daemon",
        "mullvad-daemon.exe",
        "protonvpn",
        "protonvpnservice",
        "protonvpnservice.exe",
        "nordvpnd",
        "nordvpn-service",
        "nordvpn-service.exe",
        "warp-svc",
        "warp-svc.exe",
        "cloudflare-warp",
        "expressvpnd",
        "expressvpn",
        "surfshark",
        "surfshark.service.exe",
        "ivpn-service",
        "cyberghost",
        "zerotier-one",
        "windscribe",
    };

    /// <summary>
    /// Returns true when the process must be exempt from port 853 DoT/DoQ blocking:
    /// LockTier's own daemon/binaries, OS DNS resolvers, or known VPN daemons.
    /// </summary>
    public static bool IsExemptProcess(string? processName, string? appPath = null)
    {
        if (ProtectedProcesses.IsOwnLockTierBinary(appPath))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(processName) &&
            ExemptProcessNames.Contains(ExtractBaseFileName(processName)))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(appPath))
        {
            var baseName = ExtractBaseFileName(appPath);
            if (ExemptProcessNames.Contains(baseName))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Evaluates whether an outbound connection should be blocked by the encrypted-DNS bypass guard.
    /// Strictly scoped to TCP/UDP port 853 for non-exempt processes; port 443 (HTTP/3) is never blocked.
    /// </summary>
    public static bool ShouldBlockOutbound(
        int remotePort,
        NetworkProtocol protocol,
        string? processName,
        string? appPath = null)
    {
        if (remotePort != EncryptedDnsPort)
        {
            return false;
        }

        if (protocol is not (NetworkProtocol.Tcp or NetworkProtocol.Udp))
        {
            return false;
        }

        return !IsExemptProcess(processName, appPath);
    }

    /// <summary>
    /// Builds deterministic LockTier-owned outbound firewall rules blocking TCP/UDP port 853 (DoT/DoQ)
    /// without touching port 443 (HTTPS / HTTP/3).
    /// </summary>
    public static IReadOnlyList<RuleSpec> BuildPort853BlockSpecs(string createdBy)
    {
        var actor = string.IsNullOrWhiteSpace(createdBy) ? "locktier-privacy-shield" : createdBy.Trim();
        return
        [
            new RuleSpec
            {
                ManagedRuleId = OutboundTcpRuleId,
                AppPath = GlobalAppPathMarker,
                Direction = FirewallDirection.Outbound,
                Action = FirewallAction.Block,
                Profiles = FirewallProfile.All,
                Protocol = NetworkProtocol.Tcp,
                RemotePorts = EncryptedDnsPortText,
                CreatedBy = actor,
                Description = "LockTier Privacy Shield: block outbound DoT bypass (TCP/853; UDP/443 untouched)",
            },
            new RuleSpec
            {
                ManagedRuleId = OutboundUdpRuleId,
                AppPath = GlobalAppPathMarker,
                Direction = FirewallDirection.Outbound,
                Action = FirewallAction.Block,
                Profiles = FirewallProfile.All,
                Protocol = NetworkProtocol.Udp,
                RemotePorts = EncryptedDnsPortText,
                CreatedBy = actor,
                Description = "LockTier Privacy Shield: block outbound DoQ bypass (UDP/853; UDP/443 untouched)",
            },
        ];
    }

    /// <summary>
    /// Builds nftables rules for Linux blocking non-root/non-system outbound DoT/DoQ (port 853)
    /// while exempting root/locktierd/systemd-resolved and never touching UDP 443.
    /// </summary>
    public static string BuildLinuxNftPort853Rules(uint? locktierDaemonUid = null)
    {
        var exemptUids = locktierDaemonUid is uint uid && uid > 0
            ? $"meta skuid != 0 meta skuid != {uid} "
            : "meta skuid != 0 ";
        return
            $"    {exemptUids}tcp dport {EncryptedDnsPort} counter reject comment \"locktier:dot-853\"\n" +
            $"    {exemptUids}udp dport {EncryptedDnsPort} counter reject comment \"locktier:doq-853\"\n";
    }

    private static string ExtractBaseFileName(string value)
    {
        var trimmed = value.Trim();
        var sep = trimmed.LastIndexOfAny(['\\', '/']);
        return sep >= 0 ? trimmed[(sep + 1)..] : trimmed;
    }
}
