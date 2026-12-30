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

    private static readonly HashSet<string> ExemptVpnProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        // Active VPN daemons / clients (matches Privacy Shield's 11-VPN coexistence matrix)
        "wireguard",
        "wireguard.exe",
        "wireguard-go",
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
        "nordvpn",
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

    private static readonly HashSet<string> CanonicalUnixResolverPaths = new(StringComparer.Ordinal)
    {
        "/usr/sbin/mDNSResponder",
        "/usr/sbin/mDNSResponderHelper",
        "/usr/libexec/nesessionmanager",
        "/usr/libexec/neagent",
        "/usr/lib/systemd/systemd-resolved",
        "/lib/systemd/systemd-resolved",
        "/usr/sbin/dnsmasq",
        "/usr/bin/dnsmasq",
        "/usr/local/sbin/dnsmasq",
        "/opt/homebrew/sbin/dnsmasq",
        "/usr/sbin/unbound",
        "/usr/bin/unbound",
        "/usr/local/sbin/unbound",
        "/opt/homebrew/sbin/unbound",
        "/usr/sbin/named",
        "/usr/bin/named",
    };

    private static readonly string[] TrustedUnixVpnRoots =
    [
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/libexec/",
        "/usr/local/bin/",
        "/usr/local/sbin/",
        "/opt/",
        "/Applications/",
        "/Library/",
        "/System/",
    ];

    /// <summary>
    /// Fast pre-filter for dynamic VPN process enumeration (does NOT include <c>svchost</c>,
    /// OS resolvers, or LockTier binaries, which are anchored to canonical paths).
    /// </summary>
    public static bool IsKnownVpnProcessName(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return false;
        }

        return ExemptVpnProcessNames.Contains(ExtractBaseFileName(processName));
    }

    /// <summary>
    /// Returns true when the process must be exempt from port 853 DoT/DoQ blocking:
    /// LockTier's own daemon/binaries, canonical OS DNS resolvers, or known VPN daemons installed
    /// under trusted system/application directories. Bare filenames without a verified canonical
    /// path are NEVER exempted.
    /// </summary>
    public static bool IsExemptProcess(string? processName, string? appPath = null)
    {
        if (string.IsNullOrWhiteSpace(appPath))
        {
            return false;
        }

        var trimmedPath = appPath.Trim();
        if (HasPathTraversal(trimmedPath))
        {
            return false;
        }

        // 1. LockTier's own binaries (canonical install roots or own base directory).
        if (ProtectedProcesses.IsOwnLockTierBinary(trimmedPath))
        {
            return true;
        }

        // 2. Canonical OS DNS resolvers (exact anchored paths only — never bare svchost/mDNSResponder).
        if (IsCanonicalOsResolverPath(trimmedPath))
        {
            return true;
        }

        // 3. Known VPN daemons/clients installed under trusted system/program directories.
        var baseName = ExtractBaseFileName(trimmedPath);
        if (ExemptVpnProcessNames.Contains(baseName) && IsUnderTrustedVpnInstallRoot(trimmedPath))
        {
            return true;
        }

        return false;
    }

    private static bool IsCanonicalOsResolverPath(string trimmedPath)
    {
        if (trimmedPath.StartsWith('/'))
        {
            return CanonicalUnixResolverPaths.Contains(trimmedPath);
        }

        // Windows canonical resolver: <WindowsRoot>\System32\svchost.exe (dnscache)
        var windowsRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrWhiteSpace(windowsRoot))
        {
            var canonicalSvchost = Path.Combine(windowsRoot, "System32", "svchost.exe");
            if (string.Equals(trimmedPath, canonicalSvchost, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return string.Equals(trimmedPath, @"C:\Windows\System32\svchost.exe", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsUnderTrustedVpnInstallRoot(string trimmedPath)
    {
        if (trimmedPath.StartsWith('/'))
        {
            return TrustedUnixVpnRoots.Any(root =>
                trimmedPath.StartsWith(root, StringComparison.Ordinal) && trimmedPath.Length > root.Length);
        }

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

        return IsUnderWindowsRoot(trimmedPath, programFiles)
            || IsUnderWindowsRoot(trimmedPath, programFilesX86)
            || IsUnderWindowsRoot(trimmedPath, @"C:\Program Files")
            || IsUnderWindowsRoot(trimmedPath, @"C:\Program Files (x86)");
    }

    private static bool IsUnderWindowsRoot(string path, string? root)
    {
        if (string.IsNullOrWhiteSpace(root))
        {
            return false;
        }

        var prefix = root.TrimEnd('\\', '/') + "\\";
        return path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && path.Length > prefix.Length;
    }

    public static bool HasPathTraversal(string path)
    {
        var normalized = path.Replace('/', '\\');
        return normalized.Contains("\\..\\", StringComparison.Ordinal) ||
               normalized.EndsWith("\\..", StringComparison.Ordinal) ||
               normalized.StartsWith("..\\", StringComparison.Ordinal) ||
               string.Equals(normalized, "..", StringComparison.Ordinal);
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

    private static string ExtractBaseFileName(string value)
    {
        var trimmed = value.Trim();
        var sep = trimmed.LastIndexOfAny(['\\', '/']);
        return sep >= 0 ? trimmed[(sep + 1)..] : trimmed;
    }
}
