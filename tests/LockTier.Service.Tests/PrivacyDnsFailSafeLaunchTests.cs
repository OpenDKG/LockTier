// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using LockTier.Infrastructure.Windows;
using LockTier.Infrastructure.Windows.Dns;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class PrivacyDnsFailSafeLaunchTests
{
    [Fact]
    public void Fail_safe_powershell_is_started_from_system32_by_absolute_path()
    {
        var start = PrivacyDnsFailSafe.CreateHiddenPowerShellStart("Write-Output 1");

        Assert.True(Path.IsPathFullyQualified(start.FileName));
        Assert.Equal(WindowsSystemExecutables.PowerShell, start.FileName, ignoreCase: true);
        Assert.StartsWith(Environment.SystemDirectory, start.FileName, StringComparison.OrdinalIgnoreCase);
        Assert.False(start.UseShellExecute);
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes("Write-Output 1"));
        Assert.EndsWith($"-EncodedCommand {encoded}", start.Arguments, StringComparison.Ordinal);
    }

    [Fact]
    public void NeedsDnsPointing_detects_ipv6_router_leak_even_when_ipv4_already_points_at_loopback()
    {
        var (needsV4, needsV6) = PrivacyDnsFailSafe.NeedsDnsPointing(
        [
            IPAddress.Loopback,
            IPAddress.Parse("192.168.2.1"),
            IPAddress.Parse("fd30:5e60:5ecf::1"),
        ]);

        Assert.False(needsV4);
        Assert.True(needsV6);

        var (bothDoneV4, bothDoneV6) = PrivacyDnsFailSafe.NeedsDnsPointing(
        [
            IPAddress.Loopback,
            IPAddress.Parse("192.168.2.1"),
            IPAddress.IPv6Loopback,
            IPAddress.Parse("fd30:5e60:5ecf::1"),
        ]);

        Assert.False(bothDoneV4);
        Assert.False(bothDoneV6);
    }

    [Fact]
    public void BuildFallbackCandidates_preserves_live_ipv6_router_when_saved_backup_is_ipv4_only()
    {
        var candidates = PrivacyDnsFailSafe.BuildFallbackCandidates(
            savedAddresses: ["192.168.2.1"],
            currentAddresses: ["127.0.0.1", "192.168.2.1", "fd30:5e60:5ecf::1"],
            gatewayAndDhcpAddresses: ["192.168.2.1"]);

        Assert.Contains("192.168.2.1", candidates);
        Assert.Contains("fd30:5e60:5ecf::1", candidates);

        var ipv6Plan = DnsAdapterPlan.Build(IPAddress.IPv6Loopback.ToString(), candidates);
        Assert.True(DnsAdapterPlan.HasFallback(ipv6Plan));
        Assert.Equal(["::1", "fd30:5e60:5ecf::1"], ipv6Plan);
    }

    [Fact]
    public void NeedsDnsPointing_in_strict_fail_closed_mode_strips_unfiltered_secondary_servers()
    {
        var (needsV4, needsV6) = PrivacyDnsFailSafe.NeedsDnsPointing(
            [
                IPAddress.Loopback,
                IPAddress.Parse("192.168.2.1"),
                IPAddress.IPv6Loopback,
                IPAddress.Parse("fd30:5e60:5ecf::1"),
            ],
            strictFailClosedDns: true);

        Assert.True(needsV4);
        Assert.True(needsV6);

        var (cleanV4, cleanV6) = PrivacyDnsFailSafe.NeedsDnsPointing(
            [IPAddress.Loopback, IPAddress.IPv6Loopback],
            strictFailClosedDns: true);

        Assert.False(cleanV4);
        Assert.False(cleanV6);
    }

    [Theory]
    [InlineData("Teredo Tunneling Pseudo-Interface", "Microsoft Teredo Tunneling Adapter", false)]
    [InlineData("isatap.local", "Microsoft ISATAP Adapter", false)]
    [InlineData("6to4", "Microsoft 6to4 Adapter", false)]
    [InlineData("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", false)]
    [InlineData("ProtonVPN", "ProtonVPN Tunnel", true)]
    [InlineData("wg0", "WireGuard Tunnel", true)]
    [InlineData("corp-vpn", "Custom Corporate Tunnel Driver", true)]
    public void Active_vpn_detection_ignores_windows_pseudo_tunnels_and_virtual_switches_but_defers_to_real_vpns(
        string name,
        string description,
        bool expectedVpn)
    {
        var result = PrivacyDnsFailSafe.IsActiveVpnCandidate(
            NetworkInterfaceType.Tunnel,
            name,
            description,
            [IPAddress.Parse("10.8.0.2")]);

        Assert.Equal(expectedVpn, result);
    }

    [Fact]
    public void SelectTargetAdapterNames_redirects_all_active_non_vpn_adapters_when_unpinned()
    {
        var adapters = new[]
        {
            new PrivacyDnsFailSafe.AdapterCandidate("Ethernet", "Intel(R) Ethernet Connection", NetworkInterfaceType.Ethernet, HasDefaultGateway: true),
            new PrivacyDnsFailSafe.AdapterCandidate("Wi-Fi", "Intel(R) Wi-Fi 6E AX211", NetworkInterfaceType.Wireless80211, HasDefaultGateway: true),
            new PrivacyDnsFailSafe.AdapterCandidate("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", NetworkInterfaceType.Ethernet, HasDefaultGateway: true),
            new PrivacyDnsFailSafe.AdapterCandidate("ProtonVPN", "WireGuard Tunnel", NetworkInterfaceType.Ethernet, HasDefaultGateway: true),
            new PrivacyDnsFailSafe.AdapterCandidate("Disconnected-NIC", "Realtek PCIe GbE", NetworkInterfaceType.Ethernet, HasDefaultGateway: false),
        };

        var unpinned = PrivacyDnsFailSafe.SelectTargetAdapterNames(adapters, preferredAdapterAlias: null);
        Assert.Equal(["Ethernet", "Wi-Fi"], unpinned);

        var pinned = PrivacyDnsFailSafe.SelectTargetAdapterNames(adapters, preferredAdapterAlias: "Wi-Fi");
        Assert.Equal(["Wi-Fi"], pinned);
    }
}
