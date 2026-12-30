// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using LockTier.Contracts.Firewall;
using LockTier.Core.Protection;
using LockTier.Infrastructure.Windows.Dns;
using LockTier.Infrastructure.Windows.Firewall;
using LockTier.Infrastructure.Windows.ProcessIdentity;
using Xunit;

namespace LockTier.Infrastructure.Windows.Tests;

public sealed class Wave1AuditFixesTests
{
    [Fact]
    public void Port853FilterPlan_exempts_locktier_os_dns_and_vpn_and_blocks_non_exempt_only_on_853()
    {
        var tcpSpec = EncryptedDnsBypassPolicy.BuildPort853BlockSpecs("test")[0];
        var udpSpec = EncryptedDnsBypassPolicy.BuildPort853BlockSpecs("test")[1];

        var running = new (string ProcessName, string? AppPath)[]
        {
            ("LockTier.Service.exe", @"C:\Program Files\LockTier\Service\LockTier.Service.exe"),
            ("svchost.exe", @"C:\Windows\System32\svchost.exe"),
            ("wireguard.exe", @"C:\Program Files\WireGuard\wireguard.exe"),
            ("tailscaled.exe", @"C:\Program Files\Tailscale\tailscaled.exe"),
            ("warp-svc.exe", @"C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe"),
            ("chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            ("curl.exe", @"C:\Windows\System32\curl.exe"),
        };

        var tcpPlan = Port853FilterPlan.Build(tcpSpec, running, staticExemptPaths: []);
        var udpPlan = Port853FilterPlan.Build(udpSpec, running, staticExemptPaths: []);

        // Exempt processes get higher-weight Allow (Permit) filters ahead of the lower-weight Block filter
        Assert.Contains(tcpPlan.Filters, f => f.Action == FirewallAction.Allow && f.Weight > Port853FilterPlan.BlockWeight && f.ExemptAppPath!.EndsWith("LockTier.Service.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(tcpPlan.Filters, f => f.Action == FirewallAction.Allow && f.Weight > Port853FilterPlan.BlockWeight && f.ExemptAppPath!.EndsWith("svchost.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(tcpPlan.Filters, f => f.Action == FirewallAction.Allow && f.Weight > Port853FilterPlan.BlockWeight && f.ExemptAppPath!.EndsWith("wireguard.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(tcpPlan.Filters, f => f.Action == FirewallAction.Allow && f.Weight > Port853FilterPlan.BlockWeight && f.ExemptAppPath!.EndsWith("tailscaled.exe", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(tcpPlan.Filters, f => f.ExemptAppPath?.EndsWith("chrome.exe", StringComparison.OrdinalIgnoreCase) == true);

        // Exempt processes are allowed on port 853
        Assert.Equal(FirewallAction.Allow, tcpPlan.EvaluateOutbound(853, NetworkProtocol.Tcp, "LockTier.Service.exe", @"C:\Program Files\LockTier\Service\LockTier.Service.exe"));
        Assert.Equal(FirewallAction.Allow, tcpPlan.EvaluateOutbound(853, NetworkProtocol.Tcp, "svchost.exe", @"C:\Windows\System32\svchost.exe"));
        Assert.Equal(FirewallAction.Allow, udpPlan.EvaluateOutbound(853, NetworkProtocol.Udp, "wireguard.exe", @"C:\Program Files\WireGuard\wireguard.exe"));
        Assert.Equal(FirewallAction.Allow, udpPlan.EvaluateOutbound(853, NetworkProtocol.Udp, "tailscaled.exe", @"C:\Program Files\Tailscale\tailscaled.exe"));

        // Non-exempt apps are blocked on port 853
        Assert.Equal(FirewallAction.Block, tcpPlan.EvaluateOutbound(853, NetworkProtocol.Tcp, "chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        Assert.Equal(FirewallAction.Block, udpPlan.EvaluateOutbound(853, NetworkProtocol.Udp, "curl.exe", @"C:\Windows\System32\curl.exe"));

        // Port 443 (HTTPS / HTTP/3) is NEVER blocked
        Assert.Equal(FirewallAction.Allow, tcpPlan.EvaluateOutbound(443, NetworkProtocol.Tcp, "chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        Assert.Equal(FirewallAction.Allow, udpPlan.EvaluateOutbound(443, NetworkProtocol.Udp, "chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe"));
    }

    [Fact]
    public void WindowsFirewallPolicyAdapter_ApplyFields_refuses_global_com_block_for_port_853()
    {
        var tcpSpec = EncryptedDnsBypassPolicy.BuildPort853BlockSpecs("test")[0];
        var ex = Assert.Throws<InvalidOperationException>(() =>
            WindowsFirewallPolicyAdapter.ApplyFields(new object(), tcpSpec, "LockTier::test::OUT"));
        Assert.Contains("WFP", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void WindowsDnsProcessLookup_refreshes_on_port_and_pid_miss_with_rate_limit()
    {
        long nowMs = 1_000;
        var socketReads = 0;
        var parentReads = 0;

        var currentSockets = new List<(ushort LocalPort, uint OwningPid)> { (50001, 1001) };
        var currentParents = new Dictionary<int, int> { [1001] = 500 };

        var lookup = new WindowsDnsProcessLookup(
            readParentMap: () =>
            {
                parentReads++;
                return new Dictionary<int, int>(currentParents);
            },
            readSocketTable: (_, _) =>
            {
                socketReads++;
                return currentSockets.ToList();
            },
            getTimestamp: () => nowMs,
            getElapsedTime: (start, end) => TimeSpan.FromMilliseconds(end - start));

        // Initial lookup populates cache
        Assert.Equal(1001, lookup.FindOwningProcess(new IPEndPoint(IPAddress.Loopback, 50001), tcp: false));
        Assert.Equal(500, lookup.ParentProcessId(1001));
        Assert.Equal(1, socketReads);
        Assert.Equal(1, parentReads);

        // New ephemeral port & child PID appear immediately, but only 5ms elapsed -> rate-limited
        currentSockets.Add((50002, 2002));
        currentParents[2002] = 1001;
        nowMs += 5;
        Assert.Equal(0, lookup.FindOwningProcess(new IPEndPoint(IPAddress.Loopback, 50002), tcp: false));
        Assert.Equal(0, lookup.ParentProcessId(2002));
        Assert.Equal(1, socketReads);
        Assert.Equal(1, parentReads);

        // After >= 20ms (still well under 300ms / 5s TTL), miss triggers rate-limited refresh!
        nowMs += 20;
        Assert.Equal(2002, lookup.FindOwningProcess(new IPEndPoint(IPAddress.Loopback, 50002), tcp: false));
        Assert.Equal(1001, lookup.ParentProcessId(2002));
        Assert.Equal(2, socketReads);
        Assert.Equal(2, parentReads);
    }

    [Fact]
    public void ProcessMetadataProvider_includes_creation_time_in_cache_key_to_prevent_pid_reuse_stale_cmdline()
    {
        var creationTime = 100_000_000L;
        var currentCmdLine = "python.exe benign.py";
        var queryCount = 0;

        var provider = new ProcessMetadataProvider(
            queryCreationTimeTicks: _ => creationTime,
            queryMetadataOverride: (_, _) =>
            {
                queryCount++;
                return new ProcessMetadata(
                    ParentProcessId: 100,
                    ParentProcessName: "cmd.exe",
                    ParentChain: "cmd.exe (100)",
                    CommandLine: currentCmdLine,
                    SignerName: "",
                    SignatureStatus: "Unsigned",
                    ProductName: "Python",
                    FileVersion: "3.12",
                    ParentHostedServices: "",
                    HostedServices: "");
            });

        // First resolution caches benign command line
        var first = provider.Resolve(4242, @"C:\Python\python.exe");
        Assert.Equal("python.exe benign.py", first.CommandLine);
        Assert.Equal(1, queryCount);

        // Same PID & same CreationTime hits cache
        var cached = provider.Resolve(4242, @"C:\Python\python.exe");
        Assert.Equal("python.exe benign.py", cached.CommandLine);
        Assert.Equal(1, queryCount);

        // PID 4242 is reused by a new process with a different CreationTime -> cache miss, fresh CommandLine!
        creationTime = 200_000_000L;
        currentCmdLine = "python.exe exfil.py --steal";
        var reused = provider.Resolve(4242, @"C:\Python\python.exe");
        Assert.Equal("python.exe exfil.py --steal", reused.CommandLine);
        Assert.Equal(2, queryCount);
    }
}
