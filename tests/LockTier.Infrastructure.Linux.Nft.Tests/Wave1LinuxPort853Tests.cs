// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Firewall;
using LockTier.Core.Protection;
using LockTier.Infrastructure.Linux.Nft;
using Xunit;

namespace LockTier.Infrastructure.Linux.Nft.Tests;

public sealed class Wave1LinuxPort853Tests
{
    private sealed class RejectAllCgroups : IAppCgroupResolver
    {
        public bool TryResolve(string appPath, out string cgroupPath, out string reason)
        {
            cgroupPath = string.Empty;
            reason = "no cgroup";
            return false;
        }
    }

    [Fact]
    public void NftRuleCompiler_exempts_non_root_dns_and_vpn_uids_and_emits_nftrace_for_port_853()
    {
        var tempPasswd = Path.Combine(Path.GetTempPath(), $"lt-passwd-{Guid.NewGuid():N}");
        try
        {
            File.WriteAllText(
                tempPasswd,
                """
                root:x:0:0:root:/root:/bin/bash
                systemd-resolve:x:998:998:systemd Resolver:/:/usr/sbin/nologin
                dnsmasq:x:112:65534:dnsmasq:/var/lib/misc:/usr/sbin/nologin
                unbound:x:115:121::/var/lib/unbound:/usr/sbin/nologin
                openvpn:x:120:125::/run/openvpn:/usr/sbin/nologin
                alice:x:1000:1000:Alice:/home/alice:/bin/bash
                """);

            var resolvedUids = NftRuleCompiler.ResolvePort853ExemptUids(tempPasswd);
            Assert.Contains(0u, resolvedUids);
            Assert.Contains(998u, resolvedUids);
            Assert.Contains(112u, resolvedUids);
            Assert.Contains(115u, resolvedUids);
            Assert.Contains(120u, resolvedUids);
            Assert.DoesNotContain(1000u, resolvedUids);

            var specs = EncryptedDnsBypassPolicy.BuildPort853BlockSpecs("test");
            var compilation = NftRuleCompiler.Compile(specs, generation: 7, new RejectAllCgroups(), resolvedUids);

            Assert.Empty(compilation.Rejected);
            Assert.Equal(2, compilation.Applied.Count);
            Assert.All(compilation.Applied, r => Assert.Equal("*", r.CgroupPath));

            Assert.Contains("meta skuid != { 0, 112, 115, 120, 998 } tcp dport 853 counter meta nftrace set 1 reject with tcp reset", compilation.Script, StringComparison.Ordinal);
            Assert.Contains("meta skuid != { 0, 112, 115, 120, 998 } udp dport 853 counter meta nftrace set 1 drop", compilation.Script, StringComparison.Ordinal);
            Assert.DoesNotContain("443", compilation.Script, StringComparison.Ordinal);
        }
        finally
        {
            try { File.Delete(tempPasswd); } catch { }
        }
    }

    [Fact]
    public void NftFirewallPolicyAdapter_Outcome_treats_wildcard_cgroup_as_applied_not_cgroup_missing()
    {
        var specs = EncryptedDnsBypassPolicy.BuildPort853BlockSpecs("test");
        var tcpSpec = specs[0];
        var compilation = NftRuleCompiler.Compile([tcpSpec], generation: 3, new RejectAllCgroups(), [0u, 998u]);
        var counters = new[] { new NftRuleCounter(tcpSpec.ManagedRuleId, 1, 1, 0, 0, NftRuleCompiler.OutputChain) };
        var report = new FilterEnforcementReport
        {
            State = FilterEnforcementState.Verified,
            ReportedUtc = DateTimeOffset.UtcNow,
            LastAckUtc = DateTimeOffset.UtcNow,
        };

        var result = NftFirewallPolicyAdapter.Outcome(
            tcpSpec,
            "LockTier::test::OUT",
            compilation,
            liveGeneration: 3,
            counters,
            report,
            cgroupExists: true,
            attributionFailures: []);

        Assert.True(result.Success);
        Assert.Equal(RuleState.Applied, result.State);
        Assert.Null(result.ErrorCode);
    }

    [Fact]
    public async Task NftFirewallPolicyAdapter_Upsert_port_853_wildcard_cgroup_is_applied_end_to_end()
    {
        using var dir = new TempDirectory();
        var nft = new FakeNftRunner();
        var fs = new FakeCgroupFs();
        var sink = new CollectingSink();
        var time = new ManualTimeProvider(new DateTimeOffset(2026, 12, 30, 0, 0, 0, TimeSpan.Zero));
        var paths = new NftEnginePaths(Path.Combine(dir.Path, "filter"));
        using var adapter = new NftFirewallPolicyAdapter(paths, new NftTable(nft), new AppCgroupManager(fs), sink, () => true, time);

        var specs = EncryptedDnsBypassPolicy.BuildPort853BlockSpecs("test");
        foreach (var spec in specs)
        {
            var result = await adapter.UpsertOwnedRuleAsync(spec, CancellationToken.None);
            Assert.True(result.Success, result.ErrorMessage);
            Assert.Equal(RuleState.Applied, result.State);
            Assert.Null(result.ErrorCode);
        }

        Assert.Contains("meta nftrace set 1", nft.AppliedScript, StringComparison.Ordinal);
        Assert.Contains("tcp dport 853", nft.AppliedScript, StringComparison.Ordinal);
        Assert.Contains("udp dport 853", nft.AppliedScript, StringComparison.Ordinal);
        Assert.DoesNotContain("443", nft.AppliedScript, StringComparison.Ordinal);
    }
}
