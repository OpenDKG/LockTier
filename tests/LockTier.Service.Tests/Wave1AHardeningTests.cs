// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Sockets;
using LockTier.Contracts.Firewall;
using LockTier.Contracts.Privacy;
using LockTier.Contracts.Protection;
using LockTier.Core.Firewall;
using LockTier.Core.Protection;
using LockTier.Persistence;
using LockTier.Service.Hosting.Ipc;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class Wave1AHardeningTests
{
    [Fact]
    public async Task PrivacyShieldController_preserves_AiTelemetry_and_blocks_telemetry_while_allowing_work_domains()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"lt-w1a-ai-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var settingsPath = Path.Combine(dir, "privacy.json");
        var rulesPath = Path.Combine(dir, "rules.json");
        var port = ReserveUdpPort();

        try
        {
            await using var controller = new PrivacyShieldController(
                new PrivacyShieldSettingsStore(settingsPath),
                new PrivacyShieldRuleStore(rulesPath));

            var status = await controller.ConfigureAsync(
                new PrivacyShieldSettings
                {
                    Enabled = true,
                    Port = port,
                    Profile = PrivacyShieldProfile.Balanced,
                    Categories = PrivacyCategory.Malware | PrivacyCategory.Phishing | PrivacyCategory.AiTelemetry,
                },
                CancellationToken.None);

            Assert.True(status.Running);
            Assert.True(status.Settings.Categories.HasFlag(PrivacyCategory.AiTelemetry));

            // Reload from disk to verify Normalize() does not strip AiTelemetry
            var persisted = new PrivacyShieldSettingsStore(settingsPath).Load();
            Assert.True(persisted.Categories.HasFlag(PrivacyCategory.AiTelemetry));

            // Verify live policy evaluation: AI telemetry blocked, essential work/auth domains allowed
            var policy = PrivacyShieldPolicy.Create(persisted);
            Assert.True(policy.Evaluate("statsig.anthropic.com").Blocked);
            Assert.True(policy.Evaluate("metrics.cursor.sh").Blocked);
            Assert.False(policy.Evaluate("api.anthropic.com").Blocked);
            Assert.False(policy.Evaluate("api.openai.com").Blocked);
            Assert.False(policy.Evaluate("opencode.ai").Blocked);
            Assert.False(policy.Evaluate("models.dev").Blocked);
            Assert.False(policy.Evaluate("devin.ai").Blocked);
            Assert.False(policy.Evaluate("storage.googleapis.com").Blocked);
            Assert.False(policy.Evaluate("play.googleapis.com").Blocked);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task BlockEncryptedDnsBypass_syncs_port_853_rules_and_never_touches_port_443()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"lt-w1a-dot-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var settingsPath = Path.Combine(dir, "privacy.json");
        var rulesPath = Path.Combine(dir, "rules.json");
        var dbPath = Path.Combine(dir, "history.db");
        var port = ReserveUdpPort();

        try
        {
            var fakeAdapter = new FakeFirewallPolicyAdapter();
            using var history = new HistoryStore(dbPath);
            using var coordinator = new FirewallRuleCoordinator(
                fakeAdapter,
                history,
                NullLogger<FirewallRuleCoordinator>.Instance);

            await using var controller = new PrivacyShieldController(
                new PrivacyShieldSettingsStore(settingsPath),
                new PrivacyShieldRuleStore(rulesPath),
                firewallCoordinator: coordinator);

            var status = await controller.ConfigureAsync(
                new PrivacyShieldSettings
                {
                    Enabled = true,
                    Port = port,
                    BlockEncryptedDnsBypass = true,
                    StrictFailClosedDns = true,
                    Categories = PrivacyCategory.Malware | PrivacyCategory.AiTelemetry,
                },
                CancellationToken.None);

            Assert.True(status.Running);
            Assert.True(status.Settings.BlockEncryptedDnsBypass);
            Assert.True(status.Settings.StrictFailClosedDns);

            // Both TCP/853 and UDP/853 rules must be applied; never UDP/443
            Assert.Contains(fakeAdapter.Rules, r =>
                r.ManagedRuleId == EncryptedDnsBypassPolicy.OutboundTcpRuleId &&
                r.Spec.Protocol == NetworkProtocol.Tcp &&
                r.Spec.RemotePorts == "853" &&
                r.Spec.Action == FirewallAction.Block);
            Assert.Contains(fakeAdapter.Rules, r =>
                r.ManagedRuleId == EncryptedDnsBypassPolicy.OutboundUdpRuleId &&
                r.Spec.Protocol == NetworkProtocol.Udp &&
                r.Spec.RemotePorts == "853" &&
                r.Spec.Action == FirewallAction.Block);
            Assert.DoesNotContain(fakeAdapter.Rules, r =>
                string.Equals(r.Spec.RemotePorts, "443", StringComparison.Ordinal));

            // Disabling BlockEncryptedDnsBypass removes both port 853 rules
            await controller.ConfigureAsync(
                status.Settings with { BlockEncryptedDnsBypass = false },
                CancellationToken.None);
            Assert.DoesNotContain(fakeAdapter.Rules, r =>
                r.ManagedRuleId == EncryptedDnsBypassPolicy.OutboundTcpRuleId ||
                r.ManagedRuleId == EncryptedDnsBypassPolicy.OutboundUdpRuleId);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void EncryptedDnsBypassPolicy_exempts_locktier_os_dns_and_vpn_and_never_blocks_443()
    {
        // Non-exempt app on port 853 TCP/UDP -> blocked
        Assert.True(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Tcp, "curl"));
        Assert.True(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Udp, "chrome.exe"));

        // Port 443 (HTTPS / HTTP/3) -> NEVER blocked
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(443, NetworkProtocol.Udp, "chrome.exe"));
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(443, NetworkProtocol.Tcp, "chrome.exe"));

        // Exempt processes (OS DNS resolvers, VPN daemons, LockTier own daemon) -> allowed
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Tcp, "svchost.exe"));
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Udp, "systemd-resolved"));
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Tcp, "mDNSResponder"));
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Udp, "wireguard.exe"));
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Udp, "tailscaled"));
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Tcp, "warp-svc.exe"));

        // RuleSpecValidator accepts deterministic port-853 specs
        var specs = EncryptedDnsBypassPolicy.BuildPort853BlockSpecs("test");
        Assert.Equal(2, specs.Count);
        foreach (var spec in specs)
        {
            var validation = RuleSpecValidator.Validate(spec);
            Assert.True(validation.IsValid, string.Join("; ", validation.Errors.Select(e => e.Message)));
        }

        // Linux nftables snippet exempts root/locktierd and never touches port 443
        var nft = EncryptedDnsBypassPolicy.BuildLinuxNftPort853Rules(998);
        Assert.Contains("meta skuid != 0 meta skuid != 998 tcp dport 853", nft, StringComparison.Ordinal);
        Assert.Contains("meta skuid != 0 meta skuid != 998 udp dport 853", nft, StringComparison.Ordinal);
        Assert.DoesNotContain("443", nft, StringComparison.Ordinal);
    }

    [Fact]
    public void ProtectionSettingsStore_TryLoad_preserves_decisions_and_reports_corrupt_or_locked_file()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"lt-w1a-prot-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "protection.json");
        try
        {
            var store = new ProtectionSettingsStore(path);

            // Missing file returns true with default settings
            Assert.True(store.TryLoad(out var initial, maxAttempts: 2, retryDelayMs: 5));
            Assert.Empty(initial.Decisions ?? []);

            // Saved decisions survive reload
            var saved = initial with
            {
                Decisions =
                [
                    new ProtectionDecision
                    {
                        AppName = "demo.exe",
                        AppPath = @"C:\Apps\demo.exe",
                        Action = ProtectionDecisionAction.Allow,
                        DecidedUtc = DateTimeOffset.UtcNow,
                    },
                ],
            };
            store.Save(saved);

            Assert.True(store.TryLoad(out var reloaded, maxAttempts: 2, retryDelayMs: 5));
            var only = Assert.Single(reloaded.Decisions ?? []);
            Assert.Equal(@"C:\Apps\demo.exe", only.AppPath);

            // Corrupt JSON returns false so installer refuses to overwrite existing decisions
            File.WriteAllText(path, "{ invalid json");
            Assert.False(store.TryLoad(out _, maxAttempts: 2, retryDelayMs: 5));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    private static int ReserveUdpPort()
    {
        using var probe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)probe.Client.LocalEndPoint!).Port;
    }
}
