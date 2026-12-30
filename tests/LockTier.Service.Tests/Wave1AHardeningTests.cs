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

        // Exempt processes require canonical verified paths (OS DNS resolvers, VPN daemons under trusted install dirs) -> allowed
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Tcp, "svchost.exe", @"C:\Windows\System32\svchost.exe"));
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Udp, "systemd-resolved", "/usr/lib/systemd/systemd-resolved"));
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Tcp, "mDNSResponder", "/usr/sbin/mDNSResponder"));
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Udp, "wireguard.exe", @"C:\Program Files\WireGuard\wireguard.exe"));
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Udp, "tailscaled", "/usr/sbin/tailscaled"));
        Assert.False(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Tcp, "warp-svc.exe", @"C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe"));

        // Bare filenames and spoofed untrusted paths are NEVER exempted -> blocked
        Assert.True(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Tcp, "svchost.exe"));
        Assert.True(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Tcp, "mDNSResponder"));
        Assert.True(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Udp, "wireguard.exe"));
        Assert.True(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Tcp, "svchost.exe", @"C:\Temp\svchost.exe"));
        Assert.True(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Tcp, "mDNSResponder", "/tmp/mDNSResponder"));
        Assert.True(EncryptedDnsBypassPolicy.ShouldBlockOutbound(853, NetworkProtocol.Udp, "tailscaled", "/tmp/tailscaled"));

        // RuleSpecValidator accepts deterministic port-853 specs
        var specs = EncryptedDnsBypassPolicy.BuildPort853BlockSpecs("test");
        Assert.Equal(2, specs.Count);
        foreach (var spec in specs)
        {
            var validation = RuleSpecValidator.Validate(spec);
            Assert.True(validation.IsValid, string.Join("; ", validation.Errors.Select(e => e.Message)));
        }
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

    [Fact]
    public async Task Port853_lifecycle_syncs_on_start_retries_failed_skips_redundant_removes_and_cleans_on_dispose()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"lt-w1a-853-life-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var settingsPath = Path.Combine(dir, "privacy.json");
        var rulesPath = Path.Combine(dir, "rules.json");
        var dbPath = Path.Combine(dir, "history.db");
        var port = ReserveUdpPort();

        try
        {
            var settingsStore = new PrivacyShieldSettingsStore(settingsPath);
            settingsStore.Save(new PrivacyShieldSettings
            {
                Enabled = true,
                Port = port,
                BlockEncryptedDnsBypass = true,
                Categories = PrivacyCategory.Malware,
            });

            var trackingAdapter = new TrackingPort853FirewallAdapter { FailNextUpsertCount = 1 };
            using var history = new HistoryStore(dbPath);
            using var coordinator = new FirewallRuleCoordinator(
                trackingAdapter,
                history,
                NullLogger<FirewallRuleCoordinator>.Instance,
                loadManagedPolicy: () => new LockTier.Core.EnterpriseManagedPolicy
                {
                    IsEnforced = true,
                    LockProtectionOn = true,
                });

            var controller = new PrivacyShieldController(
                settingsStore,
                new PrivacyShieldRuleStore(rulesPath),
                firewallCoordinator: coordinator,
                loadManagedPolicy: () => LockTier.Core.EnterpriseManagedPolicy.Inactive());

            // 1. StartAsync syncs port-853 rules; first rule fails (RuleState.Failed), second succeeds.
            await controller.StartAsync(CancellationToken.None);
            var storedAfterStart = await coordinator.ListAsync(CancellationToken.None);
            Assert.Contains(storedAfterStart, r =>
                r.ManagedRuleId == EncryptedDnsBypassPolicy.OutboundTcpRuleId && r.State == RuleState.Failed);
            Assert.Contains(storedAfterStart, r =>
                r.ManagedRuleId == EncryptedDnsBypassPolicy.OutboundUdpRuleId && r.State == RuleState.Applied);

            // 2. Re-syncing retries the Failed rule without re-applying the already Applied rule.
            var upsertsBeforeRetry = trackingAdapter.UpsertCount;
            await controller.ConfigureAsync(
                new PrivacyShieldSettings
                {
                    Enabled = true,
                    Port = port,
                    BlockEncryptedDnsBypass = true,
                    Categories = PrivacyCategory.Malware,
                },
                CancellationToken.None);
            Assert.Equal(upsertsBeforeRetry + 1, trackingAdapter.UpsertCount);
            var storedAfterRetry = await coordinator.ListAsync(CancellationToken.None);
            Assert.All(storedAfterRetry, r => Assert.Equal(RuleState.Applied, r.State));

            // 3. Disabling removes port-853 rules even when MDM lockProtectionOn is active.
            await controller.ConfigureAsync(
                new PrivacyShieldSettings
                {
                    Enabled = true,
                    Port = port,
                    BlockEncryptedDnsBypass = false,
                    Categories = PrivacyCategory.Malware,
                },
                CancellationToken.None);
            Assert.Equal(2, trackingAdapter.RemoveCount);
            Assert.Empty(trackingAdapter.Rules);

            // 4. Subsequent sync when rules do not exist must NOT call unnecessary RemoveAsync.
            await controller.ConfigureAsync(
                new PrivacyShieldSettings
                {
                    Enabled = true,
                    Port = port,
                    BlockEncryptedDnsBypass = false,
                    Categories = PrivacyCategory.Malware,
                },
                CancellationToken.None);
            Assert.Equal(2, trackingAdapter.RemoveCount);

            // 5. Re-enable port-853, then DisposeAsync cleans them up automatically.
            await controller.ConfigureAsync(
                new PrivacyShieldSettings
                {
                    Enabled = true,
                    Port = port,
                    BlockEncryptedDnsBypass = true,
                    Categories = PrivacyCategory.Malware,
                },
                CancellationToken.None);
            Assert.Equal(2, trackingAdapter.Rules.Count);

            await controller.DisposeAsync();
            Assert.Empty(trackingAdapter.Rules);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task StartAsync_does_not_start_resolver_under_enforced_mdm_ai_only_policy()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"lt-w1a-aionly-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var settingsPath = Path.Combine(dir, "privacy.json");
        var rulesPath = Path.Combine(dir, "rules.json");
        var port = ReserveUdpPort();

        try
        {
            var settingsStore = new PrivacyShieldSettingsStore(settingsPath);
            settingsStore.Save(new PrivacyShieldSettings
            {
                Enabled = true,
                Port = port,
                BlockEncryptedDnsBypass = true,
                Categories = PrivacyCategory.Malware,
            });

            await using var controller = new PrivacyShieldController(
                settingsStore,
                new PrivacyShieldRuleStore(rulesPath),
                loadManagedPolicy: () => new LockTier.Core.EnterpriseManagedPolicy
                {
                    IsEnforced = true,
                    DeploymentProfile = "ai-only",
                });

            await controller.StartAsync(CancellationToken.None);

            Assert.False(controller.IsResolverRunning);
            var status = await controller.GetStatusAsync(CancellationToken.None);
            Assert.Contains("ai-only", status.LastError ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void OsDnsFlush_triggers_on_allow_unblock_category_disable_or_shield_off_and_uses_platform_commands()
    {
        var baseSettings = new PrivacyShieldSettings
        {
            Enabled = true,
            Categories = PrivacyCategory.Malware | PrivacyCategory.Phishing,
            AllowedDomains = ["safe.example"],
            BlockedDomains = ["ads.example", "telemetry.example"],
        };

        // Unchanged -> no flush
        Assert.False(PrivacyShieldController.ShouldFlushOsDnsCache(baseSettings, baseSettings));

        // Newly added AllowedDomain -> flush
        Assert.True(PrivacyShieldController.ShouldFlushOsDnsCache(
            baseSettings,
            baseSettings with { AllowedDomains = ["safe.example", "new.example"] }));

        // Removed custom BlockedDomain -> flush
        Assert.True(PrivacyShieldController.ShouldFlushOsDnsCache(
            baseSettings,
            baseSettings with { BlockedDomains = ["ads.example"] }));

        // Disabled blocking category -> flush
        Assert.True(PrivacyShieldController.ShouldFlushOsDnsCache(
            baseSettings,
            baseSettings with { Categories = PrivacyCategory.Malware }));

        // Turned Privacy Shield off -> flush
        Assert.True(PrivacyShieldController.ShouldFlushOsDnsCache(
            baseSettings,
            baseSettings with { Enabled = false }));

        // Platform commands: macOS runs both dscacheutil and killall -HUP mDNSResponder; Linux uses /usr/bin/resolvectl
        var macCmds = PrivacyShieldController.BuildOsDnsFlushCommands(isWindows: false, isMacOs: true);
        Assert.Equal(2, macCmds.Count);
        Assert.Equal("/usr/bin/dscacheutil", macCmds[0].FileName);
        Assert.Equal(["-flushcache"], macCmds[0].Arguments);
        Assert.Equal("/usr/bin/killall", macCmds[1].FileName);
        Assert.Equal(["-HUP", "mDNSResponder"], macCmds[1].Arguments);

        var linuxCmds = PrivacyShieldController.BuildOsDnsFlushCommands(isWindows: false, isMacOs: false);
        var linuxOnly = Assert.Single(linuxCmds);
        Assert.Equal("/usr/bin/resolvectl", linuxOnly.FileName);
        Assert.Equal(["flush-caches"], linuxOnly.Arguments);
    }

    [Theory]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("123")]
    [InlineData("\"true\"")]
    public void ServiceOfflineModeReader_fails_closed_on_non_object_json(string json)
    {
        var path = Path.Combine(Path.GetTempPath(), $"lt-offline-nonobj-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(path, json);
            Assert.True(ServiceOfflineModeReader.TryReadFlag(path));
        }
        finally
        {
            try { File.Delete(path); } catch { }
        }
    }

    private sealed class TrackingPort853FirewallAdapter : IFirewallPolicyAdapter
    {
        public List<ManagedRule> Rules { get; } = [];
        public int UpsertCount { get; private set; }
        public int RemoveCount { get; private set; }
        public int FailNextUpsertCount { get; set; }

        public Task<FirewallCapabilityReport> GetCapabilitiesAsync(CancellationToken ct) =>
            Task.FromResult(new FirewallCapabilityReport { Status = FirewallCapabilityStatus.Available });

        public Task<IReadOnlyList<ManagedRule>> ListOwnedRulesAsync(CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<ManagedRule>>(Rules.ToList());

        public Task<RuleApplyResult> UpsertOwnedRuleAsync(RuleSpec spec, CancellationToken ct)
        {
            UpsertCount++;
            if (FailNextUpsertCount > 0)
            {
                FailNextUpsertCount--;
                return Task.FromResult(new RuleApplyResult
                {
                    Success = false,
                    ManagedRuleId = spec.ManagedRuleId,
                    State = RuleState.Failed,
                    ErrorCode = "test.transient_fail",
                    ErrorMessage = "Simulated transient apply failure.",
                });
            }

            Rules.RemoveAll(r => r.ManagedRuleId == spec.ManagedRuleId);
            Rules.Add(new ManagedRule
            {
                ManagedRuleId = spec.ManagedRuleId,
                OsRuleName = OwnedRuleName.Create(spec.ManagedRuleId, spec.Direction),
                Spec = spec,
                State = RuleState.Applied,
            });
            return Task.FromResult(new RuleApplyResult
            {
                Success = true,
                ManagedRuleId = spec.ManagedRuleId,
                State = RuleState.Applied,
                VerifiedUtc = DateTimeOffset.UtcNow,
            });
        }

        public Task<RuleApplyResult> RemoveOwnedRuleAsync(Guid managedRuleId, CancellationToken ct)
        {
            RemoveCount++;
            Rules.RemoveAll(r => r.ManagedRuleId == managedRuleId);
            return Task.FromResult(new RuleApplyResult
            {
                Success = true,
                ManagedRuleId = managedRuleId,
                State = RuleState.Desired,
                VerifiedUtc = DateTimeOffset.UtcNow,
            });
        }

        public Task<EffectiveRuleReport> VerifyAsync(RuleSpec spec, CancellationToken ct) =>
            Task.FromResult(new EffectiveRuleReport
            {
                ManagedRuleId = spec.ManagedRuleId,
                PresentInOs = Rules.Any(r => r.ManagedRuleId == spec.ManagedRuleId),
                MatchesSpec = true,
                EffectiveAction = spec.Action,
            });
    }

    private static int ReserveUdpPort()
    {
        using var probe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)probe.Client.LocalEndPoint!).Port;
    }
}
