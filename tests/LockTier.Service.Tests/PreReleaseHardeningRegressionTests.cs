// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Sockets;
using LockTier.Contracts.Firewall;
using LockTier.Contracts.Privacy;
using LockTier.Core.Firewall;
using LockTier.Core.Protection;
using LockTier.Persistence;
using LockTier.Service.Hosting.Dns;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class PreReleaseHardeningRegressionTests : IDisposable
{
    private readonly string _tempDir;

    public PreReleaseHardeningRegressionTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "locktier-prerelease-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
        }
    }

    [Fact]
    public void OfflineModeReader_ZeroByteFile_FailsClosed()
    {
        var path = Path.Combine(_tempDir, "service-offline-mode.json");
        File.WriteAllText(path, string.Empty);

        Assert.True(ServiceOfflineModeReader.TryReadFlag(path));
    }

    [Fact]
    public void OfflineModeReader_OversizedFile_FailsClosed()
    {
        var path = Path.Combine(_tempDir, "service-offline-mode.json");
        File.WriteAllText(path, new string(' ', 9000));

        Assert.True(ServiceOfflineModeReader.TryReadFlag(path));
    }

    [Fact]
    public void OfflineModeReader_ValidFalseFile_ReturnsFalse_AndMissingFile_ReturnsFalse()
    {
        var missingPath = Path.Combine(_tempDir, "does-not-exist.json");
        Assert.False(ServiceOfflineModeReader.TryReadFlag(missingPath));

        var falsePath = Path.Combine(_tempDir, "offline-false.json");
        File.WriteAllText(falsePath, "{\"offlineMode\":false}");
        Assert.False(ServiceOfflineModeReader.TryReadFlag(falsePath));

        var truePath = Path.Combine(_tempDir, "offline-true.json");
        File.WriteAllText(truePath, "{\"offlineMode\":true}");
        Assert.True(ServiceOfflineModeReader.TryReadFlag(truePath));
    }

    [Fact]
    public async Task Port53BindConflict_DoesNotActivatePort853Blocking()
    {
        // Occupy a loopback UDP port to force DnsProxyServer bind failure (_server == null).
        using var blocker = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var occupiedPort = ((IPEndPoint)blocker.Client.LocalEndPoint!).Port;

        var settingsPath = Path.Combine(_tempDir, "privacy-shield.json");
        var settingsStore = new PrivacyShieldSettingsStore(settingsPath);
        settingsStore.Save(new PrivacyShieldSettings
        {
            Enabled = true,
            Port = occupiedPort,
            BlockEncryptedDnsBypass = true,
            UpstreamDns = "https://1.1.1.1/dns-query",
            EncryptDnsViaDoh = true,
            AutoPointAdapterDns = false,
            AutoUpdateSources = false,
        });

        var dbPath = Path.Combine(_tempDir, "history.db");
        using var history = new HistoryStore(dbPath);
        await history.InitializeAsync();

        var adapter = new RecordingFirewallAdapter();
        using var coordinator = new FirewallRuleCoordinator(
            adapter,
            history,
            NullLogger<FirewallRuleCoordinator>.Instance);

        await using var controller = new PrivacyShieldController(
            settingsStore,
            ruleStore: new PrivacyShieldRuleStore(Path.Combine(_tempDir, "rules.json")),
            dnsPlatform: NullPrivacyDnsPlatform.Instance,
            firewallCoordinator: coordinator);

        await controller.StartAsync(CancellationToken.None);

        Assert.False(controller.IsResolverRunning);
        Assert.Empty(adapter.AppliedSpecs);
    }

    [Fact]
    public async Task VerifySpecAsync_DetectsAndCleansOrphanedPort853OsFiltersWithoutSqliteRows()
    {
        var dbPath = Path.Combine(_tempDir, "orphan-history.db");
        using var history = new HistoryStore(dbPath);
        await history.InitializeAsync();

        var adapter = new RecordingFirewallAdapter();
        // Seed orphaned OS port-853 filters directly in the OS adapter WITHOUT any SQLite rows.
        foreach (var spec in EncryptedDnsBypassPolicy.BuildPort853BlockSpecs("orphan-seed"))
        {
            adapter.SeedOsRule(spec);
        }

        using var coordinator = new FirewallRuleCoordinator(
            adapter,
            history,
            NullLogger<FirewallRuleCoordinator>.Instance);

        // VerifyAsync(Guid) cannot see rules without SQLite rows, whereas VerifySpecAsync(RuleSpec) does.
        var tcpSpec = EncryptedDnsBypassPolicy.BuildPort853BlockSpecs("test")[0];
        var verifyById = await coordinator.VerifyAsync(tcpSpec.ManagedRuleId, CancellationToken.None);
        Assert.False(verifyById.PresentInOs);

        var verifyBySpec = await coordinator.VerifySpecAsync(tcpSpec, CancellationToken.None);
        Assert.True(verifyBySpec.PresentInOs);

        // Now start a disabled PrivacyShieldController and confirm it detects & removes the orphaned filters.
        var settingsPath = Path.Combine(_tempDir, "privacy-disabled.json");
        var settingsStore = new PrivacyShieldSettingsStore(settingsPath);
        settingsStore.Save(new PrivacyShieldSettings
        {
            Enabled = false,
            BlockEncryptedDnsBypass = true,
            AutoPointAdapterDns = false,
            AutoUpdateSources = false,
        });

        await using var controller = new PrivacyShieldController(
            settingsStore,
            ruleStore: new PrivacyShieldRuleStore(Path.Combine(_tempDir, "rules2.json")),
            dnsPlatform: NullPrivacyDnsPlatform.Instance,
            firewallCoordinator: coordinator);

        await controller.StartAsync(CancellationToken.None);

        Assert.Contains(EncryptedDnsBypassPolicy.OutboundTcpRuleId, adapter.RemovedIds);
        Assert.Contains(EncryptedDnsBypassPolicy.OutboundUdpRuleId, adapter.RemovedIds);
        Assert.False((await coordinator.VerifySpecAsync(tcpSpec, CancellationToken.None)).PresentInOs);
    }

    [Fact]
    public void BlockedHistoryStore_AtomicWriteAndCorruptJsonPreservation()
    {
        var historyPath = Path.Combine(_tempDir, "blocked.jsonl");
        File.WriteAllText(
            historyPath,
            "{\"domain\":\"valid.example\",\"category\":\"ads\",\"blockedUtc\":\"2026-01-01T00:00:00Z\"}\n" +
            "{this-is-corrupt-json\n");

        using (var store = new PrivacyShieldBlockedHistoryStore(historyPath))
        {
            // Corrupt file should be preserved as .corrupt-<utc> while valid entries still load.
            var corruptBackups = Directory.GetFiles(_tempDir, "blocked.jsonl.corrupt-*");
            Assert.NotEmpty(corruptBackups);

            var initial = store.LoadRecent();
            Assert.Single(initial);
            Assert.Equal("valid.example", initial[0].Domain);

            store.Append(new PrivacyShieldBlockedEvent("tracker.example", PrivacyCategory.Tracking, DateTimeOffset.UtcNow));
            store.Flush();

            // No leftover .tmp-* files after atomic File.Move.
            Assert.Empty(Directory.GetFiles(_tempDir, "blocked.jsonl.tmp-*"));
        }

        // Re-opening reads the clean atomically written file with both valid entries.
        using var reloaded = new PrivacyShieldBlockedHistoryStore(historyPath);
        var entries = reloaded.LoadRecent();
        Assert.Equal(2, entries.Count);
        Assert.Contains(entries, e => e.Domain == "valid.example");
        Assert.Contains(entries, e => e.Domain == "tracker.example");
    }

    private sealed class RecordingFirewallAdapter : IFirewallPolicyAdapter
    {
        private readonly Dictionary<Guid, RuleSpec> _osRules = [];

        public List<RuleSpec> AppliedSpecs { get; } = [];
        public List<Guid> RemovedIds { get; } = [];

        public void SeedOsRule(RuleSpec spec) => _osRules[spec.ManagedRuleId] = spec;

        public Task<FirewallCapabilityReport> GetCapabilitiesAsync(CancellationToken ct) =>
            Task.FromResult(new FirewallCapabilityReport { Status = FirewallCapabilityStatus.Available });

        public Task<IReadOnlyList<ManagedRule>> ListOwnedRulesAsync(CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<ManagedRule>>([]);

        public Task<RuleApplyResult> UpsertOwnedRuleAsync(RuleSpec spec, CancellationToken ct)
        {
            AppliedSpecs.Add(spec);
            _osRules[spec.ManagedRuleId] = spec;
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
            RemovedIds.Add(managedRuleId);
            _osRules.Remove(managedRuleId);
            return Task.FromResult(new RuleApplyResult
            {
                Success = true,
                ManagedRuleId = managedRuleId,
                State = RuleState.Desired,
                VerifiedUtc = DateTimeOffset.UtcNow,
            });
        }

        public Task<EffectiveRuleReport> VerifyAsync(RuleSpec spec, CancellationToken ct)
        {
            var present = _osRules.ContainsKey(spec.ManagedRuleId);
            return Task.FromResult(new EffectiveRuleReport
            {
                ManagedRuleId = spec.ManagedRuleId,
                PresentInOs = present,
                MatchesSpec = present,
                EffectiveAction = present ? spec.Action : null,
            });
        }
    }
}
