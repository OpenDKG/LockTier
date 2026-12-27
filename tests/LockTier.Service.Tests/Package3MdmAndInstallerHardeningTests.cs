// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Firewall;
using LockTier.Contracts.NetworkRecovery;
using LockTier.Contracts.Privacy;
using LockTier.Contracts.Protection;
using LockTier.Core;
using LockTier.Core.Firewall;
using LockTier.Core.Protection;
using LockTier.Persistence;
using LockTier.Service;
using LockTier.Service.Hosting.Dns;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class Package3MdmAndInstallerHardeningTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "locktier-pkg3-mdm-" + Guid.NewGuid().ToString("N"));

    public Package3MdmAndInstallerHardeningTests()
    {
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

    private static EnterpriseManagedPolicy LockedMdm() => new()
    {
        IsEnforced = true,
        LockProtectionOn = true,
        LockPrivacyShieldOn = true,
    };

    [Fact]
    public async Task NetworkRecoveryController_blocks_non_break_glass_restore_under_mdm_and_allows_elevated_break_glass()
    {
        var snapshotPath = Path.Combine(_tempDir, "network-recovery.txt");
        var dns = new StubRecoveryDns();
        var fw = new StubRecoveryFirewall();

        using var ipcController = new NetworkRecoveryController(
            dns,
            fw,
            isWriteAuthorized: () => true,
            isProtectionActive: () => true,
            snapshotPath: snapshotPath,
            loadManagedPolicy: LockedMdm,
            isElevatedBreakGlass: false);

        var capture = await ipcController.CaptureAsync("S-1-5-18", CancellationToken.None);
        Assert.Equal(NetworkRecoveryStatus.Succeeded, capture.Status);

        var blocked = await ipcController.RestoreAsync("S-1-5-21-1001", CancellationToken.None);
        Assert.Equal(NetworkRecoveryStatus.NotAuthorized, blocked.Status);
        Assert.Contains(blocked.Problems, p => p.Code == "recovery.mdm_locked");

        using var breakGlassController = new NetworkRecoveryController(
            dns,
            fw,
            isWriteAuthorized: () => true,
            isProtectionActive: () => true,
            snapshotPath: snapshotPath,
            loadManagedPolicy: LockedMdm,
            isElevatedBreakGlass: true);

        var allowed = await breakGlassController.RestoreAsync("S-1-5-18", CancellationToken.None);
        Assert.Equal(NetworkRecoveryStatus.Succeeded, allowed.Status);
    }

    [Fact]
    public async Task PrivacyShieldController_blocks_weakening_settings_under_mdm()
    {
        var settingsStore = new PrivacyShieldSettingsStore(Path.Combine(_tempDir, "privacy-shield.json"));
        var ruleStore = new PrivacyShieldRuleStore(Path.Combine(_tempDir, "privacy-rules.json"));
        await using var controller = new PrivacyShieldController(
            settingsStore,
            ruleStore,
            dnsPlatform: NullPrivacyDnsPlatform.Instance,
            loadManagedPolicy: LockedMdm);

        var disableStatus = await controller.ConfigureAsync(
            new PrivacyShieldSettings { Enabled = false },
            CancellationToken.None);
        Assert.Contains("lockPrivacyShieldOn", disableStatus.LastError, StringComparison.Ordinal);

        var zeroCategoriesStatus = await controller.ConfigureAsync(
            new PrivacyShieldSettings
            {
                Enabled = true,
                Categories = PrivacyCategory.None,
                BlockedDomains = ["tracker.example"],
                AutoPointAdapterDns = true,
                EncryptDnsViaDoh = true,
            },
            CancellationToken.None);
        Assert.Contains("categories cannot be cleared", zeroCategoriesStatus.LastError, StringComparison.OrdinalIgnoreCase);

        var noAdapterDnsStatus = await controller.ConfigureAsync(
            new PrivacyShieldSettings
            {
                Enabled = true,
                Categories = PrivacyCategory.Malware,
                AutoPointAdapterDns = false,
                EncryptDnsViaDoh = true,
            },
            CancellationToken.None);
        Assert.Contains("adapter DNS", noAdapterDnsStatus.LastError, StringComparison.OrdinalIgnoreCase);

        var noDohStatus = await controller.ConfigureAsync(
            new PrivacyShieldSettings
            {
                Enabled = true,
                Categories = PrivacyCategory.Malware,
                AutoPointAdapterDns = true,
                EncryptDnsViaDoh = false,
            },
            CancellationToken.None);
        Assert.Contains("DoH", noDohStatus.LastError, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task FirewallRuleCoordinator_and_ProtectionController_block_weakening_under_mdm()
    {
        using var history = new HistoryStore(Path.Combine(_tempDir, "locktier.db"));
        var adapter = new FakeFirewallPolicyAdapter();
        using var coordinator = new FirewallRuleCoordinator(
            adapter,
            history,
            NullLogger<FirewallRuleCoordinator>.Instance,
            loadManagedPolicy: LockedMdm);

        var appPath = Path.Combine(_tempDir, "blocked-app.exe");
        var ruleId = RuleIdentity.ForApp(appPath, FirewallDirection.Outbound);
        var apply = await coordinator.ApplyAsync(
            new RuleSpec
            {
                ManagedRuleId = ruleId,
                AppPath = appPath,
                Direction = FirewallDirection.Outbound,
                Action = FirewallAction.Block,
                Profiles = FirewallProfile.All,
                Protocol = NetworkProtocol.Any,
                CreatedBy = "S-1-5-18",
            },
            "S-1-5-18",
            CancellationToken.None);
        Assert.True(apply.Success);

        var remove = await coordinator.RemoveAsync(ruleId, "S-1-5-21-1001", CancellationToken.None);
        Assert.False(remove.Success);
        Assert.Equal("rule.mdm_locked", remove.ErrorCode);

        var settingsStore = new ProtectionSettingsStore(Path.Combine(_tempDir, "protection.json"));
        settingsStore.Save(new ProtectionSettings
        {
            Enabled = true,
            DefaultPolicy = "ask",
            AgentLockdown = true,
            Decisions =
            [
                new ProtectionDecision
                {
                    AppPath = appPath,
                    AppName = "blocked-app.exe",
                    Action = ProtectionDecisionAction.Block,
                    DecidedUtc = DateTimeOffset.UtcNow,
                    ManagedRuleId = ruleId,
                },
            ],
        });

        var cache = new ConnectionSnapshotCache();
        using var protection = new ProtectionController(
            settingsStore,
            cache,
            coordinator,
            NullLogger<ProtectionController>.Instance,
            loadManagedPolicy: LockedMdm);

        var disableLockdown = await protection.SetAgentLockdownAsync(false, "S-1-5-21-1001", CancellationToken.None);
        Assert.Contains("lockProtectionOn", disableLockdown.LastError, StringComparison.Ordinal);

        var allowBlocked = await protection.DecideAsync(
            new ProtectionDecideRequest
            {
                AppPath = appPath,
                AppName = "blocked-app.exe",
                Action = ProtectionDecisionAction.Allow,
            },
            "S-1-5-21-1001",
            CancellationToken.None);
        Assert.Contains("lockProtectionOn", allowBlocked.LastError, StringComparison.Ordinal);
    }

    private sealed class StubRecoveryDns : INetworkRecoveryDnsAdapter
    {
        public IReadOnlyList<NetworkAdapterDnsState> CaptureDns() => [];
        public void ApplyDns(NetworkAdapterDnsState adapter) { }
        public void FlushDnsCache() { }
        public bool AnyAdapterUsesLoopbackDns() => false;
    }

    private sealed class StubRecoveryFirewall : IOwnedRuleRecoveryAdapter
    {
        public Task<IReadOnlyList<ManagedRule>> ListOwnedRulesAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<ManagedRule>>([]);

        public Task<OwnedRulePresence> InspectOwnedRuleAsync(Guid managedRuleId, FirewallDirection direction, CancellationToken cancellationToken) =>
            Task.FromResult(OwnedRulePresence.Absent);

        public Task<RuleApplyResult> RemoveCapturedOwnedRuleAsync(Guid managedRuleId, FirewallDirection direction, CancellationToken cancellationToken) =>
            Task.FromResult(new RuleApplyResult { Success = true, ManagedRuleId = managedRuleId, State = RuleState.Applied });
    }
}
