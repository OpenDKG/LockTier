// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using LockTier.Contracts.Firewall;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.Protection;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class Wave1UiUxAuditFixTests
{
    private static string RepoRoot =>
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));

    [Fact]
    public void LockTierPalette_defines_DangerForeground_in_all_10_themes()
    {
        var palettePath = Path.Combine(RepoRoot, "src", "LockTier.UI.Avalonia", "Themes", "LockTierPalette.axaml");
        var text = File.ReadAllText(palettePath);
        var count = Regex.Count(text, @"x:Key=""LockTier\.DangerForeground""");
        Assert.Equal(10, count);
    }

    [Fact]
    public void PlansAndPricing_uses_corporate_email_and_AgentHealth_has_canary_picker()
    {
        var pricingText = File.ReadAllText(Path.Combine(RepoRoot, "src", "LockTier.UI.Avalonia", "Views", "PlansAndPricingView.axaml"));
        Assert.Contains("corporate@m3vc.org", pricingText, StringComparison.Ordinal);

        var agentHealthText = File.ReadAllText(Path.Combine(RepoRoot, "src", "LockTier.UI.Avalonia", "Views", "AgentHealthView.axaml"));
        Assert.Contains("AiHarnessPrivacy.CanaryHarnessOptions", agentHealthText, StringComparison.Ordinal);
        Assert.Contains("AiHarnessPrivacy.SelectedCanaryHarness", agentHealthText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Firewall_search_filters_FilteredRules_and_FilteredDecisions_without_mutating_Rules_or_Decisions()
    {
        var rule1 = new ManagedRule
        {
            ManagedRuleId = Guid.NewGuid(),
            OsRuleName = "LockTier::rule1",
            State = RuleState.Applied,
            Spec = new RuleSpec
            {
                ManagedRuleId = Guid.NewGuid(),
                AppPath = @"C:\Apps\Alpha\alpha.exe",
                Direction = FirewallDirection.Outbound,
                Action = FirewallAction.Block,
                Profiles = FirewallProfile.All,
                Protocol = NetworkProtocol.Tcp,
                RemotePorts = "443",
                Enabled = true,
                CreatedBy = "test",
                Description = "Alpha block",
            },
        };
        var rule2 = new ManagedRule
        {
            ManagedRuleId = Guid.NewGuid(),
            OsRuleName = "LockTier::rule2",
            State = RuleState.Applied,
            Spec = new RuleSpec
            {
                ManagedRuleId = Guid.NewGuid(),
                AppPath = @"C:\Apps\Beta\beta.exe",
                Direction = FirewallDirection.Outbound,
                Action = FirewallAction.Block,
                Profiles = FirewallProfile.All,
                Protocol = NetworkProtocol.Tcp,
                RemotePorts = "8080",
                Enabled = true,
                CreatedBy = "test",
                Description = "Beta block",
            },
        };

        var decision1 = new ProtectionDecision
        {
            AppPath = @"C:\Apps\Alpha\alpha.exe",
            AppName = "alpha.exe",
            Action = ProtectionDecisionAction.Block,
            DecidedUtc = DateTimeOffset.UtcNow,
        };
        var decision2 = new ProtectionDecision
        {
            AppPath = @"C:\Apps\Beta\beta.exe",
            AppName = "beta.exe",
            Action = ProtectionDecisionAction.Block,
            DecidedUtc = DateTimeOffset.UtcNow.AddMinutes(-1),
        };

        var client = new FakeFirewallClient(
            new FirewallRulesSnapshot
            {
                Capability = new FirewallCapabilityReport
                {
                    Status = FirewallCapabilityStatus.Available,
                    ManagedRulesReadable = true,
                    ManagedRuleCount = 2,
                },
                WritesEnabled = true,
                Rules = [rule1, rule2],
            },
            new ProtectionStatus
            {
                Enabled = true,
                WriteGateOpen = true,
                ServiceElevated = true,
                AccountName = "SYSTEM",
                DefaultPolicy = "ask",
                OwnedRuleCount = 2,
                Pending = [],
                Decisions = [decision1, decision2],
                AgentPaths = [],
            });

        using var vm = new FirewallPageViewModel(client, new NullUserInteraction());
        await vm.RefreshCommand.ExecuteAsync(null);

        Assert.Equal(2, vm.Rules.Count);
        Assert.Equal(2, vm.FilteredRules.Count);
        Assert.Equal(2, vm.Decisions.Count);
        Assert.Equal(2, vm.FilteredDecisions.Count);

        vm.RuleSearchQuery = "alpha";
        Assert.Equal(2, vm.Rules.Count);
        Assert.Single(vm.FilteredRules);
        Assert.Contains("alpha.exe", vm.FilteredRules[0].Application, StringComparison.OrdinalIgnoreCase);

        vm.DecisionSearchQuery = "beta";
        Assert.Equal(2, vm.Decisions.Count);
        Assert.Single(vm.FilteredDecisions);
        Assert.Equal("beta.exe", vm.FilteredDecisions[0].AppName);
    }

    [Fact]
    public void Shell_shares_single_AiHarnessPrivacy_and_MiniHome_hides_Agent_in_Slim_profile()
    {
        using var shell = new ShellViewModel(new EmptySnapshotSource(), new ManualUiTimerFactory());

        Assert.Same(shell.PrivacyShield.AiHarnessPrivacy, shell.PrivacyOverview.AiHarnessPrivacy);
        Assert.Same(shell.PrivacyShield.AiHarnessPrivacy, shell.AgentHealth.AiHarnessPrivacy);

        // Full profile includes Agent segment; Slim profile hides Agent segment
        shell.RefreshInstallProfile(new InstallProfileSnapshot(InstallProfileStore.FullProfile, true, true, true));
        Assert.Contains(shell.MiniHome.DefenseRingSegments, s => s.Id == "agent");

        shell.RefreshInstallProfile(new InstallProfileSnapshot(InstallProfileStore.SlimProfile, false, false, false));
        Assert.DoesNotContain(shell.MiniHome.DefenseRingSegments, s => s.Id == "agent");

        // Binary Watch advisory surfaces in MiniHome AttentionItems
        shell.PrivacyShield.AiHarnessPrivacy.HasBinaryAdvisory = true;
        shell.PrivacyShield.AiHarnessPrivacy.BinaryWatchSummaryText = "1 modified AI harness binary detected.";
        Assert.True(shell.MiniHome.HasBinaryWatchAdvisory);
        Assert.Contains(shell.MiniHome.AttentionItems, item => item.Title.Contains("Binary Watch", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Firewall_TryBlockOutboundAppAsync_guards_own_binary_and_marshals_refresh_off_ui_thread()
    {
        var client = new FakeFirewallClient(
            new FirewallRulesSnapshot
            {
                Capability = new FirewallCapabilityReport
                {
                    Status = FirewallCapabilityStatus.Available,
                    ManagedRulesReadable = true,
                    ManagedRuleCount = 0,
                },
                WritesEnabled = true,
                Rules = [],
            },
            new ProtectionStatus
            {
                Enabled = true,
                WriteGateOpen = true,
                ServiceElevated = true,
                AccountName = "SYSTEM",
                DefaultPolicy = "ask",
                OwnedRuleCount = 0,
                Pending = [],
                Decisions = [],
                AgentPaths = [],
            });

        using var vm = new FirewallPageViewModel(client, new NullUserInteraction());

        // Portable LockTier binary under AppContext.BaseDirectory must be refused before any RuleApply IPC is sent
        var ownPortablePath = Path.Combine(AppContext.BaseDirectory, "LockTier.Desktop.exe");
        var blockedOwn = await vm.TryBlockOutboundAppAsync(ownPortablePath, "self-test");
        Assert.False(blockedOwn);
        Assert.Equal(0, client.RuleApplyCount);

        // Non-LockTier absolute binary called from a background thread must succeed without crashing off the UI thread
        var targetAppPath = Path.Combine(Path.GetTempPath(), "sample-untrusted-app.exe");
        var blockedOffUiThread = await Task.Run(() => vm.TryBlockOutboundAppAsync(targetAppPath, "bg-thread-test"));
        Assert.True(blockedOffUiThread);
        Assert.Equal(1, client.RuleApplyCount);
    }

    [Fact]
    public void NanoHome_forwards_TotalShieldsCount_on_install_profile_change()
    {
        using var shell = new ShellViewModel(new EmptySnapshotSource(), new ManualUiTimerFactory());
        var raisedProperties = new List<string>();
        shell.NanoHome.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is not null)
            {
                raisedProperties.Add(e.PropertyName);
            }
        };

        shell.RefreshInstallProfile(new InstallProfileSnapshot(InstallProfileStore.SlimProfile, false, false, false));
        Assert.Equal(5, shell.NanoHome.TotalShieldsCount);
        Assert.Contains(nameof(NanoHomePageViewModel.TotalShieldsCount), raisedProperties);

        raisedProperties.Clear();
        shell.RefreshInstallProfile(new InstallProfileSnapshot(InstallProfileStore.FullProfile, true, true, true));
        Assert.Equal(6, shell.NanoHome.TotalShieldsCount);
        Assert.Contains(nameof(NanoHomePageViewModel.TotalShieldsCount), raisedProperties);
    }

    [Fact]
    public void MiniHome_Slim_profile_defaults_right_panel_and_tiles_to_Firewall_with_dynamic_back_button()
    {
        using var shell = new ShellViewModel(new EmptySnapshotSource(), new ManualUiTimerFactory());

        shell.RefreshInstallProfile(new InstallProfileSnapshot(InstallProfileStore.SlimProfile, false, false, false));
        shell.MiniHome.SelectedShieldId = null;

        Assert.True(shell.MiniHome.IsSlimInstallProfile);
        Assert.False(shell.MiniHome.IsRightPanelAgent);
        Assert.True(shell.MiniHome.IsRightPanelFirewall);
        Assert.StartsWith("FIREWALL", shell.MiniHome.RightPanelHeaderTitle, StringComparison.Ordinal);
        Assert.Equal("Open Firewall", shell.MiniHome.RightPanelOpenButtonText);
        Assert.Equal("ALL 5 SHIELDS", shell.MiniHome.SelectedShieldTitle);
        Assert.Equal("← All 5", shell.MiniHome.ClearSelectedShieldButtonText);
        Assert.DoesNotContain(shell.MiniHome.SelectedShieldMetrics, tile => string.Equals(tile.TargetShieldId, "agent", StringComparison.OrdinalIgnoreCase));

        shell.RefreshInstallProfile(new InstallProfileSnapshot(InstallProfileStore.FullProfile, true, true, true));
        Assert.False(shell.MiniHome.IsSlimInstallProfile);
        Assert.True(shell.MiniHome.IsRightPanelAgent);
        Assert.False(shell.MiniHome.IsRightPanelFirewall);
        Assert.Equal("ALL 6 SHIELDS", shell.MiniHome.SelectedShieldTitle);
        Assert.Equal("← All 6", shell.MiniHome.ClearSelectedShieldButtonText);
    }

    [Fact]
    public void AiHarnessPrivacySection_preserves_action_error_message_after_RefreshHygiene()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"lt-hygiene-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            var hygiene = new AiHarnessPrivacyHygieneService(
                homeDirectory: tempRoot,
                appDataDirectory: tempRoot,
                localAppDataDirectory: tempRoot);
            var vm = new AiHarnessPrivacySectionViewModel(hygiene);
            var firstRow = Assert.Single(vm.HygieneRows.Take(1));

            // Restoring a harness with no backup returns a specific failure message; RefreshHygiene must not overwrite it.
            vm.RestoreHarnessCommand.Execute(firstRow);
            Assert.Contains("No privacy hygiene backup found", vm.HygieneStatusText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("No supported AI harness config directories detected yet.", vm.HygieneStatusText, StringComparison.Ordinal);
        }
        finally
        {
            try
            {
                Directory.Delete(tempRoot, recursive: true);
            }
            catch
            {
            }
        }
    }

    private sealed class FakeFirewallClient(FirewallRulesSnapshot rulesSnapshot, ProtectionStatus protectionStatus) : IServiceRequestClient
    {
        public int RuleApplyCount { get; private set; }

        public Task<TResponse> SendAsync<TResponse>(string commandType, object? payload, CancellationToken cancellationToken)
        {
            if (commandType == IpcCommandTypes.RulesQuery && rulesSnapshot is TResponse r)
            {
                return Task.FromResult(r);
            }

            if (commandType == IpcCommandTypes.ProtectionStatus && protectionStatus is TResponse p)
            {
                return Task.FromResult(p);
            }

            if (commandType == IpcCommandTypes.RuleApply && payload is RuleSpec spec)
            {
                RuleApplyCount++;
                object applyResult = new RuleApplyResult
                {
                    Success = true,
                    ManagedRuleId = spec.ManagedRuleId,
                    State = RuleState.Applied,
                    OsRuleName = "LockTier::test-outbound",
                };
                if (applyResult is TResponse a)
                {
                    return Task.FromResult(a);
                }
            }

            throw new InvalidOperationException($"Unexpected command: {commandType}");
        }
    }

    private sealed class EmptySnapshotSource : IConnectionSnapshotSource
    {
        public string Name => "Empty";
        public TimeSpan PollInterval => TimeSpan.FromSeconds(1);

        public Task<ConnectionSnapshot> CaptureAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new ConnectionSnapshot
            {
                CapturedUtc = DateTimeOffset.UtcNow,
                ProcessCount = 0,
                SourceName = "Empty",
                Connections = [],
            });
    }

    private sealed class ManualUiTimerFactory : IUiTimerFactory
    {
        public IUiTimer Create(TimeSpan interval) => new ManualUiTimer(interval);

        private sealed class ManualUiTimer(TimeSpan interval) : IUiTimer
        {
            public TimeSpan Interval { get; set; } = interval;
            public bool IsEnabled { get; private set; }
            public event EventHandler? Tick { add { } remove { } }
            public void Start() => IsEnabled = true;
            public void StopTimer() => IsEnabled = false;
            public void Dispose() => IsEnabled = false;
        }
    }
}
