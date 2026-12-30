// SPDX-License-Identifier: GPL-3.0-or-later
using System;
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

    private sealed class FakeFirewallClient(FirewallRulesSnapshot rulesSnapshot, ProtectionStatus protectionStatus) : IServiceRequestClient
    {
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
