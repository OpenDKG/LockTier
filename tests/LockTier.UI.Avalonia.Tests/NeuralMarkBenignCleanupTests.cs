// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Presentation;
using LockTier.UI.Avalonia;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

[Collection("LocalGuardMode")]
public sealed class NeuralMarkBenignCleanupTests
{
    private sealed class RecordingUi(bool confirmResult) : IUserInteraction
    {
        public int ConfirmCalls { get; private set; }
        public Task<bool> ConfirmAsync(string title, string message, string confirmLabel, bool destructive, CancellationToken cancellationToken)
        {
            ConfirmCalls++;
            return Task.FromResult(confirmResult);
        }

        public Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task ShowDocumentAsync(string title, string document, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task<string?> PickOpenFileAsync(string title, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickSaveFileAsync(string suggestedFileName, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task CopyTextAsync(string text, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task OpenExternalAsync(string url, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    [Fact]
    public async Task MarkFindingBenign_clears_all_matching_findings_scored_alerts_and_tracked_entities()
    {
        var ui = new RecordingUi(confirmResult: true);
        using var vm = new LockTierNeuralDashboardPageViewModel(ui);
        const string testApp = "test_lang_srv_cleanup_v140";
        const string testEntity = "net:test_lang_srv_cleanup_v140";
        try
        {
            var now = DateTimeOffset.UtcNow;
            var f1 = new NeuralFindingRow(now, testEntity, testApp, "webshell_aof", 0.91f, true, ["webshell_server_child"], "webshell_server_child", "d1");
            var f2 = new NeuralFindingRow(now, testEntity, testApp, "webshell_aof", 0.87f, true, ["webshell_server_child"], "webshell_server_child", "d2");
            var f3 = new NeuralFindingRow(now, testEntity, testApp, "webshell_aof", 0.68f, false, ["unfamiliar_egress"], "unfamiliar_egress", "d3");
            vm.Findings.Add(f1);
            vm.Findings.Add(f2);
            vm.Findings.Add(f3);
            vm.RecentScoredEvents.Add(new NeuralScoredEventRow(now, testEntity, "Network", testApp, "HIGH-CONF", false, false, true, 0.91f, 1.2f, "d1"));
            vm.TrackedEntities.Add(new NeuralTrackedEntityRow(testEntity, testApp, 3, "Network", 0.91f, true, now));
            vm.SelectedFinding = f1;

            await vm.MarkFindingBenignCommand.ExecuteAsync(f1);

            Assert.Equal(0, ui.ConfirmCalls); // non-LOLBin requires zero modal friction
            Assert.Empty(vm.Findings);
            Assert.Empty(vm.FilteredFindings);
            Assert.Empty(vm.RecentScoredEvents);
            Assert.Empty(vm.TrackedEntities);
            Assert.Null(vm.SelectedFinding);
            Assert.Equal(0, vm.HighConfCount);
            Assert.Equal(0, vm.AdvisoryCount);
            Assert.Contains("removed 3 detection(s)", vm.ActionStatus, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(testApp, vm.AllowlistedApps, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            vm.RemoveAllowlistedAppCommand.Execute(testApp);
        }
    }

    [Fact]
    public async Task MarkFindingBenign_requires_confirmation_for_lolbin_and_dismiss_does_not_allowlist()
    {
        var ui = new RecordingUi(confirmResult: false);
        using var vm = new LockTierNeuralDashboardPageViewModel(ui);
        var now = DateTimeOffset.UtcNow;
        var hadPowershell = vm.AllowlistedApps.Contains("powershell", StringComparer.OrdinalIgnoreCase);
        if (hadPowershell)
        {
            vm.RemoveAllowlistedAppCommand.Execute("powershell");
        }

        try
        {
            var lolFinding = new NeuralFindingRow(now, "proc:powershell", "powershell", "clickfix_lure", 0.94f, true, ["hidden_exec"], "hidden_exec", "ps");
            vm.Findings.Add(lolFinding);
            vm.SelectedFinding = lolFinding;

            // Declining confirmation leaves finding untouched and does NOT allowlist powershell.
            await vm.MarkFindingBenignCommand.ExecuteAsync(lolFinding);
            Assert.Equal(1, ui.ConfirmCalls);
            Assert.Single(vm.Findings);
            Assert.DoesNotContain("powershell", vm.AllowlistedApps, StringComparer.OrdinalIgnoreCase);

            // Dismissing removes the finding for this session without allowlisting.
            vm.DismissFindingCommand.Execute(lolFinding);
            Assert.Empty(vm.Findings);
            Assert.Null(vm.SelectedFinding);
            Assert.DoesNotContain("powershell", vm.AllowlistedApps, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            if (hadPowershell)
            {
                using var restoreVm = new LockTierNeuralDashboardPageViewModel(new RecordingUi(confirmResult: true));
                var restoreFinding = new NeuralFindingRow(now, "proc:powershell", "powershell", "clickfix_lure", 0.94f, true, ["hidden_exec"], "hidden_exec", "ps");
                await restoreVm.MarkFindingBenignCommand.ExecuteAsync(restoreFinding);
            }
        }
    }
}
