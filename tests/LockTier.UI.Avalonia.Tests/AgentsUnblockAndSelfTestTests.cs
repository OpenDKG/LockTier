// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Threading;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Monitoring;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

[Collection("LocalGuardMode")]
public sealed class AgentsUnblockAndSelfTestTests
{
    [Fact]
    public void SelfTest_rows_are_hidden_by_default_excluded_from_counts_and_shown_when_toggled()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var ui = new RecordingUserInteraction();
            using var shell = CreateShell(ui);
            var agents = shell.Agents;

            var now = new DateTimeOffset(2026, 12, 28, 18, 0, 0, TimeSpan.Zero);
            var selfTestActivity = new BlackboxAuditEntry(
                Timestamp: now,
                Event: "pre_tool_call",
                Agent: "claude",
                Session: "LOCKTIER-SELF-TEST",
                Tool: "run_command",
                Action: "run_command · self-test",
                Decision: "block",
                Severity: "high",
                Identifier: "GUARD_BLOCKED",
                Details: "Self-test probe");
            var realActivity = new BlackboxAuditEntry(
                Timestamp: now.AddSeconds(-5),
                Event: "pre_tool_call",
                Agent: "claude",
                Session: "sess-real-1",
                Tool: "run_command",
                Action: "run_command · escalation",
                Decision: "block",
                Severity: "high",
                Identifier: "escalation",
                Details: "Real block");

            var selfTestFinding = new BlackboxFinding(
                Timestamp: now,
                Identifier: "GUARD_BLOCKED",
                Category: "command",
                Severity: "high",
                Title: "Blocked self-test",
                Agent: "claude",
                Session: "locktier-self-test",
                Tool: "run_command",
                Decision: "block",
                Source: "Native Agent Guard",
                Confirmed: true);
            var realFinding = new BlackboxFinding(
                Timestamp: now.AddSeconds(-5),
                Identifier: "escalation",
                Category: "command",
                Severity: "high",
                Title: "Blocked real command",
                Agent: "claude",
                Session: "sess-real-1",
                Tool: "run_command",
                Decision: "block",
                Source: "Native Agent Guard",
                Confirmed: true);

            Assert.False(agents.ShowSelfTests);

            agents.ApplyActivity(new BlackboxAuditPage([selfTestActivity, realActivity], 2));
            agents.ApplyFindings(new BlackboxFindingPage([selfTestFinding, realFinding], 2));

            // Default: self-test rows hidden and excluded from counts.
            var visibleActivity = Assert.Single(agents.Activity);
            Assert.Equal("sess-real-1", visibleActivity.Session);
            Assert.Equal(1, agents.ThreatCount);
            Assert.Equal(1, agents.ToolCallCount);

            var visibleFinding = Assert.Single(agents.Findings);
            Assert.Equal("sess-real-1", visibleFinding.Session);
            Assert.Equal(1, agents.BlockedFindingCount);
            Assert.Equal(1, agents.FindingCount);

            // Converter identifies self-test sessions case-insensitively.
            Assert.Equal(true, AgentsPageViewModel.IsSelfTestSessionConverter.Convert("locktier-self-test", typeof(bool), null, CultureInfo.InvariantCulture));
            Assert.Equal(true, AgentsPageViewModel.IsSelfTestSessionConverter.Convert("LOCKTIER-SELF-TEST", typeof(bool), null, CultureInfo.InvariantCulture));
            Assert.Equal(false, AgentsPageViewModel.IsSelfTestSessionConverter.Convert("sess-real-1", typeof(bool), null, CultureInfo.InvariantCulture));

            // Toggling ShowSelfTests = true reveals self-test rows and includes them in counts.
            agents.ShowSelfTests = true;
            Assert.Equal(2, agents.Activity.Count);
            Assert.Equal(2, agents.ThreatCount);
            Assert.Equal(2, agents.Findings.Count);
            Assert.Equal(2, agents.BlockedFindingCount);

            agents.SelectedActivity = selfTestActivity;
            Assert.True(agents.IsSelectedActivitySelfTest);

            // Toggling back to false hides them again.
            agents.ShowSelfTests = false;
            Assert.Single(agents.Activity);
            Assert.Equal(1, agents.BlockedFindingCount);
        });
    }

    [Fact]
    public void CopyActivityJson_reads_RawJson_directly_ignores_stale_SelectedActivityRawText_and_redacts_usernames()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var ui = new RecordingUserInteraction();
            using var shell = CreateShell(ui);
            var agents = shell.Agents;

            var raw = """
                {
                  "framework": "claude",
                  "tool": "run_command",
                  "decision": "block",
                  "path": "C:\\Users\\alice\\project\\secret.txt",
                  "check_stage": "native-escalation",
                  "wrapper_kind": "powershell",
                  "trigger_flags": ["non_readonly_cmd", "pipeChains"],
                  "neural_family": "webshell_aof",
                  "neural_confidence": 0.94
                }
                """;

            var entry = new BlackboxAuditEntry(
                Timestamp: new DateTimeOffset(2026, 12, 28, 18, 5, 0, TimeSpan.Zero),
                Event: "pre_tool_call",
                Agent: "claude",
                Session: "sess-race-1",
                Tool: "run_command",
                Action: "run_command · escalation",
                Decision: "block",
                Severity: "high",
                Identifier: "escalation",
                Details: "Native Agent Guard · HOST_DENY_SENT · 7 ms")
            {
                RawJson = raw,
            };

            agents.ApplyActivity(new BlackboxAuditPage([entry], 1));
            agents.SelectedActivity = entry;

            // Simulate stale/raced SelectedActivityRawText.
            agents.SelectedActivityRawText = "{\"stale\": true}";

            agents.CopyActivityJsonCommand.Execute(null);
            Dispatcher.UIThread.RunJobs();

            Assert.DoesNotContain("stale", ui.LastClipboardText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("alice", ui.LastClipboardText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("<USER>", ui.LastClipboardText);
            Assert.Contains("native-escalation", ui.LastClipboardText);
            Assert.Contains("powershell", ui.LastClipboardText);
            Assert.Contains("pipeChains", ui.LastClipboardText);
            Assert.Contains("webshell_aof", ui.LastClipboardText);
            Assert.Contains("0.94", ui.LastClipboardText);

            // CopyActivityDetails must also surface all 5 diagnostic fields and fresh redacted JSON.
            agents.CopyActivityDetailsCommand.Execute(null);
            Dispatcher.UIThread.RunJobs();

            Assert.Contains("Check stage: native-escalation", ui.LastClipboardText);
            Assert.Contains("Wrapper: powershell", ui.LastClipboardText);
            Assert.Contains("Trigger flags: non_readonly_cmd, pipeChains", ui.LastClipboardText);
            Assert.Contains("Neural family: webshell_aof", ui.LastClipboardText);
            Assert.Contains("Neural confidence: 94% (0.94)", ui.LastClipboardText);
            Assert.DoesNotContain("stale", ui.LastClipboardText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("alice", ui.LastClipboardText, StringComparison.OrdinalIgnoreCase);
        });
    }

    [Fact]
    public void AllowSelectedActivityMcpToolCommand_allows_mcp_tools_and_servers_without_duplicates()
    {
        var tempLocalAppData = Path.Combine(Path.GetTempPath(), $"locktier-mcp-allow-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempLocalAppData);
        try
        {
            TestAppBuilder.RunOnUiThread(() =>
            {
                var ui = new RecordingUserInteraction();
                using var shell = CreateShell(ui);
                var agents = shell.Agents;
                var store = new NeuralGuardSettingsStore(tempLocalAppData);
                agents.NeuralGuardStore = store;

                var now = new DateTimeOffset(2026, 12, 28, 18, 10, 0, TimeSpan.Zero);
                var dkgMcpEntry = new BlackboxAuditEntry(
                    Timestamp: now,
                    Event: "pre_tool_call",
                    Agent: "claude",
                    Session: "sess-mcp-1",
                    Tool: "DKG_Swarm_create_page",
                    Action: "DKG_Swarm_create_page · GUARD_BLOCKED",
                    Decision: "block",
                    Severity: "high",
                    Identifier: "GUARD_BLOCKED",
                    Details: "Native Agent Guard · HOST_DENY_SENT · 5 ms");

                var colonMcpEntry = new BlackboxAuditEntry(
                    Timestamp: now.AddSeconds(-1),
                    Event: "pre_tool_call",
                    Agent: "claude",
                    Session: "sess-mcp-2",
                    Tool: "filesystem:write_doc",
                    Action: "filesystem:write_doc · dlp-secret",
                    Decision: "block",
                    Severity: "high",
                    Identifier: "dlp-secret",
                    Details: "Native Agent Guard · HOST_DENY_SENT · 4 ms");

                var shellEntry = new BlackboxAuditEntry(
                    Timestamp: now.AddSeconds(-2),
                    Event: "pre_tool_call",
                    Agent: "claude",
                    Session: "sess-shell-1",
                    Tool: "bash",
                    Action: "bash · escalation",
                    Decision: "block",
                    Severity: "high",
                    Identifier: "escalation",
                    Details: "Native Agent Guard · HOST_DENY_SENT · 6 ms");

                agents.ApplyActivity(new BlackboxAuditPage([dkgMcpEntry, colonMcpEntry, shellEntry], 3));

                agents.SelectedActivity = shellEntry;
                Assert.False(agents.CanAllowSelectedActivityMcpTool);

                agents.SelectedActivity = dkgMcpEntry;
                Assert.True(agents.CanAllowSelectedActivityMcpTool);
                agents.AllowSelectedActivityMcpToolCommand.Execute(null);
                Dispatcher.UIThread.RunJobs();

                var saved1 = store.Load();
                Assert.NotNull(saved1.AllowlistedTools);
                Assert.Contains("DKG_Swarm_create_page", saved1.AllowlistedTools!);

                agents.SelectedActivity = colonMcpEntry;
                Assert.True(agents.CanAllowSelectedActivityMcpTool);
                Assert.Equal("Allow MCP tool / filesystem", agents.AllowSelectedActivityMcpToolLabel);
                agents.AllowSelectedActivityMcpToolCommand.Execute(null);
                Dispatcher.UIThread.RunJobs();

                var saved2 = store.Load();
                Assert.NotNull(saved2.AllowlistedTools);
                Assert.Contains("filesystem:write_doc", saved2.AllowlistedTools!);
                Assert.NotNull(saved2.AllowlistedMcpServers);
                Assert.Contains("filesystem", saved2.AllowlistedMcpServers!);

                // Re-running does not create duplicate entries.
                agents.AllowSelectedActivityMcpToolCommand.Execute(null);
                Dispatcher.UIThread.RunJobs();
                var saved3 = store.Load();
                Assert.Equal(2, saved3.AllowlistedTools!.Count);
                Assert.Single(saved3.AllowlistedMcpServers!);
            });
        }
        finally
        {
            if (Directory.Exists(tempLocalAppData))
            {
                Directory.Delete(tempLocalAppData, recursive: true);
            }
        }
    }

    [Fact]
    public void SwitchAgentGuardToAuditMode_and_ReportFalsePositive_work_for_non_neural_blocks()
    {
        var previousMode = LiteModuleRuntime.GetLocalGuardMode();
        try
        {
            _ = LiteModuleRuntime.SetLocalGuardMode("block");
            TestAppBuilder.RunOnUiThread(() =>
            {
                var ui = new RecordingUserInteraction();
                using var shell = CreateShell(ui);
                var agents = shell.Agents;
                agents.Security.BlackboxModeText = "block";

                var entry = new BlackboxAuditEntry(
                    Timestamp: new DateTimeOffset(2026, 12, 28, 18, 15, 0, TimeSpan.Zero),
                    Event: "pre_tool_call",
                    Agent: "claude",
                    Session: "sess-fp-1",
                    Tool: "run_command",
                    Action: "run_command · dlp-secret",
                    Decision: "block",
                    Severity: "high",
                    Identifier: "dlp-secret",
                    Details: "Native Agent Guard · HOST_DENY_SENT · 8 ms")
                {
                    RawJson = """{"framework":"claude","tool":"run_command","check_stage":"dlp-secret","command":"echo secret=supersecret123"}""",
                };

                agents.ApplyActivity(new BlackboxAuditPage([entry], 1));
                agents.SelectedActivity = entry;

                Assert.True(agents.CanSwitchAgentGuardToAuditMode);
                Assert.True(agents.CanReportSelectedActivityFalsePositive);

                // Report False Positive copies redacted JSON and opens safe pre-filled GitHub issue URL.
                agents.ReportSelectedActivityFalsePositiveCommand.Execute(null);
                Dispatcher.UIThread.RunJobs();

                Assert.DoesNotContain("supersecret123", ui.LastClipboardText, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("dlp-secret", ui.LastClipboardText);
                Assert.StartsWith("https://github.com/OpenDKG/LockTier/issues/new?template=false_positive.md&title=", ui.LastOpenedUrl);
                Assert.DoesNotContain("supersecret123", ui.LastOpenedUrl, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("echo", ui.LastOpenedUrl, StringComparison.OrdinalIgnoreCase);

                // Switch to Audit Mode updates Security mode to audit and hides the quick action.
                var observedStatuses = new List<string>();
                agents.PropertyChanged += (_, args) =>
                {
                    if (args.PropertyName == nameof(AgentsPageViewModel.ActivityStatusText) &&
                        !string.IsNullOrWhiteSpace(agents.ActivityStatusText))
                    {
                        observedStatuses.Add(agents.ActivityStatusText);
                    }
                };
                var switchTask = agents.SwitchAgentGuardToAuditModeCommand.ExecuteAsync(null);
                var deadline = DateTime.UtcNow.AddSeconds(25);
                while (!switchTask.IsCompleted && DateTime.UtcNow < deadline)
                {
                    Dispatcher.UIThread.RunJobs();
                    Thread.Sleep(15);
                }
                Dispatcher.UIThread.RunJobs();
                Assert.True(switchTask.IsCompleted, "Timed out waiting for SwitchAgentGuardToAuditModeCommand to complete.");
                switchTask.GetAwaiter().GetResult();

                Assert.True(agents.Security.BlackboxModeIsAudit);
                Assert.False(agents.CanSwitchAgentGuardToAuditMode);
                Assert.Contains(
                    observedStatuses,
                    s => s.Contains("Audit mode", StringComparison.OrdinalIgnoreCase));
            });
        }
        finally
        {
            _ = LiteModuleRuntime.SetLocalGuardMode(string.IsNullOrWhiteSpace(previousMode) ? "block" : previousMode);
        }
    }

    [Fact]
    public void Agent_views_have_zero_hardcoded_hex_colors()
    {
        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var files = new[]
        {
            Path.Combine(repoRoot, "src", "LockTier.UI.Avalonia", "Views", "AgentStatsView.axaml"),
            Path.Combine(repoRoot, "src", "LockTier.UI.Avalonia", "Views", "AgentDashboardView.axaml"),
        };

        var hexColorPattern = new Regex(@"#[0-9A-Fa-f]{6,8}\b", RegexOptions.Compiled);
        foreach (var file in files)
        {
            Assert.True(File.Exists(file), $"Expected view file at {file}");
            var text = File.ReadAllText(file);
            Assert.DoesNotMatch(hexColorPattern, text);
        }
    }

    private static ShellViewModel CreateShell(RecordingUserInteraction ui) =>
        new(new FakeSource(), new FakeTimerFactory(), userInteraction: ui);

    private sealed class RecordingUserInteraction : IUserInteraction
    {
        public string LastClipboardText { get; private set; } = string.Empty;

        public string LastOpenedUrl { get; private set; } = string.Empty;

        public Task<bool> ConfirmAsync(string title, string message, string confirmLabel, bool destructive, CancellationToken cancellationToken) =>
            Task.FromResult(false);

        public Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task ShowDocumentAsync(string title, string document, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<string?> PickSaveFileAsync(string suggestedFileName, string extension, string typeName, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task<string?> PickOpenFileAsync(string title, string extension, string typeName, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task CopyTextAsync(string text, CancellationToken cancellationToken)
        {
            LastClipboardText = text;
            return Task.CompletedTask;
        }

        public Task OpenExternalAsync(string url, CancellationToken cancellationToken)
        {
            LastOpenedUrl = url;
            return Task.CompletedTask;
        }
    }

    private sealed class FakeSource : IConnectionSnapshotSource
    {
        public string Name => "test";

        public TimeSpan PollInterval => TimeSpan.FromSeconds(1);

        public Task<ConnectionSnapshot> CaptureAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new ConnectionSnapshot
            {
                CapturedUtc = DateTimeOffset.UtcNow,
                Connections = [],
                ProcessCount = 0,
                SourceName = "test",
            });
    }

    private sealed class FakeTimerFactory : IUiTimerFactory
    {
        public IUiTimer Create(TimeSpan interval) => new FakeTimer(interval);

        private sealed class FakeTimer(TimeSpan interval) : IUiTimer
        {
            public TimeSpan Interval { get; set; } = interval;

            public bool IsEnabled { get; private set; }

            public event EventHandler? Tick
            {
                add { }
                remove { }
            }

            public void Start() => IsEnabled = true;

            public void StopTimer() => IsEnabled = false;

            public void Dispose()
            {
            }
        }
    }
}
