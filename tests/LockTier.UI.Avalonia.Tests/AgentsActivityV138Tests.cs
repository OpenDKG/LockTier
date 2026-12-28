// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Threading;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Monitoring;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class AgentsActivityV138Tests
{
    [Fact]
    public void BuildLightweightAuditAndFindings_populates_indented_RawJson_and_neural_family_confidence()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"locktier-ev-v138-{Guid.NewGuid():N}.jsonl");
        try
        {
            var now = DateTimeOffset.UtcNow;
            var line =
                $$"""{"timestampUtc":"{{now.AddSeconds(-10):O}}","framework":"claude","eventType":"GUARD_BLOCKED","tool":"run_command","decision":"block","guardStatus":"blocked","durationMs":14,"errorCode":"neural-preexec","session":"sess-neural-1","call":"call-neural-1","channel":"HOST_DENY_SENT","neuralFamily":"webshell_aof","neuralConfidence":0.96}""";
            File.WriteAllLines(tempFile, [line]);

            TestAppBuilder.RunOnUiThread(() =>
            {
                var ui = new RecordingUserInteraction();
                using var shell = CreateShell(ui);
                var agents = shell.Agents;

                var (audit, findings) = agents.BuildLightweightAuditAndFindings(new AgentEvidenceStore(tempFile));

                var entry = Assert.Single(audit.Entries);
                Assert.False(string.IsNullOrWhiteSpace(entry.RawJson));
                Assert.Contains("\n", entry.RawJson);
                Assert.Contains("\"neuralFamily\": \"webshell_aof\"", entry.RawJson);
                Assert.Contains("\"neuralConfidence\": 0.96", entry.RawJson);

                using var parsed = JsonDocument.Parse(entry.RawJson);
                Assert.Equal("webshell_aof", parsed.RootElement.GetProperty("neuralFamily").GetString());
                Assert.Equal(0.96, parsed.RootElement.GetProperty("neuralConfidence").GetDouble(), 4);

                Assert.Contains("neural-preexec · webshell_aof (96%)", entry.Action);
                Assert.Contains("neural-preexec · webshell_aof (96%)", entry.Details);
                Assert.Contains("neural-preexec · webshell_aof (96%)", entry.Detail?.FindingTitle ?? string.Empty);
                Assert.Contains("neural-preexec · webshell_aof (96%)", entry.Detail?.FindingEvidence ?? string.Empty);

                var finding = Assert.Single(findings.Findings);
                Assert.Contains("neural-preexec · webshell_aof (96%)", finding.Title);
            });
        }
        finally
        {
            if (File.Exists(tempFile))
            {
                File.Delete(tempFile);
            }
        }
    }

    [Fact]
    public void CopyActivityJsonCommand_falls_back_to_serialized_entry_when_RawJson_is_empty_and_sets_status()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var ui = new RecordingUserInteraction();
            using var shell = CreateShell(ui);
            var agents = shell.Agents;

            var entry = new BlackboxAuditEntry(
                Timestamp: new DateTimeOffset(2026, 12, 28, 15, 0, 0, TimeSpan.Zero),
                Event: "pre_tool_call",
                Agent: "claude",
                Session: "sess-empty-raw",
                Tool: "bash",
                Action: "bash · neural-preexec · webshell_aof (96%)",
                Decision: "block",
                Severity: "high",
                Identifier: "neural-preexec",
                Details: "Native Agent Guard · neural-preexec · webshell_aof (96%) · HOST_DENY_SENT · 9 ms")
            {
                RawJson = string.Empty,
            };

            agents.ApplyActivity(new BlackboxAuditPage([entry], 1));
            agents.SelectedActivity = entry;
            Assert.Equal(string.Empty, agents.SelectedActivityRawText);

            agents.CopyActivityJsonCommand.Execute(null);
            Dispatcher.UIThread.RunJobs();

            Assert.False(string.IsNullOrWhiteSpace(ui.LastClipboardText));
            using var doc = JsonDocument.Parse(ui.LastClipboardText);
            Assert.Equal("claude", doc.RootElement.GetProperty("agent").GetString());
            Assert.Equal("bash", doc.RootElement.GetProperty("tool").GetString());
            Assert.Equal("Copied JSON to clipboard.", agents.ActivityStatusText);
        });
    }

    [Fact]
    public void AllowSelectedActivityToolInNeuralCommand_enabled_for_blocked_neural_preexec_and_persists_allowlistedTools()
    {
        var tempLocalAppData = Path.Combine(Path.GetTempPath(), $"locktier-neural-v138-{Guid.NewGuid():N}");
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

                var nonNeuralBlocked = new BlackboxAuditEntry(
                    Timestamp: new DateTimeOffset(2026, 12, 28, 15, 1, 0, TimeSpan.Zero),
                    Event: "pre_tool_call",
                    Agent: "claude",
                    Session: "sess-1",
                    Tool: "read_file",
                    Action: "read_file · native_guard_block",
                    Decision: "block",
                    Severity: "high",
                    Identifier: "native_guard_block",
                    Details: "Native Agent Guard · HOST_DENY_SENT · 5 ms");

                var neuralBlocked = new BlackboxAuditEntry(
                    Timestamp: new DateTimeOffset(2026, 12, 28, 15, 2, 0, TimeSpan.Zero),
                    Event: "pre_tool_call",
                    Agent: "claude",
                    Session: "sess-2",
                    Tool: "mcp__github__create_issue",
                    Action: "mcp__github__create_issue · neural-preexec · mcp_tool_abuse (92%)",
                    Decision: "block",
                    Severity: "high",
                    Identifier: "neural-preexec",
                    Details: "Native Agent Guard · neural-preexec · mcp_tool_abuse (92%) · HOST_DENY_SENT · 11 ms");

                agents.ApplyActivity(new BlackboxAuditPage([neuralBlocked, nonNeuralBlocked], 2));

                agents.SelectedActivity = nonNeuralBlocked;
                Assert.False(agents.CanAllowSelectedActivityToolInNeural);

                agents.SelectedActivity = neuralBlocked;
                Assert.True(agents.CanAllowSelectedActivityToolInNeural);
                Assert.Equal("Allow tool in Neural", agents.AllowSelectedActivityToolLabel);

                agents.AllowSelectedActivityToolInNeuralCommand.Execute(null);
                Dispatcher.UIThread.RunJobs();

                Assert.Equal(
                    "Allowlisted 'mcp__github__create_issue' in Neural Pre-Execution Guard.",
                    agents.ActivityStatusText);

                Assert.True(File.Exists(store.SettingsPath));
                var saved = store.Load();
                Assert.NotNull(saved.AllowlistedTools);
                Assert.Single(saved.AllowlistedTools!);
                Assert.Equal("mcp__github__create_issue", saved.AllowlistedTools![0]);

                // Invoking again with same tool (case-insensitive) must not duplicate.
                agents.AllowSelectedActivityToolInNeuralCommand.Execute(null);
                Dispatcher.UIThread.RunJobs();
                var savedAgain = store.Load();
                Assert.Single(savedAgain.AllowlistedTools!);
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

    private static ShellViewModel CreateShell(RecordingUserInteraction ui) =>
        new(new FakeSource(), new FakeTimerFactory(), userInteraction: ui);

    private sealed class RecordingUserInteraction : IUserInteraction
    {
        public string LastClipboardText { get; private set; } = string.Empty;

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

        public Task OpenExternalAsync(string url, CancellationToken cancellationToken) =>
            Task.CompletedTask;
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
