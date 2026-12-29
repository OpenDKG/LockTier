// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Monitoring;
using LockTier.Presentation;
using LockTier.UI.Avalonia;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

[Collection("LocalGuardMode")]
public sealed class AgentAllowAndTamperDefenseTests
{
    [Fact]
    public void AgentGuardAllowlistStore_saves_scoped_pattern_and_refuses_hard_invariants()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "locktier-allowlist-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new AgentGuardAllowlistStore(Path.Combine(tempDir, "agent-guard-allowlist.json"));

            // Benign scoped command pattern succeeds
            Assert.True(store.TryAddCommandPattern("neural-preexec", "rg \"foo|bar\" src/", "claude", "FP test", out var added));
            Assert.NotNull(added);
            Assert.True(store.IsCommandAllowed("rg   \"foo|bar\"  src/", "neural-preexec", "claude"));

            // Revocation works cleanly
            Assert.True(store.RemoveCommandPattern(added!.Id));
            Assert.False(store.IsCommandAllowed("rg \"foo|bar\" src/", "neural-preexec", "claude"));

            // Adversarial TP retention: hard self-defense / vault / wipe invariants MUST be refused
            Assert.False(store.TryAddCommandPattern("tamper", "rm agent-guard-allowlist.json", "claude", "", out _));
            Assert.False(store.TryAddCommandPattern("neural-preexec", "vssadmin delete shadows /all", "claude", "", out _));
            Assert.False(store.TryAddCommandPattern("vault_exfil", "echo lt_vault_secret", "claude", "", out _));
            Assert.False(store.TryAddCommandPattern("neural-preexec", "echo '{}' > agent-guard-allowlist.json", "claude", "", out _));
            Assert.True(AgentGuardAllowlistStore.RequiresSensitiveCredentialConfirmation("cat ~/.ssh/id_rsa"));
            Assert.True(AgentGuardAllowlistStore.RequiresSensitiveCredentialConfirmation("cat /etc/kubernetes/admin.conf"));
            Assert.False(AgentGuardAllowlistStore.RequiresSensitiveCredentialConfirmation("dotnet test"));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Generated_hooks_and_python_guard_tamper_protect_agent_guard_allowlist_json()
    {
        Assert.Contains("agent-guard-allowlist.json", AgentCommandGuard.PythonHelpers, StringComparison.Ordinal);
        Assert.Contains("agent-guard-allowlist.json", AgentNativeHookScript.BuildNodeScript("claude"), StringComparison.Ordinal);
        Assert.Contains("agent-guard-allowlist.json", AgentNativeHookScript.BuildPowerShellScript("claude"), StringComparison.Ordinal);
        Assert.Contains("agent-guard-allowlist.json", AgentNativeHookScript.BuildPosixShellScript("claude"), StringComparison.Ordinal);
    }

    [Fact]
    public void AllowSelectedActivityToolInNeural_on_generic_shell_writes_scoped_pattern_and_not_global_bash_tool()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var tempDir = Path.Combine(Path.GetTempPath(), "locktier-agents-allow-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                var neuralStore = new NeuralGuardSettingsStore(Path.Combine(tempDir, "neural-guard-settings.json"));
                var guardStore = new AgentGuardAllowlistStore(Path.Combine(tempDir, "agent-guard-allowlist.json"));

                using var shell = new ShellViewModel(
                    new FakeSnapshotSource(),
                    new FakeTimerFactory(),
                    userInteraction: new StubInteraction());
                var agents = shell.Agents;
                agents.NeuralGuardStore = neuralStore;
                agents.GuardAllowlistStore = guardStore;

                var entry = new BlackboxAuditEntry(
                    Timestamp: DateTimeOffset.UtcNow,
                    Event: "pre_tool_call",
                    Agent: "claude",
                    Session: "sess-fp-1",
                    Tool: "bash",
                    Action: "bash · neural-preexec · webshell_aof (91%)",
                    Decision: "block",
                    Severity: "high",
                    Identifier: "neural-preexec",
                    Details: "Native Agent Guard · neural-preexec")
                {
                    Detail = new BlackboxActivityDetail(
                        SessionId: "sess-fp-1",
                        ToolCallId: "call-1",
                        TaskId: "",
                        Workspace: "",
                        Model: "",
                        Provider: "",
                        Command: "docker compose logs api | grep -i timeout",
                        Path: "",
                        Mode: "",
                        Url: "",
                        Query: "",
                        Ecosystem: "",
                        Package: "",
                        Version: "",
                        ResultStatus: "",
                        ResultText: "",
                        DurationMs: 12,
                        FindingTitle: "Blocked bash (neural-preexec)",
                        FindingIdentifier: "neural-preexec",
                        FindingCategory: "security",
                        FindingEvidence: "",
                        FindingSource: "Native Agent Guard",
                        Confirmed: true),
                };

                var finding = new BlackboxFinding(
                    Timestamp: DateTimeOffset.UtcNow,
                    Identifier: "neural-preexec",
                    Category: "security",
                    Severity: "high",
                    Title: "Blocked bash (neural-preexec)",
                    Agent: "claude",
                    Session: "sess-fp-1",
                    Tool: "bash",
                    Decision: "block",
                    Source: "Native Agent Guard",
                    Confirmed: true);

                agents.Findings.Add(finding);
                agents.SelectedFinding = finding;
                agents.SelectedActivity = entry;

                Assert.Equal("Allow command (False Positive)", agents.AllowSelectedActivityToolLabel);

                agents.AllowSelectedActivityToolInNeuralCommand.Execute(entry);

                // Must NOT globally allowlist "bash" in neural-guard-settings.json!
                var savedNeural = neuralStore.Load();
                Assert.True(savedNeural.AllowlistedTools is null || !savedNeural.AllowlistedTools.Contains("bash", StringComparer.OrdinalIgnoreCase));

                // Must save scoped command pattern in agent-guard-allowlist.json and clear the finding!
                Assert.True(guardStore.IsCommandAllowed("docker compose logs api | grep -i timeout", "neural-preexec", "claude"));
                Assert.Empty(agents.Findings);
                Assert.Single(agents.AllowlistedGuardPatterns);
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        });
    }

    private sealed class FakeSnapshotSource : IConnectionSnapshotSource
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
            public event EventHandler? Tick { add { } remove { } }
            public void Start() => IsEnabled = true;
            public void StopTimer() => IsEnabled = false;
            public void Dispose() { }
        }
    }

    private sealed class StubInteraction : IUserInteraction
    {
        public Task<bool> ConfirmAsync(string title, string message, string confirmLabel, bool destructive, CancellationToken cancellationToken) => Task.FromResult(true);
        public Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task ShowDocumentAsync(string title, string document, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task<string?> PickOpenFileAsync(string title, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickSaveFileAsync(string suggestedFileName, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task CopyTextAsync(string text, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task OpenExternalAsync(string url, CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
