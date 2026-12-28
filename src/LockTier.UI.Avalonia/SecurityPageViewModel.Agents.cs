// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using LockTier.Contracts;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Community;
using LockTier.Contracts.Files;
using LockTier.Contracts.Firewall;
using LockTier.Contracts.Modules;
using LockTier.Contracts.Reputation;
using LockTier.Presentation;


namespace LockTier.UI.Avalonia;

public sealed partial class SecurityPageViewModel
{
    [RelayCommand]
    private async Task CopyAgentDetailsAsync(ProtectedAgent? agent)
    {
        if (agent is null)
        {
            return;
        }

        var text = string.Join(
            Environment.NewLine,
            $"Agent: {agent.KindText}",
            $"Workspace: {agent.TargetText}",
            $"Status: {agent.DisplayStatus}",
            $"Process running: {(agent.ProcessRunning ? "yes" : "no")}",
            $"Trust required: {(agent.TrustRequired ? "yes" : "no")}",
            $"Detail: {agent.Detail}",
            $"Test: {agent.TestResult}");
        try
        {
            await _ui.CopyTextAsync(text, CancellationToken.None).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
                     InvalidOperationException or NotSupportedException or System.Runtime.InteropServices.ExternalException)
        {
            InstallStatusText = "Clipboard is unavailable.";
        }
    }

    [RelayCommand]
    private async Task TestAgentAsync(ProtectedAgent? agent)
    {
        if (agent is null || !agent.CanTest)
        {
            return;
        }

        var index = ProtectedAgents.IndexOf(agent);
        if (index < 0)
        {
            return;
        }

        ProtectedAgents[index] = agent with { TestResult = "Testing hook adapter…", Status = "TESTING" };
        var result = await _agentHookProbe.TestAsync(agent.Kind, CancellationToken.None).ConfigureAwait(true);
        index = ProtectedAgents.IndexOf(ProtectedAgents.FirstOrDefault(item =>
            item.Kind == agent.Kind && item.Target == agent.Target) ?? agent);

        var blocked = string.Equals(result.Status, "BLOCKED", StringComparison.OrdinalIgnoreCase);
        var reachedGuard = !blocked &&
                           (result.Status.Contains("HOOK RAN", StringComparison.OrdinalIgnoreCase) ||
                            result.Status.Contains("ALLOWED", StringComparison.OrdinalIgnoreCase));

        if (blocked)
        {
            _verifiedBlockingAgents.Add(agent.Kind);
            _loadedHookAgents.Remove(agent.Kind);
            _failedHookTests.Remove(agent.Kind);
        }
        else if (reachedGuard)
        {
            _verifiedBlockingAgents.Remove(agent.Kind);
            _loadedHookAgents.Add(agent.Kind);
            _failedHookTests.Remove(agent.Kind);
        }
        else
        {
            _verifiedBlockingAgents.Remove(agent.Kind);
            _loadedHookAgents.Remove(agent.Kind);
            _failedHookTests.Add(agent.Kind);
        }

        if (index >= 0)
        {
            ProtectedAgents[index] = ProtectedAgents[index] with
            {
                TestResult = $"{result.Status}: {result.Detail}",
                Status = blocked ? "VERIFIED BLOCKING" : reachedGuard ? "HOOK LOADED" : "DEGRADED",
            };
        }

        AgentsStatusText = blocked
            ? $"{agent.KindText}: test blocked the canary call; marked verified."
            : reachedGuard
                ? $"{agent.KindText}: hook reached the guard; marked connected."
                : $"{agent.KindText}: test did not run or failed; marked degraded.";
    }

    /// <summary>
    /// Re-applies manual test outcomes after a status refresh so a passed test stays green and a
    /// failed one stays red instead of silently reverting to the file-presence state.
    /// </summary>
    private void ApplyHookTestStates()
    {
        for (var index = 0; index < ProtectedAgents.Count; index++)
        {
            var agent = ProtectedAgents[index];

            if (_failedHookTests.Contains(agent.Kind))
            {
                if (agent.Status is not "DEGRADED")
                {
                    ProtectedAgents[index] = agent with
                    {
                        Status = "DEGRADED",
                        Detail = "The last hook test did not run or failed. Fail-open means protection is not proven; run Test hook again after fixing the guard.",
                    };
                }

                continue;
            }

            if (_loadedHookAgents.Contains(agent.Kind))
            {
                if (agent.Status is not ("HOOK LOADED" or "VERIFIED BLOCKING"))
                {
                    ProtectedAgents[index] = agent with
                    {
                        Status = "HOOK LOADED",
                        Detail = "Hook test passed: the hook ran and the local guard answered. Blocking still depends on the guard policy.",
                    };
                }

                continue;
            }

            if (_verifiedBlockingAgents.Contains(agent.Kind) &&
                agent.Status is not ("VERIFIED BLOCKING" or "PROTECTED"))
            {
                ProtectedAgents[index] = agent with { Status = "VERIFIED BLOCKING" };
            }
        }
    }

    [RelayCommand]
    private async Task InstallAgentHooksAsync()
    {
        if (!IsAgentProtectionAvailable)
        {
            InstallStatusText = "Agent hook installation is not available in the Microsoft Store build.";
            return;
        }

        var choice = await _dialogs
            .ChooseAgentHookInstallationAsync(CancellationToken.None)
            .ConfigureAwait(true);
        if (choice is null)
        {
            InstallStatusText = "Agent hook installation cancelled. No agent files were changed.";
            return;
        }

        if (choice == false)
        {
            InstallStatusText = "Partial installation selected. No OpenCode, OpenChamber, Codex, Claude Code, Antigravity, Cursor, Copilot, Gemini, Windsurf, Cline, ZCode, DeepSeek Harness or T3 Code hook files were changed.";
            return;
        }

        var snapshot = await Task.Run(() => _userStateProtection.Capture()).ConfigureAwait(true);
        var openCode = _openCodeProtection.EnsureInstalled();
        var codex = _codexProtection.EnsureInstalled();
        var claude = _claudeProtection.EnsureInstalled();
        var antigravity = _antigravityProtection.EnsureInstalled();
        var cursor = _cursorProtection.EnsureInstalled();
        var copilot = _copilotProtection.EnsureInstalled();
        var gemini = _geminiProtection.EnsureInstalled();
        var windsurf = _windsurfProtection.EnsureInstalled();
        var cline = _clineProtection.EnsureInstalled();
        var zCode = _zCodeProtection.EnsureInstalled();
        var deepSeek = _deepSeekProtection.EnsureInstalled();
        var t3Code = _t3CodeProtection.EnsureInstalled();

        var allowedHookChanges = _openCodeProtection.AllAllowedHookPaths
            .Concat(_codexProtection.AllAllowedHookPaths)
            .Concat(_claudeProtection.AllAllowedHookPaths)
            .Concat(_antigravityProtection.AllAllowedHookPaths)
            .Concat(_cursorProtection.AllAllowedHookPaths)
            .Concat(_copilotProtection.AllAllowedHookPaths)
            .Concat(_geminiProtection.AllAllowedHookPaths)
            .Concat(_windsurfProtection.AllAllowedHookPaths)
            .Concat(_clineProtection.AllAllowedHookPaths)
            .Concat(_zCodeProtection.AllAllowedHookPaths)
            .Concat(_deepSeekProtection.AllAllowedHookPaths)
            .Concat(_t3CodeProtection.AllAllowedHookPaths)
            .ToArray();
        var unexpectedChanges = await Task.Run(
            () => _userStateProtection.Verify(snapshot, allowedHookChanges)).ConfigureAwait(true);
        if (unexpectedChanges.Count > 0)
        {
            var restoreFailures = await Task.Run(
                () => _userStateProtection.Restore(snapshot, unexpectedChanges)).ConfigureAwait(true);
            InstallStatusText = restoreFailures.Count == 0
                ? $"Hook installation aborted: {unexpectedChanges.Count} protected user-state file(s) changed unexpectedly and were restored."
                : $"Hook installation aborted: {unexpectedChanges.Count} protected user-state change(s) detected; " +
                  $"{restoreFailures.Count} could not be restored. Review MCP, model, favorite, session and Antigravity history files.";
            await RefreshAsync().ConfigureAwait(true);
            return;
        }

        InstallStatusText =
            $"Hook install result: OpenCode/OpenChamber {(openCode ? "installed" : "skipped")}, " +
            $"Codex {(codex ? "installed" : "skipped")}, Claude Code {(claude ? "installed" : "skipped")}, " +
            $"Antigravity {(antigravity ? "installed" : "skipped")}, " +
            $"Cursor {(cursor ? "installed" : "skipped")}, GitHub Copilot CLI {(copilot ? "installed" : "skipped")}, " +
            $"Gemini CLI {(gemini ? "installed" : "skipped")}, Windsurf Cascade {(windsurf ? "installed" : "skipped")}, " +
            $"Cline {(cline ? "installed" : "skipped")}, ZCode {(zCode ? "installed" : "skipped")}, " +
            $"DeepSeek Harness {(deepSeek ? "installed" : "skipped")}, T3 Code {(t3Code ? "installed" : "skipped")}. " +
            "Existing managed hook files are backed up beside the originals. " +
            "MCP server definitions, selected models, favorites, sessions and Antigravity history were not changed.";
        await RefreshAsync().ConfigureAwait(true);
    }

    public event Action<string>? GuardModeChanged;

    private string ResolveEffectiveGuardMode(bool legacyBlackboxConnected)
    {
        var nativeMode = LiteModuleRuntime.GetLocalGuardMode();
        if (string.Equals(nativeMode, "off", StringComparison.OrdinalIgnoreCase))
        {
            return "off";
        }

        if (legacyBlackboxConnected && _blackboxMode.IsAvailable)
        {
            var legacyMode = _blackboxMode.GetMode();
            if (string.Equals(nativeMode, "audit", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(legacyMode, "audit", StringComparison.OrdinalIgnoreCase))
            {
                return "audit";
            }

            return "block";
        }

        return nativeMode;
    }

    [RelayCommand]
    private async Task SetBlackboxModeAsync(string? mode)
    {
        if (mode is not ("audit" or "block" or "off"))
        {
            return;
        }

        if (mode == "off" && LiteModuleRuntime.IsProtectionLockedByManagedPolicy())
        {
            InstallStatusText = "AI Agent Guard cannot be turned off because Managed Policy locks protection on.";
            return;
        }

        var localSaved = LiteModuleRuntime.SetLocalGuardMode(mode);
        if (_blackboxMode.IsAvailable && mode is "audit" or "block")
        {
            var success = _blackboxMode.SetMode(mode);
            BlackboxModeText = mode;
            InstallStatusText = success
                ? $"Agent Guard mode set to {mode}."
                : localSaved
                    ? $"Native Agent Guard mode set to {mode} (legacy Blackbox config could not be updated)."
                    : "Could not update the Blackbox mode. Is the Blackbox venv present?";
        }
        else
        {
            BlackboxModeText = mode;
            InstallStatusText = localSaved
                ? (mode == "off"
                    ? "AI Agent Guard paused (Off). Hooks will pass tool calls through until re-enabled."
                    : $"Native Agent Guard mode set to {mode}.")
                : "Could not save the local Agent Guard mode.";
        }

        GuardModeChanged?.Invoke(mode);
        await RefreshAsync().ConfigureAwait(true);
    }

    private async Task RefreshAgentsAsync(bool blackboxConnected, CancellationToken cancellationToken)
    {
        await RefreshAgentsCoreAsync(blackboxConnected, cancellationToken).ConfigureAwait(true);

        // Show Unix installation availability separately from host-level blocking verification.
        if (IsAgentProtectionAvailable)
        {
            AgentsStatusText = BlackboxPlatformSupport.WithUnsupportedNote(
                AgentsStatusText,
                AgentPlatform.IsWindows,
                BlackboxPlatformSupport.CurrentOsName);
        }
    }

    private async Task RefreshAgentsCoreAsync(bool blackboxConnected, CancellationToken cancellationToken)
    {
        ProtectedAgents.Clear();

        if (!IsAgentProtectionAvailable)
        {
            AgentsStatusText = AgentStatusText;
            return;
        }

        var continuity = BlackboxLocalState.EvaluateContinuity();
        var nativeHooksActive = !IsGuardOff &&
                                (_openCodeProtection.IsInstalled ||
                                 _claudeProtection.IsInstalled ||
                                 _codexProtection.IsInstalled ||
                                 _cursorProtection.IsInstalled ||
                                 _windsurfProtection.IsInstalled ||
                                 _copilotProtection.IsInstalled ||
                                 _geminiProtection.IsInstalled ||
                                 _antigravityProtection.IsInstalled ||
                                 _clineProtection.IsInstalled ||
                                 _zCodeProtection.IsInstalled ||
                                 _deepSeekProtection.IsConfigured ||
                                 _t3CodeProtection.IsInstalled);
        var guardAndRulesetAvailable = !IsGuardOff &&
                                       (blackboxConnected ||
                                        nativeHooksActive ||
                                        (continuity.GuardAvailable && continuity.RulesetAvailable));

        // Status refresh is read-only. Startup provisioning handles LockTier-managed hooks separately.
        AddCodexAgents(guardAndRulesetAvailable);
        AddClaudeAgents(guardAndRulesetAvailable);
        AddAntigravityAgents(guardAndRulesetAvailable);
        AddCursorAgents(guardAndRulesetAvailable);
        AddCopilotAgents(guardAndRulesetAvailable);
        AddGeminiAgents(guardAndRulesetAvailable);
        AddWindsurfAgents(guardAndRulesetAvailable);
        AddClineAgents(guardAndRulesetAvailable);
        AddZCodeAgents(guardAndRulesetAvailable);
        AddDeepSeekAgents(guardAndRulesetAvailable);
        AddT3CodeAgents(guardAndRulesetAvailable);
        AddOpenCodeAgents(guardAndRulesetAvailable);

        if (!blackboxConnected)
        {
            if (guardAndRulesetAvailable)
            {
                AgentsStatusText = ProtectedAgents.Count == 0
                    ? $"Blackbox dashboard is offline; {continuity.Summary} No agent workspaces were detected."
                    : $"Blackbox dashboard is offline; local guard and cached ruleset remain active for hooked agents. " +
                      $"{continuity.Summary} Installed hooks alone are not proof of runtime blocking.";
            }
            else
            {
                AgentsStatusText = ProtectedAgents.Count == 0
                    ? $"Blackbox is not connected; no agent protection status is available. {continuity.Summary}"
                    : $"Blackbox local guard or ruleset is unavailable; detected agents are not protected by graph rules. {continuity.Summary}";
            }

            return;
        }

        if (!await LocalModuleRuntime.IsPortListeningAsync(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 200, cancellationToken).ConfigureAwait(true))
        {
            var hooked = ProtectedAgents.Count(agent =>
                agent.Status is "VERIFIED BLOCKING" or "HOOK LOADED" or "HOOK INSTALLED" or "AUDIT ONLY");
            AgentsStatusText = ProtectedAgents.Count == 0
                ? $"Native Agent Guard ({BlackboxModeText} mode) active. No local AI coding agent workspaces detected yet."
                : $"Native Agent Guard ({BlackboxModeText} mode) active · {hooked} of {ProtectedAgents.Count} detected agent(s) hooked.";
            return;
        }

        try
        {
            using var response = await _blackboxClient
                .GetAsync("http://127.0.0.1:9700/api/attach-targets", cancellationToken)
                .ConfigureAwait(true);
            response.EnsureSuccessStatusCode();

            await using var stream = await response.Content
                .ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(true);
            using var document = await JsonDocument
                .ParseAsync(stream, cancellationToken: cancellationToken)
                .ConfigureAwait(true);

            cancellationToken.ThrowIfCancellationRequested();
            if (!document.RootElement.TryGetProperty("targets", out var targets) ||
                targets.ValueKind != JsonValueKind.Array)
            {
                AgentsStatusText = "Blackbox did not return an agent target list.";
                return;
            }

            foreach (var target in targets.EnumerateArray())
            {
                var kind = ReadString(target, "kind") ?? "agent";
                var path = ReadString(target, "target") ?? string.Empty;
                var isProtected = target.TryGetProperty("protected", out var protectedElement) &&
                                  protectedElement.ValueKind == JsonValueKind.True;
                var available = !target.TryGetProperty("available", out var availableElement) ||
                                availableElement.ValueKind != JsonValueKind.False;
                var reason = ReadString(target, "disabled_reason");

                // "protected" from the dashboard means "workspace attached". Where the guard runtime
                // is not verified (macOS, Linux) that is the installed-not-proven state, not PROTECTED.
                var status = isProtected
                    ? BlackboxPlatformSupport.AttachedWorkspaceStatus(AgentPlatform.IsWindows)
                    : available ? "DETECTED" : "NOT DETECTED";
                var detail = reason ?? (isProtected
                    ? BlackboxPlatformSupport.AttachedWorkspaceDetail(AgentPlatform.IsWindows, BlackboxPlatformSupport.CurrentOsName)
                    : available ? "Workspace detected; not attached" : "Not detected on this machine");

                ProtectedAgents.Add(new ProtectedAgent(kind, path, status, detail));
            }

            var runtimeObserved = ProtectedAgents.Count(agent =>
                agent.Status is "VERIFIED BLOCKING" or "HOOK LOADED" or "AUDIT ONLY");
            AgentsStatusText = ProtectedAgents.Count == 0
                ? "No agent workspace was reported."
                : $"Hook activity observed in {runtimeObserved} of {ProtectedAgents.Count} recognized agent workspaces. " +
                  "Installed hooks alone are not proof of runtime blocking.";
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested && exception is
            HttpRequestException or TaskCanceledException or JsonException or InvalidOperationException)
        {
            AgentsStatusText = $"Could not read Blackbox agent targets: {exception.Message}";
        }
    }

    private void AddOpenCodeAgents(bool blackboxConnected)
    {
        if (!_openCodeProtection.IsOpenCodeOrOpenChamberDetected)
        {
            return;
        }

        var installed = _openCodeProtection.IsInstalled;
        var openCodeRunning = AgentProcessProbe.IsRunning("opencode");
        var openChamberRunning = AgentProcessProbe.IsRunning("openchamber");
        var openCodeEvidence = _agentEvidence.Latest("opencode", EvidenceLifetime);
        var openChamberEvidence = _agentEvidence.Latest("openchamber", EvidenceLifetime);

        if (_openCodeProtection.IsOpenCodeDetected)
        {
            var effectiveEvidence = openCodeEvidence ?? openChamberEvidence;
            var status = AgentProtectionClassifier.Classify(
                detected: true,
                hookConfigured: installed,
                runtimeObserved: effectiveEvidence is not null,
                failureObserved: effectiveEvidence?.IsFailure == true,
                blackboxAvailable: blackboxConnected,
                auditOnly: IsAuditOnly,
                verifiedBlocking: _verifiedBlockingAgents.Contains("opencode"));
            var detail = !installed
                ? "OpenCode detected; guard plugin not installed or a user plugin occupies the path. Click 'Install / repair hooks'."
                : _verifiedBlockingAgents.Contains("opencode")
                    ? "Guard-level canary test blocked the benign read. The real OpenCode process was not exercised."
                    : effectiveEvidence is null
                        ? (openCodeRunning
                            ? "OpenCode is running; LockTier native plugin is installed (restart OpenCode if it was already open before install)."
                            : "LockTier native guard plugin installed; start OpenCode to observe runtime hook calls.")
                        : effectiveEvidence.IsFailure
                            ? FormatHookFailureDetail(effectiveEvidence)
                            : $"Runtime observed: {effectiveEvidence.EventType} · {effectiveEvidence.Tool} · {effectiveEvidence.Timestamp.ToLocalTime():HH:mm:ss}.";

            ProtectedAgents.Add(new ProtectedAgent(
                "opencode",
                _openCodeProtection.ConfigDirectory,
                status,
                detail)
            {
                ProcessRunning = openCodeRunning,
            });
        }

        if (_openCodeProtection.IsOpenChamberDetected)
        {
            var effectiveChamberEvidence = openChamberEvidence ?? openCodeEvidence;
            var openChamberStatus = AgentProtectionClassifier.Classify(
                detected: true,
                hookConfigured: installed,
                runtimeObserved: effectiveChamberEvidence is not null,
                failureObserved: effectiveChamberEvidence?.IsFailure == true,
                blackboxAvailable: blackboxConnected,
                auditOnly: IsAuditOnly,
                verifiedBlocking: _verifiedBlockingAgents.Contains("openchamber"));
            var chamberDetail = !installed
                ? "OpenChamber detected; LockTier OpenCode/OpenChamber guard plugin is not installed. Click 'Install / repair hooks'."
                : _verifiedBlockingAgents.Contains("openchamber")
                    ? "Guard-level canary test blocked the benign read via the shared OpenCode/OpenChamber plugin."
                    : openChamberEvidence is not null
                        ? (openChamberEvidence.IsFailure
                            ? FormatHookFailureDetail(openChamberEvidence)
                            : $"Runtime observed: {openChamberEvidence.EventType} · {openChamberEvidence.Tool} · {openChamberEvidence.Timestamp.ToLocalTime():HH:mm:ss}.")
                        : openCodeEvidence is not null
                            ? $"Shared OpenCode engine runtime observed ({openCodeEvidence.EventType} · {openCodeEvidence.Timestamp.ToLocalTime():HH:mm:ss})."
                            : (openChamberRunning || openCodeRunning
                                ? "OpenChamber is running; LockTier native plugin is installed (restart OpenChamber if it started before LockTier installed hooks)."
                                : "OpenChamber detected; shared LockTier OpenCode plugin is installed and ready.");

            ProtectedAgents.Add(new ProtectedAgent(
                "openchamber",
                _openCodeProtection.OpenChamberTargetPath,
                openChamberStatus,
                chamberDetail)
            {
                ProcessRunning = openChamberRunning || openCodeRunning,
            });
        }
    }

    private void AddCodexAgents(bool blackboxConnected)
    {
        if (!_codexProtection.IsCodexDetected)
        {
            return;
        }

        var installed = _codexProtection.IsInstalled;
        var trust = _codexProtection.TrustState;
        var processRunning = AgentProcessProbe.IsRunning("codex");
        var evidence = _agentEvidence.Latest("codex", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected,
            auditOnly: IsAuditOnly,
            trustRequired: trust.TrustRequired,
            verifiedBlocking: _verifiedBlockingAgents.Contains("codex"));
        var detail = !installed
            ? "Codex config detected; lifecycle hooks are missing or malformed."
            : trust.TrustRequired
                ? "Lifecycle hooks are installed, but Codex has not trusted these exact definitions. Open Codex, run /hooks and trust the LockTier hooks."
                : _verifiedBlockingAgents.Contains("codex")
                    ? "Guard-level canary test blocked the benign read. The real Codex process was not exercised."
                    : evidence is null
                        ? (processRunning
                            ? "Codex is running; the hooks are installed and trusted, but no runtime invocation has been observed yet."
                            : "Hooks are installed and trusted; start Codex to verify runtime loading.")
                        : evidence.IsFailure
                            ? FormatHookFailureDetail(evidence)
                            : $"Runtime observed: {evidence.EventType} at {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end host blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "codex",
            _codexProtection.HooksPath,
            status,
            detail)
        {
            ProcessRunning = processRunning,
            TrustRequired = trust.TrustRequired,
        });
    }

    private void AddAntigravityAgents(bool blackboxConnected)
    {
        if (!_antigravityProtection.IsAntigravityDetected)
        {
            return;
        }

        var installed = _antigravityProtection.IsInstalled;
        var processRunning = AgentProcessProbe.IsRunning("antigravity");
        var evidence = _agentEvidence.Latest("antigravity", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected,
            auditOnly: IsAuditOnly);
        var detail = !installed
            ? "Antigravity config detected; the LockTier PreToolUse hook is missing or malformed."
            : evidence is null
                ? (processRunning
                    ? "Antigravity is running; the hook is installed but no invocation has been observed. Restart Antigravity if it was started before the hook."
                    : "Hook is installed; start Antigravity to verify runtime loading.")
                : evidence.IsFailure
                    ? FormatHookFailureDetail(evidence)
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "antigravity",
            _antigravityProtection.HooksPath,
            status,
            detail)
        {
            ProcessRunning = processRunning,
        });
    }

    private void AddClaudeAgents(bool blackboxConnected)
    {
        if (!_claudeProtection.IsClaudeDetected)
        {
            return;
        }

        var installed = _claudeProtection.IsInstalled;
        var processRunning = AgentProcessProbe.IsRunning("claude");
        var evidence = _agentEvidence.Latest("claude", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly, verifiedBlocking: _verifiedBlockingAgents.Contains("claude"));
        var detail = !installed
            ? "Claude Code config detected; lifecycle hooks are missing or malformed."
            : _verifiedBlockingAgents.Contains("claude")
                ? "Guard-level canary test blocked the benign read. The real Claude Code process was not exercised."
                : evidence is null
                    ? (processRunning
                        ? "Claude Code is running; hooks are installed, but no runtime invocation has been observed yet."
                        : "Hooks are installed; start Claude Code to verify runtime loading.")
                    : evidence.IsFailure
                        ? FormatHookFailureDetail(evidence)
                        : $"Runtime observed: {evidence.EventType} at {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end host blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "claude",
            _claudeProtection.SettingsPath,
            status,
            detail)
        {
            ProcessRunning = processRunning,
        });
    }

    private void AddCursorAgents(bool blackboxConnected)
    {
        if (!_cursorProtection.IsCursorDetected)
        {
            return;
        }

        var installed = _cursorProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("cursor", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !installed
            ? "Cursor config detected; preToolUse hook is missing or malformed."
            : evidence is null
                ? "Hook configuration detected; runtime not verified. Restart Cursor if it was already running."
                : evidence.IsFailure
                    ? FormatHookFailureDetail(evidence)
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "cursor",
            _cursorProtection.HooksPath,
            status,
            detail));
    }

    private void AddCopilotAgents(bool blackboxConnected)
    {
        if (!_copilotProtection.IsCopilotDetected)
        {
            return;
        }

        var installed = _copilotProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("copilot", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !installed
            ? "GitHub Copilot CLI config detected; preToolUse hook is missing or malformed."
            : evidence is null
                ? "Hook configuration detected; runtime not verified. Restart Copilot CLI if it was already running."
                : evidence.IsFailure
                    ? $"Hook observed but guard failed ({evidence.ErrorCode}); Copilot preToolUse is fail-closed, so check the hook."
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "copilot",
            _copilotProtection.HooksPath,
            status,
            detail));
    }

    private void AddGeminiAgents(bool blackboxConnected)
    {
        if (!_geminiProtection.IsGeminiDetected)
        {
            return;
        }

        var installed = _geminiProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("gemini", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !installed
            ? "Gemini settings detected; BeforeTool hook is missing or malformed. Antigravity CLI may use a different hook surface."
            : evidence is null
                ? "Gemini hook configuration detected; runtime not verified. Antigravity CLI is not assumed to share this surface."
                : evidence.IsFailure
                    ? FormatHookFailureDetail(evidence)
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. Antigravity history/MCP files were not modified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "gemini",
            _geminiProtection.SettingsPath,
            status,
            detail));
    }

    private void AddWindsurfAgents(bool blackboxConnected)
    {
        if (!_windsurfProtection.IsWindsurfDetected)
        {
            return;
        }

        var installed = _windsurfProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("windsurf", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !installed
            ? "Windsurf config detected; Cascade pre-hooks are missing or malformed."
            : evidence is null
                ? "Hook configuration detected; runtime not verified. Restart Cascade if it was already running."
                : evidence.IsFailure
                    ? $"Hook observed but guard failed ({evidence.ErrorCode}); Cascade blocks only on exit code 2."
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "windsurf",
            _windsurfProtection.HooksPath,
            status,
            detail));
    }

    private void AddClineAgents(bool blackboxConnected)
    {
        if (!_clineProtection.IsClineDetected)
        {
            return;
        }

        var installed = _clineProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("cline", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !installed
            ? "Cline directory detected; global PreToolUse.py hook is missing or user-authored."
            : evidence is null
                ? "Hook file detected; runtime not verified. Cline must have hooks enabled and may need a restart."
                : evidence.IsFailure
                    ? FormatHookFailureDetail(evidence)
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "cline",
            _clineProtection.HookPath,
            status,
            detail));
    }

    private void AddZCodeAgents(bool blackboxConnected)
    {
        if (!_zCodeProtection.IsZCodeDetected)
        {
            return;
        }

        var installed = _zCodeProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("zcode", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !installed
            ? "ZCode config detected; the user-scope LockTier hook entries are missing or malformed."
            : evidence is null
                ? "Hook config detected; runtime not verified. ZCode snapshots hooks at session start, so restart it or start a new session."
                : evidence.IsFailure
                    ? FormatHookFailureDetail(evidence)
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "zcode",
            _zCodeProtection.ConfigPath,
            status,
            detail));
    }

    private void AddDeepSeekAgents(bool blackboxConnected)
    {
        if (!_deepSeekProtection.IsDeepSeekDetected)
        {
            return;
        }

        var configured = _deepSeekProtection.IsConfigured;
        var installed = _deepSeekProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("deepseek", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !configured
            ? "DeepSeek Harness home detected; the LockTier hook file or bridge mount is missing."
            : !_deepSeekProtection.IsBridgeInstalled
                ? "LockTier hooks are prepared, but DeepSeek's dsh-hooks-claude-code bridge is not installed in a DSH profile."
                : _deepSeekProtection.BridgeVersionMismatch is { } bridgeMismatch
                    ? $"LockTier hooks are prepared, but the hook bridge does not match the DSH runtime ({bridgeMismatch}). Install @deepseek-ai/dsh-hooks-claude-code at the runtime's version."
                    : !_deepSeekProtection.NodeRequirementMet
                        ? $"Hook bridge installed, but Node {_deepSeekProtection.NodeVersion} is below the DSH engine requirement ({_deepSeekProtection.NodeRequirement}); dsh may refuse to start."
                        : evidence is null
                            ? "Hook config and bridge mount detected; runtime not verified. Restart DSH."
                            : evidence.IsFailure
                                ? FormatHookFailureDetail(evidence)
                                : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "deepseek",
            _deepSeekProtection.HooksPath,
            status,
            detail));
    }

    private void AddT3CodeAgents(bool blackboxConnected)
    {
        if (!_t3CodeProtection.IsT3CodeDetected)
        {
            return;
        }

        var installed = _t3CodeProtection.IsInstalled;
        var processRunning = AgentProcessProbe.IsRunning("t3code");
        var evidence = _agentEvidence.Latest("t3code", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected,
            auditOnly: IsAuditOnly,
            verifiedBlocking: _verifiedBlockingAgents.Contains("t3code"));
        var detail = !installed
            ? "T3 Code workspace detected; LockTier lifecycle hooks are missing or malformed. Click 'Install / repair hooks'."
            : _verifiedBlockingAgents.Contains("t3code")
                ? "Guard-level canary test blocked the benign read. The real T3 Code process was not exercised."
                : evidence is null
                    ? (processRunning
                        ? "T3 Code is running; hooks are installed, but no runtime invocation has been observed yet."
                        : "Hooks are installed; start T3 Code to verify runtime loading.")
                    : evidence.IsFailure
                        ? FormatHookFailureDetail(evidence)
                        : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "t3code",
            _t3CodeProtection.SettingsPath,
            status,
            detail)
        {
            ProcessRunning = processRunning,
        });
    }

    private static string FormatHookFailureDetail(AgentEvidenceEvent evidence) =>
        string.Equals(evidence.EffectiveChannel, "FAILED_CLOSED", StringComparison.OrdinalIgnoreCase)
            ? $"Hook observed, guard failed ({evidence.ErrorCode}); Fail-closed strict mode denied the tool call."
            : $"Hook observed but guard failed ({evidence.ErrorCode}); built-in local fallback checks protected paths before failing open.";

    private static string? ReadString(JsonElement element, string propertyName) =>
        element.TryGetProperty(propertyName, out var property) && property.ValueKind == JsonValueKind.String
            ? property.GetString()
            : null;
}
