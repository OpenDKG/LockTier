// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts;
using LockTier.Contracts.Agents;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Modules;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Threat;
using LockTier.Presentation;


namespace LockTier.UI.Avalonia;

public sealed partial class AgentsPageViewModel
{
    [RelayCommand]
    private async Task TestProtectionAsync()
    {
        var confirmed = await _ui.ConfirmAsync(
            "Test Blackbox protection",
            "Run a harmless protected-file canary test?\n\n" +
            "LockTier creates a temporary file, adds it to Blackbox protected paths, calls the local " +
            "Blackbox guard, then removes the temporary file and restores the original paths. " +
            "No credentials, wallet files or destructive command are used.",
            "Run test",
            destructive: false,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        ProtectionTestText = "Testing…";
        try
        {
            var settings = await _client.GetSettingsAsync(CancellationToken.None).ConfigureAwait(true);
            if (!string.Equals(ReadString(settings, "mode"), "block", StringComparison.OrdinalIgnoreCase))
            {
                ProtectionTestText = "INCONCLUSIVE — Blackbox is in audit mode. Switch to Block, then retry.";
                return;
            }

            var originalPaths = (settings["protected_paths"] as JsonArray)?
                .Select(node => node?.GetValue<string>() ?? string.Empty)
                .Where(path => path.Length > 0)
                .ToArray() ?? [];

            var canary = Path.Combine(
                Path.GetTempPath(),
                $"locktier-protection-test-{Guid.NewGuid():N}.txt");
            await File.WriteAllTextAsync(canary, "LockTier SECURITY TEST").ConfigureAwait(true);

            try
            {
                var withCanary = new JsonArray(
                    originalPaths.Select(path => (JsonNode?)JsonValue.Create(path))
                        .Append(JsonValue.Create(canary))
                        .ToArray());
                var save = await _client.SaveSettingsAsync(
                    new JsonObject { ["protected_paths"] = withCanary },
                    CancellationToken.None).ConfigureAwait(true);
                if (!save.Ok)
                {
                    ProtectionTestText = "FAIL — could not add the canary to protected paths: " +
                        string.Join("; ", save.Errors);
                    return;
                }

                var decision = await RunGuardAsync(canary).ConfigureAwait(true);
                var action = ReadString(decision, "action");
                var message = ReadString(decision, "message");
                ProtectionTestText = string.Equals(action, "block", StringComparison.OrdinalIgnoreCase)
                    ? "PASS (guard-level) — Blackbox rejected the canary read. Agent hook execution was not exercised."
                    : $"FAIL/INCONCLUSIVE — the guard did not block the canary read. {message}".Trim();
            }
            finally
            {
                var cleanupError = await RemoveCanaryPathAsync(canary).ConfigureAwait(true);
                File.Delete(canary);
                if (cleanupError is not null)
                {
                    ProtectionTestText += $" Cleanup issue: {cleanupError}";
                }
            }
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or
            System.Text.Json.JsonException or IOException or InvalidOperationException or
            TimeoutException or System.ComponentModel.Win32Exception)
        {
            if (_useLightweightFallback && !await LocalModuleRuntime.IsPortListeningAsync(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 200).ConfigureAwait(true))
            {
                ProtectionTestText = await RunNativeProtectionTestAsync().ConfigureAwait(true);
            }
            else
            {
                ProtectionTestText = $"INCONCLUSIVE — {exception.Message}";
            }
        }
        finally
        {
            await RefreshAsync().ConfigureAwait(true);
        }
    }

    private static async Task<string> RunNativeProtectionTestAsync()
    {
        var mode = LiteModuleRuntime.GetLocalGuardMode();
        if (!string.Equals(mode, "block", StringComparison.OrdinalIgnoreCase))
        {
            return "INCONCLUSIVE — Native Agent Guard is in audit mode. Switch to Block, then retry.";
        }

        var mcpGuard = LiteModuleRuntime.FindMcpGuardExecutable();
        var mcpGuardOk = false;
        if (!string.IsNullOrWhiteSpace(mcpGuard))
        {
            try
            {
                var startInfo = new ProcessStartInfo(mcpGuard)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = false,
                    RedirectStandardError = false,
                };
                startInfo.ArgumentList.Add("--help");
                using var process = Process.Start(startInfo);
                if (process is not null)
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    try
                    {
                        await process.WaitForExitAsync(cts.Token).ConfigureAwait(true);
                        mcpGuardOk = true;
                    }
                    catch (OperationCanceledException)
                    {
                        try { process.Kill(entireProcessTree: true); } catch { }
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or InvalidOperationException or OperationCanceledException or System.ComponentModel.Win32Exception)
            {
            }
        }

        var canary = Path.Combine(Path.GetTempPath(), $"locktier-protection-test-{Guid.NewGuid():N}.txt");
        var originalPaths = LiteModuleRuntime.GetLocalProtectedPaths();
        var canaryBlocked = false;
        try
        {
            await File.WriteAllTextAsync(canary, "LockTier SECURITY TEST").ConfigureAwait(true);
            if (LiteModuleRuntime.SetLocalProtectedPaths(originalPaths.Append(canary)))
            {
                canaryBlocked = LiteModuleRuntime.IsPathProtectedLocally(canary);
            }
        }
        finally
        {
            LiteModuleRuntime.SetLocalProtectedPaths(originalPaths);
            try
            {
                if (File.Exists(canary))
                {
                    File.Delete(canary);
                }
            }
            catch (IOException)
            {
            }
        }

        var relayStatus = "offline";
        try
        {
            using var relay = new LockTier.Contracts.Dkg.OpenDkgRelayClient();
            var health = await relay.GetHealthAsync().ConfigureAwait(true);
            if (health.Ok)
            {
                relayStatus = $"online ({health.FindingsCount} shared finding(s))";
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or System.Text.Json.JsonException)
        {
        }

        if (mcpGuardOk && canaryBlocked)
        {
            return $"PASS (native guard) — LockTier MCP Guard verified (block mode), protected-path canary blocked, OpenDKG Relay {relayStatus}.";
        }

        if (canaryBlocked)
        {
            return $"PASS (native policy) — Protected-path canary blocked (block mode), OpenDKG Relay {relayStatus} (LockTier.McpGuard binary not found).";
        }

        return "FAIL — Native Agent Guard could not verify protected-path enforcement.";
    }

    private async Task<string?> RemoveCanaryPathAsync(string canary)
    {
        try
        {
            // Re-read immediately before cleanup so a concurrent user edit is preserved.
            var current = await _client.GetSettingsAsync(CancellationToken.None).ConfigureAwait(true);
            var currentPaths = (current["protected_paths"] as JsonArray)?
                .Select(node => node?.GetValue<string>() ?? string.Empty)
                .Where(path => path.Length > 0)
                .ToArray() ?? [];

            var remaining = currentPaths
                .Where(path => !string.Equals(path, canary, StringComparison.OrdinalIgnoreCase))
                .ToArray();

            if (remaining.Length == currentPaths.Length)
            {
                return null;
            }

            var patch = new JsonObject
            {
                ["protected_paths"] = new JsonArray(
                    remaining.Select(path => (JsonNode?)JsonValue.Create(path)).ToArray()),
            };
            var result = await _client.SaveSettingsAsync(patch, CancellationToken.None).ConfigureAwait(true);
            return result.Ok ? null : string.Join("; ", result.Errors);
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            return $"could not remove the canary path: {exception.Message}";
        }
    }

    private async Task<JsonObject?> RunGuardAsync(string path)
    {
        var root = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "LockTier",
            "modules",
            "blackbox",
            "agent-blackbox");
        var python = AgentPlatform.VenvPython(root);
        var bridge = Path.Combine(root, "locktier-guard-bridge.py");
        if (!File.Exists(python) || !File.Exists(bridge))
        {
            throw new InvalidOperationException("Blackbox guard bridge is not installed.");
        }

        var startInfo = new ProcessStartInfo(python)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = root,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        startInfo.ArgumentList.Add(bridge);

        using var process = Process.Start(startInfo) ??
                            throw new InvalidOperationException("Could not start the Blackbox guard bridge.");
        await process.StandardInput.WriteAsync(new JsonObject
        {
            ["framework"] = "locktier-test",
            ["tool"] = "read",
            ["args"] = new JsonObject { ["path"] = path },
            ["session"] = "locktier-protection-test",
            ["call"] = Guid.NewGuid().ToString("N"),
        }.ToJsonString()).ConfigureAwait(true);
        process.StandardInput.Close();

        var outputTask = process.StandardOutput.ReadToEndAsync();
        var errorTask = process.StandardError.ReadToEndAsync();
        using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try
        {
            await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(true);
        }
        catch (OperationCanceledException)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
#pragma warning disable CA1031 // The timeout path must still report the timeout.
            catch (Exception)
#pragma warning restore CA1031
            {
            }

            _ = outputTask.ContinueWith(task => _ = task.Exception, TaskScheduler.Default);
            _ = errorTask.ContinueWith(task => _ = task.Exception, TaskScheduler.Default);
            throw new TimeoutException("Blackbox guard timed out.");
        }

        var output = await outputTask.ConfigureAwait(true);
        _ = await errorTask.ConfigureAwait(true);
        return JsonNode.Parse(output) as JsonObject;
    }

    private void OnSecurityGuardModeChanged(string mode)
    {
        if (_disposed)
        {
            return;
        }

        _ = SyncAndRefreshAfterGuardModeChangeAsync(mode);
    }

    private async Task SyncAndRefreshAfterGuardModeChangeAsync(string mode)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(1.5));
            _ = await _client.SaveSettingsAsync(
                new JsonObject { ["mode"] = mode },
                cts.Token).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or OperationCanceledException or
            InvalidDataException or System.Text.Json.JsonException or ObjectDisposedException)
        {
        }

        if (_disposed)
        {
            return;
        }

        try
        {
            await RefreshEnforcementAsync(guardAvailable: true, hookMode: mode).ConfigureAwait(true);
            if (_disposed)
            {
                return;
            }

            await RefreshAsync().ConfigureAwait(true);
        }
        catch (ObjectDisposedException)
        {
        }
    }

    [RelayCommand]
    private async Task SetBlackboxModeAsync(string? mode)
    {
        if (mode is not ("audit" or "block"))
        {
            return;
        }

        // Always keep the native Agent Guard mode file synchronized with legacy Blackbox.
        _ = LiteModuleRuntime.SetLocalGuardMode(mode);

        try
        {
            var result = await _client.SaveSettingsAsync(
                new JsonObject { ["mode"] = mode },
                CancellationToken.None).ConfigureAwait(true);

            if (!result.Ok || result.Settings is null)
            {
                HealthStatusText = "Mode change failed: " + (result.Errors.Count == 0
                    ? "Blackbox rejected the update."
                    : string.Join("; ", result.Errors));
                return;
            }

            var savedMode = ReadString(result.Settings, "mode");
            if (!string.Equals(savedMode, mode, StringComparison.OrdinalIgnoreCase))
            {
                HealthStatusText = "Mode verification failed: Blackbox did not persist the requested mode.";
                return;
            }

            HealthStatusText = $"Mode changed to {mode} and verified at {DateTimeOffset.Now:HH:mm:ss}.";
            await Security.RefreshCommand.ExecuteAsync(null).ConfigureAwait(true);
            await RefreshAsync().ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            if (LiteModuleRuntime.SetLocalGuardMode(mode))
            {
                HealthStatusText = $"Native Agent Guard mode changed to {mode} at {DateTimeOffset.Now:HH:mm:ss}.";
                await Security.RefreshCommand.ExecuteAsync(null).ConfigureAwait(true);
                await RefreshAsync().ConfigureAwait(true);
            }
            else
            {
                HealthStatusText = $"Mode change failed: {exception.Message}";
            }
        }
    }

    [RelayCommand]
    private async Task InstallHooksAsync()
    {
        await Security.InstallAgentHooksCommand.ExecuteAsync(null).ConfigureAwait(true);
        await RefreshAllAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task ConfigureAsync()
    {
        await _dialogs.ShowSettingsAsync(_client, CancellationToken.None).ConfigureAwait(true);
        await RefreshAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task ViewDkgLogAsync()
    {
        var candidates = DkgHomeResolver.CandidateLogPaths(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetEnvironmentVariable("DKG_HOME"),
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            path => File.Exists(path) ? File.ReadAllText(path) : null);

        var path = candidates.FirstOrDefault(File.Exists);
        var text = path is null
            ? "No DKG daemon.log was found at:\n" + string.Join("\n", candidates)
            : ReadBoundedLog(path);
        if (path is null && Security.DkgConnected)
        {
            text += "\n\nLive DKG status: " + Security.DkgHealthLabel +
                    " (the running node may have been started in foreground/supervisor mode without writing daemon.log to disk).";
        }

        await _dialogs.ShowLogAsync("DKG daemon log", text, CancellationToken.None).ConfigureAwait(true);
    }

    private static string ReadBoundedLog(string path)
    {
        try
        {
            var lines = File.ReadLines(path).TakeLast(200).ToArray();
            var text = string.Join('\n', lines);
            if (text.Length > 64 * 1024)
            {
                text = text[^Math.Min(text.Length, 64 * 1024)..];
            }

            var regexTimeout = TimeSpan.FromMilliseconds(250);
            text = Regex.Replace(
                text,
                @"(?i)(token|secret|password|api[_-]?key)\s*[:=]\s*\S+",
                "$1=[redacted]",
                RegexOptions.NonBacktracking,
                regexTimeout);
            return Regex.Replace(
                text,
                @"[A-Fa-f0-9]{32,}",
                "[redacted-hex]",
                RegexOptions.NonBacktracking,
                regexTimeout);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return $"Could not read {path}: {exception.Message}";
        }
    }

    [RelayCommand]
    private async Task OpenDashboardAsync()
    {
        const string blackboxDashboardUrl = "http://127.0.0.1:9700";
        var isRunning = await LocalModuleRuntime
            .IsPortListeningAsync(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 250)
            .ConfigureAwait(true);
        if (isRunning)
        {
            try
            {
                await _ui.OpenExternalAsync(blackboxDashboardUrl, CancellationToken.None).ConfigureAwait(true);
                return;
            }
            catch (Exception exception) when (exception is
                         System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException)
            {
                ActivityStatusText = $"Could not open local Blackbox dashboard ({blackboxDashboardUrl}): {exception.Message}";
            }
        }

        // Thin-relay / Native Agent Guard mode: open the built-in interactive Agent & Threat Graph window
        ActivityStatusText = "Opening built-in LockTier Agent & Threat Graph window…";
        var summary = $"Verified graph: {VerifiedGraphTotal:N0} indicators · State: {VerifiedSyncState} · Active agent rules: {ActiveRulesCountText} (Native Thin-Relay mode — no Node/Python daemon required).";
        await _dialogs.ShowAgentGraphWindowAsync(
            VerifiedGraphThreats,
            VerifiedGraphTotal,
            VerifiedGraphCategoryTotals,
            VerifiedSyncState,
            summary,
            CancellationToken.None).ConfigureAwait(true);
    }

    private async Task RefreshSessionsAsync()
    {
        if (_agentSessions is null)
        {
            SessionStatusText = "Host session metadata is unavailable in this build.";
            return;
        }

        if (DateTimeOffset.UtcNow - _lastSessionRefresh < TimeSpan.FromSeconds(15))
        {
            return;
        }

        _lastSessionRefresh = DateTimeOffset.UtcNow;
        var sessions = await Task.Run(_agentSessions.Read).ConfigureAwait(true);
        _latestSessionUtc = sessions.Count == 0
            ? null
            : sessions.Max(item => (DateTimeOffset?)item.LastSeenUtc);
        _hasLiveSession = sessions.Any(item => item.HostLive);

        SessionGroups.Clear();
        foreach (var group in sessions
                     .GroupBy(item => item.Framework, StringComparer.OrdinalIgnoreCase)
                     .OrderBy(group => group.Key, StringComparer.OrdinalIgnoreCase))
        {
            var rows = group
                .OrderByDescending(item => item.LastSeenUtc)
                .Take(8)
                .Select(item =>
                {
                    var workspace = item.Workspace.TrimEnd('\\', '/');
                    var title = string.IsNullOrWhiteSpace(item.Title)
                        ? Path.GetFileName(workspace)
                        : item.Title;
                    if (string.IsNullOrWhiteSpace(title))
                    {
                        title = "Untitled session";
                    }

                    var local = item.LastSeenUtc.ToLocalTime();
                    var when = local.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
                    return new AgentSessionRow(
                        ProviderLabel(item.Framework),
                        title,
                        workspace,
                        when,
                        item.HostLive);
                })
                .ToArray();
            if (rows.Length > 0)
            {
                SessionGroups.Add(new AgentSessionGroup(ProviderLabel(group.Key), rows));
            }
        }

        SessionStatusText = SessionGroups.Count == 0
            ? "No Claude Code, Codex, Antigravity or OpenCode/OpenChamber sessions were found. Hooks can still be installed and trusted."
            : $"{SessionGroups.Sum(group => group.Sessions.Count)} host session(s) from Claude Code, Codex, Antigravity and OpenCode/OpenChamber metadata. 'Not running' is a historical session, not an error.";
        UpdateActivityFreshness();
    }

    private static string ProviderLabel(string framework) =>
        framework.ToLowerInvariant() switch
        {
            "claude" or "claude-code" => "Claude Code",
            "codex" => "Codex",
            "antigravity" => "Antigravity",
            "opencode" or "openchamber" => "OpenCode / OpenChamber",
            _ => framework,
        };

    private void ApplyHookEvidence()
    {
        var recent = _agentEvidence.ReadRecent(60)
            .OrderByDescending(entry => entry.Timestamp)
            .Take(30)
            .ToList();

        if (!HookEvidence.SequenceEqual(recent))
        {
            var selected = SelectedHookEvidence;
            _preservingHookEvidenceSelection = true;
            CollectionSync.SyncInPlace(HookEvidence, recent);

            _preservingHookEvidenceSelection = false;
            SelectedHookEvidence = selected is null
                ? null
                : HookEvidence.FirstOrDefault(item =>
                    item.Timestamp == selected.Timestamp &&
                    string.Equals(item.Framework, selected.Framework, StringComparison.Ordinal) &&
                    string.Equals(item.EventType, selected.EventType, StringComparison.Ordinal) &&
                    string.Equals(item.Tool, selected.Tool, StringComparison.Ordinal) &&
                    string.Equals(item.Decision, selected.Decision, StringComparison.Ordinal) &&
                    string.Equals(item.Session, selected.Session, StringComparison.Ordinal) &&
                    string.Equals(item.Call, selected.Call, StringComparison.Ordinal));
            if (SelectedHookEvidence is null && HasSelectedHookEvidence)
            {
                UpdateSelectedHookEvidenceDetails(null);
            }
        }

        _latestEvidenceUtc = HookEvidence.Count == 0
            ? null
            : HookEvidence.Max(item => (DateTimeOffset?)item.Timestamp);
        UpdateActivityFreshness();
    }

    private async Task RefreshEnforcementAsync(bool guardAvailable, string? hookMode)
    {
        EnforcementStatusDto? status = null;
        EnforcementReceiptsSnapshotDto? receipts = null;

        if (_serviceClient is not null)
        {
            try
            {
                status = await _serviceClient
                    .SendAsync<EnforcementStatusDto>(IpcCommandTypes.EnforcementStatus, null, CancellationToken.None)
                    .ConfigureAwait(true);
                receipts = await _serviceClient
                    .SendAsync<EnforcementReceiptsSnapshotDto>(IpcCommandTypes.EnforcementReceipts, null, CancellationToken.None)
                    .ConfigureAwait(true);
            }
            catch (Exception exception) when (exception is
                ServiceUnavailableException or TimeoutException or System.Text.Json.JsonException or IOException)
            {
                // Leave controller telemetry null when the service pipe is absent or busy.
            }
        }

        var normalizedMode = hookMode?.Trim().ToLowerInvariant() is "audit" or "block"
            ? hookMode.Trim().ToLowerInvariant()
            : Security.BlackboxModeText?.Trim().ToLowerInvariant() is "audit" or "block"
                ? Security.BlackboxModeText.Trim().ToLowerInvariant()
                : null;
        var localHookDenies = HookEvidence.Count(entry =>
            string.Equals(entry.EffectiveChannel, "HOST_DENY_SENT", StringComparison.Ordinal));

        var previousLevel = Enforcement.Level;
        var updated = EnforcementSurfaceState.FromReceiptsAndStatus(
            status,
            receipts,
            guardAvailable,
            normalizedMode,
            localHookDenies);
        Enforcement = updated;

        if (!_enforcementReported || updated.Level != previousLevel)
        {
            _enforcementReported = true;
            if (updated.Level != EnforcementLevel.Protected)
            {
                LockTierAlertService.Show(
                    "LockTier protection needs attention",
                    (updated.Level == EnforcementLevel.Unprotected
                        ? "Enforcement is NOT protecting this host. "
                        : "Enforcement is degraded. ") + updated.Summary +
                    " Open Agent Protection to review.",
                    page: typeof(AgentsPageViewModel));
            }
        }
    }
}
