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
    [RelayCommand(CanExecute = nameof(CanSyncVerifiedGraph))]
    private async Task SyncVerifiedGraphAsync()
    {
        if (IsStrictOfflineActive())
        {
            VerifiedSyncState = "STRICT OFFLINE";
            VerifiedSyncStateDetail = "Strict Offline Mode is active — verified-graph sync is disabled.";
            return;
        }

        if (!IsAvailable || IsVerifiedSyncRunning)
        {
            return;
        }

        IsVerifiedSyncRunning = true;
        VerifiedSyncState = "SYNCING";
        VerifiedSyncStateDetail = "Requesting a verified-graph sync from the local Blackbox dashboard…";
        try
        {
            var result = await _client.RequestSyncAsync(CancellationToken.None).ConfigureAwait(true);
            if (!result.Ok)
            {
                VerifiedSyncState = "SYNC FAILED";
                VerifiedSyncStateDetail = result.Message;
                return;
            }

            VerifiedSyncStateDetail = result.Message;
            _verifiedGraphInitialized = false;
            _lastVerifiedGraphRefresh = DateTimeOffset.MinValue;
            await Task.Delay(TimeSpan.FromSeconds(2)).ConfigureAwait(true);
            await RefreshAsync().ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            if (_useLightweightFallback && !_disposed)
            {
                try
                {
                    using var relay = new LockTier.Contracts.Dkg.OpenDkgRelayClient();
                    var health = await relay.GetHealthAsync(CancellationToken.None).ConfigureAwait(true);
                    var findings = await relay.GetFindingsAsync(250, CancellationToken.None).ConfigureAwait(true);
                    if (findings.Ok && !_disposed)
                    {
                        var threats = findings.Items.Select(item => new BlackboxGraphThreat(
                            Identifier: item.Indicator,
                            Name: item.Summary,
                            Category: item.Category,
                            Severity: item.Severity,
                            Ecosystems: item.IndicatorType,
                            Source: "OpenDKG Relay")).ToArray();
                        var membridgeUp = await LocalModuleRuntime.IsPortListeningAsync(LiteModuleRuntime.DefaultMembridgePort, timeoutMilliseconds: 200, CancellationToken.None).ConfigureAwait(true);
                        ApplyLightweightVerifiedSync(
                            relayOk: true,
                            membridgeUp,
                            Math.Max(health.FindingsCount, Math.Max(findings.Count, threats.Length)),
                            threats,
                            health.NetworkStats);
                        return;
                    }
                }
                catch (Exception relayEx) when (relayEx is HttpRequestException or TaskCanceledException or IOException or System.Text.Json.JsonException)
                {
                }
            }

            VerifiedSyncState = "SYNC FAILED";
            VerifiedSyncStateDetail = $"Could not request a verified-graph sync: {exception.Message}";
        }
        finally
        {
            IsVerifiedSyncRunning = false;
        }
    }

    private bool CanSyncVerifiedGraph() => IsAvailable && !IsVerifiedSyncRunning;

    partial void OnIsVerifiedSyncRunningChanged(bool value) =>
        SyncVerifiedGraphCommand.NotifyCanExecuteChanged();

    partial void OnIsAutoSyncEnabledChanged(bool value)
    {
        if (value && IsStrictOfflineActive())
        {
            IsAutoSyncEnabled = false;
            AutoSyncStatusText = "Strict Offline Mode is active — Blackbox auto-sync cannot be enabled.";
            return;
        }

        AutoSyncStatusText = value
            ? BlackboxAutoSyncSchedule.EnabledStatus
            : "Auto-sync is off.";

        UpdatePollTimer();
        PersistAutoSync();
    }

    private async Task MaybeAutoSyncAsync()
    {
        if (_disposed)
        {
            return;
        }

        if (IsStrictOfflineActive())
        {
            AutoSyncStatusText = "Strict Offline Mode is active — Blackbox auto-sync is paused.";
            return;
        }

        if (!IsAutoSyncEnabled || _autoSyncRunning || !IsAvailable)
        {
            return;
        }

        if (IsBlackboxApiLockedActive(DateTimeOffset.UtcNow))
        {
            return;
        }

        // Do not attempt loopback POSTs to 127.0.0.1:9700 when running in lightweight native mode without a local Blackbox node.
        if (_useLightweightFallback && !await LocalModuleRuntime.IsPortListeningAsync(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 100, _lifetime.Token).ConfigureAwait(true))
        {
            return;
        }

        if (IsVerifiedSyncRunning ||
            string.Equals(VerifiedSyncState, "SYNCING", StringComparison.Ordinal) ||
            string.Equals(VerifiedSyncState, "NODE OFFLINE", StringComparison.Ordinal) ||
            string.Equals(VerifiedSyncState, "UNAVAILABLE", StringComparison.Ordinal))
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (!BlackboxAutoSyncSchedule.IsDue(_lastAutoSyncAttempt, now))
        {
            return;
        }

        _autoSyncRunning = true;
        _lastAutoSyncAttempt = now;
        AutoSyncStatusText = "Auto-sync: checking for new verified assets…";
        PersistAutoSync();
        var token = _lifetime.Token;
        try
        {
            var result = await _client.RequestSyncAsync(token).ConfigureAwait(true);
            if (_disposed)
            {
                return;
            }

            if (!result.Ok)
            {
                AutoSyncStatusText = $"Auto-sync: {result.Message}";
                return;
            }

            AutoSyncStatusText = "Auto-sync requested; existing assets stay local and only new data is fetched.";
            await Task.Delay(TimeSpan.FromSeconds(2), token).ConfigureAwait(true);
            if (!_disposed && _pageActive)
            {
                await RefreshAsync().ConfigureAwait(true);
            }
        }
        catch (Exception exception) when (_disposed && exception is OperationCanceledException or ObjectDisposedException)
        {
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            if (IsSessionLockedException(exception))
            {
                MarkBlackboxApiLocked(DateTimeOffset.UtcNow);
            }

            AutoSyncStatusText = $"Auto-sync could not reach the dashboard: {exception.Message}";
        }
        finally
        {
            _autoSyncRunning = false;
            if (!_disposed)
            {
                PersistAutoSync();
            }
        }
    }

    private void PersistAutoSync()
    {
        try
        {
            _autoSyncStore.Save(new BlackboxAutoSyncSettings(
                IsAutoSyncEnabled,
                _lastAutoSyncAttempt,
                AutoSyncStatusText));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            AutoSyncStatusText = $"Auto-sync setting could not be saved: {exception.Message}";
        }
    }

    private async Task<BlackboxVerifiedSync?> TryGetVerifiedSyncAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var dashboard = await _client.GetVerifiedSyncAsync(cancellationToken).ConfigureAwait(true);
            var local = BlackboxLocalState.TryReadSync();
            if (local is not null && local.VerifiedRules > dashboard.VerifiedRules)
            {
                return local;
            }

            return dashboard;
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            if (IsSessionLockedException(exception))
            {
                MarkBlackboxApiLocked(DateTimeOffset.UtcNow);
            }

            return BlackboxLocalState.TryReadSync();
        }
    }

    private async Task<BlackboxGraphPage?> TryGetVerifiedGraphAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            return await _client.GetVerifiedGraphAsync(
                VerifiedGraphPageSize,
                0,
                cancellationToken).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            if (IsSessionLockedException(exception))
            {
                MarkBlackboxApiLocked(DateTimeOffset.UtcNow);
            }

            return BlackboxLocalState.TryReadGraph();
        }
    }

    private void ApplyLightweightVerifiedSync(
        bool relayOk,
        bool membridgeUp,
        int communityCount,
        BlackboxGraphThreat[] threats,
        LockTier.Contracts.Dkg.OpenDkgRelayNetworkStats? networkStats = null)
    {
        var checkedAt = DateTimeOffset.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        VerifiedSyncState = "SYNCED";
        VerifiedSyncPercent = 100;
        VerifiedSyncProgressText = relayOk
            ? "100% synced · OpenDKG Relay"
            : "100% ready · DKG Edge Lite";
        if (relayOk && networkStats is { VerifiedRules: > 0 })
        {
            ActiveRulesCountText = CountText(networkStats.VerifiedRules);
            SyncedIndicatorsSubtext = $"{CountText(networkStats.GraphAssets)} assets · {CountText(networkStats.DownloadedTriples)} triples";
            VerifiedSyncCountsText =
                $"{CountText(networkStats.VerifiedRules)} rules · {CountText(networkStats.DownloadedTriples)} triples · {CountText(networkStats.GraphAssets)} assets · {CountText(communityCount)} relay findings";
            VerifiedSyncStateDetail =
                $"Synced {CountText(networkStats.VerifiedRules)} verified rules ({CountText(networkStats.DownloadedTriples)} triples, {CountText(networkStats.GraphAssets)} Knowledge Assets) + {CountText(communityCount)} relay finding(s) via OpenDKG Relay ({LockTier.Contracts.Dkg.OpenDkgRelayClient.DefaultRelayUrl}). Last checked {checkedAt}.";
        }
        else
        {
            ActiveRulesCountText = relayOk && communityCount > 0 ? CountText(communityCount) : "—";
            SyncedIndicatorsSubtext = relayOk ? "synced OpenDKG Relay findings" : "DKG Edge Lite local store";
            VerifiedSyncCountsText = relayOk
                ? $"{CountText(communityCount)} shared finding(s) · OpenDKG Relay"
                : $"DKG Edge Lite (127.0.0.1:{LiteModuleRuntime.DefaultMembridgePort}) · local store";
            VerifiedSyncStateDetail = relayOk
                ? $"Synced {CountText(communityCount)} shared finding(s) from OpenDKG Relay ({LockTier.Contracts.Dkg.OpenDkgRelayClient.DefaultRelayUrl}). Last checked {checkedAt}."
                : $"DKG Edge Lite is active locally on port {LiteModuleRuntime.DefaultMembridgePort}. Last checked {checkedAt}.";
        }

        VerifiedSyncLookupText = relayOk
            ? (membridgeUp
                ? "Verified-answer lookups: OpenDKG Relay + DKG Edge Lite"
                : "Verified-answer lookups: OpenDKG Relay")
            : "Verified-answer lookups: DKG Edge Lite (local)";
        ApplyVerifiedGraph(new BlackboxGraphPage(threats, threats.Length, Partial: false));
    }

    private void ApplyVerifiedSync(BlackboxVerifiedSync? sync)
    {
        if (sync is null)
        {
            ActiveRulesCountText = "—";
            SyncedIndicatorsSubtext = "synced Blackbox rules";
            VerifiedSyncState = "UNAVAILABLE";
            VerifiedSyncStateDetail =
                "The local Blackbox dashboard did not return verified-sync state. " +
                "Local rules may still protect, but verified graph coverage is unknown.";
            VerifiedSyncPercent = 0;
            VerifiedSyncProgressText = "—";
            VerifiedSyncCountsText = "Downloaded — · compiled — · verified rules —";
            VerifiedSyncLookupText = "Verified-answer lookups: unknown";
            return;
        }

        var state = sync.State.Trim().ToLowerInvariant();
        var hasCompiledRules = sync.VerifiedRules > 0 || (sync.CompiledAssets ?? 0) > 0;
        var nodeUnavailableWithRules = sync.IsOffline && hasCompiledRules;
        VerifiedSyncState = state switch
        {
            "synced" => "SYNCED",
            "syncing" => "SYNCING",
            "unavailable" => nodeUnavailableWithRules ? "DEGRADED" : "NODE OFFLINE",
            "unknown" => "UNKNOWN",
            _ => state.Length == 0 ? "UNKNOWN" : state.ToUpperInvariant(),
        };

        VerifiedSyncPercent = sync.DisplayPercent;
        VerifiedSyncProgressText = sync.PercentCompiled is { } compiled
            ? $"{compiled.ToString("0.0", CultureInfo.InvariantCulture)}% compiled"
            : "compiled —";
        ActiveRulesCountText = sync.VerifiedRules > 0 ? CountText(sync.VerifiedRules) : "—";
        SyncedIndicatorsSubtext = sync.DownloadedTriples > 0
            ? $"{CountText(sync.GraphAssets)} assets · {CountText(sync.DownloadedTriples)} triples"
            : "compiled Blackbox rules";
        VerifiedSyncCountsText =
            $"{CountText(sync.DownloadedAssets)} / {CountText(sync.GraphAssets)} downloaded · " +
            $"{CountText(sync.CompiledAssets)} / {CountText(sync.GraphAssets)} compiled · " +
            $"{CountText(sync.DownloadedTriples)} triples · " +
            $"{CountText(sync.VerifiedRules)} verified rules";

        VerifiedSyncLookupText = string.IsNullOrWhiteSpace(sync.Lookups.Label)
            ? "Verified-answer lookups: unknown"
            : $"Verified-answer lookups: {sync.Lookups.Label}";

        var detail = sync.IsOffline
            ? nodeUnavailableWithRules
                ? "The node probe timed out, but the last compiled verified rules remain loaded. The graph may be catching up."
                : "The local DKG node is not answering. Downloaded data is not synchronized, so verified graph coverage is not available."
            : sync.IsSyncing
                ? (string.IsNullOrWhiteSpace(sync.PhaseText)
                    ? "The local dashboard is syncing the verified graph."
                    : sync.PhaseText)
                : string.Equals(state, "synced", StringComparison.Ordinal)
                    ? (string.Equals(sync.Phase, "peer-ram", StringComparison.OrdinalIgnoreCase) &&
                       !string.IsNullOrWhiteSpace(sync.PhaseText)
                        ? sync.PhaseText
                        : $"The local graph holds {CountText(sync.VerifiedRules)} compiled verified rule(s).")
                    : string.IsNullOrWhiteSpace(sync.PhaseText)
                        ? $"The dashboard reports verified-graph state '{sync.State}'."
                        : sync.PhaseText;

        if (!string.IsNullOrWhiteSpace(sync.CheckedAt))
        {
            detail += $" Last checked {sync.CheckedAt}.";
        }

        VerifiedSyncStateDetail = detail;
    }

    private void ApplyVerifiedGraph(BlackboxGraphPage page)
    {
        var threats = page.Threats
            .Take(VerifiedGraphPageSize)
            .ToList();

        VerifiedGraphThreats = threats;
        VerifiedGraphPreview = threats.Take(VerifiedGraphPreviewSize).ToList();
        VerifiedGraphCategoryTotals = page.CategoryTotals;
        VerifiedGraphTotal = page.Total;

        if (page.Total == 0 && threats.Count == 0)
        {
            VerifiedGraphListStatus = VerifiedSyncState switch
            {
                "NODE OFFLINE" => "The verified graph is not loaded while the local DKG node is offline.",
                "DEGRADED" => "The graph sample could not be read while the node probe timed out.",
                _ => "The verified graph currently contains no threats.",
            };
            return;
        }

        VerifiedGraphListStatus = page.Partial || page.Total > VerifiedGraphPreview.Count
            ? $"Showing {VerifiedGraphPreview.Count} of {page.Total} verified threat(s); the graph above uses {threats.Count} loaded node(s)."
            : $"Showing all {page.Total} verified threat(s).";
    }

    private static string CountText(int value) =>
        value.ToString("N0", CultureInfo.InvariantCulture);

    private static string CountText(int? value) =>
        value is { } number ? CountText(number) : "—";

    private static string CountText(long? value) =>
        value is { } number ? number.ToString("N0", CultureInfo.InvariantCulture) : "—";
}
