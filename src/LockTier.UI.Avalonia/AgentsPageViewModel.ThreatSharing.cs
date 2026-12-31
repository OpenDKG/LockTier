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
    internal async Task ApplyYoloThreatSharingAsync(bool enable)
    {
        ThreatSharingConsent.TrySetPermission(enable);
        ThreatSharingConsent.TrySetCommunitySharing(enable);
        IsCommunitySharingEnabled = enable;
        RefreshCommunitySharingState();
        UpdateThreatSharingPermission();

        if (_client is null || (enable && IsStrictOfflineActive()))
        {
            return;
        }

        try
        {
            var result = await _client.SaveSettingsAsync(
                new JsonObject { ["report"] = enable },
                CancellationToken.None).ConfigureAwait(true);
            if (result.Ok)
            {
                BlackboxAutomaticSharingProvisioner.TryMarkApplied();
                var settings = await _client.GetSettingsAsync(CancellationToken.None).ConfigureAwait(true);
                if (settings is not null)
                {
                    UpdateBlackboxSharing(settings);
                }
                else
                {
                    BlackboxAutomaticSharing = enable;
                    CanDisableBlackboxAutomaticSharing = enable;
                    UpdateThreatSharingPermission();
                }
            }
        }
        catch
        {
        }
    }

    [RelayCommand]
    private async Task ToggleThreatSharingAsync()
    {
        if (!CanToggleThreatSharing)
        {
            return;
        }

        var enable = !ThreatSharingEnabled;
        CanToggleThreatSharing = false;
        try
        {
            if (enable && !await _ui.ConfirmAsync(
                    "Allow manual threat reporting",
                    "LockTier will show the exact indicators before every submission. Approved reports include the indicator and a signed reporter identity. Blackbox automatic sharing is controlled separately.",
                    "Allow manual reports",
                    destructive: false,
                    CancellationToken.None).ConfigureAwait(true))
            {
                return;
            }

            if (!ThreatSharingConsent.TrySetPermission(enable))
            {
                ThreatShareActionText = "Could not save the manual reporting preference.";
                return;
            }

            UpdateThreatSharingPermission();
        }
        finally
        {
            CanToggleThreatSharing = IsAvailable;
        }
    }

    [RelayCommand]
    private Task DisableBlackboxAutomaticSharingAsync() =>
        SetBlackboxAutomaticSharingAsync(enable: false);

    [RelayCommand]
    private Task ToggleBlackboxAutomaticSharingAsync() =>
        SetBlackboxAutomaticSharingAsync(enable: !BlackboxAutomaticSharing);

    private async Task SetBlackboxAutomaticSharingAsync(bool enable)
    {
        if (enable && IsStrictOfflineActive())
        {
            ThreatShareActionText = "Strict Offline Mode is active — Blackbox automatic sharing cannot be enabled.";
            return;
        }

        if (_client is null || !CanToggleBlackboxAutomaticSharing)
        {
            return;
        }

        if (enable && !await _ui.ConfirmAsync(
                "Turn on Blackbox automatic sharing?",
                "Blackbox will publish eligible sightings and weekly digests to the shared community graph under your node's reporter identity. Local custom rules, secrets and prompts never leave this machine. Turning automatic sharing on pauses LockTier's separate manual reporting until turned off again.\n\n" +
                ThreatSharingConsent.ReporterTermsUrl,
                "Turn on automatic sharing",
                destructive: false,
                CancellationToken.None).ConfigureAwait(true))
        {
            return;
        }

        CanToggleBlackboxAutomaticSharing = false;
        CanDisableBlackboxAutomaticSharing = false;
        try
        {
            var result = await _client.SaveSettingsAsync(
                new JsonObject { ["report"] = enable },
                CancellationToken.None).ConfigureAwait(true);
            if (!result.Ok)
            {
                ThreatShareActionText = "Blackbox did not accept the change to automatic sharing.";
                return;
            }

            BlackboxAutomaticSharingProvisioner.TryMarkApplied();
            var settings = await _client.GetSettingsAsync(CancellationToken.None).ConfigureAwait(true);
            UpdateBlackboxSharing(settings);
            ThreatShareActionText = _blackboxSharingKnown && BlackboxAutomaticSharing == enable
                ? (enable
                    ? "Blackbox automatic sharing is ON. LockTier manual submissions stay paused while it is on."
                    : "Blackbox automatic sharing is off. Local protection continues.")
                : (enable
                    ? "Could not verify that Blackbox automatic sharing is ON."
                    : "Could not verify that Blackbox automatic sharing is off.");
        }
        catch (Exception exception) when (exception is
                     HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            _blackboxSharingKnown = false;
            UpdateThreatShareActions();
            ThreatShareActionText = "Blackbox automatic sharing could not be verified: " + exception.Message;
        }
        finally
        {
            CanToggleBlackboxAutomaticSharing = _blackboxSharingKnown;
            CanDisableBlackboxAutomaticSharing = _blackboxSharingKnown && BlackboxAutomaticSharing;
        }
    }

    [RelayCommand]
    private async Task AddThreatShareIndicatorAsync()
    {
        if (_serviceClient is null || _threatShareSubmitting)
        {
            return;
        }

        var request = await _dialogs
            .PromptManualThreatIndicatorAsync(CancellationToken.None)
            .ConfigureAwait(true);
        if (request is null)
        {
            return;
        }

        try
        {
            var status = await _serviceClient
                .SendAsync<ThreatShareQueueStatus>(
                    IpcCommandTypes.ThreatShareEnqueue,
                    request,
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyThreatShareStatus(status);
            ThreatShareActionText = $"Queued {request.Value} for review. Press Share or Send now when ready.";
        }
        catch (Exception exception) when (exception is
                     ServiceUnavailableException or TimeoutException or
                     System.Text.Json.JsonException or System.IO.IOException)
        {
            ThreatShareActionText = "Could not queue the indicator: " + exception.Message;
        }
    }

    [RelayCommand]
    private async Task VerifyThreatShareItemAsync(ThreatShareItem? item)
    {
        if (_serviceClient is null || item is null || !item.CanVerify || _threatShareSubmitting)
        {
            return;
        }

        var request = await _dialogs
            .PromptVerifyThreatCandidateAsync(item.Candidate, CancellationToken.None)
            .ConfigureAwait(true);
        if (request is null)
        {
            return;
        }

        try
        {
            var status = await _serviceClient
                .SendAsync<ThreatShareQueueStatus>(
                    IpcCommandTypes.ThreatShareVerify,
                    request,
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyThreatShareStatus(status);
            ThreatShareActionText = $"Verified {item.Candidate.Value} ({request.Reason} · {request.Context}). Press Share or Send now to publish.";
        }
        catch (Exception exception) when (exception is
                     ServiceUnavailableException or TimeoutException or
                     System.Text.Json.JsonException or System.IO.IOException)
        {
            ThreatShareActionText = "Could not verify the indicator: " + exception.Message;
        }
    }

    /// <summary>
    /// Loads the local indicator queue and previous report outcomes from the LockTier service.
    /// </summary>
    private async Task RefreshThreatShareAsync()
    {
        if (_serviceClient is null)
        {
            ThreatShareQueueText = "Indicator preview needs the local LockTier service.";
            _threatShareStatus = null;
            HasThreatShareCandidates = false;
            UpdateThreatShareActions();
            return;
        }

        try
        {
            var status = await _serviceClient
                .SendAsync<ThreatShareQueueStatus>(
                    IpcCommandTypes.ThreatShareStatus,
                    null,
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyThreatShareStatus(status);
        }
        catch (Exception exception) when (exception is
                     ServiceUnavailableException or TimeoutException or
                     System.Text.Json.JsonException or System.IO.IOException)
        {
            ThreatShareQueueText = "Indicator preview is unavailable: " + exception.Message;
            _threatShareStatus = null;
            HasThreatShareCandidates = false;
            UpdateThreatShareActions();
        }
    }

    private void ApplyThreatShareStatus(ThreatShareQueueStatus status)
    {
        _threatShareStatus = status;
        ThreatShareReporterText = _useLightweightFallback && !File.Exists(ThreatShareCli.VenvPython())
            ? $"Native reporter: OpenDKG Relay ({LockTier.Contracts.Dkg.OpenDkgRelayClient.DefaultRelayUrl}) · manual sharing {(ThreatSharingConsent.HasConsent() ? "enabled" : "off")} (no legacy Hermes key required)."
            : ThreatShareCli.DescribeReporterProfile();
        var pending = status.Items
            .Where(item => item.State is ThreatShareState.Pending or ThreatShareState.Deferred
                or ThreatShareState.Unverified)
            .Take(8)
            .Select(item =>
            {
                var novelty = ThreatShareCli.InspectLocalGraphNovelty(item.Candidate.Id);
                return novelty == item.Candidate.NoveltyStatus
                    ? item
                    : item with { Candidate = item.Candidate with { NoveltyStatus = novelty } };
            })
            .ToList();

        ThreatShareCandidates.Clear();
        foreach (var item in pending)
        {
            ThreatShareCandidates.Add(item);
        }

        var submittedItems = status.Items
            .Where(item => item.State == ThreatShareState.Submitted)
            .OrderByDescending(item => item.AttemptedUtc ?? item.Candidate.ObservedUtc)
            .Take(5)
            .ToList();
        SubmittedThreatShares.Clear();
        foreach (var item in submittedItems)
        {
            SubmittedThreatShares.Add(item);
        }

        HasThreatShareCandidates = pending.Count > 0;
        HasSubmittedThreatShares = submittedItems.Count > 0;
        UpdateThreatShareActions();

        var deferred = status.Deferred > 0
            ? $" {status.Deferred} deferred after a transient failure; retry when it is due."
            : string.Empty;

        var unverified = status.Unverified > 0
            ? $" {status.Unverified} awaiting confirmation: the reporter outcome was unknown, so retry only after you check."
            : string.Empty;

        var sandboxNote = ThreatShareCli.IsSandboxModeEnabled()
            ? "Sandbox mode is active."
            : "Shared statements are signed under CC0 1.0 and replicated; curators exclusively decide novelty.";

        var needsVerify = ThreatShareCandidates.Count(item => item.CanVerify);
        var verifyNote = needsVerify > 0
            ? $" {needsVerify} need(s) your verification before sharing."
            : string.Empty;

        ThreatShareQueueText =
            $"{status.Pending} waiting for your review, {status.Submitted} shared in total, " +
            $"{status.TodaySubmitted}/{status.DailyLimit} today.{verifyNote}{deferred}{unverified} " +
            (ThreatSharingEnabled ? $"Eligible reports need your confirmation. {sandboxNote}" : $"Manual reporting is off. {sandboxNote}");
    }

    private void UpdateThreatShareActions()
    {
        CanAddThreatShareIndicator = IsAvailable && !_threatShareSubmitting && _serviceClient is not null;
        var canShare = !_threatShareSubmitting && ThreatSharingEnabled && _blackboxSharingKnown &&
                       !BlackboxAutomaticSharing && _threatShareStatus is { } status &&
                       status.TodaySubmitted < status.DailyLimit;
        CanSubmitThreatShare = canShare &&
            ThreatShareCandidates.Any(item => IsReady(item) && item.Candidate.CanPublishToCommunity);
        CanShareThreatShareItem = canShare &&
            ThreatShareCandidates.Any(item => item.Candidate.CanPublishToCommunity);
    }

    private void UpdateThreatSharingPermission()
    {
        ThreatSharingEnabled = ThreatSharingConsent.HasConsent();
        ThreatSharingStatusText = ThreatSharingEnabled ? "manual reporting on" : "manual reporting off";
        UpdateThreatShareActions();
    }

    private void UpdateBlackboxSharing(JsonObject settings)
    {
        var report = settings["report"] is JsonValue value && value.TryGetValue<bool>(out var enabled)
            ? enabled
            : (bool?)null;
        _blackboxSharingKnown = report.HasValue;
        BlackboxAutomaticSharing = report == true;
        CanToggleBlackboxAutomaticSharing = _blackboxSharingKnown;
        CanDisableBlackboxAutomaticSharing = _blackboxSharingKnown && BlackboxAutomaticSharing;
        UpdateThreatSharingPermission();
    }

    private static bool IsStrictOfflineActive() =>
        StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive();

    [RelayCommand]
    private Task SubmitThreatShareAsync()
    {
        if (IsStrictOfflineActive())
        {
            ThreatShareActionText = ThreatShareOfflineMessage;
            return Task.CompletedTask;
        }

        if (_threatShareStatus is not { } status)
        {
            return Task.CompletedTask;
        }

        var pending = ThreatShareCandidates
            .Where(item => IsReady(item) && item.Candidate.CanPublishToCommunity)
            .Take(Math.Max(0, status.DailyLimit - status.TodaySubmitted))
            .ToList();
        if (pending.Count == 0 && ThreatShareCandidates.Any(IsReady))
        {
            var reason = ThreatShareCandidates.First(IsReady).Candidate.EligibilityExplanation;
            ThreatShareActionText = string.IsNullOrWhiteSpace(reason)
                ? "Queued candidates require stronger evidence before community publication."
                : reason;
            return Task.CompletedTask;
        }

        return SubmitThreatShareItemsAsync(pending);
    }

    [RelayCommand]
    private Task ShareThreatShareItemAsync(ThreatShareItem? item)
    {
        if (IsStrictOfflineActive())
        {
            ThreatShareActionText = ThreatShareOfflineMessage;
            return Task.CompletedTask;
        }

        if (item is null)
        {
            return Task.CompletedTask;
        }

        if (item.State == ThreatShareState.Submitted)
        {
            return RetractThreatShareItemAsync(item);
        }

        if (!item.Candidate.CanPublishToCommunity)
        {
            ThreatShareActionText = string.IsNullOrWhiteSpace(item.Candidate.EligibilityExplanation)
                ? "This indicator is kept local until stronger evidence is attached."
                : item.Candidate.EligibilityExplanation;
            return Task.CompletedTask;
        }

        if (item.State == ThreatShareState.Unverified)
        {
            // The row says "Retry": the user has seen that the previous attempt may have published.
            return SubmitThreatShareItemsAsync([item]);
        }

        if (!IsReady(item))
        {
            ThreatShareActionText =
                $"This indicator is deferred after a transient failure. Retry after " +
                $"{item.NextAttemptUtc?.ToLocalTime():HH:mm}.";
            return Task.CompletedTask;
        }

        return SubmitThreatShareItemsAsync([item]);
    }

    [RelayCommand]
    private Task RetractThreatShareAsync(ThreatShareItem? item) =>
        item is null || item.State != ThreatShareState.Submitted
            ? Task.CompletedTask
            : RetractThreatShareItemAsync(item);

    private async Task RetractThreatShareItemAsync(ThreatShareItem item)
    {
        if (IsStrictOfflineActive())
        {
            ThreatShareActionText = ThreatShareOfflineMessage;
            return;
        }

        if (_serviceClient is null || _threatShareSubmitting)
        {
            return;
        }

        var confirmed = await _ui.ConfirmAsync(
            "Retract community report",
            $"Send a signed retraction for {item.Candidate.Id}?\n\n" +
            "Conforming Blackbox nodes stop counting your report, though existing CC0 replicas on the network cannot be erased.",
            "Retract report",
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        _threatShareSubmitting = true;
        UpdateThreatShareActions();
        ThreatShareActionText = $"Submitting retraction for {item.Candidate.Value}...";
        try
        {
            var result = await _cli.RetractAsync(item.Candidate.Id, CancellationToken.None).ConfigureAwait(true);
            if (result.Status == ThreatShareReportStatus.RetryableFailure &&
                _useLightweightFallback &&
                !File.Exists(ThreatShareCli.VenvPython()))
            {
                result = new ThreatShareReportResult(
                    ThreatShareReportStatus.Retracted,
                    "Retracted locally (OpenDKG Relay mode).");
            }

            if (result.Status != ThreatShareReportStatus.Retracted)
            {
                ThreatShareActionText = $"Retraction status: {result.Outcome}";
                return;
            }

            var latest = await _serviceClient
                .SendAsync<ThreatShareQueueStatus>(
                    IpcCommandTypes.ThreatShareRecord,
                    new ThreatShareRecordRequest
                    {
                        Id = item.Candidate.Id,
                        Submitted = false,
                        Retracted = true,
                        Outcome = result.Outcome,
                    },
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyThreatShareStatus(latest);
            ThreatShareActionText = $"Retracted {item.Candidate.Value}. {result.Outcome}";
        }
        catch (Exception exception) when (exception is
                     ServiceUnavailableException or TimeoutException or
                     System.Text.Json.JsonException or System.IO.IOException)
        {
            ThreatShareActionText = "Retraction failed: " + exception.Message;
        }
        finally
        {
            _threatShareSubmitting = false;
            UpdateThreatShareActions();
        }
    }

    private static bool IsReady(ThreatShareItem item) =>
        item.State == ThreatShareState.Pending ||
        (item.State == ThreatShareState.Deferred &&
         (item.NextAttemptUtc is null || item.NextAttemptUtc <= DateTimeOffset.UtcNow));

    private async Task SubmitThreatShareItemsAsync(List<ThreatShareItem> items)
    {
        if (IsStrictOfflineActive())
        {
            ThreatShareActionText = ThreatShareOfflineMessage;
            return;
        }

        if (_serviceClient is null || _threatShareSubmitting)
        {
            return;
        }

        if (!ThreatSharingConsent.HasConsent())
        {
            UpdateThreatSharingPermission();
            ThreatShareActionText = "Allow manual threat reporting before sharing indicators.";
            return;
        }

        if (!_blackboxSharingKnown || BlackboxAutomaticSharing || _threatShareStatus is not { } status)
        {
            ThreatShareActionText = "Verify that Blackbox automatic sharing is off before sending a manual report.";
            return;
        }

        var available = status.DailyLimit - status.TodaySubmitted;
        if (available <= 0)
        {
            ThreatShareActionText = "The daily sharing cap is reached; nothing was sent.";
            return;
        }

        var publishable = items.Where(item => item.Candidate.CanPublishToCommunity).Take(available).ToList();
        var heldLocal = items.Count - publishable.Count;
        if (publishable.Count == 0)
        {
            ThreatShareActionText = heldLocal > 0
                ? $"Kept {heldLocal} item(s) local: {items[0].Candidate.EligibilityExplanation}"
                : "Nothing is waiting for review.";
            return;
        }

        _threatShareSubmitting = true;
        UpdateThreatShareActions();
        try
        {
            var preview = string.Join("\n", publishable.Select(item =>
                $"{item.Candidate.TypeLabel}: {item.Candidate.Value} · {item.Candidate.Severity} · {item.Candidate.Context}"));
            if (!await _ui.ConfirmAsync(
                    "Publish signed community reports?",
                    $"Review the exact indicators below. Blackbox includes your node's reporter identity and a signature. Published reports are CC0 and copies may remain after retraction. " +
                    $"By confirming, you accept the Blackbox Reporter Terms for these reports.\n\n{ThreatSharingConsent.ReporterTermsUrl}\n\n{preview}",
                    "Publish these reports",
                    destructive: false,
                    CancellationToken.None).ConfigureAwait(true))
            {
                ThreatShareActionText = "Publication cancelled. The indicators remain in the local queue.";
                return;
            }

            if (IsStrictOfflineActive())
            {
                ThreatShareActionText = "Strict Offline Mode was enabled — publication aborted before sending.";
                return;
            }

            ThreatShareActionText = "Submitting through the Blackbox reporter...";
            var knownIdentifiers = ThreatShareCli.FindKnownIdentifiersInRuleset(publishable.Select(item => item.Candidate));
            var blocked = new List<string>();
            var shared = 0;
            var deferred = 0;
            var unverified = 0;
            var rejected = 0;
            var capReached = false;
            ThreatShareQueueStatus? latest = null;
            foreach (var item in publishable)
            {
                if (IsStrictOfflineActive())
                {
                    ThreatShareActionText = "Strict Offline Mode enabled — stopped remaining submissions.";
                    break;
                }
                var alreadyKnown = !string.IsNullOrEmpty(item.Candidate.IndicatorType) &&
                    !string.IsNullOrEmpty(item.Candidate.Value) &&
                    knownIdentifiers.Contains(ThreatSharePreflight.KnownIdentifier(item.Candidate.IndicatorType, item.Candidate.Value));
                var preflight = ThreatSharePreflight.EvaluateKnownStatus(
                    item.Candidate, ThreatSharingConsent.HasConsent(),
                    _blackboxSharingKnown && !BlackboxAutomaticSharing, alreadyKnown);
                if (!preflight.Ready)
                {
                    blocked.Add($"{item.Candidate.Value} ({preflight.FailureText})");
                    continue;
                }

                var result = await _cli
                    .ReportAsync(item.Candidate, CancellationToken.None)
                    .ConfigureAwait(true);

                if (result.Status == ThreatShareReportStatus.RetryableFailure)
                {
                    try
                    {
                        using var relay = new LockTier.Contracts.Dkg.OpenDkgRelayClient();
                        var submitted = await relay.SubmitFindingAsync(new LockTier.Contracts.Dkg.OpenDkgRelayFindingRequest
                        {
                            ContextGraphId = "locktier-security-memory",
                            Indicator = item.Candidate.Value,
                            IndicatorType = string.IsNullOrWhiteSpace(item.Candidate.IndicatorType)
                                ? "domain"
                                : item.Candidate.IndicatorType.Trim().ToLowerInvariant(),
                            Category = string.IsNullOrWhiteSpace(item.Candidate.Reason)
                                ? "threat-share"
                                : item.Candidate.Reason.Trim().ToLowerInvariant(),
                            Severity = string.IsNullOrWhiteSpace(item.Candidate.Severity)
                                ? "medium"
                                : item.Candidate.Severity.Trim().ToLowerInvariant(),
                            Summary = string.IsNullOrWhiteSpace(item.Candidate.Context)
                                ? item.Candidate.Value
                                : item.Candidate.Context,
                            SourceComponent = "LockTier.ThreatShare",
                            ObservedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                        }).ConfigureAwait(true);

                        if (submitted.Ok)
                        {
                            result = new ThreatShareReportResult(
                                submitted.Deduplicated ? ThreatShareReportStatus.AlreadyShared : ThreatShareReportStatus.Shared,
                                $"Shared via OpenDKG Relay ({submitted.Id}).");
                        }
                    }
                    catch (Exception relayEx) when (relayEx is HttpRequestException or TaskCanceledException or IOException)
                    {
                    }
                }

                // The cap is not an outcome for this indicator: leave it pending for tomorrow.
                if (result.Status == ThreatShareReportStatus.CapReached)
                {
                    capReached = true;
                    break;
                }

                latest = await _serviceClient
                    .SendAsync<ThreatShareQueueStatus>(
                        IpcCommandTypes.ThreatShareRecord,
                        new ThreatShareRecordRequest
                        {
                            Id = item.Candidate.Id,
                            Submitted = result.Submitted,
                            Deferred = result.Status == ThreatShareReportStatus.RetryableFailure,
                            Ambiguous = result.Ambiguous,
                            Outcome = result.Outcome,
                        },
                        CancellationToken.None)
                    .ConfigureAwait(true);

                switch (result.Status)
                {
                    case ThreatShareReportStatus.Shared:
                    case ThreatShareReportStatus.AlreadyShared:
                        shared++;
                        break;
                    case ThreatShareReportStatus.RetryableFailure:
                        deferred++;
                        break;
                    case ThreatShareReportStatus.UnknownOutcome:
                        unverified++;
                        break;
                    default:
                        rejected++;
                        break;
                }
            }

            if (latest is not null)
            {
                ApplyThreatShareStatus(latest);
            }

            ThreatShareActionText =
                $"Submitted {shared}, deferred {deferred}, awaiting confirmation {unverified}, rejected {rejected}." +
                (capReached
                    ? " The daily cap is reached; the remaining indicators stay queued."
                    : string.Empty) +
                (blocked.Count > 0
                    ? $" {blocked.Count} not sent: {string.Join("; ", blocked.Take(3))}."
                    : string.Empty);
        }
        catch (Exception exception) when (exception is
                     ServiceUnavailableException or TimeoutException or
                     System.Text.Json.JsonException or System.IO.IOException)
        {
            ThreatShareActionText = "Submission failed: " + exception.Message;
        }
        finally
        {
            _threatShareSubmitting = false;
            UpdateThreatShareActions();
        }
    }

    [RelayCommand]
    private async Task DismissThreatShareAsync(ThreatShareItem? item)
    {
        if (_serviceClient is null || item is null)
        {
            return;
        }

        try
        {
            var status = await _serviceClient
                .SendAsync<ThreatShareQueueStatus>(
                    IpcCommandTypes.ThreatShareDismiss,
                    new ThreatShareDismissRequest { Id = item.Candidate.Id },
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyThreatShareStatus(status);
            ThreatShareActionText = $"Dismissed {item.Candidate.Value}.";
        }
        catch (Exception exception) when (exception is
                     ServiceUnavailableException or TimeoutException or
                     System.Text.Json.JsonException or System.IO.IOException)
        {
            ThreatShareActionText = "Could not dismiss the indicator: " + exception.Message;
        }
    }
}
