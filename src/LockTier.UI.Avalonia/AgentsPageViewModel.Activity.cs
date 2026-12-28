// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text.Json;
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
    private async Task LoadMoreActivityAsync()
    {
        if (!CanLoadMoreActivity || !_activityInitialized)
        {
            return;
        }

        try
        {
            var page = await _client.GetAuditAsync(
                ActivityPageSize,
                _allActivity.Count,
                CancellationToken.None).ConfigureAwait(true);
            MergeActivity(page);
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            ActivityStatusText = $"Could not load older activity: {exception.Message}";
        }
    }

    private async Task<BlackboxAuditPage?> LoadActivityAsync(bool full, CancellationToken cancellationToken = default)
    {
        if (!full)
        {
            return await _client.GetAuditAsync(
                ActivityPageSize,
                0,
                cancellationToken).ConfigureAwait(true);
        }

        var entries = new List<BlackboxAuditEntry>();
        var offset = 0;
        var total = 0;
        while (entries.Count < ActivityMax)
        {
            var page = await _client.GetAuditAsync(
                Math.Min(ActivityPageSize, ActivityMax - entries.Count),
                offset,
                cancellationToken).ConfigureAwait(true);
            total = page.Total;
            if (page.Entries.Count == 0)
            {
                break;
            }

            entries.AddRange(page.Entries);
            offset += page.Entries.Count;
            if (offset >= total)
            {
                break;
            }
        }

        return new BlackboxAuditPage(entries, total);
    }

    private static T? ResolveCopyTarget<T>(T? explicitItem, T? currentSelection, Action<T?> selectItem) where T : class
    {
        var target = explicitItem ?? currentSelection;
        if (target is null)
        {
            return null;
        }

        if (!ReferenceEquals(currentSelection, target))
        {
            selectItem(target);
        }

        return target;
    }

    [RelayCommand]
    private void CopyActivityEvent(BlackboxAuditEntry? entry = null)
    {
        if (ResolveCopyTarget(entry, SelectedActivity, value => SelectedActivity = value) is not { } target)
        {
            return;
        }

        CopyToClipboard(RedactAndClamp(string.Join(
            Environment.NewLine,
            $"Time: {target.DateTimeText}",
            $"Agent: {target.Agent}",
            $"Event: {target.EventLabel} ({target.Event})",
            $"Details: {target.ActionSummary}",
            $"Session: {target.SessionFull}",
            $"Severity: {target.Severity}",
            $"Decision: {target.Decision}",
            $"Security: {target.SecurityOutcomeDetail}"), 20_000));
    }

    [RelayCommand]
    private void CopyActivityDetails(BlackboxAuditEntry? entry = null)
    {
        if (ResolveCopyTarget(entry, SelectedActivity, value => SelectedActivity = value) is null)
        {
            return;
        }

        var lines = SelectedActivityDetails
            .Select(row => $"{row.Label}: {row.Value}")
            .ToList();
        if (!string.IsNullOrWhiteSpace(SelectedActivityRawText))
        {
            lines.Add(string.Empty);
            lines.Add("Raw event:");
            lines.Add(SelectedActivityRawText);
        }

        CopyToClipboard(string.Join(Environment.NewLine, lines));
    }

    [RelayCommand]
    private void CopyActivityJson(BlackboxAuditEntry? entry = null)
    {
        if (ResolveCopyTarget(entry, SelectedActivity, value => SelectedActivity = value) is not { } target)
        {
            return;
        }

        var json = string.IsNullOrWhiteSpace(SelectedActivityRawText)
            ? RedactAndClamp(JsonSerializer.Serialize(target, IndentedJsonOptions), 20_000)
            : SelectedActivityRawText;
        CopyToClipboard(json, "Copied JSON to clipboard.");
    }

    public bool CanAllowSelectedActivityToolInNeural =>
        SelectedActivity is { } entry &&
        IsNeuralPreExecEvent(entry) &&
        !string.IsNullOrWhiteSpace(entry.Tool) &&
        !NeuralGuardSettingsStore.IsMdmForceOnActive();

    public string AllowSelectedActivityToolLabel => "Allow tool in Neural";

    [RelayCommand]
    private void AllowSelectedActivityToolInNeural(BlackboxAuditEntry? entry = null)
    {
        if (ResolveCopyTarget(entry, SelectedActivity, value => SelectedActivity = value) is not { } target)
        {
            return;
        }

        if (NeuralGuardSettingsStore.IsMdmForceOnActive())
        {
            ActivityStatusText = "Managed by Enterprise MDM policy — Neural tool allowlist cannot be modified.";
            OnPropertyChanged(nameof(CanAllowSelectedActivityToolInNeural));
            return;
        }

        var tool = target.Tool?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(tool) || !IsNeuralPreExecEvent(target))
        {
            return;
        }

        var current = NeuralGuardStore.Load();
        var existing = current.AllowlistedTools is { Count: > 0 }
            ? new List<string>(current.AllowlistedTools)
            : new List<string>();
        var alreadyPresent = existing.Any(item => string.Equals(item?.Trim(), tool, StringComparison.OrdinalIgnoreCase));
        if (!alreadyPresent)
        {
            existing.Add(tool);
            var updated = current with { AllowlistedTools = existing };
            if (!NeuralGuardStore.Save(updated))
            {
                ActivityStatusText = $"Could not save Neural allowlist for '{tool}'.";
                return;
            }
        }

        ActivityStatusText = $"Allowlisted '{tool}' in Neural Pre-Execution Guard.";
        OnPropertyChanged(nameof(CanAllowSelectedActivityToolInNeural));
        OnPropertyChanged(nameof(AllowSelectedActivityToolLabel));
    }

    private static bool IsNeuralPreExecEvent(BlackboxAuditEntry entry)
    {
        if (!entry.IsBlocked && !entry.IsFlagged)
        {
            return false;
        }

        return ContainsNeuralPreExecMarker(entry.Identifier) ||
               ContainsNeuralPreExecMarker(entry.Action) ||
               ContainsNeuralPreExecMarker(entry.Details) ||
               ContainsNeuralPreExecMarker(entry.Detail?.FindingIdentifier) ||
               ContainsNeuralPreExecMarker(entry.Detail?.FindingEvidence);
    }

    private static bool ContainsNeuralPreExecMarker(string? text) =>
        !string.IsNullOrWhiteSpace(text) &&
        (text.Contains("neural-preexec", StringComparison.OrdinalIgnoreCase) ||
         text.Contains("LT-NEURAL-PREEXEC", StringComparison.OrdinalIgnoreCase));

    [RelayCommand]
    private void CopyFinding(BlackboxFinding? finding = null)
    {
        if (ResolveCopyTarget(finding, SelectedFinding, value => SelectedFinding = value) is not { } target)
        {
            return;
        }

        CopyToClipboard(string.Join(
            Environment.NewLine,
            $"Date & time: {target.DateTimeText}",
            $"Agent: {target.Agent}",
            $"Category: {target.Category}",
            $"Severity: {target.Severity}",
            $"Identifier: {target.Identifier}",
            $"Title: {target.Title}",
            $"Decision: {target.Decision}",
            $"Session: {target.Session}",
            $"Security: {target.SecurityOutcome}"));
    }

    [RelayCommand]
    private void CopyHookEvidence(AgentEvidenceEvent? evidence = null)
    {
        if (ResolveCopyTarget(evidence, SelectedHookEvidence, value => SelectedHookEvidence = value) is not { } target)
        {
            return;
        }

        CopyToClipboard(string.Join(
            Environment.NewLine,
            $"Date & time: {target.DateTimeText} ({target.Timestamp:O})",
            $"Framework: {target.Framework}",
            $"Event: {target.EventType}",
            $"Tool: {target.Tool}",
            $"Decision: {target.Decision}",
            $"Guard status: {target.GuardStatus}",
            $"Duration: {target.DurationMs} ms",
            $"Error: {target.ErrorCode}",
            $"Session: {target.Session}",
            $"Call: {target.Call}"));
    }

    [RelayCommand]
    private void CopySessionDetails(AgentSessionRow? session)
    {
        if (session is null)
        {
            return;
        }

        CopyToClipboard(string.Join(
            Environment.NewLine,
            $"Provider: {session.Provider}",
            $"Session: {session.Title}",
            $"Workspace: {session.Workspace}",
            $"Last seen: {session.LastSeen}",
            $"Live: {(session.Live ? "yes" : "no")}"));
    }

    [RelayCommand]
    private void CopyText(string? value) => CopyToClipboard(value ?? string.Empty);

    private void CopyToClipboard(string text, string? successStatus = null) =>
        _ = CopyToClipboardAsync(text, successStatus);

    private async Task CopyToClipboardAsync(string text, string? successStatus = null)
    {
        if (string.IsNullOrEmpty(text))
        {
            return;
        }

        try
        {
            await _ui.CopyTextAsync(text, CancellationToken.None).ConfigureAwait(true);
            if (!string.IsNullOrWhiteSpace(successStatus))
            {
                ActivityStatusText = successStatus;
            }
        }
        catch (Exception exception) when (exception is
                     InvalidOperationException or NotSupportedException or System.Runtime.InteropServices.ExternalException)
        {
            ActivityStatusText = "Clipboard is temporarily unavailable.";
        }
    }

    [RelayCommand]
    private void SetActivityFilter(string? filter)
    {
        SelectedActivityFilter = filter ?? "All Activity";
        ApplyFilters();
    }

    [RelayCommand]
    private void SetAgentFilter(string? filter)
    {
        SelectedAgentFilter = filter ?? "All agents";
        ApplyFilters();
    }

    [RelayCommand]
    private void SetSeverityFilter(string? filter)
    {
        SelectedSeverityFilter = filter ?? "All severities";
        ApplyFilters();
    }

    partial void OnSelectedActivityFilterChanged(string value) => ApplyFilters();

    partial void OnSelectedAgentFilterChanged(string value) => ApplyFilters();

    partial void OnSelectedSeverityFilterChanged(string value) => ApplyFilters();

    internal void ApplyActivity(BlackboxAuditPage page)
    {
        _blockAlerts.MarkInitialized();
        _allActivity.Clear();
        _allActivity.AddRange(NormalizeActivity(page.Entries, ReadFrameworkMap()));
        _activityTotal = Math.Max(page.Total, _allActivity.Count);
        UpdateActivitySummary();
        ApplyFilters();
        if (SelectedHookEvidence is not null)
        {
            UpdateSelectedHookEvidenceDetails(SelectedHookEvidence);
        }
    }

    internal void MergeActivity(BlackboxAuditPage page)
    {
        _activityTotal = Math.Max(page.Total, _allActivity.Count);
        var incoming = NormalizeActivity(page.Entries, ReadFrameworkMap());
        var seen = _allActivity
            .Select(ActivityIdentity)
            .ToHashSet(StringComparer.Ordinal);
        var added = incoming
            .Where(entry => seen.Add(ActivityIdentity(entry)))
            .ToList();

        if (added.Count > 0)
        {
            NotifyBlockedActivity(added);
            _allActivity.AddRange(added);
            _allActivity.Sort((left, right) =>
                (right.Timestamp ?? DateTimeOffset.MinValue)
                .CompareTo(left.Timestamp ?? DateTimeOffset.MinValue));
            if (_allActivity.Count > ActivityMax)
            {
                _allActivity.RemoveRange(ActivityMax, _allActivity.Count - ActivityMax);
            }
        }

        UpdateActivitySummary();
        if (added.Count > 0)
        {
            ApplyFilters();
        }
    }

    private static List<BlackboxAuditEntry> NormalizeActivity(
        IEnumerable<BlackboxAuditEntry> entries,
        Dictionary<string, string> frameworkBySession)
    {
        var source = entries.ToList();
        var toolActions = source
            .Where(entry => entry.Event == "pre_tool_call" &&
                            entry.Detail?.ToolCallId is { Length: > 0 } &&
                            entry.Action.Length > 0)
            .GroupBy(entry => entry.Detail!.ToolCallId, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.First().Action, StringComparer.Ordinal);

        var normalized = new List<BlackboxAuditEntry>(source.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var original in source)
        {
            var entry = original;
            if (entry.Event == "post_tool_call" &&
                entry.Detail?.ToolCallId is { Length: > 0 } toolCallId &&
                toolActions.TryGetValue(toolCallId, out var toolAction))
            {
                entry = entry with { Action = toolAction };
            }

            if (string.Equals(entry.Agent, "hermes", StringComparison.OrdinalIgnoreCase) &&
                frameworkBySession.TryGetValue(entry.SessionFull, out var framework) &&
                !string.Equals(framework, "hermes", StringComparison.OrdinalIgnoreCase))
            {
                entry = entry with { Agent = framework };
            }

            var key = ActivityIdentity(entry);
            if (seen.Add(key))
            {
                normalized.Add(entry);
            }
        }

        return normalized;
    }

    private Dictionary<string, string> ReadFrameworkMap()
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var item in _agentEvidence.ReadRecent(4000).OrderBy(item => item.Timestamp))
        {
            if (!string.IsNullOrWhiteSpace(item.Session) && !string.IsNullOrWhiteSpace(item.Framework))
            {
                map[item.Session] = item.Framework;
            }
        }

        return map;
    }

    private void UpdateActivitySummary()
    {
        // Distinct session ids, not session-category rows: many hosts emit no session_start,
        // so counting those rows showed 0 while hundreds of sessions were recorded.
        var sessions = AgentActivityMetrics.CountSessions(_allActivity);
        if (sessions == 0)
        {
            sessions = _allActivity.Count(entry => entry.Category == "sessions");
        }
        var apiCalls = _allActivity.Count(entry => entry.Category == "api");
        var toolCalls = _allActivity.Count(entry => entry.Category == "tools");
        var installs = _allActivity.Count(entry => entry.Category == "installs");
        var files = _allActivity.Count(entry => entry.Category == "file");
        var threats = _allActivity.Count(entry => entry.IsThreat);

        SessionCount = sessions;
        ApiCallCount = apiCalls;
        ToolCallCount = toolCalls;
        InstallCount = installs;
        FileAccessCount = files;
        ThreatCount = threats;
        BlockSummary = AgentBlockSummaryBuilder.Build(_agentEvidence.ReadRecent(4000));

        ActivityBreakdownText =
            $"{sessions} sessions · {apiCalls} API calls · {toolCalls} tool calls · " +
            $"{installs} installs · {files} file accesses · {threats} threats";
        CanLoadMoreActivity = _allActivity.Count < _activityTotal && _allActivity.Count < ActivityMax;
        ActivityStatusText = _allActivity.Count == 0
            ? "No recorded agent activity yet."
            : _allActivity.Count >= _activityTotal
                ? $"Showing all {_allActivity.Count} recorded event(s)."
                : $"Showing {_allActivity.Count} of {_activityTotal} recorded event(s).";

        UpdateActivityFreshness();
    }

    private void UpdateActivityFreshness()
    {
        var newest = _allActivity.Count == 0
            ? (DateTimeOffset?)null
            : _allActivity.Max(entry => entry.Timestamp);
        if (_latestEvidenceUtc is { } evidenceUtc && (newest is null || evidenceUtc > newest))
        {
            newest = evidenceUtc;
        }

        if (_latestSessionUtc is { } sessionUtc && (newest is null || sessionUtc > newest))
        {
            newest = sessionUtc;
        }

        var now = DateTimeOffset.UtcNow;
        HasStaleAgentActivity = ActivityFreshness.IsStale(newest, now, _hasLiveSession);
        ActivityFreshnessText = ActivityFreshness.Describe(newest, now, _hasLiveSession);
    }

    /// <summary>
    /// Alerts once per policy window when new guard blocks arrive, instead of one toast per blocked
    /// tool call. History loaded at startup stays quiet (ApplyActivity marks the baseline).
    /// </summary>
    private void NotifyBlockedActivity(IReadOnlyList<BlackboxAuditEntry> added)
    {
        var blocked = added.Where(entry => entry.IsBlocked).ToList();
        if (blocked.Count == 0)
        {
            return;
        }

        var sample = string.IsNullOrWhiteSpace(blocked[0].Agent)
            ? blocked[0].ActionSummary
            : $"{blocked[0].Agent} {blocked[0].ActionSummary}";
        var alert = _blockAlerts.Observe(blocked.Count, DateTimeOffset.UtcNow, sample);
        if (alert is not null)
        {
            LockTierAlertService.Show(
                "Agent action blocked",
                alert.Message,
                page: typeof(AgentDashboardPageViewModel));
        }
    }

    internal void ApplyFindings(BlackboxFindingPage page)
    {
        var selected = SelectedFinding;
        _allFindings.Clear();
        _allFindings.AddRange(page.Findings.OrderByDescending(finding => finding.Timestamp));

        // The audit refreshes every 15 seconds. Sync in place instead of calling Clear(), so row
        // containers stay attached across refreshes while preserving the active selection.
        if (!Findings.SequenceEqual(_allFindings))
        {
            var selectedKey = selected is null ? null : FindingIdentity(selected);
            _preservingFindingSelection = true;
            CollectionSync.SyncInPlace(Findings, _allFindings);

            _preservingFindingSelection = false;
            SelectedFinding = selectedKey is null
                ? null
                : Findings.FirstOrDefault(finding => FindingIdentity(finding) == selectedKey);
            HasSelectedFinding = SelectedFinding is not null;
        }

        var blocked = _allFindings.Count(finding => finding.IsBlocked);
        var flagged = _allFindings.Count(finding => finding.IsFlagged);
        var fileAccess = _allFindings.Count(finding =>
            string.Equals(finding.Category, "fileaccess", StringComparison.OrdinalIgnoreCase));
        var unresolved = _allFindings.Count(finding => !finding.IsBlocked);

        FindingCount = _allFindings.Count;
        BlockedFindingCount = blocked;
        FlaggedFindingCount = flagged;

        ProtectedPathViolationsText = $"{fileAccess} protected-path finding(s)";
        UnresolvedText = $"{unresolved} unresolved or unverified finding(s)";
        SummaryText = $"{_allFindings.Count} finding(s): {blocked} blocked, {flagged} flagged.";

        var lastBlocked = _allFindings
            .Where(finding => finding.IsBlocked)
            .OrderByDescending(finding => finding.Timestamp)
            .FirstOrDefault();
        LastBlockedText = lastBlocked is null
            ? "No blocked action observed."
            : $"{lastBlocked.DateTimeText} · {lastBlocked.Agent} · {lastBlocked.Tool} · {lastBlocked.Identifier}";
        if (SelectedHookEvidence is not null)
        {
            UpdateSelectedHookEvidenceDetails(SelectedHookEvidence);
        }
    }

    private static string FindingIdentity(BlackboxFinding finding) =>
        $"{finding.Timestamp?.UtcTicks}|{finding.Identifier}|{finding.Agent}|{finding.Title}";

    public string SelectedFindingExplanationText => SelectedFinding is null
        ? "Select any finding on the left to inspect what happened and why LockTier acted."
        : BuildFindingExplanation(SelectedFinding);

    public string SelectedFindingEventDetailText => SelectedFinding is null
        ? string.Empty
        : $"{SelectedFinding.Title} · Agent: {SelectedFinding.Agent} · Tool: {SelectedFinding.Tool} · Source: {SelectedFinding.Source}";

    public string SelectedActivityVerdictBadge => SelectedActivity is null
        ? string.Empty
        : SelectedActivity.IsBlocked
            ? "BLOCKED"
            : SelectedActivity.IsFlagged
                ? "FLAGGED"
                : "ALLOWED";

    public bool IsSelectedActivityBlocked => SelectedActivity?.IsBlocked ?? false;

    public bool IsSelectedActivityFlagged => SelectedActivity?.IsFlagged ?? false;

    public bool IsSelectedActivityPassed => SelectedActivity is not null && !SelectedActivity.IsBlocked && !SelectedActivity.IsFlagged;

    public string SelectedActivityExplanationText => SelectedActivity is null
        ? "Select any recorded agent action on the left to see what happened in plain language."
        : BuildActivityExplanation(SelectedActivity);

    public string SelectedActivityEventDetailText => SelectedActivity is null
        ? string.Empty
        : string.IsNullOrWhiteSpace(SelectedActivity.Details)
            ? SelectedActivity.ActionSummary
            : SelectedActivity.Details;

    public string SelectedHookEvidenceExplanationText => SelectedHookEvidence is null
        ? "Select any hook evidence row on the left to see how LockTier evaluated the tool call."
        : IsSelectedHookEvidenceBlocked
            ? "LockTier's local agent hook blocked this tool call before execution because it matched a secret-leak, tamper, or dangerous command rule."
            : IsSelectedHookEvidenceAllowed
                ? "LockTier's local agent hook inspected this call and allowed it to proceed normally."
                : "LockTier's local agent hook audited and flagged this call for review without interrupting the agent.";

    private static string BuildFindingExplanation(BlackboxFinding finding)
    {
        if (finding.IsBlocked)
        {
            return $"LockTier explicitly blocked this {finding.Category} action from {finding.Agent} before it could execute or exfiltrate sensitive data. No further action is required unless you want to inspect the rule.";
        }

        if (finding.IsFlagged)
        {
            return $"LockTier flagged a {finding.Category} signal from {finding.Agent} (severity: {finding.Severity}) for visibility without stopping the agent. Review the identifier and tool call below.";
        }

        return $"LockTier observed this {finding.Category} event from {finding.Agent} and logged it for audit traceability.";
    }

    private static string BuildActivityExplanation(BlackboxAuditEntry entry)
    {
        if (entry.IsBlocked)
        {
            return $"LockTier blocked this {entry.Agent} action ({entry.Tool}) because it triggered a security policy or secret-protection rule.";
        }

        if (entry.IsFlagged)
        {
            return $"LockTier flagged this {entry.Agent} action ({entry.Tool}) as suspicious or policy-notable, but allowed it to complete in audit mode.";
        }

        return $"LockTier inspected this {entry.Agent} action ({entry.Tool}) and allowed it cleanly.";
    }

    partial void OnSelectedFindingChanged(BlackboxFinding? value)
    {
        if (value is null && _preservingFindingSelection)
        {
            return;
        }

        HasSelectedFinding = value is not null;
        OnPropertyChanged(nameof(SelectedFindingExplanationText));
        OnPropertyChanged(nameof(SelectedFindingEventDetailText));
    }

    partial void OnSelectedActivityChanged(BlackboxAuditEntry? value)
    {
        if (value is null && _preservingActivitySelection)
        {
            return;
        }

        var identity = value is null ? null : ActivityIdentity(value);
        if (value is not null && HasSelectedActivity && identity == _selectedActivityIdentity)
        {
            return;
        }

        _selectedActivityIdentity = identity;
        UpdateSelectedActivityDetails();
    }

    private void ApplyFilters()
    {
        var severityFilter = SelectedSeverityFilter == "All severities"
            ? null
            : SelectedSeverityFilter.ToLowerInvariant();
        var filtered = new List<BlackboxAuditEntry>();
        foreach (var entry in _allActivity)
        {
            if (!MatchesActivityFilter(entry, SelectedActivityFilter))
            {
                continue;
            }

            if (!MatchesAgentFilter(entry.Agent, SelectedAgentFilter))
            {
                continue;
            }

            if (severityFilter is not null &&
                !string.Equals(entry.Severity, severityFilter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            filtered.Add(entry);
        }

        if (Activity.SequenceEqual(filtered))
        {
            return;
        }

        var selectedKey = SelectedActivity is null ? null : ActivityIdentity(SelectedActivity);
        _preservingActivitySelection = true;
        CollectionSync.SyncInPlace(Activity, filtered);

        _preservingActivitySelection = false;
        SelectedActivity = selectedKey is null
            ? null
            : Activity.FirstOrDefault(entry => ActivityIdentity(entry) == selectedKey);
        if (SelectedActivity is null && (HasSelectedActivity || SelectedActivityDetails.Count > 0))
        {
            UpdateSelectedActivityDetails();
        }
    }

    private void UpdateSelectedActivityDetails()
    {
        SelectedActivityDetails.Clear();
        if (SelectedActivity is not { } entry)
        {
            HasSelectedActivity = false;
            SelectedActivityTitle = "Select an activity row to see details.";
            SelectedActivityRawText = string.Empty;
            OnPropertyChanged(nameof(CanAllowSelectedActivityToolInNeural));
            return;
        }

        HasSelectedActivity = true;
        SelectedActivityTitle = $"{entry.EventLabel} · {entry.Agent}";
        AddActivityDetail("Agent", entry.Agent);
        AddActivityDetail("Event", $"{entry.EventLabel} ({entry.Event})");
        AddActivityDetail("Time", entry.DateTimeText);
        AddActivityDetail("Workspace", entry.Detail?.Workspace);
        AddActivityDetail("Session", entry.SessionFull);
        AddActivityDetail("Task", entry.Detail?.TaskId);
        AddActivityDetail("Tool", entry.Tool);
        AddActivityDetail("Command", entry.Detail?.Command);
        AddActivityDetail("Path", entry.Detail?.Path);
        AddActivityDetail("Mode", entry.Detail?.Mode);
        AddActivityDetail("URL", entry.Detail?.Url);
        AddActivityDetail("Query", entry.Detail?.Query);
        AddActivityDetail("Provider", entry.Detail?.Provider);
        AddActivityDetail("Model", entry.Detail?.Model);
        AddActivityDetail("Package", entry.Detail?.PackageText);
        AddActivityDetail("Result", entry.Detail?.ResultStatus);
        AddActivityDetail("Output", entry.Detail?.ResultText);
        if (entry.Detail?.DurationMs is > 0)
        {
            AddActivityDetail("Duration", FormatDuration(entry.Detail.DurationMs.Value));
        }

        AddActivityDetail("Security", entry.SecurityOutcomeDetail);
        AddActivityDetail("Decision", entry.Decision);
        AddActivityDetail("Severity", entry.Severity);
        AddActivityDetail("Identifier", entry.Identifier);
        AddDiagnosticTagsFromRawJson(entry.RawJson);
        AddActivityDetail("Finding", entry.Detail?.FindingTitle);
        AddActivityDetail("Category", entry.Detail?.FindingCategory);
        AddActivityDetail("Evidence", entry.Detail?.FindingEvidence);
        AddActivityDetail("Summary", entry.Details);
        SelectedActivityRawText = RedactAndClamp(entry.RawJson, 20_000);
        OnPropertyChanged(nameof(SelectedActivityVerdictBadge));
        OnPropertyChanged(nameof(IsSelectedActivityBlocked));
        OnPropertyChanged(nameof(IsSelectedActivityFlagged));
        OnPropertyChanged(nameof(IsSelectedActivityPassed));
        OnPropertyChanged(nameof(SelectedActivityExplanationText));
        OnPropertyChanged(nameof(SelectedActivityEventDetailText));
        OnPropertyChanged(nameof(CanAllowSelectedActivityToolInNeural));
        OnPropertyChanged(nameof(AllowSelectedActivityToolLabel));
    }

    private void AddActivityDetail(string label, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        SelectedActivityDetails.Add(new ActivityDetailRow(label, RedactAndClamp(value, 8_000)));
    }

    partial void OnSelectedHookEvidenceChanged(AgentEvidenceEvent? value)
    {
        if (value is null && _preservingHookEvidenceSelection)
        {
            return;
        }

        UpdateSelectedHookEvidenceDetails(value);
        OnPropertyChanged(nameof(SelectedHookEvidenceExplanationText));
    }

    private void UpdateSelectedHookEvidenceDetails(AgentEvidenceEvent? evidence)
    {
        SelectedHookEvidenceDetails.Clear();
        if (evidence is null)
        {
            HasSelectedHookEvidence = false;
            IsSelectedHookEvidenceBlocked = false;
            IsSelectedHookEvidenceAllowed = false;
            SelectedHookEvidenceTitle = "Select a hook evidence row to see what was evaluated or blocked.";
            return;
        }

        HasSelectedHookEvidence = true;
        var isFailedClosed = string.Equals(evidence.EffectiveChannel, "FAILED_CLOSED", StringComparison.OrdinalIgnoreCase);
        var isBlocked = isFailedClosed ||
                        string.Equals(evidence.EventType, "GUARD_BLOCKED", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(evidence.Decision, "block", StringComparison.OrdinalIgnoreCase);
        IsSelectedHookEvidenceBlocked = isBlocked;
        IsSelectedHookEvidenceAllowed = !isBlocked &&
                                        string.Equals(evidence.EventType, "GUARD_ALLOWED", StringComparison.OrdinalIgnoreCase);

        var actionLabel = isFailedClosed
            ? "FAILED CLOSED (DENIED)"
            : isBlocked
                ? "BLOCKED"
                : IsSelectedHookEvidenceAllowed
                    ? "ALLOWED"
                    : evidence.EventType;
        SelectedHookEvidenceTitle = string.IsNullOrWhiteSpace(evidence.Tool)
            ? $"{evidence.Framework} · {actionLabel}"
            : $"{evidence.Framework} · {actionLabel} · {evidence.Tool}";

        var evaluationLabel = isFailedClosed
            ? "Fail-closed strict refusal (guard offline or error)"
            : evidence.IsFailure
                ? "Fail-open (guard offline or error)"
                : isBlocked && !string.IsNullOrWhiteSpace(evidence.ErrorCode)
                    ? $"Built-in local fallback guard ({evidence.ErrorCode})"
                    : isBlocked
                        ? "Blackbox guard policy block"
                        : "Evaluated by guard";

        AddHookEvidenceDetail("Date & time", evidence.DateTimeText);
        AddHookEvidenceDetail("Framework", evidence.Framework);
        AddHookEvidenceDetail("Event", evidence.EventType);
        AddHookEvidenceDetail("Evaluation", evaluationLabel);
        AddHookEvidenceDetail("Decision", evidence.Decision);
        AddHookEvidenceDetail("Guard status", evidence.GuardStatus);
        AddHookEvidenceDetail("Tool", evidence.Tool);
        AddHookEvidenceDetail("Channel", evidence.EffectiveChannel);
        if (evidence.DurationMs > 0)
        {
            AddHookEvidenceDetail("Duration", FormatDuration(evidence.DurationMs));
        }

        AddHookEvidenceDetail("Session", evidence.Session);
        AddHookEvidenceDetail("Call ID", evidence.Call);
        AddHookEvidenceDetail("Error", evidence.ErrorCode);
        AddHookEvidenceDetail("Wrapper", evidence.WrapperKind);
        AddHookEvidenceDetail("Check stage", evidence.CheckStage);
        if (evidence.TriggerFlags.Count > 0)
        {
            AddHookEvidenceDetail("Trigger flags", string.Join(", ", evidence.TriggerFlags));
        }

        var finding = FindCorrelatedFinding(evidence, isBlocked);
        var activity = FindCorrelatedActivity(evidence, isBlocked);
        if (finding is not null)
        {
            AddHookEvidenceDetail("Blocked / finding", finding.Title);
            AddHookEvidenceDetail("Category", finding.Category, redact: false);
            AddHookEvidenceDetail("Severity", finding.Severity, redact: false);
            AddHookEvidenceDetail("Identifier", finding.Identifier, redact: false);
            AddHookEvidenceDetail("Outcome", finding.SecurityOutcome, redact: false);
        }

        if (activity is not null)
        {
            AddHookEvidenceDetail("Action", activity.ActionSummary);
            AddHookEvidenceDetail("Command", activity.Detail?.Command);
            AddHookEvidenceDetail("Path", activity.Detail?.Path);
            AddHookEvidenceDetail("URL", activity.Detail?.Url);
            if (finding is null)
            {
                AddHookEvidenceDetail("Activity finding", activity.Detail?.FindingTitle);
                AddHookEvidenceDetail("Outcome", activity.SecurityOutcome);
            }
        }

        if (finding is null && activity is null)
        {
            AddHookEvidenceDetail(
                "Blocked / action",
                "No correlated Blackbox finding or action detail is loaded for this event (hook evidence stores non-sensitive metadata only).");
        }
    }

    private void AddHookEvidenceDetail(string label, string? value, bool redact = true)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        var formatted = redact
            ? RedactAndClamp(value, 8_000)
            : value.Length <= 8_000
                ? value
                : value[..8_000] + "\n… (truncated)";
        SelectedHookEvidenceDetails.Add(new ActivityDetailRow(label, formatted));
    }

    private BlackboxFinding? FindCorrelatedFinding(AgentEvidenceEvent evidence, bool preferBlocked)
    {
        if (evidence.Timestamp == DateTimeOffset.MinValue || _allFindings.Count == 0)
        {
            return null;
        }

        var hasSession = !string.IsNullOrWhiteSpace(evidence.Session);
        var hasTool = !string.IsNullOrWhiteSpace(evidence.Tool);

        if (hasSession)
        {
            var bySession = _allFindings
                .Where(finding => finding.Timestamp.HasValue &&
                                  string.Equals(finding.Session, evidence.Session, StringComparison.OrdinalIgnoreCase) &&
                                  (!hasTool || string.Equals(finding.Tool, evidence.Tool, StringComparison.OrdinalIgnoreCase)) &&
                                  Math.Abs((finding.Timestamp!.Value - evidence.Timestamp).TotalSeconds) <= 15)
                .OrderByDescending(finding => preferBlocked && finding.IsBlocked)
                .ThenBy(finding => Math.Abs((finding.Timestamp!.Value - evidence.Timestamp).TotalSeconds))
                .FirstOrDefault();
            if (bySession is not null)
            {
                return bySession;
            }
        }

        return _allFindings
            .Where(finding => finding.Timestamp.HasValue &&
                              MatchesFrameworkAgent(finding.Agent, evidence.Framework) &&
                              (!hasTool || string.Equals(finding.Tool, evidence.Tool, StringComparison.OrdinalIgnoreCase)) &&
                              Math.Abs((finding.Timestamp!.Value - evidence.Timestamp).TotalSeconds) <= 5)
            .OrderByDescending(finding => preferBlocked && finding.IsBlocked)
            .ThenBy(finding => Math.Abs((finding.Timestamp!.Value - evidence.Timestamp).TotalSeconds))
            .FirstOrDefault();
    }

    private BlackboxAuditEntry? FindCorrelatedActivity(AgentEvidenceEvent evidence, bool preferBlocked)
    {
        if (_allActivity.Count == 0)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(evidence.Call))
        {
            var byCall = _allActivity.FirstOrDefault(entry =>
                string.Equals(entry.Detail?.ToolCallId, evidence.Call, StringComparison.OrdinalIgnoreCase));
            if (byCall is not null)
            {
                return byCall;
            }
        }

        if (evidence.Timestamp == DateTimeOffset.MinValue)
        {
            return null;
        }

        var hasTool = !string.IsNullOrWhiteSpace(evidence.Tool);
        if (!string.IsNullOrWhiteSpace(evidence.Session))
        {
            var bySession = _allActivity
                .Where(entry => entry.Timestamp.HasValue &&
                                string.Equals(entry.SessionFull, evidence.Session, StringComparison.OrdinalIgnoreCase) &&
                                (!hasTool || string.Equals(entry.Tool, evidence.Tool, StringComparison.OrdinalIgnoreCase)) &&
                                Math.Abs((entry.Timestamp!.Value - evidence.Timestamp).TotalSeconds) <= 15)
                .OrderByDescending(entry => preferBlocked && entry.IsBlocked)
                .ThenBy(entry => Math.Abs((entry.Timestamp!.Value - evidence.Timestamp).TotalSeconds))
                .FirstOrDefault();
            if (bySession is not null)
            {
                return bySession;
            }
        }

        return _allActivity
            .Where(entry => entry.Timestamp.HasValue &&
                            MatchesFrameworkAgent(entry.Agent, evidence.Framework) &&
                            (!hasTool || string.Equals(entry.Tool, evidence.Tool, StringComparison.OrdinalIgnoreCase)) &&
                            Math.Abs((entry.Timestamp!.Value - evidence.Timestamp).TotalSeconds) <= 5)
            .OrderByDescending(entry => preferBlocked && entry.IsBlocked)
            .ThenBy(entry => Math.Abs((entry.Timestamp!.Value - evidence.Timestamp).TotalSeconds))
            .FirstOrDefault();
    }

    private static bool MatchesFrameworkAgent(string? agent, string framework)
    {
        if (string.Equals(agent, framework, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return string.Equals(framework, "opencode", StringComparison.OrdinalIgnoreCase) &&
               string.Equals(agent, "openchamber", StringComparison.OrdinalIgnoreCase);
    }

    private static bool MatchesActivityFilter(BlackboxAuditEntry entry, string filter) =>
        filter switch
        {
            "Sessions" => entry.Category == "sessions",
            "API calls" => entry.Category == "api",
            "Tool calls" => entry.Category == "tools",
            "Installs" => entry.Category == "installs",
            "File access" => entry.Category == "file",
            "Threats" => entry.IsThreat,
            _ => true,
        };

    private static bool MatchesAgentFilter(string? agent, string filter) =>
        filter == "All agents" ||
        string.Equals(agent, filter, StringComparison.OrdinalIgnoreCase) ||
        (string.Equals(filter, "OpenCode", StringComparison.OrdinalIgnoreCase) &&
         string.Equals(agent, "openchamber", StringComparison.OrdinalIgnoreCase));

    private static string ActivityIdentity(BlackboxAuditEntry entry) =>
        entry.RawJson.Length > 0
            ? entry.RawJson
            : string.Join(
                '|',
                entry.Timestamp?.ToUnixTimeMilliseconds(),
                entry.Event,
                entry.Agent,
                entry.Session,
                entry.Tool,
                entry.Identifier,
                entry.Action);

    private void AddDiagnosticTagsFromRawJson(string? rawJson)
    {
        if (string.IsNullOrWhiteSpace(rawJson))
        {
            return;
        }

        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            var root = doc.RootElement;
            if (root.TryGetProperty("wrapperKind", out var wrapper) &&
                wrapper.ValueKind == JsonValueKind.String)
            {
                AddActivityDetail("Wrapper", wrapper.GetString());
            }

            if (root.TryGetProperty("checkStage", out var stage) &&
                stage.ValueKind == JsonValueKind.String)
            {
                AddActivityDetail("Check stage", stage.GetString());
            }

            if (root.TryGetProperty("triggerFlags", out var flags) &&
                flags.ValueKind == JsonValueKind.Array)
            {
                var items = new List<string>();
                foreach (var flag in flags.EnumerateArray())
                {
                    if (flag.ValueKind == JsonValueKind.String)
                    {
                        var text = flag.GetString()?.Trim();
                        if (!string.IsNullOrEmpty(text))
                        {
                            items.Add(text);
                        }
                    }
                }

                if (items.Count > 0)
                {
                    AddActivityDetail("Trigger flags", string.Join(", ", items));
                }
            }
        }
        catch (JsonException)
        {
        }
    }

    internal static string RedactAndClamp(string value, int limit)
    {
        var redacted = SecretPattern.Replace(value, "$1=[redacted]");
        redacted = BearerPattern.Replace(redacted, "Bearer [redacted]");
        redacted = LongHexPattern.Replace(redacted, "[redacted-hex]");
        redacted = WindowsJsonEscapedUserPathPattern.Replace(redacted, @"$1\\Users\\<USER>");
        redacted = WindowsUserPathPattern.Replace(redacted, @"$1\Users\<USER>");
        redacted = MacUserPathPattern.Replace(redacted, "/Users/<USER>");
        redacted = LinuxHomePathPattern.Replace(redacted, "/home/<USER>");
        return redacted.Length <= limit ? redacted : redacted[..limit] + "\n… (truncated)";
    }

    private static string FormatDuration(long milliseconds) => milliseconds switch
    {
        < 1000 => $"{milliseconds} ms",
        < 60_000 => $"{milliseconds / 1000.0:0.0} s",
        _ => $"{milliseconds / 60_000.0:0.0} min",
    };

    private static string? ReadString(JsonObject? element, string propertyName) =>
        element?[propertyName] is JsonValue value && value.TryGetValue<string>(out var text)
            ? text
            : null;

    private static bool ReadBool(JsonObject? element, string propertyName, bool fallback) =>
        element?[propertyName] is JsonValue value && value.TryGetValue<bool>(out var result)
            ? result
            : fallback;

    private static int ReadInt(JsonObject? element, string propertyName) =>
        element?[propertyName] is JsonValue value && value.TryGetValue<int>(out var result)
            ? result
            : 0;
}
