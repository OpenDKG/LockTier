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
using Avalonia.Data.Converters;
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

        var lines = new List<string>
        {
            $"Time: {target.DateTimeText}",
            $"Agent: {target.Agent}",
            $"Event: {target.EventLabel} ({target.Event})",
            $"Tool: {target.Tool}",
            $"Details: {target.ActionSummary}",
            $"Session: {target.SessionFull}",
            $"Severity: {target.Severity}",
            $"Decision: {target.Decision}",
            $"Security: {target.SecurityOutcomeDetail}",
        };
        if (!string.IsNullOrWhiteSpace(target.Detail?.Command))
        {
            lines.Add($"Command: {target.Detail.Command}");
        }

        AppendDiagnosticTagsFromRawJson(target.RawJson, (label, val) => lines.Add($"{label}: {val}"));
        CopyToClipboard(RedactAndClamp(string.Join(Environment.NewLine, lines), 20_000));
    }

    [RelayCommand]
    private void CopyActivityDetails(BlackboxAuditEntry? entry = null)
    {
        if (ResolveCopyTarget(entry, SelectedActivity, value => SelectedActivity = value) is not { } target)
        {
            return;
        }

        var lines = SelectedActivityDetails
            .Select(row => $"{row.Label}: {row.Value}")
            .ToList();
        var rawJson = BuildRedactedActivityJson(target);
        if (!string.IsNullOrWhiteSpace(rawJson))
        {
            lines.Add(string.Empty);
            lines.Add("Raw event:");
            lines.Add(rawJson);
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

        var json = BuildRedactedActivityJson(target);
        CopyToClipboard(json, "Copied JSON to clipboard.");
    }

    internal static string BuildRedactedActivityJson(BlackboxAuditEntry target) =>
        !string.IsNullOrWhiteSpace(target.RawJson)
            ? RedactAndClamp(target.RawJson, 20_000)
            : RedactAndClamp(JsonSerializer.Serialize(target, IndentedJsonOptions), 20_000);

    internal const string SelfTestSessionId = "locktier-self-test";

    public static IValueConverter IsSelfTestSessionConverter { get; } =
        new FuncValueConverter<string?, bool>(IsSelfTestSession);

    internal static bool IsSelfTestSession(string? session) =>
        !string.IsNullOrWhiteSpace(session) &&
        (string.Equals(session.Trim(), SelfTestSessionId, StringComparison.OrdinalIgnoreCase) ||
         string.Equals(session.Trim(), "locktier-hook-test", StringComparison.OrdinalIgnoreCase));

    internal static bool IsSelfTestEntry(BlackboxAuditEntry entry) =>
        IsSelfTestSession(entry.SessionFull) || IsSelfTestSession(entry.Session);

    internal static bool IsSelfTestFinding(BlackboxFinding finding) =>
        IsSelfTestSession(finding.Session);

    public bool IsSelectedActivitySelfTest =>
        SelectedActivity is not null && IsSelfTestEntry(SelectedActivity);

    private static readonly HashSet<string> GenericShellTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "bash", "sh", "zsh", "cmd", "powershell", "pwsh", "shell", "terminal",
        "run_command", "execute_command", "exec", "tool",
    };

    private static readonly HashSet<string> StandardNonMcpTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "bash", "sh", "zsh", "cmd", "powershell", "pwsh", "shell", "terminal",
        "run_command", "execute_command", "exec", "read_file", "write_file",
        "edit_file", "delete_file", "list_dir", "find_by_name", "grep_search",
        "glob", "grep", "apply_patch", "web_fetch", "web_search", "tool",
    };

    internal AgentGuardAllowlistStore GuardAllowlistStore { get; set; } = new();

    public ObservableCollection<string> AllowlistedMcpServers { get; } = [];

    public ObservableCollection<string> AllowlistedNeuralTools { get; } = [];

    public ObservableCollection<AllowedCommandPattern> AllowlistedGuardPatterns { get; } = [];

    public bool HasAnyAllowlistedExceptions =>
        AllowlistedMcpServers.Count > 0 ||
        AllowlistedNeuralTools.Count > 0 ||
        AllowlistedGuardPatterns.Count > 0;

    public bool HasNoAllowlistedExceptions => !HasAnyAllowlistedExceptions;

    public bool CanModifyAgentAllowlists =>
        !NeuralGuardSettingsStore.IsMdmForceOnActive() &&
        !LiteModuleRuntime.IsProtectionLockedByManagedPolicy();

    public void RefreshAllowlistCollections()
    {
        var neural = NeuralGuardStore.Load();
        var approved = ApprovedMcpAllowlistStore.Load();
        var guard = GuardAllowlistStore.Load();

        var mcpSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (neural.AllowlistedMcpServers is not null)
        {
            foreach (var s in neural.AllowlistedMcpServers.Where(x => !string.IsNullOrWhiteSpace(x)))
            {
                mcpSet.Add(s.Trim());
            }
        }

        if (approved.ApprovedServers is not null)
        {
            foreach (var s in approved.ApprovedServers.Where(x => !string.IsNullOrWhiteSpace(x)))
            {
                mcpSet.Add(s.Trim());
            }
        }

        AllowlistedMcpServers.Clear();
        foreach (var s in mcpSet.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            AllowlistedMcpServers.Add(s);
        }

        AllowlistedNeuralTools.Clear();
        if (neural.AllowlistedTools is not null)
        {
            foreach (var t in neural.AllowlistedTools.Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => x.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            {
                AllowlistedNeuralTools.Add(t);
            }
        }

        AllowlistedGuardPatterns.Clear();
        foreach (var p in guard.AllowedCommandPatterns)
        {
            AllowlistedGuardPatterns.Add(p);
        }

        OnPropertyChanged(nameof(HasAnyAllowlistedExceptions));
        OnPropertyChanged(nameof(HasNoAllowlistedExceptions));
        OnPropertyChanged(nameof(CanModifyAgentAllowlists));
    }

    private static readonly Regex SafeIssueTokenPattern = new(
        @"[^A-Za-z0-9._:\-]",
        RegexOptions.Compiled);

    public bool CanAllowSelectedActivityToolInNeural =>
        SelectedActivity is { } entry &&
        IsNeuralPreExecEvent(entry) &&
        !string.IsNullOrWhiteSpace(entry.Tool) &&
        !NeuralGuardSettingsStore.IsMdmForceOnActive();

    public string AllowSelectedActivityToolLabel =>
        SelectedActivity is { } entry &&
        (string.IsNullOrWhiteSpace(entry.Tool) || GenericShellTools.Contains(entry.Tool.Trim()))
            ? "Allow command (False Positive)"
            : "Allow tool in Neural";

    public bool CanAllowSelectedFindingFalsePositive =>
        SelectedFinding is { } f &&
        CanModifyAgentAllowlists &&
        !IsSelfTestFinding(f) &&
        !AgentGuardAllowlistStore.IsHardInvariantRule(f.Identifier, $"{f.Title} {f.Tool} {f.Category}");

    public bool CanDismissSelectedFinding => SelectedFinding is not null;

    public bool CanDismissSelectedActivity => SelectedActivity is { } e && (e.IsBlocked || e.IsFlagged);

    public bool CanAllowSelectedActivityMcpTool =>
        SelectedActivity is { } entry &&
        IsMcpToolEvent(entry) &&
        !NeuralGuardSettingsStore.IsMdmForceOnActive();

    public string AllowSelectedActivityMcpToolLabel =>
        SelectedActivity is { } entry && TryExtractMcpServerName(entry.Tool) is { Length: > 0 } server
            ? $"Allow MCP tool / {server}"
            : "Allow MCP tool / server";

    public bool CanSwitchAgentGuardToAuditMode =>
        SelectedActivity is { } entry &&
        entry.IsBlocked &&
        !IsSelfTestEntry(entry) &&
        !Security.BlackboxModeIsAudit &&
        !NeuralGuardSettingsStore.IsMdmForceOnActive() &&
        !LiteModuleRuntime.IsProtectionLockedByManagedPolicy();

    public bool CanReportSelectedActivityFalsePositive =>
        SelectedActivity is { } entry &&
        (entry.IsBlocked || entry.IsFlagged) &&
        !IsSelfTestEntry(entry);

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
        if (!IsNeuralPreExecEvent(target))
        {
            return;
        }

        // Generic shell/exec tools must NEVER be globally added to AllowlistedTools (that would
        // blind Neural for ALL shell commands). Save a scoped command pattern instead.
        if (string.IsNullOrWhiteSpace(tool) || GenericShellTools.Contains(tool))
        {
            var rawCommand = !string.IsNullOrWhiteSpace(target.Detail?.Command)
                ? target.Detail.Command
                : !string.IsNullOrWhiteSpace(target.ActionSummary)
                    ? target.ActionSummary
                    : target.Details;
            if (AgentGuardAllowlistStore.IsHardInvariantRule(target.Identifier, rawCommand))
            {
                ActivityStatusText = "Refused: self-defense, vault-exfiltration, and destructive wipe rules cannot be allowlisted.";
                return;
            }

            if (!GuardAllowlistStore.TryAddCommandPattern("neural-preexec", rawCommand, target.Agent, "User allowed from Activity Inspector", out _))
            {
                ActivityStatusText = "Could not save scoped command allowlist entry.";
                return;
            }

            ResolveActivityAndMatchingFindings(target);
            RefreshAllowlistCollections();
            ActivityStatusText = "Allowed scoped command pattern in Agent Guard (generic shell tool NOT globally exempted).";
            OnPropertyChanged(nameof(CanAllowSelectedActivityToolInNeural));
            OnPropertyChanged(nameof(AllowSelectedActivityToolLabel));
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

        ResolveActivityAndMatchingFindings(target);
        RefreshAllowlistCollections();
        ActivityStatusText = $"Allowlisted '{tool}' in Neural Pre-Execution Guard.";
        OnPropertyChanged(nameof(CanAllowSelectedActivityToolInNeural));
        OnPropertyChanged(nameof(AllowSelectedActivityToolLabel));
    }

    [RelayCommand]
    private void AllowSelectedActivityMcpTool(BlackboxAuditEntry? entry = null)
    {
        if (ResolveCopyTarget(entry, SelectedActivity, value => SelectedActivity = value) is not { } target)
        {
            return;
        }

        if (NeuralGuardSettingsStore.IsMdmForceOnActive())
        {
            ActivityStatusText = "Managed by Enterprise MDM policy — MCP tool allowlist cannot be modified.";
            OnPropertyChanged(nameof(CanAllowSelectedActivityMcpTool));
            return;
        }

        var tool = target.Tool?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(tool) || !IsMcpToolEvent(target))
        {
            return;
        }

        var server = TryExtractMcpServerName(tool);
        var current = NeuralGuardStore.Load();
        var tools = current.AllowlistedTools is { Count: > 0 }
            ? new List<string>(current.AllowlistedTools)
            : new List<string>();
        var servers = current.AllowlistedMcpServers is { Count: > 0 }
            ? new List<string>(current.AllowlistedMcpServers)
            : new List<string>();

        var changed = false;
        if (!tools.Any(item => string.Equals(item?.Trim(), tool, StringComparison.OrdinalIgnoreCase)))
        {
            tools.Add(tool);
            changed = true;
        }

        if (!string.IsNullOrWhiteSpace(server) &&
            !servers.Any(item => string.Equals(item?.Trim(), server, StringComparison.OrdinalIgnoreCase)))
        {
            servers.Add(server);
            changed = true;
        }

        if (changed)
        {
            var updated = current with
            {
                AllowlistedTools = tools,
                AllowlistedMcpServers = servers,
            };
            if (!NeuralGuardStore.Save(updated))
            {
                ActivityStatusText = $"Could not save MCP allowlist for '{tool}'.";
                return;
            }
        }

        if (!string.IsNullOrWhiteSpace(server))
        {
            var approvedCfg = ApprovedMcpAllowlistStore.Load();
            if (approvedCfg.EnforceApprovedOnly &&
                !approvedCfg.ApprovedServers.Any(s => string.Equals(s?.Trim(), server, StringComparison.OrdinalIgnoreCase)))
            {
                var nextApproved = approvedCfg.ApprovedServers.ToList();
                nextApproved.Add(server);
                ApprovedMcpAllowlistStore.Save(approvedCfg with { ApprovedServers = nextApproved });
            }
        }

        ResolveActivityAndMatchingFindings(target);
        RefreshAllowlistCollections();
        ActivityStatusText = !string.IsNullOrWhiteSpace(server)
            ? $"Allowlisted MCP tool '{tool}' and server '{server}' in Guard settings."
            : $"Allowlisted MCP tool '{tool}' in Guard settings.";
        OnPropertyChanged(nameof(CanAllowSelectedActivityMcpTool));
        OnPropertyChanged(nameof(AllowSelectedActivityMcpToolLabel));
    }

    [RelayCommand]
    private void DismissSelectedActivity(BlackboxAuditEntry? entry = null)
    {
        if (ResolveCopyTarget(entry, SelectedActivity, value => SelectedActivity = value) is not { } target)
        {
            return;
        }

        ResolveActivityAndMatchingFindings(target);
        ActivityStatusText = "Dismissed alert from active report (policy unchanged).";
    }

    [RelayCommand]
    private async Task AllowSelectedFindingFalsePositiveAsync(BlackboxFinding? findingParam = null)
    {
        var finding = findingParam ?? SelectedFinding;
        if (finding is null)
        {
            return;
        }

        if (!CanModifyAgentAllowlists)
        {
            ActivityStatusText = "Managed by Enterprise MDM policy — Agent Guard exceptions cannot be modified.";
            return;
        }

        var detailText = finding.Title;
        if (AgentGuardAllowlistStore.IsHardInvariantRule(finding.Identifier, $"{finding.Title} {finding.Tool} {finding.Category}"))
        {
            ActivityStatusText = "Refused: self-defense, vault-exfiltration, and destructive wipe rules cannot be allowlisted.";
            return;
        }

        if (AgentGuardAllowlistStore.RequiresSensitiveCredentialConfirmation($"{finding.Title} {detailText}"))
        {
            var ok = await _ui.ConfirmAsync(
                "Allow Exception Involving Sensitive Credentials?",
                $"This alert references a sensitive credential path ({finding.Title}). Allowing it weakens credential protection for that specific pattern.\n\nAllow this exception anyway?",
                "Allow Exception",
                destructive: true,
                CancellationToken.None).ConfigureAwait(true);
            if (!ok)
            {
                ActivityStatusText = "Canceled allowlisting sensitive credential exception.";
                return;
            }
        }

        var tool = finding.Tool?.Trim() ?? string.Empty;
        var mcpServer = TryExtractMcpServerName(tool);
        if (!string.IsNullOrWhiteSpace(mcpServer) || (!string.IsNullOrWhiteSpace(tool) && !GenericShellTools.Contains(tool) && !StandardNonMcpTools.Contains(tool)))
        {
            var current = NeuralGuardStore.Load();
            var tools = current.AllowlistedTools?.ToList() ?? [];
            var servers = current.AllowlistedMcpServers?.ToList() ?? [];
            if (!string.IsNullOrWhiteSpace(tool) && !tools.Contains(tool, StringComparer.OrdinalIgnoreCase))
            {
                tools.Add(tool);
            }

            if (!string.IsNullOrWhiteSpace(mcpServer) && !servers.Contains(mcpServer, StringComparer.OrdinalIgnoreCase))
            {
                servers.Add(mcpServer);
            }

            NeuralGuardStore.Save(current with { AllowlistedTools = tools, AllowlistedMcpServers = servers });
            if (!string.IsNullOrWhiteSpace(mcpServer))
            {
                var approvedCfg = ApprovedMcpAllowlistStore.Load();
                if (approvedCfg.EnforceApprovedOnly &&
                    !approvedCfg.ApprovedServers.Contains(mcpServer, StringComparer.OrdinalIgnoreCase))
                {
                    var nextApproved = approvedCfg.ApprovedServers.ToList();
                    nextApproved.Add(mcpServer);
                    ApprovedMcpAllowlistStore.Save(approvedCfg with { ApprovedServers = nextApproved });
                }
            }
        }
        else
        {
            var pattern = !string.IsNullOrWhiteSpace(detailText) ? detailText : finding.Title;
            if (!GuardAllowlistStore.TryAddCommandPattern(finding.Identifier, pattern, finding.Agent, "User allowed from Finding Inspector", out _))
            {
                ActivityStatusText = "Could not save scoped exception for this finding.";
                return;
            }
        }

        RemoveFindingAndMarkResolved(finding);
        RefreshAllowlistCollections();
        ActivityStatusText = $"Allowed false positive '{finding.Title}' and removed from active findings (reversible in Agent Protection).";
    }

    [RelayCommand]
    private void DismissSelectedFinding(BlackboxFinding? findingParam = null)
    {
        var finding = findingParam ?? SelectedFinding;
        if (finding is null)
        {
            return;
        }

        RemoveFindingAndMarkResolved(finding);
        ActivityStatusText = $"Dismissed finding '{finding.Title}' from active report (policy unchanged).";
    }

    [RelayCommand]
    private void RemoveAllowlistedMcpServer(string? server)
    {
        if (string.IsNullOrWhiteSpace(server) || !CanModifyAgentAllowlists)
        {
            return;
        }

        var trimmed = server.Trim();
        var current = NeuralGuardStore.Load();
        if (current.AllowlistedMcpServers is { Count: > 0 })
        {
            var next = current.AllowlistedMcpServers
                .Where(s => !string.Equals(s?.Trim(), trimmed, StringComparison.OrdinalIgnoreCase))
                .ToList();
            NeuralGuardStore.Save(current with { AllowlistedMcpServers = next });
        }

        var approvedCfg = ApprovedMcpAllowlistStore.Load();
        if (approvedCfg.ApprovedServers.Any(s => string.Equals(s?.Trim(), trimmed, StringComparison.OrdinalIgnoreCase)))
        {
            var nextApproved = approvedCfg.ApprovedServers
                .Where(s => !string.Equals(s?.Trim(), trimmed, StringComparison.OrdinalIgnoreCase))
                .ToList();
            ApprovedMcpAllowlistStore.Save(approvedCfg with { ApprovedServers = nextApproved });
        }

        RefreshAllowlistCollections();
        ActivityStatusText = $"Removed MCP server '{trimmed}' from allowlist.";
    }

    [RelayCommand]
    private void RemoveAllowlistedNeuralTool(string? tool)
    {
        if (string.IsNullOrWhiteSpace(tool) || !CanModifyAgentAllowlists)
        {
            return;
        }

        var trimmed = tool.Trim();
        var current = NeuralGuardStore.Load();
        if (current.AllowlistedTools is { Count: > 0 })
        {
            var next = current.AllowlistedTools
                .Where(t => !string.Equals(t?.Trim(), trimmed, StringComparison.OrdinalIgnoreCase))
                .ToList();
            NeuralGuardStore.Save(current with { AllowlistedTools = next });
        }

        RefreshAllowlistCollections();
        ActivityStatusText = $"Removed tool '{trimmed}' from Neural allowlist.";
    }

    [RelayCommand]
    private void RemoveAllowlistedGuardPattern(AllowedCommandPattern? pattern)
    {
        if (pattern is null || !CanModifyAgentAllowlists)
        {
            return;
        }

        GuardAllowlistStore.RemoveCommandPattern(pattern.Id);
        RefreshAllowlistCollections();
        ActivityStatusText = $"Removed command exception '{pattern.Pattern}'.";
    }

    private void ResolveActivityAndMatchingFindings(BlackboxAuditEntry target)
    {
        var key = AgentGuardAllowlistStore.BuildEventKey(
            target.Agent,
            target.Identifier,
            target.Tool,
            target.Detail?.Command ?? target.ActionSummary);
        GuardAllowlistStore.MarkEventResolved(key);

        for (var i = Findings.Count - 1; i >= 0; i--)
        {
            var f = Findings[i];
            if (string.Equals(f.Agent, target.Agent, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(f.Tool, target.Tool, StringComparison.OrdinalIgnoreCase) &&
                (string.Equals(f.Identifier, target.Identifier, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(f.Session, target.SessionFull, StringComparison.OrdinalIgnoreCase)))
            {
                Findings.RemoveAt(i);
            }
        }

        if (SelectedFinding is not null && !Findings.Contains(SelectedFinding))
        {
            SelectedFinding = Findings.FirstOrDefault();
        }

        OnPropertyChanged(nameof(HasSelectedFinding));
        OnPropertyChanged(nameof(CanAllowSelectedFindingFalsePositive));
        OnPropertyChanged(nameof(CanDismissSelectedFinding));
    }

    private void RemoveFindingAndMarkResolved(BlackboxFinding finding)
    {
        var key = AgentGuardAllowlistStore.BuildEventKey(
            finding.Agent,
            finding.Identifier,
            finding.Tool,
            finding.Title);
        GuardAllowlistStore.MarkEventResolved(key);

        for (var i = Findings.Count - 1; i >= 0; i--)
        {
            var f = Findings[i];
            if (ReferenceEquals(f, finding) ||
                (string.Equals(f.Agent, finding.Agent, StringComparison.OrdinalIgnoreCase) &&
                 string.Equals(f.Identifier, finding.Identifier, StringComparison.OrdinalIgnoreCase) &&
                 string.Equals(f.Tool, finding.Tool, StringComparison.OrdinalIgnoreCase)))
            {
                Findings.RemoveAt(i);
            }
        }

        SelectedFinding = Findings.FirstOrDefault();
        OnPropertyChanged(nameof(HasSelectedFinding));
        OnPropertyChanged(nameof(CanAllowSelectedFindingFalsePositive));
        OnPropertyChanged(nameof(CanDismissSelectedFinding));
    }

    [RelayCommand]
    private async Task SwitchAgentGuardToAuditModeAsync()
    {
        if (NeuralGuardSettingsStore.IsMdmForceOnActive() || LiteModuleRuntime.IsProtectionLockedByManagedPolicy())
        {
            ActivityStatusText = "Managed by Enterprise MDM policy — Agent Guard cannot be switched to Audit mode.";
            OnPropertyChanged(nameof(CanSwitchAgentGuardToAuditMode));
            return;
        }

        await Security.SetBlackboxModeCommand.ExecuteAsync("audit").ConfigureAwait(true);
        ActivityStatusText = "Switched Agent Guard to Audit mode — events will be logged without blocking.";
        OnPropertyChanged(nameof(CanSwitchAgentGuardToAuditMode));
    }

    [RelayCommand]
    private async Task ReportSelectedActivityFalsePositiveAsync(BlackboxAuditEntry? entry = null)
    {
        if (ResolveCopyTarget(entry, SelectedActivity, value => SelectedActivity = value) is not { } target)
        {
            return;
        }

        var redactedJson = BuildRedactedActivityJson(target);
        await CopyToClipboardAsync(redactedJson).ConfigureAwait(true);

        var url = BuildFalsePositiveIssueUrl(target);
        LastFalsePositiveIssueUrl = url;
        try
        {
            await _ui.OpenExternalAsync(url, CancellationToken.None).ConfigureAwait(true);
            ActivityStatusText = "Copied redacted diagnostic JSON to clipboard and opened false-positive report form.";
        }
        catch (Exception exception) when (exception is
                     InvalidOperationException or NotSupportedException or System.Runtime.InteropServices.ExternalException)
        {
            ActivityStatusText = $"Copied redacted diagnostic JSON to clipboard. Open {url} to report.";
        }
    }

    internal static string BuildFalsePositiveIssueUrl(BlackboxAuditEntry entry)
    {
        var ruleId = SanitizeIssueTitleToken(entry.Identifier, "guard-block");
        var agent = SanitizeIssueTitleToken(entry.Agent, "agent");
        var stage = SanitizeIssueTitleToken(ExtractDiagnosticString(entry.RawJson, "checkStage", "check_stage"), string.Empty);
        var title = string.IsNullOrEmpty(stage)
            ? $"[False Positive] {ruleId} on {agent}"
            : $"[False Positive] {ruleId} ({stage}) on {agent}";
        return $"https://github.com/OpenDKG/LockTier/issues/new?template=false_positive.md&title={Uri.EscapeDataString(title)}";
    }

    private static string SanitizeIssueTitleToken(string? raw, string fallback)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return fallback;
        }

        var cleaned = SafeIssueTokenPattern.Replace(raw.Trim(), string.Empty);
        if (string.IsNullOrWhiteSpace(cleaned))
        {
            return fallback;
        }

        return cleaned.Length <= 48 ? cleaned : cleaned[..48];
    }

    internal static bool IsMcpToolEvent(BlackboxAuditEntry entry)
    {
        if ((!entry.IsBlocked && !entry.IsFlagged) || IsSelfTestEntry(entry))
        {
            return false;
        }

        var tool = entry.Tool?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(tool))
        {
            return false;
        }

        if (tool.StartsWith("mcp__", StringComparison.OrdinalIgnoreCase) ||
            tool.Contains(':', StringComparison.Ordinal))
        {
            return true;
        }

        if (ContainsMcpMarker(entry.Identifier) ||
            ContainsMcpMarker(entry.Details) ||
            ContainsMcpMarker(entry.Action) ||
            ContainsMcpMarker(entry.Detail?.FindingEvidence))
        {
            return true;
        }

        return !StandardNonMcpTools.Contains(tool) &&
               (tool.Contains('_', StringComparison.Ordinal) ||
                tool.Contains('.', StringComparison.Ordinal) ||
                tool.Contains('/', StringComparison.Ordinal));
    }

    internal static string? TryExtractMcpServerName(string? tool)
    {
        if (string.IsNullOrWhiteSpace(tool))
        {
            return null;
        }

        var trimmed = tool.Trim();
        if (trimmed.StartsWith("mcp__", StringComparison.OrdinalIgnoreCase))
        {
            var rest = trimmed[5..];
            var sep = rest.IndexOf("__", StringComparison.Ordinal);
            var server = sep > 0 ? rest[..sep].Trim() : string.Empty;
            return string.IsNullOrWhiteSpace(server) ? null : server;
        }

        var colon = trimmed.IndexOf(':');
        if (colon > 0)
        {
            var server = trimmed[..colon].Trim();
            return string.IsNullOrWhiteSpace(server) ? null : server;
        }

        var slash = trimmed.IndexOf('/');
        if (slash > 0)
        {
            var server = trimmed[..slash].Trim();
            return string.IsNullOrWhiteSpace(server) ? null : server;
        }

        return null;
    }

    private static bool ContainsMcpMarker(string? text) =>
        !string.IsNullOrWhiteSpace(text) &&
        text.Contains("mcp", StringComparison.OrdinalIgnoreCase);

    private void OnSecurityPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(SecurityPageViewModel.BlackboxModeIsAudit) or nameof(SecurityPageViewModel.BlackboxModeText))
        {
            OnPropertyChanged(nameof(CanSwitchAgentGuardToAuditMode));
        }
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

    partial void OnActivitySearchQueryChanged(string value) => ApplyFilters();

    partial void OnShowSelfTestsChanged(bool value)
    {
        UpdateActivitySummary();
        ApplyFilters();
        ApplyFindingsProjection();
    }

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
            NotifyFailOpenHookFailures(added);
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
        var visibleSource = ShowSelfTests
            ? _allActivity
            : _allActivity.Where(entry => !IsSelfTestEntry(entry)).ToList();

        // Distinct session ids, not session-category rows: many hosts emit no session_start,
        // so counting those rows showed 0 while hundreds of sessions were recorded.
        var sessions = AgentActivityMetrics.CountSessions(visibleSource);
        if (sessions == 0)
        {
            sessions = visibleSource.Count(entry => entry.Category == "sessions");
        }
        var apiCalls = visibleSource.Count(entry => entry.Category == "api");
        var toolCalls = visibleSource.Count(entry => entry.Category == "tools");
        var installs = visibleSource.Count(entry => entry.Category == "installs");
        var files = visibleSource.Count(entry => entry.Category == "file");
        var threats = visibleSource.Count(entry => entry.IsThreat);

        SessionCount = sessions;
        ApiCallCount = apiCalls;
        ToolCallCount = toolCalls;
        InstallCount = installs;
        FileAccessCount = files;
        ThreatCount = threats;
        var recentEvidence = _agentEvidence.ReadRecent(4000);
        var visibleEvidence = ShowSelfTests
            ? recentEvidence
            : recentEvidence.Where(ev => !IsSelfTestSession(ev.Session)).ToList();
        BlockSummary = AgentBlockSummaryBuilder.Build(visibleEvidence);

        ActivityBreakdownText =
            $"{sessions} sessions · {apiCalls} API calls · {toolCalls} tool calls · " +
            $"{installs} installs · {files} file accesses · {threats} threats";
        CanLoadMoreActivity = _allActivity.Count < _activityTotal && _allActivity.Count < ActivityMax;
        ActivityStatusText = visibleSource.Count == 0
            ? "No recorded agent activity yet."
            : _allActivity.Count >= _activityTotal
                ? $"Showing all {visibleSource.Count} recorded event(s)."
                : $"Showing {visibleSource.Count} of {_activityTotal} recorded event(s).";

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
        var blocked = added.Where(entry => entry.IsBlocked && !IsSelfTestEntry(entry)).ToList();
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

    private DateTimeOffset _lastHookFailureAlertUtc = DateTimeOffset.MinValue;

    /// <summary>
    /// Surfaces a visible UI and tray degradation alert whenever a fail-open IDE hook reports a
    /// guard failure so users know immediately that agent enforcement degraded.
    /// </summary>
    private void NotifyFailOpenHookFailures(IReadOnlyList<BlackboxAuditEntry> added)
    {
        var failures = added.Where(entry =>
            !IsSelfTestEntry(entry) &&
            string.Equals(entry.Detail?.FindingCategory, "guard-failure", StringComparison.OrdinalIgnoreCase)).ToList();
        if (failures.Count == 0)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (now - _lastHookFailureAlertUtc < TimeSpan.FromMinutes(5))
        {
            return;
        }

        _lastHookFailureAlertUtc = now;
        var first = failures[0];
        var agentLabel = string.IsNullOrWhiteSpace(first.Agent) ? "AI agent" : first.Agent;
        var id = first.Detail?.FindingIdentifier;
        var detail = failures.Count == 1
            ? $"{agentLabel} hook failed open on {first.Tool}{(string.IsNullOrWhiteSpace(id) ? string.Empty : $" ({id})")}. Open Agent Health to verify protection."
            : $"{failures.Count} fail-open hook error(s) detected (latest: {agentLabel} on {first.Tool}). Open Agent Health to verify protection.";
        LockTierAlertService.Show(
            "IDE hook degraded (fail-open)",
            detail,
            page: typeof(AgentHealthPageViewModel),
            critical: true);
    }

    internal void ApplyFindings(BlackboxFindingPage page)
    {
        _allFindings.Clear();
        _allFindings.AddRange(page.Findings.OrderByDescending(finding => finding.Timestamp));
        ApplyFindingsProjection();
        if (SelectedHookEvidence is not null)
        {
            UpdateSelectedHookEvidenceDetails(SelectedHookEvidence);
        }
    }

    private void ApplyFindingsProjection()
    {
        var selected = SelectedFinding;
        var resolvedKeys = GuardAllowlistStore.Load().ResolvedEventKeys;
        HashSet<string>? resolvedSet = resolvedKeys.Count > 0
            ? new HashSet<string>(resolvedKeys, StringComparer.OrdinalIgnoreCase)
            : null;

        var visibleFindings = _allFindings
            .Where(finding =>
                (ShowSelfTests || !IsSelfTestFinding(finding)) &&
                (resolvedSet is null || !resolvedSet.Contains(
                    AgentGuardAllowlistStore.BuildEventKey(finding.Agent, finding.Identifier, finding.Tool, finding.Title))))
            .ToList();

        // The audit refreshes every 15 seconds. Sync in place instead of calling Clear(), so row
        // containers stay attached across refreshes while preserving the active selection.
        if (!Findings.SequenceEqual(visibleFindings))
        {
            var selectedKey = selected is null ? null : FindingIdentity(selected);
            _preservingFindingSelection = true;
            CollectionSync.SyncInPlace(Findings, visibleFindings);

            _preservingFindingSelection = false;
            SelectedFinding = selectedKey is null
                ? null
                : Findings.FirstOrDefault(finding => FindingIdentity(finding) == selectedKey);
            HasSelectedFinding = SelectedFinding is not null;
        }

        var blocked = visibleFindings.Count(finding => finding.IsBlocked);
        var flagged = visibleFindings.Count(finding => finding.IsFlagged);
        var fileAccess = visibleFindings.Count(finding =>
            string.Equals(finding.Category, "fileaccess", StringComparison.OrdinalIgnoreCase));
        var unresolved = visibleFindings.Count(finding => !finding.IsBlocked);

        FindingCount = visibleFindings.Count;
        BlockedFindingCount = blocked;
        FlaggedFindingCount = flagged;

        ProtectedPathViolationsText = $"{fileAccess} protected-path finding(s)";
        UnresolvedText = $"{unresolved} unresolved or unverified finding(s)";
        SummaryText = $"{visibleFindings.Count} finding(s): {blocked} blocked, {flagged} flagged.";

        var lastBlocked = visibleFindings
            .Where(finding => finding.IsBlocked)
            .OrderByDescending(finding => finding.Timestamp)
            .FirstOrDefault();
        LastBlockedText = lastBlocked is null
            ? "No blocked action observed."
            : $"{lastBlocked.DateTimeText} · {lastBlocked.Agent} · {lastBlocked.Tool} · {lastBlocked.Identifier}";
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
        OnPropertyChanged(nameof(CanAllowSelectedFindingFalsePositive));
        OnPropertyChanged(nameof(CanDismissSelectedFinding));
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
            if (!ShowSelfTests && IsSelfTestEntry(entry))
            {
                continue;
            }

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

            var q = (ActivitySearchQuery ?? string.Empty).Trim();
            if (q.Length > 0 &&
                !(entry.Agent?.Contains(q, StringComparison.OrdinalIgnoreCase) == true ||
                  entry.EventLabel?.Contains(q, StringComparison.OrdinalIgnoreCase) == true ||
                  entry.Event?.Contains(q, StringComparison.OrdinalIgnoreCase) == true ||
                  entry.Action?.Contains(q, StringComparison.OrdinalIgnoreCase) == true ||
                  entry.Tool?.Contains(q, StringComparison.OrdinalIgnoreCase) == true ||
                  entry.Detail?.Workspace?.Contains(q, StringComparison.OrdinalIgnoreCase) == true))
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
            OnPropertyChanged(nameof(IsSelectedActivitySelfTest));
            OnPropertyChanged(nameof(CanAllowSelectedActivityToolInNeural));
            OnPropertyChanged(nameof(CanAllowSelectedActivityMcpTool));
            OnPropertyChanged(nameof(AllowSelectedActivityMcpToolLabel));
            OnPropertyChanged(nameof(CanSwitchAgentGuardToAuditMode));
            OnPropertyChanged(nameof(CanReportSelectedActivityFalsePositive));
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
        OnPropertyChanged(nameof(IsSelectedActivitySelfTest));
        OnPropertyChanged(nameof(CanAllowSelectedActivityToolInNeural));
        OnPropertyChanged(nameof(AllowSelectedActivityToolLabel));
        OnPropertyChanged(nameof(CanAllowSelectedActivityMcpTool));
        OnPropertyChanged(nameof(AllowSelectedActivityMcpToolLabel));
        OnPropertyChanged(nameof(CanSwitchAgentGuardToAuditMode));
        OnPropertyChanged(nameof(CanReportSelectedActivityFalsePositive));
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

    private void AddDiagnosticTagsFromRawJson(string? rawJson) =>
        AppendDiagnosticTagsFromRawJson(rawJson, AddActivityDetail);

    private static void AppendDiagnosticTagsFromRawJson(string? rawJson, Action<string, string> addRow)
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
            if (TryGetJsonString(root, "wrapperKind", "wrapper_kind") is { Length: > 0 } wrapper)
            {
                addRow("Wrapper", wrapper);
            }

            if (TryGetJsonString(root, "checkStage", "check_stage") is { Length: > 0 } stage)
            {
                addRow("Check stage", stage);
            }

            if (TryGetJsonProperty(root, "triggerFlags", "trigger_flags", out var flags) &&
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
                    addRow("Trigger flags", string.Join(", ", items));
                }
            }

            if (TryGetJsonString(root, "neuralFamily", "neural_family") is { Length: > 0 } neuralFamily)
            {
                addRow("Neural family", neuralFamily);
            }

            if (TryGetJsonProperty(root, "neuralConfidence", "neural_confidence", out var confElement))
            {
                if (confElement.ValueKind == JsonValueKind.Number && confElement.TryGetDouble(out var confVal))
                {
                    var pct = Math.Round(confVal <= 1.0 ? confVal * 100.0 : confVal);
                    addRow("Neural confidence", $"{pct:0}% ({confVal.ToString("0.00", CultureInfo.InvariantCulture)})");
                }
                else if (confElement.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(confElement.GetString()))
                {
                    addRow("Neural confidence", confElement.GetString()!);
                }
            }
        }
        catch (JsonException)
        {
        }
    }

    private static string? ExtractDiagnosticString(string? rawJson, string camelName, string snakeName)
    {
        if (string.IsNullOrWhiteSpace(rawJson))
        {
            return null;
        }

        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            return doc.RootElement.ValueKind == JsonValueKind.Object
                ? TryGetJsonString(doc.RootElement, camelName, snakeName)
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static bool TryGetJsonProperty(JsonElement root, string primaryName, string alternateName, out JsonElement value) =>
        root.TryGetProperty(primaryName, out value) || root.TryGetProperty(alternateName, out value);

    private static string? TryGetJsonString(JsonElement root, string primaryName, string alternateName) =>
        TryGetJsonProperty(root, primaryName, alternateName, out var prop) && prop.ValueKind == JsonValueKind.String
            ? prop.GetString()?.Trim()
            : null;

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
