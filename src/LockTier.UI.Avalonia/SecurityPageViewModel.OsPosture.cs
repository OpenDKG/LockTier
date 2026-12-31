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
    // --- Layers 10-12: Clipboard Shield, Agent Secret Vault & OS Posture Hardening ---
    public sealed record OsPostureCheckRow(
        string Id,
        string Title,
        string Status,
        bool IsPass,
        string Detail,
        string Remediation,
        bool CanApplyFix,
        string? RollbackCommand,
        bool HasRollback);

    [ObservableProperty]
    private string _osPostureSummaryText = "Click 'Audit OS Posture' to score Defender/CFA/LSA, firewall, and hardening posture locally.";

    [ObservableProperty]
    private string _agentVaultSummaryText = RefreshVaultSummaryLabel();

    public ObservableCollection<OsPostureCheckRow> OsPostureChecks { get; } = [];

    [ObservableProperty]
    private bool _hasOsPostureChecks;

    [ObservableProperty]
    private string _osPostureActionStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasOsPostureActionStatus;

    private static string RefreshVaultSummaryLabel()
    {
        try
        {
            var count = new AgentSecretVault().ListSecrets().Count;
            return count == 0
                ? "0 encrypted placeholders stored (use `locktier vault set <alias>`)"
                : $"{count} encrypted placeholder(s) active for Zero-Knowledge Gateway proxy";
        }
        catch
        {
            return "Ready (AES-256-GCM local vault)";
        }
    }

    private bool _osPostureBusy;

    [RelayCommand]
    private async Task RunOsPostureAuditAsync()
    {
        if (_osPostureBusy)
        {
            return;
        }

        _osPostureBusy = true;
        try
        {
            OsPostureSummaryText = "Running local OS security posture audit…";
            AgentVaultSummaryText = RefreshVaultSummaryLabel();
            var summary = await Task.Run(OsHardeningAuditor.RunAuditWithScore).ConfigureAwait(true);

            OsPostureChecks.Clear();
            foreach (var check in summary.Checks)
            {
                var isPass = string.Equals(check.Status, "PASS", StringComparison.OrdinalIgnoreCase);
                OsPostureChecks.Add(new OsPostureCheckRow(
                    check.Id,
                    check.Title,
                    check.Status,
                    isPass,
                    check.Detail,
                    check.Remediation,
                    check.CanAutoRemediate && !isPass,
                    check.RollbackCommand,
                    !string.IsNullOrWhiteSpace(check.RollbackCommand)));
            }

            HasOsPostureChecks = OsPostureChecks.Count > 0;
            var warnings = summary.Checks
                .Where(c => !string.Equals(c.Status, "PASS", StringComparison.OrdinalIgnoreCase))
                .Select(c => c.Title)
                .ToList();
            OsPostureSummaryText = warnings.Count == 0
                ? $"Score: {summary.ScorePercent}% ({summary.PassedCount}/{summary.TotalCount} passed) — All checked OS hardening controls active."
                : $"Score: {summary.ScorePercent}% ({summary.PassedCount}/{summary.TotalCount} passed) — Review: {string.Join(", ", warnings)}.";
        }
#pragma warning disable CA1031
        catch (Exception ex)
#pragma warning restore CA1031
        {
            OsPostureSummaryText = $"OS posture audit failed: {ex.Message}";
        }
        finally
        {
            _osPostureBusy = false;
        }
    }

    [RelayCommand]
    private async Task ApplyOsPostureFixAsync(OsPostureCheckRow? check)
    {
        if (check is null || !check.CanApplyFix || _osPostureBusy)
        {
            return;
        }

        _osPostureBusy = true;
        try
        {
            OsPostureActionStatusText = $"Applying safe hardening fix for {check.Title}…";
            HasOsPostureActionStatus = true;

            var result = await Task.Run(() => OsHardeningAuditor.ApplySafeRemediation(check.Id)).ConfigureAwait(true);
            OsPostureActionStatusText = result.Applied
                ? $"{result.Message}" + (string.IsNullOrWhiteSpace(result.RollbackCommand) ? string.Empty : $" Rollback: {result.RollbackCommand}")
                : $"Could not apply fix for {check.Title}: {result.Message}";
            HasOsPostureActionStatus = true;
        }
#pragma warning disable CA1031
        catch (Exception ex)
#pragma warning restore CA1031
        {
            OsPostureActionStatusText = $"Could not apply fix for {check.Title}: {ex.Message}";
            HasOsPostureActionStatus = true;
        }
        finally
        {
            _osPostureBusy = false;
        }

        await RunOsPostureAuditAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task CopyOsPostureTextAsync(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        await _ui.CopyTextAsync(text, CancellationToken.None).ConfigureAwait(true);
        OsPostureActionStatusText = "Copied command/instructions to clipboard.";
        HasOsPostureActionStatus = true;
    }
}
