// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

public sealed partial class AiHarnessHygieneRow : ObservableObject
{
    public AiHarnessHygieneRow(AiHarnessHygieneStatus status)
    {
        HarnessId = status.HarnessId;
        DisplayName = status.DisplayName;
        ConfigPath = status.ConfigPath;
        Update(status);
    }

    public string HarnessId { get; }

    public string DisplayName { get; }

    public string ConfigPath { get; }

    [ObservableProperty]
    private bool _detected;

    [ObservableProperty]
    private bool _flagsApplied;

    [ObservableProperty]
    private bool _hasBackup;

    [ObservableProperty]
    private string _summary = string.Empty;

    public bool CanApply => Detected;

    public bool CanRestore => HasBackup;

    public void Update(AiHarnessHygieneStatus status)
    {
        Detected = status.Detected;
        FlagsApplied = status.FlagsApplied;
        HasBackup = status.HasBackup;
        Summary = status.Summary;
        OnPropertyChanged(nameof(CanApply));
        OnPropertyChanged(nameof(CanRestore));
    }
}

/// <summary>
/// Shared ViewModel section for Layer 02/08 reversible AI harness privacy hygiene,
/// Layer 04/09 passive binary watch, and passive canary audit. Never mutates user configs
/// automatically in the background and never installs a system MITM Root CA.
/// </summary>
public sealed partial class AiHarnessPrivacySectionViewModel : ObservableObject
{
    private readonly AiHarnessPrivacyHygieneService _hygiene;
    private readonly AiHarnessBinaryWatcher _binaryWatcher;

    public AiHarnessPrivacySectionViewModel(
        AiHarnessPrivacyHygieneService? hygiene = null,
        AiHarnessBinaryWatcher? binaryWatcher = null)
    {
        _hygiene = hygiene ?? new AiHarnessPrivacyHygieneService();
        _binaryWatcher = binaryWatcher ?? new AiHarnessBinaryWatcher();
        RefreshHygiene();
    }

    public ObservableCollection<AiHarnessHygieneRow> HygieneRows { get; } = [];

    [ObservableProperty]
    private bool _isHygienePanelExpanded;

    [ObservableProperty]
    private string _hygieneStatusText = "No config files are modified unless you explicitly click Apply.";

    [ObservableProperty]
    private bool _hasBinaryAdvisory;

    [ObservableProperty]
    private string _binaryWatchBadgeText = "PASSIVE";

    [ObservableProperty]
    private string _binaryWatchSummaryText = "Click Scan Binaries to snapshot or verify AI app .bin/.wasm/.node/.asar SHA-256 baselines (advisory only — never blocks launch).";

    [ObservableProperty]
    private bool _isCanaryRunning;

    [ObservableProperty]
    private string _canaryStatusText = "Passive canary audit creates a temporary git repo with 3 decoys (zero Root CA) and verifies 0 leaks.";

    public string HygieneToggleLabel => IsHygienePanelExpanded ? "Hide Privacy Flags" : "Apply Privacy Flags…";

    partial void OnIsHygienePanelExpandedChanged(bool value) =>
        OnPropertyChanged(nameof(HygieneToggleLabel));

    [RelayCommand]
    private void ToggleHygienePanel()
    {
        IsHygienePanelExpanded = !IsHygienePanelExpanded;
        if (IsHygienePanelExpanded)
        {
            RefreshHygiene();
        }
    }

    [RelayCommand]
    public void RefreshHygiene()
    {
        var statuses = _hygiene.InspectAll();
        if (HygieneRows.Count == 0)
        {
            foreach (var status in statuses)
            {
                HygieneRows.Add(new AiHarnessHygieneRow(status));
            }
        }
        else
        {
            foreach (var status in statuses)
            {
                var row = HygieneRows.FirstOrDefault(r => string.Equals(r.HarnessId, status.HarnessId, StringComparison.OrdinalIgnoreCase));
                row?.Update(status);
            }
        }

        var detectedCount = statuses.Count(s => s.Detected);
        var appliedCount = statuses.Count(s => s.FlagsApplied);
        HygieneStatusText = detectedCount == 0
            ? "No supported AI harness config directories detected yet."
            : $"{appliedCount}/{detectedCount} detected harness(es) have official telemetry opt-out flags active.";
    }

    [RelayCommand]
    private void ApplyHarness(AiHarnessHygieneRow? row)
    {
        if (row is null)
        {
            return;
        }

        var res = _hygiene.Apply(row.HarnessId);
        HygieneStatusText = res.Message;
        RefreshHygiene();
    }

    [RelayCommand]
    private void RestoreHarness(AiHarnessHygieneRow? row)
    {
        if (row is null)
        {
            return;
        }

        var res = _hygiene.Restore(row.HarnessId);
        HygieneStatusText = res.Message;
        RefreshHygiene();
    }

    [RelayCommand]
    private async Task ScanBinariesAsync()
    {
        var scan = await Task.Run(() => _binaryWatcher.Scan(initializeBaselineIfMissing: true)).ConfigureAwait(true);
        HasBinaryAdvisory = scan.HasAdvisory;
        BinaryWatchBadgeText = scan.HasAdvisory ? "ADVISORY" : "CLEAN";
        BinaryWatchSummaryText = scan.Summary;
    }

    [RelayCommand]
    private async Task AcceptBaselineAsync()
    {
        var accepted = await Task.Run(() => _binaryWatcher.AcceptBaseline()).ConfigureAwait(true);
        HasBinaryAdvisory = false;
        BinaryWatchBadgeText = "CLEAN";
        BinaryWatchSummaryText = accepted.Summary;
    }

    [RelayCommand]
    private async Task RunCanaryAuditAsync()
    {
        if (IsCanaryRunning)
        {
            return;
        }

        IsCanaryRunning = true;
        CanaryStatusText = "Running passive canary audit (zero MITM Root CA)…";
        try
        {
            var report = await Task.Run(() => AiHarnessCanaryInspector.RunAsync(
                "custom",
                idleSeconds: 0,
                viaGateway: false,
                customCommand: "echo OK")).ConfigureAwait(true);
            CanaryStatusText = report.Summary;
        }
        catch (Exception ex)
        {
            CanaryStatusText = $"Canary audit failed: {ex.Message}";
        }
        finally
        {
            IsCanaryRunning = false;
        }
    }
}
