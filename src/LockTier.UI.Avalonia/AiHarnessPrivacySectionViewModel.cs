// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Net.Http;
using System.Text.Json;
using Avalonia.Threading;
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

    public bool CanApply => Detected && !FlagsApplied;

    public bool CanRestore => HasBackup;

    public string ApplyButtonLabel => FlagsApplied ? "✓ Applied" : "Apply";

    public void Update(AiHarnessHygieneStatus status)
    {
        Detected = status.Detected;
        FlagsApplied = status.FlagsApplied;
        HasBackup = status.HasBackup;
        Summary = status.Summary;
        OnPropertyChanged(nameof(CanApply));
        OnPropertyChanged(nameof(CanRestore));
        OnPropertyChanged(nameof(ApplyButtonLabel));
    }
}

/// <summary>
/// Shared ViewModel section for Layer 02/08 reversible AI harness privacy hygiene,
/// Layer 04/09 passive binary watch, and passive canary audit. Never mutates user configs
/// automatically in the background and never installs a system MITM Root CA.
/// </summary>
public sealed partial class AiHarnessPrivacySectionViewModel : ObservableObject
{
    private static readonly HttpClient SharedGatewayStatsHttpClient = new()
    {
        Timeout = TimeSpan.FromSeconds(2),
    };

    private readonly AiHarnessPrivacyHygieneService _hygiene;
    private readonly AiHarnessBinaryWatcher _binaryWatcher;

    public AiHarnessPrivacySectionViewModel(
        AiHarnessPrivacyHygieneService? hygiene = null,
        AiHarnessBinaryWatcher? binaryWatcher = null)
    {
        _hygiene = hygiene ?? new AiHarnessPrivacyHygieneService();
        _binaryWatcher = binaryWatcher ?? new AiHarnessBinaryWatcher();
        RefreshHygiene();
        SelectedCanaryHarness = HygieneRows.FirstOrDefault(r => r.Detected && IsCanarySupportedHarness(r.HarnessId))?.HarnessId ?? "claude";
        // Low-priority non-blocking passive binary baseline check on startup
        _ = Task.Run(() =>
        {
            try
            {
                var scan = _binaryWatcher.Scan(initializeBaselineIfMissing: true);
                PostToUi(() =>
                {
                    HasBinaryAdvisory = scan.HasAdvisory;
                    BinaryWatchBadgeText = scan.HasAdvisory ? "ADVISORY" : "CLEAN";
                    BinaryWatchSummaryText = scan.Summary;
                });
            }
            catch
            {
            }
        });
    }

    private static void PostToUi(Action action)
    {
        if (Dispatcher.UIThread.CheckAccess())
        {
            action();
        }
        else
        {
            Dispatcher.UIThread.Post(action);
        }
    }

    public IReadOnlyList<string> CanaryHarnessOptions { get; } =
    [
        "claude", "opencode", "openchamber", "codex", "gemini", "antigravity",
        "cursor", "windsurf", "copilot", "cline", "kiro", "t3code", "deepseek", "zcode", "hermes"
    ];

    [ObservableProperty]
    private string _selectedCanaryHarness = "claude";

    [ObservableProperty]
    private long _gatewayTelemetrySinkholed;

    [ObservableProperty]
    private long _gatewayDeviceChecksBlocked;

    public string GatewayPrivacyCountersText =>
        $"Gateway Shield: {GatewayTelemetrySinkholed} telemetry sinkholed (HTTP 204) · {GatewayDeviceChecksBlocked} device-check blocked (HTTP 403)";

    partial void OnGatewayTelemetrySinkholedChanged(long value) => OnPropertyChanged(nameof(GatewayPrivacyCountersText));
    partial void OnGatewayDeviceChecksBlockedChanged(long value) => OnPropertyChanged(nameof(GatewayPrivacyCountersText));

    public void UpdateGatewayPrivacyCounters(long telemetrySinkholed, long deviceChecksBlocked)
    {
        PostToUi(() =>
        {
            GatewayTelemetrySinkholed = telemetrySinkholed;
            GatewayDeviceChecksBlocked = deviceChecksBlocked;
        });
    }

    /// <summary>
    /// Reads live telemetry-sinkhole and device-check-block counters from the local loopback
    /// LockTier AI Security Gateway <c>/_locktier/health</c> endpoint and updates the UI counters.
    /// </summary>
    public async Task<bool> RefreshGatewayPrivacyCountersAsync(
        string? gatewayBaseUrl = null,
        HttpClient? httpClient = null,
        CancellationToken cancellationToken = default)
    {
        var baseText = string.IsNullOrWhiteSpace(gatewayBaseUrl)
            ? "http://127.0.0.1:8787/"
            : gatewayBaseUrl.Trim();
        if (!Uri.TryCreate(baseText, UriKind.Absolute, out var baseUri) ||
            !baseUri.IsLoopback ||
            !string.Equals(baseUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var healthUri = new Uri(baseUri, "/_locktier/health");
        try
        {
            var client = httpClient ?? SharedGatewayStatsHttpClient;
            using var response = await client
                .GetAsync(healthUri, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return false;
            }

            var json = await LockTier.Contracts.Http.BoundedHttpContentReader
                .ReadStringBoundedAsync(response, LockTier.Contracts.Http.BoundedHttpContentReader.DefaultJsonMaxBytes, cancellationToken)
                .ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("stats", out var stats) ||
                stats.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            var telemetry = ReadCounter(stats, "TelemetrySinkholed", "telemetrySinkholed", "telemetry_sinkholed");
            var deviceChecks = ReadCounter(stats, "DeviceChecksBlocked", "deviceChecksBlocked", "device_checks_blocked");
            UpdateGatewayPrivacyCounters(telemetry, deviceChecks);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static long ReadCounter(JsonElement obj, params string[] names)
    {
        foreach (var name in names)
        {
            if (obj.TryGetProperty(name, out var prop) && prop.TryGetInt64(out var val))
            {
                return Math.Max(0, val);
            }
        }

        return 0;
    }

    private static bool IsCanarySupportedHarness(string harnessId) =>
        harnessId is "claude" or "opencode" or "openchamber" or "codex" or "gemini" or "antigravity"
            or "cursor" or "windsurf" or "copilot" or "cline" or "kiro" or "t3code" or "deepseek" or "zcode" or "hermes";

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
        RefreshHygiene();
        HygieneStatusText = res.Message;
    }

    [RelayCommand]
    private void RestoreHarness(AiHarnessHygieneRow? row)
    {
        if (row is null)
        {
            return;
        }

        var res = _hygiene.Restore(row.HarnessId);
        RefreshHygiene();
        HygieneStatusText = res.Message;
    }

    [RelayCommand]
    private async Task ScanBinariesAsync()
    {
        try
        {
            var scan = await Task.Run(() => _binaryWatcher.Scan(initializeBaselineIfMissing: true)).ConfigureAwait(true);
            HasBinaryAdvisory = scan.HasAdvisory;
            BinaryWatchBadgeText = scan.HasAdvisory ? "ADVISORY" : "CLEAN";
            BinaryWatchSummaryText = scan.Summary;
        }
        catch (Exception ex)
        {
            HasBinaryAdvisory = true;
            BinaryWatchBadgeText = "ERROR";
            BinaryWatchSummaryText = $"Binary scan failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task AcceptBaselineAsync()
    {
        try
        {
            var accepted = await Task.Run(() => _binaryWatcher.AcceptBaseline()).ConfigureAwait(true);
            HasBinaryAdvisory = false;
            BinaryWatchBadgeText = "CLEAN";
            BinaryWatchSummaryText = accepted.Summary;
        }
        catch (Exception ex)
        {
            HasBinaryAdvisory = true;
            BinaryWatchBadgeText = "ERROR";
            BinaryWatchSummaryText = $"Accept baseline failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task RunCanaryAuditAsync(string? harnessOverride = null)
    {
        if (IsCanaryRunning)
        {
            return;
        }

        var targetHarness = !string.IsNullOrWhiteSpace(harnessOverride)
            ? harnessOverride.Trim().ToLowerInvariant()
            : (string.IsNullOrWhiteSpace(SelectedCanaryHarness) ? "claude" : SelectedCanaryHarness.Trim().ToLowerInvariant());

        IsCanaryRunning = true;
        CanaryStatusText = $"Running 15s passive canary audit for '{targetHarness}' (zero MITM Root CA)…";
        try
        {
            var report = await Task.Run(() => AiHarnessCanaryInspector.RunAsync(
                targetHarness,
                idleSeconds: 15,
                viaGateway: false)).ConfigureAwait(true);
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
