// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Core.Protection;
using LockTier.Presentation;
using LockTier.Presentation.Scanning;

namespace LockTier.UI.Avalonia;

public sealed partial class DeepScannerPageViewModel : PageViewModel, IDisposable
{
    private static readonly JsonSerializerOptions ReportJsonOptions = new() { WriteIndented = true };
    private readonly DeepFileScannerEngine _engine;
    private readonly bool _ownsEngine;
    private readonly IUserInteraction _ui;
    private readonly Func<string, Task<bool>>? _quarantineHandler;
    private readonly Func<string, Task<bool>>? _blockOutboundHandler;
    private readonly Action<string>? _allowBenignSha256Handler;
    private readonly Func<string, Task<string?>>? _vtHashLookupHandler;
    private readonly Func<bool> _isEmberLoadedProvider;

    private readonly List<DeepScanFindingRow> _allFindings = new();
    private CancellationTokenSource? _scanCts;
    private bool _disposed;

    public DeepScannerPageViewModel(
        IUserInteraction? ui = null,
        NeuralGuardClient? neuralClient = null,
        DeepFileScannerEngine? engine = null,
        Func<string, Task<bool>>? quarantineHandler = null,
        Func<string, Task<bool>>? blockOutboundHandler = null,
        Action<string>? allowBenignSha256Handler = null,
        Func<string, Task<string?>>? vtHashLookupHandler = null,
        Func<bool>? isEmberLoadedProvider = null)
        : base("Deep Scanner", "Zero-key local YARA-X, lazy EMBER2024 ML (0 MB idle), CIRCL NSRL, native OS AV & OSV.dev CVE scanner — files never leave this device.", "S")
    {
        _ui = ui ?? new NullUserInteraction();
        _ownsEngine = engine is null;
        _engine = engine ?? new DeepFileScannerEngine(neuralClient: neuralClient);
        _quarantineHandler = quarantineHandler;
        _blockOutboundHandler = blockOutboundHandler;
        _allowBenignSha256Handler = allowBenignSha256Handler;
        _vtHashLookupHandler = vtHashLookupHandler;
        _isEmberLoadedProvider = isEmberLoadedProvider ?? (() => neuralClient?.LastEmberLoaded ?? false);
    }

    public ObservableCollection<DeepScanFindingRow> FilteredFindings { get; } = new();

    [ObservableProperty]
    private DeepScanFindingRow? _selectedFinding;

    [ObservableProperty]
    private string _searchQuery = string.Empty;

    [ObservableProperty]
    private string _verdictFilter = "All";

    [ObservableProperty]
    private bool _isScanning;

    [ObservableProperty]
    private string _statusMessage = "Ready. Drop any file or folder, or pick an action above to run a zero-key deep scan.";

    [ObservableProperty]
    private bool _enableYaraAndEmber = true;

    [ObservableProperty]
    private bool _enableCirclNsrl = true;

    [ObservableProperty]
    private bool _enableOsAv = true;

    [ObservableProperty]
    private bool _enableOsv = true;

    public bool HasFindings => FilteredFindings.Count > 0;
    public bool HasNoFindings => FilteredFindings.Count == 0;
    public bool HasSelectedFinding => SelectedFinding is not null;
    public bool HasNoSelectedFinding => SelectedFinding is null;

    public bool IsFilterAll => VerdictFilter == "All";
    public bool IsFilterMalicious => VerdictFilter == "Malicious";
    public bool IsFilterSuspicious => VerdictFilter == "Suspicious";
    public bool IsFilterVulnerable => VerdictFilter == "CVE";
    public bool IsFilterKnownGood => VerdictFilter == "Known Good";
    public bool IsFilterClean => VerdictFilter == "Clean";

    public string EmberChipText => _isEmberLoadedProvider()
        ? "EMBER2024: Active"
        : "EMBER2024: Idle 0 MB";

    public bool CanKillSelectedProcess =>
        SelectedFinding is { ProcessId: > 0 } &&
        !ProtectedProcesses.IsOwnLockTierBinary(SelectedFinding.TargetPath, SelectedFinding.ProcessId ?? 0) &&
        !ProtectedProcesses.IsCriticalSystemProcess(SelectedFinding.DisplayName, SelectedFinding.TargetPath);

    public bool CanQuarantineSelectedFile =>
        SelectedFinding is { TargetKind: not DeepScanTargetKind.Dependency } &&
        !string.IsNullOrWhiteSpace(SelectedFinding.TargetPath) &&
        File.Exists(SelectedFinding.TargetPath) &&
        !ProtectedProcesses.IsOwnLockTierBinary(SelectedFinding.TargetPath, SelectedFinding.ProcessId ?? 0) &&
        !ProtectedProcesses.IsCriticalSystemProcess(SelectedFinding.DisplayName, SelectedFinding.TargetPath);

    public bool CanBlockSelectedOutbound =>
        SelectedFinding is { TargetKind: not DeepScanTargetKind.Dependency } &&
        !string.IsNullOrWhiteSpace(SelectedFinding.TargetPath);

    public bool CanMarkSelectedBenign =>
        SelectedFinding is not null &&
        (!string.IsNullOrWhiteSpace(SelectedFinding.Sha256) || !string.IsNullOrWhiteSpace(SelectedFinding.TargetPath));

    partial void OnSearchQueryChanged(string value) => ApplyFilters();

    partial void OnVerdictFilterChanged(string value)
    {
        OnPropertyChanged(nameof(IsFilterAll));
        OnPropertyChanged(nameof(IsFilterMalicious));
        OnPropertyChanged(nameof(IsFilterSuspicious));
        OnPropertyChanged(nameof(IsFilterVulnerable));
        OnPropertyChanged(nameof(IsFilterKnownGood));
        OnPropertyChanged(nameof(IsFilterClean));
        ApplyFilters();
    }

    partial void OnSelectedFindingChanged(DeepScanFindingRow? value)
    {
        OnPropertyChanged(nameof(HasSelectedFinding));
        OnPropertyChanged(nameof(HasNoSelectedFinding));
        OnPropertyChanged(nameof(CanKillSelectedProcess));
        OnPropertyChanged(nameof(CanQuarantineSelectedFile));
        OnPropertyChanged(nameof(CanBlockSelectedOutbound));
        OnPropertyChanged(nameof(CanMarkSelectedBenign));
    }

    [RelayCommand]
    private void SetVerdictFilter(string? filter)
    {
        VerdictFilter = string.IsNullOrWhiteSpace(filter) ? "All" : filter;
    }

    [RelayCommand]
    private void StopScan()
    {
        try
        {
            _scanCts?.Cancel();
        }
        catch
        {
        }
    }

    public async Task<DeepScanFindingRow?> ScanSingleFileAsync(
        string filePath,
        int? processId = null,
        string? processName = null,
        string? entityId = null)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return null;
        }

        _scanCts?.Cancel();
        _scanCts = new CancellationTokenSource();
        var ct = _scanCts.Token;

        SetBusy(true, $"Scanning {Path.GetFileName(filePath)}…");
        try
        {
            var result = await Task.Run(
                () => _engine.ScanFileAsync(filePath, BuildOptions(entityId, processId, processName), ct),
                ct).ConfigureAwait(false);
            var row = DeepScanFindingRow.FromResult(result);
            AddOrReplaceFindings([row], selectFirst: true);
            SetBusy(false, $"Scan complete: {row.DisplayName} — {row.VerdictLabel} ({row.EngineChipsSummary}).");
            return row;
        }
        catch (OperationCanceledException)
        {
            SetBusy(false, "Scan cancelled.");
            return null;
        }
        finally
        {
            NotifyEmberChip();
        }
    }

    public async Task ScanFolderAsync(string folderPath)
    {
        if (string.IsNullOrWhiteSpace(folderPath) || !Directory.Exists(folderPath))
        {
            return;
        }

        _scanCts?.Cancel();
        _scanCts = new CancellationTokenSource();
        var ct = _scanCts.Token;

        SetBusy(true, $"Enumerating files in {folderPath}…");
        try
        {
            var files = await Task.Run(() =>
                Directory.EnumerateFiles(folderPath, "*", SearchOption.TopDirectoryOnly)
                    .Take(100)
                    .ToList(), ct).ConfigureAwait(false);

            var scanned = new List<DeepScanFindingRow>(files.Count);
            var idx = 0;
            foreach (var file in files)
            {
                ct.ThrowIfCancellationRequested();
                idx++;
                SetBusy(true, $"Scanning file {idx}/{files.Count}: {Path.GetFileName(file)}…");
                var res = await _engine.ScanFileAsync(file, BuildOptions(), ct).ConfigureAwait(false);
                scanned.Add(DeepScanFindingRow.FromResult(res));
            }

            AddOrReplaceFindings(scanned, selectFirst: true);
            SetBusy(false, $"Folder scan finished: {scanned.Count} file(s) inspected.");
        }
        catch (OperationCanceledException)
        {
            SetBusy(false, "Folder scan cancelled.");
        }
        finally
        {
            NotifyEmberChip();
        }
    }

    [RelayCommand]
    private async Task ScanRunningProcessesAsync()
    {
        _scanCts?.Cancel();
        _scanCts = new CancellationTokenSource();
        var ct = _scanCts.Token;

        SetBusy(true, "Enumerating running processes…");
        try
        {
            var targets = await Task.Run(() =>
            {
                var seenPaths = new HashSet<string>(
                    OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
                var list = new List<(int Pid, string Name, string Path)>();
                foreach (var p in Process.GetProcesses())
                {
                    try
                    {
                        var path = p.MainModule?.FileName;
                        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path) || !seenPaths.Add(path))
                        {
                            continue;
                        }

                        if (ProtectedProcesses.IsOwnLockTierBinary(path, p.Id))
                        {
                            continue;
                        }

                        list.Add((p.Id, p.ProcessName, path));
                        if (list.Count >= 60)
                        {
                            break;
                        }
                    }
                    catch
                    {
                    }
                    finally
                    {
                        p.Dispose();
                    }
                }

                return list;
            }, ct).ConfigureAwait(false);

            var scanned = new List<DeepScanFindingRow>(targets.Count);
            var idx = 0;
            foreach (var (pid, name, path) in targets)
            {
                ct.ThrowIfCancellationRequested();
                idx++;
                SetBusy(true, $"Scanning process {idx}/{targets.Count}: {name} (PID {pid})…");
                var res = await _engine.ScanFileAsync(path, BuildOptions(processId: pid, processName: name), ct).ConfigureAwait(false);
                scanned.Add(DeepScanFindingRow.FromResult(res));
            }

            AddOrReplaceFindings(scanned, selectFirst: true);
            SetBusy(false, $"Process scan complete: {scanned.Count} unique executable(s) inspected.");
        }
        catch (OperationCanceledException)
        {
            SetBusy(false, "Process scan cancelled.");
        }
        finally
        {
            NotifyEmberChip();
        }
    }

    public async Task ScanProjectDependenciesAsync(string projectPath)
    {
        if (string.IsNullOrWhiteSpace(projectPath))
        {
            return;
        }

        _scanCts?.Cancel();
        _scanCts = new CancellationTokenSource();
        var ct = _scanCts.Token;

        SetBusy(true, $"Scanning lockfiles in {projectPath} via OSV.dev…");
        try
        {
            var results = await _engine.ScanDependenciesAsync(projectPath, ct).ConfigureAwait(false);
            var rows = results.Select(DeepScanFindingRow.FromResult).ToList();
            AddOrReplaceFindings(rows, selectFirst: true);
            var vulns = rows.Count(r => r.Verdict == DeepScanVerdict.Vulnerable);
            SetBusy(false, vulns == 0
                ? $"Dependency scan complete: 0 vulnerabilities in {projectPath}."
                : $"Dependency scan complete: {vulns} vulnerability finding(s) in {projectPath}.");
        }
        catch (OperationCanceledException)
        {
            SetBusy(false, "Dependency scan cancelled.");
        }
    }

    public async Task HandleDroppedPathsAsync(IEnumerable<string> paths)
    {
        foreach (var path in paths)
        {
            if (File.Exists(path))
            {
                await ScanSingleFileAsync(path).ConfigureAwait(false);
            }
            else if (Directory.Exists(path))
            {
                await ScanFolderAsync(path).ConfigureAwait(false);
            }
        }
    }

    [RelayCommand]
    private async Task QuarantineSelectedAsync()
    {
        var item = SelectedFinding;
        if (item is null || !CanQuarantineSelectedFile)
        {
            return;
        }

        if (!await _ui.ConfirmAsync("Quarantine file", $"Move '{item.TargetPath}' into LockTier's Safe Quarantine Vault?", "Quarantine", destructive: true, CancellationToken.None).ConfigureAwait(false))
        {
            return;
        }

        if (_quarantineHandler is not null)
        {
            var ok = await _quarantineHandler(item.TargetPath).ConfigureAwait(false);
            SetStatus(ok
                ? $"Quarantined: {item.DisplayName}"
                : $"Could not quarantine: {item.DisplayName}");
        }
    }

    [RelayCommand]
    private async Task BlockSelectedOutboundAsync()
    {
        var item = SelectedFinding;
        if (item is null || !CanBlockSelectedOutbound)
        {
            return;
        }

        if (!await _ui.ConfirmAsync("Block outbound traffic", $"Create a Layer 01 Firewall outbound block rule for '{item.TargetPath}'?", "Block", destructive: true, CancellationToken.None).ConfigureAwait(false))
        {
            return;
        }

        if (_blockOutboundHandler is not null)
        {
            var ok = await _blockOutboundHandler(item.TargetPath).ConfigureAwait(false);
            SetStatus(ok
                ? $"Blocked outbound firewall traffic for {item.DisplayName}."
                : $"Could not add firewall block for {item.DisplayName}.");
        }
    }

    [RelayCommand]
    private async Task KillSelectedProcessAsync()
    {
        var item = SelectedFinding;
        if (item is null || !CanKillSelectedProcess || item.ProcessId is not > 0)
        {
            return;
        }

        if (!await _ui.ConfirmAsync("Terminate process", $"Terminate process '{item.DisplayName}' (PID {item.ProcessId})?", "Kill Process", destructive: true, CancellationToken.None).ConfigureAwait(false))
        {
            return;
        }

        try
        {
            using var proc = Process.GetProcessById(item.ProcessId.Value);
            proc.Kill(entireProcessTree: false);
            SetStatus($"Terminated PID {item.ProcessId.Value} ({item.DisplayName}).");
        }
        catch (Exception ex)
        {
            SetStatus($"Could not terminate PID {item.ProcessId.Value}: {ex.Message}");
        }
    }

    [RelayCommand]
    private void MarkSelectedBenign()
    {
        var item = SelectedFinding;
        if (item is null || !CanMarkSelectedBenign)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(item.Sha256))
        {
            _allowBenignSha256Handler?.Invoke(item.Sha256);
        }

        // Immediately remove from active findings list on the left!
        RunOnUi(() =>
        {
            _allFindings.Remove(item);
            FilteredFindings.Remove(item);
            SelectedFinding = FilteredFindings.FirstOrDefault();
            OnPropertyChanged(nameof(HasFindings));
            OnPropertyChanged(nameof(HasNoFindings));
            StatusMessage = $"Marked benign & allowlisted SHA-256 for {item.DisplayName}.";
        });
    }

    [RelayCommand]
    private async Task CheckSelectedVirusTotalAsync()
    {
        var item = SelectedFinding;
        if (item is null || string.IsNullOrWhiteSpace(item.Sha256) || _vtHashLookupHandler is null)
        {
            SetStatus("Configure an optional VirusTotal API key under Integrations -> Feeds & API Keys to enable VT hash lookups.");
            return;
        }

        SetStatus($"Checking SHA-256 on VirusTotal for {item.DisplayName}…");
        var summary = await _vtHashLookupHandler(item.Sha256).ConfigureAwait(false);
        SetStatus(string.IsNullOrWhiteSpace(summary)
            ? "VirusTotal hash lookup returned no result."
            : $"VirusTotal: {summary}");
    }

    [RelayCommand]
    private async Task CopySelectedJsonReportAsync()
    {
        var item = SelectedFinding;
        if (item is null)
        {
            return;
        }

        var json = JsonSerializer.Serialize(item.RawResult, ReportJsonOptions);
        await _ui.CopyTextAsync(json, CancellationToken.None).ConfigureAwait(false);
        SetStatus($"Copied JSON report for {item.DisplayName} to clipboard.");
    }

    private DeepScanOptions BuildOptions(string? entityId = null, int? processId = null, string? processName = null) => new()
    {
        EnableCirclNsrl = EnableCirclNsrl,
        EnableYaraAndEmber = EnableYaraAndEmber,
        EnableOsAv = EnableOsAv,
        EntityId = entityId,
        ProcessId = processId,
        ProcessName = processName,
    };

    private void AddOrReplaceFindings(List<DeepScanFindingRow> newRows, bool selectFirst)
    {
        RunOnUi(() =>
        {
            for (var i = newRows.Count - 1; i >= 0; i--)
            {
                var row = newRows[i];
                _allFindings.RemoveAll(existing =>
                    string.Equals(existing.TargetPath, row.TargetPath, StringComparison.OrdinalIgnoreCase) &&
                    existing.TargetKind == row.TargetKind &&
                    string.Equals(existing.DisplayName, row.DisplayName, StringComparison.OrdinalIgnoreCase));
                _allFindings.Insert(0, row);
            }

            if (_allFindings.Count > 500)
            {
                _allFindings.RemoveRange(500, _allFindings.Count - 500);
            }

            ApplyFiltersCore();
            if (selectFirst && newRows.Count > 0)
            {
                SelectedFinding = FilteredFindings.FirstOrDefault(r => r.Id == newRows[0].Id)
                    ?? FilteredFindings.FirstOrDefault();
            }
        });
    }

    private void ApplyFilters() => RunOnUi(ApplyFiltersCore);

    private void ApplyFiltersCore()
    {
        var q = SearchQuery?.Trim() ?? string.Empty;
        FilteredFindings.Clear();

        foreach (var row in _allFindings)
        {
            var matchesVerdict = VerdictFilter switch
            {
                "Malicious" => row.Verdict == DeepScanVerdict.Malicious,
                "Suspicious" => row.Verdict == DeepScanVerdict.Suspicious,
                "CVE" => row.Verdict == DeepScanVerdict.Vulnerable,
                "Known Good" => row.Verdict == DeepScanVerdict.KnownGood,
                "Clean" => row.Verdict == DeepScanVerdict.Clean,
                _ => true,
            };
            if (!matchesVerdict)
            {
                continue;
            }

            if (!string.IsNullOrEmpty(q) && !row.MatchesQuery(q))
            {
                continue;
            }

            FilteredFindings.Add(row);
        }

        if (SelectedFinding is null || !FilteredFindings.Contains(SelectedFinding))
        {
            SelectedFinding = FilteredFindings.FirstOrDefault();
        }

        OnPropertyChanged(nameof(HasFindings));
        OnPropertyChanged(nameof(HasNoFindings));
    }

    private void SetBusy(bool scanning, string message) =>
        RunOnUi(() =>
        {
            IsScanning = scanning;
            StatusMessage = message;
        });

    private void SetStatus(string message) =>
        RunOnUi(() => StatusMessage = message);

    private void NotifyEmberChip() =>
        RunOnUi(() => OnPropertyChanged(nameof(EmberChipText)));

    private static void RunOnUi(Action action)
    {
        if (global::Avalonia.Application.Current is null || Dispatcher.UIThread.CheckAccess())
        {
            action();
        }
        else
        {
            Dispatcher.UIThread.Invoke(action);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _scanCts?.Cancel();
        _scanCts?.Dispose();
        if (_ownsEngine)
        {
            _engine.Dispose();
        }
    }
}

public sealed class DeepScanFindingRow
{
    public required DeepScanResult RawResult { get; init; }
    public string Id => RawResult.Id;
    public DeepScanVerdict Verdict => RawResult.Verdict;
    public DeepScanTargetKind TargetKind => RawResult.TargetKind;
    public string DisplayName => RawResult.DisplayName;
    public string TargetPath => RawResult.TargetPath;
    public string Sha256 => RawResult.Sha256;
    public int? ProcessId => RawResult.ProcessId;
    public string EngineChipsSummary => RawResult.EngineChipsSummary;
    public string Explanation => RawResult.Explanation;
    public string TimestampText => RawResult.ScannedUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);

    public string VerdictLabel => Verdict switch
    {
        DeepScanVerdict.Malicious => "MALICIOUS",
        DeepScanVerdict.Suspicious => "SUSPICIOUS",
        DeepScanVerdict.Vulnerable => "CVE",
        DeepScanVerdict.KnownGood => "KNOWN GOOD",
        DeepScanVerdict.Clean => "CLEAN",
        _ => "ERROR",
    };

    public bool IsVerdictCritical => Verdict is DeepScanVerdict.Malicious or DeepScanVerdict.Vulnerable;
    public bool IsVerdictWarn => Verdict is DeepScanVerdict.Suspicious or DeepScanVerdict.Error;
    public bool IsVerdictGood => Verdict is DeepScanVerdict.KnownGood or DeepScanVerdict.Clean;

    public string SignatureRowText => string.IsNullOrWhiteSpace(Sha256)
        ? RawResult.SignatureSummary
        : $"{RawResult.SignatureSummary} · SHA-256: {Sha256[..Math.Min(16, Sha256.Length)]}…";

    public string NsrlRowText => RawResult.Nsrl?.Summary ?? "Not queried";

    public string YaraRowText
    {
        get
        {
            if (RawResult.Vulnerability is { } v)
            {
                return $"{v.VulnerabilityId} ({v.Severity}) · Fixed: {v.FixedVersion ?? "TBD"}";
            }

            if (RawResult.NeuralStatic is null)
            {
                return "Sidecar not running (skipped)";
            }

            if (RawResult.NeuralStatic.YaraMatches.Count == 0)
            {
                return $"0 rule matches ({RawResult.NeuralStatic.YaraRulesSource})";
            }

            return string.Join(", ", RawResult.NeuralStatic.YaraMatches.Select(m =>
                m.Tags.Count > 0 ? $"{m.Rule} [{string.Join(",", m.Tags)}]" : m.Rule));
        }
    }

    public string EmberRowText
    {
        get
        {
            if (RawResult.Vulnerability is { } v)
            {
                return $"Affected range: {v.AffectedRange ?? v.PackageVersion}";
            }

            if (RawResult.NeuralStatic is null)
            {
                return "Not run";
            }

            var scoreText = RawResult.NeuralStatic.EmberScore.HasValue
                ? string.Format(CultureInfo.InvariantCulture, "Score {0:0.00} ({1})", RawResult.NeuralStatic.EmberScore.Value, RawResult.NeuralStatic.EmberModelVersion ?? "EMBER2024")
                : "EMBER2024 bundle not installed (static traits only)";
            if (RawResult.NeuralStatic.TopFeatures.Count == 0)
            {
                return scoreText;
            }

            return $"{scoreText} · {string.Join("; ", RawResult.NeuralStatic.TopFeatures.Take(3))}";
        }
    }

    public string OsAvAndNeuralRowText
    {
        get
        {
            var av = RawResult.OsAv?.Summary ?? "OS AV not run";
            var taint = RawResult.NeuralStatic?.TaintInjected == true
                ? " · Layer 13 CrossSurfaceTaint injected"
                : string.Empty;
            return av + taint;
        }
    }

    public bool MatchesQuery(string query) =>
        DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
        TargetPath.Contains(query, StringComparison.OrdinalIgnoreCase) ||
        Sha256.Contains(query, StringComparison.OrdinalIgnoreCase) ||
        EngineChipsSummary.Contains(query, StringComparison.OrdinalIgnoreCase) ||
        YaraRowText.Contains(query, StringComparison.OrdinalIgnoreCase) ||
        Explanation.Contains(query, StringComparison.OrdinalIgnoreCase);

    public static DeepScanFindingRow FromResult(DeepScanResult result) => new() { RawResult = result };
}
