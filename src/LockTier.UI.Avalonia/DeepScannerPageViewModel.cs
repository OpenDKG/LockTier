// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Core.Protection;
using LockTier.Presentation;
using LockTier.Presentation.Scanning;

namespace LockTier.UI.Avalonia;

public sealed partial class DeepScannerPageViewModel : PageViewModel, IDisposable
{
    private static readonly JsonSerializerOptions ReportJsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };
    private readonly DeepFileScannerEngine _engine;
    private readonly bool _ownsEngine;
    private readonly IUserInteraction _ui;
    private readonly Func<string, Task<(bool Success, string Message)>>? _quarantineHandler;
    private readonly Func<string, Task<bool>>? _blockOutboundHandler;
    private readonly Action<string>? _allowBenignSha256Handler;
    private readonly Action<string, string>? _allowBenignFileHandler;
    private readonly Func<string, Task<string?>>? _vtHashLookupHandler;
    private readonly Func<string, bool>? _isAllowedSha256;
    private readonly Func<bool> _isEmberLoadedProvider;

    /// <summary>
    /// Internal test seam for verifying PID-reuse TOCTOU checks without spawning/killing real OS processes.
    /// Returns (Found, LivePid, LiveProcessName, LiveExePath, LiveStartTimeUtc, KillAction).
    /// </summary>
    internal Func<int, (bool Found, int LivePid, string LiveName, string? LivePath, DateTime? LiveStartTimeUtc, Action Kill)>? ProcessLookupOverrideForTests { get; set; }

    private readonly List<DeepScanFindingRow> _allFindings = new();
    private readonly object _scanCtsLock = new();
    private CancellationTokenSource? _scanCts;
    private volatile bool _lastScanWasCancelled;
    private volatile bool _disposed;

    public DeepScannerPageViewModel(
        IUserInteraction? ui = null,
        NeuralGuardClient? neuralClient = null,
        DeepFileScannerEngine? engine = null,
        Func<string, Task<(bool Success, string Message)>>? quarantineHandler = null,
        Func<string, Task<bool>>? blockOutboundHandler = null,
        Action<string>? allowBenignSha256Handler = null,
        Func<string, Task<string?>>? vtHashLookupHandler = null,
        Func<bool>? isEmberLoadedProvider = null,
        Action<string, string>? allowBenignFileHandler = null,
        Func<string, bool>? isAllowedSha256 = null)
        : base("Deep Scanner", "Zero-key local YARA-X, lazy EMBER2024 ML (0 MB idle), CIRCL NSRL, native OS AV & OSV.dev CVE scanner — files never leave this device.", "S")
    {
        _ui = ui ?? new NullUserInteraction();
        _ownsEngine = engine is null;
        _engine = engine ?? new DeepFileScannerEngine(neuralClient: neuralClient, isAllowedSha256: isAllowedSha256);
        if (engine is not null && isAllowedSha256 is not null && engine.IsAllowedSha256 is null)
        {
            engine.IsAllowedSha256 = isAllowedSha256;
        }
        _quarantineHandler = quarantineHandler;
        _blockOutboundHandler = blockOutboundHandler;
        _allowBenignSha256Handler = allowBenignSha256Handler;
        _allowBenignFileHandler = allowBenignFileHandler;
        _vtHashLookupHandler = vtHashLookupHandler;
        _isAllowedSha256 = isAllowedSha256;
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
    public bool CanClearFindings => _allFindings.Count > 0 && !IsScanning;
    public string FindingsHeaderText => _allFindings.Count == 0
        ? "Scan Findings (drop files or folders anywhere)"
        : $"Scan Findings ({FilteredFindings.Count}/{_allFindings.Count})";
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
        SelectedFinding is { ProcessId: > 0, IsProcessKilled: false } &&
        SelectedFinding.ProcessId != Environment.ProcessId &&
        !ProtectedProcesses.IsOwnLockTierBinary(SelectedFinding.TargetPath, SelectedFinding.ProcessId ?? 0) &&
        !ProtectedProcesses.IsCriticalSystemProcess(SelectedFinding.DisplayName, SelectedFinding.TargetPath);

    public bool CanQuarantineSelectedFile =>
        SelectedFinding is { TargetKind: not DeepScanTargetKind.Dependency } &&
        !string.IsNullOrWhiteSpace(SelectedFinding.TargetPath) &&
        File.Exists(SelectedFinding.TargetPath) &&
        !LocalQuarantineStore.IsProtectedSystemPath(SelectedFinding.TargetPath) &&
        !ProtectedProcesses.IsOwnLockTierBinary(SelectedFinding.TargetPath, SelectedFinding.ProcessId ?? 0) &&
        !ProtectedProcesses.IsCriticalSystemProcess(SelectedFinding.DisplayName, SelectedFinding.TargetPath);

    public bool CanBlockSelectedOutbound =>
        SelectedFinding is { TargetKind: not DeepScanTargetKind.Dependency } &&
        !string.IsNullOrWhiteSpace(SelectedFinding.TargetPath);

    public bool CanMarkSelectedBenign =>
        SelectedFinding is not null &&
        !string.IsNullOrWhiteSpace(SelectedFinding.Sha256);

    public bool CanCheckSelectedVirusTotal =>
        SelectedFinding is not null &&
        !string.IsNullOrWhiteSpace(SelectedFinding.Sha256);

    internal void ReportUiError(string message) =>
        SetStatus($"Scanner error: {message}");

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
        OnPropertyChanged(nameof(CanCheckSelectedVirusTotal));
    }

    partial void OnIsScanningChanged(bool value)
    {
        OnPropertyChanged(nameof(CanClearFindings));
    }

    [RelayCommand]
    private void ClearResults()
    {
        if (IsScanning)
        {
            return;
        }

        RunOnUi(() =>
        {
            _allFindings.Clear();
            FilteredFindings.Clear();
            SelectedFinding = null;
            SearchQuery = string.Empty;
            VerdictFilter = "All";
            OnPropertyChanged(nameof(HasFindings));
            OnPropertyChanged(nameof(HasNoFindings));
            OnPropertyChanged(nameof(CanClearFindings));
            OnPropertyChanged(nameof(FindingsHeaderText));
            StatusMessage = "Findings cleared. Ready for a new scan.";
        });
    }

    [RelayCommand]
    private void SetVerdictFilter(string? filter)
    {
        VerdictFilter = string.IsNullOrWhiteSpace(filter) ? "All" : filter;
    }

    [RelayCommand]
    private void StopScan()
    {
        CancellationTokenSource? current;
        lock (_scanCtsLock)
        {
            current = _scanCts;
            if (current is not null)
            {
                _lastScanWasCancelled = true;
            }
        }

        try
        {
            current?.Cancel();
        }
        catch
        {
        }
    }

    private CancellationTokenSource BeginNewScan()
    {
        var next = new CancellationTokenSource();
        CancellationTokenSource? previous;
        lock (_scanCtsLock)
        {
            previous = _scanCts;
            _scanCts = next;
            _lastScanWasCancelled = false;
        }

        if (previous is not null)
        {
            try
            {
                previous.Cancel();
            }
            catch
            {
            }
        }

        return next;
    }

    private bool IsCurrentScan(CancellationTokenSource localCts)
    {
        lock (_scanCtsLock)
        {
            return ReferenceEquals(_scanCts, localCts);
        }
    }

    private async Task EndScanAsync(CancellationTokenSource localCts, string? finalStatus)
    {
        var wasCurrent = false;
        lock (_scanCtsLock)
        {
            if (ReferenceEquals(_scanCts, localCts))
            {
                _scanCts = null;
                wasCurrent = true;
            }
        }

        if (wasCurrent)
        {
            await RunOnUiAsync(() =>
            {
                bool stillNoActiveScan;
                lock (_scanCtsLock)
                {
                    stillNoActiveScan = _scanCts is null;
                }

                if (stillNoActiveScan)
                {
                    IsScanning = false;
                    if (finalStatus is not null)
                    {
                        StatusMessage = finalStatus;
                    }
                }
            }).ConfigureAwait(false);
        }

        try
        {
            localCts.Dispose();
        }
        catch
        {
        }
    }

    public async Task<DeepScanFindingRow?> ScanSingleFileAsync(
        string filePath,
        int? processId = null,
        string? processName = null,
        string? entityId = null,
        DateTime? processStartTimeUtc = null)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return null;
        }

        var localCts = BeginNewScan();
        var ct = localCts.Token;
        string? finalStatus = null;

        try
        {
            await SetBusyIfCurrentAsync(localCts, $"Scanning {Path.GetFileName(filePath)}…").ConfigureAwait(false);
            var result = await Task.Run(
                () => _engine.ScanFileAsync(filePath, BuildOptions(entityId, processId, processName), ct),
                ct).ConfigureAwait(false);
            result = ApplyUserAllowlistIfNeeded(result);
            var row = DeepScanFindingRow.FromResult(result, processStartTimeUtc);
            await AddOrReplaceFindingsAsync([row], selectFirst: true).ConfigureAwait(false);
            finalStatus = $"Scan complete: {row.DisplayName} — {row.VerdictLabel} ({row.EngineChipsSummary}).";
            return row;
        }
        catch (OperationCanceledException)
        {
            if (IsCurrentScan(localCts))
            {
                _lastScanWasCancelled = true;
            }
            finalStatus = "Scan cancelled.";
            return null;
        }
        catch (Exception ex)
        {
            finalStatus = $"Scan failed: {ex.Message}";
            return null;
        }
        finally
        {
            await EndScanAsync(localCts, finalStatus).ConfigureAwait(false);
            NotifyEmberChip();
        }
    }

    public async Task ScanFolderAsync(string folderPath)
    {
        if (string.IsNullOrWhiteSpace(folderPath) || !Directory.Exists(folderPath))
        {
            return;
        }

        var localCts = BeginNewScan();
        var ct = localCts.Token;
        string? finalStatus = null;

        try
        {
            await SetBusyIfCurrentAsync(localCts, $"Enumerating files in {folderPath}…").ConfigureAwait(false);
            var files = await Task.Run(() =>
                Directory.EnumerateFiles(folderPath, "*", SearchOption.TopDirectoryOnly)
                    .Take(100)
                    .ToList(), ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();

            var scanned = new List<DeepScanFindingRow>(files.Count);
            var idx = 0;
            foreach (var file in files)
            {
                ct.ThrowIfCancellationRequested();
                idx++;
                SetBusyIfCurrent(localCts, $"Scanning file {idx}/{files.Count}: {Path.GetFileName(file)}…");

                var res = ApplyUserAllowlistIfNeeded(await _engine.ScanFileAsync(file, BuildOptions(), ct).ConfigureAwait(false));
                scanned.Add(DeepScanFindingRow.FromResult(res));
            }

            await AddOrReplaceFindingsAsync(scanned, selectFirst: true).ConfigureAwait(false);
            finalStatus = $"Folder scan finished: {scanned.Count} file(s) inspected.";
        }
        catch (OperationCanceledException)
        {
            if (IsCurrentScan(localCts))
            {
                _lastScanWasCancelled = true;
            }
            finalStatus = "Folder scan cancelled.";
        }
        catch (Exception ex)
        {
            finalStatus = $"Folder scan failed: {ex.Message}";
        }
        finally
        {
            await EndScanAsync(localCts, finalStatus).ConfigureAwait(false);
            NotifyEmberChip();
        }
    }

    [RelayCommand]
    private async Task ScanRunningProcessesAsync()
    {
        var localCts = BeginNewScan();
        var ct = localCts.Token;
        string? finalStatus = null;

        try
        {
            await SetBusyIfCurrentAsync(localCts, "Enumerating running processes…").ConfigureAwait(false);
            var targets = await Task.Run(() =>
            {
                var seenPaths = new HashSet<string>(
                    OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
                var list = new List<(int Pid, string Name, string Path, DateTime? StartTimeUtc)>();
                var procs = Process.GetProcesses();
                try
                {
                    foreach (var p in procs)
                    {
                        if (ct.IsCancellationRequested || list.Count >= 60)
                        {
                            break;
                        }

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

                            DateTime? startTimeUtc = null;
                            try
                            {
                                startTimeUtc = p.StartTime.ToUniversalTime();
                            }
                            catch
                            {
                            }

                            list.Add((p.Id, p.ProcessName, path, startTimeUtc));
                        }
                        catch
                        {
                        }
                    }
                }
                finally
                {
                    foreach (var p in procs)
                    {
                        try
                        {
                            p.Dispose();
                        }
                        catch
                        {
                        }
                    }
                }

                return list;
            }, ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();

            var scanned = new List<DeepScanFindingRow>(targets.Count);
            var idx = 0;
            foreach (var (pid, name, path, startTimeUtc) in targets)
            {
                ct.ThrowIfCancellationRequested();
                idx++;
                SetBusyIfCurrent(localCts, $"Scanning process {idx}/{targets.Count}: {name} (PID {pid})…");

                var res = ApplyUserAllowlistIfNeeded(await _engine.ScanFileAsync(path, BuildOptions(processId: pid, processName: name), ct).ConfigureAwait(false));
                scanned.Add(DeepScanFindingRow.FromResult(res, startTimeUtc));
            }

            await AddOrReplaceFindingsAsync(scanned, selectFirst: true, replaceTargetKind: DeepScanTargetKind.Process).ConfigureAwait(false);
            finalStatus = $"Process scan complete: {scanned.Count} unique executable(s) inspected.";
        }
        catch (OperationCanceledException)
        {
            if (IsCurrentScan(localCts))
            {
                _lastScanWasCancelled = true;
            }
            finalStatus = "Process scan cancelled.";
        }
        catch (Exception ex)
        {
            finalStatus = $"Process scan failed: {ex.Message}";
        }
        finally
        {
            await EndScanAsync(localCts, finalStatus).ConfigureAwait(false);
            NotifyEmberChip();
        }
    }

    public async Task ScanProjectDependenciesAsync(string projectPath)
    {
        if (string.IsNullOrWhiteSpace(projectPath))
        {
            return;
        }

        if (!EnableOsv)
        {
            await SetStatusAsync("OSV.dev dependency scanning is disabled. Enable the OSV.dev toggle above to scan project lockfiles.").ConfigureAwait(false);
            return;
        }

        var localCts = BeginNewScan();
        var ct = localCts.Token;
        string? finalStatus = null;

        try
        {
            await SetBusyIfCurrentAsync(localCts, $"Scanning lockfiles in {projectPath} via OSV.dev…").ConfigureAwait(false);
            var results = await Task.Run(
                () => _engine.ScanDependenciesAsync(projectPath, ct),
                ct).ConfigureAwait(false);
            var rows = results.Select(r => DeepScanFindingRow.FromResult(r)).ToList();
            await AddOrReplaceFindingsAsync(rows, selectFirst: true).ConfigureAwait(false);
            var vulns = rows.Count(r => r.Verdict == DeepScanVerdict.Vulnerable);
            finalStatus = vulns == 0
                ? $"Dependency scan complete: 0 vulnerabilities in {projectPath}."
                : $"Dependency scan complete: {vulns} vulnerability finding(s) in {projectPath}.";
        }
        catch (OperationCanceledException)
        {
            if (IsCurrentScan(localCts))
            {
                _lastScanWasCancelled = true;
            }
            finalStatus = "Dependency scan cancelled.";
        }
        catch (Exception ex)
        {
            finalStatus = $"Dependency scan failed: {ex.Message}";
        }
        finally
        {
            await EndScanAsync(localCts, finalStatus).ConfigureAwait(false);
        }
    }

    public async Task HandleDroppedPathsAsync(IEnumerable<string> paths)
    {
        foreach (var path in paths)
        {
            if (_disposed)
            {
                break;
            }

            if (File.Exists(path))
            {
                await ScanSingleFileAsync(path).ConfigureAwait(false);
            }
            else if (Directory.Exists(path))
            {
                await ScanFolderAsync(path).ConfigureAwait(false);
            }

            if (_lastScanWasCancelled || _disposed)
            {
                break;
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
            try
            {
                var (ok, message) = await Task.Run(() => _quarantineHandler(item.TargetPath)).ConfigureAwait(false);
                await SetStatusAsync(!string.IsNullOrWhiteSpace(message)
                    ? message
                    : ok
                        ? $"Quarantined: {item.DisplayName}"
                        : $"Could not quarantine: {item.DisplayName}").ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                await SetStatusAsync($"Quarantine failed: {ex.Message}").ConfigureAwait(false);
            }
            finally
            {
                await RunOnUiAsync(() => OnPropertyChanged(nameof(CanQuarantineSelectedFile))).ConfigureAwait(false);
            }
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
            try
            {
                var ok = await _blockOutboundHandler(item.TargetPath).ConfigureAwait(false);
                SetStatus(ok
                    ? $"Blocked outbound firewall traffic for {item.DisplayName}."
                    : $"Could not add firewall block for {item.DisplayName}.");
            }
            catch (Exception ex)
            {
                SetStatus($"Could not add firewall block: {ex.Message}");
            }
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

        var targetPid = item.ProcessId.Value;
        if (!await _ui.ConfirmAsync("Terminate process", $"Terminate process '{item.DisplayName}' (PID {targetPid})?", "Kill Process", destructive: true, CancellationToken.None).ConfigureAwait(false))
        {
            return;
        }

        try
        {
            if (targetPid == Environment.ProcessId)
            {
                await SetStatusAsync("Refused to terminate LockTier's own process.").ConfigureAwait(false);
                return;
            }

            if (ProcessLookupOverrideForTests is { } lookupOverride)
            {
                var live = lookupOverride(targetPid);
                if (!live.Found)
                {
                    await SetStatusAsync($"Process PID {targetPid} is no longer running.").ConfigureAwait(false);
                    return;
                }

                if (!TryValidateLiveProcessForKill(item, live.LivePid, live.LiveName, live.LivePath, live.LiveStartTimeUtc, out var refusalReason))
                {
                    await SetStatusAsync(refusalReason).ConfigureAwait(false);
                    return;
                }

                live.Kill();
                item.IsProcessKilled = true;
                await SetStatusAsync($"Terminated PID {targetPid} ({item.DisplayName}).").ConfigureAwait(false);
                return;
            }

            using var proc = Process.GetProcessById(targetPid);
            string? livePath = null;
            DateTime? liveStartTimeUtc = null;
            try
            {
                livePath = proc.MainModule?.FileName;
            }
            catch
            {
            }

            try
            {
                liveStartTimeUtc = proc.StartTime.ToUniversalTime();
            }
            catch
            {
            }

            if (!TryValidateLiveProcessForKill(item, proc.Id, proc.ProcessName, livePath, liveStartTimeUtc, out var reason))
            {
                await SetStatusAsync(reason).ConfigureAwait(false);
                return;
            }

            proc.Kill(entireProcessTree: false);
            item.IsProcessKilled = true;
            await SetStatusAsync($"Terminated PID {targetPid} ({item.DisplayName}).").ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await SetStatusAsync($"Could not terminate PID {targetPid}: {ex.Message}").ConfigureAwait(false);
        }
        finally
        {
            await RunOnUiAsync(() => OnPropertyChanged(nameof(CanKillSelectedProcess))).ConfigureAwait(false);
        }
    }

    private static bool TryValidateLiveProcessForKill(
        DeepScanFindingRow item,
        int livePid,
        string liveProcessName,
        string? livePath,
        DateTime? liveStartTimeUtc,
        out string refusalReason)
    {
        if (livePid == Environment.ProcessId)
        {
            refusalReason = "Refused to terminate LockTier's own process.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(livePath))
        {
            refusalReason = $"Refused to terminate PID {livePid}: could not verify live executable path (fail-closed against PID reuse).";
            return false;
        }

        var pathComparer = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string normalizedLive;
        string normalizedExpected;
        try
        {
            normalizedLive = Path.GetFullPath(livePath);
            normalizedExpected = Path.GetFullPath(item.TargetPath);
        }
        catch
        {
            refusalReason = $"Refused to terminate PID {livePid}: invalid executable path.";
            return false;
        }

        if (!string.Equals(normalizedLive, normalizedExpected, pathComparer))
        {
            refusalReason = $"Refused to terminate PID {livePid}: live executable path changed since scan (PID reuse detected).";
            return false;
        }

        if (item.ProcessStartTimeUtc.HasValue)
        {
            if (!liveStartTimeUtc.HasValue ||
                Math.Abs((liveStartTimeUtc.Value - item.ProcessStartTimeUtc.Value).TotalSeconds) > 2.0)
            {
                refusalReason = $"Refused to terminate PID {livePid}: process start time changed since scan (PID reuse detected).";
                return false;
            }
        }

        if (ProtectedProcesses.IsOwnLockTierBinary(normalizedLive, livePid) ||
            ProtectedProcesses.IsCriticalSystemProcess(liveProcessName, normalizedLive))
        {
            refusalReason = $"Refused to terminate protected process PID {livePid} ({liveProcessName}).";
            return false;
        }

        refusalReason = string.Empty;
        return true;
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
            _allowBenignFileHandler?.Invoke(item.Sha256, item.DisplayName);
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
            OnPropertyChanged(nameof(CanClearFindings));
            OnPropertyChanged(nameof(FindingsHeaderText));
            StatusMessage = $"Marked benign & allowlisted SHA-256 for {item.DisplayName}.";
        });
    }

    [RelayCommand]
    private async Task CheckSelectedVirusTotalAsync()
    {
        var item = SelectedFinding;
        if (item is null || string.IsNullOrWhiteSpace(item.Sha256))
        {
            await SetStatusAsync("VirusTotal hash check requires a file SHA-256 hash.").ConfigureAwait(false);
            return;
        }

        if (_vtHashLookupHandler is null)
        {
            await SetStatusAsync("Configure an optional VirusTotal API key under Integrations -> Feeds & API Keys to enable VT hash lookups.").ConfigureAwait(false);
            return;
        }

        await SetStatusAsync($"Checking SHA-256 on VirusTotal for {item.DisplayName}…").ConfigureAwait(false);
        try
        {
            var summary = await _vtHashLookupHandler(item.Sha256).ConfigureAwait(false);
            await SetStatusAsync(string.IsNullOrWhiteSpace(summary)
                ? "VirusTotal hash lookup returned no result."
                : $"VirusTotal: {summary}").ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await SetStatusAsync($"VirusTotal lookup failed: {ex.Message}").ConfigureAwait(false);
        }
    }

    [RelayCommand]
    private async Task CopySelectedJsonReportAsync()
    {
        var item = SelectedFinding;
        if (item is null)
        {
            return;
        }

        try
        {
            var json = JsonSerializer.Serialize(item.RawResult, ReportJsonOptions);
            await _ui.CopyTextAsync(json, CancellationToken.None).ConfigureAwait(false);
            await SetStatusAsync($"Copied JSON report for {item.DisplayName} to clipboard.").ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await SetStatusAsync($"Could not copy JSON report: {ex.Message}").ConfigureAwait(false);
        }
    }

    private DeepScanResult ApplyUserAllowlistIfNeeded(DeepScanResult result)
    {
        if (string.IsNullOrWhiteSpace(result.Sha256) || _isAllowedSha256 is null)
        {
            return result;
        }

        if (!_isAllowedSha256(result.Sha256))
        {
            return result;
        }

        if (result.Verdict is not (DeepScanVerdict.Malicious or DeepScanVerdict.Suspicious))
        {
            return result;
        }

        return result with
        {
            Verdict = DeepScanVerdict.KnownGood,
            EngineChipsSummary = "User Allowlisted (SHA-256)",
            Explanation = $"{result.DisplayName} matches your local SHA-256 benign allowlist. Revoke trust in Threat Guard -> Quarantine & Allowlist to re-evaluate.",
        };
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

    private Task AddOrReplaceFindingsAsync(
        List<DeepScanFindingRow> newRows,
        bool selectFirst,
        DeepScanTargetKind? replaceTargetKind = null) =>
        RunOnUiAsync(() =>
        {
            if (replaceTargetKind.HasValue)
            {
                _allFindings.RemoveAll(existing => existing.TargetKind == replaceTargetKind.Value);
            }

            for (var i = newRows.Count - 1; i >= 0; i--)
            {
                var row = newRows[i];
                _allFindings.RemoveAll(existing =>
                    string.Equals(existing.TargetPath, row.TargetPath, StringComparison.OrdinalIgnoreCase) &&
                    existing.TargetKind == row.TargetKind &&
                    (row.TargetKind != DeepScanTargetKind.Dependency ||
                     string.Equals(existing.DisplayName, row.DisplayName, StringComparison.OrdinalIgnoreCase)));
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
        OnPropertyChanged(nameof(CanClearFindings));
        OnPropertyChanged(nameof(FindingsHeaderText));
    }

    private void SetBusyIfCurrent(CancellationTokenSource localCts, string message) =>
        RunOnUi(() =>
        {
            if (IsCurrentScan(localCts))
            {
                IsScanning = true;
                StatusMessage = message;
            }
        });

    private Task SetBusyIfCurrentAsync(CancellationTokenSource localCts, string? message) =>
        RunOnUiAsync(() =>
        {
            if (IsCurrentScan(localCts))
            {
                IsScanning = true;
                if (message is not null)
                {
                    StatusMessage = message;
                }
            }
        });

    private void SetStatus(string message) =>
        RunOnUi(() => StatusMessage = message);

    private Task SetStatusAsync(string message) =>
        RunOnUiAsync(() => StatusMessage = message);

    private void NotifyEmberChip() =>
        RunOnUi(() => OnPropertyChanged(nameof(EmberChipText)));

    private void RunOnUi(Action action)
    {
        if (_disposed)
        {
            return;
        }

        if (global::Avalonia.Application.Current?.ApplicationLifetime is null || Dispatcher.UIThread.CheckAccess())
        {
            action();
        }
        else
        {
            Dispatcher.UIThread.Post(() =>
            {
                if (!_disposed)
                {
                    action();
                }
            });
        }
    }

    private async Task RunOnUiAsync(Action action)
    {
        if (_disposed)
        {
            return;
        }

        if (global::Avalonia.Application.Current?.ApplicationLifetime is null || Dispatcher.UIThread.CheckAccess())
        {
            action();
            return;
        }

        try
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                if (!_disposed)
                {
                    action();
                }
            }).GetTask().ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CancellationTokenSource? current;
        lock (_scanCtsLock)
        {
            current = _scanCts;
            _scanCts = null;
        }

        if (current is not null)
        {
            try
            {
                current.Cancel();
            }
            catch
            {
            }
        }

        if (_ownsEngine)
        {
            _engine.Dispose();
        }
    }
}

public sealed class DeepScanFindingRow
{
    public required DeepScanResult RawResult { get; init; }
    public DateTime? ProcessStartTimeUtc { get; init; }
    public bool IsProcessKilled { get; internal set; }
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

    public static DeepScanFindingRow FromResult(DeepScanResult result, DateTime? processStartTimeUtc = null) =>
        new() { RawResult = result, ProcessStartTimeUtc = processStartTimeUtc };
}
