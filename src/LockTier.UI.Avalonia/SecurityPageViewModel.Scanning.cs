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
    private void ApplyCommunityMatches()
    {
        var byHash = new Dictionary<string, CommunityFeedRow>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in CommunityEntries)
        {
            byHash[entry.Sha256] = entry;
        }

        var matches = 0;
        var matchedHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var newlyMatched = new List<FileScanRow>();
        foreach (var row in FileScanResults)
        {
            if (row.Sha256 is { Length: 64 } hash && byHash.TryGetValue(hash, out var entry))
            {
                var verdict = string.IsNullOrWhiteSpace(entry.Verdict) || entry.Verdict == "—"
                    ? "listed"
                    : entry.Verdict;
                var source = string.IsNullOrWhiteSpace(entry.Source) || entry.Source == "—"
                    ? "community feed"
                    : entry.Source;
                row.CommunityText = $"COMMUNITY MATCH: {verdict} · {source}";
                row.IsCommunityMatch = true;
                matches++;
                matchedHashes.Add(hash);
                if (_notifiedCommunityHashes.Add(hash))
                {
                    newlyMatched.Add(row);
                }
            }
            else
            {
                row.CommunityText = string.Empty;
                row.IsCommunityMatch = false;
            }
        }

        _notifiedCommunityHashes.IntersectWith(matchedHashes);

        var hashedCount = FileScanResults.Count(row => row.HasHash);
        if (FileScanResults.Count == 0)
        {
            HasCommunityMatches = false;
            HasScanCommunityNotice = false;
            CommunityMatchesText = "No community feed matches in the scanned files.";
        }
        else if (matches > 0)
        {
            HasCommunityMatches = true;
            HasScanCommunityNotice = false;
            CommunityMatchesText =
                $"{matches} of {hashedCount} hashed file(s) match the community feed ({CommunityEntries.Count} hashes loaded). " +
                "Review before running; blocking is optional and never automatic.";
            FileScanStatus =
                $"{FileScanResults.Count} file(s) scanned · {matches} match(es) in {CommunityEntries.Count} community hashes. Hashes are not uploaded.";
        }
        else if (CommunityEntries.Count > 0)
        {
            HasCommunityMatches = false;
            HasScanCommunityNotice = true;
            CommunityMatchesText =
                $"Checked {hashedCount} hashed file(s) locally against {CommunityEntries.Count} community feed hashes: 0 matches. " +
                "Use VT Check on a row only if you want an online VirusTotal lookup (API key required).";
            FileScanStatus =
                $"{FileScanResults.Count} file(s) scanned · 0 matches in {CommunityEntries.Count} community hashes. Hashes are not uploaded.";
        }
        else if (IsCommunityConfigured)
        {
            HasCommunityMatches = false;
            HasScanCommunityNotice = true;
            CommunityMatchesText =
                "Community feed is enabled, but 0 hashes are loaded. Click Refresh feed below to download hashes and re-check these files.";
            FileScanStatus =
                $"{FileScanResults.Count} file(s) scanned locally · community feed not loaded. Hashes are not uploaded.";
        }
        else
        {
            HasCommunityMatches = false;
            HasScanCommunityNotice = true;
            CommunityMatchesText =
                "Community feed is off, so files were only hashed locally (0 lookups). " +
                "Enable Community feed (no API key needed) or click VT Check with a VirusTotal API key.";
            FileScanStatus =
                $"{FileScanResults.Count} file(s) scanned locally · community feed off. Hashes are not uploaded.";
        }

        if (newlyMatched.Count > 0)
        {
            var names = string.Join(", ", newlyMatched.Take(3).Select(row => row.Name));
            var suffix = newlyMatched.Count > 3 ? $" (+{newlyMatched.Count - 3} more)" : string.Empty;
            LockTierAlertService.Show(
                "Community feed alert",
                $"{newlyMatched.Count} scanned file(s) match the community feed: {names}{suffix}. " +
                "Open Security to review; blocking is optional.",
                page: typeof(SecurityPageViewModel));
        }
    }

    [RelayCommand]
    private async Task BlockCommunityMatchAsync(FileScanRow? row)
    {
        if (row is null || !row.CanBlockFromCommunity)
        {
            return;
        }

        FileScanStatus = await _actions
            .BlockAsync(row.Name, row.Path, FirewallDirection.Outbound)
            .ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task CheckHashAsync(FileScanRow? row)
    {
        if (row?.Sha256 is null)
        {
            return;
        }

        if (IsStrictOfflineActive())
        {
            row.VerdictText = "VT: Strict Offline";
            FileScanStatus = "Strict Offline Mode is active - VirusTotal lookup was not sent.";
            return;
        }

        if (!_reputationSettings.Enabled || string.IsNullOrWhiteSpace(_reputationSettings.ApiKey))
        {
            await SetupReputationAsync().ConfigureAwait(true);
            if (IsStrictOfflineActive())
        {
            row.VerdictText = "VT: Strict Offline";
            FileScanStatus = "Strict Offline Mode is active - VirusTotal lookup was not sent.";
            return;
        }

        if (!_reputationSettings.Enabled || string.IsNullOrWhiteSpace(_reputationSettings.ApiKey))
            {
                return;
            }
        }

        IsCheckingHash = true;
        row.VerdictText = "VT: Checking…";

        try
        {
            var report = await _virusTotal
                .LookupHashAsync(row.Sha256, _reputationSettings.ApiKey, CancellationToken.None)
                .ConfigureAwait(true);

            row.VerdictText = report.Summary;
        }
        catch (Exception exception) when (exception is HttpRequestException or InvalidOperationException or TaskCanceledException or System.Text.Json.JsonException)
        {
            row.VerdictText = $"Lookup failed: {exception.Message}";
        }
        finally
        {
            IsCheckingHash = false;
        }
    }

    public async Task<string?> LookupHashOnVirusTotalAsync(string sha256, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sha256))
        {
            return null;
        }

        if (IsStrictOfflineActive())
        {
            return "Strict Offline Mode is active — VirusTotal lookup blocked.";
        }

        if (!IsReputationConfigured)
        {
            return "Configure an optional VirusTotal API key under Integrations -> Feeds & API Keys to enable VT hash lookups.";
        }

        try
        {
            var report = await _virusTotal
                .LookupHashAsync(sha256, _reputationSettings.ApiKey, cancellationToken)
                .ConfigureAwait(false);
            return report.Summary;
        }
        catch (Exception exception) when (exception is HttpRequestException or InvalidOperationException or TaskCanceledException or System.Text.Json.JsonException)
        {
            return $"Lookup failed: {exception.Message}";
        }
    }

    private async Task SetupReputationAsync()
    {
        var settings = await _dialogs
            .EditReputationAsync(_reputationSettings, CancellationToken.None)
            .ConfigureAwait(true);
        if (settings is null)
        {
            return;
        }

        _reputationSettings = settings;
        OnPropertyChanged(nameof(IsReputationConfigured));
        OnPropertyChanged(nameof(ReputationDropHint));
        OnPropertyChanged(nameof(ReputationDetail));
        try
        {
            _reputationStore.Save(_reputationSettings);
        }
        catch (NotSupportedException)
        {
            InstallStatusText = "This host cannot protect the API key at rest; settings were not saved.";
            return;
        }

        await RefreshAsync().ConfigureAwait(true);
    }

    private async Task SetupCommunityAsync()
    {
        var settings = await _dialogs
            .EditCommunityAsync(_communitySettings, CancellationToken.None)
            .ConfigureAwait(true);
        if (settings is null)
        {
            return;
        }

        _communitySettings = settings;
        _communityConnected = false;
        try
        {
            _communityStore.Save(_communitySettings);
        }
        catch (NotSupportedException)
        {
            InstallStatusText = "This host cannot protect the feed token at rest; settings were not saved.";
            return;
        }

        await RefreshCommunityAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private Task RefreshCommunityAsync()
    {
        if (_communityLoadTask is { IsCompleted: false } inFlight)
        {
            return inFlight;
        }

        _communityLoadTask = LoadCommunityAsync(updateEntries: true);
        return _communityLoadTask;
    }

    [RelayCommand]
    private Task TestCommunityAsync() => LoadCommunityAsync(updateEntries: false);

    private async Task LoadCommunityAsync(bool updateEntries)
    {
        if (IsFetchingCommunity)
        {
            return;
        }

        if (IsStrictOfflineActive())
        {
            _communityConnected = false;
            ReplaceCommunityModule();
            CommunityStatusText = "Strict Offline Mode is active - community feed fetch blocked.";
            return;
        }

        if (!IsCommunityConfigured)
        {
            _communityConnected = false;
            ReplaceCommunityModule();
            CommunityStatusText = "Community feed is not configured — click Configure on the Community Feed module above to set a feed URL first (read-only fetch; never uploads local data).";
            return;
        }

        IsFetchingCommunity = true;
        CommunityStatusText = updateEntries ? "Fetching feed…" : "Testing feed…";

        try
        {
            var result = await _communityClient
                .FetchAsync(_communitySettings.Url, _communitySettings.Token, CancellationToken.None)
                .ConfigureAwait(true);

            if (updateEntries)
            {
                CommunityEntries.Clear();
                foreach (var entry in result.Entries)
                {
                    CommunityEntries.Add(new CommunityFeedRow(
                        entry.Sha256,
                        entry.Name ?? "—",
                        entry.Verdict ?? "—",
                        entry.Source ?? "—"));
                }
            }

            ApplyCommunityMatches();

            _communityConnected = true;
            ReplaceCommunityModule();
            CommunityStatusText = updateEntries
                ? $"Feed refreshed (read-only): {result.Entries.Count} entries loaded at {result.FetchedUtc:HH:mm:ss}."
                : $"Feed test passed (read-only connectivity check): {result.Entries.Count} entries reachable at {result.FetchedUtc:HH:mm:ss}.";
        }
        catch (Exception exception) when (exception is
            HttpRequestException or InvalidDataException or System.Text.Json.JsonException or
            TaskCanceledException or ArgumentException or FileNotFoundException)
        {
            _communityConnected = false;
            ReplaceCommunityModule();
            CommunityStatusText = updateEntries
                ? $"Feed failed: {exception.Message}"
                : $"Feed test failed: {exception.Message}";
        }
        finally
        {
            IsFetchingCommunity = false;
        }
    }

    private const int MaxAutoVirusTotalDropLookups = 4;

    private static bool IsStrictOfflineActive() =>
        StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive();

    [RelayCommand]
    private async Task ScanSingleFileAsync()
    {
        var file = await _ui
            .PickOpenFileAsync("Select a file to hash locally (SHA-256 only)", "*", "All files", CancellationToken.None)
            .ConfigureAwait(true);
        if (string.IsNullOrWhiteSpace(file))
        {
            return;
        }

        await ScanDroppedPathsAsync([file]).ConfigureAwait(true);
    }

    public async Task ScanDroppedPathsAsync(IReadOnlyList<string> rawPaths)
    {
        if (rawPaths is null || rawPaths.Count == 0 || IsScanning)
        {
            return;
        }

        var paths = rawPaths
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(FileScanner.DefaultMaxFiles)
            .ToArray();
        if (paths.Length == 0)
        {
            return;
        }

        IsScanning = true;
        FileScanStatus = paths.Length == 1
            ? $"Hashing {Path.GetFileName(paths[0])} locally…"
            : $"Hashing {paths.Length} dropped item(s) locally…";
        FileScanResults.Clear();

        try
        {
            if (IsCommunityConfigured && CommunityEntries.Count == 0)
            {
                if (_communityLoadTask is { IsCompleted: false } inFlight)
                {
                    await inFlight.ConfigureAwait(true);
                }
                else if (!IsFetchingCommunity)
                {
                    await RefreshCommunityAsync().ConfigureAwait(true);
                }
            }

            var addedRows = new List<FileScanRow>();
            foreach (var itemPath in paths)
            {
                if (addedRows.Count >= FileScanner.DefaultMaxFiles)
                {
                    break;
                }

                if (!FileScanner.IsSafeLocalPath(itemPath, out var rejectedReason))
                {
                    var rejectedEntry = new FileScanEntry(itemPath, 0, null, "path rejected: " + rejectedReason);
                    var rejectedRow = new FileScanRow(rejectedEntry);
                    FileScanResults.Add(rejectedRow);
                    addedRows.Add(rejectedRow);
                    continue;
                }

                if (Directory.Exists(itemPath))
                {
                    var folderEntries = await FileScanner
                        .ScanAsync(itemPath, maxFiles: FileScanner.DefaultMaxFiles - addedRows.Count)
                        .ConfigureAwait(true);
                    foreach (var entry in folderEntries)
                    {
                        var row = new FileScanRow(entry);
                        FileScanResults.Add(row);
                        addedRows.Add(row);
                    }
                }
                else if (File.Exists(itemPath))
                {
                    var entry = await HashSingleFileSafeAsync(itemPath).ConfigureAwait(true);
                    var row = new FileScanRow(entry);
                    FileScanResults.Add(row);
                    addedRows.Add(row);
                }
            }

            ApplyCommunityMatches();

            var hashedRows = addedRows.Where(r => r.HasHash).ToList();
            if (hashedRows.Count == 0)
            {
                FileScanStatus = "0 file(s) hashed locally (skipped or unreadable). Hashes are not uploaded.";
                return;
            }

            // Auto-query VirusTotal (hash-only) for small drops/single files when an API key is configured.
            // Larger folder drops stay manual per-row to respect VirusTotal free-tier rate limits (4 req/min).
            if (IsReputationConfigured && IsStrictOfflineActive())
            {
                foreach (var row in hashedRows)
                {
                    row.VerdictText = "VT: Strict Offline";
                }

                FileScanStatus = hashedRows.Count == 1
                    ? $"Hashed {hashedRows[0].Name} locally. Strict Offline Mode is active; VirusTotal lookup skipped."
                    : $"Hashed {hashedRows.Count} file(s) locally. Strict Offline Mode is active; VirusTotal lookups skipped.";
                return;
            }

            if (IsReputationConfigured && hashedRows.Count <= MaxAutoVirusTotalDropLookups)
            {
                IsCheckingHash = true;
                try
                {
                    foreach (var row in hashedRows)
                    {
                        row.VerdictText = "VT: Checking…";
                        try
                        {
                            var report = await _virusTotal
                                .LookupHashAsync(row.Sha256!, _reputationSettings.ApiKey, CancellationToken.None)
                                .ConfigureAwait(true);
                            row.VerdictText = report.Summary;
                        }
                        catch (Exception exception) when (exception is HttpRequestException or InvalidOperationException or TaskCanceledException or System.Text.Json.JsonException)
                        {
                            row.VerdictText = $"Lookup failed: {exception.Message}";
                        }
                    }

                    FileScanStatus = hashedRows.Count == 1
                        ? $"Checked {hashedRows[0].Name} (SHA-256 only): {hashedRows[0].VerdictText}"
                        : $"Checked {hashedRows.Count} file(s) on VirusTotal (SHA-256 only; zero files uploaded).";
                }
                finally
                {
                    IsCheckingHash = false;
                }
            }
            else if (IsReputationConfigured && hashedRows.Count > MaxAutoVirusTotalDropLookups)
            {
                FileScanStatus = $"{hashedRows.Count} file(s) hashed locally. Click VT Check on any row to query VirusTotal (respects free-tier rate limit).";
            }
        }
#pragma warning disable CA1031 // The UI must show a scan failure instead of crashing.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            FileScanStatus = $"Scan failed: {exception.Message}";
        }
        finally
        {
            IsScanning = false;
        }
    }

    private static async Task<FileScanEntry> HashSingleFileSafeAsync(string filePath)
    {
        if (!FileScanner.IsSafeLocalPath(filePath, out var rejectionReason))
        {
            return new FileScanEntry(filePath, 0, null, "path rejected: " + rejectionReason);
        }

        try
        {
            var attrs = File.GetAttributes(filePath);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                return new FileScanEntry(filePath, 0, null, "symlink/reparse skipped");
            }

            var info = new FileInfo(filePath);
            if (info.Length > FileHasher.DefaultMaxFileBytes)
            {
                return new FileScanEntry(filePath, info.Length, null, "larger than limit");
            }

            var hash = await FileHasher.ComputeSha256Async(filePath).ConfigureAwait(false);
            return new FileScanEntry(filePath, info.Length, hash, null);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return new FileScanEntry(filePath, 0, null, "unreadable");
        }
    }

    [RelayCommand]
    private async Task ScanFilesAsync()
    {
        if (IsScanning)
        {
            return;
        }

        var folder = await _ui
            .PickFolderAsync("Select a folder to hash locally", CancellationToken.None)
            .ConfigureAwait(true);
        if (folder is null || IsScanning)
        {
            return;
        }

        IsScanning = true;
        FileScanStatus = "Scanning selected folder…";
        FileScanResults.Clear();

        try
        {
            if (IsCommunityConfigured && CommunityEntries.Count == 0)
            {
                if (_communityLoadTask is { IsCompleted: false } inFlight)
                {
                    await inFlight.ConfigureAwait(true);
                }
                else if (!IsFetchingCommunity)
                {
                    await RefreshCommunityAsync().ConfigureAwait(true);
                }
            }

            var entries = await FileScanner.ScanAsync(folder).ConfigureAwait(true);
            foreach (var entry in entries)
            {
                FileScanResults.Add(new FileScanRow(entry));
            }

            ApplyCommunityMatches();
            if (entries.Count == 0)
            {
                FileScanStatus = "0 file(s) scanned locally. Hashes are not uploaded.";
            }
        }
#pragma warning disable CA1031 // The UI must show a scan failure instead of crashing.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            FileScanStatus = $"Scan failed: {exception.Message}";
        }
        finally
        {
            IsScanning = false;
        }
    }

    [RelayCommand]
    private Task CopyScanHashAsync(FileScanRow? row) => CopyTextSafeAsync(row?.Sha256);

    [RelayCommand]
    private Task CopyScanPathAsync(FileScanRow? row) => CopyTextSafeAsync(row?.Path);

    [RelayCommand]
    private Task CopyCommunityHashAsync(CommunityFeedRow? row) => CopyTextSafeAsync(row?.Sha256);

    private async Task CopyTextSafeAsync(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value == "—")
        {
            return;
        }

        try
        {
            await _ui.CopyTextAsync(value, CancellationToken.None).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
                     InvalidOperationException or NotSupportedException or System.Runtime.InteropServices.ExternalException)
        {
        }
    }
}
