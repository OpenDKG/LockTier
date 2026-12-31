// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts.Neural;
using LockTier.Contracts.Threat;
using LockTier.Presentation;


namespace LockTier.UI.Avalonia;

public sealed partial class ThreatShieldPageViewModel
{
    [RelayCommand]
    private void SetAuditMode() => ApplyMode(LockTierGuardModeStore.AuditMode);

    [RelayCommand]
    private void SetBlockMode() => ApplyMode(LockTierGuardModeStore.BlockMode);

    [RelayCommand]
    private void ClearHits() => _auditStore.Clear();

    private void OnAuditStoreUpdated(object? sender, EventArgs e)
    {
        if (Dispatcher.UIThread.CheckAccess())
        {
            RefreshAuditSnapshot();
        }
        else
        {
            Dispatcher.UIThread.Post(RefreshAuditSnapshot);
        }
    }

    private long _lastAuditHitsVersion = -1;
    private int _lastSnapshotHitCount = -1;
    private DateTimeOffset _lastSnapshotTopTimestamp = DateTimeOffset.MinValue;

    private void RefreshAuditSnapshot()
    {
        TotalCheckedCount = _auditStore.TotalChecked;
        var hitsVersion = _auditStore.HitsVersion;
        if (hitsVersion == _lastAuditHitsVersion)
        {
            return;
        }

        _lastAuditHitsVersion = hitsVersion;
        TrustedIndicatorCount = _auditStore.TrustedCount;
        var snap = _auditStore.GetSnapshot();
        var guardHits = snap.RecentHits.Where(h => !IsClipboardShieldHit(h)).ToList();
        var guardBlocked = guardHits.Count(h => h.IsBlocked);
        var guardAudited = guardHits.Count(h => string.Equals(h.Decision, "AUDITED", StringComparison.OrdinalIgnoreCase));
        var guardFlagged = guardHits.Count(h => h.IsFlagged);

        var topTs = guardHits.Count > 0 ? guardHits[0].TimestampUtc : DateTimeOffset.MinValue;
        var hitsChanged = guardHits.Count != _lastSnapshotHitCount || topTs != _lastSnapshotTopTimestamp;
        if (hitsChanged)
        {
            _lastSnapshotHitCount = guardHits.Count;
            _lastSnapshotTopTimestamp = topTs;

            // Sync LiveHits and FilteredHits BEFORE raising count PropertyChanged events so
            // subscribers (Mini/Simple home views) never read an empty LiveHits on the first hit.
            CollectionSync.SyncInPlace(LiveHits, guardHits);
            ApplyHitFilters();

            HitCategoryBars = guardHits
                .GroupBy(h => h.Category, StringComparer.OrdinalIgnoreCase)
                .Select(g => new AgentBlockBar(g.Key, g.Count()))
                .OrderByDescending(b => b.Count)
                .ThenBy(b => b.Label, StringComparer.OrdinalIgnoreCase)
                .ToList();
            HitSummaryText = guardHits.Count > 0
                ? $"{guardBlocked} blocked · {guardAudited} audited · {guardFlagged} flagged (Clipboard Shield alerts appear in Device Dashboard)"
                : "No Guard Threat Shield hits recorded yet. Click Test Shield to verify Malware, Phishing, Ransomware, or AI Supply Chain detection.";
        }

        TotalCheckedCount = snap.TotalChecked;
        BlockedHitCount = guardBlocked;
        AuditedFlaggedCount = guardAudited + guardFlagged;

        if (hitsChanged)
        {
            OnPropertyChanged(nameof(HasHits));
            OnPropertyChanged(nameof(HasNoHits));
        }
    }

    private void ApplyHitFilters()
    {
        var query = (ActivitySearchText ?? string.Empty).Trim();
        var actionFilter = SelectedActionFilter ?? "All";
        var categoryFilter = SelectedCategoryFilter ?? "All";

        var desired = new List<ThreatShieldHitRecord>();
        foreach (var hit in LiveHits)
        {
            if (!string.Equals(actionFilter, "All", StringComparison.OrdinalIgnoreCase) &&
                !MatchesActionFilter(hit.Decision, actionFilter))
            {
                continue;
            }

            if (!string.Equals(categoryFilter, "All", StringComparison.OrdinalIgnoreCase) &&
                !MatchesCategoryFilter(hit.Category, categoryFilter))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(query) &&
                !hit.Indicator.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !hit.Category.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !hit.ProcessOrSource.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !hit.Detail.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !(hit.FilePath?.Contains(query, StringComparison.OrdinalIgnoreCase) ?? false))
            {
                continue;
            }

            desired.Add(hit);
        }

        var pinnedKey = _pinnedHitKey ?? (SelectedHit is not null ? HitIdentityKey(SelectedHit) : null);
        _syncingHits = true;
        try
        {
            CollectionSync.SyncInPlace(FilteredHits, desired);

            var preserved = pinnedKey is not null
                ? FilteredHits.FirstOrDefault(h => string.Equals(HitIdentityKey(h), pinnedKey, StringComparison.Ordinal))
                : null;

            if (preserved is not null)
            {
                SelectedHit = preserved;
            }
            else
            {
                SelectedHit = FilteredHits.Count > 0 ? FilteredHits[0] : null;
            }
        }
        finally
        {
            _syncingHits = false;
        }

        OnPropertyChanged(nameof(HasFilteredHits));
        OnPropertyChanged(nameof(HasNoFilteredHits));
        OnPropertyChanged(nameof(FilteredHitsCountText));
    }

    private static bool MatchesActionFilter(string? decision, string filter)
    {
        if (string.Equals(filter, "Audited / Flagged", StringComparison.OrdinalIgnoreCase))
        {
            return string.Equals(decision, "Audited", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(decision, "Flagged", StringComparison.OrdinalIgnoreCase);
        }

        return string.Equals(decision, filter, StringComparison.OrdinalIgnoreCase);
    }

    private static bool MatchesCategoryFilter(string? rawCategory, string filter)
    {
        var cat = (rawCategory ?? string.Empty).Trim().ToLowerInvariant();
        return filter switch
        {
            "Malware" => cat.Contains("malware", StringComparison.Ordinal),
            "Ransomware" => cat.Contains("ransom", StringComparison.Ordinal),
            "Phishing" => cat.Contains("phish", StringComparison.Ordinal),
            "Spyware" => cat.Contains("spyware", StringComparison.Ordinal),
            "AI Supply Chain" => cat.Contains("ai_supply_chain", StringComparison.Ordinal) || cat.Contains("ai-agent", StringComparison.Ordinal) || cat.Contains("ai", StringComparison.Ordinal),
            _ => true,
        };
    }

    private static string BuildHitExplanation(ThreatShieldHitRecord hit)
    {
        var cat = (hit.Category ?? string.Empty).ToLowerInvariant();
        if (cat.Contains("ransom", StringComparison.Ordinal))
        {
            return "Ransomware signal: matches known ransomware C2 infrastructure, encryption extension, ransom note drop, mass-rename burst, or backup/shadow-copy destruction attempt.";
        }

        if (cat.Contains("ai_supply_chain", StringComparison.Ordinal) || cat.Contains("ai-agent", StringComparison.Ordinal))
        {
            return "AI Supply Chain / MCP signal: matches a malicious or vulnerable AI/MCP package (OpenSSF / OSV.dev) or local MCP config tampering (hidden Unicode injection, tool poisoning, or SHA-256 rug-pull).";
        }

        if (cat.Contains("phish", StringComparison.Ordinal))
        {
            return "Phishing signal: matches a verified phishing/scam domain, lookalike brand impersonation, or unexpected system hosts-file redirect.";
        }

        if (cat.Contains("spyware", StringComparison.Ordinal))
        {
            return "Spyware / Self-Defense signal: matches spyware/telemetry endpoints, credential-store access heuristics, or LockTier tamper-protection alerts.";
        }

        return "Malware signal: matches a verified malicious hash, C2 IP/domain, suspicious startup persistence entry, or ClickFix/LOLBin script execution pattern.";
    }

    [RelayCommand]
    private void ResetActivityFilters()
    {
        ActivitySearchText = string.Empty;
        SelectedActionFilter = "All";
        SelectedCategoryFilter = "All";
    }

    [RelayCommand]
    private async Task CopySelectedHitAsync(ThreatShieldHitRecord? hit = null)
    {
        var target = hit ?? SelectedHit;
        if (target is null) return;
        var lines = new List<string>
        {
            $"Indicator: {target.Indicator}",
            $"Decision: {target.Decision}",
            $"Category: {target.Category}",
            $"Source: {target.ProcessOrSource}",
            $"Time: {target.TimeLabel}",
            $"Detail: {target.Detail}",
        };
        if (!string.IsNullOrWhiteSpace(target.FilePath))
        {
            lines.Add($"File Path: {target.FilePath}");
        }

        await CopyToClipboardAsync(string.Join(Environment.NewLine, lines), "Threat details copied to clipboard.").ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task CopyHitIndicatorAsync(ThreatShieldHitRecord? hit = null)
    {
        var target = hit ?? SelectedHit;
        if (target is null) return;
        await CopyToClipboardAsync(target.Indicator, $"Copied '{target.Indicator}' to clipboard.").ConfigureAwait(true);
    }

    [RelayCommand]
    private void TrustSelectedHit(ThreatShieldHitRecord? hit = null)
    {
        var target = hit ?? SelectedHit;
        if (target is null) return;
        if (_auditStore.TrustIndicator(target.Indicator))
        {
            CopyStatusText = $"Trusted '{target.Indicator}' — LockTier will permanently ignore it.";
            HasCopyStatus = true;
            SelectedHitVerifyText = string.Empty;
            HasSelectedHitVerify = false;
        }
    }

    [RelayCommand]
    private void ClearTrustedIndicators()
    {
        _auditStore.ClearTrustedIndicators();
        CopyStatusText = "Cleared all locally trusted indicators.";
        HasCopyStatus = true;
    }

    private bool CanInspectSelectedHitInRelay(ThreatShieldHitRecord? hit = null) =>
        CanVerifyInCloudRelay(hit ?? SelectedHit);

    [RelayCommand(CanExecute = nameof(CanInspectSelectedHitInRelay))]
    private async Task InspectSelectedHitInRelayAsync(ThreatShieldHitRecord? hit = null)
    {
        var target = hit ?? SelectedHit;
        if (target is null) return;
        if (!CanVerifyInCloudRelay(target))
        {
            SelectedHitVerifyText = "Local-only indicator — never sent to LockTierGuard Cloud Relay.";
            HasSelectedHitVerify = true;
            return;
        }
        LookupInput = target.Indicator;
        if (_modeStore.GetOfflineMode())
        {
            SelectedHitVerifyText = "Strict Offline Mode active — zero outbound relay requests.";
            HasSelectedHitVerify = true;
            return;
        }
        SelectedHitVerifyText = "Verifying against LockTierGuard Cloud Relay…";
        HasSelectedHitVerify = true;
        try
        {
            var url = $"{_relayBaseUrl}/v1/check?indicator={Uri.EscapeDataString(target.Indicator)}";
            using var resp = await _http
                .GetAsync(url, HttpCompletionOption.ResponseHeadersRead)
                .ConfigureAwait(true);
            if (!resp.IsSuccessStatusCode)
            {
                SelectedHitVerifyText = $"Cloud Relay unreachable (HTTP {(int)resp.StatusCode}).";
                return;
            }

            var text = await LockTier.Contracts.Http.BoundedHttpContentReader
                .ReadStringBoundedAsync(resp, LockTier.Contracts.Http.BoundedHttpContentReader.DefaultJsonMaxBytes)
                .ConfigureAwait(true);
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            var verdict = root.TryGetProperty("verdict", out var v) ? (v.GetString() ?? "unknown") : "unknown";
            var category = root.TryGetProperty("policy_category", out var cat) ? (cat.GetString() ?? "security:malware") : "security:malware";
            var label = ThreatShieldAuditStore.NormalizeCategoryLabel(category);

            if (string.Equals(verdict, "block", StringComparison.OrdinalIgnoreCase))
            {
                SelectedHitVerifyText = $"Relay verdict: CONFIRMED BLOCK ({label}) — verified threat in LockTierGuard database.";
            }
            else if (string.Equals(verdict, "flag", StringComparison.OrdinalIgnoreCase))
            {
                SelectedHitVerifyText = $"Relay verdict: COMMUNITY FLAG ({label}) — unconfirmed community signal. Click 'Trust (False Positive)' if expected.";
            }
            else
            {
                SelectedHitVerifyText = "Relay verdict: CLEAN / NOT IN DATABASE — local heuristic only. Safe to click 'Trust (False Positive)' if this is a normal app or action.";
            }
        }
        catch
        {
            SelectedHitVerifyText = "Cloud Relay unreachable — could not verify online.";
        }
    }

    private async Task CopyToClipboardAsync(string text, string successMessage)
    {
        if (string.IsNullOrEmpty(text)) return;
        try
        {
            if (_ui is not null)
            {
                await _ui.CopyTextAsync(text, CancellationToken.None).ConfigureAwait(true);
                CopyStatusText = successMessage;
                HasCopyStatus = true;
                return;
            }

            CopyStatusText = "Select text directly and press Ctrl+C to copy.";
            HasCopyStatus = true;
        }
        catch
        {
            CopyStatusText = "Clipboard unavailable — select text and press Ctrl+C.";
            HasCopyStatus = true;
        }
    }

    private void ApplyMode(string mode)
    {
        if (!_modeStore.SetMode(mode))
        {
            return;
        }

        _mode = mode;
        OnPropertyChanged(nameof(Mode));
        OnPropertyChanged(nameof(IsAuditMode));
        OnPropertyChanged(nameof(IsBlockMode));
        OnPropertyChanged(nameof(ModeBadge));
        OnPropertyChanged(nameof(ModeDescription));
        OnPropertyChanged(nameof(CompactSummaryText));
        if (_isServiceRuntimeGuardsActive && !_disposed)
        {
            _ = PushUserRuntimeGuardsConfigAsync(_backgroundCts.Token);
        }
    }

    internal void SelectLatestMatchingHit(string? indicator)
    {
        if (string.IsNullOrWhiteSpace(indicator))
        {
            return;
        }

        var match = LiveHits.FirstOrDefault(h =>
            string.Equals(h.Indicator, indicator, StringComparison.OrdinalIgnoreCase));
        if (match is not null)
        {
            SelectedHit = match;
        }
    }
}
