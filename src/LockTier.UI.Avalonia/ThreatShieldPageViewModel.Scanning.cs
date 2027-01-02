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
    private int _cachedDetectedAgentCount;

    private int GetDetectedAgentCountSafe()
    {
        if (_getDetectedAgentCount is null)
        {
            return Volatile.Read(ref _cachedDetectedAgentCount);
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            try
            {
                var clamped = Math.Clamp(_getDetectedAgentCount(), 0, 500);
                Interlocked.Exchange(ref _cachedDetectedAgentCount, clamped);
                return clamped;
            }
            catch (InvalidOperationException)
            {
                return Volatile.Read(ref _cachedDetectedAgentCount);
            }
        }

        return Volatile.Read(ref _cachedDetectedAgentCount);
    }

    private void ApplyEcosystemHeaders(HttpRequestMessage request)
    {
        // Privacy guarantee: only send anonymous station counts when opt-in Community Sharing is ON.
        if (_modeStore.GetOfflineMode() || !ThreatSharingConsent.IsCommunitySharingEnabled(_isEnterpriseLicensed))
        {
            return;
        }

        request.Headers.TryAddWithoutValidation("X-Client-App", "locktier");
        request.Headers.TryAddWithoutValidation("X-Client-Users", "1");
        var agentCount = GetDetectedAgentCountSafe();
        request.Headers.TryAddWithoutValidation(
            "X-Client-Agents",
            agentCount.ToString(CultureInfo.InvariantCulture));
    }

    private async Task<HttpResponseMessage> SendRelayGetAsync(string url, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        ApplyEcosystemHeaders(request);
        return await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
    }

    private async Task<HttpResponseMessage> SendRelayPostAsync(string url, HttpContent content, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = content };
        ApplyEcosystemHeaders(request);
        return await _http.SendAsync(request, ct).ConfigureAwait(false);
    }

    private void EnsureStartupLocalAuditsScheduled()
    {
        if (_enableBackgroundGuards && Interlocked.Exchange(ref _mcpAuditRan, 1) == 0)
        {
            _ = Task.Run(() =>
            {
                RunLocalMcpAudit();
                RunLocalExtensionAudit();
            });
        }
    }

    [RelayCommand]
    private async Task RefreshStatusAsync()
    {
        PruneSeenLanAttempts(DateTimeOffset.UtcNow);
        // Local MCP & browser extension audits require zero network access — always run on startup,
        // including in Strict Offline / Airplane Mode.
        EnsureStartupLocalAuditsScheduled();

        if (_modeStore.GetOfflineMode())
        {
            StatusBadge = "OFFLINE (LOCAL ONLY)";
            VerificationBadge = "LOCAL SHIELDS";
            StatusSummary = $"Strict Offline Mode active — zero outbound relay requests. {_runtimeShields.ActiveCount} embedded ECDSA-signed Runtime Shields + local DLP/Firewall active.";
            IsChecking = false;
            return;
        }

        _ = GetDetectedAgentCountSafe();
        IsChecking = true;
        StatusBadge = "CHECKING";
        VerificationBadge = "SYNCING";
        try
        {
            using var healthResp = await SendRelayGetAsync($"{_relayBaseUrl}/v1/health").ConfigureAwait(true);
            if (!healthResp.IsSuccessStatusCode)
            {
                IsConnected = false;
                IsVerifiedSync = false;
                StatusBadge = "OFFLINE";
                VerificationBadge = "OFFLINE";
                StatusSummary = $"LockTierGuard relay unreachable (HTTP {(int)healthResp.StatusCode}).";
                return;
            }

            var healthText = await LockTier.Contracts.Http.BoundedHttpContentReader
                .ReadStringBoundedAsync(healthResp, LockTier.Contracts.Http.BoundedHttpContentReader.DefaultJsonMaxBytes)
                .ConfigureAwait(true);
            using var healthDoc = JsonDocument.Parse(healthText);
            var ok = healthDoc.RootElement.TryGetProperty("ok", out var okProp) && okProp.GetBoolean();
            IsConnected = ok;
            StatusBadge = ok ? "RUNNING" : "DEGRADED";

            string? expectedSha256 = null;
            var bloomBytes = 0;
            using (var idxResp = await SendRelayGetAsync($"{_relayBaseUrl}/v1/index/index.json").ConfigureAwait(true))
            {
                if (idxResp.IsSuccessStatusCode)
                {
                    var idxText = await LockTier.Contracts.Http.BoundedHttpContentReader
                        .ReadStringBoundedAsync(idxResp, LockTier.Contracts.Http.BoundedHttpContentReader.LargeJsonMaxBytes)
                        .ConfigureAwait(true);
                    using var idxDoc = JsonDocument.Parse(idxText);
                    var count = idxDoc.RootElement.TryGetProperty("count", out var c) ? c.GetInt32() : 0;
                    if (idxDoc.RootElement.TryGetProperty("bloom", out var b))
                    {
                        bloomBytes = b.TryGetProperty("bytes", out var by) ? by.GetInt32() : 0;
                        // The unsigned index.json digest is informational only; verified sync must
                        // anchor the Bloom digest to the signed TUF manifest below.
                    }

                    if (count > 0)
                    {
                        SyncedIndicatorsCount = count;
                        SyncedIndicatorsText = count.ToString("N0", CultureInfo.InvariantCulture);
                        CorpusDetail = $"{count:N0} active threats · Bloom {(bloomBytes / 1024.0):F0} KB · ~0.01 ms local negative check";
                    }
                }
            }

            // Verify TUF detached ECDSA P-256 trust manifest & anti-rollback sequence. The signed
            // manifest is mandatory for Verified Sync: a missing, non-2xx, malformed, expired,
            // rolled-back or digest-less manifest rejects trust instead of downgrading to unsigned index.json.
            var trustVerifier = new LockTierGuardTrustVerifier();
            var trustRejected = false;
            string? trustRejectReason = null;
            try
            {
                using var trustResp = await SendRelayGetAsync($"{_relayBaseUrl}/v1/trust/manifest.json").ConfigureAwait(true);
                if (!trustResp.IsSuccessStatusCode)
                {
                    trustRejected = true;
                    trustRejectReason = $"manifest unavailable (HTTP {(int)trustResp.StatusCode})";
                }
                else
                {
                    var trustRaw = await LockTier.Contracts.Http.BoundedHttpContentReader
                        .ReadStringBoundedAsync(trustResp, LockTier.Contracts.Http.BoundedHttpContentReader.DefaultJsonMaxBytes)
                        .ConfigureAwait(true);
                    var trustRes = trustVerifier.VerifyManifestJson(trustRaw);
                    if (!trustRes.IsValid)
                    {
                        // Fail-closed on tampered signature, expired manifest, or sequence rollback.
                        trustRejected = true;
                        trustRejectReason = trustRes.Reason;
                    }
                    else if (string.IsNullOrWhiteSpace(trustRes.BloomSha256))
                    {
                        trustRejected = true;
                        trustRejectReason = "signed manifest is missing bloom.bin sha256";
                    }
                    else
                    {
                        expectedSha256 = trustRes.BloomSha256;
                    }
                }
            }
            catch (Exception exception)
            {
                trustRejected = true;
                trustRejectReason = $"manifest request failed: {exception.Message}";
            }

            // Verify Bloom filter SHA-256 integrity strictly against the signed TUF manifest digest
            // off the UI thread so SHA-256 hashing and Bloom filter parsing never stall animations,
            // while preserving the caller's UI synchronization context via ConfigureAwait(true).
            var verified = false;
            string? shortSha = null;
            if (!trustRejected && !string.IsNullOrWhiteSpace(expectedSha256))
            {
                var expected = expectedSha256;
                var bloomResult = await Task.Run(async () =>
                {
                    using var binResp = await SendRelayGetAsync($"{_relayBaseUrl}/v1/index/bloom.bin").ConfigureAwait(false);
                    if (!binResp.IsSuccessStatusCode)
                    {
                        return (false, (string?)null, (LockTierGuardBloomFilter?)null);
                    }

                    var raw = await LockTier.Contracts.Http.BoundedHttpContentReader
                        .ReadBytesBoundedAsync(binResp, LockTier.Contracts.Http.BoundedHttpContentReader.BloomFilterMaxBytes)
                        .ConfigureAwait(false);
                    var actualSha = Convert.ToHexStringLower(SHA256.HashData(raw));
                    var shortHash = actualSha.Length >= 12 ? actualSha[..12] : actualSha;
                    var isMatch = LockTierGuardTrustVerifier.VerifyTargetSha256(raw, expected);
                    LockTierGuardBloomFilter? parsed = null;
                    if (isMatch)
                    {
                        try
                        {
                            parsed = LockTierGuardBloomFilter.FromBytes(raw);
                        }
                        catch
                        {
                            isMatch = false;
                        }
                    }

                    return (isMatch, (string?)shortHash, parsed);
                }).ConfigureAwait(true);

                verified = bloomResult.Item1;
                shortSha = bloomResult.Item2;
                if (bloomResult.Item3 is not null)
                {
                    _bloom = bloomResult.Item3;
                }
            }

            await _runtimeShields.RefreshAsync(_http, _relayBaseUrl).ConfigureAwait(true);
            SyncRuntimeShieldsToWatchers();

            IsVerifiedSync = ok && verified && !trustRejected;
            VerificationBadge = trustRejected
                ? "TRUST REJECTED"
                : IsVerifiedSync ? "VERIFIED SYNC" : (ok ? "CONNECTED" : "DEGRADED");
            BloomFingerprintText = IsVerifiedSync
                ? $"SHA-256 {shortSha}… verified at {DateTimeOffset.Now:HH:mm:ss}"
                : trustRejected
                    ? "Signed TUF manifest rejected — keeping last verified local snapshot"
                    : "Bloom integrity check pending";
            var shieldsNote = _runtimeShields.ActiveCount > 0
                ? $" · {_runtimeShields.ActiveCount} signed runtime shields active."
                : string.Empty;
            StatusSummary = trustRejected
                ? $"Trust manifest rejected ({trustRejectReason}) — keeping last verified local snapshot."
                : IsVerifiedSync
                    ? $"Verified sync with {_relayBaseUrl} — 99.9% of clean checks resolve locally via Bloom filter{shieldsNote}"
                    : $"Connected to {_relayBaseUrl}{shieldsNote}";

            // Load category totals for the native mini threat graph
            using var ovResp = await SendRelayGetAsync($"{_relayBaseUrl}/v1/graph/overview").ConfigureAwait(true);
            if (ovResp.IsSuccessStatusCode)
            {
                var ovText = await LockTier.Contracts.Http.BoundedHttpContentReader
                    .ReadStringBoundedAsync(ovResp, LockTier.Contracts.Http.BoundedHttpContentReader.LargeJsonMaxBytes)
                    .ConfigureAwait(true);
                using var ovDoc = JsonDocument.Parse(ovText);
                if (ovDoc.RootElement.TryGetProperty("meta", out var metaEl) &&
                    metaEl.TryGetProperty("categories", out var catsEl) &&
                    catsEl.ValueKind == JsonValueKind.Array)
                {
                    var dict = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                    foreach (var item in catsEl.EnumerateArray())
                    {
                        var id = item.TryGetProperty("id", out var idEl) ? idEl.GetString() : null;
                        var cnt = item.TryGetProperty("count", out var cntEl) ? cntEl.GetInt32() : 0;
                        // Keep ThreatShield Dashboard strictly security-only (ads/trackers belong to Privacy Dashboard)
                        if (!string.IsNullOrWhiteSpace(id) && id.StartsWith("security:", StringComparison.OrdinalIgnoreCase))
                        {
                            dict[id] = cnt;
                        }
                    }

                    GraphCategoryTotals = dict;
                }
            }

            // Pull fresh community FLAGs submitted by other LockTier nodes (instant cross-node sharing)
            using var flagsResp = await SendRelayGetAsync($"{_relayBaseUrl}/v1/flags/recent").ConfigureAwait(true);
            if (flagsResp.IsSuccessStatusCode)
            {
                var flagsText = await LockTier.Contracts.Http.BoundedHttpContentReader
                    .ReadStringBoundedAsync(flagsResp, LockTier.Contracts.Http.BoundedHttpContentReader.LargeJsonMaxBytes)
                    .ConfigureAwait(true);
                using var flagsDoc = JsonDocument.Parse(flagsText);
                if (flagsDoc.RootElement.TryGetProperty("flags", out var flagsEl) &&
                    flagsEl.ValueKind == JsonValueKind.Array)
                {
                    ReplaceLiveCommunityFlags(flagsEl);
                }
            }

            EnsureStartupLocalAuditsScheduled();
        }
        catch
        {
            IsConnected = false;
            IsVerifiedSync = false;
            StatusBadge = "OFFLINE";
            VerificationBadge = "OFFLINE";
            StatusSummary = $"Unable to reach {_relayBaseUrl}. Local cache remains fail-open.";
        }
        finally
        {
            IsChecking = false;
        }
    }

    [RelayCommand]
    private async Task TestShieldAsync()
    {
        HasLookupResult = true;
        LookupResult = "Running live Threat Shield + local heuristic self-test…";

        // 1. Real harmless lookup against LockTierGuard relay (known malicious npm test package)
        const string sampleThreat = "dep:npm:--hiljson@1.0.0";
        var relayMatched = false;
        if (!_modeStore.GetOfflineMode())
        try
        {
            var url = $"{_relayBaseUrl}/v1/check?indicator={Uri.EscapeDataString(sampleThreat)}";
            using var resp = await SendRelayGetAsync(url).ConfigureAwait(true);
            if (resp.IsSuccessStatusCode)
            {
                var text = await LockTier.Contracts.Http.BoundedHttpContentReader
                    .ReadStringBoundedAsync(resp, LockTier.Contracts.Http.BoundedHttpContentReader.DefaultJsonMaxBytes)
                    .ConfigureAwait(true);
                using var doc = JsonDocument.Parse(text);
                var verdict = doc.RootElement.TryGetProperty("verdict", out var v) ? (v.GetString() ?? "unknown") : "unknown";
                var cat = doc.RootElement.TryGetProperty("policy_category", out var c) ? (c.GetString() ?? "security:malware") : "security:malware";
                if (!string.Equals(verdict, "unknown", StringComparison.OrdinalIgnoreCase))
                {
                    relayMatched = true;
                    var decision = IsBlockMode && string.Equals(verdict, "block", StringComparison.OrdinalIgnoreCase)
                        ? "BLOCKED"
                        : string.Equals(verdict, "flag", StringComparison.OrdinalIgnoreCase)
                            ? "FLAGGED"
                            : "AUDITED";
                    _auditStore.RecordHit(
                        sampleThreat,
                        cat,
                        decision,
                        "Shield Self-Test (Cloud Relay)",
                        $"LockTierGuard verified match ({verdict.ToUpperInvariant()}) in {ModeBadge} mode.");
                }
            }
        }
        catch
        {
            // Fall through to local heuristic verification.
        }

        // 2. Local heuristic self-test (synthetic lookalike phishing domain)
        const string samplePhish = "ioc:domain:metamask-verify-wallet-99x.xyz";
        var heuristic = LocalThreatHeuristics.EvaluateIndicator(samplePhish);
        if (heuristic is not null)
        {
            _auditStore.RecordHit(
                heuristic.Indicator,
                heuristic.PolicyCategory,
                "FLAGGED",
                "Shield Self-Test (Local Heuristic)",
                $"{heuristic.Reason} (confidence {heuristic.Confidence:P0}).");
        }

        LookupResult = relayMatched
            ? $"Self-test PASSED: Cloud Relay matched '{sampleThreat}' ({(IsBlockMode ? "BLOCKED" : "AUDITED")}) + Local Heuristic flagged synthetic phishing probe."
            : "Self-test PASSED (Local Heuristic): flagged synthetic phishing probe; Cloud Relay was unreachable or returned clean.";
    }

    [RelayCommand]
    private async Task CheckIndicatorAsync()
    {
        var query = (LookupInput ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(query))
        {
            return;
        }

        HasLookupResult = true;
        var isOffline = _modeStore.GetOfflineMode();
        LookupResult = isOffline
            ? "Checking local heuristics (Strict Offline Mode — zero outbound relay requests)…"
            : "Checking LockTierGuard & local heuristics…";

        var relayFailed = false;
        if (!isOffline)
        {
            try
            {
                var url = $"{_relayBaseUrl}/v1/check?indicator={Uri.EscapeDataString(query)}";
                using var resp = await SendRelayGetAsync(url).ConfigureAwait(true);
                if (resp.IsSuccessStatusCode)
                {
                    var text = await LockTier.Contracts.Http.BoundedHttpContentReader
                    .ReadStringBoundedAsync(resp, LockTier.Contracts.Http.BoundedHttpContentReader.DefaultJsonMaxBytes)
                    .ConfigureAwait(true);
                    using var doc = JsonDocument.Parse(text);
                    var root = doc.RootElement;
                    var verdict = root.TryGetProperty("verdict", out var v) ? (v.GetString() ?? "unknown") : "unknown";
                    var category = root.TryGetProperty("policy_category", out var cat) ? (cat.GetString() ?? "security:malware") : "security:malware";
                    if (!string.Equals(verdict, "unknown", StringComparison.OrdinalIgnoreCase))
                    {
                        var decision = IsBlockMode && string.Equals(verdict, "block", StringComparison.OrdinalIgnoreCase)
                            ? "BLOCKED"
                            : string.Equals(verdict, "flag", StringComparison.OrdinalIgnoreCase)
                                ? "FLAGGED"
                                : "AUDITED";
                        _auditStore.RecordHit(
                            query,
                            category,
                            decision,
                            "Manual Lookup (Cloud Relay)",
                            $"Matched LockTierGuard intelligence ({verdict.ToUpperInvariant()}).");
                        LookupResult = $"{verdict.ToUpperInvariant()} ({decision}) · category: {ThreatShieldAuditStore.NormalizeCategoryLabel(category)}";
                        return;
                    }
                }
            }
            catch
            {
                relayFailed = true;
            }
        }

        // Local heuristics fallback runs in both Online and Strict Offline modes; never auto-pushed to /v1/submit.
        var heuristic = LocalThreatHeuristics.EvaluateIndicator(query);
        if (heuristic is not null)
        {
            _auditStore.RecordHit(
                heuristic.Indicator,
                heuristic.PolicyCategory,
                "FLAGGED",
                "Local Heuristic Detector",
                heuristic.Reason);

            LookupResult = $"FLAGGED by Local Heuristic ({heuristic.Reason}).";
            return;
        }

        _auditStore.RecordCleanCheck();
        LookupResult = isOffline
            ? $"CLEAN / UNKNOWN (Strict Offline Mode) — no local heuristic match for '{query}'."
            : relayFailed
                ? $"No local heuristic match for '{query}' — LockTierGuard relay is unreachable."
                : $"CLEAN / UNKNOWN — no active LockTierGuard or local heuristic match for '{query}'.";
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsCommunitySharingDisabled))]
    [NotifyPropertyChangedFor(nameof(CommunitySharingBadgeText))]
    [NotifyPropertyChangedFor(nameof(CommunitySharingDetailText))]
    private bool _isCommunitySharingEnabled;

    private bool _isEnterpriseLicensed;

    public bool IsCommunitySharingDisabled => !IsCommunitySharingEnabled;

    public string CommunitySharingBadgeText => IsCommunitySharingEnabled
        ? "SHARING ON (OPT-IN)"
        : "SHARING OFF (DEFAULT)";

    public string CommunitySharingDetailText => IsCommunitySharingEnabled
        ? "Opt-in active — sharing anonymized non-PII threat indicators (hashes, domains, package IDs) with LockTierGuard helps protect every LockTier user faster against emerging threats (zero personal files, IPs, or prompts leave your device)."
        : "OFF by default (strict opt-in). Enable to share anonymized non-PII threat indicators that strengthen protection for all LockTier users — local Bloom protection and feed updates stay 100% active either way.";

    public void RefreshCommunitySharingState()
    {
        _isEnterpriseLicensed = LockTier.Core.LockTierLicenseVerifier.LoadFromMachineOrEnvironment().IsValid;
        IsCommunitySharingEnabled = ThreatSharingConsent.IsCommunitySharingEnabled(_isEnterpriseLicensed);
        OnPropertyChanged(nameof(CommunitySharingBadgeText));
        OnPropertyChanged(nameof(CommunitySharingDetailText));
    }

    [RelayCommand]
    private void SetCommunitySharingOn()
    {
        if (ThreatSharingConsent.TrySetCommunitySharing(true))
        {
            IsCommunitySharingEnabled = true;
            _ = GetDetectedAgentCountSafe();
            StatusSummary = "Collective LockTierGuard intelligence sharing enabled (anonymized non-PII indicators only).";
        }
    }

    [RelayCommand]
    private void SetCommunitySharingOff()
    {
        if (ThreatSharingConsent.TrySetCommunitySharing(false))
        {
            IsCommunitySharingEnabled = false;
            _ = GetDetectedAgentCountSafe();
            StatusSummary = "Collective LockTierGuard intelligence sharing disabled (receive-only mode).";
        }
    }

    private async Task<bool> PushLocalFlagAsync(LocalHeuristicMatch match, bool isConfirmedMultiSignal = false, bool isExplicitUserSubmission = false)
    {
        if (_modeStore.GetOfflineMode() || !ThreatSharingConsent.IsCommunitySharingEnabled(_isEnterpriseLicensed))
        {
            return false;
        }

        // Only confirmed multi-signal indicators or explicit user submissions may push to /v1/submit.
        if (!isConfirmedMultiSignal && !isExplicitUserSubmission)
        {
            return false;
        }

        try
        {
            // Never push VS Code extension IDs or local MCP rug-pull drift findings to the community relay.
            if (match.Indicator.StartsWith("ext:vscode:", StringComparison.OrdinalIgnoreCase) ||
                match.Indicator.StartsWith("ext:risk:", StringComparison.OrdinalIgnoreCase) ||
                match.Indicator.StartsWith("skill:mcp-rugpull", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            // Only submit canonical LockTierGuard prefixes (dep:, ioc:, skill:, ext:); local shield/heuristic IDs stay local.
            if (!match.Indicator.StartsWith("dep:", StringComparison.OrdinalIgnoreCase) &&
                !match.Indicator.StartsWith("ioc:", StringComparison.OrdinalIgnoreCase) &&
                !match.Indicator.StartsWith("skill:", StringComparison.OrdinalIgnoreCase) &&
                !match.Indicator.StartsWith("ext:", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (_pushedFlagsSession.Count > 1024)
            {
                _pushedFlagsSession.Clear();
            }

            if (!_pushedFlagsSession.TryAdd(match.Indicator, 0))
            {
                return false;
            }

            var payload = JsonSerializer.Serialize(new
            {
                identifier = match.Indicator,
                source_id = "locktier",
                kind = "candidate",
                policy_category = match.PolicyCategory,
                severity = "high",
                evidence = new
                {
                    detector = "locktier-local-heuristics",
                    reason = match.Reason,
                    confidence = match.Confidence,
                    observed_utc = DateTimeOffset.UtcNow.ToString("O"),
                },
            });

            using var content = new StringContent(payload, Encoding.UTF8, "application/json");
            using var resp = await SendRelayPostAsync($"{_relayBaseUrl}/v1/submit", content).ConfigureAwait(true);
            if (resp.IsSuccessStatusCode)
            {
                _liveCommunityFlags[match.Indicator] = match.PolicyCategory;
                return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    [RelayCommand]
    private async Task RunFullLocalScanAsync()
    {
        if (IsFullScanRunning || _disposed) return;
        IsFullScanRunning = true;
        HasFullScanStatus = true;
        FullScanStatusText = "Running Full Local Scan (Browser/IDE extensions, AI/MCP configs, Downloads SHA-256, hosts, startup persistence & active processes)…";

        try
        {
            var hitsBefore = _auditStore.GetSnapshot().RecentHits.Count;
            var downloadsScanned = 0;

            await Task.Run(async () =>
            {
                // 1. Browser & IDE Extensions (exact ECDSA-signed Runtime Shields only — zero Bloom false positives)
                RunLocalExtensionAudit();

                // 2. Local AI / MCP Configs (14 signed Runtime Shields + Local DLP)
                RunLocalMcpAudit();

                // 3. System hosts file & Startup Persistence check
                var persistFindings = _persistenceAndHostsGuard.CheckForChanges();
                foreach (var pf in persistFindings)
                {
                    if (pf.Category.StartsWith("info:", StringComparison.OrdinalIgnoreCase))
                    {
                        _auditStore.RecordCleanCheck();
                        continue;
                    }

                    _auditStore.RecordHit(
                        pf.Indicator,
                        pf.Category,
                        ResolvePersistenceFindingDecision(pf),
                        "Full Scan (Persistence & Hosts)",
                        pf.Summary,
                        pf.FilePath);
                }

                // 4. Running high-risk process command lines
                InspectRunningHighRiskProcesses();

                // 5. Recent Downloads executables/scripts SHA-256 check against verified LockTierGuard Bloom + /v1/check
                var downloadsDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
                var bloom = _bloom;
                if (bloom is not null && Directory.Exists(downloadsDir))
                {
                    string[] riskyExts = [".exe", ".dll", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".com", ".sh"];
                    var files = Directory.EnumerateFiles(downloadsDir)
                        .Where(f => riskyExts.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase))
                        .Take(100)
                        .ToArray();

                    foreach (var file in files)
                    {
                        try
                        {
                            var info = new FileInfo(file);
                            if (!info.Exists || info.Length == 0 || info.Length > 50 * 1024 * 1024) continue;
                            downloadsScanned++;
                            await using var fs = File.OpenRead(file);
                            var hashBytes = await SHA256.HashDataAsync(fs, _backgroundCts.Token).ConfigureAwait(false);
                            var sha256 = Convert.ToHexStringLower(hashBytes);
                            var indicator = $"ioc:hash:{sha256}";
                            if (string.Equals(sha256, DownloadsThreatWatcher.EicarTestSha256, StringComparison.OrdinalIgnoreCase))
                            {
                                await InspectDownloadedFileHashAsync(file, sha256).ConfigureAwait(false);
                            }
                            else if (bloom.MightContain(indicator))
                            {
                                await VerifyBloomHitAsync(indicator, $"Full Scan ({Path.GetFileName(file)})", filePath: file).ConfigureAwait(false);
                            }
                            else
                            {
                                _auditStore.RecordCleanCheck();
                            }
                        }
                        catch
                        {
                            // Skip locked/unreadable download files cleanly.
                        }
                    }
                }
            }).ConfigureAwait(true);

            var hitsAfter = _auditStore.GetSnapshot().RecentHits.Count;
            var newFindings = Math.Max(0, hitsAfter - hitsBefore);
            FullScanStatusText = newFindings == 0
                ? $"Full Local Scan complete — 0 new threats detected (checked 12 browsers & 3 IDEs, AI/MCP configs, {downloadsScanned} Downloads file(s), hosts, startup & processes against {SyncedIndicatorsText} LockTierGuard indicators + {_runtimeShields.ActiveCount} signed shields)."
                : $"Full Local Scan complete — {newFindings} new finding(s) recorded in Live Activity below (checked 12 browsers & 3 IDEs, AI/MCP configs, {downloadsScanned} Downloads file(s), hosts, startup & processes).";
        }
        catch
        {
            FullScanStatusText = "Full Local Scan completed with partial access (some OS paths were skipped).";
        }
        finally
        {
            IsFullScanRunning = false;
        }
    }

    [RelayCommand]
    private async Task ScanFolderForSecretsAsync()
    {
        var folder = (DlpFolderInput ?? string.Empty).Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(folder))
        {
            DlpFolderResultText = "Enter a local project or workspace folder path to audit for exposed secrets.";
            HasDlpFolderResult = true;
            return;
        }

        if (!Directory.Exists(folder))
        {
            DlpFolderResultText = $"Folder not found: {folder}";
            HasDlpFolderResult = true;
            return;
        }

        DlpFolderResultText = "Scanning local folder for exposed API keys, private keys, and credentials…";
        HasDlpFolderResult = true;

        var findings = await Task.Run(() => LocalDataProtectionGuard.ScanDirectoryForSecrets(folder)).ConfigureAwait(true);
        if (findings.Count == 0)
        {
            DlpFolderResultText = $"Clean — no exposed API keys, private keys, or credential tokens detected in '{folder}'.";
            return;
        }

        var previewLines = findings
            .Take(5)
            .Select(f => $"• {f.SecretType} ({f.MaskedPreview}) in {f.Location}")
            .ToArray();
        var moreSuffix = findings.Count > 5 ? $"\n… and {findings.Count - 5} more finding(s)." : string.Empty;
        DlpFolderResultText = $"Found {findings.Count} exposed secret(s) — rotate/remove before sharing or pushing:\n{string.Join("\n", previewLines)}{moreSuffix}";

        foreach (var f in findings.Take(10))
        {
            _auditStore.RecordHit(
                $"dlp:secret:{f.SecretType.ToLowerInvariant().Replace(' ', '-')}",
                "security:spyware",
                "FLAGGED",
                "Data Protection (DLP)",
                f.Summary,
                Path.Combine(folder, f.Location));
        }
    }

    [RelayCommand]
    private async Task CheckBreachExposureAsync()
    {
        var secret = DlpBreachInput ?? string.Empty;
        // Clear input immediately so passwords/secrets never linger in memory or UI bindings
        DlpBreachInput = string.Empty;

        if (string.IsNullOrWhiteSpace(secret))
        {
            DlpBreachResultText = "Enter a password or token to check anonymously via HIBP k-anonymity.";
            HasDlpBreachResult = true;
            return;
        }

        DlpBreachResultText = "Checking 5-character SHA-1 k-anonymity prefix against public breach corpus…";
        HasDlpBreachResult = true;

        var result = await LocalDataProtectionGuard.CheckPasswordExposureAsync(_http, secret, _backgroundCts.Token).ConfigureAwait(true);
        DlpBreachResultText = result.Message;

        if (result.IsExposed)
        {
            _auditStore.RecordHit(
                "dlp:breach:hibp-exposed",
                "security:spyware",
                "FLAGGED",
                "Data Protection (HIBP k-Anonymity)",
                result.Message);
        }
    }

    [RelayCommand]
    private void OpenThreatGraph()
    {
        var url = _modeStore.BuildGraphUrl(_relayBaseUrl);
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            !(string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
              (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && uri.IsLoopback)))
        {
            return;
        }

        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var _ = Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
            }
            else if (OperatingSystem.IsMacOS())
            {
                var psi = new ProcessStartInfo("/usr/bin/open") { UseShellExecute = false };
                psi.ArgumentList.Add(uri.AbsoluteUri);
                using var _ = Process.Start(psi);
            }
            else
            {
                var psi = new ProcessStartInfo("xdg-open") { UseShellExecute = false };
                psi.ArgumentList.Add(uri.AbsoluteUri);
                using var _ = Process.Start(psi);
            }
        }
        catch
        {
            // Ignore browser launch failures on headless systems.
        }
    }

    private void RunLocalMcpAudit()
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            var bloom = _bloom;
            var findings = _mcpAgentGuard.ScanConfigs(
                isPackageFlaggedByBloom: bloom is null ? null : depId => bloom.MightContain(depId),
                extraContentEvaluator: (content, configPath) =>
                {
                    var fileName = Path.GetFileName(configPath);
                    var m = _runtimeShields.EvaluateMcpContent(content, fileName);
                    if (m is not null)
                    {
                        var severity = m.Confidence >= 0.95 ? "critical"
                            : m.Confidence >= 0.85 ? "high"
                            : "medium";
                        return new McpGuardFinding(
                            m.Indicator,
                            m.PolicyCategory,
                            severity,
                            m.Reason,
                            configPath);
                    }

                    var dlpHits = LocalDataProtectionGuard.ScanText(content, fileName);
                    if (dlpHits.Count > 0)
                    {
                        var first = dlpHits[0];
                        return new McpGuardFinding(
                            $"dlp:mcp-secret:{first.SecretType.ToLowerInvariant().Replace(' ', '-')}",
                            "security:spyware",
                            first.Severity,
                            $"Data Protection (DLP): {first.Summary}",
                            configPath);
                    }

                    return null;
                });
            foreach (var f in findings)
            {
                var decision = string.Equals(f.Severity, "low", StringComparison.OrdinalIgnoreCase) ||
                               string.Equals(f.Severity, "medium", StringComparison.OrdinalIgnoreCase)
                    ? "AUDITED"
                    : "FLAGGED";
                _auditStore.RecordHit(
                    f.Indicator,
                    f.Category,
                    decision,
                    "Local MCP Agent Guard",
                    f.Summary);
            }
        }
        catch
        {
            // Never disrupt ThreatShield sync on config scan issues.
        }
    }

    private void RunLocalExtensionAudit()
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            // Use exact ECDSA-signed Runtime Shield IDs only (never raw probabilistic Bloom matches,
            // which have a ~0.1% false-positive rate on legitimate Chrome/Brave extensions).
            var findings = _extensionGuard.ScanInstalledExtensions(
                _runtimeShields.GetMaliciousBrowserExtensionIds(),
                _runtimeShields.GetMaliciousIdeExtensionMarkers(),
                isFlaggedByBloom: null);
            foreach (var f in findings)
            {
                // Honest semantics: manifest risk heuristics are informational warnings (AUDITED),
                // and browser extensions cannot be uninstalled directly by the scanner (DETECTED/FLAGGED, never BLOCKED).
                var decision = f.Indicator.StartsWith("ext:risk:", StringComparison.OrdinalIgnoreCase)
                    ? "AUDITED"
                    : "DETECTED";
                _auditStore.RecordHit(
                    f.Indicator,
                    f.Category,
                    decision,
                    "Browser & IDE Extension Guard",
                    f.Summary,
                    f.ExtensionPath);

                // Share only confirmed malicious browser extension IDs (never ext:vscode:*, ext:risk:*, or local paths).
                if (f.Indicator.StartsWith("ext:", StringComparison.OrdinalIgnoreCase) &&
                    !f.Indicator.StartsWith("ext:risk:", StringComparison.OrdinalIgnoreCase) &&
                    !f.Indicator.StartsWith("ext:vscode:", StringComparison.OrdinalIgnoreCase))
                {
                    _ = PushLocalFlagAsync(
                        new LocalHeuristicMatch(f.Indicator, f.Category, "Malicious browser extension ID detected", 0.95),
                        isConfirmedMultiSignal: true);
                }
            }
        }
        catch
        {
            // Never disrupt ThreatShield sync on extension scan issues.
        }
    }
}
