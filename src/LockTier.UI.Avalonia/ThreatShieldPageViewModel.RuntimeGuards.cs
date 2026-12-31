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
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.Neural;
using LockTier.Contracts.Threat;
using LockTier.Presentation;


namespace LockTier.UI.Avalonia;

public sealed partial class ThreatShieldPageViewModel
{
    /// <summary>
    /// Inspects live outbound connections in real time using the in-memory Bloom filter (~0.01 ms)
    /// and local threat heuristics, recording hits into the Threat Shield Dashboard.
    /// </summary>
    public void InspectConnections(IEnumerable<ConnectionRow> connections)
    {
        if (_disposed || connections is null)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (_seenEndpoints.Count > 4096)
        {
            var removed = 0;
            foreach (var entry in _seenEndpoints)
            {
                if (entry.Value <= now)
                {
                    _seenEndpoints.TryRemove(entry.Key, out _);
                    removed++;
                }
            }

            if (_seenEndpoints.Count > 3072)
            {
                foreach (var oldest in _seenEndpoints.OrderBy(kv => kv.Value).Take(1024))
                {
                    _seenEndpoints.TryRemove(oldest.Key, out _);
                }
            }
        }

        var bloom = _bloom;
        var cleanChecks = 0;
        foreach (var row in connections)
        {
            var appPath = row.Source.AppPath ?? string.Empty;
            if (LockTier.Core.Protection.ProtectedProcesses.IsOwnLockTierBinary(appPath, row.ProcessId))
            {
                continue;
            }

            var appName = string.IsNullOrWhiteSpace(row.AppDisplayName) ? "Unknown process" : row.AppDisplayName;

            if (!_isServiceRuntimeGuardsActive &&
                !_isServiceRuntimeGuardsAiOnly &&
                row.Source.Direction == ConnectionDirection.Outbound &&
                TryExtractRemoteHostAndPort(row.RemoteEndpoint, out var lanHost, out var lanPort) &&
                WormLateralMovementGuard.IsRfc1918PrivateIp(lanHost) &&
                WormLateralMovementGuard.IsSensitiveLateralPort(lanPort))
            {
                InspectLanLateralMovementAttempt(appName, appPath, lanHost, lanPort, row.State, now);
            }

            var host = ExtractRemoteHost(row.RemoteEndpoint);
            if (string.IsNullOrWhiteSpace(host) ||
                IsLocalOrPrivateHost(host) ||
                LocalThreatHeuristics.IsFirstPartyOpenDkgDomain(host))
            {
                continue;
            }

            var cacheKey = $"{host}|{appPath}";
            if (_seenEndpoints.TryGetValue(cacheKey, out var until) && until > now)
            {
                continue;
            }

            _seenEndpoints[cacheKey] = now.AddMinutes(10);

            var indicator = IPAddress.TryParse(host, out _)
                ? $"ioc:ip:{host}"
                : $"ioc:domain:{host}";

            if (_auditStore.IsTrusted(indicator))
            {
                cleanChecks++;
                continue;
            }

            var isProtectedInfra = LocalThreatHeuristics.IsProtectedInfrastructureIndicator(host) ||
                                   LocalThreatHeuristics.IsProtectedInfrastructureIndicator(indicator);

            // 1. Fast ~0.01 ms in-memory Bloom filter + live community flags check (never blind community flags by process name)
            if (!isProtectedInfra &&
                _liveCommunityFlags.TryGetValue(indicator, out var liveCat))
            {
                if (!_communityFlagCooldown.TryGetValue(indicator, out var flagUntil) || flagUntil <= now)
                {
                    if (_communityFlagCooldown.Count > 1024)
                    {
                        foreach (var kv in _communityFlagCooldown)
                        {
                            if (kv.Value <= now) _communityFlagCooldown.TryRemove(kv.Key, out _);
                        }
                        if (_communityFlagCooldown.Count > 1024) _communityFlagCooldown.Clear();
                    }

                    _communityFlagCooldown[indicator] = now.AddMinutes(60);
                    _auditStore.RecordHit(
                        indicator,
                        liveCat,
                        "FLAGGED",
                        $"Community Live Flag ({appName})",
                        "Matched fresh community FLAG shared across LockTier LockTierGuard nodes.");
                }
                continue;
            }

            if (!isProtectedInfra && bloom is not null && bloom.MightContain(indicator))
            {
                var remoteIp = IPAddress.TryParse(host, out _) ? host : null;
                _ = VerifyBloomHitAsync(indicator, $"Live Connection ({appName})", filePath: null, appPath: appPath, remoteIp: remoteIp);
                continue;
            }

            // 2. Local heuristic check (lookalike phishing, DGA/Punycode on caller thread;
            // Temp/Downloads raw-IP outbound Authenticode verification offloaded to background).
            var heuristic = LocalThreatHeuristics.EvaluateIndicator(host, processPath: null);
            if (heuristic is not null)
            {
                _auditStore.RecordHit(
                    heuristic.Indicator,
                    heuristic.PolicyCategory,
                    "FLAGGED",
                    $"Live Heuristic ({appName})",
                    heuristic.Reason,
                    appPath);
                continue;
            }

            if (!string.IsNullOrWhiteSpace(appPath) &&
                IPAddress.TryParse(host, out var rawIp) &&
                (rawIp.IsIPv4MappedToIPv6 ? rawIp.MapToIPv4() : rawIp).AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                !IsSignedBinaryCached(appPath))
            {
                var capturedHost = host;
                var capturedAppPath = appPath;
                var capturedAppName = appName;
                _ = Task.Run(() =>
                {
                    if (_disposed)
                    {
                        return;
                    }

                    var stagingHeuristic = LocalThreatHeuristics.EvaluateIndicator(capturedHost, capturedAppPath);
                    if (stagingHeuristic is not null && !_disposed)
                    {
                        _auditStore.RecordHit(
                            stagingHeuristic.Indicator,
                            stagingHeuristic.PolicyCategory,
                            "FLAGGED",
                            $"Live Heuristic ({capturedAppName})",
                            stagingHeuristic.Reason,
                            capturedAppPath);
                    }
                });
            }

            // 3. Outbound binary launched from Temp / Downloads / AppData -> async SHA-256 Bloom check
            if (!string.IsNullOrWhiteSpace(appPath) &&
                PersistenceAndHostsGuard.IsHighRiskTarget(appPath) &&
                (!_hashedOutboundPaths.TryGetValue(appPath, out var hashUntil) || hashUntil <= now))
            {
                if (_hashedOutboundPaths.Count > 1024)
                {
                    foreach (var kv in _hashedOutboundPaths)
                    {
                        if (kv.Value <= now) _hashedOutboundPaths.TryRemove(kv.Key, out _);
                    }
                    if (_hashedOutboundPaths.Count > 1024) _hashedOutboundPaths.Clear();
                }

                _hashedOutboundPaths[appPath] = now.AddMinutes(30);
                var capturedPath = appPath;
                var capturedName = appName;
                var capturedRemoteIp = IPAddress.TryParse(host, out _) ? host : null;
                _ = Task.Run(async () =>
                {
                    if (!File.Exists(capturedPath)) return;
                    var sha = await DownloadsThreatWatcher.ComputeSha256Async(capturedPath).ConfigureAwait(false);
                    if (string.IsNullOrWhiteSpace(sha)) return;
                    var hashInd = $"ioc:hash:{sha}";
                    if (_auditStore.IsTrusted(hashInd)) return;
                    var b = _bloom;
                    if (b is not null && b.MightContain(hashInd))
                    {
                        var quarantineFilePath =
                            PersistenceAndHostsGuard.IsUntrustedTempOrDownloadsPath(capturedPath) &&
                            !LockTier.Core.Protection.ProtectedProcesses.IsCriticalSystemProcess(capturedName, capturedPath) &&
                            !LocalThreatHeuristics.HasTrustedAuthenticodeSignature(capturedPath)
                                ? capturedPath
                                : null;
                        await VerifyBloomHitAsync(hashInd, $"Temp/Downloads Outbound ({capturedName})", quarantineFilePath, capturedPath, capturedRemoteIp).ConfigureAwait(false);
                    }
                });
            }

            cleanChecks++;
        }

        if (cleanChecks > 0)
        {
            _auditStore.RecordCleanChecks(cleanChecks);
        }
    }

    /// <summary>
    /// Evaluates a newly downloaded file's SHA-256 hash against the local Bloom filter
    /// and verifies any match against the LockTierGuard Thin Relay.
    /// </summary>
    public async Task InspectDownloadedFileHashAsync(string filePath, string sha256Hex)
    {
        if (_disposed || string.IsNullOrWhiteSpace(sha256Hex))
        {
            return;
        }

        // Respect permanent user Restore & Trust SHA-256 allowlist
        if (_quarantineStore.IsAllowedHash(sha256Hex))
        {
            _auditStore.RecordCleanCheck();
            return;
        }

        var fileName = Path.GetFileName(filePath);
        var normalizedSha = sha256Hex.Trim().ToLowerInvariant();
        var indicator = $"ioc:hash:{normalizedSha}";

        // Built-in deterministic EICAR anti-malware test file check (works 100% offline & verifies Quarantine Vault)
        if (string.Equals(normalizedSha, DownloadsThreatWatcher.EicarTestSha256, StringComparison.OrdinalIgnoreCase))
        {
            var decision = "AUDITED";
            var detail = $"EICAR anti-malware test signature matched in {ModeBadge} mode.";
            if (IsBlockMode && File.Exists(filePath))
            {
                var qRes = _quarantineStore.QuarantineFile(filePath, $"Auto-quarantined EICAR test file ({indicator})");
                if (qRes.Success)
                {
                    decision = "BLOCKED";
                    detail = "EICAR anti-malware test signature matched · Auto-quarantined to Safe Quarantine Vault.";
                }
                else
                {
                    decision = "DETECTED";
                    detail = $"EICAR anti-malware test signature matched · Quarantine skipped ({qRes.Message}).";
                }
            }

            _auditStore.RecordHit(
                indicator,
                "security:malware",
                decision,
                $"Downloads Watcher ({fileName})",
                detail,
                filePath);

            if (string.Equals(decision, "BLOCKED", StringComparison.Ordinal))
            {
                var matchedIndicator = indicator;
                LockTierAlertService.Show(
                    "Malicious download quarantined",
                    $"{fileName} matched a malware signature and was moved to Safe Quarantine Vault. Click to inspect.",
                    onOpen: () => SelectLatestMatchingHit(matchedIndicator),
                    page: typeof(ThreatShieldPageViewModel),
                    critical: true);
            }
            return;
        }

        if (_liveCommunityFlags.TryGetValue(indicator, out var liveCat))
        {
            _auditStore.RecordHit(
                indicator,
                liveCat,
                "FLAGGED",
                $"Downloads Watcher ({fileName})",
                "Matched fresh community FLAG shared across LockTier LockTierGuard nodes.",
                filePath);
            return;
        }

        var bloom = _bloom;
        // Privacy guarantee: NEVER query /v1/check for a new Downloads file unless the local Bloom
        // filter is loaded AND actually matches (eliminates sending hashes of clean Downloads files).
        if (bloom is null || !bloom.MightContain(indicator))
        {
            _auditStore.RecordCleanCheck();
            return;
        }

        await VerifyBloomHitAsync(indicator, $"Downloads Watcher ({fileName})", filePath).ConfigureAwait(false);
    }

    private async Task VerifyBloomHitAsync(
        string indicator,
        string processOrSource,
        string? filePath = null,
        string? appPath = null,
        string? remoteIp = null)
    {
        if (_disposed || _modeStore.GetOfflineMode())
        {
            return;
        }

        if (_auditStore.IsTrusted(indicator))
        {
            _auditStore.RecordCleanCheck();
            return;
        }

        if (indicator.StartsWith("ioc:hash:", StringComparison.OrdinalIgnoreCase) &&
            _quarantineStore.IsAllowedHash(indicator))
        {
            _auditStore.RecordCleanCheck();
            return;
        }

        try
        {
            var url = $"{_relayBaseUrl}/v1/check?indicator={Uri.EscapeDataString(indicator)}";
            using var resp = await SendRelayGetAsync(url).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                _auditStore.RecordCleanCheck();
                return;
            }

            var text = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            var verdict = root.TryGetProperty("verdict", out var v) ? (v.GetString() ?? "unknown") : "unknown";
            var category = root.TryGetProperty("policy_category", out var cat) ? (cat.GetString() ?? "security:malware") : "security:malware";
            if (string.Equals(verdict, "unknown", StringComparison.OrdinalIgnoreCase) ||
                category.StartsWith("privacy:", StringComparison.OrdinalIgnoreCase))
            {
                // Ads/trackers (privacy:*) are handled by Privacy Dashboard; keep ThreatShield strictly security-only.
                _auditStore.RecordCleanCheck();
                return;
            }

            var isBlockAction = IsBlockMode && string.Equals(verdict, "block", StringComparison.OrdinalIgnoreCase);
            var enforcementNote = string.Empty;
            if (isBlockAction)
            {
                // Real enforcement #1: auto-quarantine confirmed malicious downloaded files
                if (!string.IsNullOrWhiteSpace(filePath) && File.Exists(filePath))
                {
                    var qRes = _quarantineStore.QuarantineFile(filePath, $"Auto-quarantined verified {category} threat ({indicator})");
                    enforcementNote = qRes.Success ? " · Auto-quarantined" : $" · Quarantine skipped ({qRes.Message})";
                }
                // Real enforcement #2: apply OS firewall outbound block rule for confirmed malicious IP connection.
                // Never create an app-wide firewall kill rule from a domain-only hit (domain hits stay alert/DNS-blocked).
                else if (!string.IsNullOrWhiteSpace(appPath) &&
                         !string.IsNullOrWhiteSpace(remoteIp) &&
                         IPAddress.TryParse(remoteIp, out _) &&
                         _onBlockThreatEndpoint is not null)
                {
                    var blocked = await _onBlockThreatEndpoint(appPath, remoteIp, $"{category} ({indicator})").ConfigureAwait(false);
                    enforcementNote = blocked ? " · Firewall rule applied" : " · Firewall enforcement pending";
                }
            }

            var isFlagVerdict = string.Equals(verdict, "flag", StringComparison.OrdinalIgnoreCase);
            var decision = isBlockAction ? "BLOCKED" : (isFlagVerdict ? "FLAGGED" : "AUDITED");
            _auditStore.RecordHit(
                indicator,
                category,
                decision,
                processOrSource,
                $"Realtime LockTierGuard match ({verdict.ToUpperInvariant()}) in {ModeBadge} mode{enforcementNote}.",
                filePath);

            if (isBlockAction)
            {
                var matchedIndicator = indicator;
                LockTierAlertService.Show(
                    "Critical threat blocked",
                    $"{processOrSource}: verified {category} threat blocked{enforcementNote}. Click to inspect.",
                    onOpen: () => SelectLatestMatchingHit(matchedIndicator),
                    page: typeof(ThreatShieldPageViewModel),
                    critical: true);
            }
        }
        catch
        {
            // Fail-open when offline.
        }
    }

    private void InspectLanLateralMovementAttempt(
        string appName,
        string appPath,
        string destinationIp,
        int destinationPort,
        string? connectionState,
        DateTimeOffset now)
    {
        if (_seenLanAttempts.Count > 2048)
        {
            foreach (var entry in _seenLanAttempts)
            {
                if (entry.Value <= now)
                {
                    _seenLanAttempts.TryRemove(entry.Key, out _);
                }
            }
        }

        var failedOrSynOnly = IsFailedOrSynOnlyState(connectionState);
        var attemptKey = $"{appName}|{appPath}|{destinationIp}:{destinationPort}|{(failedOrSynOnly ? 1 : 0)}";
        if (_seenLanAttempts.TryGetValue(attemptKey, out var seenUntil) && seenUntil > now)
        {
            return;
        }

        _seenLanAttempts[attemptKey] = now.AddSeconds(30);

        var trimmedPath = (appPath ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(trimmedPath))
        {
            EvaluateLanLateralMovementAttempt(appName, appPath ?? string.Empty, destinationIp, destinationPort, now, isSigned: false, failedOrSynOnly);
            return;
        }

        if (_authenticodeCache.TryGetValue(trimmedPath, out var cachedSigned))
        {
            EvaluateLanLateralMovementAttempt(appName, trimmedPath, destinationIp, destinationPort, now, cachedSigned, failedOrSynOnly);
            return;
        }

        // F11: Cold signature cache — offload trust verification off the UI/caller thread before
        // evaluating the worm guard so signed or trusted Linux binaries are never misclassified as unsigned.
        var capturedAppName = appName;
        var capturedPath = trimmedPath;
        var capturedIp = destinationIp;
        var capturedPort = destinationPort;
        var capturedNow = now;
        var capturedFailed = failedOrSynOnly;
        _ = Task.Run(() =>
        {
            if (_disposed)
            {
                return;
            }

            bool resolvedSigned;
            try
            {
                resolvedSigned = ResolveTrustedBinarySignature(capturedPath);
                if (_authenticodeCache.Count > 1024)
                {
                    _authenticodeCache.Clear();
                }

                _authenticodeCache[capturedPath] = resolvedSigned;
            }
            catch
            {
                resolvedSigned = false;
            }

            if (!_disposed)
            {
                EvaluateLanLateralMovementAttempt(
                    capturedAppName,
                    capturedPath,
                    capturedIp,
                    capturedPort,
                    capturedNow,
                    resolvedSigned,
                    capturedFailed);
            }
        });
    }

    private void EvaluateLanLateralMovementAttempt(
        string appName,
        string appPath,
        string destinationIp,
        int destinationPort,
        DateTimeOffset now,
        bool isSigned,
        bool failedOrSynOnly)
    {
        var verdict = _wormLateralMovementGuard.RecordAttempt(new LanConnectionAttempt(
            appName,
            appPath,
            destinationIp,
            destinationPort,
            now,
            IsSignedTrustedBinary: isSigned,
            ConnectionFailedOrSynOnly: failedOrSynOnly));

        if (!verdict.IsLateralMovementDetected)
        {
            return;
        }

        var indicator = $"ioc:behavior:lan-lateral:{verdict.ProcessName.ToLowerInvariant()}";
        if (_auditStore.IsTrusted(indicator))
        {
            return;
        }

        var cooldownKey = $"{verdict.ProcessName}|{verdict.ProcessPath}";
        if (_wormAlertCooldown.TryGetValue(cooldownKey, out var cooldownUntil) && cooldownUntil > now)
        {
            return;
        }

        if (_wormAlertCooldown.Count > 512)
        {
            _wormAlertCooldown.Clear();
        }

        _wormAlertCooldown[cooldownKey] = now.AddMinutes(10);

        // Strictly Alert-only (FLAGGED) — NEVER silently cut LAN connectivity.
        _auditStore.RecordHit(
            indicator,
            "security:malware",
            "FLAGGED",
            $"Worm Guard ({appName})",
            verdict.Reason,
            string.IsNullOrWhiteSpace(appPath) ? null : appPath);

        LockTierAlertService.Show(
            "Suspected LAN lateral movement",
            $"{appName}: {verdict.Reason} Click to inspect.",
            onOpen: () => SelectLatestMatchingHit(indicator),
            page: typeof(ThreatShieldPageViewModel),
            critical: string.Equals(verdict.Severity, "critical", StringComparison.OrdinalIgnoreCase));
    }

    private static bool ResolveTrustedBinarySignature(string trimmedPath) =>
        LocalThreatHeuristics.HasTrustedAuthenticodeSignature(trimmedPath) ||
        WormLateralMovementGuard.IsTrustedLinuxInstalledBinary(trimmedPath);

    private readonly ConcurrentDictionary<string, byte> _authenticodeInFlight = new(StringComparer.OrdinalIgnoreCase);

    private bool IsSignedBinaryCached(string appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath))
        {
            return false;
        }

        var trimmed = appPath.Trim();
        if (_authenticodeCache.TryGetValue(trimmed, out var cached))
        {
            return cached;
        }

        if (!_disposed && _authenticodeInFlight.TryAdd(trimmed, 0))
        {
            _ = Task.Run(() =>
            {
                try
                {
                    var signed = ResolveTrustedBinarySignature(trimmed);
                    if (_authenticodeCache.Count > 1024)
                    {
                        _authenticodeCache.Clear();
                    }

                    _authenticodeCache[trimmed] = signed;
                }
                catch
                {
                    _authenticodeCache[trimmed] = false;
                }
                finally
                {
                    _authenticodeInFlight.TryRemove(trimmed, out _);
                }
            });
        }

        return false;
    }

    private static bool TryExtractRemoteHostAndPort(string? remoteEndpoint, out string host, out int port)
    {
        host = string.Empty;
        port = 0;

        var raw = (remoteEndpoint ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(raw) || raw == "—")
        {
            return false;
        }

        if (raw.StartsWith('['))
        {
            var end = raw.IndexOf(']');
            if (end <= 1 || end + 2 >= raw.Length || raw[end + 1] != ':')
            {
                return false;
            }

            if (!int.TryParse(raw[(end + 2)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out port) ||
                port <= 0 || port > 65535)
            {
                return false;
            }

            host = raw[1..end].Trim().ToLowerInvariant();
            return !string.IsNullOrEmpty(host);
        }

        var colon = raw.LastIndexOf(':');
        if (colon <= 0 || raw.IndexOf(':') != colon || colon + 1 >= raw.Length)
        {
            return false;
        }

        if (!int.TryParse(raw[(colon + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out port) ||
            port <= 0 || port > 65535)
        {
            return false;
        }

        host = raw[..colon].Trim().TrimEnd('.').ToLowerInvariant();
        return !string.IsNullOrEmpty(host);
    }

    private static bool IsFailedOrSynOnlyState(string? state)
    {
        if (string.IsNullOrWhiteSpace(state))
        {
            return false;
        }

        return state.Equals("SynSent", StringComparison.OrdinalIgnoreCase) ||
               state.Equals("SYN_SENT", StringComparison.OrdinalIgnoreCase) ||
               state.Equals("SynSentWait", StringComparison.OrdinalIgnoreCase) ||
               state.Equals("Failed", StringComparison.OrdinalIgnoreCase) ||
               state.Equals("Refused", StringComparison.OrdinalIgnoreCase) ||
               state.Equals("Reset", StringComparison.OrdinalIgnoreCase);
    }

    private static string? ExtractRemoteHost(string? remoteEndpoint)
    {
        var raw = (remoteEndpoint ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(raw) || raw == "—")
        {
            return null;
        }

        // Handle bracketed IPv6 [2001:db8::1]:443
        if (raw.StartsWith('['))
        {
            var end = raw.IndexOf(']');
            return end > 1 ? raw[1..end].Trim().ToLowerInvariant() : null;
        }

        var colon = raw.LastIndexOf(':');
        if (colon > 0 && raw.IndexOf(':') == colon)
        {
            raw = raw[..colon];
        }

        return raw.Trim().TrimEnd('.').ToLowerInvariant();
    }

    private static bool IsLocalOrPrivateHost(string host)
    {
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!IPAddress.TryParse(host, out var ip))
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            return true;
        }

        var b = ip.GetAddressBytes();
        if (b.Length == 4)
        {
            return b[0] == 10
                || b[0] == 127
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254);
        }

        return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal;
    }

    private async Task RunPeriodicSyncLoopAsync(CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMinutes(60));
            var ticks = 0;
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                if (_modeStore.GetOfflineMode())
                {
                    continue;
                }

                ticks++;
                if (ticks % 6 == 0)
                {
                    // Every 6 hours: full Bloom + Graph overview + community flags refresh
                    Dispatcher.UIThread.Post(() => _ = RefreshStatusAsync());
                }
                else
                {
                    // Every 60 minutes: lightweight community live flags refresh
                    try
                    {
                        using var flagsResp = await SendRelayGetAsync($"{_relayBaseUrl}/v1/flags/recent", ct).ConfigureAwait(false);
                        if (flagsResp.IsSuccessStatusCode)
                        {
                            var flagsText = await flagsResp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                            using var flagsDoc = JsonDocument.Parse(flagsText);
                            if (flagsDoc.RootElement.TryGetProperty("flags", out var flagsEl) &&
                                flagsEl.ValueKind == JsonValueKind.Array)
                            {
                                ReplaceLiveCommunityFlags(flagsEl);
                            }
                        }
                    }
                    catch
                    {
                        // Ignore transient offline errors
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static readonly HashSet<string> WatchedScriptOrBackupProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "vssadmin", "wbadmin", "wmic", "bcdedit", "mshta", "certutil", "powershell", "pwsh", "curl", "wget",
    };

    private async Task RunProcessCommandGuardLoopAsync(CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(25));
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                if (_disposed) break;
                try
                {
                    InspectRunningHighRiskProcesses();
                }
                catch
                {
                    // Never crash background guard loop.
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void InspectRunningHighRiskProcesses()
    {
        // Single kernel process-table snapshot instead of N separate GetProcessesByName enumerations.
        Process[] allProcesses;
        try
        {
            allProcesses = Process.GetProcesses();
        }
        catch
        {
            return;
        }

        if (_inspectedPids.Count > 512)
        {
            var livePids = new HashSet<int>();
            foreach (var p in allProcesses)
            {
                try { livePids.Add(p.Id); } catch { }
            }

            foreach (var stalePid in _inspectedPids.Keys)
            {
                if (!livePids.Contains(stalePid))
                {
                    _inspectedPids.TryRemove(stalePid, out _);
                }
            }
        }

        foreach (var proc in allProcesses)
        {
            using (proc)
            {
                string name;
                int pid;
                long startTicks = -1;
                try
                {
                    name = proc.ProcessName;
                    if (!WatchedScriptOrBackupProcesses.Contains(name))
                    {
                        continue;
                    }

                    pid = proc.Id;
                    try { startTicks = proc.StartTime.ToUniversalTime().Ticks; } catch { startTicks = -1; }
                }
                catch
                {
                    continue;
                }

                if (OwnHelperPids.ContainsKey(pid))
                {
                    continue;
                }

                if (_inspectedPids.TryGetValue(pid, out var seenTicks) && seenTicks == startTicks)
                {
                    continue;
                }

                _inspectedPids[pid] = startTicks;
                var cmdLine = TryReadProcessCommandLine(pid);
                if (string.IsNullOrWhiteSpace(cmdLine))
                {
                    continue;
                }

                var match = _runtimeShields.EvaluateCommandLine(cmdLine, name, out var shieldRequestsKill);
                var shouldTerminate = shieldRequestsKill;
                if (match is null)
                {
                    match = LocalThreatHeuristics.EvaluateCommandLine(cmdLine, name);
                    shouldTerminate = match is not null && match.Confidence >= 0.90;
                }
                if (match is null)
                {
                    match = LocalDataProtectionGuard.EvaluateCommandLineForDataLeak(cmdLine, name);
                    shouldTerminate = match is not null && match.Confidence >= 0.90;
                }
                if (match is null)
                {
                    if (NeuralProcessSpawnObserver is { } observer)
                    {
                        string? exePath = null;
                        try { exePath = proc.MainModule?.FileName; } catch { }
                        observer(name, pid, exePath, cmdLine);
                    }

                    continue;
                }

                if (_auditStore.IsTrusted(match.Indicator))
                {
                    continue;
                }

                var killedNote = string.Empty;
                if (IsBlockMode && shouldTerminate && !IsProtectedSystemProcess(name))
                {
                    try
                    {
                        proc.Kill(entireProcessTree: true);
                        killedNote = " · Process terminated";
                    }
                    catch
                    {
                        killedNote = " · Requires elevation to terminate";
                    }
                }

                _auditStore.RecordHit(
                    match.Indicator,
                    match.PolicyCategory,
                    IsBlockMode && shouldTerminate ? "BLOCKED" : "FLAGGED",
                    $"Command Guard ({name})",
                    match.Reason + killedNote);

                if (IsBlockMode && shouldTerminate)
                {
                    var cmdIndicator = match.Indicator;
                    LockTierAlertService.Show(
                        "Malicious process blocked",
                        $"Command Guard ({name}): {match.Reason}{killedNote}. Click to inspect.",
                        onOpen: () => SelectLatestMatchingHit(cmdIndicator),
                        page: typeof(ThreatShieldPageViewModel),
                        critical: true);
                }
            }
        }
    }

    private const int MaxLiveCommunityFlags = 2000;

    private void ReplaceLiveCommunityFlags(JsonElement flagsEl)
    {
        var fresh = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in flagsEl.EnumerateArray())
        {
            if (fresh.Count >= MaxLiveCommunityFlags)
            {
                break;
            }

            var fid = item.TryGetProperty("identifier", out var idEl) ? idEl.GetString() : null;
            var fcat = item.TryGetProperty("policy_category", out var catEl) ? (catEl.GetString() ?? "security:malware") : "security:malware";
            if (!string.IsNullOrWhiteSpace(fid) && !LocalThreatHeuristics.IsProtectedInfrastructureIndicator(fid))
            {
                fresh[fid] = fcat;
            }
        }

        // Remove stale/purged flags so revoked false positives disappear immediately without restart
        foreach (var existingKey in _liveCommunityFlags.Keys)
        {
            if (!fresh.ContainsKey(existingKey))
            {
                _liveCommunityFlags.TryRemove(existingKey, out _);
            }
        }

        foreach (var kv in fresh)
        {
            _liveCommunityFlags[kv.Key] = kv.Value;
        }
    }

    private void SyncRuntimeShieldsToWatchers()
    {
        if (_runtimeShields.ActiveCount <= 0) return;
        AntiRansomwareWatcher.RegisterDynamicExtensions(_runtimeShields.GetRansomwareExtensions());
        AntiRansomwareWatcher.RegisterDynamicNoteMarkers(_runtimeShields.GetRansomwareNoteMarkers());
        if (_isServiceRuntimeGuardsActive && !_isServiceRuntimeGuardsAiOnly && !_disposed)
        {
            _ = PushUserRuntimeGuardsConfigAsync(_backgroundCts.Token);
        }
    }

    private static bool IsProtectedSystemProcess(string processName)
    {
        var lower = processName.Trim().ToLowerInvariant();
        return lower is "locktier" or "locktier.desktop" or "locktier.service"
            or "system" or "idle" or "smss" or "csrss" or "wininit"
            or "winlogon" or "services" or "lsass" or "svchost"
            or "explorer" or "dwm" or "conhost";
    }

    private static readonly string[] TrustedCommonProcessTokens =
    [
        "system", "svchost", "telegram", "discord", "chrome", "brave", "msedge", "edge",
        "firefox", "vivaldi", "opera", "code", "cursor", "windsurf", "steam", "spotify",
        "onedrive", "teams", "slack", "zoom", "git", "dotnet", "node", "python", "pwsh",
        "powershell", "locktier", "antigravity",
    ];

    private static bool IsTrustedCommonProcess(string appDisplayName)
    {
        if (string.IsNullOrWhiteSpace(appDisplayName))
        {
            return false;
        }

        var lower = appDisplayName.Trim().ToLowerInvariant();
        foreach (var token in TrustedCommonProcessTokens)
        {
            if (lower == token ||
                lower == token + ".exe" ||
                lower.StartsWith(token + " ", StringComparison.Ordinal) ||
                lower.StartsWith(token + ".", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private string? TryReadProcessCommandLine(int pid)
    {
        if (pid == Environment.ProcessId || OwnHelperPids.ContainsKey(pid))
        {
            return null;
        }

        try
        {
            if (OperatingSystem.IsLinux())
            {
                var raw = File.ReadAllText($"/proc/{pid}/cmdline");
                return raw.Replace('\0', ' ').Trim();
            }

            if (OperatingSystem.IsMacOS())
            {
                if (!CmdLineQueryGate.Wait(0)) return null;
                int? psPid = null;
                try
                {
                    using var ps = new Process();
                    ps.StartInfo = new ProcessStartInfo
                    {
                        FileName = "ps",
                        Arguments = $"-p {pid} -o command=",
                        RedirectStandardOutput = true,
                        UseShellExecute = false,
                        CreateNoWindow = true,
                    };
                    if (!ps.Start()) return null;
                    psPid = ps.Id;
                    if (OwnHelperPids.Count > 512)
                    {
                        OwnHelperPids.Clear();
                    }
                    OwnHelperPids[psPid.Value] = 0;
                    var readTask = ps.StandardOutput.ReadToEndAsync();
                    if (!readTask.Wait(1500))
                    {
                        try { ps.Kill(entireProcessTree: true); } catch { }
                        return null;
                    }

                    ps.WaitForExit(500);
                    var output = readTask.Result;
                    return string.IsNullOrWhiteSpace(output) ? null : output.Trim();
                }
                finally
                {
                    if (psPid.HasValue)
                    {
                        OwnHelperPids.TryRemove(psPid.Value, out _);
                    }

                    CmdLineQueryGate.Release();
                }
            }

            if (OperatingSystem.IsWindows())
            {
                // Native Win32 NtQueryInformationProcess(ProcessCommandLineInformation) —
                // zero child process spawns (no wmic.exe/powershell.exe) and zero WMI/COM heap growth.
                return TryReadWindowsCommandLineNative(pid);
            }
        }
        catch
        {
            // Ignore access denied / exited process
        }

        return null;
    }

    private static string? TryReadWindowsCommandLineNative(int pid)
    {
        const uint ProcessQueryLimitedInformation = 0x1000;
        const int ProcessCommandLineInformation = 60;
        const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
        const int StatusBufferTooSmall = unchecked((int)0xC0000023);

        var handle = OpenProcessNative(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
        {
            return null;
        }

        var buffer = IntPtr.Zero;
        try
        {
            var length = 4096;
            buffer = Marshal.AllocHGlobal(length);
            var status = NtQueryInformationProcessNative(
                handle,
                ProcessCommandLineInformation,
                buffer,
                length,
                out var returnLength);

            if ((status == StatusInfoLengthMismatch || status == StatusBufferTooSmall) &&
                returnLength > length && returnLength <= 131072)
            {
                Marshal.FreeHGlobal(buffer);
                length = returnLength;
                buffer = Marshal.AllocHGlobal(length);
                status = NtQueryInformationProcessNative(
                    handle,
                    ProcessCommandLineInformation,
                    buffer,
                    length,
                    out _);
            }

            if (status != 0)
            {
                return null;
            }

            var unicode = Marshal.PtrToStructure<UnicodeStringNative>(buffer);
            if (unicode.Length == 0 || unicode.Buffer == IntPtr.Zero)
            {
                return null;
            }

            var cmdLine = Marshal.PtrToStringUni(unicode.Buffer, unicode.Length / 2);
            return string.IsNullOrWhiteSpace(cmdLine) ? null : cmdLine.Trim();
        }
        catch
        {
            return null;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }
            CloseHandleNative(handle);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeStringNative
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [DllImport("kernel32.dll", EntryPoint = "OpenProcess", SetLastError = true)]
    private static extern IntPtr OpenProcessNative(uint desiredAccess, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", EntryPoint = "CloseHandle", SetLastError = true)]
    private static extern bool CloseHandleNative(IntPtr handle);

    [DllImport("ntdll.dll", EntryPoint = "NtQueryInformationProcess")]
    private static extern int NtQueryInformationProcessNative(
        IntPtr processHandle,
        int processInformationClass,
        IntPtr processInformation,
        int processInformationLength,
        out int returnLength);

    internal const int RuntimeGuardEventsPageLimit = 200;
    private const int MaxRuntimeGuardDrainIterations = 5;
    private const int MaxIngestedRuntimeGuardEventKeys = 4096;
    internal const int ConsecutivePollFailureFallbackThreshold = 3;

    private void StartLocalRuntimeGuardWatchers()
    {
        bool startLoop;
        CancellationToken localToken = default;
        lock (_localWatchersGate)
        {
            if (_disposed || !_enableBackgroundGuards)
            {
                return;
            }

            startLoop = _localWatchersCts is null || _localWatchersCts.IsCancellationRequested;
            if (startLoop)
            {
                try { _localWatchersCts?.Dispose(); } catch { }
                _localWatchersCts = CancellationTokenSource.CreateLinkedTokenSource(_backgroundCts.Token);
                localToken = _localWatchersCts.Token;
            }

            _downloadsWatcher ??= new DownloadsThreatWatcher(InspectDownloadedFileHashAsync, _downloadsPathOverride);
            _ransomwareWatcher ??= new AntiRansomwareWatcher(OnRansomwareAlert);
        }

        SyncRuntimeShieldsToWatchers();
        if (startLoop)
        {
            _ = RunPersistenceAndHostsGuardLoopAsync(localToken);
        }

        NotifyRuntimeGuardsStatusChanged();
    }

    private void StopLocalRuntimeGuardWatchers()
    {
        CancellationTokenSource? ctsToDispose;
        DownloadsThreatWatcher? downloadsToDispose;
        AntiRansomwareWatcher? ransomwareToDispose;
        lock (_localWatchersGate)
        {
            ctsToDispose = _localWatchersCts;
            _localWatchersCts = null;
            downloadsToDispose = _downloadsWatcher;
            _downloadsWatcher = null;
            ransomwareToDispose = _ransomwareWatcher;
            _ransomwareWatcher = null;
        }

        if (ctsToDispose is not null)
        {
            try { ctsToDispose.Cancel(); } catch { }
            try { ctsToDispose.Dispose(); } catch { }
        }

        try { downloadsToDispose?.Dispose(); } catch { }
        try { ransomwareToDispose?.Dispose(); } catch { }

        if (!_disposed)
        {
            NotifyRuntimeGuardsStatusChanged();
        }
    }

    public void OnServiceReconnected()
    {
        if (_disposed || _serviceClient is null || !_enableBackgroundGuards)
        {
            return;
        }

        _runtimeGuardsReconnectTask = ProbeServiceRuntimeGuardsAsync(startFallbackOnFailure: false, _backgroundCts.Token);
    }

    private Task InitializeServiceRuntimeGuardsAsync(CancellationToken ct) =>
        ProbeServiceRuntimeGuardsAsync(startFallbackOnFailure: true, ct);

    private async Task ProbeServiceRuntimeGuardsAsync(bool startFallbackOnFailure, CancellationToken ct)
    {
        if (_serviceClient is null || _disposed)
        {
            return;
        }

        var acquired = false;
        try
        {
            await _serviceRuntimeGuardsProbeGate.WaitAsync(ct).ConfigureAwait(false);
            acquired = true;
            if (_disposed)
            {
                return;
            }

            var status = await _serviceClient
                .SendAsync<RuntimeGuardsStatusDto>(IpcCommandTypes.RuntimeGuardsStatus, null, ct)
                .ConfigureAwait(false);

            if (status is null)
            {
                if (startFallbackOnFailure && !_isServiceRuntimeGuardsActive && !_isServiceRuntimeGuardsAiOnly)
                {
                    StartLocalRuntimeGuardWatchers();
                }

                EnsureServiceRuntimeGuardsLoopRunning();
                return;
            }

            _lastServiceRuntimeGuardsStatus = status;
            Interlocked.Exchange(ref _consecutiveRuntimeGuardPollFailures, 0);

            if (status.InstanceId != Guid.Empty)
            {
                if (_serviceRuntimeGuardsInstanceId != Guid.Empty &&
                    status.InstanceId != _serviceRuntimeGuardsInstanceId)
                {
                    _lastRuntimeGuardSequence = 0;
                }

                _serviceRuntimeGuardsInstanceId = status.InstanceId;
            }

            _isServiceRuntimeGuardsAiOnly = status.IsAiOnly;
            _isServiceRuntimeGuardsActive = !status.IsAiOnly;
            _serviceDownloadsWatching = !status.IsAiOnly && status.DownloadsWatching;

            // Hand ownership to the service (or disable host guards in AI-Only profile) with zero duplicate watchers.
            StopLocalRuntimeGuardWatchers();
            NotifyRuntimeGuardsStatusChanged();

            if (!status.IsAiOnly)
            {
                await PushUserRuntimeGuardsConfigAsync(ct).ConfigureAwait(false);
                await PollServiceRuntimeGuardEventsOnceAsync(ct).ConfigureAwait(false);
            }
            else if (status.EtwReconSentinelRunning)
            {
                // In --profile ai-only, skip host watcher config push and host fallback,
                // but still poll service events when the AI-safe ETW recon sentinel is running.
                await PollServiceRuntimeGuardEventsOnceAsync(ct).ConfigureAwait(false);
            }

            EnsureServiceRuntimeGuardsLoopRunning();
        }
        catch (OperationCanceledException)
        {
        }
        catch
        {
            if (startFallbackOnFailure && !_disposed)
            {
                // Older service build or IPC unavailable -> fall back cleanly to local watchers.
                _isServiceRuntimeGuardsActive = false;
                _isServiceRuntimeGuardsAiOnly = false;
                _serviceDownloadsWatching = false;
                StartLocalRuntimeGuardWatchers();
            }

            EnsureServiceRuntimeGuardsLoopRunning();
        }
        finally
        {
            if (acquired)
            {
                try { _serviceRuntimeGuardsProbeGate.Release(); } catch (ObjectDisposedException) { }
            }
        }
    }

    private void EnsureServiceRuntimeGuardsLoopRunning()
    {
        if (_disposed || _serviceClient is null || !_enableBackgroundGuards)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _serviceRuntimeGuardsLoopStarted, 1, 0) == 0)
        {
            _ = RunServiceRuntimeGuardsPollLoopAsync(_backgroundCts.Token);
        }
    }

    private async Task PushUserRuntimeGuardsConfigAsync(CancellationToken ct)
    {
        if (_serviceClient is null || _disposed || _isServiceRuntimeGuardsAiOnly)
        {
            return;
        }

        try
        {
            var existing = _lastServiceRuntimeGuardsStatus;
            var hasConfiguredWatchedPaths = existing?.WatchedPaths is { Count: > 0 };
            var hasConfiguredDownloadsPath = !string.IsNullOrWhiteSpace(existing?.DownloadsPath);
            var hasExistingPathConfig = hasConfiguredWatchedPaths || hasConfiguredDownloadsPath;

            IReadOnlyList<string>? watchedPaths = null;
            if (!hasConfiguredWatchedPaths)
            {
                var defaults = AntiRansomwareWatcher.ResolveDefaultProtectedPaths().ToArray();
                watchedPaths = defaults.Length > 0 ? defaults : null;
            }

            string? downloadsPath = null;
            if (!hasConfiguredDownloadsPath)
            {
                downloadsPath = !string.IsNullOrWhiteSpace(_downloadsPathOverride)
                    ? _downloadsPathOverride
                    : ResolveDefaultUserDownloadsPath();
            }

            IReadOnlyList<string>? startupDirs = null;
            if (!hasExistingPathConfig)
            {
                var defaults = PersistenceAndHostsGuard.ResolveDefaultStartupDirs();
                startupDirs = defaults.Length > 0 ? defaults : null;
            }

            string[]? dynamicExtensions = null;
            string[]? dynamicNoteMarkers = null;
            if (_runtimeShields.ActiveCount > 0)
            {
                var exts = _runtimeShields.GetRansomwareExtensions().ToArray();
                if (exts.Length > 0)
                {
                    dynamicExtensions = exts;
                }

                var notes = _runtimeShields.GetRansomwareNoteMarkers().ToArray();
                if (notes.Length > 0)
                {
                    dynamicNoteMarkers = notes;
                }
            }

            var config = new RuntimeGuardsConfigDto(
                Enabled: true,
                AntiRansomwareEnabled: true,
                WormGuardEnabled: true,
                PersistenceGuardEnabled: true,
                DownloadsWatcherEnabled: true,
                Mode: _mode,
                WatchedPaths: watchedPaths,
                DownloadsPath: downloadsPath,
                StartupDirs: startupDirs,
                RansomwareExtensions: dynamicExtensions,
                RansomwareNoteMarkers: dynamicNoteMarkers);

            var updated = await _serviceClient
                .SendAsync<RuntimeGuardsStatusDto>(IpcCommandTypes.RuntimeGuardsConfigure, config, ct)
                .ConfigureAwait(false);
            if (updated is not null)
            {
                _lastServiceRuntimeGuardsStatus = updated;
                _isServiceRuntimeGuardsAiOnly = updated.IsAiOnly;
                _isServiceRuntimeGuardsActive = !updated.IsAiOnly;
                _serviceDownloadsWatching = !updated.IsAiOnly && updated.DownloadsWatching;
                NotifyRuntimeGuardsStatusChanged();
            }
        }
        catch
        {
            // Keep service consumer mode resilient if configure fails transiently.
        }
    }

    private volatile bool _isPresentationVisible = true;

    public void SetPresentationVisible(bool visible) => _isPresentationVisible = visible;

    private bool ShouldPollServiceRuntimeGuardEvents =>
        _isServiceRuntimeGuardsActive || (_isServiceRuntimeGuardsAiOnly && EtwReconSentinelRunning);

    private async Task RunServiceRuntimeGuardsPollLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!_disposed && !ct.IsCancellationRequested)
            {
                // Poll every 5s when the window is visible and service guards are active; when minimized
                // to tray, yield to ShellViewModel's 15s tray timer so we never duplicate IPC polls.
                var activePolling = ShouldPollServiceRuntimeGuardEvents;
                var delay = activePolling && _isPresentationVisible
                    ? TimeSpan.FromSeconds(5)
                    : TimeSpan.FromSeconds(60);
                await Task.Delay(delay, ct).ConfigureAwait(false);

                if (_disposed)
                {
                    break;
                }

                if (!_isPresentationVisible && activePolling)
                {
                    continue;
                }

                if (ShouldPollServiceRuntimeGuardEvents)
                {
                    await PollServiceRuntimeGuardEventsOnceAsync(ct).ConfigureAwait(false);
                }
                else
                {
                    await ProbeServiceRuntimeGuardsAsync(startFallbackOnFailure: false, ct).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private bool TryMarkRuntimeGuardEventIngested(Guid instanceId, string eventId)
    {
        var key = $"{instanceId:N}:{eventId}";
        lock (_ingestedEventsGate)
        {
            if (!_ingestedRuntimeGuardEventKeys.Add(key))
            {
                return false;
            }

            _ingestedRuntimeGuardEventOrder.Enqueue(key);
            while (_ingestedRuntimeGuardEventOrder.Count > MaxIngestedRuntimeGuardEventKeys)
            {
                var oldest = _ingestedRuntimeGuardEventOrder.Dequeue();
                _ingestedRuntimeGuardEventKeys.Remove(oldest);
            }

            return true;
        }
    }

    private void RecordRuntimeGuardPollFailure()
    {
        var failures = Interlocked.Increment(ref _consecutiveRuntimeGuardPollFailures);
        if (failures >= ConsecutivePollFailureFallbackThreshold && _isServiceRuntimeGuardsActive && !_disposed)
        {
            _isServiceRuntimeGuardsActive = false;
            _isServiceRuntimeGuardsAiOnly = false;
            _serviceDownloadsWatching = false;
            StartLocalRuntimeGuardWatchers();
            EnsureServiceRuntimeGuardsLoopRunning();
        }
    }

    internal async Task PollServiceRuntimeGuardEventsOnceAsync(CancellationToken ct)
    {
        if (_serviceClient is null || _disposed || !ShouldPollServiceRuntimeGuardEvents)
        {
            return;
        }

        var acquired = false;
        try
        {
            await _serviceRuntimeGuardsPollGate.WaitAsync(ct).ConfigureAwait(false);
            acquired = true;

            if (_serviceClient is null || _disposed || !ShouldPollServiceRuntimeGuardEvents)
            {
                return;
            }

            for (var iteration = 0; iteration < MaxRuntimeGuardDrainIterations; iteration++)
            {
                if (_disposed || !ShouldPollServiceRuntimeGuardEvents)
                {
                    return;
                }

                var requestedSince = _lastRuntimeGuardSequence > 0 ? _lastRuntimeGuardSequence : (long?)null;
                var request = new RuntimeGuardsEventsRequest(
                    SinceSequence: requestedSince,
                    Limit: RuntimeGuardEventsPageLimit,
                    IncludeAcknowledged: false);
                var response = await _serviceClient
                    .SendAsync<RuntimeGuardsEventsResponse>(IpcCommandTypes.RuntimeGuardsEvents, request, ct)
                    .ConfigureAwait(false);

                if (response is null)
                {
                    RecordRuntimeGuardPollFailure();
                    return;
                }

                Interlocked.Exchange(ref _consecutiveRuntimeGuardPollFailures, 0);

                var instanceChanged = response.InstanceId != Guid.Empty &&
                                      _serviceRuntimeGuardsInstanceId != Guid.Empty &&
                                      response.InstanceId != _serviceRuntimeGuardsInstanceId;
                var sequenceRegressed = response.LatestSequence < _lastRuntimeGuardSequence;

                if (response.InstanceId != Guid.Empty && _serviceRuntimeGuardsInstanceId == Guid.Empty)
                {
                    _serviceRuntimeGuardsInstanceId = response.InstanceId;
                }

                if (instanceChanged || sequenceRegressed)
                {
                    if (response.InstanceId != Guid.Empty)
                    {
                        _serviceRuntimeGuardsInstanceId = response.InstanceId;
                    }

                    _lastRuntimeGuardSequence = 0;

                    // If we polled with a stale SinceSequence > 0, immediately re-query from 0
                    // so events emitted after service restart are not missed.
                    if (requestedSince is > 0)
                    {
                        continue;
                    }
                }

                var effectiveInstanceId = response.InstanceId != Guid.Empty
                    ? response.InstanceId
                    : _serviceRuntimeGuardsInstanceId;

                if (response.Events is null || response.Events.Count == 0)
                {
                    if (response.LatestSequence > _lastRuntimeGuardSequence)
                    {
                        _lastRuntimeGuardSequence = response.LatestSequence;
                    }

                    break;
                }

                var ackIds = new List<string>(response.Events.Count);
                var highestProcessedSequence = _lastRuntimeGuardSequence;

                foreach (var ev in response.Events)
                {
                    if (_disposed)
                    {
                        break;
                    }

                    if (ev.Sequence > highestProcessedSequence)
                    {
                        highestProcessedSequence = ev.Sequence;
                    }

                    if (!string.IsNullOrWhiteSpace(ev.Id))
                    {
                        ackIds.Add(ev.Id);
                        if (!TryMarkRuntimeGuardEventIngested(effectiveInstanceId, ev.Id))
                        {
                            continue;
                        }
                    }

                    if (string.Equals(ev.Guard, "downloads", StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrWhiteSpace(ev.Sha256))
                    {
                        if (string.Equals(ev.Category, "downloads:hashed", StringComparison.OrdinalIgnoreCase) ||
                            (!string.IsNullOrWhiteSpace(ev.FilePath) && File.Exists(ev.FilePath)))
                        {
                            await InspectDownloadedFileHashAsync(ev.FilePath ?? string.Empty, ev.Sha256)
                                .ConfigureAwait(false);
                            continue;
                        }
                    }

                    if (string.Equals(ev.Guard, "ransomware", StringComparison.OrdinalIgnoreCase))
                    {
                        OnRansomwareAlert(new RansomwareAlert(
                            ev.Indicator,
                            ev.Detail,
                            ev.FilePath ?? string.Empty,
                            ev.SourceLabel));
                        continue;
                    }

                    if (ev.Category.StartsWith("info:", StringComparison.OrdinalIgnoreCase))
                    {
                        _auditStore.RecordCleanCheck();
                        continue;
                    }

                    if (_auditStore.IsTrusted(ev.Indicator))
                    {
                        continue;
                    }

                    _auditStore.RecordHit(
                        ev.Indicator,
                        ev.Category,
                        ev.Decision,
                        ev.SourceLabel,
                        ev.Detail,
                        ev.FilePath);

                    var isCritical = string.Equals(ev.Severity, "critical", StringComparison.OrdinalIgnoreCase);
                    var isHighOrCritical = isCritical ||
                                           string.Equals(ev.Severity, "high", StringComparison.OrdinalIgnoreCase);
                    if (isHighOrCritical)
                    {
                        var matchedIndicator = ev.Indicator;
                        if (string.Equals(ev.Guard, "worm", StringComparison.OrdinalIgnoreCase))
                        {
                            LockTierAlertService.Show(
                                "Suspected LAN lateral movement",
                                $"{ev.SourceLabel}: {ev.Detail} Click to inspect.",
                                onOpen: () => SelectLatestMatchingHit(matchedIndicator),
                                page: typeof(ThreatShieldPageViewModel),
                                critical: isCritical);
                        }
                        else if (string.Equals(ev.Guard, "persistence", StringComparison.OrdinalIgnoreCase))
                        {
                            LockTierAlertService.Show(
                                "Persistence or hosts tamper detected",
                                $"{ev.SourceLabel}: {ev.Detail} Click to inspect.",
                                onOpen: () => SelectLatestMatchingHit(matchedIndicator),
                                page: typeof(ThreatShieldPageViewModel),
                                critical: isCritical);
                        }
                        else if (string.Equals(ev.Guard, "recon", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(ev.Category, "recon", StringComparison.OrdinalIgnoreCase))
                        {
                            LockTierAlertService.Show(
                                "Local recon burst detected",
                                $"{ev.SourceLabel}: {ev.Detail} Click to inspect.",
                                onOpen: () => SelectLatestMatchingHit(matchedIndicator),
                                page: typeof(ThreatShieldPageViewModel),
                                critical: isCritical);
                        }
                    }
                }

                // Advance sequence ONLY to the highest ev.Sequence actually processed (never skip past Limit).
                var advancedByEvents = highestProcessedSequence > _lastRuntimeGuardSequence;
                if (advancedByEvents)
                {
                    _lastRuntimeGuardSequence = highestProcessedSequence;
                }
                else if (response.Events.Count < RuntimeGuardEventsPageLimit &&
                         response.LatestSequence > _lastRuntimeGuardSequence)
                {
                    _lastRuntimeGuardSequence = response.LatestSequence;
                }

                if (ackIds.Count > 0 && !_disposed)
                {
                    try
                    {
                        await _serviceClient
                            .SendAsync<RuntimeGuardsStatusDto>(
                                IpcCommandTypes.RuntimeGuardsAcknowledge,
                                new RuntimeGuardsAcknowledgeRequest(EventIds: ackIds, AcknowledgeAll: false),
                                ct)
                            .ConfigureAwait(false);
                    }
                    catch
                    {
                        // Non-fatal; events will be skipped next poll via SinceSequence / dedupe set.
                    }
                }

                // Drain in a loop while a full page was returned and cursor actually advanced.
                if (response.Events.Count < RuntimeGuardEventsPageLimit || !advancedByEvents)
                {
                    break;
                }
            }
        }
        catch (ObjectDisposedException)
        {
        }
        catch (OperationCanceledException)
        {
        }
        catch
        {
            RecordRuntimeGuardPollFailure();
        }
        finally
        {
            if (acquired)
            {
                try { _serviceRuntimeGuardsPollGate.Release(); } catch (ObjectDisposedException) { }
            }
        }
    }

    public bool EtwReconSentinelAvailable => _lastServiceRuntimeGuardsStatus?.EtwReconSentinelAvailable ?? false;

    public bool EtwReconSentinelRunning => _lastServiceRuntimeGuardsStatus?.EtwReconSentinelRunning ?? false;

    public string EtwReconSentinelStatusText
    {
        get
        {
            var status = _lastServiceRuntimeGuardsStatus;
            if (status is null)
            {
                return "ETW Local Recon Sentinel: Unavailable (service offline)";
            }

            var detail = string.IsNullOrWhiteSpace(status.EtwReconSentinelStatus)
                ? (status.EtwReconSentinelRunning ? "Active (ETW real-time)" : "Unavailable")
                : status.EtwReconSentinelStatus;
            return $"ETW Local Recon Sentinel: {detail}";
        }
    }

    private void NotifyRuntimeGuardsStatusChanged()
    {
        if (Dispatcher.UIThread.CheckAccess())
        {
            OnPropertyChanged(nameof(IsServiceRuntimeGuardsActive));
            OnPropertyChanged(nameof(IsServiceRuntimeGuardsAiOnly));
            OnPropertyChanged(nameof(RuntimeGuardsHostBadge));
            OnPropertyChanged(nameof(IsDownloadsWatching));
            OnPropertyChanged(nameof(RealtimeGuardBadge));
            OnPropertyChanged(nameof(EtwReconSentinelAvailable));
            OnPropertyChanged(nameof(EtwReconSentinelRunning));
            OnPropertyChanged(nameof(EtwReconSentinelStatusText));
        }
        else
        {
            Dispatcher.UIThread.Post(() =>
            {
                if (_disposed) return;
                OnPropertyChanged(nameof(IsServiceRuntimeGuardsActive));
                OnPropertyChanged(nameof(IsServiceRuntimeGuardsAiOnly));
                OnPropertyChanged(nameof(RuntimeGuardsHostBadge));
                OnPropertyChanged(nameof(IsDownloadsWatching));
                OnPropertyChanged(nameof(RealtimeGuardBadge));
                OnPropertyChanged(nameof(EtwReconSentinelAvailable));
                OnPropertyChanged(nameof(EtwReconSentinelRunning));
                OnPropertyChanged(nameof(EtwReconSentinelStatusText));
            });
        }
    }

    private static string? ResolveDefaultUserDownloadsPath()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(home))
        {
            return null;
        }

        var path = Path.Combine(home, "Downloads");
        return Directory.Exists(path) ? path : null;
    }

    internal static string ResolvePersistenceFindingDecision(PersistenceOrHostsFinding finding) =>
        finding.Category.StartsWith("info:", StringComparison.OrdinalIgnoreCase)
            ? "AUDITED"
            : "FLAGGED";

    private async Task RunPersistenceAndHostsGuardLoopAsync(CancellationToken ct)
    {
        try
        {
            // Initial baseline capture right after startup (off the UI thread)
            await Task.Run(() => _persistenceAndHostsGuard.CheckForChanges(), ct).ConfigureAwait(false);

            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(60));
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                if (_disposed) break;
                try
                {
                    var findings = await Task.Run(() => _persistenceAndHostsGuard.CheckForChanges(), ct).ConfigureAwait(false);
                    foreach (var f in findings)
                    {
                        if (f.Category.StartsWith("info:", StringComparison.OrdinalIgnoreCase))
                        {
                            _auditStore.RecordCleanCheck();
                            continue;
                        }

                        _auditStore.RecordHit(
                            f.Indicator,
                            f.Category,
                            ResolvePersistenceFindingDecision(f),
                            f.SourceLabel,
                            f.Summary,
                            f.FilePath);

                        // Privacy guarantee: local hosts file entries and Startup filenames stay strictly on this PC.
                    }
                }
                catch
                {
                    // Never crash background guard loop.
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
