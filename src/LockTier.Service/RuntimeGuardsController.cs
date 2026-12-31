// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using LockTier.Contracts;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;
using LockTier.Core;
using LockTier.Core.Protection;
using LockTier.Core.RuntimeGuards;
using LockTier.Presentation;
using Microsoft.Extensions.Logging;

namespace LockTier.Service;

/// <summary>
/// Service-owned 24/7 host for Layers 5–8 runtime guards:
/// <list type="bullet">
///   <item>Layer 5: <see cref="AntiRansomwareWatcher"/> (user Documents / Desktop)</item>
///   <item>Layer 6: <see cref="WormLateralMovementGuard"/> (RFC1918 LAN lateral movement)</item>
///   <item>Layer 7: <see cref="PersistenceAndHostsGuard"/> (hosts file + startup/registry baseline)</item>
///   <item>Layer 8: <see cref="DownloadsThreatWatcher"/> (user Downloads SHA-256 watcher)</item>
/// </list>
/// Buffers alerts in a thread-safe bounded ring buffer with monotonic sequence numbers so the
/// Desktop/Tray UI can consume and acknowledge events over IPC without running duplicate watchers.
/// <c>ClipboardClickFixGuard</c> stays strictly in Desktop/Tray (interactive Session 1).
/// </summary>
public sealed partial class RuntimeGuardsController : IDisposable
{
    [LoggerMessage(EventId = 6101, Level = LogLevel.Information, Message = "Runtime guards configured by {Actor}: enabled={Enabled}, mode={Mode}, watchedPaths={WatchedCount}, downloads={HasDownloads}.")]
    private static partial void LogConfigured(ILogger logger, string actor, bool enabled, string mode, int watchedCount, bool hasDownloads);

    [LoggerMessage(EventId = 6102, Level = LogLevel.Warning, Message = "Persistence & Hosts guard check failed.")]
    private static partial void LogPersistenceCheckFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 6103, Level = LogLevel.Warning, Message = "Failed to start service AntiRansomwareWatcher.")]
    private static partial void LogRansomwareWatcherFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 6104, Level = LogLevel.Warning, Message = "Failed to start service DownloadsThreatWatcher.")]
    private static partial void LogDownloadsWatcherFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 6105, Level = LogLevel.Warning, Message = "Failed to initialize service PersistenceAndHostsGuard.")]
    private static partial void LogPersistenceInitFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 6106, Level = LogLevel.Warning, Message = "Failed to persist runtime-guards.json.")]
    private static partial void LogPersistConfigFailed(ILogger logger, Exception exception);
    public const int MaxBufferedEvents = 500;
    public const int MaxBufferedDownloadHashEvents = 250;
    private const string ConfigFileName = "runtime-guards.json";
    private const string PersistenceBaselineFileName = "persistence_hosts_baseline.json";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
    };

    private readonly object _sync = new();
    private readonly object _persistenceCheckLock = new();
    private readonly Guid _instanceId = Guid.NewGuid();
    private readonly string _stateDirectory;
    private readonly string _configPath;
    private readonly string _persistenceBaselinePath;
    private readonly ProtectionSettingsStore? _protectionSettingsStore;
    private readonly Func<EnterpriseManagedPolicy> _loadManagedPolicy;
    private readonly Func<bool>? _isAiOnlyOverride;
    private readonly Func<string?>? _userProfileResolver;
    private readonly Func<string?>? _userSidResolver;
    private readonly ILogger<RuntimeGuardsController>? _logger;
    private readonly ILocalReconSentinel? _reconSentinel;

    private readonly WormLateralMovementGuard _wormGuard = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seenLanAttempts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _wormAlertCooldown = new(StringComparer.OrdinalIgnoreCase);

    private readonly List<BufferedEvent> _events = new();
    private readonly List<BufferedEvent> _downloadHashEvents = new();
    private long _sequence;
    private RuntimeGuardsConfigDto _config;
    private AntiRansomwareWatcher? _ransomwareWatcher;
    private DownloadsThreatWatcher? _downloadsWatcher;
    private PersistenceAndHostsGuard? _persistenceGuard;
    private DateTimeOffset? _lastPersistenceCheckUtc;
    private string? _lastError;
    private bool _started;
    private bool _disposed;

    public RuntimeGuardsController(
        ProtectionSettingsStore? protectionSettingsStore = null,
        ILogger<RuntimeGuardsController>? logger = null,
        string? stateDirectory = null,
        Func<EnterpriseManagedPolicy>? loadManagedPolicy = null,
        Func<bool>? isAiOnlyOverride = null,
        Func<string?>? userProfileResolver = null,
        Func<string?>? userSidResolver = null,
        ILocalReconSentinel? reconSentinel = null)
    {
        _protectionSettingsStore = protectionSettingsStore;
        _logger = logger;
        _reconSentinel = reconSentinel;
        if (_reconSentinel is not null)
        {
            _reconSentinel.AlertRaised += OnLocalReconBurstAlert;
        }
        _stateDirectory = string.IsNullOrWhiteSpace(stateDirectory)
            ? LockTierPaths.MachineDataDirectory
            : stateDirectory;
        _configPath = Path.Combine(_stateDirectory, ConfigFileName);
        _persistenceBaselinePath = Path.Combine(_stateDirectory, PersistenceBaselineFileName);
        _loadManagedPolicy = loadManagedPolicy ?? (() =>
            EnterpriseManagedPolicy.Load(LockTierLicenseVerifier.LoadFromMachineOrEnvironment()));
        _isAiOnlyOverride = isAiOnlyOverride;
        _userProfileResolver = userProfileResolver;
        _userSidResolver = userSidResolver;
        _config = LoadConfig();
        ApplyDynamicRansomwareMarkers(_config);
    }

    public RuntimeGuardsStatusDto GetStatus()
    {
        lock (_sync)
        {
            var isAiOnly = EvaluateIsAiOnly();
            var antiRansomwareWatching = !isAiOnly && (_ransomwareWatcher?.IsWatching ?? false);
            var downloadsWatching = !isAiOnly && (_downloadsWatcher?.IsWatching ?? false);
            var persistenceActive = !isAiOnly && _config.Enabled && _config.PersistenceGuardEnabled && _persistenceGuard is not null;
            var wormActive = !isAiOnly && _config.Enabled && _config.WormGuardEnabled && _started;
            var active = !isAiOnly && _config.Enabled && _started &&
                         (antiRansomwareWatching || downloadsWatching || persistenceActive || wormActive);

            var unacknowledged = 0;
            foreach (var entry in _events)
            {
                if (!entry.Event.Acknowledged)
                {
                    unacknowledged++;
                }
            }

            IReadOnlyList<string> watchedPaths = _ransomwareWatcher?.WatchedPaths
                ?? (IReadOnlyList<string>)(_config.WatchedPaths ?? Array.Empty<string>());
            var downloadsPath = _downloadsWatcher?.WatchedPath ?? _config.DownloadsPath;

            return new RuntimeGuardsStatusDto(
                Active: active,
                IsAiOnly: isAiOnly,
                Mode: NormalizeMode(_config.Mode),
                AntiRansomwareWatching: antiRansomwareWatching,
                DownloadsWatching: downloadsWatching,
                PersistenceActive: persistenceActive,
                WormGuardActive: wormActive,
                WatchedPaths: watchedPaths,
                DownloadsPath: downloadsPath,
                UnacknowledgedCount: unacknowledged,
                LatestSequence: _sequence,
                LastPersistenceCheckUtc: _lastPersistenceCheckUtc,
                LastError: _lastError,
                InstanceId: _instanceId,
                EtwReconSentinelAvailable: _reconSentinel?.IsAvailable ?? false,
                EtwReconSentinelRunning: _reconSentinel?.IsRunning ?? false,
                EtwReconSentinelStatus: _reconSentinel?.StatusText ?? "Unavailable");
        }
    }

    public RuntimeGuardsEventsResponse GetEvents(RuntimeGuardsEventsRequest? request = null)
    {
        request ??= new RuntimeGuardsEventsRequest();
        var limit = Math.Clamp(request.Limit <= 0 ? 200 : request.Limit, 1, MaxBufferedEvents);
        var since = request.SinceSequence;
        var includeAcknowledged = request.IncludeAcknowledged;

        lock (_sync)
        {
            var matched = new List<RuntimeGuardEventDto>();
            var i = 0;
            var j = 0;
            while (matched.Count < limit && (i < _events.Count || j < _downloadHashEvents.Count))
            {
                BufferedEvent entry;
                if (i < _events.Count &&
                    (j >= _downloadHashEvents.Count || _events[i].Sequence <= _downloadHashEvents[j].Sequence))
                {
                    entry = _events[i++];
                }
                else
                {
                    entry = _downloadHashEvents[j++];
                }

                if (since.HasValue && entry.Sequence <= since.Value)
                {
                    continue;
                }

                if (!includeAcknowledged && entry.Event.Acknowledged)
                {
                    continue;
                }

                matched.Add(entry.Event);
            }

            return new RuntimeGuardsEventsResponse(_sequence, matched, _instanceId);
        }
    }

    public RuntimeGuardsStatusDto Configure(RuntimeGuardsConfigDto config, string actor)
    {
        ArgumentNullException.ThrowIfNull(config);

        var sentinelAction = SentinelAction.None;
        lock (_sync)
        {
            if (_disposed)
            {
                return GetStatus();
            }

            // Validate incoming WatchedPaths / DownloadsPath / StartupDirs BEFORE persisting
            // so invalid, UNC, device, reparse, or out-of-profile paths are rejected with InvalidRequest.
            var userProfile = ResolveInteractiveUserProfileDir();
            var validatedIncoming = ValidateIncomingPathsOrThrow(config, userProfile);

            var merged = MergeConfig(_config, validatedIncoming);
            var normalized = NormalizeConfig(merged);
            _config = normalized;
            ApplyDynamicRansomwareMarkers(normalized);
            SaveConfig(normalized);

            if (_started)
            {
                sentinelAction = RebuildWatchersLocked();
            }

            if (_logger is not null && _logger.IsEnabled(LogLevel.Information))
            {
                var watchedCount = normalized.WatchedPaths?.Count ?? 0;
                var hasDownloads = !string.IsNullOrWhiteSpace(normalized.DownloadsPath);
                LogConfigured(
                    _logger,
                    actor,
                    normalized.Enabled,
                    normalized.Mode,
                    watchedCount,
                    hasDownloads);
            }
        }

        // Invoke sentinel lifecycle outside _sync to prevent AB-BA lock inversion with AlertRaised.
        ApplySentinelAction(sentinelAction);
        return GetStatus();
    }

    public RuntimeGuardsStatusDto Acknowledge(RuntimeGuardsAcknowledgeRequest request, string actor)
    {
        ArgumentNullException.ThrowIfNull(request);

        lock (_sync)
        {
            if (request.AcknowledgeAll)
            {
                AcknowledgeAllInList(_events);
                AcknowledgeAllInList(_downloadHashEvents);
            }
            else if (request.EventIds is { Count: > 0 })
            {
                var ids = new HashSet<string>(request.EventIds.Where(id => !string.IsNullOrWhiteSpace(id)), StringComparer.Ordinal);
                if (ids.Count > 0)
                {
                    AcknowledgeMatchingInList(_events, ids);
                    AcknowledgeMatchingInList(_downloadHashEvents, ids);
                }
            }

            return GetStatus();
        }
    }

    private static void AcknowledgeAllInList(List<BufferedEvent> list)
    {
        for (var i = 0; i < list.Count; i++)
        {
            if (!list[i].Event.Acknowledged)
            {
                list[i] = list[i] with { Event = list[i].Event with { Acknowledged = true } };
            }
        }
    }

    private static void AcknowledgeMatchingInList(List<BufferedEvent> list, HashSet<string> ids)
    {
        for (var i = 0; i < list.Count; i++)
        {
            if (!list[i].Event.Acknowledged && ids.Contains(list[i].Event.Id))
            {
                list[i] = list[i] with { Event = list[i].Event with { Acknowledged = true } };
            }
        }
    }

    public void StartWatchers()
    {
        var sentinelAction = SentinelAction.None;
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _started = true;
            sentinelAction = RebuildWatchersLocked();
        }

        ApplySentinelAction(sentinelAction);
    }

    public void InspectSnapshot(ConnectionSnapshot? snapshot)
    {
        if (snapshot is null || _disposed)
        {
            return;
        }

        bool active;
        lock (_sync)
        {
            active = !_disposed && _config.Enabled && _config.WormGuardEnabled && !EvaluateIsAiOnly();
        }

        if (!active)
        {
            return;
        }

        var now = snapshot.CapturedUtc == default ? DateTimeOffset.UtcNow : snapshot.CapturedUtc;
        if (_seenLanAttempts.Count > 2048)
        {
            foreach (var entry in _seenLanAttempts)
            {
                if (entry.Value <= now)
                {
                    _seenLanAttempts.TryRemove(entry.Key, out _);
                }
            }

            if (_seenLanAttempts.Count > 2048)
            {
                var toEvict = _seenLanAttempts
                    .OrderBy(kv => kv.Value)
                    .Take(_seenLanAttempts.Count / 2)
                    .Select(kv => kv.Key)
                    .ToArray();
                foreach (var key in toEvict)
                {
                    _seenLanAttempts.TryRemove(key, out _);
                }
            }
        }

        foreach (var conn in snapshot.Connections)
        {
            if (conn.Direction != ConnectionDirection.Outbound)
            {
                continue;
            }

            var appPath = conn.AppPath ?? string.Empty;
            if (ProtectedProcesses.IsOwnLockTierBinary(appPath, conn.ProcessId))
            {
                continue;
            }

            if (!TryExtractRemoteHostAndPort(conn.RemoteEndpoint, out var lanHost, out var lanPort) ||
                !WormLateralMovementGuard.IsRfc1918PrivateIp(lanHost) ||
                !WormLateralMovementGuard.IsSensitiveLateralPort(lanPort))
            {
                continue;
            }

            var appName = string.IsNullOrWhiteSpace(conn.AppDisplayName) ? "Unknown process" : conn.AppDisplayName.Trim();
            var failedOrSynOnly = IsFailedOrSynOnlyState(conn.State);
            var attemptKey = $"{appName}|{appPath}|{lanHost}:{lanPort}|{(failedOrSynOnly ? 1 : 0)}";
            if (_seenLanAttempts.TryGetValue(attemptKey, out var seenUntil) && seenUntil > now)
            {
                continue;
            }

            _seenLanAttempts[attemptKey] = now.AddSeconds(30);

            var isSigned = ResolveTrustedBinary(appPath, conn.SignatureStatus);
            var verdict = _wormGuard.RecordAttempt(new LanConnectionAttempt(
                appName,
                appPath,
                lanHost,
                lanPort,
                now,
                IsSignedTrustedBinary: isSigned,
                ConnectionFailedOrSynOnly: failedOrSynOnly));

            if (!verdict.IsLateralMovementDetected)
            {
                continue;
            }

            var cooldownKey = $"{verdict.ProcessName}|{verdict.ProcessPath}";
            if (_wormAlertCooldown.TryGetValue(cooldownKey, out var cooldownUntil) && cooldownUntil > now)
            {
                continue;
            }

            if (_wormAlertCooldown.Count > 512)
            {
                foreach (var expired in _wormAlertCooldown.Where(kv => kv.Value <= now).Select(kv => kv.Key).ToArray())
                {
                    _wormAlertCooldown.TryRemove(expired, out _);
                }

                if (_wormAlertCooldown.Count > 512)
                {
                    foreach (var oldest in _wormAlertCooldown.OrderBy(kv => kv.Value).Take(_wormAlertCooldown.Count - 256).Select(kv => kv.Key).ToArray())
                    {
                        _wormAlertCooldown.TryRemove(oldest, out _);
                    }
                }
            }

            _wormAlertCooldown[cooldownKey] = now.AddMinutes(10);

            RecordEvent(
                guard: "worm",
                indicator: $"ioc:behavior:lan-lateral:{verdict.ProcessName.ToLowerInvariant()}",
                category: "security:malware",
                decision: "FLAGGED",
                sourceLabel: $"Worm Guard ({appName})",
                detail: verdict.Reason,
                filePath: string.IsNullOrWhiteSpace(appPath) ? null : appPath,
                sha256: null,
                severity: verdict.Severity);
        }
    }

    public IReadOnlyList<RuntimeGuardEventDto> RunPersistenceCheck()
    {
        lock (_persistenceCheckLock)
        {
            PersistenceAndHostsGuard? guard;
            var shouldStopSentinel = false;
            lock (_sync)
            {
                if (_disposed)
                {
                    return Array.Empty<RuntimeGuardEventDto>();
                }

                // If guards are disabled, dispose all watchers (including ETW recon sentinel).
                if (!_config.Enabled)
                {
                    DisposeHostWatchersLocked();
                    shouldStopSentinel = true;
                }
                else if (EvaluateIsAiOnly())
                {
                    // If MDM flips deployment profile to ai-only, dispose host watchers
                    // (ransomware/downloads/persistence) while keeping AI-safe ETW recon sentinel active.
                    DisposeHostWatchersLocked();
                    return Array.Empty<RuntimeGuardEventDto>();
                }
                else if (!_config.PersistenceGuardEnabled)
                {
                    return Array.Empty<RuntimeGuardEventDto>();
                }

                guard = _persistenceGuard;
            }

            if (shouldStopSentinel)
            {
                ApplySentinelAction(SentinelAction.Stop);
                return Array.Empty<RuntimeGuardEventDto>();
            }

            if (guard is null)
            {
                return Array.Empty<RuntimeGuardEventDto>();
            }

            try
            {
                var findings = guard.CheckForChanges();
                var recorded = new List<RuntimeGuardEventDto>();
                lock (_sync)
                {
                    _lastPersistenceCheckUtc = DateTimeOffset.UtcNow;
                    _lastError = null;
                }

                foreach (var finding in findings)
                {
                    if (finding.Category.StartsWith("info:", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var evt = RecordEvent(
                        guard: "persistence",
                        indicator: finding.Indicator,
                        category: finding.Category,
                        decision: "FLAGGED",
                        sourceLabel: finding.SourceLabel,
                        detail: finding.Summary,
                        filePath: finding.FilePath,
                        sha256: null,
                        severity: finding.Severity);
                    recorded.Add(evt);
                }

                return recorded;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                lock (_sync)
                {
                    _lastError = ex.Message;
                }

                if (_logger is not null)
                {
                    LogPersistenceCheckFailed(_logger, ex);
                }

                return Array.Empty<RuntimeGuardEventDto>();
            }
        }
    }

    internal Task OnDownloadedFileHashedAsync(string filePath, string sha256)
    {
        if (_disposed || string.IsNullOrWhiteSpace(sha256))
        {
            return Task.CompletedTask;
        }

        var normalizedSha = sha256.Trim().ToLowerInvariant();
        var fileName = Path.GetFileName(filePath);
        var indicator = $"ioc:hash:{normalizedSha}";

        string mode;
        lock (_sync)
        {
            if (_disposed || !_config.Enabled || !_config.DownloadsWatcherEnabled || EvaluateIsAiOnly())
            {
                return Task.CompletedTask;
            }

            mode = NormalizeMode(_config.Mode);
        }

        if (string.Equals(normalizedSha, DownloadsThreatWatcher.EicarTestSha256, StringComparison.OrdinalIgnoreCase))
        {
            var isBlock = string.Equals(mode, "block", StringComparison.OrdinalIgnoreCase);
            RecordEvent(
                guard: "downloads",
                indicator: indicator,
                category: "security:malware",
                decision: isBlock ? "DETECTED" : "AUDITED",
                sourceLabel: $"Downloads Watcher ({fileName})",
                detail: $"EICAR anti-malware test signature matched in {mode.ToUpperInvariant()} mode (service watcher).",
                filePath: filePath,
                sha256: normalizedSha,
                severity: "high");
            return Task.CompletedTask;
        }

        RecordEvent(
            guard: "downloads",
            indicator: indicator,
            category: "downloads:hashed",
            decision: "PENDING_CHECK",
            sourceLabel: $"Downloads Watcher ({fileName})",
            detail: $"Downloaded file hashed by service for Threat Shield verification ({fileName}).",
            filePath: filePath,
            sha256: normalizedSha,
            severity: "info");
        return Task.CompletedTask;
    }

    internal RuntimeGuardEventDto RecordEvent(
        string guard,
        string indicator,
        string category,
        string decision,
        string sourceLabel,
        string detail,
        string? filePath,
        string? sha256,
        string severity)
    {
        lock (_sync)
        {
            var seq = ++_sequence;
            var dto = new RuntimeGuardEventDto(
                Id: $"rg-{seq}",
                TimestampUtc: DateTimeOffset.UtcNow,
                Guard: guard,
                Indicator: indicator,
                Category: category,
                Decision: decision,
                SourceLabel: sourceLabel,
                Detail: detail,
                FilePath: filePath,
                Sha256: sha256,
                Severity: severity,
                Acknowledged: false,
                Sequence: seq);

            if (string.Equals(category, "downloads:hashed", StringComparison.OrdinalIgnoreCase))
            {
                _downloadHashEvents.Add(new BufferedEvent(seq, dto));
                if (_downloadHashEvents.Count > MaxBufferedDownloadHashEvents)
                {
                    _downloadHashEvents.RemoveRange(0, _downloadHashEvents.Count - MaxBufferedDownloadHashEvents);
                }
            }
            else
            {
                _events.Add(new BufferedEvent(seq, dto));
                if (_events.Count > MaxBufferedEvents)
                {
                    _events.RemoveRange(0, _events.Count - MaxBufferedEvents);
                }
            }

            return dto;
        }
    }

    public void Dispose()
    {
        ILocalReconSentinel? sentinelToDispose;
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            DisposeHostWatchersLocked();
            sentinelToDispose = _reconSentinel;
        }

        // Unsubscribe FIRST and stop/dispose outside _sync (serialized via _sentinelGate) so an
        // in-flight AlertRaised callback waiting on _sync can never AB-BA deadlock with shutdown.
        if (sentinelToDispose is not null)
        {
            sentinelToDispose.AlertRaised -= OnLocalReconBurstAlert;
            lock (_sentinelGate)
            {
                try { sentinelToDispose.Stop(); } catch { }
                try { sentinelToDispose.Dispose(); } catch { }
            }
        }
    }

    internal RuntimeGuardEventDto? IngestReconBurstAlert(LocalReconBurstAlert alert)
    {
        if (_disposed || alert is null)
        {
            return null;
        }

        lock (_sync)
        {
            if (_disposed || !_config.Enabled)
            {
                return null;
            }
        }

        var normalizedProc = string.IsNullOrWhiteSpace(alert.ProcessName)
            ? "unknown"
            : alert.ProcessName.Trim().ToLowerInvariant();
        var sourceLabel = alert.IsAiHarnessOrRuntime
            ? $"ETW Recon Sentinel (AI Runtime: {alert.ProcessName})"
            : $"ETW Recon Sentinel ({alert.ProcessName})";

        // Strictly advisory/alert only (FLAGGED) — never auto-kill benign IDEs or runtimes.
        return RecordEvent(
            guard: "recon",
            indicator: $"ioc:behavior:local-recon:{normalizedProc}",
            category: "recon",
            decision: "FLAGGED",
            sourceLabel: sourceLabel,
            detail: alert.Summary,
            filePath: string.IsNullOrWhiteSpace(alert.ProcessPath) ? null : alert.ProcessPath,
            sha256: null,
            severity: string.IsNullOrWhiteSpace(alert.Severity) ? "medium" : alert.Severity);
    }

    private void OnLocalReconBurstAlert(LocalReconBurstAlert alert)
    {
        _ = IngestReconBurstAlert(alert);
    }

    private enum SentinelAction
    {
        None = 0,
        Start = 1,
        Stop = 2,
    }

    private readonly object _sentinelGate = new();

    private void ApplySentinelAction(SentinelAction action)
    {
        if (_reconSentinel is null || action == SentinelAction.None)
        {
            return;
        }

        lock (_sentinelGate)
        {
            try
            {
                if (action == SentinelAction.Start)
                {
                    if (!_disposed)
                    {
                        _reconSentinel.Start();
                    }
                }
                else if (action == SentinelAction.Stop)
                {
                    _reconSentinel.Stop();
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                lock (_sync)
                {
                    _lastError = $"ETW recon sentinel {action}: {ex.Message}";
                }
            }
        }
    }

    private SentinelAction RebuildWatchersLocked()
    {
        DisposeHostWatchersLocked();
        _lastError = null;

        if (!_config.Enabled)
        {
            return SentinelAction.Stop;
        }

        // Start ETW Local Recon Sentinel in both full service mode and ai-only profile
        // (advisory host/AI-harness recon telemetry does not touch OS firewall or ransomware watchers).
        if (EvaluateIsAiOnly())
        {
            return SentinelAction.Start;
        }

        var userProfile = ResolveInteractiveUserProfileDir();
        var userUid = ResolveInteractiveUserUid();

        // 1. Anti-Ransomware Watcher (Layer 5)
        if (_config.AntiRansomwareEnabled)
        {
            var watchedPaths = ResolveEffectiveWatchedPaths(_config.WatchedPaths, userProfile);
            if (watchedPaths.Count > 0)
            {
                try
                {
                    _ransomwareWatcher = new AntiRansomwareWatcher(OnRansomwareAlert, watchedPaths, userUid);
                }
                catch (Exception ex)
                {
                    _lastError = ex.Message;
                    if (_logger is not null)
                    {
                        LogRansomwareWatcherFailed(_logger, ex);
                    }
                }
            }
        }

        // 2. Downloads Threat Watcher (Layer 8)
        if (_config.DownloadsWatcherEnabled)
        {
            var downloadsPath = ResolveEffectiveDownloadsPath(_config.DownloadsPath, userProfile);
            if (!string.IsNullOrWhiteSpace(downloadsPath) && Directory.Exists(downloadsPath))
            {
                try
                {
                    _downloadsWatcher = new DownloadsThreatWatcher(OnDownloadedFileHashedAsync, downloadsPath, userUid);
                }
                catch (Exception ex)
                {
                    _lastError = ex.Message;
                    if (_logger is not null)
                    {
                        LogDownloadsWatcherFailed(_logger, ex);
                    }
                }
            }
        }

        // 3. Persistence & Hosts Tamper Guard (Layer 7)
        if (_config.PersistenceGuardEnabled)
        {
            var startupDirs = ResolveEffectiveStartupDirs(_config.StartupDirs, userProfile);
            var targetUserSid = ResolveInteractiveUserSid();
            try
            {
                _persistenceGuard = new PersistenceAndHostsGuard(
                    statePath: _persistenceBaselinePath,
                    startupDirs: startupDirs,
                    includeRegistryRunKeys: OperatingSystem.IsWindows(),
                    targetUserSid: targetUserSid,
                    targetUserProfile: userProfile,
                    targetUserUid: userUid);
            }
            catch (Exception ex)
            {
                _lastError = ex.Message;
                if (_logger is not null)
                {
                    LogPersistenceInitFailed(_logger, ex);
                }
            }
        }

        return SentinelAction.Start;
    }

    private void DisposeHostWatchersLocked()
    {
        try { _ransomwareWatcher?.Dispose(); } catch { }
        _ransomwareWatcher = null;

        try { _downloadsWatcher?.Dispose(); } catch { }
        _downloadsWatcher = null;

        _persistenceGuard = null;
    }

    private void OnRansomwareAlert(RansomwareAlert alert)
    {
        if (_disposed || alert is null)
        {
            return;
        }

        string mode;
        lock (_sync)
        {
            if (_disposed || !_config.Enabled || !_config.AntiRansomwareEnabled || EvaluateIsAiOnly())
            {
                return;
            }

            mode = NormalizeMode(_config.Mode);
        }

        var decision = string.Equals(mode, "block", StringComparison.OrdinalIgnoreCase)
            ? "DETECTED"
            : "FLAGGED";

        RecordEvent(
            guard: "ransomware",
            indicator: alert.Indicator,
            category: "security:ransomware",
            decision: decision,
            sourceLabel: alert.Reason,
            detail: alert.Detail,
            filePath: alert.FilePath,
            sha256: null,
            severity: "critical");
    }

    private bool EvaluateIsAiOnly()
    {
        if (_isAiOnlyOverride is not null)
        {
            return _isAiOnlyOverride();
        }

        try
        {
            var policy = _loadManagedPolicy();
            if (policy.IsEnforced)
            {
                return policy.IsAiOnlyDeployment;
            }
        }
        catch
        {
        }

        return IsLocalInstallProfileAiOnly();
    }

    private bool IsLocalInstallProfileAiOnly()
    {
        // Only trust admin/root-owned machine-level install-profile.json; never trust user-writable LocalAppData.
        var machineProfile = EnterpriseManagedPolicy.TryReadMachineDeploymentProfile();
        if (string.Equals(machineProfile, "ai-only", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Also support isolated test state directories when stateDirectory != MachineDataDirectory.
        if (!string.Equals(_stateDirectory, LockTierPaths.MachineDataDirectory, StringComparison.OrdinalIgnoreCase) &&
            TryReadInstallProfileAiOnly(Path.Combine(_stateDirectory, "install-profile.json")))
        {
            return true;
        }

        return false;
    }

    private static bool TryReadInstallProfileAiOnly(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path) || PathSafety.IsReparsePointInPath(path))
        {
            return false;
        }

        try
        {
            var info = new FileInfo(path);
            if (info.Length <= 0 || info.Length > 8192)
            {
                return false;
            }

            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            return doc.RootElement.ValueKind == JsonValueKind.Object &&
                   doc.RootElement.TryGetProperty("profile", out var prop) &&
                   prop.ValueKind == JsonValueKind.String &&
                   string.Equals(prop.GetString()?.Trim(), "ai-only", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private string? ResolveInteractiveUserSid()
    {
        if (_userSidResolver is not null)
        {
            var resolved = _userSidResolver();
            return string.IsNullOrWhiteSpace(resolved) ? null : resolved.Trim();
        }

        if (!OperatingSystem.IsWindows() || _protectionSettingsStore is null)
        {
            return null;
        }

        try
        {
            var sid = _protectionSettingsStore.Load().AllowedSid;
            return string.IsNullOrWhiteSpace(sid) ? null : sid.Trim();
        }
        catch
        {
            return null;
        }
    }

    private string? ResolveInteractiveUserProfileDir()
    {
        if (_userProfileResolver is not null)
        {
            return SanitizeUserProfileDir(_userProfileResolver());
        }

        if (_protectionSettingsStore is null)
        {
            return null;
        }

        try
        {
            var settings = _protectionSettingsStore.Load();
            if (OperatingSystem.IsWindows())
            {
#if WINDOWS
                var sid = settings.AllowedSid;
                if (!string.IsNullOrWhiteSpace(sid))
                {
                    using var profileKey = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                        $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}", writable: false);
                    var profileDir = profileKey?.GetValue("ProfileImagePath") as string;
                    return SanitizeUserProfileDir(profileDir);
                }
#endif
                return null;
            }

            var allowedUid = settings.AllowedUid;
            if (allowedUid is { } ownerUid && ownerUid > 0)
            {
                if (File.Exists("/etc/passwd") && !PathSafety.IsReparsePointInPath("/etc/passwd"))
                {
                    var uidText = ownerUid.ToString(CultureInfo.InvariantCulture);
                    foreach (var line in File.ReadLines("/etc/passwd"))
                    {
                        if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#'))
                        {
                            continue;
                        }

                        var parts = line.Split(':');
                        if (parts.Length >= 6 &&
                            string.Equals(parts[2], uidText, StringComparison.Ordinal) &&
                            !string.IsNullOrWhiteSpace(parts[5]))
                        {
                            var sanitized = SanitizeUserProfileDir(parts[5]);
                            if (sanitized is not null)
                            {
                                return sanitized;
                            }
                        }
                    }
                }

#if !WINDOWS
                // macOS console users live in Open Directory rather than /etc/passwd; match /Users/* by stat UID.
                if (OperatingSystem.IsMacOS() && Directory.Exists("/Users"))
                {
                    foreach (var dir in Directory.EnumerateDirectories("/Users"))
                    {
                        if (PathSafety.IsReparsePointInPath(dir))
                        {
                            continue;
                        }

                        var dirStat = LockTier.Infrastructure.Unix.Interop.UnixFileStat.Stat(
                            LockTier.Infrastructure.Unix.Interop.ProcessRunner.Instance,
                            dir,
                            LockTier.Infrastructure.Unix.Interop.StatFlavor.Bsd);
                        if (dirStat is not null && dirStat.Uid == ownerUid)
                        {
                            var sanitized = SanitizeUserProfileDir(dir);
                            if (sanitized is not null)
                            {
                                return sanitized;
                            }
                        }
                    }
                }
#endif
            }
        }
        catch
        {
        }

        return null;
    }

    private uint? ResolveInteractiveUserUid()
    {
        if (OperatingSystem.IsWindows() || _protectionSettingsStore is null)
        {
            return null;
        }

        try
        {
            var uid = _protectionSettingsStore.Load().AllowedUid;
            return uid is > 0 ? uid : null;
        }
        catch
        {
            return null;
        }
    }

    private static RuntimeGuardsConfigDto ValidateIncomingPathsOrThrow(
        RuntimeGuardsConfigDto incoming,
        string? userProfile)
    {
        // Always require user-profile containment (fail closed if interactive userProfile is unresolved;
        // CommonStartup on Windows is still explicitly permitted via allowCommonStartup: true).
        const bool requireProfile = true;

        IReadOnlyList<string>? validatedWatched = incoming.WatchedPaths;
        if (incoming.WatchedPaths is not null)
        {
            var list = new List<string>(incoming.WatchedPaths.Count);
            foreach (var raw in incoming.WatchedPaths)
            {
                var valid = ValidateExistingDirectory(raw, userProfile, requireUnderUserProfile: requireProfile);
                if (valid is null)
                {
                    throw new ArgumentException($"Invalid runtime guards watchedPath '{raw}'.", nameof(incoming));
                }

                list.Add(valid);
            }

            validatedWatched = list;
        }

        string? validatedDownloads = incoming.DownloadsPath;
        if (incoming.DownloadsPath is not null)
        {
            if (string.IsNullOrWhiteSpace(incoming.DownloadsPath))
            {
                validatedDownloads = string.Empty;
            }
            else
            {
                var valid = ValidateExistingDirectory(incoming.DownloadsPath, userProfile, requireUnderUserProfile: requireProfile);
                if (valid is null)
                {
                    throw new ArgumentException($"Invalid runtime guards downloadsPath '{incoming.DownloadsPath}'.", nameof(incoming));
                }

                validatedDownloads = valid;
            }
        }

        IReadOnlyList<string>? validatedStartups = incoming.StartupDirs;
        if (incoming.StartupDirs is not null)
        {
            var list = new List<string>(incoming.StartupDirs.Count);
            foreach (var raw in incoming.StartupDirs)
            {
                var valid = ValidateExistingDirectory(
                    raw,
                    userProfile,
                    requireUnderUserProfile: requireProfile,
                    allowCommonStartup: true);
                if (valid is null)
                {
                    throw new ArgumentException($"Invalid runtime guards startupDir '{raw}'.", nameof(incoming));
                }

                list.Add(valid);
            }

            validatedStartups = list;
        }

        return incoming with
        {
            WatchedPaths = validatedWatched,
            DownloadsPath = validatedDownloads,
            StartupDirs = validatedStartups,
        };
    }

    internal static bool StartsWithTwoSlashesOrDevicePrefix(string path)
    {
        if (path.Length >= 2 && (path[0] is '\\' or '/') && (path[1] is '\\' or '/'))
        {
            return true;
        }

        if (path.Length >= 3 && (path[0] is '\\' or '/') && path[1] == '?' && path[2] == '?')
        {
            return true;
        }

        return false;
    }

    internal static string? SanitizeUserProfileDir(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        try
        {
            var trimmed = raw.Trim();
            if (StartsWithTwoSlashesOrDevicePrefix(trimmed) || !Path.IsPathFullyQualified(trimmed))
            {
                return null;
            }

            var full = Path.GetFullPath(trimmed);
            if (StartsWithTwoSlashesOrDevicePrefix(full) ||
                full.StartsWith(@"\\", StringComparison.Ordinal) ||
                full.StartsWith("//", StringComparison.Ordinal))
            {
                return null;
            }

            if (!Directory.Exists(full) || PathSafety.IsReparsePointInPath(full))
            {
                return null;
            }

            // Never treat Windows SYSTEM / LocalService / NetworkService profile as interactive user home.
            if (OperatingSystem.IsWindows() &&
                (full.Contains(@"\systemprofile", StringComparison.OrdinalIgnoreCase) ||
                 full.Contains(@"\LocalService", StringComparison.OrdinalIgnoreCase) ||
                 full.Contains(@"\NetworkService", StringComparison.OrdinalIgnoreCase)))
            {
                return null;
            }

            return full;
        }
        catch
        {
            return null;
        }
    }

    private static List<string> ResolveEffectiveWatchedPaths(IReadOnlyList<string>? configured, string? userProfile)
    {
        var results = new List<string>();
        if (configured is { Count: > 0 })
        {
            foreach (var raw in configured)
            {
                var valid = ValidateExistingDirectory(raw, userProfile, requireUnderUserProfile: true);
                if (valid is not null)
                {
                    results.Add(valid);
                }
            }

            return results;
        }

        if (!string.IsNullOrWhiteSpace(userProfile))
        {
            foreach (var sub in new[] { "Documents", "Desktop" })
            {
                var candidate = ValidateExistingDirectory(Path.Combine(userProfile, sub), userProfile, requireUnderUserProfile: true);
                if (candidate is not null)
                {
                    results.Add(candidate);
                }
            }
        }

        return results;
    }

    private static string? ResolveEffectiveDownloadsPath(string? configured, string? userProfile)
    {
        var validConfigured = ValidateExistingDirectory(configured, userProfile, requireUnderUserProfile: true);
        if (validConfigured is not null)
        {
            return validConfigured;
        }

        if (!string.IsNullOrWhiteSpace(userProfile))
        {
            return ValidateExistingDirectory(Path.Combine(userProfile, "Downloads"), userProfile, requireUnderUserProfile: true);
        }

        return null;
    }

    private static string[] ResolveEffectiveStartupDirs(IReadOnlyList<string>? configured, string? userProfile)
    {
        var dirs = new List<string>();
        if (configured is { Count: > 0 })
        {
            foreach (var raw in configured)
            {
                var valid = ValidateExistingDirectory(raw, userProfile, requireUnderUserProfile: true, allowCommonStartup: true);
                if (valid is not null)
                {
                    dirs.Add(valid);
                }
            }

            return dirs.ToArray();
        }

        if (OperatingSystem.IsWindows())
        {
            var commonStartup = ValidateExistingDirectory(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
                userProfile,
                requireUnderUserProfile: false,
                allowCommonStartup: true);
            if (commonStartup is not null)
            {
                dirs.Add(commonStartup);
            }

            if (!string.IsNullOrWhiteSpace(userProfile))
            {
                var userStartup = ValidateExistingDirectory(
                    Path.Combine(userProfile, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
                    userProfile,
                    requireUnderUserProfile: true);
                if (userStartup is not null)
                {
                    dirs.Add(userStartup);
                }
            }
        }
        else if (OperatingSystem.IsMacOS())
        {
            if (!string.IsNullOrWhiteSpace(userProfile))
            {
                var launchAgents = ValidateExistingDirectory(
                    Path.Combine(userProfile, "Library", "LaunchAgents"),
                    userProfile,
                    requireUnderUserProfile: true);
                if (launchAgents is not null)
                {
                    dirs.Add(launchAgents);
                }
            }
        }
        else
        {
            if (!string.IsNullOrWhiteSpace(userProfile))
            {
                var autostart = ValidateExistingDirectory(
                    Path.Combine(userProfile, ".config", "autostart"),
                    userProfile,
                    requireUnderUserProfile: true);
                if (autostart is not null)
                {
                    dirs.Add(autostart);
                }

                var systemdUser = ValidateExistingDirectory(
                    Path.Combine(userProfile, ".config", "systemd", "user"),
                    userProfile,
                    requireUnderUserProfile: true);
                if (systemdUser is not null)
                {
                    dirs.Add(systemdUser);
                }
            }
        }

        return dirs.ToArray();
    }

    internal static string? ValidateExistingDirectory(
        string? raw,
        string? userProfile = null,
        bool requireUnderUserProfile = false,
        bool allowCommonStartup = false)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        try
        {
            var trimmed = raw.Trim();
            // Reject UNC paths (\\, //, \/, /\) and Windows device/NT prefixes (\\.\, \\?\, \??\)
            // BEFORE touching the filesystem so Windows SYSTEM never leaks Net-NTLMv2 credentials.
            if (StartsWithTwoSlashesOrDevicePrefix(trimmed) ||
                !Path.IsPathFullyQualified(trimmed))
            {
                return null;
            }

            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var full = Path.GetFullPath(trimmed).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (StartsWithTwoSlashesOrDevicePrefix(full) ||
                full.StartsWith(@"\\", StringComparison.Ordinal) ||
                full.StartsWith("//", StringComparison.Ordinal))
            {
                return null;
            }

            var root = Path.GetPathRoot(full)?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (string.IsNullOrEmpty(full) || string.Equals(full, root, comparison))
            {
                return null;
            }

            if (IsForbiddenSystemOrMachineDirectory(full, allowCommonStartup, comparison))
            {
                return null;
            }

            var isAllowedCommonStartup = allowCommonStartup &&
                OperatingSystem.IsWindows() &&
                !string.IsNullOrWhiteSpace(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)) &&
                string.Equals(
                    full,
                    NormalizeDirectoryForCompare(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)),
                    comparison);

            if (requireUnderUserProfile && !isAllowedCommonStartup)
            {
                if (string.IsNullOrWhiteSpace(userProfile))
                {
                    return null;
                }

                var normalizedProfile = Path.GetFullPath(userProfile.Trim())
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                if (!IsProperSubdirectoryOf(full, normalizedProfile, comparison))
                {
                    return null;
                }
            }

            if (!Directory.Exists(full) || PathSafety.IsReparsePointInPath(full))
            {
                return null;
            }

            return full;
        }
        catch
        {
            return null;
        }
    }

    private static bool IsForbiddenSystemOrMachineDirectory(
        string full,
        bool allowCommonStartup,
        StringComparison comparison)
    {
        var machineDir = NormalizeDirectoryForCompare(LockTierPaths.MachineDataDirectory);
        if (!string.IsNullOrEmpty(machineDir) && IsSameOrSubdirectoryOf(full, machineDir, comparison))
        {
            return true;
        }

        if (OperatingSystem.IsWindows())
        {
            var windowsDir = NormalizeDirectoryForCompare(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
            if (!string.IsNullOrEmpty(windowsDir) && IsSameOrSubdirectoryOf(full, windowsDir, comparison))
            {
                return true;
            }

            var programDataDir = NormalizeDirectoryForCompare(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
            if (!string.IsNullOrEmpty(programDataDir) && IsSameOrSubdirectoryOf(full, programDataDir, comparison))
            {
                if (allowCommonStartup)
                {
                    var commonStartup = NormalizeDirectoryForCompare(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
                    if (!string.IsNullOrEmpty(commonStartup) && string.Equals(full, commonStartup, comparison))
                    {
                        return false;
                    }
                }

                return true;
            }
        }
        else
        {
            ReadOnlySpan<string> forbiddenUnixRoots = ["/etc", "/proc", "/sys", "/dev", "/private/etc"];
            foreach (var forbidden in forbiddenUnixRoots)
            {
                if (IsSameOrSubdirectoryOf(full, forbidden, comparison))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static string? NormalizeDirectoryForCompare(string? dir)
    {
        if (string.IsNullOrWhiteSpace(dir))
        {
            return null;
        }

        try
        {
            return Path.GetFullPath(dir.Trim()).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
        catch
        {
            return null;
        }
    }

    private static bool IsSameOrSubdirectoryOf(string candidate, string parent, StringComparison comparison) =>
        string.Equals(candidate, parent, comparison) ||
        IsProperSubdirectoryOf(candidate, parent, comparison);

    private static bool IsProperSubdirectoryOf(string candidate, string parent, StringComparison comparison)
    {
        if (string.IsNullOrEmpty(candidate) || string.IsNullOrEmpty(parent) || string.Equals(candidate, parent, comparison))
        {
            return false;
        }

        var prefix = parent + Path.DirectorySeparatorChar;
        return candidate.StartsWith(prefix, comparison);
    }

    private RuntimeGuardsConfigDto LoadConfig()
    {
        try
        {
            if (!File.Exists(_configPath) || PathSafety.IsReparsePointInPath(_configPath))
            {
                return new RuntimeGuardsConfigDto();
            }

            var info = new FileInfo(_configPath);
            if (info.Length <= 0 || info.Length > 64 * 1024)
            {
                BackupCorruptConfig();
                return new RuntimeGuardsConfigDto();
            }

            var json = File.ReadAllText(_configPath);
            var loaded = JsonSerializer.Deserialize<RuntimeGuardsConfigDto>(json, JsonOptions);
            if (loaded is null)
            {
                BackupCorruptConfig();
                return new RuntimeGuardsConfigDto();
            }

            return NormalizeConfig(loaded);
        }
        catch (JsonException)
        {
            BackupCorruptConfig();
            return new RuntimeGuardsConfigDto();
        }
        catch
        {
            return new RuntimeGuardsConfigDto();
        }
    }

    private void BackupCorruptConfig()
    {
        try
        {
            if (!File.Exists(_configPath) || PathSafety.IsReparsePointInPath(_configPath))
            {
                return;
            }

            var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmssfff", CultureInfo.InvariantCulture);
            var backupPath = $"{_configPath}.corrupt-{stamp}";
            File.Move(_configPath, backupPath, overwrite: true);
            ServiceFiles.SetOwnerOnly(backupPath);
        }
        catch
        {
        }
    }

    private void SaveConfig(RuntimeGuardsConfigDto config)
    {
        string? tempPath = null;
        try
        {
            if (PathSafety.IsReparsePointInPath(_stateDirectory))
            {
                return;
            }

            Directory.CreateDirectory(_stateDirectory);
            if (PathSafety.IsReparsePointInPath(_configPath))
            {
                return;
            }

            tempPath = $"{_configPath}.{Guid.NewGuid():N}.tmp";
            var payload = System.Text.Encoding.UTF8.GetBytes(JsonSerializer.Serialize(config, JsonOptions));
            using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(payload, 0, payload.Length);
                fs.Flush(flushToDisk: true);
            }

            ServiceFiles.SetOwnerOnly(tempPath);
            File.Move(tempPath, _configPath, overwrite: true);
            tempPath = null;
            ServiceFiles.SetOwnerOnly(_configPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _lastError = ex.Message;
            if (_logger is not null)
            {
                LogPersistConfigFailed(_logger, ex);
            }
        }
        finally
        {
            if (tempPath is not null)
            {
                try { File.Delete(tempPath); } catch { }
            }
        }
    }

    private static RuntimeGuardsConfigDto MergeConfig(RuntimeGuardsConfigDto existing, RuntimeGuardsConfigDto incoming) =>
        incoming with
        {
            WatchedPaths = incoming.WatchedPaths is null ? existing.WatchedPaths : incoming.WatchedPaths,
            DownloadsPath = incoming.DownloadsPath is null ? existing.DownloadsPath : incoming.DownloadsPath,
            StartupDirs = incoming.StartupDirs is null ? existing.StartupDirs : incoming.StartupDirs,
            RansomwareExtensions = incoming.RansomwareExtensions is null ? existing.RansomwareExtensions : incoming.RansomwareExtensions,
            RansomwareNoteMarkers = incoming.RansomwareNoteMarkers is null ? existing.RansomwareNoteMarkers : incoming.RansomwareNoteMarkers,
        };

    private static RuntimeGuardsConfigDto NormalizeConfig(RuntimeGuardsConfigDto config)
    {
        var watched = config.WatchedPaths?
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .Distinct(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal)
            .ToArray();
        var startups = config.StartupDirs?
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .Distinct(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal)
            .ToArray();
        var dynamicExts = config.RansomwareExtensions?
            .Where(e => !string.IsNullOrWhiteSpace(e))
            .Select(e => e.Trim().ToLowerInvariant())
            .Where(e => e.StartsWith('.') && e.Length is >= 3 and <= 24)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(256)
            .ToArray();
        var dynamicNotes = config.RansomwareNoteMarkers?
            .Where(m => !string.IsNullOrWhiteSpace(m))
            .Select(m => m.Trim().ToLowerInvariant())
            .Where(m => m.Length is >= 6 and <= 64)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(256)
            .ToArray();

        return config with
        {
            Mode = NormalizeMode(config.Mode),
            WatchedPaths = watched is { Length: > 0 } ? watched : null,
            DownloadsPath = string.IsNullOrWhiteSpace(config.DownloadsPath) ? null : config.DownloadsPath.Trim(),
            StartupDirs = startups is { Length: > 0 } ? startups : null,
            RansomwareExtensions = dynamicExts is { Length: > 0 } ? dynamicExts : null,
            RansomwareNoteMarkers = dynamicNotes is { Length: > 0 } ? dynamicNotes : null,
        };
    }

    private static void ApplyDynamicRansomwareMarkers(RuntimeGuardsConfigDto config)
    {
        if (config.RansomwareExtensions is { Count: > 0 })
        {
            AntiRansomwareWatcher.RegisterDynamicExtensions(config.RansomwareExtensions);
        }

        if (config.RansomwareNoteMarkers is { Count: > 0 })
        {
            AntiRansomwareWatcher.RegisterDynamicNoteMarkers(config.RansomwareNoteMarkers);
        }
    }

    private static string NormalizeMode(string? mode) =>
        string.Equals(mode?.Trim(), "block", StringComparison.OrdinalIgnoreCase) ? "block" : "audit";

    private static bool ResolveTrustedBinary(string appPath, string? signatureStatus)
    {
        if (string.Equals(signatureStatus, "Valid", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(appPath))
        {
            return false;
        }

        var trimmed = appPath.Trim();
        return BinarySignatureVerifier.HasTrustedAuthenticodeSignature(trimmed) ||
               WormLateralMovementGuard.IsTrustedLinuxInstalledBinary(trimmed);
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

    private readonly record struct BufferedEvent(long Sequence, RuntimeGuardEventDto Event);
}
