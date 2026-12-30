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
    private const string ConfigFileName = "runtime-guards.json";
    private const string PersistenceBaselineFileName = "persistence_hosts_baseline.json";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
    };

    private readonly object _sync = new();
    private readonly string _stateDirectory;
    private readonly string _configPath;
    private readonly string _persistenceBaselinePath;
    private readonly ProtectionSettingsStore? _protectionSettingsStore;
    private readonly Func<EnterpriseManagedPolicy> _loadManagedPolicy;
    private readonly Func<bool>? _isAiOnlyOverride;
    private readonly Func<string?>? _userProfileResolver;
    private readonly ILogger<RuntimeGuardsController>? _logger;

    private readonly WormLateralMovementGuard _wormGuard = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seenLanAttempts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _wormAlertCooldown = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, bool> _signatureCache = new(StringComparer.OrdinalIgnoreCase);

    private readonly List<BufferedEvent> _events = new();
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
        Func<string?>? userProfileResolver = null)
    {
        _protectionSettingsStore = protectionSettingsStore;
        _logger = logger;
        _stateDirectory = string.IsNullOrWhiteSpace(stateDirectory)
            ? LockTierPaths.MachineDataDirectory
            : stateDirectory;
        _configPath = Path.Combine(_stateDirectory, ConfigFileName);
        _persistenceBaselinePath = Path.Combine(_stateDirectory, PersistenceBaselineFileName);
        _loadManagedPolicy = loadManagedPolicy ?? (() =>
            EnterpriseManagedPolicy.Load(LockTierLicenseVerifier.LoadFromMachineOrEnvironment()));
        _isAiOnlyOverride = isAiOnlyOverride;
        _userProfileResolver = userProfileResolver;
        _config = LoadConfig();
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
                LastError: _lastError);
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
            foreach (var entry in _events)
            {
                if (since.HasValue && entry.Sequence <= since.Value)
                {
                    continue;
                }

                if (!includeAcknowledged && entry.Event.Acknowledged)
                {
                    continue;
                }

                matched.Add(entry.Event);
                if (matched.Count >= limit)
                {
                    break;
                }
            }

            return new RuntimeGuardsEventsResponse(_sequence, matched);
        }
    }

    public RuntimeGuardsStatusDto Configure(RuntimeGuardsConfigDto config, string actor)
    {
        ArgumentNullException.ThrowIfNull(config);

        lock (_sync)
        {
            if (_disposed)
            {
                return GetStatus();
            }

            var normalized = NormalizeConfig(config);
            _config = normalized;
            SaveConfig(normalized);

            if (_started)
            {
                RebuildWatchersLocked();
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

            return GetStatus();
        }
    }

    public RuntimeGuardsStatusDto Acknowledge(RuntimeGuardsAcknowledgeRequest request, string actor)
    {
        ArgumentNullException.ThrowIfNull(request);

        lock (_sync)
        {
            if (request.AcknowledgeAll)
            {
                for (var i = 0; i < _events.Count; i++)
                {
                    if (!_events[i].Event.Acknowledged)
                    {
                        _events[i] = _events[i] with { Event = _events[i].Event with { Acknowledged = true } };
                    }
                }
            }
            else if (request.EventIds is { Count: > 0 })
            {
                var ids = new HashSet<string>(request.EventIds.Where(id => !string.IsNullOrWhiteSpace(id)), StringComparer.Ordinal);
                if (ids.Count > 0)
                {
                    for (var i = 0; i < _events.Count; i++)
                    {
                        if (!_events[i].Event.Acknowledged && ids.Contains(_events[i].Event.Id))
                        {
                            _events[i] = _events[i] with { Event = _events[i].Event with { Acknowledged = true } };
                        }
                    }
                }
            }

            return GetStatus();
        }
    }

    public void StartWatchers()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _started = true;
            RebuildWatchersLocked();
        }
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
                _wormAlertCooldown.Clear();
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
        PersistenceAndHostsGuard? guard;
        lock (_sync)
        {
            if (_disposed || !_config.Enabled || !_config.PersistenceGuardEnabled || EvaluateIsAiOnly())
            {
                return Array.Empty<RuntimeGuardEventDto>();
            }

            guard = _persistenceGuard;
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
                Acknowledged: false);

            _events.Add(new BufferedEvent(seq, dto));
            if (_events.Count > MaxBufferedEvents)
            {
                _events.RemoveRange(0, _events.Count - MaxBufferedEvents);
            }

            return dto;
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            DisposeWatchersLocked();
        }
    }

    private void RebuildWatchersLocked()
    {
        DisposeWatchersLocked();
        _lastError = null;

        if (!_config.Enabled || EvaluateIsAiOnly())
        {
            return;
        }

        var userProfile = ResolveInteractiveUserProfileDir();

        // 1. Anti-Ransomware Watcher (Layer 5)
        if (_config.AntiRansomwareEnabled)
        {
            var watchedPaths = ResolveEffectiveWatchedPaths(_config.WatchedPaths, userProfile);
            if (watchedPaths.Count > 0)
            {
                try
                {
                    _ransomwareWatcher = new AntiRansomwareWatcher(OnRansomwareAlert, watchedPaths);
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
                    _downloadsWatcher = new DownloadsThreatWatcher(OnDownloadedFileHashedAsync, downloadsPath);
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
            try
            {
                _persistenceGuard = new PersistenceAndHostsGuard(
                    statePath: _persistenceBaselinePath,
                    startupDirs: startupDirs,
                    includeRegistryRunKeys: OperatingSystem.IsWindows());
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
    }

    private void DisposeWatchersLocked()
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
            if (allowedUid is { } ownerUid && ownerUid > 0 && File.Exists("/etc/passwd"))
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
                        return SanitizeUserProfileDir(parts[5]);
                    }
                }
            }
        }
        catch
        {
        }

        return null;
    }

    private static string? SanitizeUserProfileDir(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        try
        {
            var full = Path.GetFullPath(raw.Trim());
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
                var valid = ValidateExistingDirectory(raw);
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
                var candidate = ValidateExistingDirectory(Path.Combine(userProfile, sub));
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
        var validConfigured = ValidateExistingDirectory(configured);
        if (validConfigured is not null)
        {
            return validConfigured;
        }

        if (!string.IsNullOrWhiteSpace(userProfile))
        {
            return ValidateExistingDirectory(Path.Combine(userProfile, "Downloads"));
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
                var valid = ValidateExistingDirectory(raw);
                if (valid is not null)
                {
                    dirs.Add(valid);
                }
            }

            return dirs.ToArray();
        }

        if (OperatingSystem.IsWindows())
        {
            var commonStartup = ValidateExistingDirectory(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
            if (commonStartup is not null)
            {
                dirs.Add(commonStartup);
            }

            if (!string.IsNullOrWhiteSpace(userProfile))
            {
                var userStartup = ValidateExistingDirectory(
                    Path.Combine(userProfile, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));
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
                var launchAgents = ValidateExistingDirectory(Path.Combine(userProfile, "Library", "LaunchAgents"));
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
                var autostart = ValidateExistingDirectory(Path.Combine(userProfile, ".config", "autostart"));
                if (autostart is not null)
                {
                    dirs.Add(autostart);
                }

                var systemdUser = ValidateExistingDirectory(Path.Combine(userProfile, ".config", "systemd", "user"));
                if (systemdUser is not null)
                {
                    dirs.Add(systemdUser);
                }
            }
        }

        return dirs.ToArray();
    }

    private static string? ValidateExistingDirectory(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        try
        {
            var trimmed = raw.Trim();
            if (!Path.IsPathRooted(trimmed))
            {
                return null;
            }

            var full = Path.GetFullPath(trimmed);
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
        try
        {
            Directory.CreateDirectory(_stateDirectory);
            var tempPath = _configPath + ".tmp";
            File.WriteAllText(tempPath, JsonSerializer.Serialize(config, JsonOptions));
            ServiceFiles.SetOwnerOnly(tempPath);
            File.Move(tempPath, _configPath, overwrite: true);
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
    }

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

        return config with
        {
            Mode = NormalizeMode(config.Mode),
            WatchedPaths = watched is { Length: > 0 } ? watched : null,
            DownloadsPath = string.IsNullOrWhiteSpace(config.DownloadsPath) ? null : config.DownloadsPath.Trim(),
            StartupDirs = startups is { Length: > 0 } ? startups : null,
        };
    }

    private static string NormalizeMode(string? mode) =>
        string.Equals(mode?.Trim(), "block", StringComparison.OrdinalIgnoreCase) ? "block" : "audit";

    private bool ResolveTrustedBinary(string appPath, string? signatureStatus)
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
        if (_signatureCache.TryGetValue(trimmed, out var cached))
        {
            return cached;
        }

        var verified = BinarySignatureVerifier.HasTrustedAuthenticodeSignature(trimmed) ||
                       WormLateralMovementGuard.IsTrustedLinuxInstalledBinary(trimmed);
        if (_signatureCache.Count >= 1024)
        {
            _signatureCache.Clear();
        }

        _signatureCache[trimmed] = verified;
        return verified;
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
