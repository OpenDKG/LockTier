// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Contracts.Ipc;

/// <summary>
/// Configuration for service-hosted 24/7 Layers 5–8 runtime guards (Anti-Ransomware,
/// Worm Lateral Movement, Persistence &amp; Hosts Tamper, and Downloads Watcher).
/// </summary>
public sealed record RuntimeGuardsConfigDto(
    bool Enabled = true,
    bool AntiRansomwareEnabled = true,
    bool WormGuardEnabled = true,
    bool PersistenceGuardEnabled = true,
    bool DownloadsWatcherEnabled = true,
    string Mode = "audit",
    IReadOnlyList<string>? WatchedPaths = null,
    string? DownloadsPath = null,
    IReadOnlyList<string>? StartupDirs = null,
    IReadOnlyList<string>? RansomwareExtensions = null,
    IReadOnlyList<string>? RansomwareNoteMarkers = null);

/// <summary>
/// Single runtime guard alert or finding buffered in <c>locktierd</c> for Desktop/Tray consumption.
/// </summary>
public sealed record RuntimeGuardEventDto(
    string Id,
    DateTimeOffset TimestampUtc,
    string Guard,
    string Indicator,
    string Category,
    string Decision,
    string SourceLabel,
    string Detail,
    string? FilePath,
    string? Sha256,
    string Severity,
    bool Acknowledged,
    long Sequence = 0);

/// <summary>
/// Live health and coverage snapshot of the service-hosted Layers 5–8 runtime guards.
/// </summary>
public sealed record RuntimeGuardsStatusDto(
    bool Active,
    bool IsAiOnly,
    string Mode,
    bool AntiRansomwareWatching,
    bool DownloadsWatching,
    bool PersistenceActive,
    bool WormGuardActive,
    IReadOnlyList<string> WatchedPaths,
    string? DownloadsPath,
    int UnacknowledgedCount,
    long LatestSequence,
    DateTimeOffset? LastPersistenceCheckUtc,
    string? LastError,
    Guid InstanceId = default,
    bool EtwReconSentinelAvailable = false,
    bool EtwReconSentinelRunning = false,
    string EtwReconSentinelStatus = "Unavailable");

/// <summary>
/// Query parameters for polling buffered runtime guard events from the service.
/// </summary>
public sealed record RuntimeGuardsEventsRequest(
    long? SinceSequence = null,
    int Limit = 200,
    bool IncludeAcknowledged = false);

/// <summary>
/// Response containing buffered runtime guard events and the current monotonic sequence watermark.
/// </summary>
public sealed record RuntimeGuardsEventsResponse(
    long LatestSequence,
    IReadOnlyList<RuntimeGuardEventDto> Events,
    Guid InstanceId = default);

/// <summary>
/// Request to mark specific buffered runtime guard events (or all of them) as acknowledged.
/// </summary>
public sealed record RuntimeGuardsAcknowledgeRequest(
    IReadOnlyList<string>? EventIds = null,
    bool AcknowledgeAll = false);
