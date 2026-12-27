// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Sockets;

namespace LockTier.Presentation;

public enum WormVerdictAction
{
    Allow = 0,
    Alert = 1,
}

public sealed record LanConnectionAttempt(
    string ProcessName,
    string ProcessPath,
    string DestinationIp,
    int DestinationPort,
    DateTimeOffset TimestampUtc,
    bool IsSignedTrustedBinary = false,
    bool ConnectionFailedOrSynOnly = false);

public sealed record WormLateralMovementVerdict(
    bool IsLateralMovementDetected,
    WormVerdictAction Action,
    string Severity,
    string ProcessName,
    string ProcessPath,
    int DistinctLanHostCount,
    IReadOnlyList<int> HitSensitivePorts,
    double FailedOrSynRatio,
    string Reason);

/// <summary>
/// Thread-safe, anti-false-positive Worm LAN Lateral-Movement Detector.
/// Tracks outbound RFC1918 LAN attempts to sensitive lateral-movement ports per (ProcessName, ProcessPath)
/// within a sliding window and raises an Alert (never silent LAN cut) only when a true lateral-movement
/// profile is observed:
/// - Sensitive ports only: 445 (SMB), 135 (RPC), 139 (NetBIOS), 5985/5986 (WinRM), 3389 (RDP), 22 (SSH)
/// - >= 3 distinct RFC1918 LAN hosts within 60 seconds
/// - Process is not an excluded known system, browser, sync, or dev binary
/// - AND (!isSignedTrustedBinary OR temp/downloads path OR failed/SYN ratio >= 0.75)
/// </summary>
public sealed class WormLateralMovementGuard
{
    public const int DefaultDistinctHostThreshold = 3;
    public const double DefaultFailedOrSynRatioThreshold = 0.75;
    public static readonly TimeSpan DefaultWindow = TimeSpan.FromSeconds(60);

    private const int MaxTrackedProcesses = 512;
    private const int MaxEventsPerProcess = 256;

    private static readonly HashSet<int> SensitiveLateralPorts =
    [
        445,  // SMB
        135,  // RPC
        139,  // NetBIOS
        5985, // WinRM HTTP
        5986, // WinRM HTTPS
        3389, // RDP
        22,   // SSH
    ];

    private static readonly HashSet<string> ExcludedProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        // Browsers
        "chrome",
        "msedge",
        "msedgewebview2",
        "firefox",
        "brave",
        "vivaldi",
        // LAN sync / local sharing / gaming / media
        "localsend",
        "localsend_app",
        "kdeconnect",
        "kdeconnectd",
        "kdeconnect-indicator",
        "kdeconnect-app",
        "syncthing",
        "steam",
        "steamwebhelper",
        "plex",
        "plexmediaserver",
        "plex media server",
        // Containers / WSL / mesh VPNs
        "docker",
        "dockerd",
        "com.docker.backend",
        "docker desktop",
        "wsl",
        "wslhost",
        "wslservice",
        "tailscale",
        "tailscaled",
        "tailscale-ipn",
        "zerotier",
        "zerotier-one",
        "zerotier-cli",
        // OS / native file sharing / SSH clients
        "svchost",
        "explorer",
        "system",
        "airdrop",
        "sharingd",
        "smbclient",
        "ssh",
    };

    private static readonly string[] TempOrDownloadsMarkers =
    [
        @"\temp\",
        "/tmp/",
        @"\appdata\local\temp\",
        @"\downloads\",
        "/downloads/",
        "/var/tmp/",
        "/dev/shm/",
        @"\users\public\",
        "/users/public/",
    ];

    private readonly object _sync = new();
    private readonly TimeSpan _window;
    private readonly int _distinctHostThreshold;
    private readonly double _failedOrSynRatioThreshold;
    private readonly Dictionary<ProcessKey, List<RecordedAttempt>> _attemptsByProcess = new();

    public WormLateralMovementGuard(
        TimeSpan? window = null,
        int distinctHostThreshold = DefaultDistinctHostThreshold,
        double failedOrSynRatioThreshold = DefaultFailedOrSynRatioThreshold)
    {
        _window = window is { Ticks: > 0 } w ? w : DefaultWindow;
        _distinctHostThreshold = Math.Max(2, distinctHostThreshold);
        _failedOrSynRatioThreshold = Math.Clamp(failedOrSynRatioThreshold, 0.0, 1.0);
    }

    public static bool IsSensitiveLateralPort(int port) =>
        SensitiveLateralPorts.Contains(port);

    public static bool IsTempOrDownloadsPath(string? processPath)
    {
        if (string.IsNullOrWhiteSpace(processPath))
        {
            return false;
        }

        var normalized = processPath.Trim();
        foreach (var marker in TempOrDownloadsMarkers)
        {
            if (normalized.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsExcludedProcess(string? processName, string? processPath, bool isSignedTrustedBinary)
    {
        var baseName = NormalizeProcessBaseName(processName);
        if (string.IsNullOrEmpty(baseName))
        {
            return false;
        }

        if (!ExcludedProcessNames.Contains(baseName))
        {
            return false;
        }

        // Never let an unsigned binary dropped in Temp/Downloads spoof an excluded process name (e.g. Temp\svchost.exe).
        if (!isSignedTrustedBinary && IsTempOrDownloadsPath(processPath))
        {
            return false;
        }

        return true;
    }

    public static bool IsRfc1918PrivateIp(string? destinationIp)
    {
        if (string.IsNullOrWhiteSpace(destinationIp))
        {
            return false;
        }

        if (!IPAddress.TryParse(destinationIp.Trim(), out var ip))
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var bytes = ip.GetAddressBytes();
        return bytes[0] == 10 ||
               (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
               (bytes[0] == 192 && bytes[1] == 168);
    }

    public WormLateralMovementVerdict RecordAttempt(LanConnectionAttempt attempt)
    {
        ArgumentNullException.ThrowIfNull(attempt);

        var processName = attempt.ProcessName?.Trim() ?? string.Empty;
        var processPath = attempt.ProcessPath?.Trim() ?? string.Empty;

        // 1. Ignore non-sensitive ports (mDNS 5353, HTTP/HTTPS 80/443, Plex 32400/1900, Syncthing 22000, LocalSend 53317, Steam 27036, WebRTC, etc.)
        if (!IsSensitiveLateralPort(attempt.DestinationPort))
        {
            return Allow(processName, processPath, "Non-lateral destination port ignored.");
        }

        // 2. Ignore non-RFC1918 destinations (loopback, link-local, multicast, public internet)
        if (!IsRfc1918PrivateIp(attempt.DestinationIp))
        {
            return Allow(processName, processPath, "Destination IP is not an RFC1918 LAN address.");
        }

        // 3. Explicitly exclude signed/known system, browser, sync, and dev processes
        if (IsExcludedProcess(processName, processPath, attempt.IsSignedTrustedBinary))
        {
            return Allow(processName, processPath, $"Excluded trusted/known process '{processName}'.");
        }

        var canonicalIp = NormalizeIp(attempt.DestinationIp);
        var key = new ProcessKey(processName, processPath);
        var cutoff = attempt.TimestampUtc - _window;
        var isTempOrDownloads = IsTempOrDownloadsPath(processPath);

        int distinctHostCount;
        int[] hitPorts;
        double failedRatio;

        lock (_sync)
        {
            if (!_attemptsByProcess.TryGetValue(key, out var list))
            {
                if (_attemptsByProcess.Count >= MaxTrackedProcesses)
                {
                    PruneStaleProcessesLocked(cutoff);
                    if (_attemptsByProcess.Count >= MaxTrackedProcesses)
                    {
                        var oldestKey = _attemptsByProcess.Keys.First();
                        _attemptsByProcess.Remove(oldestKey);
                    }
                }

                list = new List<RecordedAttempt>(16);
                _attemptsByProcess[key] = list;
            }

            list.RemoveAll(e => e.TimestampUtc < cutoff);
            list.Add(new RecordedAttempt(canonicalIp, attempt.DestinationPort, attempt.TimestampUtc, attempt.ConnectionFailedOrSynOnly));

            if (list.Count > MaxEventsPerProcess)
            {
                list.RemoveRange(0, list.Count - MaxEventsPerProcess);
            }

            var hosts = new HashSet<string>(StringComparer.Ordinal);
            var ports = new HashSet<int>();
            var failedCount = 0;

            foreach (var item in list)
            {
                hosts.Add(item.DestinationIp);
                ports.Add(item.DestinationPort);
                if (item.ConnectionFailedOrSynOnly)
                {
                    failedCount++;
                }
            }

            distinctHostCount = hosts.Count;
            hitPorts = ports.OrderBy(p => p).ToArray();
            failedRatio = list.Count > 0 ? (double)failedCount / list.Count : 0.0;
        }

        if (distinctHostCount < _distinctHostThreshold)
        {
            return new WormLateralMovementVerdict(
                IsLateralMovementDetected: false,
                Action: WormVerdictAction.Allow,
                Severity: "info",
                ProcessName: processName,
                ProcessPath: processPath,
                DistinctLanHostCount: distinctHostCount,
                HitSensitivePorts: hitPorts,
                FailedOrSynRatio: failedRatio,
                Reason: $"Below lateral host fan-out threshold ({distinctHostCount}/{_distinctHostThreshold} distinct LAN hosts).");
        }

        var meetsRiskGate = !attempt.IsSignedTrustedBinary ||
                            isTempOrDownloads ||
                            failedRatio >= _failedOrSynRatioThreshold;

        if (!meetsRiskGate)
        {
            return new WormLateralMovementVerdict(
                IsLateralMovementDetected: false,
                Action: WormVerdictAction.Allow,
                Severity: "info",
                ProcessName: processName,
                ProcessPath: processPath,
                DistinctLanHostCount: distinctHostCount,
                HitSensitivePorts: hitPorts,
                FailedOrSynRatio: failedRatio,
                Reason: "Signed non-temp process with low failed/SYN ratio; allowed without alert.");
        }

        var reasons = new List<string>(3);
        if (!attempt.IsSignedTrustedBinary) reasons.Add("unsigned");
        if (isTempOrDownloads) reasons.Add("temp/downloads path");
        if (failedRatio >= _failedOrSynRatioThreshold) reasons.Add($"failed/SYN ratio {failedRatio:P0}");

        var hasHighFailureRate = failedRatio >= _failedOrSynRatioThreshold;
        var severity = !attempt.IsSignedTrustedBinary && (isTempOrDownloads || hasHighFailureRate)
            ? "critical"
            : "high";

        return new WormLateralMovementVerdict(
            IsLateralMovementDetected: true,
            Action: WormVerdictAction.Alert,
            Severity: severity,
            ProcessName: processName,
            ProcessPath: processPath,
            DistinctLanHostCount: distinctHostCount,
            HitSensitivePorts: hitPorts,
            FailedOrSynRatio: failedRatio,
            Reason: $"Suspected LAN lateral movement by '{processName}' across {distinctHostCount} RFC1918 hosts on ports [{string.Join(", ", hitPorts)}] ({string.Join(", ", reasons)}).");
    }

    public void Reset()
    {
        lock (_sync)
        {
            _attemptsByProcess.Clear();
        }
    }

    private void PruneStaleProcessesLocked(DateTimeOffset cutoff)
    {
        var staleKeys = new List<ProcessKey>();
        foreach (var (key, list) in _attemptsByProcess)
        {
            list.RemoveAll(e => e.TimestampUtc < cutoff);
            if (list.Count == 0)
            {
                staleKeys.Add(key);
            }
        }

        foreach (var key in staleKeys)
        {
            _attemptsByProcess.Remove(key);
        }
    }

    private static WormLateralMovementVerdict Allow(string processName, string processPath, string reason) =>
        new(
            IsLateralMovementDetected: false,
            Action: WormVerdictAction.Allow,
            Severity: "info",
            ProcessName: processName,
            ProcessPath: processPath,
            DistinctLanHostCount: 0,
            HitSensitivePorts: Array.Empty<int>(),
            FailedOrSynRatio: 0.0,
            Reason: reason);

    private static string NormalizeProcessBaseName(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return string.Empty;
        }

        var trimmed = Path.GetFileName(processName.Trim());
        if (trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed[..^4];
        }

        return trimmed.Trim();
    }

    private static string NormalizeIp(string ipText)
    {
        var ip = IPAddress.Parse(ipText.Trim());
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        return ip.ToString();
    }

    private readonly record struct ProcessKey(string ProcessName, string ProcessPath) : IEquatable<ProcessKey>
    {
        public bool Equals(ProcessKey other) =>
            StringComparer.OrdinalIgnoreCase.Equals(ProcessName, other.ProcessName) &&
            StringComparer.OrdinalIgnoreCase.Equals(ProcessPath, other.ProcessPath);

        public override int GetHashCode() =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(ProcessName),
                StringComparer.OrdinalIgnoreCase.GetHashCode(ProcessPath));
    }

    private readonly record struct RecordedAttempt(
        string DestinationIp,
        int DestinationPort,
        DateTimeOffset TimestampUtc,
        bool ConnectionFailedOrSynOnly);
}
