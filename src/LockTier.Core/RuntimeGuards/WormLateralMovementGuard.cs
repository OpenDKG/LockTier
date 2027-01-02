// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Sockets;
using LockTier.Core.RuntimeGuards;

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
        "opera",
        "arc",
        "zen",
        "librewolf",
        "waterfox",
        "chromium",
        "safari",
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
        // OS / native file sharing / printing / remote desktop / SSH / dev ops clients
        "svchost",
        "explorer",
        "system",
        "mstsc",
        "spoolsv",
        "robocopy",
        "airdrop",
        "sharingd",
        "Finder",
        "NetAuthSysAgent",
        "mount_smbfs",
        "cupsd",
        "gvfsd-smb",
        "gvfsd-smb-browse",
        "kio_smb",
        "nautilus",
        "dolphin",
        "thunar",
        "nemo",
        "remmina",
        "xfreerdp",
        "smbclient",
        "ssh",
        "scp",
        "sftp",
        "rsync",
        "putty",
        "plink",
        "winscp",
        "filezilla",
        "termius",
        "code",
        "cursor",
        "windsurf",
        "ansible",
        "ansible-playbook",
        "terraform",
        "vagrant",
        "kubectl",
        "rclone",
        "restic",
    };

    private static readonly string[] TrustedLinuxSystemPrefixes =
    [
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/libexec/",
        "/usr/lib/",
    ];

    private static readonly HashSet<string> LinuxLolBinNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "sh", "bash", "dash", "zsh", "ash", "ksh", "fish", "csh", "tcsh",
        "python", "python2", "python3", "perl", "ruby", "php", "node", "nodejs", "lua", "awk", "gawk", "mawk",
        "nc", "ncat", "netcat", "socat", "curl", "wget", "telnet", "ftp", "tftp", "openssl",
        "nmap", "masscan", "hydra", "medusa", "crackmapexec", "netexec", "nxc", "smbmap", "enum4linux",
        "rpcclient", "evil-winrm", "chisel", "ligolo", "proxychains", "proxychains4", "sshpass", "expect",
        "busybox", "env", "nohup", "setsid", "find", "xargs", "dd",
    };

    internal static Func<string, bool>? LinuxRootOwnedCheckForTests { get; set; }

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

    /// <summary>
    /// F12: Returns true when <paramref name="processPath"/> is a root-owned, non-world/group-writable,
    /// non-LOLBin system binary under <c>/usr/bin/</c>, <c>/usr/sbin/</c>, <c>/usr/libexec/</c>, or <c>/usr/lib/</c>
    /// on Linux (since Linux ELF binaries do not carry Windows Authenticode or macOS codesign signatures).
    /// </summary>
    public static bool IsTrustedLinuxInstalledBinary(string? processPath)
    {
        if (string.IsNullOrWhiteSpace(processPath))
        {
            return false;
        }

        var normalized = processPath.Trim().Trim('"', '\'');
        if (normalized.Contains('\\', StringComparison.Ordinal) ||
            normalized.Contains("/../", StringComparison.Ordinal) ||
            normalized.EndsWith("/..", StringComparison.Ordinal))
        {
            return false;
        }

        var underTrustedPrefix = false;
        foreach (var prefix in TrustedLinuxSystemPrefixes)
        {
            if (normalized.StartsWith(prefix, StringComparison.Ordinal))
            {
                underTrustedPrefix = true;
                break;
            }
        }

        if (!underTrustedPrefix)
        {
            return false;
        }

        var lastSlash = normalized.LastIndexOf('/');
        var baseName = lastSlash >= 0 ? normalized[(lastSlash + 1)..] : normalized;
        if (string.IsNullOrWhiteSpace(baseName) || IsLinuxLolBin(baseName))
        {
            return false;
        }

        if (LinuxRootOwnedCheckForTests is not null)
        {
            return LinuxRootOwnedCheckForTests(normalized);
        }

        if (!OperatingSystem.IsLinux())
        {
            return false;
        }

        try
        {
            if (!File.Exists(normalized) || LockTier.Contracts.PathSafety.IsReparsePointInPath(normalized))
            {
                return false;
            }

            var mode = File.GetUnixFileMode(normalized);
            if ((mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
            {
                return false;
            }

            return IsRootOwnedLinuxFileCached(normalized);
        }
        catch
        {
            return false;
        }
    }

    private static bool IsLinuxLolBin(string baseName)
    {
        if (LinuxLolBinNames.Contains(baseName))
        {
            return true;
        }

        return baseName.StartsWith("python3.", StringComparison.OrdinalIgnoreCase) ||
               baseName.StartsWith("python2.", StringComparison.OrdinalIgnoreCase) ||
               baseName.StartsWith("impacket-", StringComparison.OrdinalIgnoreCase);
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (bool IsRoot, DateTime LastWriteUtc, long Length)> RootOwnedCache = new(StringComparer.Ordinal);

    private static bool IsRootOwnedLinuxFileCached(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) return false;
            if (RootOwnedCache.TryGetValue(path, out var cached) &&
                cached.LastWriteUtc == info.LastWriteTimeUtc &&
                cached.Length == info.Length)
            {
                return cached.IsRoot;
            }

            var isRoot = IsRootOwnedLinuxFile(path);
            if (RootOwnedCache.Count > 512)
            {
                RootOwnedCache.Clear();
            }

            RootOwnedCache[path] = (isRoot, info.LastWriteTimeUtc, info.Length);
            return isRoot;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsRootOwnedLinuxFile(string path)
    {
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo("/usr/bin/stat")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            psi.ArgumentList.Add("-L");
            psi.ArgumentList.Add("-c");
            psi.ArgumentList.Add("%u");
            psi.ArgumentList.Add("--");
            psi.ArgumentList.Add(path);

            using var proc = System.Diagnostics.Process.Start(psi);
            if (proc is null)
            {
                return false;
            }

            var errTask = proc.StandardError.ReadToEndAsync();
            var outTask = proc.StandardOutput.ReadToEndAsync();
            if (!proc.WaitForExit(1500))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return false;
            }

            _ = errTask.Wait(250);
            var output = outTask.Wait(250) ? outTask.Result : string.Empty;
            return proc.ExitCode == 0 && string.Equals(output.Trim(), "0", StringComparison.Ordinal);
        }
        catch
        {
            return false;
        }
    }

    private static bool IsWritableWindowsSubpath(string normalizedWinPath)
    {
        string[] writableSubpaths =
        [
            @"\Windows\Temp\",
            @"\Windows\Tasks\",
            @"\Windows\Tracing\",
            @"\Windows\Registration\CRMLog\",
            @"\Windows\System32\Tasks\",
            @"\Windows\SysWOW64\Tasks\",
        ];
        foreach (var sub in writableSubpaths)
        {
            if (normalizedWinPath.Contains(sub, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string? NormalizeCrossOsWindowsPath(string path)
    {
        var unified = path.Replace('/', '\\');
        if (unified.Length < 3 || !char.IsAsciiLetter(unified[0]) || unified[1] != ':')
        {
            return null;
        }

        var drive = unified[..2];
        var parts = unified[2..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var stack = new List<string>(parts.Length);
        foreach (var part in parts)
        {
            if (part == ".")
            {
                continue;
            }

            if (part == "..")
            {
                if (stack.Count > 0)
                {
                    stack.RemoveAt(stack.Count - 1);
                }

                continue;
            }

            stack.Add(part);
        }

        return stack.Count == 0 ? drive + @"\" : drive + @"\" + string.Join('\\', stack);
    }

    private static string? NormalizeCrossOsUnixPath(string path)
    {
        if (!path.StartsWith('/') || path.Contains('\\'))
        {
            return null;
        }

        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var stack = new List<string>(parts.Length);
        foreach (var part in parts)
        {
            if (part == ".")
            {
                continue;
            }

            if (part == "..")
            {
                if (stack.Count > 0)
                {
                    stack.RemoveAt(stack.Count - 1);
                }

                continue;
            }

            stack.Add(part);
        }

        return "/" + string.Join('/', stack);
    }

    private static bool IsCanonicalTrustedInstallPath(string? processPath)
    {
        if (string.IsNullOrWhiteSpace(processPath))
        {
            return false;
        }

        var trimmed = processPath.Trim();
        if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(trimmed))
        {
            return false;
        }

        var isWindowsDrivePath = trimmed.Length >= 3 &&
                                 char.IsAsciiLetter(trimmed[0]) &&
                                 trimmed[1] == ':' &&
                                 trimmed[2] is '\\' or '/';

        if (isWindowsDrivePath)
        {
            string? canonicalWin;
            if (OperatingSystem.IsWindows())
            {
                try
                {
                    canonicalWin = Path.GetFullPath(trimmed).Replace('/', '\\');
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                {
                    return false;
                }
            }
            else
            {
                canonicalWin = NormalizeCrossOsWindowsPath(trimmed);
            }

            if (string.IsNullOrEmpty(canonicalWin) || IsWritableWindowsSubpath(canonicalWin))
            {
                return false;
            }

            return canonicalWin.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase) ||
                   canonicalWin.StartsWith(@"C:\Program Files\", StringComparison.OrdinalIgnoreCase) ||
                   canonicalWin.StartsWith(@"C:\Program Files (x86)\", StringComparison.OrdinalIgnoreCase);
        }

        if (trimmed.StartsWith('/'))
        {
            string? canonicalUnix;
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    canonicalUnix = Path.GetFullPath(trimmed);
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                {
                    return false;
                }
            }
            else
            {
                canonicalUnix = NormalizeCrossOsUnixPath(trimmed);
            }

            if (string.IsNullOrEmpty(canonicalUnix))
            {
                return false;
            }

            return canonicalUnix.StartsWith("/usr/bin/", StringComparison.Ordinal) ||
                   canonicalUnix.StartsWith("/usr/sbin/", StringComparison.Ordinal) ||
                   canonicalUnix.StartsWith("/bin/", StringComparison.Ordinal) ||
                   canonicalUnix.StartsWith("/sbin/", StringComparison.Ordinal) ||
                   canonicalUnix.StartsWith("/Applications/", StringComparison.Ordinal) ||
                   canonicalUnix.StartsWith("/System/", StringComparison.Ordinal);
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

        // Never let an unsigned binary outside canonical system/Program Files directories (or with
        // an unresolved/empty executable path) spoof an excluded process name.
        if (!isSignedTrustedBinary)
        {
            if (string.IsNullOrWhiteSpace(processPath) || IsTempOrDownloadsPath(processPath))
            {
                return false;
            }

            if (!IsCanonicalTrustedInstallPath(processPath))
            {
                return false;
            }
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

        var isTrustedBinary = attempt.IsSignedTrustedBinary || IsTrustedLinuxInstalledBinary(processPath);

        // 3. Explicitly exclude signed/known system, browser, sync, and dev processes
        if (IsExcludedProcess(processName, processPath, isTrustedBinary))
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

        var meetsRiskGate = !isTrustedBinary ||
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
        if (!isTrustedBinary) reasons.Add("unsigned");
        if (isTempOrDownloads) reasons.Add("temp/downloads path");
        if (failedRatio >= _failedOrSynRatioThreshold) reasons.Add($"failed/SYN ratio {failedRatio:P0}");

        var hasHighFailureRate = failedRatio >= _failedOrSynRatioThreshold;
        var severity = !isTrustedBinary && (isTempOrDownloads || hasHighFailureRate)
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

        var trimmed = processName.Trim();
        var sep = trimmed.LastIndexOfAny(['\\', '/']);
        if (sep >= 0)
        {
            trimmed = trimmed[(sep + 1)..];
        }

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
