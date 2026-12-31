// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Net;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using LockTier.Contracts;
using LockTier.Core.RuntimeGuards;
using Microsoft.Win32;

namespace LockTier.Presentation;

public enum PersistenceRiskLevel
{
    Benign = 0,
    Info = 1,
    Low = 2,
    High = 3,
    Critical = 4,
}

public sealed record PersistenceClassification(
    PersistenceRiskLevel RiskLevel,
    string Severity,
    string Category,
    string Reason,
    bool IsLegitimateUpdater = false);

public sealed record PersistenceOrHostsFinding(
    string Indicator,
    string Category,
    string SourceLabel,
    string Summary,
    string? FilePath = null,
    string Severity = "high");

/// <summary>
/// Ultra-lightweight cross-platform Persistence / Startup Watcher &amp; Hosts-File Tamper Guard.
/// Runs periodically (~every 60s, ~0% CPU):
/// 1. Tracks SHA-256 baseline of the OS hosts file (Windows System32\drivers\etc\hosts or /etc/hosts)
///    and flags silent hijacks/redirects added by malware.
/// 2. Tracks read-only baseline snapshots of persistence locations:
///    - Windows: Startup / CommonStartup folders and HKCU/HKLM Run &amp; RunOnce registry keys.
///    - macOS: ~/Library/LaunchAgents (.plist).
///    - Linux/Unix: ~/.config/autostart and ~/.config/systemd/user (.service/.timer).
///    Uses anti-FP classification so legitimate updaters and signed standard-path binaries are never
///    blocked or falsely escalated to high/critical.
/// </summary>
public sealed class PersistenceAndHostsGuard
{
    private static readonly HashSet<string> BenignHostsEntries = new(StringComparer.OrdinalIgnoreCase)
    {
        "localhost",
        "localhost.localdomain",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-allnodes",
        "ip6-allrouters",
        "ip6-allhosts",
        "host.docker.internal",
        "gateway.docker.internal",
        "kubernetes.docker.internal",
    };

    private static bool IsIgnoredHostsDomain(string domain) =>
        BenignHostsEntries.Contains(domain);

    private static bool IsBenignHostsDomain(string domain) =>
        BenignHostsEntries.Contains(domain) ||
        domain.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);

    private static bool IsLocalDevHostsSuffix(string domain) =>
        domain.EndsWith(".test", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".example", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".invalid", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".lan", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".home.arpa", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".dev.localhost", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".ts.net", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".ddev.site", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".localtest.me", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".lvh.me", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".nip.io", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".sslip.io", StringComparison.OrdinalIgnoreCase);

    private static bool IsPrivateLoopbackOrTailscaleAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            return true;
        }

        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 127 ||
                   b[0] == 10 ||
                   (b[0] == 172 && b[1] is >= 16 and <= 31) ||
                   (b[0] == 192 && b[1] == 168) ||
                   (b[0] == 100 && b[1] is >= 64 and <= 127);
        }

        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal)
            {
                return true;
            }

            var b = ip.GetAddressBytes();
            return (b[0] & 0xFE) == 0xFC;
        }

        return false;
    }

    internal static bool IsIgnoredSingleLabelLanEntry(string domain, string mapping)
    {
        if (string.IsNullOrWhiteSpace(domain) ||
            domain.Contains('.', StringComparison.Ordinal) ||
            string.IsNullOrWhiteSpace(mapping))
        {
            return false;
        }

        var parts = mapping.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length == 0)
        {
            return false;
        }

        foreach (var part in parts)
        {
            if (!IPAddress.TryParse(part, out var ip) || !IsPrivateLoopbackOrTailscaleAddress(ip))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsLoopbackOrSinkholeMapping(string mapping)
    {
        if (string.IsNullOrWhiteSpace(mapping)) return false;
        var parts = mapping.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length == 0) return false;
        foreach (var part in parts)
        {
            if (!IPAddress.TryParse(part, out var ip) ||
                (!IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any)))
            {
                return false;
            }
        }

        return true;
    }

    private static readonly string[] HighValueDomainTokens =
    [
        "bank", "paypal", "stripe", "coinbase", "binance", "metamask",
        "windowsupdate", "microsoft", "microsoftonline", "microsoft365", "office365",
        "defender", "virustotal", "malwarebytes",
        "crowdstrike", "cloudflare", "github", "gitlab", "google", "apple",
        "openai", "anthropic", "claude", "chatgpt", "opendkg", "locktier", "tracabot",
        "security", "login.", "auth.", "ocsp.", "npmjs.org", "pypi.org",
    ];

    internal static bool IsHighValueProtectedDomain(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            return false;
        }

        var lower = domain.Trim().TrimEnd('.').ToLowerInvariant();
        foreach (var token in HighValueDomainTokens)
        {
            if (token.EndsWith('.'))
            {
                // Label-prefix tokens like "login.", "auth.", "ocsp." must start a label.
                if (lower.StartsWith(token, StringComparison.Ordinal) ||
                    lower.Contains("." + token, StringComparison.Ordinal))
                {
                    return true;
                }
            }
            else if (token.Contains('.', StringComparison.Ordinal))
            {
                // Exact/suffix domain tokens like "npmjs.org", "pypi.org".
                if (string.Equals(lower, token, StringComparison.Ordinal) ||
                    lower.EndsWith("." + token, StringComparison.Ordinal))
                {
                    return true;
                }
            }
            else
            {
                // Word-boundary match so "apple" doesn't match "pineapple.dev" and "bank" doesn't match "riverbank.dev".
                var idx = 0;
                while ((idx = lower.IndexOf(token, idx, StringComparison.Ordinal)) >= 0)
                {
                    var end = idx + token.Length;
                    var beforeOk = idx == 0 || !char.IsAsciiLetter(lower[idx - 1]);
                    var afterOk = end >= lower.Length || !char.IsAsciiLetter(lower[end]);
                    if (beforeOk && afterOk)
                    {
                        return true;
                    }

                    idx = end;
                }
            }
        }

        return false;
    }

    private static bool IsInformationalDevHostsEntry(string domain, string mapping) =>
        IsLocalDevHostsSuffix(domain) ||
        (IsLoopbackOrSinkholeMapping(mapping) && !IsHighValueProtectedDomain(domain));

    private static readonly string[] HighRiskPathMarkers =
    [
        @"\temp\", "/tmp/", @"\downloads\", "/downloads/", @"\appdata\local\temp\",
        "/var/tmp/", "/dev/shm/", @"\users\public\", "/users/public/",
    ];

    private static readonly string[] StandardTrustedPathMarkers =
    [
        @"c:\program files\",
        @"c:\program files (x86)\",
        @"\program files\",
        @"\program files (x86)\",
        @"c:\windows\system32\",
        @"c:\windows\syswow64\",
        @"\windows\system32\",
        @"\windows\syswow64\",
        "/applications/",
        "/system/applications/",
        "/usr/bin/",
        "/usr/local/bin/",
        "/usr/sbin/",
        "/opt/",
    ];

    private static readonly string[] LegitimateUpdaterTokens =
    [
        "chrome",
        "googleupdate",
        "google update",
        "edge",
        "microsoftedge",
        "firefox",
        "mozilla",
        "onedrive",
        "adobe",
        "nvidia",
        "nvbackend",
        "amd",
        "radeon",
        "discord",
        "telegram",
        "spotify",
        "steam",
        "vs code",
        "vscode",
        "code.exe",
        "docker",
        "winget",
        "scoop",
        "locktier",
        "microsoft",
        "apple",
        "slack",
        "zoom",
        "teams",
        "dropbox",
        "icloud",
        "googledrive",
        "google drive",
        "nextcloud",
        "syncthing",
        "1password",
        "bitwarden",
        "proton",
        "tailscale",
        "mullvad",
        "nordvpn",
        "wireguard",
        "jetbrains",
        "toolbox",
        "cursor",
        "windsurf",
        "claude",
        "chatgpt",
        "ollama",
        "obsidian",
        "notion",
        "figma",
        "logitech",
        "logioptions",
        "razer",
        "corsair",
        "icue",
        "steelseries",
        "realtek",
        "intel",
        "dell",
        "lenovo",
        "asus",
        "armoury",
        "epicgames",
        "battle.net",
        "ubisoft",
        "ea desktop",
        "gog galaxy",
        "brave",
        "opera",
        "vivaldi",
        "arc",
        "thunderbird",
        "vlc",
        "obs",
        "sharex",
        "powertoys",
        "everything",
        "handbrake",
        "autohotkey",
        "chocolatey",
        "homebrew",
        "rustup",
    ];

    private static readonly Regex ScriptLolBinStagerRegex = new(
        @"(?i)" +
        @"(\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*(?:\s-(?:enc|encodedcommand|e|w|windowstyle|nop|noprofile)\b|downloadstring|invoke-expression|\biex\b|frombase64string))" +
        @"|(\bmshta(?:\.exe)?\b)" +
        @"|(\b(?:curl|wget)\b[^\r\n|]*\|\s*(?:/(?:usr/)?bin/)?(?:ba|da|z)?sh\b)" +
        @"|(\bbash\s+-i\b[^\r\n]*>&\s*/dev/tcp/|/dev/tcp/)" +
        @"|(\bcertutil(?:\.exe)?\b[^\r\n]*-urlcache\b)" +
        @"|(\bbitsadmin(?:\.exe)?\b[^\r\n]*/transfer\b)" +
        @"|(\bregsvr32(?:\.exe)?\b[^\r\n]*/i\s*:\s*https?://)" +
        @"|(\brundll32(?:\.exe)?\b[^\r\n]*(?:javascript:|vbscript:|https?://|advpack\.dll|shell32\.dll|url\.dll))",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex CmdOrScriptHostPrefixRegex = new(
        @"(?i)(?:^|[\s""'/\\])(?:(?:cmd(?:\.exe)?\s+/[ck]\b)|(?:(?:wscript|cscript)(?:\.exe)?\b))",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex StagingUrlOrObfuscationCueRegex = new(
        @"(?i)(?:https?://|ftp://|\\\\[^\s\\]+\\|\^|\b(?:javascript:|vbscript:|base64|frombase64|downloadstring|invoke-expression|iex|powershell|pwsh|mshta|certutil|bitsadmin|regsvr32|rundll32|activexobject|wscript\.shell|shell32\.dll|url\.dll|advpack\.dll|chr\(|eval\()\b|\\appdata\\|\\programdata\\|/appdata/|/programdata/|%(?:temp|tmp|appdata|localappdata|public|userprofile)%)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(500));

    private static readonly (string HiveLabel, bool IsLocalMachine, string SubKeyPath)[] WindowsRunRegistryKeys =
    [
        ("HKCU", false, @"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU", false, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM", true, @"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", true, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ];

    private static readonly HashSet<string> HighRiskLolBinNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
        "msiexec.exe", "wmic.exe", "forfiles.exe", "pcalua.exe", "schtasks.exe",
        "python.exe", "pythonw.exe", "bash", "sh",
    };

    private readonly object _sync = new();
    private readonly string _statePath;
    private readonly string _hostsPath;
    private readonly IReadOnlyList<string> _startupDirs;
    private readonly bool _includeRegistryRunKeys;
    private readonly Func<IReadOnlyDictionary<string, string>>? _registryRunProvider;
    private readonly string? _targetUserSid;
    private readonly string? _targetUserProfile;
    private readonly uint? _targetUserUid;
    private readonly Dictionary<string, (long Length, long LastWriteUtcTicks, string Hash)> _startupHashCache =
        new(StringComparer.OrdinalIgnoreCase);
    private BaselineState? _cachedState;
    private (long Length, long LastWriteUtcTicks) _cachedStateStamp;

    public PersistenceAndHostsGuard(
        string? statePath = null,
        string? hostsPath = null,
        IEnumerable<string>? startupDirs = null,
        bool? includeRegistryRunKeys = null,
        Func<IReadOnlyDictionary<string, string>>? registryRunProvider = null,
        string? targetUserSid = null,
        string? targetUserProfile = null,
        uint? targetUserUid = null)
    {
        if (!string.IsNullOrWhiteSpace(statePath))
        {
            _statePath = statePath;
        }
        else
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(appData))
            {
                appData = Path.GetTempPath();
            }

            _statePath = Path.Combine(appData, "LockTier", "persistence_hosts_baseline.json");
        }

        _hostsPath = !string.IsNullOrWhiteSpace(hostsPath)
            ? hostsPath
            : ResolveDefaultHostsPath();

        _startupDirs = startupDirs is not null
            ? startupDirs.Where(p => !string.IsNullOrWhiteSpace(p)).ToArray()
            : ResolveDefaultStartupDirs();

        _registryRunProvider = registryRunProvider;
        _includeRegistryRunKeys = includeRegistryRunKeys ?? (registryRunProvider is not null || startupDirs is null);
        _targetUserSid = string.IsNullOrWhiteSpace(targetUserSid) ? null : targetUserSid.Trim();
        _targetUserProfile = string.IsNullOrWhiteSpace(targetUserProfile) ? null : targetUserProfile.Trim();
        _targetUserUid = targetUserUid;
    }

    public IReadOnlyList<PersistenceOrHostsFinding> CheckForChanges()
    {
        lock (_sync)
        {
            return CheckForChangesCore();
        }
    }

    private List<PersistenceOrHostsFinding> CheckForChangesCore()
    {
        var findings = new List<PersistenceOrHostsFinding>();
        var state = LoadState();
        var changed = false;

        // 1. Hosts file tamper check
        if (!string.IsNullOrWhiteSpace(_hostsPath) && File.Exists(_hostsPath))
        {
            try
            {
                using var hostsStream = RuntimeGuardFileSafety.TryOpenSafeReadStream(
                    _hostsPath,
                    maxBytes: 4 * 1024 * 1024,
                    allowEmpty: true,
                    expectedRootDir: Path.GetDirectoryName(_hostsPath));
                if (hostsStream is not null)
                {
                    using var hostsReader = new StreamReader(hostsStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
                    var content = hostsReader.ReadToEnd();
                    var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(content)));
                    var currentMappings = ExtractHostsMappings(content);
                    var currentEntries = currentMappings.Keys.OrderBy(d => d, StringComparer.OrdinalIgnoreCase).ToList();

                    if (string.IsNullOrWhiteSpace(state.HostsSha256))
                    {
                        state.HostsSha256 = hash;
                        state.KnownHostsDomains = currentEntries;
                        state.KnownHostsEntries = currentMappings;
                        changed = true;
                    }
                    else if (!string.Equals(state.HostsSha256, hash, StringComparison.OrdinalIgnoreCase))
                    {
                        var knownSet = new HashSet<string>(state.KnownHostsDomains, StringComparer.OrdinalIgnoreCase);
                        var knownMappings = state.KnownHostsEntries ??
                            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                        var securityReported = 0;
                        var devInfoReported = 0;

                        foreach (var (domain, mapping) in currentMappings)
                        {
                            if (IsBenignHostsDomain(domain) || IsIgnoredSingleLabelLanEntry(domain, mapping))
                            {
                                continue;
                            }

                            if (!knownSet.Contains(domain))
                            {
                                var isDevInfo = IsInformationalDevHostsEntry(domain, mapping);
                                if (isDevInfo)
                                {
                                    if (devInfoReported >= 5) continue;
                                    devInfoReported++;
                                }
                                else
                                {
                                    if (securityReported >= 5) continue;
                                    securityReported++;
                                }

                                findings.Add(new PersistenceOrHostsFinding(
                                    $"ioc:domain:{domain}",
                                    isDevInfo ? "info:hosts_dev" : "security:phishing",
                                    "Hosts Tamper Guard",
                                    isDevInfo
                                        ? $"Local dev hosts entry added for '{domain}' ({mapping})"
                                        : $"System hosts file modified — unexpected redirect added for '{domain}'",
                                    _hostsPath,
                                    Severity: isDevInfo ? "info" : "high"));
                            }
                            else if (knownMappings.TryGetValue(domain, out var previousMapping) &&
                                     !string.Equals(previousMapping, mapping, StringComparison.OrdinalIgnoreCase))
                            {
                                var isDevInfo = IsInformationalDevHostsEntry(domain, mapping);
                                if (isDevInfo)
                                {
                                    if (devInfoReported >= 5) continue;
                                    devInfoReported++;
                                }
                                else
                                {
                                    if (securityReported >= 5) continue;
                                    securityReported++;
                                }

                                findings.Add(new PersistenceOrHostsFinding(
                                    "ioc:behavior:hosts-file-tampered",
                                    isDevInfo ? "info:hosts_dev" : "security:spyware",
                                    "Hosts Tamper Guard",
                                    $"System hosts file mapping changed unexpectedly for '{domain}' (was {previousMapping}, now {mapping})",
                                    _hostsPath,
                                    Severity: isDevInfo ? "info" : "high"));
                            }
                        }

                        foreach (var domain in state.KnownHostsDomains)
                        {
                            if (IsBenignHostsDomain(domain) || currentMappings.ContainsKey(domain))
                            {
                                continue;
                            }

                            knownMappings.TryGetValue(domain, out var previousMapping);
                            if (IsIgnoredSingleLabelLanEntry(domain, previousMapping ?? string.Empty))
                            {
                                continue;
                            }

                            var isDevInfo = IsInformationalDevHostsEntry(domain, previousMapping ?? string.Empty);
                            if (isDevInfo)
                            {
                                if (devInfoReported >= 5) continue;
                                devInfoReported++;
                            }
                            else
                            {
                                if (securityReported >= 5) continue;
                                securityReported++;
                            }

                            findings.Add(new PersistenceOrHostsFinding(
                                "ioc:behavior:hosts-file-tampered",
                                isDevInfo ? "info:hosts_dev" : "security:spyware",
                                "Hosts Tamper Guard",
                                isDevInfo
                                    ? $"Local dev/sinkhole hosts entry removed for '{domain}'"
                                    : $"System hosts file mapping removed unexpectedly for '{domain}'",
                                _hostsPath,
                                Severity: isDevInfo ? "info" : "high"));
                        }

                        state.HostsSha256 = hash;
                        state.KnownHostsDomains = currentEntries;
                        state.KnownHostsEntries = currentMappings;
                        changed = true;
                    }
                }
            }
            catch
            {
                // Non-fatal on restricted environments
            }
        }

        // 2. Startup / persistence directory check (Startup, LaunchAgents .plist, systemd/user .service/.timer, autostart)
        var pathComparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var initializedDirs = new HashSet<string>(state.InitializedStartupDirs, pathComparer);
        // Migrate legacy baseline files that had StartupInitialized=true before per-directory tracking existed.
        if (state.StartupInitialized && initializedDirs.Count == 0 && state.StartupEntries.Count > 0)
        {
            foreach (var existingEntryPath in state.StartupEntries.Keys)
            {
                var parent = Path.GetDirectoryName(existingEntryPath);
                if (!string.IsNullOrWhiteSpace(parent))
                {
                    initializedDirs.Add(NormalizeDirKey(parent));
                }
            }
        }

        var startupEntriesUpdated = false;
        foreach (var rawDir in _startupDirs)
        {
            if (string.IsNullOrWhiteSpace(rawDir) ||
                !Directory.Exists(rawDir) ||
                PathSafety.IsReparsePointInPath(rawDir))
            {
                continue;
            }

            var dirKey = NormalizeDirKey(rawDir);
            var dirEntries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var file in Directory.EnumerateFiles(rawDir))
                {
                    var name = Path.GetFileName(file);
                    if (!ShouldMonitorPersistenceFile(rawDir, name))
                    {
                        continue;
                    }

                    if (RuntimeGuardFileSafety.IsUnsafeOrCloudPlaceholderPath(file))
                    {
                        continue;
                    }

                    var expectedUidForDir = ResolveExpectedUidForStartupDir(rawDir);
                    dirEntries[file] = ComputeQuickHash(file, rawDir, expectedUidForDir) ?? "present";
                }
            }
            catch
            {
                // Ignore permission errors
                continue;
            }

            var isDirInitialized = state.StartupInitialized && initializedDirs.Contains(dirKey);
            if (!isDirInitialized)
            {
                // Capture clean baseline for newly added startup directory without emitting an FP storm.
                foreach (var (filePath, fileHash) in dirEntries)
                {
                    state.StartupEntries[filePath] = fileHash;
                }

                initializedDirs.Add(dirKey);
                startupEntriesUpdated = true;
                continue;
            }

            var dirChanged = false;
            foreach (var (filePath, fileHash) in dirEntries)
            {
                if (state.StartupEntries.TryGetValue(filePath, out var prevHash) &&
                    string.Equals(prevHash, fileHash, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                dirChanged = true;
                var fileName = Path.GetFileName(filePath);
                var indicator = fileHash.Length == 64
                    ? $"ioc:hash:{fileHash}"
                    : $"ioc:behavior:startup-persistence:{fileName.ToLowerInvariant()}";
                var expectedUidForDir = ResolveExpectedUidForStartupDir(rawDir);
                var extractedCommands = TryExtractPersistenceCommands(filePath, rawDir, expectedUidForDir);
                PersistenceClassification classification;
                if (extractedCommands is { Count: > 0 })
                {
                    classification = extractedCommands
                        .Select(cmd => ClassifyPersistenceEntry(fileName, cmd, isSignedTrustedBinary: IsTargetBinarySigned(cmd, _targetUserProfile)))
                        .OrderByDescending(c => c.RiskLevel)
                        .First();
                }
                else
                {
                    var targetCommand = extractedCommands is not null ? string.Empty : filePath;
                    var isSigned = IsTargetBinarySigned(targetCommand, _targetUserProfile);
                    classification = ClassifyPersistenceEntry(
                        fileName,
                        targetCommand,
                        isSignedTrustedBinary: isSigned);
                }

                var isHighRisk = extractedCommands is not null
                    ? (classification.RiskLevel >= PersistenceRiskLevel.High ||
                       (fileName.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) &&
                        extractedCommands.Any(IsHighRiskLnkTargetCommand)))
                    : (classification.RiskLevel >= PersistenceRiskLevel.High || IsHighRiskTarget(filePath));
                var severity = classification.RiskLevel >= PersistenceRiskLevel.High
                    ? classification.Severity
                    : (isHighRisk ? "high" : "info");
                findings.Add(new PersistenceOrHostsFinding(
                    indicator,
                    isHighRisk ? "security:malware" : "info:startup_audited",
                    "Persistence Guard",
                    isHighRisk
                        ? $"Suspicious new startup persistence entry detected: {fileName}"
                        : $"New startup persistence entry audited: {fileName}",
                    filePath,
                    Severity: severity));
            }

            // Detect removals in this initialized directory so baseline stays accurate.
            var keysToRemove = new List<string>();
            foreach (var existingKey in state.StartupEntries.Keys)
            {
                var parent = Path.GetDirectoryName(existingKey);
                if (!string.IsNullOrWhiteSpace(parent) &&
                    string.Equals(NormalizeDirKey(parent), dirKey, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal) &&
                    !dirEntries.ContainsKey(existingKey))
                {
                    keysToRemove.Add(existingKey);
                }
            }

            if (dirChanged || keysToRemove.Count > 0)
            {
                foreach (var key in keysToRemove)
                {
                    state.StartupEntries.Remove(key);
                }

                foreach (var (filePath, fileHash) in dirEntries)
                {
                    state.StartupEntries[filePath] = fileHash;
                }

                startupEntriesUpdated = true;
            }
        }

        if (!state.StartupInitialized || startupEntriesUpdated)
        {
            state.StartupInitialized = true;
            state.InitializedStartupDirs = initializedDirs.OrderBy(d => d, StringComparer.OrdinalIgnoreCase).ToList();
            changed = true;
        }

        // 3. Read-only Windows Registry Run / RunOnce baseline check
        if (_includeRegistryRunKeys)
        {
            var currentRunEntries = ReadRegistryRunEntries();
            if (!state.RegistryRunInitialized)
            {
                state.RegistryRunEntries = currentRunEntries;
                state.RegistryRunInitialized = true;
                changed = true;
            }
            else
            {
                var registryChanged = currentRunEntries.Count != state.RegistryRunEntries.Count;
                foreach (var (entryKey, command) in currentRunEntries)
                {
                    if (state.RegistryRunEntries.TryGetValue(entryKey, out var prevCommand) &&
                        string.Equals(prevCommand, command, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    registryChanged = true;
                    var valueName = ExtractRegistryValueName(entryKey);
                    var isSigned = IsTargetBinarySigned(command, _targetUserProfile);
                    var classification = ClassifyPersistenceEntry(valueName, command, isSignedTrustedBinary: isSigned);
                    var isHighRisk = classification.RiskLevel >= PersistenceRiskLevel.High;
                    findings.Add(new PersistenceOrHostsFinding(
                        $"ioc:behavior:registry-run:{valueName.ToLowerInvariant()}",
                        classification.Category,
                        "Persistence Guard",
                        isHighRisk
                            ? $"Suspicious registry persistence entry detected ({entryKey}): {classification.Reason}"
                            : $"Registry persistence entry audited ({entryKey}): {classification.Reason}",
                        entryKey,
                        Severity: classification.Severity));
                }

                if (registryChanged)
                {
                    state.RegistryRunEntries = currentRunEntries;
                    changed = true;
                }
            }
        }

        if (changed)
        {
            SaveState(state);
        }

        return findings;
    }

    /// <summary>
    /// Pure anti-FP classifier for persistence entries (Startup, Registry Run/RunOnce, LaunchAgents, systemd).
    /// - Returns Info/Low for legitimate updaters and signed standard-path binaries (never auto-deletes or blocks).
    /// - Raises High/Critical ONLY when persistence targets an unsigned binary in Temp/Downloads/AppData\Local\Temp//tmp
    ///   OR uses a script LOLBin/stager (powershell -enc, mshta, wscript, cscript, cmd /c, curl|sh, wget|sh, bash -i >& /dev/tcp/).
    /// </summary>
    public static PersistenceClassification ClassifyPersistenceEntry(
        string name,
        string commandOrTarget,
        bool isSignedTrustedBinary)
    {
        var safeName = name?.Trim() ?? string.Empty;
        var safeTarget = commandOrTarget?.Trim() ?? string.Empty;

        // 1. Script LOLBin / stager detection (always Critical, even if entry name spoofs a vendor or invokes signed LOLBin)
        if (IsScriptLolBinOrStager(safeTarget))
        {
            return new PersistenceClassification(
                PersistenceRiskLevel.Critical,
                "critical",
                "security:malware",
                "Persistence entry invokes a script LOLBin or remote stager.",
                IsLegitimateUpdater: false);
        }

        var isLegitimateUpdater = MatchesLegitimateUpdater(safeName, safeTarget);
        var isHighRiskLolBin = IsHighRiskLolBinCommand(safeTarget);
        var extractedExe = TryExtractExecutablePath(safeTarget);
        var isStandardTrustedPath = IsStandardTrustedPath(!string.IsNullOrWhiteSpace(extractedExe) ? extractedExe : safeTarget);
        var stagingCheckTarget = isHighRiskLolBin
            ? safeTarget
            : (!string.IsNullOrWhiteSpace(extractedExe) ? extractedExe : safeTarget);
        var isUntrustedTempOrDownloads = IsUntrustedTempOrDownloadsPath(stagingCheckTarget);
        // 2. Unsigned binary (or LOLBin) targeting Temp / Downloads / AppData\Local\Temp / /tmp / /dev/shm / Users\Public,
        //    OR high-risk LOLBin executing a script/payload from ProgramData / AppData / URL / UNC.
        var effectiveSignedTrustedBinary = isSignedTrustedBinary && !isHighRiskLolBin;
        if (!effectiveSignedTrustedBinary &&
            (isUntrustedTempOrDownloads || (isHighRiskLolBin && StagingUrlOrObfuscationCueRegex.IsMatch(safeTarget))))
        {
            return new PersistenceClassification(
                PersistenceRiskLevel.High,
                "high",
                "security:malware",
                isHighRiskLolBin
                    ? "Signed LOLBin persistence entry invokes a script or payload from an untrusted staging location."
                    : "Unsigned persistence target resides in a Temp or Downloads staging directory.",
                IsLegitimateUpdater: false);
        }

        // 3. Signed trusted binary (legitimate updater or standard-path binary)
        if (effectiveSignedTrustedBinary)
        {
            return new PersistenceClassification(
                PersistenceRiskLevel.Info,
                "info",
                "info:persistence_benign",
                isLegitimateUpdater
                    ? "Signed legitimate updater entry."
                    : (isStandardTrustedPath
                        ? "Signed binary in a standard trusted system or application directory."
                        : "Signed trusted binary persistence entry."),
                IsLegitimateUpdater: isLegitimateUpdater);
        }

        // 4. Non-temp, non-LOLBin unsigned entry (e.g., user-space updater shim like Scoop or Linux/macOS binary)
        return new PersistenceClassification(
            PersistenceRiskLevel.Low,
            "low",
            "info:persistence_audited",
            isLegitimateUpdater
                ? "Known updater entry without staging or LOLBin indicators."
                : "Audited persistence entry without staging or LOLBin indicators.",
            IsLegitimateUpdater: isLegitimateUpdater);
    }

    private static bool IsHighRiskLolBinCommand(string? commandOrTarget)
    {
        var exe = TryExtractExecutablePath(commandOrTarget);
        if (string.IsNullOrWhiteSpace(exe))
        {
            return false;
        }

        var fileName = Path.GetFileName(exe.Replace('\\', '/')).Trim().ToLowerInvariant();
        if (fileName.Length == 0)
        {
            return false;
        }

        return HighRiskLolBinNames.Contains(fileName) ||
               HighRiskLolBinNames.Contains(fileName + ".exe");
    }

    public static bool IsScriptLolBinOrStager(string? commandOrTarget)
    {
        if (string.IsNullOrWhiteSpace(commandOrTarget))
        {
            return false;
        }

        try
        {
            if (ScriptLolBinStagerRegex.IsMatch(commandOrTarget))
            {
                return true;
            }

            // Require staging, URL, UNC, or obfuscation cues for Critical cmd /c, wscript, or cscript Run keys
            // so benign vendor scripts under Program Files do not false-positive as Critical.
            if (CmdOrScriptHostPrefixRegex.IsMatch(commandOrTarget) &&
                (IsUntrustedTempOrDownloadsPath(commandOrTarget) ||
                 StagingUrlOrObfuscationCueRegex.IsMatch(commandOrTarget)))
            {
                return true;
            }

            return false;
        }
        catch (RegexMatchTimeoutException)
        {
            // Fail closed on regex timeout for oversized/obfuscated persistence command lines.
            return true;
        }
    }

    public static bool IsUntrustedTempOrDownloadsPath(string? pathOrCommand)
    {
        if (string.IsNullOrWhiteSpace(pathOrCommand))
        {
            return false;
        }

        if (ContainsHighRiskPathMarker(pathOrCommand))
        {
            return true;
        }

        var normalizedEnv = ExpandKnownWindowsStagingEnvVars(pathOrCommand);
        if (!string.Equals(normalizedEnv, pathOrCommand, StringComparison.Ordinal) &&
            ContainsHighRiskPathMarker(normalizedEnv))
        {
            return true;
        }

        var osExpanded = Environment.ExpandEnvironmentVariables(pathOrCommand);
        if (!string.Equals(osExpanded, pathOrCommand, StringComparison.Ordinal) &&
            ContainsHighRiskPathMarker(osExpanded))
        {
            return true;
        }

        return false;
    }

    private static bool ContainsHighRiskPathMarker(string text)
    {
        var lower = text.ToLowerInvariant();
        foreach (var marker in HighRiskPathMarkers)
        {
            if (lower.Contains(marker, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static string ExpandKnownWindowsStagingEnvVars(string input)
    {
        if (!input.Contains('%', StringComparison.Ordinal))
        {
            return input;
        }

        return input
            .Replace("%TEMP%", @"\temp", StringComparison.OrdinalIgnoreCase)
            .Replace("%TMP%", @"\temp", StringComparison.OrdinalIgnoreCase)
            .Replace("%PUBLIC%", @"\users\public", StringComparison.OrdinalIgnoreCase)
            .Replace("%LOCALAPPDATA%", @"\appdata\local", StringComparison.OrdinalIgnoreCase)
            .Replace("%APPDATA%", @"\appdata\roaming", StringComparison.OrdinalIgnoreCase)
            .Replace("%USERPROFILE%", @"\users\user", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsStandardTrustedPath(string? pathOrCommand)
    {
        if (string.IsNullOrWhiteSpace(pathOrCommand))
        {
            return false;
        }

        var lower = pathOrCommand.ToLowerInvariant();
        foreach (var marker in StandardTrustedPathMarkers)
        {
            if (lower.Contains(marker, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public static bool MatchesLegitimateUpdater(string? name, string? commandOrTarget)
    {
        foreach (var token in LegitimateUpdaterTokens)
        {
            if ((!string.IsNullOrWhiteSpace(name) && name.Contains(token, StringComparison.OrdinalIgnoreCase)) ||
                (!string.IsNullOrWhiteSpace(commandOrTarget) && commandOrTarget.Contains(token, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsHighRiskTarget(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (LockTier.Core.Protection.ProtectedProcesses.IsOwnLockTierBinary(path))
        {
            return false;
        }

        if (IsUntrustedTempOrDownloadsPath(path))
        {
            return true;
        }

        var lower = path.ToLowerInvariant();
        var ext = Path.GetExtension(lower);
        if (ext is ".bat" or ".cmd" or ".ps1" or ".vbs" or ".vbe" or ".js" or ".jse" or ".wsf" or ".wsh" or ".hta" or ".scr" or ".pif" or ".com")
        {
            return true;
        }

        var fileName = Path.GetFileName(lower);
        return HighRiskLolBinNames.Contains(fileName);
    }

    internal static bool IsHighRiskLnkTargetCommand(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return false;
        }

        var trimmed = command.Trim();
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return true;
        }

        var exe = TryExtractExecutablePath(trimmed);
        if (string.IsNullOrWhiteSpace(exe))
        {
            return false;
        }

        if (exe.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return true;
        }

        var ext = Path.GetExtension(exe).ToLowerInvariant();
        if (ext is ".bat" or ".cmd" or ".ps1" or ".vbs" or ".vbe" or ".js" or ".jse" or ".wsf" or ".wsh" or ".hta" or ".scr" or ".pif")
        {
            return !IsStandardTrustedPath(exe);
        }

        return false;
    }

    public static List<string> ExtractHostsDomains(string content) =>
        ExtractHostsMappings(content).Keys
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToList();

    internal static Dictionary<string, string> ExtractHostsMappings(string content)
    {
        var addresses = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawLine in content.Split('\n'))
        {
            var line = rawLine.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
            var hashIdx = line.IndexOf('#');
            if (hashIdx >= 0) line = line[..hashIdx].Trim();
            var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            var address = parts[0].Trim();
            if (address.Length == 0) continue;
            for (var i = 1; i < parts.Length; i++)
            {
                var dom = parts[i].Trim().TrimEnd('.').ToLowerInvariant();
                if (string.IsNullOrEmpty(dom) || IsIgnoredHostsDomain(dom))
                {
                    continue;
                }

                if (!addresses.TryGetValue(dom, out var set))
                {
                    set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    addresses[dom] = set;
                }

                set.Add(address);
            }
        }

        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (domain, set) in addresses)
        {
            result[domain] = string.Join(",", set.OrderBy(a => a, StringComparer.OrdinalIgnoreCase));
        }

        return result;
    }

    private uint? ResolveExpectedUidForStartupDir(string startupDir)
    {
        if (_targetUserUid is null || string.IsNullOrWhiteSpace(_targetUserProfile))
        {
            return null;
        }

        try
        {
            var normalizedDir = NormalizeDirKey(startupDir);
            var normalizedProfile = NormalizeDirKey(_targetUserProfile);
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var prefix = normalizedProfile + Path.DirectorySeparatorChar;
            return normalizedDir.StartsWith(prefix, comparison) ? _targetUserUid : null;
        }
        catch
        {
            return null;
        }
    }

    private string? ComputeQuickHash(
        string filePath,
        string? expectedRootDir = null,
        uint? expectedUserUid = null)
    {
        try
        {
            if (RuntimeGuardFileSafety.IsUnsafeOrCloudPlaceholderPath(filePath))
            {
                return null;
            }

            var info = new FileInfo(filePath);
            if (!info.Exists || info.Length == 0 || info.Length > 32 * 1024 * 1024)
            {
                return null;
            }

            var length = info.Length;
            var writeTicks = info.LastWriteTimeUtc.Ticks;
            if (_startupHashCache.TryGetValue(filePath, out var cached) &&
                cached.Length == length &&
                cached.LastWriteUtcTicks == writeTicks)
            {
                return cached.Hash;
            }

            using var stream = RuntimeGuardFileSafety.TryOpenSafeReadStream(
                filePath,
                32 * 1024 * 1024,
                allowEmpty: false,
                expectedRootDir: expectedRootDir,
                expectedUserUid: expectedUserUid);
            if (stream is null)
            {
                return null;
            }

            var hash = Convert.ToHexStringLower(SHA256.HashData(stream));
            if (_startupHashCache.Count >= 512)
            {
                _startupHashCache.Clear();
            }

            _startupHashCache[filePath] = (length, writeTicks, hash);
            return hash;
        }
        catch
        {
            return null;
        }
    }

    private static string NormalizeDirKey(string dir)
    {
        try
        {
            var full = Path.GetFullPath(dir.Trim());
            var root = Path.GetPathRoot(full);
            if (!string.IsNullOrEmpty(root) && string.Equals(full, root, StringComparison.OrdinalIgnoreCase))
            {
                return full;
            }

            return full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
        catch
        {
            return dir.Trim();
        }
    }

    private static string ResolveDefaultHostsPath()
    {
        if (OperatingSystem.IsWindows())
        {
            var sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
            return Path.Combine(sys, "drivers", "etc", "hosts");
        }

        return "/etc/hosts";
    }

    public static string[] ResolveDefaultStartupDirs()
    {
        var dirs = new List<string>();
        if (OperatingSystem.IsWindows())
        {
            var startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            if (!string.IsNullOrWhiteSpace(startup)) dirs.Add(startup);
            var commonStartup = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
            if (!string.IsNullOrWhiteSpace(commonStartup)) dirs.Add(commonStartup);
        }
        else if (OperatingSystem.IsMacOS())
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrWhiteSpace(home))
            {
                dirs.Add(Path.Combine(home, "Library", "LaunchAgents"));
                dirs.Add(Path.Combine(home, ".config", "systemd", "user"));
            }
        }
        else
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrWhiteSpace(home))
            {
                dirs.Add(Path.Combine(home, ".config", "autostart"));
                dirs.Add(Path.Combine(home, ".config", "systemd", "user"));
                dirs.Add(Path.Combine(home, "Library", "LaunchAgents"));
            }
        }

        return dirs.ToArray();
    }

    private static bool ShouldMonitorPersistenceFile(string dir, string? fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName) ||
            fileName.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase) ||
            fileName.Equals(".DS_Store", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var normalizedDir = dir.Replace('\\', '/').TrimEnd('/');
        if (normalizedDir.EndsWith("/systemd/user", StringComparison.OrdinalIgnoreCase))
        {
            return fileName.EndsWith(".service", StringComparison.OrdinalIgnoreCase) ||
                   fileName.EndsWith(".timer", StringComparison.OrdinalIgnoreCase);
        }

        if (normalizedDir.EndsWith("/Library/LaunchAgents", StringComparison.OrdinalIgnoreCase))
        {
            return fileName.EndsWith(".plist", StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    public static bool IsTargetBinarySigned(string? commandOrTarget, string? userProfile = null)
    {
        var binaryPath = TryExtractExecutablePath(commandOrTarget, userProfile);
        if (string.IsNullOrWhiteSpace(binaryPath))
        {
            return false;
        }

        return LockTier.Core.RuntimeGuards.BinarySignatureVerifier.HasTrustedAuthenticodeSignature(binaryPath);
    }

    public static string? TryExtractExecutablePath(string? commandOrTarget, string? userProfile = null)
    {
        if (string.IsNullOrWhiteSpace(commandOrTarget))
        {
            return null;
        }

        var preExpanded = ExpandUserProfileEnvironmentVariables(commandOrTarget.Trim(), userProfile);
        var expanded = Environment.ExpandEnvironmentVariables(preExpanded);
        if (string.IsNullOrWhiteSpace(expanded))
        {
            return null;
        }

        if (expanded[0] is '"' or '\'')
        {
            var quote = expanded[0];
            var closeIdx = expanded.IndexOf(quote, 1);
            if (closeIdx > 1)
            {
                return expanded[1..closeIdx].Trim();
            }
        }

        if (File.Exists(expanded))
        {
            return expanded;
        }

        ReadOnlySpan<string> extensions = [".exe", ".dll", ".com", ".msi", ".scr"];
        foreach (var ext in extensions)
        {
            var idx = expanded.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
            while (idx > 0)
            {
                var end = idx + ext.Length;
                if (end == expanded.Length || char.IsWhiteSpace(expanded[end]))
                {
                    return expanded[..end].Trim().Trim('"', '\'');
                }

                idx = expanded.IndexOf(ext, end, StringComparison.OrdinalIgnoreCase);
            }
        }

        var parts = expanded.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries);
        return parts.Length > 0 ? parts[0].Trim().Trim('"', '\'') : null;
    }

    internal static string ExpandUserProfileEnvironmentVariables(string input, string? userProfile)
    {
        if (string.IsNullOrWhiteSpace(input) ||
            string.IsNullOrWhiteSpace(userProfile) ||
            !input.Contains('%', StringComparison.Ordinal))
        {
            return input;
        }

        var cleanProfile = userProfile.Trim().TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var localAppData = Path.Combine(cleanProfile, "AppData", "Local");
        var roamingAppData = Path.Combine(cleanProfile, "AppData", "Roaming");
        var tempDir = Path.Combine(localAppData, "Temp");

        return input
            .Replace("%USERPROFILE%", cleanProfile, StringComparison.OrdinalIgnoreCase)
            .Replace("%LOCALAPPDATA%", localAppData, StringComparison.OrdinalIgnoreCase)
            .Replace("%APPDATA%", roamingAppData, StringComparison.OrdinalIgnoreCase)
            .Replace("%TEMP%", tempDir, StringComparison.OrdinalIgnoreCase)
            .Replace("%TMP%", tempDir, StringComparison.OrdinalIgnoreCase);
    }

    private static List<string>? TryExtractPersistenceCommands(
        string filePath,
        string? expectedRootDir = null,
        uint? expectedUserUid = null)
    {
        var ext = Path.GetExtension(filePath);
        if (!ext.Equals(".service", StringComparison.OrdinalIgnoreCase) &&
            !ext.Equals(".timer", StringComparison.OrdinalIgnoreCase) &&
            !ext.Equals(".plist", StringComparison.OrdinalIgnoreCase) &&
            !ext.Equals(".desktop", StringComparison.OrdinalIgnoreCase) &&
            !ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        try
        {
            using var stream = RuntimeGuardFileSafety.TryOpenSafeReadStream(
                filePath,
                maxBytes: 64 * 1024,
                allowEmpty: false,
                expectedRootDir: expectedRootDir,
                expectedUserUid: expectedUserUid);
            if (stream is null)
            {
                return null;
            }

            using var ms = new MemoryStream((int)Math.Min(stream.Length, 64 * 1024));
            stream.CopyTo(ms);
            var rawBytes = ms.ToArray();
            if (rawBytes.Length == 0 || rawBytes.Length > 64 * 1024)
            {
                return null;
            }

            if (ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
            {
                var lnkCmd = TryExtractLnkCommand(rawBytes);
                return string.IsNullOrWhiteSpace(lnkCmd) ? [] : [lnkCmd];
            }

            if (ext.Equals(".plist", StringComparison.OrdinalIgnoreCase))
            {
                string plistCmd;
                if (IsBinaryPlist(rawBytes))
                {
                    plistCmd = TryExtractBinaryPlistCommand(rawBytes, filePath);
                }
                else
                {
                    plistCmd = TryExtractPlistCommand(Encoding.UTF8.GetString(rawBytes));
                }

                return string.IsNullOrWhiteSpace(plistCmd) ? [] : [plistCmd];
            }

            var text = Encoding.UTF8.GetString(rawBytes);
            var commands = new List<string>();
            if (ext.Equals(".service", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".timer", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".desktop", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var rawLine in text.Split('\n'))
                {
                    var line = rawLine.Trim();
                    string? extracted = null;
                    if (line.StartsWith("ExecStart=", StringComparison.OrdinalIgnoreCase))
                    {
                        extracted = line["ExecStart=".Length..].Trim();
                    }
                    else if (line.StartsWith("ExecStartPre=", StringComparison.OrdinalIgnoreCase))
                    {
                        extracted = line["ExecStartPre=".Length..].Trim();
                    }
                    else if (line.StartsWith("ExecStartPost=", StringComparison.OrdinalIgnoreCase))
                    {
                        extracted = line["ExecStartPost=".Length..].Trim();
                    }
                    else if (line.StartsWith("Exec=", StringComparison.OrdinalIgnoreCase))
                    {
                        extracted = line["Exec=".Length..].Trim();
                    }

                    if (!string.IsNullOrWhiteSpace(extracted))
                    {
                        // Strip systemd ExecStart prefix flags (-, @, +, !, !!, :) from the command.
                        extracted = extracted.TrimStart('-', '@', '+', '!', ':').Trim();
                        if (extracted.Length > 0)
                        {
                            commands.Add(extracted);
                        }
                    }
                }
            }

            return commands;
        }
        catch
        {
            return null;
        }
    }

    internal static bool IsBinaryPlist(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= 8 &&
        bytes[0] == (byte)'b' && bytes[1] == (byte)'p' && bytes[2] == (byte)'l' && bytes[3] == (byte)'i' &&
        bytes[4] == (byte)'s' && bytes[5] == (byte)'t' && bytes[6] == (byte)'0' && bytes[7] == (byte)'0';

    internal static string TryExtractBinaryPlistCommand(byte[] rawBytes, string? filePath = null)
    {
        if (!IsBinaryPlist(rawBytes))
        {
            return string.Empty;
        }

        // Parse the already-read bounded bplist00 byte buffer in-process without spawning /usr/bin/plutil
        // as root on untrusted user-writable files (eliminates symlink/FIFO/child-process attack surface).
        _ = filePath;
        return TryParseBinaryPlistCommandFallback(rawBytes);
    }

    private static string TryParseBinaryPlistCommandFallback(byte[] bytes)
    {
        // bplist00 format: 8-byte magic + objects + offset table + 32-byte trailer.
        if (bytes.Length < 40 || bytes.Length > 64 * 1024)
        {
            return string.Empty;
        }

        try
        {
            var trailerStart = bytes.Length - 32;
            var offsetIntSize = bytes[trailerStart + 6];
            var objectRefSize = bytes[trailerStart + 7];
            var numObjects = ReadBigEndianUInt64(bytes, trailerStart + 8);
            var topObject = ReadBigEndianUInt64(bytes, trailerStart + 16);
            var offsetTableOffset = ReadBigEndianUInt64(bytes, trailerStart + 24);

            if (offsetIntSize is < 1 or > 8 ||
                objectRefSize is < 1 or > 4 ||
                numObjects == 0 || numObjects > 4096 ||
                topObject >= numObjects ||
                offsetTableOffset < 8 ||
                offsetTableOffset + (numObjects * offsetIntSize) > (ulong)trailerStart)
            {
                return string.Empty;
            }

            var offsets = new int[numObjects];
            for (var i = 0; i < (int)numObjects; i++)
            {
                var off = ReadBigEndianSized(bytes, (int)offsetTableOffset + (i * offsetIntSize), offsetIntSize);
                if (off < 8 || off >= (ulong)offsetTableOffset)
                {
                    return string.Empty;
                }

                offsets[i] = (int)off;
            }

            string? ReadStringObject(int objIdx)
            {
                if (objIdx < 0 || objIdx >= offsets.Length) return null;
                var pos = offsets[objIdx];
                if (pos >= bytes.Length) return null;
                var marker = bytes[pos++];
                var objType = marker & 0xF0;
                if (objType != 0x50 && objType != 0x60) return null;
                var count = ReadBplistLength(bytes, marker & 0x0F, ref pos);
                if (count < 0 || count > 8192) return null;
                if (objType == 0x50)
                {
                    if (pos + count > bytes.Length) return null;
                    return Encoding.ASCII.GetString(bytes, pos, count).Trim();
                }

                var byteLen = count * 2;
                if (pos + byteLen > bytes.Length) return null;
                return Encoding.BigEndianUnicode.GetString(bytes, pos, byteLen).Trim();
            }

            List<string>? ReadStringArrayObject(int objIdx)
            {
                if (objIdx < 0 || objIdx >= offsets.Length) return null;
                var pos = offsets[objIdx];
                if (pos >= bytes.Length) return null;
                var marker = bytes[pos++];
                if ((marker & 0xF0) != 0xA0) return null;
                var count = ReadBplistLength(bytes, marker & 0x0F, ref pos);
                if (count <= 0 || count > 256 || pos + (count * objectRefSize) > bytes.Length) return null;
                var list = new List<string>(count);
                for (var i = 0; i < count; i++)
                {
                    var elemRef = (int)ReadBigEndianSized(bytes, pos + (i * objectRefSize), objectRefSize);
                    var s = ReadStringObject(elemRef);
                    if (!string.IsNullOrWhiteSpace(s))
                    {
                        list.Add(s);
                    }
                }

                return list;
            }

            var rootPos = offsets[(int)topObject];
            var rootMarker = bytes[rootPos++];
            if ((rootMarker & 0xF0) != 0xD0)
            {
                return string.Empty;
            }

            var dictCount = ReadBplistLength(bytes, rootMarker & 0x0F, ref rootPos);
            if (dictCount <= 0 || dictCount > 512 || rootPos + (dictCount * 2 * objectRefSize) > bytes.Length)
            {
                return string.Empty;
            }

            string? program = null;
            List<string>? programArgs = null;
            for (var i = 0; i < dictCount; i++)
            {
                var keyRef = (int)ReadBigEndianSized(bytes, rootPos + (i * objectRefSize), objectRefSize);
                var valRef = (int)ReadBigEndianSized(bytes, rootPos + ((dictCount + i) * objectRefSize), objectRefSize);
                var key = ReadStringObject(keyRef);
                if (string.Equals(key, "Program", StringComparison.OrdinalIgnoreCase))
                {
                    program = ReadStringObject(valRef);
                }
                else if (string.Equals(key, "ProgramArguments", StringComparison.OrdinalIgnoreCase))
                {
                    programArgs = ReadStringArrayObject(valRef);
                }
            }

            if (programArgs is { Count: > 0 })
            {
                if (!string.IsNullOrWhiteSpace(program) &&
                    !string.Equals(programArgs[0], program, StringComparison.OrdinalIgnoreCase))
                {
                    return $"{program} {string.Join(' ', programArgs)}";
                }

                return string.Join(' ', programArgs);
            }

            return program ?? string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static int ReadBplistLength(byte[] bytes, int lowNibble, ref int pos)
    {
        if (lowNibble != 0x0F)
        {
            return lowNibble;
        }

        if (pos >= bytes.Length)
        {
            return -1;
        }

        var intMarker = bytes[pos++];
        if ((intMarker & 0xF0) != 0x10)
        {
            return -1;
        }

        var size = 1 << (intMarker & 0x0F);
        if (size is < 1 or > 8 || pos + size > bytes.Length)
        {
            return -1;
        }

        var val = ReadBigEndianSized(bytes, pos, size);
        pos += size;
        return val <= int.MaxValue ? (int)val : -1;
    }

    private static ulong ReadBigEndianUInt64(byte[] bytes, int offset) =>
        ReadBigEndianSized(bytes, offset, 8);

    private static ulong ReadBigEndianSized(byte[] bytes, int offset, int size)
    {
        ulong result = 0;
        for (var i = 0; i < size; i++)
        {
            result = (result << 8) | bytes[offset + i];
        }

        return result;
    }

    private static readonly byte[] ShellLinkClsid =
    [
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
    ];

    /// <summary>
    /// Bounded pure-C# MS-SHLLINK (.lnk) parser that extracts target path (LinkInfo /
    /// EnvironmentVariableDataBlock / RelativePath) and command-line arguments without COM/Shell32.
    /// </summary>
    internal static string? TryExtractLnkCommand(byte[] bytes)
    {
        if (bytes is null || bytes.Length < 76 || bytes.Length > 64 * 1024)
        {
            return null;
        }

        try
        {
            var headerSize = BitConverter.ToUInt32(bytes, 0);
            if (headerSize != 0x4C)
            {
                return null;
            }

            for (var i = 0; i < 16; i++)
            {
                if (bytes[4 + i] != ShellLinkClsid[i])
                {
                    return null;
                }
            }

            var flags = BitConverter.ToUInt32(bytes, 20);
            var hasTargetIdList = (flags & 0x01) != 0;
            var hasLinkInfo = (flags & 0x02) != 0;
            var hasName = (flags & 0x04) != 0;
            var hasRelativePath = (flags & 0x08) != 0;
            var hasWorkingDir = (flags & 0x10) != 0;
            var hasArguments = (flags & 0x20) != 0;
            var isUnicode = (flags & 0x80) != 0;

            var offset = 76;
            if (hasTargetIdList)
            {
                if (offset + 2 > bytes.Length) return null;
                var idListSize = BitConverter.ToUInt16(bytes, offset);
                offset += 2 + idListSize;
                if (offset > bytes.Length) return null;
            }

            string? localBasePath = null;
            if (hasLinkInfo)
            {
                if (offset + 4 > bytes.Length) return null;
                var liStart = offset;
                var liSize = (int)BitConverter.ToUInt32(bytes, liStart);
                if (liSize < 28 || liStart + liSize > bytes.Length) return null;

                var liHeaderSize = BitConverter.ToUInt32(bytes, liStart + 4);
                var liFlags = BitConverter.ToUInt32(bytes, liStart + 8);
                if ((liFlags & 0x01) != 0)
                {
                    var localBasePathOff = (int)BitConverter.ToUInt32(bytes, liStart + 16);
                    var commonPathOff = (int)BitConverter.ToUInt32(bytes, liStart + 24);
                    if (liHeaderSize >= 36 && liStart + 36 <= bytes.Length)
                    {
                        var localBasePathUniOff = (int)BitConverter.ToUInt32(bytes, liStart + 28);
                        var commonPathUniOff = (int)BitConverter.ToUInt32(bytes, liStart + 32);
                        if (localBasePathUniOff > 0 && liStart + localBasePathUniOff < liStart + liSize)
                        {
                            localBasePath = ReadNullTerminatedUnicode(bytes, liStart + localBasePathUniOff, liStart + liSize);
                            if (commonPathUniOff > 0 && liStart + commonPathUniOff < liStart + liSize)
                            {
                                var suffix = ReadNullTerminatedUnicode(bytes, liStart + commonPathUniOff, liStart + liSize);
                                if (!string.IsNullOrEmpty(suffix))
                                {
                                    localBasePath = (localBasePath ?? string.Empty) + suffix;
                                }
                            }
                        }
                    }

                    if (string.IsNullOrEmpty(localBasePath) && localBasePathOff > 0 && liStart + localBasePathOff < liStart + liSize)
                    {
                        localBasePath = ReadNullTerminatedAscii(bytes, liStart + localBasePathOff, liStart + liSize);
                        if (commonPathOff > 0 && liStart + commonPathOff < liStart + liSize)
                        {
                            var suffix = ReadNullTerminatedAscii(bytes, liStart + commonPathOff, liStart + liSize);
                            if (!string.IsNullOrEmpty(suffix))
                            {
                                localBasePath = (localBasePath ?? string.Empty) + suffix;
                            }
                        }
                    }
                }
                else if ((liFlags & 0x02) != 0)
                {
                    // CommonNetworkRelativeLinkAndPathSuffix (UNC target like \\attacker\share\payload.exe)
                    var netLinkOff = (int)BitConverter.ToUInt32(bytes, liStart + 20);
                    var commonPathOff = (int)BitConverter.ToUInt32(bytes, liStart + 24);
                    if (netLinkOff > 0 && liStart + netLinkOff + 20 <= liStart + liSize)
                    {
                        var netStart = liStart + netLinkOff;
                        var netSize = (int)BitConverter.ToUInt32(bytes, netStart);
                        var netNameOff = (int)BitConverter.ToUInt32(bytes, netStart + 8);
                        if (netSize >= 20 && netStart + netSize <= liStart + liSize &&
                            netNameOff >= 20 && netStart + netNameOff < netStart + netSize)
                        {
                            var shareName = ReadNullTerminatedAscii(bytes, netStart + netNameOff, netStart + netSize);
                            var suffix = commonPathOff > 0 && liStart + commonPathOff < liStart + liSize
                                ? ReadNullTerminatedAscii(bytes, liStart + commonPathOff, liStart + liSize)
                                : string.Empty;
                            if (!string.IsNullOrWhiteSpace(shareName))
                            {
                                localBasePath = string.IsNullOrWhiteSpace(suffix)
                                    ? shareName
                                    : $"{shareName.TrimEnd('\\')}\\{suffix.TrimStart('\\')}";
                            }
                        }
                    }
                }

                offset = liStart + liSize;
            }

            string? ReadCountedString()
            {
                if (offset + 2 > bytes.Length) return null;
                var charCount = BitConverter.ToUInt16(bytes, offset);
                offset += 2;
                var byteLen = charCount * (isUnicode ? 2 : 1);
                if (byteLen < 0 || offset + byteLen > bytes.Length)
                {
                    offset = bytes.Length;
                    return null;
                }

                var s = isUnicode
                    ? Encoding.Unicode.GetString(bytes, offset, byteLen)
                    : Encoding.UTF8.GetString(bytes, offset, byteLen);
                offset += byteLen;
                return s.Trim('\0', ' ');
            }

            if (hasName) _ = ReadCountedString();
            var relativePath = hasRelativePath ? ReadCountedString() : null;
            if (hasWorkingDir) _ = ReadCountedString();
            var arguments = hasArguments ? ReadCountedString() : null;
            if ((flags & 0x40) != 0) _ = ReadCountedString(); // IconLocation

            // Scan ExtraData blocks for EnvironmentVariableDataBlock (0xA0000001).
            string? envTarget = null;
            var blockIterations = 0;
            while (offset + 8 <= bytes.Length && blockIterations++ < 32)
            {
                var blockSize = (int)BitConverter.ToUInt32(bytes, offset);
                if (blockSize < 4 || offset + blockSize > bytes.Length)
                {
                    break;
                }

                var blockSig = BitConverter.ToUInt32(bytes, offset + 4);
                if (blockSig == 0xA0000001 && blockSize >= 788)
                {
                    envTarget = ReadNullTerminatedUnicode(bytes, offset + 268, offset + 788);
                    if (string.IsNullOrWhiteSpace(envTarget))
                    {
                        envTarget = ReadNullTerminatedAscii(bytes, offset + 8, offset + 268);
                    }
                }

                offset += blockSize;
            }

            var target = !string.IsNullOrWhiteSpace(localBasePath)
                ? localBasePath
                : (!string.IsNullOrWhiteSpace(envTarget) ? envTarget : relativePath);

            if (string.IsNullOrWhiteSpace(target) && string.IsNullOrWhiteSpace(arguments))
            {
                return null;
            }

            return string.IsNullOrWhiteSpace(arguments)
                ? target!.Trim()
                : $"{target?.Trim()} {arguments.Trim()}".Trim();
        }
        catch
        {
            return null;
        }
    }

    private static string ReadNullTerminatedAscii(byte[] bytes, int start, int limit)
    {
        var end = start;
        while (end < limit && bytes[end] != 0)
        {
            end++;
        }

        return end > start ? Encoding.UTF8.GetString(bytes, start, end - start).Trim() : string.Empty;
    }

    private static string ReadNullTerminatedUnicode(byte[] bytes, int start, int limit)
    {
        var end = start;
        while (end + 1 < limit && (bytes[end] != 0 || bytes[end + 1] != 0))
        {
            end += 2;
        }

        return end > start ? Encoding.Unicode.GetString(bytes, start, end - start).Trim() : string.Empty;
    }

    private static string TryExtractPlistCommand(string plistXml)
    {
        if (string.IsNullOrWhiteSpace(plistXml))
        {
            return string.Empty;
        }

        try
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Ignore,
                XmlResolver = null,
                IgnoreComments = true,
                IgnoreProcessingInstructions = true,
            };
            using var stringReader = new StringReader(plistXml);
            using var xmlReader = XmlReader.Create(stringReader, settings);
            var doc = XDocument.Load(xmlReader);
            var dict = doc.Root?.Element("dict");
            if (dict is null)
            {
                return string.Empty;
            }

            string? program = null;
            List<string>? programArgs = null;

            var children = dict.Elements().ToList();
            for (var i = 0; i < children.Count - 1; i++)
            {
                var el = children[i];
                if (!el.Name.LocalName.Equals("key", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var keyName = el.Value.Trim();
                var valueEl = children[i + 1];

                if (keyName.Equals("Program", StringComparison.OrdinalIgnoreCase) &&
                    valueEl.Name.LocalName.Equals("string", StringComparison.OrdinalIgnoreCase))
                {
                    var val = valueEl.Value.Trim();
                    if (!string.IsNullOrEmpty(val))
                    {
                        program = val;
                    }
                }
                else if (keyName.Equals("ProgramArguments", StringComparison.OrdinalIgnoreCase) &&
                         valueEl.Name.LocalName.Equals("array", StringComparison.OrdinalIgnoreCase))
                {
                    var args = valueEl.Elements()
                        .Where(e => e.Name.LocalName.Equals("string", StringComparison.OrdinalIgnoreCase))
                        .Select(e => e.Value.Trim())
                        .Where(s => !string.IsNullOrEmpty(s))
                        .ToList();
                    if (args.Count > 0)
                    {
                        programArgs = args;
                    }
                }
            }

            if (programArgs is { Count: > 0 })
            {
                if (!string.IsNullOrWhiteSpace(program) &&
                    !string.Equals(programArgs[0], program, StringComparison.OrdinalIgnoreCase))
                {
                    return $"{program} {string.Join(' ', programArgs)}";
                }

                return string.Join(' ', programArgs);
            }

            return program ?? string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }

    private Dictionary<string, string> ReadRegistryRunEntries()
    {
        if (_registryRunProvider is not null)
        {
            try
            {
                var supplied = _registryRunProvider();
                return new Dictionary<string, string>(supplied, StringComparer.OrdinalIgnoreCase);
            }
            catch
            {
                return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            }
        }

        if (!OperatingSystem.IsWindows())
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        return ReadWindowsRegistryRunEntries(_targetUserSid);
    }

    [SupportedOSPlatform("windows")]
    private static Dictionary<string, string> ReadWindowsRegistryRunEntries(string? targetUserSid = null)
    {
        var entries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        static void ReadKey(RegistryKey root, string hiveLabel, string subKeyPath, Dictionary<string, string> target)
        {
            try
            {
                using var key = root.OpenSubKey(subKeyPath, writable: false);
                if (key is null)
                {
                    return;
                }

                foreach (var valueName in key.GetValueNames())
                {
                    if (string.IsNullOrWhiteSpace(valueName))
                    {
                        continue;
                    }

                    var rawValue = key.GetValue(valueName)?.ToString();
                    if (string.IsNullOrWhiteSpace(rawValue))
                    {
                        continue;
                    }

                    target[$"{hiveLabel}\\{subKeyPath}\\{valueName}"] = rawValue.Trim();
                }
            }
            catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException or ObjectDisposedException)
            {
                // Non-fatal on restricted environments
            }
            catch
            {
                // Non-fatal
            }
        }

        // Always read machine-wide HKLM Run / RunOnce keys.
        foreach (var (hiveLabel, isLocalMachine, subKeyPath) in WindowsRunRegistryKeys)
        {
            if (isLocalMachine)
            {
                ReadKey(Registry.LocalMachine, hiveLabel, subKeyPath, entries);
            }
        }

        // In Windows Session 0 (SYSTEM service), HKCU points to S-1-5-18 rather than the interactive user.
        // Read HKEY_USERS\{AllowedSid}\Software\Microsoft\Windows\CurrentVersion\Run[Once] when loaded.
        if (!string.IsNullOrWhiteSpace(targetUserSid))
        {
            ReadKey(Registry.Users, "HKU", $@"{targetUserSid}\Software\Microsoft\Windows\CurrentVersion\Run", entries);
            ReadKey(Registry.Users, "HKU", $@"{targetUserSid}\Software\Microsoft\Windows\CurrentVersion\RunOnce", entries);
        }
        else
        {
            foreach (var (hiveLabel, isLocalMachine, subKeyPath) in WindowsRunRegistryKeys)
            {
                if (!isLocalMachine)
                {
                    ReadKey(Registry.CurrentUser, hiveLabel, subKeyPath, entries);
                }
            }
        }

        return entries;
    }

    private static string ExtractRegistryValueName(string entryKey)
    {
        var idx = entryKey.LastIndexOf('\\');
        return idx >= 0 && idx + 1 < entryKey.Length ? entryKey[(idx + 1)..] : entryKey;
    }

    private BaselineState LoadState()
    {
        try
        {
            if (PathSafety.IsReparsePointInPath(_statePath))
            {
                _cachedState = null;
                return new BaselineState();
            }

            var info = new FileInfo(_statePath);
            if (info.Exists)
            {
                var stamp = (info.Length, info.LastWriteTimeUtc.Ticks);
                if (_cachedState is not null && _cachedStateStamp == stamp)
                {
                    return _cachedState;
                }

                var parsed = JsonSerializer.Deserialize<BaselineState>(File.ReadAllText(_statePath));
                if (parsed is not null)
                {
                    parsed.StartupEntries ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    parsed.InitializedStartupDirs ??= new List<string>();
                    parsed.RegistryRunEntries ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    parsed.KnownHostsDomains ??= new List<string>();
                    parsed.KnownHostsEntries ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    _cachedState = parsed;
                    _cachedStateStamp = stamp;
                    return parsed;
                }
            }
        }
        catch
        {
            // Ignore corrupted state
        }

        _cachedState = null;
        return new BaselineState();
    }

    private void SaveState(BaselineState state)
    {
        string? tempPath = null;
        try
        {
            var dir = Path.GetDirectoryName(_statePath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                if (PathSafety.IsReparsePointInPath(dir))
                {
                    return;
                }

                Directory.CreateDirectory(dir);
            }

            if (PathSafety.IsReparsePointInPath(_statePath))
            {
                return;
            }

            tempPath = $"{_statePath}.{Guid.NewGuid():N}.tmp";
            var payload = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(state));
            if (!OperatingSystem.IsWindows())
            {
                var options = new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                };
                using var fs = new FileStream(tempPath, options);
                fs.Write(payload, 0, payload.Length);
                fs.Flush(flushToDisk: true);
            }
            else
            {
                using var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                fs.Write(payload, 0, payload.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tempPath, _statePath, overwrite: true);
            tempPath = null;

            var info = new FileInfo(_statePath);
            if (info.Exists)
            {
                _cachedState = state;
                _cachedStateStamp = (info.Length, info.LastWriteTimeUtc.Ticks);
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.TraceWarning($"PersistenceAndHostsGuard: failed to persist baseline state to {_statePath}: {ex.Message}");
        }
        finally
        {
            if (tempPath is not null)
            {
                try { File.Delete(tempPath); } catch { }
            }
        }
    }

    private sealed class BaselineState
    {
        public string? HostsSha256 { get; set; }
        public List<string> KnownHostsDomains { get; set; } = new();
        public Dictionary<string, string> KnownHostsEntries { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public bool StartupInitialized { get; set; }
        public List<string> InitializedStartupDirs { get; set; } = new();
        public Dictionary<string, string> StartupEntries { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public bool RegistryRunInitialized { get; set; }
        public Dictionary<string, string> RegistryRunEntries { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }
}
