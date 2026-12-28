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
        domain.EndsWith(".dev.localhost", StringComparison.OrdinalIgnoreCase);

    private static bool IsLoopbackMapping(string mapping)
    {
        if (string.IsNullOrWhiteSpace(mapping)) return false;
        var parts = mapping.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length == 0) return false;
        foreach (var part in parts)
        {
            if (!IPAddress.TryParse(part, out var ip) || !IPAddress.IsLoopback(ip))
            {
                return false;
            }
        }

        return true;
    }

    private static readonly string[] HighValueDomainTokens =
    [
        "bank", "paypal", "stripe", "coinbase", "binance", "metamask",
        "windowsupdate", "microsoft", "defender", "virustotal", "malwarebytes",
        "crowdstrike", "cloudflare", "github", "gitlab", "google", "apple",
        "openai", "anthropic", "claude", "chatgpt", "opendkg", "locktier",
        "security", "login.", "auth.", "ocsp.", "npmjs.org", "pypi.org",
    ];

    private static bool IsHighValueProtectedDomain(string domain)
    {
        foreach (var token in HighValueDomainTokens)
        {
            if (domain.Contains(token, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsInformationalDevHostsEntry(string domain, string mapping) =>
        IsLocalDevHostsSuffix(domain) ||
        (IsLoopbackMapping(mapping) && !IsHighValueProtectedDomain(domain));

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
    ];

    private static readonly Regex ScriptLolBinStagerRegex = new(
        @"(?i)" +
        @"(\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*(?:\s-(?:enc|encodedcommand|e|w|windowstyle|nop|noprofile)\b|downloadstring|invoke-expression|\biex\b|frombase64string))" +
        @"|(\bmshta(?:\.exe)?\b)" +
        @"|(\b(?:wscript|cscript)(?:\.exe)?\b)" +
        @"|(\bcmd(?:\.exe)?\s+/[ck]\b)" +
        @"|(\b(?:curl|wget)\b[^\r\n|]*\|\s*(?:/(?:usr/)?bin/)?(?:ba|da|z)?sh\b)" +
        @"|(\bbash\s+-i\b[^\r\n]*>&\s*/dev/tcp/|/dev/tcp/)" +
        @"|(\bcertutil(?:\.exe)?\b[^\r\n]*-urlcache\b)" +
        @"|(\bbitsadmin(?:\.exe)?\b[^\r\n]*/transfer\b)" +
        @"|(\bregsvr32(?:\.exe)?\b[^\r\n]*/i\s*:\s*https?://)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(250));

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
    private readonly Dictionary<string, (long Length, long LastWriteUtcTicks, string Hash)> _startupHashCache =
        new(StringComparer.OrdinalIgnoreCase);
    private BaselineState? _cachedState;
    private (long Length, long LastWriteUtcTicks) _cachedStateStamp;

    public PersistenceAndHostsGuard(
        string? statePath = null,
        string? hostsPath = null,
        IEnumerable<string>? startupDirs = null,
        bool? includeRegistryRunKeys = null,
        Func<IReadOnlyDictionary<string, string>>? registryRunProvider = null)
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
                var content = File.ReadAllText(_hostsPath, Encoding.UTF8);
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
                    var reported = 0;

                    foreach (var (domain, mapping) in currentMappings)
                    {
                        if (reported >= 5 || IsBenignHostsDomain(domain))
                        {
                            continue;
                        }

                        if (!knownSet.Contains(domain))
                        {
                            var isDevInfo = IsInformationalDevHostsEntry(domain, mapping);
                            findings.Add(new PersistenceOrHostsFinding(
                                $"ioc:domain:{domain}",
                                isDevInfo ? "info:hosts_dev" : "security:phishing",
                                "Hosts Tamper Guard",
                                isDevInfo
                                    ? $"Local dev hosts entry added for '{domain}' ({mapping})"
                                    : $"System hosts file modified — unexpected redirect added for '{domain}'",
                                _hostsPath,
                                Severity: isDevInfo ? "info" : "high"));
                            reported++;
                        }
                        else if (knownMappings.TryGetValue(domain, out var previousMapping) &&
                                 !string.Equals(previousMapping, mapping, StringComparison.OrdinalIgnoreCase))
                        {
                            var isDevInfo = IsInformationalDevHostsEntry(domain, mapping);
                            findings.Add(new PersistenceOrHostsFinding(
                                "ioc:behavior:hosts-file-tampered",
                                isDevInfo ? "info:hosts_dev" : "security:spyware",
                                "Hosts Tamper Guard",
                                $"System hosts file mapping changed unexpectedly for '{domain}' (was {previousMapping}, now {mapping})",
                                _hostsPath,
                                Severity: isDevInfo ? "info" : "high"));
                            reported++;
                        }
                    }

                    foreach (var domain in state.KnownHostsDomains)
                    {
                        if (reported >= 5 || IsBenignHostsDomain(domain) || currentMappings.ContainsKey(domain))
                        {
                            continue;
                        }

                        findings.Add(new PersistenceOrHostsFinding(
                            "ioc:behavior:hosts-file-tampered",
                            "security:spyware",
                            "Hosts Tamper Guard",
                            $"System hosts file mapping removed unexpectedly for '{domain}'",
                            _hostsPath));
                        reported++;
                    }

                    state.HostsSha256 = hash;
                    state.KnownHostsDomains = currentEntries;
                    state.KnownHostsEntries = currentMappings;
                    changed = true;
                }
            }
            catch
            {
                // Non-fatal on restricted environments
            }
        }

        // 2. Startup / persistence directory check (Startup, LaunchAgents .plist, systemd/user .service/.timer, autostart)
        var currentStartup = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var dir in _startupDirs)
        {
            if (!Directory.Exists(dir)) continue;
            try
            {
                foreach (var file in Directory.EnumerateFiles(dir))
                {
                    var name = Path.GetFileName(file);
                    if (!ShouldMonitorPersistenceFile(dir, name))
                    {
                        continue;
                    }

                    currentStartup[file] = ComputeQuickHash(file) ?? "present";
                }
            }
            catch
            {
                // Ignore permission errors
            }
        }

        if (!state.StartupInitialized)
        {
            state.StartupEntries = currentStartup;
            state.StartupInitialized = true;
            changed = true;
        }
        else
        {
            foreach (var (filePath, fileHash) in currentStartup)
            {
                if (state.StartupEntries.TryGetValue(filePath, out var prevHash) &&
                    string.Equals(prevHash, fileHash, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var fileName = Path.GetFileName(filePath);
                var indicator = fileHash.Length == 64
                    ? $"ioc:hash:{fileHash}"
                    : $"ioc:behavior:startup-persistence:{fileName.ToLowerInvariant()}";
                var extractedCommand = TryExtractPersistenceCommand(filePath);
                var targetCommand = extractedCommand ?? filePath;
                var isSigned = IsTargetBinarySigned(targetCommand);
                var classification = ClassifyPersistenceEntry(
                    fileName,
                    targetCommand,
                    isSignedTrustedBinary: isSigned);
                var isHighRisk = extractedCommand is not null
                    ? classification.RiskLevel >= PersistenceRiskLevel.High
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

            if (findings.Any(f => f.SourceLabel == "Persistence Guard") ||
                currentStartup.Count != state.StartupEntries.Count)
            {
                state.StartupEntries = currentStartup;
                changed = true;
            }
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
                    var isSigned = IsTargetBinarySigned(command);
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
        var isStandardTrustedPath = IsStandardTrustedPath(safeTarget);
        var isUntrustedTempOrDownloads = IsUntrustedTempOrDownloadsPath(safeTarget);

        // 2. Unsigned binary in Temp / Downloads / AppData\Local\Temp / /tmp
        if (!isSignedTrustedBinary && isUntrustedTempOrDownloads)
        {
            return new PersistenceClassification(
                PersistenceRiskLevel.High,
                "high",
                "security:malware",
                "Unsigned persistence target resides in a Temp or Downloads staging directory.",
                IsLegitimateUpdater: false);
        }

        // 3. Signed trusted binary (legitimate updater or standard-path binary)
        if (isSignedTrustedBinary)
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

    public static bool IsScriptLolBinOrStager(string? commandOrTarget)
    {
        if (string.IsNullOrWhiteSpace(commandOrTarget))
        {
            return false;
        }

        try
        {
            return ScriptLolBinStagerRegex.IsMatch(commandOrTarget);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    public static bool IsUntrustedTempOrDownloadsPath(string? pathOrCommand)
    {
        if (string.IsNullOrWhiteSpace(pathOrCommand))
        {
            return false;
        }

        var lower = pathOrCommand.ToLowerInvariant();
        foreach (var marker in HighRiskPathMarkers)
        {
            if (lower.Contains(marker, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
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
        var lower = path.ToLowerInvariant();
        foreach (var marker in HighRiskPathMarkers)
        {
            if (lower.Contains(marker, StringComparison.Ordinal))
            {
                return true;
            }
        }

        var ext = Path.GetExtension(lower);
        if (ext is ".bat" or ".cmd" or ".ps1" or ".vbs" or ".vbe" or ".js" or ".jse" or ".wsf" or ".wsh" or ".hta" or ".scr" or ".pif" or ".com")
        {
            return true;
        }

        var fileName = Path.GetFileName(lower);
        return HighRiskLolBinNames.Contains(fileName);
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

    private string? ComputeQuickHash(string filePath)
    {
        try
        {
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

            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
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

    private static string ResolveDefaultHostsPath()
    {
        if (OperatingSystem.IsWindows())
        {
            var sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
            return Path.Combine(sys, "drivers", "etc", "hosts");
        }

        return "/etc/hosts";
    }

    private static string[] ResolveDefaultStartupDirs()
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

    public static bool IsTargetBinarySigned(string? commandOrTarget)
    {
        var binaryPath = TryExtractExecutablePath(commandOrTarget);
        if (string.IsNullOrWhiteSpace(binaryPath))
        {
            return false;
        }

        return LocalThreatHeuristics.HasTrustedAuthenticodeSignature(binaryPath);
    }

    public static string? TryExtractExecutablePath(string? commandOrTarget)
    {
        if (string.IsNullOrWhiteSpace(commandOrTarget))
        {
            return null;
        }

        var expanded = Environment.ExpandEnvironmentVariables(commandOrTarget.Trim());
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

    private static string? TryExtractPersistenceCommand(string filePath)
    {
        var ext = Path.GetExtension(filePath);
        if (!ext.Equals(".service", StringComparison.OrdinalIgnoreCase) &&
            !ext.Equals(".timer", StringComparison.OrdinalIgnoreCase) &&
            !ext.Equals(".plist", StringComparison.OrdinalIgnoreCase) &&
            !ext.Equals(".desktop", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists || info.Length == 0 || info.Length > 64 * 1024)
            {
                return null;
            }

            var text = File.ReadAllText(filePath, Encoding.UTF8);
            if (ext.Equals(".plist", StringComparison.OrdinalIgnoreCase))
            {
                return TryExtractPlistCommand(text);
            }

            if (ext.Equals(".service", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".timer", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".desktop", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var rawLine in text.Split('\n'))
                {
                    var line = rawLine.Trim();
                    if (line.StartsWith("ExecStart=", StringComparison.OrdinalIgnoreCase))
                    {
                        return line["ExecStart=".Length..].Trim();
                    }

                    if (line.StartsWith("Exec=", StringComparison.OrdinalIgnoreCase))
                    {
                        return line["Exec=".Length..].Trim();
                    }
                }
            }

            return string.Empty;
        }
        catch
        {
            return null;
        }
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

        return ReadWindowsRegistryRunEntries();
    }

    [SupportedOSPlatform("windows")]
    private static Dictionary<string, string> ReadWindowsRegistryRunEntries()
    {
        var entries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (hiveLabel, isLocalMachine, subKeyPath) in WindowsRunRegistryKeys)
        {
            try
            {
                var root = isLocalMachine ? Registry.LocalMachine : Registry.CurrentUser;
                using var key = root.OpenSubKey(subKeyPath, writable: false);
                if (key is null)
                {
                    continue;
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

                    entries[$"{hiveLabel}\\{subKeyPath}\\{valueName}"] = rawValue.Trim();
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
        try
        {
            var dir = Path.GetDirectoryName(_statePath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllText(_statePath, JsonSerializer.Serialize(state));
            var info = new FileInfo(_statePath);
            if (info.Exists)
            {
                _cachedState = state;
                _cachedStateStamp = (info.Length, info.LastWriteTimeUtc.Ticks);
            }
        }
        catch
        {
            // Ignore write errors
        }
    }

    private sealed class BaselineState
    {
        public string? HostsSha256 { get; set; }
        public List<string> KnownHostsDomains { get; set; } = new();
        public Dictionary<string, string> KnownHostsEntries { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public bool StartupInitialized { get; set; }
        public Dictionary<string, string> StartupEntries { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public bool RegistryRunInitialized { get; set; }
        public Dictionary<string, string> RegistryRunEntries { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }
}
