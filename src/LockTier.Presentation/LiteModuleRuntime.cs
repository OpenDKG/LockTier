// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using LockTier.Contracts;
using LockTier.Contracts.Dkg;

namespace LockTier.Presentation;

/// <summary>Optional user settings for DKG Edge Lite (<c>membridged</c>) and remote/BYO DKG v10 uplift.</summary>
public sealed record LiteDkgSettings
{
    public int Port { get; init; } = MembridgeClient.DefaultPort;

    public string RemoteNodeUrl { get; init; } = string.Empty;

    public string RemoteNodeTokenFile { get; init; } = string.Empty;

    public string ContextGraphId { get; init; } = "locktier-security-memory";
}

/// <summary>
/// Discovery and lifecycle helpers for LockTier's lightweight native companions:
/// <c>LockTier.McpGuard</c> (NativeAOT MCP stdio proxy) and <c>membridged</c> (DKG Edge Lite daemon).
/// Neither requires Node.js, Python, Git, or winget.
/// </summary>
public static class LiteModuleRuntime
{
    public const int DefaultMembridgePort = MembridgeClient.DefaultPort;

    public const string StrictOfflineMembridgeMessage =
        "Strict Offline Mode is active: DKG Edge Lite (membridged) will not be started and remote DKG endpoints are disabled.";

    /// <summary>True when either StrictOffline reader is active; both fail closed on unreadable configuration.</summary>
    public static bool IsStrictOfflineActive() =>
        StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive();

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
    };

    public static string SettingsPath =>
        Path.Combine(LockTierPaths.UserDataDirectory, "membridge-settings.json");

    public static string LocalGuardModePath =>
        Path.Combine(LockTierPaths.UserDataDirectory, "agent-guard-mode.txt");

    public static string LocalProtectedPathsPath =>
        Path.Combine(LockTierPaths.UserDataDirectory, "agent-guard-paths.json");

    public static string[] GetLocalProtectedPaths()
    {
        try
        {
            if (File.Exists(LocalProtectedPathsPath))
            {
                var items = JsonSerializer.Deserialize<string[]>(File.ReadAllText(LocalProtectedPathsPath), JsonOptions);
                if (items is not null)
                {
                    return items
                        .Where(p => !string.IsNullOrWhiteSpace(p))
                        .Select(p => p.Trim())
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .Take(100)
                        .ToArray();
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
        }

        return [];
    }

    public static bool SetLocalProtectedPaths(IEnumerable<string> paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        try
        {
            var normalized = paths
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .Select(p => p.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(100)
                .ToArray();
            return TryWriteTextAtomically(LocalProtectedPathsPath, JsonSerializer.Serialize(normalized, JsonOptions));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    public static bool IsPathProtectedLocally(string candidatePath)
    {
        if (string.IsNullOrWhiteSpace(candidatePath))
        {
            return false;
        }

        string fullCandidate;
        try
        {
            fullCandidate = Path.GetFullPath(candidatePath);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        var resolvedCandidate = TryResolveFinalLinkTarget(fullCandidate);
        var comparison = OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;

        foreach (var entry in GetLocalProtectedPaths())
        {
            try
            {
                var fullEntry = Path.GetFullPath(entry);
                if (IsSameOrUnderDirectory(fullCandidate, fullEntry, comparison) ||
                    (resolvedCandidate is not null && IsSameOrUnderDirectory(resolvedCandidate, fullEntry, comparison)))
                {
                    return true;
                }

                var resolvedEntry = TryResolveFinalLinkTarget(fullEntry);
                if (resolvedEntry is not null &&
                    (IsSameOrUnderDirectory(fullCandidate, resolvedEntry, comparison) ||
                     (resolvedCandidate is not null && IsSameOrUnderDirectory(resolvedCandidate, resolvedEntry, comparison))))
                {
                    return true;
                }
            }
            catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
            {
            }
        }

        return false;
    }

    private static bool IsSameOrUnderDirectory(string candidate, string directory, StringComparison comparison)
    {
        var trimmedCandidate = candidate.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var trimmedDirectory = directory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return string.Equals(trimmedCandidate, trimmedDirectory, comparison) ||
               candidate.StartsWith(trimmedDirectory + Path.DirectorySeparatorChar, comparison);
    }

    private static string? TryResolveFinalLinkTarget(string fullPath)
    {
        try
        {
            FileSystemInfo? target = null;
            if (File.Exists(fullPath))
            {
                target = File.ResolveLinkTarget(fullPath, returnFinalTarget: true);
            }
            else if (Directory.Exists(fullPath))
            {
                target = Directory.ResolveLinkTarget(fullPath, returnFinalTarget: true);
            }

            return target is null ? null : Path.GetFullPath(target.FullName);
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
    }

    /// <summary>
    /// Returns the local native Agent Guard enforcement mode (<c>block</c>, <c>audit</c>, or <c>off</c>),
    /// defaulting to <c>block</c> when no explicit override has been saved.
    /// </summary>
    public static string GetLocalGuardMode()
    {
        if (IsProtectionLockedByManagedPolicy())
        {
            return "block";
        }

        try
        {
            if (File.Exists(LocalGuardModePath))
            {
                var value = File.ReadAllText(LocalGuardModePath).Trim().ToLowerInvariant();
                if (value is "audit" or "block" or "off")
                {
                    return value;
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }

        return "block";
    }

    public static void EnsureLocalGuardModeInitialized()
    {
        try
        {
            if (!File.Exists(LocalGuardModePath))
            {
                TryWriteTextAtomically(LocalGuardModePath, "block");
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    public static bool IsProtectionLockedByManagedPolicy()
    {
        var managed = LockTier.Core.StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
        return managed.IsEnforced && managed.LockProtectionOn;
    }

    public static bool SetLocalGuardMode(string mode)
    {
        if (mode is not ("audit" or "block" or "off"))
        {
            return false;
        }

        if (mode != "block" && IsProtectionLockedByManagedPolicy())
        {
            return false;
        }

        try
        {
            return TryWriteTextAtomically(LocalGuardModePath, mode);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public static LiteDkgSettings LoadSettings()
    {
        try
        {
            if (File.Exists(SettingsPath))
            {
                return JsonSerializer.Deserialize<LiteDkgSettings>(File.ReadAllText(SettingsPath), JsonOptions)
                       ?? new LiteDkgSettings();
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
        }

        return new LiteDkgSettings();
    }

    public static bool SaveSettings(LiteDkgSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        try
        {
            return TryWriteTextAtomically(SettingsPath, JsonSerializer.Serialize(settings, JsonOptions));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    private static bool TryWriteTextAtomically(string path, string content)
    {
        if (StorageSafety.IsReparsePointInPath(path))
        {
            return false;
        }

        var dir = Path.GetDirectoryName(path);
        if (string.IsNullOrWhiteSpace(dir))
        {
            return false;
        }

        Directory.CreateDirectory(dir);
        if (StorageSafety.IsReparsePointInPath(path))
        {
            return false;
        }

        var tempPath = Path.Combine(dir, $".{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllText(tempPath, content);
            File.Move(tempPath, path, overwrite: true);
            return true;
        }
        finally
        {
            try
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    public static MembridgeClient? TryCreateMembridgeClient(string? dataDirectory = null, int? port = null)
    {
        if (IsStrictOfflineActive())
        {
            return null;
        }

        var effectivePort = port ?? LoadSettings().Port;
        if (effectivePort is <= 0 or > 65535)
        {
            effectivePort = DefaultMembridgePort;
        }

        if (!LocalModuleRuntime.IsPortListening(effectivePort, timeoutMilliseconds: 250))
        {
            return null;
        }

        var token = TryReadMembridgeToken(dataDirectory);
        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        return new MembridgeClient(new Uri($"http://127.0.0.1:{effectivePort}/"), token);
    }

    public static DkgMemoryClient? TryCreateRemoteDkgClient()
    {
        if (IsStrictOfflineActive())
        {
            return null;
        }

        var settings = LoadSettings();
        var rawUrl = !string.IsNullOrWhiteSpace(settings.RemoteNodeUrl)
            ? settings.RemoteNodeUrl.Trim()
            : Environment.GetEnvironmentVariable("LOCKTIER_DKG_URL")?.Trim();
        if (string.IsNullOrWhiteSpace(rawUrl) ||
            !Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && !uri.IsLoopback))
        {
            return null;
        }

        string? token = Environment.GetEnvironmentVariable("LOCKTIER_DKG_TOKEN")?.Trim();
        var tokenFile = !string.IsNullOrWhiteSpace(settings.RemoteNodeTokenFile)
            ? settings.RemoteNodeTokenFile.Trim()
            : Environment.GetEnvironmentVariable("LOCKTIER_DKG_TOKEN_FILE")?.Trim();
        if (string.IsNullOrWhiteSpace(token) && !string.IsNullOrWhiteSpace(tokenFile))
        {
            token = TryReadValidatedRemoteDkgTokenFile(tokenFile);
        }

        try
        {
            return new DkgMemoryClient(uri, string.IsNullOrWhiteSpace(token) ? null : token, allowRemoteHttps: true);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    public static string McpGuardBinaryName =>
        OperatingSystem.IsWindows() ? "LockTier.McpGuard.exe" : "LockTier.McpGuard";

    public static string NeuralDaemonBinaryName =>
        OperatingSystem.IsWindows() ? "locktier-neurald.exe" : "locktier-neurald";

    public static string MembridgedBinaryName =>
        OperatingSystem.IsWindows() ? "membridged.exe" : "membridged";

    public static string DefaultMembridgeDataDirectory =>
        Path.Combine(LockTierPaths.UserDataDirectory, "membridge");

    public static string? FindMcpGuardExecutable(string? installDir = null) =>
        FindBundledBinary(McpGuardBinaryName, installDir, subDirectory: null);

    public static bool IsMcpGuardAvailable => !string.IsNullOrWhiteSpace(FindMcpGuardExecutable());

    public static string? FindNeuralDaemonExecutable(string? installDir = null) =>
        FindBundledBinary(NeuralDaemonBinaryName, installDir, subDirectory: null);

    public static string? FindNativeGuardBridge()
    {
        try
        {
            var bridge = Path.Combine(
                LockTierPaths.UserDataDirectory,
                "modules",
                "blackbox",
                "agent-blackbox",
                "locktier-guard-bridge.py");
            return File.Exists(bridge) ? bridge : null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// True when LockTier's lightweight native Agent Guard stack is installed locally
    /// (MCP Guard binary, native hook guard bridge, bundled Neural daemon, or initialized local guard mode),
    /// without requiring the legacy heavy Python Blackbox dashboard on port 9700.
    /// </summary>
    public static bool IsNativeAgentGuardAvailable(string? installDir = null) =>
        !string.IsNullOrWhiteSpace(FindMcpGuardExecutable(installDir)) ||
        !string.IsNullOrWhiteSpace(FindNativeGuardBridge()) ||
        !string.IsNullOrWhiteSpace(FindNeuralDaemonExecutable(installDir)) ||
        File.Exists(LocalGuardModePath);

    public static string? FindMembridgedExecutable(string? installDir = null) =>
        FindBundledBinary(MembridgedBinaryName, installDir, subDirectory: "membridge");

    public static string? TryReadMembridgeToken(string? dataDirectory = null)
    {
        var dir = string.IsNullOrWhiteSpace(dataDirectory) ? DefaultMembridgeDataDirectory : dataDirectory;
        var tokenPath = Path.Combine(dir, "session.token");
        try
        {
            if (StorageSafety.IsReparsePointInPath(tokenPath) || !File.Exists(tokenPath))
            {
                return null;
            }

            var info = new FileInfo(tokenPath);
            if (info.Length > 4096)
            {
                return null;
            }

            var token = File.ReadAllText(tokenPath).Trim();
            return string.IsNullOrWhiteSpace(token) ? null : token;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static readonly object s_membridgeLock = new();
    private static int s_membridgeAutoStartAttempts;
    private static DateTimeOffset s_lastMembridgeAutoStartAttempt = DateTimeOffset.MinValue;
    private const int MaxMembridgeAutoStartAttempts = 3;
    private static readonly TimeSpan MembridgeAutoStartCooldown = TimeSpan.FromSeconds(60);

    public static string? LastMembridgeUnavailableReason { get; private set; }

    /// <summary>
    /// On Windows, <c>membridged.exe</c> links dynamically against <c>vcruntime140.dll</c>.
    /// Checking availability before launch avoids an OS missing-DLL error dialog on fresh systems
    /// where Microsoft Visual C++ Redistributable has not been installed yet.
    /// </summary>
    public static bool IsWindowsVcRuntimeAvailable(string? binaryPath = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            return true;
        }

        try
        {
            if (!string.IsNullOrWhiteSpace(binaryPath))
            {
                var dir = Path.GetDirectoryName(binaryPath);
                if (!string.IsNullOrWhiteSpace(dir) && File.Exists(Path.Combine(dir, "vcruntime140.dll")))
                {
                    return true;
                }
            }

            var sysDir = Environment.SystemDirectory;
            return !string.IsNullOrWhiteSpace(sysDir) && File.Exists(Path.Combine(sysDir, "vcruntime140.dll"));
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Starts the bundled <c>membridged</c> daemon in the background if it is installed and not
    /// already listening on <paramref name="port"/>. Returns true when running or started.
    /// </summary>
    public static bool TryEnsureMembridgedStarted(
        string? installDir = null,
        string? dataDirectory = null,
        int? port = null,
        string? byoNodeUrl = null,
        string? byoNodeTokenFile = null)
    {
        if (IsStrictOfflineActive())
        {
            LastMembridgeUnavailableReason = StrictOfflineMembridgeMessage;
            return false;
        }

        var saved = LoadSettings();
        var effectivePort = port is > 0 and <= 65535
            ? port.Value
            : (saved.Port is > 0 and <= 65535 ? saved.Port : DefaultMembridgePort);

        if (LocalModuleRuntime.IsPortListening(effectivePort, timeoutMilliseconds: 250))
        {
            LastMembridgeUnavailableReason = null;
            return true;
        }

        lock (s_membridgeLock)
        {
            if (s_membridgeAutoStartAttempts >= MaxMembridgeAutoStartAttempts ||
                DateTimeOffset.UtcNow - s_lastMembridgeAutoStartAttempt < MembridgeAutoStartCooldown)
            {
                return false;
            }
        }

        var binary = FindMembridgedExecutable(installDir);
        if (string.IsNullOrWhiteSpace(binary))
        {
            return false;
        }

        if (!IsWindowsVcRuntimeAvailable(binary))
        {
            LastMembridgeUnavailableReason =
                "Optional DKG Edge Lite (membridged) requires Microsoft Visual C++ Redistributable (vcruntime140.dll).";
            return false;
        }

        var dir = string.IsNullOrWhiteSpace(dataDirectory) ? DefaultMembridgeDataDirectory : dataDirectory.Trim();
        if (dir.StartsWith('-') || StorageSafety.IsReparsePointInPath(dir))
        {
            LastMembridgeUnavailableReason = "Rejected unsafe DKG Edge Lite data directory.";
            return false;
        }

        var effectiveNodeUrl = !string.IsNullOrWhiteSpace(byoNodeUrl)
            ? byoNodeUrl.Trim()
            : !string.IsNullOrWhiteSpace(saved.RemoteNodeUrl)
                ? saved.RemoteNodeUrl.Trim()
                : Environment.GetEnvironmentVariable("LOCKTIER_DKG_URL")?.Trim();
        if (!string.IsNullOrWhiteSpace(effectiveNodeUrl) && !IsAllowedMembridgeNodeUrl(effectiveNodeUrl))
        {
            LastMembridgeUnavailableReason = "Rejected unsafe DKG node URL (must be https:// without userinfo or loopback http://).";
            return false;
        }

        var effectiveTokenFile = !string.IsNullOrWhiteSpace(byoNodeTokenFile)
            ? byoNodeTokenFile.Trim()
            : !string.IsNullOrWhiteSpace(saved.RemoteNodeTokenFile)
                ? saved.RemoteNodeTokenFile.Trim()
                : Environment.GetEnvironmentVariable("LOCKTIER_DKG_TOKEN_FILE")?.Trim();
        if (!string.IsNullOrWhiteSpace(effectiveTokenFile))
        {
            if (!TryValidateRemoteDkgTokenFilePath(effectiveTokenFile, out var validatedTokenFile))
            {
                LastMembridgeUnavailableReason =
                    "Rejected unsafe DKG node token file path (must resolve inside the LockTier config/data directory without reparse points).";
                return false;
            }

            effectiveTokenFile = validatedTokenFile;
        }

        lock (s_membridgeLock)
        {
            if (s_membridgeAutoStartAttempts >= MaxMembridgeAutoStartAttempts ||
                DateTimeOffset.UtcNow - s_lastMembridgeAutoStartAttempt < MembridgeAutoStartCooldown)
            {
                return false;
            }

            s_lastMembridgeAutoStartAttempt = DateTimeOffset.UtcNow;
            s_membridgeAutoStartAttempts++;
        }

        LastMembridgeUnavailableReason = null;

        try
        {
            Directory.CreateDirectory(dir);
            if (StorageSafety.IsReparsePointInPath(dir))
            {
                return false;
            }

            var startInfo = new ProcessStartInfo(binary)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
                WorkingDirectory = Path.GetDirectoryName(binary) ?? dir,
            };
            startInfo.ArgumentList.Add("serve");
            startInfo.ArgumentList.Add("--data-dir");
            startInfo.ArgumentList.Add(dir);
            startInfo.ArgumentList.Add("--port");
            startInfo.ArgumentList.Add(effectivePort.ToString(System.Globalization.CultureInfo.InvariantCulture));

            if (!string.IsNullOrWhiteSpace(effectiveNodeUrl))
            {
                startInfo.ArgumentList.Add("--node-url");
                startInfo.ArgumentList.Add(effectiveNodeUrl);
            }

            if (!string.IsNullOrWhiteSpace(effectiveTokenFile))
            {
                startInfo.ArgumentList.Add("--node-token-file");
                startInfo.ArgumentList.Add(effectiveTokenFile);
            }

            using var process = Process.Start(startInfo);
            return process is not null;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return false;
        }
    }

    private static bool IsAllowedMembridgeNodeUrl(string rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl) || rawUrl.StartsWith('-'))
        {
            return false;
        }

        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri) ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            string.IsNullOrWhiteSpace(uri.Host))
        {
            return false;
        }

        if (uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var host = uri.DnsSafeHost;
        return string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(host, "127.0.0.1", StringComparison.Ordinal) ||
               string.Equals(host, "::1", StringComparison.Ordinal);
    }

    private const long MaxRemoteDkgTokenFileBytes = 4096;

    internal static bool TryValidateRemoteDkgTokenFilePath(
        string? tokenFilePath,
        out string fullPath,
        IEnumerable<string>? allowedRootsOverride = null)
    {
        fullPath = string.Empty;
        if (string.IsNullOrWhiteSpace(tokenFilePath))
        {
            return false;
        }

        var trimmed = tokenFilePath.Trim();
        if (trimmed.StartsWith('-'))
        {
            return false;
        }

        try
        {
            fullPath = Path.GetFullPath(trimmed);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        var comparison = OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        var allowedRoots = allowedRootsOverride ??
        [
            LockTierPaths.UserDataDirectory,
            DefaultMembridgeDataDirectory,
            LockTierPaths.MachineDataDirectory,
        ];

        var normalizedRoots = new List<string>();
        foreach (var rawRoot in allowedRoots)
        {
            if (string.IsNullOrWhiteSpace(rawRoot))
            {
                continue;
            }

            try
            {
                normalizedRoots.Add(
                    Path.GetFullPath(rawRoot)
                        .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                    + Path.DirectorySeparatorChar);
            }
            catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
            {
            }
        }

        var candidateFullPath = fullPath;
        var inAllowedConfigDir = normalizedRoots.Any(rootPrefix => candidateFullPath.StartsWith(rootPrefix, comparison));
        if (!inAllowedConfigDir || StorageSafety.IsReparsePointInPath(candidateFullPath))
        {
            fullPath = string.Empty;
            return false;
        }

        var resolvedTarget = TryResolveFinalLinkTarget(candidateFullPath);
        if (resolvedTarget is not null &&
            !normalizedRoots.Any(rootPrefix => resolvedTarget.StartsWith(rootPrefix, comparison)))
        {
            fullPath = string.Empty;
            return false;
        }

        return true;
    }

    internal static string? TryReadValidatedRemoteDkgTokenFile(
        string? tokenFilePath,
        IEnumerable<string>? allowedRootsOverride = null)
    {
        if (!TryValidateRemoteDkgTokenFilePath(tokenFilePath, out var fullPath, allowedRootsOverride) ||
            !File.Exists(fullPath))
        {
            return null;
        }

        try
        {
            var info = new FileInfo(fullPath);
            if (info.Length is <= 0 or > MaxRemoteDkgTokenFileBytes)
            {
                return null;
            }

            var raw = File.ReadAllText(fullPath);
            var trimmed = raw.Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.IndexOfAny(['\r', '\n']) >= 0)
            {
                return null;
            }

            return trimmed;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    internal static bool IsProtectedSystemOrProgramFilesDirectory(string? directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return false;
        }

        string full;
        try
        {
            full = Path.GetFullPath(directoryPath.Trim())
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        if (OperatingSystem.IsWindows())
        {
            string[] protectedRoots =
            [
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                Environment.GetFolderPath(Environment.SpecialFolder.SystemX86),
            ];

            foreach (var root in protectedRoots)
            {
                if (string.IsNullOrWhiteSpace(root))
                {
                    continue;
                }

                var prefix = Path.GetFullPath(root)
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                    + Path.DirectorySeparatorChar;
                if (full.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        string[] unixProtectedPrefixes = ["/usr/", "/opt/", "/bin/", "/sbin/", "/lib/", "/Applications/"];
        var unixComparison = OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        return unixProtectedPrefixes.Any(prefix => full.StartsWith(prefix, unixComparison));
    }

    private static string? FindBundledBinary(string binaryName, string? installDir, string? subDirectory) =>
        FindBundledBinaryCore(
            binaryName,
            installDir,
            subDirectory,
            AppContext.BaseDirectory,
            Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Programs",
                "LockTier"));

    internal static string? FindBundledBinaryCore(
        string binaryName,
        string? installDir,
        string? subDirectory,
        string? baseDir,
        string? localProgramsDir)
    {
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(installDir))
        {
            candidates.Add(Path.Combine(installDir, binaryName));
            if (!string.IsNullOrWhiteSpace(subDirectory))
            {
                candidates.Add(Path.Combine(installDir, subDirectory, binaryName));
            }
        }
        else
        {
            if (!string.IsNullOrWhiteSpace(baseDir))
            {
                candidates.Add(Path.Combine(baseDir, binaryName));
                if (!string.IsNullOrWhiteSpace(subDirectory))
                {
                    candidates.Add(Path.Combine(baseDir, subDirectory, binaryName));
                }
            }

            // Do not silently fall back to user-writable %LOCALAPPDATA%\Programs\LockTier
            // when running from a protected Program Files / system installation directory.
            if (!IsProtectedSystemOrProgramFilesDirectory(baseDir) &&
                !string.IsNullOrWhiteSpace(localProgramsDir))
            {
                candidates.Add(Path.Combine(localProgramsDir, binaryName));
                if (!string.IsNullOrWhiteSpace(subDirectory))
                {
                    candidates.Add(Path.Combine(localProgramsDir, subDirectory, binaryName));
                }
            }
        }

        return candidates.FirstOrDefault(candidate =>
            !StorageSafety.IsReparsePointInPath(candidate) && File.Exists(candidate));
    }
}
