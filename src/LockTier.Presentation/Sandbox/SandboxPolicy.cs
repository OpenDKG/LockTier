// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections;
using System.Net;
using System.Text.RegularExpressions;
using LockTier.Contracts;
using LockTier.Core.RuntimeGuards;

namespace LockTier.Presentation.Sandbox;

/// <summary>Network isolation mode enforced by <c>locktier run</c>.</summary>
public enum SandboxNetworkMode
{
    /// <summary>Zero network access.</summary>
    None,

    /// <summary>Network restricted strictly to the local loopback LockTier gateway.</summary>
    Gateway,
}

/// <summary>Validated execution policy for an OS-native sandboxed child command.</summary>
public sealed record SandboxPolicy(
    string WorkspaceDirectory,
    string Command,
    IReadOnlyList<string> Arguments,
    SandboxNetworkMode NetworkMode = SandboxNetworkMode.None,
    Uri? GatewayUri = null,
    IReadOnlyList<string>? AllowedEnvironmentVariables = null,
    TimeSpan? Timeout = null,
    bool AllowWindowsJobOnly = false);

/// <summary>Honest host capability report emitted by <c>locktier run --check</c>.</summary>
public sealed record SandboxCapabilityReport(
    string Platform,
    bool SandboxAvailable,
    string PrimaryPrimitive,
    string IsolationTier,
    bool SupportsNetworkNone,
    bool SupportsNetworkGateway,
    IReadOnlyList<string> Details,
    string? Remediation);

/// <summary>Structured outcome of an OS-native sandboxed execution.</summary>
public sealed record SandboxExecutionResult(
    int ExitCode,
    bool Sandboxed,
    bool FailedClosed,
    bool TimedOut,
    string Platform,
    string IsolationTier,
    string? WorkspaceDirectory,
    string NetworkMode,
    string? ErrorMessage,
    string? Remediation,
    int? ChildProcessId,
    long DurationMs);

/// <summary>
/// Cross-platform validation and environment hygiene rules for <c>locktier run</c>.
/// </summary>
public static class SandboxPolicyValidator
{
    /// <summary>Exit code returned on fail-closed sandbox unavailability or policy violation.</summary>
    public const int FailClosedExitCode = 2;

    /// <summary>Exit code returned on CLI usage errors.</summary>
    public const int UsageErrorExitCode = 64;

    /// <summary>Exit code returned when a sandboxed child exceeds <c>--timeout</c>.</summary>
    public const int TimeoutExitCode = 124;

    /// <summary>Safe placeholder prefix for LockTier Agent Secret Vault references.</summary>
    public const string VaultPlaceholderPrefix = "lt_vault_";

    private static readonly Regex WindowsDriveRootPattern = new(
        @"^[A-Za-z]:[\\/]?$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly string[] SensitiveSuffixes =
    [
        "_KEY",
        "_TOKEN",
        "_SECRET",
        "_PASSWORD",
        "_PASSWD",
        "_CREDENTIAL",
        "_CREDENTIALS",
        "_APIKEY",
    ];

    private static readonly string[] SensitivePrefixes =
    [
        "AWS_",
        "AZURE_",
        "GCP_",
        "STRIPE_",
    ];

    private static readonly HashSet<string> SensitiveExactNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "NPM_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "DATABASE_URL",
        "PGPASSWORD",
        "REDIS_PASSWORD",
        "DOCKER_AUTH_CONFIG",
        "LOCKTIER_LICENSE_KEY",
        "LOCKTIER_GATEWAY_TOKEN",
    };

    /// <summary>
    /// Validates that <paramref name="rawWorkspace"/> is a safe, fully-qualified, non-UNC,
    /// non-reparse directory that is neither a filesystem root nor the user's home directory root.
    /// </summary>
    public static bool TryValidateWorkspace(
        string? rawWorkspace,
        out string normalizedPath,
        out string? error,
        bool requireExists = true,
        string? homeDirectoryOverride = null)
    {
        normalizedPath = string.Empty;
        error = null;

        if (string.IsNullOrWhiteSpace(rawWorkspace))
        {
            error = "Workspace path is required.";
            return false;
        }

        var trimmed = rawWorkspace.Trim();
        if (ContainsControlOrNull(trimmed))
        {
            error = "Workspace path contains disallowed control or NUL characters.";
            return false;
        }

        if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(trimmed))
        {
            error = $"Workspace path '{trimmed}' uses a disallowed UNC, mixed-slash, or device prefix.";
            return false;
        }

        if (!Path.IsPathFullyQualified(trimmed))
        {
            error = $"Workspace path '{trimmed}' must be fully qualified (relative paths are not allowed).";
            return false;
        }

        if (IsFilesystemRootSyntax(trimmed))
        {
            error = $"Refusing filesystem root '{trimmed}' as sandbox workspace.";
            return false;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(trimmed);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            error = $"Invalid workspace path '{trimmed}': {ex.Message}";
            return false;
        }

        if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(fullPath))
        {
            error = $"Resolved workspace path '{fullPath}' uses a disallowed UNC or device prefix.";
            return false;
        }

        var root = Path.GetPathRoot(fullPath);
        if (IsFilesystemRootSyntax(fullPath) ||
            (!string.IsNullOrEmpty(root) &&
             string.Equals(TrimTrailingSeparators(fullPath), TrimTrailingSeparators(root), GetPathComparison())))
        {
            error = $"Refusing filesystem root '{fullPath}' as sandbox workspace.";
            return false;
        }

        if (IsUserHomeRoot(fullPath, homeDirectoryOverride))
        {
            error = $"Refusing user home root '{fullPath}' as sandbox workspace (use a dedicated project subdirectory).";
            return false;
        }

        if (requireExists && !Directory.Exists(fullPath))
        {
            error = $"Workspace directory does not exist: '{fullPath}'.";
            return false;
        }

        if (PathSafety.IsReparsePointInPath(fullPath))
        {
            error = $"Workspace path '{fullPath}' contains a symlink, junction, or disallowed reparse point.";
            return false;
        }

        normalizedPath = TrimTrailingSeparators(fullPath);
        return true;
    }

    /// <summary>
    /// Validates a child command executable string (no NUL/control characters, no UNC/device prefix).
    /// </summary>
    public static bool TryValidateCommand(string? command, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(command))
        {
            error = "Command executable is required.";
            return false;
        }

        if (ContainsControlOrNull(command))
        {
            error = "Command executable contains disallowed control or NUL characters.";
            return false;
        }

        if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(command))
        {
            error = $"Command executable '{command}' uses a disallowed UNC or device path.";
            return false;
        }

        return true;
    }

    /// <summary>
    /// Validates that <paramref name="rawUrl"/> is an <c>http</c> or <c>https</c> loopback URL
    /// with a valid port and no embedded credentials.
    /// </summary>
    public static bool TryValidateGatewayUrl(string? rawUrl, out Uri? gatewayUri, out string? error)
    {
        gatewayUri = null;
        error = null;

        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            error = "A loopback --gateway-url (e.g. http://127.0.0.1:8787) is required when --net gateway is active.";
            return false;
        }

        var trimmed = rawUrl.Trim();
        if (ContainsControlOrNull(trimmed))
        {
            error = "Gateway URL contains disallowed control or NUL characters.";
            return false;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var parsed))
        {
            error = $"Invalid --gateway-url '{trimmed}'. Expected an absolute loopback HTTP(S) URL.";
            return false;
        }

        if (!string.Equals(parsed.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            error = $"Disallowed --gateway-url scheme '{parsed.Scheme}'. Only http and https are allowed.";
            return false;
        }

        if (!string.IsNullOrEmpty(parsed.UserInfo))
        {
            error = "Gateway URL must not contain embedded user credentials.";
            return false;
        }

        if (parsed.Port is < 1 or > 65535)
        {
            error = $"Invalid port in --gateway-url '{trimmed}'.";
            return false;
        }

        if (!IsStrictLoopbackHost(parsed))
        {
            error = $"Refusing non-loopback --gateway-url host '{parsed.Host}'. Only localhost, 127.0.0.1, or [::1] are permitted.";
            return false;
        }

        gatewayUri = parsed;
        return true;
    }

    /// <summary>
    /// Returns true if the environment variable name is considered sensitive and should be scrubbed
    /// by default unless explicitly whitelisted or holding a <c>lt_vault_</c> placeholder.
    /// </summary>
    public static bool IsSensitiveEnvironmentVariableName(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        var trimmed = name.Trim();
        if (SensitiveExactNames.Contains(trimmed))
        {
            return true;
        }

        foreach (var prefix in SensitivePrefixes)
        {
            if (trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        foreach (var suffix in SensitiveSuffixes)
        {
            if (trimmed.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Builds a secret-free environment dictionary for the sandboxed child process.
    /// Strips sensitive variables unless explicitly whitelisted via <c>--allow-env</c> or carrying
    /// a safe <c>lt_vault_</c> placeholder value, and injects loopback proxy/gateway variables when
    /// <see cref="SandboxNetworkMode.Gateway"/> is active.
    /// </summary>
    public static Dictionary<string, string> BuildSanitizedEnvironment(
        IDictionary<string, string?> sourceEnvironment,
        SandboxPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(sourceEnvironment);
        ArgumentNullException.ThrowIfNull(policy);

        var allowSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (policy.AllowedEnvironmentVariables is not null)
        {
            foreach (var name in policy.AllowedEnvironmentVariables)
            {
                if (!string.IsNullOrWhiteSpace(name))
                {
                    allowSet.Add(name.Trim());
                }
            }
        }

        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in sourceEnvironment)
        {
            if (string.IsNullOrWhiteSpace(kvp.Key) || kvp.Value is null)
            {
                continue;
            }

            if (ContainsControlOrNull(kvp.Key) || kvp.Value.Contains('\0', StringComparison.Ordinal))
            {
                continue;
            }

            var isSensitive = IsSensitiveEnvironmentVariableName(kvp.Key);
            var isVaultPlaceholder = kvp.Value.StartsWith(VaultPlaceholderPrefix, StringComparison.Ordinal);
            if (isSensitive && !allowSet.Contains(kvp.Key) && !isVaultPlaceholder)
            {
                continue;
            }

            result[kvp.Key] = kvp.Value;
        }

        result["LOCKTIER_SANDBOX"] = "1";
        result["LOCKTIER_SANDBOX_NET"] = policy.NetworkMode == SandboxNetworkMode.Gateway ? "gateway" : "none";

        if (policy.NetworkMode == SandboxNetworkMode.Gateway && policy.GatewayUri is not null)
        {
            var gatewayAuthority = policy.GatewayUri.GetLeftPart(UriPartial.Authority);
            result["HTTP_PROXY"] = gatewayAuthority;
            result["HTTPS_PROXY"] = gatewayAuthority;
            result["ALL_PROXY"] = gatewayAuthority;
            result["http_proxy"] = gatewayAuthority;
            result["https_proxy"] = gatewayAuthority;
            result["NO_PROXY"] = "localhost,127.0.0.1,::1";
            result["no_proxy"] = "localhost,127.0.0.1,::1";
            result["LOCKTIER_GATEWAY_URL"] = gatewayAuthority;

            if (!allowSet.Contains("ANTHROPIC_BASE_URL"))
            {
                result["ANTHROPIC_BASE_URL"] = gatewayAuthority;
            }

            if (!allowSet.Contains("OPENAI_BASE_URL"))
            {
                result["OPENAI_BASE_URL"] = gatewayAuthority;
            }
        }

        return result;
    }

    /// <summary>Captures the current process environment into a case-insensitive dictionary.</summary>
    public static Dictionary<string, string?> CaptureCurrentEnvironment()
    {
        var map = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is string key && !string.IsNullOrWhiteSpace(key))
            {
                map[key] = entry.Value?.ToString();
            }
        }

        return map;
    }

    internal static bool ContainsControlOrNull(string value)
    {
        foreach (var ch in value)
        {
            if (ch == '\0' || char.IsControl(ch))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsFilesystemRootSyntax(string path)
    {
        var trimmed = path.Trim();
        if (trimmed is "/" or "\\")
        {
            return true;
        }

        return WindowsDriveRootPattern.IsMatch(trimmed);
    }

    private static bool IsUserHomeRoot(string normalizedFullPath, string? homeDirectoryOverride)
    {
        var candidateClean = TrimTrailingSeparators(normalizedFullPath);
        var comparison = GetPathComparison();

        if (!string.IsNullOrWhiteSpace(homeDirectoryOverride))
        {
            return string.Equals(candidateClean, TrimTrailingSeparators(homeDirectoryOverride), comparison);
        }

        string?[] homeCandidates =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Environment.GetEnvironmentVariable("HOME"),
            Environment.GetEnvironmentVariable("USERPROFILE"),
        ];

        foreach (var home in homeCandidates)
        {
            if (string.IsNullOrWhiteSpace(home))
            {
                continue;
            }

            try
            {
                var fullHome = TrimTrailingSeparators(Path.GetFullPath(home));
                if (string.Equals(candidateClean, fullHome, comparison))
                {
                    return true;
                }
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
            }
        }

        return false;
    }

    private static bool IsStrictLoopbackHost(Uri uri)
    {
        var host = uri.Host.Trim();
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var unbracketed = host.Trim('[', ']');
        if (IPAddress.TryParse(unbracketed, out var ip))
        {
            return IPAddress.IsLoopback(ip);
        }

        return false;
    }

    private static string TrimTrailingSeparators(string path)
    {
        if (path.Length <= 1)
        {
            return path;
        }

        return path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }

    private static StringComparison GetPathComparison() =>
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
}
