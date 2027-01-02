// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace LockTier.Core;

/// <summary>
/// Community Edition managed policy loader for MDM / GPO deployed
/// <c>managed-policy.json</c>. Official LockTier release builds include the commercial
/// policy loader; this implementation still fails closed on deployed but unenforceable,
/// corrupt, oversized, symlinked or ambiguous policy files.
/// </summary>
public sealed record EnterpriseManagedPolicy
{
    private const long MaxPolicyBytes = 64 * 1024;
    private const int MaxStructuredItems = 512;
    private const int MaxStringLength = 512;

    private static readonly JsonDocumentOptions ParseOptions = new() { MaxDepth = 64 };

    public bool IsEnforced { get; init; }
    public bool LockProtectionOn { get; init; }
    public bool LockPrivacyShieldOn { get; init; }
    public bool ForceStrictOffline { get; init; }
    public bool ForceNeuralGuardOn { get; init; }
    public bool SuppressUserPrompts { get; init; }
    public bool EnforceCircuitBreaker { get; init; }
    public int CircuitBreakerMaxDenials { get; init; } = 5;
    public bool ForceOutboundPiiDlp { get; init; }
    public bool ForceInboundPiiDlp { get; init; }
    public bool RequireGatewayAuth { get; init; }
    public bool EnforceApprovedMcpOnly { get; init; }
    public IReadOnlyList<string> ApprovedMcpServers { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> ActiveDlpPacks { get; init; } = Array.Empty<string>();
    public string? AllowedRelayHost { get; init; }
    public string? FleetEndpoint { get; init; }
    public string? FleetToken { get; init; }
    public string? DeploymentProfile { get; init; }
    public bool IsAiOnlyDeployment => string.Equals(DeploymentProfile, "ai-only", StringComparison.OrdinalIgnoreCase);
    public string StatusMessage { get; init; } = "No Enterprise managed policy active.";

    public static EnterpriseManagedPolicy Inactive(string reason = "No Enterprise managed policy active.") =>
        new() { IsEnforced = false, StatusMessage = reason };

    public static string DefaultPolicyPath() =>
        OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LockTier", "managed-policy.json")
            : "/etc/locktier/managed-policy.json";

    private static readonly object CacheGate = new();
    private const long CacheTtlMs = 5_000;
    private static long _cachedAtTickMs;
    private static bool _cachedLicenseHasPolicy;
    private static string? _cachedLicenseOrg;
    private static (bool Exists, long Ticks, long Length) _cachedPolicyStamp;
    private static (bool Exists, long Ticks, long Length) _cachedSecretStamp;
    private static string? _cachedEnvToken;
    private static EnterpriseManagedPolicy? _cachedPolicy;
    private const string FleetTokenSecretFileName = "fleet-token.secret";
    private const string FleetTokenEnvVar = "LOCKTIER_FLEET_TOKEN";
    private const long MaxSecretBytes = 4096;

    public static void InvalidateCache()
    {
        lock (CacheGate)
        {
            _cachedPolicy = null;
            _cachedAtTickMs = 0;
        }
    }

    private static (bool Exists, long Ticks, long Length) GetFileStamp(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists ? (true, info.LastWriteTimeUtc.Ticks, info.Length) : default;
        }
        catch
        {
            return default;
        }
    }

    public static EnterpriseManagedPolicy Load(LockTierLicenseInfo license, string? policyPath = null)
    {
        ArgumentNullException.ThrowIfNull(license);

        var useCache = string.IsNullOrWhiteSpace(policyPath);
        var hasPolicyFeatureForCache = license.IsValid &&
                                       (license.HasFeature("managed-policy") || license.HasFeature("mdm-policy"));
        (bool Exists, long Ticks, long Length) policyStamp = default;
        (bool Exists, long Ticks, long Length) secretStamp = default;
        string? envToken = null;
        if (useCache)
        {
            var defaultPath = DefaultPolicyPath();
            policyStamp = GetFileStamp(defaultPath);
            secretStamp = GetFileStamp(GetSiblingSecretPath(defaultPath));
            envToken = Environment.GetEnvironmentVariable(FleetTokenEnvVar);
            var nowTick = Environment.TickCount64;
            lock (CacheGate)
            {
                if (_cachedPolicy is not null &&
                    nowTick - _cachedAtTickMs < CacheTtlMs &&
                    _cachedLicenseHasPolicy == hasPolicyFeatureForCache &&
                    string.Equals(_cachedLicenseOrg, license.Organization, StringComparison.Ordinal) &&
                    _cachedPolicyStamp == policyStamp &&
                    _cachedSecretStamp == secretStamp &&
                    string.Equals(_cachedEnvToken, envToken, StringComparison.Ordinal))
                {
                    return _cachedPolicy;
                }
            }
        }

        var loaded = LoadUncached(license, policyPath);
        if (useCache)
        {
            lock (CacheGate)
            {
                _cachedPolicy = loaded;
                _cachedAtTickMs = Environment.TickCount64;
                _cachedLicenseHasPolicy = hasPolicyFeatureForCache;
                _cachedLicenseOrg = license.Organization;
                _cachedPolicyStamp = policyStamp;
                _cachedSecretStamp = secretStamp;
                _cachedEnvToken = envToken;
            }
        }

        return loaded;
    }

    public static EnterpriseManagedPolicy Load(
        LockTierLicenseInfo license,
        string? policyPath,
        string? machineProfilePath)
    {
        ArgumentNullException.ThrowIfNull(license);
        return LoadUncached(license, policyPath, machineProfilePath);
    }

    private static EnterpriseManagedPolicy LoadUncached(
        LockTierLicenseInfo license,
        string? policyPath,
        string? machineProfilePath = null)
    {

        string path;
        try
        {
            path = string.IsNullOrWhiteSpace(policyPath) ? DefaultPolicyPath() : Path.GetFullPath(policyPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return FailClosed("Managed policy path is invalid; failing closed with all managed controls locked.");
        }

        try
        {
            var pathAttributes = File.GetAttributes(path);
            if ((pathAttributes & FileAttributes.ReparsePoint) != 0)
            {
                return FailClosed("Managed policy file rejected (reparse point / symlink / directory). Failing closed.");
            }
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            if (IsReparsePointInPath(path))
            {
                return FailClosed("Managed policy path traverses a reparse point / symlink while the policy file is missing. Failing closed.");
            }

            return Inactive(string.IsNullOrWhiteSpace(policyPath)
                ? "No Enterprise managed policy active."
                : $"No managed-policy.json deployed at {path}.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return FailClosed($"Managed policy path could not be inspected ({ex.Message}). Failing closed with all managed controls locked.");
        }

        var hasPolicyFeature = license.IsValid &&
                               (license.HasFeature("managed-policy") || license.HasFeature("mdm-policy"));
        if (!hasPolicyFeature)
        {
            // A policy is deployed on disk, but this build/license cannot enforce it. Never fall
            // back to permissive defaults: lock every managed control.
            return FailClosed("Managed policy is deployed on disk, but the active license lacks the 'managed-policy' / 'mdm-policy' feature. Failing closed with all managed controls locked.");
        }

        try
        {
            var currentAttributes = File.GetAttributes(path);
            if ((currentAttributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0 || IsReparsePointInPath(path))
            {
                return FailClosed("Managed policy file rejected (reparse point / symlink / directory). Failing closed.");
            }

            var info = new FileInfo(path);
            if (info.Length == 0 || info.Length > MaxPolicyBytes)
            {
                return FailClosed("Managed policy file rejected (empty or exceeds 64 KB limit). Failing closed.");
            }

            var raw = File.ReadAllBytes(path);
            if (raw.Length == 0 || raw.Length > MaxPolicyBytes)
            {
                return FailClosed("Managed policy file rejected (empty or exceeds 64 KB limit). Failing closed.");
            }

            // Strip optional UTF-8 BOM (EF BB BF) written by Windows Notepad / PowerShell Set-Content.
            ReadOnlyMemory<byte> jsonBytes = raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF
                ? raw.AsMemory(3)
                : raw.AsMemory();
            if (jsonBytes.IsEmpty)
            {
                return FailClosed("Managed policy file rejected (empty after UTF-8 BOM). Failing closed.");
            }

            using var doc = JsonDocument.Parse(jsonBytes, ParseOptions);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !TryReadProperties(root, out var props))
            {
                return FailClosed("Managed policy JSON must be an object with unique property names. Failing closed.");
            }

            if (!TryReadBool(props, "lockProtectionOn", out var lockProtection) ||
                !TryReadBool(props, "lockPrivacyShieldOn", out var lockPrivacy) ||
                !TryReadBool(props, "forceStrictOffline", out var strictOffline) ||
                !TryReadBool(props, "forceNeuralGuardOn", out var forceNeuralGuard) ||
                !TryReadBool(props, "suppressUserPrompts", out var suppressUserPrompts) ||
                !TryReadBool(props, "enforceCircuitBreaker", out var enforceCircuitBreaker) ||
                !TryReadBool(props, "forceOutboundPiiDlp", out var outboundDlp) ||
                !TryReadBool(props, "forceInboundPiiDlp", out var inboundDlp) ||
                !TryReadBool(props, "requireGatewayAuth", out var requireGatewayAuth) ||
                !TryReadBool(props, "enforceApprovedMcpOnly", out var enforceMcp) ||
                !TryReadMaxDenials(props, out var maxDenials) ||
                !TryReadSafeString(props, "allowedRelayHost", out var allowedRelayHost) ||
                !TryReadSafeString(props, "fleetEndpoint", out var fleetEndpoint) ||
                !TryReadSafeString(props, "fleetToken", out var fleetToken) ||
                !TryReadSafeString(props, "deploymentProfile", out var deploymentProfile) ||
                !TryReadStringArray(props, "approvedMcpServers", out var approvedMcpServers) ||
                !TryReadStringArray(props, "activeDlpPacks", out var activeDlpPacks))
            {
                return FailClosed("Managed policy contains an invalid, out-of-range or ambiguous field. Failing closed.");
            }

            if (allowedRelayHost is not null && !IsSafeHost(allowedRelayHost))
            {
                return FailClosed("Managed policy field 'allowedRelayHost' is invalid. Failing closed.");
            }

            if (fleetEndpoint is not null && !IsSafeFleetEndpoint(fleetEndpoint))
            {
                return FailClosed("Managed policy field 'fleetEndpoint' is invalid. Failing closed.");
            }

            if (fleetToken is not null && !IsSafeToken(fleetToken))
            {
                return FailClosed("Managed policy field 'fleetToken' is invalid. Failing closed.");
            }

            // Priority: (1) dedicated ACL/0600-restricted sibling fleet-token.secret,
            // (2) inline fleetToken in managed-policy.json, (3) LOCKTIER_FLEET_TOKEN env var (lowest).
            if (!TryReadSecretFileFleetToken(path, out var secretFileToken, out var secretFileExists, out var secretFileError))
            {
                return FailClosed(secretFileError!);
            }

            if (secretFileToken is not null)
            {
                fleetToken = secretFileToken;
            }
            else if (!secretFileExists && fleetToken is null)
            {
                var envToken = Environment.GetEnvironmentVariable(FleetTokenEnvVar);
                if (!string.IsNullOrWhiteSpace(envToken))
                {
                    var trimmed = envToken.Trim();
                    if (!IsSafeToken(trimmed))
                    {
                        return FailClosed($"Environment variable '{FleetTokenEnvVar}' contains an invalid fleet token. Failing closed.");
                    }

                    fleetToken = trimmed;
                }
            }

            var normalizedDeploymentProfile = string.IsNullOrWhiteSpace(deploymentProfile)
                ? null
                : deploymentProfile.Trim().ToLowerInvariant();
            if (normalizedDeploymentProfile is not null &&
                normalizedDeploymentProfile is not ("standard" or "full" or "ai-only"))
            {
                return FailClosed("Managed policy field 'deploymentProfile' is invalid. Allowed values: standard, full, ai-only.");
            }

            var isAiOnlyDeployment = string.Equals(normalizedDeploymentProfile, "ai-only", StringComparison.Ordinal);

            return new EnterpriseManagedPolicy
            {
                IsEnforced = true,
                LockProtectionOn = !isAiOnlyDeployment && lockProtection,
                LockPrivacyShieldOn = !isAiOnlyDeployment && lockPrivacy,
                ForceStrictOffline = strictOffline,
                ForceNeuralGuardOn = forceNeuralGuard,
                SuppressUserPrompts = suppressUserPrompts,
                EnforceCircuitBreaker = enforceCircuitBreaker,
                CircuitBreakerMaxDenials = maxDenials,
                ForceOutboundPiiDlp = outboundDlp,
                ForceInboundPiiDlp = inboundDlp,
                RequireGatewayAuth = requireGatewayAuth,
                EnforceApprovedMcpOnly = enforceMcp,
                ApprovedMcpServers = approvedMcpServers,
                ActiveDlpPacks = activeDlpPacks,
                AllowedRelayHost = allowedRelayHost,
                FleetEndpoint = fleetEndpoint,
                FleetToken = fleetToken,
                DeploymentProfile = normalizedDeploymentProfile,
                StatusMessage = $"Enterprise managed policy enforced for {license.Organization}.",
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            return FailClosed($"Managed policy could not be loaded ({ex.Message}). Failing closed with all managed controls locked.", machineProfilePath);
        }
    }

    public static string DefaultMachineInstallProfilePath() =>
        OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LockTier", "install-profile.json")
            : "/etc/locktier/install-profile.json";

    private static EnterpriseManagedPolicy FailClosed(string reason, string? machineProfilePath = null)
    {
        var aiOnlyInstalled = string.Equals(
            TryReadMachineDeploymentProfile(machineProfilePath),
            "ai-only",
            StringComparison.OrdinalIgnoreCase);
        return new EnterpriseManagedPolicy
        {
            IsEnforced = true,
            LockProtectionOn = !aiOnlyInstalled,
            LockPrivacyShieldOn = !aiOnlyInstalled,
            ForceStrictOffline = true,
            ForceNeuralGuardOn = true,
            SuppressUserPrompts = true,
            EnforceCircuitBreaker = true,
            CircuitBreakerMaxDenials = 1,
            ForceOutboundPiiDlp = true,
            ForceInboundPiiDlp = true,
            RequireGatewayAuth = true,
            EnforceApprovedMcpOnly = true,
            ApprovedMcpServers = Array.Empty<string>(),
            ActiveDlpPacks = Array.Empty<string>(),
            AllowedRelayHost = null,
            FleetEndpoint = null,
            FleetToken = null,
            DeploymentProfile = aiOnlyInstalled ? "ai-only" : null,
            StatusMessage = reason,
        };
    }

    /// <summary>
    /// Reads <c>deploymentProfile</c>/<c>profile</c> strictly from the admin/root-owned machine-wide
    /// location (<c>%ProgramData%\LockTier\install-profile.json</c> on Windows,
    /// <c>/etc/locktier/install-profile.json</c> on Linux/macOS) with reparse-point and ownership
    /// verification. Never reads user-writable <c>%LOCALAPPDATA%</c>.
    /// </summary>
    public static string? TryReadMachineDeploymentProfile(string? machineProfilePath = null)
    {
        try
        {
            var path = string.IsNullOrWhiteSpace(machineProfilePath)
                ? DefaultMachineInstallProfilePath()
                : Path.GetFullPath(machineProfilePath);

            if (!File.Exists(path) || IsReparsePointInPath(path))
            {
                return null;
            }

            var attrs = File.GetAttributes(path);
            if ((attrs & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            {
                return null;
            }

            if (!HasTrustedMachineOwnership(path))
            {
                return null;
            }

            var info = new FileInfo(path);
            if (info.Length <= 0 || info.Length > 8192)
            {
                return null;
            }

            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var doc = JsonDocument.Parse(stream, ParseOptions);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            string? raw = null;
            if (doc.RootElement.TryGetProperty("profile", out var profileProp) &&
                profileProp.ValueKind == JsonValueKind.String)
            {
                raw = profileProp.GetString();
            }
            else if (doc.RootElement.TryGetProperty("deploymentProfile", out var depProp) &&
                     depProp.ValueKind == JsonValueKind.String)
            {
                raw = depProp.GetString();
            }

            var normalized = raw?.Trim().ToLowerInvariant();
            return string.IsNullOrWhiteSpace(normalized) ? null : normalized;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            return null;
        }
    }

    internal static bool IsMachineInstallProfileAiOnly(string? machineProfilePath = null) =>
        string.Equals(TryReadMachineDeploymentProfile(machineProfilePath), "ai-only", StringComparison.OrdinalIgnoreCase);

    internal static bool HasTrustedMachineOwnership(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            var parentDir = Path.GetDirectoryName(path);
            if (string.IsNullOrWhiteSpace(parentDir))
            {
                return false;
            }

            return IsWindowsAdminOrSystemOwned(path) && IsWindowsAdminOrSystemOwned(parentDir);
        }

        try
        {
            if (!TryGetUnixOwnerUid(path, out var fileUid) || fileUid != 0)
            {
                return false;
            }

            const UnixFileMode writableByNonOwner = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
            var fileMode = File.GetUnixFileMode(path);
            if ((fileMode & writableByNonOwner) != 0)
            {
                return false;
            }

            var parentDir = Path.GetDirectoryName(path);
            if (string.IsNullOrWhiteSpace(parentDir) || !Directory.Exists(parentDir))
            {
                return false;
            }

            if (!TryGetUnixOwnerUid(parentDir, out var dirUid) || dirUid != 0)
            {
                return false;
            }

            var dirMode = File.GetUnixFileMode(parentDir);
            if ((dirMode & writableByNonOwner) != 0)
            {
                return false;
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException or DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }
    }

    private static bool TryGetUnixOwnerUid(string path, out uint uid)
    {
        uid = uint.MaxValue;
        var pathUtf8 = System.Text.Encoding.UTF8.GetBytes(path + '\0');
        var buffer = new byte[256];
        int status;
        int uidOffset;

        if (OperatingSystem.IsMacOS())
        {
            uidOffset = 16;
            status = RuntimeInformation.ProcessArchitecture == Architecture.X64
                ? MacOsLStatInode64(pathUtf8, buffer)
                : MacOsLStat(pathUtf8, buffer);
        }
        else if (OperatingSystem.IsLinux())
        {
            uidOffset = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 24 : 28;
            status = LinuxLStat(pathUtf8, buffer);
        }
        else
        {
            return false;
        }

        if (status != 0)
        {
            return false;
        }

        uid = BitConverter.ToUInt32(buffer, uidOffset);
        return true;
    }

    [DllImport("libSystem.dylib", EntryPoint = "lstat", SetLastError = true)]
    private static extern int MacOsLStat(byte[] path, [Out] byte[] statBuf);

    [DllImport("libSystem.dylib", EntryPoint = "lstat$INODE64", SetLastError = true)]
    private static extern int MacOsLStatInode64(byte[] path, [Out] byte[] statBuf);

    [DllImport("libc", EntryPoint = "lstat", SetLastError = true)]
    private static extern int LinuxLStat(byte[] path, [Out] byte[] statBuf);

    private static bool IsWindowsAdminOrSystemOwned(string path)
    {
        const uint SeFileObject = 1;
        const uint OwnerSecurityInformation = 1;
        var status = GetNamedSecurityInfoW(
            path,
            SeFileObject,
            OwnerSecurityInformation,
            out var pSidOwner,
            out _,
            out _,
            out _,
            out var pSecurityDescriptor);
        if (status != 0 || pSidOwner == IntPtr.Zero)
        {
            if (pSecurityDescriptor != IntPtr.Zero)
            {
                _ = LocalFree(pSecurityDescriptor);
            }

            return false;
        }

        try
        {
            if (!ConvertSidToStringSidW(pSidOwner, out var pStringSid) || pStringSid == IntPtr.Zero)
            {
                return false;
            }

            try
            {
                var ownerSid = Marshal.PtrToStringUni(pStringSid);
                // S-1-5-18 = NT AUTHORITY\SYSTEM, S-1-5-32-544 = BUILTIN\Administrators
                var ownerTrusted = string.Equals(ownerSid, "S-1-5-18", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(ownerSid, "S-1-5-32-544", StringComparison.OrdinalIgnoreCase);
                if (!ownerTrusted)
                {
                    return false;
                }

                return HasNoUntrustedWindowsWriteAce(path);
            }
            finally
            {
                _ = LocalFree(pStringSid);
            }
        }
        finally
        {
            if (pSecurityDescriptor != IntPtr.Zero)
            {
                _ = LocalFree(pSecurityDescriptor);
            }
        }
    }

    private static bool HasNoUntrustedWindowsWriteAce(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return true;
        }

        const System.Security.AccessControl.FileSystemRights WriteRights =
            System.Security.AccessControl.FileSystemRights.Write |
            System.Security.AccessControl.FileSystemRights.WriteData |
            System.Security.AccessControl.FileSystemRights.AppendData |
            System.Security.AccessControl.FileSystemRights.WriteAttributes |
            System.Security.AccessControl.FileSystemRights.WriteExtendedAttributes |
            System.Security.AccessControl.FileSystemRights.Delete |
            System.Security.AccessControl.FileSystemRights.DeleteSubdirectoriesAndFiles |
            System.Security.AccessControl.FileSystemRights.ChangePermissions |
            System.Security.AccessControl.FileSystemRights.TakeOwnership |
            System.Security.AccessControl.FileSystemRights.Modify |
            System.Security.AccessControl.FileSystemRights.FullControl;

        try
        {
            System.Security.AccessControl.FileSystemSecurity security = Directory.Exists(path)
                ? new DirectoryInfo(path).GetAccessControl(System.Security.AccessControl.AccessControlSections.Access)
                : new FileInfo(path).GetAccessControl(System.Security.AccessControl.AccessControlSections.Access);

            var rules = security.GetAccessRules(
                includeExplicit: true,
                includeInherited: true,
                typeof(System.Security.Principal.SecurityIdentifier));

            foreach (System.Security.AccessControl.FileSystemAccessRule rule in rules)
            {
                if (rule.AccessControlType != System.Security.AccessControl.AccessControlType.Allow)
                {
                    continue;
                }

                if ((rule.FileSystemRights & WriteRights) == 0)
                {
                    continue;
                }

                var sid = rule.IdentityReference?.Value;
                var isTrustedAdminSid =
                    string.Equals(sid, "S-1-5-18", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(sid, "S-1-5-32-544", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(sid, "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", StringComparison.OrdinalIgnoreCase);
                if (!isTrustedAdminSid)
                {
                    return false;
                }
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetNamedSecurityInfoW(
        string pObjectName,
        uint objectType,
        uint securityInfo,
        out IntPtr ppsidOwner,
        out IntPtr ppsidGroup,
        out IntPtr ppDacl,
        out IntPtr ppSacl,
        out IntPtr ppSecurityDescriptor);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr stringSid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private static bool TryReadProperties(JsonElement root, out Dictionary<string, JsonElement> properties)
    {
        properties = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        foreach (var property in root.EnumerateObject())
        {
            if (!properties.TryAdd(property.Name, property.Value))
            {
                properties.Clear();
                return false;
            }
        }

        return true;
    }

    private static bool TryReadBool(Dictionary<string, JsonElement> props, string name, out bool value)
    {
        value = false;
        if (!props.TryGetValue(name, out var element))
        {
            return true;
        }

        if (element.ValueKind == JsonValueKind.True)
        {
            value = true;
            return true;
        }

        return element.ValueKind == JsonValueKind.False;
    }

    private static bool TryReadMaxDenials(Dictionary<string, JsonElement> props, out int value)
    {
        value = 5;
        if (!props.TryGetValue("circuitBreakerMaxDenials", out var element))
        {
            return true;
        }

        if (element.ValueKind != JsonValueKind.Number || !element.TryGetInt32(out var parsed) || parsed < 1 || parsed > 100)
        {
            return false;
        }

        value = parsed;
        return true;
    }

    private static bool TryReadSafeString(Dictionary<string, JsonElement> props, string name, out string? value)
    {
        value = null;
        if (!props.TryGetValue(name, out var element))
        {
            return true;
        }

        if (element.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        var text = element.GetString();
        if (text is null)
        {
            return true;
        }

        if (text.Length > MaxStringLength || text.Any(char.IsControl))
        {
            return false;
        }

        text = text.Trim();
        value = text.Length == 0 ? null : text;
        return true;
    }

    private static bool TryReadStringArray(Dictionary<string, JsonElement> props, string name, out string[] values)
    {
        values = Array.Empty<string>();
        if (!props.TryGetValue(name, out var element))
        {
            return true;
        }

        if (element.ValueKind != JsonValueKind.Array || element.GetArrayLength() > MaxStructuredItems)
        {
            return false;
        }

        var items = new List<string>();
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            var text = item.GetString()?.Trim();
            if (string.IsNullOrWhiteSpace(text))
            {
                continue;
            }

            if (text.Length > 128 || text.Any(ch => char.IsControl(ch) || char.GetUnicodeCategory(ch) == UnicodeCategory.Format))
            {
                return false;
            }

            items.Add(text);
        }

        values = items.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(v => v, StringComparer.OrdinalIgnoreCase).ToArray();
        return true;
    }

    private static bool IsSafeHost(string host) =>
        host.Length <= 253 &&
        host.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-');

    private static bool IsSafeFleetEndpoint(string endpoint)
    {
        if (endpoint.Length > 200 || !Uri.TryCreate(endpoint, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return false;
        }

        if (string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return !string.IsNullOrWhiteSpace(uri.Host);
        }

        return string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
               uri.IsLoopback &&
               !string.IsNullOrWhiteSpace(uri.Host);
    }

    private static bool IsSafeToken(string token)
    {
        if (token.Length < 16 || token.Length > MaxStringLength)
        {
            return false;
        }

        foreach (var ch in token)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                return false;
            }
        }

        return true;
    }

    private static string GetSiblingSecretPath(string policyPath)
    {
        var dir = Path.GetDirectoryName(policyPath);
        return string.IsNullOrEmpty(dir)
            ? FleetTokenSecretFileName
            : Path.Combine(dir, FleetTokenSecretFileName);
    }

    private static bool TryReadSecretFileFleetToken(
        string policyPath,
        out string? token,
        out bool secretFileExists,
        out string? error)
    {
        token = null;
        secretFileExists = false;
        error = null;

        var secretPath = GetSiblingSecretPath(policyPath);
        try
        {
            var attrs = File.GetAttributes(secretPath);
            secretFileExists = true;
            if ((attrs & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0 || IsReparsePointInPath(secretPath))
            {
                error = "Fleet token secret file rejected (reparse point / symlink / directory). Failing closed.";
                return false;
            }

            if (!OperatingSystem.IsWindows())
            {
                var mode = File.GetUnixFileMode(secretPath);
                const UnixFileMode disallowedBits =
                    UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                    UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
                if ((mode & disallowedBits) != 0)
                {
                    error = "Fleet token secret file has overly permissive Unix permissions (group/other bits set); expected 0600 or stricter. Failing closed.";
                    return false;
                }
            }

            var info = new FileInfo(secretPath);
            if (info.Length == 0 || info.Length > MaxSecretBytes)
            {
                error = "Fleet token secret file rejected (empty or exceeds size limit). Failing closed.";
                return false;
            }

            var raw = File.ReadAllBytes(secretPath);
            if (raw.Length == 0 || raw.Length > MaxSecretBytes)
            {
                error = "Fleet token secret file rejected (empty or exceeds size limit). Failing closed.";
                return false;
            }

            var offset = raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF ? 3 : 0;
            var text = System.Text.Encoding.UTF8.GetString(raw, offset, raw.Length - offset).Trim();
            if (!IsSafeToken(text))
            {
                error = "Fleet token secret file contains an invalid token. Failing closed.";
                return false;
            }

            token = text;
            return true;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            if (IsReparsePointInPath(secretPath))
            {
                error = "Fleet token secret path traverses a reparse point / symlink. Failing closed.";
                return false;
            }

            return true;
        }
        catch (UnauthorizedAccessException) when (!Environment.IsPrivilegedProcess)
        {
            // Non-privileged UI/CLI processes are intentionally denied read access to the
            // root/SYSTEM-only fleet-token.secret; allow policy enforcement without exposing the token.
            secretFileExists = true;
            token = null;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            error = $"Fleet token secret file could not be read ({ex.Message}). Failing closed.";
            return false;
        }
    }

    private static bool IsReparsePointInPath(string path) =>
        LockTier.Contracts.PathSafety.IsReparsePointInPath(path);
}
