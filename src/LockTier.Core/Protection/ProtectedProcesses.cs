// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace LockTier.Core.Protection;

/// <summary>
/// The one protected-process list shared by the desktop (which never prompts for, or offers to
/// block, these executables) and the service (which refuses LockTier Shield block decisions for them,
/// whatever the IPC caller sends). Paths under the Windows and Microsoft install roots and LockTier's
/// own install roots are protected immediately; everything else is checked for a Microsoft
/// Authenticode signer and a valid chain. Results are cached per path.
/// </summary>
public static class ProtectedProcesses
{
    private static readonly string WindowsRoot =
        Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    private static readonly string ProgramFiles =
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);

    private static readonly string ProgramFilesX86 =
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

    // CommonApplicationData is /usr/share on Unix; only the Windows ProgramData root is trusted.
    private static readonly string ProgramData = OperatingSystem.IsWindows()
        ? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
        : string.Empty;

    private static readonly string LocalAppData =
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

    private const int MaxSignatureCacheEntries = 2048;

    private static readonly ConcurrentDictionary<string, bool> Cache =
        new(StringComparer.OrdinalIgnoreCase);

    public static bool IsIgnored(string? appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath))
        {
            return false;
        }

        string path;
        try
        {
            path = Path.GetFullPath(appPath);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException)
        {
            return false;
        }

        if ((IsUnder(path, WindowsRoot) && !IsWritableWindowsSubpath(path)) ||
            IsUnder(path, Path.Combine(ProgramFiles, "Microsoft")) ||
            IsUnder(path, Path.Combine(ProgramFilesX86, "Microsoft")) ||
            (OperatingSystem.IsMacOS() && (IsMacSystemPath(path) || IsMacOwnPath(path, OwnBundleRoot))) ||
            (OperatingSystem.IsLinux() && IsLinuxSystemDaemonPath(path)))
        {
            return true;
        }

        // ProgramFiles\WindowsApps and ProgramData\Microsoft contain third-party store apps and
        // user/service-writable subdirectories; do not blindly ignore them without verifying a
        // valid Microsoft Corporation Authenticode signature below.

        // LockTier must never ask the user to block LockTier itself: the desktop, the service, and
        // its managed optional modules live under these roots. Do NOT exempt the entire user-writable
        // %LOCALAPPDATA%\LockTier data folder so arbitrary executables dropped there cannot bypass Shield.
        if (IsOwnPath(path))
        {
            return true;
        }

        return CheckMicrosoftSignedCached(path);
    }

    private static bool IsWritableWindowsSubpath(string path) =>
        !string.IsNullOrWhiteSpace(WindowsRoot) &&
        (IsUnder(path, Path.Combine(WindowsRoot, "Temp")) ||
         IsUnder(path, Path.Combine(WindowsRoot, "Tasks")) ||
         IsUnder(path, Path.Combine(WindowsRoot, "Tracing")) ||
         IsUnder(path, Path.Combine(WindowsRoot, "System32", "Tasks")) ||
         IsUnder(path, Path.Combine(WindowsRoot, "SysWOW64", "Tasks")));

    private static bool CheckMicrosoftSignedCached(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        string cacheKey;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                return false;
            }

            cacheKey = $"{path}|{info.Length}|{info.LastWriteTimeUtc.Ticks}";
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }

        if (Cache.TryGetValue(cacheKey, out var cached))
        {
            return cached;
        }

        if (Cache.Count >= MaxSignatureCacheEntries)
        {
            Cache.Clear();
        }

        var verified = IsMicrosoftSigned(path);
        Cache[cacheKey] = verified;
        return verified;
    }

    private static bool IsMicrosoftSigned(string path)
    {
        // Authenticode only exists on Windows; macOS signers are handled by the desktop host.
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            // Verify full Authenticode PE digest and Windows trust policy first via WinVerifyTrust
            // (offline cache-only check so Shield never triggers outbound network traffic).
            if (!VerifyWindowsAuthenticode(path))
            {
                return false;
            }

#pragma warning disable SYSLIB0057 // Extract signer certificate after WinVerifyTrust verifies the PE signature.
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            return HasExactSubjectRdn(certificate.SubjectName, "O", "Microsoft Corporation");
        }
        catch (Exception exception) when (exception is
                     CryptographicException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            // An unsigned, missing or unreadable executable is not treated as trusted.
            return false;
        }
    }

    private static bool VerifyWindowsAuthenticode(string filePath)
    {
        var fileInfo = new WinTrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            pcwszFilePath = Marshal.StringToCoTaskMemUni(filePath),
            hFile = nint.Zero,
            pgKnownSubject = nint.Zero,
        };
        var pFileInfo = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFileInfo, false);
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2, // WTD_UI_NONE
                fdwRevocationChecks = 1, // WTD_REVOKE_WHOLECHAIN (cache-only offline verification via dwProvFlags)
                dwUnionChoice = 1, // WTD_CHOICE_FILE
                pFile = pFileInfo,
                dwStateAction = 0, // WTD_STATEACTION_IGNORE
                dwProvFlags = 0x00001000, // WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            return WinVerifyTrust(nint.Zero, ref action, ref data) == 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (fileInfo.pcwszFilePath != nint.Zero)
            {
                Marshal.FreeCoTaskMem(fileInfo.pcwszFilePath);
            }

            Marshal.FreeCoTaskMem(pFileInfo);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(nint hwnd, ref Guid pgActionID, ref WinTrustData pWVTData);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public nint pcwszFilePath;
        public nint hFile;
        public nint pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public nint pPolicyCallbackData;
        public nint pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public nint pFile;
        public uint dwStateAction;
        public nint hWVTStateData;
        public nint pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public nint pSignatureSettings;
    }

    /// <summary>
    /// macOS counterpart of the Windows directory: the sealed, SIP-protected system volume
    /// (Apple daemons and command-line tools), equivalent to ignoring C:\Windows.
    /// </summary>
    public static bool IsMacSystemPath(string path) =>
        MacSystemRoots.Any(root => path.StartsWith(root + "/", StringComparison.Ordinal));

    /// <summary>
    /// True when <paramref name="path"/> lies inside LockTier's own .app bundle. The bundled locktierd
    /// daemon forwards Privacy Shield queries upstream itself, so prompting for it (and letting the
    /// user block it) would only break the resolver.
    /// </summary>
    public static bool IsInOwnBundle(string path, string? bundleRoot) =>
        !string.IsNullOrEmpty(bundleRoot) &&
        path.StartsWith(bundleRoot + "/", StringComparison.Ordinal);

    /// <summary>Returns "/Applications/LockTier.app" for a base directory inside that bundle.</summary>
    public static string? BundleRootOf(string baseDirectory)
    {
        var index = baseDirectory.IndexOf(".app/", StringComparison.Ordinal);
        return index < 0 ? null : baseDirectory[..(index + 4)];
    }

    private static readonly string? OwnBundleRoot =
        OperatingSystem.IsMacOS() ? BundleRootOf(AppContext.BaseDirectory) : null;

    /// <summary>
    /// macOS counterpart of the Program Files roots: the running bundle, the installed
    /// <c>/Applications/LockTier.app</c>, the root daemon copy launchd runs from
    /// <c>/Library/PrivilegedHelperTools/com.locktier.service</c> (PrivilegedHelperLayout.HelperDirectory
    /// in LockTier.Infrastructure.MacOS, which this assembly does not reference; the label is
    /// <see cref="MacDaemonLabel"/>) and the activated content-filter
    /// system extension under /Library/SystemExtensions. Matched case-sensitively.
    /// </summary>
    public static bool IsMacOwnPath(string path, string? runningBundleRoot) =>
        IsInOwnBundle(path, runningBundleRoot) ||
        MacOwnRoots.Any(root => path.StartsWith(root + "/", StringComparison.Ordinal)) ||
        IsMacFilterExtension(path);

    /// <summary>Launchd label of the macOS daemon; must equal LockTier.Presentation.MacBundleLayout.DaemonLabel.</summary>
    public const string MacDaemonLabel = "com.locktier.service";

    public const string MacHelperDirectory =
        "/Library/PrivilegedHelperTools/" + MacDaemonLabel;

    public const string MacInstalledBundle = "/Applications/LockTier.app";

    /// <summary>Bundle of the LockTierFilter system extension (scripts/macos/package-app.sh EXT_ID).</summary>
    public const string MacFilterExtensionBundle = "com.locktier.firewall.filter.systemextension";

    private static readonly string[] MacOwnRoots = [MacHelperDirectory, MacInstalledBundle];

    /// <summary>/Library/SystemExtensions/&lt;UUID&gt;/com.locktier.firewall.filter.systemextension/...</summary>
    private static bool IsMacFilterExtension(string path)
    {
        const string root = "/Library/SystemExtensions/";
        if (!path.StartsWith(root, StringComparison.Ordinal))
        {
            return false;
        }

        var parts = path[root.Length..].Split('/');
        return parts.Length > 2 && string.Equals(parts[1], MacFilterExtensionBundle, StringComparison.Ordinal);
    }

    /// <summary>
    /// Linux counterpart of the Program Files roots: the package payload (desktop and its bundled
    /// locktierd under /usr/lib/locktier-firewall, <see cref="LinuxPackagePrefix"/>)
    /// and the root-owned daemon image the service stages into /usr/libexec/locktier
    /// (<see cref="LinuxImageDirectory"/>). Matched case-sensitively.
    /// </summary>
    public static bool IsLinuxOwnPath(string path) =>
        LinuxOwnRoots.Any(root => path.StartsWith(root + "/", StringComparison.Ordinal));

    /// <summary>Must equal LockTier.Presentation.LinuxDaemonLayout.PackagePrefix (Core cannot reference Presentation).</summary>
    public const string LinuxPackagePrefix = "/usr/lib/locktier-firewall";

    /// <summary>Must equal LockTier.Presentation.LinuxDaemonLayout.ImageDirectory.</summary>
    public const string LinuxImageDirectory = "/usr/libexec/locktier";

    private static readonly string[] LinuxOwnRoots = [LinuxPackagePrefix, LinuxImageDirectory];

    private static readonly string[] LinuxSystemDaemonRoots =
        ["/usr/libexec/", "/usr/lib/systemd/", "/usr/lib/apt/", "/usr/sbin/"];

    private static readonly HashSet<string> LinuxInteractiveOrLolBinNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "sh", "bash", "dash", "zsh", "ksh", "fish", "ash",
        "curl", "wget", "python", "python2", "python3", "perl", "ruby", "php", "node",
        "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "telnet", "ftp",
    };

    /// <summary>
    /// True for root-owned Linux OS daemon paths under <c>/usr/libexec/</c>, <c>/usr/lib/systemd/</c>,
    /// <c>/usr/lib/apt/</c>, and <c>/usr/sbin/</c>. Never matches interactive shells or LOLBins
    /// (e.g. <c>/usr/bin/curl</c>, <c>/usr/bin/bash</c>, <c>/usr/bin/python3</c>, <c>/usr/bin/nc</c>)
    /// or traversal paths.
    /// </summary>
    public static bool IsLinuxSystemDaemonPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        var trimmed = path.Trim();
        if (!trimmed.StartsWith('/') ||
            trimmed.Contains("/../", StringComparison.Ordinal) ||
            trimmed.EndsWith("/..", StringComparison.Ordinal))
        {
            return false;
        }

        var matchedRoot = false;
        foreach (var root in LinuxSystemDaemonRoots)
        {
            if (trimmed.StartsWith(root, StringComparison.Ordinal) && trimmed.Length > root.Length)
            {
                matchedRoot = true;
                break;
            }
        }

        if (!matchedRoot)
        {
            return false;
        }

        var lastSlash = trimmed.LastIndexOf('/');
        var fileName = lastSlash >= 0 ? trimmed[(lastSlash + 1)..] : trimmed;
        if (string.IsNullOrEmpty(fileName) || LinuxInteractiveOrLolBinNames.Contains(fileName))
        {
            return false;
        }

        return true;
    }

    private static readonly string[] MacSystemRoots =
        ["/System", "/usr/libexec", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];

    private static bool IsUnder(string path, string root)
    {
        if (string.IsNullOrWhiteSpace(root))
        {
            return false;
        }

        var prefix = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                     + Path.DirectorySeparatorChar;
        return path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(
                   path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                   root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                   StringComparison.OrdinalIgnoreCase);
    }

    private static readonly HashSet<string> CriticalSystemProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost",
        "svchost.exe",
        "system",
        "registry",
        "idle",
        "memory compression",
        "ntoskrnl",
        "ntoskrnl.exe",
        "smss",
        "smss.exe",
        "csrss",
        "csrss.exe",
        "wininit",
        "wininit.exe",
        "services",
        "services.exe",
        "lsass",
        "lsass.exe",
        "winlogon",
        "winlogon.exe",
        "spoolsv",
        "spoolsv.exe",
        "systemd",
        "systemd-resolved",
        "systemd-networkd",
        "systemd-timesyncd",
        "chronyd",
        "ntpd",
        "avahi-daemon",
        "networkmanager",
        "dhclient",
        "dhcpcd",
        "sshd",
        "mdnsresponder",
        "launchd",
        "configd",
    };

    private static readonly string[] CanonicalUnixSystemRoots =
        ["/System", "/usr/libexec", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/lib/systemd", "/usr/lib/systemd"];

    private static readonly HashSet<string> KnownLockTierModuleBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "LockTier.Desktop.exe",
        "LockTier.Service.exe",
        "LockTier.Cli.exe",
        "locktier.exe",
        "locktier-neurald.exe",
        "LockTier.McpServer.exe",
        "LockTier.McpGuard.exe",
        "locktier-privacy-shield.exe",
        "locktier-agent-guard.exe",
        "locktier-dns-proxy.exe",
        "locktier-mcp-server.exe",
        "LockTier.Setup.exe",
        "LockTier-Setup.exe",
        "membridged.exe",
        "membridge-mcp.exe",
        "LockTier.Desktop",
        "LockTier.Service",
        "locktier",
        "locktierd",
        "locktier-neurald",
        "locktier-privacy-shield",
        "locktier-agent-guard",
        "locktier-dns-proxy",
        "locktier-mcp-server",
        "locktier-mcp-guard",
        "membridged",
        "membridge-mcp",
    };

    private static bool IsKnownSignedLockTierModule(string normalizedPath)
    {
        if (!OperatingSystem.IsWindows() ||
            string.IsNullOrWhiteSpace(LocalAppData) ||
            !IsUnder(normalizedPath, Path.Combine(LocalAppData, "LockTier", "modules")) ||
            LockTier.Contracts.PathSafety.IsReparsePointInPath(normalizedPath))
        {
            return false;
        }

        var fileName = Path.GetFileName(normalizedPath);
        if (!KnownLockTierModuleBinaries.Contains(fileName))
        {
            return false;
        }

        if (!VerifyWindowsAuthenticode(normalizedPath))
        {
            return false;
        }

        try
        {
#pragma warning disable SYSLIB0057 // Extract signer certificate after WinVerifyTrust verifies the PE signature.
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(normalizedPath));
#pragma warning restore SYSLIB0057
            return HasExactSubjectRdn(certificate.SubjectName, "O", "OpenDKG") ||
                   HasExactSubjectRdn(certificate.SubjectName, "O", "LockTier") ||
                   HasExactSubjectRdn(certificate.SubjectName, "O", "Ironshroud") ||
                   HasExactSubjectRdn(certificate.SubjectName, "CN", "LockTier") ||
                   HasExactSubjectRdn(certificate.SubjectName, "CN", "OpenDKG");
        }
        catch (Exception exception) when (exception is
                     CryptographicException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    private static bool HasExactSubjectRdn(X500DistinguishedName subjectName, string attribute, string expectedValue)
    {
        var decoded = subjectName.Format(multiLine: true);
        var prefix = attribute + "=";
        foreach (var rawLine in decoded.Split('\n'))
        {
            var line = rawLine.Trim().TrimEnd(',');
            if (!line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var value = line[prefix.Length..].Trim().Trim('"');
            if (string.Equals(value, expectedValue, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// True when the process or executable belongs to LockTier itself: current PID, canonical
    /// OS install root (<see cref="IsOwnPath"/>), or an exact known LockTier binary located
    /// directly inside <see cref="AppContext.BaseDirectory"/> (portable/Scoop/Homebrew/dev builds).
    /// NEVER matches by bare filename alone so spoofed Temp/Downloads/user-data binaries stay flagged.
    /// </summary>
    public static bool IsOwnLockTierBinary(string? appPath, int processId = 0)
    {
        if (processId > 0 && processId == Environment.ProcessId)
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(appPath))
        {
            return false;
        }

        var trimmed = appPath.Trim();
        if (!Path.IsPathRooted(trimmed))
        {
            return false;
        }

        string normalized;
        try
        {
            normalized = Path.GetFullPath(trimmed);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        if (IsOwnPath(normalized))
        {
            return true;
        }

        var baseDir = AppContext.BaseDirectory;
        if (!string.IsNullOrWhiteSpace(baseDir))
        {
            var fileName = Path.GetFileName(normalized);
            if (KnownLockTierModuleBinaries.Contains(fileName))
            {
                var parentDir = Path.GetDirectoryName(normalized);
                if (!string.IsNullOrWhiteSpace(parentDir) &&
                    string.Equals(
                        parentDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                        baseDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static bool IsOwnLockTierPath(string? appPath) => IsOwnLockTierBinary(appPath, 0);

    private static bool IsOwnPath(string normalizedPath) =>
        (OperatingSystem.IsMacOS() && IsMacOwnPath(normalizedPath, OwnBundleRoot)) ||
        (OperatingSystem.IsLinux() && IsLinuxOwnPath(normalizedPath)) ||
        (OperatingSystem.IsWindows() &&
         (IsUnder(normalizedPath, Path.Combine(LocalAppData, "Programs", "LockTier")) ||
          IsKnownSignedLockTierModule(normalizedPath) ||
          IsUnder(normalizedPath, Path.Combine(ProgramFiles, "LockTier")) ||
          IsUnder(normalizedPath, Path.Combine(ProgramFilesX86, "LockTier"))));

    private static bool IsCanonicalSystemPath(string appPath)
    {
        string normalized;
        try
        {
            normalized = Path.GetFullPath(appPath.Trim());
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(WindowsRoot) &&
            IsUnder(normalized, WindowsRoot) &&
            !IsWritableWindowsSubpath(normalized))
        {
            return true;
        }

        if (OperatingSystem.IsWindows())
        {
            return false;
        }

        return CanonicalUnixSystemRoots.Any(root =>
            normalized.StartsWith(root + "/", StringComparison.Ordinal));
    }

    /// <summary>
    /// True when the executable is a core OS/networking process or part of LockTier itself, where
    /// adding an outbound block rule would break DNS/DHCP/system connectivity or lock out LockTier.
    /// Deliberately separate from <see cref="IsIgnored"/>: arbitrary Microsoft-signed user apps
    /// (Edge, OneDrive, VS Code, curl.exe, pwsh.exe) and Unix <c>/usr/bin/*</c> tools are NOT
    /// hard-refused here so users and policies can still block them explicitly via <c>rule.apply</c>.
    /// When an executable path is known, critical system process names are ONLY honored under
    /// canonical OS system directories so malware cannot bypass Shield by renaming itself svchost.exe.
    /// </summary>
    public static bool IsCriticalSystemProcess(string? appName, string? appPath)
    {
        if (!string.IsNullOrWhiteSpace(appPath))
        {
            string normalized;
            try
            {
                normalized = Path.GetFullPath(appPath.Trim());
            }
            catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
            {
                return false;
            }

            if (IsOwnPath(normalized))
            {
                return true;
            }

            if (OperatingSystem.IsMacOS() &&
                normalized.StartsWith("/System/", StringComparison.Ordinal))
            {
                return true;
            }

            var fileName = Path.GetFileName(normalized);
            if (CriticalSystemProcessNames.Contains(fileName) && IsCanonicalSystemPath(normalized))
            {
                return true;
            }

            return false;
        }

        if (!string.IsNullOrWhiteSpace(appName) && CriticalSystemProcessNames.Contains(appName.Trim()))
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Message returned when a block for a protected executable is refused. It names the process
    /// but never echoes more of the caller's request than the executable file name.
    /// </summary>
    public static string BlockRefusal(string? appName, string? appPath)
    {
        var name = !string.IsNullOrWhiteSpace(appName)
            ? appName.Trim()
            : Path.GetFileName(appPath?.Trim() ?? string.Empty);
        return $"Block refused for {name}: it is a core system process or part of LockTier; " +
               "blocking it can interrupt DNS, DHCP, Windows Update, essential connectivity or LockTier itself.";
    }
}
