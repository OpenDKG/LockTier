// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using LockTier.Core.RuntimeGuards;

namespace LockTier.Presentation;

public sealed record RansomwareContainmentResult(
    string Action,
    bool ProcessTerminated,
    bool FileQuarantined,
    IReadOnlyList<string> TerminatedProcesses,
    string DetailSuffix);

/// <summary>
/// Active user-mode containment for Layer 06 Anti-Ransomware in Block mode.
/// Uses the documented Windows Restart Manager API (<c>rstrtmgr.dll</c>) to locate any non-system
/// process holding/modifying a ransomware-affected file and terminates its process tree, while
/// enforcing a strict allowlist so Windows system components, IDEs, browsers, cloud-sync agents,
/// and LockTier binaries can never be terminated.
/// </summary>
public static class RansomwareContainment
{
    private const int ErrorMoreData = 234;
    private const double MassRenameKillEntropyThreshold = 7.5;

    private static readonly HashSet<string> AmbiguousRecoveryDocProtectedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".docx", ".xlsx", ".pptx",
    };

    private static readonly HashSet<string> ProtectedProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "idle", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "svchost",
        "dwm", "explorer", "sihost", "taskhostw", "fontdrvhost", "ctfmon", "conhost", "runtimebroker",
        "searchindexer", "searchhost", "msmpeng", "nissrv", "securityhealthservice", "smartscreen",
        "spoolsv", "audiodg", "werfault", "msiexec", "trustedinstaller", "tiworker",
        "locktier.desktop", "locktier.service", "locktier", "locktierd", "locktier-neurald",
        "membridged", "membridge-mcp", "locktier.mcpguard", "locktier.setup",
        "onedrive", "dropbox", "googledrivefs", "icloudservices", "iclouddrive", "megasync", "nextcloud",
        "syncthing", "rsync", "rclone", "robocopy",
        "obsidian", "telegram",
        "photoshop", "afterfx", "premiere", "lightroom", "illustrator", "indesign", "mediaencoder",
        "krita", "gimp", "davinci", "resolve", "fl64", "ableton", "blender", "audacity", "reaper",
        "cubase", "handbrake", "handbrakecli", "ffmpeg", "magick", "darktable", "rawtherapee",
        "captureone", "affinityphoto", "affinitydesigner", "affinitypublisher", "figma",
        "unity", "unrealeditor", "godot",
        "qbittorrent", "transmission", "deluge", "aria2c",
        "7z", "7zg", "winrar", "tar",
        "monerod", "monero-wallet-gui", "bitcoin-qt", "obs64", "sharex",
        "devenv", "code", "cursor", "windsurf", "rider64", "idea64", "pycharm64", "webstorm64",
        "goland64", "clion64", "datagrip64", "phpstorm64", "rubymine64", "fleet", "zed",
        "sublime_text", "notepad++",
        "git", "git-remote-https", "dotnet", "msbuild", "cargo", "rustc", "go", "java", "javaw",
        "node", "npm", "pnpm", "yarn", "bun", "deno", "python", "python3", "uv", "pip",
        "cmake", "ninja", "clang", "gcc", "docker", "dockerd", "wsl",
        "chrome", "msedge", "firefox", "brave", "opera", "vivaldi",
        "winword", "excel", "powerpnt", "outlook", "teams", "antigravity", "openchamber", "opencode",
        "notepad", "onenote", "soffice", "acrobat", "calibre", "notion", "slack", "discord", "zoom",
        "thunderbird", "keepass", "keepassxc", "1password", "bitwarden", "veracrypt", "cryptomator",
        "freefilesync", "totalcmd", "teracopy", "peazip", "bandizip", "vlc",
        "pcloud", "protondrive", "box", "backblaze", "icloud",
    };

    internal static Func<string, IReadOnlyList<(int Pid, string Name, string? ExecutablePath)>>? LockingProcessResolverForTests { get; set; }

    internal static Func<int, bool>? ProcessTerminatorForTests { get; set; }

    public static bool IsProtectedFromTermination(int pid, string? processName, string? executablePath)
    {
        if (pid <= 4 || pid == Environment.ProcessId)
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(executablePath))
        {
            // Do NOT trust attacker-controlled PE FileDescription (RM_PROCESS_INFO.strAppName)
            // alone when the executable path could not be resolved.
            return false;
        }

        var p = executablePath.Trim();

        // Never exempt UNC (\\server\share) or Windows device paths from termination, and never
        // call LocalQuarantineStore.IsProtectedSystemPath (which exempts user-writable
        // %LOCALAPPDATA%\LockTier\* and UNC paths).
        if (IsUncOrDevicePath(p))
        {
            return false;
        }

        if (IsCanonicalLockTierInstallPath(p))
        {
            return true;
        }

        var normalizedName = (processName ?? string.Empty).Trim();
        if (normalizedName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            normalizedName = normalizedName[..^4];
        }

        var lastSep = p.LastIndexOfAny(['\\', '/']);
        var fileName = lastSep >= 0 ? p[(lastSep + 1)..] : p;
        var exeName = Path.GetFileNameWithoutExtension(fileName);
        if ((normalizedName.Length > 0 && ProtectedProcessNames.Contains(normalizedName)) ||
            (!string.IsNullOrEmpty(exeName) && ProtectedProcessNames.Contains(exeName)))
        {
            // Require the resolved executable path to live under a canonical Windows system
            // directory (System32/SysWOW64/Windows) or Program Files, or carry a valid
            // Authenticode signature on disk so a spoofed binary in %TEMP%/Downloads cannot
            // evade containment by copying a protected name or PE FileDescription.
            return IsCanonicalSystemOrTrustedRoot(p) || HasValidAuthenticodeSignature(p);
        }

        return false;
    }

    private static bool IsWritableWindowsSubpath(string normalizedWinPath)
    {
        string[] writableSubpaths =
        [
            @"\Windows\Temp\",
            @"\Windows\Tasks\",
            @"\Windows\Tracing\",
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

    private static bool IsCanonicalSystemOrTrustedRoot(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || IsUncOrDevicePath(executablePath))
        {
            return false;
        }

        var trimmed = executablePath.Trim();
        var isWindowsDrivePath = trimmed.Length >= 3 &&
                                 char.IsAsciiLetter(trimmed[0]) &&
                                 trimmed[1] == ':' &&
                                 trimmed[2] is '\\' or '/';

        if (!OperatingSystem.IsWindows() && isWindowsDrivePath)
        {
            var normalizedWin = NormalizeWindowsDrivePath(trimmed);
            if (normalizedWin is null || IsWritableWindowsSubpath(normalizedWin))
            {
                return false;
            }

            string[] canonicalWinRoots =
            [
                @"C:\Windows\",
                @"C:\Program Files\",
                @"C:\Program Files (x86)\",
            ];
            foreach (var root in canonicalWinRoots)
            {
                if (normalizedWin.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        string full;
        try
        {
            full = Path.GetFullPath(trimmed);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        if (OperatingSystem.IsWindows())
        {
            if (IsWritableWindowsSubpath(full.Replace('/', '\\')))
            {
                return false;
            }

            string[] roots =
            [
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                Environment.GetFolderPath(Environment.SpecialFolder.SystemX86),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            ];

            foreach (var root in roots)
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

        string[] unixRoots =
        [
            "/usr/bin/",
            "/usr/sbin/",
            "/usr/local/bin/",
            "/bin/",
            "/sbin/",
            "/System/",
            "/Applications/",
            "/opt/homebrew/",
        ];
        foreach (var root in unixRoots)
        {
            if (full.StartsWith(root, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static string? NormalizeWindowsDrivePath(string path)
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

    private static bool IsUncOrDevicePath(string path) =>
        RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(path) ||
        path.Trim().StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase);

    private static bool HasValidAuthenticodeSignature(string executablePath)
    {
        if (!OperatingSystem.IsWindows() ||
            string.IsNullOrWhiteSpace(executablePath) ||
            IsUncOrDevicePath(executablePath) ||
            !File.Exists(executablePath))
        {
            return false;
        }

        if (HasValidEmbeddedAuthenticodeSignature(executablePath))
        {
            return true;
        }

        return HasValidCatalogAuthenticodeSignature(executablePath);
    }

    private static bool HasValidEmbeddedAuthenticodeSignature(string executablePath)
    {
        using var stream = RuntimeGuardFileSafety.TryOpenSafeReadStream(executablePath, maxBytes: long.MaxValue, allowEmpty: false);
        if (stream is null)
        {
            return false;
        }

        var handle = stream.SafeFileHandle;
        var handleAddedRef = false;
        var pcwszFilePath = nint.Zero;
        var pFileInfo = nint.Zero;
        try
        {
            handle.DangerousAddRef(ref handleAddedRef);
            pcwszFilePath = Marshal.StringToCoTaskMemUni(executablePath);
            var fileInfo = new WinTrustFileInfo
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                pcwszFilePath = pcwszFilePath,
                hFile = handle.DangerousGetHandle(),
                pgKnownSubject = nint.Zero,
            };
            pFileInfo = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, pFileInfo, false);
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2, // WTD_UI_NONE
                fdwRevocationChecks = 1, // WTD_REVOKE_WHOLECHAIN (cache-only via dwProvFlags)
                dwUnionChoice = 1, // WTD_CHOICE_FILE
                pFile = pFileInfo,
                dwStateAction = 0, // WTD_STATEACTION_IGNORE
                dwProvFlags = 0x00001000, // WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
            return WinVerifyTrust(nint.Zero, ref action, ref data) == 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (pcwszFilePath != nint.Zero)
            {
                Marshal.FreeCoTaskMem(pcwszFilePath);
            }

            if (pFileInfo != nint.Zero)
            {
                Marshal.FreeCoTaskMem(pFileInfo);
            }

            if (handleAddedRef)
            {
                handle.DangerousRelease();
            }
        }
    }

    private static bool HasValidCatalogAuthenticodeSignature(string executablePath)
    {
        nint hCatAdmin = nint.Zero;
        nint hCatInfo = nint.Zero;
        nint pCatInfo = nint.Zero;
        nint pCatalogPath = nint.Zero;
        nint pMemberTag = nint.Zero;
        nint pMemberFilePath = nint.Zero;
        nint pHash = nint.Zero;
        try
        {
            if (!CryptCATAdminAcquireContext2(out hCatAdmin, nint.Zero, "SHA256", nint.Zero, 0) || hCatAdmin == nint.Zero)
            {
                return false;
            }

            using var stream = RuntimeGuardFileSafety.TryOpenSafeReadStream(executablePath, maxBytes: long.MaxValue, allowEmpty: false);
            if (stream is null)
            {
                return false;
            }

            var handle = stream.SafeFileHandle;
            var handleAddedRef = false;
            try
            {
                handle.DangerousAddRef(ref handleAddedRef);
                var rawHandle = handle.DangerousGetHandle();

                uint hashSize = 0;
                _ = CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, rawHandle, ref hashSize, null, 0);
                if (hashSize == 0 || hashSize > 128)
                {
                    return false;
                }

                var hashBytes = new byte[hashSize];
                if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, rawHandle, ref hashSize, hashBytes, 0))
                {
                    return false;
                }

                hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBytes, hashSize, 0, nint.Zero);
                if (hCatInfo == nint.Zero)
                {
                    return false;
                }

                var catalogInfo = new CatalogInfo { cbStruct = (uint)Marshal.SizeOf<CatalogInfo>() };
                if (!CryptCATCatalogInfoFromContext(hCatInfo, ref catalogInfo, 0) ||
                    string.IsNullOrWhiteSpace(catalogInfo.wszCatalogFile))
                {
                    return false;
                }

                var memberTag = Convert.ToHexString(hashBytes);
                pCatalogPath = Marshal.StringToCoTaskMemUni(catalogInfo.wszCatalogFile);
                pMemberTag = Marshal.StringToCoTaskMemUni(memberTag);
                pMemberFilePath = Marshal.StringToCoTaskMemUni(executablePath);
                pHash = Marshal.AllocCoTaskMem(hashBytes.Length);
                Marshal.Copy(hashBytes, 0, pHash, hashBytes.Length);

                var wtCatInfo = new WinTrustCatalogInfo
                {
                    cbStruct = (uint)Marshal.SizeOf<WinTrustCatalogInfo>(),
                    dwCatalogVersion = 0,
                    pcwszCatalogFilePath = pCatalogPath,
                    pcwszMemberTag = pMemberTag,
                    pcwszMemberFilePath = pMemberFilePath,
                    hMemberFile = rawHandle,
                    pbCalculatedFileHash = pHash,
                    cbCalculatedFileHash = hashSize,
                    pcCatalogContext = nint.Zero,
                    hCatAdmin = hCatAdmin,
                };

                pCatInfo = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustCatalogInfo>());
                Marshal.StructureToPtr(wtCatInfo, pCatInfo, false);

                var data = new WinTrustData
                {
                    cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                    dwUIChoice = 2, // WTD_UI_NONE
                    fdwRevocationChecks = 1, // WTD_REVOKE_WHOLECHAIN (cache-only via dwProvFlags)
                    dwUnionChoice = 2, // WTD_CHOICE_CATALOG
                    pFile = pCatInfo,
                    dwStateAction = 0, // WTD_STATEACTION_IGNORE
                    dwProvFlags = 0x00001000, // WTD_CACHE_ONLY_URL_RETRIEVAL
                };

                var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
                return WinVerifyTrust(nint.Zero, ref action, ref data) == 0;
            }
            finally
            {
                if (handleAddedRef)
                {
                    handle.DangerousRelease();
                }
            }
        }
        catch
        {
            return false;
        }
        finally
        {
            if (pCatalogPath != nint.Zero) Marshal.FreeCoTaskMem(pCatalogPath);
            if (pMemberTag != nint.Zero) Marshal.FreeCoTaskMem(pMemberTag);
            if (pMemberFilePath != nint.Zero) Marshal.FreeCoTaskMem(pMemberFilePath);
            if (pHash != nint.Zero) Marshal.FreeCoTaskMem(pHash);
            if (pCatInfo != nint.Zero) Marshal.FreeCoTaskMem(pCatInfo);
            if (hCatInfo != nint.Zero && hCatAdmin != nint.Zero) CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
            if (hCatAdmin != nint.Zero) CryptCATAdminReleaseContext(hCatAdmin, 0);
        }
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(
        out nint phCatAdmin,
        nint pgSubsystem,
        string? pwszHashAlgorithm,
        nint pStrongHashPolicy,
        uint dwFlags);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        nint hCatAdmin,
        nint hFile,
        ref uint pcbHash,
        byte[]? pbHash,
        uint dwFlags);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern nint CryptCATAdminEnumCatalogFromHash(
        nint hCatAdmin,
        byte[] pbHash,
        uint cbHash,
        uint dwFlags,
        nint phPrevCatInfo);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(
        nint hCatInfo,
        ref CatalogInfo psCatInfo,
        uint dwFlags);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(nint hCatAdmin, nint hCatInfo, uint dwFlags);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(nint hCatAdmin, uint dwFlags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustCatalogInfo
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public nint pcwszCatalogFilePath;
        public nint pcwszMemberTag;
        public nint pcwszMemberFilePath;
        public nint hMemberFile;
        public nint pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public nint pcCatalogContext;
        public nint hCatAdmin;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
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

    private static bool IsCanonicalLockTierInstallPath(string executablePath)
    {
        string full;
        try
        {
            full = Path.GetFullPath(executablePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        // Never unconditionally exempt user-writable %LOCALAPPDATA%\Programs\LockTier\
        // (an unprivileged encryptor dropped there must not bypass ransomware termination).
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            var userProgramsLockTier = Path.Combine(localAppData, "Programs", "LockTier")
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (full.StartsWith(userProgramsLockTier, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        if (LockTier.Core.Protection.ProtectedProcesses.IsOwnLockTierBinary(full))
        {
            return true;
        }

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        string[] roots =
        [
            string.IsNullOrWhiteSpace(programFiles) ? string.Empty : Path.Combine(programFiles, "LockTier"),
            string.IsNullOrWhiteSpace(programFilesX86) ? string.Empty : Path.Combine(programFilesX86, "LockTier"),
        ];

        foreach (var root in roots)
        {
            if (string.IsNullOrWhiteSpace(root)) continue;
            var prefix = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (full.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static RansomwareContainmentResult TryContain(
        RansomwareAlert alert,
        bool isBlockMode,
        LocalQuarantineStore? quarantineStore = null)
    {
        ArgumentNullException.ThrowIfNull(alert);
        if (!isBlockMode)
        {
            return new RansomwareContainmentResult(
                Action: "DETECTED",
                ProcessTerminated: false,
                FileQuarantined: false,
                TerminatedProcesses: [],
                DetailSuffix: " (Audit mode — alert only; switch to Block mode for automatic encryptor termination.)");
        }

        // Never auto-terminate processes solely on heuristic mass-delete or uncorroborated
        // in-place entropy bursts (keep active termination for unmistakable ransomware extensions,
        // ransom notes, and mass-rename encryption bursts).
        if (string.Equals(alert.Indicator, "ioc:behavior:ransomware-mass-delete-burst", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(alert.Indicator, "ioc:behavior:ransomware-inplace-encrypt-burst", StringComparison.OrdinalIgnoreCase))
        {
            return new RansomwareContainmentResult(
                Action: "DETECTED",
                ProcessTerminated: false,
                FileQuarantined: false,
                TerminatedProcesses: [],
                DetailSuffix: " — Alert only (automatic process termination is reserved for corroborated ransomware extensions, ransom notes, or mass-rename encryption bursts).");
        }

        // For mass-rename bursts on an existing file, verify high entropy (>= 7.5) and that the
        // file is NOT a naturally compressed format with a valid magic header before killing the
        // locking process so benign batch renamers and archive/media tools are never terminated.
        if (string.Equals(alert.Indicator, "ioc:behavior:ransomware-mass-rename-burst", StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(alert.FilePath) &&
            File.Exists(alert.FilePath) &&
            AntiRansomwareWatcher.TrySampleFileEntropyForContainment(
                alert.FilePath,
                out var sampleEntropy,
                out var isNaturallyCompressedWithValidHeader) &&
            (isNaturallyCompressedWithValidHeader || sampleEntropy < MassRenameKillEntropyThreshold))
        {
            return new RansomwareContainmentResult(
                Action: "DETECTED",
                ProcessTerminated: false,
                FileQuarantined: false,
                TerminatedProcesses: [],
                DetailSuffix: isNaturallyCompressedWithValidHeader
                    ? " — Alert only (mass-rename burst file is a naturally compressed format with a valid header; skipping automatic process termination)."
                    : $" — Alert only (mass-rename burst file entropy {sampleEntropy:F2} < {MassRenameKillEntropyThreshold:F1}; skipping automatic process termination).");
        }

        // Skip automatic process termination and quarantine for ambiguous Office/PDF recovery
        // document names (e.g. how_to_recover.pdf, restore_files.docx) BEFORE querying locking processes.
        if (alert.Indicator.StartsWith("ioc:behavior:ransomware-note:", StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(alert.FilePath) &&
            IsProtectedOfficeOrPdfAmbiguousNote(alert.FilePath))
        {
            return new RansomwareContainmentResult(
                Action: "DETECTED",
                ProcessTerminated: false,
                FileQuarantined: false,
                TerminatedProcesses: [],
                DetailSuffix: " — Alert only (ambiguous Office/PDF recovery document name; skipping automatic process termination and quarantine).");
        }

        var terminated = new List<string>();
        var lockingProcesses = FindLockingProcesses(alert.FilePath);
        foreach (var (pid, name, exePath, startTimeFileTime) in lockingProcesses)
        {
            if (IsProtectedFromTermination(pid, name, exePath))
            {
                continue;
            }

            if (TerminateProcessTree(pid, startTimeFileTime))
            {
                var label = string.IsNullOrWhiteSpace(exePath)
                    ? $"{name} (PID {pid})"
                    : $"{name} (PID {pid}, {exePath})";
                terminated.Add(label);
            }
        }

        var fileQuarantined = false;
        if (quarantineStore is not null &&
            alert.Indicator.StartsWith("ioc:behavior:ransomware-note:", StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(alert.FilePath) &&
            File.Exists(alert.FilePath) &&
            !IsProtectedOfficeOrPdfAmbiguousNote(alert.FilePath) &&
            !LocalQuarantineStore.IsProtectedSystemPath(alert.FilePath) &&
            !IsFileHashAllowed(quarantineStore, alert.FilePath))
        {
            var q = quarantineStore.QuarantineFile(alert.FilePath, $"Layer 06 Anti-Ransomware ({alert.Reason})");
            fileQuarantined = q.Success;
        }

        if (terminated.Count > 0 || fileQuarantined)
        {
            var parts = new List<string>();
            if (terminated.Count > 0)
            {
                parts.Add($"Terminated active encryptor process: {string.Join("; ", terminated)}");
            }

            if (fileQuarantined)
            {
                parts.Add("Quarantined ransom note in Safe Quarantine Vault");
            }

            return new RansomwareContainmentResult(
                Action: "BLOCKED",
                ProcessTerminated: terminated.Count > 0,
                FileQuarantined: fileQuarantined,
                TerminatedProcesses: terminated,
                DetailSuffix: " — " + string.Join(". ", parts) + ".");
        }

        return new RansomwareContainmentResult(
            Action: "DETECTED",
            ProcessTerminated: false,
            FileQuarantined: false,
            TerminatedProcesses: [],
            DetailSuffix: " — No active non-system file-locking process remained when checked. Enable Windows Defender Controlled Folder Access (Device Shield → OS Hardening) for zero-file kernel blocking.");
    }

    private static bool IsProtectedOfficeOrPdfAmbiguousNote(string filePath)
    {
        var ext = Path.GetExtension(filePath);
        return !string.IsNullOrEmpty(ext) &&
               AmbiguousRecoveryDocProtectedExtensions.Contains(ext) &&
               !AntiRansomwareWatcher.IsUnmistakableRansomNoteFileName(filePath);
    }

    private static bool TerminateProcessTree(int pid, long expectedStartTimeFileTime = 0)
    {
        if (ProcessTerminatorForTests is not null)
        {
            return ProcessTerminatorForTests(pid);
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            if (proc.HasExited)
            {
                return false;
            }

            if (expectedStartTimeFileTime > 0)
            {
                var actualStartTimeFileTime = proc.StartTime.ToFileTimeUtc();
                if (Math.Abs(actualStartTimeFileTime - expectedStartTimeFileTime) > TimeSpan.TicksPerSecond)
                {
                    return false;
                }
            }

            proc.Kill(entireProcessTree: true);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static IReadOnlyList<(int Pid, string Name, string? ExecutablePath, long StartTimeFileTime)> FindLockingProcesses(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return [];
        }

        if (LockingProcessResolverForTests is not null)
        {
            return LockingProcessResolverForTests(filePath)
                .Select(p => (p.Pid, p.Name, p.ExecutablePath, 0L))
                .ToList();
        }

        if (!OperatingSystem.IsWindows() || !File.Exists(filePath))
        {
            return [];
        }

        var results = new List<(int Pid, string Name, string? ExecutablePath, long StartTimeFileTime)>();
        var sessionKey = Guid.NewGuid().ToString("N");
        if (RmStartSession(out var sessionHandle, 0, sessionKey) != 0)
        {
            return results;
        }

        try
        {
            string[] resources = [filePath];
            if (RmRegisterResources(sessionHandle, (uint)resources.Length, resources, 0, null, 0, null) != 0)
            {
                return results;
            }

            uint needed = 0;
            uint count = 0;
            uint rebootReasons = 0;
            var res = RmGetList(sessionHandle, out needed, ref count, null, ref rebootReasons);
            if (res == ErrorMoreData && needed > 0)
            {
                var infos = new RM_PROCESS_INFO[needed];
                count = needed;
                res = RmGetList(sessionHandle, out needed, ref count, infos, ref rebootReasons);
                if (res == 0)
                {
                    for (var i = 0; i < count; i++)
                    {
                        var pid = infos[i].Process.dwProcessId;
                        var ft = infos[i].Process.ProcessStartTime;
                        var startTimeFileTime = ((long)(uint)ft.dwHighDateTime << 32) | (uint)ft.dwLowDateTime;
                        // Prefer QueryFullProcessImageName (PROCESS_QUERY_LIMITED_INFORMATION) over
                        // proc.MainModule (PROCESS_VM_READ) so protected/elevated processes are resolved
                        // cleanly, and NEVER kill a process when path resolution fails with AccessDenied
                        // (prevents terminating PPL / anti-cheat / EDR processes).
                        var (exePath, accessDenied) = TryQueryFullProcessImageName(pid);
                        if (accessDenied || string.IsNullOrWhiteSpace(exePath))
                        {
                            continue;
                        }

                        string name = !string.IsNullOrWhiteSpace(exePath)
                            ? Path.GetFileNameWithoutExtension(exePath)
                            : string.Empty;
                        if (string.IsNullOrWhiteSpace(name))
                        {
                            try
                            {
                                using var p = Process.GetProcessById(pid);
                                name = p.ProcessName;
                            }
                            catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == ErrorAccessDenied)
                            {
                                continue;
                            }
                            catch
                            {
                            }
                        }

                        if (string.IsNullOrWhiteSpace(name))
                        {
                            name = infos[i].strAppName ?? string.Empty;
                        }

                        results.Add((pid, name, exePath, startTimeFileTime));
                    }
                }
            }
        }
        catch
        {
        }
        finally
        {
            _ = RmEndSession(sessionHandle);
        }

        return results;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string strServiceShortName;
        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, string strSessionKey);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(
        uint pSessionHandle,
        uint nFiles,
        string[] rgsFilenames,
        uint nApplications,
        [In] RM_UNIQUE_PROCESS[]? rgApplications,
        uint nServices,
        string[]? rgsServiceNames);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmGetList(
        uint dwSessionHandle,
        out uint pnProcInfoNeeded,
        ref uint pnProcInfo,
        [In, Out] RM_PROCESS_INFO[]? rgAffectedApps,
        ref uint lpdwRebootReasons);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(uint pSessionHandle);

    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const int ErrorAccessDenied = 5;

    private static bool IsFileHashAllowed(LocalQuarantineStore store, string filePath)
    {
        try
        {
            using var stream = RuntimeGuardFileSafety.TryOpenSafeReadStream(filePath, maxBytes: long.MaxValue, allowEmpty: true);
            if (stream is null)
            {
                return false;
            }

            var sha = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(stream));
            return store.IsAllowedHash(sha);
        }
        catch
        {
            return false;
        }
    }

    private static (string? ExePath, bool AccessDenied) TryQueryFullProcessImageName(int pid)
    {
        var handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
        {
            var err = Marshal.GetLastWin32Error();
            return (null, err == ErrorAccessDenied);
        }

        try
        {
            var buffer = new char[32768];
            var size = (uint)buffer.Length;
            if (QueryFullProcessImageNameW(handle, 0, buffer, ref size) && size > 0)
            {
                return (new string(buffer, 0, (int)size), false);
            }

            var err = Marshal.GetLastWin32Error();
            return (null, err == ErrorAccessDenied);
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, [Out] char[] lpExeName, ref uint lpdwSize);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);
}
