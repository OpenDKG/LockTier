// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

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

    private static readonly HashSet<string> ProtectedProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "idle", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "svchost",
        "dwm", "explorer", "sihost", "taskhostw", "fontdrvhost", "ctfmon", "conhost", "runtimebroker",
        "searchindexer", "searchhost", "msmpeng", "nissrv", "securityhealthservice", "smartscreen",
        "spoolsv", "audiodg", "werfault", "msiexec", "trustedinstaller", "tiworker",
        "locktier.desktop", "locktier.service", "locktier", "locktierd", "locktier-neurald",
        "membridged", "membridge-mcp", "locktier.mcpguard", "locktier.setup",
        "onedrive", "dropbox", "googledrivefs", "icloudservices", "iclouddrive", "megasync", "nextcloud",
        "obsidian", "telegram",
        "photoshop", "afterfx", "premiere", "lightroom", "krita", "gimp", "davinci", "resolve", "fl64", "ableton",
        "qbittorrent", "transmission", "deluge", "aria2c",
        "monerod", "monero-wallet-gui", "bitcoin-qt", "obs64", "sharex",
        "devenv", "code", "cursor", "windsurf", "rider64", "idea64", "pycharm64", "webstorm64",
        "git", "git-remote-https", "dotnet", "msbuild", "cargo", "rustc",
        "chrome", "msedge", "firefox", "brave", "opera", "vivaldi",
        "winword", "excel", "powerpnt", "outlook", "teams", "antigravity", "openchamber", "opencode",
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
        if (LocalQuarantineStore.IsProtectedSystemPath(p) || IsCanonicalLockTierInstallPath(p))
        {
            return true;
        }

        var normalizedName = (processName ?? string.Empty).Trim();
        if (normalizedName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            normalizedName = normalizedName[..^4];
        }

        var exeName = Path.GetFileNameWithoutExtension(p);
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

    private static bool IsCanonicalSystemOrTrustedRoot(string executablePath)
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

    private static bool HasValidAuthenticodeSignature(string executablePath)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
        {
            return false;
        }

        var fileInfo = new WinTrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            pcwszFilePath = Marshal.StringToCoTaskMemUni(executablePath),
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
                fdwRevocationChecks = 0, // WTD_REVOKE_NONE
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
            if (fileInfo.pcwszFilePath != nint.Zero)
            {
                Marshal.FreeCoTaskMem(fileInfo.pcwszFilePath);
            }

            Marshal.FreeCoTaskMem(pFileInfo);
        }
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

        var roots = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "LockTier"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "LockTier"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "LockTier"),
        };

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

        var terminated = new List<string>();
        var lockingProcesses = FindLockingProcesses(alert.FilePath);
        foreach (var (pid, name, exePath) in lockingProcesses)
        {
            if (IsProtectedFromTermination(pid, name, exePath))
            {
                continue;
            }

            if (TerminateProcessTree(pid))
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

    private static bool TerminateProcessTree(int pid)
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

            proc.Kill(entireProcessTree: true);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static IReadOnlyList<(int Pid, string Name, string? ExecutablePath)> FindLockingProcesses(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return [];
        }

        if (LockingProcessResolverForTests is not null)
        {
            return LockingProcessResolverForTests(filePath);
        }

        if (!OperatingSystem.IsWindows() || !File.Exists(filePath))
        {
            return [];
        }

        var results = new List<(int Pid, string Name, string? ExecutablePath)>();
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
                        // Prefer QueryFullProcessImageName (PROCESS_QUERY_LIMITED_INFORMATION) over
                        // proc.MainModule (PROCESS_VM_READ) so protected/elevated processes are resolved
                        // cleanly, and NEVER kill a process when path resolution fails with AccessDenied
                        // (prevents terminating PPL / anti-cheat / EDR processes).
                        var (exePath, accessDenied) = TryQueryFullProcessImageName(pid);
                        if (accessDenied)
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

                        results.Add((pid, name, exePath));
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
            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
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
