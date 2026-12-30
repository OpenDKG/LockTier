// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace LockTier.Presentation.Sandbox;

/// <summary>
/// Windows OS-native sandbox backend combining a Win32 Job Object (<c>KILL_ON_JOB_CLOSE</c>,
/// bounded active process limit, bounded memory cap) with a Restricted Low-Integrity
/// (<c>S-1-16-4096</c>) process token. Fails closed with exit code 2 if token isolation cannot be
/// established unless <c>--allow-job-only</c> is explicitly requested.
/// </summary>
public sealed class WindowsJobSandboxBackend
{
    public const string TierRestrictedLowIntegrityJob = "RestrictedLowIntegrity+JobObject";
    public const string TierJobObjectOnly = "JobObjectOnly";
    public const string TierUnavailable = "Unavailable";

    private const uint MaxActiveProcesses = 64;
    private const ulong DefaultJobMemoryLimitBytes = 2UL * 1024 * 1024 * 1024; // 2 GiB

    private const int JobObjectExtendedLimitInformationClass = 9;
    private const uint JobObjectLimitJobMemory = 0x00000200;
    private const uint JobObjectLimitActiveProcess = 0x00000008;
    private const uint JobObjectLimitKillOnJobClose = 0x00002000;

    private const uint TokenAssignPrimary = 0x0001;
    private const uint TokenDuplicate = 0x0002;
    private const uint TokenQuery = 0x0008;
    private const uint TokenAdjustDefault = 0x0080;
    private const uint TokenAdjustSessionId = 0x0100;

    private const uint DisableMaxPrivilege = 0x0001;
    private const uint SeGroupIntegrity = 0x00000020;
    private const int TokenIntegrityLevelClass = 25;
    private const string LowIntegritySidString = "S-1-16-4096";

    private const uint CreateSuspended = 0x00000004;
    private const uint CreateUnicodeEnvironment = 0x00000400;
    private const uint WaitObject0 = 0x00000000;
    private const uint WaitTimeout = 0x00000102;
    private const uint StillActive = 259;

    /// <summary>
    /// Builds a Win32 <c>CommandLineToArgvW</c>-compatible command line without shell escaping.
    /// </summary>
    public static string BuildWindowsCommandLine(string executable, IReadOnlyList<string> arguments)
    {
        ArgumentNullException.ThrowIfNull(executable);
        ArgumentNullException.ThrowIfNull(arguments);

        var sb = new StringBuilder();
        AppendQuotedWindowsArg(sb, executable);
        foreach (var arg in arguments)
        {
            sb.Append(' ');
            AppendQuotedWindowsArg(sb, arg ?? string.Empty);
        }

        return sb.ToString();
    }

    /// <summary>
    /// Builds a double-NUL-terminated Unicode environment block sorted case-insensitively.
    /// </summary>
    public static string BuildWindowsEnvironmentBlock(IDictionary<string, string> environment)
    {
        ArgumentNullException.ThrowIfNull(environment);

        var sb = new StringBuilder();
        foreach (var kvp in environment.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            sb.Append(kvp.Key);
            sb.Append('=');
            sb.Append(kvp.Value);
            sb.Append('\0');
        }

        if (sb.Length == 0)
        {
            sb.Append('\0');
        }

        sb.Append('\0');
        return sb.ToString();
    }

    /// <summary>Probes Windows Job Object and Restricted Low-Integrity token capabilities.</summary>
    public SandboxCapabilityReport ProbeCapabilities(Func<bool>? restrictedTokenProbeOverride = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new SandboxCapabilityReport(
                Platform: "windows",
                SandboxAvailable: false,
                PrimaryPrimitive: "none",
                IsolationTier: TierUnavailable,
                SupportsNetworkNone: false,
                SupportsNetworkGateway: false,
                Details: ["Windows Job Object / Restricted Token backend is only available on Windows."],
                Remediation: "Run on Windows 10/11.");
        }

        var jobOk = TryProbeJobObject(out var jobError);
        var restrictedOk = restrictedTokenProbeOverride is not null
            ? restrictedTokenProbeOverride()
            : TryProbeRestrictedLowIntegrityToken(out var tokenError);

        var details = new List<string>
        {
            jobOk
                ? $"Win32 Job Object: available (KILL_ON_JOB_CLOSE, max {MaxActiveProcesses} processes, 2 GiB memory cap)"
                : $"Win32 Job Object: unavailable ({jobError})",
            restrictedOk
                ? "Restricted Low-Integrity Token (S-1-16-4096): available"
                : "Restricted Low-Integrity Token (S-1-16-4096): unavailable (pass --allow-job-only to opt into degraded JobObjectOnly mode)",
            "Firewall rules: never modified globally by locktier run",
        };

        if (jobOk && restrictedOk)
        {
            return new SandboxCapabilityReport(
                Platform: "windows",
                SandboxAvailable: true,
                PrimaryPrimitive: "WindowsJobObject+RestrictedLowIntegrityToken",
                IsolationTier: TierRestrictedLowIntegrityJob,
                SupportsNetworkNone: false,
                SupportsNetworkGateway: true,
                Details: details,
                Remediation: null);
        }

        return new SandboxCapabilityReport(
            Platform: "windows",
            SandboxAvailable: false,
            PrimaryPrimitive: jobOk ? "WindowsJobObject" : "none",
            IsolationTier: TierUnavailable,
            SupportsNetworkNone: false,
            SupportsNetworkGateway: false,
            Details: details,
            Remediation: jobOk
                ? "Full Windows token isolation is unavailable in this environment. Pass --allow-job-only to explicitly opt into degraded JobObjectOnly process-tree & resource limits."
                : "Unable to create a Win32 Job Object in this environment.");
    }

    /// <summary>
    /// Executes <paramref name="policy"/> on Windows inside a Win32 Job Object with a Restricted
    /// Low-Integrity token (or degraded JobObjectOnly ONLY when <see cref="SandboxPolicy.AllowWindowsJobOnly"/> is true).
    /// </summary>
    public async Task<SandboxExecutionResult> ExecuteAsync(
        SandboxPolicy policy,
        IDictionary<string, string> sanitizedEnv,
        bool forceRestrictedTokenFailure = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(sanitizedEnv);

        var sw = Stopwatch.StartNew();
        var netLabel = policy.NetworkMode == SandboxNetworkMode.Gateway ? "gateway" : "none";

        if (!OperatingSystem.IsWindows())
        {
            return FailClosed(
                policy,
                netLabel,
                sw,
                "Windows Job/Token sandbox backend can only execute on Windows.",
                "Run on Windows 10/11.");
        }

        var jobHandle = CreateConfiguredJobObject(out var jobError);
        if (jobHandle == IntPtr.Zero)
        {
            return FailClosed(
                policy,
                netLabel,
                sw,
                $"Refusing to execute unsandboxed: failed to create Win32 Job Object ({jobError}).",
                "Ensure the current Windows session permits creating Job Objects.");
        }

        IntPtr restrictedToken = IntPtr.Zero;
        ProcessInformation processInfo = default;

        try
        {
            var commandLine = BuildWindowsCommandLine(policy.Command, policy.Arguments);
            var envBlock = BuildWindowsEnvironmentBlock(sanitizedEnv);
            string isolationTier;

            var tokenCreated = !forceRestrictedTokenFailure &&
                               TryCreateRestrictedLowIntegrityToken(out restrictedToken, out var tokenError);
            var launched = false;
            string? launchError = null;

            if (tokenCreated)
            {
                launched = TrySpawnSuspendedWithToken(
                    restrictedToken,
                    commandLine,
                    policy.WorkspaceDirectory,
                    envBlock,
                    out processInfo,
                    out launchError);
                isolationTier = TierRestrictedLowIntegrityJob;
            }
            else
            {
                isolationTier = TierUnavailable;
                launchError = "Restricted Low-Integrity token creation failed.";
            }

            if (!launched)
            {
                if (!policy.AllowWindowsJobOnly)
                {
                    return FailClosed(
                        policy,
                        netLabel,
                        sw,
                        $"Refusing to execute unsandboxed: Windows Restricted Low-Integrity isolation could not be established ({launchError}).",
                        "Pass --allow-job-only to explicitly opt into degraded Windows JobObjectOnly isolation (process-tree termination, process cap, and memory cap without token restriction).");
                }

                if (!TrySpawnSuspendedStandard(
                        commandLine,
                        policy.WorkspaceDirectory,
                        envBlock,
                        out processInfo,
                        out var fallbackError))
                {
                    return FailClosed(
                        policy,
                        netLabel,
                        sw,
                        $"Failed to spawn process under Windows JobObjectOnly mode: {fallbackError}",
                        "Verify the command executable exists and is accessible from the workspace.");
                }

                isolationTier = TierJobObjectOnly;
            }

            if (!AssignProcessToJobObject(jobHandle, processInfo.hProcess))
            {
                var assignErr = Marshal.GetLastWin32Error();
                _ = TerminateProcess(processInfo.hProcess, 1);
                return FailClosed(
                    policy,
                    netLabel,
                    sw,
                    $"Refusing to execute unsandboxed: AssignProcessToJobObject failed (Win32 error {assignErr}).",
                    "Ensure nested Job Objects are permitted on this Windows version.");
            }

            if (ResumeThread(processInfo.hThread) == unchecked((uint)-1))
            {
                var resumeErr = Marshal.GetLastWin32Error();
                _ = TerminateJobObject(jobHandle, 1);
                return FailClosed(
                    policy,
                    netLabel,
                    sw,
                    $"Failed to resume sandboxed process thread (Win32 error {resumeErr}).",
                    "Retry or inspect OS process creation restrictions.");
            }

            var timedOut = await WaitForProcessExitAsync(
                processInfo.hProcess,
                jobHandle,
                policy.Timeout,
                ct).ConfigureAwait(false);

            uint rawExitCode = 1;
            if (timedOut)
            {
                rawExitCode = (uint)SandboxPolicyValidator.TimeoutExitCode;
            }
            else if (!GetExitCodeProcess(processInfo.hProcess, out rawExitCode) || rawExitCode == StillActive)
            {
                rawExitCode = 1;
            }

            return new SandboxExecutionResult(
                ExitCode: unchecked((int)rawExitCode),
                Sandboxed: true,
                FailedClosed: false,
                TimedOut: timedOut,
                Platform: "windows",
                IsolationTier: isolationTier,
                WorkspaceDirectory: policy.WorkspaceDirectory,
                NetworkMode: netLabel,
                ErrorMessage: timedOut ? $"Sandboxed command exceeded timeout of {policy.Timeout?.TotalSeconds:0}s." : null,
                Remediation: null,
                ChildProcessId: unchecked((int)processInfo.dwProcessId),
                DurationMs: sw.ElapsedMilliseconds);
        }
        finally
        {
            if (processInfo.hThread != IntPtr.Zero)
            {
                _ = CloseHandle(processInfo.hThread);
            }

            if (processInfo.hProcess != IntPtr.Zero)
            {
                _ = CloseHandle(processInfo.hProcess);
            }

            if (restrictedToken != IntPtr.Zero)
            {
                _ = CloseHandle(restrictedToken);
            }

            if (jobHandle != IntPtr.Zero)
            {
                _ = CloseHandle(jobHandle);
            }
        }
    }

    private static async Task<bool> WaitForProcessExitAsync(
        IntPtr hProcess,
        IntPtr hJob,
        TimeSpan? timeout,
        CancellationToken ct)
    {
        var deadline = timeout.HasValue && timeout.Value > TimeSpan.Zero
            ? Stopwatch.StartNew()
            : null;

        while (true)
        {
            var waitResult = WaitForSingleObject(hProcess, 50);
            if (waitResult == WaitObject0)
            {
                return false;
            }

            if (ct.IsCancellationRequested)
            {
                _ = TerminateJobObject(hJob, 1);
                ct.ThrowIfCancellationRequested();
            }

            if (deadline is not null && timeout.HasValue && deadline.Elapsed >= timeout.Value)
            {
                _ = TerminateJobObject(hJob, (uint)SandboxPolicyValidator.TimeoutExitCode);
                _ = WaitForSingleObject(hProcess, 1000);
                return true;
            }

            if (waitResult != WaitTimeout)
            {
                return false;
            }

            await Task.Delay(25, CancellationToken.None).ConfigureAwait(false);
        }
    }

    private static bool TryProbeJobObject(out string? error)
    {
        var hJob = CreateConfiguredJobObject(out error);
        if (hJob == IntPtr.Zero)
        {
            return false;
        }

        _ = CloseHandle(hJob);
        return true;
    }

    private static bool TryProbeRestrictedLowIntegrityToken(out string? error)
    {
        if (!TryCreateRestrictedLowIntegrityToken(out var token, out error))
        {
            return false;
        }

        _ = CloseHandle(token);
        return true;
    }

    private static IntPtr CreateConfiguredJobObject(out string? error)
    {
        error = null;
        var hJob = CreateJobObjectW(IntPtr.Zero, null);
        if (hJob == IntPtr.Zero)
        {
            error = $"CreateJobObjectW failed (Win32 error {Marshal.GetLastWin32Error()})";
            return IntPtr.Zero;
        }

        var info = new JobObjectExtendedLimitInformation
        {
            BasicLimitInformation = new JobObjectBasicLimitInformation
            {
                LimitFlags = JobObjectLimitKillOnJobClose | JobObjectLimitActiveProcess | JobObjectLimitJobMemory,
                ActiveProcessLimit = MaxActiveProcesses,
            },
            JobMemoryLimit = new UIntPtr(DefaultJobMemoryLimitBytes),
        };

        var length = Marshal.SizeOf<JobObjectExtendedLimitInformation>();
        var ptr = Marshal.AllocHGlobal(length);
        try
        {
            Marshal.StructureToPtr(info, ptr, fDeleteOld: false);
            if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformationClass, ptr, (uint)length))
            {
                error = $"SetInformationJobObject failed (Win32 error {Marshal.GetLastWin32Error()})";
                _ = CloseHandle(hJob);
                return IntPtr.Zero;
            }

            return hJob;
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }
    }

    private static bool TryCreateRestrictedLowIntegrityToken(out IntPtr restrictedToken, out string? error)
    {
        restrictedToken = IntPtr.Zero;
        error = null;

        IntPtr currentToken = IntPtr.Zero;
        IntPtr lowSid = IntPtr.Zero;
        IntPtr labelPtr = IntPtr.Zero;

        try
        {
            var desiredAccess = TokenDuplicate | TokenAssignPrimary | TokenQuery | TokenAdjustDefault | TokenAdjustSessionId;
            if (!OpenProcessToken(GetCurrentProcess(), desiredAccess, out currentToken))
            {
                error = $"OpenProcessToken failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            if (!CreateRestrictedToken(
                    currentToken,
                    DisableMaxPrivilege,
                    0,
                    IntPtr.Zero,
                    0,
                    IntPtr.Zero,
                    0,
                    IntPtr.Zero,
                    out restrictedToken))
            {
                error = $"CreateRestrictedToken failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            if (!ConvertStringSidToSidW(LowIntegritySidString, out lowSid))
            {
                error = $"ConvertStringSidToSidW failed (Win32 error {Marshal.GetLastWin32Error()})";
                _ = CloseHandle(restrictedToken);
                restrictedToken = IntPtr.Zero;
                return false;
            }

            var label = new TokenMandatoryLabel
            {
                Label = new SidAndAttributes
                {
                    Sid = lowSid,
                    Attributes = SeGroupIntegrity,
                },
            };

            var labelSize = Marshal.SizeOf<TokenMandatoryLabel>();
            labelPtr = Marshal.AllocHGlobal(labelSize);
            Marshal.StructureToPtr(label, labelPtr, fDeleteOld: false);

            var sidLen = GetLengthSid(lowSid);
            if (!SetTokenInformation(restrictedToken, TokenIntegrityLevelClass, labelPtr, (uint)(labelSize + sidLen)))
            {
                error = $"SetTokenInformation(TokenIntegrityLevel) failed (Win32 error {Marshal.GetLastWin32Error()})";
                _ = CloseHandle(restrictedToken);
                restrictedToken = IntPtr.Zero;
                return false;
            }

            return true;
        }
        finally
        {
            if (labelPtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(labelPtr);
            }

            if (lowSid != IntPtr.Zero)
            {
                _ = LocalFree(lowSid);
            }

            if (currentToken != IntPtr.Zero)
            {
                _ = CloseHandle(currentToken);
            }
        }
    }

    private static bool TrySpawnSuspendedWithToken(
        IntPtr token,
        string commandLine,
        string workingDirectory,
        string envBlock,
        out ProcessInformation processInfo,
        out string? error)
    {
        error = null;
        processInfo = default;

        var startup = new StartupInfoW
        {
            cb = (uint)Marshal.SizeOf<StartupInfoW>(),
        };

        var cmdBuffer = (commandLine + '\0').ToCharArray();
        var envPtr = Marshal.StringToHGlobalUni(envBlock);
        try
        {
            if (!CreateProcessAsUserW(
                    token,
                    null,
                    cmdBuffer,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    bInheritHandles: true,
                    CreateSuspended | CreateUnicodeEnvironment,
                    envPtr,
                    workingDirectory,
                    ref startup,
                    out processInfo))
            {
                error = $"CreateProcessAsUserW failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(envPtr);
        }
    }

    private static bool TrySpawnSuspendedStandard(
        string commandLine,
        string workingDirectory,
        string envBlock,
        out ProcessInformation processInfo,
        out string? error)
    {
        error = null;
        processInfo = default;

        var startup = new StartupInfoW
        {
            cb = (uint)Marshal.SizeOf<StartupInfoW>(),
        };

        var cmdBuffer = (commandLine + '\0').ToCharArray();
        var envPtr = Marshal.StringToHGlobalUni(envBlock);
        try
        {
            if (!CreateProcessW(
                    null,
                    cmdBuffer,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    bInheritHandles: true,
                    CreateSuspended | CreateUnicodeEnvironment,
                    envPtr,
                    workingDirectory,
                    ref startup,
                    out processInfo))
            {
                error = $"CreateProcessW failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(envPtr);
        }
    }

    private static SandboxExecutionResult FailClosed(
        SandboxPolicy policy,
        string netLabel,
        Stopwatch sw,
        string error,
        string remediation) =>
        new(
            ExitCode: SandboxPolicyValidator.FailClosedExitCode,
            Sandboxed: false,
            FailedClosed: true,
            TimedOut: false,
            Platform: "windows",
            IsolationTier: TierUnavailable,
            WorkspaceDirectory: policy.WorkspaceDirectory,
            NetworkMode: netLabel,
            ErrorMessage: error,
            Remediation: remediation,
            ChildProcessId: null,
            DurationMs: sw.ElapsedMilliseconds);

    private static void AppendQuotedWindowsArg(StringBuilder sb, string arg)
    {
        if (arg.Length > 0 && !arg.Any(c => char.IsWhiteSpace(c) || c == '"'))
        {
            sb.Append(arg);
            return;
        }

        sb.Append('"');
        var backslashes = 0;
        foreach (var ch in arg)
        {
            if (ch == '\\')
            {
                backslashes++;
            }
            else if (ch == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }

                sb.Append(ch);
            }
        }

        if (backslashes > 0)
        {
            sb.Append('\\', backslashes * 2);
        }

        sb.Append('"');
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectBasicLimitInformation
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectExtendedLimitInformation
    {
        public JobObjectBasicLimitInformation BasicLimitInformation;
        public IoCounters IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenMandatoryLabel
    {
        public SidAndAttributes Label;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfoW
    {
        public uint cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public uint dwX;
        public uint dwY;
        public uint dwXSize;
        public uint dwYSize;
        public uint dwXCountChars;
        public uint dwYCountChars;
        public uint dwFillAttribute;
        public uint dwFlags;
        public ushort wShowWindow;
        public ushort cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(
        IntPtr hJob,
        int jobObjectInfoClass,
        IntPtr lpJobObjectInfo,
        uint cbJobObjectInfoLength);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr hThread);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessW(
        string? lpApplicationName,
        [In, Out] char[] lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string lpCurrentDirectory,
        ref StartupInfoW lpStartupInfo,
        out ProcessInformation lpProcessInformation);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateRestrictedToken(
        IntPtr existingTokenHandle,
        uint flags,
        uint disableSidCount,
        IntPtr sidsToDisable,
        uint deletePrivilegeCount,
        IntPtr privilegesToDelete,
        uint restrictedSidCount,
        IntPtr sidsToRestrict,
        out IntPtr newTokenHandle);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSidToSidW(string stringSid, out IntPtr sid);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll")]
    private static extern uint GetLengthSid(IntPtr pSid);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetTokenInformation(
        IntPtr tokenHandle,
        int tokenInformationClass,
        IntPtr tokenInformation,
        uint tokenInformationLength);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessAsUserW(
        IntPtr hToken,
        string? lpApplicationName,
        [In, Out] char[] lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string lpCurrentDirectory,
        ref StartupInfoW lpStartupInfo,
        out ProcessInformation lpProcessInformation);
}
