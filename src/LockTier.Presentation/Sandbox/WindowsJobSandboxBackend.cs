// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace LockTier.Presentation.Sandbox;

/// <summary>
/// Windows OS-native sandbox backend combining a Win32 AppContainer (0 capabilities for
/// <c>--net none</c>, granting temporary workspace-only ACLs) with a Win32 Job Object
/// (<c>KILL_ON_JOB_CLOSE</c>, bounded active process limit, bounded memory cap). Fails closed
/// with exit code 2 on <c>--net gateway</c> or if AppContainer isolation cannot be established,
/// unless <c>--allow-job-only</c> is explicitly requested.
/// </summary>
public sealed class WindowsJobSandboxBackend
{
    public const string TierAppContainerJob = "AppContainer+JobObject";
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
    private const uint ExtendedStartupInfoPresent = 0x00080000;
    private const uint StartfUseStdHandles = 0x00000100;
    private const uint HandleFlagInherit = 0x00000001;
    private const uint WaitObject0 = 0x00000000;
    private const uint WaitTimeout = 0x00000102;
    private const uint StillActive = 259;

    // ProcThreadAttributeValue(ProcThreadAttributeHandleList = 2, FALSE, TRUE, FALSE)
    private static readonly IntPtr ProcThreadAttributeHandleList = new(0x00020002);

    // ProcThreadAttributeValue(ProcThreadAttributeSecurityCapabilities = 9, FALSE, TRUE, FALSE)
    private static readonly IntPtr ProcThreadAttributeSecurityCapabilities = new(0x00020009);
    private const int HResultAlreadyExists = unchecked((int)0x800700B7);
    private const int ErrorInsufficientBuffer = 122;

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

    /// <summary>Probes Windows AppContainer and Job Object capabilities.</summary>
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
                Details: ["Windows AppContainer / Job Object backend is only available on Windows."],
                Remediation: "Run on Windows 10/11.");
        }

        var jobOk = TryProbeJobObject(out var jobError);
        string? appContainerError = null;
        var appContainerOk = restrictedTokenProbeOverride is not null
            ? restrictedTokenProbeOverride()
            : TryProbeAppContainer(out appContainerError);

        var details = new List<string>
        {
            jobOk
                ? $"Win32 Job Object: available (KILL_ON_JOB_CLOSE, max {MaxActiveProcesses} processes, 2 GiB memory cap)"
                : $"Win32 Job Object: unavailable ({jobError})",
            appContainerOk
                ? "Win32 AppContainer (0 capabilities): available (kernel-enforced zero network egress & workspace-only filesystem ACL)"
                : $"Win32 AppContainer (0 capabilities): unavailable ({appContainerError ?? "probe failed"}; pass --allow-job-only to opt into degraded JobObjectOnly mode)",
            "Network --net gateway: not OS-enforced on Windows (AppContainer loopback exemption requires admin/CheckNetIsolation; fails closed unless --allow-job-only is passed)",
            "Firewall rules: never modified globally by locktier run",
        };

        if (jobOk && appContainerOk)
        {
            return new SandboxCapabilityReport(
                Platform: "windows",
                SandboxAvailable: true,
                PrimaryPrimitive: "WindowsAppContainer+JobObject",
                IsolationTier: TierAppContainerJob,
                SupportsNetworkNone: true,
                SupportsNetworkGateway: false,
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
                ? "Windows AppContainer isolation is unavailable in this environment. Pass --allow-job-only to explicitly opt into degraded JobObjectOnly process-tree & resource limits."
                : "Unable to create a Win32 Job Object in this environment.");
    }

    /// <summary>
    /// Executes <paramref name="policy"/> on Windows inside a Win32 AppContainer + Job Object
    /// (for <c>--net none</c>), or degraded JobObjectOnly ONLY when
    /// <see cref="SandboxPolicy.AllowWindowsJobOnly"/> is true.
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
                "Windows AppContainer/Job sandbox backend can only execute on Windows.",
                "Run on Windows 10/11.");
        }

        if (policy.NetworkMode == SandboxNetworkMode.Gateway && !policy.AllowWindowsJobOnly)
        {
            return FailClosed(
                policy,
                netLabel,
                sw,
                "Refusing to execute unsandboxed: --net gateway is not OS-enforced on Windows (AppContainer loopback exemption requires admin/CheckNetIsolation).",
                "Use --net none for AppContainer zero-network isolation, or pass --allow-job-only to explicitly opt into degraded Windows JobObjectOnly mode without network enforcement.");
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

        string? appContainerProfileName = null;
        IntPtr appContainerSid = IntPtr.Zero;
        FileSystemAccessRule? grantedWorkspaceRule = null;
        ProcessInformation processInfo = default;
        IntPtr stdoutRead = IntPtr.Zero;
        IntPtr stdoutWrite = IntPtr.Zero;
        IntPtr stderrRead = IntPtr.Zero;
        IntPtr stderrWrite = IntPtr.Zero;
        StreamReader? stdoutReader = null;
        StreamReader? stderrReader = null;

        try
        {
            if (policy.CaptureOutput &&
                !TryCreateInheritableOutputPipes(
                    out stdoutRead,
                    out stdoutWrite,
                    out stderrRead,
                    out stderrWrite,
                    out var pipeError))
            {
                return FailClosed(
                    policy,
                    netLabel,
                    sw,
                    $"Refusing to execute unsandboxed: failed to create output capture pipes ({pipeError}).",
                    "Retry or run without --json output capture.");
            }

            var commandLine = BuildWindowsCommandLine(policy.Command, policy.Arguments);
            var envBlock = BuildWindowsEnvironmentBlock(sanitizedEnv);
            string isolationTier;

            var launched = false;
            string? appContainerError = null;

            if (policy.NetworkMode == SandboxNetworkMode.None)
            {
                if (forceRestrictedTokenFailure)
                {
                    appContainerError = "AppContainer/token isolation forced to fail by caller.";
                }
                else
                {
                    var profileName = $"LockTier.Sandbox.{Guid.NewGuid():N}"[..29];
                    if (TryCreateAppContainerProfile(profileName, out appContainerSid, out appContainerError))
                    {
                        appContainerProfileName = profileName;
                        if (TryGrantAppContainerWorkspaceAccess(
                                policy.WorkspaceDirectory,
                                appContainerSid,
                                out grantedWorkspaceRule,
                                out appContainerError))
                        {
                            launched = TrySpawnSuspendedAppContainer(
                                appContainerSid,
                                commandLine,
                                policy.WorkspaceDirectory,
                                envBlock,
                                stdoutWrite,
                                stderrWrite,
                                out processInfo,
                                out appContainerError);
                        }
                    }
                }

                isolationTier = launched ? TierAppContainerJob : TierUnavailable;
            }
            else
            {
                // Gateway mode with AllowWindowsJobOnly == true explicitly opts into degraded JobObjectOnly.
                isolationTier = TierUnavailable;
                appContainerError = "--net gateway is not OS-enforced on Windows.";
            }

            if (!launched)
            {
                if (!policy.AllowWindowsJobOnly)
                {
                    return FailClosed(
                        policy,
                        netLabel,
                        sw,
                        $"Refusing to execute unsandboxed: Windows AppContainer isolation could not be established ({appContainerError ?? "unknown error"}).",
                        "Pass --allow-job-only to explicitly opt into degraded Windows JobObjectOnly isolation (process-tree termination, process cap, and memory cap without AppContainer network/filesystem isolation).");
                }

                if (!TrySpawnSuspendedStandard(
                        commandLine,
                        policy.WorkspaceDirectory,
                        envBlock,
                        stdoutWrite,
                        stderrWrite,
                        out processInfo,
                        out var fallbackError))
                {
                    return FailClosed(
                        policy,
                        netLabel,
                        sw,
                        $"Failed to spawn process under Windows JobObjectOnly mode: {fallbackError} (AppContainer error: {appContainerError ?? "n/a"}).",
                        "Verify the command executable exists and is accessible from the workspace.");
                }

                isolationTier = TierJobObjectOnly;
            }

            // Close parent copies of pipe write ends immediately after CreateProcessW so EOF is
            // observed cleanly as soon as the sandboxed child exits.
            if (stdoutWrite != IntPtr.Zero)
            {
                _ = CloseHandle(stdoutWrite);
                stdoutWrite = IntPtr.Zero;
            }

            if (stderrWrite != IntPtr.Zero)
            {
                _ = CloseHandle(stderrWrite);
                stderrWrite = IntPtr.Zero;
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

            Task<string>? stdoutTask = null;
            Task<string>? stderrTask = null;
            if (policy.CaptureOutput && stdoutRead != IntPtr.Zero && stderrRead != IntPtr.Zero)
            {
                var stdoutSafeHandle = new SafeFileHandle(stdoutRead, ownsHandle: true);
                stdoutRead = IntPtr.Zero;
                var stderrSafeHandle = new SafeFileHandle(stderrRead, ownsHandle: true);
                stderrRead = IntPtr.Zero;

                stdoutReader = new StreamReader(
                    new FileStream(stdoutSafeHandle, FileAccess.Read, bufferSize: 4096, isAsync: false),
                    Encoding.UTF8,
                    detectEncodingFromByteOrderMarks: false,
                    bufferSize: 4096,
                    leaveOpen: false);
                stderrReader = new StreamReader(
                    new FileStream(stderrSafeHandle, FileAccess.Read, bufferSize: 4096, isAsync: false),
                    Encoding.UTF8,
                    detectEncodingFromByteOrderMarks: false,
                    bufferSize: 4096,
                    leaveOpen: false);

                var capturedStdoutReader = stdoutReader;
                var capturedStderrReader = stderrReader;
                stdoutTask = Task.Run(() => SandboxPolicyValidator.ReadBoundedStreamAsync(capturedStdoutReader, ct: CancellationToken.None));
                stderrTask = Task.Run(() => SandboxPolicyValidator.ReadBoundedStreamAsync(capturedStderrReader, ct: CancellationToken.None));
            }

            var timedOut = await WaitForProcessExitAsync(
                processInfo.hProcess,
                jobHandle,
                policy.Timeout,
                ct).ConfigureAwait(false);

            string? capturedStdout = null;
            string? capturedStderr = null;
            if (stdoutTask is not null && stderrTask is not null)
            {
                try
                {
                    capturedStdout = await stdoutTask.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                }

                try
                {
                    capturedStderr = await stderrTask.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                }
            }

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
                DurationMs: sw.ElapsedMilliseconds,
                StandardOutput: capturedStdout,
                StandardError: capturedStderr);
        }
        finally
        {
            stdoutReader?.Dispose();
            stderrReader?.Dispose();

            if (stdoutWrite != IntPtr.Zero)
            {
                _ = CloseHandle(stdoutWrite);
            }

            if (stderrWrite != IntPtr.Zero)
            {
                _ = CloseHandle(stderrWrite);
            }

            if (stdoutRead != IntPtr.Zero)
            {
                _ = CloseHandle(stdoutRead);
            }

            if (stderrRead != IntPtr.Zero)
            {
                _ = CloseHandle(stderrRead);
            }

            if (processInfo.hThread != IntPtr.Zero)
            {
                _ = CloseHandle(processInfo.hThread);
            }

            if (processInfo.hProcess != IntPtr.Zero)
            {
                _ = CloseHandle(processInfo.hProcess);
            }

            if (jobHandle != IntPtr.Zero)
            {
                // Ensure every sandboxed descendant process has terminated BEFORE revoking
                // the workspace ACL or deleting the ephemeral AppContainer profile.
                _ = TerminateJobObject(jobHandle, 1);
                WaitForJobProcessesToExit(jobHandle, timeoutMs: 1500);
                _ = CloseHandle(jobHandle);
            }

            if (grantedWorkspaceRule is not null)
            {
                TryRevokeAppContainerWorkspaceAccess(policy.WorkspaceDirectory, grantedWorkspaceRule);
            }

            if (appContainerSid != IntPtr.Zero)
            {
                _ = FreeSid(appContainerSid);
            }

            if (appContainerProfileName is not null)
            {
                _ = DeleteAppContainerProfile(appContainerProfileName);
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
                _ = WaitForSingleObject(hProcess, 1000);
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

    private static bool TryProbeAppContainer(out string? error)
    {
        var probeProfileName = $"LockTier.Probe.{Guid.NewGuid():N}"[..27];
        if (!TryCreateAppContainerProfile(probeProfileName, out var sid, out error))
        {
            return false;
        }

        if (sid != IntPtr.Zero)
        {
            _ = FreeSid(sid);
        }

        _ = DeleteAppContainerProfile(probeProfileName);
        return true;
    }

    internal static bool TryProbeRestrictedLowIntegrityToken(out string? error)
    {
        if (!TryCreateRestrictedLowIntegrityToken(out var token, out error))
        {
            return false;
        }

        _ = CloseHandle(token);
        return true;
    }

    private static bool TryCreateAppContainerProfile(string profileName, out IntPtr appContainerSid, out string? error)
    {
        appContainerSid = IntPtr.Zero;
        error = null;

        var hr = CreateAppContainerProfile(
            profileName,
            "LockTier Sandbox",
            "LockTier OS-native AppContainer sandbox profile",
            IntPtr.Zero,
            0,
            out appContainerSid);

        if (hr == 0 && appContainerSid != IntPtr.Zero)
        {
            return true;
        }

        if (hr == HResultAlreadyExists)
        {
            var deriveHr = DeriveAppContainerSidFromAppContainerName(profileName, out appContainerSid);
            if (deriveHr == 0 && appContainerSid != IntPtr.Zero)
            {
                return true;
            }

            error = $"DeriveAppContainerSidFromAppContainerName failed (HRESULT 0x{deriveHr:X8})";
            return false;
        }

        error = $"CreateAppContainerProfile failed (HRESULT 0x{hr:X8})";
        return false;
    }

    [SupportedOSPlatform("windows")]
    private static bool TryGrantAppContainerWorkspaceAccess(
        string workspaceDirectory,
        IntPtr appContainerSid,
        out FileSystemAccessRule? grantedRule,
        out string? error)
    {
        grantedRule = null;
        error = null;

        IntPtr stringSidPtr = IntPtr.Zero;
        try
        {
            if (!ConvertSidToStringSidW(appContainerSid, out stringSidPtr) || stringSidPtr == IntPtr.Zero)
            {
                error = $"ConvertSidToStringSidW failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            var sidString = Marshal.PtrToStringUni(stringSidPtr);
            if (string.IsNullOrWhiteSpace(sidString))
            {
                error = "ConvertSidToStringSidW returned an empty SID string.";
                return false;
            }

            var securityIdentifier = new SecurityIdentifier(sidString);
            var rule = new FileSystemAccessRule(
                securityIdentifier,
                FileSystemRights.Modify | FileSystemRights.Synchronize,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow);

            if (LockTier.Contracts.PathSafety.IsReparsePointInPath(workspaceDirectory))
            {
                error = $"Refusing to grant AppContainer ACL on symlink or junction '{workspaceDirectory}'.";
                return false;
            }

            // Pin the directory open with READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES and
            // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT (NO FileShare.Delete)
            // and mutate the DACL directly on the pinned handle via GetSecurityInfo/SetSecurityInfo
            // (eliminates path-based ACL TOCTOU completely).
            using var pinnedDir = OpenPinnedNonReparseDirectory(workspaceDirectory, out var pinError);
            if (pinnedDir is null)
            {
                error = pinError ?? $"Refusing to grant AppContainer ACL on unverified workspace '{workspaceDirectory}'.";
                return false;
            }

            ModifyPinnedDirectoryDacl(pinnedDir, security => security.AddAccessRule(rule));

            grantedRule = rule;
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PrivilegeNotHeldException or IdentityNotMappedException or PlatformNotSupportedException)
        {
            error = $"Failed to grant AppContainer ACL on workspace '{workspaceDirectory}': {ex.Message}";
            return false;
        }
        finally
        {
            if (stringSidPtr != IntPtr.Zero)
            {
                _ = LocalFree(stringSidPtr);
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static void TryRevokeAppContainerWorkspaceAccess(
        string workspaceDirectory,
        FileSystemAccessRule grantedRule)
    {
        try
        {
            if (!Directory.Exists(workspaceDirectory) || LockTier.Contracts.PathSafety.IsReparsePointInPath(workspaceDirectory))
            {
                return;
            }

            using var pinnedDir = OpenPinnedNonReparseDirectory(workspaceDirectory, out _);
            if (pinnedDir is null)
            {
                return;
            }

            ModifyPinnedDirectoryDacl(pinnedDir, security => security.RemoveAccessRuleSpecific(grantedRule));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PrivilegeNotHeldException or PlatformNotSupportedException)
        {
            // Log warning so a failed ACL revoke is visible instead of silently leaving an ACE behind.
            try
            {
                Console.Error.WriteLine($"[LockTier Sandbox] Warning: could not revoke temporary AppContainer ACL on '{workspaceDirectory}': {ex.Message}");
            }
            catch
            {
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ModifyPinnedDirectoryDacl(
        Microsoft.Win32.SafeHandles.SafeFileHandle pinnedDir,
        Action<DirectorySecurity> mutate)
    {
        const uint seFileObject = 1;
        const uint daclSecurityInformation = 0x00000004;

        var getRc = GetSecurityInfo(
            pinnedDir,
            seFileObject,
            daclSecurityInformation,
            out _,
            out _,
            out _,
            out _,
            out var pSecurityDescriptor);
        if (getRc != 0 || pSecurityDescriptor == IntPtr.Zero)
        {
            throw new IOException($"GetSecurityInfo failed on pinned workspace handle (Win32 error {getRc}).");
        }

        byte[] sdBytes;
        try
        {
            var sdLen = GetSecurityDescriptorLength(pSecurityDescriptor);
            if (sdLen == 0)
            {
                throw new IOException("GetSecurityDescriptorLength returned 0 for pinned workspace handle.");
            }

            sdBytes = new byte[sdLen];
            Marshal.Copy(pSecurityDescriptor, sdBytes, 0, (int)sdLen);
        }
        finally
        {
            _ = LocalFree(pSecurityDescriptor);
        }

        var dirSecurity = new DirectorySecurity();
        dirSecurity.SetSecurityDescriptorBinaryForm(sdBytes, AccessControlSections.Access);
        mutate(dirSecurity);

        var updatedSdBytes = dirSecurity.GetSecurityDescriptorBinaryForm();
        var rawSd = new RawSecurityDescriptor(updatedSdBytes, 0);
        var dacl = rawSd.DiscretionaryAcl;
        if (dacl is null)
        {
            throw new IOException("Updated workspace security descriptor has no DACL.");
        }

        var daclBytes = new byte[dacl.BinaryLength];
        dacl.GetBinaryForm(daclBytes, 0);
        var daclPtr = Marshal.AllocHGlobal(daclBytes.Length);
        try
        {
            Marshal.Copy(daclBytes, 0, daclPtr, daclBytes.Length);
            var setRc = SetSecurityInfo(
                pinnedDir,
                seFileObject,
                daclSecurityInformation,
                IntPtr.Zero,
                IntPtr.Zero,
                daclPtr,
                IntPtr.Zero);
            if (setRc != 0)
            {
                throw new IOException($"SetSecurityInfo failed on pinned workspace handle (Win32 error {setRc}).");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(daclPtr);
        }
    }

    [SupportedOSPlatform("windows")]
    private static Microsoft.Win32.SafeHandles.SafeFileHandle? OpenPinnedNonReparseDirectory(
        string directoryPath,
        out string? error)
    {
        error = null;
        const uint fileReadAttributes = 0x0080;
        const uint readControl = 0x00020000;
        const uint writeDac = 0x00040000;
        const uint fileShareReadWrite = 0x00000001 | 0x00000002; // Intentionally omit FILE_SHARE_DELETE
        const uint openExisting = 3;
        const uint fileFlagBackupSemantics = 0x02000000;
        const uint fileFlagOpenReparsePoint = 0x00200000;
        const uint fileAttributeReparsePoint = 0x00000400;
        const uint fileAttributeDirectory = 0x00000010;

        var handle = CreateFileW(
            directoryPath,
            fileReadAttributes | readControl | writeDac,
            fileShareReadWrite,
            IntPtr.Zero,
            openExisting,
            fileFlagBackupSemantics | fileFlagOpenReparsePoint,
            IntPtr.Zero);
        if (handle.IsInvalid)
        {
            handle.Dispose();
            error = $"Could not pin workspace directory '{directoryPath}' (Win32 error {Marshal.GetLastWin32Error()}).";
            return null;
        }

        if (!GetFileInformationByHandle(handle, out var info))
        {
            handle.Dispose();
            error = $"GetFileInformationByHandle failed for workspace '{directoryPath}' (Win32 error {Marshal.GetLastWin32Error()}).";
            return null;
        }

        if ((info.dwFileAttributes & fileAttributeReparsePoint) != 0 ||
            (info.dwFileAttributes & fileAttributeDirectory) == 0)
        {
            handle.Dispose();
            error = $"Workspace '{directoryPath}' is a reparse point/junction or not a directory.";
            return null;
        }

        return handle;
    }

    private static void WaitForJobProcessesToExit(IntPtr jobHandle, int timeoutMs)
    {
        var deadline = Environment.TickCount64 + timeoutMs;
        var infoSize = Marshal.SizeOf<JobObjectBasicAccountingInformation>();
        var buf = Marshal.AllocHGlobal(infoSize);
        try
        {
            while (Environment.TickCount64 < deadline)
            {
                if (!QueryInformationJobObject(jobHandle, 1, buf, (uint)infoSize, out _))
                {
                    break;
                }

                var acct = Marshal.PtrToStructure<JobObjectBasicAccountingInformation>(buf);
                if (acct.ActiveProcesses == 0)
                {
                    break;
                }

                Thread.Sleep(25);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static string? TryExtractExplicitApplicationName(string commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return null;
        }

        var trimmed = commandLine.TrimStart();
        string firstToken;
        if (trimmed.StartsWith('"'))
        {
            var endQuote = trimmed.IndexOf('"', 1);
            if (endQuote <= 1) return null;
            firstToken = trimmed[1..endQuote];
        }
        else
        {
            var space = trimmed.IndexOfAny([' ', '\t']);
            firstToken = space > 0 ? trimmed[..space] : trimmed;
        }

        return Path.IsPathFullyQualified(firstToken) && File.Exists(firstToken) ? firstToken : null;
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

    internal static bool TryCreateRestrictedLowIntegrityToken(out IntPtr restrictedToken, out string? error)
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

            var sidLen = checked((int)GetLengthSid(lowSid));
            var labelSize = Marshal.SizeOf<TokenMandatoryLabel>();
            var totalSize = labelSize + sidLen;
            labelPtr = Marshal.AllocHGlobal(totalSize);

            // Copy the Low Integrity SID inline immediately after TokenMandatoryLabel so
            // SetTokenInformation reads a single contiguous buffer of (labelSize + sidLen) bytes.
            var inlineSidPtr = IntPtr.Add(labelPtr, labelSize);
            var sidBytes = new byte[sidLen];
            Marshal.Copy(lowSid, sidBytes, 0, sidLen);
            Marshal.Copy(sidBytes, 0, inlineSidPtr, sidLen);

            var label = new TokenMandatoryLabel
            {
                Label = new SidAndAttributes
                {
                    Sid = inlineSidPtr,
                    Attributes = SeGroupIntegrity,
                },
            };

            Marshal.StructureToPtr(label, labelPtr, fDeleteOld: false);

            if (!SetTokenInformation(restrictedToken, TokenIntegrityLevelClass, labelPtr, (uint)totalSize))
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

    private static bool TryCreateInheritableOutputPipes(
        out IntPtr stdoutRead,
        out IntPtr stdoutWrite,
        out IntPtr stderrRead,
        out IntPtr stderrWrite,
        out string? error)
    {
        stdoutRead = IntPtr.Zero;
        stdoutWrite = IntPtr.Zero;
        stderrRead = IntPtr.Zero;
        stderrWrite = IntPtr.Zero;
        error = null;

        var sa = new SecurityAttributes
        {
            nLength = (uint)Marshal.SizeOf<SecurityAttributes>(),
            lpSecurityDescriptor = IntPtr.Zero,
            bInheritHandle = false,
        };

        if (!CreatePipe(out stdoutRead, out stdoutWrite, ref sa, 0))
        {
            error = $"CreatePipe(stdout) failed (Win32 error {Marshal.GetLastWin32Error()})";
            return false;
        }

        if (!SetHandleInformation(stdoutWrite, HandleFlagInherit, HandleFlagInherit))
        {
            error = $"SetHandleInformation(stdoutWrite) failed (Win32 error {Marshal.GetLastWin32Error()})";
            _ = CloseHandle(stdoutRead);
            _ = CloseHandle(stdoutWrite);
            stdoutRead = IntPtr.Zero;
            stdoutWrite = IntPtr.Zero;
            return false;
        }

        if (!CreatePipe(out stderrRead, out stderrWrite, ref sa, 0))
        {
            error = $"CreatePipe(stderr) failed (Win32 error {Marshal.GetLastWin32Error()})";
            _ = CloseHandle(stdoutRead);
            _ = CloseHandle(stdoutWrite);
            stdoutRead = IntPtr.Zero;
            stdoutWrite = IntPtr.Zero;
            return false;
        }

        if (!SetHandleInformation(stderrWrite, HandleFlagInherit, HandleFlagInherit))
        {
            error = $"SetHandleInformation(stderrWrite) failed (Win32 error {Marshal.GetLastWin32Error()})";
            _ = CloseHandle(stdoutRead);
            _ = CloseHandle(stdoutWrite);
            _ = CloseHandle(stderrRead);
            _ = CloseHandle(stderrWrite);
            stdoutRead = IntPtr.Zero;
            stdoutWrite = IntPtr.Zero;
            stderrRead = IntPtr.Zero;
            stderrWrite = IntPtr.Zero;
            return false;
        }

        return true;
    }

    private static bool TrySpawnSuspendedAppContainer(
        IntPtr appContainerSid,
        string commandLine,
        string workingDirectory,
        string envBlock,
        IntPtr stdoutWriteHandle,
        IntPtr stderrWriteHandle,
        out ProcessInformation processInfo,
        out string? error)
    {
        error = null;
        processInfo = default;

        var captureOutput = stdoutWriteHandle != IntPtr.Zero && stderrWriteHandle != IntPtr.Zero;
        var attributeCount = captureOutput ? 2 : 1;

        IntPtr attrListSize = IntPtr.Zero;
        _ = InitializeProcThreadAttributeList(IntPtr.Zero, attributeCount, 0, ref attrListSize);
        var initProbeErr = Marshal.GetLastWin32Error();
        if (attrListSize == IntPtr.Zero)
        {
            error = $"InitializeProcThreadAttributeList(size) failed (Win32 error {initProbeErr})";
            return false;
        }

        if (initProbeErr != 0 && initProbeErr != ErrorInsufficientBuffer)
        {
            error = $"InitializeProcThreadAttributeList(size) failed (Win32 error {initProbeErr})";
            return false;
        }

        IntPtr attrListPtr = IntPtr.Zero;
        IntPtr secCapsPtr = IntPtr.Zero;
        IntPtr handleListPtr = IntPtr.Zero;
        IntPtr envPtr = IntPtr.Zero;
        var attrListInitialized = false;

        try
        {
            attrListPtr = Marshal.AllocHGlobal(attrListSize);
            if (!InitializeProcThreadAttributeList(attrListPtr, attributeCount, 0, ref attrListSize))
            {
                error = $"InitializeProcThreadAttributeList failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            attrListInitialized = true;

            var secCapsSize = Marshal.SizeOf<SecurityCapabilities>();
            secCapsPtr = Marshal.AllocHGlobal(secCapsSize);
            var secCaps = new SecurityCapabilities
            {
                AppContainerSid = appContainerSid,
                Capabilities = IntPtr.Zero,
                CapabilityCount = 0,
                Reserved = 0,
            };
            Marshal.StructureToPtr(secCaps, secCapsPtr, fDeleteOld: false);

            if (!UpdateProcThreadAttribute(
                    attrListPtr,
                    0,
                    ProcThreadAttributeSecurityCapabilities,
                    secCapsPtr,
                    new IntPtr(secCapsSize),
                    IntPtr.Zero,
                    IntPtr.Zero))
            {
                error = $"UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            if (captureOutput)
            {
                var handleListSize = IntPtr.Size * 2;
                handleListPtr = Marshal.AllocHGlobal(handleListSize);
                Marshal.WriteIntPtr(handleListPtr, 0, stdoutWriteHandle);
                Marshal.WriteIntPtr(handleListPtr, IntPtr.Size, stderrWriteHandle);

                if (!UpdateProcThreadAttribute(
                        attrListPtr,
                        0,
                        ProcThreadAttributeHandleList,
                        handleListPtr,
                        new IntPtr(handleListSize),
                        IntPtr.Zero,
                        IntPtr.Zero))
                {
                    error = $"UpdateProcThreadAttribute(HANDLE_LIST) failed (Win32 error {Marshal.GetLastWin32Error()})";
                    return false;
                }
            }

            var startupEx = new StartupInfoExW
            {
                StartupInfo = new StartupInfoW
                {
                    cb = (uint)Marshal.SizeOf<StartupInfoExW>(),
                    dwFlags = captureOutput ? StartfUseStdHandles : 0,
                    hStdInput = IntPtr.Zero,
                    hStdOutput = captureOutput ? stdoutWriteHandle : IntPtr.Zero,
                    hStdError = captureOutput ? stderrWriteHandle : IntPtr.Zero,
                },
                lpAttributeList = attrListPtr,
            };

            var cmdBuffer = (commandLine + '\0').ToCharArray();
            var explicitApp = TryExtractExplicitApplicationName(commandLine);
            envPtr = Marshal.StringToHGlobalUni(envBlock);

            if (!CreateProcessW(
                    explicitApp,
                    cmdBuffer,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    bInheritHandles: captureOutput,
                    CreateSuspended | CreateUnicodeEnvironment | ExtendedStartupInfoPresent,
                    envPtr,
                    workingDirectory,
                    ref startupEx,
                    out processInfo))
            {
                error = $"CreateProcessW(AppContainer) failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            return true;
        }
        finally
        {
            if (envPtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(envPtr);
            }

            if (attrListInitialized)
            {
                DeleteProcThreadAttributeList(attrListPtr);
            }

            if (handleListPtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(handleListPtr);
            }

            if (secCapsPtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(secCapsPtr);
            }

            if (attrListPtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(attrListPtr);
            }
        }
    }

    private static bool TrySpawnSuspendedStandard(
        string commandLine,
        string workingDirectory,
        string envBlock,
        IntPtr stdoutWriteHandle,
        IntPtr stderrWriteHandle,
        out ProcessInformation processInfo,
        out string? error)
    {
        error = null;
        processInfo = default;

        var captureOutput = stdoutWriteHandle != IntPtr.Zero && stderrWriteHandle != IntPtr.Zero;
        var cmdBuffer = (commandLine + '\0').ToCharArray();

        if (!captureOutput)
        {
            var startup = new StartupInfoW
            {
                cb = (uint)Marshal.SizeOf<StartupInfoW>(),
            };

            var envPtr = Marshal.StringToHGlobalUni(envBlock);
            var explicitApp = TryExtractExplicitApplicationName(commandLine);
            try
            {
                if (!CreateProcessW(
                        explicitApp,
                        cmdBuffer,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        bInheritHandles: false,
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

        IntPtr attrListSize = IntPtr.Zero;
        _ = InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrListSize);
        var initProbeErr = Marshal.GetLastWin32Error();
        if (attrListSize == IntPtr.Zero || (initProbeErr != 0 && initProbeErr != ErrorInsufficientBuffer))
        {
            error = $"InitializeProcThreadAttributeList(size) failed (Win32 error {initProbeErr})";
            return false;
        }

        IntPtr attrListPtr = IntPtr.Zero;
        IntPtr handleListPtr = IntPtr.Zero;
        IntPtr envPtrEx = IntPtr.Zero;
        var attrListInitialized = false;

        try
        {
            attrListPtr = Marshal.AllocHGlobal(attrListSize);
            if (!InitializeProcThreadAttributeList(attrListPtr, 1, 0, ref attrListSize))
            {
                error = $"InitializeProcThreadAttributeList failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            attrListInitialized = true;

            var handleListSize = IntPtr.Size * 2;
            handleListPtr = Marshal.AllocHGlobal(handleListSize);
            Marshal.WriteIntPtr(handleListPtr, 0, stdoutWriteHandle);
            Marshal.WriteIntPtr(handleListPtr, IntPtr.Size, stderrWriteHandle);

            if (!UpdateProcThreadAttribute(
                    attrListPtr,
                    0,
                    ProcThreadAttributeHandleList,
                    handleListPtr,
                    new IntPtr(handleListSize),
                    IntPtr.Zero,
                    IntPtr.Zero))
            {
                error = $"UpdateProcThreadAttribute(HANDLE_LIST) failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            var startupEx = new StartupInfoExW
            {
                StartupInfo = new StartupInfoW
                {
                    cb = (uint)Marshal.SizeOf<StartupInfoExW>(),
                    dwFlags = StartfUseStdHandles,
                    hStdInput = IntPtr.Zero,
                    hStdOutput = stdoutWriteHandle,
                    hStdError = stderrWriteHandle,
                },
                lpAttributeList = attrListPtr,
            };

            envPtrEx = Marshal.StringToHGlobalUni(envBlock);
            var explicitAppEx = TryExtractExplicitApplicationName(commandLine);
            if (!CreateProcessW(
                    explicitAppEx,
                    cmdBuffer,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    bInheritHandles: true,
                    CreateSuspended | CreateUnicodeEnvironment | ExtendedStartupInfoPresent,
                    envPtrEx,
                    workingDirectory,
                    ref startupEx,
                    out processInfo))
            {
                error = $"CreateProcessW(JobObjectOnly) failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            return true;
        }
        finally
        {
            if (envPtrEx != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(envPtrEx);
            }

            if (attrListInitialized)
            {
                DeleteProcThreadAttributeList(attrListPtr);
            }

            if (handleListPtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(handleListPtr);
            }

            if (attrListPtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(attrListPtr);
            }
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

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public uint nLength;
        public IntPtr lpSecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityCapabilities
    {
        public IntPtr AppContainerSid;
        public IntPtr Capabilities;
        public uint CapabilityCount;
        public uint Reserved;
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
    private struct StartupInfoExW
    {
        public StartupInfoW StartupInfo;
        public IntPtr lpAttributeList;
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
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int CreateAppContainerProfile(
        string pszAppContainerName,
        string pszDisplayName,
        string pszDescription,
        IntPtr pCapabilities,
        uint dwCapabilityCount,
        out IntPtr ppSidAppContainerSid);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeriveAppContainerSidFromAppContainerName(
        string pszAppContainerName,
        out IntPtr ppsidAppContainerSid);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeleteAppContainerProfile(string pszAppContainerName);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InitializeProcThreadAttributeList(
        IntPtr lpAttributeList,
        int dwAttributeCount,
        int dwFlags,
        ref IntPtr lpSize);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UpdateProcThreadAttribute(
        IntPtr lpAttributeList,
        uint dwFlags,
        IntPtr attribute,
        IntPtr lpValue,
        IntPtr cbSize,
        IntPtr lpPreviousValue,
        IntPtr lpReturnSize);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll")]
    private static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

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
    private static extern bool CreatePipe(
        out IntPtr hReadPipe,
        out IntPtr hWritePipe,
        ref SecurityAttributes lpPipeAttributes,
        uint nSize);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetHandleInformation(
        IntPtr hObject,
        uint dwMask,
        uint dwFlags);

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
        ref StartupInfoExW lpStartupInfo,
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
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr stringSid);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll")]
    private static extern uint GetLengthSid(IntPtr pSid);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll")]
    private static extern IntPtr FreeSid(IntPtr pSid);

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint dwFileAttributes;
        public long ftCreationTime;
        public long ftLastAccessTime;
        public long ftLastWriteTime;
        public uint dwVolumeSerialNumber;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint nNumberOfLinks;
        public uint nFileIndexHigh;
        public uint nFileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectBasicAccountingInformation
    {
        public long TotalUserTime;
        public long TotalKernelTime;
        public long ThisPeriodTotalUserTime;
        public long ThisPeriodTotalKernelTime;
        public uint TotalPageFaultCount;
        public uint TotalProcesses;
        public uint ActiveProcesses;
        public uint TotalTerminatedProcesses;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(
        Microsoft.Win32.SafeHandles.SafeFileHandle hFile,
        out ByHandleFileInformation lpFileInformation);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryInformationJobObject(
        IntPtr hJob,
        int jobObjectInfoClass,
        IntPtr lpJobObjectInfo,
        uint cbJobObjectInfoLength,
        out uint lpReturnLength);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetTokenInformation(
        IntPtr tokenHandle,
        int tokenInformationClass,
        IntPtr tokenInformation,
        uint tokenInformationLength);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", SetLastError = false)]
    private static extern uint GetSecurityInfo(
        Microsoft.Win32.SafeHandles.SafeFileHandle handle,
        uint objectType,
        uint securityInfo,
        out IntPtr ppsidOwner,
        out IntPtr ppsidGroup,
        out IntPtr ppDacl,
        out IntPtr ppSacl,
        out IntPtr ppSecurityDescriptor);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", SetLastError = false)]
    private static extern uint SetSecurityInfo(
        Microsoft.Win32.SafeHandles.SafeFileHandle handle,
        uint objectType,
        uint securityInfo,
        IntPtr psidOwner,
        IntPtr psidGroup,
        IntPtr pDacl,
        IntPtr pSacl);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", SetLastError = false)]
    private static extern uint GetSecurityDescriptorLength(IntPtr pSecurityDescriptor);
}
