// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using LockTier.Contracts;

namespace LockTier.Presentation.Sandbox;

/// <summary>
/// Linux OS-native sandbox backend powered by <c>bwrap</c> (bubblewrap) with PID/IPC/UTS/NET
/// namespaces, dropped capabilities (<c>--cap-drop ALL</c>), read-only system mounts, ephemeral
/// <c>/tmp</c> and <c>$HOME</c> tmpfs (hiding user credentials), and workspace-only write binding.
/// </summary>
public sealed class LinuxBwrapSandboxBackend
{
    private static readonly string[] TrustedSystemBwrapPaths =
    [
        "/usr/bin/bwrap",
        "/bin/bwrap",
        "/usr/sbin/bwrap",
    ];

    private static readonly string[] DefaultReadOnlyMounts =
    [
        "/usr",
        "/bin",
        "/lib",
        "/lib64",
        "/sbin",
        "/etc/resolv.conf",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/alternatives",
    ];

    /// <summary>
    /// Locates a safe <c>bwrap</c> executable strictly in trusted system paths
    /// (<c>/usr/bin/bwrap</c>, <c>/bin/bwrap</c>, <c>/usr/sbin/bwrap</c>), blocking <c>PATH</c>
    /// hijacking and rejecting non-root-owned, group/world-writable, or untrusted binaries.
    /// </summary>
    public static string? ResolveBwrapPath(
        Func<string, bool>? fileExists = null,
        Func<string, bool>? isSafeExecutable = null,
        string? pathEnvOverride = null)
    {
        _ = pathEnvOverride; // Deliberately ignored: never resolve bwrap from untrusted PATH entries.
        var exists = fileExists ?? File.Exists;
        var safeCheck = isSafeExecutable ?? IsSafeLinuxExecutable;

        foreach (var candidate in TrustedSystemBwrapPaths)
        {
            if (exists(candidate) && safeCheck(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    /// <summary>
    /// Constructs the exact <c>bwrap</c> argument list (no shell concatenation).
    /// Always applies <c>--unshare-net</c> so neither <c>--net none</c> nor <c>--net gateway</c>
    /// can leak direct internet egress.
    /// </summary>
    public static IReadOnlyList<string> BuildBwrapArguments(
        SandboxPolicy policy,
        string? homeDirectory,
        Func<string, bool>? pathExists = null,
        string? gatewayBridgeDir = null)
    {
        ArgumentNullException.ThrowIfNull(policy);

        var exists = pathExists ?? (p => Directory.Exists(p) || File.Exists(p));
        var args = new List<string>
        {
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-net",
        };

        foreach (var mount in DefaultReadOnlyMounts)
        {
            if (exists(mount))
            {
                args.Add("--ro-bind");
                args.Add(mount);
                args.Add(mount);
            }
        }

        args.Add("--proc");
        args.Add("/proc");
        args.Add("--dev");
        args.Add("/dev");
        args.Add("--tmpfs");
        args.Add("/tmp");

        if (!string.IsNullOrWhiteSpace(homeDirectory) &&
            homeDirectory.StartsWith('/') &&
            homeDirectory.Length > 1)
        {
            var cleanHome = homeDirectory.TrimEnd('/');
            args.Add("--tmpfs");
            args.Add(cleanHome);
        }

        if (!string.IsNullOrWhiteSpace(gatewayBridgeDir))
        {
            var cleanBridge = gatewayBridgeDir.TrimEnd('/');
            args.Add("--ro-bind");
            args.Add(cleanBridge);
            args.Add(cleanBridge);
        }

        args.Add("--bind");
        args.Add(policy.WorkspaceDirectory);
        args.Add(policy.WorkspaceDirectory);

        args.Add("--chdir");
        args.Add(policy.WorkspaceDirectory);

        args.Add("--");
        args.Add(policy.Command);

        foreach (var arg in policy.Arguments)
        {
            args.Add(arg);
        }

        return args;
    }

    /// <summary>Probes bubblewrap availability on the current Linux host.</summary>
    public SandboxCapabilityReport ProbeCapabilities(string? bwrapPathOverride = null)
    {
        var bwrapPath = bwrapPathOverride ?? ResolveBwrapPath();
        if (string.IsNullOrWhiteSpace(bwrapPath))
        {
            return new SandboxCapabilityReport(
                Platform: "linux",
                SandboxAvailable: false,
                PrimaryPrimitive: "none",
                IsolationTier: "Unavailable",
                SupportsNetworkNone: false,
                SupportsNetworkGateway: false,
                Details: ["bubblewrap (bwrap) was not found in trusted system paths (/usr/bin/bwrap, /bin/bwrap, /usr/sbin/bwrap)."],
                Remediation: "Install bubblewrap (e.g. 'sudo apt install bubblewrap' or 'sudo dnf install bubblewrap') and ensure unprivileged user namespaces are enabled.");
        }

        var details = new List<string>
        {
            $"bwrap executable: {bwrapPath}",
            "Namespaces & capabilities: --cap-drop ALL --unshare-pid --unshare-ipc --unshare-uts --unshare-net --die-with-parent --new-session",
            "Filesystem: read-only OS mounts, ephemeral /tmp and $HOME tmpfs, read-write workspace bind",
            "Gateway bridge: --net gateway is not yet supported inside --unshare-net (fails closed with exit code 2)",
        };

        return new SandboxCapabilityReport(
            Platform: "linux",
            SandboxAvailable: true,
            PrimaryPrimitive: "bwrap",
            IsolationTier: "LinuxBubblewrap",
            SupportsNetworkNone: true,
            SupportsNetworkGateway: false,
            Details: details,
            Remediation: "Use --net none on Linux bubblewrap until an in-namespace loopback gateway forwarder is available.");
    }

    /// <summary>Executes <paramref name="policy"/> inside Linux bubblewrap, failing closed if unavailable.</summary>
    public async Task<SandboxExecutionResult> ExecuteAsync(
        SandboxPolicy policy,
        IDictionary<string, string> sanitizedEnv,
        string? bwrapPathOverride = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(sanitizedEnv);

        var sw = Stopwatch.StartNew();
        var netLabel = policy.NetworkMode == SandboxNetworkMode.Gateway ? "gateway" : "none";

        if (policy.NetworkMode == SandboxNetworkMode.Gateway)
        {
            return FailClosed(
                policy,
                netLabel,
                sw,
                "Refusing --net gateway on Linux bubblewrap: an in-namespace loopback forwarder is not yet available inside --unshare-net (fail-closed; never dropping --unshare-net).",
                "Run with --net none on Linux bubblewrap.");
        }

        if (!OperatingSystem.IsLinux())
        {
            return new SandboxExecutionResult(
                ExitCode: SandboxPolicyValidator.FailClosedExitCode,
                Sandboxed: false,
                FailedClosed: true,
                TimedOut: false,
                Platform: "linux",
                IsolationTier: "Unavailable",
                WorkspaceDirectory: policy.WorkspaceDirectory,
                NetworkMode: netLabel,
                ErrorMessage: "Linux bubblewrap backend can only execute on Linux.",
                Remediation: "Run on a Linux host with bubblewrap (bwrap) installed.",
                ChildProcessId: null,
                DurationMs: sw.ElapsedMilliseconds);
        }

        var bwrapPath = bwrapPathOverride ?? ResolveBwrapPath();
        if (string.IsNullOrWhiteSpace(bwrapPath))
        {
            return new SandboxExecutionResult(
                ExitCode: SandboxPolicyValidator.FailClosedExitCode,
                Sandboxed: false,
                FailedClosed: true,
                TimedOut: false,
                Platform: "linux",
                IsolationTier: "Unavailable",
                WorkspaceDirectory: policy.WorkspaceDirectory,
                NetworkMode: netLabel,
                ErrorMessage: "Refusing to execute unsandboxed: bubblewrap (bwrap) is not installed or failed safety checks.",
                Remediation: "Install bubblewrap (e.g. 'sudo apt install bubblewrap' or 'sudo dnf install bubblewrap').",
                ChildProcessId: null,
                DurationMs: sw.ElapsedMilliseconds);
        }

        try
        {
            var homeDir = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var bwrapArgs = BuildBwrapArguments(policy, homeDir);

            var psi = new ProcessStartInfo
            {
                FileName = bwrapPath,
                UseShellExecute = false,
                WorkingDirectory = policy.WorkspaceDirectory,
                RedirectStandardOutput = policy.CaptureOutput,
                RedirectStandardError = policy.CaptureOutput,
            };

            foreach (var arg in bwrapArgs)
            {
                psi.ArgumentList.Add(arg);
            }

            psi.Environment.Clear();
            foreach (var kvp in sanitizedEnv)
            {
                psi.Environment[kvp.Key] = kvp.Value;
            }

            using var process = Process.Start(psi);
            if (process is null)
            {
                return FailClosed(policy, netLabel, sw, "Failed to start bubblewrap process.", "Verify bwrap permissions and user namespace support.");
            }

            var pid = process.Id;
            var timedOut = false;

            Task<string>? stdoutTask = policy.CaptureOutput
                ? SandboxPolicyValidator.ReadBoundedStreamAsync(process.StandardOutput, ct: CancellationToken.None)
                : null;
            Task<string>? stderrTask = policy.CaptureOutput
                ? SandboxPolicyValidator.ReadBoundedStreamAsync(process.StandardError, ct: CancellationToken.None)
                : null;

            using var linkedCts = policy.Timeout.HasValue && policy.Timeout.Value > TimeSpan.Zero
                ? CancellationTokenSource.CreateLinkedTokenSource(ct)
                : null;
            if (linkedCts is not null && policy.Timeout.HasValue)
            {
                linkedCts.CancelAfter(policy.Timeout.Value);
            }

            try
            {
                await process.WaitForExitAsync(linkedCts?.Token ?? ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch
                {
                }

                try
                {
                    using var drainCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    await process.WaitForExitAsync(drainCts.Token).ConfigureAwait(false);
                }
                catch
                {
                }

                if (ct.IsCancellationRequested)
                {
                    throw;
                }

                timedOut = true;
            }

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

            var exitCode = timedOut ? SandboxPolicyValidator.TimeoutExitCode : process.ExitCode;
            return new SandboxExecutionResult(
                ExitCode: exitCode,
                Sandboxed: true,
                FailedClosed: false,
                TimedOut: timedOut,
                Platform: "linux",
                IsolationTier: "LinuxBubblewrap",
                WorkspaceDirectory: policy.WorkspaceDirectory,
                NetworkMode: netLabel,
                ErrorMessage: timedOut ? $"Sandboxed command exceeded timeout of {policy.Timeout?.TotalSeconds:0}s." : null,
                Remediation: null,
                ChildProcessId: pid,
                DurationMs: sw.ElapsedMilliseconds,
                StandardOutput: capturedStdout,
                StandardError: capturedStderr);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return FailClosed(
                policy,
                netLabel,
                sw,
                $"Linux bubblewrap execution failed: {ex.Message}",
                "Verify bubblewrap (bwrap) and unprivileged user namespaces are enabled on this kernel.");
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
            Platform: "linux",
            IsolationTier: "Unavailable",
            WorkspaceDirectory: policy.WorkspaceDirectory,
            NetworkMode: netLabel,
            ErrorMessage: error,
            Remediation: remediation,
            ChildProcessId: null,
            DurationMs: sw.ElapsedMilliseconds);

    private static bool IsSafeLinuxExecutable(string path)
    {
        if (!OperatingSystem.IsLinux())
        {
            return false;
        }

        try
        {
            if (PathSafety.IsReparsePointInPath(path))
            {
                return false;
            }

            if (!TryGetLinuxOwnerUid(path, out var fileUid) || fileUid != 0)
            {
                return false;
            }

            var mode = File.GetUnixFileMode(path);
            if ((mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
            {
                return false;
            }

            if ((mode & (UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute)) == 0)
            {
                return false;
            }

            // Ensure every parent directory up to '/' is root-owned and not group/world-writable.
            var parent = Path.GetDirectoryName(path);
            while (!string.IsNullOrEmpty(parent))
            {
                if (!TryGetLinuxOwnerUid(parent, out var dirUid) || dirUid != 0)
                {
                    return false;
                }

                var dirMode = File.GetUnixFileMode(parent);
                if ((dirMode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
                {
                    return false;
                }

                if (parent == "/")
                {
                    break;
                }

                parent = Path.GetDirectoryName(parent);
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    private const int AtFdCwd = -100;
    private const int AtSymlinkNoFollow = 0x100;
    private const uint StatxUidMask = 0x00000008U;

    private static bool TryGetLinuxOwnerUid(string path, out uint uid)
    {
        uid = uint.MaxValue;
        var buf = IntPtr.Zero;
        try
        {
            buf = Marshal.AllocHGlobal(256);
            var utf8Path = System.Text.Encoding.UTF8.GetBytes(path + '\0');
            var rc = NativeStatx(AtFdCwd, utf8Path, AtSymlinkNoFollow, StatxUidMask, buf);
            if (rc != 0)
            {
                return false;
            }

            // Architecture-independent linux/stat.h struct statx offset 20 = __u32 stx_uid
            uid = unchecked((uint)Marshal.ReadInt32(buf, 20));
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (buf != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buf);
            }
        }
    }

    [DllImport("libc", EntryPoint = "statx", ExactSpelling = true)]
    private static extern int NativeStatx(
        int dirfd,
        byte[] pathname,
        int flags,
        uint mask,
        IntPtr statxbuf);

    internal static string CreatePrivateBridgeDirectory()
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new PlatformNotSupportedException("Private Unix bridge directories are only supported on Linux.");
        }

        var bridgeDir = Path.Combine(Path.GetTempPath(), $"locktier-gw-{Guid.NewGuid():N}");
        Directory.CreateDirectory(
            bridgeDir,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return bridgeDir;
    }

    internal static string GetLoopbackTargetHost(Uri gatewayUri) =>
        gatewayUri.DnsSafeHost;

    internal static async Task RunUdsToLoopbackBridgeAsync(
        Socket listener,
        Uri gatewayUri,
        CancellationToken ct)
    {
        var targetHost = GetLoopbackTargetHost(gatewayUri);
        var targetPort = gatewayUri.Port;

        while (!ct.IsCancellationRequested)
        {
            Socket client;
            try
            {
                client = await listener.AcceptAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                break;
            }

            _ = Task.Run(async () =>
            {
                using (client)
                using (var upstream = new TcpClient())
                {
                    try
                    {
                        await upstream.ConnectAsync(targetHost, targetPort, ct).ConfigureAwait(false);
                        await using var clientStream = new NetworkStream(client, ownsSocket: false);
                        await using var upstreamStream = upstream.GetStream();

                        var t1 = PumpWithHalfCloseAsync(clientStream, upstreamStream, upstream.Client, ct);
                        var t2 = PumpWithHalfCloseAsync(upstreamStream, clientStream, client, ct);
                        await Task.WhenAll(t1, t2).ConfigureAwait(false);
                    }
                    catch
                    {
                    }
                }
            }, ct);
        }
    }

    private static async Task PumpWithHalfCloseAsync(
        Stream source,
        Stream destination,
        Socket destinationSocket,
        CancellationToken ct)
    {
        try
        {
            await source.CopyToAsync(destination, ct).ConfigureAwait(false);
        }
        catch
        {
        }
        finally
        {
            try
            {
                destinationSocket.Shutdown(SocketShutdown.Send);
            }
            catch
            {
            }
        }
    }
}
