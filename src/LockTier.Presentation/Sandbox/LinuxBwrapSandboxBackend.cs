// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Net.Sockets;
using LockTier.Contracts;

namespace LockTier.Presentation.Sandbox;

/// <summary>
/// Linux OS-native sandbox backend powered by <c>bwrap</c> (bubblewrap) with PID/IPC/UTS/NET
/// namespaces, read-only system mounts, ephemeral <c>/tmp</c> and <c>$HOME</c> tmpfs (hiding
/// user credentials), and workspace-only write binding.
/// </summary>
public sealed class LinuxBwrapSandboxBackend
{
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
    /// Locates a safe <c>bwrap</c> executable (checking <c>/usr/bin/bwrap</c>, <c>/bin/bwrap</c>,
    /// then <c>PATH</c>), rejecting world-writable or untrusted symlink executables.
    /// </summary>
    public static string? ResolveBwrapPath(
        Func<string, bool>? fileExists = null,
        Func<string, bool>? isSafeExecutable = null,
        string? pathEnvOverride = null)
    {
        var exists = fileExists ?? File.Exists;
        var safeCheck = isSafeExecutable ?? IsSafeLinuxExecutable;

        string[] preferred = ["/usr/bin/bwrap", "/bin/bwrap"];
        foreach (var candidate in preferred)
        {
            if (exists(candidate) && safeCheck(candidate))
            {
                return candidate;
            }
        }

        var pathEnv = pathEnvOverride ?? Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var rawDir in pathEnv.Split(':', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!rawDir.StartsWith('/'))
            {
                continue;
            }

            var candidate = rawDir.TrimEnd('/') + "/bwrap";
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
            args.Add("--bind");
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
                Details: ["bubblewrap (bwrap) was not found in /usr/bin, /bin, or PATH."],
                Remediation: "Install bubblewrap (e.g. 'sudo apt install bubblewrap' or 'sudo dnf install bubblewrap') and ensure unprivileged user namespaces are enabled.");
        }

        var supportsGatewayBridge = OperatingSystem.IsLinux() && File.Exists("/usr/bin/socat");
        var details = new List<string>
        {
            $"bwrap executable: {bwrapPath}",
            "Namespaces: --unshare-pid --unshare-ipc --unshare-uts --unshare-net --die-with-parent --new-session",
            "Filesystem: read-only OS mounts, ephemeral /tmp and $HOME tmpfs, read-write workspace bind",
            supportsGatewayBridge
                ? "Gateway bridge: Unix-domain-socket + socat loopback bridge available"
                : "Gateway bridge: requires /usr/bin/socat inside --unshare-net (fail-closed if unavailable)",
        };

        return new SandboxCapabilityReport(
            Platform: "linux",
            SandboxAvailable: true,
            PrimaryPrimitive: "bwrap",
            IsolationTier: "LinuxBubblewrap",
            SupportsNetworkNone: true,
            SupportsNetworkGateway: supportsGatewayBridge,
            Details: details,
            Remediation: supportsGatewayBridge
                ? null
                : "Install socat ('sudo apt install socat') to enable --net gateway loopback bridging inside --unshare-net.");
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

        string? bridgeDir = null;
        Socket? udsListener = null;
        CancellationTokenSource? bridgeCts = null;
        Task? bridgeTask = null;

        try
        {
            var effectivePolicy = policy;
            if (policy.NetworkMode == SandboxNetworkMode.Gateway)
            {
                if (policy.GatewayUri is null)
                {
                    return FailClosed(policy, netLabel, sw, "Gateway URI is required for --net gateway.", "Pass --gateway-url http://127.0.0.1:8787.");
                }

                if (!File.Exists("/usr/bin/socat"))
                {
                    return FailClosed(
                        policy,
                        netLabel,
                        sw,
                        "Cannot establish --net gateway loopback bridge inside --unshare-net without /usr/bin/socat (fail-closed; never dropping --unshare-net).",
                        "Install socat (e.g. 'sudo apt install socat') or run with --net none.");
                }

                bridgeDir = Path.Combine(Path.GetTempPath(), $"locktier-gw-{Guid.NewGuid():N}");
                Directory.CreateDirectory(bridgeDir);
                File.SetUnixFileMode(bridgeDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                var sockPath = Path.Combine(bridgeDir, "gateway.sock");

                udsListener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                udsListener.Bind(new UnixDomainSocketEndPoint(sockPath));
                udsListener.Listen(32);

                bridgeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                var targetHost = policy.GatewayUri.Host;
                var targetPort = policy.GatewayUri.Port;
                bridgeTask = RunUdsToLoopbackBridgeAsync(udsListener, targetHost, targetPort, bridgeCts.Token);

                // Expose the UDS path to the sandboxed environment; socat is not invoked via sh -c.
                sanitizedEnv["LOCKTIER_GATEWAY_UDS"] = sockPath;
            }

            var homeDir = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var bwrapArgs = BuildBwrapArguments(effectivePolicy, homeDir, gatewayBridgeDir: bridgeDir);

            var psi = new ProcessStartInfo
            {
                FileName = bwrapPath,
                UseShellExecute = false,
                WorkingDirectory = policy.WorkspaceDirectory,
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
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                timedOut = true;
                try
                {
                    process.Kill(entireProcessTree: true);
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
                DurationMs: sw.ElapsedMilliseconds);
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
        finally
        {
            if (bridgeCts is not null)
            {
                await bridgeCts.CancelAsync().ConfigureAwait(false);
                bridgeCts.Dispose();
            }

            udsListener?.Dispose();

            if (bridgeTask is not null)
            {
                try
                {
                    await bridgeTask.ConfigureAwait(false);
                }
                catch
                {
                }
            }

            if (bridgeDir is not null)
            {
                try
                {
                    Directory.Delete(bridgeDir, recursive: true);
                }
                catch
                {
                }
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

            var mode = File.GetUnixFileMode(path);
            if ((mode & UnixFileMode.OtherWrite) != 0)
            {
                return false;
            }

            return (mode & (UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute)) != 0;
        }
        catch
        {
            return false;
        }
    }

    private static async Task RunUdsToLoopbackBridgeAsync(
        Socket listener,
        string targetHost,
        int targetPort,
        CancellationToken ct)
    {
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
                        var t1 = clientStream.CopyToAsync(upstreamStream, ct);
                        var t2 = upstreamStream.CopyToAsync(clientStream, ct);
                        await Task.WhenAny(t1, t2).ConfigureAwait(false);
                    }
                    catch
                    {
                    }
                }
            }, ct);
        }
    }
}
