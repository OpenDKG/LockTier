// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Presentation.Sandbox;

/// <summary>
/// Cross-platform orchestrator for <c>locktier run</c>: validates workspace/command/gateway
/// invariants, scrubs sensitive environment variables, probes host OS sandbox primitives, and
/// dispatches fail-closed execution to Linux <c>bwrap</c>, macOS <c>sandbox-exec</c>, or
/// Windows Job Object + Restricted Low-Integrity Token.
/// </summary>
public sealed class OsNativeSandboxRunner
{
    private readonly LinuxBwrapSandboxBackend _linux;
    private readonly MacSeatbeltSandboxBackend _macos;
    private readonly WindowsJobSandboxBackend _windows;

    public OsNativeSandboxRunner(
        LinuxBwrapSandboxBackend? linux = null,
        MacSeatbeltSandboxBackend? macos = null,
        WindowsJobSandboxBackend? windows = null)
    {
        _linux = linux ?? new LinuxBwrapSandboxBackend();
        _macos = macos ?? new MacSeatbeltSandboxBackend();
        _windows = windows ?? new WindowsJobSandboxBackend();
    }

    /// <summary>Returns the canonical platform identifier for the current OS.</summary>
    public static string CurrentPlatformId()
    {
        if (OperatingSystem.IsWindows())
        {
            return "windows";
        }

        if (OperatingSystem.IsMacOS())
        {
            return "macos";
        }

        if (OperatingSystem.IsLinux())
        {
            return "linux";
        }

        return "unknown";
    }

    /// <summary>Honest host capability probe for <c>locktier run --check</c>.</summary>
    public SandboxCapabilityReport ProbeCapabilities()
    {
        if (OperatingSystem.IsWindows())
        {
            return _windows.ProbeCapabilities();
        }

        if (OperatingSystem.IsMacOS())
        {
            return _macos.ProbeCapabilities();
        }

        if (OperatingSystem.IsLinux())
        {
            return _linux.ProbeCapabilities();
        }

        return new SandboxCapabilityReport(
            Platform: "unknown",
            SandboxAvailable: false,
            PrimaryPrimitive: "none",
            IsolationTier: "Unavailable",
            SupportsNetworkNone: false,
            SupportsNetworkGateway: false,
            Details: ["No OS-native sandbox backend is supported on this platform."],
            Remediation: "Run LockTier on Linux (bwrap), macOS (sandbox-exec), or Windows 10/11.");
    }

    /// <summary>
    /// Validates <paramref name="policy"/>, builds a secret-free environment, and executes the
    /// child command inside the host OS sandbox. Always fails closed with exit code 2 on policy
    /// violation or unavailable sandbox primitive.
    /// </summary>
    public async Task<SandboxExecutionResult> RunAsync(
        SandboxPolicy policy,
        IDictionary<string, string?>? sourceEnvironmentOverride = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(policy);

        var platform = CurrentPlatformId();
        var netLabel = policy.NetworkMode == SandboxNetworkMode.Gateway ? "gateway" : "none";

        if (!SandboxPolicyValidator.TryValidateWorkspace(policy.WorkspaceDirectory, out var normalizedWorkspace, out var workspaceError))
        {
            return FailClosed(platform, policy.WorkspaceDirectory, netLabel, workspaceError!, "Provide a dedicated, non-root, non-symlink project directory via --workspace.");
        }

        if (!SandboxPolicyValidator.TryValidateCommand(policy.Command, out var cmdError))
        {
            return FailClosed(platform, normalizedWorkspace, netLabel, cmdError!, "Provide a valid executable after '--'.");
        }

        if (!SandboxPolicyValidator.TryValidateArguments(policy.Arguments, out var argError))
        {
            return FailClosed(platform, normalizedWorkspace, netLabel, argError!, "Remove NUL characters from command arguments.");
        }

        Uri? validatedGateway = null;
        if (policy.NetworkMode == SandboxNetworkMode.Gateway)
        {
            if (!SandboxPolicyValidator.TryValidateGatewayUrl(policy.GatewayUri?.ToString(), out validatedGateway, out var gwError))
            {
                return FailClosed(platform, normalizedWorkspace, netLabel, gwError!, "Use a loopback --gateway-url such as http://127.0.0.1:8787.");
            }
        }

        var validatedPolicy = policy with
        {
            WorkspaceDirectory = normalizedWorkspace,
            GatewayUri = validatedGateway,
        };

        var sourceEnv = sourceEnvironmentOverride ?? SandboxPolicyValidator.CaptureCurrentEnvironment();
        var sanitizedEnv = SandboxPolicyValidator.BuildSanitizedEnvironment(sourceEnv, validatedPolicy);

        if (OperatingSystem.IsWindows())
        {
            return await _windows.ExecuteAsync(validatedPolicy, sanitizedEnv, ct: ct).ConfigureAwait(false);
        }

        if (OperatingSystem.IsMacOS())
        {
            return await _macos.ExecuteAsync(validatedPolicy, sanitizedEnv, ct: ct).ConfigureAwait(false);
        }

        if (OperatingSystem.IsLinux())
        {
            return await _linux.ExecuteAsync(validatedPolicy, sanitizedEnv, ct: ct).ConfigureAwait(false);
        }

        return FailClosed(
            platform,
            normalizedWorkspace,
            netLabel,
            "Refusing to execute unsandboxed: unsupported operating system.",
            "Run LockTier on Linux (bwrap), macOS (sandbox-exec), or Windows 10/11.");
    }

    private static SandboxExecutionResult FailClosed(
        string platform,
        string? workspace,
        string netLabel,
        string error,
        string remediation) =>
        new(
            ExitCode: SandboxPolicyValidator.FailClosedExitCode,
            Sandboxed: false,
            FailedClosed: true,
            TimedOut: false,
            Platform: platform,
            IsolationTier: "Unavailable",
            WorkspaceDirectory: workspace,
            NetworkMode: netLabel,
            ErrorMessage: error,
            Remediation: remediation,
            ChildProcessId: null,
            DurationMs: 0);
}
