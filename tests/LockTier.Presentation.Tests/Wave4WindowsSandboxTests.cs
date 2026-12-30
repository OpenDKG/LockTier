// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.AccessControl;
using System.Security.Principal;
using LockTier.Presentation.Sandbox;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class Wave4WindowsSandboxTests
{
    [Fact]
    public void ProbeCapabilities_ReportsHonestNetworkSupport_AndNeverClaimsGatewayEnforcement()
    {
        var backend = new WindowsJobSandboxBackend();
        var report = backend.ProbeCapabilities();

        Assert.Equal("windows", report.Platform);
        Assert.False(report.SupportsNetworkGateway);

        if (!OperatingSystem.IsWindows())
        {
            Assert.False(report.SandboxAvailable);
            Assert.False(report.SupportsNetworkNone);
            Assert.Equal(WindowsJobSandboxBackend.TierUnavailable, report.IsolationTier);
            return;
        }

        if (report.SandboxAvailable)
        {
            Assert.True(report.SupportsNetworkNone);
            Assert.Equal(WindowsJobSandboxBackend.TierAppContainerJob, report.IsolationTier);
            Assert.Equal("WindowsAppContainer+JobObject", report.PrimaryPrimitive);
        }
        else
        {
            Assert.False(report.SupportsNetworkNone);
            Assert.Equal(WindowsJobSandboxBackend.TierUnavailable, report.IsolationTier);
        }
    }

    [Fact]
    public async Task ExecuteAsync_NetGateway_WithoutAllowJobOnly_FailsClosedWithExitCode2()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var tempWorkspace = CreateTempWorkspace();
        try
        {
            var backend = new WindowsJobSandboxBackend();
            var policy = new SandboxPolicy(
                WorkspaceDirectory: tempWorkspace,
                Command: "cmd.exe",
                Arguments: ["/c", "echo should-not-run"],
                NetworkMode: SandboxNetworkMode.Gateway,
                GatewayUri: new Uri("http://127.0.0.1:8787"),
                AllowWindowsJobOnly: false);

            var sanitizedEnv = SandboxPolicyValidator.BuildSanitizedEnvironment(
                SandboxPolicyValidator.CaptureCurrentEnvironment(),
                policy);

            var result = await backend.ExecuteAsync(policy, sanitizedEnv, ct: CancellationToken.None);

            Assert.Equal(SandboxPolicyValidator.FailClosedExitCode, result.ExitCode);
            Assert.True(result.FailedClosed);
            Assert.False(result.Sandboxed);
            Assert.Equal(WindowsJobSandboxBackend.TierUnavailable, result.IsolationTier);
            Assert.Equal("gateway", result.NetworkMode);
            Assert.Contains("gateway", result.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            CleanupDir(tempWorkspace);
        }
    }

    [Fact]
    public async Task ExecuteAsync_NetNone_UsesAppContainerOrFailsClosed_NeverSilentlyUnsandboxed()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var tempWorkspace = CreateTempWorkspace();
        try
        {
            var backend = new WindowsJobSandboxBackend();
            var policy = new SandboxPolicy(
                WorkspaceDirectory: tempWorkspace,
                Command: "cmd.exe",
                Arguments: ["/c", "echo ok"],
                NetworkMode: SandboxNetworkMode.None,
                Timeout: TimeSpan.FromSeconds(15),
                AllowWindowsJobOnly: false);

            var sanitizedEnv = SandboxPolicyValidator.BuildSanitizedEnvironment(
                SandboxPolicyValidator.CaptureCurrentEnvironment(),
                policy);

            var result = await backend.ExecuteAsync(policy, sanitizedEnv, ct: CancellationToken.None);

            if (result.Sandboxed)
            {
                Assert.Equal(0, result.ExitCode);
                Assert.False(result.FailedClosed);
                Assert.Equal(WindowsJobSandboxBackend.TierAppContainerJob, result.IsolationTier);
                Assert.NotNull(result.ChildProcessId);
            }
            else
            {
                // On restricted hosts where AppContainer cannot launch, MUST fail closed with exit 2.
                Assert.Equal(SandboxPolicyValidator.FailClosedExitCode, result.ExitCode);
                Assert.True(result.FailedClosed);
                Assert.Equal(WindowsJobSandboxBackend.TierUnavailable, result.IsolationTier);
                Assert.False(string.IsNullOrWhiteSpace(result.ErrorMessage));
            }

            // Temporary AppContainer ACL entry MUST be revoked in finally (no leftover S-1-15-2-* explicit ACE).
            var dirInfo = new DirectoryInfo(tempWorkspace);
            var acl = dirInfo.GetAccessControl();
            var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
            foreach (FileSystemAccessRule rule in rules)
            {
                Assert.False(
                    rule.IdentityReference.Value.StartsWith("S-1-15-2-", StringComparison.OrdinalIgnoreCase),
                    $"Found leaked AppContainer ACE on workspace: {rule.IdentityReference.Value}");
            }
        }
        finally
        {
            CleanupDir(tempWorkspace);
        }
    }

    [Fact]
    public async Task ExecuteAsync_AllowJobOnly_ReportsJobObjectOnly_AndKillsChildOnTimeout()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var tempWorkspace = CreateTempWorkspace();
        try
        {
            var backend = new WindowsJobSandboxBackend();

            // 1. Explicit --allow-job-only with --net gateway reports JobObjectOnly and succeeds.
            var quickPolicy = new SandboxPolicy(
                WorkspaceDirectory: tempWorkspace,
                Command: "cmd.exe",
                Arguments: ["/c", "exit 0"],
                NetworkMode: SandboxNetworkMode.Gateway,
                GatewayUri: new Uri("http://127.0.0.1:8787"),
                Timeout: TimeSpan.FromSeconds(10),
                AllowWindowsJobOnly: true);

            var quickEnv = SandboxPolicyValidator.BuildSanitizedEnvironment(
                SandboxPolicyValidator.CaptureCurrentEnvironment(),
                quickPolicy);

            var quickResult = await backend.ExecuteAsync(quickPolicy, quickEnv, ct: CancellationToken.None);
            Assert.Equal(0, quickResult.ExitCode);
            Assert.True(quickResult.Sandboxed);
            Assert.False(quickResult.FailedClosed);
            Assert.Equal(WindowsJobSandboxBackend.TierJobObjectOnly, quickResult.IsolationTier);

            // 2. Timeout terminates child process tree cleanly inside Job Object.
            var timeoutPolicy = new SandboxPolicy(
                WorkspaceDirectory: tempWorkspace,
                Command: "cmd.exe",
                Arguments: ["/c", "ping -n 30 127.0.0.1 >nul"],
                NetworkMode: SandboxNetworkMode.None,
                Timeout: TimeSpan.FromMilliseconds(500),
                AllowWindowsJobOnly: true);

            var timeoutEnv = SandboxPolicyValidator.BuildSanitizedEnvironment(
                SandboxPolicyValidator.CaptureCurrentEnvironment(),
                timeoutPolicy);

            var timeoutResult = await backend.ExecuteAsync(
                timeoutPolicy,
                timeoutEnv,
                forceRestrictedTokenFailure: true,
                ct: CancellationToken.None);

            Assert.True(timeoutResult.TimedOut);
            Assert.Equal(SandboxPolicyValidator.TimeoutExitCode, timeoutResult.ExitCode);
            Assert.True(timeoutResult.Sandboxed);
            Assert.Equal(WindowsJobSandboxBackend.TierJobObjectOnly, timeoutResult.IsolationTier);
        }
        finally
        {
            CleanupDir(tempWorkspace);
        }
    }

    [Fact]
    public async Task ExecuteAsync_CaptureOutputTrue_CapturesStdoutCleanly()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var tempWorkspace = CreateTempWorkspace();
        try
        {
            var backend = new WindowsJobSandboxBackend();
            var cap = backend.ProbeCapabilities();
            var policy = new SandboxPolicy(
                WorkspaceDirectory: tempWorkspace,
                Command: "cmd.exe",
                Arguments: ["/c", "echo locktier-win-capture-ok"],
                NetworkMode: SandboxNetworkMode.None,
                Timeout: TimeSpan.FromSeconds(15),
                AllowWindowsJobOnly: !cap.SandboxAvailable,
                CaptureOutput: true);

            var sanitizedEnv = SandboxPolicyValidator.BuildSanitizedEnvironment(
                SandboxPolicyValidator.CaptureCurrentEnvironment(),
                policy);

            var result = await backend.ExecuteAsync(policy, sanitizedEnv, ct: CancellationToken.None);

            Assert.True(
                result.ExitCode == 0,
                $"Expected exit 0, got {result.ExitCode}. Tier={result.IsolationTier}; Error={result.ErrorMessage}; Stderr={result.StandardError}");
            Assert.True(result.Sandboxed);
            Assert.False(result.FailedClosed);
            Assert.NotNull(result.StandardOutput);
            Assert.Contains("locktier-win-capture-ok", result.StandardOutput, StringComparison.Ordinal);

            // Also verify CaptureOutput works in degraded JobObjectOnly mode.
            var jobOnlyPolicy = policy with { AllowWindowsJobOnly = true };
            var jobOnlyResult = await backend.ExecuteAsync(
                jobOnlyPolicy,
                sanitizedEnv,
                forceRestrictedTokenFailure: true,
                ct: CancellationToken.None);

            Assert.Equal(0, jobOnlyResult.ExitCode);
            Assert.Equal(WindowsJobSandboxBackend.TierJobObjectOnly, jobOnlyResult.IsolationTier);
            Assert.NotNull(jobOnlyResult.StandardOutput);
            Assert.Contains("locktier-win-capture-ok", jobOnlyResult.StandardOutput, StringComparison.Ordinal);
        }
        finally
        {
            CleanupDir(tempWorkspace);
        }
    }

    [Fact]
    public void TryProbeRestrictedLowIntegrityToken_DoesNotFailWithErrorNoAccess()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var ok = WindowsJobSandboxBackend.TryProbeRestrictedLowIntegrityToken(out var error);

        Assert.True(ok, $"Expected TryProbeRestrictedLowIntegrityToken to succeed with inline TokenMandatoryLabel buffer, but failed: {error}");
        Assert.Null(error);
    }

    private static string CreateTempWorkspace()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"locktier-win-sb-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch
        {
        }
    }
}
