// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Text.Json;
using LockTier.Cli;
using LockTier.Presentation.Sandbox;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class Wave4SandboxTests
{
    [Fact]
    public void BuildSanitizedEnvironment_ScrubsSensitiveVars_PreservesVaultPlaceholdersAndAllowEnv()
    {
        var source = new Dictionary<string, string?>
        {
            ["PATH"] = "/usr/bin",
            ["LANG"] = "en_US.UTF-8",
            ["OPENAI_API_KEY"] = "sk-live-secret-123456",
            ["ANTHROPIC_API_KEY"] = "sk-ant-secret-123456",
            ["GEMINI_API_KEY"] = "AIzaSySecretKey",
            ["GITHUB_TOKEN"] = "ghp_secret_token",
            ["GH_TOKEN"] = "ghp_secret_token_2",
            ["NPM_TOKEN"] = "npm_secret_token",
            ["AWS_ACCESS_KEY_ID"] = "AKIAIOSFODNN7EXAMPLE",
            ["AWS_SECRET_ACCESS_KEY"] = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ["AZURE_CLIENT_SECRET"] = "azure-secret",
            ["GCP_PROJECT_KEY"] = "gcp-secret",
            ["GOOGLE_APPLICATION_CREDENTIALS"] = "/home/user/sa.json",
            ["STRIPE_SECRET_KEY"] = "sk_live_stripe",
            ["DATABASE_URL"] = "postgres://user:pass@host/db",
            ["CUSTOM_DB_PASSWORD"] = "super-secret-pw",
            ["MY_SERVICE_TOKEN"] = "lt_vault_my_service",
            ["ALLOWED_API_KEY"] = "allowed-value-123",
        };

        var policy = new SandboxPolicy(
            WorkspaceDirectory: "/tmp/project",
            Command: "echo",
            Arguments: ["hello"],
            NetworkMode: SandboxNetworkMode.None,
            AllowedEnvironmentVariables: ["ALLOWED_API_KEY"]);

        var sanitized = SandboxPolicyValidator.BuildSanitizedEnvironment(source, policy);

        // Non-sensitive preserved
        Assert.Equal("/usr/bin", sanitized["PATH"]);
        Assert.Equal("en_US.UTF-8", sanitized["LANG"]);
        Assert.Equal("1", sanitized["LOCKTIER_SANDBOX"]);
        Assert.Equal("none", sanitized["LOCKTIER_SANDBOX_NET"]);

        // Sensitive scrubbed
        Assert.DoesNotContain("OPENAI_API_KEY", sanitized.Keys);
        Assert.DoesNotContain("ANTHROPIC_API_KEY", sanitized.Keys);
        Assert.DoesNotContain("GEMINI_API_KEY", sanitized.Keys);
        Assert.DoesNotContain("GITHUB_TOKEN", sanitized.Keys);
        Assert.DoesNotContain("GH_TOKEN", sanitized.Keys);
        Assert.DoesNotContain("NPM_TOKEN", sanitized.Keys);
        Assert.DoesNotContain("AWS_ACCESS_KEY_ID", sanitized.Keys);
        Assert.DoesNotContain("AWS_SECRET_ACCESS_KEY", sanitized.Keys);
        Assert.DoesNotContain("AZURE_CLIENT_SECRET", sanitized.Keys);
        Assert.DoesNotContain("GCP_PROJECT_KEY", sanitized.Keys);
        Assert.DoesNotContain("GOOGLE_APPLICATION_CREDENTIALS", sanitized.Keys);
        Assert.DoesNotContain("STRIPE_SECRET_KEY", sanitized.Keys);
        Assert.DoesNotContain("DATABASE_URL", sanitized.Keys);
        Assert.DoesNotContain("CUSTOM_DB_PASSWORD", sanitized.Keys);

        // Vault placeholder & explicit --allow-env preserved
        Assert.Equal("lt_vault_my_service", sanitized["MY_SERVICE_TOKEN"]);
        Assert.Equal("allowed-value-123", sanitized["ALLOWED_API_KEY"]);
    }

    [Fact]
    public void BuildSanitizedEnvironment_GatewayMode_InjectsLoopbackProxyAndBaseUrls()
    {
        var policy = new SandboxPolicy(
            WorkspaceDirectory: "/tmp/project",
            Command: "echo",
            Arguments: [],
            NetworkMode: SandboxNetworkMode.Gateway,
            GatewayUri: new Uri("http://127.0.0.1:8787"));

        var sanitized = SandboxPolicyValidator.BuildSanitizedEnvironment(
            new Dictionary<string, string?> { ["PATH"] = "/usr/bin" },
            policy);

        Assert.Equal("gateway", sanitized["LOCKTIER_SANDBOX_NET"]);
        Assert.Equal("http://127.0.0.1:8787", sanitized["HTTP_PROXY"]);
        Assert.Equal("http://127.0.0.1:8787", sanitized["HTTPS_PROXY"]);
        Assert.Equal("http://127.0.0.1:8787", sanitized["ALL_PROXY"]);
        Assert.Equal("localhost,127.0.0.1,::1", sanitized["NO_PROXY"]);
        Assert.Equal("http://127.0.0.1:8787", sanitized["ANTHROPIC_BASE_URL"]);
        Assert.Equal("http://127.0.0.1:8787", sanitized["OPENAI_BASE_URL"]);
    }

    [Theory]
    [InlineData("http://127.0.0.1:8787", true)]
    [InlineData("https://127.0.0.1:8443", true)]
    [InlineData("http://localhost:8787", true)]
    [InlineData("http://[::1]:8787", true)]
    [InlineData("https://evil.example.com:8787", false)]
    [InlineData("http://0.0.0.0:8787", false)]
    [InlineData("http://169.254.169.254:80", false)]
    [InlineData("http://192.168.1.10:8787", false)]
    [InlineData("ftp://127.0.0.1:8787", false)]
    [InlineData("http://user:pass@127.0.0.1:8787", false)]
    [InlineData("", false)]
    public void TryValidateGatewayUrl_EnforcesLoopbackHttpOnly(string rawUrl, bool expectedValid)
    {
        var ok = SandboxPolicyValidator.TryValidateGatewayUrl(rawUrl, out var uri, out var error);
        Assert.Equal(expectedValid, ok);
        if (expectedValid)
        {
            Assert.NotNull(uri);
            Assert.Null(error);
        }
        else
        {
            Assert.Null(uri);
            Assert.False(string.IsNullOrWhiteSpace(error));
        }
    }

    [Theory]
    [InlineData(@"\\server\share\proj")]
    [InlineData(@"//server/share/proj")]
    [InlineData(@"\/server\share\proj")]
    [InlineData(@"/\server\share\proj")]
    [InlineData(@"\??\C:\temp\proj")]
    [InlineData(@"/??/C:/temp/proj")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("relative/subdir")]
    [InlineData("/")]
    [InlineData(@"\")]
    [InlineData(@"C:\")]
    [InlineData(@"C:/")]
    public void TryValidateWorkspace_RejectsUncMixedSlashRelativeAndRootPaths(string rawWorkspace)
    {
        var ok = SandboxPolicyValidator.TryValidateWorkspace(
            rawWorkspace,
            out _,
            out var error,
            requireExists: false);

        Assert.False(ok);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void TryValidateWorkspace_RejectsUserHomeRoot()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Assert.False(string.IsNullOrWhiteSpace(home));

        var ok = SandboxPolicyValidator.TryValidateWorkspace(
            home,
            out _,
            out var error,
            requireExists: false);

        Assert.False(ok);
        Assert.Contains("home", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TryValidateWorkspace_RejectsReparsePointOrSymlinkDirectory()
    {
        var root = Path.Combine(Path.GetTempPath(), $"locktier-ws-reparse-{Guid.NewGuid():N}");
        var targetDir = Path.Combine(root, "real-target");
        var linkDir = Path.Combine(root, "link-workspace");
        Directory.CreateDirectory(targetDir);

        try
        {
            var linkCreated = false;
            if (OperatingSystem.IsWindows())
            {
                // Directory junction does not require elevated privileges on Windows.
                using var proc = Process.Start(new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c mklink /J \"{linkDir}\" \"{targetDir}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                });
                proc?.WaitForExit(5000);
                linkCreated = proc is { ExitCode: 0 } && Directory.Exists(linkDir);
            }
            else
            {
                Directory.CreateSymbolicLink(linkDir, targetDir);
                linkCreated = Directory.Exists(linkDir);
            }

            Assert.True(linkCreated, "Expected test junction/symlink directory to be created.");

            var ok = SandboxPolicyValidator.TryValidateWorkspace(linkDir, out _, out var error);
            Assert.False(ok);
            Assert.Contains("reparse", error, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try
            {
                if (Directory.Exists(linkDir))
                {
                    Directory.Delete(linkDir, recursive: false);
                }
            }
            catch
            {
            }

            try
            {
                if (Directory.Exists(root))
                {
                    Directory.Delete(root, recursive: true);
                }
            }
            catch
            {
            }
        }
    }

    [Theory]
    [InlineData("/tmp/bad\"quote")]
    [InlineData("/tmp/bad\nnewline")]
    [InlineData("/tmp/bad\rcarriage")]
    [InlineData("/tmp/bad\0null")]
    [InlineData("/tmp/bad\\backslash")]
    [InlineData("/tmp/bad(paren)")]
    [InlineData("/tmp/bad;semi")]
    [InlineData("/tmp/bad\u0007bell")]
    public void MacSeatbelt_EscapeSbplString_RejectsInjectionCharacters(string unsafeInput)
    {
        Assert.Throws<ArgumentException>(() => MacSeatbeltSandboxBackend.EscapeSbplString(unsafeInput));
    }

    [Fact]
    public void MacSeatbelt_BuildSeatbeltProfile_EnforcesDenyDefaultCredentialDeniesAndNetworkPin()
    {
        var policyNone = new SandboxPolicy(
            WorkspaceDirectory: "/Users/alice/projects/demo",
            Command: "/usr/bin/env",
            Arguments: [],
            NetworkMode: SandboxNetworkMode.None);

        var profileNone = MacSeatbeltSandboxBackend.BuildSeatbeltProfile(
            policyNone,
            homeDirectory: "/Users/alice",
            tempDirectory: "/private/tmp/locktier-sb-1");

        Assert.Contains("(version 1)", profileNone, StringComparison.Ordinal);
        Assert.Contains("(deny default)", profileNone, StringComparison.Ordinal);
        Assert.Contains("(deny network*)", profileNone, StringComparison.Ordinal);
        Assert.DoesNotContain("allow network-outbound", profileNone, StringComparison.Ordinal);
        Assert.Contains("(subpath \"/Users/alice/projects/demo\")", profileNone, StringComparison.Ordinal);
        Assert.Contains("(subpath \"/private/tmp/locktier-sb-1\")", profileNone, StringComparison.Ordinal);
        Assert.Contains("(subpath \"/Users/alice/.ssh\")", profileNone, StringComparison.Ordinal);
        Assert.Contains("(subpath \"/Users/alice/.aws\")", profileNone, StringComparison.Ordinal);
        Assert.Contains("(subpath \"/Users/alice/.gnupg\")", profileNone, StringComparison.Ordinal);
        Assert.Contains("(subpath \"/Users/alice/.kube\")", profileNone, StringComparison.Ordinal);
        Assert.Contains("(subpath \"/Users/alice/Library/Keychains\")", profileNone, StringComparison.Ordinal);

        var policyGw = policyNone with
        {
            NetworkMode = SandboxNetworkMode.Gateway,
            GatewayUri = new Uri("http://127.0.0.1:8787"),
        };

        var profileGw = MacSeatbeltSandboxBackend.BuildSeatbeltProfile(
            policyGw,
            homeDirectory: "/Users/alice",
            tempDirectory: "/private/tmp/locktier-sb-2");

        Assert.Contains("(deny network*)", profileGw, StringComparison.Ordinal);
        Assert.Contains("(allow network-outbound (remote ip \"localhost:8787\"))", profileGw, StringComparison.Ordinal);
    }

    [Fact]
    public void LinuxBwrap_BuildBwrapArguments_ConstructsSafeArgvWithUnshareNetTmpfsHomeAndSeparator()
    {
        var policy = new SandboxPolicy(
            WorkspaceDirectory: "/home/alice/work/repo",
            Command: "/usr/bin/python3",
            Arguments: ["-c", "print('ok')"],
            NetworkMode: SandboxNetworkMode.None);

        var existingPaths = new HashSet<string>(StringComparer.Ordinal)
        {
            "/usr", "/bin", "/lib", "/lib64", "/etc/ssl",
        };

        var argv = LinuxBwrapSandboxBackend.BuildBwrapArguments(
            policy,
            homeDirectory: "/home/alice",
            pathExists: existingPaths.Contains);

        Assert.Contains("--die-with-parent", argv);
        Assert.Contains("--new-session", argv);
        Assert.Contains("--unshare-pid", argv);
        Assert.Contains("--unshare-ipc", argv);
        Assert.Contains("--unshare-uts", argv);
        Assert.Contains("--unshare-net", argv);

        // No shell wrapper
        Assert.DoesNotContain("/bin/sh", argv);
        Assert.DoesNotContain("sh", argv);
        Assert.DoesNotContain("bash", argv);

        // tmpfs $HOME hides credential dirs
        var homeIdx = -1;
        for (var i = 0; i < argv.Count - 1; i++)
        {
            if (argv[i] == "--tmpfs" && argv[i + 1] == "/home/alice")
            {
                homeIdx = i;
                break;
            }
        }
        Assert.True(homeIdx >= 0, "Expected --tmpfs /home/alice in bwrap arguments.");

        // Workspace bind and chdir
        var bindIdx = -1;
        for (var i = 0; i < argv.Count - 2; i++)
        {
            if (argv[i] == "--bind" && argv[i + 1] == "/home/alice/work/repo" && argv[i + 2] == "/home/alice/work/repo")
            {
                bindIdx = i;
                break;
            }
        }
        Assert.True(bindIdx >= 0, "Expected --bind <workspace> <workspace> in bwrap arguments.");

        // '--' separator immediately precedes child command and verbatim args
        var sepIdx = -1;
        for (var i = 0; i < argv.Count; i++)
        {
            if (argv[i] == "--")
            {
                sepIdx = i;
                break;
            }
        }
        Assert.True(sepIdx >= 0);
        Assert.Equal("/usr/bin/python3", argv[sepIdx + 1]);
        Assert.Equal("-c", argv[sepIdx + 2]);
        Assert.Equal("print('ok')", argv[sepIdx + 3]);
    }

    [Fact]
    public async Task LinuxBwrap_WhenUnavailable_FailsClosedWithExitCode2()
    {
        var resolved = LinuxBwrapSandboxBackend.ResolveBwrapPath(
            fileExists: _ => false,
            isSafeExecutable: _ => false,
            pathEnvOverride: "/usr/local/bin:/usr/bin");
        Assert.Null(resolved);

        var backend = new LinuxBwrapSandboxBackend();
        var policy = new SandboxPolicy(
            WorkspaceDirectory: "/tmp/demo",
            Command: "true",
            Arguments: []);

        var result = await backend.ExecuteAsync(
            policy,
            new Dictionary<string, string>(),
            bwrapPathOverride: string.Empty,
            ct: CancellationToken.None);

        Assert.Equal(2, result.ExitCode);
        Assert.True(result.FailedClosed);
        Assert.False(result.Sandboxed);
    }

    [Theory]
    [InlineData("--unknown-flag")]
    [InlineData("--net invalid -- echo hi")]
    [InlineData("--net gateway -- echo hi")]
    [InlineData("--timeout 0 -- echo hi")]
    [InlineData("--workspace")]
    [InlineData("--")]
    public async Task CliRun_UsageErrors_ReturnExitCode64(string rawArgs)
    {
        var args = rawArgs.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var code = await Program.RunSandboxCommandAsync(args);
        Assert.Equal(64, code);
    }

    [Fact]
    public async Task CliRun_NonLoopbackGatewayUrl_FailsClosedWithExitCode2()
    {
        var tempWorkspace = CreateTempWorkspace();
        try
        {
            var code = await Program.RunSandboxCommandAsync(
            [
                "--workspace", tempWorkspace,
                "--net", "gateway",
                "--gateway-url", "https://evil.example.com:8787",
                "--json",
                "--", "echo", "should-never-run",
            ]);
            Assert.Equal(2, code);
        }
        finally
        {
            CleanupDir(tempWorkspace);
        }
    }

    [Fact]
    public async Task CliRun_CheckMode_EmitsValidJsonAndHumanOutput()
    {
        var runner = new OsNativeSandboxRunner();
        var report = runner.ProbeCapabilities();
        Assert.False(string.IsNullOrWhiteSpace(report.Platform));
        Assert.False(string.IsNullOrWhiteSpace(report.IsolationTier));
        Assert.NotEmpty(report.Details);

        var expectedCode = report.SandboxAvailable ? 0 : 2;
        var json = JsonSerializer.Serialize(report, Program.DeepScanJsonOptions);
        using var doc = JsonDocument.Parse(json);
        Assert.Equal(report.Platform, doc.RootElement.GetProperty("Platform").GetString());
        Assert.Equal(report.SandboxAvailable, doc.RootElement.GetProperty("SandboxAvailable").GetBoolean());

        var actualCode = await Program.RunSandboxCommandAsync(["--check", "--json"], runner);
        Assert.Equal(expectedCode, actualCode);

        var humanCode = await Program.RunSandboxCommandAsync(["--check"], runner);
        Assert.Equal(expectedCode, humanCode);
    }

    [Fact]
    public async Task WindowsBackend_FailClosedWhenTokenRestrictedFails_AndOptInWithAllowJobOnly()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var tempWorkspace = CreateTempWorkspace();
        try
        {
            var backend = new WindowsJobSandboxBackend();
            var basePolicy = new SandboxPolicy(
                WorkspaceDirectory: tempWorkspace,
                Command: "cmd.exe",
                Arguments: ["/c", "exit 0"],
                AllowWindowsJobOnly: false);

            var sanitizedEnv = SandboxPolicyValidator.BuildSanitizedEnvironment(
                SandboxPolicyValidator.CaptureCurrentEnvironment(),
                basePolicy);

            // Without --allow-job-only: MUST fail closed with exit code 2
            var failClosedResult = await backend.ExecuteAsync(
                basePolicy,
                sanitizedEnv,
                forceRestrictedTokenFailure: true,
                ct: CancellationToken.None);

            Assert.Equal(2, failClosedResult.ExitCode);
            Assert.True(failClosedResult.FailedClosed);
            Assert.False(failClosedResult.Sandboxed);
            Assert.Equal(WindowsJobSandboxBackend.TierUnavailable, failClosedResult.IsolationTier);

            // With --allow-job-only: explicitly opts into degraded JobObjectOnly mode
            var degradedPolicy = basePolicy with { AllowWindowsJobOnly = true };
            var degradedResult = await backend.ExecuteAsync(
                degradedPolicy,
                sanitizedEnv,
                forceRestrictedTokenFailure: true,
                ct: CancellationToken.None);

            Assert.Equal(0, degradedResult.ExitCode);
            Assert.True(degradedResult.Sandboxed);
            Assert.False(degradedResult.FailedClosed);
            Assert.Equal(WindowsJobSandboxBackend.TierJobObjectOnly, degradedResult.IsolationTier);
        }
        finally
        {
            CleanupDir(tempWorkspace);
        }
    }

    [Fact]
    public async Task RealExecution_InsideTempWorkspace_ScrubsSecretsAndPreservesVaultPlaceholder()
    {
        var tempWorkspace = CreateTempWorkspace();
        try
        {
            var runner = new OsNativeSandboxRunner();
            var cap = runner.ProbeCapabilities();

            var sourceEnv = SandboxPolicyValidator.CaptureCurrentEnvironment();
            sourceEnv["OPENAI_API_KEY"] = "sk-test-must-be-scrubbed-99999";
            sourceEnv["VAULT_TEST_TOKEN"] = "lt_vault_demo_placeholder";
            sourceEnv["EXPLICIT_ALLOWED_KEY"] = "allowed-secret-ok";

            SandboxPolicy policy;
            if (OperatingSystem.IsWindows())
            {
                // Verify OPENAI_API_KEY is NOT defined, VAULT_TEST_TOKEN IS defined, EXPLICIT_ALLOWED_KEY IS defined.
                policy = new SandboxPolicy(
                    WorkspaceDirectory: tempWorkspace,
                    Command: "cmd.exe",
                    Arguments:
                    [
                        "/c",
                        "if defined OPENAI_API_KEY (exit 11) else if not defined VAULT_TEST_TOKEN (exit 12) else if not defined EXPLICIT_ALLOWED_KEY (exit 13) else (exit 0)",
                    ],
                    AllowedEnvironmentVariables: ["EXPLICIT_ALLOWED_KEY"],
                    Timeout: TimeSpan.FromSeconds(15),
                    AllowWindowsJobOnly: !cap.SandboxAvailable);
            }
            else
            {
                if (!cap.SandboxAvailable)
                {
                    // On hosts without bwrap / sandbox-exec, runner must fail closed with exit code 2.
                    var unavailablePolicy = new SandboxPolicy(
                        WorkspaceDirectory: tempWorkspace,
                        Command: "/bin/true",
                        Arguments: []);
                    var blocked = await runner.RunAsync(unavailablePolicy, sourceEnv, CancellationToken.None);
                    Assert.Equal(2, blocked.ExitCode);
                    Assert.True(blocked.FailedClosed);
                    return;
                }

                policy = new SandboxPolicy(
                    WorkspaceDirectory: tempWorkspace,
                    Command: "/usr/bin/env",
                    Arguments: [],
                    AllowedEnvironmentVariables: ["EXPLICIT_ALLOWED_KEY"],
                    Timeout: TimeSpan.FromSeconds(15));
            }

            var result = await runner.RunAsync(policy, sourceEnv, CancellationToken.None);

            Assert.Equal(0, result.ExitCode);
            Assert.True(result.Sandboxed);
            Assert.False(result.FailedClosed);
            Assert.False(result.TimedOut);
            Assert.NotNull(result.ChildProcessId);
        }
        finally
        {
            CleanupDir(tempWorkspace);
        }
    }

    private static string CreateTempWorkspace()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"locktier-sandbox-test-{Guid.NewGuid():N}");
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
