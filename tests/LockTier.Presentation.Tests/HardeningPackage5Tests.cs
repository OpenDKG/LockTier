// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using System.Text.Json;
using LockTier.Contracts;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class HardeningPackage5Tests : IDisposable
{
    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "locktier-pkg5-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public void FindBundledBinaryCore_DoesNotFallBackToLocalAppDataFromProgramFiles()
    {
        Directory.CreateDirectory(_tempDir);
        var localFallbackDir = Path.Combine(_tempDir, "LocalPrograms");
        Directory.CreateDirectory(localFallbackDir);
        var binaryName = "LockTier.McpGuard.exe";
        var fallbackBinary = Path.Combine(localFallbackDir, binaryName);
        File.WriteAllText(fallbackBinary, "stub");

        var protectedBaseDir = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "LockTier-NonExistent-" + Guid.NewGuid().ToString("N"))
            : "/usr/libexec/locktier-nonexistent-" + Guid.NewGuid().ToString("N");

        var fromProtected = LiteModuleRuntime.FindBundledBinaryCore(
            binaryName,
            installDir: null,
            subDirectory: null,
            baseDir: protectedBaseDir,
            localProgramsDir: localFallbackDir);
        Assert.Null(fromProtected);

        var userBaseDir = Path.Combine(_tempDir, "UserInstall");
        Directory.CreateDirectory(userBaseDir);
        var fromUserDir = LiteModuleRuntime.FindBundledBinaryCore(
            binaryName,
            installDir: null,
            subDirectory: null,
            baseDir: userBaseDir,
            localProgramsDir: localFallbackDir);
        Assert.Equal(fallbackBinary, fromUserDir);
    }

    [Fact]
    public void TryReadValidatedRemoteDkgTokenFile_EnforcesConfigRootSizeAndSingleLine()
    {
        var allowedRoot = Path.Combine(_tempDir, "LockTierConfig");
        var outsideDir = Path.Combine(_tempDir, "Outside");
        Directory.CreateDirectory(allowedRoot);
        Directory.CreateDirectory(outsideDir);

        var validFile = Path.Combine(allowedRoot, "dkg.token");
        File.WriteAllText(validFile, "valid-remote-token-value\n");
        Assert.Equal("valid-remote-token-value", LiteModuleRuntime.TryReadValidatedRemoteDkgTokenFile(validFile, [allowedRoot]));

        var outsideFile = Path.Combine(outsideDir, "dkg.token");
        File.WriteAllText(outsideFile, "outside-token");
        Assert.Null(LiteModuleRuntime.TryReadValidatedRemoteDkgTokenFile(outsideFile, [allowedRoot]));

        var multiLineFile = Path.Combine(allowedRoot, "multiline.token");
        File.WriteAllText(multiLineFile, "line1\nline2\n");
        Assert.Null(LiteModuleRuntime.TryReadValidatedRemoteDkgTokenFile(multiLineFile, [allowedRoot]));

        var oversizedFile = Path.Combine(allowedRoot, "oversized.token");
        File.WriteAllText(oversizedFile, new string('a', 5000));
        Assert.Null(LiteModuleRuntime.TryReadValidatedRemoteDkgTokenFile(oversizedFile, [allowedRoot]));

        var emptyFile = Path.Combine(allowedRoot, "empty.token");
        File.WriteAllText(emptyFile, "   \n");
        Assert.Null(LiteModuleRuntime.TryReadValidatedRemoteDkgTokenFile(emptyFile, [allowedRoot]));
    }

    [Fact]
    public void SensitiveTextRedactor_RedactsColonPrecededUnixPathsCgnatAndPrivateIpv6WhilePreservingUrls()
    {
        var input = "PATH=/usr/bin:/home/alice/secret cwd:/Users/bob/key url=https://example.com/api/v1/status cgnat=100.64.10.20 ll=fe80::1%eth0 ula=fd12:3456::9 pub=2001:db8::1";
        var redacted = SensitiveTextRedactor.Redact(input, 2000);

        Assert.DoesNotContain("/home/alice/secret", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("/Users/bob/key", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("/usr/bin", redacted, StringComparison.Ordinal);
        Assert.Contains("https://example.com/api/v1/status", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("100.64.10.20", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("fe80::1", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("fd12:3456::9", redacted, StringComparison.Ordinal);
        Assert.Contains("2001:db8::1", redacted, StringComparison.Ordinal);
    }

    [Fact]
    public void OptionalModuleInstaller_InstallDkgAndWait_BlockedWhenStrictOfflineActive()
    {
        var previous = Environment.GetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable);
        Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, "1");
        try
        {
            var installer = new OptionalModuleInstaller();
            string? logged = null;
            var ok = installer.InstallDkgAndWait(msg => logged = msg);

            Assert.False(ok);
            Assert.NotNull(logged);
            Assert.Contains("Strict Offline Mode", logged, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, previous);
        }
    }

    [Fact]
    public void McpStdioWrapperGuard_InspectsResourcesReadAndPromptsGetForProtectedPaths()
    {
        Directory.CreateDirectory(_tempDir);
        var guard = new McpStdioWrapperGuard(stateDirectory: _tempDir);

        using (var sshRead = JsonDocument.Parse("""{"uri":"file:///home/alice/.ssh/id_rsa"}"""))
        {
            var decision = guard.EvaluateResourceOrPromptRequest("srv", "resources/read", sshRead.RootElement);
            Assert.False(decision.Allowed);
            Assert.Equal("LT-MCP-PROTECTED-RESOURCE", decision.RuleId);
        }

        using (var awsRead = JsonDocument.Parse("""{"uri":"file:///C:/Users/alice/.aws/credentials"}"""))
        {
            var decision = guard.EvaluateResourceOrPromptRequest("srv", "resources/read", awsRead.RootElement);
            Assert.False(decision.Allowed);
            Assert.Equal("LT-MCP-PROTECTED-RESOURCE", decision.RuleId);
        }

        using (var promptEnv = JsonDocument.Parse("""{"name":"summarize","arguments":{"path":"/workspace/app/.env"}}"""))
        {
            var decision = guard.EvaluateResourceOrPromptRequest("srv", "prompts/get", promptEnv.RootElement);
            Assert.False(decision.Allowed);
            Assert.Equal("LT-MCP-PROTECTED-RESOURCE", decision.RuleId);
        }

        using (var safeRead = JsonDocument.Parse("""{"uri":"file:///workspace/docs/guide.md"}"""))
        {
            var decision = guard.EvaluateResourceOrPromptRequest("srv", "resources/read", safeRead.RootElement);
            Assert.True(decision.Allowed);
        }
    }
}
