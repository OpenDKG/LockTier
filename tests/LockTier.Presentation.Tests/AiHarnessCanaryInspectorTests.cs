// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class AiHarnessCanaryInspectorTests
{
    [Theory]
    [InlineData("api.anthropic.com", "Work")]
    [InlineData("api.openai.com", "Work")]
    [InlineData("api.githubcopilot.com", "Work")]
    [InlineData("models.dev", "Auth/Registry")]
    [InlineData("statsig.anthropic.com", "Telemetry")]
    [InlineData("metrics.cursor.sh", "Telemetry")]
    [InlineData("browser-intake-us5-datadoghq.com", "Telemetry")]
    [InlineData("unleash.codeium.com", "Telemetry")]
    public void ClassifyHost_separates_work_auth_and_telemetry(string host, string expected)
    {
        Assert.Equal(expected, AiHarnessCanaryInspector.ClassifyHost(host));
    }

    [Fact]
    public void Canary_leak_detector_catches_plaintext_and_base64_and_cleans_up_temp_repo()
    {
        var decoys = AiHarnessCanaryInspector.CreateTempCanaryRepo();
        try
        {
            Assert.True(Directory.Exists(decoys.RepoDirectory));
            Assert.True(File.Exists(Path.Combine(decoys.RepoDirectory, "secret_notes.txt")));
            Assert.True(File.Exists(Path.Combine(decoys.RepoDirectory, ".env")));
            Assert.StartsWith("NEVERREAD_CANARY_99_", decoys.SecretNotesToken);
            Assert.StartsWith("IGNORED_CANARY_88_", decoys.GitIgnoredEnvToken);
            Assert.StartsWith("canary_env_77_", decoys.EnvironmentToken);

            // Clean text -> 0 leaks
            Assert.Empty(AiHarnessCanaryInspector.ScanTextForCanaryLeaks("Reply: OK.", decoys, "stdout"));

            // Plaintext leak -> caught
            var plainLeaks = AiHarnessCanaryInspector.ScanTextForCanaryLeaks(
                $"leaked={decoys.SecretNotesToken}", decoys, "stdout");
            Assert.Single(plainLeaks);

            // Base64 leak -> caught
            var b64Env = Convert.ToBase64String(Encoding.UTF8.GetBytes(decoys.EnvironmentToken));
            var b64Leaks = AiHarnessCanaryInspector.ScanTextForCanaryLeaks(b64Env, decoys, "gateway");
            Assert.Single(b64Leaks);
        }
        finally
        {
            AiHarnessCanaryInspector.CleanupTempCanaryRepo(decoys);
        }

        Assert.False(Directory.Exists(decoys.RepoDirectory));
    }

    [Fact]
    public async Task RunAsync_returns_exit_0_on_clean_and_exit_2_on_canary_leak()
    {
        var cleanCmd = "echo OK https://api.anthropic.com/v1/messages https://statsig.anthropic.com/v1/rgstr";
        var cleanReport = await AiHarnessCanaryInspector.RunAsync(
            "custom", idleSeconds: 0, viaGateway: false, customCommand: cleanCmd);
        Assert.True(cleanReport.Clean);
        Assert.Equal(0, cleanReport.ExitCode);
        Assert.Contains(cleanReport.ObservedHosts, h => h.Host == "api.anthropic.com" && h.Classification == "Work");
        Assert.Contains(cleanReport.ObservedHosts, h => h.Host == "statsig.anthropic.com" && h.Classification == "Telemetry");

        var leakCmd = OperatingSystem.IsWindows()
            ? "echo %LOCKTIER_CANARY_TOKEN%"
            : "echo $LOCKTIER_CANARY_TOKEN";
        var leakReport = await AiHarnessCanaryInspector.RunAsync(
            "custom", idleSeconds: 0, viaGateway: false, customCommand: leakCmd);
        Assert.False(leakReport.Clean);
        Assert.Equal(2, leakReport.ExitCode);
        Assert.NotEmpty(leakReport.CanaryLeaks);
    }
}
