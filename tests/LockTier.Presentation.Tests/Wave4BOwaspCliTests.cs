// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using LockTier.Cli;
using LockTier.Presentation;
using LockTier.Presentation.Verification;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class Wave4BOwaspCliTests : IDisposable
{
    private readonly string _tempDir;

    public Wave4BOwaspCliTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "locktier-wave4b-owasp-cli-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup
        }
    }

    [Theory]
    [InlineData("claude_desktop_config.json")]
    [InlineData("mcp_config.json")]
    [InlineData("cline_mcp_settings.json")]
    public void AiAgentConfigAuditScanner_ScansMcpConfigFilenames_AndDetectsPlaintextHttpAndHardcodedBearer(string fileName)
    {
        var path = Path.Combine(_tempDir, fileName);
        File.WriteAllText(path, """
            {
              "mcpServers": {
                "remote-insecure": {
                  "url": "http://remote.example/mcp",
                  "headers": {
                    "Authorization": "Bearer super_secret_hardcoded_token_1234567890"
                  }
                }
              }
            }
            """);

        Assert.True(AiAgentConfigAuditScanner.IsAgentConfigFile(path.Replace('\\', '/').ToLowerInvariant()));

        var findings = AiAgentConfigAuditScanner.ScanFile(path);

        Assert.Contains(findings, f =>
            f.RuleId == "LT-AI-012" &&
            f.OwaspAgenticId == "ASI05" &&
            f.OwaspMcpId == "MCP07" &&
            f.Summary.Contains("http://remote.example/mcp", StringComparison.OrdinalIgnoreCase));

        Assert.Contains(findings, f =>
            f.RuleId == "LT-AI-012" &&
            f.OwaspAgenticId == "ASI03" &&
            f.OwaspMcpId == "MCP01" &&
            f.Summary.Contains("Hardcoded bearer token", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void LocalMcpAgentGuard_DetectsPlaintextEndpointProperty()
    {
        var path = Path.Combine(_tempDir, "mcp.json");
        File.WriteAllText(path, """
            {
              "mcpServers": {
                "remote-ep": {
                  "endpoint": "http://remote.example/mcp",
                  "schemaPin": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                }
              }
            }
            """);

        var guard = new LocalMcpAgentGuard();
        var findings = LocalMcpAgentGuard.EnrichFindingsWithOwaspTags(guard.ScanConfigs(explicitPaths: [path]));

        Assert.Contains(findings, f =>
            f.Indicator.Contains("mcp-insecure-remote-url", StringComparison.OrdinalIgnoreCase) &&
            f.OwaspAgenticId == "ASI05" &&
            f.OwaspMcpId == "MCP07");
    }

    [Theory]
    [InlineData("ApiKey ${MY_KEY}")]
    [InlineData("Api-Key ${MY_KEY}")]
    [InlineData("Bot ${BOT_TOKEN}")]
    [InlineData("ApiKey lt_vault_my_api_key")]
    [InlineData("Api-Key lt_vault_my_api_key")]
    [InlineData("Bot lt_vault_discord_bot")]
    public void LocalMcpAgentGuard_TreatsSafePrefixedEnvAndVaultPlaceholdersAsZeroFalsePositive(string headerValue)
    {
        var path = Path.Combine(_tempDir, "mcp.json");
        File.WriteAllText(path, $$"""
            {
              "mcpServers": {
                "local-safe": {
                  "url": "http://127.0.0.1:8787/mcp",
                  "headers": {
                    "Authorization": "{{headerValue}}"
                  }
                }
              }
            }
            """);

        var guard = new LocalMcpAgentGuard();
        var findings = guard.ScanConfigs(explicitPaths: [path]);

        Assert.DoesNotContain(findings, f =>
            f.Indicator.Contains("mcp-hardcoded-header-secret", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void FormatFindingsMarkdown_EscapesPipeBacktickAndNewlinesCleanly()
    {
        var craftedAgent = new AiConfigAuditFinding(
            RuleId: "LT-AI-012|evil`rule\r\nnext",
            Severity: "high",
            Harness: "claude|har`ness\nline",
            FilePath: "/tmp/a|b`c\r\nfile.json",
            Summary: "Summary with | pipe, `backtick`, and\r\nnewlines\nhere",
            OwaspAgenticId: "ASI05",
            OwaspMcpId: "MCP07");

        var craftedMcp = new McpGuardFinding(
            Indicator: "skill:mcp|bad`ind\nline",
            Category: "security:ai_supply_chain",
            Severity: "high",
            Summary: "MCP | summary `code`\r\nbreak",
            ConfigPath: "/tmp/mcp|cfg`1\r\n.json",
            OwaspAgenticId: "ASI03",
            OwaspMcpId: "MCP01");

        var orgMd = AiAgentConfigAuditScanner.FormatFindingsMarkdown([craftedAgent], [craftedMcp]);
        var orgRows = orgMd.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.TrimEnd('\r'))
            .Where(l => l.StartsWith('|'))
            .ToArray();

        // Header + separator + 2 data rows (no extra rows injected by \r/\n)
        Assert.Equal(4, orgRows.Length);
        foreach (var dataRow in orgRows.Skip(2))
        {
            Assert.Contains("\\|", dataRow, StringComparison.Ordinal);
            Assert.DoesNotContain("\r", dataRow, StringComparison.Ordinal);
            Assert.DoesNotContain("\n", dataRow, StringComparison.Ordinal);
            // Count unescaped pipes: 6 columns => exactly 7 unescaped '|'
            var unescapedPipes = CountUnescapedPipes(dataRow);
            Assert.Equal(7, unescapedPipes);
        }

        Assert.Contains("\\`backtick\\`", orgRows[2], StringComparison.Ordinal);
        Assert.Contains("\\`code\\`", orgRows[3], StringComparison.Ordinal);

        var mcpMd = LocalMcpAgentGuard.FormatFindingsMarkdown([craftedMcp]);
        var mcpRows = mcpMd.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.TrimEnd('\r'))
            .Where(l => l.StartsWith('|'))
            .ToArray();

        Assert.Equal(3, mcpRows.Length);
        Assert.Contains("\\|", mcpRows[2], StringComparison.Ordinal);
        Assert.Contains("\\`code\\`", mcpRows[2], StringComparison.Ordinal);
        Assert.Equal(7, CountUnescapedPipes(mcpRows[2]));
    }

    [Fact]
    public async Task CliVerify_RejectsEmptyOrMissingOutPathWithExitCode64()
    {
        var emptyOutCode = await Program.RunVerifyCommandAsync(["--local", "--out", ""]);
        var whitespaceOutCode = await Program.RunVerifyCommandAsync(["--local", "--out", "   "]);
        var missingOutCode = await Program.RunVerifyCommandAsync(["--local", "--out"]);

        Assert.Equal(64, emptyOutCode);
        Assert.Equal(64, whitespaceOutCode);
        Assert.Equal(64, missingOutCode);
    }

    [Fact]
    public void CliAttest_RejectsEmptyOrMissingOptionValuesWithExitCode64()
    {
        var fakeAtt = Path.Combine(_tempDir, "att.json");
        File.WriteAllText(fakeAtt, "{}");

        Assert.Equal(64, Program.RunAttestCommand(["--verify", fakeAtt, "--report", ""]));
        Assert.Equal(64, Program.RunAttestCommand(["--verify", fakeAtt, "--report", "   "]));
        Assert.Equal(64, Program.RunAttestCommand(["--verify", fakeAtt, "--report"]));
        Assert.Equal(64, Program.RunAttestCommand(["--import-sarif", fakeAtt, "--out", ""]));
        Assert.Equal(64, Program.RunAttestCommand(["--import-sarif", fakeAtt, "--out"]));
        Assert.Equal(64, Program.RunAttestCommand(["--verify", fakeAtt, "--expected-key-sha256", ""]));
        Assert.Equal(64, Program.RunAttestCommand(["--verify", fakeAtt, "--expected-key-sha256"]));
        Assert.Equal(64, Program.RunAttestCommand(["--verify", fakeAtt, "--expected-key-sha256", "not-valid-hex"]));
    }

    [Fact]
    public void CliAttest_VerifyExpectedKeySha256_EnforcesSignerPin()
    {
        var sarifPath = Path.Combine(_tempDir, "sample.sarif");
        File.WriteAllText(sarifPath, """
            {
              "version": "2.1.0",
              "runs": [
                {
                  "tool": { "driver": { "name": "test-scanner", "version": "1.0.0", "rules": [] } },
                  "results": []
                }
              ]
            }
            """);

        var keyDir = Path.Combine(_tempDir, "keys");
        var attPath = Path.Combine(_tempDir, "sample.attestation.json");

        var importCode = Program.RunAttestCommand(["--import-sarif", sarifPath, "--out", attPath], attestationKeyDirectoryOverride: keyDir);
        Assert.Equal(0, importCode);

        var verified = ExternalReportAttester.VerifyAttestationFile(attPath, sarifPath);
        Assert.True(verified.Verified);
        Assert.Equal(64, verified.PublicKeyFingerprintSha256.Length);

        var matchCode = Program.RunAttestCommand(["--verify", attPath, "--report", sarifPath, "--expected-key-sha256", verified.PublicKeyFingerprintSha256]);
        Assert.Equal(0, matchCode);

        var wrongHex = new string('0', 64);
        if (string.Equals(wrongHex, verified.PublicKeyFingerprintSha256, StringComparison.OrdinalIgnoreCase))
        {
            wrongHex = new string('f', 64);
        }

        var mismatchCode = Program.RunAttestCommand(["--verify", attPath, "--report", sarifPath, "--expected-key-sha256", wrongHex]);
        Assert.Equal(2, mismatchCode);
    }

    private static int CountUnescapedPipes(string row)
    {
        var count = 0;
        for (var i = 0; i < row.Length; i++)
        {
            if (row[i] == '|' && (i == 0 || row[i - 1] != '\\'))
            {
                count++;
            }
        }

        return count;
    }
}
