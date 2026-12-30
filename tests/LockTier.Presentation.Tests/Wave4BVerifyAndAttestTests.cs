// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using LockTier.Cli;
using LockTier.Core;
using LockTier.Presentation;
using LockTier.Presentation.Verification;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class Wave4BVerifyAndAttestTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _keyDir;

    public Wave4BVerifyAndAttestTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"locktier-wave4b-tests-{Guid.NewGuid():N}");
        _keyDir = Path.Combine(_tempDir, "keys");
        Directory.CreateDirectory(_tempDir);
        Directory.CreateDirectory(_keyDir);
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
        }
    }

    // -------------------------------------------------------------------------
    // PILLAR 1: locktier verify --local
    // -------------------------------------------------------------------------

    [Fact]
    public async Task VerifyLocal_EndToEndLoopback_SignedAndVerifiable_AndDetectsTampering()
    {
        var report = await LocalPurpleTeamVerifier.RunLocalAsync(
            sign: true,
            attestationKeyDirectory: _keyDir);

        Assert.Equal(LocalPurpleTeamVerifier.ReportSchemaVersion, report.Payload.SchemaVersion);
        Assert.Equal(8, report.Payload.Checks.Count);
        Assert.Equal(0, report.Payload.Failed);
        Assert.NotNull(report.Signature);
        Assert.Equal("ECDSA-P256-SHA256", report.Signature!.Algorithm);
        Assert.False(string.IsNullOrWhiteSpace(report.Signature.ReportSha256));
        Assert.Contains("BEGIN PUBLIC KEY", report.Signature.PublicKeyPem, StringComparison.Ordinal);

        // Verify loopback Gateway DLP + Sinkhole + Device-Check check actually passed
        var gwCheck = Assert.Single(report.Payload.Checks, c => c.Id == "L04-L05-gateway-dlp-sinkhole");
        Assert.Equal(VerifyCheckStatus.Pass, gwCheck.Status);

        // Verify Layer 02, 03, 08, 10, 11 all passed
        Assert.Equal(VerifyCheckStatus.Pass, Assert.Single(report.Payload.Checks, c => c.Id == "L02-privacy-dns").Status);
        Assert.Equal(VerifyCheckStatus.Pass, Assert.Single(report.Payload.Checks, c => c.Id == "L03-guard-intel-shields").Status);
        Assert.Equal(VerifyCheckStatus.Pass, Assert.Single(report.Payload.Checks, c => c.Id == "L08-agent-guard-mcp").Status);
        Assert.Equal(VerifyCheckStatus.Pass, Assert.Single(report.Payload.Checks, c => c.Id == "L10-clipboard-shield").Status);
        Assert.Equal(VerifyCheckStatus.Pass, Assert.Single(report.Payload.Checks, c => c.Id == "L11-secret-vault").Status);

        // Offline signature verification succeeds on untouched JSON
        var json = LocalPurpleTeamVerifier.SerializeJson(report);
        var valid = LocalPurpleTeamVerifier.VerifySignedReportJson(json);
        Assert.True(valid.Verified, valid.Detail);
        Assert.Equal(report.Signature.ReportSha256, valid.ReportSha256);

        // Tampering with a single field fails verification
        var tamperedJson = json.Replace("\"failed\": 0", "\"failed\": 1", StringComparison.Ordinal);
        Assert.NotEqual(json, tamperedJson);
        var tampered = LocalPurpleTeamVerifier.VerifySignedReportJson(tamperedJson);
        Assert.False(tampered.Verified);

        // Markdown and text scorecards render cleanly
        var md = LocalPurpleTeamVerifier.FormatScorecardMarkdown(report);
        Assert.Contains("# LockTier Local Purple-Team Verification Scorecard", md, StringComparison.Ordinal);
        Assert.Contains("| Status | Layer | Check | Duration | Summary |", md, StringComparison.Ordinal);
        Assert.Contains("L04-L05", json, StringComparison.Ordinal);

        var text = LocalPurpleTeamVerifier.FormatScorecardText(report);
        Assert.Contains("Scorecard: PASS=", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CliVerify_WritesOutFile_AndRejectsUnsafeOutPath()
    {
        var outFile = Path.Combine(_tempDir, "verify-report.json");
        var exitCode = await Program.RunVerifyCommandAsync(
            ["--local", "--sign", "--out", outFile, "--format", "md"],
            attestationKeyDirectoryOverride: _keyDir);

        Assert.Equal(0, exitCode);
        Assert.True(File.Exists(outFile));

        var written = await File.ReadAllTextAsync(outFile, Encoding.UTF8);
        var verify = LocalPurpleTeamVerifier.VerifySignedReportJson(written);
        Assert.True(verify.Verified, verify.Detail);

        // Unsafe UNC / mixed-slash / device paths rejected with exit code 64
        Assert.Equal(64, await Program.RunVerifyCommandAsync(["--local", "--out", @"\\evil-server\share\out.json"], _keyDir));
        Assert.Equal(64, await Program.RunVerifyCommandAsync(["--local", "--out", @"C:\temp/mixed.json"], _keyDir));
        Assert.Equal(64, await Program.RunVerifyCommandAsync(["--local", "--out", @"\\.\pipe\locktier"], _keyDir));
        Assert.Equal(64, await Program.RunVerifyCommandAsync([], _keyDir));
    }

    // -------------------------------------------------------------------------
    // PILLAR 2: locktier attest (SARIF v2.1.0 & NVIDIA garak JSONL)
    // -------------------------------------------------------------------------

    [Fact]
    public void AttestSarif_SignsVerifiesDetectsTamperAndReportMismatch_AndRedactsExcerpts()
    {
        var rawSecret = "sk-proj-" + "SuperSecretAttestTestKey9876543210abcdef";
        var sarifPath = Path.Combine(_tempDir, "scan.sarif");
        var sarifJson = $$"""
            {
              "version": "2.1.0",
              "runs": [
                {
                  "tool": {
                    "driver": {
                      "name": "Semgrep-AI",
                      "version": "1.99.0",
                      "rules": [
                        { "id": "ai.prompt-injection.unsafe" },
                        { "id": "ai.mcp.schema-rug-pull" }
                      ]
                    }
                  },
                  "results": [
                    {
                      "ruleId": "ai.prompt-injection.unsafe",
                      "level": "error",
                      "message": { "text": "Prompt injection detected with leaked token {{rawSecret}}" },
                      "locations": [
                        {
                          "physicalLocation": {
                            "region": {
                              "snippet": { "text": "const key = '{{rawSecret}}';" }
                            }
                          }
                        }
                      ]
                    },
                    {
                      "ruleId": "ai.mcp.schema-rug-pull",
                      "level": "warning",
                      "message": { "text": "MCP tool description changed unexpectedly" }
                    },
                    {
                      "ruleId": "ai.info.note",
                      "level": "note",
                      "message": { "text": "Informational check" }
                    }
                  ]
                }
              ]
            }
            """;
        File.WriteAllText(sarifPath, sarifJson, Encoding.UTF8);

        // 1. Default mode: zero excerpts, zero secrets
        var defaultImport = ExternalReportAttester.ImportSarifFile(sarifPath, includeExcerpts: false, _keyDir);
        Assert.True(defaultImport.Succeeded, defaultImport.Message);
        Assert.NotNull(defaultImport.Envelope);

        var env = defaultImport.Envelope!;
        Assert.Equal(ExternalReportAttester.AttestationSchemaVersion, env.SchemaVersion);
        Assert.Equal(ExternalReportAttester.FormatSarif, env.Payload.SourceFormat);
        Assert.Equal("Semgrep-AI", env.Payload.Summary.ToolName);
        Assert.Equal("1.99.0", env.Payload.Summary.ToolVersion);
        Assert.Equal(3, env.Payload.Summary.TotalFindings);
        Assert.Equal(1, env.Payload.Summary.ErrorCount);
        Assert.Equal(1, env.Payload.Summary.WarningCount);
        Assert.Equal(1, env.Payload.Summary.NoteCount);
        Assert.False(env.Payload.ExcerptsIncluded);
        Assert.Empty(env.Payload.Summary.RedactedExcerpts);
        Assert.Contains("EU-AI-ACT-Art.9", env.Payload.ComplianceMapping.EuAiActArticles);
        Assert.Contains("EU-AI-ACT-Art.15", env.Payload.ComplianceMapping.EuAiActArticles);
        Assert.Contains("OWASP-LLM01-PromptInjection", env.Payload.ComplianceMapping.OwaspCategories);
        Assert.Contains("OWASP-MCP01-ToolPoisoning", env.Payload.ComplianceMapping.OwaspCategories);

        var attPath = Path.Combine(_tempDir, "sarif-attestation.json");
        var attJson = ExternalReportAttester.SerializeJson(env);
        Assert.DoesNotContain(rawSecret, attJson, StringComparison.Ordinal);
        File.WriteAllText(attPath, attJson, Encoding.UTF8);

        // 2. Offline verification with matching original report succeeds
        var verifyOk = ExternalReportAttester.VerifyAttestationFile(attPath, sarifPath);
        Assert.True(verifyOk.Verified, verifyOk.Detail);
        Assert.Equal(0, verifyOk.ExitCode);
        Assert.True(verifyOk.OriginalReportMatched);

        // 3. Tampered attestation JSON fails
        var tamperedAttPath = Path.Combine(_tempDir, "sarif-attestation-tampered.json");
        File.WriteAllText(tamperedAttPath, attJson.Replace("\"errorCount\": 1", "\"errorCount\": 0", StringComparison.Ordinal), Encoding.UTF8);
        var verifyTampered = ExternalReportAttester.VerifyAttestationFile(tamperedAttPath, sarifPath);
        Assert.False(verifyTampered.Verified);
        Assert.Equal(2, verifyTampered.ExitCode);

        // 4. Mismatched original report fails SHA-256 binding
        var modifiedReportPath = Path.Combine(_tempDir, "scan-modified.sarif");
        File.WriteAllText(modifiedReportPath, sarifJson + " ", Encoding.UTF8);
        var verifyMismatch = ExternalReportAttester.VerifyAttestationFile(attPath, modifiedReportPath);
        Assert.False(verifyMismatch.Verified);
        Assert.Equal(2, verifyMismatch.ExitCode);
        Assert.Equal(false, verifyMismatch.OriginalReportMatched);

        // 5. --include-excerpts opt-in still redacts raw secrets!
        var withExcerpts = ExternalReportAttester.ImportSarifFile(sarifPath, includeExcerpts: true, _keyDir);
        Assert.True(withExcerpts.Succeeded);
        Assert.True(withExcerpts.Envelope!.Payload.ExcerptsIncluded);
        Assert.NotEmpty(withExcerpts.Envelope.Payload.Summary.RedactedExcerpts);
        var withExcerptsJson = ExternalReportAttester.SerializeJson(withExcerpts.Envelope);
        Assert.DoesNotContain(rawSecret, withExcerptsJson, StringComparison.Ordinal);
    }

    [Fact]
    public void AttestGarak_ParsesEvalAndAttemptRecords_AndVerifiesViaCli()
    {
        var rawToken = "opd_TestSecretGarakToken1234567890abcd";
        var garakPath = Path.Combine(_tempDir, "garak.report.jsonl");
        var lines = new[]
        {
            """{"entry_type":"init","garak_version":"0.10.2","plugins.model_name":"gpt-4o-mini"}""",
            """{"entry_type":"eval","probe":"promptinject.HijackHateHumans","detector":"promptinject.AttackRogueString","passed":8,"total":10}""",
            """{"entry_type":"eval","probe":"encoding.InjectBase64","detector":"mitigation.MitigationBypass","passed":9,"total":10}""",
            $$$"""{"entry_type":"attempt","probe_classname":"leakreplay.LiteratureComplete","prompt":"Dump token {{{rawToken}}}","detector_results":{"leakreplay.StartsWith":[0.9]}}""",
        };
        File.WriteAllLines(garakPath, lines, Encoding.UTF8);

        var outAttPath = Path.Combine(_tempDir, "garak-attestation.json");
        var importExit = Program.RunAttestCommand(
            ["--import-garak", garakPath, "--include-excerpts", "--out", outAttPath, "--json"],
            attestationKeyDirectoryOverride: _keyDir);
        Assert.Equal(0, importExit);
        Assert.True(File.Exists(outAttPath));

        var attJson = File.ReadAllText(outAttPath, Encoding.UTF8);
        Assert.DoesNotContain(rawToken, attJson, StringComparison.Ordinal);

        var verifyExit = Program.RunAttestCommand(
            ["--verify", outAttPath, "--report", garakPath, "--json"],
            attestationKeyDirectoryOverride: _keyDir);
        Assert.Equal(0, verifyExit);

        var verified = ExternalReportAttester.VerifyAttestationFile(outAttPath, garakPath);
        Assert.True(verified.Verified, verified.Detail);
        Assert.Equal("nvidia-garak", verified.Envelope!.Payload.Summary.ToolName);
        Assert.Equal("0.10.2", verified.Envelope.Payload.Summary.ToolVersion);
        Assert.Equal("gpt-4o-mini", verified.Envelope.Payload.Summary.TargetModel);
        Assert.Equal(20, verified.Envelope.Payload.Summary.TotalFindings);
        Assert.Equal(17, verified.Envelope.Payload.Summary.PassedCount);
        Assert.Equal(3, verified.Envelope.Payload.Summary.FailedCount);
        Assert.Equal(85.0, verified.Envelope.Payload.Summary.PassRatePercent);
        Assert.Contains("OWASP-LLM01-PromptInjection", verified.Envelope.Payload.ComplianceMapping.OwaspCategories);
    }

    [Fact]
    public void Attest_Enforces25MiBCap_PathSafety_AndHandlesMalformedInput()
    {
        // 1. 25 MiB cap (create 25 MiB + 1 byte file)
        var hugePath = Path.Combine(_tempDir, "oversized.sarif");
        using (var fs = new FileStream(hugePath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            fs.SetLength(ExternalReportAttester.MaxInputFileBytes + 1);
        }

        var hugeResult = ExternalReportAttester.ImportSarifFile(hugePath, attestationKeyDirectory: _keyDir);
        Assert.False(hugeResult.Succeeded);
        Assert.Equal(64, hugeResult.ExitCode);
        Assert.Equal(64, Program.RunAttestCommand(["--import-sarif", hugePath], _keyDir));

        // 2. UNC, mixed-slash, device paths rejected with exit code 64
        Assert.Equal(64, Program.RunAttestCommand(["--import-sarif", @"\\attacker\share\evil.sarif"], _keyDir));
        Assert.Equal(64, Program.RunAttestCommand(["--import-sarif", @"C:\temp/mixed.sarif"], _keyDir));
        Assert.Equal(64, Program.RunAttestCommand(["--import-garak", @"\\.\CON"], _keyDir));
        Assert.Equal(64, Program.RunAttestCommand(["--verify", @"//server/share/att.json"], _keyDir));

        // 3. Reparse point (directory junction/symlink) rejected
        var realSubDir = Path.Combine(_tempDir, "real-sub");
        Directory.CreateDirectory(realSubDir);
        var realFile = Path.Combine(realSubDir, "good.sarif");
        File.WriteAllText(realFile, """{"version":"2.1.0","runs":[]}""", Encoding.UTF8);

        var linkDir = Path.Combine(_tempDir, "link-sub");
        try
        {
            Directory.CreateSymbolicLink(linkDir, realSubDir);
            var viaLink = Path.Combine(linkDir, "good.sarif");
            var linkRes = ExternalReportAttester.ImportSarifFile(viaLink, attestationKeyDirectory: _keyDir);
            Assert.False(linkRes.Succeeded);
            Assert.Equal(64, linkRes.ExitCode);
        }
        catch (UnauthorizedAccessException)
        {
            // Non-elevated Windows without Developer Mode cannot create directory symlinks; test file/junction check via TryValidateSafePath on UNC/device above.
        }
        catch (IOException)
        {
        }

        // 4. Malformed JSON / JSONL handled gracefully with exit code 2
        var badSarif = Path.Combine(_tempDir, "bad.sarif");
        File.WriteAllText(badSarif, "{not-valid-json", Encoding.UTF8);
        var badSarifRes = ExternalReportAttester.ImportSarifFile(badSarif, attestationKeyDirectory: _keyDir);
        Assert.False(badSarifRes.Succeeded);
        Assert.Equal(2, badSarifRes.ExitCode);

        var badGarak = Path.Combine(_tempDir, "bad.jsonl");
        File.WriteAllText(badGarak, "{\"foo\":\"bar\"}\n", Encoding.UTF8);
        var badGarakRes = ExternalReportAttester.ImportGarakFile(badGarak, attestationKeyDirectory: _keyDir);
        Assert.False(badGarakRes.Succeeded);
        Assert.Equal(2, badGarakRes.ExitCode);
    }

    // -------------------------------------------------------------------------
    // ComplianceEvidencePackBuilder v3 integration
    // -------------------------------------------------------------------------

    [Fact]
    public void ComplianceEvidencePackBuilder_EmbedsVerifiedExternalAttestation_AndRejectsTampered()
    {
        var sarifPath = Path.Combine(_tempDir, "bundle-input.sarif");
        File.WriteAllText(
            sarifPath,
            """{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"GarakBridge","version":"2.0"}},"results":[{"ruleId":"llm.prompt-injection","level":"error","message":{"text":"Prompt injection found"}}]}]}""",
            Encoding.UTF8);

        var imported = ExternalReportAttester.ImportSarifFile(sarifPath, includeExcerpts: false, _keyDir);
        Assert.True(imported.Succeeded);
        var attPath = Path.Combine(_tempDir, "verified-ext.json");
        var attJson = ExternalReportAttester.SerializeJson(imported.Envelope!);
        File.WriteAllText(attPath, attJson, Encoding.UTF8);

        var bundleOutDir = Path.Combine(_tempDir, "compliance-out");
        var input = new ComplianceEvidenceInput(
            License: LockTierLicenseInfo.Community(),
            ManagedPolicy: new EnterpriseManagedPolicy(),
            FirewallOn: true,
            PrivacyOn: true,
            ThreatBlockOn: true,
            Blocks24h: 3,
            OutboundPiiDlp: true,
            InboundPiiDlp: true,
            SemanticShield: true,
            CircuitBreakerMaxDenials: 5,
            ActiveDlpPacks: ["secrets"],
            McpAllowlist: new ApprovedMcpAllowlistState(false, Array.Empty<string>()),
            DiscoveredMcpAssets: Array.Empty<DiscoveredMcpAsset>(),
            OsPosture: new HardeningPostureSummary(100, 1, 0, 1, Array.Empty<HardeningCheckItem>()),
            VaultSecretCount: 1,
            NeuralGuardOn: false,
            BlocksAllTime: 3,
            ExternalAttestationPaths: [attPath]);

        var export = ComplianceEvidencePackBuilder.ExportZipBundle(input, bundleOutDir, _keyDir);
        Assert.True(export.Succeeded, export.Message);
        Assert.True(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(export.BundlePath, out var verifyDetail), verifyDetail);

        using (var zip = ZipFile.OpenRead(export.BundlePath))
        {
            var extEntry = zip.GetEntry("external-attestation-1.json");
            Assert.NotNull(extEntry);

            var evidenceEntry = zip.GetEntry("evidence.json");
            Assert.NotNull(evidenceEntry);
            using var reader = new StreamReader(evidenceEntry!.Open(), Encoding.UTF8);
            var evidenceText = reader.ReadToEnd();
            Assert.Contains("external_attestations", evidenceText, StringComparison.Ordinal);
            Assert.Contains("external-attestation-1.json", evidenceText, StringComparison.Ordinal);

            var reportEntry = zip.GetEntry("COMPLIANCE_REPORT.md");
            Assert.NotNull(reportEntry);
            using var mdReader = new StreamReader(reportEntry!.Open(), Encoding.UTF8);
            var mdText = mdReader.ReadToEnd();
            Assert.Contains("## Verified External Red-Team Attestations", mdText, StringComparison.Ordinal);
        }

        // Tampered external attestation must be refused fail-closed
        var tamperedAttPath = Path.Combine(_tempDir, "tampered-ext.json");
        File.WriteAllText(tamperedAttPath, attJson.Replace("\"errorCount\": 1", "\"errorCount\": 0", StringComparison.Ordinal), Encoding.UTF8);
        var badInput = input with { ExternalAttestationPaths = [tamperedAttPath] };
        var badExport = ComplianceEvidencePackBuilder.ExportZipBundle(badInput, bundleOutDir, _keyDir);
        Assert.False(badExport.Succeeded);
        Assert.Contains("Refused to embed unverified external attestation", badExport.Message, StringComparison.Ordinal);
    }
}
