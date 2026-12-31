// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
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

    // -------------------------------------------------------------------------
    // Wave 4B Hardening Regression Tests (P0 / P1 / P2)
    // -------------------------------------------------------------------------

    [Fact]
    public async Task VerifySignedReport_RejectsUnmappedFields_DuplicateKeys_NullRequiredFields_AndUnsafePem()
    {
        var report = await LocalPurpleTeamVerifier.RunLocalAsync(sign: true, attestationKeyDirectory: _keyDir);
        var validJson = LocalPurpleTeamVerifier.SerializeJson(report);

        // 1. Unmapped JSON field at root and nested object rejected
        var unmappedRoot = validJson.TrimEnd();
        unmappedRoot = unmappedRoot[..^1] + ", \"injectedField\": \"evil\" }";
        var unmappedRes = LocalPurpleTeamVerifier.VerifySignedReportJson(unmappedRoot);
        Assert.False(unmappedRes.Verified);

        var unmappedNested = validJson.Replace(
            "\"mode\": \"local\",",
            "\"mode\": \"local\", \"smuggled\": true,",
            StringComparison.Ordinal);
        Assert.False(LocalPurpleTeamVerifier.VerifySignedReportJson(unmappedNested).Verified);

        // 2. Duplicate JSON keys rejected
        var dupKeyJson = validJson.Replace(
            "\"failed\": 0,",
            "\"failed\": 1, \"failed\": 0,",
            StringComparison.Ordinal);
        var dupRes = LocalPurpleTeamVerifier.VerifySignedReportJson(dupKeyJson);
        Assert.False(dupRes.Verified);
        Assert.Contains("duplicate", dupRes.Detail, StringComparison.OrdinalIgnoreCase);

        // 3. Null required fields rejected cleanly (no NullReferenceException)
        var nullPayload = """{"payload":null,"signature":null}""";
        Assert.False(LocalPurpleTeamVerifier.VerifySignedReportJson(nullPayload).Verified);

        var nullChecks = validJson.Replace(
            "\"checks\": [",
            "\"checks\": null, \"_ignored\": [",
            StringComparison.Ordinal);
        Assert.False(LocalPurpleTeamVerifier.VerifySignedReportJson(nullChecks).Verified);

        // 4. Missing/empty publicKeySha256 rejected (mandatory)
        var emptyPubSha = validJson.Replace(
            $"\"publicKeySha256\": \"{report.Signature!.PublicKeySha256}\"",
            "\"publicKeySha256\": \"\"",
            StringComparison.Ordinal);
        Assert.False(LocalPurpleTeamVerifier.VerifySignedReportJson(emptyPubSha).Verified);

        // 5. Strict PEM rejects PRIVATE KEY and trailing junk outside PEM block
        using var tmpKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var privPemEscaped = JsonEncodedText.Encode(tmpKey.ExportPkcs8PrivateKeyPem()).ToString();
        var origPubPemEscaped = JsonEncodedText.Encode(report.Signature.PublicKeyPem).ToString();

        var privateKeyJson = validJson.Replace(origPubPemEscaped, privPemEscaped, StringComparison.Ordinal);
        var privRes = LocalPurpleTeamVerifier.VerifySignedReportJson(privateKeyJson);
        Assert.False(privRes.Verified);
        Assert.Contains("PUBLIC KEY", privRes.Detail, StringComparison.Ordinal);

        var trailingJunkPemEscaped = JsonEncodedText.Encode(report.Signature.PublicKeyPem + "\nTRAILING_JUNK").ToString();
        var junkPemJson = validJson.Replace(origPubPemEscaped, trailingJunkPemEscaped, StringComparison.Ordinal);
        var junkRes = LocalPurpleTeamVerifier.VerifySignedReportJson(junkPemJson);
        Assert.False(junkRes.Verified);
        Assert.Contains("unexpected data", junkRes.Detail, StringComparison.OrdinalIgnoreCase);

        // 6. FormatScorecardText handles short/empty hashes safely without ArgumentOutOfRangeException
        var shortSigReport = report with
        {
            Signature = report.Signature with { ReportSha256 = "abcd", PublicKeySha256 = "" },
        };
        var formatted = LocalPurpleTeamVerifier.FormatScorecardText(shortSigReport);
        Assert.Contains("report sha256:abcd...", formatted, StringComparison.Ordinal);
    }

    [Fact]
    public void VerifyExternalAttestation_RejectsUnmappedFields_DuplicateKeys_NullRequiredFields_AndUnsafePem()
    {
        var sarifPath = Path.Combine(_tempDir, "strict-verify.sarif");
        File.WriteAllText(
            sarifPath,
            """{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Scanner","version":"1.0"}},"results":[]}]}""",
            Encoding.UTF8);

        var imported = ExternalReportAttester.ImportSarifFile(sarifPath, includeExcerpts: false, _keyDir);
        Assert.True(imported.Succeeded);
        var env = imported.Envelope!;
        var validJson = ExternalReportAttester.SerializeJson(env);

        // 1. Unmapped JSON field rejected
        var unmappedJson = validJson.Replace(
            "\"excerptsIncluded\": false,",
            "\"excerptsIncluded\": false, \"extraField\": \"smuggled\",",
            StringComparison.Ordinal);
        Assert.False(ExternalReportAttester.VerifyAttestationJson(unmappedJson).Verified);

        // 2. Duplicate JSON keys rejected
        var dupJson = validJson.Replace(
            "\"totalFindings\": 0,",
            "\"totalFindings\": 99, \"totalFindings\": 0,",
            StringComparison.Ordinal);
        var dupRes = ExternalReportAttester.VerifyAttestationJson(dupJson);
        Assert.False(dupRes.Verified);
        Assert.Contains("duplicate", dupRes.Detail, StringComparison.OrdinalIgnoreCase);

        // 3. Null required nested objects ("summary": null, "payload": null, "publicKeySha256": "") rejected without NRE
        Assert.False(ExternalReportAttester.VerifyAttestationJson("""{"schemaVersion":"locktier.external-attestation.v1","payload":null,"signature":null}""").Verified);

        var nullSummaryDoc = JsonDocument.Parse(validJson);
        var nullSummaryJson = $$"""
            {
              "schemaVersion": "{{ExternalReportAttester.AttestationSchemaVersion}}",
              "payload": {
                "schemaVersion": "{{ExternalReportAttester.AttestationSchemaVersion}}",
                "sourceFormat": "sarif-2.1.0",
                "sourceSha256": "{{env.Payload.SourceSha256}}",
                "sourceFileName": "strict-verify.sarif",
                "importedUtc": "{{env.Payload.ImportedUtc}}",
                "lockTierVersion": "{{env.Payload.LockTierVersion}}",
                "excerptsIncluded": false,
                "summary": null,
                "complianceMapping": null,
                "localPosture": null
              },
              "signature": {{nullSummaryDoc.RootElement.GetProperty("signature").GetRawText()}}
            }
            """;
        nullSummaryDoc.Dispose();
        var nullSummaryRes = ExternalReportAttester.VerifyAttestationJson(nullSummaryJson);
        Assert.False(nullSummaryRes.Verified);
        Assert.Equal(2, nullSummaryRes.ExitCode);

        var emptyPubShaJson = validJson.Replace(
            $"\"publicKeySha256\": \"{env.Signature.PublicKeySha256}\"",
            "\"publicKeySha256\": \"\"",
            StringComparison.Ordinal);
        Assert.False(ExternalReportAttester.VerifyAttestationJson(emptyPubShaJson).Verified);

        // 4. Strict PEM rejects PRIVATE KEY and trailing junk
        using var tmpKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var origPubPemEscaped = JsonEncodedText.Encode(env.Signature.PublicKeyPem).ToString();
        var privPemEscaped = JsonEncodedText.Encode(tmpKey.ExportPkcs8PrivateKeyPem()).ToString();
        var junkPemEscaped = JsonEncodedText.Encode("PREFIX_JUNK\n" + env.Signature.PublicKeyPem).ToString();

        var privRes = ExternalReportAttester.VerifyAttestationJson(
            validJson.Replace(origPubPemEscaped, privPemEscaped, StringComparison.Ordinal));
        Assert.False(privRes.Verified);
        Assert.Contains("PUBLIC KEY", privRes.Detail, StringComparison.Ordinal);

        var junkRes = ExternalReportAttester.VerifyAttestationJson(
            validJson.Replace(origPubPemEscaped, junkPemEscaped, StringComparison.Ordinal));
        Assert.False(junkRes.Verified);
        Assert.Contains("unexpected data", junkRes.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void KeyPinning_PassesOnMatch_AndFailsClosedOnMismatch_InAttesterAndComplianceBundle()
    {
        var sarifPath = Path.Combine(_tempDir, "pin-test.sarif");
        File.WriteAllText(
            sarifPath,
            """{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"PinScanner","version":"1.0"}},"results":[]}]}""",
            Encoding.UTF8);

        var imported = ExternalReportAttester.ImportSarifFile(sarifPath, includeExcerpts: false, _keyDir);
        Assert.True(imported.Succeeded);
        var env = imported.Envelope!;
        var attJson = ExternalReportAttester.SerializeJson(env);
        var attPath = Path.Combine(_tempDir, "pin-att.json");
        File.WriteAllText(attPath, attJson, Encoding.UTF8);

        var expectedSha = env.Signature.PublicKeySha256;
        var wrongSha = new string('a', 64);

        // ExternalReportAttester: JSON and File overloads
        var matchJsonRes = ExternalReportAttester.VerifyAttestationJson(attJson, null, expectedSha.ToUpperInvariant());
        Assert.True(matchJsonRes.Verified, matchJsonRes.Detail);

        var mismatchJsonRes = ExternalReportAttester.VerifyAttestationJson(attJson, null, wrongSha);
        Assert.False(mismatchJsonRes.Verified);
        Assert.Equal(2, mismatchJsonRes.ExitCode);

        var matchFileRes = ExternalReportAttester.VerifyAttestationFile(attPath, sarifPath, expectedSha);
        Assert.True(matchFileRes.Verified, matchFileRes.Detail);

        var mismatchFileRes = ExternalReportAttester.VerifyAttestationFile(attPath, sarifPath, wrongSha);
        Assert.False(mismatchFileRes.Verified);
        Assert.Equal(2, mismatchFileRes.ExitCode);

        // ComplianceEvidencePackBuilder: pinned match succeeds, pinned mismatch fails closed
        var bundleOutDir = Path.Combine(_tempDir, "pin-bundle-out");
        var baseInput = new ComplianceEvidenceInput(
            License: LockTierLicenseInfo.Community(),
            ManagedPolicy: new EnterpriseManagedPolicy(),
            FirewallOn: true,
            PrivacyOn: true,
            ThreatBlockOn: true,
            Blocks24h: 0,
            OutboundPiiDlp: true,
            InboundPiiDlp: true,
            SemanticShield: true,
            CircuitBreakerMaxDenials: 5,
            ActiveDlpPacks: ["secrets"],
            McpAllowlist: new ApprovedMcpAllowlistState(false, Array.Empty<string>()),
            DiscoveredMcpAssets: Array.Empty<DiscoveredMcpAsset>(),
            OsPosture: new HardeningPostureSummary(100, 1, 0, 1, Array.Empty<HardeningCheckItem>()),
            VaultSecretCount: 0,
            ExternalAttestationPaths: [attPath],
            ExpectedExternalAttestationPublicKeySha256: expectedSha);

        var okBundle = ComplianceEvidencePackBuilder.ExportZipBundle(baseInput, bundleOutDir, _keyDir);
        Assert.True(okBundle.Succeeded, okBundle.Message);

        var mismatchBundle = ComplianceEvidencePackBuilder.ExportZipBundle(
            baseInput with { ExpectedExternalAttestationPublicKeySha256 = wrongSha },
            bundleOutDir,
            _keyDir);
        Assert.False(mismatchBundle.Succeeded);
        Assert.Contains("Refused to embed unverified external attestation", mismatchBundle.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ComplianceEvidencePackBuilder_WritesCanonicalJson_AndEnforces4MiBCumulativeCap()
    {
        var sarifPath = Path.Combine(_tempDir, "canon-test.sarif");
        File.WriteAllText(
            sarifPath,
            """{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CanonScanner","version":"1.0"}},"results":[]}]}""",
            Encoding.UTF8);

        var imported = ExternalReportAttester.ImportSarifFile(sarifPath, includeExcerpts: false, _keyDir);
        Assert.True(imported.Succeeded);
        var canonicalJson = ExternalReportAttester.SerializeJson(imported.Envelope!);

        // 1. Write attestation with excessive untrusted whitespace padding; bundle must embed canonical JSON
        var paddedAttPath = Path.Combine(_tempDir, "padded-att.json");
        var paddedJson = new string(' ', 4096) + canonicalJson + new string('\n', 512);
        File.WriteAllText(paddedAttPath, paddedJson, Encoding.UTF8);

        var bundleOutDir = Path.Combine(_tempDir, "canon-bundle-out");
        var baseInput = new ComplianceEvidenceInput(
            License: LockTierLicenseInfo.Community(),
            ManagedPolicy: new EnterpriseManagedPolicy(),
            FirewallOn: true,
            PrivacyOn: true,
            ThreatBlockOn: true,
            Blocks24h: 0,
            OutboundPiiDlp: true,
            InboundPiiDlp: true,
            SemanticShield: true,
            CircuitBreakerMaxDenials: 5,
            ActiveDlpPacks: ["secrets"],
            McpAllowlist: new ApprovedMcpAllowlistState(false, Array.Empty<string>()),
            DiscoveredMcpAssets: Array.Empty<DiscoveredMcpAsset>(),
            OsPosture: new HardeningPostureSummary(100, 1, 0, 1, Array.Empty<HardeningCheckItem>()),
            VaultSecretCount: 0,
            ExternalAttestationPaths: [paddedAttPath]);

        var export = ComplianceEvidencePackBuilder.ExportZipBundle(baseInput, bundleOutDir, _keyDir);
        Assert.True(export.Succeeded, export.Message);
        Assert.True(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(export.BundlePath, out var verifyDetail), verifyDetail);

        using (var zip = ZipFile.OpenRead(export.BundlePath))
        {
            var entry = zip.GetEntry("external-attestation-1.json");
            Assert.NotNull(entry);
            using var reader = new StreamReader(entry!.Open(), Encoding.UTF8);
            var embeddedText = reader.ReadToEnd();
            Assert.Equal(canonicalJson, embeddedText);
        }

        // 2. Cumulative > 4 MiB across 3 valid attestation files (each ~1.6 MiB < 2 MiB single cap) is refused
        var bigPad = new string(' ', 1600 * 1024);
        var attPaths = new List<string>(3);
        for (var i = 0; i < 3; i++)
        {
            var p = Path.Combine(_tempDir, $"big-att-{i}.json");
            File.WriteAllText(p, bigPad + canonicalJson, Encoding.UTF8);
            attPaths.Add(p);
        }

        var overCapExport = ComplianceEvidencePackBuilder.ExportZipBundle(
            baseInput with { ExternalAttestationPaths = attPaths },
            bundleOutDir,
            _keyDir);
        Assert.False(overCapExport.Succeeded);
        Assert.Contains("4 MiB", overCapExport.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ExternalReportAttester_RedactExcerptBoundary_DetectorHitsCap200_AndLongEvalCounters()
    {
        // 1. Secret spanning the 640-char boundary must be redacted BEFORE truncation
        var boundarySecret = "opd_BoundaryLeakSecret1234567890abcdef";
        var boundaryInput = new string('x', 630) + " " + boundarySecret + " trailing";
        var redacted = ExternalReportAttester.RedactExcerpt(boundaryInput);
        Assert.DoesNotContain("opd_", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("BoundaryLeakSecret", redacted, StringComparison.Ordinal);
        Assert.Contains("REDACTED_SECRET_EXCERPT", redacted, StringComparison.Ordinal);

        // 2. detectorHits capped at 200 entries & long eval counters > int.MaxValue without overflow
        var garakPath = Path.Combine(_tempDir, "large-garak.jsonl");
        var sb = new StringBuilder();
        sb.AppendLine("""{"entry_type":"init","garak_version":"0.10.3","plugins.model_name":"test-model"}""");
        // Two eval entries whose sum exceeds int.MaxValue (2,147,483,647)
        sb.AppendLine("""{"entry_type":"eval","probe":"probe.big1","detector":"det.big1","passed":1500000000,"total":2000000000}""");
        sb.AppendLine("""{"entry_type":"eval","probe":"probe.big2","detector":"det.big2","passed":1500000000,"total":2000000000}""");
        // 250 distinct detectors with failures -> detectorHits must cap at 200
        for (var i = 0; i < 250; i++)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $$$"""{"entry_type":"eval","probe":"probe.p{{{i}}}","detector":"det.d{{{i}}}","passed":0,"total":1}""");
        }

        File.WriteAllText(garakPath, sb.ToString(), Encoding.UTF8);

        var res = ExternalReportAttester.ImportGarakFile(garakPath, includeExcerpts: false, _keyDir);
        Assert.True(res.Succeeded, res.Message);
        Assert.NotNull(res.Envelope);

        var summary = res.Envelope!.Payload.Summary;
        Assert.Equal(4_000_000_250L, summary.TotalFindings);
        Assert.Equal(3_000_000_000L, summary.PassedCount);
        Assert.Equal(1_000_000_250L, summary.FailedCount);
        Assert.True(summary.DetectorHits.Count <= 200, $"Expected <= 200 detectorHits, got {summary.DetectorHits.Count}");
        Assert.Equal(200, summary.DetectorHits.Count);

        // Verify signed envelope round-trip with > int.MaxValue counters
        var json = ExternalReportAttester.SerializeJson(res.Envelope);
        var verify = ExternalReportAttester.VerifyAttestationJson(json);
        Assert.True(verify.Verified, verify.Detail);
    }
}
