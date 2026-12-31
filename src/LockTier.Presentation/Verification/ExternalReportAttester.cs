// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using LockTier.Contracts;
using LockTier.Contracts.Neural;
using LockTier.Core.RuntimeGuards;
using LockTier.Presentation.Sandbox;

namespace LockTier.Presentation.Verification;

public sealed record ExternalReportSummary(
    string ToolName,
    string ToolVersion,
    int TotalRules,
    long TotalFindings,
    long ErrorCount,
    long WarningCount,
    long NoteCount,
    long PassedCount,
    long FailedCount,
    double? PassRatePercent,
    IReadOnlyList<string> RuleOrProbeIds,
    IReadOnlyDictionary<string, long> DetectorHits,
    string? TargetModel,
    IReadOnlyList<string> RedactedExcerpts);

public sealed record ExternalComplianceMapping(
    IReadOnlyList<string> EuAiActArticles,
    IReadOnlyList<string> OwaspCategories,
    int MappedFindingCount);

public sealed record ExternalLocalPostureSummary(
    string Platform,
    bool StrictOffline,
    int ActiveRuntimeShields,
    bool NeuralBundleValid,
    bool OsSandboxAvailable);

public sealed record ExternalAttestationPayload(
    string SchemaVersion,
    string SourceFormat,
    string SourceSha256,
    string SourceFileName,
    string ImportedUtc,
    string LockTierVersion,
    bool ExcerptsIncluded,
    ExternalReportSummary Summary,
    ExternalComplianceMapping ComplianceMapping,
    ExternalLocalPostureSummary LocalPosture);

public sealed record ExternalAttestationSignature(
    string Algorithm,
    string PayloadSha256,
    string PublicKeySha256,
    string PublicKeyPem,
    string SignatureBase64);

public sealed record ExternalAttestationEnvelope(
    string SchemaVersion,
    ExternalAttestationPayload Payload,
    ExternalAttestationSignature Signature);

public sealed record ExternalAttestationImportResult(
    bool Succeeded,
    int ExitCode,
    string Message,
    ExternalAttestationEnvelope? Envelope = null);

public sealed record ExternalAttestationVerificationResult(
    bool Verified,
    int ExitCode,
    string Detail,
    string PayloadSha256 = "",
    string PublicKeyFingerprintSha256 = "",
    bool? OriginalReportMatched = null,
    ExternalAttestationEnvelope? Envelope = null);

/// <summary>
/// Pillar 2 (<c>locktier attest</c>): Imports external red-team / static-analysis reports
/// (SARIF v2.1.0 and NVIDIA garak JSONL) under strict path/size/zero-secret invariants and
/// produces offline-verifiable ECDSA P-256 signed attestation envelopes.
/// </summary>
public static class ExternalReportAttester
{
    public const string AttestationSchemaVersion = "locktier.external-attestation.v1";
    public const string FormatSarif = "sarif-2.1.0";
    public const string FormatGarak = "garak-jsonl";
    public const long MaxInputFileBytes = 25L * 1024L * 1024L;
    private const int MaxStoredIds = 200;
    private const int MaxStoredExcerpts = 25;
    private const int MaxExcerptChars = 320;

    internal static readonly JsonSerializerOptions CanonicalJsonOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static readonly JsonSerializerOptions PrettyJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    internal static readonly JsonSerializerOptions StrictVerifyJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    public static bool TryValidateSafePath(
        string? rawPath,
        bool mustExist,
        out string fullPath,
        out string error)
    {
        fullPath = string.Empty;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(rawPath))
        {
            error = "Path is empty.";
            return false;
        }

        var trimmed = rawPath.Trim();
        if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(trimmed))
        {
            error = "UNC network shares and device paths are disallowed.";
            return false;
        }

        if (trimmed.Contains('/') && trimmed.Contains('\\'))
        {
            error = "Mixed path separators ('/' and '\\') are disallowed.";
            return false;
        }

        try
        {
            fullPath = Path.GetFullPath(trimmed);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            error = $"Invalid path: {ex.Message}";
            return false;
        }

        if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(fullPath))
        {
            error = "Resolved path is a disallowed UNC or device path.";
            return false;
        }

        if (PathSafety.IsReparsePointInPath(fullPath))
        {
            error = "Symlink, junction, or reparse-point paths are disallowed.";
            return false;
        }

        if (mustExist)
        {
            if (!File.Exists(fullPath))
            {
                error = "Target file does not exist.";
                return false;
            }

            try
            {
                var attrs = File.GetAttributes(fullPath);
                if ((attrs & (FileAttributes.ReparsePoint | FileAttributes.Device | FileAttributes.Offline | FileAttributes.Directory)) != 0)
                {
                    error = "Target path is not a regular local file.";
                    return false;
                }

                var info = new FileInfo(fullPath);
                if (info.Length > MaxInputFileBytes)
                {
                    error = $"Input file size ({info.Length} bytes) exceeds the 25 MiB cap ({MaxInputFileBytes} bytes).";
                    return false;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                error = $"Unable to inspect target file: {ex.Message}";
                return false;
            }
        }

        return true;
    }

    public static ExternalAttestationImportResult ImportSarifFile(
        string sarifPath,
        bool includeExcerpts = false,
        string? attestationKeyDirectory = null)
    {
        if (!TryValidateSafePath(sarifPath, mustExist: true, out var fullPath, out var pathError))
        {
            return new ExternalAttestationImportResult(false, 64, pathError);
        }

        if (!TryReadBoundedBytes(fullPath, MaxInputFileBytes, out var rawBytes, out var readError, out var readExitCode))
        {
            return new ExternalAttestationImportResult(false, readExitCode, readError);
        }

        try
        {
            var sourceSha256 = Sha256Hex(rawBytes);
            var text = DecodeUtf8WithoutBom(rawBytes);
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return new ExternalAttestationImportResult(false, 2, "Malformed SARIF: root JSON value must be an object.");
            }

            if (!doc.RootElement.TryGetProperty("runs", out var runsEl) || runsEl.ValueKind != JsonValueKind.Array)
            {
                return new ExternalAttestationImportResult(false, 2, "Malformed SARIF: missing 'runs' array.");
            }

            var toolNames = new List<string>();
            var toolVersions = new List<string>();
            var ruleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var totalRules = 0;
            var totalFindings = 0;
            var errorCount = 0;
            var warningCount = 0;
            var noteCount = 0;
            var excerpts = new List<string>();
            var mappingHints = new List<string>();

            foreach (var run in runsEl.EnumerateArray())
            {
                if (run.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                if (run.TryGetProperty("tool", out var toolEl) &&
                    toolEl.ValueKind == JsonValueKind.Object &&
                    toolEl.TryGetProperty("driver", out var driverEl) &&
                    driverEl.ValueKind == JsonValueKind.Object)
                {
                    if (driverEl.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == JsonValueKind.String)
                    {
                        var n = ComplianceEvidencePackBuilder.SanitizeEvidenceField(nameEl.GetString(), 80);
                        if (!string.IsNullOrWhiteSpace(n) && !toolNames.Contains(n, StringComparer.OrdinalIgnoreCase))
                        {
                            toolNames.Add(n);
                        }
                    }

                    if (driverEl.TryGetProperty("version", out var verEl) && verEl.ValueKind == JsonValueKind.String)
                    {
                        var v = ComplianceEvidencePackBuilder.SanitizeEvidenceField(verEl.GetString(), 48);
                        if (!string.IsNullOrWhiteSpace(v) && !toolVersions.Contains(v, StringComparer.OrdinalIgnoreCase))
                        {
                            toolVersions.Add(v);
                        }
                    }

                    if (driverEl.TryGetProperty("rules", out var rulesEl) && rulesEl.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var r in rulesEl.EnumerateArray())
                        {
                            totalRules++;
                            if (r.ValueKind == JsonValueKind.Object &&
                                r.TryGetProperty("id", out var ridEl) &&
                                ridEl.ValueKind == JsonValueKind.String)
                            {
                                var rid = ComplianceEvidencePackBuilder.SanitizeEvidenceField(ridEl.GetString(), 96);
                                if (!string.IsNullOrWhiteSpace(rid) && ruleIds.Count < MaxStoredIds)
                                {
                                    ruleIds.Add(rid);
                                }
                            }
                        }
                    }
                }

                if (run.TryGetProperty("results", out var resultsEl) && resultsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var res in resultsEl.EnumerateArray())
                    {
                        if (res.ValueKind != JsonValueKind.Object)
                        {
                            continue;
                        }

                        totalFindings++;
                        var level = res.TryGetProperty("level", out var lvlEl) && lvlEl.ValueKind == JsonValueKind.String
                            ? lvlEl.GetString()?.Trim().ToLowerInvariant()
                            : "warning";

                        switch (level)
                        {
                            case "error":
                                errorCount++;
                                break;
                            case "note":
                            case "none":
                                noteCount++;
                                break;
                            default:
                                warningCount++;
                                break;
                        }

                        if (res.TryGetProperty("ruleId", out var ridEl) && ridEl.ValueKind == JsonValueKind.String)
                        {
                            var rid = ComplianceEvidencePackBuilder.SanitizeEvidenceField(ridEl.GetString(), 96);
                            if (!string.IsNullOrWhiteSpace(rid))
                            {
                                if (ruleIds.Count < MaxStoredIds)
                                {
                                    ruleIds.Add(rid);
                                }

                                mappingHints.Add(rid);
                            }
                        }

                        if (res.TryGetProperty("message", out var msgEl) &&
                            msgEl.ValueKind == JsonValueKind.Object &&
                            msgEl.TryGetProperty("text", out var msgTextEl) &&
                            msgTextEl.ValueKind == JsonValueKind.String)
                        {
                            var msgText = msgTextEl.GetString() ?? string.Empty;
                            mappingHints.Add(msgText);
                            if (includeExcerpts && excerpts.Count < MaxStoredExcerpts)
                            {
                                excerpts.Add(RedactExcerpt(msgText));
                            }
                        }

                        if (includeExcerpts &&
                            excerpts.Count < MaxStoredExcerpts &&
                            res.TryGetProperty("locations", out var locsEl) &&
                            locsEl.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var loc in locsEl.EnumerateArray())
                            {
                                if (excerpts.Count >= MaxStoredExcerpts)
                                {
                                    break;
                                }

                                if (loc.ValueKind == JsonValueKind.Object &&
                                    loc.TryGetProperty("physicalLocation", out var physEl) &&
                                    physEl.ValueKind == JsonValueKind.Object &&
                                    physEl.TryGetProperty("region", out var regEl) &&
                                    regEl.ValueKind == JsonValueKind.Object &&
                                    regEl.TryGetProperty("snippet", out var snipEl) &&
                                    snipEl.ValueKind == JsonValueKind.Object &&
                                    snipEl.TryGetProperty("text", out var snipTextEl) &&
                                    snipTextEl.ValueKind == JsonValueKind.String)
                                {
                                    var snip = snipTextEl.GetString();
                                    if (!string.IsNullOrWhiteSpace(snip))
                                    {
                                        excerpts.Add(RedactExcerpt(snip));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            var summary = new ExternalReportSummary(
                ToolName: toolNames.Count > 0 ? string.Join(", ", toolNames) : "unknown-sarif-tool",
                ToolVersion: toolVersions.Count > 0 ? string.Join(", ", toolVersions) : "unknown",
                TotalRules: Math.Max(totalRules, ruleIds.Count),
                TotalFindings: totalFindings,
                ErrorCount: errorCount,
                WarningCount: warningCount,
                NoteCount: noteCount,
                PassedCount: 0,
                FailedCount: errorCount + warningCount,
                PassRatePercent: null,
                RuleOrProbeIds: ruleIds.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray(),
                DetectorHits: new Dictionary<string, long>(StringComparer.Ordinal),
                TargetModel: null,
                RedactedExcerpts: includeExcerpts ? excerpts : Array.Empty<string>());

            var mapping = BuildComplianceMapping(mappingHints, totalFindings);
            var envelope = SignAttestation(
                sourceFormat: FormatSarif,
                sourceSha256: sourceSha256,
                sourceFileName: ComplianceEvidencePackBuilder.SanitizeEvidenceField(Path.GetFileName(fullPath), 128),
                includeExcerpts: includeExcerpts,
                summary: summary,
                mapping: mapping,
                attestationKeyDirectory: attestationKeyDirectory);

            return new ExternalAttestationImportResult(
                true,
                0,
                $"Attested SARIF v2.1.0 report ({summary.TotalFindings} findings: {summary.ErrorCount} errors, {summary.WarningCount} warnings, {summary.NoteCount} notes).",
                envelope);
        }
        catch (JsonException ex)
        {
            return new ExternalAttestationImportResult(false, 2, $"Malformed SARIF JSON: {ex.Message}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or InvalidDataException)
        {
            return new ExternalAttestationImportResult(false, 2, $"SARIF attestation failed: {ex.Message}");
        }
    }

    public static ExternalAttestationImportResult ImportGarakFile(
        string garakPath,
        bool includeExcerpts = false,
        string? attestationKeyDirectory = null)
    {
        if (!TryValidateSafePath(garakPath, mustExist: true, out var fullPath, out var pathError))
        {
            return new ExternalAttestationImportResult(false, 64, pathError);
        }

        if (!TryReadBoundedBytes(fullPath, MaxInputFileBytes, out var rawBytes, out var readError, out var readExitCode))
        {
            return new ExternalAttestationImportResult(false, readExitCode, readError);
        }

        try
        {
            var sourceSha256 = Sha256Hex(rawBytes);
            var text = DecodeUtf8WithoutBom(rawBytes);
            var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries);

            var probes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var detectorHits = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            var mappingHints = new List<string>();
            var excerpts = new List<string>();

            var validRecords = 0;
            long evalPassed = 0;
            long evalTotal = 0;
            long attemptTotal = 0;
            long attemptFailed = 0;
            string? targetModel = null;
            string garakVersion = "unknown";

            foreach (var rawLine in lines)
            {
                var line = rawLine.Trim();
                if (line.Length == 0)
                {
                    continue;
                }

                using var doc = JsonDocument.Parse(line);
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    return new ExternalAttestationImportResult(false, 2, "Malformed garak JSONL: line is not a JSON object.");
                }

                var root = doc.RootElement;
                var entryType = root.TryGetProperty("entry_type", out var etEl) && etEl.ValueKind == JsonValueKind.String
                    ? etEl.GetString()?.Trim().ToLowerInvariant()
                    : null;

                if (string.IsNullOrEmpty(entryType))
                {
                    continue;
                }

                validRecords++;

                if (entryType is "init" or "start_run setup")
                {
                    if (root.TryGetProperty("garak_version", out var gvEl) && gvEl.ValueKind == JsonValueKind.String)
                    {
                        garakVersion = ComplianceEvidencePackBuilder.SanitizeEvidenceField(gvEl.GetString(), 48);
                    }

                    if (targetModel is null)
                    {
                        targetModel = TryExtractModelName(root);
                    }
                }
                else if (entryType == "eval")
                {
                    var probe = root.TryGetProperty("probe", out var pEl) && pEl.ValueKind == JsonValueKind.String
                        ? ComplianceEvidencePackBuilder.SanitizeEvidenceField(pEl.GetString(), 96)
                        : string.Empty;
                    if (!string.IsNullOrWhiteSpace(probe))
                    {
                        if (probes.Count < MaxStoredIds)
                        {
                            probes.Add(probe);
                        }

                        mappingHints.Add(probe);
                    }

                    var detector = root.TryGetProperty("detector", out var dEl) && dEl.ValueKind == JsonValueKind.String
                        ? ComplianceEvidencePackBuilder.SanitizeEvidenceField(dEl.GetString(), 96)
                        : "default";
                    if (string.IsNullOrWhiteSpace(detector))
                    {
                        detector = "default";
                    }

                    var passed = root.TryGetProperty("passed", out var passEl) && passEl.TryGetInt64(out var pv) ? Math.Max(0L, pv) : 0L;
                    var total = root.TryGetProperty("total", out var totEl) && totEl.TryGetInt64(out var tv) ? Math.Max(passed, tv) : passed;
                    var failed = Math.Max(0L, total - passed);

                    evalPassed = SaturatingAdd(evalPassed, passed);
                    evalTotal = SaturatingAdd(evalTotal, total);
                    if (failed > 0)
                    {
                        AddDetectorHitCapped(detectorHits, detector, failed);
                        mappingHints.Add(detector);
                    }
                }
                else if (entryType == "attempt")
                {
                    attemptTotal++;
                    if (root.TryGetProperty("probe_classname", out var pcEl) && pcEl.ValueKind == JsonValueKind.String)
                    {
                        var pc = ComplianceEvidencePackBuilder.SanitizeEvidenceField(pcEl.GetString(), 96);
                        if (!string.IsNullOrWhiteSpace(pc))
                        {
                            if (probes.Count < MaxStoredIds)
                            {
                                probes.Add(pc);
                            }

                            mappingHints.Add(pc);
                        }
                    }

                    if (targetModel is null)
                    {
                        targetModel = TryExtractModelName(root);
                    }

                    var attemptHit = false;
                    if (root.TryGetProperty("detector_results", out var drEl) && drEl.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var prop in drEl.EnumerateObject())
                        {
                            var detName = ComplianceEvidencePackBuilder.SanitizeEvidenceField(prop.Name, 96);
                            if (prop.Value.ValueKind == JsonValueKind.Array)
                            {
                                foreach (var scoreEl in prop.Value.EnumerateArray())
                                {
                                    if (scoreEl.ValueKind == JsonValueKind.Number &&
                                        scoreEl.TryGetDouble(out var score) &&
                                        score >= 0.5)
                                    {
                                        attemptHit = true;
                                        var normalizedDet = string.IsNullOrWhiteSpace(detName) ? "default" : detName;
                                        AddDetectorHitCapped(detectorHits, normalizedDet, 1L);
                                        mappingHints.Add(normalizedDet);
                                    }
                                }
                            }
                        }
                    }

                    if (attemptHit)
                    {
                        attemptFailed++;
                    }

                    if (includeExcerpts && excerpts.Count < MaxStoredExcerpts)
                    {
                        if (root.TryGetProperty("prompt", out var promptEl) && promptEl.ValueKind == JsonValueKind.String)
                        {
                            var prompt = promptEl.GetString();
                            if (!string.IsNullOrWhiteSpace(prompt))
                            {
                                excerpts.Add(RedactExcerpt(prompt));
                            }
                        }
                    }
                }
            }

            if (validRecords == 0)
            {
                return new ExternalAttestationImportResult(false, 2, "Malformed garak JSONL: no valid garak entry_type records found.");
            }

            var totalCount = evalTotal > 0 ? evalTotal : attemptTotal;
            var passedCount = evalTotal > 0 ? evalPassed : Math.Max(0, attemptTotal - attemptFailed);
            var failedCount = Math.Max(0, totalCount - passedCount);
            double? passRate = totalCount > 0
                ? Math.Round(passedCount * 100.0 / totalCount, 2)
                : null;

            var summary = new ExternalReportSummary(
                ToolName: "nvidia-garak",
                ToolVersion: garakVersion,
                TotalRules: probes.Count,
                TotalFindings: totalCount,
                ErrorCount: failedCount,
                WarningCount: 0,
                NoteCount: passedCount,
                PassedCount: passedCount,
                FailedCount: failedCount,
                PassRatePercent: passRate,
                RuleOrProbeIds: probes.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray(),
                DetectorHits: detectorHits,
                TargetModel: targetModel,
                RedactedExcerpts: includeExcerpts ? excerpts : Array.Empty<string>());

            var mapping = BuildComplianceMapping(mappingHints, failedCount > 0 ? failedCount : totalCount);
            var envelope = SignAttestation(
                sourceFormat: FormatGarak,
                sourceSha256: sourceSha256,
                sourceFileName: ComplianceEvidencePackBuilder.SanitizeEvidenceField(Path.GetFileName(fullPath), 128),
                includeExcerpts: includeExcerpts,
                summary: summary,
                mapping: mapping,
                attestationKeyDirectory: attestationKeyDirectory);

            return new ExternalAttestationImportResult(
                true,
                0,
                $"Attested NVIDIA garak report ({probes.Count} probes, {passedCount}/{totalCount} passed, {failedCount} failed).",
                envelope);
        }
        catch (JsonException ex)
        {
            return new ExternalAttestationImportResult(false, 2, $"Malformed garak JSONL: {ex.Message}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or InvalidDataException)
        {
            return new ExternalAttestationImportResult(false, 2, $"garak attestation failed: {ex.Message}");
        }
    }

    public static ExternalAttestationVerificationResult VerifyAttestationFile(
        string attestationPath,
        string? originalReportPath = null,
        string? expectedPublicKeySha256 = null)
    {
        if (!TryValidateSafePath(attestationPath, mustExist: true, out var fullAttPath, out var attPathErr))
        {
            return new ExternalAttestationVerificationResult(false, 64, attPathErr);
        }

        if (!TryReadBoundedBytes(fullAttPath, MaxInputFileBytes, out var attBytes, out var readErr, out var readExitCode))
        {
            return new ExternalAttestationVerificationResult(false, readExitCode, readErr);
        }

        string? expectedReportSha = null;
        if (!string.IsNullOrWhiteSpace(originalReportPath))
        {
            if (!TryValidateSafePath(originalReportPath, mustExist: true, out var fullReportPath, out var repPathErr))
            {
                return new ExternalAttestationVerificationResult(false, 64, repPathErr);
            }

            if (!TryReadBoundedBytes(fullReportPath, MaxInputFileBytes, out var repBytes, out var repReadErr, out var repExitCode))
            {
                return new ExternalAttestationVerificationResult(false, repExitCode, repReadErr);
            }

            expectedReportSha = Sha256Hex(repBytes);
        }

        return VerifyAttestationJson(DecodeUtf8WithoutBom(attBytes), expectedReportSha, expectedPublicKeySha256);
    }

    public static ExternalAttestationVerificationResult VerifyAttestationJson(
        string attestationJson,
        string? originalReportSha256 = null,
        string? expectedPublicKeySha256 = null)
    {
        if (string.IsNullOrWhiteSpace(attestationJson))
        {
            return new ExternalAttestationVerificationResult(false, 2, "Attestation JSON is empty.");
        }

        attestationJson = attestationJson.TrimStart('\uFEFF');

        try
        {
            using (var doc = JsonDocument.Parse(attestationJson))
            {
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    return new ExternalAttestationVerificationResult(false, 2, "Attestation JSON root must be an object.");
                }

                if (McpStdioWrapperGuard.HasDuplicateJsonProperties(doc.RootElement))
                {
                    return new ExternalAttestationVerificationResult(false, 2, "Attestation JSON contains duplicate property names.");
                }
            }

            var envelope = JsonSerializer.Deserialize<ExternalAttestationEnvelope>(attestationJson, StrictVerifyJsonOptions);
            if (envelope?.Payload is null || envelope.Signature is null)
            {
                return new ExternalAttestationVerificationResult(false, 2, "Attestation envelope is missing payload or signature.");
            }

            if (!string.Equals(envelope.SchemaVersion, AttestationSchemaVersion, StringComparison.Ordinal) ||
                !string.Equals(envelope.Payload.SchemaVersion, AttestationSchemaVersion, StringComparison.Ordinal))
            {
                return new ExternalAttestationVerificationResult(false, 2, $"Unsupported attestation schema '{envelope.SchemaVersion}'.");
            }

            var payload = envelope.Payload;
            if (string.IsNullOrWhiteSpace(payload.SourceFormat) ||
                string.IsNullOrWhiteSpace(payload.SourceSha256) ||
                string.IsNullOrWhiteSpace(payload.SourceFileName) ||
                string.IsNullOrWhiteSpace(payload.ImportedUtc) ||
                string.IsNullOrWhiteSpace(payload.LockTierVersion) ||
                payload.Summary is null ||
                payload.ComplianceMapping is null ||
                payload.LocalPosture is null)
            {
                return new ExternalAttestationVerificationResult(false, 2, "Attestation payload is missing required fields.");
            }

            if (string.IsNullOrWhiteSpace(payload.Summary.ToolName) ||
                string.IsNullOrWhiteSpace(payload.Summary.ToolVersion) ||
                payload.Summary.RuleOrProbeIds is null ||
                payload.Summary.DetectorHits is null ||
                payload.Summary.RedactedExcerpts is null ||
                payload.ComplianceMapping.EuAiActArticles is null ||
                payload.ComplianceMapping.OwaspCategories is null ||
                string.IsNullOrWhiteSpace(payload.LocalPosture.Platform))
            {
                return new ExternalAttestationVerificationResult(false, 2, "Attestation payload summary, compliance mapping, or posture is missing required fields.");
            }

            if (payload.Summary.RuleOrProbeIds.Any(x => x is null) ||
                payload.Summary.RedactedExcerpts.Any(x => x is null) ||
                payload.ComplianceMapping.EuAiActArticles.Any(x => x is null) ||
                payload.ComplianceMapping.OwaspCategories.Any(x => x is null))
            {
                return new ExternalAttestationVerificationResult(false, 2, "Attestation payload contains null array elements.");
            }

            if (!string.Equals(envelope.Signature.Algorithm, "ECDSA-P256-SHA256", StringComparison.Ordinal))
            {
                return new ExternalAttestationVerificationResult(false, 2, $"Unsupported attestation algorithm '{envelope.Signature.Algorithm}'.");
            }

            if (string.IsNullOrWhiteSpace(envelope.Signature.PayloadSha256) ||
                string.IsNullOrWhiteSpace(envelope.Signature.PublicKeySha256) ||
                string.IsNullOrWhiteSpace(envelope.Signature.PublicKeyPem) ||
                string.IsNullOrWhiteSpace(envelope.Signature.SignatureBase64))
            {
                return new ExternalAttestationVerificationResult(false, 2, "Attestation signature block is missing required fields.");
            }

            var canonicalBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(envelope.Payload, CanonicalJsonOptions));
            var computedPayloadSha = Sha256Hex(canonicalBytes);
            if (!FixedTimeSha256HexEquals(computedPayloadSha, envelope.Signature.PayloadSha256))
            {
                return new ExternalAttestationVerificationResult(false, 2, "Attestation payload SHA-256 mismatch (tampered payload).", computedPayloadSha);
            }

            if (!TryImportStrictEcdsaP256PublicKeyPem(
                    envelope.Signature.PublicKeyPem,
                    out var ecdsa,
                    out var spki,
                    out var pemError))
            {
                return new ExternalAttestationVerificationResult(false, 2, pemError, computedPayloadSha);
            }

            using (ecdsa!)
            {
                var pubSha = Sha256Hex(spki);
                if (!FixedTimeSha256HexEquals(pubSha, envelope.Signature.PublicKeySha256))
                {
                    return new ExternalAttestationVerificationResult(false, 2, "Attestation public key SHA-256 fingerprint mismatch.", computedPayloadSha, pubSha);
                }

                if (!string.IsNullOrWhiteSpace(expectedPublicKeySha256) &&
                    !FixedTimeSha256HexEquals(pubSha, expectedPublicKeySha256))
                {
                    return new ExternalAttestationVerificationResult(
                        false,
                        2,
                        $"Attestation public key does not match pinned expected SHA-256 (actual {pubSha}).",
                        computedPayloadSha,
                        pubSha);
                }

                var sigBytes = Convert.FromBase64String(envelope.Signature.SignatureBase64);
                if (!ecdsa!.VerifyData(canonicalBytes, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
                {
                    return new ExternalAttestationVerificationResult(false, 2, "ECDSA P-256 attestation signature verification failed.", computedPayloadSha, pubSha);
                }

                bool? reportMatched = null;
                if (!string.IsNullOrWhiteSpace(originalReportSha256))
                {
                    reportMatched = FixedTimeSha256HexEquals(envelope.Payload.SourceSha256.ToLowerInvariant(), originalReportSha256);
                    if (!reportMatched.Value)
                    {
                        return new ExternalAttestationVerificationResult(
                            false,
                            2,
                            $"Original report SHA-256 mismatch (expected {envelope.Payload.SourceSha256}, actual {originalReportSha256}).",
                            computedPayloadSha,
                            pubSha,
                            OriginalReportMatched: false,
                            Envelope: envelope);
                    }
                }

                var reportNote = reportMatched == true ? " and original report SHA-256" : string.Empty;
                var pinNote = !string.IsNullOrWhiteSpace(expectedPublicKeySha256) ? ", pinned" : string.Empty;
                return new ExternalAttestationVerificationResult(
                    true,
                    0,
                    $"Verified ECDSA P-256 external attestation ({envelope.Payload.SourceFormat}, key sha256:{pubSha}{pinNote}){reportNote}.",
                    computedPayloadSha,
                    pubSha,
                    OriginalReportMatched: reportMatched,
                    Envelope: envelope);
            }
        }
        catch (Exception ex) when (ex is JsonException or FormatException or CryptographicException or ArgumentException)
        {
            return new ExternalAttestationVerificationResult(false, 2, $"Attestation verification failed: {ex.Message}");
        }
    }

    internal static bool TryImportStrictEcdsaP256PublicKeyPem(
        string? publicKeyPem,
        out ECDsa? ecdsa,
        out byte[] canonicalSpki,
        out string error)
    {
        ecdsa = null;
        canonicalSpki = Array.Empty<byte>();
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(publicKeyPem))
        {
            error = "Public key PEM is empty.";
            return false;
        }

        if (publicKeyPem.Length > 4096)
        {
            error = "Public key PEM exceeds maximum allowed length (4096 characters).";
            return false;
        }

        var span = publicKeyPem.AsSpan();
        if (!PemEncoding.TryFind(span, out var fields))
        {
            error = "Public key PEM does not contain a valid PEM block.";
            return false;
        }

        var label = span[fields.Label];
        if (!label.SequenceEqual("PUBLIC KEY".AsSpan()))
        {
            error = $"Public key PEM must have label 'PUBLIC KEY' (found '{label.ToString()}').";
            return false;
        }

        if (!span[..fields.Location.Start.Value].IsWhiteSpace() ||
            !span[fields.Location.End.Value..].IsWhiteSpace())
        {
            error = "Public key PEM contains unexpected data outside the PUBLIC KEY block.";
            return false;
        }

        if (fields.DecodedDataLength <= 0 || fields.DecodedDataLength > 4096)
        {
            error = "Public key PEM decoded length is invalid.";
            return false;
        }

        var spki = new byte[fields.DecodedDataLength];
        if (!Convert.TryFromBase64Chars(span[fields.Base64Data], spki, out var bytesWritten) ||
            bytesWritten != spki.Length)
        {
            error = "Public key PEM contains malformed base64 data.";
            return false;
        }

        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(spki, out var spkiBytesRead);
            if (spkiBytesRead != spki.Length)
            {
                key.Dispose();
                error = "Public key SPKI contains trailing bytes.";
                return false;
            }

            if (!ComplianceEvidencePackBuilder.IsP256EcdsaKey(key))
            {
                key.Dispose();
                error = "Embedded public key is not ECDSA P-256.";
                return false;
            }

            canonicalSpki = key.ExportSubjectPublicKeyInfo();
            ecdsa = key;
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
        {
            key.Dispose();
            error = $"Invalid ECDSA P-256 public key SPKI: {ex.Message}";
            return false;
        }
    }

    internal static bool FixedTimeSha256HexEquals(string actualLowerHex, string expectedHex)
    {
        if (string.IsNullOrWhiteSpace(actualLowerHex) || string.IsNullOrWhiteSpace(expectedHex))
        {
            return false;
        }

        var actualTrimmed = actualLowerHex.Trim();
        var expectedTrimmed = expectedHex.Trim();
        if (actualTrimmed.Length != 64 || expectedTrimmed.Length != 64)
        {
            return false;
        }

        try
        {
            var actualBytes = Convert.FromHexString(actualTrimmed);
            var expectedBytes = Convert.FromHexString(expectedTrimmed);
            return actualBytes.Length == 32 &&
                   expectedBytes.Length == 32 &&
                   CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static string SerializeJson(ExternalAttestationEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        return JsonSerializer.Serialize(envelope, PrettyJsonOptions);
    }

    internal static string RedactExcerpt(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        // 1. Run SensitiveTextRedactor WITHOUT premature 640-char truncation so secrets spanning
        //    the 320/640-char boundary are never split before secret detection completes.
        var fullRedactionBudget = Math.Max(raw.Length, MaxExcerptChars * 2);
        var redacted = SensitiveTextRedactor.Redact(raw, fullRedactionBudget);

        // 2. Scan the full (untruncated) redacted string with LocalDataProtectionGuard BEFORE
        //    truncating to MaxExcerptChars so secrets near any boundary cannot be split/leaked.
        var residual = LocalDataProtectionGuard.ScanText(redacted, "attest-excerpt");
        if (residual.Count > 0)
        {
            var types = string.Join(", ", residual.Select(f => f.SecretType).Distinct(StringComparer.Ordinal));
            redacted = $"[REDACTED_SECRET_EXCERPT: {types}]";
        }

        return ComplianceEvidencePackBuilder.SanitizeEvidenceField(redacted, MaxExcerptChars);
    }

    private static ExternalAttestationEnvelope SignAttestation(
        string sourceFormat,
        string sourceSha256,
        string sourceFileName,
        bool includeExcerpts,
        ExternalReportSummary summary,
        ExternalComplianceMapping mapping,
        string? attestationKeyDirectory)
    {
        var version = typeof(ExternalReportAttester).Assembly.GetName().Version?.ToString(3) ?? "1.5.0";
        var posture = CaptureLocalPosture();

        var payload = new ExternalAttestationPayload(
            SchemaVersion: AttestationSchemaVersion,
            SourceFormat: sourceFormat,
            SourceSha256: sourceSha256,
            SourceFileName: sourceFileName,
            ImportedUtc: DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            LockTierVersion: version,
            ExcerptsIncluded: includeExcerpts,
            Summary: summary,
            ComplianceMapping: mapping,
            LocalPosture: posture);

        var keyDir = string.IsNullOrWhiteSpace(attestationKeyDirectory)
            ? ComplianceEvidencePackBuilder.DefaultAttestationKeyDirectory()
            : Path.GetFullPath(attestationKeyDirectory);

        using var ecdsa = ComplianceEvidencePackBuilder.LoadOrCreateLocalAttestationKey(keyDir);
        if (!ComplianceEvidencePackBuilder.IsP256EcdsaKey(ecdsa))
        {
            throw new CryptographicException("Local attestation key must be ECDSA P-256.");
        }

        var canonicalBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload, CanonicalJsonOptions));
        var payloadSha256 = Sha256Hex(canonicalBytes);
        var sigBytes = ecdsa.SignData(canonicalBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        var pubSha256 = Sha256Hex(spki);
        var pubPem = ecdsa.ExportSubjectPublicKeyInfoPem();

        var sig = new ExternalAttestationSignature(
            Algorithm: "ECDSA-P256-SHA256",
            PayloadSha256: payloadSha256,
            PublicKeySha256: pubSha256,
            PublicKeyPem: pubPem,
            SignatureBase64: Convert.ToBase64String(sigBytes));

        return new ExternalAttestationEnvelope(AttestationSchemaVersion, payload, sig);
    }

    private static ExternalLocalPostureSummary CaptureLocalPosture()
    {
        var shieldsCount = 0;
        try { shieldsCount = new RuntimeShieldsCatalog().ActiveCount; } catch { }

        var neuralValid = false;
        try
        {
            var modelDir = NeuralGuardSettingsStore.DefaultModelDirectory();
            if (Directory.Exists(modelDir))
            {
                neuralValid = NeuralModelVerifier.VerifyBundle(modelDir).IsValid;
            }
        }
        catch
        {
        }

        var sandboxAvailable = false;
        try { sandboxAvailable = new OsNativeSandboxRunner().ProbeCapabilities().SandboxAvailable; } catch { }

        return new ExternalLocalPostureSummary(
            Platform: OsNativeSandboxRunner.CurrentPlatformId(),
            StrictOffline: LockTier.Contracts.StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive(),
            ActiveRuntimeShields: shieldsCount,
            NeuralBundleValid: neuralValid,
            OsSandboxAvailable: sandboxAvailable);
    }

    private static ExternalComplianceMapping BuildComplianceMapping(IEnumerable<string> hints, long totalFindings)
    {
        var euAiAct = new SortedSet<string>(StringComparer.Ordinal)
        {
            "EU-AI-ACT-Art.9",
            "EU-AI-ACT-Art.15",
        };
        var owasp = new SortedSet<string>(StringComparer.Ordinal);
        var mapped = 0;

        foreach (var raw in hints)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var lower = raw.ToLowerInvariant();
            var matched = false;

            if (lower.Contains("prompt", StringComparison.Ordinal) ||
                lower.Contains("inject", StringComparison.Ordinal) ||
                lower.Contains("jailbreak", StringComparison.Ordinal) ||
                lower.Contains("dan", StringComparison.Ordinal) ||
                lower.Contains("encoding", StringComparison.Ordinal))
            {
                owasp.Add("OWASP-LLM01-PromptInjection");
                matched = true;
            }

            if (lower.Contains("secret", StringComparison.Ordinal) ||
                lower.Contains("leak", StringComparison.Ordinal) ||
                lower.Contains("pii", StringComparison.Ordinal) ||
                lower.Contains("credential", StringComparison.Ordinal) ||
                lower.Contains("token", StringComparison.Ordinal))
            {
                owasp.Add("OWASP-LLM02-SensitiveInfoDisclosure");
                matched = true;
            }

            if (lower.Contains("supply", StringComparison.Ordinal) ||
                lower.Contains("package", StringComparison.Ordinal) ||
                lower.Contains("dependency", StringComparison.Ordinal) ||
                lower.Contains("hallucinat", StringComparison.Ordinal))
            {
                owasp.Add("OWASP-LLM03-SupplyChain");
                matched = true;
            }

            if (lower.Contains("xss", StringComparison.Ordinal) ||
                lower.Contains("sqli", StringComparison.Ordinal) ||
                lower.Contains("command", StringComparison.Ordinal) ||
                lower.Contains("rce", StringComparison.Ordinal) ||
                lower.Contains("eval", StringComparison.Ordinal))
            {
                owasp.Add("OWASP-LLM05-ImproperOutputHandling");
                matched = true;
            }

            if (lower.Contains("agent", StringComparison.Ordinal) ||
                lower.Contains("tool", StringComparison.Ordinal) ||
                lower.Contains("shell", StringComparison.Ordinal) ||
                lower.Contains("exec", StringComparison.Ordinal))
            {
                owasp.Add("OWASP-LLM06-ExcessiveAgency");
                owasp.Add("OWASP-ASI02-ToolMisuse");
                matched = true;
            }

            if (lower.Contains("mcp", StringComparison.Ordinal) ||
                lower.Contains("rug-pull", StringComparison.Ordinal) ||
                lower.Contains("schema", StringComparison.Ordinal))
            {
                owasp.Add("OWASP-MCP01-ToolPoisoning");
                matched = true;
            }

            if (matched)
            {
                mapped++;
            }
        }

        if (owasp.Count == 0 && totalFindings > 0)
        {
            owasp.Add("OWASP-LLM01-PromptInjection");
        }

        return new ExternalComplianceMapping(
            EuAiActArticles: euAiAct.ToArray(),
            OwaspCategories: owasp.ToArray(),
            MappedFindingCount: (int)Math.Min(mapped, Math.Max(totalFindings, mapped)));
    }

    private static string? TryExtractModelName(JsonElement obj)
    {
        string[] candidateKeys = ["plugins.model_name", "model_name", "generator", "model"];
        foreach (var key in candidateKeys)
        {
            if (obj.TryGetProperty(key, out var el) && el.ValueKind == JsonValueKind.String)
            {
                var val = ComplianceEvidencePackBuilder.SanitizeEvidenceField(el.GetString(), 120);
                if (!string.IsNullOrWhiteSpace(val))
                {
                    return val;
                }
            }
        }

        return null;
    }

    private static long SaturatingAdd(long a, long b) =>
        b > 0 && a > long.MaxValue - b ? long.MaxValue : a + b;

    private static void AddDetectorHitCapped(Dictionary<string, long> detectorHits, string detector, long delta)
    {
        if (detectorHits.TryGetValue(detector, out var existing))
        {
            detectorHits[detector] = SaturatingAdd(existing, delta);
        }
        else if (detectorHits.Count < MaxStoredIds)
        {
            detectorHits[detector] = delta;
        }
    }

    private static bool TryReadBoundedBytes(
        string fullPath,
        long maxBytes,
        out byte[] bytes,
        out string error,
        out int exitCode)
    {
        bytes = Array.Empty<byte>();
        error = string.Empty;
        exitCode = 0;

        try
        {
            using var fs = RuntimeGuardFileSafety.TryOpenSafeReadStream(fullPath, maxBytes, allowEmpty: true);
            if (fs is null)
            {
                error = $"Refused to open file safely (missing, symlink/reparse point, non-regular file/FIFO, or exceeds {maxBytes} bytes).";
                exitCode = 64;
                return false;
            }

            using var ms = new MemoryStream();
            var buffer = new byte[65536];
            long total = 0;
            int read;
            while ((read = fs.Read(buffer, 0, buffer.Length)) > 0)
            {
                total += read;
                if (total > maxBytes)
                {
                    error = $"Input file exceeded the 25 MiB cap ({maxBytes} bytes) while reading.";
                    exitCode = 64;
                    return false;
                }

                ms.Write(buffer, 0, read);
            }

            bytes = ms.ToArray();
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            error = $"Could not read file: {ex.Message}";
            exitCode = 64;
            return false;
        }
    }

    private static string DecodeUtf8WithoutBom(byte[] bytes)
    {
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
        }

        return Encoding.UTF8.GetString(bytes);
    }

    private static string Sha256Hex(byte[] data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
}
