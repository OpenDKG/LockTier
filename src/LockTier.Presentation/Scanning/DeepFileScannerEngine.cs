// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using LockTier.Contracts;
using LockTier.Core.RuntimeGuards;

namespace LockTier.Presentation.Scanning;

/// <summary>
/// Zero-API-key multi-engine deep file &amp; dependency scanner orchestrator:
/// 1. Local SHA-256 + Authenticode / OS trust verification
/// 2. CIRCL NSRL hash-only known-good lookup (FP killer, Strict-Offline safe)
/// 3. Local YARA-X + lazy EMBER2024 ONNX static ML via locktier-neurald (POST /scan-file)
/// 4. Native OS AV read-only corroboration (Windows Defender MpCmdRun / ClamAV clamscan)
/// 5. OSV.dev project lockfile dependency CVE scanner (Strict-Offline safe)
/// </summary>
public sealed class DeepFileScannerEngine : IDisposable
{
    public const long MaxFileSizeBytes = 64L * 1024 * 1024;

    private readonly CirclNsrlClient _nsrl;
    private readonly OsAvCorroborator _osAv;
    private readonly OsvDependencyScanner _osv;
    private readonly Func<string, string?, CancellationToken, Task<NeuralStaticScanResult?>> _neuralScanFunc;
    private readonly Func<string, bool> _signatureCheck;
    private readonly bool _ownsNsrl;
    private readonly bool _ownsOsv;

    public DeepFileScannerEngine(
        NeuralGuardClient? neuralClient = null,
        CirclNsrlClient? nsrlClient = null,
        OsAvCorroborator? osAvCorroborator = null,
        OsvDependencyScanner? osvScanner = null,
        Func<string, string?, CancellationToken, Task<NeuralStaticScanResult?>>? neuralScanOverride = null,
        Func<string, bool>? signatureCheckOverride = null)
    {
        _ownsNsrl = nsrlClient is null;
        _ownsOsv = osvScanner is null;
        _nsrl = nsrlClient ?? new CirclNsrlClient();
        _osAv = osAvCorroborator ?? new OsAvCorroborator();
        _osv = osvScanner ?? new OsvDependencyScanner();
        _signatureCheck = signatureCheckOverride ?? DefaultSignatureCheck;
        _neuralScanFunc = neuralScanOverride ?? (async (path, entityId, ct) =>
            neuralClient is not null
                ? await neuralClient.ScanFileAsync(path, entityId, ct).ConfigureAwait(false)
                : null);
    }

    public async Task<DeepScanResult> ScanFileAsync(
        string filePath,
        DeepScanOptions? options = null,
        CancellationToken ct = default)
    {
        options ??= new DeepScanOptions();
        var displayName = string.IsNullOrWhiteSpace(options.ProcessName)
            ? Path.GetFileName(filePath)
            : $"{options.ProcessName} (PID {options.ProcessId})";
        var targetKind = options.ProcessId is > 0 ? DeepScanTargetKind.Process : DeepScanTargetKind.File;

        if (string.IsNullOrWhiteSpace(filePath))
        {
            return ErrorResult(displayName, filePath ?? string.Empty, targetKind, options.ProcessId, "No file path provided.");
        }

        string fullPath;
        try
        {
            if (!Path.IsPathRooted(filePath))
            {
                return ErrorResult(displayName, filePath, targetKind, options.ProcessId, "File path must be absolute.");
            }

            fullPath = Path.GetFullPath(filePath);
            if (PathSafety.IsReparsePointInPath(fullPath))
            {
                return ErrorResult(displayName, fullPath, targetKind, options.ProcessId, "Refusing to scan symlink or NTFS reparse point.");
            }

            var info = new FileInfo(fullPath);
            if (!info.Exists)
            {
                return ErrorResult(displayName, fullPath, targetKind, options.ProcessId, "File not found.");
            }

            if (info.Length > MaxFileSizeBytes)
            {
                return ErrorResult(displayName, fullPath, targetKind, options.ProcessId, "File exceeds the 64 MB deep scan limit.");
            }

            var sha256 = await ComputeSha256Async(fullPath, ct).ConfigureAwait(false);
            var isSigned = _signatureCheck(fullPath);
            var sigSummary = isSigned
                ? "Valid OS / vendor signature verified"
                : "Unsigned or untrusted signature";

            Task<CirclNsrlResult?> nsrlTask = options.EnableCirclNsrl
                ? LookupNsrlNullableAsync(sha256, ct)
                : Task.FromResult<CirclNsrlResult?>(null);

            var neuralTask = options.EnableYaraAndEmber
                ? SafeInvokeNeuralAsync(fullPath, options.EntityId, ct)
                : Task.FromResult<NeuralStaticScanResult?>(null);

            Task<OsAvResult?> osAvTask = options.EnableOsAv
                ? ScanOsAvNullableAsync(fullPath, ct)
                : Task.FromResult<OsAvResult?>(null);

            await Task.WhenAll(nsrlTask, neuralTask, osAvTask).ConfigureAwait(false);

            var nsrl = await nsrlTask.ConfigureAwait(false);
            var neural = await neuralTask.ConfigureAwait(false);
            var osAv = await osAvTask.ConfigureAwait(false);

            var (verdict, chips, explanation) = SynthesizeVerdict(
                Path.GetFileName(fullPath),
                isSigned,
                nsrl,
                neural,
                osAv);

            return new DeepScanResult
            {
                TargetKind = targetKind,
                Verdict = verdict,
                DisplayName = string.IsNullOrWhiteSpace(displayName) ? Path.GetFileName(fullPath) : displayName,
                TargetPath = fullPath,
                Sha256 = sha256,
                FileSize = info.Length,
                ProcessId = options.ProcessId,
                IsSignedTrusted = isSigned,
                SignatureSummary = sigSummary,
                Nsrl = nsrl,
                NeuralStatic = neural,
                OsAv = osAv,
                EngineChipsSummary = chips,
                Explanation = explanation,
            };
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return ErrorResult(displayName, filePath, targetKind, options.ProcessId, ex.Message);
        }
    }

    public async Task<IReadOnlyList<DeepScanResult>> ScanDependenciesAsync(
        string projectPath,
        CancellationToken ct = default)
    {
        var report = await _osv.ScanPathAsync(projectPath, ct).ConfigureAwait(false);
        if (report.Vulnerabilities.Count == 0)
        {
            return
            [
                new DeepScanResult
                {
                    TargetKind = DeepScanTargetKind.Dependency,
                    Verdict = DeepScanVerdict.Clean,
                    DisplayName = Path.GetFileName(projectPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)),
                    TargetPath = Path.GetFullPath(projectPath),
                    SignatureSummary = $"OSV.dev ({report.LockfilesParsed} lockfiles, {report.PackagesParsed} packages)",
                    EngineChipsSummary = report.SkippedOffline ? "OSV.dev Offline" : "OSV.dev Clean",
                    Explanation = report.Summary,
                },
            ];
        }

        var results = new List<DeepScanResult>(report.Vulnerabilities.Count);
        foreach (var v in report.Vulnerabilities)
        {
            var fixNote = string.IsNullOrWhiteSpace(v.FixedVersion)
                ? "No fixed version is published yet; review upstream advisories."
                : $"Upgrade {v.PackageName} to version {v.FixedVersion} or newer to remediate.";
            results.Add(new DeepScanResult
            {
                TargetKind = DeepScanTargetKind.Dependency,
                Verdict = DeepScanVerdict.Vulnerable,
                DisplayName = $"{v.PackageName} {v.PackageVersion} ({v.VulnerabilityId})",
                TargetPath = v.LockfilePath,
                SignatureSummary = $"{v.Ecosystem} dependency in {Path.GetFileName(v.LockfilePath)}",
                Vulnerability = v,
                EngineChipsSummary = $"OSV.dev · {v.VulnerabilityId} ({v.Severity})",
                Explanation = $"{v.PackageName}@{v.PackageVersion} ({v.Ecosystem}) matches known vulnerability {v.VulnerabilityId} ({v.Severity}): {v.Summary} {fixNote}",
            });
        }

        return results;
    }

    private async Task<CirclNsrlResult?> LookupNsrlNullableAsync(string sha256, CancellationToken ct) =>
        await _nsrl.LookupSha256Async(sha256, ct).ConfigureAwait(false);

    private async Task<OsAvResult?> ScanOsAvNullableAsync(string fullPath, CancellationToken ct) =>
        await _osAv.ScanFileAsync(fullPath, ct).ConfigureAwait(false);

    private async Task<NeuralStaticScanResult?> SafeInvokeNeuralAsync(string fullPath, string? entityId, CancellationToken ct)
    {
        try
        {
            return await _neuralScanFunc(fullPath, entityId, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new NeuralStaticScanResult(
                Available: false,
                Sha256: null,
                FileSize: 0,
                Format: "unknown",
                YaraMatches: Array.Empty<YaraMatchInfo>(),
                YaraRulesSource: "unavailable",
                EmberScore: null,
                EmberModelVersion: null,
                EmberLoaded: false,
                Entropy: 0,
                MaxSectionEntropy: 0,
                HasRwxSection: false,
                TopFeatures: Array.Empty<string>(),
                Malicious: false,
                Suspicious: false,
                TaintInjected: false,
                Error: ex.Message);
        }
    }

    private static (DeepScanVerdict Verdict, string Chips, string Explanation) SynthesizeVerdict(
        string fileName,
        bool isSigned,
        CirclNsrlResult? nsrl,
        NeuralStaticScanResult? neural,
        OsAvResult? osAv)
    {
        var yaraCount = neural?.YaraMatches.Count ?? 0;
        var emberScore = neural?.EmberScore;
        var osAvHit = osAv?.Malicious == true;
        var yaraHit = yaraCount > 0;
        var emberHigh = emberScore is >= 0.85f;
        var emberMedium = emberScore is >= 0.55f and < 0.85f;
        var nsrlKnownGood = nsrl?.IsKnownGood == true;

        var chipParts = new List<string>();
        if (yaraHit)
        {
            chipParts.Add($"YARA-X ({yaraCount})");
        }
        if (emberScore.HasValue)
        {
            chipParts.Add(string.Format(CultureInfo.InvariantCulture, "EMBER {0:0.00}", emberScore.Value));
        }
        if (osAvHit)
        {
            chipParts.Add(osAv!.EngineName);
        }
        if (nsrlKnownGood)
        {
            chipParts.Add("NSRL");
        }
        if (isSigned)
        {
            chipParts.Add("Signed");
        }
        if (chipParts.Count == 0)
        {
            chipParts.Add(neural?.Available == true ? "YARA-X Clean" : "Local Hash");
        }

        var chips = string.Join(" · ", chipParts);
        var sb = new StringBuilder();

        if (yaraHit || osAvHit || (emberHigh && !(nsrlKnownGood && isSigned)))
        {
            var reasons = new List<string>();
            if (yaraHit)
            {
                var rules = string.Join(", ", neural!.YaraMatches.Take(3).Select(m => m.Rule));
                reasons.Add($"YARA-X matched {yaraCount} rule(s): {rules}");
            }
            if (emberHigh)
            {
                reasons.Add(string.Format(CultureInfo.InvariantCulture, "EMBER2024 static ML scored {0:0.00}", emberScore!.Value));
            }
            if (osAvHit)
            {
                reasons.Add($"{osAv!.EngineName} flagged '{osAv.ThreatName ?? "threat"}'");
            }

            sb.Append(CultureInfo.InvariantCulture, $"{fileName} is classified as Malicious because {string.Join("; ", reasons)}. ");
            if (neural?.TopFeatures.Count > 0)
            {
                sb.Append(CultureInfo.InvariantCulture, $"Key static traits: {string.Join("; ", neural.TopFeatures.Take(2))}. ");
            }
            sb.Append(isSigned
                ? "Even though a signature is present, corroborated static/AV detections indicate active risk — review or quarantine immediately."
                : "The file lacks a trusted vendor signature — quarantine or block outbound traffic unless you built it yourself.");
            return (DeepScanVerdict.Malicious, chips, sb.ToString().Trim());
        }

        if (nsrlKnownGood && isSigned)
        {
            return (
                DeepScanVerdict.KnownGood,
                chips,
                $"{fileName} is confirmed Known Good: its SHA-256 matches the CIRCL NSRL baseline ({nsrl!.Summary}) and its OS/vendor signature is valid. YARA-X and OS AV reported zero threats, protecting against false positives.");
        }

        if (emberMedium || (neural?.Suspicious == true && !isSigned))
        {
            var detail = emberMedium
                ? string.Format(CultureInfo.InvariantCulture, "EMBER2024 scored {0:0.00} (advisory range)", emberScore!.Value)
                : "static PE/ELF analysis found RWX sections and suspicious API imports";
            return (
                DeepScanVerdict.Suspicious,
                chips,
                $"{fileName} is marked Suspicious because {detail} without a trusted vendor signature or CIRCL NSRL match. No YARA-X or OS AV signature matched yet — inspect the traits below or run an optional VirusTotal hash check before executing.");
        }

        if (nsrlKnownGood)
        {
            return (
                DeepScanVerdict.KnownGood,
                chips,
                $"{fileName} matches the CIRCL NSRL known-good hash database ({nsrl!.Summary}), and all local static and OS AV engines reported clean.");
        }

        var cleanDetail = isSigned
            ? $"{fileName} carries a valid trusted signature and passed all enabled local engines (YARA-X, static analysis, OS AV) with zero detections."
            : $"{fileName} passed all enabled local engines (YARA-X, static analysis, OS AV) with zero detections. No trusted signature or CIRCL NSRL entry was found, which is normal for custom or newly compiled files.";
        return (DeepScanVerdict.Clean, chips, cleanDetail);
    }

    private static bool DefaultSignatureCheck(string fullPath) =>
        BinarySignatureVerifier.HasTrustedAuthenticodeSignature(fullPath) ||
        WormLateralMovementGuard.IsTrustedLinuxInstalledBinary(fullPath);

    private static async Task<string> ComputeSha256Async(string fullPath, CancellationToken ct)
    {
        await using var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, useAsync: true);
        var hash = await SHA256.HashDataAsync(stream, ct).ConfigureAwait(false);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static DeepScanResult ErrorResult(
        string displayName,
        string path,
        DeepScanTargetKind kind,
        int? pid,
        string error) => new()
        {
            TargetKind = kind,
            Verdict = DeepScanVerdict.Error,
            DisplayName = string.IsNullOrWhiteSpace(displayName) ? path : displayName,
            TargetPath = path,
            ProcessId = pid,
            EngineChipsSummary = "Scan Error",
            Explanation = $"Could not scan target: {error}",
            ErrorMessage = error,
        };

    public void Dispose()
    {
        if (_ownsNsrl)
        {
            _nsrl.Dispose();
        }
        if (_ownsOsv)
        {
            _osv.Dispose();
        }
    }
}
