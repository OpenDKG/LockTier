// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using LockTier.Contracts;
using LockTier.Core.Protection;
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

    public Func<string, bool>? IsAllowedSha256 { get; set; }

    public DeepFileScannerEngine(
        NeuralGuardClient? neuralClient = null,
        CirclNsrlClient? nsrlClient = null,
        OsAvCorroborator? osAvCorroborator = null,
        OsvDependencyScanner? osvScanner = null,
        Func<string, string?, CancellationToken, Task<NeuralStaticScanResult?>>? neuralScanOverride = null,
        Func<string, bool>? signatureCheckOverride = null,
        Func<string, bool>? isAllowedSha256 = null)
    {
        _ownsNsrl = nsrlClient is null;
        _ownsOsv = osvScanner is null;
        _nsrl = nsrlClient ?? new CirclNsrlClient();
        _osAv = osAvCorroborator ?? new OsAvCorroborator();
        _osv = osvScanner ?? new OsvDependencyScanner();
        _signatureCheck = signatureCheckOverride ?? DefaultSignatureCheck;
        IsAllowedSha256 = isAllowedSha256;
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
            if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(filePath))
            {
                return ErrorResult(displayName, filePath, targetKind, options.ProcessId, "UNC, device, or extended paths are not permitted.");
            }

            if (!Path.IsPathFullyQualified(filePath))
            {
                return ErrorResult(displayName, filePath, targetKind, options.ProcessId, "File path must be absolute.");
            }

            fullPath = Path.GetFullPath(filePath);
            if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(fullPath) || !Path.IsPathFullyQualified(fullPath))
            {
                return ErrorResult(displayName, fullPath, targetKind, options.ProcessId, "UNC, device, or extended paths are not permitted.");
            }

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
                var largeSigned = _signatureCheck(fullPath);
                var largeSigSummary = largeSigned
                    ? "Valid OS / vendor signature verified"
                    : "Unsigned or untrusted signature";
                var largeFileName = Path.GetFileName(fullPath);
                var largeDisplayName = string.IsNullOrWhiteSpace(displayName) ? largeFileName : displayName;
                var largeOsAv = options.EnableOsAv
                    ? await ScanOsAvNullableAsync(fullPath, ct).ConfigureAwait(false)
                    : null;

                var sizeMb = info.Length / (1024.0 * 1024.0);
                if (largeOsAv?.Malicious == true)
                {
                    return new DeepScanResult
                    {
                        TargetKind = targetKind,
                        Verdict = DeepScanVerdict.Malicious,
                        DisplayName = largeDisplayName,
                        TargetPath = fullPath,
                        FileSize = info.Length,
                        ProcessId = options.ProcessId,
                        IsSignedTrusted = largeSigned,
                        SignatureSummary = largeSigSummary,
                        OsAv = largeOsAv,
                        EngineChipsSummary = $"{largeOsAv.EngineName} · >64 MB",
                        Explanation = $"{largeFileName} ({sizeMb:0.1} MB) exceeded the 64 MB static YARA-X cap, and {largeOsAv.EngineName} flagged '{largeOsAv.ThreatName ?? "threat"}'.",
                    };
                }

                var largeOsAvClean = largeOsAv is { Available: true, Malicious: false };
                var largeVerified = largeSigned || largeOsAvClean;
                var avSummary = largeOsAvClean
                    ? $"{largeOsAv!.EngineName} reported no threats"
                    : options.EnableOsAv
                        ? "OS AV was unavailable or did not return a verdict"
                        : "OS AV corroboration was disabled";
                return new DeepScanResult
                {
                    TargetKind = targetKind,
                    Verdict = largeVerified ? DeepScanVerdict.Clean : DeepScanVerdict.Suspicious,
                    DisplayName = largeDisplayName,
                    TargetPath = fullPath,
                    FileSize = info.Length,
                    ProcessId = options.ProcessId,
                    IsSignedTrusted = largeSigned,
                    SignatureSummary = largeSigSummary,
                    OsAv = largeOsAv,
                    EngineChipsSummary = largeSigned
                        ? "Signed · >64 MB (Static Skipped)"
                        : largeOsAvClean
                            ? $"{largeOsAv!.EngineName} · >64 MB (Static Skipped)"
                            : "Unverified · >64 MB (Static Skipped)",
                    Explanation = string.Format(
                        CultureInfo.InvariantCulture,
                        "{0} ({1:0.1} MB) exceeds the 64 MB local static YARA-X/EMBER cap. Signature check ({2}); {3}.",
                        largeFileName,
                        sizeMb,
                        largeSigSummary,
                        avSummary),
                };
            }

            var (sha256, bytesRead) = await ComputeSha256BoundedAsync(fullPath, ct).ConfigureAwait(false);
            var isSigned = _signatureCheck(fullPath);
            var sigSummary = isSigned
                ? "Valid OS / vendor signature verified"
                : "Unsigned or untrusted signature";

            var fileName = Path.GetFileName(fullPath);
            var resolvedDisplayName = string.IsNullOrWhiteSpace(displayName) ? fileName : displayName;

            if (ProtectedProcesses.IsOwnLockTierBinary(fullPath, options.ProcessId ?? 0))
            {
                return new DeepScanResult
                {
                    TargetKind = targetKind,
                    Verdict = DeepScanVerdict.KnownGood,
                    DisplayName = resolvedDisplayName,
                    TargetPath = fullPath,
                    Sha256 = sha256,
                    FileSize = bytesRead,
                    ProcessId = options.ProcessId,
                    IsSignedTrusted = isSigned,
                    SignatureSummary = isSigned ? sigSummary : "LockTier protected binary",
                    EngineChipsSummary = isSigned ? "LockTier Protected · Signed" : "LockTier Protected",
                    Explanation = $"{fileName} is LockTier's own protected binary and is confirmed Known Good so LockTier never flags itself.",
                };
            }

            if (IsAllowedSha256?.Invoke(sha256) == true)
            {
                return new DeepScanResult
                {
                    TargetKind = targetKind,
                    Verdict = DeepScanVerdict.KnownGood,
                    DisplayName = resolvedDisplayName,
                    TargetPath = fullPath,
                    Sha256 = sha256,
                    FileSize = bytesRead,
                    ProcessId = options.ProcessId,
                    IsSignedTrusted = isSigned,
                    SignatureSummary = sigSummary,
                    EngineChipsSummary = isSigned ? "Allowlisted · Signed" : "Allowlisted",
                    Explanation = $"{fileName} is marked Known Good (Allowed) because its SHA-256 ({sha256[..16]}…) is in the local benign allowlist.",
                };
            }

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

            // Windows catalog-signed system binaries (e.g. powershell.exe) carry their signature
            // in the OS security catalog rather than an embedded PE Authenticode directory.
            // Suppress the contradictory "Unsigned PE binary" static note when OS verification succeeded.
            if (isSigned && neural is not null && neural.TopFeatures.Count > 0)
            {
                var filteredFeatures = neural.TopFeatures
                    .Where(f => !f.Contains("Unsigned PE binary", StringComparison.OrdinalIgnoreCase))
                    .ToArray();
                if (filteredFeatures.Length != neural.TopFeatures.Count)
                {
                    neural = neural with { TopFeatures = filteredFeatures };
                }
            }

            var (verdict, chips, explanation) = SynthesizeVerdict(
                fileName,
                isSigned,
                nsrl,
                neural,
                osAv);

            return new DeepScanResult
            {
                TargetKind = targetKind,
                Verdict = verdict,
                DisplayName = resolvedDisplayName,
                TargetPath = fullPath,
                Sha256 = sha256,
                FileSize = bytesRead,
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
            if (report.HasError)
            {
                return
                [
                    new DeepScanResult
                    {
                        TargetKind = DeepScanTargetKind.Dependency,
                        Verdict = DeepScanVerdict.Error,
                        DisplayName = Path.GetFileName(projectPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)),
                        TargetPath = Path.GetFullPath(projectPath),
                        SignatureSummary = $"OSV.dev ({report.LockfilesParsed} lockfiles, {report.PackagesParsed} packages)",
                        EngineChipsSummary = "OSV.dev Error",
                        Explanation = report.Summary,
                        ErrorMessage = report.ErrorMessage ?? report.Summary,
                    },
                ];
            }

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

        var results = new List<DeepScanResult>(report.Vulnerabilities.Count + (report.HasError ? 1 : 0));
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

        if (report.HasError)
        {
            results.Add(new DeepScanResult
            {
                TargetKind = DeepScanTargetKind.Dependency,
                Verdict = DeepScanVerdict.Error,
                DisplayName = Path.GetFileName(projectPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)),
                TargetPath = Path.GetFullPath(projectPath),
                SignatureSummary = $"OSV.dev partial error ({report.LockfilesParsed} lockfiles, {report.PackagesParsed} packages)",
                EngineChipsSummary = "OSV.dev Partial Error",
                Explanation = report.Summary,
                ErrorMessage = report.ErrorMessage ?? report.Summary,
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
        var hasEicarMatch = yaraHit &&
            neural!.YaraMatches.Any(m =>
                m.Rule.Contains("EICAR", StringComparison.OrdinalIgnoreCase) ||
                m.Tags.Any(t => string.Equals(t, "eicar", StringComparison.OrdinalIgnoreCase)));
        var isBuiltInHeuristicYaraOnly = yaraHit && !hasEicarMatch &&
            neural!.YaraMatches.All(m =>
                m.Tags.Any(t => string.Equals(t, "heuristic", StringComparison.OrdinalIgnoreCase)) ||
                string.Equals(m.Rule, "LockTier_PE_ProcessInjection_Imports", StringComparison.OrdinalIgnoreCase));
        var isBuiltInNonEicarHeuristicOnly = isBuiltInHeuristicYaraOnly &&
            (string.Equals(neural?.YaraRulesSource, "built-in", StringComparison.OrdinalIgnoreCase) ||
             neural!.YaraMatches.All(m =>
                 m.Rule.StartsWith("LockTier_", StringComparison.OrdinalIgnoreCase) ||
                 m.Tags.Any(t => string.Equals(t, "heuristic", StringComparison.OrdinalIgnoreCase))));
        // Validly signed OS/vendor binaries (e.g. Chrome, Edge WebView2, Vivaldi, Electron)
        // legitimately import process-sandbox APIs and update frequently ahead of CIRCL NSRL.
        // Never classify a validly signed binary as Malicious from a built-in heuristic import
        // rule alone when OS AV and EMBER2024 report clean. EICAR and non-heuristic YARA rules
        // are NEVER suppressed.
        var yaraSuppressedBySignedVendor = isBuiltInHeuristicYaraOnly && isSigned && !osAvHit && !emberHigh;
        var yaraSuppressedByNsrlAndSignature = isBuiltInNonEicarHeuristicOnly && nsrlKnownGood && isSigned && !osAvHit;
        var yaraSuppressed = yaraSuppressedBySignedVendor || yaraSuppressedByNsrlAndSignature;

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

        if ((yaraHit && !yaraSuppressed) || osAvHit || (emberHigh && !(nsrlKnownGood && isSigned)))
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
            if (yaraSuppressedByNsrlAndSignature)
            {
                var rules = string.Join(", ", neural!.YaraMatches.Take(3).Select(m => m.Rule));
                return (
                    DeepScanVerdict.KnownGood,
                    chips,
                    $"{fileName} is confirmed Known Good: its SHA-256 matches the CIRCL NSRL baseline ({nsrl!.Summary}) and its OS/vendor signature is valid. Heuristic built-in YARA-X rule match(es) ({rules}) were downgraded because both NSRL and signature verification succeeded and OS AV reported zero threats.");
            }

            if (emberHigh)
            {
                return (
                    DeepScanVerdict.KnownGood,
                    chips,
                    string.Format(
                        CultureInfo.InvariantCulture,
                        "{0} is confirmed Known Good: its SHA-256 matches the CIRCL NSRL baseline ({1}) and its OS/vendor signature is valid. An elevated EMBER2024 static score ({2:0.00}) was downgraded because both NSRL and signature verification succeeded and YARA-X / OS AV reported zero threats.",
                        fileName,
                        nsrl!.Summary,
                        emberScore!.Value));
            }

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
            var trustContext = isSigned
                ? "and was not found in the CIRCL NSRL known-good baseline (despite carrying a valid vendor signature)"
                : "without a trusted vendor signature or CIRCL NSRL match";
            return (
                DeepScanVerdict.Suspicious,
                chips,
                $"{fileName} is marked Suspicious because {detail} {trustContext}. No YARA-X or OS AV signature matched yet — inspect the traits below or run an optional VirusTotal hash check before executing.");
        }

        if (nsrlKnownGood)
        {
            return (
                DeepScanVerdict.KnownGood,
                chips,
                $"{fileName} matches the CIRCL NSRL known-good hash database ({nsrl!.Summary}), and all local static and OS AV engines reported clean.");
        }

        var cleanDetail = yaraSuppressedBySignedVendor
            ? $"{fileName} carries a valid OS/vendor signature and OS AV reported clean. Built-in heuristic API import match ({string.Join(", ", neural!.YaraMatches.Take(3).Select(m => m.Rule))}) is expected for browser sandboxes, debuggers, and multi-process runtimes."
            : isSigned
                ? $"{fileName} carries a valid trusted signature and passed all enabled local engines (YARA-X, static analysis, OS AV) with zero detections."
                : $"{fileName} passed all enabled local engines (YARA-X, static analysis, OS AV) with zero detections. No trusted signature or CIRCL NSRL entry was found, which is normal for custom or newly compiled files.";
        return (DeepScanVerdict.Clean, chips, cleanDetail);
    }

    private static bool DefaultSignatureCheck(string fullPath) =>
        BinarySignatureVerifier.HasTrustedAuthenticodeSignature(fullPath) ||
        WormLateralMovementGuard.IsTrustedLinuxInstalledBinary(fullPath);

    private static async Task<(string Sha256, long BytesRead)> ComputeSha256BoundedAsync(string fullPath, CancellationToken ct)
    {
        var stream = RuntimeGuardFileSafety.TryOpenSafeReadStream(fullPath, maxBytes: MaxFileSizeBytes, allowEmpty: true, useAsync: true);
        if (stream is null)
        {
            throw new IOException("Refused to open unsafe, symlinked, oversized, or non-regular file for hashing.");
        }

        await using (stream)
        {
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[65536];
            long totalRead = 0;

            while (true)
            {
                var remaining = MaxFileSizeBytes - totalRead;
                var toRead = (int)Math.Min(buffer.Length, remaining + 1);
                var read = await stream.ReadAsync(buffer.AsMemory(0, toRead), ct).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
                if (totalRead > MaxFileSizeBytes)
                {
                    throw new InvalidOperationException("File exceeds the 64 MB deep scan limit.");
                }

                hasher.AppendData(buffer, 0, read);
            }

            return (Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant(), totalRead);
        }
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
