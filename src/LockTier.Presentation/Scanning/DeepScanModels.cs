// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Presentation.Scanning;

public enum DeepScanVerdict
{
    Clean,
    KnownGood,
    Suspicious,
    Vulnerable,
    Malicious,
    Error,
}

public enum DeepScanTargetKind
{
    File,
    Process,
    Dependency,
}

public sealed record YaraMatchInfo(
    string Rule,
    string Namespace,
    IReadOnlyList<string> Tags);

public sealed record CirclNsrlResult(
    bool Checked,
    bool IsKnownGood,
    bool SkippedOffline,
    string? FileName,
    string? ProductName,
    string? Source,
    string Summary);

public sealed record OsAvResult(
    bool Available,
    bool Malicious,
    string EngineName,
    string? ThreatName,
    string Summary);

public sealed record OsvVulnerabilityInfo(
    string PackageName,
    string PackageVersion,
    string Ecosystem,
    string LockfilePath,
    string VulnerabilityId,
    string Severity,
    string Summary,
    string? FixedVersion,
    string? AffectedRange);

public sealed record NeuralStaticScanResult(
    bool Available,
    string? Sha256,
    long FileSize,
    string Format,
    IReadOnlyList<YaraMatchInfo> YaraMatches,
    string YaraRulesSource,
    float? EmberScore,
    string? EmberModelVersion,
    bool EmberLoaded,
    float Entropy,
    float MaxSectionEntropy,
    bool HasRwxSection,
    IReadOnlyList<string> TopFeatures,
    bool Malicious,
    bool Suspicious,
    bool TaintInjected,
    string? Error = null);

public sealed record DeepScanOptions
{
    public bool EnableCirclNsrl { get; init; } = true;
    public bool EnableYaraAndEmber { get; init; } = true;
    public bool EnableOsAv { get; init; } = true;
    public bool EnableVirusTotal { get; init; }
    public string? EntityId { get; init; }
    public int? ProcessId { get; init; }
    public string? ProcessName { get; init; }
}

public sealed record DeepScanResult
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public DateTimeOffset ScannedUtc { get; init; } = DateTimeOffset.UtcNow;
    public DeepScanTargetKind TargetKind { get; init; } = DeepScanTargetKind.File;
    public DeepScanVerdict Verdict { get; init; } = DeepScanVerdict.Clean;
    public string DisplayName { get; init; } = string.Empty;
    public string TargetPath { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public long FileSize { get; init; }
    public int? ProcessId { get; init; }
    public bool IsSignedTrusted { get; init; }
    public string SignatureSummary { get; init; } = "Not checked";
    public CirclNsrlResult? Nsrl { get; init; }
    public NeuralStaticScanResult? NeuralStatic { get; init; }
    public OsAvResult? OsAv { get; init; }
    public OsvVulnerabilityInfo? Vulnerability { get; init; }
    public string? VirusTotalSummary { get; init; }
    public string EngineChipsSummary { get; init; } = string.Empty;
    public string Explanation { get; init; } = string.Empty;
    public string? ErrorMessage { get; init; }
}
