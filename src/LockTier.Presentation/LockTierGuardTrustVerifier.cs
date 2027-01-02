// SPDX-License-Identifier: GPL-3.0-or-later
#pragma warning disable SYSLIB5006 // .NET 10 MLDsa APIs are marked evaluation-only; guarded by MLDsa.IsSupported at runtime.
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace LockTier.Presentation;

public sealed record FeedTrustResult(
    bool IsValid,
    long Sequence,
    string? BloomSha256,
    string? BlackboxSha256,
    string Reason,
    bool PqcVerified = false,
    string? PqcAlgorithm = null);

/// <summary>
/// TUF-style detached verifier for LockTierGuard's /v1/trust/manifest.json with monotonic
/// anti-rollback sequence tracking and expiration checks. Supports legacy ECDSA P-256 manifests
/// ({@code signature_b64}) and a hybrid ECDSA P-256 + NIST FIPS 204 ML-DSA-65 mode
/// ({@code pqc_algorithm} / {@code pqc_signature_b64}) with fail-closed PQC enforcement.
/// </summary>
public sealed class LockTierGuardTrustVerifier
{
    public const string PinnedFeedSpkiBase64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErYEzEoZDVWkcoho4W1QsmIYFFKQ3xxb5+oraqkYezPRkOMSy32PWNzkrzhvaZwsjsFn+Oi6X4/OjmE1T8xQVjQ==";

    public const string PqcAlgorithmMlDsa65 = "ML-DSA-65";

    public const int MaxManifestChars = 1024 * 1024;
    public const int MaxSignatureBase64Chars = 512;
    public const int MaxSignatureBytes = 256;
    public const int MaxPqcSignatureBase64Chars = 6144;
    public const int MaxPqcSignatureBytes = 4096;
    public const int MaxPqcSpkiBase64Chars = 4096;
    public static readonly TimeSpan MaxFutureLifetime = TimeSpan.FromDays(366);

    private readonly string _sequenceStatePath;
    private readonly string _spkiBase64;
    private readonly string? _pqcSpkiBase64;
    private readonly bool _requirePqc;

    public LockTierGuardTrustVerifier(
        string? sequenceStatePath = null,
        string? overrideSpkiBase64 = null,
        string? overridePqcSpkiBase64 = null,
        bool requirePqc = false)
    {
        if (!string.IsNullOrWhiteSpace(sequenceStatePath))
        {
            _sequenceStatePath = sequenceStatePath;
        }
        else
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(appData)) appData = Path.GetTempPath();
            _sequenceStatePath = Path.Combine(appData, "LockTier", "feed-trust-seq.txt");
        }

        _spkiBase64 = string.IsNullOrWhiteSpace(overrideSpkiBase64) ? PinnedFeedSpkiBase64 : overrideSpkiBase64;
        _pqcSpkiBase64 = string.IsNullOrWhiteSpace(overridePqcSpkiBase64) ? null : overridePqcSpkiBase64.Trim();
        _requirePqc = requirePqc;
    }

    public FeedTrustResult VerifyManifestJson(string rawJson, DateTimeOffset? nowUtc = null)
    {
        if (string.IsNullOrWhiteSpace(rawJson) || rawJson.Length > MaxManifestChars)
        {
            return new FeedTrustResult(false, 0, null, null, "Empty or oversized trust manifest.");
        }

        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || McpStdioWrapperGuard.HasDuplicateJsonProperties(root))
            {
                return new FeedTrustResult(false, 0, null, null, "Trust manifest must be a JSON object without duplicate property names.");
            }
            if (!root.TryGetProperty("payload", out var payloadEl) || payloadEl.ValueKind != JsonValueKind.Object)
            {
                return new FeedTrustResult(false, 0, null, null, "Missing payload object.");
            }

            if (!root.TryGetProperty("signature_b64", out var sigEl) || sigEl.ValueKind != JsonValueKind.String)
            {
                return new FeedTrustResult(false, 0, null, null, "Missing detached ECDSA signature.");
            }

            var sigText = sigEl.GetString() ?? string.Empty;
            if (sigText.Length == 0 || sigText.Length > MaxSignatureBase64Chars)
            {
                return new FeedTrustResult(false, 0, null, null, "Detached ECDSA signature is empty or oversized.");
            }

            var sigBytes = Convert.FromBase64String(sigText);
            if (sigBytes.Length is 0 or > MaxSignatureBytes)
            {
                return new FeedTrustResult(false, 0, null, null, "Detached ECDSA signature length is invalid.");
            }
            var canonical = CanonicalizeJson(payloadEl);
            var canonicalBytes = Encoding.UTF8.GetBytes(canonical);

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(_spkiBase64), out _);
            if (!ecdsa.VerifyData(canonicalBytes, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                return new FeedTrustResult(false, 0, null, null, "ECDSA P-256 signature verification failed.");
            }

            var pqcFailure = VerifyPqcSignature(root, canonicalBytes, out var pqcVerified);
            if (pqcFailure is not null)
            {
                return new FeedTrustResult(false, 0, null, null, pqcFailure);
            }

            var seq = payloadEl.TryGetProperty("sequence", out var seqEl) && seqEl.TryGetInt64(out var s) ? s : 0;
            if (seq <= 0)
            {
                return new FeedTrustResult(false, 0, null, null, "Invalid monotonic sequence number.");
            }

            var now = nowUtc ?? DateTimeOffset.UtcNow;
            if (!payloadEl.TryGetProperty("expires_utc", out var expEl) ||
                expEl.ValueKind != JsonValueKind.String ||
                !DateTimeOffset.TryParse(
                    expEl.GetString(),
                    System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                    out var expiresUtc))
            {
                return new FeedTrustResult(false, seq, null, null, "Missing or invalid expires_utc timestamp (anti-freeze).");
            }

            if (expiresUtc < now)
            {
                return new FeedTrustResult(false, seq, null, null, $"Trust manifest expired at {expiresUtc:O} (anti-freeze).");
            }

            if (expiresUtc > now.Add(MaxFutureLifetime))
            {
                return new FeedTrustResult(false, seq, null, null, $"Trust manifest expires_utc {expiresUtc:O} exceeds the maximum allowed lifetime (anti-freeze).");
            }

            var lastSeq = ReadLastSequence();
            if (seq < lastSeq)
            {
                return new FeedTrustResult(false, seq, null, null, $"Rollback detected: manifest sequence {seq} < pinned {lastSeq}.");
            }

            string? bloomSha = null;
            string? blackboxSha = null;
            if (payloadEl.TryGetProperty("targets", out var targets) && targets.ValueKind == JsonValueKind.Object)
            {
                if (targets.TryGetProperty("bloom.bin", out var b))
                {
                    if (b.ValueKind != JsonValueKind.Object ||
                        !b.TryGetProperty("sha256", out var bs) || bs.ValueKind != JsonValueKind.String)
                    {
                        return new FeedTrustResult(false, seq, null, null, "Malformed bloom.bin target digest.");
                    }

                    var sha = (bs.GetString() ?? string.Empty).Trim();
                    if (sha.Length != 64 || !sha.All(Uri.IsHexDigit))
                    {
                        return new FeedTrustResult(false, seq, null, null, "Invalid bloom.bin target SHA-256.");
                    }

                    bloomSha = sha;
                }
                if (targets.TryGetProperty("blackbox-ruleset.json", out var bb))
                {
                    if (bb.ValueKind != JsonValueKind.Object ||
                        !bb.TryGetProperty("sha256", out var bbs) || bbs.ValueKind != JsonValueKind.String)
                    {
                        return new FeedTrustResult(false, seq, null, null, "Malformed blackbox-ruleset.json target digest.");
                    }

                    var sha = (bbs.GetString() ?? string.Empty).Trim();
                    if (sha.Length != 64 || !sha.All(Uri.IsHexDigit))
                    {
                        return new FeedTrustResult(false, seq, null, null, "Invalid blackbox-ruleset.json target SHA-256.");
                    }

                    blackboxSha = sha;
                }
            }

            if (seq > lastSeq && !TryWriteLastSequence(seq))
            {
                return new FeedTrustResult(false, seq, null, null, "Failed to persist anti-rollback manifest sequence state.");
            }

            return pqcVerified
                ? new FeedTrustResult(true, seq, bloomSha, blackboxSha, $"Verified ECDSA P-256 + ML-DSA-65 hybrid manifest (seq={seq}).", true, PqcAlgorithmMlDsa65)
                : new FeedTrustResult(true, seq, bloomSha, blackboxSha, $"Verified ECDSA P-256 manifest (seq={seq}).");
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return new FeedTrustResult(false, 0, null, null, $"Trust verification error: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new FeedTrustResult(false, 0, null, null, $"Trust verification error: {ex.Message}");
        }
    }

    private string? VerifyPqcSignature(JsonElement root, byte[] canonicalBytes, out bool pqcVerified)
    {
        pqcVerified = false;
        var hasAlg = root.TryGetProperty("pqc_algorithm", out var algEl);
        var hasSig = root.TryGetProperty("pqc_signature_b64", out var sigEl);

        if (hasAlg)
        {
            if (algEl.ValueKind != JsonValueKind.String ||
                !string.Equals(algEl.GetString(), PqcAlgorithmMlDsa65, StringComparison.Ordinal))
            {
                return "Unsupported or malformed pqc_algorithm (expected ML-DSA-65).";
            }
        }

        byte[]? pqcSigBytes = null;
        if (hasSig)
        {
            if (sigEl.ValueKind != JsonValueKind.String)
            {
                return "Detached ML-DSA-65 signature must be a string.";
            }

            var pqcSigText = sigEl.GetString() ?? string.Empty;
            if (pqcSigText.Length == 0 || pqcSigText.Length > MaxPqcSignatureBase64Chars)
            {
                return "Detached ML-DSA-65 signature is empty or oversized.";
            }

            try
            {
                pqcSigBytes = Convert.FromBase64String(pqcSigText);
            }
            catch (FormatException)
            {
                return "Detached ML-DSA-65 signature is not valid Base64.";
            }

            if (pqcSigBytes.Length is 0 or > MaxPqcSignatureBytes)
            {
                return "Detached ML-DSA-65 signature length is invalid.";
            }

            if (!hasAlg)
            {
                return "pqc_algorithm is required when pqc_signature_b64 is present (expected ML-DSA-65).";
            }
        }

        if (_requirePqc)
        {
            if (!hasAlg)
            {
                return "Required pqc_algorithm is missing (expected ML-DSA-65).";
            }

            if (!hasSig || pqcSigBytes is null)
            {
                return "Required ML-DSA-65 signature is missing.";
            }

            if (_pqcSpkiBase64 is null)
            {
                return "ML-DSA-65 verification is required but no PQC public key is configured.";
            }

            if (_pqcSpkiBase64.Length > MaxPqcSpkiBase64Chars)
            {
                return "Configured ML-DSA-65 public key is oversized.";
            }

            if (!MLDsa.IsSupported)
            {
                return "ML-DSA-65 verification is not supported by this platform's cryptography provider.";
            }

            if (!TryVerifyMlDsa65(_pqcSpkiBase64, canonicalBytes, pqcSigBytes, out var requiredPqcFailure))
            {
                return requiredPqcFailure;
            }

            pqcVerified = true;
            return null;
        }

        // Dual-verify transition mode: when a PQC SPKI is pinned and the manifest carries a PQC
        // signature, validate it fail-closed on platforms that support ML-DSA-65. Platforms
        // without ML-Dsa support fall back to the still-mandatory ECDSA P-256 verification.
        if (_pqcSpkiBase64 is not null && hasSig && pqcSigBytes is not null)
        {
            if (_pqcSpkiBase64.Length > MaxPqcSpkiBase64Chars)
            {
                return "Configured ML-DSA-65 public key is oversized.";
            }

            if (MLDsa.IsSupported && !TryVerifyMlDsa65(_pqcSpkiBase64, canonicalBytes, pqcSigBytes, out var optionalPqcFailure))
            {
                return optionalPqcFailure;
            }

            pqcVerified = MLDsa.IsSupported;
        }

        return null;
    }

    private static bool TryVerifyMlDsa65(string spkiBase64, byte[] canonicalBytes, byte[] signatureBytes, out string? failure)
    {
        failure = null;
        if (spkiBase64.Length > MaxPqcSpkiBase64Chars)
        {
            failure = "Configured ML-DSA-65 public key is oversized.";
            return false;
        }

        try
        {
            var spkiBytes = Convert.FromBase64String(spkiBase64);
            if (spkiBytes.Length == 0)
            {
                failure = "Configured ML-DSA-65 public key is empty.";
                return false;
            }

            using var mldsa = MLDsa.ImportSubjectPublicKeyInfo(spkiBytes);
            if (!string.Equals(mldsa.Algorithm.Name, PqcAlgorithmMlDsa65, StringComparison.Ordinal))
            {
                failure = "Configured PQC public key is not an ML-DSA-65 key.";
                return false;
            }

            if (!mldsa.VerifyData(canonicalBytes, signatureBytes, ReadOnlySpan<byte>.Empty))
            {
                failure = "ML-DSA-65 signature verification failed.";
                return false;
            }

            return true;
        }
        catch (FormatException)
        {
            failure = "Configured ML-DSA-65 public key is not valid Base64.";
            return false;
        }
        catch (CryptographicException)
        {
            failure = "ML-DSA-65 public key import or signature verification failed.";
            return false;
        }
        catch (PlatformNotSupportedException)
        {
            failure = "ML-DSA-65 verification is not supported by this platform's cryptography provider.";
            return false;
        }
    }

    private long ReadLastSequence()
    {
        if (StorageSafety.IsReparsePointInPath(_sequenceStatePath))
        {
            throw new InvalidDataException("Refusing to read anti-rollback sequence state through a symlink or reparse point.");
        }

        if (!File.Exists(_sequenceStatePath))
        {
            return 0;
        }

        if (long.TryParse(File.ReadAllText(_sequenceStatePath).Trim(), out var v) && v >= 0)
        {
            return v;
        }

        throw new InvalidDataException("Corrupt anti-rollback sequence state file.");
    }

    public static bool VerifyTargetSha256(byte[] payloadBytes, string? expectedHex)
    {
        if (payloadBytes is null || payloadBytes.Length == 0 || string.IsNullOrWhiteSpace(expectedHex))
        {
            return false;
        }

        var actual = Convert.ToHexString(SHA256.HashData(payloadBytes));
        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(actual.ToLowerInvariant()),
            Encoding.ASCII.GetBytes(expectedHex.Trim().ToLowerInvariant()));
    }

    private bool TryWriteLastSequence(long seq)
    {
        if (StorageSafety.IsReparsePointInPath(_sequenceStatePath))
        {
            return false;
        }

        var tmpPath = _sequenceStatePath + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            var dir = Path.GetDirectoryName(_sequenceStatePath);
            if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
            if (StorageSafety.IsReparsePointInPath(tmpPath))
            {
                return false;
            }

            File.WriteAllText(tmpPath, seq.ToString(System.Globalization.CultureInfo.InvariantCulture));
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(tmpPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch
                {
                }
            }

            File.Move(tmpPath, _sequenceStatePath, overwrite: true);
            return true;
        }
        catch
        {
            try
            {
                if (File.Exists(tmpPath))
                {
                    File.Delete(tmpPath);
                }
            }
            catch
            {
            }

            return false;
        }
    }

    private static string CanonicalizeJson(JsonElement el)
    {
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions
        {
            Indented = false,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        }))
        {
            WriteCanonical(writer, el);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static void WriteCanonical(Utf8JsonWriter writer, JsonElement el)
    {
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var prop in el.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(prop.Name);
                    WriteCanonical(writer, prop.Value);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in el.EnumerateArray())
                {
                    WriteCanonical(writer, item);
                }
                writer.WriteEndArray();
                break;
            default:
                el.WriteTo(writer);
                break;
        }
    }
}
