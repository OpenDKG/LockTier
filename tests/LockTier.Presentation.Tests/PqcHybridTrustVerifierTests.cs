// SPDX-License-Identifier: GPL-3.0-or-later
#pragma warning disable SYSLIB5006 // .NET 10 MLDsa APIs are marked evaluation-only; guarded by MLDsa.IsSupported.
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class PqcHybridTrustVerifierTests : IDisposable
{
    private const string BloomSha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-pqc-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        try
        {
            if (_tempDir.Exists)
            {
                _tempDir.Delete(recursive: true);
            }
        }
        catch
        {
        }
    }

    private static string PayloadJson(long sequence, DateTimeOffset expiresUtc) =>
        "{\"expires_utc\":\"" + expiresUtc.ToString("O", CultureInfo.InvariantCulture)
        + "\",\"sequence\":" + sequence.ToString(CultureInfo.InvariantCulture)
        + ",\"targets\":{\"bloom.bin\":{\"sha256\":\"" + BloomSha + "\"}}}";

    private static string BuildManifest(
        string payloadJson,
        ECDsa ecdsaKey,
        string? pqcSignatureB64 = null,
        string? pqcAlgorithm = LockTierGuardTrustVerifier.PqcAlgorithmMlDsa65,
        string? overrideEcdsaSig = null,
        bool omitPqcAlgorithm = false)
    {
        var payloadBytes = Encoding.UTF8.GetBytes(payloadJson);
        var ecdsaSig = overrideEcdsaSig ?? Convert.ToBase64String(
            ecdsaKey.SignData(payloadBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

        var sb = new StringBuilder();
        sb.Append("{\"payload\":").Append(payloadJson)
          .Append(",\"signature_b64\":\"").Append(ecdsaSig).Append('"');

        if (!omitPqcAlgorithm && pqcAlgorithm is not null)
        {
            sb.Append(",\"pqc_algorithm\":\"").Append(pqcAlgorithm).Append('"');
        }

        if (pqcSignatureB64 is not null)
        {
            sb.Append(",\"pqc_signature_b64\":\"").Append(pqcSignatureB64).Append('"');
        }

        sb.Append('}');
        return sb.ToString();
    }

    private string StateFile(string name) => Path.Combine(_tempDir.FullName, name);

    [Fact]
    public void Ecdsa_only_manifest_remains_backward_compatible_and_fails_closed_when_pqc_required()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecdsaSpki = Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo());
        var payload = PayloadJson(7, DateTimeOffset.UtcNow.AddDays(30));
        var manifest = BuildManifest(payload, ecdsa, pqcSignatureB64: null, pqcAlgorithm: null);

        var legacyVerifier = new LockTierGuardTrustVerifier(StateFile("legacy-seq.txt"), ecdsaSpki);
        var legacyResult = legacyVerifier.VerifyManifestJson(manifest);
        Assert.True(legacyResult.IsValid, legacyResult.Reason);
        Assert.Equal(7, legacyResult.Sequence);
        Assert.False(legacyResult.PqcVerified);
        Assert.Null(legacyResult.PqcAlgorithm);

        // Even when a PQC SPKI is pinned, an ECDSA-only manifest is accepted in dual-verify
        // transition mode while requirePqc is false.
        var dualVerifier = new LockTierGuardTrustVerifier(StateFile("dual-seq.txt"), ecdsaSpki, "AA==");
        var dualResult = dualVerifier.VerifyManifestJson(manifest);
        Assert.True(dualResult.IsValid, dualResult.Reason);
        Assert.False(dualResult.PqcVerified);

        var requiredVerifier = new LockTierGuardTrustVerifier(StateFile("required-seq.txt"), ecdsaSpki, requirePqc: true);
        var requiredResult = requiredVerifier.VerifyManifestJson(manifest);
        Assert.False(requiredResult.IsValid);
        Assert.Contains("pqc_algorithm", requiredResult.Reason, StringComparison.OrdinalIgnoreCase);

        var requiredWithKey = new LockTierGuardTrustVerifier(StateFile("required-key-seq.txt"), ecdsaSpki, "AA==", requirePqc: true);
        var requiredWithKeyResult = requiredWithKey.VerifyManifestJson(manifest);
        Assert.False(requiredWithKeyResult.IsValid);
        Assert.Contains("ML-DSA-65", requiredWithKeyResult.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Pqc_manifest_rejects_unsupported_algorithm_oversized_malformed_and_wrong_length_signature()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecdsaSpki = Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo());
        var payload = PayloadJson(9, DateTimeOffset.UtcNow.AddDays(30));
        var dummyPqcKeySpki = "AA==";
        var verifier = new LockTierGuardTrustVerifier(StateFile("seq.txt"), ecdsaSpki, dummyPqcKeySpki);

        var unsupportedAlg = BuildManifest(payload, ecdsa, Convert.ToBase64String(new byte[64]), pqcAlgorithm: "Falcon-512");
        var unsupportedRes = verifier.VerifyManifestJson(unsupportedAlg);
        Assert.False(unsupportedRes.IsValid);
        Assert.Contains("pqc_algorithm", unsupportedRes.Reason, StringComparison.OrdinalIgnoreCase);

        var wrongCaseAlg = BuildManifest(payload, ecdsa, Convert.ToBase64String(new byte[64]), pqcAlgorithm: "ml-dsa-65");
        Assert.False(verifier.VerifyManifestJson(wrongCaseAlg).IsValid);

        var missingAlg = BuildManifest(payload, ecdsa, Convert.ToBase64String(new byte[64]), omitPqcAlgorithm: true);
        var missingAlgRes = verifier.VerifyManifestJson(missingAlg);
        Assert.False(missingAlgRes.IsValid);
        Assert.Contains("pqc_algorithm", missingAlgRes.Reason, StringComparison.OrdinalIgnoreCase);

        var oversizedSig = BuildManifest(payload, ecdsa, new string('A', LockTierGuardTrustVerifier.MaxPqcSignatureBase64Chars + 1));
        var oversizedRes = verifier.VerifyManifestJson(oversizedSig);
        Assert.False(oversizedRes.IsValid);
        Assert.Contains("oversized", oversizedRes.Reason, StringComparison.OrdinalIgnoreCase);

        var malformedBase64 = BuildManifest(payload, ecdsa, "!!!not-base64!!!");
        var malformedRes = verifier.VerifyManifestJson(malformedBase64);
        Assert.False(malformedRes.IsValid);
        Assert.Contains("Base64", malformedRes.Reason, StringComparison.OrdinalIgnoreCase);

        var oversizedBytes = BuildManifest(payload, ecdsa, Convert.ToBase64String(new byte[LockTierGuardTrustVerifier.MaxPqcSignatureBytes + 1]));
        var oversizedBytesRes = verifier.VerifyManifestJson(oversizedBytes);
        Assert.False(oversizedBytesRes.IsValid);
        Assert.Contains("length", oversizedBytesRes.Reason, StringComparison.OrdinalIgnoreCase);

        var emptySig = BuildManifest(payload, ecdsa, string.Empty);
        Assert.False(verifier.VerifyManifestJson(emptySig).IsValid);

        var numericSig = "{\"payload\":" + payload + ",\"signature_b64\":\""
            + Convert.ToBase64String(ecdsa.SignData(Encoding.UTF8.GetBytes(payload), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            + "\",\"pqc_algorithm\":\"ML-DSA-65\",\"pqc_signature_b64\":123}";
        Assert.False(verifier.VerifyManifestJson(numericSig).IsValid);
    }

    [Fact]
    public void Pqc_required_fails_closed_on_missing_signature_missing_spki_and_malformed_spki_without_throwing()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecdsaSpki = Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo());
        var payload = PayloadJson(11, DateTimeOffset.UtcNow.AddDays(30));
        var dummySig = Convert.ToBase64String(new byte[3309]);

        var requiredNoFields = new LockTierGuardTrustVerifier(StateFile("req1.txt"), ecdsaSpki, requirePqc: true);
        Assert.False(requiredNoFields.VerifyManifestJson(BuildManifest(payload, ecdsa, pqcSignatureB64: null, pqcAlgorithm: null)).IsValid);

        var requiredMissingSpki = new LockTierGuardTrustVerifier(StateFile("req2.txt"), ecdsaSpki, requirePqc: true);
        var missingSpkiRes = requiredMissingSpki.VerifyManifestJson(BuildManifest(payload, ecdsa, dummySig));
        Assert.False(missingSpkiRes.IsValid);
        Assert.Contains("no PQC public key", missingSpkiRes.Reason, StringComparison.OrdinalIgnoreCase);

        var requiredBadSpki = new LockTierGuardTrustVerifier(StateFile("req3.txt"), ecdsaSpki, "!!!not-spki!!!", requirePqc: true);
        var badSpkiRes = requiredBadSpki.VerifyManifestJson(BuildManifest(payload, ecdsa, dummySig));
        Assert.False(badSpkiRes.IsValid);
        Assert.Contains("ML-DSA-65", badSpkiRes.Reason, StringComparison.OrdinalIgnoreCase);

        var oversizedSpki = new string('A', LockTierGuardTrustVerifier.MaxPqcSpkiBase64Chars + 1);
        var requiredOversizedSpki = new LockTierGuardTrustVerifier(StateFile("req4.txt"), ecdsaSpki, oversizedSpki, requirePqc: true);
        var oversizedSpkiRes = requiredOversizedSpki.VerifyManifestJson(BuildManifest(payload, ecdsa, dummySig));
        Assert.False(oversizedSpkiRes.IsValid);
        Assert.Contains("oversized", oversizedSpkiRes.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Hybrid_ecdsa_p256_and_mldsa65_round_trip_and_rejects_tamper_and_wrong_key()
    {
        if (!MLDsa.IsSupported)
        {
            return;
        }

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecdsaSpki = Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo());
        using var pqc = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var pqcSpki = Convert.ToBase64String(pqc.ExportSubjectPublicKeyInfo());

        var payload = PayloadJson(42, DateTimeOffset.UtcNow.AddDays(30));
        var payloadBytes = Encoding.UTF8.GetBytes(payload);
        var pqcSigB64 = Convert.ToBase64String(pqc.SignData(payloadBytes, []));
        var hybridManifest = BuildManifest(payload, ecdsa, pqcSigB64);

        var dualVerifier = new LockTierGuardTrustVerifier(StateFile("hybrid-dual.txt"), ecdsaSpki, pqcSpki);
        var dual = dualVerifier.VerifyManifestJson(hybridManifest);
        Assert.True(dual.IsValid, dual.Reason);
        Assert.True(dual.PqcVerified);
        Assert.Equal(LockTierGuardTrustVerifier.PqcAlgorithmMlDsa65, dual.PqcAlgorithm);
        Assert.Contains("ML-DSA-65", dual.Reason, StringComparison.Ordinal);

        var requiredVerifier = new LockTierGuardTrustVerifier(StateFile("hybrid-req.txt"), ecdsaSpki, pqcSpki, requirePqc: true);
        var required = requiredVerifier.VerifyManifestJson(hybridManifest);
        Assert.True(required.IsValid, required.Reason);
        Assert.True(required.PqcVerified);
        Assert.Equal(LockTierGuardTrustVerifier.PqcAlgorithmMlDsa65, required.PqcAlgorithm);

        // Tampered PQC signature must NEVER be accepted (required or dual-verify mode).
        var tamperedSigBytes = Convert.FromBase64String(pqcSigB64);
        tamperedSigBytes[0] ^= 0x01;
        var tamperedManifest = BuildManifest(payload, ecdsa, Convert.ToBase64String(tamperedSigBytes));

        var tamperedRequired = new LockTierGuardTrustVerifier(StateFile("hybrid-tamper-req.txt"), ecdsaSpki, pqcSpki, requirePqc: true);
        var tamperedReqRes = tamperedRequired.VerifyManifestJson(tamperedManifest);
        Assert.False(tamperedReqRes.IsValid);
        Assert.Contains("ML-DSA-65", tamperedReqRes.Reason, StringComparison.OrdinalIgnoreCase);

        var tamperedDual = new LockTierGuardTrustVerifier(StateFile("hybrid-tamper-dual.txt"), ecdsaSpki, pqcSpki);
        var tamperedDualRes = tamperedDual.VerifyManifestJson(tamperedManifest);
        Assert.False(tamperedDualRes.IsValid);
        Assert.Contains("ML-DSA-65", tamperedDualRes.Reason, StringComparison.OrdinalIgnoreCase);

        // A signature from a different ML-DSA-65 key must be rejected against the pinned SPKI.
        using var wrongPqc = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var wrongKeyManifest = BuildManifest(payload, ecdsa, Convert.ToBase64String(wrongPqc.SignData(payloadBytes, [])));
        var wrongKeyVerifier = new LockTierGuardTrustVerifier(StateFile("hybrid-wrong-key.txt"), ecdsaSpki, pqcSpki, requirePqc: true);
        var wrongKeyRes = wrongKeyVerifier.VerifyManifestJson(wrongKeyManifest);
        Assert.False(wrongKeyRes.IsValid);
        Assert.Contains("ML-DSA-65", wrongKeyRes.Reason, StringComparison.OrdinalIgnoreCase);

        // ECDSA P-256 still verifies first; a tampered ECDSA signature fails even with a valid PQC signature.
        var badEcdsaManifest = BuildManifest(
            payload,
            ecdsa,
            pqcSigB64,
            overrideEcdsaSig: Convert.ToBase64String(new byte[64]));
        var badEcdsaVerifier = new LockTierGuardTrustVerifier(StateFile("hybrid-bad-ecdsa.txt"), ecdsaSpki, pqcSpki, requirePqc: true);
        var badEcdsaRes = badEcdsaVerifier.VerifyManifestJson(badEcdsaManifest);
        Assert.False(badEcdsaRes.IsValid);
        Assert.Contains("ECDSA", badEcdsaRes.Reason, StringComparison.OrdinalIgnoreCase);
    }
}
