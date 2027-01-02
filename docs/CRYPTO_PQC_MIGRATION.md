# Hybrid Post-Quantum Migration — ECDSA P-256 + ML-DSA-65

**Scope:** LockTierGuard trust feed manifests served from `/v1/trust/manifest.json` and verified by
[`LockTierGuardTrustVerifier`](../src/LockTier.Presentation/LockTierGuardTrustVerifier.cs).
**Status:** Implemented and covered by [`PqcHybridTrustVerifierTests`](../tests/LockTier.Presentation.Tests/PqcHybridTrustVerifierTests.cs).
**No new NuGet packages:** the implementation uses the .NET 10 built-in
`System.Security.Cryptography.MLDsa` API, guarded at runtime by `MLDsa.IsSupported`.

## 1. Wire Format

The manifest envelope stays JSON with a detached ECDSA P-256 signature and gains two optional
detached ML-DSA-65 fields at the root:

```json
{
  "payload": {
    "expires_utc": "2027-01-31T00:00:00.0000000+00:00",
    "sequence": 42,
    "targets": {
      "bloom.bin": { "sha256": "<64 lowercase hex chars>" },
      "blackbox-ruleset.json": { "sha256": "<64 lowercase hex chars>" }
    }
  },
  "signature_b64": "<base64(DER ECDSA P-256 SHA-256(signature over canonical payload UTF-8))>",
  "pqc_algorithm": "ML-DSA-65",
  "pqc_signature_b64": "<base64(detached FIPS 204 ML-DSA-65 signature over canonical payload UTF-8)>"
}
```

### Signed bytes and canonicalization

Both signatures are detached and cover **the same** message: the UTF-8 encoding of the
canonicalized `payload` JSON object computed by `LockTierGuardTrustVerifier.CanonicalizeJson`.
Canonicalization recursively sorts object properties by ordinal name, preserves array order,
emits no indentation, and uses `JavaScriptEncoder.UnsafeRelaxedJsonEscaping`. The root object is
rejected if it contains duplicate property names.

- **ECDSA P-256:** `ECDsa.VerifyData(canonicalBytes, sigBytes, SHA256, Rfc3279DerSequence)`.
  This path is unchanged and always runs first.
- **ML-DSA-65 (NIST FIPS 204):** pure ML-DSA-65 verification with an empty context string:
  `MLDsa.ImportSubjectPublicKeyInfo(spkiBytes)` → `mldsa.VerifyData(canonicalBytes, pqcSigBytes, [])`.
  The imported key algorithm name must be exactly `ML-DSA-65`.

### Manifest fields

| Field | Required | Rules |
|---|---|---|
| `signature_b64` | Always | Detached ECDSA P-256 SHA-256 signature; existing `MaxSignatureBase64Chars = 512` and `MaxSignatureBytes = 256` bounds remain. |
| `pqc_algorithm` | When present, or required by `requirePqc` | Must equal `"ML-DSA-65"` (ordinal, case-sensitive). Any other value — or a missing field when PQC is required or `pqc_signature_b64` is present — fails closed. |
| `pqc_signature_b64` | When PQC is required, or optional in dual-verify mode | Detached ML-DSA-65 signature over the canonical payload bytes, bounded to `MaxPqcSignatureBase64Chars = 6144` base64 characters and `MaxPqcSignatureBytes = 4096` decoded bytes. Empty, oversized, malformed base64, or invalid-length values fail closed. |

### Result surface

`FeedTrustResult` keeps its positional shape and adds two optional members with defaults:

```csharp
public sealed record FeedTrustResult(
    bool IsValid,
    long Sequence,
    string? BloomSha256,
    string? BlackboxSha256,
    string Reason,
    bool PqcVerified = false,
    string? PqcAlgorithm = null);
```

Legacy callers and tests compile unchanged. A successful hybrid verification reports
`PqcVerified = true` and `PqcAlgorithm = "ML-DSA-65"`.

## 2. Size Budget

| Artifact | Legacy ECDSA P-256 | Hybrid addition (ML-DSA-65) |
|---|---:|---:|
| Signature | 64–72 bytes (raw 64 B; DER ~70–72 B) | 3,309 bytes |
| Public key | ~64 B coordinates / 91 B SPKI DER | 1,952 bytes raw public key (1,974 B SPKI DER; 2,632 base64 chars) |
| Total signing material | 64–72 B signature (plus small SPKI) | 3,309 B signature + 1,952 B public key |

For a manifest that carries **both** ML-DSA-65 signature (`pqc_signature_b64`, base64 = 4,412
ASCII characters) and a pinned ML-DSA-65 public key, the hybrid overhead is **+5.14 KB**
(`3,309 B signature + 1,952 B public key = 5,261 B`, versus a `64–72 B` ECDSA P-256 signature).
The existing `MaxManifestChars = 1 MiB` bound comfortably accommodates the added fields.

## 3. Fail-Closed Security Rules

1. **ECDSA P-256 always verifies first.** A manifest with a valid ML-DSA-65 signature but a
   tampered ECDSA P-256 signature is rejected with an ECDSA failure.
2. **`requirePqc: true` fails closed** if any of the following hold:
   - `pqc_signature_b64` is missing;
   - `pqc_algorithm` is missing or is not `"ML-DSA-65"`;
   - no PQC public key (`overridePqcSpkiBase64`) is configured;
   - `MLDsa.IsSupported` is `false`;
   - the signature base64/length is invalid or `MLDsa.VerifyData(...)` returns `false`.
3. **Dual-verify transition mode** (`requirePqc: false`, a PQC SPKI is configured, and
   `pqc_signature_b64` is present): fail closed if `pqc_algorithm != "ML-DSA-65"`, if the
   signature base64/length is invalid, or if `MLDsa.IsSupported` is `true` and
   `MLDsa.VerifyData(...)` returns `false`. A tampered PQC signature is never accepted. On a
   platform where `MLDsa.IsSupported` is `false`, the still-mandatory ECDSA P-256 verification
   decides the result and `PqcVerified` remains `false`; setting `requirePqc: true` upgrades that
   platform to a hard failure instead.
4. **Legacy compatibility:** when `requirePqc` is `false` and no PQC signature/SPKI is involved,
   existing ECDSA-only manifests verify exactly as before. Manifests with a malformed or
   unsupported PQC field are still rejected rather than silently downgraded.
5. **No unhandled exceptions:** `FormatException`, `CryptographicException`, and
   `PlatformNotSupportedException` from SPKI import/base64 decoding are converted into a clean,
   failed `FeedTrustResult`; malformed inputs never escape `VerifyManifestJson`.

Anti-rollback sequence persistence and anti-freeze timestamp checks run only after ECDSA and PQC
verification succeed, so a tampered hybrid manifest can never advance the persisted sequence file.

## 4. Configuration and Transition Roadmap

Constructor surface (backward compatible — existing two-argument calls keep working):

```csharp
new LockTierGuardTrustVerifier(
    sequenceStatePath: "...",
    overrideSpkiBase64: "<ECDSA P-256 SPKI base64>",
    overridePqcSpkiBase64: "<ML-DSA-65 SPKI base64>",
    requirePqc: false);
```

### Phase 0 — Legacy (current default)

- ECDSA P-256 only; no PQC SPKI is configured; `requirePqc` is `false`.
- Existing manifests and all TUF hardening behavior are unchanged.

### Phase 1 — Dual-verify (transition)

- Pin the ML-DSA-65 SPKI (`overridePqcSpkiBase64`) alongside the ECDSA P-256 SPKI.
- Publish hybrid manifests carrying `pqc_algorithm` and `pqc_signature_b64` alongside
  `signature_b64`.
- Clients verify both signatures on every manifest. On ML-DSA-65-capable platforms, tampered or
  wrong-key PQC signatures fail closed; on older platforms without `MLDsa` support, ECDSA P-256
  continues to gate acceptance while `PqcVerified` reports `false`.
- Monitor `PqcVerified` coverage across the fleet and ensure pinned PQC public keys are rotated
  and distributed before enforcing.

### Phase 2 — Enforce (`requirePqc: true`)

- Flip `requirePqc` to `true` on all supported platforms.
- From this point a manifest without a valid ML-DSA-65 signature, a wrong algorithm label, a
  missing/malformed PQC public key, an unsupported crypto provider, or a bad ML-DSA-65 signature
  is rejected fail-closed. ECDSA P-256 remains mandatory as the classical half of the hybrid.
- Emergency downgrade requires an explicit code/config change, not a manifest field.

### Phase 3 — Post-cutover hygiene

- Continue hybrid verification (ECDSA P-256 + ML-DSA-65) for defense in depth against classical
  key compromise and quantum-era forgery.
- Rotate ML-DSA-65 keys with the same pinning discipline as the ECDSA key (`PinnedFeedSpkiBase64`
  / `overridePqcSpkiBase64`).

## 5. Platform Cryptography Requirements

The implementation relies on the platform cryptography provider backing .NET 10's `MLDsa`:

| Platform | Provider | Requirement |
|---|---|---|
| Windows | Windows CNG (PQC-capable) | Windows CNG ML-DSA-65 support exposed through .NET 10 `MLDsa`; `MLDsa.IsSupported` gates runtime use. |
| Linux | OpenSSL | **OpenSSL 3.5+** (ML-DSA/FIPS 204 support in OpenSSL 3.5). Older OpenSSL 3.0/3.2 runtimes report `MLDsa.IsSupported == false`. |
| macOS | Apple crypto stack via .NET 10 | Must expose `MLDsa` support; otherwise `MLDsa.IsSupported` is `false`. |

Portability rules used in the code and tests:

- The source guards all ML-DSA operations with `MLDsa.IsSupported`; `requirePqc` fails closed when
  it is `false`.
- `#pragma warning disable SYSLIB5006` is limited to the .NET 10 evaluation-only `MLDsa` API
  surface so the repository builds with warnings-as-errors (`TreatWarningsAsErrors=true`).
- Live ML-DSA-65 round-trip tests (`Hybrid_ecdsa_p256_and_mldsa65_round_trip_and_rejects_tamper_and_wrong_key`)
  return early when `!MLDsa.IsSupported`, keeping 0 failed / 0 skipped on Linux/macOS CI runners
  without OpenSSL 3.5 while the format/fail-closed tests still run everywhere.
- No new NuGet packages are introduced; `--locked-mode` restores stay green.

## 6. Timeline Alignment — Chrome's March 15, 2027 P-256 CA Cutoff

LockTier's hybrid rollout is aligned with **Chrome's March 15, 2027 P-256 CA cutoff** so that
manifest trust does not depend on a single classical signature family when the industry moves
away from P-256-only trust chains:

- Phase 1 (dual-verify) ships now, ahead of the March 15, 2027 cutoff, letting clients and
  mirrors stage ML-DSA-65 keys and hybrid manifests without breaking legacy ECDSA-only clients.
- Phase 2 (`requirePqc: true`) is targeted before that cutoff so LockTier Guard's signed feed
  manifest is already fail-closed on a FIPS 204 post-quantum signature by the time P-256-only
  CA issuance is cut off.
- Hybrid (not PQC-only) verification preserves ECDSA P-256 as a mandatory check during and
  after migration, matching the conservative dual-signature pattern used for long-lived trust
  artifacts facing harvest-now-forge-later risk.

## 7. Verification

Run from the repository root:

```powershell
dotnet restore LockTier.Portable.slnx --locked-mode
dotnet restore LockTier.sln --locked-mode
dotnet build LockTier.sln -c Release --no-restore
dotnet test tests/LockTier.Presentation.Tests/LockTier.Presentation.Tests.csproj -c Release --no-build --no-restore -m:1 --filter "FullyQualifiedName~PqcHybridTrustVerifierTests|FullyQualifiedName~TufManifestHardeningTests"
```

Test coverage in `PqcHybridTrustVerifierTests` includes:

- ECDSA-only backward compatibility with `requirePqc: false`, plus fail-closed rejection with
  `requirePqc: true` (missing fields, missing PQC SPKI, malformed/oversized SPKI).
- Rejection of unsupported `pqc_algorithm`, missing `pqc_algorithm`, oversized/malformed/wrong
  length/empty/non-string `pqc_signature_b64`, and oversized PQC key material.
- Full live ECDSA P-256 + ML-DSA-65 sign/verify round-trip, `FeedTrustResult` PQC metadata,
  tampered PQC signature rejection in both required and dual-verify modes, wrong PQC key
  rejection, and ECDSA-first rejection when the classical signature is tampered.
