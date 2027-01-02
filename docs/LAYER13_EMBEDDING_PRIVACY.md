# Layer 13 — Behavioral Embedding Pipeline & Non-Invertibility Analysis

**Scope:** This document analyzes the privacy properties and information-loss characteristics of
Layer 13 (`LockTier Neural`) behavioral feature extraction and the opt-in Hybrid Edge Neural
Judge escalation payload. It is grounded in the current repository source:

- [`src/LockTier.Presentation/Neural/NeuralBehaviorFeatureExtractor.cs`](../src/LockTier.Presentation/Neural/NeuralBehaviorFeatureExtractor.cs)
  — deterministic C# redactor + 32-feature v1 extractor.
- [`src/LockTier.Contracts/Neural/NeuralBehaviorModels.cs`](../src/LockTier.Contracts/Neural/NeuralBehaviorModels.cs)
  — `NormalizedBehaviorEvent`, `NeuralEscalationPayload`, `NeuralScoreResult`,
  `NeuralAnonymousSignal`, `NeuralTelemetrySanitizer`, and the default-off settings record.
- Supporting local/loopback code paths checked for accuracy:
  [`src/LockTier.Presentation/Neural/NeuralGuardClient.cs`](../src/LockTier.Presentation/Neural/NeuralGuardClient.cs)
  and [`tools/locktier-neurald/src/main.rs`](../tools/locktier-neurald/src/main.rs)
  (feature parity, quantization, escalation payload assembly, Edge Judge request).

> **Honesty statement:** This is a data-minimization and lossy-representation analysis, **not** a
> formal proof of non-invertibility, anonymity, or differential privacy. Layer 13's privacy
> boundary is architectural: raw text, commands, file paths, domains, and credentials are not
> placed in the off-device escalation payload. The embedding is derived from local model weights
> and is deliberately lossy; it should still be treated as sensitive behavioral telemetry.

## 1. Data Flow Summary

| Stage | Where it runs | What it has access to | What leaves it |
|---|---|---|---|
| Event normalization / redaction / feature extraction | Local LockTier process (`NeuralBehaviorFeatureExtractor`) | `NormalizedBehaviorEvent` fields (`Text`, `Domain`, `AppFamily`, `ParentClass`, `Surface`, counters, booleans, `EntityId`) | 32-float v1 feature vector, redacted local canonical text, and `logDt` supplied to the local sidecar / hooks |
| Tokenizer + ONNX encoder + state specialist | Loopback-only `locktier-neurald` (`127.0.0.1`) | Canonical text (bounded), feature vector, per-entity state | Local `NeuralScoreResult`; when a qualifying suspicious sequence occurs, an `escalationPayload` |
| Opt-in Hybrid Edge Judge | `guard.opendkg.org/v1/neural/judge` (or configured loopback test endpoint) | Request JSON | Only `encoderVersion`, `embeddingsBase64`, `scales`, and `dts` (see §3) |

Two properties do most of the privacy work:

1. **Off-device payload minimization:** the cloud request has no raw prompt, no command line, no
   file path, no user identifier, no domain, no app name, no target hash, and no free-text field.
   `NeuralGuardClient.TryEscalateToEdgeJudgeCoreAsync` serializes exactly four fields:
   `encoderVersion`, `embeddingsBase64`, `scales`, `dts`.
2. **Default-off opt-in:** `NeuralGuardSettings.EdgeJudgeEnabled` defaults to `false`;
   `NeuralGuardClient.CanUseEdgeJudge` refuses escalation when Edge Judge is off or when
   `StrictOfflineGate` / `LockTierGuardModeStore.IsStrictOfflineActive()` is active.

The local loopback sidecar does process locally redacted text and the 32/28/24-feature vectors;
that data remains on the local machine (loopback HTTP) and is not the off-device boundary.

## 2. What Layer 13 Extracts Locally

### 2.1 Inputs and local redaction

`NeuralBehaviorFeatureExtractor.Extract` accepts a `NormalizedBehaviorEvent` containing `Text`,
`Domain`, `AppFamily`, `ParentClass`, `Surface`, timing/counter values (`DeltaTMs`,
`EventsInLast10s`, `EventsInLast60s`), boolean behavioral flags, `DestPort`, and other numeric
and contextual signals. It normalizes/prunes text using `RedactText`:

- Strips zero-width / BiDi / soft-hyphen characters (`U+200B–U+200F`, `U+202A–U+202E`,
  `U+2060`, `U+2066–U+2069`, `U+FEFF`, `U+00AD`) before redaction.
- Replaces PEM private-key blocks, common API/Git/cloud token shapes (`sk-…`, `ghp_…`,
  `github_pat_…`, `AKIA…`, `AIza…`, `hf_…`, `xox…`), JWTs, Windows/Unix home-user path
  segments, emails, UUIDs, and RFC1918 private IPv4 literals with placeholders.
- Converts control characters to spaces, collapses repeated whitespace, and truncates on Unicode
  scalar boundaries (`Text` is sliced to 384 runes out of a redacted 4,096-rune buffer;
  `Domain` to 128 runes).

Local redaction is **best-effort defense in depth**, not a claim of perfect PII removal. For
example, public IPv4 literals are detected as a boolean feature (`HasPublicIpLiteral`) rather than
regex-redacted from the local buffer, and ordinary non-secret prose remains in the local canonical
text used for local tokenization. Neither the local canonical text nor the redacted domain is
included in the Edge Judge request.

### 2.2 The 32-dimensional v1 feature vector

`NeuralBehaviorFeatureExtractor.Extract` produces a fixed 32-element float array derived only
from redacted text statistics, categorical IDs, timing/counter values, and explicit boolean flags:

- Surface ID (6 allowed surfaces mapped to `0.0..1.0`), parent class enum, signed/system/temp/
  lolbin/elevated flags, deterministic-rule hit/confidence, MCP schema pin, sensitive-path/
  payment/DLP/clipboard/trusted-app flags.
- Log-scaled and clamped timing/count features: `min(1, ln(1 + Δms)/16)`,
  `min(1, ln(1 + EventsInLast10s)/5)`, `min(1, ln(1 + EventsInLast60s)/6)`, burst ratio.
- Text-shape features over the redacted body: log-scaled rune length/7, Shannon entropy/6,
  longest base64-like ratio, non-ASCII ratio, quote-aware pipe/chain count/6, URL count/4,
  public-IP-literal boolean, hidden-flag boolean.
- Network/DNS features: destination-public/new-endpoint flags, five-coarse `PortBucket` values
  (common web/TLS ports, common service ports, common C2-like ports, privileged `<1024`,
  otherwise `0.65`), DNS longest-label entropy/5, DNS label depth/8, protected-infra flag.

The v2 dual-specialist pipeline in `locktier-neurald` uses analogous bounded vectors (28
`endpoint_net` features and 24 `text_agent` features, including anti-shortcut tags and curated
tiers) and the same redaction/truncation approach, with explicit feature-parity fixtures between
C# and Rust.

## 3. What Actually Leaves the Device (Opt-In Escalation Payload)

When Edge Judge is explicitly enabled and not in Strict Offline Mode, the sidecar may include an
`escalationPayload` in its local score response only when `!stateless` and local
`risk_score >= 0.35` (`EDGE_ESCALATION_THRESHOLD`). The C# client parses and validates it with
strict bounds (`embeddingsBase64` ≤ 8,192 chars, `scales`/`dts` length 1..64 and equal, float
arrays finite, `encoderVersion` ≤ 32 chars) and then posts exactly:

```json
{
  "encoderVersion": "<model/encoder version string>",
  "embeddingsBase64": "<base64 of up to 12 steps x 128 signed int8 values>",
  "scales": [0.0123, "..."],
  "dts": [42.0, "..."]
}
```

Source details:

- `NeuralEscalationPayload` has exactly four fields:
  `EncoderVersion`, `EmbeddingsBase64`, `Scales`, `Dts`.
- The Rust sidecar keeps at most `EDGE_MAX_HISTORY_STEPS = 12` steps per entity in an active/
  passive bounded embedding history, and each step stores `(q_emb, scale, clean_dt)`.
- `quantize_embedding_i8` computes a per-step symmetric max-abs scale:
  `scale = max_abs / 127` (or `1.0` when `max_abs <= 1e-8`), replaces non-finite values with
  `0.0`, and stores `round(clean / scale).clamp(-127, 127)` as a signed byte (`i8`, 128 values
  per step in the wire contract covered by the existing Rust tests). `embeddingsBase64` is the
  concatenation of those quantized steps; `scales` and `dts` are parallel arrays.
- `dts` are cleaned event delta-times in seconds (`clean_dt = clamp(delta_t, 0, 86400)`), not
  wall-clock timestamps.
- No `entityId`, hostname, username, process path, command/prompt text, domain, target digest,
  app name, family/concept label, or risk score is included in the Edge Judge request JSON.
  The license key (when present) is sent only as a separate `X-LockTier-License` header to an
  allowlisted edge host; it is not part of the behavioral payload.

## 4. Non-Invertibility Analysis: Many-to-One Lossiness

The pipeline is lossy at several independent layers. Each layer maps many distinct inputs to the
same representation, so the edge receives a compressed projection rather than an encoded copy.

### 4.1 Feature extraction collapses text into aggregate statistics

The 32-feature vector keeps only:

- coarse categorical/boolean state (surface, parent class, signed/temp/lolbin/elevated, sensitive
  path, payment, DLP hit count capped at 5, etc.);
- continuous summaries clamped to `[0, 1]` (length, entropy, base64 ratio, non-ASCII ratio, pipe
  chain count, URL count, DNS label entropy/depth);
- five coarse port buckets and a few integer-event log scalings.

Distinct commands, prompts, domains, and file contents with the same length/entropy/profile map
to the exact same feature vector. For example, the port feature destroys the actual port number
except for whether it falls into one of five buckets; DNS statistics depend only on the longest
label's entropy and total label count; the redaction step itself maps all distinct secrets of a
given token shape to the same placeholder before length/entropy features are computed.

### 4.2 Tokenization + neural encoder is a low-dimensional projection

Inside the local sidecar, canonical text is tokenized (bounded by calibration `maxTextTokens`,
truncated, and zero-padded to at least 8 tokens in the scoring path) and passed through the
encoder along with the feature vector to produce a dense float embedding. The encoder is a
learned projection with a fixed narrow output dimension; it does not store or transmit token IDs
off-device. Truncation and padding further discard information beyond the token budget and for
short sequences.

### 4.3 Quantization to int8 discards precision

Each float embedding is quantized with a single per-step scalar scale:

```text
scale = max(|v|) / 127        (or 1.0 when max(|v|) <= 1e-8)
q_i   = round(v_i / scale)    clamped to [-127, 127], stored as i8
```

Quantization alone collapses all values within roughly half a quantization step around each of
the 255 representable levels, and a single shared scale means fine differences among small
components are lost whenever one component is large. All values are also bounded to one step's
`scale` and non-finite values are zeroed. This is intentionally lossy; the `scales` value itself
is a coarse magnitude summary of the raw embedding, not a reversible key.

### 4.4 Sequence/timing decoupling and no identifiers

`embeddingsBase64` is up to 12 sequential steps of 128 `i8` values plus scalar `scale` and `dt`.
There is no stable identifier tying a request to a device or person, no raw timestamp, and no
mapping table sent with the payload. The client bounds/validates the arrays and falls back to the
local verdict on any error; the sequence is a behavioral cadence trace only.

### 4.5 What is **not** claimed

- **Not a cryptographic non-invertibility proof:** the encoder weights are distributed to
  endpoints for local inference. An adversary with the exact weights and strong auxiliary
  side-information may attempt model-inversion, membership/attribute inference, or template
  matching against the embedding space. A dense embedding can leak coarse behavioral traits
  (surface mix, timing regularity, entropy/obfuscation profile, model-detected family
  correlations) even when exact raw text is unrecoverable.
- **Not differential privacy:** no calibrated noise is added, and the payload is not an
  anonymized statistical release. Quantization is for model compatibility/size, not a DP
  mechanism.
- **Not a guarantee against re-identification from rare timing sequences:** `dts` and step counts
  can fingerprint unusual cadence patterns in isolation; they contain no direct identifiers, and
  the client sends no device/entity ID, but behavioral telemetry should still be handled under
  the same policy as security logs.
- **Exact recovery of prompts/commands/paths/credentials** is not an intended or supported
  operation of this wire format: those raw strings never enter `NeuralEscalationPayload`, and the
  lossy feature/quantization pipeline discards most lexical detail.

## 5. Opt-In Anonymous Centroid / Community Signal Relay

A separate, strictly opt-in relay path uses `NeuralAnonymousSignal`:

```csharp
public sealed record NeuralAnonymousSignal(
    string Family,
    IReadOnlyList<string> Concepts,
    string Surface,
    string ModelVersion,
    string ConfidenceBucket);
```

`NeuralTelemetrySanitizer.TryCreateSanitized` enforces schema-only validation before any signal
can be constructed:

- **Family:** must be an exact member of the fixed seven-family allowlist
  (`clickfix_lure`, `credential_theft`, `webshell_aof`, `mcp_tool_abuse`, `prompt_exfil`,
  `c2_beacon_dga`, `ransomware_staging`); unknown families are rejected (returns `null`).
- **Surface:** must be one of the six allowed surface enum strings; invalid values fall back to
  `process_spawn`. No free text is accepted.
- **Concepts:** each must be in the fixed 32-entry allowlist, lowercased/trimmed, deduplicated,
  capped at four, with `behavioral_sequence` used when none survive.
- **ModelVersion:** must match strict numeric `major.minor.patch` (three dot-separated ASCII
  digit components, each 1–4 chars, total ≤ 16 chars). This rejects IPv4 literals and arbitrary
  free text; invalid versions fall back to `1.1.0`.
- **ConfidenceBucket:** reduced to a binary `"high"` or `"advisory"` bucket.

`NeuralGuardSettings.CommunitySharingEnabled` defaults to `false`, so this relay is off unless
the user explicitly enables it; `NeuralAnonymousSignal` carries no prompts, paths, commands,
domains, IPs, app names, secrets, or device IDs.

## 6. Residual Risks and Review Checklist

- **Local compromise / sidecar access:** the local C# process and loopback `locktier-neurald`
  handle redacted event text and feature vectors on-device; OS sandboxing, loopback-only binding,
  user-only file permissions, and the ECDSA-verified signed model bundle are the compensating
  controls. The off-device payload boundary does not by itself protect local memory or local
  logs.
- **Redaction drift:** `NeuralBehaviorFeatureExtractor.RedactText` and the Rust
  `redact_text_v2` rules are pattern-based; new secret formats should be added to both and
  covered by parity/fuzz tests. The escalation payload design intentionally keeps the raw text
  local even if a redaction pattern misses something.
- **Payload contract drift:** any future field added to `NeuralEscalationPayload` or the Edge
  Judge request must be reviewed for zero-PII invariants; current tests assert the exact four
  wire keys (`encoderVersion`, `embeddingsBase64`, `scales`, `dts`) and bounded array shapes.
- **Opt-in state:** verify `EdgeJudgeEnabled == false` by default, `CanUseEdgeJudge` blocks
  Strict Offline and disabled settings, and `CommunitySharingEnabled == false` by default.
- **No raw prompts in logs or telemetry:** the Edge request and anonymous signal schemas above
  are the only off-device Layer 13 payloads in this source tree; keep them schema-allowlisted and
  bounded.
