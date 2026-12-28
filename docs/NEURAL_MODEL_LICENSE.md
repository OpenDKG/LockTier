# LockTier Neural — Open-Source Client & Signed Dual-Specialist Model Weights License

LockTier follows the transparent **Open-Core + Signed Threat Intelligence** model used across the security industry (similar to CrowdSec and ClamAV):

## 1. Open-Source Client & Inference Runtime (`GPL-3.0-or-later`)

All code running on your machine to inspect, redact, verify, route, and score local behavioral telemetry is **100% open source** under `GPL-3.0-or-later`:
- `tools/locktier-neurald` — Single-process local CPU-only ONNX Runtime sidecar (strict `127.0.0.1` loopback, per-session 256-bit token, bounded memory state, zero outbound calls, supporting both **`schemaVersion: "2"` Dual-Specialist** and legacy **`schemaVersion: "1"`** bundles).
- `src/LockTier.Contracts/Neural/` — Event schemas and fail-closed ECDSA P-256 + SHA-256 bundle verifier.
- `src/LockTier.Presentation/Neural/` — Deterministic privacy redactor, cross-language verified local feature extractor, settings store, and manifest-first signed model downloader.
- `src/LockTier.UI.Avalonia/` — `Neural Dashboard`, Nano, Mini, and Simple Mode integration.

Anyone can audit every line of code that runs locally and verify that no analytics telemetry or user data leaves the device (`AutoSyncModel` performs read-only signed `GET` checks by default unless disabled or in Strict Offline Mode; `EdgeJudgeEnabled` and `CommunitySharingEnabled` are both OFF by default).

## 2. Signed Dual-Specialist Behavioral Model Weights (`guard.opendkg.org/v1/neural/v2/*` & `/v1/neural/*`) — Not GPL

Pre-trained, ECDSA P-256 signed LockTier Neural ONNX model bundles — including both **`schemaVersion: "2"` specialist model pairs** (`text_agent_encoder/state_int8.onnx` for AI agents, MCP, clipboard, and DLP; `endpoint_net_encoder/state_int8.onnx` for process spawn, network flows, and DNS) and legacy **`schemaVersion: "1"`** bundles (plus tokenizer, per-surface calibration, and manifest artifacts) — are **not** licensed under `GPL-3.0-or-later`. They are distributed free of charge **only for personal, educational, and non-commercial use** inside official LockTier builds; commercial organizations cannot rely on the Community Edition for commercial Layer 13 model deployment.

- **Permitted (Free):** Downloading and running signed LockTier Neural model bundles locally in LockTier for personal or non-commercial endpoint protection.
- **Commercial / Enterprise Use & Redistribution:** Commercial deployment (`Pro` `$8/mo`, `Team` `$15/human seat/mo`, or `Enterprise` Custom SLA — contracted separately by **M3VC FZE**, including 2-Way PII DLP, higher opt-in Edge Judge quotas, MDM `ForceNeuralGuardOn` policy enforcement, OCSF v1.1/CEF SIEM export, and managed model rollouts) requires a LockTier Commercial / Enterprise license. Repackaging, mirroring, reselling, or embedding LockTier Neural model weights into competing commercial products or SaaS offerings without written permission is prohibited.
- **Private Training Corpus, Specialist Pipelines & Signing Keys:** Training datasets, red-team benchmarks, quantization/calibration pipelines for both independent specialists, and the ECDSA P-256 private signing key remain 100% proprietary and closed to protect model quality and prevent adversarial poisoning.

## 3. EU AI Act Classification Transparency

LockTier Layer 13 Neural Behavioral AI is a **local defensive cybersecurity anomaly detector** operating solely on redacted behavioral signals (`process_spawn`, `network_flow`, `dns_query`, `clipboard_event`, `mcp_agent_tool`, `gateway_dlp`). It is **not** a biometric identification, employment/HR, creditworthiness, law-enforcement, or critical-infrastructure control system under **EU AI Act Annex III**, and it does **not** generate synthetic media under **Article 50**.
