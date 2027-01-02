# LockTier Trust & Security Architecture Pack (`v1.5.7` — SME, MSP & Regulated PoC Summary)

**Project & Repository:** [github.com/OpenDKG/LockTier](https://github.com/OpenDKG/LockTier) · **Creator:** [`a-51-50`](https://github.com/a-51-50)  
**Open-Source Steward (Community Edition):** **OpenDKG** (`GPL-3.0-or-later` core code & `locktier-neurald` runtime, EU CRA Article 24 OSS Steward — see [`SECURITY.md`](../SECURITY.md))  
**Commercial Operator (Paid Tiers & B2B Services):** **M3VC FZE (UAE)** (`Pro` / `Team` / `Enterprise`, `--profile ai-only` AI Security Suite, non-GPL commercial Layer 13 model weights — see [`LICENSE-COMMERCIAL.md`](../LICENSE-COMMERCIAL.md) & [`NEURAL_MODEL_LICENSE.md`](NEURAL_MODEL_LICENSE.md))  
**Platforms & Channels:** Windows 10/11 (`x64` · Setup / Portable / Scoop), macOS (`arm64` & `x64` · Homebrew / Zip), Linux (`amd64` · Signed APT / `.deb` / CLI)

---

## 1. Executive Summary — Local-First Privacy Architecture

LockTier is a **13-layer, local-first endpoint and AI-agent security suite** combining an OS-native outbound firewall (`WFP` / `nftables` / `LockTierFilter / NetworkExtension`), VPN-safe DoH Privacy DNS + **`AiTelemetry`** filtering, 24/7 service-hosted Layers 5–8 runtime guards, local 2-Way DLP + MCP Streamable HTTP (`--mcp-http`) & Gateway telemetry sinkholing (`HTTP 204`/`403`), AES-256-GCM Agent Secret Vault (5 Lean 4 proofs), fail-closed Tier 1 OS-native sandbox (`locktier run`), zero-key Deep File & Dependency Scanner (`YARA-X` + lazy-loaded `EMBER2024` ONNX + `CIRCL NSRL` + `OSV.dev`), Windows ETW Local Recon Sentinel, fail-closed MCP schema pinning, Hybrid ClickFix/FileFix 2.0/ConsentFix clipboard protection, non-custodial multi-rail AI payment controls (`x402` / `ERC-8183` / `Stripe MPP`), `locktier inspect` Canary audits, `locktier verify --local --sign` purple-team self-verification, `locktier attest` signed external red-team report attestation, and Layer 13 **Single-Process Dual-Specialist Local Neural Behavioral AI (`text_agent` + `endpoint_net`)**.

> **Local-First Compliance Architecture:**  
> Because LockTier executes **locally on the endpoint** with no analytics telemetry, all optional sharing & Edge Judge features **OFF by default**, and MDM-enforced **Strict Offline (Air-Gap) Mode** (`0` outbound bytes), OpenDKG and M3VC FZE do **not** ingest, store, or process customer prompts, source code, PHI, DNS history, or internal hostnames on third-party servers. In local and Strict Offline deployments, endpoint processing is typically out of cloud data sub-processor scope (subject to each customer's own legal and procurement review). See the pre-filled TPRM & SIG Lite summary in [`docs/NON_SUBPROCESSOR_MEMO.md`](NON_SUBPROCESSOR_MEMO.md).

---

## 2. Clean Data-Flow Overview

| Component | Default Data Handling | Outbound Egress | Strict Offline / Air-Gap Mode |
|---|---|---|---|
| **OS Firewall & Privacy DNS (`AiTelemetry`)** | Local OS firewall & loopback DoH DNS *(omitted cleanly in `--profile ai-only`)* | Allowed DNS queries to org-chosen DoH resolver; auto-defers to 11 corporate/personal VPNs | 100% local |
| **AI Agent Guard (12 Harnesses), OS Sandbox (`locktier run`), MCP Streamable HTTP & Vault** | Local pre-execution across 12 AI coding harnesses (fail-open default + opt-in Strict Fail-Closed), **fail-closed** `mcp-wrap` & `gateway --mcp-http` (SHA-256 schema pinning, `Origin` 403, OAuth SSRF guard), **fail-closed** OS-native sandbox (`bwrap` / Seatbelt / Windows AppContainer + Job Object), AES-256-GCM vault, and local `HTTP 204`/`403` telemetry sinkhole | **0 bytes** (never sends source code, prompts, or secrets to OpenDKG/M3VC) | 100% local |
| **Zero-Key Deep Scanner (`scan-file` / `scan-deps`) & 24/7 Service Guards** | 24/7 service-hosted Anti-Ransomware, WORM, Persistence/Hosts & Downloads guards + Windows ETW Local Recon Sentinel; local `YARA-X` + lazy-loaded ECDSA-verified `EMBER2024` ONNX (`0 MB` idle RSS, 60s auto-unload) + native OS AV | Optional hash/package lookups only when explicitly invoked (`CIRCL NSRL`, `OSV.dev` lockfile CVE query) | **0 bytes** (local static/YARA-X/EMBER2024 only) |
| **Layer 13 Dual-Specialist Behavioral AI (`locktier-neurald`)** | **100% scored locally by default** on CPU (`~2–3 ms`, `~65–75 MB` RAM) via ECDSA-verified `schemaVersion: "2"` bundle (`text_agent` + `endpoint_net`, with automatic `"1"` fallback) *(defensive cybersecurity anomaly detector — non-high-risk under EU AI Act Annex III)* | **Edge Neural Judge is OFF by default** (`AutoSyncModel` signed read-only GET is ON by default, toggleable); opted-in Edge checks send anonymous numeric embeddings only (zero text, paths, PII, or storage) | **0 bytes** (sync & Edge disabled automatically) |
| **LockTier Guard Threat Intelligence** | Read-only local Bloom lookup (`~0.01 ms` RAM; `328,900+` signed IOCs, `~394 KB`, distilled from `581k+` tracked Observatory threats) | Optional read-only signed bundle sync; Community Sharing is **OFF by default** | **0 bytes** (local cache only) |
| **Blackbox & OriginTrail DKG Integrations** | Heavy local Blackbox/DKG nodes are **never** auto-installed in any profile; **Full Install** includes lightweight, toggleable **Blackbox** & **OriginTrail DKG** thin-relays through LockTier Guard with **zero heavy local servers** (toggled ON/OFF anytime in **Agent Dashboard**); **Partial**, **Slim**, and `--profile ai-only` omit them | Thin-relays only when explicitly enabled; heavy local nodes never installed or started unless explicitly chosen by the operator | Disabled automatically |

---

## 3. EU 2026–2027 Regulatory Clarity (CRA, EU AI Act, NIS2, DORA & CBUAE)

- **EU Cyber Resilience Act (CRA — Regulation (EU) 2024/2847):**
  - **OpenDKG Community Edition (`GPL-3.0-or-later`)** is free, paywall-free open-source software maintained under the **Article 24 Open-Source Software Steward** model (documented [`SECURITY.md`](../SECURITY.md), supported-version lifecycle, `.NET` + Rust CycloneDX SBOMs, VEX advisories, and GitHub SLSA Build Provenance).
  - **Commercial `--profile ai-only` (LockTier AI Security Suite — M3VC FZE):** Organizations deploying LockTier commercially alongside existing EDR/firewalls (CrowdStrike, Defender, SentinelOne, corporate NGFW) can deploy `--profile ai-only` (via CLI or MDM `"deploymentProfile": "ai-only"`), running strictly the AI Security Suite layers (AI Gateway, 2-Way PII DLP, Native Agent Guard, `mcp-wrap`, Secret Vault, Dual-Specialist Neural AI, `scan-org`, `inspect`, SIEM/Compliance Bundles) with **Layer 01 OS Firewall & Layer 02 system DNS edits disabled** — avoiding EDR conflicts and cleanly isolating commercial AI deployments from OS Firewall/IDS scope.
- **EU AI Act (Dec 2, 2027), NIS2, DORA & UAE PDPL/CBUAE:** Offline ECDSA P-256 signed compliance bundles (`locktier.compliance.bundle.v3`) provide independently verifiable endpoint evidence — including attached, signature-verified external SARIF v2.1.0 / NVIDIA garak red-team attestations (`locktier attest`, `locktier.external-attestation.v1`, zero-secret default) and local purple-team verification scorecards (`locktier verify --local --sign`) — mapped to EU AI Act (Art. 9/12/15), NIS2 (Art. 21), DORA (Art. 6/9/17), ISO 27001/42001, SOC 2, GDPR, UAE PDPL, and CBUAE Operational Risk. *(Evidence bundles assist customer compliance programs and do not replace formal legal review or third-party certification.)*

---

## 4. Coexistence, IT Ops & Transparent Assurance Status

- **Non-Sub-Processor TPRM Memo:** Pre-filled SIG Lite Q&A, verified data-flow boundary table, `ForceStrictOffline` air-gap and zero-EDR-collision positioning are summarized in [`docs/NON_SUBPROCESSOR_MEMO.md`](NON_SUBPROCESSOR_MEMO.md).
- **Zero EDR & VPN Conflict:** Complements Windows Defender, CrowdStrike, SentinelOne, Bitdefender, and ESET; Privacy DNS auto-defers to 11 VPN clients (WARP, NordLayer, AnyConnect, GlobalProtect, FortiClient, Zscaler, WireGuard, Tailscale, OpenVPN, Proton, Mullvad).
- **Zero-Popup Managed Mode & Silent Rollout:** Supports Intune, NinjaOne, Datto, Ansible, Jamf/Kandji, and signed APT / Homebrew / Scoop channels, with `suppressUserPrompts: true`, tamper-locked `managed-policy.json`, secret-free OCSF v1.1 & CEF SIEM, and 1-Click Network Restore.

| Assurance Control | Status Today (`v1.5.7`) | Enterprise / Pilot-Funded Roadmap |
|---|---|---|
| **Security Testing & Formal Verification** | **22 internal hardening phases (`118+` rounds)** + **5 Lean 4 formal proofs (`R56–R60`, see [`docs/verification/`](verification/))** + **8 local zero-harm purple-team checks (`locktier verify --local --sign`)** + **external SARIF/garak ECDSA attestation (`locktier attest`)** + live zero-mock Win11 VM wire captures & 12/12 OOD Rust `locktier-neurald` verification (30-second overview: [`docs/ONE_PAGER.md`](ONE_PAGER.md)) | Accredited independent third-party penetration test & audit |
| **Supply Chain & Build Integrity** | Shared `.NET 10` runtime deduplication (40–55% smaller packages) + `ProgramFiles`-only elevation & PE/publisher/runtime-config hash pinning, ECDSA P-256 tag-bound `SHA256SUMS.txt.sig`, GPG APT, pinned Homebrew & Scoop, `.NET` + Rust (`locktier-neurald`, `membridge`, `YARA-X`) CycloneDX SBOMs, VEX, GitHub SLSA Provenance. **Windows binaries are currently unsigned (`NotSigned`) and macOS builds ship as ad-hoc signed `.zip` archives** *(conditional Authenticode & Apple Developer ID notarization are wired in CI)* | Production Cloud HSM Authenticode MSI & Apple-notarized enterprise PKG |
| **Governance & Compliance** | Local-first (typically out of sub-processor scope in local/offline deployments, subject to customer legal review), Strict Offline air-gap, `--profile ai-only`, CRA Art. 24 `SECURITY.md`, offline ECDSA compliance bundles (`v3`) | Pilot-funded **ISO 27001** / **SOC 2 Type II** attestation & dedicated SLA/cyber-insurance schedules |

---

## 5. Two-Track Adoption Path

1. **SMEs & MSPs (10–250 seats — Fast Silent Rollout):** Deploy Windows silent scripts (`Intune / SCCM / RMM`), Linux signed APT / `.deb` / Ansible, or macOS `.zip` / Homebrew CLI profiles with `suppressUserPrompts: true`, zero workflow friction on Slack/Zoom/Teams/Git/VPNs, and transparent flat per-human licensing (unlimited AI agents). *(Note: Apple-notarized `.pkg` for zero-touch Jamf/Kandji MDM is on the roadmap.)*
2. **Banks & Regulated Innovation Labs (Scoped DevSecOps PoC):** Start in an engineering/AI-agent workstation sandbox using **100% Air-Gapped Strict Offline Mode**, `--profile ai-only`, OCSF/CEF SIEM export, tamper-locked `managed-policy.json`, Zero-MITM AI Harness Privacy & Telemetry Shield ([AI_HARNESS_PRIVACY.md](AI_HARNESS_PRIVACY.md)), and signed local compliance packs—with zero core-banking exposure.
