# LockTier Non-Sub-Processor Architecture Memo & Pre-Filled SIG Lite TPRM Summary (`v1.5.7`)

**Project:** [OpenDKG/LockTier](https://github.com/OpenDKG/LockTier) · **Community Steward (GPL-3.0-or-later):** OpenDKG (EU CRA Art. 24 Open-Source Software Steward, see [`SECURITY.md`](../SECURITY.md))  
**Commercial Operator (Paid `Pro` / `Team` / `Enterprise`):** M3VC FZE (UAE), see [`LICENSE-COMMERCIAL.md`](../LICENSE-COMMERCIAL.md)  
**Companion Documents:** [`docs/TRUST_PACK.md`](TRUST_PACK.md) · [`PRIVACY.md`](../PRIVACY.md) · [`SECURITY.md`](../SECURITY.md) · [`docs/CAPABILITY_MATRIX.md`](CAPABILITY_MATRIX.md) · [`docs/AUDIT.md`](AUDIT.md)

> **Procurement disclaimer:** This memo summarizes verified `v1.5.7` engineering behavior to accelerate customer security, privacy, and procurement review. It is **not** a legal opinion, a certification, or a substitute for customer legal/TLR review. The non-sub-processor characterization applies to local and Strict Offline deployments and remains subject to each customer's own legal and procurement review.

---

## 1. Executive TPRM Positioning

LockTier is a **local-first, 13-layer endpoint and AI-agent security suite** that runs on the customer's workstation and executes security decisions on-device:

- **Zero analytics telemetry, zero accounts, zero persistent device IDs, zero crash/usage telemetry.** Optional sharing, AI Analyst, Edge Neural Judge (`EdgeJudgeEnabled = false`), Neural Pattern Sharing, and Community Threat Sharing are all **OFF by default**.
- **No cloud prompt/code/PHI processing.** LockTier does **not** route customer prompts, source code, PHI, DNS history, or internal hostnames through OpenDKG or M3VC FZE servers. With MDM-enforced **Strict Offline (Air-Gap) Mode** (`ForceStrictOffline`, `LOCKTIER_OFFLINE=1`, or `"offlineMode": true`), verified outbound egress is **0 bytes** (0 external TCP sockets, 0 LockTier DNS queries in live Win11 wire captures).
- **Out of cloud SaaS sub-processor scope in local/air-gap deployments.** Because endpoint processing stays on the customer device and OpenDKG/M3VC FZE do not ingest, store, or process customer prompts, source code, PHI, or DNS traffic, OpenDKG and M3VC FZE do not act as data sub-processors for endpoint files, source code, prompts, or DNS traffic in local and Strict Offline deployments. This positioning is subject to customer legal review.
- **Offline licensing, no phone-home.** Enterprise licensing is validated locally via **ECDSA P-256 `islic1.` license keys** written to `%ProgramData%\LockTier\license.key`; expired, tampered, revoked, or spoofed keys are rejected locally without contacting any vendor server.

---

## 2. Verified Data-Flow & Network Boundary Table

| Capability / Component | Default Local Deployment | Opt-In Features (OFF by default) | `ForceStrictOffline` Air-Gap Mode |
|---|---|---|---|
| **OS Firewall & Privacy DNS (`AiTelemetry`)** | Local OS firewall (`WFP` / `nftables` / `LockTierFilter` / `NetworkExtension`, owned rules only); loopback DoH DNS to org-chosen resolver (default Cloudflare `1.1.1.1` / Quad9 `9.9.9.9`); auto-defers to 11 VPNs; **omitted in `--profile ai-only`** | Custom org DoH resolvers / blocklist feeds | **0 outbound bytes** |
| **LockTier Guard Threat Intelligence** | Read-only local Bloom lookup (`~0.01 ms`, `~394 KB` RAM, `328,900+` signed IOCs distilled from `581k+` tracked Observatory threats) + 17 signed Runtime Shields; read-only signed `GET` sync from `guard.opendkg.org` (zero `X-Client-*` headers, zero server-side IP/state storage) | Community Threat Sharing (sanitized indicators only; never auto-submits DNS browsing history) | **0 outbound bytes** (local cache only) |
| **Layer 13 Dual-Specialist Neural AI (`locktier-neurald`)** | **100% local CPU scoring** in loopback `127.0.0.1` Rust ONNX sidecar (`~2–3 ms`, `~65–75 MB` RAM); signed `schemaVersion: "2"` model sync from `guard.opendkg.org` (read-only `GET`) | Hybrid Edge Neural Judge (`POST /v1/neural/judge`, anonymous numeric embeddings only, zero text/paths/PII, no server storage); Neural Pattern Sharing (fixed enums only) | **0 outbound bytes** (sync & Edge disabled automatically) |
| **AI Agent Guard, Gateway, Vault, `mcp-wrap`, `locktier run`** | 100% local hooks across 12 AI harnesses, loopback gateway/DLP, AES-256-GCM Agent Secret Vault, fail-closed MCP schema pinning & OS-native sandbox; **0 bytes** of source code/prompts/secrets sent to OpenDKG/M3VC | Optional local/self-hosted integrations explicitly enabled by the operator | **0 outbound bytes** |
| **Zero-Key Deep Scanner (`scan-file` / `scan-deps`)** | Local `YARA-X` + static PE/ELF/Mach-O + lazy-loaded ECDSA-verified `EMBER2024` ONNX + native OS AV; `0 MB` idle RSS | Explicit manual lookups only: `CIRCL NSRL` known-good hashes, `OSV.dev` lockfile CVE query | **0 outbound bytes** (local static/YARA-X/EMBER2024 only) |
| **Update Checks & Verified Graph Snapshot** | GitHub Releases `api.github.com` update check (no install ID, only `LockTier/<version>` UA); signed curator Verified Graph snapshot sync (disableable) | — | **0 outbound bytes** (disabled) |
| **Blackbox & OriginTrail DKG Integrations** | Heavy local Blackbox/DKG nodes are **never** auto-installed in any profile; Full Install includes lightweight, toggleable thin-relays through LockTier Guard with **zero heavy local servers** (toggled ON/OFF anytime in Agent Dashboard); Partial/Slim and `--profile ai-only` omit them | Heavy local Blackbox/DKG nodes only if explicitly chosen and started later by the operator | Disabled automatically |
| **Licensing / Compliance Bundles** | Offline **ECDSA P-256 `islic1.`** license validation; local per-workstation ECDSA P-256 signing key (`compliance-attestation.p8`) for `locktier.compliance.bundle.v3`; **no phone-home** | — | **0 outbound bytes** |

**Opt-in external integrations (never active by default):** VirusTotal hash-only lookup (SHA-256 only, file never uploaded, user's own API key); AI Analyst (user-configured provider receives selected prompt/evidence, off until configured); opt-in Community Threat Sharing / OpenDKG Relay (`relay.opendkg.org`), Edge Judge, Neural Pattern Sharing.

---

## 3. Coexistence & Zero-EDR-Conflict Guarantee

- **No third-party kernel drivers.** LockTier operates in user-space with OS firewall/DoH adapters and an OS-service auto-recovery guardrail; it is designed to **complement, not replace** Windows Defender, CrowdStrike, SentinelOne, Bitdefender, or ESET.
- **`--profile ai-only` (Zero-EDR AI Security Suite):** Runs AI Gateway, 2-Way DLP, Native AI Agent Guard, `mcp-wrap`, Secret Vault, Dual-Specialist Neural AI, `scan-org`, and `inspect` with **Layer 01 OS Firewall and Layer 02 system DNS edits strictly disabled** — zero kernel hooks, zero WFP/nftables rule ownership, and zero system DNS changes. Also selectable via MDM `managed-policy.json` (`"deploymentProfile": "ai-only"`).
- **VPN-safe Privacy DNS:** Auto-defers to **11 corporate/personal VPN clients**: Cloudflare WARP, NordLayer, Cisco AnyConnect, Palo Alto GlobalProtect, Fortinet FortiClient, Zscaler, WireGuard, Tailscale, OpenVPN, Proton VPN, and Mullvad.
- **No default global MITM Root CA:** AI Harness Privacy deliberately avoids installing an OS-wide MITM root certificate; first-party L7 inspection requires explicitly routing traffic through the loopback `locktier gateway`.
- **Managed rollout & policy lock:** Intune, NinjaOne, Datto, Ansible, Jamf/Kandji, and Linux/macOS CLI scripts; `suppressUserPrompts: true`, tamper-locked `managed-policy.json`, secret-free OCSF v1.1 / CEF SIEM export, and 1-Click Network Restore.

---

## 4. Pre-Filled SIG Lite TPRM Q&A Matrix

### 4.1 Risk Management

| Question | Verified `v1.5.7` Response |
|---|---|
| What is the product's security architecture? | 13-layer local-first endpoint & AI-agent defense suite (OS firewall, DoH Privacy DNS + `AiTelemetry`, Guard Bloom + 17 Runtime Shields, 2-Way DLP + deep scanner, AI Gateway/MCP guard/payment guard, 24/7 service Anti-Ransomware/WORM/downloads/persistence/ETW recon, 12-harness native agent guard + fail-closed sandbox, Clipboard/ClickFix shield, Agent Secret Vault, OS posture hardening, Dual-Specialist local Neural AI). |
| Do you maintain a security policy and SDLC? | Yes — public `SECURITY.md`, `AGENTS.md` CI pre-push gate, pinned GitHub Actions (commit SHAs), locked-mode dependency restore, atomic commits and paired benign (FP) + adversarial (TP) regression tests for security-sensitive changes. |
| Do you have documented boundary limits? | Yes — honest three-tier matrix in [`docs/CAPABILITY_MATRIX.md`](CAPABILITY_MATRIX.md): deterministic blocks (guarded paths), warn/audit surfaces, and controls requiring OS/container/kernel isolation. Native hooks default to fail-open for IDE availability (opt-in Strict Fail-Closed); `mcp-wrap`, `gateway --mcp-http`, and `locktier run` are fail-closed. LockTier is **not** a kernel EDR driver. |
| Do you perform independent audits or certifications? | **Not yet completed.** Independent third-party penetration test / audit is planned (pilot-funded roadmap). ISO 27001 / SOC 2 Type II attestation is planned, not held. See §4.6 for honest current assurance status. |

### 4.2 Data Privacy & Sub-Processors

| Question | Verified `v1.5.7` Response |
|---|---|
| Do you collect telemetry or personal data? | No analytics, crash telemetry, advertising IDs, or user accounts. Local data stays on device (`locktier.db`, local settings, signed model bundles, hook metadata). |
| Is OpenDKG / M3VC FZE a data sub-processor? | In local and `ForceStrictOffline` air-gap deployments, **no** — no customer prompts, source code, PHI, DNS history, or hostnames are sent to OpenDKG/M3VC FZE servers (subject to customer legal review). |
| What data is stored locally, and can it be deleted? | Network history in `locktier.db` is retained 30 days; firewall rule audit (`rule_audit`) and Windows process-spawn audit have no automatic retention limit; Settings → Local data & privacy can clear per-user logs/cache; uninstall with `--remove-data` removes all local data. |
| What optional sharing exists? | Strictly OFF by default: Community Threat Sharing (redacted sanitized indicators; never auto-uploads DNS browsing hits), Neural Pattern Sharing (fixed enums only), Edge Neural Judge (anonymous numeric embeddings only, no server storage), AI Analyst (off until configured), VirusTotal (hash-only, explicit selection). |
| Which third parties are contacted in default installs? | GitHub Releases (update check, no install ID), `guard.opendkg.org` (read-only signed Bloom/model/runtime-shield sync, zero `X-Client-*` headers, no server storage), org DoH resolver (default Cloudflare/Quad9), blocklist/community-feed publishers, and signed curator Verified Graph snapshot. All are disabled in Strict Offline Mode. |
| Privacy contact & regulatory posture? | `contact@opendkg.org`; public `PRIVACY.md`; GDPR lawful bases and UAE PDPL disclosure; no sale/sharing of personal information for cross-context behavioral advertising; zero-MITM harness privacy design. |

### 4.3 Endpoint & Access Control

| Question | Verified `v1.5.7` Response |
|---|---|
| How is privileged access controlled? | Authenticated local Named Pipe / Unix Socket IPC with DACL/SID/UID checks; `ProgramFiles`-only elevation + PE/publisher/`runtimeconfig.json` hash pinning (`WindowsPipeCaller`); bounded IPC frame/timeout/rate limits; duplicate-JSON-key rejection. |
| How do you avoid EDR/VPN conflicts? | Zero third-party kernel drivers; complements Windows Defender/CrowdStrike/SentinelOne/Bitdefender/ESET; `--profile ai-only` disables OS firewall & system DNS edits; Privacy DNS auto-defers to 11 VPN clients; no global MITM root CA. |
| How are AI agents/MCP constrained? | 100% Python-free native hooks across 12 harnesses, HTTP 204/403 gateway telemetry sinkhole, fail-closed `mcp-wrap` SHA-256 schema pinning, ECDSA-signed action receipts, non-custodial payment caps (`x402`/ERC-8183/Stripe MPP), AES-256-GCM vault placeholders, and fail-closed Tier 1 OS sandbox (`bwrap`/Seatbelt/AppContainer + Job Object). |
| How is tamper protection handled? | 24/7 `LockTier.Service`/`locktierd` runtime guards over hardened IPC, OS service auto-recovery (1s/2s/5s), MDM-locked `managed-policy.json`, fail-closed Human Tamper Lock (PBKDF2 PIN + single-use override codes), and explicit installer checksum/signature verification. |

### 4.4 Cryptography, Supply Chain, SBOM, SLSA & VEX

| Question | Verified `v1.5.7` Response |
|---|---|
| What cryptography is used? | ECDSA P-256 tag-bound release signatures (`SHA256SUMS.txt.sig`), ECDSA P-256 `islic1.` offline licenses, ECDSA P-256 signed Layer 13 model bundles and Guard Bloom filters, AES-256-GCM Agent Secret Vault (5 Lean 4 proofs), SHA-256 integrity pinning, PBKDF2 tamper-lock PIN, RSA-4096 GPG-signed APT metadata. |
| What supply-chain artifacts are published? | `SHA256SUMS.txt` + ECDSA P-256 `SHA256SUMS.txt.sig`, CycloneDX SBOMs (`.NET` + Rust `locktier-neurald`/`membridge`/`YARA-X`), VEX advisories (`locktier-vex.cdx.json`), and GitHub SLSA Build Provenance (`gh attestation verify <file> --owner OpenDKG`). |
| Are binaries signed with Authenticode / Apple notarization? | **Not currently.** Windows binaries are unsigned (`NotSigned`) at this time; macOS builds ship as ad-hoc signed `.zip` archives. Conditional Windows Authenticode and Apple Developer ID notarization are wired in CI and rolling out on the roadmap. |
| How are builds pinned? | GitHub Actions pinned by full commit SHA (enforced by `scripts/verify-action-pins.ps1`), locked-mode `dotnet restore --locked-mode`, hash-locked optional module manifests, and shared `.NET 10` runtime deduplication with hash verification. |

### 4.5 Vulnerability Disclosure & EU CRA Art. 24

| Question | Verified `v1.5.7` Response |
|---|---|
| How are vulnerabilities reported and triaged? | Private GitHub Security Advisories or `security@opendkg.org`; commercial customers under active agreement may also copy `corporate@m3vc.org`. Targets: Critical/actively exploited acknowledge in 24–48h with 7-day coordinated disclosure target for active 1.4.x/current releases; High 3 business days; Medium/Low 7 business days. No paid bug bounty on Community repositories; handled on best-effort OSS stewardship basis. |
| EU CRA posture? | OpenDKG acts as **EU CRA Article 24 Open-Source Software Steward** for the `GPL-3.0-or-later` Community Edition (`SECURITY.md` supported-version lifecycle, CycloneDX SBOMs, VEX, SLSA provenance, coordinated disclosure). Commercial paid tiers are contracted separately by M3VC FZE (UAE). |
| Supported versions? | Current `1.4.x`/`1.5.x` active security fixes; older series maintenance/upgrade-only or EOL as documented in `SECURITY.md`. *(Note: `SECURITY.md` supported-version table should be read alongside current `v1.5.7` release notes.)* |

### 4.6 Honest Assurance Status (No Fabricated Certifications)

| Control | Status Today (`v1.5.7`) | Roadmap |
|---|---|---|
| Internal hardening & red-team rounds | **22 internal hardening phases (`118+` rounds)**, `350+` remediated findings through `v1.3.4` (0 Critical) + continuous `v1.3.5–v1.5.7` verification | Ongoing |
| Automated regression suite | **4,700+ tests** passing across Windows, Linux, macOS, Community, Enterprise, Rust sidecar & macOS Swift filter (`0` warnings, `0` skipped on `v1.5.7` CI) | Ongoing |
| Formal verification | **5 Lean 4 (`code-proof`) formal proofs (`R56–R60`)**, all core security modules verified | Ongoing |
| Local purple-team & external attestation | `locktier verify --local --sign` (8 zero-harm local checks) + `locktier attest` (ECDSA P-256 SARIF v2.1.0 / NVIDIA garak envelopes, zero-secret default) | Ongoing |
| Independent third-party audit / pentest | **Planned — not yet completed** | Pilot-funded accredited audit |
| ISO 27001 / SOC 2 Type II | **Not held** | Pilot-funded roadmap |
| Windows Authenticode / Apple Developer ID notarization | **Conditional CI wiring; not yet broadly shipped** | Production Cloud HSM / notarized packages |
| EU compliance evidence bundles | Local offline ECDSA-attested `locktier.compliance.bundle.v3` self-attestation snapshot (EU AI Act / NIS2 / DORA / ISO 27001/42001 / SOC 2 / GDPR / UAE PDPL / CBUAE mapping) | Assists customer programs; does not replace certification or legal review |

---

**Contacts:** Security & CRA Art. 24 disclosures: `security@opendkg.org` · Privacy: `contact@opendkg.org` · Commercial contracts (M3VC FZE): `corporate@m3vc.org`
