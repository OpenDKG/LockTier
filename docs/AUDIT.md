# LockTier Security Audit & Assurance Summary (`v1.5.5`)

This document provides the public executive summary of LockTier's **21 consecutive internal hardening phases** (`116+` red-team, adversarial fuzzing, autonomous adversary, cross-runtime FP/TP sweep, Neural AI & soak marathon, Lean 4 formal verification, `v1.5.0` OS-native sandbox / service-hosted guard / purple-team verification & red-team attestation, Phase 20 52-finding full-codebase static audit, and Phase 21 12-pass cross-OS & installer hardening rounds) across LockTier Desktop, LockTier CLI, AI & MCP Streamable HTTP Gateway, Dual-Specialist LockTier Neural AI (`locktier-neurald` + lazy-loaded `EMBER2024` + opt-in Edge Judge), Enterprise Fleet Console, and LockTier Guard Edge.

> **Responsible Disclosure & IP Boundary:** In line with industry security practice, this public summary reports verified scope, security domains, benchmarks, and architectural boundaries without publishing exploit recipes, internal ML training/calibration recipes, or unpatched-version attack blueprints. Full technical remediation dossiers are available to Enterprise security teams under NDA. Report suspected vulnerabilities privately through [`SECURITY.md`](../SECURITY.md). Also see our **[2-Page SME & Bank Trust Pack](TRUST_PACK.md)**.

---

## 1. Assurance Snapshot (`v1.5.5`)

| Metric | Verified Result |
| --- | --- |
| **Hardening Phases & Red-Team Rounds** | **21 phases** (`116+` rounds `R1–R116` + `v1.3.5–v1.5.5` cross-runtime FP/TP, Dual-Specialist Neural `v2`, AI Harness Privacy, CRA Art. 24, OS-Native Sandbox, 24/7 Service Guards, Deep Scanner, ETW Recon, Purple-Team Verifier, External Attestation, MCP Streamable HTTP, Phase 20 52-finding static audit & Phase 21 12-pass cross-OS/installer hardening) · **350+ remediated findings through `v1.3.4`** + continuous `v1.3.5–v1.5.5` hardening (**0 Critical**) |
| **Lean 4 (`code-proof`) Formal Verification** | **5 / 5** core security modules verified (`R56–R60`; 2 vault counterexamples fixed in `R57`) |
| **Native Purple-Team & External Attestation** | **`locktier verify --local --sign`** (8 zero-harm local end-to-end defense checks with ECDSA P-256 scorecard) + **`locktier attest`** (ECDSA P-256 `locktier.external-attestation.v1` envelopes for SARIF v2.1.0 & NVIDIA garak JSONL reports, 25 MiB cap, zero-secret default, verified attachment in `v3` compliance bundles) |
| **Automated Regression Suite** | **4,700+ tests** passing across Windows, Linux, macOS, Community, Enterprise, Rust `locktier-neurald` & macOS Swift filter (`0` warnings, `0` skipped, enforced by pre-push CI guardrails) |
| **Zero-FP Deterministic & Live Neural Verification** | **0.00%** deterministic FP across 40,000+ real-world benign dev, SME, bank, creative, Web3 & gaming sessions; live zero-mock hook benchmark against real `locktier-neurald` verified **0 / 31 benign FPs** across Node, PowerShell & POSIX runtimes |
| **Layer 13 Dual-Specialist Behavioral AI (`v2`)** | Single-process Rust ONNX sidecar (`~2–3 ms` CPU, `~65–75 MB` RSS) splitting `text_agent` (`mcp_agent_tool`, `clipboard_event`, `gateway_dlp`) and `endpoint_net` (`process_spawn`, `network_flow`, `dns_query`) with per-surface post-INT8 calibration, cross-language 60+ case feature-parity fixture, automatic `schemaVersion: "1"` fallback, and **opt-in (OFF by default)** stateless Edge Judge |
| **Live Wire-Level Privacy Proof (`Win11-E2E`)** | Default mode = **0 POST requests, 0 `X-Client-*` headers, 0 external sockets** from `locktier-neurald`; Strict Offline = **0 external TCP sockets & 0 LockTier DNS queries** |
| **Regex Latency & ReDoS Guarantee (`R93`)** | **110 / 110** patterns `< 5 ms` on 64 KB adversarial inputs (worst `4.62 ms`) |
| **Memory & Handle Torture (`R92`)** | **10,000** steady-state iterations (`+132 KiB` heap, `+0` handles) |
| **Live Workstation & Repo Benchmarks** | **378,337** outbound flows · **64,670** files across 7 public MCP repos (`0.00%` prod FP) · **3,999** controlled VM hook decisions across AI coding harnesses |

For a transparent three-tier breakdown of what LockTier **deterministically blocks**, what it **warns/audits on**, and what **inherently requires an OS/container/kernel sandbox**, see **[CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md)**.

---

## 2. Recent Hardening Phases (`v1.3.5 – v1.5.5`)

- **Phase 17 (`v1.3.5 – v1.3.8`) — Signed Package Managers, Nano/Mini/Simple UX, Deep 13-Layer FP/TP Sweep & CI Guardrails:**
  - Shipped automated signed developer channels (`OpenDKG/locktier-apt` RSA-4096 GPG, `OpenDKG/homebrew-tap`, `OpenDKG/scoop-bucket`) and extended ECDSA P-256 tag-bound `SHA256SUMS.txt.sig` verification across all installer scripts.
  - Added **T3 Code** (12th AI harness), `Nano` mode + System Tray popover, unified `Mini` / `Simple` / `Advanced` UX with explicit destructive-action confirmations, 1-click Allow/Audit/Report FP inspector controls, and redacted `locktier diagnostics --redact`.
  - Executed a deep 13-layer false-positive & true-positive retention sweep across all 4 native hook runtimes, Rust `locktier-neurald` GRU state management, AI Gateway (streaming SSE accounting, binary magic-byte checks, query DLP), MCP OIDC/URI inspection, Payment Guard (ABI bounds, Safe transactions, read-only query exemptions), Enterprise DLP packs, Persistence/LOLBin/macOS `codesign` checks, and Linux Snap/cgroups + macOS Network Extension parity.
  - Added permanent cross-OS CI guardrails (`AGENTS.md`, `CLAUDE.md`, `scripts/ci/pre-push.ps1`, `.githooks/pre-push`, shared `TestLoopbackHelpers`).
- **Phase 18 (`v1.4.0`) — Dual-Specialist Neural AI (`v2`), AI Harness Privacy, 2026–2027 Threat Hardening & EU CRA Readiness:**
  - Upgraded `locktier-neurald`, `NeuralModelVerifier`, and `NeuralGuardClient` to `schemaVersion: "2"` Dual-Specialist ONNX (`text_agent` + `endpoint_net`) with per-surface calibration, bounded cross-surface taint correlation, cross-language feature-parity golden tests, and seamless `schemaVersion: "1"` fallback.
  - Shipped zero-breakage **AI Harness Privacy & Telemetry Shield**: `PrivacyCategory.AiTelemetry` DNS + Devin Desktop support, opt-in/Strict port `853` DoT/DoQ bypass blocking, reversible 1-click vendor opt-out hygiene, Gateway local `HTTP 204` telemetry sinkhole & `HTTP 403` `/device_check_token`, passive Binary Watch, and `locktier inspect` Canary CLI.
  - Hardened Layer 10/12 against `ConsentFix` OAuth paste lures, `FileFix 2.0`/`CrashFix`, and `.hta`/`mshta`; extended offline `scan-org` with `LT-AI-009..011` (`.vscode/tasks.json` polyglots, Base32 workflow secret dumps, Rules File Backdoors).
  - Hardened **EU CRA Article 24 Open-Source Software Steward** posture (`SECURITY.md` lifecycle & CVD, multi-language `.NET` + Rust CycloneDX SBOMs, VEX advisories, SLSA provenance) and first-class `--profile ai-only` isolation.
- **Phase 19 (`v1.5.0`) — Shared `.NET 10` Runtime & Elevation Pinning, 24/7 Service Guards, Tier 1 OS Sandbox, Zero-Key Deep Scanner, ETW Recon, Purple-Team Verifier, External Attestation & MCP Streamable HTTP:**
  - Deduplicated bundled `.NET 10` runtime across Windows installer/portable, Linux `.deb`/`.rpm` (`/usr/lib/locktier-firewall/`), and macOS `.app` (40–55% smaller packages) while keeping `locktier-cli-*` standalone single-file and enforcing `ProgramFiles`-only elevation + PE bundle/publisher/`runtimeconfig.json` hash pinning in `WindowsPipeCaller`.
  - Migrated Anti-Ransomware, WORM Guard, Persistence/Hosts Guard, and Downloads Threat Watcher into 24/7 `LockTier.Service`/`locktierd` hosting over hardened IPC (`runtimeGuards.*`) with `openat`/`CreateFileW` handle safety and UNC/Net-NTLMv2 blocking.
  - Shipped **Tier 1 OS-Native Fail-Closed Sandbox (`locktier run` / `--check`)** across Linux `bwrap` (`--unshare-net`, `--cap-drop ALL`, `--tmpfs $HOME`), macOS `sandbox-exec` Seatbelt (default-deny reads, minimal Mach allowlist, `/System/Volumes/Data` deny, TCP localhost gateway pin), and Windows `AppContainer` 0-capability + Job Object (scoped `CaptureOutput` pipes, fail-closed `--net gateway`, explicit `--allow-job-only` opt-in), with secret-free env scrubbing preserving `lt_vault_*`.
  - Shipped Zero-Key Deep File & Dependency Scanner (`scan-file` with `YARA-X` BSD-3-Clause + static PE/ELF/Mach-O + lazy-loaded ECDSA-verified `EMBER2024` ONNX in `locktier-neurald` at `0 MB` idle RSS / 60s auto-unload + `CIRCL NSRL` + `Windows Defender`/`ClamAV`, `scan-deps` via `OSV.dev`, and `Deep Scanner` UI).
  - Shipped Windows ETW Local Recon Sentinel (`advapi32.dll` P/Invoke real-time consumer for `Kernel-Registry`, `WMI-Activity` Event ID 11 `ClientProcessId`, `DNS-Client` + cross-platform `LocalReconBurstDetector`), `locktier verify --local [--sign]` (8 zero-harm local checks), `locktier attest` (ECDSA P-256 SARIF v2.1.0 & NVIDIA garak JSONL attestation attached to `ComplianceEvidencePackBuilder` `v3`), and unified MCP Streamable HTTP (`locktier gateway --mcp-http` for `2025-03-26` / `2025-06-18` / `2026-07-28` / `2027-03-30`) + OWASP Agentic (`ASI01–ASI10`) / MCP (`MCP01–MCP10`) tagging.
- **Phase 20 (`v1.5.1 – v1.5.2`) — Full-Codebase 52-Finding Static Audit Remediation & Deep Scanner / Setup Hardening:**
  - Closed all 52 verified findings (15 High, 28 Medium, 9 Low) across Linux `nftables`/eBPF, macOS port-853 & Sysext, Gateway Secret Vault auth-header-only rehydration, Rust `locktier-neurald` fail-closed `/reset-entity` & duplicate `Content-Length`, Windows uninstall ancestor reparse checks & cache-only `WTD_REVOKE_WHOLECHAIN`, linear-time ReDoS & SSE framing fixes, atomic Safe `execTransaction` / combined spend ledger, and Avalonia UI concurrency/disposal guards.
- **Phase 21 (`v1.5.3 – v1.5.5`) — 12-Pass Cross-OS & Installer Hardening, Anti-Fatigue UX & AI DevSecOps Workflow:**
  - Closed 10 installer script defects (`BUG-01..BUG-10`) with unified 8-field `install-profile.json`, pre-archive ECDSA verification, anti-downgrade, `0640 root:locktier` license permissions, and `release-manifest.json` CI drift gates; hardened Windows IPC `ImpersonateNamedPipeClient` + NTFS `#pin` authorization, ARM64 Linux `O_NOFOLLOW`, bounded GZip/HTTP readers, and WCAG AA UI polish.
  - Shipped **48-Hour Guided Learning Baseline** + offline signer badges (`v1.5.4`), plus **1-Click "Connect AI Tool" Wizard** (15 AI harnesses with live process detection & 1-click rollback), **Layer 11 Vault Ephemeral TTL Sessions & HTTP Method Policies**, **Layer 10 Clipboard 1 MiB Streaming Scanner (15 ms budget)**, unified profile aliases (`personal`, `complete`, `ai-only`), and explicit-consent **YOLO Mode** (`v1.5.5`).

*(Phases 1–16 covering `v1.0.0–v1.3.4`, `R1–R116`, 5 Lean 4 proofs, and Win11 VM wire-level privacy audits are archived in full at [opendkg.org/locktier/audit.html](https://opendkg.org/locktier/audit.html).)*

---

## 3. Verified Security Domains

| Security Domain | Assurance Scope & Verified Controls | Status |
| --- | --- | --- |
| **OS Firewall & Privacy DNS (`AiTelemetry`)** | Native outbound enforcement (`WFP` / `nftables` / `LockTierFilter / NetworkExtension`), encrypted DoH with 11-VPN deferral, `AiTelemetry` category, opt-in/Strict port `853` DoT/DoQ bypass block, Strict Offline zero-egress, and clean `--profile ai-only` omission. | **VERIFIED** |
| **Service Isolation, 24/7 Runtime Guards & Local IPC** | Authenticated Named Pipe / Unix Socket IPC, `ProgramFiles`-only elevation + PE/publisher/`runtimeconfig.json` hash pinning (`WindowsPipeCaller`), 24/7 service-hosted Layers 5–8 runtime guards (`runtimeGuards.*`) with `openat`/`CreateFileW` handle safety & UNC/Net-NTLMv2 blocking, Windows ETW Local Recon Sentinel (advisory), and symlink/reparse-safe atomic writes. | **VERIFIED** |
| **AI Agent (12 Harnesses), OS Sandbox (`locktier run`), Webshell & Payment Guard** | Zero-Python native hooks across 12 harnesses (`Block`/`Audit`/`Off`, fail-open default + opt-in Strict Fail-Closed), fail-closed Tier 1 OS-native sandbox (`bwrap` / Seatbelt / Windows AppContainer + Job Object), ARTEX/AOF webshell guard, Non-Custodial Multi-Rail Payment Guard (`x402`, `ERC-8183`, `Stripe MPP`, Safe tx checks), fail-closed `locktier mcp-wrap` SHA-256 pinning & ECDSA receipts, `LT-AI-001..011` + OWASP `ASI01–ASI10`/`MCP01–MCP10` `scan-org`/`scan-mcp`, and zero-key `scan-file`/`scan-deps`. | **VERIFIED** |
| **AI & MCP Streamable HTTP Gateway, 2-Way DLP & Harness Privacy** | Bidirectional secret/PII inspection across nested fixed-point normalized views & SSE streams, `locktier gateway --mcp-http` (`Origin` 403, `MCP-Protocol-Version`/`Mcp-Session-Id`, `tools/list` SHA-256 pinning in JSON/SSE/compressed SSE, OAuth `/.well-known/*` SSRF & issuer-host hijack blocking), Anti-DNS-Rebinding, Lean 4 verified Secret Vault Rehydration Boundary, local `HTTP 204`/`403` telemetry sinkhole, reversible 1-click opt-out hygiene (12 harnesses), passive Binary Watch, and `locktier inspect` Canary CLI. | **VERIFIED** |
| **Enterprise Licensing, EU Compliance, Self-Verification & External Attestation** | Offline ECDSA P-256 licensing (`Pro`, `Team`, `Enterprise`; zero machine-identity tax), fail-closed MDM (`ForceNeuralGuardOn`, `SuppressUserPrompts`, `deploymentProfile: "ai-only"`), `locktier verify --local --sign` (8 zero-harm checks), `locktier attest` (ECDSA P-256 SARIF v2.1.0 & NVIDIA garak JSONL envelopes), offline ECDSA-attested EU AI Act / NIS2 / DORA / UAE PDPL / CBUAE bundles (`v3`), secret-free OCSF v1.1 & CEF SIEM, and hardened self-hosted Fleet Console. | **VERIFIED** |
| **Layer 13 Dual-Specialist Neural AI (`v2`) & Lazy `EMBER2024`** | Single-process loopback Rust ONNX sidecar (`locktier-neurald`) loading `text_agent` + `endpoint_net` with per-surface calibration + lazy-loaded ECDSA-verified `EMBER2024` ONNX (`0 MB` idle RSS, 60s auto-unload), ECDSA P-256 + SHA-256 + anti-rollback verification, cross-language parity fixture, automatic `schemaVersion: "1"` fallback, user-confirmed Safe Quarantine, and opt-in (OFF by default) stateless Edge Judge. | **VERIFIED** |
| **Supply Chain & EU CRA Art. 24 Stewardship** | Shared `.NET 10` runtime deduplication, ECDSA P-256 tag-bound `SHA256SUMS.txt.sig`, GPG-signed APT / pinned Homebrew & Scoop manifests, CycloneDX SBOMs (`.NET` + Rust `locktier-neurald`/`membridge`/`YARA-X`), VEX advisories, GitHub SLSA Build Provenance, and public `SECURITY.md` supported-version lifecycle. | **VERIFIED** |

---

## 4. Known Architectural Limits (Transparent Disclosure)

- **Native IDE/agent hooks default to fail-open (`mcp-wrap` is fail-closed):** Native hooks default to fail-open for IDE availability unless the operator enables Strict Fail-Closed (`guard-failure-policy.txt` or `LOCKTIER_GUARD_FAIL_CLOSED=1`); stdio `locktier mcp-wrap` is fail-closed.
- **No default global MITM Root CA:** AI Harness Privacy deliberately avoids installing an OS-wide MITM Root CA so developer tools and vendor TLS checks do not break; first-party L7 inspection requires routing through loopback `locktier gateway`.
- **User-space architecture & binary signing status:** LockTier operates in user-space with OS service crash recovery (not a kernel driver against an elevated Administrator). All releases ship with ECDSA P-256 `SHA256SUMS.txt.sig`, CycloneDX SBOMs, and GitHub SLSA Provenance; conditional Windows EV Authenticode and Apple Developer ID notarization are rolling out on the roadmap, and an independent third-party audit is planned.

---

The public audit overview is published at **[opendkg.org/locktier/audit.html](https://opendkg.org/locktier/audit.html)**.
