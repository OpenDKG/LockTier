# Roadmap

This is the public milestone roadmap for **LockTier** ([`OpenDKG/LockTier`](https://github.com/OpenDKG/LockTier), created by [`a-51-50`](https://github.com/a-51-50)). Direction only — no fixed dates are promised.

## Shipped (`v1.0.0 – v1.4.0`)

| Milestone | Scope | State |
|---|---|---|
| **Core Engine, 4 UI Modes & Signed Package Channels** | Avalonia Desktop UI (Windows, Linux, macOS Apple Silicon & Intel), native OS firewall adapters (`WFP`, `nftables`/eBPF, `LockTierFilter / NetworkExtension`), Privacy Shield DoH DNS with 11-VPN deferral, 10 themes, 7 OFL fonts, **`Nano | Mini | Simple | Advanced`** UI modes + System Tray popover + `Ctrl+K` Quick Jump, and official signed developer channels (**Linux APT `OpenDKG/locktier-apt`**, **macOS/Linux Homebrew `OpenDKG/homebrew-tap`**, **Windows Scoop `OpenDKG/scoop-bucket`** + ECDSA tag-bound 1-shot installers). | ✅ Shipped |
| **12-Harness AI Agent Guard, MCP & Gateway Defense** | **100% Python-free** native hooks across **12 AI harnesses** (incl. **T3 Code** & **Devin Desktop**; fail-open default + opt-in Strict Fail-Closed; `Block`/`Audit`/`Off`; 1-click Allow/Audit/Report FP), **fail-closed** `locktier mcp-wrap` (SHA-256 Schema Pinning + ECDSA receipts), 2-Way Secret & PII DLP AI Gateway, `LT-AI-001..011` `scan-org`, Multi-Rail Non-Custodial `x402` / `ERC-8183` Escrow / `Stripe MPP` Payment Guard, Block-mode anti-ransomware containment, Layer 10 ClickFix / **FileFix 2.0 / ConsentFix** / Crypto-Clipper Shield, Layer 11 Agent Secret Vault, Layer 12 OS Hardening (incl. `.hta`/`mshta`), and `locktier diagnostics --redact`. | ✅ Shipped |
| **Layer 13: Single-Process Dual-Specialist Neural AI (`v2`)** | Open-source (`GPL-3.0-or-later`) loopback Rust ONNX sidecar (`locktier-neurald`) upgraded to **`schemaVersion: "2"`** loading two independently trained private specialists (`text_agent` + `endpoint_net`) in one process (`~65–75 MB` RAM) with per-surface calibration, cross-surface taint correlation, cross-language 60+ case feature-parity verification, automatic `schemaVersion: "1"` fallback, and opt-in (OFF by default) Edge Neural Judge. | ✅ Shipped (`v1.4.0`) |
| **AI Harness Privacy & Zero-Breakage Telemetry Shield** | `PrivacyCategory.AiTelemetry` DNS + Devin Desktop support, opt-in/Strict port `853` DoT/DoQ bypass block (never blocking `UDP 443`), reversible 1-click vendor opt-out hygiene, Gateway local `HTTP 204` telemetry sinkhole & `HTTP 403` `/device_check_token`, passive Layer 09 Binary Watch, and on-demand `locktier inspect` Canary CLI — zero global MITM Root CA. | ✅ Shipped (`v1.4.0`) |
| **Enterprise Governance, `--profile ai-only` & EU CRA Art. 24 Readiness** | First-class **`--profile ai-only`** (Zero-EDR AI Security Suite isolated from OS Firewall/IDS scope), Zero-Popup Managed Mode (`SuppressUserPrompts`), CEF + OCSF v1.1 SIEM, offline ECDSA-attested EU AI Act / NIS2 / DORA / UAE PDPL / CBUAE Compliance Bundles (`v3`), EU CRA Article 24 `SECURITY.md` lifecycle policy, `.NET` + Rust CycloneDX SBOMs, VEX advisories, SLSA provenance, and 18 internal assurance phases + 5 Lean 4 proofs. | ✅ Shipped (`v1.4.0`) |

## Next (2027 Direction — Planned / In Progress)

- **Tier 1 OS-Native Sandbox (`locktier run`), Zero-Key Deep Scanner & Windows ETW Recon Sentinel (`v1.5`):**
  - Default-deny OS sandbox (`Bubblewrap` + `cgroup v2` on Linux, `Seatbelt` + VPN-safe `NEFilterDataProvider` on macOS, Windows `AppContainer` / Job Objects) routing agent traffic strictly through a Unix-socket / named-pipe LockTier gateway so secrets never enter the sandbox.
  - Optional zero-API-key Deep File & Process Scanner (`YARA-X` + static binary ML + native OS AV / ClamAV opt-in corroborated with Layer 13 Neural AI).
  - Windows ETW Local Recon Sentinel (`WMI-Activity`, `Kernel-Registry`, `DNS-Client`) detecting hidden local host-fingerprinting bursts even over end-to-end encrypted transports.
  - Native Purple-Team Verifier (`locktier verify --local`), external report attestation (`locktier attest --import-garak / --import-sarif`), and unified **MCP `2026-07-28` / `2027-03-30` Streamable HTTP** + OWASP Agentic/MCP Top 10 auditing.
- **A2A v1.0, AP2 v0.2 Trusted Surface & Formal Rust Verification (`v1.6–v1.7`):**
  - **Linux Foundation A2A v1.0 Gateway Guard** (detached JWS Agent Card verification, 8-state task machine, SSRF defense, OTel/OCSF Art. 12 audit trail).
  - **AP2 v0.2 Trusted Surface** (local non-custodial SD-JWT checkout/payment mandate verification & revocation), Tempo MPP cumulative session ledgers, and ERC-8004 pre-flight checks.
  - Production Rust formal verification (**AWS Kani** in CI + **Charon → Aeneas → Lean 4** proofs bound directly to Rust commits) and optional cross-session CaMeL taint correlation via `membridge`.
- **Release Signing, Linux RPM/ARM64 & Independent External Audit:**
  - Production Authenticode Windows code signing (Certum OV Cloud / EV), Apple Developer ID notarized `.pkg` installers, Fedora/RHEL `.rpm` + Linux `arm64` desktop packages, and an independent third-party security audit.
- **Post-Quantum Crypto-Agility:** Hybrid **ECDSA P-256 + NIST FIPS 204 ML-DSA-65** signatures for offline licenses, TUF manifests, signed model bundles, and compliance attestations.

## Ground Rules

- Never fabricate `Protected`, `Blocked`, `Scanned`, or `Connected` states — distinguish local observations, OS read-back, and cooperative hooks honestly (see [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md)).
- Zero analytics telemetry, zero accounts, no default global MITM Root CA, and strict offline compatibility (`LOCKTIER_OFFLINE=1` / MDM `ForceStrictOffline`).
- Every release ships with ECDSA-signed `SHA256SUMS.txt.sig`, multi-language CycloneDX SBOMs, VEX advisories, GitHub SLSA Build Provenance, and zero-skip cross-OS CI verification.
