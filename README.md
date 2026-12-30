# LockTier Agent Shield

**Local-first, privacy-first 13-layer endpoint & AI-agent security suite for Windows, Linux, macOS, and Headless CLI — published under [`OpenDKG/LockTier`](https://github.com/OpenDKG/LockTier) (created by [`a-51-50`](https://github.com/a-51-50)).**

> *LockTier Agent Shield ([`OpenDKG/LockTier`](https://github.com/OpenDKG/LockTier)) is an independent open-source security project (`GPL-3.0-or-later` client, service, CLI, and `locktier-neurald` runtime; signed Layer 13 Dual-Specialist ONNX model weights are **not** GPL and are free for personal/non-commercial use only — see [`NEURAL_MODEL_LICENSE.md`](docs/NEURAL_MODEL_LICENSE.md)) and is not affiliated with `pry0cc/locktier` or `locktier.co`.*

[Latest Release + SHA256SUMS](https://github.com/OpenDKG/LockTier/releases/latest)
· [Install Guide](docs/INSTALL.md)
· [AI Harness Privacy](docs/AI_HARNESS_PRIVACY.md)
· [CLI & AI Gateway](docs/CLI_AND_GATEWAY.md)
· [Capability & Boundary Matrix](docs/CAPABILITY_MATRIX.md)
· [Security Model](docs/SECURITY_MODEL.md)
· [2-Page Trust Pack](docs/TRUST_PACK.md)
· [Security Audit](docs/AUDIT.md)
· [Enterprise](https://opendkg.org/locktier/enterprise.html)
· [Security Policy (CRA Art. 24)](SECURITY.md)
· [Privacy Policy](PRIVACY.md)
· [GPL-3.0-or-later](LICENSE)

---

## 1-Shot Install & Developer Package Managers (`v1.4.0`)

All official installers and package manifests verify `SHA256SUMS.txt` + ECDSA P-256 `SHA256SUMS.txt.sig` (bound to the release tag) or GPG-signed APT metadata before installing. Core desktop and CLI builds are self-contained — no .NET, Python, Node.js, account, or heavy local servers required.

### Official Package Managers (APT, Homebrew & Scoop)

```bash
# Debian / Ubuntu amd64 — Official GPG-signed APT repository (OpenDKG/locktier-apt)
curl -fsSL https://opendkg.github.io/locktier-apt/locktier-apt.gpg | sudo gpg --dearmor -o /usr/share/keyrings/locktier-apt.gpg
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/locktier-apt.gpg] https://opendkg.github.io/locktier-apt stable main" | sudo tee /etc/apt/sources.list.d/locktier.list
sudo apt-get update && sudo apt-get install -y locktier-firewall

# macOS (Apple Silicon & Intel) & Linux — Official Homebrew Tap (OpenDKG/homebrew-tap)
brew install opendkg/tap/locktier-cli        # Headless Zero-EDR CLI (supports --profile ai-only)
brew install --cask opendkg/tap/locktier     # macOS Desktop App (ad-hoc signed .zip)
```
```powershell
# Windows 10/11 x64 — Official Scoop Bucket (OpenDKG/scoop-bucket)
scoop bucket add opendkg https://github.com/OpenDKG/scoop-bucket
scoop install opendkg/locktier-cli           # Headless Zero-EDR CLI (supports --profile ai-only)
scoop install opendkg/locktier-portable      # Per-user Portable Desktop (no admin/service)
```

### Direct Installers & ECDSA-Verified Bootstrap Scripts

**Desktop App — Windows x64:**
- **Recommended (Full 5-profile + `--profile ai-only` installer, WFP service & bundled `locktier.exe` CLI):** download and verify [`LockTier-Setup.exe`](https://github.com/OpenDKG/LockTier/releases/latest) against `SHA256SUMS.txt` + `SHA256SUMS.txt.sig`.
- **1-Shot Portable Bootstrap (per-user ZIP, no admin/service registration):**
```powershell
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.ps1'))) -PublicRelease
```

**Desktop App — Linux (`amd64`) & macOS (`arm64` / `x64`, Bash):** *(pass `--profile full|partial|slim|custom|ai-only|enterprise` as needed)*
```bash
# Full profile (default)
installer="$(curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.sh)" && bash -s -- <<< "$installer"

# Example: Lightweight Slim profile
installer="$(curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.sh)" && bash -s -- --profile slim <<< "$installer"
```

**Headless CLI Only (Zero EDR Conflict / `--profile ai-only`) — Windows & Linux / macOS:**
```powershell
# Windows (Zero-EDR AI Security Suite without OS firewall/DNS changes)
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-cli.ps1'))) -Profile ai-only
```
```bash
# Linux (x86_64) & macOS (arm64 / x86_64)
installer="$(curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-cli.sh)" && bash -s -- --profile ai-only <<< "$installer"
```

> **Published Release Assets (`v1.4.0`):** [`LockTier-Setup.exe`](https://github.com/OpenDKG/LockTier/releases/latest) (Windows x64 installer) · `LockTier-<version>-win-x64.zip` (Windows portable) · `locktier-firewall_<version>_amd64.deb` (Ubuntu/Debian) · `LockTier-<version>-osx-{arm64,x64}-adhoc.zip` (macOS Apple Silicon & Intel) · `locktier-cli-{win-x64.zip,linux-x64.tar.gz,osx-arm64.tar.gz,osx-x64.tar.gz}` · CycloneDX SBOMs (`locktier-sbom.cdx.json` + Rust `locktier-neurald` SBOM) & VEX (`locktier-vex.cdx.json`) · `SHA256SUMS.txt` + `SHA256SUMS.txt.sig` (ECDSA P-256 tag-bound) · GitHub SLSA Build Provenance (`gh attestation verify <file> --owner OpenDKG`).
>
> **Signing & development status:** Official Community binaries are cryptographically verified via ECDSA P-256 `SHA256SUMS.txt.sig`, GPG APT metadata, and GitHub SLSA Build Provenance; Windows EV Authenticode and Apple Developer ID notarization are supported conditionally in CI and rolling out on the roadmap. Test firewall/DNS changes carefully and keep a recovery path ([docs/FIREWALL_RECOVERY.md](docs/FIREWALL_RECOVERY.md)).

---

![LockTier Dashboard in LockTier Glass Dark: live sockets, system-wide throughput and local-only counters](docs/assets/screenshots/locktier-glass-dark-full.png)

LockTier is a local-first network monitor, OS firewall policy manager, Dual-Specialist ONNX behavioral AI shield, AI harness privacy guard, and AI coding-agent security console for **Windows, Linux, macOS, and Headless CLI**. It manages only its own named rules (`LockTier::{id}::{OUT|IN}`) in the built-in OS firewall (`WFP`, `nftables`/eBPF, `LockTierFilter / NetworkExtension`), runs with zero analytics telemetry and all cloud sharing / Edge Judge features **OFF by default**, and complements — rather than replaces — Windows Defender or existing kernel EDR. Heavy third-party **Blackbox** and **OriginTrail DKG v10** nodes are **never** installed automatically in any profile and remain strictly opt-in.

---

## The 13 Protection Layers (`v1.4.0`)

| Layers | Capability | Key Details |
|---|---|---|
| **01 · OS Outbound Firewall** | Per-app TCP/UDP IPv4/IPv6 visibility & LockTier-owned OS rules (`WFP`, `nftables`/eBPF, `LockTierFilter / NetworkExtension`) | Offline GEO country attribution, read-back verified owned rules, opt-in/Strict port `853` DoT/DoQ bypass block, never touches unrelated firewall policies *(omitted cleanly in `--profile ai-only`)* |
| **02 · Privacy Shield DNS & AI Telemetry** | Loopback DNS filter (`127.0.0.1:53` & `[::1]:53`) with DoH (`1.1.1.1` / `9.9.9.9`), 8 blocklists & **`AiTelemetry` category** | Blocks curated third-party AI coding tracker domains while preserving inference/auth endpoints (incl. Devin Desktop), auto-defers to 11 active corporate/personal VPNs, and offers 1-click reversible vendor opt-out flags |
| **03 · LockTier Guard Intelligence** | ECDSA P-256 signed `~394 KB` Bloom filter (`328,900+` IOCs) + **17** signed Runtime Shields | `~0.01 ms` local RAM checks, exact-apex multi-tenant phishing shield, zero persistent device ID, full Strict Offline Mode (`LOCKTIER_OFFLINE=1`) |
| **04 · 2-Way DLP & `scan-org`** | Secret, private-key, PII & **`LT-AI-001..011`** repo/workstation auditing | Zero-privilege `scan-org` (incl. `.vscode/tasks.json` polyglots, Base32 workflow secret dumps, and Rules File Backdoors), `scan-secrets`, `scan-mcp`, `scan-extensions`, `inspect` Canary CLI, plus k-anonymity `breach-check` |
| **05 · AI Gateway & Payment Guard** | Loopback LLM reverse proxy (`locktier gateway`) & non-custodial multi-rail payment guard | `--redact` 2-Way DLP (incl. SSE streams & keep-alive), local `HTTP 204` telemetry sinkhole & `HTTP 403` `/device_check_token` guard, `x402` / `ERC-8183` escrow / `Stripe MPP` caps, blind-sign & unlimited-approval blocking (zero key custody) |
| **06 · Anti-Ransomware & Webshell Defense** | Mass-rename/canary detection + ARTEX/AOF web-server child-shell & LOLBin guard | Block-mode Windows Restart Manager encryptor termination & ransom-note quarantine (complements Defender CFA) |
| **07 · Downloads & Safe Quarantine** | Real-time SHA-256 checks on downloaded executables/scripts | Reversible `.quar` isolation (never auto-deleted) with explicit confirmation prompts & 1-click Restore & Trust |
| **08 · Native AI Agent Guard & `mcp-wrap`** | **100% Python-free** native hooks across **12 AI coding harnesses** (**fail-open by default** on guard error for IDE availability; opt-in Strict Fail-Closed) + **fail-closed** stdio `locktier mcp-wrap` | Claude Code, Cursor, Codex, OpenCode/OpenChamber, Windsurf / **Devin Desktop**, Copilot CLI, Gemini CLI, Cline, Antigravity, ZCode, DeepSeek, **T3 Code**; SHA-256 Schema Pinning, Prompt-Injection Quarantine, 1-click Allow/Audit/Report FP & ECDSA receipts |
| **09 · Extensions, Persistence & Passive Binary Watch** | 12-browser & 4-IDE extension auditing, startup/`hosts` baseline monitoring, passive AI app Binary Watch & service auto-recovery | Detects unexpected changes in installed AI app `resources/` (`.bin`/`.wasm`/`.node`/`.asar`) as non-blocking advisories; monitors Authenticode/catalog & `.plist` persistence |
| **10 · Clipboard, ClickFix, ConsentFix & Crypto-Clipper** | Fake-CAPTCHA ClickFix, **FileFix 2.0 / CrashFix**, **ConsentFix OAuth URL lures**, silent wallet-swap & accidental secret copy guard (`locktier clipboard-check`) | Narrow grey-zone Neural verification for obfuscated payloads; multi-paragraph prose exemption |
| **11 · Agent Secret Vault** | Local AES-256-GCM host-pinned secret vault (`locktier vault`) | Agents hold opaque `lt_vault_<alias>` placeholders swapped only at outbound HTTPS boundaries and scrubbed on echo (5 Lean 4 formal proofs) |
| **12 · OS Security Posture & Hardening** | Cross-platform posture score (`locktier harden`) & safe 1-click fixes with rollback | Windows Defender/CFA/LSA, opt-in `.hta`/`mshta` hardening & `TypedPaths` audit, exposed `0.0.0.0` AI/CDP port check, Linux UFW/nftables/SSH, macOS Gatekeeper/SIP/FileVault |
| **13 · LockTier Dual-Specialist Neural AI** | Open-source (`GPL-3.0-or-later`) single-process Rust ONNX sidecar (`locktier-neurald`, `127.0.0.1`, `~2–3 ms` CPU, `~65–75 MB` RAM, `$0` tokens) | **100% local by default** using **`schemaVersion: "2"` dual specialist models** (`text_agent` for `mcp_agent_tool`/`clipboard_event`/`gateway_dlp`; `endpoint_net` for `process_spawn`/`network_flow`/`dns_query`) with per-surface calibration, cross-surface taint correlation, and automatic fallback to `schemaVersion: "1"`; non-GPL signed weights ([NEURAL_MODEL_LICENSE.md](docs/NEURAL_MODEL_LICENSE.md)); optional Edge Judge & Sharing **OFF by default** |

---

## How LockTier Compares

![How LockTier Compares — 13-Layer Local-First Endpoint & AI Agent Defense](docs/assets/locktier-comparison.svg)

> **Designed to complement — not replace — Windows Defender or existing kernel EDR.** Because LockTier executes locally with no analytics telemetry, all optional sharing and Edge Judge features OFF by default, and Strict Offline air-gapping, endpoint processing stays on-device (typically out of cloud sub-processor scope, subject to customer legal review). See the **[2-Page Trust & Security Pack](docs/TRUST_PACK.md)** and **[Capability & Boundary Matrix](docs/CAPABILITY_MATRIX.md)**.

---

## Quick Start: Zero-Privilege CLI, Canary Inspector & AI Gateway

Install the single-file `locktier` CLI via **APT**, **Homebrew**, **Scoop**, or the [1-Shot Install](#1-shot-install--developer-package-managers-v140) above (no admin/root privileges or background daemon required):

```bash
# 10-second AI & MCP Risk Check (LT-AI-001..011: hooks, settings.local.json secrets, MemoryTrap,
# rotsquatting, Git RCE, devcontainer.json, GhostAction/Base32 workflows, tasks.json polyglots, Rules File Backdoors)
locktier scan-org . --local-audit --format md

# On-demand AI Harness Privacy Canary Audit (isolated temp repo with 3 decoys, zero global Root CA)
locktier inspect claude --idle 30
locktier inspect opencode --via-gateway --json

# Fail-closed stdio MCP wrapper with SHA-256 Schema Pinning, PreToolUse guard & ECDSA-signed receipts
locktier mcp-wrap --server my-mcp -- npx -y @modelcontextprotocol/server-filesystem .
locktier mcp-wrap --verify-receipts

# Redacted diagnostics for zero-PII bug / false-positive reports (enum-only fields + model version)
locktier diagnostics --redact --last 25

# Audit local AI/MCP configs, Browser/IDE extensions, and repo secrets (CI exit code 2)
locktier scan-mcp && locktier scan-extensions && locktier scan-secrets .

# Device Shield & Layer 13 Neural AI commands
locktier clipboard-check
locktier vault set openai --host api.openai.com
locktier harden
locktier neural status --json && locktier neural verify
locktier breach-check && locktier total-scan --json

# Local AI Security Gateway reverse proxy (2-way DLP + HTTP 204 telemetry sinkhole + /device_check_token 403 + Payment Guard)
locktier gateway --upstream https://api.anthropic.com --listen http://127.0.0.1:8787/ --mode block --redact
```

Full CLI flags, exit codes, and gateway configuration: **[docs/CLI_AND_GATEWAY.md](docs/CLI_AND_GATEWAY.md)** and **[docs/AI_HARNESS_PRIVACY.md](docs/AI_HARNESS_PRIVACY.md)**.

---

## Desktop Modes, Profiles & Core Behavior

### Four Responsive Desktop Modes (10 Themes · 7 Offline OFL Fonts · `Ctrl+K` Quick Jump)

- **`Nano` (`320 × 384 px`) & System Tray Popover (`268 × 316 px`):** Ultra-compact always-on-top defense ring (`Pin Topmost`, `Expand`, unread bell, left-click tray status).
- **`Mini` (Default Landing Cockpit):** Interactive 6-segment `MiniDefenseRingControl` (`Agent`, `Guard`, `Neural`, `Firewall`, `Privacy`, `Device`), clickable metric tiles switching the right-hand activity feed, and `All | Blocked | Flagged` filters.
- **`Simple`:** Clean 6-shield 3×2 grid, enlarged Hero ring with `Total Scan`, and honest 1:1 sidebar destinations (`Home`, `Firewall & Network`, `Privacy & DNS`, `Threats & Quarantine`, `Device & Vault`, `AI Agents`, `Neural AI`).
- **`Advanced`:** Full 8-domain developer console with horizontal sub-tabs, collapsible icon sidebar, unified `Appearance` popup, `Ctrl+K` Quick Jump, 1-click unblock/Audit/Report FP inspector controls, and clean technical IPC status bar.

### Deployment Profiles (`LockTier-Setup.exe`, `install-from-github.sh` & CLI)

| Profile | What Is Enabled Out of the Box | UI Default |
|---|---|---|
| **`Full`** *(recommended)* | All 13 layers ON: OS Firewall Shield, Privacy Shield DNS/DoH + `AiTelemetry`, LockTier Guard Bloom + 17 Runtime Shields, Device Shield (Layers 10–12), Layer 13 Dual-Specialist Neural AI (`locktier-neurald`), and 100% Python-free native AI agent hooks across all 12 harnesses. | Mini / Simple / Advanced |
| **`Partial`** | All OS, network, Privacy DNS, Device Shield, and Neural AI layers ON, leaving local AI coding-agent config files untouched. | Mini / Simple |
| **`Slim`** | Lightweight personal protection (Firewall, Privacy DNS, Guard Block, Device Shield, zero-config Neural AI) with a 1-click free upgrade to `Full` in Settings. | Mini / Simple |
| **`ai-only`** *(Zero-EDR AI Security Suite)* | AI Gateway, 2-Way DLP, Native AI Agent Guard, `mcp-wrap`, Secret Vault, Dual-Specialist Neural AI, `scan-org`, and `inspect` — **with Layer 01 OS Firewall & Layer 02 system DNS changes strictly disabled** for zero EDR conflict and clean EU CRA commercial scoping. | CLI / Policy-locked |
| **`Custom`** | Choose individual layers and optional integrations before installing. | User choice |
| **`Enterprise`** | Offline ECDSA `.lic`/`.key` verification, `managed-policy.json` provisioning (supports `"deploymentProfile": "ai-only"` or full fleet), Hardened/Air-Gap presets, and silent MDM deployment (`--silent --accept-risk --enterprise`). | Policy-locked |

### Firewall, Privacy Shield, AI Harness Privacy & Native Agent Guard

- **OS Firewall Shield:** Write operations stay off until consent. A **`Full`**, **`Partial`**, or **`Slim`** installation enables **LockTier Shield** (`LockTier::{id}::{OUT|IN}` rules only, read-back verified). Disabling LockTier Shield removes every LockTier-owned OS firewall rule while **preserving saved Allow/Block decisions**.
- **Privacy Shield & AI Harness Privacy:** A fresh install turns it on with the Balanced profile and seven default catalogued sources (plus **`AiTelemetry`** third-party AI tracker hosts, while protecting inference/auth endpoints including Devin Desktop and deferring automatically to 11 active VPN clients) and points active network adapters' DNS at the local resolver (`127.0.0.1` and `[::1]`). Selecting `Strict` auto-enables all catalogued sources (including port `853` DoT/DoQ bypass block, without blocking `UDP 443`). Note that third-party blocklist feeds are fetched directly by LockTier and the original feeds can set their own terms (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)). Reversible 1-click vendor opt-out flags, passive Binary Watch, and `locktier inspect` never install a global MITM Root CA and never break IDE updates. See [docs/PRIVACY_SHIELD.md](docs/PRIVACY_SHIELD.md) and [docs/AI_HARNESS_PRIVACY.md](docs/AI_HARNESS_PRIVACY.md).
- **Native AI Agent Guard (Zero-Python):** Managed Node.js / PowerShell / POSIX sh hooks across all **12 harnesses** (`Block` / `Audit` / `Off`, protected paths, inline DLP, payment guardrails, prompt-injection quarantine, and loopback `locktier-neurald`). Hooks default to **fail-open** for IDE availability (opt-in Strict Fail-Closed via UI or `LOCKTIER_GUARD_FAIL_CLOSED=1`); stdio `locktier mcp-wrap` is **fail-closed**.
- **Honest UI status:** Do not equate a locally connected module with verified OS blocking — the Home headline says protected only with a verified OS result.
- **Optional Integrations (Blackbox & OriginTrail DKG v10):** Never installed automatically in any profile. When the optional Blackbox dashboard's Python packages go missing, LockTier reinstalls them from a hash-locked list — **It does not do this on Intel Macs**: the pinned `cryptography` release has no Intel macOS build, and older releases that have one have published security advisories. See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

---

## Privacy & Architecture at a Glance

```text
Unprivileged Avalonia Desktop UI (Nano | Mini | Simple | Advanced)
   │  local Named Pipe / Unix Socket (explicit ACL, caller SID/UID check)
   ▼
Privileged LockTier Service (LockTier.Service / locktierd)
   ├─ OS socket inventory & process attribution (IP Helper / proc / libproc)
   ├─ Privacy Shield loopback DoH DNS resolver (127.0.0.1:53 & [::1]:53 + AiTelemetry)
   ├─ bounded aggregation & local SQLite history (locktier.db)
   └─ owned-rule coordinator → OS Firewall (WFP / nftables / LockTierFilter NetworkExtension) [disabled in --profile ai-only]

Single-Process Dual-Specialist locktier-neurald (127.0.0.1 ONNX Layer 13 AI, ~65-75 MB RAM)
   ├─ Specialist 1 (text_agent):    mcp_agent_tool · clipboard_event · gateway_dlp
   └─ Specialist 2 (endpoint_net):  process_spawn · network_flow · dns_query
      (schemaVersion "2" with automatic "1" fallback + cross-surface taint correlation)

Native Python-Free Agent Hooks (12 AI harnesses) + locktier CLI / Gateway / mcp-wrap / inspect
   └─ Deterministic DLP, HTTP 204/403 Telemetry Guard, Payment/x402/MPP/ERC-8183 & Prompt-Injection Quarantine
```

- **Zero analytics telemetry & zero default uploads:** No accounts, no persistent device IDs, no crash/usage telemetry. **Edge Neural Judge (`EdgeJudgeEnabled = false`)**, **Neural Pattern Sharing**, **Community Threat Sharing**, and **AI Analyst** are all **OFF by default**.
- **Strict Offline Mode (`LOCKTIER_OFFLINE=1` or `"offlineMode": true`):** Stops 100% of outbound network checks (GitHub release checks, `guard.opendkg.org` Bloom/model sync, Verified Graph snapshots, and DoH blocklist refreshes).
- Full data-at-rest, retention, and opt-in egress inventory: **[PRIVACY.md](PRIVACY.md)** and **[docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md)**.

---

## Security Audit & Verification

Across **18 consecutive internal hardening phases** (`116+` red-team, fuzzing, soak, FP/TP sweep, and cross-runtime parity rounds, `350+` remediated findings through `v1.3.4` + continuous `v1.3.5–v1.4.0` verification), **5 Lean 4 (`code-proof`) formal proofs (`R56–R60`)** ([docs/verification/](docs/verification/)), and **live zero-mock Windows 11 VM E2E & wire-level privacy captures**:

- **[docs/AUDIT.md](docs/AUDIT.md)** — Executive security assurance summary and verified domains.
- **[docs/CAPABILITY_MATRIX.md](docs/CAPABILITY_MATRIX.md)** — Honest three-tier matrix (*Deterministically Blocks* vs. *Warns / Audits* vs. *Requires OS / Container / Kernel Sandbox*).
- **[docs/TRUST_PACK.md](docs/TRUST_PACK.md)** — 2-page SME, MSP, and regulated PoC procurement pack.
- **[SECURITY.md](SECURITY.md)** — Coordinated vulnerability disclosure, supported versions, and EU CRA Article 24 Open-Source Software Steward policy.

---

## Documentation Index

| Area | Documents |
|---|---|
| **Getting Started** | [Install & Package Managers](docs/INSTALL.md) · [AI Harness Privacy](docs/AI_HARNESS_PRIVACY.md) · [CLI & AI Gateway](docs/CLI_AND_GATEWAY.md) · [Linux Packaging](docs/LINUX_PACKAGING.md) · [Appearance & Themes](docs/APPEARANCE.md) · [Microsoft Store](docs/STORE.md) |
| **Security & Privacy** | [Security Policy (CRA Art. 24)](SECURITY.md) · [Privacy Policy](PRIVACY.md) · [Security Model](docs/SECURITY_MODEL.md) · [Capability Matrix](docs/CAPABILITY_MATRIX.md) · [Privacy Shield DNS](docs/PRIVACY_SHIELD.md) · [Firewall & DNS Recovery](docs/FIREWALL_RECOVERY.md) · [Security Audit](docs/AUDIT.md) |
| **Enterprise & Integrations** | [Enterprise Deployment](docs/ENTERPRISE_DEPLOYMENT.md) · [2-Page Trust Pack](docs/TRUST_PACK.md) · [Threat Intelligence](docs/THREAT_INTELLIGENCE.md) · [AI Analyst](docs/AI_ANALYST.md) · [Optional Integrations (DKG / Blackbox)](docs/INTEGRATIONS.md) · [DKG v10 Design](DESIGN.md) & [Demo](docs/DKG_V10_DEMO.md) |
| **Engineering & Legal** | [Architecture](docs/ARCHITECTURE.md) · [Overview](docs/LOCKTIER_OVERVIEW.md) · [Roadmap](docs/ROADMAP.md) · [Licensing](docs/LICENSING.md) · [Neural Model License](docs/NEURAL_MODEL_LICENSE.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md) · [Contributing](CONTRIBUTING.md) · [Changelog](docs/CHANGELOG.md) |

---

## Project Leadership & EU CRA Open-Source Stewardship

**LockTier** is an independent open-source project stewarded by **[OpenDKG](https://opendkg.org)** ([`OpenDKG/LockTier`](https://github.com/OpenDKG/LockTier)).

- **Founder & Original Creator:** [@a-51-50](https://github.com/a-51-50) — original creator and developer of the initial Windows implementation.
- **Co-Founders & Core Maintainers:** [@dreddster](https://github.com/dreddster), [@brxtrac](https://github.com/brxtrac) — founding development team expanding cross-platform development and maintenance across Windows, Linux, and macOS.
- **Special Thanks:** [@hottogo](https://github.com/hottogo) (community contributor & issue reporting), [@Klarame](https://github.com/Klarame) (Windows Codex PowerShell hook & Neural Guard FP reporting, [#2](https://github.com/OpenDKG/LockTier/issues/2), [#37](https://github.com/OpenDKG/LockTier/issues/37)).

### License, Copyright & Commercial Separation

Copyright (C) 2026 The LockTier contributors.

- **Open-Source Core (`GPL-3.0-or-later` — OpenDKG OSS Steward):** The desktop application, local services, CLI, `locktier-neurald` sidecar, and core libraries are published free of charge and paywall-free under **GNU GPL v3.0 or later** ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)). In line with **EU Cyber Resilience Act (Regulation (EU) 2024/2847) Article 24**, OpenDKG maintains a public cybersecurity policy ([`SECURITY.md`](SECURITY.md)), supported-version lifecycle, CycloneDX SBOMs, VEX advisories, and GitHub SLSA Build Provenance.
- **Signed Neural ONNX Model Weights (Not GPL):** Pre-trained Layer 13 Dual-Specialist ONNX bundles (`text_agent` + `endpoint_net`) are **not** licensed under `GPL-3.0-or-later`; they are distributed free only for personal, educational, and non-commercial use under [`docs/NEURAL_MODEL_LICENSE.md`](docs/NEURAL_MODEL_LICENSE.md).
- **Commercial / Enterprise Licensing (M3VC FZE — Strictly Separate Entity):** Paid `Pro`, `Team`, and `Enterprise` tiers (including commercial `--profile ai-only` AI Security Suite deployments and B2B 48-hour hardening audits) are contracted, delivered, and invoiced exclusively by **M3VC FZE (UAE)** under [`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md).
- **Third-Party Components & Trademarks:** Listed in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and [`TRADEMARKS.md`](TRADEMARKS.md), and embedded offline under **Settings → About LockTier**.

Contributions require a Developer Certificate of Origin (`git commit -s`) and the repository CLA; see [`CONTRIBUTING.md`](CONTRIBUTING.md). Security disclosures follow [`SECURITY.md`](SECURITY.md). For AI coding-tool telemetry & canary privacy details, see [`docs/AI_HARNESS_PRIVACY.md`](docs/AI_HARNESS_PRIVACY.md). Support ongoing open-source development at [opendkg.org/support](https://opendkg.org/support).
