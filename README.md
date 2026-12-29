# LockTier Agent Shield

**Local-first, privacy-first 13-layer endpoint & AI-agent security suite for Windows, Linux, macOS, and Headless CLI — published under [`OpenDKG/LockTier`](https://github.com/OpenDKG/LockTier) (created by [`a-51-50`](https://github.com/a-51-50)).**

> *LockTier Agent Shield ([`OpenDKG/LockTier`](https://github.com/OpenDKG/LockTier)) is an independent open-source security project (`GPL-3.0-or-later` client, service, CLI, and `locktier-neurald` runtime; signed Layer 13 ONNX model weights are **not** GPL and are free for personal/non-commercial use only — see [`NEURAL_MODEL_LICENSE.md`](docs/NEURAL_MODEL_LICENSE.md)) and is not affiliated with `pry0cc/locktier` or `locktier.co`.*

[Latest Release + SHA256SUMS](https://github.com/OpenDKG/LockTier/releases/latest)
· [Install Guide](docs/INSTALL.md)
· [CLI & AI Gateway](docs/CLI_AND_GATEWAY.md)
· [Capability & Boundary Matrix](docs/CAPABILITY_MATRIX.md)
· [Security Model](docs/SECURITY_MODEL.md)
· [2-Page Trust Pack](docs/TRUST_PACK.md)
· [Security Audit](docs/AUDIT.md)
· [Enterprise](https://opendkg.org/locktier/enterprise)
· [Privacy Policy](PRIVACY.md)
· [GPL-3.0-or-later](LICENSE)

---

## 1-Shot Install (Desktop App & Headless CLI)

All scripted installers verify `SHA256SUMS.txt` from [GitHub Releases](https://github.com/OpenDKG/LockTier/releases/latest) before installing (review script sources before running, or download release artifacts directly below). Core desktop and CLI builds are self-contained — no .NET, Python, Node.js, account, or heavy local servers required.

**Desktop App — Windows x64:**
- **Recommended (Full 5-profile installer + WFP service + bundled `locktier.exe` CLI):** download and verify [`LockTier-Setup.exe`](https://github.com/OpenDKG/LockTier/releases/latest) against `SHA256SUMS.txt`.
- **1-Shot Portable Bootstrap (per-user ZIP, no admin/service registration):**
```powershell
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.ps1'))) -PublicRelease
```

**Desktop App — Linux (Ubuntu 24.04 amd64) & macOS (`arm64` / `x64`, Bash):** *(pass `--profile full|partial|slim|custom|enterprise` as needed)*
```bash
# Full profile (default)
installer="$(curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.sh)" && bash -s -- <<< "$installer"

# Example: Lightweight Slim profile
installer="$(curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.sh)" && bash -s -- --profile slim <<< "$installer"
```

**Headless CLI Only (Zero EDR Conflict) — Windows (PowerShell) & Linux / macOS (Bash):**
```powershell
# Windows (add -Profile ai-only for Zero-EDR-Conflict AI DevSecOps)
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-cli.ps1')))
```
```bash
# Linux (x86_64) & macOS (arm64 / x86_64) — add -s -- --profile ai-only for Zero-EDR-Conflict AI DevSecOps
installer="$(curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-cli.sh)" && bash -s -- <<< "$installer"
```

**Package Managers (APT, Homebrew & Scoop):**
```bash
# Debian / Ubuntu (signed APT repo)
curl -fsSL https://opendkg.github.io/locktier-apt/locktier-apt.gpg | sudo gpg --dearmor -o /usr/share/keyrings/locktier-apt.gpg
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/locktier-apt.gpg] https://opendkg.github.io/locktier-apt stable main" | sudo tee /etc/apt/sources.list.d/locktier.list && sudo apt-get update && sudo apt-get install -y locktier-firewall

# macOS & Linux (Homebrew Tap)
brew install opendkg/tap/locktier-cli
brew install --cask opendkg/tap/locktier
```
```powershell
# Windows (Scoop Bucket)
scoop bucket add opendkg https://github.com/OpenDKG/scoop-bucket
scoop install opendkg/locktier-cli
```

> **Published Release Assets (`v1.3.4`):** [`LockTier-Setup.exe`](https://github.com/OpenDKG/LockTier/releases/latest) (Windows x64 installer, 5 profiles: `Full`, `Partial`, `Slim`, `Custom`, `Enterprise`) · `LockTier-<version>-win-x64.zip` (Windows portable) · `locktier-firewall_<version>_amd64.deb` (Ubuntu 24.04) · `LockTier-<version>-28-osx-{arm64,x64}-adhoc.zip` (macOS Apple Silicon & Intel) · `locktier-cli-{win-x64.zip,linux-x64.tar.gz,osx-arm64.tar.gz,osx-x64.tar.gz}` · `locktier-sbom.cdx.json` · `SHA256SUMS.txt` + `SHA256SUMS.txt.sig` (ECDSA P-256) · GitHub SLSA provenance (`gh attestation verify <file> --owner OpenDKG`).
>
> **Signing & development status:** Windows binaries are currently unsigned (`NotSigned`) and macOS desktop builds ship as ad-hoc signed `.zip` archives (EV Authenticode and Apple Developer ID notarization are on the roadmap). LockTier is under active development — firewall, DNS, and agent hook changes can interrupt connectivity or block tools. Test in a VM where possible and keep a recovery path ([docs/FIREWALL_RECOVERY.md](docs/FIREWALL_RECOVERY.md)).

---

![LockTier Dashboard in LockTier Glass Dark: live sockets, system-wide throughput and local-only counters](docs/assets/screenshots/locktier-glass-dark-full.png)

LockTier is a local-first network monitor, OS firewall policy manager, behavioral AI shield, and AI coding-agent security console for **Windows, Linux, macOS, and Headless CLI**. It manages only its own named rules (`LockTier::{id}::{OUT|IN}`) in the built-in OS firewall (`WFP`, `nftables`/eBPF, `pf`), runs with zero analytics telemetry and all cloud sharing / Edge Judge features **OFF by default**, and complements — rather than replaces — Windows Defender or existing kernel EDR. Heavy third-party **Blackbox** and **OriginTrail DKG v10** nodes are **never** installed automatically in any profile and remain strictly opt-in.

---

## The 13 Protection Layers

| Layers | Capability | Key Details |
|---|---|---|
| **01 · OS Outbound Firewall** | Per-app TCP/UDP IPv4/IPv6 visibility & LockTier-owned OS rules (`WFP`, `nftables`/eBPF, `pf`) | Offline GEO country attribution, read-back verified owned rules, never touches unrelated firewall policies |
| **02 · Privacy Shield DNS (DoH)** | Loopback DNS filter (`127.0.0.1:53` & `[::1]:53`) with DoH (`1.1.1.1` / `9.9.9.9`) & 8 blocklists | Automatically defers to 11 active corporate/personal VPN clients so VPN DNS routing is not hijacked |
| **03 · LockTier Guard Intelligence** | ECDSA P-256 signed `~394 KB` Bloom filter (`328,900+` IOCs) + **17** signed Runtime Shields | `~0.01 ms` local RAM checks, zero persistent device ID, full Strict Offline Mode (`LOCKTIER_OFFLINE=1`) |
| **04 · 2-Way DLP & `scan-org`** | Secret, private-key, PII & `LT-AI-001..008` repo/workstation auditing | Zero-privilege `scan-org`, `scan-secrets`, `scan-mcp`, `scan-extensions`, plus k-anonymity `breach-check` |
| **05 · AI Gateway & Payment Guard** | Loopback LLM reverse proxy (`locktier gateway`) & non-custodial multi-rail payment guard | `--redact` 2-Way DLP (incl. SSE streams), `x402` / `ERC-8183` escrow / `Stripe MPP` caps, blind-sign & unlimited-approval blocking (zero key custody) |
| **06 · Anti-Ransomware & Webshell Defense** | Mass-rename/canary detection + ARTEX/AOF web-server child-shell & LOLBin guard | Block-mode Windows Restart Manager encryptor termination & ransom-note quarantine (complements Defender CFA) |
| **07 · Downloads & Safe Quarantine** | Real-time SHA-256 checks on downloaded executables/scripts | Reversible `.quar` isolation (never auto-deleted) with 1-click Restore & Trust |
| **08 · Native AI Agent Guard & `mcp-wrap`** | **100% Python-free** native hooks across **11 AI coding harnesses** (**fail-open by default** on guard error for IDE availability; opt-in Strict Fail-Closed) + **fail-closed** stdio `locktier mcp-wrap` | Claude Code, Cursor, Codex, OpenCode/OpenChamber, Windsurf, Copilot CLI, Gemini CLI, Cline, Antigravity, ZCode, DeepSeek; SHA-256 Schema Pinning, Prompt-Injection Quarantine & ECDSA action receipts |
| **09 · Extensions, Persistence & Self-Defense** | 12-browser & 4-IDE extension auditing, startup/`hosts` baseline monitoring, service auto-recovery | Covers Chrome, Edge, Brave, Vivaldi, Opera/GX, Chromium, Arc, Firefox, LibreWolf, Waterfox, Zen & VS Code/Cursor/Windsurf |
| **10 · Clipboard, ClickFix & Crypto-Clipper** | Fake-CAPTCHA ClickFix/FileFix, silent wallet-swap & accidental secret copy guard (`locktier clipboard-check`) | Narrow grey-zone Neural verification for obfuscated payloads; multi-paragraph prose exemption |
| **11 · Agent Secret Vault** | Local AES-256-GCM host-pinned secret vault (`locktier vault`) | Agents hold opaque `lt_vault_<alias>` placeholders swapped only at outbound HTTPS boundaries and scrubbed on echo |
| **12 · OS Security Posture & Hardening** | Cross-platform posture score (`locktier harden`) & safe 1-click fixes with rollback | Windows Defender/CFA/LSA, Linux UFW/nftables/SSH, macOS Gatekeeper/SIP/FileVault |
| **13 · LockTier Neural Behavioral AI** | Open-source (`GPL-3.0-or-later`) Rust ONNX sidecar (`locktier-neurald`, `127.0.0.1`, `~2–3 ms` CPU, `~59 MB` RAM, `$0` tokens) | **100% local by default** across 5 live surfaces (`mcp_agent_tool`, MCP `gateway_dlp`, `clipboard_event`, `process_spawn`, `network_flow`); ECDSA-verified ONNX bundles (**weights are non-GPL: personal/non-commercial use only — commercial deployments require Pro/Team/Enterprise**, [NEURAL_MODEL_LICENSE.md](docs/NEURAL_MODEL_LICENSE.md)); optional Edge Neural Judge & Pattern Sharing **OFF by default** |

---

## How LockTier Compares

![How LockTier Compares — 13-Layer Local-First Endpoint & AI Agent Defense](docs/assets/locktier-comparison.svg)

> **Designed to complement — not replace — Windows Defender or existing kernel EDR.** Because LockTier executes locally with no analytics telemetry, all optional sharing and Edge Judge features OFF by default, and Strict Offline air-gapping, endpoint processing stays on-device (typically out of cloud sub-processor scope, subject to customer legal review). See the **[2-Page Trust & Security Pack](docs/TRUST_PACK.md)** and **[Capability & Boundary Matrix](docs/CAPABILITY_MATRIX.md)**.

---

## Quick Start: Zero-Privilege CLI & AI Gateway

Install the single-file `locktier` CLI using the [1-Shot Install](#1-shot-install-desktop-app--headless-cli) above or download it from [GitHub Releases](https://github.com/OpenDKG/LockTier/releases/latest) (no admin/root privileges or background daemon required):

```bash
# 10-second AI & MCP Risk Check (LT-AI-001..008: hooks, settings.local.json secrets, MemoryTrap,
# rotsquatting, Git RCE/bare repos, devcontainer.json, GhostAction workflows, CDP 9222, IDE extensions)
locktier scan-org . --local-audit --format md

# Fail-closed stdio MCP wrapper with SHA-256 Schema Pinning, PreToolUse guard & ECDSA-signed receipts
locktier mcp-wrap --server my-mcp -- npx -y @modelcontextprotocol/server-filesystem .
locktier mcp-wrap --verify-receipts

# Audit local AI/MCP configs, Browser/IDE extensions, and repo secrets (CI exit code 2)
locktier scan-mcp
locktier scan-extensions
locktier scan-secrets .

# Device Shield & Layer 13 Neural AI commands
locktier clipboard-check
locktier vault set openai --host api.openai.com
locktier harden
locktier neural status --json && locktier neural verify
locktier breach-check
locktier total-scan --json

# Local AI Security Gateway reverse proxy (2-way DLP + Vault boundary + Payment Guard)
locktier gateway --upstream https://<your-resource>.openai.azure.com --listen http://127.0.0.1:8787/ --mode block --redact
```

Full CLI flags, exit codes, and gateway configuration: **[docs/CLI_AND_GATEWAY.md](docs/CLI_AND_GATEWAY.md)**.

---

## Desktop Profiles, Modes & Core Behavior

### Deployment Profiles (Windows `LockTier-Setup.exe` & Unix `install-from-github.sh`)

| Profile | What Is Enabled Out of the Box | UI Default |
|---|---|---|
| **`Full`** *(recommended)* | All 13 layers ON: OS Firewall Shield, Privacy Shield DNS/DoH, LockTier Guard Bloom + 17 Runtime Shields, Device Shield (Layers 10–12), Layer 13 Neural AI (`locktier-neurald`), and 100% Python-free native AI agent hooks across all 11 harnesses. *(Windows `Full` also bundles `locktier.exe`, `LockTier.McpGuard.exe`, and local `membridged.exe`; Linux/macOS ship desktop + service + `locktier-neurald`.)* | Advanced / Simple |
| **`Partial`** | All OS, network, Privacy DNS, Device Shield, and Neural AI layers ON, leaving local AI coding-agent config files untouched. | Simple / Advanced |
| **`Slim`** | Lightweight personal protection (Firewall, Privacy DNS, Guard Block, Device Shield, zero-config Neural AI) with a 1-click free upgrade to `Full` in Settings. | Simple |
| **`Custom`** | Choose individual layers and optional integrations before installing. | User choice |
| **`Enterprise`** | Offline ECDSA `.lic`/`.key` verification, `managed-policy.json` provisioning, Hardened/Air-Gap presets, and silent MDM deployment (`--silent --accept-risk --profile enterprise`). | Policy-locked |

All desktop builds include **Mini (3×2 grid)**, **Simple**, and **Advanced** interface modes, a top-bar **`Total Scan`** popup, clickable critical alerts, **10 built-in themes**, and **7 offline OFL font presets**.

### Firewall, Privacy Shield & Native Agent Guard

- **OS Firewall Shield:** Write operations stay off until consent. A **`Full`**, **`Partial`**, or **`Slim`** installation enables **LockTier Shield** during setup: it registers and starts the LockTier service (one administrator approval) and then creates or removes only `LockTier::{id}::{OUT|IN}` rules, with OS read-back verification and audit logging. In a **`Custom`** installation you choose whether to leave Shield off; **`Enterprise`** follows `managed-policy.json`. Disabling LockTier Shield removes every LockTier-owned OS firewall rule while **preserving your saved Allow and Block decisions** so re-enabling restores them cleanly.
- **Privacy Shield (Local DNS + DoH):** A **`Full`**, **`Partial`**, or **`Slim`** installation turns it on with the Balanced profile and seven default catalogued sources (HaGeZi Multi PRO, HaGeZi Threat Intelligence Feeds Medium, OISD Big, CERT Polska malicious domains, Phishing.Database active phishing domains, malware-filter URLhaus, malware-filter Phishing; HaGeZi Windows/Office Telemetry remains opt-in under Strict), and points active network adapters' DNS at the local resolver (`127.0.0.1` and `[::1]`) while automatically deferring to active VPN tunnels. Allowed queries default to Cloudflare (`1.1.1.1`) and Quad9 (`9.9.9.9`) over DoH. Blocklist files are downloaded at runtime rather than bundled; the original feeds can set their own terms ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)). See [docs/PRIVACY_SHIELD.md](docs/PRIVACY_SHIELD.md).
- **Native AI Agent Guard (Zero-Python):** LockTier installs managed Node.js / PowerShell / POSIX sh hooks directly across all 11 supported harnesses, honoring live **`Block`**, **`Audit`**, and **`Off`** modes (`agent-guard-mode.txt`), protected paths (`agent-guard-paths.json`), inline secret DLP, payment/escrow guardrails, prompt-injection quarantine, and loopback `locktier-neurald` scoring. **Hooks are fail-open by default** for IDE availability — if the local guard crashes or fails to run, the agent continues unless you enable **Strict Fail-Closed** via UI (`guard-failure-policy.txt`) or `LOCKTIER_GUARD_FAIL_CLOSED=1` (by contrast, stdio `locktier mcp-wrap` is **fail-closed**). Codex still requires its own one-time `/hooks` trust review; DeepSeek Harness requires `@deepseek-ai/dsh-hooks-claude-code`.
- **Honest UI status:** Do not equate a locally connected module with fresh sync or verified blocking. On the Simple Home screen, the Home headline says protected only with a verified OS result, and so does the Shield label in Mini mode; when Windows Firewall reports no such verification result, they show `"Protection settings on"` and `"Settings on"`.

### Optional Modules (Strictly Opt-In / Off by Default)

- **AI Security Analyst:** Off until configured (no default endpoint or model). Supports signed-in `opencode://local` plus OpenAI-compatible, OpenAI, Anthropic, DeepSeek, and Z.ai providers; bounded evidence disclosures are detailed in [PRIVACY.md](PRIVACY.md) and [docs/AI_ANALYST.md](docs/AI_ANALYST.md).
- **File Tracker & VirusTotal Gate:** Watches only user-selected folders with local SHA-256 hashing and Authenticode metadata; VirusTotal submits SHA-256 hashes only when you configure your own key and click **Check**.
- **Umanitek Agent Blackbox & OriginTrail DKG v10:** Never installed automatically in any profile. If explicitly installed from *Integrations*, Blackbox adds an optional local dashboard (`127.0.0.1:9700`) and manual reporter queue, and DKG v10 adds optional PROV-O Working Memory / Shared Working Memory provenance (`LockTier.McpServer` stdio tools + loopback `DkgMemoryClient`; LockTier never publishes directly to paid on-chain VM or assumes TRAC/gas costs). When the optional Blackbox dashboard's Python packages go missing, LockTier reinstalls them from a hash-locked list — **It does not do this on Intel Macs**: the pinned `cryptography` release has no Intel macOS build, and older releases that have one have published security advisories. See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) and [docs/DKG_V10_DEMO.md](docs/DKG_V10_DEMO.md).

---

## Privacy & Architecture at a Glance

```text
Unprivileged Avalonia Desktop UI  ◄──►  locktier-neurald (127.0.0.1 ONNX Layer 13 AI)
   │  local Named Pipe / Unix Socket (explicit ACL, caller SID/UID check)
   ▼
Privileged LockTier Service (LockTier.Service / locktierd)
   ├─ OS socket inventory & process attribution (IP Helper / proc / libproc)
   ├─ Privacy Shield loopback DNS-over-HTTPS resolver (127.0.0.1:53 & [::1]:53)
   ├─ bounded aggregation & local SQLite history (locktier.db)
   └─ owned-rule coordinator → OS Firewall (WFP / nftables / pf)

Native Python-Free Agent Hooks (11 AI harnesses) + locktier CLI / Gateway / mcp-wrap
   └─ Deterministic DLP, Payment/x402, Tamper & Prompt-Injection Quarantine
      + loopback locktier-neurald pre-execution scoring (0 Python, 0 Blackbox)
```

- **Zero analytics telemetry & zero default uploads:** No accounts, no persistent device IDs, no crash/usage telemetry. **Edge Neural Judge (`EdgeJudgeEnabled = false`)**, **Neural Pattern Sharing**, **Community Threat Sharing**, and **AI Analyst** are all **OFF by default**.
- **Default passive read-only network checks** *(all stopped completely in Strict Offline Mode — `LOCKTIER_OFFLINE=1` or `"offlineMode": true`)*:
  - GitHub release check (`api.github.com/repos/OpenDKG/LockTier/releases/latest`, toggleable OFF in Settings).
  - LockTier Guard signed read-only sync (`https://guard.opendkg.org`: `~394 KB` / `328,900+` Bloom filter, 17 Runtime Shields, and signed ONNX bundles when `AutoSyncModel` is on).
  - Curator-signed Verified Graph snapshot (`github.com/a-51-50/axiom-verified-graph`, disableable via `LOCKTIER_GRAPH_SNAPSHOT_DISABLE=1`). *(OpenDKG Relay polling at `https://relay.opendkg.org` is strictly **opt-in / off by default** until Community Threat Sharing is enabled.)*
  - After a `Full`, `Partial`, or `Slim` install: Privacy Shield DoH upstreams (`1.1.1.1` / `9.9.9.9`) + 24h blocklist updates, and the toggleable SHA-256 Community Feed (`locktier://starter`, `botvrij.eu`, and `romainmarcoux/malicious-hash`).
- Full data-at-rest, retention, and opt-in egress inventory: **[PRIVACY.md](PRIVACY.md)** and **[docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md)**.

---

## Security Audit & Verification

Across **116 internal red-team, fuzzing, soak, and zero-FP hardening rounds (`R1–R116`)**, **5 Lean 4 (`code-proof`) formal proofs (`R56–R60`)** ([docs/verification/](docs/verification/)), and **v1.3.2–v1.3.3 Windows 11 VM E2E, wire-capture & cross-platform hardening checks**, LockTier maintains public assurance and boundary documentation:

- **[docs/AUDIT.md](docs/AUDIT.md)** — Executive security assurance summary and verified domains.
- **[docs/CAPABILITY_MATRIX.md](docs/CAPABILITY_MATRIX.md)** — Honest three-tier matrix (*Deterministically Blocks* vs. *Warns / Audits* vs. *Requires OS / Container / Kernel Sandbox*).
- **[docs/TRUST_PACK.md](docs/TRUST_PACK.md)** — 2-page SME, MSP, and regulated PoC procurement pack.
- **[SECURITY.md](SECURITY.md)** — Private vulnerability reporting via GitHub Security Advisories.

---

## Documentation Index

| Area | Documents |
|---|---|
| **Getting Started** | [Install & Profiles](docs/INSTALL.md) · [CLI & AI Gateway](docs/CLI_AND_GATEWAY.md) · [Linux Packaging](docs/LINUX_PACKAGING.md) · [Appearance & Themes](docs/APPEARANCE.md) · [Microsoft Store](docs/STORE.md) |
| **Security & Privacy** | [Privacy Policy](PRIVACY.md) · [Security Model](docs/SECURITY_MODEL.md) · [Capability Matrix](docs/CAPABILITY_MATRIX.md) · [Privacy Shield DNS](docs/PRIVACY_SHIELD.md) · [Firewall & DNS Recovery](docs/FIREWALL_RECOVERY.md) · [Security Audit](docs/AUDIT.md) |
| **Enterprise & Integrations** | [Enterprise Deployment](docs/ENTERPRISE_DEPLOYMENT.md) · [2-Page Trust Pack](docs/TRUST_PACK.md) · [Threat Intelligence](docs/THREAT_INTELLIGENCE.md) · [AI Analyst](docs/AI_ANALYST.md) · [Optional Integrations (DKG / Blackbox)](docs/INTEGRATIONS.md) · [DKG v10 Design](DESIGN.md) & [Demo](docs/DKG_V10_DEMO.md) |
| **Engineering & Legal** | [Architecture](docs/ARCHITECTURE.md) · [Overview](docs/LOCKTIER_OVERVIEW.md) · [Licensing](docs/LICENSING.md) · [Neural Model License](docs/NEURAL_MODEL_LICENSE.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md) · [Contributing](CONTRIBUTING.md) · [Changelog](docs/CHANGELOG.md) |

---

## Project Leadership & Founding Team

**LockTier** is an independent open-source project affiliated with **[OpenDKG](https://opendkg.org)** ([`OpenDKG/LockTier`](https://github.com/OpenDKG/LockTier)).

- **Founder & Original Creator:** [@a-51-50](https://github.com/a-51-50) — original creator and developer of the initial Windows implementation.
- **Co-Founders & Core Maintainers:** [@dreddster](https://github.com/dreddster), [@brxtrac](https://github.com/brxtrac) — founding development team expanding cross-platform development and maintenance across Windows, Linux, and macOS.
- **Special Thanks:** [@hottogo](https://github.com/hottogo) (community contributor & issue reporting), [@Klarame](https://github.com/Klarame) (Windows Codex PowerShell hook & Neural Guard FP reporting, [#2](https://github.com/OpenDKG/LockTier/issues/2), [#37](https://github.com/OpenDKG/LockTier/issues/37)).

See [AUTHORS.md](AUTHORS.md) and [docs/REPOSITORY_STEWARDSHIP.md](docs/REPOSITORY_STEWARDSHIP.md). Public credits do not replace applicable signed founder or contributor agreements.

---

## License & Copyright

Copyright (C) 2026 The LockTier contributors.

- **Open-Source Core (`GPL-3.0-or-later`):** The desktop application, local services, CLI, `locktier-neurald` sidecar, and core libraries are licensed under **GNU GPL v3.0 or later** ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)).
- **Signed Neural ONNX Model Weights (Not GPL):** Pre-trained Layer 13 model weights are **not** licensed under `GPL-3.0-or-later`; they are distributed free only for personal, educational, and non-commercial use under [`docs/NEURAL_MODEL_LICENSE.md`](docs/NEURAL_MODEL_LICENSE.md). Commercial/business deployments cannot rely on Community Edition for Layer 13 model weights and require a commercial license (`Pro`, `Team`, or `Enterprise`).
- **Commercial / Enterprise Overlay:** Paid Pro/Team/Enterprise tiers and proprietary overlay modules are governed by [`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md).
- **Third-Party Components & Trademarks:** Listed in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and [`TRADEMARKS.md`](TRADEMARKS.md), and embedded offline under **Settings → About LockTier**.

Contributions require a Developer Certificate of Origin (`git commit -s`) and the repository CLA; see [`CONTRIBUTING.md`](CONTRIBUTING.md). Security disclosures follow [`SECURITY.md`](SECURITY.md). For AI coding-tool telemetry & canary privacy details, see [`docs/AI_HARNESS_PRIVACY.md`](docs/AI_HARNESS_PRIVACY.md). Support ongoing development at [opendkg.org/support](https://opendkg.org/support).
