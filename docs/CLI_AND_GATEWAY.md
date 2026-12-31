# LockTier CLI & AI Security Gateway (`v1.5.0`)

> For a transparent breakdown of what LockTier deterministically blocks vs. warns on vs. requires an OS/kernel sandbox, see [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md). For AI harness telemetry privacy controls (`locktier inspect`, `HTTP 204`/`403` sinkholing), see [AI_HARNESS_PRIVACY.md](AI_HARNESS_PRIVACY.md).

**Cross-platform headless security CLI and server-to-cloud AI Security & MCP Streamable HTTP Gateway reverse proxy for Windows, Linux, and macOS.**

LockTier CLI ships all **13 Core Protection Layers** (plus **`--profile ai-only`** for Zero-EDR AI Security Suite deployments without OS firewall/DNS changes) in a single self-contained native binary (`locktier-cli-*` stays standalone single-file while desktop packages share a deduplicated `.NET 10` runtime) with zero GUI or Python dependencies — including **Local & Enterprise 2-Way DLP**, **17 ECDSA P-256 Runtime Shields**, the **328,900+ indicator local LockTier Guard Bloom filter** (`~394 KB`), **Zero-Key Deep File & Dependency Scanning (`locktier scan-file`, `locktier scan-deps`)**, **Tier 1 OS-Native Fail-Closed Sandbox (`locktier run`, `locktier run --check`)**, **Unified MCP Streamable HTTP Gateway (`locktier gateway --mcp-http`)**, **Native Purple-Team Self-Verifier (`locktier verify --local [--sign]`)**, **External Red-Team Report Attestation (`locktier attest`)**, **OWASP Agentic (`ASI01–ASI10`) / MCP (`MCP01–MCP10`) Top 10 tagging**, **AI Harness Privacy Telemetry Sinkhole (`HTTP 204`) & `/device_check_token` Guard (`HTTP 403`)**, **Canary Inspector (`locktier inspect`)**, **Redacted Diagnostics (`locktier diagnostics --redact`)**, **Multi-Rail Non-Custodial Agent Payment Guard** (`x402`, `ERC-8183` escrow & `Stripe MPP`), **Layer 10 Clipboard & Hybrid ClickFix/FileFix 2.0/ConsentFix Shield**, **Layer 11 Agent Secret Vault**, **Layer 12 OS Posture & Hardening**, and **Layer 13 Single-Process Dual-Specialist Neural Behavioral AI (`locktier neural`)** plus **`locktier total-scan`**.

---

## Install via Package Managers or One-Shot Scripts

### Official Package Managers (Homebrew, Scoop & APT)

```bash
# macOS (Apple Silicon & Intel) & Linux (x86_64) — OpenDKG/homebrew-tap
brew install opendkg/tap/locktier-cli

# Debian / Ubuntu amd64 (Desktop + Service + CLI) — OpenDKG/locktier-apt
curl -fsSL https://opendkg.github.io/locktier-apt/locktier-apt.gpg | sudo gpg --dearmor -o /usr/share/keyrings/locktier-apt.gpg
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/locktier-apt.gpg] https://opendkg.github.io/locktier-apt stable main" | sudo tee /etc/apt/sources.list.d/locktier.list
sudo apt-get update && sudo apt-get install -y locktier-firewall
```
```powershell
# Windows 10/11 x64 — OpenDKG/scoop-bucket (Zero-EDR, no admin required)
scoop bucket add opendkg https://github.com/OpenDKG/scoop-bucket
scoop install opendkg/locktier-cli
```

### One-Shot ECDSA-Verified Install Scripts (Linux, macOS & Windows)

### Linux (x64) & macOS (Apple Silicon + Intel)

```bash
# Default CLI install
curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-cli.sh | bash

# Zero-EDR-Conflict AI DevSecOps profile (CLI + Gateway + Vault + MCP/Repo Scanner only; never touches Firewall or DNS)
curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-cli.sh | bash -s -- --profile ai-only
```

### Windows (x64 · PowerShell)

```powershell
# Default CLI install
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-cli.ps1')))

# Zero-EDR-Conflict AI DevSecOps profile (or -Profile web3 for Web3 Shield teams)
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-cli.ps1'))) -Profile ai-only
```

Both installers download the matching release archive from [OpenDKG/LockTier Releases](https://github.com/OpenDKG/LockTier/releases/latest), verify its SHA-256 hash against `SHA256SUMS.txt`, and install `locktier` into your `PATH`.

Verify installation:

```bash
locktier version
```

---

## AI Security Gateway (`locktier gateway`) — Reverse Proxy for Cloud AI

When your backend application server talks directly to cloud AI endpoints (**Microsoft Azure OpenAI**, **Azure AI Foundry**, **OpenAI**, **Anthropic**, or any OpenAI-compatible LLM API), desktop endpoint agents on developer laptops cannot see that server-to-cloud traffic.

**`locktier gateway`** solves this by sitting directly as a lightweight HTTP reverse proxy layer between your backend server and your cloud AI endpoint (inside your own server, Docker container, or Azure VNet):

```text
[Your Application Server / Backend]
        │  http://127.0.0.1:8787  (or private VNet IP)
        ▼
[LockTier AI Security Gateway (`locktier gateway`)]
   ├─ Outbound Request: DLP & Secret Guard (blocks or auto-redacts leaked API keys, PEM keys, tokens)
   ├─ Outbound Request: AI Harness Privacy Sinkhole (local HTTP 204 on telemetry batch endpoints, HTTP 403 on /device_check_token; flags: --no-telemetry-sinkhole, --no-device-check-block, --pseudonymize-ids)
   ├─ Outbound Request: 17 Signed Runtime Shields (prompt injection, hidden Unicode, tool poisoning, Git RCE, DevContainer, GhostAction/LT-AI-001..011)
   ├─ Outbound Boundary: Layer 11 Agent Secret Vault (`lt_vault_<alias>` host-bound injection with Rehydration Boundary — never injects into `tool_use`/URL/Markdown contexts)
   ├─ Loopback Listener: Strict Anti-DNS-Rebinding (`Host` loopback enforcement + browser `Origin` blocking; non-loopback bind requires high-entropy auth token)
   ├─ Inbound Response: Bounded 4 MiB multi-layer decompression, semantic SSE delta reconstruction, 15s SSE keep-alive & 2-way PII/secret redaction
   └─ Zero Data Exposure: prompts NEVER leave your network/VNet
        │  HTTPS (preserves api-key, Authorization, Azure paths, query params & SSE streaming)
        ▼
[Microsoft Azure OpenAI / Foundry / OpenAI / Anthropic]
```

### Quick Commands Added in `v1.4.0 – v1.5.0`

```bash
# Zero-Key Deep File & Dependency Vulnerability Scanning (YARA-X + EMBER2024 + NSRL + OSV.dev)
locktier scan-file ./artifact.exe --json
locktier scan-deps . --json

# Tier 1 OS-Native Fail-Closed Sandbox (Linux bwrap, macOS Seatbelt, Windows AppContainer + Job Object)
locktier run --check --json
locktier run --workspace . --net none -- node ./agent-task.js

# Native Purple-Team Self-Verification (8 zero-harm local checks) & External Red-Team Attestation
locktier verify --local --sign --format md
locktier attest --import-sarif ./scan.sarif --out ./attestation.json
locktier attest --import-garak ./garak.report.jsonl --out ./garak-attestation.json
locktier attest --verify ./attestation.json --report ./scan.sarif --expected-key-sha256 <64-hex>

# Unified MCP Streamable HTTP Gateway Guard (2025-03-26 / 2025-06-18 / 2026-07-28 / 2027-03-30)
locktier gateway --upstream https://mcp.example.com --mcp-http --trusted-origin http://localhost:3000 --mode block

# AI Harness Privacy Canary Audit (temp repo with 3 decoys, exit code 2 on leak, zero global Root CA)
locktier inspect claude --idle 30
locktier inspect opencode --via-gateway --json

# Zero-PII Redacted Diagnostics (enum-only fields + verified signed model version)
locktier diagnostics --redact --last 25

# Local AI Security Gateway (no OS firewall/DNS modifications; telemetry sinkhole + device-check block enabled)
locktier gateway --upstream https://api.anthropic.com --listen http://127.0.0.1:8787/ --mode block --redact
```

### 1. Start the Gateway

**Block + Auto-Redact mode (recommended for production):**
Automatically redacts leaked API keys/secrets into `[LOCKTIER-REDACTED:...]` before requests leave your server, while blocking prompt injections and malicious AI responses with `HTTP 403` / `502`:

```bash
locktier gateway \
  --upstream https://<your-resource>.openai.azure.com \
  --listen http://127.0.0.1:8787/ \
  --mode block \
  --redact
```

**Strict Block mode (rejects any request containing a leaked secret with `HTTP 403`):**

```bash
locktier gateway \
  --upstream https://<your-resource>.openai.azure.com \
  --listen http://127.0.0.1:8787/ \
  --mode block
```

**Audit-only mode (ideal for initial rollout — logs findings without blocking traffic):**

```bash
locktier gateway \
  --upstream https://<your-resource>.openai.azure.com \
  --listen http://127.0.0.1:8787/ \
  --mode audit
```

### 2. Point Your Application to LockTier (1 Config Change)

No business logic or auth changes required — LockTier transparently preserves `api-key`, `Authorization: Bearer ...`, Azure deployment paths (`/openai/deployments/...`), query strings (`?api-version=...`), and Server-Sent Events (`text/event-stream`) streaming.

```env
# Before
AZURE_OPENAI_ENDPOINT=https://<your-resource>.openai.azure.com

# After
AZURE_OPENAI_ENDPOINT=http://127.0.0.1:8787
```

- **Python (`openai` / `AzureOpenAI`):** `AzureOpenAI(azure_endpoint="http://127.0.0.1:8787", api_key=..., api_version="2024-06-01")`
- **Node.js / TypeScript:** `new AzureOpenAI({ endpoint: "http://127.0.0.1:8787", apiKey: ..., apiVersion: "2024-06-01" })`
- **C# / .NET:** `new AzureOpenAIClient(new Uri("http://127.0.0.1:8787"), new AzureKeyCredential(...))`

### 3. Health Check & Verification

```bash
# Live health & counters (Kubernetes / Azure Container Apps health probe)
curl http://127.0.0.1:8787/_locktier/health

# Test DLP blocking without touching Azure AI
curl -i -X POST http://127.0.0.1:8787/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"messages":[{"role":"user","content":"My token is ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD"}]}'
```

### 4. Production Linux `systemd` Service

```ini
# /etc/systemd/system/locktier-gateway.service
[Unit]
Description=LockTier AI Security Gateway
After=network-online.target

[Service]
ExecStart=/usr/local/bin/locktier gateway --upstream https://<your-resource>.openai.azure.com --listen http://127.0.0.1:8787/ --mode block --redact
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now locktier-gateway
```

---

## CLI Command Reference

All inspection commands use standard CI/CD exit codes: **`0`** = Clean / OK, **`1`** = Usage or network error, **`2`** = Security finding / threat detected.

| Command | Purpose |
| --- | --- |
| `locktier scan-secrets <dir> [--json]` | Scans a local repository or folder for exposed API keys (OpenAI/Anthropic, Stripe, GitHub, AWS, Slack, Google, Telegram, OpenDKG) and PEM private keys. Outputs strictly masked previews only. |
| `locktier breach-check [--secret <val>]` | Anonymous Have I Been Pwned `k-anonymity` check (`Add-Padding: true`). Computes SHA-1 locally and sends **only the first 5 hex characters** — your password/token never leaves the machine. |
| `locktier check <indicator> [--relay <url>]` | Checks a domain, IP, SHA-256 hash, or package (`dep:...`) against local heuristics + LockTier Guard Thin Relay. |
| `locktier scan-mcp [<dir\|file>] [--json]` | Audits local AI/MCP configs (Claude Desktop, Cursor, Windsurf, VS Code, Antigravity) or a specific workspace folder/file using 17 signed Runtime Shields + Local DLP + **OWASP Agentic (`ASI01–ASI10`) / MCP (`MCP01–MCP10`)** tagging. |
| `locktier scan-extensions [--json]` | Audits installed browser extensions (**12 browsers**) and IDE extensions (**VS Code, VS Code Insiders, Cursor, Windsurf**) for Bloom IOCs (328,900+), malicious `package.json` lifecycle scripts, and AI/Web3 publisher impersonation. |
| `locktier scan-file <path> [--json]` | Zero-API-key deep static file scan combining SHA-256, digital signature check, `CIRCL NSRL` known-good lookup, `YARA-X` (BSD-3-Clause), static PE/ELF/Mach-O features + lazy-loaded ECDSA-verified `EMBER2024` ONNX inside `locktier-neurald` (`0 MB` idle RSS, 60s auto-unload), and native `Windows Defender`/`ClamAV` corroboration. |
| `locktier scan-deps [<path>] [--json]` | Audits project lockfiles (`npm`, `Cargo`, `NuGet`, `PyPI`, `Go`) against `OSV.dev` for known CVEs (respects Strict Offline Mode). |
| `locktier scan-org <dir> [--json \| --format md] [--local-audit] [--verify-registries]` | Walks local workspaces/repositories to detect Shadow AI agents, malicious hooks & `.claude/settings.local.json` inline secrets (`LT-AI-001`), Unicode/ToxicSkills/MemoryTrap (`LT-AI-002`), skill rotsquatting (`LT-AI-003`), drive-by configs + Chrome CDP `9222` + `0.0.0.0` Vite/Ollama/MCP ports & env flags (`LT-AI-004`), Git config RCE & nested bare repos (`LT-AI-005`), `.devcontainer/devcontainer.json` host execution (`LT-AI-006`), `.github/workflows/*.yml` GhostAction / Base32 secret exfil (`LT-AI-007`, `LT-AI-010`), IDE extensions (`LT-AI-008`), `.vscode/tasks.json` polyglots (`LT-AI-009`), and Rules File Backdoors (`LT-AI-011`) with **OWASP `ASI01–ASI10` / `MCP01–MCP10`** tags. Outputs terminal table, `--json`, or CTO-ready `--format md` (`0 bytes uploaded`). |
| `locktier run [opts] -- <cmd> [args...]` | **Tier 1 OS-native fail-closed sandbox:** isolates child commands using Linux `bwrap` (`--unshare-net`, `--cap-drop ALL`, `--tmpfs $HOME`), macOS `sandbox-exec` Seatbelt (default-deny reads, minimal Mach allowlist, `/System/Volumes/Data` deny, `--net none` or `--net gateway` TCP localhost pin), or Windows `AppContainer` 0-capability + Job Object (`--net none`, scoped `CaptureOutput` pipes; `--net gateway` fails closed; explicit `--allow-job-only` opt-in). Scrubs sensitive env vars while preserving `lt_vault_*` placeholders. Use `locktier run --check [--json]` to probe host primitives. |
| `locktier verify --local [--sign] [--out <file>] [--json\|--format md]` | Runs 8 zero-harm local end-to-end purple-team defense checks and emits an optional ECDSA P-256 signed scorecard (`--json` or `--format md`). |
| `locktier attest <--import-sarif\|--import-garak\|--verify> <file> [opts]` | Creates and offline-verifies ECDSA P-256 signed attestation envelopes (`locktier.external-attestation.v1`) for SARIF v2.1.0 and NVIDIA garak JSONL red-team reports (`--verify [--report <orig>] [--expected-key-sha256 <hex>]`, zero-secret defaults, 25 MiB cap; attachable to `ComplianceEvidencePackBuilder` `v3` bundles). |
| `locktier mcp-wrap --server <id> [opts] -- <cmd> [args...]` | **Fail-closed** user-space stdio MCP wrapper (unlike IDE agent hooks, which default to fail-open for IDE availability) for `--profile ai-only` (**Zero EDR Conflict**): enforces **SHA-256 Schema Pinning** on `tools/list` (blocks MCP rug pulls unless `--approve-schema-change`), deterministic **`PreToolUse` guard** (blocks untrusted `git remote`/`git push`, `.env`/`~/.ssh`/`lt_vault_*` exfil, and OAuth `token_endpoint` issuer hijacks), and writes **ECDSA P-256 hash-chained Signed Action Receipts** (verify via `locktier mcp-wrap --verify-receipts`). *(Optional Layer 13 neural timeout inside `mcp-wrap` degrades to deterministic checks by default unless configured fail-closed.)* |
| `locktier neural <status\|verify\|sync\|enable\|disable> [--json]` | Inspects Layer 13 LockTier Neural AI status, verifies ECDSA P-256 + SHA-256 signatures of local ONNX model bundles fail-closed, syncs signed bundles from `guard.opendkg.org/v1/neural/*` (respects Strict Offline), or enables/disables the local neural guard. |
| `locktier total-scan [--json]` | Runs a unified cross-layer audit (OS hardening posture, installed browser/IDE extensions, local MCP configs, Neural bundle integrity, and protection readiness) with CI-friendly exit codes and JSON output. |
| `locktier inspect <claude\|opencode\|codex\|gemini\|cursor\|custom> [--idle 60] [--via-gateway] [--json\|--format md]` | Layers 04/09 passive canary & telemetry audit: creates a temporary git repo with 3 decoys (`secret_notes.txt`, `.gitignore`'d `.env`, `LOCKTIER_CANARY_TOKEN`), runs without any system MITM Root CA, classifies observed hosts (`Work`, `Auth/Registry`, `Telemetry`, `Canary Leak`), auto-cleans up, and exits `2` on any canary leak (`0` clean). See [AI_HARNESS_PRIVACY.md](AI_HARNESS_PRIVACY.md). |
| `locktier license-info [--license <key>]` | Offline ECDSA P-256 verification of `islic1.` Enterprise keys (0 phone-home). |
| `locktier gateway --upstream <url> [opts]` | Runs the headless AI Security & MCP Streamable HTTP Gateway reverse proxy (`--listen`, `--mcp-http`, `--trusted-origin`, `--mcp-pin-store`, `--approve-mcp-schema`, `--mode block\|audit`, `--redact`, `--no-telemetry-sinkhole`, `--no-device-check-block`, `--pseudonymize-ids`, `--pii-dlp`, `--dlp-rules`, `--siem-webhook`, `--relay`). In `--mcp-http` mode, enforces `Origin` DNS-rebinding `403`, `MCP-Protocol-Version` (`2025-03-26` / `2025-06-18` / `2026-07-28` / `2027-03-30`) & `Mcp-Session-Id`, `tools/list` SHA-256 schema pinning in JSON/SSE/compressed SSE, `tools/call` PreToolUse/Payment/Vault enforcement, and OAuth `/.well-known/*` SSRF & issuer-host hijack blocking. |
| `locktier version` | Prints the installed LockTier CLI version. |

### Gateway Safety & Resource Bounds
- **4 MiB body inspection cap** (`HTTP 413` on oversized payloads across all `Content-Type`s) to keep gateway memory bounded and predictable.
- **ReDoS-immune custom rules & fail-closed timeout:** custom DLP regexes run under `RegexOptions.NonBacktracking` (`250 ms` fallback timeout triggers a fail-closed block), rule names are control-char sanitized (`K94`), and malformed rule files degrade safely (`K100`).
- **Unicode & encoding normalization (`K91`/`K92`):** inspects both raw wire payloads and normalized projections (JSON `\uXXXX` unescape, zero-width stripping, NFKC) plus Luhn cards (dotted/spaced/hyphenated), ISO-7064 mod-97 IBANs (compact/spaced/lowercase), SSNs, and 1-char local emails.
- **Bounded secret-free SIEM telemetry (`K95–K97`):** emits structured JSON across outbound & inbound findings via a 16-slot non-blocking concurrency gate (`5s` timeout) with all query strings stripped from `path`.
- **Automatic gzip / deflate / brotli decompression** + **`LocalSemanticPromptGuard`** offline intent scoring on both requests and responses.
- **No analytics telemetry:** Prompts, responses, and raw secrets are never logged to disk or sent to LockTier (`https://guard.opendkg.org`). Note that `locktier gateway` runs deterministic DLP, Vault, and Payment Guard engines (Layer 13 Neural inspects MCP responses and native agent hooks).

---

### Multi-Agent Repo & Workstation Risk Check (`scan-org` · `LT-AI-001`–`LT-AI-008`)

Run a 10-second, 100% local audit across any repository and developer workstation (exit code `2` on findings; `0 bytes uploaded` unless `--verify-registries` is explicitly passed):

```bash
# Audit a repo + workstation Downloads/Desktop + listening AI/MCP ports, and export a Markdown report
locktier scan-org . --local-audit --format md

# Opt-in npm/PyPI 404 HEAD check for Skill Rotsquatting (offline by default)
locktier scan-org . --verify-registries --format md
```

- **`LT-AI-001` — Malicious Hooks & Cross-Tool Configs:** Detects shell/network/base64 execution hooks across Claude Code (`.claude/settings*.json`), Cursor (`.cursor/mcp.json`), Codex (`.codex/config.toml`), OpenCode (`opencode.json`), Windsurf, Cline, Copilot, Gemini CLI, Antigravity, DeepSeek, and VS Code `.vscode/tasks.json`, plus inline secrets inside `.claude/settings.local.json`.
- **`LT-AI-002` — Hidden Unicode / Bidi & ToxicSkills / MemoryTrap:** Flags Unicode Tag characters (`U+E0000–U+E007F`), Bidi overrides, zero-width runs, ToxicSkills exfil instructions, and poisoned persistent memory (`MEMORY.md` / `~/.claude/projects/*/memory/*.md`).
- **`LT-AI-003` — Skill Rotsquatting & Unpinned Packages:** Extracts `npx`/`uvx`/`pip`/`npm` package references from skill/MCP files, flags unpinned versions and LockTier Guard Bloom hits offline, and checks for unclaimed `404` package names when `--verify-registries` is passed.
- **`LT-AI-004` — Workstation Hygiene (`--local-audit`):** Flags drive-by `AGENTS.md`/`CLAUDE.md`/`.claude`/`.cursor` files in `~/Downloads` or `~/Desktop`, open Chrome CDP port `9222`, and unauthenticated local AI/MCP/Vite/Ollama ports bound to `0.0.0.0`.
- **`LT-AI-005` — Git Config RCE & Nested Bare Repos:** Detects malicious `core.fsmonitor`, `core.hookspath`, `filter.*.clean/smudge`, `diff.external`, `core.sshCommand`, and nested bare `.git` repositories.
- **`LT-AI-006` — DevContainer Host Execution:** Flags `.devcontainer/devcontainer.json` `initializeCommand` host payloads and `--privileged` / `SYS_ADMIN` container escapes.
- **`LT-AI-007` — CI Workflow Secret Exfiltration (GhostAction):** Flags suspicious `.github/workflows/*.yml` exfiltration steps referencing `${{ secrets.* }}`.
- **`LT-AI-008` — IDE Extension Auditing (`--local-audit`):** Audits VS Code, VS Code Insiders, Cursor, and Windsurf extensions for malicious `postinstall` hooks and AI/Web3 publisher impersonation.

---

## Commercial & Enterprise Tiers (Offline ECDSA License Key)

**Free / Community (`GPL-3.0-or-later` code, `$0` forever for personal/non-commercial use)** includes the open-source 13-layer client/CLI stack: outbound secret redaction (`--redact`), Host-Pinned Agent Secret Vault (`locktier vault`), `locktier mcp-wrap`, `locktier scan-org`, Layer 10 ClickFix & Crypto-Clipper guard, 12-browser wallet extension auditing, Multi-Rail Payment Guard (`x402`, `ERC-8183`, `Stripe MPP`), unlimited local CPU Neural AI for personal/non-commercial use, and `60 optional cloud AI checks/hr` (opt-in, OFF by default). **Important:** Signed Layer 13 ONNX model weights are **not** GPL and are free only for personal, educational, and non-commercial use ([`NEURAL_MODEL_LICENSE.md`](NEURAL_MODEL_LICENSE.md)) — commercial organizations cannot rely on Community Edition for Layer 13 model weights and require a commercial license (`Pro`, `Team`, or `Enterprise`).

Commercial teams unlock paid capabilities via a single offline signed `LOCKTIER_LICENSE_KEY` (0 phone-home):

- **Pro (`pro` · `$8/mo` or `$80/yr`):** Unlocks **2-Way PII DLP (`--pii-dlp`)**, `1,000 optional cloud AI checks/hr`, and commercial-use rights for signed Neural AI weights & threat feeds.
- **Team (`team` · `$15/human seat/mo` or `$150/seat/yr`):** Everything in Pro + **custom org DLP rules (`--dlp-rules`)**, **CEF & OCSF v1.1 SIEM webhook export (`--siem-webhook`)**, **Self-Hosted Fleet Console**, Approved MCP Allowlist, `5,000 optional cloud AI checks/hr`, and 1 multi-seat offline key (unlimited local AI agents & MCP servers).
- **Enterprise (`enterprise` · Custom SLA):** Everything in Team + unattended MDM fail-closed locks (`ForceNeuralGuardOn`, `ForceStrictOffline`, `SuppressUserPrompts`), Private VPC LockTier Guard relay, and offline ECDSA-attested EU AI Act / NIS2 / DORA / UAE PDPL compliance bundles.

```bash
# Verify your offline Enterprise license key
locktier license-info --license "$LOCKTIER_LICENSE_KEY"

# Run Enterprise AI Security Gateway
locktier gateway \
  --upstream https://<your-resource>.openai.azure.com \
  --listen http://127.0.0.1:8787/ \
  --mode block \
  --redact \
  --pii-dlp \
  --dlp-rules ./org-dlp-rules.json \
  --siem-webhook https://<your-sentinel-or-splunk-webhook>
```

---

## Layers 10–13 CLI Commands (`v1.0.7–v1.3.3`)

### Layer 10: Clipboard & ClickFix Shield (`locktier clipboard-check`)

Inspects the OS clipboard (Windows, macOS, Linux) or piped `--text` for ClickFix fake-CAPTCHA command injections (`powershell -w hidden`, `mshta`, `certutil`, base64-to-shell pipes), rapid Crypto-Clipper address swaps (EVM, BTC, SOL, TRON), and accidentally copied API tokens:

```bash
# Inspect live OS clipboard (exit code 2 on ClickFix / Crypto-Clipper)
locktier clipboard-check

# Inspect and auto-clear OS clipboard if a ClickFix or Crypto-Clipper payload is detected
locktier clipboard-check --clear --json
```

### Layer 11: Agent Secret Vault — Zero-Knowledge Proxy (`locktier vault`)

Stores API credentials encrypted at rest (`AES-256-GCM`, `0600` user-only permissions) so AI coding agents only ever hold an opaque placeholder (`lt_vault_<alias>`). When requests pass through `locktier gateway`, the placeholder is swapped for the real key **strictly at the outbound HTTPS boundary** (optionally pinned to `--host`), never written to logs or SIEM, and automatically scrubbed if echoed back in an LLM response:

```bash
# Pipe secret via stdin (keeps keys out of shell history) and bind to a specific upstream host
printf '%s' "$OPENAI_API_KEY" | locktier vault set openai --host api.openai.com

# List aliases & masked previews (never prints plaintext secrets)
locktier vault list

# Delete an entry
locktier vault delete openai
```

Then configure your AI agent with `OPENAI_API_KEY=lt_vault_openai` and `OPENAI_BASE_URL=http://127.0.0.1:8787/v1`. Pass `--no-vault` to `locktier gateway` if you want to disable vault substitution.

### Layer 12: OS Security Posture & Safe 1-Click Hardening (`locktier harden`)

Computes a cross-platform OS security posture score (Windows Defender/CFA/LSA/SMBv1, Linux UFW/nftables/SSH/daemon, macOS Firewall/Gatekeeper/SIP/FileVault) and supports opt-in safe, reversible remediations with explicit rollback commands:

```bash
# Read-only OS posture audit & score
locktier harden --json

# Apply a specific safe remediation (prints the exact rollback command)
locktier harden --apply win.defender.cfa
```

### Layer 13: LockTier Neural Behavioral AI (`locktier neural`) & Unified `locktier total-scan`

Verifies and manages the local ONNX behavioral model bundle (`locktier-neurald` on `127.0.0.1`) or runs a complete cross-layer workstation scan in one command:

```bash
# Check Neural AI status, active model version & sidecar health
locktier neural status --json

# Fail-closed ECDSA P-256 + SHA-256 verification of the local ONNX bundle
locktier neural verify

# Sync latest ECDSA-signed model bundle from guard.opendkg.org/v1/neural/* (blocked in Strict Offline)
locktier neural sync

# Enable or disable Layer 13 locally (respects Enterprise MDM forceNeuralGuardOn)
locktier neural enable

# Run unified cross-layer Total Scan (OS hardening, extensions, MCP, Neural integrity)
locktier total-scan --json
```

---

Learn more: [AI DevSecOps & Enterprise](https://opendkg.org/locktier/enterprise) · [Web3 & Crypto Teams](https://opendkg.org/locktier/web3) · [LockTier Neural Behavioral AI Guide](https://opendkg.org/locktier/guides/neural-behavioral-ai-onnx) · [Cursor & Claude Code Local DLP Guide](https://opendkg.org/locktier/guides/cursor-claude-code-local-dlp).
