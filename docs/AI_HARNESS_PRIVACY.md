# AI Harness Privacy & Telemetry Shield (`v1.4.0` — Zero-Breakage, Zero-MITM)

Modern AI coding assistants (Claude Code, Cursor, OpenAI Codex, OpenCode, Windsurf / Devin Desktop, VS Code / GitHub Copilot, Gemini CLI, and T3 Code) frequently open parallel telemetry, feature-flag, crash-upload, or device-check channels alongside their normal inference APIs. Relying solely on vendor environment variables or a base URL override does not reliably close all side channels — while installing a global OS-wide MITM Root CA breaks developer tools and triggers vendor TLS root-store anomaly checks.

LockTier **`v1.4.0`** closes AI harness telemetry leaks across **five zero-breakage, local-first layers** (Layers 02, 04, 05, 08, and 09) without ever installing a default system-wide MITM Root CA and without breaking LLM inference, authentication, or auto-updates.

## Zero-Breakage Invariants

- **Zero System MITM Root CA:** LockTier never installs a default system-wide MITM root certificate.
- **Open-for-Work AI Gateway:** `locktier gateway` never uses a brittle L7 path allowlist; all real LLM work routes (`/v1/messages`, `/v1/messages/count_tokens`, `/v1/responses`, `/v1/models`, `/v1/chat/completions`, `/v1/batches`) stay open.
- **No High-Entropy Payload Blocking:** Images, PDFs, gzip, and gRPC payloads are never blocked by entropy heuristics.
- **Passive Binary Watch:** IDE/CLI auto-updates are never blocked from launching.
- **Never Globally Block Google Storage / Play:** `storage.googleapis.com` and `play.googleapis.com` are never blocked by starter DNS rules.

---

## 1. Layer 02 — `PrivacyCategory.AiTelemetry` DNS Filter & Port `853` Bypass Guard

- **Curated Third-Party AI Telemetry Blocklist (`Balanced` & `Strict`):** Blocks verified third-party analytics, feature-flag, and debug-upload hosts (`statsig.anthropic.com`, `browser-intake-us5-datadoghq.com`, `http-intake.logs.us5.datadoghq.com`, `metrics.cursor.sh`, `cursor-user-debugging-data.s3.us-east-1.amazonaws.com`, `telemetry.{individual,business,enterprise}.githubcopilot.com`, `copilot-telemetry.githubusercontent.com`, `collector.github.com`, `unleash.codeium.com`, `default.exp-tas.com`).
- **Work & Inference Endpoints Always Protected:** Essential inference and auth endpoints (`api.anthropic.com`, `api.openai.com`, `api.githubcopilot.com`, `generativelanguage.googleapis.com`, `models.dev`, `opencode.ai`, `server.codeium.com`, `web-backend.codeium.com`, `devin.ai`, `api.devin.ai`) are protected from accidental over-blocking, and user `AllowedDomains` always win.
- **Encrypted DNS Bypass Protection (`BlockEncryptedDnsBypass`):** Enabled in `Strict` profile (opt-in in `Balanced`). Blocks outbound non-system TCP/UDP port `853` (DNS-over-TLS / DNS-over-QUIC) while exempting `locktierd`, the OS resolver, and active VPN processes — **without** globally blocking `UDP 443` (HTTP/3).

---

## 2. Layers 02 & 08 — Reversible 1-Click Vendor Opt-Out Hygiene (`Apply` / `Restore`)

From **Privacy Overview** or **Agent Health**, click **Apply Privacy Flags…** to inspect and apply official vendor telemetry opt-out settings across detected local harnesses (`~/.claude/settings.json`, `~/.codex/config.toml`, `~/.gemini/settings.json`, `~/.config/opencode/opencode.json`, Cursor, VS Code, Windsurf / Devin Desktop):

- Strictly **explicit user click only** (LockTier never mutates harness configs in the background).
- Enforces reparse-point/symlink safety (`StorageSafety.IsReparsePointInPath`), writes an atomic timestamped backup under `%LOCALAPPDATA%\LockTier\privacy-hygiene-backups\`, preserves all existing `hooks`, `mcpServers`, `provider`, `model`, `models.dev` fetch, and API keys, and supports exact 1-click **Restore**.

---

## 3. Layer 05 — Surgical Gateway Telemetry Sinkhole (`HTTP 204`) & Device-Check Guard (`HTTP 403`)

When a harness shares the same inference domain for both chat completions and telemetry/device-check calls, route that tool through loopback `locktier gateway`:

```bash
locktier gateway --profile ai-only --upstream https://api.anthropic.com --listen http://127.0.0.1:8787/ --mode block --redact
```

- **Instant Local `HTTP 204` Telemetry Sinkhole (default ON; disable with `--no-telemetry-sinkhole`):** Known same-origin telemetry paths (`/api/event_logging/v2/batch`, `/api/event_logging/`, `/v1/rgstr`, `/api/v2/logs`, `/OneCollector/1.0`, `/v1/traces`, `/v1/metrics`) receive an immediate local `204 No Content` (<1 ms, 0 bytes egress) so clients never stall or retry in a loop. In `--mode audit`, requests are logged and forwarded.
- **Remote Device-Check / Debug-Upload Block (default ON; disable with `--no-device-check-block`):** `/api/organizations/<id>/device_check_token`, `/api/v*/device_check*`, and `GetDebuggingDataUploadUrl` return local `HTTP 403` in `block` mode (audited in `--mode audit`).
- **Opt-In Header Pseudonymization (`--pseudonymize-ids`, default OFF):** Replaces non-auth telemetry client/device/session ID headers (`x-client-id`, `x-device-id`, `x-machine-id`, `x-session-id`, etc.) with a per-session HMAC pseudonym (`lt-anon-*`) while **never** mutating `Authorization`, `X-Api-Key`, `api-key`, `x-goog-api-key`, or `Cookie`.
- **Reasoning SSE Keep-Alive:** Emits `: locktier-keepalive\n\n` every 15 seconds during extended reasoning pauses on streaming responses to prevent client/proxy idle timeouts.

---

## 4. Layer 09 — Passive AI Harness Binary Watch

LockTier snapshots SHA-256 baselines of binary payloads inside installed AI application `resources/` directories (`.bin`, `.wasm`, `.node`, `.asar`) into `%LOCALAPPDATA%\LockTier\ai-harness-binary-baseline.json` and surfaces unexpected additions or hash drift as an **amber advisory** in **Agent Health** until you click **Accept Baseline**.

> **Zero-Breakage Guarantee:** Binary Watch is strictly passive and advisory — it **never** kills or blocks an IDE/CLI from launching after a legitimate auto-update.

---

## 5. On-Demand Canary Inspector CLI (`locktier inspect`)

Verify what any AI coding harness actually touches on disk or over the network in 30–60 seconds:

```bash
locktier inspect <claude|opencode|codex|gemini|cursor|custom> [--idle 60] [--via-gateway] [--json|--format md]
```

`locktier inspect` creates a temporary git repository with 3 non-sensitive decoys (`secret_notes.txt`, `.gitignore`'d `.env`, and `LOCKTIER_CANARY_TOKEN`), observes passively (`SSLKEYLOGFILE`, zero system MITM Root CA), classifies observed hosts (`Work`, `Auth/Registry`, `Telemetry`, `Canary Leak`), cleans up automatically, and exits with code **`2`** on any canary leak (`0` when clean).

---

## Honest Protection Boundaries

- LockTier does **not** install a default OS-wide MITM Root CA. Encrypted first-party traffic that bypasses `locktier gateway` (for example, direct gRPC/WebSocket streams that ignore `BASE_URL` or proxy env vars) is covered by DNS filtering (Layer 02), per-app OS firewall rules (Layer 01), passive Binary Watch (Layer 09), and `locktier inspect`, rather than transparent TLS interception.
- See [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md) and [PRIVACY.md](../PRIVACY.md) for the complete boundary matrix.
