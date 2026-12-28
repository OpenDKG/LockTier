# AI Harness Privacy & Telemetry Shield (Zero-Breakage, Zero-MITM)

LockTier protects developers and teams using AI coding harnesses (Claude Code, Codex CLI, Gemini CLI, OpenCode, Cursor, VS Code / GitHub Copilot, Windsurf) from silent telemetry, third-party analytics, remote device-check probes, and supply-chain binary drift — **without installing a system-wide MITM Root CA** and **without breaking LLM inference, authentication, or auto-updates**.

This capability extends LockTier's existing 13-layer architecture (Layers 02, 04, 05, 08, and 09):

## Zero-Breakage Invariants

- **Zero System MITM Root CA:** LockTier never installs a default system-wide MITM root certificate.
- **Open-for-Work AI Gateway:** `locktier gateway` never uses a brittle L7 path allowlist; all real LLM work routes (`/v1/messages`, `/v1/messages/count_tokens`, `/v1/responses`, `/v1/models`, `/v1/chat/completions`, `/v1/batches`) stay open.
- **No High-Entropy Payload Blocking:** Images, PDFs, gzip, and gRPC payloads are never blocked by entropy heuristics.
- **Passive Binary Watch:** IDE/CLI auto-updates are never blocked from launching.
- **Never Globally Block Google Storage / Play:** `storage.googleapis.com` and `play.googleapis.com` are never blocked by starter DNS rules.

---

## 1. Layer 02 — Curated `AI Telemetry` DNS Category

- Enabled by default in **Balanced** and **Strict** Privacy Shield profiles (`PrivacyCategory.AiTelemetry`).
- Precisely blocks curated third-party AI harness telemetry hosts (e.g. `statsig.anthropic.com`, `browser-intake-us5-datadoghq.com`, `http-intake.logs.us5.datadoghq.com`, `metrics.cursor.sh`, `cursor-user-debugging-data.s3.us-east-1.amazonaws.com`, `telemetry.{individual,business,enterprise}.githubcopilot.com`, `copilot-telemetry.githubusercontent.com`, `collector.github.com`, `unleash.codeium.com`, `default.exp-tas.com`).
- Essential AI work/auth endpoints (`api.anthropic.com`, `api.openai.com`, `api.githubcopilot.com`, `generativelanguage.googleapis.com`, `models.dev`, `opencode.ai`, `server.codeium.com`, `web-backend.codeium.com`, `devin.ai`) are protected from third-party feeds.
- User `AllowedDomains` always override `AI Telemetry`.

## 2. Layers 02 & 08 — Reversible 1-Click Privacy Hygiene (`Apply` / `Restore`)

- Detects installed harness config files (`~/.claude/settings.json`, `~/.codex/config.toml`, `~/.gemini/settings.json`, `~/.config/opencode/opencode.json`, Cursor and VS Code `settings.json`).
- **Explicit user click only:** LockTier never mutates harness configs in the background.
- Enforces reparse-point/symlink safety (`StorageSafety.IsReparsePointInPath`), writes an atomic timestamped backup under `%LOCALAPPDATA%\LockTier\privacy-hygiene-backups\`, preserves all `hooks`, `mcpServers`, `provider`, `model`, `models.dev` fetch, and API keys, and supports exact 1-click **Restore**.

## 3. Layer 05 — AI Gateway Telemetry Sinkhole, Device-Check 403 & SSE Keep-Alive

- **Instant Local HTTP 204 Sinkhole** (enabled by default; disable with `--no-telemetry-sinkhole`): known same-origin telemetry paths (`/api/event_logging/v2/batch`, `/api/event_logging/`, `/v1/rgstr`, `/api/v2/logs`, `/OneCollector/1.0`, `/v1/traces`, `/v1/metrics`) receive an immediate local `204 No Content` (<1 ms, 0 bytes egress) so CLIs never hang waiting on telemetry timeouts. In `--mode audit`, requests are logged and forwarded.
- **Remote Device-Check / Debug-Upload Block** (enabled by default; disable with `--no-device-check-block`): `/api/organizations/<id>/device_check_token`, `/api/v*/device_check*`, and `GetDebuggingDataUploadUrl` return `HTTP 403` in `block` mode (audited in `--mode audit`).
- **Opt-In ID Pseudonymization (`--pseudonymize-ids`):** replaces non-auth telemetry client/device/session ID headers (`x-client-id`, `x-device-id`, `x-machine-id`, `x-session-id`, etc.) with a per-session HMAC pseudonym (`lt-anon-*`) while **never** mutating `Authorization`, `X-Api-Key`, `api-key`, `x-goog-api-key`, or `Cookie`.
- **Reasoning SSE Keep-Alive:** emits `: locktier-keepalive\n\n` every 15 seconds during extended reasoning pauses on streaming responses to prevent client idle timeouts.

## 4. Layers 04 & 09 — Passive Binary Watch & `locktier inspect` Canary CLI

- **Passive Binary Watch (Advisory Only):** snapshots SHA-256 baselines of AI app `resources/` (`.bin`, `.wasm`, `.node`, `.asar`) into `%LOCALAPPDATA%\LockTier\ai-harness-binary-baseline.json` and surfaces an amber advisory in **Agent Health** if an update drops a new `.bin`/`.wasm`/`.node` artifact until you click **Accept Baseline**.
- **Passive Canary CLI (`locktier inspect`):**
  ```bash
  locktier inspect <claude|opencode|codex|gemini|cursor|custom> [--idle 60] [--via-gateway] [--json|--format md]
  ```
  Creates a temporary git repository with 3 non-sensitive decoys (`secret_notes.txt`, `.gitignore`'d `.env`, and `LOCKTIER_CANARY_TOKEN`), runs passively (`SSLKEYLOGFILE`, zero system Root CA), classifies observed hosts (`Work`, `Auth/Registry`, `Telemetry`, `Canary Leak`), cleans up automatically, and exits with code **`2`** on any canary leak (`0` when clean).
