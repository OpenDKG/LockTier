# LockTier Privacy Policy

**Effective date:** 2026-12-28
**Website policy:** https://opendkg.org/privacy/
**Security policy (EU CRA Art. 24 OSS Steward):** [SECURITY.md](SECURITY.md)
**Contact:** contact@opendkg.org

## 1. Summary

LockTier is a local-first network monitor, firewall policy manager, behavioral AI shield, and AI coding agent protection console affiliated with the OpenDKG open-source initiative.

- **No telemetry or user accounts:** OpenDKG and LockTier do not collect usage analytics, crash telemetry, advertising identifiers, or account profiles.
- **Local storage by default:** Network history (`locktier.db`), local settings, firewall baselines, signed ONNX neural model bundles, and non-sensitive hook metadata (`agent-evidence.jsonl`) remain on your device and can be deleted at any time.
- **Network features:** Some features that connect to the network are **on by default**, including after a Full, Partial, or Slim install. Section 2 lists them.

## 2. Network Features and Local Data

Core local monitoring operates without sending telemetry. Outbound network connections occur for the features below. Items 2 to 4 are active without a separate opt-in.

1. **Automatic Threat Sharing (Strict Opt-In / Sharing Off by Default)**
   - Automatic community threat sharing is **unchecked (off) by default** in both Setup and First-Run setup. You must explicitly opt in before LockTier submits any sanitized indicator to LockTier Guard or optional DKG/Blackbox integrations.
   - Shared sightings contain sanitized indicators and structured threat metadata; local custom rules, prompt text, and local credentials are strictly excluded.
   - Public CC0 OriginTrail DKG replicas (when explicitly installed and enabled) may keep published sightings even after retraction.
   - Turning automatic sharing off keeps all 13 local protection layers active without publishing sightings.
   - **LockTier Neural Pattern Sharing (Strict Opt-In / Off by Default):** Enabling *Neural Pattern Sharing* on the Neural Dashboard submits only fixed, schema-validated enums (`family`, `concepts`, `surface`, `model_version`, `confidence_bucket`) to `https://guard.opendkg.org/v1/neural/telemetry` — strictly **zero** file names, file paths, command lines, process names, usernames, hostnames, or IP addresses (the Worker hard-rejects any unexpected JSON field with `HTTP 400`).
   - **OpenDKG Community Relay (`https://relay.opendkg.org`, Strict Opt-In / Off by Default):** Background health/findings polling and manual finding submissions to `https://relay.opendkg.org` (`/v1/health`, `/v1/findings`) are disabled by default until you explicitly enable Community Threat Sharing (or click an explicit sync/share action). Before any finding is submitted, `OpenDkgRelayClient` enforces local redaction of paths, usernames, private/loopback IPs, emails, and secrets and rejects private/non-public indicators.
   - **Zero browsing-history auto-submission:** LockTier never automatically POSTs Privacy Shield DNS blocklist hits from user browsing to `guard.opendkg.org`, even when opt-in Community Sharing is enabled.

2. **Release Update Checks (On by Default, Toggleable)**
   - LockTier queries GitHub Releases (`https://api.github.com/repos/OpenDKG/LockTier/releases/latest`) on startup, every 6 hours while the app runs, and when you click *Check for updates now*. Turn the automatic check off under *Settings -> Updates -> Check for updates*.
   - No installation ID or hardware identifier is sent; GitHub receives standard HTTP transport metadata and the `LockTier/<version>` User-Agent header.

3. **Verified Graph Snapshot Sync (Disableable)**
   - When Threat Intelligence peer relay initialization runs, LockTier can fetch a signed curator-verified snapshot from `https://github.com/a-51-50/axiom-verified-graph/releases/download/verified-graph-latest/verified-graph-snapshot.json` (ECDSA P-256 signature verified; disable anytime via `LOCKTIER_GRAPH_SNAPSHOT_DISABLE=1` or `LOCKTIER_GRAPH_SNAPSHOT_URL=off`). *(Background polling of `https://relay.opendkg.org` is strictly opt-in / off by default as documented in item 1.)*

4. **On by Default After a Full, Partial, or Slim Install**
   - In a **Custom** installation you choose these yourself; in an **Enterprise** installation they are controlled by your organization's `managed-policy.json`.
   - **Privacy Shield DNS & `AiTelemetry`:** turned on in `Full`, `Partial`, and `Slim` installs with the **Balanced** profile (7 catalogued blocklist sources + `AiTelemetry` curated third-party AI telemetry hosts; `Strict` enables all sources plus opt-in port `853` DoT/DoQ bypass blocking; `--profile ai-only` skips system DNS changes entirely). LockTier **points your network adapters' DNS at its own local resolver (`127.0.0.1` / `::1`)** while automatically deferring to 11 active VPN tunnels. Allowed DNS queries are forwarded over DNS-over-HTTPS to **Cloudflare (`1.1.1.1`) and Quad9 (`9.9.9.9`)** unless you change them. Blocklists are downloaded from their publishers and updated automatically every 24 hours.
   - **Community Feed:** Setup saves the feed as enabled (`community-feed.json`) so read-only threat intelligence stays current. The default recommended bundle combines the built-in `locktier://starter` list with read-only HTTPS hash lists from `https://www.botvrij.eu/data/ioclist.sha256.raw` and `https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-ab.txt`; disable it anytime in *Integrations* / *Settings* or via Strict Offline Mode.
   - **LockTier Guard Read-Only Bloom, Runtime Shields & Signed Dual-Specialist Neural Model Sync (`https://guard.opendkg.org`):** When Strict Offline Mode is not enabled, LockTier downloads the TUF ECDSA P-256 signed Bloom filter (`~394 KB`, `328,900+` open-license indicators), **17 signed Runtime Shields**, and (when `AutoSyncModel` is enabled for Layer 13 LockTier Neural AI) ECDSA P-256 signed ONNX behavioral model bundles from `https://guard.opendkg.org/v1/neural/v2/*` (`schemaVersion: "2"` dual-specialist `text_agent` + `endpoint_net`, with automatic fallback to `https://guard.opendkg.org/v1/neural/*` `schemaVersion: "1"`; see [docs/NEURAL_MODEL_LICENSE.md](docs/NEURAL_MODEL_LICENSE.md)). Passive read-only `GET` requests send **zero** `X-Client-*` presence headers and write **zero** IP hashes or state to server storage. For Layer 13 scoring, **100% of events stay local by default** inside the loopback `locktier-neurald` sidecar (`127.0.0.1`). The optional **Hybrid Edge Neural Judge (`POST https://guard.opendkg.org/v1/neural/judge`) is strict opt-in (`EdgeJudgeEnabled = false` by default)**; when explicitly enabled by the user, suspicious local sequences (`>= 0.35`) send only a strict 4-field anonymous numeric embedding payload (`encoderVersion`, `embeddingsBase64`, `scales`, `dts` — Worker hard-rejects any unexpected field with `HTTP 400`; `Cache-Control: no-store`; zero text/paths/PII/server storage; `60 checks/hr` Free · `1,000 checks/hr` Pro · `5,000 checks/hr` Team & Enterprise via offline `islic1.` keys). Likewise, 99.9% of clean Bloom checks resolve locally in RAM (`~0.01 ms`) with zero network calls; only Bloom candidates verify via `/v1/check`. Strict Offline Mode (`LOCKTIER_OFFLINE=1`, `"offlineMode": true`, or Enterprise MDM `ForceStrictOffline`) disables all outbound relay, model-sync, update, and Edge Judge requests completely (verified `0` external sockets).
   - **Offline Compliance Attestation Keys:** When generating EU AI Act / NIS2 / DORA / UAE PDPL Compliance Bundles (`v3`), LockTier creates a local per-workstation ECDSA P-256 signing key (`compliance-attestation.p8`) strictly on-device to sign `SHA256SUMS.txt` offline — zero private keys or compliance bundles are ever uploaded.
   - **Optional DKG node and Blackbox (NOT installed by default):** Neither a heavy local OriginTrail DKG node nor a heavy local Umanitek Blackbox server is installed automatically — even in a **Full** installation. LockTier's primary AI Agent Guard runs 100% natively and Python-free across all **12 harnesses** (incl. T3 Code and Devin Desktop) alongside loopback `locktier-neurald` (and, in Windows `Full` installs, bundled `LockTier.McpGuard` and local SQLite `membridged` on `127.0.0.1:47192`). Heavy third-party Blackbox/DKG nodes are strictly opt-in and are downloaded and started only if you explicitly choose to install them later from *Integrations*. Enabling them does not turn on automatic threat sharing (item 1).
   - **AI Harness Privacy & Telemetry Shield (Zero-MITM):** LockTier blocks curated third-party AI telemetry hosts at DNS (`AI Telemetry` category), offers explicit 1-click reversible opt-out flag hygiene with local timestamped backups, sinkholes same-origin telemetry paths locally (`HTTP 204`) in `locktier gateway`, blocks remote device-check endpoints (`HTTP 403`), and runs passive binary watch & `locktier inspect` canary audits without installing any system MITM Root CA. See [docs/AI_HARNESS_PRIVACY.md](docs/AI_HARNESS_PRIVACY.md).

5. **Opt-in External Integrations (Off by Default)**
   - **VirusTotal (`VT Check`):** Submits only the SHA-256 hash of a file you explicitly select using your own API key; files are never uploaded.
   - **AI Analyst:** Off until you set it up. No AI provider endpoint or model is configured by default. When you run it (or turn on automatic analysis), the provider you chose receives the prompt and an evidence package about current connections. The package includes application names, program paths, process IDs, local and remote addresses and ports, parent processes, signer and product details, **process command lines**, hosted Windows service names, a summary of local connection history, and details of this computer's network: **local IP addresses, subnets, gateway addresses and the DNS suffix**. The *redact paths* setting (on by default) shortens only the program path field to a file name. Command lines are passed through a pattern-based sanitiser, which cannot guarantee that they contain no paths or secrets.

6. **Local Retention and User Deletion**
   - Network flow history in `locktier.db` is kept for 30 days. The installed service stores it in its machine-wide data folder (`%ProgramData%\LockTier` on Windows), which needs administrator rights to change. Per-user files live under `%LOCALAPPDATA%\LockTier` (`$XDG_DATA_HOME/LockTier` on Linux, `~/Library/Application Support/LockTier` on macOS).
   - *Settings -> Local data & privacy -> Clear local logs & cache* deletes only per-user items: the `logs`, `evidence`, `cache` and `snapshots` folders, `agent-evidence.jsonl*` and `history.db*`. It **does not remove** `locktier.db`, the firewall rule audit or the process-spawn audit.
   - These records have **no retention limit**; LockTier does not delete old entries:
     - the firewall rule audit (the `rule_audit` table in `locktier.db`), which records the Windows SID or user ID of the account that made each change;
     - the process start audit, `process-spawn-audit.jsonl` (Windows), stored in the machine-wide data folder when the service runs as a Windows service.
   - To remove all data on Windows, uninstall and choose to remove data (checkbox or `--remove-data`). Without that choice, history and settings are kept.

## 3. Third-Party Services

Optional and default-read-only third-party components and services (including OpenDKG relays `guard.opendkg.org` and `relay.opendkg.org`, GitHub, Cloudflare, Quad9, community feed hosts `botvrij.eu` and `raw.githubusercontent.com/romainmarcoux/malicious-hash`, Umanitek Blackbox, OriginTrail DKG nodes, VirusTotal, and external DNS or model providers you configure) operate under their own privacy policies and terms.

## 4. Regional Disclosures (EU, Switzerland, and United States)

### European Union and EEA (GDPR)

- **Legal bases:** Under Art. 6(1) GDPR, optional Blackbox/DKG threat sharing and opt-in integrations rely on your **consent** (Art. 6(1)(a)), which you may withdraw anytime in LockTier settings. Responding to inquiries sent to `contact@opendkg.org` relies on **legitimate interests** (Art. 6(1)(f)).
- **Rights:** Where OpenDKG holds personal data (for example, correspondence sent to `contact@opendkg.org`), you may request access, rectification, erasure, restriction, portability, or lodge a complaint with your local EU/EEA supervisory authority. Local data on your device stays under your control.

### Switzerland (revFADP / nDSG)

- Under Art. 19 of the Swiss Federal Act on Data Protection (revFADP), note that GitHub, Cloudflare, decentralized DKG peers, and optional third-party providers operate infrastructure outside Switzerland (including the EU and United States).
- You may request access to or deletion of correspondence held by OpenDKG and may contact the Swiss Federal Data Protection and Information Commissioner (FDPIC / EDÖB).

### United States (CCPA/CPRA and Federal Transparency)

- OpenDKG and LockTier do **not** sell personal information, do **not** share personal information for cross-context behavioral advertising, and do **not** track users across third-party apps or websites.
- California and other US residents may contact `contact@opendkg.org` to request access to or deletion of correspondence held by OpenDKG.

### United Arab Emirates (PDPL)

- Because LockTier operates locally on the user's workstation with zero telemetry, zero cloud prompt storage, and full Strict Offline support, neither OpenDKG nor M3VC FZE acts as a data sub-processor for endpoint files, source code, prompts, or DNS traffic under UAE Federal Decree-Law No. 45 of 2021 (PDPL). See [docs/TRUST_PACK.md](docs/TRUST_PACK.md) for commercial procurement disclosures.

## 5. Contact

- **Email:** contact@opendkg.org
- **Web privacy policy:** https://opendkg.org/privacy/
- **Issues:** https://github.com/OpenDKG/LockTier/issues (avoid posting personal data or private paths; see [SECURITY.md](SECURITY.md))
