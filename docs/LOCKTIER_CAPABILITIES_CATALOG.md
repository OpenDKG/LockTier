# LockTier — Complete Capabilities & Feature Catalog (`v1.3.3`)

> Reference catalog of verified Community (`GPL-3.0-or-later` code), Non-GPL Neural Model Weights (`NEURAL_MODEL_LICENSE.md`), and Commercial/Enterprise (`islic1.`) capabilities in **LockTier `v1.3.3`**, aligned with [opendkg.org/locktier](https://opendkg.org/locktier/), [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md), and [AUDIT.md](AUDIT.md).

---

## 1. Core Local-First Endpoint & Network Defense (Community — `GPL-3.0-or-later` Code)

1. **OS-Enforced Application Firewall (`Windows`, `macOS`, `Linux`)**
   - Per-application outbound egress control with OS read-back verification (`Windows Firewall` / WFP, macOS `LockTierFilter / NetworkExtension`, Linux `nftables` / eBPF).
   - **OS Boundary Canary Self-Test:** live synthetic blocked-packet probe (`203.0.113.1:443`) proving OS firewall rules are genuinely enforced at the OS boundary.
   - **1-Click Master Defense Toggle, Dynamic Tray & Appearance Customization:** single switch in the top title bar (`DEFENSE ACTIVE` / `DEFENSE OFF`, theme-matched across light & dark palettes) updates the window header, taskbar icon, and crisp system tray icon (with right-click quick actions). Ships **10 built-in themes** (`Sovereign Platinum`, `Sovereign Light`, `Glass Dark`, `Glass Light`, etc.), **32 theme-aware vector icons**, **7 bundled zero-network OFL font presets** persisted across updates, and **Nano / Mini (default) / Simple / Advanced** modes.
   - **100% Offline Endpoint Geo Attribution:** bundled IP-to-country lookup renders destination country codes and flags directly inside **Connections** and **Traffic** with zero DNS/GeoIP network calls.
2. **VPN-Safe Encrypted Privacy DNS (`DoH`)**
   - Up to 1,000,000 unique local tracker, ad, and malware domain rules across 8 catalogued lists with lazy memory loading (0 MB RAM used for the compiled ruleset while Privacy Shield is off).
   - Automatic VPN adapter deferral across 11 corporate and personal VPN clients (Cloudflare WARP, NordLayer, Cisco AnyConnect, GlobalProtect, FortiClient, Zscaler, WireGuard, Tailscale, OpenVPN, Proton VPN, Mullvad) so LockTier never hijacks active VPN DNS resolvers.
3. **Zero-Analytics Local-First Architecture & Verified Strict Offline Mode**
   - Zero persistent node IDs, zero analytics telemetry, strictly opt-in threat sharing & Edge Judge (both OFF by default), and `LOCKTIER_OFFLINE=1` / MDM `ForceStrictOffline` silencing every outbound client.
   - **Zero-Query Local Bloom Threat Intel:** ECDSA P-256 signed `~394 KB` local Bloom filter (`328,900+` IOCs) + 17 signed Runtime Shields (`~0.01 ms` local RAM checks, `0` network queries for clean files/domains).

---

## 2. AI Agent Runtime, Device Shield & Layer 13 Neural AI

4. **Native Python-Free AI Coding Agent Guard (12 Harnesses & CLI Tools)**
   - Protects Claude Code, Cursor, Windsurf / Devin Desktop, Codex, Cline, Copilot, OpenCode, Gemini CLI, Antigravity, ZCode, DeepSeek DSH, and T3 Code with `Block`, `Audit`, and `Off` modes.
   - Canonicalizes `%ENV%`, loopback UNC shares (`\\127.0.0.1\C$\`), and junctions/symlinks before matching protected scopes (`.ssh`, `.aws`, `.kube`, browser stores, wallets).
   - **Failure-mode transparency:** IDE hooks default to **fail-open** on unexpected guard errors so a hook crash never freezes the IDE (enable **Strict Fail-Closed** via UI / `guard-failure-policy.txt` or `LOCKTIER_GUARD_FAIL_CLOSED=1`).
   - **Per-Run Denial Circuit Breaker:** escalates to OS Agent Lockdown after repeated blocked probing attempts (default 5 denials / 60 s).
5. **Fail-Closed MCP Pinning, Rug-Pull Guard & `locktier mcp-wrap`**
   - **Fail-closed** stdio MCP wrapper (`locktier mcp-wrap`) with SHA-256 Schema Pinning on `tools/list`, deterministic `PreToolUse` blocking, and ECDSA P-256 hash-chained Signed Action Receipts; rejects blank baselines and fails closed on corrupted pin stores or silent tool-schema drift.
6. **AI Security Gateway, 2-Way DLP & Multi-Rail Payment Guard (`locktier gateway`)**
   - Inspects **both outbound prompts and inbound LLM responses** (including `gzip`/`deflate`/`br` compression, Base64/Hex/URL/HTML/Unicode decoding, SSE streaming inspection, `CL+TE` smuggling rejection, WebSocket `501`, and loopback drive-by `Host`/`Origin` defense), paired with Layer 11 **Agent Secret Vault** (`lt_vault_*`) and Non-Custodial **Multi-Rail Payment Guard** (`x402`, `ERC-8183` escrow, `Stripe MPP`).
   - **Zero-Bloat Local Semantic Prompt-Injection Guard (`LocalSemanticPromptGuard`):** offline multi-signal intent scorer catching paraphrased prompt attacks without sending prompts to any third-party cloud.
7. **Shadow AI & MCP Organization Scanner (`locktier scan-org` · `LT-AI-001`–`LT-AI-011`) & Device Shield (Layers 10–12)**
   - Local CLI scanner (`scan-org`, `scan-mcp`, `scan-extensions`, `scan-secrets`, `total-scan`) auditing agent configs, shadow MCP servers, ToxicSkills/MemoryTrap, Git RCE, devcontainers, CI workflows, `.vscode/tasks.json` polyglots, Base32 workflow secret dumps, Rules File Backdoors, 12 browsers, and 4 IDEs with exit code `2` on findings; plus Layer 10 Hybrid ClickFix / ConsentFix / FileFix 2.0 / Crypto-Clipper Shield, Layer 11 Agent Secret Vault, and Layer 12 OS Security Posture & 1-click hardening.
8. **Layer 13: LockTier Dual-Specialist Neural Behavioral AI (`locktier-neurald`) — Code `GPL-3.0-or-later`, Weights Non-GPL**
   - 100% local loopback-only Rust ONNX sidecar (`127.0.0.1`, `~2–3 ms`, `~65–75 MB` RAM, fail-closed in-memory ECDSA P-256 + SHA-256 manifest verification) scoring 6 live surfaces (`mcp_agent_tool`, `clipboard_event`, `gateway_dlp`, `process_spawn`, `network_flow`, `dns_query`), with user-confirmed Active Containment / Safe Quarantine (`.quar`), 1-click Allow Script SHA-256, and opt-in (OFF by default) stateless Edge Neural Judge.
   - **Licensing boundary:** The `locktier-neurald` runtime and client code are `GPL-3.0-or-later`, while pre-trained signed ONNX model weights are **not** GPL and are free only for personal, educational, and non-commercial use ([`NEURAL_MODEL_LICENSE.md`](NEURAL_MODEL_LICENSE.md)). Commercial deployments require `Pro`, `Team`, or `Enterprise`.

---

## 3. Commercial & Enterprise Governance, MDM & Compliance (`islic1.` Commercial License)

9. **Offline ECDSA P-256 Cryptographic Licensing (`islic1.`)**
   - Zero license phone-home; verifies signature, `nbf`, `exp`, `tier` (`Pro`, `Team`, `Enterprise`), `seats`, and offline CRL strictly locally. Works in air-gapped networks and grants commercial-use rights for Layer 13 ONNX model weights.
10. **Inbound & Outbound PII / GDPR / HIPAA DLP + Fail-Closed Custom Org Rules**
    - Luhn-verified payment cards, ISO 7064 mod-97 verified IBANs (compact & spaced), US SSNs, personal emails, `\uXXXX` / NFKC / zero-width normalization, and custom organization JSON regex packs compiled strictly with `RegexOptions.NonBacktracking` (un-convertible patterns rejected fail-closed so ReDoS is impossible).
11. **Tamper-Resistant MDM Policy Locking (`managed-policy.json`) & Admin Provisioning UI**
    - Locks Firewall Shield, Privacy Shield, Strict Offline, Neural Guard (`ForceNeuralGuardOn`), Circuit Breaker, 2-Way PII DLP, Gateway Auth, and Zero-Popup Managed Mode (`SuppressUserPrompts`) so standard users cannot disable protections; managed directly via **Enterprise → License & Admin** and [ENTERPRISE_DEPLOYMENT.md](ENTERPRISE_DEPLOYMENT.md).
12. **Unattended Silent Enterprise Deployment (`Intune / SCCM / Jamf / Ansible`)**
    - `LockTier-Setup.exe --silent /S /qn --accept-risk --enterprise --license-file <path> --policy-file <path>` with fail-closed offline ECDSA verification and atomic provisioning.
13. **Self-Hosted Enterprise Fleet Console (`Dockerfile.fleet` in Enterprise overlay) + Offline ECDSA Compliance Bundles (`v3`)**
    - Lightweight Docker + SQLite (`WAL`) dashboard hosted strictly inside the customer's own VPC (0 third-party cloud telemetry), with split Admin/Ingest tokens and **3 selectable UI themes**.
    - **1-Click Compliance Evidence Export (`locktier.compliance.bundle.v3`):** generates an offline ECDSA P-256 attested **EU AI Act / NIS2 / DORA / SOC 2 / ISO 27001 / HIPAA / GDPR** compliance bundle.
    - Secret-free, query-stripped HTTPS **CEF & OCSF v1.1** SIEM webhook emitters for Microsoft Sentinel, Splunk HEC, IBM QRadar, and Datadog.

---

## 4. Verification Record (`v1.3.3`)

- **116 Consecutive Internal Red-Team, Adversarial Fuzzing, Soak & Zero-FP Hardening Rounds (`R1–R116`)** + **5 Lean 4 (`code-proof`) Formal Proofs** documented in [AUDIT.md](AUDIT.md), [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md), and [TRUST_PACK.md](TRUST_PACK.md).
- **4,700+ automated regression tests** passing across Community, Enterprise, and Rust `locktier-neurald`; published `SHA256SUMS.txt`, CycloneDX SBOM (`locktier-sbom.cdx.json`), and GitHub SLSA provenance.
- **Zero-MITM AI Harness Privacy & Telemetry Shield:** Curated `AI Telemetry` DNS shield, reversible 1-click harness opt-out hygiene, Gateway `HTTP 204` telemetry sinkhole & `HTTP 403` device-check block, Passive Binary Watch, and `locktier inspect` canary CLI ([AI_HARNESS_PRIVACY.md](AI_HARNESS_PRIVACY.md)).
