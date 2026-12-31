# LockTier `v1.5.5` — 1-Page Summary (5 Blocks · 5 Limits · 1 Command)

Want the honest picture in 30 seconds without reading 50 pages? Here is what LockTier deterministically blocks, what it cannot do, and how to verify it yourself locally.

---

## 5 Things LockTier Deterministically Blocks

1. **Secret & PII Leaks in AI Prompts / Responses:** Local 2-Way DLP (`locktier gateway --redact --pii-dlp`) redacts API keys, private keys, Luhn cards, IBANs, and custom org codenames before prompts leave your PC, while the **Agent Secret Vault** (`lt_vault_*`) swaps real keys strictly on outbound HTTPS egress (with optional ephemeral TTL & HTTP method allowlists).
2. **MCP Tool Rug Pulls & Shadow Servers:** Fail-closed `locktier mcp-wrap` (stdio) and `locktier gateway --mcp-http` (Streamable HTTP) pin `tools/list` schemas by SHA-256, block silent mid-session tool drift, enforce `Origin` DNS-rebinding `403`, and chain ECDSA P-256 action receipts.
3. **Runaway AI Agent Payments & Wallet Drains:** Non-custodial Payment Guard blocks unlimited ERC-20 `approve(MAX_UINT256)`, `setApprovalForAll(true)`, blind `eth_sign`, and HTTP `402` (`x402` / `ERC-8183` / `Stripe MPP`) spend-loop drains offline — without ever holding private keys.
4. **AI Harness Telemetry & Tracker Domains:** Loopback Privacy Shield DoH DNS (`127.0.0.1:53`) + Gateway `HTTP 204` telemetry sinkhole block curated AI coding tracker domains (`statsig.anthropic.com`, `metrics.cursor.sh`, Copilot/Codeium telemetry) while leaving real AI inference endpoints untouched and auto-deferring to 11 VPNs.
5. **ClickFix Clipboard Scams, Crypto Clippers & Known IOCs:** Layer 10 streaming clipboard guard (up to 1 MiB, 15 ms budget) intercepts ClickFix/FileFix/ConsentFix paste lures and wallet address swaps; the ECDSA-signed `328,900+` Bloom filter checks indicators in RAM in `< 1 ms` even in Strict Offline Mode.

---

## 5 Things LockTier Cannot Do (Honest Boundaries)

1. **Not a Kernel EDR / Antivirus Replacement:** LockTier ships **zero kernel drivers or minifilters** by design (so it never conflicts with CrowdStrike, SentinelOne, or Windows Defender). It complements — and never replaces — OS updates, primary AV/EDR, and backups.
2. **Unhooked / Unsandboxed Code Bypasses Cooperative Hooks:** Native IDE hooks are cooperative user-mode guards (fail-open by default to avoid freezing your IDE; opt-in Strict Fail-Closed is available). Hard process isolation requires running agents inside `locktier run` (OS-native `bwrap` / Seatbelt / Windows `AppContainer`).
3. **Layer 13 Neural AI Has Non-Zero False Negatives:** The local CPU ONNX behavioral detector (`locktier-neurald`) is a complementary anomaly signal, not a 100% guarantee against novel, zero-day, or heavily obfuscated attacks.
4. **No Independent Third-Party Audit Yet:** All 21 hardening phases, 5 Lean 4 proofs (`R56–R60`), and live Win11 VM captures are internal/project-led assurance. An independent third-party audit (starting with Vault + Gateway + MCP) is on the roadmap.
5. **Unsigned Windows / Ad-Hoc macOS Community Binaries (Today):** Release artifacts are verified via ECDSA P-256 `SHA256SUMS.txt.sig`, GPG APT metadata, and GitHub SLSA Provenance; commercial Windows Authenticode & Apple Developer ID notarization are wired in CI and rolling out with certificates.

---

## 1 Command to Verify It Yourself Locally

Install the CLI (or Desktop app) and run the built-in zero-harm purple-team self-verifier — 100% local, zero cloud calls:

```bash
locktier verify --local
```

Add `--sign` to emit an ECDSA P-256 signed scorecard (`--json` or `--format md`). For full technical boundaries and live host/VM verification logs, see [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md), [AUDIT.md](AUDIT.md), and [qa/OPS-001-v1.5.5.md](qa/OPS-001-v1.5.5.md).
