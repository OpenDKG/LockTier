# Security Policy — OpenDKG/LockTier

This policy defines LockTier's coordinated vulnerability disclosure process, supported-version lifecycle, supply-chain verification artifacts, and **Open-Source Software Stewardship** posture aligned with **Regulation (EU) 2024/2847 (EU Cyber Resilience Act — CRA, Article 24)** and European Commission **Communication C(2026) 5252**.

---

## 1. Open-Source Stewardship & Commercial Boundary (EU CRA Article 24)

- **OpenDKG Community Edition (`GPL-3.0-or-later`):** Public source code, binaries, installers, and official package channels (`OpenDKG/locktier-apt`, `OpenDKG/homebrew-tap`, `OpenDKG/scoop-bucket`) are published **free of charge, paywall-free, and "AS IS"** by the independent **OpenDKG** open-source initiative acting as an **Open-Source Software Steward** under CRA Article 24.
- **Commercial Licensing & Statutory Commercial Reporting (M3VC FZE):** Paid commercial tiers (`Pro`, `Team`, `Enterprise`, including commercial `--profile ai-only` AI Security Suite deployments) and separate B2B engineering or 48-hour hardening audit engagements are contracted and operated separately by **M3VC FZE (United Arab Emirates)**. Commercial customers with active agreements should report urgent security incidents via `corporate@m3vc.org` in addition to `security@opendkg.org` so statutory reporting timelines (including CRA Article 14 24h/72h active-exploitation notification workflows where applicable) can be coordinated promptly.

---

## 2. Supported Versions Lifecycle

| Version Series | Platforms | Status | Security Support Window |
|---|---|---|---|
| **`1.4.x`** *(current)* | Windows x64, Linux amd64, macOS `arm64`/`x64`, Headless CLI | **Active** | Active security fixes & signed releases (best-effort OSS stewardship) |
| **`1.3.x`** | Windows x64, Linux amd64, macOS `arm64`/`x64`, Headless CLI | **Maintenance / Upgrade** | Upgrade to `1.4.x` for current fixes; critical fixes only if backport is announced |
| **`<= 1.2.x` & pre-LockTier** | All | **End of Life (Unsupported)** | Not maintained — upgrade to `1.4.x` |

Interfaces, local SQLite schemas, and IPC contracts may evolve across minor versions. Official release announcements appear on [GitHub Releases](https://github.com/OpenDKG/LockTier/releases).

---

## 3. Reporting a Vulnerability (Coordinated Vulnerability Disclosure)

**Do not open a public GitHub issue, pull request, or public social/chat message for an unpatched security vulnerability.**

Please report vulnerabilities privately using either method:

1. **GitHub Private Security Advisories (Preferred):**
   - Open `OpenDKG/LockTier` → **Security** tab → **Report a vulnerability**.
2. **Direct Security Email:**
   - Email **[security@opendkg.org](mailto:security@opendkg.org)** with the affected LockTier version/commit SHA, OS & architecture, deployment profile (`Full`, `Partial`, `Slim`, `ai-only`, `Enterprise`), minimal reproduction steps, and assessed impact.

Always **redact** real API keys, wallet seeds, SIDs, private file paths, packet payloads, or personal data before sending a report.

### Triage & Response Targets

| Severity | Initial Acknowledgement Target | Remediation Goal |
|---|---|---|
| **Critical / Actively Exploited** | Within 24–48 hours | Immediate triage & 7-day coordinated disclosure target for active `1.4.x` releases |
| **High** | Within 3 business days | Targeted patch in next release |
| **Medium / Low** | Within 7 business days | Scheduled in upcoming release cycle |

*There is no paid bug bounty on Community repositories and Community handling is provided on a best-effort OSS stewardship basis.*

---

## 4. Supply-Chain Artifacts & Independent Verification

Every official `OpenDKG/LockTier` release publishes verifiable supply-chain metadata on [GitHub Releases](https://github.com/OpenDKG/LockTier/releases/latest):

- **Cryptographic Checksums:** `SHA256SUMS.txt` + ECDSA P-256 detached signature `SHA256SUMS.txt.sig` bound to the exact release tag (`# locktier-release: vX.Y.Z`).
- **Signed Package Channels:** RSA-4096 GPG-signed `InRelease` / `Release.gpg` in [`OpenDKG/locktier-apt`](https://github.com/OpenDKG/locktier-apt), SHA-256 pinned manifests in [`OpenDKG/homebrew-tap`](https://github.com/OpenDKG/homebrew-tap) and [`OpenDKG/scoop-bucket`](https://github.com/OpenDKG/scoop-bucket).
- **CycloneDX SBOM & VEX:** Machine-readable CycloneDX SBOMs (`locktier-sbom.cdx.json`, covering `.NET` and Rust `locktier-neurald` dependencies) and VEX advisories (`locktier-vex.cdx.json`).
- **GitHub SLSA Build Provenance:** Verify any downloaded release asset locally with:
  ```bash
  gh attestation verify <downloaded-file> --owner OpenDKG
  ```

---

## 5. In Scope vs. Out of Scope

See **[docs/CAPABILITY_MATRIX.md](docs/CAPABILITY_MATRIX.md)** for the full three-tier boundary matrix (*Deterministically Blocks* vs. *Warns / Audits* vs. *Requires OS / Container / Kernel Sandbox*).

**In Scope:**
- Named Pipe / Unix Socket IPC authentication, DACL/UID/PID checks, request validation, and rate limits.
- Privileged service (`LockTier.Service` / `locktierd`) privilege boundaries, symlink/reparse path safety, and crash recovery.
- Owned OS firewall rule handling (`WFP`, `nftables`/eBPF, `pf`), read-back verification, and rollback.
- AI Security Gateway (`locktier gateway`), 2-Way DLP, Agent Secret Vault rehydration boundary, Multi-Rail Payment Guard (`x402`/`ERC-8183`/`Stripe MPP`), and `locktier mcp-wrap` pinning.
- Native AI agent hooks (12 harnesses), Layer 13 `locktier-neurald` sidecar memory/IPC/verification boundaries, and Privacy Shield DNS / `AiTelemetry` filtering.
- Supply-chain packaging, pinned workflow actions, SBOM/VEX generation, and release signature verification.
- Any bug causing the UI to misreport OS-enforced protection state.

**Out of Scope:**
- Attacks requiring an already-elevated local Administrator / `root` attacker (documented user-space boundary).
- Vulnerabilities inside Windows, Linux, macOS, Microsoft Defender, third-party firewalls, or upstream third-party products themselves *(LockTier's own adapters, installers, credential boundaries, and wrappers remain in scope)*.
- Unimplemented roadmap concepts, social engineering against maintainers, or physical device access.

---

## 6. Security Expectations for Contributors

- Never commit real secrets, tokens, private keys, or personal data to code, tests, logs, or fixtures.
- Preserve local-first, zero-analytics-telemetry, and Strict Offline (`LOCKTIER_OFFLINE=1`) invariants.
- Follow `AGENTS.md` and run `.\scripts\ci\pre-push.ps1` before pushing; security-sensitive changes require independent review and paired benign (FP) + adversarial (TP) regression tests.
- New dependencies require license and security review; see [`docs/LICENSING.md`](docs/LICENSING.md) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
