# Security policy

## Supported versions

| Version | Status |
|---|---|
| `1.4.x` (current release series — Windows, Linux, macOS) | Active security fixes & triage |
| `1.3.x` (previous release series) | Security backports for Critical issues |
| Earlier development milestones (`< 1.3.0`) | Not maintained; upgrade for current fixes |

Interfaces, storage schema and IPC protocol may change between releases.

## Supply-Chain & EU CRA Transparency

Every official LockTier release publishes:
- **ECDSA P-256 signed `SHA256SUMS.txt` + `SHA256SUMS.txt.sig`** (with tag-bound release manifest verification across all installers)
- **CycloneDX SBOM** (`locktier-sbom.cdx.json`)
- **GitHub SLSA Build Provenance** attestations

## Reporting a vulnerability & Intake SLA

Use **GitHub Security Advisories** on this repository:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability** (private advisory).
3. Include affected version/commit, OS version, reproduction steps and impact.

Do not open a public issue for a vulnerability before a fix is available. Do not include real
credentials, SID lists, private paths, packet payloads or other personal data in the report; redact
them.

**Target intake & triage SLA:**
- **Initial acknowledgment:** within **48 hours** for Critical / High advisories (best-effort within 5 business days for Medium/Low).
- **Critical triage & coordinated disclosure target:** **7 days** for validated Critical vulnerabilities affecting active `1.4.x` releases.
- There is no paid bug bounty program; coordinated disclosure credit is provided upon request.

## In scope

See **[docs/CAPABILITY_MATRIX.md](docs/CAPABILITY_MATRIX.md)** for the full three-tier boundary matrix (what LockTier deterministically blocks, what it warns/audits on, and what inherently requires an OS/container/kernel sandbox).

- Named Pipe IPC: DACL, SID checks, request validation, limits, rate limiting.
- Service behaviour: privilege boundaries, lifecycle, crash/restart handling.
- Firewall rule handling (from FND-006): scope, read-back, rollback, ownership checks.
- Local data handling: SQLite contents, retention, export, redaction.
- Supply chain: pinned dependencies, lock files, build/publish scripts.
- Anything that could make the UI claim protection that the OS is not enforcing.

## Out of scope

- Attacks that require a local administrator (documented boundary).
- Vulnerabilities in Windows, Microsoft Defender or third-party firewalls.
- Vulnerabilities in upstream third-party products themselves are reported to their own maintainers.
  **LockTier's adapters, installers, credential handling and integration boundaries remain in scope** when those optional components are enabled.
- Proposed/unimplemented features, including direct paid VM publishing or a future wallet extension.
- Social engineering and physical access.

## Security expectations for contributions

- Never add secrets, tokens or personal data to the repository, logs, tests or fixtures.
- Do not add external network calls to the Standard path.
- Firewall writes are only developed and tested in an isolated Windows VM with explicit approval.
- New dependencies require a license and security review; see `docs/LICENSING.md` and
  `THIRD_PARTY_NOTICES.md`.
- Security-sensitive changes need an independent review before merge.
