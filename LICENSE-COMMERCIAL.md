# Commercial Enterprise License & EULA Summary

Copyright (c) 2026 a-51-50. Commercial licensing and distribution by **M3VC FZE** (United Arab Emirates). All rights reserved.

Full online terms: <https://opendkg.org/locktier/terms.html>  
Privacy policy: <https://opendkg.org/locktier/privacy.html>  
Commercial & legal contact: `corporate@m3vc.org`

## 1. Scope (Dual-Licensing & EU CRA Stewardship Boundary)

This repository and distribution maintain a strict separation between free open-source stewardship and commercial software licensing:

1. **Community Components (OpenDKG Open-Source Software Steward — EU CRA Article 24):** Open-source components marked with `SPDX-License-Identifier: GPL-3.0-or-later` are published free of charge and paywall-free under the GNU General Public License v3.0 (`LICENSE`), including Sections 15 and 16 (Disclaimer of Warranty and Limitation of Liability). Security handling follows [`SECURITY.md`](SECURITY.md).
2. **Commercial Enterprise Modules (M3VC FZE — Strictly Separate Commercial Entity):** Proprietary modules marked `SPDX-License-Identifier: LicenseRef-Commercial` (distributed via the private Enterprise build overlay rather than the public Community stubs), including:
   - Offline ECDSA P-256 commercial license verification & revocation (`LockTierLicenseVerifier`)
   - Commercial 2-Way PII/compliance DLP, custom organization regex policies, and OCSF/CEF SIEM export (`EnterpriseDlpEngine`)
   - Commercial **`--profile ai-only` AI Security Suite** managed profiles (isolating AI Gateway, DLP, MCP/Agent Guard, Vault, and Dual-Specialist Neural AI from OS Firewall/IDS scope)
   - Self-hosted Enterprise Fleet Dashboard, SSO/Azure/Sentinel connectors, and any additional modules marked `LicenseRef-Commercial`.
   - Pre-trained LockTier Neural ONNX model weights & calibration bundles are governed by [`docs/NEURAL_MODEL_LICENSE.md`](docs/NEURAL_MODEL_LICENSE.md) (free for Community & personal use; commercial redistribution requires M3VC FZE authorization).
   - Separate B2B consulting and 48-hour hardening audits are professional services contracted by M3VC FZE and do not alter the free `GPL-3.0-or-later` status of Community builds.
3. **Dual-Licensing & Official Combined Releases (Sole Copyright Holder):** All original code in `OpenDKG/LockTier` is solely copyrighted by `a-51-50` (contributions require an equivalent rights grant). Building directly from the public `OpenDKG/LockTier` repository produces a pure `GPL-3.0-or-later` Community build with zero proprietary modules. Official pre-built GitHub Release binaries that include the compiled `LicenseRef-Commercial` overlay are dual-licensed by the copyright holder: users without a commercial key receive Community functionality free of charge, while commercial activation of Enterprise/Pro/Team modules is governed exclusively by this commercial license from **M3VC FZE** without imposing `GPL-3.0` obligations on the separate proprietary overlay.

## 2. License Grant

Use, deployment, or activation of the Commercial Enterprise Modules in production or organizational environments requires a valid, cryptographically signed commercial license key issued by **M3VC FZE** (or an authorized contracting entity under a written Master Subscription Agreement / Order Form).

Without a valid commercial license key, the software operates strictly in Community mode and Commercial Enterprise Modules remain inactive.

## 3. Restrictions

Unless expressly authorized in writing by M3VC FZE or the copyright holder, you may not:
- Bypass, tamper with, patch out, or reverse-engineer license signature verification or feature gates;
- Share, sublicense, resell, or redistribute issued commercial license keys outside the licensed organization or seat count;
- Re-license Commercial Enterprise Modules under an open-source license.

## 4. Defense-in-Depth & No Security Guarantee

LockTier is a **defense-in-depth guardrail** designed to help detect, alert on, and reduce endpoint, DNS, clipboard, and AI-agent attack surfaces. **No security software can guarantee 100% protection or prevent every cyberattack, zero-day exploit, malware infection, prompt injection, social-engineering lure, or data breach.**

- LockTier complements — and does **not** replace — operating system security updates, primary antivirus/EDR solutions (such as Windows Defender, macOS XProtect/Gatekeeper, or enterprise EDR), network firewalls, access controls, and offline backups.
- Detection engines (deterministic rules, DNS blocklists, runtime shields, and local ONNX neural models) may produce false negatives or false positives.
- **Payment Guard / Web3 / AI Agent Non-Custody Notice:** LockTier's Agent Payment Guard (ERC-20, Permit2, x402, ERC-8183, Stripe MPP), Crypto-Clipper Guard, and Wallet Extension Guard are strictly local software guardrails. M3VC FZE does not hold custody of private keys, wallets, or funds, does not provide financial or legal advice, and does not insure or guarantee any transaction. You remain solely responsible for reviewing and authorizing all transactions and AI-agent actions.

## 5. Warranty Disclaimer ("AS IS")

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, LOCKTIER SOFTWARE, THREAT FEEDS, NEURAL MODELS, AND COMMERCIAL MODULES ARE PROVIDED **"AS IS"** AND **"AS AVAILABLE"**, WITHOUT WARRANTIES OF ANY KIND, EXPRESS, IMPLIED, OR STATUTORY, INCLUDING IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, UNINTERRUPTED OPERATION, OR COMPLETE SECURITY.

## 6. Limitation of Liability

Unless superseded by a separate signed Master Subscription Agreement ("MSA"):

1. **No Consequential Damages:** TO THE MAXIMUM EXTENT PERMITTED BY LAW, IN NO EVENT SHALL M3VC FZE, THE AUTHORS, CONTRIBUTORS, OR LICENSORS BE LIABLE FOR ANY INDIRECT, INCIDENTAL, SPECIAL, CONSEQUENTIAL, EXEMPLARY, OR PUNITIVE DAMAGES, INCLUDING LOSS OF PROFITS, DATA LOSS, LOSS OF CRYPTOCURRENCY OR DIGITAL ASSETS, UNAUTHORIZED TRANSACTIONS, RANSOMWARE OR MALWARE INFECTION, OR BUSINESS INTERRUPTION.
2. **Aggregate Cap:** TOTAL CUMULATIVE LIABILITY OF M3VC FZE ARISING OUT OF OR RELATING TO LOCKTIER SHALL NOT EXCEED:
   - For paid Commercial subscribers: **the total fees actually paid by you to M3VC FZE for LockTier during the twelve (12) months immediately preceding the event giving rise to the claim**; or
   - For Community, trial, or evaluation users: **zero US dollars ($0 USD)** (or the minimum amount required by non-waivable applicable law).

## 7. Customer Responsibilities & Governing Law

You are responsible for maintaining supported, patched operating systems, securing endpoints and backups, configuring enforcement modes (Block / Audit / Off / Fail-Closed), and deciding whether to enable optional opt-in features (all OFF by default).

These commercial terms are governed by the laws of the **United Arab Emirates** (contracting entity: **M3VC FZE**, `corporate@m3vc.org`), unless a separate signed Enterprise MSA specifies otherwise.
