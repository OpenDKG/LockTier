# Installing LockTier — Profiles, Enterprise Setup & Cross-Platform Installers

> **Security notice:** LockTier is a local-first endpoint and AI-agent security suite. Firewall changes can interrupt connectivity, DNS changes can affect name resolution, and agent hooks can block tools or files. Keep a recovery path for firewall/DNS changes. Graphical setup keeps **Install LockTier** / **Update LockTier** disabled until you explicitly confirm the compact risk acknowledgement bar.

The recommended Windows release asset is **`LockTier-Setup.exe`**: a single self-contained, theme-aware, auto-sizing installer with the Desktop app, Service, and **LockTier Neural AI (`locktier-neurald` + `onnxruntime`)** payload embedded and SHA-256 verified against its embedded manifest.

## Install Profiles (`Personal & Dev` | `Enterprise`)

`LockTier-Setup.exe` (Windows) and `scripts/install-from-github.sh` (Linux & macOS) share the exact same **5-profile model** so personal users, developers, and IT/MDM administrators get predictable, zero-bloat defaults — **neither OriginTrail DKG nor Umanitek Blackbox is ever installed automatically** in any profile:

| Profile | Best for | What is enabled out of the box | UI default |
|---|---|---|---|
| **`Full`** *(recommended)* | Developers, power users & AI coding workstations | All **13 protection layers** enabled immediately: OS Firewall Shield, Privacy Shield DNS/DoH + `AiTelemetry`, LockTier Guard Bloom + 17 Runtime Shields, Device Shield (Layers 10–12), **Dual-Specialist LockTier Neural AI (Layer 13)**, and 100% Python-free managed AI-agent hooks across all **12 harnesses** (incl. **T3 Code** & **Devin Desktop**; **hooks default to fail-open on guard error for IDE availability**; opt-in Strict Fail-Closed via UI or `LOCKTIER_GUARD_FAIL_CLOSED=1`; stdio `locktier mcp-wrap` is fail-closed). *(Windows `Full` installs also bundle `locktier.exe`, `LockTier.McpGuard.exe`, and local `membridged.exe`; Linux/macOS packages ship desktop + service + `locktier-neurald`.)* | Mini / Simple / Advanced |
| **`Partial`** | Users who want full OS/network/device protection without touching IDE/agent hook files | Core Firewall Shield, Privacy Shield DNS/DoH, LockTier Guard, Device Shield, and **LockTier Neural AI**, without modifying local AI coding-agent configs (Claude Code, Cursor, Codex, OpenCode, Windsurf/Devin Desktop, DeepSeek, T3 Code). | Mini / Simple |
| **`Slim`** | Everyday PC users who want lightweight, zero-clutter personal protection | Firewall Shield, Privacy DNS, LockTier Guard Block, Device Shield, and zero-config **LockTier Neural AI** — hides AI Agent/MCP/Enterprise views. Includes a **1-click free `Update to Full Version…`** button in *Settings → Install Profile* that preserves 100% of history and rules. | Mini / Simple |
| **`ai-only`** *(Zero-EDR AI Security Suite)* | Developers, CI/CD & EU Enterprise fleets running alongside existing EDR/firewalls | AI Security Gateway (`HTTP 204`/`403` telemetry sinkhole), 2-Way Secret & PII DLP, Native Agent Guard (12 harnesses), `locktier mcp-wrap`, Agent Secret Vault, Dual-Specialist Neural AI, `scan-org`, and `inspect` — with **Layer 01 OS Firewall & Layer 02 system DNS edits disabled** (zero EDR conflict & clean separation from OS firewall scope). | CLI / Policy-locked |
| **`Custom`** | Operators choosing exact components | Pick individual components (Firewall Shield, Privacy Shield, LockTier Guard, Neural AI, AI Agent Hooks, Autostart) before installing. | User choice |
| **`Enterprise` tab** | IT / Security teams & managed fleets | Dedicated top switcher (`Personal & Dev` \| `Enterprise`) with live **offline ECDSA P-256** verification for `.lic`/`.key` files, `managed-policy.json` picker, and 1-click **Hardened** / **Air-Gap** presets written atomically to `%ProgramData%\LockTier\` (Windows) or `/etc/locktier/` (Linux/macOS). | Policy-locked |

Every profile in `LockTier-Setup.exe` includes an in-window **`What's included ⓘ`** breakdown and a native folder picker (**`Change…`**) so personal users and enterprises can choose any safe local installation folder (UNC network paths and symlink targets are rejected; choosing a shared root automatically appends `\LockTier`).

> **Layer 13 licensing note for businesses:** While LockTier's client, service, CLI, and `locktier-neurald` runtime are open-source (`GPL-3.0-or-later`), the signed Layer 13 ONNX model weights are **not** GPL and are free only for personal, educational, and non-commercial use ([`NEURAL_MODEL_LICENSE.md`](NEURAL_MODEL_LICENSE.md)). Commercial deployments require a `Pro`, `Team`, or `Enterprise` license for Layer 13 model weights.

Where a Microsoft Store edition is available, it contains the core features but excludes optional DKG/Blackbox installers and AI-agent hooks. Codex still requires its own one-time `/hooks` trust review. VirusTotal is optional and configured later under *Integrations*.

## Requirements

- **Windows:** Windows 11 x64 (Windows 10 x64 supported).
- **Linux:** Ubuntu 24.04 amd64 (`.deb` package or `install-from-github.sh` + standalone CLI).
- **macOS:** Apple Silicon (`arm64`) and Intel (`x64`) app archives + standalone CLI.
- No .NET, Python, or Node.js runtime required: published Desktop, CLI, and `locktier-neurald` builds are self-contained.
- No administrator rights for **core portable copying/launching**; OS Firewall Shield, Privacy Shield DNS, and Enterprise machine-wide MDM provisioning request explicit elevation.
- A local archive can be installed without internet. Online bootstrap, blocklist updates, Neural model sync, and optional third-party integrations require connectivity.

## Install (Windows, Linux & macOS)

### Official Developer Package Managers (APT, Homebrew & Scoop)

All three official OpenDKG package channels are updated automatically on GitHub Releases and verify cryptographic integrity (RSA-4096 GPG on APT; pinned SHA-256 on Homebrew & Scoop):

- **Debian / Ubuntu (`amd64` · [`OpenDKG/locktier-apt`](https://github.com/OpenDKG/locktier-apt)):**
  ```bash
  curl -fsSL https://opendkg.github.io/locktier-apt/locktier-apt.gpg | sudo gpg --dearmor -o /usr/share/keyrings/locktier-apt.gpg
  echo "deb [arch=amd64 signed-by=/usr/share/keyrings/locktier-apt.gpg] https://opendkg.github.io/locktier-apt stable main" | sudo tee /etc/apt/sources.list.d/locktier.list
  sudo apt-get update && sudo apt-get install -y locktier-firewall
  ```
- **macOS (`arm64` & `x64`) & Linux (`x86_64`) · [`OpenDKG/homebrew-tap`](https://github.com/OpenDKG/homebrew-tap):**
  ```bash
  brew install opendkg/tap/locktier-cli       # Headless Zero-EDR CLI (supports --profile ai-only)
  brew install --cask opendkg/tap/locktier    # macOS Desktop App (ad-hoc signed .zip)
  ```
- **Windows 10/11 (`x64` · [`OpenDKG/scoop-bucket`](https://github.com/OpenDKG/scoop-bucket)):**
  ```powershell
  scoop bucket add opendkg https://github.com/OpenDKG/scoop-bucket
  scoop install opendkg/locktier-cli          # Headless Zero-EDR CLI (no admin)
  scoop install opendkg/locktier-portable     # Per-user Portable Desktop (no admin/service)
  ```

### Graphical Installer (Recommended on Windows for Full WFP Service)
Download `LockTier-Setup.exe` from [GitHub Releases](https://github.com/OpenDKG/LockTier/releases/latest), verify its SHA-256 against ECDSA P-256 signed `SHA256SUMS.txt` + `SHA256SUMS.txt.sig` (and `gh attestation verify`), choose your profile (`Full`, `Partial`, `Slim`, `Custom`, `ai-only`, or switch to the `Enterprise` tab), optionally pick a custom install folder via **`Change…`**, and click **Install LockTier** (or **Update LockTier**).

### Scripted Bootstrap Installers (ECDSA P-256 + SHA-256 Tag-Bound Verified)
Review remote scripts before running; all verify `SHA256SUMS.txt` + `SHA256SUMS.txt.sig` bound to `# locktier-release: vX.Y.Z`:

**Windows x64 — Portable ZIP Bootstrap (PowerShell, per-user, no admin/service; use `LockTier-Setup.exe` above for the full 5-profile installer + WFP service):**
```powershell
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.ps1'))) -PublicRelease
```

**Linux (Ubuntu 24.04 amd64) & macOS (Apple Silicon `arm64` / Intel `x64` · Bash):**
```bash
# Default Full Desktop install (supports --profile full|partial|slim|custom|enterprise, --license-file, --policy-file)
installer="$(curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.sh)" && bash -s -- <<< "$installer"

# Example: Lightweight Slim profile
installer="$(curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.sh)" && bash -s -- --profile slim <<< "$installer"
```

**Headless CLI Only (Zero EDR Conflict):**
```powershell
# Windows (add -Profile ai-only for AI DevSecOps)
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-cli.ps1')))
```
```bash
# Linux (x86_64) & macOS (arm64 / x86_64) — add --profile ai-only for AI DevSecOps
installer="$(curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-cli.sh)" && bash -s -- <<< "$installer"
```

The bootstrap installs from the public `OpenDKG/LockTier` releases by default; `-PublicRelease` is still accepted on Windows for backwards compatibility.

To install from a downloaded release ZIP on Windows without the online bootstrap, extract the archive and run `install-portable.ps1` from the extracted folder.

Defaults (Windows):

| Item | Location |
|---|---|
| Executable | `%LOCALAPPDATA%\Programs\LockTier\LockTier.Desktop.exe` (or chosen custom folder) |
| Service | `%LOCALAPPDATA%\Programs\LockTier\LockTier.Service.exe` (or `C:\Program Files\LockTier\Service\` when Shield service is installed) |
| Neural AI sidecar | `%LOCALAPPDATA%\Programs\LockTier\locktier-neurald.exe` + `onnxruntime.dll` |
| Manifest (version, SHA-256, time) | `<InstallDir>\install.json` |
| Start Menu shortcut | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\LockTier.lnk` |
| Local data (history, rules, quarantine, models) | `%LOCALAPPDATA%\LockTier` and `%ProgramData%\LockTier` |

Use `-NoShortcut` to skip the shortcut and `-InstallDir` (or `--install-dir=<path>` in `LockTier-Setup.exe`) to choose another directory.

## First run

The desktop starts the bundled `LockTier.Service.exe` automatically when it sits next to the
executable. This is a per-user console process, not a registered Windows service. If it cannot start,
the app falls back to in-process monitoring.

The first run can offer optional module setup. **Core monitoring, LockTier Shield, DNS-adapter changes
and third-party integrations are different consent surfaces.** Do not assume selecting `Full`
means the firewall is already enforcing policy; verify LockTier Shield status separately.

The first-run wizard:

- built-in service and local file scanner are listed as already present;
- DKG and Blackbox are optional and unchecked by default;
- the warning lists downloads, third-party terms, possible UAC and local node/wallet creation;
- **Apply** stays disabled until you accept the terms; **Skip for now** continues without installing;
- selected official installers open in a visible PowerShell window.

VirusTotal and the community feed are configured later on Security; they are not installed by the
wizard.

## Uninstall

```powershell
.\scripts\uninstall-portable.ps1
```

This removes only the installed executable, the manifest and the shortcut. Local data is kept by
default; add `-RemoveData` to delete the LockTier database (`locktier.db` and WAL sidecars). Unknown
files in the installation directory are never deleted. Junction and symbolic-link paths are skipped
so cleanup cannot recurse into user data outside the installation.

## Upgrading from an earlier build (Clean Binary Refresh)

When upgrading with `LockTier-Setup.exe` (via UI or `--silent`), Setup automatically:
1. Closes running `LockTier.Desktop`, `locktier-neurald`, and companion processes cleanly without blocking prompts.
2. Runs **Clean Binary Refresh (`CleanStaleInstallDirBinaries`)** inside the installation directory to remove obsolete DLL/EXE files left over from older versions — while **strictly preserving** `%LOCALAPPDATA%\LockTier` and `%ProgramData%\LockTier` (your SQLite history, firewall rules, quarantine vault, signed neural models, license, and settings).
3. Verifies the new embedded payload SHA-256 manifest, launches the updated LockTier build automatically, and exits cleanly.

*(If you installed the `Slim` profile and later want all AI Agent/MCP/Enterprise features, click **Settings → Install Profile → Update to Full Version…** — zero re-download required, 100% history preserved.)*

The public product name changed to LockTier. On first start from pre-LockTier builds, LockTier runs a
one-time local migration: it moves legacy data into `%LOCALAPPDATA%\LockTier`, renames the database
to `locktier.db`, migrates the starter-feed URL and removes legacy startup/shortcut entries. Existing
legacy firewall rules are still recognized as LockTier-owned so they can be migrated when the write
gate is enabled.

## Code signing and SmartScreen

The portable GitHub release is not code-signed. Windows SmartScreen may warn on first launch. The
Microsoft Store package is signed by Microsoft as part of Store submission; see [STORE.md](STORE.md).

Verify the published SHA-256 before running an archive downloaded from the internet:

```powershell
Get-FileHash .\LockTier-<version>-win-x64.zip -Algorithm SHA256
```

Compare it with `SHA256SUMS.txt` from the same release.

## What the core `install-portable.ps1` copy step does not do

The items below describe the core copy script, **not** all possible Complete setup, Shield and
optional module actions.

- It copies `LockTier.Service.exe` and the desktop starts it as a per-user console process; it does
  not register or start a Windows service.
- It does not create, change or remove Windows Firewall rules.
- It does not add itself to startup. You can enable **Start LockTier with Windows** later in Settings; this writes only the per-user startup Run value.
- It does not request administrator rights or elevation.
- It does not download anything.

The core portable script is separate from the consented LockTier Shield Windows service registration
and from optional Blackbox/DKG installation. Portable release artifacts are not yet Authenticode
signed; verify their provenance before installing and keep a recovery path for firewall/DNS changes.
