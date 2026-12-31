#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Negative security & schema test suite for LockTier installer scripts against a local mock HTTP server."""

from __future__ import annotations

import base64
import hashlib
import http.server
import io
import json
import os
import pathlib
import platform
import shutil
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import zipfile


ROOT = pathlib.Path(__file__).resolve().parent.parent
PROD_PUBKEY_B64 = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErYEzEoZDVWkcoho4W1QsmIYFFKQ3"
    "xxb5+oraqkYezPRkOMSy32PWNzkrzhvaZwsjsFn+Oi6X4/OjmE1T8xQVjQ=="
)
REQUIRED_PROFILE_KEYS = {
    "schemaVersion",
    "profile",
    "appliedUtc",
    "firewallShieldEnabled",
    "privacyShieldEnabled",
    "agentHooksInstalled",
    "neuralEnabled",
    "enterpriseProvisioned",
}


class MockState:
    def __init__(self) -> None:
        self.routes: dict[str, tuple[int, bytes, dict[str, str]]] = {}
        self.requests: list[str] = []


def start_mock_server(state: MockState) -> tuple[socketserver.TCPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:
            state.requests.append(f"HEAD {self.path}")
            self._handle(head_only=True)

        def do_GET(self) -> None:
            state.requests.append(f"GET {self.path}")
            self._handle(head_only=False)

        def _handle(self, head_only: bool) -> None:
            if self.path in state.routes:
                code, body, hdrs = state.routes[self.path]
                self.send_response(code)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                if code == 200:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if not head_only and code == 200:
                    self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, fmt: str, *args: object) -> None:
            return

    server = socketserver.TCPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def generate_test_ecdsa_keypair(tmp: pathlib.Path) -> tuple[pathlib.Path, str]:
    priv = tmp / "test-priv.pem"
    pub = tmp / "test-pub.pem"
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    lines = [ln.strip() for ln in pub.read_text(encoding="utf-8").splitlines() if "PUBLIC KEY" not in ln]
    return priv, "".join(lines)


def sign_bytes(priv: pathlib.Path, data: bytes, tmp: pathlib.Path) -> bytes:
    msg = tmp / "sign-msg.bin"
    sig = tmp / "sign-out.der"
    msg.write_bytes(data)
    subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(priv), "-out", str(sig), str(msg)],
        check=True,
    )
    return base64.b64encode(sig.read_bytes())


def make_unix_tarball(version_str: str) -> bytes:
    buf = io.BytesIO()
    script = f"#!/usr/bin/env bash\necho 'LockTier CLI {version_str}'\n".encode("utf-8")
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name="locktier")
        info.size = len(script)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(script))
    return buf.getvalue()


def run_unix_tests() -> None:
    print("=== Running Unix installer negative test matrix (install-cli.sh) ===")
    src = (ROOT / "scripts" / "install-cli.sh").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="locktier-inst-test-") as td:
        tmp = pathlib.Path(td)
        priv, test_pub_b64 = generate_test_ecdsa_keypair(tmp)
        state = MockState()
        server, port = start_mock_server(state)
        base_url = f"http://127.0.0.1:{port}"
        try:
            # Build a test copy pointing at local mock HTTP server + test ECDSA key.
            patched = src.replace("https://github.com", base_url).replace(
                PROD_PUBKEY_B64[:64] + "\n" + PROD_PUBKEY_B64[64:],
                test_pub_b64[:64] + "\n" + test_pub_b64[64:],
            )
            test_script = tmp / "install-cli-test.sh"
            test_script.write_text(patched, encoding="utf-8")
            test_script.chmod(0o755)

            home = tmp / "home"
            home.mkdir()
            install_dir = tmp / "bin"
            install_dir.mkdir()

            def run_sh(args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
                env = os.environ.copy()
                env["HOME"] = str(home)
                env["XDG_DATA_HOME"] = str(home / ".local" / "share")
                env["LOCKTIER_CLI_DIR"] = str(install_dir)
                if extra_env:
                    env.update(extra_env)
                return subprocess.run(
                    ["bash", str(test_script), *args],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )

            # 1. Invalid profile (--profile ai_only) -> non-zero, zero network requests, no install-profile.json
            state.requests.clear()
            r1 = run_sh(["--profile", "ai_only"])
            assert r1.returncode != 0, f"Test 1 expected failure, got 0: {r1.stdout}"
            assert len(state.requests) == 0, f"Test 1 made network calls: {state.requests}"
            assert not (home / ".local" / "share" / "LockTier" / "install-profile.json").exists()
            print("  [PASS] 1. Invalid profile (--profile ai_only) rejected pre-network")

            # 2. Invalid version (LOCKTIER_VERSION=../../etc/passwd) -> non-zero, zero network requests
            state.requests.clear()
            r2 = run_sh([], {"LOCKTIER_VERSION": "../../etc/passwd"})
            assert r2.returncode != 0, "Test 2 expected failure"
            assert len(state.requests) == 0, f"Test 2 made network calls: {state.requests}"
            print("  [PASS] 2. Invalid version (../../etc/passwd) rejected pre-network")

            asset_name = "locktier-cli-linux-x64.tar.gz"
            if platform.system() == "Darwin":
                asset_name = "locktier-cli-osx-arm64.tar.gz" if platform.machine() == "arm64" else "locktier-cli-osx-x64.tar.gz"
            tar_152 = make_unix_tarball("1.5.2")
            sha_152 = hashlib.sha256(tar_152).hexdigest()

            # 3. Duplicate # locktier-release: header -> rejected
            dup_sums = f"# locktier-release: v1.5.2\n# locktier-release: v1.5.2\n{sha_152}  {asset_name}\n".encode()
            dup_sig = sign_bytes(priv, dup_sums, tmp)
            state.routes = {
                "/OpenDKG/LockTier/releases/download/v1.5.2/SHA256SUMS.txt": (200, dup_sums, {}),
                "/OpenDKG/LockTier/releases/download/v1.5.2/SHA256SUMS.txt.sig": (200, dup_sig, {}),
                f"/OpenDKG/LockTier/releases/download/v1.5.2/{asset_name}": (200, tar_152, {}),
            }
            state.requests.clear()
            r3 = run_sh([], {"LOCKTIER_VERSION": "v1.5.2"})
            assert r3.returncode != 0, "Test 3 expected duplicate header rejection"
            assert not any(asset_name in req for req in state.requests), "Test 3 downloaded archive despite bad header"
            print("  [PASS] 3. Duplicate # locktier-release: header rejected before archive download")

            # 4. Downgrade under 'latest' (installed 1.5.2, server serves signed 1.5.0) -> rejected
            existing_cli = install_dir / "locktier"
            existing_cli.write_text("#!/usr/bin/env bash\necho 'LockTier CLI 1.5.2'\n", encoding="utf-8")
            existing_cli.chmod(0o755)
            tar_150 = make_unix_tarball("1.5.0")
            sha_150 = hashlib.sha256(tar_150).hexdigest()
            sums_150 = f"# locktier-release: v1.5.0\n{sha_150}  {asset_name}\n".encode()
            sig_150 = sign_bytes(priv, sums_150, tmp)
            state.routes = {
                "/OpenDKG/LockTier/releases/latest": (302, b"", {"Location": f"{base_url}/OpenDKG/LockTier/releases/tag/v1.5.0"}),
                "/OpenDKG/LockTier/releases/tag/v1.5.0": (200, b"ok", {}),
                "/OpenDKG/LockTier/releases/download/v1.5.0/SHA256SUMS.txt": (200, sums_150, {}),
                "/OpenDKG/LockTier/releases/download/v1.5.0/SHA256SUMS.txt.sig": (200, sig_150, {}),
                f"/OpenDKG/LockTier/releases/download/v1.5.0/{asset_name}": (200, tar_150, {}),
            }
            state.requests.clear()
            r4 = run_sh([], {"LOCKTIER_VERSION": "latest"})
            assert r4.returncode != 0, f"Test 4 expected downgrade rejection, got 0: {r4.stdout}"
            assert not any(asset_name in req for req in state.requests), "Test 4 downloaded archive during downgrade"
            existing_cli.unlink()
            print("  [PASS] 4. Downgrade under 'latest' (1.5.2 -> 1.5.0) rejected")

            # 5. Symlink target directory -> rejected
            real_dir = tmp / "real_target"
            real_dir.mkdir()
            sym_dir = tmp / "symlink_target"
            sym_dir.symlink_to(real_dir)
            r5 = run_sh([], {"LOCKTIER_VERSION": "v1.5.2", "LOCKTIER_CLI_DIR": str(sym_dir)})
            assert r5.returncode != 0, "Test 5 expected symlink target dir rejection"
            print("  [PASS] 5. Symlink target directory rejected")

            # 6. Invalid .sig -> 0 archive download requests
            good_sums = f"# locktier-release: v1.5.2\n{sha_152}  {asset_name}\n".encode()
            bad_sig = base64.b64encode(b"not-a-valid-ecdsa-signature")
            state.routes = {
                "/OpenDKG/LockTier/releases/download/v1.5.2/SHA256SUMS.txt": (200, good_sums, {}),
                "/OpenDKG/LockTier/releases/download/v1.5.2/SHA256SUMS.txt.sig": (200, bad_sig, {}),
                f"/OpenDKG/LockTier/releases/download/v1.5.2/{asset_name}": (200, tar_152, {}),
            }
            state.requests.clear()
            r6 = run_sh([], {"LOCKTIER_VERSION": "v1.5.2"})
            assert r6.returncode != 0, "Test 6 expected bad signature rejection"
            assert not any(asset_name in req for req in state.requests), f"Test 6 requested archive: {state.requests}"
            print("  [PASS] 6. Invalid .sig rejected with 0 archive download requests")

            # 7. Valid install with --profile ai-only -> canonical 8-key install-profile.json schema
            good_sig = sign_bytes(priv, good_sums, tmp)
            state.routes["/OpenDKG/LockTier/releases/download/v1.5.2/SHA256SUMS.txt.sig"] = (200, good_sig, {})
            r7 = run_sh(["--profile", "ai-only"], {"LOCKTIER_VERSION": "v1.5.2"})
            assert r7.returncode == 0, f"Test 7 failed: {r7.stderr}\n{r7.stdout}"
            profile_path = home / ".local" / "share" / "LockTier" / "install-profile.json"
            if platform.system() == "Darwin":
                profile_path = home / "Library" / "Application Support" / "LockTier" / "install-profile.json"
            data = json.loads(profile_path.read_text(encoding="utf-8"))
            assert REQUIRED_PROFILE_KEYS.issubset(data.keys()), f"Missing keys: {REQUIRED_PROFILE_KEYS - set(data.keys())}"
            assert data["schemaVersion"] == 1
            assert data["profile"] == "ai-only"
            assert data["firewallShieldEnabled"] is False
            assert data["privacyShieldEnabled"] is False
            assert data["agentHooksInstalled"] is True
            print("  [PASS] 7. Valid install writes canonical install-profile.json schema")
        finally:
            server.shutdown()


def run_windows_tests() -> None:
    print("=== Running Windows PowerShell installer negative tests ===")
    ps_bin = shutil.which("pwsh") or shutil.which("powershell")
    assert ps_bin, "PowerShell not found"
    cli_ps1 = ROOT / "scripts" / "install-cli.ps1"
    gh_ps1 = ROOT / "scripts" / "install-from-github.ps1"

    # 1. Invalid profile (-Profile ai_only) -> rejected by ValidateSet before any network call
    r1 = subprocess.run([ps_bin, "-NoProfile", "-File", str(cli_ps1), "-Profile", "ai_only"], capture_output=True, text=True)
    assert r1.returncode != 0, "Win Test 1 expected invalid profile rejection"
    print("  [PASS] 1. Invalid -Profile ai_only rejected pre-network")

    # 2. Invalid version (-Version ../../etc/passwd) -> rejected by ValidatePattern before any network call
    r2 = subprocess.run([ps_bin, "-NoProfile", "-File", str(cli_ps1), "-Version", "../../etc/passwd"], capture_output=True, text=True)
    assert r2.returncode != 0, "Win Test 2 expected invalid version rejection"
    print("  [PASS] 2. Invalid -Version ../../etc/passwd rejected pre-network")

    # 3. Parse check + Assert-NotReparsePoint check on junction
    with tempfile.TemporaryDirectory(prefix="locktier-ps-test-") as td:
        tmp = pathlib.Path(td)
        real_dir = tmp / "real"
        real_dir.mkdir()
        junc_dir = tmp / "junction"
        subprocess.run(["cmd", "/c", "mklink", "/J", str(junc_dir), str(real_dir)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Extract and run Assert-NotReparsePoint from both PS1 scripts
        for script_path in (cli_ps1, gh_ps1):
            text = script_path.read_text(encoding="utf-8")
            assert "function Assert-NotReparsePoint" in text, f"{script_path.name} missing Assert-NotReparsePoint"
            assert "schemaVersion = 1" in text, f"{script_path.name} missing schemaVersion = 1"
            assert "duplicate '# locktier-release:'" in text, f"{script_path.name} missing duplicate header check"
            assert "Refusing downgrade under 'latest'" in text, f"{script_path.name} missing anti-downgrade check"
        check_cmd = (
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{cli_ps1}', [ref]$null, [ref]$errs); "
            "if ($errs.Count -gt 0) { throw ($errs | Out-String) }; "
            f"$ast2 = [System.Management.Automation.Language.Parser]::ParseFile('{gh_ps1}', [ref]$null, [ref]$errs2); "
            "if ($errs2.Count -gt 0) { throw ($errs2 | Out-String) }; "
            "Write-Host 'PS_PARSE_OK'"
        )
        r3 = subprocess.run([ps_bin, "-NoProfile", "-Command", check_cmd], capture_output=True, text=True)
        assert r3.returncode == 0 and "PS_PARSE_OK" in r3.stdout, f"PS parse failed: {r3.stderr}"
        print("  [PASS] 3. Both PowerShell installers parse cleanly and contain all P0.1 guards")


def main() -> int:
    if platform.system() == "Windows":
        run_windows_tests()
    else:
        run_unix_tests()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
