#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Install a built LockTier .deb on a disposable Ubuntu host and smoke-test both entry points:
#
#   * the package installs through apt (postinst installs and starts locktierd.service)
#   * locktierd is active and its IPC socket exists, and `locktierd --doctor --json` runs
#   * the desktop starts under Xvfb and is still running after the settle window
#
# Usage: scripts/linux/smoke-install.sh <path/to/locktier-firewall_*.deb>
#
# Intended for CI (sudo, systemd). It installs the package on the current machine.
set -euo pipefail

DEB=${1:?usage: smoke-install.sh <path/to/locktier-firewall_*.deb>}
DEB=$(readlink -f "$DEB")
[[ -f "$DEB" ]] || { echo "smoke-install: $DEB not found" >&2; exit 1; }

OUT=${RUNNER_TEMP:-$(mktemp -d)}

log() { printf '==> %s\n' "$*" >&2; }
fail() { printf 'smoke-install: %s\n' "$*" >&2; exit 1; }

log "installing $DEB"
sudo apt-get update
sudo apt-get install -y xvfb
sudo apt-get install -y "$DEB"

log "waiting for locktierd.service"
active=0
for _ in $(seq 1 30); do
  if systemctl is-active --quiet locktierd; then active=1; break; fi
  sleep 1
done
if [[ $active -ne 1 ]]; then
  systemctl status locktierd --no-pager || true
  journalctl -u locktierd --no-pager | tail -n 100 || true
  fail "locktierd.service did not become active after install"
fi
systemctl is-enabled --quiet locktierd || fail "locktierd.service is not enabled"
[[ -S /run/locktier/locktier.sock ]] || fail "the locktierd IPC socket /run/locktier/locktier.sock is missing"

log "locktierd --doctor (asserting zero FAIL checks)"
sudo /usr/lib/locktier-firewall/locktierd --doctor --json >"$OUT/locktierd-doctor.json" || doctor_status=$?
grep -q '"checks"' "$OUT/locktierd-doctor.json" || fail "locktierd --doctor did not print JSON"
log "doctor exit status: ${doctor_status:-0}"
if command -v python3 >/dev/null 2>&1; then
  if ! python3 -I - "$OUT/locktierd-doctor.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    report = json.load(fh)
fails = [c for c in report.get("checks", []) if str(c.get("status", "")).upper() == "FAIL"]
if fails:
    for c in fails:
        print(f"FAIL [{c.get('name')}]: {c.get('detail')}", file=sys.stderr)
    sys.exit(1)
PY
  then
    cat "$OUT/locktierd-doctor.json" >&2 || true
    fail "locktierd --doctor reported one or more FAIL checks"
  fi
elif grep -Eiq '"status"[[:space:]]*:[[:space:]]*"fail"' "$OUT/locktierd-doctor.json"; then
  cat "$OUT/locktierd-doctor.json" >&2 || true
  fail "locktierd --doctor reported one or more FAIL checks"
fi

log "verifying shared-runtime CLI and companion binaries in /usr/lib/locktier-firewall/"
if [[ -x /usr/lib/locktier-firewall/locktier ]]; then
  /usr/lib/locktier-firewall/locktier --version >"$OUT/locktier-cli-version.txt" || fail "shared-runtime locktier --version failed"
  log "locktier CLI: $(cat "$OUT/locktier-cli-version.txt")"
else
  fail "/usr/lib/locktier-firewall/locktier is missing"
fi
if [[ -x /usr/lib/locktier-firewall/LockTier.McpGuard ]]; then
  /usr/lib/locktier-firewall/LockTier.McpGuard --help >"$OUT/locktier-mcpguard-help.txt" 2>&1 || true
  [[ -s "$OUT/locktier-mcpguard-help.txt" ]] || fail "shared-runtime LockTier.McpGuard --help produced no output"
  log "LockTier.McpGuard shared-runtime binary started cleanly"
fi

log "starting the desktop under Xvfb"
set +e
timeout --signal=TERM 25s xvfb-run -a --server-args="-screen 0 1360x900x24" \
  /usr/bin/locktier-firewall >"$OUT/locktier-desktop.log" 2>&1
status=$?
set -e
if [[ $status -ne 124 ]]; then
  cat "$OUT/locktier-desktop.log" >&2 || true
  fail "the desktop exited before the smoke window (status $status)"
fi

log "smoke checks passed"
