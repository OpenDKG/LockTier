#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Clean macOS uninstaller for LockTier: removes AI agent hooks, stops user processes,
# uninstalls the launchd daemon (restoring DNS & firewall rules), deactivates the
# LockTierFilter NetworkExtension, and optionally removes /Applications/LockTier.app.
set -euo pipefail

APP_BUNDLE="${LOCKTIER_APP_BUNDLE:-/Applications/LockTier.app}"
APP_BUNDLE="${APP_BUNDLE%/}"
HELPER_DAEMON="/Library/PrivilegedHelperTools/com.locktier.service/locktierd"
BUNDLED_DAEMON_MACOS="${APP_BUNDLE}/Contents/MacOS/locktierd"
BUNDLED_DAEMON_LEGACY="${APP_BUNDLE}/Contents/Resources/service/locktierd"
SYSEXT_HELPER="${APP_BUNDLE}/Contents/MacOS/locktier-sysext"

echo "[LockTier] Step 1/5: Removing AI coding agent hooks (current user)..."
if command -v locktier >/dev/null 2>&1; then
    locktier remove-hooks || true
elif [[ -x "${APP_BUNDLE}/Contents/MacOS/locktier" ]]; then
    "${APP_BUNDLE}/Contents/MacOS/locktier" remove-hooks || true
fi

echo "[LockTier] Step 2/5: Stopping LockTier Desktop and locktier-neurald..."
pkill -TERM -x LockTier 2>/dev/null || true
pkill -TERM -x locktier-neurald 2>/dev/null || true
sleep 1

is_safe_path() {
    local p="$1"
    [[ -n "$p" && "$p" == /* ]] || return 1
    while [[ "$p" != "/" && -n "$p" ]]; do
        [[ ! -L "$p" ]] || return 1
        p="${p%/*}"
        [[ -n "$p" ]] || p="/"
    done
    return 0
}

echo "[LockTier] Step 3/5: Uninstalling launchd service and restoring DNS..."
if is_safe_path "$HELPER_DAEMON" && [[ -x "$HELPER_DAEMON" ]]; then
    sudo "$HELPER_DAEMON" --uninstall-service || true
elif is_safe_path "$BUNDLED_DAEMON_MACOS" && [[ -x "$BUNDLED_DAEMON_MACOS" ]]; then
    sudo "$BUNDLED_DAEMON_MACOS" --uninstall-service || true
elif is_safe_path "$BUNDLED_DAEMON_LEGACY" && [[ -x "$BUNDLED_DAEMON_LEGACY" ]]; then
    sudo "$BUNDLED_DAEMON_LEGACY" --uninstall-service || true
fi

echo "[LockTier] Step 4/5: Deactivating LockTierFilter NetworkExtension..."
if is_safe_path "$SYSEXT_HELPER" && [[ -x "$SYSEXT_HELPER" ]]; then
    "$SYSEXT_HELPER" deactivate || true
fi

echo "[LockTier] Step 5/5: Removing application bundle (if present)..."
if is_safe_path "$APP_BUNDLE" && [[ "$APP_BUNDLE" == "/Applications/LockTier.app" || "$APP_BUNDLE" == "$HOME/Applications/LockTier.app" || "${LOCKTIER_ALLOW_CUSTOM_APP_BUNDLE:-0}" == "1" ]] && [[ "$APP_BUNDLE" != "/" && "$APP_BUNDLE" == *.app && -d "$APP_BUNDLE" && "${LOCKTIER_KEEP_APP:-0}" != "1" ]]; then
    sudo rm -rf -- "$APP_BUNDLE"
fi

echo "[LockTier] Uninstall complete. User data (if any) remains in ~/Library/Application Support/LockTier."
