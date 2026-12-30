#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
umask 077

# Sanitize PATH so user-writable directories cannot shadow system curl/sha256sum/tar/mktemp.
export PATH="/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin"

REPO="${LOCKTIER_REPO:-OpenDKG/LockTier}"
if ! printf '%s' "$REPO" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
  echo "ERROR: Invalid LOCKTIER_REPO format: ${REPO}" >&2
  exit 1
fi
VERSION="${LOCKTIER_VERSION:-latest}"
PROFILE="${LOCKTIER_PROFILE:-standard}"

usage() {
  cat <<'EOF'
Usage: install-cli.sh [--profile <standard|ai-only|ai-devsecops|web3|web3-shield>] [-h|--help]

Environment variables:
  LOCKTIER_REPO     GitHub repository (default: OpenDKG/LockTier)
  LOCKTIER_VERSION  Release tag or 'latest' (default: latest)
  LOCKTIER_PROFILE  CLI profile (default: standard)
  LOCKTIER_CLI_DIR  Target install directory (default: /usr/local/bin)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --profile)
      if [ $# -lt 2 ]; then
        echo "ERROR: --profile requires a value." >&2
        usage >&2
        exit 1
      fi
      shift
      PROFILE="$1"
      ;;
    --profile=*)
      PROFILE="${1#*=}"
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
  shift
done

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64) ASSET="locktier-cli-linux-x64.tar.gz" ;;
      arm64|aarch64) ASSET="locktier-cli-linux-arm64.tar.gz" ;;
      *) echo "Unsupported Linux architecture: $ARCH (supported: x86_64, arm64)" >&2; exit 1 ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      arm64|aarch64) ASSET="locktier-cli-osx-arm64.tar.gz" ;;
      x86_64) ASSET="locktier-cli-osx-x64.tar.gz" ;;
      *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS (use scripts/install-cli.ps1 on Windows)" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  RESOLVED_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
  TAG="${RESOLVED_URL##*/}"
  if ! printf '%s' "$TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$'; then
    echo "ERROR: Could not resolve latest release tag from ${RESOLVED_URL}. Refusing unverified install." >&2
    exit 1
  fi
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
else
  TAG="$VERSION"
  [[ "$TAG" == v* ]] || TAG="v${TAG}"
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[LockTier CLI] Downloading ${ASSET}, SHA256SUMS.txt and SHA256SUMS.txt.sig from ${REPO} (${TAG})..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"

if ! curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"; then
  echo "ERROR: Failed to download SHA256SUMS.txt from ${BASE_URL}/SHA256SUMS.txt. Refusing unverified install." >&2
  exit 1
fi
if ! curl -fsSL "${BASE_URL}/SHA256SUMS.txt.sig" -o "${TMP_DIR}/SHA256SUMS.txt.sig"; then
  echo "ERROR: Failed to download SHA256SUMS.txt.sig from ${BASE_URL}/SHA256SUMS.txt.sig. Refusing unverified install." >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: openssl is required to verify the ECDSA P-256 release signature. Refusing unverified install." >&2
  exit 1
fi
cat > "${TMP_DIR}/release-pub.pem" <<'EOF'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErYEzEoZDVWkcoho4W1QsmIYFFKQ3
xxb5+oraqkYezPRkOMSy32PWNzkrzhvaZwsjsFn+Oi6X4/OjmE1T8xQVjQ==
-----END PUBLIC KEY-----
EOF
base64 -d < "${TMP_DIR}/SHA256SUMS.txt.sig" > "${TMP_DIR}/SHA256SUMS.sig.der" 2>/dev/null || \
  base64 -D < "${TMP_DIR}/SHA256SUMS.txt.sig" > "${TMP_DIR}/SHA256SUMS.sig.der"
if ! openssl dgst -sha256 -verify "${TMP_DIR}/release-pub.pem" -signature "${TMP_DIR}/SHA256SUMS.sig.der" "${TMP_DIR}/SHA256SUMS.txt" >/dev/null 2>&1; then
  echo "ERROR: ECDSA P-256 signature verification failed for SHA256SUMS.txt. Refusing unverified install." >&2
  exit 1
fi
HEADER_LINE="$(head -n 1 "${TMP_DIR}/SHA256SUMS.txt" | tr -d '\r')"
if [ "$HEADER_LINE" != "# locktier-release: ${TAG}" ]; then
  echo "ERROR: Release tag binding mismatch: expected '# locktier-release: ${TAG}', got '${HEADER_LINE}'." >&2
  exit 1
fi
echo "[LockTier CLI] ECDSA P-256 release signature and tag binding (${TAG}) verified."

ASSET_REGEX="${ASSET//./\\.}"
EXPECTED="$(tr -d '\r' < "${TMP_DIR}/SHA256SUMS.txt" | grep -E "[[:space:]]\*?${ASSET_REGEX}[[:space:]]*$" | awk '{print $1}' | head -n 1 | tr '[:upper:]' '[:lower:]' || true)"
if [ -z "$EXPECTED" ]; then
  echo "ERROR: No SHA-256 checksum entry found for ${ASSET} in SHA256SUMS.txt. Refusing unverified install." >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
else
  echo "ERROR: Neither sha256sum nor shasum is available to verify ${ASSET}. Refusing unverified install." >&2
  exit 1
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "ERROR: SHA-256 mismatch for ${ASSET}: expected ${EXPECTED}, got ${ACTUAL}" >&2
  exit 1
fi
echo "[LockTier CLI] SHA-256 verified (${ACTUAL})."

tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"
chmod +x "${TMP_DIR}/locktier"

INSTALL_DIR="${LOCKTIER_CLI_DIR:-/usr/local/bin}"
if [ -w "$INSTALL_DIR" ]; then
  install -m 0755 "${TMP_DIR}/locktier" "${INSTALL_DIR}/locktier"
elif command -v sudo >/dev/null 2>&1 && [ -t 0 ]; then
  sudo mkdir -p "$INSTALL_DIR"
  sudo install -o root -g 0 -m 0755 "${TMP_DIR}/locktier" "${INSTALL_DIR}/locktier"
else
  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "$INSTALL_DIR"
  install -m 0755 "${TMP_DIR}/locktier" "${INSTALL_DIR}/locktier"
  echo "[LockTier CLI] Installed to ${INSTALL_DIR}/locktier (make sure ${INSTALL_DIR} is in your PATH)."
fi

echo "[LockTier CLI] Installed successfully (profile=${PROFILE}):"
"${INSTALL_DIR}/locktier" version
case "$PROFILE" in
  ai-only|ai-devsecops)
    if [ "$(uname -s)" = "Darwin" ]; then
      LOCKTIER_PROFILE_DIR="${HOME}/Library/Application Support/LockTier"
    else
      LOCKTIER_PROFILE_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/LockTier"
    fi
    mkdir -p "$LOCKTIER_PROFILE_DIR"
    printf '{"profile":"ai-only","agentHooksInstalled":true,"neuralEnabled":true,"enterpriseProvisioned":false}\n' > "${LOCKTIER_PROFILE_DIR}/install-profile.json"
    echo "[LockTier AI DevSecOps] Zero-conflict AI-only profile ready (OS Firewall & DNS untouched)."
    echo "Next steps: locktier scan-org .  |  locktier vault list  |  locktier gateway --redact --pii-dlp"
    ;;
  web3|web3-shield)
    echo "[LockTier Web3 Shield] Endpoint & Vault CLI profile ready."
    echo "Next steps: locktier clipboard-check  |  locktier harden  |  locktier vault list"
    ;;
  *)
    echo "Run 'locktier --help' to get started."
    ;;
esac
