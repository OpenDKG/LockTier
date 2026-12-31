#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
umask 077

# Sanitize PATH so user-writable directories cannot shadow system curl/sha256sum/tar/mktemp.
export PATH="/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin"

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

semver_lt() {
  # Returns 0 (true) if $1 < $2 (strips leading 'v' and compares major.minor.patch).
  local a="${1#v}" b="${2#v}"
  a="${a%%[-+]*}"
  b="${b%%[-+]*}"
  local a1 a2 a3 b1 b2 b3
  IFS='.' read -r a1 a2 a3 <<< "$a"
  IFS='.' read -r b1 b2 b3 <<< "$b"
  a1="${a1:-0}"; a2="${a2:-0}"; a3="${a3:-0}"
  b1="${b1:-0}"; b2="${b2:-0}"; b3="${b3:-0}"
  if (( 10#$a1 != 10#$b1 )); then (( 10#$a1 < 10#$b1 )); return; fi
  if (( 10#$a2 != 10#$b2 )); then (( 10#$a2 < 10#$b2 )); return; fi
  (( 10#$a3 < 10#$b3 ))
}

assert_no_symlink_in_path() {
  local target="$1"
  local cur="$target"
  while [ -n "$cur" ] && [ "$cur" != "/" ] && [ "$cur" != "." ]; do
    if [ -L "$cur" ]; then
      echo "ERROR: Refusing to operate through symlink path component: ${cur}" >&2
      exit 1
    fi
    local parent
    parent="$(dirname "$cur")"
    [ "$parent" = "$cur" ] && break
    cur="$parent"
  done
}

verify_signed_checksums() {
  local sums_file="$1"
  local sig_file="$2"
  local expected_tag="$3"
  local tmp_dir="$4"

  if ! command -v openssl >/dev/null 2>&1; then
    echo "ERROR: openssl is required to verify the ECDSA P-256 release signature. Refusing unverified install." >&2
    exit 1
  fi

  cat > "${tmp_dir}/release-pub.pem" <<'EOF'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErYEzEoZDVWkcoho4W1QsmIYFFKQ3
xxb5+oraqkYezPRkOMSy32PWNzkrzhvaZwsjsFn+Oi6X4/OjmE1T8xQVjQ==
-----END PUBLIC KEY-----
EOF

  if ! tr -d '\r\n\t ' < "$sig_file" | openssl base64 -d -A > "${tmp_dir}/SHA256SUMS.sig.der" 2>/dev/null; then
    echo "ERROR: Failed to base64-decode SHA256SUMS.txt.sig. Refusing unverified install." >&2
    exit 1
  fi

  if ! openssl dgst -sha256 -verify "${tmp_dir}/release-pub.pem" -signature "${tmp_dir}/SHA256SUMS.sig.der" "$sums_file" >/dev/null 2>&1; then
    echo "ERROR: ECDSA P-256 signature verification failed for SHA256SUMS.txt. Refusing unverified install." >&2
    exit 1
  fi

  local header_count=0
  local signed_tag=""
  local raw_line line
  while IFS= read -r raw_line || [ -n "$raw_line" ]; do
    line="${raw_line%$'\r'}"
    if [[ "$line" =~ ^[[:space:]]*#[[:space:]]*locktier-release:[[:space:]]*([^[:space:]]+)[[:space:]]*$ ]]; then
      header_count=$((header_count + 1))
      signed_tag="${BASH_REMATCH[1]}"
    fi
  done < "$sums_file"

  if [ "$header_count" -eq 0 ]; then
    echo "ERROR: Signed SHA256SUMS.txt is missing the required '# locktier-release: ${expected_tag}' header." >&2
    exit 1
  fi
  if [ "$header_count" -gt 1 ]; then
    echo "ERROR: Signed SHA256SUMS.txt contains duplicate '# locktier-release:' headers (${header_count}). Refusing install." >&2
    exit 1
  fi
  if [ "$signed_tag" != "$expected_tag" ]; then
    echo "ERROR: Release tag binding mismatch: expected '# locktier-release: ${expected_tag}', got '# locktier-release: ${signed_tag}'." >&2
    exit 1
  fi
}

write_canonical_profile() {
  local profile_dir="$1"
  local profile_name="$2"
  local fw_enabled="$3"
  local privacy_enabled="$4"
  local hooks_installed="$5"
  local neural_enabled="$6"
  local enterprise_prov="$7"

  assert_no_symlink_in_path "$profile_dir"
  mkdir -p "$profile_dir"
  local profile_path="${profile_dir}/install-profile.json"
  assert_no_symlink_in_path "$profile_path"
  local applied_utc
  applied_utc="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  cat > "$profile_path" <<EOF
{
  "schemaVersion": 1,
  "profile": "${profile_name}",
  "appliedUtc": "${applied_utc}",
  "firewallShieldEnabled": ${fw_enabled},
  "privacyShieldEnabled": ${privacy_enabled},
  "agentHooksInstalled": ${hooks_installed},
  "neuralEnabled": ${neural_enabled},
  "enterpriseProvisioned": ${enterprise_prov}
}
EOF
}

main() {
  local REPO="${LOCKTIER_REPO:-OpenDKG/LockTier}"
  local VERSION="${LOCKTIER_VERSION:-latest}"
  local PROFILE="${LOCKTIER_PROFILE:-standard}"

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

  # Strict pre-network validation (BUG-02 / BUG-03)
  if ! [[ "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
    echo "ERROR: Invalid LOCKTIER_REPO format: ${REPO}" >&2
    exit 1
  fi
  if ! [[ "$VERSION" =~ ^(latest|v?[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?)$ ]]; then
    echo "ERROR: Invalid LOCKTIER_VERSION format: ${VERSION}" >&2
    exit 1
  fi
  case "$PROFILE" in
    standard|ai-only|ai-devsecops|web3|web3-shield) ;;
    *)
      echo "ERROR: Invalid --profile '${PROFILE}'. Allowed values: standard, ai-only, ai-devsecops, web3, web3-shield." >&2
      exit 1
      ;;
  esac

  local OS ARCH ASSET
  OS="$(uname -s)"
  ARCH="$(uname -m)"

  case "$OS" in
    Linux)
      case "$ARCH" in
        x86_64|amd64) ASSET="locktier-cli-linux-x64.tar.gz" ;;
        arm64|aarch64) ASSET="locktier-cli-linux-arm64.tar.gz" ;;
        *) echo "ERROR: Unsupported Linux architecture: $ARCH (supported: x86_64, arm64)" >&2; exit 1 ;;
      esac
      ;;
    Darwin)
      case "$ARCH" in
        arm64|aarch64) ASSET="locktier-cli-osx-arm64.tar.gz" ;;
        x86_64) ASSET="locktier-cli-osx-x64.tar.gz" ;;
        *) echo "ERROR: Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
      esac
      ;;
    *)
      echo "ERROR: Unsupported OS: $OS (use scripts/install-cli.ps1 on Windows)" >&2
      exit 1
      ;;
  esac

  local INSTALL_DIR="${LOCKTIER_CLI_DIR:-/usr/local/bin}"
  assert_no_symlink_in_path "$INSTALL_DIR"
  assert_no_symlink_in_path "${INSTALL_DIR}/locktier"

  local TAG BASE_URL RESOLVED_URL
  if [ "$VERSION" = "latest" ]; then
    RESOLVED_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
    TAG="${RESOLVED_URL##*/}"
    if ! [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?$ ]]; then
      echo "ERROR: Could not resolve latest release tag from ${RESOLVED_URL}. Refusing unverified install." >&2
      exit 1
    fi
  else
    TAG="$VERSION"
    [[ "$TAG" == v* ]] || TAG="v${TAG}"
  fi
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

  local TMP_DIR
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT

  # Step 1: Fetch & verify signed SHA256SUMS.txt BEFORE downloading the binary archive.
  echo "[LockTier CLI] Fetching and verifying SHA256SUMS.txt and SHA256SUMS.txt.sig from ${REPO} (${TAG})..."
  if ! curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"; then
    echo "ERROR: Failed to download SHA256SUMS.txt from ${BASE_URL}/SHA256SUMS.txt. Refusing unverified install." >&2
    exit 1
  fi
  if ! curl -fsSL "${BASE_URL}/SHA256SUMS.txt.sig" -o "${TMP_DIR}/SHA256SUMS.txt.sig"; then
    echo "ERROR: Failed to download SHA256SUMS.txt.sig from ${BASE_URL}/SHA256SUMS.txt.sig. Refusing unverified install." >&2
    exit 1
  fi

  verify_signed_checksums "${TMP_DIR}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt.sig" "$TAG" "$TMP_DIR"
  echo "[LockTier CLI] ECDSA P-256 release signature and single tag binding (${TAG}) verified."

  # Step 2: Anti-downgrade check when 'latest' is requested against an existing locktier binary.
  if [ "$VERSION" = "latest" ]; then
    local existing_bin=""
    if [ -x "${INSTALL_DIR}/locktier" ] && [ ! -L "${INSTALL_DIR}/locktier" ]; then
      existing_bin="${INSTALL_DIR}/locktier"
    elif command -v locktier >/dev/null 2>&1; then
      existing_bin="$(command -v locktier)"
    fi
    if [ -n "$existing_bin" ]; then
      local existing_ver
      existing_ver="$("$existing_bin" --version 2>/dev/null | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
      if [ -n "$existing_ver" ] && semver_lt "${TAG#v}" "$existing_ver"; then
        echo "ERROR: Refusing downgrade under 'latest': installed locktier is v${existing_ver}, server offered ${TAG}. Pin LOCKTIER_VERSION=${TAG} explicitly to downgrade." >&2
        exit 1
      fi
    fi
  fi

  local ASSET_REGEX EXPECTED ACTUAL
  ASSET_REGEX="${ASSET//./\\.}"
  EXPECTED="$(tr -d '\r' < "${TMP_DIR}/SHA256SUMS.txt" | grep -E "[[:space:]]\*?${ASSET_REGEX}[[:space:]]*$" | awk '{print $1}' | head -n 1 | tr '[:upper:]' '[:lower:]' || true)"
  if [ -z "$EXPECTED" ]; then
    echo "ERROR: No SHA-256 checksum entry found for ${ASSET} in SHA256SUMS.txt. Refusing unverified install." >&2
    exit 1
  fi

  # Step 3: Only now download and hash-verify the binary archive.
  echo "[LockTier CLI] Downloading ${ASSET} (${TAG})..."
  curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"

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

  # Step 4: Safe extraction without owner/permission preservation + regular-file verification.
  local EXTRACT_DIR="${TMP_DIR}/extract"
  mkdir -p "$EXTRACT_DIR"
  tar --no-same-owner --no-same-permissions -xzf "${TMP_DIR}/${ASSET}" -C "$EXTRACT_DIR"
  local EXTRACTED_BIN="${EXTRACT_DIR}/locktier"
  if [[ ! -f "$EXTRACTED_BIN" || -L "$EXTRACTED_BIN" ]]; then
    echo "ERROR: Extracted locktier binary is missing or is a symlink. Refusing install." >&2
    exit 1
  fi
  chmod 0755 "$EXTRACTED_BIN"

  if [ -w "$INSTALL_DIR" ]; then
    install -m 0755 "$EXTRACTED_BIN" "${INSTALL_DIR}/locktier"
  elif command -v sudo >/dev/null 2>&1 && [ -t 0 ]; then
    sudo mkdir -p "$INSTALL_DIR"
    sudo install -o root -g 0 -m 0755 "$EXTRACTED_BIN" "${INSTALL_DIR}/locktier"
  else
    INSTALL_DIR="${HOME}/.local/bin"
    assert_no_symlink_in_path "$INSTALL_DIR"
    mkdir -p "$INSTALL_DIR"
    assert_no_symlink_in_path "${INSTALL_DIR}/locktier"
    install -m 0755 "$EXTRACTED_BIN" "${INSTALL_DIR}/locktier"
    echo "[LockTier CLI] Installed to ${INSTALL_DIR}/locktier (make sure ${INSTALL_DIR} is in your PATH)."
  fi

  echo "[LockTier CLI] Installed successfully (profile=${PROFILE}):"
  "${INSTALL_DIR}/locktier" version

  local LOCKTIER_PROFILE_DIR
  if [ "$OS" = "Darwin" ]; then
    LOCKTIER_PROFILE_DIR="${HOME}/Library/Application Support/LockTier"
  else
    LOCKTIER_PROFILE_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/LockTier"
  fi

  case "$PROFILE" in
    ai-only|ai-devsecops)
      write_canonical_profile "$LOCKTIER_PROFILE_DIR" "ai-only" "false" "false" "true" "true" "false"
      echo "[LockTier AI DevSecOps] Zero-conflict AI-only profile ready (OS Firewall & DNS untouched)."
      echo "Next steps: locktier scan-org .  |  locktier vault list  |  locktier gateway --redact --pii-dlp"
      ;;
    web3|web3-shield)
      write_canonical_profile "$LOCKTIER_PROFILE_DIR" "web3-shield" "false" "false" "true" "true" "false"
      echo "[LockTier Web3 Shield] Endpoint & Vault CLI profile ready."
      echo "Next steps: locktier clipboard-check  |  locktier harden  |  locktier vault list"
      ;;
    standard)
      write_canonical_profile "$LOCKTIER_PROFILE_DIR" "standard" "false" "false" "false" "false" "false"
      echo "Run 'locktier --help' to get started."
      ;;
  esac
}

main "$@"
