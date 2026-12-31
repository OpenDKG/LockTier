#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
umask 077

# Prefer system tool locations first so user-writable PATH entries cannot hijack curl/shasum/tar.
export PATH="/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin:${PATH:-}"

release_url='https://github.com/OpenDKG/LockTier/releases/latest/download'
release_latest_page='https://github.com/OpenDKG/LockTier/releases/latest'
release_download_base='https://github.com/OpenDKG/LockTier/releases/download'
# Pinned LockTier ECDSA P-256 release signing public key (SPKI, matches UpdateCheckService.PinnedReleaseSpkiBase64).
pinned_release_pub_pem='-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErYEzEoZDVWkcoho4W1QsmIYFFKQ3
xxb5+oraqkYezPRkOMSy32PWNzkrzhvaZwsjsFn+Oi6X4/OjmE1T8xQVjQ==
-----END PUBLIC KEY-----'
scratch=''
prereq_tmp=''
package=''
mode='full'
install_blackbox=false
install_dkg=false
install_hooks=true
license_file=''
policy_file=''
blackbox_revision='6df9193f8ba1d0a7adb39701d67c59b560408f8d' # blackbox-v1.5.0

fail() {
    printf 'LockTier installer: %s\n' "$*" >&2
    exit 1
}

usage() {
    printf '%s\n' \
        'Usage: install-from-github.sh [--profile <full|partial|slim|ai-only|custom|enterprise>] [--full|--partial|--slim|--ai-only|--custom|--enterprise] [--license-file <path>] [--policy-file <path>]' \
        '  --profile <name>     Select a deployment profile (same as passing the matching flag below).' \
        '  --full (default)     Install all 13 layers ON: Firewall, Privacy DNS, Guard Block, Device Shield, LockTier Neural AI & AI agent hooks.' \
        '  --partial (--light)  Install all local shields + LockTier Neural AI without AI coding agent hooks.' \
        '  --slim               Personal Essentials: Firewall, Privacy DNS, Guard, Device Shield & Neural AI (Mini UI; upgrade to Full in Settings).' \
        '  --ai-only            AI Security Suite only (Gateway, DLP, MCP/Agent Guard, Vault & Neural AI; skips OS Firewall & Privacy DNS).' \
        '  --custom (--optional) Customize components (--with-blackbox|--with-dkg|--with-agent-hooks|--no-agent-hooks).' \
        '  --enterprise         Full suite + deploy /etc/locktier/license.key and/or /etc/locktier/managed-policy.json.'
}

provision_enterprise_unix_files() {
    if [[ -z $license_file && -z $policy_file ]]; then
        return 0
    fi
    # /etc/locktier is root-owned; refuse to follow a planted symlink or non-directory anyway.
    if [[ -L /etc/locktier || ( -e /etc/locktier && ! -d /etc/locktier ) ]]; then
        fail 'Refusing to deploy Enterprise files: /etc/locktier is a symlink or not a directory.'
    fi
    # Validate every source before writing anything, and prefix leading-dash names so they cannot be parsed as install options.
    local license_src='' policy_src=''
    if [[ -n $license_file ]]; then
        [[ -r $license_file && -f $license_file && ! -L $license_file ]] || fail "License file not readable, not found, or is a symlink: $license_file"
        license_src=$license_file
        [[ $license_src == /* ]] || license_src="./$license_src"
    fi
    if [[ -n $policy_file ]]; then
        [[ -r $policy_file && -f $policy_file && ! -L $policy_file ]] || fail "Managed policy file not readable, not found, or is a symlink: $policy_file"
        policy_src=$policy_file
        [[ $policy_src == /* ]] || policy_src="./$policy_src"
    fi
    if [[ $(uname -s) == Darwin ]]; then
        sudo install -d -m 0750 -o root -g wheel /etc/locktier
    else
        sudo groupadd --system locktier 2>/dev/null || true
        sudo install -d -m 0750 -o root -g locktier /etc/locktier
    fi
    [[ -d /etc/locktier && ! -L /etc/locktier ]] || fail 'Refusing to deploy Enterprise files: /etc/locktier is not a real directory.'
    if [[ -n $license_src ]]; then
        [[ ! -L /etc/locktier/license.key ]] || fail 'Refusing to overwrite symlinked /etc/locktier/license.key.'
        if [[ $(uname -s) == Darwin ]]; then
            sudo install -o root -g wheel -m 0640 "$license_src" /etc/locktier/license.key
        else
            sudo install -o root -g locktier -m 0640 "$license_src" /etc/locktier/license.key
        fi
        printf 'Deployed Enterprise license to /etc/locktier/license.key (0640)\n'
    fi
    if [[ -n $policy_src ]]; then
        [[ ! -L /etc/locktier/managed-policy.json ]] || fail 'Refusing to overwrite symlinked /etc/locktier/managed-policy.json.'
        if [[ $(uname -s) == Darwin ]]; then
            sudo install -o root -g wheel -m 0644 "$policy_src" /etc/locktier/managed-policy.json
        else
            sudo install -o root -g locktier -m 0644 "$policy_src" /etc/locktier/managed-policy.json
        fi
        printf 'Deployed Enterprise managed policy to /etc/locktier/managed-policy.json\n'
    fi
}

ensure_unix_prerequisites() {
    # Keep user-owned tool folders at the end: system tools must win against planted
    # curl/tar/shasum/sudo binaries while still allowing a user-installed Node/Python.
    export PATH="/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin:/opt/homebrew/opt/node@22/bin:/opt/homebrew/opt/python@3.12/bin:/usr/local/opt/node@22/bin:/usr/local/opt/python@3.12/bin:/Library/Frameworks/Python.framework/Versions/3.12/bin:$HOME/.local/nodejs/bin:$HOME/.local/bin:${PATH:-}"
    local os_name arch_name url sha tar_flags archive node_dir bin_dir py_pkg brew_bin=''
    local need_node=false need_git=false need_python=false node_major='' py_ver=''
    os_name=$(uname -s)
    arch_name=$(uname -m)

    if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
        need_node=true
    else
        node_major=$(node -p "process.versions.node.split('.')[0]" 2>/dev/null) || node_major=''
        case "$node_major" in
            20|22|24) ;;
            *) need_node=true ;;
        esac
    fi

    command -v git >/dev/null 2>&1 || need_git=true

    local py_cmd
    for py_cmd in python3.12 python3.13 python3.11 python3; do
        if command -v "$py_cmd" >/dev/null 2>&1; then
            py_ver=$("$py_cmd" -c "import sys, venv; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>/dev/null) || py_ver=''
            case "$py_ver" in
                3.11|3.12|3.13) break ;;
                *) py_ver='' ;;
            esac
        fi
    done
    [[ -n $py_ver ]] || need_python=true

    if ! $need_node && ! $need_git && ! $need_python; then
        return 0
    fi

    prereq_tmp=$(mktemp -d "${TMPDIR:-/tmp}/locktier-prereqs.XXXXXX")
    if $need_node; then
        if [[ $os_name == Darwin ]]; then
            if [[ $arch_name == arm64 ]]; then
                url='https://nodejs.org/dist/v22.23.5/node-v22.23.5-darwin-arm64.tar.gz'
                sha='e7131995759b61a0170b646010d2ad35a5d37b4cb0d471f3e8317eac6f742f3d'
            else
                url='https://nodejs.org/dist/v22.23.5/node-v22.23.5-darwin-x64.tar.gz'
                sha='c53383238206b9ae4db23c5d8a63645e2e753bec8ab51a49cc81939aa64e9422'
            fi
            tar_flags='-xzf'
        else
            if [[ $arch_name == aarch64 || $arch_name == arm64 ]]; then
                url='https://nodejs.org/dist/v22.23.5/node-v22.23.5-linux-arm64.tar.xz'
                sha='2babb9eb5264860d540849f4b064a6fbdebcdc323657d9d382ce23d313fd5e09'
            else
                url='https://nodejs.org/dist/v22.23.5/node-v22.23.5-linux-x64.tar.xz'
                sha='cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8'
            fi
            tar_flags='-xJf'
        fi
        printf 'Installing verified Node.js LTS v22.23.5...\n'
        archive="$prereq_tmp/node-lts.archive"
        curl -fsSL "$url" -o "$archive" || { rm -rf -- "$prereq_tmp"; fail 'Could not download Node.js LTS.'; }
        local actual_node
        if command -v shasum >/dev/null 2>&1; then
            actual_node=$(shasum -a 256 "$archive" | awk '{print $1}')
        else
            actual_node=$(sha256sum "$archive" | awk '{print $1}')
        fi
        [[ $(printf '%s' "$actual_node" | tr '[:upper:]' '[:lower:]') == "$sha" ]] || {
            rm -rf -- "$prereq_tmp"
            fail 'Node.js LTS SHA-256 verification failed.'
        }
        node_dir="$HOME/.local/nodejs"
        bin_dir="$HOME/.local/bin"
        rm -rf -- "$node_dir"
        mkdir -p "$node_dir" "$bin_dir"
        tar "$tar_flags" "$archive" -C "$node_dir" --strip-components=1
        ln -sf "$node_dir/bin/node" "$bin_dir/node"
        ln -sf "$node_dir/bin/npm" "$bin_dir/npm"
        ln -sf "$node_dir/bin/npx" "$bin_dir/npx"
    fi

    if $need_git || $need_python; then
        if [[ $os_name == Darwin ]]; then
            if [[ -x /opt/homebrew/bin/brew ]]; then
                brew_bin=/opt/homebrew/bin/brew
            elif [[ -x /usr/local/bin/brew ]]; then
                brew_bin=/usr/local/bin/brew
            fi
            if [[ -n $brew_bin ]]; then
                case "$brew_bin" in
                    /opt/homebrew/bin/brew) export PATH="${PATH}:/opt/homebrew/bin" ;;
                    /usr/local/bin/brew) export PATH="${PATH}:/usr/local/bin" ;;
                esac
                local -a brew_pkgs=()
                $need_git && brew_pkgs+=(git)
                $need_python && brew_pkgs+=(python@3.12)
                "$brew_bin" install "${brew_pkgs[@]}"
            else
                if $need_python; then
                    printf 'Installing verified Python 3.12.10...\n'
                    py_pkg="$prereq_tmp/python-3.12.10-macos11.pkg"
                    curl -fsSL 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-macos11.pkg' -o "$py_pkg" || {
                        rm -rf -- "$prereq_tmp"
                        fail 'Could not download Python 3.12.10 for macOS.'
                    }
                    local actual_py
                    actual_py=$(shasum -a 256 "$py_pkg" | awk '{print $1}')
                    [[ $(printf '%s' "$actual_py" | tr '[:upper:]' '[:lower:]') == '8373e58da4ea146b3eb1c1f9834f19a319440b6b679b06050b1f9ee3237aa8e4' ]] || {
                        rm -rf -- "$prereq_tmp"
                        fail 'Python 3.12.10 SHA-256 verification failed.'
                    }
                    sudo /usr/sbin/installer -pkg "$py_pkg" -target /
                fi
                if $need_git && ! command -v git >/dev/null 2>&1; then
                    xcode-select --install >/dev/null 2>&1 || true
                    command -v git >/dev/null 2>&1 || {
                        rm -rf -- "$prereq_tmp"
                        fail 'Finish installing Apple Command Line Tools (Git), then rerun setup.'
                    }
                fi
            fi
        else
            local -a sys_pkgs=()
            if command -v apt-get >/dev/null 2>&1; then
                $need_git && sys_pkgs+=(git)
                $need_python && sys_pkgs+=(python3 python3-venv python3-pip)
                sudo apt-get update && sudo apt-get install -y "${sys_pkgs[@]}"
            else
                rm -rf -- "$prereq_tmp"
                fail 'Desktop .deb prerequisites require apt-get (Ubuntu 24.04 amd64). For other Linux distros, install the headless CLI via scripts/install-cli.sh.'
            fi
        fi
    fi

    rm -rf -- "$prereq_tmp"
    prereq_tmp=''
}

install_agent_modules() (
    local desktop=$1 capability=$2 runtime parent lock checkout python stage='' launcher='' graph_status=''
    [[ -r $capability && $(<"$capability") == 1 ]] ||
        fail 'Agent module setup requires a newer LockTier package. Update LockTier first.'
    [[ $EUID -ne 0 ]] || fail 'Run Complete/Optional agent setup as your desktop user.'
    runtime=$("$desktop" --locktier-unix-agent-setup path) ||
        fail 'Could not locate the LockTier agent runtime directory.'
    [[ $runtime = /* && ! -L $runtime ]] ||
        fail 'The LockTier agent runtime directory is invalid.'
    parent=${runtime%/*}
    mkdir -p -- "$parent"
    lock="$parent/.locktier-complete.lock"
    mkdir "$lock" ||
        fail "Agent module setup is already running. If it was interrupted, remove the empty lock directory at $lock and retry."
    trap '[[ -z ${prereq_tmp:-} ]] || rm -rf -- "$prereq_tmp"; [[ -z $stage ]] || rm -rf -- "$stage"; [[ -z $launcher ]] || rm -f -- "$launcher"; rmdir -- "$lock"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    if $install_blackbox || $install_dkg; then
        if [[ ${allow_unverified_external_blackbox:-false} != true ]]; then
            fail 'Optional external Blackbox/DKG setup clones a third-party repository that is NOT covered by LockTier ECDSA release signatures. LockTier 13-layer Native Guard works without it. Re-run with --allow-unverified-external-blackbox only if you explicitly accept this external supply-chain dependency.'
        fi
        ensure_unix_prerequisites
        graph_status=$(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:9700/api/graph-status 2>/dev/null) || graph_status=''
        if [[ -x $runtime/locktier-blackbox-python ]] &&
            "$runtime/locktier-blackbox-python" -c 'import json, sys; from plugins.blackbox.guard import hooks; sys.exit(json.load(sys.stdin).get("node_reachable") is not True)' \
                <<< "$graph_status" >/dev/null 2>&1; then
            printf 'Using the existing LockTier-managed Blackbox runtime.\n'
        else
            command -v git >/dev/null || fail 'Install Git, then rerun setup.'
            if [[ -e $runtime ]]; then
                [[ -d $runtime/.git && $(git -C "$runtime" rev-parse HEAD) == "$blackbox_revision" ]] ||
                    fail 'An existing runtime has a different revision. Its Blackbox checkout was preserved.'
            else
                if [[ -n $graph_status || -x $HOME/.local/bin/blackbox ]] || command -v blackbox >/dev/null; then
                    fail 'Another Blackbox installation was found and preserved. LockTier only manages its own runtime.'
                fi
                stage=$(mktemp -d "$parent/.locktier-blackbox.XXXXXX")
            fi
            if [[ -n $stage ]]; then
                checkout="$stage/agent-blackbox"
                git init -q "$checkout"
                git -C "$checkout" fetch -q --depth 1 https://github.com/umanitek/agent-blackbox.git "$blackbox_revision"
                git -C "$checkout" checkout -q --detach FETCH_HEAD
                [[ $(git -C "$checkout" rev-parse HEAD) == "$blackbox_revision" ]] ||
                    fail 'Blackbox checkout did not match the pinned revision.'
                mv -n "$checkout" "$parent/"
                [[ ! -e $checkout ]] || fail 'Another Blackbox installation started. Retry setup.'
            fi
            sudo -k 2>/dev/null || true
            (
                cd "$runtime"
                BLACKBOX_SETUP_ONLY=false BLACKBOX_USE_EXISTING_HERMES=0 BLACKBOX_MODE=block \
                    BLACKBOX_HERMES_SETUP=never BLACKBOX_SYNC_MODE=wait \
                    bash scripts/blackbox-install.sh --store oxigraph
            ) || fail 'Core LockTier is installed. Blackbox/DKG setup did not finish. Fix the error above and rerun --complete.'

            python=$("$runtime/scripts/run-in-hermes-env" python3 -c \
                'import sys; from plugins.blackbox.guard import hooks; print(sys.executable)' | tail -n 1) ||
                fail 'Blackbox was installed, but its Python guard could not be loaded.'
            [[ $python = /* && -x $python ]] || fail 'Blackbox did not report a usable Python interpreter.'
            launcher=$(mktemp "$runtime/.locktier-python.XXXXXX")
            # Pin the interpreter selected by Hermes at setup time so a tool call does not trigger an env sync.
            printf '#!/bin/bash\nexport HERMES_HOME=%q\nexec %q "$@"\n' "${HERMES_HOME:-$HOME/.hermes}" "$python" > "$launcher"
            chmod 0700 "$launcher"
            [[ ! -d $runtime/locktier-blackbox-python ]] || fail 'The Blackbox interpreter launcher path is occupied.'
            mv -f "$launcher" "$runtime/locktier-blackbox-python"
            launcher=''
        fi
    fi

    if $install_hooks; then
        "$desktop" --locktier-unix-agent-setup refresh ||
            fail 'Agent setup finished, but LockTier could not refresh its agent hooks.'
    fi
    printf 'Agent module setup (%s) complete. Review each status inside LockTier.\n' "$mode"
)

download_package() {
    local pattern=$1 sha_command=$2 directory=${3:-${TMPDIR:-/tmp}}
    local actual expected entry name='' checksum
    local base_url=$release_url effective_url='' resolved_tag=''
    local signed_release_tag='' header_tag='' pkg_ver=''
    local raw_line line pub_pem sig_bin

    command -v openssl >/dev/null 2>&1 ||
        fail 'OpenSSL is required to verify the signed release checksums.'

    scratch=$(mktemp -d "$directory/.locktier-install.XXXXXX")
    trap 'rm -rf -- "$scratch"' EXIT

    # Resolve the concrete release tag first so SHA256SUMS.txt, SHA256SUMS.txt.sig, and the
    # package binary are all fetched from the same immutable tag URL (fail-closed).
    effective_url=$(curl -fsSL -I -o /dev/null -w '%{url_effective}' "$release_latest_page" 2>/dev/null) ||
        fail 'Could not resolve the latest release tag URL.'
    [[ $effective_url =~ ^https://github\.com/OpenDKG/LockTier/releases/tag/(v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?)$ ]] ||
        fail "Could not parse release tag from latest release redirect: $effective_url"
    resolved_tag=${BASH_REMATCH[1]}
    base_url="$release_download_base/$resolved_tag"

    # Releases publish one signed SHA256SUMS.txt (+ SHA256SUMS.txt.sig) for every platform.
    curl -fsSL "$base_url/SHA256SUMS.txt" -o "$scratch/SHA256SUMS.txt" ||
        fail 'Could not download SHA256SUMS.txt from the latest release.'
    curl -fsSL "$base_url/SHA256SUMS.txt.sig" -o "$scratch/SHA256SUMS.txt.sig" ||
        fail 'Could not download SHA256SUMS.txt.sig from the latest release.'

    pub_pem="$scratch/locktier-release.pub.pem"
    sig_bin="$scratch/SHA256SUMS.txt.sig.bin"
    printf '%s\n' "$pinned_release_pub_pem" > "$pub_pem"
    tr -d '\r\n\t ' < "$scratch/SHA256SUMS.txt.sig" | openssl base64 -d -A > "$sig_bin" 2>/dev/null ||
        fail 'Release SHA256SUMS.txt.sig is not valid base64.'
    [[ -s $sig_bin ]] || fail 'Release SHA256SUMS.txt.sig is empty.'
    openssl dgst -sha256 -verify "$pub_pem" -signature "$sig_bin" "$scratch/SHA256SUMS.txt" >/dev/null 2>&1 ||
        fail 'Release SHA256SUMS.txt failed ECDSA P-256 signature verification.'

    # Require a single signed '# locktier-release: v<version>' header before trusting any entry.
    while IFS= read -r raw_line || [[ -n $raw_line ]]; do
        line=${raw_line%$'\r'}
        if [[ $line =~ ^[[:space:]]*#[[:space:]]*locktier-release:[[:space:]]*([^[:space:]]+)[[:space:]]*$ ]]; then
            header_tag=${BASH_REMATCH[1]}
            [[ -z $signed_release_tag ]] ||
                fail 'Signed SHA256SUMS.txt contains a duplicate # locktier-release: header.'
            signed_release_tag=$header_tag
        fi
    done < "$scratch/SHA256SUMS.txt"

    [[ -n $signed_release_tag ]] ||
        fail 'Signed SHA256SUMS.txt is missing the required # locktier-release: v<version> header.'
    [[ $signed_release_tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?$ ]] ||
        fail "Signed SHA256SUMS.txt has an invalid release header: $signed_release_tag"
    if [[ $signed_release_tag != "$resolved_tag" ]]; then
        fail "Signed SHA256SUMS.txt release header ($signed_release_tag) does not match expected release ($resolved_tag)."
    fi

    while read -r checksum entry; do
        entry=${entry%$'\r'}
        entry=${entry#\*}
        if [[ $checksum =~ ^[[:xdigit:]]{64}$ && $entry =~ $pattern ]]; then
            [[ -z $name ]] || fail 'Multiple release packages match this platform.'
            name=$entry
            expected=$(printf '%s' "$checksum" | tr '[:upper:]' '[:lower:]')
        fi
    done < "$scratch/SHA256SUMS.txt"
    [[ -n $name ]] || fail 'The latest release has no verified package for this platform.'

    if [[ $name =~ ^locktier-firewall_([0-9]+\.[0-9]+\.[0-9]+) ]]; then
        pkg_ver=${BASH_REMATCH[1]}
    elif [[ $name =~ ^LockTier-([0-9]+\.[0-9]+\.[0-9]+)- ]]; then
        pkg_ver=${BASH_REMATCH[1]}
    else
        fail "Could not extract release version from package name: $name"
    fi
    if [[ ${signed_release_tag%%[-+]*} != "v$pkg_ver" ]]; then
        fail "Signed SHA256SUMS.txt release header ($signed_release_tag) does not match package version (v$pkg_ver)."
    fi

    package="$scratch/$name"
    curl -fsSL "$base_url/$name" -o "$package"
    if [[ $sha_command == shasum ]]; then
        actual=$(shasum -a 256 "$package")
    else
        actual=$(sha256sum "$package")
    fi
    [[ ${actual%% *} == "$expected" ]] || fail 'Package SHA-256 verification failed.'
}

install_linux() {
    if [[ ! -r /etc/os-release ]]; then
        fail 'The Linux Desktop .deb package requires Ubuntu 24.04 amd64. On other Linux distributions, use the standalone headless CLI installer: scripts/install-cli.sh'
    fi
    # This file describes the installed OS.
    source /etc/os-release
    if [[ ${ID:-} != ubuntu || ${VERSION_ID:-} != 24.04 || $(uname -m) != x86_64 ]]; then
        fail "The Linux Desktop .deb package requires Ubuntu 24.04 amd64 (detected: ${ID:-unknown} ${VERSION_ID:-unknown} $(uname -m)). For other Linux distros/architectures, use the standalone headless CLI installer: scripts/install-cli.sh"
    fi
    [[ $EUID -ne 0 ]] || fail 'Run this as your desktop user. The installer calls sudo for APT.'
    download_package '^locktier-firewall_[0-9]+\.[0-9]+\.[0-9]+(\+linux\.preview[0-9]+)?_amd64\.deb$' sha256sum
    # Stage only the verified .deb into an isolated _apt-readable directory instead of chmod a+rx on $scratch.
    deb_stage=$(mktemp -d /tmp/locktier-apt.XXXXXX)
    trap 'rm -rf -- "$deb_stage" "$scratch"' EXIT
    chmod 0755 "$deb_stage"
    local staged_deb="$deb_stage/$(basename "$package")"
    install -m 0644 "$package" "$staged_deb"
    if [[ $mode == 'ai-only' ]]; then
        # Pre-seed root-owned ai-only markers before APT runs postinst so locktierd is not installed/started.
        sudo groupadd --system locktier 2>/dev/null || true
        sudo install -d -m 0750 -o root -g locktier /etc/locktier
        local applied_utc
        applied_utc=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
        cat <<EOF | sudo tee /etc/locktier/install-profile.json >/dev/null
{
  "schemaVersion": 1,
  "profile": "ai-only",
  "appliedUtc": "${applied_utc}",
  "firewallShieldEnabled": false,
  "privacyShieldEnabled": false,
  "agentHooksInstalled": true,
  "neuralEnabled": true,
  "enterpriseProvisioned": false
}
EOF
        sudo chown root:locktier /etc/locktier/install-profile.json
        sudo chmod 0644 /etc/locktier/install-profile.json
        sudo touch /etc/locktier/ai-only
        sudo chown root:locktier /etc/locktier/ai-only
        sudo chmod 0644 /etc/locktier/ai-only
        sudo LOCKTIER_PROFILE=ai-only apt-get install -y "$staged_deb"
    else
        sudo apt-get install -y "$staged_deb"
    fi
    [[ -x /usr/bin/locktier-firewall ]] || fail 'The LockTier desktop launcher is missing.'
    provision_enterprise_unix_files
    /usr/bin/locktier-firewall --locktier-unix-agent-setup profile "$mode" >/dev/null 2>&1 || true
    if $install_blackbox || $install_dkg || $install_hooks; then
        install_agent_modules /usr/bin/locktier-firewall /usr/lib/locktier-firewall/locktier-unix-agent-setup
    fi
    nohup /usr/bin/locktier-firewall </dev/null >/dev/null 2>&1 &
}

version_lt() {
    local a=${1%%[-+]*} b=${2%%[-+]*}
    local -a pa pb
    local IFS=.
    read -ra pa <<< "$a"
    read -ra pb <<< "$b"
    local max=${#pa[@]}
    if (( ${#pb[@]} > max )); then
        max=${#pb[@]}
    fi
    local i va vb
    for ((i = 0; i < max; i++)); do
        va=${pa[i]:-0}
        vb=${pb[i]:-0}
        [[ $va =~ ^[0-9]+$ && $vb =~ ^[0-9]+$ ]] || return 1
        if ((10#$va < 10#$vb)); then
            return 0
        elif ((10#$va > 10#$vb)); then
            return 1
        fi
    done
    return 1
}

install_macos() {
    local arch_name mac_rid
    arch_name=$(uname -m)
    case "$arch_name" in
        arm64) mac_rid='osx-arm64' ;;
        x86_64) mac_rid='osx-x64' ;;
        *) fail "Unsupported macOS architecture: $arch_name" ;;
    esac
    # The system extension only activates from /Applications (see macos/README.md).
    local applications_dir='/Applications'
    local application="$applications_dir/LockTier.app"
    [[ -d $applications_dir && ! -L $applications_dir ]] ||
        fail '/Applications is missing or is a symbolic link.'
    [[ -w $applications_dir ]] ||
        fail 'This account cannot write to /Applications. Run the installer as an administrator account.'
    [[ ! -L $application ]] ||
        fail 'Refusing to overwrite or execute symlinked /Applications/LockTier.app.'
    download_package "^LockTier-[0-9]+\\.[0-9]+\\.[0-9]+-[0-9]+-${mac_rid}(-adhoc)?\\.zip$" shasum "$applications_dir"
    ditto -x -k "$package" "$scratch/unpacked"
    local bundle="$scratch/unpacked/LockTier.app"
    [[ -d $bundle && ! -L $bundle ]] || fail 'The downloaded app bundle is invalid or a symlink.'
    [[ -f $bundle/Contents/MacOS/LockTier && -x $bundle/Contents/MacOS/LockTier && ! -L $bundle/Contents/MacOS/LockTier ]] ||
        fail 'The downloaded app bundle is incomplete.'
    # Strip group/other write permissions so non-admin local accounts cannot tamper with the bundle.
    chmod -R go-w "$bundle"
    codesign --verify --deep --strict "$bundle"

    [[ ! -L $application ]] ||
        fail 'Refusing to overwrite symlinked /Applications/LockTier.app.'
    if [[ -d $application ]]; then
        local installed_ver='' new_ver='' backup="$scratch/LockTier.app.backup"
        installed_ver=$(plutil -extract CFBundleShortVersionString raw "$application/Contents/Info.plist" 2>/dev/null) || installed_ver=''
        new_ver=$(plutil -extract CFBundleShortVersionString raw "$bundle/Contents/Info.plist" 2>/dev/null) || new_ver=''
        if [[ -n $installed_ver && -n $new_ver && $installed_ver != "$new_ver" ]]; then
            if version_lt "$new_ver" "$installed_ver"; then
                fail "Cannot downgrade installed LockTier $installed_ver to older $new_ver."
            fi
        fi
        printf 'Updating LockTier in /Applications (v%s -> v%s)...\n' "${installed_ver:-unknown}" "${new_ver:-latest}"
        osascript -e 'tell application "LockTier" to quit' >/dev/null 2>&1 || true
        sleep 1
        pkill -x LockTier 2>/dev/null || true
        pkill -x locktier-neurald 2>/dev/null || true
        pkill -x membridged 2>/dev/null || true
        pkill -x membridge-mcp 2>/dev/null || true
        pkill -x LockTier.McpGuard 2>/dev/null || true
        [[ ! -L $application ]] || fail 'Refusing to replace symlinked /Applications/LockTier.app.'
        mv "$application" "$backup" || fail 'Could not stage existing /Applications/LockTier.app for update.'
        if ! mv "$bundle" "$application"; then
            mv "$backup" "$application" >/dev/null 2>&1 || true
            fail 'Could not replace /Applications/LockTier.app; previous version restored.'
        fi
    else
        # Unpacking on the destination filesystem makes the final move an atomic rename.
        mv -n "$bundle" "$applications_dir/"
        [[ ! -e $bundle ]] || fail 'The destination already exists.'
    fi

    [[ -d $application && ! -L $application && -d $application/Contents && ! -L $application/Contents && -d $application/Contents/MacOS && ! -L $application/Contents/MacOS && -f $application/Contents/MacOS/LockTier && -x $application/Contents/MacOS/LockTier && ! -L $application/Contents/MacOS/LockTier ]] ||
        fail 'Installed /Applications/LockTier.app failed post-install symlink and executable checks.'
    chmod -R go-w "$application"

    provision_enterprise_unix_files
    "$application/Contents/MacOS/LockTier" --locktier-unix-agent-setup profile "$mode" >/dev/null 2>&1 || true
    if $install_blackbox || $install_dkg || $install_hooks; then
        install_agent_modules "$application/Contents/MacOS/LockTier" "$application/Contents/Resources/locktier-unix-agent-setup"
    fi
    open "$application"
}

apply_profile() {
    case "$1" in
        full|complete)
            mode='full'
            install_blackbox=false
            install_dkg=false
            install_hooks=true
            ;;
        partial|light)
            mode='partial'
            install_blackbox=false
            install_dkg=false
            install_hooks=false
            ;;
        slim)
            mode='slim'
            install_blackbox=false
            install_dkg=false
            install_hooks=false
            ;;
        ai-only|ai-devsecops)
            mode='ai-only'
            install_blackbox=false
            install_dkg=false
            install_hooks=true
            ;;
        custom|optional)
            mode='custom'
            ;;
        enterprise)
            mode='enterprise'
            install_blackbox=false
            install_dkg=false
            install_hooks=true
            ;;
        *)
            fail "Unknown profile: $1 (expected full, partial, slim, ai-only, custom, or enterprise)."
            ;;
    esac
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile)
            [[ $# -ge 2 && -n $2 ]] || fail '--profile requires a profile name.'
            shift
            apply_profile "$1"
            ;;
        --profile=*)
            profile_name=${1#--profile=}
            [[ -n $profile_name ]] || fail '--profile requires a profile name.'
            apply_profile "$profile_name"
            ;;
        --complete|--full)
            mode='full'
            install_blackbox=false
            install_dkg=false
            install_hooks=true
            ;;
        --light|--partial|--no-hooks)
            mode='partial'
            install_blackbox=false
            install_dkg=false
            install_hooks=false
            ;;
        --slim)
            mode='slim'
            install_blackbox=false
            install_dkg=false
            install_hooks=false
            ;;
        --ai-only)
            mode='ai-only'
            install_blackbox=false
            install_dkg=false
            install_hooks=true
            ;;
        --enterprise)
            mode='enterprise'
            install_blackbox=false
            install_dkg=false
            install_hooks=true
            ;;
        --license-file)
            [[ $# -ge 2 ]] || fail '--license-file requires a file path.'
            shift
            license_file=$1
            mode='enterprise'
            ;;
        --license-file=*)
            license_file=${1#--license-file=}
            mode='enterprise'
            ;;
        --policy-file)
            [[ $# -ge 2 ]] || fail '--policy-file requires a file path.'
            shift
            policy_file=$1
            mode='enterprise'
            ;;
        --policy-file=*)
            policy_file=${1#--policy-file=}
            mode='enterprise'
            ;;
        --optional|--custom)
            mode='custom'
            ;;
        --with-blackbox)
            mode='custom'
            install_blackbox=true
            ;;
        --allow-unverified-external-blackbox)
            allow_unverified_external_blackbox=true
            ;;
        --no-blackbox)
            mode='custom'
            install_blackbox=false
            ;;
        --with-dkg)
            mode='custom'
            install_dkg=true
            ;;
        --no-dkg)
            mode='custom'
            install_dkg=false
            ;;
        --with-agent-hooks)
            mode='custom'
            install_hooks=true
            ;;
        --no-agent-hooks)
            mode='custom'
            install_hooks=false
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 1
            ;;
    esac
    shift
done

case "$(uname -s)" in
    Linux) install_linux ;;
    Darwin) install_macos ;;
    *) fail 'Use the Windows PowerShell command on Windows.' ;;
esac
