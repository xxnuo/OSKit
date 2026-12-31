#!/usr/bin/env bash
set -euo pipefail

# Bootstrap an official GitHub Actions self-hosted runner inside an OSKit macOS image.
# Compatible with macOS system Bash 3.2; supports osx-arm64 and osx-x64 online/offline builds.
#
# Usage:
#   ./bootstrap-actions-runner-macos.sh [options]
#
# Options:
#   --version <ver>          GitHub Actions runner version (default: 2.323.0)
#   --arch <arch>            Target architecture: arm64|aarch64|x64|amd64|x86_64 (default: auto)
#   --tarball <path>         Use local actions-runner-osx-*.tar.gz for offline builds
#   --sha256 <hex>           Expected SHA-256 digest of the runner tarball
#   --allow-unverified       Allow online download when no upstream checksum is available
#   --install-dir <dir>      Runner installation directory (default: /opt/actions-runner)
#   --user <name>            Non-root runner account (default: runner)
#   --cache-dir <dir>        L1 persistent toolchain cache mount root (default: /cache)
#   --work-dir <dir>         Default workspace directory (default: /workspace)
#   --install-launchdaemon   Also install /Library/LaunchDaemons/io.oskit.actions-runner.plist
#   --print-url              Print resolved release archive URL and exit
#   -h, --help               Show this help

RUNNER_VERSION="${RUNNER_VERSION:-2.323.0}"
RUNNER_ARCH="${RUNNER_ARCH:-}"
TARBALL_PATH="${RUNNER_TARBALL:-}"
EXPECTED_SHA256="${RUNNER_SHA256:-}"
ALLOW_UNVERIFIED="${RUNNER_ALLOW_UNVERIFIED:-0}"
INSTALL_DIR="${RUNNER_INSTALL_DIR:-/opt/actions-runner}"
RUNNER_USER="${RUNNER_USER:-runner}"
CACHE_DIR="${RUNNER_CACHE_DIR:-/cache}"
WORK_DIR="${RUNNER_WORK_DIR:-/workspace}"
INSTALL_LAUNCHDAEMON=0
PRINT_URL=0
STAGING_DIR=""

usage() {
    sed -n '6,21p' "$0"
    exit 0
}

log() {
    printf '[oskit-runner-macos] %s\n' "$*"
}

die() {
    printf '[oskit-runner-macos] ERROR: %s\n' "$*" >&2
    exit 1
}

to_lower() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

normalize_arch() {
    local lowered
    lowered="$(to_lower "$1")"
    case "$lowered" in
        arm64|aarch64|osx-arm64) printf 'arm64' ;;
        x64|x86_64|amd64|osx-x64) printf 'x64' ;;
        *) die "unsupported architecture: $1 (expected arm64/aarch64 or x64/amd64)" ;;
    esac
}

sha256_of_file() {
    local path="$1"
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$path" | awk '{print tolower($1)}'
    elif command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$path" | awk '{print tolower($1)}'
    else
        die "shasum or sha256sum is required to verify tarball integrity"
    fi
}

cleanup() {
    if [[ -n "$STAGING_DIR" && -d "$STAGING_DIR" ]]; then
        rm -rf "$STAGING_DIR"
    fi
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) RUNNER_VERSION="$2"; shift 2 ;;
        --arch) RUNNER_ARCH="$2"; shift 2 ;;
        --tarball) TARBALL_PATH="$2"; shift 2 ;;
        --sha256) EXPECTED_SHA256="$2"; shift 2 ;;
        --allow-unverified) ALLOW_UNVERIFIED=1; shift ;;
        --install-dir) INSTALL_DIR="$2"; shift 2 ;;
        --user) RUNNER_USER="$2"; shift 2 ;;
        --cache-dir) CACHE_DIR="$2"; shift 2 ;;
        --work-dir) WORK_DIR="$2"; shift 2 ;;
        --install-launchdaemon) INSTALL_LAUNCHDAEMON=1; shift ;;
        --print-url) PRINT_URL=1; shift ;;
        -h|--help) usage ;;
        *) die "unknown option: $1" ;;
    esac
done

if [[ -z "$RUNNER_ARCH" ]]; then
    RUNNER_ARCH="$(normalize_arch "$(uname -m)")"
else
    RUNNER_ARCH="$(normalize_arch "$RUNNER_ARCH")"
fi

RUNNER_VERSION="${RUNNER_VERSION#v}"
if [[ -z "$RUNNER_VERSION" ]]; then
    die "runner version must not be empty"
fi

ARCHIVE_NAME="actions-runner-osx-${RUNNER_ARCH}-${RUNNER_VERSION}.tar.gz"
DOWNLOAD_URL="https://github.com/actions/runner/releases/download/v${RUNNER_VERSION}/${ARCHIVE_NAME}"
RELEASE_API_URL="https://api.github.com/repos/actions/runner/releases/tags/v${RUNNER_VERSION}"
RELEASE_HTML_URL="https://github.com/actions/runner/releases/tag/v${RUNNER_VERSION}"

if [[ "$PRINT_URL" -eq 1 ]]; then
    printf '%s\n' "$DOWNLOAD_URL"
    exit 0
fi

ensure_runner_user_macos() {
    if id -u "$RUNNER_USER" >/dev/null 2>&1; then
        log "user '${RUNNER_USER}' already exists"
        return 0
    fi
    log "creating non-root macOS user '${RUNNER_USER}'"
    if command -v sysadminctl >/dev/null 2>&1; then
        sysadminctl -addUser "$RUNNER_USER" \
            -fullName "OSKit GitHub Actions Runner" \
            -home "/Users/${RUNNER_USER}" \
            -shell /bin/bash >/dev/null 2>&1 || true
    fi
    if ! id -u "$RUNNER_USER" >/dev/null 2>&1 && command -v dscl >/dev/null 2>&1; then
        local max_uid next_uid
        max_uid="$(dscl . -list /Users UniqueID 2>/dev/null | awk '{print $2}' | sort -n | tail -n1)"
        next_uid=$(( ${max_uid:-500} + 1 ))
        if [[ "$next_uid" -lt 501 ]]; then
            next_uid=501
        fi
        dscl . -create "/Users/${RUNNER_USER}"
        dscl . -create "/Users/${RUNNER_USER}" UserShell /bin/bash
        dscl . -create "/Users/${RUNNER_USER}" RealName "OSKit GitHub Actions Runner"
        dscl . -create "/Users/${RUNNER_USER}" UniqueID "$next_uid"
        dscl . -create "/Users/${RUNNER_USER}" PrimaryGroupID 20
        dscl . -create "/Users/${RUNNER_USER}" NFSHomeDirectory "/Users/${RUNNER_USER}"
        if command -v createhomedir >/dev/null 2>&1; then
            createhomedir -c -u "$RUNNER_USER" >/dev/null 2>&1 || true
        fi
    fi
    if ! id -u "$RUNNER_USER" >/dev/null 2>&1; then
        die "failed to create macOS user '${RUNNER_USER}'"
    fi
    mkdir -p "/Users/${RUNNER_USER}"
    chown "${RUNNER_USER}:staff" "/Users/${RUNNER_USER}" 2>/dev/null || true
}

fetch_upstream_sha256() {
    local digest=""
    if command -v curl >/dev/null 2>&1 && command -v plutil >/dev/null 2>&1; then
        :
    fi
    if command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1; then
        digest="$(curl -fsSL -H 'Accept: application/vnd.github+json' "$RELEASE_API_URL" 2>/dev/null \
            | jq -r --arg name "$ARCHIVE_NAME" '
                (.assets // [])[] | select(.name == $name) | (.digest // empty)
            ' | head -n1 || true)"
        digest="${digest#sha256:}"
        if [[ "$digest" =~ ^[0-9a-fA-F]{64}$ ]]; then
            to_lower "$digest"
            return 0
        fi
        digest="$(curl -fsSL -H 'Accept: application/vnd.github+json' "$RELEASE_API_URL" 2>/dev/null \
            | jq -r '.body // empty' \
            | grep -Eo "[0-9a-fA-F]{64}[[:space:]]+${ARCHIVE_NAME}" \
            | awk '{print tolower($1)}' | head -n1 || true)"
        if [[ "$digest" =~ ^[0-9a-fA-F]{64}$ ]]; then
            printf '%s' "$digest"
            return 0
        fi
    fi
    if command -v curl >/dev/null 2>&1; then
        digest="$(curl -fsSL "$RELEASE_HTML_URL" 2>/dev/null \
            | grep -A 3 "BEGIN SHA osx-${RUNNER_ARCH}" \
            | grep -Eo '[0-9a-fA-F]{64}' | head -n1 || true)"
        if [[ "$digest" =~ ^[0-9a-fA-F]{64}$ ]]; then
            to_lower "$digest"
            return 0
        fi
    fi
    return 1
}

write_cache_hooks() {
    mkdir -p /opt/oskit-runner /tmp
    chmod 0755 /opt/oskit-runner
    cat > /opt/oskit-runner/cache-redirect.cjs <<'EOF'
'use strict';
try {
  const u = process.env.RUNNERKIT_CACHE_URL;
  if (u) {
    const normalized = u.endsWith('/') ? u : u + '/';
    process.env.ACTIONS_CACHE_URL = normalized;
    process.env.ACTIONS_RESULTS_URL = normalized;
    if (process.env.RUNNERKIT_CACHE_TOKEN) {
      process.env.ACTIONS_RUNTIME_TOKEN = process.env.RUNNERKIT_CACHE_TOKEN;
    }
    if (process.env.ACTIONS_CACHE_SERVICE_V2 === undefined) {
      process.env.ACTIONS_CACHE_SERVICE_V2 = 'True';
    }
  }
} catch (_) {}
EOF
    chmod 0644 /opt/oskit-runner/cache-redirect.cjs
    cp -f /opt/oskit-runner/cache-redirect.cjs /tmp/rk-cache-hook.cjs
    chmod 0644 /tmp/rk-cache-hook.cjs

    cat > /opt/oskit-runner/job-started-hook.sh <<'EOF'
#!/usr/bin/env sh
if [ -n "${RUNNERKIT_CACHE_URL:-}" ] && [ -n "${GITHUB_ENV:-}" ]; then
  printf 'RUNNERKIT_CACHE_URL=%s\n' "$RUNNERKIT_CACHE_URL" >> "$GITHUB_ENV" 2>/dev/null || true
fi
exit 0
EOF
    chmod 0755 /opt/oskit-runner/job-started-hook.sh
    cp -f /opt/oskit-runner/job-started-hook.sh /tmp/rk-job-started.sh
    chmod 0755 /tmp/rk-job-started.sh
    log "installed RunnerKit L2 cache preload & job hooks in /opt/oskit-runner"
}

write_launchdaemon_plist() {
    local plist_stage="/opt/oskit-runner/io.oskit.actions-runner.plist"
    cat > "$plist_stage" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.oskit.actions-runner</string>
    <key>UserName</key>
    <string>${RUNNER_USER}</string>
    <key>WorkingDirectory</key>
    <string>${INSTALL_DIR}</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/oskit-runner-entrypoint</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>RUNNER_INSTALL_DIR</key>
        <string>${INSTALL_DIR}</string>
        <key>RUNNER_CACHE_DIR</key>
        <string>${CACHE_DIR}</string>
        <key>RUNNER_TOOL_CACHE</key>
        <string>${CACHE_DIR}/toolcache</string>
        <key>CARGO_HOME</key>
        <string>${CACHE_DIR}/cargo</string>
        <key>RUSTUP_HOME</key>
        <string>${CACHE_DIR}/rustup</string>
        <key>HOMEBREW_CACHE</key>
        <string>${CACHE_DIR}/homebrew</string>
        <key>ACTIONS_RUNNER_HOOK_JOB_STARTED</key>
        <string>/opt/oskit-runner/job-started-hook.sh</string>
    </dict>
    <key>RunAtLoad</key>
    <false/>
</dict>
</plist>
EOF
    chmod 0644 "$plist_stage"
    if [[ "$INSTALL_LAUNCHDAEMON" -eq 1 ]]; then
        mkdir -p /Library/LaunchDaemons
        cp -f "$plist_stage" /Library/LaunchDaemons/io.oskit.actions-runner.plist
        chown root:wheel /Library/LaunchDaemons/io.oskit.actions-runner.plist 2>/dev/null || true
        chmod 0644 /Library/LaunchDaemons/io.oskit.actions-runner.plist
        log "installed LaunchDaemon template: /Library/LaunchDaemons/io.oskit.actions-runner.plist"
    fi
}

write_entrypoint() {
    local entry_path="/usr/local/bin/oskit-runner-entrypoint"
    mkdir -p /usr/local/bin
    chmod 0755 /usr/local/bin
    cat > "$entry_path" <<EOF
#!/usr/bin/env bash
set -euo pipefail

if [[ "\$(id -u)" -eq 0 ]]; then
    if [[ -x /usr/local/bin/oskit-macos-dns-sync ]]; then
        /usr/local/bin/oskit-macos-dns-sync || true
    fi
    if ! grep -q 'host\.oskit\.internal' /etc/hosts 2>/dev/null; then
        printf '\n10.88.0.2\thost.oskit.internal\n' >> /etc/hosts 2>/dev/null || true
    fi
fi

RUNNER_INSTALL_DIR="\${RUNNER_INSTALL_DIR:-${INSTALL_DIR}}"
RUNNER_USER="\${RUNNER_USER:-${RUNNER_USER}}"
RUNNER_CACHE_DIR="\${RUNNER_CACHE_DIR:-${CACHE_DIR}}"
JIT_CONFIG="\${RUNNERKIT_JIT_CONFIG:-}"
EXTRA_ARGS=()

while [[ \$# -gt 0 ]]; do
    case "\$1" in
        --jitconfig)
            if [[ \$# -lt 2 ]]; then
                echo "[oskit-runner-entrypoint] ERROR: --jitconfig requires a value" >&2
                exit 2
            fi
            JIT_CONFIG="\$2"
            shift 2
            ;;
        --jitconfig=*)
            JIT_CONFIG="\${1#--jitconfig=}"
            shift
            ;;
        *)
            EXTRA_ARGS+=("\$1")
            shift
            ;;
    esac
done

if [[ -z "\$JIT_CONFIG" ]]; then
    echo "[oskit-runner-entrypoint] ERROR: missing --jitconfig or RUNNERKIT_JIT_CONFIG" >&2
    exit 2
fi

if [[ ! -x "\${RUNNER_INSTALL_DIR}/run.sh" ]]; then
    echo "[oskit-runner-entrypoint] ERROR: \${RUNNER_INSTALL_DIR}/run.sh not found or not executable" >&2
    exit 1
fi

if [[ ! -s /tmp/rk-cache-hook.cjs && -f /opt/oskit-runner/cache-redirect.cjs ]]; then
    cp -f /opt/oskit-runner/cache-redirect.cjs /tmp/rk-cache-hook.cjs 2>/dev/null || true
    chmod 0644 /tmp/rk-cache-hook.cjs 2>/dev/null || true
fi
if [[ ! -x /tmp/rk-job-started.sh && -f /opt/oskit-runner/job-started-hook.sh ]]; then
    cp -f /opt/oskit-runner/job-started-hook.sh /tmp/rk-job-started.sh 2>/dev/null || true
    chmod 0755 /tmp/rk-job-started.sh 2>/dev/null || true
fi
if [[ -n "\${RUNNERKIT_CACHE_URL:-}" ]]; then
    HOOK_FILE="/tmp/rk-cache-hook.cjs"
    [[ -s "\$HOOK_FILE" ]] || HOOK_FILE="/opt/oskit-runner/cache-redirect.cjs"
    case "\${NODE_OPTIONS:-}" in
        *"\$HOOK_FILE"*) ;;
        "") export NODE_OPTIONS="--require \${HOOK_FILE}" ;;
        *) export NODE_OPTIONS="\${NODE_OPTIONS} --require \${HOOK_FILE}" ;;
    esac
    export ACTIONS_RUNNER_HOOK_JOB_STARTED="\${ACTIONS_RUNNER_HOOK_JOB_STARTED:-/tmp/rk-job-started.sh}"
fi

for sub in toolcache cargo rustup gradle gomod gocache pnpm npm sccache uv homebrew; do
    mkdir -p "\${RUNNER_CACHE_DIR}/\${sub}" 2>/dev/null || true
done

if [[ "\$(id -u)" -ne 0 ]]; then
    cd "\${RUNNER_INSTALL_DIR}"
    if [[ \${#EXTRA_ARGS[@]} -gt 0 ]]; then
        exec ./run.sh --jitconfig "\$JIT_CONFIG" "\${EXTRA_ARGS[@]}"
    else
        exec ./run.sh --jitconfig "\$JIT_CONFIG"
    fi
fi

if [[ "\$RUNNER_USER" == "root" ]]; then
    echo "[oskit-runner-entrypoint] ERROR: refusing to run actions runner as root" >&2
    exit 1
fi

if ! id -u "\$RUNNER_USER" >/dev/null 2>&1; then
    echo "[oskit-runner-entrypoint] ERROR: runner user '\$RUNNER_USER' does not exist" >&2
    exit 1
fi

RUNNER_GROUP="\$(id -gn "\$RUNNER_USER" 2>/dev/null || printf 'staff')"
chown -H "\${RUNNER_USER}:\${RUNNER_GROUP}" "\${RUNNER_CACHE_DIR}/" 2>/dev/null || true
for sub in toolcache cargo rustup gradle gomod gocache pnpm npm sccache uv homebrew; do
    chown -H "\${RUNNER_USER}:\${RUNNER_GROUP}" "\${RUNNER_CACHE_DIR}/\${sub}" 2>/dev/null || true
done

JIT_FILE="\$(mktemp "\${RUNNER_INSTALL_DIR}/.jitconfig.XXXXXX")"
chmod 0600 "\$JIT_FILE"
chown "\${RUNNER_USER}:\${RUNNER_GROUP}" "\$JIT_FILE"
printf '%s' "\$JIT_CONFIG" > "\$JIT_FILE"
unset JIT_CONFIG RUNNERKIT_JIT_CONFIG

export HOME="/Users/\${RUNNER_USER}"
export USER="\${RUNNER_USER}"
export LOGNAME="\${RUNNER_USER}"

RUN_SCRIPT='
set -euo pipefail
install_dir="\$1"
jit_file="\$2"
shift 2
export PATH="/cache/cargo/bin:/cache/pnpm:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/Library/Developer/CommandLineTools/usr/bin:\${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}"
if [[ -n "\${RUNNERKIT_CACHE_URL:-}" ]]; then
    hook_file="/tmp/rk-cache-hook.cjs"
    [[ -s "\$hook_file" ]] || hook_file="/opt/oskit-runner/cache-redirect.cjs"
    case "\${NODE_OPTIONS:-}" in
        *"\$hook_file"*) ;;
        "") export NODE_OPTIONS="--require \${hook_file}" ;;
        *) export NODE_OPTIONS="\${NODE_OPTIONS} --require \${hook_file}" ;;
    esac
fi
jit_val="\$(cat "\$jit_file")"
rm -f "\$jit_file"
cd "\$install_dir"
exec ./run.sh --jitconfig "\$jit_val" "\$@"
'

if command -v sudo >/dev/null 2>&1; then
    if [[ \${#EXTRA_ARGS[@]} -gt 0 ]]; then
        exec sudo -E -u "\$RUNNER_USER" /bin/bash -c "\$RUN_SCRIPT" _ "\$RUNNER_INSTALL_DIR" "\$JIT_FILE" "\${EXTRA_ARGS[@]}"
    else
        exec sudo -E -u "\$RUNNER_USER" /bin/bash -c "\$RUN_SCRIPT" _ "\$RUNNER_INSTALL_DIR" "\$JIT_FILE"
    fi
elif command -v su >/dev/null 2>&1; then
    quoted_args=""
    if [[ \${#EXTRA_ARGS[@]} -gt 0 ]]; then
        for arg in "\$RUNNER_INSTALL_DIR" "\$JIT_FILE" "\${EXTRA_ARGS[@]}"; do
            printf -v quoted_args '%s %q' "\$quoted_args" "\$arg"
        done
    else
        for arg in "\$RUNNER_INSTALL_DIR" "\$JIT_FILE"; do
            printf -v quoted_args '%s %q' "\$quoted_args" "\$arg"
        done
    fi
    exec su -m "\$RUNNER_USER" -c "/bin/bash -c \$(printf '%q' "\$RUN_SCRIPT") _\${quoted_args}"
else
    rm -f "\$JIT_FILE"
    echo "[oskit-runner-entrypoint] ERROR: neither sudo nor su is available to drop privileges" >&2
    exit 1
fi
EOF
    chmod 0755 "$entry_path"
    log "installed entrypoint: ${entry_path}"
}

ensure_macos_synthetic_root_dirs() {
    local changed=0 p top data_target
    if [[ ! -d /System/Volumes/Data ]]; then
        return 0
    fi
    for p in "$@"; do
        [[ "$p" == /* ]] || continue
        top="${p#/}"
        top="${top%%/*}"
        [[ -n "$top" ]] || continue
        if [[ ! -e "/${top}" && ! -L "/${top}" ]]; then
            data_target="/System/Volumes/Data/${top}"
            mkdir -p "$data_target"
            chmod 0755 "$data_target"
            touch /etc/synthetic.conf
            chmod 0644 /etc/synthetic.conf
            chown root:wheel /etc/synthetic.conf 2>/dev/null || true
            if ! awk -F '\t' -v k="$top" '$1 == k {found=1} END {exit !found}' /etc/synthetic.conf 2>/dev/null; then
                printf '%s\tSystem/Volumes/Data/%s\n' "$top" "$top" >> /etc/synthetic.conf
            fi
            changed=1
        fi
    done
    if [[ "$changed" -eq 1 && -x /System/Library/Filesystems/apfs.fs/Contents/Resources/apfs.util ]]; then
        /System/Library/Filesystems/apfs.fs/Contents/Resources/apfs.util -t >/dev/null 2>&1 || true
    fi
}

ensure_runner_user_macos
ensure_macos_synthetic_root_dirs "$INSTALL_DIR" "$WORK_DIR" "$CACHE_DIR"

mkdir -p "$INSTALL_DIR" "$WORK_DIR" "$CACHE_DIR"
chmod 0755 "${INSTALL_DIR}/" "${WORK_DIR}/" "${CACHE_DIR}/"
for sub in toolcache cargo rustup gradle gomod gocache pnpm npm sccache uv homebrew; do
    mkdir -p "${CACHE_DIR}/${sub}" 2>/dev/null || true
done

STAGING_PARENT="$(dirname "$INSTALL_DIR")"
mkdir -p "$STAGING_PARENT"
STAGING_DIR="$(mktemp -d "${STAGING_PARENT}/.oskit-runner-stage-XXXXXX")"

LOCAL_ARCHIVE=""
if [[ -n "$TARBALL_PATH" ]]; then
    [[ -f "$TARBALL_PATH" ]] || die "local tarball not found: ${TARBALL_PATH}"
    LOCAL_ARCHIVE="$TARBALL_PATH"
    log "using local runner tarball: ${LOCAL_ARCHIVE}"
    if [[ -z "$EXPECTED_SHA256" && -f "${TARBALL_PATH}.sha256" ]]; then
        EXPECTED_SHA256="$(awk '{print tolower($1)}' "${TARBALL_PATH}.sha256" | head -n1)"
    fi
else
    if [[ "$(id -u)" -eq 0 && -x /usr/local/bin/oskit-macos-dns-sync ]]; then
        /usr/local/bin/oskit-macos-dns-sync || true
    fi
    LOCAL_ARCHIVE="${STAGING_DIR}/${ARCHIVE_NAME}"
    log "downloading ${DOWNLOAD_URL}"
    curl -fsSL --retry 3 --retry-delay 2 -o "$LOCAL_ARCHIVE" "$DOWNLOAD_URL"
    if [[ -z "$EXPECTED_SHA256" ]]; then
        if EXPECTED_SHA256="$(fetch_upstream_sha256)"; then
            log "resolved upstream sha256: ${EXPECTED_SHA256}"
        elif [[ "$ALLOW_UNVERIFIED" -eq 1 ]]; then
            log "warning: upstream sha256 unavailable; continuing due to --allow-unverified"
        else
            die "could not resolve upstream sha256 for ${ARCHIVE_NAME}; pass --sha256 or --allow-unverified"
        fi
    fi
fi

if [[ -n "$EXPECTED_SHA256" ]]; then
    EXPECTED_SHA256="$(to_lower "$EXPECTED_SHA256")"
    [[ "$EXPECTED_SHA256" =~ ^[0-9a-f]{64}$ ]] || die "invalid --sha256 digest: ${EXPECTED_SHA256}"
    ACTUAL_SHA256="$(sha256_of_file "$LOCAL_ARCHIVE")"
    if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
        die "sha256 mismatch for ${LOCAL_ARCHIVE}: expected ${EXPECTED_SHA256}, got ${ACTUAL_SHA256}"
    fi
    log "verified sha256: ${ACTUAL_SHA256}"
fi

log "extracting ${ARCHIVE_NAME} into ${INSTALL_DIR}"
tar -xzf "$LOCAL_ARCHIVE" -C "$INSTALL_DIR"
if command -v xattr >/dev/null 2>&1; then
    xattr -dr com.apple.quarantine "$INSTALL_DIR" 2>/dev/null || true
fi

RUNNER_GROUP="$(id -gn "$RUNNER_USER" 2>/dev/null || printf 'staff')"
chown -RH "${RUNNER_USER}:${RUNNER_GROUP}" "${INSTALL_DIR}/" "${WORK_DIR}/"
chown -RH "${RUNNER_USER}:${RUNNER_GROUP}" "${CACHE_DIR}/" 2>/dev/null || true

write_cache_hooks
write_entrypoint
write_launchdaemon_plist
log "GitHub Actions runner v${RUNNER_VERSION} (osx-${RUNNER_ARCH}) ready in ${INSTALL_DIR}"
