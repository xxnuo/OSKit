#!/usr/bin/env bash
set -euo pipefail

# Bootstrap an official GitHub Actions self-hosted runner inside an OSKit Linux image.
# Supports online download (with SHA-256 verification) or offline installation via --tarball.
#
# Usage:
#   ./bootstrap-actions-runner.sh [options]
#
# Options:
#   --version <ver>       GitHub Actions runner version (default: 2.323.0)
#   --arch <arch>         Target architecture: x64|amd64|arm64|aarch64 (default: auto)
#   --tarball <path>      Use local actions-runner tarball for offline builds
#   --sha256 <hex>        Expected SHA-256 digest of the runner tarball
#   --allow-unverified    Allow online download when no upstream checksum is available
#   --install-dir <dir>   Runner installation directory (default: /opt/actions-runner)
#   --user <name>         Non-root runner account (default: runner)
#   --cache-dir <dir>     L1 persistent toolchain cache mount root (default: /cache)
#   --work-dir <dir>      Default workspace directory (default: /workspace)
#   --skip-deps           Skip OS package installation
#   --print-url           Print resolved release archive URL and exit
#   -h, --help            Show this help

RUNNER_VERSION="${RUNNER_VERSION:-2.323.0}"
RUNNER_ARCH="${RUNNER_ARCH:-}"
TARBALL_PATH="${RUNNER_TARBALL:-}"
EXPECTED_SHA256="${RUNNER_SHA256:-}"
ALLOW_UNVERIFIED="${RUNNER_ALLOW_UNVERIFIED:-0}"
INSTALL_DIR="${RUNNER_INSTALL_DIR:-/opt/actions-runner}"
RUNNER_USER="${RUNNER_USER:-runner}"
CACHE_DIR="${RUNNER_CACHE_DIR:-/cache}"
WORK_DIR="${RUNNER_WORK_DIR:-/workspace}"
SKIP_DEPS=0
PRINT_URL=0
STAGING_DIR=""

usage() {
    sed -n '6,21p' "$0"
    exit 0
}

log() {
    printf '[oskit-runner-bootstrap] %s\n' "$*"
}

die() {
    printf '[oskit-runner-bootstrap] ERROR: %s\n' "$*" >&2
    exit 1
}

normalize_arch() {
    local raw="$1"
    case "${raw,,}" in
        x64|x86_64|amd64) printf 'x64' ;;
        arm64|aarch64) printf 'arm64' ;;
        *) die "unsupported architecture: ${raw} (expected x64/amd64 or arm64/aarch64)" ;;
    esac
}

sha256_of_file() {
    local path="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$path" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$path" | awk '{print tolower($1)}'
    else
        die "sha256sum or shasum is required to verify tarball integrity"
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
        --skip-deps) SKIP_DEPS=1; shift ;;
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

# Strip optional leading 'v' from version string.
RUNNER_VERSION="${RUNNER_VERSION#v}"
if [[ -z "$RUNNER_VERSION" ]]; then
    die "runner version must not be empty"
fi

ARCHIVE_NAME="actions-runner-linux-${RUNNER_ARCH}-${RUNNER_VERSION}.tar.gz"
DOWNLOAD_URL="https://github.com/actions/runner/releases/download/v${RUNNER_VERSION}/${ARCHIVE_NAME}"
RELEASE_API_URL="https://api.github.com/repos/actions/runner/releases/tags/v${RUNNER_VERSION}"
RELEASE_HTML_URL="https://github.com/actions/runner/releases/tag/v${RUNNER_VERSION}"

if [[ "$PRINT_URL" -eq 1 ]]; then
    printf '%s\n' "$DOWNLOAD_URL"
    exit 0
fi

install_core_deps() {
    local pkgs=(bash git curl ca-certificates tar gzip zstd jq)
    if command -v apt-get >/dev/null 2>&1; then
        log "installing core packages via apt-get"
        export DEBIAN_FRONTEND=noninteractive
        apt-get update
        apt-get install -y --no-install-recommends "${pkgs[@]}"
        apt-get clean
        rm -rf /var/lib/apt/lists/*
    elif command -v apk >/dev/null 2>&1; then
        log "installing core packages via apk"
        apk add --no-cache "${pkgs[@]}" shadow
    elif command -v dnf >/dev/null 2>&1; then
        log "installing core packages via dnf"
        dnf install -y "${pkgs[@]}" shadow-utils
        dnf clean all
    else
        log "warning: no supported package manager found; assuming core dependencies exist"
    fi
}

ensure_runner_user() {
    if id -u "$RUNNER_USER" >/dev/null 2>&1; then
        log "user '${RUNNER_USER}' already exists"
        return 0
    fi
    log "creating non-root user '${RUNNER_USER}'"
    if command -v useradd >/dev/null 2>&1; then
        useradd -m -d "/home/${RUNNER_USER}" -s /bin/bash "$RUNNER_USER"
    elif command -v adduser >/dev/null 2>&1; then
        adduser -D -h "/home/${RUNNER_USER}" -s /bin/bash "$RUNNER_USER"
    else
        die "cannot create user '${RUNNER_USER}': neither useradd nor adduser found"
    fi
}

fetch_upstream_sha256() {
    local digest=""
    if command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1; then
        digest="$(curl -fsSL -H 'Accept: application/vnd.github+json' "$RELEASE_API_URL" 2>/dev/null \
            | jq -r --arg name "$ARCHIVE_NAME" '
                (.assets // [])[] | select(.name == $name) | (.digest // empty)
            ' | head -n1 || true)"
        digest="${digest#sha256:}"
        if [[ "$digest" =~ ^[0-9a-fA-F]{64}$ ]]; then
            printf '%s' "${digest,,}"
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
            | grep -A 3 "BEGIN SHA linux-${RUNNER_ARCH}" \
            | grep -Eo '[0-9a-fA-F]{64}' | head -n1 || true)"
        if [[ "$digest" =~ ^[0-9a-fA-F]{64}$ ]]; then
            printf '%s' "${digest,,}"
            return 0
        fi
    fi
    return 1
}

write_cache_hooks() {
    install -d -m 0755 /opt/oskit-runner /tmp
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

write_entrypoint() {
    local entry_path="/usr/local/bin/oskit-runner-entrypoint"
    install -d -m 0755 /usr/local/bin
    cat > "$entry_path" <<EOF
#!/usr/bin/env bash
set -euo pipefail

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

# Ensure RunnerKit L2 cache preload hook and job hook exist in /tmp (survives tmpfs remounts).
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
    if [[ -s "\$HOOK_FILE" && "\${NODE_OPTIONS:-}" != *"\$HOOK_FILE"* ]]; then
        export NODE_OPTIONS="\${NODE_OPTIONS:+\${NODE_OPTIONS} }--require \${HOOK_FILE}"
    fi
    export ACTIONS_RUNNER_HOOK_JOB_STARTED="\${ACTIONS_RUNNER_HOOK_JOB_STARTED:-/tmp/rk-job-started.sh}"
fi

for sub in toolcache cargo rustup gradle gomod gocache pnpm npm sccache uv homebrew; do
    mkdir -p "\${RUNNER_CACHE_DIR}/\${sub}" 2>/dev/null || true
done

if [[ "\$(id -u)" -ne 0 ]]; then
    cd "\${RUNNER_INSTALL_DIR}"
    exec ./run.sh --jitconfig "\$JIT_CONFIG" "\${EXTRA_ARGS[@]}"
fi

if [[ "\$RUNNER_USER" == "root" ]]; then
    echo "[oskit-runner-entrypoint] ERROR: refusing to run actions runner as root" >&2
    exit 1
fi

if ! id -u "\$RUNNER_USER" >/dev/null 2>&1; then
    echo "[oskit-runner-entrypoint] ERROR: runner user '\$RUNNER_USER' does not exist" >&2
    exit 1
fi

# Ensure top-level L1 cache directories on freshly attached volumes are writable by RUNNER_USER.
chown "\${RUNNER_USER}:\${RUNNER_USER}" "\${RUNNER_CACHE_DIR}" 2>/dev/null || true
for sub in toolcache cargo rustup gradle gomod gocache pnpm npm sccache uv homebrew; do
    chown "\${RUNNER_USER}:\${RUNNER_USER}" "\${RUNNER_CACHE_DIR}/\${sub}" 2>/dev/null || true
done

# Pass JIT config via a short-lived 0600 file inside INSTALL_DIR (never /tmp)
# so special characters are safe and environment resets in su/runuser cannot drop it.
JIT_FILE="\$(mktemp "\${RUNNER_INSTALL_DIR}/.jitconfig.XXXXXX")"
chmod 0600 "\$JIT_FILE"
chown "\${RUNNER_USER}:\${RUNNER_USER}" "\$JIT_FILE"
printf '%s' "\$JIT_CONFIG" > "\$JIT_FILE"
unset JIT_CONFIG RUNNERKIT_JIT_CONFIG

RUNNER_HOME="\$(getent passwd "\$RUNNER_USER" 2>/dev/null | cut -d: -f6 || true)"
if [[ -z "\$RUNNER_HOME" || "\$RUNNER_HOME" == "/root" ]]; then
    RUNNER_HOME="/home/\${RUNNER_USER}"
fi
mkdir -p "\$RUNNER_HOME" 2>/dev/null || true
chown "\${RUNNER_USER}:\${RUNNER_USER}" "\$RUNNER_HOME" 2>/dev/null || true
export HOME="\$RUNNER_HOME"
export USER="\$RUNNER_USER"
export LOGNAME="\$RUNNER_USER"

RUN_SCRIPT='
set -euo pipefail
install_dir="\$1"
jit_file="\$2"
shift 2
jit_val="\$(cat "\$jit_file")"
rm -f "\$jit_file"
cd "\$install_dir"
exec ./run.sh --jitconfig "\$jit_val" "\$@"
'

if command -v runuser >/dev/null 2>&1; then
    exec runuser -p -u "\$RUNNER_USER" -- /bin/bash -c "\$RUN_SCRIPT" _ "\$RUNNER_INSTALL_DIR" "\$JIT_FILE" "\${EXTRA_ARGS[@]}"
elif command -v su >/dev/null 2>&1; then
    quoted_args=""
    for arg in "\$RUNNER_INSTALL_DIR" "\$JIT_FILE" "\${EXTRA_ARGS[@]}"; do
        printf -v quoted_args '%s %q' "\$quoted_args" "\$arg"
    done
    exec su -p -s /bin/bash "\$RUNNER_USER" -c "bash -c \$(printf '%q' "\$RUN_SCRIPT") _\${quoted_args}"
else
    rm -f "\$JIT_FILE"
    echo "[oskit-runner-entrypoint] ERROR: neither runuser nor su is available to drop privileges" >&2
    exit 1
fi
EOF
    chmod 0755 "$entry_path"
    log "installed entrypoint: ${entry_path}"
}

if [[ "$SKIP_DEPS" -eq 0 ]]; then
    install_core_deps
fi

ensure_runner_user

install -d -m 0755 "$INSTALL_DIR" "$WORK_DIR"
for sub in toolcache cargo rustup gradle gomod gocache pnpm npm sccache uv homebrew; do
    install -d -m 0755 "${CACHE_DIR}/${sub}" 2>/dev/null || true
done

# Keep staging directory inside INSTALL_DIR parent rather than /tmp.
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
    EXPECTED_SHA256="${EXPECTED_SHA256,,}"
    [[ "$EXPECTED_SHA256" =~ ^[0-9a-f]{64}$ ]] || die "invalid --sha256 digest: ${EXPECTED_SHA256}"
    ACTUAL_SHA256="$(sha256_of_file "$LOCAL_ARCHIVE")"
    if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
        die "sha256 mismatch for ${LOCAL_ARCHIVE}: expected ${EXPECTED_SHA256}, got ${ACTUAL_SHA256}"
    fi
    log "verified sha256: ${ACTUAL_SHA256}"
fi

log "extracting ${ARCHIVE_NAME} into ${INSTALL_DIR}"
tar -xzf "$LOCAL_ARCHIVE" -C "$INSTALL_DIR"

if [[ "$SKIP_DEPS" -eq 0 && -x "${INSTALL_DIR}/bin/installdependencies.sh" ]] && command -v apt-get >/dev/null 2>&1; then
    log "installing runner runtime dependencies via bin/installdependencies.sh"
    bash "${INSTALL_DIR}/bin/installdependencies.sh" || \
        log "warning: bin/installdependencies.sh exited non-zero; verify .NET runtime libs"
fi

chown -R "${RUNNER_USER}:${RUNNER_USER}" "$INSTALL_DIR" "$WORK_DIR"
chown -R "${RUNNER_USER}:${RUNNER_USER}" "$CACHE_DIR" 2>/dev/null || true

write_cache_hooks
write_entrypoint
log "GitHub Actions runner v${RUNNER_VERSION} (${RUNNER_ARCH}) ready in ${INSTALL_DIR}"
