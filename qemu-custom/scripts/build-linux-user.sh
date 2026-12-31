#!/usr/bin/env bash
# Build zero-dependency static musl QEMU linux-user translators for OSKit Tier 2
# (4KB Linux 6.18 microVM + binfmt_misc fix_binary userspace translation):
#   - On x86_64 host:  aarch64-linux-user -> share/tier2/oskit-user-aarch64
#   - On aarch64 host: x86_64-linux-user  -> share/tier2/oskit-user-x86_64
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CUSTOM_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OSKIT_ROOT="$(cd "$CUSTOM_DIR/.." && pwd)"
QEMU_SRC="${QEMU_SRC:-$OSKIT_ROOT/QEMU}"

export TMPDIR="${OSKIT_TMPDIR:-$OSKIT_ROOT/.tmp/tmp}"
export TEMP="$TMPDIR"
export TMP="$TMPDIR"

MODE="auto"
BUILD_ROOT="${BUILD_ROOT:-$OSKIT_ROOT/.tmp/qemu-build}"
RUNTIME_DIR="${RUNTIME_DIR:-$OSKIT_ROOT/.tmp/runtime}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 8)}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --static) MODE="static"; shift ;;
        --internal-alpine-static) MODE="internal-alpine-static"; shift ;;
        --build-dir=*) BUILD_ROOT="${1#*=}"; shift ;;
        --out-dir=*) RUNTIME_DIR="${1#*=}"; shift ;;
        *) echo "[build-linux-user] Unknown argument: $1" >&2; exit 1 ;;
    esac
done

mkdir -p "$TMPDIR" "$BUILD_ROOT" "$RUNTIME_DIR/share/tier2"

is_musl_host() {
    ldd --version 2>&1 | grep -qi 'musl' || [[ -f /etc/alpine-release ]]
}

if [[ "$MODE" == "auto" ]]; then
    if is_musl_host; then
        MODE="internal-alpine-static"
    else
        MODE="static"
    fi
fi

run_user_build() {
    local host_arch
    host_arch="$(uname -m)"
    local target_list out_name arch_cflags
    local madv_defs="-DMADV_POPULATE_READ=22 -DMADV_POPULATE_WRITE=23"
    if [[ "$host_arch" == "aarch64" || "$host_arch" == "arm64" ]]; then
        target_list="x86_64-linux-user"
        out_name="oskit-user-x86_64"
        arch_cflags="-O3 -fno-plt -mcpu=generic+crypto+lse -ffunction-sections -fdata-sections $madv_defs"
    else
        target_list="aarch64-linux-user"
        out_name="oskit-user-aarch64"
        arch_cflags="-O3 -fno-plt -march=x86-64-v2 -ffunction-sections -fdata-sections $madv_defs"
    fi

    local build_dir="$BUILD_ROOT/linux-user-${host_arch}"
    mkdir -p "$build_dir"
    cd "$build_dir"

    if [[ ! -f "$build_dir/build.ninja" ]] || ! grep -q "MADV_POPULATE_READ" "$build_dir/build.ninja" 2>/dev/null; then
        "$QEMU_SRC/configure" \
            --target-list="$target_list" \
            --static \
            --disable-system \
            --enable-linux-user \
            --extra-cflags="$arch_cflags" \
            --extra-ldflags="-Wl,--gc-sections" \
            --disable-docs \
            --disable-tools \
            --disable-guest-agent \
            --disable-capstone \
            --disable-plugins \
            --disable-gnutls \
            --disable-nettle \
            --disable-gcrypt \
            --disable-werror
    fi

    local bin_target="${target_list%-linux-user}"
    ninja -j"$JOBS" "qemu-${bin_target}"

    local dst="$RUNTIME_DIR/share/tier2/${out_name}"
    cp "qemu-${bin_target}" "$dst"
    strip --strip-all "$dst"
    chmod 0755 "$dst"

    if readelf -d "$dst" 2>/dev/null | grep -q 'NEEDED'; then
        echo "[build-linux-user] ERROR: $dst has unexpected dynamic NEEDED dependencies" >&2
        exit 1
    fi
    ls -lh "$dst"
}

if [[ "$MODE" == "static" ]]; then
    HOST_UID="$(id -u)"
    HOST_GID="$(id -g)"
    REL_OUT="${RUNTIME_DIR#$OSKIT_ROOT/}"
    if [[ "$REL_OUT" == "$RUNTIME_DIR" ]]; then
        REL_OUT=".tmp/runtime"
    fi
    docker run --rm \
        -v "$OSKIT_ROOT:/workspace" \
        -e "OSKIT_TMPDIR=/workspace/.tmp/tmp" \
        -e "JOBS=$JOBS" \
        alpine:3.21 \
        sh -euxc '
            export TMPDIR=/workspace/.tmp/tmp
            mkdir -p "$TMPDIR" /workspace/.tmp/qemu-build/alpine-deps/apk-cache
            apk --cache-dir /workspace/.tmp/qemu-build/alpine-deps/apk-cache add \
                build-base meson ninja python3 py3-packaging py3-setuptools \
                pkgconf bash flex bison binutils linux-headers \
                glib-dev glib-static zlib-dev zlib-static pcre2-dev libffi-dev \
                util-linux-dev util-linux-static gettext-dev gettext-static
            bash /workspace/qemu-custom/scripts/build-linux-user.sh --internal-alpine-static \
                --build-dir=/workspace/.tmp/qemu-build \
                --out-dir="/workspace/'"$REL_OUT"'"
            chown -R '"$HOST_UID:$HOST_GID"' /workspace/.tmp/qemu-build "/workspace/'"$REL_OUT"'/share/tier2" /workspace/.tmp/tmp 2>/dev/null || true
        '
    exit 0
fi

run_user_build
