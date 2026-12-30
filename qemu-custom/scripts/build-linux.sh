#!/usr/bin/env bash
# Build trimmed headless OSKit QEMU 11.2.0 binaries for Linux:
#   - oskit-qemu-x86_64
#   - oskit-qemu-aarch64
# Supports zero-dependency static musl builds (`--static`, either natively on
# Alpine/musl or via local `alpine:3.21` container) and native host builds (`--native`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CUSTOM_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OSKIT_ROOT="$(cd "$CUSTOM_DIR/.." && pwd)"
QEMU_SRC="${QEMU_SRC:-$OSKIT_ROOT/QEMU}"

# Strictly forbid /tmp usage: keep all compiler/meson temp files under OSKit/.tmp
export TMPDIR="${OSKIT_TMPDIR:-$OSKIT_ROOT/.tmp/tmp}"
export TEMP="$TMPDIR"
export TMP="$TMPDIR"

# shellcheck disable=SC1091
source "$CUSTOM_DIR/VERSION"

MODE="auto"
ENABLE_LTO=1
RECONFIGURE=0
BUILD_ROOT="${BUILD_ROOT:-$OSKIT_ROOT/.tmp/qemu-build}"
RUNTIME_DIR="${RUNTIME_DIR:-$OSKIT_ROOT/.tmp/runtime}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 8)}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --static)
            MODE="static"
            shift
            ;;
        --native)
            MODE="native"
            shift
            ;;
        --internal-alpine-static)
            MODE="internal-alpine-static"
            shift
            ;;
        --no-lto)
            ENABLE_LTO=0
            shift
            ;;
        --reconfigure)
            RECONFIGURE=1
            shift
            ;;
        --build-dir=*)
            BUILD_ROOT="${1#*=}"
            shift
            ;;
        --out-dir=*)
            RUNTIME_DIR="${1#*=}"
            shift
            ;;
        *)
            echo "[build-linux] Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

mkdir -p "$TMPDIR" "$BUILD_ROOT" "$RUNTIME_DIR/bin" "$RUNTIME_DIR/share"

is_musl_host() {
    ldd --version 2>&1 | grep -qi 'musl' || [[ -f /etc/alpine-release ]]
}

if [[ "$MODE" == "auto" ]]; then
    if is_musl_host; then
        MODE="internal-alpine-static"
    elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        MODE="static"
    else
        MODE="native"
    fi
fi

collect_firmware() {
    local share_dir="$1"
    mkdir -p "$share_dir"

    bzip2 -dc "$QEMU_SRC/pc-bios/edk2-x86_64-code.fd.bz2" > "$share_dir/OVMF_CODE.fd"
    if [[ -f /usr/share/edk2/x64/OVMF_VARS.4m.fd ]]; then
        cp /usr/share/edk2/x64/OVMF_VARS.4m.fd "$share_dir/OVMF_VARS.fd"
    elif [[ -f /usr/share/OVMF/OVMF_VARS_4M.fd ]]; then
        cp /usr/share/OVMF/OVMF_VARS_4M.fd "$share_dir/OVMF_VARS.fd"
    elif [[ -f /usr/share/edk2-ovmf/x64/OVMF_VARS.fd ]]; then
        cp /usr/share/edk2-ovmf/x64/OVMF_VARS.fd "$share_dir/OVMF_VARS.fd"
    elif [[ -f "$QEMU_SRC/pc-bios/edk2-i386-vars.fd.bz2" ]]; then
        bzip2 -dc "$QEMU_SRC/pc-bios/edk2-i386-vars.fd.bz2" > "$share_dir/OVMF_VARS.fd"
    elif [[ ! -f "$share_dir/OVMF_VARS.fd" ]]; then
        # Standard 528 KiB (540672-byte) blank flash variable store matching 4M OVMF_CODE.fd
        dd if=/dev/zero bs=1024 count=528 of="$share_dir/OVMF_VARS.fd" status=none
    fi

    bzip2 -dc "$QEMU_SRC/pc-bios/edk2-aarch64-code.fd.bz2" > "$share_dir/AAVMF_CODE.fd"
    bzip2 -dc "$QEMU_SRC/pc-bios/edk2-aarch64-vars.fd.bz2" > "$share_dir/AAVMF_VARS.fd"

    for blob in efi-virtio.rom efi-e1000e.rom qboot.rom kvmvapic.bin linuxboot_dma.bin bios-256k.bin vgabios-ramfb.bin; do
        if [[ -f "$QEMU_SRC/pc-bios/$blob" ]]; then
            cp "$QEMU_SRC/pc-bios/$blob" "$share_dir/$blob"
        fi
    done
    if [[ -d "$QEMU_SRC/pc-bios/keymaps" ]]; then
        rm -rf "$share_dir/keymaps"
        cp -r "$QEMU_SRC/pc-bios/keymaps" "$share_dir/keymaps"
    fi
    if [[ -f "$share_dir/qboot.rom" ]]; then
        ln -sf qboot.rom "$share_dir/qboot"
    fi
}

run_qemu_build() {
    local sub_dir="$1"
    local static_flag="$2"
    local build_dir="$BUILD_ROOT/$sub_dir"
    mkdir -p "$build_dir"

    local x86_mak="$QEMU_SRC/configs/devices/x86_64-softmmu/oskit.mak"
    local arm_mak="$QEMU_SRC/configs/devices/aarch64-softmmu/oskit.mak"
    trap 'rm -f "'"$x86_mak"'" "'"$arm_mak"'"' RETURN

    cp "$CUSTOM_DIR/configs/x86_64-oskit.mak" "$x86_mak"
    cp "$CUSTOM_DIR/configs/aarch64-oskit.mak" "$arm_mak"

    local host_arch
    host_arch="$(uname -m)"
    local arch_cflags
    if [[ "$host_arch" == "aarch64" || "$host_arch" == "arm64" ]]; then
        arch_cflags="-O3 -fno-plt -mcpu=generic+crypto+lse -ffunction-sections -fdata-sections"
    else
        arch_cflags="-O3 -fno-plt -march=x86-64-v2 -ffunction-sections -fdata-sections"
    fi

    local extra_cfg=()
    if [[ "$host_arch" == "x86_64" ]]; then
        extra_cfg+=(--enable-rootstock)
    fi
    if [[ "$static_flag" == "1" ]]; then
        extra_cfg+=(--static)
    fi
    if [[ "$ENABLE_LTO" -eq 1 ]]; then
        extra_cfg+=(--enable-lto)
    fi

    if pkg-config --exists libaio 2>/dev/null || [[ -f /usr/include/libaio.h ]]; then
        extra_cfg+=(--enable-linux-aio)
    fi
    if pkg-config --exists liburing 2>/dev/null; then
        extra_cfg+=(--enable-linux-io-uring)
    fi
    if pkg-config --exists libcap-ng 2>/dev/null && [[ -f /usr/include/sys/xattr.h || -f /usr/include/attr/xattr.h ]]; then
        extra_cfg+=(--enable-attr --enable-cap-ng --enable-virtfs)
    fi

    cd "$build_dir"
    if [[ "$RECONFIGURE" -eq 1 || ! -f "$build_dir/build.ninja" ]]; then
        "$QEMU_SRC/configure" \
            --target-list=x86_64-softmmu,aarch64-softmmu \
            --with-devices-x86_64=oskit \
            --with-devices-aarch64=oskit \
            --audio-drv-list= \
            --extra-cflags="$arch_cflags" \
            --extra-ldflags="-Wl,--gc-sections" \
            "${extra_cfg[@]}" \
            --enable-kvm \
            --enable-vhost-net \
            --enable-vhost-kernel \
            --enable-vhost-user \
            --enable-fdt \
            --enable-slirp \
            --enable-zstd \
            --enable-bzip2 \
            --enable-dmg \
            --enable-pixman \
            --enable-vnc \
            --disable-vnc-jpeg \
            --disable-vnc-sasl \
            --disable-png \
            --disable-gtk \
            --disable-sdl \
            --disable-spice \
            --disable-spice-protocol \
            --disable-curses \
            --disable-opengl \
            --disable-virglrenderer \
            --disable-alsa \
            --disable-pa \
            --disable-oss \
            --disable-pipewire \
            --disable-jack \
            --disable-vdi \
            --disable-vvfat \
            --disable-qcow1 \
            --disable-qed \
            --disable-parallels \
            --disable-bochs \
            --disable-cloop \
            --disable-rbd \
            --disable-libiscsi \
            --disable-libnfs \
            --disable-libssh \
            --disable-curl \
            --disable-smartcard \
            --disable-libusb \
            --disable-usb-redir \
            --disable-tpm \
            --disable-brlapi \
            --disable-capstone \
            --disable-docs \
            --disable-guest-agent \
            --disable-tools \
            --disable-xen \
            --disable-nitro \
            --disable-mshv \
            --disable-nvmm \
            --disable-gnutls \
            --disable-nettle \
            --disable-gcrypt \
            --disable-lzo \
            --disable-snappy \
            --disable-vde \
            --disable-mpath \
            --disable-passt \
            --disable-auth-pam \
            --disable-libudev \
            --disable-dbus-display \
            --disable-werror
    fi

    ninja -j"$JOBS" qemu-system-x86_64 qemu-system-aarch64

    cp qemu-system-x86_64 "$RUNTIME_DIR/bin/oskit-qemu-x86_64"
    cp qemu-system-aarch64 "$RUNTIME_DIR/bin/oskit-qemu-aarch64"
    strip --strip-all "$RUNTIME_DIR/bin/oskit-qemu-x86_64" "$RUNTIME_DIR/bin/oskit-qemu-aarch64"
    chmod 0755 "$RUNTIME_DIR/bin/oskit-qemu-x86_64" "$RUNTIME_DIR/bin/oskit-qemu-aarch64"

    if [[ "$static_flag" == "1" ]]; then
        for bin in "$RUNTIME_DIR/bin/oskit-qemu-x86_64" "$RUNTIME_DIR/bin/oskit-qemu-aarch64"; do
            if readelf -d "$bin" 2>/dev/null | grep -q 'NEEDED'; then
                echo "[build-linux] ERROR: $bin has unexpected dynamic NEEDED dependencies:" >&2
                readelf -d "$bin" >&2
                exit 1
            fi
        done
    fi
}

if [[ "$MODE" == "static" ]]; then
    if is_musl_host; then
        MODE="internal-alpine-static"
    else
        echo "[build-linux] Building zero-dependency static musl binaries via alpine:3.21..."
        HOST_UID="$(id -u)"
        HOST_GID="$(id -g)"
        LTO_OPT=""
        if [[ "$ENABLE_LTO" -eq 0 ]]; then
            LTO_OPT="--no-lto"
        fi
        RECFG_OPT=""
        if [[ "$RECONFIGURE" -eq 1 ]]; then
            RECFG_OPT="--reconfigure"
        fi
        docker run --rm \
            -v "$OSKIT_ROOT:/workspace" \
            -e "OSKIT_TMPDIR=/workspace/.tmp/tmp" \
            -e "JOBS=$JOBS" \
            -e "LIBSLIRP_VERSION=$LIBSLIRP_VERSION" \
            alpine:3.21 \
            sh -euxc '
                export TMPDIR=/workspace/.tmp/tmp
                mkdir -p "$TMPDIR" /workspace/.tmp/qemu-build/alpine-deps/apk-cache
                apk --cache-dir /workspace/.tmp/qemu-build/alpine-deps/apk-cache add \
                    build-base \
                    git \
                    ca-certificates \
                    meson \
                    ninja \
                    python3 \
                    py3-packaging \
                    py3-setuptools \
                    pkgconf \
                    curl \
                    xz \
                    bash \
                    flex \
                    bison \
                    bzip2 \
                    binutils \
                    linux-headers \
                    dtc-dev \
                    glib-dev \
                    glib-static \
                    pixman-dev \
                    pixman-static \
                    zlib-dev \
                    zlib-static \
                    bzip2-dev \
                    bzip2-static \
                    zstd-dev \
                    zstd-static \
                    util-linux-dev \
                    util-linux-static \
                    gettext-dev \
                    gettext-static \
                    libcap-ng-dev \
                    libcap-ng-static \
                    attr-dev \
                    attr-static \
                    libaio-dev \
                    liburing-dev \
                    libffi-dev \
                    pcre2-dev

                if ! pkg-config --exists slirp; then
                    SLIRP_PREFIX=/workspace/.tmp/qemu-build/alpine-deps/prefix
                    export PKG_CONFIG_PATH="$SLIRP_PREFIX/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
                    if [ ! -f "$SLIRP_PREFIX/lib/libslirp.a" ]; then
                        SLIRP_SRC=/workspace/.tmp/qemu-build/alpine-deps/libslirp
                        rm -rf "$SLIRP_SRC"
                        mkdir -p "$SLIRP_SRC"
                        if apk add --no-cache libslirp-dev libslirp-static 2>/dev/null; then
                            true
                        else
                            curl -fsSL --retry 3 "https://gitlab.freedesktop.org/slirp/libslirp/-/archive/v${LIBSLIRP_VERSION}/libslirp-v${LIBSLIRP_VERSION}.tar.gz" -o "$SLIRP_SRC/libslirp.tar.gz"
                            tar -xf "$SLIRP_SRC/libslirp.tar.gz" -C "$SLIRP_SRC" --strip-components=1
                            meson setup "$SLIRP_SRC/build" "$SLIRP_SRC" --prefix="$SLIRP_PREFIX" --libdir=lib --default-library=static
                            ninja -C "$SLIRP_SRC/build" install
                        fi
                    fi
                fi

                # Ensure static libfdt.a is available if Alpine dtc-dev only ships shared libfdt
                if ! [ -f /usr/lib/libfdt.a ] && ! [ -f /workspace/.tmp/qemu-build/alpine-deps/prefix/lib/libfdt.a ]; then
                    FDT_PREFIX=/workspace/.tmp/qemu-build/alpine-deps/prefix
                    mkdir -p "$FDT_PREFIX/lib" "$FDT_PREFIX/include" "$FDT_PREFIX/lib/pkgconfig"
                    FDT_BUILD=/workspace/.tmp/qemu-build/alpine-deps/libfdt-build
                    rm -rf "$FDT_BUILD"
                    mkdir -p "$FDT_BUILD"
                    DTC_REV=b6910bec11614980a21e46fbccc35934b671bd81
                    curl -fsSL --retry 3 "https://gitlab.com/qemu-project/dtc/-/archive/${DTC_REV}/dtc-${DTC_REV}.tar.gz" -o "$FDT_BUILD/dtc.tar.gz"
                    tar -xf "$FDT_BUILD/dtc.tar.gz" -C "$FDT_BUILD" --strip-components=1
                    for c in "$FDT_BUILD"/libfdt/*.c; do
                        gcc -O3 -fno-plt -I"$FDT_BUILD/libfdt" -c "$c" -o "$FDT_BUILD/$(basename "$c" .c).o"
                    done
                    ar rcs "$FDT_PREFIX/lib/libfdt.a" "$FDT_BUILD"/*.o
                    cp "$FDT_BUILD"/libfdt/*.h "$FDT_PREFIX/include/"
                    cat > "$FDT_PREFIX/lib/pkgconfig/libfdt.pc" <<EOF
prefix=$FDT_PREFIX
libdir=\${prefix}/lib
includedir=\${prefix}/include

Name: libfdt
Description: Flat Device Tree manipulation
Version: 1.7.0
Libs: -L\${libdir} -lfdt
Cflags: -I\${includedir}
EOF
                fi

                export PKG_CONFIG_PATH="/workspace/.tmp/qemu-build/alpine-deps/prefix/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
                export LIBRARY_PATH="/workspace/.tmp/qemu-build/alpine-deps/prefix/lib:${LIBRARY_PATH:-}"
                export CPATH="/workspace/.tmp/qemu-build/alpine-deps/prefix/include:${CPATH:-}"

                bash /workspace/qemu-custom/scripts/build-linux.sh --internal-alpine-static '"$LTO_OPT"' '"$RECFG_OPT"' \
                    --build-dir=/workspace/.tmp/qemu-build \
                    --out-dir=/workspace/.tmp/runtime
                chown -R '"$HOST_UID:$HOST_GID"' /workspace/.tmp/qemu-build /workspace/.tmp/runtime /workspace/.tmp/tmp
            '
        collect_firmware "$RUNTIME_DIR/share"
        echo "[build-linux] Static musl build complete:"
        ls -lh "$RUNTIME_DIR/bin" "$RUNTIME_DIR/share"
        exit 0
    fi
fi

if [[ "$MODE" == "internal-alpine-static" ]]; then
    run_qemu_build "linux-static" "1"
    collect_firmware "$RUNTIME_DIR/share"
elif [[ "$MODE" == "native" ]]; then
    echo "[build-linux] Building minimal native Linux binaries in $BUILD_ROOT/linux-native..."
    run_qemu_build "linux-native" "0"
    collect_firmware "$RUNTIME_DIR/share"
fi

echo "[build-linux] Build complete:"
ls -lh "$RUNTIME_DIR/bin" "$RUNTIME_DIR/share"
