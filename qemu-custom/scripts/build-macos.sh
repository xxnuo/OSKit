#!/usr/bin/env bash
# Build trimmed headless OSKit QEMU 11.2.0 binaries on macOS (arm64 & x86_64)
# with HVF + MTTCG + slirp + zstd/bzip2/dmg and sign with Hypervisor entitlement.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CUSTOM_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OSKIT_ROOT="$(cd "$CUSTOM_DIR/.." && pwd)"
QEMU_SRC="${QEMU_SRC:-$OSKIT_ROOT/QEMU}"

# Strictly forbid /tmp usage: keep all compiler/meson temp files under OSKit/.tmp
export TMPDIR="${OSKIT_TMPDIR:-$OSKIT_ROOT/.tmp/tmp}"
export TEMP="$TMPDIR"
export TMP="$TMPDIR"

BUILD_DIR="${BUILD_DIR:-$OSKIT_ROOT/.tmp/qemu-build/macos}"
RUNTIME_DIR="${RUNTIME_DIR:-$OSKIT_ROOT/.tmp/runtime}"
JOBS="${JOBS:-$(sysctl -n hw.ncpu 2>/dev/null || getconf _NPROCESSORS_ONLN || echo 8)}"
ENABLE_LTO=1
RECONFIGURE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-lto)
            ENABLE_LTO=0
            shift
            ;;
        --reconfigure)
            RECONFIGURE=1
            shift
            ;;
        --build-dir=*)
            BUILD_DIR="${1#*=}"
            shift
            ;;
        --out-dir=*)
            RUNTIME_DIR="${1#*=}"
            shift
            ;;
        *)
            echo "[build-macos] Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "[build-macos] ERROR: build-macos.sh must be executed on a macOS host." >&2
    exit 1
fi

mkdir -p "$TMPDIR" "$BUILD_DIR" "$RUNTIME_DIR/bin" "$RUNTIME_DIR/share"

X86_MAK="$QEMU_SRC/configs/devices/x86_64-softmmu/oskit.mak"
ARM_MAK="$QEMU_SRC/configs/devices/aarch64-softmmu/oskit.mak"
cleanup() {
    rm -f "$X86_MAK" "$ARM_MAK"
}
trap cleanup EXIT

cp "$CUSTOM_DIR/configs/x86_64-oskit.mak" "$X86_MAK"
cp "$CUSTOM_DIR/configs/aarch64-oskit.mak" "$ARM_MAK"

HOST_ARCH="$(uname -m)"
if [[ "$HOST_ARCH" == "arm64" || "$HOST_ARCH" == "aarch64" ]]; then
    ARCH_CFLAGS="-O3 -mcpu=apple-m1"
else
    ARCH_CFLAGS="-O3 -march=x86-64-v2"
fi

LTO_ARGS=()
if [[ "$ENABLE_LTO" -eq 1 ]]; then
    LTO_ARGS+=(--enable-lto)
fi

VHOST_USER_ARGS=(--disable-vhost-user)

cd "$BUILD_DIR"
if [[ "$RECONFIGURE" -eq 1 || ! -f "$BUILD_DIR/build.ninja" ]]; then
"$QEMU_SRC/configure" \
    --target-list=x86_64-softmmu,aarch64-softmmu \
    --with-devices-x86_64=oskit \
    --with-devices-aarch64=oskit \
    --audio-drv-list= \
    --extra-cflags="$ARCH_CFLAGS" \
    ${LTO_ARGS[@]+"${LTO_ARGS[@]}"} \
    --enable-hvf \
    ${VHOST_USER_ARGS[@]+"${VHOST_USER_ARGS[@]}"} \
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
    --disable-cocoa \
    --disable-gtk \
    --disable-sdl \
    --disable-spice \
    --disable-spice-protocol \
    --disable-curses \
    --disable-opengl \
    --disable-virglrenderer \
    --disable-coreaudio \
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
    --disable-werror
fi

ninja -j"$JOBS" qemu-system-x86_64 qemu-system-aarch64

cp qemu-system-x86_64 "$RUNTIME_DIR/bin/oskit-qemu-x86_64"
cp qemu-system-aarch64 "$RUNTIME_DIR/bin/oskit-qemu-aarch64"
strip -x "$RUNTIME_DIR/bin/oskit-qemu-x86_64" "$RUNTIME_DIR/bin/oskit-qemu-aarch64"

ENTITLEMENTS="$BUILD_DIR/oskit-hvf.entitlements.plist"
cat > "$ENTITLEMENTS" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.hypervisor</key>
    <true/>
</dict>
</plist>
PLIST

codesign --entitlements "$ENTITLEMENTS" --force -s - "$RUNTIME_DIR/bin/oskit-qemu-x86_64"
codesign --entitlements "$ENTITLEMENTS" --force -s - "$RUNTIME_DIR/bin/oskit-qemu-aarch64"
codesign -d --entitlements :- "$RUNTIME_DIR/bin/oskit-qemu-x86_64" >/dev/null
codesign -d --entitlements :- "$RUNTIME_DIR/bin/oskit-qemu-aarch64" >/dev/null

# Collect minimal UEFI & direct-boot firmware
bzip2 -dc "$QEMU_SRC/pc-bios/edk2-x86_64-code.fd.bz2" > "$RUNTIME_DIR/share/OVMF_CODE.fd"
if [[ -f "$QEMU_SRC/pc-bios/edk2-i386-vars.fd.bz2" ]]; then
    bzip2 -dc "$QEMU_SRC/pc-bios/edk2-i386-vars.fd.bz2" > "$RUNTIME_DIR/share/OVMF_VARS.fd"
elif [[ ! -f "$RUNTIME_DIR/share/OVMF_VARS.fd" ]]; then
    dd if=/dev/zero bs=1024 count=528 of="$RUNTIME_DIR/share/OVMF_VARS.fd" status=none
fi
bzip2 -dc "$QEMU_SRC/pc-bios/edk2-aarch64-code.fd.bz2" > "$RUNTIME_DIR/share/AAVMF_CODE.fd"
bzip2 -dc "$QEMU_SRC/pc-bios/edk2-aarch64-vars.fd.bz2" > "$RUNTIME_DIR/share/AAVMF_VARS.fd"
for blob in efi-virtio.rom efi-e1000e.rom qboot.rom kvmvapic.bin linuxboot_dma.bin bios-256k.bin vgabios-ramfb.bin; do
    if [[ -f "$QEMU_SRC/pc-bios/$blob" ]]; then
        cp "$QEMU_SRC/pc-bios/$blob" "$RUNTIME_DIR/share/$blob"
    fi
done
if [[ -d "$QEMU_SRC/pc-bios/keymaps" ]]; then
    rm -rf "$RUNTIME_DIR/share/keymaps"
    cp -r "$QEMU_SRC/pc-bios/keymaps" "$RUNTIME_DIR/share/keymaps"
fi

echo "[build-macos] Built and signed HVF binaries in $RUNTIME_DIR/bin:"
ls -lh "$RUNTIME_DIR/bin" "$RUNTIME_DIR/share"
