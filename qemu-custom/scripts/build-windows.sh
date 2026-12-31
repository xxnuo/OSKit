#!/usr/bin/env bash
# Cross-compile trimmed headless OSKit QEMU 11.2.0 binaries for Windows
# (WHPX x86_64 + ARM64, Win32 file migration channel, Win32 CoW RAM mapping):
#   - oskit-qemu-x86_64.exe
#   - oskit-qemu-aarch64.exe
#
# Modes:
#   --mingw          Cross-compile directly using host MinGW toolchain & sysroot
#   --docker         Cross-compile inside container into .tmp/runtime-windows[-arm64]
#   --syntax-check   Validate all OSKit Win32 & WHPX (x86_64 + arm64) C patches using
#                    local x86_64-w64-mingw32-gcc and clang --target=aarch64-w64-mingw32
#
# Options:
#   --arch <arch>    Target Windows architecture: x86_64 (default) or aarch64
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
ARCH="${ARCH:-x86_64}"
CROSS_PREFIX_SET=0
BUILD_DIR_SET=0
OUT_DIR_SET=0
SYSROOT_DIR="${SYSROOT_DIR:-}"
CROSS_PREFIX="${CROSS_PREFIX:-}"
BUILD_DIR="${BUILD_DIR:-}"
OUT_DIR="${OUT_DIR:-}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 8)}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mingw)
            MODE="mingw"
            shift
            ;;
        --docker)
            MODE="docker"
            shift
            ;;
        --syntax-check)
            MODE="syntax-check"
            shift
            ;;
        --arch)
            ARCH="$2"
            shift 2
            ;;
        --arch=*)
            ARCH="${1#*=}"
            shift
            ;;
        --cross-prefix=*)
            CROSS_PREFIX="${1#*=}"
            CROSS_PREFIX_SET=1
            shift
            ;;
        --sysroot-dir=*)
            SYSROOT_DIR="${1#*=}"
            shift
            ;;
        --build-dir=*)
            BUILD_DIR="${1#*=}"
            BUILD_DIR_SET=1
            shift
            ;;
        --out-dir=*)
            OUT_DIR="${1#*=}"
            OUT_DIR_SET=1
            shift
            ;;
        *)
            echo "[build-windows] Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

case "$ARCH" in
    x86_64|amd64|x64)
        ARCH="x86_64"
        ;;
    aarch64|arm64)
        ARCH="aarch64"
        ;;
    *)
        echo "[build-windows] Unsupported --arch: $ARCH (expected x86_64 or aarch64)" >&2
        exit 1
        ;;
esac

if [[ "$CROSS_PREFIX_SET" -eq 0 && -z "$CROSS_PREFIX" ]]; then
    if [[ "$ARCH" == "aarch64" ]]; then
        CROSS_PREFIX="aarch64-w64-mingw32-"
    else
        CROSS_PREFIX="x86_64-w64-mingw32-"
    fi
fi

if [[ "$BUILD_DIR_SET" -eq 0 && -z "$BUILD_DIR" ]]; then
    if [[ "$ARCH" == "aarch64" ]]; then
        BUILD_DIR="$OSKIT_ROOT/.tmp/qemu-build/windows-arm64"
    else
        BUILD_DIR="$OSKIT_ROOT/.tmp/qemu-build/windows"
    fi
fi

if [[ "$OUT_DIR_SET" -eq 0 && -z "$OUT_DIR" ]]; then
    if [[ "$ARCH" == "aarch64" ]]; then
        OUT_DIR="$OSKIT_ROOT/.tmp/runtime-windows-arm64"
    else
        OUT_DIR="$OSKIT_ROOT/.tmp/runtime-windows"
    fi
fi

if [[ -z "$SYSROOT_DIR" && "$ARCH" == "aarch64" ]]; then
    SYSROOT_DIR="$OSKIT_ROOT/.tmp/qemu-build/clangarm64-sysroot"
fi

mkdir -p "$TMPDIR" "$BUILD_DIR" "$OUT_DIR/bin" "$OUT_DIR/share"

has_mingw_sysroot_libs() {
    command -v "${CROSS_PREFIX}pkg-config" >/dev/null 2>&1 && \
        "${CROSS_PREFIX}pkg-config" --exists glib-2.0
}

if [[ "$MODE" == "auto" ]]; then
    if has_mingw_sysroot_libs; then
        MODE="mingw"
    elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        MODE="docker"
    else
        MODE="syntax-check"
    fi
fi

collect_firmware() {
    local share_dir="$1"
    mkdir -p "$share_dir"
    bzip2 -dc "$QEMU_SRC/pc-bios/edk2-x86_64-code.fd.bz2" > "$share_dir/OVMF_CODE.fd"
    if [[ -f /usr/share/edk2/x64/OVMF_VARS.4m.fd ]]; then
        cp /usr/share/edk2/x64/OVMF_VARS.4m.fd "$share_dir/OVMF_VARS.fd"
    elif [[ -f "$QEMU_SRC/pc-bios/edk2-i386-vars.fd.bz2" ]]; then
        bzip2 -dc "$QEMU_SRC/pc-bios/edk2-i386-vars.fd.bz2" > "$share_dir/OVMF_VARS.fd"
    elif [[ ! -f "$share_dir/OVMF_VARS.fd" ]]; then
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
}

collect_runtime_assets() {
    local out_dir="$1"
    collect_firmware "$out_dir/share"
    local base_runtime="$OSKIT_ROOT/.tmp/runtime"
    if [[ -f "$base_runtime/share/ambrosia.bin" ]]; then
        cp "$base_runtime/share/ambrosia.bin" "$out_dir/share/ambrosia.bin"
    fi
    if [[ -d "$base_runtime/share/tier2" ]]; then
        rm -rf "$out_dir/share/tier2"
        cp -r "$base_runtime/share/tier2" "$out_dir/share/tier2"
    fi
    if [[ -d "$base_runtime/agents" ]]; then
        rm -rf "$out_dir/agents"
        cp -r "$base_runtime/agents" "$out_dir/agents"
    fi
}

run_mingw_build() {
    local x86_mak="$QEMU_SRC/configs/devices/x86_64-softmmu/oskit.mak"
    local arm_mak="$QEMU_SRC/configs/devices/aarch64-softmmu/oskit.mak"
    trap 'rm -f "'"$x86_mak"'" "'"$arm_mak"'"' RETURN

    cp "$CUSTOM_DIR/configs/x86_64-oskit.mak" "$x86_mak"
    cp "$CUSTOM_DIR/configs/aarch64-oskit.mak" "$arm_mak"

    # MinGW-w64's x86_64 __try1() in <excpt.h> hardcodes `.text` after
    # `.seh_handlerdata`, which breaks assembler section tracking in
    # util/oslib-win32.c when -ffunction-sections is enabled.
    local arch_cflags="-O3 -march=x86-64-v2 -fdata-sections"
    if [[ "$CROSS_PREFIX" == aarch64-* ]]; then
        arch_cflags="-O3 -mcpu=generic+crypto+lse -ffunction-sections -fdata-sections"
    fi
    local extra_ldflags="-Wl,--gc-sections"
    if [[ -n "$SYSROOT_DIR" && -d "$SYSROOT_DIR/include" ]]; then
        arch_cflags="$arch_cflags -I$SYSROOT_DIR/include"
    fi
    if [[ -n "$SYSROOT_DIR" && -d "$SYSROOT_DIR/lib" ]]; then
        extra_ldflags="$extra_ldflags -L$SYSROOT_DIR/lib"
    fi

    local extra_opts=()
    if "${CROSS_PREFIX}pkg-config" --exists slirp 2>/dev/null; then
        extra_opts+=(--enable-slirp)
    fi
    if "${CROSS_PREFIX}pkg-config" --exists libzstd 2>/dev/null; then
        extra_opts+=(--enable-zstd)
    fi

    cd "$BUILD_DIR"
    "$QEMU_SRC/configure" \
        --cross-prefix="$CROSS_PREFIX" \
        --target-list=x86_64-softmmu,aarch64-softmmu \
        --with-devices-x86_64=oskit \
        --with-devices-aarch64=oskit \
        --audio-drv-list= \
        --extra-cflags="$arch_cflags" \
        --extra-ldflags="$extra_ldflags" \
        "${extra_opts[@]}" \
        --enable-whpx \
        --enable-fdt \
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
        --disable-dsound \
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

    ninja -j"$JOBS" qemu-system-x86_64.exe qemu-system-aarch64.exe

    cp qemu-system-x86_64.exe "$OUT_DIR/bin/oskit-qemu-x86_64.exe"
    cp qemu-system-aarch64.exe "$OUT_DIR/bin/oskit-qemu-aarch64.exe"
    "${CROSS_PREFIX}strip" --strip-unneeded \
        "$OUT_DIR/bin/oskit-qemu-x86_64.exe" \
        "$OUT_DIR/bin/oskit-qemu-aarch64.exe"

    # Collect required MinGW runtime DLLs from sysroot and toolchain bin dirs
    local dll_search_dirs=()
    if [[ -n "$SYSROOT_DIR" && -d "$SYSROOT_DIR/bin" ]]; then
        dll_search_dirs+=("$SYSROOT_DIR/bin")
    fi
    if [[ -d "/opt/llvm-mingw/${CROSS_PREFIX%-}/bin" ]]; then
        dll_search_dirs+=("/opt/llvm-mingw/${CROSS_PREFIX%-}/bin")
    fi
    if [[ -d "/usr/${CROSS_PREFIX%-}/sys-root/mingw/bin" ]]; then
        dll_search_dirs+=("/usr/${CROSS_PREFIX%-}/sys-root/mingw/bin")
    fi
    if [[ "${#dll_search_dirs[@]}" -gt 0 ]]; then
        local py_cmd=(python3)
        if command -v uv >/dev/null 2>&1; then
            py_cmd=(uv run python)
        fi
        "${py_cmd[@]}" - "$OUT_DIR/bin" "${CROSS_PREFIX}objdump" "${dll_search_dirs[@]}" <<'PY'
import re
import shutil
import subprocess
import sys
from pathlib import Path

out_bin = Path(sys.argv[1])
objdump = sys.argv[2]
search_dirs = [Path(p) for p in sys.argv[3:]]

sysroot_dlls = {}
for d in search_dirs:
    if not d.is_dir():
        continue
    for p in d.iterdir():
        if p.is_file() and p.suffix.lower() == ".dll":
            sysroot_dlls.setdefault(p.name.lower(), p)

queue = list(out_bin.glob("*.exe"))
seen = set()
collected = []
while queue:
    binary = queue.pop(0)
    out = subprocess.check_output([objdump, "-p", str(binary)], text=True)
    for dll_name in re.findall(r"DLL Name:\s+(\S+)", out):
        key = dll_name.lower()
        if key in seen:
            continue
        seen.add(key)
        candidate = sysroot_dlls.get(key)
        if candidate is not None:
            dst = out_bin / candidate.name
            shutil.copy2(candidate, dst)
            collected.append(candidate.name)
            queue.append(dst)
print(f"[build-windows] Collected {len(collected)} MinGW runtime DLL(s): {', '.join(sorted(collected))}")
PY
    fi

    collect_runtime_assets "$OUT_DIR"
}

run_syntax_check() {
    echo "[build-windows] Running cross-compiler syntax & type verification on Win32/WHPX patches..."
    local linux_build="$OSKIT_ROOT/.tmp/qemu-build/linux-static"
    if [[ ! -d "$linux_build/qapi" ]]; then
        linux_build="$OSKIT_ROOT/.tmp/qemu-build/linux-native"
    fi
    if [[ ! -d "$linux_build/qapi" ]]; then
        echo "[build-windows] ERROR: run build-linux.sh first so generated QAPI/trace headers exist in .tmp/qemu-build/" >&2
        exit 1
    fi

    local stub_dir="$BUILD_DIR/syntax-check-headers"
    rm -rf "$stub_dir"
    mkdir -p "$stub_dir/trace" "$stub_dir/glib"
    if [[ ! -f /usr/include/glib-2.0/glib/gwin32.h ]]; then
        cat > "$stub_dir/glib/gwin32.h" <<'EOF'
#pragma once
EOF
    fi
    cat > "$stub_dir/config-host.h" <<'EOF'
#pragma once
#define CONFIG_WIN32 1
#define QEMU_VERSION "11.2.0"
#define QEMU_VERSION_MAJOR 11
#define QEMU_VERSION_MINOR 2
#define QEMU_VERSION_MICRO 0
#define CONFIG_QEMU_DATADIR "share"
#define CONFIG_QEMU_FIRMWAREPATH "share",
#define CONFIG_QEMU_MODDIR "lib"
#define CONFIG_QEMU_LOCALSTATEDIR "var"
#define CONFIG_QEMU_HELPERDIR "libexec"
#define CONFIG_QEMU_CONFDIR "etc"
#define CONFIG_QEMU_ICONDIR "icons"
#define CONFIG_QEMU_DESKTOPDIR "applications"
#define CONFIG_SMP_MAX_CPUS 512
EOF
    cat > "$stub_dir/config-poison.h" <<'EOF'
#pragma once
EOF
    cat > "$stub_dir/qemu-version.h" <<'EOF'
#pragma once
#define QEMU_PKGVERSION ""
#define QEMU_FULL_VERSION "11.2.0"
EOF

    # Synthesize a Win64 LLP64 glibconfig.h from host glibconfig.h so MinGW64
    # and Clang aarch64-w64-mingw32 do not pull in G_OS_UNIX / <glib-unix.h>.
    local host_glibconfig=""
    for candidate in /usr/lib/glib-2.0/include/glibconfig.h /usr/lib64/glib-2.0/include/glibconfig.h /usr/lib/x86_64-linux-gnu/glib-2.0/include/glibconfig.h; do
        if [[ -f "$candidate" ]]; then
            host_glibconfig="$candidate"
            break
        fi
    done
    if [[ -n "$host_glibconfig" ]]; then
        sed \
            -e 's/#define G_OS_UNIX/#define G_OS_WIN32\n#define G_PLATFORM_WIN32/' \
            -e 's/typedef signed long gssize;/typedef signed long long gssize;/' \
            -e 's/typedef unsigned long gsize;/typedef unsigned long long gsize;/' \
            -e 's/typedef signed long gintptr;/typedef signed long long gintptr;/' \
            -e 's/typedef unsigned long guintptr;/typedef unsigned long long guintptr;/' \
            -e '/#define G_VA_COPY_AS_ARRAY/d' \
            "$host_glibconfig" > "$stub_dir/glibconfig.h"
    fi

    local common_inc=(
        "-I$stub_dir"
        "-isystem" "/usr/include/glib-2.0"
        "-I$linux_build"
        "-I$linux_build/qapi"
        "-I$linux_build/trace"
        "-I$linux_build/include"
        "-I$QEMU_SRC/include"
        "-I$QEMU_SRC"
        "-D_WIN32_WINNT=0x0A00"
        "-DWINVER=0x0A00"
        "-DWIN32_LEAN_AND_MEAN"
        "-D_GNU_SOURCE"
        "-D_FILE_OFFSET_BITS=64"
        "-D_LARGEFILE_SOURCE"
    )

    # 1a. Verify target-independent Win32 patched sources with x86_64-w64-mingw32-gcc
    for src in \
        "$QEMU_SRC/util/oslib-win32.c" \
        "$QEMU_SRC/io/channel-file.c" \
        "$QEMU_SRC/backends/hostmem-file.c"; do
        echo "  [x86_64-w64-mingw32-gcc] checking ${src#$QEMU_SRC/}..."
        "${CROSS_PREFIX}gcc" -fsyntax-only -Wall -Wno-unused-function \
            "${common_inc[@]}" \
            "$src"
    done

    # 1b. Verify target-specific Win32 & x86_64 WHPX patched sources with x86_64-w64-mingw32-gcc
    cat > "$stub_dir/config-target.h" <<'EOF'
#pragma once
#define CONFIG_I386_DIS 1
#define CONFIG_SOFTMMU 1
#define CONFIG_SYSTEM_ONLY 1
#define CONFIG_TCG 1
#define CONFIG_WHPX 1
#define TARGET_ARCH X86_64
#define TARGET_ARCH_VARIANT X86_64
#define TARGET_BIG_ENDIAN 0
#define TARGET_I386 1
#define TARGET_LONG_BITS 64
#define TARGET_NAME "x86_64"
#define TARGET_NOT_USING_LEGACY_LDST_PHYS_API 1
#define TARGET_X86_64 1
EOF
    for src in \
        "$QEMU_SRC/system/memory.c" \
        "$QEMU_SRC/system/physmem.c" \
        "$QEMU_SRC/accel/whpx/whpx-common.c" \
        "$QEMU_SRC/target/i386/whpx/whpx-all.c" \
        "$QEMU_SRC/target/i386/whpx/whpx-apic.c"; do
        echo "  [x86_64-w64-mingw32-gcc] checking ${src#$QEMU_SRC/}..."
        "${CROSS_PREFIX}gcc" -fsyntax-only -Wall -Wno-unused-function \
            "${common_inc[@]}" \
            -DCOMPILING_PER_TARGET -DNEED_CPU_H \
            '-DCONFIG_TARGET="config-target.h"' \
            '-DCONFIG_DEVICES="x86_64-softmmu-config-devices.h"' \
            "-I$QEMU_SRC/target/i386" \
            "-I$QEMU_SRC/target/i386/whpx" \
            "-I$linux_build/target/i386" \
            "$src"
    done

    # 2. Verify Windows ARM64 WHPX & vGICv3 patched sources with clang --target=aarch64-w64-mingw32
    if command -v clang >/dev/null 2>&1 && [[ -d /usr/x86_64-w64-mingw32/include ]]; then
        cat > "$stub_dir/config-target.h" <<'EOF'
#pragma once
#define CONFIG_SOFTMMU 1
#define CONFIG_SYSTEM_ONLY 1
#define CONFIG_TCG 1
#define CONFIG_WHPX 1
#define TARGET_AARCH64 1
#define TARGET_ARCH AARCH64
#define TARGET_ARCH_VARIANT AARCH64
#define TARGET_ARM 1
#define TARGET_BIG_ENDIAN 0
#define TARGET_LONG_BITS 64
#define TARGET_NAME "aarch64"
#define TARGET_NEED_FDT 1
#define TARGET_NOT_USING_LEGACY_LDST_PHYS_API 1
EOF
        for src in \
            "$QEMU_SRC/target/arm/whpx/whpx-all.c" \
            "$QEMU_SRC/hw/intc/arm_gicv3_whpx.c"; do
            echo "  [clang aarch64-w64-mingw32] checking ${src#$QEMU_SRC/}..."
            clang --target=aarch64-w64-mingw32 -fsyntax-only -Wall -Wno-unused-function \
                -isystem /usr/x86_64-w64-mingw32/include \
                "${common_inc[@]}" \
                -DCOMPILING_PER_TARGET -DNEED_CPU_H \
                '-DCONFIG_TARGET="config-target.h"' \
                '-DCONFIG_DEVICES="aarch64-softmmu-config-devices.h"' \
                "-I$QEMU_SRC/target/arm" \
                "-I$QEMU_SRC/target/arm/whpx" \
                "-I$QEMU_SRC/hw/intc" \
                "-I$linux_build/target/arm" \
                "-I$linux_build/hw/intc" \
                "$src"
        done
    fi

    echo "[build-windows] All Win32 & WHPX (x86_64 + arm64) patched sources passed syntax & type verification."
}

if [[ "$MODE" == "mingw" ]]; then
    run_mingw_build
    echo "[build-windows] MinGW64 build complete:"
    ls -lh "$OUT_DIR/bin" "$OUT_DIR/share"
elif [[ "$MODE" == "docker" ]]; then
    HOST_UID="$(id -u)"
    HOST_GID="$(id -g)"
    if [[ "$ARCH" == "aarch64" ]]; then
        echo "[build-windows] Cross-compiling Windows ARM64 WHPX binaries via mstorsjo/llvm-mingw:latest container..."
        docker run --rm \
            -v "$OSKIT_ROOT:/workspace" \
            -e "OSKIT_TMPDIR=/workspace/.tmp/tmp" \
            -e "JOBS=$JOBS" \
            -e "DEBIAN_FRONTEND=noninteractive" \
            mstorsjo/llvm-mingw:latest \
            bash -euxc '
                SYSROOT=/workspace/.tmp/qemu-build/clangarm64-sysroot
                BUILD=/workspace/.tmp/qemu-build/windows-arm64
                OUT=/workspace/.tmp/runtime-windows-arm64
                trap "chown -R '"$HOST_UID:$HOST_GID"' /workspace/.tmp/qemu-build/clangarm64-sysroot /workspace/.tmp/qemu-build/windows-arm64 /workspace/.tmp/qemu-build/mingw-fdt-arm64 /workspace/.tmp/runtime-windows-arm64 /workspace/.tmp/tmp 2>/dev/null || true" EXIT
                export TMPDIR=/workspace/.tmp/tmp
                mkdir -p "$TMPDIR" "$SYSROOT" "$BUILD" "$OUT/bin" "$OUT/share"

                apt-get update -qq
                apt-get install -y -qq --no-install-recommends \
                    meson zstd flex bison python3-packaging python3-setuptools python3-venv

                if [[ ! -f "$SYSROOT/.sysroot-ready-v1" ]]; then
                    MSYS_URL="https://repo.msys2.org/mingw/clangarm64"
                    DB_ZST="$TMPDIR/clangarm64.db"
                    DB_TAR="$TMPDIR/clangarm64.tar"
                    curl -fsSL --retry 3 "$MSYS_URL/clangarm64.db" -o "$DB_ZST"
                    zstd -dc "$DB_ZST" > "$DB_TAR"

                    python3 - "$DB_TAR" "$MSYS_URL" "$SYSROOT" "$TMPDIR" <<'"'"'PY'"'"'
import os
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

db_tar = Path(sys.argv[1])
base_url = sys.argv[2]
sysroot = Path(sys.argv[3])
tmpdir = Path(sys.argv[4])

wanted = [
    "mingw-w64-clang-aarch64-glib2",
    "mingw-w64-clang-aarch64-pixman",
    "mingw-w64-clang-aarch64-zlib",
    "mingw-w64-clang-aarch64-zstd",
    "mingw-w64-clang-aarch64-bzip2",
    "mingw-w64-clang-aarch64-gettext-runtime",
    "mingw-w64-clang-aarch64-libiconv",
    "mingw-w64-clang-aarch64-pcre2",
    "mingw-w64-clang-aarch64-libffi",
    "mingw-w64-clang-aarch64-libslirp",
]

pkg_files = {}
with tarfile.open(db_tar, "r:") as tf:
    for m in tf.getmembers():
        if not m.name.endswith("/desc"):
            continue
        txt = tf.extractfile(m).read().decode("utf-8", errors="replace")
        name = filename = None
        sec = None
        for line in txt.splitlines():
            if line.startswith("%") and line.endswith("%"):
                sec = line
                continue
            if not line:
                sec = None
                continue
            if sec == "%NAME%":
                name = line
            elif sec == "%FILENAME%":
                filename = line
        if name in wanted and filename:
            pkg_files[name] = filename

missing = [p for p in wanted if p not in pkg_files]
if missing:
    raise SystemExit(f"[build-windows] Missing MSYS2 clangarm64 packages: {missing}")

dl_dir = tmpdir / "msys2-clangarm64-pkgs"
dl_dir.mkdir(parents=True, exist_ok=True)
for pkg in wanted:
    fname = pkg_files[pkg]
    dest = dl_dir / fname
    if not dest.is_file():
        url = f"{base_url}/{fname}"
        print(f"[build-windows] Downloading {url}...", flush=True)
        subprocess.check_call(["curl", "-fsSL", "--retry", "3", url, "-o", str(dest)])
    print(f"[build-windows] Extracting {fname}...", flush=True)
    subprocess.check_call([
        "tar", "--use-compress-program=zstd", "-xf", str(dest),
        "-C", str(sysroot), "--strip-components=1", "clangarm64"
    ])

pc_dir = sysroot / "lib" / "pkgconfig"
if pc_dir.is_dir():
    for pc in pc_dir.glob("*.pc"):
        txt = pc.read_text(encoding="utf-8", errors="replace")
        txt = txt.replace("prefix=/clangarm64", f"prefix={sysroot}")
        txt = txt.replace("prefix=/mingw64", f"prefix={sysroot}")
        txt = txt.replace("-I/clangarm64/", f"-I{sysroot}/")
        txt = txt.replace("-L/clangarm64/", f"-L{sysroot}/")
        pc.write_text(txt, encoding="utf-8")
PY
                    touch "$SYSROOT/.sysroot-ready-v1"
                fi

                if [[ ! -f "$SYSROOT/lib/libfdt.a" || ! -f "$SYSROOT/lib/pkgconfig/libfdt.pc" ]]; then
                    FDT_BUILD=/workspace/.tmp/qemu-build/mingw-fdt-arm64
                    rm -rf "$FDT_BUILD" && mkdir -p "$FDT_BUILD"
                    if [[ -d /workspace/.tmp/qemu-build/mingw-fdt/libfdt ]]; then
                        cp -r /workspace/.tmp/qemu-build/mingw-fdt/libfdt "$FDT_BUILD/libfdt"
                    else
                        DTC_REV=b6910bec11614980a21e46fbccc35934b671bd81
                        curl -fsSL --retry 3 "https://gitlab.com/qemu-project/dtc/-/archive/${DTC_REV}/dtc-${DTC_REV}.tar.gz" -o "$FDT_BUILD/dtc.tar.gz"
                        tar -xf "$FDT_BUILD/dtc.tar.gz" -C "$FDT_BUILD" --strip-components=1
                    fi
                    for c in "$FDT_BUILD"/libfdt/*.c; do
                        aarch64-w64-mingw32-clang -O3 -I"$FDT_BUILD/libfdt" -c "$c" -o "$FDT_BUILD/$(basename "$c" .c).o"
                    done
                    aarch64-w64-mingw32-ar rcs "$SYSROOT/lib/libfdt.a" "$FDT_BUILD"/*.o
                    cp "$FDT_BUILD"/libfdt/*.h "$SYSROOT/include/"
                    mkdir -p "$SYSROOT/lib/pkgconfig"
                    cat > "$SYSROOT/lib/pkgconfig/libfdt.pc" <<EOF
prefix=$SYSROOT
libdir=\${prefix}/lib
includedir=\${prefix}/include

Name: libfdt
Description: Flat Device Tree manipulation
Version: 1.7.0
Libs: -L\${libdir} -lfdt
Cflags: -I\${includedir}
EOF
                fi

                cat > /usr/local/bin/aarch64-w64-mingw32-pkg-config <<EOF
#!/usr/bin/env bash
export PKG_CONFIG_LIBDIR="$SYSROOT/lib/pkgconfig:$SYSROOT/share/pkgconfig"
unset PKG_CONFIG_PATH
exec pkg-config "\$@"
EOF
                chmod +x /usr/local/bin/aarch64-w64-mingw32-pkg-config

                bash /workspace/qemu-custom/scripts/build-windows.sh --mingw \
                    --arch=aarch64 \
                    --sysroot-dir="$SYSROOT" \
                    --build-dir="$BUILD" \
                    --out-dir="$OUT"
                chown -R '"$HOST_UID:$HOST_GID"' "$SYSROOT" "$BUILD" "$OUT" /workspace/.tmp/tmp
            '
        collect_runtime_assets "$OUT_DIR"
        echo "[build-windows] Docker llvm-mingw ARM64 build complete:"
        ls -lh "$OUT_DIR/bin" "$OUT_DIR/share"
    else
        echo "[build-windows] Cross-compiling Windows WHPX binaries via Fedora MinGW64 container..."
        docker run --rm \
            -v "$OSKIT_ROOT:/workspace" \
            -e "OSKIT_TMPDIR=/workspace/.tmp/tmp" \
            -e "JOBS=$JOBS" \
            -e "LIBSLIRP_VERSION=$LIBSLIRP_VERSION" \
            registry.fedoraproject.org/fedora:43 \
            bash -euxc '
                trap "chown -R '"$HOST_UID:$HOST_GID"' /workspace/.tmp/qemu-build/windows /workspace/.tmp/runtime-windows /workspace/.tmp/tmp 2>/dev/null || true" EXIT
                export TMPDIR=/workspace/.tmp/tmp
                mkdir -p "$TMPDIR"
                dnf install -y \
                    bash bison bzip2 ca-certificates curl diffutils findutils flex \
                    gcc git make meson ninja-build patch python3 python3-packaging \
                    python3-setuptools sed tar xz zstd \
                    mingw64-binutils mingw64-bzip2 mingw64-gcc mingw64-gettext \
                    mingw64-glib2 mingw64-libfdt mingw64-libfdt-static \
                    mingw64-pixman mingw64-pkg-config mingw64-zlib mingw64-zstd \
                    mingw64-headers mingw64-crt
                if ! x86_64-w64-mingw32-pkg-config --exists libfdt; then
                    FDT_BUILD=/workspace/.tmp/qemu-build/mingw-fdt
                    rm -rf "$FDT_BUILD" && mkdir -p "$FDT_BUILD"
                    DTC_REV=b6910bec11614980a21e46fbccc35934b671bd81
                    curl -fsSL --retry 3 "https://gitlab.com/qemu-project/dtc/-/archive/${DTC_REV}/dtc-${DTC_REV}.tar.gz" -o "$FDT_BUILD/dtc.tar.gz"
                    tar -xf "$FDT_BUILD/dtc.tar.gz" -C "$FDT_BUILD" --strip-components=1
                    for c in "$FDT_BUILD"/libfdt/*.c; do
                        x86_64-w64-mingw32-gcc -O3 -I"$FDT_BUILD/libfdt" -c "$c" -o "$FDT_BUILD/$(basename "$c" .c).o"
                    done
                    x86_64-w64-mingw32-ar rcs /usr/x86_64-w64-mingw32/sys-root/mingw/lib/libfdt.a "$FDT_BUILD"/*.o
                    cp "$FDT_BUILD"/libfdt/*.h /usr/x86_64-w64-mingw32/sys-root/mingw/include/
                    cat > /usr/x86_64-w64-mingw32/sys-root/mingw/lib/pkgconfig/libfdt.pc <<EOF
prefix=/usr/x86_64-w64-mingw32/sys-root/mingw
libdir=\${prefix}/lib
includedir=\${prefix}/include

Name: libfdt
Description: Flat Device Tree manipulation
Version: 1.7.0
Libs: -L\${libdir} -lfdt
Cflags: -I\${includedir}
EOF
                fi
                bash /workspace/qemu-custom/scripts/build-windows.sh --mingw \
                    --build-dir=/workspace/.tmp/qemu-build/windows \
                    --out-dir=/workspace/.tmp/runtime-windows
                chown -R '"$HOST_UID:$HOST_GID"' /workspace/.tmp/qemu-build /workspace/.tmp/runtime-windows /workspace/.tmp/tmp
            '
        collect_runtime_assets "$OUT_DIR"
        echo "[build-windows] Docker MinGW64 build complete:"
        ls -lh "$OUT_DIR/bin" "$OUT_DIR/share"
    fi
elif [[ "$MODE" == "syntax-check" ]]; then
    run_syntax_check
fi
