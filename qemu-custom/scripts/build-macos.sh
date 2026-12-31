#!/usr/bin/env bash
# Build trimmed headless OSKit QEMU 11.2.0 binaries on macOS (arm64 & x86_64)
# with HVF + MTTCG + slirp + zstd/bzip2/dmg and sign with Hypervisor entitlement.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CUSTOM_DIR="${CUSTOM_DIR:-$(cd "$SCRIPT_DIR/.." && pwd)}"
OSKIT_ROOT="${OSKIT_ROOT:-$(cd "$CUSTOM_DIR/.." && pwd)}"
QEMU_SRC="${QEMU_SRC:-$OSKIT_ROOT/QEMU}"

# Strictly forbid /tmp usage: keep all compiler/meson temp files under OSKit/.tmp
export TMPDIR="${OSKIT_TMPDIR:-$OSKIT_ROOT/.tmp/tmp}"
export TEMP="$TMPDIR"
export TMP="$TMPDIR"

# shellcheck disable=SC1091
source "$CUSTOM_DIR/VERSION"

HOST_ARCH="$(uname -m)"
TARGET_ARCH="$HOST_ARCH"
BUILD_DIR_SET=0
RUNTIME_DIR_SET=0
BUILD_DIR="${BUILD_DIR:-}"
RUNTIME_DIR="${RUNTIME_DIR:-}"
DEPS_DIR="${DEPS_DIR:-$OSKIT_ROOT/.tmp/darwin-x86_64-deps}"
JOBS="${JOBS:-$(sysctl -n hw.ncpu 2>/dev/null || getconf _NPROCESSORS_ONLN || echo 8)}"
ENABLE_LTO=1
RECONFIGURE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch)
            TARGET_ARCH="$2"
            shift 2
            ;;
        --arch=*)
            TARGET_ARCH="${1#*=}"
            shift
            ;;
        --deps-dir=*)
            DEPS_DIR="${1#*=}"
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
            BUILD_DIR="${1#*=}"
            BUILD_DIR_SET=1
            shift
            ;;
        --out-dir=*)
            RUNTIME_DIR="${1#*=}"
            RUNTIME_DIR_SET=1
            shift
            ;;
        *)
            echo "[build-macos] Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

case "$TARGET_ARCH" in
    arm64|aarch64)
        TARGET_ARCH="arm64"
        ;;
    x86_64|amd64)
        TARGET_ARCH="x86_64"
        ;;
    *)
        echo "[build-macos] Unsupported --arch: $TARGET_ARCH (expected arm64 or x86_64)" >&2
        exit 1
        ;;
esac

if [[ "$BUILD_DIR_SET" -eq 0 && -z "$BUILD_DIR" ]]; then
    if [[ "$TARGET_ARCH" == "x86_64" && "$HOST_ARCH" != "x86_64" ]]; then
        BUILD_DIR="$OSKIT_ROOT/.tmp/qemu-build/macos-x86_64"
    else
        BUILD_DIR="$OSKIT_ROOT/.tmp/qemu-build/macos"
    fi
fi

if [[ "$RUNTIME_DIR_SET" -eq 0 && -z "$RUNTIME_DIR" ]]; then
    if [[ "$TARGET_ARCH" == "x86_64" && "$HOST_ARCH" != "x86_64" ]]; then
        RUNTIME_DIR="$OSKIT_ROOT/.tmp/runtime-darwin-amd64"
    else
        RUNTIME_DIR="$OSKIT_ROOT/.tmp/runtime"
    fi
fi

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

prepare_darwin_x86_64_deps() {
    local prefix="$DEPS_DIR/prefix"
    local src_dir="$DEPS_DIR/src"
    local bld_dir="$DEPS_DIR/build"
    local bin_dir="$DEPS_DIR/bin"
    mkdir -p "$prefix/lib/pkgconfig" "$prefix/include" "$src_dir" "$bld_dir" "$bin_dir"

    local min_ver="${MACOSX_DEPLOYMENT_TARGET:-12.0}"
    local sdk_path
    sdk_path="$(xcrun --show-sdk-path)"

    cat > "$bin_dir/clang-x86_64" <<EOF
#!/usr/bin/env bash
exec /usr/bin/clang -arch x86_64 -mmacosx-version-min=${min_ver} -isysroot "${sdk_path}" "\$@"
EOF
    cat > "$bin_dir/clang++-x86_64" <<EOF
#!/usr/bin/env bash
exec /usr/bin/clang++ -arch x86_64 -mmacosx-version-min=${min_ver} -isysroot "${sdk_path}" "\$@"
EOF
    cat > "$bin_dir/pkg-config-x86_64" <<EOF
#!/usr/bin/env bash
export PKG_CONFIG_LIBDIR="${prefix}/lib/pkgconfig:${prefix}/share/pkgconfig"
unset PKG_CONFIG_PATH
exec pkg-config --static "\$@"
EOF
    chmod +x "$bin_dir/clang-x86_64" "$bin_dir/clang++-x86_64" "$bin_dir/pkg-config-x86_64"
    ln -sf clang-x86_64 "$bin_dir/x86_64-apple-darwin-cc"
    ln -sf clang-x86_64 "$bin_dir/x86_64-apple-darwin-gcc"
    ln -sf clang++-x86_64 "$bin_dir/x86_64-apple-darwin-c++"
    ln -sf clang++-x86_64 "$bin_dir/x86_64-apple-darwin-g++"
    ln -sf clang-x86_64 "$bin_dir/x86_64-apple-darwin-objcc"
    ln -sf pkg-config-x86_64 "$bin_dir/x86_64-apple-darwin-pkg-config"
    for tool in ar ranlib nm strip; do
        rm -f "$bin_dir/x86_64-apple-darwin-${tool}"
        cat > "$bin_dir/x86_64-apple-darwin-${tool}" <<EOF
#!/usr/bin/env bash
exec /usr/bin/${tool} "\$@"
EOF
        chmod +x "$bin_dir/x86_64-apple-darwin-${tool}"
    done

    local cross_ini="$DEPS_DIR/x86_64-darwin.ini"
    cat > "$cross_ini" <<EOF
[binaries]
c = '${bin_dir}/clang-x86_64'
cpp = '${bin_dir}/clang++-x86_64'
objc = '${bin_dir}/clang-x86_64'
objcpp = '${bin_dir}/clang++-x86_64'
ar = '/usr/bin/ar'
strip = '/usr/bin/strip'
pkgconfig = '${bin_dir}/pkg-config-x86_64'

[built-in options]
c_args = ['-O3', '-I${prefix}/include']
cpp_args = ['-O3', '-I${prefix}/include']
objc_args = ['-O3', '-I${prefix}/include']
c_link_args = ['-L${prefix}/lib']
cpp_link_args = ['-L${prefix}/lib']
objc_link_args = ['-L${prefix}/lib']

[host_machine]
system = 'darwin'
cpu_family = 'x86_64'
cpu = 'x86_64'
endian = 'little'
EOF

    download_if_missing() {
        local url="$1"
        local out="$2"
        if [[ ! -f "$out" ]]; then
            echo "[build-macos] Downloading $url..."
            curl -fsSL --retry 3 "$url" -o "$out.tmp"
            mv "$out.tmp" "$out"
        fi
    }

    local base_env=(
        "CC=$bin_dir/clang-x86_64"
        "CXX=$bin_dir/clang++-x86_64"
        "OBJC=$bin_dir/clang-x86_64"
        "CFLAGS=-O3 -I$prefix/include"
        "CXXFLAGS=-O3 -I$prefix/include"
        "LDFLAGS=-L$prefix/lib"
        "PKG_CONFIG=$bin_dir/pkg-config-x86_64"
        "PKG_CONFIG_LIBDIR=$prefix/lib/pkgconfig:$prefix/share/pkgconfig"
    )

    # 1. pcre2 (static)
    if [[ ! -f "$prefix/lib/libpcre2-8.a" ]]; then
        download_if_missing "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.45/pcre2-10.45.tar.bz2" "$src_dir/pcre2-10.45.tar.bz2"
        rm -rf "$bld_dir/pcre2" && mkdir -p "$bld_dir/pcre2"
        tar -xf "$src_dir/pcre2-10.45.tar.bz2" -C "$bld_dir/pcre2" --strip-components=1
        (
            cd "$bld_dir/pcre2"
            env "${base_env[@]}" ./configure \
                --prefix="$prefix" \
                --host=x86_64-apple-darwin \
                --enable-static --disable-shared \
                --enable-pcre2-8 --disable-pcre2-16 --disable-pcre2-32 \
                --disable-pcre2grep-libz --disable-pcre2grep-libbz2
            make -j"$JOBS" install
        )
    fi

    # 2. gettext-runtime (static libintl.a)
    if [[ ! -f "$prefix/lib/libintl.a" ]]; then
        download_if_missing "https://ftpmirror.gnu.org/gettext/gettext-0.23.1.tar.xz" "$src_dir/gettext-0.23.1.tar.xz"
        rm -rf "$bld_dir/gettext" && mkdir -p "$bld_dir/gettext"
        tar -xf "$src_dir/gettext-0.23.1.tar.xz" -C "$bld_dir/gettext" --strip-components=1
        (
            cd "$bld_dir/gettext/gettext-runtime"
            env "${base_env[@]}" ./configure \
                --prefix="$prefix" \
                --host=x86_64-apple-darwin \
                --enable-static --disable-shared \
                --disable-java --disable-csharp --disable-c++ \
                --disable-libasprintf --without-emacs \
                --with-included-gettext
            make -j"$JOBS" -C intl install
        )
    fi

    # 3. libffi (static)
    if [[ ! -f "$prefix/lib/libffi.a" ]]; then
        download_if_missing "https://github.com/libffi/libffi/releases/download/v3.4.7/libffi-3.4.7.tar.gz" "$src_dir/libffi-3.4.7.tar.gz"
        rm -rf "$bld_dir/libffi" && mkdir -p "$bld_dir/libffi"
        tar -xf "$src_dir/libffi-3.4.7.tar.gz" -C "$bld_dir/libffi" --strip-components=1
        (
            cd "$bld_dir/libffi"
            env "${base_env[@]}" ./configure \
                --prefix="$prefix" \
                --host=x86_64-apple-darwin \
                --enable-static --disable-shared \
                --disable-docs
            make -j"$JOBS" install
        )
    fi

    # 4. glib (static)
    if [[ ! -f "$prefix/lib/libglib-2.0.a" ]]; then
        download_if_missing "https://download.gnome.org/sources/glib/2.84/glib-2.84.1.tar.xz" "$src_dir/glib-2.84.1.tar.xz"
        rm -rf "$bld_dir/glib" && mkdir -p "$bld_dir/glib"
        tar -xf "$src_dir/glib-2.84.1.tar.xz" -C "$bld_dir/glib" --strip-components=1
        (
            cd "$bld_dir/glib"
            meson setup _build \
                --cross-file "$cross_ini" \
                --prefix="$prefix" \
                --libdir=lib \
                --buildtype=release \
                -Ddefault_library=static \
                -Dtests=false \
                -Dinstalled_tests=false \
                -Dintrospection=disabled \
                -Ddocumentation=false \
                -Dman-pages=disabled \
                -Dnls=disabled \
                -Ddtrace=false \
                -Dsystemtap=false \
                -Dglib_debug=disabled
            ninja -C _build -j"$JOBS" install
        )
    fi

    # 5. pixman (static)
    if [[ ! -f "$prefix/lib/libpixman-1.a" ]]; then
        download_if_missing "https://cairographics.org/releases/pixman-0.44.2.tar.gz" "$src_dir/pixman-0.44.2.tar.gz"
        rm -rf "$bld_dir/pixman" && mkdir -p "$bld_dir/pixman"
        tar -xf "$src_dir/pixman-0.44.2.tar.gz" -C "$bld_dir/pixman" --strip-components=1
        (
            cd "$bld_dir/pixman"
            meson setup _build \
                --cross-file "$cross_ini" \
                --prefix="$prefix" \
                --libdir=lib \
                --buildtype=release \
                -Ddefault_library=static \
                -Dtests=disabled \
                -Ddemos=disabled \
                -Dgtk=disabled \
                -Dlibpng=disabled
            ninja -C _build -j"$JOBS" install
        )
    fi

    # 6. zstd (static)
    if [[ ! -f "$prefix/lib/libzstd.a" ]]; then
        download_if_missing "https://github.com/facebook/zstd/releases/download/v${ZSTD_VERSION}/zstd-${ZSTD_VERSION}.tar.gz" "$src_dir/zstd-${ZSTD_VERSION}.tar.gz"
        rm -rf "$bld_dir/zstd" && mkdir -p "$bld_dir/zstd"
        tar -xf "$src_dir/zstd-${ZSTD_VERSION}.tar.gz" -C "$bld_dir/zstd" --strip-components=1
        (
            cd "$bld_dir/zstd/lib"
            make -j"$JOBS" CC="$bin_dir/clang-x86_64" CFLAGS="-O3" libzstd.a
            cp libzstd.a "$prefix/lib/libzstd.a"
            cp zstd.h zstd_errors.h zdict.h "$prefix/include/"
            cat > "$prefix/lib/pkgconfig/libzstd.pc" <<EOF
prefix=${prefix}
libdir=\${prefix}/lib
includedir=\${prefix}/include

Name: zstd
Description: fast lossless compression algorithm library
Version: ${ZSTD_VERSION}
Libs: -L\${libdir} -lzstd
Cflags: -I\${includedir}
EOF
        )
    fi

    # 7. libslirp (static)
    if [[ ! -f "$prefix/lib/libslirp.a" ]]; then
        download_if_missing "https://gitlab.freedesktop.org/slirp/libslirp/-/archive/v${LIBSLIRP_VERSION}/libslirp-v${LIBSLIRP_VERSION}.tar.gz" "$src_dir/libslirp-v${LIBSLIRP_VERSION}.tar.gz"
        rm -rf "$bld_dir/libslirp" && mkdir -p "$bld_dir/libslirp"
        tar -xf "$src_dir/libslirp-v${LIBSLIRP_VERSION}.tar.gz" -C "$bld_dir/libslirp" --strip-components=1
        (
            cd "$bld_dir/libslirp"
            meson setup _build \
                --cross-file "$cross_ini" \
                --prefix="$prefix" \
                --libdir=lib \
                --buildtype=release \
                -Ddefault_library=static
            ninja -C _build -j"$JOBS" install
        )
    fi

    # 8. libfdt (static)
    if [[ ! -f "$prefix/lib/libfdt.a" ]]; then
        local dtc_rev="b6910bec11614980a21e46fbccc35934b671bd81"
        download_if_missing "https://gitlab.com/qemu-project/dtc/-/archive/${dtc_rev}/dtc-${dtc_rev}.tar.gz" "$src_dir/dtc-${dtc_rev}.tar.gz"
        rm -rf "$bld_dir/dtc" && mkdir -p "$bld_dir/dtc"
        tar -xf "$src_dir/dtc-${dtc_rev}.tar.gz" -C "$bld_dir/dtc" --strip-components=1
        (
            cd "$bld_dir/dtc"
            for c in libfdt/*.c; do
                "$bin_dir/clang-x86_64" -O3 -Ilibfdt -c "$c" -o "$(basename "$c" .c).o"
            done
            ar rcs "$prefix/lib/libfdt.a" ./*.o
            cp libfdt/*.h "$prefix/include/"
            cat > "$prefix/lib/pkgconfig/libfdt.pc" <<EOF
prefix=${prefix}
libdir=\${prefix}/lib
includedir=\${prefix}/include

Name: libfdt
Description: Flat Device Tree manipulation
Version: 1.7.0
Libs: -L\${libdir} -lfdt
Cflags: -I\${includedir}
EOF
        )
    fi

    # Ensure strictly static linking against prefix (remove any stray dylibs)
    rm -f "$prefix"/lib/*.dylib
}

CROSS_ARGS=()
EXTRA_LDFLAGS=()
if [[ "$TARGET_ARCH" == "arm64" ]]; then
    ARCH_CFLAGS="-O3 -mcpu=apple-m1"
else
    ARCH_CFLAGS="-O3 -march=x86-64-v2"
    if [[ "$HOST_ARCH" != "x86_64" ]]; then
        prepare_darwin_x86_64_deps
        export PATH="$DEPS_DIR/bin:$PATH"
        ARCH_CFLAGS="$ARCH_CFLAGS -I$DEPS_DIR/prefix/include"
        EXTRA_LDFLAGS+=("--extra-ldflags=-L$DEPS_DIR/prefix/lib")
        CROSS_ARGS+=(
            --cross-prefix=x86_64-apple-darwin-
            --cpu=x86_64
            --cc="$DEPS_DIR/bin/clang-x86_64"
            --cxx="$DEPS_DIR/bin/clang++-x86_64"
            --objcc="$DEPS_DIR/bin/clang-x86_64"
        )
        export PKG_CONFIG="$DEPS_DIR/bin/pkg-config-x86_64"
        export PKG_CONFIG_LIBDIR="$DEPS_DIR/prefix/lib/pkgconfig:$DEPS_DIR/prefix/share/pkgconfig"
        unset PKG_CONFIG_PATH
    fi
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
    ${EXTRA_LDFLAGS[@]+"${EXTRA_LDFLAGS[@]}"} \
    ${CROSS_ARGS[@]+"${CROSS_ARGS[@]}"} \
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

BASE_RUNTIME="$OSKIT_ROOT/.tmp/runtime"
if [[ "$RUNTIME_DIR" != "$BASE_RUNTIME" ]]; then
    if [[ -f "$BASE_RUNTIME/share/ambrosia.bin" ]]; then
        cp "$BASE_RUNTIME/share/ambrosia.bin" "$RUNTIME_DIR/share/ambrosia.bin"
    fi
    if [[ -d "$BASE_RUNTIME/share/tier2" ]]; then
        rm -rf "$RUNTIME_DIR/share/tier2"
        cp -r "$BASE_RUNTIME/share/tier2" "$RUNTIME_DIR/share/tier2"
    fi
    if [[ -d "$BASE_RUNTIME/agents" ]]; then
        rm -rf "$RUNTIME_DIR/agents"
        cp -r "$BASE_RUNTIME/agents" "$RUNTIME_DIR/agents"
    fi
fi

echo "[build-macos] Built and signed HVF binaries in $RUNTIME_DIR/bin:"
ls -lh "$RUNTIME_DIR/bin" "$RUNTIME_DIR/share"
