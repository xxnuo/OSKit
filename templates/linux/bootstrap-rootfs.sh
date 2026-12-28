#!/usr/bin/env bash
set -euo pipefail

# Build a compact ext4 base.raw disk image from a local rootfs directory or tarball
# (Ubuntu / Debian / Alpine), injecting oskit-agent and a fast PID 1 / init launcher.
#
# Usage:
#   ./bootstrap-rootfs.sh \
#     --rootfs /path/to/rootfs-dir-or-tarball \
#     --agent /path/to/oskit-agent \
#     --out /path/to/base.raw \
#     [--size 8G] \
#     [--label oskit-root] \
#     [--arch amd64|arm64]

ROOTFS_SRC=""
AGENT_BIN=""
OUT_RAW=""
DISK_SIZE="8G"
FS_LABEL="oskit-root"
ARCH="amd64"
WORK_DIR=""

usage() {
    sed -n '3,14p' "$0"
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --rootfs) ROOTFS_SRC="$2"; shift 2 ;;
        --agent) AGENT_BIN="$2"; shift 2 ;;
        --out) OUT_RAW="$2"; shift 2 ;;
        --size) DISK_SIZE="$2"; shift 2 ;;
        --label) FS_LABEL="$2"; shift 2 ;;
        --arch) ARCH="$2"; shift 2 ;;
        -h|--help) usage ;;
        *) echo "Unknown option: $1" >&2; usage ;;
    esac
done

if [[ -z "$ROOTFS_SRC" || -z "$AGENT_BIN" || -z "$OUT_RAW" ]]; then
    echo "Error: --rootfs, --agent, and --out are required." >&2
    usage
fi

if [[ ! -e "$ROOTFS_SRC" ]]; then
    echo "Error: rootfs source not found: $ROOTFS_SRC" >&2
    exit 1
fi
if [[ ! -f "$AGENT_BIN" ]]; then
    echo "Error: oskit-agent binary not found: $AGENT_BIN" >&2
    exit 1
fi

OUT_ABS="$(realpath -m "$OUT_RAW")"
OUT_DIR="$(dirname "$OUT_ABS")"
mkdir -p "$OUT_DIR"

# Keep temporary staging beside output rather than /tmp.
WORK_DIR="$(mktemp -d "${OUT_DIR}/.oskit-bootstrap-XXXXXX")"
STAGING="${WORK_DIR}/rootfs"
mkdir -p "$STAGING"

cleanup() {
    if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
        rm -rf "$WORK_DIR"
    fi
}
trap cleanup EXIT

if [[ -d "$ROOTFS_SRC" ]]; then
    cp -a "${ROOTFS_SRC}/." "$STAGING/"
else
    case "$ROOTFS_SRC" in
        *.tar.zst|*.tzst)
            zstd -dc "$ROOTFS_SRC" | tar -xpf - -C "$STAGING"
            ;;
        *.tar.gz|*.tgz)
            tar -xzpf "$ROOTFS_SRC" -C "$STAGING"
            ;;
        *.tar.xz)
            tar -xJpf "$ROOTFS_SRC" -C "$STAGING"
            ;;
        *.tar)
            tar -xpf "$ROOTFS_SRC" -C "$STAGING"
            ;;
        *)
            echo "Error: unsupported rootfs archive format: $ROOTFS_SRC" >&2
            exit 1
            ;;
    esac
fi

# Inject static oskit-agent binary.
install -d -m 0755 \
    "$STAGING/usr/local/bin" \
    "$STAGING/etc/oskit" \
    "$STAGING/workspace" \
    "$STAGING/cache" \
    "$STAGING/proc" \
    "$STAGING/sys" \
    "$STAGING/dev" \
    "$STAGING/run" \
    "$STAGING/tmp"
chmod 1777 "$STAGING/tmp"
install -m 0755 "$AGENT_BIN" "$STAGING/usr/local/bin/oskit-agent"

# Minimal fast-boot /init wrapper for direct-kernel mode (falls back cleanly when systemd exists).
cat > "$STAGING/usr/local/sbin/oskit-init" <<'EOF'
#!/bin/sh
set -e
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /run /tmp
mount -t devpts devpts /dev/pts -o gid=5,mode=620 2>/dev/null || true
mount -t tmpfs tmpfs /dev/shm 2>/dev/null || true
mount -t tmpfs tmpfs /run 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true
hostname oskit-vm 2>/dev/null || true
ip link set lo up 2>/dev/null || true
exec /usr/local/bin/oskit-agent
EOF
chmod 0755 "$STAGING/usr/local/sbin/oskit-init"

if [[ ! -e "$STAGING/init" ]]; then
    ln -sf /usr/local/sbin/oskit-init "$STAGING/init"
fi

# Register systemd unit when booting full Ubuntu/Debian systemd rootfs images.
if [[ -d "$STAGING/etc/systemd/system" ]]; then
    cat > "$STAGING/etc/systemd/system/oskit-agent.service" <<'EOF'
[Unit]
Description=OSKit Guest Control Agent
DefaultDependencies=no
After=local-fs.target systemd-udev-settle.service
Before=multi-user.target

[Service]
Type=simple
ExecStart=/usr/local/bin/oskit-agent
Restart=always
RestartSec=1
Nice=-10
OOMScoreAdjust=-900

[Install]
WantedBy=multi-user.target
EOF
    install -d -m 0755 "$STAGING/etc/systemd/system/multi-user.target.wants"
    ln -sf /etc/systemd/system/oskit-agent.service \
        "$STAGING/etc/systemd/system/multi-user.target.wants/oskit-agent.service"
fi

# Record basic metadata for runtime inspection.
cat > "$STAGING/etc/oskit/image-meta.env" <<EOF
OSKIT_ARCH=${ARCH}
OSKIT_FS_LABEL=${FS_LABEL}
EOF

# Remove stale resolv.conf symlinks and cache files to keep image lean.
rm -rf "$STAGING/var/cache/apt/archives/"*.deb "$STAGING/var/cache/apk/"*

# Create sparse raw disk image and populate ext4 without requiring root mount privileges.
truncate -s "$DISK_SIZE" "${WORK_DIR}/base.raw"
if command -v mkfs.ext4 >/dev/null 2>&1; then
    mkfs.ext4 \
        -F \
        -q \
        -L "$FS_LABEL" \
        -O ^has_journal,sparse_super,fast_commit \
        -E lazy_itable_init=0,lazy_journal_init=0,discard \
        -d "$STAGING" \
        "${WORK_DIR}/base.raw"
else
    echo "Error: mkfs.ext4 (e2fsprogs >= 1.43) is required to build ext4 base.raw." >&2
    exit 1
fi

mv -f "${WORK_DIR}/base.raw" "$OUT_ABS"
chmod 0444 "$OUT_ABS"
echo "Created OSKit Linux base image: ${OUT_ABS} (${DISK_SIZE}, arch=${ARCH})"
