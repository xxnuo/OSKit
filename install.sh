#!/usr/bin/env bash
set -euo pipefail

REPO="${OSKIT_REPO:-xxnuo/OSKit}"
VERSION="${OSKIT_VERSION:-}"
INSTALL_DIR="${OSKIT_INSTALL_DIR:-$HOME/.local/bin}"
RUNTIME_DIR="${OSKIT_RUNTIME_DIR:-$HOME/.oskit/runtime}"
FROM_SOURCE=0

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Install OSKit on Linux or macOS from GitHub Releases or local Cargo source.

Options:
  --version <ver>       Release version/tag to install (e.g. v0.1.0 or 0.1.0)
  --dir <path>          Binary install directory (default: $HOME/.local/bin)
  --runtime-dir <path>  Runtime bundle directory (default: $HOME/.oskit/runtime)
  --repo <owner/repo>   GitHub repository (default: xxnuo/OSKit)
  --from-source         Build and install from the current OSKit checkout
  -h, --help            Show this help message

Environment variables:
  OSKIT_VERSION, OSKIT_INSTALL_DIR, OSKIT_RUNTIME_DIR, OSKIT_REPO
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "Missing value for --version" >&2; exit 1; }
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#*=}"
      shift
      ;;
    --dir|--install-dir)
      [ "$#" -ge 2 ] || { echo "Missing value for $1" >&2; exit 1; }
      INSTALL_DIR="$2"
      shift 2
      ;;
    --dir=*|--install-dir=*)
      INSTALL_DIR="${1#*=}"
      shift
      ;;
    --runtime-dir)
      [ "$#" -ge 2 ] || { echo "Missing value for --runtime-dir" >&2; exit 1; }
      RUNTIME_DIR="$2"
      shift 2
      ;;
    --runtime-dir=*)
      RUNTIME_DIR="${1#*=}"
      shift
      ;;
    --repo)
      [ "$#" -ge 2 ] || { echo "Missing value for --repo" >&2; exit 1; }
      REPO="$2"
      shift 2
      ;;
    --repo=*)
      REPO="${1#*=}"
      shift
      ;;
    --from-source)
      FROM_SOURCE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

OS_RAW="$(uname -s)"
case "$OS_RAW" in
  Linux)  OS="linux" ;;
  Darwin) OS="darwin" ;;
  *)
    echo "Unsupported OS: $OS_RAW (use install.ps1 on Windows)" >&2
    exit 1
    ;;
esac

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64)  ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH_RAW" >&2
    exit 1
    ;;
esac

mkdir -p "$INSTALL_DIR"

WORK_DIR="$(mktemp -d "${INSTALL_DIR}/.oskit-install.XXXXXX")"
TMP_BIN=""
cleanup() {
  if [ -n "$TMP_BIN" ] && [ -e "$TMP_BIN" ]; then
    rm -f "$TMP_BIN"
  fi
  if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "Neither sha256sum nor shasum is available for SHA-256 verification" >&2
    exit 1
  fi
}

install_binary_atomic() {
  local src="$1"
  local dest="$INSTALL_DIR/oskit"
  TMP_BIN="$(mktemp "${INSTALL_DIR}/.oskit.bin.XXXXXX")"
  cp "$src" "$TMP_BIN"
  chmod 0755 "$TMP_BIN"
  mv -f "$TMP_BIN" "$dest"
  TMP_BIN=""
}

is_oskit_checkout() {
  [ -f "Cargo.toml" ] && [ -f "crates/oskit/Cargo.toml" ] && grep -q 'name = "oskit"' crates/oskit/Cargo.toml
}

if [ "$FROM_SOURCE" -eq 1 ] || { [ -z "$VERSION" ] && is_oskit_checkout && command -v cargo >/dev/null 2>&1; }; then
  if ! is_oskit_checkout; then
    echo "--from-source requires running inside an OSKit source checkout" >&2
    exit 1
  fi
  if ! command -v cargo >/dev/null 2>&1; then
    echo "cargo is required to build OSKit from source" >&2
    exit 1
  fi
  echo "Building oskit from source..."
  TARGET_DIR="${CARGO_TARGET_DIR:-target}"
  cargo build --release -p oskit
  install_binary_atomic "${TARGET_DIR}/release/oskit"
  echo "Installed: $INSTALL_DIR/oskit"
  echo "Ensure $INSTALL_DIR is in your PATH."
  exit 0
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required to download OSKit releases" >&2
  exit 1
fi

if [ -z "$VERSION" ]; then
  echo "Resolving latest OSKit release from github.com/${REPO}..."
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)"
  if [ -z "$TAG" ]; then
    echo "Failed to resolve latest release tag for ${REPO}; pass --version <tag> or --from-source." >&2
    exit 1
  fi
else
  TAG="$VERSION"
fi

VER_NO_V="${TAG#v}"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
ASSET="oskit-runtime-${OS}-${ARCH}-${VER_NO_V}.tar.gz"
ASSET_ALT="oskit-runtime-${OS}-${ARCH}-${TAG}.tar.gz"

SUMS_FILE="${WORK_DIR}/SHA256SUMS"
EXPECTED_SHA=""

if curl -fsSL "${BASE_URL}/SHA256SUMS" -o "$SUMS_FILE" 2>/dev/null; then
  EXPECTED_SHA="$(awk -v f="$ASSET" '$2 == f || $2 == "*"f {print $1; exit}' "$SUMS_FILE")"
  if [ -z "$EXPECTED_SHA" ] && [ "$ASSET_ALT" != "$ASSET" ]; then
    EXPECTED_SHA="$(awk -v f="$ASSET_ALT" '$2 == f || $2 == "*"f {print $1; exit}' "$SUMS_FILE")"
    if [ -n "$EXPECTED_SHA" ]; then
      ASSET="$ASSET_ALT"
    fi
  fi
fi

if [ -z "$EXPECTED_SHA" ]; then
  if curl -fsSL "${BASE_URL}/${ASSET}.sha256" -o "${WORK_DIR}/asset.sha256" 2>/dev/null; then
    EXPECTED_SHA="$(awk '{print $1; exit}' "${WORK_DIR}/asset.sha256")"
  elif [ "$ASSET_ALT" != "$ASSET" ] && curl -fsSL "${BASE_URL}/${ASSET_ALT}.sha256" -o "${WORK_DIR}/asset.sha256" 2>/dev/null; then
    ASSET="$ASSET_ALT"
    EXPECTED_SHA="$(awk '{print $1; exit}' "${WORK_DIR}/asset.sha256")"
  fi
fi

if [ -z "$EXPECTED_SHA" ]; then
  echo "Unable to fetch SHA256SUMS for ${ASSET} from ${BASE_URL}" >&2
  exit 1
fi

ARCHIVE_PATH="${WORK_DIR}/${ASSET}"
echo "Downloading ${BASE_URL}/${ASSET}..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "$ARCHIVE_PATH"

ACTUAL_SHA="$(sha256_file "$ARCHIVE_PATH")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "SHA-256 checksum mismatch for ${ASSET}!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi
echo "SHA-256 verified: ${ACTUAL_SHA}"

EXTRACT_DIR="${WORK_DIR}/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

BUNDLE_ROOT="$EXTRACT_DIR"
TOP_ENTRIES=("$EXTRACT_DIR"/*)
if [ "${#TOP_ENTRIES[@]}" -eq 1 ] && [ -d "${TOP_ENTRIES[0]}" ]; then
  BUNDLE_ROOT="${TOP_ENTRIES[0]}"
fi

BIN_CANDIDATE=""
if [ -f "${BUNDLE_ROOT}/bin/oskit" ]; then
  BIN_CANDIDATE="${BUNDLE_ROOT}/bin/oskit"
elif [ -f "${BUNDLE_ROOT}/oskit" ]; then
  BIN_CANDIDATE="${BUNDLE_ROOT}/oskit"
fi

if [ -z "$BIN_CANDIDATE" ]; then
  echo "Archive ${ASSET} does not contain an oskit binary" >&2
  exit 1
fi

install_binary_atomic "$BIN_CANDIDATE"

# Atomically install accompanying runtime assets (QEMU / firmware / guest agents) if present.
if [ -d "${BUNDLE_ROOT}/qemu" ] || [ -d "${BUNDLE_ROOT}/firmware" ] || [ -d "${BUNDLE_ROOT}/agents" ] || [ -d "${BUNDLE_ROOT}/bin" ]; then
  RUNTIME_PARENT="$(dirname "$RUNTIME_DIR")"
  mkdir -p "$RUNTIME_PARENT"
  STAGED_RT="$(mktemp -d "${RUNTIME_PARENT}/.oskit-runtime-stage.XXXXXX")"
  cp -R "${BUNDLE_ROOT}/." "$STAGED_RT/"
  BACKUP_RT=""
  if [ -e "$RUNTIME_DIR" ]; then
    BACKUP_RT="${RUNTIME_PARENT}/.oskit-runtime-old.$$"
    rm -rf "$BACKUP_RT"
    mv "$RUNTIME_DIR" "$BACKUP_RT"
  fi
  if mv "$STAGED_RT" "$RUNTIME_DIR"; then
    if [ -n "$BACKUP_RT" ]; then
      rm -rf "$BACKUP_RT"
    fi
  else
    if [ -n "$BACKUP_RT" ] && [ ! -e "$RUNTIME_DIR" ]; then
      mv "$BACKUP_RT" "$RUNTIME_DIR" || true
    fi
    rm -rf "$STAGED_RT"
    echo "Failed to install runtime directory into $RUNTIME_DIR" >&2
    exit 1
  fi
  echo "Installed runtime bundle: $RUNTIME_DIR"
fi

echo "Installed: $INSTALL_DIR/oskit"
echo "Make sure $INSTALL_DIR is in your PATH."
