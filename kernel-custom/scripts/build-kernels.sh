#!/usr/bin/env bash
# Build OSKit custom Linux LTS guest kernels (x86_64 bzImage + arm64 Image)
# inside a debian:trixie-slim container with zero host /tmp usage.
#
# Usage:
#   ./kernel-custom/scripts/build-kernels.sh [--arch all|amd64|arm64]
#
# Outputs:
#   .tmp/kernels/oskit-vmlinuz-x86_64
#   .tmp/kernels/oskit-vmlinuz-aarch64
#   (also copied into .tmp/runtime/share/kernels/)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KERNEL_SRC_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${KERNEL_SRC_DIR}/.." && pwd)"

ARCH_ARG="all"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      ARCH_ARG="${2:-}"
      shift 2
      ;;
    --arch=*)
      ARCH_ARG="${1#--arch=}"
      shift
      ;;
    all|amd64|x86_64|arm64|aarch64)
      ARCH_ARG="$1"
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--arch all|amd64|arm64]"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

case "${ARCH_ARG}" in
  all) TARGETS="x86_64 aarch64" ;;
  amd64|x86_64) TARGETS="x86_64" ;;
  arm64|aarch64) TARGETS="aarch64" ;;
  *)
    echo "ERROR: invalid --arch '${ARCH_ARG}' (expected all|amd64|arm64)" >&2
    exit 1
    ;;
esac

KVER="$(tr -d '[:space:]' < "${KERNEL_SRC_DIR}/VERSION")"
if [[ -z "${KVER}" ]]; then
  echo "ERROR: empty VERSION in ${KERNEL_SRC_DIR}/VERSION" >&2
  exit 1
fi

BUILD_DIR="${REPO_ROOT}/.tmp/kernel-build"
OUT_DIR="${REPO_ROOT}/.tmp/kernels"
RUNTIME_KERNELS_DIR="${REPO_ROOT}/.tmp/runtime/share/kernels"
BUILDER_IMAGE="${OSKIT_KERNEL_BUILDER_IMAGE:-debian:trixie-slim}"
MAX_KERNEL_BYTES=$((12 * 1024 * 1024))

mkdir -p "${BUILD_DIR}" "${OUT_DIR}" "${RUNTIME_KERNELS_DIR}"

echo "Building OSKit custom Linux ${KVER} kernel(s): ${TARGETS}"
echo "  build cache: ${BUILD_DIR}"
echo "  output dir:  ${OUT_DIR}"
echo "  image:       ${BUILDER_IMAGE}"

docker run --rm \
  -e "KVER=${KVER}" \
  -e "TARGETS=${TARGETS}" \
  -e "HOST_UID=$(id -u)" \
  -e "HOST_GID=$(id -g)" \
  -e "MAX_KERNEL_BYTES=${MAX_KERNEL_BYTES}" \
  -e "DEBIAN_FRONTEND=noninteractive" \
  -v "${KERNEL_SRC_DIR}:/src:ro" \
  -v "${BUILD_DIR}:/build" \
  -v "${OUT_DIR}:/out" \
  "${BUILDER_IMAGE}" \
  bash -euo pipefail -c '
    trap '\''chown -R "${HOST_UID}:${HOST_GID}" /out /build 2>/dev/null || true'\'' EXIT
    need_pkgs="ca-certificates build-essential flex bison bc libssl-dev libelf-dev curl xz-utils cpio kmod rsync lz4 patch python3"
    host_arch="$(uname -m)"
    for t in ${TARGETS}; do
      if [[ "${t}" == "aarch64" && "${host_arch}" != "aarch64" ]]; then
        need_pkgs="${need_pkgs} gcc-aarch64-linux-gnu"
      fi
      if [[ "${t}" == "x86_64" && "${host_arch}" != "x86_64" ]]; then
        need_pkgs="${need_pkgs} gcc-x86-64-linux-gnu"
      fi
    done

    apt-get update -qq
    apt-get install -y -qq --no-install-recommends ${need_pkgs} >/dev/null

    export TMPDIR=/build/tmp
    mkdir -p "${TMPDIR}"

    tarball="/build/linux-${KVER}.tar.xz"
    srcdir="/build/linux-${KVER}"
    if [[ ! -f "${srcdir}/Makefile" || ! -f "${srcdir}/scripts/Kbuild.include" ]]; then
      if [[ ! -s "${tarball}" ]]; then
        major="${KVER%%.*}"
        url="https://cdn.kernel.org/pub/linux/kernel/v${major}.x/linux-${KVER}.tar.xz"
        echo "Downloading ${url}..."
        curl -fSL --retry 3 --retry-delay 2 -o "${tarball}.part" "${url}"
        mv "${tarball}.part" "${tarball}"
      fi
      echo "Extracting linux-${KVER}..."
      rm -rf "${srcdir}"
      tar -xJf "${tarball}" -C /build
    fi

    cd "${srcdir}"

    # Apply patches cleanly (reverse first if previously applied on cached tree).
    shopt -s nullglob
    patches=(/src/patches/*.patch)
    if (( ${#patches[@]} > 0 )); then
      for (( idx=${#patches[@]}-1; idx>=0; idx-- )); do
        p="${patches[idx]}"
        if patch -p1 -R -s -f --dry-run < "${p}" >/dev/null 2>&1; then
          patch -p1 -R -s < "${p}"
        fi
      done
      for p in "${patches[@]}"; do
        echo "Applying patch: $(basename "${p}")"
        patch -p1 --fuzz=0 -N -s < "${p}"
      done
    fi

    check_config() {
      local expected_file="$1"
      local dotconfig="$2"
      local missing=0
      while IFS= read -r line; do
        [[ "${line}" =~ ^CONFIG_[A-Z0-9_]+=y$ ]] || continue
        if ! grep -qxF "${line}" "${dotconfig}"; then
          echo "MISSING: ${line}" >&2
          missing=1
        fi
      done < "${expected_file}"
      while IFS= read -r line; do
        [[ "${line}" =~ ^CONFIG_[A-Z0-9_]+=n$ ]] || continue
        local sym="${line%=n}"
        if grep -qxF "${sym}=y" "${dotconfig}" || grep -qxF "${sym}=m" "${dotconfig}"; then
          echo "UNEXPECTED ENABLED: ${sym}" >&2
          missing=1
        fi
      done < "${expected_file}"
      if [[ "${missing}" -ne 0 ]]; then
        echo "ERROR: config verification failed for ${dotconfig}" >&2
        exit 1
      fi
    }

    for t in ${TARGETS}; do
      if [[ "${t}" == "x86_64" ]]; then
        karch="x86_64"
        frag="/src/configs/x86_64-oskit.config"
        cross=""
        [[ "${host_arch}" != "x86_64" ]] && cross="x86_64-linux-gnu-"
        img_rel="arch/x86/boot/bzImage"
        make_target="bzImage"
        out_name="oskit-vmlinuz-x86_64"
      else
        karch="arm64"
        frag="/src/configs/aarch64-oskit.config"
        cross=""
        [[ "${host_arch}" != "aarch64" ]] && cross="aarch64-linux-gnu-"
        img_rel="arch/arm64/boot/Image"
        make_target="Image"
        out_name="oskit-vmlinuz-aarch64"
      fi

      objdir="/build/obj-${t}"
      merged="/build/merged-${t}.config"
      mkdir -p "${objdir}"
      cat /src/configs/common-oskit.config "${frag}" > "${merged}"

      echo "Configuring ${t} (ARCH=${karch}, CROSS_COMPILE=${cross:-<native>})..."
      make -s O="${objdir}" ARCH="${karch}" CROSS_COMPILE="${cross}" allnoconfig KCONFIG_ALLCONFIG="${merged}"
      check_config "${merged}" "${objdir}/.config"

      echo "Building ${t} (${make_target}) with $(nproc) jobs..."
      make -s -j"$(nproc)" O="${objdir}" ARCH="${karch}" CROSS_COMPILE="${cross}" "${make_target}"

      cp "${objdir}/${img_rel}" "/out/${out_name}"
      cp "${objdir}/.config" "/out/${out_name}.config"
      chmod 0644 "/out/${out_name}" "/out/${out_name}.config"

      size_bytes="$(stat -c%s "/out/${out_name}")"
      echo "Built /out/${out_name}: ${size_bytes} bytes"
      if (( size_bytes >= MAX_KERNEL_BYTES )); then
        echo "ERROR: /out/${out_name} (${size_bytes} bytes) exceeds 12 MiB limit (${MAX_KERNEL_BYTES})" >&2
        exit 1
      fi
    done

    chown -R "${HOST_UID}:${HOST_GID}" /out /build
  '

for t in ${TARGETS}; do
  name="oskit-vmlinuz-${t}"
  src="${OUT_DIR}/${name}"
  dst="${RUNTIME_KERNELS_DIR}/${name}"
  cp -f "${src}" "${dst}"
  chmod 0644 "${dst}"
  size_bytes="$(stat -c%s "${src}")"
  sha="$(sha256sum "${src}" | awk '{print $1}')"
  printf "%s\t%s bytes (%.2f MiB)\tsha256:%s\n" \
    "${name}" "${size_bytes}" "$(uv run python -c "print(${size_bytes}/1048576)")" "${sha}"
done
