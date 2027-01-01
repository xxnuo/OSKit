#!/usr/bin/env bash
# Build OSKit custom Linux LTS guest kernels (x86_64 bzImage + arm64 Image)
# inside a debian:trixie-slim container with zero host /tmp usage.
#
# Usage:
#   ./kernel-custom/scripts/build-kernels.sh [--variant standard|mobile|all] [--arch all|amd64|arm64]
#
# Outputs:
#   standard:
#     .tmp/kernels/oskit-vmlinuz-x86_64
#     .tmp/kernels/oskit-vmlinuz-aarch64
#   mobile:
#     .tmp/kernels/oskit-vmlinuz-mobile-x86_64
#     .tmp/kernels/oskit-vmlinuz-mobile-aarch64
#   (also copied into .tmp/runtime/share/kernels/)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KERNEL_SRC_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${KERNEL_SRC_DIR}/.." && pwd)"

ARCH_ARG="all"
VARIANT_ARG="standard"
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
    --variant)
      VARIANT_ARG="${2:-}"
      shift 2
      ;;
    --variant=*)
      VARIANT_ARG="${1#--variant=}"
      shift
      ;;
    all|amd64|x86_64|arm64|aarch64)
      ARCH_ARG="$1"
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--variant standard|mobile|all] [--arch all|amd64|arm64]"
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

case "${VARIANT_ARG}" in
  standard) VARIANTS="standard" ;;
  mobile) VARIANTS="mobile" ;;
  all) VARIANTS="standard mobile" ;;
  *)
    echo "ERROR: invalid --variant '${VARIANT_ARG}' (expected standard|mobile|all)" >&2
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
MAX_MOBILE_KERNEL_BYTES_X86_64=$((12 * 1024 * 1024))
MAX_MOBILE_KERNEL_BYTES_AARCH64=$((18 * 1024 * 1024))

mkdir -p "${BUILD_DIR}" "${OUT_DIR}" "${RUNTIME_KERNELS_DIR}"

echo "Building OSKit custom Linux ${KVER} kernel(s): variants=[${VARIANTS}] archs=[${TARGETS}]"
echo "  build cache: ${BUILD_DIR}"
echo "  output dir:  ${OUT_DIR}"
echo "  image:       ${BUILDER_IMAGE}"

docker run --rm \
  -e "KVER=${KVER}" \
  -e "TARGETS=${TARGETS}" \
  -e "VARIANTS=${VARIANTS}" \
  -e "HOST_UID=$(id -u)" \
  -e "HOST_GID=$(id -g)" \
  -e "MAX_KERNEL_BYTES=${MAX_KERNEL_BYTES}" \
  -e "MAX_MOBILE_KERNEL_BYTES_X86_64=${MAX_MOBILE_KERNEL_BYTES_X86_64}" \
  -e "MAX_MOBILE_KERNEL_BYTES_AARCH64=${MAX_MOBILE_KERNEL_BYTES_AARCH64}" \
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
        if [[ "${line}" =~ ^CONFIG_[A-Z0-9_]+=y$ ]] \
          || [[ "${line}" =~ ^CONFIG_[A-Z0-9_]+=\".*\"$ ]] \
          || [[ "${line}" =~ ^CONFIG_[A-Z0-9_]+=[0-9]+$ ]]; then
          if ! grep -qxF "${line}" "${dotconfig}"; then
            echo "MISSING: ${line}" >&2
            missing=1
          fi
        elif [[ "${line}" =~ ^CONFIG_[A-Z0-9_]+=n$ ]]; then
          local sym="${line%=n}"
          if grep -qxF "${sym}=y" "${dotconfig}" || grep -qxF "${sym}=m" "${dotconfig}"; then
            echo "UNEXPECTED ENABLED: ${sym}" >&2
            missing=1
          fi
        fi
      done < "${expected_file}"
      if [[ "${missing}" -ne 0 ]]; then
        echo "ERROR: config verification failed for ${dotconfig}" >&2
        exit 1
      fi
    }

    for v in ${VARIANTS}; do
      for t in ${TARGETS}; do
        if [[ "${t}" == "x86_64" ]]; then
          karch="x86_64"
          frag="/src/configs/x86_64-oskit.config"
          cross=""
          [[ "${host_arch}" != "x86_64" ]] && cross="x86_64-linux-gnu-"
          img_rel="arch/x86/boot/bzImage"
          make_target="bzImage"
        else
          karch="arm64"
          frag="/src/configs/aarch64-oskit.config"
          cross=""
          [[ "${host_arch}" != "aarch64" ]] && cross="aarch64-linux-gnu-"
          img_rel="arch/arm64/boot/Image"
          make_target="Image"
        fi

        if [[ "${v}" == "mobile" ]]; then
          objdir="/build/obj-mobile-${t}"
          merged="/build/merged-mobile-${t}.config"
          out_name="oskit-vmlinuz-mobile-${t}"
          if [[ "${t}" == "x86_64" ]]; then
            max_bytes="${MAX_MOBILE_KERNEL_BYTES_X86_64}"
            max_label="12 MiB"
          else
            max_bytes="${MAX_MOBILE_KERNEL_BYTES_AARCH64}"
            max_label="18 MiB"
          fi
          mkdir -p "${objdir}"
          cat /src/configs/common-oskit.config "${frag}" /src/configs/mobile-oskit.config > "${merged}"
        else
          objdir="/build/obj-${t}"
          merged="/build/merged-${t}.config"
          out_name="oskit-vmlinuz-${t}"
          max_bytes="${MAX_KERNEL_BYTES}"
          max_label="12 MiB"
          mkdir -p "${objdir}"
          cat /src/configs/common-oskit.config "${frag}" > "${merged}"
        fi

        echo "Configuring ${v}/${t} (ARCH=${karch}, CROSS_COMPILE=${cross:-<native>})..."
        make -s O="${objdir}" ARCH="${karch}" CROSS_COMPILE="${cross}" allnoconfig KCONFIG_ALLCONFIG="${merged}"
        check_config "${merged}" "${objdir}/.config"

        echo "Building ${v}/${t} (${make_target}) with $(nproc) jobs..."
        make -s -j"$(nproc)" O="${objdir}" ARCH="${karch}" CROSS_COMPILE="${cross}" "${make_target}"

        cp "${objdir}/${img_rel}" "/out/${out_name}"
        cp "${objdir}/.config" "/out/${out_name}.config"
        chmod 0644 "/out/${out_name}" "/out/${out_name}.config"

        size_bytes="$(stat -c%s "/out/${out_name}")"
        echo "Built /out/${out_name}: ${size_bytes} bytes (limit: ${max_label})"
        if (( size_bytes > max_bytes )); then
          echo "ERROR: /out/${out_name} (${size_bytes} bytes) exceeds ${max_label} limit (${max_bytes})" >&2
          exit 1
        fi
      done
    done

    chown -R "${HOST_UID}:${HOST_GID}" /out /build
  '

for v in ${VARIANTS}; do
  for t in ${TARGETS}; do
    if [[ "${v}" == "mobile" ]]; then
      name="oskit-vmlinuz-mobile-${t}"
    else
      name="oskit-vmlinuz-${t}"
    fi
    src="${OUT_DIR}/${name}"
    dst="${RUNTIME_KERNELS_DIR}/${name}"
    cp -f "${src}" "${dst}"
    chmod 0644 "${dst}"
    size_bytes="$(stat -c%s "${src}")"
    sha="$(sha256sum "${src}" | awk '{print $1}')"
    printf "%s\t%s bytes (%.2f MiB)\tsha256:%s\n" \
      "${name}" "${size_bytes}" "$(uv run python -c "print(${size_bytes}/1048576)")" "${sha}"
  done
done
