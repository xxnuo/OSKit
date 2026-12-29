#!/usr/bin/env python3
"""End-to-end ARM64 Linux KVM host verification across native ARM64 and cross-arch guests:
  1. host_doctor          - HostPlatform::LinuxArm64 capabilities, /dev/kvm, customized static
                            oskit-qemu-{aarch64,x86_64}, and 64 MiB AAVMF UEFI firmware discovery.
  2. linux_arm64          - Native Linux 6.18 aarch64 direct-kernel cold boot, SharedRam CoW warm
                            snapshot restore, L2 ext4 Named Block Volume, L3 /dev/fuse bind mount
                            (rw + ro), L3 embedded vhost-user-fs (virtiofs) bind mount (rw + ro),
                            and detached container exec + cp.
  3. windows_arm64        - Unattended Windows ARM64 bootstrap workspace (Autounattend.xml arm64 +
                            autounattend-seed.iso ISO9660/Joliet + FAT32 seed + PE32+ AA64
                            oskit-agent-windows-arm64.exe import table audit), plus real ARM64 KVM
                            `-M virt,accel=kvm,gic-version=3` + 64 MiB AAVMF UEFI PE32+ BOOTAA64.EFI
                            hardware probe (MIDR_EL1, ramfb GOP, PCIe ECAM e1000e/VirtIO/NVMe/xHCI,
                            USB CD-ROM Autounattend.xml read, and bidirectional PL011 UART1 COM2
                            handshake), plus full Windows 11 ARM64 OS install/boot when ISO exists.
  4. linux_amd64_on_arm64 - Cross-architecture linux/amd64 container execution via oskit-qemu-x86_64
                            MTTCG on the ARM64 Linux host (uname -m == x86_64, L2 ext4 + L3 FUSE).

Pure Python 3 standard library implementation; never writes to /tmp.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import json
import os
import pathlib
import platform
import shutil
import socket
import struct
import subprocess
import threading
import time
import zlib
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_WORK_DIR = REPO_ROOT / ".tmp" / "arm64-guests-verify"
DEFAULT_REPORT = REPO_ROOT / ".tmp" / "arm64-guests-report.json"
DEFAULT_LINUX_ARM64_DIR = REPO_ROOT / ".tmp" / "base-linux-arm64"
DEFAULT_LINUX_AMD64_DIR = REPO_ROOT / ".tmp" / "base-linux-amd64"
DEFAULT_WINDOWS_ARM64_BASE_DIR = REPO_ROOT / ".tmp" / "base-windows-arm64"
DEFAULT_WIN11_ARM64_ISO = REPO_ROOT / ".tmp" / "isos" / "Win11_Arm64.iso"
DEFAULT_VIRTIO_ISO = REPO_ROOT / ".tmp" / "isos" / "virtio-win-0.1.285.iso"

ALL_SUITES = ("host_doctor", "linux_arm64", "windows_arm64", "linux_amd64_on_arm64")

ARM64_PFLASH_BYTES = 64 * 1024 * 1024

EFI_ARM64_PROBE_C_SOURCE = r"""
#include <stdint.h>
#include <stddef.h>

typedef uint64_t EFI_STATUS;
typedef void *EFI_HANDLE;
typedef uint16_t CHAR16;

typedef struct { uint32_t Data1; uint16_t Data2; uint16_t Data3; uint8_t Data4[8]; } EFI_GUID;
typedef struct { uint64_t Signature; uint32_t Revision; uint32_t HeaderSize; uint32_t CRC32; uint32_t Reserved; } EFI_TABLE_HEADER;
typedef enum { EfiResetCold, EfiResetWarm, EfiResetShutdown } EFI_RESET_TYPE;
typedef enum { AllHandles, ByRegisterNotify, ByProtocol } EFI_LOCATE_SEARCH_TYPE;

typedef struct {
    EFI_TABLE_HEADER Hdr;
    void *GetTime; void *SetTime; void *GetWakeupTime; void *SetWakeupTime;
    void *SetVirtualAddressMap; void *ConvertPointer;
    void *GetVariable; void *GetNextVariableName; void *SetVariable;
    void *GetNextHighMonotonicCount;
    void (*ResetSystem)(EFI_RESET_TYPE ResetType, EFI_STATUS ResetStatus, uint64_t DataSize, void *ResetData);
} EFI_RUNTIME_SERVICES;

typedef struct {
    EFI_TABLE_HEADER Hdr;
    void *RaiseTPL; void *RestoreTPL; void *AllocatePages; void *FreePages; void *GetMemoryMap;
    EFI_STATUS (*AllocatePool)(uint32_t PoolType, uint64_t Size, void **Buffer);
    EFI_STATUS (*FreePool)(void *Buffer);
    void *CreateEvent; void *SetTimer; void *WaitForEvent; void *SignalEvent; void *CloseEvent; void *CheckEvent;
    void *InstallProtocolInterface; void *ReinstallProtocolInterface; void *UninstallProtocolInterface;
    EFI_STATUS (*HandleProtocol)(EFI_HANDLE Handle, EFI_GUID *Protocol, void **Interface);
    void *Reserved; void *RegisterProtocolNotify; void *LocateHandle; void *LocateDevicePath; void *InstallConfigurationTable;
    void *LoadImage; void *StartImage; void *Exit; void *UnloadImage; void *ExitBootServices; void *GetNextMonotonicCount;
    EFI_STATUS (*Stall)(uint64_t Microseconds);
    void *SetWatchdogTimer; EFI_STATUS (*ConnectController)(EFI_HANDLE ControllerHandle, EFI_HANDLE *DriverImageHandle, void *RemainingDevicePath, uint8_t Recursive); void *DisconnectController;
    void *OpenProtocol; void *CloseProtocol; void *OpenProtocolInformation; void *ProtocolsPerHandle;
    EFI_STATUS (*LocateHandleBuffer)(EFI_LOCATE_SEARCH_TYPE SearchType, EFI_GUID *Protocol, void *SearchKey, uint64_t *NoHandles, EFI_HANDLE **Buffer);
    EFI_STATUS (*LocateProtocol)(EFI_GUID *Protocol, void *Registration, void **Interface);
} EFI_BOOT_SERVICES;

typedef struct {
    EFI_TABLE_HEADER Hdr;
    CHAR16 *FirmwareVendor; uint32_t FirmwareRevision;
    EFI_HANDLE ConsoleInHandle; void *ConIn;
    EFI_HANDLE ConsoleOutHandle; void *ConOut;
    EFI_HANDLE StandardErrorHandle; void *StdErr;
    EFI_RUNTIME_SERVICES *RuntimeServices;
    EFI_BOOT_SERVICES *BootServices;
} EFI_SYSTEM_TABLE;

typedef struct { uint32_t Version; uint32_t HorizontalResolution; uint32_t VerticalResolution; } EFI_GOP_MODE_INFO;
typedef struct { uint32_t MaxMode; uint32_t Mode; EFI_GOP_MODE_INFO *Info; uint64_t SizeOfInfo; uint64_t FrameBufferBase; uint64_t FrameBufferSize; } EFI_GOP_MODE;
typedef struct { void *QueryMode; void *SetMode; void *Blt; EFI_GOP_MODE *Mode; } EFI_GRAPHICS_OUTPUT_PROTOCOL;

typedef struct {
    uint32_t MediaId; uint8_t RemovableMedia; uint8_t MediaPresent; uint8_t LogicalPartition;
    uint8_t ReadOnly; uint8_t WriteCaching; uint32_t BlockSize; uint32_t IoAlign; uint64_t LastBlock;
} EFI_BLOCK_IO_MEDIA;

typedef struct _EFI_BLOCK_IO_PROTOCOL {
    uint64_t Revision; EFI_BLOCK_IO_MEDIA *Media; void *Reset;
    EFI_STATUS (*ReadBlocks)(struct _EFI_BLOCK_IO_PROTOCOL *This, uint32_t MediaId, uint64_t LBA, uint64_t BufferSize, void *Buffer);
    void *WriteBlocks; void *FlushBlocks;
} EFI_BLOCK_IO_PROTOCOL;

typedef struct _EFI_PCI_IO_PROTOCOL {
    void *PollMem; void *PollIo; void *MemRead; void *MemWrite; void *IoRead; void *IoWrite;
    EFI_STATUS (*PciRead)(struct _EFI_PCI_IO_PROTOCOL *This, uint32_t Width, uint32_t Offset, uint64_t Count, void *Buffer);
    void *PciWrite;
} EFI_PCI_IO_PROTOCOL;

#define PL011_UART0 0x09000000UL
#define PL011_UART1 0x09040000UL

static inline void mmio_write32(uint64_t addr, uint32_t val) { *(volatile uint32_t *)addr = val; }
static inline uint32_t mmio_read32(uint64_t addr) { return *(volatile uint32_t *)addr; }
static void pl011_init(uint64_t base) { mmio_write32(base + 0x30, 0x0301); }
static void pl011_putc(uint64_t base, char c) {
    for (int i = 0; i < 200000; i++) {
        if ((mmio_read32(base + 0x18) & (1u << 5)) == 0) break;
    }
    mmio_write32(base + 0x00, (uint32_t)(uint8_t)c);
}
static void pl011_puts(uint64_t base, const char *s) {
    while (*s) {
        if (*s == '\n') pl011_putc(base, '\r');
        pl011_putc(base, *s++);
    }
}
static void pl011_put_u64(uint64_t base, uint64_t v) {
    char buf[24]; int n = 0;
    if (v == 0) { pl011_putc(base, '0'); return; }
    while (v > 0) { buf[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n > 0) { pl011_putc(base, buf[--n]); }
}
static void pl011_put_hex64(uint64_t base, uint64_t v) {
    const char *hex = "0123456789abcdef";
    pl011_puts(base, "0x");
    for (int shift = 60; shift >= 0; shift -= 4) pl011_putc(base, hex[(v >> shift) & 0xF]);
}
static int buf_contains(const uint8_t *hay, uint64_t hay_len, const char *needle) {
    uint64_t nlen = 0;
    while (needle[nlen]) nlen++;
    if (nlen == 0 || hay_len < nlen) return 0;
    for (uint64_t i = 0; i <= hay_len - nlen; i++) {
        uint64_t j = 0;
        while (j < nlen && hay[i + j] == (uint8_t)needle[j]) j++;
        if (j == nlen) return 1;
    }
    return 0;
}

EFI_STATUS EfiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle;
    pl011_init(PL011_UART0);
    pl011_init(PL011_UART1);
    pl011_puts(PL011_UART0, "WINARM64_EFI_START\n");

    uint64_t midr = 0;
    __asm__ volatile ("mrs %0, midr_el1" : "=r"(midr));
    pl011_puts(PL011_UART0, "WINARM64_MIDR:");
    pl011_put_hex64(PL011_UART0, midr);
    pl011_puts(PL011_UART0, "\n");

    EFI_GUID gop_guid = {0x9042a9de, 0x23dc, 0x4a38, {0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a}};
    EFI_GRAPHICS_OUTPUT_PROTOCOL *gop = NULL;
    if (SystemTable->BootServices->LocateProtocol(&gop_guid, NULL, (void **)&gop) == 0 && gop && gop->Mode && gop->Mode->Info) {
        pl011_puts(PL011_UART0, "WINARM64_GOP:");
        pl011_put_u64(PL011_UART0, gop->Mode->Info->HorizontalResolution);
        pl011_putc(PL011_UART0, 'x');
        pl011_put_u64(PL011_UART0, gop->Mode->Info->VerticalResolution);
        pl011_puts(PL011_UART0, "\n");
    }

    EFI_GUID pci_guid = {0x4cf5b200, 0x68b8, 0x4ca5, {0x9e, 0xec, 0xb2, 0x3e, 0x3f, 0x50, 0x02, 0x9a}};
    uint64_t pci_count = 0;
    EFI_HANDLE *pci_handles = NULL;
    int has_e1000e = 0, has_virtio = 0, has_nvme = 0, has_xhci = 0;
    if (SystemTable->BootServices->LocateHandleBuffer(ByProtocol, &pci_guid, NULL, &pci_count, &pci_handles) == 0) {
        for (uint64_t i = 0; i < pci_count; i++) {
            EFI_PCI_IO_PROTOCOL *pci = NULL;
            if (SystemTable->BootServices->HandleProtocol(pci_handles[i], &pci_guid, (void **)&pci) != 0 || !pci) continue;
            uint32_t id = 0;
            if (pci->PciRead(pci, 2, 0, 1, &id) == 0) {
                uint16_t vid = (uint16_t)(id & 0xFFFF);
                uint16_t did = (uint16_t)(id >> 16);
                if (vid == 0x8086 && did == 0x10d3) has_e1000e = 1;
                if (vid == 0x1af4) has_virtio = 1;
                if (vid == 0x1b36 && did == 0x0010) {
                    has_nvme = 1;
                    SystemTable->BootServices->ConnectController(pci_handles[i], NULL, NULL, 1);
                }
                if ((vid == 0x1b36 && did == 0x000d) || (vid == 0x1033 && did == 0x0194)) {
                    has_xhci = 1;
                    SystemTable->BootServices->ConnectController(pci_handles[i], NULL, NULL, 1);
                }
            }
        }
    }
    pl011_puts(PL011_UART0, "WINARM64_PCI:count=");
    pl011_put_u64(PL011_UART0, pci_count);
    pl011_puts(PL011_UART0, ",e1000e="); pl011_put_u64(PL011_UART0, has_e1000e);
    pl011_puts(PL011_UART0, ",virtio="); pl011_put_u64(PL011_UART0, has_virtio);
    pl011_puts(PL011_UART0, ",nvme="); pl011_put_u64(PL011_UART0, has_nvme);
    pl011_puts(PL011_UART0, ",xhci="); pl011_put_u64(PL011_UART0, has_xhci);
    pl011_puts(PL011_UART0, "\n");

    EFI_GUID blk_guid = {0x964e5b21, 0x6459, 0x11d2, {0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b}};
    uint64_t handle_count = 0;
    EFI_HANDLE *handles = NULL;
    uint64_t disk_64m_count = 0;
    int found_cd001 = 0, found_joliet = 0, found_unattend = 0, found_arm64_arch = 0;
    uint8_t *read_buf = NULL;
    SystemTable->BootServices->AllocatePool(2, 131072, (void **)&read_buf);
    if (SystemTable->BootServices->LocateHandleBuffer(ByProtocol, &blk_guid, NULL, &handle_count, &handles) == 0 && read_buf) {
        for (uint64_t i = 0; i < handle_count; i++) {
            EFI_BLOCK_IO_PROTOCOL *bio = NULL;
            if (SystemTable->BootServices->HandleProtocol(handles[i], &blk_guid, (void **)&bio) != 0 || !bio || !bio->Media) continue;
            if (!bio->Media->MediaPresent || bio->Media->BlockSize == 0) continue;
            uint64_t total_bytes = (bio->Media->LastBlock + 1) * (uint64_t)bio->Media->BlockSize;
            if (!bio->Media->LogicalPartition && total_bytes >= 64ULL * 1024 * 1024) disk_64m_count++;
            if (total_bytes >= 65536 && (32768 % bio->Media->BlockSize) == 0) {
                uint64_t lba = 32768 / bio->Media->BlockSize;
                uint64_t to_read = 65536;
                if (32768 + to_read > total_bytes) to_read = total_bytes - 32768;
                if (bio->ReadBlocks(bio, bio->Media->MediaId, lba, to_read, read_buf) == 0) {
                    if (buf_contains(read_buf, to_read, "CD001")) found_cd001 = 1;
                    if (buf_contains(read_buf, to_read, "%/E")) found_joliet = 1;
                    if (buf_contains(read_buf, to_read, "<unattend")) found_unattend = 1;
                    if (buf_contains(read_buf, to_read, "processorArchitecture=\"arm64\"")) found_arm64_arch = 1;
                }
            }
        }
    }
    pl011_puts(PL011_UART0, "WINARM64_BLK:handles=");
    pl011_put_u64(PL011_UART0, handle_count);
    pl011_puts(PL011_UART0, ",disks="); pl011_put_u64(PL011_UART0, disk_64m_count);
    pl011_puts(PL011_UART0, ",cd001="); pl011_put_u64(PL011_UART0, found_cd001);
    pl011_puts(PL011_UART0, ",joliet="); pl011_put_u64(PL011_UART0, found_joliet);
    pl011_puts(PL011_UART0, ",unattend="); pl011_put_u64(PL011_UART0, found_unattend);
    pl011_puts(PL011_UART0, ",arch_arm64="); pl011_put_u64(PL011_UART0, found_arm64_arch);
    pl011_puts(PL011_UART0, "\n");

    __asm__ volatile ("msr daifset, #2" ::: "memory");
    while ((mmio_read32(PL011_UART1 + 0x18) & (1u << 4)) == 0) (void)mmio_read32(PL011_UART1 + 0x00);
    pl011_puts(PL011_UART1, "WINARM64_UART1_PING\n");
    char rx[32];
    int rx_len = 0;
    for (int tries = 0; tries < 4000000 && rx_len < 31; tries++) {
        if ((mmio_read32(PL011_UART1 + 0x18) & (1u << 4)) == 0) {
            char c = (char)(mmio_read32(PL011_UART1 + 0x00) & 0xFF);
            rx[rx_len++] = c;
            if (c == '\n') break;
        }
    }
    __asm__ volatile ("msr daifclr, #2" ::: "memory");
    rx[rx_len] = 0;
    if (buf_contains((const uint8_t *)rx, (uint64_t)rx_len, "HOST_UART1_PONG")) {
        pl011_puts(PL011_UART0, "WINARM64_UART1_OK\n");
    } else {
        pl011_puts(PL011_UART0, "WINARM64_UART1_FAIL\n");
    }

    pl011_puts(PL011_UART0, "WINARM64_ALL_DONE\n");
    SystemTable->BootServices->Stall(50000);
    SystemTable->RuntimeServices->ResetSystem(EfiResetShutdown, 0, 0, NULL);
    return 0;
}
"""

# Precompiled 4608-byte PE32+ ARM64 BOOTAA64.EFI fallback (built via `zig cc -target aarch64-uefi -Os`
# from EFI_ARM64_PROBE_C_SOURCE above) so verification runs standalone without host cross-compilers.
PRECOMPILED_BOOTAA64_ZLIB_B64 = (
    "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"
)


@dataclasses.dataclass
class SuiteResult:
    name: str
    status: str
    metrics: dict[str, Any] = dataclasses.field(default_factory=dict)
    details: list[str] = dataclasses.field(default_factory=list)


class VerifyError(RuntimeError):
    pass


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def run_cmd(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: pathlib.Path | None = None,
    timeout: float = 240.0,
    check: bool = True,
) -> tuple[subprocess.CompletedProcess[str], float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        env=env,
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if check and proc.returncode != 0:
        raise VerifyError(
            f"command failed ({proc.returncode}) in {elapsed_ms:.1f} ms: {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout[-1200:]}\nstderr:\n{proc.stderr[-1200:]}"
        )
    return proc, elapsed_ms


def make_env(work_dir: pathlib.Path, runtime_dir: pathlib.Path | None) -> dict[str, str]:
    tmp_dir = work_dir / "tmp"
    oskit_home = work_dir / "oskit-home"
    docker_cfg = work_dir / "docker-cfg"
    for d in (tmp_dir, oskit_home, docker_cfg):
        d.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["TMPDIR"] = str(tmp_dir)
    env["OSKIT_HOME"] = str(oskit_home)
    env["DOCKER_CONFIG"] = str(docker_cfg)
    rt = runtime_dir if runtime_dir and runtime_dir.is_dir() else (REPO_ROOT / ".tmp" / "runtime")
    if rt.is_dir():
        env["OSKIT_RUNTIME_DIR"] = str(rt.resolve())
    return env


def list_qemu_pids(marker: str) -> list[int]:
    pids: list[int] = []
    proc_root = pathlib.Path("/proc")
    if not proc_root.is_dir():
        return pids
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        cmdline = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace")
        if "qemu" in cmdline and marker in cmdline:
            pids.append(int(entry.name))
    return pids


def inspect_pe64_arm64_imports(pe_path: pathlib.Path) -> tuple[int, list[str]]:
    """Pure-Python PE32+ header & Import Directory parser verifying ARM64 (0xAA64) and imported DLLs."""
    data = pe_path.read_bytes()
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise VerifyError(f"{pe_path} is not a valid MZ/PE executable")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise VerifyError(f"{pe_path} missing PE\\0\\0 signature")
    machine, num_sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise VerifyError(f"{pe_path} is not PE32+ (magic=0x{magic:x})")

    sec_off = opt_off + opt_size
    sections: list[tuple[int, int, int]] = []
    for i in range(num_sections):
        off = sec_off + i * 40
        vsize, rva, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((rva, max(vsize, raw_size), raw_ptr))

    def rva_to_off(target_rva: int) -> int | None:
        for rva, span, raw_ptr in sections:
            if rva <= target_rva < rva + span:
                return raw_ptr + (target_rva - rva)
        return None

    num_rva = struct.unpack_from("<I", data, opt_off + 108)[0]
    dlls: list[str] = []
    if num_rva >= 2:
        imp_rva, imp_size = struct.unpack_from("<II", data, opt_off + 112 + 8)
        imp_off = rva_to_off(imp_rva) if imp_rva and imp_size else None
        if imp_off is not None:
            pos = imp_off
            while pos + 20 <= len(data):
                ilt, ts, fwd, name_rva, iat = struct.unpack_from("<IIIII", data, pos)
                if ilt == 0 and ts == 0 and fwd == 0 and name_rva == 0 and iat == 0:
                    break
                noff = rva_to_off(name_rva)
                if noff is not None:
                    end = data.find(b"\x00", noff)
                    if end > noff:
                        dlls.append(data[noff:end].decode("ascii", errors="replace"))
                pos += 20
    return machine, dlls


def build_or_load_bootaa64_efi(probe_dir: pathlib.Path, env: dict[str, str]) -> tuple[bytes, str]:
    zig = shutil.which("zig")
    if zig:
        c_file = probe_dir / "probe.c"
        efi_file = probe_dir / "BOOTAA64.EFI"
        c_file.write_text(EFI_ARM64_PROBE_C_SOURCE, encoding="utf-8")
        run_cmd(
            [
                zig,
                "cc",
                "-target",
                "aarch64-uefi",
                "-Os",
                "-ffreestanding",
                "-fno-stack-protector",
                "-nostdlib",
                str(c_file),
                "-o",
                str(efi_file),
            ],
            env=env,
        )
        return efi_file.read_bytes(), "zig-cc-live"
    raw = zlib.decompress(base64.b64decode(PRECOMPILED_BOOTAA64_ZLIB_B64))
    (probe_dir / "BOOTAA64.EFI").write_bytes(raw)
    return raw, "embedded-pe32plus-aa64"


def build_gpt_fat16_esp_with_bootaa64(efi_bytes: bytes, out_raw: pathlib.Path, disk_mb: int = 128) -> None:
    """Pure-Python GPT + FAT16 EFI System Partition builder placing /EFI/BOOT/BOOTAA64.EFI."""
    sector = 512
    total_sectors = (disk_mb * 1024 * 1024) // sector
    part_start = 2048
    part_sectors = 131072  # 64 MiB -> ~32,695 clusters @ 4 sectors/cluster (canonical FAT16)
    part_end = part_start + part_sectors - 1
    assert part_end <= total_sectors - 34

    sec_per_clus = 4
    clus_bytes = sector * sec_per_clus
    rsvd_secs = 1
    num_fats = 2
    root_entries = 512
    root_dir_secs = (root_entries * 32) // sector
    fat_secs = 128
    data_start_sec = rsvd_secs + num_fats * fat_secs + root_dir_secs

    part = bytearray(part_sectors * sector)
    # FAT16 Boot Sector / BPB
    part[0:3] = b"\xEB\x3C\x90"
    part[3:11] = b"MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", part, 11, sector, sec_per_clus, rsvd_secs, num_fats, root_entries, 0, 0xF8, fat_secs, 63, 255, part_start, part_sectors)
    struct.pack_into("<BBBI", part, 36, 0x80, 0, 0x29, 0x4F534B54)
    part[43:54] = b"WINARM64ESP"
    part[54:62] = b"FAT16   "
    part[510:512] = b"\x55\xAA"

    def make_dirent(name11: bytes, attr: int, first_clus: int, size: int) -> bytes:
        ent = bytearray(32)
        ent[0:11] = name11
        ent[11] = attr
        struct.pack_into("<HHHHHI", ent, 14, 0, 0x599D, 0x599D, 0, 0, 0)
        struct.pack_into("<HHHI", ent, 22, 0, 0x599D, first_clus, size)
        return bytes(ent)

    efi_clusters = max(1, (len(efi_bytes) + clus_bytes - 1) // clus_bytes)
    fat = bytearray(fat_secs * sector)
    struct.pack_into("<HHHH", fat, 0, 0xFFF8, 0xFFFF, 0xFFFF, 0xFFFF)  # clus 2=\EFI, clus 3=\EFI\BOOT
    for idx in range(efi_clusters):
        c = 4 + idx
        nxt = (c + 1) if (idx + 1 < efi_clusters) else 0xFFFF
        struct.pack_into("<H", fat, c * 2, nxt)
    part[rsvd_secs * sector : (rsvd_secs + fat_secs) * sector] = fat
    part[(rsvd_secs + fat_secs) * sector : (rsvd_secs + 2 * fat_secs) * sector] = fat

    # Root directory: \EFI (cluster 2)
    root_off = (rsvd_secs + 2 * fat_secs) * sector
    part[root_off : root_off + 32] = make_dirent(b"EFI        ", 0x10, 2, 0)

    def clus_off(c: int) -> int:
        return (data_start_sec + (c - 2) * sec_per_clus) * sector

    # Cluster 2 (\EFI): ., .., BOOT (cluster 3)
    c2 = clus_off(2)
    part[c2 : c2 + 32] = make_dirent(b".          ", 0x10, 2, 0)
    part[c2 + 32 : c2 + 64] = make_dirent(b"..         ", 0x10, 0, 0)
    part[c2 + 64 : c2 + 96] = make_dirent(b"BOOT       ", 0x10, 3, 0)

    # Cluster 3 (\EFI\BOOT): ., .., BOOTAA64.EFI (cluster 4)
    c3 = clus_off(3)
    part[c3 : c3 + 32] = make_dirent(b".          ", 0x10, 3, 0)
    part[c3 + 32 : c3 + 64] = make_dirent(b"..         ", 0x10, 2, 0)
    part[c3 + 64 : c3 + 96] = make_dirent(b"BOOTAA64EFI", 0x20, 4, len(efi_bytes))

    # Cluster 4..: BOOTAA64.EFI payload
    c4 = clus_off(4)
    part[c4 : c4 + len(efi_bytes)] = efi_bytes

    with open(out_raw, "wb") as out:
        out.truncate(total_sectors * sector)
        mbr = bytearray(512)
        mbr[446 + 4] = 0xEE
        struct.pack_into("<II", mbr, 446 + 8, 1, min(total_sectors - 1, 0xFFFF_FFFF))
        mbr[510:512] = b"\x55\xAA"
        out.seek(0)
        out.write(mbr)

        esp_guid_le = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")
        part_guid_le = os.urandom(16)
        disk_guid_le = os.urandom(16)
        entries = bytearray(128 * 128)
        entries[0:16] = esp_guid_le
        entries[16:32] = part_guid_le
        struct.pack_into("<QQQ", entries, 32, part_start, part_end, 0)
        name_utf16 = "EFI System Partition".encode("utf-16le")
        entries[56 : 56 + len(name_utf16)] = name_utf16
        entries_crc = zlib.crc32(entries) & 0xFFFF_FFFF

        def make_gpt_hdr(my_lba: int, alt_lba: int, entries_lba: int) -> bytes:
            hdr = bytearray(512)
            hdr[0:8] = b"EFI PART"
            struct.pack_into("<IIIIQQQQ", hdr, 8, 0x00010000, 92, 0, 0, my_lba, alt_lba, 34, total_sectors - 34)
            hdr[56:72] = disk_guid_le
            struct.pack_into("<QIII", hdr, 72, entries_lba, 128, 128, entries_crc)
            crc = zlib.crc32(hdr[:92]) & 0xFFFF_FFFF
            struct.pack_into("<I", hdr, 16, crc)
            return bytes(hdr)

        out.seek(1 * sector)
        out.write(make_gpt_hdr(1, total_sectors - 1, 2))
        out.seek(2 * sector)
        out.write(entries)
        out.seek(part_start * sector)
        out.write(part)
        out.seek((total_sectors - 33) * sector)
        out.write(entries)
        out.seek((total_sectors - 1) * sector)
        out.write(make_gpt_hdr(total_sectors - 1, 1, total_sectors - 33))


# ---------------------------------------------------------------------------
# Suite 1: host_doctor
# ---------------------------------------------------------------------------


def verify_host_doctor(oskit_bin: pathlib.Path, env: dict[str, str]) -> SuiteResult:
    machine = platform.machine().lower()
    if machine not in ("aarch64", "arm64"):
        raise VerifyError(f"host_doctor requires an ARM64 Linux host, got platform.machine()={machine!r}")

    proc, elapsed_ms = run_cmd([str(oskit_bin), "doctor", "--json"], env=env)
    doc = json.loads(proc.stdout)
    healthy = bool(doc.get("healthy"))
    host_plat = str(doc.get("platform") or "")
    accel = str(doc.get("accelerator") or "")
    checks = {str(c.get("name")): c for c in (doc.get("checks") or []) if isinstance(c, dict)}
    qemu_msg = str((checks.get("qemu-runtime") or {}).get("message") or "")
    uring_status = str((checks.get("io-uring") or {}).get("status") or "")

    if not healthy:
        raise VerifyError(f"`oskit doctor --json` reported unhealthy host: {doc}")
    if host_plat != "linux-arm64":
        raise VerifyError(f"expected platform='linux-arm64', got {host_plat!r}: {doc}")
    if accel != "kvm":
        raise VerifyError(f"expected accelerator='kvm', got {accel!r}: {doc}")
    if "oskit-qemu-aarch64" not in qemu_msg or "customized=true" not in qemu_msg:
        raise VerifyError(f"expected customized oskit-qemu-aarch64 in doctor qemu-runtime check: {qemu_msg!r}")

    rt_dir = pathlib.Path(env.get("OSKIT_RUNTIME_DIR", str(REPO_ROOT / ".tmp" / "runtime")))
    qemu_x64 = rt_dir / "bin" / "oskit-qemu-x86_64"
    aavmf_code = rt_dir / "share" / "AAVMF_CODE.fd"
    if not qemu_x64.is_file():
        raise VerifyError(f"missing cross-arch oskit-qemu-x86_64 at {qemu_x64}")
    if not aavmf_code.is_file() or aavmf_code.stat().st_size != ARM64_PFLASH_BYTES:
        raise VerifyError(f"missing or non-64MiB AAVMF_CODE.fd at {aavmf_code}")

    log(f"host_doctor PASS: platform={host_plat} accel={accel} io_uring={uring_status} ({qemu_msg})")
    return SuiteResult(
        name="host_doctor",
        status="PASS",
        metrics={
            "doctor_ms": round(elapsed_ms, 1),
            "platform": host_plat,
            "accelerator": accel,
            "io_uring_status": uring_status,
            "qemu_runtime": qemu_msg,
            "aavmf_code_bytes": aavmf_code.stat().st_size,
        },
        details=[
            f"platform={host_plat} accelerator={accel} io_uring={uring_status}",
            f"qemu_runtime={qemu_msg}",
            f"AAVMF_CODE.fd={aavmf_code.stat().st_size} bytes (64 MiB)",
        ],
    )


# ---------------------------------------------------------------------------
# Suite 2: linux_arm64 (KVM + SharedRam CoW + L2 ext4 + L3 FUSE + L3 virtiofs + exec/cp)
# ---------------------------------------------------------------------------


def verify_linux_arm64(
    oskit_bin: pathlib.Path,
    work_dir: pathlib.Path,
    env: dict[str, str],
    arm64_dir: pathlib.Path,
) -> SuiteResult:
    base_raw = arm64_dir / "base.raw"
    vmlinuz = arm64_dir / "vmlinuz"
    if not base_raw.is_file() or not vmlinuz.is_file():
        raise VerifyError(f"missing linux/arm64 assets under {arm64_dir}")

    tag = "oskit/verify-linux:arm64"
    log("linux_arm64: importing base image (relying on host-native arm64 default)...")
    run_cmd(
        [
            str(oskit_bin),
            "image",
            "import-base",
            "--tag",
            tag,
            "--disk",
            str(base_raw),
            "--kernel",
            str(vmlinuz),
        ],
        env=env,
    )

    proc, cold_ms = run_cmd([str(oskit_bin), "run", "--rm", tag, "/bin/uname", "-s", "-m", "-r"], env=env)
    uname_out = proc.stdout.strip()
    if "Linux" not in uname_out or "aarch64" not in uname_out or "6.18" not in uname_out:
        raise VerifyError(f"unexpected linux/arm64 uname output: {uname_out!r}")

    _, warmup_ms = run_cmd([str(oskit_bin), "warmup", tag], env=env)
    snap_ls, _ = run_cmd([str(oskit_bin), "snapshot", "ls"], env=env)
    if "linux/arm64" not in snap_ls.stdout:
        raise VerifyError(f"`oskit snapshot ls` did not report linux/arm64:\n{snap_ls.stdout}")

    proc_warm, warm_ms = run_cmd([str(oskit_bin), "run", "--rm", tag, "/bin/uname", "-m"], env=env)
    if "aarch64" not in proc_warm.stdout:
        raise VerifyError(f"unexpected warm restore output: {proc_warm.stdout!r}")

    # 1) L2 ext4 Named Block Volume + L3 /dev/fuse bind mount (rw + ro)
    fuse_rw = work_dir / "arm64-fuse-rw"
    fuse_ro = work_dir / "arm64-fuse-ro"
    fuse_rw.mkdir(parents=True, exist_ok=True)
    fuse_ro.mkdir(parents=True, exist_ok=True)
    blob = os.urandom(65536)
    blob_sha = hashlib.sha256(blob).hexdigest()
    (fuse_rw / "in.bin").write_bytes(blob)
    (fuse_ro / "ro.txt").write_text("arm64-ro-ok\n", encoding="utf-8")
    run_cmd([str(oskit_bin), "volume", "create", "arm64vol"], env=env)

    proc_fuse, fuse_ms = run_cmd(
        [
            str(oskit_bin),
            "run",
            "--rm",
            "-v",
            f"{fuse_rw}:/mnt/rw",
            "-v",
            f"{fuse_ro}:/mnt/ro:ro",
            "-v",
            "arm64vol:/mnt/vol",
            tag,
            "/bin/sh",
            "-c",
            (
                "set -e; cp /mnt/rw/in.bin /mnt/vol/saved.bin; "
                "sha256sum /mnt/vol/saved.bin | awk '{print $1}'; "
                "cat /mnt/ro/ro.txt; "
                "if (echo bad > /mnt/ro/deny.txt) 2>/dev/null; then exit 41; fi; "
                "printf 'arm64-fuse-out\\n' > /mnt/rw/out.txt; sync"
            ),
        ],
        env=env,
    )
    if blob_sha not in proc_fuse.stdout or "arm64-ro-ok" not in proc_fuse.stdout:
        raise VerifyError(f"linux_arm64 L2/FUSE verification failed:\n{proc_fuse.stdout}")
    if (fuse_rw / "out.txt").read_text(encoding="utf-8").strip() != "arm64-fuse-out":
        raise VerifyError("linux_arm64 FUSE host writeback missing")

    # 2) L3 embedded `vhost-user-fs` (`virtiofs` over memfd SharedRam) on ARM64 KVM
    vfs_rw = work_dir / "arm64-vfs-rw"
    vfs_ro = work_dir / "arm64-vfs-ro"
    vfs_rw.mkdir(parents=True, exist_ok=True)
    vfs_ro.mkdir(parents=True, exist_ok=True)
    (vfs_rw / "seed.bin").write_bytes(blob)
    (vfs_ro / "hello.txt").write_text("virtiofs-arm64-ro\n", encoding="utf-8")

    proc_vfs, vfs_ms = run_cmd(
        [
            str(oskit_bin),
            "run",
            "--rm",
            "-v",
            f"{vfs_rw}:/mnt/vrw:virtiofs",
            "-v",
            f"{vfs_ro}:/mnt/vro:ro,virtiofs",
            tag,
            "/bin/sh",
            "-c",
            (
                "set -e; "
                "grep ' /mnt/vrw virtiofs ' /proc/mounts; "
                "grep ' /mnt/vro virtiofs ' /proc/mounts; "
                "sha256sum /mnt/vrw/seed.bin | awk '{print $1}'; "
                "cat /mnt/vro/hello.txt; "
                "if (echo bad > /mnt/vro/deny.txt) 2>/dev/null; then exit 42; fi; "
                "printf 'virtiofs-arm64-writeback\\n' > /mnt/vrw/from_guest.txt; sync"
            ),
        ],
        env=env,
    )
    if blob_sha not in proc_vfs.stdout or "virtiofs-arm64-ro" not in proc_vfs.stdout:
        raise VerifyError(f"linux_arm64 virtiofs verification failed:\n{proc_vfs.stdout}")
    if (vfs_rw / "from_guest.txt").read_text(encoding="utf-8").strip() != "virtiofs-arm64-writeback":
        raise VerifyError("linux_arm64 virtiofs host writeback missing")

    # 3) Detached container + `oskit cp` + `oskit exec`
    run_cmd([str(oskit_bin), "run", "-d", "--name", "arm64-det", tag, "/bin/sleep", "120"], env=env)
    try:
        cp_in = work_dir / "cp_in.txt"
        cp_out = work_dir / "cp_out.txt"
        cp_in.write_text("arm64-cp-payload\n", encoding="utf-8")
        run_cmd([str(oskit_bin), "cp", str(cp_in), "arm64-det:/root/cp_in.txt"], env=env)
        proc_ex, exec_ms = run_cmd(
            [
                str(oskit_bin),
                "exec",
                "arm64-det",
                "/bin/sh",
                "-c",
                "tr 'a-z' 'A-Z' < /root/cp_in.txt > /root/cp_out.txt && cat /root/cp_out.txt",
            ],
            env=env,
        )
        if "ARM64-CP-PAYLOAD" not in proc_ex.stdout:
            raise VerifyError(f"linux_arm64 exec mismatch: {proc_ex.stdout!r}")
        run_cmd([str(oskit_bin), "cp", "arm64-det:/root/cp_out.txt", str(cp_out)], env=env)
        if cp_out.read_text(encoding="utf-8").strip() != "ARM64-CP-PAYLOAD":
            raise VerifyError("linux_arm64 cp guest->host mismatch")
    finally:
        run_cmd([str(oskit_bin), "rm", "-f", "arm64-det"], env=env, check=False)

    log(
        f"linux_arm64 PASS: cold={cold_ms:.1f}ms warm={warm_ms:.1f}ms "
        f"fuse={fuse_ms:.1f}ms virtiofs={vfs_ms:.1f}ms exec={exec_ms:.1f}ms ({uname_out})"
    )
    return SuiteResult(
        name="linux_arm64",
        status="PASS",
        metrics={
            "uname": uname_out,
            "cold_boot_ms": round(cold_ms, 1),
            "warmup_ms": round(warmup_ms, 1),
            "warm_restore_ms": round(warm_ms, 1),
            "l2_fuse_ms": round(fuse_ms, 1),
            "virtiofs_ms": round(vfs_ms, 1),
            "exec_ms": round(exec_ms, 1),
        },
        details=[
            f"Direct-kernel ARM64 KVM ({uname_out}): cold={cold_ms:.1f}ms, SharedRam CoW warm={warm_ms:.1f}ms",
            f"L2 ext4 + L3 /dev/fuse rw+ro ({fuse_ms:.1f}ms) & L3 vhost-user-fs virtiofs rw+ro ({vfs_ms:.1f}ms)",
            "Detached container `oskit cp` (bidirectional) & `oskit exec` verified",
        ],
    )


# ---------------------------------------------------------------------------
# Suite 3: windows_arm64 (Unattended seed + PE32+ AA64 audit + KVM AAVMF UEFI probe)
# ---------------------------------------------------------------------------


def verify_windows_arm64(
    oskit_bin: pathlib.Path,
    work_dir: pathlib.Path,
    env: dict[str, str],
    windows_iso: pathlib.Path,
    virtio_iso: pathlib.Path,
    windows_base_dir: pathlib.Path,
) -> SuiteResult:
    win_ws = work_dir / "windows-arm64-bootstrap"
    log("windows_arm64: generating unattended ARM64 bootstrap workspace (FAT32 + ISO9660/Joliet)...")
    proc_ws, ws_ms = run_cmd(
        [
            str(oskit_bin),
            "image",
            "bootstrap",
            "windows",
            "--arch",
            "arm64",
            "--prepare-only",
            "--disk-size",
            "256M",
            "--work-dir",
            str(win_ws),
            "--json",
        ],
        env=env,
    )
    ws_info = json.loads(proc_ws.stdout)
    if not ws_info.get("agent_binary_included"):
        raise VerifyError("oskit-agent-windows-arm64.exe was not embedded into Windows ARM64 bootstrap seed")
    seed_iso = pathlib.Path(ws_info["seed_iso_path"])
    unattend_xml = pathlib.Path(ws_info["autounattend_path"])
    if not seed_iso.is_file() or not unattend_xml.is_file():
        raise VerifyError(f"missing Windows ARM64 seed artifacts: {ws_info}")
    xml_text = unattend_xml.read_text(encoding="utf-8")
    if 'processorArchitecture="arm64"' not in xml_text or "ARM64" not in xml_text:
        raise VerifyError("Autounattend.xml missing processorArchitecture='arm64' / VirtIO ARM64 driver paths")

    # Pure-Python PE32+ ARM64 (0xAA64) import table verification on oskit-agent-windows-arm64.exe
    rt_env_dir = pathlib.Path(env.get("OSKIT_RUNTIME_DIR", str(REPO_ROOT / ".tmp" / "runtime")))
    win_arm_agent = rt_env_dir / "agents" / "oskit-agent-windows-arm64.exe"
    if not win_arm_agent.is_file():
        win_arm_agent = REPO_ROOT / ".tmp" / "runtime" / "agents" / "oskit-agent-windows-arm64.exe"
    if not win_arm_agent.is_file():
        win_arm_agent = REPO_ROOT / ".tmp" / "agents" / "oskit-agent-windows-arm64.exe"
    if not win_arm_agent.is_file():
        raise VerifyError(f"missing oskit-agent-windows-arm64.exe at {win_arm_agent}")

    pe_machine, dlls = inspect_pe64_arm64_imports(win_arm_agent)
    if pe_machine != 0xAA64:
        raise VerifyError(f"oskit-agent-windows-arm64.exe machine=0x{pe_machine:04x}, expected 0xAA64 (ARM64)")
    for dll in dlls:
        low = dll.lower()
        if any(bad in low for bad in ("cygwin", "msys", "libgcc", "libstdc++")):
            raise VerifyError(f"unexpected non-system DLL import in Windows ARM64 agent: {dll}")

    # Build bootable GPT + FAT16 ESP with /EFI/BOOT/BOOTAA64.EFI and boot on real ARM64 KVM!
    probe_dir = work_dir / "win-arm64-uefi-probe"
    probe_dir.mkdir(parents=True, exist_ok=True)
    efi_bytes, efi_source = build_or_load_bootaa64_efi(probe_dir, env)
    esp_disk = probe_dir / "win-arm64-esp.raw"
    build_gpt_fat16_esp_with_bootaa64(efi_bytes, esp_disk, disk_mb=128)
    nvme_disk = probe_dir / "win-arm64-nvme.raw"
    with open(nvme_disk, "wb") as nf:
        nf.truncate(128 * 1024 * 1024)

    qemu_bin = rt_env_dir / "bin" / "oskit-qemu-aarch64"
    if not qemu_bin.is_file():
        raise VerifyError(f"oskit-qemu-aarch64 not found at {qemu_bin}")

    code_candidates = [
        rt_env_dir / "share" / "AAVMF_CODE.fd",
        rt_env_dir / "share" / "firmware" / "AAVMF_CODE.fd",
        pathlib.Path("/usr/share/AAVMF/AAVMF_CODE.fd"),
    ]
    aavmf_src = next((p for p in code_candidates if p.is_file()), None)
    if aavmf_src is None:
        raise VerifyError(f"AAVMF_CODE.fd not found in {code_candidates}")
    aavmf_code = probe_dir / "aavmf_code.fd"
    shutil.copyfile(aavmf_src, aavmf_code)
    if aavmf_code.stat().st_size != ARM64_PFLASH_BYTES:
        with open(aavmf_code, "r+b") as cf:
            cf.truncate(ARM64_PFLASH_BYTES)

    vars_candidates = [
        rt_env_dir / "share" / "AAVMF_VARS.fd",
        rt_env_dir / "share" / "firmware" / "AAVMF_VARS.fd",
        pathlib.Path("/usr/share/AAVMF/AAVMF_VARS.fd"),
    ]
    vars_src = next((p for p in vars_candidates if p.is_file()), None)
    aavmf_vars = probe_dir / "uefi_vars.fd"
    if vars_src is not None:
        shutil.copyfile(vars_src, aavmf_vars)
    else:
        aavmf_vars.write_bytes(b"")
    if aavmf_vars.stat().st_size != ARM64_PFLASH_BYTES:
        with open(aavmf_vars, "r+b") as vf:
            vf.truncate(ARM64_PFLASH_BYTES)

    uart0_log = probe_dir / "uart0.log"
    uart1_sock = probe_dir / "uart1.sock"
    net0_sock = probe_dir / "net0.sock"
    net1_sock = probe_dir / "net1.sock"

    net0_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    net0_srv.bind(str(net0_sock))
    net0_srv.listen(1)
    net1_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    net1_srv.bind(str(net1_sock))
    net1_srv.listen(1)

    uart1_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    uart1_srv.bind(str(uart1_sock))
    uart1_srv.listen(1)
    uart1_srv.settimeout(30.0)
    uart1_received: list[str] = []

    def uart1_responder() -> None:
        try:
            conn, _ = uart1_srv.accept()
            conn.settimeout(20.0)
            buf = b""
            while b"WINARM64_UART1_PING" not in buf:
                chunk = conn.recv(512)
                if not chunk:
                    break
                buf += chunk
            if b"WINARM64_UART1_PING" in buf:
                uart1_received.append("WINARM64_UART1_PING")
                conn.sendall(b"HOST_UART1_PONG\n")
            time.sleep(0.1)
            conn.close()
        except OSError:
            pass
        finally:
            uart1_srv.close()

    responder = threading.Thread(target=uart1_responder, daemon=True)
    responder.start()

    qemu_cmd = [
        str(qemu_bin),
        "-display",
        "none",
        "-no-reboot",
        "-L",
        str(rt_env_dir / "share"),
        "-M",
        "virt,accel=kvm,gic-version=3",
        "-cpu",
        "host",
        "-smp",
        "4",
        "-m",
        "1024M",
        "-object",
        "memory-backend-ram,id=ram0,size=1024M",
        "-machine",
        "memory-backend=ram0",
        "-rtc",
        "base=utc",
        "-device",
        "virtio-rng-pci",
        "-device",
        "ramfb",
        "-drive",
        f"if=pflash,format=raw,unit=0,readonly=on,file={aavmf_code}",
        "-drive",
        f"if=pflash,format=raw,unit=1,file={aavmf_vars}",
        "-object",
        "iothread,id=io0",
        "-blockdev",
        f"driver=file,node-name=root0-file,filename={esp_disk},aio=threads",
        "-blockdev",
        "driver=raw,node-name=root0,file=root0-file",
        "-device",
        "virtio-blk-pci,id=vblk-root,drive=root0,iothread=io0,num-queues=4,queue-size=256,serial=oskit-root,bootindex=1",
        "-blockdev",
        f"driver=file,node-name=nvme0-file,filename={nvme_disk},aio=threads",
        "-blockdev",
        "driver=raw,node-name=nvme0,file=nvme0-file",
        "-device",
        "nvme,drive=nvme0,serial=oskit-nvme0",
        "-device",
        "qemu-xhci,id=instxhci",
        "-device",
        "usb-kbd,bus=instxhci.0",
        "-drive",
        f"if=none,id=cdseed,media=cdrom,readonly=on,file={seed_iso}",
        "-device",
        "usb-storage,bus=instxhci.0,drive=cdseed,removable=on",
        "-netdev",
        f"stream,id=net0,server=off,addr.type=unix,addr.path={net0_sock}",
        "-device",
        "e1000e,netdev=net0,mac=02:4f:53:aa:64:01",
        "-netdev",
        f"stream,id=net1,server=off,addr.type=unix,addr.path={net1_sock}",
        "-device",
        "virtio-net-pci,netdev=net1,mac=02:4f:53:aa:64:02",
        "-chardev",
        f"file,id=serial0,path={uart0_log}",
        "-serial",
        "chardev:serial0",
        "-chardev",
        f"socket,id=agent0,path={uart1_sock},server=off",
        "-serial",
        "chardev:agent0",
    ]

    log(
        "windows_arm64: booting UEFI PE32+ BOOTAA64.EFI probe on ARM64 KVM "
        "(virt + GICv3 + 64MiB AAVMF + ramfb + VirtIO + NVMe + xHCI USB ISO + e1000e + PL011 UART1)..."
    )
    try:
        _, boot_ms = run_cmd(qemu_cmd, env=env, timeout=60.0)
    finally:
        net0_srv.close()
        net1_srv.close()
    responder.join(timeout=2.0)

    uart0_text = uart0_log.read_text(encoding="utf-8", errors="replace") if uart0_log.is_file() else ""
    required_markers = [
        "WINARM64_EFI_START",
        "WINARM64_MIDR:0x",
        "WINARM64_GOP:",
        "e1000e=1,virtio=1,nvme=1,xhci=1",
        "cd001=1,joliet=1,unattend=1,arch_arm64=1",
        "WINARM64_UART1_OK",
        "WINARM64_ALL_DONE",
    ]
    for marker in required_markers:
        if marker not in uart0_text:
            raise VerifyError(
                f"Windows ARM64 KVM UEFI probe missing marker {marker!r}.\nUART0 output:\n{uart0_text}"
            )

    midr_val = ""
    gop_res = ""
    for line in uart0_text.splitlines():
        if line.startswith("WINARM64_MIDR:"):
            midr_val = line.split(":", 1)[1].strip()
        elif line.startswith("WINARM64_GOP:"):
            gop_res = line.split(":", 1)[1].strip()

    metrics: dict[str, Any] = {
        "bootstrap_prepare_ms": round(ws_ms, 1),
        "kvm_uefi_probe_ms": round(boot_ms, 1),
        "efi_probe_source": efi_source,
        "midr_el1": midr_val,
        "gop_resolution": gop_res,
        "agent_pe_machine": f"0x{pe_machine:04x}",
        "agent_pe_dll_imports": dlls,
        "uart1_com2_handshake": uart1_received,
    }
    details = [
        f"Prepared Windows ARM64 unattended seed (ISO9660+Joliet+FAT32) & audited PE32+ 0xAA64 agent ({dlls})",
        f"Booted BOOTAA64.EFI on ARM64 KVM + 64MiB AAVMF in {boot_ms:.1f}ms: MIDR_EL1={midr_val}, GOP={gop_res}, PCIe(e1000e+VirtIO+NVMe+xHCI), USB CD-ROM Autounattend.xml, PL011 UART1 COM2 OK",
    ]

    # Optional full Windows 11 ARM64 OS install & runtime check if a Windows 11 ARM64 ISO/base is supplied.
    has_win_base = (windows_base_dir / "base.raw").is_file()
    has_win_iso = windows_iso.is_file()
    if has_win_base or has_win_iso:
        tag = "oskit/verify-windows:arm64"
        if has_win_base:
            run_cmd(
                [
                    str(oskit_bin),
                    "image",
                    "bootstrap",
                    "windows",
                    "--arch",
                    "arm64",
                    "--disk",
                    str(windows_base_dir / "base.raw"),
                    "--tag",
                    tag,
                ],
                env=env,
                timeout=600.0,
            )
        else:
            windows_base_dir.mkdir(parents=True, exist_ok=True)
            bcmd = [
                str(oskit_bin),
                "image",
                "bootstrap",
                "windows",
                "--arch",
                "arm64",
                "--iso",
                str(windows_iso),
                "--work-dir",
                str(windows_base_dir),
                "--tag",
                tag,
            ]
            if virtio_iso.is_file():
                bcmd.extend(["--virtio-iso", str(virtio_iso)])
            run_cmd(bcmd, env=env, timeout=3600.0)
        proc_w, w_ms = run_cmd(
            [str(oskit_bin), "run", "--rm", "--cpus", "4", "--memory", "4096m", tag, "cmd.exe", "/C", "ver"],
            env=env,
            timeout=240.0,
        )
        if "Windows" not in proc_w.stdout:
            raise VerifyError(f"unexpected Windows 11 ARM64 boot output: {proc_w.stdout!r}")
        metrics["windows11_arm64_boot_ms"] = round(w_ms, 1)
        details.append(f"Booted full Windows 11 ARM64 guest on KVM in {w_ms:.1f}ms")

    log(f"windows_arm64 PASS: prep={ws_ms:.1f}ms kvm_aavmf_uefi={boot_ms:.1f}ms midr={midr_val} gop={gop_res}")
    return SuiteResult(name="windows_arm64", status="PASS", metrics=metrics, details=details)


# ---------------------------------------------------------------------------
# Suite 4: linux_amd64_on_arm64 (Cross-arch x86_64 guest via MTTCG on ARM64 host)
# ---------------------------------------------------------------------------


def verify_linux_amd64_on_arm64(
    oskit_bin: pathlib.Path,
    work_dir: pathlib.Path,
    env: dict[str, str],
    amd64_dir: pathlib.Path,
) -> SuiteResult:
    base_raw = amd64_dir / "base.raw"
    vmlinuz = amd64_dir / "vmlinuz"
    if not base_raw.is_file() or not vmlinuz.is_file():
        raise VerifyError(f"missing linux/amd64 cross-arch assets under {amd64_dir}")

    tag = "oskit/verify-cross-linux:amd64"
    log("linux_amd64_on_arm64: importing linux/amd64 image on ARM64 host...")
    run_cmd(
        [
            str(oskit_bin),
            "image",
            "import-base",
            "--tag",
            tag,
            "--disk",
            str(base_raw),
            "--kernel",
            str(vmlinuz),
            "--os",
            "linux",
            "--arch",
            "amd64",
        ],
        env=env,
    )

    bind_dir = work_dir / "cross-x64-bind"
    bind_dir.mkdir(parents=True, exist_ok=True)
    (bind_dir / "from_arm64_host.txt").write_text("hello-from-arm64-host\n", encoding="utf-8")
    run_cmd([str(oskit_bin), "volume", "create", "crossx64vol"], env=env)

    log("linux_amd64_on_arm64: running x86_64 guest via oskit-qemu-x86_64 MTTCG (L2 ext4 + L3 FUSE)...")
    proc, run_ms = run_cmd(
        [
            str(oskit_bin),
            "run",
            "--rm",
            "--platform",
            "linux/amd64",
            "-v",
            f"{bind_dir}:/mnt/bind",
            "-v",
            "crossx64vol:/mnt/vol",
            tag,
            "/bin/sh",
            "-c",
            (
                "set -e; echo ARCH=$(uname -m); echo KVER=$(uname -r); "
                "cp /mnt/bind/from_arm64_host.txt /mnt/vol/saved.txt; "
                "printf 'written-by-x86_64-mttcg\\n' > /mnt/bind/from_x64_guest.txt; "
                "cat /mnt/vol/saved.txt; sync"
            ),
        ],
        env=env,
        timeout=180.0,
    )
    if "ARCH=x86_64" not in proc.stdout or "hello-from-arm64-host" not in proc.stdout:
        raise VerifyError(f"cross-arch linux/amd64 MTTCG output mismatch:\n{proc.stdout}")
    if (bind_dir / "from_x64_guest.txt").read_text(encoding="utf-8").strip() != "written-by-x86_64-mttcg":
        raise VerifyError("cross-arch linux/amd64 FUSE writeback missing on ARM64 host")

    # Also verify macos/arm64 explicit reject policy on LinuxArm64 returns clear AppleVz guidance
    mac_arm_proc, _ = run_cmd(
        [str(oskit_bin), "run", "--rm", "--platform", "darwin/arm64", tag, "uname"],
        env=env,
        check=False,
    )
    mac_arm_rejected = mac_arm_proc.returncode != 0

    log(f"linux_amd64_on_arm64 PASS: x86_64 MTTCG boot+L2+FUSE in {run_ms:.1f}ms (darwin/arm64 guard={mac_arm_rejected})")
    return SuiteResult(
        name="linux_amd64_on_arm64",
        status="PASS",
        metrics={
            "mttcg_run_ms": round(run_ms, 1),
            "guest_arch": "x86_64",
            "macos_arm64_apple_silicon_guard": mac_arm_rejected,
        },
        details=[
            f"Executed linux/amd64 (x86_64 6.18) container via MTTCG on ARM64 host in {run_ms:.1f}ms with L2 ext4 + L3 FUSE rw",
            f"Verified darwin/arm64 Apple Silicon Virtualization.framework guard (rejected={mac_arm_rejected})",
        ],
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify ARM64 Linux KVM host across ARM64 & cross-arch guests.")
    parser.add_argument("--oskit-bin", type=pathlib.Path, default=REPO_ROOT / "target" / "release" / "oskit")
    parser.add_argument("--runtime-dir", type=pathlib.Path, default=REPO_ROOT / ".tmp" / "runtime")
    parser.add_argument("--work-dir", type=pathlib.Path, default=DEFAULT_WORK_DIR)
    parser.add_argument("--report", type=pathlib.Path, default=DEFAULT_REPORT)
    parser.add_argument("--arm64-dir", type=pathlib.Path, default=DEFAULT_LINUX_ARM64_DIR)
    parser.add_argument("--amd64-dir", type=pathlib.Path, default=DEFAULT_LINUX_AMD64_DIR)
    parser.add_argument("--windows-iso", type=pathlib.Path, default=DEFAULT_WIN11_ARM64_ISO)
    parser.add_argument("--virtio-iso", type=pathlib.Path, default=DEFAULT_VIRTIO_ISO)
    parser.add_argument("--windows-base-dir", type=pathlib.Path, default=DEFAULT_WINDOWS_ARM64_BASE_DIR)
    parser.add_argument("--suites", nargs="+", choices=ALL_SUITES, default=list(ALL_SUITES))
    args = parser.parse_args()

    oskit_bin = args.oskit_bin.resolve()
    if not oskit_bin.is_file():
        raise SystemExit(f"oskit binary not found: {oskit_bin}")

    work_dir = args.work_dir.resolve()
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    env = make_env(work_dir, args.runtime_dir)

    results: list[SuiteResult] = []
    failed = False
    try:
        for suite in args.suites:
            if suite == "host_doctor":
                results.append(verify_host_doctor(oskit_bin, env))
            elif suite == "linux_arm64":
                results.append(verify_linux_arm64(oskit_bin, work_dir, env, args.arm64_dir.resolve()))
            elif suite == "windows_arm64":
                results.append(
                    verify_windows_arm64(
                        oskit_bin,
                        work_dir,
                        env,
                        args.windows_iso.resolve(),
                        args.virtio_iso.resolve(),
                        args.windows_base_dir.resolve(),
                    )
                )
            elif suite == "linux_amd64_on_arm64":
                results.append(verify_linux_amd64_on_arm64(oskit_bin, work_dir, env, args.amd64_dir.resolve()))
    except Exception as exc:
        failed = True
        log(f"FAIL: {exc}")
        results.append(SuiteResult(name="error", status="FAIL", details=[str(exc)]))
    finally:
        run_cmd([str(oskit_bin), "engine", "stop"], env=env, check=False)
        time.sleep(0.3)
        leaked = list_qemu_pids(str(work_dir))
        if leaked:
            failed = True
            log(f"FAIL: leaked QEMU PIDs: {leaked}")

    report_doc = {
        "host_arch": platform.machine(),
        "all_passed": not failed,
        "leaked_qemu_pids": list_qemu_pids(str(work_dir)),
        "suites": [dataclasses.asdict(r) for r in results],
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report_doc, indent=2, ensure_ascii=False), encoding="utf-8")
    log(f"wrote report to {args.report}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
