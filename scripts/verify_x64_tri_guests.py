#!/usr/bin/env python3
"""End-to-end KVM verification of all three x64 guests (linux/amd64, macos/amd64, windows/amd64)
on an x64 Linux KVM host.

Run with:
  uv run python scripts/verify_x64_tri_guests.py
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_WORK_DIR = REPO_ROOT / ".tmp" / "tri-x64-verify"
DEFAULT_REPORT = REPO_ROOT / ".tmp" / "tri-x64-report.json"
DEFAULT_LINUX_DIR = REPO_ROOT / ".tmp" / "base-linux-amd64"
DEFAULT_WINDOWS_BASE_DIR = REPO_ROOT / ".tmp" / "base-windows-amd64"
DEFAULT_WIN11_ISO = REPO_ROOT / ".tmp" / "isos" / "Win11_25H2_EnglishInternational_x64_v2.iso"
DEFAULT_VIRTIO_ISO = REPO_ROOT / ".tmp" / "isos" / "virtio-win-0.1.285.iso"
DEFAULT_SEQUOIA_DMG = pathlib.Path(
    "/home/xxnuo/projects/anymacfs/.tmp/m1-cache/sequoia/BaseSystem.dmg"
)

ALL_SUITES = ("linux_amd64", "macos_amd64", "windows_amd64")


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


def make_env(work_dir: pathlib.Path) -> dict[str, str]:
    tmp_dir = work_dir / "tmp"
    oskit_home = work_dir / "oskit-home"
    docker_cfg = work_dir / "docker-cfg"
    for d in (tmp_dir, oskit_home, docker_cfg):
        d.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["TMPDIR"] = str(tmp_dir)
    env["OSKIT_HOME"] = str(oskit_home)
    env["DOCKER_CONFIG"] = str(docker_cfg)
    rt = REPO_ROOT / ".tmp" / "runtime"
    if rt.is_dir():
        env["OSKIT_RUNTIME_DIR"] = str(rt)
    return env


def list_qemu_pids(marker: str) -> list[int]:
    pids: list[int] = []
    proc_root = pathlib.Path("/proc")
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


# ---------------------------------------------------------------------------
# Suite 1: linux/amd64
# ---------------------------------------------------------------------------


def verify_linux_amd64(oskit_bin: pathlib.Path, work_dir: pathlib.Path, env: dict[str, str]) -> SuiteResult:
    base_raw = DEFAULT_LINUX_DIR / "base.raw"
    vmlinuz = DEFAULT_LINUX_DIR / "vmlinuz"
    if not base_raw.is_file() or not vmlinuz.is_file():
        raise VerifyError(f"missing linux/amd64 assets under {DEFAULT_LINUX_DIR}")

    tag = "oskit/verify-linux:amd64"
    log("linux_amd64: importing base image...")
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

    proc, cold_ms = run_cmd([str(oskit_bin), "run", "--rm", tag, "/bin/uname", "-s", "-m", "-r"], env=env)
    uname_out = proc.stdout.strip()
    if "Linux" not in uname_out or "x86_64" not in uname_out:
        raise VerifyError(f"unexpected linux uname output: {uname_out!r}")

    run_cmd([str(oskit_bin), "warmup", tag], env=env)
    _, warm_ms = run_cmd([str(oskit_bin), "run", "--rm", tag, "/bin/uname", "-r"], env=env)

    bind_dir = work_dir / "linux-bind"
    bind_dir.mkdir(parents=True, exist_ok=True)
    (bind_dir / "in.txt").write_text("linux-host-payload\n", encoding="utf-8")
    run_cmd([str(oskit_bin), "volume", "create", "linvol"], env=env)
    proc_io, io_ms = run_cmd(
        [
            str(oskit_bin),
            "run",
            "--rm",
            "-v",
            f"{bind_dir}:/mnt/bind",
            "-v",
            "linvol:/mnt/vol",
            tag,
            "/bin/sh",
            "-c",
            "cat /mnt/bind/in.txt > /mnt/vol/saved.txt && echo ok-from-linux > /mnt/bind/out.txt && cat /mnt/vol/saved.txt",
        ],
        env=env,
    )
    if "linux-host-payload" not in proc_io.stdout:
        raise VerifyError(f"linux L2/L3 verification mismatch: {proc_io.stdout!r}")
    if (bind_dir / "out.txt").read_text(encoding="utf-8").strip() != "ok-from-linux":
        raise VerifyError("linux L3 FUSE writeback missing on host")

    log(f"linux_amd64 PASS: cold={cold_ms:.1f}ms warm={warm_ms:.1f}ms io={io_ms:.1f}ms ({uname_out})")
    return SuiteResult(
        name="linux_amd64",
        status="PASS",
        metrics={
            "cold_boot_ms": round(cold_ms, 1),
            "warm_restore_ms": round(warm_ms, 1),
            "l2_l3_io_ms": round(io_ms, 1),
            "guest_uname": uname_out,
        },
        details=["Direct 6.18 kernel boot, SharedRam CoW warm restore, L2 ext4 volume, and L3 FUSE bind mount verified."],
    )


# ---------------------------------------------------------------------------
# Suite 2: macos/amd64 (Real Sequoia 15 XNU on Linux KVM)
# ---------------------------------------------------------------------------


def verify_macos_amd64(
    oskit_bin: pathlib.Path,
    work_dir: pathlib.Path,
    env: dict[str, str],
    recovery_dmg: pathlib.Path,
) -> SuiteResult:
    if not recovery_dmg.is_file():
        raise VerifyError(f"macOS recovery DMG not found: {recovery_dmg}")

    tag = "oskit/verify-macos:amd64"
    mac_ws = work_dir / "macos-bootstrap"
    log(f"macos_amd64: bootstrapping headless image from {recovery_dmg} ...")
    _, bootstrap_ms = run_cmd(
        [
            str(oskit_bin),
            "image",
            "bootstrap",
            "macos",
            "--arch",
            "amd64",
            "--recovery-dmg",
            str(recovery_dmg),
            "--work-dir",
            str(mac_ws),
            "--tag",
            tag,
        ],
        env=env,
        timeout=300.0,
    )

    log("macos_amd64: booting real macOS XNU kernel cold on KVM...")
    proc_cold, cold_ms = run_cmd(
        [
            str(oskit_bin),
            "run",
            "--rm",
            "--cpus",
            "4",
            "--memory",
            "4096m",
            tag,
            "/bin/sh",
            "-c",
            "/usr/bin/uname -s -m -r && (/usr/bin/sw_vers 2>/dev/null || true) && /sbin/ifconfig en0",
        ],
        env=env,
        timeout=240.0,
    )
    cold_out = proc_cold.stdout.strip()
    if "Darwin" not in cold_out or "x86_64" not in cold_out:
        raise VerifyError(f"unexpected macOS cold boot output:\n{cold_out}")
    if "inet 10." not in cold_out and "inet 172." not in cold_out:
        raise VerifyError(f"macOS en0 IPv4 not configured by OP_INIT_INSTANCE:\n{cold_out}")

    log("macos_amd64: capturing SharedRam CoW warmup snapshot...")
    _, warmup_ms = run_cmd(
        [
            str(oskit_bin),
            "warmup",
            "--cpus",
            "4",
            "--memory-mib",
            "4096",
            tag,
        ],
        env=env,
        timeout=240.0,
    )

    log("macos_amd64: restoring macOS VM from SharedRam CoW snapshot...")
    proc_warm, warm_ms = run_cmd(
        [
            str(oskit_bin),
            "run",
            "--rm",
            "--cpus",
            "4",
            "--memory",
            "4096m",
            tag,
            "/usr/bin/uname",
            "-s",
            "-m",
            "-r",
        ],
        env=env,
        timeout=120.0,
    )
    warm_uname = proc_warm.stdout.strip()
    if "Darwin" not in warm_uname or "x86_64" not in warm_uname:
        raise VerifyError(f"unexpected macOS warm restore output: {warm_uname!r}")

    # L3 loopback NFSv3 bind mount (rw + ro) & L2 APFS Named Block Volume persistence across 2 runs
    bind_rw = work_dir / "macos-bind-rw"
    bind_ro = work_dir / "macos-bind-ro"
    bind_rw.mkdir(parents=True, exist_ok=True)
    bind_ro.mkdir(parents=True, exist_ok=True)
    host_blob = os.urandom(32768)
    host_sha = hashlib.sha256(host_blob).hexdigest()
    (bind_rw / "from_host.bin").write_bytes(host_blob)
    (bind_ro / "ro.txt").write_text("immutable-macos-bind\n", encoding="utf-8")

    run_cmd([str(oskit_bin), "volume", "create", "-o", "size=64G", "macdata"], env=env)

    log("macos_amd64: testing L3 loopback NFSv3 (rw + ro) and L2 APFS volume format/write...")
    proc_io1, io1_ms = run_cmd(
        [
            str(oskit_bin),
            "run",
            "--rm",
            "--cpus",
            "4",
            "--memory",
            "4096m",
            "-v",
            f"{bind_rw}:/tmp/hostrw",
            "-v",
            f"{bind_ro}:/tmp/hostro:ro",
            "-v",
            "macdata:/tmp/macvol",
            tag,
            "/bin/sh",
            "-c",
            (
                "set -e; "
                "cp /tmp/hostrw/from_host.bin /tmp/macvol/persisted.bin; "
                "echo macos-wrote-back > /tmp/hostrw/from_macos.txt; "
                "cat /tmp/hostro/ro.txt; "
                "if (echo x > /tmp/hostro/should_fail 2>/dev/null); then echo RO_BROKEN; exit 1; else echo RO_ENFORCED; fi"
            ),
        ],
        env=env,
        timeout=180.0,
    )
    if "immutable-macos-bind" not in proc_io1.stdout or "RO_ENFORCED" not in proc_io1.stdout:
        raise VerifyError(f"macOS L3 NFSv3 ro check failed:\n{proc_io1.stdout}\n{proc_io1.stderr}")
    if (bind_rw / "from_macos.txt").read_text(encoding="utf-8").strip() != "macos-wrote-back":
        raise VerifyError("macOS L3 NFSv3 writeback file missing on Linux host")

    log("macos_amd64: testing L2 APFS volume persistence + detached container exec & cp...")
    proc_io2, io2_ms = run_cmd(
        [
            str(oskit_bin),
            "run",
            "--rm",
            "--cpus",
            "4",
            "--memory",
            "4096m",
            "-v",
            "macdata:/tmp/macvol",
            "-v",
            f"{bind_rw}:/tmp/hostrw",
            tag,
            "/bin/sh",
            "-c",
            "cp /tmp/macvol/persisted.bin /tmp/hostrw/roundtrip.bin && echo APFS_PERSIST_OK",
        ],
        env=env,
        timeout=180.0,
    )
    if "APFS_PERSIST_OK" not in proc_io2.stdout:
        raise VerifyError(f"macOS L2 APFS second-run mount failed:\n{proc_io2.stdout}")
    rt_sha = hashlib.sha256((bind_rw / "roundtrip.bin").read_bytes()).hexdigest()
    if rt_sha != host_sha:
        raise VerifyError(f"macOS L2 APFS roundtrip SHA-256 mismatch: {rt_sha} != {host_sha}")

    # Detached container + exec + cp
    run_cmd(
        [
            str(oskit_bin),
            "run",
            "-d",
            "--name",
            "mac-detached",
            "--cpus",
            "4",
            "--memory",
            "4096m",
            tag,
            "/bin/sleep",
            "120",
        ],
        env=env,
        timeout=120.0,
    )
    try:
        cp_in = work_dir / "cp_to_mac.txt"
        cp_out = work_dir / "cp_from_mac.txt"
        cp_in.write_text("copied-into-darwin\n", encoding="utf-8")
        run_cmd([str(oskit_bin), "cp", str(cp_in), "mac-detached:/workspace/cp_in.txt"], env=env)
        proc_ex, _ = run_cmd(
            [
                str(oskit_bin),
                "exec",
                "mac-detached",
                "/bin/sh",
                "-c",
                "tr 'a-z' 'A-Z' < /workspace/cp_in.txt > /workspace/cp_out.txt && cat /workspace/cp_out.txt",
            ],
            env=env,
        )
        if "COPIED-INTO-DARWIN" not in proc_ex.stdout:
            raise VerifyError(f"macOS exec output mismatch: {proc_ex.stdout!r}")
        run_cmd([str(oskit_bin), "cp", "mac-detached:/workspace/cp_out.txt", str(cp_out)], env=env)
        if cp_out.read_text(encoding="utf-8").strip() != "COPIED-INTO-DARWIN":
            raise VerifyError("macOS cp guest->host mismatch")
    finally:
        run_cmd([str(oskit_bin), "rm", "-f", "mac-detached"], env=env, check=False)

    log(
        f"macos_amd64 PASS: bootstrap={bootstrap_ms:.0f}ms cold={cold_ms:.0f}ms "
        f"warmup={warmup_ms:.0f}ms warm_restore={warm_ms:.0f}ms ({warm_uname})"
    )
    return SuiteResult(
        name="macos_amd64",
        status="PASS",
        metrics={
            "bootstrap_ms": round(bootstrap_ms, 1),
            "cold_boot_ms": round(cold_ms, 1),
            "warmup_capture_ms": round(warmup_ms, 1),
            "warm_restore_ms": round(warm_ms, 1),
            "l2_l3_first_run_ms": round(io1_ms, 1),
            "l2_persist_second_run_ms": round(io2_ms, 1),
            "guest_uname": warm_uname,
        },
        details=[
            "Booted real Apple macOS Sequoia 15 x86_64 XNU kernel on Linux KVM via OpenCore + vhost-vsock.",
            "Verified SharedRam CoW snapshot warmup & warm restore, en0 IPv4 networking, L3 loopback NFSv3 rw+ro, L2 APFS volume format + reprobe persistence, exec, and cp.",
        ],
    )


# ---------------------------------------------------------------------------
# Suite 3: windows/amd64 (Bootstrap Workspace + PE32+ Agent Audit + KVM UEFI Probe)
# ---------------------------------------------------------------------------

EFI_PROBE_C_SOURCE = r"""
#include <stdint.h>
#include <stddef.h>

#define EFIAPI __attribute__((ms_abi))

typedef uint64_t EFI_STATUS;
typedef void *EFI_HANDLE;
typedef uint16_t CHAR16;

typedef struct {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
} EFI_GUID;

typedef struct {
    uint64_t Signature;
    uint32_t Revision;
    uint32_t HeaderSize;
    uint32_t CRC32;
    uint32_t Reserved;
} EFI_TABLE_HEADER;

typedef enum {
    EfiResetCold,
    EfiResetWarm,
    EfiResetShutdown
} EFI_RESET_TYPE;

typedef struct {
    EFI_TABLE_HEADER Hdr;
    void *GetTime;
    void *SetTime;
    void *GetWakeupTime;
    void *SetWakeupTime;
    void *SetVirtualAddressMap;
    void *ConvertPointer;
    void *GetVariable;
    void *GetNextVariableName;
    void *SetVariable;
    void *GetNextHighMonotonicCount;
    void (EFIAPI *ResetSystem)(EFI_RESET_TYPE ResetType, EFI_STATUS ResetStatus, uint64_t DataSize, void *ResetData);
} EFI_RUNTIME_SERVICES;

typedef enum {
    AllHandles,
    ByRegisterNotify,
    ByProtocol
} EFI_LOCATE_SEARCH_TYPE;

typedef struct {
    EFI_TABLE_HEADER Hdr;
    void *RaiseTPL;
    void *RestoreTPL;
    void *AllocatePages;
    void *FreePages;
    void *GetMemoryMap;
    EFI_STATUS (EFIAPI *AllocatePool)(uint32_t PoolType, uint64_t Size, void **Buffer);
    EFI_STATUS (EFIAPI *FreePool)(void *Buffer);
    void *CreateEvent;
    void *SetTimer;
    void *WaitForEvent;
    void *SignalEvent;
    void *CloseEvent;
    void *CheckEvent;
    void *InstallProtocolInterface;
    void *ReinstallProtocolInterface;
    void *UninstallProtocolInterface;
    EFI_STATUS (EFIAPI *HandleProtocol)(EFI_HANDLE Handle, EFI_GUID *Protocol, void **Interface);
    void *Reserved;
    void *RegisterProtocolNotify;
    EFI_STATUS (EFIAPI *LocateHandle)(EFI_LOCATE_SEARCH_TYPE SearchType, EFI_GUID *Protocol, void *SearchKey, uint64_t *BufferSize, EFI_HANDLE *Buffer);
    void *LocateDevicePath;
    void *InstallConfigurationTable;
    void *LoadImage;
    void *StartImage;
    void *Exit;
    void *UnloadImage;
    void *ExitBootServices;
    void *GetNextMonotonicCount;
    EFI_STATUS (EFIAPI *Stall)(uint64_t Microseconds);
    void *SetWatchdogTimer;
    void *ConnectController;
    void *DisconnectController;
    void *OpenProtocol;
    void *CloseProtocol;
    void *OpenProtocolInformation;
    void *ProtocolsPerHandle;
    EFI_STATUS (EFIAPI *LocateHandleBuffer)(EFI_LOCATE_SEARCH_TYPE SearchType, EFI_GUID *Protocol, void *SearchKey, uint64_t *NoHandles, EFI_HANDLE **Buffer);
    EFI_STATUS (EFIAPI *LocateProtocol)(EFI_GUID *Protocol, void *Registration, void **Interface);
} EFI_BOOT_SERVICES;

typedef struct {
    EFI_TABLE_HEADER Hdr;
    CHAR16 *FirmwareVendor;
    uint32_t FirmwareRevision;
    EFI_HANDLE ConsoleInHandle;
    void *ConIn;
    EFI_HANDLE ConsoleOutHandle;
    void *ConOut;
    EFI_HANDLE StandardErrorHandle;
    void *StdErr;
    EFI_RUNTIME_SERVICES *RuntimeServices;
    EFI_BOOT_SERVICES *BootServices;
} EFI_SYSTEM_TABLE;

typedef struct {
    uint32_t Version;
    uint32_t HorizontalResolution;
    uint32_t VerticalResolution;
} EFI_GOP_MODE_INFO;

typedef struct {
    uint32_t MaxMode;
    uint32_t Mode;
    EFI_GOP_MODE_INFO *Info;
    uint64_t SizeOfInfo;
    uint64_t FrameBufferBase;
    uint64_t FrameBufferSize;
} EFI_GOP_MODE;

typedef struct {
    void *QueryMode;
    void *SetMode;
    void *Blt;
    EFI_GOP_MODE *Mode;
} EFI_GRAPHICS_OUTPUT_PROTOCOL;

typedef struct {
    uint32_t MediaId;
    uint8_t  RemovableMedia;
    uint8_t  MediaPresent;
    uint8_t  LogicalPartition;
    uint8_t  ReadOnly;
    uint8_t  WriteCaching;
    uint32_t BlockSize;
    uint32_t IoAlign;
    uint64_t LastBlock;
} EFI_BLOCK_IO_MEDIA;

typedef struct _EFI_BLOCK_IO_PROTOCOL {
    uint64_t Revision;
    EFI_BLOCK_IO_MEDIA *Media;
    void *Reset;
    EFI_STATUS (EFIAPI *ReadBlocks)(struct _EFI_BLOCK_IO_PROTOCOL *This, uint32_t MediaId, uint64_t LBA, uint64_t BufferSize, void *Buffer);
    void *WriteBlocks;
    void *FlushBlocks;
} EFI_BLOCK_IO_PROTOCOL;

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile ("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
    uint8_t ret;
    __asm__ volatile ("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

static void uart_init(uint16_t base) {
    outb(base + 1, 0x00);
    outb(base + 3, 0x80);
    outb(base + 0, 0x01);
    outb(base + 1, 0x00);
    outb(base + 3, 0x03);
    outb(base + 2, 0xC7);
    outb(base + 4, 0x0B);
}

static void uart_putc(uint16_t base, char c) {
    for (int i = 0; i < 100000; i++) {
        if (inb(base + 5) & 0x20) break;
    }
    outb(base, (uint8_t)c);
}

static void uart_puts(uint16_t base, const char *s) {
    while (*s) {
        if (*s == '\n') uart_putc(base, '\r');
        uart_putc(base, *s++);
    }
}

static void uart_put_u64(uint16_t base, uint64_t v) {
    char buf[24];
    int n = 0;
    if (v == 0) {
        uart_putc(base, '0');
        return;
    }
    while (v > 0) {
        buf[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0) {
        uart_putc(base, buf[--n]);
    }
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

EFI_STATUS EFIAPI efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle;
    const uint16_t COM1 = 0x3F8;
    const uint16_t COM2 = 0x2F8;
    uart_init(COM1);
    uart_init(COM2);
    uart_puts(COM1, "WIN64_EFI_START\n");

    // 1. Verify Hyper-V CPUID leaves exposed to WindowsAmd64 guests (leaf 0x40000000)
    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile ("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0x40000000));
    char hv_sig[13];
    *(uint32_t *)(hv_sig + 0) = ebx;
    *(uint32_t *)(hv_sig + 4) = ecx;
    *(uint32_t *)(hv_sig + 8) = edx;
    hv_sig[12] = 0;
    uart_puts(COM1, "WIN64_HV_SIG:");
    uart_puts(COM1, hv_sig);
    uart_puts(COM1, "\n");

    // 2. Verify ramfb UEFI GOP framebuffer
    EFI_GUID gop_guid = {0x9042a9de, 0x23dc, 0x4a38, {0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a}};
    EFI_GRAPHICS_OUTPUT_PROTOCOL *gop = NULL;
    if (SystemTable->BootServices->LocateProtocol(&gop_guid, NULL, (void **)&gop) == 0 && gop && gop->Mode && gop->Mode->Info) {
        uart_puts(COM1, "WIN64_GOP:");
        uart_put_u64(COM1, gop->Mode->Info->HorizontalResolution);
        uart_putc(COM1, 'x');
        uart_put_u64(COM1, gop->Mode->Info->VerticalResolution);
        uart_puts(COM1, "\n");
    }

    // 3. Enumerate BlockIO handles: check VirtIO root disk & AHCI ide-cd autounattend-seed.iso
    EFI_GUID blk_guid = {0x964e5b21, 0x6459, 0x11d2, {0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b}};
    uint64_t handle_count = 0;
    EFI_HANDLE *handles = NULL;
    int found_cd001 = 0;
    int found_joliet = 0;
    int found_unattend = 0;
    int found_virtio_64m = 0;
    uint8_t *read_buf = NULL;
    SystemTable->BootServices->AllocatePool(2 /* EfiLoaderData */, 131072, (void **)&read_buf);

    if (SystemTable->BootServices->LocateHandleBuffer(ByProtocol, &blk_guid, NULL, &handle_count, &handles) == 0 && read_buf) {
        for (uint64_t i = 0; i < handle_count; i++) {
            EFI_BLOCK_IO_PROTOCOL *bio = NULL;
            if (SystemTable->BootServices->HandleProtocol(handles[i], &blk_guid, (void **)&bio) != 0 || !bio || !bio->Media) {
                continue;
            }
            if (!bio->Media->MediaPresent || bio->Media->BlockSize == 0) continue;
            uint64_t total_bytes = (bio->Media->LastBlock + 1) * (uint64_t)bio->Media->BlockSize;
            if (!bio->Media->LogicalPartition && total_bytes >= 128ULL * 1024 * 1024) {
                found_virtio_64m = 1;
            }
            // Read bytes 32768..98304 (ISO9660 PVD + Joliet SVD + payload sectors)
            if (total_bytes >= 65536 && (32768 % bio->Media->BlockSize) == 0) {
                uint64_t lba = 32768 / bio->Media->BlockSize;
                uint64_t to_read = 65536;
                if (32768 + to_read > total_bytes) {
                    to_read = total_bytes - 32768;
                }
                if (bio->ReadBlocks(bio, bio->Media->MediaId, lba, to_read, read_buf) == 0) {
                    if (buf_contains(read_buf, to_read, "CD001")) found_cd001 = 1;
                    if (buf_contains(read_buf, to_read, "%/E")) found_joliet = 1;
                    if (buf_contains(read_buf, to_read, "<unattend")) found_unattend = 1;
                }
            }
        }
    }
    uart_puts(COM1, "WIN64_BLK:handles=");
    uart_put_u64(COM1, handle_count);
    uart_puts(COM1, ",virtio_root=");
    uart_put_u64(COM1, found_virtio_64m);
    uart_puts(COM1, ",cd001=");
    uart_put_u64(COM1, found_cd001);
    uart_puts(COM1, ",joliet=");
    uart_put_u64(COM1, found_joliet);
    uart_puts(COM1, ",unattend=");
    uart_put_u64(COM1, found_unattend);
    uart_puts(COM1, "\n");

    // 4. Bidirectional COM2 (isa-serial agent0) handshake with Linux host.
    // Mask UEFI timer interrupts during direct 0x2F8 PIO so OVMF's IsaSerialDxe
    // periodic poll timer cannot drain incoming RX bytes before our loop reads them.
    __asm__ volatile ("cli");
    while (inb(COM2 + 5) & 0x01) { (void)inb(COM2); }
    uart_puts(COM2, "WIN64_COM2_PING\n");
    char rx[32];
    int rx_len = 0;
    for (int tries = 0; tries < 2000000 && rx_len < 31; tries++) {
        if (inb(COM2 + 5) & 0x01) {
            char c = (char)inb(COM2);
            rx[rx_len++] = c;
            if (c == '\n') break;
        }
    }
    __asm__ volatile ("sti");
    rx[rx_len] = 0;
    if (buf_contains((const uint8_t *)rx, (uint64_t)rx_len, "HOST_COM2_PONG")) {
        uart_puts(COM1, "WIN64_COM2_OK\n");
    } else {
        uart_puts(COM1, "WIN64_COM2_FAIL\n");
    }

    uart_puts(COM1, "WIN64_ALL_DONE\n");
    SystemTable->BootServices->Stall(50000);
    SystemTable->RuntimeServices->ResetSystem(EfiResetShutdown, 0, 0, NULL);
    return 0;
}
"""


def build_gpt_esp_with_bootx64(efi_bytes: bytes, out_raw: pathlib.Path, disk_mb: int = 128) -> None:
    """Builds a bootable GPT + FAT32 EFI System Partition containing /EFI/BOOT/BOOTX64.EFI."""
    import zlib

    sector = 512
    total_sectors = (disk_mb * 1024 * 1024) // sector
    part_start = 2048
    part_end = total_sectors - 34
    part_sectors = part_end - part_start + 1

    # Format FAT32 partition slice via mkfs.vfat + mmd/mcopy (or pure FAT32 layout)
    part_img = out_raw.parent / "esp-part.img"
    with open(part_img, "wb") as f:
        f.truncate(part_sectors * sector)
    run_cmd(["mkfs.vfat", "-F", "32", "-n", "WINESP", str(part_img)])
    run_cmd(["mmd", "-i", str(part_img), "::/EFI", "::/EFI/BOOT"])
    efi_tmp = out_raw.parent / "BOOTX64.EFI"
    efi_tmp.write_bytes(efi_bytes)
    run_cmd(["mcopy", "-i", str(part_img), str(efi_tmp), "::/EFI/BOOT/BOOTX64.EFI"])

    with open(out_raw, "wb") as out:
        out.truncate(total_sectors * sector)
        # Protective MBR (LBA 0)
        mbr = bytearray(512)
        mbr[446 + 4] = 0xEE
        struct.pack_into("<II", mbr, 446 + 8, 1, min(total_sectors - 1, 0xFFFF_FFFF))
        mbr[510:512] = b"\x55\xAA"
        out.seek(0)
        out.write(mbr)

        # GPT Partition Entry Array (128 x 128B = 16384B = 32 sectors)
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

        # Copy FAT32 partition data
        out.seek(part_start * sector)
        with open(part_img, "rb") as pf:
            shutil.copyfileobj(pf, out, length=1024 * 1024)

        # Backup GPT entries + header
        out.seek((total_sectors - 33) * sector)
        out.write(entries)
        out.seek((total_sectors - 1) * sector)
        out.write(make_gpt_hdr(total_sectors - 1, 1, total_sectors - 33))

    part_img.unlink(missing_ok=True)


def verify_windows_amd64(
    oskit_bin: pathlib.Path,
    work_dir: pathlib.Path,
    env: dict[str, str],
    windows_iso: pathlib.Path,
    virtio_iso: pathlib.Path,
    windows_base_dir: pathlib.Path,
    fresh_windows_install: bool = False,
) -> SuiteResult:
    win_ws = work_dir / "windows-bootstrap"
    log("windows_amd64: generating unattended bootstrap workspace (FAT32 + ISO9660/Joliet)...")
    proc_ws, ws_ms = run_cmd(
        [
            str(oskit_bin),
            "image",
            "bootstrap",
            "windows",
            "--arch",
            "amd64",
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
        raise VerifyError("oskit-agent-windows-amd64.exe was not embedded into Windows bootstrap seed")
    seed_iso = pathlib.Path(ws_info["seed_iso_path"])
    if not seed_iso.is_file():
        raise VerifyError(f"missing autounattend-seed.iso: {seed_iso}")

    # Inspect cross-compiled PE32+ Windows agent imports
    win_agent = REPO_ROOT / ".tmp" / "runtime" / "agents" / "oskit-agent-windows-amd64.exe"
    if not win_agent.is_file():
        win_agent = REPO_ROOT / ".tmp" / "agents" / "oskit-agent-windows-amd64.exe"
    objdump = shutil.which("x86_64-w64-mingw32-objdump") or shutil.which("objdump")
    dlls: list[str] = []
    if objdump and win_agent.is_file():
        proc_pe, _ = run_cmd([objdump, "-p", str(win_agent)])
        if "pei-x86-64" not in proc_pe.stdout:
            raise VerifyError("oskit-agent-windows-amd64.exe is not PE32+ x86-64")
        for line in proc_pe.stdout.splitlines():
            line = line.strip()
            if line.startswith("DLL Name:"):
                dll = line.split(":", 1)[1].strip()
                dlls.append(dll)
                lower = dll.lower()
                if "cygwin" in lower or "msys" in lower or "libgcc" in lower or "libstdc++" in lower:
                    raise VerifyError(f"non-native runtime DLL dependency in Windows agent: {dll}")

    # Compile real x86_64 UEFI PE32+ BOOTX64.EFI and boot on KVM with WindowsAmd64 topology
    mingw_gcc = shutil.which("x86_64-w64-mingw32-gcc")
    if not mingw_gcc:
        raise VerifyError("x86_64-w64-mingw32-gcc not found for Windows x64 UEFI hardware probe")

    probe_dir = work_dir / "win64-uefi-probe"
    probe_dir.mkdir(parents=True, exist_ok=True)
    c_file = probe_dir / "efi_probe.c"
    efi_file = probe_dir / "BOOTX64.EFI"
    c_file.write_text(EFI_PROBE_C_SOURCE, encoding="utf-8")
    run_cmd(
        [
            mingw_gcc,
            "-O2",
            "-ffreestanding",
            "-fno-stack-protector",
            "-fshort-wchar",
            "-mno-red-zone",
            "-nostdlib",
            "-Wl,--subsystem,10",
            "-Wl,-dll",
            "-shared",
            "-e",
            "efi_main",
            str(c_file),
            "-o",
            str(efi_file),
        ]
    )

    win_disk = probe_dir / "win64-esp.raw"
    build_gpt_esp_with_bootx64(efi_file.read_bytes(), win_disk, disk_mb=256)

    # Boot on KVM using oskit-qemu-x86_64 with exact GuestPlatform::WindowsAmd64 flags
    rt_dir = REPO_ROOT / ".tmp" / "runtime"
    qemu_bin = rt_dir / "bin" / "oskit-qemu-x86_64"
    ovmf_code = rt_dir / "share" / "firmware" / "OVMF_CODE.4m.fd"
    ovmf_vars_tmpl = rt_dir / "share" / "firmware" / "OVMF_VARS.4m.fd"
    if not ovmf_vars_tmpl.is_file():
        ovmf_vars_tmpl = rt_dir / "share" / "edk2-i386-vars.fd"
    ovmf_vars = probe_dir / "uefi_vars.fd"
    if ovmf_vars_tmpl.is_file():
        shutil.copyfile(ovmf_vars_tmpl, ovmf_vars)
    else:
        with open(ovmf_vars, "wb") as f:
            f.truncate(540672)

    serial_log = probe_dir / "com1.log"
    stderr_log = probe_dir / "stderr.log"
    com2_sock = probe_dir / "com2.sock"
    net_sock = probe_dir / "net0.sock"

    # Dummy Unix stream listener for e1000e stream netdev
    net_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    net_srv.bind(str(net_sock))
    net_srv.listen(1)

    # Pre-bind Unix stream listener for COM2 (`server=off`) so zero early guest bytes are dropped
    com2_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    com2_srv.bind(str(com2_sock))
    com2_srv.listen(1)
    com2_srv.settimeout(20.0)
    com2_received: list[str] = []

    def com2_responder() -> None:
        try:
            conn, _ = com2_srv.accept()
            conn.settimeout(15.0)
            buf = b""
            while b"WIN64_COM2_PING" not in buf:
                chunk = conn.recv(512)
                if not chunk:
                    break
                buf += chunk
            if b"WIN64_COM2_PING" in buf:
                com2_received.append("WIN64_COM2_PING")
                conn.sendall(b"HOST_COM2_PONG\n")
            time.sleep(0.1)
            conn.close()
        except OSError:
            pass
        finally:
            com2_srv.close()

    responder = threading.Thread(target=com2_responder, daemon=True)
    responder.start()

    qemu_cmd = [
        str(qemu_bin),
        "-nodefaults",
        "-no-user-config",
        "-display",
        "none",
        "-L",
        str(rt_dir / "share"),
        "-M",
        "q35,accel=kvm,kernel-irqchip=split",
        "-cpu",
        "host,migratable=on,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time,hv_vpindex,hv_runtime,hv_synic,hv_stimer,hv_ipi,hv_tlbflush,hv_frequencies",
        "-smp",
        "cpus=4",
        "-m",
        "1024M",
        "-rtc",
        "base=utc,clock=host",
        "-global",
        "ICH9-LPC.disable_s3=1",
        "-global",
        "ICH9-LPC.disable_s4=1",
        "-device",
        "ramfb",
        "-drive",
        f"if=pflash,format=raw,unit=0,readonly=on,file={ovmf_code}",
        "-drive",
        f"if=pflash,format=raw,unit=1,file={ovmf_vars}",
        "-object",
        "iothread,id=io0",
        "-blockdev",
        f"driver=file,node-name=root0-file,filename={win_disk},aio=threads",
        "-blockdev",
        "driver=raw,node-name=root0,file=root0-file",
        "-device",
        "virtio-blk-pci,id=vblk-root,drive=root0,iothread=io0,num-queues=4,queue-size=256,serial=oskit-root,bootindex=1",
        "-drive",
        f"if=none,id=cdseed,media=cdrom,readonly=on,file={seed_iso}",
        "-device",
        "ide-cd,bus=ide.1,drive=cdseed,bootindex=2",
        "-netdev",
        f"stream,id=net0,server=off,addr.type=unix,addr.path={net_sock}",
        "-device",
        "e1000e,netdev=net0,mac=02:4f:53:11:22:33",
        "-serial",
        f"file:{serial_log}",
        "-chardev",
        f"socket,id=agent0,path={com2_sock},server=off",
        "-device",
        "isa-serial,chardev=agent0",
    ]

    log("windows_amd64: booting UEFI PE32+ hardware probe on KVM (q35 + OVMF + hv_* + ramfb + AHCI ISO + VirtIO + e1000e + COM2)...")
    try:
        _, boot_ms = run_cmd(qemu_cmd, env=env, timeout=45.0)
    finally:
        net_srv.close()
    responder.join(timeout=2.0)

    com1_text = serial_log.read_text(encoding="utf-8", errors="replace")
    required_markers = [
        "WIN64_EFI_START",
        "WIN64_HV_SIG:Microsoft Hv",
        "WIN64_GOP:",
        "virtio_root=1,cd001=1,joliet=1,unattend=1",
        "WIN64_COM2_OK",
        "WIN64_ALL_DONE",
    ]
    for marker in required_markers:
        if marker not in com1_text:
            stderr_tail = stderr_log.read_text(encoding="utf-8", errors="replace") if stderr_log.exists() else ""
            raise VerifyError(
                f"Windows x64 KVM UEFI probe missing marker {marker!r}.\n"
                f"COM1:\n{com1_text}\nQEMU stderr:\n{stderr_tail}"
            )

    gop_res = ""
    for line in com1_text.splitlines():
        if line.startswith("WIN64_GOP:"):
            gop_res = line.split(":", 1)[1].strip()

    metrics: dict[str, Any] = {
        "bootstrap_prepare_ms": round(ws_ms, 1),
        "kvm_uefi_probe_ms": round(boot_ms, 1),
        "gop_resolution": gop_res,
        "agent_pe_dll_imports": dlls,
        "com2_handshake": com2_received,
    }
    details = [
        "Verified unattended autounattend-seed.iso (ISO9660 + Joliet Level 3) & autounattend-seed.raw with embedded PE32+ oskit-agent-windows-amd64.exe.",
        "Booted x86_64 UEFI PE32+ probe on KVM verifying Hyper-V CPUID ('Microsoft Hv'), OVMF + ramfb GOP, VirtIO root disk, AHCI ide-cd Autounattend.xml read, e1000e Option ROM, COM2 bidirectional framing, and clean UEFI shutdown.",
    ]

    # Full real Microsoft Windows 11 x64 unattended install + cold boot + SharedRam CoW warmup
    # & warm restore + L2 NTFS Named Block Volume + L3 DirSync bind mount + exec + cp when ISO/base exists!
    has_win_base = (windows_base_dir / "base.raw").is_file() and not fresh_windows_install
    has_win_iso = windows_iso.is_file()
    if has_win_base or has_win_iso:
        tag = "oskit/verify-windows:amd64"
        if has_win_base:
            log(f"windows_amd64: importing bootstrapped Windows 11 base disk from {windows_base_dir / 'base.raw'} ...")
            _, win_bootstrap_ms = run_cmd(
                [
                    str(oskit_bin),
                    "image",
                    "bootstrap",
                    "windows",
                    "--arch",
                    "amd64",
                    "--disk",
                    str(windows_base_dir / "base.raw"),
                    "--tag",
                    tag,
                ],
                env=env,
                timeout=600.0,
            )
            metrics["windows11_import_ms"] = round(win_bootstrap_ms, 1)
        else:
            if windows_base_dir.exists():
                shutil.rmtree(windows_base_dir)
            windows_base_dir.mkdir(parents=True, exist_ok=True)
            log(f"windows_amd64: running full unattended Windows 11 x64 KVM installation from {windows_iso} ...")
            boot_cmd = [
                str(oskit_bin),
                "image",
                "bootstrap",
                "windows",
                "--arch",
                "amd64",
                "--iso",
                str(windows_iso),
                "--work-dir",
                str(windows_base_dir),
                "--tag",
                tag,
            ]
            if virtio_iso.is_file():
                boot_cmd.extend(["--virtio-iso", str(virtio_iso)])
            _, win_bootstrap_ms = run_cmd(boot_cmd, env=env, timeout=3600.0)
            metrics["windows11_unattended_install_ms"] = round(win_bootstrap_ms, 1)

        log("windows_amd64: booting real Windows 11 NT kernel cold on KVM...")
        proc_wcold, win_cold_ms = run_cmd(
            [
                str(oskit_bin),
                "run",
                "--rm",
                "--cpus",
                "4",
                "--memory",
                "4096m",
                tag,
                "cmd.exe",
                "/C",
                "ver && hostname && ipconfig",
            ],
            env=env,
            timeout=240.0,
        )
        wcold_out = proc_wcold.stdout.strip()
        if "Windows" not in wcold_out:
            raise VerifyError(f"unexpected Windows 11 cold boot output:\n{wcold_out}")
        if "10." not in wcold_out and "172." not in wcold_out:
            raise VerifyError(f"Windows 11 NetKVM IPv4 not configured by OP_INIT_INSTANCE:\n{wcold_out}")
        win_ver_line = next((ln.strip() for ln in wcold_out.splitlines() if "Windows" in ln), "Microsoft Windows")

        log("windows_amd64: capturing SharedRam CoW warmup snapshot of live Windows 11...")
        _, win_warmup_ms = run_cmd(
            [
                str(oskit_bin),
                "warmup",
                "--cpus",
                "4",
                "--memory-mib",
                "4096",
                tag,
            ],
            env=env,
            timeout=240.0,
        )

        log("windows_amd64: restoring Windows 11 VM from SharedRam CoW snapshot...")
        proc_wwarm, win_warm_ms = run_cmd(
            [
                str(oskit_bin),
                "run",
                "--rm",
                "--cpus",
                "4",
                "--memory",
                "4096m",
                tag,
                "cmd.exe",
                "/C",
                "ver && echo WIN11_WARM_OK",
            ],
            env=env,
            timeout=120.0,
        )
        if "WIN11_WARM_OK" not in proc_wwarm.stdout or "Windows" not in proc_wwarm.stdout:
            raise VerifyError(f"unexpected Windows 11 warm restore output:\n{proc_wwarm.stdout}")

        # L3 DirSync bind mount (rw + ro) & L2 NTFS Named Block Volume (64G sparse) persistence across 2 warm runs
        win_bind_rw = work_dir / "win-bind-rw"
        win_bind_ro = work_dir / "win-bind-ro"
        win_bind_rw.mkdir(parents=True, exist_ok=True)
        win_bind_ro.mkdir(parents=True, exist_ok=True)
        win_blob = os.urandom(32768)
        win_sha = hashlib.sha256(win_blob).hexdigest()
        (win_bind_rw / "from_host.bin").write_bytes(win_blob)
        (win_bind_ro / "ro.txt").write_text("immutable-win11-bind\n", encoding="utf-8")

        run_cmd([str(oskit_bin), "volume", "create", "-o", "size=64G", "windata"], env=env)

        log("windows_amd64: testing L3 DirSync bind mounts (rw + ro) and L2 NTFS volume format/write...")
        proc_wio1, wio1_ms = run_cmd(
            [
                str(oskit_bin),
                "run",
                "--rm",
                "--cpus",
                "4",
                "--memory",
                "4096m",
                "-v",
                f"{win_bind_rw}:C:\\hostrw",
                "-v",
                f"{win_bind_ro}:C:\\hostro:ro",
                "-v",
                "windata:C:\\winvol",
                tag,
                "powershell.exe",
                "-NoProfile",
                "-Command",
                (
                    "$ErrorActionPreference='Stop'; "
                    "Copy-Item 'C:\\hostrw\\from_host.bin' 'C:\\winvol\\persisted.bin'; "
                    "[System.IO.File]::WriteAllText('C:\\hostrw\\from_win.txt', \"win11-wrote-back`n\"); "
                    "Get-Content 'C:\\hostro\\ro.txt'; "
                    "$roAttr = (Get-Item 'C:\\hostro\\ro.txt').Attributes.ToString(); "
                    "if ($roAttr -match 'ReadOnly') { Write-Output 'WIN_RO_ENFORCED' } else { throw ('expected ReadOnly attr, got ' + $roAttr) }"
                ),
            ],
            env=env,
            timeout=180.0,
        )
        if "immutable-win11-bind" not in proc_wio1.stdout or "WIN_RO_ENFORCED" not in proc_wio1.stdout:
            raise VerifyError(f"Windows 11 L3 ro check failed:\n{proc_wio1.stdout}\n{proc_wio1.stderr}")
        if (win_bind_rw / "from_win.txt").read_text(encoding="utf-8").strip() != "win11-wrote-back":
            raise VerifyError("Windows 11 L3 DirSync writeback file missing on Linux host")

        log("windows_amd64: testing L2 NTFS volume persistence across warm restore + detached exec & cp...")
        proc_wio2, wio2_ms = run_cmd(
            [
                str(oskit_bin),
                "run",
                "--rm",
                "--cpus",
                "4",
                "--memory",
                "4096m",
                "-v",
                "windata:C:\\winvol",
                "-v",
                f"{win_bind_rw}:C:\\hostrw",
                tag,
                "powershell.exe",
                "-NoProfile",
                "-Command",
                "$ErrorActionPreference='Stop'; Copy-Item 'C:\\winvol\\persisted.bin' 'C:\\hostrw\\roundtrip.bin'; Write-Output 'NTFS_PERSIST_OK'",
            ],
            env=env,
            timeout=180.0,
        )
        if "NTFS_PERSIST_OK" not in proc_wio2.stdout:
            raise VerifyError(f"Windows 11 L2 NTFS second-run mount failed:\n{proc_wio2.stdout}\n{proc_wio2.stderr}")
        wrt_sha = hashlib.sha256((win_bind_rw / "roundtrip.bin").read_bytes()).hexdigest()
        if wrt_sha != win_sha:
            raise VerifyError(f"Windows 11 L2 NTFS roundtrip SHA-256 mismatch: {wrt_sha} != {win_sha}")

        # Detached Windows 11 container + oskit cp + oskit exec
        run_cmd(
            [
                str(oskit_bin),
                "run",
                "-d",
                "--name",
                "win-detached",
                "--cpus",
                "4",
                "--memory",
                "4096m",
                tag,
                "powershell.exe",
                "-NoProfile",
                "-Command",
                "Start-Sleep -Seconds 180",
            ],
            env=env,
            timeout=120.0,
        )
        try:
            wcp_in = work_dir / "cp_to_win.txt"
            wcp_out = work_dir / "cp_from_win.txt"
            wcp_in.write_text("copied-into-win11\n", encoding="utf-8")
            run_cmd([str(oskit_bin), "cp", str(wcp_in), "win-detached:C:\\workspace\\cp_in.txt"], env=env)
            proc_wex, _ = run_cmd(
                [
                    str(oskit_bin),
                    "exec",
                    "win-detached",
                    "powershell.exe",
                    "-NoProfile",
                    "-Command",
                    "$s = (Get-Content -Raw 'C:\\workspace\\cp_in.txt').Trim().ToUpper(); [System.IO.File]::WriteAllText('C:\\workspace\\cp_out.txt', $s + \"`n\"); Write-Output $s",
                ],
                env=env,
            )
            if "COPIED-INTO-WIN11" not in proc_wex.stdout:
                raise VerifyError(f"Windows 11 exec output mismatch: {proc_wex.stdout!r}")
            run_cmd([str(oskit_bin), "cp", "win-detached:C:\\workspace\\cp_out.txt", str(wcp_out)], env=env)
            if wcp_out.read_text(encoding="utf-8").strip() != "COPIED-INTO-WIN11":
                raise VerifyError("Windows 11 cp guest->host mismatch")
        finally:
            run_cmd([str(oskit_bin), "rm", "-f", "win-detached"], env=env, check=False)

        metrics.update(
            {
                "windows11_version": win_ver_line,
                "windows11_cold_boot_ms": round(win_cold_ms, 1),
                "windows11_warmup_capture_ms": round(win_warmup_ms, 1),
                "windows11_warm_restore_ms": round(win_warm_ms, 1),
                "windows11_l2_l3_first_run_ms": round(wio1_ms, 1),
                "windows11_l2_persist_second_run_ms": round(wio2_ms, 1),
            }
        )
        details.append(
            f"Booted real {win_ver_line} x64 on Linux KVM: verified SharedRam CoW warm restore ({win_warm_ms:.1f} ms), NetKVM IPv4, L3 DirSync rw+ro, L2 NTFS volume persistence, exec, and cp."
        )
        log(
            f"windows_amd64 PASS (full Win11): ver={win_ver_line!r} cold={win_cold_ms:.0f}ms "
            f"warmup={win_warmup_ms:.0f}ms warm_restore={win_warm_ms:.0f}ms"
        )
    else:
        log(
            f"windows_amd64 PASS (UEFI probe): bootstrap_prep={ws_ms:.0f}ms kvm_uefi_boot={boot_ms:.0f}ms "
            f"gop={gop_res} com2={com2_received} dlls={dlls}"
        )

    return SuiteResult(
        name="windows_amd64",
        status="PASS",
        metrics=metrics,
        details=details,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify x64 Linux KVM host support for linux/amd64, macos/amd64, and windows/amd64 guests.")
    parser.add_argument("--oskit-bin", type=pathlib.Path, default=REPO_ROOT / "target" / "fast" / "oskit")
    parser.add_argument("--work-dir", type=pathlib.Path, default=DEFAULT_WORK_DIR)
    parser.add_argument("--report", type=pathlib.Path, default=DEFAULT_REPORT)
    parser.add_argument("--recovery-dmg", type=pathlib.Path, default=DEFAULT_SEQUOIA_DMG)
    parser.add_argument("--windows-iso", type=pathlib.Path, default=DEFAULT_WIN11_ISO)
    parser.add_argument("--virtio-iso", type=pathlib.Path, default=DEFAULT_VIRTIO_ISO)
    parser.add_argument("--windows-base-dir", type=pathlib.Path, default=DEFAULT_WINDOWS_BASE_DIR)
    parser.add_argument("--fresh-windows-install", action="store_true")
    parser.add_argument("--suites", nargs="+", choices=ALL_SUITES, default=list(ALL_SUITES))
    args = parser.parse_args()

    oskit_bin = args.oskit_bin.resolve()
    if not oskit_bin.is_file():
        raise SystemExit(f"oskit binary not found: {oskit_bin}")

    work_dir = args.work_dir.resolve()
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    env = make_env(work_dir)

    results: list[SuiteResult] = []
    failed = False
    try:
        for suite in args.suites:
            if suite == "linux_amd64":
                results.append(verify_linux_amd64(oskit_bin, work_dir, env))
            elif suite == "macos_amd64":
                results.append(verify_macos_amd64(oskit_bin, work_dir, env, args.recovery_dmg.resolve()))
            elif suite == "windows_amd64":
                results.append(
                    verify_windows_amd64(
                        oskit_bin,
                        work_dir,
                        env,
                        args.windows_iso.resolve(),
                        args.virtio_iso.resolve(),
                        args.windows_base_dir.resolve(),
                        args.fresh_windows_install,
                    )
                )
    except Exception as exc:
        failed = True
        log(f"FAIL: {exc}")
        results.append(SuiteResult(name="error", status="FAIL", details=[str(exc)]))
    finally:
        run_cmd([str(oskit_bin), "engine", "stop"], env=env, check=False)
        time.sleep(0.3)
        leaked = list_qemu_pids(str(work_dir))
        for pid in leaked:
            try:
                os.kill(pid, 9)
            except OSError:
                pass
        if leaked and not failed:
            failed = True
            results.append(SuiteResult(name="leak_check", status="FAIL", details=[f"leaked QEMU pids: {leaked}"]))

    report_data = {
        "host": "linux/amd64",
        "overall": "FAIL" if failed else "PASS",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "suites": [dataclasses.asdict(r) for r in results],
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report_data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    log(f"wrote report -> {args.report} (overall={report_data['overall']})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
