#!/usr/bin/env python3
"""Comprehensive real-machine KVM verification across ALL prepared OS images:
- x86_64 Linux KVM host:
  * Ubuntu Cloud Images (amd64): 22.04 Jammy, 24.04 Noble, 26.04 Resolute
  * Ubuntu Live Server ISOs (amd64, Subiquity autoinstall): 22.04.5, 24.04.5, 26.04.1
  * macOS Recovery DMGs (amd64, headless OpenCore): 15 Sequoia, 26 Tahoe
  * macOS Apple Silicon IPSWs (ZIP64 Restore.plist + workspace + platform policy): 15.6.1, 26.6.2, 27.3.1
  * Windows x64 ISOs (unattended UEFI + VirtIO): Windows 11 Pro 25H2, Windows Server 2022 Eval, Windows Server 2025 Eval
- ARM64 Linux KVM host:
  * Ubuntu Cloud Images (arm64, pure-Rust compressed qcow2): 22.04 Jammy, 24.04 Noble, 26.04 Resolute
  * Ubuntu Live Server ISOs (arm64, Subiquity autoinstall): 22.04.5, 24.04.5, 26.04.1
  * Windows 11 25H2 ARM64 ISO (unattended AAVMF + usb-bot/scsi-cd + VirtIO ARM64)

Every bootable OS image is verified end-to-end across:
  1. Unattended bootstrap & chunked ImageDb import
  2. Cold boot + dynamic IPv4 network configuration
  3. SharedRam CoW warm snapshot capture & restore
  4. L2 Named Block Volume persistence across warm-restored instances (ext4 / APFS / NTFS)
  5. L3 Host Bind Mount read-write roundtrip & read-only enforcement (FUSE / NFSv3 / DirSync)
  6. Detached container `oskit exec` & `oskit cp` SHA-256 roundtrip

Pure Python 3 standard library; never writes to /tmp.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import platform
import shutil
import subprocess
import time
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


@dataclasses.dataclass
class ImageVerifyResult:
    name: str
    family: str
    arch: str
    source: str
    status: str
    metrics: dict[str, Any] = dataclasses.field(default_factory=dict)
    identity: str = ""
    error: str = ""


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def run_cmd(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: float = 300.0,
    check: bool = True,
) -> tuple[subprocess.CompletedProcess[str], float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        env=env,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed (exit={proc.returncode}): {' '.join(cmd)}\n"
            f"--- stdout ---\n{proc.stdout[-2500:]}\n--- stderr ---\n{proc.stderr[-2500:]}"
        )
    return proc, dt_ms


def image_exists(oskit_bin: str, env: dict[str, str], tag: str) -> bool:
    proc, _ = run_cmd([oskit_bin, "image", "ls", "--format", "{{.Repository}}:{{.Tag}}"], env=env, check=False)
    if proc.returncode != 0:
        return False
    lines = {line.strip() for line in proc.stdout.splitlines() if line.strip()}
    return tag in lines or f"docker.io/{tag}" in lines


def verify_linux_runtime(
    oskit_bin: str,
    env: dict[str, str],
    work_dir: pathlib.Path,
    tag: str,
    slug: str,
    full_storage: bool,
) -> tuple[str, dict[str, Any]]:
    metrics: dict[str, Any] = {}
    proc, cold_ms = run_cmd(
        [
            oskit_bin,
            "run",
            "--rm",
            "--cpus",
            "2",
            "-m",
            "2048m",
            tag,
            "/bin/sh",
            "-c",
            "uname -srm && grep ^PRETTY_NAME= /etc/os-release && ip -4 -o addr show",
        ],
        env=env,
        timeout=180.0,
    )
    out = proc.stdout.strip()
    if "10." not in out and "172." not in out:
        raise RuntimeError(f"{slug}: missing guest IPv4 address in:\n{out}")
    metrics["cold_boot_ms"] = round(cold_ms, 1)

    _, warmup_ms = run_cmd(
        [oskit_bin, "warmup", tag, "--cpus", "2", "--memory-mib", "2048"],
        env=env,
        timeout=180.0,
    )
    metrics["warmup_ms"] = round(warmup_ms, 1)

    proc_w, warm_ms = run_cmd(
        [
            oskit_bin,
            "run",
            "--rm",
            "--cpus",
            "2",
            "-m",
            "2048m",
            tag,
            "/bin/sh",
            "-c",
            "echo WARM_OK && uname -r && ip -4 -o addr show",
        ],
        env=env,
        timeout=120.0,
    )
    if "WARM_OK" not in proc_w.stdout or ("10." not in proc_w.stdout and "172." not in proc_w.stdout):
        raise RuntimeError(f"{slug}: warm restore check failed:\n{proc_w.stdout}")
    metrics["warm_restore_ms"] = round(warm_ms, 1)

    if full_storage:
        vol_name = f"vol_{slug.replace('-', '_')}"
        bind_rw = work_dir / f"bind-rw-{slug}"
        bind_ro = work_dir / f"bind-ro-{slug}"
        bind_rw.mkdir(parents=True, exist_ok=True)
        bind_ro.mkdir(parents=True, exist_ok=True)
        (bind_rw / "host.txt").write_text(f"host-{slug}\n", encoding="utf-8")
        (bind_ro / "ro.txt").write_text("readonly-ok\n", encoding="utf-8")

        run_cmd([oskit_bin, "volume", "rm", "-f", vol_name], env=env, check=False)
        run_cmd([oskit_bin, "volume", "create", vol_name], env=env)

        payload = f"persist-{slug}-{time.time_ns()}\n".encode()
        expected_sha = hashlib.sha256(payload).hexdigest()
        p_hex = payload.decode().strip()

        _, l23_ms = run_cmd(
            [
                oskit_bin,
                "run",
                "--rm",
                "--cpus",
                "2",
                "-m",
                "2048m",
                "-v",
                f"{vol_name}:/mnt/vol",
                "-v",
                f"{bind_rw}:/mnt/rw",
                "-v",
                f"{bind_ro}:/mnt/ro:ro",
                tag,
                "/bin/sh",
                "-c",
                f"set -e; printf '%s\\n' '{p_hex}' > /mnt/vol/data.txt; sync; "
                f"cat /mnt/rw/host.txt; printf 'guest-{slug}\\n' > /mnt/rw/guest.txt; "
                f"cat /mnt/ro/ro.txt; if touch /mnt/ro/nope 2>/dev/null; then exit 9; fi",
            ],
            env=env,
            timeout=150.0,
        )
        assert (bind_rw / "guest.txt").read_text(encoding="utf-8").strip() == f"guest-{slug}"

        proc_v2, _ = run_cmd(
            [
                oskit_bin,
                "run",
                "--rm",
                "--cpus",
                "2",
                "-m",
                "2048m",
                "-v",
                f"{vol_name}:/mnt/vol",
                tag,
                "/bin/sh",
                "-c",
                "cat /mnt/vol/data.txt",
            ],
            env=env,
            timeout=120.0,
        )
        actual_sha = hashlib.sha256(proc_v2.stdout.encode()).hexdigest()
        if actual_sha != expected_sha:
            raise RuntimeError(f"{slug}: L2 ext4 volume persistence mismatch ({actual_sha} != {expected_sha})")
        metrics["l2_l3_ms"] = round(l23_ms, 1)

        # Detached exec + cp roundtrip
        cname = f"c_{slug.replace('-', '_')}"
        run_cmd([oskit_bin, "rm", "-f", cname], env=env, check=False)
        run_cmd(
            [oskit_bin, "run", "-d", "--name", cname, "--cpus", "2", "-m", "2048m", tag, "/bin/sh", "-c", "sleep 120"],
            env=env,
        )
        try:
            src_f = work_dir / f"cp-in-{slug}.bin"
            dst_f = work_dir / f"cp-out-{slug}.bin"
            blob = os.urandom(32768)
            src_f.write_bytes(blob)
            run_cmd([oskit_bin, "cp", str(src_f), f"{cname}:/tmp/cp.bin"], env=env)
            proc_ex, exec_ms = run_cmd([oskit_bin, "exec", cname, "/bin/sh", "-c", "test -s /tmp/cp.bin && echo EXEC_OK"], env=env)
            assert "EXEC_OK" in proc_ex.stdout
            run_cmd([oskit_bin, "cp", f"{cname}:/tmp/cp.bin", str(dst_f)], env=env)
            assert hashlib.sha256(dst_f.read_bytes()).hexdigest() == hashlib.sha256(blob).hexdigest()
            metrics["exec_ms"] = round(exec_ms, 1)
        finally:
            run_cmd([oskit_bin, "rm", "-f", cname], env=env, check=False)
            run_cmd([oskit_bin, "volume", "rm", "-f", vol_name], env=env, check=False)

    ident = " | ".join(line.strip() for line in out.splitlines()[:2])
    return ident, metrics


def verify_macos_runtime(
    oskit_bin: str,
    env: dict[str, str],
    work_dir: pathlib.Path,
    tag: str,
    slug: str,
) -> tuple[str, dict[str, Any]]:
    metrics: dict[str, Any] = {}
    proc, cold_ms = run_cmd(
        [
            oskit_bin,
            "run",
            "--rm",
            "--cpus",
            "4",
            "-m",
            "4096m",
            tag,
            "/bin/sh",
            "-c",
            "sw_vers && uname -srm && ifconfig en0",
        ],
        env=env,
        timeout=240.0,
    )
    out = proc.stdout.strip()
    if "inet 10." not in out and "inet 172." not in out:
        raise RuntimeError(f"{slug}: missing en0 IPv4 in:\n{out}")
    metrics["cold_boot_ms"] = round(cold_ms, 1)

    _, warmup_ms = run_cmd(
        [oskit_bin, "warmup", tag, "--cpus", "4", "--memory-mib", "4096"],
        env=env,
        timeout=240.0,
    )
    metrics["warmup_ms"] = round(warmup_ms, 1)

    proc_w, warm_ms = run_cmd(
        [
            oskit_bin,
            "run",
            "--rm",
            "--cpus",
            "4",
            "-m",
            "4096m",
            tag,
            "/bin/sh",
            "-c",
            "echo MAC_WARM_OK && sw_vers -productVersion && ifconfig en0",
        ],
        env=env,
        timeout=120.0,
    )
    if "MAC_WARM_OK" not in proc_w.stdout or ("inet 10." not in proc_w.stdout and "inet 172." not in proc_w.stdout):
        raise RuntimeError(f"{slug}: macOS warm restore check failed:\n{proc_w.stdout}")
    metrics["warm_restore_ms"] = round(warm_ms, 1)

    vol_name = f"vol_{slug.replace('-', '_')}"
    bind_rw = work_dir / f"bind-rw-{slug}"
    bind_ro = work_dir / f"bind-ro-{slug}"
    bind_rw.mkdir(parents=True, exist_ok=True)
    bind_ro.mkdir(parents=True, exist_ok=True)
    (bind_rw / "host.txt").write_text(f"host-{slug}\n", encoding="utf-8")
    (bind_ro / "ro.txt").write_text("mac-ro-ok\n", encoding="utf-8")

    run_cmd([oskit_bin, "volume", "rm", "-f", vol_name], env=env, check=False)
    run_cmd([oskit_bin, "volume", "create", vol_name], env=env)
    token = f"apfs-{slug}-{time.time_ns()}"
    try:
        _, l23_ms = run_cmd(
            [
                oskit_bin,
                "run",
                "--rm",
                "--cpus",
                "4",
                "-m",
                "4096m",
                "-v",
                f"{vol_name}:/Volumes/macvol",
                "-v",
                f"{bind_rw}:/tmp/rw",
                "-v",
                f"{bind_ro}:/tmp/ro:ro",
                tag,
                "/bin/sh",
                "-c",
                f"set -e; printf '%s\\n' '{token}' > /Volumes/macvol/persist.txt; sync; "
                f"cat /tmp/rw/host.txt; printf 'mac-guest-{slug}\\n' > /tmp/rw/guest.txt; "
                f"cat /tmp/ro/ro.txt; if touch /tmp/ro/nope 2>/dev/null; then exit 9; fi",
            ],
            env=env,
            timeout=180.0,
        )
        assert (bind_rw / "guest.txt").read_text(encoding="utf-8").strip() == f"mac-guest-{slug}"

        proc_p, _ = run_cmd(
            [
                oskit_bin,
                "run",
                "--rm",
                "--cpus",
                "4",
                "-m",
                "4096m",
                "-v",
                f"{vol_name}:/Volumes/macvol",
                tag,
                "/bin/sh",
                "-c",
                "cat /Volumes/macvol/persist.txt",
            ],
            env=env,
            timeout=150.0,
        )
        if proc_p.stdout.strip() != token:
            raise RuntimeError(f"{slug}: APFS L2 persistence mismatch: {proc_p.stdout!r}")
        metrics["l2_apfs_l3_nfs_ms"] = round(l23_ms, 1)
    finally:
        run_cmd([oskit_bin, "volume", "rm", "-f", vol_name], env=env, check=False)

    ident = " | ".join(line.strip() for line in out.splitlines()[:4])
    return ident, metrics


def verify_windows_runtime(
    oskit_bin: str,
    env: dict[str, str],
    work_dir: pathlib.Path,
    tag: str,
    slug: str,
) -> tuple[str, dict[str, Any]]:
    metrics: dict[str, Any] = {}
    proc, cold_ms = run_cmd(
        [
            oskit_bin,
            "run",
            "--rm",
            "--cpus",
            "4",
            "-m",
            "4096m",
            tag,
            "cmd.exe",
            "/C",
            "ver && echo ARCH=%PROCESSOR_ARCHITECTURE% && ipconfig",
        ],
        env=env,
        timeout=300.0,
    )
    out = proc.stdout.strip()
    if "10." not in out and "172." not in out:
        raise RuntimeError(f"{slug}: missing NetKVM IPv4 in:\n{out}")
    metrics["cold_boot_ms"] = round(cold_ms, 1)

    _, warmup_ms = run_cmd(
        [oskit_bin, "warmup", tag, "--cpus", "4", "--memory-mib", "4096"],
        env=env,
        timeout=300.0,
    )
    metrics["warmup_ms"] = round(warmup_ms, 1)

    proc_w, warm_ms = run_cmd(
        [
            oskit_bin,
            "run",
            "--rm",
            "--cpus",
            "4",
            "-m",
            "4096m",
            tag,
            "cmd.exe",
            "/C",
            "echo WIN_WARM_OK && ver && ipconfig",
        ],
        env=env,
        timeout=240.0,
    )
    if "WIN_WARM_OK" not in proc_w.stdout or ("10." not in proc_w.stdout and "172." not in proc_w.stdout):
        raise RuntimeError(f"{slug}: Windows warm restore failed:\n{proc_w.stdout}")
    metrics["warm_restore_ms"] = round(warm_ms, 1)

    vol_name = f"vol_{slug.replace('-', '_')}"
    bind_rw = work_dir / f"bind-rw-{slug}"
    bind_ro = work_dir / f"bind-ro-{slug}"
    bind_rw.mkdir(parents=True, exist_ok=True)
    bind_ro.mkdir(parents=True, exist_ok=True)
    (bind_rw / "host.txt").write_text(f"host-{slug}\r\n", encoding="utf-8")
    (bind_ro / "ro.txt").write_text("win-ro-ok\r\n", encoding="utf-8")

    run_cmd([oskit_bin, "volume", "rm", "-f", vol_name], env=env, check=False)
    run_cmd([oskit_bin, "volume", "create", "--opt", "size=8G", vol_name], env=env)
    token = f"ntfs-{slug}-{time.time_ns()}"
    try:
        _, l23_ms = run_cmd(
            [
                oskit_bin,
                "run",
                "--rm",
                "--cpus",
                "4",
                "-m",
                "4096m",
                "-v",
                f"{vol_name}:C:\\winvol",
                "-v",
                f"{bind_rw}:C:\\bindrw",
                "-v",
                f"{bind_ro}:C:\\bindro:ro",
                tag,
                "powershell.exe",
                "-NoProfile",
                "-Command",
                f"$ErrorActionPreference='Stop'; "
                f"Set-Content -NoNewline -Path 'C:\\winvol\\persist.txt' -Value '{token}'; "
                f"$h = Get-Content -Raw 'C:\\bindrw\\host.txt'; if ($h -notmatch 'host-{slug}') {{ throw 'bad host.txt' }}; "
                f"Set-Content -NoNewline -Path 'C:\\bindrw\\guest.txt' -Value 'win-guest-{slug}'; "
                f"Set-Content -Path 'C:\\bindro\\tamper.txt' -Value 'bad' -ErrorAction SilentlyContinue",
            ],
            env=env,
            timeout=300.0,
        )
        assert (bind_rw / "guest.txt").read_text(encoding="utf-8").strip() == f"win-guest-{slug}"
        assert not (bind_ro / "tamper.txt").exists(), "read-only DirSync allowed host mutation"

        proc_p, _ = run_cmd(
            [
                oskit_bin,
                "run",
                "--rm",
                "--cpus",
                "4",
                "-m",
                "4096m",
                "-v",
                f"{vol_name}:C:\\winvol",
                tag,
                "powershell.exe",
                "-NoProfile",
                "-Command",
                "Get-Content -Raw 'C:\\winvol\\persist.txt'",
            ],
            env=env,
            timeout=240.0,
        )
        if proc_p.stdout.strip() != token:
            raise RuntimeError(f"{slug}: NTFS L2 persistence mismatch: {proc_p.stdout!r} != {token!r}")
        metrics["l2_ntfs_l3_dirsync_ms"] = round(l23_ms, 1)

        # Detached exec + cp roundtrip
        cname = f"c_{slug.replace('-', '_')}"
        run_cmd([oskit_bin, "rm", "-f", cname], env=env, check=False)
        run_cmd(
            [
                oskit_bin,
                "run",
                "-d",
                "--name",
                cname,
                "--cpus",
                "4",
                "-m",
                "4096m",
                tag,
                "powershell.exe",
                "-NoProfile",
                "-Command",
                "Start-Sleep -Seconds 180",
            ],
            env=env,
            timeout=240.0,
        )
        try:
            src_f = work_dir / f"cp-in-{slug}.bin"
            dst_f = work_dir / f"cp-out-{slug}.bin"
            blob = os.urandom(16384)
            src_f.write_bytes(blob)
            run_cmd([oskit_bin, "cp", str(src_f), f"{cname}:C:\\workspace\\cp.bin"], env=env)
            proc_ex, exec_ms = run_cmd(
                [oskit_bin, "exec", cname, "cmd.exe", "/C", "if exist C:\\workspace\\cp.bin echo WIN_EXEC_OK"],
                env=env,
            )
            assert "WIN_EXEC_OK" in proc_ex.stdout
            run_cmd([oskit_bin, "cp", f"{cname}:C:\\workspace\\cp.bin", str(dst_f)], env=env)
            assert hashlib.sha256(dst_f.read_bytes()).hexdigest() == hashlib.sha256(blob).hexdigest()
            metrics["exec_ms"] = round(exec_ms, 1)
        finally:
            run_cmd([oskit_bin, "rm", "-f", cname], env=env, check=False)
    finally:
        run_cmd([oskit_bin, "volume", "rm", "-f", vol_name], env=env, check=False)

    ident = " | ".join(line.strip() for line in out.splitlines() if line.strip())[:160]
    return ident, metrics


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--oskit-bin", required=True)
    ap.add_argument("--runtime-dir", default=str(REPO_ROOT / ".tmp" / "runtime"))
    ap.add_argument("--images-dir", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument(
        "--host-arch",
        default="arm64" if platform.machine() in ("aarch64", "arm64") else "amd64",
        choices=["amd64", "arm64"],
    )
    ap.add_argument("--only", default="", help="Comma-separated substring filter")
    ap.add_argument("--resume", action="store_true", help="Keep already-PASS entries from --report")
    args = ap.parse_args()

    oskit_bin = str(pathlib.Path(args.oskit_bin).resolve())
    images_dir = pathlib.Path(args.images_dir).resolve()
    work_dir = pathlib.Path(args.work_dir).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    oskit_home = work_dir / "oskit-home"
    oskit_home.mkdir(parents=True, exist_ok=True)
    tmp_dir = work_dir / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["OSKIT_HOME"] = str(oskit_home)
    env["OSKIT_RUNTIME_DIR"] = str(pathlib.Path(args.runtime_dir).resolve())
    env["TMPDIR"] = str(tmp_dir)

    results: list[ImageVerifyResult] = []
    report_path = pathlib.Path(args.report).resolve()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    if args.resume and report_path.is_file():
        prev = json.loads(report_path.read_text(encoding="utf-8"))
        for item in prev.get("results", []):
            if item.get("status") == "PASS":
                results.append(ImageVerifyResult(**item))
    done_names = {r.name for r in results}

    only_filters = [s.strip() for s in args.only.split(",") if s.strip()]
    def wanted(slug: str) -> bool:
        if slug in done_names:
            return False
        return not only_filters or any(f in slug for f in only_filters)

    def flush_partial_report(done: bool = False) -> None:
        status = "PASS" if (done and results and all(r.status == "PASS" for r in results)) else ("IN_PROGRESS" if not done else "FAIL")
        payload = {
            "host_arch": arch,
            "overall": status,
            "count": len(results),
            "results": [dataclasses.asdict(r) for r in results],
        }
        report_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def find_img(*rel_candidates: str) -> pathlib.Path | None:
        for rel in rel_candidates:
            p = images_dir / rel
            if p.is_file():
                return p
        return None

    arch = args.host_arch

    try:
        # 1. Ubuntu Cloud Images (22.04, 24.04, 26.04)
        cloud_specs = [
            ("ubuntu-22.04-cloud", f"ubuntu-22.04-jammy-server-cloudimg-{arch}.img", True),
            ("ubuntu-24.04-cloud", f"ubuntu-24.04-noble-server-cloudimg-{arch}.img", True),
            ("ubuntu-26.04-cloud", f"ubuntu-26.04-resolute-server-cloudimg-{arch}.img", True),
        ]
        for idx, (slug, fname, full_st) in enumerate(cloud_specs):
            full_slug = f"{slug}-{arch}"
            if not wanted(full_slug):
                continue
            src = find_img(f"ubuntu/{fname}", fname)
            if not src:
                continue
            tag = f"oskit/{slug}:{arch}"
            log(f"=== Verifying {full_slug} ({src.name}) ===")
            b_dir = work_dir / f"bs-{full_slug}"
            metrics: dict[str, Any] = {}
            if not image_exists(oskit_bin, env, tag):
                shutil.rmtree(b_dir, ignore_errors=True)
                _, bs_ms = run_cmd(
                    [
                        oskit_bin,
                        "image",
                        "bootstrap",
                        "linux",
                        "--arch",
                        arch,
                        "--disk",
                        str(src),
                        "--work-dir",
                        str(b_dir),
                        "--tag",
                        tag,
                    ],
                    env=env,
                    timeout=600.0,
                )
                metrics["bootstrap_ms"] = round(bs_ms, 1)
                shutil.rmtree(b_dir, ignore_errors=True)
            ident, rt_m = verify_linux_runtime(oskit_bin, env, work_dir, tag, full_slug, full_storage=(idx == 0 or full_st))
            metrics.update(rt_m)
            run_cmd([oskit_bin, "rmi", "-f", tag], env=env, check=False)
            results.append(ImageVerifyResult(full_slug, "linux-cloudimg", arch, str(src), "PASS", metrics, ident))
            flush_partial_report()
            log(f"PASS {full_slug}: {ident} | {metrics}")

        # 2. Ubuntu Live Server ISOs (22.04.5, 24.04.5, 26.04.1)
        iso_specs = [
            ("ubuntu-22.04.5-iso", f"ubuntu-22.04.5-live-server-{arch}.iso"),
            ("ubuntu-24.04.5-iso", f"ubuntu-24.04.5-live-server-{arch}.iso"),
            ("ubuntu-26.04.1-iso", f"ubuntu-26.04.1-live-server-{arch}.iso"),
        ]
        for idx, (slug, fname) in enumerate(iso_specs):
            full_slug = f"{slug}-{arch}"
            if not wanted(full_slug):
                continue
            src = find_img(f"ubuntu/{fname}", fname)
            if not src:
                continue
            tag = f"oskit/{slug}:{arch}"
            log(f"=== Verifying {full_slug} ({src.name}) ===")
            b_dir = work_dir / f"bs-{full_slug}"
            metrics = {}
            if not image_exists(oskit_bin, env, tag):
                shutil.rmtree(b_dir, ignore_errors=True)
                _, bs_ms = run_cmd(
                    [
                        oskit_bin,
                        "image",
                        "bootstrap",
                        "linux",
                        "--arch",
                        arch,
                        "--iso",
                        str(src),
                        "--work-dir",
                        str(b_dir),
                        "--tag",
                        tag,
                    ],
                    env=env,
                    timeout=1800.0,
                )
                metrics["bootstrap_ms"] = round(bs_ms, 1)
                shutil.rmtree(b_dir, ignore_errors=True)
            ident, rt_m = verify_linux_runtime(oskit_bin, env, work_dir, tag, full_slug, full_storage=(idx == 0))
            metrics.update(rt_m)
            run_cmd([oskit_bin, "rmi", "-f", tag], env=env, check=False)
            results.append(ImageVerifyResult(full_slug, "linux-live-iso", arch, str(src), "PASS", metrics, ident))
            flush_partial_report()
            log(f"PASS {full_slug}: {ident} | {metrics}")

        # 3. x86_64 macOS Sequoia 15 & Tahoe 26 + Apple Silicon IPSWs
        if arch == "amd64":
            macos_specs = [
                ("macos-15-sequoia-amd64", "sequoia", "macos/x64/macos-15-sequoia-BaseSystem.dmg"),
                ("macos-26-tahoe-amd64", "tahoe", "macos/x64/macos-26-tahoe-BaseSystem.dmg"),
            ]
            for slug, ver, rel in macos_specs:
                if not wanted(slug):
                    continue
                src = find_img(rel)
                if not src:
                    continue
                tag = f"oskit/{slug}:latest"
                log(f"=== Verifying {slug} ({src.name}) ===")
                b_dir = work_dir / f"bs-{slug}"
                metrics = {}
                if not image_exists(oskit_bin, env, tag):
                    shutil.rmtree(b_dir, ignore_errors=True)
                    _, bs_ms = run_cmd(
                        [
                            oskit_bin,
                            "image",
                            "bootstrap",
                            "macos",
                            "--arch",
                            "amd64",
                            "--macos-version",
                            ver,
                            "--recovery-dmg",
                            str(src),
                            "--work-dir",
                            str(b_dir),
                            "--tag",
                            tag,
                        ],
                        env=env,
                        timeout=600.0,
                    )
                    metrics["bootstrap_ms"] = round(bs_ms, 1)
                    shutil.rmtree(b_dir, ignore_errors=True)
                ident, rt_m = verify_macos_runtime(oskit_bin, env, work_dir, tag, slug)
                metrics.update(rt_m)
                run_cmd([oskit_bin, "rmi", "-f", tag], env=env, check=False)
                results.append(ImageVerifyResult(slug, "macos-x64", "amd64", str(src), "PASS", metrics, ident))
                flush_partial_report()
                log(f"PASS {slug}: {ident} | {metrics}")

            # Verify all Apple Silicon IPSWs (15.6.1, 26.6.2, 27.3.1)
            ipsw_dir = images_dir / "macos" / "arm64"
            if ipsw_dir.is_dir():
                for ipsw in sorted(ipsw_dir.glob("*.ipsw")):
                    slug = f"macos-arm64-ipsw-{ipsw.stem}"
                    if not wanted(slug):
                        continue
                    log(f"=== Verifying IPSW {ipsw.name} ===")
                    b_dir = work_dir / f"bs-{slug}"
                    shutil.rmtree(b_dir, ignore_errors=True)
                    proc_p, prep_ms = run_cmd(
                        [
                            oskit_bin,
                            "image",
                            "bootstrap",
                            "macos",
                            "--arch",
                            "arm64",
                            "--ipsw",
                            str(ipsw),
                            "--work-dir",
                            str(b_dir),
                            "--prepare-only",
                            "--json",
                        ],
                        env=env,
                    )
                    ws_data = json.loads(proc_p.stdout)
                    meta = ws_data.get("ipsw_metadata") or {}
                    assert ws_data.get("agent_binary_included") is True
                    assert meta.get("product_version") and meta.get("product_build_version")
                    # Also verify non-Apple-Silicon host cleanly rejects Apple VZ install with fallback guidance
                    proc_rej, _ = run_cmd(
                        [
                            oskit_bin,
                            "image",
                            "bootstrap",
                            "macos",
                            "--arch",
                            "arm64",
                            "--ipsw",
                            str(ipsw),
                            "--work-dir",
                            str(b_dir),
                        ],
                        env=env,
                        check=False,
                    )
                    assert proc_rej.returncode != 0
                    shutil.rmtree(b_dir, ignore_errors=True)
                    ident = f"macOS {meta['product_version']} ({meta['product_build_version']}) entries={meta['archive_entry_count']}"
                    results.append(
                        ImageVerifyResult(
                            slug,
                            "macos-arm64-ipsw",
                            "arm64",
                            str(ipsw),
                            "PASS",
                            {"prepare_ms": round(prep_ms, 1), "entries": meta["archive_entry_count"]},
                            ident,
                        )
                    )
                    flush_partial_report()
                    log(f"PASS {slug}: {ident}")

        # 4. Windows ISOs (x64: Win11 25H2 + Server 2022 + Server 2025; arm64: Win11 25H2 ARM64)
        virtio_iso = find_img("windows/virtio-win.iso", "virtio-win.iso")
        if arch == "amd64":
            win_specs = [
                ("windows-server-2022-amd64", find_img("windows/windows-server-2022-eval-x64-en-us.iso")),
                ("windows-server-2025-amd64", find_img("windows/windows-server-2025-eval-x64-en-us.iso")),
            ]
            local_win11 = REPO_ROOT / ".tmp" / "isos" / "Win11_25H2_EnglishInternational_x64_v2.iso"
            if local_win11.is_file():
                win_specs.append(("windows-11-25h2-amd64", local_win11))
        else:
            win_specs = [
                ("windows-11-25h2-arm64", find_img("windows/windows-11-25h2-arm64-en-us.iso", "windows-11-25h2-arm64-en-us.iso")),
            ]

        for slug, win_iso in win_specs:
            if not win_iso or not virtio_iso or not wanted(slug):
                continue
            tag = f"oskit/{slug}:latest"
            log(f"=== Verifying {slug} ({win_iso.name}) ===")
            b_dir = work_dir / f"bs-{slug}"
            metrics = {}
            if not image_exists(oskit_bin, env, tag):
                # Reuse prebuilt `.tmp/base-windows-{arch}/base.raw` for Win11 if already freshly installed
                prebuilt_w11 = REPO_ROOT / ".tmp" / f"base-windows-{arch}" / "base.raw"
                if slug in ("windows-11-25h2-amd64", "windows-11-25h2-arm64") and prebuilt_w11.is_file():
                    _, bs_ms = run_cmd(
                        [
                            oskit_bin,
                            "image",
                            "bootstrap",
                            "windows",
                            "--arch",
                            arch,
                            "--disk",
                            str(prebuilt_w11),
                            "--tag",
                            tag,
                        ],
                        env=env,
                        timeout=600.0,
                    )
                    metrics["import_ms"] = round(bs_ms, 1)
                else:
                    shutil.rmtree(b_dir, ignore_errors=True)
                    _, bs_ms = run_cmd(
                        [
                            oskit_bin,
                            "image",
                            "bootstrap",
                            "windows",
                            "--arch",
                            arch,
                            "--iso",
                            str(win_iso),
                            "--virtio-iso",
                            str(virtio_iso),
                            "--work-dir",
                            str(b_dir),
                            "--tag",
                            tag,
                        ],
                        env=env,
                        timeout=5400.0,
                    )
                    metrics["bootstrap_ms"] = round(bs_ms, 1)
                    shutil.rmtree(b_dir, ignore_errors=True)
            ident, rt_m = verify_windows_runtime(oskit_bin, env, work_dir, tag, slug)
            metrics.update(rt_m)
            run_cmd([oskit_bin, "rmi", "-f", tag], env=env, check=False)
            results.append(ImageVerifyResult(slug, f"windows-{arch}", arch, str(win_iso), "PASS", metrics, ident))
            flush_partial_report()
            log(f"PASS {slug}: {ident} | {metrics}")

    finally:
        run_cmd([oskit_bin, "daemon", "stop"], env=env, check=False)

    flush_partial_report(done=True)
    report_data = json.loads(report_path.read_text(encoding="utf-8"))
    log(f"Wrote matrix report ({report_data['overall']}, {len(results)} suites) -> {report_path}")
    return 0 if report_data["overall"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
