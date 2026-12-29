#!/usr/bin/env python3
"""Phase 2 end-to-end gate verification driver for OSKit and RunnerKit v2.

Pure Python 3 standard library implementation (run via `uv run python`).
Never writes to /tmp; all ephemeral state lives under --work-dir
(default: /home/xxnuo/projects/OSKit/.tmp/p2-bench).

Suites:
  kernel          - Custom 6.18 kernel direct boot (< 650 ms), SharedRam CoW warm boot
                    (P50 < 280 ms over 5 runs), uname -r and /dev/fuse checks.
  fuse            - L3 host bind mounts (-v <host>:/mnt/share and :ro) across cold boot,
                    warm snapshot restore, and native docker --context oskit CLI.
  multiarch       - Local OCI Registry + amd64/arm64 base import/push + manifest push
                    (with image push-multiarch fallback) + rmi + default/arm64 pull & run.
  fleet_dashboard - Hub + Worker RunnerKit v2 cluster with Web Dashboard HTML/SSE/overview,
                    mock GitHub API job dispatch, log verification, and 0 residual QEMU check.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import http.client
import json
import os
import pathlib
import platform
import re
import secrets
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import threading
import time
import tomllib
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = REPO_ROOT.parent
DEFAULT_WORK_DIR = REPO_ROOT / ".tmp" / "p2-bench"
DEFAULT_AMD64_DIR = REPO_ROOT / ".tmp" / "base-linux-amd64"
DEFAULT_ARM64_DIR = REPO_ROOT / ".tmp" / "base-linux-arm64"
REGISTRY_SCRIPT = pathlib.Path(__file__).resolve().parent / "local_oci_registry.py"
HOST_IS_ARM64 = platform.machine().lower() in ("aarch64", "arm64")
HOST_OCI_ARCH = "arm64" if HOST_IS_ARM64 else "amd64"
HOST_RK_ARCH_LABEL = "arm64" if HOST_IS_ARM64 else "x64"


def native_base_spec(args: argparse.Namespace) -> tuple[str, pathlib.Path, str]:
    if HOST_IS_ARM64:
        tag = (
            "oskit/p2-linux-base:arm64"
            if args.amd64_image == "oskit/p2-linux-base:amd64"
            else args.amd64_image
        )
        return "arm64", args.arm64_dir, tag
    return "amd64", args.amd64_dir, args.amd64_image

ALL_SUITES = ("kernel", "fuse", "multiarch", "fleet_dashboard")

# Detect common Emoji Unicode blocks without embedding Emoji literals.
EMOJI_RE = re.compile(
    "["
    "\U0001f1e6-\U0001f1ff"
    "\U0001f300-\U0001f5ff"
    "\U0001f600-\U0001f64f"
    "\U0001f680-\U0001f6ff"
    "\U0001f700-\U0001f77f"
    "\U0001f780-\U0001f7ff"
    "\U0001f800-\U0001f8ff"
    "\U0001f900-\U0001f9ff"
    "\U0001fa00-\U0001fa6f"
    "\U0001fa70-\U0001faff"
    "\u2600-\u26ff"
    "\u2700-\u27bf"
    "\ufe0f"
    "]"
)


@dataclasses.dataclass
class SuiteResult:
    name: str
    status: str  # PASS | FAIL | SKIP
    metrics: dict[str, Any] = dataclasses.field(default_factory=dict)
    details: list[str] = dataclasses.field(default_factory=list)


class VerifyError(RuntimeError):
    pass


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def detect_binary(explicit: pathlib.Path | None, candidates: list[pathlib.Path]) -> pathlib.Path | None:
    if explicit is not None:
        return explicit.resolve()
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c.resolve()
    return None


def pick_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, 0))
        return int(s.getsockname()[1])


def make_isolated_env(work_dir: pathlib.Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    tmp_dir = work_dir / "tmp"
    docker_cfg = work_dir / "docker-config"
    oskit_home = work_dir / "oskit-home"
    for d in (tmp_dir, docker_cfg, oskit_home):
        d.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["TMPDIR"] = str(tmp_dir)
    env["DOCKER_CONFIG"] = str(docker_cfg)
    env["OSKIT_HOME"] = str(oskit_home)
    runtime_dir = REPO_ROOT / ".tmp" / "runtime"
    if runtime_dir.is_dir():
        env.setdefault("OSKIT_RUNTIME_DIR", str(runtime_dir))
    if extra:
        env.update(extra)
    return env


def run_cmd(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: pathlib.Path | None = None,
    timeout: float = 120.0,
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
            f"stdout: {proc.stdout[-800:]}\nstderr: {proc.stderr[-800:]}"
        )
    return proc, elapsed_ms


def list_qemu_pids(filter_substr: str | None = None) -> dict[int, str]:
    found: dict[int, str] = {}
    proc_root = pathlib.Path("/proc")
    if not proc_root.is_dir():
        return found
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            raw = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if not raw:
            continue
        cmdline = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        argv0 = cmdline.split(" ", 1)[0]
        base = os.path.basename(argv0)
        if "qemu" not in base:
            continue
        if filter_substr and filter_substr not in cmdline:
            continue
        found[pid] = cmdline
    return found


def terminate_proc(proc: subprocess.Popen[Any] | None, name: str, timeout_s: float = 8.0) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        log(f"force killing {name} (pid={proc.pid})")
        proc.kill()
        proc.wait(timeout=3)
    except OSError:
        pass


def wait_for_port_file(port_file: pathlib.Path, proc: subprocess.Popen[str], timeout_s: float = 10.0) -> int:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise VerifyError(f"process exited early ({proc.returncode}): stdout={out} stderr={err}")
        if port_file.is_file():
            raw = port_file.read_text("utf-8").strip()
            if raw.isdigit():
                return int(raw)
        time.sleep(0.05)
    raise VerifyError(f"timed out waiting for port file {port_file}")


def http_get_raw(
    port: int,
    path: str,
    *,
    host: str = "127.0.0.1",
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


def wait_for_http_ok(port: int, path: str, timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        try:
            st, _, _ = http_get_raw(port, path, timeout=2.0)
            if 200 <= st < 300:
                return
            last_err = f"HTTP {st}"
        except OSError as exc:
            last_err = str(exc)
        time.sleep(0.15)
    raise VerifyError(f"timed out waiting for http://127.0.0.1:{port}{path} ({last_err})")


def extract_restore_ms(stdout: str, stderr: str) -> float | None:
    combined = f"{stdout}\n{stderr}"
    for line in combined.splitlines():
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
                for key in ("restore_ms", "vm_restore_ms", "vm_boot_ms", "boot_ms"):
                    if isinstance(obj.get(key), (int, float)):
                        return float(obj[key])
            except json.JSONDecodeError:
                continue
    return None


def import_base_image(
    oskit_bin: pathlib.Path,
    env: dict[str, str],
    tag: str,
    base_dir: pathlib.Path,
    arch: str,
) -> None:
    disk = base_dir / "base.raw"
    kernel = base_dir / "vmlinuz"
    if not disk.is_file():
        raise VerifyError(f"missing base disk: {disk}")
    if not kernel.is_file():
        raise VerifyError(f"missing kernel image: {kernel}")
    cmd = [
        str(oskit_bin),
        "image",
        "import-base",
        "--tag",
        tag,
        "--disk",
        str(disk.resolve()),
        "--kernel",
        str(kernel.resolve()),
        "--os",
        "linux",
        "--arch",
        arch,
    ]
    log(f"[init] importing {tag} ({arch}) from {base_dir}")
    run_cmd(cmd, env=env, timeout=180)


def ensure_docker_context(
    oskit_bin: pathlib.Path,
    docker_bin: pathlib.Path,
    env: dict[str, str],
    oskit_endpoint: str,
) -> list[str]:
    setup_proc, _ = run_cmd([str(oskit_bin), "setup"], env=env, timeout=60, check=False)
    ctx_check, _ = run_cmd([str(docker_bin), "context", "inspect", "oskit"], env=env, timeout=15, check=False)
    if ctx_check.returncode != 0:
        if oskit_endpoint:
            run_cmd(
                [str(docker_bin), "context", "create", "oskit", "--docker", f"host={oskit_endpoint}"],
                env=env,
                timeout=15,
            )
        else:
            raise VerifyError(
                f"docker context `oskit` missing after `oskit setup` (rc={setup_proc.returncode}): {setup_proc.stderr}"
            )
    return [str(docker_bin), "--context", "oskit"]


def ensure_oskitd_ready(oskit_bin: pathlib.Path, env: dict[str, str], oskit_endpoint: str) -> None:
    if oskit_endpoint.startswith("unix://"):
        sock_path = pathlib.Path(oskit_endpoint[len("unix://") :])
        if sock_path.exists():
            return
    proc, _ = run_cmd([str(oskit_bin), "images"], env=env, timeout=30, check=False)
    if proc.returncode != 0:
        run_cmd([str(oskit_bin), "engine", "start"], env=env, timeout=30, check=False)


# ---------------------------------------------------------------------------
# Suite 1: kernel
# ---------------------------------------------------------------------------

def suite_kernel(
    args: argparse.Namespace,
    env: dict[str, str],
    oskit_bin: pathlib.Path,
) -> tuple[SuiteResult, str]:
    native_arch, native_dir, tag = native_base_spec(args)
    import_base_image(oskit_bin, env, tag, native_dir, native_arch)

    log(f"[kernel] cold boot probe on {tag}")
    cold_cmd = [
        str(oskit_bin),
        "run",
        "--rm",
        tag,
        "/bin/sh",
        "-c",
        "echo COLD_OK; echo KERNEL=$(uname -r); if [ -c /dev/fuse ]; then echo FUSE_DEV=OK; else echo FUSE_DEV=MISSING; fi",
    ]
    cold_proc, cold_ms = run_cmd(cold_cmd, env=env, timeout=120)
    if "COLD_OK" not in cold_proc.stdout:
        raise VerifyError(f"cold boot missing COLD_OK marker: {cold_proc.stdout!r}")

    kernel_release = ""
    fuse_present = False
    for line in cold_proc.stdout.splitlines():
        if line.startswith("KERNEL="):
            kernel_release = line.split("=", 1)[1].strip()
        elif line.strip() == "FUSE_DEV=OK":
            fuse_present = True

    if not kernel_release:
        raise VerifyError(f"could not parse uname -r from guest output: {cold_proc.stdout!r}")
    if "6.18" not in kernel_release:
        raise VerifyError(f"expected custom Linux 6.18 kernel, got uname -r={kernel_release!r}")
    if not fuse_present:
        raise VerifyError("guest /dev/fuse character device missing")

    log(f"[kernel] cold boot={cold_ms:.1f}ms kernel={kernel_release} /dev/fuse=OK")

    log(f"[kernel] warming snapshot for {tag}")
    _, warmup_ms = run_cmd([str(oskit_bin), "warmup", tag], env=env, timeout=180)
    log(f"[kernel] warmup done in {warmup_ms:.1f}ms")

    warm_times: list[float] = []
    restore_times: list[float] = []
    for i in range(args.warm_runs):
        proc, ms = run_cmd(
            [str(oskit_bin), "run", "--rm", tag, "/bin/sh", "-c", "echo WARM_OK"],
            env=env,
            timeout=60,
        )
        if "WARM_OK" not in proc.stdout:
            raise VerifyError(f"warm run #{i + 1} missing WARM_OK: {proc.stdout!r}")
        warm_times.append(ms)
        rm = extract_restore_ms(proc.stdout, proc.stderr)
        if rm is not None:
            restore_times.append(rm)
        log(f"[kernel] warm run #{i + 1}: {ms:.1f}ms" + (f" (restore={rm:.1f}ms)" if rm is not None else ""))

    warm_min = min(warm_times)
    warm_p50 = statistics.median(warm_times)
    warm_max = max(warm_times)
    warm_avg = statistics.mean(warm_times)

    cold_ok = cold_ms < args.cold_threshold_ms
    warm_ok = warm_p50 < args.warm_threshold_ms
    status = "PASS" if (cold_ok and warm_ok) else "FAIL"

    metrics: dict[str, Any] = {
        "image": tag,
        "kernel_release": kernel_release,
        "dev_fuse_present": fuse_present,
        "cold_ms": round(cold_ms, 2),
        "cold_threshold_ms": args.cold_threshold_ms,
        "warmup_ms": round(warmup_ms, 2),
        "warm_runs_ms": [round(x, 2) for x in warm_times],
        "warm_min_ms": round(warm_min, 2),
        "warm_p50_ms": round(warm_p50, 2),
        "warm_max_ms": round(warm_max, 2),
        "warm_avg_ms": round(warm_avg, 2),
        "warm_threshold_ms": args.warm_threshold_ms,
        "daemon_restore_ms": [round(x, 2) for x in restore_times],
    }
    details = [
        f"uname -r={kernel_release} /dev/fuse=OK",
        f"cold={cold_ms:.1f}ms (gate < {args.cold_threshold_ms:.0f}ms)",
        f"warm min/p50/max={warm_min:.1f}/{warm_p50:.1f}/{warm_max:.1f}ms (gate P50 < {args.warm_threshold_ms:.0f}ms)",
    ]
    return SuiteResult("kernel", status, metrics=metrics, details=details), tag


# ---------------------------------------------------------------------------
# Suite 2: fuse
# ---------------------------------------------------------------------------

def build_fuse_guest_script(seed_sha: str, nonce: str, file_count: int = 32) -> str:
    return (
        "set -e\n"
        f'EXPECTED_SHA="{seed_sha}"\n'
        'if command -v sha256sum >/dev/null 2>&1; then\n'
        '  ACTUAL_SHA=$(sha256sum /mnt/share/seed.bin | awk \'{print $1}\')\n'
        'elif command -v openssl >/dev/null 2>&1; then\n'
        '  ACTUAL_SHA=$(openssl dgst -sha256 /mnt/share/seed.bin | awk \'{print $NF}\')\n'
        "else\n"
        '  echo "SHA_TOOL_MISSING"; exit 41\n'
        "fi\n"
        'if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then\n'
        '  echo "SEED_SHA_MISMATCH expected=$EXPECTED_SHA actual=$ACTUAL_SHA"; exit 42\n'
        "fi\n"
        f"printf '\\nOSKIT_FUSE_APPEND_%s\\n' '{nonce}' >> /mnt/share/seed.bin\n"
        "mkdir -p /mnt/share/nested/a/b/c\n"
        "i=0\n"
        f'while [ "$i" -lt {file_count} ]; do\n'
        '  F=$(printf "%02d.dat" "$i")\n'
        f'  printf "item-%02d-{nonce}\\n" "$i" > "/mnt/share/nested/a/b/c/$F"\n'
        "  i=$((i + 1))\n"
        "done\n"
        "mv /mnt/share/old_rename.txt /mnt/share/nested/renamed.txt\n"
        f'printf "renamed-{nonce}\\n" >> /mnt/share/nested/renamed.txt\n'
        "rm -f /mnt/share/old_remove.txt\n"
        "RO_CONTENT=$(cat /mnt/ro/readonly.txt)\n"
        f'if [ "$RO_CONTENT" != "RO_OK:{nonce}" ]; then\n'
        '  echo "RO_READ_MISMATCH:$RO_CONTENT"; exit 43\n'
        "fi\n"
        "if command -v python3 >/dev/null 2>&1; then\n"
        "  python3 - << 'PYEOF'\n"
        "import errno, sys\n"
        "try:\n"
        "    open('/mnt/ro/should_fail.txt', 'wb').write(b'bad')\n"
        "except OSError as exc:\n"
        "    if exc.errno == errno.EROFS:\n"
        "        print('RO_WRITE_DENIED=EROFS')\n"
        "        sys.exit(0)\n"
        "    print(f'RO_WRITE_WRONG_ERRNO={exc.errno}:{exc}')\n"
        "    sys.exit(44)\n"
        "print('RO_WRITE_UNEXPECTED_OK')\n"
        "sys.exit(45)\n"
        "PYEOF\n"
        "else\n"
        "  RO_ERR=$( (echo bad > /mnt/ro/should_fail.txt) 2>&1 || true )\n"
        "  if [ -e /mnt/ro/should_fail.txt ]; then\n"
        '    echo "RO_WRITE_UNEXPECTED_OK"; exit 45\n'
        "  fi\n"
        '  case "$RO_ERR" in\n'
        '    *"Read-only"*|*"read-only"*|*"EROFS"*) echo "RO_WRITE_DENIED=EROFS" ;;\n'
        '    *) echo "RO_WRITE_UNEXPECTED_ERR:$RO_ERR"; exit 44 ;;\n'
        "  esac\n"
        "fi\n"
        "sync 2>/dev/null || true\n"
        'echo "FUSE_SUITE_OK"\n'
    )


def run_fuse_case(
    mode: str,
    cmd_prefix: list[str],
    image: str,
    env: dict[str, str],
    work_dir: pathlib.Path,
    file_count: int = 32,
) -> dict[str, Any]:
    case_dir = work_dir / "fuse" / mode
    if case_dir.exists():
        shutil.rmtree(case_dir)
    host_rw = case_dir / "rw"
    host_ro = case_dir / "ro"
    host_rw.mkdir(parents=True, exist_ok=True)
    host_ro.mkdir(parents=True, exist_ok=True)

    nonce = secrets.token_hex(6)
    seed_bytes = secrets.token_bytes(64 * 1024)
    seed_sha = hashlib.sha256(seed_bytes).hexdigest()
    append_text = f"\nOSKIT_FUSE_APPEND_{nonce}\n"

    (host_rw / "seed.bin").write_bytes(seed_bytes)
    (host_rw / "old_rename.txt").write_text(f"orig-{nonce}\n", "utf-8")
    (host_rw / "old_remove.txt").write_text(f"remove-me-{nonce}\n", "utf-8")
    (host_ro / "readonly.txt").write_text(f"RO_OK:{nonce}", "utf-8")

    guest_script = build_fuse_guest_script(seed_sha, nonce, file_count=file_count)
    cmd = [
        *cmd_prefix,
        "run",
        "--rm",
        "-v",
        f"{host_rw}:/mnt/share",
        "-v",
        f"{host_ro}:/mnt/ro:ro",
        image,
        "/bin/sh",
        "-c",
        guest_script,
    ]
    log(f"[fuse] running case={mode} image={image}")
    proc, elapsed_ms = run_cmd(cmd, env=env, timeout=120)
    if "FUSE_SUITE_OK" not in proc.stdout or "RO_WRITE_DENIED=EROFS" not in proc.stdout:
        raise VerifyError(f"[fuse:{mode}] unexpected guest output:\nstdout={proc.stdout[-800:]}\nstderr={proc.stderr[-800:]}")

    # Verify host disk state directly matches guest mutations.
    actual_seed = (host_rw / "seed.bin").read_bytes()
    expected_seed = seed_bytes + append_text.encode("utf-8")
    if actual_seed != expected_seed:
        raise VerifyError(
            f"[fuse:{mode}] seed.bin mismatch after guest append: "
            f"len {len(actual_seed)} != {len(expected_seed)}"
        )
    if (host_rw / "old_remove.txt").exists():
        raise VerifyError(f"[fuse:{mode}] old_remove.txt still exists on host")
    if (host_rw / "old_rename.txt").exists():
        raise VerifyError(f"[fuse:{mode}] old_rename.txt still exists on host after rename")
    renamed_path = host_rw / "nested" / "renamed.txt"
    expected_renamed = f"orig-{nonce}\nrenamed-{nonce}\n"
    if not renamed_path.is_file() or renamed_path.read_text("utf-8") != expected_renamed:
        raise VerifyError(f"[fuse:{mode}] renamed.txt mismatch on host")

    nested_dir = host_rw / "nested" / "a" / "b" / "c"
    for i in range(file_count):
        fpath = nested_dir / f"{i:02d}.dat"
        expected_content = f"item-{i:02d}-{nonce}\n"
        if not fpath.is_file() or fpath.read_text("utf-8") != expected_content:
            raise VerifyError(f"[fuse:{mode}] nested file mismatch: {fpath}")

    if (host_ro / "should_fail.txt").exists():
        raise VerifyError(f"[fuse:{mode}] read-only mount allowed file creation on host")
    if (host_ro / "readonly.txt").read_text("utf-8") != f"RO_OK:{nonce}":
        raise VerifyError(f"[fuse:{mode}] readonly.txt was modified")

    log(f"[fuse] case={mode} PASS in {elapsed_ms:.1f}ms (rw sync + {file_count} files + EROFS)")
    return {"mode": mode, "elapsed_ms": round(elapsed_ms, 2), "files_verified": file_count, "erofs": True}


def suite_fuse(
    args: argparse.Namespace,
    env: dict[str, str],
    work_dir: pathlib.Path,
    oskit_bin: pathlib.Path,
    docker_bin: pathlib.Path,
) -> SuiteResult:
    native_arch, native_dir, warm_tag = native_base_spec(args)
    cold_tag = f"oskit/p2-fuse-cold:{native_arch}"

    import_base_image(oskit_bin, env, cold_tag, native_dir, native_arch)
    import_base_image(oskit_bin, env, warm_tag, native_dir, native_arch)

    cases: list[dict[str, Any]] = []
    # 1) Cold boot path (never warmed).
    cases.append(run_fuse_case("cold", [str(oskit_bin)], cold_tag, env, work_dir))

    # 2) Warm snapshot restore path.
    log(f"[fuse] warming snapshot for {warm_tag}")
    run_cmd([str(oskit_bin), "warmup", warm_tag], env=env, timeout=180)
    cases.append(run_fuse_case("warm", [str(oskit_bin)], warm_tag, env, work_dir))

    # 3) Native docker --context oskit path.
    if docker_bin.is_file():
        docker_prefix = ensure_docker_context(oskit_bin, docker_bin, env, args.oskit_endpoint)
        cases.append(run_fuse_case("docker_cli", docker_prefix, warm_tag, env, work_dir))
    else:
        log(f"[fuse] docker binary not found at {docker_bin}; skipping docker_cli case")

    details = [f"{c['mode']}: {c['elapsed_ms']:.1f}ms (32 files + SHA-256 + EROFS)" for c in cases]
    return SuiteResult("fuse", "PASS", metrics={"cases": cases}, details=details)


# ---------------------------------------------------------------------------
# Suite 3: multiarch
# ---------------------------------------------------------------------------

def suite_multiarch(
    args: argparse.Namespace,
    env: dict[str, str],
    work_dir: pathlib.Path,
    oskit_bin: pathlib.Path,
) -> SuiteResult:
    for label, d in (("amd64", args.amd64_dir), ("arm64", args.arm64_dir)):
        if not (d / "base.raw").is_file() or not (d / "vmlinuz").is_file():
            raise VerifyError(f"missing {label} artifacts in {d} (need vmlinuz and base.raw)")

    reg_storage = work_dir / "multiarch-registry"
    port_file = work_dir / "multiarch-registry.port"
    if port_file.exists():
        port_file.unlink()
    reg_proc = subprocess.Popen(
        [
            sys.executable,
            str(REGISTRY_SCRIPT),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--port-file",
            str(port_file),
            "--storage-dir",
            str(reg_storage),
            "--quiet",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        reg_port = wait_for_port_file(port_file, reg_proc, timeout_s=10.0)
        wait_for_http_ok(reg_port, "/v2/", timeout_s=10.0)
        reg_host = f"127.0.0.1:{reg_port}"
        log(f"[multiarch] local OCI registry ready at http://{reg_host}")

        run_cmd([str(oskit_bin), "registry", "insecure", "add", reg_host], env=env, timeout=30)

        amd64_tag = f"{reg_host}/oskit/linux-amd64:v1"
        arm64_tag = f"{reg_host}/oskit/linux-arm64:v1"
        index_tag = f"{reg_host}/oskit/linux-multi:latest"

        import_base_image(oskit_bin, env, amd64_tag, args.amd64_dir, "amd64")
        import_base_image(oskit_bin, env, arm64_tag, args.arm64_dir, "arm64")

        _, push_amd64_ms = run_cmd([str(oskit_bin), "push", amd64_tag], env=env, timeout=300)
        _, push_arm64_ms = run_cmd([str(oskit_bin), "push", arm64_tag], env=env, timeout=300)

        manifest_cmd_used = "manifest push"
        m_proc, manifest_ms = run_cmd(
            [str(oskit_bin), "manifest", "push", index_tag, amd64_tag, arm64_tag],
            env=env,
            timeout=120,
            check=False,
        )
        if m_proc.returncode != 0:
            err_l = (m_proc.stdout + "\n" + m_proc.stderr).lower()
            if "unrecognized subcommand" in err_l or "unknown command" in err_l or "invalid subcommand" in err_l:
                manifest_cmd_used = "image push-multiarch"
                log("[multiarch] falling back to `oskit image push-multiarch`")
                _, manifest_ms = run_cmd(
                    [str(oskit_bin), "image", "push-multiarch", "--tag", index_tag, amd64_tag, arm64_tag],
                    env=env,
                    timeout=120,
                )
            else:
                raise VerifyError(
                    f"`oskit manifest push` failed ({m_proc.returncode}): {m_proc.stdout[-500:]} {m_proc.stderr[-500:]}"
                )

        # Verify OCI Image Index contains both amd64 and arm64 descriptors.
        st, hdrs, raw_idx = http_get_raw(
            reg_port,
            "/v2/oskit/linux-multi/manifests/latest",
            headers={
                "Accept": (
                    "application/vnd.oci.image.index.v1+json, "
                    "application/vnd.docker.distribution.manifest.list.v2+json"
                )
            },
        )
        if st != 200:
            raise VerifyError(f"failed to fetch multi-arch index from registry: HTTP {st}")
        idx_doc = json.loads(raw_idx.decode("utf-8"))
        arches = sorted(
            str((entry.get("platform") or {}).get("architecture", ""))
            for entry in idx_doc.get("manifests", [])
        )
        if "amd64" not in arches or "arm64" not in arches:
            raise VerifyError(f"multi-arch index missing amd64/arm64 descriptors: {idx_doc}")
        log(f"[multiarch] published index {index_tag} arches={arches} via `{manifest_cmd_used}`")

        # Wipe local images before pull verification.
        for t in (index_tag, amd64_tag, arm64_tag):
            run_cmd([str(oskit_bin), "rmi", t], env=env, timeout=60, check=False)

        # Default pull & run (expect native host arch: aarch64 on arm64 host, x86_64 on amd64 host).
        expect_default_uname = "aarch64" if HOST_IS_ARM64 else "x86_64"
        cross_platform = "linux/amd64" if HOST_IS_ARM64 else "linux/arm64"
        expect_cross_uname = "x86_64" if HOST_IS_ARM64 else "aarch64"

        _, pull_native_ms = run_cmd([str(oskit_bin), "pull", index_tag], env=env, timeout=300)
        nat_run, run_native_ms = run_cmd([str(oskit_bin), "run", "--rm", index_tag, "uname", "-m"], env=env, timeout=90)
        nat_arch = nat_run.stdout.strip().splitlines()[-1].strip() if nat_run.stdout.strip() else ""
        if nat_arch != expect_default_uname:
            raise VerifyError(f"default multi-arch run expected {expect_default_uname}, got {nat_run.stdout!r}")

        # Cross-arch pull & run via MTTCG.
        _, pull_cross_ms = run_cmd(
            [str(oskit_bin), "pull", "--platform", cross_platform, index_tag],
            env=env,
            timeout=300,
        )
        cross_run, run_cross_ms = run_cmd(
            [str(oskit_bin), "run", "--rm", "--platform", cross_platform, index_tag, "uname", "-m"],
            env=env,
            timeout=180,
        )
        cross_arch = cross_run.stdout.strip().splitlines()[-1].strip() if cross_run.stdout.strip() else ""
        if cross_arch != expect_cross_uname:
            raise VerifyError(f"--platform {cross_platform} run expected {expect_cross_uname}, got {cross_run.stdout!r}")

        pull_amd64_ms = pull_cross_ms if HOST_IS_ARM64 else pull_native_ms
        run_amd64_ms = run_cross_ms if HOST_IS_ARM64 else run_native_ms
        amd_arch = cross_arch if HOST_IS_ARM64 else nat_arch
        pull_arm64_ms = pull_native_ms if HOST_IS_ARM64 else pull_cross_ms
        run_arm64_ms = run_native_ms if HOST_IS_ARM64 else run_cross_ms
        arm_arch = nat_arch if HOST_IS_ARM64 else cross_arch

        metrics = {
            "registry": reg_host,
            "index_tag": index_tag,
            "index_media_type": hdrs.get("content-type"),
            "index_arches": arches,
            "manifest_cmd": manifest_cmd_used,
            "push_amd64_ms": round(push_amd64_ms, 2),
            "push_arm64_ms": round(push_arm64_ms, 2),
            "manifest_ms": round(manifest_ms, 2),
            "pull_amd64_ms": round(pull_amd64_ms, 2),
            "run_amd64_ms": round(run_amd64_ms, 2),
            "amd64_uname_m": amd_arch,
            "pull_arm64_ms": round(pull_arm64_ms, 2),
            "run_arm64_ms": round(run_arm64_ms, 2),
            "arm64_uname_m": arm_arch,
        }
        details = [
            f"index={index_tag} arches={arches} cmd=`{manifest_cmd_used}`",
            f"default ({HOST_OCI_ARCH}) uname -m={nat_arch} ({run_native_ms:.0f}ms)",
            f"{cross_platform} uname -m={cross_arch} ({run_cross_ms:.0f}ms)",
        ]
        return SuiteResult("multiarch", "PASS", metrics=metrics, details=details)
    finally:
        terminate_proc(reg_proc, "multiarch_local_registry")


# ---------------------------------------------------------------------------
# Suite 4: fleet_dashboard
# ---------------------------------------------------------------------------

class MockGitHubState:
    def __init__(self, repo: str) -> None:
        self.lock = threading.Lock()
        self.repo = repo
        self.runs: dict[int, dict[str, Any]] = {}
        self.jobs: dict[int, dict[str, Any]] = {}
        self.jit_calls: list[dict[str, Any]] = []
        self.etag_counter = 1

    def enqueue_job(self, run_id: int, job_id: int, job_name: str, labels: list[str]) -> None:
        with self.lock:
            self.runs[run_id] = {"id": run_id, "status": "queued"}
            self.jobs[job_id] = {
                "id": job_id,
                "run_id": run_id,
                "name": job_name,
                "status": "queued",
                "labels": labels,
                "html_url": f"http://mock.github.local/{self.repo}/actions/runs/{run_id}/job/{job_id}",
            }
            self.etag_counter += 1


def start_mock_github_server(state: MockGitHubState) -> tuple[ThreadingHTTPServer, int, threading.Thread]:
    class MockGHHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, obj: Any, extra: dict[str, str] | None = None) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            cl = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(cl).decode("utf-8")) if cl > 0 else {}

            if path == "/graphql":
                self._send_json(
                    200,
                    {
                        "data": {
                            "viewer": {
                                "repositories": {
                                    "nodes": [{"nameWithOwner": state.repo}],
                                }
                            }
                        }
                    },
                )
                return

            if path.endswith("/actions/runners/generate-jitconfig"):
                with state.lock:
                    seq = len(state.jit_calls) + 1
                    state.jit_calls.append(body)
                    runner_name = str(body.get("name", f"rk-{seq}"))
                    # Match queued job id from runner_name suffix when possible.
                    matched_job: dict[str, Any] | None = None
                    for jid, job in state.jobs.items():
                        if job["status"] == "queued" and str(jid) in runner_name:
                            matched_job = job
                            break
                    if matched_job is None:
                        for job in state.jobs.values():
                            if job["status"] == "queued":
                                matched_job = job
                                break
                    if matched_job is not None:
                        matched_job["status"] = "in_progress"
                        run = state.runs.get(matched_job["run_id"])
                        if run:
                            run["status"] = "in_progress"
                        state.etag_counter += 1
                payload = json.dumps({"seq": seq, "runner": runner_name}).encode("utf-8")
                encoded = base64.b64encode(payload).decode("ascii")
                self._send_json(201, {"encoded_jit_config": encoded})
                return

            self._send_json(404, {"message": f"unhandled POST {path}"})

        def do_GET(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            if path == f"/repos/{state.repo}/actions/runs":
                with state.lock:
                    etag = f'"etag-{state.etag_counter}"'
                    if self.headers.get("If-None-Match") == etag:
                        self.send_response(304)
                        self.send_header("ETag", etag)
                        self.end_headers()
                        return
                    runs = list(state.runs.values())
                self._send_json(200, {"workflow_runs": runs}, extra={"ETag": etag})
                return

            if path.startswith(f"/repos/{state.repo}/actions/runs/") and path.endswith("/jobs"):
                run_id = int(path.split("/")[6])
                with state.lock:
                    jobs = [j for j in state.jobs.values() if j["run_id"] == run_id]
                self._send_json(200, {"jobs": jobs})
                return

            self._send_json(404, {"message": f"unhandled GET {path}"})

    class MockGHServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = MockGHServer(("127.0.0.1", 0), MockGHHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, t


def generate_fleet_node_config(
    *,
    role: str,
    node_name: str,
    rk_home: pathlib.Path,
    oskit_endpoint: str,
    mock_gh_port: int,
    image: str,
    dashboard_port: int,
    pool_name: str,
    pool_labels: list[str],
    toolchain_volume: str,
    job_marker: str,
) -> str:
    control_sock = rk_home / "run" / "control.sock"
    guest_script = (
        "set -e\n"
        'echo "P2_JOB_KERNEL=$(uname -r)"\n'
        f'echo "P2_JOB_MARKER={job_marker}"\n'
        'echo "P2_JOB_JIT=$1"\n'
    )
    escaped_script = json.dumps(guest_script)
    labels_toml = json.dumps(pool_labels)

    parts = [
        "[node]",
        f'name = "{node_name}"',
        f'oskit_endpoint = "{oskit_endpoint}"',
        "max_vcpus = 4",
        "max_memory_mib = 4096",
        "reserve_memory_mib = 512",
        "local_actions_cache_max_gb = 4",
        'cache_listen_addr = "0.0.0.0:0"',
        'cache_advertise_host = "host.oskit.internal"',
        f'control_addr = "unix://{control_sock}"',
        "",
    ]
    if role == "hub":
        parts.extend(
            [
                "[dashboard]",
                "enabled = true",
                f'listen_addr = "127.0.0.1:{dashboard_port}"',
                "",
                "[fleet]",
                'role = "hub"',
                'token_env = "RUNNERKIT_FLEET_TOKEN"',
                "heartbeat_interval_secs = 1",
                "",
            ]
        )
    else:
        parts.extend(
            [
                "[fleet]",
                'role = "worker"',
                f'hub_url = "http://127.0.0.1:{dashboard_port}"',
                'token_env = "RUNNERKIT_FLEET_TOKEN"',
                "heartbeat_interval_secs = 1",
                "",
            ]
        )
    parts.extend(
        [
            "[github]",
            'scope = "repos"',
            'repos = ["oskit-p2/fleet-test"]',
            "poll_interval_secs = 1",
            "poll_concurrency = 2",
            "gh_cli = false",
            f'api_base_url = "http://127.0.0.1:{mock_gh_port}"',
            'token_env = "RUNNERKIT_TOKEN"',
            "",
            "[[pools]]",
            f'name = "{pool_name}"',
            'platform = "linux"',
            f'image = "{image}"',
            f"labels = {labels_toml}",
            "cpus = 2",
            "memory_mib = 1024",
            "max_concurrency = 1",
            f'toolchain_volume = "{toolchain_volume}"',
            "toolchain_size_gb = 4",
            f'runner_cmd = ["/bin/sh", "-c", {escaped_script}, "_", "{{jit}}"]',
            "auto_warmup = true",
            "",
        ]
    )
    return "\n".join(parts)


def read_one_sse_json_frame(port: int, path: str = "/api/v1/events/stream", timeout_s: float = 15.0) -> dict[str, Any]:
    """Open an SSE stream and return the first valid JSON `data:` payload."""
    result: dict[str, Any] = {}
    err_holder: list[str] = []
    done = threading.Event()
    conn_holder: list[http.client.HTTPConnection] = []

    def reader() -> None:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout_s)
            conn_holder.append(conn)
            conn.request("GET", path, headers={"Accept": "text/event-stream"})
            resp = conn.getresponse()
            if resp.status != 200:
                err_holder.append(f"SSE HTTP {resp.status}")
                return
            ctype = (resp.getheader("Content-Type") or "").lower()
            if "text/event-stream" not in ctype:
                err_holder.append(f"unexpected SSE Content-Type: {ctype!r}")
                return
            data_lines: list[str] = []
            while not done.is_set():
                raw_line = resp.fp.readline(65536)
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if line.startswith("data:"):
                    data_lines.append(line[5:].strip())
                    joined = "\n".join(data_lines)
                    try:
                        parsed = json.loads(joined)
                        if isinstance(parsed, dict):
                            result.update(parsed)
                            return
                    except json.JSONDecodeError:
                        continue
                elif line == "" and data_lines:
                    joined = "\n".join(data_lines)
                    data_lines.clear()
                    try:
                        parsed = json.loads(joined)
                        if isinstance(parsed, dict):
                            result.update(parsed)
                            return
                    except json.JSONDecodeError as exc:
                        err_holder.append(f"invalid SSE JSON payload: {exc}: {joined[:200]}")
                        return
            if not result and not err_holder:
                err_holder.append("SSE stream ended before delivering a JSON frame")
        except Exception as exc:  # noqa: BLE001
            err_holder.append(str(exc))
        finally:
            done.set()

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    finished = done.wait(timeout=timeout_s)
    done.set()
    for c in conn_holder:
        try:
            c.close()
        except OSError:
            pass
    t.join(timeout=2.0)
    if not finished:
        raise VerifyError(f"timed out after {timeout_s:.1f}s waiting for SSE frame on {path}")
    if err_holder:
        raise VerifyError(f"SSE verification failed: {err_holder[0]}")
    if not result:
        raise VerifyError("SSE returned empty JSON frame")
    return result


def parse_jobs_payload(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        jobs = payload.get("jobs")
        if isinstance(jobs, list):
            return [x for x in jobs if isinstance(x, dict)]
    return []


def fetch_dashboard_job_logs(
    port: int,
    job_id: int,
    node_candidates: list[str] | None = None,
) -> tuple[str, str]:
    candidates: list[str] = []
    for node in node_candidates or []:
        if node:
            candidates.append(f"/api/v1/jobs/{node}/{job_id}/logs")
    candidates.extend([
        f"/api/v1/jobs/{job_id}/logs",
        f"/api/v1/logs/{job_id}",
    ])
    last_status = ""
    for path in candidates:
        try:
            st, _, body = http_get_raw(port, path, timeout=10.0)
            if st == 200 and body:
                return path, body.decode("utf-8", errors="replace")
            last_status = f"{path}->{st}"
        except OSError as exc:
            last_status = f"{path}->{exc}"
    raise VerifyError(f"dashboard job log endpoint unavailable for job {job_id} ({last_status})")


def suite_fleet_dashboard(
    args: argparse.Namespace,
    env: dict[str, str],
    work_dir: pathlib.Path,
    oskit_bin: pathlib.Path,
    runnerkit_bin: pathlib.Path | None,
) -> SuiteResult:
    if runnerkit_bin is None or not runnerkit_bin.is_file():
        raise VerifyError("runnerkit binary not found; build RunnerKit or pass --runnerkit-bin")

    native_arch, native_dir, tag = native_base_spec(args)
    import_base_image(oskit_bin, env, tag, native_dir, native_arch)
    ensure_oskitd_ready(oskit_bin, env, args.oskit_endpoint)

    dashboard_port = pick_free_port()
    fleet_token = f"p2-fleet-{secrets.token_hex(8)}"
    job_marker = f"P2_OK_{secrets.token_hex(6)}"
    hub_name = "p2-hub-node"
    worker_name = "p2-worker-node"

    fleet_dir = work_dir / "fleet"
    if fleet_dir.exists():
        shutil.rmtree(fleet_dir)
    hub_home = fleet_dir / "hub"
    worker_home = fleet_dir / "worker"
    hub_home.mkdir(parents=True, exist_ok=True)
    worker_home.mkdir(parents=True, exist_ok=True)
    hub_cfg = hub_home / "config.toml"
    worker_cfg = worker_home / "config.toml"

    gh_state = MockGitHubState("oskit-p2/fleet-test")
    gh_srv, gh_port, gh_thread = start_mock_github_server(gh_state)

    hub_cfg.write_text(
        generate_fleet_node_config(
            role="hub",
            node_name=hub_name,
            rk_home=hub_home,
            oskit_endpoint=args.oskit_endpoint,
            mock_gh_port=gh_port,
            image=tag,
            dashboard_port=dashboard_port,
            pool_name=f"linux-{native_arch}-hub",
            pool_labels=["self-hosted", "linux", HOST_RK_ARCH_LABEL, "p2-hub"],
            toolchain_volume=f"rk-p2-hub-tc-{os.getpid()}",
            job_marker=job_marker,
        ),
        "utf-8",
    )
    worker_cfg.write_text(
        generate_fleet_node_config(
            role="worker",
            node_name=worker_name,
            rk_home=worker_home,
            oskit_endpoint=args.oskit_endpoint,
            mock_gh_port=gh_port,
            image=tag,
            dashboard_port=dashboard_port,
            pool_name=f"linux-{native_arch}-worker",
            pool_labels=["self-hosted", "linux", HOST_RK_ARCH_LABEL, "p2-worker"],
            toolchain_volume=f"rk-p2-worker-tc-{os.getpid()}",
            job_marker=job_marker,
        ),
        "utf-8",
    )

    hub_env = dict(env)
    hub_env["RUNNERKIT_HOME"] = str(hub_home)
    hub_env["RUNNERKIT_TOKEN"] = "p2-mock-gh-token"
    hub_env["RUNNERKIT_FLEET_TOKEN"] = fleet_token

    worker_env = dict(env)
    worker_env["RUNNERKIT_HOME"] = str(worker_home)
    worker_env["RUNNERKIT_TOKEN"] = "p2-mock-gh-token"
    worker_env["RUNNERKIT_FLEET_TOKEN"] = fleet_token

    before_qemu = set(list_qemu_pids().keys())
    hub_proc: subprocess.Popen[str] | None = None
    worker_proc: subprocess.Popen[str] | None = None

    try:
        hub_proc = subprocess.Popen(
            [str(runnerkit_bin), "daemon", "--home", str(hub_home), "--config", str(hub_cfg)],
            env=hub_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        wait_for_http_ok(dashboard_port, "/", timeout_s=60.0)
        log(f"[fleet_dashboard] Hub dashboard listening on http://127.0.0.1:{dashboard_port}")

        worker_proc = subprocess.Popen(
            [str(runnerkit_bin), "daemon", "--home", str(worker_home), "--config", str(worker_cfg)],
            env=worker_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        # 1) Validate dashboard HTML: 200 OK, Kiri dark variable --bg:#0F1419, zero Emoji.
        st, _, html_bytes = http_get_raw(dashboard_port, "/", timeout=10.0)
        if st != 200:
            raise VerifyError(f"GET / expected 200, got {st}")
        html = html_bytes.decode("utf-8", errors="replace")
        if not re.search(r"--bg\s*:\s*#0f1419", html, re.IGNORECASE):
            raise VerifyError("dashboard HTML missing Kiri dark theme token `--bg:#0F1419`")
        if EMOJI_RE.search(html):
            raise VerifyError("dashboard HTML contains disallowed Emoji characters")
        log("[fleet_dashboard] HTML check PASS (200 OK, --bg:#0F1419, 0 Emoji)")

        # 2) Validate SSE telemetry stream emits valid JSON frame.
        sse_frame = read_one_sse_json_frame(dashboard_port, "/api/v1/events/stream", timeout_s=15.0)
        log(f"[fleet_dashboard] SSE telemetry frame PASS (keys={sorted(sse_frame.keys())})")

        # 3) Validate /api/v1/overview aggregates Hub + Worker (2 online nodes).
        deadline = time.monotonic() + 25.0
        overview: dict[str, Any] = {}
        online_names: set[str] = set()
        while time.monotonic() < deadline:
            if hub_proc.poll() is not None:
                out, err = hub_proc.communicate(timeout=2)
                raise VerifyError(f"hub daemon exited early ({hub_proc.returncode}): {out[-600:]} {err[-600:]}")
            if worker_proc.poll() is not None:
                out, err = worker_proc.communicate(timeout=2)
                raise VerifyError(f"worker daemon exited early ({worker_proc.returncode}): {out[-600:]} {err[-600:]}")
            st, _, raw = http_get_raw(dashboard_port, "/api/v1/overview", timeout=5.0)
            if st == 200:
                overview = json.loads(raw.decode("utf-8"))
                nodes = overview.get("nodes")
                if isinstance(nodes, list):
                    names_now: set[str] = set()
                    for n in nodes:
                        if not isinstance(n, dict):
                            continue
                        is_online = n.get("online", True)
                        status_val = str(n.get("status", "online")).lower()
                        if is_online and status_val not in ("offline", "dead", "down"):
                            nm = str(n.get("name") or n.get("node_name") or n.get("id") or "")
                            if nm:
                                names_now.add(nm)
                    online_names = names_now
                    if len(online_names) >= 2 and hub_name in online_names and worker_name in online_names:
                        break
            time.sleep(0.5)
        if not (len(online_names) >= 2 and hub_name in online_names and worker_name in online_names):
            raise VerifyError(f"/api/v1/overview did not aggregate 2 online nodes in time: {overview}")
        log(f"[fleet_dashboard] overview PASS online_nodes={sorted(online_names)}")

        # 4) Dispatch real job via mock GitHub API and verify via /api/v1/jobs + log stream.
        job_id = 2001
        gh_state.enqueue_job(
            run_id=201,
            job_id=job_id,
            job_name="p2-fleet-kernel-job",
            labels=["self-hosted", "linux", HOST_RK_ARCH_LABEL, "p2-hub"],
        )
        deadline = time.monotonic() + 180.0
        job_record: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            st, _, raw = http_get_raw(dashboard_port, "/api/v1/jobs", timeout=10.0)
            if st == 200:
                jobs = parse_jobs_payload(json.loads(raw.decode("utf-8")))
                for j in jobs:
                    if j.get("job_id") == job_id:
                        state_obj = j.get("state")
                        kind = state_obj.get("kind") if isinstance(state_obj, dict) else str(state_obj or "")
                        if kind in ("completed", "failed"):
                            job_record = j
                            break
            if job_record is not None:
                break
            time.sleep(1.0)
        if job_record is None:
            raise VerifyError(f"timed out waiting for job {job_id} in /api/v1/jobs")
        state_obj = job_record.get("state")
        kind = state_obj.get("kind") if isinstance(state_obj, dict) else str(state_obj or "")
        if kind != "completed" or job_record.get("exit_code") != 0:
            raise VerifyError(f"job {job_id} did not succeed: {job_record}")

        job_node = str(job_record.get("node") or job_record.get("node_name") or "")
        node_cands = [n for n in [job_node, hub_name, worker_name, *sorted(online_names)] if n]
        log_endpoint, log_text = fetch_dashboard_job_logs(dashboard_port, job_id, node_cands)
        if job_marker not in log_text:
            raise VerifyError(f"job log from {log_endpoint} missing marker {job_marker!r}: {log_text[-600:]}")
        if "6.18" not in log_text:
            raise VerifyError(f"job log from {log_endpoint} missing custom 6.18 kernel version: {log_text[-600:]}")
        log(f"[fleet_dashboard] job {job_id} completed boot={job_record.get('vm_boot_ms')}ms dur={job_record.get('duration_ms')}ms log={log_endpoint}")
    finally:
        terminate_proc(worker_proc, "runnerkit-worker")
        terminate_proc(hub_proc, "runnerkit-hub")
        gh_srv.shutdown()
        gh_srv.server_close()
        gh_thread.join(timeout=5)

    time.sleep(1.0)
    leaked_qemu = {pid: cmd for pid, cmd in list_qemu_pids().items() if pid not in before_qemu}
    if leaked_qemu:
        raise VerifyError(f"residual QEMU processes detected after fleet shutdown: {leaked_qemu}")

    metrics = {
        "dashboard_url": f"http://127.0.0.1:{dashboard_port}",
        "online_nodes": sorted(online_names),
        "sse_frame_keys": sorted(sse_frame.keys()),
        "job_id": job_id,
        "job_vm_boot_ms": job_record.get("vm_boot_ms"),
        "job_duration_ms": job_record.get("duration_ms"),
        "job_log_endpoint": log_endpoint,
        "residual_qemu_count": len(leaked_qemu),
    }
    details = [
        f"dashboard HTML OK (--bg:#0F1419, 0 Emoji)",
        f"SSE frame keys={sorted(sse_frame.keys())}",
        f"nodes={sorted(online_names)}",
        f"job {job_id} boot={job_record.get('vm_boot_ms')}ms dur={job_record.get('duration_ms')}ms log={log_endpoint}",
        "residual QEMU processes: 0",
    ]
    return SuiteResult("fleet_dashboard", "PASS", metrics=metrics, details=details)


def parse_suites(raw: str) -> list[str]:
    items = [s.strip().lower() for s in raw.split(",") if s.strip()]
    if not items or "all" in items:
        return list(ALL_SUITES)
    unknown = [s for s in items if s not in ALL_SUITES]
    if unknown:
        raise SystemExit(f"unknown suite(s): {unknown}; valid choices: all, {', '.join(ALL_SUITES)}")
    return items


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="OSKit & RunnerKit v2 Phase 2 Verification Driver")
    parser.add_argument("--suites", default="all", help="all or comma-separated: kernel,fuse,multiarch,fleet_dashboard")
    parser.add_argument("--oskit-bin", type=pathlib.Path, default=None, help="Path to oskit binary")
    parser.add_argument("--runnerkit-bin", type=pathlib.Path, default=None, help="Path to runnerkit binary")
    parser.add_argument("--docker-bin", type=pathlib.Path, default=pathlib.Path("/usr/bin/docker"))
    parser.add_argument("--work-dir", type=pathlib.Path, default=DEFAULT_WORK_DIR)
    parser.add_argument("--amd64-dir", type=pathlib.Path, default=DEFAULT_AMD64_DIR)
    parser.add_argument("--arm64-dir", type=pathlib.Path, default=DEFAULT_ARM64_DIR)
    parser.add_argument("--amd64-image", default="oskit/p2-linux-base:amd64")
    parser.add_argument("--oskit-endpoint", default=None, help="Optional oskitd endpoint (e.g. unix:///path/docker.sock)")
    parser.add_argument("--warm-runs", type=int, default=5)
    parser.add_argument("--cold-threshold-ms", type=float, default=650.0)
    parser.add_argument("--warm-threshold-ms", type=float, default=280.0)
    parser.add_argument("--json-out", type=pathlib.Path, default=None)
    parser.add_argument("--keep-workdir", action="store_true")
    parser.add_argument("--dry-run", action="store_true", help="Validate configs/scripts without booting VMs")
    return parser.parse_args()


def print_summary(results: list[SuiteResult]) -> None:
    print("\n=== OSKit / RunnerKit v2 Phase 2 Verification Summary ===")
    print(f"{'SUITE':<16} {'STATUS':<8} SUMMARY")
    print("-" * 84)
    for r in results:
        first_detail = r.details[0] if r.details else ""
        print(f"{r.name:<16} {r.status:<8} {first_detail}")
        for extra in r.details[1:]:
            print(f"{'':<16} {'':<8} {extra}")


def run_dry_run(
    args: argparse.Namespace,
    suites: list[str],
    work_dir: pathlib.Path,
    oskit_bin: pathlib.Path | None,
    runnerkit_bin: pathlib.Path | None,
) -> int:
    hub_toml = generate_fleet_node_config(
        role="hub",
        node_name="p2-hub-node",
        rk_home=work_dir / "fleet" / "hub",
        oskit_endpoint=args.oskit_endpoint,
        mock_gh_port=18080,
        image=args.amd64_image,
        dashboard_port=17890,
        pool_name="linux-amd64-hub",
        pool_labels=["self-hosted", "linux", "x64", "p2-hub"],
        toolchain_volume="rk-p2-hub-tc",
        job_marker="DRYRUN",
    )
    worker_toml = generate_fleet_node_config(
        role="worker",
        node_name="p2-worker-node",
        rk_home=work_dir / "fleet" / "worker",
        oskit_endpoint=args.oskit_endpoint,
        mock_gh_port=18080,
        image=args.amd64_image,
        dashboard_port=17890,
        pool_name="linux-amd64-worker",
        pool_labels=["self-hosted", "linux", "x64", "p2-worker"],
        toolchain_volume="rk-p2-worker-tc",
        job_marker="DRYRUN",
    )
    hub_parsed = tomllib.loads(hub_toml)
    worker_parsed = tomllib.loads(worker_toml)
    assert hub_parsed["dashboard"]["enabled"] is True
    assert hub_parsed["dashboard"]["listen_addr"] == "127.0.0.1:17890"
    assert hub_parsed["fleet"]["role"] == "hub"
    assert worker_parsed["fleet"]["role"] == "worker"
    assert worker_parsed["fleet"]["hub_url"] == "http://127.0.0.1:17890"
    assert worker_parsed["fleet"]["token_env"] == "RUNNERKIT_FLEET_TOKEN"
    assert hub_parsed["fleet"]["heartbeat_interval_secs"] == 1
    assert worker_parsed["fleet"]["heartbeat_interval_secs"] == 1

    fuse_script = build_fuse_guest_script("0" * 64, "deadbeef")
    assert "FUSE_SUITE_OK" in fuse_script and "EROFS" in fuse_script
    assert "/tmp/" not in str(work_dir)

    report = {
        "mode": "dry-run",
        "suites": suites,
        "work_dir": str(work_dir),
        "oskit_bin": str(oskit_bin) if oskit_bin else None,
        "runnerkit_bin": str(runnerkit_bin) if runnerkit_bin else None,
        "docker_bin": str(args.docker_bin),
        "registry_script": str(REGISTRY_SCRIPT),
        "registry_script_exists": REGISTRY_SCRIPT.is_file(),
        "amd64_artifacts_ready": (args.amd64_dir / "vmlinuz").is_file() and (args.amd64_dir / "base.raw").is_file(),
        "arm64_artifacts_ready": (args.arm64_dir / "vmlinuz").is_file() and (args.arm64_dir / "base.raw").is_file(),
        "hub_config_valid_toml": True,
        "worker_config_valid_toml": True,
        "fuse_script_bytes": len(fuse_script),
        "cold_threshold_ms": args.cold_threshold_ms,
        "warm_threshold_ms": args.warm_threshold_ms,
        "warm_runs": args.warm_runs,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if not args.keep_workdir and work_dir == DEFAULT_WORK_DIR.resolve():
        shutil.rmtree(work_dir, ignore_errors=True)
    return 0


def main() -> int:
    args = parse_args()
    suites = parse_suites(args.suites)
    work_dir = args.work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    env = make_isolated_env(work_dir)
    if not args.oskit_endpoint:
        args.oskit_endpoint = f"unix://{work_dir / 'oskit-home' / 'run' / 'docker.sock'}"
    env["OSKIT_HOST"] = args.oskit_endpoint

    oskit_bin = detect_binary(
        args.oskit_bin,
        [REPO_ROOT / "target" / "release" / "oskit", REPO_ROOT / "target" / "debug" / "oskit"],
    )
    runnerkit_bin = detect_binary(
        args.runnerkit_bin,
        [
            WORKSPACE_ROOT / "RunnerKit" / "target" / "release" / "runnerkit",
            WORKSPACE_ROOT / "RunnerKit" / "target" / "debug" / "runnerkit",
        ],
    )

    if args.dry_run:
        return run_dry_run(args, suites, work_dir, oskit_bin, runnerkit_bin)

    stop_requested = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_requested.set()
        raise KeyboardInterrupt()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    results: list[SuiteResult] = []
    try:
        if oskit_bin is None:
            raise VerifyError("oskit binary not found; build OSKit or pass --oskit-bin")

        for s in suites:
            if stop_requested.is_set():
                break
            try:
                if s == "kernel":
                    res, _ = suite_kernel(args, env, oskit_bin)
                    results.append(res)
                elif s == "fuse":
                    results.append(suite_fuse(args, env, work_dir, oskit_bin, args.docker_bin))
                elif s == "multiarch":
                    results.append(suite_multiarch(args, env, work_dir, oskit_bin))
                elif s == "fleet_dashboard":
                    results.append(suite_fleet_dashboard(args, env, work_dir, oskit_bin, runnerkit_bin))
            except Exception as exc:  # noqa: BLE001
                log(f"[{s}] FAILED: {exc}")
                results.append(SuiteResult(s, "FAIL", details=[str(exc)]))
    finally:
        if oskit_bin is not None and oskit_bin.is_file():
            run_cmd([str(oskit_bin), "engine", "stop"], env=env, timeout=30, check=False)

    print_summary(results)
    report_path = args.json_out.resolve() if args.json_out else (work_dir / "phase2-report.json")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(
            {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "work_dir": str(work_dir),
                "oskit_bin": str(oskit_bin) if oskit_bin else None,
                "runnerkit_bin": str(runnerkit_bin) if runnerkit_bin else None,
                "results": [dataclasses.asdict(r) for r in results],
            },
            indent=2,
            ensure_ascii=False,
        ),
        "utf-8",
    )
    log(f"wrote report to {report_path}")

    failed = any(r.status == "FAIL" for r in results)
    if not args.keep_workdir and not failed and args.json_out is not None:
        shutil.rmtree(work_dir, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
