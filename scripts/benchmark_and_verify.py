#!/usr/bin/env python3
"""End-to-end SLA verification and benchmark driver for OSKit and RunnerKit v2.

Pure Python 3 standard library implementation (run via `uv run python`).
Never writes to /tmp; all ephemeral files live under --work-dir (default OSKit/.tmp/e2e-bench).

Suites:
  1. boot       - Direct-kernel cold boot (< 800 ms), SharedRam CoW warm boot (< 400 ms),
                  and /proc/<pid>/smaps_rollup memory sharing delta.
  2. fio        - Host vs Guest L1 ephemeral vs L2 :cow Named Block Volume fio benchmarks.
  3. docker     - Native docker CLI & docker compose compatibility via `oskit` context,
                  including multi-VM internal DNS and host.oskit.internal HTTP probe.
  4. oci        - Local temporary OCI Registry + OSKitfile build -> push -> rmi -> pull -> warmup.
  5. runnerkit  - RunnerKit v2 daemon + mock GitHub API + L1 :cow volume + L2 actions/cache
                  hit/miss verification + zero residual QEMU check.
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
import secrets
import shutil
import signal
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
DEFAULT_WORK_DIR = REPO_ROOT / ".tmp" / "e2e-bench"
REGISTRY_SCRIPT = pathlib.Path(__file__).resolve().parent / "local_oci_registry.py"
HOST_IS_ARM64 = platform.machine().lower() in ("aarch64", "arm64")
HOST_OCI_ARCH = "arm64" if HOST_IS_ARM64 else "amd64"
HOST_RK_ARCH_LABEL = "arm64" if HOST_IS_ARM64 else "x64"
DEFAULT_BASE_DIR = REPO_ROOT / ".tmp" / f"base-linux-{HOST_OCI_ARCH}"

ALL_SUITES = ("boot", "fio", "docker", "oci", "runnerkit")


@dataclasses.dataclass
class SuiteResult:
    name: str
    status: str  # PASS | FAIL | SKIP
    metrics: dict[str, Any] = dataclasses.field(default_factory=dict)
    details: list[str] = dataclasses.field(default_factory=list)


class BenchError(RuntimeError):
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


def make_isolated_env(work_dir: pathlib.Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    tmp_dir = work_dir / "tmp"
    docker_cfg = work_dir / "docker-config"
    oskit_home = work_dir / "oskit-home"
    rk_home = work_dir / "runnerkit-home"
    for d in (tmp_dir, docker_cfg, oskit_home, rk_home):
        d.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["TMPDIR"] = str(tmp_dir)
    env["DOCKER_CONFIG"] = str(docker_cfg)
    env["OSKIT_HOME"] = str(oskit_home)
    env["RUNNERKIT_HOME"] = str(rk_home)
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
        raise BenchError(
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


def read_smaps_rollup(pid: int) -> dict[str, int] | None:
    """Read /proc/<pid>/smaps_rollup values in KiB."""
    path = pathlib.Path(f"/proc/{pid}/smaps_rollup")
    try:
        text = path.read_text("utf-8")
    except OSError:
        return None
    fields = ("Rss", "Pss", "Shared_Clean", "Shared_Dirty", "Private_Clean", "Private_Dirty")
    out: dict[str, int] = {}
    for line in text.splitlines():
        for f in fields:
            if line.startswith(f + ":"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    out[f] = int(parts[1])
    return out if out else None


def find_ram_bin_modes(oskit_home: pathlib.Path) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if not oskit_home.is_dir():
        return found
    for p in oskit_home.rglob("ram.bin"):
        try:
            st = p.stat()
            found.append(
                {
                    "path": str(p),
                    "mode": oct(st.st_mode & 0o777),
                    "size_mib": round(st.st_size / (1024 * 1024), 2),
                }
            )
        except OSError:
            continue
    return found


def parse_fio_json(raw_json: str) -> dict[str, float]:
    """Extract MiB/s bandwidth and IOPS from fio --output-format=json output."""
    start = raw_json.find("{")
    if start < 0:
        raise BenchError("fio output does not contain JSON")
    data = json.loads(raw_json[start:])
    jobs = data.get("jobs", [])
    if not jobs:
        raise BenchError("fio JSON missing jobs array")
    job = jobs[0]
    read_bw_kib = float(job.get("read", {}).get("bw", 0.0))
    write_bw_kib = float(job.get("write", {}).get("bw", 0.0))
    read_iops = float(job.get("read", {}).get("iops", 0.0))
    write_iops = float(job.get("write", {}).get("iops", 0.0))
    return {
        "read_mib_s": round(read_bw_kib / 1024.0, 2),
        "write_mib_s": round(write_bw_kib / 1024.0, 2),
        "read_iops": round(read_iops, 1),
        "write_iops": round(write_iops, 1),
    }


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


def wait_for_port_file(port_file: pathlib.Path, proc: subprocess.Popen[str], timeout_s: float = 10.0) -> int:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise BenchError(f"process exited early ({proc.returncode}): stdout={out} stderr={err}")
        if port_file.is_file():
            raw = port_file.read_text("utf-8").strip()
            if raw.isdigit():
                return int(raw)
        time.sleep(0.05)
    raise BenchError(f"timed out waiting for port file {port_file}")


def wait_for_registry_ready(port: int, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            conn.request("GET", "/v2/")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            if resp.status == 200:
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise BenchError(f"local registry on 127.0.0.1:{port} did not become ready")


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


def start_http_probe_server(nonce: str) -> tuple[ThreadingHTTPServer, int, threading.Thread]:
    class ProbeHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            body = f"OSKIT_PROBE_OK:{nonce}\n".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class ProbeServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = ProbeServer(("0.0.0.0", 0), ProbeHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, t


class MockGitHubState:
    def __init__(self, repo: str, labels: list[str]) -> None:
        self.lock = threading.Lock()
        self.repo = repo
        self.labels = labels
        self.runs: dict[int, dict[str, Any]] = {}
        self.jobs: dict[int, dict[str, Any]] = {}
        self.jit_calls: list[dict[str, Any]] = []
        self.etag_counter = 1

    def enqueue_job(self, run_id: int, job_id: int, job_name: str) -> None:
        with self.lock:
            self.runs[run_id] = {"id": run_id, "status": "queued"}
            self.jobs[job_id] = {
                "id": job_id,
                "run_id": run_id,
                "name": job_name,
                "status": "queued",
                "labels": self.labels,
                "html_url": f"http://mock.github.local/{self.repo}/actions/runs/{run_id}/job/{job_id}",
            }
            self.etag_counter += 1

    def mark_dispatched(self, job_id: int) -> None:
        with self.lock:
            job = self.jobs.get(job_id)
            if job:
                job["status"] = "in_progress"
                run_id = job["run_id"]
                if run_id in self.runs:
                    self.runs[run_id]["status"] = "in_progress"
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
                # Runner name generated by RunnerKit carries job_id suffix or we infer sequence.
                runner_name = str(body.get("name", f"rk-{seq}"))
                with state.lock:
                    for jid, j in state.jobs.items():
                        if j["status"] == "queued":
                            j["status"] = "in_progress"
                            run_id = j["run_id"]
                            if run_id in state.runs:
                                state.runs[run_id]["status"] = "in_progress"
                            state.etag_counter += 1
                            break
                payload = json.dumps({"seq": seq, "runner": runner_name}).encode("utf-8")
                encoded = base64.b64encode(payload).decode("ascii")
                self._send_json(201, {"encoded_jit_config": encoded})
                return

            self._send_json(404, {"message": f"unhandled POST {path}"})

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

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
                parts = path.split("/")
                run_id = int(parts[6])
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


def suite_boot(args: argparse.Namespace, env: dict[str, str], oskit_bin: pathlib.Path) -> SuiteResult:
    image = args.base_image
    if not image:
        return SuiteResult("boot", "SKIP", details=["missing --base-image"])

    log(f"[boot] testing cold boot on {image}")
    cold_times: list[float] = []
    for i in range(args.cold_runs):
        proc, ms = run_cmd([str(oskit_bin), "run", "--rm", image, "/bin/sh", "-c", "echo COLD_OK"], env=env, timeout=120)
        if "COLD_OK" not in proc.stdout:
            raise BenchError(f"cold boot output missing marker: {proc.stdout!r}")
        cold_times.append(ms)
        log(f"[boot] cold run #{i + 1}: {ms:.1f} ms")

    cold_p50 = statistics.median(cold_times)

    log(f"[boot] warming snapshot for {image}")
    warmup_proc, warmup_ms = run_cmd([str(oskit_bin), "warmup", image], env=env, timeout=180)
    log(f"[boot] warmup done in {warmup_ms:.1f} ms")

    warm_times: list[float] = []
    restore_times: list[float] = []
    for i in range(args.warmup_runs):
        proc, ms = run_cmd([str(oskit_bin), "run", "--rm", image, "/bin/sh", "-c", "echo WARM_OK"], env=env, timeout=60)
        if "WARM_OK" not in proc.stdout:
            raise BenchError(f"warm boot output missing marker: {proc.stdout!r}")
        warm_times.append(ms)
        rm = extract_restore_ms(proc.stdout, proc.stderr)
        if rm is not None:
            restore_times.append(rm)
        log(f"[boot] warm run #{i + 1}: {ms:.1f} ms" + (f" (restore={rm:.1f} ms)" if rm is not None else ""))

    warm_min = min(warm_times)
    warm_p50 = statistics.median(warm_times)
    warm_max = max(warm_times)
    warm_avg = statistics.mean(warm_times)

    # Multi-VM SharedRam CoW memory delta via /proc/<pid>/smaps_rollup
    cow_names: list[str] = []
    cow_rollups: list[dict[str, Any]] = []
    before_pids = set(list_qemu_pids().keys())
    try:
        for i in range(args.cow_vms):
            name = f"oskit-bench-cow-{os.getpid()}-{i}"
            cow_names.append(name)
            run_cmd(
                [str(oskit_bin), "run", "-d", "--name", name, image, "/bin/sh", "-c", "sleep 45"],
                env=env,
                timeout=60,
            )
        time.sleep(1.5)
        after_pids = list_qemu_pids()
        new_pids = sorted(pid for pid in after_pids if pid not in before_pids)
        for pid in new_pids:
            rollup = read_smaps_rollup(pid)
            if rollup:
                cow_rollups.append({"pid": pid, **{k: round(v / 1024.0, 2) for k, v in rollup.items()}})
        log(f"[boot] detected {len(cow_rollups)} concurrent QEMU VM(s) for SharedRam CoW check")
    finally:
        for name in cow_names:
            run_cmd([str(oskit_bin), "rm", "-f", name], env=env, timeout=30, check=False)

    ram_bins = find_ram_bin_modes(pathlib.Path(env["OSKIT_HOME"]))
    cold_ok = cold_p50 < args.cold_threshold_ms
    warm_ok = warm_p50 < args.warm_threshold_ms
    status = "PASS" if (cold_ok and warm_ok) else "FAIL"

    metrics: dict[str, Any] = {
        "cold_runs_ms": [round(x, 2) for x in cold_times],
        "cold_p50_ms": round(cold_p50, 2),
        "cold_threshold_ms": args.cold_threshold_ms,
        "warmup_ms": round(warmup_ms, 2),
        "warm_runs_ms": [round(x, 2) for x in warm_times],
        "warm_min_ms": round(warm_min, 2),
        "warm_p50_ms": round(warm_p50, 2),
        "warm_max_ms": round(warm_max, 2),
        "warm_avg_ms": round(warm_avg, 2),
        "warm_threshold_ms": args.warm_threshold_ms,
        "daemon_restore_ms": [round(x, 2) for x in restore_times],
        "cow_smaps_mib": cow_rollups,
        "ram_bins": ram_bins,
    }
    details: list[str] = [
        f"cold p50={cold_p50:.1f}ms (gate < {args.cold_threshold_ms:.0f}ms)",
        f"warm min/p50/max={warm_min:.1f}/{warm_p50:.1f}/{warm_max:.1f}ms (gate < {args.warm_threshold_ms:.0f}ms)",
    ]
    if cow_rollups:
        tot_pss = sum(r.get("Pss", 0.0) for r in cow_rollups)
        tot_dirty = sum(r.get("Private_Dirty", 0.0) for r in cow_rollups)
        tot_shared = sum(r.get("Shared_Clean", 0.0) for r in cow_rollups)
        details.append(
            f"CoW VMs={len(cow_rollups)} sum(Pss)={tot_pss:.1f}MiB "
            f"sum(Shared_Clean)={tot_shared:.1f}MiB sum(Private_Dirty)={tot_dirty:.1f}MiB"
        )
    if ram_bins:
        details.append(f"ram.bin files={len(ram_bins)} modes={[b['mode'] for b in ram_bins]}")
    return SuiteResult("boot", status, metrics=metrics, details=details)


def run_host_fio(fio_dir: pathlib.Path, size_mib: int, direct: int) -> dict[str, dict[str, float]]:
    fio_dir.mkdir(parents=True, exist_ok=True)
    seq_file = fio_dir / "seq.dat"
    rand_file = fio_dir / "rand.dat"
    rand_size = max(16, min(32, size_mib))
    profiles = {
        "seq_write": [
            "fio", "--name=seq_write", f"--filename={seq_file}", "--rw=write",
            "--bs=1M", "--iodepth=16", "--ioengine=libaio", f"--direct={direct}",
            f"--size={size_mib}M", "--output-format=json",
        ],
        "seq_read": [
            "fio", "--name=seq_read", f"--filename={seq_file}", "--rw=read",
            "--bs=1M", "--iodepth=16", "--ioengine=libaio", f"--direct={direct}",
            f"--size={size_mib}M", "--output-format=json",
        ],
        "rand4k_write_fsync": [
            "fio", "--name=rand4k_fsync", f"--filename={rand_file}", "--rw=randwrite",
            "--bs=4k", "--iodepth=1", "--fsync=1", "--ioengine=psync",
            f"--size={rand_size}M", "--runtime=10", "--output-format=json",
        ],
    }
    results: dict[str, dict[str, float]] = {}
    try:
        for key, cmd in profiles.items():
            proc, _ = run_cmd(cmd, timeout=120)
            results[key] = parse_fio_json(proc.stdout)
    finally:
        for f in (seq_file, rand_file):
            try:
                f.unlink()
            except OSError:
                pass
    return results


def build_guest_fio_script(target_dir: str, size_mib: int, direct: int) -> str:
    rand_size = max(16, min(32, size_mib))
    return (
        "set -e\n"
        "command -v fio >/dev/null 2>&1 || { echo 'FIO_MISSING'; exit 42; }\n"
        f"mkdir -p {target_dir}\n"
        f"SEQ={target_dir}/seq.dat; RAND={target_dir}/rand.dat\n"
        "echo '---SEQ_WRITE---'\n"
        f"fio --name=seq_write --filename=$SEQ --rw=write --bs=1M --iodepth=16 --ioengine=libaio --direct={direct} --size={size_mib}M --output-format=json\n"
        "echo '---SEQ_READ---'\n"
        f"fio --name=seq_read --filename=$SEQ --rw=read --bs=1M --iodepth=16 --ioengine=libaio --direct={direct} --size={size_mib}M --output-format=json\n"
        "echo '---RAND4K_FSYNC---'\n"
        f"fio --name=rand4k_fsync --filename=$RAND --rw=randwrite --bs=4k --iodepth=1 --fsync=1 --ioengine=psync --size={rand_size}M --runtime=10 --output-format=json\n"
        "rm -f $SEQ $RAND\n"
    )


def parse_guest_fio_bundle(stdout: str) -> dict[str, dict[str, float]]:
    sections = {
        "seq_write": "---SEQ_WRITE---",
        "seq_read": "---SEQ_READ---",
        "rand4k_write_fsync": "---RAND4K_FSYNC---",
    }
    ordered = list(sections.items())
    parsed: dict[str, dict[str, float]] = {}
    for idx, (key, marker) in enumerate(ordered):
        pos = stdout.find(marker)
        if pos < 0:
            raise BenchError(f"missing marker {marker} in guest fio output")
        start = pos + len(marker)
        end = stdout.find(ordered[idx + 1][1], start) if idx + 1 < len(ordered) else len(stdout)
        parsed[key] = parse_fio_json(stdout[start:end])
    return parsed


def format_fio_table(
    host: dict[str, dict[str, float]],
    l1: dict[str, dict[str, float]] | None,
    l2: dict[str, dict[str, float]] | None,
) -> list[str]:
    def pct(val: float, base: float) -> str:
        return f"{(val / base * 100.0):.1f}%" if base > 0 else "n/a"

    rows = [
        ("Seq Write (MiB/s)", "seq_write", "write_mib_s"),
        ("Seq Read  (MiB/s)", "seq_read", "read_mib_s"),
        ("4K RandW fsync IOPS", "rand4k_write_fsync", "write_iops"),
    ]
    lines = [
        f"{'METRIC':<22} {'HOST':>10} {'L1_EPH':>10} {'L1%':>7} {'L2_COW':>10} {'L2%':>7}",
        "-" * 72,
    ]
    for label, sec, field in rows:
        hv = host[sec][field]
        l1v = l1[sec][field] if l1 else None
        l2v = l2[sec][field] if l2 else None
        lines.append(
            f"{label:<22} {hv:>10.1f} "
            f"{(f'{l1v:.1f}' if l1v is not None else 'SKIP'):>10} "
            f"{(pct(l1v, hv) if l1v is not None else '-'):>7} "
            f"{(f'{l2v:.1f}' if l2v is not None else 'SKIP'):>10} "
            f"{(pct(l2v, hv) if l2v is not None else '-'):>7}"
        )
    return lines


def suite_fio(
    args: argparse.Namespace,
    env: dict[str, str],
    work_dir: pathlib.Path,
    oskit_bin: pathlib.Path,
) -> SuiteResult:
    if shutil.which("fio") is None:
        return SuiteResult("fio", "SKIP", details=["host fio binary not found"])

    fio_dir = work_dir / "fio-host"
    direct = 1
    try:
        host_res = run_host_fio(fio_dir, args.fio_size_mib, direct=1)
    except BenchError:
        log("[fio] host direct=1 failed (filesystem may disallow O_DIRECT); retrying direct=0")
        direct = 0
        host_res = run_host_fio(fio_dir, args.fio_size_mib, direct=0)

    if not args.base_image:
        return SuiteResult(
            "fio",
            "SKIP",
            metrics={"host": host_res, "direct": direct},
            details=["host fio completed; skipped guest fio (missing --base-image)"],
        )

    l1_res: dict[str, dict[str, float]] | None = None
    l2_res: dict[str, dict[str, float]] | None = None
    details: list[str] = []

    log("[fio] running guest L1 ephemeral fio benchmark")
    proc, _ = run_cmd(
        [
            str(oskit_bin), "run", "--rm", "--ephemeral", args.base_image,
            "/bin/sh", "-c", build_guest_fio_script("/var/tmp/fio-l1", args.fio_size_mib, direct),
        ],
        env=env,
        timeout=240,
        check=False,
    )
    if proc.returncode == 42 or "FIO_MISSING" in proc.stdout:
        details.append("guest image missing fio binary; skipped VM fio comparisons")
        return SuiteResult("fio", "SKIP", metrics={"host": host_res, "direct": direct}, details=details)
    if proc.returncode != 0:
        raise BenchError(f"guest L1 fio failed ({proc.returncode}): {proc.stderr[-600:]}")
    l1_res = parse_guest_fio_bundle(proc.stdout)

    vol_name = f"oskit-bench-fio-{os.getpid()}"
    log(f"[fio] running guest L2 :cow Named Block Volume ({vol_name}) fio benchmark")
    try:
        run_cmd([str(oskit_bin), "volume", "create", vol_name], env=env, timeout=60)
        proc, _ = run_cmd(
            [
                str(oskit_bin), "run", "--rm", "--ephemeral",
                "-v", f"{vol_name}:/bench:cow",
                args.base_image,
                "/bin/sh", "-c", build_guest_fio_script("/bench", args.fio_size_mib, direct),
            ],
            env=env,
            timeout=240,
        )
        l2_res = parse_guest_fio_bundle(proc.stdout)
    finally:
        run_cmd([str(oskit_bin), "volume", "rm", vol_name], env=env, timeout=30, check=False)

    table = format_fio_table(host_res, l1_res, l2_res)
    for line in table:
        log(f"[fio] {line}")
    details.extend(table)
    return SuiteResult(
        "fio",
        "PASS",
        metrics={"direct": direct, "host": host_res, "guest_l1_ephemeral": l1_res, "guest_l2_cow": l2_res},
        details=details,
    )


def build_compose_yaml(image: str, probe_port: int, nonce: str) -> str:
    resp_body = f"PEER_OK:{nonce}"
    return f"""services:
  peer:
    image: {image}
    command:
      - /bin/sh
      - -c
      - |
        if command -v busybox >/dev/null 2>&1 && busybox --list 2>/dev/null | grep -qx httpd; then
          mkdir -p /tmp/www && printf '%s' '{resp_body}' > /tmp/www/index.html
          exec busybox httpd -f -p 8080 -h /tmp/www
        else
          while true; do
            printf 'HTTP/1.1 200 OK\\r\\nContent-Length: {len(resp_body)}\\r\\nConnection: close\\r\\n\\r\\n{resp_body}' | nc -l -p 8080 >/dev/null 2>&1 || true
          done
        fi

  app:
    image: {image}
    depends_on:
      - peer
    command:
      - /bin/sh
      - -c
      - |
        set -e
        fetch() {{
          if command -v curl >/dev/null 2>&1; then curl -fsS --max-time 5 "$$1"
          elif command -v wget >/dev/null 2>&1; then wget -qO- -T 5 "$$1"
          else echo "NO_HTTP_CLIENT"; exit 1; fi
        }}
        i=0
        OUT=""
        while [ "$$i" -lt 30 ]; do
          if OUT=$$(fetch http://peer:8080/ 2>/dev/null) && echo "$$OUT" | grep -q "{resp_body}"; then
            echo "DNS_PEER_OK:$$OUT"
            break
          fi
          i=$$((i+1)); sleep 1
        done
        echo "$$OUT" | grep -q "{resp_body}"
        HOST_OUT=$$(fetch http://host.oskit.internal:{probe_port}/probe)
        echo "HOST_PROBE:$$HOST_OUT"
        echo "$$HOST_OUT" | grep -q "OSKIT_PROBE_OK:{nonce}"
        echo "COMPOSE_ALL_OK"
        sleep 20
"""


def suite_docker(
    args: argparse.Namespace,
    env: dict[str, str],
    work_dir: pathlib.Path,
    oskit_bin: pathlib.Path,
    docker_bin: pathlib.Path,
) -> SuiteResult:
    if not docker_bin.is_file():
        return SuiteResult("docker", "SKIP", details=[f"docker binary not found: {docker_bin}"])
    if not args.base_image:
        return SuiteResult("docker", "SKIP", details=["missing --base-image"])

    log("[docker] registering isolated oskit Docker context via `oskit setup`")
    setup_proc, _ = run_cmd([str(oskit_bin), "setup"], env=env, timeout=60, check=False)
    docker_base = [str(docker_bin), "--context", "oskit"]
    ctx_check, _ = run_cmd([str(docker_bin), "context", "inspect", "oskit"], env=env, timeout=15, check=False)
    if ctx_check.returncode != 0 and args.oskit_endpoint:
        run_cmd(
            [str(docker_bin), "context", "create", "oskit", "--docker", f"host={args.oskit_endpoint}"],
            env=env,
            timeout=15,
        )
    elif ctx_check.returncode != 0:
        raise BenchError(
            f"docker context `oskit` missing after `oskit setup` (rc={setup_proc.returncode}): {setup_proc.stderr}"
        )

    steps: list[str] = []
    run_cmd([*docker_base, "info"], env=env, timeout=30)
    steps.append("info")
    run_cmd([*docker_base, "images"], env=env, timeout=30)
    steps.append("images")

    p, _ = run_cmd([*docker_base, "run", "--rm", args.base_image, "echo", "hello-oskit"], env=env, timeout=90)
    if "hello-oskit" not in p.stdout:
        raise BenchError(f"docker run --rm unexpected output: {p.stdout!r}")
    steps.append("run --rm")

    cname = f"oskit-docker-test-{os.getpid()}"
    vname = f"oskit-vol-{os.getpid()}"
    nname = f"oskit-net-{os.getpid()}"
    cp_src = work_dir / "cp-in.bin"
    cp_dst = work_dir / "cp-out.bin"
    payload = secrets.token_bytes(64 * 1024)
    cp_src.write_bytes(payload)
    expected_sha = hashlib.sha256(payload).hexdigest()

    try:
        run_cmd([*docker_base, "run", "-d", "--name", cname, args.base_image, "sh", "-c", "echo STARTED; sleep 60"], env=env, timeout=90)
        p, _ = run_cmd([*docker_base, "exec", cname, "echo", "exec-ok"], env=env, timeout=30)
        if "exec-ok" not in p.stdout:
            raise BenchError(f"docker exec missing exec-ok: {p.stdout!r}")
        run_cmd([*docker_base, "cp", str(cp_src), f"{cname}:/tmp/cp-test.bin"], env=env, timeout=30)
        run_cmd([*docker_base, "cp", f"{cname}:/tmp/cp-test.bin", str(cp_dst)], env=env, timeout=30)
        actual_sha = hashlib.sha256(cp_dst.read_bytes()).hexdigest()
        if actual_sha != expected_sha:
            raise BenchError(f"docker cp checksum mismatch: {actual_sha} != {expected_sha}")
        logs_proc, _ = run_cmd([*docker_base, "logs", cname], env=env, timeout=30)
        if "STARTED" not in logs_proc.stdout + logs_proc.stderr:
            raise BenchError(f"docker logs missing STARTED: {logs_proc.stdout!r}")
        run_cmd([*docker_base, "stop", cname], env=env, timeout=30)
        run_cmd([*docker_base, "rm", cname], env=env, timeout=30)
        steps.append("run -d/exec/cp/logs/stop/rm")
    finally:
        run_cmd([*docker_base, "rm", "-f", cname], env=env, timeout=20, check=False)

    try:
        run_cmd([*docker_base, "volume", "create", vname], env=env, timeout=30)
        p, _ = run_cmd([*docker_base, "volume", "ls"], env=env, timeout=30)
        if vname not in p.stdout:
            raise BenchError(f"volume {vname} missing from volume ls")
        steps.append("volume create/ls")
    finally:
        run_cmd([*docker_base, "volume", "rm", vname], env=env, timeout=20, check=False)

    try:
        run_cmd([*docker_base, "network", "create", nname], env=env, timeout=30)
        p, _ = run_cmd([*docker_base, "network", "ls"], env=env, timeout=30)
        if nname not in p.stdout:
            raise BenchError(f"network {nname} missing from network ls")
        steps.append("network create/ls")
    finally:
        run_cmd([*docker_base, "network", "rm", nname], env=env, timeout=20, check=False)

    # Dual-service docker compose + host.oskit.internal probe
    nonce = secrets.token_hex(8)
    probe_srv, probe_port, probe_thread = start_http_probe_server(nonce)
    compose_dir = work_dir / "compose"
    compose_dir.mkdir(parents=True, exist_ok=True)
    compose_file = compose_dir / "compose.yaml"
    compose_file.write_text(build_compose_yaml(args.base_image, probe_port, nonce), "utf-8")
    compose_cmd = [*docker_base, "compose", "-f", str(compose_file)]
    try:
        run_cmd([*compose_cmd, "up", "-d"], env=env, cwd=compose_dir, timeout=180)
        deadline = time.monotonic() + 60.0
        ok = False
        last_logs = ""
        while time.monotonic() < deadline:
            lp, _ = run_cmd([*compose_cmd, "logs", "app"], env=env, cwd=compose_dir, timeout=20, check=False)
            last_logs = lp.stdout + lp.stderr
            if "COMPOSE_ALL_OK" in last_logs:
                ok = True
                break
            time.sleep(1.0)
        if not ok:
            raise BenchError(f"compose DNS/host probe did not succeed in time:\n{last_logs[-1000:]}")
        steps.append("compose up/dns/host.oskit.internal/down")
    finally:
        run_cmd([*compose_cmd, "down", "-v"], env=env, cwd=compose_dir, timeout=60, check=False)
        probe_srv.shutdown()
        probe_srv.server_close()
        probe_thread.join(timeout=5)

    return SuiteResult("docker", "PASS", metrics={"steps": steps}, details=steps)


def generate_oskitfile(base_image: str) -> str:
    return (
        f"FROM {base_image}\n"
        "RESOURCES cpus=2 memory=2G disk=20G\n"
        "COPY setup-ci.sh /opt/oskit-bench/setup-ci.sh\n"
        "RUN chmod +x /opt/oskit-bench/setup-ci.sh && /opt/oskit-bench/setup-ci.sh\n"
        "ENV OSKIT_BENCH_TOOLCHAIN=rk-linux-v1 \\\n"
        "    OSKIT_BENCH_LEVEL=ci\n"
        "WORKDIR /workspace/bench\n"
        "WARMUP SNAPSHOT\n"
    )


def suite_oci(
    args: argparse.Namespace,
    env: dict[str, str],
    work_dir: pathlib.Path,
    oskit_bin: pathlib.Path,
) -> tuple[SuiteResult, str | None, subprocess.Popen[str] | None, int | None]:
    if not args.base_image:
        return SuiteResult("oci", "SKIP", details=["missing --base-image"]), None, None, None

    reg_storage = work_dir / "local-registry"
    port_file = work_dir / "registry.port"
    if port_file.exists():
        port_file.unlink()
    reg_proc = subprocess.Popen(
        [
            sys.executable,
            str(REGISTRY_SCRIPT),
            "--host", "127.0.0.1",
            "--port", "0",
            "--port-file", str(port_file),
            "--storage-dir", str(reg_storage),
            "--quiet",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        reg_port = wait_for_port_file(port_file, reg_proc, timeout_s=10.0)
        wait_for_registry_ready(reg_port, timeout_s=10.0)
        reg_host = f"127.0.0.1:{reg_port}"
        tag = f"{reg_host}/ci/rk-linux:v1"
        log(f"[oci] local registry started at http://{reg_host}")

        run_cmd([str(oskit_bin), "registry", "insecure", "add", reg_host], env=env, timeout=30)

        build_ctx = work_dir / "oci-build"
        build_ctx.mkdir(parents=True, exist_ok=True)
        (build_ctx / "setup-ci.sh").write_text(
            "#!/bin/sh\nset -e\nmkdir -p /opt/oskit-bench /workspace/bench\n"
            "echo 'OSKIT_CI_IMAGE_READY' > /opt/oskit-bench/marker.txt\n",
            "utf-8",
        )
        (build_ctx / "OSKitfile").write_text(generate_oskitfile(args.base_image), "utf-8")

        _, build_ms = run_cmd(
            [str(oskit_bin), "build", "-t", tag, "-f", "OSKitfile", "."],
            env=env, cwd=build_ctx, timeout=600,
        )
        _, push_ms = run_cmd([str(oskit_bin), "push", tag], env=env, timeout=300)

        conn = http.client.HTTPConnection("127.0.0.1", reg_port, timeout=15)
        conn.request("GET", "/v2/ci/rk-linux/tags/list")
        resp = conn.getresponse()
        tags_body = json.loads(resp.read().decode("utf-8"))
        conn.close()
        if resp.status != 200 or "v1" not in tags_body.get("tags", []):
            raise BenchError(f"pushed tag v1 missing in local registry: {resp.status} {tags_body}")

        run_cmd([str(oskit_bin), "rmi", tag], env=env, timeout=60)
        _, pull_ms = run_cmd([str(oskit_bin), "pull", tag], env=env, timeout=300)
        _, warmup_ms = run_cmd([str(oskit_bin), "warmup", tag], env=env, timeout=180)
        verify_proc, warm_run_ms = run_cmd(
            [
                str(oskit_bin), "run", "--rm", tag,
                "/bin/sh", "-c",
                "echo PWD=$(pwd); echo ENV=$OSKIT_BENCH_TOOLCHAIN:$OSKIT_BENCH_LEVEL; cat /opt/oskit-bench/marker.txt",
            ],
            env=env,
            timeout=60,
        )
        out = verify_proc.stdout
        for expected in ("PWD=/workspace/bench", "ENV=rk-linux-v1:ci", "OSKIT_CI_IMAGE_READY"):
            if expected not in out:
                raise BenchError(f"OCI image verification missing {expected!r}: {out!r}")

        metrics = {
            "registry": reg_host,
            "image": tag,
            "build_ms": round(build_ms, 2),
            "push_ms": round(push_ms, 2),
            "pull_ms": round(pull_ms, 2),
            "warmup_ms": round(warmup_ms, 2),
            "warm_run_ms": round(warm_run_ms, 2),
        }
        details = [
            f"image={tag}",
            f"build={build_ms:.0f}ms push={push_ms:.0f}ms pull={pull_ms:.0f}ms warmup={warmup_ms:.0f}ms warm_run={warm_run_ms:.1f}ms",
        ]
        # Keep registry alive if runnerkit suite runs next; caller handles cleanup.
        return SuiteResult("oci", "PASS", metrics=metrics, details=details), tag, reg_proc, reg_port
    except Exception:
        terminate_proc(reg_proc, "local_oci_registry")
        raise


def generate_runnerkit_config(
    *,
    node_name: str,
    oskit_endpoint: str | None,
    rk_home: pathlib.Path,
    mock_gh_port: int,
    image: str,
    cpus: int,
    memory_mib: int,
) -> str:
    control_sock = rk_home / "run" / "control.sock"
    guest_script = (
        "set -e\n"
        'PAYLOAD="RK_L2_CACHE_PAYLOAD_OK"\n'
        'KEY="rk-bench-l2-key"\n'
        'VER="v1"\n'
        'BASE="${ACTIONS_CACHE_URL%/}"\n'
        'mkdir -p "$RUNNER_TOOL_CACHE"\n'
        'MARKER="$RUNNER_TOOL_CACHE/l1-marker.txt"\n'
        'if [ -f "$MARKER" ]; then echo "L1_HIT:$(cat "$MARKER")"; else echo "L1_WRITE"; echo "L1_OK" > "$MARKER"; fi\n'
        "if command -v python3 >/dev/null 2>&1; then\n"
        'python3 - "$BASE" "$KEY" "$VER" "$PAYLOAD" << \'PYEOF\'\n'
        "import json, sys, urllib.request\n"
        "base, key, ver, payload = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4].encode()\n"
        "url = f'{base}/_apis/artifactcache/caches?keys={key}&version={ver}'\n"
        "req = urllib.request.Request(url)\n"
        "with urllib.request.urlopen(req, timeout=10) as r:\n"
        "    if r.status == 200:\n"
        "        info = json.loads(r.read().decode())\n"
        "        with urllib.request.urlopen(info['archiveLocation'], timeout=10) as gr:\n"
        "            body = gr.read().decode()\n"
        "        print(f'L2_HIT:{body}')\n"
        "    else:\n"
        "        print('L2_MISS')\n"
        "        rr = urllib.request.Request(f'{base}/_apis/artifactcache/caches', data=json.dumps({'key': key, 'version': ver}).encode(), headers={'Content-Type': 'application/json'}, method='POST')\n"
        "        cid = json.loads(urllib.request.urlopen(rr, timeout=10).read().decode())['cacheId']\n"
        "        pr = urllib.request.Request(f'{base}/_apis/artifactcache/caches/{cid}', data=payload, headers={'Content-Type': 'application/octet-stream', 'Content-Range': f'bytes 0-{len(payload)-1}/*'}, method='PATCH')\n"
        "        urllib.request.urlopen(pr, timeout=10).read()\n"
        "        cr = urllib.request.Request(f'{base}/_apis/artifactcache/caches/{cid}', data=json.dumps({'size': len(payload)}).encode(), headers={'Content-Type': 'application/json'}, method='POST')\n"
        "        urllib.request.urlopen(cr, timeout=10).read()\n"
        "        print(f'L2_STORED:{cid}')\n"
        "PYEOF\n"
        "else\n"
        'FOUND=$(curl -sS -o "$RUNNER_TOOL_CACHE/.cache_get.json" -w "%{http_code}" "$BASE/_apis/artifactcache/caches?keys=$KEY&version=$VER")\n'
        'if [ "$FOUND" = "200" ]; then\n'
        '  URL=$(sed -n \'s/.*"archiveLocation":"\\([^"]*\\)".*/\\1/p\' "$RUNNER_TOOL_CACHE/.cache_get.json")\n'
        '  echo "L2_HIT:$(curl -fsS "$URL")"\n'
        "else\n"
        '  echo "L2_MISS"\n'
        '  RES=$(curl -fsS -X POST -H "Content-Type: application/json" -d "{\\"key\\":\\"$KEY\\",\\"version\\":\\"$VER\\"}" "$BASE/_apis/artifactcache/caches")\n'
        '  CID=$(echo "$RES" | sed -n \'s/.*"cacheId":\\([0-9]*\\).*/\\1/p\')\n'
        '  LEN=$(printf "%s" "$PAYLOAD" | wc -c)\n'
        "  END=$((LEN - 1))\n"
        '  curl -fsS -X PATCH -H "Content-Type: application/octet-stream" -H "Content-Range: bytes 0-${END}/*" --data-binary "$PAYLOAD" "$BASE/_apis/artifactcache/caches/${CID}"\n'
        '  curl -fsS -X POST -H "Content-Type: application/json" -d "{\\"size\\":${LEN}}" "$BASE/_apis/artifactcache/caches/${CID}"\n'
        '  echo "L2_STORED:$CID"\n'
        "fi\n"
        "fi\n"
        'echo "JIT_OK:$1"\n'
    )
    oskit_ep_line = f'oskit_endpoint = "{oskit_endpoint}"\n' if oskit_endpoint else ""
    escaped_script = json.dumps(guest_script)
    return (
        "[node]\n"
        f'name = "{node_name}"\n'
        f"{oskit_ep_line}"
        f"max_vcpus = {max(cpus, 4)}\n"
        f"max_memory_mib = {max(memory_mib * 2, 4096)}\n"
        "reserve_memory_mib = 512\n"
        "local_actions_cache_max_gb = 4\n"
        'cache_listen_addr = "0.0.0.0:0"\n'
        'cache_advertise_host = "host.oskit.internal"\n'
        f'control_addr = "unix://{control_sock}"\n'
        "\n"
        "[github]\n"
        'scope = "repos"\n'
        'repos = ["oskit-bench/ci-test"]\n'
        "poll_interval_secs = 1\n"
        "poll_concurrency = 2\n"
        "gh_cli = false\n"
        f'api_base_url = "http://127.0.0.1:{mock_gh_port}"\n'
        'token_env = "RUNNERKIT_TOKEN"\n'
        "\n"
        "[[pools]]\n"
        f'name = "linux-{HOST_RK_ARCH_LABEL}-bench"\n'
        'platform = "linux"\n'
        f'image = "{image}"\n'
        f'labels = ["self-hosted", "linux", "{HOST_RK_ARCH_LABEL}"]\n'
        f"cpus = {cpus}\n"
        f"memory_mib = {memory_mib}\n"
        "max_concurrency = 1\n"
        f'toolchain_volume = "rk-bench-toolchain-{os.getpid()}"\n'
        "toolchain_size_gb = 8\n"
        f'runner_cmd = ["/bin/sh", "-c", {escaped_script}, "_", "{{jit}}"]\n'
        "auto_warmup = true\n"
    )


def wait_for_rk_job(
    runnerkit_bin: pathlib.Path,
    rk_home: pathlib.Path,
    rk_cfg: pathlib.Path,
    env: dict[str, str],
    job_id: int,
    timeout_s: float = 180.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        proc, _ = run_cmd(
            [str(runnerkit_bin), "jobs", "--home", str(rk_home), "--config", str(rk_cfg), "--json"],
            env=env,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0:
            try:
                jobs = json.loads(proc.stdout)
                for j in jobs:
                    if j.get("job_id") == job_id:
                        kind = (j.get("state") or {}).get("kind")
                        if kind in ("completed", "failed"):
                            return j
            except json.JSONDecodeError:
                pass
        time.sleep(1.0)
    raise BenchError(f"timed out waiting for RunnerKit job {job_id}")


def suite_runnerkit(
    args: argparse.Namespace,
    env: dict[str, str],
    work_dir: pathlib.Path,
    runnerkit_bin: pathlib.Path | None,
    rk_image: str | None,
) -> SuiteResult:
    if runnerkit_bin is None or not runnerkit_bin.is_file():
        return SuiteResult("runnerkit", "SKIP", details=["runnerkit binary not found"])
    if not rk_image:
        return SuiteResult("runnerkit", "SKIP", details=["missing image (provide --base-image or run oci suite)"])

    rk_home = work_dir / "runnerkit-home"
    rk_home.mkdir(parents=True, exist_ok=True)
    rk_cfg = rk_home / "config.toml"
    node_name = f"oskit-bench-{os.getpid()}"

    gh_state = MockGitHubState("oskit-bench/ci-test", ["self-hosted", "linux", HOST_RK_ARCH_LABEL])
    gh_srv, gh_port, gh_thread = start_mock_github_server(gh_state)

    rk_cfg.write_text(
        generate_runnerkit_config(
            node_name=node_name,
            oskit_endpoint=args.oskit_endpoint,
            rk_home=rk_home,
            mock_gh_port=gh_port,
            image=rk_image,
            cpus=2,
            memory_mib=2048,
        ),
        "utf-8",
    )

    rk_env = dict(env)
    rk_env["RUNNERKIT_TOKEN"] = "bench-dummy-token"
    before_qemu = set(list_qemu_pids().keys())
    rk_proc = subprocess.Popen(
        [str(runnerkit_bin), "daemon", "--home", str(rk_home), "--config", str(rk_cfg)],
        env=rk_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        # Wait until control socket responds
        deadline = time.monotonic() + 120.0
        ready = False
        while time.monotonic() < deadline:
            if rk_proc.poll() is not None:
                out, err = rk_proc.communicate(timeout=2)
                raise BenchError(f"runnerkit daemon exited early ({rk_proc.returncode}): {out[-600:]} {err[-600:]}")
            st_proc, _ = run_cmd(
                [str(runnerkit_bin), "status", "--home", str(rk_home), "--config", str(rk_cfg), "--json"],
                env=rk_env,
                timeout=10,
                check=False,
            )
            if st_proc.returncode == 0:
                ready = True
                break
            time.sleep(0.5)
        if not ready:
            raise BenchError("runnerkit daemon control API did not become ready")

        # Job 1: cold L2 cache miss + store + L1 volume write
        gh_state.enqueue_job(run_id=101, job_id=1001, job_name="bench-job-1-cache-store")
        j1 = wait_for_rk_job(runnerkit_bin, rk_home, rk_cfg, rk_env, 1001, timeout_s=180)
        if (j1.get("state") or {}).get("kind") != "completed" or j1.get("exit_code") != 0:
            raise BenchError(f"RunnerKit job 1001 failed: {j1}")

        # Job 2: L2 cache hit + restore + L1 volume shared marker check
        gh_state.enqueue_job(run_id=102, job_id=1002, job_name="bench-job-2-cache-hit")
        j2 = wait_for_rk_job(runnerkit_bin, rk_home, rk_cfg, rk_env, 1002, timeout_s=180)
        if (j2.get("state") or {}).get("kind") != "completed" or j2.get("exit_code") != 0:
            raise BenchError(f"RunnerKit job 1002 failed: {j2}")

        st_proc, _ = run_cmd(
            [str(runnerkit_bin), "status", "--home", str(rk_home), "--config", str(rk_cfg), "--json"],
            env=rk_env,
            timeout=15,
        )
        status_json = json.loads(st_proc.stdout)
        cache = status_json.get("cache", {})
        if cache.get("bytes_stored", 0) <= 0 or cache.get("hits", 0) < 1 or cache.get("bytes_served", 0) <= 0:
            raise BenchError(f"L2 actions/cache did not record expected hit/store metrics: {cache}")

        l1_log, _ = run_cmd(
            [str(runnerkit_bin), "logs", "--home", str(rk_home), "--config", str(rk_cfg), "--job", "1001"],
            env=rk_env, timeout=15, check=False,
        )
        l2_log, _ = run_cmd(
            [str(runnerkit_bin), "logs", "--home", str(rk_home), "--config", str(rk_cfg), "--job", "1002"],
            env=rk_env, timeout=15, check=False,
        )
        if "L2_HIT" not in l2_log.stdout:
            raise BenchError(f"job 1002 log missing L2_HIT marker:\n{l2_log.stdout[-800:]}")
    finally:
        terminate_proc(rk_proc, "runnerkitd")
        gh_srv.shutdown()
        gh_srv.server_close()
        gh_thread.join(timeout=5)

    time.sleep(1.0)
    leaked_qemu = {pid: cmd for pid, cmd in list_qemu_pids().items() if pid not in before_qemu}
    if leaked_qemu:
        raise BenchError(f"residual QEMU processes detected after RunnerKit jobs: {leaked_qemu}")

    metrics = {
        "job_1001": {"vm_boot_ms": j1.get("vm_boot_ms"), "duration_ms": j1.get("duration_ms"), "exit_code": j1.get("exit_code")},
        "job_1002": {"vm_boot_ms": j2.get("vm_boot_ms"), "duration_ms": j2.get("duration_ms"), "exit_code": j2.get("exit_code")},
        "cache": cache,
        "residual_qemu_count": len(leaked_qemu),
        "job_1001_l2_miss": "L2_MISS" in l1_log.stdout,
        "job_1002_l2_hit": "L2_HIT" in l2_log.stdout,
        "job_1002_l1_hit": "L1_HIT" in l2_log.stdout,
    }
    details = [
        f"job 1001 boot={j1.get('vm_boot_ms')}ms dur={j1.get('duration_ms')}ms",
        f"job 1002 boot={j2.get('vm_boot_ms')}ms dur={j2.get('duration_ms')}ms",
        f"L2 cache hits={cache.get('hits')} misses={cache.get('misses')} stored={cache.get('bytes_stored')}B served={cache.get('bytes_served')}B",
        "residual QEMU processes: 0",
    ]
    return SuiteResult("runnerkit", "PASS", metrics=metrics, details=details)


def parse_suites(raw: str) -> list[str]:
    items = [s.strip().lower() for s in raw.split(",") if s.strip()]
    if not items or "all" in items:
        return list(ALL_SUITES)
    unknown = [s for s in items if s not in ALL_SUITES]
    if unknown:
        raise SystemExit(f"unknown suite(s): {unknown}; valid choices: all, {', '.join(ALL_SUITES)}")
    return items


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="OSKit & RunnerKit v2 E2E SLA Verification Driver")
    parser.add_argument("--oskit-bin", type=pathlib.Path, default=None, help="Path to oskit binary")
    parser.add_argument("--runnerkit-bin", type=pathlib.Path, default=None, help="Path to runnerkit binary")
    parser.add_argument("--docker-bin", type=pathlib.Path, default=pathlib.Path("/usr/bin/docker"))
    parser.add_argument("--work-dir", type=pathlib.Path, default=DEFAULT_WORK_DIR)
    parser.add_argument("--base-image", default="oskit/linux-base:24.04", help="Base Linux OSKit VM image reference for guest suites")
    parser.add_argument("--import-disk", type=pathlib.Path, default=DEFAULT_BASE_DIR / "base.raw", help="Optional local base.raw to import into isolated OSKIT_HOME")
    parser.add_argument("--import-kernel", type=pathlib.Path, default=DEFAULT_BASE_DIR / "vmlinuz", help="Optional local vmlinuz to import into isolated OSKIT_HOME")
    parser.add_argument("--oskit-endpoint", default=None, help="Optional oskitd endpoint (e.g. unix:///path/oskit.sock)")
    parser.add_argument("--suites", default="all", help="Comma-separated suites: all,boot,fio,docker,oci,runnerkit")
    parser.add_argument("--cold-runs", type=int, default=1)
    parser.add_argument("--warmup-runs", type=int, default=5)
    parser.add_argument("--cow-vms", type=int, default=2, help="Concurrent VMs for SharedRam CoW smaps measurement")
    parser.add_argument("--cold-threshold-ms", type=float, default=800.0)
    parser.add_argument("--warm-threshold-ms", type=float, default=400.0)
    parser.add_argument("--fio-size-mib", type=int, default=128)
    parser.add_argument("--json-out", type=pathlib.Path, default=None)
    parser.add_argument("--keep-workdir", action="store_true")
    parser.add_argument("--dry-run", action="store_true", help="Validate generated configs/scripts without booting VMs")
    return parser.parse_args()


def print_summary(results: list[SuiteResult]) -> None:
    print("\n=== OSKit / RunnerKit v2 Verification Summary ===")
    print(f"{'SUITE':<12} {'STATUS':<8} SUMMARY")
    print("-" * 80)
    for r in results:
        first_detail = r.details[0] if r.details else ""
        print(f"{r.name:<12} {r.status:<8} {first_detail}")
        for extra in r.details[1:]:
            print(f"{'':<12} {'':<8} {extra}")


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
        [WORKSPACE_ROOT / "RunnerKit" / "target" / "release" / "runnerkit", WORKSPACE_ROOT / "RunnerKit" / "target" / "debug" / "runnerkit"],
    )

    if args.dry_run:
        img = args.base_image or "127.0.0.1:5000/oskit/ubuntu:24.04"
        sample_rk = generate_runnerkit_config(
            node_name="dry-run-node",
            oskit_endpoint=args.oskit_endpoint,
            rk_home=work_dir / "runnerkit-home",
            mock_gh_port=18080,
            image=img,
            cpus=2,
            memory_mib=2048,
        )
        parsed_rk = tomllib.loads(sample_rk)
        assert parsed_rk["pools"][0]["image"] == img
        print(
            json.dumps(
                {
                    "mode": "dry-run",
                    "suites": suites,
                    "work_dir": str(work_dir),
                    "oskit_bin": str(oskit_bin) if oskit_bin else None,
                    "runnerkit_bin": str(runnerkit_bin) if runnerkit_bin else None,
                    "docker_bin": str(args.docker_bin),
                    "fio_available": shutil.which("fio") is not None,
                    "registry_script": str(REGISTRY_SCRIPT),
                    "oskitfile_bytes": len(generate_oskitfile(img)),
                    "compose_yaml_bytes": len(build_compose_yaml(img, 18081, "deadbeef")),
                    "runnerkit_config_bytes": len(sample_rk),
                    "runnerkit_config_valid_toml": True,
                },
                indent=2,
            )
        )
        if not args.keep_workdir and work_dir == DEFAULT_WORK_DIR.resolve():
            shutil.rmtree(work_dir, ignore_errors=True)
        return 0

    stop_requested = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_requested.set()
        raise KeyboardInterrupt()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    results: list[SuiteResult] = []
    reg_proc: subprocess.Popen[str] | None = None
    built_oci_tag: str | None = None

    try:
        if oskit_bin is None and any(s in suites for s in ("boot", "docker", "oci")):
            raise BenchError("oskit binary not found; build OSKit or pass --oskit-bin")

        if oskit_bin is not None and args.base_image and args.import_disk and args.import_disk.is_file():
            disk_str = str(args.import_disk).lower()
            import_arch = "arm64" if "arm64" in disk_str or "aarch64" in disk_str else (
                "amd64" if "amd64" in disk_str or "x86_64" in disk_str else HOST_OCI_ARCH
            )
            import_cmd = [
                str(oskit_bin),
                "image",
                "import-base",
                "--tag",
                args.base_image,
                "--disk",
                str(args.import_disk.resolve()),
                "--arch",
                import_arch,
            ]
            if args.import_kernel and args.import_kernel.is_file():
                import_cmd.extend(["--kernel", str(args.import_kernel.resolve())])
            log(f"[init] importing base image {args.base_image} from {args.import_disk}")
            run_cmd(import_cmd, env=env, timeout=180)

        for s in suites:
            if stop_requested.is_set():
                break
            try:
                if s == "boot":
                    assert oskit_bin is not None
                    results.append(suite_boot(args, env, oskit_bin))
                elif s == "fio":
                    if oskit_bin is None and args.base_image:
                        raise BenchError("oskit binary not found for guest fio")
                    results.append(suite_fio(args, env, work_dir, oskit_bin or pathlib.Path("oskit")))
                elif s == "docker":
                    assert oskit_bin is not None
                    results.append(suite_docker(args, env, work_dir, oskit_bin, args.docker_bin))
                elif s == "oci":
                    assert oskit_bin is not None
                    res, built_oci_tag, reg_proc, _ = suite_oci(args, env, work_dir, oskit_bin)
                    results.append(res)
                elif s == "runnerkit":
                    rk_image = built_oci_tag or args.base_image
                    results.append(suite_runnerkit(args, env, work_dir, runnerkit_bin, rk_image))
            except Exception as exc:
                log(f"[{s}] FAILED: {exc}")
                results.append(SuiteResult(s, "FAIL", details=[str(exc)]))
    finally:
        terminate_proc(reg_proc, "local_oci_registry")
        if oskit_bin is not None and oskit_bin.is_file():
            run_cmd([str(oskit_bin), "engine", "stop"], env=env, timeout=30, check=False)

    print_summary(results)
    report_path = args.json_out.resolve() if args.json_out else (work_dir / "report.json")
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
