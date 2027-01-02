//! OSKit Daemon control-plane, VMM snapshot integrity, and real KVM end-to-end
//! performance benchmarks (`#[ignore]`).
//!
//! Run in release mode:
//! ```bash
//! cargo test --release -p oskit --test perf_daemon_and_kvm -- --ignored --nocapture --test-threads=1
//! ```

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use bytes::Bytes;
use oskit::api_types::{LocalImageImportRequest, LocalImageImportResponse};
use oskit::daemon::filters::matches_pattern;
use oskit::daemon::logs::ContainerIoHub;
use oskit::daemon::statedb::{PersistedContainer, PersistedNetworkEndpoint, StateDb};
use oskit::daemon::{DaemonConfig, RunningDaemon};
use oskit::paths::OskitPaths;
use oskit_client::{
    ContainerConfig, ContainerCreateRequest, ContainerForkRequest, Endpoint, HostConfig,
    OskitClient, StandbyPoolSpec, StreamType, Transport, VolumeCreateRequest, WarmupRequest,
};
use oskit_image::{AndroidBootstrapOpts, bootstrap_android_image};
use oskit_vmm::{
    GuestPlatform, HostPlatform, SNAPSHOT_FORMAT_VERSION, SNAPSHOT_META_FILENAME,
    SnapshotBootRecord, SnapshotKey, SnapshotMetadata, VMSTATE_BIN_FILENAME, validate_snapshot_dir,
};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

const MIB: usize = 1024 * 1024;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve workspace root")
}

fn scratch_root() -> PathBuf {
    let dir = workspace_root().join(".tmp/scratch/perf-oskit");
    fs::create_dir_all(&dir).expect("create perf-oskit scratch dir");
    dir
}

fn results_dir() -> PathBuf {
    let dir = scratch_root().join("results");
    fs::create_dir_all(&dir).expect("create perf-oskit results dir");
    dir
}

struct WorkDir(PathBuf);

impl WorkDir {
    fn new(short_prefix: &str) -> Self {
        let tag = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let dir = scratch_root().join(format!("{short_prefix}-{tag}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create perf workdir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Stats {
    avg: f64,
    p50: f64,
    p95: f64,
    p99: f64,
    min: f64,
    max: f64,
}

fn compute_stats(samples: &[f64]) -> Stats {
    assert!(!samples.is_empty(), "samples must not be empty");
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let avg = s.iter().sum::<f64>() / s.len() as f64;
    let pct = |p: f64| -> f64 {
        let idx = (((s.len() - 1) as f64) * p).round() as usize;
        s[idx.min(s.len() - 1)]
    };
    Stats {
        avg,
        p50: pct(0.50),
        p95: pct(0.95),
        p99: pct(0.99),
        min: s[0],
        max: s[s.len() - 1],
    }
}

fn make_persisted_container(idx: usize) -> PersistedContainer {
    let id = format!("{idx:064x}");
    let name = format!("runner-prod-linux-worker-{idx:04}");
    let mut labels = HashMap::new();
    labels.insert("com.oskit.pool".to_string(), format!("pool-{}", idx % 8));
    labels.insert("com.oskit.env".to_string(), "benchmark".to_string());
    labels.insert("com.oskit.index".to_string(), idx.to_string());

    let mut networks = HashMap::new();
    networks.insert(
        "bridge".to_string(),
        PersistedNetworkEndpoint {
            network_id: "bridge-default-id".to_string(),
            network_name: "bridge".to_string(),
            endpoint_id: format!("ep-{idx:04}"),
            ip_address: format!("10.88.{}.{}", (idx / 250) + 1, (idx % 250) + 2),
            ip_prefix_len: 16,
            gateway: "10.88.0.1".to_string(),
            mac_address: format!("52:55:0a:58:{:02x}:{:02x}", (idx >> 8) & 0xff, idx & 0xff),
            aliases: vec![format!("svc-{idx:04}")],
        },
    );

    PersistedContainer {
        id,
        name,
        image: format!("ghcr.io/oskit/ubuntu:24.04-rev-{}", idx % 10),
        image_id: format!("sha256:{:064x}", idx % 10),
        platform: "linux/amd64".to_string(),
        command_display: "/bin/sh -c run-ci-job".to_string(),
        path: "/bin/sh".to_string(),
        args: vec!["-c".to_string(), "run-ci-job".to_string()],
        created_unix: 1_767_300_000 + idx as i64,
        created_rfc3339: "2027-01-02T00:00:00Z".to_string(),
        started_at: "2027-01-02T00:00:01Z".to_string(),
        finished_at: String::new(),
        status: if idx.is_multiple_of(3) {
            "running".to_string()
        } else {
            "exited".to_string()
        },
        exit_code: 0,
        error: String::new(),
        restart_count: 0,
        pid: Some(10_000 + idx as u32),
        process_start_token: Some("tok-123456".to_string()),
        boot_kind: Some("warm_snapshot".to_string()),
        vnc_endpoint: None,
        cpus: 2,
        memory_mib: 512,
        root_disk_size_bytes: Some(4 * 1024 * 1024 * 1024),
        ephemeral: false,
        auto_remove: false,
        config: ContainerConfig {
            hostname: Some(format!("host-{idx:04}")),
            image: Some(format!("ghcr.io/oskit/ubuntu:24.04-rev-{}", idx % 10)),
            env: Some(vec![
                "CI=true".to_string(),
                format!("RUNNER_INDEX={idx}"),
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            ]),
            labels: Some(labels),
            ..Default::default()
        },
        host_config: HostConfig {
            cpu_count: Some(2),
            memory: Some(512 * 1024 * 1024),
            ..Default::default()
        },
        mounts: Vec::new(),
        networks,
        active_ports: HashMap::new(),
        log_path: PathBuf::from(format!("/var/lib/oskit/containers/{idx:04}/console.log")),
        health: None,
    }
}

#[test]
#[ignore]
fn perf_control_plane_statedb_and_filters() {
    let work = WorkDir::new("ctl-db");
    let db_path = work.path().join("state.db");
    let db = StateDb::open(&db_path).expect("StateDb::open");

    let count = 500usize;
    let containers: Vec<PersistedContainer> = (0..count).map(make_persisted_container).collect();
    for c in &containers {
        db.put_container(c).expect("put_container");
    }

    // 1. 1000 x find_container(name) across early/middle/late entries.
    let mut find_us = Vec::with_capacity(1000);
    for i in 0..1000usize {
        let target = &containers[(i * 73) % count].name;
        let t0 = Instant::now();
        let found = db.find_container(target).expect("find_container");
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        assert!(found.is_some());
        find_us.push(elapsed_us);
    }
    let find_stats = compute_stats(&find_us);

    // 2. 1000 x container_name_exists (500 hits + 500 misses).
    let mut exists_us = Vec::with_capacity(1000);
    for i in 0..1000usize {
        let hit = i.is_multiple_of(2);
        let name = if hit {
            containers[(i * 37) % count].name.clone()
        } else {
            format!("nonexistent-container-name-{i:04}")
        };
        let t0 = Instant::now();
        let ok = db.container_name_exists(&name).expect("container_name_exists");
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        assert_eq!(ok, hit);
        exists_us.push(elapsed_us);
    }
    let exists_stats = compute_stats(&exists_us);

    // 3. 100 x list_containers().
    let mut list_ms = Vec::with_capacity(100);
    for _ in 0..100usize {
        let t0 = Instant::now();
        let all = db.list_containers().expect("list_containers");
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(all.len(), count);
        list_ms.push(elapsed_ms);
    }
    let list_stats = compute_stats(&list_ms);

    // 4. 50 x filter matching across 500 containers with 3 regex patterns.
    let patterns = [
        "^runner-prod-linux-worker-0[12][0-9]{2}$",
        "ubuntu:24\\.04-rev-[02468]$",
        "runner-.*-(worker|agent)-[0-9]+",
    ];
    let mut filter_ms = Vec::with_capacity(50);
    let mut last_matched = 0usize;
    for _ in 0..50usize {
        let t0 = Instant::now();
        let mut matched = 0usize;
        for c in &containers {
            if matches_pattern(&c.name, patterns[0])
                && matches_pattern(&c.image, patterns[1])
                && matches_pattern(&c.name, patterns[2])
            {
                matched += 1;
            }
        }
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        last_matched = matched;
        filter_ms.push(elapsed_ms);
    }
    assert!(last_matched > 0);
    let filter_stats = compute_stats(&filter_ms);

    eprintln!(
        "[perf_control_plane_statedb_and_filters (N=500)]\n  \
         find_container(name) x1000:      avg={:.1} us (p50={:.1}, p95={:.1}, p99={:.1})\n  \
         container_name_exists x1000:     avg={:.1} us (p50={:.1}, p95={:.1}, p99={:.1})\n  \
         list_containers x100:            avg={:.3} ms (p50={:.3}, p95={:.3}, p99={:.3})\n  \
         filters_500x3_regex x50:         avg={:.3} ms (p50={:.3}, p95={:.3}, p99={:.3}, matched={})",
        find_stats.avg,
        find_stats.p50,
        find_stats.p95,
        find_stats.p99,
        exists_stats.avg,
        exists_stats.p50,
        exists_stats.p95,
        exists_stats.p99,
        list_stats.avg,
        list_stats.p50,
        list_stats.p95,
        list_stats.p99,
        filter_stats.avg,
        filter_stats.p50,
        filter_stats.p95,
        filter_stats.p99,
        last_matched,
    );

    let json = serde_json::json!({
        "container_count": count,
        "find_container_name_1000_us": {
            "avg": find_stats.avg,
            "p50": find_stats.p50,
            "p95": find_stats.p95,
            "p99": find_stats.p99,
            "min": find_stats.min,
            "max": find_stats.max
        },
        "container_name_exists_1000_us": {
            "avg": exists_stats.avg,
            "p50": exists_stats.p50,
            "p95": exists_stats.p95,
            "p99": exists_stats.p99,
            "min": exists_stats.min,
            "max": exists_stats.max
        },
        "list_containers_100_ms": {
            "avg": list_stats.avg,
            "p50": list_stats.p50,
            "p95": list_stats.p95,
            "p99": list_stats.p99
        },
        "filters_500x3_regex_50_ms": {
            "matched": last_matched,
            "avg": filter_stats.avg,
            "p50": filter_stats.p50,
            "p95": filter_stats.p95,
            "p99": filter_stats.p99
        }
    });
    fs::write(
        results_dir().join("control_statedb_filters.json"),
        serde_json::to_string_pretty(&json).unwrap(),
    )
    .expect("write control_statedb_filters.json");
}

#[test]
#[ignore]
fn perf_logs_scan_max_seq() {
    let work = WorkDir::new("ctl-logs");
    let mux_path = work.path().join("console.mux");
    let console_path = work.path().join("console.log");
    File::create(&console_path).unwrap();

    // Build a realistic 32 MiB v2 `console.mux` file with ~65k frames (~512B payload each).
    let target_bytes = 32 * MIB;
    let payload_line = vec![b'A'; 512];
    let mut seq = 0u64;
    let mut written_bytes = 0usize;
    {
        let mut w = BufWriter::with_capacity(256 * 1024, File::create(&mux_path).unwrap());
        let base_ts: i64 = 1_767_300_000_000;
        while written_bytes < target_bytes {
            seq += 1;
            let mut hdr = [0u8; 24];
            hdr[0] = (StreamType::Stdout as u8) | 0x80; // V2_FLAG
            hdr[4..8].copy_from_slice(&(payload_line.len() as u32).to_be_bytes());
            hdr[8..16].copy_from_slice(&(base_ts + seq as i64).to_be_bytes());
            hdr[16..24].copy_from_slice(&seq.to_be_bytes());
            w.write_all(&hdr).unwrap();
            w.write_all(&payload_line).unwrap();
            written_bytes += hdr.len() + payload_line.len();
        }
        w.flush().unwrap();
    }
    let file_size = fs::metadata(&mux_path).unwrap().len();

    // Measure 5 rounds of `ContainerIoHub::new` (whose scan cost is dominated by `scan_max_seq`).
    let rounds = 5usize;
    let mut scan_ms = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let t0 = Instant::now();
        let hub = ContainerIoHub::new(work.path(), false, None).expect("ContainerIoHub::new");
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        scan_ms.push(elapsed_ms);
        drop(hub);
    }

    // Verify next_seq was accurately scanned from the 32 MiB file.
    {
        let hub = ContainerIoHub::new(work.path(), false, None).unwrap();
        let mut rx = hub.subscribe_output();
        hub.append_output(StreamType::Stdout, Bytes::from_static(b"check\n"));
        if let Ok(oskit::daemon::logs::LiveLogEvent::Frame(sf)) = rx.try_recv() {
            assert_eq!(sf.seq, seq + 1, "scan_max_seq must return exact max seq");
        } else {
            panic!("expected live log frame");
        }
    }

    let stats = compute_stats(&scan_ms);
    let avg_mb_s = (file_size as f64 / MIB as f64) / (stats.avg / 1000.0);

    eprintln!(
        "[perf_logs_scan_max_seq (32 MiB, frames={seq})]\n  \
         scan_max_seq x5: avg={:.2} ms (p50={:.2}, p95={:.2}), {:.1} MB/s",
        stats.avg, stats.p50, stats.p95, avg_mb_s
    );

    let json = serde_json::json!({
        "file_bytes": file_size,
        "frames": seq,
        "rounds": rounds,
        "avg_ms": stats.avg,
        "p50_ms": stats.p50,
        "p95_ms": stats.p95,
        "min_ms": stats.min,
        "max_ms": stats.max,
        "avg_mb_s": avg_mb_s
    });
    fs::write(
        results_dir().join("control_logs_scan.json"),
        serde_json::to_string_pretty(&json).unwrap(),
    )
    .expect("write control_logs_scan.json");
}

#[test]
#[ignore]
fn perf_vmm_snapshot_verify_128m() {
    let work = WorkDir::new("vmm-verify");
    let snap_dir = work.path().join("snap-128m");
    fs::create_dir_all(&snap_dir).unwrap();

    // Generate a 128 MiB vmstate.bin with valid SHA-256 in snapshot.meta.json.
    let vmstate_path = snap_dir.join(VMSTATE_BIN_FILENAME);
    let vmstate_bytes = (128 * MIB) as u64;
    let mut hasher = Sha256::new();
    {
        let mut w = BufWriter::with_capacity(MIB, File::create(&vmstate_path).unwrap());
        let mut block = vec![0u8; MIB];
        for i in 0..128u8 {
            block.fill(i.wrapping_mul(29).wrapping_add(1));
            w.write_all(&block).unwrap();
            hasher.update(&block);
        }
        w.flush().unwrap();
    }
    let vmstate_sha256 = hex::encode(hasher.finalize());

    let key = SnapshotKey::new(
        "perf-verify-128m",
        GuestPlatform::LinuxAmd64,
        2,
        512,
        "9.2.0",
    );
    let meta = SnapshotMetadata {
        fingerprint: key.fingerprint(),
        key: key.clone(),
        host_platform: HostPlatform::current().expect("HostPlatform::current"),
        accel_backend: "kvm".to_string(),
        root_disk_size_bytes: 4 * 1024 * 1024 * 1024,
        ram_bytes: 512 * 1024 * 1024,
        ram_allocated_bytes: 128 * 1024 * 1024,
        ram_punched_zero_bytes: 384 * 1024 * 1024,
        vmstate_bytes,
        boot_record: SnapshotBootRecord::None,
        full_vmstate: true,
        created_at_unix: 1_767_300_000,
        format_version: SNAPSHOT_FORMAT_VERSION,
        vmstate_sha256: Some(vmstate_sha256),
        vmstate_size: Some(vmstate_bytes),
    };
    fs::write(
        snap_dir.join(SNAPSHOT_META_FILENAME),
        serde_json::to_vec_pretty(&meta).unwrap(),
    )
    .unwrap();

    // 3 rounds of validate_snapshot_dir (which invokes verify_state_file_integrity).
    let rounds = 3usize;
    let mut verify_ms = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let t0 = Instant::now();
        let (_, loaded) = validate_snapshot_dir(&snap_dir, Some(&key))
            .expect("validate_snapshot_dir must succeed");
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(loaded.vmstate_bytes, vmstate_bytes);
        verify_ms.push(elapsed_ms);
    }
    let stats = compute_stats(&verify_ms);
    let avg_mb_s = 128.0 / (stats.avg / 1000.0);

    eprintln!(
        "[perf_vmm_snapshot_verify_128m]\n  \
         validate_snapshot_dir(128 MiB) x3: avg={:.2} ms (p50={:.2}, p95={:.2}), {:.1} MB/s",
        stats.avg, stats.p50, stats.p95, avg_mb_s
    );

    let json = serde_json::json!({
        "vmstate_bytes": vmstate_bytes,
        "rounds": rounds,
        "avg_ms": stats.avg,
        "p50_ms": stats.p50,
        "p95_ms": stats.p95,
        "min_ms": stats.min,
        "max_ms": stats.max,
        "avg_mb_s": avg_mb_s
    });
    fs::write(
        results_dir().join("vmm_snapshot_verify.json"),
        serde_json::to_string_pretty(&json).unwrap(),
    )
    .expect("write vmm_snapshot_verify.json");
}

// ---------------------------------------------------------------------------
// Real KVM End-to-End Benchmarks
// ---------------------------------------------------------------------------

async fn import_real_linux_base(paths: &OskitPaths, tag: &str) -> LocalImageImportResponse {
    let ws = workspace_root();
    let base_dir = ws.join(".tmp/base-linux-amd64");
    let base_raw = base_dir.join("base.raw");
    let vmlinuz = base_dir.join("vmlinuz");
    let custom_qemu = ws.join(".tmp/runtime/bin/oskit-qemu-x86_64");

    assert!(
        base_raw.is_file() && vmlinuz.is_file(),
        "missing real base Linux VM image at {}",
        base_dir.display()
    );
    assert!(
        custom_qemu.is_file(),
        "missing customized QEMU binary at {}",
        custom_qemu.display()
    );

    let endpoint = Endpoint::Unix(paths.unix_socket_path());
    let raw_transport = Transport::new(endpoint, "");
    let import_req = LocalImageImportRequest {
        tag: tag.to_string(),
        base_raw_path: base_raw.display().to_string(),
        kernel_path: Some(vmlinuz.display().to_string()),
        os: Some("linux".to_string()),
        arch: Some("amd64".to_string()),
        cpus: Some(2),
        memory_mib: Some(512),
        auto_warmup: false,
        ..Default::default()
    };
    let payload = serde_json::to_vec(&import_req).unwrap();
    let http = raw_transport
        .request(
            "POST",
            "/oskit/v1/images/import-local",
            &[("Content-Type", "application/json")],
            Some(&payload),
        )
        .await
        .expect("POST /oskit/v1/images/import-local");
    assert!(
        http.is_success(),
        "import-local failed with status {}",
        http.status
    );
    serde_json::from_slice(&http.read_all_bytes().await.unwrap()).unwrap()
}

fn resolve_static_linux_amd64_agent() -> PathBuf {
    let ws = workspace_root();
    let candidates = [
        ws.join(".tmp/runtime/agents/oskit-agent-linux-amd64"),
        ws.join("target/x86_64-unknown-linux-musl/release/oskit-agent"),
    ];
    for c in candidates {
        if c.is_file() {
            return c;
        }
    }
    panic!("missing static oskit-agent-linux-amd64 in .tmp/runtime/agents or target/");
}

fn build_minimal_busybox_rootfs(dst: &Path) {
    let ws = workspace_root();
    let alpine_rootfs = ws.join(".tmp/base-linux-amd64/rootfs");
    let busybox_src = alpine_rootfs.join("bin/busybox");
    let musl_src = alpine_rootfs.join("lib/ld-musl-x86_64.so.1");
    assert!(
        busybox_src.is_file() && musl_src.is_file(),
        "expected Alpine busybox + musl loader under {}",
        alpine_rootfs.display()
    );

    for sub in [
        "bin", "sbin", "usr/bin", "lib", "etc", "oskit", "dev", "proc", "sys", "tmp", "run", "data",
    ] {
        fs::create_dir_all(dst.join(sub)).unwrap();
    }

    let busybox_dst = dst.join("bin/busybox");
    fs::copy(&busybox_src, &busybox_dst).unwrap();
    fs::set_permissions(&busybox_dst, fs::Permissions::from_mode(0o755)).unwrap();

    let musl_dst = dst.join("lib/ld-musl-x86_64.so.1");
    fs::copy(&musl_src, &musl_dst).unwrap();
    fs::set_permissions(&musl_dst, fs::Permissions::from_mode(0o755)).unwrap();
    let _ = std::os::unix::fs::symlink(
        "ld-musl-x86_64.so.1",
        dst.join("lib/libc.musl-x86_64.so.1"),
    );

    for applet in [
        "sh", "ash", "cat", "echo", "mkdir", "mount", "umount", "ln", "ls", "hostname", "tr",
        "grep", "sleep", "sync", "uname", "nc", "ip", "ps", "kill", "rm", "cp", "mv", "touch",
        "chmod", "head", "tail", "wc", "stat", "printf", "test", "[", "true", "false",
    ] {
        let link = dst.join("bin").join(applet);
        let _ = std::os::unix::fs::symlink("busybox", link);
    }
    let _ = std::os::unix::fs::symlink("../../bin/busybox", dst.join("usr/bin/nc"));

    fs::write(dst.join("etc/passwd"), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
    fs::write(dst.join("etc/group"), "root:x:0:\n").unwrap();
    fs::write(dst.join("etc/hosts"), "127.0.0.1 localhost\n").unwrap();
}

fn read_pss_kib(pid: u32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Pss:") {
            let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kib);
        }
    }
    None
}

fn count_qemu_processes_matching(needle: &str) -> usize {
    let Ok(out) = Command::new("ps").args(["-eo", "args"]).output() else {
        return 0;
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains("oskit-qemu") && line.contains(needle))
        .count()
}

#[tokio::test]
#[ignore]
async fn perf_kvm_lifecycle_and_net_e2e() {
    // Keep base directory path short so Unix domain sockets stay well below 95 bytes.
    let work = WorkDir::new("k");
    let oskit_home = work.path().join("h");
    let paths = OskitPaths::from_root(oskit_home.clone());
    let daemon = RunningDaemon::start(DaemonConfig::from_paths(paths.clone(), None))
        .await
        .expect("start oskitd");
    let client = OskitClient::new(Endpoint::Unix(paths.unix_socket_path()));

    let linux_tag = "oskit/linux-perf:baseline";
    let _imported = import_real_linux_base(&paths, linux_tag).await;

    // -----------------------------------------------------------------------
    // 1. Linux KVM Cold Boot (3 rounds)
    // -----------------------------------------------------------------------
    let mut cold_ms = Vec::with_capacity(3);
    for r in 0..3usize {
        let c = client
            .create_container(
                Some(&format!("perf-cold-{r}")),
                None,
                &ContainerCreateRequest {
                    image: Some(linux_tag.to_string()),
                    host_config: Some(HostConfig {
                        cpu_count: Some(2),
                        memory: Some(512 * 1024 * 1024),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await
            .expect("create cold container");

        let t0 = Instant::now();
        client.start_container(&c.id).await.expect("start cold");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;

        let chk = client
            .exec_collect(&c.id, &["/bin/sh", "-c", "echo ok"], None, None)
            .await
            .expect("exec cold");
        assert_eq!(chk.exit_code, 0);
        cold_ms.push(ms);

        client.stop_container(&c.id, Some(10)).await.unwrap();
        client.remove_container(&c.id, true, false).await.unwrap();
    }
    let cold_stats = compute_stats(&cold_ms);
    eprintln!(
        "[perf_kvm] 1. Linux cold boot x3: avg={:.1} ms, p50={:.1} ms (samples={cold_ms:.1?})",
        cold_stats.avg, cold_stats.p50
    );

    // -----------------------------------------------------------------------
    // Warmup SharedRam snapshot for subsequent warm-boot / standby / concurrent tests
    // -----------------------------------------------------------------------
    let t_wu = Instant::now();
    let wu = client
        .warmup_snapshot(&WarmupRequest {
            image: linux_tag.to_string(),
            cpus: Some(2),
            memory_mib: Some(512),
            force: true,
        })
        .await
        .expect("warmup linux snapshot");
    let warmup_capture_ms = t_wu.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[perf_kvm] Warmup snapshot captured in {:.1} ms (size={} bytes)",
        warmup_capture_ms, wu.size_bytes
    );

    // -----------------------------------------------------------------------
    // 2. SharedRam Warm Boot without volume (5 rounds)
    // -----------------------------------------------------------------------
    let mut warm_ms = Vec::with_capacity(5);
    for r in 0..5usize {
        let c = client
            .create_container(
                Some(&format!("perf-warm-{r}")),
                None,
                &ContainerCreateRequest {
                    image: Some(linux_tag.to_string()),
                    host_config: Some(HostConfig {
                        cpu_count: Some(2),
                        memory: Some(512 * 1024 * 1024),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await
            .expect("create warm container");

        let t0 = Instant::now();
        client.start_container(&c.id).await.expect("start warm");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;

        let insp = client.inspect_container(&c.id).await.unwrap();
        let boot_kind = insp
            .extra
            .get("OskitBootKind")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert_eq!(boot_kind, "warm_snapshot", "expected warm_snapshot");

        let chk = client
            .exec_collect(&c.id, &["/bin/sh", "-c", "echo ok"], None, None)
            .await
            .expect("exec warm");
        assert_eq!(chk.exit_code, 0);
        warm_ms.push(ms);

        client.stop_container(&c.id, Some(10)).await.unwrap();
        client.remove_container(&c.id, true, false).await.unwrap();
    }
    let warm_stats = compute_stats(&warm_ms);
    eprintln!(
        "[perf_kvm] 2. SharedRam warm boot (no vol) x5: avg={:.1} ms, p50={:.1} ms (samples={warm_ms:.1?})",
        warm_stats.avg, warm_stats.p50
    );

    // -----------------------------------------------------------------------
    // 3. SharedRam Warm Boot with 1 L2 Block Volume (5 rounds)
    // -----------------------------------------------------------------------
    client
        .create_volume(&VolumeCreateRequest::oskit_block(
            "perf-l2-vol",
            "64M",
            "rw",
            "raw",
        ))
        .await
        .expect("create L2 volume");

    let mut warm_vol_ms = Vec::with_capacity(5);
    for r in 0..5usize {
        let c = client
            .create_container(
                Some(&format!("perf-warm-vol-{r}")),
                None,
                &ContainerCreateRequest {
                    image: Some(linux_tag.to_string()),
                    host_config: Some(HostConfig {
                        cpu_count: Some(2),
                        memory: Some(512 * 1024 * 1024),
                        binds: Some(vec!["perf-l2-vol:/mnt/data:rw".to_string()]),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await
            .expect("create warm-vol container");

        let t0 = Instant::now();
        client.start_container(&c.id).await.expect("start warm-vol");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;

        let insp = client.inspect_container(&c.id).await.unwrap();
        let boot_kind = insp
            .extra
            .get("OskitBootKind")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert_eq!(boot_kind, "warm_snapshot");

        let chk = client
            .exec_collect(&c.id, &["/bin/sh", "-c", "test -d /mnt/data && echo ok"], None, None)
            .await
            .expect("exec warm-vol");
        assert_eq!(chk.exit_code, 0);
        warm_vol_ms.push(ms);

        client.stop_container(&c.id, Some(10)).await.unwrap();
        client.remove_container(&c.id, true, false).await.unwrap();
    }
    let warm_vol_stats = compute_stats(&warm_vol_ms);
    eprintln!(
        "[perf_kvm] 3. SharedRam warm boot (with L2 vol) x5: avg={:.1} ms, p50={:.1} ms (samples={warm_vol_ms:.1?})",
        warm_vol_stats.avg, warm_vol_stats.p50
    );

    // -----------------------------------------------------------------------
    // 4. Standby Hot Pool Activation (3 rounds)
    // -----------------------------------------------------------------------
    client
        .set_standby_pool(&StandbyPoolSpec {
            image: linux_tag.to_string(),
            count: 2,
            cpus: Some(2),
            memory_mib: Some(512),
            mem_merge: false,
        })
        .await
        .expect("set standby pool");

    let mut standby_ms = Vec::with_capacity(3);
    for r in 0..3usize {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let pools = client.list_standby_pools().await.unwrap();
            if pools.iter().any(|p| p.ready_count >= 1) {
                break;
            }
            assert!(Instant::now() < deadline, "standby pool refill timed out");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let c = client
            .create_container(
                Some(&format!("perf-standby-{r}")),
                None,
                &ContainerCreateRequest {
                    image: Some(linux_tag.to_string()),
                    host_config: Some(HostConfig {
                        cpu_count: Some(2),
                        memory: Some(512 * 1024 * 1024),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await
            .expect("create standby container");

        let t0 = Instant::now();
        client.start_container(&c.id).await.expect("start standby");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;

        let chk = client
            .exec_collect(&c.id, &["/bin/sh", "-c", "echo ok"], None, None)
            .await
            .expect("exec standby");
        assert_eq!(chk.exit_code, 0);
        standby_ms.push(ms);

        client.stop_container(&c.id, Some(10)).await.unwrap();
        client.remove_container(&c.id, true, false).await.unwrap();
    }
    let pools_after = client.list_standby_pools().await.unwrap();
    let standby_hits = pools_after.first().map(|p| p.hits).unwrap_or(0);
    assert_eq!(standby_hits, 3, "expected 3 standby pool hits");
    client
        .set_standby_pool(&StandbyPoolSpec {
            image: linux_tag.to_string(),
            count: 0,
            cpus: Some(2),
            memory_mib: Some(512),
            mem_merge: false,
        })
        .await
        .expect("clear standby pool");
    let standby_stats = compute_stats(&standby_ms);
    eprintln!(
        "[perf_kvm] 4. Standby pool activation x3: avg={:.1} ms, p50={:.1} ms (hits={standby_hits}, samples={standby_ms:.1?})",
        standby_stats.avg, standby_stats.p50
    );

    // -----------------------------------------------------------------------
    // 5. LiveFork 1 -> 2
    // -----------------------------------------------------------------------
    let mut fork_labels = HashMap::new();
    fork_labels.insert("io.oskit.forkable".to_string(), "true".to_string());
    let src = client
        .create_container(
            Some("perf-livefork-src"),
            None,
            &ContainerCreateRequest {
                image: Some(linux_tag.to_string()),
                labels: Some(fork_labels),
                host_config: Some(HostConfig {
                    cpu_count: Some(2),
                    memory: Some(512 * 1024 * 1024),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("create forkable src");
    client.start_container(&src.id).await.unwrap();
    let seed = client
        .exec_collect(
            &src.id,
            &[
                "/bin/sh",
                "-c",
                "mkdir -p /run/pf && dd if=/dev/urandom of=/run/pf/ram.bin bs=1M count=8 2>/dev/null && echo ok",
            ],
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(seed.exit_code, 0);

    let fork_resp = client
        .fork_container(
            &src.id,
            &ContainerForkRequest {
                name: Some("perf-lf-child".to_string()),
                count: Some(2),
                live: true,
                start: true,
                ..Default::default()
            },
        )
        .await
        .expect("live fork 1->2");
    let livefork_capture_ms = fork_resp.capture_ms.unwrap_or(0);
    let livefork_total_ms = fork_resp.total_ms;
    let livefork_child_boot_ms: Vec<u64> = fork_resp
        .containers
        .iter()
        .map(|c| c.boot_ms.unwrap_or(0))
        .collect();

    for c in &fork_resp.containers {
        let chk = client
            .exec_collect(&c.id, &["/bin/sh", "-c", "test -f /run/pf/ram.bin"], None, None)
            .await
            .unwrap();
        assert_eq!(chk.exit_code, 0);
        client.stop_container(&c.id, Some(10)).await.unwrap();
        client.remove_container(&c.id, true, false).await.unwrap();
    }
    client.stop_container(&src.id, Some(10)).await.unwrap();
    client.remove_container(&src.id, true, false).await.unwrap();
    eprintln!(
        "[perf_kvm] 5. LiveFork 1->2: capture_ms={livefork_capture_ms}, total_ms={livefork_total_ms}, child_boot_ms={livefork_child_boot_ms:?}"
    );

    // -----------------------------------------------------------------------
    // 6. 4 Concurrent Same-Image VMs: Total Boot Time + Sum PSS (mem_merge=false vs true)
    // -----------------------------------------------------------------------
    let ksm_run_value = fs::read_to_string("/sys/kernel/mm/ksm/run")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unavailable".to_string());

    let run_4_concurrent = async |mem_merge: bool, tag_suffix: &str| -> (f64, u64, Vec<u64>) {
        let mut ids = Vec::with_capacity(4);
        for i in 0..4usize {
            let mut labels = HashMap::new();
            if mem_merge {
                labels.insert("io.oskit.mem_merge".to_string(), "true".to_string());
            }
            let c = client
                .create_container(
                    Some(&format!("perf-4c-{tag_suffix}-{i}")),
                    None,
                    &ContainerCreateRequest {
                        image: Some(linux_tag.to_string()),
                        labels: if labels.is_empty() { None } else { Some(labels) },
                        host_config: Some(HostConfig {
                            cpu_count: Some(2),
                            memory: Some(512 * 1024 * 1024),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                )
                .await
                .expect("create 4c container");
            ids.push(c.id);
        }

        let t0 = Instant::now();
        let mut start_tasks = Vec::with_capacity(4);
        for id in &ids {
            let cli = OskitClient::new(Endpoint::Unix(paths.unix_socket_path()));
            let cid = id.clone();
            start_tasks.push(tokio::spawn(async move {
                cli.start_container(&cid).await.expect("start 4c");
            }));
        }
        for t in start_tasks {
            t.await.unwrap();
        }
        let total_boot_ms = t0.elapsed().as_secs_f64() * 1000.0;

        // Touch a small workload and settle briefly so PSS reflects active guests.
        for id in &ids {
            let _ = client
                .exec_collect(id, &["/bin/sh", "-c", "true"], None, None)
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_secs(if mem_merge { 3 } else { 1 })).await;

        let mut pss_list = Vec::with_capacity(4);
        for id in &ids {
            let insp = client.inspect_container(id).await.unwrap();
            let pid = insp.state.map(|s| s.pid).unwrap_or(0) as u32;
            let pss_kib = if pid > 0 {
                read_pss_kib(pid).unwrap_or(0)
            } else {
                0
            };
            pss_list.push(pss_kib);
        }
        let sum_pss_kib: u64 = pss_list.iter().sum();

        for id in &ids {
            client.stop_container(id, Some(10)).await.unwrap();
            client.remove_container(id, true, false).await.unwrap();
        }
        (total_boot_ms, sum_pss_kib, pss_list)
    };

    let (conc4_nomerge_ms, conc4_nomerge_pss_kib, conc4_nomerge_each) =
        run_4_concurrent(false, "nomerge").await;
    let (conc4_merge_ms, conc4_merge_pss_kib, conc4_merge_each) =
        run_4_concurrent(true, "merge").await;
    eprintln!(
        "[perf_kvm] 6. 4x concurrent boot: mem_merge=false => {:.1} ms, total_pss={:.1} MiB ({conc4_nomerge_each:?} KiB); \
         mem_merge=true => {:.1} ms, total_pss={:.1} MiB ({conc4_merge_each:?} KiB, host ksm/run={ksm_run_value})",
        conc4_nomerge_ms,
        conc4_nomerge_pss_kib as f64 / 1024.0,
        conc4_merge_ms,
        conc4_merge_pss_kib as f64 / 1024.0,
    );

    // -----------------------------------------------------------------------
    // 7. Android `mobile` Kernel Cold Boot & Warm Restore
    // -----------------------------------------------------------------------
    let mobile_kernel = workspace_root().join(".tmp/runtime/share/kernels/oskit-vmlinuz-mobile-x86_64");
    assert!(
        mobile_kernel.is_file(),
        "missing mobile kernel at {}",
        mobile_kernel.display()
    );
    let agent_bin = resolve_static_linux_amd64_agent();
    let android_rootfs = work.path().join("android-rootfs");
    build_minimal_busybox_rootfs(&android_rootfs);
    let android_tag = "oskit/android-perf:baseline";
    let mut aopts = AndroidBootstrapOpts::new("amd64", android_tag, &agent_bin);
    aopts.rootfs_dir = Some(android_rootfs.clone());
    aopts.disk_size_bytes = 512 * 1024 * 1024;
    bootstrap_android_image(&daemon.engine.image_db, &aopts).expect("bootstrap_android_image");

    let ac_cold = client
        .create_container(
            Some("perf-android-cold"),
            None,
            &ContainerCreateRequest {
                image: Some(android_tag.to_string()),
                host_config: Some(HostConfig {
                    cpu_count: Some(2),
                    memory: Some(512 * 1024 * 1024),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("create android-cold");
    let t_ac = Instant::now();
    client
        .start_container(&ac_cold.id)
        .await
        .expect("start android-cold");
    let android_cold_ms = t_ac.elapsed().as_secs_f64() * 1000.0;
    let achk = client
        .exec_collect(&ac_cold.id, &["/bin/sh", "-c", "test -e /dev/binder && echo ok"], None, None)
        .await
        .unwrap();
    assert_eq!(achk.exit_code, 0);
    client.stop_container(&ac_cold.id, Some(10)).await.unwrap();
    client.remove_container(&ac_cold.id, true, false).await.unwrap();

    client
        .warmup_snapshot(&WarmupRequest {
            image: android_tag.to_string(),
            cpus: Some(2),
            memory_mib: Some(512),
            force: true,
        })
        .await
        .expect("warmup android snapshot");

    let mut android_warm_ms = Vec::with_capacity(3);
    for r in 0..3usize {
        let aw = client
            .create_container(
                Some(&format!("perf-android-warm-{r}")),
                None,
                &ContainerCreateRequest {
                    image: Some(android_tag.to_string()),
                    host_config: Some(HostConfig {
                        cpu_count: Some(2),
                        memory: Some(512 * 1024 * 1024),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await
            .expect("create android-warm");
        let t0 = Instant::now();
        client.start_container(&aw.id).await.expect("start android-warm");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        let insp = client.inspect_container(&aw.id).await.unwrap();
        let boot_kind = insp
            .extra
            .get("OskitBootKind")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert_eq!(boot_kind, "warm_snapshot");
        android_warm_ms.push(ms);
        client.stop_container(&aw.id, Some(10)).await.unwrap();
        client.remove_container(&aw.id, true, false).await.unwrap();
    }
    let android_warm_stats = compute_stats(&android_warm_ms);
    eprintln!(
        "[perf_kvm] 7. Android mobile kernel: cold={:.1} ms, warm x3 avg={:.1} ms (p50={:.1} ms)",
        android_cold_ms, android_warm_stats.avg, android_warm_stats.p50
    );

    // -----------------------------------------------------------------------
    // 8. Real Guest <-> Host 16 MiB TCP Throughput via VirtualNetwork + GatewayStack
    // -----------------------------------------------------------------------
    let xfer_bytes = 16 * MIB;
    let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind host throughput server");
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let srv_task = tokio::spawn(async move {
        let block = vec![0x6bu8; 256 * 1024];
        loop {
            let Ok((mut sock, _)) = tcp_listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
            let b = block.clone();
            tokio::spawn(async move {
                let mut rem = xfer_bytes;
                while rem > 0 {
                    let step = rem.min(b.len());
                    if sock.write_all(&b[..step]).await.is_err() {
                        return;
                    }
                    rem -= step;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let net_c = client
        .create_container(
            Some("perf-guest-net"),
            None,
            &ContainerCreateRequest {
                image: Some(linux_tag.to_string()),
                host_config: Some(HostConfig {
                    cpu_count: Some(2),
                    memory: Some(512 * 1024 * 1024),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("create perf-guest-net");
    client.start_container(&net_c.id).await.unwrap();

    // Warm up ARP/DHCP inside guest once.
    let _ = client
        .exec_collect(
            &net_c.id,
            &[
                "/bin/sh",
                "-c",
                &format!("busybox nc 10.88.0.2 {tcp_port} | wc -c"),
            ],
            None,
            None,
        )
        .await
        .expect("warmup guest tcp");

    let mut guest_tcp_mb_s = Vec::with_capacity(3);
    let mut guest_tcp_ms = Vec::with_capacity(3);
    for _ in 0..3usize {
        let t0 = Instant::now();
        let out = client
            .exec_collect(
                &net_c.id,
                &[
                    "/bin/sh",
                    "-c",
                    &format!("busybox nc 10.88.0.2 {tcp_port} | wc -c"),
                ],
                None,
                None,
            )
            .await
            .expect("guest 16 MiB tcp download");
        let elapsed = t0.elapsed();
        assert_eq!(out.exit_code, 0, "stderr={}", out.stderr_lossy());
        let got: usize = out
            .stdout_lossy()
            .trim()
            .parse()
            .unwrap_or_else(|e| panic!("unexpected wc -c output `{}`: {e}", out.stdout_lossy()));
        assert_eq!(got, xfer_bytes, "expected exact 16 MiB transfer");
        guest_tcp_ms.push(elapsed.as_secs_f64() * 1000.0);
        guest_tcp_mb_s.push(16.0 / elapsed.as_secs_f64());
    }
    let guest_tcp_mb_stats = compute_stats(&guest_tcp_mb_s);
    let guest_tcp_ms_stats = compute_stats(&guest_tcp_ms);
    eprintln!(
        "[perf_kvm] 8. Guest<->Host 16 MiB TCP x3: avg={:.1} MB/s (p50={:.1} MB/s, avg={:.1} ms)",
        guest_tcp_mb_stats.avg, guest_tcp_mb_stats.p50, guest_tcp_ms_stats.avg
    );

    srv_task.abort();
    client.stop_container(&net_c.id, Some(10)).await.unwrap();
    client.remove_container(&net_c.id, true, false).await.unwrap();

    // Shutdown daemon & assert zero residual QEMU processes.
    let needle = oskit_home.display().to_string();
    daemon.shutdown().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        count_qemu_processes_matching(&needle),
        0,
        "residual QEMU processes left after perf_kvm_lifecycle_and_net_e2e"
    );

    let json = serde_json::json!({
        "linux_cold_boot_ms": {
            "rounds": 3,
            "avg": cold_stats.avg,
            "p50": cold_stats.p50,
            "p95": cold_stats.p95,
            "samples": cold_ms
        },
        "linux_warmup_capture_ms": warmup_capture_ms,
        "linux_warm_boot_no_vol_ms": {
            "rounds": 5,
            "avg": warm_stats.avg,
            "p50": warm_stats.p50,
            "p95": warm_stats.p95,
            "samples": warm_ms
        },
        "linux_warm_boot_with_l2_vol_ms": {
            "rounds": 5,
            "avg": warm_vol_stats.avg,
            "p50": warm_vol_stats.p50,
            "p95": warm_vol_stats.p95,
            "samples": warm_vol_ms
        },
        "standby_activate_ms": {
            "rounds": 3,
            "hits": standby_hits,
            "avg": standby_stats.avg,
            "p50": standby_stats.p50,
            "p95": standby_stats.p95,
            "samples": standby_ms
        },
        "live_fork_1_to_2": {
            "capture_ms": livefork_capture_ms,
            "total_ms": livefork_total_ms,
            "child_boot_ms": livefork_child_boot_ms
        },
        "concurrent_4_same_image": {
            "host_ksm_run": ksm_run_value,
            "mem_merge_false": {
                "total_boot_ms": conc4_nomerge_ms,
                "total_pss_kib": conc4_nomerge_pss_kib,
                "total_pss_mib": conc4_nomerge_pss_kib as f64 / 1024.0,
                "each_pss_kib": conc4_nomerge_each
            },
            "mem_merge_true": {
                "total_boot_ms": conc4_merge_ms,
                "total_pss_kib": conc4_merge_pss_kib,
                "total_pss_mib": conc4_merge_pss_kib as f64 / 1024.0,
                "each_pss_kib": conc4_merge_each
            }
        },
        "android_mobile_kernel": {
            "cold_boot_ms": android_cold_ms,
            "warm_boot_ms": {
                "rounds": 3,
                "avg": android_warm_stats.avg,
                "p50": android_warm_stats.p50,
                "p95": android_warm_stats.p95,
                "samples": android_warm_ms
            }
        },
        "guest_host_tcp_16m": {
            "transfer_bytes": xfer_bytes,
            "rounds": 3,
            "avg_mb_s": guest_tcp_mb_stats.avg,
            "p50_mb_s": guest_tcp_mb_stats.p50,
            "p95_mb_s": guest_tcp_mb_stats.p95,
            "avg_ms": guest_tcp_ms_stats.avg,
            "p50_ms": guest_tcp_ms_stats.p50,
            "samples_mb_s": guest_tcp_mb_s
        }
    });
    fs::write(
        results_dir().join("kvm_lifecycle_and_net.json"),
        serde_json::to_string_pretty(&json).unwrap(),
    )
    .expect("write kvm_lifecycle_and_net.json");
}
