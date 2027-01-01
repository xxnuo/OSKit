//! Real KVM end-to-end tests for Stage 2A:
//! 1. `oskit fork` cold fork (`--count 2`): disk isolation & source deletion independence.
//! 2. `oskit fork --live` (`--count 2`): real KVM live RAM (tmpfs) + disk inheritance, source
//!    continuity, distinct hostnames, sibling isolation, and zero fork-dir/QEMU residue.
//! 3. `oskit standby` pre-warmed paused standby VM pool: readiness, hit counter `+1`, background
//!    refill, and zero residual QEMU processes after pool removal / daemon shutdown.
//! 4. `pull`/`commit`/`build` `--flatten`, `run`/`create` `--forkable`/`--mem-merge`,
//!    `daemon --max-concurrent-boots`, and CLI help / completions checks.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use oskit::api_types::{LocalImageImportRequest, LocalImageImportResponse};
use oskit::daemon::{DaemonConfig, RunningDaemon};
use oskit::paths::OskitPaths;
use oskit_client::{
    ClientError, ContainerCreateRequest, ContainerForkRequest, Endpoint, HostConfig, OskitClient,
    StandbyPoolSpec, Transport,
};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve OSKit workspace root")
}

fn isolated_test_dir(name: &str) -> PathBuf {
    let dir = workspace_root()
        .join(".tmp/test-oskit")
        .join(name)
        .join(format!("{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create isolated .tmp/test-oskit dir");
    dir
}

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

fn count_qemu_processes_matching(needle: &str) -> usize {
    let Ok(out) = Command::new("ps").args(["-eo", "args"]).output() else {
        return 0;
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains("oskit-qemu") && line.contains(needle))
        .count()
}

#[test]
fn cli_help_and_completions_expose_fork_standby_flatten_and_flags() {
    let oskit_bin = env!("CARGO_BIN_EXE_oskit");

    let cases: &[(&[&str], &[&str])] = &[
        (
            &["fork", "--help"],
            &["--name", "--count", "--live", "--start", "--env", "--mem-merge", "--json"],
        ),
        (&["standby", "--help"], &["set", "ls", "rm"]),
        (
            &["standby", "set", "--help"],
            &["--count", "--cpus", "--memory-mib", "--mem-merge", "--json"],
        ),
        (&["pull", "--help"], &["--flatten", "--platform"]),
        (&["build", "--help"], &["--flatten", "--squash"]),
        (&["commit", "--help"], &["--flatten", "--squash"]),
        (&["run", "--help"], &["--forkable", "--mem-merge"]),
        (&["create", "--help"], &["--forkable", "--mem-merge"]),
        (&["daemon", "--help"], &["--max-concurrent-boots"]),
    ];

    for (args, expected_tokens) in cases {
        let out = Command::new(oskit_bin)
            .args(*args)
            .output()
            .unwrap_or_else(|e| panic!("failed running `oskit {}`: {e}", args.join(" ")));
        assert!(
            out.status.success(),
            "`oskit {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for tok in *expected_tokens {
            assert!(
                stdout.contains(tok),
                "`oskit {}` help missing `{tok}`:\n{stdout}",
                args.join(" ")
            );
        }
    }

    let comp_out = Command::new(oskit_bin)
        .args(["completions", "bash"])
        .output()
        .expect("run oskit completions bash");
    assert!(comp_out.status.success());
    let comp_script = String::from_utf8_lossy(&comp_out.stdout);
    for kw in ["fork", "standby", "create", "--flatten", "--forkable", "--mem-merge"] {
        assert!(
            comp_script.contains(kw),
            "bash completion script missing `{kw}`"
        );
    }
}

#[tokio::test]
async fn e2e_cold_fork_isolation_and_commit_flatten() {
    let test_dir = isolated_test_dir("cold-fork-e2e");
    let paths = OskitPaths::from_root(test_dir.join("oskit-home"));
    let cfg = DaemonConfig::from_paths(paths.clone(), None).with_max_concurrent_boots(Some(2));
    let daemon = RunningDaemon::start(cfg).await.expect("start oskitd");
    assert_eq!(daemon.engine.max_concurrent_boots(), 2);

    let client = OskitClient::new(Endpoint::Unix(paths.unix_socket_path()));
    let _imported = import_real_linux_base(&paths, "oskit/linux-base:coldfork").await;

    // 1. Create and start source container, write persistent file on root disk, verify running
    //    cold-fork rejection (409), then stop it.
    let src = client
        .create_container(
            Some("cold-src"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/linux-base:coldfork".to_string()),
                host_config: Some(HostConfig {
                    cpu_count: Some(2),
                    memory: Some(512 * 1024 * 1024),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("create cold-src");
    client.start_container(&src.id).await.expect("start cold-src");

    let write_res = client
        .exec_collect(
            &src.id,
            &[
                "/bin/sh",
                "-c",
                "echo origin-state-42 > /root/cold-origin.txt && sync",
            ],
            None,
            None,
        )
        .await
        .expect("write origin file");
    assert_eq!(write_res.exit_code, 0);

    // Cold fork while running must return 409 Conflict with hint to use --live or stop first.
    match client
        .fork_container(
            &src.id,
            &ContainerForkRequest {
                name: Some("should-fail".to_string()),
                count: Some(1),
                live: false,
                start: false,
                ..Default::default()
            },
        )
        .await
    {
        Err(ClientError::Api { status: 409, message }) => {
            assert!(
                message.contains("--live") || message.contains("live"),
                "unexpected 409 message: {message}"
            );
        }
        other => panic!("expected 409 Conflict for cold fork of running container, got {other:?}"),
    }

    client
        .stop_container(&src.id, Some(10))
        .await
        .expect("stop cold-src");

    // Verify commit --flatten works cleanly on stopped container.
    let committed = client
        .commit_container_with_flatten(
            &src.id,
            Some("oskit/committed-flat"),
            Some("v1"),
            Some("flat test"),
            None,
            false,
            true,
        )
        .await
        .expect("commit with flatten=true");
    assert!(committed.id.starts_with("sha256:"));
    let committed_rec = daemon
        .engine
        .image_db
        .inspect(&committed.id)
        .expect("inspect committed image");
    let committed_disk = daemon
        .engine
        .image_db
        .resolved_base_disk_path(&committed_rec)
        .expect("resolve committed disk");
    assert!(
        committed_disk.file_name().and_then(|n| n.to_str()) == Some("base.raw"),
        "expected flat base.raw, got {}",
        committed_disk.display()
    );

    // 2. Cold fork into 2 independent running children.
    let fork_resp = client
        .fork_container(
            &src.id,
            &ContainerForkRequest {
                name: Some("cold-child".to_string()),
                count: Some(2),
                live: false,
                start: true,
                env: vec!["FORK_MODE=cold".to_string()],
                ..Default::default()
            },
        )
        .await
        .expect("cold fork count=2");
    assert!(!fork_resp.live);
    assert_eq!(fork_resp.source_id, src.id);
    assert_eq!(fork_resp.containers.len(), 2);
    assert_eq!(fork_resp.containers[0].name, "cold-child-1");
    assert_eq!(fork_resp.containers[1].name, "cold-child-2");
    assert_eq!(fork_resp.containers[0].status, "running");
    assert_eq!(fork_resp.containers[1].status, "running");

    let c1 = &fork_resp.containers[0].id;
    let c2 = &fork_resp.containers[1].id;

    // 3. Delete source container completely; children must remain completely unaffected.
    client
        .remove_container(&src.id, false, false)
        .await
        .expect("remove cold-src");

    // Verify both children inherited `/root/cold-origin.txt` and write distinct sibling files.
    let c1_check = client
        .exec_collect(
            c1,
            &[
                "/bin/sh",
                "-c",
                "cat /root/cold-origin.txt && echo child-one > /root/only-c1.txt && sync",
            ],
            None,
            None,
        )
        .await
        .expect("exec c1");
    assert_eq!(c1_check.exit_code, 0);
    assert_eq!(c1_check.stdout_lossy().trim(), "origin-state-42");

    let c2_check = client
        .exec_collect(
            c2,
            &[
                "/bin/sh",
                "-c",
                "cat /root/cold-origin.txt && test ! -e /root/only-c1.txt && echo child-two > /root/only-c2.txt && sync",
            ],
            None,
            None,
        )
        .await
        .expect("exec c2");
    assert_eq!(c2_check.exit_code, 0);
    assert_eq!(c2_check.stdout_lossy().trim(), "origin-state-42");

    // Verify c1 cannot see c2's file.
    let c1_iso = client
        .exec_collect(c1, &["/bin/sh", "-c", "test ! -e /root/only-c2.txt"], None, None)
        .await
        .expect("exec c1 isolation");
    assert_eq!(c1_iso.exit_code, 0);

    client.stop_container(c1, Some(10)).await.unwrap();
    client.stop_container(c2, Some(10)).await.unwrap();
    client.remove_container(c1, false, false).await.unwrap();
    client.remove_container(c2, false, false).await.unwrap();

    eprintln!(
        "[Stage 2A E2E] Cold fork x2 passed in {}ms (source deleted, siblings isolated)",
        fork_resp.total_ms
    );

    daemon.shutdown().await;
    assert_eq!(
        count_qemu_processes_matching(&test_dir.display().to_string()),
        0,
        "zero residual QEMU processes after cold fork test"
    );
    let _ = fs::remove_dir_all(&test_dir);
}

#[tokio::test]
async fn e2e_real_kvm_live_fork_x2_and_standby_pool() {
    let test_dir = isolated_test_dir("live-fork-standby-e2e");
    let paths = OskitPaths::from_root(test_dir.join("oskit-home"));
    let daemon = RunningDaemon::start(DaemonConfig::from_paths(paths.clone(), None))
        .await
        .expect("start oskitd");

    let client = OskitClient::new(Endpoint::Unix(paths.unix_socket_path()));
    let _imported = import_real_linux_base(&paths, "oskit/linux-base:live").await;

    // =========================================================================
    // Part A: Real KVM Live Fork (`live=true, count=2`)
    // =========================================================================
    let mut labels = HashMap::new();
    labels.insert("io.oskit.forkable".to_string(), "true".to_string());
    let src = client
        .create_container(
            Some("live-src"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/linux-base:live".to_string()),
                labels: Some(labels),
                host_config: Some(HostConfig {
                    cpu_count: Some(2),
                    memory: Some(512 * 1024 * 1024),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("create forkable live-src");
    client.start_container(&src.id).await.expect("start live-src");

    // Populate BOTH RAM-only tmpfs state (`/tmp/live-ram.txt`) AND root disk state (`/root/live-disk.txt`).
    let prep = client
        .exec_collect(
            &src.id,
            &[
                "/bin/sh",
                "-c",
                "mkdir -p /run/forktest && echo ram-secret-999 > /run/forktest/mem.txt && echo disk-state-777 > /root/live-disk.txt && sync && hostname",
            ],
            None,
            None,
        )
        .await
        .expect("seed live-src RAM + disk state");
    assert_eq!(prep.exit_code, 0, "stderr={}", prep.stderr_lossy());
    let src_host = prep.stdout_lossy().trim().to_string();
    assert!(!src_host.is_empty());

    let fork_resp = client
        .fork_container(
            &src.id,
            &ContainerForkRequest {
                name: Some("live-child".to_string()),
                count: Some(2),
                live: true,
                start: true,
                env: vec!["FORK_TEST_ENV=from-live-fork".to_string()],
                mem_merge: Some(true),
                ..Default::default()
            },
        )
        .await
        .expect("POST /oskit/v1/containers/{id}/fork live=true count=2");

    assert!(fork_resp.live);
    assert!(fork_resp.capture_ms.is_some());
    assert_eq!(fork_resp.containers.len(), 2);
    assert_eq!(fork_resp.containers[0].name, "live-child-1");
    assert_eq!(fork_resp.containers[1].name, "live-child-2");

    let c1 = &fork_resp.containers[0].id;
    let c2 = &fork_resp.containers[1].id;

    // Verify source container is STILL running and responsive to exec!
    let src_alive = client
        .exec_collect(
            &src.id,
            &[
                "/bin/sh",
                "-c",
                "cat /run/forktest/mem.txt && cat /root/live-disk.txt",
            ],
            None,
            None,
        )
        .await
        .expect("source container still online after live fork");
    assert_eq!(src_alive.exit_code, 0);
    assert!(src_alive.stdout_lossy().contains("ram-secret-999"));
    assert!(src_alive.stdout_lossy().contains("disk-state-777"));

    // Verify both children inherited BOTH RAM tmpfs state AND root disk state with unique hostnames!
    let c1_out = client
        .exec_collect(
            c1,
            &[
                "/bin/sh",
                "-c",
                "printf '%s|%s|%s\n' \"$(hostname)\" \"$(cat /run/forktest/mem.txt)\" \"$(cat /root/live-disk.txt)\"",
            ],
            None,
            None,
        )
        .await
        .expect("exec live-child-1");
    assert_eq!(c1_out.exit_code, 0, "c1 stderr={}", c1_out.stderr_lossy());
    let c1_raw = c1_out.stdout_lossy();
    let c1_parts: Vec<&str> = c1_raw.trim().split('|').collect();
    assert_eq!(c1_parts.len(), 3, "unexpected c1 output: {:?}", c1_raw);
    let c1_host = c1_parts[0].to_string();
    assert_eq!(c1_parts[1], "ram-secret-999");
    assert_eq!(c1_parts[2], "disk-state-777");

    let c2_out = client
        .exec_collect(
            c2,
            &[
                "/bin/sh",
                "-c",
                "printf '%s|%s|%s\n' \"$(hostname)\" \"$(cat /run/forktest/mem.txt)\" \"$(cat /root/live-disk.txt)\"",
            ],
            None,
            None,
        )
        .await
        .expect("exec live-child-2");
    assert_eq!(c2_out.exit_code, 0, "c2 stderr={}", c2_out.stderr_lossy());
    let c2_raw = c2_out.stdout_lossy();
    let c2_parts: Vec<&str> = c2_raw.trim().split('|').collect();
    assert_eq!(c2_parts.len(), 3, "unexpected c2 output: {:?}", c2_raw);
    let c2_host = c2_parts[0].to_string();
    assert_eq!(c2_parts[1], "ram-secret-999");
    assert_eq!(c2_parts[2], "disk-state-777");

    assert_ne!(src_host, c1_host, "child 1 must get fresh hostname");
    assert_ne!(src_host, c2_host, "child 2 must get fresh hostname");
    assert_ne!(c1_host, c2_host, "child 1 & child 2 must have distinct hostnames");

    // Verify mutation isolation across RAM and root disk.
    let mut_c1 = client
        .exec_collect(
            c1,
            &[
                "/bin/sh",
                "-c",
                "echo mutated-c1 > /run/forktest/mem.txt && echo mutated-disk-c1 > /root/live-disk.txt",
            ],
            None,
            None,
        )
        .await
        .expect("mutate c1");
    assert_eq!(mut_c1.exit_code, 0);

    let c2_still_clean = client
        .exec_collect(
            c2,
            &[
                "/bin/sh",
                "-c",
                "printf '%s|%s\n' \"$(cat /run/forktest/mem.txt)\" \"$(cat /root/live-disk.txt)\"",
            ],
            None,
            None,
        )
        .await
        .expect("verify c2 isolation");
    assert_eq!(c2_still_clean.stdout_lossy().trim(), "ram-secret-999|disk-state-777");

    // Verify temporary fork snapshot directory was cleaned up (zero disk residue).
    let remaining_forks: usize = fs::read_dir(paths.forks_dir())
        .map(|it| it.count())
        .unwrap_or(0);
    assert_eq!(
        remaining_forks, 0,
        "temporary forks directory must have zero leftover snapshots"
    );

    // Stop and remove source + both live-forked children.
    for id in [&src.id, c1, c2] {
        client.stop_container(id, Some(10)).await.expect("stop container");
        client
            .remove_container(id, false, false)
            .await
            .expect("remove container");
    }

    eprintln!(
        "[Stage 2A E2E] Live fork x2 passed: capture_ms={:?}, total_ms={}, boot_ms={:?}/{:?}, hosts={}/{}/{}",
        fork_resp.capture_ms,
        fork_resp.total_ms,
        fork_resp.containers[0].boot_ms,
        fork_resp.containers[1].boot_ms,
        src_host,
        c1_host,
        c2_host
    );

    // =========================================================================
    // Part B: Standby Hot Pool (`POST/GET /oskit/v1/standby` + hit + refill + teardown)
    // =========================================================================
    let set_status = client
        .set_standby_pool(&StandbyPoolSpec {
            image: "oskit/linux-base:live".to_string(),
            count: 1,
            cpus: Some(2),
            memory_mib: Some(512),
            mem_merge: false,
        })
        .await
        .expect("POST /oskit/v1/standby count=1");
    assert_eq!(set_status.target_count, 1);

    // Poll until background refill brings `ready_count == 1`.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let pools = client.list_standby_pools().await.expect("GET /oskit/v1/standby");
        if pools.iter().any(|p| p.ready_count >= 1) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for standby VM to become ready; pools={pools:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Start a matching container -> must hit the standby pool!
    let sb_c = client
        .create_container(
            Some("standby-hit-1"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/linux-base:live".to_string()),
                host_config: Some(HostConfig {
                    cpu_count: Some(2),
                    memory: Some(512 * 1024 * 1024),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("create standby-hit-1");

    let t_start = Instant::now();
    client
        .start_container(&sb_c.id)
        .await
        .expect("start standby-hit-1");
    let standby_start_ms = t_start.elapsed().as_millis();

    let exec_sb = client
        .exec_collect(&sb_c.id, &["/bin/sh", "-c", "echo standby-ok"], None, None)
        .await
        .expect("exec inside standby-activated VM");
    assert_eq!(exec_sb.exit_code, 0);
    assert_eq!(exec_sb.stdout_lossy().trim(), "standby-ok");

    let pools_after = client
        .list_standby_pools()
        .await
        .expect("GET /oskit/v1/standby after hit");
    assert_eq!(pools_after.len(), 1);
    assert_eq!(
        pools_after[0].hits, 1,
        "expected standby pool hits == 1, got {:?}",
        pools_after[0]
    );
    eprintln!(
        "[Stage 2A E2E] Standby pool hit passed: start_ms={standby_start_ms}, hits={}, avg_activate_ms={}",
        pools_after[0].hits, pools_after[0].avg_activate_ms
    );

    // Wait briefly for refill, then tear down pool (`count=0`) and container.
    client
        .stop_container(&sb_c.id, Some(10))
        .await
        .expect("stop standby-hit-1");
    client
        .remove_container(&sb_c.id, false, false)
        .await
        .expect("remove standby-hit-1");

    let cleared = client
        .set_standby_pool(&StandbyPoolSpec {
            image: "oskit/linux-base:live".to_string(),
            count: 0,
            cpus: Some(2),
            memory_mib: Some(512),
            mem_merge: false,
        })
        .await
        .expect("remove standby pool");
    assert_eq!(cleared.target_count, 0);
    assert_eq!(cleared.ready_count, 0);
    assert!(client.list_standby_pools().await.unwrap().is_empty());

    daemon.shutdown().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        count_qemu_processes_matching(&test_dir.display().to_string()),
        0,
        "zero residual QEMU processes after live fork + standby pool test"
    );
    let _ = fs::remove_dir_all(&test_dir);
}
