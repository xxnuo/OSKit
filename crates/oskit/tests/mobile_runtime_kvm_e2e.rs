//! Real KVM end-to-end integration tests for Stage 2A Mobile Runtime:
//! 1. CLI help, `oskit completions` (`bash|zsh|fish|powershell`), and `doctor` `mobile-kernels`.
//! 2. Real KVM `android/amd64` micro-VM using `oskit-vmlinuz-mobile-x86_64`:
//!    - kernel capabilities: `/dev/binderfs` + `/dev/binder`, `/dev/dri/card0` (VKMS),
//!      `/dev/uinput`, `/dev/dma_heap/system`, `/proc/filesystems` contains `erofs`
//!    - `OSKIT_MOBILE_SERIAL` + `/run/oskit-mobile-serial`
//!    - external `native_bridge_dir` overlay at `/oskit/android-overlay/nativebridge`
//!    - `-p 0:5555` host TCP port forward to guest mock `adbd`
//!    - `SharedRam` warmup snapshot + warm restore latency measurement
//!    - `oskit fork --live --count 2` with source continuity, distinct `mobile_serial`/hostname,
//!      and preserved tmpfs RAM + rootfs disk state
//! 3. Real KVM `openharmony/amd64` micro-VM:
//!    - `bootstrap_openharmony_image` + `binderfs`/`vkms` + `-p 0:8710` mock `hdcd` TCP forward
//! 4. Out-of-process External Provider JSON-RPC 2.0 lifecycle:
//!    - discovery via `GET /oskit/v1/providers` & `oskit provider ls --json`
//!    - `ios/simulator` full `create -> start -> inspect -> ps -> exec -> stop -> rm`
//!    - clear actionable error for missing provider platform (`ios/arm64`)
//!    - zero residual QEMU or provider processes on shutdown.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use oskit::daemon::{DaemonConfig, RunningDaemon};
use oskit::paths::OskitPaths;
use oskit_client::{
    ClientError, ContainerCreateRequest, ContainerForkRequest, Endpoint, ExternalProviderInfo,
    HostConfig, OskitClient, PortBinding, WarmupRequest,
};
use oskit_image::{
    AndroidBootstrapOpts, OpenHarmonyBootstrapOpts, bootstrap_android_image,
    bootstrap_openharmony_image,
};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve OSKit workspace root")
}

fn isolated_test_dir(name: &str) -> PathBuf {
    let dir = workspace_root()
        .join(".tmp/t-mob")
        .join(format!("{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create isolated mobile e2e test dir");
    dir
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

/// Builds a tiny pure open-source Alpine/busybox rootfs directory (< 2 MiB) for real KVM tests.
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

    for sub in ["bin", "sbin", "usr/bin", "lib", "etc", "oskit", "dev", "proc", "sys", "tmp", "run", "data"] {
        fs::create_dir_all(dst.join(sub)).unwrap();
    }

    let busybox_dst = dst.join("bin/busybox");
    fs::copy(&busybox_src, &busybox_dst).unwrap();
    fs::set_permissions(&busybox_dst, fs::Permissions::from_mode(0o755)).unwrap();

    let musl_dst = dst.join("lib/ld-musl-x86_64.so.1");
    fs::copy(&musl_src, &musl_dst).unwrap();
    fs::set_permissions(&musl_dst, fs::Permissions::from_mode(0o755)).unwrap();
    let _ = std::os::unix::fs::symlink("ld-musl-x86_64.so.1", dst.join("lib/libc.musl-x86_64.so.1"));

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

fn write_executable(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

async fn read_tcp_banner_with_retry(host: &str, port: u16, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    let mut last_err = String::new();
    while Instant::now() < deadline {
        match tokio::time::timeout(
            Duration::from_secs(2),
            TcpStream::connect((host, port)),
        )
        .await
        {
            Ok(Ok(mut stream)) => {
                let mut buf = vec![0u8; 512];
                match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => {
                        return String::from_utf8_lossy(&buf[..n]).trim().to_string();
                    }
                    Ok(Ok(_)) => last_err = "empty response".to_string(),
                    Ok(Err(e)) => last_err = format!("read error: {e}"),
                    Err(_) => last_err = "read timeout".to_string(),
                }
            }
            Ok(Err(e)) => last_err = format!("connect error: {e}"),
            Err(_) => last_err = "connect timeout".to_string(),
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    panic!("failed reading TCP banner from {host}:{port} within {timeout:?}: {last_err}");
}

#[test]
fn cli_help_and_all_four_completions_include_provider_and_mobile_bootstrap() {
    let oskit_bin = env!("CARGO_BIN_EXE_oskit");

    let cases: &[(&[&str], &[&str])] = &[
        (&["provider", "--help"], &["ls"]),
        (&["provider", "ls", "--help"], &["--json"]),
        (
            &["image", "bootstrap", "android", "--help"],
            &[
                "--arch",
                "--tag",
                "--rootfs-dir",
                "--rootfs-tar",
                "--native-bridge-dir",
                "--disk-gb",
                "--warmup",
            ],
        ),
        (
            &["image", "bootstrap", "openharmony", "--help"],
            &[
                "--arch",
                "--tag",
                "--rootfs-dir",
                "--rootfs-tar",
                "--disk-gb",
                "--warmup",
            ],
        ),
    ];

    for (args, expected) in cases {
        let out = Command::new(oskit_bin)
            .args(*args)
            .output()
            .unwrap_or_else(|e| panic!("failed running oskit {}: {e}", args.join(" ")));
        assert!(
            out.status.success(),
            "oskit {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for tok in *expected {
            assert!(
                stdout.contains(tok),
                "oskit {} missing `{tok}`:\n{stdout}",
                args.join(" ")
            );
        }
    }

    for shell in ["bash", "zsh", "fish", "powershell"] {
        let out = Command::new(oskit_bin)
            .args(["completions", shell])
            .output()
            .unwrap_or_else(|e| panic!("failed running completions {shell}: {e}"));
        assert!(
            out.status.success(),
            "completions {shell} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let script = String::from_utf8_lossy(&out.stdout);
        for kw in ["provider", "android", "openharmony", "native-bridge-dir"] {
            assert!(
                script.contains(kw),
                "{shell} completion script missing `{kw}`"
            );
        }
    }
}

#[tokio::test]
async fn e2e_kvm_android_mobile_kernel_port_forward_warmup_and_live_fork() {
    let ws = workspace_root();
    let mobile_kernel = ws.join(".tmp/runtime/share/kernels/oskit-vmlinuz-mobile-x86_64");
    assert!(
        mobile_kernel.is_file(),
        "missing built mobile kernel at {}",
        mobile_kernel.display()
    );
    let agent_bin = resolve_static_linux_amd64_agent();

    let test_dir = isolated_test_dir("android-kvm");
    let rootfs_dir = test_dir.join("android-rootfs");
    let nb_dir = test_dir.join("native-bridge-overlay");
    let oskit_home = test_dir.join("oskit-home");

    build_minimal_busybox_rootfs(&rootfs_dir);

    // Mock adbd script listening on TCP 5555 using busybox nc.
    write_executable(
        &rootfs_dir.join("oskit/mock-adbd-reply.sh"),
        r#"#!/bin/sh
SERIAL="$(cat /run/oskit-mobile-serial 2>/dev/null || echo "${OSKIT_MOBILE_SERIAL:-unknown}")"
printf "ANDROID-ADB-OK:%s\n" "${SERIAL}"
"#,
    );
    write_executable(
        &rootfs_dir.join("oskit/android-entry.sh"),
        r#"#!/bin/sh
while true; do
    /bin/busybox nc -l -p 5555 -e /oskit/mock-adbd-reply.sh >/dev/null 2>&1 || sleep 0.2
done
"#,
    );

    fs::create_dir_all(&nb_dir).unwrap();
    fs::write(
        nb_dir.join("digitalis-marker.txt"),
        "open-source-digitalis-overlay-ok\n",
    )
    .unwrap();

    // Start oskitd and check `doctor` reports `mobile-kernels` = ok.
    let paths = OskitPaths::from_root(oskit_home.clone());
    let daemon = RunningDaemon::start(DaemonConfig::from_paths(paths.clone(), None))
        .await
        .expect("start oskitd");
    let client = OskitClient::new(Endpoint::Unix(paths.unix_socket_path()));

    let doctor = client.doctor().await.expect("GET /oskit/v1/doctor");
    let mobile_chk = doctor
        .checks
        .iter()
        .find(|c| c.name == "mobile-kernels")
        .expect("doctor missing mobile-kernels check");
    assert_eq!(
        mobile_chk.status, "ok",
        "expected mobile-kernels check ok, got {:?}",
        mobile_chk
    );

    // Bootstrap Android image directly into daemon's ImageDb.
    let mut opts = AndroidBootstrapOpts::new("amd64", "oskit/android:e2e-amd64", &agent_bin);
    opts.rootfs_dir = Some(rootfs_dir.clone());
    opts.native_bridge_dir = Some(nb_dir.clone());
    opts.disk_size_bytes = 512 * 1024 * 1024; // 512 MiB sparse ext4 for fast E2E
    let img_rec = bootstrap_android_image(&daemon.engine.image_db, &opts)
        .expect("bootstrap_android_image");
    assert_eq!(img_rec.config.os, "android");
    assert_eq!(img_rec.config.architecture, "amd64");

    // 1. Cold boot Android micro-VM with `-p 0:5555` port forward.
    let mut port_bindings = HashMap::new();
    port_bindings.insert(
        "5555/tcp".to_string(),
        Some(vec![PortBinding {
            host_ip: Some("127.0.0.1".to_string()),
            host_port: Some("0".to_string()),
        }]),
    );

    let c1 = client
        .create_container(
            Some("android-cold"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/android:e2e-amd64".to_string()),
                host_config: Some(HostConfig {
                    cpu_count: Some(2),
                    memory: Some(512 * 1024 * 1024),
                    port_bindings: Some(port_bindings),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("create android-cold");

    let t_cold = Instant::now();
    client
        .start_container(&c1.id)
        .await
        .expect("start android-cold");
    let cold_ms = t_cold.elapsed().as_millis();
    eprintln!("[mobile-e2e] Android cold boot: {cold_ms} ms");

    // Verify all real mobile kernel capabilities inside the guest.
    let caps_out = client
        .exec_collect(
            &c1.id,
            &[
                "/bin/sh",
                "-c",
                concat!(
                    "set -e; ",
                    "test -e /dev/binderfs/binder-control; ",
                    "test -e /dev/binder; ",
                    "test -e /dev/dri/card0; ",
                    "test -e /dev/uinput; ",
                    "test -e /dev/dma_heap/system; ",
                    "grep -q erofs /proc/filesystems; ",
                    "SERIAL_FILE=$(cat /run/oskit-mobile-serial); ",
                    "test -n \"$SERIAL_FILE\"; ",
                    "test \"$OSKIT_MOBILE_SERIAL\" = \"$SERIAL_FILE\"; ",
                    "NB=$(cat /oskit/android-overlay/nativebridge/digitalis-marker.txt); ",
                    "printf 'CAPS_OK|serial=%s|nb=%s\\n' \"$SERIAL_FILE\" \"$NB\""
                ),
            ],
            None,
            None,
        )
        .await
        .expect("exec mobile kernel capability check");
    assert_eq!(
        caps_out.exit_code,
        0,
        "Android guest capability check failed: stdout={}, stderr={}",
        caps_out.stdout_lossy(),
        caps_out.stderr_lossy()
    );
    let caps_stdout = caps_out.stdout_lossy().to_string();
    assert!(
        caps_stdout.contains("CAPS_OK|serial=OSKIT")
            && caps_stdout.contains("open-source-digitalis-overlay-ok"),
        "unexpected capability output: {caps_stdout}"
    );
    eprintln!("[mobile-e2e] Android guest capabilities verified: {}", caps_stdout.trim());

    // Verify host TCP forward to guest mock adbd on port 5555.
    let insp1 = client.inspect_container(&c1.id).await.expect("inspect c1");
    let host_adb_port: u16 = insp1
        .network_settings
        .as_ref()
        .and_then(|ns| ns.ports.as_ref())
        .and_then(|m| m.get("5555/tcp"))
        .and_then(|opt| opt.as_ref())
        .and_then(|v| v.first())
        .and_then(|pb| pb.host_port.as_deref())
        .and_then(|p| p.parse().ok())
        .expect("missing dynamically mapped host port for 5555/tcp");
    let adb_banner = read_tcp_banner_with_retry("127.0.0.1", host_adb_port, Duration::from_secs(10)).await;
    assert!(
        adb_banner.starts_with("ANDROID-ADB-OK:OSKIT"),
        "unexpected ADB port-forward banner: {adb_banner}"
    );
    eprintln!(
        "[mobile-e2e] Android ADB port forward 127.0.0.1:{host_adb_port}->5555 ok: {adb_banner}"
    );

    client
        .stop_container(&c1.id, Some(10))
        .await
        .expect("stop android-cold");
    client
        .remove_container(&c1.id, true, false)
        .await
        .expect("rm android-cold");

    // 2. Capture SharedRam warmup snapshot & measure warm restore latency.
    let warmup_resp = client
        .warmup_snapshot(&WarmupRequest {
            image: "oskit/android:e2e-amd64".to_string(),
            cpus: Some(2),
            memory_mib: Some(512),
            force: true,
        })
        .await
        .expect("warmup android snapshot");
    assert!(!warmup_resp.snapshot_id.is_empty());
    eprintln!(
        "[mobile-e2e] Android warmup snapshot captured: id={}, size={} bytes",
        &warmup_resp.snapshot_id[..12.min(warmup_resp.snapshot_id.len())],
        warmup_resp.size_bytes
    );

    let warm_src = client
        .create_container(
            Some("android-warm-src"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/android:e2e-amd64".to_string()),
                host_config: Some(HostConfig {
                    cpu_count: Some(2),
                    memory: Some(512 * 1024 * 1024),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("create android-warm-src");

    let t_warm = Instant::now();
    client
        .start_container(&warm_src.id)
        .await
        .expect("start android-warm-src");
    let warm_ms = t_warm.elapsed().as_millis();
    let warm_insp = client
        .inspect_container(&warm_src.id)
        .await
        .expect("inspect warm_src");
    let boot_kind = warm_insp
        .extra
        .get("OskitBootKind")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert_eq!(
        boot_kind, "warm_snapshot",
        "expected warm_snapshot boot kind, got `{boot_kind}`"
    );
    eprintln!("[mobile-e2e] Android SharedRam warm restore latency: {warm_ms} ms");

    // Seed RAM (tmpfs /run) + root disk (/data) state in warm_src before live fork.
    let seed_out = client
        .exec_collect(
            &warm_src.id,
            &[
                "/bin/sh",
                "-c",
                concat!(
                    "set -e; ",
                    "echo ram-state-from-parent > /run/fork-ram-state.txt; ",
                    "echo disk-state-from-parent > /data/fork-disk-state.txt; ",
                    "sync; ",
                    "printf '%s|%s\\n' \"$(hostname)\" \"$(cat /run/oskit-mobile-serial)\""
                ),
            ],
            None,
            None,
        )
        .await
        .expect("seed warm_src state");
    assert_eq!(seed_out.exit_code, 0, "seed stderr={}", seed_out.stderr_lossy());
    let src_id_line = seed_out.stdout_lossy().trim().to_string();
    let (src_host, src_serial) = src_id_line
        .split_once('|')
        .expect("expected host|serial from warm_src");

    // 3. Live fork `--count 2` and verify source stays alive while both children have unique
    //    `mobile_serial` + `hostname` and inherit both RAM and root disk state.
    let fork_resp = client
        .fork_container(
            &warm_src.id,
            &ContainerForkRequest {
                name: Some("android-fork".to_string()),
                count: Some(2),
                live: true,
                start: true,
                ..Default::default()
            },
        )
        .await
        .expect("live fork android-warm-src --count 2");
    assert!(fork_resp.live);
    assert_eq!(fork_resp.containers.len(), 2);
    eprintln!(
        "[mobile-e2e] Android live fork x2: capture={:?}ms, total={}ms",
        fork_resp.capture_ms, fork_resp.total_ms
    );

    // Source container remains online and retains its original serial/hostname.
    let src_alive = client
        .exec_collect(
            &warm_src.id,
            &["/bin/sh", "-c", "printf '%s|%s\n' \"$(hostname)\" \"$(cat /run/oskit-mobile-serial)\""],
            None,
            None,
        )
        .await
        .expect("verify source still alive after live fork");
    assert_eq!(src_alive.exit_code, 0);
    assert_eq!(src_alive.stdout_lossy().trim(), src_id_line);

    let mut seen_hosts = HashSet::from([src_host.to_string()]);
    let mut seen_serials = HashSet::from([src_serial.to_string()]);

    for child in &fork_resp.containers {
        let chk = client
            .exec_collect(
                &child.id,
                &[
                    "/bin/sh",
                    "-c",
                    concat!(
                        "set -e; ",
                        "test \"$(cat /run/fork-ram-state.txt)\" = \"ram-state-from-parent\"; ",
                        "test \"$(cat /data/fork-disk-state.txt)\" = \"disk-state-from-parent\"; ",
                        "SF=$(cat /run/oskit-mobile-serial); ",
                        "test -n \"$SF\"; ",
                        "test \"$OSKIT_MOBILE_SERIAL\" = \"$SF\"; ",
                        "printf '%s|%s\\n' \"$(hostname)\" \"$SF\""
                    ),
                ],
                None,
                None,
            )
            .await
            .expect("verify forked android child");
        assert_eq!(
            chk.exit_code,
            0,
            "forked child {} check failed: stdout={}, stderr={}",
            child.name,
            chk.stdout_lossy(),
            chk.stderr_lossy()
        );
        let line = chk.stdout_lossy().trim().to_string();
        let (ch_host, ch_serial) = line.split_once('|').expect("child host|serial");
        assert!(
            seen_hosts.insert(ch_host.to_string()),
            "forked child hostname collided: {ch_host}"
        );
        assert!(
            seen_serials.insert(ch_serial.to_string()),
            "forked child mobile_serial collided: {ch_serial}"
        );
        eprintln!(
            "[mobile-e2e] Forked child {} verified: hostname={ch_host}, serial={ch_serial}",
            child.name
        );
    }

    // Cleanup all containers and shut down daemon cleanly.
    for child in &fork_resp.containers {
        client
            .remove_container(&child.id, true, false)
            .await
            .expect("rm forked child");
    }
    client
        .remove_container(&warm_src.id, true, false)
        .await
        .expect("rm warm_src");

    let needle = oskit_home.display().to_string();
    daemon.shutdown().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        count_qemu_processes_matching(&needle),
        0,
        "residual QEMU processes left after Android E2E shutdown"
    );
    let _ = fs::remove_dir_all(&test_dir);
}

#[tokio::test]
async fn e2e_kvm_openharmony_mobile_kernel_and_hdc_port_forward() {
    let ws = workspace_root();
    let mobile_kernel = ws.join(".tmp/runtime/share/kernels/oskit-vmlinuz-mobile-x86_64");
    assert!(
        mobile_kernel.is_file(),
        "missing built mobile kernel at {}",
        mobile_kernel.display()
    );
    let agent_bin = resolve_static_linux_amd64_agent();

    let test_dir = isolated_test_dir("openharmony-kvm");
    let rootfs_dir = test_dir.join("ohos-rootfs");
    let oskit_home = test_dir.join("oskit-home");

    build_minimal_busybox_rootfs(&rootfs_dir);

    // Mock hdcd script listening on TCP 8710.
    write_executable(
        &rootfs_dir.join("oskit/mock-hdcd-reply.sh"),
        r#"#!/bin/sh
SERIAL="$(cat /run/oskit-mobile-serial 2>/dev/null || echo "${OSKIT_MOBILE_SERIAL:-unknown}")"
printf "OHOS-HDC-OK:%s\n" "${SERIAL}"
"#,
    );
    write_executable(
        &rootfs_dir.join("oskit/ohos-entry.sh"),
        r#"#!/bin/sh
while true; do
    /bin/busybox nc -l -p 8710 -e /oskit/mock-hdcd-reply.sh >/dev/null 2>&1 || sleep 0.2
done
"#,
    );

    let paths = OskitPaths::from_root(oskit_home.clone());
    let daemon = RunningDaemon::start(DaemonConfig::from_paths(paths.clone(), None))
        .await
        .expect("start oskitd");
    let client = OskitClient::new(Endpoint::Unix(paths.unix_socket_path()));

    let mut opts = OpenHarmonyBootstrapOpts::new("amd64", "oskit/openharmony:e2e-amd64", &agent_bin);
    opts.rootfs_dir = Some(rootfs_dir.clone());
    opts.disk_size_bytes = 512 * 1024 * 1024;
    let img_rec = bootstrap_openharmony_image(&daemon.engine.image_db, &opts)
        .expect("bootstrap_openharmony_image");
    assert_eq!(img_rec.config.os, "openharmony");
    assert_eq!(img_rec.config.architecture, "amd64");

    let mut port_bindings = HashMap::new();
    port_bindings.insert(
        "8710/tcp".to_string(),
        Some(vec![PortBinding {
            host_ip: Some("127.0.0.1".to_string()),
            host_port: Some("0".to_string()),
        }]),
    );

    let c = client
        .create_container(
            Some("ohos-e2e"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/openharmony:e2e-amd64".to_string()),
                host_config: Some(HostConfig {
                    cpu_count: Some(2),
                    memory: Some(512 * 1024 * 1024),
                    port_bindings: Some(port_bindings),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("create ohos-e2e");

    client.start_container(&c.id).await.expect("start ohos-e2e");

    let caps = client
        .exec_collect(
            &c.id,
            &[
                "/bin/sh",
                "-c",
                concat!(
                    "set -e; ",
                    "test -e /dev/binderfs/binder-control; ",
                    "test -e /dev/binder; ",
                    "test -e /dev/dri/card0; ",
                    "SF=$(cat /run/oskit-mobile-serial); ",
                    "test -n \"$SF\"; ",
                    "printf 'OHOS_CAPS_OK:%s\\n' \"$SF\""
                ),
            ],
            None,
            None,
        )
        .await
        .expect("exec openharmony capability check");
    assert_eq!(
        caps.exit_code,
        0,
        "OpenHarmony guest check failed: stdout={}, stderr={}",
        caps.stdout_lossy(),
        caps.stderr_lossy()
    );
    assert!(caps.stdout_lossy().contains("OHOS_CAPS_OK:OSKIT"));

    let insp = client.inspect_container(&c.id).await.expect("inspect ohos");
    let host_hdc_port: u16 = insp
        .network_settings
        .as_ref()
        .and_then(|ns| ns.ports.as_ref())
        .and_then(|m| m.get("8710/tcp"))
        .and_then(|opt| opt.as_ref())
        .and_then(|v| v.first())
        .and_then(|pb| pb.host_port.as_deref())
        .and_then(|p| p.parse().ok())
        .expect("missing mapped host port for 8710/tcp");
    let hdc_banner = read_tcp_banner_with_retry("127.0.0.1", host_hdc_port, Duration::from_secs(10)).await;
    assert!(
        hdc_banner.starts_with("OHOS-HDC-OK:OSKIT"),
        "unexpected HDC port-forward banner: {hdc_banner}"
    );
    eprintln!(
        "[mobile-e2e] OpenHarmony HDC port forward 127.0.0.1:{host_hdc_port}->8710 ok: {hdc_banner}"
    );

    client.stop_container(&c.id, Some(10)).await.expect("stop ohos");
    client.remove_container(&c.id, true, false).await.expect("rm ohos");

    let needle = oskit_home.display().to_string();
    daemon.shutdown().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        count_qemu_processes_matching(&needle),
        0,
        "residual QEMU processes left after OpenHarmony E2E shutdown"
    );
    let _ = fs::remove_dir_all(&test_dir);
}

#[tokio::test]
async fn e2e_external_provider_discovery_lifecycle_and_missing_platform_guidance() {
    let test_dir = isolated_test_dir("external-provider");
    let oskit_home = test_dir.join("oskit-home");
    let plugin_dir = oskit_home.join("runtime/plugins");
    let trace_log = test_dir.join("provider-trace.log");
    fs::create_dir_all(&plugin_dir).unwrap();

    // Executable mock JSON-RPC 2.0 external provider script.
    let provider_bin = plugin_dir.join("oskit-provider-mocksim");
    let script = format!(
        r#"#!/usr/bin/env python3
import json, sys, os

TRACE_PATH = {trace_path:?}

def record(event, detail=""):
    with open(TRACE_PATH, "a", encoding="utf-8") as f:
        f.write(f"{{event}}:{{detail}}\n")

instances = {{}}

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {{}}

    if method == "provider.capabilities":
        res = {{
            "name": "mocksim",
            "version": "0.1.0-test",
            "license": "Apache-2.0",
            "supported_platforms": ["ios/simulator", "harmonyos/*"],
            "host_requirements": ["python3"],
            "supports_snapshot": False,
            "supports_forward": True,
            "supports_file_sync": False,
            "description": "Mock external provider for E2E verification"
        }}
    elif method == "instance.create":
        iid = params["instance_id"]
        instances[iid] = {{"state": "created", "platform": params.get("platform")}}
        record("instance.create", iid)
        res = {{
            "instance_id": iid,
            "state": "created",
            "ready": False,
            "device_id": f"SIM-{{iid[:8]}}"
        }}
    elif method == "instance.start":
        iid = params["instance_id"]
        if iid in instances:
            instances[iid]["state"] = "running"
        record("instance.start", iid)
        res = {{
            "instance_id": iid,
            "state": "running",
            "ready": True,
            "endpoint": f"simctl://{{iid[:8]}}",
            "device_id": f"SIM-{{iid[:8]}}"
        }}
    elif method == "instance.exec":
        iid = params["instance_id"]
        cmd = params.get("cmd") or []
        record("instance.exec", f"{{iid}}|{{' '.join(cmd)}}")
        res = {{
            "exit_code": 0,
            "stdout": f"MOCKSIM_EXEC_OK:{{' '.join(cmd)}}\n",
            "stderr": ""
        }}
    elif method == "instance.stop":
        iid = params["instance_id"]
        if iid in instances:
            instances[iid]["state"] = "stopped"
        record("instance.stop", iid)
        res = {{
            "instance_id": iid,
            "state": "stopped",
            "ready": False
        }}
    elif method == "instance.destroy":
        iid = params["instance_id"]
        instances.pop(iid, None)
        record("instance.destroy", iid)
        res = {{"destroyed": True}}
    else:
        sys.stdout.write(json.dumps({{
            "jsonrpc": "2.0",
            "id": rid,
            "error": {{"code": -32601, "message": f"unknown method {{method}}"}}
        }}) + "\n")
        sys.stdout.flush()
        continue

    sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": res}}) + "\n")
    sys.stdout.flush()
"#,
        trace_path = trace_log.display().to_string()
    );
    write_executable(&provider_bin, &script);

    let paths = OskitPaths::from_root(oskit_home.clone());
    let daemon = RunningDaemon::start(DaemonConfig::from_paths(paths.clone(), None))
        .await
        .expect("start oskitd");
    let client = OskitClient::new(Endpoint::Unix(paths.unix_socket_path()));

    // 1. Discover provider via API `GET /oskit/v1/providers` and CLI `oskit provider ls --json`.
    let providers = client
        .list_providers()
        .await
        .expect("GET /oskit/v1/providers");
    let found = providers
        .iter()
        .find(|p| p.name == "mocksim")
        .expect("expected mocksim provider discovered");
    assert_eq!(found.version, "0.1.0-test");
    assert_eq!(found.license, "Apache-2.0");
    assert!(found.platforms.contains(&"ios/simulator".to_string()));
    assert!(found.supports_port_forward);

    let cli_out = tokio::process::Command::new(env!("CARGO_BIN_EXE_oskit"))
        .args([
            "--home",
            oskit_home.to_str().unwrap(),
            "--host",
            &format!("unix://{}", paths.unix_socket_path().display()),
            "provider",
            "ls",
            "--json",
        ])
        .output()
        .await
        .expect("run oskit provider ls --json");
    assert!(
        cli_out.status.success(),
        "oskit provider ls failed: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_providers: Vec<ExternalProviderInfo> =
        serde_json::from_slice(&cli_out.stdout).expect("parse provider ls JSON");
    assert!(cli_providers.iter().any(|p| p.name == "mocksim"));

    // 2. Full `ios/simulator` lifecycle via mock External Provider.
    let created = client
        .create_container(
            Some("ios-sim-e2e"),
            Some("ios/simulator"),
            &ContainerCreateRequest {
                image: Some("ios/simulator:18.0".to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("create ios/simulator container");

    client
        .start_container(&created.id)
        .await
        .expect("start ios/simulator container");

    let ps = client
        .list_containers(false, None)
        .await
        .expect("list running containers");
    assert!(
        ps.iter().any(|c| c.id == created.id && c.state == "running"),
        "ios/simulator container missing from ps"
    );

    let insp = client
        .inspect_container(&created.id)
        .await
        .expect("inspect ios/simulator container");
    assert_eq!(insp.platform.as_deref(), Some("ios/simulator"));
    assert_eq!(
        insp.extra
            .get("OskitExternalProvider")
            .and_then(|v| v.as_str()),
        Some("mocksim")
    );
    assert_eq!(
        insp.extra
            .get("OskitExternalEndpoint")
            .and_then(|v| v.as_str()),
        Some(format!("simctl://{}", &created.id[..8]).as_str())
    );

    let exec_res = client
        .exec_collect(&created.id, &["xcrun", "simctl", "list"], None, None)
        .await
        .expect("exec via external provider");
    assert_eq!(exec_res.exit_code, 0);
    assert_eq!(
        exec_res.stdout_lossy().trim(),
        "MOCKSIM_EXEC_OK:xcrun simctl list"
    );

    client
        .stop_container(&created.id, Some(5))
        .await
        .expect("stop ios/simulator container");

    let stopped_insp = client
        .inspect_container(&created.id)
        .await
        .expect("inspect stopped ios/simulator");
    assert_eq!(
        stopped_insp.state.as_ref().map(|s| s.status.as_str()),
        Some("exited")
    );

    client
        .remove_container(&created.id, false, false)
        .await
        .expect("rm ios/simulator container");

    let trace = fs::read_to_string(&trace_log).expect("read provider trace log");
    for expected_step in [
        format!("instance.create:{}", created.id),
        format!("instance.start:{}", created.id),
        format!("instance.exec:{}|xcrun simctl list", created.id),
        format!("instance.stop:{}", created.id),
        format!("instance.destroy:{}", created.id),
    ] {
        assert!(
            trace.contains(&expected_step),
            "provider trace missing `{expected_step}`:\n{trace}"
        );
    }

    // 3. Uninstalled external provider platform (`ios/arm64`) returns clear actionable error.
    match client
        .create_container(
            Some("ios-arm64-missing"),
            Some("ios/arm64"),
            &ContainerCreateRequest {
                image: Some("ios/arm64:18.0".to_string()),
                ..Default::default()
            },
        )
        .await
    {
        Err(ClientError::Api { status, message }) => {
            assert!(
                status == 501 || status == 400,
                "expected 501/400 for missing provider, got {status}: {message}"
            );
            assert!(
                message.contains("ios/arm64")
                    && message.contains("oskit-provider-")
                    && message.contains("OSKIT_PROVIDER_DIRS")
                    && message.contains("Apache-2.0")
                    && message.contains("GPL/AGPL"),
                "missing guidance in error message: {message}"
            );
        }
        other => panic!("expected missing provider error for ios/arm64, got {other:?}"),
    }

    daemon.shutdown().await;
    let _ = fs::remove_dir_all(&test_dir);
}

#[tokio::test]
async fn cli_image_bootstrap_android_and_openharmony_offline_and_online() {
    let test_dir = isolated_test_dir("cli-boot");
    let rootfs_dir = test_dir.join("rootfs");
    let nb_dir = test_dir.join("native-bridge");
    let oskit_home = test_dir.join("home");
    build_minimal_busybox_rootfs(&rootfs_dir);
    fs::create_dir_all(&nb_dir).unwrap();
    fs::write(nb_dir.join("bridge.txt"), "cli-nb-marker\n").unwrap();

    let oskit_bin = env!("CARGO_BIN_EXE_oskit");
    let ws = workspace_root();

    // 1. Offline CLI `oskit image bootstrap android` (no daemon running -> direct ImageDb write).
    let out_android = tokio::process::Command::new(oskit_bin)
        .current_dir(&ws)
        .args([
            "--home",
            oskit_home.to_str().unwrap(),
            "image",
            "bootstrap",
            "android",
            "--arch",
            "amd64",
            "--tag",
            "oskit/android:cli-e2e",
            "--rootfs-dir",
            rootfs_dir.to_str().unwrap(),
            "--native-bridge-dir",
            nb_dir.to_str().unwrap(),
            "--disk-gb",
            "1",
            "--json",
        ])
        .output()
        .await
        .expect("run oskit image bootstrap android");
    assert!(
        out_android.status.success(),
        "cli android bootstrap failed: stderr={}",
        String::from_utf8_lossy(&out_android.stderr)
    );
    let android_json: serde_json::Value =
        serde_json::from_slice(&out_android.stdout).expect("parse android bootstrap JSON");
    assert_eq!(android_json["os"], "android");
    assert_eq!(android_json["architecture"], "amd64");

    // 2. Start daemon and run online CLI `oskit image bootstrap openharmony` via HTTP endpoint.
    let paths = OskitPaths::from_root(oskit_home.clone());
    let daemon = RunningDaemon::start(DaemonConfig::from_paths(paths.clone(), None))
        .await
        .expect("start oskitd");
    let client = OskitClient::new(Endpoint::Unix(paths.unix_socket_path()));

    let out_ohos = tokio::process::Command::new(oskit_bin)
        .current_dir(&ws)
        .args([
            "--home",
            oskit_home.to_str().unwrap(),
            "--host",
            &format!("unix://{}", paths.unix_socket_path().display()),
            "image",
            "bootstrap",
            "openharmony",
            "--arch",
            "amd64",
            "--tag",
            "oskit/openharmony:cli-e2e",
            "--rootfs-dir",
            rootfs_dir.to_str().unwrap(),
            "--disk-gb",
            "1",
            "--json",
        ])
        .output()
        .await
        .expect("run oskit image bootstrap openharmony");
    assert!(
        out_ohos.status.success(),
        "cli openharmony bootstrap failed: stderr={}",
        String::from_utf8_lossy(&out_ohos.stderr)
    );

    let android_img = client
        .inspect_image("oskit/android:cli-e2e")
        .await
        .expect("inspect cli android image");
    assert_eq!(android_img.os.as_deref(), Some("android"));
    assert_eq!(android_img.architecture.as_deref(), Some("amd64"));
    assert!(
        android_img
            .config
            .as_ref()
            .and_then(|c| c.exposed_ports.as_ref())
            .is_some_and(|p| p.contains_key("5555/tcp"))
    );

    let ohos_img = client
        .inspect_image("oskit/openharmony:cli-e2e")
        .await
        .expect("inspect cli openharmony image");
    assert_eq!(ohos_img.os.as_deref(), Some("openharmony"));
    assert_eq!(ohos_img.architecture.as_deref(), Some("amd64"));
    assert!(
        ohos_img
            .config
            .as_ref()
            .and_then(|c| c.exposed_ports.as_ref())
            .is_some_and(|p| p.contains_key("8710/tcp"))
    );

    daemon.shutdown().await;
    let _ = fs::remove_dir_all(&test_dir);
}
