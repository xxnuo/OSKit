//! End-to-end daemon test verifying `OskitEngine` bind-mount `virtiofs` option wiring:
//! `-v host:guest:virtiofs`, `-v host:guest:ro,virtiofs`, `--storage-opt bind=virtiofs`,
//! and label `io.oskit.bind=virtiofs` on real KVM + QEMU 11.2.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use futures_util::StreamExt;
use oskit::api_types::{LocalImageImportRequest, LocalImageImportResponse};
use oskit::daemon::{DaemonConfig, RunningDaemon};
use oskit::paths::OskitPaths;
use oskit_client::{ContainerCreateRequest, Endpoint, HostConfig, OskitClient, Transport};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn daemon_virtiofs_bind_options_mount_real_virtiofs_on_kvm() {
    let ws = workspace_root();
    let base_dir = ws.join(".tmp/base-linux-amd64");
    let base_raw = base_dir.join("base.raw");
    let vmlinuz = base_dir.join("vmlinuz");
    if !Path::new("/dev/kvm").exists() || !base_raw.is_file() || !vmlinuz.is_file() {
        eprintln!("skipping daemon virtiofs test: KVM or .tmp/base-linux-amd64 unavailable");
        return;
    }

    let test_dir = ws
        .join(".tmp/test-oskit")
        .join(format!("dvfs-{}", std::process::id()));
    let _ = fs::remove_dir_all(&test_dir);
    let rw_dir = test_dir.join("rw");
    let ro_dir = test_dir.join("ro");
    fs::create_dir_all(&rw_dir).unwrap();
    fs::create_dir_all(&ro_dir).unwrap();
    fs::write(ro_dir.join("hello.txt"), "from-host-ro").unwrap();

    let paths = OskitPaths::from_root(test_dir.join("home"));
    let daemon = RunningDaemon::start(DaemonConfig::from_paths(paths.clone(), None))
        .await
        .expect("start oskitd");
    let endpoint = Endpoint::Unix(paths.unix_socket_path());
    let client = OskitClient::new(endpoint.clone());
    let raw = Transport::new(endpoint, "");

    let imp_payload = serde_json::to_vec(&LocalImageImportRequest {
        tag: "oskit/linux-base:vfs".to_string(),
        base_raw_path: base_raw.display().to_string(),
        kernel_path: Some(vmlinuz.display().to_string()),
        os: Some("linux".to_string()),
        arch: Some("amd64".to_string()),
        cpus: Some(2),
        memory_mib: Some(512),
        auto_warmup: false,
        ..Default::default()
    })
    .unwrap();
    let imp_resp = raw
        .request(
            "POST",
            "/oskit/v1/images/import-local",
            &[("Content-Type", "application/json")],
            Some(&imp_payload),
        )
        .await
        .unwrap();
    assert!(imp_resp.is_success());
    let _: LocalImageImportResponse =
        serde_json::from_slice(&imp_resp.read_all_bytes().await.unwrap()).unwrap();

    type VirtiofsCase<'a> = (&'a str, HostConfig, Option<HashMap<String, String>>);
    let cases: [VirtiofsCase<'_>; 3] = [
        (
            "vfs-opt",
            HostConfig {
                binds: Some(vec![
                    format!("{}:/mnt/rw:virtiofs", rw_dir.display()),
                    format!("{}:/mnt/ro:ro,virtiofs", ro_dir.display()),
                ]),
                cpu_count: Some(2),
                memory: Some(512 * 1024 * 1024),
                ..Default::default()
            },
            None,
        ),
        (
            "vfs-storage-opt",
            HostConfig {
                binds: Some(vec![
                    format!("{}:/mnt/rw:rw", rw_dir.display()),
                    format!("{}:/mnt/ro:ro", ro_dir.display()),
                ]),
                storage_opt: Some(HashMap::from([("bind".to_string(), "virtiofs".to_string())])),
                cpu_count: Some(2),
                memory: Some(512 * 1024 * 1024),
                ..Default::default()
            },
            None,
        ),
        (
            "vfs-label",
            HostConfig {
                binds: Some(vec![
                    format!("{}:/mnt/rw", rw_dir.display()),
                    format!("{}:/mnt/ro:ro", ro_dir.display()),
                ]),
                cpu_count: Some(2),
                memory: Some(512 * 1024 * 1024),
                ..Default::default()
            },
            Some(HashMap::from([(
                "io.oskit.bind".to_string(),
                "virtiofs".to_string(),
            )])),
        ),
    ];

    for (name, hc, labels) in cases {
        let created = client
            .create_container(
                Some(name),
                None,
                &ContainerCreateRequest {
                    image: Some("oskit/linux-base:vfs".to_string()),
                    cmd: Some(vec![
                        "/bin/sh".to_string(),
                        "-c".to_string(),
                        format!(
                            "set -eu; grep ' /mnt/rw virtiofs ' /proc/mounts; grep ' /mnt/ro virtiofs ' /proc/mounts; cat /mnt/ro/hello.txt; printf '{name}' > /mnt/rw/{name}.txt; sync"
                        ),
                    ]),
                    labels,
                    host_config: Some(hc),
                    ..Default::default()
                },
            )
            .await
            .expect("create virtiofs container");
        client.start_container(&created.id).await.expect("start container");
        let wait = client.wait_container(&created.id).await.expect("wait container");
        let mut stream = client
            .container_logs(&created.id, false, true, true, None)
            .await
            .unwrap();
        let mut log_bytes = Vec::new();
        while let Some(frame) = stream.next().await {
            log_bytes.extend_from_slice(&frame.unwrap().data);
        }
        let logs = String::from_utf8_lossy(&log_bytes);
        assert_eq!(wait.status_code, 0, "{name} failed: logs={logs}");
        assert!(logs.contains("from-host-ro"), "{name} logs={logs}");
        assert_eq!(
            fs::read_to_string(rw_dir.join(format!("{name}.txt"))).unwrap(),
            name
        );
        client.remove_container(&created.id, true, false).await.unwrap();
    }

    daemon.shutdown().await;
    let _ = fs::remove_dir_all(&test_dir);
}
