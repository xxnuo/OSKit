//! End-to-end tests for `oskitd` (Docker Engine API v1.48 + `/oskit/v1/*`) on real KVM + QEMU.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use futures_util::StreamExt;
use oskit::api_types::{EngineStatusResponse, LocalImageImportRequest, LocalImageImportResponse};
use oskit::daemon::{DaemonConfig, RunningDaemon};
use oskit::paths::OskitPaths;
use oskit_client::{
    ClientError, ContainerCreateRequest, DoctorReport, Endpoint, ExecCreateRequest, HostConfig,
    NetworkCreateRequest, OskitClient, TarInput, Transport, VolumeCreateRequest, WarmupRequest,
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

#[tokio::test]
async fn daemon_http_protocol_version_negotiation_and_metadata_endpoints() {
    let test_dir = isolated_test_dir("http-proto");
    let paths = OskitPaths::from_root(test_dir.join("oskit-home"));
    let cfg = DaemonConfig::from_paths(paths.clone(), Some("127.0.0.1:0".parse().unwrap()));
    let daemon = RunningDaemon::start(cfg).await.expect("start oskitd");

    let client = OskitClient::new(Endpoint::Unix(paths.unix_socket_path()));
    assert_eq!(client.ping().await.unwrap(), "OK");

    let ver = client.version().await.unwrap();
    assert_eq!(ver.api_version, "1.48");
    assert_eq!(ver.min_api_version.as_deref(), Some("1.24"));

    // API version < 1.24 must be rejected with HTTP 400.
    let old_client = client.clone().with_api_version("v1.23");
    match old_client.version().await {
        Err(ClientError::Api { status: 400, .. }) => {}
        other => panic!("expected 400 Bad Request for v1.23, got {other:?}"),
    }

    // Verify TCP listener works identically to Unix socket.
    let tcp_addr = daemon.tcp_local_addr.expect("TCP listener bound");
    let tcp_client =
        OskitClient::from_endpoint_str(&format!("tcp://127.0.0.1:{}", tcp_addr.port())).unwrap();
    assert_eq!(tcp_client.ping().await.unwrap(), "OK");

    // Verify /oskit/v1/registry/insecure, /oskit/v1/doctor, /oskit/v1/storage/status, /networks.
    let reg_cfg = client.registry_insecure_add("10.0.0.50:5000").await.unwrap();
    assert!(
        reg_cfg
            .insecure_registries
            .contains(&"10.0.0.50:5000".to_string())
    );
    let reg_cfg2 = client
        .registry_insecure_remove("10.0.0.50:5000")
        .await
        .unwrap();
    assert!(
        !reg_cfg2
            .insecure_registries
            .contains(&"10.0.0.50:5000".to_string())
    );

    let storage = client.storage_status().await.unwrap();
    assert!(!storage.root_dir.is_empty());

    let doctor = client.doctor().await.unwrap();
    assert!(!doctor.checks.is_empty());

    let created_net = client
        .create_network(&NetworkCreateRequest {
            name: "ci-isolated".to_string(),
            internal: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();
    let net_list = client.list_networks().await.unwrap();
    assert!(net_list.iter().any(|n| n.name == "bridge"));
    assert!(net_list.iter().any(|n| n.id == created_net.id));
    client.remove_network("ci-isolated").await.unwrap();

    daemon.shutdown().await;
    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn cli_binary_autostart_setup_doctor_and_engine_lifecycle() {
    let test_dir = isolated_test_dir("cli-autostart");
    let oskit_home = test_dir.join("oskit-home");
    let docker_cfg = test_dir.join("docker-config");
    fs::create_dir_all(&docker_cfg).unwrap();

    let oskit_bin = env!("CARGO_BIN_EXE_oskit");

    // 1. `oskit setup --use` writes `~/.docker/contexts/meta/<sha256("oskit")>/meta.json` non-intrusively.
    let setup_out = Command::new(oskit_bin)
        .args(["--home", oskit_home.to_str().unwrap(), "setup", "--use"])
        .env("DOCKER_CONFIG", &docker_cfg)
        .env_remove("DOCKER_HOST")
        .env_remove("OSKIT_HOST")
        .output()
        .expect("run oskit setup --use");
    assert!(
        setup_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&setup_out.stderr)
    );
    let cfg_json: serde_json::Value =
        serde_json::from_slice(&fs::read(docker_cfg.join("config.json")).unwrap()).unwrap();
    assert_eq!(cfg_json["currentContext"], "oskit");

    // 2. Running `oskit doctor --json` when `oskitd` is stopped must auto-start `oskitd`!
    let t_auto = Instant::now();
    let doc_out = Command::new(oskit_bin)
        .args(["--home", oskit_home.to_str().unwrap(), "doctor", "--json"])
        .env_remove("DOCKER_HOST")
        .env_remove("OSKIT_HOST")
        .output()
        .expect("run oskit doctor --json with auto-start");
    let auto_ms = t_auto.elapsed().as_millis();
    assert!(
        doc_out.status.success(),
        "oskit doctor failed: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let report: DoctorReport = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert!(report.healthy);
    eprintln!("[OSKit E2E] CLI auto-start + doctor roundtrip completed in {auto_ms}ms");

    // 3. `oskit engine status --json` confirms background daemon is alive.
    let st_out = Command::new(oskit_bin)
        .args([
            "--home",
            oskit_home.to_str().unwrap(),
            "engine",
            "status",
            "--json",
        ])
        .env_remove("DOCKER_HOST")
        .env_remove("OSKIT_HOST")
        .output()
        .unwrap();
    assert!(st_out.status.success());
    let st: EngineStatusResponse = serde_json::from_slice(&st_out.stdout).unwrap();
    assert!(st.running);
    assert!(st.pid.is_some());

    // 4. `oskit engine stop` shuts down background daemon cleanly.
    let stop_out = Command::new(oskit_bin)
        .args(["--home", oskit_home.to_str().unwrap(), "engine", "stop"])
        .env_remove("DOCKER_HOST")
        .env_remove("OSKIT_HOST")
        .output()
        .unwrap();
    assert!(stop_out.status.success());

    let st_after = Command::new(oskit_bin)
        .args([
            "--home",
            oskit_home.to_str().unwrap(),
            "engine",
            "status",
            "--json",
        ])
        .env_remove("DOCKER_HOST")
        .env_remove("OSKIT_HOST")
        .output()
        .unwrap();
    let st2: EngineStatusResponse = serde_json::from_slice(&st_after.stdout).unwrap();
    assert!(!st2.running);

    let _ = fs::remove_dir_all(&test_dir);
}


#[tokio::test]
async fn e2e_real_kvm_daemon_cold_warm_snapshot_exec_cp_and_cow_volume() {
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

    let test_dir = isolated_test_dir("kvm-e2e");
    let paths = OskitPaths::from_root(test_dir.join("oskit-home"));
    let daemon = RunningDaemon::start(DaemonConfig::from_paths(paths.clone(), None))
        .await
        .expect("start real oskitd");

    let endpoint = Endpoint::Unix(paths.unix_socket_path());
    let client = OskitClient::new(endpoint.clone());
    let raw_transport = Transport::new(endpoint.clone(), "");

    // =========================================================================
    // 1. Import `.tmp/base-linux-amd64/{vmlinuz,base.raw}` as `oskit/linux-base:test`
    //    and verify `/images/json`, percent-encoded image inspect, and `/info`.
    // =========================================================================
    let import_req = LocalImageImportRequest {
        tag: "oskit/linux-base:test".to_string(),
        base_raw_path: base_raw.display().to_string(),
        kernel_path: Some(vmlinuz.display().to_string()),
        os: Some("linux".to_string()),
        arch: Some("amd64".to_string()),
        cpus: Some(2),
        memory_mib: Some(512),
        auto_warmup: false,
        ..Default::default()
    };
    let import_payload = serde_json::to_vec(&import_req).unwrap();
    let import_http = raw_transport
        .request(
            "POST",
            "/oskit/v1/images/import-local",
            &[("Content-Type", "application/json")],
            Some(&import_payload),
        )
        .await
        .expect("POST /oskit/v1/images/import-local");
    assert!(
        import_http.is_success(),
        "import-local failed with status {}",
        import_http.status
    );
    let imported: LocalImageImportResponse =
        serde_json::from_slice(&import_http.read_all_bytes().await.unwrap()).unwrap();
    assert!(imported.id.starts_with("sha256:"));
    assert_eq!(imported.os, "linux");
    assert_eq!(imported.architecture, "amd64");

    let images = client.list_images(false).await.expect("GET /images/json");
    assert_eq!(images.len(), 1);
    assert!(
        images[0]
            .repo_tags
            .as_ref()
            .unwrap()
            .iter()
            .any(|t| t.contains("oskit/linux-base:test"))
    );

    // Verify percent-encoded slashes in `/images/{name}/tag` & `/images/{name}/json`.
    client
        .tag_image(
            "oskit/linux-base:test",
            "127.0.0.1:5000/oskit/linux-base",
            Some("24.04"),
        )
        .await
        .expect("tag image with registry host and nested slashes");
    let img_inspect = client
        .inspect_image("127.0.0.1:5000/oskit/linux-base:24.04")
        .await
        .expect("inspect percent-encoded image name");
    assert_eq!(img_inspect.id, imported.id);

    let info = client.info().await.expect("GET /info");
    assert_eq!(info.images, 1);
    assert!(
        matches!(
            info.driver.as_deref(),
            Some("oskit-reflink" | "oskit-qcow2")
        ),
        "unexpected storage driver {:?}",
        info.driver
    );

    // =========================================================================
    // 2. Cold-boot one-shot container running `uname -a` and verify output & exit code 0.
    // =========================================================================
    let t_cold_start = Instant::now();
    let cold_created = client
        .create_container(
            Some("cold-uname"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/linux-base:test".to_string()),
                cmd: Some(vec!["uname".to_string(), "-a".to_string()]),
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

    client
        .start_container(&cold_created.id)
        .await
        .expect("start cold container");
    let cold_boot_elapsed = t_cold_start.elapsed();

    let cold_wait = client
        .wait_container(&cold_created.id)
        .await
        .expect("wait cold container");
    let cold_total_elapsed = t_cold_start.elapsed();
    assert_eq!(cold_wait.status_code, 0, "cold container exit code must be 0");

    let mut log_stream = client
        .container_logs(&cold_created.id, false, true, true, None)
        .await
        .expect("read cold container logs");
    let mut cold_output = Vec::new();
    while let Some(frame) = log_stream.next().await {
        cold_output.extend_from_slice(&frame.unwrap().data);
    }
    let cold_stdout = String::from_utf8_lossy(&cold_output);
    assert!(
        cold_stdout.contains("Linux"),
        "expected `Linux` in `uname -a` output, got: {cold_stdout}"
    );

    let cold_inspect = client.inspect_container(&cold_created.id).await.unwrap();
    assert_eq!(
        cold_inspect.extra.get("OskitBootKind").and_then(|v| v.as_str()),
        Some("cold")
    );
    eprintln!(
        "[OSKit E2E] Cold boot start={}ms, total(boot+uname+shutdown)={}ms | output={}",
        cold_boot_elapsed.as_millis(),
        cold_total_elapsed.as_millis(),
        cold_stdout.trim()
    );
    client
        .remove_container(&cold_created.id, true, false)
        .await
        .unwrap();

    // =========================================================================
    // 3. Capture `SharedRam` CoW warmup snapshot and measure consecutive warm restores!
    // =========================================================================
    let t_warmup = Instant::now();
    let warmup_resp = client
        .warmup_snapshot(&WarmupRequest {
            image: "oskit/linux-base:test".to_string(),
            cpus: Some(2),
            memory_mib: Some(512),
            force: true,
        })
        .await
        .expect("capture SharedRam CoW warmup snapshot");
    let warmup_elapsed = t_warmup.elapsed();
    assert!(!warmup_resp.reused);
    assert_eq!(warmup_resp.cpus, 2);
    assert_eq!(warmup_resp.memory_mib, 512);
    eprintln!(
        "[OSKit E2E] SharedRam warmup captured in {}ms (snapshot={}, disk_footprint={} KiB)",
        warmup_elapsed.as_millis(),
        &warmup_resp.snapshot_id[..16],
        warmup_resp.size_bytes / 1024
    );

    let snaps = client.list_snapshots().await.unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].id, warmup_resp.snapshot_id);

    // Run 3 consecutive warm-restored containers and record restore timings!
    let mut warm_start_times_ms = Vec::new();
    for round in 1..=3 {
        let name = format!("warm-run-{round}");
        let created = client
            .create_container(
                Some(&name),
                None,
                &ContainerCreateRequest {
                    image: Some("oskit/linux-base:test".to_string()),
                    cmd: Some(vec![
                        "/bin/sh".to_string(),
                        "-c".to_string(),
                        format!("printf 'WARM_OK_{round}:'; uname -srm"),
                    ]),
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
        client
            .start_container(&created.id)
            .await
            .expect("start warm container");
        let start_ms = t0.elapsed().as_millis();
        warm_start_times_ms.push(start_ms);

        let waited = client.wait_container(&created.id).await.unwrap();
        let total_ms = t0.elapsed().as_millis();
        assert_eq!(waited.status_code, 0);

        let inspect = client.inspect_container(&created.id).await.unwrap();
        assert_eq!(
            inspect.extra.get("OskitBootKind").and_then(|v| v.as_str()),
            Some("warm_snapshot"),
            "container must boot via SharedRam CoW warm_snapshot"
        );

        let mut logs = client
            .container_logs(&created.id, false, true, true, None)
            .await
            .unwrap();
        let mut out = Vec::new();
        while let Some(f) = logs.next().await {
            out.extend_from_slice(&f.unwrap().data);
        }
        let out_str = String::from_utf8_lossy(&out);
        assert!(
            out_str.contains(&format!("WARM_OK_{round}:Linux")),
            "unexpected warm output: {out_str}"
        );
        eprintln!(
            "[OSKit E2E] Warm restore #{round}: start_container={}ms, total_lifecycle={}ms | {}",
            start_ms,
            total_ms,
            out_str.trim()
        );

        client
            .remove_container(&created.id, true, false)
            .await
            .unwrap();
    }

    // =========================================================================
    // 4. Test long-lived VM with Named Block Volume (`:cow`), `create_exec` + `start_exec`,
    //    `put_archive` / `get_archive` (`cp`), Docker label filters, and cleanup!
    // =========================================================================
    let vol = client
        .create_volume(&VolumeCreateRequest::oskit_block(
            "rk-cow-cache",
            "128M",
            "cow",
            "ext4",
        ))
        .await
        .expect("create Named Block Volume");
    assert_eq!(vol.name, "rk-cow-cache");

    let worker_a = client
        .create_container(
            Some("worker-cow-a"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/linux-base:test".to_string()),
                labels: Some(HashMap::from([
                    ("com.docker.compose.project".to_string(), "runnerkit".to_string()),
                    ("com.docker.compose.service".to_string(), "builder".to_string()),
                ])),
                host_config: Some(HostConfig {
                    binds: Some(vec!["rk-cow-cache:/cache:cow".to_string()]),
                    cpu_count: Some(2),
                    memory: Some(512 * 1024 * 1024),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("create worker-cow-a");

    let t_worker = Instant::now();
    client
        .start_container(&worker_a.id)
        .await
        .expect("start long-lived worker-cow-a");
    eprintln!(
        "[OSKit E2E] Warm boot with Named Block Volume (:cow) hot-swapped in {}ms",
        t_worker.elapsed().as_millis()
    );

    // Verify Docker Compose label filtering on `GET /containers/json`.
    let compose_filters = HashMap::from([(
        "label".to_string(),
        vec![
            "com.docker.compose.project=runnerkit".to_string(),
            "com.docker.compose.service=builder".to_string(),
        ],
    )]);
    let filtered = client
        .list_containers(false, Some(&compose_filters))
        .await
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].id, worker_a.id);

    // 4a. `exec_collect` (`create_exec` + `start_exec` + mux output + exit code) on mounted `:cow` volume!
    let exec_out = client
        .exec_collect(
            &worker_a.id,
            &[
                "/bin/sh",
                "-c",
                "echo 'cow-isolated-data-99' > /cache/artifact.txt && cat /cache/artifact.txt",
            ],
            Some(&["BUILD_ID=rk-99"]),
            Some("/cache"),
        )
        .await
        .expect("exec_collect on /cache");
    assert_eq!(exec_out.exit_code, 0, "stderr={}", exec_out.stderr_lossy());
    assert_eq!(exec_out.stdout_lossy().trim(), "cow-isolated-data-99");

    // 4b. Bidirectional hijacked stdin + stdout over `create_exec` + `start_exec`!
    let exec_stdin = client
        .create_exec(
            &worker_a.id,
            &ExecCreateRequest {
                attach_stdin: Some(true),
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                tty: Some(false),
                cmd: vec!["/bin/sh".into(), "-c".into(), "tr 'a-z' 'A-Z'".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let hijacked = client
        .start_exec(&exec_stdin.id, false, false)
        .await
        .unwrap();
    let (mut mux_rd, mut mux_wr) = hijacked.into_mux_split();
    mux_wr.write_stdin(b"hello oskit hijack\n").await.unwrap();
    mux_wr.shutdown().await.unwrap();
    let mut upper_out = Vec::new();
    while let Some(frame) = mux_rd.next_frame().await.unwrap() {
        upper_out.extend_from_slice(&frame.data);
    }
    assert_eq!(
        String::from_utf8_lossy(&upper_out).trim(),
        "HELLO OSKIT HIJACK"
    );

    // 4c. Concurrent `:cow` isolation check: launch `worker-cow-b` mounting the same `rk-cow-cache:/cache:cow`
    //     and confirm `worker-cow-a`'s transient CoW write does NOT leak into `worker-cow-b`!
    let worker_b = client
        .create_container(
            Some("worker-cow-b"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/linux-base:test".to_string()),
                host_config: Some(HostConfig {
                    binds: Some(vec!["rk-cow-cache:/cache:cow".to_string()]),
                    cpu_count: Some(2),
                    memory: Some(512 * 1024 * 1024),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.start_container(&worker_b.id).await.unwrap();
    let iso_check = client
        .exec_collect(
            &worker_b.id,
            &["/bin/sh", "-c", "test ! -e /cache/artifact.txt && echo ISOLATED_OK"],
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(iso_check.exit_code, 0);
    assert_eq!(iso_check.stdout_lossy().trim(), "ISOLATED_OK");

    // 4d. `copy_to_vm` (`PUT /archive`) & `copy_from_vm` (`GET /archive`) + `HEAD /archive` stat header!
    let host_src_dir = test_dir.join("cp-upload");
    let host_dst_dir = test_dir.join("cp-download");
    fs::create_dir_all(&host_src_dir).unwrap();
    let src_file = host_src_dir.join("payload.txt");
    let payload_bytes = b"OSKit Docker-compatible archive copy payload 1234567890\n";
    fs::write(&src_file, payload_bytes).unwrap();

    client
        .copy_to_vm(&worker_a.id, &src_file, "/cache")
        .await
        .expect("copy_to_vm PUT /archive");

    let head_resp = raw_transport
        .request(
            "HEAD",
            &format!("/v1.48/containers/{}/archive?path=%2Fcache%2Fpayload.txt", worker_a.id),
            &[],
            None,
        )
        .await
        .unwrap();
    assert_eq!(head_resp.status, 200);
    assert!(
        head_resp
            .headers
            .get("x-docker-container-path-stat")
            .is_some(),
        "HEAD /archive must return X-Docker-Container-Path-Stat for `docker cp`"
    );

    client
        .copy_from_vm(&worker_a.id, "/cache/payload.txt", &host_dst_dir)
        .await
        .expect("copy_from_vm GET /archive");
    let downloaded = fs::read(host_dst_dir.join("payload.txt")).expect("downloaded payload.txt");
    assert_eq!(downloaded.as_slice(), payload_bytes);

    // =========================================================================
    // 5. Declarative `OSKitfile` VM Image Build (`POST /build`) & Verification!
    // =========================================================================
    let build_ctx = test_dir.join("build-ctx");
    fs::create_dir_all(&build_ctx).unwrap();
    fs::write(build_ctx.join("hello.txt"), b"OSKit Builder Verified\n").unwrap();
    fs::write(
        build_ctx.join("OSKitfile"),
        "FROM oskit/linux-base:test\nENV BUILT_BY=oskit-builder\nCOPY hello.txt /etc/oskit-hello.txt\nRUN cat /etc/oskit-hello.txt && echo STAMP_42 > /etc/oskit-stamp\n",
    )
    .unwrap();

    let mut build_stream = client
        .build_image(
            TarInput::Path(build_ctx),
            None,
            Some("oskit/built-app:v1"),
            None,
            None,
            false,
        )
        .await
        .expect("POST /build");
    let mut built_image_id: Option<String> = None;
    let mut build_logs = String::new();
    while let Some(ev) = build_stream.next().await {
        let prog = ev.expect("build progress item");
        if let Some(err) = prog.error {
            panic!("OSKitfile build failed: {err}");
        }
        if let Some(s) = prog.stream {
            build_logs.push_str(&s);
        }
        if let Some(aux) = prog.aux
            && let Some(id) = aux.get("ID").and_then(|v| v.as_str())
        {
            built_image_id = Some(id.to_string());
        }
    }
    assert!(
        built_image_id.is_some(),
        "build must emit aux.ID; logs:\n{build_logs}"
    );
    assert!(build_logs.contains("OSKit Builder Verified"));

    // Boot a container from the newly built VM image and verify persisted disk & ENV!
    let built_c = client
        .create_container(
            Some("verify-built-app"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/built-app:v1".to_string()),
                cmd: Some(vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "printf '%s:' \"$BUILT_BY\"; cat /etc/oskit-stamp".into(),
                ]),
                host_config: Some(HostConfig {
                    auto_remove: Some(false),
                    cpu_count: Some(2),
                    memory: Some(512 * 1024 * 1024),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.start_container(&built_c.id).await.unwrap();
    let built_wait = client.wait_container(&built_c.id).await.unwrap();
    assert_eq!(built_wait.status_code, 0);
    let mut built_log_stream = client
        .container_logs(&built_c.id, false, true, true, None)
        .await
        .unwrap();
    let mut built_out = Vec::new();
    while let Some(f) = built_log_stream.next().await {
        built_out.extend_from_slice(&f.unwrap().data);
    }
    assert_eq!(
        String::from_utf8_lossy(&built_out).trim(),
        "oskit-builder:STAMP_42"
    );
    client
        .remove_container(&built_c.id, true, false)
        .await
        .unwrap();

    // 4e. Cleanup containers, volume, snapshot, and daemon!
    client.stop_container(&worker_a.id, Some(3)).await.unwrap();
    client.stop_container(&worker_b.id, Some(3)).await.unwrap();
    client
        .remove_container(&worker_a.id, true, false)
        .await
        .unwrap();
    client
        .remove_container(&worker_b.id, true, false)
        .await
        .unwrap();

    client.remove_volume("rk-cow-cache", false).await.unwrap();
    assert!(client.list_volumes().await.unwrap().volumes.is_empty());

    client
        .remove_snapshot(&warmup_resp.snapshot_id)
        .await
        .unwrap();
    assert!(client.list_snapshots().await.unwrap().is_empty());

    daemon.shutdown().await;
    let _ = fs::remove_dir_all(&test_dir);
}

