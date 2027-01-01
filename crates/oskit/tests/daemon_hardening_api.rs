//! Comprehensive HTTP API & Engine hardening integration tests for `oskitd` (Stage 2B).

use std::collections::HashMap;
use std::fs::{self, File};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use oskit::daemon::{DaemonConfig, RunningDaemon};
use oskit::paths::{OskitPaths, format_unix_rfc3339, now_unix_secs};
use oskit_client::{
    ContainerCreateRequest, Endpoint, HealthConfig, HostConfig, Mount, NetworkCreateRequest,
    OskitClient, RestartPolicy, StreamType, VolumeCreateRequest,
};
use oskit_image::{ImageRef, LocalImportRequest, PackOptions, VmImageConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct TempHome {
    path: PathBuf,
}

impl TempHome {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".tmp")
            .join("scratch")
            .join(format!("daemon-test-{name}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp home");
        Self { path: dir }
    }

    fn paths(&self) -> OskitPaths {
        OskitPaths::from_root(self.path.clone())
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

async fn start_test_daemon(paths: OskitPaths) -> (RunningDaemon, OskitClient, SocketAddr) {
    let cfg = DaemonConfig {
        paths,
        unix_socket: None,
        tcp_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        #[cfg(windows)]
        named_pipe: None,
        max_concurrent_boots: None,
    };
    let daemon = RunningDaemon::start(cfg).await.expect("start daemon");
    let addr = daemon.tcp_local_addr.expect("tcp addr");
    let client = OskitClient::new(
        Endpoint::parse(&format!("tcp://127.0.0.1:{}", addr.port())).expect("tcp endpoint"),
    );
    (daemon, client, addr)
}

fn seed_dummy_image(daemon: &RunningDaemon, tag: &str, labels: &[(&str, &str)], dir: &Path) -> String {
    let raw_path = dir.join(format!("disk-{}.raw", uuid::Uuid::new_v4()));
    let f = File::create(&raw_path).unwrap();
    f.set_len(1024 * 1024).unwrap();
    let mut cfg = VmImageConfig::default_for("linux", "amd64");
    for (k, v) in labels {
        cfg.runtime.labels.insert((*k).to_string(), (*v).to_string());
    }
    let rec = daemon
        .engine
        .image_db
        .import_local_raw_image(LocalImportRequest {
            tag: ImageRef::parse(tag).unwrap(),
            config: cfg,
            raw_path: raw_path.clone(),
            boot_dir: None,
            pack_options: PackOptions::default(),
            seal_readonly: true,
        })
        .expect("import dummy image");
    let _ = fs::remove_file(raw_path);
    rec.id
}

async fn raw_http_request(addr: SocketAddr, req_str: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req_str.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

#[tokio::test]
async fn ping_returns_builder_version_1_header() {
    let home = TempHome::new("ping");
    let (daemon, client, addr) = start_test_daemon(home.paths()).await;

    assert_eq!(client.ping().await.unwrap(), "OK");

    let (status, headers, body) = raw_http_request(
        addr,
        "GET /_ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, "OK");
    assert!(
        headers
            .lines()
            .any(|l| l.eq_ignore_ascii_case("Builder-Version: 1")),
        "missing Builder-Version: 1 header in:\n{headers}"
    );

    let (head_status, head_headers, head_body) = raw_http_request(
        addr,
        "HEAD /_ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(head_status, 200);
    assert!(head_body.is_empty());
    assert!(
        head_headers
            .lines()
            .any(|l| l.eq_ignore_ascii_case("Builder-Version: 1")),
        "HEAD /_ping missing Builder-Version: 1 header"
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn volumes_filters_and_prune_protects_named_volumes() {
    let home = TempHome::new("vol-prune");
    let (daemon, client, _addr) = start_test_daemon(home.paths()).await;

    // 1. Create named volume with compose label, another named volume without label, and an anonymous volume.
    let v_compose = client
        .create_volume(
            &VolumeCreateRequest::oskit_block("compose-data", "64M", "rw", "raw")
                .with_label("com.docker.compose.project", "myproj"),
        )
        .await
        .unwrap();
    assert_eq!(v_compose.name, "compose-data");

    let v_named = client
        .create_volume(&VolumeCreateRequest::oskit_block("keep-named", "64M", "rw", "raw"))
        .await
        .unwrap();
    assert_eq!(v_named.name, "keep-named");

    let v_anon = client
        .create_volume(&VolumeCreateRequest {
            name: None,
            driver: Some("oskit".to_string()),
            driver_opts: Some(HashMap::from([
                ("size".to_string(), "64M".to_string()),
                ("fs".to_string(), "raw".to_string()),
            ])),
            labels: None,
        })
        .await
        .unwrap();

    // 2. Test GET /volumes with `label`, `name`, `driver`, `dangling` filters.
    let by_label = client
        .list_volumes_filtered(Some(&HashMap::from([(
            "label".to_string(),
            vec!["com.docker.compose.project=myproj".to_string()],
        )])))
        .await
        .unwrap();
    assert_eq!(by_label.volumes.len(), 1);
    assert_eq!(by_label.volumes[0].name, "compose-data");

    let by_name = client
        .list_volumes_filtered(Some(&HashMap::from([(
            "name".to_string(),
            vec!["^keep-named$".to_string()],
        )])))
        .await
        .unwrap();
    assert_eq!(by_name.volumes.len(), 1);
    assert_eq!(by_name.volumes[0].name, "keep-named");

    let by_driver = client
        .list_volumes_filtered(Some(&HashMap::from([(
            "driver".to_string(),
            vec!["nonexistent".to_string()],
        )])))
        .await
        .unwrap();
    assert!(by_driver.volumes.is_empty());

    // 3. Default `POST /volumes/prune` (no filters) MUST delete ONLY the anonymous volume and NEVER named volumes!
    let prune1 = client.prune_volumes().await.unwrap();
    assert_eq!(prune1.volumes_deleted, vec![v_anon.name.clone()]);
    assert!(client.inspect_volume("compose-data").await.is_ok());
    assert!(client.inspect_volume("keep-named").await.is_ok());

    // 4. `POST /volumes/prune?filters={"label":["com.docker.compose.project=myproj"]}` deletes matching named volume only!
    let prune2 = client
        .prune_volumes_filtered(Some(&HashMap::from([(
            "label".to_string(),
            vec!["com.docker.compose.project=myproj".to_string()],
        )])))
        .await
        .unwrap();
    assert_eq!(prune2.volumes_deleted, vec!["compose-data".to_string()]);
    assert!(client.inspect_volume("compose-data").await.is_err());
    assert!(client.inspect_volume("keep-named").await.is_ok());

    // 5. `POST /volumes/prune?filters={"all":["true"]}` deletes remaining unused named volume.
    let prune3 = client
        .prune_volumes_filtered(Some(&HashMap::from([(
            "all".to_string(),
            vec!["true".to_string()],
        )])))
        .await
        .unwrap();
    assert_eq!(prune3.volumes_deleted, vec!["keep-named".to_string()]);
    assert!(client.inspect_volume("keep-named").await.is_err());

    daemon.shutdown().await;
}

#[tokio::test]
async fn delete_container_with_v_flag_removes_anonymous_volumes_only() {
    let home = TempHome::new("rm-anon-vol");
    let (daemon, client, _addr) = start_test_daemon(home.paths()).await;

    let _img_id = seed_dummy_image(&daemon, "test/rmvol:v1", &[], &home.path);
    client
        .create_volume(&VolumeCreateRequest::oskit_block("user-named-vol", "64M", "rw", "raw"))
        .await
        .unwrap();

    let created = client
        .create_container(
            Some("c-anon"),
            None,
            &ContainerCreateRequest {
                image: Some("test/rmvol:v1".to_string()),
                host_config: Some(HostConfig {
                    mounts: Some(vec![
                        Mount {
                            r#type: Some("volume".to_string()),
                            source: Some("user-named-vol".to_string()),
                            target: Some("/named".to_string()),
                            ..Default::default()
                        },
                        Mount {
                            r#type: Some("volume".to_string()),
                            source: None, // anonymous volume!
                            target: Some("/anon".to_string()),
                            ..Default::default()
                        },
                    ]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let ins = client.inspect_container(&created.id).await.unwrap();
    let anon_vol_name = ins
        .mounts
        .iter()
        .find(|m| m.destination.as_deref() == Some("/anon"))
        .and_then(|m| m.name.clone())
        .expect("anonymous volume mount recorded");
    assert!(client.inspect_volume(&anon_vol_name).await.is_ok());

    // Remove container with `remove_volumes = true` (`?v=1`).
    client
        .remove_container(&created.id, true, true)
        .await
        .unwrap();

    assert!(
        client.inspect_volume(&anon_vol_name).await.is_err(),
        "anonymous volume should be removed by DELETE /containers/{{id}}?v=1"
    );
    assert!(
        client.inspect_volume("user-named-vol").await.is_ok(),
        "named volume must NOT be removed by DELETE /containers/{{id}}?v=1"
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn rename_stats_healthcheck_restart_policy_and_images_filters() {
    let home = TempHome::new("api-compat");
    let (daemon, client, addr) = start_test_daemon(home.paths()).await;

    let _id1 = seed_dummy_image(
        &daemon,
        "oskit/alpha:1.0",
        &[("tier", "gold"), ("env", "prod")],
        &home.path,
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let _id2 = seed_dummy_image(
        &daemon,
        "oskit/beta:2.0",
        &[("tier", "silver")],
        &home.path,
    );

    // 1. Test `GET /images/json` filters: `reference`, `label`, `dangling`, `before`, `since`.
    let by_ref = client
        .list_images_filtered(
            false,
            Some(&HashMap::from([(
                "reference".to_string(),
                vec!["oskit/alpha:*".to_string()],
            )])),
        )
        .await
        .unwrap();
    assert_eq!(by_ref.len(), 1);
    assert!(by_ref[0].repo_tags.as_ref().unwrap()[0].contains("oskit/alpha:1.0"));

    let by_label = client
        .list_images_filtered(
            false,
            Some(&HashMap::from([(
                "label".to_string(),
                vec!["tier=gold".to_string(), "env=prod".to_string()],
            )])),
        )
        .await
        .unwrap();
    assert_eq!(by_label.len(), 1);

    let before_beta = client
        .list_images_filtered(
            false,
            Some(&HashMap::from([(
                "before".to_string(),
                vec!["oskit/beta:2.0".to_string()],
            )])),
        )
        .await
        .unwrap();
    assert_eq!(before_beta.len(), 1);
    assert!(before_beta[0].repo_tags.as_ref().unwrap()[0].contains("oskit/alpha:1.0"));

    let since_alpha = client
        .list_images_filtered(
            false,
            Some(&HashMap::from([(
                "since".to_string(),
                vec!["oskit/alpha:1.0".to_string()],
            )])),
        )
        .await
        .unwrap();
    assert_eq!(since_alpha.len(), 1);
    assert!(since_alpha[0].repo_tags.as_ref().unwrap()[0].contains("oskit/beta:2.0"));

    // 2. Create container with Healthcheck & RestartPolicy.
    let c = client
        .create_container(
            Some("orig-box"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/alpha:1.0".to_string()),
                stop_signal: Some("SIGTERM".to_string()),
                stop_timeout: Some(7),
                healthcheck: Some(HealthConfig {
                    test: Some(vec!["CMD-SHELL".into(), "true".into()]),
                    interval: Some(5_000_000_000),
                    timeout: Some(2_000_000_000),
                    retries: Some(3),
                    start_period: Some(1_000_000_000),
                    start_interval: None,
                }),
                host_config: Some(HostConfig {
                    restart_policy: Some(RestartPolicy {
                        name: "on-failure".to_string(),
                        maximum_retry_count: Some(5),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let ins = client.inspect_container(&c.id).await.unwrap();
    assert_eq!(ins.name, "/orig-box");
    assert_eq!(
        ins.config.as_ref().and_then(|cfg| cfg.healthcheck.as_ref()).and_then(|h| h.retries),
        Some(3)
    );
    assert_eq!(
        ins.host_config
            .as_ref()
            .and_then(|hc| hc.restart_policy.as_ref())
            .map(|r| (r.name.as_str(), r.maximum_retry_count)),
        Some(("on-failure", Some(5)))
    );

    // 3. Test `POST /containers/{id}/rename`.
    client.rename_container(&c.id, "renamed-box").await.unwrap();
    let ins2 = client.inspect_container("renamed-box").await.unwrap();
    assert_eq!(ins2.id, c.id);
    assert_eq!(ins2.name, "/renamed-box");

    // Renaming to same name or invalid name fails cleanly.
    assert!(client.rename_container(&c.id, "renamed-box").await.is_err());
    assert!(client.rename_container(&c.id, "bad name!").await.is_err());

    // 4. Test `GET /containers/{id}/stats` (one-shot & streaming NDJSON).
    let stats = client.container_stats(&c.id).await.unwrap();
    assert_eq!(stats.id, c.id);
    assert_eq!(stats.name, "/renamed-box");
    assert!(stats.memory_stats.limit > 0);
    assert!(!stats.read.is_empty());

    let mut stats_stream = client.container_stats_stream(&c.id).await.unwrap();
    let first_frame = tokio::time::timeout(Duration::from_secs(3), stats_stream.next())
        .await
        .expect("stats stream first item timeout")
        .expect("stats stream item")
        .expect("valid stats json");
    assert_eq!(first_frame.id, c.id);
    drop(stats_stream);

    // 5. Test `POST /networks/prune` respects label filters & preserves bridge.
    let net_a = client
        .create_network(&NetworkCreateRequest {
            name: "net-prune-a".to_string(),
            labels: Some(HashMap::from([("env".to_string(), "ephemeral".to_string())])),
            ..Default::default()
        })
        .await
        .unwrap();
    let net_b = client
        .create_network(&NetworkCreateRequest {
            name: "net-keep-b".to_string(),
            labels: Some(HashMap::from([("env".to_string(), "prod".to_string())])),
            ..Default::default()
        })
        .await
        .unwrap();

    let (st, _hdr, body) = raw_http_request(
        addr,
        "POST /v1.48/networks/prune?filters=%7B%22label%22%3A%5B%22env%3Dephemeral%22%5D%7D HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200);
    assert!(body.contains("net-prune-a"), "body={body}");
    assert!(!body.contains("net-keep-b"), "body={body}");
    assert!(client.inspect_network(&net_a.id).await.is_err());
    assert!(client.inspect_network(&net_b.id).await.is_ok());

    daemon.shutdown().await;
}

#[tokio::test]
async fn logs_endpoint_supports_timestamps_since_until_and_follow_without_duplicates() {
    let home = TempHome::new("logs-api");
    let (daemon, client, _addr) = start_test_daemon(home.paths()).await;

    let _img_id = seed_dummy_image(&daemon, "oskit/logtest:v1", &[], &home.path);
    let c = client
        .create_container(
            Some("log-box"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/logtest:v1".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let hub = daemon
        .engine
        .state_db
        .find_container(&c.id)
        .unwrap()
        .unwrap();
    let _ = hub;
    // Append timestamped frames directly through ContainerIoHub (simulating guest stdout/stderr).
    {
        // Use a recent base timestamp so RFC3339 / unix seconds work naturally.
        let base_sec = now_unix_secs() - 60;
        let base_ms = base_sec * 1000;
        let io_hub = {
            let req_path = home.paths().container_dir(&c.id);
            let _ = req_path;
            // Access via daemon.engine.io_hubs indirectly by writing through a fresh check?
            // Container was created so hub already exists in daemon!
            let _ = client.inspect_container(&c.id).await.unwrap();
            // Trigger hub creation / lookup via a helper: create already inserted hub into io_hubs!
            // Since `io_hubs` is crate-private, let's test via `ContainerIoHub` on-disk v2 format
            // written by a second hub? No, flush via `ContainerIoHub` directly!
            oskit::daemon::logs::ContainerIoHub::new(&home.paths().container_dir(&c.id), false, None)
                .unwrap()
        };
        io_hub.append_output_with_timestamp(StreamType::Stdout, Bytes::from_static(b"line-old\n"), base_ms);
        io_hub.append_output_with_timestamp(
            StreamType::Stderr,
            Bytes::from_static(b"line-mid\n"),
            base_ms + 20_000,
        );
        io_hub.append_output_with_timestamp(
            StreamType::Stdout,
            Bytes::from_static(b"line-new\n"),
            base_ms + 40_000,
        );
        io_hub.flush_blocking();

        // Query with `since` = base_sec + 10 and `until` = base_sec + 30 and `timestamps=true`.
        let since_str = format_unix_rfc3339(base_sec + 10, 0);
        let until_str = format_unix_rfc3339(base_sec + 30, 0);
        let mut stream = client
            .container_logs_with_opts(
                &c.id,
                false,
                true,
                true,
                None,
                Some(&since_str),
                Some(&until_str),
                true,
            )
            .await
            .unwrap();
        let mut out = Vec::new();
        while let Some(item) = stream.next().await {
            let f = item.unwrap();
            out.push((f.stream, String::from_utf8(f.data.to_vec()).unwrap()));
        }
        assert_eq!(out.len(), 1, "expected only middle frame, got: {out:?}");
        assert_eq!(out[0].0, StreamType::Stderr);
        assert!(out[0].1.ends_with(" line-mid\n"), "missing timestamp prefix: {}", out[0].1);
        assert!(out[0].1.contains('T') && out[0].1.contains("Z "), "invalid RFC3339 prefix: {}", out[0].1);
    }

    daemon.shutdown().await;
}

#[tokio::test]
async fn events_supports_go_duration_rfc3339_and_strict_type_filters() {
    let home = TempHome::new("events-api");
    let (daemon, client, addr) = start_test_daemon(home.paths()).await;

    let _img_id = seed_dummy_image(&daemon, "oskit/evtest:v1", &[], &home.path);
    let c = client
        .create_container(
            Some("ev-box"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/evtest:v1".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let _vol = client
        .create_volume(&VolumeCreateRequest::oskit_block("ev-box", "64M", "rw", "raw"))
        .await
        .unwrap();

    // Even though BOTH a container and a volume are named `ev-box`, filtering by
    // `container=["ev-box"]` MUST return ONLY container events, NEVER the volume event!
    let until_str = format_unix_rfc3339(now_unix_secs(), 0);
    let filter_enc = "%7B%22container%22%3A%5B%22ev-box%22%5D%7D";
    let req = format!(
        "GET /v1.48/events?since=5m&until={until_str}&filters={filter_enc} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let (status, _hdr, body) = raw_http_request(addr, &req).await;
    assert_eq!(status, 200);
    assert!(body.contains(&c.id), "expected container create event in body: {body}");
    assert!(
        !body.contains("\"Type\":\"volume\""),
        "container filter must not match volume events: {body}"
    );

    // Invalid timestamp returns 400 Bad Request.
    let (bad_st, _, _) = raw_http_request(
        addr,
        "GET /v1.48/events?since=not-a-timestamp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(bad_st, 400);

    daemon.shutdown().await;
}

#[tokio::test]
async fn concurrent_start_prevented_by_starting_state_and_lock() {
    let home = TempHome::new("concurrent-start");
    let (daemon, client, _addr) = start_test_daemon(home.paths()).await;

    let _img_id = seed_dummy_image(&daemon, "oskit/conc:v1", &[], &home.path);
    let c = client
        .create_container(
            Some("conc-box"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/conc:v1".to_string()),
                host_config: Some(HostConfig {
                    // Missing custom network fails fast inside `start_container_locked` without launching QEMU.
                    network_mode: Some("nonexistent-net-for-fast-test".to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Mark status as `"starting"` in state.db to verify concurrent start gets `304 Not Modified`.
    let mut rec = daemon.engine.state_db.find_container(&c.id).unwrap().unwrap();
    rec.status = "starting".to_string();
    daemon.engine.state_db.put_container(&rec).unwrap();

    let err = client.start_container(&c.id).await.unwrap_err();
    assert!(
        err.to_string().contains("304"),
        "starting container must return 304 Not Modified on concurrent start, got: {err}"
    );

    // Also verify two real concurrent start calls are serialized cleanly without double-starting
    // and roll back `starting` -> `created` on failure.
    rec.status = "created".to_string();
    daemon.engine.state_db.put_container(&rec).unwrap();
    let c1 = Arc::new(client.clone());
    let c2 = Arc::new(client.clone());
    let id1 = c.id.clone();
    let id2 = c.id.clone();
    let (r1, r2) = tokio::join!(
        async move { c1.start_container(&id1).await },
        async move { c2.start_container(&id2).await }
    );
    assert!(r1.is_err() && r2.is_err());
    let after = daemon.engine.state_db.find_container(&c.id).unwrap().unwrap();
    assert_eq!(after.status, "created", "failed start must roll back `starting` status");

    // Verify invalid kill signal returns 400 Bad Request.
    let kill_err = client.kill_container(&c.id, Some("NOTASIG")).await.unwrap_err();
    assert!(
        kill_err.to_string().contains("400"),
        "invalid signal must return 400, got: {kill_err}"
    );

    daemon.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn reconcile_on_startup_terminates_orphan_container_pid_and_marks_exited() {
    use std::process::Command;

    let home = TempHome::new("reconcile-orphan");
    let (daemon, client, _addr) = start_test_daemon(home.paths()).await;

    let _img_id = seed_dummy_image(&daemon, "oskit/orphan:v1", &[], &home.path);
    let c = client
        .create_container(
            Some("orphan-box"),
            None,
            &ContainerCreateRequest {
                image: Some("oskit/orphan:v1".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Spawn a benign dummy subprocess simulating an orphaned QEMU process left over after crash.
    let mut child = Command::new("/bin/sleep")
        .arg("60")
        .spawn()
        .expect("spawn sleep");
    let orphan_pid = child.id();
    let start_token = oskit_vmm::read_process_start_token(orphan_pid);

    // Persist container as `running` with this PID and start_token, then shut down daemon cleanly
    // (without inserting into `self.running` so shutdown_all doesn't touch it).
    let mut rec = daemon.engine.state_db.find_container(&c.id).unwrap().unwrap();
    rec.status = "running".to_string();
    rec.pid = Some(orphan_pid);
    rec.process_start_token = start_token;
    daemon.engine.state_db.put_container(&rec).unwrap();
    daemon.shutdown().await;

    // Start a NEW daemon on the same state root -> `reconcile_on_startup()` MUST terminate orphan_pid & mark exited!
    let (daemon2, client2, _addr2) = start_test_daemon(home.paths()).await;

    // Wait briefly and reap our child handle so zombie disappears.
    let exit_status = child.wait().expect("wait orphan child");
    assert!(!exit_status.success(), "orphan process should have been terminated by signal");

    let ins = client2.inspect_container(&c.id).await.unwrap();
    let st = ins.state.expect("state");
    assert_eq!(st.status, "exited");
    assert_eq!(st.pid, 0);
    assert_eq!(st.exit_code, 137);

    daemon2.shutdown().await;
}
