//! Phase 2 integration tests:
//! 1. Multi-architecture OCI Image Index (`manifest push`) + platform-aware pull & routing.
//! 2. Real KVM Guest `/dev/fuse` bind-mount (`-v /host/dir:/mnt/host`) for cold boot,
//!    `SharedRam` CoW warm snapshot restore, read-only mount, and path-escape confinement.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use oskit::api_types::{LocalImageImportRequest, LocalImageImportResponse};
use oskit::daemon::{DaemonConfig, RunningDaemon};
use oskit::paths::OskitPaths;
use oskit_client::{
    ClientError, ContainerCreateRequest, Endpoint, HostConfig, ManifestPushRequest,
    ManifestPushResponse, OskitClient, Transport, WarmupRequest,
};
use oskit_image::{MEDIA_TYPE_OCI_INDEX, OciImageIndex, Platform, sha256_digest};
use oskit_vmm::{AccelBackend, AccelPlan, GuestPlatform, HostPlatform};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve workspace root")
}

fn test_dir(name: &str) -> PathBuf {
    let dir = workspace_root()
        .join(".tmp/test-fuse")
        .join(format!("{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create .tmp/test-fuse dir");
    dir
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

// ============================================================================
// Minimal In-Memory OCI Distribution v2 HTTP Registry
// ============================================================================

#[derive(Default)]
struct MockRegistryState {
    blobs: HashMap<String, Vec<u8>>,
    manifests: HashMap<String, (String, String, Vec<u8>)>, // key -> (media_type, digest, body)
    uploads: HashMap<String, Vec<u8>>,
    upload_seq: u64,
}

async fn start_mock_registry() -> (u16, Arc<Mutex<MockRegistryState>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(MockRegistryState::default()));
    let st = Arc::clone(&state);

    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let st_conn = Arc::clone(&st);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(64 * 1024);
                let mut tmp = [0u8; 16384];
                loop {
                    let header_end = match find_header_end(&buf) {
                        Some(pos) => pos,
                        None => match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                continue;
                            }
                        },
                    };
                    let hdr_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let mut lines = hdr_str.split("\r\n");
                    let req_line = match lines.next() {
                        Some(l) if !l.is_empty() => l,
                        _ => return,
                    };
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("");

                    let mut content_len = 0usize;
                    let mut content_type = String::new();
                    let mut is_chunked = false;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vt = v.trim();
                            if kl == "content-length" {
                                content_len = vt.parse().unwrap_or(0);
                            } else if kl == "content-type" {
                                content_type = vt.to_string();
                            } else if kl == "transfer-encoding" && vt.to_ascii_lowercase().contains("chunked") {
                                is_chunked = true;
                            }
                        }
                    }

                    let body_start = header_end + 4;
                    let (body, consumed) = if is_chunked {
                        loop {
                            if let Some((decoded, end)) = try_decode_chunked(&buf[body_start..]) {
                                break (decoded, body_start + end);
                            }
                            match sock.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            }
                        }
                    } else {
                        while buf.len() < body_start + content_len {
                            match sock.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            }
                        }
                        let b = buf[body_start..body_start + content_len].to_vec();
                        (b, body_start + content_len)
                    };
                    buf.drain(..consumed);

                    let (path, query) = target.split_once('?').unwrap_or((target, ""));
                    let resp = handle_registry_req(&st_conn, method, path, query, &content_type, body);
                    if sock.write_all(&resp).await.is_err() {
                        return;
                    }
                    let _ = sock.flush().await;
                }
            });
        }
    });

    (port, state, handle)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn try_decode_chunked(data: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let rel_end = data[pos..].windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&data[pos..pos + rel_end]).ok()?;
        let sz = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        pos += rel_end + 2;
        if sz == 0 {
            if data.len() < pos + 2 {
                return None;
            }
            return Some((out, pos + 2));
        }
        if data.len() < pos + sz + 2 {
            return None;
        }
        out.extend_from_slice(&data[pos..pos + sz]);
        pos += sz + 2;
    }
}

fn query_val<'a>(query: &'a str, key: &str) -> Option<String> {
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=')
            && k == key
        {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(hex_s) = std::str::from_utf8(&b[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex_s, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn http_reply(status: u16, reason: &str, headers: &[(&str, String)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n", body.len());
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

fn handle_registry_req(
    state: &Arc<Mutex<MockRegistryState>>,
    method: &str,
    path: &str,
    query: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Vec<u8> {
    if path == "/v2/" {
        return http_reply(200, "OK", &[("Docker-Distribution-Api-Version", "registry/2.0".into())], b"{}");
    }
    let Some(rest) = path.strip_prefix("/v2/") else {
        return http_reply(404, "Not Found", &[], b"");
    };
    let mut st = state.lock().unwrap();

    if let Some((repo, tail)) = rest.split_once("/blobs/uploads/")
        && !tail.is_empty()
    {
        let uid = tail.to_string();
        match method {
            "PATCH" => {
                let entry = st.uploads.entry(uid.clone()).or_default();
                entry.extend_from_slice(&body);
                return http_reply(
                    202,
                    "Accepted",
                    &[
                        ("Location", format!("/v2/{repo}/blobs/uploads/{uid}")),
                        ("Range", format!("0-{}", entry.len().saturating_sub(1))),
                    ],
                    b"",
                );
            }
            "PUT" => {
                let mut data = st.uploads.remove(&uid).unwrap_or_default();
                data.extend_from_slice(&body);
                let digest = query_val(query, "digest").unwrap_or_else(|| sha256_digest(&data));
                st.blobs.insert(digest.clone(), data);
                return http_reply(
                    201,
                    "Created",
                    &[("Docker-Content-Digest", digest)],
                    b"",
                );
            }
            _ => return http_reply(405, "Method Not Allowed", &[], b""),
        }
    }

    if let Some((repo, _)) = rest.split_once("/blobs/uploads") {
        if method == "POST" {
            st.upload_seq += 1;
            let uid = format!("up-{}", st.upload_seq);
            st.uploads.insert(uid.clone(), Vec::new());
            return http_reply(
                202,
                "Accepted",
                &[("Location", format!("/v2/{repo}/blobs/uploads/{uid}"))],
                b"",
            );
        }
    }

    if let Some((_, digest)) = rest.split_once("/blobs/") {
        let key = percent_decode(digest);
        return match st.blobs.get(&key) {
            Some(data) => {
                let hdrs = [
                    ("Content-Type", "application/octet-stream".into()),
                    ("Docker-Content-Digest", key),
                ];
                if method == "HEAD" {
                    let mut out = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nDocker-Content-Digest: {}\r\nConnection: keep-alive\r\n\r\n",
                        data.len(),
                        hdrs[1].1
                    );
                    let _ = &mut out;
                    out.into_bytes()
                } else {
                    http_reply(200, "OK", &hdrs, data)
                }
            }
            None => http_reply(404, "Not Found", &[], b""),
        };
    }

    if let Some((repo, reference)) = rest.split_once("/manifests/") {
        let ref_dec = percent_decode(reference);
        let key = format!("{repo}:{ref_dec}");
        match method {
            "PUT" => {
                let digest = sha256_digest(&body);
                let mt = if content_type.is_empty() {
                    "application/vnd.oci.image.manifest.v1+json".to_string()
                } else {
                    content_type.to_string()
                };
                st.manifests.insert(key, (mt.clone(), digest.clone(), body.clone()));
                st.manifests.insert(format!("{repo}:{digest}"), (mt, digest.clone(), body));
                return http_reply(
                    201,
                    "Created",
                    &[("Docker-Content-Digest", digest)],
                    b"",
                );
            }
            "GET" | "HEAD" => match st.manifests.get(&key) {
                Some((mt, digest, data)) => {
                    if method == "HEAD" {
                        return format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: {mt}\r\nDocker-Content-Digest: {digest}\r\nConnection: keep-alive\r\n\r\n",
                            data.len()
                        )
                        .into_bytes();
                    } else {
                        return http_reply(
                            200,
                            "OK",
                            &[
                                ("Content-Type", mt.clone()),
                                ("Docker-Content-Digest", digest.clone()),
                            ],
                            data,
                        );
                    }
                }
                None => return http_reply(404, "Not Found", &[], b""),
            },
            _ => return http_reply(405, "Method Not Allowed", &[], b""),
        }
    }

    http_reply(404, "Not Found", &[], b"")
}

async fn import_local(client: &OskitClient, req: &LocalImageImportRequest) -> LocalImageImportResponse {
    let transport = Transport::new(client.endpoint().clone(), "");
    let payload = serde_json::to_vec(req).unwrap();
    let resp = transport
        .request(
            "POST",
            "/oskit/v1/images/import-local",
            &[("Content-Type", "application/json")],
            Some(&payload),
        )
        .await
        .expect("POST import-local");
    assert!(resp.is_success(), "import-local failed: status={}", resp.status);
    serde_json::from_slice(&resp.read_all_bytes().await.unwrap()).unwrap()
}

// ============================================================================
// Test 1: Multi-arch OCI Image Index Push + Platform-Aware Pull & Routing
// ============================================================================

#[tokio::test]
async fn multiarch_oci_index_push_and_platform_pull_routing() {
    let dir = test_dir("manifest");
    let (reg_port, reg_state, _reg_task) = start_mock_registry().await;
    let reg_host = format!("127.0.0.1:{reg_port}");

    // Create two small distinct sparse raw disk images representing amd64 & arm64.
    let amd64_raw = dir.join("amd64.raw");
    let arm64_raw = dir.join("arm64.raw");
    let mut b1 = vec![0u8; 4 * 1024 * 1024];
    b1[..11].copy_from_slice(b"OSKIT-AMD64");
    fs::write(&amd64_raw, &b1).unwrap();
    let mut b2 = vec![0u8; 4 * 1024 * 1024];
    b2[..11].copy_from_slice(b"OSKIT-ARM64");
    fs::write(&arm64_raw, &b2).unwrap();

    // Daemon A builds & pushes both member images and the multi-arch OCI Image Index.
    let paths_a = OskitPaths::from_root(dir.join("home-a"));
    let daemon_a = RunningDaemon::start(DaemonConfig::from_paths(paths_a.clone(), None))
        .await
        .expect("start daemon A");
    let client_a = OskitClient::new(Endpoint::Unix(paths_a.unix_socket_path()));

    let amd64_tag = format!("{reg_host}/oskit/multi:amd64");
    let arm64_tag = format!("{reg_host}/oskit/multi:arm64");
    let index_tag = format!("{reg_host}/oskit/multi:latest");

    import_local(
        &client_a,
        &LocalImageImportRequest {
            tag: amd64_tag.clone(),
            base_raw_path: amd64_raw.display().to_string(),
            os: Some("linux".into()),
            arch: Some("amd64".into()),
            cpus: Some(1),
            memory_mib: Some(256),
            ..Default::default()
        },
    )
    .await;
    import_local(
        &client_a,
        &LocalImageImportRequest {
            tag: arm64_tag.clone(),
            base_raw_path: arm64_raw.display().to_string(),
            os: Some("linux".into()),
            arch: Some("arm64".into()),
            cpus: Some(1),
            memory_mib: Some(256),
            ..Default::default()
        },
    )
    .await;

    // Exercise CLI `oskit manifest push` against daemon A (async so mock registry stays responsive).
    let oskit_bin = env!("CARGO_BIN_EXE_oskit");
    let cli_out = tokio::process::Command::new(oskit_bin)
        .args([
            "--home",
            paths_a.root.to_str().unwrap(),
            "manifest",
            "push",
            &index_tag,
            &amd64_tag,
            &arm64_tag,
        ])
        .env_remove("DOCKER_HOST")
        .env_remove("OSKIT_HOST")
        .output()
        .await
        .expect("run oskit manifest push");
    assert!(
        cli_out.status.success(),
        "oskit manifest push failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cli_out.stdout),
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_stdout = String::from_utf8_lossy(&cli_out.stdout);
    assert!(cli_stdout.contains("Pushed OCI Image Index:"));
    assert!(cli_stdout.contains("linux/amd64"));
    assert!(cli_stdout.contains("linux/arm64"));

    // Verify the registry holds a valid application/vnd.oci.image.index.v1+json index.
    {
        let st = reg_state.lock().unwrap();
        let (mt, digest, body) = st
            .manifests
            .get("oskit/multi:latest")
            .expect("index stored in registry");
        assert_eq!(mt, MEDIA_TYPE_OCI_INDEX);
        assert!(digest.starts_with("sha256:"));
        let parsed: OciImageIndex = serde_json::from_slice(body).unwrap();
        assert_eq!(parsed.manifests.len(), 2);
        assert!(parsed.select_platform(&Platform::parse("linux/amd64").unwrap()).is_some());
        assert!(parsed.select_platform(&Platform::parse("linux/arm64").unwrap()).is_some());
    }

    // Also exercise typed client `push_multiarch_manifest` directly with --no-push-members semantics (false).
    let resp: ManifestPushResponse = client_a
        .push_multiarch_manifest(&ManifestPushRequest {
            target: format!("{reg_host}/oskit/multi:v2"),
            sources: vec![amd64_tag.clone(), arm64_tag.clone()],
            push_members: false,
        })
        .await
        .expect("push_multiarch_manifest v2");
    assert_eq!(resp.manifests.len(), 2);
    daemon_a.shutdown().await;

    // Daemon B (clean image DB) pulls linux/amd64 and linux/arm64 from the same index tag!
    let paths_b = OskitPaths::from_root(dir.join("home-b"));
    let daemon_b = RunningDaemon::start(DaemonConfig::from_paths(paths_b.clone(), None))
        .await
        .expect("start daemon B");
    let client_b = OskitClient::new(Endpoint::Unix(paths_b.unix_socket_path()));

    let mut pull_amd64 = client_b
        .pull_image(&index_tag, None, Some("linux/amd64"), None)
        .await
        .unwrap();
    while let Some(item) = pull_amd64.next().await {
        let p = item.unwrap();
        assert!(p.error.is_none(), "pull amd64 error: {:?}", p.error);
    }
    let ins_amd64 = client_b.inspect_image(&index_tag).await.unwrap();
    assert_eq!(ins_amd64.os.as_deref(), Some("linux"));
    assert_eq!(ins_amd64.architecture.as_deref(), Some("amd64"));

    // Requesting linux/arm64 when local tag currently points to amd64 must fail with 404 (no silent mismatch).
    match client_b
        .create_container(
            None,
            Some("linux/arm64"),
            &ContainerCreateRequest {
                image: Some(index_tag.clone()),
                ..Default::default()
            },
        )
        .await
    {
        Err(ClientError::Api { status: 404, .. }) => {}
        other => panic!("expected 404 platform mismatch, got {other:?}"),
    }

    // Pull linux/arm64 from the exact same multi-arch tag and verify inspect + create routing!
    let mut pull_arm64 = client_b
        .pull_image(&index_tag, None, Some("linux/arm64"), None)
        .await
        .unwrap();
    while let Some(item) = pull_arm64.next().await {
        let p = item.unwrap();
        assert!(p.error.is_none(), "pull arm64 error: {:?}", p.error);
    }
    let ins_arm64 = client_b.inspect_image(&index_tag).await.unwrap();
    assert_eq!(ins_arm64.os.as_deref(), Some("linux"));
    assert_eq!(ins_arm64.architecture.as_deref(), Some("arm64"));

    // Verify AccelPlan routes linux/arm64 on linux/amd64 host to MTTCG (oskit-qemu-aarch64).
    let plan = AccelPlan::resolve(HostPlatform::LinuxAmd64, GuestPlatform::LinuxArm64).unwrap();
    assert!(matches!(plan.backend, AccelBackend::Mttcg { .. }));
    assert_eq!(plan.effective_guest, GuestPlatform::LinuxArm64);

    // And create_container with ?platform=linux/arm64 succeeds and records platform.
    let created = client_b
        .create_container(
            Some("arm64-route-check"),
            Some("linux/arm64"),
            &ContainerCreateRequest {
                image: Some(index_tag.clone()),
                ..Default::default()
            },
        )
        .await
        .expect("create linux/arm64 container");
    let c_ins = client_b.inspect_container(&created.id).await.unwrap();
    assert_eq!(c_ins.platform.as_deref(), Some("linux/arm64"));
    client_b.remove_container(&created.id, true, false).await.unwrap();

    daemon_b.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Test 2: Real KVM Guest `/dev/fuse` Bind Mount (Cold + Warm + RO + Escape)
// ============================================================================

async fn run_exec_collect(client: &OskitClient, cid: &str, cmd: &str) -> (i64, String, String) {
    let out = client
        .exec_collect(cid, &["/bin/sh", "-c", cmd], None, None)
        .await
        .expect("exec_collect");
    (
        out.exit_code,
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test]
async fn real_kvm_fuse_bind_mount_cold_warm_ro_and_escape() {
    let ws = workspace_root();
    let src_base = ws.join(".tmp/base-linux-amd64/base.raw");
    let vmlinuz = ws.join(".tmp/base-linux-amd64/vmlinuz");
    let rt_agent = ws.join(".tmp/runtime/agents/oskit-agent-linux-amd64");
    let new_agent = if rt_agent.is_file() {
        rt_agent
    } else {
        ws.join(".tmp/agents/oskit-agent-linux-amd64")
    };
    let custom_qemu = ws.join(".tmp/runtime/bin/oskit-qemu-x86_64");

    assert!(src_base.is_file(), "missing {}", src_base.display());
    assert!(vmlinuz.is_file(), "missing {}", vmlinuz.display());
    assert!(new_agent.is_file(), "missing {}", new_agent.display());
    assert!(custom_qemu.is_file(), "missing {}", custom_qemu.display());

    let dir = test_dir("kvm-fuse");
    let patched_raw = dir.join("base-fuse.raw");

    // Sparse/reflink copy of base.raw into .tmp/test-fuse so shared base remains untouched.
    let cp_status = Command::new("cp")
        .args([
            "--reflink=auto",
            "--sparse=always",
            src_base.to_str().unwrap(),
            patched_raw.to_str().unwrap(),
        ])
        .status()
        .expect("cp base.raw");
    assert!(cp_status.success(), "failed copying base.raw");

    // Inject the newly built oskit-agent (with /dev/fuse driver) as /usr/local/bin/oskit-agent via debugfs.
    let dbg_script = format!(
        "rm /usr/local/bin/oskit-agent\nwrite {} /usr/local/bin/oskit-agent\nsif /usr/local/bin/oskit-agent mode 0100755\n",
        new_agent.display()
    );
    let dbg_file = dir.join("debugfs.cmd");
    fs::write(&dbg_file, dbg_script).unwrap();
    let dbg_out = Command::new("/usr/bin/debugfs")
        .args(["-w", "-f", dbg_file.to_str().unwrap(), patched_raw.to_str().unwrap()])
        .output()
        .expect("run debugfs");
    assert!(
        dbg_out.status.success(),
        "debugfs failed: stderr={}",
        String::from_utf8_lossy(&dbg_out.stderr)
    );

    // Prepare host bind-mount directories.
    let host_dir_1 = dir.join("host-dir-1");
    let host_dir_2 = dir.join("host-dir-2");
    let host_dir_ro = dir.join("host-dir-ro");
    fs::create_dir_all(&host_dir_1).unwrap();
    fs::create_dir_all(&host_dir_2).unwrap();
    fs::create_dir_all(&host_dir_ro).unwrap();

    let host_seed = b"hello-from-host-phase2-fuse-test\n";
    let host_seed_sha = sha256_hex(host_seed);
    let host_secret = b"HOST_ONLY_SECRET_DO_NOT_LEAK\n";
    let host_secret_path = dir.join("host_secret.txt");
    fs::write(&host_secret_path, host_secret).unwrap();
    fs::write(host_dir_1.join("from_host.txt"), host_seed).unwrap();
    fs::write(host_dir_1.join("same_len.txt"), b"AAAA-1111").unwrap();
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink("../host_secret.txt", host_dir_1.join("escape_rel"));
        let _ = std::os::unix::fs::symlink(&host_secret_path, host_dir_1.join("escape_abs"));
    }

    let ro_seed = b"readonly-payload-42\n";
    fs::write(host_dir_ro.join("ro.txt"), ro_seed).unwrap();

    let warm_seed = b"warm-snapshot-dynamic-bind-mount\n";
    let warm_seed_sha = sha256_hex(warm_seed);
    fs::write(host_dir_2.join("warm_seed.txt"), warm_seed).unwrap();

    let paths = OskitPaths::from_root(dir.join("oskit-home"));
    let daemon = RunningDaemon::start(DaemonConfig::from_paths(paths.clone(), None))
        .await
        .expect("start oskitd");
    let client = OskitClient::new(Endpoint::Unix(paths.unix_socket_path()));

    let image_tag = "oskit/fuse-test:amd64";
    import_local(
        &client,
        &LocalImageImportRequest {
            tag: image_tag.into(),
            base_raw_path: patched_raw.display().to_string(),
            kernel_path: Some(vmlinuz.display().to_string()),
            os: Some("linux".into()),
            arch: Some("amd64".into()),
            cmdline: Some("console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/sbin/oskit-init quiet loglevel=3 random.trust_cpu=on".into()),
            cpus: Some(2),
            memory_mib: Some(512),
            ..Default::default()
        },
    )
    .await;

    // 1. Cold boot VM with rw + ro bind mounts.
    let c1 = client
        .create_container(
            Some("fuse-cold"),
            None,
            &ContainerCreateRequest {
                image: Some(image_tag.into()),
                cmd: Some(vec!["/bin/sh".into(), "-c".into(), "sleep 120".into()]),
                host_config: Some(HostConfig {
                    binds: Some(vec![
                        format!("{}:/mnt/host", host_dir_1.display()),
                        format!("{}:/mnt/ro:ro", host_dir_ro.display()),
                    ]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("create cold container");
    client.start_container(&c1.id).await.expect("start cold container");

    // Verify FUSE mount is active and host file SHA-256 matches inside Guest.
    let (code, stdout, stderr) = run_exec_collect(
        &client,
        &c1.id,
        "sha256sum /mnt/host/from_host.txt | awk '{print $1}'",
    )
    .await;
    assert_eq!(code, 0, "guest sha256sum failed: stdout={stdout} stderr={stderr}");
    assert_eq!(stdout.trim(), host_seed_sha);

    // Same-second same-length overwrite visibility test (validates FOPEN_DIRECT_IO).
    let (code, out1, err1) = run_exec_collect(&client, &c1.id, "cat /mnt/host/same_len.txt").await;
    assert_eq!(code, 0, "stderr={err1}");
    assert_eq!(out1, "AAAA-1111");
    fs::write(host_dir_1.join("same_len.txt"), b"BBBB-2222").unwrap();
    let (code, out2, err2) = run_exec_collect(&client, &c1.id, "cat /mnt/host/same_len.txt").await;
    assert_eq!(code, 0, "stderr={err2}");
    assert_eq!(out2, "BBBB-2222");

    // Guest mutates: modify, mkdir, write 256 KiB file, rename, list, create+unlink, read ro, block ro write, block symlink escape.
    let large_payload_cmd = concat!(
        "set -e\n",
        "printf 'modified-by-guest' > /mnt/host/from_host.txt\n",
        "mkdir -p /mnt/host/sub\n",
        "dd if=/dev/urandom of=/mnt/host/sub/big.bin bs=4096 count=64 2>/dev/null\n",
        "BIG_SHA=$(sha256sum /mnt/host/sub/big.bin | awk '{print $1}')\n",
        "mv /mnt/host/sub/big.bin /mnt/host/sub/renamed.bin\n",
        "ls /mnt/host/sub\n",
        "echo temp > /mnt/host/tmp.del\n",
        "rm /mnt/host/tmp.del\n",
        "echo \"BIG_SHA=$BIG_SHA\"\n",
        "cat /mnt/ro/ro.txt\n",
    );
    let (code, stdout, stderr) = run_exec_collect(&client, &c1.id, large_payload_cmd).await;
    assert_eq!(code, 0, "guest mutation script failed: stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("renamed.bin"), "readdir missing renamed.bin: {stdout}");
    assert!(stdout.contains("readonly-payload-42"), "ro read failed: {stdout}");

    let big_sha_guest = stdout
        .lines()
        .find_map(|l| l.strip_prefix("BIG_SHA="))
        .expect("BIG_SHA line")
        .trim()
        .to_string();

    // Verify read-only bind mount rejects writes.
    let (ro_code, _, _) =
        run_exec_collect(&client, &c1.id, "echo nope > /mnt/ro/should_fail.txt").await;
    assert_ne!(ro_code, 0, "write to :ro bind mount must fail");
    assert!(!host_dir_ro.join("should_fail.txt").exists());

    // Verify symlinks pointing outside host_dir_1 cannot leak host files.
    let (esc_rel_code, esc_rel_out, _) =
        run_exec_collect(&client, &c1.id, "cat /mnt/host/escape_rel").await;
    assert_ne!(esc_rel_code, 0, "relative escape symlink must not read host file: {esc_rel_out}");
    assert!(!esc_rel_out.contains("HOST_ONLY_SECRET"));
    let (esc_abs_code, esc_abs_out, _) =
        run_exec_collect(&client, &c1.id, "cat /mnt/host/escape_abs").await;
    assert_ne!(esc_abs_code, 0, "absolute escape symlink must not read host file: {esc_abs_out}");
    assert!(!esc_abs_out.contains("HOST_ONLY_SECRET"));

    // Verify host sees exact guest mutations and SHA-256 matches 100%.
    assert_eq!(
        fs::read_to_string(host_dir_1.join("from_host.txt")).unwrap(),
        "modified-by-guest"
    );
    assert!(!host_dir_1.join("sub/big.bin").exists());
    assert!(!host_dir_1.join("tmp.del").exists());
    let host_big = fs::read(host_dir_1.join("sub/renamed.bin")).unwrap();
    assert_eq!(host_big.len(), 256 * 1024);
    assert_eq!(sha256_hex(&host_big), big_sha_guest);

    client.stop_container(&c1.id, Some(2)).await.unwrap();
    client.remove_container(&c1.id, true, false).await.unwrap();

    // 2. Warmup SharedRam snapshot and verify dynamic `-v host_dir_2:/mnt/host` on warm restore!
    let wu = client
        .warmup_snapshot(&WarmupRequest {
            image: image_tag.into(),
            cpus: Some(2),
            memory_mib: Some(512),
            force: true,
        })
        .await
        .expect("warmup snapshot");
    eprintln!("[OSKit Phase2] warmup snapshot ready: {}", &wu.snapshot_id[..12]);

    let t_warm = Instant::now();
    let c2 = client
        .create_container(
            Some("fuse-warm"),
            None,
            &ContainerCreateRequest {
                image: Some(image_tag.into()),
                cmd: Some(vec!["/bin/sh".into(), "-c".into(), "sleep 120".into()]),
                host_config: Some(HostConfig {
                    binds: Some(vec![format!("{}:/mnt/host", host_dir_2.display())]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("create warm container");
    client.start_container(&c2.id).await.expect("start warm container");
    let warm_start_ms = t_warm.elapsed().as_millis();

    let (code, stdout, stderr) = run_exec_collect(
        &client,
        &c2.id,
        "set -e; sha256sum /mnt/host/warm_seed.txt | awk '{print $1}'; printf 'from-warm-guest-99' > /mnt/host/warm_out.txt",
    )
    .await;
    assert_eq!(code, 0, "warm guest fuse failed: stdout={stdout} stderr={stderr}");
    assert_eq!(stdout.trim(), warm_seed_sha);
    assert_eq!(
        fs::read_to_string(host_dir_2.join("warm_out.txt")).unwrap(),
        "from-warm-guest-99"
    );

    let c2_ins = client.inspect_container(&c2.id).await.unwrap();
    eprintln!(
        "[OSKit Phase2] warm FUSE bind mount verified in {warm_start_ms}ms (boot_kind={:?})",
        c2_ins.extra.get("BootKind")
    );
    client.stop_container(&c2.id, Some(2)).await.unwrap();
    client.remove_container(&c2.id, true, false).await.unwrap();

    // Give async cleanup a brief moment.
    tokio::time::sleep(Duration::from_millis(50)).await;
    daemon.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
