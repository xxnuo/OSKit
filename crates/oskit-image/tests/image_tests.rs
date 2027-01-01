//! Comprehensive unit and local HTTP OCI Registry v2 end-to-end tests for `oskit-image`.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use flate2::Compression;
use flate2::write::GzEncoder;
use oskit_image::{
    ContainerImageConfig, ImageDb, ImageError, ImageRef, LocalImportRequest,
    MEDIA_TYPE_OCI_LAYER_GZIP, MEDIA_TYPE_OCI_MANIFEST, OciDescriptor,
    OciImageIndex, OciPlatform, PackOptions, Platform, PullOptions, RegistryClient,
    RegistryConfig, ShellOrExec, apply_container_layer_to_dir, apply_qcow2_delta_to_raw,
    parse_www_authenticate, parse_oskitfile, plan_build, sha256_digest, sparse_allocated_bytes,
    unpack_chunks_to_sparse_raw, pack_sparse_raw_to_chunks, LocalChunkSource,
    AuthChallenge, Instruction,
};
use tar::Builder as TarBuilder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(name: &str) -> Self {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".tmp")
            .join("test-image")
            .join(format!("{name}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&base).expect("create test temp dir under workspace .tmp");
        Self { path: base }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        make_tree_writable(&self.path);
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_tree_writable(path: &Path) {
    if !path.exists() {
        return;
    }
    if path.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for e in entries.flatten() {
                make_tree_writable(&e.path());
            }
        }
    } else {
        let _ = oskit_image::chunker::make_file_writable(path);
    }
}

fn write_pattern(file: &mut File, offset: u64, len: usize, seed: u8) {
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut data = vec![0u8; len];
    for (i, b) in data.iter_mut().enumerate() {
        *b = seed.wrapping_add((i % 251) as u8).wrapping_mul(31).wrapping_add(1);
        if *b == 0 {
            *b = 1;
        }
    }
    file.write_all(&data).unwrap();
}

fn assert_files_equal_bytes(a: &Path, b: &Path) {
    let mut fa = File::open(a).unwrap();
    let mut fb = File::open(b).unwrap();
    assert_eq!(fa.metadata().unwrap().len(), fb.metadata().unwrap().len());
    let mut ba = vec![0u8; 64 * 1024];
    let mut bb = vec![0u8; 64 * 1024];
    let mut offset = 0u64;
    loop {
        let na = fa.read(&mut ba).unwrap();
        let nb = fb.read(&mut bb).unwrap();
        assert_eq!(na, nb, "read length mismatch at offset {offset}");
        if na == 0 {
            break;
        }
        assert_eq!(ba[..na], bb[..nb], "byte mismatch at offset {offset}");
        offset += na as u64;
    }
}

// ---- Minimal OCI Distribution v2 HTTP mock server ----

#[derive(Default)]
struct RegistryState {
    blobs: HashMap<String, Vec<u8>>,
    uploads: HashMap<String, Vec<u8>>,
    manifests: HashMap<String, (String, Vec<u8>, String)>, // "<repo>:<ref>" -> (media_type, bytes, digest)
    blob_gets: usize,
    blob_puts: usize,
}

struct MockRegistry {
    addr: String,
    state: Arc<Mutex<RegistryState>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockRegistry {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockRegistry {
    async fn start(require_bearer_token: Option<String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let addr = format!("127.0.0.1:{}", local_addr.port());
        let state = Arc::new(Mutex::new(RegistryState::default()));
        let state_clone = state.clone();
        let addr_clone = addr.clone();

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = state_clone.clone();
                let tok = require_bearer_token.clone();
                let host = addr_clone.clone();
                tokio::spawn(async move {
                    let _ = handle_http_conn(stream, st, tok, host).await;
                });
            }
        });

        Self {
            addr,
            state,
            handle,
        }
    }
}

async fn handle_http_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<RegistryState>>,
    require_bearer: Option<String>,
    host: String,
) -> std::io::Result<()> {
    let (method, target, headers, body) = read_http_request(&mut stream).await?;
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));

    if path == "/token" {
        let token = require_bearer.unwrap_or_else(|| "dev-token".to_string());
        let resp = format!(r#"{{"token":"{token}","expires_in":300}}"#);
        return write_http_response(
            &mut stream,
            200,
            "OK",
            &[("Content-Type", "application/json")],
            resp.as_bytes(),
        )
        .await;
    }

    if let Some(ref expected_token) = require_bearer {
        let authed = headers
            .get("authorization")
            .is_some_and(|v| v == &format!("Bearer {expected_token}"));
        if !authed {
            let challenge = format!(
                r#"Bearer realm="http://{host}/token",service="oskit-mock",scope="repository:oskit/ubuntu:pull,push""#
            );
            return write_http_response(
                &mut stream,
                401,
                "Unauthorized",
                &[("WWW-Authenticate", &challenge)],
                b"unauthorized",
            )
            .await;
        }
    }

    let Some(rest) = path.strip_prefix("/v2/") else {
        return write_http_response(&mut stream, 404, "Not Found", &[], b"not found").await;
    };

    if let Some((repo, digest)) = rest.split_once("/blobs/") {
        if let Some(rest_upload) = digest.strip_prefix("uploads/") {
            if method == "POST" && rest_upload.is_empty() {
                let id = uuid::Uuid::new_v4().to_string();
                state.lock().unwrap().uploads.insert(id.clone(), Vec::new());
                let loc = format!("/v2/{repo}/blobs/uploads/{id}");
                return write_http_response(
                    &mut stream,
                    202,
                    "Accepted",
                    &[("Location", &loc), ("Docker-Upload-UUID", &id)],
                    b"",
                )
                .await;
            }
            if method == "PATCH" {
                let found = {
                    let mut st = state.lock().unwrap();
                    if let Some(buf) = st.uploads.get_mut(rest_upload) {
                        buf.extend_from_slice(&body);
                        true
                    } else {
                        false
                    }
                };
                if found {
                    let loc = format!("/v2/{repo}/blobs/uploads/{rest_upload}");
                    return write_http_response(
                        &mut stream,
                        202,
                        "Accepted",
                        &[("Location", &loc)],
                        b"",
                    )
                    .await;
                }
                return write_http_response(&mut stream, 404, "Not Found", &[], b"").await;
            }
            if method == "PUT" {
                let dig = query_param(query, "digest").unwrap_or_default();
                let mut data = {
                    let mut st = state.lock().unwrap();
                    st.uploads.remove(rest_upload).unwrap_or_default()
                };
                data.extend_from_slice(&body);
                let actual = sha256_digest(&data);
                if actual != dig {
                    return write_http_response(&mut stream, 400, "Bad Request", &[], b"digest mismatch")
                        .await;
                }
                {
                    let mut st = state.lock().unwrap();
                    st.blobs.insert(dig.clone(), data);
                    st.blob_puts += 1;
                }
                return write_http_response(
                    &mut stream,
                    201,
                    "Created",
                    &[("Docker-Content-Digest", &dig)],
                    b"",
                )
                .await;
            }
        } else {
            let dig = percent_decode(digest);
            if method == "HEAD" {
                let len = state.lock().unwrap().blobs.get(&dig).map(|b| b.len());
                if let Some(len) = len {
                    let len_str = len.to_string();
                    return write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        &[
                            ("Content-Length", &len_str),
                            ("Docker-Content-Digest", &dig),
                        ],
                        b"",
                    )
                    .await;
                }
                return write_http_response(&mut stream, 404, "Not Found", &[], b"").await;
            }
            if method == "GET" {
                let data = {
                    let mut st = state.lock().unwrap();
                    let opt = st.blobs.get(&dig).cloned();
                    if opt.is_some() {
                        st.blob_gets += 1;
                    }
                    opt
                };
                if let Some(b) = data {
                    return write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        &[
                            ("Content-Type", "application/octet-stream"),
                            ("Docker-Content-Digest", &dig),
                        ],
                        &b,
                    )
                    .await;
                }
                return write_http_response(&mut stream, 404, "Not Found", &[], b"").await;
            }
        }
    } else if let Some((repo, reference)) = rest.split_once("/manifests/") {
        let reference = percent_decode(reference);
        if method == "PUT" {
            let ct = headers
                .get("content-type")
                .cloned()
                .unwrap_or_else(|| MEDIA_TYPE_OCI_MANIFEST.to_string());
            let dig = sha256_digest(&body);
            {
                let mut st = state.lock().unwrap();
                st.manifests.insert(
                    format!("{repo}:{reference}"),
                    (ct.clone(), body.clone(), dig.clone()),
                );
                st.manifests
                    .insert(format!("{repo}:{dig}"), (ct, body, dig.clone()));
            }
            return write_http_response(
                &mut stream,
                201,
                "Created",
                &[("Docker-Content-Digest", &dig)],
                b"",
            )
            .await;
        }
        if method == "GET" {
            let key = format!("{repo}:{reference}");
            let entry = state.lock().unwrap().manifests.get(&key).cloned();
            if let Some((ct, data, dig)) = entry {
                return write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    &[("Content-Type", &ct), ("Docker-Content-Digest", &dig)],
                    &data,
                )
                .await;
            }
            return write_http_response(&mut stream, 404, "Not Found", &[], b"").await;
        }
    }

    write_http_response(&mut stream, 404, "Not Found", &[], b"unknown endpoint").await
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> std::io::Result<(String, String, HashMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof before headers",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_text.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let mut body = buf[header_end..].to_vec();
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    while body.len() < content_len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Ok((method, target, headers, body))
}

async fn write_http_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut out = format!("HTTP/1.1 {code} {reason}\r\nConnection: close\r\n");
    let mut has_len = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_len = true;
        }
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_len {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key {
                return Some(percent_decode(v));
            }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

// ---- Tests ----

#[test]
fn reference_parsing_and_platform_normalization() {
    let r1 = ImageRef::parse("127.0.0.1:5000/oskit/ubuntu:24.04").unwrap();
    assert_eq!(r1.registry, "127.0.0.1:5000");
    assert_eq!(r1.repository, "oskit/ubuntu");
    assert_eq!(r1.tag.as_deref(), Some("24.04"));
    assert!(r1.is_loopback());

    let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let r2 = ImageRef::parse(&format!("localhost:5000/rk-win:latest@{digest}")).unwrap();
    assert_eq!(r2.registry, "localhost:5000");
    assert_eq!(r2.repository, "rk-win");
    assert_eq!(r2.reference(), digest);
    assert!(r2.is_loopback());

    let r3 = ImageRef::parse("ubuntu").unwrap();
    assert_eq!(r3.canonical(), "docker.io/library/ubuntu:latest");
    assert_eq!(r3.api_host(), "registry-1.docker.io");

    let r4 = ImageRef::parse("[::1]:5000/oskit/mac:sequoia").unwrap();
    assert_eq!(r4.registry, "[::1]:5000");
    assert!(r4.is_loopback());

    let p_mac = Platform::parse("macos/aarch64").unwrap();
    assert_eq!(p_mac.os, "darwin");
    assert_eq!(p_mac.architecture, "arm64");

    let index = OciImageIndex::new(vec![OciDescriptor {
        media_type: MEDIA_TYPE_OCI_MANIFEST.to_string(),
        digest: digest.to_string(),
        size: 123,
        annotations: None,
        platform: Some(OciPlatform {
            os: "darwin".to_string(),
            architecture: "arm64".to_string(),
            variant: None,
            os_version: None,
        }),
    }]);
    assert!(index.select_platform(&p_mac).is_some());
    assert!(
        index
            .select_platform(&Platform::parse("windows/amd64").unwrap())
            .is_none()
    );
}

#[test]
fn parse_www_authenticate_challenges() {
    let ch = parse_www_authenticate(
        r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:oskit/ubuntu:pull""#,
    )
    .unwrap();
    assert_eq!(
        ch,
        AuthChallenge::Bearer {
            realm: "https://ghcr.io/token".to_string(),
            service: Some("ghcr.io".to_string()),
            scope: Some("repository:oskit/ubuntu:pull".to_string()),
        }
    );

    let basic = parse_www_authenticate(r#"Basic realm="OSKit""#).unwrap();
    assert_eq!(
        basic,
        AuthChallenge::Basic {
            realm: Some("OSKit".to_string()),
        }
    );
}

#[test]
fn container_config_and_whiteout_layer_extraction() {
    let tmp = TestTempDir::new("container-compat");
    let cfg: ContainerImageConfig = serde_json::from_str(
        r#"{
            "os": "linux",
            "architecture": "x86_64",
            "config": {
                "Env": ["FOO=bar"],
                "WorkingDir": "/app",
                "Entrypoint": ["/bin/sh"],
                "Cmd": ["-c", "echo hi"],
                "User": "1000",
                "ExposedPorts": {"8080/tcp": {}},
                "Volumes": {"/data": {}},
                "Labels": {"k": "v"}
            },
            "rootfs": {"diff_ids": ["sha256:abc"]}
        }"#,
    )
    .unwrap();
    let vm_cfg = cfg.into_vm_config();
    assert_eq!(vm_cfg.os, "linux");
    assert_eq!(vm_cfg.architecture, "amd64");
    assert_eq!(vm_cfg.runtime.workdir.as_deref(), Some("/app"));
    assert_eq!(vm_cfg.runtime.exposed_ports, vec!["8080/tcp"]);

    let dest = tmp.path().join("rootfs");
    let l1 = tmp.path().join("l1.tar.gz");
    let l2 = tmp.path().join("l2.tar.gz");

    {
        let mut tar = TarBuilder::new(GzEncoder::new(File::create(&l1).unwrap(), Compression::fast()));
        let content = b"old";
        let mut h = tar::Header::new_gnu();
        h.set_size(content.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tar.append_data(&mut h, "etc/drop.conf", &content[..]).unwrap();
        let keep = b"keep";
        let mut h2 = tar::Header::new_gnu();
        h2.set_size(keep.len() as u64);
        h2.set_mode(0o644);
        h2.set_cksum();
        tar.append_data(&mut h2, "etc/keep.conf", &keep[..]).unwrap();
        tar.into_inner().unwrap().finish().unwrap();
    }
    {
        let mut tar = TarBuilder::new(GzEncoder::new(File::create(&l2).unwrap(), Compression::fast()));
        let mut h = tar::Header::new_gnu();
        h.set_size(0);
        h.set_mode(0o644);
        h.set_cksum();
        tar.append_data(&mut h, "etc/.wh.drop.conf", &[][..]).unwrap();
        tar.into_inner().unwrap().finish().unwrap();
    }

    apply_container_layer_to_dir(&l1, MEDIA_TYPE_OCI_LAYER_GZIP, &dest).unwrap();
    apply_container_layer_to_dir(&l2, MEDIA_TYPE_OCI_LAYER_GZIP, &dest).unwrap();
    assert!(!dest.join("etc/drop.conf").exists());
    assert_eq!(fs::read_to_string(dest.join("etc/keep.conf")).unwrap(), "keep");
}

#[test]
fn chunker_skips_zero_chunks_and_preserves_sparsity() {
    let tmp = TestTempDir::new("chunker-sparse");
    let src_raw = tmp.path().join("src.raw");
    let blobs_dir = tmp.path().join("blobs");
    let dst_raw = tmp.path().join("dst.raw");

    let chunk_size = 4 * 1024 * 1024u64;
    let total_size = 16 * 1024 * 1024u64;
    {
        let mut f = File::create(&src_raw).unwrap();
        f.set_len(total_size).unwrap();
        write_pattern(&mut f, 0, 128 * 1024, 3);
        // Chunk 1 (4 MiB..8 MiB) stays completely sparse zero!
        write_pattern(&mut f, 8 * 1024 * 1024 + 256 * 1024, 192 * 1024, 9);
        write_pattern(&mut f, 15 * 1024 * 1024, 128 * 1024, 17);
        f.sync_all().unwrap();
    }

    let opts = PackOptions {
        chunk_size,
        zstd_level: 1,
        threads: 4,
        skip_zero_chunks: true,
    };
    let packed = pack_sparse_raw_to_chunks(&src_raw, &blobs_dir, &opts).unwrap();
    assert_eq!(packed.disk_virtual_size, total_size);
    assert_eq!(packed.skipped_zero_chunks, 1);
    assert_eq!(packed.chunks.len(), 3);

    let sources: Vec<LocalChunkSource> = packed
        .chunks
        .iter()
        .map(|c| LocalChunkSource {
            offset: c.offset,
            virtual_size: c.virtual_size,
            expected_digest: Some(c.digest.clone()),
            expected_raw_sha256: Some(c.raw_sha256.clone()),
            blob_path: c.blob_path.clone(),
        })
        .collect();

    let stats = unpack_chunks_to_sparse_raw(&sources, &dst_raw, total_size, 4, true).unwrap();
    assert!(stats.bytes_zero_skipped > 8 * 1024 * 1024);
    assert_files_equal_bytes(&src_raw, &dst_raw);

    let alloc = sparse_allocated_bytes(&dst_raw);
    assert!(
        alloc < total_size / 2,
        "expected sparse allocation < {} bytes, got {alloc}",
        total_size / 2
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&dst_raw).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o444);
    }
}

#[test]
fn qcow2_delta_merge_produces_standalone_readonly_raw() {
    let tmp = TestTempDir::new("qcow2-delta");
    let base_raw = tmp.path().join("base.raw");
    let delta_qcow2 = tmp.path().join("delta.qcow2");
    let delta_zst = tmp.path().join("delta.qcow2.zst");
    let merged_raw = tmp.path().join("merged.raw");

    {
        let mut f = File::create(&base_raw).unwrap();
        f.set_len(4 * 1024 * 1024).unwrap();
        write_pattern(&mut f, 0, 128 * 1024, 5);
        f.sync_all().unwrap();
    }
    oskit_image::seal_file_readonly(&base_raw).unwrap();

    let create = Command::new("qemu-img")
        .args(["create", "-f", "qcow2", "-F", "raw", "-b"])
        .arg(&base_raw)
        .arg(&delta_qcow2)
        .output()
        .expect("qemu-img create failed");
    assert!(create.status.success(), "{:?}", create);

    let has_qemu_io = Command::new("qemu-io")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if has_qemu_io {
        let write = Command::new("qemu-io")
            .args(["-c", "write -P 0x5a 1048576 65536"])
            .arg(&delta_qcow2)
            .output()
            .unwrap();
        assert!(write.status.success(), "{:?}", write);
    }

    {
        let input = File::open(&delta_qcow2).unwrap();
        let out = File::create(&delta_zst).unwrap();
        let mut enc = zstd::stream::write::Encoder::new(out, 1).unwrap();
        std::io::copy(&mut &input, &mut enc).unwrap();
        enc.finish().unwrap();
    }

    apply_qcow2_delta_to_raw(&base_raw, &delta_zst, &merged_raw, true).unwrap();
    assert_eq!(fs::metadata(&merged_raw).unwrap().len(), 4 * 1024 * 1024);

    let mut mf = File::open(&merged_raw).unwrap();
    let mut head = vec![0u8; 64 * 1024];
    mf.read_exact(&mut head).unwrap();
    let mut bf = File::open(&base_raw).unwrap();
    let mut bhead = vec![0u8; 64 * 1024];
    bf.read_exact(&mut bhead).unwrap();
    assert_eq!(head, bhead);

    if has_qemu_io {
        let mut mid = vec![0u8; 64 * 1024];
        mf.seek(SeekFrom::Start(1_048_576)).unwrap();
        mf.read_exact(&mut mid).unwrap();
        assert!(mid.iter().all(|&b| b == 0x5a));
    }
}

#[test]
fn imagedb_lifecycle_refcounts_and_registry_config() {
    let tmp = TestTempDir::new("imagedb");
    let db = ImageDb::open(tmp.path().join("store")).unwrap();
    assert!(db.is_insecure_registry("127.0.0.1:5000").unwrap());
    assert!(db.is_insecure_registry("localhost:5000").unwrap());
    assert!(db.is_insecure_registry("[::1]:5000").unwrap());
    assert!(!db.is_insecure_registry("ghcr.io").unwrap());

    db.add_insecure_registry("192.168.10.20:5000").unwrap();
    assert!(db.is_insecure_registry("192.168.10.20:5000").unwrap());
    db.remove_insecure_registry("192.168.10.20:5000").unwrap();
    assert!(!db.is_insecure_registry("192.168.10.20:5000").unwrap());

    db.add_registry_mirror("docker.io", "mirror.local:5000")
        .unwrap();
    assert_eq!(
        db.registry_config().unwrap().mirrors_for("docker.io"),
        vec!["mirror.local:5000".to_string()]
    );

    let raw = tmp.path().join("base.raw");
    let boot = tmp.path().join("boot");
    fs::create_dir_all(&boot).unwrap();
    fs::write(boot.join("vmlinuz"), b"fake-kernel").unwrap();
    {
        let mut f = File::create(&raw).unwrap();
        f.set_len(2 * 1024 * 1024).unwrap();
        write_pattern(&mut f, 0, 64 * 1024, 11);
    }

    let tag1 = ImageRef::parse("127.0.0.1:5000/oskit/alpine:3.20").unwrap();
    let tag2 = ImageRef::parse("127.0.0.1:5000/oskit/alpine:stable").unwrap();
    let rec = db
        .import_local_raw_image(LocalImportRequest {
            tag: tag1.clone(),
            config: oskit_image::VmImageConfig::default_for("linux", "amd64"),
            raw_path: raw,
            boot_dir: Some(boot),
            pack_options: PackOptions {
                chunk_size: 1024 * 1024,
                zstd_level: 1,
                threads: 2,
                skip_zero_chunks: true,
            },
            seal_readonly: true,
        })
        .unwrap();

    db.tag(&tag1.canonical(), &tag2).unwrap();
    let short_id = &rec.id[..18];
    assert_eq!(db.inspect(short_id).unwrap().id, rec.id);
    assert_eq!(db.list().unwrap().len(), 1);

    db.set_build_cache("step-key-1", &rec.id).unwrap();
    assert_eq!(
        db.get_build_cache("step-key-1").unwrap().as_deref(),
        Some(rec.id.as_str())
    );

    // Removing one tag keeps the underlying image intact.
    let r1 = db.remove(&tag1.canonical(), false).unwrap();
    assert!(r1.removed_image_id.is_none());
    assert_eq!(db.inspect(&tag2.canonical()).unwrap().id, rec.id);

    // Create an orphan blob and verify prune removes it.
    let orphan = db.blobs_dir().join("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    fs::write(&orphan, b"orphan").unwrap();
    let prune = db.prune().unwrap();
    assert_eq!(prune.removed_blobs, 1);
    assert!(!orphan.exists());

    // Removing last tag deletes image and all its blobs.
    let r2 = db.remove(&tag2.canonical(), false).unwrap();
    assert_eq!(r2.removed_image_id.as_deref(), Some(rec.id.as_str()));
    assert!(r2.removed_blobs >= 3);
    assert!(matches!(
        db.inspect(&rec.id),
        Err(ImageError::ImageNotFound(_))
    ));
}

#[test]
fn oskitfile_parser_all_instructions_and_deterministic_cache_keys() {
    let tmp = TestTempDir::new("oskitfile");
    let ctx = tmp.path().join("ctx");
    fs::create_dir_all(ctx.join("scripts")).unwrap();
    fs::write(ctx.join("scripts/setup.sh"), b"echo v1\n").unwrap();

    let content = r#"
# Global arg
ARG BASE_TAG=24.04

FROM --platform=linux/amd64 ghcr.io/oskit/ubuntu:${BASE_TAG} AS builder

# Hardware specs
RESOURCES cpus=4 memory=8G disk=80G

ARG TOOL_VER=1.85
COPY --chmod=0755 scripts/setup.sh /tmp/setup.sh
ADD scripts/setup.sh /tmp/setup-copy.sh

RUN chmod +x /tmp/setup.sh && \
    /tmp/setup.sh && \
    echo "literal \$HOME and ver=${TOOL_VER} fallback=${UNSET:-ok}"

RUN ["echo", "exec-mode"]

ENV CARGO_HOME=/cache/cargo \
    RUSTUP_HOME=/cache/rustup \
    PATH=/cache/cargo/bin:/usr/bin

WORKDIR /workspace
USER builder
LABEL org.oskit.role="ci-runner" team="infra"
EXPOSE 8080/tcp 9090
VOLUME ["/cache", "/workspace"]
ENTRYPOINT ["/bin/bash", "-lc"]
CMD echo ready

WARMUP SNAPSHOT
"#;

    let parsed = parse_oskitfile(content).unwrap();
    assert_eq!(parsed.stages.len(), 1);
    assert_eq!(parsed.stages[0].name.as_deref(), Some("builder"));
    assert_eq!(parsed.stages[0].platform.as_deref(), Some("linux/amd64"));
    assert_eq!(parsed.stages[0].base_image, "ghcr.io/oskit/ubuntu:24.04");
    assert!(parsed.stages[0].instructions.iter().any(|i| matches!(
        i,
        Instruction::Run(ShellOrExec::Exec(v)) if v == &vec!["echo".to_string(), "exec-mode".to_string()]
    )));

    let base_cfg = oskit_image::VmImageConfig::default_for("linux", "amd64");
    let args = BTreeMap::new();
    let plan1 = plan_build(&parsed, None, "sha256:base1", &base_cfg, &ctx, &args).unwrap();
    let plan2 = plan_build(&parsed, None, "sha256:base1", &base_cfg, &ctx, &args).unwrap();
    assert_eq!(plan1.steps, plan2.steps);
    assert_eq!(plan1.final_config.defaults.cpus, 4);
    assert_eq!(plan1.final_config.defaults.memory_mib, 8192);
    assert_eq!(plan1.final_config.defaults.disk_gb, 80);
    assert_eq!(plan1.final_config.runtime.workdir.as_deref(), Some("/workspace"));
    assert_eq!(plan1.final_config.runtime.user.as_deref(), Some("builder"));
    assert!(plan1.final_config.runtime.auto_warmup_snapshot);
    assert_eq!(
        plan1.final_config.runtime.labels.get("org.oskit.role").map(String::as_str),
        Some("ci-runner")
    );
    assert_eq!(plan1.final_config.runtime.exposed_ports, vec!["8080/tcp", "9090"]);
    assert_eq!(plan1.final_config.runtime.volumes, vec!["/cache", "/workspace"]);

    // Changing a copied file must change the COPY step's cache key and downstream steps.
    fs::write(ctx.join("scripts/setup.sh"), b"echo v2\n").unwrap();
    let plan3 = plan_build(&parsed, None, "sha256:base1", &base_cfg, &ctx, &args).unwrap();
    assert_eq!(plan1.steps[0].cache_key, plan3.steps[0].cache_key); // RESOURCES unchanged
    assert_ne!(plan1.steps[2].cache_key, plan3.steps[2].cache_key); // COPY changed
    assert_ne!(
        plan1.steps.last().unwrap().cache_key,
        plan3.steps.last().unwrap().cache_key
    );
}

#[test]
fn official_oskitfile_templates_parse_cleanly() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("templates");
    for rel in [
        "linux/OSKitfile.ubuntu-ci",
        "windows/OSKitfile.msvc-ci",
        "macos/OSKitfile.xcode-ci",
    ] {
        let parsed = oskit_image::parse_oskitfile_path(&root.join(rel))
            .unwrap_or_else(|e| panic!("failed to parse {rel}: {e}"));
        assert_eq!(parsed.stages.len(), 1, "{rel}");
        assert!(
            parsed.stages[0]
                .instructions
                .iter()
                .any(|i| matches!(i, Instruction::WarmupSnapshot)),
            "{rel} should enable WARMUP SNAPSHOT"
        );
    }

    let win = oskit_image::parse_oskitfile_path(&root.join("windows/OSKitfile.msvc-ci")).unwrap();
    let has_cargo_env = win.stages[0].instructions.iter().any(|i| match i {
        Instruction::Env(pairs) => pairs
            .iter()
            .any(|(k, v)| k == "CARGO_HOME" && v == r"C:\cache\cargo"),
        _ => false,
    });
    assert!(has_cargo_env, "Windows backslashes in ENV must be preserved");
}

#[tokio::test]
async fn local_http_registry_v2_push_delete_pull_roundtrip() {
    let tmp = TestTempDir::new("registry-e2e");
    let server = MockRegistry::start(None).await;

    let db = ImageDb::open(tmp.path().join("store")).unwrap();
    let client = RegistryClient::from_db(&db).unwrap();

    // Build a 32 MiB sparse base.raw with 4 MiB chunks where chunks 1,3,5,6 are pure zero holes.
    let src_raw = tmp.path().join("src.raw");
    let chunk_size = 4 * 1024 * 1024u64;
    let total_size = 32 * 1024 * 1024u64;
    {
        let mut f = File::create(&src_raw).unwrap();
        f.set_len(total_size).unwrap();
        write_pattern(&mut f, 0, 256 * 1024, 1);
        write_pattern(&mut f, 2 * chunk_size + 128 * 1024, 256 * 1024, 5);
        write_pattern(&mut f, 4 * chunk_size, 192 * 1024, 9);
        write_pattern(&mut f, 7 * chunk_size + 512 * 1024, 192 * 1024, 13);
        f.sync_all().unwrap();
    }

    let boot_src = tmp.path().join("boot-src");
    fs::create_dir_all(&boot_src).unwrap();
    fs::write(boot_src.join("vmlinuz"), b"oskit-test-kernel-6.18").unwrap();
    fs::write(boot_src.join("initramfs"), b"oskit-test-initramfs").unwrap();

    let img_ref = ImageRef::parse(&format!("{}/oskit/ubuntu:24.04", server.addr)).unwrap();
    let imported = db
        .import_local_raw_image(LocalImportRequest {
            tag: img_ref.clone(),
            config: oskit_image::VmImageConfig::default_for("linux", "amd64"),
            raw_path: src_raw.clone(),
            boot_dir: Some(boot_src.clone()),
            pack_options: PackOptions {
                chunk_size,
                zstd_level: 1,
                threads: 4,
                skip_zero_chunks: true,
            },
            seal_readonly: true,
        })
        .unwrap();
    assert_eq!(imported.chunk_digests.len(), 4);

    // 1. Push to local HTTP Registry.
    let push1 = client.push(&db, &img_ref, None).await.unwrap();
    assert_eq!(push1.uploaded_blobs, 1 + 1 + 4); // config + boot + 4 non-zero chunks
    assert_eq!(push1.skipped_blobs, 0);

    // 2. Push again -> HEAD skips every blob.
    let push2 = client.push(&db, &img_ref, None).await.unwrap();
    assert_eq!(push2.uploaded_blobs, 0);
    assert_eq!(push2.skipped_blobs, 6);

    // 3. Delete local image and verify blobs + raw removed.
    let removed = db.remove(&img_ref.canonical(), true).unwrap();
    assert_eq!(removed.removed_image_id.as_deref(), Some(imported.id.as_str()));
    assert!(matches!(
        db.inspect(&img_ref.canonical()),
        Err(ImageError::ImageNotFound(_))
    ));

    // 4. Pull concurrently (8 workers) streaming straight into sparse base.raw.
    let pulled = client
        .pull(
            &db,
            &img_ref,
            PullOptions {
                platform: Some(Platform::parse("linux/amd64").unwrap()),
                concurrency: 8,
                seal_readonly: true,
                extract_container_rootfs: false,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(pulled.id, push1.manifest_digest);
    let pulled_raw = pulled.base_raw_path.unwrap();
    assert_files_equal_bytes(&src_raw, &pulled_raw);

    // Sparse holes must remain intact.
    let alloc = sparse_allocated_bytes(&pulled_raw);
    assert!(
        alloc < total_size / 4,
        "expected sparse pull allocation < {} bytes, got {alloc}",
        total_size / 4
    );

    // Verify boot files match byte-for-byte.
    let pulled_boot = pulled.boot_dir.unwrap();
    assert_eq!(
        fs::read(pulled_boot.join("vmlinuz")).unwrap(),
        b"oskit-test-kernel-6.18"
    );
    assert_eq!(
        fs::read(pulled_boot.join("initramfs")).unwrap(),
        b"oskit-test-initramfs"
    );

    // Zero double disk space: raw+zstd chunk blobs must NOT be stored locally after pull.
    for digest in &imported.chunk_digests {
        assert!(!db.has_blob(digest), "chunk blob {digest} should not be duplicated on disk");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&pulled_raw).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o444);
    }
}

#[tokio::test]
async fn local_http_registry_bearer_auth_and_multiarch_index() {
    let tmp = TestTempDir::new("registry-auth-index");
    let server = MockRegistry::start(Some("secret-token".to_string())).await;

    let db1 = ImageDb::open(tmp.path().join("db1")).unwrap();
    let db2 = ImageDb::open(tmp.path().join("db2")).unwrap();
    let client = RegistryClient::new(RegistryConfig::default())
        .unwrap()
        .with_push_chunk_size(128 * 1024);

    let raw = tmp.path().join("mac.raw");
    {
        let mut f = File::create(&raw).unwrap();
        f.set_len(2 * 1024 * 1024).unwrap();
        write_pattern(&mut f, 0, 200 * 1024, 21);
    }

    let arm_ref = ImageRef::parse(&format!("{}/oskit/ubuntu:arm64", server.addr)).unwrap();
    let imported = db1
        .import_local_raw_image(LocalImportRequest {
            tag: arm_ref.clone(),
            config: oskit_image::VmImageConfig::default_for("darwin", "arm64"),
            raw_path: raw.clone(),
            boot_dir: None,
            pack_options: PackOptions {
                chunk_size: 1024 * 1024,
                zstd_level: 1,
                threads: 2,
                skip_zero_chunks: true,
            },
            seal_readonly: true,
        })
        .unwrap();

    // Push via chunked PATCH+PUT and Bearer token exchange.
    let push_res = client.push(&db1, &arm_ref, None).await.unwrap();
    let index = OciImageIndex::new(vec![OciDescriptor {
        media_type: MEDIA_TYPE_OCI_MANIFEST.to_string(),
        digest: push_res.manifest_digest.clone(),
        size: 512,
        annotations: None,
        platform: Some(OciPlatform {
            os: "darwin".to_string(),
            architecture: "arm64".to_string(),
            variant: None,
            os_version: None,
        }),
    }]);
    let idx_ref = ImageRef::parse(&format!("{}/oskit/ubuntu:multi", server.addr)).unwrap();
    client.push_index(&idx_ref, &index).await.unwrap();

    // Pull requesting `macos/aarch64` alias -> must match `darwin/arm64` entry!
    let pulled = client
        .pull(
            &db2,
            &idx_ref,
            PullOptions {
                platform: Some(Platform::parse("macos/aarch64").unwrap()),
                concurrency: 4,
                seal_readonly: true,
                extract_container_rootfs: false,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(pulled.id, imported.id);
    assert_files_equal_bytes(&raw, pulled.base_raw_path.as_ref().unwrap());
}

fn write_minimal_extl2_qcow2_overlay(
    overlay_path: &Path,
    virtual_size: u64,
    cluster0_sub0_data: &[u8],
    zero_sub1: bool,
) {
    let cluster_size: u64 = 256 * 1024;
    let sub_size: usize = (cluster_size / 32) as usize;
    assert_eq!(cluster0_sub0_data.len(), sub_size);

    let l1_cluster = 1u64;
    let reftable_cluster = 2u64;
    let refblock_cluster = 3u64;
    let l2_cluster = 4u64;
    let data_cluster = 5u64;
    let total_clusters = 6u64;

    let mut hdr = vec![0u8; cluster_size as usize];
    hdr[0..4].copy_from_slice(b"QFI\xfb");
    hdr[4..8].copy_from_slice(&3u32.to_be_bytes());
    hdr[20..24].copy_from_slice(&18u32.to_be_bytes()); // 256 KiB
    hdr[24..32].copy_from_slice(&virtual_size.to_be_bytes());
    hdr[36..40].copy_from_slice(&1u32.to_be_bytes()); // l1_size = 1
    hdr[40..48].copy_from_slice(&(l1_cluster * cluster_size).to_be_bytes());
    hdr[48..56].copy_from_slice(&(reftable_cluster * cluster_size).to_be_bytes());
    hdr[56..60].copy_from_slice(&1u32.to_be_bytes());
    hdr[72..80].copy_from_slice(&(1u64 << 4).to_be_bytes()); // QCOW2_INCOMPAT_EXTL2
    hdr[96..100].copy_from_slice(&4u32.to_be_bytes()); // 16-bit refcounts
    hdr[100..104].copy_from_slice(&104u32.to_be_bytes());

    let mut f = File::create(overlay_path).unwrap();
    f.set_len(total_clusters * cluster_size).unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(&hdr).unwrap();

    // L1[0] -> l2_cluster
    let l1_entry = (1u64 << 63) | (l2_cluster * cluster_size);
    f.seek(SeekFrom::Start(l1_cluster * cluster_size)).unwrap();
    f.write_all(&l1_entry.to_be_bytes()).unwrap();

    // Refcount table & block
    f.seek(SeekFrom::Start(reftable_cluster * cluster_size)).unwrap();
    f.write_all(&(refblock_cluster * cluster_size).to_be_bytes()).unwrap();
    f.seek(SeekFrom::Start(refblock_cluster * cluster_size)).unwrap();
    for _ in 0..total_clusters {
        f.write_all(&1u16.to_be_bytes()).unwrap();
    }

    // Extended L2[0]: subcluster 0 allocated, subcluster 1 optionally zeroed, subclusters 2..31 unallocated (inherit base.raw!)
    let desc = (1u64 << 63) | (data_cluster * cluster_size);
    let mut bitmap = 1u64 << 0;
    if zero_sub1 {
        bitmap |= 1u64 << (32 + 1);
    }
    f.seek(SeekFrom::Start(l2_cluster * cluster_size)).unwrap();
    f.write_all(&desc.to_be_bytes()).unwrap();
    f.write_all(&bitmap.to_be_bytes()).unwrap();

    f.seek(SeekFrom::Start(data_cluster * cluster_size)).unwrap();
    f.write_all(cluster0_sub0_data).unwrap();
    f.sync_all().unwrap();
}

#[tokio::test]
async fn pure_rust_delta_pack_merge_roundtrip_zero_change_and_registry_push_pull() {
    use oskit_image::{
        DELTA_QCOW2_CLUSTER_SIZE, DeltaImportRequest, MEDIA_TYPE_VM_DISK_DELTA,
        apply_delta_qcow2_zstd, clone_raw_cow_or_sparse, pack_delta_qcow2_zstd, sha256_file,
    };

    let tmp = TestTempDir::new("pure-rust-delta-e2e");
    let csz = DELTA_QCOW2_CLUSTER_SIZE; // 256 KiB
    let base_size = 16 * csz; // 4 MiB
    let grown_size = 20 * csz; // 5 MiB

    let base_raw = tmp.path().join("base.raw");
    {
        let mut f = File::create(&base_raw).unwrap();
        f.set_len(base_size).unwrap();
        // Cluster 0: subcluster 0=0x11, subcluster 1=0x22, subcluster 2=0x33
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&vec![0x11u8; 8192]).unwrap();
        f.write_all(&vec![0x22u8; 8192]).unwrap();
        f.write_all(&vec![0x33u8; 8192]).unwrap();
        // Cluster 3: non-zero data that will be wiped to all-zero in modified disk
        write_pattern(&mut f, 3 * csz, csz as usize, 41);
        // Cluster 10: non-zero data that will be modified
        write_pattern(&mut f, 10 * csz, 64 * 1024, 73);
        f.sync_all().unwrap();
    }
    oskit_image::seal_file_readonly(&base_raw).unwrap();

    let opts = PackOptions {
        chunk_size: 2 * 1024 * 1024,
        zstd_level: 3,
        threads: 4,
        skip_zero_chunks: true,
    };
    let delta_out = tmp.path().join("deltas");

    // 1. Zero-change boundary: identical raw clone must return Ok(None) with zero delta blobs emitted.
    let identical_raw = tmp.path().join("identical.raw");
    clone_raw_cow_or_sparse(&base_raw, &identical_raw).unwrap();
    assert!(
        pack_delta_qcow2_zstd(&base_raw, &identical_raw, &delta_out, 1, &opts)
            .unwrap()
            .is_none(),
        "zero changed clusters must return Ok(None)"
    );

    // 2. Modified raw disk (keep cluster 0, zero out cluster 3, write cluster 7, update cluster 10, grow & write cluster 19).
    let modified_raw = tmp.path().join("modified.raw");
    clone_raw_cow_or_sparse(&base_raw, &modified_raw).unwrap();
    {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&modified_raw)
            .unwrap();
        f.set_len(grown_size).unwrap();
        // Wipe cluster 3 to zeros -> must emit OFLAG_ZERO in delta so base_raw data is cleared!
        f.seek(SeekFrom::Start(3 * csz)).unwrap();
        f.write_all(&vec![0u8; csz as usize]).unwrap();
        // Write new data at cluster 7
        write_pattern(&mut f, 7 * csz + 4096, 96 * 1024, 101);
        // Update cluster 10
        write_pattern(&mut f, 10 * csz + 8192, 32 * 1024, 155);
        // Write tail cluster 19 in grown region
        write_pattern(&mut f, 19 * csz, csz as usize, 211);
        f.sync_all().unwrap();
    }

    let packed_delta = pack_delta_qcow2_zstd(&base_raw, &modified_raw, &delta_out, 1, &opts)
        .unwrap()
        .expect("expected packed delta layer");
    assert_eq!(packed_delta.seq, 1);
    assert_eq!(packed_delta.disk_virtual_size, grown_size);
    assert_eq!(packed_delta.zeroed_clusters, 1);
    assert_eq!(packed_delta.data_clusters, 3);
    assert_eq!(packed_delta.changed_clusters, 4);
    let desc = packed_delta.to_descriptor();
    assert_eq!(desc.media_type, MEDIA_TYPE_VM_DISK_DELTA);
    assert_eq!(desc.annotation("io.oskit.role"), Some("delta-layer"));
    assert_eq!(desc.annotation("io.oskit.layer.seq"), Some("1"));

    // Verify standalone qcow2 v3 header has zero backing_file path (no host absolute path leakage).
    {
        let zst_file = File::open(&packed_delta.blob_path).unwrap();
        let mut dec = zstd::stream::read::Decoder::new(zst_file).unwrap();
        let mut raw_qcow2 = Vec::new();
        dec.read_to_end(&mut raw_qcow2).unwrap();
        assert_eq!(&raw_qcow2[0..4], b"QFI\xfb");
        assert_eq!(u32::from_be_bytes(raw_qcow2[4..8].try_into().unwrap()), 3);
        assert_eq!(
            u64::from_be_bytes(raw_qcow2[8..16].try_into().unwrap()),
            0,
            "standalone delta qcow2 must have backing_file_offset == 0"
        );
        assert_eq!(
            u32::from_be_bytes(raw_qcow2[16..20].try_into().unwrap()),
            0,
            "standalone delta qcow2 must have backing_file_size == 0"
        );

        // Optional cross-check with `qemu-img check` if installed on the host.
        if Command::new("qemu-img").arg("--version").output().is_ok() {
            let check_file = tmp.path().join("standalone-check.qcow2");
            fs::write(&check_file, &raw_qcow2).unwrap();
            let check_out = Command::new("qemu-img")
                .arg("check")
                .arg(&check_file)
                .output()
                .unwrap();
            assert!(
                check_out.status.success(),
                "qemu-img check failed: {}",
                String::from_utf8_lossy(&check_out.stderr)
            );
        }
    }

    // Roundtrip merge in a fresh directory using pure-Rust `apply_delta_qcow2_zstd`: SHA-256 must match 100%!
    let roundtrip_dir = tmp.path().join("roundtrip-raw");
    fs::create_dir_all(&roundtrip_dir).unwrap();
    let copied_base = roundtrip_dir.join("parent-base.raw");
    oskit_image::copy_sparse_raw(&base_raw, &copied_base, true).unwrap();
    let merged_raw = roundtrip_dir.join("merged.raw");
    apply_delta_qcow2_zstd(&copied_base, &packed_delta.blob_path, &merged_raw, true).unwrap();

    assert_files_equal_bytes(&modified_raw, &merged_raw);
    assert_eq!(
        sha256_file(&modified_raw).unwrap(),
        sha256_file(&merged_raw).unwrap()
    );

    // 3. Input as `qcow2 v3` (`extended_l2=on`) overlay -> `pack_delta_qcow2_zstd` -> `apply_delta_qcow2_zstd` -> 100% SHA-256 match!
    let extl2_overlay = tmp.path().join("instance.qcow2");
    let sub0_new = vec![0xEEu8; 8192];
    write_minimal_extl2_qcow2_overlay(&extl2_overlay, base_size, &sub0_new, true);

    let expected_from_qcow2 = tmp.path().join("expected-from-qcow2.raw");
    clone_raw_cow_or_sparse(&base_raw, &expected_from_qcow2).unwrap();
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(&expected_from_qcow2)
            .unwrap();
        // subcluster 0 overwritten with 0xEE, subcluster 1 zeroed (wiping 0x22), subcluster 2 preserved (0x33)
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&sub0_new).unwrap();
        f.write_all(&[0u8; 8192]).unwrap();
        f.sync_all().unwrap();
    }

    let qcow2_delta = pack_delta_qcow2_zstd(&base_raw, &extl2_overlay, &delta_out, 2, &opts)
        .unwrap()
        .expect("expected delta from qcow2 overlay");
    assert_eq!(qcow2_delta.seq, 2);
    assert_eq!(qcow2_delta.changed_clusters, 1);

    let merged_from_qcow2 = roundtrip_dir.join("merged-from-qcow2.raw");
    apply_delta_qcow2_zstd(
        &copied_base,
        &qcow2_delta.blob_path,
        &merged_from_qcow2,
        true,
    )
    .unwrap();
    assert_files_equal_bytes(&expected_from_qcow2, &merged_from_qcow2);
    assert_eq!(
        sha256_file(&expected_from_qcow2).unwrap(),
        sha256_file(&merged_from_qcow2).unwrap()
    );

    // 4. End-to-end `ImageDb::import_delta_image` + OCI Registry `push` (delta-only upload!) + `pull`.
    let server = MockRegistry::start(None).await;
    let db_build = ImageDb::open(tmp.path().join("db-build")).unwrap();
    let db_pull = ImageDb::open(tmp.path().join("db-pull")).unwrap();
    let client = RegistryClient::from_db(&db_build).unwrap();

    let boot_dir = tmp.path().join("boot");
    fs::create_dir_all(&boot_dir).unwrap();
    fs::write(boot_dir.join("vmlinuz"), b"kernel-v1").unwrap();

    let tag_v0 = ImageRef::parse(&format!("{}/oskit/app:v0", server.addr)).unwrap();
    let rec_v0 = db_build
        .import_local_raw_image(LocalImportRequest {
            tag: tag_v0.clone(),
            config: oskit_image::VmImageConfig::default_for("linux", "amd64"),
            raw_path: base_raw.clone(),
            boot_dir: Some(boot_dir),
            pack_options: opts.clone(),
            seal_readonly: true,
        })
        .unwrap();
    let push_v0 = client.push(&db_build, &tag_v0, None).await.unwrap();
    assert!(push_v0.uploaded_blobs >= 3);

    // Metadata-only delta (`ENV` update with unchanged disk) -> reuses parent layers with 0 delta layers!
    let mut cfg_meta = rec_v0.config.clone();
    cfg_meta.runtime.env.push("STAGE=meta".to_string());
    let rec_meta = db_build
        .import_delta_image(DeltaImportRequest {
            parent_ref_or_id: rec_v0.id.clone(),
            tag: None, // untagged intermediate build cache step
            config: cfg_meta.clone(),
            modified_disk_path: Some(identical_raw),
            boot_dir: None,
            pack_options: opts.clone(),
            seal_readonly: true,
        })
        .unwrap();
    assert!(rec_meta.manifest.delta_layers().is_empty());
    assert_eq!(rec_meta.manifest.layers, rec_v0.manifest.layers);

    // Step 1 delta (from qcow2 overlay) -> seq 1
    let mut cfg_v1 = cfg_meta;
    cfg_v1.runtime.env.push("STEP=1".to_string());
    let rec_v1 = db_build
        .import_delta_image(DeltaImportRequest {
            parent_ref_or_id: rec_meta.id.clone(),
            tag: None,
            config: cfg_v1.clone(),
            modified_disk_path: Some(extl2_overlay),
            boot_dir: None,
            pack_options: opts.clone(),
            seal_readonly: true,
        })
        .unwrap();
    assert_eq!(rec_v1.manifest.delta_layers().len(), 1);
    assert_eq!(rec_v1.manifest.delta_layers()[0].seq, 1);
    assert_eq!(
        sha256_file(rec_v1.base_raw_path.as_ref().unwrap()).unwrap(),
        sha256_file(&expected_from_qcow2).unwrap()
    );

    // Step 2 delta (further modify on top of v1) -> seq 2
    let step2_raw = tmp.path().join("step2.raw");
    clone_raw_cow_or_sparse(rec_v1.base_raw_path.as_ref().unwrap(), &step2_raw).unwrap();
    {
        let mut f = fs::OpenOptions::new().write(true).open(&step2_raw).unwrap();
        write_pattern(&mut f, 12 * csz, 128 * 1024, 199);
        f.sync_all().unwrap();
    }
    let mut cfg_v2 = cfg_v1;
    cfg_v2.runtime.workdir = Some("/srv/app".to_string());
    let tag_v2 = ImageRef::parse(&format!("{}/oskit/app:v2", server.addr)).unwrap();
    let rec_v2 = db_build
        .import_delta_image(DeltaImportRequest {
            parent_ref_or_id: rec_v1.id.clone(),
            tag: Some(tag_v2.clone()),
            config: cfg_v2,
            modified_disk_path: Some(step2_raw.clone()),
            boot_dir: None,
            pack_options: opts.clone(),
            seal_readonly: true,
        })
        .unwrap();
    let deltas_v2 = rec_v2.manifest.delta_layers();
    assert_eq!(deltas_v2.len(), 2);
    assert_eq!(deltas_v2[0].seq, 1);
    assert_eq!(deltas_v2[1].seq, 2);
    assert_eq!(
        sha256_file(rec_v2.base_raw_path.as_ref().unwrap()).unwrap(),
        sha256_file(&step2_raw).unwrap()
    );

    // Push v2: ONLY config + 2 delta blobs are uploaded; boot + all base chunks are skipped!
    let push_v2 = client.push(&db_build, &tag_v2, None).await.unwrap();
    assert_eq!(push_v2.uploaded_blobs, 3, "expected only config + 2 delta blobs uploaded");
    assert_eq!(
        push_v2.skipped_blobs,
        1 + rec_v0.chunk_digests.len(),
        "boot + base-disk chunks must be deduplicated"
    );

    // Pull v2 into a clean ImageDb: chunks + 2 delta layers merge cleanly without `qemu-img`!
    let pulled_v2 = client
        .pull(&db_pull, &tag_v2, PullOptions::default())
        .await
        .unwrap();
    assert_eq!(pulled_v2.config.runtime.workdir.as_deref(), Some("/srv/app"));
    assert_eq!(
        sha256_file(pulled_v2.base_raw_path.as_ref().unwrap()).unwrap(),
        sha256_file(&step2_raw).unwrap()
    );
}

#[test]
fn streaming_export_and_import_image_tar_docker_oci_roundtrip_and_corruption_cleanup() {
    use oskit_image::{DeltaImportRequest, sha256_file};

    let tmp = TestTempDir::new("tar-save-load");
    let db_src = ImageDb::open(tmp.path().join("db-src")).unwrap();
    let db_dst = ImageDb::open(tmp.path().join("db-dst")).unwrap();

    let base_raw = tmp.path().join("base.raw");
    let mod_raw = tmp.path().join("mod.raw");
    {
        let mut f = File::create(&base_raw).unwrap();
        f.set_len(8 * 1024 * 1024).unwrap();
        write_pattern(&mut f, 0, 128 * 1024, 17);
        write_pattern(&mut f, 4 * 1024 * 1024, 128 * 1024, 29);
        f.sync_all().unwrap();
    }
    fs::copy(&base_raw, &mod_raw).unwrap();
    {
        let mut f = fs::OpenOptions::new().write(true).open(&mod_raw).unwrap();
        write_pattern(&mut f, 2 * 1024 * 1024, 192 * 1024, 83);
        f.sync_all().unwrap();
    }

    let boot_dir = tmp.path().join("boot");
    fs::create_dir_all(&boot_dir).unwrap();
    fs::write(boot_dir.join("vmlinuz"), b"tar-test-kernel").unwrap();

    let opts = PackOptions {
        chunk_size: 2 * 1024 * 1024,
        zstd_level: 1,
        threads: 2,
        skip_zero_chunks: true,
    };

    let ref_base = ImageRef::parse("127.0.0.1:5000/oskit/save-test:base").unwrap();
    let rec_base = db_src
        .import_local_raw_image(LocalImportRequest {
            tag: ref_base.clone(),
            config: oskit_image::VmImageConfig::default_for("linux", "amd64"),
            raw_path: base_raw.clone(),
            boot_dir: Some(boot_dir),
            pack_options: opts.clone(),
            seal_readonly: true,
        })
        .unwrap();

    let ref_delta = ImageRef::parse("127.0.0.1:5000/oskit/save-test:delta").unwrap();
    let mut delta_cfg = rec_base.config.clone();
    delta_cfg.runtime.env.push("DELTA=1".to_string());
    let rec_delta = db_src
        .import_delta_image(DeltaImportRequest {
            parent_ref_or_id: rec_base.id.clone(),
            tag: Some(ref_delta.clone()),
            config: delta_cfg,
            modified_disk_path: Some(mod_raw.clone()),
            boot_dir: None,
            pack_options: opts,
            seal_readonly: true,
        })
        .unwrap();

    // Export both images into a single streaming tar file.
    let tar_path = tmp.path().join("bundle.tar");
    {
        let tar_file = File::create(&tar_path).unwrap();
        let export_rep = db_src
            .export_image_tar(
                &[ref_base.canonical(), ref_delta.canonical()],
                tar_file,
            )
            .unwrap();
        assert_eq!(export_rep.image_count, 2);
        assert_eq!(export_rep.exported_tags.len(), 2);
    }

    // Verify dual Docker + OCI layout files inside tar archive and blob deduplication.
    {
        let mut archive = tar::Archive::new(File::open(&tar_path).unwrap());
        let names: Vec<String> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&"oci-layout".to_string()));
        assert!(names.contains(&"index.json".to_string()));
        assert!(names.contains(&"manifest.json".to_string()));
        assert!(names.contains(&"repositories".to_string()));
        let unique: std::collections::HashSet<&String> = names.iter().collect();
        assert_eq!(names.len(), unique.len(), "shared blobs must be emitted only once");
    }

    // Import into clean ImageDb and verify sparse base.raw SHA-256 parity.
    let import_rep = db_dst
        .import_image_tar(File::open(&tar_path).unwrap())
        .unwrap();
    assert_eq!(import_rep.records.len(), 2);
    assert!(import_rep.loaded_images.contains(&ref_base.canonical()));
    assert!(import_rep.loaded_images.contains(&ref_delta.canonical()));

    let loaded_base = db_dst.inspect(&ref_base.canonical()).unwrap();
    let loaded_delta = db_dst.inspect(&ref_delta.canonical()).unwrap();
    assert_eq!(loaded_base.id, rec_base.id);
    assert_eq!(loaded_delta.id, rec_delta.id);
    assert_eq!(
        sha256_file(loaded_base.base_raw_path.as_ref().unwrap()).unwrap(),
        sha256_file(&base_raw).unwrap()
    );
    assert_eq!(
        sha256_file(loaded_delta.base_raw_path.as_ref().unwrap()).unwrap(),
        sha256_file(&mod_raw).unwrap()
    );
    assert!(
        sparse_allocated_bytes(loaded_delta.base_raw_path.as_ref().unwrap()) < 4 * 1024 * 1024,
        "imported base.raw must preserve sparsity"
    );

    // Corrupt blob SHA-256 inside a tar stream -> must fail with DigestMismatch and leave zero staging residue!
    let bad_tar_path = tmp.path().join("corrupt.tar");
    {
        let mut tar = TarBuilder::new(File::create(&bad_tar_path).unwrap());
        let fake_payload = b"tampered-bytes";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(fake_payload.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tar.append_data(
            &mut hdr,
            "blobs/sha256/0000000000000000000000000000000000000000000000000000000000000000",
            &fake_payload[..],
        )
        .unwrap();
        tar.finish().unwrap();
    }
    let db_clean = ImageDb::open(tmp.path().join("db-clean")).unwrap();
    let bad_res = db_clean.import_image_tar(File::open(&bad_tar_path).unwrap());
    assert!(matches!(bad_res, Err(ImageError::DigestMismatch { .. })));
    assert_eq!(fs::read_dir(db_clean.staging_dir()).unwrap().count(), 0);
    assert_eq!(fs::read_dir(db_clean.blobs_dir()).unwrap().count(), 0);
}

#[tokio::test]
async fn registry_mirror_crud_hit_and_bad_mirror_fallback_e2e() {
    use std::time::Duration;
    use oskit_image::sha256_file;

    let tmp = TestTempDir::new("registry-mirrors");
    let db_push = ImageDb::open(tmp.path().join("db-push")).unwrap();
    let db_mirror_hit = ImageDb::open(tmp.path().join("db-hit")).unwrap();
    let db_fallback = ImageDb::open(tmp.path().join("db-fallback")).unwrap();

    // 1. Verify ImageDb mirror CRUD (`add`, `list`, `remove(..., Some)`, `remove(..., None)`).
    db_mirror_hit
        .add_registry_mirror("ghcr.io", "http://127.0.0.1:15001/")
        .unwrap();
    db_mirror_hit
        .add_registry_mirror("ghcr.io", "http://127.0.0.1:15002")
        .unwrap();
    assert_eq!(
        db_mirror_hit.list_registry_mirrors().unwrap().get("ghcr.io"),
        Some(&vec![
            "http://127.0.0.1:15001".to_string(),
            "http://127.0.0.1:15002".to_string(),
        ])
    );
    db_mirror_hit
        .remove_registry_mirror("ghcr.io", Some("127.0.0.1:15001"))
        .unwrap();
    assert_eq!(
        db_mirror_hit.list_registry_mirrors().unwrap().get("ghcr.io"),
        Some(&vec!["http://127.0.0.1:15002".to_string()])
    );
    db_mirror_hit.remove_registry_mirror("ghcr.io", None).unwrap();
    assert!(db_mirror_hit.list_registry_mirrors().unwrap().is_empty());

    // Prepare test VM image.
    let raw = tmp.path().join("mirror-test.raw");
    {
        let mut f = File::create(&raw).unwrap();
        f.set_len(2 * 1024 * 1024).unwrap();
        write_pattern(&mut f, 0, 128 * 1024, 61);
        f.sync_all().unwrap();
    }

    let upstream = MockRegistry::start(None).await;
    let good_mirror = MockRegistry::start(None).await;
    let empty_404_mirror = MockRegistry::start(None).await;

    // Mock 502 server
    let listener_502 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_502 = format!("127.0.0.1:{}", listener_502.local_addr().unwrap().port());
    let _srv_502 = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener_502.accept().await {
            let _ = read_http_request(&mut stream).await;
            let _ = write_http_response(&mut stream, 502, "Bad Gateway", &[], b"mirror upstream error").await;
        }
    });

    // Mock hanging server (triggers timeout)
    let listener_hang = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_hang = format!("127.0.0.1:{}", listener_hang.local_addr().unwrap().port());
    let _srv_hang = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener_hang.accept().await {
            held.push(stream);
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    // Unused closed port (triggers connection refused)
    let closed_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let addr_closed = format!("127.0.0.1:{closed_port}");

    // Import & push to BOTH `good_mirror` and `upstream` under repository `oskit/mirror-img:v1`.
    let upstream_ref = ImageRef::parse(&format!("{}/oskit/mirror-img:v1", upstream.addr)).unwrap();
    let mirror_push_ref =
        ImageRef::parse(&format!("{}/oskit/mirror-img:v1", good_mirror.addr)).unwrap();
    db_push
        .import_local_raw_image(LocalImportRequest {
            tag: upstream_ref.clone(),
            config: oskit_image::VmImageConfig::default_for("linux", "amd64"),
            raw_path: raw.clone(),
            boot_dir: None,
            pack_options: PackOptions {
                chunk_size: 1024 * 1024,
                zstd_level: 1,
                threads: 2,
                skip_zero_chunks: true,
            },
            seal_readonly: true,
        })
        .unwrap();
    let push_client = RegistryClient::from_db(&db_push).unwrap();
    push_client
        .push(&db_push, &upstream_ref, Some(&mirror_push_ref))
        .await
        .unwrap();
    push_client.push(&db_push, &upstream_ref, None).await.unwrap();

    // Scenario A: Mirror Hit -> `good_mirror` serves everything; `upstream` receives 0 GETs!
    db_mirror_hit
        .add_registry_mirror(&upstream.addr, &format!("http://{}", good_mirror.addr))
        .unwrap();
    let client_hit = RegistryClient::from_db(&db_mirror_hit).unwrap();
    let pulled_hit = client_hit
        .pull(&db_mirror_hit, &upstream_ref, PullOptions::default())
        .await
        .unwrap();
    assert_eq!(
        sha256_file(pulled_hit.base_raw_path.as_ref().unwrap()).unwrap(),
        sha256_file(&raw).unwrap()
    );
    assert!(
        good_mirror.state.lock().unwrap().blob_gets >= 2,
        "good_mirror must have served config + chunk blobs"
    );
    assert_eq!(
        upstream.state.lock().unwrap().blob_gets,
        0,
        "upstream must not be contacted when primary mirror succeeds"
    );

    // Scenario B: Bad Mirrors (conn refused -> timeout -> 502 -> 404) seamlessly fall back to `upstream`!
    for bad in [
        format!("http://{addr_closed}"),
        format!("http://{addr_hang}"),
        format!("http://{addr_502}"),
        format!("http://{}", empty_404_mirror.addr),
    ] {
        db_fallback
            .add_registry_mirror(&upstream.addr, &bad)
            .unwrap();
    }
    let client_fb = RegistryClient::from_db(&db_fallback)
        .unwrap()
        .with_timeouts(Duration::from_millis(150), Duration::from_millis(250))
        .unwrap();

    // Direct `fetch_manifest` also honors mirror fallback.
    let (_doc, mf_digest) = client_fb.fetch_manifest(&upstream_ref).await.unwrap();
    assert!(mf_digest.starts_with("sha256:"));

    let pulled_fb = client_fb
        .pull(&db_fallback, &upstream_ref, PullOptions::default())
        .await
        .unwrap();
    assert_eq!(
        sha256_file(pulled_fb.base_raw_path.as_ref().unwrap()).unwrap(),
        sha256_file(&raw).unwrap()
    );
    assert!(
        upstream.state.lock().unwrap().blob_gets >= 2,
        "upstream must serve blobs after all bad mirrors fail"
    );
}

#[tokio::test]
async fn staged_manifest_list_create_amend_inspect_push_and_remove() {
    let tmp = TestTempDir::new("staged-manifest-list");
    let server = MockRegistry::start(None).await;
    let db = ImageDb::open(tmp.path().join("db")).unwrap();
    let db_pull = ImageDb::open(tmp.path().join("db-pull")).unwrap();

    let raw = tmp.path().join("mini.raw");
    {
        let mut f = File::create(&raw).unwrap();
        f.set_len(1024 * 1024).unwrap();
        write_pattern(&mut f, 0, 64 * 1024, 37);
    }

    let amd64_ref = ImageRef::parse(&format!("{}/oskit/multi:amd64", server.addr)).unwrap();
    let arm64_ref = ImageRef::parse(&format!("{}/oskit/multi:arm64", server.addr)).unwrap();
    let mac_ref = ImageRef::parse(&format!("{}/oskit/multi:darwin-arm64", server.addr)).unwrap();

    for (iref, os, arch) in [
        (&amd64_ref, "linux", "amd64"),
        (&arm64_ref, "linux", "arm64"),
        (&mac_ref, "darwin", "arm64"),
    ] {
        db.import_local_raw_image(LocalImportRequest {
            tag: iref.clone(),
            config: oskit_image::VmImageConfig::default_for(os, arch),
            raw_path: raw.clone(),
            boot_dir: None,
            pack_options: PackOptions {
                chunk_size: 1024 * 1024,
                zstd_level: 1,
                threads: 1,
                skip_zero_chunks: true,
            },
            seal_readonly: true,
        })
        .unwrap();
    }

    let list_name = format!("{}/oskit/multi:latest", server.addr);
    let created = db
        .create_manifest_list(
            &list_name,
            &[amd64_ref.canonical(), arm64_ref.canonical()],
            false,
        )
        .unwrap();
    assert_eq!(created.members.len(), 2);
    assert_eq!(created.index.manifests.len(), 2);

    // Amend with darwin/arm64 member.
    let amended = db
        .create_manifest_list(&list_name, &[mac_ref.canonical()], true)
        .unwrap();
    assert_eq!(amended.members.len(), 3);

    let inspected = db.inspect_manifest_list(&list_name).unwrap();
    assert_eq!(inspected, amended);
    assert_eq!(db.list_manifest_lists().unwrap().len(), 1);

    // Push members + staged index to mock registry and pull linux/arm64 from it.
    let client = RegistryClient::from_db(&db).unwrap();
    for mref in [&amd64_ref, &arm64_ref, &mac_ref] {
        client.push(&db, mref, None).await.unwrap();
    }
    let list_image_ref = ImageRef::parse(&list_name).unwrap();
    let idx_digest = client.push_index(&list_image_ref, &inspected.index).await.unwrap();
    assert_eq!(idx_digest, inspected.digest);

    let pulled_arm = client
        .pull(
            &db_pull,
            &list_image_ref,
            PullOptions {
                platform: Some(Platform::parse("linux/arm64").unwrap()),
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(pulled_arm.config.architecture, "arm64");
    assert_eq!(pulled_arm.config.os, "linux");

    assert!(db.remove_manifest_list(&list_name).unwrap());
    assert!(!db.remove_manifest_list(&list_name).unwrap());
    assert!(matches!(
        db.get_manifest_list(&list_name),
        Err(ImageError::ImageNotFound(_))
    ));
}
