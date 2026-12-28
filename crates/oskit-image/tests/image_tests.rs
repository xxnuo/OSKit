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
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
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
            },
        )
        .await
        .unwrap();
    assert_eq!(pulled.id, imported.id);
    assert_files_equal_bytes(&raw, pulled.base_raw_path.as_ref().unwrap());
}
