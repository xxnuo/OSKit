//! Integration tests exercising `OskitClient` against mock Docker Engine API v1.48
//! servers over Unix domain sockets and TCP. All temporary files live under `.tmp/test-client/`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::StreamExt;
use oskit_client::{
    ContainerCreateRequest, Endpoint, EventFilters, ExecCreateRequest, HostConfig, Ipam,
    IpamConfig, NetworkCreateRequest, OskitClient, PortBinding, RegistryAuth, StreamType,
    VolumeCreateRequest, WarmupRequest, encode_mux_frame,
};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

fn test_tmp_dir(tag: &str) -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = workspace_root
        .join(".tmp")
        .join("test-client")
        .join(format!("{tag}-{nanos}"));
    std::fs::create_dir_all(&dir).expect("create .tmp/test-client dir");
    dir
}

struct ParsedRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request<S: AsyncRead + Unpin>(stream: &mut S) -> Option<ParsedRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let mut body = buf[head_end..].to_vec();
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        body = decode_request_chunked(stream, body).await;
    } else if let Some(cl) = headers.get("content-length") {
        let len: usize = cl.parse().unwrap_or(0);
        while body.len() < len {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(len);
    }

    Some(ParsedRequest {
        method,
        target,
        headers,
        body,
    })
}

async fn decode_request_chunked<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            let n = stream.read(&mut tmp).await.expect("read chunk size");
            assert!(n > 0, "unexpected EOF in chunked request");
            buf.extend_from_slice(&tmp[..n]);
        };
        let size_str = std::str::from_utf8(&buf[..line_end]).expect("utf8 size");
        let size = usize::from_str_radix(size_str.trim(), 16).expect("hex size");
        buf.drain(..line_end + 2);
        if size == 0 {
            break;
        }
        while buf.len() < size + 2 {
            let n = stream.read(&mut tmp).await.expect("read chunk data");
            assert!(n > 0, "unexpected EOF in chunked payload");
            buf.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&buf[..size]);
        buf.drain(..size + 2);
    }
    out
}

fn chunk_encode(chunks: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in chunks {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    content_type: &str,
    body: &[u8],
) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.expect("write head");
    stream.write_all(body).await.expect("write body");
    stream.flush().await.expect("flush");
}

async fn write_chunked_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    content_type: &str,
    chunks: &[&[u8]],
) {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.expect("write head");
    let encoded = chunk_encode(chunks);
    // Split mid-frame to ensure the client decoder handles arbitrary packet boundaries.
    for slice in encoded.chunks(7) {
        stream.write_all(slice).await.expect("write chunk slice");
    }
    stream.flush().await.expect("flush");
}

#[derive(Default)]
struct MockState {
    archive: Option<Vec<u8>>,
    insecure_registries: Vec<String>,
    last_build_tar: Option<Vec<u8>>,
    last_auth_header: Option<String>,
    last_create_body: Option<Value>,
    exec_exit_code: i64,
}

async fn handle_mock_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    state: Arc<Mutex<MockState>>,
) {
    let Some(req) = read_http_request(&mut stream).await else {
        return;
    };
    let (path, _query) = req
        .target
        .split_once('?')
        .unwrap_or((req.target.as_str(), ""));

    match (req.method.as_str(), path) {
        ("GET", "/_ping") => write_response(&mut stream, "200 OK", "text/plain", b"OK").await,
        ("GET", "/v1.48/version") => {
            let body = serde_json::to_vec(&json!({
                "Platform": { "Name": "OSKit" },
                "Version": "0.1.0",
                "ApiVersion": "1.48",
                "MinAPIVersion": "1.24",
                "Os": "linux",
                "Arch": "amd64"
            }))
            .unwrap();
            write_chunked_response(&mut stream, "application/json", &[&body[..20], &body[20..]])
                .await;
        }
        ("GET", "/v1.48/info") => {
            let body = serde_json::to_vec(&json!({
                "ID": "oskit-node-1",
                "Containers": 2,
                "ContainersRunning": 1,
                "Images": 3,
                "NCPU": 8,
                "MemTotal": 17179869184i64,
                "OperatingSystem": "OSKit Linux",
                "OSType": "linux",
                "Architecture": "x86_64",
                "CustomField": "kept"
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("GET", "/v1.48/events") => {
            let ev1 = br#"{"Type":"container","Action":"start","Actor":{"ID":"vm-1","Attributes":{"image":"ubuntu:24.04"}},"time":100,"timeNano":1000}"#;
            let ev2 = br#"{"Type":"container","Action":"die","Actor":{"ID":"vm-1","Attributes":{}},"time":101,"timeNano":1001}"#;
            write_chunked_response(
                &mut stream,
                "application/json",
                &[&ev1[..30], &ev1[30..], b"\n", ev2, b"\n"],
            )
            .await;
        }
        ("GET", "/v1.48/system/df") => {
            let body = serde_json::to_vec(&json!({
                "LayersSize": 4096,
                "Images": [],
                "Containers": [],
                "Volumes": [],
                "BuildCache": []
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("POST", "/v1.48/containers/create") => {
            let parsed: Value = serde_json::from_slice(&req.body).expect("create json");
            state.lock().unwrap().last_create_body = Some(parsed);
            let body = serde_json::to_vec(&json!({
                "Id": "vm-123",
                "Warnings": ["reflink enabled"]
            }))
            .unwrap();
            write_response(&mut stream, "201 Created", "application/json", &body).await;
        }
        ("POST", "/v1.48/containers/vm-123/start")
        | ("POST", "/v1.48/containers/vm-123/stop")
        | ("POST", "/v1.48/containers/vm-123/kill")
        | ("POST", "/v1.48/containers/vm-123/restart")
        | ("POST", "/v1.48/containers/vm-123/pause")
        | ("POST", "/v1.48/containers/vm-123/unpause")
        | ("POST", "/v1.48/containers/vm-123/resize")
        | ("DELETE", "/v1.48/containers/vm-123") => {
            write_response(&mut stream, "204 No Content", "text/plain", b"").await;
        }
        ("POST", "/v1.48/containers/vm-123/wait") => {
            let body = serde_json::to_vec(&json!({ "StatusCode": 0 })).unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("GET", "/v1.48/containers/json") => {
            let body = serde_json::to_vec(&json!([
                {
                    "Id": "vm-123",
                    "Names": ["/demo"],
                    "Image": "ubuntu:24.04",
                    "ImageID": "sha256:abc",
                    "Command": "/bin/sh",
                    "Created": 1700000000,
                    "State": "running",
                    "Status": "Up 3 seconds",
                    "Labels": { "env": "test" },
                    "Ports": [{ "IP": "127.0.0.1", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp" }]
                }
            ]))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("GET", "/v1.48/containers/vm-123/json") => {
            let body = serde_json::to_vec(&json!({
                "Id": "vm-123",
                "Name": "/demo",
                "Image": "sha256:abc",
                "State": { "Status": "running", "Running": true, "ExitCode": 0 },
                "HostConfig": { "Memory": 4294967296i64, "NanoCpus": 2000000000i64 }
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("GET", "/v1.48/containers/vm-123/logs") => {
            let mut framed = Vec::new();
            framed.extend_from_slice(&encode_mux_frame(StreamType::Stdout, b"hello "));
            framed.extend_from_slice(&encode_mux_frame(StreamType::Stdout, b""));
            framed.extend_from_slice(&encode_mux_frame(StreamType::Stderr, b"warn!"));
            framed.extend_from_slice(&encode_mux_frame(StreamType::Stdout, b"world\n"));
            // Split mid-header and mid-payload inside chunked transfer encoding.
            let mut parts = Vec::new();
            for chunk in framed.chunks(5) {
                parts.push(chunk);
            }
            write_chunked_response(
                &mut stream,
                "application/vnd.docker.multiplexed-stream",
                &parts,
            )
            .await;
        }
        ("POST", "/v1.48/containers/vm-123/attach") => {
            assert_eq!(
                req.headers.get("upgrade").map(String::as_str),
                Some("tcp"),
                "attach must request Upgrade: tcp"
            );
            let head = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\n\r\n";
            stream.write_all(head.as_bytes()).await.unwrap();
            // Send a banner immediately coalesced with the 101 header to verify prefix buffering.
            let banner = encode_mux_frame(StreamType::Stdout, b"ready:");
            stream.write_all(&banner).await.unwrap();
            stream.flush().await.unwrap();

            let mut stdin_buf = vec![0u8; 64];
            let n = stream.read(&mut stdin_buf).await.unwrap();
            let echo = encode_mux_frame(StreamType::Stdout, &stdin_buf[..n]);
            let err = encode_mux_frame(StreamType::Stderr, b"ok-err");
            stream.write_all(&echo).await.unwrap();
            stream.write_all(&err).await.unwrap();
            stream.flush().await.unwrap();
            let _ = stream.shutdown().await;
        }
        ("PUT", "/v1.48/containers/vm-123/archive") => {
            state.lock().unwrap().archive = Some(req.body);
            write_response(&mut stream, "200 OK", "application/json", b"{}").await;
        }
        ("GET", "/v1.48/containers/vm-123/archive") => {
            let tar = state.lock().unwrap().archive.clone().unwrap_or_default();
            write_response(&mut stream, "200 OK", "application/x-tar", &tar).await;
        }
        ("POST", "/v1.48/containers/vm-123/exec") => {
            let body = serde_json::to_vec(&json!({ "Id": "exec-99" })).unwrap();
            write_response(&mut stream, "201 Created", "application/json", &body).await;
        }
        ("POST", "/v1.48/exec/exec-99/start") => {
            let req_json: Value = serde_json::from_slice(&req.body).expect("exec start json");
            let detach = req_json
                .get("Detach")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let tty = req_json
                .get("Tty")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if detach {
                assert!(
                    !req.headers.contains_key("upgrade"),
                    "detached exec should not send Upgrade header"
                );
                write_response(&mut stream, "200 OK", "application/json", b"").await;
            } else if tty {
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\n\r\n";
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(b"raw-tty-output").await.unwrap();
                stream.flush().await.unwrap();
                let _ = stream.shutdown().await;
            } else {
                let head = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\n\r\n";
                stream.write_all(head.as_bytes()).await.unwrap();
                stream
                    .write_all(&encode_mux_frame(StreamType::Stdout, b"exec-out\n"))
                    .await
                    .unwrap();
                stream
                    .write_all(&encode_mux_frame(StreamType::Stderr, b"exec-err\n"))
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
                state.lock().unwrap().exec_exit_code = 42;
                let _ = stream.shutdown().await;
            }
        }
        ("POST", "/v1.48/exec/exec-99/resize") => {
            write_response(&mut stream, "200 OK", "text/plain", b"").await;
        }
        ("GET", "/v1.48/exec/exec-99/json") => {
            let code = state.lock().unwrap().exec_exit_code;
            let body = serde_json::to_vec(&json!({
                "ID": "exec-99",
                "Running": false,
                "ExitCode": code,
                "OpenStdin": false,
                "OpenStderr": true,
                "OpenStdout": true,
                "ContainerID": "vm-123"
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("POST", "/v1.48/images/create") => {
            state.lock().unwrap().last_auth_header = req.headers.get("x-registry-auth").cloned();
            let l1 = br#"{"status":"Pulling","id":"layer1","progressDetail":{"current":5,"total":10}}"#;
            let l2 = br#"{"status":"Done"}"#;
            write_chunked_response(&mut stream, "application/json", &[l1, b"\n", l2, b"\n"]).await;
        }
        ("POST", "/v1.48/images/local-reg%3A5000%2Foskit%2Fapp/push") => {
            let l1 = br#"{"status":"Pushed","id":"latest"}"#;
            write_chunked_response(&mut stream, "application/json", &[l1, b"\n"]).await;
        }
        ("GET", "/v1.48/images/json") => {
            let body = serde_json::to_vec(&json!([{
                "Id": "sha256:img1",
                "RepoTags": ["ubuntu:24.04"],
                "Created": 1700000000,
                "Size": 1024
            }]))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("GET", "/v1.48/images/ubuntu%3A24.04/json") => {
            let body = serde_json::to_vec(&json!({
                "Id": "sha256:img1",
                "RepoTags": ["ubuntu:24.04"],
                "Architecture": "amd64",
                "Os": "linux",
                "Size": 1024,
                "RootFS": { "Type": "layers", "Layers": ["sha256:l1"] }
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("POST", "/v1.48/images/ubuntu%3A24.04/tag") => {
            write_response(&mut stream, "201 Created", "text/plain", b"").await;
        }
        ("DELETE", "/v1.48/images/ubuntu%3A24.04") => {
            let body = serde_json::to_vec(&json!([{ "Deleted": "sha256:img1" }])).unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("POST", "/v1.48/commit") => {
            let body = serde_json::to_vec(&json!({ "Id": "sha256:committed" })).unwrap();
            write_response(&mut stream, "201 Created", "application/json", &body).await;
        }
        ("POST", "/v1.48/build") => {
            state.lock().unwrap().last_build_tar = Some(req.body);
            let l1 = br#"{"stream":"Step 1/1 : FROM scratch\n"}"#;
            let l2 = br#"{"stream":"Successfully built sha256:built\n"}"#;
            write_chunked_response(&mut stream, "application/json", &[l1, b"\n", l2, b"\n"]).await;
        }
        ("POST", "/v1.48/volumes/create") => {
            let body = serde_json::to_vec(&json!({
                "Name": "rk-cache",
                "Driver": "oskit",
                "Mountpoint": "/oskit/volumes/rk-cache",
                "Options": { "size": "64G", "mode": "cow", "fs": "ext4" }
            }))
            .unwrap();
            write_response(&mut stream, "201 Created", "application/json", &body).await;
        }
        ("GET", "/v1.48/volumes") => {
            let body = serde_json::to_vec(&json!({
                "Volumes": [{ "Name": "rk-cache", "Driver": "oskit", "Mountpoint": "/v" }],
                "Warnings": []
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("GET", "/v1.48/volumes/rk-cache") => {
            let body = serde_json::to_vec(&json!({
                "Name": "rk-cache",
                "Driver": "oskit",
                "Mountpoint": "/oskit/volumes/rk-cache"
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("DELETE", "/v1.48/volumes/rk-cache") => {
            write_response(&mut stream, "204 No Content", "text/plain", b"").await;
        }
        ("POST", "/v1.48/volumes/prune") => {
            let body = serde_json::to_vec(&json!({
                "VolumesDeleted": ["old-vol"],
                "SpaceReclaimed": 8192
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("POST", "/v1.48/networks/create") => {
            let body = serde_json::to_vec(&json!({ "Id": "net-1", "Warning": "" })).unwrap();
            write_response(&mut stream, "201 Created", "application/json", &body).await;
        }
        ("GET", "/v1.48/networks") => {
            let body = serde_json::to_vec(&json!([{
                "Name": "oskit-net",
                "Id": "net-1",
                "Driver": "bridge"
            }]))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("GET", "/v1.48/networks/net-1") => {
            let body = serde_json::to_vec(&json!({
                "Name": "oskit-net",
                "Id": "net-1",
                "Driver": "bridge"
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("POST", "/v1.48/networks/net-1/connect")
        | ("POST", "/v1.48/networks/net-1/disconnect") => {
            write_response(&mut stream, "200 OK", "text/plain", b"").await;
        }
        ("DELETE", "/v1.48/networks/net-1") => {
            write_response(&mut stream, "204 No Content", "text/plain", b"").await;
        }
        ("POST", "/oskit/v1/snapshots/warmup") => {
            let body = serde_json::to_vec(&json!({
                "snapshot_id": "snap-1",
                "image": "ubuntu:24.04",
                "cpus": 4,
                "memory_mib": 4096,
                "size_bytes": 1048576,
                "created_at": "2026-12-28T00:00:00Z",
                "reused": false
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("GET", "/oskit/v1/snapshots") => {
            let body = serde_json::to_vec(&json!([{
                "id": "snap-1",
                "image": "ubuntu:24.04",
                "cpus": 4,
                "memory_mib": 4096,
                "size_bytes": 1048576,
                "created_at": "2026-12-28T00:00:00Z",
                "os": "linux",
                "arch": "amd64"
            }]))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("DELETE", "/oskit/v1/snapshots/snap-1") => {
            write_response(&mut stream, "204 No Content", "text/plain", b"").await;
        }
        ("POST", "/oskit/v1/snapshots/prune") => {
            let body = serde_json::to_vec(&json!({
                "deleted": ["snap-old"],
                "space_reclaimed_bytes": 2048
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("GET", "/oskit/v1/storage/status") => {
            let body = serde_json::to_vec(&json!({
                "root_dir": "/home/test/.oskit",
                "total_bytes": 100000,
                "used_bytes": 20000,
                "free_bytes": 80000,
                "images_bytes": 10000,
                "snapshots_bytes": 5000,
                "volumes_bytes": 4000,
                "containers_bytes": 1000,
                "reclaimable_bytes": 3000,
                "reflink_supported": true
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("POST", "/oskit/v1/storage/reclaim") => {
            let body = serde_json::to_vec(&json!({
                "volume": "rk-cache",
                "reclaimed_bytes": 4096,
                "details": ["punched 1 hole"]
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("GET", "/oskit/v1/registry/config") => {
            let list = state.lock().unwrap().insecure_registries.clone();
            let body = serde_json::to_vec(&json!({
                "insecure_registries": list,
                "mirrors": []
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("POST", "/oskit/v1/registry/insecure") => {
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            let entry = v["host_port"].as_str().unwrap().to_string();
            let list = {
                let mut guard = state.lock().unwrap();
                guard.insecure_registries.push(entry);
                guard.insecure_registries.clone()
            };
            let body = serde_json::to_vec(&json!({
                "insecure_registries": list,
                "mirrors": []
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("DELETE", "/oskit/v1/registry/insecure") => {
            let list = {
                let mut guard = state.lock().unwrap();
                guard.insecure_registries.clear();
                guard.insecure_registries.clone()
            };
            let body = serde_json::to_vec(&json!({
                "insecure_registries": list,
                "mirrors": []
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("GET", "/oskit/v1/doctor") => {
            let body = serde_json::to_vec(&json!({
                "healthy": true,
                "platform": "linux",
                "arch": "x86_64",
                "accelerator": "kvm",
                "checks": [{ "name": "kvm", "status": "ok", "message": "/dev/kvm accessible" }]
            }))
            .unwrap();
            write_response(&mut stream, "200 OK", "application/json", &body).await;
        }
        _ => {
            let body = serde_json::to_vec(&json!({
                "message": format!("unhandled route: {} {}", req.method, req.target)
            }))
            .unwrap();
            write_response(&mut stream, "404 Not Found", "application/json", &body).await;
        }
    }
}

#[test]
fn endpoint_parsing_cross_platform() {
    assert_eq!(
        Endpoint::parse("unix:///home/u/.oskit/run/docker.sock").unwrap(),
        Endpoint::Unix(PathBuf::from("/home/u/.oskit/run/docker.sock"))
    );
    assert_eq!(
        Endpoint::parse("npipe:////./pipe/oskit").unwrap(),
        Endpoint::NamedPipe(r"\\.\pipe\oskit".to_string())
    );
    assert_eq!(
        Endpoint::parse("npipe://./pipe/docker_engine").unwrap(),
        Endpoint::NamedPipe(r"\\.\pipe\docker_engine".to_string())
    );
    assert_eq!(
        Endpoint::parse("tcp://127.0.0.1:2375").unwrap(),
        Endpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 2375,
            host_header: "127.0.0.1:2375".into(),
        }
    );
    assert_eq!(
        Endpoint::parse("http://[::1]:8080/").unwrap(),
        Endpoint::Tcp {
            host: "::1".into(),
            port: 8080,
            host_header: "[::1]:8080".into(),
        }
    );
    assert!(Endpoint::parse("ftp://127.0.0.1:21").is_err());
    assert!(Endpoint::parse("unix://").is_err());
    assert!(Endpoint::parse("tcp://127.0.0.1:0").is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_full_api_and_hijack_roundtrip() {
    let dir = test_tmp_dir("unix");
    let sock_path = dir.join("d.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).expect("bind unix socket");
    let state = Arc::new(Mutex::new(MockState::default()));

    let server_state = Arc::clone(&state);
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st = Arc::clone(&server_state);
            tokio::spawn(handle_mock_connection(stream, st));
        }
    });

    let client =
        OskitClient::from_endpoint_str(&format!("unix://{}", sock_path.display())).unwrap();

    // System
    assert_eq!(client.ping().await.unwrap(), "OK");
    let ver = client.version().await.unwrap();
    assert_eq!(ver.api_version, "1.48");
    let info = client.info().await.unwrap();
    assert_eq!(info.ncpu, Some(8));
    assert_eq!(
        info.extra.get("CustomField").and_then(Value::as_str),
        Some("kept")
    );
    let mut events = client
        .events(Some(&EventFilters::new().r#type("container")))
        .await
        .unwrap();
    let e1 = events.next().await.unwrap().unwrap();
    let e2 = events.next().await.unwrap().unwrap();
    assert_eq!(e1.action, "start");
    assert_eq!(e2.action, "die");
    assert!(events.next().await.is_none());
    let df = client.df().await.unwrap();
    assert_eq!(df.layers_size, 4096);

    // Container lifecycle
    let mut ports = HashMap::new();
    ports.insert(
        "80/tcp".to_string(),
        Some(vec![PortBinding {
            host_ip: Some("127.0.0.1".into()),
            host_port: Some("8080".into()),
        }]),
    );
    let created = client
        .create_container(
            Some("demo"),
            Some("linux/amd64"),
            &ContainerCreateRequest {
                image: Some("ubuntu:24.04".into()),
                cmd: Some(vec!["/bin/sh".into()]),
                env: Some(vec!["FOO=bar".into()]),
                tty: Some(false),
                open_stdin: Some(true),
                host_config: Some(HostConfig {
                    nano_cpus: Some(2_000_000_000),
                    memory: Some(4 * 1024 * 1024 * 1024),
                    auto_remove: Some(true),
                    port_bindings: Some(ports),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(created.id, "vm-123");
    assert_eq!(
        state
            .lock()
            .unwrap()
            .last_create_body
            .as_ref()
            .unwrap()["HostConfig"]["Memory"],
        4_294_967_296i64
    );

    client.start_container("vm-123").await.unwrap();
    client.pause_container("vm-123").await.unwrap();
    client.unpause_container("vm-123").await.unwrap();
    client.restart_container("vm-123", Some(5)).await.unwrap();
    client.kill_container("vm-123", Some("SIGKILL")).await.unwrap();
    client.stop_container("vm-123", Some(10)).await.unwrap();
    assert_eq!(client.wait_container("vm-123").await.unwrap().status_code, 0);
    let list = client.list_containers(true, None).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, "vm-123");
    let insp = client.inspect_container("vm-123").await.unwrap();
    assert!(insp.state.unwrap().running);
    client.resize_container_tty("vm-123", 120, 40).await.unwrap();

    // Docker 8-byte multiplexed log stream (split across tiny chunks)
    let mut logs = client
        .container_logs("vm-123", false, true, true, Some("all"))
        .await
        .unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    while let Some(frame) = logs.next().await {
        let frame = frame.unwrap();
        match frame.stream {
            StreamType::Stdout => out.extend_from_slice(&frame.data),
            StreamType::Stderr => err.extend_from_slice(&frame.data),
            StreamType::Stdin => {}
        }
    }
    assert_eq!(out, b"hello world\n");
    assert_eq!(err, b"warn!");

    // 101 Switching Protocols bidirectional hijack (with header-coalesced banner)
    let hijacked = client.attach_container("vm-123", false).await.unwrap();
    assert_eq!(hijacked.status(), 101);
    let (mut reader, mut writer) = hijacked.into_mux_split();
    let banner = reader.next_frame().await.unwrap().unwrap();
    assert_eq!(banner.stream, StreamType::Stdout);
    assert_eq!(banner.data, Bytes::from_static(b"ready:"));
    writer.write_stdin(b"ping-vm").await.unwrap();
    writer.shutdown().await.unwrap();
    let echo = reader.next_frame().await.unwrap().unwrap();
    let err_frame = reader.next_frame().await.unwrap().unwrap();
    assert_eq!(echo.stream, StreamType::Stdout);
    assert_eq!(echo.data, Bytes::from_static(b"ping-vm"));
    assert_eq!(err_frame.stream, StreamType::Stderr);
    assert_eq!(err_frame.data, Bytes::from_static(b"ok-err"));
    assert!(reader.next_frame().await.unwrap().is_none());

    // Exec: collect, raw TTY (200 OK hijack), detach, resize
    let exec_out = client
        .exec_collect("vm-123", &["sh", "-c", "echo hi"], Some(&["A=1"]), Some("/work"))
        .await
        .unwrap();
    assert_eq!(exec_out.exit_code, 42);
    assert_eq!(exec_out.stdout_lossy(), "exec-out\n");
    assert_eq!(exec_out.stderr_lossy(), "exec-err\n");
    let raw_tty = client.start_exec("exec-99", false, true).await.unwrap();
    assert!(raw_tty.is_raw());
    let (tty_out, tty_err) = raw_tty.read_to_output().await.unwrap();
    assert_eq!(tty_out, Bytes::from_static(b"raw-tty-output"));
    assert!(tty_err.is_empty());
    let _detached = client.start_exec("exec-99", true, false).await.unwrap();
    client.resize_exec("exec-99", 80, 24).await.unwrap();

    // Archive copy_to_vm / copy_from_vm roundtrip + chunked upload
    let src_dir = dir.join("src_payload");
    let dst_dir = dir.join("dst_payload");
    std::fs::create_dir_all(src_dir.join("sub")).unwrap();
    std::fs::write(src_dir.join("sub").join("hello.txt"), b"oskit tar roundtrip").unwrap();
    client.copy_to_vm("vm-123", &src_dir, "/guest").await.unwrap();
    client.copy_from_vm("vm-123", "/guest", &dst_dir).await.unwrap();
    let recovered = std::fs::read(dst_dir.join("src_payload").join("sub").join("hello.txt")).unwrap();
    assert_eq!(recovered, b"oskit tar roundtrip");

    let chunked_data = b"chunked-upload-bytes".to_vec();
    client
        .put_archive_reader("vm-123", "/guest", std::io::Cursor::new(chunked_data.clone()))
        .await
        .unwrap();
    assert_eq!(client.get_archive("vm-123", "/guest").await.unwrap(), chunked_data);

    // Images & build
    let auth = RegistryAuth {
        username: Some("u".into()),
        password: Some("p".into()),
        ..Default::default()
    };
    let mut pull = client
        .pull_image("ubuntu", Some("24.04"), Some("linux/amd64"), Some(&auth))
        .await
        .unwrap();
    assert_eq!(pull.next().await.unwrap().unwrap().status.as_deref(), Some("Pulling"));
    assert_eq!(pull.next().await.unwrap().unwrap().status.as_deref(), Some("Done"));
    assert!(state.lock().unwrap().last_auth_header.is_some());

    let mut push = client
        .push_image("local-reg:5000/oskit/app", Some("latest"), None)
        .await
        .unwrap();
    assert_eq!(push.next().await.unwrap().unwrap().status.as_deref(), Some("Pushed"));
    assert_eq!(client.list_images(true).await.unwrap().len(), 1);
    assert_eq!(
        client.inspect_image("ubuntu:24.04").await.unwrap().architecture.as_deref(),
        Some("amd64")
    );
    client.tag_image("ubuntu:24.04", "myrepo/app", Some("v1")).await.unwrap();
    assert_eq!(
        client
            .commit_container("vm-123", Some("myrepo/app"), Some("snap"), None, None)
            .await
            .unwrap()
            .id,
        "sha256:committed"
    );
    let ctx_dir = dir.join("build_ctx");
    std::fs::create_dir_all(&ctx_dir).unwrap();
    std::fs::write(ctx_dir.join("OSKitfile"), b"FROM scratch\n").unwrap();
    let mut build = client
        .build_image(
            ctx_dir.as_path(),
            Some("OSKitfile"),
            Some("app:dev"),
            Some("linux/amd64"),
            None,
            true,
        )
        .await
        .unwrap();
    let b1 = build.next().await.unwrap().unwrap();
    assert!(b1.stream.unwrap().contains("Step 1/1"));
    assert!(!state.lock().unwrap().last_build_tar.as_ref().unwrap().is_empty());
    let deleted = client.remove_image("ubuntu:24.04", true).await.unwrap();
    assert_eq!(deleted.len(), 1);

    // Volumes
    let vol_req = VolumeCreateRequest::oskit_block("rk-cache", "64G", "cow", "ext4");
    let vol = client.create_volume(&vol_req).await.unwrap();
    assert_eq!(vol.name, "rk-cache");
    assert_eq!(client.list_volumes().await.unwrap().volumes.len(), 1);
    assert_eq!(client.inspect_volume("rk-cache").await.unwrap().driver, "oskit");
    client.remove_volume("rk-cache", true).await.unwrap();
    assert_eq!(client.prune_volumes().await.unwrap().space_reclaimed, 8192);

    // Networks
    let net = client
        .create_network(&NetworkCreateRequest {
            name: "oskit-net".into(),
            driver: Some("bridge".into()),
            ipam: Some(Ipam {
                config: Some(vec![IpamConfig {
                    subnet: Some("10.88.0.0/24".into()),
                    gateway: Some("10.88.0.1".into()),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(net.id, "net-1");
    assert_eq!(client.list_networks().await.unwrap().len(), 1);
    assert_eq!(client.inspect_network("net-1").await.unwrap().name, "oskit-net");
    client
        .connect_network("net-1", "vm-123", Some(&["builder"]))
        .await
        .unwrap();
    client.disconnect_network("net-1", "vm-123", false).await.unwrap();
    client.remove_network("net-1").await.unwrap();

    // OSKit VM extensions (/oskit/v1/*)
    let warm = client
        .warmup_snapshot(&WarmupRequest {
            image: "ubuntu:24.04".into(),
            cpus: Some(4),
            memory_mib: Some(4096),
            force: false,
        })
        .await
        .unwrap();
    assert_eq!(warm.snapshot_id, "snap-1");
    assert_eq!(client.list_snapshots().await.unwrap().len(), 1);
    client.remove_snapshot("snap-1").await.unwrap();
    assert_eq!(
        client.prune_snapshots().await.unwrap().space_reclaimed_bytes,
        2048
    );
    let storage = client.storage_status().await.unwrap();
    assert!(storage.reflink_supported);
    assert_eq!(
        client.storage_reclaim(Some("rk-cache")).await.unwrap().reclaimed_bytes,
        4096
    );
    assert!(
        client
            .registry_insecure_add("127.0.0.1:5000")
            .await
            .unwrap()
            .insecure_registries
            .contains(&"127.0.0.1:5000".to_string())
    );
    assert_eq!(
        client.registry_config_get().await.unwrap().insecure_registries,
        vec!["127.0.0.1:5000"]
    );
    assert!(
        client
            .registry_insecure_remove("127.0.0.1:5000")
            .await
            .unwrap()
            .insecure_registries
            .is_empty()
    );
    let doctor = client.doctor().await.unwrap();
    assert!(doctor.healthy);
    assert_eq!(doctor.accelerator.as_deref(), Some("kvm"));

    // 404 error mapping
    let err = client.inspect_container("missing").await.unwrap_err();
    assert!(err.is_not_found());
    client.remove_container("vm-123", true, true).await.unwrap();
    let _ = client
        .create_exec(
            "vm-123",
            &ExecCreateRequest {
                cmd: vec!["true".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tcp_chunked_hijack_and_mux_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(MockState::default()));

    let server_state = Arc::clone(&state);
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st = Arc::clone(&server_state);
            tokio::spawn(handle_mock_connection(stream, st));
        }
    });

    let client = OskitClient::from_endpoint_str(&format!("tcp://{addr}")).unwrap();
    assert_eq!(client.ping().await.unwrap(), "OK");
    assert_eq!(client.version().await.unwrap().api_version, "1.48");

    let hijacked = client.attach_container("vm-123", false).await.unwrap();
    let (mut reader, mut writer) = hijacked.into_mux_split();
    let first = reader.next_frame().await.unwrap().unwrap();
    assert_eq!(first.data, Bytes::from_static(b"ready:"));
    writer.write_stdin(b"tcp-hello").await.unwrap();
    writer.shutdown().await.unwrap();
    let second = reader.next_frame().await.unwrap().unwrap();
    assert_eq!(second.data, Bytes::from_static(b"tcp-hello"));
    let third = reader.next_frame().await.unwrap().unwrap();
    assert_eq!(third.stream, StreamType::Stderr);
    assert_eq!(third.data, Bytes::from_static(b"ok-err"));

    server.abort();
}

#[tokio::test]
async fn edge_cases_mux_validation_tar_slip_and_100_continue() {
    use oskit_client::{ClientError, MuxDecoder, archive::unpack_tar_to_dir};

    // Invalid stream type byte
    let mut bad_type = MuxDecoder::new(std::io::Cursor::new(vec![9, 0, 0, 0, 0, 0, 0, 1, b'x']));
    assert!(matches!(
        bad_type.next_frame().await,
        Err(ClientError::Protocol(_))
    ));

    // Non-zero reserved byte
    let mut bad_res = MuxDecoder::new(std::io::Cursor::new(vec![1, 0, 1, 0, 0, 0, 0, 1, b'x']));
    assert!(matches!(
        bad_res.next_frame().await,
        Err(ClientError::Protocol(_))
    ));

    // Truncated header
    let mut trunc = MuxDecoder::new(std::io::Cursor::new(vec![1, 0, 0]));
    assert!(matches!(
        trunc.next_frame().await,
        Err(ClientError::Protocol(_))
    ));

    // Named pipe connect returns UnsupportedPlatform on Unix
    #[cfg(not(windows))]
    {
        let err = Endpoint::parse("npipe:////./pipe/oskit")
            .unwrap()
            .connect()
            .await
            .err()
            .expect("expected unsupported platform error");
        assert!(matches!(err, ClientError::UnsupportedPlatform(_)));
    }

    // Tar-slip entry must be rejected (craft raw POSIX ustar header directly since tar::Builder blocks `..`)
    let payload = b"evil";
    let mut header = [0u8; 512];
    let name = b"../escape.txt";
    header[..name.len()].copy_from_slice(name);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    header[124..136].copy_from_slice(format!("{:011o}\0", payload.len()).as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let cksum: u32 = header.iter().map(|&b| b as u32).sum();
    header[148..156].copy_from_slice(format!("{cksum:06o}\0 ").as_bytes());
    let mut raw_tar = Vec::with_capacity(2048);
    raw_tar.extend_from_slice(&header);
    raw_tar.extend_from_slice(payload);
    raw_tar.resize(raw_tar.len() + (512 - payload.len()), 0);
    raw_tar.resize(raw_tar.len() + 1024, 0); // two EOF zero blocks
    let dir = test_tmp_dir("tar-slip");
    let res = unpack_tar_to_dir(Bytes::from(raw_tar), &dir).await;
    assert!(matches!(res, Err(ClientError::Archive(_))));
    let _ = std::fs::remove_dir_all(&dir);

    // 100 Continue informational response before final 200 OK
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let _req = read_http_request(&mut s).await;
        s.write_all(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
        )
        .await
        .unwrap();
        s.flush().await.unwrap();
    });
    let client = OskitClient::from_endpoint_str(&format!("http://{addr}")).unwrap();
    assert_eq!(client.ping().await.unwrap(), "OK");
    server.await.unwrap();
}

#[tokio::test]
async fn fork_standby_and_flatten_client_wire_roundtrip() {
    use oskit_client::{
        ContainerForkRequest, ContainerForkResponse, ForkedContainerInfo, StandbyPoolSpec,
        StandbyPoolStatus, TarInput,
    };

    let recorded = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let rec_srv = Arc::clone(&recorded);
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let rec = Arc::clone(&rec_srv);
            tokio::spawn(async move {
                let Some(req) = read_http_request(&mut stream).await else {
                    return;
                };
                rec.lock()
                    .unwrap()
                    .push((req.method.clone(), req.target.clone()));
                let (path, _q) = req
                    .target
                    .split_once('?')
                    .unwrap_or((req.target.as_str(), ""));
                match (req.method.as_str(), path) {
                    ("POST", "/oskit/v1/containers/src-1/fork") => {
                        let parsed: ContainerForkRequest =
                            serde_json::from_slice(&req.body).unwrap();
                        assert!(parsed.live);
                        assert_eq!(parsed.count, Some(2));
                        let resp = ContainerForkResponse {
                            source_id: "src-1".to_string(),
                            live: true,
                            capture_ms: Some(18),
                            total_ms: 95,
                            containers: vec![
                                ForkedContainerInfo {
                                    id: "child-1".to_string(),
                                    name: "w-1".to_string(),
                                    status: "running".to_string(),
                                    boot_ms: Some(42),
                                },
                                ForkedContainerInfo {
                                    id: "child-2".to_string(),
                                    name: "w-2".to_string(),
                                    status: "running".to_string(),
                                    boot_ms: Some(44),
                                },
                            ],
                        };
                        let bytes = serde_json::to_vec(&resp).unwrap();
                        write_response(&mut stream, "201 Created", "application/json", &bytes)
                            .await;
                    }
                    ("POST", "/oskit/v1/standby") => {
                        let parsed: StandbyPoolSpec = serde_json::from_slice(&req.body).unwrap();
                        let resp = StandbyPoolStatus {
                            image: parsed.image,
                            image_id: "sha256:abc".to_string(),
                            cpus: parsed.cpus.unwrap_or(2),
                            memory_mib: parsed.memory_mib.unwrap_or(512),
                            mem_merge: parsed.mem_merge,
                            target_count: parsed.count,
                            ready_count: parsed.count,
                            hits: 0,
                            avg_activate_ms: 0,
                        };
                        let bytes = serde_json::to_vec(&resp).unwrap();
                        write_response(&mut stream, "200 OK", "application/json", &bytes).await;
                    }
                    ("GET", "/oskit/v1/standby") => {
                        let resp = vec![StandbyPoolStatus {
                            image: "oskit/linux:latest".to_string(),
                            image_id: "sha256:abc".to_string(),
                            cpus: 2,
                            memory_mib: 512,
                            mem_merge: true,
                            target_count: 1,
                            ready_count: 1,
                            hits: 3,
                            avg_activate_ms: 21,
                        }];
                        let bytes = serde_json::to_vec(&resp).unwrap();
                        write_response(&mut stream, "200 OK", "application/json", &bytes).await;
                    }
                    ("POST", "/v1.48/images/create") => {
                        let body = b"{\"status\":\"Pull complete\"}\n";
                        write_response(&mut stream, "200 OK", "application/x-ndjson", body).await;
                    }
                    ("POST", "/v1.48/commit") => {
                        write_response(
                            &mut stream,
                            "201 Created",
                            "application/json",
                            b"{\"Id\":\"sha256:flat123\"}",
                        )
                        .await;
                    }
                    ("POST", "/v1.48/build") => {
                        let body = b"{\"stream\":\"Successfully built flat\"}\n";
                        write_response(&mut stream, "200 OK", "application/x-ndjson", body).await;
                    }
                    _ => {
                        write_response(
                            &mut stream,
                            "404 Not Found",
                            "application/json",
                            b"{\"message\":\"not found\"}",
                        )
                        .await;
                    }
                }
            });
        }
    });

    let client = OskitClient::from_endpoint_str(&format!("http://{addr}")).unwrap();

    let fork_resp = client
        .fork_container(
            "src-1",
            &ContainerForkRequest {
                name: Some("w".to_string()),
                count: Some(2),
                live: true,
                start: true,
                env: vec!["A=1".to_string()],
                cmd: None,
                mem_merge: Some(true),
            },
        )
        .await
        .unwrap();
    assert_eq!(fork_resp.containers.len(), 2);
    assert_eq!(fork_resp.capture_ms, Some(18));

    let sb_set = client
        .set_standby_pool(&StandbyPoolSpec {
            image: "oskit/linux:latest".to_string(),
            count: 1,
            cpus: Some(2),
            memory_mib: Some(512),
            mem_merge: true,
        })
        .await
        .unwrap();
    assert_eq!(sb_set.target_count, 1);

    let sb_list = client.list_standby_pools().await.unwrap();
    assert_eq!(sb_list.len(), 1);
    assert_eq!(sb_list[0].hits, 3);
    assert_eq!(sb_list[0].avg_activate_ms, 21);

    let mut pull_stream = client
        .pull_image_with_opts("oskit/linux", Some("v1"), None, None, true)
        .await
        .unwrap();
    let first_pull = pull_stream.next().await.unwrap().unwrap();
    assert_eq!(first_pull.status.as_deref(), Some("Pull complete"));

    let committed = client
        .commit_container_with_flatten("c1", Some("oskit/img"), Some("v1"), None, None, false, true)
        .await
        .unwrap();
    assert_eq!(committed.id, "sha256:flat123");

    let mut build_stream = client
        .build_image_with_flatten(
            TarInput::Bytes(Bytes::from_static(b"tar")),
            None,
            Some("oskit/img:v2"),
            None,
            None,
            false,
            false,
            true,
        )
        .await
        .unwrap();
    let first_build = build_stream.next().await.unwrap().unwrap();
    assert!(first_build.stream.unwrap().contains("Successfully built"));

    let seen = recorded.lock().unwrap();
    assert!(seen.iter().any(|(m, t)| m == "POST" && t.starts_with("/v1.48/images/create") && t.contains("flatten=1")));
    assert!(seen.iter().any(|(m, t)| m == "POST" && t.starts_with("/v1.48/commit") && t.contains("flatten=1")));
    assert!(seen.iter().any(|(m, t)| m == "POST" && t.starts_with("/v1.48/build") && t.contains("flatten=1")));

    server.abort();
}
