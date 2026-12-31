use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use oskit_proto::{
    ArchiveCompression, BatchCreateWriteCloseItem, BatchCreateWriteCloseReq,
    BatchCreateWriteCloseResp, BatchOpendirReq, BatchOpendirResp, BatchUnlinkReq, BatchUnlinkResp,
    BatchWriteCloseItem, BatchWriteCloseReq, ExecStartRequest, FrameHeader, HelloRequest,
    HelloResponse, INPUT_WINDOW, InitInstanceRequest, MkdirReq, Opcode, OpenReq, OpenResp,
    OpendirReq, OpendirResp, PROTO_O_CREAT, PROTO_O_RDWR, PROTO_O_TRUNC, PROTOCOL_VERSION,
    PathTarget, ReadReq, ReadlinkResp, ReleaseReq, RenameReq, StatAttr, StatFsInfo, StatfsReq,
    SymlinkReq, WRITE_CLOSE_FSYNC, WRITE_CLOSE_HAS_DATA, WriteCloseHeader, WriteCloseResp,
    WriteHeader, WriteReq, WriteResp, decode_json, encode_json, read_frame_async,
    write_frame_async,
};
use oskit_store::HostFsServer;
use oskit_vmm::{AgentClient, ExecOutput, generate_entropy_seed};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Command;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn test_tmp_dir(name: &str) -> PathBuf {
    let base = workspace_root()
        .join(".tmp/test-vmm")
        .join(name)
        .join(format!("{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create .tmp/test-vmm dir");
    base
}

fn ensure_oskit_agent_binary() -> PathBuf {
    static AGENT_BIN: OnceLock<PathBuf> = OnceLock::new();
    AGENT_BIN
        .get_or_init(|| {
            let root = workspace_root();
            let exe = if cfg!(windows) {
                "oskit-agent.exe"
            } else {
                "oskit-agent"
            };
            let debug_bin = root.join("target/debug").join(exe);
            let tmp_dir = root.join(".tmp/test-vmm/cargo-tmp");
            let _ = fs::create_dir_all(&tmp_dir);

            let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
            let status = StdCommand::new(cargo)
                .args(["build", "-p", "oskit-agent"])
                .current_dir(&root)
                .env("TMPDIR", &tmp_dir)
                .status()
                .expect("invoke cargo build -p oskit-agent");
            assert!(status.success(), "cargo build -p oskit-agent failed");
            assert!(debug_bin.is_file(), "missing {}", debug_bin.display());
            debug_bin
        })
        .clone()
}

#[cfg(unix)]
#[tokio::test]
async fn real_oskit_agent_e2e_hello_init_concurrent_exec_credit_window_and_archives() {
    let dir = test_tmp_dir("agent-e2e");
    let sock_path = dir.join("agent.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let agent_bin = ensure_oskit_agent_binary();
    let mut agent_child = Command::new(&agent_bin)
        .args(["--unix-socket", sock_path.to_str().unwrap(), "--once"])
        .kill_on_drop(true)
        .spawn()
        .expect("spawn oskit-agent");

    let client = Arc::new(
        AgentClient::accept_unix(&listener, HashMap::new(), Duration::from_secs(5))
            .await
            .expect("AgentClient handshake"),
    );

    // 1. Verify OP_HELLO & OP_PING
    assert_eq!(client.guest_info().protocol_version, PROTOCOL_VERSION);
    assert!(!client.guest_info().os.is_empty());
    let rtt = client.ping().await.expect("OP_PING");
    assert!(rtt < Duration::from_secs(2));

    // 2. Verify OP_INIT_INSTANCE (injects global env + entropy)
    let init_resp = client
        .init_instance(&InitInstanceRequest {
            entropy_seed: generate_entropy_seed(),
            hostname: None,
            network: None,
            mounts: Vec::new(),
            bind_mounts: Vec::new(),
            env: vec![("OSKIT_GLOBAL_TAG".to_string(), "warm-instance-007".to_string())],
            unix_time_ns: None,
            ..Default::default()
        })
        .await
        .expect("OP_INIT_INSTANCE");
    let _ = init_resp;

    // 3. Concurrent ExecSessions:
    //    - Task A: streams 6 MiB (> 4 MiB INPUT_WINDOW) over `stdin_tx` into `wc -c` to exercise
    //      sliding credit backpressure (`OP_INPUT_CONSUMED`).
    //    - Task B: emits separated stdout + stderr and verifies `OSKIT_GLOBAL_TAG` + custom exit code.
    //    - Task C: spawns a PTY (`tty: true`), calls `resize_pty(132, 43)`, and sends `SIGTERM`.
    let total_stdin_bytes: usize = INPUT_WINDOW + (2 * 1024 * 1024); // 6 MiB > 4 MiB window!
    let c_a = Arc::clone(&client);
    let task_a = tokio::spawn(async move {
        let mut handle = c_a
            .exec_start(&ExecStartRequest {
                cmd: vec!["/bin/sh".into(), "-c".into(), "wc -c".into()],
                env: Vec::new(),
                workdir: None,
                user: None,
                tty: false,
                cols: 80,
                rows: 24,
                stdin: true,
            })
            .await
            .expect("exec_start wc -c");

        let chunk = vec![b'X'; 256 * 1024];
        let mut sent = 0;
        while sent < total_stdin_bytes {
            let n = (total_stdin_bytes - sent).min(chunk.len());
            handle.write_stdin(chunk[..n].to_vec()).await.unwrap();
            sent += n;
        }
        handle.close_stdin();

        let mut stdout = Vec::new();
        while let Some(item) = handle.output_rx.recv().await {
            if let ExecOutput::Stdout(b) = item {
                stdout.extend_from_slice(&b);
            }
        }
        let exit = handle.wait().await.unwrap();
        assert_eq!(exit.exit_code, 0);
        let count_str = String::from_utf8(stdout).unwrap();
        assert_eq!(count_str.trim().parse::<usize>().unwrap(), total_stdin_bytes);
    });

    let c_b = Arc::clone(&client);
    let task_b = tokio::spawn(async move {
        let mut handle = c_b
            .exec_start(&ExecStartRequest {
                cmd: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "printf 'OUT:%s:%s' \"$OSKIT_GLOBAL_TAG\" \"$LOCAL_K\"; printf 'ERR:warn' >&2; exit 37"
                        .into(),
                ],
                env: vec![("LOCAL_K".into(), "v9".into())],
                workdir: None,
                user: None,
                tty: false,
                cols: 80,
                rows: 24,
                stdin: false,
            })
            .await
            .expect("exec_start stdout/stderr");

        let mut out = Vec::new();
        let mut err = Vec::new();
        while let Some(item) = handle.output_rx.recv().await {
            match item {
                ExecOutput::Stdout(b) => out.extend_from_slice(&b),
                ExecOutput::Stderr(b) => err.extend_from_slice(&b),
            }
        }
        let status = handle.wait().await.unwrap();
        assert_eq!(status.exit_code, 37);
        assert_eq!(String::from_utf8(out).unwrap(), "OUT:warm-instance-007:v9");
        assert_eq!(String::from_utf8(err).unwrap(), "ERR:warn");
    });

    let c_c = Arc::clone(&client);
    let task_c = tokio::spawn(async move {
        let mut handle = c_c
            .exec_start(&ExecStartRequest {
                cmd: vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
                env: Vec::new(),
                workdir: None,
                user: None,
                tty: true,
                cols: 80,
                rows: 24,
                stdin: true,
            })
            .await
            .expect("exec_start pty");
        handle.resize_pty(132, 43).await.unwrap();
        handle.send_signal(libc::SIGTERM).await.unwrap();
        let status = handle.wait().await.unwrap();
        assert_ne!(status.exit_code, 0);
    });

    let (ra, rb, rc) = tokio::join!(task_a, task_b, task_c);
    ra.unwrap();
    rb.unwrap();
    rc.unwrap();

    // 4. Streaming Archives (`get_archive` + `put_archive`, both uncompressed and Gzip)
    let src_dir = dir.join("arch-src");
    let dst_dir = dir.join("arch-dst");
    fs::create_dir_all(src_dir.join("nested")).unwrap();
    fs::write(src_dir.join("hello.txt"), b"oskit archive test\n").unwrap();
    fs::write(
        src_dir.join("nested/blob.bin"),
        vec![0xABu8; 192 * 1024],
    )
    .unwrap();

    let mut tar_gz_buf = Vec::new();
    let get_resp = client
        .get_archive_with_compression(
            src_dir.to_str().unwrap(),
            ArchiveCompression::Gzip,
            &mut tar_gz_buf,
        )
        .await
        .expect("get_archive gzip");
    assert!(get_resp.bytes_sent > 0);
    assert_eq!(get_resp.bytes_sent as usize, tar_gz_buf.len());

    let put_resp = client
        .put_archive(
            dst_dir.to_str().unwrap(),
            ArchiveCompression::Gzip,
            &tar_gz_buf[..],
        )
        .await
        .expect("put_archive gzip");
    assert!(put_resp.entries >= 2);
    assert_eq!(
        fs::read(dst_dir.join("hello.txt")).unwrap(),
        b"oskit archive test\n"
    );
    assert_eq!(
        fs::read(dst_dir.join("nested/blob.bin")).unwrap(),
        vec![0xABu8; 192 * 1024]
    );

    // 5. Filesystem sync & snapshot quiesce
    let sync_resp = client.sync_fs().await.expect("sync_fs");
    assert!(sync_resp.synced);
    let prep_resp = client.prepare_snapshot().await.expect("prepare_snapshot");
    assert!(prep_resp.synced);

    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(3), agent_child.wait()).await;
    let _ = agent_child.kill().await;
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn agent_client_bridges_bidirectional_l3_oskit_fs_microbatches_to_host_fs_server() {
    let dir = test_tmp_dir("oskit-fs-bridge");
    let shared_root = dir.join("host-share");
    fs::create_dir_all(&shared_root).unwrap();

    let host_fs = Arc::new(HostFsServer::new(&shared_root, false).unwrap());
    let mut fs_map = HashMap::new();
    fs_map.insert(0u32, Arc::clone(&host_fs));

    let (host_stream, guest_stream) = UnixStream::pair().unwrap();
    let (host_rd, host_wr) = host_stream.into_split();
    let (mut guest_rd, mut guest_wr) = guest_stream.into_split();

    // Simulated guest peer task: answers `OP_HELLO` and drives `0x20..=0x4F` `OP_FS_*` requests
    // back to the host `AgentClient`, while also answering concurrent `OP_PING`.
    let guest_peer = tokio::spawn(async move {
        // Expect OP_HELLO
        let (hello_hdr, hello_payload) = read_frame_async(&mut guest_rd).await.unwrap();
        assert_eq!(hello_hdr.opcode, Opcode::Hello);
        let _req: HelloRequest = decode_json(&hello_payload).unwrap();
        let hello_resp = HelloResponse {
            protocol_version: PROTOCOL_VERSION,
            os: "linux".into(),
            arch: "x86_64".into(),
            kernel_release: "6.18.0-oskit".into(),
            cpu_cores: 4,
            ram_bytes: 4 * 1024 * 1024 * 1024,
            agent_version: "0.1.0".into(),
            capabilities: oskit_proto::CAP_OSKIT_FS,
            pid: 1,
            hostname: Some("fs-guest".into()),
        };
        let resp_bytes = encode_json(&hello_resp).unwrap();
        write_frame_async(
            &mut guest_wr,
            &FrameHeader::response(
                Opcode::Hello,
                hello_hdr.stream_id,
                resp_bytes.len() as u32,
                0,
            ),
            &resp_bytes,
        )
        .await
        .unwrap();

        let mut next_id = 1000u64;
        let mut call_fs = async |op: Opcode, payload: &[u8]| -> (FrameHeader, bytes::Bytes) {
            next_id += 1;
            let hdr = FrameHeader::request(op, next_id, payload.len() as u32, 0);
            write_frame_async(&mut guest_wr, &hdr, payload).await.unwrap();
            loop {
                let (rh, rp) = read_frame_async(&mut guest_rd).await.unwrap();
                if !rh.is_response() && rh.opcode == Opcode::Ping {
                    write_frame_async(
                        &mut guest_wr,
                        &FrameHeader::response(Opcode::Ping, rh.stream_id, rp.len() as u32, 0),
                        &rp,
                    )
                    .await
                    .unwrap();
                    continue;
                }
                assert_eq!(rh.stream_id, next_id);
                return (rh, rp);
            }
        };

        // 1. OP_MKDIR ("src")
        let mkdir_bytes = MkdirReq {
            vol_id: 0,
            rel_path: "src".into(),
            mode: 0o755,
            umask: 0,
        }
        .encode()
        .unwrap();
        let (h, p) = call_fs(Opcode::Mkdir, &mkdir_bytes).await;
        assert!(!h.is_error());
        let dir_attr = StatAttr::decode(&p).unwrap();
        assert_eq!(dir_attr.mode & 0o170000, 0o040000);

        // 2. OP_BATCH_CREATE_WRITE_CLOSE (create 12 files in one micro-batch frame!)
        let mut batch_items = Vec::new();
        for i in 0..12 {
            batch_items.push(BatchCreateWriteCloseItem {
                rel_path: format!("src/file_{i:02}.rs"),
                mode: 0o644,
                flags: 0,
                write_close_flags: WRITE_CLOSE_HAS_DATA,
                mtime_sec: 0,
                mtime_nsec: 0,
                data: format!("pub const ID: usize = {i};\n").into_bytes(),
            });
        }
        let bcwc_req = BatchCreateWriteCloseReq {
            vol_id: 0,
            items: batch_items,
        }
        .encode()
        .unwrap();
        let (h, p) = call_fs(Opcode::BatchCreateWriteClose, &bcwc_req).await;
        assert!(!h.is_error());
        let bcwc_resp = BatchCreateWriteCloseResp::decode(&p).unwrap();
        assert_eq!(bcwc_resp.results.len(), 12);
        assert!(bcwc_resp.results.iter().all(|r| r.errno == 0 && r.attr.is_some()));

        // 3. OP_OPENDIR ("src") -> verify 256 KiB piggybacked entries in first response!
        let opendir_req = OpendirReq::new(0, "src").encode().unwrap();
        let (h, p) = call_fs(Opcode::Opendir, &opendir_req).await;
        assert!(!h.is_error());
        let (dh, initial) = OpendirResp::decode_ext(&p).unwrap();
        let listing = initial.expect("piggybacked directory listing");
        assert_eq!(listing.entries.len(), 12);
        assert!(listing.eof);
        let rel_dir = oskit_proto::ReleasedirReq { vol_id: 0, dh }.encode();
        let (h, _) = call_fs(Opcode::Releasedir, &rel_dir).await;
        assert!(!h.is_error());

        // 4. OP_OPEN + OP_WRITE + OP_READ + OP_WRITE_CLOSE
        let open_req = OpenReq {
            vol_id: 0,
            rel_path: "src/stream.bin".into(),
            flags: PROTO_O_RDWR | PROTO_O_CREAT | PROTO_O_TRUNC,
            mode: 0o644,
        }
        .encode()
        .unwrap();
        let (h, p) = call_fs(Opcode::Open, &open_req).await;
        assert!(!h.is_error());
        let opened = OpenResp::decode(&p).unwrap();

        let w_req = WriteReq {
            header: WriteHeader {
                vol_id: 0,
                fh: opened.fh,
                offset: 0,
                write_flags: 0,
            },
            data: b"hello-".to_vec(),
        }
        .encode()
        .unwrap();
        let (h, p) = call_fs(Opcode::Write, &w_req).await;
        assert!(!h.is_error());
        assert_eq!(WriteResp::decode(&p).unwrap().written, 6);

        let mut wc_payload = WriteCloseHeader {
            vol_id: 0,
            fh: opened.fh,
            offset: 6,
            flags: WRITE_CLOSE_HAS_DATA | WRITE_CLOSE_FSYNC,
            mtime_sec: 0,
            mtime_nsec: 0,
        }
        .encode()
        .to_vec();
        wc_payload.extend_from_slice(b"oskit-fs!");
        let (h, p) = call_fs(Opcode::WriteClose, &wc_payload).await;
        assert!(!h.is_error());
        assert_eq!(WriteCloseResp::decode(&p).unwrap().written, 9);

        // Read back
        let open_ro = OpenReq {
            vol_id: 0,
            rel_path: "src/stream.bin".into(),
            flags: 0,
            mode: 0,
        }
        .encode()
        .unwrap();
        let (_, p) = call_fs(Opcode::Open, &open_ro).await;
        let ro_fh = OpenResp::decode(&p).unwrap().fh;
        let r_req = ReadReq {
            vol_id: 0,
            fh: ro_fh,
            offset: 0,
            size: 64,
        }
        .encode();
        let (h, p) = call_fs(Opcode::Read, &r_req).await;
        assert!(!h.is_error());
        assert_eq!(&p[..], b"hello-oskit-fs!");
        let _ = call_fs(
            Opcode::Release,
            &ReleaseReq {
                vol_id: 0,
                fh: ro_fh,
                flags: 0,
            }
            .encode(),
        )
        .await;

        // 5. OP_BATCH_WRITE_CLOSE
        let (_, p1) = call_fs(
            Opcode::Open,
            &OpenReq {
                vol_id: 0,
                rel_path: "src/bwc.txt".into(),
                flags: PROTO_O_RDWR | PROTO_O_CREAT | PROTO_O_TRUNC,
                mode: 0o644,
            }
            .encode()
            .unwrap(),
        )
        .await;
        let bwc_fh = OpenResp::decode(&p1).unwrap().fh;
        let bwc_req = BatchWriteCloseReq {
            items: vec![BatchWriteCloseItem {
                header: WriteCloseHeader {
                    vol_id: 0,
                    fh: bwc_fh,
                    offset: 0,
                    flags: WRITE_CLOSE_HAS_DATA,
                    mtime_sec: 0,
                    mtime_nsec: 0,
                },
                data: b"batched-write-close".to_vec(),
            }],
        }
        .encode()
        .unwrap();
        let (h, _) = call_fs(Opcode::BatchWriteClose, &bwc_req).await;
        assert!(!h.is_error());

        // 6. OP_SYMLINK + OP_READLINK + OP_RENAME + OP_STATFS + OP_BATCH_OPENDIR + OP_BATCH_UNLINK
        let sym_req = SymlinkReq {
            vol_id: 0,
            link_path: "src/latest.rs".into(),
            target: "file_00.rs".into(),
        }
        .encode()
        .unwrap();
        let (h, _) = call_fs(Opcode::Symlink, &sym_req).await;
        assert!(!h.is_error());

        let (_, p) = call_fs(
            Opcode::Readlink,
            &PathTarget::new(0, "src/latest.rs").encode().unwrap(),
        )
        .await;
        assert_eq!(ReadlinkResp::decode(&p).unwrap().target, "file_00.rs");

        let (h, _) = call_fs(
            Opcode::Rename,
            &RenameReq {
                vol_id: 0,
                old_path: "src/bwc.txt".into(),
                new_path: "src/bwc_renamed.txt".into(),
                flags: 0,
            }
            .encode()
            .unwrap(),
        )
        .await;
        assert!(!h.is_error());

        let (h, p) = call_fs(Opcode::Statfs, &StatfsReq { vol_id: 0 }.encode()).await;
        assert!(!h.is_error());
        assert!(StatFsInfo::decode(&p).unwrap().blocks > 0);

        let (h, p) = call_fs(
            Opcode::BatchOpendir,
            &BatchOpendirReq {
                vol_id: 0,
                max_entry_bytes_per_dir: 32768,
                rel_paths: vec!["".into(), "src".into()],
            }
            .encode()
            .unwrap(),
        )
        .await;
        assert!(!h.is_error());
        let bod = BatchOpendirResp::decode(&p).unwrap();
        assert_eq!(bod.dirs.len(), 2);

        let (h, p) = call_fs(
            Opcode::BatchUnlink,
            &BatchUnlinkReq {
                vol_id: 0,
                rel_paths: vec!["src/file_10.rs".into(), "src/file_11.rs".into()],
            }
            .encode()
            .unwrap(),
        )
        .await;
        assert!(!h.is_error());
        assert_eq!(BatchUnlinkResp::decode(&p).unwrap().unlinked, 2);

        // 7. Sandbox path traversal escape MUST fail with EACCES (13)
        let (h, _) = call_fs(
            Opcode::Lookup,
            &PathTarget::new(0, "../escape").encode().unwrap(),
        )
        .await;
        assert!(h.is_error());
        assert_eq!(h.status, 13);
    });

    let client = AgentClient::from_io(host_rd, host_wr, fs_map, Duration::from_secs(3))
        .await
        .unwrap();
    client.ping().await.unwrap();
    guest_peer.await.unwrap();

    assert_eq!(
        fs::read_to_string(shared_root.join("src/stream.bin")).unwrap(),
        "hello-oskit-fs!"
    );
    assert_eq!(
        fs::read_to_string(shared_root.join("src/bwc_renamed.txt")).unwrap(),
        "batched-write-close"
    );
    assert!(!shared_root.join("src/file_11.rs").exists());

    drop(client);
    let _ = fs::remove_dir_all(&dir);
}
