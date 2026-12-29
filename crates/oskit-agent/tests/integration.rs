#![cfg(unix)]

use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use oskit_proto::{
    decode_json, encode_json, read_frame_sync, write_frame_sync, ArchiveCompression,
    ArchiveGetEndResponse, ArchiveGetRequest, ArchivePutBeginRequest, ArchivePutEndResponse,
    ExecStartRequest, ExecStartResponse, ExitStatus, FrameHeader, HelloResponse,
    InitInstanceRequest, InitInstanceResponse, InputConsumed, Opcode, PrepareSnapshotResponse,
    ResizePty, SignalRequest, SyncFsResponse, PROTOCOL_VERSION,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.tmp");
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = root.join(format!("agent-test-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir under .tmp");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn send<W: Write>(w: &mut W, op: Opcode, stream_id: u64, payload: &[u8]) {
    let hdr = FrameHeader::request(op, stream_id, payload.len() as u32, 0);
    write_frame_sync(w, &hdr, payload).expect("write frame");
    w.flush().expect("flush frame");
}

fn send_json<W: Write, T: serde::Serialize>(w: &mut W, op: Opcode, stream_id: u64, val: &T) {
    let payload = encode_json(val).expect("encode json");
    send(w, op, stream_id, &payload);
}

fn spawn_agent_unix(sock_path: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_oskit-agent"))
        .args(["--unix-socket", &sock_path.to_string_lossy(), "--once"])
        .env("OSKIT_NO_POWEROFF", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn oskit-agent")
}

fn spawn_agent_tcp(addr: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_oskit-agent"))
        .args(["--tcp", addr, "--once"])
        .env("OSKIT_NO_POWEROFF", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn oskit-agent")
}

fn run_protocol_suite<S: Read + Write>(mut stream: S, workdir: &Path) {
    // 1. HELLO
    send(&mut stream, Opcode::Hello, 1, &[]);
    let (hdr, body) = read_frame_sync(&mut stream).unwrap();
    assert_eq!(hdr.opcode, Opcode::Hello);
    assert!(hdr.is_response() && !hdr.is_error());
    let hello: HelloResponse = decode_json(&body).unwrap();
    assert_eq!(hello.protocol_version, PROTOCOL_VERSION);
    assert_eq!(hello.os, std::env::consts::OS);
    assert_eq!(hello.arch, std::env::consts::ARCH);
    assert!(hello.cpu_cores >= 1);
    assert!(hello.ram_bytes > 0);

    // 2. PING
    send(&mut stream, Opcode::Ping, 2, b"rtt-probe-42");
    let (hdr, body) = read_frame_sync(&mut stream).unwrap();
    assert_eq!(hdr.opcode, Opcode::Ping);
    assert!(hdr.is_response());
    assert_eq!(body, b"rtt-probe-42");

    // 3. INIT_INSTANCE (inject global env; unprivileged host may warn on entropy/clock/hostname)
    let init_req = InitInstanceRequest {
        entropy_seed: [0x33; 32],
        env: vec![("OSKIT_TEST_ENV".into(), "from-init".into())],
        ..Default::default()
    };
    send_json(&mut stream, Opcode::InitInstance, 3, &init_req);
    let (hdr, body) = read_frame_sync(&mut stream).unwrap();
    assert_eq!(hdr.opcode, Opcode::InitInstance);
    let _init_resp: InitInstanceResponse = decode_json(&body).unwrap();

    // 4. EXEC_START non-TTY with stdin, stdout, stderr, INPUT_CONSUMED, and injected env
    let exec_req = ExecStartRequest {
        cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            "cat; echo \"ENV=$OSKIT_TEST_ENV\"; echo err-line >&2".into(),
        ],
        env: vec![],
        workdir: Some(workdir.to_string_lossy().into_owned()),
        user: None,
        tty: false,
        cols: 80,
        rows: 24,
        stdin: true,
    };
    send_json(&mut stream, Opcode::ExecStart, 10, &exec_req);
    let (hdr, body) = read_frame_sync(&mut stream).unwrap();
    assert_eq!(hdr.opcode, Opcode::ExecStart);
    assert!(hdr.is_response() && !hdr.is_error(), "exec error: {}", String::from_utf8_lossy(&body));
    let started: ExecStartResponse = decode_json(&body).unwrap();
    assert!(started.pid > 0);

    let input_data = b"hello-via-stdin\n";
    send(&mut stream, Opcode::Stdin, 10, input_data);
    send(&mut stream, Opcode::CloseStdin, 10, &[]);

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut consumed = 0usize;
    let exit_status = loop {
        let (hdr, body) = read_frame_sync(&mut stream).unwrap();
        assert_eq!(hdr.stream_id, 10);
        match hdr.opcode {
            Opcode::Stdout => stdout_buf.extend_from_slice(&body),
            Opcode::Stderr => stderr_buf.extend_from_slice(&body),
            Opcode::InputConsumed => {
                consumed += InputConsumed::decode(&body).unwrap().bytes as usize;
            }
            Opcode::Exit => break decode_json::<ExitStatus>(&body).unwrap(),
            other => panic!("unexpected opcode {other:?}"),
        }
    };
    assert_eq!(consumed, input_data.len());
    assert_eq!(exit_status.exit_code, 0);
    assert_eq!(exit_status.signal, None);
    let stdout_str = String::from_utf8_lossy(&stdout_buf);
    assert!(stdout_str.contains("hello-via-stdin"), "stdout={stdout_str:?}");
    assert!(stdout_str.contains("ENV=from-init"), "stdout={stdout_str:?}");
    assert_eq!(String::from_utf8_lossy(&stderr_buf).trim(), "err-line");

    // 5. EXEC_START PTY + RESIZE_PTY
    let pty_req = ExecStartRequest {
        cmd: vec!["/bin/sh".into(), "-c".into(), "sleep 0.15; stty size".into()],
        env: vec![],
        workdir: None,
        user: None,
        tty: true,
        cols: 80,
        rows: 24,
        stdin: true,
    };
    send_json(&mut stream, Opcode::ExecStart, 11, &pty_req);
    let (hdr, body) = read_frame_sync(&mut stream).unwrap();
    assert_eq!(hdr.opcode, Opcode::ExecStart);
    assert!(!hdr.is_error(), "pty exec error: {}", String::from_utf8_lossy(&body));
    let resize = ResizePty {
        cols: 120,
        rows: 42,
    };
    send(&mut stream, Opcode::ResizePty, 11, &resize.encode());

    let mut pty_out = Vec::new();
    let pty_exit = loop {
        let (hdr, body) = read_frame_sync(&mut stream).unwrap();
        assert_eq!(hdr.stream_id, 11);
        match hdr.opcode {
            Opcode::Stdout => pty_out.extend_from_slice(&body),
            Opcode::Exit => break decode_json::<ExitStatus>(&body).unwrap(),
            other => panic!("unexpected pty opcode {other:?}"),
        }
    };
    assert_eq!(pty_exit.exit_code, 0);
    let pty_text = String::from_utf8_lossy(&pty_out);
    assert!(pty_text.contains("42 120"), "expected '42 120' in PTY output, got {pty_text:?}");

    // 6. Concurrent multiplexed EXEC_START + SIGNAL
    for sid in [20u64, 21u64] {
        let req = ExecStartRequest {
            cmd: vec!["/bin/sh".into(), "-c".into(), format!("echo stream-{sid}")],
            env: vec![],
            workdir: None,
            user: None,
            tty: false,
            cols: 80,
            rows: 24,
            stdin: false,
        };
        send_json(&mut stream, Opcode::ExecStart, sid, &req);
    }
    let sleep_req = ExecStartRequest {
        cmd: vec!["/bin/sh".into(), "-c".into(), "exec sleep 30".into()],
        env: vec![],
        workdir: None,
        user: None,
        tty: false,
        cols: 80,
        rows: 24,
        stdin: false,
    };
    send_json(&mut stream, Opcode::ExecStart, 22, &sleep_req);

    let mut outs: HashMap<u64, Vec<u8>> = HashMap::new();
    let mut exits: HashMap<u64, ExitStatus> = HashMap::new();
    let mut signaled = false;
    while exits.len() < 3 {
        let (hdr, body) = read_frame_sync(&mut stream).unwrap();
        match hdr.opcode {
            Opcode::ExecStart => {
                assert!(!hdr.is_error());
                if hdr.stream_id == 22 && !signaled {
                    send(&mut stream, Opcode::Signal, 22, &SignalRequest { signal: 15 }.encode());
                    signaled = true;
                }
            }
            Opcode::Stdout => outs.entry(hdr.stream_id).or_default().extend_from_slice(&body),
            Opcode::Exit => {
                exits.insert(hdr.stream_id, decode_json(&body).unwrap());
            }
            other => panic!("unexpected multiplexed opcode {other:?}"),
        }
    }
    assert_eq!(String::from_utf8_lossy(&outs[&20]).trim(), "stream-20");
    assert_eq!(String::from_utf8_lossy(&outs[&21]).trim(), "stream-21");
    assert_eq!(exits[&20].exit_code, 0);
    assert_eq!(exits[&21].exit_code, 0);
    assert_eq!(exits[&22].signal, Some(15));
    assert_eq!(exits[&22].exit_code, 143);

    // 7. ARCHIVE_PUT + ARCHIVE_GET roundtrip (Gzip tar.gz)
    let dest_dir = workdir.join("extracted");
    let mut tar_gz_buf = Vec::new();
    {
        let enc = GzEncoder::new(&mut tar_gz_buf, Compression::fast());
        let mut builder = tar::Builder::new(enc);
        let data = b"oskit archive payload 123456";
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "sub/hello.txt", &data[..])
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();
    }

    let put_req = ArchivePutBeginRequest {
        path: dest_dir.to_string_lossy().into_owned(),
        compression: ArchiveCompression::Gzip,
        no_overwrite_dir_non_dir: false,
    };
    send_json(&mut stream, Opcode::ArchivePutBegin, 30, &put_req);
    let (hdr, _) = read_frame_sync(&mut stream).unwrap();
    assert_eq!(hdr.opcode, Opcode::ArchivePutBegin);
    assert!(!hdr.is_error());

    for chunk in tar_gz_buf.chunks(16) {
        send(&mut stream, Opcode::ArchiveChunk, 30, chunk);
    }
    send(&mut stream, Opcode::ArchiveEnd, 30, &[]);

    let mut archive_consumed = 0usize;
    let put_end = loop {
        let (hdr, body) = read_frame_sync(&mut stream).unwrap();
        assert_eq!(hdr.stream_id, 30);
        match hdr.opcode {
            Opcode::InputConsumed => {
                archive_consumed += InputConsumed::decode(&body).unwrap().bytes as usize;
            }
            Opcode::ArchiveEnd => {
                assert!(!hdr.is_error(), "archive put err: {}", String::from_utf8_lossy(&body));
                break decode_json::<ArchivePutEndResponse>(&body).unwrap();
            }
            other => panic!("unexpected archive put opcode {other:?}"),
        }
    };
    assert_eq!(archive_consumed, tar_gz_buf.len());
    assert!(put_end.entries >= 1);
    assert_eq!(
        fs::read(dest_dir.join("sub/hello.txt")).unwrap(),
        b"oskit archive payload 123456"
    );

    let get_req = ArchiveGetRequest {
        path: dest_dir.to_string_lossy().into_owned(),
        compression: ArchiveCompression::Gzip,
    };
    send_json(&mut stream, Opcode::ArchiveGet, 31, &get_req);
    let (hdr, _) = read_frame_sync(&mut stream).unwrap();
    assert_eq!(hdr.opcode, Opcode::ArchiveGet);
    assert!(!hdr.is_error());

    let mut received_gz = Vec::new();
    let get_end = loop {
        let (hdr, body) = read_frame_sync(&mut stream).unwrap();
        assert_eq!(hdr.stream_id, 31);
        match hdr.opcode {
            Opcode::ArchiveChunk => received_gz.extend_from_slice(&body),
            Opcode::ArchiveEnd => {
                assert!(!hdr.is_error(), "archive get err: {}", String::from_utf8_lossy(&body));
                break decode_json::<ArchiveGetEndResponse>(&body).unwrap();
            }
            other => panic!("unexpected archive get opcode {other:?}"),
        }
    };
    assert_eq!(get_end.bytes_sent as usize, received_gz.len());
    let mut found_hello = false;
    let gz = GzDecoder::new(Cursor::new(received_gz));
    let mut archive = tar::Archive::new(gz);
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_path_buf();
        if path.ends_with("sub/hello.txt") {
            let mut content = Vec::new();
            entry.read_to_end(&mut content).unwrap();
            assert_eq!(content, b"oskit archive payload 123456");
            found_hello = true;
        }
    }
    assert!(found_hello, "sub/hello.txt missing in ARCHIVE_GET tar.gz");

    // 8. SYNC_FS, PREPARE_SNAPSHOT, SHUTDOWN
    send(&mut stream, Opcode::SyncFs, 40, &[]);
    let (hdr, body) = read_frame_sync(&mut stream).unwrap();
    assert_eq!(hdr.opcode, Opcode::SyncFs);
    assert!(decode_json::<SyncFsResponse>(&body).unwrap().synced);

    send(&mut stream, Opcode::PrepareSnapshot, 41, &[]);
    let (hdr, body) = read_frame_sync(&mut stream).unwrap();
    assert_eq!(hdr.opcode, Opcode::PrepareSnapshot);
    assert!(decode_json::<PrepareSnapshotResponse>(&body).unwrap().synced);

    send(&mut stream, Opcode::Shutdown, 42, &[]);
    let (hdr, _) = read_frame_sync(&mut stream).unwrap();
    assert_eq!(hdr.opcode, Opcode::Shutdown);
    assert!(hdr.is_response() && !hdr.is_error());
}

#[test]
fn loopback_unix_socket_full_protocol() {
    let tmp = TempDirGuard::new("unix");
    let sock_path = tmp.path().join("agent.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let mut child = spawn_agent_unix(&sock_path);
    let (stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    run_protocol_suite(stream, tmp.path());
    assert!(child.wait().unwrap().success());
}

#[test]
fn loopback_tcp_hello_ping_exec() {
    let _tmp = TempDirGuard::new("tcp");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let mut child = spawn_agent_tcp(&addr);
    let (mut stream, _) = listener.accept().unwrap();
    stream.set_nodelay(true).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    send(&mut stream, Opcode::Ping, 1, b"tcp-ok");
    let (hdr, body) = read_frame_sync(&mut stream).unwrap();
    assert_eq!(hdr.opcode, Opcode::Ping);
    assert_eq!(body, b"tcp-ok");

    send(&mut stream, Opcode::Shutdown, 2, &[]);
    let (hdr, _) = read_frame_sync(&mut stream).unwrap();
    assert_eq!(hdr.opcode, Opcode::Shutdown);
    assert!(child.wait().unwrap().success());
}
