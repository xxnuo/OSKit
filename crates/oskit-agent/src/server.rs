use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use oskit_proto::{
    decode_json, encode_json, read_frame_sync, write_frame_sync, ArchiveCompression,
    ArchiveGetEndResponse, ArchiveGetRequest, ArchivePutBeginRequest, ArchivePutEndResponse,
    ErrorResponse, ExecStartRequest, ExecStartResponse, ExitStatus, FrameHeader, HelloRequest,
    HelloResponse, InitInstanceRequest, InputConsumed, Opcode, ResizePty, ShutdownRequest,
    SignalRequest, TrimFsRequest, FLAG_ERROR, FLAG_RESPONSE, MAX_OUTPUT_CHUNK,
};
use serde::Serialize;

use crate::platform::{self, PtyControl, SignalControl};
use crate::transport::Transport;

pub struct AgentState {
    global_env: RwLock<Vec<(String, String)>>,
}

impl AgentState {
    pub fn new() -> Self {
        Self {
            global_env: RwLock::new(Vec::new()),
        }
    }

    pub fn merge_env(&self, extra: &[(String, String)]) -> Vec<(String, String)> {
        let mut map: HashMap<String, String> = std::env::vars().collect();
        if let Ok(global) = self.global_env.read() {
            for (k, v) in global.iter() {
                map.insert(k.clone(), v.clone());
            }
        }
        for (k, v) in extra {
            map.insert(k.clone(), v.clone());
        }
        map.into_iter().collect()
    }

    pub fn extend_global_env(&self, entries: &[(String, String)]) {
        if entries.is_empty() {
            return;
        }
        if let Ok(mut global) = self.global_env.write() {
            for (k, v) in entries {
                if let Some(existing) = global.iter_mut().find(|(ek, _)| ek == k) {
                    existing.1 = v.clone();
                } else {
                    global.push((k.clone(), v.clone()));
                }
            }
        }
    }
}

impl Default for AgentState {
    fn default() -> Self {
        Self::new()
    }
}

pub struct FrameWriter {
    inner: Mutex<Option<Box<dyn Write + Send>>>,
}

impl FrameWriter {
    pub fn new(writer: Box<dyn Write + Send>) -> Self {
        Self {
            inner: Mutex::new(Some(writer)),
        }
    }

    pub fn close(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = None;
        }
    }

    pub fn send(&self, header: &FrameHeader, payload: &[u8]) -> io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("writer mutex poisoned"))?;
        let Some(ref mut writer) = *guard else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection writer closed",
            ));
        };
        write_frame_sync(writer, header, payload)
            .map_err(|e| io::Error::other(e.to_string()))?;
        writer.flush()
    }

    pub fn send_response(&self, op: Opcode, stream_id: u64, payload: &[u8]) -> io::Result<()> {
        let hdr = FrameHeader::response(op, stream_id, payload.len() as u32, 0);
        self.send(&hdr, payload)
    }

    pub fn send_json_response<T: Serialize>(
        &self,
        op: Opcode,
        stream_id: u64,
        value: &T,
    ) -> io::Result<()> {
        let payload = encode_json(value).map_err(|e| io::Error::other(e.to_string()))?;
        self.send_response(op, stream_id, &payload)
    }

    pub fn send_error(&self, op: Opcode, stream_id: u64, code: i32, message: impl Into<String>) {
        let resp = ErrorResponse {
            code,
            message: message.into(),
        };
        let payload = encode_json(&resp).unwrap_or_default();
        let hdr = FrameHeader::new(
            op,
            FLAG_RESPONSE | FLAG_ERROR,
            stream_id,
            payload.len() as u32,
            code,
        );
        let _ = self.send(&hdr, &payload);
    }

    pub fn send_stream(&self, op: Opcode, stream_id: u64, data: &[u8]) -> io::Result<()> {
        let hdr = FrameHeader::request(op, stream_id, data.len() as u32, 0);
        self.send(&hdr, data)
    }

    pub fn send_input_consumed(&self, stream_id: u64, bytes: usize) {
        let mut rem = bytes;
        while rem > 0 {
            let chunk = rem.min(u32::MAX as usize) as u32;
            let payload = InputConsumed { bytes: chunk }.encode();
            let _ = self.send_stream(Opcode::InputConsumed, stream_id, &payload);
            rem -= chunk as usize;
        }
    }

    pub fn send_exit(&self, stream_id: u64, exit_code: i32, signal: Option<i32>) {
        let status = ExitStatus { exit_code, signal };
        if let Ok(payload) = encode_json(&status) {
            let _ = self.send_stream(Opcode::Exit, stream_id, &payload);
        }
    }
}

pub enum StdinMsg {
    Data(Vec<u8>),
    Close,
}

pub enum ArchiveMsg {
    Chunk(Vec<u8>),
    End,
}

struct ExecSession {
    stdin_tx: Mutex<Option<Sender<StdinMsg>>>,
    pty: Option<Arc<dyn PtyControl>>,
    signal: Arc<dyn SignalControl>,
}

struct ArchivePutSession {
    tx: Mutex<Option<SyncSender<ArchiveMsg>>>,
    worker: Mutex<Option<JoinHandle<Result<ArchivePutEndResponse, String>>>>,
}

enum Session {
    Exec(Arc<ExecSession>),
    ArchivePut(Arc<ArchivePutSession>),
}

type SessionMap = Arc<Mutex<HashMap<u64, Session>>>;
type PendingRpcMap = Mutex<HashMap<u64, SyncSender<Result<Vec<u8>, i32>>>>;

/// Multiplexed reverse RPC client allowing guest filesystem bridges to invoke
/// host `oskit_store::HostFsServer` (`0x20..=0x4F`) over the shared control channel.
pub struct HostRpcClient {
    writer: Arc<FrameWriter>,
    next_stream_id: AtomicU64,
    pending: PendingRpcMap,
    closed: AtomicBool,
}

impl HostRpcClient {
    pub fn new(writer: Arc<FrameWriter>) -> Self {
        Self {
            writer,
            // Reserve the high bit for guest-initiated frames to avoid stream_id collisions.
            next_stream_id: AtomicU64::new(1u64 << 63),
            pending: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
        }
    }

    pub fn call(&self, opcode: Opcode, payload: &[u8]) -> Result<Vec<u8>, i32> {
        if self.closed.load(Ordering::Acquire) {
            return Err(5);
        }
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut map = self.pending.lock().map_err(|_| 5)?;
            if self.closed.load(Ordering::Acquire) {
                return Err(5);
            }
            map.insert(stream_id, tx);
        }
        let hdr = FrameHeader::request(opcode, stream_id, payload.len() as u32, 0);
        if self.writer.send(&hdr, payload).is_err() {
            if let Ok(mut map) = self.pending.lock() {
                map.remove(&stream_id);
            }
            return Err(5);
        }
        match rx.recv() {
            Ok(res) => res,
            Err(_) => Err(5),
        }
    }

    pub fn dispatch_response(&self, hdr: &FrameHeader, payload: Vec<u8>) -> bool {
        let waiter = self
            .pending
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&hdr.stream_id));
        let Some(tx) = waiter else {
            return false;
        };
        let res = if hdr.is_error() {
            let code = if hdr.status != 0 {
                hdr.status.abs()
            } else if !payload.is_empty() {
                decode_json::<ErrorResponse>(&payload)
                    .map(|e| e.code.abs())
                    .unwrap_or(5)
            } else {
                5
            };
            Err(code)
        } else {
            Ok(payload)
        };
        let _ = tx.send(res);
        true
    }

    pub fn fail_all(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut map) = self.pending.lock() {
            for (_, tx) in map.drain() {
                let _ = tx.send(Err(5));
            }
        }
    }
}

pub fn serve_connection(
    transport: Transport,
    state: Arc<AgentState>,
    stop: &Arc<AtomicBool>,
) -> io::Result<()> {
    let (mut reader, raw_writer) = transport.split();
    let writer = Arc::new(FrameWriter::new(raw_writer));
    let host_rpc = Arc::new(HostRpcClient::new(Arc::clone(&writer)));
    let sessions: SessionMap = Arc::new(Mutex::new(HashMap::new()));
    #[cfg(target_os = "linux")]
    let active_fuse_mounts: Arc<Mutex<Vec<crate::fuse_linux::FuseMount>>> =
        Arc::new(Mutex::new(Vec::new()));
    #[cfg(target_os = "macos")]
    let active_nfs_mounts: Arc<Mutex<Vec<crate::nfsv3_unix::NfsLoopbackMount>>> =
        Arc::new(Mutex::new(Vec::new()));
    #[cfg(windows)]
    let active_win_mounts: Arc<Mutex<Vec<crate::bind_windows::WindowsBindMount>>> =
        Arc::new(Mutex::new(Vec::new()));

    while !stop.load(Ordering::Relaxed) {
        let (hdr, payload) = match read_frame_sync(&mut reader) {
            Ok(pair) => pair,
            Err(oskit_proto::ProtoError::Io(e))
                if e.kind() == io::ErrorKind::UnexpectedEof
                    || e.kind() == io::ErrorKind::ConnectionReset =>
            {
                break;
            }
            Err(e) => {
                host_rpc.fail_all();
                writer.close();
                return Err(io::Error::other(e.to_string()));
            }
        };

        if hdr.is_response() {
            let _ = host_rpc.dispatch_response(&hdr, payload);
            continue;
        }

        match hdr.opcode {
            Opcode::Hello => {
                if !payload.is_empty() {
                    let _ = decode_json::<HelloRequest>(&payload);
                }
                let info: HelloResponse = platform::guest_info();
                writer.send_json_response(Opcode::Hello, hdr.stream_id, &info)?;
            }
            Opcode::Ping => {
                writer.send_response(Opcode::Ping, hdr.stream_id, &payload)?;
            }
            Opcode::InitInstance => match decode_json::<InitInstanceRequest>(&payload) {
                Ok(req) => {
                    // Run on a worker thread so `read_frame_sync` keeps dispatching reverse
                    // `HostFsServer` RPC replies (`mount_nfs` on macOS, `DirSync` on Windows).
                    let st = Arc::clone(&state);
                    let w = Arc::clone(&writer);
                    let rpc = Arc::clone(&host_rpc);
                    let stream_id = hdr.stream_id;
                    #[cfg(target_os = "linux")]
                    let mounts_slot = Arc::clone(&active_fuse_mounts);
                    #[cfg(target_os = "macos")]
                    let mounts_slot = Arc::clone(&active_nfs_mounts);
                    #[cfg(windows)]
                    let mounts_slot = Arc::clone(&active_win_mounts);
                    let _ = thread::Builder::new()
                        .name("oskit-init".into())
                        .spawn(move || {
                            st.extend_global_env(&req.env);
                            if let Some(ref serial) = req.mobile_serial {
                                let trimmed = serial.trim();
                                if !trimmed.is_empty() {
                                    st.extend_global_env(&[(
                                        "OSKIT_MOBILE_SERIAL".to_string(),
                                        trimmed.to_string(),
                                    )]);
                                }
                            }
                            if let Some(ref mode) = req.mobile_mode {
                                let trimmed = mode.trim();
                                if !trimmed.is_empty() {
                                    st.extend_global_env(&[(
                                        "OSKIT_MOBILE_MODE".to_string(),
                                        trimmed.to_string(),
                                    )]);
                                }
                            }
                            let mut resp = platform::init_instance(&req);
                            if !req.bind_mounts.is_empty() {
                                #[cfg(target_os = "linux")]
                                if let Ok(mut guard) = mounts_slot.lock() {
                                    let (mounted, warnings) = crate::fuse_linux::mount_bind_mounts(
                                        &req.bind_mounts,
                                        &rpc,
                                        &mut guard,
                                    );
                                    resp.bind_mounted.extend(mounted);
                                    resp.warnings.extend(warnings);
                                }
                                #[cfg(target_os = "macos")]
                                if let Ok(mut guard) = mounts_slot.lock() {
                                    let (mounted, warnings) = crate::nfsv3_unix::mount_bind_mounts(
                                        &req.bind_mounts,
                                        &rpc,
                                        &mut guard,
                                    );
                                    resp.bind_mounted.extend(mounted);
                                    resp.warnings.extend(warnings);
                                }
                                #[cfg(windows)]
                                if let Ok(mut guard) = mounts_slot.lock() {
                                    let (mounted, warnings) =
                                        crate::bind_windows::mount_bind_mounts(
                                            &req.bind_mounts,
                                            &rpc,
                                            &mut guard,
                                        );
                                    resp.bind_mounted.extend(mounted);
                                    resp.warnings.extend(warnings);
                                }
                                #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
                                let _ = &rpc;
                            }
                            if let Some(ref tier2_spec) = req.tier2_rootfs {
                                resp.tier2_ready = platform::setup_tier2_rootfs(
                                    tier2_spec,
                                    &req.mounts,
                                    &req.bind_mounts,
                                    req.root_disk_resize,
                                    &mut resp.root_disk_resized,
                                    &mut resp.warnings,
                                );
                            }
                            let _ = w.send_json_response(Opcode::InitInstance, stream_id, &resp);
                        });
                }
                Err(e) => writer.send_error(Opcode::InitInstance, hdr.stream_id, 22, e.to_string()),
            },
            Opcode::ExecStart => {
                let st = Arc::clone(&state);
                let w = Arc::clone(&writer);
                let sess = Arc::clone(&sessions);
                let stream_id = hdr.stream_id;
                let _ = thread::Builder::new()
                    .name("oskit-exec".into())
                    .spawn(move || {
                        handle_exec_start(stream_id, &payload, &st, &w, &sess);
                    });
            }
            Opcode::Stdin => {
                let maybe_tx = sessions.lock().ok().and_then(|map| match map.get(&hdr.stream_id) {
                    Some(Session::Exec(s)) => s.stdin_tx.lock().ok().and_then(|g| g.clone()),
                    _ => None,
                });
                if let Some(tx) = maybe_tx {
                    let _ = tx.send(StdinMsg::Data(payload));
                }
            }
            Opcode::CloseStdin => {
                let maybe_tx = sessions.lock().ok().and_then(|map| match map.get(&hdr.stream_id) {
                    Some(Session::Exec(s)) => s.stdin_tx.lock().ok().and_then(|mut g| g.take()),
                    _ => None,
                });
                if let Some(tx) = maybe_tx {
                    let _ = tx.send(StdinMsg::Close);
                }
            }
            Opcode::ResizePty => match ResizePty::decode(&payload) {
                Ok(rs) => {
                    let pty = sessions.lock().ok().and_then(|map| match map.get(&hdr.stream_id) {
                        Some(Session::Exec(s)) => s.pty.clone(),
                        _ => None,
                    });
                    if let Some(pty) = pty
                        && let Err(e) = pty.resize(rs.cols, rs.rows) {
                            writer.send_error(
                                Opcode::ResizePty,
                                hdr.stream_id,
                                e.raw_os_error().unwrap_or(5),
                                e.to_string(),
                            );
                        }
                }
                Err(e) => writer.send_error(Opcode::ResizePty, hdr.stream_id, 22, e.to_string()),
            },
            Opcode::Signal => match SignalRequest::decode(&payload) {
                Ok(sig) => {
                    let ctl = sessions.lock().ok().and_then(|map| match map.get(&hdr.stream_id) {
                        Some(Session::Exec(s)) => Some(Arc::clone(&s.signal)),
                        _ => None,
                    });
                    if let Some(ctl) = ctl
                        && let Err(e) = ctl.send_signal(sig.signal) {
                            writer.send_error(
                                Opcode::Signal,
                                hdr.stream_id,
                                e.raw_os_error().unwrap_or(5),
                                e.to_string(),
                            );
                        }
                }
                Err(e) => writer.send_error(Opcode::Signal, hdr.stream_id, 22, e.to_string()),
            },
            Opcode::ArchivePutBegin => {
                handle_archive_put_begin(hdr.stream_id, &payload, &writer, &sessions);
            }
            Opcode::ArchiveChunk => {
                let maybe_tx = sessions.lock().ok().and_then(|map| match map.get(&hdr.stream_id) {
                    Some(Session::ArchivePut(s)) => s.tx.lock().ok().and_then(|g| g.clone()),
                    _ => None,
                });
                if let Some(tx) = maybe_tx {
                    let _ = tx.send(ArchiveMsg::Chunk(payload));
                } else {
                    writer.send_error(
                        Opcode::ArchiveChunk,
                        hdr.stream_id,
                        2,
                        "unknown archive put stream",
                    );
                }
            }
            Opcode::ArchiveEnd => {
                handle_archive_put_end(hdr.stream_id, &writer, &sessions);
            }
            Opcode::ArchiveGet => {
                handle_archive_get(hdr.stream_id, &payload, &writer);
            }
            Opcode::SyncFs => {
                let w = Arc::clone(&writer);
                let stream_id = hdr.stream_id;
                #[cfg(windows)]
                let mounts_slot = Arc::clone(&active_win_mounts);
                let _ = thread::Builder::new()
                    .name("oskit-sync".into())
                    .spawn(move || {
                        #[cfg(windows)]
                        if let Ok(guard) = mounts_slot.lock() {
                            for m in guard.iter() {
                                m.flush_now();
                            }
                        }
                        let resp = platform::sync_fs();
                        let _ = w.send_json_response(Opcode::SyncFs, stream_id, &resp);
                    });
            }
            Opcode::TrimFs => match if payload.is_empty() {
                Ok(TrimFsRequest::default())
            } else {
                decode_json::<TrimFsRequest>(&payload)
            } {
                Ok(req) => {
                    let resp = platform::trim_fs(&req);
                    writer.send_json_response(Opcode::TrimFs, hdr.stream_id, &resp)?;
                }
                Err(e) => writer.send_error(Opcode::TrimFs, hdr.stream_id, 22, e.to_string()),
            },
            Opcode::PrepareSnapshot => {
                let w = Arc::clone(&writer);
                let stream_id = hdr.stream_id;
                #[cfg(windows)]
                let mounts_slot = Arc::clone(&active_win_mounts);
                let _ = thread::Builder::new()
                    .name("oskit-prepsnap".into())
                    .spawn(move || {
                        #[cfg(windows)]
                        if let Ok(guard) = mounts_slot.lock() {
                            for m in guard.iter() {
                                m.flush_now();
                            }
                        }
                        let resp = platform::prepare_snapshot();
                        let _ = w.send_json_response(Opcode::PrepareSnapshot, stream_id, &resp);
                    });
            }
            Opcode::Shutdown => {
                let req = if payload.is_empty() {
                    ShutdownRequest::default()
                } else {
                    decode_json::<ShutdownRequest>(&payload).unwrap_or_default()
                };
                let _ = writer.send_response(Opcode::Shutdown, hdr.stream_id, &[]);
                stop.store(true, Ordering::SeqCst);
                platform::maybe_poweroff(req.reboot, req.force);
                break;
            }
            other => {
                writer.send_error(
                    other,
                    hdr.stream_id,
                    38,
                    format!("opcode {} is not handled on control channel", other.name()),
                );
            }
        }
    }

    host_rpc.fail_all();
    writer.close();
    #[cfg(target_os = "linux")]
    if let Ok(mut guard) = active_fuse_mounts.lock() {
        guard.clear();
    }
    #[cfg(target_os = "macos")]
    if let Ok(mut guard) = active_nfs_mounts.lock() {
        guard.clear();
    }
    #[cfg(windows)]
    if let Ok(mut guard) = active_win_mounts.lock() {
        guard.clear();
    }

    // Best-effort cleanup for active sessions when connection drops.
    if let Ok(mut map) = sessions.lock() {
        for (_, session) in map.drain() {
            match session {
                Session::Exec(s) => {
                    if let Ok(mut tx) = s.stdin_tx.lock()
                        && let Some(ch) = tx.take() {
                            let _ = ch.send(StdinMsg::Close);
                        }
                    let _ = s.signal.send_signal(9);
                }
                Session::ArchivePut(s) => {
                    if let Ok(mut tx) = s.tx.lock()
                        && let Some(ch) = tx.take() {
                            let _ = ch.send(ArchiveMsg::End);
                        }
                }
            }
        }
    }

    Ok(())
}

fn handle_exec_start(
    stream_id: u64,
    payload: &[u8],
    state: &Arc<AgentState>,
    writer: &Arc<FrameWriter>,
    sessions: &SessionMap,
) {
    let req = match decode_json::<ExecStartRequest>(payload) {
        Ok(r) => r,
        Err(e) => {
            writer.send_error(Opcode::ExecStart, stream_id, 22, e.to_string());
            return;
        }
    };
    if req.cmd.is_empty() {
        writer.send_error(Opcode::ExecStart, stream_id, 22, "cmd must not be empty");
        return;
    }

    let merged_env = state.merge_env(&req.env);
    let spawned = match platform::spawn_exec(&req, &merged_env) {
        Ok(s) => s,
        Err(e) => {
            writer.send_error(
                Opcode::ExecStart,
                stream_id,
                e.raw_os_error().unwrap_or(5),
                e.to_string(),
            );
            return;
        }
    };

    let stdin_tx = if let Some(mut stdin_writer) = spawned.stdin {
        let (tx, rx) = mpsc::channel::<StdinMsg>();
        let w = Arc::clone(writer);
        thread::spawn(move || {
            for msg in rx {
                match msg {
                    StdinMsg::Data(bytes) => {
                        if bytes.is_empty() {
                            continue;
                        }
                        if stdin_writer.write_all(&bytes).is_err() {
                            break;
                        }
                        let _ = stdin_writer.flush();
                        w.send_input_consumed(stream_id, bytes.len());
                    }
                    StdinMsg::Close => break,
                }
            }
            drop(stdin_writer);
        });
        Some(tx)
    } else {
        None
    };

    let session = Arc::new(ExecSession {
        stdin_tx: Mutex::new(stdin_tx),
        pty: spawned.pty,
        signal: spawned.signal,
    });

    if let Ok(mut map) = sessions.lock() {
        map.insert(stream_id, Session::Exec(Arc::clone(&session)));
    }

    let resp = ExecStartResponse { pid: spawned.pid };
    if writer
        .send_json_response(Opcode::ExecStart, stream_id, &resp)
        .is_err()
    {
        let _ = session.signal.send_signal(9);
        if let Ok(mut map) = sessions.lock() {
            map.remove(&stream_id);
        }
        return;
    }

    let stdout_handle = spawn_output_pump(spawned.stdout, Opcode::Stdout, stream_id, Arc::clone(writer));
    let stderr_handle = spawned
        .stderr
        .map(|err_r| spawn_output_pump(err_r, Opcode::Stderr, stream_id, Arc::clone(writer)));

    let waiter = spawned.waiter;
    let w = Arc::clone(writer);
    let sess_map = Arc::clone(sessions);
    thread::spawn(move || {
        let (exit_code, sig) = waiter.wait();
        let _ = stdout_handle.join();
        if let Some(h) = stderr_handle {
            let _ = h.join();
        }
        if let Ok(mut map) = sess_map.lock() {
            map.remove(&stream_id);
        }
        w.send_exit(stream_id, exit_code, sig);
    });
}

fn spawn_output_pump(
    mut reader: Box<dyn Read + Send>,
    opcode: Opcode,
    stream_id: u64,
    writer: Arc<FrameWriter>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = vec![0u8; MAX_OUTPUT_CHUNK];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if writer.send_stream(opcode, stream_id, &buf[..n]).is_err() {
                        break;
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    })
}

struct ChannelReader {
    rx: Receiver<ArchiveMsg>,
    current: Vec<u8>,
    pos: usize,
    eof: bool,
    bytes_read: u64,
    stream_id: u64,
    writer: Arc<FrameWriter>,
}

impl Read for ChannelReader {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() || self.eof {
            return Ok(0);
        }
        while self.pos >= self.current.len() {
            match self.rx.recv() {
                Ok(ArchiveMsg::Chunk(data)) => {
                    if !data.is_empty() {
                        self.writer.send_input_consumed(self.stream_id, data.len());
                        self.current = data;
                        self.pos = 0;
                    }
                }
                Ok(ArchiveMsg::End) | Err(_) => {
                    self.eof = true;
                    return Ok(0);
                }
            }
        }
        let avail = self.current.len() - self.pos;
        let take = avail.min(dst.len());
        dst[..take].copy_from_slice(&self.current[self.pos..self.pos + take]);
        self.pos += take;
        self.bytes_read += take as u64;
        Ok(take)
    }
}

struct CountingReader<R> {
    inner: R,
    bytes: u64,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }
}

fn handle_archive_put_begin(
    stream_id: u64,
    payload: &[u8],
    writer: &Arc<FrameWriter>,
    sessions: &SessionMap,
) {
    let req = match decode_json::<ArchivePutBeginRequest>(payload) {
        Ok(r) => r,
        Err(e) => {
            writer.send_error(Opcode::ArchivePutBegin, stream_id, 22, e.to_string());
            return;
        }
    };
    let target_buf = platform::map_guest_path(&req.path);
    if let Err(e) = fs::create_dir_all(&target_buf) {
        writer.send_error(
            Opcode::ArchivePutBegin,
            stream_id,
            e.raw_os_error().unwrap_or(5),
            format!("failed to create destination {}: {e}", target_buf.display()),
        );
        return;
    }

    let (tx, rx) = mpsc::sync_channel::<ArchiveMsg>(128);
    let w = Arc::clone(writer);
    let compression = req.compression;
    let worker = thread::spawn(move || -> Result<ArchivePutEndResponse, String> {
        let ch_reader = ChannelReader {
            rx,
            current: Vec::new(),
            pos: 0,
            eof: false,
            bytes_read: 0,
            stream_id,
            writer: w,
        };
        let mut counted = CountingReader {
            inner: ch_reader,
            bytes: 0,
        };
        let unpack_result = match compression {
            ArchiveCompression::None => unpack_tar_stream(&mut counted, &target_buf),
            ArchiveCompression::Gzip => {
                let mut gz = GzDecoder::new(&mut counted);
                unpack_tar_stream(&mut gz, &target_buf)
            }
        };
        let entries = unpack_result?;
        Ok(ArchivePutEndResponse {
            bytes_written: counted.bytes,
            entries,
        })
    });

    let session = Arc::new(ArchivePutSession {
        tx: Mutex::new(Some(tx)),
        worker: Mutex::new(Some(worker)),
    });
    if let Ok(mut map) = sessions.lock() {
        map.insert(stream_id, Session::ArchivePut(session));
    }
    let _ = writer.send_response(Opcode::ArchivePutBegin, stream_id, &[]);
}

fn unpack_tar_stream<R: Read>(reader: &mut R, target: &Path) -> Result<u64, String> {
    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(true);
    let mut count = 0u64;
    let entries = archive
        .entries()
        .map_err(|e| format!("failed to read tar entries: {e}"))?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| format!("invalid tar entry: {e}"))?;
        entry
            .unpack_in(target)
            .map_err(|e| format!("failed to unpack tar entry into {}: {e}", target.display()))?;
        count += 1;
    }
    Ok(count)
}

fn handle_archive_put_end(stream_id: u64, writer: &Arc<FrameWriter>, sessions: &SessionMap) {
    let session = sessions.lock().ok().and_then(|mut map| match map.remove(&stream_id) {
        Some(Session::ArchivePut(s)) => Some(s),
        Some(other) => {
            map.insert(stream_id, other);
            None
        }
        None => None,
    });
    let Some(session) = session else {
        writer.send_error(
            Opcode::ArchiveEnd,
            stream_id,
            2,
            "unknown archive put stream",
        );
        return;
    };

    if let Ok(mut tx_opt) = session.tx.lock()
        && let Some(tx) = tx_opt.take() {
            let _ = tx.send(ArchiveMsg::End);
        }
    let worker = session.worker.lock().ok().and_then(|mut w| w.take());
    match worker {
        Some(handle) => match handle.join() {
            Ok(Ok(resp)) => {
                let _ = writer.send_json_response(Opcode::ArchiveEnd, stream_id, &resp);
            }
            Ok(Err(msg)) => writer.send_error(Opcode::ArchiveEnd, stream_id, 5, msg),
            Err(_) => writer.send_error(Opcode::ArchiveEnd, stream_id, 5, "unpack worker panicked"),
        },
        None => writer.send_error(Opcode::ArchiveEnd, stream_id, 5, "missing unpack worker"),
    }
}

struct ChunkFrameWriter {
    stream_id: u64,
    writer: Arc<FrameWriter>,
    buf: Vec<u8>,
    bytes_sent: u64,
}

impl ChunkFrameWriter {
    fn new(stream_id: u64, writer: Arc<FrameWriter>) -> Self {
        Self {
            stream_id,
            writer,
            buf: Vec::with_capacity(MAX_OUTPUT_CHUNK),
            bytes_sent: 0,
        }
    }

    fn flush_chunk(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        self.writer
            .send_stream(Opcode::ArchiveChunk, self.stream_id, &self.buf)?;
        self.bytes_sent += self.buf.len() as u64;
        self.buf.clear();
        Ok(())
    }
}

impl Write for ChunkFrameWriter {
    fn write(&mut self, mut src: &[u8]) -> io::Result<usize> {
        let total = src.len();
        while !src.is_empty() {
            let space = MAX_OUTPUT_CHUNK - self.buf.len();
            let take = space.min(src.len());
            self.buf.extend_from_slice(&src[..take]);
            src = &src[take..];
            if self.buf.len() >= MAX_OUTPUT_CHUNK {
                self.flush_chunk()?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_chunk()
    }
}

fn handle_archive_get(stream_id: u64, payload: &[u8], writer: &Arc<FrameWriter>) {
    let req = match decode_json::<ArchiveGetRequest>(payload) {
        Ok(r) => r,
        Err(e) => {
            writer.send_error(Opcode::ArchiveGet, stream_id, 22, e.to_string());
            return;
        }
    };
    let path_buf = platform::map_guest_path(&req.path);
    let meta = match fs::symlink_metadata(&path_buf) {
        Ok(m) => m,
        Err(e) => {
            writer.send_error(
                Opcode::ArchiveGet,
                stream_id,
                e.raw_os_error().unwrap_or(2),
                format!("cannot access {}: {e}", path_buf.display()),
            );
            return;
        }
    };
    if writer
        .send_response(Opcode::ArchiveGet, stream_id, &[])
        .is_err()
    {
        return;
    }

    let is_dir = meta.is_dir();
    let compression = req.compression;
    let w = Arc::clone(writer);
    thread::spawn(move || {
        let mut sink = ChunkFrameWriter::new(stream_id, Arc::clone(&w));
        let res = match compression {
            ArchiveCompression::None => write_tar_to(&mut sink, &path_buf, is_dir),
            ArchiveCompression::Gzip => {
                let mut gz = GzEncoder::new(&mut sink, Compression::fast());
                let inner = write_tar_to(&mut gz, &path_buf, is_dir);
                let finish = gz.finish().map_err(|e| e.to_string());
                inner.and(finish).map(|_| ())
            }
        };
        if let Err(msg) = res {
            w.send_error(Opcode::ArchiveEnd, stream_id, 5, msg);
            return;
        }
        if let Err(e) = sink.flush() {
            w.send_error(Opcode::ArchiveEnd, stream_id, 5, e.to_string());
            return;
        }
        let end = ArchiveGetEndResponse {
            bytes_sent: sink.bytes_sent,
        };
        let _ = w.send_json_response(Opcode::ArchiveEnd, stream_id, &end);
    });
}

fn write_tar_to<W: Write>(sink: &mut W, path: &Path, is_dir: bool) -> Result<(), String> {
    let mut builder = tar::Builder::new(sink);
    builder.follow_symlinks(false);
    if is_dir {
        builder
            .append_dir_all(".", path)
            .map_err(|e| format!("failed to archive directory {}: {e}", path.display()))?;
    } else {
        let name = path
            .file_name()
            .ok_or_else(|| format!("path {} has no file name", path.display()))?;
        let mut f =
            File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
        builder
            .append_file(name, &mut f)
            .map_err(|e| format!("failed to archive file {}: {e}", path.display()))?;
    }
    builder
        .finish()
        .map_err(|e| format!("failed to finalize tar archive: {e}"))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use oskit_proto::{GuestBindMountSpec, InitInstanceResponse, OpendirResp};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    #[test]
    fn dir_sync_reverse_rpc_pumps_concurrently_on_shared_channel() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp")
            .join(format!("agent-rpc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let (mut host_sock, guest_sock) = UnixStream::pair().unwrap();
        host_sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let guest_writer = guest_sock.try_clone().unwrap();
        let transport = Transport::from_halves(Box::new(guest_sock), Box::new(guest_writer));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let srv_handle = thread::spawn(move || {
            let _ = serve_connection(transport, Arc::new(AgentState::new()), &stop_srv);
        });

        let init_req = InitInstanceRequest {
            entropy_seed: [7u8; 32],
            bind_mounts: vec![GuestBindMountSpec {
                vol_id: 0,
                target: root.join("mnt").to_string_lossy().into_owned(),
                read_only: false,
            }],
            ..Default::default()
        };
        let payload = encode_json(&init_req).unwrap();
        write_frame_sync(
            &mut host_sock,
            &FrameHeader::request(Opcode::InitInstance, 1, payload.len() as u32, 0),
            &payload,
        )
        .unwrap();

        // Drain any reverse-RPC frames sent during InitInstance before reading its reply.
        let init_resp: InitInstanceResponse = loop {
            let (hdr, body) = read_frame_sync(&mut host_sock).unwrap();
            if hdr.is_response() && hdr.opcode == Opcode::InitInstance {
                break decode_json(&body).unwrap();
            }
            let reply = if hdr.opcode == Opcode::Opendir {
                OpendirResp { dh: 1 }.encode().to_vec()
            } else {
                Vec::new()
            };
            write_frame_sync(
                &mut host_sock,
                &FrameHeader::response(hdr.opcode, hdr.stream_id, reply.len() as u32, 0),
                &reply,
            )
            .unwrap();
        };
        let _ = init_resp;

        write_frame_sync(
            &mut host_sock,
            &FrameHeader::request(Opcode::Shutdown, 2, 0, 0),
            &[],
        )
        .unwrap();
        let _ = read_frame_sync(&mut host_sock);
        drop(host_sock);
        srv_handle.join().unwrap();
        let _ = fs::remove_dir_all(&root);
    }
}
