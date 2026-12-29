use std::collections::HashMap;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use oskit_proto::{
    ArchiveCompression, ArchiveGetEndResponse, ArchiveGetRequest, ArchivePutBeginRequest,
    ArchivePutEndResponse, BatchCreateWriteCloseReq, BatchCreateWriteCloseResp,
    BatchCreateWriteCloseResult, BatchOpendirItem, BatchOpendirReq, BatchOpendirResp,
    BatchReleaseReq, BatchReleaseResp, BatchUnlinkReq, BatchUnlinkResp, BatchWriteCloseReq,
    CopyFileRangeReq, CopyFileRangeResp, DirEntryPlus, ErrorResponse, ExecStartRequest,
    ExecStartResponse, ExitStatus, FileKind as ProtoFileKind, FlushReq, FrameHeader, FsyncReq,
    GetattrReq, HelloRequest, HelloResponse, INPUT_WINDOW, InitInstanceRequest,
    InitInstanceResponse, InputConsumed, LinkReq, LookupReq, MAX_OUTPUT_CHUNK, MkdirReq, NodeTarget,
    OPENDIR_INITIAL_BUDGET, Opcode, OpenReq, OpenResp, OpendirReq, OpendirResp, PROTO_O_ACCMODE,
    PROTO_O_APPEND, PROTO_O_CREAT, PROTO_O_EXCL, PROTO_O_NOFOLLOW, PROTO_O_RDWR, PROTO_O_TRUNC,
    PROTO_O_WRONLY, PROTOCOL_VERSION, PrepareSnapshotResponse, ProtoError, ReadReq,
    ReaddirPlusReq, ReaddirPlusResp, ReadlinkReq, ReadlinkResp, ReleaseReq, ReleasedirReq,
    RenameReq, ResizePty, RmdirReq, SETATTR_ATIME, SETATTR_MODE, SETATTR_MTIME, SETATTR_SIZE,
    SetattrReq, ShutdownRequest, SignalRequest, StatAttr, StatFsInfo, StatfsReq, SymlinkReq,
    SyncFsResponse, TrimFsRequest, TrimFsResponse, UnlinkReq, WRITE_CLOSE_DATASYNC,
    WRITE_CLOSE_FSYNC, WRITE_CLOSE_HAS_DATA, WriteCloseHeader, WriteCloseResp, WriteReq, WriteResp,
    decode_json, encode_json, read_frame_async, write_frame_async,
};
use oskit_store::{
    BatchCreateWriteItem, BatchWriteItem, FileAttr, FileKind as StoreFileKind, HostFsServer,
    OpenFlags, SetAttrReq as StoreSetAttrReq, StoreError,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot};
use tracing::trace;

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("agent I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("agent protocol error: {0}")]
    Proto(#[from] ProtoError),

    #[error("guest agent remote error on {opcode:?} (code {code}): {message}")]
    Remote {
        opcode: Opcode,
        code: i32,
        message: String,
    },

    #[error("agent connection timed out: {0}")]
    Timeout(String),

    #[error("agent connection closed: {0}")]
    Disconnected(String),
}

/// Sliding credit window (`INPUT_WINDOW = 4 MiB`) enforcing flow-control backpressure
/// for `OP_STDIN` and `OP_ARCHIVE_CHUNK` streams until `OP_INPUT_CONSUMED` frames arrive.
struct CreditWindow {
    available: AtomicUsize,
    closed: AtomicBool,
    notify: Notify,
}

impl CreditWindow {
    fn new(initial: usize) -> Self {
        Self {
            available: AtomicUsize::new(initial),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn replenish(&self, bytes: usize) {
        self.available.fetch_add(bytes, Ordering::AcqRel);
        self.notify.notify_waiters();
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    async fn acquire(&self, max_want: usize) -> Result<usize, AgentError> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(AgentError::Disconnected(
                    "stream closed while waiting for credit window".to_string(),
                ));
            }
            let notified = self.notify.notified();
            let cur = self.available.load(Ordering::Acquire);
            if cur > 0 {
                let take = cur.min(max_want);
                if self
                    .available
                    .compare_exchange_weak(cur, cur - take, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Ok(take);
                }
                continue;
            }
            notified.await;
        }
    }

    fn available_bytes(&self) -> usize {
        self.available.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecOutput {
    Stdout(Bytes),
    Stderr(Bytes),
}

struct ExecSessionEntry {
    output_tx: mpsc::UnboundedSender<ExecOutput>,
    exit_tx: oneshot::Sender<Result<ExitStatus, AgentError>>,
}

enum ArchiveGetEvent {
    Chunk(Bytes),
    End(Result<ArchiveGetEndResponse, AgentError>),
}

type BoxAsyncWriter = Box<dyn AsyncWrite + Unpin + Send>;
type RpcReply = Result<(FrameHeader, Bytes), AgentError>;

struct MultiplexState {
    closed: AtomicBool,
    pending_rpcs: Mutex<HashMap<u64, oneshot::Sender<RpcReply>>>,
    exec_sessions: Mutex<HashMap<u64, ExecSessionEntry>>,
    credit_windows: Mutex<HashMap<u64, Arc<CreditWindow>>>,
    archive_gets: Mutex<HashMap<u64, mpsc::UnboundedSender<ArchiveGetEvent>>>,
    fs_servers: RwLock<HashMap<u32, Arc<HostFsServer>>>,
}

impl MultiplexState {
    fn new(initial_fs: HashMap<u32, Arc<HostFsServer>>) -> Self {
        Self {
            closed: AtomicBool::new(false),
            pending_rpcs: Mutex::new(HashMap::new()),
            exec_sessions: Mutex::new(HashMap::new()),
            credit_windows: Mutex::new(HashMap::new()),
            archive_gets: Mutex::new(HashMap::new()),
            fs_servers: RwLock::new(initial_fs),
        }
    }

    fn fail_all(&self, reason: &str) {
        self.closed.store(true, Ordering::Release);
        {
            let mut rpcs = self.pending_rpcs.lock().unwrap_or_else(|e| e.into_inner());
            for (_, tx) in rpcs.drain() {
                let _ = tx.send(Err(AgentError::Disconnected(reason.to_string())));
            }
        }
        {
            let mut credits = self
                .credit_windows
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (_, win) in credits.drain() {
                win.close();
            }
        }
        {
            let mut execs = self.exec_sessions.lock().unwrap_or_else(|e| e.into_inner());
            for (_, entry) in execs.drain() {
                drop(entry.output_tx);
                let _ = entry
                    .exit_tx
                    .send(Err(AgentError::Disconnected(reason.to_string())));
            }
        }
        {
            let mut archs = self.archive_gets.lock().unwrap_or_else(|e| e.into_inner());
            for (_, tx) in archs.drain() {
                let _ = tx.send(ArchiveGetEvent::End(Err(AgentError::Disconnected(
                    reason.to_string(),
                ))));
            }
        }
    }
}

/// Active multiplexed `OP_EXEC_START` session handle.
///
/// - `stdin_tx`: Pushing byte chunks automatically enforces the 4 MiB `INPUT_WINDOW` sliding
///   credit window against `OP_INPUT_CONSUMED` frames. Dropping `stdin_tx` (or calling
///   [`ExecHandle::close_stdin`]) sends `OP_CLOSE_STDIN`.
/// - `output_rx`: Receives separated `ExecOutput::Stdout` and `ExecOutput::Stderr` frames.
pub struct ExecHandle {
    pub stream_id: u64,
    pub pid: u32,
    pub stdin_tx: Option<mpsc::Sender<Vec<u8>>>,
    pub output_rx: mpsc::UnboundedReceiver<ExecOutput>,
    exit_rx: Option<oneshot::Receiver<Result<ExitStatus, AgentError>>>,
    credit: Option<Arc<CreditWindow>>,
    writer: Arc<AsyncMutex<BoxAsyncWriter>>,
    state: Arc<MultiplexState>,
}

impl ExecHandle {
    pub fn available_stdin_credit(&self) -> usize {
        self.credit
            .as_ref()
            .map(|c| c.available_bytes())
            .unwrap_or(0)
    }

    pub async fn write_stdin(&self, data: impl Into<Vec<u8>>) -> Result<(), AgentError> {
        let tx = self.stdin_tx.as_ref().ok_or_else(|| {
            AgentError::Disconnected("stdin was not enabled or already closed".to_string())
        })?;
        tx.send(data.into())
            .await
            .map_err(|_| AgentError::Disconnected("stdin pump stopped".to_string()))
    }

    pub fn close_stdin(&mut self) {
        self.stdin_tx.take();
    }

    pub async fn resize_pty(&self, cols: u16, rows: u16) -> Result<(), AgentError> {
        if self.state.closed.load(Ordering::Acquire) {
            return Err(AgentError::Disconnected("agent closed".to_string()));
        }
        let payload = ResizePty { cols, rows }.encode();
        let hdr = FrameHeader::request(
            Opcode::ResizePty,
            self.stream_id,
            payload.len() as u32,
            0,
        );
        send_raw_frame(&self.writer, &hdr, &payload).await
    }

    pub async fn send_signal(&self, signal: i32) -> Result<(), AgentError> {
        if self.state.closed.load(Ordering::Acquire) {
            return Err(AgentError::Disconnected("agent closed".to_string()));
        }
        let payload = SignalRequest { signal }.encode();
        let hdr = FrameHeader::request(Opcode::Signal, self.stream_id, payload.len() as u32, 0);
        send_raw_frame(&self.writer, &hdr, &payload).await
    }

    pub async fn wait(&mut self) -> Result<ExitStatus, AgentError> {
        // Close stdin sender if still open unless caller wants to keep it? Note: do NOT force-drop
        // `stdin_tx` if process exits on its own; just await `exit_rx`.
        let rx = self.exit_rx.take().ok_or_else(|| {
            AgentError::Disconnected("ExecHandle::wait already consumed".to_string())
        })?;
        rx.await
            .map_err(|_| AgentError::Disconnected("exec exit channel dropped".to_string()))?
    }
}

/// Asynchronous multiplexed host-to-guest agent connector (`0x01..=0x1F` control plane +
/// bidirectional `0x20..=0x4F` L3 `oskit-fs` server bridge).
pub struct AgentClient {
    hello: HelloResponse,
    next_stream_id: AtomicU64,
    writer: Arc<AsyncMutex<BoxAsyncWriter>>,
    state: Arc<MultiplexState>,
}

impl std::fmt::Debug for AgentClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentClient")
            .field("hello", &self.hello)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl AgentClient {
    /// Connects to a QEMU `virtserialport` Unix domain socket (retrying socket connect + `OP_HELLO`
    /// until the guest `oskit-agent` opens `/dev/virtio-ports/org.oskit.agent.0`).
    #[cfg(unix)]
    pub async fn connect_unix(
        path: &Path,
        fs_servers: HashMap<u32, Arc<HostFsServer>>,
        timeout: Duration,
    ) -> Result<Self, AgentError> {
        let (_dir_guard, connect_path) = crate::qmp::shorten_unix_socket_path(path)?;
        let start = Instant::now();
        let stream = loop {
            match UnixStream::connect(&connect_path).await {
                Ok(s) => break s,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    if start.elapsed() >= timeout {
                        return Err(AgentError::Timeout(format!(
                            "connecting to agent Unix socket {} timed out: {e}",
                            path.display()
                        )));
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(e) => return Err(AgentError::Io(e)),
            }
        };
        let remaining = timeout
            .saturating_sub(start.elapsed())
            .max(Duration::from_millis(100));
        let (rd, wr) = stream.into_split();
        Self::from_io(rd, wr, fs_servers, remaining).await
    }

    /// Accepts an incoming connection from `oskit-agent --unix-socket <path>` and performs `OP_HELLO`.
    #[cfg(unix)]
    pub async fn accept_unix(
        listener: &UnixListener,
        fs_servers: HashMap<u32, Arc<HostFsServer>>,
        timeout: Duration,
    ) -> Result<Self, AgentError> {
        let start = Instant::now();
        let (stream, _) = tokio::time::timeout(timeout, listener.accept())
            .await
            .map_err(|_| AgentError::Timeout("accept_unix timed out".to_string()))??;
        let remaining = timeout
            .saturating_sub(start.elapsed())
            .max(Duration::from_millis(100));
        let (rd, wr) = stream.into_split();
        Self::from_io(rd, wr, fs_servers, remaining).await
    }

    /// Connects to a TCP agent endpoint (e.g. Windows QEMU `-chardev socket` loopback).
    pub async fn connect_tcp(
        addr: SocketAddr,
        fs_servers: HashMap<u32, Arc<HostFsServer>>,
        timeout: Duration,
    ) -> Result<Self, AgentError> {
        let start = Instant::now();
        let stream = loop {
            match TcpStream::connect(addr).await {
                Ok(s) => break s,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if start.elapsed() >= timeout {
                        return Err(AgentError::Timeout(format!(
                            "connecting to agent TCP {addr} timed out: {e}"
                        )));
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(e) => return Err(AgentError::Io(e)),
            }
        };
        let _ = stream.set_nodelay(true);
        let remaining = timeout
            .saturating_sub(start.elapsed())
            .max(Duration::from_millis(100));
        let (rd, wr) = stream.into_split();
        Self::from_io(rd, wr, fs_servers, remaining).await
    }

    /// Accepts an incoming TCP connection from `oskit-agent --tcp <addr>`.
    pub async fn accept_tcp(
        listener: &TcpListener,
        fs_servers: HashMap<u32, Arc<HostFsServer>>,
        timeout: Duration,
    ) -> Result<Self, AgentError> {
        let start = Instant::now();
        let (stream, _) = tokio::time::timeout(timeout, listener.accept())
            .await
            .map_err(|_| AgentError::Timeout("accept_tcp timed out".to_string()))??;
        let _ = stream.set_nodelay(true);
        let remaining = timeout
            .saturating_sub(start.elapsed())
            .max(Duration::from_millis(100));
        let (rd, wr) = stream.into_split();
        Self::from_io(rd, wr, fs_servers, remaining).await
    }

    /// Connects to a Linux `AF_VSOCK` guest `(cid, port)`.
    #[cfg(target_os = "linux")]
    pub async fn connect_vsock(
        cid: u32,
        port: u32,
        fs_servers: HashMap<u32, Arc<HostFsServer>>,
        timeout: Duration,
    ) -> Result<Self, AgentError> {
        use std::os::fd::FromRawFd;
        let start = Instant::now();
        let std_stream = loop {
            match tokio::task::spawn_blocking(move || connect_linux_vsock_blocking(cid, port)).await
            {
                Ok(Ok(fd)) => {
                    // SAFETY: `fd` is a connected `SOCK_STREAM` owned exclusively here.
                    let s = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
                    s.set_nonblocking(true)?;
                    break s;
                }
                Ok(Err(e)) => {
                    if start.elapsed() >= timeout {
                        return Err(AgentError::Timeout(format!(
                            "AF_VSOCK connect(cid={cid}, port={port}) timed out: {e}"
                        )));
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => {
                    return Err(AgentError::Io(std::io::Error::other(e.to_string())));
                }
            }
        };
        let stream = UnixStream::from_std(std_stream)?;
        let remaining = timeout
            .saturating_sub(start.elapsed())
            .max(Duration::from_millis(100));
        let (rd, wr) = stream.into_split();
        Self::from_io(rd, wr, fs_servers, remaining).await
    }

    /// Generic constructor over any split `AsyncRead` + `AsyncWrite` transport.
    pub async fn from_io<R, W>(
        reader: R,
        writer: W,
        fs_servers: HashMap<u32, Arc<HostFsServer>>,
        handshake_timeout: Duration,
    ) -> Result<Self, AgentError>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let writer: Arc<AsyncMutex<BoxAsyncWriter>> = Arc::new(AsyncMutex::new(Box::new(writer)));
        let state = Arc::new(MultiplexState::new(fs_servers));

        let reader_state = Arc::clone(&state);
        let reader_writer = Arc::clone(&writer);
        tokio::spawn(async move {
            run_agent_reader(reader, reader_writer, reader_state).await;
        });

        let next_stream_id = AtomicU64::new(1);
        let hello = perform_hello_handshake(
            &writer,
            &state,
            &next_stream_id,
            handshake_timeout,
        )
        .await?;

        Ok(Self {
            hello,
            next_stream_id,
            writer,
            state,
        })
    }

    pub fn guest_info(&self) -> &HelloResponse {
        &self.hello
    }

    pub fn is_closed(&self) -> bool {
        self.state.closed.load(Ordering::Acquire)
    }

    pub fn bind_fs_server(&self, vol_id: u32, server: Arc<HostFsServer>) {
        if let Ok(mut map) = self.state.fs_servers.write() {
            map.insert(vol_id, server);
        }
    }

    pub fn unbind_fs_server(&self, vol_id: u32) -> Option<Arc<HostFsServer>> {
        self.state
            .fs_servers
            .write()
            .ok()
            .and_then(|mut m| m.remove(&vol_id))
    }

    fn alloc_stream_id(&self) -> u64 {
        self.next_stream_id.fetch_add(1, Ordering::Relaxed)
    }

    async fn call_raw(
        &self,
        opcode: Opcode,
        payload: &[u8],
    ) -> Result<(FrameHeader, Bytes), AgentError> {
        call_raw_inner(&self.writer, &self.state, self.alloc_stream_id(), opcode, payload).await
    }

    pub async fn ping(&self) -> Result<Duration, AgentError> {
        let start = Instant::now();
        let nonce = 0x4F53_4B49_545F_5049u64.to_le_bytes();
        let (_, echoed) = self.call_raw(Opcode::Ping, &nonce).await?;
        if echoed.as_ref() != nonce {
            return Err(AgentError::Proto(ProtoError::MalformedPayload(
                "OP_PING payload echo mismatch",
            )));
        }
        Ok(start.elapsed())
    }

    pub async fn init_instance(
        &self,
        req: &InitInstanceRequest,
    ) -> Result<InitInstanceResponse, AgentError> {
        let payload = encode_json(req)?;
        let (_, resp) = self.call_raw(Opcode::InitInstance, &payload).await?;
        Ok(decode_json(&resp)?)
    }

    pub async fn prepare_snapshot(&self) -> Result<PrepareSnapshotResponse, AgentError> {
        let (_, resp) = self.call_raw(Opcode::PrepareSnapshot, &[]).await?;
        if resp.is_empty() {
            Ok(PrepareSnapshotResponse {
                synced: true,
                note: None,
            })
        } else {
            Ok(decode_json(&resp)?)
        }
    }

    pub async fn sync_fs(&self) -> Result<SyncFsResponse, AgentError> {
        let (_, resp) = self.call_raw(Opcode::SyncFs, &[]).await?;
        Ok(decode_json(&resp)?)
    }

    pub async fn trim_fs(&self, mount_points: Vec<String>) -> Result<TrimFsResponse, AgentError> {
        let req = TrimFsRequest {
            paths: mount_points,
        };
        let payload = encode_json(&req)?;
        let (_, resp) = self.call_raw(Opcode::TrimFs, &payload).await?;
        Ok(decode_json(&resp)?)
    }

    pub async fn shutdown(&self, reboot: bool) -> Result<(), AgentError> {
        self.shutdown_with_opts(reboot, false).await
    }

    pub async fn shutdown_with_opts(&self, reboot: bool, force: bool) -> Result<(), AgentError> {
        let payload = encode_json(&ShutdownRequest { reboot, force })?;
        match self.call_raw(Opcode::Shutdown, &payload).await {
            Ok(_) | Err(AgentError::Disconnected(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Spawns a concurrent command/PTY stream inside the guest with a 4 MiB credit-controlled
    /// `stdin_tx`, separated `Stdout`/`Stderr` `output_rx`, `resize_pty`, `send_signal`, and `wait`.
    pub async fn exec_start(&self, req: &ExecStartRequest) -> Result<ExecHandle, AgentError> {
        if self.is_closed() {
            return Err(AgentError::Disconnected("agent closed".to_string()));
        }
        let stream_id = self.alloc_stream_id();
        let payload = encode_json(req)?;

        let (output_tx, output_rx) = mpsc::unbounded_channel();
        let (exit_tx, exit_rx) = oneshot::channel();
        let credit = req.stdin.then(|| Arc::new(CreditWindow::new(INPUT_WINDOW)));

        {
            let mut execs = self
                .state
                .exec_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            execs.insert(
                stream_id,
                ExecSessionEntry {
                    output_tx,
                    exit_tx,
                },
            );
        }
        if let Some(ref win) = credit {
            let mut credits = self
                .state
                .credit_windows
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            credits.insert(stream_id, Arc::clone(win));
        }

        let start_res =
            call_raw_inner(&self.writer, &self.state, stream_id, Opcode::ExecStart, &payload).await;
        let (_, resp_bytes) = match start_res {
            Ok(ok) => ok,
            Err(err) => {
                self.state
                    .exec_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&stream_id);
                self.state
                    .credit_windows
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&stream_id);
                return Err(err);
            }
        };
        let started: ExecStartResponse = decode_json(&resp_bytes)?;

        let stdin_tx = if let Some(ref win) = credit {
            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
            let pump_credit = Arc::clone(win);
            let pump_writer = Arc::clone(&self.writer);
            let pump_state = Arc::clone(&self.state);
            tokio::spawn(async move {
                while let Some(buf) = rx.recv().await {
                    let mut offset = 0;
                    while offset < buf.len() {
                        let rem = buf.len() - offset;
                        let cap = rem.min(MAX_OUTPUT_CHUNK);
                        let Ok(granted) = pump_credit.acquire(cap).await else {
                            return;
                        };
                        let slice = &buf[offset..offset + granted];
                        let hdr =
                            FrameHeader::request(Opcode::Stdin, stream_id, slice.len() as u32, 0);
                        if send_raw_frame(&pump_writer, &hdr, slice).await.is_err() {
                            return;
                        }
                        offset += granted;
                    }
                }
                if !pump_state.closed.load(Ordering::Acquire) {
                    let hdr = FrameHeader::request(Opcode::CloseStdin, stream_id, 0, 0);
                    let _ = send_raw_frame(&pump_writer, &hdr, &[]).await;
                }
            });
            Some(tx)
        } else {
            None
        };

        Ok(ExecHandle {
            stream_id,
            pid: started.pid,
            stdin_tx,
            output_rx,
            exit_rx: Some(exit_rx),
            credit,
            writer: Arc::clone(&self.writer),
            state: Arc::clone(&self.state),
        })
    }

    /// Streams a `tar` or `tar.gz` archive into `dst_path` inside the guest (`docker cp` PUT),
    /// obeying the 4 MiB sliding credit window.
    pub async fn put_archive<R>(
        &self,
        dst_path: &str,
        compression: ArchiveCompression,
        mut reader: R,
    ) -> Result<ArchivePutEndResponse, AgentError>
    where
        R: AsyncRead + Unpin,
    {
        let stream_id = self.alloc_stream_id();
        let credit = Arc::new(CreditWindow::new(INPUT_WINDOW));
        {
            let mut credits = self
                .state
                .credit_windows
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            credits.insert(stream_id, Arc::clone(&credit));
        }

        let begin_req = ArchivePutBeginRequest {
            path: dst_path.to_string(),
            compression,
            no_overwrite_dir_non_dir: false,
        };
        let begin_payload = encode_json(&begin_req)?;
        if let Err(err) = call_raw_inner(
            &self.writer,
            &self.state,
            stream_id,
            Opcode::ArchivePutBegin,
            &begin_payload,
        )
        .await
        {
            self.state
                .credit_windows
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&stream_id);
            return Err(err);
        }

        let mut buf = vec![0u8; MAX_OUTPUT_CHUNK];
        let stream_res: Result<(), AgentError> = async {
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let mut offset = 0;
                while offset < n {
                    let granted = credit.acquire(n - offset).await?;
                    let slice = &buf[offset..offset + granted];
                    let hdr = FrameHeader::request(
                        Opcode::ArchiveChunk,
                        stream_id,
                        slice.len() as u32,
                        0,
                    );
                    send_raw_frame(&self.writer, &hdr, slice).await?;
                    offset += granted;
                }
            }
            Ok(())
        }
        .await;

        self.state
            .credit_windows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&stream_id);

        stream_res?;

        let (_, end_resp) =
            call_raw_inner(&self.writer, &self.state, stream_id, Opcode::ArchiveEnd, &[]).await?;
        Ok(decode_json(&end_resp)?)
    }

    /// Streams a tar archive of `src_path` from the guest into `writer` (`docker cp` GET).
    pub async fn get_archive<W>(
        &self,
        src_path: &str,
        writer: W,
    ) -> Result<ArchiveGetEndResponse, AgentError>
    where
        W: AsyncWrite + Unpin,
    {
        self.get_archive_with_compression(src_path, ArchiveCompression::None, writer)
            .await
    }

    pub async fn get_archive_with_compression<W>(
        &self,
        src_path: &str,
        compression: ArchiveCompression,
        mut writer: W,
    ) -> Result<ArchiveGetEndResponse, AgentError>
    where
        W: AsyncWrite + Unpin,
    {
        let stream_id = self.alloc_stream_id();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut map = self
                .state
                .archive_gets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.insert(stream_id, tx);
        }

        let req_payload = encode_json(&ArchiveGetRequest {
            path: src_path.to_string(),
            compression,
        })?;
        if let Err(err) = call_raw_inner(
            &self.writer,
            &self.state,
            stream_id,
            Opcode::ArchiveGet,
            &req_payload,
        )
        .await
        {
            self.state
                .archive_gets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&stream_id);
            return Err(err);
        }

        while let Some(ev) = rx.recv().await {
            match ev {
                ArchiveGetEvent::Chunk(bytes) => {
                    writer.write_all(&bytes).await?;
                }
                ArchiveGetEvent::End(res) => {
                    writer.flush().await?;
                    return res;
                }
            }
        }

        Err(AgentError::Disconnected(
            "archive stream ended without OP_ARCHIVE_END".to_string(),
        ))
    }
}

async fn perform_hello_handshake(
    writer: &Arc<AsyncMutex<BoxAsyncWriter>>,
    state: &Arc<MultiplexState>,
    next_stream_id: &AtomicU64,
    timeout: Duration,
) -> Result<HelloResponse, AgentError> {
    let req = HelloRequest {
        host_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        protocol_version: Some(PROTOCOL_VERSION),
    };
    let payload = encode_json(&req)?;
    let start = Instant::now();

    let mut retry_ms = 8u64;
    loop {
        if state.closed.load(Ordering::Acquire) {
            return Err(AgentError::Disconnected(
                "agent transport closed before OP_HELLO handshake".to_string(),
            ));
        }
        let stream_id = next_stream_id.fetch_add(1, Ordering::Relaxed);
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(AgentError::Timeout(format!(
                "OP_HELLO handshake timed out after {timeout:?}"
            )));
        }
        // Retry quickly (8ms -> 16ms -> 30ms) so SharedRam warm restores handshake immediately after `cont`.
        let attempt_wait = left.min(Duration::from_millis(retry_ms));
        retry_ms = (retry_ms * 2).min(30);
        match tokio::time::timeout(
            attempt_wait,
            call_raw_inner(writer, state, stream_id, Opcode::Hello, &payload),
        )
        .await
        {
            Ok(Ok((_, resp_bytes))) => return Ok(decode_json(&resp_bytes)?),
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                state
                    .pending_rpcs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&stream_id);
            }
        }
    }
}

async fn call_raw_inner(
    writer: &Arc<AsyncMutex<BoxAsyncWriter>>,
    state: &Arc<MultiplexState>,
    stream_id: u64,
    opcode: Opcode,
    payload: &[u8],
) -> Result<(FrameHeader, Bytes), AgentError> {
    if state.closed.load(Ordering::Acquire) {
        return Err(AgentError::Disconnected("agent closed".to_string()));
    }
    let (tx, rx) = oneshot::channel();
    {
        let mut map = state.pending_rpcs.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed.load(Ordering::Acquire) {
            return Err(AgentError::Disconnected("agent closed".to_string()));
        }
        map.insert(stream_id, tx);
    }

    let hdr = FrameHeader::request(opcode, stream_id, payload.len() as u32, 0);
    if let Err(err) = send_raw_frame(writer, &hdr, payload).await {
        state
            .pending_rpcs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&stream_id);
        return Err(err);
    }

    rx.await
        .map_err(|_| AgentError::Disconnected("RPC response channel dropped".to_string()))?
}

async fn send_raw_frame(
    writer: &Arc<AsyncMutex<BoxAsyncWriter>>,
    header: &FrameHeader,
    payload: &[u8],
) -> Result<(), AgentError> {
    let mut guard = writer.lock().await;
    write_frame_async(&mut *guard, header, payload).await?;
    guard.flush().await?;
    Ok(())
}

async fn run_agent_reader<R: AsyncRead + Unpin>(
    mut reader: R,
    writer: Arc<AsyncMutex<BoxAsyncWriter>>,
    state: Arc<MultiplexState>,
) {
    let disconnect_reason = loop {
        let (hdr, payload) = match read_frame_async(&mut reader).await {
            Ok(pair) => pair,
            Err(ProtoError::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                break "EOF".to_string();
            }
            Err(e) => break format!("frame read error: {e}"),
        };

        trace!(
            opcode = hdr.opcode.name(),
            stream_id = hdr.stream_id,
            flags = hdr.flags,
            len = hdr.payload_len,
            "received agent frame"
        );

        // 1. Bidirectional L3 `oskit-fs` request bridge (`0x20..=0x4F`).
        if !hdr.is_response() && hdr.opcode.is_fs() {
            let fs_state = Arc::clone(&state);
            let fs_writer = Arc::clone(&writer);
            tokio::spawn(async move {
                let res = tokio::task::spawn_blocking(move || {
                    dispatch_fs_request(hdr, &payload, &fs_state.fs_servers)
                })
                .await;
                if let Ok((resp_hdr, resp_payload)) = res {
                    let _ = send_raw_frame(&fs_writer, &resp_hdr, &resp_payload).await;
                }
            });
            continue;
        }

        // 2. Response frames (`FLAG_RESPONSE`).
        if hdr.is_response() {
            // Check if this is an `OP_ARCHIVE_END` belonging to an active `get_archive` stream.
            if hdr.opcode == Opcode::ArchiveEnd {
                let maybe_arch = state
                    .archive_gets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&hdr.stream_id);
                if let Some(tx) = maybe_arch {
                    let end_res = if hdr.is_error() {
                        Err(decode_remote_error(hdr, &payload))
                    } else {
                        decode_json::<ArchiveGetEndResponse>(&payload).map_err(AgentError::Proto)
                    };
                    let _ = tx.send(ArchiveGetEvent::End(end_res));
                    continue;
                }
            }

            let maybe_waiter = state
                .pending_rpcs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&hdr.stream_id);
            if let Some(tx) = maybe_waiter {
                if hdr.is_error() {
                    let _ = tx.send(Err(decode_remote_error(hdr, &payload)));
                } else {
                    let _ = tx.send(Ok((hdr, payload)));
                }
            }
            continue;
        }

        // 3. Guest-initiated control stream frames (`Stdout`, `Stderr`, `InputConsumed`, `Exit`, `ArchiveChunk`, `Ping`).
        match hdr.opcode {
            Opcode::Stdout => {
                if let Some(entry) = state
                    .exec_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&hdr.stream_id)
                {
                    let _ = entry.output_tx.send(ExecOutput::Stdout(payload));
                }
            }
            Opcode::Stderr => {
                if let Some(entry) = state
                    .exec_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&hdr.stream_id)
                {
                    let _ = entry.output_tx.send(ExecOutput::Stderr(payload));
                }
            }
            Opcode::InputConsumed => {
                if let Ok(ic) = InputConsumed::decode(&payload)
                    && let Some(win) = state
                        .credit_windows
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&hdr.stream_id)
                        .cloned()
                {
                    win.replenish(ic.bytes as usize);
                }
            }
            Opcode::Exit => {
                if let Some(win) = state
                    .credit_windows
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&hdr.stream_id)
                {
                    win.close();
                }
                if let Some(entry) = state
                    .exec_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&hdr.stream_id)
                {
                    drop(entry.output_tx);
                    let status_res = decode_json::<ExitStatus>(&payload).map_err(AgentError::Proto);
                    let _ = entry.exit_tx.send(status_res);
                }
            }
            Opcode::ArchiveChunk => {
                if let Some(tx) = state
                    .archive_gets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&hdr.stream_id)
                {
                    let _ = tx.send(ArchiveGetEvent::Chunk(payload));
                }
            }
            Opcode::Ping => {
                let pong = FrameHeader::response(Opcode::Ping, hdr.stream_id, hdr.payload_len, 0);
                let w = Arc::clone(&writer);
                tokio::spawn(async move {
                    let _ = send_raw_frame(&w, &pong, &payload).await;
                });
            }
            _ => {}
        }
    };

    state.fail_all(&disconnect_reason);
}

fn decode_remote_error(hdr: FrameHeader, payload: &[u8]) -> AgentError {
    if !payload.is_empty()
        && let Ok(err_resp) = decode_json::<ErrorResponse>(payload)
    {
        return AgentError::Remote {
            opcode: hdr.opcode,
            code: err_resp.code,
            message: err_resp.message,
        };
    }
    AgentError::Remote {
        opcode: hdr.opcode,
        code: hdr.status,
        message: format!("remote error status {}", hdr.status),
    }
}

#[cfg(target_os = "linux")]
fn connect_linux_vsock_blocking(cid: u32, port: u32) -> std::io::Result<std::os::fd::RawFd> {
    #[repr(C)]
    struct SockaddrVm {
        svm_family: u16,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_flags: u8,
        svm_zero: [u8; 3],
    }

    let fd = unsafe {
        libc::socket(
            libc::AF_VSOCK,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let addr = SockaddrVm {
        svm_family: libc::AF_VSOCK as u16,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: cid,
        svm_flags: 0,
        svm_zero: [0; 3],
    };
    let rc = unsafe {
        libc::connect(
            fd,
            (&addr as *const SockaddrVm).cast::<libc::sockaddr>(),
            std::mem::size_of::<SockaddrVm>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(err);
    }
    Ok(fd)
}

// ============================================================================
// Bidirectional L3 `oskit-fs` (`0x20..=0x4F`) Request Dispatcher
// ============================================================================

fn dispatch_fs_request(
    hdr: FrameHeader,
    payload: &[u8],
    servers: &RwLock<HashMap<u32, Arc<HostFsServer>>>,
) -> (FrameHeader, Vec<u8>) {
    match handle_fs_op(hdr.opcode, payload, servers) {
        Ok(resp_bytes) => (
            FrameHeader::response(hdr.opcode, hdr.stream_id, resp_bytes.len() as u32, 0),
            resp_bytes,
        ),
        Err(errno) => (FrameHeader::error(hdr.opcode, hdr.stream_id, errno), Vec::new()),
    }
}

fn resolve_server(
    vol_id: u32,
    servers: &RwLock<HashMap<u32, Arc<HostFsServer>>>,
) -> Result<Arc<HostFsServer>, i32> {
    let guard = servers.read().map_err(|_| 5)?;
    guard.get(&vol_id).cloned().ok_or(2) // ENOENT if vol_id unbound
}

fn handle_fs_op(
    opcode: Opcode,
    payload: &[u8],
    servers: &RwLock<HashMap<u32, Arc<HostFsServer>>>,
) -> Result<Vec<u8>, i32> {
    const EINVAL: i32 = 22;
    const ENOSYS: i32 = 38;

    match opcode {
        Opcode::Lookup => {
            let req = LookupReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            let attr = srv.lookup(&req.rel_path).map_err(store_err_to_errno)?;
            Ok(file_attr_to_stat(&attr).encode().to_vec())
        }
        Opcode::Getattr => {
            let req = GetattrReq::decode(payload).map_err(|_| EINVAL)?;
            match req.target {
                NodeTarget::Path(p) => {
                    let srv = resolve_server(p.vol_id, servers)?;
                    let attr = srv.getattr(&p.rel_path).map_err(store_err_to_errno)?;
                    Ok(file_attr_to_stat(&attr).encode().to_vec())
                }
                NodeTarget::Handle(_) => Err(ENOSYS),
            }
        }
        Opcode::Setattr => {
            let req = SetattrReq::decode(payload).map_err(|_| EINVAL)?;
            let NodeTarget::Path(p) = req.target else {
                return Err(ENOSYS);
            };
            let srv = resolve_server(p.vol_id, servers)?;
            let store_req = StoreSetAttrReq {
                mode: ((req.valid & SETATTR_MODE) != 0).then_some(req.mode),
                size: ((req.valid & SETATTR_SIZE) != 0).then_some(req.size),
                atime_sec: ((req.valid & SETATTR_ATIME) != 0).then_some(req.atime_sec),
                mtime_sec: ((req.valid & SETATTR_MTIME) != 0).then_some(req.mtime_sec),
            };
            let attr = srv
                .setattr(&p.rel_path, &store_req)
                .map_err(store_err_to_errno)?;
            Ok(file_attr_to_stat(&attr).encode().to_vec())
        }
        Opcode::Readlink => {
            let req = ReadlinkReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            let target = srv.readlink(&req.rel_path).map_err(store_err_to_errno)?;
            ReadlinkResp { target }.encode().map_err(|_| EINVAL)
        }
        Opcode::Symlink => {
            let req = SymlinkReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            let attr = srv
                .symlink(&req.link_path, &req.target)
                .map_err(store_err_to_errno)?;
            Ok(file_attr_to_stat(&attr).encode().to_vec())
        }
        Opcode::Mkdir => {
            let req = MkdirReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            let attr = srv
                .mkdir(&req.rel_path, req.mode & !req.umask)
                .map_err(store_err_to_errno)?;
            Ok(file_attr_to_stat(&attr).encode().to_vec())
        }
        Opcode::Unlink => {
            let req = UnlinkReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            srv.unlink(&req.rel_path).map_err(store_err_to_errno)?;
            Ok(Vec::new())
        }
        Opcode::Rmdir => {
            let req = RmdirReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            srv.rmdir(&req.rel_path).map_err(store_err_to_errno)?;
            Ok(Vec::new())
        }
        Opcode::Rename => {
            let req = RenameReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            srv.rename(&req.old_path, &req.new_path)
                .map_err(store_err_to_errno)?;
            Ok(Vec::new())
        }
        Opcode::Link => {
            let req = LinkReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            let attr = srv
                .link(&req.existing_path, &req.new_path)
                .map_err(store_err_to_errno)?;
            Ok(file_attr_to_stat(&attr).encode().to_vec())
        }
        Opcode::Statfs => {
            let req = StatfsReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            let st = srv.statfs().map_err(store_err_to_errno)?;
            let info = StatFsInfo {
                blocks: st.blocks,
                bfree: st.bfree,
                bavail: st.bavail,
                files: st.files,
                ffree: st.ffree,
                bsize: st.bsize as u32,
                frsize: st.bsize as u32,
                namelen: st.namelen as u32,
                flags: u32::from(srv.is_readonly()),
            };
            Ok(info.encode().to_vec())
        }
        Opcode::BatchUnlink => {
            let req = BatchUnlinkReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            let res = srv
                .batch_unlink(req.rel_paths)
                .map_err(store_err_to_errno)?;
            let mut unlinked = 0u16;
            let mut first_errno = 0i32;
            for item in &res.results {
                if item.ok {
                    unlinked = unlinked.saturating_add(1);
                } else if first_errno == 0 {
                    first_errno = 2;
                }
            }
            Ok(BatchUnlinkResp {
                unlinked,
                first_errno,
            }
            .encode()
            .to_vec())
        }
        Opcode::Open => {
            let req = OpenReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            let flags = proto_to_store_open_flags(req.flags, req.mode);
            let (fh, attr) = srv
                .open(&req.rel_path, flags)
                .map_err(store_err_to_errno)?;
            Ok(OpenResp {
                fh,
                open_flags: 0,
                attr: file_attr_to_stat(&attr),
            }
            .encode()
            .to_vec())
        }
        Opcode::Read => {
            let req = ReadReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            srv.pread(req.fh, req.offset, req.size)
                .map_err(store_err_to_errno)
        }
        Opcode::Write => {
            let req = WriteReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.header.vol_id, servers)?;
            let written = srv
                .pwrite(req.header.fh, req.header.offset, &req.data)
                .map_err(store_err_to_errno)?;
            Ok(WriteResp {
                written: written as u32,
            }
            .encode()
            .to_vec())
        }
        Opcode::Flush => {
            let req = FlushReq::decode(payload).map_err(|_| EINVAL)?;
            let _ = resolve_server(req.vol_id, servers)?;
            Ok(Vec::new())
        }
        Opcode::Release => {
            let req = ReleaseReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            srv.release(req.fh).map_err(store_err_to_errno)?;
            Ok(Vec::new())
        }
        Opcode::Fsync => {
            let req = FsyncReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            srv.fsync(req.fh, req.datasync).map_err(store_err_to_errno)?;
            Ok(Vec::new())
        }
        Opcode::CopyFileRange => {
            let req = CopyFileRangeReq::decode(payload).map_err(|_| EINVAL)?;
            let src_srv = resolve_server(req.src_vol_id, servers)?;
            let dst_srv = resolve_server(req.dst_vol_id, servers)?;
            let len = u32::try_from(req.len).map_err(|_| EINVAL)?;
            let buf = src_srv
                .pread(req.src_fh, req.src_off, len)
                .map_err(store_err_to_errno)?;
            let copied = dst_srv
                .pwrite(req.dst_fh, req.dst_off, &buf)
                .map_err(store_err_to_errno)?;
            let dst_attr = dst_srv
                .getattr(&req.dst_rel_path)
                .map(|a| file_attr_to_stat(&a))
                .unwrap_or_default();
            Ok(CopyFileRangeResp {
                copied: copied as u64,
                cloned: false,
                dst_attr,
            }
            .encode()
            .to_vec())
        }
        Opcode::WriteClose => {
            let hdr = WriteCloseHeader::decode(payload).map_err(|_| EINVAL)?;
            let data = &payload[WriteCloseHeader::ENCODED_LEN..];
            let srv = resolve_server(hdr.vol_id, servers)?;
            let mut written = 0usize;
            if (hdr.flags & WRITE_CLOSE_HAS_DATA) != 0 || !data.is_empty() {
                let res = srv.pwrite(hdr.fh, hdr.offset, data);
                if let Err(e) = res {
                    let _ = srv.release(hdr.fh);
                    return Err(store_err_to_errno(e));
                }
                written = res.unwrap_or(0);
            }
            if (hdr.flags & (WRITE_CLOSE_FSYNC | WRITE_CLOSE_DATASYNC)) != 0 {
                let datasync = (hdr.flags & WRITE_CLOSE_FSYNC) == 0;
                let _ = srv.fsync(hdr.fh, datasync);
            }
            srv.release(hdr.fh).map_err(store_err_to_errno)?;
            Ok(WriteCloseResp {
                written: written as u32,
            }
            .encode()
            .to_vec())
        }
        Opcode::BatchRelease => {
            let req = BatchReleaseReq::decode(payload).map_err(|_| EINVAL)?;
            let mut closed = 0u16;
            let mut first_errno = 0i32;
            for h in req.handles {
                match resolve_server(h.vol_id, servers).and_then(|s| {
                    s.release(h.fh).map_err(store_err_to_errno)
                }) {
                    Ok(()) => closed = closed.saturating_add(1),
                    Err(e) if first_errno == 0 => first_errno = e,
                    Err(_) => {}
                }
            }
            Ok(BatchReleaseResp {
                closed,
                first_errno,
            }
            .encode()
            .to_vec())
        }
        Opcode::BatchWriteClose => {
            let req = BatchWriteCloseReq::decode(payload).map_err(|_| EINVAL)?;
            let Some(first) = req.items.first() else {
                return Ok(BatchReleaseResp {
                    closed: 0,
                    first_errno: 0,
                }
                .encode()
                .to_vec());
            };
            let srv = resolve_server(first.header.vol_id, servers)?;
            let items: Vec<BatchWriteItem> = req
                .items
                .into_iter()
                .map(|it| BatchWriteItem {
                    fh: it.header.fh,
                    offset: it.header.offset,
                    data: it.data,
                    fsync: (it.header.flags & (WRITE_CLOSE_FSYNC | WRITE_CLOSE_DATASYNC)) != 0,
                })
                .collect();
            let res = srv.batch_write_close(items).map_err(store_err_to_errno)?;
            let mut closed = 0u16;
            let mut first_errno = 0i32;
            for item in &res.results {
                if item.ok {
                    closed = closed.saturating_add(1);
                } else if first_errno == 0 {
                    first_errno = 5;
                }
            }
            Ok(BatchReleaseResp {
                closed,
                first_errno,
            }
            .encode()
            .to_vec())
        }
        Opcode::BatchCreateWriteClose => {
            let req = BatchCreateWriteCloseReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            let paths: Vec<String> = req.items.iter().map(|it| it.rel_path.clone()).collect();
            let store_items: Vec<BatchCreateWriteItem> = req
                .items
                .into_iter()
                .map(|it| BatchCreateWriteItem {
                    path: it.rel_path,
                    mode: it.mode,
                    data: it.data,
                })
                .collect();
            let res = srv
                .batch_create_write_close(store_items)
                .map_err(store_err_to_errno)?;
            let mut out_results = Vec::with_capacity(res.results.len());
            for (idx, item) in res.results.into_iter().enumerate() {
                if item.ok {
                    let attr = srv
                        .getattr(&paths[idx])
                        .map(|a| file_attr_to_stat(&a))
                        .unwrap_or_default();
                    out_results.push(BatchCreateWriteCloseResult {
                        errno: 0,
                        attr: Some(attr),
                    });
                } else {
                    out_results.push(BatchCreateWriteCloseResult {
                        errno: 5,
                        attr: None,
                    });
                }
            }
            BatchCreateWriteCloseResp {
                results: out_results,
            }
            .encode()
            .map_err(|_| EINVAL)
        }
        Opcode::Opendir => {
            let req = OpendirReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            let resp = srv
                .opendir_plus(&req.rel_path)
                .map_err(store_err_to_errno)?;
            let listing = convert_dir_listing(&resp, OPENDIR_INITIAL_BUDGET);
            OpendirResp::encode_with_initial(resp.fh, &listing).map_err(|_| EINVAL)
        }
        Opcode::Readdirplus => {
            let req = ReaddirPlusReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            let resp = srv
                .readdir_plus(req.dh, req.offset, req.max_bytes as usize)
                .map_err(store_err_to_errno)?;
            let listing = convert_dir_listing(&resp, req.max_bytes as usize);
            listing.encode().map_err(|_| EINVAL)
        }
        Opcode::Releasedir => {
            let req = ReleasedirReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            srv.release(req.dh).map_err(store_err_to_errno)?;
            Ok(Vec::new())
        }
        Opcode::BatchOpendir => {
            let req = BatchOpendirReq::decode(payload).map_err(|_| EINVAL)?;
            let srv = resolve_server(req.vol_id, servers)?;
            let budget = (req.max_entry_bytes_per_dir as usize).clamp(512, OPENDIR_INITIAL_BUDGET);
            let mut dirs = Vec::with_capacity(req.rel_paths.len());
            for rel_path in req.rel_paths {
                match srv.opendir_plus(&rel_path) {
                    Ok(resp) => {
                        let listing = convert_dir_listing(&resp, budget);
                        dirs.push(BatchOpendirItem {
                            rel_path,
                            errno: 0,
                            dh: resp.fh,
                            listing,
                        });
                    }
                    Err(err) => {
                        dirs.push(BatchOpendirItem {
                            rel_path,
                            errno: store_err_to_errno(err),
                            dh: 0,
                            listing: ReaddirPlusResp::default(),
                        });
                    }
                }
            }
            BatchOpendirResp { dirs }.encode().map_err(|_| EINVAL)
        }
        _ => Err(ENOSYS),
    }
}

fn proto_to_store_open_flags(proto_flags: u32, mode: u32) -> OpenFlags {
    let acc = proto_flags & PROTO_O_ACCMODE;
    let (read, write) = match acc {
        PROTO_O_WRONLY => (false, true),
        PROTO_O_RDWR => (true, true),
        _ => (true, false),
    };
    let create = (proto_flags & PROTO_O_CREAT) != 0;
    let excl = (proto_flags & PROTO_O_EXCL) != 0;
    OpenFlags {
        read,
        write,
        create: create && !excl,
        create_new: create && excl,
        truncate: (proto_flags & PROTO_O_TRUNC) != 0,
        append: (proto_flags & PROTO_O_APPEND) != 0,
        no_follow: (proto_flags & PROTO_O_NOFOLLOW) != 0,
        mode: if mode == 0 { 0o644 } else { mode },
    }
}

fn store_kind_to_proto(kind: StoreFileKind) -> ProtoFileKind {
    match kind {
        StoreFileKind::Regular => ProtoFileKind::Regular,
        StoreFileKind::Directory => ProtoFileKind::Directory,
        StoreFileKind::Symlink => ProtoFileKind::Symlink,
        StoreFileKind::Other => ProtoFileKind::Regular,
    }
}

fn file_attr_to_stat(a: &FileAttr) -> StatAttr {
    let kind = store_kind_to_proto(a.kind);
    let mode = if (a.mode & 0o170000) == 0 {
        kind.to_mode_type() | (a.mode & 0o7777)
    } else {
        a.mode
    };
    StatAttr {
        ino: a.ino,
        size: a.size,
        blocks: a.blocks,
        atime_sec: a.atime_sec,
        atime_nsec: 0,
        mtime_sec: a.mtime_sec,
        mtime_nsec: 0,
        ctime_sec: a.ctime_sec,
        ctime_nsec: 0,
        crtime_sec: a.ctime_sec,
        crtime_nsec: 0,
        mode,
        nlink: a.nlink as u32,
        uid: a.uid,
        gid: a.gid,
        rdev: 0,
        blksize: a.blksize as u32,
        flags: 0,
    }
}

fn convert_dir_listing(resp: &oskit_store::OpendirPlusResp, budget: usize) -> ReaddirPlusResp {
    let mut entries = Vec::with_capacity(resp.entries.len());
    let mut used = ReaddirPlusResp::HEADER_OVERHEAD;
    let mut eof = resp.eof;
    for item in &resp.entries {
        let entry = DirEntryPlus {
            ino: item.attr.ino,
            off: item.cookie,
            kind: store_kind_to_proto(item.attr.kind),
            name: item.name.clone(),
            attr: file_attr_to_stat(&item.attr),
        };
        let len = entry.encoded_len();
        if !entries.is_empty() && used + len > budget {
            eof = false;
            break;
        }
        used += len;
        entries.push(entry);
    }
    ReaddirPlusResp { entries, eof }
}

fn store_err_to_errno(err: StoreError) -> i32 {
    match err {
        StoreError::ReadOnly => 30,             // EROFS
        StoreError::PathEscape { .. } => 13,    // EACCES
        StoreError::SymlinkLoop { .. } => 40,   // ELOOP
        StoreError::BadHandle(_) => 9,          // EBADF
        StoreError::InvalidArgument(_) | StoreError::BatchTooLarge { .. } => 22, // EINVAL
        StoreError::Io(e) | StoreError::IoPath { source: e, .. } => normalize_io_errno(&e),
        _ => 5, // EIO
    }
}

fn normalize_io_errno(err: &std::io::Error) -> i32 {
    if let Some(raw) = err.raw_os_error() {
        #[cfg(target_os = "macos")]
        {
            return oskit_proto::darwin_to_linux_errno(raw);
        }
        #[cfg(target_os = "linux")]
        {
            return raw;
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = raw;
        }
    }
    match err.kind() {
        std::io::ErrorKind::NotFound => 2,
        std::io::ErrorKind::PermissionDenied => 13,
        std::io::ErrorKind::AlreadyExists => 17,
        std::io::ErrorKind::InvalidInput => 22,
        _ => 5,
    }
}
