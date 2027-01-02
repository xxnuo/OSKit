use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use oskit_store::DiskAttachment;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf as TcpReadHalf, OwnedWriteHalf as TcpWriteHalf};
#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(unix)]
use tokio::net::unix::{OwnedReadHalf as UnixReadHalf, OwnedWriteHalf as UnixWriteHalf};
use tokio::sync::{Mutex as AsyncMutex, broadcast, oneshot};
use tracing::{debug, trace, warn};

use crate::args::{QmpEndpoint, slot_node_name, slot_null_node_name};

/// Default timeout for a single QMP RPC command (`execute`).
pub const DEFAULT_QMP_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MIGRATE_TIMEOUT: Duration = Duration::from_secs(120);
/// Hard upper bound on a single JSON line read from QMP to prevent unbounded memory growth.
const MAX_QMP_LINE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum QmpError {
    #[error("QMP I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("QMP JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("QMP command failed ({class}): {desc}")]
    Command { class: String, desc: String },

    #[error("QMP protocol error: {0}")]
    Protocol(String),

    #[error("QMP operation timed out: {0}")]
    Timeout(String),

    #[error("QMP migration failed: {0}")]
    MigrationFailed(String),

    #[error("QMP connection closed")]
    Closed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QmpVersion {
    pub major: u32,
    pub minor: u32,
    pub micro: u32,
    #[serde(default)]
    pub package: String,
}

impl std::fmt::Display for QmpVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.micro)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QmpStatus {
    pub running: bool,
    pub status: String,
    #[serde(default)]
    pub singlestep: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum QmpEvent {
    Shutdown {
        guest: bool,
        reason: Option<String>,
    },
    Stop,
    Resume,
    Migration {
        status: String,
    },
    Other {
        event: String,
        data: Value,
    },
}

enum QmpReadHalf {
    Tcp(TcpReadHalf),
    #[cfg(unix)]
    Unix(UnixReadHalf),
}

impl AsyncRead for QmpReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(r) => Pin::new(r).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(r) => Pin::new(r).poll_read(cx, buf),
        }
    }
}

enum QmpWriteHalf {
    Tcp(TcpWriteHalf),
    #[cfg(unix)]
    Unix(UnixWriteHalf),
}

impl AsyncWrite for QmpWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(w) => Pin::new(w).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(w) => Pin::new(w).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(w) => Pin::new(w).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(w) => Pin::new(w).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(w) => Pin::new(w).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(w) => Pin::new(w).poll_shutdown(cx),
        }
    }
}

type PendingReply = oneshot::Sender<Result<Value, QmpError>>;
type PendingQueue = Mutex<VecDeque<(u64, PendingReply)>>;

/// Removes a pending QMP request entry if the caller times out or drops the future before reply.
struct PendingRequestGuard {
    pending: Arc<PendingQueue>,
    req_id: u64,
    armed: bool,
}

impl Drop for PendingRequestGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|(id, _)| *id != self.req_id);
        }
    }
}

/// Asynchronous QMP client with automatic `qmp_capabilities` negotiation and
/// broadcast event dispatch (`SHUTDOWN`, `STOP`, `RESUME`, `MIGRATION`).
pub struct QmpClient {
    version: QmpVersion,
    next_id: AtomicU64,
    closed: Arc<AtomicBool>,
    writer: Arc<AsyncMutex<QmpWriteHalf>>,
    pending: Arc<PendingQueue>,
    events_tx: broadcast::Sender<QmpEvent>,
}

impl std::fmt::Debug for QmpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QmpClient")
            .field("version", &self.version)
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl QmpClient {
    pub async fn connect_endpoint(
        endpoint: &QmpEndpoint,
        timeout: Duration,
    ) -> Result<Self, QmpError> {
        match endpoint {
            QmpEndpoint::Unix(path) => Self::connect_unix(path, timeout).await,
            QmpEndpoint::Tcp(addr) => Self::connect_tcp(*addr, timeout).await,
        }
    }

    /// Connects to a Unix QMP socket (or `tcp:host:port` string) and negotiates `qmp_capabilities`.
    pub async fn connect_unix(sock_path: &Path, timeout: Duration) -> Result<Self, QmpError> {
        if let Some(addr_str) = sock_path.to_str().and_then(|s| s.strip_prefix("tcp:")) {
            let addr: SocketAddr = addr_str.parse().map_err(|e| {
                QmpError::Protocol(format!("invalid QMP TCP address '{addr_str}': {e}"))
            })?;
            return Self::connect_tcp(addr, timeout).await;
        }

        #[cfg(unix)]
        {
            let (_dir_guard, connect_path) = shorten_unix_socket_path(sock_path)?;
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
                            return Err(QmpError::Timeout(format!(
                                "connecting to QMP socket {} timed out: {e}",
                                sock_path.display()
                            )));
                        }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    Err(e) => return Err(QmpError::Io(e)),
                }
            };
            let (rd, wr) = stream.into_split();
            Self::handshake(
                QmpReadHalf::Unix(rd),
                QmpWriteHalf::Unix(wr),
                timeout,
                &sock_path.display().to_string(),
            )
            .await
        }
        #[cfg(not(unix))]
        {
            Err(QmpError::Protocol(format!(
                "Unix QMP socket '{}' is unsupported on Windows; use QmpEndpoint::Tcp",
                sock_path.display()
            )))
        }
    }

    /// Connects to a loopback TCP QMP endpoint and negotiates `qmp_capabilities`.
    pub async fn connect_tcp(addr: SocketAddr, timeout: Duration) -> Result<Self, QmpError> {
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
                        return Err(QmpError::Timeout(format!(
                            "connecting to QMP TCP {addr} timed out: {e}"
                        )));
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(e) => return Err(QmpError::Io(e)),
            }
        };
        let _ = stream.set_nodelay(true);
        let (rd, wr) = stream.into_split();
        Self::handshake(
            QmpReadHalf::Tcp(rd),
            QmpWriteHalf::Tcp(wr),
            timeout,
            &format!("tcp:{addr}"),
        )
        .await
    }

    async fn handshake(
        rd: QmpReadHalf,
        wr: QmpWriteHalf,
        timeout: Duration,
        label: &str,
    ) -> Result<Self, QmpError> {
        let mut reader = BufReader::new(rd);
        let mut raw_line = Vec::new();
        let n = tokio::time::timeout(
            timeout,
            read_line_bounded(&mut reader, &mut raw_line, MAX_QMP_LINE_BYTES),
        )
        .await
        .map_err(|_| QmpError::Timeout("waiting for QMP greeting".to_string()))??;
        if n == 0 {
            return Err(QmpError::Protocol(
                "QMP socket closed before greeting".to_string(),
            ));
        }

        let line = std::str::from_utf8(&raw_line).map_err(|e| {
            QmpError::Protocol(format!("QMP greeting is not valid UTF-8: {e}"))
        })?;
        let greeting: Value = serde_json::from_str(line)?;
        let qmp_obj = greeting
            .get("QMP")
            .ok_or_else(|| QmpError::Protocol(format!("expected QMP greeting, got: {greeting}")))?;
        let version = parse_qmp_version(qmp_obj);

        let pending: Arc<PendingQueue> = Arc::new(Mutex::new(VecDeque::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (events_tx, _) = broadcast::channel(256);

        let reader_pending = Arc::clone(&pending);
        let reader_closed = Arc::clone(&closed);
        let reader_events = events_tx.clone();
        tokio::spawn(async move {
            run_qmp_reader(reader, reader_pending, reader_closed, reader_events).await;
        });

        let client = Self {
            version,
            next_id: AtomicU64::new(1),
            closed,
            writer: Arc::new(AsyncMutex::new(wr)),
            pending,
            events_tx,
        };

        client
            .execute_with_timeout("qmp_capabilities", None, timeout)
            .await?;

        debug!(endpoint = %label, version = %client.version, "QMP handshake complete");
        Ok(client)
    }

    pub fn version(&self) -> &QmpVersion {
        &self.version
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<QmpEvent> {
        self.events_tx.subscribe()
    }

    pub async fn execute(&self, command: &str, arguments: Option<Value>) -> Result<Value, QmpError> {
        self.execute_with_timeout(command, arguments, DEFAULT_QMP_RPC_TIMEOUT)
            .await
    }

    pub async fn execute_with_timeout(
        &self,
        command: &str,
        arguments: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, QmpError> {
        if self.is_closed() {
            return Err(QmpError::Closed);
        }
        let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = match arguments {
            Some(args) => json!({ "execute": command, "arguments": args, "id": req_id }),
            None => json!({ "execute": command, "id": req_id }),
        };
        let mut raw = serde_json::to_string(&payload)?;
        raw.push('\n');

        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if self.is_closed() {
                return Err(QmpError::Closed);
            }
            guard.push_back((req_id, tx));
        }
        let mut pending_guard = PendingRequestGuard {
            pending: Arc::clone(&self.pending),
            req_id,
            armed: true,
        };

        trace!(id = req_id, command, "sending QMP request");
        let res = tokio::time::timeout(timeout, async {
            {
                let mut writer = self.writer.lock().await;
                writer.write_all(raw.as_bytes()).await.map_err(QmpError::Io)?;
                writer.flush().await.map_err(QmpError::Io)?;
            }
            rx.await.map_err(|_| QmpError::Closed)?
        })
        .await;

        match res {
            Ok(reply) => {
                pending_guard.armed = false;
                reply
            }
            Err(_) => Err(QmpError::Timeout(format!(
                "QMP command '{command}' (id={req_id}) timed out after {timeout:?}"
            ))),
        }
    }

    pub async fn stop(&self) -> Result<(), QmpError> {
        self.execute("stop", None).await?;
        Ok(())
    }

    pub async fn cont(&self) -> Result<(), QmpError> {
        self.execute("cont", None).await?;
        Ok(())
    }

    pub async fn system_powerdown(&self) -> Result<(), QmpError> {
        self.execute("system_powerdown", None).await?;
        Ok(())
    }

    pub async fn system_powerdown_with_timeout(&self, timeout: Duration) -> Result<(), QmpError> {
        self.execute_with_timeout("system_powerdown", None, timeout)
            .await?;
        Ok(())
    }

    pub async fn quit(&self) -> Result<(), QmpError> {
        self.quit_with_timeout(DEFAULT_QMP_RPC_TIMEOUT).await
    }

    pub async fn quit_with_timeout(&self, timeout: Duration) -> Result<(), QmpError> {
        match self.execute_with_timeout("quit", None, timeout).await {
            Ok(_) | Err(QmpError::Closed) => Ok(()),
            Err(QmpError::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    pub async fn query_status(&self) -> Result<QmpStatus, QmpError> {
        let val = self.execute("query-status", None).await?;
        Ok(serde_json::from_value(val)?)
    }

    pub async fn query_migrate(&self) -> Result<Value, QmpError> {
        self.execute("query-migrate", None).await
    }

    pub async fn set_migration_capabilities(
        &self,
        capabilities: &[(&str, bool)],
    ) -> Result<(), QmpError> {
        let list: Vec<Value> = capabilities
            .iter()
            .map(|(cap, state)| json!({ "capability": cap, "state": state }))
            .collect();
        self.execute(
            "migrate-set-capabilities",
            Some(json!({ "capabilities": list })),
        )
        .await?;
        Ok(())
    }

    /// Exports VM device/CPU state to `file:<path>` and waits for completion via QMP
    /// `MIGRATION` events and `query-migrate` status polling.
    pub async fn migrate_to_file(&self, path: &Path) -> Result<(), QmpError> {
        self.migrate_to_file_with_timeout(path, DEFAULT_MIGRATE_TIMEOUT)
            .await
    }

    pub async fn migrate_to_file_with_timeout(
        &self,
        path: &Path,
        timeout: Duration,
    ) -> Result<(), QmpError> {
        const BACKOFF_MS: &[u64] = &[2, 5, 10, 25, 50];
        let start = Instant::now();
        let mut events = self.subscribe_events();
        let uri = format_file_uri(path);
        self.execute_with_timeout("migrate", Some(json!({ "uri": uri })), timeout)
            .await?;

        // Drain any MIGRATION events emitted immediately alongside the `migrate` reply.
        while let Ok(ev) = events.try_recv() {
            if let QmpEvent::Migration { status } = ev {
                match status.as_str() {
                    "completed" => return Ok(()),
                    "failed" | "cancelled" => {
                        return Err(QmpError::MigrationFailed(format!(
                            "migration ended with status '{status}'"
                        )));
                    }
                    _ => {}
                }
            }
        }

        let mut backoff_idx = 0usize;
        loop {
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(QmpError::Timeout(format!(
                    "migrate_to_file({}) timed out after {timeout:?}",
                    path.display()
                )));
            }

            let wait = Duration::from_millis(BACKOFF_MS[backoff_idx]).min(remaining);
            tokio::select! {
                ev = events.recv() => {
                    match ev {
                        Ok(QmpEvent::Migration { status }) => match status.as_str() {
                            "completed" => return Ok(()),
                            "failed" | "cancelled" => {
                                return Err(QmpError::MigrationFailed(format!(
                                    "migration ended with status '{status}'"
                                )));
                            }
                            _ => {}
                        },
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let rem = timeout.saturating_sub(start.elapsed());
                            if !rem.is_zero() && self.check_outgoing_migration(rem).await? == Some(true) {
                                return Ok(());
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            return Err(QmpError::Closed);
                        }
                        Ok(_) => {}
                    }
                }
                _ = tokio::time::sleep(wait) => {
                    backoff_idx = (backoff_idx + 1).min(BACKOFF_MS.len() - 1);
                    let rem = timeout.saturating_sub(start.elapsed());
                    if rem.is_zero() {
                        return Err(QmpError::Timeout(format!(
                            "migrate_to_file({}) timed out after {timeout:?}",
                            path.display()
                        )));
                    }
                    if self.check_outgoing_migration(rem).await? == Some(true) {
                        return Ok(());
                    }
                }
            }
        }
    }

    async fn check_outgoing_migration(&self, timeout: Duration) -> Result<Option<bool>, QmpError> {
        let info = self
            .execute_with_timeout("query-migrate", None, timeout)
            .await?;
        match info.get("status").and_then(Value::as_str) {
            Some("completed") => Ok(Some(true)),
            Some("failed") | Some("cancelled") => {
                let desc = info
                    .get("error-desc")
                    .and_then(Value::as_str)
                    .unwrap_or("migration failed");
                Err(QmpError::MigrationFailed(desc.to_string()))
            }
            Some(_) => Ok(Some(false)),
            None => Ok(None),
        }
    }

    /// Restores VM state from `file:<path>` on an `-incoming defer` QEMU instance and waits
    /// until incoming migration finishes (`postmigrate` / `paused` / `completed`).
    pub async fn migrate_incoming_file(&self, path: &Path) -> Result<(), QmpError> {
        self.migrate_incoming_file_with_timeout(path, DEFAULT_MIGRATE_TIMEOUT)
            .await
    }

    pub async fn migrate_incoming_file_with_timeout(
        &self,
        path: &Path,
        timeout: Duration,
    ) -> Result<(), QmpError> {
        const BACKOFF_MS: &[u64] = &[2, 5, 10, 25, 50];
        let start = Instant::now();
        let mut events = self.subscribe_events();
        let uri = format_file_uri(path);
        self.execute_with_timeout("migrate-incoming", Some(json!({ "uri": uri })), timeout)
            .await?;

        // Drain any MIGRATION events emitted immediately alongside `migrate-incoming`.
        while let Ok(ev) = events.try_recv() {
            match ev {
                QmpEvent::Migration { status } => match status.as_str() {
                    "completed" => return Ok(()),
                    "failed" | "cancelled" => {
                        return Err(QmpError::MigrationFailed(format!(
                            "incoming migration ended with status '{status}'"
                        )));
                    }
                    _ => {}
                },
                QmpEvent::Stop | QmpEvent::Resume => {
                    let rem = timeout.saturating_sub(start.elapsed());
                    if !rem.is_zero() && self.check_incoming_migration_done(rem).await? {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }

        let mut backoff_idx = 0usize;
        loop {
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(QmpError::Timeout(format!(
                    "migrate_incoming_file({}) timed out after {timeout:?}",
                    path.display()
                )));
            }

            let wait = Duration::from_millis(BACKOFF_MS[backoff_idx]).min(remaining);
            tokio::select! {
                ev = events.recv() => {
                    match ev {
                        Ok(QmpEvent::Migration { status }) => match status.as_str() {
                            "completed" => return Ok(()),
                            "failed" | "cancelled" => {
                                return Err(QmpError::MigrationFailed(format!(
                                    "incoming migration ended with status '{status}'"
                                )));
                            }
                            _ => {}
                        },
                        Ok(QmpEvent::Stop | QmpEvent::Resume) => {
                            let rem = timeout.saturating_sub(start.elapsed());
                            if !rem.is_zero() && self.check_incoming_migration_done(rem).await? {
                                return Ok(());
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let rem = timeout.saturating_sub(start.elapsed());
                            if !rem.is_zero() && self.check_incoming_migration_done(rem).await? {
                                return Ok(());
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            return Err(QmpError::Closed);
                        }
                        Ok(_) => {}
                    }
                }
                _ = tokio::time::sleep(wait) => {
                    backoff_idx = (backoff_idx + 1).min(BACKOFF_MS.len() - 1);
                    let rem = timeout.saturating_sub(start.elapsed());
                    if rem.is_zero() {
                        return Err(QmpError::Timeout(format!(
                            "migrate_incoming_file({}) timed out after {timeout:?}",
                            path.display()
                        )));
                    }
                    if self.check_incoming_migration_done(rem).await? {
                        return Ok(());
                    }
                }
            }
        }
    }

    async fn check_incoming_migration_done(&self, timeout: Duration) -> Result<bool, QmpError> {
        if let Ok(info) = self
            .execute_with_timeout("query-migrate", None, timeout)
            .await
        {
            match info.get("status").and_then(Value::as_str) {
                Some("completed") => return Ok(true),
                Some("failed") | Some("cancelled") => {
                    let desc = info
                        .get("error-desc")
                        .and_then(Value::as_str)
                        .unwrap_or("incoming migration failed");
                    return Err(QmpError::MigrationFailed(desc.to_string()));
                }
                Some(_) => return Ok(false),
                None => {}
            }
        }
        let val = self
            .execute_with_timeout("query-status", None, timeout)
            .await?;
        let st: QmpStatus = serde_json::from_value(val)?;
        Ok(matches!(
            st.status.as_str(),
            "paused" | "postmigrate" | "running"
        ))
    }

    pub async fn blockdev_add(&self, spec_json: Value) -> Result<(), QmpError> {
        self.execute("blockdev-add", Some(spec_json)).await?;
        Ok(())
    }

    pub async fn blockdev_reopen(&self, reopen_specs_json: Vec<Value>) -> Result<(), QmpError> {
        self.execute(
            "blockdev-reopen",
            Some(json!({ "options": reopen_specs_json })),
        )
        .await?;
        Ok(())
    }

    pub async fn blockdev_del(&self, node_name: &str) -> Result<(), QmpError> {
        self.execute("blockdev-del", Some(json!({ "node-name": node_name })))
            .await?;
        Ok(())
    }

    /// Hot-swaps a real disk attachment (`raw` or `qcow2`) into pre-attached `slot<N>` via
    /// `blockdev-add` + `blockdev-reopen`.
    pub async fn attach_disk_to_slot(
        &self,
        slot: usize,
        disk: &DiskAttachment,
        target_node: &str,
    ) -> Result<(), QmpError> {
        self.blockdev_add(disk.qemu_blockdev_json(target_node))
            .await?;
        let slot_node = slot_node_name(slot);
        if let Err(err) = self
            .blockdev_reopen(vec![json!({
                "node-name": slot_node,
                "driver": "raw",
                "read-only": disk.readonly,
                "file": target_node,
            })])
            .await
        {
            let _ = self.blockdev_del(target_node).await;
            return Err(err);
        }
        Ok(())
    }

    /// Triggers QEMU `block_resize` on `slot<N>` so `virtio-blk` pushes updated capacity config
    /// and delivers a VirtIO config-change interrupt to the guest OS kernel.
    pub async fn notify_slot_resize(&self, slot: usize, size_bytes: u64) -> Result<(), QmpError> {
        let slot_node = slot_node_name(slot);
        self.execute(
            "block_resize",
            Some(json!({
                "node-name": slot_node,
                "size": size_bytes,
            })),
        )
        .await?;
        Ok(())
    }

    /// Reopens `slot<N>` back to its zero-overhead `slot<N>-null` node and optionally deletes
    /// the previously attached blockdev node.
    pub async fn detach_slot_to_null(
        &self,
        slot: usize,
        previous_node: Option<&str>,
    ) -> Result<(), QmpError> {
        let slot_node = slot_node_name(slot);
        let null_node = slot_null_node_name(slot);
        self.blockdev_reopen(vec![json!({
            "node-name": slot_node,
            "driver": "raw",
            "read-only": false,
            "file": null_node,
        })])
        .await?;
        if let Some(prev) = previous_node {
            self.blockdev_del(prev).await?;
        }
        Ok(())
    }
}

pub(crate) fn strip_win32_verbatim_prefix(path: std::path::PathBuf) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return std::path::PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return std::path::PathBuf::from(rest);
        }
    }
    path
}

fn format_file_uri(path: &Path) -> String {
    #[cfg(windows)]
    {
        let clean = strip_win32_verbatim_prefix(path.to_path_buf());
        format!("file:{}", clean.to_string_lossy().replace('\\', "/"))
    }
    #[cfg(not(windows))]
    {
        let raw = path.to_string_lossy();
        format!("file:{raw}")
    }
}

#[cfg(unix)]
pub(crate) fn shorten_unix_socket_path(
    sock_path: &Path,
) -> std::io::Result<(Option<std::fs::File>, std::path::PathBuf)> {
    let mut normalized = sock_path.to_path_buf();
    if let (Some(parent), Some(name)) = (sock_path.parent(), sock_path.file_name())
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        normalized = canon_parent.join(name);
    }
    #[cfg(target_os = "linux")]
    if normalized.as_os_str().len() >= 100
        && let (Some(parent), Some(name)) = (normalized.parent(), normalized.file_name())
    {
        use std::os::fd::AsRawFd;
        let dir_file = std::fs::File::open(parent)?;
        let fd_path = std::path::PathBuf::from(format!(
            "/proc/self/fd/{}/{}",
            dir_file.as_raw_fd(),
            name.to_string_lossy()
        ));
        return Ok((Some(dir_file), fd_path));
    }
    Ok((None, normalized))
}

fn parse_qmp_version(qmp_obj: &Value) -> QmpVersion {
    let qemu = qmp_obj.get("version").and_then(|v| v.get("qemu"));
    let major = qemu
        .and_then(|q| q.get("major"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let minor = qemu
        .and_then(|q| q.get("minor"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let micro = qemu
        .and_then(|q| q.get("micro"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let package = qmp_obj
        .get("version")
        .and_then(|v| v.get("package"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    QmpVersion {
        major,
        minor,
        micro,
        package,
    }
}

fn parse_qmp_event(name: &str, msg: &Value) -> QmpEvent {
    let data = msg.get("data").cloned().unwrap_or(Value::Null);
    match name {
        "SHUTDOWN" => {
            let guest = data.get("guest").and_then(Value::as_bool).unwrap_or(false);
            let reason = data
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_string);
            QmpEvent::Shutdown { guest, reason }
        }
        "STOP" => QmpEvent::Stop,
        "RESUME" => QmpEvent::Resume,
        "MIGRATION" => {
            let status = data
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            QmpEvent::Migration { status }
        }
        other => QmpEvent::Other {
            event: other.to_string(),
            data,
        },
    }
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<usize> {
    out.clear();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total.saturating_add(take) > max_bytes {
                reader.consume(take);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("QMP line exceeded maximum length ({max_bytes} bytes)"),
                ));
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            total += take;
            return Ok(total);
        }
        let take = available.len();
        if total.saturating_add(take) > max_bytes {
            reader.consume(take);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("QMP line exceeded maximum length ({max_bytes} bytes)"),
            ));
        }
        out.extend_from_slice(available);
        reader.consume(take);
        total += take;
    }
}

async fn run_qmp_reader(
    mut reader: BufReader<QmpReadHalf>,
    pending: Arc<PendingQueue>,
    closed: Arc<AtomicBool>,
    events_tx: broadcast::Sender<QmpEvent>,
) {
    let mut raw_line = Vec::new();
    loop {
        match read_line_bounded(&mut reader, &mut raw_line, MAX_QMP_LINE_BYTES).await {
            Ok(0) => break,
            Ok(_) => {
                let line = match std::str::from_utf8(&raw_line) {
                    Ok(s) => s,
                    Err(err) => {
                        warn!(bytes = raw_line.len(), error = %err, "received non-UTF-8 QMP line");
                        let waiter = pending
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .pop_front()
                            .map(|(_, tx)| tx);
                        if let Some(tx) = waiter {
                            let _ = tx.send(Err(QmpError::Protocol(format!(
                                "malformed non-UTF-8 QMP line: {err}"
                            ))));
                        }
                        continue;
                    }
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let msg = match serde_json::from_str::<Value>(trimmed) {
                    Ok(v) => v,
                    Err(err) => {
                        let preview: String = trimmed.chars().take(128).collect();
                        warn!(
                            error = %err,
                            preview = %preview,
                            "received malformed non-JSON QMP line"
                        );
                        let waiter = pending
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .pop_front()
                            .map(|(_, tx)| tx);
                        if let Some(tx) = waiter {
                            let _ = tx.send(Err(QmpError::Protocol(format!(
                                "malformed QMP JSON line: {err}"
                            ))));
                        }
                        continue;
                    }
                };
                if let Some(ev_name) = msg.get("event").and_then(Value::as_str) {
                    let parsed = parse_qmp_event(ev_name, &msg);
                    trace!(event = ?parsed, "received QMP async event");
                    let _ = events_tx.send(parsed);
                    continue;
                }

                let resp_id = msg.get("id").and_then(Value::as_u64);
                let reply = if let Some(err_obj) = msg.get("error") {
                    let class = err_obj
                        .get("class")
                        .and_then(Value::as_str)
                        .unwrap_or("GenericError")
                        .to_string();
                    let desc = err_obj
                        .get("desc")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown QMP error")
                        .to_string();
                    Err(QmpError::Command { class, desc })
                } else if let Some(ret) = msg.get("return") {
                    Ok(ret.clone())
                } else {
                    Err(QmpError::Protocol(format!(
                        "unexpected QMP frame: {trimmed}"
                    )))
                };

                let waiter = {
                    let mut guard = pending.lock().unwrap_or_else(|e| e.into_inner());
                    match resp_id {
                        Some(target_id) => guard
                            .iter()
                            .position(|(id, _)| *id == target_id)
                            .and_then(|pos| guard.remove(pos))
                            .map(|(_, tx)| tx),
                        None => guard.pop_front().map(|(_, tx)| tx),
                    }
                };
                if let Some(tx) = waiter {
                    let _ = tx.send(reply);
                } else if let Some(stale_id) = resp_id {
                    debug!(id = stale_id, "dropping late QMP reply for timed-out or cancelled request");
                }
            }
            Err(err) => {
                warn!(error = %err, "QMP reader terminating on I/O or framing error");
                break;
            }
        }
    }

    closed.store(true, Ordering::Release);
    let mut guard = pending.lock().unwrap_or_else(|e| e.into_inner());
    while let Some((_, tx)) = guard.pop_front() {
        let _ = tx.send(Err(QmpError::Closed));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn qmp_timeout_and_cancel_do_not_misroute_subsequent_replies() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (rd, mut wr) = stream.into_split();
            let mut reader = BufReader::new(rd);
            wr.write_all(
                b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":2,\"micro\":0},\"package\":\"test\"},\"capabilities\":[]}}\n",
            )
            .await
            .unwrap();

            let mut line = String::new();
            let mut delayed_ids: Vec<(u64, String)> = Vec::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let req: Value = serde_json::from_str(&line).unwrap();
                let cmd = req["execute"].as_str().unwrap();
                let id = req["id"].as_u64().unwrap();
                match cmd {
                    "qmp_capabilities" => {
                        wr.write_all(format!("{}\n", json!({"return": {}, "id": id})).as_bytes())
                            .await
                            .unwrap();
                    }
                    "slow-timeout" | "slow-cancel" => {
                        delayed_ids.push((id, cmd.to_string()));
                    }
                    "fast" => {
                        // First flush the late replies from timed-out/cancelled requests to ensure
                        // they never get misrouted to the newer `"fast"` waiter!
                        for (old_id, old_cmd) in delayed_ids.drain(..) {
                            wr.write_all(
                                format!(
                                    "{}\n",
                                    json!({"return": {"cmd": old_cmd}, "id": old_id})
                                )
                                .as_bytes(),
                            )
                            .await
                            .unwrap();
                        }
                        wr.write_all(
                            format!("{}\n", json!({"return": {"cmd": "fast"}, "id": id}))
                                .as_bytes(),
                        )
                        .await
                        .unwrap();
                    }
                    _ => break,
                }
            }
        });

        let client = QmpClient::connect_tcp(addr, Duration::from_secs(2))
            .await
            .unwrap();

        // 1. Trigger RPC timeout.
        let err = client
            .execute_with_timeout("slow-timeout", None, Duration::from_millis(40))
            .await
            .unwrap_err();
        assert!(matches!(err, QmpError::Timeout(_)), "got {err:?}");

        // 2. Trigger explicit future cancellation.
        let cancel_fut = client.execute_with_timeout("slow-cancel", None, Duration::from_secs(5));
        tokio::select! {
            _ = cancel_fut => panic!("slow-cancel unexpectedly completed"),
            _ = tokio::time::sleep(Duration::from_millis(30)) => {}
        }

        // Pending map must have been cleaned up by RAII drop guard.
        assert_eq!(client.pending.lock().unwrap().len(), 0);

        // 3. Subsequent `"fast"` command receives its exact reply despite late old replies arriving first.
        let fast = client
            .execute_with_timeout("fast", None, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(fast["cmd"], "fast");
        assert_eq!(client.pending.lock().unwrap().len(), 0);

        drop(client);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn qmp_malformed_json_line_fails_waiter_without_hanging() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (rd, mut wr) = stream.into_split();
            let mut reader = BufReader::new(rd);
            wr.write_all(
                b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":2,\"micro\":0},\"package\":\"test\"},\"capabilities\":[]}}\n",
            )
            .await
            .unwrap();

            let mut line = String::new();
            // Handshake qmp_capabilities
            reader.read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            wr.write_all(
                format!("{}\n", json!({"return": {}, "id": req["id"]})).as_bytes(),
            )
            .await
            .unwrap();

            // Next command gets corrupted non-JSON line
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            wr.write_all(b"{{{corrupted-not-json\n").await.unwrap();
        });

        let client = QmpClient::connect_tcp(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let err = client
            .execute_with_timeout("query-status", None, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(matches!(err, QmpError::Protocol(_)), "got {err:?}");

        drop(client);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn qmp_read_line_bounded_rejects_oversized_lines() {
        let data = vec![b'a'; 1024];
        let mut reader = BufReader::new(&data[..]);
        let mut buf = Vec::new();
        let err = read_line_bounded(&mut reader, &mut buf, 128)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn qmp_migrate_incoming_event_driven_avoids_polling_storm() {
        use std::sync::atomic::AtomicUsize;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let query_migrate_count = Arc::new(AtomicUsize::new(0));
        let query_status_count = Arc::new(AtomicUsize::new(0));
        let qm_srv = Arc::clone(&query_migrate_count);
        let qs_srv = Arc::clone(&query_status_count);

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (rd, mut wr) = stream.into_split();
            let mut reader = BufReader::new(rd);
            wr.write_all(
                b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":2,\"micro\":0},\"package\":\"test\"},\"capabilities\":[]}}\n",
            )
            .await
            .unwrap();

            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                let req: Value = serde_json::from_str(&line).unwrap();
                let id = req.get("id").cloned().unwrap_or(Value::Null);
                match req["execute"].as_str().unwrap() {
                    "qmp_capabilities" => {
                        wr.write_all(format!("{}\n", json!({"return": {}, "id": id})).as_bytes())
                            .await
                            .unwrap();
                    }
                    "migrate-incoming" => {
                        wr.write_all(format!("{}\n", json!({"return": {}, "id": id})).as_bytes())
                            .await
                            .unwrap();
                        wr.write_all(
                            b"{\"event\":\"MIGRATION\",\"data\":{\"status\":\"active\"}}\n",
                        )
                        .await
                        .unwrap();
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        wr.write_all(
                            b"{\"event\":\"MIGRATION\",\"data\":{\"status\":\"completed\"}}\n",
                        )
                        .await
                        .unwrap();
                    }
                    "query-migrate" => {
                        qm_srv.fetch_add(1, Ordering::Relaxed);
                        wr.write_all(
                            format!(
                                "{}\n",
                                json!({"return": {"status": "active"}, "id": id})
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                    }
                    "query-status" => {
                        qs_srv.fetch_add(1, Ordering::Relaxed);
                        wr.write_all(
                            format!(
                                "{}\n",
                                json!({"return": {"running": false, "singlestep": false, "status": "inmigrate"}, "id": id})
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                    }
                    _ => break,
                }
            }
        });

        let client = QmpClient::connect_tcp(addr, Duration::from_secs(2))
            .await
            .unwrap();
        client
            .migrate_incoming_file_with_timeout(
                Path::new("/tmp/fake-vmstate.bin"),
                Duration::from_secs(2),
            )
            .await
            .unwrap();

        // Backoff is 2 -> 5 -> 10 -> 25 ms, so over 25ms at most ~3 query-migrate polls,
        // and 0 query-status calls because query-migrate already reported `"status": "active"`.
        assert!(
            query_migrate_count.load(Ordering::Relaxed) <= 4,
            "too many query-migrate polls: {}",
            query_migrate_count.load(Ordering::Relaxed)
        );
        assert_eq!(
            query_status_count.load(Ordering::Relaxed),
            0,
            "query-status must not be called when query-migrate reports active status"
        );

        drop(client);
        let _ = srv.await;
    }
}
