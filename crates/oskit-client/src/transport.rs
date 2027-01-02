//! Cross-platform transport layer (Unix socket / Windows named pipe / TCP),
//! lightweight HTTP/1.1 codec, streaming decoders, and Docker hijack/mux streams.

use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use futures_util::Stream;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

use crate::error::{ClientError, Result};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_MUX_FRAME_SIZE: usize = 64 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const STREAM_BUF_SIZE: usize = 32 * 1024;
const MAX_IDLE_CONNS: usize = 8;
const IDLE_CONN_TIMEOUT: Duration = Duration::from_secs(30);
const USER_AGENT: &str = concat!("oskit-client/", env!("CARGO_PKG_VERSION"));

// ---------------------------------------------------------------------------
// Endpoint parsing
// ---------------------------------------------------------------------------

/// Parsed daemon endpoint (`unix://`, `npipe://`, `tcp://`, `http://`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// Unix domain socket path.
    Unix(PathBuf),
    /// Windows named pipe path (normalized to `\\.\pipe\...`).
    NamedPipe(String),
    /// Plain TCP HTTP endpoint.
    Tcp {
        host: String,
        port: u16,
        host_header: String,
    },
}

impl Endpoint {
    /// Default OSKit daemon endpoint for the current platform.
    pub fn default_oskit() -> Self {
        #[cfg(windows)]
        {
            Self::NamedPipe(r"\\.\pipe\oskit".to_string())
        }
        #[cfg(not(windows))]
        {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            Self::Unix(home.join(".oskit").join("run").join("docker.sock"))
        }
    }

    /// Resolve endpoint from `OSKIT_HOST`, then `DOCKER_HOST`, else [`Self::default_oskit`].
    pub fn from_env() -> Result<Self> {
        if let Ok(raw) = std::env::var("OSKIT_HOST") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Self::parse(trimmed);
            }
        }
        if let Ok(raw) = std::env::var("DOCKER_HOST") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Self::parse(trimmed);
            }
        }
        Ok(Self::default_oskit())
    }

    /// Parse a `DOCKER_HOST` / OSKit endpoint URI.
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if let Some(rest) = s.strip_prefix("unix://") {
            if rest.is_empty() {
                return Err(ClientError::InvalidEndpoint(raw.to_string()));
            }
            return Ok(Self::Unix(PathBuf::from(rest)));
        }
        if let Some(rest) = s.strip_prefix("npipe://") {
            let normalized = normalize_named_pipe(rest, raw)?;
            return Ok(Self::NamedPipe(normalized));
        }
        if let Some(rest) = s.strip_prefix("tcp://") {
            return parse_tcp_endpoint(rest, 2375, raw);
        }
        if let Some(rest) = s.strip_prefix("http://") {
            return parse_tcp_endpoint(rest, 80, raw);
        }
        Err(ClientError::InvalidEndpoint(raw.to_string()))
    }

    /// HTTP `Host` header value for requests sent over this endpoint.
    pub fn host_header(&self) -> &str {
        match self {
            Self::Unix(_) | Self::NamedPipe(_) => "localhost",
            Self::Tcp { host_header, .. } => host_header.as_str(),
        }
    }

    /// Open a new raw bidirectional stream to this endpoint.
    pub async fn connect(&self) -> Result<TransportStream> {
        match self {
            Self::Unix(path) => {
                #[cfg(unix)]
                {
                    let stream = tokio::net::UnixStream::connect(path).await?;
                    Ok(TransportStream::Unix(stream))
                }
                #[cfg(not(unix))]
                {
                    Err(ClientError::UnsupportedPlatform(format!(
                        "unix://{}",
                        path.display()
                    )))
                }
            }
            Self::NamedPipe(path) => {
                #[cfg(windows)]
                {
                    connect_named_pipe(path).await
                }
                #[cfg(not(windows))]
                {
                    Err(ClientError::UnsupportedPlatform(format!(
                        "npipe://{path}"
                    )))
                }
            }
            Self::Tcp { host, port, .. } => {
                let stream = TcpStream::connect((host.as_str(), *port)).await?;
                let _ = stream.set_nodelay(true);
                Ok(TransportStream::Tcp(stream))
            }
        }
    }
}

fn normalize_named_pipe(rest: &str, raw: &str) -> Result<String> {
    if rest.is_empty() {
        return Err(ClientError::InvalidEndpoint(raw.to_string()));
    }
    let replaced = rest.replace('/', "\\");
    let stripped = replaced.trim_start_matches('\\');
    if stripped.is_empty() {
        return Err(ClientError::InvalidEndpoint(raw.to_string()));
    }
    let normalized = format!(r"\\{stripped}");
    if !normalized.starts_with(r"\\.\pipe\") && !normalized.contains(r"\pipe\") {
        return Err(ClientError::InvalidEndpoint(raw.to_string()));
    }
    Ok(normalized)
}

fn parse_tcp_endpoint(rest: &str, default_port: u16, raw: &str) -> Result<Endpoint> {
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(ClientError::InvalidEndpoint(raw.to_string()));
    }
    // Reject trailing non-empty path segments to keep endpoint semantics unambiguous.
    if let Some(path) = rest.strip_prefix(authority)
        && !path.is_empty()
        && path != "/"
    {
        return Err(ClientError::InvalidEndpoint(raw.to_string()));
    }

    let (host, port, host_header) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .ok_or_else(|| ClientError::InvalidEndpoint(raw.to_string()))?;
        let ipv6 = &after_bracket[..close];
        if ipv6.is_empty() {
            return Err(ClientError::InvalidEndpoint(raw.to_string()));
        }
        let tail = &after_bracket[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| ClientError::InvalidEndpoint(raw.to_string()))?
        } else {
            return Err(ClientError::InvalidEndpoint(raw.to_string()));
        };
        (ipv6.to_string(), port, format!("[{ipv6}]:{port}"))
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(ClientError::InvalidEndpoint(raw.to_string()));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| ClientError::InvalidEndpoint(raw.to_string()))?;
        (h.to_string(), port, format!("{h}:{port}"))
    } else {
        (
            authority.to_string(),
            default_port,
            format!("{authority}:{default_port}"),
        )
    };

    if port == 0 {
        return Err(ClientError::InvalidEndpoint(raw.to_string()));
    }

    Ok(Endpoint::Tcp {
        host,
        port,
        host_header,
    })
}

#[cfg(windows)]
async fn connect_named_pipe(path: &str) -> Result<TransportStream> {
    use tokio::net::windows::named_pipe::ClientOptions;
    use tokio::time::{Duration, Instant, sleep};

    const ERROR_PIPE_BUSY: i32 = 231;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match ClientOptions::new().open(path) {
            Ok(client) => return Ok(TransportStream::NamedPipe(client)),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && Instant::now() < deadline => {
                sleep(Duration::from_millis(20)).await;
            }
            Err(err) => return Err(err.into()),
        }
    }
}

// ---------------------------------------------------------------------------
// Transport stream
// ---------------------------------------------------------------------------

/// Connected cross-platform byte stream.
pub enum TransportStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(windows)]
    NamedPipe(tokio::net::windows::named_pipe::NamedPipeClient),
    Tcp(TcpStream),
}

impl AsyncRead for TransportStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            Self::NamedPipe(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TransportStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(windows)]
            Self::NamedPipe(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            Self::NamedPipe(s) => Pin::new(s).poll_flush(cx),
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            Self::NamedPipe(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Stream wrapper preserving bytes already read past an HTTP header boundary.
pub struct PrefixedStream<S> {
    prefix: BytesMut,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: BytesMut) -> Self {
        Self { prefix, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            let chunk = self.prefix.split_to(take);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Headers & HTTP/1.1 client codec
// ---------------------------------------------------------------------------

/// Case-insensitive HTTP header list preserving order.
#[derive(Debug, Clone, Default)]
pub struct HeaderMap(Vec<(String, String)>);

impl HeaderMap {
    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.push((name.into().to_ascii_lowercase(), value.into()));
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.0
            .iter()
            .rev()
            .find(|(k, _)| *k == lower)
            .map(|(_, v)| v.as_str())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

/// Low-level HTTP/1.1 response carrying a framed [`BodyReader`].
pub struct HttpResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: BodyReader,
}

impl HttpResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn is_chunked(&self) -> bool {
        self.headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    }

    pub fn content_type(&self) -> Option<&str> {
        self.headers.get("content-type")
    }

    pub async fn read_all_bytes(mut self) -> Result<Bytes> {
        let mut out = Vec::new();
        self.body.read_to_end(&mut out).await?;
        Ok(Bytes::from(out))
    }

    pub async fn into_api_error(mut self) -> ClientError {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        while raw.len() < MAX_ERROR_BODY_BYTES {
            match self.body.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(MAX_ERROR_BODY_BYTES - raw.len());
                    raw.extend_from_slice(&buf[..take]);
                }
                Err(_) => break,
            }
        }
        let message = extract_error_message(&raw);
        ClientError::Api {
            status: self.status,
            message,
        }
    }
}

fn extract_error_message(body: &[u8]) -> String {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body)
        && let Some(msg) = val.get("message").and_then(|v| v.as_str())
    {
        return msg.to_string();
    }
    let text = String::from_utf8_lossy(body).trim().to_string();
    if text.is_empty() {
        "empty error response".to_string()
    } else {
        text
    }
}

struct PooledConn {
    stream: TransportStream,
    last_used: Instant,
}

struct ConnPool {
    idle: Mutex<Vec<PooledConn>>,
}

impl ConnPool {
    fn new() -> Self {
        Self {
            idle: Mutex::new(Vec::with_capacity(MAX_IDLE_CONNS)),
        }
    }

    fn take(&self) -> Option<TransportStream> {
        let now = Instant::now();
        let mut guard = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(conn) = guard.pop() {
            if now.saturating_duration_since(conn.last_used) <= IDLE_CONN_TIMEOUT {
                return Some(conn.stream);
            }
        }
        None
    }

    fn put(&self, stream: TransportStream) {
        let now = Instant::now();
        let mut guard = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|c| now.saturating_duration_since(c.last_used) <= IDLE_CONN_TIMEOUT);
        if guard.len() < MAX_IDLE_CONNS {
            guard.push(PooledConn {
                stream,
                last_used: now,
            });
        }
    }
}

impl fmt::Debug for ConnPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = self.idle.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("ConnPool")
            .field("idle", &len)
            .field("max_idle", &MAX_IDLE_CONNS)
            .finish()
    }
}

/// Framed HTTP/1.1 response body reader (`Content-Length`, `chunked`, empty, or EOF).
///
/// When created from a pooled Keep-Alive request with explicit framing (`Empty`,
/// `Content-Length`, or `Transfer-Encoding: chunked`) and no `Connection: close`,
/// the underlying connection is automatically returned to the pool once the body
/// has been completely and cleanly consumed with zero leftover bytes.
pub struct BodyReader {
    stream: Option<PrefixedStream<TransportStream>>,
    framing: BodyFraming,
    pool: Option<Arc<ConnPool>>,
    reusable: bool,
}

enum BodyFraming {
    Empty,
    ContentLength(u64),
    Chunked(ChunkState),
    UntilEof,
}

enum ChunkState {
    ReadSize,
    ReadData(u64),
    ReadDataCrlf,
    Trailer,
    Done,
}

fn response_allows_keep_alive(http10: bool, headers: &HeaderMap) -> bool {
    let mut saw_keep_alive = false;
    for (k, v) in headers.iter() {
        if k == "connection" {
            for tok in v.split(',') {
                let t = tok.trim();
                if t.eq_ignore_ascii_case("close") {
                    return false;
                }
                if t.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
    }
    if http10 { saw_keep_alive } else { true }
}

impl BodyReader {
    fn from_parts(
        method: &str,
        status: u16,
        http10: bool,
        headers: &HeaderMap,
        stream: PrefixedStream<TransportStream>,
        pool: Option<Arc<ConnPool>>,
    ) -> Result<Self> {
        let no_body = method.eq_ignore_ascii_case("HEAD")
            || (100..200).contains(&status)
            || status == 204
            || status == 304;
        let framing = if no_body {
            BodyFraming::Empty
        } else if headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            BodyFraming::Chunked(ChunkState::ReadSize)
        } else if let Some(cl) = headers.get("content-length") {
            let len = cl
                .trim()
                .parse::<u64>()
                .map_err(|_| ClientError::Protocol(format!("invalid Content-Length `{cl}`")))?;
            if len == 0 {
                BodyFraming::Empty
            } else {
                BodyFraming::ContentLength(len)
            }
        } else {
            BodyFraming::UntilEof
        };

        let framing_reusable = !matches!(framing, BodyFraming::UntilEof);
        let reusable = pool.is_some()
            && framing_reusable
            && response_allows_keep_alive(http10, headers);

        let mut reader = Self {
            stream: Some(stream),
            framing,
            pool,
            reusable,
        };
        if matches!(reader.framing, BodyFraming::Empty) {
            reader.return_conn_if_clean();
        }
        Ok(reader)
    }

    fn return_conn_if_clean(&mut self) {
        if !self.reusable {
            return;
        }
        self.reusable = false;
        if let (Some(pool), Some(stream)) = (self.pool.take(), self.stream.take())
            && stream.prefix.is_empty()
        {
            pool.put(stream.inner);
        }
    }

    fn poll_read_line(
        stream: &mut PrefixedStream<TransportStream>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<BytesMut>>> {
        loop {
            if let Some(pos) = stream.prefix.iter().position(|&b| b == b'\n') {
                return Poll::Ready(Ok(Some(stream.prefix.split_to(pos + 1))));
            }
            if stream.prefix.len() > MAX_LINE_BYTES {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk header line exceeds maximum size",
                )));
            }
            let mut tmp = [0u8; 4096];
            let mut read_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut stream.inner).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(None));
                    }
                    stream.prefix.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncRead for BodyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = &mut *self;
        match &mut this.framing {
            BodyFraming::Empty => Poll::Ready(Ok(())),
            BodyFraming::UntilEof => {
                let Some(stream) = this.stream.as_mut() else {
                    return Poll::Ready(Ok(()));
                };
                Pin::new(stream).poll_read(cx, buf)
            }
            BodyFraming::ContentLength(remaining) => {
                if *remaining == 0 {
                    this.framing = BodyFraming::Empty;
                    this.return_conn_if_clean();
                    return Poll::Ready(Ok(()));
                }
                let Some(stream) = this.stream.as_mut() else {
                    return Poll::Ready(Ok(()));
                };
                let limit = (*remaining).min(buf.remaining() as u64) as usize;
                let mut sub = ReadBuf::new(buf.initialize_unfilled_to(limit));
                match Pin::new(stream).poll_read(cx, &mut sub) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        this.reusable = false;
                        Poll::Ready(Err(e))
                    }
                    Poll::Ready(Ok(())) => {
                        let n = sub.filled().len();
                        if n == 0 {
                            this.reusable = false;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated HTTP response body",
                            )));
                        }
                        buf.advance(n);
                        *remaining -= n as u64;
                        if *remaining == 0 {
                            this.framing = BodyFraming::Empty;
                            this.return_conn_if_clean();
                        }
                        Poll::Ready(Ok(()))
                    }
                }
            }
            BodyFraming::Chunked(state) => loop {
                match state {
                    ChunkState::Done => return Poll::Ready(Ok(())),
                    ChunkState::ReadSize => {
                        let Some(stream) = this.stream.as_mut() else {
                            *state = ChunkState::Done;
                            return Poll::Ready(Ok(()));
                        };
                        let line = match Self::poll_read_line(stream, cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => {
                                this.reusable = false;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(None)) => {
                                this.reusable = false;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "unexpected EOF reading chunk size",
                                )));
                            }
                            Poll::Ready(Ok(Some(l))) => l,
                        };
                        let text = match std::str::from_utf8(&line) {
                            Ok(t) => t,
                            Err(_) => {
                                this.reusable = false;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "non-UTF8 chunk size",
                                )));
                            }
                        };
                        let size_part = text
                            .trim_end_matches(['\r', '\n'])
                            .split(';')
                            .next()
                            .unwrap_or("")
                            .trim();
                        let size = match u64::from_str_radix(size_part, 16) {
                            Ok(sz) => sz,
                            Err(_) => {
                                this.reusable = false;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("invalid chunk size `{size_part}`"),
                                )));
                            }
                        };
                        if size == 0 {
                            *state = ChunkState::Trailer;
                        } else {
                            *state = ChunkState::ReadData(size);
                        }
                    }
                    ChunkState::ReadData(remaining) => {
                        let Some(stream) = this.stream.as_mut() else {
                            *state = ChunkState::Done;
                            return Poll::Ready(Ok(()));
                        };
                        let limit = (*remaining).min(buf.remaining() as u64) as usize;
                        let mut sub = ReadBuf::new(buf.initialize_unfilled_to(limit));
                        match Pin::new(stream).poll_read(cx, &mut sub) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => {
                                this.reusable = false;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(())) => {
                                let n = sub.filled().len();
                                if n == 0 {
                                    this.reusable = false;
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "unexpected EOF reading chunk payload",
                                    )));
                                }
                                buf.advance(n);
                                *remaining -= n as u64;
                                if *remaining == 0 {
                                    *state = ChunkState::ReadDataCrlf;
                                }
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }
                    ChunkState::ReadDataCrlf => {
                        let Some(stream) = this.stream.as_mut() else {
                            *state = ChunkState::Done;
                            return Poll::Ready(Ok(()));
                        };
                        let line = match Self::poll_read_line(stream, cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => {
                                this.reusable = false;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(None)) => {
                                this.reusable = false;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "unexpected EOF after chunk payload",
                                )));
                            }
                            Poll::Ready(Ok(Some(l))) => l,
                        };
                        if line.as_ref() != b"\r\n" && line.as_ref() != b"\n" {
                            this.reusable = false;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "missing CRLF after chunk payload",
                            )));
                        }
                        *state = ChunkState::ReadSize;
                    }
                    ChunkState::Trailer => {
                        let Some(stream) = this.stream.as_mut() else {
                            *state = ChunkState::Done;
                            return Poll::Ready(Ok(()));
                        };
                        let line = match Self::poll_read_line(stream, cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => {
                                this.reusable = false;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(None)) => {
                                // Peer closed before final CRLF: do not recycle connection.
                                this.reusable = false;
                                *state = ChunkState::Done;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Ok(Some(l))) => l,
                        };
                        if line.as_ref() == b"\r\n" || line.as_ref() == b"\n" {
                            *state = ChunkState::Done;
                            this.return_conn_if_clean();
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            },
        }
    }
}

/// Async byte stream wrapping [`BodyReader`], usable as both [`Stream`] and [`AsyncRead`].
pub struct ByteStream {
    reader: BodyReader,
    tmp: Box<[u8]>,
    eof: bool,
}

impl ByteStream {
    pub fn new(reader: BodyReader) -> Self {
        Self {
            reader,
            tmp: vec![0u8; STREAM_BUF_SIZE].into_boxed_slice(),
            eof: false,
        }
    }

    /// Consume the entire stream into a single [`Bytes`] buffer.
    pub async fn collect_bytes(mut self) -> Result<Bytes> {
        let mut out = Vec::new();
        self.reader.read_to_end(&mut out).await?;
        Ok(Bytes::from(out))
    }
}

impl AsyncRead for ByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl Stream for ByteStream {
    type Item = Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.eof {
            return Poll::Ready(None);
        }
        let this = &mut *self;
        let mut read_buf = ReadBuf::new(&mut this.tmp);
        match Pin::new(&mut this.reader).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => {
                this.eof = true;
                Poll::Ready(Some(Err(err.into())))
            }
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if filled.is_empty() {
                    this.eof = true;
                    Poll::Ready(None)
                } else {
                    Poll::Ready(Some(Ok(Bytes::copy_from_slice(filled))))
                }
            }
        }
    }
}

/// Async NDJSON stream decoding one JSON value per newline-delimited frame.
pub struct NdjsonStream<T> {
    reader: BodyReader,
    buf: BytesMut,
    eof: bool,
    _marker: PhantomData<fn() -> T>,
}

impl<T> NdjsonStream<T> {
    pub fn new(reader: BodyReader) -> Self {
        Self {
            reader,
            buf: BytesMut::with_capacity(4096),
            eof: false,
            _marker: PhantomData,
        }
    }
}

impl<T: DeserializeOwned> Stream for NdjsonStream<T> {
    type Item = Result<T>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        loop {
            if let Some(pos) = this.buf.iter().position(|&b| b == b'\n') {
                let line = this.buf.split_to(pos + 1);
                let trimmed = trim_json_line(&line);
                if trimmed.is_empty() {
                    continue;
                }
                return Poll::Ready(Some(serde_json::from_slice(trimmed).map_err(Into::into)));
            }
            if this.eof {
                if !this.buf.is_empty() {
                    let tail = this.buf.split();
                    let trimmed = trim_json_line(&tail);
                    if !trimmed.is_empty() {
                        return Poll::Ready(Some(
                            serde_json::from_slice(trimmed).map_err(Into::into),
                        ));
                    }
                }
                return Poll::Ready(None);
            }
            if this.buf.len() > MAX_LINE_BYTES {
                this.eof = true;
                return Poll::Ready(Some(Err(ClientError::Protocol(
                    "NDJSON line exceeds maximum allowed size".to_string(),
                ))));
            }
            let mut tmp = [0u8; 8192];
            let mut read_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.reader).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => {
                    this.eof = true;
                    return Poll::Ready(Some(Err(err.into())));
                }
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        this.eof = true;
                    } else {
                        this.buf.extend_from_slice(filled);
                    }
                }
            }
        }
    }
}

fn trim_json_line(line: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = line.len();
    while start < end && line[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && line[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &line[start..end]
}

// ---------------------------------------------------------------------------
// Docker 8-byte multiplexed stream protocol & HijackedStream
// ---------------------------------------------------------------------------

/// Docker 8-byte multiplexed stream channel identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamType {
    Stdin = 0,
    Stdout = 1,
    Stderr = 2,
}

impl StreamType {
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Self::Stdin),
            1 => Ok(Self::Stdout),
            2 => Ok(Self::Stderr),
            other => Err(ClientError::Protocol(format!(
                "invalid Docker mux stream type byte: {other}"
            ))),
        }
    }
}

/// Decoded frame from container logs or a hijacked multiplexed stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFrame {
    pub stream: StreamType,
    pub data: Bytes,
}

/// Encode a single Docker 8-byte multiplexed frame:
/// `[stream_type: 1B][0,0,0][size: u32 BE][payload]`.
pub fn encode_mux_frame(stream: StreamType, data: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(8 + data.len());
    out.extend_from_slice(&[stream as u8, 0, 0, 0]);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out.freeze()
}

/// Incremental, cancel-safe Docker 8-byte multiplexed stream decoder.
pub struct MuxDecoder<R> {
    reader: R,
    state: MuxState,
    eof: bool,
}

enum MuxState {
    Header {
        buf: [u8; 8],
        filled: usize,
    },
    Payload {
        stream: StreamType,
        buf: Vec<u8>,
        filled: usize,
    },
}

impl<R: AsyncRead + Unpin> MuxDecoder<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            state: MuxState::Header {
                buf: [0u8; 8],
                filled: 0,
            },
            eof: false,
        }
    }

    /// Read the next multiplexed frame, returning `Ok(None)` on clean EOF.
    pub async fn next_frame(&mut self) -> Result<Option<LogFrame>> {
        futures_util::future::poll_fn(|cx| self.poll_next_frame(cx)).await
    }

    pub fn poll_next_frame(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<LogFrame>>> {
        if self.eof {
            return Poll::Ready(Ok(None));
        }

        loop {
            match &mut self.state {
                MuxState::Header { buf, filled } => {
                    let mut read_buf = ReadBuf::new(&mut buf[*filled..]);
                    match Pin::new(&mut self.reader).poll_read(cx, &mut read_buf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => {
                            self.eof = true;
                            return Poll::Ready(Err(err.into()));
                        }
                        Poll::Ready(Ok(())) => {
                            let n = read_buf.filled().len();
                            if n == 0 {
                                self.eof = true;
                                if *filled == 0 {
                                    return Poll::Ready(Ok(None));
                                }
                                return Poll::Ready(Err(ClientError::Protocol(
                                    "unexpected EOF in middle of Docker mux header".to_string(),
                                )));
                            }
                            *filled += n;
                            if *filled == 8 {
                                let stream = match StreamType::from_byte(buf[0]) {
                                    Ok(s) => s,
                                    Err(e) => {
                                        self.eof = true;
                                        return Poll::Ready(Err(e));
                                    }
                                };
                                if buf[1] != 0 || buf[2] != 0 || buf[3] != 0 {
                                    self.eof = true;
                                    return Poll::Ready(Err(ClientError::Protocol(format!(
                                        "invalid Docker mux reserved bytes: {:?}",
                                        &buf[1..4]
                                    ))));
                                }
                                let size = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]])
                                    as usize;
                                if size > MAX_MUX_FRAME_SIZE {
                                    self.eof = true;
                                    return Poll::Ready(Err(ClientError::Protocol(format!(
                                        "Docker mux frame too large: {size} bytes"
                                    ))));
                                }
                                if size == 0 {
                                    *filled = 0;
                                    continue;
                                }
                                self.state = MuxState::Payload {
                                    stream,
                                    buf: vec![0u8; size],
                                    filled: 0,
                                };
                            }
                        }
                    }
                }
                MuxState::Payload {
                    stream,
                    buf,
                    filled,
                } => {
                    let mut read_buf = ReadBuf::new(&mut buf[*filled..]);
                    match Pin::new(&mut self.reader).poll_read(cx, &mut read_buf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => {
                            self.eof = true;
                            return Poll::Ready(Err(err.into()));
                        }
                        Poll::Ready(Ok(())) => {
                            let n = read_buf.filled().len();
                            if n == 0 {
                                self.eof = true;
                                return Poll::Ready(Err(ClientError::Protocol(
                                    "unexpected EOF in middle of Docker mux payload".to_string(),
                                )));
                            }
                            *filled += n;
                            if *filled == buf.len() {
                                let stream_kind = *stream;
                                let payload = std::mem::take(buf);
                                self.state = MuxState::Header {
                                    buf: [0u8; 8],
                                    filled: 0,
                                };
                                return Poll::Ready(Ok(Some(LogFrame {
                                    stream: stream_kind,
                                    data: Bytes::from(payload),
                                })));
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Async stream of [`LogFrame`] decoded from either multiplexed or raw TTY log streams.
pub struct LogStream {
    inner: LogStreamInner,
}

enum LogStreamInner {
    Mux(MuxDecoder<BodyReader>),
    Raw {
        reader: BodyReader,
        tmp: Box<[u8]>,
        eof: bool,
    },
}

impl LogStream {
    pub fn muxed(reader: BodyReader) -> Self {
        Self {
            inner: LogStreamInner::Mux(MuxDecoder::new(reader)),
        }
    }

    pub fn raw(reader: BodyReader) -> Self {
        Self {
            inner: LogStreamInner::Raw {
                reader,
                tmp: vec![0u8; STREAM_BUF_SIZE].into_boxed_slice(),
                eof: false,
            },
        }
    }
}

impl Stream for LogStream {
    type Item = Result<LogFrame>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match &mut self.inner {
            LogStreamInner::Mux(decoder) => match decoder.poll_next_frame(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(Some(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Ok(None)) => Poll::Ready(None),
                Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
            },
            LogStreamInner::Raw { reader, tmp, eof } => {
                if *eof {
                    return Poll::Ready(None);
                }
                let mut read_buf = ReadBuf::new(tmp);
                match Pin::new(reader).poll_read(cx, &mut read_buf) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(err)) => {
                        *eof = true;
                        Poll::Ready(Some(Err(err.into())))
                    }
                    Poll::Ready(Ok(())) => {
                        let filled = read_buf.filled();
                        if filled.is_empty() {
                            *eof = true;
                            Poll::Ready(None)
                        } else {
                            Poll::Ready(Some(Ok(LogFrame {
                                stream: StreamType::Stdout,
                                data: Bytes::copy_from_slice(filled),
                            })))
                        }
                    }
                }
            }
        }
    }
}

/// Owned read half returned by [`HijackedStream::into_split`].
pub type HijackedReader = ReadHalf<PrefixedStream<TransportStream>>;

/// Owned write half returned by [`HijackedStream::into_split`] or [`HijackedStream::into_mux_split`].
pub struct HijackedWriter {
    inner: WriteHalf<PrefixedStream<TransportStream>>,
}

impl HijackedWriter {
    /// Write raw stdin bytes (standard Docker attach/exec stdin format).
    pub async fn write_stdin(&mut self, data: &[u8]) -> Result<()> {
        self.inner.write_all(data).await?;
        self.inner.flush().await?;
        Ok(())
    }

    /// Write a Docker 8-byte multiplexed frame (for custom protocols expecting framed stdin).
    pub async fn write_mux_frame(&mut self, stream: StreamType, data: &[u8]) -> Result<()> {
        let frame = encode_mux_frame(stream, data);
        self.inner.write_all(&frame).await?;
        self.inner.flush().await?;
        Ok(())
    }

    /// Half-close the write side to signal stdin EOF while continuing to read output.
    pub async fn shutdown(&mut self) -> Result<()> {
        self.inner.shutdown().await?;
        Ok(())
    }
}

impl AsyncWrite for HijackedWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Read half returned by [`HijackedStream::into_mux_split`].
pub struct MuxReader {
    inner: MuxReaderInner,
}

enum MuxReaderInner {
    Mux(MuxDecoder<HijackedReader>),
    Raw {
        reader: HijackedReader,
        tmp: Box<[u8]>,
        eof: bool,
    },
}

impl MuxReader {
    /// Read the next output frame (`Stdout` / `Stderr`), or raw `Stdout` chunk in TTY mode.
    pub async fn next_frame(&mut self) -> Result<Option<LogFrame>> {
        futures_util::future::poll_fn(|cx| self.poll_next_frame(cx)).await
    }

    fn poll_next_frame(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<LogFrame>>> {
        match &mut self.inner {
            MuxReaderInner::Mux(decoder) => decoder.poll_next_frame(cx),
            MuxReaderInner::Raw { reader, tmp, eof } => {
                if *eof {
                    return Poll::Ready(Ok(None));
                }
                let mut read_buf = ReadBuf::new(tmp);
                match Pin::new(reader).poll_read(cx, &mut read_buf) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(err)) => {
                        *eof = true;
                        Poll::Ready(Err(err.into()))
                    }
                    Poll::Ready(Ok(())) => {
                        let filled = read_buf.filled();
                        if filled.is_empty() {
                            *eof = true;
                            Poll::Ready(Ok(None))
                        } else {
                            Poll::Ready(Ok(Some(LogFrame {
                                stream: StreamType::Stdout,
                                data: Bytes::copy_from_slice(filled),
                            })))
                        }
                    }
                }
            }
        }
    }
}

impl Stream for MuxReader {
    type Item = Result<LogFrame>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.poll_next_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(frame))) => Poll::Ready(Some(Ok(frame))),
            Poll::Ready(Ok(None)) => Poll::Ready(None),
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
        }
    }
}

/// Bidirectional upgraded stream returned by `attach_container` and `start_exec`.
pub struct HijackedStream {
    stream: PrefixedStream<TransportStream>,
    status: u16,
    headers: HeaderMap,
    tty: bool,
}

impl HijackedStream {
    /// HTTP status code received during connection upgrade (`101` or `200`).
    pub fn status(&self) -> u16 {
        self.status
    }

    /// HTTP headers returned by the server alongside the upgrade response.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns `true` when the stream carries raw TTY bytes instead of 8-byte mux frames.
    pub fn is_raw(&self) -> bool {
        self.tty
            || self
                .headers
                .get("content-type")
                .is_some_and(|v| v.to_ascii_lowercase().contains("raw-stream"))
    }

    /// Split into raw owned read and write halves for concurrent bidirectional I/O.
    pub fn into_split(self) -> (HijackedReader, HijackedWriter) {
        let (r, w) = tokio::io::split(self.stream);
        (r, HijackedWriter { inner: w })
    }

    /// Split into a frame-decoding reader (or raw stdout chunks in TTY mode) and write half.
    pub fn into_mux_split(self) -> (MuxReader, HijackedWriter) {
        let raw = self.is_raw();
        let (r, w) = tokio::io::split(self.stream);
        let reader = if raw {
            MuxReader {
                inner: MuxReaderInner::Raw {
                    reader: r,
                    tmp: vec![0u8; STREAM_BUF_SIZE].into_boxed_slice(),
                    eof: false,
                },
            }
        } else {
            MuxReader {
                inner: MuxReaderInner::Mux(MuxDecoder::new(r)),
            }
        };
        (reader, HijackedWriter { inner: w })
    }

    /// Drain the stream to EOF into `(stdout, stderr)`.
    pub async fn read_to_output(self) -> Result<(Bytes, Bytes)> {
        let (mut reader, _writer) = self.into_mux_split();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        while let Some(frame) = reader.next_frame().await? {
            match frame.stream {
                StreamType::Stderr => stderr.extend_from_slice(&frame.data),
                StreamType::Stdout | StreamType::Stdin => stdout.extend_from_slice(&frame.data),
            }
        }
        Ok((Bytes::from(stdout), Bytes::from(stderr)))
    }
}

impl AsyncRead for HijackedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for HijackedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Transport HTTP requester
// ---------------------------------------------------------------------------

/// Reusable endpoint configuration with lightweight HTTP/1.1 Keep-Alive connection pooling.
#[derive(Debug, Clone)]
pub struct Transport {
    endpoint: Endpoint,
    api_version: String,
    pool: Arc<ConnPool>,
}

impl Transport {
    pub fn new(endpoint: Endpoint, api_version: impl Into<String>) -> Self {
        Self {
            endpoint,
            api_version: api_version.into(),
            pool: Arc::new(ConnPool::new()),
        }
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn api_version(&self) -> &str {
        &self.api_version
    }

    pub fn set_api_version(&mut self, version: impl Into<String>) {
        self.api_version = version.into();
    }

    /// Prefix a Docker Engine API path with `/<api_version>` when configured.
    pub fn versioned_path(&self, path: &str) -> String {
        let ver = self.api_version.trim_matches('/');
        if ver.is_empty() {
            path.to_string()
        } else if path.starts_with('/') {
            format!("/{ver}{path}")
        } else {
            format!("/{ver}/{path}")
        }
    }

    /// Send an HTTP/1.1 request with an optional buffered body using the Keep-Alive pool.
    ///
    /// If a pooled connection was closed by the peer while idle (write failure or EOF/reset
    /// before receiving any response byte), a fresh connection is opened transparently and
    /// the request is resent once.
    pub async fn request(
        &self,
        method: &str,
        path_and_query: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        let explicit_close = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("connection")
                && v.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        });
        if explicit_close {
            return self
                .request_close(method, path_and_query, headers, body)
                .await;
        }

        if let Some(pooled_stream) = self.pool.take() {
            match self
                .send_buffered_on_stream(
                    pooled_stream,
                    method,
                    path_and_query,
                    headers,
                    body,
                    ConnMode::KeepAlive,
                    Some(Arc::clone(&self.pool)),
                )
                .await
            {
                Ok(resp) => return Ok(resp),
                Err(SendError::StaleConnection) => {
                    // Peer closed the idle pooled connection; transparently retry on a fresh socket.
                }
                Err(SendError::Fatal(err)) => return Err(err),
            }
        }

        let fresh = self.endpoint.connect().await?;
        self.send_buffered_on_stream(
            fresh,
            method,
            path_and_query,
            headers,
            body,
            ConnMode::KeepAlive,
            Some(Arc::clone(&self.pool)),
        )
        .await
        .map_err(SendError::into_client_error)
    }

    /// Send an HTTP/1.1 request on a dedicated, non-pooled connection with `Connection: close`.
    /// Intended for long-lived streaming responses (`events`, `logs -f`, `stats`, archive downloads).
    pub async fn request_close(
        &self,
        method: &str,
        path_and_query: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        let stream = self.endpoint.connect().await?;
        self.send_buffered_on_stream(
            stream,
            method,
            path_and_query,
            headers,
            body,
            ConnMode::Close,
            None,
        )
        .await
        .map_err(SendError::into_client_error)
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_buffered_on_stream(
        &self,
        mut stream: TransportStream,
        method: &str,
        path_and_query: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        conn_mode: ConnMode,
        pool: Option<Arc<ConnPool>>,
    ) -> std::result::Result<HttpResponse, SendError> {
        let write_res: Result<()> = async {
            write_request_head(
                &mut stream,
                method,
                path_and_query,
                self.endpoint.host_header(),
                headers,
                body.map(|b| b.len()),
                false,
                conn_mode,
            )
            .await?;
            if let Some(bytes) = body {
                stream.write_all(bytes).await?;
            }
            stream.flush().await?;
            Ok(())
        }
        .await;

        if let Err(err) = write_res {
            if is_stale_io_error(&err) {
                return Err(SendError::StaleConnection);
            }
            return Err(SendError::Fatal(err));
        }

        let (status, http10, resp_headers, prefixed) = read_response_head(stream).await?;
        let body_reader = BodyReader::from_parts(method, status, http10, &resp_headers, prefixed, pool)
            .map_err(SendError::Fatal)?;
        Ok(HttpResponse {
            status,
            headers: resp_headers,
            body: body_reader,
        })
    }

    /// Send an HTTP/1.1 request streaming an arbitrary async reader via chunked encoding.
    pub async fn request_stream<R: AsyncRead + Unpin + Send>(
        &self,
        method: &str,
        path_and_query: &str,
        headers: &[(&str, &str)],
        mut body: R,
    ) -> Result<HttpResponse> {
        let mut stream = self.endpoint.connect().await?;
        write_request_head(
            &mut stream,
            method,
            path_and_query,
            self.endpoint.host_header(),
            headers,
            None,
            true,
            ConnMode::Close,
        )
        .await?;

        let mut buf = vec![0u8; STREAM_BUF_SIZE];
        loop {
            let n = body.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let size_line = format!("{n:x}\r\n");
            stream.write_all(size_line.as_bytes()).await?;
            stream.write_all(&buf[..n]).await?;
            stream.write_all(b"\r\n").await?;
        }
        stream.write_all(b"0\r\n\r\n").await?;
        stream.flush().await?;

        let (status, http10, resp_headers, prefixed) = read_response_head(stream)
            .await
            .map_err(SendError::into_client_error)?;
        let body_reader =
            BodyReader::from_parts(method, status, http10, &resp_headers, prefixed, None)?;
        Ok(HttpResponse {
            status,
            headers: resp_headers,
            body: body_reader,
        })
    }

    /// Send an HTTP/1.1 request and return a [`HijackedStream`].
    ///
    /// When `upgrade` is `true`, sends `Connection: Upgrade` and `Upgrade: tcp` and accepts
    /// `101 Switching Protocols` or `200 OK`. When `upgrade` is `false` (e.g. detached exec),
    /// sends a regular HTTP/1.1 request and accepts `200 OK` / `204 No Content`.
    pub async fn request_upgrade(
        &self,
        method: &str,
        path_and_query: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        tty: bool,
        upgrade: bool,
    ) -> Result<HijackedStream> {
        let mut stream = self.endpoint.connect().await?;
        let mut req_headers: Vec<(&str, &str)> = Vec::with_capacity(headers.len() + 2);
        req_headers.extend_from_slice(headers);
        if upgrade {
            req_headers.push(("Connection", "Upgrade"));
            req_headers.push(("Upgrade", "tcp"));
        }

        write_request_head(
            &mut stream,
            method,
            path_and_query,
            self.endpoint.host_header(),
            &req_headers,
            body.map(|b| b.len()),
            false,
            if upgrade {
                ConnMode::Omit
            } else {
                ConnMode::Close
            },
        )
        .await?;
        if let Some(bytes) = body {
            stream.write_all(bytes).await?;
        }
        stream.flush().await?;

        let (status, http10, resp_headers, prefixed) = read_response_head(stream)
            .await
            .map_err(SendError::into_client_error)?;
        let ok = if upgrade {
            status == 101 || status == 200
        } else {
            (200..300).contains(&status)
        };
        if ok {
            return Ok(HijackedStream {
                stream: prefixed,
                status,
                headers: resp_headers,
                tty,
            });
        }

        let body_reader =
            BodyReader::from_parts(method, status, http10, &resp_headers, prefixed, None)?;
        let resp = HttpResponse {
            status,
            headers: resp_headers,
            body: body_reader,
        };
        let err = resp.into_api_error().await;
        let body = match err {
            ClientError::Api { message, .. } => message,
            other => other.to_string(),
        };
        Err(ClientError::UpgradeFailed { status, body })
    }
}

#[derive(Clone, Copy)]
enum ConnMode {
    KeepAlive,
    Close,
    Omit,
}

enum SendError {
    StaleConnection,
    Fatal(ClientError),
}

impl SendError {
    fn into_client_error(self) -> ClientError {
        match self {
            Self::StaleConnection => ClientError::Protocol(
                "unexpected EOF reading HTTP response headers".to_string(),
            ),
            Self::Fatal(e) => e,
        }
    }
}

fn is_stale_io_error(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::Io(io_err)
            if matches!(
                io_err.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::UnexpectedEof
            )
    )
}

#[allow(clippy::too_many_arguments)]
async fn write_request_head(
    stream: &mut TransportStream,
    method: &str,
    path_and_query: &str,
    host_header: &str,
    headers: &[(&str, &str)],
    content_length: Option<usize>,
    chunked: bool,
    conn_mode: ConnMode,
) -> Result<()> {
    let mut head = String::with_capacity(256);
    head.push_str(method);
    head.push(' ');
    head.push_str(path_and_query);
    head.push_str(" HTTP/1.1\r\n");
    head.push_str("Host: ");
    head.push_str(host_header);
    head.push_str("\r\nUser-Agent: ");
    head.push_str(USER_AGENT);
    head.push_str("\r\n");

    let mut has_connection = false;
    let mut has_content_length = false;
    let mut has_transfer_encoding = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            has_connection = true;
        } else if k.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        }
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }

    if chunked && !has_transfer_encoding {
        head.push_str("Transfer-Encoding: chunked\r\n");
    } else if !has_content_length {
        if let Some(len) = content_length {
            head.push_str(&format!("Content-Length: {len}\r\n"));
        } else if method.eq_ignore_ascii_case("POST") || method.eq_ignore_ascii_case("PUT") {
            head.push_str("Content-Length: 0\r\n");
        }
    }

    if !has_connection {
        match conn_mode {
            ConnMode::KeepAlive => head.push_str("Connection: keep-alive\r\n"),
            ConnMode::Close => head.push_str("Connection: close\r\n"),
            ConnMode::Omit => {}
        }
    }

    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    Ok(())
}

async fn read_response_head(
    mut stream: TransportStream,
) -> std::result::Result<(u16, bool, HeaderMap, PrefixedStream<TransportStream>), SendError> {
    let mut buf = BytesMut::with_capacity(1024);
    let mut tmp = [0u8; 4096];

    loop {
        if let Some(end) = find_header_end(&buf) {
            let head_bytes = buf.split_to(end);
            let (status, http10, headers) =
                parse_response_head(&head_bytes).map_err(SendError::Fatal)?;
            if status == 100 {
                // Informational `100 Continue`: discard and wait for final status line.
                continue;
            }
            return Ok((status, http10, headers, PrefixedStream::new(stream, buf)));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(SendError::Fatal(ClientError::Protocol(
                "HTTP response headers exceed maximum size".to_string(),
            )));
        }
        match stream.read(&mut tmp).await {
            Ok(0) => {
                if buf.is_empty() {
                    return Err(SendError::StaleConnection);
                }
                return Err(SendError::Fatal(ClientError::Protocol(
                    "unexpected EOF reading HTTP response headers".to_string(),
                )));
            }
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(io_err) => {
                let err = ClientError::Io(io_err);
                if buf.is_empty() && is_stale_io_error(&err) {
                    return Err(SendError::StaleConnection);
                }
                return Err(SendError::Fatal(err));
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn parse_response_head(raw: &[u8]) -> Result<(u16, bool, HeaderMap)> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| ClientError::Protocol("HTTP response headers are not valid UTF-8".into()))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ClientError::Protocol("missing HTTP status line".into()))?;
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| ClientError::Protocol(format!("malformed status line `{status_line}`")))?;
    if !version.starts_with("HTTP/1.") {
        return Err(ClientError::Protocol(format!(
            "unsupported HTTP version `{version}`"
        )));
    }
    let http10 = version.eq_ignore_ascii_case("HTTP/1.0");
    let code_str = parts
        .next()
        .ok_or_else(|| ClientError::Protocol(format!("missing status code in `{status_line}`")))?;
    let status = code_str
        .parse::<u16>()
        .map_err(|_| ClientError::Protocol(format!("invalid status code `{code_str}`")))?;

    let mut headers = HeaderMap::default();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| ClientError::Protocol(format!("malformed header line `{line}`")))?;
        headers.insert(name.trim(), value.trim());
    }
    Ok((status, http10, headers))
}

// ---------------------------------------------------------------------------
// URL percent-encoding helpers
// ---------------------------------------------------------------------------

/// Percent-encode a path segment or query component per RFC 3986 unreserved rules.
pub fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Build a URL path with encoded query parameters.
pub fn build_url(path: &str, params: &[(&str, String)]) -> String {
    if params.is_empty() {
        return path.to_string();
    }
    let mut out = String::from(path);
    out.push('?');
    for (idx, (k, v)) in params.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(&percent_encode(k));
        out.push('=');
        out.push_str(&percent_encode(v));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::TcpListener;

    use super::*;

    async fn read_one_req_head(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<String> {
        let mut tmp = [0u8; 2048];
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..pos + 4]).into_owned();
                buf.drain(..pos + 4);
                return Some(head);
            }
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    #[tokio::test]
    async fn keep_alive_reuses_single_connection_for_content_length_and_chunked() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);

        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                accepted_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut seq = 0usize;
                    while let Some(head) = read_one_req_head(&mut sock, &mut buf).await {
                        seq += 1;
                        assert!(
                            head.to_ascii_lowercase().contains("connection: keep-alive"),
                            "expected keep-alive request header, got:\n{head}"
                        );
                        if head.starts_with("GET /chunked ") {
                            let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
                            sock.write_all(resp.as_bytes()).await.unwrap();
                        } else if head.starts_with("GET /empty ") {
                            let resp = "HTTP/1.1 204 No Content\r\n\r\n";
                            sock.write_all(resp.as_bytes()).await.unwrap();
                        } else {
                            let body = format!("ok-{seq}");
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            sock.write_all(resp.as_bytes()).await.unwrap();
                        }
                        sock.flush().await.unwrap();
                    }
                });
            }
        });

        let transport = Transport::new(
            Endpoint::parse(&format!("http://{addr}")).unwrap(),
            "",
        );

        let b1 = transport
            .request("GET", "/one", &[], None)
            .await
            .unwrap()
            .read_all_bytes()
            .await
            .unwrap();
        assert_eq!(b1.as_ref(), b"ok-1");

        let b2 = transport
            .request("GET", "/chunked", &[], None)
            .await
            .unwrap()
            .read_all_bytes()
            .await
            .unwrap();
        assert_eq!(b2.as_ref(), b"hello world");

        let r3 = transport.request("GET", "/empty", &[], None).await.unwrap();
        assert_eq!(r3.status, 204);
        // Drop without calling read_all_bytes: 204 No Content should already have returned conn.
        drop(r3);

        let b4 = transport
            .request("GET", "/four", &[], None)
            .await
            .unwrap()
            .read_all_bytes()
            .await
            .unwrap();
        assert_eq!(b4.as_ref(), b"ok-4");

        // All 4 requests must have reused the exact same TCP connection!
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        srv.abort();
    }

    #[tokio::test]
    async fn keep_alive_transparently_reconnects_after_server_closes_idle_conn() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);

        // Server serves 1 request WITHOUT `Connection: close` and then immediately closes the socket!
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let conn_no = accepted_srv.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    if read_one_req_head(&mut sock, &mut buf).await.is_some() {
                        let body = format!("conn-{conn_no}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.flush().await;
                        let _ = sock.shutdown().await;
                    }
                });
            }
        });

        let transport = Transport::new(
            Endpoint::parse(&format!("http://{addr}")).unwrap(),
            "",
        );

        let b1 = transport
            .request("GET", "/first", &[], None)
            .await
            .unwrap()
            .read_all_bytes()
            .await
            .unwrap();
        assert_eq!(b1.as_ref(), b"conn-1");

        // Give the server task a moment to complete TCP FIN before reusing the pooled socket.
        tokio::time::sleep(Duration::from_millis(20)).await;

        let b2 = transport
            .request("GET", "/second", &[], None)
            .await
            .unwrap()
            .read_all_bytes()
            .await
            .unwrap();
        assert_eq!(b2.as_ref(), b"conn-2");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        srv.abort();
    }

    #[tokio::test]
    async fn response_with_connection_close_or_eof_framing_is_not_pooled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);

        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let conn_no = accepted_srv.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    if let Some(head) = read_one_req_head(&mut sock, &mut buf).await {
                        if head.starts_with("GET /eof ") {
                            // No Content-Length and not chunked -> framed by EOF.
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\n\r\neof-body")
                                .await;
                        } else {
                            let body = format!("closed-{conn_no}");
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                        let _ = sock.flush().await;
                        let _ = sock.shutdown().await;
                    }
                });
            }
        });

        let transport = Transport::new(
            Endpoint::parse(&format!("http://{addr}")).unwrap(),
            "",
        );

        let b1 = transport
            .request("GET", "/close", &[], None)
            .await
            .unwrap()
            .read_all_bytes()
            .await
            .unwrap();
        assert_eq!(b1.as_ref(), b"closed-1");
        assert!(transport.pool.take().is_none(), "Connection: close must not be pooled");

        let b2 = transport
            .request("GET", "/eof", &[], None)
            .await
            .unwrap()
            .read_all_bytes()
            .await
            .unwrap();
        assert_eq!(b2.as_ref(), b"eof-body");
        assert!(transport.pool.take().is_none(), "EOF-framed response must not be pooled");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        srv.abort();
    }
}
