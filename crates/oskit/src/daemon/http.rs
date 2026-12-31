//! Zero-framework async HTTP/1.1 server for `oskitd` with native Docker API version
//! negotiation (`/v1.24`..`/v1.50+`), `Expect: 100-continue`, chunked request/response
//! streaming, and `101 UPGRADED` bidirectional raw/multiplexed stream hijacking.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use serde::Serialize;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

pub const API_VERSION: &str = "1.48";
pub const MIN_API_VERSION: (u32, u32) = (1, 24);

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BUFFERED_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4096;

/// Trait alias for bidirectional async transport connections (Unix socket, TCP, Named Pipe).
pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncIo for T {}

pub type BoxIo = Box<dyn AsyncIo>;

/// Stream wrapper replaying any bytes buffered past `\r\n\r\n` before reading the inner socket.
pub struct PrefixedIo {
    prefix: BytesMut,
    inner: BoxIo,
}

impl PrefixedIo {
    pub fn new(inner: BoxIo, prefix: BytesMut) -> Self {
        Self { prefix, inner }
    }
}

impl AsyncRead for PrefixedIo {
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

impl AsyncWrite for PrefixedIo {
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

/// Parsed HTTP/1.1 request passed to the engine router.
pub struct HttpReq {
    pub method: String,
    /// Percent-decoded path with `/v1.xx` prefix stripped (e.g. `/images/127.0.0.1:5000/foo:1/json`).
    pub path: String,
    pub api_version: Option<(u32, u32)>,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    /// Buffered body for control endpoints, or empty when `body_stream` is populated.
    pub body: Bytes,
    /// Streaming body channel for large archive uploads (`PUT .../archive`, `POST /build`).
    pub body_stream: Option<mpsc::Receiver<io::Result<Bytes>>>,
    pub http10: bool,
}

impl HttpReq {
    pub fn query_param(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn query_params<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.query
            .iter()
            .filter(move |(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn query_bool(&self, key: &str) -> bool {
        self.query_bool_default(key, false)
    }

    pub fn query_bool_default(&self, key: &str, default: bool) -> bool {
        match self.query_param(key) {
            Some(v) => matches!(v.trim(), "1" | "true" | "True" | "TRUE" | "yes"),
            None => default,
        }
    }

    pub fn query_map_vec(&self, key: &str) -> Result<HashMap<String, Vec<String>>, String> {
        let Some(raw) = self.query_param(key) else {
            return Ok(HashMap::new());
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(HashMap::new());
        }
        // Docker clients send filters either as `{"label":["a=b"]}` or `{"label":{"a=b":true}}`.
        let val: serde_json::Value =
            serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON in `{key}`: {e}"))?;
        let Some(obj) = val.as_object() else {
            return Err(format!("`{key}` must be a JSON object"));
        };
        let mut out = HashMap::new();
        for (k, v) in obj {
            let mut items = Vec::new();
            match v {
                serde_json::Value::Array(arr) => {
                    for el in arr {
                        if let Some(s) = el.as_str() {
                            items.push(s.to_string());
                        } else {
                            items.push(el.to_string());
                        }
                    }
                }
                serde_json::Value::Object(map) => {
                    for (mk, mv) in map {
                        if mv.as_bool().unwrap_or(true) {
                            items.push(mk.clone());
                        }
                    }
                }
                serde_json::Value::String(s) => items.push(s.clone()),
                _ => {}
            }
            if !items.is_empty() {
                out.insert(k.clone(), items);
            }
        }
        Ok(out)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn wants_upgrade(&self) -> bool {
        self.header("Upgrade").is_some()
            || self
                .header("Connection")
                .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")))
    }

    pub fn wants_close(&self) -> bool {
        let has_token = |tok: &str| {
            self.header("Connection")
                .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(tok)))
        };
        has_token("close") || (self.http10 && !has_token("keep-alive"))
    }

    pub fn json_body<T: serde::de::DeserializeOwned>(&self) -> Result<T, HttpError> {
        if self.body.is_empty() {
            serde_json::from_slice(b"{}").map_err(|e| HttpError::bad_request(e.to_string()))
        } else {
            serde_json::from_slice(&self.body)
                .map_err(|e| HttpError::bad_request(format!("invalid JSON body: {e}")))
        }
    }
}

/// AsyncRead adapter around an `mpsc::Receiver<io::Result<Bytes>>` for streaming archive uploads.
pub struct StreamBodyReader {
    rx: mpsc::Receiver<io::Result<Bytes>>,
    cur: Bytes,
    eof: bool,
}

impl StreamBodyReader {
    pub fn new(rx: mpsc::Receiver<io::Result<Bytes>>) -> Self {
        Self {
            rx,
            cur: Bytes::new(),
            eof: false,
        }
    }
}

impl AsyncRead for StreamBodyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.cur.is_empty() {
                let take = self.cur.len().min(buf.remaining());
                let slice = self.cur.split_to(take);
                buf.put_slice(&slice);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    self.eof = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        self.cur = chunk;
                    }
                }
            }
        }
    }
}

/// Structured Docker Engine API HTTP error (`{"message": "..."}`).
#[derive(Debug, Clone)]
pub struct HttpError {
    pub status: u16,
    pub message: String,
}

impl HttpError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(400, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(404, msg)
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(409, msg)
    }

    pub fn not_modified(msg: impl Into<String>) -> Self {
        Self::new(304, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(500, msg)
    }
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: {}", self.status, self.message)
    }
}

impl std::error::Error for HttpError {}

pub type HijackTask =
    Box<dyn FnOnce(PrefixedIo) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// Outgoing HTTP/1.1 response returned by an engine route handler.
pub enum HttpResp {
    Buffered {
        status: u16,
        content_type: Option<String>,
        extra_headers: Vec<(String, String)>,
        body: Bytes,
    },
    Chunked {
        status: u16,
        content_type: String,
        extra_headers: Vec<(String, String)>,
        rx: mpsc::Receiver<Bytes>,
    },
    Hijack {
        raw_tty: bool,
        upgrade: bool,
        task: HijackTask,
    },
}

impl HttpResp {
    pub fn json<T: Serialize>(status: u16, value: &T) -> Result<Self, HttpError> {
        let mut bytes =
            serde_json::to_vec(value).map_err(|e| HttpError::internal(e.to_string()))?;
        bytes.push(b'\n');
        Ok(Self::Buffered {
            status,
            content_type: Some("application/json".to_string()),
            extra_headers: Vec::new(),
            body: Bytes::from(bytes),
        })
    }

    pub fn text(status: u16, body: impl Into<String>) -> Self {
        Self::Buffered {
            status,
            content_type: Some("text/plain; charset=utf-8".to_string()),
            extra_headers: Vec::new(),
            body: Bytes::from(body.into()),
        }
    }

    pub fn empty(status: u16) -> Self {
        Self::Buffered {
            status,
            content_type: None,
            extra_headers: Vec::new(),
            body: Bytes::new(),
        }
    }

    pub fn error(err: HttpError) -> Self {
        if err.status == 304 || err.status == 204 {
            return Self::empty(err.status);
        }
        let mut payload = serde_json::to_vec(&json!({ "message": err.message }))
            .unwrap_or_else(|_| b"{\"message\":\"internal error\"}".to_vec());
        payload.push(b'\n');
        Self::Buffered {
            status: err.status,
            content_type: Some("application/json".to_string()),
            extra_headers: Vec::new(),
            body: Bytes::from(payload),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        match &mut self {
            Self::Buffered { extra_headers, .. } | Self::Chunked { extra_headers, .. } => {
                extra_headers.push((name.into(), value.into()));
            }
            Self::Hijack { .. } => {}
        }
        self
    }

    pub fn ndjson_stream() -> (mpsc::Sender<Bytes>, Self) {
        let (tx, rx) = mpsc::channel(128);
        let resp = Self::Chunked {
            status: 200,
            content_type: "application/json".to_string(),
            extra_headers: Vec::new(),
            rx,
        };
        (tx, resp)
    }

    pub fn chunked_stream(content_type: impl Into<String>) -> (mpsc::Sender<Bytes>, Self) {
        let (tx, rx) = mpsc::channel(128);
        let resp = Self::Chunked {
            status: 200,
            content_type: content_type.into(),
            extra_headers: Vec::new(),
            rx,
        };
        (tx, resp)
    }

    pub fn hijack<F, Fut>(raw_tty: bool, upgrade: bool, handler: F) -> Self
    where
        F: FnOnce(PrefixedIo) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self::Hijack {
            raw_tty,
            upgrade,
            task: Box::new(move |io| Box::pin(handler(io))),
        }
    }
}

/// Async request router trait implemented by `OskitEngine`.
pub trait RequestHandler: Send + Sync + 'static {
    fn handle(&self, req: HttpReq) -> Pin<Box<dyn Future<Output = Result<HttpResp, HttpError>> + Send>>;
}

fn is_streaming_upload_route(method: &str, path: &str) -> bool {
    (method.eq_ignore_ascii_case("POST") && (path == "/build" || path == "/images/load"))
        || (method.eq_ignore_ascii_case("PUT")
            && path.starts_with("/containers/")
            && path.ends_with("/archive"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    None,
    Length(u64),
    Chunked,
}

/// Serves an HTTP/1.1 connection loop over `io` until EOF, `Connection: close`, or stream hijack.
pub async fn serve_connection<H: RequestHandler>(io: BoxIo, handler: Arc<H>) {
    let mut stream = PrefixedIo::new(io, BytesMut::with_capacity(4096));

    loop {
        let head = match read_request_head(&mut stream).await {
            Ok(Some(h)) => h,
            Ok(None) => return,
            Err(err) => {
                let _ = write_buffered_response(
                    &mut stream,
                    "GET",
                    400,
                    Some("application/json"),
                    &[],
                    Bytes::from(
                        serde_json::to_vec(&json!({ "message": err.to_string() }))
                            .unwrap_or_default(),
                    ),
                    true,
                )
                .await;
                let _ = stream.shutdown().await;
                return;
            }
        };

        // Validate minimum Docker API version (/v1.24+).
        if let Some((maj, min)) = head.api_version
            && (maj, min) < MIN_API_VERSION
        {
            let msg = format!(
                "client version {maj}.{min} is too old. Minimum supported API version is {}.{}, please upgrade your client to a newer version",
                MIN_API_VERSION.0, MIN_API_VERSION.1
            );
            let _ = write_buffered_response(
                &mut stream,
                &head.method,
                400,
                Some("application/json"),
                &[],
                Bytes::from(serde_json::to_vec(&json!({ "message": msg })).unwrap_or_default()),
                true,
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }

        if head.expects_continue && head.framing != BodyFraming::None && !head.http10 {
            if stream
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .is_err()
                || stream.flush().await.is_err()
            {
                return;
            }
        }

        let is_stream_upload = is_streaming_upload_route(&head.method, &head.path);

        if is_stream_upload && head.framing != BodyFraming::None {
            // Stream request body chunks concurrently into the handler while forwarding response.
            let (mut rd, mut wr) = tokio::io::split(stream);
            let (body_tx, body_rx) = mpsc::channel::<io::Result<Bytes>>(32);
            let framing = head.framing;
            let pump_body = tokio::spawn(async move {
                let res = pump_request_body_to_channel(&mut rd, framing, &body_tx).await;
                if let Err(e) = res {
                    let _ = body_tx.send(Err(e)).await;
                    return Err(());
                }
                Ok(rd)
            });

            let method = head.method.clone();
            let wants_close = head.wants_close;
            let req = HttpReq {
                method: head.method,
                path: head.path,
                api_version: head.api_version,
                query: head.query,
                headers: head.headers,
                body: Bytes::new(),
                body_stream: Some(body_rx),
                http10: head.http10,
            };

            let resp = match handler.handle(req).await {
                Ok(r) => r,
                Err(e) => HttpResp::error(e),
            };

            let write_ok = match resp {
                HttpResp::Buffered {
                    status,
                    content_type,
                    extra_headers,
                    body,
                } => {
                    write_buffered_response(
                        &mut wr,
                        &method,
                        status,
                        content_type.as_deref(),
                        &extra_headers,
                        body,
                        true,
                    )
                    .await
                    .is_ok()
                }
                HttpResp::Chunked {
                    status,
                    content_type,
                    extra_headers,
                    rx,
                } => {
                    write_chunked_response(
                        &mut wr,
                        &method,
                        status,
                        &content_type,
                        &extra_headers,
                        rx,
                        true,
                    )
                    .await
                    .is_ok()
                }
                HttpResp::Hijack { .. } => false,
            };

            let _ = wr.shutdown().await;
            let _ = pump_body.await;
            let _ = (write_ok, wants_close);
            return;
        }

        // Buffered request body path.
        let body = match read_buffered_body(&mut stream, head.framing).await {
            Ok(b) => b,
            Err(err) => {
                let status = if err.kind() == io::ErrorKind::InvalidInput {
                    413
                } else {
                    400
                };
                let _ = write_buffered_response(
                    &mut stream,
                    &head.method,
                    status,
                    Some("application/json"),
                    &[],
                    Bytes::from(
                        serde_json::to_vec(&json!({ "message": err.to_string() }))
                            .unwrap_or_default(),
                    ),
                    true,
                )
                .await;
                let _ = stream.shutdown().await;
                return;
            }
        };

        let method = head.method.clone();
        let wants_close = head.wants_close;
        let req = HttpReq {
            method: head.method,
            path: head.path,
            api_version: head.api_version,
            query: head.query,
            headers: head.headers,
            body,
            body_stream: None,
            http10: head.http10,
        };

        let resp = match handler.handle(req).await {
            Ok(r) => r,
            Err(e) => HttpResp::error(e),
        };

        match resp {
            HttpResp::Buffered {
                status,
                content_type,
                extra_headers,
                body,
            } => {
                if write_buffered_response(
                    &mut stream,
                    &method,
                    status,
                    content_type.as_deref(),
                    &extra_headers,
                    body,
                    wants_close,
                )
                .await
                .is_err()
                {
                    return;
                }
                if wants_close {
                    let _ = stream.shutdown().await;
                    return;
                }
            }
            HttpResp::Chunked {
                status,
                content_type,
                extra_headers,
                rx,
            } => {
                if write_chunked_response(
                    &mut stream,
                    &method,
                    status,
                    &content_type,
                    &extra_headers,
                    rx,
                    wants_close,
                )
                .await
                .is_err()
                {
                    return;
                }
                if wants_close {
                    let _ = stream.shutdown().await;
                    return;
                }
            }
            HttpResp::Hijack {
                raw_tty,
                upgrade,
                task,
            } => {
                let ct = if raw_tty {
                    "application/vnd.docker.raw-stream"
                } else {
                    "application/vnd.docker.multiplexed-stream"
                };
                let head_str = if upgrade {
                    format!(
                        "HTTP/1.1 101 UPGRADED\r\nContent-Type: {ct}\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nApi-Version: {API_VERSION}\r\nOSType: linux\r\nDocker-Experimental: false\r\n\r\n"
                    )
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nApi-Version: {API_VERSION}\r\nOSType: linux\r\nDocker-Experimental: false\r\n\r\n"
                    )
                };
                if stream.write_all(head_str.as_bytes()).await.is_err()
                    || stream.flush().await.is_err()
                {
                    return;
                }
                task(stream).await;
                return;
            }
        }
    }
}

struct ParsedHead {
    method: String,
    path: String,
    api_version: Option<(u32, u32)>,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    framing: BodyFraming,
    http10: bool,
    expects_continue: bool,
    wants_close: bool,
}

async fn read_request_head(stream: &mut PrefixedIo) -> io::Result<Option<ParsedHead>> {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(end_idx) = find_crlf_crlf(&stream.prefix) {
            let head_bytes = stream.prefix.split_to(end_idx);
            return parse_head_bytes(&head_bytes).map(Some);
        }
        if stream.prefix.len() >= MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request headers exceed 64 KiB limit",
            ));
        }
        let n = stream.inner.read(&mut tmp).await?;
        if n == 0 {
            if stream.prefix.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete HTTP request headers",
            ));
        }
        stream.prefix.extend_from_slice(&tmp[..n]);
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn parse_head_bytes(raw: &[u8]) -> io::Result<ParsedHead> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP request head"))?;
    let mut lines = text.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty request line"))?;
    let mut parts = req_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed HTTP request line",
        ));
    };
    if method.is_empty() || target.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty HTTP method or target",
        ));
    }
    let http10 = if version.eq_ignore_ascii_case("HTTP/1.1") {
        false
    } else if version.eq_ignore_ascii_case("HTTP/1.0") {
        true
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported HTTP version `{version}`"),
        ));
    };

    let (raw_path, raw_query) = split_request_target(target)?;
    let (api_version, stripped_path) = strip_api_version(raw_path);
    let path = percent_decode(stripped_path, false);
    let query: Vec<(String, String)> = raw_query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (percent_decode(k, true), percent_decode(v, true))
        })
        .collect();

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP header",
            ));
        };
        headers.push((name.trim().to_string(), val.trim().to_string()));
    }

    let framing = parse_body_framing(&headers, http10)?;
    let expects_continue = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("expect")
            && v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("100-continue"))
    });
    let has_conn_token = |tok: &str| {
        headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("connection")
                && v.split(',').any(|t| t.trim().eq_ignore_ascii_case(tok))
        })
    };
    let wants_close = has_conn_token("close") || (http10 && !has_conn_token("keep-alive"));

    Ok(ParsedHead {
        method: method.to_uppercase(),
        path,
        api_version,
        query,
        headers,
        framing,
        http10,
        expects_continue,
        wants_close,
    })
}

fn split_request_target(target: &str) -> io::Result<(&str, &str)> {
    if target.starts_with('/') {
        return Ok(target.split_once('?').unwrap_or((target, "")));
    }
    if let Some((_, rest)) = target.split_once("://") {
        let tail = match rest.find(['/', '?']) {
            Some(idx) => &rest[idx..],
            None => "/",
        };
        if let Some(q) = tail.strip_prefix('?') {
            return Ok(("/", q));
        }
        return Ok(tail.split_once('?').unwrap_or((tail, "")));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid HTTP request target `{target}`"),
    ))
}

/// Strips optional `/v<major>.<minor>` prefix (e.g. `/v1.48/containers/json` -> `((1, 48), "/containers/json")`).
pub fn strip_api_version(path: &str) -> (Option<(u32, u32)>, &str) {
    if let Some(rest) = path.strip_prefix("/v") {
        let (ver_str, tail) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if let Some((maj_s, min_s)) = ver_str.split_once('.')
            && !maj_s.is_empty()
            && !min_s.is_empty()
            && maj_s.bytes().all(|b| b.is_ascii_digit())
            && min_s.bytes().all(|b| b.is_ascii_digit())
            && let (Ok(maj), Ok(min)) = (maj_s.parse::<u32>(), min_s.parse::<u32>())
        {
            return (Some((maj, min)), tail);
        }
    }
    (None, path)
}

pub fn percent_decode(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_body_framing(headers: &[(String, String)], http10: bool) -> io::Result<BodyFraming> {
    let mut is_chunked = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("transfer-encoding") {
            if http10 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Transfer-Encoding not allowed in HTTP/1.0",
                ));
            }
            if v.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported Transfer-Encoding `{v}`"),
                ));
            }
        }
    }
    if is_chunked {
        return Ok(BodyFraming::Chunked);
    }
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            let len = v.trim().parse::<u64>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid Content-Length `{v}`"),
                )
            })?;
            return Ok(if len == 0 {
                BodyFraming::None
            } else {
                BodyFraming::Length(len)
            });
        }
    }
    Ok(BodyFraming::None)
}

async fn read_buffered_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    framing: BodyFraming,
) -> io::Result<Bytes> {
    match framing {
        BodyFraming::None => Ok(Bytes::new()),
        BodyFraming::Length(len) => {
            if len > MAX_BUFFERED_BODY_BYTES as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("request body exceeds {} MiB limit", MAX_BUFFERED_BODY_BYTES >> 20),
                ));
            }
            let mut out = vec![0u8; len as usize];
            reader.read_exact(&mut out).await?;
            Ok(Bytes::from(out))
        }
        BodyFraming::Chunked => {
            let mut out = Vec::new();
            loop {
                let sz = read_chunk_size_line(reader).await?;
                if sz == 0 {
                    consume_chunk_trailers(reader).await?;
                    break;
                }
                if out.len().saturating_add(sz as usize) > MAX_BUFFERED_BODY_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "chunked request body exceeds maximum buffered size",
                    ));
                }
                let start = out.len();
                out.resize(start + sz as usize, 0);
                reader.read_exact(&mut out[start..]).await?;
                consume_crlf(reader).await?;
            }
            Ok(Bytes::from(out))
        }
    }
}

async fn pump_request_body_to_channel<R: AsyncRead + Unpin>(
    reader: &mut R,
    framing: BodyFraming,
    tx: &mpsc::Sender<io::Result<Bytes>>,
) -> io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    match framing {
        BodyFraming::None => Ok(()),
        BodyFraming::Length(mut rem) => {
            while rem > 0 {
                let want = (rem.min(buf.len() as u64)) as usize;
                let n = reader.read(&mut buf[..want]).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated request body",
                    ));
                }
                rem -= n as u64;
                if tx.send(Ok(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                    break;
                }
            }
            Ok(())
        }
        BodyFraming::Chunked => {
            loop {
                let mut rem = read_chunk_size_line(reader).await?;
                if rem == 0 {
                    consume_chunk_trailers(reader).await?;
                    break;
                }
                while rem > 0 {
                    let want = (rem.min(buf.len() as u64)) as usize;
                    let n = reader.read(&mut buf[..want]).await?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated chunk payload",
                        ));
                    }
                    rem -= n as u64;
                    if tx.send(Ok(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                        return Ok(());
                    }
                }
                consume_crlf(reader).await?;
            }
            Ok(())
        }
    }
}

async fn read_line_crlf<R: AsyncRead + Unpin>(reader: &mut R, max_len: usize) -> io::Result<Vec<u8>> {
    let mut line = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    loop {
        let n = reader.read(&mut b).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading chunk line",
            ));
        }
        line.push(b[0]);
        if b[0] == b'\n' {
            break;
        }
        if line.len() > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk line exceeds limit",
            ));
        }
    }
    if line.ends_with(b"\r\n") {
        line.truncate(line.len() - 2);
    } else if line.ends_with(b"\n") {
        line.truncate(line.len() - 1);
    }
    Ok(line)
}

async fn read_chunk_size_line<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<u64> {
    let line = read_line_crlf(reader, MAX_CHUNK_LINE_BYTES).await?;
    let text = std::str::from_utf8(&line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 chunk size"))?;
    let hex_part = text.split(';').next().unwrap_or("").trim();
    u64::from_str_radix(hex_part, 16).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid hex chunk size `{hex_part}`"),
        )
    })
}

async fn consume_crlf<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<()> {
    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    if &crlf != b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing CRLF after chunk",
        ));
    }
    Ok(())
}

async fn consume_chunk_trailers<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<()> {
    for _ in 0..128 {
        let line = read_line_crlf(reader, MAX_CHUNK_LINE_BYTES).await?;
        if line.is_empty() {
            return Ok(());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "too many chunk trailer lines",
    ))
}

fn status_reason(status: u16) -> &'static str {
    match status {
        101 => "UPGRADED",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Request Entity Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "OK",
    }
}

async fn write_buffered_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    method: &str,
    status: u16,
    content_type: Option<&str>,
    extra_headers: &[(String, String)],
    body: Bytes,
    close: bool,
) -> io::Result<()> {
    let suppress_body = status == 204 || status == 304 || method.eq_ignore_ascii_case("HEAD");
    let mut head = String::with_capacity(320);
    head.push_str(&format!("HTTP/1.1 {status} {}\r\n", status_reason(status)));
    head.push_str(&format!("Api-Version: {API_VERSION}\r\n"));
    head.push_str("OSType: linux\r\n");
    head.push_str("Docker-Experimental: false\r\n");
    head.push_str(&format!(
        "Server: OSKit/{} ({})\r\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS
    ));
    if let Some(ct) = content_type
        && status != 204
        && status != 304
    {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if status != 204 && status != 304 {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    if close {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");

    writer.write_all(head.as_bytes()).await?;
    if !suppress_body && !body.is_empty() {
        writer.write_all(&body).await?;
    }
    writer.flush().await
}

async fn write_chunked_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    method: &str,
    status: u16,
    content_type: &str,
    extra_headers: &[(String, String)],
    mut rx: mpsc::Receiver<Bytes>,
    close: bool,
) -> io::Result<()> {
    let mut head = String::with_capacity(320);
    head.push_str(&format!("HTTP/1.1 {status} {}\r\n", status_reason(status)));
    head.push_str(&format!("Api-Version: {API_VERSION}\r\n"));
    head.push_str("OSType: linux\r\n");
    head.push_str("Docker-Experimental: false\r\n");
    head.push_str(&format!(
        "Server: OSKit/{} ({})\r\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS
    ));
    head.push_str(&format!("Content-Type: {content_type}\r\n"));
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("Transfer-Encoding: chunked\r\n");
    if close {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");

    writer.write_all(head.as_bytes()).await?;
    writer.flush().await?;

    if method.eq_ignore_ascii_case("HEAD") {
        return Ok(());
    }

    while let Some(chunk) = rx.recv().await {
        if chunk.is_empty() {
            continue;
        }
        let hdr = format!("{:x}\r\n", chunk.len());
        writer.write_all(hdr.as_bytes()).await?;
        writer.write_all(&chunk).await?;
        writer.write_all(b"\r\n").await?;
        writer.flush().await?;
    }

    writer.write_all(b"0\r\n\r\n").await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_version_stripping_and_percent_decoding_preserve_embedded_slashes() {
        let raw = "/v1.48/images/127.0.0.1:5000%2Foskit%2Fubuntu:24.04/json";
        let (ver, stripped) = strip_api_version(raw);
        assert_eq!(ver, Some((1, 48)));
        assert_eq!(
            percent_decode(stripped, false),
            "/images/127.0.0.1:5000/oskit/ubuntu:24.04/json"
        );

        let (ver2, stripped2) = strip_api_version("/oskit/v1/snapshots/warmup");
        assert_eq!(ver2, None);
        assert_eq!(stripped2, "/oskit/v1/snapshots/warmup");
    }
}
