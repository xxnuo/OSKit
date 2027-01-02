//! Container console log persistence (`console.log` + framed `console.mux`) and live I/O hub
//! supporting `logs -f`, `--tail`, `--since`, `--until`, `--timestamps`, and `attach`
//! (both before and after `start`).
//!
//! ## On-Disk `console.mux` Format (Backward-Compatible v1 + v2)
//! - **v1 (legacy)**: `[stream: u8 (0..=2)][0, 0, 0][len: u32 BE][payload: len bytes]`
//! - **v2 (timestamped + sequenced)**:
//!   `[stream | 0x80: u8][0, 0, 0][len: u32 BE][timestamp_ms: i64 BE][seq: u64 BE][payload: len bytes]`
//!
//! Readers transparently decode both v1 and v2 frames in the same file, stream from disk without
//! loading the entire log into RAM, and deduplicate live broadcasts against historical frames
//! using the strictly monotonic `seq` number.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc as std_mpsc;

use bytes::{Bytes, BytesMut};
use oskit_client::{LogFrame, StreamType};
use tokio::sync::{broadcast, mpsc, watch};

use crate::paths::{format_unix_rfc3339, now_unix_nanos};

const V2_FLAG: u8 = 0x80;
/// Cap individual frame payload size when reading from disk to guard against corrupt headers.
const MAX_SINGLE_LOG_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Maximum total buffered history bytes returned by a single `read_history` call (prevents OOM).
const MAX_LOG_HISTORY_BYTES: usize = 16 * 1024 * 1024;
/// Bounded queue depth for the background log file writer thread.
const LOG_WRITER_CHANNEL_CAP: usize = 4096;

/// A persisted or live log frame tagged with a monotonic sequence number and optional millisecond timestamp.
#[derive(Debug, Clone)]
pub struct SequencedLogFrame {
    pub seq: u64,
    pub timestamp_ms: Option<i64>,
    pub frame: LogFrame,
}

/// Event broadcast to live `logs -f` and `attach` subscribers.
#[derive(Debug, Clone)]
pub enum LiveLogEvent {
    Frame(SequencedLogFrame),
    Eof,
}

/// Query options for reading historical log frames from `console.mux`.
#[derive(Debug, Clone, Default)]
pub struct LogReadOptions {
    pub want_stdout: bool,
    pub want_stderr: bool,
    pub tail: Option<String>,
    pub since_ms: Option<i64>,
    pub until_ms: Option<i64>,
    pub max_bytes: Option<usize>,
}

enum WriterCmd {
    Write {
        stream: StreamType,
        timestamp_ms: i64,
        seq: u64,
        payload: Bytes,
    },
    Flush(std_mpsc::Sender<()>),
    Shutdown,
}

/// On-disk + live pub/sub container I/O hub with non-blocking buffered log persistence.
pub struct ContainerIoHub {
    pub tty: bool,
    console_log_path: PathBuf,
    mux_log_path: PathBuf,
    next_seq: AtomicU64,
    writer_tx: Mutex<Option<std_mpsc::SyncSender<WriterCmd>>>,
    output_tx: broadcast::Sender<LiveLogEvent>,
    stdin_tx: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    pending_stdin: Mutex<Vec<Vec<u8>>>,
    resize_tx: Mutex<Option<mpsc::UnboundedSender<(u16, u16)>>>,
    last_size: Mutex<Option<(u16, u16)>>,
    exit_tx: watch::Sender<Option<i64>>,
    exit_rx: watch::Receiver<Option<i64>>,
}

impl ContainerIoHub {
    pub fn new(container_dir: &Path, tty: bool, initial_exit: Option<i64>) -> io::Result<Self> {
        fs::create_dir_all(container_dir)?;
        let console_log_path = container_dir.join("console.log");
        let mux_log_path = container_dir.join("console.mux");
        if !console_log_path.exists() {
            let _ = File::create(&console_log_path)?;
        }
        if !mux_log_path.exists() {
            let _ = File::create(&mux_log_path)?;
        }

        let existing_max_seq = scan_max_seq(&mux_log_path);
        let (writer_tx, writer_rx) = std_mpsc::sync_channel::<WriterCmd>(LOG_WRITER_CHANNEL_CAP);
        spawn_log_writer_thread(console_log_path.clone(), mux_log_path.clone(), writer_rx)?;

        let (output_tx, _) = broadcast::channel(1024);
        let (exit_tx, exit_rx) = watch::channel(initial_exit);
        Ok(Self {
            tty,
            console_log_path,
            mux_log_path,
            next_seq: AtomicU64::new(existing_max_seq + 1),
            writer_tx: Mutex::new(Some(writer_tx)),
            output_tx,
            stdin_tx: Mutex::new(None),
            pending_stdin: Mutex::new(Vec::new()),
            resize_tx: Mutex::new(None),
            last_size: Mutex::new(None),
            exit_tx,
            exit_rx,
        })
    }

    pub fn console_log_path(&self) -> &Path {
        &self.console_log_path
    }

    pub fn mux_log_path(&self) -> &Path {
        &self.mux_log_path
    }

    /// Resets transient runtime channels before starting/restarting a container.
    pub fn reset_for_start(&self) {
        let _ = self.exit_tx.send(None);
        *self.stdin_tx.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.resize_tx.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Attaches the guest main process's stdin and PTY resize channels, flushing any
    /// early stdin bytes sent by an `attach`-before-`start` client.
    pub async fn bind_process_controls(
        &self,
        stdin_sender: Option<mpsc::Sender<Vec<u8>>>,
        resize_sender: Option<mpsc::UnboundedSender<(u16, u16)>>,
    ) {
        let early_chunks: Vec<Vec<u8>> = {
            let mut pend = self.pending_stdin.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *pend)
        };
        if let Some(ref tx) = stdin_sender {
            for chunk in early_chunks {
                let _ = tx.send(chunk).await;
            }
        }
        *self.stdin_tx.lock().unwrap_or_else(|e| e.into_inner()) = stdin_sender;

        let cached_sz = *self.last_size.lock().unwrap_or_else(|e| e.into_inner());
        if let (Some(tx), Some(sz)) = (&resize_sender, cached_sz) {
            let _ = tx.send(sz);
        }
        *self.resize_tx.lock().unwrap_or_else(|e| e.into_inner()) = resize_sender;
    }

    /// Forwards stdin bytes from an attached client into the running main process
    /// (or buffers up to 64 chunks if `attach` happened right before `start`).
    pub async fn push_stdin(&self, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        let sender = self
            .stdin_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(tx) = sender {
            let _ = tx.send(data).await;
        } else {
            let mut pend = self.pending_stdin.lock().unwrap_or_else(|e| e.into_inner());
            if pend.len() < 64 {
                pend.push(data);
            }
        }
    }

    /// Closes stdin on the running main process when `stdin_once` / client EOF occurs.
    pub fn close_stdin(&self) {
        let _ = self
            .stdin_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }

    /// Updates main process PTY dimensions.
    pub fn resize_tty(&self, cols: u16, rows: u16) {
        *self.last_size.lock().unwrap_or_else(|e| e.into_inner()) = Some((cols, rows));
        if let Some(ref tx) = *self.resize_tx.lock().unwrap_or_else(|e| e.into_inner()) {
            let _ = tx.send((cols, rows));
        }
    }

    /// Appends an output frame asynchronously to `console.log` + `console.mux` and broadcasts it live.
    pub fn append_output(&self, stream: StreamType, payload: Bytes) {
        let ts_ms = now_unix_nanos() / 1_000_000;
        self.append_output_with_timestamp(stream, payload, ts_ms);
    }

    /// Appends an output frame with an explicit millisecond Unix timestamp (useful in tests).
    pub fn append_output_with_timestamp(&self, stream: StreamType, payload: Bytes, timestamp_ms: i64) {
        if payload.is_empty() {
            return;
        }
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        if let Some(ref tx) = *self.writer_tx.lock().unwrap_or_else(|e| e.into_inner()) {
            let cmd = WriterCmd::Write {
                stream,
                timestamp_ms,
                seq,
                payload: payload.clone(),
            };
            // Non-blocking send on Tokio worker thread; drop only under extreme saturation.
            let _ = tx.try_send(cmd);
        }
        let _ = self.output_tx.send(LiveLogEvent::Frame(SequencedLogFrame {
            seq,
            timestamp_ms: Some(timestamp_ms),
            frame: LogFrame {
                stream,
                data: payload,
            },
        }));
    }

    /// Waits for all queued writes up to this point to be flushed to disk.
    pub fn flush_blocking(&self) {
        let tx_opt = self
            .writer_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(tx) = tx_opt {
            let (ack_tx, ack_rx) = std_mpsc::channel();
            if tx.send(WriterCmd::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
    }

    /// Marks the container exited, notifying all `logs -f`, `attach`, and `/wait` clients.
    pub fn notify_exited(&self, exit_code: i64) {
        *self.stdin_tx.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.resize_tx.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let _ = self.output_tx.send(LiveLogEvent::Eof);
        let _ = self.exit_tx.send(Some(exit_code));
    }

    pub fn subscribe_output(&self) -> broadcast::Receiver<LiveLogEvent> {
        self.output_tx.subscribe()
    }

    pub fn subscribe_exit(&self) -> watch::Receiver<Option<i64>> {
        self.exit_rx.clone()
    }

    /// Convenience wrapper reading historical log frames with `stdout`/`stderr`/`tail`.
    pub fn read_history(
        &self,
        want_stdout: bool,
        want_stderr: bool,
        tail: Option<&str>,
    ) -> Vec<LogFrame> {
        let (frames, _) = self.read_history_filtered(&LogReadOptions {
            want_stdout,
            want_stderr,
            tail: tail.map(str::to_string),
            since_ms: None,
            until_ms: None,
            max_bytes: None,
        });
        frames.into_iter().map(|f| f.frame).collect()
    }

    /// Streams historical log frames from `console.mux` applying stream, timestamp (`since`/`until`),
    /// logical-line `tail`, and memory cap limits. Returns `(frames, max_disk_seq)` so live
    /// subscribers can deduplicate any frame with `seq <= max_disk_seq`.
    pub fn read_history_filtered(
        &self,
        opts: &LogReadOptions,
    ) -> (Vec<SequencedLogFrame>, u64) {
        self.flush_blocking();
        read_mux_file_streaming(&self.mux_log_path, opts)
    }
}

impl Drop for ContainerIoHub {
    fn drop(&mut self) {
        if let Some(tx) = self
            .writer_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = tx.send(WriterCmd::Shutdown);
        }
    }
}

fn spawn_log_writer_thread(
    console_log_path: PathBuf,
    mux_log_path: PathBuf,
    rx: std_mpsc::Receiver<WriterCmd>,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name("oskit-log-writer".to_string())
        .spawn(move || {
            let mut console_w = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&console_log_path)
                .ok()
                .map(BufWriter::new);
            let mut mux_w = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&mux_log_path)
                .ok()
                .map(BufWriter::new);

            let write_one = |cw: &mut Option<BufWriter<File>>,
                             mw: &mut Option<BufWriter<File>>,
                             stream: StreamType,
                             timestamp_ms: i64,
                             seq: u64,
                             payload: &Bytes| {
                if let Some(w) = cw.as_mut() {
                    let _ = w.write_all(payload);
                }
                if let Some(w) = mw.as_mut() {
                    let mut hdr = [0u8; 24];
                    hdr[0] = (stream as u8) | V2_FLAG;
                    hdr[4..8].copy_from_slice(&(payload.len() as u32).to_be_bytes());
                    hdr[8..16].copy_from_slice(&timestamp_ms.to_be_bytes());
                    hdr[16..24].copy_from_slice(&seq.to_be_bytes());
                    let _ = w.write_all(&hdr);
                    let _ = w.write_all(payload);
                }
            };

            let flush_both = |cw: &mut Option<BufWriter<File>>, mw: &mut Option<BufWriter<File>>| {
                if let Some(w) = cw.as_mut() {
                    let _ = w.flush();
                }
                if let Some(w) = mw.as_mut() {
                    let _ = w.flush();
                }
            };

            while let Ok(cmd) = rx.recv() {
                match cmd {
                    WriterCmd::Write {
                        stream,
                        timestamp_ms,
                        seq,
                        payload,
                    } => {
                        write_one(&mut console_w, &mut mux_w, stream, timestamp_ms, seq, &payload);
                        // Drain any immediately queued writes in a single batch before flushing.
                        while let Ok(next) = rx.try_recv() {
                            match next {
                                WriterCmd::Write {
                                    stream,
                                    timestamp_ms,
                                    seq,
                                    payload,
                                } => {
                                    write_one(
                                        &mut console_w,
                                        &mut mux_w,
                                        stream,
                                        timestamp_ms,
                                        seq,
                                        &payload,
                                    );
                                }
                                WriterCmd::Flush(ack) => {
                                    flush_both(&mut console_w, &mut mux_w);
                                    let _ = ack.send(());
                                }
                                WriterCmd::Shutdown => {
                                    flush_both(&mut console_w, &mut mux_w);
                                    return;
                                }
                            }
                        }
                        flush_both(&mut console_w, &mut mux_w);
                    }
                    WriterCmd::Flush(ack) => {
                        flush_both(&mut console_w, &mut mux_w);
                        let _ = ack.send(());
                    }
                    WriterCmd::Shutdown => {
                        flush_both(&mut console_w, &mut mux_w);
                        return;
                    }
                }
            }
            flush_both(&mut console_w, &mut mux_w);
        })
        .map(|_| ())
}

fn scan_max_seq(mux_path: &Path) -> u64 {
    let Ok(mut file) = File::open(mux_path) else {
        return 0;
    };
    let Ok(meta) = file.metadata() else {
        return 0;
    };
    if meta.len() == 0 {
        return 0;
    }

    const BUF_CAP: usize = 256 * 1024;
    let mut buf = vec![0u8; BUF_CAP];
    let mut pos = 0usize;
    let mut filled = 0usize;
    let mut max_seq = 0u64;

    loop {
        // Ensure at least 24 bytes (max v2 header size) are buffered when available.
        let avail = filled - pos;
        if avail < 24 {
            if avail > 0 && pos > 0 {
                buf.copy_within(pos..filled, 0);
            }
            filled = avail;
            pos = 0;
            while filled < 24 {
                match file.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return max_seq,
                }
            }
            if filled < 8 {
                break;
            }
        }

        let is_v2 = (buf[pos] & V2_FLAG) != 0;
        let len = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]])
            as usize;
        if len > MAX_SINGLE_LOG_FRAME_BYTES {
            break;
        }

        let hdr_len = if is_v2 {
            if filled - pos < 24 {
                break;
            }
            let seq = u64::from_be_bytes([
                buf[pos + 16],
                buf[pos + 17],
                buf[pos + 18],
                buf[pos + 19],
                buf[pos + 20],
                buf[pos + 21],
                buf[pos + 22],
                buf[pos + 23],
            ]);
            if seq > max_seq {
                max_seq = seq;
            }
            24usize
        } else {
            8usize
        };
        pos += hdr_len;

        // Skip frame payload: advance cursor in-memory when buffered, or seek past large gaps.
        let rem_in_buf = filled - pos;
        if len <= rem_in_buf {
            pos += len;
        } else {
            let skip = (len - rem_in_buf) as u64;
            pos = 0;
            filled = 0;
            if skip > 0 && file.seek(SeekFrom::Current(skip as i64)).is_err() {
                break;
            }
        }
    }
    max_seq
}

/// Streams `console.mux` frame-by-frame without loading the entire file into memory.
fn read_mux_file_streaming(
    mux_path: &Path,
    opts: &LogReadOptions,
) -> (Vec<SequencedLogFrame>, u64) {
    let Ok(file) = File::open(mux_path) else {
        return (Vec::new(), 0);
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);

    let max_bytes = opts
        .max_bytes
        .unwrap_or(MAX_LOG_HISTORY_BYTES)
        .min(MAX_LOG_HISTORY_BYTES);
    let tail_limit: Option<usize> = opts.tail.as_deref().and_then(|s| {
        let t = s.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("all") {
            None
        } else {
            t.parse::<usize>().ok()
        }
    });

    let mut max_seq = 0u64;
    let mut window: VecDeque<SequencedLogFrame> = VecDeque::new();
    let mut buffered_bytes: usize = 0;

    // Logical-line accumulator when `tail_limit` is active so multi-chunk lines are never split.
    let mut line_queue: VecDeque<Vec<SequencedLogFrame>> = VecDeque::new();
    let mut current_line: Vec<SequencedLogFrame> = Vec::new();
    let mut line_buffered_bytes: usize = 0;

    let mut hdr = [0u8; 8];
    loop {
        if reader.read_exact(&mut hdr).is_err() {
            break;
        }
        let is_v2 = (hdr[0] & V2_FLAG) != 0;
        let stream_byte = hdr[0] & !V2_FLAG;
        let len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if len > MAX_SINGLE_LOG_FRAME_BYTES {
            break;
        }
        let (timestamp_ms, seq) = if is_v2 {
            let mut ext = [0u8; 16];
            if reader.read_exact(&mut ext).is_err() {
                break;
            }
            let ts = i64::from_be_bytes([
                ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
            ]);
            let sq = u64::from_be_bytes([
                ext[8], ext[9], ext[10], ext[11], ext[12], ext[13], ext[14], ext[15],
            ]);
            (Some(ts), sq)
        } else {
            (None, 0)
        };

        if seq > max_seq {
            max_seq = seq;
        }

        let stream = match StreamType::from_byte(stream_byte) {
            Ok(s) => s,
            Err(_) => break,
        };

        let include_stream = match stream {
            StreamType::Stdout | StreamType::Stdin => opts.want_stdout,
            StreamType::Stderr => opts.want_stderr,
        };
        let skip_frame = !include_stream
            || tail_limit == Some(0)
            || opts.since_ms.is_some_and(|since_ms| match timestamp_ms {
                Some(ts) => ts < since_ms,
                None => true, // Legacy frames without timestamp cannot satisfy explicit `since`.
            })
            || opts
                .until_ms
                .is_some_and(|until_ms| timestamp_ms.is_some_and(|ts| ts > until_ms));

        if skip_frame {
            if len > 0 && reader.seek_relative(len as i64).is_err() {
                break;
            }
            continue;
        }

        let mut payload = vec![0u8; len];
        if reader.read_exact(&mut payload).is_err() {
            break;
        }

        let data = Bytes::from(payload);

        if let Some(limit) = tail_limit {
            if limit == 0 {
                continue;
            }
            // Split payload on `\n`, grouping partial chunks across frames into one logical line.
            let mut start = 0usize;
            for (i, &b) in data.iter().enumerate() {
                if b == b'\n' {
                    let piece = data.slice(start..=i);
                    line_buffered_bytes += piece.len();
                    current_line.push(SequencedLogFrame {
                        seq,
                        timestamp_ms,
                        frame: LogFrame {
                            stream,
                            data: piece,
                        },
                    });
                    let finished = std::mem::take(&mut current_line);
                    line_queue.push_back(finished);
                    while line_queue.len() > limit || line_buffered_bytes > max_bytes {
                        if let Some(dropped) = line_queue.pop_front() {
                            let sz: usize = dropped.iter().map(|f| f.frame.data.len()).sum();
                            line_buffered_bytes = line_buffered_bytes.saturating_sub(sz);
                        } else {
                            break;
                        }
                    }
                    start = i + 1;
                }
            }
            if start < data.len() {
                let piece = data.slice(start..);
                line_buffered_bytes += piece.len();
                current_line.push(SequencedLogFrame {
                    seq,
                    timestamp_ms,
                    frame: LogFrame {
                        stream,
                        data: piece,
                    },
                });
            }
        } else {
            buffered_bytes += data.len();
            window.push_back(SequencedLogFrame {
                seq,
                timestamp_ms,
                frame: LogFrame { stream, data },
            });
            while buffered_bytes > max_bytes && window.len() > 1 {
                if let Some(dropped) = window.pop_front() {
                    buffered_bytes = buffered_bytes.saturating_sub(dropped.frame.data.len());
                }
            }
        }
    }

    if let Some(limit) = tail_limit {
        if limit == 0 {
            return (Vec::new(), max_seq);
        }
        if !current_line.is_empty() {
            line_queue.push_back(current_line);
            while line_queue.len() > limit {
                line_queue.pop_front();
            }
        }
        let mut out = Vec::new();
        for line in line_queue {
            out.extend(line);
        }
        (out, max_seq)
    } else {
        (window.into_iter().collect(), max_seq)
    }
}

/// Formats a frame's payload with RFC3339 timestamps prepended to each line when `timestamps=true`.
/// Tracks whether the stream is currently at the start of a new line across consecutive frames.
pub fn format_log_payload_with_timestamps(
    data: &Bytes,
    timestamp_ms: Option<i64>,
    at_line_start: &mut bool,
) -> Bytes {
    if data.is_empty() {
        return data.clone();
    }
    let ts_prefix = match timestamp_ms {
        Some(ms) => {
            let secs = ms.div_euclid(1000);
            let nanos = (ms.rem_euclid(1000) as u32) * 1_000_000;
            format!("{} ", format_unix_rfc3339(secs, nanos))
        }
        None => "1970-01-01T00:00:00.000000000Z ".to_string(),
    };
    let ts_bytes = ts_prefix.as_bytes();
    let mut out = BytesMut::with_capacity(data.len() + ts_bytes.len() * 2);
    let mut rest = data.as_ref();
    while !rest.is_empty() {
        if *at_line_start {
            out.extend_from_slice(ts_bytes);
            *at_line_start = false;
        }
        if let Some(nl) = rest.iter().position(|&b| b == b'\n') {
            out.extend_from_slice(&rest[..=nl]);
            *at_line_start = true;
            rest = &rest[nl + 1..];
        } else {
            out.extend_from_slice(rest);
            break;
        }
    }
    out.freeze()
}

#[cfg(test)]
mod tests {
    use super::*;
    use oskit_client::encode_mux_frame;

    fn temp_log_dir(name: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".tmp")
            .join("scratch")
            .join(format!("logs-{name}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn reads_legacy_v1_and_v2_frames_with_since_until_and_timestamps() {
        let dir = temp_log_dir("v1v2");
        let mux_path = dir.join("console.mux");
        // Seed a legacy v1 frame directly before constructing the hub.
        fs::write(&mux_path, encode_mux_frame(StreamType::Stdout, b"legacy line\n")).unwrap();

        let hub = ContainerIoHub::new(&dir, false, None).unwrap();
        hub.append_output_with_timestamp(StreamType::Stdout, Bytes::from_static(b"early\n"), 1_000_000);
        hub.append_output_with_timestamp(StreamType::Stderr, Bytes::from_static(b"mid\n"), 2_000_000);
        hub.append_output_with_timestamp(StreamType::Stdout, Bytes::from_static(b"late\n"), 3_000_000);

        // Full read sees legacy + all 3 v2 frames.
        let (all, max_seq) = hub.read_history_filtered(&LogReadOptions {
            want_stdout: true,
            want_stderr: true,
            ..Default::default()
        });
        assert_eq!(all.len(), 4);
        assert_eq!(all[0].timestamp_ms, None);
        assert_eq!(all[0].frame.data.as_ref(), b"legacy line\n");
        assert_eq!(all[1].timestamp_ms, Some(1_000_000));
        assert_eq!(all[2].timestamp_ms, Some(2_000_000));
        assert_eq!(all[3].timestamp_ms, Some(3_000_000));
        assert_eq!(max_seq, 3);

        // `since=1_500_000`, `until=2_500_000` retains only "mid\n".
        let (filtered, _) = hub.read_history_filtered(&LogReadOptions {
            want_stdout: true,
            want_stderr: true,
            since_ms: Some(1_500_000),
            until_ms: Some(2_500_000),
            ..Default::default()
        });
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].frame.data.as_ref(), b"mid\n");
        assert_eq!(filtered[0].frame.stream, StreamType::Stderr);

        // Timestamp formatting prefixes each line with RFC3339.
        let mut at_start = true;
        let formatted = format_log_payload_with_timestamps(
            &filtered[0].frame.data,
            filtered[0].timestamp_ms,
            &mut at_start,
        );
        let text = String::from_utf8(formatted.to_vec()).unwrap();
        assert!(text.starts_with("1970-01-01T00:33:20.000000000Z mid\n"), "got: {text}");
        assert!(at_start);

        drop(hub);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tail_preserves_full_logical_line_split_across_chunks() {
        let dir = temp_log_dir("tail-multiline");
        let hub = ContainerIoHub::new(&dir, false, None).unwrap();
        hub.append_output(StreamType::Stdout, Bytes::from_static(b"line1\n"));
        // Line 2 is split across 3 separate chunks!
        hub.append_output(StreamType::Stdout, Bytes::from_static(b"partA-"));
        hub.append_output(StreamType::Stdout, Bytes::from_static(b"partB-"));
        hub.append_output(StreamType::Stdout, Bytes::from_static(b"partC\n"));

        let (tailed, _) = hub.read_history_filtered(&LogReadOptions {
            want_stdout: true,
            want_stderr: true,
            tail: Some("1".to_string()),
            ..Default::default()
        });
        let joined: Vec<u8> = tailed.iter().flat_map(|f| f.frame.data.iter().copied()).collect();
        assert_eq!(joined, b"partA-partB-partC\n");

        drop(hub);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sequence_numbers_deduplicate_subscribe_before_history_read() {
        let dir = temp_log_dir("dedup");
        let hub = ContainerIoHub::new(&dir, false, None).unwrap();
        hub.append_output(StreamType::Stdout, Bytes::from_static(b"first\n"));

        // Subscribe BEFORE reading history (mimicking `logs -f`).
        let mut rx = hub.subscribe_output();
        // Output arrives right in the race window before `read_history_filtered` runs!
        hub.append_output(StreamType::Stdout, Bytes::from_static(b"in-window\n"));

        let (history, max_seq) = hub.read_history_filtered(&LogReadOptions {
            want_stdout: true,
            want_stderr: true,
            ..Default::default()
        });
        // Another output arrives after history read.
        hub.append_output(StreamType::Stdout, Bytes::from_static(b"after\n"));

        let mut collected = Vec::new();
        for f in history {
            collected.push(String::from_utf8(f.frame.data.to_vec()).unwrap());
        }
        while let Ok(ev) = rx.try_recv() {
            if let LiveLogEvent::Frame(sf) = ev
                && sf.seq > max_seq
            {
                collected.push(String::from_utf8(sf.frame.data.to_vec()).unwrap());
            }
        }
        assert_eq!(collected, vec!["first\n", "in-window\n", "after\n"]);

        drop(hub);
        let _ = fs::remove_dir_all(&dir);
    }
}
