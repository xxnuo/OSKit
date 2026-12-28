//! Container console log persistence (`console.log` + framed `console.mux`) and live I/O hub
//! supporting `logs -f`, `--tail`, and `attach` (both before and after `start`).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use bytes::Bytes;
use oskit_client::{LogFrame, StreamType, encode_mux_frame};
use tokio::sync::{broadcast, mpsc, watch};

/// Event broadcast to live `logs -f` and `attach` subscribers.
#[derive(Debug, Clone)]
pub enum LiveLogEvent {
    Frame(LogFrame),
    Eof,
}

/// On-disk + live pub/sub container I/O hub.
pub struct ContainerIoHub {
    pub tty: bool,
    console_log_path: PathBuf,
    mux_log_path: PathBuf,
    file_lock: Mutex<()>,
    output_tx: broadcast::Sender<LiveLogEvent>,
    stdin_tx: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    pending_stdin: Mutex<Vec<Vec<u8>>>,
    resize_tx: Mutex<Option<mpsc::UnboundedSender<(u16, u16)>>>,
    last_size: Mutex<Option<(u16, u16)>>,
    exit_tx: watch::Sender<Option<i64>>,
    exit_rx: watch::Receiver<Option<i64>>,
}

impl ContainerIoHub {
    pub fn new(container_dir: &Path, tty: bool, initial_exit: Option<i64>) -> std::io::Result<Self> {
        fs::create_dir_all(container_dir)?;
        let console_log_path = container_dir.join("console.log");
        let mux_log_path = container_dir.join("console.mux");
        if !console_log_path.exists() {
            let _ = File::create(&console_log_path)?;
        }
        if !mux_log_path.exists() {
            let _ = File::create(&mux_log_path)?;
        }
        let (output_tx, _) = broadcast::channel(1024);
        let (exit_tx, exit_rx) = watch::channel(initial_exit);
        Ok(Self {
            tty,
            console_log_path,
            mux_log_path,
            file_lock: Mutex::new(()),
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

    /// Appends an output frame to `console.log` and `console.mux` and broadcasts it live.
    pub fn append_output(&self, stream: StreamType, payload: Bytes) {
        if payload.is_empty() {
            return;
        }
        {
            let _guard = self.file_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.console_log_path)
            {
                let _ = f.write_all(&payload);
            }
            if let Ok(mut mf) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.mux_log_path)
            {
                let framed = encode_mux_frame(stream, &payload);
                let _ = mf.write_all(&framed);
            }
        }
        let _ = self.output_tx.send(LiveLogEvent::Frame(LogFrame {
            stream,
            data: payload,
        }));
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

    /// Reads historical log frames from `console.mux`, filtering by `stdout`/`stderr`
    /// and applying optional `tail` line limit (`"all"` or `"N"`).
    pub fn read_history(
        &self,
        want_stdout: bool,
        want_stderr: bool,
        tail: Option<&str>,
    ) -> Vec<LogFrame> {
        let raw = {
            let _guard = self.file_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut buf = Vec::new();
            if let Ok(mut f) = File::open(&self.mux_log_path) {
                let _ = f.read_to_end(&mut buf);
            }
            buf
        };

        let mut frames = Vec::new();
        let mut pos = 0usize;
        while pos + 8 <= raw.len() {
            let stream_byte = raw[pos];
            let len = u32::from_be_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]])
                as usize;
            pos += 8;
            if pos + len > raw.len() {
                break;
            }
            let stream = match StreamType::from_byte(stream_byte) {
                Ok(s) => s,
                Err(_) => break,
            };
            let include = match stream {
                StreamType::Stdout | StreamType::Stdin => want_stdout,
                StreamType::Stderr => want_stderr,
            };
            if include {
                frames.push(LogFrame {
                    stream,
                    data: Bytes::copy_from_slice(&raw[pos..pos + len]),
                });
            }
            pos += len;
        }

        if let Some(tail_spec) = tail {
            let trimmed = tail_spec.trim();
            if !trimmed.is_empty()
                && !trimmed.eq_ignore_ascii_case("all")
                && let Ok(limit) = trimmed.parse::<usize>()
            {
                if limit == 0 {
                    return Vec::new();
                }
                frames = tail_log_frames(frames, limit);
            }
        }

        frames
    }
}

/// Splits frames into lines and retains the last `max_lines` lines preserving stream tags.
fn tail_log_frames(frames: Vec<LogFrame>, max_lines: usize) -> Vec<LogFrame> {
    let mut lines: Vec<LogFrame> = Vec::new();
    for frame in frames {
        let data = &frame.data;
        let mut start = 0usize;
        for (idx, &b) in data.iter().enumerate() {
            if b == b'\n' {
                lines.push(LogFrame {
                    stream: frame.stream,
                    data: data.slice(start..=idx),
                });
                start = idx + 1;
            }
        }
        if start < data.len() {
            lines.push(LogFrame {
                stream: frame.stream,
                data: data.slice(start..),
            });
        }
    }
    if lines.len() > max_lines {
        lines.split_off(lines.len() - max_lines)
    } else {
        lines
    }
}
