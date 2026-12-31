//! Micro-batch handle release buffer for L3 `oskit-fs` (`OP_BATCH_RELEASE`).
//!
//! Coalesces asynchronous `FUSE_RELEASE` / `FUSE_RELEASEDIR` and NFSv3 handle
//! evictions into single `OP_BATCH_RELEASE` frames once 32 handles accumulate
//! or 2 ms elapses, while supporting immediate synchronous flush on `fsync`,
//! namespace mutation, or unmount.

use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use oskit_proto::{BatchReleaseReq, HandleTarget, Opcode};

use crate::server::HostRpcClient;

pub const DEFAULT_BATCH_THRESHOLD: usize = 32;
pub const DEFAULT_BATCH_WINDOW: Duration = Duration::from_millis(2);

type FlusherFn = Arc<dyn Fn(&[HandleTarget]) + Send + Sync>;

struct BatchState {
    pending: Vec<HandleTarget>,
    first_enqueued_at: Option<Instant>,
    flush_requested: bool,
    in_flight: usize,
    closed: bool,
    worker_alive: bool,
}

pub struct ReleaseBatcher {
    inner: Arc<(Mutex<BatchState>, Condvar)>,
    threshold: usize,
    flusher: FlusherFn,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl ReleaseBatcher {
    pub fn new(rpc: Arc<HostRpcClient>) -> Self {
        let flusher: FlusherFn = Arc::new(move |handles: &[HandleTarget]| {
            send_batch_release(&rpc, handles);
        });
        Self::with_flusher(DEFAULT_BATCH_THRESHOLD, DEFAULT_BATCH_WINDOW, flusher)
    }

    pub fn with_flusher(threshold: usize, window: Duration, flusher: FlusherFn) -> Self {
        let threshold = threshold.clamp(1, BatchReleaseReq::MAX_HANDLES);
        let inner = Arc::new((
            Mutex::new(BatchState {
                pending: Vec::with_capacity(threshold),
                first_enqueued_at: None,
                flush_requested: false,
                in_flight: 0,
                closed: false,
                worker_alive: false,
            }),
            Condvar::new(),
        ));

        let bg_inner = Arc::clone(&inner);
        let bg_flusher = Arc::clone(&flusher);
        let spawned = thread::Builder::new()
            .name("oskit-fs-relbatch".into())
            .spawn(move || {
                worker_loop(bg_inner, threshold, window, bg_flusher);
            });

        let worker = match spawned {
            Ok(handle) => {
                if let Ok(mut st) = inner.0.lock() {
                    st.worker_alive = true;
                }
                Some(handle)
            }
            Err(_) => None,
        };

        Self {
            inner,
            threshold,
            flusher,
            worker: Mutex::new(worker),
        }
    }

    pub fn enqueue(&self, vol_id: u32, fh: u64) {
        let handle = HandleTarget::new(vol_id, fh);
        let (lock, cvar) = &*self.inner;
        let send_inline = {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed || !st.worker_alive {
                true
            } else {
                if st.pending.is_empty() {
                    st.first_enqueued_at = Some(Instant::now());
                }
                st.pending.push(handle);
                if st.pending.len() == 1 || st.pending.len() >= self.threshold {
                    cvar.notify_all();
                }
                false
            }
        };
        if send_inline {
            (self.flusher)(&[handle]);
        }
    }

    pub fn flush_sync(&self) {
        let (lock, cvar) = &*self.inner;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        if st.pending.is_empty() && st.in_flight == 0 {
            return;
        }
        if !st.worker_alive {
            let drained = drain_up_to(&mut st.pending, BatchReleaseReq::MAX_HANDLES);
            if st.pending.is_empty() {
                st.first_enqueued_at = None;
            }
            drop(st);
            if !drained.is_empty() {
                (self.flusher)(&drained);
            }
            return;
        }
        st.flush_requested = true;
        cvar.notify_all();
        while (!st.pending.is_empty() || st.in_flight > 0) && st.worker_alive {
            st = cvar.wait(st).unwrap_or_else(|e| e.into_inner());
        }
    }

    pub fn shutdown(&self) {
        let (lock, cvar) = &*self.inner;
        {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !st.closed {
                st.closed = true;
                st.flush_requested = true;
                cvar.notify_all();
            }
        }
        let handle = self
            .worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = handle {
            let _ = h.join();
        }
        // Drain anything still queued if worker failed to spawn.
        let leftover = {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.first_enqueued_at = None;
            std::mem::take(&mut st.pending)
        };
        for chunk in leftover.chunks(BatchReleaseReq::MAX_HANDLES) {
            (self.flusher)(chunk);
        }
    }
}

impl Drop for ReleaseBatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn drain_up_to(pending: &mut Vec<HandleTarget>, max: usize) -> Vec<HandleTarget> {
    if pending.len() <= max {
        std::mem::take(pending)
    } else {
        pending.drain(..max).collect()
    }
}

fn worker_loop(
    inner: Arc<(Mutex<BatchState>, Condvar)>,
    threshold: usize,
    window: Duration,
    flusher: FlusherFn,
) {
    let (lock, cvar) = &*inner;
    loop {
        let batch = {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if !st.pending.is_empty() {
                    let ready_by_count = st.pending.len() >= threshold;
                    let ready_by_signal = st.flush_requested || st.closed;
                    let elapsed = st
                        .first_enqueued_at
                        .map(|t| t.elapsed())
                        .unwrap_or(window);
                    let ready_by_time = elapsed >= window;

                    if ready_by_count || ready_by_signal || ready_by_time {
                        let taken = drain_up_to(&mut st.pending, BatchReleaseReq::MAX_HANDLES);
                        if st.pending.is_empty() {
                            st.first_enqueued_at = None;
                            st.flush_requested = false;
                        } else {
                            st.first_enqueued_at = Some(Instant::now());
                        }
                        st.in_flight += 1;
                        break Some(taken);
                    }

                    let rem = window.saturating_sub(elapsed);
                    let (guard, _) = cvar
                        .wait_timeout(st, rem)
                        .unwrap_or_else(|e| e.into_inner());
                    st = guard;
                    continue;
                }

                st.flush_requested = false;
                if st.closed {
                    st.worker_alive = false;
                    cvar.notify_all();
                    break None;
                }
                st = cvar.wait(st).unwrap_or_else(|e| e.into_inner());
            }
        };

        let Some(handles) = batch else {
            break;
        };
        (flusher)(&handles);

        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        st.in_flight = st.in_flight.saturating_sub(1);
        if st.pending.is_empty() && st.in_flight == 0 {
            cvar.notify_all();
        }
    }
}

fn send_batch_release(rpc: &HostRpcClient, handles: &[HandleTarget]) {
    for chunk in handles.chunks(BatchReleaseReq::MAX_HANDLES) {
        if chunk.is_empty() {
            continue;
        }
        let req = BatchReleaseReq {
            handles: chunk.to_vec(),
        };
        if let Ok(payload) = req.encode() {
            let _ = rpc.call(Opcode::BatchRelease, &payload);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flushes_immediately_at_threshold_32() {
        let batches: Arc<Mutex<Vec<Vec<HandleTarget>>>> = Arc::new(Mutex::new(Vec::new()));
        let batches_cb = Arc::clone(&batches);
        let batcher = ReleaseBatcher::with_flusher(
            DEFAULT_BATCH_THRESHOLD,
            Duration::from_secs(10),
            Arc::new(move |hs| {
                batches_cb.lock().unwrap().push(hs.to_vec());
            }),
        );

        for fh in 1..=32u64 {
            batcher.enqueue(0, fh);
        }

        // Wait briefly for background flush driven by threshold (well below the 10s timer).
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            if !batches.lock().unwrap().is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }

        let got = batches.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].len(), 32);
        assert_eq!(got[0][0], HandleTarget::new(0, 1));
        assert_eq!(got[0][31], HandleTarget::new(0, 32));
        batcher.shutdown();
    }

    #[test]
    fn flushes_partial_batch_after_2ms_window() {
        let batches: Arc<Mutex<Vec<Vec<HandleTarget>>>> = Arc::new(Mutex::new(Vec::new()));
        let batches_cb = Arc::clone(&batches);
        let batcher = ReleaseBatcher::with_flusher(
            DEFAULT_BATCH_THRESHOLD,
            DEFAULT_BATCH_WINDOW,
            Arc::new(move |hs| {
                batches_cb.lock().unwrap().push(hs.to_vec());
            }),
        );

        batcher.enqueue(1, 100);
        batcher.enqueue(1, 101);
        batcher.enqueue(1, 102);

        let deadline = Instant::now() + Duration::from_millis(300);
        while Instant::now() < deadline {
            if !batches.lock().unwrap().is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }

        let got = batches.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!(
            got[0],
            vec![
                HandleTarget::new(1, 100),
                HandleTarget::new(1, 101),
                HandleTarget::new(1, 102),
            ]
        );
        batcher.shutdown();
    }

    #[test]
    fn flush_sync_and_shutdown_drain_all_pending_handles() {
        let batches: Arc<Mutex<Vec<Vec<HandleTarget>>>> = Arc::new(Mutex::new(Vec::new()));
        let batches_cb = Arc::clone(&batches);
        let batcher = ReleaseBatcher::with_flusher(
            DEFAULT_BATCH_THRESHOLD,
            Duration::from_secs(30),
            Arc::new(move |hs| {
                batches_cb.lock().unwrap().push(hs.to_vec());
            }),
        );

        for fh in 10..15u64 {
            batcher.enqueue(2, fh);
        }
        batcher.flush_sync();
        {
            let got = batches.lock().unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].len(), 5);
        }

        for fh in 20..23u64 {
            batcher.enqueue(2, fh);
        }
        batcher.shutdown();
        let got = batches.lock().unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[1].len(), 3);
    }

    #[cfg(unix)]
    #[test]
    fn host_rpc_sends_valid_op_batch_release_frame() {
        use std::os::unix::net::UnixStream;
        use oskit_proto::{
            read_frame_sync, write_frame_sync, BatchReleaseResp, FrameHeader,
        };
        use crate::server::FrameWriter;

        let (mut host_sock, guest_sock) = UnixStream::pair().unwrap();
        host_sock
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut guest_reader = guest_sock.try_clone().unwrap();
        let writer = Arc::new(FrameWriter::new(Box::new(guest_sock)));
        let rpc = Arc::new(HostRpcClient::new(writer));
        let rpc_reader = Arc::clone(&rpc);

        let reader_thread = thread::spawn(move || {
            while let Ok((hdr, payload)) = read_frame_sync(&mut guest_reader) {
                if hdr.is_response() {
                    let _ = rpc_reader.dispatch_response(&hdr, payload);
                }
            }
        });

        let host_thread = thread::spawn(move || -> BatchReleaseReq {
            let (hdr, body) = read_frame_sync(&mut host_sock).unwrap();
            assert_eq!(hdr.opcode, Opcode::BatchRelease);
            let req = BatchReleaseReq::decode(&body).unwrap();
            let resp = BatchReleaseResp {
                closed: req.handles.len() as u16,
                first_errno: 0,
            }
            .encode();
            write_frame_sync(
                &mut host_sock,
                &FrameHeader::response(Opcode::BatchRelease, hdr.stream_id, resp.len() as u32, 0),
                &resp,
            )
            .unwrap();
            req
        });

        let batcher = ReleaseBatcher::new(Arc::clone(&rpc));
        for fh in 1..=32u64 {
            batcher.enqueue(7, fh);
        }
        batcher.flush_sync();
        batcher.shutdown();

        let decoded = host_thread.join().unwrap();
        assert_eq!(decoded.handles.len(), 32);
        assert_eq!(decoded.handles[0], HandleTarget::new(7, 1));
        assert_eq!(decoded.handles[31], HandleTarget::new(7, 32));
        rpc.fail_all();
        drop(rpc);
        let _ = reader_thread.join();
    }
}
