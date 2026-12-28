use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

/// Safety redline inherited from anymacfs: Linux FUSE-over-io_uring must remain disabled.
pub const FUSE_OVER_IO_URING_ALLOWED: bool = false;

/// Default VirtIO block queue depth.
pub const DEFAULT_QUEUE_SIZE: u32 = 256;

/// Maximum VirtIO block queues per disk device.
pub const MAX_VIRTIO_BLK_QUEUES: u32 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AioBackend {
    IoUring,
    Native,
    Threads,
}

impl AioBackend {
    pub fn as_qemu_str(self) -> &'static str {
        match self {
            Self::IoUring => "io_uring",
            Self::Native => "native",
            Self::Threads => "threads",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskCachePolicy {
    /// Default durable mode: page cache enabled (`direct=off`), guest fsync honored (`no-flush=off`).
    Persistent,
    /// Ephemeral CI/build mode (`--rm` / `--ephemeral`): page cache enabled (`direct=off`),
    /// guest fsync turned into 0-us no-op (`no-flush=on`).
    EphemeralUnsafe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectZeroesMode {
    Off,
    On,
    Unmap,
}

impl DetectZeroesMode {
    pub fn as_qemu_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Unmap => "unmap",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscardMode {
    Ignore,
    Unmap,
}

impl DiscardMode {
    pub fn as_qemu_str(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Unmap => "unmap",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskCacheConfig {
    pub aio: AioBackend,
    pub policy: DiskCachePolicy,
    pub direct: bool,
    pub no_flush: bool,
    pub detect_zeroes: DetectZeroesMode,
    pub discard: DiscardMode,
    pub write_cache: bool,
    pub is_block_device: bool,
}

impl DiskCacheConfig {
    /// Compute the optimal QEMU cache/AIO configuration while strictly enforcing
    /// that regular image files NEVER enable `O_DIRECT` (`cache.direct=off`).
    pub fn for_target(is_block_device: bool, policy: DiskCachePolicy) -> Self {
        let no_flush = matches!(policy, DiskCachePolicy::EphemeralUnsafe);

        #[cfg(target_os = "linux")]
        let (aio, direct) = if is_block_device {
            (AioBackend::Native, true)
        } else {
            (select_file_aio_backend(), false)
        };

        #[cfg(not(target_os = "linux"))]
        let (aio, direct) = {
            let _ = is_block_device;
            (AioBackend::Threads, false)
        };

        Self {
            aio,
            policy,
            direct,
            no_flush,
            detect_zeroes: DetectZeroesMode::Off,
            discard: DiscardMode::Ignore,
            write_cache: true,
            is_block_device,
        }
    }

    pub fn qemu_cache_opts(&self) -> String {
        format!(
            "cache.direct={},cache.no-flush={}",
            if self.direct { "on" } else { "off" },
            if self.no_flush { "on" } else { "off" }
        )
    }

    pub fn qemu_drive_opts(&self) -> String {
        format!(
            "aio={},cache.direct={},cache.no-flush={},detect-zeroes={},discard={}",
            self.aio.as_qemu_str(),
            if self.direct { "on" } else { "off" },
            if self.no_flush { "on" } else { "off" },
            self.detect_zeroes.as_qemu_str(),
            self.discard.as_qemu_str(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoUringProbeResult {
    pub available: bool,
    pub backend: AioBackend,
    pub detail: String,
    pub errno: Option<i32>,
}

/// Resolve VirtIO-blk queue count: `min(max(vcpus, 1), 8)`.
pub fn resolve_num_queues(vcpus: u32) -> u32 {
    vcpus.clamp(1, MAX_VIRTIO_BLK_QUEUES)
}

/// Return the cached host AIO backend for regular file disk images.
pub fn select_file_aio_backend() -> AioBackend {
    static CACHED: OnceLock<AioBackend> = OnceLock::new();
    *CACHED.get_or_init(|| probe_io_uring_1sqe().backend)
}

/// Execute a real uncached 1-SQE `io_uring_setup` (and `IORING_OP_NOP` enter/reap) probe on Linux.
/// Falls back cleanly to `AioBackend::Threads` when blocked by kernel version or seccomp.
pub fn probe_io_uring_1sqe() -> IoUringProbeResult {
    #[cfg(target_os = "linux")]
    {
        linux_probe_io_uring_1sqe()
    }
    #[cfg(not(target_os = "linux"))]
    {
        IoUringProbeResult {
            available: false,
            backend: AioBackend::Threads,
            detail: "io_uring is only available on Linux; using threads".to_string(),
            errno: None,
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_probe_io_uring_1sqe() -> IoUringProbeResult {
    use std::io;
    use std::ptr;
    use std::sync::atomic::{AtomicU32, Ordering};

    const IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;
    const IORING_OFF_SQ_RING: i64 = 0;
    const IORING_OFF_CQ_RING: i64 = 0x0800_0000;
    const IORING_OFF_SQES: i64 = 0x1000_0000;
    const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
    const IORING_OP_NOP: u8 = 0;

    #[repr(C)]
    #[derive(Default)]
    struct IoSqringOffsets {
        head: u32,
        tail: u32,
        ring_mask: u32,
        ring_entries: u32,
        flags: u32,
        dropped: u32,
        array: u32,
        resv1: u32,
        user_addr: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCqringOffsets {
        head: u32,
        tail: u32,
        ring_mask: u32,
        ring_entries: u32,
        overflow: u32,
        cqes: u32,
        flags: u32,
        resv1: u32,
        user_addr: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoUringParams {
        sq_entries: u32,
        cq_entries: u32,
        flags: u32,
        sq_thread_cpu: u32,
        sq_thread_idle: u32,
        features: u32,
        wq_fd: u32,
        resv: [u32; 3],
        sq_off: IoSqringOffsets,
        cq_off: IoCqringOffsets,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoUringSqe {
        opcode: u8,
        flags: u8,
        ioprio: u16,
        fd: i32,
        off: u64,
        addr: u64,
        len: u32,
        rw_flags: u32,
        user_data: u64,
        pad: [u64; 3],
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoUringCqe {
        user_data: u64,
        res: i32,
        flags: u32,
    }

    const _: () = assert!(std::mem::size_of::<IoUringParams>() == 120);
    const _: () = assert!(std::mem::size_of::<IoUringSqe>() == 64);
    const _: () = assert!(std::mem::size_of::<IoUringCqe>() == 16);

    let mut params = IoUringParams::default();
    let fd = unsafe {
        libc::syscall(
            libc::SYS_io_uring_setup,
            1u32 as libc::c_uint,
            &mut params as *mut IoUringParams,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        return IoUringProbeResult {
            available: false,
            backend: AioBackend::Threads,
            detail: format!("io_uring_setup(1) denied or unsupported: {err}"),
            errno: err.raw_os_error(),
        };
    }
    let ring_fd = fd as libc::c_int;

    let sq_ring_sz = (params.sq_off.array as usize)
        .saturating_add((params.sq_entries as usize).saturating_mul(std::mem::size_of::<u32>()));
    let cq_ring_sz = (params.cq_off.cqes as usize).saturating_add(
        (params.cq_entries as usize).saturating_mul(std::mem::size_of::<IoUringCqe>()),
    );
    let single_mmap = (params.features & IORING_FEAT_SINGLE_MMAP) != 0;
    let map_sq_sz = if single_mmap {
        sq_ring_sz.max(cq_ring_sz)
    } else {
        sq_ring_sz
    };

    let sq_ptr = unsafe {
        libc::mmap(
            ptr::null_mut(),
            map_sq_sz,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_POPULATE,
            ring_fd,
            IORING_OFF_SQ_RING,
        )
    };
    if sq_ptr == libc::MAP_FAILED {
        let err = io::Error::last_os_error();
        unsafe { libc::close(ring_fd) };
        return IoUringProbeResult {
            available: false,
            backend: AioBackend::Threads,
            detail: format!("io_uring SQ mmap failed: {err}"),
            errno: err.raw_os_error(),
        };
    }

    let cq_ptr = if single_mmap {
        sq_ptr
    } else {
        let p = unsafe {
            libc::mmap(
                ptr::null_mut(),
                cq_ring_sz,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                ring_fd,
                IORING_OFF_CQ_RING,
            )
        };
        if p == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            unsafe {
                libc::munmap(sq_ptr, map_sq_sz);
                libc::close(ring_fd);
            }
            return IoUringProbeResult {
                available: false,
                backend: AioBackend::Threads,
                detail: format!("io_uring CQ mmap failed: {err}"),
                errno: err.raw_os_error(),
            };
        }
        p
    };

    let sqes_sz = (params.sq_entries as usize).saturating_mul(std::mem::size_of::<IoUringSqe>());
    let sqes_ptr = unsafe {
        libc::mmap(
            ptr::null_mut(),
            sqes_sz,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_POPULATE,
            ring_fd,
            IORING_OFF_SQES,
        )
    };
    if sqes_ptr == libc::MAP_FAILED {
        let err = io::Error::last_os_error();
        unsafe {
            if !single_mmap {
                libc::munmap(cq_ptr, cq_ring_sz);
            }
            libc::munmap(sq_ptr, map_sq_sz);
            libc::close(ring_fd);
        }
        return IoUringProbeResult {
            available: false,
            backend: AioBackend::Threads,
            detail: format!("io_uring SQE mmap failed: {err}"),
            errno: err.raw_os_error(),
        };
    }

    // Submit 1 IORING_OP_NOP and reap its CQE to prove both setup and enter pass seccomp.
    let probe_res = unsafe {
        let sqe = &mut *(sqes_ptr as *mut IoUringSqe);
        *sqe = IoUringSqe {
            opcode: IORING_OP_NOP,
            user_data: 0x0517_0001,
            ..Default::default()
        };
        let sq_base = sq_ptr as *mut u8;
        let sq_tail = &*(sq_base.add(params.sq_off.tail as usize) as *const AtomicU32);
        let sq_mask = *(sq_base.add(params.sq_off.ring_mask as usize) as *const u32);
        let sq_array = sq_base.add(params.sq_off.array as usize) as *mut u32;
        let tail = sq_tail.load(Ordering::Relaxed);
        *sq_array.add((tail & sq_mask) as usize) = 0;
        sq_tail.store(tail.wrapping_add(1), Ordering::Release);

        let enter = libc::syscall(
            libc::SYS_io_uring_enter,
            ring_fd,
            1u32 as libc::c_uint,
            1u32 as libc::c_uint,
            IORING_ENTER_GETEVENTS as libc::c_uint,
            ptr::null::<libc::c_void>(),
            0usize,
        );
        if enter < 0 {
            let err = io::Error::last_os_error();
            Err((format!("io_uring_enter(1) denied or failed: {err}"), err.raw_os_error()))
        } else {
            let cq_base = cq_ptr as *mut u8;
            let cq_head = &*(cq_base.add(params.cq_off.head as usize) as *const AtomicU32);
            let cq_tail = &*(cq_base.add(params.cq_off.tail as usize) as *const AtomicU32);
            let cq_mask = *(cq_base.add(params.cq_off.ring_mask as usize) as *const u32);
            let cqes = cq_base.add(params.cq_off.cqes as usize) as *const IoUringCqe;
            let head = cq_head.load(Ordering::Relaxed);
            if cq_tail.load(Ordering::Acquire) == head {
                Err(("io_uring_enter returned without completing NOP CQE".to_string(), None))
            } else {
                let cqe = &*cqes.add((head & cq_mask) as usize);
                cq_head.store(head.wrapping_add(1), Ordering::Release);
                if cqe.res == 0 && cqe.user_data == 0x0517_0001 {
                    Ok(())
                } else {
                    Err((
                        format!("unexpected NOP CQE: res={}, user_data={:#x}", cqe.res, cqe.user_data),
                        None,
                    ))
                }
            }
        }
    };

    unsafe {
        libc::munmap(sqes_ptr, sqes_sz);
        if !single_mmap {
            libc::munmap(cq_ptr, cq_ring_sz);
        }
        libc::munmap(sq_ptr, map_sq_sz);
        libc::close(ring_fd);
    }

    match probe_res {
        Ok(()) => IoUringProbeResult {
            available: true,
            backend: AioBackend::IoUring,
            detail: format!(
                "1-SQE io_uring_setup + NOP enter/reap succeeded (sq_entries={}, cq_entries={})",
                params.sq_entries, params.cq_entries
            ),
            errno: None,
        },
        Err((detail, errno)) => IoUringProbeResult {
            available: false,
            backend: AioBackend::Threads,
            detail,
            errno,
        },
    }
}
