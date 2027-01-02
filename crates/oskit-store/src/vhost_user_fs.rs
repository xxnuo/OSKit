//! Pure-Rust embedded `vhost-user-fs` backend daemon backed by [`HostFsServer`].
//!
//! On Unix platforms (Linux / macOS), [`VhostUserFsDaemon`] speaks the QEMU `vhost-user`
//! control protocol over a Unix domain socket (`SCM_RIGHTS` FD passing + `MAP_SHARED`
//! guest RAM mappings + Split Virtqueue with indirect descriptor chains) and dispatches
//! Linux FUSE 7.31+ requests directly to an `Arc<HostFsServer>`.
//!
//! On non-Unix platforms, a lightweight stub compiles cleanly and returns
//! [`StoreError::Unsupported`] from [`VhostUserFsDaemon::spawn`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::error::StoreResult;
use crate::l3_bind::HostFsServer;

/// Linux FUSE protocol major version advertised by the embedded backend.
pub const FUSE_KERNEL_VERSION: u32 = 7;
/// Linux FUSE protocol minor version advertised by the embedded backend.
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 31;
/// Default maximum single `FUSE_WRITE` payload (1 MiB when guest negotiates `FUSE_MAX_PAGES`).
pub const DEFAULT_MAX_WRITE: u32 = 1024 * 1024;
/// Maximum number of guest memory slots advertised via `VHOST_USER_GET_MAX_MEM_SLOTS`.
pub const VHOST_USER_MAX_MEM_SLOTS: u64 = 32;
/// Number of virtqueues advertised via `VHOST_USER_GET_QUEUE_NUM` (1 hiprio + 7 request).
pub const VHOST_USER_QUEUE_NUM: u64 = 8;

/// Handle to a running embedded `vhost-user-fs` backend daemon.
///
/// Dropping this handle signals the listener and all virtqueue worker threads to exit,
/// joins them, and removes the Unix domain socket file.
pub struct VhostUserFsDaemon {
    socket_path: PathBuf,
    #[cfg(unix)]
    inner: Option<unix_impl::DaemonInner>,
}

impl VhostUserFsDaemon {
    /// Bind `socket_path` and start serving `vhost-user-fs` connections backed by `server`.
    pub fn spawn(socket_path: impl Into<PathBuf>, server: Arc<HostFsServer>) -> StoreResult<Self> {
        let socket_path = socket_path.into();
        #[cfg(unix)]
        {
            let inner = unix_impl::DaemonInner::spawn(socket_path.clone(), server)?;
            Ok(Self {
                socket_path,
                inner: Some(inner),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = (socket_path, server);
            Err(crate::error::StoreError::Unsupported(
                "vhost-user-fs daemon requires a Unix platform".to_string(),
            ))
        }
    }

    /// Return the Unix domain socket path bound by this daemon.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Stop the daemon, join worker threads, and remove the socket file. Idempotent.
    pub fn shutdown(&self) {
        #[cfg(unix)]
        if let Some(ref inner) = self.inner {
            inner.shutdown();
        }
    }
}

impl Drop for VhostUserFsDaemon {
    fn drop(&mut self) {
        self.shutdown();
        #[cfg(unix)]
        if let Some(mut inner) = self.inner.take() {
            inner.join_and_cleanup();
        }
    }
}

#[cfg(unix)]
mod unix_impl {
    use std::collections::HashMap;
    use std::fs;
    use std::io;
    use std::os::unix::io::{AsRawFd, RawFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering, fence};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{SystemTime, UNIX_EPOCH};

    use tracing::{debug, warn};

    use crate::error::{StoreError, StoreResult};
    use crate::l3_bind::{FileAttr, FileKind, HostFsServer, OpenFlags, SetAttrReq};

    use super::{
        DEFAULT_MAX_WRITE, FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION,
        VHOST_USER_MAX_MEM_SLOTS, VHOST_USER_QUEUE_NUM,
    };

    // --- vhost-user protocol constants ---
    const VHOST_USER_VERSION: u32 = 0x1;
    const VHOST_USER_REPLY_MASK: u32 = 0x4;
    const VHOST_USER_NEED_REPLY_MASK: u32 = 0x8;
    const VHOST_USER_HEADER_LEN: usize = 12;
    const VHOST_USER_MAX_MSG_SIZE: u32 = 1024 * 1024;
    const VHOST_USER_VRING_NOFD_MASK: u64 = 0x100;
    const MAX_FDS_PER_MSG: usize = 32;

    const VHOST_USER_GET_FEATURES: u32 = 1;
    const VHOST_USER_SET_FEATURES: u32 = 2;
    const VHOST_USER_SET_OWNER: u32 = 3;
    const VHOST_USER_RESET_OWNER: u32 = 4;
    const VHOST_USER_SET_MEM_TABLE: u32 = 5;
    const VHOST_USER_SET_VRING_NUM: u32 = 8;
    const VHOST_USER_SET_VRING_ADDR: u32 = 9;
    const VHOST_USER_SET_VRING_BASE: u32 = 10;
    const VHOST_USER_GET_VRING_BASE: u32 = 11;
    const VHOST_USER_SET_VRING_KICK: u32 = 12;
    const VHOST_USER_SET_VRING_CALL: u32 = 13;
    const VHOST_USER_SET_VRING_ERR: u32 = 14;
    const VHOST_USER_GET_PROTOCOL_FEATURES: u32 = 15;
    const VHOST_USER_SET_PROTOCOL_FEATURES: u32 = 16;
    const VHOST_USER_GET_QUEUE_NUM: u32 = 17;
    const VHOST_USER_SET_VRING_ENABLE: u32 = 18;
    const VHOST_USER_GET_MAX_MEM_SLOTS: u32 = 36;
    const VHOST_USER_ADD_MEM_REGION: u32 = 37;
    const VHOST_USER_REM_MEM_REGION: u32 = 38;

    const VIRTIO_RING_F_INDIRECT_DESC: u64 = 1 << 28;
    const VHOST_USER_F_PROTOCOL_FEATURES: u64 = 1 << 30;
    const VIRTIO_F_VERSION_1: u64 = 1 << 32;

    const VHOST_USER_PROTOCOL_F_MQ: u64 = 1 << 0;
    const VHOST_USER_PROTOCOL_F_REPLY_ACK: u64 = 1 << 3;
    const VHOST_USER_PROTOCOL_F_CONFIGURE_MEM_SLOTS: u64 = 1 << 15;

    const SUPPORTED_FEATURES: u64 =
        VIRTIO_F_VERSION_1 | VHOST_USER_F_PROTOCOL_FEATURES | VIRTIO_RING_F_INDIRECT_DESC;
    const SUPPORTED_PROTOCOL_FEATURES: u64 = VHOST_USER_PROTOCOL_F_MQ
        | VHOST_USER_PROTOCOL_F_REPLY_ACK
        | VHOST_USER_PROTOCOL_F_CONFIGURE_MEM_SLOTS;

    // --- VirtIO split virtqueue constants ---
    const VRING_DESC_F_NEXT: u16 = 1;
    const VRING_DESC_F_WRITE: u16 = 2;
    const VRING_DESC_F_INDIRECT: u16 = 4;
    const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;
    const MAX_QUEUE_SIZE: u32 = 32_768;
    const MAX_DESC_REQ_BYTES: usize = 16 * 1024 * 1024;
    const MAX_INDIRECT_DESCS: usize = 1024;

    // --- Linux FUSE 7.31 constants ---
    const FUSE_ROOT_ID: u64 = 1;
    const FUSE_IN_HEADER_LEN: usize = 40;
    const FUSE_OUT_HEADER_LEN: usize = 16;
    const FUSE_ATTR_VALID_SECS: u64 = 1;
    const FUSE_ENTRY_VALID_SECS: u64 = 1;
    const LEGACY_MAX_WRITE: u32 = 131_072;
    const FUSE_MAX_PAGES: u16 = (DEFAULT_MAX_WRITE / 4096) as u16;
    const FUSE_MAX_BACKGROUND: u16 = 64;
    const FUSE_CONGESTION_THRESHOLD: u16 = 48;
    const WORKER_SCRATCH_SHRINK_THRESHOLD: usize = 2 * 1024 * 1024;

    const FUSE_LOOKUP: u32 = 1;
    const FUSE_FORGET: u32 = 2;
    const FUSE_GETATTR: u32 = 3;
    const FUSE_SETATTR: u32 = 4;
    const FUSE_READLINK: u32 = 5;
    const FUSE_SYMLINK: u32 = 6;
    const FUSE_MKDIR: u32 = 9;
    const FUSE_UNLINK: u32 = 10;
    const FUSE_RMDIR: u32 = 11;
    const FUSE_RENAME: u32 = 12;
    const FUSE_LINK: u32 = 13;
    const FUSE_OPEN: u32 = 14;
    const FUSE_READ: u32 = 15;
    const FUSE_WRITE: u32 = 16;
    const FUSE_STATFS: u32 = 17;
    const FUSE_RELEASE: u32 = 18;
    const FUSE_FSYNC: u32 = 20;
    const FUSE_FLUSH: u32 = 25;
    const FUSE_INIT: u32 = 26;
    const FUSE_OPENDIR: u32 = 27;
    const FUSE_READDIR: u32 = 28;
    const FUSE_RELEASEDIR: u32 = 29;
    const FUSE_FSYNCDIR: u32 = 30;
    const FUSE_ACCESS: u32 = 34;
    const FUSE_CREATE: u32 = 35;
    const FUSE_DESTROY: u32 = 38;
    const FUSE_BATCH_FORGET: u32 = 42;
    const FUSE_READDIRPLUS: u32 = 44;
    const FUSE_RENAME2: u32 = 45;

    const FUSE_ASYNC_READ: u32 = 1 << 0;
    const FUSE_ATOMIC_O_TRUNC: u32 = 1 << 3;
    const FUSE_BIG_WRITES: u32 = 1 << 5;
    const FUSE_AUTO_INVAL_DATA: u32 = 1 << 12;
    const FUSE_DO_READDIRPLUS: u32 = 1 << 13;
    const FUSE_READDIRPLUS_AUTO: u32 = 1 << 14;
    const FUSE_ASYNC_DIO: u32 = 1 << 15;
    const FUSE_PARALLEL_DIROPS: u32 = 1 << 18;
    const FUSE_MAX_PAGES_FLAG: u32 = 1 << 22;

    const SUPPORTED_FUSE_INIT_FLAGS: u32 = FUSE_ASYNC_READ
        | FUSE_ATOMIC_O_TRUNC
        | FUSE_BIG_WRITES
        | FUSE_AUTO_INVAL_DATA
        | FUSE_DO_READDIRPLUS
        | FUSE_READDIRPLUS_AUTO
        | FUSE_ASYNC_DIO
        | FUSE_PARALLEL_DIROPS
        | FUSE_MAX_PAGES_FLAG;

    const FATTR_MODE: u32 = 1 << 0;
    const FATTR_SIZE: u32 = 1 << 3;
    const FATTR_ATIME: u32 = 1 << 4;
    const FATTR_MTIME: u32 = 1 << 5;
    const FATTR_ATIME_NOW: u32 = 1 << 7;
    const FATTR_MTIME_NOW: u32 = 1 << 8;

    const FUSE_RENAME_NOREPLACE: u32 = 1 << 0;

    // Linux open flags (architecture-independent bits across x86_64/aarch64 Linux).
    const LINUX_O_ACCMODE: u32 = 0x3;
    const LINUX_O_RDONLY: u32 = 0x0;
    const LINUX_O_WRONLY: u32 = 0x1;
    const LINUX_O_RDWR: u32 = 0x2;
    const LINUX_O_CREAT: u32 = 0o100;
    const LINUX_O_EXCL: u32 = 0o200;
    const LINUX_O_TRUNC: u32 = 0o1000;
    const LINUX_O_APPEND: u32 = 0o2000;

    // Linux dirent file types.
    const DT_UNKNOWN: u32 = 0;
    const DT_DIR: u32 = 4;
    const DT_REG: u32 = 8;
    const DT_LNK: u32 = 10;

    // Linux errno values (fixed regardless of host OS).
    const L_EPERM: i32 = 1;
    const L_ENOENT: i32 = 2;
    const L_EIO: i32 = 5;
    const L_EBADF: i32 = 9;
    const L_EACCES: i32 = 13;
    const L_EEXIST: i32 = 17;
    const L_ENOTDIR: i32 = 20;
    const L_EISDIR: i32 = 21;
    const L_EINVAL: i32 = 22;
    const L_ENOSPC: i32 = 28;
    const L_EROFS: i32 = 30;
    const L_ERANGE: i32 = 34;
    const L_ENOSYS: i32 = 38;
    const L_ENOTEMPTY: i32 = 39;
    const L_ELOOP: i32 = 40;
    const L_ENAMETOOLONG: i32 = 36;
    const L_EPROTO: i32 = 71;

    const W_OK: u32 = 2;

    // --- Owned OS primitives ---

    struct OwnedFd(RawFd);

    impl OwnedFd {
        unsafe fn from_raw(fd: RawFd) -> Self {
            Self(fd)
        }

        fn as_raw(&self) -> RawFd {
            self.0
        }
    }

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    /// Cross-Unix non-blocking wakeup signal (`eventfd` on Linux, `pipe` on macOS/other Unix).
    struct WakeSignal {
        read_fd: OwnedFd,
        #[cfg(not(target_os = "linux"))]
        write_fd: OwnedFd,
    }

    impl WakeSignal {
        fn new() -> io::Result<Self> {
            #[cfg(target_os = "linux")]
            {
                let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self {
                    read_fd: unsafe { OwnedFd::from_raw(fd) },
                })
            }
            #[cfg(not(target_os = "linux"))]
            {
                let mut fds = [0 as RawFd; 2];
                if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                let r = unsafe { OwnedFd::from_raw(fds[0]) };
                let w = unsafe { OwnedFd::from_raw(fds[1]) };
                set_nonblocking_cloexec(r.as_raw())?;
                set_nonblocking_cloexec(w.as_raw())?;
                Ok(Self {
                    read_fd: r,
                    write_fd: w,
                })
            }
        }

        fn read_fd(&self) -> RawFd {
            self.read_fd.as_raw()
        }

        fn notify(&self) {
            #[cfg(target_os = "linux")]
            {
                let val = 1u64.to_ne_bytes();
                let _ = unsafe {
                    libc::write(self.read_fd.as_raw(), val.as_ptr() as *const libc::c_void, 8)
                };
            }
            #[cfg(not(target_os = "linux"))]
            {
                let val = [1u8];
                let _ = unsafe {
                    libc::write(
                        self.write_fd.as_raw(),
                        val.as_ptr() as *const libc::c_void,
                        1,
                    )
                };
            }
        }

        fn drain(&self) {
            let mut buf = [0u8; 64];
            loop {
                let n = unsafe {
                    libc::read(
                        self.read_fd.as_raw(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n <= 0 {
                    break;
                }
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn set_nonblocking_cloexec(fd: RawFd) -> io::Result<()> {
        unsafe {
            let fl = libc::fcntl(fd, libc::F_GETFL);
            if fl < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd_fl = libc::fcntl(fd, libc::F_GETFD);
            if fd_fl < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFD, fd_fl | libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn set_nonblocking(fd: RawFd) -> io::Result<()> {
        unsafe {
            let fl = libc::fcntl(fd, libc::F_GETFL);
            if fl < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn set_cloexec(fd: RawFd) {
        unsafe {
            let fd_fl = libc::fcntl(fd, libc::F_GETFD);
            if fd_fl >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFD, fd_fl | libc::FD_CLOEXEC);
            }
        }
    }

    /// Wait until at least one fd in `fds` becomes readable (or error/hup). Returns revents mask.
    fn poll_fds(fds: &mut [libc::pollfd], timeout_ms: i32) -> io::Result<i32> {
        loop {
            let ret = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
            if ret >= 0 {
                return Ok(ret);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn signal_event_fd(fd: RawFd) {
        let val = 1u64.to_ne_bytes();
        loop {
            let n = unsafe { libc::write(fd, val.as_ptr() as *const libc::c_void, 8) };
            if n >= 0 {
                return;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
    }

    fn drain_event_fd(fd: RawFd) {
        let mut buf = [0u8; 64];
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n <= 0 {
                break;
            }
        }
    }

    // --- Daemon lifecycle ---

    pub struct DaemonInner {
        socket_path: PathBuf,
        stop_flag: Arc<AtomicBool>,
        stop_wake: Arc<WakeSignal>,
        accept_thread: Option<JoinHandle<()>>,
        cleaned: bool,
    }

    impl DaemonInner {
        pub fn spawn(socket_path: PathBuf, server: Arc<HostFsServer>) -> StoreResult<Self> {
            if let Some(parent) = socket_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| StoreError::io_path(parent, e))?;
            }
            if fs::symlink_metadata(&socket_path).is_ok()
                && let Err(e) = fs::remove_file(&socket_path)
                && e.kind() != io::ErrorKind::NotFound
            {
                return Err(StoreError::io_path(&socket_path, e));
            }
            let listener =
                UnixListener::bind(&socket_path).map_err(|e| StoreError::io_path(&socket_path, e))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| StoreError::io_path(&socket_path, e))?;

            let stop_flag = Arc::new(AtomicBool::new(false));
            let stop_wake = Arc::new(WakeSignal::new()?);

            let t_stop_flag = Arc::clone(&stop_flag);
            let t_stop_wake = Arc::clone(&stop_wake);
            let t_sock_path = socket_path.clone();

            let accept_thread = thread::Builder::new()
                .name("oskit-vhost-user-fs".to_string())
                .spawn(move || {
                    accept_loop(listener, server, t_stop_flag, t_stop_wake, t_sock_path);
                })
                .map_err(StoreError::Io)?;

            Ok(Self {
                socket_path,
                stop_flag,
                stop_wake,
                accept_thread: Some(accept_thread),
                cleaned: false,
            })
        }

        pub fn shutdown(&self) {
            self.stop_flag.store(true, Ordering::SeqCst);
            self.stop_wake.notify();
        }

        pub fn join_and_cleanup(&mut self) {
            if self.cleaned {
                return;
            }
            self.cleaned = true;
            self.shutdown();
            if let Some(handle) = self.accept_thread.take() {
                let _ = handle.join();
            }
            if let Err(e) = fs::remove_file(&self.socket_path)
                && e.kind() != io::ErrorKind::NotFound
            {
                warn!("failed to remove vhost-user-fs socket {:?}: {e}", self.socket_path);
            }
        }
    }

    fn accept_loop(
        listener: UnixListener,
        server: Arc<HostFsServer>,
        stop_flag: Arc<AtomicBool>,
        stop_wake: Arc<WakeSignal>,
        socket_path: PathBuf,
    ) {
        let listener_fd = listener.as_raw_fd();
        while !stop_flag.load(Ordering::SeqCst) {
            let mut pfds = [
                libc::pollfd {
                    fd: listener_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: stop_wake.read_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            if poll_fds(&mut pfds, -1).is_err() {
                break;
            }
            if stop_flag.load(Ordering::SeqCst) {
                break;
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(true);
                    #[cfg(target_os = "macos")]
                    set_nosigpipe(stream.as_raw_fd());
                    debug!("vhost-user-fs client connected on {socket_path:?}");
                    if let Err(e) = serve_client(
                        stream,
                        Arc::clone(&server),
                        Arc::clone(&stop_flag),
                        Arc::clone(&stop_wake),
                    ) {
                        debug!("vhost-user-fs client session ended on {socket_path:?}: {e}");
                    }
                    debug!("vhost-user-fs client disconnected on {socket_path:?}");
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    warn!("vhost-user-fs accept error on {socket_path:?}: {e}");
                    break;
                }
            }
        }
    }

    // --- Guest memory mapping ---

    #[derive(Clone, Copy, Debug)]
    struct VhostUserMemoryRegion {
        guest_phys_addr: u64,
        memory_size: u64,
        userspace_addr: u64,
        mmap_offset: u64,
    }

    struct MappedRegion {
        guest_phys_addr: u64,
        memory_size: u64,
        userspace_addr: u64,
        map_ptr: *mut libc::c_void,
        map_len: usize,
        base_ptr: *mut u8,
    }

    // Safety: MappedRegion owns a MAP_SHARED mapping to guest RAM shared across vhost workers.
    // The mapping stays valid until Drop, which only runs after all Arc<MemoryTable> snapshots drop.
    unsafe impl Send for MappedRegion {}
    unsafe impl Sync for MappedRegion {}

    impl MappedRegion {
        fn map(region: VhostUserMemoryRegion, fd: RawFd) -> io::Result<Self> {
            if region.memory_size == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "memory region size must be non-zero",
                ));
            }
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if page_size <= 0 {
                return Err(io::Error::other(
                    "failed to query OS page size",
                ));
            }
            let page_size = page_size as u64;
            let page_off = region.mmap_offset % page_size;
            let map_off = region.mmap_offset - page_off;
            let map_len_u64 = region.memory_size.checked_add(page_off).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "memory region size overflow")
            })?;
            let map_len = usize::try_from(map_len_u64).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "memory region exceeds usize")
            })?;
            let map_off_t = libc::off_t::try_from(map_off).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "mmap offset exceeds off_t")
            })?;
            let map_ptr = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    map_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    map_off_t,
                )
            };
            if map_ptr == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            let base_ptr = unsafe { (map_ptr as *mut u8).add(page_off as usize) };
            Ok(Self {
                guest_phys_addr: region.guest_phys_addr,
                memory_size: region.memory_size,
                userspace_addr: region.userspace_addr,
                map_ptr,
                map_len,
                base_ptr,
            })
        }

        fn translate_gpa(&self, gpa: u64, len: usize) -> Option<*mut u8> {
            let offset = gpa.checked_sub(self.guest_phys_addr)?;
            let end = offset.checked_add(len as u64)?;
            if end <= self.memory_size {
                Some(unsafe { self.base_ptr.add(offset as usize) })
            } else {
                None
            }
        }

        fn translate_hva(&self, hva: u64, len: usize) -> Option<*mut u8> {
            let offset = hva.checked_sub(self.userspace_addr)?;
            let end = offset.checked_add(len as u64)?;
            if end <= self.memory_size {
                Some(unsafe { self.base_ptr.add(offset as usize) })
            } else {
                None
            }
        }
    }

    impl Drop for MappedRegion {
        fn drop(&mut self) {
            if !self.map_ptr.is_null() && self.map_ptr != libc::MAP_FAILED {
                unsafe {
                    libc::munmap(self.map_ptr, self.map_len);
                }
            }
        }
    }

    #[derive(Default)]
    struct MemoryTable {
        regions: Vec<Arc<MappedRegion>>,
    }

    impl MemoryTable {
        fn gpa_to_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
            for r in &self.regions {
                if let Some(p) = r.translate_gpa(gpa, len) {
                    return Some(p);
                }
            }
            None
        }

        fn hva_to_ptr(&self, hva: u64, len: usize) -> Option<*mut u8> {
            for r in &self.regions {
                if let Some(p) = r.translate_hva(hva, len) {
                    return Some(p);
                }
            }
            None
        }
    }

    // --- Split Virtqueue ---

    #[derive(Clone, Copy)]
    struct VringAddrConfig {
        desc_hva: u64,
        used_hva: u64,
        avail_hva: u64,
    }

    #[derive(Clone, Copy)]
    struct VringDesc {
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    }

    unsafe fn read_desc(ptr: *const u8) -> VringDesc {
        let mut buf = [0u8; 16];
        unsafe {
            ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), 16);
        }
        VringDesc {
            addr: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            len: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            flags: u16::from_le_bytes(buf[12..14].try_into().unwrap()),
            next: u16::from_le_bytes(buf[14..16].try_into().unwrap()),
        }
    }

    struct QueueWorker {
        stop_flag: Arc<AtomicBool>,
        stop_wake: Arc<WakeSignal>,
        last_avail_idx: Arc<std::sync::atomic::AtomicU16>,
        join: Option<JoinHandle<()>>,
    }

    impl QueueWorker {
        fn stop_and_join(&mut self) -> u16 {
            self.stop_flag.store(true, Ordering::SeqCst);
            self.stop_wake.notify();
            if let Some(h) = self.join.take() {
                let _ = h.join();
            }
            self.last_avail_idx.load(Ordering::SeqCst)
        }
    }

    struct QueueState {
        size: u32,
        addr: Option<VringAddrConfig>,
        kick_fd: Option<Arc<OwnedFd>>,
        call_fd: Option<Arc<OwnedFd>>,
        enabled: bool,
        last_avail_idx: u16,
        wake_signal: Arc<WakeSignal>,
        worker: Option<QueueWorker>,
    }

    impl QueueState {
        fn new() -> io::Result<Self> {
            Ok(Self {
                size: 0,
                addr: None,
                kick_fd: None,
                call_fd: None,
                enabled: true,
                last_avail_idx: 0,
                wake_signal: Arc::new(WakeSignal::new()?),
                worker: None,
            })
        }

        fn stop_worker(&mut self) {
            if let Some(mut w) = self.worker.take() {
                self.last_avail_idx = w.stop_and_join();
            }
        }

        fn reset(&mut self) {
            self.stop_worker();
            self.size = 0;
            self.addr = None;
            self.kick_fd = None;
            self.call_fd = None;
            self.enabled = true;
            self.last_avail_idx = 0;
        }

        fn maybe_start_worker(
            &mut self,
            queue_index: usize,
            mem_slot: &Arc<Mutex<Arc<MemoryTable>>>,
            fuse: &Arc<FuseDispatcher>,
            enabled_flag: &Arc<AtomicBool>,
        ) {
            if self.worker.is_some() {
                enabled_flag.store(self.enabled, Ordering::SeqCst);
                self.wake_signal.notify();
                return;
            }
            let (Some(addr), Some(kick_fd)) = (self.addr, self.kick_fd.clone()) else {
                return;
            };
            if self.size == 0 || self.size > MAX_QUEUE_SIZE {
                return;
            }
            enabled_flag.store(self.enabled, Ordering::SeqCst);
            let Ok(stop_wake) = WakeSignal::new() else {
                return;
            };
            let stop_wake = Arc::new(stop_wake);
            let stop_flag = Arc::new(AtomicBool::new(false));
            let last_avail = Arc::new(std::sync::atomic::AtomicU16::new(self.last_avail_idx));

            let ctx = WorkerContext {
                queue_index,
                queue_size: self.size as u16,
                addr,
                kick_fd,
                call_fd: self.call_fd.clone(),
                mem_slot: Arc::clone(mem_slot),
                fuse: Arc::clone(fuse),
                enabled: Arc::clone(enabled_flag),
                wake_signal: Arc::clone(&self.wake_signal),
                stop_flag: Arc::clone(&stop_flag),
                stop_wake: Arc::clone(&stop_wake),
                last_avail_idx: Arc::clone(&last_avail),
            };
            let handle = thread::Builder::new()
                .name(format!("oskit-vhost-vq{queue_index}"))
                .spawn(move || worker_loop(ctx));
            if let Ok(join) = handle {
                self.worker = Some(QueueWorker {
                    stop_flag,
                    stop_wake,
                    last_avail_idx: last_avail,
                    join: Some(join),
                });
            }
        }
    }

    struct WorkerContext {
        queue_index: usize,
        queue_size: u16,
        addr: VringAddrConfig,
        kick_fd: Arc<OwnedFd>,
        call_fd: Option<Arc<OwnedFd>>,
        mem_slot: Arc<Mutex<Arc<MemoryTable>>>,
        fuse: Arc<FuseDispatcher>,
        enabled: Arc<AtomicBool>,
        wake_signal: Arc<WakeSignal>,
        stop_flag: Arc<AtomicBool>,
        stop_wake: Arc<WakeSignal>,
        last_avail_idx: Arc<std::sync::atomic::AtomicU16>,
    }

    struct WorkerScratch {
        req_buf: Vec<u8>,
        write_segs: Vec<(u64, u32)>,
        resp_buf: Vec<u8>,
    }

    impl WorkerScratch {
        fn new() -> Self {
            Self {
                req_buf: Vec::with_capacity(128 * 1024),
                write_segs: Vec::with_capacity(64),
                resp_buf: Vec::with_capacity(128 * 1024),
            }
        }

        fn reset(&mut self) {
            self.req_buf.clear();
            self.write_segs.clear();
            self.resp_buf.clear();
            if self.req_buf.capacity() > WORKER_SCRATCH_SHRINK_THRESHOLD {
                self.req_buf.shrink_to(WORKER_SCRATCH_SHRINK_THRESHOLD);
            }
            if self.resp_buf.capacity() > WORKER_SCRATCH_SHRINK_THRESHOLD {
                self.resp_buf.shrink_to(WORKER_SCRATCH_SHRINK_THRESHOLD);
            }
        }
    }

    fn worker_loop(ctx: WorkerContext) {
        let mut last_avail_idx = ctx.last_avail_idx.load(Ordering::SeqCst);
        let qsize = ctx.queue_size as usize;
        let mut scratch = WorkerScratch::new();

        // Read initial used.idx from shared memory so reconnects preserve ring progress.
        let mut used_idx = {
            let mem = ctx.mem_slot.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let used_bytes = 4 + qsize * 8;
            match mem.hva_to_ptr(ctx.addr.used_hva, used_bytes) {
                Some(used_ptr) if is_aligned_ptr::<u32>(used_ptr) => unsafe {
                    ptr::read_volatile((used_ptr.add(2)) as *const u16)
                },
                _ => 0,
            }
        };

        while !ctx.stop_flag.load(Ordering::SeqCst) {
            if ctx.enabled.load(Ordering::SeqCst) {
                let mem = ctx.mem_slot.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let desc_bytes = qsize * 16;
                let avail_bytes = 4 + qsize * 2;
                let used_bytes = 4 + qsize * 8;

                if let (Some(desc_ptr), Some(avail_ptr), Some(used_ptr)) = (
                    mem.hva_to_ptr(ctx.addr.desc_hva, desc_bytes),
                    mem.hva_to_ptr(ctx.addr.avail_hva, avail_bytes),
                    mem.hva_to_ptr(ctx.addr.used_hva, used_bytes),
                ) {
                    if !is_vring_aligned(desc_ptr, avail_ptr, used_ptr) {
                        warn!(
                            "vq{} ring HVA pointers misaligned (desc={:p}, avail={:p}, used={:p}); skipping poll",
                            ctx.queue_index, desc_ptr, avail_ptr, used_ptr
                        );
                    } else {
                        let mut processed_any = false;
                        loop {
                            if ctx.stop_flag.load(Ordering::SeqCst)
                                || !ctx.enabled.load(Ordering::SeqCst)
                            {
                                break;
                            }
                            let avail_idx =
                                unsafe { ptr::read_volatile(avail_ptr.add(2) as *const u16) };
                            fence(Ordering::Acquire);
                            if last_avail_idx == avail_idx {
                                break;
                            }
                            let ring_slot = (last_avail_idx as usize) % qsize;
                            let head = unsafe {
                                ptr::read_unaligned(avail_ptr.add(4 + ring_slot * 2) as *const u16)
                            };
                            last_avail_idx = last_avail_idx.wrapping_add(1);
                            ctx.last_avail_idx.store(last_avail_idx, Ordering::Release);

                            let written = process_descriptor_chain(
                                &mem,
                                desc_ptr,
                                qsize,
                                head,
                                &ctx.fuse,
                                &mut scratch,
                            );

                            let used_slot = (used_idx as usize) % qsize;
                            unsafe {
                                let elem_ptr = used_ptr.add(4 + used_slot * 8);
                                ptr::write_unaligned(elem_ptr as *mut u32, head as u32);
                                ptr::write_unaligned(elem_ptr.add(4) as *mut u32, written);
                                fence(Ordering::SeqCst);
                                used_idx = used_idx.wrapping_add(1);
                                ptr::write_volatile(used_ptr.add(2) as *mut u16, used_idx);
                                fence(Ordering::SeqCst);
                            }
                            processed_any = true;
                        }

                        if processed_any {
                            let avail_flags = unsafe { ptr::read_volatile(avail_ptr as *const u16) };
                            if (avail_flags & VRING_AVAIL_F_NO_INTERRUPT) == 0
                                && let Some(ref call_fd) = ctx.call_fd
                            {
                                signal_event_fd(call_fd.as_raw());
                            }
                            continue;
                        }
                    }
                } else {
                    debug!("vq{} ring addresses not mapped in current memory table", ctx.queue_index);
                }
            }

            let mut pfds = [
                libc::pollfd {
                    fd: ctx.kick_fd.as_raw(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: ctx.wake_signal.read_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: ctx.stop_wake.read_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            if poll_fds(&mut pfds, -1).is_err() {
                break;
            }
            if pfds[0].revents != 0 {
                drain_event_fd(ctx.kick_fd.as_raw());
            }
            if pfds[1].revents != 0 {
                ctx.wake_signal.drain();
            }
            if pfds[2].revents != 0 {
                ctx.stop_wake.drain();
                break;
            }
        }
    }

    fn process_descriptor_chain(
        mem: &MemoryTable,
        desc_table: *const u8,
        queue_size: usize,
        head: u16,
        fuse: &FuseDispatcher,
        scratch: &mut WorkerScratch,
    ) -> u32 {
        scratch.reset();

        if let Err(err) = collect_descriptors(
            mem,
            desc_table,
            queue_size,
            head,
            &mut scratch.req_buf,
            &mut scratch.write_segs,
        ) {
            warn!("invalid virtqueue descriptor chain (head={head}): {err}");
            return 0;
        }

        if !fuse.dispatch_into(&scratch.req_buf, &mut scratch.resp_buf) {
            return 0;
        }

        let resp = &scratch.resp_buf;
        let mut remaining = resp.as_slice();
        let mut written: usize = 0;
        let total_cap: usize = scratch.write_segs.iter().map(|&(_, l)| l as usize).sum();

        if resp.len() > total_cap {
            // Best-effort error header if response cannot fit in guest writable chain.
            if scratch.req_buf.len() >= FUSE_IN_HEADER_LEN && total_cap >= FUSE_OUT_HEADER_LEN {
                let unique = u64::from_le_bytes(scratch.req_buf[8..16].try_into().unwrap());
                let err_hdr = build_fuse_error(unique, L_ERANGE);
                return scatter_write(mem, &scratch.write_segs, &err_hdr);
            }
            return 0;
        }

        for &(gpa, len) in &scratch.write_segs {
            if remaining.is_empty() {
                break;
            }
            let chunk = remaining.len().min(len as usize);
            if chunk == 0 {
                continue;
            }
            let Some(dst) = mem.gpa_to_ptr(gpa, chunk) else {
                warn!("guest writable descriptor GPA {gpa:#x} len {chunk} out of bounds");
                return written as u32;
            };
            unsafe {
                ptr::copy_nonoverlapping(remaining.as_ptr(), dst, chunk);
            }
            remaining = &remaining[chunk..];
            written += chunk;
        }
        written as u32
    }

    fn scatter_write(mem: &MemoryTable, write_segs: &[(u64, u32)], data: &[u8]) -> u32 {
        let mut remaining = data;
        let mut written = 0usize;
        for &(gpa, len) in write_segs {
            if remaining.is_empty() {
                break;
            }
            let chunk = remaining.len().min(len as usize);
            if chunk == 0 {
                continue;
            }
            let Some(dst) = mem.gpa_to_ptr(gpa, chunk) else {
                break;
            };
            unsafe {
                ptr::copy_nonoverlapping(remaining.as_ptr(), dst, chunk);
            }
            remaining = &remaining[chunk..];
            written += chunk;
        }
        written as u32
    }

    fn collect_descriptors(
        mem: &MemoryTable,
        desc_table: *const u8,
        queue_size: usize,
        head: u16,
        req_buf: &mut Vec<u8>,
        write_segs: &mut Vec<(u64, u32)>,
    ) -> Result<(), &'static str> {
        let mut idx = head as usize;
        let mut steps = 0usize;
        let mut seen_write = false;

        loop {
            if idx >= queue_size {
                return Err("descriptor index out of range");
            }
            steps += 1;
            if steps > queue_size {
                return Err("descriptor chain cycle detected");
            }
            let desc = unsafe { read_desc(desc_table.add(idx * 16)) };
            if (desc.flags & VRING_DESC_F_INDIRECT) != 0 {
                if desc.len == 0 || (desc.len % 16) != 0 {
                    return Err("invalid indirect descriptor table length");
                }
                let ind_count = (desc.len as usize) / 16;
                if ind_count > MAX_INDIRECT_DESCS {
                    return Err("indirect descriptor table too large");
                }
                let Some(ind_ptr) = mem.gpa_to_ptr(desc.addr, desc.len as usize) else {
                    return Err("indirect descriptor table GPA out of bounds");
                };
                collect_indirect(mem, ind_ptr, ind_count, req_buf, write_segs, &mut seen_write)?;
            } else {
                push_segment(mem, desc, req_buf, write_segs, &mut seen_write)?;
            }
            if (desc.flags & VRING_DESC_F_NEXT) == 0 {
                break;
            }
            idx = desc.next as usize;
        }
        Ok(())
    }

    fn collect_indirect(
        mem: &MemoryTable,
        ind_table: *const u8,
        count: usize,
        req_buf: &mut Vec<u8>,
        write_segs: &mut Vec<(u64, u32)>,
        seen_write: &mut bool,
    ) -> Result<(), &'static str> {
        let mut idx = 0usize;
        let mut steps = 0usize;
        loop {
            if idx >= count {
                return Err("indirect descriptor index out of range");
            }
            steps += 1;
            if steps > count {
                return Err("indirect descriptor cycle detected");
            }
            let desc = unsafe { read_desc(ind_table.add(idx * 16)) };
            if (desc.flags & VRING_DESC_F_INDIRECT) != 0 {
                return Err("nested indirect descriptors are forbidden");
            }
            push_segment(mem, desc, req_buf, write_segs, seen_write)?;
            if (desc.flags & VRING_DESC_F_NEXT) == 0 {
                break;
            }
            idx = desc.next as usize;
        }
        Ok(())
    }

    fn push_segment(
        mem: &MemoryTable,
        desc: VringDesc,
        req_buf: &mut Vec<u8>,
        write_segs: &mut Vec<(u64, u32)>,
        seen_write: &mut bool,
    ) -> Result<(), &'static str> {
        if (desc.flags & VRING_DESC_F_WRITE) != 0 {
            *seen_write = true;
            write_segs.push((desc.addr, desc.len));
        } else {
            if *seen_write {
                return Err("device-readable descriptor after device-writable descriptor");
            }
            let len = desc.len as usize;
            if req_buf.len().saturating_add(len) > MAX_DESC_REQ_BYTES {
                return Err("request payload exceeds maximum limit");
            }
            if len > 0 {
                let Some(src) = mem.gpa_to_ptr(desc.addr, len) else {
                    return Err("readable descriptor GPA out of bounds");
                };
                let slice = unsafe { std::slice::from_raw_parts(src, len) };
                req_buf.extend_from_slice(slice);
            }
        }
        Ok(())
    }

    // --- vhost-user control session ---

    struct VhostUserSession {
        stream: UnixStream,
        protocol_features: u64,
        mem_slot: Arc<Mutex<Arc<MemoryTable>>>,
        queues: Vec<QueueState>,
        queue_enabled_flags: Vec<Arc<AtomicBool>>,
        fuse: Arc<FuseDispatcher>,
        stop_flag: Arc<AtomicBool>,
        stop_wake: Arc<WakeSignal>,
    }

    impl VhostUserSession {
        fn new(
            stream: UnixStream,
            server: Arc<HostFsServer>,
            stop_flag: Arc<AtomicBool>,
            stop_wake: Arc<WakeSignal>,
        ) -> io::Result<Self> {
            let num_queues = VHOST_USER_QUEUE_NUM as usize;
            let mut queues = Vec::with_capacity(num_queues);
            let mut queue_enabled_flags = Vec::with_capacity(num_queues);
            for _ in 0..num_queues {
                queues.push(QueueState::new()?);
                queue_enabled_flags.push(Arc::new(AtomicBool::new(true)));
            }
            Ok(Self {
                stream,
                protocol_features: 0,
                mem_slot: Arc::new(Mutex::new(Arc::new(MemoryTable::default()))),
                queues,
                queue_enabled_flags,
                fuse: Arc::new(FuseDispatcher::new(server)),
                stop_flag,
                stop_wake,
            })
        }

        fn reset_owner(&mut self) {
            for (q, en) in self.queues.iter_mut().zip(self.queue_enabled_flags.iter()) {
                en.store(false, Ordering::SeqCst);
                q.reset();
            }
            *self.mem_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                Arc::new(MemoryTable::default());
            self.fuse.release_all_handles();
        }

        fn stop_all(&mut self) {
            for q in &mut self.queues {
                q.stop_worker();
            }
            *self.mem_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                Arc::new(MemoryTable::default());
            self.fuse.release_all_handles();
        }

        fn handle_message(&mut self, request: u32, flags: u32, payload: &[u8], fds: Vec<OwnedFd>) -> io::Result<()> {
            let need_reply = (self.protocol_features & VHOST_USER_PROTOCOL_F_REPLY_ACK) != 0
                && (flags & VHOST_USER_NEED_REPLY_MASK) != 0;

            match request {
                VHOST_USER_GET_FEATURES => {
                    self.send_u64(request, SUPPORTED_FEATURES)?;
                }
                VHOST_USER_SET_FEATURES => {
                    let val = read_u64_exact(payload)?;
                    debug!("vhost-user negotiated features: {:#x}", val & SUPPORTED_FEATURES);
                    if need_reply {
                        self.send_u64(request, 0)?;
                    }
                }
                VHOST_USER_GET_PROTOCOL_FEATURES => {
                    self.send_u64(request, SUPPORTED_PROTOCOL_FEATURES)?;
                }
                VHOST_USER_SET_PROTOCOL_FEATURES => {
                    let val = read_u64_exact(payload)?;
                    self.protocol_features = val & SUPPORTED_PROTOCOL_FEATURES;
                    if (self.protocol_features & VHOST_USER_PROTOCOL_F_MQ) != 0 {
                        for (q, en) in self.queues.iter_mut().zip(self.queue_enabled_flags.iter()) {
                            q.enabled = false;
                            en.store(false, Ordering::SeqCst);
                        }
                    }
                    if need_reply {
                        self.send_u64(request, 0)?;
                    }
                }
                VHOST_USER_SET_OWNER => {
                    if need_reply {
                        self.send_u64(request, 0)?;
                    }
                }
                VHOST_USER_RESET_OWNER => {
                    self.reset_owner();
                    if need_reply {
                        self.send_u64(request, 0)?;
                    }
                }
                VHOST_USER_GET_QUEUE_NUM => {
                    self.send_u64(request, VHOST_USER_QUEUE_NUM)?;
                }
                VHOST_USER_GET_MAX_MEM_SLOTS => {
                    self.send_u64(request, VHOST_USER_MAX_MEM_SLOTS)?;
                }
                VHOST_USER_SET_MEM_TABLE => {
                    let status = match self.handle_set_mem_table(payload, fds) {
                        Ok(()) => 0u64,
                        Err(e) => {
                            warn!("VHOST_USER_SET_MEM_TABLE failed: {e}");
                            if need_reply { 1u64 } else { return Err(e); }
                        }
                    };
                    if need_reply {
                        self.send_u64(request, status)?;
                    }
                }
                VHOST_USER_ADD_MEM_REGION => {
                    let status = match self.handle_add_mem_region(payload, fds) {
                        Ok(()) => 0u64,
                        Err(e) => {
                            warn!("VHOST_USER_ADD_MEM_REGION failed: {e}");
                            if need_reply { 1u64 } else { return Err(e); }
                        }
                    };
                    if need_reply {
                        self.send_u64(request, status)?;
                    }
                }
                VHOST_USER_REM_MEM_REGION => {
                    let status = match self.handle_rem_mem_region(payload) {
                        Ok(()) => 0u64,
                        Err(e) => {
                            warn!("VHOST_USER_REM_MEM_REGION failed: {e}");
                            if need_reply { 1u64 } else { return Err(e); }
                        }
                    };
                    if need_reply {
                        self.send_u64(request, status)?;
                    }
                }
                VHOST_USER_SET_VRING_NUM => {
                    let (index, num) = read_vring_state(payload)?;
                    let q = self.queue_mut(index)?;
                    if num == 0 || num > MAX_QUEUE_SIZE {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "invalid vring size",
                        ));
                    }
                    q.stop_worker();
                    q.size = num;
                    if need_reply {
                        self.send_u64(request, 0)?;
                    }
                }
                VHOST_USER_SET_VRING_ADDR => {
                    let (index, addr) = read_vring_addr(payload)?;
                    if !addr.desc_hva.is_multiple_of(16)
                        || !addr.avail_hva.is_multiple_of(2)
                        || !addr.used_hva.is_multiple_of(4)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "misaligned vring HVA addresses (desc={:#x}, avail={:#x}, used={:#x})",
                                addr.desc_hva, addr.avail_hva, addr.used_hva
                            ),
                        ));
                    }
                    let q = self.queue_mut(index)?;
                    q.stop_worker();
                    q.addr = Some(addr);
                    if need_reply {
                        self.send_u64(request, 0)?;
                    }
                }
                VHOST_USER_SET_VRING_BASE => {
                    let (index, num) = read_vring_state(payload)?;
                    let q = self.queue_mut(index)?;
                    q.stop_worker();
                    q.last_avail_idx = num as u16;
                    if need_reply {
                        self.send_u64(request, 0)?;
                    }
                }
                VHOST_USER_GET_VRING_BASE => {
                    let (index, _) = read_vring_state(payload)?;
                    let last_avail = {
                        let q = self.queue_mut(index)?;
                        q.stop_worker();
                        q.last_avail_idx
                    };
                    let mut resp = [0u8; 8];
                    resp[0..4].copy_from_slice(&index.to_le_bytes());
                    resp[4..8].copy_from_slice(&(last_avail as u32).to_le_bytes());
                    self.send_reply(request, &resp)?;
                }
                VHOST_USER_SET_VRING_KICK => {
                    let val = read_u64_exact(payload)?;
                    let index = (val & 0xFF) as u32;
                    let no_fd = (val & VHOST_USER_VRING_NOFD_MASK) != 0;
                    let idx_usize = self.check_queue_index(index)?;
                    let new_kick = if no_fd {
                        None
                    } else {
                        let fd = fds.into_iter().next().ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "SET_VRING_KICK missing kick fd",
                            )
                        })?;
                        set_nonblocking(fd.as_raw())?;
                        Some(Arc::new(fd))
                    };
                    let en_flag = Arc::clone(&self.queue_enabled_flags[idx_usize]);
                    let mem_slot = Arc::clone(&self.mem_slot);
                    let fuse = Arc::clone(&self.fuse);
                    let q = &mut self.queues[idx_usize];
                    q.stop_worker();
                    q.kick_fd = new_kick;
                    q.maybe_start_worker(idx_usize, &mem_slot, &fuse, &en_flag);
                    if need_reply {
                        self.send_u64(request, 0)?;
                    }
                }
                VHOST_USER_SET_VRING_CALL => {
                    let val = read_u64_exact(payload)?;
                    let index = (val & 0xFF) as u32;
                    let no_fd = (val & VHOST_USER_VRING_NOFD_MASK) != 0;
                    let idx_usize = self.check_queue_index(index)?;
                    let new_call = if no_fd {
                        None
                    } else {
                        let fd = fds.into_iter().next().ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "SET_VRING_CALL missing call fd",
                            )
                        })?;
                        Some(Arc::new(fd))
                    };
                    let en_flag = Arc::clone(&self.queue_enabled_flags[idx_usize]);
                    let mem_slot = Arc::clone(&self.mem_slot);
                    let fuse = Arc::clone(&self.fuse);
                    let q = &mut self.queues[idx_usize];
                    let had_worker = q.worker.is_some();
                    q.stop_worker();
                    q.call_fd = new_call;
                    if had_worker {
                        q.maybe_start_worker(idx_usize, &mem_slot, &fuse, &en_flag);
                    }
                    if need_reply {
                        self.send_u64(request, 0)?;
                    }
                }
                VHOST_USER_SET_VRING_ERR => {
                    // Consume and drop optional err fd cleanly.
                    drop(fds);
                    if need_reply {
                        self.send_u64(request, 0)?;
                    }
                }
                VHOST_USER_SET_VRING_ENABLE => {
                    let (index, num) = read_vring_state(payload)?;
                    let idx_usize = self.check_queue_index(index)?;
                    let enabled = num != 0;
                    let en_flag = Arc::clone(&self.queue_enabled_flags[idx_usize]);
                    let mem_slot = Arc::clone(&self.mem_slot);
                    let fuse = Arc::clone(&self.fuse);
                    let q = &mut self.queues[idx_usize];
                    q.enabled = enabled;
                    en_flag.store(enabled, Ordering::SeqCst);
                    if enabled {
                        q.maybe_start_worker(idx_usize, &mem_slot, &fuse, &en_flag);
                        q.wake_signal.notify();
                    }
                    if need_reply {
                        self.send_u64(request, 0)?;
                    }
                }
                other => {
                    debug!("ignoring unsupported vhost-user request {other}");
                    drop(fds);
                    if need_reply {
                        self.send_u64(request, 1)?;
                    }
                }
            }
            Ok(())
        }

        fn handle_set_mem_table(&mut self, payload: &[u8], fds: Vec<OwnedFd>) -> io::Result<()> {
            if payload.len() < 8 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SET_MEM_TABLE payload too short",
                ));
            }
            let nregions = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
            if nregions > VHOST_USER_MAX_MEM_SLOTS as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SET_MEM_TABLE region count exceeds maximum",
                ));
            }
            let expected = 8 + nregions * 32;
            if payload.len() != expected {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SET_MEM_TABLE payload size mismatch",
                ));
            }
            if fds.len() != nregions {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("SET_MEM_TABLE expected {nregions} fds, got {}", fds.len()),
                ));
            }
            let mut regions = Vec::with_capacity(nregions);
            for (i, fd) in fds.into_iter().enumerate() {
                let off = 8 + i * 32;
                let desc = read_mem_region(&payload[off..off + 32]);
                let mapped = MappedRegion::map(desc, fd.as_raw())?;
                regions.push(Arc::new(mapped));
            }
            *self.mem_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                Arc::new(MemoryTable { regions });
            Ok(())
        }

        fn handle_add_mem_region(&mut self, payload: &[u8], fds: Vec<OwnedFd>) -> io::Result<()> {
            if payload.len() != 40 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ADD_MEM_REGION payload must be 40 bytes",
                ));
            }
            let fd = fds.into_iter().next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ADD_MEM_REGION missing memfd",
                )
            })?;
            let desc = read_mem_region(&payload[8..40]);
            let mapped = Arc::new(MappedRegion::map(desc, fd.as_raw())?);
            let mut guard = self.mem_slot.lock().unwrap_or_else(|e| e.into_inner());
            if guard.regions.len() >= VHOST_USER_MAX_MEM_SLOTS as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "memory slot table full",
                ));
            }
            let mut next = guard.regions.clone();
            next.push(mapped);
            *guard = Arc::new(MemoryTable { regions: next });
            Ok(())
        }

        fn handle_rem_mem_region(&mut self, payload: &[u8]) -> io::Result<()> {
            if payload.len() != 40 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "REM_MEM_REGION payload must be 40 bytes",
                ));
            }
            let desc = read_mem_region(&payload[8..40]);
            let mut guard = self.mem_slot.lock().unwrap_or_else(|e| e.into_inner());
            let mut next = guard.regions.clone();
            let before = next.len();
            next.retain(|r| {
                !(r.guest_phys_addr == desc.guest_phys_addr
                    && (desc.memory_size == 0 || r.memory_size == desc.memory_size))
            });
            if next.len() == before {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "memory region to remove not found",
                ));
            }
            *guard = Arc::new(MemoryTable { regions: next });
            Ok(())
        }

        fn check_queue_index(&self, index: u32) -> io::Result<usize> {
            let idx = index as usize;
            if idx >= self.queues.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("vring index {index} out of range"),
                ));
            }
            Ok(idx)
        }

        fn queue_mut(&mut self, index: u32) -> io::Result<&mut QueueState> {
            let idx = self.check_queue_index(index)?;
            Ok(&mut self.queues[idx])
        }

        fn send_u64(&mut self, request: u32, value: u64) -> io::Result<()> {
            self.send_reply(request, &value.to_le_bytes())
        }

        fn send_reply(&mut self, request: u32, body: &[u8]) -> io::Result<()> {
            let mut buf = Vec::with_capacity(VHOST_USER_HEADER_LEN + body.len());
            buf.extend_from_slice(&request.to_le_bytes());
            buf.extend_from_slice(&(VHOST_USER_VERSION | VHOST_USER_REPLY_MASK).to_le_bytes());
            buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
            buf.extend_from_slice(body);
            send_all(
                self.stream.as_raw_fd(),
                &buf,
                &self.stop_flag,
                &self.stop_wake,
            )
        }
    }

    impl Drop for VhostUserSession {
        fn drop(&mut self) {
            self.stop_all();
        }
    }

    fn serve_client(
        stream: UnixStream,
        server: Arc<HostFsServer>,
        stop_flag: Arc<AtomicBool>,
        stop_wake: Arc<WakeSignal>,
    ) -> io::Result<()> {
        let client_fd = stream.as_raw_fd();
        let mut session = VhostUserSession::new(
            stream,
            server,
            Arc::clone(&stop_flag),
            Arc::clone(&stop_wake),
        )?;

        while !stop_flag.load(Ordering::SeqCst) {
            let mut pfds = [
                libc::pollfd {
                    fd: client_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: stop_wake.read_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            poll_fds(&mut pfds, -1)?;
            if stop_flag.load(Ordering::SeqCst) {
                break;
            }
            if pfds[0].revents == 0 {
                continue;
            }

            let mut hdr_buf = [0u8; VHOST_USER_HEADER_LEN];
            let mut fds = Vec::new();
            match recv_exact_with_fds(client_fd, &mut hdr_buf, &mut fds, &stop_flag, &stop_wake)? {
                RecvStatus::Eof => break,
                RecvStatus::Ok => {}
            }
            let request = u32::from_le_bytes(hdr_buf[0..4].try_into().unwrap());
            let flags = u32::from_le_bytes(hdr_buf[4..8].try_into().unwrap());
            let size = u32::from_le_bytes(hdr_buf[8..12].try_into().unwrap());
            if size > VHOST_USER_MAX_MSG_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("vhost-user payload too large: {size}"),
                ));
            }
            let mut payload = vec![0u8; size as usize];
            if size > 0
                && matches!(
                    recv_exact_with_fds(client_fd, &mut payload, &mut fds, &stop_flag, &stop_wake)?,
                    RecvStatus::Eof
                )
            {
                break;
            }
            session.handle_message(request, flags, &payload, fds)?;
        }
        Ok(())
    }

    enum RecvStatus {
        Ok,
        Eof,
    }

    fn recv_exact_with_fds(
        fd: RawFd,
        buf: &mut [u8],
        out_fds: &mut Vec<OwnedFd>,
        stop_flag: &AtomicBool,
        stop_wake: &WakeSignal,
    ) -> io::Result<RecvStatus> {
        let cmsg_space = unsafe {
            libc::CMSG_SPACE((MAX_FDS_PER_MSG * std::mem::size_of::<RawFd>()) as _) as usize
        };
        let mut cmsg_buf = vec![0u64; cmsg_space.div_ceil(8)];
        let mut offset = 0usize;

        while offset < buf.len() {
            if stop_flag.load(Ordering::SeqCst) {
                return Ok(RecvStatus::Eof);
            }
            let mut iov = libc::iovec {
                iov_base: unsafe { buf.as_mut_ptr().add(offset) } as *mut libc::c_void,
                iov_len: buf.len() - offset,
            };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = (cmsg_buf.len() * 8) as _;

            #[cfg(target_os = "linux")]
            let recv_flags = libc::MSG_CMSG_CLOEXEC | libc::MSG_NOSIGNAL;
            #[cfg(not(target_os = "linux"))]
            let recv_flags = 0;

            let n = unsafe { libc::recvmsg(fd, &mut msg, recv_flags) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    let mut pfds = [
                        libc::pollfd {
                            fd,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: stop_wake.read_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    poll_fds(&mut pfds, -1)?;
                    if stop_flag.load(Ordering::SeqCst) {
                        return Ok(RecvStatus::Eof);
                    }
                    continue;
                }
                return Err(err);
            }
            // Extract any attached SCM_RIGHTS FDs first so they are always wrapped and never leaked.
            let mut cmsg_err = None;
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET
                        && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                    {
                        let hdr_len = libc::CMSG_LEN(0) as usize;
                        let total_len = (*cmsg).cmsg_len as usize;
                        if total_len >= hdr_len {
                            let fd_bytes = total_len - hdr_len;
                            let fd_count = fd_bytes / std::mem::size_of::<RawFd>();
                            let data_ptr = libc::CMSG_DATA(cmsg) as *const RawFd;
                            for i in 0..fd_count {
                                let raw_fd = ptr::read_unaligned(data_ptr.add(i));
                                if raw_fd >= 0 {
                                    #[cfg(not(target_os = "linux"))]
                                    set_cloexec(raw_fd);
                                    out_fds.push(OwnedFd::from_raw(raw_fd));
                                }
                            }
                        }
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
            }
            if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
                cmsg_err = Some(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SCM_RIGHTS control message truncated",
                ));
            }
            if let Some(e) = cmsg_err {
                return Err(e);
            }
            if n == 0 {
                if offset == 0 {
                    return Ok(RecvStatus::Eof);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated vhost-user message",
                ));
            }
            offset += n as usize;
        }
        Ok(RecvStatus::Ok)
    }

    fn send_all(
        fd: RawFd,
        data: &[u8],
        stop_flag: &AtomicBool,
        stop_wake: &WakeSignal,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        let send_flags = libc::MSG_NOSIGNAL;
        #[cfg(not(target_os = "linux"))]
        let send_flags = 0;

        let mut offset = 0usize;
        while offset < data.len() {
            if stop_flag.load(Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "vhost-user-fs daemon stopping",
                ));
            }
            let n = unsafe {
                libc::send(
                    fd,
                    data.as_ptr().add(offset) as *const libc::c_void,
                    data.len() - offset,
                    send_flags,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    let mut pfds = [
                        libc::pollfd {
                            fd,
                            events: libc::POLLOUT,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: stop_wake.read_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    poll_fds(&mut pfds, -1)?;
                    if stop_flag.load(Ordering::SeqCst) {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "vhost-user-fs daemon stopping",
                        ));
                    }
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to send vhost-user reply",
                ));
            }
            offset += n as usize;
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn set_nosigpipe(fd: RawFd) {
        let on: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                &on as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    fn is_aligned_ptr<T>(ptr: *const u8) -> bool {
        (ptr as usize).is_multiple_of(std::mem::align_of::<T>())
    }

    fn is_vring_aligned(desc_ptr: *const u8, avail_ptr: *const u8, used_ptr: *const u8) -> bool {
        (desc_ptr as usize).is_multiple_of(16)
            && is_aligned_ptr::<u16>(avail_ptr)
            && is_aligned_ptr::<u32>(used_ptr)
    }

    fn read_u64_exact(payload: &[u8]) -> io::Result<u64> {
        if payload.len() != 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("expected 8-byte u64 payload, got {}", payload.len()),
            ));
        }
        Ok(u64::from_le_bytes(payload.try_into().unwrap()))
    }

    fn read_vring_state(payload: &[u8]) -> io::Result<(u32, u32)> {
        if payload.len() != 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("expected 8-byte vring state, got {}", payload.len()),
            ));
        }
        Ok((
            u32::from_le_bytes(payload[0..4].try_into().unwrap()),
            u32::from_le_bytes(payload[4..8].try_into().unwrap()),
        ))
    }

    fn read_vring_addr(payload: &[u8]) -> io::Result<(u32, VringAddrConfig)> {
        if payload.len() != 40 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("expected 40-byte vring addr, got {}", payload.len()),
            ));
        }
        let index = u32::from_le_bytes(payload[0..4].try_into().unwrap());
        let desc_hva = u64::from_le_bytes(payload[8..16].try_into().unwrap());
        let used_hva = u64::from_le_bytes(payload[16..24].try_into().unwrap());
        let avail_hva = u64::from_le_bytes(payload[24..32].try_into().unwrap());
        Ok((
            index,
            VringAddrConfig {
                desc_hva,
                used_hva,
                avail_hva,
            },
        ))
    }

    fn read_mem_region(buf: &[u8]) -> VhostUserMemoryRegion {
        VhostUserMemoryRegion {
            guest_phys_addr: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            memory_size: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            userspace_addr: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
            mmap_offset: u64::from_le_bytes(buf[24..32].try_into().unwrap()),
        }
    }

    // --- Embedded Linux FUSE 7.31+ Dispatcher ---

    struct InodeEntry {
        path: Option<String>,
        generation: u64,
        nlookup: u64,
    }

    struct InodeTable {
        next_ino: u64,
        next_gen: u64,
        by_ino: HashMap<u64, InodeEntry>,
        by_path: HashMap<String, u64>,
    }

    impl InodeTable {
        fn new() -> Self {
            let mut by_ino = HashMap::new();
            let mut by_path = HashMap::new();
            by_ino.insert(
                FUSE_ROOT_ID,
                InodeEntry {
                    path: Some(String::new()),
                    generation: 1,
                    nlookup: u64::MAX / 2,
                },
            );
            by_path.insert(String::new(), FUSE_ROOT_ID);
            Self {
                next_ino: FUSE_ROOT_ID + 1,
                next_gen: 2,
                by_ino,
                by_path,
            }
        }

        fn get_path(&self, ino: u64) -> Option<String> {
            self.by_ino.get(&ino).and_then(|e| e.path.clone())
        }

        fn get_ino(&self, path: &str) -> Option<u64> {
            self.by_path.get(path).copied()
        }

        fn get_or_insert(&mut self, rel_path: &str, inc_lookup: bool) -> (u64, u64) {
            if let Some(&ino) = self.by_path.get(rel_path) {
                let entry = self.by_ino.get_mut(&ino).expect("inode table invariant");
                if inc_lookup && ino != FUSE_ROOT_ID {
                    entry.nlookup = entry.nlookup.saturating_add(1);
                }
                return (ino, entry.generation);
            }
            let ino = self.next_ino;
            self.next_ino = self.next_ino.saturating_add(1);
            let generation = self.next_gen;
            self.next_gen = self.next_gen.saturating_add(1);
            self.by_ino.insert(
                ino,
                InodeEntry {
                    path: Some(rel_path.to_string()),
                    generation,
                    nlookup: if inc_lookup { 1 } else { 0 },
                },
            );
            self.by_path.insert(rel_path.to_string(), ino);
            (ino, generation)
        }

        fn forget(&mut self, ino: u64, nlookup: u64) {
            if ino == FUSE_ROOT_ID {
                return;
            }
            let remove = if let Some(entry) = self.by_ino.get_mut(&ino) {
                entry.nlookup = entry.nlookup.saturating_sub(nlookup);
                entry.nlookup == 0
            } else {
                false
            };
            if remove
                && let Some(entry) = self.by_ino.remove(&ino)
                && let Some(ref p) = entry.path
                && self.by_path.get(p).copied() == Some(ino)
            {
                self.by_path.remove(p);
            }
        }

        fn detach_path(&mut self, rel_path: &str) {
            if let Some(ino) = self.by_path.remove(rel_path)
                && let Some(entry) = self.by_ino.get_mut(&ino)
            {
                entry.path = None;
            }
        }

        fn rename_subtree(&mut self, old_path: &str, new_path: &str) {
            let old_prefix = format!("{old_path}/");
            let mut updates: Vec<(u64, String, String)> = Vec::new();
            for (&ino, entry) in &self.by_ino {
                if ino == FUSE_ROOT_ID {
                    continue;
                }
                let Some(ref p) = entry.path else {
                    continue;
                };
                if p == old_path {
                    updates.push((ino, p.clone(), new_path.to_string()));
                } else if let Some(rest) = p.strip_prefix(&old_prefix) {
                    updates.push((ino, p.clone(), format!("{new_path}/{rest}")));
                }
            }
            for (_, old_p, _) in &updates {
                self.by_path.remove(old_p);
            }
            for (ino, _, new_p) in updates {
                if let Some(prev_ino) = self.by_path.insert(new_p.clone(), ino)
                    && prev_ino != ino
                    && let Some(prev_entry) = self.by_ino.get_mut(&prev_ino)
                {
                    prev_entry.path = None;
                }
                if let Some(entry) = self.by_ino.get_mut(&ino) {
                    entry.path = Some(new_p);
                }
            }
        }
    }

    struct HandleTable {
        next_fh: u64,
        map: HashMap<u64, u64>,
    }

    impl HandleTable {
        fn new() -> Self {
            Self {
                next_fh: 1,
                map: HashMap::new(),
            }
        }

        fn insert(&mut self, server_fh: u64) -> u64 {
            let fuse_fh = self.next_fh;
            self.next_fh = self.next_fh.saturating_add(1);
            self.map.insert(fuse_fh, server_fh);
            fuse_fh
        }

        fn get(&self, fuse_fh: u64) -> Option<u64> {
            self.map.get(&fuse_fh).copied()
        }

        fn remove(&mut self, fuse_fh: u64) -> Option<u64> {
            self.map.remove(&fuse_fh)
        }

        fn drain_all(&mut self) -> Vec<u64> {
            self.map.drain().map(|(_, v)| v).collect()
        }
    }

    struct FuseDispatcher {
        server: Arc<HostFsServer>,
        inodes: Mutex<InodeTable>,
        handles: Mutex<HandleTable>,
    }

    impl FuseDispatcher {
        fn new(server: Arc<HostFsServer>) -> Self {
            Self {
                server,
                inodes: Mutex::new(InodeTable::new()),
                handles: Mutex::new(HandleTable::new()),
            }
        }

        fn release_all_handles(&self) {
            let fhs = self.handles.lock().unwrap_or_else(|e| e.into_inner()).drain_all();
            for fh in fhs {
                let _ = self.server.release(fh);
            }
        }

        #[cfg(test)]
        fn dispatch(&self, req: &[u8]) -> Option<Vec<u8>> {
            let mut out = Vec::new();
            self.dispatch_into(req, &mut out).then_some(out)
        }

        fn dispatch_into(&self, req: &[u8], out: &mut Vec<u8>) -> bool {
            out.clear();
            if req.len() < FUSE_IN_HEADER_LEN {
                return false;
            }
            let opcode = u32::from_le_bytes(req[4..8].try_into().unwrap());
            let unique = u64::from_le_bytes(req[8..16].try_into().unwrap());
            let nodeid = u64::from_le_bytes(req[16..24].try_into().unwrap());
            let body = &req[FUSE_IN_HEADER_LEN..];

            match opcode {
                FUSE_FORGET => {
                    if body.len() >= 8 {
                        let nlookup = u64::from_le_bytes(body[0..8].try_into().unwrap());
                        self.inodes.lock().unwrap_or_else(|e| e.into_inner()).forget(nodeid, nlookup);
                    }
                    false
                }
                FUSE_BATCH_FORGET => {
                    if body.len() >= 8 {
                        let count = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
                        let mut table = self.inodes.lock().unwrap_or_else(|e| e.into_inner());
                        for i in 0..count {
                            let off = 8 + i * 16;
                            if off + 16 > body.len() {
                                break;
                            }
                            let ino = u64::from_le_bytes(body[off..off + 8].try_into().unwrap());
                            let nlookup =
                                u64::from_le_bytes(body[off + 8..off + 16].try_into().unwrap());
                            table.forget(ino, nlookup);
                        }
                    }
                    false
                }
                FUSE_READ => {
                    out.resize(FUSE_OUT_HEADER_LEN, 0);
                    match self.op_read_into(body, out) {
                        Ok(()) => {
                            let total = out.len() as u32;
                            out[0..4].copy_from_slice(&total.to_le_bytes());
                            out[4..8].copy_from_slice(&0i32.to_le_bytes());
                            out[8..16].copy_from_slice(&unique.to_le_bytes());
                        }
                        Err(errno) => {
                            out.truncate(FUSE_OUT_HEADER_LEN);
                            out[0..4].copy_from_slice(&(FUSE_OUT_HEADER_LEN as u32).to_le_bytes());
                            out[4..8].copy_from_slice(&(-errno.abs()).to_le_bytes());
                            out[8..16].copy_from_slice(&unique.to_le_bytes());
                        }
                    }
                    true
                }
                _ => {
                    match self.dispatch_reply(opcode, nodeid, body) {
                        Ok(payload) => write_fuse_ok_into(out, unique, &payload),
                        Err(errno) => write_fuse_error_into(out, unique, errno),
                    }
                    true
                }
            }
        }

        fn dispatch_reply(&self, opcode: u32, nodeid: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
            match opcode {
                FUSE_INIT => self.op_init(body),
                FUSE_LOOKUP => self.op_lookup(nodeid, body),
                FUSE_GETATTR => self.op_getattr(nodeid),
                FUSE_SETATTR => self.op_setattr(nodeid, body),
                FUSE_READLINK => self.op_readlink(nodeid),
                FUSE_SYMLINK => self.op_symlink(nodeid, body),
                FUSE_MKDIR => self.op_mkdir(nodeid, body),
                FUSE_UNLINK => self.op_unlink(nodeid, body),
                FUSE_RMDIR => self.op_rmdir(nodeid, body),
                FUSE_RENAME => self.op_rename(nodeid, body, false),
                FUSE_RENAME2 => self.op_rename(nodeid, body, true),
                FUSE_LINK => self.op_link(nodeid, body),
                FUSE_OPEN => self.op_open(nodeid, body),
                FUSE_CREATE => self.op_create(nodeid, body),
                FUSE_READ => self.op_read(body),
                FUSE_WRITE => self.op_write(body),
                FUSE_STATFS => self.op_statfs(),
                FUSE_RELEASE => self.op_release(body),
                FUSE_FSYNC => self.op_fsync(body),
                FUSE_FLUSH => self.op_flush(body),
                FUSE_OPENDIR => self.op_opendir(nodeid),
                FUSE_READDIR => self.op_readdir(nodeid, body, false),
                FUSE_READDIRPLUS => self.op_readdir(nodeid, body, true),
                FUSE_RELEASEDIR => self.op_release(body),
                FUSE_FSYNCDIR => self.op_fsyncdir(body),
                FUSE_ACCESS => self.op_access(nodeid, body),
                FUSE_DESTROY => {
                    self.release_all_handles();
                    Ok(Vec::new())
                }
                _ => Err(L_ENOSYS),
            }
        }

        fn op_init(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
            if body.len() < 16 {
                return Err(L_EINVAL);
            }
            let major = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let minor = u32::from_le_bytes(body[4..8].try_into().unwrap());
            let max_readahead = u32::from_le_bytes(body[8..12].try_into().unwrap());
            let in_flags = u32::from_le_bytes(body[12..16].try_into().unwrap());

            if major < FUSE_KERNEL_VERSION {
                return Err(L_EPROTO);
            }
            let reply_minor = if major == FUSE_KERNEL_VERSION {
                minor.min(FUSE_KERNEL_MINOR_VERSION)
            } else {
                FUSE_KERNEL_MINOR_VERSION
            };
            let out_flags = in_flags & SUPPORTED_FUSE_INIT_FLAGS;
            let negotiated_max_write = if (out_flags & FUSE_MAX_PAGES_FLAG) != 0 {
                DEFAULT_MAX_WRITE
            } else {
                LEGACY_MAX_WRITE
            };

            let mut out = vec![0u8; 64];
            out[0..4].copy_from_slice(&FUSE_KERNEL_VERSION.to_le_bytes());
            out[4..8].copy_from_slice(&reply_minor.to_le_bytes());
            out[8..12].copy_from_slice(&max_readahead.min(negotiated_max_write).to_le_bytes());
            out[12..16].copy_from_slice(&out_flags.to_le_bytes());
            out[16..18].copy_from_slice(&FUSE_MAX_BACKGROUND.to_le_bytes());
            out[18..20].copy_from_slice(&FUSE_CONGESTION_THRESHOLD.to_le_bytes());
            out[20..24].copy_from_slice(&negotiated_max_write.to_le_bytes());
            out[24..28].copy_from_slice(&1u32.to_le_bytes()); // time_gran = 1ns
            out[28..30].copy_from_slice(&FUSE_MAX_PAGES.to_le_bytes());
            Ok(out)
        }

        fn op_lookup(&self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
            let name = parse_cstr(body)?;
            validate_entry_name(name)?;
            let parent_rel = self.resolve_ino(parent)?;
            let child_rel = join_rel(&parent_rel, name);
            let attr = self.server.lookup(&child_rel).map_err(store_err_to_errno)?;
            let (ino, generation) = self
                .inodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert(&child_rel, true);
            Ok(encode_entry_out(ino, generation, &attr))
        }

        fn op_getattr(&self, nodeid: u64) -> Result<Vec<u8>, i32> {
            let rel = self.resolve_ino(nodeid)?;
            let attr = self.server.getattr(&rel).map_err(store_err_to_errno)?;
            Ok(encode_attr_out(nodeid, &attr))
        }

        fn op_setattr(&self, nodeid: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
            if body.len() < 88 {
                return Err(L_EINVAL);
            }
            if self.server.is_readonly() {
                return Err(L_EROFS);
            }
            let valid = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let size = u64::from_le_bytes(body[16..24].try_into().unwrap());
            let atime = u64::from_le_bytes(body[32..40].try_into().unwrap());
            let mtime = u64::from_le_bytes(body[40..48].try_into().unwrap());
            let mode = u32::from_le_bytes(body[68..72].try_into().unwrap());
            let now = now_unix_secs() as i64;

            let req = SetAttrReq {
                mode: (valid & FATTR_MODE != 0).then_some(mode & 0o7777),
                size: (valid & FATTR_SIZE != 0).then_some(size),
                atime_sec: if valid & FATTR_ATIME_NOW != 0 {
                    Some(now)
                } else if valid & FATTR_ATIME != 0 {
                    Some(atime as i64)
                } else {
                    None
                },
                mtime_sec: if valid & FATTR_MTIME_NOW != 0 {
                    Some(now)
                } else if valid & FATTR_MTIME != 0 {
                    Some(mtime as i64)
                } else {
                    None
                },
            };
            let rel = self.resolve_ino(nodeid)?;
            let attr = self.server.setattr(&rel, &req).map_err(store_err_to_errno)?;
            Ok(encode_attr_out(nodeid, &attr))
        }

        fn op_readlink(&self, nodeid: u64) -> Result<Vec<u8>, i32> {
            let rel = self.resolve_ino(nodeid)?;
            let target = self.server.readlink(&rel).map_err(store_err_to_errno)?;
            Ok(target.into_bytes())
        }

        fn op_symlink(&self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
            if self.server.is_readonly() {
                return Err(L_EROFS);
            }
            let (name, rest) = split_cstr(body)?;
            let target = parse_cstr(rest)?;
            validate_entry_name(name)?;
            let parent_rel = self.resolve_ino(parent)?;
            let child_rel = join_rel(&parent_rel, name);
            let attr = self
                .server
                .symlink(&child_rel, target)
                .map_err(store_err_to_errno)?;
            let (ino, generation) = self
                .inodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert(&child_rel, true);
            Ok(encode_entry_out(ino, generation, &attr))
        }

        fn op_mkdir(&self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
            if body.len() < 8 {
                return Err(L_EINVAL);
            }
            if self.server.is_readonly() {
                return Err(L_EROFS);
            }
            let mode = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let name = parse_cstr(&body[8..])?;
            validate_entry_name(name)?;
            let parent_rel = self.resolve_ino(parent)?;
            let child_rel = join_rel(&parent_rel, name);
            let attr = self
                .server
                .mkdir(&child_rel, mode & 0o7777)
                .map_err(store_err_to_errno)?;
            let (ino, generation) = self
                .inodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert(&child_rel, true);
            Ok(encode_entry_out(ino, generation, &attr))
        }

        fn op_unlink(&self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
            if self.server.is_readonly() {
                return Err(L_EROFS);
            }
            let name = parse_cstr(body)?;
            validate_entry_name(name)?;
            let parent_rel = self.resolve_ino(parent)?;
            let child_rel = join_rel(&parent_rel, name);
            self.server.unlink(&child_rel).map_err(store_err_to_errno)?;
            self.inodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .detach_path(&child_rel);
            Ok(Vec::new())
        }

        fn op_rmdir(&self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
            if self.server.is_readonly() {
                return Err(L_EROFS);
            }
            let name = parse_cstr(body)?;
            validate_entry_name(name)?;
            let parent_rel = self.resolve_ino(parent)?;
            let child_rel = join_rel(&parent_rel, name);
            self.server.rmdir(&child_rel).map_err(store_err_to_errno)?;
            self.inodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .detach_path(&child_rel);
            Ok(Vec::new())
        }

        fn op_rename(&self, old_parent: u64, body: &[u8], is_v2: bool) -> Result<Vec<u8>, i32> {
            if self.server.is_readonly() {
                return Err(L_EROFS);
            }
            let hdr_len = if is_v2 { 16 } else { 8 };
            if body.len() < hdr_len {
                return Err(L_EINVAL);
            }
            let new_parent = u64::from_le_bytes(body[0..8].try_into().unwrap());
            let flags = if is_v2 {
                u32::from_le_bytes(body[8..12].try_into().unwrap())
            } else {
                0
            };
            if (flags & !FUSE_RENAME_NOREPLACE) != 0 {
                return Err(L_EINVAL);
            }
            let (old_name, rest) = split_cstr(&body[hdr_len..])?;
            let new_name = parse_cstr(rest)?;
            validate_entry_name(old_name)?;
            validate_entry_name(new_name)?;

            let old_parent_rel = self.resolve_ino(old_parent)?;
            let new_parent_rel = self.resolve_ino(new_parent)?;
            let old_rel = join_rel(&old_parent_rel, old_name);
            let new_rel = join_rel(&new_parent_rel, new_name);

            if (flags & FUSE_RENAME_NOREPLACE) != 0 && self.server.getattr(&new_rel).is_ok() {
                return Err(L_EEXIST);
            }
            self.server
                .rename(&old_rel, &new_rel)
                .map_err(store_err_to_errno)?;
            self.inodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .rename_subtree(&old_rel, &new_rel);
            Ok(Vec::new())
        }

        fn op_link(&self, new_parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
            if body.len() < 8 {
                return Err(L_EINVAL);
            }
            if self.server.is_readonly() {
                return Err(L_EROFS);
            }
            let old_nodeid = u64::from_le_bytes(body[0..8].try_into().unwrap());
            let new_name = parse_cstr(&body[8..])?;
            validate_entry_name(new_name)?;
            let old_rel = self.resolve_ino(old_nodeid)?;
            let new_parent_rel = self.resolve_ino(new_parent)?;
            let new_rel = join_rel(&new_parent_rel, new_name);
            let attr = self
                .server
                .link(&old_rel, &new_rel)
                .map_err(store_err_to_errno)?;
            let (ino, generation) = self
                .inodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert(&new_rel, true);
            Ok(encode_entry_out(ino, generation, &attr))
        }

        fn op_open(&self, nodeid: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
            if body.len() < 8 {
                return Err(L_EINVAL);
            }
            let raw_flags = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let rel = self.resolve_ino(nodeid)?;
            let open_flags = linux_open_flags(raw_flags, 0o644, false);
            let (server_fh, _) = self
                .server
                .open(&rel, open_flags)
                .map_err(store_err_to_errno)?;
            let fuse_fh = self
                .handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(server_fh);
            Ok(encode_open_out(fuse_fh))
        }

        fn op_create(&self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
            if body.len() < 16 {
                return Err(L_EINVAL);
            }
            if self.server.is_readonly() {
                return Err(L_EROFS);
            }
            let raw_flags = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let mode = u32::from_le_bytes(body[4..8].try_into().unwrap());
            let name = parse_cstr(&body[16..])?;
            validate_entry_name(name)?;
            let parent_rel = self.resolve_ino(parent)?;
            let child_rel = join_rel(&parent_rel, name);
            let open_flags = linux_open_flags(raw_flags, mode & 0o7777, true);
            let (server_fh, attr) = self
                .server
                .open(&child_rel, open_flags)
                .map_err(store_err_to_errno)?;
            let fuse_fh = self
                .handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(server_fh);
            let (ino, generation) = self
                .inodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert(&child_rel, true);

            let mut out = encode_entry_out(ino, generation, &attr);
            out.extend_from_slice(&encode_open_out(fuse_fh));
            Ok(out)
        }

        fn op_read(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
            let mut out = Vec::new();
            self.op_read_into(body, &mut out)?;
            Ok(out)
        }

        fn op_read_into(&self, body: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
            if body.len() < 40 {
                return Err(L_EINVAL);
            }
            let fuse_fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
            let offset = u64::from_le_bytes(body[8..16].try_into().unwrap());
            let size = u32::from_le_bytes(body[16..20].try_into().unwrap())
                .min(crate::l3_bind::MAX_PREAD_LEN);
            let server_fh = self.resolve_fh(fuse_fh)?;
            self.server
                .pread_into(server_fh, offset, size, out)
                .map(|_| ())
                .map_err(store_err_to_errno)
        }

        fn op_write(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
            if body.len() < 40 {
                return Err(L_EINVAL);
            }
            if self.server.is_readonly() {
                return Err(L_EROFS);
            }
            let fuse_fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
            let offset = u64::from_le_bytes(body[8..16].try_into().unwrap());
            let size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
            let data = &body[40..];
            if data.len() < size {
                return Err(L_EINVAL);
            }
            let server_fh = self.resolve_fh(fuse_fh)?;
            let slice = &data[..size];
            let mut written = 0usize;
            while written < slice.len() {
                let n = self
                    .server
                    .pwrite(server_fh, offset + written as u64, &slice[written..])
                    .map_err(store_err_to_errno)?;
                if n == 0 {
                    return Err(L_EIO);
                }
                written += n;
            }
            let mut out = [0u8; 8];
            out[0..4].copy_from_slice(&(written as u32).to_le_bytes());
            Ok(out.to_vec())
        }

        fn op_statfs(&self) -> Result<Vec<u8>, i32> {
            let st = self.server.statfs().map_err(store_err_to_errno)?;
            let mut out = vec![0u8; 80];
            out[0..8].copy_from_slice(&st.blocks.to_le_bytes());
            out[8..16].copy_from_slice(&st.bfree.to_le_bytes());
            out[16..24].copy_from_slice(&st.bavail.to_le_bytes());
            out[24..32].copy_from_slice(&st.files.to_le_bytes());
            out[32..40].copy_from_slice(&st.ffree.to_le_bytes());
            out[40..44].copy_from_slice(&(st.bsize as u32).to_le_bytes());
            out[44..48].copy_from_slice(&(st.namelen as u32).to_le_bytes());
            out[48..52].copy_from_slice(&(st.bsize as u32).to_le_bytes());
            Ok(out)
        }

        fn op_release(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
            if body.len() < 8 {
                return Err(L_EINVAL);
            }
            let fuse_fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
            if let Some(server_fh) = self
                .handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(fuse_fh)
            {
                let _ = self.server.release(server_fh);
            }
            Ok(Vec::new())
        }

        fn op_fsync(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
            if body.len() < 16 {
                return Err(L_EINVAL);
            }
            let fuse_fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
            let fsync_flags = u32::from_le_bytes(body[8..12].try_into().unwrap());
            let server_fh = self.resolve_fh(fuse_fh)?;
            self.server
                .fsync(server_fh, (fsync_flags & 1) != 0)
                .map_err(store_err_to_errno)?;
            Ok(Vec::new())
        }

        fn op_flush(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
            if body.len() < 8 {
                return Err(L_EINVAL);
            }
            let fuse_fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
            let _ = self.resolve_fh(fuse_fh)?;
            Ok(Vec::new())
        }

        fn op_opendir(&self, nodeid: u64) -> Result<Vec<u8>, i32> {
            let rel = self.resolve_ino(nodeid)?;
            let resp = self
                .server
                .opendir_plus(&rel)
                .map_err(store_err_to_errno)?;
            let fuse_fh = self
                .handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(resp.fh);
            Ok(encode_open_out(fuse_fh))
        }

        fn op_readdir(&self, nodeid: u64, body: &[u8], plus: bool) -> Result<Vec<u8>, i32> {
            if body.len() < 40 {
                return Err(L_EINVAL);
            }
            let fuse_fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
            let offset = u64::from_le_bytes(body[8..16].try_into().unwrap());
            let max_size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
            let server_fh = self.resolve_fh(fuse_fh)?;
            let dir_rel = self.resolve_ino(nodeid)?;

            let mut out = Vec::new();
            let mut next_cookie = offset;

            if next_cookie == 0 {
                let encoded = encode_dot_dirent(nodeid, 1, ".", plus);
                if out.len() + encoded.len() > max_size {
                    return if out.is_empty() { Err(L_EINVAL) } else { Ok(out) };
                }
                out.extend_from_slice(&encoded);
                next_cookie = 1;
            }
            if next_cookie == 1 {
                let parent_ino = self.parent_ino_of(&dir_rel);
                let encoded = encode_dot_dirent(parent_ino, 2, "..", plus);
                if out.len() + encoded.len() > max_size {
                    return if out.is_empty() { Err(L_EINVAL) } else { Ok(out) };
                }
                out.extend_from_slice(&encoded);
                next_cookie = 2;
            }

            let mut entry_cursor = next_cookie - 2;
            while out.len() < max_size {
                let remaining = max_size - out.len();
                let resp = self
                    .server
                    .readdir_plus(server_fh, entry_cursor, remaining)
                    .map_err(store_err_to_errno)?;
                if resp.entries.is_empty() {
                    break;
                }
                let mut fitted_any = false;
                for entry in resp.entries {
                    let wire_len = if plus {
                        152 + align8(entry.name.len())
                    } else {
                        24 + align8(entry.name.len())
                    };
                    if out.len() + wire_len > max_size {
                        return if out.is_empty() { Err(L_EINVAL) } else { Ok(out) };
                    }
                    let child_rel = join_rel(&dir_rel, &entry.name);
                    let ino = if plus {
                        let (ino, generation) = self
                            .inodes
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get_or_insert(&child_rel, true);
                        out.extend_from_slice(&encode_entry_out(ino, generation, &entry.attr));
                        ino
                    } else {
                        // Plain FUSE_READDIR does not increment lookup count and the kernel will
                        // never emit FUSE_FORGET for these entries, so do not insert into InodeTable.
                        self.inodes
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get_ino(&child_rel)
                            .unwrap_or_else(|| stable_dirent_ino(entry.attr.ino, &child_rel))
                    };
                    out.extend_from_slice(&encode_dirent(
                        ino,
                        entry.cookie + 2,
                        file_kind_to_dt(entry.attr.kind),
                        &entry.name,
                    ));
                    entry_cursor = entry.cookie;
                    fitted_any = true;
                }
                if resp.eof || !fitted_any {
                    break;
                }
            }
            Ok(out)
        }

        fn op_fsyncdir(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
            if body.len() < 16 {
                return Err(L_EINVAL);
            }
            let fuse_fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
            let _ = self.resolve_fh(fuse_fh)?;
            Ok(Vec::new())
        }

        fn op_access(&self, nodeid: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
            if body.len() < 8 {
                return Err(L_EINVAL);
            }
            let mask = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let rel = self.resolve_ino(nodeid)?;
            let _ = self.server.getattr(&rel).map_err(store_err_to_errno)?;
            if (mask & W_OK) != 0 && self.server.is_readonly() {
                return Err(L_EROFS);
            }
            Ok(Vec::new())
        }

        fn resolve_ino(&self, ino: u64) -> Result<String, i32> {
            self.inodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_path(ino)
                .ok_or(L_ENOENT)
        }

        fn resolve_fh(&self, fuse_fh: u64) -> Result<u64, i32> {
            self.handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(fuse_fh)
                .ok_or(L_EBADF)
        }

        fn parent_ino_of(&self, rel: &str) -> u64 {
            if rel.is_empty() {
                return FUSE_ROOT_ID;
            }
            let parent = match rel.rfind('/') {
                Some(idx) => &rel[..idx],
                None => "",
            };
            self.inodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_ino(parent)
                .unwrap_or(FUSE_ROOT_ID)
        }
    }

    impl Drop for FuseDispatcher {
        fn drop(&mut self) {
            self.release_all_handles();
        }
    }

    // --- FUSE wire encoding helpers ---

    fn write_fuse_ok_into(out: &mut Vec<u8>, unique: u64, payload: &[u8]) {
        let total = FUSE_OUT_HEADER_LEN + payload.len();
        out.clear();
        out.reserve(total);
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&unique.to_le_bytes());
        out.extend_from_slice(payload);
    }

    fn write_fuse_error_into(out: &mut Vec<u8>, unique: u64, errno: i32) {
        out.clear();
        out.reserve(FUSE_OUT_HEADER_LEN);
        out.extend_from_slice(&(FUSE_OUT_HEADER_LEN as u32).to_le_bytes());
        out.extend_from_slice(&(-errno.abs()).to_le_bytes());
        out.extend_from_slice(&unique.to_le_bytes());
    }

    fn build_fuse_error(unique: u64, errno: i32) -> Vec<u8> {
        let mut out = Vec::with_capacity(FUSE_OUT_HEADER_LEN);
        write_fuse_error_into(&mut out, unique, errno);
        out
    }

    fn encode_attr(ino: u64, attr: &FileAttr) -> [u8; 88] {
        let mut out = [0u8; 88];
        out[0..8].copy_from_slice(&ino.to_le_bytes());
        out[8..16].copy_from_slice(&attr.size.to_le_bytes());
        out[16..24].copy_from_slice(&attr.blocks.to_le_bytes());
        out[24..32].copy_from_slice(&(attr.atime_sec.max(0) as u64).to_le_bytes());
        out[32..40].copy_from_slice(&(attr.mtime_sec.max(0) as u64).to_le_bytes());
        out[40..48].copy_from_slice(&(attr.ctime_sec.max(0) as u64).to_le_bytes());
        out[60..64].copy_from_slice(&attr.mode.to_le_bytes());
        out[64..68].copy_from_slice(&(attr.nlink.min(u32::MAX as u64) as u32).to_le_bytes());
        out[68..72].copy_from_slice(&attr.uid.to_le_bytes());
        out[72..76].copy_from_slice(&attr.gid.to_le_bytes());
        out[80..84].copy_from_slice(&(attr.blksize.min(u32::MAX as u64) as u32).to_le_bytes());
        out
    }

    fn encode_entry_out(ino: u64, generation: u64, attr: &FileAttr) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&ino.to_le_bytes());
        out.extend_from_slice(&generation.to_le_bytes());
        out.extend_from_slice(&FUSE_ENTRY_VALID_SECS.to_le_bytes());
        out.extend_from_slice(&FUSE_ATTR_VALID_SECS.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&encode_attr(ino, attr));
        out
    }

    fn encode_attr_out(ino: u64, attr: &FileAttr) -> Vec<u8> {
        let mut out = Vec::with_capacity(104);
        out.extend_from_slice(&FUSE_ATTR_VALID_SECS.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&encode_attr(ino, attr));
        out
    }

    fn encode_open_out(fh: u64) -> Vec<u8> {
        let mut out = vec![0u8; 16];
        out[0..8].copy_from_slice(&fh.to_le_bytes());
        out
    }

    fn encode_dirent(ino: u64, off: u64, typ: u32, name: &str) -> Vec<u8> {
        let name_bytes = name.as_bytes();
        let padded = align8(name_bytes.len());
        let mut out = Vec::with_capacity(24 + padded);
        out.extend_from_slice(&ino.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&typ.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.resize(24 + padded, 0);
        out
    }

    fn encode_dot_dirent(ino: u64, off: u64, name: &str, plus: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if plus {
            // nodeid=0 instructs Linux FUSE to skip lookup count update for "." and "..".
            out.resize(128, 0);
        }
        out.extend_from_slice(&encode_dirent(ino, off, DT_DIR, name));
        out
    }

    fn align8(n: usize) -> usize {
        (n + 7) & !7
    }

    fn file_kind_to_dt(kind: FileKind) -> u32 {
        match kind {
            FileKind::Directory => DT_DIR,
            FileKind::Regular => DT_REG,
            FileKind::Symlink => DT_LNK,
            FileKind::Other => DT_UNKNOWN,
        }
    }

    fn linux_open_flags(raw_flags: u32, mode: u32, force_create: bool) -> OpenFlags {
        let acc = raw_flags & LINUX_O_ACCMODE;
        let create = force_create || (raw_flags & LINUX_O_CREAT) != 0;
        let mut read = acc == LINUX_O_RDONLY || acc == LINUX_O_RDWR;
        let mut write = acc == LINUX_O_WRONLY || acc == LINUX_O_RDWR;
        if create && !write {
            // POSIX/Rust OpenOptions requires write permission when creating a new file.
            read = true;
            write = true;
        }
        OpenFlags {
            read,
            write,
            create,
            create_new: create && (raw_flags & LINUX_O_EXCL) != 0,
            truncate: (raw_flags & LINUX_O_TRUNC) != 0,
            append: (raw_flags & LINUX_O_APPEND) != 0,
            no_follow: false,
            mode,
        }
    }

    fn parse_cstr(data: &[u8]) -> Result<&str, i32> {
        let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
        std::str::from_utf8(&data[..end]).map_err(|_| L_EINVAL)
    }

    fn split_cstr(data: &[u8]) -> Result<(&str, &[u8]), i32> {
        let nul = data.iter().position(|&b| b == 0).ok_or(L_EINVAL)?;
        let first = std::str::from_utf8(&data[..nul]).map_err(|_| L_EINVAL)?;
        Ok((first, &data[nul + 1..]))
    }

    fn stable_dirent_ino(host_ino: u64, rel_path: &str) -> u64 {
        if host_ino > FUSE_ROOT_ID {
            return host_ino;
        }
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in rel_path.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h.max(FUSE_ROOT_ID + 1)
    }

    fn validate_entry_name(name: &str) -> Result<(), i32> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            return Err(L_EINVAL);
        }
        Ok(())
    }

    fn join_rel(parent: &str, name: &str) -> String {
        if parent.is_empty() {
            name.to_string()
        } else {
            format!("{parent}/{name}")
        }
    }

    fn store_err_to_errno(err: StoreError) -> i32 {
        match err {
            StoreError::ReadOnly => L_EROFS,
            StoreError::PathEscape { .. } => L_EACCES,
            StoreError::BadHandle(_) => L_EBADF,
            StoreError::SymlinkLoop { .. } => L_ELOOP,
            StoreError::InvalidArgument(_) => L_EINVAL,
            StoreError::Unsupported(_) => L_ENOSYS,
            StoreError::IoPath { source, .. } | StoreError::Io(source) => io_err_to_errno(&source),
            _ => L_EIO,
        }
    }

    fn io_err_to_errno(err: &io::Error) -> i32 {
        if let Some(code) = err.raw_os_error() {
            return host_errno_to_linux(code);
        }
        match err.kind() {
            io::ErrorKind::NotFound => L_ENOENT,
            io::ErrorKind::PermissionDenied => L_EACCES,
            io::ErrorKind::AlreadyExists => L_EEXIST,
            io::ErrorKind::InvalidInput => L_EINVAL,
            _ => L_EIO,
        }
    }

    fn host_errno_to_linux(code: i32) -> i32 {
        match code {
            libc::EPERM => L_EPERM,
            libc::ENOENT => L_ENOENT,
            libc::EIO => L_EIO,
            libc::EBADF => L_EBADF,
            libc::EACCES => L_EACCES,
            libc::EEXIST => L_EEXIST,
            libc::ENOTDIR => L_ENOTDIR,
            libc::EISDIR => L_EISDIR,
            libc::EINVAL => L_EINVAL,
            libc::ENOSPC => L_ENOSPC,
            libc::EROFS => L_EROFS,
            libc::ERANGE => L_ERANGE,
            libc::ENOSYS => L_ENOSYS,
            libc::ENOTEMPTY => L_ENOTEMPTY,
            libc::ELOOP => L_ELOOP,
            libc::ENAMETOOLONG => L_ENAMETOOLONG,
            _ => L_EIO,
        }
    }

    fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    #[cfg(test)]
    mod hardening_tests {
        use super::*;
        use std::io::Write;
        use std::sync::mpsc;
        use std::time::Duration;

        fn make_fuse_req(opcode: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
            let total = FUSE_IN_HEADER_LEN + body.len();
            let mut req = Vec::with_capacity(total);
            req.extend_from_slice(&(total as u32).to_le_bytes());
            req.extend_from_slice(&opcode.to_le_bytes());
            req.extend_from_slice(&unique.to_le_bytes());
            req.extend_from_slice(&nodeid.to_le_bytes());
            req.extend_from_slice(&[0u8; 16]);
            req.extend_from_slice(body);
            req
        }

        #[test]
        fn validate_entry_name_rejects_backslash_and_alignment_check_works() {
            assert_eq!(validate_entry_name("sub\\file"), Err(L_EINVAL));
            assert_eq!(validate_entry_name("sub/file"), Err(L_EINVAL));
            assert_eq!(validate_entry_name(".."), Err(L_EINVAL));
            assert_eq!(validate_entry_name("ok.txt"), Ok(()));

            assert!(is_vring_aligned(0x1000 as *const u8, 0x2000 as *const u8, 0x3000 as *const u8));
            assert!(!is_vring_aligned(0x1001 as *const u8, 0x2000 as *const u8, 0x3000 as *const u8));
            assert!(!is_vring_aligned(0x1000 as *const u8, 0x2001 as *const u8, 0x3000 as *const u8));
            assert!(!is_vring_aligned(0x1000 as *const u8, 0x2000 as *const u8, 0x3002 as *const u8));
        }

        #[test]
        fn plain_readdir_does_not_leak_inodes_and_op_read_clamps_4gib() {
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../.tmp/test-store")
                .join(format!("vhost-unit-{}", uuid::Uuid::new_v4().simple()));
            fs::create_dir_all(&dir).unwrap();
            for i in 0..8 {
                fs::write(dir.join(format!("f-{i}.txt")), format!("payload-{i}")).unwrap();
            }
            let server = Arc::new(HostFsServer::new(&dir, false).unwrap());
            let disp = FuseDispatcher::new(server);

            // Open directory & run plain FUSE_READDIR (plus = false).
            let od_resp = disp.dispatch(&make_fuse_req(FUSE_OPENDIR, 1, FUSE_ROOT_ID, &[0u8; 8])).unwrap();
            assert_eq!(i32::from_le_bytes(od_resp[4..8].try_into().unwrap()), 0);
            let dir_fh = u64::from_le_bytes(od_resp[16..24].try_into().unwrap());

            let mut rd_body = [0u8; 40];
            rd_body[0..8].copy_from_slice(&dir_fh.to_le_bytes());
            rd_body[16..20].copy_from_slice(&4096u32.to_le_bytes());
            let rd_resp = disp.dispatch(&make_fuse_req(FUSE_READDIR, 2, FUSE_ROOT_ID, &rd_body)).unwrap();
            assert_eq!(i32::from_le_bytes(rd_resp[4..8].try_into().unwrap()), 0);
            assert!(rd_resp.len() > FUSE_OUT_HEADER_LEN);

            // InodeTable must still only contain FUSE_ROOT_ID (no leaked nlookup == 0 entries).
            assert_eq!(disp.inodes.lock().unwrap().by_ino.len(), 1);

            // FUSE_READ with size = u32::MAX must clamp and return actual bytes without OOM.
            let lk = disp.dispatch(&make_fuse_req(FUSE_LOOKUP, 3, FUSE_ROOT_ID, b"f-0.txt\0")).unwrap();
            let file_ino = u64::from_le_bytes(lk[16..24].try_into().unwrap());
            let op = disp.dispatch(&make_fuse_req(FUSE_OPEN, 4, file_ino, &[0u8; 8])).unwrap();
            let file_fh = u64::from_le_bytes(op[16..24].try_into().unwrap());

            let mut read_body = [0u8; 40];
            read_body[0..8].copy_from_slice(&file_fh.to_le_bytes());
            read_body[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
            let read_resp = disp.dispatch(&make_fuse_req(FUSE_READ, 5, file_ino, &read_body)).unwrap();
            assert_eq!(i32::from_le_bytes(read_resp[4..8].try_into().unwrap()), 0);
            assert_eq!(&read_resp[16..], b"payload-0");

            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn daemon_drop_unblocks_partial_recvmsg_without_deadlock() {
            let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.tmp/test-store");
            fs::create_dir_all(&base).unwrap();
            let base = fs::canonicalize(&base).unwrap_or(base);
            let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
            let dir = base.join(format!("vd-{short_id}"));
            fs::create_dir_all(&dir).unwrap();
            let sock = dir.join("s.sock");

            let server = Arc::new(HostFsServer::new(&dir, false).unwrap());
            let daemon = crate::vhost_user_fs::VhostUserFsDaemon::spawn(&sock, server).unwrap();

            // Connect and send only 4 bytes of a 12-byte vhost-user header, keeping the socket open.
            let mut client = UnixStream::connect(&sock).unwrap();
            client.write_all(&[1, 0, 0, 0]).unwrap();
            thread::sleep(Duration::from_millis(50));

            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                drop(daemon);
                let _ = tx.send(());
            });
            rx.recv_timeout(Duration::from_secs(3))
                .expect("VhostUserFsDaemon::drop deadlocked waiting on partial recvmsg");

            drop(client);
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
