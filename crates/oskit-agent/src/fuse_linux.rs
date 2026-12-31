//! Pure-Rust, zero-libfuse Linux `/dev/fuse` bridge forwarding guest VFS operations
//! over the multiplexed `oskit-agent` control stream to host `oskit_store::HostFsServer`.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use oskit_proto::{
    linux_to_proto_open_flags, linux_to_proto_rename_flags, DirEntryPlus, FileKind, FlushReq,
    FsyncReq, GetattrReq, GuestBindMountSpec, LinkReq, LookupReq, MkdirReq, NodeTarget, Opcode,
    OpenReq, OpenResp, OpendirReq, OpendirResp, PathTarget, ReadReq, ReaddirPlusReq,
    ReaddirPlusResp, ReadlinkReq, ReadlinkResp, RenameReq, RmdirReq, SetattrReq, StatAttr,
    StatFsInfo, StatfsReq, SymlinkReq, UnlinkReq, WriteHeader, WriteReq, PROTO_O_CREAT,
    SETATTR_ATIME, SETATTR_MODE, SETATTR_MTIME, SETATTR_SIZE,
};

use crate::batch_release::ReleaseBatcher;
use crate::server::HostRpcClient;

// Linux FUSE kernel ABI 7.31+ constants
const FUSE_KERNEL_VERSION: u32 = 7;
const FUSE_KERNEL_MINOR_VERSION: u32 = 31;
const FUSE_ROOT_ID: u64 = 1;
const FUSE_MAX_READ: u32 = 128 * 1024;
const FUSE_MAX_WRITE: u32 = 128 * 1024;
const FUSE_MAX_PAGES: u16 = 32; // 32 * 4 KiB = 128 KiB
const FUSE_READ_BUF_LEN: usize = 256 * 1024;
const FUSE_WORKERS: usize = 4;

// FUSE opcodes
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
const FUSE_SETXATTR: u32 = 21;
const FUSE_GETXATTR: u32 = 22;
const FUSE_LISTXATTR: u32 = 23;
const FUSE_REMOVEXATTR: u32 = 24;
const FUSE_FLUSH: u32 = 25;
const FUSE_INIT: u32 = 26;
const FUSE_OPENDIR: u32 = 27;
const FUSE_READDIR: u32 = 28;
const FUSE_RELEASEDIR: u32 = 29;
const FUSE_FSYNCDIR: u32 = 30;
const FUSE_ACCESS: u32 = 34;
const FUSE_CREATE: u32 = 35;
const FUSE_INTERRUPT: u32 = 36;
const FUSE_DESTROY: u32 = 38;
const FUSE_BATCH_FORGET: u32 = 42;
const FUSE_FALLOCATE: u32 = 43;
const FUSE_READDIRPLUS: u32 = 44;
const FUSE_RENAME2: u32 = 45;
const FUSE_LSEEK: u32 = 46;

// FUSE init capability flags
const FUSE_ASYNC_READ: u32 = 1 << 0;
const FUSE_ATOMIC_O_TRUNC: u32 = 1 << 3;
const FUSE_BIG_WRITES: u32 = 1 << 5;
const FUSE_AUTO_INVAL_DATA: u32 = 1 << 12;
const FUSE_DO_READDIRPLUS: u32 = 1 << 13;
const FUSE_READDIRPLUS_AUTO: u32 = 1 << 14;
const FUSE_HANDLE_KILLPRIV: u32 = 1 << 19;

// FUSE open flags
const FOPEN_DIRECT_IO: u32 = 1 << 0;

// FUSE setattr valid flags
const FATTR_MODE: u32 = 1 << 0;
const FATTR_SIZE: u32 = 1 << 3;
const FATTR_ATIME: u32 = 1 << 4;
const FATTR_MTIME: u32 = 1 << 5;
const FATTR_ATIME_NOW: u32 = 1 << 7;
const FATTR_MTIME_NOW: u32 = 1 << 8;

// ============================================================================
// Linux FUSE Kernel ABI Wire Structs (7.31+)
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseInHeader {
    len: u32,
    opcode: u32,
    unique: u64,
    nodeid: u64,
    uid: u32,
    gid: u32,
    pid: u32,
    total_extlen: u16,
    padding: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseOutHeader {
    len: u32,
    error: i32,
    unique: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseInitIn {
    major: u32,
    minor: u32,
    max_readahead: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseInitOut {
    major: u32,
    minor: u32,
    max_readahead: u32,
    flags: u32,
    max_background: u16,
    congestion_threshold: u16,
    max_write: u32,
    time_gran: u32,
    max_pages: u16,
    map_alignment: u16,
    flags2: u32,
    unused: [u32; 7],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseAttr {
    ino: u64,
    size: u64,
    blocks: u64,
    atime: u64,
    mtime: u64,
    ctime: u64,
    atimensec: u32,
    mtimensec: u32,
    ctimensec: u32,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    rdev: u32,
    blksize: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseEntryOut {
    nodeid: u64,
    generation: u64,
    entry_valid: u64,
    attr_valid: u64,
    entry_valid_nsec: u32,
    attr_valid_nsec: u32,
    attr: FuseAttr,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseAttrOut {
    attr_valid: u64,
    attr_valid_nsec: u32,
    dummy: u32,
    attr: FuseAttr,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseSetattrIn {
    valid: u32,
    padding: u32,
    fh: u64,
    size: u64,
    lock_owner: u64,
    atime: u64,
    mtime: u64,
    ctime: u64,
    atimensec: u32,
    mtimensec: u32,
    ctimensec: u32,
    mode: u32,
    unused4: u32,
    uid: u32,
    gid: u32,
    unused5: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseOpenIn {
    flags: u32,
    open_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseOpenOut {
    fh: u64,
    open_flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseCreateIn {
    flags: u32,
    mode: u32,
    umask: u32,
    open_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseMkdirIn {
    mode: u32,
    umask: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseRenameIn {
    newdir: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseRename2In {
    newdir: u64,
    flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseLinkIn {
    oldnodeid: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseReadIn {
    fh: u64,
    offset: u64,
    size: u32,
    read_flags: u32,
    lock_owner: u64,
    flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseWriteIn {
    fh: u64,
    offset: u64,
    size: u32,
    write_flags: u32,
    lock_owner: u64,
    flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseWriteOut {
    size: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseFlushIn {
    fh: u64,
    unused: u32,
    padding: u32,
    lock_owner: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseReleaseIn {
    fh: u64,
    flags: u32,
    release_flags: u32,
    lock_owner: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseFsyncIn {
    fh: u64,
    fsync_flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseDirent {
    ino: u64,
    off: u64,
    namelen: u32,
    typ: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseKstatfs {
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    bsize: u32,
    namelen: u32,
    frsize: u32,
    padding: u32,
    spare: [u32; 6],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseForgetIn {
    nlookup: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseBatchForgetIn {
    count: u32,
    dummy: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseForgetOne {
    nodeid: u64,
    nlookup: u64,
}

fn read_struct<T: Copy>(bytes: &[u8]) -> Result<T, i32> {
    let sz = size_of::<T>();
    if bytes.len() < sz {
        return Err(libc::EINVAL);
    }
    let mut val = std::mem::MaybeUninit::<T>::uninit();
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), val.as_mut_ptr().cast::<u8>(), sz);
        Ok(val.assume_init())
    }
}

fn as_bytes<T>(val: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts((val as *const T).cast::<u8>(), size_of::<T>()) }
}

fn parse_cstr(bytes: &[u8]) -> Result<(&str, &[u8]), i32> {
    let end = bytes.iter().position(|&b| b == 0).ok_or(libc::EINVAL)?;
    let s = std::str::from_utf8(&bytes[..end]).map_err(|_| libc::EINVAL)?;
    Ok((s, &bytes[end + 1..]))
}

fn join_rel(parent: &str, name: &str) -> Result<String, i32> {
    if name.is_empty() || name.contains('/') || name.contains('\0') || name == ".." {
        return Err(libc::EINVAL);
    }
    if name == "." {
        return Ok(parent.to_string());
    }
    if parent.is_empty() {
        Ok(name.to_string())
    } else {
        Ok(format!("{parent}/{name}"))
    }
}

fn parent_rel(rel: &str) -> &str {
    match rel.rsplit_once('/') {
        Some((p, _)) => p,
        None => "",
    }
}

fn now_unix_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn stat_to_fuse_attr(stat: &StatAttr, ino: u64) -> FuseAttr {
    FuseAttr {
        ino,
        size: stat.size,
        blocks: stat.blocks,
        atime: stat.atime_sec.max(0) as u64,
        mtime: stat.mtime_sec.max(0) as u64,
        ctime: stat.ctime_sec.max(0) as u64,
        atimensec: stat.atime_nsec,
        mtimensec: stat.mtime_nsec,
        ctimensec: stat.ctime_nsec,
        mode: stat.mode,
        nlink: stat.nlink,
        uid: stat.uid,
        gid: stat.gid,
        rdev: stat.rdev,
        blksize: if stat.blksize == 0 { 4096 } else { stat.blksize },
        flags: 0,
    }
}

fn make_entry_out(nodeid: u64, stat: &StatAttr) -> FuseEntryOut {
    FuseEntryOut {
        nodeid,
        generation: 1,
        // Keep metadata timeouts at 0 so host mutations are immediately visible inside guest.
        entry_valid: 0,
        attr_valid: 0,
        entry_valid_nsec: 0,
        attr_valid_nsec: 0,
        attr: stat_to_fuse_attr(stat, nodeid),
    }
}

fn make_attr_out(ino: u64, stat: &StatAttr) -> FuseAttrOut {
    FuseAttrOut {
        attr_valid: 0,
        attr_valid_nsec: 0,
        dummy: 0,
        attr: stat_to_fuse_attr(stat, ino),
    }
}

// ============================================================================
// Guest Inode Bijection Table & Directory Cache
// ============================================================================

struct InodeEntry {
    path: String,
    nlookup: u64,
}

struct InodeTable {
    next_ino: u64,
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
                path: String::new(),
                nlookup: u64::MAX / 2,
            },
        );
        by_path.insert(String::new(), FUSE_ROOT_ID);
        Self {
            next_ino: FUSE_ROOT_ID + 1,
            by_ino,
            by_path,
        }
    }

    fn path_of(&self, ino: u64) -> Option<String> {
        self.by_ino.get(&ino).map(|e| e.path.clone())
    }

    fn lookup_or_insert(&mut self, rel_path: &str, bump_lookup: bool) -> u64 {
        if let Some(&ino) = self.by_path.get(rel_path) {
            if bump_lookup && let Some(e) = self.by_ino.get_mut(&ino) {
                e.nlookup = e.nlookup.saturating_add(1);
            }
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        self.by_path.insert(rel_path.to_string(), ino);
        self.by_ino.insert(
            ino,
            InodeEntry {
                path: rel_path.to_string(),
                nlookup: u64::from(bump_lookup),
            },
        );
        ino
    }

    fn unlink_path(&mut self, rel_path: &str) {
        self.by_path.remove(rel_path);
    }

    fn rename_path(&mut self, old_rel: &str, new_rel: &str) {
        let old_prefix = format!("{old_rel}/");
        let new_prefix = format!("{new_rel}/");

        // Detach any overwritten target path mapping (it remains in `by_ino` until FORGET).
        self.by_path.remove(new_rel);

        let moved_keys: Vec<(String, u64)> = self
            .by_path
            .iter()
            .filter(|(k, _)| k.as_str() == old_rel || k.starts_with(&old_prefix))
            .map(|(k, &v)| (k.clone(), v))
            .collect();

        for (old_k, ino) in moved_keys {
            self.by_path.remove(&old_k);
            let new_k = if old_k == old_rel {
                new_rel.to_string()
            } else {
                format!("{new_prefix}{}", &old_k[old_prefix.len()..])
            };
            self.by_path.insert(new_k.clone(), ino);
            if let Some(entry) = self.by_ino.get_mut(&ino) {
                entry.path = new_k;
            }
        }
    }

    fn forget(&mut self, ino: u64, nlookup: u64) {
        if ino == FUSE_ROOT_ID {
            return;
        }
        let should_remove = if let Some(entry) = self.by_ino.get_mut(&ino) {
            entry.nlookup = entry.nlookup.saturating_sub(nlookup);
            entry.nlookup == 0
        } else {
            false
        };
        if should_remove && let Some(removed) = self.by_ino.remove(&ino) {
            if self.by_path.get(&removed.path) == Some(&ino) {
                self.by_path.remove(&removed.path);
            }
        }
    }
}

struct DirCache {
    host_dh: u64,
    dir_ino: u64,
    parent_ino: u64,
    rel_path: String,
    entries: Vec<DirEntryPlus>,
    eof: bool,
    next_host_cookie: u64,
}

// ============================================================================
// Active FUSE Session & Mount Lifecycle
// ============================================================================

struct FuseSession {
    fd: OwnedFd,
    vol_id: u32,
    read_only: bool,
    rpc: Arc<HostRpcClient>,
    release_batcher: ReleaseBatcher,
    inodes: Mutex<InodeTable>,
    dirs: Mutex<HashMap<u64, DirCache>>,
    stop: AtomicBool,
}

impl FuseSession {
    fn inode_path(&self, ino: u64) -> Result<String, i32> {
        self.inodes
            .lock()
            .map_err(|_| libc::EIO)?
            .path_of(ino)
            .ok_or(libc::ENOENT)
    }

    fn rpc_call(&self, op: Opcode, payload: &[u8]) -> Result<Vec<u8>, i32> {
        self.rpc.call(op, payload)
    }

    fn write_reply(&self, unique: u64, error: i32, payload_slices: &[&[u8]]) -> io::Result<()> {
        let payload_len: usize = payload_slices.iter().map(|s| s.len()).sum();
        let hdr = FuseOutHeader {
            len: (size_of::<FuseOutHeader>() + payload_len) as u32,
            error,
            unique,
        };
        let hdr_bytes = as_bytes(&hdr);
        let mut iov = Vec::with_capacity(1 + payload_slices.len());
        iov.push(libc::iovec {
            iov_base: hdr_bytes.as_ptr() as *mut libc::c_void,
            iov_len: hdr_bytes.len(),
        });
        for slice in payload_slices {
            if !slice.is_empty() {
                iov.push(libc::iovec {
                    iov_base: slice.as_ptr() as *mut libc::c_void,
                    iov_len: slice.len(),
                });
            }
        }
        loop {
            let rc = unsafe { libc::writev(self.fd.as_raw_fd(), iov.as_ptr(), iov.len() as _) };
            if rc >= 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            if raw == libc::EINTR {
                continue;
            }
            // ENOENT means the kernel interrupted/aborted the pending request before reply.
            if raw == libc::ENOENT {
                return Ok(());
            }
            return Err(err);
        }
    }

    fn handle_request(&self, packet: &[u8]) {
        let Ok(hdr) = read_struct::<FuseInHeader>(packet) else {
            return;
        };
        let hdr_len = size_of::<FuseInHeader>();
        let total_len = (hdr.len as usize).min(packet.len());
        if total_len < hdr_len {
            return;
        }
        let body = &packet[hdr_len..total_len];

        match hdr.opcode {
            FUSE_FORGET => {
                if let Ok(req) = read_struct::<FuseForgetIn>(body)
                    && let Ok(mut tbl) = self.inodes.lock()
                {
                    tbl.forget(hdr.nodeid, req.nlookup);
                }
            }
            FUSE_BATCH_FORGET => {
                if let Ok(req) = read_struct::<FuseBatchForgetIn>(body) {
                    let mut pos = size_of::<FuseBatchForgetIn>();
                    let item_sz = size_of::<FuseForgetOne>();
                    if let Ok(mut tbl) = self.inodes.lock() {
                        for _ in 0..req.count {
                            if pos + item_sz > body.len() {
                                break;
                            }
                            if let Ok(item) = read_struct::<FuseForgetOne>(&body[pos..]) {
                                tbl.forget(item.nodeid, item.nlookup);
                            }
                            pos += item_sz;
                        }
                    }
                }
            }
            FUSE_INTERRUPT => {}
            opcode => {
                let res = self.dispatch_op(opcode, hdr.nodeid, body);
                match res {
                    Ok(reply) => {
                        let _ = self.write_reply(hdr.unique, 0, &[&reply]);
                    }
                    Err(errno) => {
                        let neg = if errno > 0 { -errno } else { errno };
                        let _ = self.write_reply(hdr.unique, neg, &[]);
                    }
                }
            }
        }
    }

    fn dispatch_op(&self, opcode: u32, nodeid: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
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
            FUSE_FLUSH => self.op_flush(body),
            FUSE_RELEASE => self.op_release(body),
            FUSE_FSYNC | FUSE_FSYNCDIR => self.op_fsync(body),
            FUSE_OPENDIR => self.op_opendir(nodeid),
            FUSE_READDIR => self.op_readdir(body, false),
            FUSE_READDIRPLUS => self.op_readdir(body, true),
            FUSE_RELEASEDIR => self.op_releasedir(body),
            FUSE_STATFS => self.op_statfs(),
            FUSE_ACCESS => Ok(Vec::new()),
            FUSE_GETXATTR | FUSE_LISTXATTR => Err(libc::ENODATA),
            FUSE_SETXATTR | FUSE_REMOVEXATTR => Err(libc::ENOSYS),
            FUSE_FALLOCATE | FUSE_LSEEK => Err(libc::ENOSYS),
            FUSE_DESTROY => {
                self.release_batcher.flush_sync();
                Ok(Vec::new())
            }
            _ => Err(libc::ENOSYS),
        }
    }

    fn op_init(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = read_struct::<FuseInitIn>(body)?;
        if req.major < FUSE_KERNEL_VERSION {
            return Err(libc::EPROTO);
        }
        let supported = FUSE_ASYNC_READ
            | FUSE_ATOMIC_O_TRUNC
            | FUSE_BIG_WRITES
            | FUSE_AUTO_INVAL_DATA
            | FUSE_DO_READDIRPLUS
            | FUSE_READDIRPLUS_AUTO
            | FUSE_HANDLE_KILLPRIV;
        let out = FuseInitOut {
            major: FUSE_KERNEL_VERSION,
            minor: req.minor.min(FUSE_KERNEL_MINOR_VERSION),
            max_readahead: req.max_readahead.min(FUSE_MAX_READ),
            flags: req.flags & supported,
            max_background: 32,
            congestion_threshold: 24,
            max_write: FUSE_MAX_WRITE,
            time_gran: 1_000_000_000, // 1s granularity matches HostFsServer FileAttr
            max_pages: FUSE_MAX_PAGES,
            map_alignment: 0,
            flags2: 0,
            unused: [0; 7],
        };
        let len = if req.minor < 23 { 24 } else { size_of::<FuseInitOut>() };
        Ok(as_bytes(&out)[..len].to_vec())
    }

    fn op_lookup(&self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        let (name, _) = parse_cstr(body)?;
        let parent_path = self.inode_path(parent)?;
        let rel = join_rel(&parent_path, name)?;
        let payload = LookupReq::new(self.vol_id, &rel)
            .encode()
            .map_err(|_| libc::EINVAL)?;
        let raw = self.rpc_call(Opcode::Lookup, &payload)?;
        let stat = StatAttr::decode(&raw).map_err(|_| libc::EIO)?;
        let ino = self
            .inodes
            .lock()
            .map_err(|_| libc::EIO)?
            .lookup_or_insert(&rel, true);
        let entry = make_entry_out(ino, &stat);
        Ok(as_bytes(&entry).to_vec())
    }

    fn op_getattr(&self, nodeid: u64) -> Result<Vec<u8>, i32> {
        let rel = self.inode_path(nodeid)?;
        let payload = GetattrReq {
            target: NodeTarget::Path(PathTarget::new(self.vol_id, rel)),
        }
        .encode()
        .map_err(|_| libc::EINVAL)?;
        let raw = self.rpc_call(Opcode::Getattr, &payload)?;
        let stat = StatAttr::decode(&raw).map_err(|_| libc::EIO)?;
        let out = make_attr_out(nodeid, &stat);
        Ok(as_bytes(&out).to_vec())
    }

    fn op_setattr(&self, nodeid: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = read_struct::<FuseSetattrIn>(body)?;
        let mut valid = 0u32;
        if (req.valid & FATTR_MODE) != 0 {
            valid |= SETATTR_MODE;
        }
        if (req.valid & FATTR_SIZE) != 0 {
            valid |= SETATTR_SIZE;
        }
        let mut atime_sec = req.atime as i64;
        let mut mtime_sec = req.mtime as i64;
        if (req.valid & FATTR_ATIME_NOW) != 0 {
            valid |= SETATTR_ATIME;
            atime_sec = now_unix_sec();
        } else if (req.valid & FATTR_ATIME) != 0 {
            valid |= SETATTR_ATIME;
        }
        if (req.valid & FATTR_MTIME_NOW) != 0 {
            valid |= SETATTR_MTIME;
            mtime_sec = now_unix_sec();
        } else if (req.valid & FATTR_MTIME) != 0 {
            valid |= SETATTR_MTIME;
        }
        if valid == 0 {
            return self.op_getattr(nodeid);
        }
        if self.read_only {
            return Err(libc::EROFS);
        }
        let rel = self.inode_path(nodeid)?;
        let payload = SetattrReq {
            target: NodeTarget::Path(PathTarget::new(self.vol_id, rel)),
            valid,
            mode: req.mode,
            uid: req.uid,
            gid: req.gid,
            size: req.size,
            atime_sec,
            atime_nsec: 0,
            mtime_sec,
            mtime_nsec: 0,
            crtime_sec: 0,
            crtime_nsec: 0,
            flags: 0,
        }
        .encode()
        .map_err(|_| libc::EINVAL)?;
        let raw = self.rpc_call(Opcode::Setattr, &payload)?;
        let stat = StatAttr::decode(&raw).map_err(|_| libc::EIO)?;
        let out = make_attr_out(nodeid, &stat);
        Ok(as_bytes(&out).to_vec())
    }

    fn op_readlink(&self, nodeid: u64) -> Result<Vec<u8>, i32> {
        let rel = self.inode_path(nodeid)?;
        let payload = ReadlinkReq::new(self.vol_id, rel)
            .encode()
            .map_err(|_| libc::EINVAL)?;
        let raw = self.rpc_call(Opcode::Readlink, &payload)?;
        let resp = ReadlinkResp::decode(&raw).map_err(|_| libc::EIO)?;
        Ok(resp.target.into_bytes())
    }

    fn op_symlink(&self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let (name, rest) = parse_cstr(body)?;
        let (target, _) = parse_cstr(rest)?;
        let parent_path = self.inode_path(parent)?;
        let link_path = join_rel(&parent_path, name)?;
        let payload = SymlinkReq {
            vol_id: self.vol_id,
            link_path: link_path.clone(),
            target: target.to_string(),
        }
        .encode()
        .map_err(|_| libc::EINVAL)?;
        let raw = self.rpc_call(Opcode::Symlink, &payload)?;
        let stat = StatAttr::decode(&raw).map_err(|_| libc::EIO)?;
        let ino = self
            .inodes
            .lock()
            .map_err(|_| libc::EIO)?
            .lookup_or_insert(&link_path, true);
        Ok(as_bytes(&make_entry_out(ino, &stat)).to_vec())
    }

    fn op_mkdir(&self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let req = read_struct::<FuseMkdirIn>(body)?;
        let (name, _) = parse_cstr(&body[size_of::<FuseMkdirIn>()..])?;
        let parent_path = self.inode_path(parent)?;
        let rel = join_rel(&parent_path, name)?;
        let payload = MkdirReq {
            vol_id: self.vol_id,
            rel_path: rel.clone(),
            mode: req.mode,
            umask: req.umask,
        }
        .encode()
        .map_err(|_| libc::EINVAL)?;
        let raw = self.rpc_call(Opcode::Mkdir, &payload)?;
        let stat = StatAttr::decode(&raw).map_err(|_| libc::EIO)?;
        let ino = self
            .inodes
            .lock()
            .map_err(|_| libc::EIO)?
            .lookup_or_insert(&rel, true);
        Ok(as_bytes(&make_entry_out(ino, &stat)).to_vec())
    }

    fn op_unlink(&self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        self.release_batcher.flush_sync();
        let (name, _) = parse_cstr(body)?;
        let parent_path = self.inode_path(parent)?;
        let rel = join_rel(&parent_path, name)?;
        let payload = UnlinkReq::new(self.vol_id, &rel)
            .encode()
            .map_err(|_| libc::EINVAL)?;
        let _ = self.rpc_call(Opcode::Unlink, &payload)?;
        if let Ok(mut tbl) = self.inodes.lock() {
            tbl.unlink_path(&rel);
        }
        Ok(Vec::new())
    }

    fn op_rmdir(&self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        self.release_batcher.flush_sync();
        let (name, _) = parse_cstr(body)?;
        let parent_path = self.inode_path(parent)?;
        let rel = join_rel(&parent_path, name)?;
        let payload = RmdirReq::new(self.vol_id, &rel)
            .encode()
            .map_err(|_| libc::EINVAL)?;
        let _ = self.rpc_call(Opcode::Rmdir, &payload)?;
        if let Ok(mut tbl) = self.inodes.lock() {
            tbl.unlink_path(&rel);
        }
        Ok(Vec::new())
    }

    fn op_rename(&self, old_parent: u64, body: &[u8], is_v2: bool) -> Result<Vec<u8>, i32> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        self.release_batcher.flush_sync();
        let (newdir, proto_flags, name_bytes) = if is_v2 {
            let req = read_struct::<FuseRename2In>(body)?;
            let pf = linux_to_proto_rename_flags(req.flags)?;
            (req.newdir, pf, &body[size_of::<FuseRename2In>()..])
        } else {
            let req = read_struct::<FuseRenameIn>(body)?;
            (req.newdir, 0, &body[size_of::<FuseRenameIn>()..])
        };
        let (old_name, rest) = parse_cstr(name_bytes)?;
        let (new_name, _) = parse_cstr(rest)?;
        let old_parent_path = self.inode_path(old_parent)?;
        let new_parent_path = self.inode_path(newdir)?;
        let old_path = join_rel(&old_parent_path, old_name)?;
        let new_path = join_rel(&new_parent_path, new_name)?;
        let payload = RenameReq {
            vol_id: self.vol_id,
            old_path: old_path.clone(),
            new_path: new_path.clone(),
            flags: proto_flags,
        }
        .encode()
        .map_err(|_| libc::EINVAL)?;
        let _ = self.rpc_call(Opcode::Rename, &payload)?;
        if let Ok(mut tbl) = self.inodes.lock() {
            tbl.rename_path(&old_path, &new_path);
        }
        Ok(Vec::new())
    }

    fn op_link(&self, new_parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let req = read_struct::<FuseLinkIn>(body)?;
        let (new_name, _) = parse_cstr(&body[size_of::<FuseLinkIn>()..])?;
        let existing_path = self.inode_path(req.oldnodeid)?;
        let new_parent_path = self.inode_path(new_parent)?;
        let new_path = join_rel(&new_parent_path, new_name)?;
        let payload = LinkReq {
            vol_id: self.vol_id,
            existing_path,
            new_path: new_path.clone(),
        }
        .encode()
        .map_err(|_| libc::EINVAL)?;
        let raw = self.rpc_call(Opcode::Link, &payload)?;
        let stat = StatAttr::decode(&raw).map_err(|_| libc::EIO)?;
        let ino = self
            .inodes
            .lock()
            .map_err(|_| libc::EIO)?
            .lookup_or_insert(&new_path, true);
        Ok(as_bytes(&make_entry_out(ino, &stat)).to_vec())
    }

    fn op_open(&self, nodeid: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = read_struct::<FuseOpenIn>(body)?;
        let rel = self.inode_path(nodeid)?;
        let flags = linux_to_proto_open_flags(req.flags as i32);
        let payload = OpenReq {
            vol_id: self.vol_id,
            rel_path: rel,
            flags,
            mode: 0o644,
        }
        .encode()
        .map_err(|_| libc::EINVAL)?;
        let raw = self.rpc_call(Opcode::Open, &payload)?;
        let resp = OpenResp::decode(&raw).map_err(|_| libc::EIO)?;
        // FOPEN_DIRECT_IO guarantees same-second same-size host writes are immediately visible.
        let out = FuseOpenOut {
            fh: resp.fh,
            open_flags: FOPEN_DIRECT_IO,
            padding: 0,
        };
        Ok(as_bytes(&out).to_vec())
    }

    fn op_create(&self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let req = read_struct::<FuseCreateIn>(body)?;
        let (name, _) = parse_cstr(&body[size_of::<FuseCreateIn>()..])?;
        let parent_path = self.inode_path(parent)?;
        let rel = join_rel(&parent_path, name)?;
        let flags = linux_to_proto_open_flags(req.flags as i32) | PROTO_O_CREAT;
        let payload = OpenReq {
            vol_id: self.vol_id,
            rel_path: rel.clone(),
            flags,
            mode: req.mode & !req.umask,
        }
        .encode()
        .map_err(|_| libc::EINVAL)?;
        let raw = self.rpc_call(Opcode::Open, &payload)?;
        let resp = OpenResp::decode(&raw).map_err(|_| libc::EIO)?;
        let ino = self
            .inodes
            .lock()
            .map_err(|_| libc::EIO)?
            .lookup_or_insert(&rel, true);
        let entry = make_entry_out(ino, &resp.attr);
        let open = FuseOpenOut {
            fh: resp.fh,
            open_flags: FOPEN_DIRECT_IO,
            padding: 0,
        };
        let mut out = Vec::with_capacity(size_of::<FuseEntryOut>() + size_of::<FuseOpenOut>());
        out.extend_from_slice(as_bytes(&entry));
        out.extend_from_slice(as_bytes(&open));
        Ok(out)
    }

    fn op_read(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = read_struct::<FuseReadIn>(body)?;
        let payload = ReadReq {
            vol_id: self.vol_id,
            fh: req.fh,
            offset: req.offset,
            size: req.size,
        }
        .encode();
        self.rpc_call(Opcode::Read, &payload)
    }

    fn op_write(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.read_only {
            return Err(libc::EROFS);
        }
        let req = read_struct::<FuseWriteIn>(body)?;
        let hdr_sz = size_of::<FuseWriteIn>();
        let data_len = (req.size as usize).min(body.len().saturating_sub(hdr_sz));
        let data = body[hdr_sz..hdr_sz + data_len].to_vec();
        let payload = WriteReq {
            header: WriteHeader {
                vol_id: self.vol_id,
                fh: req.fh,
                offset: req.offset,
                write_flags: req.write_flags,
            },
            data,
        }
        .encode()
        .map_err(|_| libc::EINVAL)?;
        let raw = self.rpc_call(Opcode::Write, &payload)?;
        let resp = oskit_proto::WriteResp::decode(&raw).map_err(|_| libc::EIO)?;
        let out = FuseWriteOut {
            size: resp.written,
            padding: 0,
        };
        Ok(as_bytes(&out).to_vec())
    }

    fn op_flush(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = read_struct::<FuseFlushIn>(body)?;
        let payload = FlushReq {
            vol_id: self.vol_id,
            fh: req.fh,
            lock_owner: req.lock_owner,
        }
        .encode();
        let _ = self.rpc_call(Opcode::Flush, &payload)?;
        Ok(Vec::new())
    }

    fn op_release(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = read_struct::<FuseReleaseIn>(body)?;
        self.release_batcher.enqueue(self.vol_id, req.fh);
        Ok(Vec::new())
    }

    fn op_fsync(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
        self.release_batcher.flush_sync();
        let req = read_struct::<FuseFsyncIn>(body)?;
        let payload = FsyncReq {
            vol_id: self.vol_id,
            fh: req.fh,
            datasync: (req.fsync_flags & 1) != 0,
        }
        .encode();
        let _ = self.rpc_call(Opcode::Fsync, &payload)?;
        Ok(Vec::new())
    }

    fn op_opendir(&self, nodeid: u64) -> Result<Vec<u8>, i32> {
        let rel = self.inode_path(nodeid)?;
        let parent_ino = if nodeid == FUSE_ROOT_ID {
            FUSE_ROOT_ID
        } else {
            let p_rel = parent_rel(&rel);
            self.inodes
                .lock()
                .map_err(|_| libc::EIO)?
                .lookup_or_insert(p_rel, false)
        };
        let payload = OpendirReq::new(self.vol_id, &rel)
            .encode()
            .map_err(|_| libc::EINVAL)?;
        let raw = self.rpc_call(Opcode::Opendir, &payload)?;
        let (dh, initial_opt) = OpendirResp::decode_ext(&raw).map_err(|_| libc::EIO)?;
        let (entries, eof, next_host_cookie) = match initial_opt {
            Some(listing) => {
                let next_cookie = listing.entries.last().map(|e| e.off).unwrap_or(0);
                (listing.entries, listing.eof, next_cookie)
            }
            None => (Vec::new(), false, 0),
        };
        let cache = DirCache {
            host_dh: dh,
            dir_ino: nodeid,
            parent_ino,
            rel_path: rel,
            entries,
            eof,
            next_host_cookie,
        };
        self.dirs
            .lock()
            .map_err(|_| libc::EIO)?
            .insert(dh, cache);
        let out = FuseOpenOut {
            fh: dh,
            open_flags: 0,
            padding: 0,
        };
        Ok(as_bytes(&out).to_vec())
    }

    fn op_readdir(&self, body: &[u8], plus: bool) -> Result<Vec<u8>, i32> {
        let req = read_struct::<FuseReadIn>(body)?;
        let max_bytes = req.size as usize;
        if max_bytes == 0 {
            return Ok(Vec::new());
        }

        // Pull additional entries from host if cache does not yet cover `req.offset`.
        loop {
            let need_fetch = {
                let dirs = self.dirs.lock().map_err(|_| libc::EIO)?;
                let Some(cache) = dirs.get(&req.fh) else {
                    return Err(libc::EBADF);
                };
                if req.offset < 2 || cache.eof {
                    None
                } else {
                    let want_idx = (req.offset - 2) as usize;
                    if want_idx < cache.entries.len() {
                        None
                    } else {
                        Some((cache.host_dh, cache.next_host_cookie))
                    }
                }
            };
            let Some((host_dh, host_cookie)) = need_fetch else {
                break;
            };
            let rreq = ReaddirPlusReq {
                vol_id: self.vol_id,
                dh: host_dh,
                offset: host_cookie,
                max_bytes: 256 * 1024,
            }
            .encode();
            let raw = self.rpc_call(Opcode::Readdirplus, &rreq)?;
            let page = ReaddirPlusResp::decode(&raw).map_err(|_| libc::EIO)?;
            let mut dirs = self.dirs.lock().map_err(|_| libc::EIO)?;
            let Some(cache) = dirs.get_mut(&req.fh) else {
                return Err(libc::EBADF);
            };
            if let Some(last) = page.entries.last() {
                cache.next_host_cookie = last.off;
            }
            let empty_page = page.entries.is_empty();
            cache.entries.extend(page.entries);
            if page.eof || empty_page {
                cache.eof = true;
                break;
            }
        }

        // Snapshot relevant entries for serialization without holding `dirs` and `inodes` simultaneously.
        let (dir_ino, parent_ino, dir_rel, slice): (u64, u64, String, Vec<DirEntryPlus>) = {
            let dirs = self.dirs.lock().map_err(|_| libc::EIO)?;
            let Some(cache) = dirs.get(&req.fh) else {
                return Err(libc::EBADF);
            };
            let start = req.offset.saturating_sub(2) as usize;
            let entries = if start < cache.entries.len() {
                cache.entries[start..].to_vec()
            } else {
                Vec::new()
            };
            (
                cache.dir_ino,
                cache.parent_ino,
                cache.rel_path.clone(),
                entries,
            )
        };

        let mut out = Vec::with_capacity(max_bytes.min(64 * 1024));
        let mut cursor = req.offset;

        if cursor == 0 {
            if !push_dirent(
                &mut out,
                max_bytes,
                plus,
                dir_ino,
                1,
                FileKind::Directory.to_dirent_type(),
                ".",
                None,
            ) {
                return Ok(out);
            }
            cursor = 1;
        }

        if cursor == 1 {
            if !push_dirent(
                &mut out,
                max_bytes,
                plus,
                parent_ino,
                2,
                FileKind::Directory.to_dirent_type(),
                "..",
                None,
            ) {
                return Ok(out);
            }
            cursor = 2;
        }

        let base_idx = cursor.saturating_sub(2) as usize;
        let skip = if req.offset < 2 {
            0
        } else {
            (cursor - req.offset) as usize
        };
        for (i, item) in slice.iter().skip(skip).enumerate() {
            let next_off = (base_idx + i + 3) as u64;
            let child_rel = if dir_rel.is_empty() {
                item.name.clone()
            } else {
                format!("{dir_rel}/{}", item.name)
            };
            // Pre-compute encoded length before bumping nlookup so a truncated buffer
            // does not leak an orphaned lookup refcount.
            let entry_len = dirent_wire_len(plus, item.name.len());
            if out.len() + entry_len > max_bytes {
                break;
            }
            let ino = self
                .inodes
                .lock()
                .map_err(|_| libc::EIO)?
                .lookup_or_insert(&child_rel, plus);
            let entry_opt = plus.then(|| make_entry_out(ino, &item.attr));
            let pushed = push_dirent(
                &mut out,
                max_bytes,
                plus,
                ino,
                next_off,
                item.kind.to_dirent_type(),
                &item.name,
                entry_opt.as_ref(),
            );
            if !pushed {
                break;
            }
        }
        Ok(out)
    }

    fn op_releasedir(&self, body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = read_struct::<FuseReleaseIn>(body)?;
        let cache = self
            .dirs
            .lock()
            .map_err(|_| libc::EIO)?
            .remove(&req.fh);
        let dh = cache.map(|c| c.host_dh).unwrap_or(req.fh);
        self.release_batcher.enqueue(self.vol_id, dh);
        Ok(Vec::new())
    }

    fn op_statfs(&self) -> Result<Vec<u8>, i32> {
        let payload = StatfsReq {
            vol_id: self.vol_id,
        }
        .encode();
        let raw = self.rpc_call(Opcode::Statfs, &payload)?;
        let st = StatFsInfo::decode(&raw).map_err(|_| libc::EIO)?;
        let out = FuseKstatfs {
            blocks: st.blocks,
            bfree: st.bfree,
            bavail: st.bavail,
            files: st.files,
            ffree: st.ffree,
            bsize: st.bsize.max(4096),
            namelen: st.namelen.max(255),
            frsize: st.frsize.max(4096),
            padding: 0,
            spare: [0; 6],
        };
        Ok(as_bytes(&out).to_vec())
    }
}

fn dirent_wire_len(plus: bool, name_len: usize) -> usize {
    let aligned = (size_of::<FuseDirent>() + name_len + 7) & !7;
    if plus {
        size_of::<FuseEntryOut>() + aligned
    } else {
        aligned
    }
}

#[allow(clippy::too_many_arguments)]
fn push_dirent(
    out: &mut Vec<u8>,
    max_bytes: usize,
    plus: bool,
    ino: u64,
    off: u64,
    typ: u32,
    name: &str,
    entry_opt: Option<&FuseEntryOut>,
) -> bool {
    let need = dirent_wire_len(plus, name.len());
    if out.len() + need > max_bytes {
        return false;
    }
    if plus {
        if let Some(entry) = entry_opt {
            out.extend_from_slice(as_bytes(entry));
        } else {
            // For "." and "..", nodeid=0 tells the kernel not to take a lookup ref.
            let zero_entry = FuseEntryOut::default();
            out.extend_from_slice(as_bytes(&zero_entry));
        }
    }
    let d = FuseDirent {
        ino,
        off,
        namelen: name.len() as u32,
        typ,
    };
    out.extend_from_slice(as_bytes(&d));
    out.extend_from_slice(name.as_bytes());
    let pad = ((size_of::<FuseDirent>() + name.len() + 7) & !7) - (size_of::<FuseDirent>() + name.len());
    if pad > 0 {
        out.resize(out.len() + pad, 0);
    }
    true
}

// ============================================================================
// Public Mount Handle & API
// ============================================================================

pub struct FuseMount {
    target: String,
    session: Arc<FuseSession>,
    _workers: Vec<JoinHandle<()>>,
}

impl FuseMount {
    pub fn target(&self) -> &str {
        &self.target
    }

    fn stop_inner(&mut self) {
        if self.session.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        self.session.release_batcher.shutdown();
        // Detach without blocking on worker joins so busy guest mountpoints cannot hang teardown.
        detach_umount(&self.target);
    }
}

impl Drop for FuseMount {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn detach_umount(target: &str) {
    if let Ok(c_target) = CString::new(target) {
        unsafe {
            let _ = libc::umount2(c_target.as_ptr(), libc::MNT_DETACH);
        }
    }
}

fn mount_single(spec: &GuestBindMountSpec, rpc: Arc<HostRpcClient>) -> Result<FuseMount, String> {
    let target = spec.target.trim();
    if target.is_empty() || !target.starts_with('/') {
        return Err(format!("invalid guest bind mount target: {target}"));
    }

    // Idempotent remount: detach any previous mount on the same target first.
    detach_umount(target);
    fs::create_dir_all(target).map_err(|e| format!("mkdir {target} failed: {e}"))?;

    let raw_fd = unsafe { libc::open(c"/dev/fuse".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        return Err(format!(
            "open /dev/fuse failed: {}",
            io::Error::last_os_error()
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut flags: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;
    if spec.read_only {
        flags |= libc::MS_RDONLY;
    }

    let c_src = c"oskitfs";
    let c_target = CString::new(target).map_err(|e| e.to_string())?;
    let opts_with_allow = format!(
        "fd={},rootmode=40000,user_id=0,group_id=0,allow_other,max_read={FUSE_MAX_READ}",
        fd.as_raw_fd()
    );
    let opts_basic = format!(
        "fd={},rootmode=40000,user_id=0,group_id=0,max_read={FUSE_MAX_READ}",
        fd.as_raw_fd()
    );

    let mut mounted = false;
    let mut last_err = String::new();
    'attempt: for fstype in [c"fuse.oskitfs", c"fuse"] {
        for opts in [&opts_with_allow, &opts_basic] {
            let Ok(c_opts) = CString::new(opts.as_str()) else {
                continue;
            };
            let rc = unsafe {
                libc::mount(
                    c_src.as_ptr(),
                    c_target.as_ptr(),
                    fstype.as_ptr(),
                    flags,
                    c_opts.as_ptr().cast::<libc::c_void>(),
                )
            };
            if rc == 0 {
                mounted = true;
                break 'attempt;
            }
            last_err = io::Error::last_os_error().to_string();
        }
    }
    if !mounted {
        return Err(format!("mount fuse on {target} failed: {last_err}"));
    }

    let release_batcher = ReleaseBatcher::new(Arc::clone(&rpc));
    let session = Arc::new(FuseSession {
        fd,
        vol_id: spec.vol_id,
        read_only: spec.read_only,
        rpc,
        release_batcher,
        inodes: Mutex::new(InodeTable::new()),
        dirs: Mutex::new(HashMap::new()),
        stop: AtomicBool::new(false),
    });

    let mut _workers = Vec::with_capacity(FUSE_WORKERS);
    for idx in 0..FUSE_WORKERS {
        let sess = Arc::clone(&session);
        let handle = thread::Builder::new()
            .name(format!("oskit-fuse-{}-{idx}", spec.vol_id))
            .spawn(move || {
                let mut buf = vec![0u8; FUSE_READ_BUF_LEN];
                while !sess.stop.load(Ordering::Relaxed) {
                    let n = unsafe {
                        libc::read(
                            sess.fd.as_raw_fd(),
                            buf.as_mut_ptr().cast::<libc::c_void>(),
                            buf.len(),
                        )
                    };
                    if n < 0 {
                        let raw = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        if raw == libc::EINTR || raw == libc::EAGAIN {
                            continue;
                        }
                        if raw == libc::ENODEV || raw == libc::EBADF || raw == libc::EIO {
                            break;
                        }
                        continue;
                    }
                    if n == 0 {
                        break;
                    }
                    sess.handle_request(&buf[..n as usize]);
                }
            })
            .map_err(|e| format!("spawn fuse worker failed: {e}"))?;
        _workers.push(handle);
    }

    Ok(FuseMount {
        target: target.to_string(),
        session,
        _workers,
    })
}

pub fn mount_bind_mounts(
    specs: &[GuestBindMountSpec],
    rpc: &Arc<HostRpcClient>,
    active_mounts: &mut Vec<FuseMount>,
) -> (Vec<String>, Vec<String>) {
    let mut mounted = Vec::new();
    let mut warnings = Vec::new();
    for spec in specs {
        // Remove any prior active handle targeting the same mountpoint before remounting.
        active_mounts.retain(|m| m.target() != spec.target);
        match mount_single(spec, Arc::clone(rpc)) {
            Ok(handle) => {
                mounted.push(spec.target.clone());
                active_mounts.push(handle);
            }
            Err(err) => {
                warnings.push(format!("fuse bind mount {} failed: {err}", spec.target));
            }
        }
    }
    (mounted, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuse_kernel_abi_struct_sizes_match_linux_uapi() {
        assert_eq!(size_of::<FuseInHeader>(), 40);
        assert_eq!(size_of::<FuseOutHeader>(), 16);
        assert_eq!(size_of::<FuseInitIn>(), 16);
        assert_eq!(size_of::<FuseInitOut>(), 64);
        assert_eq!(size_of::<FuseAttr>(), 88);
        assert_eq!(size_of::<FuseEntryOut>(), 128);
        assert_eq!(size_of::<FuseAttrOut>(), 104);
        assert_eq!(size_of::<FuseSetattrIn>(), 88);
        assert_eq!(size_of::<FuseOpenIn>(), 8);
        assert_eq!(size_of::<FuseOpenOut>(), 16);
        assert_eq!(size_of::<FuseCreateIn>(), 16);
        assert_eq!(size_of::<FuseMkdirIn>(), 8);
        assert_eq!(size_of::<FuseRenameIn>(), 8);
        assert_eq!(size_of::<FuseRename2In>(), 16);
        assert_eq!(size_of::<FuseLinkIn>(), 8);
        assert_eq!(size_of::<FuseReadIn>(), 40);
        assert_eq!(size_of::<FuseWriteIn>(), 40);
        assert_eq!(size_of::<FuseWriteOut>(), 8);
        assert_eq!(size_of::<FuseFlushIn>(), 24);
        assert_eq!(size_of::<FuseReleaseIn>(), 24);
        assert_eq!(size_of::<FuseFsyncIn>(), 16);
        assert_eq!(size_of::<FuseDirent>(), 24);
        assert_eq!(size_of::<FuseKstatfs>(), 80);
        assert_eq!(size_of::<FuseForgetIn>(), 8);
        assert_eq!(size_of::<FuseBatchForgetIn>(), 8);
        assert_eq!(size_of::<FuseForgetOne>(), 16);
    }

    #[test]
    fn inode_table_handles_rename_subtree_and_forget() {
        let mut tbl = InodeTable::new();
        assert_eq!(tbl.path_of(FUSE_ROOT_ID).as_deref(), Some(""));
        let dir_ino = tbl.lookup_or_insert("dir_a", true);
        let file_ino = tbl.lookup_or_insert("dir_a/hello.txt", true);
        assert_ne!(dir_ino, file_ino);
        tbl.rename_path("dir_a", "dir_b");
        assert_eq!(tbl.path_of(dir_ino).as_deref(), Some("dir_b"));
        assert_eq!(tbl.path_of(file_ino).as_deref(), Some("dir_b/hello.txt"));
        tbl.forget(file_ino, 1);
        assert_eq!(tbl.path_of(file_ino), None);
        tbl.forget(FUSE_ROOT_ID, 100);
        assert_eq!(tbl.path_of(FUSE_ROOT_ID).as_deref(), Some(""));
    }

    #[test]
    fn dirent_wire_alignment_and_padding() {
        let mut buf = Vec::new();
        assert!(push_dirent(
            &mut buf,
            256,
            false,
            2,
            3,
            8,
            "a.txt",
            None
        ));
        assert_eq!(buf.len(), 32); // 24 + 5 -> aligned to 32
        let mut plus_buf = Vec::new();
        let entry = FuseEntryOut::default();
        assert!(push_dirent(
            &mut plus_buf,
            512,
            true,
            2,
            3,
            8,
            "a.txt",
            Some(&entry)
        ));
        assert_eq!(plus_buf.len(), 128 + 32);
    }
}
