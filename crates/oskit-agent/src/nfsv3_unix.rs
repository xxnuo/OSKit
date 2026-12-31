//! Pure-Rust loopback NFSv3 + MOUNTv3 server over ONC RPC v2 TCP Record Marking.
//!
//! Compiles on all Unix targets so Linux can run end-to-end protocol tests while
//! macOS guests mount host directories via `/sbin/mount_nfs` without any third-party
//! kernel extensions or macFUSE.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use oskit_proto::{
    DirEntryPlus, FileKind, FsyncReq, GetattrReq, LinkReq, LookupReq, MkdirReq, NodeTarget,
    Opcode, OpenReq, OpenResp, OpendirReq, OpendirResp, PathTarget, ReadReq, ReaddirPlusReq,
    ReaddirPlusResp, ReadlinkReq, ReadlinkResp, RenameReq, RmdirReq, SetattrReq, StatAttr,
    StatFsInfo, StatfsReq, SymlinkReq, UnlinkReq, WriteHeader, WriteReq, WriteResp,
    PROTO_O_CREAT, PROTO_O_EXCL, PROTO_O_RDONLY, PROTO_O_RDWR, PROTO_O_TRUNC, SETATTR_ATIME,
    SETATTR_MODE, SETATTR_MTIME, SETATTR_SIZE,
};

use crate::batch_release::ReleaseBatcher;
use crate::server::HostRpcClient;

// ONC RPC v2 constants (RFC 5531)
const RPC_MSG_CALL: u32 = 0;
const RPC_MSG_REPLY: u32 = 1;
const RPC_VERSION: u32 = 2;
const RPC_REPLY_ACCEPTED: u32 = 0;
const RPC_ACCEPT_SUCCESS: u32 = 0;
const RPC_ACCEPT_PROG_UNAVAIL: u32 = 1;
const RPC_ACCEPT_PROG_MISMATCH: u32 = 2;
const RPC_ACCEPT_PROC_UNAVAIL: u32 = 3;
const RPC_ACCEPT_GARBAGE_ARGS: u32 = 4;
const AUTH_NULL: u32 = 0;
const AUTH_SYS: u32 = 1;

const MAX_RPC_MESSAGE_LEN: usize = 4 * 1024 * 1024;
const RM_LAST_FRAGMENT: u32 = 0x8000_0000;

// MOUNTv3 constants (RFC 1813 Appendix I)
pub const MOUNT_PROGRAM: u32 = 100005;
pub const MOUNT_VERSION: u32 = 3;
const MOUNTPROC3_NULL: u32 = 0;
const MOUNTPROC3_MNT: u32 = 1;
const MOUNTPROC3_DUMP: u32 = 2;
const MOUNTPROC3_UMNT: u32 = 3;
const MOUNTPROC3_UMNTALL: u32 = 4;
const MOUNTPROC3_EXPORT: u32 = 5;

// NFSv3 constants (RFC 1813)
pub const NFS_PROGRAM: u32 = 100003;
pub const NFS_VERSION: u32 = 3;
const NFSPROC3_NULL: u32 = 0;
const NFSPROC3_GETATTR: u32 = 1;
const NFSPROC3_SETATTR: u32 = 2;
const NFSPROC3_LOOKUP: u32 = 3;
const NFSPROC3_ACCESS: u32 = 4;
const NFSPROC3_READLINK: u32 = 5;
const NFSPROC3_READ: u32 = 6;
const NFSPROC3_WRITE: u32 = 7;
const NFSPROC3_CREATE: u32 = 8;
const NFSPROC3_MKDIR: u32 = 9;
const NFSPROC3_SYMLINK: u32 = 10;
const NFSPROC3_REMOVE: u32 = 12;
const NFSPROC3_RMDIR: u32 = 13;
const NFSPROC3_RENAME: u32 = 14;
const NFSPROC3_LINK: u32 = 15;
const NFSPROC3_READDIR: u32 = 16;
const NFSPROC3_READDIRPLUS: u32 = 17;
const NFSPROC3_FSSTAT: u32 = 18;
const NFSPROC3_FSINFO: u32 = 19;
const NFSPROC3_PATHCONF: u32 = 20;
const NFSPROC3_COMMIT: u32 = 21;

// NFSv3 status codes
pub const NFS3_OK: u32 = 0;
pub const NFS3ERR_PERM: u32 = 1;
pub const NFS3ERR_NOENT: u32 = 2;
pub const NFS3ERR_IO: u32 = 5;
pub const NFS3ERR_ACCES: u32 = 13;
pub const NFS3ERR_EXIST: u32 = 17;
pub const NFS3ERR_XDEV: u32 = 18;
pub const NFS3ERR_NOTDIR: u32 = 20;
pub const NFS3ERR_ISDIR: u32 = 21;
pub const NFS3ERR_INVAL: u32 = 22;
pub const NFS3ERR_FBIG: u32 = 27;
pub const NFS3ERR_NOSPC: u32 = 28;
pub const NFS3ERR_ROFS: u32 = 30;
pub const NFS3ERR_NAMETOOLONG: u32 = 63;
pub const NFS3ERR_NOTEMPTY: u32 = 66;
pub const NFS3ERR_STALE: u32 = 70;
pub const NFS3ERR_NOTSUPP: u32 = 10004;

// NFSv3 file types
const NF3REG: u32 = 1;
const NF3DIR: u32 = 2;
const NF3BLK: u32 = 3;
const NF3CHR: u32 = 4;
const NF3LNK: u32 = 5;
const NF3SOCK: u32 = 6;
const NF3FIFO: u32 = 7;

// NFSv3 access bits
const ACCESS3_MODIFY: u32 = 0x0004;
const ACCESS3_EXTEND: u32 = 0x0008;
const ACCESS3_DELETE: u32 = 0x0010;

// NFSv3 write stability
const UNSTABLE: u32 = 0;
const FILE_SYNC: u32 = 2;

// NFSv3 create modes
const CREATE_UNCHECKED: u32 = 0;
const CREATE_GUARDED: u32 = 1;
const CREATE_EXCLUSIVE: u32 = 2;

// NFSv3 time set modes
const SET_TO_CLIENT_TIME: u32 = 2;
const SET_TO_SERVER_TIME: u32 = 1;

// NFSv3 fsinfo flags
const FSF3_LINK: u32 = 0x0001;
const FSF3_SYMLINK: u32 = 0x0002;
const FSF3_HOMOGENEOUS: u32 = 0x0008;
const FSF3_CANSETTIME: u32 = 0x0010;

const ROOT_FH_ID: u64 = 1;
const WRITE_VERF: [u8; 8] = *b"OSKITNFS";
const COOKIE_VERF: [u8; 8] = [0u8; 8];
const MAX_TRANSFER_SIZE: u32 = 65536;

// ============================================================================
// XDR Encoder / Decoder Helpers
// ============================================================================

struct XdrReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ()> {
        let end = self.pos.checked_add(n).ok_or(())?;
        if end > self.buf.len() {
            return Err(());
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn get_u32(&mut self) -> Result<u32, ()> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn get_u64(&mut self) -> Result<u64, ()> {
        let s = self.take(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn get_bool(&mut self) -> Result<bool, ()> {
        Ok(self.get_u32()? != 0)
    }

    fn get_fixed(&mut self, len: usize) -> Result<&'a [u8], ()> {
        let data = self.take(len)?;
        let pad = (4 - (len % 4)) % 4;
        if pad > 0 {
            let _ = self.take(pad)?;
        }
        Ok(data)
    }

    fn get_opaque(&mut self) -> Result<&'a [u8], ()> {
        let len = self.get_u32()? as usize;
        self.get_fixed(len)
    }

    fn get_string(&mut self) -> Result<&'a str, ()> {
        let bytes = self.get_opaque()?;
        std::str::from_utf8(bytes).map_err(|_| ())
    }

    fn get_fh(&mut self) -> Result<u64, ()> {
        let bytes = self.get_opaque()?;
        if bytes.len() != 8 {
            return Err(());
        }
        Ok(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn skip_auth(&mut self) -> Result<(), ()> {
        let _flavor = self.get_u32()?;
        let _body = self.get_opaque()?;
        Ok(())
    }

    fn get_diropargs(&mut self) -> Result<(u64, &'a str), ()> {
        let dir = self.get_fh()?;
        let name = self.get_string()?;
        Ok((dir, name))
    }

    fn get_sattr3(&mut self) -> Result<DecodedSattr3, ()> {
        let mode = if self.get_bool()? {
            Some(self.get_u32()?)
        } else {
            None
        };
        let uid = if self.get_bool()? {
            Some(self.get_u32()?)
        } else {
            None
        };
        let gid = if self.get_bool()? {
            Some(self.get_u32()?)
        } else {
            None
        };
        let size = if self.get_bool()? {
            Some(self.get_u64()?)
        } else {
            None
        };
        let atime = match self.get_u32()? {
            SET_TO_SERVER_TIME => Some(now_unix_sec()),
            SET_TO_CLIENT_TIME => {
                let sec = self.get_u32()? as i64;
                let _nsec = self.get_u32()?;
                Some(sec)
            }
            _ => None,
        };
        let mtime = match self.get_u32()? {
            SET_TO_SERVER_TIME => Some(now_unix_sec()),
            SET_TO_CLIENT_TIME => {
                let sec = self.get_u32()? as i64;
                let _nsec = self.get_u32()?;
                Some(sec)
            }
            _ => None,
        };
        Ok(DecodedSattr3 {
            mode,
            uid,
            gid,
            size,
            atime_sec: atime,
            mtime_sec: mtime,
        })
    }
}

struct XdrWriter {
    buf: Vec<u8>,
}

impl XdrWriter {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    fn put_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn put_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn put_bool(&mut self, v: bool) {
        self.put_u32(u32::from(v));
    }

    fn put_raw_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
        let pad = (4 - (bytes.len() % 4)) % 4;
        if pad > 0 {
            self.buf.resize(self.buf.len() + pad, 0);
        }
    }

    fn put_opaque(&mut self, bytes: &[u8]) {
        self.put_u32(bytes.len() as u32);
        self.put_raw_bytes(bytes);
    }

    fn put_string(&mut self, s: &str) {
        self.put_opaque(s.as_bytes());
    }

    fn put_fh(&mut self, fh_id: u64) {
        self.put_opaque(&fh_id.to_be_bytes());
    }

    fn put_post_op_fh(&mut self, fh_id: Option<u64>) {
        match fh_id {
            Some(id) => {
                self.put_bool(true);
                self.put_fh(id);
            }
            None => self.put_bool(false),
        }
    }

    fn put_fattr3(&mut self, attr: &StatAttr, fileid: u64, fsid: u64) {
        let ftype = match FileKind::from_mode(attr.mode) {
            Some(FileKind::Directory) => NF3DIR,
            Some(FileKind::Symlink) => NF3LNK,
            Some(FileKind::BlockDevice) => NF3BLK,
            Some(FileKind::CharDevice) => NF3CHR,
            Some(FileKind::Fifo) => NF3FIFO,
            Some(FileKind::Socket) => NF3SOCK,
            _ => NF3REG,
        };
        self.put_u32(ftype);
        self.put_u32(attr.mode & 0o7777);
        self.put_u32(attr.nlink.max(1));
        self.put_u32(attr.uid);
        self.put_u32(attr.gid);
        self.put_u64(attr.size);
        let used = if attr.blocks > 0 {
            attr.blocks.saturating_mul(512)
        } else {
            attr.size
        };
        self.put_u64(used);
        self.put_u32(attr.rdev >> 16);
        self.put_u32(attr.rdev & 0xFFFF);
        self.put_u64(fsid);
        self.put_u64(fileid);
        self.put_u32(attr.atime_sec.max(0) as u32);
        self.put_u32(attr.atime_nsec);
        self.put_u32(attr.mtime_sec.max(0) as u32);
        self.put_u32(attr.mtime_nsec);
        self.put_u32(attr.ctime_sec.max(0) as u32);
        self.put_u32(attr.ctime_nsec);
    }

    fn put_post_op_attr(&mut self, attr: Option<(&StatAttr, u64)>, fsid: u64) {
        match attr {
            Some((a, id)) => {
                self.put_bool(true);
                self.put_fattr3(a, id, fsid);
            }
            None => self.put_bool(false),
        }
    }

    fn put_wcc_data(&mut self, after: Option<(&StatAttr, u64)>, fsid: u64) {
        // pre_op_attr = false
        self.put_bool(false);
        self.put_post_op_attr(after, fsid);
    }

    fn put_reply_header(&mut self, xid: u32, accept_stat: u32) {
        self.put_u32(xid);
        self.put_u32(RPC_MSG_REPLY);
        self.put_u32(RPC_REPLY_ACCEPTED);
        self.put_u32(AUTH_NULL);
        self.put_u32(0);
        self.put_u32(accept_stat);
    }
}

#[derive(Default)]
struct DecodedSattr3 {
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    size: Option<u64>,
    atime_sec: Option<i64>,
    mtime_sec: Option<i64>,
}

impl DecodedSattr3 {
    fn to_valid_mask(&self) -> u32 {
        let mut valid = 0u32;
        if self.mode.is_some() {
            valid |= SETATTR_MODE;
        }
        if self.size.is_some() {
            valid |= SETATTR_SIZE;
        }
        if self.atime_sec.is_some() {
            valid |= SETATTR_ATIME;
        }
        if self.mtime_sec.is_some() {
            valid |= SETATTR_MTIME;
        }
        valid
    }
}

fn now_unix_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn errno_to_nfs3(errno: i32) -> u32 {
    match errno.abs() {
        0 => NFS3_OK,
        libc::EPERM => NFS3ERR_PERM,
        libc::ENOENT => NFS3ERR_NOENT,
        libc::EIO => NFS3ERR_IO,
        libc::EACCES => NFS3ERR_ACCES,
        libc::EEXIST => NFS3ERR_EXIST,
        libc::EXDEV => NFS3ERR_XDEV,
        libc::ENOTDIR => NFS3ERR_NOTDIR,
        libc::EISDIR => NFS3ERR_ISDIR,
        libc::EINVAL => NFS3ERR_INVAL,
        libc::EFBIG => NFS3ERR_FBIG,
        libc::ENOSPC => NFS3ERR_NOSPC,
        libc::EROFS => NFS3ERR_ROFS,
        libc::ENAMETOOLONG => NFS3ERR_NAMETOOLONG,
        39 | 66 => NFS3ERR_NOTEMPTY, // Linux (39) and BSD/macOS (66) ENOTEMPTY
        libc::ESTALE => NFS3ERR_STALE,
        libc::ENOSYS => NFS3ERR_NOTSUPP,
        _ => NFS3ERR_IO,
    }
}

fn join_rel(parent: &str, name: &str) -> Result<String, u32> {
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        return Err(NFS3ERR_INVAL);
    }
    if name == "." {
        return Ok(parent.to_string());
    }
    if name == ".." {
        return Ok(parent_rel(parent).to_string());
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

// ============================================================================
// FileHandle <-> Relative Path Bijection Table
// ============================================================================

struct HandleTable {
    next_id: u64,
    by_id: HashMap<u64, String>,
    by_path: HashMap<String, u64>,
}

impl HandleTable {
    fn new() -> Self {
        let mut by_id = HashMap::new();
        let mut by_path = HashMap::new();
        by_id.insert(ROOT_FH_ID, String::new());
        by_path.insert(String::new(), ROOT_FH_ID);
        Self {
            next_id: ROOT_FH_ID + 1,
            by_id,
            by_path,
        }
    }

    fn path_of(&self, fh: u64) -> Option<String> {
        self.by_id.get(&fh).cloned()
    }

    fn get_or_insert(&mut self, rel: &str) -> u64 {
        if let Some(&id) = self.by_path.get(rel) {
            return id;
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.by_path.insert(rel.to_string(), id);
        self.by_id.insert(id, rel.to_string());
        id
    }

    fn unlink_path(&mut self, rel: &str) {
        if rel.is_empty() {
            return;
        }
        let prefix = format!("{rel}/");
        let stale: Vec<(String, u64)> = self
            .by_path
            .iter()
            .filter(|(k, _)| k.as_str() == rel || k.starts_with(&prefix))
            .map(|(k, &v)| (k.clone(), v))
            .collect();
        for (k, id) in stale {
            self.by_path.remove(&k);
            self.by_id.remove(&id);
        }
    }

    fn rename_path(&mut self, old_rel: &str, new_rel: &str) {
        if old_rel.is_empty() || new_rel.is_empty() {
            return;
        }
        // Detach overwritten destination entry.
        self.unlink_path(new_rel);

        let old_prefix = format!("{old_rel}/");
        let new_prefix = format!("{new_rel}/");
        let moved: Vec<(String, u64)> = self
            .by_path
            .iter()
            .filter(|(k, _)| k.as_str() == old_rel || k.starts_with(&old_prefix))
            .map(|(k, &v)| (k.clone(), v))
            .collect();
        for (old_k, id) in moved {
            self.by_path.remove(&old_k);
            let new_k = if old_k == old_rel {
                new_rel.to_string()
            } else {
                format!("{new_prefix}{}", &old_k[old_prefix.len()..])
            };
            self.by_path.insert(new_k.clone(), id);
            self.by_id.insert(id, new_k);
        }
    }
}

// ============================================================================
// Core NFSv3 + MOUNTv3 Protocol State Machine
// ============================================================================

struct NfsState {
    vol_id: u32,
    fsid: u64,
    read_only: bool,
    rpc: Arc<HostRpcClient>,
    release_batcher: ReleaseBatcher,
    handles: Mutex<HandleTable>,
}

impl NfsState {
    fn new(vol_id: u32, read_only: bool, rpc: Arc<HostRpcClient>) -> Self {
        let release_batcher = ReleaseBatcher::new(Arc::clone(&rpc));
        Self {
            vol_id,
            fsid: (vol_id as u64).saturating_add(1),
            read_only,
            rpc,
            release_batcher,
            handles: Mutex::new(HandleTable::new()),
        }
    }

    fn fh_path(&self, fh: u64) -> Result<String, u32> {
        self.handles
            .lock()
            .map_err(|_| NFS3ERR_IO)?
            .path_of(fh)
            .ok_or(NFS3ERR_STALE)
    }

    fn ensure_fh(&self, rel: &str) -> Result<u64, u32> {
        Ok(self
            .handles
            .lock()
            .map_err(|_| NFS3ERR_IO)?
            .get_or_insert(rel))
    }

    fn getattr_rel(&self, rel: &str) -> Result<StatAttr, u32> {
        let payload = GetattrReq {
            target: NodeTarget::Path(PathTarget::new(self.vol_id, rel)),
        }
        .encode()
        .map_err(|_| NFS3ERR_INVAL)?;
        let raw = self.rpc.call(Opcode::Getattr, &payload).map_err(errno_to_nfs3)?;
        StatAttr::decode(&raw).map_err(|_| NFS3ERR_IO)
    }

    fn lookup_rel(&self, rel: &str) -> Result<StatAttr, u32> {
        let payload = LookupReq::new(self.vol_id, rel)
            .encode()
            .map_err(|_| NFS3ERR_INVAL)?;
        let raw = self.rpc.call(Opcode::Lookup, &payload).map_err(errno_to_nfs3)?;
        StatAttr::decode(&raw).map_err(|_| NFS3ERR_IO)
    }

    fn apply_setattr(&self, rel: &str, sattr: &DecodedSattr3) -> Result<StatAttr, u32> {
        let valid = sattr.to_valid_mask();
        if valid == 0 {
            return self.getattr_rel(rel);
        }
        let payload = SetattrReq {
            target: NodeTarget::Path(PathTarget::new(self.vol_id, rel)),
            valid,
            mode: sattr.mode.unwrap_or(0),
            uid: sattr.uid.unwrap_or(0),
            gid: sattr.gid.unwrap_or(0),
            size: sattr.size.unwrap_or(0),
            atime_sec: sattr.atime_sec.unwrap_or(0),
            atime_nsec: 0,
            mtime_sec: sattr.mtime_sec.unwrap_or(0),
            mtime_nsec: 0,
            crtime_sec: 0,
            crtime_nsec: 0,
            flags: 0,
        }
        .encode()
        .map_err(|_| NFS3ERR_INVAL)?;
        let raw = self.rpc.call(Opcode::Setattr, &payload).map_err(errno_to_nfs3)?;
        StatAttr::decode(&raw).map_err(|_| NFS3ERR_IO)
    }

    fn statfs(&self) -> Result<StatFsInfo, u32> {
        let payload = StatfsReq {
            vol_id: self.vol_id,
        }
        .encode();
        let raw = self.rpc.call(Opcode::Statfs, &payload).map_err(errno_to_nfs3)?;
        StatFsInfo::decode(&raw).map_err(|_| NFS3ERR_IO)
    }

    fn list_dir_all(&self, rel: &str) -> Result<Vec<DirEntryPlus>, u32> {
        let payload = OpendirReq::new(self.vol_id, rel)
            .encode()
            .map_err(|_| NFS3ERR_INVAL)?;
        let raw = self.rpc.call(Opcode::Opendir, &payload).map_err(errno_to_nfs3)?;
        let (dh, initial_opt) = OpendirResp::decode_ext(&raw).map_err(|_| NFS3ERR_IO)?;
        let mut entries = Vec::new();
        let mut next_cookie = 0u64;
        let mut eof = false;
        if let Some(init) = initial_opt {
            if let Some(last) = init.entries.last() {
                next_cookie = last.off;
            }
            eof = init.eof;
            entries.extend(init.entries);
        }
        while !eof {
            let req = ReaddirPlusReq {
                vol_id: self.vol_id,
                dh,
                offset: next_cookie,
                max_bytes: 256 * 1024,
            }
            .encode();
            let page_raw = match self.rpc.call(Opcode::Readdirplus, &req) {
                Ok(b) => b,
                Err(e) => {
                    let _ = self.release_dir(dh);
                    return Err(errno_to_nfs3(e));
                }
            };
            let page = match ReaddirPlusResp::decode(&page_raw) {
                Ok(p) => p,
                Err(_) => {
                    let _ = self.release_dir(dh);
                    return Err(NFS3ERR_IO);
                }
            };
            if let Some(last) = page.entries.last() {
                next_cookie = last.off;
            }
            let empty = page.entries.is_empty();
            entries.extend(page.entries);
            if page.eof || empty {
                eof = true;
            }
        }
        let _ = self.release_dir(dh);
        entries.retain(|e| e.name != "." && e.name != "..");
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn release_dir(&self, dh: u64) -> Result<(), u32> {
        self.release_batcher.enqueue(self.vol_id, dh);
        Ok(())
    }

    fn release_file(&self, fh: u64) {
        self.release_batcher.enqueue(self.vol_id, fh);
    }

    fn dispatch_rpc(&self, msg: &[u8]) -> Option<Vec<u8>> {
        let mut r = XdrReader::new(msg);
        let xid = r.get_u32().ok()?;
        let msg_type = r.get_u32().ok()?;
        if msg_type != RPC_MSG_CALL {
            return None;
        }
        let mut w = XdrWriter::new();
        let rpcvers = r.get_u32().ok()?;
        if rpcvers != RPC_VERSION {
            w.put_u32(xid);
            w.put_u32(RPC_MSG_REPLY);
            w.put_u32(1); // MSG_DENIED
            w.put_u32(0); // RPC_MISMATCH
            w.put_u32(RPC_VERSION);
            w.put_u32(RPC_VERSION);
            return Some(w.buf);
        }
        let prog = r.get_u32().ok()?;
        let vers = r.get_u32().ok()?;
        let proc_num = r.get_u32().ok()?;
        if r.skip_auth().is_err() || r.skip_auth().is_err() {
            w.put_reply_header(xid, RPC_ACCEPT_GARBAGE_ARGS);
            return Some(w.buf);
        }

        match prog {
            MOUNT_PROGRAM => {
                if vers != MOUNT_VERSION {
                    w.put_reply_header(xid, RPC_ACCEPT_PROG_MISMATCH);
                    w.put_u32(MOUNT_VERSION);
                    w.put_u32(MOUNT_VERSION);
                    return Some(w.buf);
                }
                self.dispatch_mount(xid, proc_num, &mut r, &mut w);
            }
            NFS_PROGRAM => {
                if vers != NFS_VERSION {
                    w.put_reply_header(xid, RPC_ACCEPT_PROG_MISMATCH);
                    w.put_u32(NFS_VERSION);
                    w.put_u32(NFS_VERSION);
                    return Some(w.buf);
                }
                self.dispatch_nfs(xid, proc_num, &mut r, &mut w);
            }
            _ => {
                w.put_reply_header(xid, RPC_ACCEPT_PROG_UNAVAIL);
            }
        }
        Some(w.buf)
    }

    fn dispatch_mount(&self, xid: u32, proc_num: u32, r: &mut XdrReader<'_>, w: &mut XdrWriter) {
        match proc_num {
            MOUNTPROC3_NULL | MOUNTPROC3_UMNT | MOUNTPROC3_UMNTALL => {
                if proc_num == MOUNTPROC3_UMNT {
                    let _ = r.get_string();
                }
                w.put_reply_header(xid, RPC_ACCEPT_SUCCESS);
            }
            MOUNTPROC3_MNT => {
                let Ok(_dirpath) = r.get_string() else {
                    w.put_reply_header(xid, RPC_ACCEPT_GARBAGE_ARGS);
                    return;
                };
                w.put_reply_header(xid, RPC_ACCEPT_SUCCESS);
                w.put_u32(NFS3_OK);
                w.put_fh(ROOT_FH_ID);
                // Advertise AUTH_SYS and AUTH_NULL.
                w.put_u32(2);
                w.put_u32(AUTH_SYS);
                w.put_u32(AUTH_NULL);
            }
            MOUNTPROC3_DUMP => {
                w.put_reply_header(xid, RPC_ACCEPT_SUCCESS);
                w.put_bool(false);
            }
            MOUNTPROC3_EXPORT => {
                w.put_reply_header(xid, RPC_ACCEPT_SUCCESS);
                w.put_bool(true);
                w.put_string("/");
                w.put_bool(false); // empty groups list
                w.put_bool(false); // no next export
            }
            _ => {
                w.put_reply_header(xid, RPC_ACCEPT_PROC_UNAVAIL);
            }
        }
    }

    fn dispatch_nfs(&self, xid: u32, proc_num: u32, r: &mut XdrReader<'_>, w: &mut XdrWriter) {
        w.put_reply_header(xid, RPC_ACCEPT_SUCCESS);
        let ok = match proc_num {
            NFSPROC3_NULL => Ok(()),
            NFSPROC3_GETATTR => self.op_getattr(r, w),
            NFSPROC3_SETATTR => self.op_setattr(r, w),
            NFSPROC3_LOOKUP => self.op_lookup(r, w),
            NFSPROC3_ACCESS => self.op_access(r, w),
            NFSPROC3_READLINK => self.op_readlink(r, w),
            NFSPROC3_READ => self.op_read(r, w),
            NFSPROC3_WRITE => self.op_write(r, w),
            NFSPROC3_CREATE => self.op_create(r, w),
            NFSPROC3_MKDIR => self.op_mkdir(r, w),
            NFSPROC3_SYMLINK => self.op_symlink(r, w),
            NFSPROC3_REMOVE => self.op_remove(r, w, false),
            NFSPROC3_RMDIR => self.op_remove(r, w, true),
            NFSPROC3_RENAME => self.op_rename(r, w),
            NFSPROC3_LINK => self.op_link(r, w),
            NFSPROC3_READDIR => self.op_readdir(r, w, false),
            NFSPROC3_READDIRPLUS => self.op_readdir(r, w, true),
            NFSPROC3_FSSTAT => self.op_fsstat(r, w),
            NFSPROC3_FSINFO => self.op_fsinfo(r, w),
            NFSPROC3_PATHCONF => self.op_pathconf(r, w),
            NFSPROC3_COMMIT => self.op_commit(r, w),
            11 /* MKNOD */ => {
                w.put_u32(NFS3ERR_NOTSUPP);
                w.put_post_op_fh(None);
                w.put_post_op_attr(None, self.fsid);
                w.put_wcc_data(None, self.fsid);
                Ok(())
            }
            _ => {
                w.buf.clear();
                w.put_reply_header(xid, RPC_ACCEPT_PROC_UNAVAIL);
                Ok(())
            }
        };
        if ok.is_err() {
            w.buf.clear();
            w.put_reply_header(xid, RPC_ACCEPT_GARBAGE_ARGS);
        }
    }

    fn op_getattr(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let fh = r.get_fh()?;
        let res = self.fh_path(fh).and_then(|rel| self.getattr_rel(&rel));
        match res {
            Ok(attr) => {
                w.put_u32(NFS3_OK);
                w.put_fattr3(&attr, fh, self.fsid);
            }
            Err(status) => w.put_u32(status),
        }
        Ok(())
    }

    fn op_setattr(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let fh = r.get_fh()?;
        let sattr = r.get_sattr3()?;
        if r.get_bool()? {
            let _ctime_sec = r.get_u32()?;
            let _ctime_nsec = r.get_u32()?;
        }
        if self.read_only {
            w.put_u32(NFS3ERR_ROFS);
            w.put_wcc_data(None, self.fsid);
            return Ok(());
        }
        let res = self
            .fh_path(fh)
            .and_then(|rel| self.apply_setattr(&rel, &sattr));
        match res {
            Ok(attr) => {
                w.put_u32(NFS3_OK);
                w.put_wcc_data(Some((&attr, fh)), self.fsid);
            }
            Err(status) => {
                w.put_u32(status);
                w.put_wcc_data(None, self.fsid);
            }
        }
        Ok(())
    }

    fn op_lookup(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let (dir_fh, name) = r.get_diropargs()?;
        let dir_rel = match self.fh_path(dir_fh) {
            Ok(p) => p,
            Err(st) => {
                w.put_u32(st);
                w.put_post_op_attr(None, self.fsid);
                return Ok(());
            }
        };
        let dir_attr = self.getattr_rel(&dir_rel).ok();
        let target_rel = match join_rel(&dir_rel, name) {
            Ok(p) => p,
            Err(st) => {
                w.put_u32(st);
                w.put_post_op_attr(dir_attr.as_ref().map(|a| (a, dir_fh)), self.fsid);
                return Ok(());
            }
        };
        match self.lookup_rel(&target_rel).and_then(|a| Ok((self.ensure_fh(&target_rel)?, a))) {
            Ok((obj_fh, attr)) => {
                w.put_u32(NFS3_OK);
                w.put_fh(obj_fh);
                w.put_post_op_attr(Some((&attr, obj_fh)), self.fsid);
                w.put_post_op_attr(dir_attr.as_ref().map(|a| (a, dir_fh)), self.fsid);
            }
            Err(st) => {
                w.put_u32(st);
                w.put_post_op_attr(dir_attr.as_ref().map(|a| (a, dir_fh)), self.fsid);
            }
        }
        Ok(())
    }

    fn op_access(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let fh = r.get_fh()?;
        let mut req_access = r.get_u32()?;
        let res = self.fh_path(fh).and_then(|rel| self.getattr_rel(&rel));
        match res {
            Ok(attr) => {
                if self.read_only {
                    req_access &= !(ACCESS3_MODIFY | ACCESS3_EXTEND | ACCESS3_DELETE);
                }
                w.put_u32(NFS3_OK);
                w.put_post_op_attr(Some((&attr, fh)), self.fsid);
                w.put_u32(req_access);
            }
            Err(st) => {
                w.put_u32(st);
                w.put_post_op_attr(None, self.fsid);
            }
        }
        Ok(())
    }

    fn op_readlink(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let fh = r.get_fh()?;
        let res = self.fh_path(fh).and_then(|rel| {
            let attr = self.getattr_rel(&rel).ok();
            let req = ReadlinkReq::new(self.vol_id, &rel)
                .encode()
                .map_err(|_| NFS3ERR_INVAL)?;
            let raw = self.rpc.call(Opcode::Readlink, &req).map_err(errno_to_nfs3)?;
            let resp = ReadlinkResp::decode(&raw).map_err(|_| NFS3ERR_IO)?;
            Ok((attr, resp.target))
        });
        match res {
            Ok((attr, target)) => {
                w.put_u32(NFS3_OK);
                w.put_post_op_attr(attr.as_ref().map(|a| (a, fh)), self.fsid);
                w.put_string(&target);
            }
            Err(st) => {
                w.put_u32(st);
                w.put_post_op_attr(None, self.fsid);
            }
        }
        Ok(())
    }

    fn op_read(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let fh = r.get_fh()?;
        let offset = r.get_u64()?;
        let count = r.get_u32()?;
        let res = self.fh_path(fh).and_then(|rel| {
            let open_req = OpenReq {
                vol_id: self.vol_id,
                rel_path: rel,
                flags: PROTO_O_RDONLY,
                mode: 0o644,
            }
            .encode()
            .map_err(|_| NFS3ERR_INVAL)?;
            let open_raw = self.rpc.call(Opcode::Open, &open_req).map_err(errno_to_nfs3)?;
            let opened = OpenResp::decode(&open_raw).map_err(|_| NFS3ERR_IO)?;
            let read_req = ReadReq {
                vol_id: self.vol_id,
                fh: opened.fh,
                offset,
                size: count.min(MAX_TRANSFER_SIZE * 4),
            }
            .encode();
            let data = self.rpc.call(Opcode::Read, &read_req).map_err(errno_to_nfs3);
            self.release_file(opened.fh);
            let data = data?;
            let eof = offset.saturating_add(data.len() as u64) >= opened.attr.size
                || data.len() < count as usize;
            Ok((opened.attr, data, eof))
        });
        match res {
            Ok((attr, data, eof)) => {
                w.put_u32(NFS3_OK);
                w.put_post_op_attr(Some((&attr, fh)), self.fsid);
                w.put_u32(data.len() as u32);
                w.put_bool(eof);
                w.put_opaque(&data);
            }
            Err(st) => {
                w.put_u32(st);
                w.put_post_op_attr(None, self.fsid);
            }
        }
        Ok(())
    }

    fn op_write(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let fh = r.get_fh()?;
        let offset = r.get_u64()?;
        let _count = r.get_u32()?;
        let stable = r.get_u32()?;
        let data = r.get_opaque()?;
        if self.read_only {
            w.put_u32(NFS3ERR_ROFS);
            w.put_wcc_data(None, self.fsid);
            return Ok(());
        }
        let res = self.fh_path(fh).and_then(|rel| {
            let open_req = OpenReq {
                vol_id: self.vol_id,
                rel_path: rel.clone(),
                flags: PROTO_O_RDWR,
                mode: 0o644,
            }
            .encode()
            .map_err(|_| NFS3ERR_INVAL)?;
            let open_raw = self.rpc.call(Opcode::Open, &open_req).map_err(errno_to_nfs3)?;
            let opened = OpenResp::decode(&open_raw).map_err(|_| NFS3ERR_IO)?;
            let write_req = WriteReq {
                header: WriteHeader {
                    vol_id: self.vol_id,
                    fh: opened.fh,
                    offset,
                    write_flags: 0,
                },
                data: data.to_vec(),
            }
            .encode()
            .map_err(|_| NFS3ERR_INVAL)?;
            let wr = self.rpc.call(Opcode::Write, &write_req).map_err(errno_to_nfs3);
            let written = match wr {
                Ok(raw) => WriteResp::decode(&raw).map_err(|_| NFS3ERR_IO)?.written,
                Err(st) => {
                    self.release_file(opened.fh);
                    return Err(st);
                }
            };
            if stable != UNSTABLE {
                let fsync_req = FsyncReq {
                    vol_id: self.vol_id,
                    fh: opened.fh,
                    datasync: stable == 1,
                }
                .encode();
                let _ = self.rpc.call(Opcode::Fsync, &fsync_req);
            }
            self.release_file(opened.fh);
            let after = self.getattr_rel(&rel).ok();
            Ok((after, written))
        });
        match res {
            Ok((after, written)) => {
                w.put_u32(NFS3_OK);
                w.put_wcc_data(after.as_ref().map(|a| (a, fh)), self.fsid);
                w.put_u32(written);
                w.put_u32(FILE_SYNC);
                w.put_raw_bytes(&WRITE_VERF);
            }
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(None, self.fsid);
            }
        }
        Ok(())
    }

    fn op_create(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let (dir_fh, name) = r.get_diropargs()?;
        let how = r.get_u32()?;
        let sattr = match how {
            CREATE_UNCHECKED | CREATE_GUARDED => r.get_sattr3()?,
            CREATE_EXCLUSIVE => {
                let _verf = r.get_fixed(8)?;
                DecodedSattr3::default()
            }
            _ => return Err(()),
        };
        if self.read_only {
            w.put_u32(NFS3ERR_ROFS);
            w.put_wcc_data(None, self.fsid);
            return Ok(());
        }
        let dir_rel = match self.fh_path(dir_fh) {
            Ok(p) => p,
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(None, self.fsid);
                return Ok(());
            }
        };
        let target_rel = match join_rel(&dir_rel, name) {
            Ok(p) => p,
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(None, self.fsid);
                return Ok(());
            }
        };
        let mut flags = PROTO_O_RDWR | PROTO_O_CREAT;
        if how == CREATE_GUARDED || how == CREATE_EXCLUSIVE {
            flags |= PROTO_O_EXCL;
        }
        if sattr.size == Some(0) {
            flags |= PROTO_O_TRUNC;
        }
        let mode = sattr.mode.unwrap_or(0o644) & 0o7777;
        let open_req = OpenReq {
            vol_id: self.vol_id,
            rel_path: target_rel.clone(),
            flags,
            mode: if mode == 0 { 0o644 } else { mode },
        };
        let res = open_req
            .encode()
            .map_err(|_| NFS3ERR_INVAL)
            .and_then(|p| self.rpc.call(Opcode::Open, &p).map_err(errno_to_nfs3))
            .and_then(|raw| OpenResp::decode(&raw).map_err(|_| NFS3ERR_IO))
            .and_then(|opened| {
                self.release_file(opened.fh);
                let attr = if sattr.to_valid_mask() != 0 {
                    self.apply_setattr(&target_rel, &sattr).unwrap_or(opened.attr)
                } else {
                    opened.attr
                };
                let obj_fh = self.ensure_fh(&target_rel)?;
                Ok((obj_fh, attr))
            });
        let dir_after = self.getattr_rel(&dir_rel).ok();
        match res {
            Ok((obj_fh, attr)) => {
                w.put_u32(NFS3_OK);
                w.put_post_op_fh(Some(obj_fh));
                w.put_post_op_attr(Some((&attr, obj_fh)), self.fsid);
                w.put_wcc_data(dir_after.as_ref().map(|a| (a, dir_fh)), self.fsid);
            }
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(dir_after.as_ref().map(|a| (a, dir_fh)), self.fsid);
            }
        }
        Ok(())
    }

    fn op_mkdir(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let (dir_fh, name) = r.get_diropargs()?;
        let sattr = r.get_sattr3()?;
        if self.read_only {
            w.put_u32(NFS3ERR_ROFS);
            w.put_wcc_data(None, self.fsid);
            return Ok(());
        }
        let dir_rel = match self.fh_path(dir_fh) {
            Ok(p) => p,
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(None, self.fsid);
                return Ok(());
            }
        };
        let target_rel = match join_rel(&dir_rel, name) {
            Ok(p) => p,
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(None, self.fsid);
                return Ok(());
            }
        };
        let mode = sattr.mode.unwrap_or(0o755) & 0o7777;
        let res = MkdirReq {
            vol_id: self.vol_id,
            rel_path: target_rel.clone(),
            mode: if mode == 0 { 0o755 } else { mode },
            umask: 0,
        }
        .encode()
        .map_err(|_| NFS3ERR_INVAL)
        .and_then(|p| self.rpc.call(Opcode::Mkdir, &p).map_err(errno_to_nfs3))
        .and_then(|raw| StatAttr::decode(&raw).map_err(|_| NFS3ERR_IO))
        .and_then(|attr| Ok((self.ensure_fh(&target_rel)?, attr)));
        let dir_after = self.getattr_rel(&dir_rel).ok();
        match res {
            Ok((obj_fh, attr)) => {
                w.put_u32(NFS3_OK);
                w.put_post_op_fh(Some(obj_fh));
                w.put_post_op_attr(Some((&attr, obj_fh)), self.fsid);
                w.put_wcc_data(dir_after.as_ref().map(|a| (a, dir_fh)), self.fsid);
            }
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(dir_after.as_ref().map(|a| (a, dir_fh)), self.fsid);
            }
        }
        Ok(())
    }

    fn op_symlink(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let (dir_fh, name) = r.get_diropargs()?;
        let _sattr = r.get_sattr3()?;
        let target_path = r.get_string()?;
        if self.read_only {
            w.put_u32(NFS3ERR_ROFS);
            w.put_wcc_data(None, self.fsid);
            return Ok(());
        }
        let dir_rel = match self.fh_path(dir_fh) {
            Ok(p) => p,
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(None, self.fsid);
                return Ok(());
            }
        };
        let link_rel = match join_rel(&dir_rel, name) {
            Ok(p) => p,
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(None, self.fsid);
                return Ok(());
            }
        };
        let res = SymlinkReq {
            vol_id: self.vol_id,
            link_path: link_rel.clone(),
            target: target_path.to_string(),
        }
        .encode()
        .map_err(|_| NFS3ERR_INVAL)
        .and_then(|p| self.rpc.call(Opcode::Symlink, &p).map_err(errno_to_nfs3))
        .and_then(|raw| StatAttr::decode(&raw).map_err(|_| NFS3ERR_IO))
        .and_then(|attr| Ok((self.ensure_fh(&link_rel)?, attr)));
        let dir_after = self.getattr_rel(&dir_rel).ok();
        match res {
            Ok((obj_fh, attr)) => {
                w.put_u32(NFS3_OK);
                w.put_post_op_fh(Some(obj_fh));
                w.put_post_op_attr(Some((&attr, obj_fh)), self.fsid);
                w.put_wcc_data(dir_after.as_ref().map(|a| (a, dir_fh)), self.fsid);
            }
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(dir_after.as_ref().map(|a| (a, dir_fh)), self.fsid);
            }
        }
        Ok(())
    }

    fn op_remove(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter, is_dir: bool) -> Result<(), ()> {
        let (dir_fh, name) = r.get_diropargs()?;
        if self.read_only {
            w.put_u32(NFS3ERR_ROFS);
            w.put_wcc_data(None, self.fsid);
            return Ok(());
        }
        self.release_batcher.flush_sync();
        let dir_rel = match self.fh_path(dir_fh) {
            Ok(p) => p,
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(None, self.fsid);
                return Ok(());
            }
        };
        let target_rel = match join_rel(&dir_rel, name) {
            Ok(p) => p,
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(None, self.fsid);
                return Ok(());
            }
        };
        let res = if is_dir {
            RmdirReq::new(self.vol_id, &target_rel)
                .encode()
                .map_err(|_| NFS3ERR_INVAL)
                .and_then(|p| self.rpc.call(Opcode::Rmdir, &p).map_err(errno_to_nfs3))
        } else {
            UnlinkReq::new(self.vol_id, &target_rel)
                .encode()
                .map_err(|_| NFS3ERR_INVAL)
                .and_then(|p| self.rpc.call(Opcode::Unlink, &p).map_err(errno_to_nfs3))
        };
        let dir_after = self.getattr_rel(&dir_rel).ok();
        match res {
            Ok(_) => {
                if let Ok(mut tbl) = self.handles.lock() {
                    tbl.unlink_path(&target_rel);
                }
                w.put_u32(NFS3_OK);
                w.put_wcc_data(dir_after.as_ref().map(|a| (a, dir_fh)), self.fsid);
            }
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(dir_after.as_ref().map(|a| (a, dir_fh)), self.fsid);
            }
        }
        Ok(())
    }

    fn op_rename(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let (from_dir_fh, from_name) = r.get_diropargs()?;
        let (to_dir_fh, to_name) = r.get_diropargs()?;
        if self.read_only {
            w.put_u32(NFS3ERR_ROFS);
            w.put_wcc_data(None, self.fsid);
            w.put_wcc_data(None, self.fsid);
            return Ok(());
        }
        self.release_batcher.flush_sync();
        let from_dir = match self.fh_path(from_dir_fh) {
            Ok(p) => p,
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(None, self.fsid);
                w.put_wcc_data(None, self.fsid);
                return Ok(());
            }
        };
        let to_dir = match self.fh_path(to_dir_fh) {
            Ok(p) => p,
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(None, self.fsid);
                w.put_wcc_data(None, self.fsid);
                return Ok(());
            }
        };
        let (Ok(old_path), Ok(new_path)) = (join_rel(&from_dir, from_name), join_rel(&to_dir, to_name)) else {
            w.put_u32(NFS3ERR_INVAL);
            w.put_wcc_data(None, self.fsid);
            w.put_wcc_data(None, self.fsid);
            return Ok(());
        };
        let res = RenameReq {
            vol_id: self.vol_id,
            old_path: old_path.clone(),
            new_path: new_path.clone(),
            flags: 0,
        }
        .encode()
        .map_err(|_| NFS3ERR_INVAL)
        .and_then(|p| self.rpc.call(Opcode::Rename, &p).map_err(errno_to_nfs3));
        let from_after = self.getattr_rel(&from_dir).ok();
        let to_after = self.getattr_rel(&to_dir).ok();
        match res {
            Ok(_) => {
                if let Ok(mut tbl) = self.handles.lock() {
                    tbl.rename_path(&old_path, &new_path);
                }
                w.put_u32(NFS3_OK);
                w.put_wcc_data(from_after.as_ref().map(|a| (a, from_dir_fh)), self.fsid);
                w.put_wcc_data(to_after.as_ref().map(|a| (a, to_dir_fh)), self.fsid);
            }
            Err(st) => {
                w.put_u32(st);
                w.put_wcc_data(from_after.as_ref().map(|a| (a, from_dir_fh)), self.fsid);
                w.put_wcc_data(to_after.as_ref().map(|a| (a, to_dir_fh)), self.fsid);
            }
        }
        Ok(())
    }

    fn op_link(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let file_fh = r.get_fh()?;
        let (dir_fh, name) = r.get_diropargs()?;
        if self.read_only {
            w.put_u32(NFS3ERR_ROFS);
            w.put_post_op_attr(None, self.fsid);
            w.put_wcc_data(None, self.fsid);
            return Ok(());
        }
        let res = (|| -> Result<StatAttr, u32> {
            let existing = self.fh_path(file_fh)?;
            let dir_rel = self.fh_path(dir_fh)?;
            let new_path = join_rel(&dir_rel, name)?;
            let req = LinkReq {
                vol_id: self.vol_id,
                existing_path: existing,
                new_path,
            }
            .encode()
            .map_err(|_| NFS3ERR_INVAL)?;
            let raw = self.rpc.call(Opcode::Link, &req).map_err(errno_to_nfs3)?;
            StatAttr::decode(&raw).map_err(|_| NFS3ERR_IO)
        })();
        let dir_after = self.fh_path(dir_fh).ok().and_then(|d| self.getattr_rel(&d).ok());
        match res {
            Ok(attr) => {
                w.put_u32(NFS3_OK);
                w.put_post_op_attr(Some((&attr, file_fh)), self.fsid);
                w.put_wcc_data(dir_after.as_ref().map(|a| (a, dir_fh)), self.fsid);
            }
            Err(st) => {
                w.put_u32(st);
                w.put_post_op_attr(None, self.fsid);
                w.put_wcc_data(dir_after.as_ref().map(|a| (a, dir_fh)), self.fsid);
            }
        }
        Ok(())
    }

    fn op_readdir(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter, plus: bool) -> Result<(), ()> {
        let dir_fh = r.get_fh()?;
        let cookie = r.get_u64()?;
        let _cookieverf = r.get_fixed(8)?;
        let maxcount = if plus {
            let _dircount = r.get_u32()?;
            r.get_u32()?
        } else {
            r.get_u32()?
        } as usize;

        let dir_rel = match self.fh_path(dir_fh) {
            Ok(p) => p,
            Err(st) => {
                w.put_u32(st);
                w.put_post_op_attr(None, self.fsid);
                return Ok(());
            }
        };
        let dir_attr = self.getattr_rel(&dir_rel).ok();
        let parent_rel_s = parent_rel(&dir_rel).to_string();
        let parent_fh = self.ensure_fh(&parent_rel_s).unwrap_or(ROOT_FH_ID);
        let parent_attr = if dir_fh == ROOT_FH_ID {
            dir_attr
        } else {
            self.getattr_rel(&parent_rel_s).ok()
        };

        let entries = match self.list_dir_all(&dir_rel) {
            Ok(e) => e,
            Err(st) => {
                w.put_u32(st);
                w.put_post_op_attr(dir_attr.as_ref().map(|a| (a, dir_fh)), self.fsid);
                return Ok(());
            }
        };

        struct SynthEntry {
            name: String,
            cookie: u64,
            fh: u64,
            attr: Option<StatAttr>,
        }
        let mut all = Vec::with_capacity(entries.len() + 2);
        all.push(SynthEntry {
            name: ".".to_string(),
            cookie: 1,
            fh: dir_fh,
            attr: dir_attr,
        });
        all.push(SynthEntry {
            name: "..".to_string(),
            cookie: 2,
            fh: parent_fh,
            attr: parent_attr,
        });
        for (idx, item) in entries.into_iter().enumerate() {
            let child_rel = if dir_rel.is_empty() {
                item.name.clone()
            } else {
                format!("{dir_rel}/{}", item.name)
            };
            let child_fh = self.ensure_fh(&child_rel).unwrap_or(0);
            all.push(SynthEntry {
                name: item.name,
                cookie: (idx + 3) as u64,
                fh: child_fh,
                attr: Some(item.attr),
            });
        }

        w.put_u32(NFS3_OK);
        w.put_post_op_attr(dir_attr.as_ref().map(|a| (a, dir_fh)), self.fsid);
        w.put_raw_bytes(&COOKIE_VERF);

        let budget = maxcount.max(512);
        let start_len = w.buf.len();
        let mut eof = true;
        let mut emitted = 0usize;
        for entry in all.iter().filter(|e| e.cookie > cookie) {
            let name_padded = (entry.name.len() + 3) & !3;
            let approx = if plus {
                4 + 8 + 4 + name_padded + 8 + 4 + 84 + 4 + 12
            } else {
                4 + 8 + 4 + name_padded + 8
            };
            if emitted > 0 && (w.buf.len() - start_len) + approx + 8 > budget {
                eof = false;
                break;
            }
            w.put_bool(true);
            w.put_u64(entry.fh);
            w.put_string(&entry.name);
            w.put_u64(entry.cookie);
            if plus {
                w.put_post_op_attr(entry.attr.as_ref().map(|a| (a, entry.fh)), self.fsid);
                w.put_post_op_fh((entry.fh != 0).then_some(entry.fh));
            }
            emitted += 1;
        }
        w.put_bool(false);
        w.put_bool(eof);
        Ok(())
    }

    fn op_fsstat(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let fh = r.get_fh()?;
        let attr = self.fh_path(fh).ok().and_then(|rel| self.getattr_rel(&rel).ok());
        match self.statfs() {
            Ok(st) => {
                let bsize = st.bsize.max(4096) as u64;
                w.put_u32(NFS3_OK);
                w.put_post_op_attr(attr.as_ref().map(|a| (a, fh)), self.fsid);
                w.put_u64(st.blocks.saturating_mul(bsize));
                w.put_u64(st.bfree.saturating_mul(bsize));
                w.put_u64(st.bavail.saturating_mul(bsize));
                w.put_u64(st.files);
                w.put_u64(st.ffree);
                w.put_u64(st.ffree);
                w.put_u32(0); // invarsec
            }
            Err(st) => {
                w.put_u32(st);
                w.put_post_op_attr(attr.as_ref().map(|a| (a, fh)), self.fsid);
            }
        }
        Ok(())
    }

    fn op_fsinfo(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let fh = r.get_fh()?;
        let attr = self.fh_path(fh).ok().and_then(|rel| self.getattr_rel(&rel).ok());
        w.put_u32(NFS3_OK);
        w.put_post_op_attr(attr.as_ref().map(|a| (a, fh)), self.fsid);
        w.put_u32(MAX_TRANSFER_SIZE); // rtmax
        w.put_u32(MAX_TRANSFER_SIZE); // rtpref
        w.put_u32(4096); // rtmult
        w.put_u32(MAX_TRANSFER_SIZE); // wtmax
        w.put_u32(MAX_TRANSFER_SIZE); // wtpref
        w.put_u32(4096); // wtmult
        w.put_u32(MAX_TRANSFER_SIZE); // dtpref
        w.put_u64(i64::MAX as u64); // maxfilesize
        w.put_u32(1); // time_delta.seconds
        w.put_u32(0); // time_delta.nseconds
        w.put_u32(FSF3_LINK | FSF3_SYMLINK | FSF3_HOMOGENEOUS | FSF3_CANSETTIME);
        Ok(())
    }

    fn op_pathconf(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let fh = r.get_fh()?;
        let attr = self.fh_path(fh).ok().and_then(|rel| self.getattr_rel(&rel).ok());
        let name_max = self
            .statfs()
            .map(|st| st.namelen.max(255))
            .unwrap_or(255);
        w.put_u32(NFS3_OK);
        w.put_post_op_attr(attr.as_ref().map(|a| (a, fh)), self.fsid);
        w.put_u32(32000); // linkmax
        w.put_u32(name_max);
        w.put_bool(true); // no_trunc
        w.put_bool(false); // chown_restricted
        w.put_bool(false); // case_insensitive
        w.put_bool(true); // case_preserving
        Ok(())
    }

    fn op_commit(&self, r: &mut XdrReader<'_>, w: &mut XdrWriter) -> Result<(), ()> {
        let fh = r.get_fh()?;
        let _offset = r.get_u64()?;
        let _count = r.get_u32()?;
        if self.read_only {
            w.put_u32(NFS3ERR_ROFS);
            w.put_wcc_data(None, self.fsid);
            return Ok(());
        }
        self.release_batcher.flush_sync();
        let after = self.fh_path(fh).ok().and_then(|rel| self.getattr_rel(&rel).ok());
        w.put_u32(NFS3_OK);
        w.put_wcc_data(after.as_ref().map(|a| (a, fh)), self.fsid);
        w.put_raw_bytes(&WRITE_VERF);
        Ok(())
    }
}

// ============================================================================
// ONC RPC Record Marking TCP Framing
// ============================================================================

fn read_rpc_record(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let mut msg = Vec::new();
    let mut hdr = [0u8; 4];
    loop {
        match stream.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && msg.is_empty() => {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
        let rm = u32::from_be_bytes(hdr);
        let is_last = (rm & RM_LAST_FRAGMENT) != 0;
        let frag_len = (rm & !RM_LAST_FRAGMENT) as usize;
        if msg.len().saturating_add(frag_len) > MAX_RPC_MESSAGE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RPC record exceeds max length",
            ));
        }
        let start = msg.len();
        msg.resize(start + frag_len, 0);
        stream.read_exact(&mut msg[start..])?;
        if is_last {
            return Ok(Some(msg));
        }
    }
}

fn write_rpc_record(stream: &mut TcpStream, msg: &[u8]) -> io::Result<()> {
    let rm = RM_LAST_FRAGMENT | (msg.len() as u32);
    stream.write_all(&rm.to_be_bytes())?;
    stream.write_all(msg)?;
    stream.flush()
}

// ============================================================================
// Public Loopback Server & macOS Mount Lifecycle
// ============================================================================

pub struct NfsLoopbackServer {
    port: u16,
    stop: Arc<AtomicBool>,
    state: Arc<NfsState>,
    accept_thread: Option<JoinHandle<()>>,
}

impl NfsLoopbackServer {
    pub fn start(vol_id: u32, read_only: bool, rpc: Arc<HostRpcClient>) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(NfsState::new(vol_id, read_only, rpc));
        let bg_state = Arc::clone(&state);
        let stop_bg = Arc::clone(&stop);

        let accept_thread = thread::Builder::new()
            .name(format!("oskit-nfs-{vol_id}"))
            .spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_bg.load(Ordering::Relaxed) {
                                break;
                            }
                            let _ = stream.set_nodelay(true);
                            let st = Arc::clone(&bg_state);
                            let conn_stop = Arc::clone(&stop_bg);
                            let _ = thread::Builder::new()
                                .name("oskit-nfs-conn".into())
                                .spawn(move || {
                                    while !conn_stop.load(Ordering::Relaxed) {
                                        let msg = match read_rpc_record(&mut stream) {
                                            Ok(Some(m)) => m,
                                            Ok(None) | Err(_) => break,
                                        };
                                        if let Some(reply) = st.dispatch_rpc(&msg) {
                                            if write_rpc_record(&mut stream, &reply).is_err() {
                                                break;
                                            }
                                        }
                                    }
                                });
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            })?;

        Ok(Self {
            port,
            stop,
            state,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn stop(&mut self) {
        if self.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        // Wake blocking accept() immediately on loopback.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        self.state.release_batcher.shutdown();
    }
}

impl Drop for NfsLoopbackServer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(target_os = "macos")]
pub struct NfsLoopbackMount {
    target: String,
    server: NfsLoopbackServer,
}

#[cfg(target_os = "macos")]
impl NfsLoopbackMount {
    pub fn target(&self) -> &str {
        &self.target
    }
}

#[cfg(target_os = "macos")]
impl Drop for NfsLoopbackMount {
    fn drop(&mut self) {
        let _ = std::process::Command::new("umount")
            .args(["-f", &self.target])
            .status();
        self.server.stop();
    }
}

#[cfg(target_os = "macos")]
pub fn mount_bind_mounts(
    specs: &[oskit_proto::GuestBindMountSpec],
    rpc: &Arc<HostRpcClient>,
    active_mounts: &mut Vec<NfsLoopbackMount>,
) -> (Vec<String>, Vec<String>) {
    let mut mounted = Vec::new();
    let mut warnings = Vec::new();
    for spec in specs {
        active_mounts.retain(|m| m.target() != spec.target);
        match mount_single_macos(spec, Arc::clone(rpc)) {
            Ok(handle) => {
                mounted.push(spec.target.clone());
                active_mounts.push(handle);
            }
            Err(err) => {
                warnings.push(format!("nfs bind mount {} failed: {err}", spec.target));
            }
        }
    }
    (mounted, warnings)
}

#[cfg(target_os = "macos")]
fn mount_single_macos(
    spec: &oskit_proto::GuestBindMountSpec,
    rpc: Arc<HostRpcClient>,
) -> Result<NfsLoopbackMount, String> {
    let target = spec.target.trim();
    if target.is_empty() || !target.starts_with('/') {
        return Err(format!("invalid guest bind mount target: {target}"));
    }
    let _ = std::process::Command::new("/sbin/ifconfig")
        .args(["lo0", "127.0.0.1", "up"])
        .status();
    std::fs::create_dir_all(target).map_err(|e| format!("mkdir {target} failed: {e}"))?;
    let mount_target = std::fs::canonicalize(target)
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok())
        .unwrap_or_else(|| target.to_string());
    let _ = std::process::Command::new("/sbin/umount")
        .args(["-f", &mount_target])
        .status();

    let mut server = NfsLoopbackServer::start(spec.vol_id, spec.read_only, rpc)
        .map_err(|e| format!("start loopback NFSv3 server failed: {e}"))?;
    let port = server.port();
    let ro_suffix = if spec.read_only { ",rdonly" } else { "" };
    let candidates = [
        format!(
            "vers=3,tcp,port={port},mountport={port},nolocks,locallocks,actimeo=0,rsize=65536,wsize=65536{ro_suffix}"
        ),
        format!("vers=3,tcp,port={port},mountport={port},nolocks{ro_suffix}"),
    ];
    let mut last_err = String::new();
    for opts in &candidates {
        match std::process::Command::new("/sbin/mount_nfs")
            .args(["-o", opts, "127.0.0.1:/", &mount_target])
            .output()
        {
            Ok(out) if out.status.success() => {
                return Ok(NfsLoopbackMount {
                    target: mount_target,
                    server,
                });
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                last_err = format!(
                    "/sbin/mount_nfs ({opts}) exited {:?}: {stderr}",
                    out.status.code()
                );
            }
            Err(e) => {
                server.stop();
                return Err(format!("spawn /sbin/mount_nfs failed: {e}"));
            }
        }
    }
    server.stop();
    Err(last_err)
}
