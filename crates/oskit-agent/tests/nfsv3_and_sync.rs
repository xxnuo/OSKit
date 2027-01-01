#![cfg(unix)]

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use oskit_agent::bind_windows::{DirSyncEngine, DirSyncHandle};
use oskit_agent::nfsv3_unix::{
    NfsLoopbackServer, MOUNT_PROGRAM, MOUNT_VERSION, NFS3ERR_ROFS, NFS3_OK, NFS_PROGRAM,
    NFS_VERSION,
};
use oskit_agent::platform::cidr_to_ip_and_netmask;
use oskit_agent::server::{FrameWriter, HostRpcClient};
use oskit_proto::{
    read_frame_sync, write_frame_sync, DirEntryPlus, FileKind, FrameHeader, FsyncReq, GetattrReq,
    GuestBindMountSpec, LinkReq, LookupReq, MkdirReq, NodeTarget, Opcode, OpenReq, OpenResp,
    OpendirReq, OpendirResp, ReadReq, ReaddirPlusReq, ReaddirPlusResp, ReadlinkReq, ReadlinkResp,
    ReleaseReq, ReleasedirReq, RenameReq, RmdirReq, SetattrReq, StatAttr, StatFsInfo, StatfsReq,
    SymlinkReq, UnlinkReq, WriteReq, WriteResp, FLAG_ERROR, FLAG_RESPONSE, PROTO_O_ACCMODE,
    PROTO_O_CREAT, PROTO_O_EXCL, PROTO_O_RDONLY, PROTO_O_RDWR, PROTO_O_TRUNC, PROTO_O_WRONLY,
    SETATTR_MODE, SETATTR_SIZE,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.tmp");
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = root.join(format!("agent-nfs-sync-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir under .tmp");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ============================================================================
// Mock HostFs Backend Speaking Exact oskit-proto 0x20..=0x4F Frames
// ============================================================================

struct MockHostFs {
    root: PathBuf,
    read_only: bool,
    next_fh: AtomicU64,
    files: Mutex<HashMap<u64, fs::File>>,
    dirs: Mutex<HashMap<u64, Vec<DirEntryPlus>>>,
    rename_count: AtomicU64,
}

impl MockHostFs {
    fn new(root: PathBuf, read_only: bool) -> Arc<Self> {
        Arc::new(Self {
            root,
            read_only,
            next_fh: AtomicU64::new(1),
            files: Mutex::new(HashMap::new()),
            dirs: Mutex::new(HashMap::new()),
            rename_count: AtomicU64::new(0),
        })
    }

    fn resolve(&self, rel: &str) -> PathBuf {
        let mut p = self.root.clone();
        for seg in rel.split('/').filter(|s| !s.is_empty()) {
            p.push(seg);
        }
        p
    }

    fn stat_path(&self, p: &Path) -> Result<StatAttr, i32> {
        let meta = fs::symlink_metadata(p).map_err(|e| e.raw_os_error().unwrap_or(2))?;
        let mode = meta.permissions().mode();
        let mtime_sec = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let atime_sec = meta
            .accessed()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(mtime_sec);
        let file_type = meta.file_type();
        let full_mode = if file_type.is_dir() {
            0o040000 | (mode & 0o7777)
        } else if file_type.is_symlink() {
            0o120000 | (mode & 0o7777)
        } else {
            0o100000 | (mode & 0o7777)
        };
        use std::os::unix::fs::MetadataExt;
        Ok(StatAttr {
            ino: meta.ino(),
            size: meta.len(),
            blocks: meta.blocks(),
            atime_sec,
            atime_nsec: 0,
            mtime_sec,
            mtime_nsec: 0,
            ctime_sec: meta.ctime(),
            ctime_nsec: 0,
            crtime_sec: mtime_sec,
            crtime_nsec: 0,
            mode: full_mode,
            nlink: meta.nlink() as u32,
            uid: meta.uid(),
            gid: meta.gid(),
            rdev: 0,
            blksize: 4096,
            flags: 0,
        })
    }

    fn handle(&self, op: Opcode, payload: &[u8]) -> Result<Vec<u8>, i32> {
        match op {
            Opcode::Lookup => {
                let req = LookupReq::decode(payload).map_err(|_| 22)?;
                let st = self.stat_path(&self.resolve(&req.rel_path))?;
                Ok(st.encode().to_vec())
            }
            Opcode::Getattr => {
                let req = GetattrReq::decode(payload).map_err(|_| 22)?;
                let NodeTarget::Path(p) = req.target else {
                    return Err(38);
                };
                let st = self.stat_path(&self.resolve(&p.rel_path))?;
                Ok(st.encode().to_vec())
            }
            Opcode::Setattr => {
                if self.read_only {
                    return Err(30);
                }
                let req = SetattrReq::decode(payload).map_err(|_| 22)?;
                let NodeTarget::Path(p) = req.target else {
                    return Err(38);
                };
                let path = self.resolve(&p.rel_path);
                if (req.valid & SETATTR_SIZE) != 0 {
                    let f = OpenOptions::new()
                        .write(true)
                        .open(&path)
                        .map_err(|e| e.raw_os_error().unwrap_or(5))?;
                    f.set_len(req.size)
                        .map_err(|e| e.raw_os_error().unwrap_or(5))?;
                }
                if (req.valid & SETATTR_MODE) != 0 {
                    let perms = fs::Permissions::from_mode(req.mode & 0o7777);
                    fs::set_permissions(&path, perms)
                        .map_err(|e| e.raw_os_error().unwrap_or(5))?;
                }
                let st = self.stat_path(&path)?;
                Ok(st.encode().to_vec())
            }
            Opcode::Readlink => {
                let req = ReadlinkReq::decode(payload).map_err(|_| 22)?;
                let tgt = fs::read_link(self.resolve(&req.rel_path))
                    .map_err(|e| e.raw_os_error().unwrap_or(2))?;
                ReadlinkResp {
                    target: tgt.to_string_lossy().into_owned(),
                }
                .encode()
                .map_err(|_| 22)
            }
            Opcode::Symlink => {
                if self.read_only {
                    return Err(30);
                }
                let req = SymlinkReq::decode(payload).map_err(|_| 22)?;
                let link_p = self.resolve(&req.link_path);
                std::os::unix::fs::symlink(&req.target, &link_p)
                    .map_err(|e| e.raw_os_error().unwrap_or(5))?;
                Ok(self.stat_path(&link_p)?.encode().to_vec())
            }
            Opcode::Mkdir => {
                if self.read_only {
                    return Err(30);
                }
                let req = MkdirReq::decode(payload).map_err(|_| 22)?;
                let p = self.resolve(&req.rel_path);
                fs::create_dir(&p).map_err(|e| e.raw_os_error().unwrap_or(5))?;
                Ok(self.stat_path(&p)?.encode().to_vec())
            }
            Opcode::Unlink => {
                if self.read_only {
                    return Err(30);
                }
                let req = UnlinkReq::decode(payload).map_err(|_| 22)?;
                fs::remove_file(self.resolve(&req.rel_path))
                    .map_err(|e| e.raw_os_error().unwrap_or(2))?;
                Ok(Vec::new())
            }
            Opcode::Rmdir => {
                if self.read_only {
                    return Err(30);
                }
                let req = RmdirReq::decode(payload).map_err(|_| 22)?;
                fs::remove_dir(self.resolve(&req.rel_path))
                    .map_err(|e| e.raw_os_error().unwrap_or(2))?;
                Ok(Vec::new())
            }
            Opcode::Rename => {
                if self.read_only {
                    return Err(30);
                }
                let req = RenameReq::decode(payload).map_err(|_| 22)?;
                fs::rename(self.resolve(&req.old_path), self.resolve(&req.new_path))
                    .map_err(|e| e.raw_os_error().unwrap_or(5))?;
                self.rename_count.fetch_add(1, Ordering::Relaxed);
                Ok(Vec::new())
            }
            Opcode::Link => {
                if self.read_only {
                    return Err(30);
                }
                let req = LinkReq::decode(payload).map_err(|_| 22)?;
                let dst = self.resolve(&req.new_path);
                fs::hard_link(self.resolve(&req.existing_path), &dst)
                    .map_err(|e| e.raw_os_error().unwrap_or(5))?;
                Ok(self.stat_path(&dst)?.encode().to_vec())
            }
            Opcode::Statfs => {
                let _req = StatfsReq::decode(payload).map_err(|_| 22)?;
                Ok(StatFsInfo {
                    blocks: 1024 * 1024,
                    bfree: 512 * 1024,
                    bavail: 512 * 1024,
                    files: 100_000,
                    ffree: 99_000,
                    bsize: 4096,
                    frsize: 4096,
                    namelen: 255,
                    flags: u32::from(self.read_only),
                }
                .encode()
                .to_vec())
            }
            Opcode::Open => {
                let req = OpenReq::decode(payload).map_err(|_| 22)?;
                let acc = req.flags & PROTO_O_ACCMODE;
                let write = acc == PROTO_O_WRONLY || acc == PROTO_O_RDWR;
                let read = acc == PROTO_O_RDONLY || acc == PROTO_O_RDWR;
                let create = (req.flags & PROTO_O_CREAT) != 0;
                let excl = (req.flags & PROTO_O_EXCL) != 0;
                let trunc = (req.flags & PROTO_O_TRUNC) != 0;
                if self.read_only && (write || create || trunc) {
                    return Err(30);
                }
                let p = self.resolve(&req.rel_path);
                let mut opts = OpenOptions::new();
                opts.read(read).write(write).truncate(trunc);
                if create && excl {
                    opts.create_new(true);
                } else if create {
                    opts.create(true);
                }
                let file = opts.open(&p).map_err(|e| e.raw_os_error().unwrap_or(5))?;
                let attr = self.stat_path(&p)?;
                let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
                self.files.lock().unwrap().insert(fh, file);
                Ok(OpenResp {
                    fh,
                    open_flags: 0,
                    attr,
                }
                .encode()
                .to_vec())
            }
            Opcode::Read => {
                let req = ReadReq::decode(payload).map_err(|_| 22)?;
                let mut files = self.files.lock().unwrap();
                let f = files.get_mut(&req.fh).ok_or(9)?;
                f.seek(SeekFrom::Start(req.offset)).map_err(|_| 5)?;
                let mut buf = vec![0u8; req.size as usize];
                let n = f.read(&mut buf).map_err(|_| 5)?;
                buf.truncate(n);
                Ok(buf)
            }
            Opcode::Write => {
                if self.read_only {
                    return Err(30);
                }
                let req = WriteReq::decode(payload).map_err(|_| 22)?;
                let mut files = self.files.lock().unwrap();
                let f = files.get_mut(&req.header.fh).ok_or(9)?;
                f.seek(SeekFrom::Start(req.header.offset)).map_err(|_| 5)?;
                f.write_all(&req.data).map_err(|_| 5)?;
                Ok(WriteResp {
                    written: req.data.len() as u32,
                }
                .encode()
                .to_vec())
            }
            Opcode::Fsync => {
                let req = FsyncReq::decode(payload).map_err(|_| 22)?;
                let files = self.files.lock().unwrap();
                let f = files.get(&req.fh).ok_or(9)?;
                let _ = f.sync_data();
                Ok(Vec::new())
            }
            Opcode::Flush => Ok(Vec::new()),
            Opcode::Release => {
                let req = ReleaseReq::decode(payload).map_err(|_| 22)?;
                self.files.lock().unwrap().remove(&req.fh);
                Ok(Vec::new())
            }
            Opcode::Opendir => {
                let req = OpendirReq::decode(payload).map_err(|_| 22)?;
                let p = self.resolve(&req.rel_path);
                let mut list = Vec::new();
                for (idx, ent) in fs::read_dir(&p)
                    .map_err(|e| e.raw_os_error().unwrap_or(2))?
                    .enumerate()
                {
                    let ent = ent.map_err(|_| 5)?;
                    let name = ent.file_name().to_string_lossy().into_owned();
                    let attr = self.stat_path(&ent.path())?;
                    let kind = FileKind::from_mode(attr.mode).unwrap_or(FileKind::Regular);
                    list.push(DirEntryPlus {
                        ino: attr.ino,
                        off: (idx + 1) as u64,
                        kind,
                        name,
                        attr,
                    });
                }
                list.sort_by(|a, b| a.name.cmp(&b.name));
                let dh = self.next_fh.fetch_add(1, Ordering::Relaxed);
                let init_len = list.len().min(2);
                let init = ReaddirPlusResp {
                    entries: list[..init_len].to_vec(),
                    eof: init_len == list.len(),
                };
                self.dirs.lock().unwrap().insert(dh, list);
                OpendirResp::encode_with_initial(dh, &init).map_err(|_| 22)
            }
            Opcode::Readdirplus => {
                let req = ReaddirPlusReq::decode(payload).map_err(|_| 22)?;
                let dirs = self.dirs.lock().unwrap();
                let list = dirs.get(&req.dh).ok_or(9)?;
                let rest: Vec<DirEntryPlus> = list
                    .iter()
                    .filter(|e| e.off > req.offset)
                    .cloned()
                    .collect();
                ReaddirPlusResp {
                    entries: rest,
                    eof: true,
                }
                .encode()
                .map_err(|_| 22)
            }
            Opcode::Releasedir => {
                let req = ReleasedirReq::decode(payload).map_err(|_| 22)?;
                self.dirs.lock().unwrap().remove(&req.dh);
                Ok(Vec::new())
            }
            _ => Err(38),
        }
    }
}

fn start_rpc_pair(host_root: &Path, read_only: bool) -> (Arc<HostRpcClient>, Arc<MockHostFs>) {
    let fs_srv = MockHostFs::new(host_root.to_path_buf(), read_only);
    let (agent_sock, host_sock) = UnixStream::pair().expect("UnixStream::pair");
    let agent_reader = agent_sock.try_clone().expect("clone agent sock");
    let writer = Arc::new(FrameWriter::new(Box::new(agent_sock)));
    let rpc = Arc::new(HostRpcClient::new(writer));

    let rpc_dispatch = Arc::clone(&rpc);
    thread::spawn(move || {
        let mut r = agent_reader;
        while let Ok((hdr, payload)) = read_frame_sync(&mut r) {
            if hdr.is_response() {
                rpc_dispatch.dispatch_response(&hdr, payload);
            }
        }
        rpc_dispatch.fail_all();
    });

    let fs_bg = Arc::clone(&fs_srv);
    let mut host_r = host_sock.try_clone().expect("clone host sock");
    let mut host_w = host_sock;
    thread::spawn(move || {
        while let Ok((hdr, payload)) = read_frame_sync(&mut host_r) {
            let res = fs_bg.handle(hdr.opcode, &payload);
            let resp_hdr = match &res {
                Ok(body) => FrameHeader::new(
                    hdr.opcode,
                    FLAG_RESPONSE,
                    hdr.stream_id,
                    body.len() as u32,
                    0,
                ),
                Err(errno) => FrameHeader::new(
                    hdr.opcode,
                    FLAG_RESPONSE | FLAG_ERROR,
                    hdr.stream_id,
                    0,
                    *errno,
                ),
            };
            let body = res.unwrap_or_default();
            if write_frame_sync(&mut host_w, &resp_hdr, &body).is_err() {
                break;
            }
            let _ = host_w.flush();
        }
    });

    (rpc, fs_srv)
}

// ============================================================================
// Minimal ONC RPC v2 + XDR Test Client
// ============================================================================

struct XdrBuf(Vec<u8>);

impl XdrBuf {
    fn new() -> Self {
        Self(Vec::new())
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn opaque(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.0.extend_from_slice(b);
        let pad = (4 - (b.len() % 4)) % 4;
        self.0.resize(self.0.len() + pad, 0);
    }
    fn string(&mut self, s: &str) {
        self.opaque(s.as_bytes());
    }
    fn sattr_empty(&mut self) {
        for _ in 0..6 {
            self.u32(0);
        }
    }
    fn sattr_mode(&mut self, mode: u32) {
        self.u32(1);
        self.u32(mode);
        for _ in 0..5 {
            self.u32(0);
        }
    }
    fn sattr_size(&mut self, size: u64) {
        self.u32(0);
        self.u32(0);
        self.u32(0);
        self.u32(1);
        self.u64(size);
        self.u32(0);
        self.u32(0);
    }
}

struct XdrCur<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrCur<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn u32(&mut self) -> u32 {
        let s = &self.buf[self.pos..self.pos + 4];
        self.pos += 4;
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    }
    fn u64(&mut self) -> u64 {
        let s = &self.buf[self.pos..self.pos + 8];
        self.pos += 8;
        u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    }
    fn opaque(&mut self) -> Vec<u8> {
        let len = self.u32() as usize;
        let data = self.buf[self.pos..self.pos + len].to_vec();
        let pad = (4 - (len % 4)) % 4;
        self.pos += len + pad;
        data
    }
    fn string(&mut self) -> String {
        String::from_utf8(self.opaque()).unwrap()
    }
    fn skip_fattr3(&mut self) {
        self.pos += 84;
    }
    fn skip_post_op_attr(&mut self) {
        if self.u32() != 0 {
            self.skip_fattr3();
        }
    }
    fn skip_wcc_data(&mut self) {
        if self.u32() != 0 {
            self.pos += 24;
        }
        self.skip_post_op_attr();
    }
}

fn rpc_call(stream: &mut TcpStream, xid: u32, prog: u32, vers: u32, proc_n: u32, args: &[u8]) -> Vec<u8> {
    let mut msg = XdrBuf::new();
    msg.u32(xid);
    msg.u32(0); // CALL
    msg.u32(2); // RPC v2
    msg.u32(prog);
    msg.u32(vers);
    msg.u32(proc_n);
    msg.u32(0); // cred AUTH_NULL
    msg.u32(0);
    msg.u32(0); // verf AUTH_NULL
    msg.u32(0);
    msg.0.extend_from_slice(args);

    let rm = 0x8000_0000u32 | (msg.0.len() as u32);
    stream.write_all(&rm.to_be_bytes()).unwrap();
    stream.write_all(&msg.0).unwrap();
    stream.flush().unwrap();

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).unwrap();
    let rlen = (u32::from_be_bytes(hdr) & !0x8000_0000) as usize;
    let mut resp = vec![0u8; rlen];
    stream.read_exact(&mut resp).unwrap();

    let mut c = XdrCur::new(&resp);
    assert_eq!(c.u32(), xid);
    assert_eq!(c.u32(), 1); // REPLY
    assert_eq!(c.u32(), 0); // ACCEPTED
    let _verf_flavor = c.u32();
    let _verf_body = c.opaque();
    assert_eq!(c.u32(), 0); // SUCCESS
    resp[c.pos..].to_vec()
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn nfsv3_loopback_full_rpc_roundtrip() {
    let host_tmp = TempDirGuard::new("nfs-rw");
    let (rpc, _fs) = start_rpc_pair(host_tmp.path(), false);
    let mut srv = NfsLoopbackServer::start(0, false, rpc).expect("start nfs server");
    let mut conn = TcpStream::connect(("127.0.0.1", srv.port())).expect("connect nfs");
    conn.set_nodelay(true).unwrap();

    // MOUNTv3 NULL / EXPORT / MNT
    let _ = rpc_call(&mut conn, 1, MOUNT_PROGRAM, MOUNT_VERSION, 0, &[]);
    let exp = rpc_call(&mut conn, 2, MOUNT_PROGRAM, MOUNT_VERSION, 5, &[]);
    let mut c = XdrCur::new(&exp);
    assert_eq!(c.u32(), 1);
    assert_eq!(c.string(), "/");

    let mut args = XdrBuf::new();
    args.string("/");
    let mnt = rpc_call(&mut conn, 3, MOUNT_PROGRAM, MOUNT_VERSION, 1, &args.0);
    let mut c = XdrCur::new(&mnt);
    assert_eq!(c.u32(), NFS3_OK);
    let root_fh = c.opaque();
    assert_eq!(root_fh.len(), 8);

    // NFSv3 NULL / FSINFO / FSSTAT / PATHCONF
    let _ = rpc_call(&mut conn, 4, NFS_PROGRAM, NFS_VERSION, 0, &[]);
    let mut fh_arg = XdrBuf::new();
    fh_arg.opaque(&root_fh);
    let fsinfo = rpc_call(&mut conn, 5, NFS_PROGRAM, NFS_VERSION, 19, &fh_arg.0);
    assert_eq!(XdrCur::new(&fsinfo).u32(), NFS3_OK);
    let fsstat = rpc_call(&mut conn, 6, NFS_PROGRAM, NFS_VERSION, 18, &fh_arg.0);
    assert_eq!(XdrCur::new(&fsstat).u32(), NFS3_OK);
    let pathconf = rpc_call(&mut conn, 7, NFS_PROGRAM, NFS_VERSION, 20, &fh_arg.0);
    assert_eq!(XdrCur::new(&pathconf).u32(), NFS3_OK);

    // MKDIR sub
    let mut mk = XdrBuf::new();
    mk.opaque(&root_fh);
    mk.string("sub");
    mk.sattr_mode(0o755);
    let mk_res = rpc_call(&mut conn, 8, NFS_PROGRAM, NFS_VERSION, 9, &mk.0);
    let mut c = XdrCur::new(&mk_res);
    assert_eq!(c.u32(), NFS3_OK);
    assert_eq!(c.u32(), 1);
    let _sub_fh = c.opaque();
    assert!(host_tmp.path().join("sub").is_dir());

    // LOOKUP sub
    let mut lu = XdrBuf::new();
    lu.opaque(&root_fh);
    lu.string("sub");
    let lu_res = rpc_call(&mut conn, 9, NFS_PROGRAM, NFS_VERSION, 3, &lu.0);
    let mut c = XdrCur::new(&lu_res);
    assert_eq!(c.u32(), NFS3_OK);
    let sub_fh = c.opaque();

    // CREATE sub/hello.txt (GUARDED)
    let mut cr = XdrBuf::new();
    cr.opaque(&sub_fh);
    cr.string("hello.txt");
    cr.u32(1); // GUARDED
    cr.sattr_mode(0o644);
    let cr_res = rpc_call(&mut conn, 10, NFS_PROGRAM, NFS_VERSION, 8, &cr.0);
    let mut c = XdrCur::new(&cr_res);
    assert_eq!(c.u32(), NFS3_OK);
    assert_eq!(c.u32(), 1);
    let file_fh = c.opaque();

    // WRITE sub/hello.txt
    let payload = b"hello-nfsv3-world!";
    let mut wr = XdrBuf::new();
    wr.opaque(&file_fh);
    wr.u64(0);
    wr.u32(payload.len() as u32);
    wr.u32(2); // FILE_SYNC
    wr.opaque(payload);
    let wr_res = rpc_call(&mut conn, 11, NFS_PROGRAM, NFS_VERSION, 7, &wr.0);
    let mut c = XdrCur::new(&wr_res);
    assert_eq!(c.u32(), NFS3_OK);
    c.skip_wcc_data();
    assert_eq!(c.u32() as usize, payload.len());
    assert_eq!(fs::read(host_tmp.path().join("sub/hello.txt")).unwrap(), payload);

    // READ sub/hello.txt
    let mut rd = XdrBuf::new();
    rd.opaque(&file_fh);
    rd.u64(0);
    rd.u32(4096);
    let rd_res = rpc_call(&mut conn, 12, NFS_PROGRAM, NFS_VERSION, 6, &rd.0);
    let mut c = XdrCur::new(&rd_res);
    assert_eq!(c.u32(), NFS3_OK);
    c.skip_post_op_attr();
    assert_eq!(c.u32() as usize, payload.len());
    assert_eq!(c.u32(), 1); // eof
    assert_eq!(c.opaque(), payload);

    // READDIRPLUS sub
    let mut rdp = XdrBuf::new();
    rdp.opaque(&sub_fh);
    rdp.u64(0);
    rdp.0.extend_from_slice(&[0u8; 8]); // cookieverf
    rdp.u32(4096); // dircount
    rdp.u32(32768); // maxcount
    let rdp_res = rpc_call(&mut conn, 13, NFS_PROGRAM, NFS_VERSION, 17, &rdp.0);
    let mut c = XdrCur::new(&rdp_res);
    assert_eq!(c.u32(), NFS3_OK);
    c.skip_post_op_attr();
    c.pos += 8; // cookieverf
    let mut names = Vec::new();
    while c.u32() != 0 {
        let _fileid = c.u64();
        names.push(c.string());
        let _cookie = c.u64();
        c.skip_post_op_attr();
        if c.u32() != 0 {
            let _ = c.opaque();
        }
    }
    assert_eq!(c.u32(), 1); // eof
    assert!(names.contains(&".".to_string()));
    assert!(names.contains(&"..".to_string()));
    assert!(names.contains(&"hello.txt".to_string()));

    // RENAME directory sub -> sub2 and read through existing `file_fh`
    let mut rn = XdrBuf::new();
    rn.opaque(&root_fh);
    rn.string("sub");
    rn.opaque(&root_fh);
    rn.string("sub2");
    let rn_res = rpc_call(&mut conn, 14, NFS_PROGRAM, NFS_VERSION, 14, &rn.0);
    assert_eq!(XdrCur::new(&rn_res).u32(), NFS3_OK);
    assert!(host_tmp.path().join("sub2/hello.txt").exists());

    let rd_after_rn = rpc_call(&mut conn, 15, NFS_PROGRAM, NFS_VERSION, 6, &rd.0);
    let mut c = XdrCur::new(&rd_after_rn);
    assert_eq!(c.u32(), NFS3_OK);
    c.skip_post_op_attr();
    let _cnt = c.u32();
    let _eof = c.u32();
    assert_eq!(c.opaque(), payload);

    // SETATTR truncate to 5 bytes
    let mut sa = XdrBuf::new();
    sa.opaque(&file_fh);
    sa.sattr_size(5);
    sa.u32(0); // no guard
    let sa_res = rpc_call(&mut conn, 16, NFS_PROGRAM, NFS_VERSION, 2, &sa.0);
    assert_eq!(XdrCur::new(&sa_res).u32(), NFS3_OK);
    assert_eq!(fs::read(host_tmp.path().join("sub2/hello.txt")).unwrap(), b"hello");

    // SYMLINK + READLINK
    let mut sl = XdrBuf::new();
    sl.opaque(&sub_fh);
    sl.string("sym.txt");
    sl.sattr_empty();
    sl.string("hello.txt");
    let sl_res = rpc_call(&mut conn, 17, NFS_PROGRAM, NFS_VERSION, 10, &sl.0);
    let mut c = XdrCur::new(&sl_res);
    assert_eq!(c.u32(), NFS3_OK);
    assert_eq!(c.u32(), 1);
    let sym_fh = c.opaque();

    let mut rl = XdrBuf::new();
    rl.opaque(&sym_fh);
    let rl_res = rpc_call(&mut conn, 18, NFS_PROGRAM, NFS_VERSION, 5, &rl.0);
    let mut c = XdrCur::new(&rl_res);
    assert_eq!(c.u32(), NFS3_OK);
    c.skip_post_op_attr();
    assert_eq!(c.string(), "hello.txt");

    // HARDLINK
    let mut ln = XdrBuf::new();
    ln.opaque(&file_fh);
    ln.opaque(&sub_fh);
    ln.string("hard.txt");
    let ln_res = rpc_call(&mut conn, 19, NFS_PROGRAM, NFS_VERSION, 15, &ln.0);
    assert_eq!(XdrCur::new(&ln_res).u32(), NFS3_OK);
    assert_eq!(fs::read(host_tmp.path().join("sub2/hard.txt")).unwrap(), b"hello");

    // COMMIT
    let mut cm = XdrBuf::new();
    cm.opaque(&file_fh);
    cm.u64(0);
    cm.u32(0);
    let cm_res = rpc_call(&mut conn, 20, NFS_PROGRAM, NFS_VERSION, 21, &cm.0);
    assert_eq!(XdrCur::new(&cm_res).u32(), NFS3_OK);

    // REMOVE files & RMDIR sub2
    for (xid, name) in [(21, "hello.txt"), (22, "sym.txt"), (23, "hard.txt")] {
        let mut rm = XdrBuf::new();
        rm.opaque(&sub_fh);
        rm.string(name);
        let rm_res = rpc_call(&mut conn, xid, NFS_PROGRAM, NFS_VERSION, 12, &rm.0);
        assert_eq!(XdrCur::new(&rm_res).u32(), NFS3_OK);
    }
    let mut rmd = XdrBuf::new();
    rmd.opaque(&root_fh);
    rmd.string("sub2");
    let rmd_res = rpc_call(&mut conn, 24, NFS_PROGRAM, NFS_VERSION, 13, &rmd.0);
    assert_eq!(XdrCur::new(&rmd_res).u32(), NFS3_OK);
    assert!(!host_tmp.path().join("sub2").exists());

    // UMNT
    let _ = rpc_call(&mut conn, 25, MOUNT_PROGRAM, MOUNT_VERSION, 3, &args.0);
    srv.stop();
}

#[test]
fn nfsv3_loopback_readonly_blocks_mutations() {
    let host_tmp = TempDirGuard::new("nfs-ro");
    fs::write(host_tmp.path().join("ro.txt"), b"immutable").unwrap();
    let (rpc, _fs) = start_rpc_pair(host_tmp.path(), true);
    let mut srv = NfsLoopbackServer::start(0, true, rpc).expect("start ro nfs server");
    let mut conn = TcpStream::connect(("127.0.0.1", srv.port())).expect("connect ro nfs");

    let mut args = XdrBuf::new();
    args.string("/");
    let mnt = rpc_call(&mut conn, 1, MOUNT_PROGRAM, MOUNT_VERSION, 1, &args.0);
    let mut c = XdrCur::new(&mnt);
    assert_eq!(c.u32(), NFS3_OK);
    let root_fh = c.opaque();

    // ACCESS clears MODIFY/EXTEND/DELETE
    let mut acc = XdrBuf::new();
    acc.opaque(&root_fh);
    acc.u32(0x3f);
    let acc_res = rpc_call(&mut conn, 2, NFS_PROGRAM, NFS_VERSION, 4, &acc.0);
    let mut c = XdrCur::new(&acc_res);
    assert_eq!(c.u32(), NFS3_OK);
    c.skip_post_op_attr();
    assert_eq!(c.u32() & (0x04 | 0x08 | 0x10), 0);

    // CREATE / MKDIR / REMOVE / RENAME all return NFS3ERR_ROFS
    let mut cr = XdrBuf::new();
    cr.opaque(&root_fh);
    cr.string("blocked.txt");
    cr.u32(0);
    cr.sattr_empty();
    let res = rpc_call(&mut conn, 3, NFS_PROGRAM, NFS_VERSION, 8, &cr.0);
    assert_eq!(XdrCur::new(&res).u32(), NFS3ERR_ROFS);

    let mut mk = XdrBuf::new();
    mk.opaque(&root_fh);
    mk.string("blocked_dir");
    mk.sattr_empty();
    let res = rpc_call(&mut conn, 4, NFS_PROGRAM, NFS_VERSION, 9, &mk.0);
    assert_eq!(XdrCur::new(&res).u32(), NFS3ERR_ROFS);

    let mut rm = XdrBuf::new();
    rm.opaque(&root_fh);
    rm.string("ro.txt");
    let res = rpc_call(&mut conn, 5, NFS_PROGRAM, NFS_VERSION, 12, &rm.0);
    assert_eq!(XdrCur::new(&res).u32(), NFS3ERR_ROFS);

    // READ still succeeds
    let mut lu = XdrBuf::new();
    lu.opaque(&root_fh);
    lu.string("ro.txt");
    let lu_res = rpc_call(&mut conn, 6, NFS_PROGRAM, NFS_VERSION, 3, &lu.0);
    let mut c = XdrCur::new(&lu_res);
    assert_eq!(c.u32(), NFS3_OK);
    let ro_fh = c.opaque();

    let mut rd = XdrBuf::new();
    rd.opaque(&ro_fh);
    rd.u64(0);
    rd.u32(1024);
    let rd_res = rpc_call(&mut conn, 7, NFS_PROGRAM, NFS_VERSION, 6, &rd.0);
    let mut c = XdrCur::new(&rd_res);
    assert_eq!(c.u32(), NFS3_OK);
    c.skip_post_op_attr();
    assert_eq!(c.u32(), 9);
    assert_eq!(c.u32(), 1);
    assert_eq!(c.opaque(), b"immutable");

    srv.stop();
}

#[test]
fn dir_sync_engine_bidirectional_and_readonly() {
    let host_tmp = TempDirGuard::new("sync-host");
    let guest_tmp = TempDirGuard::new("sync-guest");
    let ro_guest_tmp = TempDirGuard::new("sync-ro-guest");

    fs::create_dir_all(host_tmp.path().join("nested")).unwrap();
    fs::write(host_tmp.path().join("alpha.txt"), b"alpha").unwrap();
    fs::write(host_tmp.path().join("nested/beta.txt"), b"beta-data").unwrap();

    let (rpc, mock_fs) = start_rpc_pair(host_tmp.path(), false);
    let mut engine = DirSyncEngine::new(guest_tmp.path().to_path_buf(), 0, false, Arc::clone(&rpc));

    // 1. Initial pull Host -> Guest
    let pulled = engine.initial_pull().expect("initial pull");
    assert!(pulled >= 3);
    assert_eq!(fs::read(guest_tmp.path().join("alpha.txt")).unwrap(), b"alpha");
    assert_eq!(
        fs::read(guest_tmp.path().join("nested/beta.txt")).unwrap(),
        b"beta-data"
    );

    // 2. Guest create, same-second same-size edit, rename, delete -> Host
    fs::write(guest_tmp.path().join("guest_new.txt"), b"created-in-guest").unwrap();
    fs::write(guest_tmp.path().join("alpha.txt"), b"ALPHA").unwrap(); // same 5-byte size
    fs::rename(
        guest_tmp.path().join("nested/beta.txt"),
        guest_tmp.path().join("nested/gamma.txt"),
    )
    .unwrap();
    let st = engine.sync_once().expect("sync guest -> host");
    assert!(st.pushed >= 2 && st.renamed == 1, "stats={st:?}");
    assert_eq!(
        fs::read(host_tmp.path().join("guest_new.txt")).unwrap(),
        b"created-in-guest"
    );
    assert_eq!(fs::read(host_tmp.path().join("alpha.txt")).unwrap(), b"ALPHA");
    assert!(!host_tmp.path().join("nested/beta.txt").exists());
    assert_eq!(
        fs::read(host_tmp.path().join("nested/gamma.txt")).unwrap(),
        b"beta-data"
    );
    assert!(mock_fs.rename_count.load(Ordering::Relaxed) >= 1);

    // 3. Guest delete -> Host
    fs::remove_file(guest_tmp.path().join("alpha.txt")).unwrap();
    let st = engine.sync_once().expect("sync guest delete");
    assert_eq!(st.deleted_host, 1);
    assert!(!host_tmp.path().join("alpha.txt").exists());

    // 4. Host create, same-second same-size edit, delete -> Guest
    fs::write(host_tmp.path().join("host_new.txt"), b"from-host").unwrap();
    fs::write(host_tmp.path().join("nested/gamma.txt"), b"GAMMAdata").unwrap(); // same 9 bytes
    fs::remove_file(host_tmp.path().join("guest_new.txt")).unwrap();
    let st = engine.sync_once().expect("sync host -> guest");
    assert!(st.pulled >= 2 && st.deleted_local == 1, "stats={st:?}");
    assert_eq!(
        fs::read(guest_tmp.path().join("host_new.txt")).unwrap(),
        b"from-host"
    );
    assert_eq!(
        fs::read(guest_tmp.path().join("nested/gamma.txt")).unwrap(),
        b"GAMMAdata"
    );
    assert!(!guest_tmp.path().join("guest_new.txt").exists());

    // 5. Read-only projection rejects guest writes/deletes and restores host state
    let (ro_rpc, _ro_fs) = start_rpc_pair(host_tmp.path(), true);
    let mut ro_engine =
        DirSyncEngine::new(ro_guest_tmp.path().to_path_buf(), 0, true, Arc::clone(&ro_rpc));
    ro_engine.initial_pull().expect("ro initial pull");
    assert!(
        fs::metadata(ro_guest_tmp.path().join("host_new.txt"))
            .unwrap()
            .permissions()
            .readonly()
    );
    let mut perms = fs::metadata(ro_guest_tmp.path().join("host_new.txt"))
        .unwrap()
        .permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(ro_guest_tmp.path().join("host_new.txt"), perms).unwrap();
    fs::write(ro_guest_tmp.path().join("host_new.txt"), b"tampered!").unwrap();
    fs::write(ro_guest_tmp.path().join("illegal.txt"), b"nope").unwrap();
    ro_engine.sync_once().expect("ro reconcile");
    assert_eq!(
        fs::read(ro_guest_tmp.path().join("host_new.txt")).unwrap(),
        b"from-host"
    );
    assert!(!ro_guest_tmp.path().join("illegal.txt").exists());
    assert_eq!(
        fs::read(host_tmp.path().join("host_new.txt")).unwrap(),
        b"from-host"
    );

    // 6. Background polling handle propagates mutations and stops cleanly on drop
    let bg_guest = TempDirGuard::new("sync-bg-guest");
    let spec = GuestBindMountSpec {
        vol_id: 0,
        target: bg_guest.path().to_string_lossy().into_owned(),
        read_only: false,
    };
    let mut handle = DirSyncHandle::start(&spec, rpc, Duration::from_millis(40)).expect("start handle");
    fs::write(bg_guest.path().join("bg.txt"), b"bg-sync-ok").unwrap();
    let mut ok = false;
    for _ in 0..40 {
        if host_tmp.path().join("bg.txt").exists() {
            ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    handle.stop();
    assert!(ok, "background sync did not propagate bg.txt to host");
    assert_eq!(fs::read(host_tmp.path().join("bg.txt")).unwrap(), b"bg-sync-ok");
}

#[test]
fn cidr_to_ip_and_netmask_cases() {
    assert_eq!(
        cidr_to_ip_and_netmask("10.88.0.2/24").unwrap(),
        ("10.88.0.2".to_string(), "255.255.255.0".to_string())
    );
    assert_eq!(
        cidr_to_ip_and_netmask("192.168.1.5/16").unwrap(),
        ("192.168.1.5".to_string(), "255.255.0.0".to_string())
    );
    assert_eq!(
        cidr_to_ip_and_netmask("10.0.0.1/32").unwrap(),
        ("10.0.0.1".to_string(), "255.255.255.255".to_string())
    );
    assert_eq!(
        cidr_to_ip_and_netmask("0.0.0.0/0").unwrap(),
        ("0.0.0.0".to_string(), "0.0.0.0".to_string())
    );
    assert!(cidr_to_ip_and_netmask("10.0.0.1/33").is_err());
    assert!(cidr_to_ip_and_netmask("999.0.0.1/24").is_err());
}
