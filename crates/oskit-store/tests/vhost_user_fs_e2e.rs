use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use oskit_store::*;
use uuid::Uuid;

fn test_root(name: &str) -> PathBuf {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.tmp/test-store");
    fs::create_dir_all(&base).expect("create .tmp/test-store");
    let base = fs::canonicalize(&base).unwrap_or(base);
    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let dir = base.join(format!("{name}-{short_id}"));
    fs::create_dir_all(&dir).expect("create test root under .tmp/test-store");
    dir
}

struct CleanupDir(PathBuf);

impl Drop for CleanupDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn volume_all_fs_types_metadata_persistence() {
    let dir = test_root("l2-all-fs");
    let _guard = CleanupDir(dir.clone());
    let vols = VolumeManager::new(dir.join("volumes")).expect("create VolumeManager");

    let cases = [
        ("vol-ext4", VolumeFsType::Ext4),
        ("vol-fast", VolumeFsType::Ext4FastCache),
        ("vol-ntfs", VolumeFsType::Ntfs),
        ("vol-apfs", VolumeFsType::Apfs),
        ("vol-raw", VolumeFsType::Raw),
    ];

    for (name, fs_type) in cases {
        let mut labels = BTreeMap::new();
        labels.insert("kind".to_string(), format!("{fs_type:?}"));
        let created = vols
            .create_volume(
                name,
                VolumeCreateOpts {
                    size_bytes: Some(32 * 1024 * 1024),
                    fs_type,
                    driver_opts: BTreeMap::new(),
                    labels: labels.clone(),
                },
            )
            .unwrap_or_else(|e| panic!("create {name} ({fs_type:?}) failed: {e}"));

        assert_eq!(created.metadata.fs_type, fs_type);
        assert_eq!(created.metadata.size_bytes, 32 * 1024 * 1024);
        assert_eq!(created.metadata.labels, labels);
        assert!(created.path.is_file());
        if fs_type == VolumeFsType::Raw {
            assert!(!created.metadata.formatted);
            assert!(created.metadata.format_note.is_none());
        } else if !created.metadata.formatted {
            assert_eq!(
                created.metadata.format_note.as_deref(),
                Some("deferred to guest oskit-agent auto-format on first mount")
            );
        }

        // Re-open VolumeManager from disk and verify metadata persistence.
        let reloaded = VolumeManager::new(dir.join("volumes")).unwrap();
        let inspected = reloaded.inspect_volume(name).unwrap();
        assert_eq!(inspected.metadata, created.metadata);
    }

    let list = vols.list_volumes().unwrap();
    assert_eq!(list.len(), cases.len());
}

#[cfg(target_os = "linux")]
mod unix_e2e {
    use super::*;
    use std::fs::OpenOptions;
    use std::io;
    use std::os::unix::io::{AsRawFd, RawFd};
    use std::os::unix::net::UnixStream;
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{Ordering, fence};

    use sha2::{Digest, Sha256};

    const VHOST_USER_VERSION: u32 = 0x1;
    const VHOST_USER_REPLY_MASK: u32 = 0x4;
    const VHOST_USER_NEED_REPLY_MASK: u32 = 0x8;

    const VHOST_USER_GET_FEATURES: u32 = 1;
    const VHOST_USER_SET_FEATURES: u32 = 2;
    const VHOST_USER_SET_OWNER: u32 = 3;
    const VHOST_USER_SET_MEM_TABLE: u32 = 5;
    const VHOST_USER_SET_VRING_NUM: u32 = 8;
    const VHOST_USER_SET_VRING_ADDR: u32 = 9;
    const VHOST_USER_SET_VRING_BASE: u32 = 10;
    const VHOST_USER_GET_VRING_BASE: u32 = 11;
    const VHOST_USER_SET_VRING_KICK: u32 = 12;
    const VHOST_USER_SET_VRING_CALL: u32 = 13;
    const VHOST_USER_GET_PROTOCOL_FEATURES: u32 = 15;
    const VHOST_USER_SET_PROTOCOL_FEATURES: u32 = 16;
    const VHOST_USER_GET_QUEUE_NUM: u32 = 17;
    const VHOST_USER_SET_VRING_ENABLE: u32 = 18;
    const VHOST_USER_GET_MAX_MEM_SLOTS: u32 = 36;
    const VHOST_USER_ADD_MEM_REGION: u32 = 37;
    const VHOST_USER_REM_MEM_REGION: u32 = 38;

    const VHOST_USER_PROTOCOL_F_MQ: u64 = 1 << 0;
    const VHOST_USER_PROTOCOL_F_REPLY_ACK: u64 = 1 << 3;
    const VHOST_USER_PROTOCOL_F_CONFIGURE_MEM_SLOTS: u64 = 1 << 15;

    const VRING_DESC_F_NEXT: u16 = 1;
    const VRING_DESC_F_WRITE: u16 = 2;
    const VRING_DESC_F_INDIRECT: u16 = 4;

    const FUSE_LOOKUP: u32 = 1;
    const FUSE_FORGET: u32 = 2;
    const FUSE_MKDIR: u32 = 9;
    const FUSE_UNLINK: u32 = 10;
    const FUSE_RENAME: u32 = 12;
    const FUSE_READ: u32 = 15;
    const FUSE_WRITE: u32 = 16;
    const FUSE_RELEASE: u32 = 18;
    const FUSE_INIT: u32 = 26;
    const FUSE_OPENDIR: u32 = 27;
    const FUSE_RELEASEDIR: u32 = 29;
    const FUSE_CREATE: u32 = 35;
    const FUSE_READDIRPLUS: u32 = 44;
    const FUSE_DO_READDIRPLUS: u32 = 1 << 13;
    const FUSE_MAX_PAGES: u32 = 1 << 22;

    const QSIZE: usize = 64;
    const GUEST_MEM_SIZE: usize = 2 * 1024 * 1024;
    const GUEST_GPA_BASE: u64 = 0x1000_0000;
    const DESC_OFF: usize = 0x0000;
    const AVAIL_OFF: usize = 0x1000;
    const USED_OFF: usize = 0x2000;
    const INDIRECT_OFF: usize = 0x3000;
    const REQ_BUF_OFF: usize = 0x10000;
    const RESP_BUF_OFF: usize = 0x50000;

    struct OwnedFd(RawFd);
    impl OwnedFd {
        fn new_eventfd() -> Self {
            let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
            assert!(fd >= 0, "eventfd failed: {}", io::Error::last_os_error());
            Self(fd)
        }
        fn as_raw(&self) -> RawFd {
            self.0
        }
        fn signal(&self) {
            let val = 1u64.to_ne_bytes();
            let n = unsafe { libc::write(self.0, val.as_ptr() as *const libc::c_void, 8) };
            assert_eq!(n, 8);
        }
        fn wait_readable(&self, timeout_ms: i32) -> u64 {
            let mut pfd = libc::pollfd {
                fd: self.0,
                events: libc::POLLIN,
                revents: 0,
            };
            let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            assert!(ret > 0, "timed out waiting for call_fd interrupt");
            let mut buf = [0u8; 8];
            let n = unsafe { libc::read(self.0, buf.as_mut_ptr() as *mut libc::c_void, 8) };
            assert_eq!(n, 8);
            u64::from_ne_bytes(buf)
        }
    }
    impl Drop for OwnedFd {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }

    struct SharedMem {
        _file: fs::File,
        ptr: *mut u8,
        len: usize,
    }
    impl SharedMem {
        fn create(path: &PathBuf, len: usize) -> Self {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)
                .unwrap();
            file.set_len(len as u64).unwrap();
            let ptr = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    file.as_raw_fd(),
                    0,
                )
            };
            assert_ne!(ptr, libc::MAP_FAILED);
            Self {
                _file: file,
                ptr: ptr as *mut u8,
                len,
            }
        }
        fn raw_fd(&self) -> RawFd {
            self._file.as_raw_fd()
        }
        fn hva(&self) -> u64 {
            self.ptr as u64
        }
        unsafe fn write_bytes(&self, off: usize, data: &[u8]) {
            assert!(off + data.len() <= self.len);
            unsafe { ptr::copy_nonoverlapping(data.as_ptr(), self.ptr.add(off), data.len()) };
        }
        unsafe fn read_bytes(&self, off: usize, len: usize) -> Vec<u8> {
            assert!(off + len <= self.len);
            let mut out = vec![0u8; len];
            unsafe { ptr::copy_nonoverlapping(self.ptr.add(off), out.as_mut_ptr(), len) };
            out
        }
        unsafe fn write_desc(&self, table_off: usize, idx: usize, addr: u64, len: u32, flags: u16, next: u16) {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&addr.to_le_bytes());
            b[8..12].copy_from_slice(&len.to_le_bytes());
            b[12..14].copy_from_slice(&flags.to_le_bytes());
            b[14..16].copy_from_slice(&next.to_le_bytes());
            unsafe { self.write_bytes(table_off + idx * 16, &b) };
        }
    }
    impl Drop for SharedMem {
        fn drop(&mut self) {
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
        }
    }

    fn send_vhost_msg(stream: &UnixStream, request: u32, need_reply: bool, payload: &[u8], fds: &[RawFd]) {
        let mut hdr = [0u8; 12];
        hdr[0..4].copy_from_slice(&request.to_le_bytes());
        let mut flags = VHOST_USER_VERSION;
        if need_reply {
            flags |= VHOST_USER_NEED_REPLY_MASK;
        }
        hdr[4..8].copy_from_slice(&flags.to_le_bytes());
        hdr[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());

        let mut frame = Vec::with_capacity(12 + payload.len());
        frame.extend_from_slice(&hdr);
        frame.extend_from_slice(payload);

        let mut iov = libc::iovec {
            iov_base: frame.as_ptr() as *mut libc::c_void,
            iov_len: frame.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;

        let mut cmsg_buf: Vec<u64>;
        if !fds.is_empty() {
            let fd_bytes = fds.len() * std::mem::size_of::<RawFd>();
            let space = unsafe { libc::CMSG_SPACE(fd_bytes as _) as usize };
            cmsg_buf = vec![0u64; space.div_ceil(8)];
            msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = space as _;
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(fd_bytes as _) as _;
                let data_ptr = libc::CMSG_DATA(cmsg) as *mut RawFd;
                for (i, &fd) in fds.iter().enumerate() {
                    ptr::write_unaligned(data_ptr.add(i), fd);
                }
            }
        }
        let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, 0) };
        assert_eq!(n as usize, frame.len(), "sendmsg failed: {}", io::Error::last_os_error());
    }

    fn recv_vhost_reply(stream: &UnixStream, expected_req: u32) -> Vec<u8> {
        let mut hdr = [0u8; 12];
        recv_exact(stream.as_raw_fd(), &mut hdr);
        let req = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let flags = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        let size = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
        assert_eq!(req, expected_req);
        assert_ne!(flags & VHOST_USER_REPLY_MASK, 0);
        let mut body = vec![0u8; size as usize];
        if size > 0 {
            recv_exact(stream.as_raw_fd(), &mut body);
        }
        body
    }

    fn recv_vhost_u64(stream: &UnixStream, expected_req: u32) -> u64 {
        let b = recv_vhost_reply(stream, expected_req);
        assert_eq!(b.len(), 8);
        u64::from_le_bytes(b.try_into().unwrap())
    }

    fn recv_exact(fd: RawFd, buf: &mut [u8]) {
        let mut off = 0;
        while off < buf.len() {
            let n = unsafe {
                libc::recv(
                    fd,
                    buf.as_mut_ptr().add(off) as *mut libc::c_void,
                    buf.len() - off,
                    0,
                )
            };
            assert!(n > 0, "recv failed or EOF: {}", io::Error::last_os_error());
            off += n as usize;
        }
    }

    fn build_fuse_req(opcode: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let total = 40 + body.len();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&opcode.to_le_bytes());
        out.extend_from_slice(&unique.to_le_bytes());
        out.extend_from_slice(&nodeid.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // uid
        out.extend_from_slice(&0u32.to_le_bytes()); // gid
        out.extend_from_slice(&123u32.to_le_bytes()); // pid
        out.extend_from_slice(&0u32.to_le_bytes()); // padding
        out.extend_from_slice(body);
        out
    }

    struct QemuClient {
        stream: UnixStream,
        mem: SharedMem,
        kick: OwnedFd,
        call: OwnedFd,
        avail_idx: u16,
        used_idx: u16,
        next_unique: u64,
    }

    impl QemuClient {
        fn connect(sock_path: &PathBuf, mem_path: &PathBuf, use_add_mem_region: bool) -> Self {
            let stream = UnixStream::connect(sock_path).expect("connect vhost-user-fs socket");
            let mem = SharedMem::create(mem_path, GUEST_MEM_SIZE);
            let kick = OwnedFd::new_eventfd();
            let call = OwnedFd::new_eventfd();

            // Handshake: features + protocol features + owner + queue num + max mem slots.
            send_vhost_msg(&stream, VHOST_USER_GET_FEATURES, false, &[], &[]);
            let features = recv_vhost_u64(&stream, VHOST_USER_GET_FEATURES);
            assert_ne!(features & (1u64 << 32), 0); // VIRTIO_F_VERSION_1
            assert_ne!(features & (1u64 << 30), 0); // VHOST_USER_F_PROTOCOL_FEATURES
            assert_ne!(features & (1u64 << 28), 0); // VIRTIO_RING_F_INDIRECT_DESC

            send_vhost_msg(&stream, VHOST_USER_GET_PROTOCOL_FEATURES, false, &[], &[]);
            let pfeat = recv_vhost_u64(&stream, VHOST_USER_GET_PROTOCOL_FEATURES);
            assert_ne!(pfeat & VHOST_USER_PROTOCOL_F_MQ, 0);
            assert_ne!(pfeat & VHOST_USER_PROTOCOL_F_REPLY_ACK, 0);
            assert_ne!(pfeat & VHOST_USER_PROTOCOL_F_CONFIGURE_MEM_SLOTS, 0);

            send_vhost_msg(&stream, VHOST_USER_SET_PROTOCOL_FEATURES, false, &pfeat.to_le_bytes(), &[]);
            send_vhost_msg(&stream, VHOST_USER_SET_OWNER, true, &[], &[]);
            assert_eq!(recv_vhost_u64(&stream, VHOST_USER_SET_OWNER), 0);

            send_vhost_msg(&stream, VHOST_USER_SET_FEATURES, true, &features.to_le_bytes(), &[]);
            assert_eq!(recv_vhost_u64(&stream, VHOST_USER_SET_FEATURES), 0);

            send_vhost_msg(&stream, VHOST_USER_GET_QUEUE_NUM, false, &[], &[]);
            assert!(recv_vhost_u64(&stream, VHOST_USER_GET_QUEUE_NUM) >= 2);

            send_vhost_msg(&stream, VHOST_USER_GET_MAX_MEM_SLOTS, false, &[], &[]);
            assert!(recv_vhost_u64(&stream, VHOST_USER_GET_MAX_MEM_SLOTS) >= 32);

            // Map guest RAM via SET_MEM_TABLE or ADD_MEM_REGION.
            if use_add_mem_region {
                let mut reg = [0u8; 40];
                reg[8..16].copy_from_slice(&GUEST_GPA_BASE.to_le_bytes());
                reg[16..24].copy_from_slice(&(GUEST_MEM_SIZE as u64).to_le_bytes());
                reg[24..32].copy_from_slice(&mem.hva().to_le_bytes());
                reg[32..40].copy_from_slice(&0u64.to_le_bytes());
                send_vhost_msg(&stream, VHOST_USER_ADD_MEM_REGION, true, &reg, &[mem.raw_fd()]);
                assert_eq!(recv_vhost_u64(&stream, VHOST_USER_ADD_MEM_REGION), 0);
            } else {
                let mut tbl = [0u8; 8 + 32];
                tbl[0..4].copy_from_slice(&1u32.to_le_bytes());
                tbl[8..16].copy_from_slice(&GUEST_GPA_BASE.to_le_bytes());
                tbl[16..24].copy_from_slice(&(GUEST_MEM_SIZE as u64).to_le_bytes());
                tbl[24..32].copy_from_slice(&mem.hva().to_le_bytes());
                tbl[32..40].copy_from_slice(&0u64.to_le_bytes());
                send_vhost_msg(&stream, VHOST_USER_SET_MEM_TABLE, true, &tbl, &[mem.raw_fd()]);
                assert_eq!(recv_vhost_u64(&stream, VHOST_USER_SET_MEM_TABLE), 0);
            }

            // Configure request queue 1 (queue 0 is hiprio).
            let mut vring_num = [0u8; 8];
            vring_num[0..4].copy_from_slice(&1u32.to_le_bytes());
            vring_num[4..8].copy_from_slice(&(QSIZE as u32).to_le_bytes());
            send_vhost_msg(&stream, VHOST_USER_SET_VRING_NUM, true, &vring_num, &[]);
            assert_eq!(recv_vhost_u64(&stream, VHOST_USER_SET_VRING_NUM), 0);

            let mut vring_base = [0u8; 8];
            vring_base[0..4].copy_from_slice(&1u32.to_le_bytes());
            send_vhost_msg(&stream, VHOST_USER_SET_VRING_BASE, true, &vring_base, &[]);
            assert_eq!(recv_vhost_u64(&stream, VHOST_USER_SET_VRING_BASE), 0);

            let mut vring_addr = [0u8; 40];
            vring_addr[0..4].copy_from_slice(&1u32.to_le_bytes());
            vring_addr[8..16].copy_from_slice(&(mem.hva() + DESC_OFF as u64).to_le_bytes());
            vring_addr[16..24].copy_from_slice(&(mem.hva() + USED_OFF as u64).to_le_bytes());
            vring_addr[24..32].copy_from_slice(&(mem.hva() + AVAIL_OFF as u64).to_le_bytes());
            send_vhost_msg(&stream, VHOST_USER_SET_VRING_ADDR, true, &vring_addr, &[]);
            assert_eq!(recv_vhost_u64(&stream, VHOST_USER_SET_VRING_ADDR), 0);

            send_vhost_msg(&stream, VHOST_USER_SET_VRING_KICK, true, &1u64.to_le_bytes(), &[kick.as_raw()]);
            assert_eq!(recv_vhost_u64(&stream, VHOST_USER_SET_VRING_KICK), 0);

            send_vhost_msg(&stream, VHOST_USER_SET_VRING_CALL, true, &1u64.to_le_bytes(), &[call.as_raw()]);
            assert_eq!(recv_vhost_u64(&stream, VHOST_USER_SET_VRING_CALL), 0);

            let mut vring_en = [0u8; 8];
            vring_en[0..4].copy_from_slice(&1u32.to_le_bytes());
            vring_en[4..8].copy_from_slice(&1u32.to_le_bytes());
            send_vhost_msg(&stream, VHOST_USER_SET_VRING_ENABLE, true, &vring_en, &[]);
            assert_eq!(recv_vhost_u64(&stream, VHOST_USER_SET_VRING_ENABLE), 0);

            Self {
                stream,
                mem,
                kick,
                call,
                avail_idx: 0,
                used_idx: 0,
                next_unique: 1,
            }
        }

        fn send_fuse_raw(&mut self, opcode: u32, nodeid: u64, body: &[u8], indirect: bool, expect_reply: bool) -> (i32, Vec<u8>) {
            let unique = self.next_unique;
            self.next_unique += 1;
            let req = build_fuse_req(opcode, unique, nodeid, body);
            let resp_cap = 256 * 1024usize;
            assert!(REQ_BUF_OFF + req.len() <= RESP_BUF_OFF);

            unsafe {
                self.mem.write_bytes(REQ_BUF_OFF, &req);
                let head = (self.avail_idx as usize) % QSIZE;
                if indirect {
                    // Build 3-segment indirect table: header (40B) -> body -> writable resp.
                    self.mem.write_desc(
                        INDIRECT_OFF,
                        0,
                        GUEST_GPA_BASE + REQ_BUF_OFF as u64,
                        40,
                        VRING_DESC_F_NEXT,
                        1,
                    );
                    self.mem.write_desc(
                        INDIRECT_OFF,
                        1,
                        GUEST_GPA_BASE + (REQ_BUF_OFF + 40) as u64,
                        (req.len() - 40) as u32,
                        if expect_reply { VRING_DESC_F_NEXT } else { 0 },
                        2,
                    );
                    if expect_reply {
                        self.mem.write_desc(
                            INDIRECT_OFF,
                            2,
                            GUEST_GPA_BASE + RESP_BUF_OFF as u64,
                            resp_cap as u32,
                            VRING_DESC_F_WRITE,
                            0,
                        );
                    }
                    let ind_count = if expect_reply { 3 } else { 2 };
                    self.mem.write_desc(
                        DESC_OFF,
                        head,
                        GUEST_GPA_BASE + INDIRECT_OFF as u64,
                        (ind_count * 16) as u32,
                        VRING_DESC_F_INDIRECT,
                        0,
                    );
                } else {
                    self.mem.write_desc(
                        DESC_OFF,
                        head,
                        GUEST_GPA_BASE + REQ_BUF_OFF as u64,
                        req.len() as u32,
                        if expect_reply { VRING_DESC_F_NEXT } else { 0 },
                        ((head + 1) % QSIZE) as u16,
                    );
                    if expect_reply {
                        self.mem.write_desc(
                            DESC_OFF,
                            (head + 1) % QSIZE,
                            GUEST_GPA_BASE + RESP_BUF_OFF as u64,
                            resp_cap as u32,
                            VRING_DESC_F_WRITE,
                            0,
                        );
                    }
                }
                let slot_off = AVAIL_OFF + 4 + (self.avail_idx as usize % QSIZE) * 2;
                self.mem.write_bytes(slot_off, &(head as u16).to_le_bytes());
                fence(Ordering::SeqCst);
                self.avail_idx = self.avail_idx.wrapping_add(1);
                self.mem.write_bytes(AVAIL_OFF + 2, &self.avail_idx.to_le_bytes());
                fence(Ordering::SeqCst);
            }
            self.kick.signal();
            let _ = self.call.wait_readable(5000);

            let used_idx_bytes = unsafe { self.mem.read_bytes(USED_OFF + 2, 2) };
            let new_used_idx = u16::from_le_bytes(used_idx_bytes.try_into().unwrap());
            assert_eq!(new_used_idx, self.used_idx.wrapping_add(1));
            let elem_off = USED_OFF + 4 + (self.used_idx as usize % QSIZE) * 8;
            let elem = unsafe { self.mem.read_bytes(elem_off, 8) };
            let used_len = u32::from_le_bytes(elem[4..8].try_into().unwrap()) as usize;
            self.used_idx = new_used_idx;

            if !expect_reply {
                assert_eq!(used_len, 0);
                return (0, Vec::new());
            }

            let resp = unsafe { self.mem.read_bytes(RESP_BUF_OFF, used_len) };
            assert!(resp.len() >= 16);
            let out_len = u32::from_le_bytes(resp[0..4].try_into().unwrap()) as usize;
            let err = i32::from_le_bytes(resp[4..8].try_into().unwrap());
            let out_unique = u64::from_le_bytes(resp[8..16].try_into().unwrap());
            assert_eq!(out_len, resp.len());
            assert_eq!(out_unique, unique);
            (err, resp[16..].to_vec())
        }

        fn send_fuse(&mut self, opcode: u32, nodeid: u64, body: &[u8]) -> (i32, Vec<u8>) {
            self.send_fuse_raw(opcode, nodeid, body, false, true)
        }
    }

    #[test]
    fn vhost_user_fs_qemu_protocol_full_roundtrip_and_ro_erofs() {
        let dir = test_root("vf");
        let _guard = CleanupDir(dir.clone());
        let shared = dir.join("shared");
        fs::create_dir_all(&shared).unwrap();
        let sock = dir.join("fs.sock");

        let server = Arc::new(HostFsServer::new(&shared, false).unwrap());
        let daemon = VhostUserFsDaemon::spawn(&sock, Arc::clone(&server)).expect("spawn daemon");
        assert_eq!(daemon.socket_path(), sock.as_path());

        let mut client = QemuClient::connect(&sock, &dir.join("guest-ram.bin"), false);

        // 1. FUSE_INIT 7.31
        let mut init_in = [0u8; 16];
        init_in[0..4].copy_from_slice(&7u32.to_le_bytes());
        init_in[4..8].copy_from_slice(&31u32.to_le_bytes());
        init_in[8..12].copy_from_slice(&(128 * 1024u32).to_le_bytes());
        init_in[12..16].copy_from_slice(&(FUSE_DO_READDIRPLUS | FUSE_MAX_PAGES).to_le_bytes());
        let (err, init_out) = client.send_fuse(FUSE_INIT, 0, &init_in);
        assert_eq!(err, 0);
        assert_eq!(u32::from_le_bytes(init_out[0..4].try_into().unwrap()), 7);
        assert_eq!(u32::from_le_bytes(init_out[4..8].try_into().unwrap()), 31);
        assert_eq!(
            u32::from_le_bytes(init_out[20..24].try_into().unwrap()),
            DEFAULT_MAX_WRITE
        );

        // 2. FUSE_CREATE using indirect descriptor table!
        let mut create_in = Vec::new();
        create_in.extend_from_slice(&0o2u32.to_le_bytes()); // O_RDWR
        create_in.extend_from_slice(&0o644u32.to_le_bytes());
        create_in.extend_from_slice(&0u32.to_le_bytes());
        create_in.extend_from_slice(&0u32.to_le_bytes());
        create_in.extend_from_slice(b"hello.bin\0");
        let (err, create_out) = client.send_fuse_raw(FUSE_CREATE, 1, &create_in, true, true);
        assert_eq!(err, 0);
        assert_eq!(create_out.len(), 144);
        let file_ino = u64::from_le_bytes(create_out[0..8].try_into().unwrap());
        let file_fh = u64::from_le_bytes(create_out[128..136].try_into().unwrap());
        assert!(file_ino >= 2);

        // 3. FUSE_WRITE (100 KiB payload)
        let payload: Vec<u8> = (0..102_400).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect();
        let expected_sha = Sha256::digest(&payload);
        let mut write_in = Vec::with_capacity(40 + payload.len());
        write_in.extend_from_slice(&file_fh.to_le_bytes());
        write_in.extend_from_slice(&0u64.to_le_bytes());
        write_in.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        write_in.extend_from_slice(&[0u8; 20]);
        write_in.extend_from_slice(&payload);
        let (err, write_out) = client.send_fuse(FUSE_WRITE, file_ino, &write_in);
        assert_eq!(err, 0);
        assert_eq!(
            u32::from_le_bytes(write_out[0..4].try_into().unwrap()) as usize,
            payload.len()
        );

        // 4. FUSE_LOOKUP
        let (err, lookup_out) = client.send_fuse(FUSE_LOOKUP, 1, b"hello.bin\0");
        assert_eq!(err, 0);
        let lookup_ino = u64::from_le_bytes(lookup_out[0..8].try_into().unwrap());
        assert_eq!(lookup_ino, file_ino);
        let lookup_size = u64::from_le_bytes(lookup_out[48..56].try_into().unwrap());
        assert_eq!(lookup_size as usize, payload.len());

        // 5. FUSE_READ
        let mut read_in = [0u8; 40];
        read_in[0..8].copy_from_slice(&file_fh.to_le_bytes());
        read_in[8..16].copy_from_slice(&0u64.to_le_bytes());
        read_in[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        let (err, read_out) = client.send_fuse(FUSE_READ, file_ino, &read_in);
        assert_eq!(err, 0);
        assert_eq!(Sha256::digest(&read_out), expected_sha);

        // Release file handle.
        let mut rel_in = [0u8; 24];
        rel_in[0..8].copy_from_slice(&file_fh.to_le_bytes());
        assert_eq!(client.send_fuse(FUSE_RELEASE, file_ino, &rel_in).0, 0);

        // 6. FUSE_MKDIR + FUSE_READDIRPLUS
        let mut mkdir_in = Vec::new();
        mkdir_in.extend_from_slice(&0o755u32.to_le_bytes());
        mkdir_in.extend_from_slice(&0u32.to_le_bytes());
        mkdir_in.extend_from_slice(b"sub\0");
        let (err, mkdir_out) = client.send_fuse(FUSE_MKDIR, 1, &mkdir_in);
        assert_eq!(err, 0);
        let sub_ino = u64::from_le_bytes(mkdir_out[0..8].try_into().unwrap());

        let (err, od_out) = client.send_fuse(FUSE_OPENDIR, 1, &[0u8; 8]);
        assert_eq!(err, 0);
        let dir_fh = u64::from_le_bytes(od_out[0..8].try_into().unwrap());
        let mut rd_in = [0u8; 40];
        rd_in[0..8].copy_from_slice(&dir_fh.to_le_bytes());
        rd_in[8..16].copy_from_slice(&0u64.to_le_bytes());
        rd_in[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let (err, rd_out) = client.send_fuse(FUSE_READDIRPLUS, 1, &rd_in);
        assert_eq!(err, 0);
        let mut names = Vec::new();
        let mut pos = 0usize;
        while pos + 152 <= rd_out.len() {
            let namelen = u32::from_le_bytes(rd_out[pos + 144..pos + 148].try_into().unwrap()) as usize;
            let name = std::str::from_utf8(&rd_out[pos + 152..pos + 152 + namelen]).unwrap();
            names.push(name.to_string());
            pos += 152 + ((namelen + 7) & !7);
        }
        assert!(names.contains(&".".to_string()));
        assert!(names.contains(&"..".to_string()));
        assert!(names.contains(&"hello.bin".to_string()));
        assert!(names.contains(&"sub".to_string()));
        let mut rel_dir = [0u8; 24];
        rel_dir[0..8].copy_from_slice(&dir_fh.to_le_bytes());
        assert_eq!(client.send_fuse(FUSE_RELEASEDIR, 1, &rel_dir).0, 0);

        // 7. FUSE_RENAME hello.bin -> sub/moved.bin and verify SHA-256 on host disk.
        let mut ren_in = Vec::new();
        ren_in.extend_from_slice(&sub_ino.to_le_bytes());
        ren_in.extend_from_slice(b"hello.bin\0moved.bin\0");
        assert_eq!(client.send_fuse(FUSE_RENAME, 1, &ren_in).0, 0);
        assert!(!shared.join("hello.bin").exists());
        let host_bytes = fs::read(shared.join("sub/moved.bin")).unwrap();
        assert_eq!(Sha256::digest(&host_bytes), expected_sha);

        // Verify inode table followed rename.
        let (err, moved_read) = client.send_fuse(FUSE_LOOKUP, sub_ino, b"moved.bin\0");
        assert_eq!(err, 0);
        assert_eq!(u64::from_le_bytes(moved_read[0..8].try_into().unwrap()), file_ino);

        // 8. FUSE_UNLINK + FUSE_FORGET
        assert_eq!(client.send_fuse(FUSE_UNLINK, sub_ino, b"moved.bin\0").0, 0);
        assert!(!shared.join("sub/moved.bin").exists());
        client.send_fuse_raw(FUSE_FORGET, file_ino, &1u64.to_le_bytes(), false, false);

        // Verify GET_VRING_BASE stops queue and returns processed avail idx.
        let mut get_base = [0u8; 8];
        get_base[0..4].copy_from_slice(&1u32.to_le_bytes());
        send_vhost_msg(&client.stream, VHOST_USER_GET_VRING_BASE, false, &get_base, &[]);
        let base_resp = recv_vhost_reply(&client.stream, VHOST_USER_GET_VRING_BASE);
        assert_eq!(u32::from_le_bytes(base_resp[0..4].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_le_bytes(base_resp[4..8].try_into().unwrap()),
            client.avail_idx as u32
        );

        // Disconnect client 1 and test reconnect + ADD_MEM_REGION / REM_MEM_REGION!
        drop(client);
        let mut client2 = QemuClient::connect(&sock, &dir.join("guest-ram-2.bin"), true);
        let (err, _) = client2.send_fuse(FUSE_INIT, 0, &init_in);
        assert_eq!(err, 0);
        let mut rem_reg = [0u8; 40];
        rem_reg[8..16].copy_from_slice(&GUEST_GPA_BASE.to_le_bytes());
        rem_reg[16..24].copy_from_slice(&(GUEST_MEM_SIZE as u64).to_le_bytes());
        send_vhost_msg(&client2.stream, VHOST_USER_REM_MEM_REGION, true, &rem_reg, &[]);
        assert_eq!(recv_vhost_u64(&client2.stream, VHOST_USER_REM_MEM_REGION), 0);
        drop(client2);

        assert_eq!(server.active_handle_count(), 0);
        daemon.shutdown();
        drop(daemon);
        assert!(!sock.exists(), "socket file should be removed on Drop");

        // 9. Read-only mode must return -EROFS (-30).
        let ro_sock = dir.join("vhost-ro.sock");
        let ro_server = Arc::new(HostFsServer::new(&shared, true).unwrap());
        let ro_daemon = VhostUserFsDaemon::spawn(&ro_sock, ro_server).unwrap();
        let mut ro_client = QemuClient::connect(&ro_sock, &dir.join("guest-ram-ro.bin"), false);
        assert_eq!(ro_client.send_fuse(FUSE_INIT, 0, &init_in).0, 0);
        assert_eq!(ro_client.send_fuse(FUSE_CREATE, 1, &create_in).0, -30);
        assert_eq!(ro_client.send_fuse(FUSE_MKDIR, 1, &mkdir_in).0, -30);
        drop(ro_client);
        drop(ro_daemon);
        assert!(!ro_sock.exists());
    }
}
