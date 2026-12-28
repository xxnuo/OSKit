use crate::frame::{ProtoError, MAX_PAYLOAD_LEN};

// ============================================================================
// Normalized protocol constants (OS-independent wire values)
// ============================================================================

// Setattr validity bitmask
pub const SETATTR_MODE: u32 = 1 << 0;
pub const SETATTR_UID: u32 = 1 << 1;
pub const SETATTR_GID: u32 = 1 << 2;
pub const SETATTR_SIZE: u32 = 1 << 3;
pub const SETATTR_ATIME: u32 = 1 << 4;
pub const SETATTR_MTIME: u32 = 1 << 5;
pub const SETATTR_ATIME_NOW: u32 = 1 << 6;
pub const SETATTR_MTIME_NOW: u32 = 1 << 7;
pub const SETATTR_FLAGS: u32 = 1 << 8;
pub const SETATTR_CRTIME: u32 = 1 << 9;

// Normalized rename flags
pub const PROTO_RENAME_NOREPLACE: u32 = 1 << 0;
pub const PROTO_RENAME_EXCHANGE: u32 = 1 << 1;

// Normalized xattr flags
pub const PROTO_XATTR_CREATE: u32 = 1 << 0;
pub const PROTO_XATTR_REPLACE: u32 = 1 << 1;

// Normalized fallocate modes
pub const PROTO_FALLOC_DEFAULT: u32 = 0;
pub const PROTO_FALLOC_KEEP_SIZE: u32 = 1;

// Normalized open flags
pub const PROTO_O_RDONLY: u32 = 0;
pub const PROTO_O_WRONLY: u32 = 1;
pub const PROTO_O_RDWR: u32 = 2;
pub const PROTO_O_ACCMODE: u32 = 3;
pub const PROTO_O_CREAT: u32 = 1 << 2;
pub const PROTO_O_EXCL: u32 = 1 << 3;
pub const PROTO_O_TRUNC: u32 = 1 << 4;
pub const PROTO_O_APPEND: u32 = 1 << 5;
pub const PROTO_O_NONBLOCK: u32 = 1 << 6;
pub const PROTO_O_SYNC: u32 = 1 << 7;
pub const PROTO_O_NOFOLLOW: u32 = 1 << 8;
pub const PROTO_O_DIRECTORY: u32 = 1 << 9;
pub const PROTO_O_DIRECT: u32 = 1 << 10;

// Stateless EOF directory handle flag (bit 62, disjoint from guest DIR_HANDLE_FLAG bit 63)
pub const STATELESS_EOF_DH_FLAG: u64 = 0x4000_0000_0000_0000;

// Default 256 KiB piggyback budget for `OP_OPENDIR` initial directory entries
pub const OPENDIR_INITIAL_BUDGET: usize = 256 * 1024;

// Fused write+close (`OP_WRITE_CLOSE`) flags
pub const WRITE_CLOSE_HAS_DATA: u32 = 1 << 0;
pub const WRITE_CLOSE_SET_MTIME: u32 = 1 << 1;
pub const WRITE_CLOSE_FSYNC: u32 = 1 << 2;
pub const WRITE_CLOSE_DATASYNC: u32 = 1 << 3;

// Micro-batch limits
pub const BATCH_UNLINK_MAX_PATHS: usize = 64;
pub const BATCH_RELEASE_MAX_HANDLES: usize = 256;
pub const BATCH_WRITE_CLOSE_MAX_ITEMS: usize = 64;
pub const BATCH_CREATE_WRITE_CLOSE_MAX_ITEMS: usize = 64;
pub const BATCH_OPENDIR_MAX_DIRS: usize = 32;

// ============================================================================
// Binary cursor helpers
// ============================================================================

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    #[inline]
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[inline]
    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        if self.remaining() < n {
            return Err(ProtoError::MalformedPayload("unexpected EOF in fs payload"));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    #[inline]
    fn get_u8(&mut self) -> Result<u8, ProtoError> {
        Ok(self.read_exact(1)?[0])
    }

    #[inline]
    fn get_u16(&mut self) -> Result<u16, ProtoError> {
        let s = self.read_exact(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    #[inline]
    fn get_u32(&mut self) -> Result<u32, ProtoError> {
        let s = self.read_exact(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    #[inline]
    fn get_i32(&mut self) -> Result<i32, ProtoError> {
        let s = self.read_exact(4)?;
        Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    #[inline]
    fn get_u64(&mut self) -> Result<u64, ProtoError> {
        let s = self.read_exact(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    #[inline]
    fn get_i64(&mut self) -> Result<i64, ProtoError> {
        let s = self.read_exact(8)?;
        Ok(i64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    #[inline]
    fn get_str16(&mut self) -> Result<String, ProtoError> {
        let len = self.get_u16()? as usize;
        let bytes = self.read_exact(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| ProtoError::InvalidUtf8)
    }

    #[inline]
    fn get_bytes32(&mut self) -> Result<Vec<u8>, ProtoError> {
        let len = self.get_u32()? as usize;
        let bytes = self.read_exact(len)?;
        Ok(bytes.to_vec())
    }
}

#[inline]
fn put_str16(out: &mut Vec<u8>, s: &str) -> Result<(), ProtoError> {
    let bytes = s.as_bytes();
    let len = u16::try_from(bytes.len())
        .map_err(|_| ProtoError::MalformedPayload("string length exceeds u16::MAX"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

#[inline]
fn put_bytes32(out: &mut Vec<u8>, b: &[u8]) -> Result<(), ProtoError> {
    let len = u32::try_from(b.len())
        .map_err(|_| ProtoError::MalformedPayload("byte slice exceeds u32::MAX"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

// ============================================================================
// Core Addressing & Attribute Types
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathTarget {
    pub vol_id: u32,
    pub rel_path: String,
}

impl PathTarget {
    pub fn new(vol_id: u32, rel_path: impl Into<String>) -> Self {
        Self {
            vol_id,
            rel_path: rel_path.into(),
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        put_str16(out, &self.rel_path)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(6 + self.rel_path.len());
        self.encode_into(&mut out)?;
        Ok(out)
    }

    fn decode_from(c: &mut Cursor<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            vol_id: c.get_u32()?,
            rel_path: c.get_str16()?,
        })
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Self::decode_from(&mut c)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleTarget {
    pub vol_id: u32,
    pub fh: u64,
}

impl HandleTarget {
    pub const ENCODED_LEN: usize = 12;

    pub const fn new(vol_id: u32, fh: u64) -> Self {
        Self { vol_id, fh }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        out.extend_from_slice(&self.fh.to_le_bytes());
    }

    fn decode_from(c: &mut Cursor<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            vol_id: c.get_u32()?,
            fh: c.get_u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeTarget {
    Path(PathTarget),
    Handle(HandleTarget),
}

impl NodeTarget {
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        match self {
            Self::Path(p) => {
                out.push(0);
                p.encode_into(out)?;
            }
            Self::Handle(h) => {
                out.push(1);
                h.encode_into(out);
            }
        }
        Ok(())
    }

    fn decode_from(c: &mut Cursor<'_>) -> Result<Self, ProtoError> {
        match c.get_u8()? {
            0 => Ok(Self::Path(PathTarget::decode_from(c)?)),
            1 => Ok(Self::Handle(HandleTarget::decode_from(c)?)),
            _ => Err(ProtoError::MalformedPayload("invalid NodeTarget tag")),
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Regular = 1,
    Directory = 2,
    Symlink = 3,
    BlockDevice = 4,
    CharDevice = 5,
    Fifo = 6,
    Socket = 7,
}

impl FileKind {
    pub const fn from_mode(mode: u32) -> Option<Self> {
        match mode & 0o170000 {
            0o100000 => Some(Self::Regular),
            0o040000 => Some(Self::Directory),
            0o120000 => Some(Self::Symlink),
            0o060000 => Some(Self::BlockDevice),
            0o020000 => Some(Self::CharDevice),
            0o010000 => Some(Self::Fifo),
            0o140000 => Some(Self::Socket),
            _ => None,
        }
    }

    pub const fn to_mode_type(self) -> u32 {
        match self {
            Self::Regular => 0o100000,
            Self::Directory => 0o040000,
            Self::Symlink => 0o120000,
            Self::BlockDevice => 0o060000,
            Self::CharDevice => 0o020000,
            Self::Fifo => 0o010000,
            Self::Socket => 0o140000,
        }
    }

    pub const fn to_dirent_type(self) -> u32 {
        match self {
            Self::Fifo => 1,
            Self::CharDevice => 2,
            Self::Directory => 4,
            Self::BlockDevice => 6,
            Self::Regular => 8,
            Self::Symlink => 10,
            Self::Socket => 12,
        }
    }
}

impl TryFrom<u8> for FileKind {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Regular),
            2 => Ok(Self::Directory),
            3 => Ok(Self::Symlink),
            4 => Ok(Self::BlockDevice),
            5 => Ok(Self::CharDevice),
            6 => Ok(Self::Fifo),
            7 => Ok(Self::Socket),
            other => Err(ProtoError::InvalidFileKind(other)),
        }
    }
}

/// Compact fixed-size (100-byte) POSIX/APFS file attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatAttr {
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime_sec: i64,
    pub atime_nsec: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
    pub crtime_sec: i64,
    pub crtime_nsec: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    pub blksize: u32,
    pub flags: u32,
}

impl StatAttr {
    pub const ENCODED_LEN: usize = 100;

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.reserve(Self::ENCODED_LEN);
        out.extend_from_slice(&self.ino.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.blocks.to_le_bytes());
        out.extend_from_slice(&self.atime_sec.to_le_bytes());
        out.extend_from_slice(&self.atime_nsec.to_le_bytes());
        out.extend_from_slice(&self.mtime_sec.to_le_bytes());
        out.extend_from_slice(&self.mtime_nsec.to_le_bytes());
        out.extend_from_slice(&self.ctime_sec.to_le_bytes());
        out.extend_from_slice(&self.ctime_nsec.to_le_bytes());
        out.extend_from_slice(&self.crtime_sec.to_le_bytes());
        out.extend_from_slice(&self.crtime_nsec.to_le_bytes());
        out.extend_from_slice(&self.mode.to_le_bytes());
        out.extend_from_slice(&self.nlink.to_le_bytes());
        out.extend_from_slice(&self.uid.to_le_bytes());
        out.extend_from_slice(&self.gid.to_le_bytes());
        out.extend_from_slice(&self.rdev.to_le_bytes());
        out.extend_from_slice(&self.blksize.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
    }

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        self.encode_into(&mut out);
        out.try_into().expect("StatAttr length is fixed 100 bytes")
    }

    fn decode_from(c: &mut Cursor<'_>) -> Result<Self, ProtoError> {
        if c.remaining() < Self::ENCODED_LEN {
            return Err(ProtoError::MalformedPayload("StatAttr shorter than 100 bytes"));
        }
        Ok(Self {
            ino: c.get_u64()?,
            size: c.get_u64()?,
            blocks: c.get_u64()?,
            atime_sec: c.get_i64()?,
            atime_nsec: c.get_u32()?,
            mtime_sec: c.get_i64()?,
            mtime_nsec: c.get_u32()?,
            ctime_sec: c.get_i64()?,
            ctime_nsec: c.get_u32()?,
            crtime_sec: c.get_i64()?,
            crtime_nsec: c.get_u32()?,
            mode: c.get_u32()?,
            nlink: c.get_u32()?,
            uid: c.get_u32()?,
            gid: c.get_u32()?,
            rdev: c.get_u32()?,
            blksize: c.get_u32()?,
            flags: c.get_u32()?,
        })
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Self::decode_from(&mut c)
    }
}

/// Compact fixed-size (56-byte) filesystem statistics (`OP_STATFS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatFsInfo {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub frsize: u32,
    pub namelen: u32,
    pub flags: u32,
}

impl StatFsInfo {
    pub const ENCODED_LEN: usize = 56;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..8].copy_from_slice(&self.blocks.to_le_bytes());
        out[8..16].copy_from_slice(&self.bfree.to_le_bytes());
        out[16..24].copy_from_slice(&self.bavail.to_le_bytes());
        out[24..32].copy_from_slice(&self.files.to_le_bytes());
        out[32..40].copy_from_slice(&self.ffree.to_le_bytes());
        out[40..44].copy_from_slice(&self.bsize.to_le_bytes());
        out[44..48].copy_from_slice(&self.frsize.to_le_bytes());
        out[48..52].copy_from_slice(&self.namelen.to_le_bytes());
        out[52..56].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        if c.remaining() < Self::ENCODED_LEN {
            return Err(ProtoError::MalformedPayload("StatFsInfo shorter than 56 bytes"));
        }
        Ok(Self {
            blocks: c.get_u64()?,
            bfree: c.get_u64()?,
            bavail: c.get_u64()?,
            files: c.get_u64()?,
            ffree: c.get_u64()?,
            bsize: c.get_u32()?,
            frsize: c.get_u32()?,
            namelen: c.get_u32()?,
            flags: c.get_u32()?,
        })
    }
}

// ============================================================================
// Node & Metadata Opcodes (0x20..=0x2C)
// ============================================================================

pub type LookupReq = PathTarget;
pub type LookupResp = StatAttr;
pub type GetattrResp = StatAttr;
pub type SetattrResp = StatAttr;
pub type SymlinkResp = StatAttr;
pub type MknodResp = StatAttr;
pub type MkdirResp = StatAttr;
pub type LinkResp = StatAttr;
pub type StatfsResp = StatFsInfo;
pub type UnlinkReq = PathTarget;
pub type RmdirReq = PathTarget;
pub type ReadlinkReq = PathTarget;
pub type OpendirReq = PathTarget;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetattrReq {
    pub target: NodeTarget,
}

impl GetattrReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(16);
        self.target.encode_into(&mut out)?;
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            target: NodeTarget::decode_from(&mut c)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetattrReq {
    pub target: NodeTarget,
    pub valid: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime_sec: i64,
    pub atime_nsec: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub crtime_sec: i64,
    pub crtime_nsec: u32,
    pub flags: u32,
}

impl SetattrReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(80);
        self.target.encode_into(&mut out)?;
        out.extend_from_slice(&self.valid.to_le_bytes());
        out.extend_from_slice(&self.mode.to_le_bytes());
        out.extend_from_slice(&self.uid.to_le_bytes());
        out.extend_from_slice(&self.gid.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.atime_sec.to_le_bytes());
        out.extend_from_slice(&self.atime_nsec.to_le_bytes());
        out.extend_from_slice(&self.mtime_sec.to_le_bytes());
        out.extend_from_slice(&self.mtime_nsec.to_le_bytes());
        out.extend_from_slice(&self.crtime_sec.to_le_bytes());
        out.extend_from_slice(&self.crtime_nsec.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        let target = NodeTarget::decode_from(&mut c)?;
        Ok(Self {
            target,
            valid: c.get_u32()?,
            mode: c.get_u32()?,
            uid: c.get_u32()?,
            gid: c.get_u32()?,
            size: c.get_u64()?,
            atime_sec: c.get_i64()?,
            atime_nsec: c.get_u32()?,
            mtime_sec: c.get_i64()?,
            mtime_nsec: c.get_u32()?,
            crtime_sec: c.get_i64()?,
            crtime_nsec: c.get_u32()?,
            flags: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadlinkResp {
    pub target: String,
}

impl ReadlinkResp {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(2 + self.target.len());
        put_str16(&mut out, &self.target)?;
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            target: c.get_str16()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymlinkReq {
    pub vol_id: u32,
    pub link_path: String,
    pub target: String,
}

impl SymlinkReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(8 + self.link_path.len() + self.target.len());
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        put_str16(&mut out, &self.link_path)?;
        put_str16(&mut out, &self.target)?;
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            link_path: c.get_str16()?,
            target: c.get_str16()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MknodReq {
    pub vol_id: u32,
    pub rel_path: String,
    pub mode: u32,
    pub rdev: u32,
    pub umask: u32,
}

impl MknodReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(18 + self.rel_path.len());
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        put_str16(&mut out, &self.rel_path)?;
        out.extend_from_slice(&self.mode.to_le_bytes());
        out.extend_from_slice(&self.rdev.to_le_bytes());
        out.extend_from_slice(&self.umask.to_le_bytes());
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            rel_path: c.get_str16()?,
            mode: c.get_u32()?,
            rdev: c.get_u32()?,
            umask: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MkdirReq {
    pub vol_id: u32,
    pub rel_path: String,
    pub mode: u32,
    pub umask: u32,
}

impl MkdirReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(14 + self.rel_path.len());
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        put_str16(&mut out, &self.rel_path)?;
        out.extend_from_slice(&self.mode.to_le_bytes());
        out.extend_from_slice(&self.umask.to_le_bytes());
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            rel_path: c.get_str16()?,
            mode: c.get_u32()?,
            umask: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameReq {
    pub vol_id: u32,
    pub old_path: String,
    pub new_path: String,
    pub flags: u32,
}

impl RenameReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(12 + self.old_path.len() + self.new_path.len());
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        put_str16(&mut out, &self.old_path)?;
        put_str16(&mut out, &self.new_path)?;
        out.extend_from_slice(&self.flags.to_le_bytes());
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            old_path: c.get_str16()?,
            new_path: c.get_str16()?,
            flags: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkReq {
    pub vol_id: u32,
    pub existing_path: String,
    pub new_path: String,
}

impl LinkReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(8 + self.existing_path.len() + self.new_path.len());
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        put_str16(&mut out, &self.existing_path)?;
        put_str16(&mut out, &self.new_path)?;
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            existing_path: c.get_str16()?,
            new_path: c.get_str16()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatfsReq {
    pub vol_id: u32,
}

impl StatfsReq {
    pub const ENCODED_LEN: usize = 4;

    pub fn encode(&self) -> [u8; 4] {
        self.vol_id.to_le_bytes()
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatchUnlinkReq {
    pub vol_id: u32,
    pub rel_paths: Vec<String>,
}

impl BatchUnlinkReq {
    pub const MAX_PATHS: usize = BATCH_UNLINK_MAX_PATHS;

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        if self.rel_paths.len() > Self::MAX_PATHS {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_UNLINK path count exceeds 64",
            ));
        }
        let mut total: usize = 6;
        for path in &self.rel_paths {
            let entry_len = 2usize
                .checked_add(path.len())
                .ok_or(ProtoError::PayloadTooLarge(u32::MAX))?;
            total = total
                .checked_add(entry_len)
                .ok_or(ProtoError::PayloadTooLarge(u32::MAX))?;
            if total > MAX_PAYLOAD_LEN as usize {
                return Err(ProtoError::PayloadTooLarge(
                    u32::try_from(total).unwrap_or(u32::MAX),
                ));
            }
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        out.extend_from_slice(&(self.rel_paths.len() as u16).to_le_bytes());
        for path in &self.rel_paths {
            put_str16(&mut out, path)?;
        }
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() > MAX_PAYLOAD_LEN as usize {
            return Err(ProtoError::PayloadTooLarge(
                u32::try_from(src.len()).unwrap_or(u32::MAX),
            ));
        }
        let mut c = Cursor::new(src);
        let vol_id = c.get_u32()?;
        let count = c.get_u16()? as usize;
        if count > Self::MAX_PATHS {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_UNLINK path count exceeds 64",
            ));
        }
        if c.remaining() < count * 2 {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_UNLINK payload shorter than path count",
            ));
        }
        let mut rel_paths = Vec::with_capacity(count);
        for _ in 0..count {
            rel_paths.push(c.get_str16()?);
        }
        Ok(Self { vol_id, rel_paths })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatchUnlinkResp {
    pub unlinked: u16,
    pub first_errno: i32,
}

impl BatchUnlinkResp {
    pub const ENCODED_LEN: usize = 6;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..2].copy_from_slice(&self.unlinked.to_le_bytes());
        out[2..6].copy_from_slice(&self.first_errno.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < Self::ENCODED_LEN {
            return Err(ProtoError::MalformedPayload(
                "BatchUnlinkResp shorter than 6 bytes",
            ));
        }
        let mut c = Cursor::new(src);
        Ok(Self {
            unlinked: c.get_u16()?,
            first_errno: c.get_i32()?,
        })
    }
}

// ============================================================================
// File I/O Opcodes (0x30..=0x3B)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenReq {
    pub vol_id: u32,
    pub rel_path: String,
    pub flags: u32,
    pub mode: u32,
}

impl OpenReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(14 + self.rel_path.len());
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        put_str16(&mut out, &self.rel_path)?;
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.mode.to_le_bytes());
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            rel_path: c.get_str16()?,
            flags: c.get_u32()?,
            mode: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenResp {
    pub fh: u64,
    pub open_flags: u32,
    pub attr: StatAttr,
}

impl OpenResp {
    pub const ENCODED_LEN: usize = 12 + StatAttr::ENCODED_LEN;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.fh.to_le_bytes());
        out.extend_from_slice(&self.open_flags.to_le_bytes());
        self.attr.encode_into(&mut out);
        out.try_into().expect("OpenResp length is fixed 112 bytes")
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            fh: c.get_u64()?,
            open_flags: c.get_u32()?,
            attr: StatAttr::decode_from(&mut c)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadReq {
    pub vol_id: u32,
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
}

impl ReadReq {
    pub const ENCODED_LEN: usize = 24;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..4].copy_from_slice(&self.vol_id.to_le_bytes());
        out[4..12].copy_from_slice(&self.fh.to_le_bytes());
        out[12..20].copy_from_slice(&self.offset.to_le_bytes());
        out[20..24].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            fh: c.get_u64()?,
            offset: c.get_u64()?,
            size: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteHeader {
    pub vol_id: u32,
    pub fh: u64,
    pub offset: u64,
    pub write_flags: u32,
}

impl WriteHeader {
    pub const ENCODED_LEN: usize = 24;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..4].copy_from_slice(&self.vol_id.to_le_bytes());
        out[4..12].copy_from_slice(&self.fh.to_le_bytes());
        out[12..20].copy_from_slice(&self.offset.to_le_bytes());
        out[20..24].copy_from_slice(&self.write_flags.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < Self::ENCODED_LEN {
            return Err(ProtoError::MalformedPayload(
                "OP_WRITE header shorter than 24 bytes",
            ));
        }
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            fh: c.get_u64()?,
            offset: c.get_u64()?,
            write_flags: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteReq {
    pub header: WriteHeader,
    pub data: Vec<u8>,
}

impl WriteReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let total = WriteHeader::ENCODED_LEN
            .checked_add(self.data.len())
            .ok_or(ProtoError::PayloadTooLarge(u32::MAX))?;
        if total > MAX_PAYLOAD_LEN as usize {
            return Err(ProtoError::PayloadTooLarge(
                u32::try_from(total).unwrap_or(u32::MAX),
            ));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.header.encode());
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let header = WriteHeader::decode(src)?;
        Ok(Self {
            header,
            data: src[WriteHeader::ENCODED_LEN..].to_vec(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteResp {
    pub written: u32,
}

impl WriteResp {
    pub const ENCODED_LEN: usize = 4;

    pub fn encode(&self) -> [u8; 4] {
        self.written.to_le_bytes()
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            written: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlushReq {
    pub vol_id: u32,
    pub fh: u64,
    pub lock_owner: u64,
}

impl FlushReq {
    pub const ENCODED_LEN: usize = 20;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..4].copy_from_slice(&self.vol_id.to_le_bytes());
        out[4..12].copy_from_slice(&self.fh.to_le_bytes());
        out[12..20].copy_from_slice(&self.lock_owner.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            fh: c.get_u64()?,
            lock_owner: c.get_u64()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseReq {
    pub vol_id: u32,
    pub fh: u64,
    pub flags: u32,
}

impl ReleaseReq {
    pub const ENCODED_LEN: usize = 16;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..4].copy_from_slice(&self.vol_id.to_le_bytes());
        out[4..12].copy_from_slice(&self.fh.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            fh: c.get_u64()?,
            flags: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsyncReq {
    pub vol_id: u32,
    pub fh: u64,
    pub datasync: bool,
}

impl FsyncReq {
    pub const ENCODED_LEN: usize = 13;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..4].copy_from_slice(&self.vol_id.to_le_bytes());
        out[4..12].copy_from_slice(&self.fh.to_le_bytes());
        out[12] = u8::from(self.datasync);
        out
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            fh: c.get_u64()?,
            datasync: c.get_u8()? != 0,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FallocateReq {
    pub vol_id: u32,
    pub fh: u64,
    pub mode: u32,
    pub offset: u64,
    pub len: u64,
}

impl FallocateReq {
    pub const ENCODED_LEN: usize = 32;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..4].copy_from_slice(&self.vol_id.to_le_bytes());
        out[4..12].copy_from_slice(&self.fh.to_le_bytes());
        out[12..16].copy_from_slice(&self.mode.to_le_bytes());
        out[16..24].copy_from_slice(&self.offset.to_le_bytes());
        out[24..32].copy_from_slice(&self.len.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            fh: c.get_u64()?,
            mode: c.get_u32()?,
            offset: c.get_u64()?,
            len: c.get_u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyFileRangeReq {
    pub src_vol_id: u32,
    pub src_fh: u64,
    pub src_off: u64,
    pub dst_vol_id: u32,
    pub dst_fh: u64,
    pub dst_off: u64,
    pub len: u64,
    pub flags: u64,
    pub src_rel_path: String,
    pub dst_rel_path: String,
}

impl CopyFileRangeReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(60 + self.src_rel_path.len() + self.dst_rel_path.len());
        out.extend_from_slice(&self.src_vol_id.to_le_bytes());
        out.extend_from_slice(&self.src_fh.to_le_bytes());
        out.extend_from_slice(&self.src_off.to_le_bytes());
        out.extend_from_slice(&self.dst_vol_id.to_le_bytes());
        out.extend_from_slice(&self.dst_fh.to_le_bytes());
        out.extend_from_slice(&self.dst_off.to_le_bytes());
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        put_str16(&mut out, &self.src_rel_path)?;
        put_str16(&mut out, &self.dst_rel_path)?;
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            src_vol_id: c.get_u32()?,
            src_fh: c.get_u64()?,
            src_off: c.get_u64()?,
            dst_vol_id: c.get_u32()?,
            dst_fh: c.get_u64()?,
            dst_off: c.get_u64()?,
            len: c.get_u64()?,
            flags: c.get_u64()?,
            src_rel_path: c.get_str16()?,
            dst_rel_path: c.get_str16()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyFileRangeResp {
    pub copied: u64,
    pub cloned: bool,
    pub dst_attr: StatAttr,
}

impl CopyFileRangeResp {
    pub const ENCODED_LEN: usize = 8 + 1 + StatAttr::ENCODED_LEN;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.copied.to_le_bytes());
        out.push(u8::from(self.cloned));
        self.dst_attr.encode_into(&mut out);
        out.try_into()
            .expect("CopyFileRangeResp length is fixed 109 bytes")
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            copied: c.get_u64()?,
            cloned: c.get_u8()? != 0,
            dst_attr: StatAttr::decode_from(&mut c)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteCloseHeader {
    pub vol_id: u32,
    pub fh: u64,
    pub offset: u64,
    pub flags: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
}

impl WriteCloseHeader {
    pub const ENCODED_LEN: usize = 36;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..4].copy_from_slice(&self.vol_id.to_le_bytes());
        out[4..12].copy_from_slice(&self.fh.to_le_bytes());
        out[12..20].copy_from_slice(&self.offset.to_le_bytes());
        out[20..24].copy_from_slice(&self.flags.to_le_bytes());
        out[24..32].copy_from_slice(&self.mtime_sec.to_le_bytes());
        out[32..36].copy_from_slice(&self.mtime_nsec.to_le_bytes());
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.encode());
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < Self::ENCODED_LEN {
            return Err(ProtoError::MalformedPayload(
                "OP_WRITE_CLOSE header shorter than 36 bytes",
            ));
        }
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            fh: c.get_u64()?,
            offset: c.get_u64()?,
            flags: c.get_u32()?,
            mtime_sec: c.get_i64()?,
            mtime_nsec: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteCloseResp {
    pub written: u32,
}

impl WriteCloseResp {
    pub const ENCODED_LEN: usize = 4;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        self.written.to_le_bytes()
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            written: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatchReleaseReq {
    pub handles: Vec<HandleTarget>,
}

impl BatchReleaseReq {
    pub const MAX_HANDLES: usize = BATCH_RELEASE_MAX_HANDLES;

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        if self.handles.len() > Self::MAX_HANDLES {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_RELEASE handle count exceeds 256",
            ));
        }
        let mut out = Vec::with_capacity(2 + self.handles.len() * HandleTarget::ENCODED_LEN);
        out.extend_from_slice(&(self.handles.len() as u16).to_le_bytes());
        for handle in &self.handles {
            handle.encode_into(&mut out);
        }
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        let count = c.get_u16()? as usize;
        if count > Self::MAX_HANDLES {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_RELEASE handle count exceeds 256",
            ));
        }
        if c.remaining() < count * HandleTarget::ENCODED_LEN {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_RELEASE payload shorter than handle count",
            ));
        }
        let mut handles = Vec::with_capacity(count);
        for _ in 0..count {
            handles.push(HandleTarget::decode_from(&mut c)?);
        }
        Ok(Self { handles })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatchReleaseResp {
    pub closed: u16,
    pub first_errno: i32,
}

impl BatchReleaseResp {
    pub const ENCODED_LEN: usize = 6;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..2].copy_from_slice(&self.closed.to_le_bytes());
        out[2..6].copy_from_slice(&self.first_errno.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < Self::ENCODED_LEN {
            return Err(ProtoError::MalformedPayload(
                "BatchReleaseResp shorter than 6 bytes",
            ));
        }
        let mut c = Cursor::new(src);
        Ok(Self {
            closed: c.get_u16()?,
            first_errno: c.get_i32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchWriteCloseItem {
    pub header: WriteCloseHeader,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatchWriteCloseReq {
    pub items: Vec<BatchWriteCloseItem>,
}

impl BatchWriteCloseReq {
    pub const MAX_ITEMS: usize = BATCH_WRITE_CLOSE_MAX_ITEMS;

    fn encode_iter<'a, I>(count: usize, items: I) -> Result<Vec<u8>, ProtoError>
    where
        I: Iterator<Item = (&'a WriteCloseHeader, &'a [u8])> + Clone,
    {
        if count > Self::MAX_ITEMS {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_WRITE_CLOSE item count exceeds 64",
            ));
        }
        let mut total: usize = 2;
        for (_, data) in items.clone() {
            let item_len = (WriteCloseHeader::ENCODED_LEN + 4)
                .checked_add(data.len())
                .ok_or(ProtoError::PayloadTooLarge(u32::MAX))?;
            total = total
                .checked_add(item_len)
                .ok_or(ProtoError::PayloadTooLarge(u32::MAX))?;
            if total > MAX_PAYLOAD_LEN as usize {
                return Err(ProtoError::PayloadTooLarge(
                    u32::try_from(total).unwrap_or(u32::MAX),
                ));
            }
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&(count as u16).to_le_bytes());
        for (header, data) in items {
            header.encode_into(&mut out);
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
        }
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        Self::encode_iter(
            self.items.len(),
            self.items.iter().map(|it| (&it.header, it.data.as_slice())),
        )
    }

    pub fn encode_slices(items: &[(WriteCloseHeader, &[u8])]) -> Result<Vec<u8>, ProtoError> {
        Self::encode_iter(items.len(), items.iter().map(|(h, d)| (h, *d)))
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() > MAX_PAYLOAD_LEN as usize {
            return Err(ProtoError::PayloadTooLarge(
                u32::try_from(src.len()).unwrap_or(u32::MAX),
            ));
        }
        let mut c = Cursor::new(src);
        let count = c.get_u16()? as usize;
        if count > Self::MAX_ITEMS {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_WRITE_CLOSE item count exceeds 64",
            ));
        }
        if c.remaining() < count * (WriteCloseHeader::ENCODED_LEN + 4) {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_WRITE_CLOSE payload shorter than item count",
            ));
        }
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            let hdr_bytes = c.read_exact(WriteCloseHeader::ENCODED_LEN)?;
            let header = WriteCloseHeader::decode(hdr_bytes)?;
            let data = c.get_bytes32()?;
            items.push(BatchWriteCloseItem { header, data });
        }
        Ok(Self { items })
    }
}

pub type BatchWriteCloseResp = BatchReleaseResp;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchCreateWriteCloseItem {
    pub rel_path: String,
    pub mode: u32,
    pub flags: u32,
    pub write_close_flags: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchCreateWriteCloseSlice<'a> {
    pub rel_path: &'a str,
    pub mode: u32,
    pub flags: u32,
    pub write_close_flags: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub data: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatchCreateWriteCloseReq {
    pub vol_id: u32,
    pub items: Vec<BatchCreateWriteCloseItem>,
}

impl BatchCreateWriteCloseReq {
    pub const MAX_ITEMS: usize = BATCH_CREATE_WRITE_CLOSE_MAX_ITEMS;
    const ITEM_FIXED_OVERHEAD: usize = 30;

    fn encode_iter<'a, I>(vol_id: u32, count: usize, items: I) -> Result<Vec<u8>, ProtoError>
    where
        I: Iterator<Item = BatchCreateWriteCloseSlice<'a>> + Clone,
    {
        if count > Self::MAX_ITEMS {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_CREATE_WRITE_CLOSE item count exceeds 64",
            ));
        }
        let mut total: usize = 6;
        for item in items.clone() {
            if item.rel_path.len() > u16::MAX as usize {
                return Err(ProtoError::MalformedPayload(
                    "string length exceeds u16::MAX",
                ));
            }
            let item_len = Self::ITEM_FIXED_OVERHEAD
                .checked_add(item.rel_path.len())
                .and_then(|n| n.checked_add(item.data.len()))
                .ok_or(ProtoError::PayloadTooLarge(u32::MAX))?;
            total = total
                .checked_add(item_len)
                .ok_or(ProtoError::PayloadTooLarge(u32::MAX))?;
            if total > MAX_PAYLOAD_LEN as usize {
                return Err(ProtoError::PayloadTooLarge(
                    u32::try_from(total).unwrap_or(u32::MAX),
                ));
            }
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&vol_id.to_le_bytes());
        out.extend_from_slice(&(count as u16).to_le_bytes());
        for item in items {
            put_str16(&mut out, item.rel_path)?;
            out.extend_from_slice(&item.mode.to_le_bytes());
            out.extend_from_slice(&item.flags.to_le_bytes());
            out.extend_from_slice(&item.write_close_flags.to_le_bytes());
            out.extend_from_slice(&item.mtime_sec.to_le_bytes());
            out.extend_from_slice(&item.mtime_nsec.to_le_bytes());
            put_bytes32(&mut out, item.data)?;
        }
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        Self::encode_iter(
            self.vol_id,
            self.items.len(),
            self.items.iter().map(|it| BatchCreateWriteCloseSlice {
                rel_path: &it.rel_path,
                mode: it.mode,
                flags: it.flags,
                write_close_flags: it.write_close_flags,
                mtime_sec: it.mtime_sec,
                mtime_nsec: it.mtime_nsec,
                data: &it.data,
            }),
        )
    }

    pub fn encode_slices(
        vol_id: u32,
        items: &[BatchCreateWriteCloseSlice<'_>],
    ) -> Result<Vec<u8>, ProtoError> {
        Self::encode_iter(vol_id, items.len(), items.iter().copied())
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() > MAX_PAYLOAD_LEN as usize {
            return Err(ProtoError::PayloadTooLarge(
                u32::try_from(src.len()).unwrap_or(u32::MAX),
            ));
        }
        let mut c = Cursor::new(src);
        let vol_id = c.get_u32()?;
        let count = c.get_u16()? as usize;
        if count > Self::MAX_ITEMS {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_CREATE_WRITE_CLOSE item count exceeds 64",
            ));
        }
        if c.remaining() < count * Self::ITEM_FIXED_OVERHEAD {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_CREATE_WRITE_CLOSE payload shorter than item count",
            ));
        }
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(BatchCreateWriteCloseItem {
                rel_path: c.get_str16()?,
                mode: c.get_u32()?,
                flags: c.get_u32()?,
                write_close_flags: c.get_u32()?,
                mtime_sec: c.get_i64()?,
                mtime_nsec: c.get_u32()?,
                data: c.get_bytes32()?,
            });
        }
        Ok(Self { vol_id, items })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatchCreateWriteCloseResult {
    pub errno: i32,
    pub attr: Option<StatAttr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatchCreateWriteCloseResp {
    pub results: Vec<BatchCreateWriteCloseResult>,
}

impl BatchCreateWriteCloseResp {
    pub const MAX_ITEMS: usize = BATCH_CREATE_WRITE_CLOSE_MAX_ITEMS;

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        if self.results.len() > Self::MAX_ITEMS {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_CREATE_WRITE_CLOSE response item count exceeds 64",
            ));
        }
        let mut total: usize = 2;
        for res in &self.results {
            if res.errno == 0 {
                if res.attr.is_none() {
                    return Err(ProtoError::MalformedPayload(
                        "OP_BATCH_CREATE_WRITE_CLOSE success result missing StatAttr",
                    ));
                }
                total += 4 + StatAttr::ENCODED_LEN;
            } else {
                total += 4;
            }
        }
        if total > MAX_PAYLOAD_LEN as usize {
            return Err(ProtoError::PayloadTooLarge(
                u32::try_from(total).unwrap_or(u32::MAX),
            ));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&(self.results.len() as u16).to_le_bytes());
        for res in &self.results {
            out.extend_from_slice(&res.errno.to_le_bytes());
            if res.errno == 0
                && let Some(attr) = &res.attr
            {
                attr.encode_into(&mut out);
            }
        }
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() > MAX_PAYLOAD_LEN as usize {
            return Err(ProtoError::PayloadTooLarge(
                u32::try_from(src.len()).unwrap_or(u32::MAX),
            ));
        }
        let mut c = Cursor::new(src);
        let count = c.get_u16()? as usize;
        if count > Self::MAX_ITEMS {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_CREATE_WRITE_CLOSE response item count exceeds 64",
            ));
        }
        if c.remaining() < count * 4 {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_CREATE_WRITE_CLOSE response payload shorter than item count",
            ));
        }
        let mut results = Vec::with_capacity(count);
        for _ in 0..count {
            let errno = c.get_i32()?;
            let attr = if errno == 0 {
                Some(StatAttr::decode_from(&mut c)?)
            } else {
                None
            };
            results.push(BatchCreateWriteCloseResult { errno, attr });
        }
        Ok(Self { results })
    }
}

// ============================================================================
// Directory Opcodes (0x40..=0x43)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpendirResp {
    pub dh: u64,
}

impl OpendirResp {
    pub const ENCODED_LEN: usize = 8;

    pub fn encode(&self) -> [u8; 8] {
        self.dh.to_le_bytes()
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self { dh: c.get_u64()? })
    }

    /// Encodes `dh` with piggybacked initial directory entries (up to 256 KiB recommended).
    pub fn encode_with_initial(dh: u64, initial: &ReaddirPlusResp) -> Result<Vec<u8>, ProtoError> {
        let initial_bytes = initial.encode()?;
        let mut out = Vec::with_capacity(Self::ENCODED_LEN + initial_bytes.len());
        out.extend_from_slice(&dh.to_le_bytes());
        out.extend_from_slice(&initial_bytes);
        Ok(out)
    }

    pub fn decode_ext(src: &[u8]) -> Result<(u64, Option<ReaddirPlusResp>), ProtoError> {
        let dh = Self::decode(src)?.dh;
        if src.len() == Self::ENCODED_LEN {
            Ok((dh, None))
        } else {
            Ok((dh, Some(ReaddirPlusResp::decode(&src[Self::ENCODED_LEN..])?)))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReaddirPlusReq {
    pub vol_id: u32,
    pub dh: u64,
    pub offset: u64,
    pub max_bytes: u32,
}

pub type ReaddirplusReq = ReaddirPlusReq;

impl ReaddirPlusReq {
    pub const ENCODED_LEN: usize = 24;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..4].copy_from_slice(&self.vol_id.to_le_bytes());
        out[4..12].copy_from_slice(&self.dh.to_le_bytes());
        out[12..20].copy_from_slice(&self.offset.to_le_bytes());
        out[20..24].copy_from_slice(&self.max_bytes.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            dh: c.get_u64()?,
            offset: c.get_u64()?,
            max_bytes: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryPlus {
    pub ino: u64,
    pub off: u64,
    pub kind: FileKind,
    pub name: String,
    pub attr: StatAttr,
}

impl DirEntryPlus {
    pub const FIXED_OVERHEAD: usize = 8 + 8 + 1 + 2 + StatAttr::ENCODED_LEN; // 119 bytes

    #[inline]
    pub fn encoded_len(&self) -> usize {
        Self::FIXED_OVERHEAD + self.name.len()
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.ino.to_le_bytes());
        out.extend_from_slice(&self.off.to_le_bytes());
        out.push(self.kind as u8);
        put_str16(out, &self.name)?;
        self.attr.encode_into(out);
        Ok(())
    }

    fn decode_from(c: &mut Cursor<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            ino: c.get_u64()?,
            off: c.get_u64()?,
            kind: FileKind::try_from(c.get_u8()?)?,
            name: c.get_str16()?,
            attr: StatAttr::decode_from(c)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReaddirPlusResp {
    pub entries: Vec<DirEntryPlus>,
    pub eof: bool,
}

pub type ReaddirplusResp = ReaddirPlusResp;

impl ReaddirPlusResp {
    pub const HEADER_OVERHEAD: usize = 5;

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let estimated =
            Self::HEADER_OVERHEAD + self.entries.iter().map(DirEntryPlus::encoded_len).sum::<usize>();
        let mut out = Vec::with_capacity(estimated);
        out.push(u8::from(self.eof));
        let count = u32::try_from(self.entries.len())
            .map_err(|_| ProtoError::MalformedPayload("readdirplus entry count exceeds u32::MAX"))?;
        out.extend_from_slice(&count.to_le_bytes());
        for entry in &self.entries {
            entry.encode_into(&mut out)?;
        }
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        let eof = c.get_u8()? != 0;
        let count = c.get_u32()? as usize;
        if count > c.remaining() / DirEntryPlus::FIXED_OVERHEAD {
            return Err(ProtoError::MalformedPayload(
                "readdirplus count exceeds remaining payload",
            ));
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(DirEntryPlus::decode_from(&mut c)?);
        }
        Ok(Self { entries, eof })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleasedirReq {
    pub vol_id: u32,
    pub dh: u64,
}

impl ReleasedirReq {
    pub const ENCODED_LEN: usize = 12;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..4].copy_from_slice(&self.vol_id.to_le_bytes());
        out[4..12].copy_from_slice(&self.dh.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            dh: c.get_u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatchOpendirReq {
    pub vol_id: u32,
    pub max_entry_bytes_per_dir: u32,
    pub rel_paths: Vec<String>,
}

impl BatchOpendirReq {
    pub const MAX_DIRS: usize = BATCH_OPENDIR_MAX_DIRS;

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        if self.rel_paths.len() > Self::MAX_DIRS {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_OPENDIR dir count exceeds 32",
            ));
        }
        let mut total: usize = 10;
        for path in &self.rel_paths {
            let entry_len = 2usize
                .checked_add(path.len())
                .ok_or(ProtoError::PayloadTooLarge(u32::MAX))?;
            total = total
                .checked_add(entry_len)
                .ok_or(ProtoError::PayloadTooLarge(u32::MAX))?;
            if total > MAX_PAYLOAD_LEN as usize {
                return Err(ProtoError::PayloadTooLarge(
                    u32::try_from(total).unwrap_or(u32::MAX),
                ));
            }
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        out.extend_from_slice(&self.max_entry_bytes_per_dir.to_le_bytes());
        out.extend_from_slice(&(self.rel_paths.len() as u16).to_le_bytes());
        for path in &self.rel_paths {
            put_str16(&mut out, path)?;
        }
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() > MAX_PAYLOAD_LEN as usize {
            return Err(ProtoError::PayloadTooLarge(
                u32::try_from(src.len()).unwrap_or(u32::MAX),
            ));
        }
        let mut c = Cursor::new(src);
        let vol_id = c.get_u32()?;
        let max_entry_bytes_per_dir = c.get_u32()?;
        let count = c.get_u16()? as usize;
        if count > Self::MAX_DIRS {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_OPENDIR dir count exceeds 32",
            ));
        }
        if c.remaining() < count * 2 {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_OPENDIR payload shorter than dir count",
            ));
        }
        let mut rel_paths = Vec::with_capacity(count);
        for _ in 0..count {
            rel_paths.push(c.get_str16()?);
        }
        Ok(Self {
            vol_id,
            max_entry_bytes_per_dir,
            rel_paths,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatchOpendirItem {
    pub rel_path: String,
    pub errno: i32,
    pub dh: u64,
    pub listing: ReaddirPlusResp,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatchOpendirResp {
    pub dirs: Vec<BatchOpendirItem>,
}

impl BatchOpendirResp {
    pub const MAX_DIRS: usize = BATCH_OPENDIR_MAX_DIRS;

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        if self.dirs.len() > Self::MAX_DIRS {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_OPENDIR response dir count exceeds 32",
            ));
        }
        let mut out = Vec::with_capacity(2 + self.dirs.len() * 32);
        out.extend_from_slice(&(self.dirs.len() as u16).to_le_bytes());
        for item in &self.dirs {
            put_str16(&mut out, &item.rel_path)?;
            out.extend_from_slice(&item.errno.to_le_bytes());
            let dh = if item.errno != 0 { 0 } else { item.dh };
            out.extend_from_slice(&dh.to_le_bytes());
            if item.errno != 0 {
                let new_total = out
                    .len()
                    .checked_add(4)
                    .ok_or(ProtoError::PayloadTooLarge(u32::MAX))?;
                if new_total > MAX_PAYLOAD_LEN as usize {
                    return Err(ProtoError::PayloadTooLarge(
                        u32::try_from(new_total).unwrap_or(u32::MAX),
                    ));
                }
                out.extend_from_slice(&0u32.to_le_bytes());
            } else {
                let listing_bytes = item.listing.encode()?;
                let listing_len = u32::try_from(listing_bytes.len())
                    .map_err(|_| ProtoError::PayloadTooLarge(u32::MAX))?;
                let new_total = out
                    .len()
                    .checked_add(4)
                    .and_then(|n| n.checked_add(listing_bytes.len()))
                    .ok_or(ProtoError::PayloadTooLarge(u32::MAX))?;
                if new_total > MAX_PAYLOAD_LEN as usize {
                    return Err(ProtoError::PayloadTooLarge(
                        u32::try_from(new_total).unwrap_or(u32::MAX),
                    ));
                }
                out.extend_from_slice(&listing_len.to_le_bytes());
                out.extend_from_slice(&listing_bytes);
            }
        }
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() > MAX_PAYLOAD_LEN as usize {
            return Err(ProtoError::PayloadTooLarge(
                u32::try_from(src.len()).unwrap_or(u32::MAX),
            ));
        }
        let mut c = Cursor::new(src);
        let count = c.get_u16()? as usize;
        if count > Self::MAX_DIRS {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_OPENDIR response dir count exceeds 32",
            ));
        }
        if c.remaining() < count * 18 {
            return Err(ProtoError::MalformedPayload(
                "OP_BATCH_OPENDIR response payload shorter than dir count",
            ));
        }
        let mut dirs = Vec::with_capacity(count);
        for _ in 0..count {
            let rel_path = c.get_str16()?;
            let errno = c.get_i32()?;
            let dh = c.get_u64()?;
            let listing_len = c.get_u32()? as usize;
            let listing_bytes = c.read_exact(listing_len)?;
            let listing = if errno != 0 {
                if listing_len != 0 {
                    return Err(ProtoError::MalformedPayload(
                        "OP_BATCH_OPENDIR error item must have zero listing_len",
                    ));
                }
                ReaddirPlusResp::default()
            } else {
                ReaddirPlusResp::decode(listing_bytes)?
            };
            dirs.push(BatchOpendirItem {
                rel_path,
                errno,
                dh,
                listing,
            });
        }
        Ok(Self { dirs })
    }
}

// ============================================================================
// Extended Attribute (xattr) Opcodes (0x48..=0x4B)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetxattrReq {
    pub vol_id: u32,
    pub rel_path: String,
    pub name: String,
    pub max_size: u32,
}

impl GetxattrReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(12 + self.rel_path.len() + self.name.len());
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        put_str16(&mut out, &self.rel_path)?;
        put_str16(&mut out, &self.name)?;
        out.extend_from_slice(&self.max_size.to_le_bytes());
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            rel_path: c.get_str16()?,
            name: c.get_str16()?,
            max_size: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListxattrReq {
    pub vol_id: u32,
    pub rel_path: String,
    pub max_size: u32,
}

impl ListxattrReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(10 + self.rel_path.len());
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        put_str16(&mut out, &self.rel_path)?;
        out.extend_from_slice(&self.max_size.to_le_bytes());
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            rel_path: c.get_str16()?,
            max_size: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XattrDataResp {
    pub total_size: u32,
    pub data: Vec<u8>,
}

impl XattrDataResp {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(8 + self.data.len());
        out.extend_from_slice(&self.total_size.to_le_bytes());
        put_bytes32(&mut out, &self.data)?;
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            total_size: c.get_u32()?,
            data: c.get_bytes32()?,
        })
    }
}

pub type GetxattrResp = XattrDataResp;
pub type ListxattrResp = XattrDataResp;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetxattrReq {
    pub vol_id: u32,
    pub rel_path: String,
    pub name: String,
    pub value: Vec<u8>,
    pub flags: u32,
}

impl SetxattrReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out =
            Vec::with_capacity(16 + self.rel_path.len() + self.name.len() + self.value.len());
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        put_str16(&mut out, &self.rel_path)?;
        put_str16(&mut out, &self.name)?;
        put_bytes32(&mut out, &self.value)?;
        out.extend_from_slice(&self.flags.to_le_bytes());
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            rel_path: c.get_str16()?,
            name: c.get_str16()?,
            value: c.get_bytes32()?,
            flags: c.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovexattrReq {
    pub vol_id: u32,
    pub rel_path: String,
    pub name: String,
}

impl RemovexattrReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(8 + self.rel_path.len() + self.name.len());
        out.extend_from_slice(&self.vol_id.to_le_bytes());
        put_str16(&mut out, &self.rel_path)?;
        put_str16(&mut out, &self.name)?;
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let mut c = Cursor::new(src);
        Ok(Self {
            vol_id: c.get_u32()?,
            rel_path: c.get_str16()?,
            name: c.get_str16()?,
        })
    }
}

// ============================================================================
// Cross-OS Darwin <-> Linux Translators
// ============================================================================

#[inline]
pub const fn darwin_to_linux_errno(darwin_err: i32) -> i32 {
    match darwin_err {
        0 => 0,
        1..=10 => darwin_err,
        11 => 35,
        12..=34 => darwin_err,
        35 => 11,
        36 => 115,
        37 => 114,
        38 => 88,
        39 => 89,
        40 => 90,
        41 => 91,
        42 => 92,
        43 => 93,
        44 => 94,
        45 => 95,
        46 => 96,
        47 => 97,
        48 => 98,
        49 => 99,
        50 => 100,
        51 => 101,
        52 => 102,
        53 => 103,
        54 => 104,
        55 => 105,
        56 => 106,
        57 => 107,
        58 => 108,
        59 => 109,
        60 => 110,
        61 => 111,
        62 => 40,
        63 => 36,
        64 => 112,
        65 => 113,
        66 => 39,
        67 => 11,
        68 => 87,
        69 => 122,
        70 => 116,
        71 => 66,
        72..=76 => 95,
        77 => 37,
        78 => 38,
        79 => 22,
        80..=81 => 1,
        82..=83 => 5,
        84 => 75,
        85..=88 => 5,
        89 => 125,
        90 => 43,
        91 => 42,
        92 => 84,
        93 => 61,
        94 => 74,
        95 => 72,
        96 => 61,
        97 => 67,
        98 => 63,
        99 => 60,
        100 => 71,
        101 => 62,
        102..=103 => 95,
        104 => 131,
        105 => 130,
        106 => 11,
        _ => 5,
    }
}

const LINUX_O_ACCMODE: i32 = 0o3;
const LINUX_O_WRONLY: i32 = 0o1;
const LINUX_O_RDWR: i32 = 0o2;
const LINUX_O_CREAT: i32 = 0o100;
const LINUX_O_EXCL: i32 = 0o200;
const LINUX_O_TRUNC: i32 = 0o1000;
const LINUX_O_APPEND: i32 = 0o2000;
const LINUX_O_NONBLOCK: i32 = 0o4000;
const LINUX_O_DSYNC: i32 = 0o10000;
const LINUX_O_DIRECT: i32 = 0o40000;
const LINUX_O_DIRECTORY: i32 = 0o200000;
const LINUX_O_NOFOLLOW: i32 = 0o400000;
const LINUX_O_SYNC: i32 = 0o4010000;

const DARWIN_O_RDONLY: i32 = 0x0000;
const DARWIN_O_WRONLY: i32 = 0x0001;
const DARWIN_O_RDWR: i32 = 0x0002;
const DARWIN_O_NONBLOCK: i32 = 0x0004;
const DARWIN_O_APPEND: i32 = 0x0008;
const DARWIN_O_SYNC: i32 = 0x0080;
const DARWIN_O_NOFOLLOW: i32 = 0x0100;
const DARWIN_O_CREAT: i32 = 0x0200;
const DARWIN_O_TRUNC: i32 = 0x0400;
const DARWIN_O_EXCL: i32 = 0x0800;
const DARWIN_O_DIRECTORY: i32 = 0x0010_0000;

#[inline]
pub const fn linux_to_proto_open_flags(linux_flags: i32) -> u32 {
    let mut out = match linux_flags & LINUX_O_ACCMODE {
        LINUX_O_WRONLY => PROTO_O_WRONLY,
        LINUX_O_RDWR => PROTO_O_RDWR,
        _ => PROTO_O_RDONLY,
    };
    if (linux_flags & LINUX_O_CREAT) != 0 {
        out |= PROTO_O_CREAT;
    }
    if (linux_flags & LINUX_O_EXCL) != 0 {
        out |= PROTO_O_EXCL;
    }
    if (linux_flags & LINUX_O_TRUNC) != 0 {
        out |= PROTO_O_TRUNC;
    }
    if (linux_flags & LINUX_O_APPEND) != 0 {
        out |= PROTO_O_APPEND;
    }
    if (linux_flags & LINUX_O_NONBLOCK) != 0 {
        out |= PROTO_O_NONBLOCK;
    }
    if (linux_flags & (LINUX_O_SYNC | LINUX_O_DSYNC)) != 0 {
        out |= PROTO_O_SYNC;
    }
    if (linux_flags & LINUX_O_NOFOLLOW) != 0 {
        out |= PROTO_O_NOFOLLOW;
    }
    if (linux_flags & LINUX_O_DIRECTORY) != 0 {
        out |= PROTO_O_DIRECTORY;
    }
    if (linux_flags & LINUX_O_DIRECT) != 0 {
        out |= PROTO_O_DIRECT;
    }
    out
}

#[inline]
pub const fn proto_to_darwin_open_flags(proto_flags: u32, writeback_safe: bool) -> i32 {
    let mut out = match proto_flags & PROTO_O_ACCMODE {
        PROTO_O_WRONLY => {
            if writeback_safe {
                DARWIN_O_RDWR
            } else {
                DARWIN_O_WRONLY
            }
        }
        PROTO_O_RDWR => DARWIN_O_RDWR,
        _ => DARWIN_O_RDONLY,
    };
    if (proto_flags & PROTO_O_CREAT) != 0 {
        out |= DARWIN_O_CREAT;
    }
    if (proto_flags & PROTO_O_EXCL) != 0 {
        out |= DARWIN_O_EXCL;
    }
    if (proto_flags & PROTO_O_TRUNC) != 0 {
        out |= DARWIN_O_TRUNC;
    }
    if !writeback_safe && (proto_flags & PROTO_O_APPEND) != 0 {
        out |= DARWIN_O_APPEND;
    }
    if (proto_flags & PROTO_O_NONBLOCK) != 0 {
        out |= DARWIN_O_NONBLOCK;
    }
    if (proto_flags & PROTO_O_SYNC) != 0 {
        out |= DARWIN_O_SYNC;
    }
    if (proto_flags & PROTO_O_NOFOLLOW) != 0 {
        out |= DARWIN_O_NOFOLLOW;
    }
    if (proto_flags & PROTO_O_DIRECTORY) != 0 {
        out |= DARWIN_O_DIRECTORY;
    }
    out
}

#[inline]
pub const fn linux_to_darwin_open_flags(linux_flags: i32, writeback_safe: bool) -> i32 {
    proto_to_darwin_open_flags(linux_to_proto_open_flags(linux_flags), writeback_safe)
}

const LINUX_RENAME_NOREPLACE: u32 = 1 << 0;
const LINUX_RENAME_EXCHANGE: u32 = 1 << 1;

#[inline]
pub const fn linux_to_proto_rename_flags(linux_flags: u32) -> Result<u32, i32> {
    let known = LINUX_RENAME_NOREPLACE | LINUX_RENAME_EXCHANGE;
    if (linux_flags & !known) != 0 {
        return Err(22);
    }
    let mut out = 0;
    if (linux_flags & LINUX_RENAME_NOREPLACE) != 0 {
        out |= PROTO_RENAME_NOREPLACE;
    }
    if (linux_flags & LINUX_RENAME_EXCHANGE) != 0 {
        out |= PROTO_RENAME_EXCHANGE;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_attr() -> StatAttr {
        StatAttr {
            ino: 12345,
            size: 4096,
            blocks: 8,
            atime_sec: 1_700_000_000,
            atime_nsec: 100,
            mtime_sec: 1_700_000_001,
            mtime_nsec: 200,
            ctime_sec: 1_700_000_002,
            ctime_nsec: 300,
            crtime_sec: 1_700_000_003,
            crtime_nsec: 400,
            mode: 0o100644,
            nlink: 1,
            uid: 1000,
            gid: 1000,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    #[test]
    fn node_and_metadata_roundtrips() {
        let path = PathTarget::new(7, "src/main.rs");
        assert_eq!(PathTarget::decode(&path.encode().unwrap()).unwrap(), path);

        let attr = sample_attr();
        assert_eq!(StatAttr::decode(&attr.encode()).unwrap(), attr);
        assert_eq!(FileKind::from_mode(attr.mode), Some(FileKind::Regular));
        assert_eq!(FileKind::Regular.to_dirent_type(), 8);

        let statfs = StatFsInfo {
            blocks: 1_000_000,
            bfree: 500_000,
            bavail: 450_000,
            files: 100_000,
            ffree: 90_000,
            bsize: 4096,
            frsize: 4096,
            namelen: 255,
            flags: 0,
        };
        assert_eq!(StatFsInfo::decode(&statfs.encode()).unwrap(), statfs);

        let getattr = GetattrReq {
            target: NodeTarget::Handle(HandleTarget::new(7, 999)),
        };
        assert_eq!(GetattrReq::decode(&getattr.encode().unwrap()).unwrap(), getattr);

        let setattr = SetattrReq {
            target: NodeTarget::Path(path.clone()),
            valid: SETATTR_MODE | SETATTR_SIZE | SETATTR_MTIME,
            mode: 0o100755,
            uid: 0,
            gid: 0,
            size: 8192,
            atime_sec: 1,
            atime_nsec: 2,
            mtime_sec: 3,
            mtime_nsec: 4,
            crtime_sec: 5,
            crtime_nsec: 6,
            flags: 0,
        };
        assert_eq!(SetattrReq::decode(&setattr.encode().unwrap()).unwrap(), setattr);

        let symlink = SymlinkReq {
            vol_id: 1,
            link_path: "a".into(),
            target: "b".into(),
        };
        assert_eq!(SymlinkReq::decode(&symlink.encode().unwrap()).unwrap(), symlink);
        let readlink = ReadlinkResp { target: "b".into() };
        assert_eq!(ReadlinkResp::decode(&readlink.encode().unwrap()).unwrap(), readlink);

        let mkdir = MkdirReq {
            vol_id: 1,
            rel_path: "dir".into(),
            mode: 0o755,
            umask: 0o022,
        };
        assert_eq!(MkdirReq::decode(&mkdir.encode().unwrap()).unwrap(), mkdir);

        let rename = RenameReq {
            vol_id: 1,
            old_path: "old".into(),
            new_path: "new".into(),
            flags: PROTO_RENAME_NOREPLACE,
        };
        assert_eq!(RenameReq::decode(&rename.encode().unwrap()).unwrap(), rename);
    }

    #[test]
    fn file_io_and_opendir_piggyback_roundtrips() {
        let open = OpenReq {
            vol_id: 3,
            rel_path: "foo.txt".into(),
            flags: PROTO_O_RDWR | PROTO_O_CREAT,
            mode: 0o644,
        };
        assert_eq!(OpenReq::decode(&open.encode().unwrap()).unwrap(), open);
        let open_resp = OpenResp {
            fh: 0xABCD,
            open_flags: 0,
            attr: sample_attr(),
        };
        assert_eq!(OpenResp::decode(&open_resp.encode()).unwrap(), open_resp);

        let read = ReadReq {
            vol_id: 3,
            fh: 0xABCD,
            offset: 4096,
            size: 65536,
        };
        assert_eq!(ReadReq::decode(&read.encode()).unwrap(), read);

        let write = WriteReq {
            header: WriteHeader {
                vol_id: 3,
                fh: 0xABCD,
                offset: 128,
                write_flags: 0,
            },
            data: b"payload".to_vec(),
        };
        assert_eq!(WriteReq::decode(&write.encode().unwrap()).unwrap(), write);
        assert_eq!(
            WriteResp::decode(&WriteResp { written: 7 }.encode()).unwrap(),
            WriteResp { written: 7 }
        );

        let flush = FlushReq {
            vol_id: 3,
            fh: 1,
            lock_owner: 2,
        };
        assert_eq!(FlushReq::decode(&flush.encode()).unwrap(), flush);
        let release = ReleaseReq {
            vol_id: 3,
            fh: 1,
            flags: 0,
        };
        assert_eq!(ReleaseReq::decode(&release.encode()).unwrap(), release);
        let fsync = FsyncReq {
            vol_id: 3,
            fh: 1,
            datasync: true,
        };
        assert_eq!(FsyncReq::decode(&fsync.encode()).unwrap(), fsync);

        let listing = ReaddirPlusResp {
            entries: vec![DirEntryPlus {
                ino: 10,
                off: 1,
                kind: FileKind::Regular,
                name: "hello.rs".into(),
                attr: sample_attr(),
            }],
            eof: true,
        };
        let piggy = OpendirResp::encode_with_initial(STATELESS_EOF_DH_FLAG | 42, &listing).unwrap();
        let (dh, init) = OpendirResp::decode_ext(&piggy).unwrap();
        assert_eq!(dh, STATELESS_EOF_DH_FLAG | 42);
        assert_eq!(init, Some(listing));

        let bare = OpendirResp { dh: 9 }.encode();
        assert_eq!(OpendirResp::decode_ext(&bare).unwrap(), (9, None));

        let rdreq = ReaddirplusReq {
            vol_id: 3,
            dh: 9,
            offset: 0,
            max_bytes: OPENDIR_INITIAL_BUDGET as u32,
        };
        assert_eq!(ReaddirplusReq::decode(&rdreq.encode()).unwrap(), rdreq);
        let rel = ReleasedirReq { vol_id: 3, dh: 9 };
        assert_eq!(ReleasedirReq::decode(&rel.encode()).unwrap(), rel);
    }

    #[test]
    fn micro_batch_roundtrips_and_bounds() {
        let bu = BatchUnlinkReq {
            vol_id: 1,
            rel_paths: vec!["a".into(), "b/c".into()],
        };
        assert_eq!(BatchUnlinkReq::decode(&bu.encode().unwrap()).unwrap(), bu);
        let bur = BatchUnlinkResp {
            unlinked: 2,
            first_errno: 0,
        };
        assert_eq!(BatchUnlinkResp::decode(&bur.encode()).unwrap(), bur);

        let br = BatchReleaseReq {
            handles: vec![HandleTarget::new(1, 10), HandleTarget::new(1, 11)],
        };
        assert_eq!(BatchReleaseReq::decode(&br.encode().unwrap()).unwrap(), br);

        let bwc = BatchWriteCloseReq {
            items: vec![BatchWriteCloseItem {
                header: WriteCloseHeader {
                    vol_id: 1,
                    fh: 44,
                    offset: 0,
                    flags: WRITE_CLOSE_HAS_DATA | WRITE_CLOSE_SET_MTIME,
                    mtime_sec: 1_700_000_000,
                    mtime_nsec: 123,
                },
                data: b"abc".to_vec(),
            }],
        };
        assert_eq!(BatchWriteCloseReq::decode(&bwc.encode().unwrap()).unwrap(), bwc);

        let bcwc = BatchCreateWriteCloseReq {
            vol_id: 2,
            items: vec![BatchCreateWriteCloseItem {
                rel_path: "dir/file.bin".into(),
                mode: 0o644,
                flags: PROTO_O_WRONLY | PROTO_O_CREAT | PROTO_O_TRUNC,
                write_close_flags: WRITE_CLOSE_HAS_DATA,
                mtime_sec: 100,
                mtime_nsec: 200,
                data: vec![1, 2, 3, 4],
            }],
        };
        assert_eq!(
            BatchCreateWriteCloseReq::decode(&bcwc.encode().unwrap()).unwrap(),
            bcwc
        );

        let bcwcr = BatchCreateWriteCloseResp {
            results: vec![
                BatchCreateWriteCloseResult {
                    errno: 0,
                    attr: Some(sample_attr()),
                },
                BatchCreateWriteCloseResult {
                    errno: 13,
                    attr: None,
                },
            ],
        };
        assert_eq!(
            BatchCreateWriteCloseResp::decode(&bcwcr.encode().unwrap()).unwrap(),
            bcwcr
        );

        let too_many = BatchUnlinkReq {
            vol_id: 1,
            rel_paths: vec!["x".into(); BATCH_UNLINK_MAX_PATHS + 1],
        };
        assert!(matches!(
            too_many.encode(),
            Err(ProtoError::MalformedPayload(_))
        ));
    }

    #[test]
    fn darwin_linux_translators() {
        assert_eq!(darwin_to_linux_errno(35), 11); // EAGAIN
        assert_eq!(darwin_to_linux_errno(66), 39); // ENOTEMPTY
        assert_eq!(darwin_to_linux_errno(93), 61); // ENOATTR -> ENODATA
        assert_eq!(
            linux_to_darwin_open_flags(LINUX_O_WRONLY | LINUX_O_APPEND | LINUX_O_CREAT, true),
            DARWIN_O_RDWR | DARWIN_O_CREAT
        );
        assert_eq!(
            linux_to_proto_rename_flags(LINUX_RENAME_NOREPLACE),
            Ok(PROTO_RENAME_NOREPLACE)
        );
        assert_eq!(linux_to_proto_rename_flags(1 << 30), Err(22));
    }
}
