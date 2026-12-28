use std::io::{ErrorKind, IoSlice, Read, Write};

use thiserror::Error;

#[cfg(feature = "tokio")]
use bytes::Bytes;
#[cfg(feature = "tokio")]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAGIC: u16 = 0x4F4B; // "OK"
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 24;
pub const MAX_PAYLOAD_LEN: u32 = 16 * 1024 * 1024; // 16 MiB
pub const INPUT_WINDOW: usize = 4 * 1024 * 1024; // 4 MiB sliding credit window
pub const MAX_OUTPUT_CHUNK: usize = 64 * 1024; // 64 KiB

// Frame header flags
pub const FLAG_RESPONSE: u32 = 1 << 0;
pub const FLAG_ERROR: u32 = 1 << 1;
pub const FLAG_READONLY: u32 = 1 << 2;
pub const FLAG_DIRECT_IO: u32 = 1 << 3;

// Control opcodes (0x01..=0x1F)
pub const OP_HELLO: u8 = 0x01;
pub const OP_PING: u8 = 0x02;
pub const OP_INIT_INSTANCE: u8 = 0x03;
pub const OP_EXEC_START: u8 = 0x04;
pub const OP_STDIN: u8 = 0x05;
pub const OP_CLOSE_STDIN: u8 = 0x06;
pub const OP_STDOUT: u8 = 0x07;
pub const OP_STDERR: u8 = 0x08;
pub const OP_INPUT_CONSUMED: u8 = 0x09;
pub const OP_RESIZE_PTY: u8 = 0x0A;
pub const OP_SIGNAL: u8 = 0x0B;
pub const OP_EXIT: u8 = 0x0C;
pub const OP_ARCHIVE_PUT_BEGIN: u8 = 0x0D;
pub const OP_ARCHIVE_CHUNK: u8 = 0x0E;
pub const OP_ARCHIVE_END: u8 = 0x0F;
pub const OP_ARCHIVE_GET: u8 = 0x10;
pub const OP_SYNC_FS: u8 = 0x11;
pub const OP_TRIM_FS: u8 = 0x12;
pub const OP_PREPARE_SNAPSHOT: u8 = 0x13;
pub const OP_SHUTDOWN: u8 = 0x14;

// Data-plane node/metadata opcodes (0x20..=0x2F)
pub const OP_LOOKUP: u8 = 0x20;
pub const OP_GETATTR: u8 = 0x21;
pub const OP_SETATTR: u8 = 0x22;
pub const OP_READLINK: u8 = 0x23;
pub const OP_SYMLINK: u8 = 0x24;
pub const OP_MKNOD: u8 = 0x25;
pub const OP_MKDIR: u8 = 0x26;
pub const OP_UNLINK: u8 = 0x27;
pub const OP_RMDIR: u8 = 0x28;
pub const OP_RENAME: u8 = 0x29;
pub const OP_LINK: u8 = 0x2A;
pub const OP_STATFS: u8 = 0x2B;
pub const OP_BATCH_UNLINK: u8 = 0x2C;

// Data-plane file I/O opcodes (0x30..=0x3F)
pub const OP_OPEN: u8 = 0x30;
pub const OP_READ: u8 = 0x31;
pub const OP_WRITE: u8 = 0x32;
pub const OP_FLUSH: u8 = 0x33;
pub const OP_RELEASE: u8 = 0x34;
pub const OP_FSYNC: u8 = 0x35;
pub const OP_FALLOCATE: u8 = 0x36;
pub const OP_COPY_FILE_RANGE: u8 = 0x37;
pub const OP_WRITE_CLOSE: u8 = 0x38;
pub const OP_BATCH_RELEASE: u8 = 0x39;
pub const OP_BATCH_WRITE_CLOSE: u8 = 0x3A;
pub const OP_BATCH_CREATE_WRITE_CLOSE: u8 = 0x3B;

// Data-plane directory opcodes (0x40..=0x47)
pub const OP_OPENDIR: u8 = 0x40;
pub const OP_READDIRPLUS: u8 = 0x41;
pub const OP_RELEASEDIR: u8 = 0x42;
pub const OP_BATCH_OPENDIR: u8 = 0x43;

// Data-plane xattr opcodes (0x48..=0x4F)
pub const OP_GETXATTR: u8 = 0x48;
pub const OP_LISTXATTR: u8 = 0x49;
pub const OP_SETXATTR: u8 = 0x4A;
pub const OP_REMOVEXATTR: u8 = 0x4B;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("invalid frame magic: 0x{0:04X}")]
    InvalidMagic(u16),
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("unknown opcode: 0x{0:02X}")]
    UnknownOpcode(u8),
    #[error("invalid file kind: {0}")]
    InvalidFileKind(u8),
    #[error("payload too large: {0} bytes (max {MAX_PAYLOAD_LEN})")]
    PayloadTooLarge(u32),
    #[error("payload length mismatch: header={header}, actual={actual}")]
    LengthMismatch { header: u32, actual: usize },
    #[error("truncated or malformed payload: {0}")]
    MalformedPayload(&'static str),
    #[error("invalid utf-8 string in payload")]
    InvalidUtf8,
    #[error("json codec error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Opcode {
    Hello = OP_HELLO,
    Ping = OP_PING,
    InitInstance = OP_INIT_INSTANCE,
    ExecStart = OP_EXEC_START,
    Stdin = OP_STDIN,
    CloseStdin = OP_CLOSE_STDIN,
    Stdout = OP_STDOUT,
    Stderr = OP_STDERR,
    InputConsumed = OP_INPUT_CONSUMED,
    ResizePty = OP_RESIZE_PTY,
    Signal = OP_SIGNAL,
    Exit = OP_EXIT,
    ArchivePutBegin = OP_ARCHIVE_PUT_BEGIN,
    ArchiveChunk = OP_ARCHIVE_CHUNK,
    ArchiveEnd = OP_ARCHIVE_END,
    ArchiveGet = OP_ARCHIVE_GET,
    SyncFs = OP_SYNC_FS,
    TrimFs = OP_TRIM_FS,
    PrepareSnapshot = OP_PREPARE_SNAPSHOT,
    Shutdown = OP_SHUTDOWN,

    Lookup = OP_LOOKUP,
    Getattr = OP_GETATTR,
    Setattr = OP_SETATTR,
    Readlink = OP_READLINK,
    Symlink = OP_SYMLINK,
    Mknod = OP_MKNOD,
    Mkdir = OP_MKDIR,
    Unlink = OP_UNLINK,
    Rmdir = OP_RMDIR,
    Rename = OP_RENAME,
    Link = OP_LINK,
    Statfs = OP_STATFS,
    BatchUnlink = OP_BATCH_UNLINK,

    Open = OP_OPEN,
    Read = OP_READ,
    Write = OP_WRITE,
    Flush = OP_FLUSH,
    Release = OP_RELEASE,
    Fsync = OP_FSYNC,
    Fallocate = OP_FALLOCATE,
    CopyFileRange = OP_COPY_FILE_RANGE,
    WriteClose = OP_WRITE_CLOSE,
    BatchRelease = OP_BATCH_RELEASE,
    BatchWriteClose = OP_BATCH_WRITE_CLOSE,
    BatchCreateWriteClose = OP_BATCH_CREATE_WRITE_CLOSE,

    Opendir = OP_OPENDIR,
    Readdirplus = OP_READDIRPLUS,
    Releasedir = OP_RELEASEDIR,
    BatchOpendir = OP_BATCH_OPENDIR,

    Getxattr = OP_GETXATTR,
    Listxattr = OP_LISTXATTR,
    Setxattr = OP_SETXATTR,
    Removexattr = OP_REMOVEXATTR,
}

impl Opcode {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn is_control(self) -> bool {
        (self as u8) <= 0x1F
    }

    #[inline]
    pub const fn is_fs(self) -> bool {
        let v = self as u8;
        v >= 0x20 && v <= 0x4F
    }

    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hello => "HELLO",
            Self::Ping => "PING",
            Self::InitInstance => "INIT_INSTANCE",
            Self::ExecStart => "EXEC_START",
            Self::Stdin => "STDIN",
            Self::CloseStdin => "CLOSE_STDIN",
            Self::Stdout => "STDOUT",
            Self::Stderr => "STDERR",
            Self::InputConsumed => "INPUT_CONSUMED",
            Self::ResizePty => "RESIZE_PTY",
            Self::Signal => "SIGNAL",
            Self::Exit => "EXIT",
            Self::ArchivePutBegin => "ARCHIVE_PUT_BEGIN",
            Self::ArchiveChunk => "ARCHIVE_CHUNK",
            Self::ArchiveEnd => "ARCHIVE_END",
            Self::ArchiveGet => "ARCHIVE_GET",
            Self::SyncFs => "SYNC_FS",
            Self::TrimFs => "TRIM_FS",
            Self::PrepareSnapshot => "PREPARE_SNAPSHOT",
            Self::Shutdown => "SHUTDOWN",

            Self::Lookup => "LOOKUP",
            Self::Getattr => "GETATTR",
            Self::Setattr => "SETATTR",
            Self::Readlink => "READLINK",
            Self::Symlink => "SYMLINK",
            Self::Mknod => "MKNOD",
            Self::Mkdir => "MKDIR",
            Self::Unlink => "UNLINK",
            Self::Rmdir => "RMDIR",
            Self::Rename => "RENAME",
            Self::Link => "LINK",
            Self::Statfs => "STATFS",
            Self::BatchUnlink => "BATCH_UNLINK",

            Self::Open => "OPEN",
            Self::Read => "READ",
            Self::Write => "WRITE",
            Self::Flush => "FLUSH",
            Self::Release => "RELEASE",
            Self::Fsync => "FSYNC",
            Self::Fallocate => "FALLOCATE",
            Self::CopyFileRange => "COPY_FILE_RANGE",
            Self::WriteClose => "WRITE_CLOSE",
            Self::BatchRelease => "BATCH_RELEASE",
            Self::BatchWriteClose => "BATCH_WRITE_CLOSE",
            Self::BatchCreateWriteClose => "BATCH_CREATE_WRITE_CLOSE",

            Self::Opendir => "OPENDIR",
            Self::Readdirplus => "READDIRPLUS",
            Self::Releasedir => "RELEASEDIR",
            Self::BatchOpendir => "BATCH_OPENDIR",

            Self::Getxattr => "GETXATTR",
            Self::Listxattr => "LISTXATTR",
            Self::Setxattr => "SETXATTR",
            Self::Removexattr => "REMOVEXATTR",
        }
    }
}

impl From<Opcode> for u8 {
    #[inline]
    fn from(op: Opcode) -> Self {
        op as u8
    }
}

impl TryFrom<u8> for Opcode {
    type Error = ProtoError;

    #[inline]
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            OP_HELLO => Ok(Self::Hello),
            OP_PING => Ok(Self::Ping),
            OP_INIT_INSTANCE => Ok(Self::InitInstance),
            OP_EXEC_START => Ok(Self::ExecStart),
            OP_STDIN => Ok(Self::Stdin),
            OP_CLOSE_STDIN => Ok(Self::CloseStdin),
            OP_STDOUT => Ok(Self::Stdout),
            OP_STDERR => Ok(Self::Stderr),
            OP_INPUT_CONSUMED => Ok(Self::InputConsumed),
            OP_RESIZE_PTY => Ok(Self::ResizePty),
            OP_SIGNAL => Ok(Self::Signal),
            OP_EXIT => Ok(Self::Exit),
            OP_ARCHIVE_PUT_BEGIN => Ok(Self::ArchivePutBegin),
            OP_ARCHIVE_CHUNK => Ok(Self::ArchiveChunk),
            OP_ARCHIVE_END => Ok(Self::ArchiveEnd),
            OP_ARCHIVE_GET => Ok(Self::ArchiveGet),
            OP_SYNC_FS => Ok(Self::SyncFs),
            OP_TRIM_FS => Ok(Self::TrimFs),
            OP_PREPARE_SNAPSHOT => Ok(Self::PrepareSnapshot),
            OP_SHUTDOWN => Ok(Self::Shutdown),

            OP_LOOKUP => Ok(Self::Lookup),
            OP_GETATTR => Ok(Self::Getattr),
            OP_SETATTR => Ok(Self::Setattr),
            OP_READLINK => Ok(Self::Readlink),
            OP_SYMLINK => Ok(Self::Symlink),
            OP_MKNOD => Ok(Self::Mknod),
            OP_MKDIR => Ok(Self::Mkdir),
            OP_UNLINK => Ok(Self::Unlink),
            OP_RMDIR => Ok(Self::Rmdir),
            OP_RENAME => Ok(Self::Rename),
            OP_LINK => Ok(Self::Link),
            OP_STATFS => Ok(Self::Statfs),
            OP_BATCH_UNLINK => Ok(Self::BatchUnlink),

            OP_OPEN => Ok(Self::Open),
            OP_READ => Ok(Self::Read),
            OP_WRITE => Ok(Self::Write),
            OP_FLUSH => Ok(Self::Flush),
            OP_RELEASE => Ok(Self::Release),
            OP_FSYNC => Ok(Self::Fsync),
            OP_FALLOCATE => Ok(Self::Fallocate),
            OP_COPY_FILE_RANGE => Ok(Self::CopyFileRange),
            OP_WRITE_CLOSE => Ok(Self::WriteClose),
            OP_BATCH_RELEASE => Ok(Self::BatchRelease),
            OP_BATCH_WRITE_CLOSE => Ok(Self::BatchWriteClose),
            OP_BATCH_CREATE_WRITE_CLOSE => Ok(Self::BatchCreateWriteClose),

            OP_OPENDIR => Ok(Self::Opendir),
            OP_READDIRPLUS => Ok(Self::Readdirplus),
            OP_RELEASEDIR => Ok(Self::Releasedir),
            OP_BATCH_OPENDIR => Ok(Self::BatchOpendir),

            OP_GETXATTR => Ok(Self::Getxattr),
            OP_LISTXATTR => Ok(Self::Listxattr),
            OP_SETXATTR => Ok(Self::Setxattr),
            OP_REMOVEXATTR => Ok(Self::Removexattr),

            other => Err(ProtoError::UnknownOpcode(other)),
        }
    }
}

/// 24-byte fixed little-endian multiplexed frame header.
///
/// Wire layout:
/// - `[0..2]`: `magic` (`0x4F4B` LE, `"OK"`)
/// - `[2]`: `version` (`1`)
/// - `[3]`: `opcode` (`Opcode`)
/// - `[4..8]`: `flags` (`u32` LE)
/// - `[8..16]`: `stream_id` (`u64` LE, request ID or stream session ID)
/// - `[16..20]`: `payload_len` (`u32` LE, <= `MAX_PAYLOAD_LEN`)
/// - `[20..24]`: `status` (`i32` LE)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub magic: u16,
    pub version: u8,
    pub opcode: Opcode,
    pub flags: u32,
    pub stream_id: u64,
    pub payload_len: u32,
    pub status: i32,
}

impl FrameHeader {
    #[inline]
    pub const fn new(
        opcode: Opcode,
        flags: u32,
        stream_id: u64,
        payload_len: u32,
        status: i32,
    ) -> Self {
        Self {
            magic: MAGIC,
            version: VERSION,
            opcode,
            flags,
            stream_id,
            payload_len,
            status,
        }
    }

    #[inline]
    pub const fn request(opcode: Opcode, stream_id: u64, payload_len: u32, status: i32) -> Self {
        Self::new(opcode, 0, stream_id, payload_len, status)
    }

    #[inline]
    pub const fn response(opcode: Opcode, stream_id: u64, payload_len: u32, status: i32) -> Self {
        Self::new(opcode, FLAG_RESPONSE, stream_id, payload_len, status)
    }

    #[inline]
    pub const fn error(opcode: Opcode, stream_id: u64, status: i32) -> Self {
        Self::new(opcode, FLAG_RESPONSE | FLAG_ERROR, stream_id, 0, status)
    }

    #[inline]
    pub const fn is_response(&self) -> bool {
        (self.flags & FLAG_RESPONSE) != 0
    }

    #[inline]
    pub const fn is_error(&self) -> bool {
        (self.flags & FLAG_ERROR) != 0
    }

    #[inline]
    pub const fn is_readonly(&self) -> bool {
        (self.flags & FLAG_READONLY) != 0
    }

    #[inline]
    pub const fn is_direct_io(&self) -> bool {
        (self.flags & FLAG_DIRECT_IO) != 0
    }

    #[inline]
    pub fn encode(&self, dst: &mut [u8; HEADER_LEN]) {
        dst[0..2].copy_from_slice(&self.magic.to_le_bytes());
        dst[2] = self.version;
        dst[3] = self.opcode.as_u8();
        dst[4..8].copy_from_slice(&self.flags.to_le_bytes());
        dst[8..16].copy_from_slice(&self.stream_id.to_le_bytes());
        dst[16..20].copy_from_slice(&self.payload_len.to_le_bytes());
        dst[20..24].copy_from_slice(&self.status.to_le_bytes());
    }

    #[inline]
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        self.encode(&mut buf);
        buf
    }

    #[inline]
    pub fn decode(src: &[u8; HEADER_LEN]) -> Result<Self, ProtoError> {
        let magic = u16::from_le_bytes([src[0], src[1]]);
        if magic != MAGIC {
            return Err(ProtoError::InvalidMagic(magic));
        }
        let version = src[2];
        if version != VERSION {
            return Err(ProtoError::UnsupportedVersion(version));
        }
        let opcode = Opcode::try_from(src[3])?;
        let flags = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
        let stream_id = u64::from_le_bytes([
            src[8], src[9], src[10], src[11], src[12], src[13], src[14], src[15],
        ]);
        let payload_len = u32::from_le_bytes([src[16], src[17], src[18], src[19]]);
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(ProtoError::PayloadTooLarge(payload_len));
        }
        let status = i32::from_le_bytes([src[20], src[21], src[22], src[23]]);

        Ok(Self {
            magic,
            version,
            opcode,
            flags,
            stream_id,
            payload_len,
            status,
        })
    }

    #[inline]
    pub fn decode_slice(src: &[u8]) -> Result<Self, ProtoError> {
        let arr: &[u8; HEADER_LEN] = src
            .get(..HEADER_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(ProtoError::MalformedPayload(
                "frame header shorter than 24 bytes",
            ))?;
        Self::decode(arr)
    }
}

// ============================================================================
// Synchronous I/O helpers (`std::io`)
// ============================================================================

/// Reads and validates a 24-byte frame header synchronously.
pub fn read_frame_header_sync<R: Read>(reader: &mut R) -> Result<FrameHeader, ProtoError> {
    let mut hdr = [0u8; HEADER_LEN];
    reader.read_exact(&mut hdr)?;
    FrameHeader::decode(&hdr)
}

/// Reads a complete frame (header + payload) synchronously.
pub fn read_frame_sync<R: Read>(reader: &mut R) -> Result<(FrameHeader, Vec<u8>), ProtoError> {
    let header = read_frame_header_sync(reader)?;
    let len = header.payload_len as usize;
    if len == 0 {
        return Ok((header, Vec::new()));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok((header, buf))
}

/// Reads a complete frame into a caller-provided reusable buffer synchronously.
pub fn read_frame_into_sync<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<FrameHeader, ProtoError> {
    let header = read_frame_header_sync(reader)?;
    let len = header.payload_len as usize;
    buf.resize(len, 0);
    if len > 0 {
        reader.read_exact(buf)?;
    }
    Ok(header)
}

/// Writes a frame header followed by payload synchronously using vectored I/O.
pub fn write_frame_sync<W: Write>(
    writer: &mut W,
    header: &FrameHeader,
    payload: &[u8],
) -> Result<(), ProtoError> {
    if header.payload_len > MAX_PAYLOAD_LEN {
        return Err(ProtoError::PayloadTooLarge(header.payload_len));
    }
    if payload.len() != header.payload_len as usize {
        return Err(ProtoError::LengthMismatch {
            header: header.payload_len,
            actual: payload.len(),
        });
    }
    let hdr_bytes = header.to_bytes();
    if payload.is_empty() {
        writer.write_all(&hdr_bytes)?;
        return Ok(());
    }
    let mut slices = [&hdr_bytes[..], payload];
    write_all_vectored_sync(writer, &mut slices)?;
    Ok(())
}

/// Writes a frame header followed by multiple payload slices synchronously via vectored I/O.
pub fn write_frame_vectored_sync<W: Write>(
    writer: &mut W,
    header: &FrameHeader,
    payload_slices: &[&[u8]],
) -> Result<(), ProtoError> {
    if header.payload_len > MAX_PAYLOAD_LEN {
        return Err(ProtoError::PayloadTooLarge(header.payload_len));
    }
    let total: usize = payload_slices.iter().map(|s| s.len()).sum();
    if total != header.payload_len as usize {
        return Err(ProtoError::LengthMismatch {
            header: header.payload_len,
            actual: total,
        });
    }
    let hdr_bytes = header.to_bytes();
    if total == 0 {
        writer.write_all(&hdr_bytes)?;
        return Ok(());
    }
    let mut all_slices = Vec::with_capacity(1 + payload_slices.len());
    all_slices.push(&hdr_bytes[..]);
    all_slices.extend_from_slice(payload_slices);
    write_all_vectored_sync(writer, &mut all_slices)?;
    Ok(())
}

/// Writes all slices via `Write::write_vectored`, handling partial writes and `EINTR`.
pub fn write_all_vectored_sync<W: Write>(
    writer: &mut W,
    slices: &mut [&[u8]],
) -> std::io::Result<()> {
    const WINDOW: usize = 64;
    let mut idx = 0;
    while idx < slices.len() {
        if slices[idx].is_empty() {
            idx += 1;
            continue;
        }
        let mut io_bufs = [IoSlice::new(&[]); WINDOW];
        let mut count = 0;
        for s in &slices[idx..] {
            if count == WINDOW {
                break;
            }
            if !s.is_empty() {
                io_bufs[count] = IoSlice::new(s);
                count += 1;
            }
        }
        let n = match writer.write_vectored(&io_bufs[..count]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "failed to write whole frame",
                ));
            }
            Ok(n) => n,
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let mut remaining = n;
        while idx < slices.len() && remaining > 0 {
            let len = slices[idx].len();
            if remaining >= len {
                remaining -= len;
                idx += 1;
            } else {
                slices[idx] = &slices[idx][remaining..];
                remaining = 0;
            }
        }
    }
    Ok(())
}

// ============================================================================
// Async I/O helpers (`feature = "tokio"`)
// ============================================================================

/// Reads and validates a 24-byte frame header from an async reader.
#[cfg(feature = "tokio")]
pub async fn read_frame_header_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<FrameHeader, ProtoError> {
    let mut hdr = [0u8; HEADER_LEN];
    reader.read_exact(&mut hdr).await?;
    FrameHeader::decode(&hdr)
}

/// Reads a complete frame (header + payload) into `Bytes`.
#[cfg(feature = "tokio")]
pub async fn read_frame_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(FrameHeader, Bytes), ProtoError> {
    let header = read_frame_header_async(reader).await?;
    let len = header.payload_len as usize;
    if len == 0 {
        return Ok((header, Bytes::new()));
    }
    let mut buf = Vec::new();
    read_payload_into_async(reader, &mut buf, len).await?;
    Ok((header, Bytes::from(buf)))
}

/// Reads exactly `len` bytes into `buf` without zero-filling spare capacity.
#[cfg(feature = "tokio")]
pub async fn read_payload_into_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    len: usize,
) -> std::io::Result<()> {
    use bytes::BufMut;

    buf.clear();
    if len == 0 {
        return Ok(());
    }
    buf.reserve(len);
    while buf.len() < len {
        let remaining = len - buf.len();
        let mut limited = (&mut *buf).limit(remaining);
        let n = reader.read_buf(&mut limited).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "unexpected EOF while reading frame payload",
            ));
        }
    }
    Ok(())
}

/// Reads a complete frame into a reusable `Vec<u8>`.
#[cfg(feature = "tokio")]
pub async fn read_frame_into_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<FrameHeader, ProtoError> {
    let header = read_frame_header_async(reader).await?;
    read_payload_into_async(reader, buf, header.payload_len as usize).await?;
    Ok(header)
}

/// Writes a frame header followed by a single payload slice via async vectored I/O.
#[cfg(feature = "tokio")]
pub async fn write_frame_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &FrameHeader,
    payload: &[u8],
) -> Result<(), ProtoError> {
    if header.payload_len > MAX_PAYLOAD_LEN {
        return Err(ProtoError::PayloadTooLarge(header.payload_len));
    }
    if payload.len() != header.payload_len as usize {
        return Err(ProtoError::LengthMismatch {
            header: header.payload_len,
            actual: payload.len(),
        });
    }
    let hdr_bytes = header.to_bytes();
    if payload.is_empty() {
        writer.write_all(&hdr_bytes).await?;
        return Ok(());
    }
    let mut slices = [&hdr_bytes[..], payload];
    write_all_vectored_async(writer, &mut slices).await?;
    Ok(())
}

/// Writes a frame header followed by multiple payload slices via async vectored I/O
/// without copying or concatenating payload buffers.
#[cfg(feature = "tokio")]
pub async fn write_frame_vectored_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &FrameHeader,
    payload_slices: &[&[u8]],
) -> Result<(), ProtoError> {
    if header.payload_len > MAX_PAYLOAD_LEN {
        return Err(ProtoError::PayloadTooLarge(header.payload_len));
    }
    let total: usize = payload_slices.iter().map(|s| s.len()).sum();
    if total != header.payload_len as usize {
        return Err(ProtoError::LengthMismatch {
            header: header.payload_len,
            actual: total,
        });
    }
    let hdr_bytes = header.to_bytes();
    if total == 0 {
        writer.write_all(&hdr_bytes).await?;
        return Ok(());
    }
    let mut all_slices = Vec::with_capacity(1 + payload_slices.len());
    all_slices.push(&hdr_bytes[..]);
    all_slices.extend_from_slice(payload_slices);
    write_all_vectored_async(writer, &mut all_slices).await?;
    Ok(())
}

/// Writes every byte of `slices` asynchronously using vectored I/O.
#[cfg(feature = "tokio")]
pub async fn write_all_vectored_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    slices: &mut [&[u8]],
) -> std::io::Result<()> {
    const WINDOW: usize = 64;
    let mut idx = 0;
    while idx < slices.len() {
        if slices[idx].is_empty() {
            idx += 1;
            continue;
        }
        let mut io_bufs = [IoSlice::new(&[]); WINDOW];
        let mut count = 0;
        for s in &slices[idx..] {
            if count == WINDOW {
                break;
            }
            if !s.is_empty() {
                io_bufs[count] = IoSlice::new(s);
                count += 1;
            }
        }
        let n = writer.write_vectored(&io_bufs[..count]).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                ErrorKind::WriteZero,
                "failed to write whole frame",
            ));
        }
        let mut remaining = n;
        while idx < slices.len() && remaining > 0 {
            let len = slices[idx].len();
            if remaining >= len {
                remaining -= len;
                idx += 1;
            } else {
                slices[idx] = &slices[idx][remaining..];
                remaining = 0;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct PartialSyncWriter {
        inner: Vec<u8>,
        max_chunk: usize,
    }

    impl Write for PartialSyncWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.max_chunk);
            self.inner.extend_from_slice(&buf[..n]);
            Ok(n)
        }

        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
            let mut rem = self.max_chunk;
            let mut written = 0;
            for b in bufs {
                if rem == 0 {
                    break;
                }
                let take = b.len().min(rem);
                self.inner.extend_from_slice(&b[..take]);
                written += take;
                rem -= take;
            }
            Ok(written)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn header_layout_and_roundtrip() {
        let hdr = FrameHeader::new(
            Opcode::ExecStart,
            FLAG_RESPONSE | FLAG_DIRECT_IO,
            0x0102_0304_0506_0708,
            128,
            -5,
        );
        let raw = hdr.to_bytes();
        assert_eq!(raw.len(), HEADER_LEN);
        assert_eq!(&raw[0..2], &0x4F4Bu16.to_le_bytes());
        assert_eq!(raw[2], VERSION);
        assert_eq!(raw[3], OP_EXEC_START);

        let decoded = FrameHeader::decode(&raw).unwrap();
        assert_eq!(decoded, hdr);
        assert!(decoded.is_response());
        assert!(decoded.is_direct_io());
        assert!(!decoded.is_error());
        assert!(!decoded.is_readonly());
    }

    #[test]
    fn header_validation_errors() {
        let valid = FrameHeader::request(Opcode::Ping, 7, 0, 0).to_bytes();

        let mut bad_magic = valid;
        bad_magic[0] = 0;
        assert!(matches!(
            FrameHeader::decode(&bad_magic),
            Err(ProtoError::InvalidMagic(_))
        ));

        let mut bad_ver = valid;
        bad_ver[2] = 2;
        assert!(matches!(
            FrameHeader::decode(&bad_ver),
            Err(ProtoError::UnsupportedVersion(2))
        ));

        let mut bad_op = valid;
        bad_op[3] = 0xFF;
        assert!(matches!(
            FrameHeader::decode(&bad_op),
            Err(ProtoError::UnknownOpcode(0xFF))
        ));

        let mut too_big = valid;
        too_big[16..20].copy_from_slice(&(MAX_PAYLOAD_LEN + 1).to_le_bytes());
        assert!(matches!(
            FrameHeader::decode(&too_big),
            Err(ProtoError::PayloadTooLarge(_))
        ));

        assert!(matches!(
            FrameHeader::decode_slice(&valid[..23]),
            Err(ProtoError::MalformedPayload(_))
        ));
    }

    #[test]
    fn all_opcodes_roundtrip_and_classify() {
        let ops = [
            OP_HELLO,
            OP_PING,
            OP_INIT_INSTANCE,
            OP_EXEC_START,
            OP_STDIN,
            OP_CLOSE_STDIN,
            OP_STDOUT,
            OP_STDERR,
            OP_INPUT_CONSUMED,
            OP_RESIZE_PTY,
            OP_SIGNAL,
            OP_EXIT,
            OP_ARCHIVE_PUT_BEGIN,
            OP_ARCHIVE_CHUNK,
            OP_ARCHIVE_END,
            OP_ARCHIVE_GET,
            OP_SYNC_FS,
            OP_TRIM_FS,
            OP_PREPARE_SNAPSHOT,
            OP_SHUTDOWN,
            OP_LOOKUP,
            OP_GETATTR,
            OP_SETATTR,
            OP_READLINK,
            OP_SYMLINK,
            OP_MKNOD,
            OP_MKDIR,
            OP_UNLINK,
            OP_RMDIR,
            OP_RENAME,
            OP_LINK,
            OP_STATFS,
            OP_BATCH_UNLINK,
            OP_OPEN,
            OP_READ,
            OP_WRITE,
            OP_FLUSH,
            OP_RELEASE,
            OP_FSYNC,
            OP_FALLOCATE,
            OP_COPY_FILE_RANGE,
            OP_WRITE_CLOSE,
            OP_BATCH_RELEASE,
            OP_BATCH_WRITE_CLOSE,
            OP_BATCH_CREATE_WRITE_CLOSE,
            OP_OPENDIR,
            OP_READDIRPLUS,
            OP_RELEASEDIR,
            OP_BATCH_OPENDIR,
            OP_GETXATTR,
            OP_LISTXATTR,
            OP_SETXATTR,
            OP_REMOVEXATTR,
        ];
        for raw in ops {
            let op = Opcode::try_from(raw).unwrap();
            assert_eq!(op.as_u8(), raw);
            assert!(!op.name().is_empty());
            assert_ne!(op.is_control(), op.is_fs());
        }
        assert!(Opcode::try_from(0x00).is_err());
        assert!(Opcode::try_from(0x1F).is_err());
        assert!(Opcode::try_from(0x50).is_err());
    }

    #[test]
    fn sync_frame_and_vectored_roundtrip() {
        let mut writer = PartialSyncWriter {
            inner: Vec::new(),
            max_chunk: 5,
        };
        let parts: [&[u8]; 3] = [b"hello ", b"oskit ", b"world"];
        let total_len = parts.iter().map(|p| p.len()).sum::<usize>() as u32;
        let hdr = FrameHeader::request(Opcode::Stdout, 42, total_len, 0);
        write_frame_vectored_sync(&mut writer, &hdr, &parts).unwrap();

        let mut reader = Cursor::new(writer.inner);
        let (got_hdr, got_payload) = read_frame_sync(&mut reader).unwrap();
        assert_eq!(got_hdr, hdr);
        assert_eq!(got_payload, b"hello oskit world");

        let mut empty_writer = Vec::new();
        let err_hdr = FrameHeader::error(Opcode::ExecStart, 9, 2);
        write_frame_sync(&mut empty_writer, &err_hdr, &[]).unwrap();
        let mut buf = vec![1, 2, 3];
        let got_err = read_frame_into_sync(&mut Cursor::new(empty_writer), &mut buf).unwrap();
        assert_eq!(got_err, err_hdr);
        assert!(got_err.is_error());
        assert!(buf.is_empty());
    }

    #[test]
    fn write_rejects_length_mismatch_and_oversize() {
        let mut out = Vec::new();
        let hdr = FrameHeader::request(Opcode::Stdin, 1, 10, 0);
        assert!(matches!(
            write_frame_sync(&mut out, &hdr, b"short"),
            Err(ProtoError::LengthMismatch { header: 10, actual: 5 })
        ));
        let bad = FrameHeader::request(Opcode::Stdin, 1, MAX_PAYLOAD_LEN + 1, 0);
        assert!(matches!(
            write_frame_sync(&mut out, &bad, &[]),
            Err(ProtoError::PayloadTooLarge(_))
        ));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn async_frame_and_vectored_roundtrip() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct PartialAsyncWriter {
            inner: Vec<u8>,
            max_chunk: usize,
        }

        impl AsyncWrite for PartialAsyncWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                let n = buf.len().min(self.max_chunk);
                self.inner.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[IoSlice<'_>],
            ) -> Poll<std::io::Result<usize>> {
                let mut rem = self.max_chunk;
                let mut written = 0;
                for b in bufs {
                    if rem == 0 {
                        break;
                    }
                    let take = b.len().min(rem);
                    self.inner.extend_from_slice(&b[..take]);
                    written += take;
                    rem -= take;
                }
                Poll::Ready(Ok(written))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut writer = PartialAsyncWriter {
            inner: Vec::new(),
            max_chunk: 7,
        };
        let parts: [&[u8]; 3] = [b"async-", b"vectored-", b"frame"];
        let total = parts.iter().map(|p| p.len()).sum::<usize>() as u32;
        let hdr = FrameHeader::response(Opcode::Stdout, 99, total, 0);
        write_frame_vectored_async(&mut writer, &hdr, &parts)
            .await
            .unwrap();

        let mut reader = Cursor::new(writer.inner);
        let (got_hdr, got_bytes) = read_frame_async(&mut reader).await.unwrap();
        assert_eq!(got_hdr, hdr);
        assert_eq!(&got_bytes[..], b"async-vectored-frame");
    }
}
