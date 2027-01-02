//! Pure-Rust zero-`qemu-img` standalone `qcow2 v3` delta packer (`256 KiB` clusters + multithreaded
//! `zstd`) and CoW/sparse raw disk delta merger.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
#[cfg(not(unix))]
use std::io::{Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use flate2::read::DeflateDecoder;
use sha2::{Digest, Sha256};

use crate::chunker::{
    PackOptions, SPARSE_WRITE_BLOCK, copy_sparse_raw, is_all_zero, make_file_writable,
    seal_file_readonly, seek_next_data,
};
use crate::error::{ImageError, Result};
use crate::spec::{
    ANN_DISK_VIRTUAL_SIZE, ANN_LAYER_SEQ, ANN_ROLE, MEDIA_TYPE_VM_DISK_DELTA, OciDescriptor,
    ROLE_DELTA_LAYER,
};

/// Fixed cluster shift (`18` -> `256 KiB` clusters) for exported OSKit delta `qcow2 v3` blobs.
pub const DELTA_QCOW2_CLUSTER_BITS: u32 = 18;
/// Fixed cluster byte size (`256 KiB`) for exported OSKit delta `qcow2 v3` blobs.
pub const DELTA_QCOW2_CLUSTER_SIZE: u64 = 1 << DELTA_QCOW2_CLUSTER_BITS;

const QCOW2_MAGIC: &[u8; 4] = b"QFI\xfb";
const QCOW2_VERSION_2: u32 = 2;
const QCOW2_VERSION_3: u32 = 3;
const QCOW2_HEADER_LEN_V3: u32 = 104;
const QCOW2_REFCOUNT_ORDER_16BIT: u32 = 4;

const QCOW2_INCOMPAT_DIRTY: u64 = 1 << 0;
const QCOW2_INCOMPAT_COMPRESSION: u64 = 1 << 3;
const QCOW2_INCOMPAT_EXTL2: u64 = 1 << 4;

const QCOW2_OFLAG_COPIED: u64 = 1 << 63;
const QCOW2_OFLAG_COMPRESSED: u64 = 1 << 62;
const QCOW2_OFLAG_ZERO: u64 = 1;
const QCOW2_OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;
const QCOW2_MIN_CLUSTER_BITS: u32 = 9;
const QCOW2_MAX_CLUSTER_BITS: u32 = 21;
/// qcow2 specification maximum backing file name length (1023 bytes).
const QCOW2_MAX_BACKING_SIZE: usize = 1023;
/// Hard ceiling on L1 table allocation (64 MiB) to prevent malformed-header OOM.
const QCOW2_MAX_L1_TABLE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum backing-file chain depth when reading multi-layer local qcow2 overlays.
const MAX_BACKING_CHAIN_DEPTH: usize = 16;
/// Maximum uncompressed byte size allowed when decompressing a `qcow2+zstd` delta blob (16 GiB).
pub const MAX_DELTA_QCOW2_UNCOMPRESSED_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Output buffer size when streaming compressed delta blobs to disk (512 KiB).
const DELTA_PACK_OUT_BUF_BYTES: usize = 512 * 1024;
/// Decompression buffer size for `qcow2+zstd` deltas (1 MiB).
const DELTA_DECOMPRESS_BUF_BYTES: usize = 1024 * 1024;
/// Maximum decompressed delta size decoded directly in memory before spilling to a temp file (64 MiB).
const MAX_INMEM_DELTA_QCOW2_BYTES: usize = 64 * 1024 * 1024;
/// Maximum changed-cluster payload cached in memory during delta packing to avoid double reads (128 MiB).
const MAX_DELTA_PACK_CACHE_BYTES: usize = 128 * 1024 * 1024;
/// Maximum contiguous byte span coalesced into a single `pwrite` during in-place delta apply (8 MiB).
const MAX_COALESCED_APPLY_BYTES: usize = 8 * 1024 * 1024;

/// Metadata produced when packing a `qcow2+zstd` delta disk layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedDeltaLayer {
    /// Monotonically increasing delta layer sequence (`io.oskit.layer.seq`, 1-based).
    pub seq: u32,
    /// Logical virtual size of the modified disk in bytes.
    pub disk_virtual_size: u64,
    /// Total number of `256 KiB` clusters differing from `base_raw` (`data_clusters + zeroed_clusters`).
    pub changed_clusters: u64,
    /// Clusters that became all-zero compared to non-zero clusters in `base_raw`.
    pub zeroed_clusters: u64,
    /// Clusters carrying modified non-zero data blocks.
    pub data_clusters: u64,
    /// Logical byte size of the uncompressed standalone `qcow2 v3` stream.
    pub uncompressed_qcow2_size: u64,
    /// Compressed `qcow2+zstd` blob size in bytes.
    pub compressed_size: u64,
    /// Content digest (`sha256:<hex>`) of the compressed `qcow2+zstd` blob.
    pub digest: String,
    /// Local path of the content-addressed blob under `out_dir`.
    pub blob_path: PathBuf,
}

impl PackedDeltaLayer {
    /// Builds the OCI layer descriptor (`application/vnd.oskit.vm.disk.delta.v1.qcow2+zstd`)
    /// carrying `io.oskit.role=delta-layer`, `io.oskit.layer.seq`, and `io.oskit.disk.virtual_size`.
    pub fn to_descriptor(&self) -> OciDescriptor {
        let mut annotations = BTreeMap::new();
        annotations.insert(ANN_ROLE.to_string(), ROLE_DELTA_LAYER.to_string());
        annotations.insert(ANN_LAYER_SEQ.to_string(), self.seq.to_string());
        annotations.insert(
            ANN_DISK_VIRTUAL_SIZE.to_string(),
            self.disk_virtual_size.to_string(),
        );
        OciDescriptor {
            media_type: MEDIA_TYPE_VM_DISK_DELTA.to_string(),
            digest: self.digest.clone(),
            size: self.compressed_size,
            annotations: Some(annotations),
            platform: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClusterDeltaKind {
    Zeroed,
    Data,
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    fn finalize(mut self) -> io::Result<(String, u64)> {
        self.inner.flush()?;
        Ok((
            format!("sha256:{}", hex::encode(self.hasher.finalize())),
            self.written,
        ))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.written += n as u64;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(unix)]
fn pread_exact_or_eof(file: &File, mut offset: u64, mut dst: &mut [u8]) -> Result<usize> {
    use std::os::unix::fs::FileExt;
    let mut total = 0usize;
    while !dst.is_empty() {
        let n = file.read_at(dst, offset)?;
        if n == 0 {
            break;
        }
        total += n;
        offset += n as u64;
        dst = &mut dst[n..];
    }
    Ok(total)
}

#[cfg(not(unix))]
fn pread_exact_or_eof(file: &File, offset: u64, dst: &mut [u8]) -> Result<usize> {
    let mut clone = file.try_clone()?;
    clone.seek(SeekFrom::Start(offset))?;
    let mut total = 0usize;
    while total < dst.len() {
        let n = clone.read(&mut dst[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn read_base_cluster_padded(base_file: &File, base_len: u64, offset: u64, dst: &mut [u8]) -> Result<()> {
    dst.fill(0);
    if offset >= base_len {
        return Ok(());
    }
    let avail = ((base_len - offset) as usize).min(dst.len());
    let n = pread_exact_or_eof(base_file, offset, &mut dst[..avail])?;
    if n < avail {
        return Err(ImageError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected EOF reading base.raw cluster",
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn pwrite_all(file: &File, mut offset: u64, mut buf: &[u8]) -> Result<()> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file.write_at(buf, offset)?;
        if n == 0 {
            return Err(ImageError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "write_at returned 0",
            )));
        }
        offset += n as u64;
        buf = &buf[n..];
    }
    Ok(())
}

#[cfg(not(unix))]
fn pwrite_all(file: &File, offset: u64, buf: &[u8]) -> Result<()> {
    let mut clone = file.try_clone()?;
    clone.seek(SeekFrom::Start(offset))?;
    clone.write_all(buf)?;
    Ok(())
}

fn zero_range_in_raw(file: &File, offset: u64, len: usize, zero_scratch: &[u8]) -> Result<()> {
    if len == 0 {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let rc = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                offset as libc::off_t,
                len as libc::off_t,
            )
        };
        if rc == 0 {
            return Ok(());
        }
    }
    let mut pos = offset;
    let mut rem = len;
    while rem > 0 {
        let step = rem.min(zero_scratch.len());
        pwrite_all(file, pos, &zero_scratch[..step])?;
        pos += step as u64;
        rem -= step;
    }
    Ok(())
}

/// Clones `src_raw` into a writable `dst_raw` using OS-level CoW Reflink (`FICLONE` on Linux,
/// `clonefile` on macOS, `FSCTL_DUPLICATE_EXTENTS_TO_FILE` on Windows ReFS) when supported,
/// falling back to sparse hole-preserving copy.
pub fn clone_raw_cow_or_sparse(src_raw: &Path, dst_raw: &Path) -> Result<bool> {
    if let Some(parent) = dst_raw.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    match oskit_store::clone_or_fallback(src_raw, dst_raw) {
        Ok(outcome) => {
            let _ = make_file_writable(dst_raw);
            Ok(outcome.reflink_used)
        }
        Err(oskit_store::StoreError::Io(e)) => Err(ImageError::Io(e)),
        Err(oskit_store::StoreError::IoPath { source, .. }) => Err(ImageError::Io(source)),
        Err(other) => Err(ImageError::Io(io::Error::other(other.to_string()))),
    }
}

/// Strictly attempts an OS-level CoW Reflink clone (`FICLONE` / `clonefile` / Windows ReFS
/// `FSCTL_DUPLICATE_EXTENTS_TO_FILE`). Returns `Ok(true)` if reflink succeeded, `Ok(false)` if
/// the host filesystem does not support reflink (without copying any data), or `Err` on I/O error.
pub fn try_clone_raw_reflink(src_raw: &Path, dst_raw: &Path) -> Result<bool> {
    if let Some(parent) = dst_raw.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    match oskit_store::clone_reflink_only(src_raw, dst_raw) {
        Ok(_) => {
            let _ = make_file_writable(dst_raw);
            Ok(true)
        }
        Err(oskit_store::StoreError::ReflinkUnsupported { .. }) => Ok(false),
        Err(oskit_store::StoreError::Io(e)) => Err(ImageError::Io(e)),
        Err(oskit_store::StoreError::IoPath { source, .. }) => Err(ImageError::Io(source)),
        Err(other) => Err(ImageError::Io(io::Error::other(other.to_string()))),
    }
}

enum Qcow2DataSource {
    File(File),
    Memory(Vec<u8>),
}

impl Qcow2DataSource {
    fn pread_exact_or_eof(&self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        match self {
            Self::File(file) => pread_exact_or_eof(file, offset, dst),
            Self::Memory(buf) => {
                let Ok(off) = usize::try_from(offset) else {
                    return Ok(0);
                };
                if off >= buf.len() {
                    return Ok(0);
                }
                let avail = (buf.len() - off).min(dst.len());
                dst[..avail].copy_from_slice(&buf[off..off + avail]);
                Ok(avail)
            }
        }
    }

    fn memory_slice(&self, offset: u64, len: usize) -> Option<&[u8]> {
        match self {
            Self::File(_) => None,
            Self::Memory(buf) => {
                let off = usize::try_from(offset).ok()?;
                let end = off.checked_add(len)?;
                buf.get(off..end)
            }
        }
    }
}

/// Reusable scratch buffers for `Qcow2Reader` to eliminate per-cluster heap allocations
/// and redundant L2 table reads across sequential cluster operations.
struct Qcow2ReadScratch {
    cached_l1_idx: Option<usize>,
    l2_buf: Vec<u8>,
    cluster_scratch: Vec<u8>,
    comp_buf: Vec<u8>,
    backing: Option<Box<Qcow2ReadScratch>>,
}

/// Pure-Rust reader for `qcow2` v2/v3 images (standard L2, `extended_l2=on`, deflate/zstd clusters),
/// with optional cycle-checked and depth-bounded backing-file chain resolution.
struct Qcow2Reader {
    source: Qcow2DataSource,
    file_len: u64,
    cluster_bits: u32,
    cluster_size: u64,
    virtual_size: u64,
    l1_entries: Vec<u64>,
    ext_l2: bool,
    compression_type: u8,
    backing: Option<Box<Qcow2Reader>>,
}

impl Qcow2Reader {
    fn is_qcow2_file(path: &Path) -> Result<bool> {
        let mut f = File::open(path)?;
        let mut magic = [0u8; 4];
        let n = f.read(&mut magic)?;
        Ok(n == 4 && &magic == QCOW2_MAGIC)
    }

    /// Opens a qcow2 image without following any `backing_file` reference (validating header
    /// bounds only). Used by `apply_qcow2_delta_to_raw`, where the caller supplies `base_raw`
    /// explicitly so an untrusted delta blob can never cause arbitrary host file reads.
    fn open_ignore_backing(path: &Path) -> Result<Self> {
        let mut visited = HashSet::new();
        Self::open_inner(path, false, None, 0, &mut visited)
    }

    /// Opens an already-loaded `Qcow2DataSource` (in-memory or file) without following any
    /// `backing_file` reference, enforcing the exact same header and L1 bounds validation.
    fn open_source_ignore_backing(source: Qcow2DataSource, file_len: u64) -> Result<Self> {
        let mut visited = HashSet::new();
        Self::parse_from_source(source, file_len, None, false, None, 0, &mut visited)
    }

    /// Opens a local qcow2 overlay and safely resolves any intermediate qcow2 `backing_file` chain
    /// up to `MAX_BACKING_CHAIN_DEPTH` (stopping at `stop_at_base` or any raw backing file).
    fn open_with_backing(path: &Path, stop_at_base: Option<&Path>) -> Result<Self> {
        let mut visited = HashSet::new();
        let stop_canon = stop_at_base.and_then(|p| fs::canonicalize(p).ok());
        Self::open_inner(path, true, stop_canon.as_deref(), 0, &mut visited)
    }

    fn open_inner(
        path: &Path,
        allow_backing: bool,
        stop_at_canon: Option<&Path>,
        depth: usize,
        visited: &mut HashSet<PathBuf>,
    ) -> Result<Self> {
        if depth >= MAX_BACKING_CHAIN_DEPTH {
            return Err(ImageError::InvalidManifest(format!(
                "qcow2 backing chain depth exceeds limit ({MAX_BACKING_CHAIN_DEPTH})"
            )));
        }
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if !visited.insert(canon) {
            return Err(ImageError::InvalidManifest(format!(
                "qcow2 backing chain cycle detected at '{}'",
                path.display()
            )));
        }

        let file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(ImageError::InvalidManifest(format!(
                "qcow2 path '{}' is not a regular file",
                path.display()
            )));
        }
        let file_len = meta.len();
        Self::parse_from_source(
            Qcow2DataSource::File(file),
            file_len,
            Some(path),
            allow_backing,
            stop_at_canon,
            depth,
            visited,
        )
    }

    fn parse_from_source(
        source: Qcow2DataSource,
        file_len: u64,
        path: Option<&Path>,
        allow_backing: bool,
        stop_at_canon: Option<&Path>,
        depth: usize,
        visited: &mut HashSet<PathBuf>,
    ) -> Result<Self> {
        if file_len < 72 {
            return Err(ImageError::InvalidManifest(
                "qcow2 image header truncated (< 72 bytes)".to_string(),
            ));
        }

        let mut hdr = [0u8; 112];
        let hdr_read = file_len.min(112) as usize;
        let got = source.pread_exact_or_eof(0, &mut hdr[..hdr_read])?;
        if got < hdr_read || &hdr[0..4] != QCOW2_MAGIC {
            return Err(ImageError::InvalidManifest(
                "invalid qcow2 magic header".to_string(),
            ));
        }

        let version = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
        if version != QCOW2_VERSION_2 && version != QCOW2_VERSION_3 {
            return Err(ImageError::InvalidManifest(format!(
                "unsupported qcow2 version {version}"
            )));
        }
        let backing_offset = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
        let backing_size = u32::from_be_bytes(hdr[16..20].try_into().unwrap()) as usize;
        if backing_size > QCOW2_MAX_BACKING_SIZE {
            return Err(ImageError::InvalidManifest(format!(
                "qcow2 backing_file_size {backing_size} exceeds {QCOW2_MAX_BACKING_SIZE}-byte limit"
            )));
        }
        let cluster_bits = u32::from_be_bytes(hdr[20..24].try_into().unwrap());
        if !(QCOW2_MIN_CLUSTER_BITS..=QCOW2_MAX_CLUSTER_BITS).contains(&cluster_bits) {
            return Err(ImageError::InvalidManifest(format!(
                "invalid qcow2 cluster_bits {cluster_bits}"
            )));
        }
        let cluster_size = 1u64 << cluster_bits;
        let virtual_size = u64::from_be_bytes(hdr[24..32].try_into().unwrap());
        let crypt_method = u32::from_be_bytes(hdr[32..36].try_into().unwrap());
        if crypt_method != 0 {
            return Err(ImageError::InvalidManifest(
                "encrypted qcow2 overlays are not supported".to_string(),
            ));
        }
        let l1_size = u32::from_be_bytes(hdr[36..40].try_into().unwrap()) as usize;
        let l1_table_offset = u64::from_be_bytes(hdr[40..48].try_into().unwrap());

        let (ext_l2, compression_type) = if version == QCOW2_VERSION_3 {
            if hdr_read < 104 {
                return Err(ImageError::InvalidManifest(
                    "qcow2 v3 header truncated (< 104 bytes)".to_string(),
                ));
            }
            let incompat = u64::from_be_bytes(hdr[72..80].try_into().unwrap());
            let supported =
                QCOW2_INCOMPAT_DIRTY | QCOW2_INCOMPAT_COMPRESSION | QCOW2_INCOMPAT_EXTL2;
            if (incompat & !supported) != 0 {
                return Err(ImageError::InvalidManifest(format!(
                    "unsupported qcow2 incompatible_features {incompat:#x}"
                )));
            }
            let hdr_len = u32::from_be_bytes(hdr[100..104].try_into().unwrap()) as usize;
            let comp_type = if (incompat & QCOW2_INCOMPAT_COMPRESSION) != 0 {
                if hdr_len <= 104 || hdr_read <= 104 {
                    return Err(ImageError::InvalidManifest(
                        "qcow2 compression_type bit set with header_length <= 104".to_string(),
                    ));
                }
                hdr[104]
            } else {
                0
            };
            if comp_type > 1 {
                return Err(ImageError::InvalidManifest(format!(
                    "unsupported qcow2 compression_type {comp_type}"
                )));
            }
            let ext = (incompat & QCOW2_INCOMPAT_EXTL2) != 0;
            if ext && cluster_bits < 14 {
                return Err(ImageError::InvalidManifest(
                    "qcow2 extended_l2 requires cluster_bits >= 14".to_string(),
                ));
            }
            (ext, comp_type)
        } else {
            (false, 0)
        };

        // Validate L1 table bounds before allocating to prevent header-triggered OOM.
        let l2_entry_sz = if ext_l2 { 16u64 } else { 8u64 };
        let l2_per_cluster = cluster_size / l2_entry_sz;
        let l1_coverage = l2_per_cluster
            .checked_mul(cluster_size)
            .filter(|&v| v > 0)
            .ok_or_else(|| ImageError::InvalidManifest("qcow2 l1 coverage overflow".to_string()))?;
        let l1_table_bytes = (l1_size as u64)
            .checked_mul(8)
            .ok_or_else(|| ImageError::InvalidManifest("qcow2 l1_size overflow".to_string()))?;
        if l1_table_bytes > QCOW2_MAX_L1_TABLE_BYTES {
            return Err(ImageError::InvalidManifest(format!(
                "qcow2 L1 table size ({l1_table_bytes} bytes) exceeds {QCOW2_MAX_L1_TABLE_BYTES}-byte limit"
            )));
        }

        let mut l1_entries = Vec::new();
        if l1_size > 0 && virtual_size > 0 {
            let min_l1_entries = virtual_size.div_ceil(l1_coverage);
            let entries_per_l1_cluster = cluster_size / 8;
            let max_reasonable_l1 = min_l1_entries
                .max(1)
                .div_ceil(entries_per_l1_cluster)
                .saturating_mul(entries_per_l1_cluster);
            if (l1_size as u64) > max_reasonable_l1 {
                return Err(ImageError::InvalidManifest(format!(
                    "qcow2 l1_size {l1_size} exceeds maximum {max_reasonable_l1} for virtual_size {virtual_size}"
                )));
            }
            if l1_table_offset
                .checked_add(l1_table_bytes)
                .is_none_or(|end| end > file_len)
            {
                return Err(ImageError::InvalidManifest(
                    "qcow2 L1 table extends beyond end of file".to_string(),
                ));
            }
            l1_entries.reserve_exact(l1_size);
            let mut raw = vec![0u8; l1_table_bytes as usize];
            let n = source.pread_exact_or_eof(l1_table_offset, &mut raw)?;
            if n < raw.len() {
                return Err(ImageError::InvalidManifest(
                    "qcow2 L1 table truncated".to_string(),
                ));
            }
            for chunk in raw.as_chunks::<8>().0 {
                l1_entries.push(u64::from_be_bytes(*chunk));
            }
        }

        let backing = if backing_offset != 0 && backing_size > 0 {
            if backing_offset
                .checked_add(backing_size as u64)
                .is_none_or(|end| end > file_len)
            {
                return Err(ImageError::InvalidManifest(
                    "qcow2 backing file path exceeds file bounds".to_string(),
                ));
            }
            if !allow_backing {
                // Explicitly do NOT open or read the header's backing_file path; caller provides
                // `base_raw` directly when applying a delta layer.
                None
            } else {
                let mut bpath_bytes = vec![0u8; backing_size];
                let n = source.pread_exact_or_eof(backing_offset, &mut bpath_bytes)?;
                if n < bpath_bytes.len() || bpath_bytes.contains(&0) {
                    return Err(ImageError::InvalidManifest(
                        "invalid or truncated qcow2 backing file path".to_string(),
                    ));
                }
                let raw_str = std::str::from_utf8(&bpath_bytes).map_err(|e| {
                    ImageError::InvalidManifest(format!("invalid UTF-8 qcow2 backing path: {e}"))
                })?;
                let candidate = Path::new(raw_str);
                if !candidate.is_absolute()
                    && candidate
                        .components()
                        .any(|c| matches!(c, Component::ParentDir))
                {
                    return Err(ImageError::UnsafeArchivePath(raw_str.to_string()));
                }
                let resolved_backing = if candidate.is_absolute() {
                    candidate.to_path_buf()
                } else {
                    path.and_then(|p| p.parent())
                        .unwrap_or_else(|| Path::new("."))
                        .join(candidate)
                };
                let backing_canon = fs::canonicalize(&resolved_backing).map_err(|e| {
                    ImageError::InvalidManifest(format!(
                        "failed to resolve qcow2 backing file '{}': {e}",
                        resolved_backing.display()
                    ))
                })?;
                if !fs::metadata(&backing_canon)?.is_file() {
                    return Err(ImageError::InvalidManifest(format!(
                        "qcow2 backing file '{}' is not a regular file",
                        backing_canon.display()
                    )));
                }
                if stop_at_canon.is_some_and(|stop| stop == backing_canon.as_path()) {
                    None
                } else if Self::is_qcow2_file(&backing_canon)? {
                    Some(Box::new(Self::open_inner(
                        &backing_canon,
                        true,
                        stop_at_canon,
                        depth + 1,
                        visited,
                    )?))
                } else {
                    // Backing is a raw base file; caller supplies `base.raw`.
                    None
                }
            }
        } else {
            None
        };

        Ok(Self {
            source,
            file_len,
            cluster_bits,
            cluster_size,
            virtual_size,
            l1_entries,
            ext_l2,
            compression_type,
            backing,
        })
    }

    fn new_scratch(&self) -> Qcow2ReadScratch {
        Qcow2ReadScratch {
            cached_l1_idx: None,
            l2_buf: vec![0u8; self.cluster_size as usize],
            cluster_scratch: Vec::new(),
            comp_buf: Vec::new(),
            backing: self.backing.as_deref().map(|b| Box::new(b.new_scratch())),
        }
    }

    fn l2_entry_size(&self) -> usize {
        if self.ext_l2 { 16 } else { 8 }
    }

    fn l2_entries_per_cluster(&self) -> u64 {
        self.cluster_size / (self.l2_entry_size() as u64)
    }

    /// Collects every `256 KiB` (`DELTA_QCOW2_CLUSTER_SIZE`) cluster index touched by any allocated
    /// or explicitly zeroed cluster/subcluster in this qcow2 image (and any intermediate qcow2 backing chain).
    fn touched_delta_clusters(&self) -> Result<Vec<u64>> {
        let mut set = BTreeSet::new();
        if let Some(ref backing) = self.backing {
            for dc in backing.touched_delta_clusters()? {
                if dc * DELTA_QCOW2_CLUSTER_SIZE < self.virtual_size {
                    set.insert(dc);
                }
            }
        }
        if self.virtual_size == 0 || self.l1_entries.is_empty() {
            return Ok(set.into_iter().collect());
        }
        let l2_entry_sz = self.l2_entry_size();
        let l2_count = self.l2_entries_per_cluster() as usize;
        let mut l2_buf = vec![0u8; self.cluster_size as usize];

        for (l1_idx, &l1_entry) in self.l1_entries.iter().enumerate() {
            let l2_off = l1_entry & QCOW2_OFFSET_MASK;
            if l2_off == 0 {
                continue;
            }
            let got = self.source.pread_exact_or_eof(l2_off, &mut l2_buf)?;
            if got < l2_buf.len() {
                return Err(ImageError::InvalidManifest(
                    "qcow2 L2 table truncated".to_string(),
                ));
            }
            for l2_idx in 0..l2_count {
                let guest_off =
                    ((l1_idx as u64) * (l2_count as u64) + (l2_idx as u64)) * self.cluster_size;
                if guest_off >= self.virtual_size {
                    break;
                }
                let e_off = l2_idx * l2_entry_sz;
                let desc = u64::from_be_bytes(l2_buf[e_off..e_off + 8].try_into().unwrap());
                let touched = if (desc & QCOW2_OFLAG_COMPRESSED) != 0 {
                    true
                } else if !self.ext_l2 {
                    (desc & QCOW2_OFLAG_ZERO) != 0 || (desc & QCOW2_OFFSET_MASK) != 0
                } else {
                    let bitmap =
                        u64::from_be_bytes(l2_buf[e_off + 8..e_off + 16].try_into().unwrap());
                    bitmap != 0
                };
                if touched {
                    let span = self.cluster_size.min(self.virtual_size - guest_off);
                    let first_dc = guest_off / DELTA_QCOW2_CLUSTER_SIZE;
                    let last_dc = (guest_off + span - 1) / DELTA_QCOW2_CLUSTER_SIZE;
                    for dc in first_dc..=last_dc {
                        set.insert(dc);
                    }
                }
            }
        }
        Ok(set.into_iter().collect())
    }

    /// Overlays allocated and explicitly zeroed ranges from this qcow2 (and any intermediate
    /// qcow2 backing layers, bottom-up) onto `buf` (which already holds `base.raw` bytes),
    /// reusing `scratch` to cache L2 tables and eliminate per-cluster heap allocations.
    fn overlay_onto_buffer(
        &self,
        start_offset: u64,
        buf: &mut [u8],
        scratch: &mut Qcow2ReadScratch,
    ) -> Result<()> {
        if buf.is_empty() || start_offset >= self.virtual_size {
            return Ok(());
        }
        if let (Some(backing), Some(bscratch)) = (self.backing.as_deref(), scratch.backing.as_deref_mut()) {
            let valid_backing = backing
                .virtual_size
                .saturating_sub(start_offset)
                .min(buf.len() as u64) as usize;
            if valid_backing > 0 {
                backing.overlay_onto_buffer(start_offset, &mut buf[..valid_backing], bscratch)?;
            }
        }
        if self.l1_entries.is_empty() {
            return Ok(());
        }
        let end_offset = (start_offset + buf.len() as u64).min(self.virtual_size);
        let l2_count = self.l2_entries_per_cluster();
        let l2_entry_sz = self.l2_entry_size();

        let first_c = start_offset / self.cluster_size;
        let last_c = (end_offset - 1) / self.cluster_size;

        // Pending contiguous host read run for standard (non-extL2, non-compressed) clusters.
        let mut pending_run: Option<(u64, usize, usize)> = None; // (host_off, dst_start, dst_end)
        let flush_run = |run: &mut Option<(u64, usize, usize)>, dst_buf: &mut [u8]| -> Result<()> {
            if let Some((host_off, dst_start, dst_end)) = run.take() {
                let target = &mut dst_buf[dst_start..dst_end];
                let got = self.source.pread_exact_or_eof(host_off, target)?;
                if got < target.len() {
                    return Err(ImageError::InvalidManifest(
                        "qcow2 data cluster truncated".to_string(),
                    ));
                }
            }
            Ok(())
        };

        for c_idx in first_c..=last_c {
            let l1_idx = (c_idx / l2_count) as usize;
            if l1_idx >= self.l1_entries.len() {
                break;
            }
            let l2_off = self.l1_entries[l1_idx] & QCOW2_OFFSET_MASK;
            if l2_off == 0 {
                flush_run(&mut pending_run, buf)?;
                continue;
            }
            if scratch.cached_l1_idx != Some(l1_idx) {
                let got = self.source.pread_exact_or_eof(l2_off, &mut scratch.l2_buf)?;
                if got < scratch.l2_buf.len() {
                    return Err(ImageError::InvalidManifest(
                        "qcow2 L2 table truncated".to_string(),
                    ));
                }
                scratch.cached_l1_idx = Some(l1_idx);
            }

            let l2_idx = (c_idx % l2_count) as usize;
            let e_off = l2_idx * l2_entry_sz;
            let desc = u64::from_be_bytes(scratch.l2_buf[e_off..e_off + 8].try_into().unwrap());
            let c_guest_start = c_idx * self.cluster_size;
            let c_valid = self.cluster_size.min(self.virtual_size - c_guest_start) as usize;

            if (desc & QCOW2_OFLAG_COMPRESSED) != 0 {
                flush_run(&mut pending_run, buf)?;
                if scratch.cluster_scratch.len() < c_valid {
                    scratch.cluster_scratch.resize(self.cluster_size as usize, 0);
                }
                self.read_compressed_cluster(
                    desc,
                    &mut scratch.cluster_scratch[..c_valid],
                    &mut scratch.comp_buf,
                )?;
                let ov_start = start_offset.max(c_guest_start);
                let ov_end = end_offset.min(c_guest_start + c_valid as u64);
                let dst_slice =
                    &mut buf[(ov_start - start_offset) as usize..(ov_end - start_offset) as usize];
                let src_slice = &scratch.cluster_scratch
                    [(ov_start - c_guest_start) as usize..(ov_end - c_guest_start) as usize];
                dst_slice.copy_from_slice(src_slice);
                continue;
            }

            let host_off = desc & QCOW2_OFFSET_MASK;
            if !self.ext_l2 {
                let ov_start = start_offset.max(c_guest_start);
                let ov_end = end_offset.min(c_guest_start + c_valid as u64);
                let dst_start = (ov_start - start_offset) as usize;
                let dst_end = (ov_end - start_offset) as usize;
                if (desc & QCOW2_OFLAG_ZERO) != 0 {
                    flush_run(&mut pending_run, buf)?;
                    buf[dst_start..dst_end].fill(0);
                } else if host_off != 0 {
                    let read_off = host_off + (ov_start - c_guest_start);
                    match pending_run {
                        Some((r_host, r_start, r_end))
                            if r_end == dst_start
                                && r_host + (r_end - r_start) as u64 == read_off =>
                        {
                            pending_run = Some((r_host, r_start, dst_end));
                        }
                        _ => {
                            flush_run(&mut pending_run, buf)?;
                            pending_run = Some((read_off, dst_start, dst_end));
                        }
                    }
                } else {
                    flush_run(&mut pending_run, buf)?;
                }
            } else {
                flush_run(&mut pending_run, buf)?;
                let bitmap =
                    u64::from_be_bytes(scratch.l2_buf[e_off + 8..e_off + 16].try_into().unwrap());
                let alloc_bits = (bitmap & 0xffff_ffff) as u32;
                let zero_bits = (bitmap >> 32) as u32;
                if alloc_bits == 0 && zero_bits == 0 {
                    continue;
                }
                let sub_size = self.cluster_size / 32;
                for sub in 0..32u32 {
                    let sub_start = c_guest_start + (sub as u64) * sub_size;
                    if sub_start >= end_offset || sub_start >= self.virtual_size {
                        break;
                    }
                    let sub_end = (sub_start + sub_size).min(self.virtual_size);
                    if sub_end <= start_offset {
                        continue;
                    }
                    let ov_start = start_offset.max(sub_start);
                    let ov_end = end_offset.min(sub_end);
                    let dst_slice = &mut buf
                        [(ov_start - start_offset) as usize..(ov_end - start_offset) as usize];
                    let bit = 1u32 << sub;
                    if (zero_bits & bit) != 0 {
                        dst_slice.fill(0);
                    } else if (alloc_bits & bit) != 0 {
                        if host_off == 0 {
                            return Err(ImageError::InvalidManifest(
                                "corrupt qcow2 extended L2 subcluster with zero host offset"
                                    .to_string(),
                            ));
                        }
                        let read_off = host_off + (sub as u64) * sub_size + (ov_start - sub_start);
                        let got = self.source.pread_exact_or_eof(read_off, dst_slice)?;
                        if got < dst_slice.len() {
                            return Err(ImageError::InvalidManifest(
                                "qcow2 extended L2 subcluster truncated".to_string(),
                            ));
                        }
                    }
                }
            }
        }
        flush_run(&mut pending_run, buf)?;
        Ok(())
    }

    /// Applies all allocated and explicitly zeroed clusters/subclusters in-place onto `target_raw`,
    /// coalescing contiguous data and zero runs and writing directly from in-memory slices when
    /// available to avoid redundant copies and syscalls.
    fn apply_in_place(&self, target_raw: &File) -> Result<()> {
        if target_raw.metadata()?.len() != self.virtual_size {
            target_raw.set_len(self.virtual_size)?;
        }
        if self.virtual_size == 0 || self.l1_entries.is_empty() {
            return Ok(());
        }

        let l2_entry_sz = self.l2_entry_size();
        let l2_count = self.l2_entries_per_cluster() as usize;
        let mut l2_buf = vec![0u8; self.cluster_size as usize];
        let mut data_buf = Vec::new();
        let mut comp_buf = Vec::new();
        let zero_buf = vec![0u8; (self.cluster_size as usize).min(SPARSE_WRITE_BLOCK * 4)];

        let mut pending_data: Option<(u64, u64, usize)> = None; // (guest_off, host_off, len)
        let mut pending_zero: Option<(u64, usize)> = None; // (guest_off, len)
        let is_mem = matches!(self.source, Qcow2DataSource::Memory(_));
        let max_data_run = if is_mem {
            MAX_COALESCED_APPLY_BYTES
        } else {
            DELTA_DECOMPRESS_BUF_BYTES.max(self.cluster_size as usize)
        };

        let flush_data = |pending: &mut Option<(u64, u64, usize)>,
                          data_buf: &mut Vec<u8>|
         -> Result<()> {
            if let Some((g_off, h_off, len)) = pending.take() {
                if let Some(mem_slice) = self.source.memory_slice(h_off, len) {
                    pwrite_all(target_raw, g_off, mem_slice)?;
                } else {
                    if data_buf.len() < len {
                        data_buf.resize(len, 0);
                    }
                    let n = self.source.pread_exact_or_eof(h_off, &mut data_buf[..len])?;
                    if n < len {
                        return Err(ImageError::InvalidManifest(
                            "qcow2 data cluster truncated".to_string(),
                        ));
                    }
                    pwrite_all(target_raw, g_off, &data_buf[..len])?;
                }
            }
            Ok(())
        };

        let flush_zero = |pending: &mut Option<(u64, usize)>| -> Result<()> {
            if let Some((g_off, len)) = pending.take() {
                zero_range_in_raw(target_raw, g_off, len, &zero_buf)?;
            }
            Ok(())
        };

        for (l1_idx, &l1_entry) in self.l1_entries.iter().enumerate() {
            let l2_off = l1_entry & QCOW2_OFFSET_MASK;
            if l2_off == 0 {
                flush_data(&mut pending_data, &mut data_buf)?;
                flush_zero(&mut pending_zero)?;
                continue;
            }
            let got = self.source.pread_exact_or_eof(l2_off, &mut l2_buf)?;
            if got < l2_buf.len() {
                return Err(ImageError::InvalidManifest(
                    "qcow2 L2 table truncated".to_string(),
                ));
            }

            for l2_idx in 0..l2_count {
                let guest_off =
                    ((l1_idx as u64) * (l2_count as u64) + (l2_idx as u64)) * self.cluster_size;
                if guest_off >= self.virtual_size {
                    break;
                }
                let e_off = l2_idx * l2_entry_sz;
                let desc = u64::from_be_bytes(l2_buf[e_off..e_off + 8].try_into().unwrap());
                let valid = self.cluster_size.min(self.virtual_size - guest_off) as usize;

                if (desc & QCOW2_OFLAG_COMPRESSED) != 0 {
                    flush_data(&mut pending_data, &mut data_buf)?;
                    flush_zero(&mut pending_zero)?;
                    if data_buf.len() < valid {
                        data_buf.resize(self.cluster_size as usize, 0);
                    }
                    self.read_compressed_cluster(desc, &mut data_buf[..valid], &mut comp_buf)?;
                    pwrite_all(target_raw, guest_off, &data_buf[..valid])?;
                    continue;
                }

                let host_off = desc & QCOW2_OFFSET_MASK;
                if !self.ext_l2 {
                    if (desc & QCOW2_OFLAG_ZERO) != 0 {
                        flush_data(&mut pending_data, &mut data_buf)?;
                        match pending_zero {
                            Some((z_off, z_len))
                                if z_off + (z_len as u64) == guest_off
                                    && z_len + valid <= MAX_COALESCED_APPLY_BYTES =>
                            {
                                pending_zero = Some((z_off, z_len + valid));
                            }
                            _ => {
                                flush_zero(&mut pending_zero)?;
                                pending_zero = Some((guest_off, valid));
                            }
                        }
                    } else if host_off != 0 {
                        flush_zero(&mut pending_zero)?;
                        match pending_data {
                            Some((d_goff, d_hoff, d_len))
                                if d_goff + (d_len as u64) == guest_off
                                    && d_hoff + (d_len as u64) == host_off
                                    && d_len + valid <= max_data_run =>
                            {
                                pending_data = Some((d_goff, d_hoff, d_len + valid));
                            }
                            _ => {
                                flush_data(&mut pending_data, &mut data_buf)?;
                                pending_data = Some((guest_off, host_off, valid));
                            }
                        }
                    } else {
                        flush_data(&mut pending_data, &mut data_buf)?;
                        flush_zero(&mut pending_zero)?;
                    }
                } else {
                    flush_data(&mut pending_data, &mut data_buf)?;
                    flush_zero(&mut pending_zero)?;
                    let bitmap =
                        u64::from_be_bytes(l2_buf[e_off + 8..e_off + 16].try_into().unwrap());
                    let alloc_bits = (bitmap & 0xffff_ffff) as u32;
                    let zero_bits = (bitmap >> 32) as u32;
                    if alloc_bits == 0 && zero_bits == 0 {
                        continue;
                    }
                    if alloc_bits == 0xffff_ffff && zero_bits == 0 {
                        if host_off == 0 {
                            return Err(ImageError::InvalidManifest(
                                "corrupt qcow2 extended L2 cluster with zero host offset"
                                    .to_string(),
                            ));
                        }
                        if let Some(mem_slice) = self.source.memory_slice(host_off, valid) {
                            pwrite_all(target_raw, guest_off, mem_slice)?;
                        } else {
                            if data_buf.len() < valid {
                                data_buf.resize(self.cluster_size as usize, 0);
                            }
                            let n =
                                self.source.pread_exact_or_eof(host_off, &mut data_buf[..valid])?;
                            if n < valid {
                                return Err(ImageError::InvalidManifest(
                                    "qcow2 extended L2 cluster truncated".to_string(),
                                ));
                            }
                            pwrite_all(target_raw, guest_off, &data_buf[..valid])?;
                        }
                        continue;
                    }
                    let sub_size = self.cluster_size / 32;
                    for sub in 0..32u32 {
                        let sub_guest_off = guest_off + (sub as u64) * sub_size;
                        if sub_guest_off >= self.virtual_size {
                            break;
                        }
                        let sub_len = sub_size.min(self.virtual_size - sub_guest_off) as usize;
                        let bit = 1u32 << sub;
                        if (zero_bits & bit) != 0 {
                            zero_range_in_raw(target_raw, sub_guest_off, sub_len, &zero_buf)?;
                        } else if (alloc_bits & bit) != 0 {
                            if host_off == 0 {
                                return Err(ImageError::InvalidManifest(
                                    "corrupt qcow2 extended L2 subcluster with zero host offset"
                                        .to_string(),
                                ));
                            }
                            let sub_host_off = host_off + (sub as u64) * sub_size;
                            if let Some(mem_slice) = self.source.memory_slice(sub_host_off, sub_len)
                            {
                                pwrite_all(target_raw, sub_guest_off, mem_slice)?;
                            } else {
                                if data_buf.len() < sub_len {
                                    data_buf.resize(self.cluster_size as usize, 0);
                                }
                                let n = self
                                    .source
                                    .pread_exact_or_eof(sub_host_off, &mut data_buf[..sub_len])?;
                                if n < sub_len {
                                    return Err(ImageError::InvalidManifest(
                                        "qcow2 extended L2 subcluster truncated".to_string(),
                                    ));
                                }
                                pwrite_all(target_raw, sub_guest_off, &data_buf[..sub_len])?;
                            }
                        }
                    }
                }
            }
        }
        flush_data(&mut pending_data, &mut data_buf)?;
        flush_zero(&mut pending_zero)?;
        Ok(())
    }

    fn read_compressed_cluster(
        &self,
        desc: u64,
        dst: &mut [u8],
        cbuf: &mut Vec<u8>,
    ) -> Result<()> {
        let csize_bits = self.cluster_bits - 8;
        let coff_bits = 62 - csize_bits;
        let c_off = desc & ((1u64 << coff_bits) - 1);
        let nb_csectors = ((desc >> coff_bits) & ((1u64 << csize_bits) - 1)) + 1;
        let max_avail = self.file_len.saturating_sub(c_off);
        let c_bytes_len = (nb_csectors * 512)
            .saturating_sub(c_off & 511)
            .min(max_avail) as usize;

        let comp_slice: &[u8] = if let Some(mem_slice) = self.source.memory_slice(c_off, c_bytes_len)
        {
            mem_slice
        } else {
            cbuf.resize(c_bytes_len, 0);
            let got = self.source.pread_exact_or_eof(c_off, cbuf)?;
            cbuf.truncate(got);
            &cbuf[..]
        };

        match self.compression_type {
            0 => {
                let mut dec = DeflateDecoder::new(comp_slice);
                let mut filled = 0usize;
                while filled < dst.len() {
                    let n = dec.read(&mut dst[filled..])?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                if filled < dst.len() {
                    return Err(ImageError::InvalidManifest(format!(
                        "qcow2 deflate cluster underrun ({filled} < {})",
                        dst.len()
                    )));
                }
                Ok(())
            }
            1 => {
                let mut cursor = io::Cursor::new(comp_slice);
                let mut filled = 0usize;
                while filled < dst.len() {
                    let before_pos = cursor.position();
                    let mut dec =
                        ruzstd::decoding::StreamingDecoder::new(&mut cursor).map_err(|e| {
                            ImageError::InvalidManifest(format!("qcow2 zstd cluster error: {e}"))
                        })?;
                    while filled < dst.len() {
                        let n = dec.read(&mut dst[filled..])?;
                        if n == 0 {
                            break;
                        }
                        filled += n;
                    }
                    if cursor.position() as usize >= comp_slice.len()
                        || cursor.position() == before_pos
                    {
                        break;
                    }
                }
                if filled < dst.len() {
                    return Err(ImageError::InvalidManifest(format!(
                        "qcow2 zstd cluster underrun ({filled} < {})",
                        dst.len()
                    )));
                }
                Ok(())
            }
            other => Err(ImageError::InvalidManifest(format!(
                "unsupported qcow2 compression_type {other}"
            ))),
        }
    }
}

/// Packs differences between `base_raw` and `modified_disk` (which may be either a `qcow2` overlay
/// or a Reflink/cloned `raw` disk) into a standalone `256 KiB`-cluster `qcow2 v3` compressed with
/// multithreaded `zstd` (`application/vnd.oskit.vm.disk.delta.v1.qcow2+zstd`).
///
/// **Zero-change boundary**: If `modified_disk` has the exact same virtual size and zero differing
/// `256 KiB` clusters compared to `base_raw`, returns `Ok(None)` without writing an empty blob.
pub fn pack_delta_qcow2_zstd(
    base_raw: &Path,
    modified_disk: &Path,
    out_dir: &Path,
    layer_seq: u32,
    opts: &PackOptions,
) -> Result<Option<PackedDeltaLayer>> {
    fs::create_dir_all(out_dir)?;
    let base_file = File::open(base_raw)?;
    let base_len = base_file.metadata()?.len();

    let is_qcow2 = Qcow2Reader::is_qcow2_file(modified_disk)?;
    let cluster_size = DELTA_QCOW2_CLUSTER_SIZE as usize;

    if is_qcow2 {
        let qreader = Qcow2Reader::open_with_backing(modified_disk, Some(base_raw))?;
        let virtual_size = qreader.virtual_size;
        let touched = qreader.touched_delta_clusters()?;
        let mut diffs: Vec<(u64, ClusterDeltaKind)> = Vec::with_capacity(touched.len());
        let reserve_bytes = touched
            .len()
            .saturating_mul(cluster_size)
            .min(MAX_DELTA_PACK_CACHE_BYTES);
        let mut cached_blob = Vec::with_capacity(reserve_bytes);
        let mut scratch = qreader.new_scratch();
        let mut base_buf = vec![0u8; cluster_size];
        let mut mod_buf = vec![0u8; cluster_size];
        let mut known_base_next_data: Option<u64> = Some(0);

        for dc_idx in touched {
            let offset = dc_idx * DELTA_QCOW2_CLUSTER_SIZE;
            if offset >= virtual_size {
                break;
            }
            let valid = DELTA_QCOW2_CLUSTER_SIZE.min(virtual_size - offset) as usize;
            let base_is_hole = if offset >= base_len {
                true
            } else {
                match known_base_next_data {
                    None => true,
                    Some(next_d) if next_d >= offset + valid as u64 => true,
                    Some(next_d) if next_d <= offset => {
                        let probed = seek_next_data(&base_file, offset, base_len);
                        known_base_next_data = probed;
                        probed.is_none_or(|p| p >= offset + valid as u64)
                    }
                    Some(_) => false,
                }
            };
            if base_is_hole {
                base_buf[..valid].fill(0);
                mod_buf[..valid].fill(0);
            } else {
                read_base_cluster_padded(&base_file, base_len, offset, &mut base_buf[..valid])?;
                mod_buf[..valid].copy_from_slice(&base_buf[..valid]);
            }
            qreader.overlay_onto_buffer(offset, &mut mod_buf[..valid], &mut scratch)?;

            if mod_buf[..valid] == base_buf[..valid] {
                continue;
            }
            if is_all_zero(&mod_buf[..valid]) {
                diffs.push((dc_idx, ClusterDeltaKind::Zeroed));
            } else {
                diffs.push((dc_idx, ClusterDeltaKind::Data));
                if cached_blob.len() + cluster_size <= MAX_DELTA_PACK_CACHE_BYTES {
                    if valid < cluster_size {
                        mod_buf[valid..].fill(0);
                    }
                    cached_blob.extend_from_slice(&mod_buf);
                }
            }
        }

        if diffs.is_empty() && virtual_size == base_len {
            return Ok(None);
        }

        stream_standalone_delta_qcow2_zstd(
            virtual_size,
            &diffs,
            &cached_blob,
            out_dir,
            layer_seq,
            opts,
            |dc_idx, cluster_out| {
                cluster_out.fill(0);
                let offset = dc_idx * DELTA_QCOW2_CLUSTER_SIZE;
                let valid = DELTA_QCOW2_CLUSTER_SIZE.min(virtual_size - offset) as usize;
                read_base_cluster_padded(&base_file, base_len, offset, &mut cluster_out[..valid])?;
                qreader.overlay_onto_buffer(offset, &mut cluster_out[..valid], &mut scratch)
            },
        )
        .map(Some)
    } else {
        let mod_file = File::open(modified_disk)?;
        let virtual_size = mod_file.metadata()?.len();
        let total_clusters = if virtual_size == 0 {
            0
        } else {
            virtual_size.div_ceil(DELTA_QCOW2_CLUSTER_SIZE)
        };

        // Pre-skip sparse holes shared by both base_raw and modified_disk via SEEK_DATA.
        let mut candidates = Vec::new();
        let mut idx = 0u64;
        while idx < total_clusters {
            let c_start = idx * DELTA_QCOW2_CLUSTER_SIZE;
            let c_end = (c_start + DELTA_QCOW2_CLUSTER_SIZE).min(virtual_size);
            let next_base = if c_start < base_len {
                seek_next_data(&base_file, c_start, base_len)
            } else {
                None
            };
            let next_mod = seek_next_data(&mod_file, c_start, virtual_size);
            match (next_base, next_mod) {
                (None, None) => break,
                (a, b) => {
                    let earliest = match (a, b) {
                        (Some(x), Some(y)) => x.min(y),
                        (Some(x), None) => x,
                        (None, Some(y)) => y,
                        (None, None) => unreachable!(),
                    };
                    if earliest >= c_end {
                        idx = (earliest / DELTA_QCOW2_CLUSTER_SIZE).min(total_clusters);
                        continue;
                    }
                }
            }
            candidates.push(idx);
            idx += 1;
        }

        type DiffBatch = (Vec<(u64, ClusterDeltaKind)>, Vec<u8>, bool);
        type MergedDiffs = (Vec<(u64, ClusterDeltaKind)>, Vec<u8>);
        let (diffs, cached_blob): MergedDiffs = if candidates.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            let workers = (opts.threads as usize).clamp(1, 8).min(candidates.len());
            let batch_size = candidates.len().div_ceil(workers);
            let per_worker_cache = (MAX_DELTA_PACK_CACHE_BYTES / workers).max(cluster_size);
            std::thread::scope(|scope| -> Result<MergedDiffs> {
                let mut handles = Vec::new();
                for batch in candidates.chunks(batch_size) {
                    let bf = &base_file;
                    let mf = &mod_file;
                    handles.push(scope.spawn(move || -> Result<DiffBatch> {
                        let mut local_diffs = Vec::new();
                        let mut local_blob = Vec::new();
                        let mut all_cached = true;
                        let mut b_buf = vec![0u8; cluster_size];
                        let mut m_buf = vec![0u8; cluster_size];
                        for &dc_idx in batch {
                            let offset = dc_idx * DELTA_QCOW2_CLUSTER_SIZE;
                            let valid = DELTA_QCOW2_CLUSTER_SIZE
                                .min(virtual_size - offset)
                                as usize;
                            read_base_cluster_padded(bf, base_len, offset, &mut b_buf[..valid])?;
                            m_buf[..valid].fill(0);
                            let n = pread_exact_or_eof(mf, offset, &mut m_buf[..valid])?;
                            if n < valid {
                                return Err(ImageError::Io(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "unexpected EOF reading modified raw disk",
                                )));
                            }
                            if m_buf[..valid] == b_buf[..valid] {
                                continue;
                            }
                            if is_all_zero(&m_buf[..valid]) {
                                local_diffs.push((dc_idx, ClusterDeltaKind::Zeroed));
                            } else {
                                local_diffs.push((dc_idx, ClusterDeltaKind::Data));
                                if all_cached && local_blob.len() + cluster_size <= per_worker_cache
                                {
                                    if valid < cluster_size {
                                        m_buf[valid..].fill(0);
                                    }
                                    local_blob.extend_from_slice(&m_buf);
                                } else {
                                    all_cached = false;
                                }
                            }
                        }
                        Ok((local_diffs, local_blob, all_cached))
                    }));
                }
                let mut merged_diffs = Vec::new();
                let mut merged_blob = Vec::new();
                let mut prefix_complete = true;
                for h in handles {
                    let (ld, lb, ok) = h.join().expect("delta compare worker panicked")?;
                    merged_diffs.extend(ld);
                    if prefix_complete {
                        if merged_blob.len() + lb.len() <= MAX_DELTA_PACK_CACHE_BYTES {
                            merged_blob.extend_from_slice(&lb);
                            if !ok {
                                prefix_complete = false;
                            }
                        } else {
                            prefix_complete = false;
                        }
                    }
                }
                Ok((merged_diffs, merged_blob))
            })?
        };

        if diffs.is_empty() && virtual_size == base_len {
            return Ok(None);
        }

        stream_standalone_delta_qcow2_zstd(
            virtual_size,
            &diffs,
            &cached_blob,
            out_dir,
            layer_seq,
            opts,
            |dc_idx, cluster_out| {
                cluster_out.fill(0);
                let offset = dc_idx * DELTA_QCOW2_CLUSTER_SIZE;
                let valid = DELTA_QCOW2_CLUSTER_SIZE.min(virtual_size - offset) as usize;
                let n = pread_exact_or_eof(&mod_file, offset, &mut cluster_out[..valid])?;
                if n < valid {
                    return Err(ImageError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF reading modified raw cluster",
                    )));
                }
                Ok(())
            },
        )
        .map(Some)
    }
}

fn stream_standalone_delta_qcow2_zstd<F>(
    virtual_size: u64,
    diffs: &[(u64, ClusterDeltaKind)],
    cached_blob: &[u8],
    out_dir: &Path,
    layer_seq: u32,
    opts: &PackOptions,
    mut fill_data_cluster: F,
) -> Result<PackedDeltaLayer>
where
    F: FnMut(u64, &mut [u8]) -> Result<()>,
{
    let cluster_size = DELTA_QCOW2_CLUSTER_SIZE;
    let l2_entries_per_cluster = cluster_size / 8; // 32768 standard 8-byte L2 entries (8 GiB per L1 slot)
    let l1_coverage = l2_entries_per_cluster * cluster_size;
    let l1_size = if virtual_size == 0 {
        0u32
    } else {
        virtual_size.div_ceil(l1_coverage) as u32
    };
    let l1_clusters = if l1_size == 0 {
        1u64
    } else {
        (u64::from(l1_size) * 8).div_ceil(cluster_size)
    };

    let mut active_l1: BTreeMap<usize, Vec<(usize, ClusterDeltaKind)>> = BTreeMap::new();
    let mut zeroed_clusters = 0u64;
    let mut data_clusters = 0u64;
    for &(dc_idx, kind) in diffs {
        match kind {
            ClusterDeltaKind::Zeroed => zeroed_clusters += 1,
            ClusterDeltaKind::Data => data_clusters += 1,
        }
        let l1_idx = (dc_idx / l2_entries_per_cluster) as usize;
        let l2_idx = (dc_idx % l2_entries_per_cluster) as usize;
        active_l1.entry(l1_idx).or_default().push((l2_idx, kind));
    }

    let num_l2_clusters = active_l1.len() as u64;
    let l1_start = 1u64;
    let l2_start = l1_start + l1_clusters;
    let reftable_start = l2_start + num_l2_clusters;

    let entries_per_refblock = cluster_size / 2; // 131072 u16 refcounts
    let entries_per_reftable = cluster_size / 8; // 32768 u64 offsets
    let mut reftable_clusters = 1u64;
    let mut refblock_clusters = 1u64;
    loop {
        let total = reftable_start + reftable_clusters + refblock_clusters + data_clusters;
        let need_refblocks = total.div_ceil(entries_per_refblock).max(1);
        let need_reftable = need_refblocks.div_ceil(entries_per_reftable).max(1);
        if need_refblocks == refblock_clusters && need_reftable == reftable_clusters {
            break;
        }
        refblock_clusters = need_refblocks;
        reftable_clusters = need_reftable;
    }

    let refblock_start = reftable_start + reftable_clusters;
    let data_start = refblock_start + refblock_clusters;
    let total_clusters = data_start + data_clusters;
    let uncompressed_qcow2_size = total_clusters * cluster_size;

    let tmp_path = out_dir.join(format!(
        ".delta-pack-{}-{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));

    let write_res = (|| -> Result<(String, u64)> {
        let out_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        let mut hash_writer = HashingWriter::new(BufWriter::with_capacity(
            DELTA_PACK_OUT_BUF_BYTES,
            out_file,
        ));
        let mut encoder = zstd::stream::write::Encoder::new(&mut hash_writer, opts.zstd_level)?;
        let threads = opts.threads.clamp(1, 16);
        if threads > 1 {
            let _ = encoder.multithread(threads);
        }

        // 1. Cluster 0: standalone qcow2 v3 header (no host backing_file path!).
        let mut meta_cluster = vec![0u8; cluster_size as usize];
        meta_cluster[0..4].copy_from_slice(QCOW2_MAGIC);
        meta_cluster[4..8].copy_from_slice(&QCOW2_VERSION_3.to_be_bytes());
        meta_cluster[8..16].copy_from_slice(&0u64.to_be_bytes()); // backing_file_offset = 0
        meta_cluster[16..20].copy_from_slice(&0u32.to_be_bytes()); // backing_file_size = 0
        meta_cluster[20..24].copy_from_slice(&DELTA_QCOW2_CLUSTER_BITS.to_be_bytes());
        meta_cluster[24..32].copy_from_slice(&virtual_size.to_be_bytes());
        meta_cluster[32..36].copy_from_slice(&0u32.to_be_bytes()); // crypt_method = none
        meta_cluster[36..40].copy_from_slice(&l1_size.to_be_bytes());
        meta_cluster[40..48].copy_from_slice(&(l1_start * cluster_size).to_be_bytes());
        meta_cluster[48..56].copy_from_slice(&(reftable_start * cluster_size).to_be_bytes());
        meta_cluster[56..60].copy_from_slice(&(reftable_clusters as u32).to_be_bytes());
        meta_cluster[60..64].copy_from_slice(&0u32.to_be_bytes()); // nb_snapshots = 0
        meta_cluster[64..72].copy_from_slice(&0u64.to_be_bytes()); // snapshots_offset = 0
        meta_cluster[72..80].copy_from_slice(&0u64.to_be_bytes()); // incompatible_features = 0
        meta_cluster[80..88].copy_from_slice(&0u64.to_be_bytes()); // compatible_features = 0
        meta_cluster[88..96].copy_from_slice(&0u64.to_be_bytes()); // autoclear_features = 0
        meta_cluster[96..100].copy_from_slice(&QCOW2_REFCOUNT_ORDER_16BIT.to_be_bytes());
        meta_cluster[100..104].copy_from_slice(&QCOW2_HEADER_LEN_V3.to_be_bytes());
        encoder.write_all(&meta_cluster)?;

        // 2. L1 table clusters.
        if l1_clusters == 1 {
            meta_cluster.fill(0);
            for (slot_ord, (&l1_idx, _)) in active_l1.iter().enumerate() {
                let l2_cluster = l2_start + (slot_ord as u64);
                let l1_entry = QCOW2_OFLAG_COPIED | (l2_cluster * cluster_size);
                let off = l1_idx * 8;
                meta_cluster[off..off + 8].copy_from_slice(&l1_entry.to_be_bytes());
            }
            encoder.write_all(&meta_cluster)?;
        } else {
            let mut l1_buf = vec![0u8; (l1_clusters * cluster_size) as usize];
            for (slot_ord, (&l1_idx, _)) in active_l1.iter().enumerate() {
                let l2_cluster = l2_start + (slot_ord as u64);
                let l1_entry = QCOW2_OFLAG_COPIED | (l2_cluster * cluster_size);
                let off = l1_idx * 8;
                l1_buf[off..off + 8].copy_from_slice(&l1_entry.to_be_bytes());
            }
            encoder.write_all(&l1_buf)?;
        }

        // 3. Active L2 table clusters.
        let mut next_data_cluster = data_start;
        for entries in active_l1.values() {
            meta_cluster.fill(0);
            for &(l2_idx, kind) in entries {
                let l2_entry = match kind {
                    ClusterDeltaKind::Zeroed => QCOW2_OFLAG_ZERO,
                    ClusterDeltaKind::Data => {
                        let c = next_data_cluster;
                        next_data_cluster += 1;
                        QCOW2_OFLAG_COPIED | (c * cluster_size)
                    }
                };
                let off = l2_idx * 8;
                meta_cluster[off..off + 8].copy_from_slice(&l2_entry.to_be_bytes());
            }
            encoder.write_all(&meta_cluster)?;
        }
        debug_assert_eq!(next_data_cluster, total_clusters);

        // 4. Refcount table clusters.
        if reftable_clusters == 1 {
            meta_cluster.fill(0);
            for rb_idx in 0..refblock_clusters {
                let rb_off = (refblock_start + rb_idx) * cluster_size;
                let off = (rb_idx as usize) * 8;
                meta_cluster[off..off + 8].copy_from_slice(&rb_off.to_be_bytes());
            }
            encoder.write_all(&meta_cluster)?;
        } else {
            let mut reftable_buf = vec![0u8; (reftable_clusters * cluster_size) as usize];
            for rb_idx in 0..refblock_clusters {
                let rb_off = (refblock_start + rb_idx) * cluster_size;
                let off = (rb_idx as usize) * 8;
                reftable_buf[off..off + 8].copy_from_slice(&rb_off.to_be_bytes());
            }
            encoder.write_all(&reftable_buf)?;
        }

        // 5. Refcount block clusters (mark 0..total_clusters as refcount = 1).
        let mut remaining_refs = total_clusters;
        for _ in 0..refblock_clusters {
            meta_cluster.fill(0);
            let count = remaining_refs.min(entries_per_refblock) as usize;
            for i in 0..count {
                meta_cluster[i * 2..i * 2 + 2].copy_from_slice(&1u16.to_be_bytes());
            }
            remaining_refs = remaining_refs.saturating_sub(count as u64);
            encoder.write_all(&meta_cluster)?;
        }

        // 6. Data clusters in ascending guest cluster order.
        let cached_cluster_count = cached_blob.len() / (cluster_size as usize);
        let cached_bytes = cached_cluster_count * (cluster_size as usize);
        if cached_bytes > 0 {
            encoder.write_all(&cached_blob[..cached_bytes])?;
        }
        let mut data_ord = 0usize;
        for &(dc_idx, kind) in diffs {
            if kind == ClusterDeltaKind::Data {
                if data_ord >= cached_cluster_count {
                    fill_data_cluster(dc_idx, &mut meta_cluster)?;
                    encoder.write_all(&meta_cluster)?;
                }
                data_ord += 1;
            }
        }

        encoder.finish()?;
        Ok(hash_writer.finalize()?)
    })();

    let (digest, compressed_size) = match write_res {
        Ok(v) => v,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    let hex_part = digest
        .split_once(':')
        .map(|(_, h)| h)
        .unwrap_or(digest.as_str());
    let final_path = out_dir.join(hex_part);
    if final_path.exists() {
        let _ = fs::remove_file(&tmp_path);
    } else if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    Ok(PackedDeltaLayer {
        seq: layer_seq,
        disk_virtual_size: virtual_size,
        changed_clusters: zeroed_clusters + data_clusters,
        zeroed_clusters,
        data_clusters,
        uncompressed_qcow2_size,
        compressed_size,
        digest,
        blob_path: final_path,
    })
}

fn decompress_delta_qcow2_bounded(
    delta_zstd_path: &Path,
    dest_qcow2: &Path,
    max_uncompressed_bytes: u64,
) -> Result<()> {
    let input = BufReader::with_capacity(256 * 1024, File::open(delta_zstd_path)?);
    let mut decoder = zstd::stream::read::Decoder::new(input)?;
    let out_file = File::create(dest_qcow2)?;
    let mut out = BufWriter::with_capacity(DELTA_DECOMPRESS_BUF_BYTES, out_file);
    let mut buf = vec![0u8; DELTA_DECOMPRESS_BUF_BYTES];
    let mut copied = 0u64;
    loop {
        let n = decoder.read(&mut buf)?;
        if n == 0 {
            break;
        }
        copied = copied.saturating_add(n as u64);
        if copied > max_uncompressed_bytes {
            return Err(ImageError::InvalidManifest(format!(
                "qcow2+zstd delta exceeds maximum decompressed size ({max_uncompressed_bytes} bytes)"
            )));
        }
        out.write_all(&buf[..n])?;
    }
    out.flush()?;
    Ok(())
}

/// Decompresses a `qcow2+zstd` delta blob directly into memory when its decompressed size fits
/// within `MAX_INMEM_DELTA_QCOW2_BYTES` (64 MiB), automatically spilling to `spill_path` with a
/// `1 MiB` buffered writer for larger blobs while strictly enforcing `max_uncompressed_bytes`.
fn decompress_delta_qcow2_to_source(
    delta_zstd_path: &Path,
    spill_path: &Path,
    max_uncompressed_bytes: u64,
) -> Result<(Qcow2DataSource, u64, bool)> {
    let raw_file = File::open(delta_zstd_path)?;
    let comp_len = raw_file.metadata().map(|m| m.len()).unwrap_or(0);
    let input = BufReader::with_capacity(256 * 1024, raw_file);
    let mut decoder = zstd::stream::read::Decoder::new(input)?;
    let inmem_cap = (MAX_INMEM_DELTA_QCOW2_BYTES as u64).min(max_uncompressed_bytes) as usize;
    let initial_cap = comp_len
        .saturating_mul(2)
        .saturating_add(DELTA_QCOW2_CLUSTER_SIZE * 8)
        .min(inmem_cap as u64) as usize;
    let mut mem_buf = Vec::with_capacity(initial_cap);
    let mut spill_writer: Option<BufWriter<File>> = None;
    let mut io_buf: Option<Vec<u8>> = None;
    let mut total = 0u64;

    let res = (|| -> Result<()> {
        loop {
            if let Some(ref mut writer) = spill_writer {
                let buf = io_buf.get_or_insert_with(|| vec![0u8; DELTA_DECOMPRESS_BUF_BYTES]);
                let n = decoder.read(buf)?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                if total > max_uncompressed_bytes {
                    return Err(ImageError::InvalidManifest(format!(
                        "qcow2+zstd delta exceeds maximum decompressed size ({max_uncompressed_bytes} bytes)"
                    )));
                }
                writer.write_all(&buf[..n])?;
            } else {
                let rem_inmem = inmem_cap.saturating_sub(mem_buf.len());
                if rem_inmem > 0 {
                    let step = rem_inmem.min(DELTA_DECOMPRESS_BUF_BYTES);
                    let old_len = mem_buf.len();
                    mem_buf.resize(old_len + step, 0);
                    let n = decoder.read(&mut mem_buf[old_len..old_len + step])?;
                    mem_buf.truncate(old_len + n);
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if total > max_uncompressed_bytes {
                        return Err(ImageError::InvalidManifest(format!(
                            "qcow2+zstd delta exceeds maximum decompressed size ({max_uncompressed_bytes} bytes)"
                        )));
                    }
                } else {
                    let buf = io_buf.get_or_insert_with(|| vec![0u8; DELTA_DECOMPRESS_BUF_BYTES]);
                    let n = decoder.read(buf)?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if total > max_uncompressed_bytes {
                        return Err(ImageError::InvalidManifest(format!(
                            "qcow2+zstd delta exceeds maximum decompressed size ({max_uncompressed_bytes} bytes)"
                        )));
                    }
                    let file = OpenOptions::new()
                        .create(true)
                        .truncate(true)
                        .read(true)
                        .write(true)
                        .open(spill_path)?;
                    let mut writer = BufWriter::with_capacity(DELTA_DECOMPRESS_BUF_BYTES, file);
                    if !mem_buf.is_empty() {
                        writer.write_all(&mem_buf)?;
                        mem_buf.clear();
                        mem_buf.shrink_to_fit();
                    }
                    writer.write_all(&buf[..n])?;
                    spill_writer = Some(writer);
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = res {
        if spill_writer.take().is_some() {
            let _ = fs::remove_file(spill_path);
        }
        return Err(err);
    }

    if let Some(mut writer) = spill_writer {
        if let Err(err) = writer.flush() {
            drop(writer);
            let _ = fs::remove_file(spill_path);
            return Err(err.into());
        }
        match writer.into_inner() {
            Ok(file) => Ok((Qcow2DataSource::File(file), total, true)),
            Err(err) => {
                let _ = fs::remove_file(spill_path);
                Err(err.into_error().into())
            }
        }
    } else {
        Ok((Qcow2DataSource::Memory(mem_buf), total, false))
    }
}

/// Applies a `qcow2+zstd` delta blob in place onto an already-writable `target_raw` disk image,
/// optionally controlling whether `target_raw` is fsynced on completion.
pub fn apply_qcow2_delta_in_place_opts(
    target_raw: &Path,
    delta_zstd_path: &Path,
    sync: bool,
) -> Result<()> {
    let parent = target_raw
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let token = format!("{}-{}", std::process::id(), uuid::Uuid::new_v4());
    let tmp_qcow2 = parent.join(format!(".delta-inplace-{token}.qcow2"));
    let mut spilled = false;
    let outcome = (|| -> Result<()> {
        let (source, file_len, did_spill) = decompress_delta_qcow2_to_source(
            delta_zstd_path,
            &tmp_qcow2,
            MAX_DELTA_QCOW2_UNCOMPRESSED_BYTES,
        )?;
        spilled = did_spill;
        let target_file = OpenOptions::new().read(true).write(true).open(target_raw)?;
        let reader = Qcow2Reader::open_source_ignore_backing(source, file_len)?;
        reader.apply_in_place(&target_file)?;
        if sync {
            target_file.sync_all()?;
        }
        Ok(())
    })();
    if spilled {
        let _ = fs::remove_file(&tmp_qcow2);
    }
    outcome
}

/// Applies a `qcow2+zstd` delta blob in place onto an already-writable `target_raw` disk image
/// and flushes changes to durable storage (`sync = true`).
pub fn apply_qcow2_delta_in_place(target_raw: &Path, delta_zstd_path: &Path) -> Result<()> {
    apply_qcow2_delta_in_place_opts(target_raw, delta_zstd_path, true)
}

/// Decompresses a standalone `qcow2+zstd` delta layer into a read-only (`0444`) `base.qcow2`
/// whose `backing_file` header points directly to `parent_base_raw` (`backing_format = raw`).
pub fn materialize_delta_qcow2_backed(
    parent_base_raw: &Path,
    delta_zstd_path: &Path,
    output_qcow2: &Path,
    seal_readonly: bool,
) -> Result<()> {
    let parent = output_qcow2
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let token = format!("{}-{}", std::process::id(), uuid::Uuid::new_v4());
    let tmp_qcow2 = parent.join(format!(".delta-backed-{token}.qcow2.tmp"));

    let outcome = (|| -> Result<()> {
        decompress_delta_qcow2_bounded(
            delta_zstd_path,
            &tmp_qcow2,
            MAX_DELTA_QCOW2_UNCOMPRESSED_BYTES,
        )?;
        // Validate qcow2 structure before rewriting its backing header.
        let _ = Qcow2Reader::open_ignore_backing(&tmp_qcow2)?;
        oskit_store::rewrite_qcow2_backing_file(
            &tmp_qcow2,
            parent_base_raw,
            oskit_store::DiskFormat::Raw,
        )
        .map_err(|e| ImageError::InvalidManifest(format!("failed setting qcow2 backing file: {e}")))?;

        if seal_readonly {
            seal_file_readonly(&tmp_qcow2)?;
        }
        if output_qcow2.exists() {
            let _ = make_file_writable(output_qcow2);
        }
        fs::rename(&tmp_qcow2, output_qcow2)?;
        Ok(())
    })();

    if outcome.is_err() {
        let _ = make_file_writable(&tmp_qcow2);
        let _ = fs::remove_file(&tmp_qcow2);
    }
    outcome
}

/// Outcome of materializing a derived image's local disk from a parent `base.raw`.
#[derive(Debug, Clone)]
pub(crate) struct MaterializedDeltaDisk {
    pub path: PathBuf,
    pub format: &'static str,
    pub backed_by_parent: bool,
}

/// Materializes a derived image's local disk under `img_dir` from a parent read-only `base.raw`:
/// 1. When `allow_reflink` is `true`, attempts cross-platform 0ms Reflink cloning (`FICLONE` /
///    `clonefile` / Windows ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE`) into `base.raw` and applies
///    the optional delta layer in place.
/// 2. When Reflink is unsupported (e.g. ext4/NTFS):
///    - `flatten == false`: materializes a space-saving read-only `base.qcow2` whose `backing_file`
///      points to `parent_base_raw` (`backed_by_parent = true`).
///    - `flatten == true`: sparse-copies `parent_base_raw` and applies the delta layer into a
///      standalone flat read-only `base.raw` (`backed_by_parent = false`).
pub(crate) fn materialize_delta_disk_from_parent(
    parent_base_raw: &Path,
    delta_zstd_path: Option<&Path>,
    img_dir: &Path,
    virtual_size: u64,
    seal_readonly: bool,
    flatten: bool,
    allow_reflink: bool,
) -> Result<MaterializedDeltaDisk> {
    fs::create_dir_all(img_dir)?;
    let dest_raw = img_dir.join("base.raw");
    let dest_qcow2 = img_dir.join("base.qcow2");
    let token = format!("{}-{}", std::process::id(), uuid::Uuid::new_v4());

    if allow_reflink {
        let tmp_raw = img_dir.join(format!(".reflink-{token}.raw.tmp"));
        match try_clone_raw_reflink(parent_base_raw, &tmp_raw) {
            Ok(true) => {
                let res = (|| -> Result<()> {
                    if let Some(delta) = delta_zstd_path {
                        apply_qcow2_delta_in_place(&tmp_raw, delta)?;
                    }
                    if seal_readonly {
                        seal_file_readonly(&tmp_raw)?;
                    }
                    if dest_raw.exists() {
                        let _ = make_file_writable(&dest_raw);
                    }
                    fs::rename(&tmp_raw, &dest_raw)?;
                    if dest_qcow2.exists() {
                        let _ = make_file_writable(&dest_qcow2);
                        let _ = fs::remove_file(&dest_qcow2);
                    }
                    Ok(())
                })();
                if res.is_err() {
                    let _ = make_file_writable(&tmp_raw);
                    let _ = fs::remove_file(&tmp_raw);
                }
                res?;
                return Ok(MaterializedDeltaDisk {
                    path: dest_raw,
                    format: "raw",
                    backed_by_parent: false,
                });
            }
            Ok(false) => {
                let _ = fs::remove_file(&tmp_raw);
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_raw);
                return Err(err);
            }
        }
    }

    // No Reflink available (ext4 / NTFS / simulated no-Reflink).
    if !flatten {
        if let Some(delta) = delta_zstd_path {
            materialize_delta_qcow2_backed(parent_base_raw, delta, &dest_qcow2, seal_readonly)?;
        } else {
            let tmp_qcow2 = img_dir.join(format!(".empty-backed-{token}.qcow2.tmp"));
            let res = (|| -> Result<()> {
                oskit_store::create_qcow2_overlay_with_format(
                    parent_base_raw,
                    oskit_store::DiskFormat::Raw,
                    &tmp_qcow2,
                    Some(virtual_size),
                )
                .map_err(|e| {
                    ImageError::InvalidManifest(format!("failed creating backed base.qcow2: {e}"))
                })?;
                if seal_readonly {
                    seal_file_readonly(&tmp_qcow2)?;
                }
                if dest_qcow2.exists() {
                    let _ = make_file_writable(&dest_qcow2);
                }
                fs::rename(&tmp_qcow2, &dest_qcow2)?;
                Ok(())
            })();
            if res.is_err() {
                let _ = make_file_writable(&tmp_qcow2);
                let _ = fs::remove_file(&tmp_qcow2);
            }
            res?;
        }
        if dest_raw.exists() {
            let _ = make_file_writable(&dest_raw);
            let _ = fs::remove_file(&dest_raw);
        }
        return Ok(MaterializedDeltaDisk {
            path: dest_qcow2,
            format: "qcow2",
            backed_by_parent: true,
        });
    }

    // Explicit `--flatten` on non-Reflink filesystem: sparse copy + apply delta into flat base.raw.
    let tmp_raw = img_dir.join(format!(".flatten-{token}.raw.tmp"));
    let res = (|| -> Result<()> {
        copy_sparse_raw(parent_base_raw, &tmp_raw, false)?;
        if let Some(delta) = delta_zstd_path {
            apply_qcow2_delta_in_place(&tmp_raw, delta)?;
        }
        if seal_readonly {
            seal_file_readonly(&tmp_raw)?;
        }
        if dest_raw.exists() {
            let _ = make_file_writable(&dest_raw);
        }
        fs::rename(&tmp_raw, &dest_raw)?;
        if dest_qcow2.exists() {
            let _ = make_file_writable(&dest_qcow2);
            let _ = fs::remove_file(&dest_qcow2);
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = make_file_writable(&tmp_raw);
        let _ = fs::remove_file(&tmp_raw);
    }
    res?;
    Ok(MaterializedDeltaDisk {
        path: dest_raw,
        format: "raw",
        backed_by_parent: false,
    })
}

/// Pure-Rust `qcow2+zstd` delta merger: clones `base_raw` via OS CoW Reflink (falling back to
/// sparse hole-preserving copy), decompresses `delta_zstd_path`, and applies every allocated or
/// zeroed cluster/subcluster directly onto `output_raw` via positional `pwrite` / hole-punching
/// with **zero dependency on external `qemu-img`**.
pub fn apply_qcow2_delta_to_raw(
    base_raw: &Path,
    delta_zstd_path: &Path,
    output_raw: &Path,
    seal_readonly: bool,
) -> Result<()> {
    apply_qcow2_delta_to_raw_with_limit(
        base_raw,
        delta_zstd_path,
        output_raw,
        seal_readonly,
        MAX_DELTA_QCOW2_UNCOMPRESSED_BYTES,
    )
}

fn apply_qcow2_delta_to_raw_with_limit(
    base_raw: &Path,
    delta_zstd_path: &Path,
    output_raw: &Path,
    seal_readonly: bool,
    max_uncompressed_bytes: u64,
) -> Result<()> {
    let parent = output_raw
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let token = format!("{}-{}", std::process::id(), uuid::Uuid::new_v4());
    let tmp_qcow2 = parent.join(format!(".delta-{token}.qcow2"));
    let tmp_raw = parent.join(format!(".merged-{token}.raw.tmp"));
    let mut spilled = false;

    let outcome = (|| -> Result<()> {
        let (source, file_len, did_spill) = decompress_delta_qcow2_to_source(
            delta_zstd_path,
            &tmp_qcow2,
            max_uncompressed_bytes,
        )?;
        spilled = did_spill;

        clone_raw_cow_or_sparse(base_raw, &tmp_raw)?;
        let target_file = OpenOptions::new().read(true).write(true).open(&tmp_raw)?;
        let reader = Qcow2Reader::open_source_ignore_backing(source, file_len)?;
        reader.apply_in_place(&target_file)?;
        target_file.sync_all()?;
        drop(target_file);

        if seal_readonly {
            seal_file_readonly(&tmp_raw)?;
        }
        if output_raw.exists() {
            let _ = make_file_writable(output_raw);
        }
        fs::rename(&tmp_raw, output_raw)?;
        Ok(())
    })();

    if spilled {
        let _ = fs::remove_file(&tmp_qcow2);
    }
    if outcome.is_err() {
        let _ = make_file_writable(&tmp_raw);
        let _ = fs::remove_file(&tmp_raw);
    }
    outcome
}

/// Alias of [`apply_qcow2_delta_to_raw`] matching symmetric `pack_delta_qcow2_zstd` /
/// `apply_delta_qcow2_zstd` naming.
pub fn apply_delta_qcow2_zstd(
    base_raw: &Path,
    delta_zstd_path: &Path,
    output_raw: &Path,
    seal_readonly: bool,
) -> Result<()> {
    apply_qcow2_delta_to_raw(base_raw, delta_zstd_path, output_raw, seal_readonly)
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use std::io::{Seek, SeekFrom};

    fn test_dir(tag: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/test-image")
            .join(format!("{tag}-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_minimal_qcow2_with_cluster(
        path: &Path,
        backing: Option<&Path>,
        virtual_size: u64,
        cluster_idx: u64,
        fill_byte: u8,
    ) {
        let cluster_bits = 18u32; // 256 KiB
        let cluster_size = 1u64 << cluster_bits;
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .unwrap();
        // Layout: c0=header, c1=L1, c2=L2, c3=data
        f.set_len(4 * cluster_size).unwrap();

        let mut hdr = vec![0u8; cluster_size as usize];
        hdr[0..4].copy_from_slice(QCOW2_MAGIC);
        hdr[4..8].copy_from_slice(&QCOW2_VERSION_3.to_be_bytes());
        if let Some(b) = backing {
            let bbytes = b.to_string_lossy().into_owned().into_bytes();
            let boff = 128u64;
            hdr[8..16].copy_from_slice(&boff.to_be_bytes());
            hdr[16..20].copy_from_slice(&(bbytes.len() as u32).to_be_bytes());
            hdr[boff as usize..boff as usize + bbytes.len()].copy_from_slice(&bbytes);
        }
        hdr[20..24].copy_from_slice(&cluster_bits.to_be_bytes());
        hdr[24..32].copy_from_slice(&virtual_size.to_be_bytes());
        hdr[36..40].copy_from_slice(&1u32.to_be_bytes()); // l1_size = 1
        hdr[40..48].copy_from_slice(&cluster_size.to_be_bytes()); // l1_table_offset = c1
        hdr[96..100].copy_from_slice(&QCOW2_REFCOUNT_ORDER_16BIT.to_be_bytes());
        hdr[100..104].copy_from_slice(&QCOW2_HEADER_LEN_V3.to_be_bytes());
        f.write_all(&hdr).unwrap();

        // L1[0] -> c2
        f.seek(SeekFrom::Start(cluster_size)).unwrap();
        f.write_all(&(QCOW2_OFLAG_COPIED | (2 * cluster_size)).to_be_bytes())
            .unwrap();

        // L2[cluster_idx] -> c3
        f.seek(SeekFrom::Start(2 * cluster_size + cluster_idx * 8))
            .unwrap();
        f.write_all(&(QCOW2_OFLAG_COPIED | (3 * cluster_size)).to_be_bytes())
            .unwrap();

        // c3 data
        f.seek(SeekFrom::Start(3 * cluster_size)).unwrap();
        f.write_all(&vec![fill_byte; cluster_size as usize]).unwrap();
        f.sync_all().unwrap();
    }

    #[test]
    fn multilayer_qcow2_backing_chain_preserves_intermediate_layer_data() {
        let dir = test_dir("qcow2-multilayer");
        let base_raw = dir.join("base.raw");
        let mid_qcow2 = dir.join("mid.qcow2");
        let top_qcow2 = dir.join("top.qcow2");
        let out_dir = dir.join("blobs");
        let merged_raw = dir.join("merged.raw");

        let csz = DELTA_QCOW2_CLUSTER_SIZE;
        let vsize = 3 * csz;
        {
            let mut bf = File::create(&base_raw).unwrap();
            bf.write_all(&vec![0x11u8; csz as usize]).unwrap();
            bf.write_all(&vec![0x22u8; csz as usize]).unwrap();
            bf.write_all(&vec![0x33u8; csz as usize]).unwrap();
            bf.sync_all().unwrap();
        }
        // mid modifies cluster 0 to 0xAA; top modifies cluster 1 to 0xBB; cluster 2 stays 0x33.
        write_minimal_qcow2_with_cluster(&mid_qcow2, Some(&base_raw), vsize, 0, 0xAA);
        write_minimal_qcow2_with_cluster(&top_qcow2, Some(&mid_qcow2), vsize, 1, 0xBB);

        let packed = pack_delta_qcow2_zstd(&base_raw, &top_qcow2, &out_dir, 1, &PackOptions::default())
            .unwrap()
            .expect("expected non-empty delta");
        assert_eq!(packed.data_clusters, 2, "must capture both mid and top clusters");

        apply_qcow2_delta_to_raw(&base_raw, &packed.blob_path, &merged_raw, false).unwrap();
        let merged = fs::read(&merged_raw).unwrap();
        assert!(merged[0..csz as usize].iter().all(|&b| b == 0xAA));
        assert!(merged[csz as usize..(2 * csz) as usize].iter().all(|&b| b == 0xBB));
        assert!(merged[(2 * csz) as usize..(3 * csz) as usize].iter().all(|&b| b == 0x33));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn qcow2_delta_rejects_backing_cycle_huge_l1_and_zstd_bomb() {
        let dir = test_dir("qcow2-delta-sec");

        // 1. Backing cycle a.qcow2 -> b.qcow2 -> a.qcow2 must be rejected.
        let a = dir.join("a.qcow2");
        let b = dir.join("b.qcow2");
        write_minimal_qcow2_with_cluster(&a, Some(&b), DELTA_QCOW2_CLUSTER_SIZE, 0, 0x11);
        write_minimal_qcow2_with_cluster(&b, Some(&a), DELTA_QCOW2_CLUSTER_SIZE, 0, 0x22);
        let cycle_err = Qcow2Reader::open_with_backing(&a, None);
        assert!(cycle_err.is_err(), "backing cycle must be rejected");

        // 2. Huge l1_size header must be rejected without allocating.
        let bad_l1 = dir.join("huge-l1.qcow2");
        let mut hdr = vec![0u8; 4096];
        hdr[0..4].copy_from_slice(QCOW2_MAGIC);
        hdr[4..8].copy_from_slice(&QCOW2_VERSION_3.to_be_bytes());
        hdr[20..24].copy_from_slice(&16u32.to_be_bytes());
        hdr[24..32].copy_from_slice(&(1024 * 1024u64).to_be_bytes());
        hdr[36..40].copy_from_slice(&u32::MAX.to_be_bytes());
        hdr[40..48].copy_from_slice(&512u64.to_be_bytes());
        hdr[100..104].copy_from_slice(&QCOW2_HEADER_LEN_V3.to_be_bytes());
        fs::write(&bad_l1, &hdr).unwrap();
        assert!(Qcow2Reader::open_ignore_backing(&bad_l1).is_err());

        // 3. zstd bomb exceeding max_uncompressed_bytes must be rejected cleanly.
        let base_raw = dir.join("base.raw");
        fs::write(&base_raw, vec![0u8; 64 * 1024]).unwrap();
        let bomb_zst = dir.join("bomb.qcow2.zst");
        {
            let f = File::create(&bomb_zst).unwrap();
            let mut enc = zstd::stream::write::Encoder::new(f, 3).unwrap();
            enc.write_all(&vec![0u8; 512 * 1024]).unwrap();
            enc.finish().unwrap();
        }
        let out_raw = dir.join("out.raw");
        let err = apply_qcow2_delta_to_raw_with_limit(&base_raw, &bomb_zst, &out_raw, false, 64 * 1024);
        assert!(err.is_err(), "zstd bomb must exceed 64 KiB cap");
        assert!(!out_raw.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
