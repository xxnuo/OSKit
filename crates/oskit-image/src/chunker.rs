//! Sparse raw disk chunking (`1 GiB` parallel `zstd`), zero-copy streaming unpack,
//! boot archive packing, and `qcow2+zstd` delta merging.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
#[cfg(not(unix))]
use std::sync::Mutex;

pub use crate::qcow2_delta::{
    DELTA_QCOW2_CLUSTER_BITS, DELTA_QCOW2_CLUSTER_SIZE, PackedDeltaLayer, apply_delta_qcow2_zstd,
    apply_qcow2_delta_in_place, apply_qcow2_delta_to_raw, clone_raw_cow_or_sparse,
    materialize_delta_qcow2_backed, pack_delta_qcow2_zstd, try_clone_raw_reflink,
};

use sha2::{Digest, Sha256};
use tar::{Archive, Builder as TarBuilder};

use crate::error::{ImageError, Result};
use crate::spec::{
    ANN_CHUNK_INDEX, ANN_CHUNK_OFFSET, ANN_CHUNK_RAW_SHA256, ANN_CHUNK_VIRTUAL_SIZE,
    ANN_DISK_VIRTUAL_SIZE, ANN_ROLE, MEDIA_TYPE_VM_BOOT, MEDIA_TYPE_VM_DISK_CHUNK, OciDescriptor,
    ROLE_BASE_DISK, ROLE_BOOT, sanitize_archive_path,
};

/// Default logical chunk size: 1 GiB.
pub const DEFAULT_CHUNK_SIZE: u64 = 1024 * 1024 * 1024;
/// 4 KiB scan granularity when detecting sparse zero regions during packing.
pub const SPARSE_SCAN_BLOCK: usize = 4 * 1024;
/// 64 KiB write granularity when skipping zero blocks during streaming unpack.
pub const SPARSE_WRITE_BLOCK: usize = 64 * 1024;
/// Default concurrent chunk download/unpack workers.
pub const DEFAULT_PULL_CONCURRENCY: usize = 8;

/// Options controlling sparse raw disk chunking.
#[derive(Debug, Clone)]
pub struct PackOptions {
    /// Logical chunk size in bytes (default `1 GiB`).
    pub chunk_size: u64,
    /// `zstd` compression level (default `3`).
    pub zstd_level: i32,
    /// Worker threads for compression (default CPU count capped at 8).
    pub threads: u32,
    /// Skip all-zero logical chunks without emitting compressed layer blobs.
    pub skip_zero_chunks: bool,
}

impl Default for PackOptions {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(4)
            .clamp(1, 8);
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            zstd_level: 3,
            threads: cpus,
            skip_zero_chunks: true,
        }
    }
}

/// Metadata for a single packed `raw+zstd` chunk written to disk.
#[derive(Debug, Clone)]
pub struct PackedChunk {
    pub index: u32,
    pub offset: u64,
    pub virtual_size: u64,
    pub compressed_size: u64,
    pub digest: String,
    pub raw_sha256: String,
    pub blob_path: PathBuf,
}

impl PackedChunk {
    /// Builds the OCI layer descriptor with required OSKit chunk annotations.
    pub fn to_descriptor(&self, disk_virtual_size: u64) -> OciDescriptor {
        let mut annotations = BTreeMap::new();
        annotations.insert(ANN_ROLE.to_string(), ROLE_BASE_DISK.to_string());
        annotations.insert(ANN_CHUNK_INDEX.to_string(), self.index.to_string());
        annotations.insert(ANN_CHUNK_OFFSET.to_string(), self.offset.to_string());
        annotations.insert(
            ANN_CHUNK_VIRTUAL_SIZE.to_string(),
            self.virtual_size.to_string(),
        );
        annotations.insert(
            ANN_DISK_VIRTUAL_SIZE.to_string(),
            disk_virtual_size.to_string(),
        );
        annotations.insert(ANN_CHUNK_RAW_SHA256.to_string(), self.raw_sha256.clone());
        OciDescriptor {
            media_type: MEDIA_TYPE_VM_DISK_CHUNK.to_string(),
            digest: self.digest.clone(),
            size: self.compressed_size,
            annotations: Some(annotations),
            platform: None,
        }
    }
}

/// Result of packing an entire sparse raw disk into chunks.
#[derive(Debug, Clone)]
pub struct PackedDisk {
    pub disk_virtual_size: u64,
    pub chunk_size: u64,
    pub chunks: Vec<PackedChunk>,
    pub skipped_zero_chunks: u32,
}

/// Result of packing a boot directory into `boot.v1.tar+zstd`.
#[derive(Debug, Clone)]
pub struct PackedBootLayer {
    pub digest: String,
    pub size: u64,
    pub blob_path: PathBuf,
}

impl PackedBootLayer {
    /// Builds the OCI layer descriptor for this boot archive.
    pub fn to_descriptor(&self) -> OciDescriptor {
        let mut annotations = BTreeMap::new();
        annotations.insert(ANN_ROLE.to_string(), ROLE_BOOT.to_string());
        OciDescriptor {
            media_type: MEDIA_TYPE_VM_BOOT.to_string(),
            digest: self.digest.clone(),
            size: self.size,
            annotations: Some(annotations),
            platform: None,
        }
    }
}

/// Statistics produced while writing sparse unpacked data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SparseWriteStats {
    pub bytes_written: u64,
    pub bytes_zero_skipped: u64,
}

/// Input chunk descriptor paired with its local compressed blob path.
#[derive(Debug, Clone)]
pub struct LocalChunkSource {
    pub offset: u64,
    pub virtual_size: u64,
    pub expected_digest: Option<String>,
    pub expected_raw_sha256: Option<String>,
    pub blob_path: PathBuf,
}

/// Fast word-aligned check returning `true` when every byte in `buf` is zero.
pub fn is_all_zero(buf: &[u8]) -> bool {
    let (prefix, middle, suffix) = unsafe { buf.align_to::<u64>() };
    prefix.iter().all(|&b| b == 0)
        && middle.iter().all(|&w| w == 0)
        && suffix.iter().all(|&b| b == 0)
}

/// Computes the `sha256:<hex>` digest of a file by streaming.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; SPARSE_WRITE_BLOCK];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

/// Reader wrapper that hashes every byte read with SHA-256.
pub struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    bytes: u64,
}

impl<R> HashingReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    pub fn finalize(self) -> (String, u64) {
        (
            format!("sha256:{}", hex::encode(self.hasher.finalize())),
            self.bytes,
        )
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes += n as u64;
        }
        Ok(n)
    }
}

/// Thread-safe positional writer that skips all-zero 64 KiB blocks to preserve sparse holes.
#[derive(Clone)]
pub struct SparseWriter {
    #[cfg(unix)]
    file: Arc<File>,
    #[cfg(not(unix))]
    file: Arc<Mutex<File>>,
    virtual_size: u64,
    bytes_written: Arc<AtomicU64>,
    bytes_zero_skipped: Arc<AtomicU64>,
}

impl SparseWriter {
    /// Creates a new sparse file pre-sized to `virtual_size`.
    pub fn create(path: &Path, virtual_size: u64) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)?;
        file.set_len(virtual_size)?;
        Ok(Self {
            #[cfg(unix)]
            file: Arc::new(file),
            #[cfg(not(unix))]
            file: Arc::new(Mutex::new(file)),
            virtual_size,
            bytes_written: Arc::new(AtomicU64::new(0)),
            bytes_zero_skipped: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Returns the logical virtual disk size configured for this sparse writer.
    pub fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    /// Writes `data` at `offset`, skipping any all-zero 64 KiB slice (and zero trailing slice).
    pub fn write_sparse_at(&self, mut offset: u64, data: &[u8]) -> Result<()> {
        for slice in data.chunks(SPARSE_WRITE_BLOCK) {
            if is_all_zero(slice) {
                self.bytes_zero_skipped
                    .fetch_add(slice.len() as u64, Ordering::Relaxed);
            } else {
                self.write_all_at(offset, slice)?;
                self.bytes_written
                    .fetch_add(slice.len() as u64, Ordering::Relaxed);
            }
            offset += slice.len() as u64;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn write_all_at(&self, mut offset: u64, mut buf: &[u8]) -> Result<()> {
        use std::os::unix::fs::FileExt;
        while !buf.is_empty() {
            let n = self.file.write_at(buf, offset)?;
            if n == 0 {
                return Err(ImageError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write_at returned 0",
                )));
            }
            buf = &buf[n..];
            offset += n as u64;
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        let mut guard = self.file.lock().expect("sparse writer mutex poisoned");
        guard.seek(SeekFrom::Start(offset))?;
        guard.write_all(buf)?;
        Ok(())
    }

    /// Flushes OS buffers to disk.
    pub fn sync_all(&self) -> Result<()> {
        #[cfg(unix)]
        self.file.sync_all()?;
        #[cfg(not(unix))]
        self.file
            .lock()
            .expect("sparse writer mutex poisoned")
            .sync_all()?;
        Ok(())
    }

    /// Returns accumulated write/skip statistics.
    pub fn stats(&self) -> SparseWriteStats {
        SparseWriteStats {
            bytes_written: self.bytes_written.load(Ordering::Relaxed),
            bytes_zero_skipped: self.bytes_zero_skipped.load(Ordering::Relaxed),
        }
    }
}

/// Sequential `Write` adapter feeding a [`SparseWriter`] in 64 KiB aligned chunks.
pub struct StreamChunkWriter<'a> {
    writer: &'a SparseWriter,
    next_offset: u64,
    buffer: Vec<u8>,
    raw_hasher: Sha256,
    total_bytes: u64,
}

impl<'a> StreamChunkWriter<'a> {
    pub fn new(writer: &'a SparseWriter, base_offset: u64) -> Self {
        Self {
            writer,
            next_offset: base_offset,
            buffer: Vec::with_capacity(SPARSE_WRITE_BLOCK),
            raw_hasher: Sha256::new(),
            total_bytes: 0,
        }
    }

    /// Flushes any trailing bytes and returns `(raw_sha256, total_decompressed_bytes)`.
    pub fn finish(mut self) -> Result<(String, u64)> {
        if !self.buffer.is_empty() {
            self.writer
                .write_sparse_at(self.next_offset, &self.buffer)?;
            self.next_offset += self.buffer.len() as u64;
            self.buffer.clear();
        }
        let digest = format!("sha256:{}", hex::encode(self.raw_hasher.finalize()));
        Ok((digest, self.total_bytes))
    }
}

impl Write for StreamChunkWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let end_pos = self
            .next_offset
            .checked_add(self.buffer.len() as u64)
            .and_then(|v| v.checked_add(buf.len() as u64))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk offset overflow"))?;
        if end_pos > self.writer.virtual_size() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "decompressed chunk extends past virtual disk size ({} > {})",
                    end_pos,
                    self.writer.virtual_size()
                ),
            ));
        }
        self.raw_hasher.update(buf);
        self.total_bytes += buf.len() as u64;

        let mut remaining = buf;
        while !remaining.is_empty() {
            let space = SPARSE_WRITE_BLOCK - self.buffer.len();
            let take = remaining.len().min(space);
            self.buffer.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];

            if self.buffer.len() == SPARSE_WRITE_BLOCK {
                self.writer
                    .write_sparse_at(self.next_offset, &self.buffer)
                    .map_err(io::Error::other)?;
                self.next_offset += SPARSE_WRITE_BLOCK as u64;
                self.buffer.clear();
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buffer.is_empty() {
            self.writer
                .write_sparse_at(self.next_offset, &self.buffer)
                .map_err(io::Error::other)?;
            self.next_offset += self.buffer.len() as u64;
            self.buffer.clear();
        }
        Ok(())
    }
}

/// Streams a `zstd`-compressed chunk directly into `writer` starting at `base_offset`,
/// keeping host filesystem sparse holes intact and verifying optional digests.
pub fn decompress_zstd_chunk_to_sparse<R: Read>(
    reader: R,
    writer: &SparseWriter,
    base_offset: u64,
    expected_compressed_digest: Option<&str>,
    expected_raw_sha256: Option<&str>,
) -> Result<(String, u64)> {
    let mut hashing = HashingReader::new(reader);
    let mut decoder = zstd::stream::read::Decoder::new(&mut hashing)?;
    let mut sink = StreamChunkWriter::new(writer, base_offset);
    io::copy(&mut decoder, &mut sink)?;
    let (raw_digest, raw_bytes) = sink.finish()?;
    // Drain any trailing stream bytes so the compressed hash matches the full blob.
    io::copy(&mut hashing, &mut io::sink())?;
    let (compressed_digest, _) = hashing.finalize();

    if let Some(expected) = expected_compressed_digest
        && compressed_digest != expected {
            return Err(ImageError::DigestMismatch {
                expected: expected.to_string(),
                actual: compressed_digest,
            });
        }
    if let Some(expected) = expected_raw_sha256
        && raw_digest != expected {
            return Err(ImageError::DigestMismatch {
                expected: expected.to_string(),
                actual: raw_digest,
            });
        }
    Ok((raw_digest, raw_bytes))
}

/// Finds the next data offset in `file` at or after `start` using `SEEK_DATA` when supported.
#[cfg(target_os = "linux")]
pub(crate) fn seek_next_data(file: &File, start: u64, file_len: u64) -> Option<u64> {
    use std::os::unix::io::AsRawFd;
    let res = unsafe { libc::lseek(file.as_raw_fd(), start as libc::off_t, libc::SEEK_DATA) };
    if res >= 0 {
        Some((res as u64).min(file_len))
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENXIO) {
            None
        } else {
            // Filesystem does not support SEEK_DATA; fall back to scanning `start`.
            Some(start)
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn seek_next_data(file: &File, start: u64, file_len: u64) -> Option<u64> {
    use std::os::unix::io::AsRawFd;
    let res = unsafe { libc::lseek(file.as_raw_fd(), start as libc::off_t, libc::SEEK_DATA) };
    if res >= 0 {
        Some((res as u64).min(file_len))
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENXIO) {
            None
        } else {
            Some(start)
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn seek_next_data(_file: &File, start: u64, file_len: u64) -> Option<u64> {
    if start < file_len { Some(start) } else { None }
}

/// Packs a sparse `base.raw` file into `zstd`-compressed chunk blobs under `out_dir`.
///
/// All-zero chunks are skipped completely without writing redundant blobs.
/// Non-zero chunks are named by their bare SHA-256 hex digest inside `out_dir`.
pub fn pack_sparse_raw_to_chunks(
    raw_path: &Path,
    out_dir: &Path,
    opts: &PackOptions,
) -> Result<PackedDisk> {
    if opts.chunk_size == 0 {
        return Err(ImageError::InvalidManifest(
            "chunk_size must be greater than zero".to_string(),
        ));
    }
    fs::create_dir_all(out_dir)?;

    let probe = File::open(raw_path)?;
    let disk_virtual_size = probe.metadata()?.len();
    let total_chunks = if disk_virtual_size == 0 {
        0
    } else {
        disk_virtual_size.div_ceil(opts.chunk_size)
    };

    // Pre-filter chunk ranges that are purely sparse holes using SEEK_DATA.
    let mut candidate_indices = Vec::new();
    let mut skipped_holes = 0u32;
    let mut idx = 0u64;
    while idx < total_chunks {
        let chunk_start = idx * opts.chunk_size;
        let chunk_end = (chunk_start + opts.chunk_size).min(disk_virtual_size);
        if opts.skip_zero_chunks {
            match seek_next_data(&probe, chunk_start, disk_virtual_size) {
                None => {
                    skipped_holes += (total_chunks - idx) as u32;
                    break;
                }
                Some(data_pos) if data_pos >= chunk_end => {
                    let jump_idx = (data_pos / opts.chunk_size).min(total_chunks);
                    skipped_holes += (jump_idx - idx) as u32;
                    idx = jump_idx;
                    continue;
                }
                Some(_) => {}
            }
        }
        candidate_indices.push((idx as u32, chunk_start, chunk_end - chunk_start));
        idx += 1;
    }
    drop(probe);

    let max_workers = (opts.threads as usize).clamp(1, 8);
    let active_workers = max_workers.min(candidate_indices.len().max(1));
    let zstd_threads = ((opts.threads as usize) / active_workers).max(1) as u32;

    let mut chunks = Vec::new();
    let mut skipped_zero_content = 0u32;

    if !candidate_indices.is_empty() {
        let results: Vec<Result<Option<PackedChunk>>> = std::thread::scope(|scope| {
            let chunk_iter = candidate_indices.chunks(
                candidate_indices
                    .len()
                    .div_ceil(active_workers),
            );
            let mut handles = Vec::new();
            for batch in chunk_iter {
                handles.push(scope.spawn(move || {
                    let mut out = Vec::with_capacity(batch.len());
                    for &(index, offset, virtual_size) in batch {
                        out.push(pack_single_chunk(
                            raw_path,
                            out_dir,
                            index,
                            offset,
                            virtual_size,
                            opts,
                            zstd_threads,
                        ));
                    }
                    out
                }));
            }
            handles
                .into_iter()
                .flat_map(|h| h.join().expect("chunk packer worker panicked"))
                .collect()
        });

        for res in results {
            match res? {
                Some(chunk) => chunks.push(chunk),
                None => skipped_zero_content += 1,
            }
        }
    }

    chunks.sort_by_key(|c| c.offset);
    Ok(PackedDisk {
        disk_virtual_size,
        chunk_size: opts.chunk_size,
        chunks,
        skipped_zero_chunks: skipped_holes + skipped_zero_content,
    })
}

fn pack_single_chunk(
    raw_path: &Path,
    out_dir: &Path,
    index: u32,
    offset: u64,
    virtual_size: u64,
    opts: &PackOptions,
    zstd_threads: u32,
) -> Result<Option<PackedChunk>> {
    let mut input = File::open(raw_path)?;
    input.seek(SeekFrom::Start(offset))?;

    let tmp_name = format!(".pack-{}-{}.tmp", std::process::id(), uuid::Uuid::new_v4());
    let tmp_path = out_dir.join(tmp_name);

    let out_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_path)?;
    let mut hash_writer = HashingWriter::new(out_file);
    let mut encoder = zstd::stream::write::Encoder::new(&mut hash_writer, opts.zstd_level)?;
    if zstd_threads > 1 {
        let _ = encoder.multithread(zstd_threads);
    }

    let mut raw_hasher = Sha256::new();
    let mut buf = vec![0u8; SPARSE_WRITE_BLOCK];
    let mut remaining = virtual_size;
    let mut has_nonzero = false;

    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = input.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        if !has_nonzero && !slice.chunks(SPARSE_SCAN_BLOCK).all(is_all_zero) {
            has_nonzero = true;
        }
        raw_hasher.update(slice);
        encoder.write_all(slice)?;
        remaining -= n as u64;
    }

    let finished = encoder.finish();
    if let Err(err) = finished {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    let (digest, compressed_size) = hash_writer.finalize()?;

    if opts.skip_zero_chunks && !has_nonzero {
        let _ = fs::remove_file(&tmp_path);
        return Ok(None);
    }

    let hex_part = digest
        .split_once(':')
        .map(|(_, h)| h)
        .unwrap_or(digest.as_str());
    let final_path = out_dir.join(hex_part);
    if final_path.exists() {
        let _ = fs::remove_file(&tmp_path);
    } else {
        fs::rename(&tmp_path, &final_path)?;
    }

    Ok(Some(PackedChunk {
        index,
        offset,
        virtual_size,
        compressed_size,
        digest,
        raw_sha256: format!("sha256:{}", hex::encode(raw_hasher.finalize())),
        blob_path: final_path,
    }))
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

/// Unpacks local compressed chunks concurrently into a sparse `dest_raw`,
/// skipping all-zero 64 KiB regions and optionally sealing the file `0444` read-only.
pub fn unpack_chunks_to_sparse_raw(
    chunks: &[LocalChunkSource],
    dest_raw: &Path,
    disk_virtual_size: u64,
    concurrency: usize,
    seal_readonly: bool,
) -> Result<SparseWriteStats> {
    let parent = dest_raw
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let tmp_path = parent.join(format!(
        ".unpack-{}-{}.raw.tmp",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));

    let writer = SparseWriter::create(&tmp_path, disk_virtual_size)?;
    let workers = concurrency.clamp(1, 16).min(chunks.len().max(1));

    let result: Result<()> = if chunks.is_empty() {
        Ok(())
    } else {
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for batch in chunks.chunks(chunks.len().div_ceil(workers)) {
                let w = writer.clone();
                handles.push(scope.spawn(move || -> Result<()> {
                    for chunk in batch {
                        let file = File::open(&chunk.blob_path)?;
                        decompress_zstd_chunk_to_sparse(
                            file,
                            &w,
                            chunk.offset,
                            chunk.expected_digest.as_deref(),
                            chunk.expected_raw_sha256.as_deref(),
                        )?;
                    }
                    Ok(())
                }));
            }
            for handle in handles {
                handle.join().expect("chunk unpack worker panicked")?;
            }
            Ok(())
        })
    };

    if let Err(err) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    writer.sync_all()?;
    let stats = writer.stats();
    drop(writer);

    if seal_readonly {
        seal_file_readonly(&tmp_path)?;
    }
    if let Err(err) = fs::rename(&tmp_path, dest_raw) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(stats)
}

/// Copies a raw file sparsely into `dest_raw`, preserving zero holes via `SEEK_DATA`.
pub fn copy_sparse_raw(src_raw: &Path, dest_raw: &Path, seal_readonly: bool) -> Result<SparseWriteStats> {
    let parent = dest_raw
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut src = File::open(src_raw)?;
    let virtual_size = src.metadata()?.len();
    let tmp_path = parent.join(format!(
        ".copy-{}-{}.raw.tmp",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let writer = SparseWriter::create(&tmp_path, virtual_size)?;

    let mut pos = 0u64;
    let mut buf = vec![0u8; SPARSE_WRITE_BLOCK];
    while pos < virtual_size {
        let Some(data_pos) = seek_next_data(&src, pos, virtual_size) else {
            break;
        };
        if data_pos >= virtual_size {
            break;
        }
        src.seek(SeekFrom::Start(data_pos))?;
        let to_read = ((virtual_size - data_pos) as usize).min(buf.len());
        let n = src.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        writer.write_sparse_at(data_pos, &buf[..n])?;
        pos = data_pos + n as u64;
    }

    writer.sync_all()?;
    let stats = writer.stats();
    drop(writer);

    if seal_readonly {
        seal_file_readonly(&tmp_path)?;
    }
    if let Err(err) = fs::rename(&tmp_path, dest_raw) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(stats)
}

/// Packs all files under `boot_dir` into a deterministic `tar+zstd` blob in `out_dir`.
pub fn pack_boot_dir_to_tar_zstd(
    boot_dir: &Path,
    out_dir: &Path,
    zstd_level: i32,
    threads: u32,
) -> Result<PackedBootLayer> {
    fs::create_dir_all(out_dir)?;
    let tmp_path = out_dir.join(format!(
        ".boot-{}-{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let out_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_path)?;
    let mut hash_writer = HashingWriter::new(out_file);
    let mut encoder = zstd::stream::write::Encoder::new(&mut hash_writer, zstd_level)?;
    if threads > 1 {
        let _ = encoder.multithread(threads);
    }

    let mut entries = Vec::new();
    collect_sorted_files(boot_dir, boot_dir, &mut entries)?;
    {
        let mut tar = TarBuilder::new(&mut encoder);
        tar.mode(tar::HeaderMode::Deterministic);
        for (abs, rel) in entries {
            tar.append_path_with_name(&abs, &rel)?;
        }
        tar.finish()?;
    }
    encoder.finish()?;
    let (digest, size) = hash_writer.finalize()?;
    let hex_part = digest
        .split_once(':')
        .map(|(_, h)| h)
        .unwrap_or(digest.as_str());
    let final_path = out_dir.join(hex_part);
    if final_path.exists() {
        let _ = fs::remove_file(&tmp_path);
    } else {
        fs::rename(&tmp_path, &final_path)?;
    }

    Ok(PackedBootLayer {
        digest,
        size,
        blob_path: final_path,
    })
}

fn collect_sorted_files(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, PathBuf)>) -> Result<()> {
    let mut items = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        items.push(entry.path());
    }
    items.sort();
    for path in items {
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            collect_sorted_files(root, &path, out)?;
        } else {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| ImageError::InvalidManifest(e.to_string()))?
                .to_path_buf();
            out.push((path, rel));
        }
    }
    Ok(())
}

/// Maximum uncompressed byte size allowed when unpacking a `tar+zstd` boot layer (2 GiB).
pub const MAX_BOOT_LAYER_UNPACKED_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Unpacks a `tar+zstd` boot layer stream safely into `dest_dir`, verifying its compressed hash
/// **before** extracting any files to disk, enforcing an uncompressed size ceiling, and rejecting
/// path traversal or escaping symlinks/hardlinks.
pub fn unpack_boot_tar_zstd<R: Read>(
    reader: R,
    dest_dir: &Path,
    expected_digest: Option<&str>,
) -> Result<String> {
    unpack_boot_tar_zstd_with_limit(reader, dest_dir, expected_digest, MAX_BOOT_LAYER_UNPACKED_BYTES)
}

fn unpack_boot_tar_zstd_with_limit<R: Read>(
    reader: R,
    dest_dir: &Path,
    expected_digest: Option<&str>,
    max_unpacked_bytes: u64,
) -> Result<String> {
    // Buffer the compressed stream to a sibling temporary file while computing its SHA-256 so a
    // bad digest never leaves partially unpacked files inside `dest_dir`.
    let tmp_parent = dest_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(tmp_parent)?;
    let tmp_blob = tmp_parent.join(format!(
        ".boot-layer-{}-{}.tar.zst.tmp",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _cleanup = TempCleanup(tmp_blob.clone());

    let digest = {
        let mut hashing = HashingReader::new(reader);
        let mut tmp_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_blob)?;
        io::copy(&mut hashing, &mut tmp_file)?;
        tmp_file.flush()?;
        let (digest, _) = hashing.finalize();
        digest
    };

    if let Some(expected) = expected_digest
        && digest != expected {
            return Err(ImageError::DigestMismatch {
                expected: expected.to_string(),
                actual: digest,
            });
        }

    fs::create_dir_all(dest_dir)?;
    let dest_root = fs::canonicalize(dest_dir)?;
    let verified_file = File::open(&tmp_blob)?;
    let decoder = zstd::stream::read::Decoder::new(verified_file)?;
    let mut limited = crate::spec::LimitedTarReader::new(decoder, max_unpacked_bytes);
    let mut archive = Archive::new(&mut limited);
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();
        let rel = sanitize_archive_path(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        crate::spec::safe_unpack_tar_entry(&dest_root, &rel, &mut entry)?;
    }
    if limited.exceeded {
        return Err(ImageError::InvalidManifest(format!(
            "boot tar+zstd layer exceeds maximum unpacked size ({max_unpacked_bytes} bytes)"
        )));
    }
    Ok(digest)
}

/// Sets a file to read-only (`0444` on Unix).
pub fn seal_file_readonly(path: &Path) -> Result<()> {
    let mut perms = fs::metadata(path)?.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o444);
    }
    #[cfg(not(unix))]
    {
        perms.set_readonly(true);
    }
    fs::set_permissions(path, perms)?;
    Ok(())
}

/// Makes a file writable (`0644` on Unix) so it can be replaced or deleted.
pub fn make_file_writable(path: &Path) -> Result<()> {
    let mut perms = fs::metadata(path)?.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o644);
    }
    #[cfg(not(unix))]
    {
        perms.set_readonly(false);
    }
    fs::set_permissions(path, perms)?;
    Ok(())
}

/// Returns the actual disk blocks allocated for `path` in bytes (smaller than logical length for sparse files).
pub fn sparse_allocated_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::metadata(path) else {
        return 0;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.blocks().saturating_mul(512)
    }
    #[cfg(not(unix))]
    {
        meta.len()
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use tar::{Builder, EntryType, Header};

    fn test_dir(tag: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/test-image")
            .join(format!("{tag}-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn zstd_compress(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = zstd::stream::write::Encoder::new(&mut out, 3).unwrap();
            enc.write_all(raw).unwrap();
            enc.finish().unwrap();
        }
        out
    }

    #[test]
    fn unpack_boot_tar_zstd_verifies_digest_before_unpacking_and_enforces_limits() {
        let dir = test_dir("boot-unpack-sec");

        // Build a valid tar containing a file `vmlinuz`.
        let mut tar_buf = Vec::new();
        {
            let mut b = Builder::new(&mut tar_buf);
            let data = vec![0x42u8; 32 * 1024];
            let mut h = Header::new_gnu();
            h.set_entry_type(EntryType::Regular);
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            b.append_data(&mut h, "vmlinuz", &data[..]).unwrap();
            b.finish().unwrap();
        }
        let zst = zstd_compress(&tar_buf);

        // 1. Wrong expected_digest must fail BEFORE writing anything into dest_dir.
        let bad_dest = dir.join("bad-digest-dest");
        let err = unpack_boot_tar_zstd(&zst[..], &bad_dest, Some("sha256:0000"));
        assert!(matches!(err, Err(ImageError::DigestMismatch { .. })));
        assert!(
            !bad_dest.join("vmlinuz").exists(),
            "file must not be extracted when digest verification fails"
        );

        // 2. Uncompressed size bomb exceeding cap must be rejected.
        let bomb_dest = dir.join("bomb-dest");
        let err = unpack_boot_tar_zstd_with_limit(&zst[..], &bomb_dest, None, 4096);
        assert!(err.is_err(), "oversized boot tar must be rejected");

        // 3. Escaping symlink inside boot tar+zstd must be rejected.
        let mut bad_tar = Vec::new();
        {
            let mut b = Builder::new(&mut bad_tar);
            let mut h = Header::new_gnu();
            h.set_entry_type(EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            b.append_link(&mut h, "evil", "/etc/shadow").unwrap();
            b.finish().unwrap();
        }
        let bad_zst = zstd_compress(&bad_tar);
        let esc_dest = dir.join("esc-dest");
        let err = unpack_boot_tar_zstd(&bad_zst[..], &esc_dest, None);
        assert!(matches!(err, Err(ImageError::UnsafeArchivePath(_))));

        // 4. decompress_zstd_chunk_to_sparse must reject chunks expanding past virtual_size.
        let raw_path = dir.join("disk.raw");
        let sw = SparseWriter::create(&raw_path, 64 * 1024).unwrap();
        let big_chunk = zstd_compress(&vec![0xABu8; 128 * 1024]);
        let res = decompress_zstd_chunk_to_sparse(&big_chunk[..], &sw, 0, None, None);
        assert!(res.is_err(), "chunk exceeding virtual_size must be rejected");

        let _ = fs::remove_dir_all(&dir);
    }
}
