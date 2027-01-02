use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{StoreError, StoreResult};

const DEFAULT_BLOCK_SIZE: u64 = 4096;
const SCAN_CHUNK_BYTES: usize = 1024 * 1024; // 1 MiB scan buffer
const SPARSE_COPY_BLOCK: usize = 64 * 1024; // 64 KiB zero-skip granularity

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemKind {
    Btrfs,
    Xfs,
    Apfs,
    Refs,
    Ext4,
    Tmpfs,
    Ntfs,
    Other(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReflinkMechanism {
    LinuxFiclone,
    MacosClonefile,
    WindowsDuplicateExtents,
    CopyFallback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflinkCapability {
    pub supported: bool,
    pub mechanism: ReflinkMechanism,
    pub filesystem: FilesystemKind,
    pub block_size: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloneOutcome {
    pub reflink_used: bool,
    pub mechanism: ReflinkMechanism,
    pub logical_bytes: u64,
    pub elapsed: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PunchStats {
    pub logical_bytes: u64,
    pub punched_bytes: u64,
    pub reclaimed_allocated_bytes: u64,
    pub hole_regions: u64,
    pub block_size: u64,
}

/// Probe whether `dir` resides on a filesystem that supports CoW reflink cloning.
pub fn probe_reflink_capability(dir: &Path) -> StoreResult<ReflinkCapability> {
    let existing = nearest_existing_dir(dir)?;
    let (fs_kind, block_size) = detect_filesystem(&existing);
    let writable_dir = dir.is_dir() && !dir_is_readonly(dir);

    #[cfg(target_os = "linux")]
    {
        if writable_dir {
            match probe_reflink_roundtrip(dir) {
                Ok(()) => {
                    return Ok(ReflinkCapability {
                        supported: true,
                        mechanism: ReflinkMechanism::LinuxFiclone,
                        filesystem: fs_kind,
                        block_size,
                        detail: "FICLONE ioctl probe succeeded".to_string(),
                    });
                }
                Err(reason) => {
                    return Ok(ReflinkCapability {
                        supported: false,
                        mechanism: ReflinkMechanism::CopyFallback,
                        filesystem: fs_kind,
                        block_size,
                        detail: format!("FICLONE probe failed: {reason}"),
                    });
                }
            }
        }
        let likely = matches!(fs_kind, FilesystemKind::Btrfs | FilesystemKind::Xfs);
        Ok(ReflinkCapability {
            supported: likely,
            mechanism: if likely {
                ReflinkMechanism::LinuxFiclone
            } else {
                ReflinkMechanism::CopyFallback
            },
            filesystem: fs_kind,
            block_size,
            detail: if likely {
                "filesystem type typically supports FICLONE (directory not writable for live probe)"
                    .to_string()
            } else {
                "filesystem type does not support FICLONE".to_string()
            },
        })
    }

    #[cfg(target_os = "macos")]
    {
        if writable_dir {
            match probe_reflink_roundtrip(dir) {
                Ok(()) => {
                    return Ok(ReflinkCapability {
                        supported: true,
                        mechanism: ReflinkMechanism::MacosClonefile,
                        filesystem: fs_kind,
                        block_size,
                        detail: "clonefile(2) probe succeeded".to_string(),
                    });
                }
                Err(reason) => {
                    return Ok(ReflinkCapability {
                        supported: false,
                        mechanism: ReflinkMechanism::CopyFallback,
                        filesystem: fs_kind,
                        block_size,
                        detail: format!("clonefile(2) probe failed: {reason}"),
                    });
                }
            }
        }
        let likely = matches!(fs_kind, FilesystemKind::Apfs);
        Ok(ReflinkCapability {
            supported: likely,
            mechanism: if likely {
                ReflinkMechanism::MacosClonefile
            } else {
                ReflinkMechanism::CopyFallback
            },
            filesystem: fs_kind,
            block_size,
            detail: if likely {
                "APFS typically supports clonefile(2)".to_string()
            } else {
                "filesystem does not support clonefile(2)".to_string()
            },
        })
    }

    #[cfg(windows)]
    {
        let _ = writable_dir;
        windows_probe_reflink(&existing, fs_kind, block_size)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = writable_dir;
        Ok(ReflinkCapability {
            supported: false,
            mechanism: ReflinkMechanism::CopyFallback,
            filesystem: fs_kind,
            block_size,
            detail: "unsupported platform for reflink".to_string(),
        })
    }
}

/// Strictly clone `src` to `dst` via native CoW reflink. Fails without copying if unsupported.
pub fn clone_reflink_only(src: &Path, dst: &Path) -> StoreResult<CloneOutcome> {
    let start = Instant::now();
    let logical_bytes = fs::metadata(src)
        .map_err(|e| StoreError::io_path(src, e))?
        .len();
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| StoreError::io_path(parent, e))?;
    }

    let tmp_dst = temp_sibling_path(dst, "reflink");
    let res = platform_clone_reflink(src, &tmp_dst);
    match res {
        Ok(mechanism) => {
            ensure_writable_mode(&tmp_dst);
            if let Err(e) = fs::rename(&tmp_dst, dst) {
                let _ = fs::remove_file(&tmp_dst);
                return Err(StoreError::io_path(dst, e));
            }
            Ok(CloneOutcome {
                reflink_used: true,
                mechanism,
                logical_bytes,
                elapsed: start.elapsed(),
            })
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_dst);
            Err(err)
        }
    }
}

/// Clone `src` to `dst` using native CoW reflink when supported, otherwise sparse-copying.
pub fn clone_or_fallback(src: &Path, dst: &Path) -> StoreResult<CloneOutcome> {
    let start = Instant::now();
    let logical_bytes = fs::metadata(src)
        .map_err(|e| StoreError::io_path(src, e))?
        .len();

    match clone_reflink_only(src, dst) {
        Ok(outcome) => Ok(outcome),
        Err(StoreError::ReflinkUnsupported { .. }) => {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(|e| StoreError::io_path(parent, e))?;
            }
            let tmp_dst = temp_sibling_path(dst, "copy");
            if let Err(e) = sparse_copy_file(src, &tmp_dst, logical_bytes) {
                let _ = fs::remove_file(&tmp_dst);
                return Err(e);
            }
            ensure_writable_mode(&tmp_dst);
            if let Err(e) = fs::rename(&tmp_dst, dst) {
                let _ = fs::remove_file(&tmp_dst);
                return Err(StoreError::io_path(dst, e));
            }
            Ok(CloneOutcome {
                reflink_used: false,
                mechanism: ReflinkMechanism::CopyFallback,
                logical_bytes,
                elapsed: start.elapsed(),
            })
        }
        Err(other) => Err(other),
    }
}

/// Create a sparse raw disk image of `size_bytes`.
pub fn create_sparse_raw(path: &Path, size_bytes: u64) -> StoreResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| StoreError::io_path(parent, e))?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| StoreError::io_path(path, e))?;

    #[cfg(windows)]
    windows_mark_sparse(&file, path)?;

    file.set_len(size_bytes)
        .map_err(|e| StoreError::io_path(path, e))?;
    ensure_writable_mode(path);
    Ok(())
}

/// Sparsely extend an existing raw disk image if its size is smaller than `target_size_bytes`.
/// Returns `true` if the file was extended.
pub fn extend_sparse_raw(path: &Path, target_size_bytes: u64) -> StoreResult<bool> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| StoreError::io_path(path, e))?;
    let current = file
        .metadata()
        .map_err(|e| StoreError::io_path(path, e))?
        .len();
    if target_size_bytes < current {
        return Err(StoreError::CannotShrink {
            current,
            requested: target_size_bytes,
        });
    }
    if target_size_bytes == current {
        return Ok(false);
    }
    #[cfg(windows)]
    windows_mark_sparse(&file, path)?;
    file.set_len(target_size_bytes)
        .map_err(|e| StoreError::io_path(path, e))?;
    Ok(true)
}

/// Seal a base image as read-only (`0444` on Unix, read-only attribute on Windows).
pub fn seal_readonly_base(path: &Path) -> StoreResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o444);
        fs::set_permissions(path, perms).map_err(|e| StoreError::io_path(path, e))?;
    }
    #[cfg(windows)]
    {
        let mut perms = fs::metadata(path)
            .map_err(|e| StoreError::io_path(path, e))?
            .permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).map_err(|e| StoreError::io_path(path, e))?;
    }
    Ok(())
}

/// Restore write permissions on a previously sealed image (`0644` on Unix).
pub fn unseal_writable(path: &Path) -> StoreResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o644);
        fs::set_permissions(path, perms).map_err(|e| StoreError::io_path(path, e))?;
    }
    #[cfg(windows)]
    {
        let mut perms = fs::metadata(path)
            .map_err(|e| StoreError::io_path(path, e))?
            .permissions();
        perms.set_readonly(false);
        fs::set_permissions(path, perms).map_err(|e| StoreError::io_path(path, e))?;
    }
    Ok(())
}

/// Query allocated physical bytes on disk for `path`.
pub fn allocated_bytes(path: &Path) -> StoreResult<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(path).map_err(|e| StoreError::io_path(path, e))?;
        Ok(meta.blocks().saturating_mul(512))
    }
    #[cfg(windows)]
    {
        windows_compressed_file_size(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(fs::metadata(path)
            .map_err(|e| StoreError::io_path(path, e))?
            .len())
    }
}

/// Check whether `path` refers to a block device (`S_IFBLK` on Unix).
pub fn is_block_device(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        fs::metadata(path)
            .map(|m| m.file_type().is_block_device())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Scan `path` for block-aligned all-zero ranges and punch holes to reclaim physical disk blocks.
pub fn punch_zero_holes(path: &Path) -> StoreResult<PunchStats> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| StoreError::io_path(path, e))?;
    let logical_bytes = file
        .metadata()
        .map_err(|e| StoreError::io_path(path, e))?
        .len();
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let (_, raw_bs) = detect_filesystem(parent);
    let block_size = raw_bs.max(DEFAULT_BLOCK_SIZE);

    if logical_bytes < block_size {
        return Ok(PunchStats {
            logical_bytes,
            punched_bytes: 0,
            reclaimed_allocated_bytes: 0,
            hole_regions: 0,
            block_size,
        });
    }

    #[cfg(windows)]
    windows_mark_sparse(&file, path)?;

    let before_alloc = allocated_bytes(path)?;
    let mut punched_bytes = 0u64;
    let mut hole_regions = 0u64;

    let data_ranges = find_data_ranges(&file, logical_bytes);
    let chunk_size = align_down(SCAN_CHUNK_BYTES as u64, block_size).max(block_size) as usize;
    let mut buf = vec![0u8; chunk_size];

    for (range_start, range_end) in data_ranges {
        let mut cursor = range_start;
        let mut zero_run_start: Option<u64> = None;

        while cursor < range_end {
            let to_read = ((range_end - cursor) as usize).min(chunk_size);
            file.seek(SeekFrom::Start(cursor))
                .map_err(|e| StoreError::io_path(path, e))?;
            let read_len = read_exact_or_eof(&mut file, &mut buf[..to_read])
                .map_err(|e| StoreError::io_path(path, e))?;
            if read_len == 0 {
                break;
            }

            let mut off = 0usize;
            while off < read_len {
                let abs_off = cursor + off as u64;
                let step = (read_len - off).min(block_size as usize);
                let aligned_block =
                    abs_off.is_multiple_of(block_size) && step as u64 == block_size;
                let tail_block = abs_off.is_multiple_of(block_size)
                    && abs_off + step as u64 == logical_bytes;

                if (aligned_block || tail_block) && is_all_zero(&buf[off..off + step]) {
                    if zero_run_start.is_none() {
                        zero_run_start = Some(abs_off);
                    }
                } else if let Some(zstart) = zero_run_start.take() {
                    let zlen = abs_off - zstart;
                    if zlen >= block_size && platform_punch_hole(&file, zstart, zlen, path)? {
                        punched_bytes += zlen;
                        hole_regions += 1;
                    }
                }
                off += step;
            }
            cursor += read_len as u64;
        }

        if let Some(zstart) = zero_run_start.take() {
            let zend = if range_end == logical_bytes {
                logical_bytes
            } else {
                align_down(range_end, block_size)
            };
            if zend > zstart && (zend - zstart >= block_size || zend == logical_bytes) {
                let zlen = zend - zstart;
                if platform_punch_hole(&file, zstart, zlen, path)? {
                    punched_bytes += zlen;
                    hole_regions += 1;
                }
            }
        }
    }

    if punched_bytes > 0 {
        let _ = file.sync_all();
    }
    let after_alloc = allocated_bytes(path)?;

    Ok(PunchStats {
        logical_bytes,
        punched_bytes,
        reclaimed_allocated_bytes: before_alloc.saturating_sub(after_alloc),
        hole_regions,
        block_size,
    })
}

fn nearest_existing_dir(path: &Path) -> StoreResult<PathBuf> {
    let mut cur = path;
    loop {
        if cur.exists() {
            return Ok(cur.to_path_buf());
        }
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => return Ok(PathBuf::from(".")),
        }
    }
}

fn dir_is_readonly(dir: &Path) -> bool {
    fs::metadata(dir)
        .map(|m| m.permissions().readonly())
        .unwrap_or(true)
}

fn temp_sibling_path(dst: &Path, tag: &str) -> PathBuf {
    let name = dst
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "disk".to_string());
    let tmp_name = format!(".{name}.{tag}.{}.tmp", Uuid::new_v4().simple());
    match dst.parent() {
        Some(parent) => parent.join(tmp_name),
        None => PathBuf::from(tmp_name),
    }
}

fn ensure_writable_mode(path: &Path) {
    let _ = unseal_writable(path);
}

fn align_down(val: u64, align: u64) -> u64 {
    val.checked_div(align).map_or(val, |q| q * align)
}

fn is_all_zero(buf: &[u8]) -> bool {
    let (prefix, middle, suffix) = unsafe { buf.align_to::<u128>() };
    if !prefix.iter().all(|&b| b == 0) {
        return false;
    }
    let (chunks, rem) = middle.as_chunks::<4>();
    for c in chunks {
        if (c[0] | c[1] | c[2] | c[3]) != 0 {
            return false;
        }
    }
    rem.iter().all(|&w| w == 0) && suffix.iter().all(|&b| b == 0)
}

fn read_exact_or_eof(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn sparse_copy_file(src: &Path, dst: &Path, logical_bytes: u64) -> StoreResult<()> {
    let mut src_file = File::open(src).map_err(|e| StoreError::io_path(src, e))?;
    let mut dst_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)
        .map_err(|e| StoreError::io_path(dst, e))?;

    #[cfg(windows)]
    windows_mark_sparse(&dst_file, dst)?;

    dst_file
        .set_len(logical_bytes)
        .map_err(|e| StoreError::io_path(dst, e))?;

    let data_ranges = find_data_ranges(&src_file, logical_bytes);
    let mut buf = vec![0u8; SCAN_CHUNK_BYTES];
    let mut dst_pos: Option<u64> = None;
    for (start, end) in data_ranges {
        let mut cursor = start;
        src_file
            .seek(SeekFrom::Start(cursor))
            .map_err(|e| StoreError::io_path(src, e))?;
        while cursor < end {
            let chunk = ((end - cursor) as usize).min(buf.len());
            let n = read_exact_or_eof(&mut src_file, &mut buf[..chunk])
                .map_err(|e| StoreError::io_path(src, e))?;
            if n == 0 {
                break;
            }
            // Skip all-zero 64 KiB slices while coalescing contiguous non-zero slices into
            // a single write syscall.
            let data = &buf[..n];
            let mut run_start: Option<usize> = None;
            let mut off = 0usize;
            while off < n {
                let slice_end = (off + SPARSE_COPY_BLOCK).min(n);
                if is_all_zero(&data[off..slice_end]) {
                    if let Some(rs) = run_start.take() {
                        let target_off = cursor + rs as u64;
                        if dst_pos != Some(target_off) {
                            dst_file
                                .seek(SeekFrom::Start(target_off))
                                .map_err(|e| StoreError::io_path(dst, e))?;
                        }
                        dst_file
                            .write_all(&data[rs..off])
                            .map_err(|e| StoreError::io_path(dst, e))?;
                        dst_pos = Some(target_off + (off - rs) as u64);
                    }
                } else if run_start.is_none() {
                    run_start = Some(off);
                }
                off = slice_end;
            }
            if let Some(rs) = run_start {
                let target_off = cursor + rs as u64;
                if dst_pos != Some(target_off) {
                    dst_file
                        .seek(SeekFrom::Start(target_off))
                        .map_err(|e| StoreError::io_path(dst, e))?;
                }
                dst_file
                    .write_all(&data[rs..n])
                    .map_err(|e| StoreError::io_path(dst, e))?;
                dst_pos = Some(target_off + (n - rs) as u64);
            }
            cursor += n as u64;
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn probe_reflink_roundtrip(dir: &Path) -> Result<(), String> {
    let id = Uuid::new_v4().simple();
    let src = dir.join(format!(".oskit-reflink-probe-src-{id}"));
    let dst = dir.join(format!(".oskit-reflink-probe-dst-{id}"));

    let result = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&src)
            .map_err(|e| e.to_string())?;
        f.write_all(&[0xA5u8; 4096]).map_err(|e| e.to_string())?;
        drop(f);
        platform_clone_reflink(&src, &dst).map(|_| ()).map_err(|e| e.to_string())
    })();

    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&dst);
    result
}

#[cfg(unix)]
pub(crate) fn find_data_ranges(file: &File, logical_bytes: u64) -> Vec<(u64, u64)> {
    use std::os::unix::io::AsRawFd;

    #[cfg(target_os = "linux")]
    const SEEK_DATA: libc::c_int = 3;
    #[cfg(target_os = "linux")]
    const SEEK_HOLE: libc::c_int = 4;
    #[cfg(target_os = "macos")]
    const SEEK_DATA: libc::c_int = 4;
    #[cfg(target_os = "macos")]
    const SEEK_HOLE: libc::c_int = 3;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let fd = file.as_raw_fd();
        let mut ranges = Vec::new();
        let mut offset = 0i64;
        let end = logical_bytes as i64;
        while offset < end {
            let data_start = unsafe { libc::lseek(fd, offset, SEEK_DATA) };
            if data_start < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENXIO) {
                    break;
                }
                // SEEK_DATA unsupported: scan entire file
                return vec![(0, logical_bytes)];
            }
            if data_start >= end {
                break;
            }
            let hole_start = unsafe { libc::lseek(fd, data_start, SEEK_HOLE) };
            let data_end = if hole_start < 0 {
                end
            } else {
                hole_start.min(end)
            };
            if data_end > data_start {
                ranges.push((data_start as u64, data_end as u64));
            }
            offset = data_end;
        }
        ranges
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = file;
        vec![(0, logical_bytes)]
    }
}

#[cfg(windows)]
pub(crate) fn find_data_ranges(file: &File, logical_bytes: u64) -> Vec<(u64, u64)> {
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        FILE_ALLOCATED_RANGE_BUFFER, FSCTL_QUERY_ALLOCATED_RANGES,
    };

    let query = FILE_ALLOCATED_RANGE_BUFFER {
        FileOffset: 0,
        Length: logical_bytes as i64,
    };
    let mut out = vec![
        FILE_ALLOCATED_RANGE_BUFFER {
            FileOffset: 0,
            Length: 0,
        };
        256
    ];
    let mut bytes_returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle() as _,
            FSCTL_QUERY_ALLOCATED_RANGES,
            &query as *const _ as *const _,
            size_of::<FILE_ALLOCATED_RANGE_BUFFER>() as u32,
            out.as_mut_ptr() as *mut _,
            (out.len() * size_of::<FILE_ALLOCATED_RANGE_BUFFER>()) as u32,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return vec![(0, logical_bytes)];
    }
    let count = (bytes_returned as usize) / size_of::<FILE_ALLOCATED_RANGE_BUFFER>();
    out.truncate(count);
    out.into_iter()
        .filter(|r| r.Length > 0)
        .map(|r| {
            let s = r.FileOffset as u64;
            let e = s.saturating_add(r.Length as u64).min(logical_bytes);
            (s, e)
        })
        .collect()
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn find_data_ranges(_file: &File, logical_bytes: u64) -> Vec<(u64, u64)> {
    vec![(0, logical_bytes)]
}

#[cfg(target_os = "linux")]
fn detect_filesystem(dir: &Path) -> (FilesystemKind, u64) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) else {
        return (FilesystemKind::Other("invalid-path".to_string()), DEFAULT_BLOCK_SIZE);
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stat) } != 0 {
        return (FilesystemKind::Other("unknown".to_string()), DEFAULT_BLOCK_SIZE);
    }
    let block_size = (stat.f_bsize as u64).max(DEFAULT_BLOCK_SIZE);
    // Use i64/u64 comparison to stay portable across 32/64-bit Linux targets.
    let f_type = stat.f_type as u64;
    let kind = match f_type {
        0x9123_683E => FilesystemKind::Btrfs,
        0x5846_5342 => FilesystemKind::Xfs,
        0x0000_EF53 => FilesystemKind::Ext4,
        0x0102_1994 => FilesystemKind::Tmpfs,
        other => FilesystemKind::Other(format!("linux-magic-0x{other:x}")),
    };
    (kind, block_size)
}

#[cfg(target_os = "macos")]
fn detect_filesystem(dir: &Path) -> (FilesystemKind, u64) {
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) else {
        return (FilesystemKind::Other("invalid-path".to_string()), DEFAULT_BLOCK_SIZE);
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stat) } != 0 {
        return (FilesystemKind::Other("unknown".to_string()), DEFAULT_BLOCK_SIZE);
    }
    let block_size = (stat.f_bsize as u64).max(DEFAULT_BLOCK_SIZE);
    let name = unsafe { CStr::from_ptr(stat.f_fstypename.as_ptr()) }
        .to_string_lossy()
        .to_ascii_lowercase();
    let kind = match name.as_str() {
        "apfs" => FilesystemKind::Apfs,
        other => FilesystemKind::Other(other.to_string()),
    };
    (kind, block_size)
}

#[cfg(windows)]
fn windows_volume_root_wide(dir: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Component;

    let abs = fs::canonicalize(dir).unwrap_or_else(|_| {
        if dir.is_absolute() {
            dir.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(dir))
                .unwrap_or_else(|_| dir.to_path_buf())
        }
    });
    let s = abs.to_string_lossy();
    let stripped = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        abs
    };

    let mut root_path = PathBuf::new();
    for comp in stripped.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => root_path.push(comp.as_os_str()),
            _ => break,
        }
    }
    if root_path.as_os_str().is_empty() {
        root_path = stripped;
    }

    let mut root: Vec<u16> = root_path.as_os_str().encode_wide().collect();
    if !root.ends_with(&[b'\\' as u16]) {
        root.push(b'\\' as u16);
    }
    root.push(0);
    root
}

#[cfg(windows)]
fn detect_filesystem(dir: &Path) -> (FilesystemKind, u64) {
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceW, GetVolumeInformationW};

    let root = windows_volume_root_wide(dir);

    let mut fs_name_buf = [0u16; 64];
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_name_buf.as_mut_ptr(),
            fs_name_buf.len() as u32,
        )
    };
    let kind = if ok != 0 {
        let len = fs_name_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(fs_name_buf.len());
        let name = String::from_utf16_lossy(&fs_name_buf[..len]);
        match name.to_ascii_lowercase().as_str() {
            "refs" => FilesystemKind::Refs,
            "ntfs" => FilesystemKind::Ntfs,
            _ => FilesystemKind::Other(name),
        }
    } else {
        FilesystemKind::Other("unknown".to_string())
    };

    let mut spc = 0u32;
    let mut bps = 0u32;
    let mut fc = 0u32;
    let mut tc = 0u32;
    let block_size = unsafe {
        if GetDiskFreeSpaceW(root.as_ptr(), &mut spc, &mut bps, &mut fc, &mut tc) != 0 {
            u64::from(spc).saturating_mul(u64::from(bps)).max(DEFAULT_BLOCK_SIZE)
        } else {
            DEFAULT_BLOCK_SIZE
        }
    };
    (kind, block_size)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn detect_filesystem(_dir: &Path) -> (FilesystemKind, u64) {
    (FilesystemKind::Other("unknown".to_string()), DEFAULT_BLOCK_SIZE)
}

#[cfg(target_os = "linux")]
fn platform_clone_reflink(src: &Path, dst: &Path) -> StoreResult<ReflinkMechanism> {
    use std::os::unix::io::AsRawFd;

    // _IOW(0x94, 9, int)
    const FICLONE: u64 = 0x4004_9409;

    let src_file = File::open(src).map_err(|e| StoreError::io_path(src, e))?;
    let dst_file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)
        .map_err(|e| StoreError::io_path(dst, e))?;

    let ret = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE as _, src_file.as_raw_fd()) };
    if ret == 0 {
        return Ok(ReflinkMechanism::LinuxFiclone);
    }

    let err = io::Error::last_os_error();
    let errno = err.raw_os_error().unwrap_or(0);
    if matches!(
        errno,
        libc::EOPNOTSUPP | libc::EXDEV | libc::EINVAL | libc::ENOSYS | libc::ENOTTY
    ) {
        return Err(StoreError::ReflinkUnsupported {
            path: dst.to_path_buf(),
            reason: err.to_string(),
        });
    }
    Err(StoreError::io_path(dst, err))
}

#[cfg(target_os = "macos")]
fn platform_clone_reflink(src: &Path, dst: &Path) -> StoreResult<ReflinkMechanism> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    unsafe extern "C" {
        fn clonefile(
            src: *const libc::c_char,
            dst: *const libc::c_char,
            flags: u32,
        ) -> libc::c_int;
    }

    let src_c = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| StoreError::InvalidArgument("src path contains NUL".to_string()))?;
    let dst_c = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| StoreError::InvalidArgument("dst path contains NUL".to_string()))?;

    let _ = fs::remove_file(dst);
    let ret = unsafe { clonefile(src_c.as_ptr(), dst_c.as_ptr(), 0) };
    if ret == 0 {
        return Ok(ReflinkMechanism::MacosClonefile);
    }

    let err = io::Error::last_os_error();
    let errno = err.raw_os_error().unwrap_or(0);
    if matches!(
        errno,
        libc::ENOTSUP | libc::EXDEV | libc::EINVAL | libc::ENOSYS
    ) {
        return Err(StoreError::ReflinkUnsupported {
            path: dst.to_path_buf(),
            reason: err.to_string(),
        });
    }
    Err(StoreError::io_path(dst, err))
}

#[cfg(windows)]
fn platform_clone_reflink(src: &Path, dst: &Path) -> StoreResult<ReflinkMechanism> {
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        DUPLICATE_EXTENTS_DATA, FSCTL_DUPLICATE_EXTENTS_TO_FILE,
    };

    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let (fs_kind, cluster_size) = detect_filesystem(parent);
    let cap = windows_probe_reflink(parent, fs_kind, cluster_size)?;
    if !cap.supported {
        return Err(StoreError::ReflinkUnsupported {
            path: dst.to_path_buf(),
            reason: cap.detail,
        });
    }
    let src_file = File::open(src).map_err(|e| StoreError::io_path(src, e))?;
    let logical_size = src_file
        .metadata()
        .map_err(|e| StoreError::io_path(src, e))?
        .len();

    let dst_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)
        .map_err(|e| StoreError::io_path(dst, e))?;

    windows_mark_sparse(&dst_file, dst)?;
    let aligned_eof = logical_size
        .div_ceil(cluster_size)
        .saturating_mul(cluster_size);
    dst_file
        .set_len(aligned_eof)
        .map_err(|e| StoreError::io_path(dst, e))?;

    // ReFS limits each FSCTL_DUPLICATE_EXTENTS_TO_FILE call to < 4 GiB.
    let max_chunk = align_down((u32::MAX as u64).saturating_sub(cluster_size), cluster_size)
        .max(cluster_size);
    let allocated = find_data_ranges(&src_file, logical_size);
    let src_handle = src_file.as_raw_handle() as _;
    let dst_handle = dst_file.as_raw_handle() as _;

    for (start, end) in allocated {
        let r_start = align_down(start, cluster_size);
        let r_end = end.div_ceil(cluster_size).saturating_mul(cluster_size).min(aligned_eof);
        let mut cursor = r_start;
        while cursor < r_end {
            let chunk = (r_end - cursor).min(max_chunk);
            let req = DUPLICATE_EXTENTS_DATA {
                FileHandle: src_handle,
                SourceFileOffset: cursor as i64,
                TargetFileOffset: cursor as i64,
                ByteCount: chunk as i64,
            };
            let mut returned = 0u32;
            let ok = unsafe {
                DeviceIoControl(
                    dst_handle,
                    FSCTL_DUPLICATE_EXTENTS_TO_FILE,
                    &req as *const _ as *const _,
                    size_of::<DUPLICATE_EXTENTS_DATA>() as u32,
                    std::ptr::null_mut(),
                    0,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                return Err(StoreError::ReflinkUnsupported {
                    path: dst.to_path_buf(),
                    reason: format!("FSCTL_DUPLICATE_EXTENTS_TO_FILE failed: {err}"),
                });
            }
            cursor += chunk;
        }
    }

    dst_file
        .set_len(logical_size)
        .map_err(|e| StoreError::io_path(dst, e))?;
    Ok(ReflinkMechanism::WindowsDuplicateExtents)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn platform_clone_reflink(_src: &Path, dst: &Path) -> StoreResult<ReflinkMechanism> {
    Err(StoreError::ReflinkUnsupported {
        path: dst.to_path_buf(),
        reason: "reflink not supported on this OS".to_string(),
    })
}

#[cfg(target_os = "linux")]
fn platform_punch_hole(file: &File, offset: u64, len: u64, path: &Path) -> StoreResult<bool> {
    use std::os::unix::io::AsRawFd;

    const FALLOC_FL_KEEP_SIZE: libc::c_int = 0x01;
    const FALLOC_FL_PUNCH_HOLE: libc::c_int = 0x02;

    let ret = unsafe {
        libc::fallocate(
            file.as_raw_fd(),
            FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
            offset as libc::off_t,
            len as libc::off_t,
        )
    };
    if ret == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    let errno = err.raw_os_error().unwrap_or(0);
    if matches!(errno, libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL) {
        return Ok(false);
    }
    Err(StoreError::io_path(path, err))
}

#[cfg(target_os = "macos")]
fn platform_punch_hole(file: &File, offset: u64, len: u64, path: &Path) -> StoreResult<bool> {
    use std::os::unix::io::AsRawFd;

    const F_PUNCHHOLE: libc::c_int = 99;

    #[repr(C)]
    struct FPunchHole {
        fp_flags: u32,
        reserved: u32,
        fp_offset: i64,
        fp_length: i64,
    }

    let req = FPunchHole {
        fp_flags: 0,
        reserved: 0,
        fp_offset: offset as i64,
        fp_length: len as i64,
    };
    let ret = unsafe { libc::fcntl(file.as_raw_fd(), F_PUNCHHOLE, &req) };
    if ret == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    let errno = err.raw_os_error().unwrap_or(0);
    if matches!(errno, libc::ENOTSUP | libc::EINVAL) {
        return Ok(false);
    }
    Err(StoreError::io_path(path, err))
}

#[cfg(windows)]
fn platform_punch_hole(file: &File, offset: u64, len: u64, path: &Path) -> StoreResult<bool> {
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{FILE_ZERO_DATA_INFORMATION, FSCTL_SET_ZERO_DATA};

    let info = FILE_ZERO_DATA_INFORMATION {
        FileOffset: offset as i64,
        BeyondFinalZero: offset.saturating_add(len) as i64,
    };
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle() as _,
            FSCTL_SET_ZERO_DATA,
            &info as *const _ as *const _,
            size_of::<FILE_ZERO_DATA_INFORMATION>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        return Ok(true);
    }
    let _ = path;
    Ok(false)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn platform_punch_hole(_file: &File, _offset: u64, _len: u64, _path: &Path) -> StoreResult<bool> {
    Ok(false)
}

#[cfg(windows)]
fn windows_probe_reflink(
    existing: &Path,
    fs_kind: FilesystemKind,
    block_size: u64,
) -> StoreResult<ReflinkCapability> {
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;

    const FILE_SUPPORTS_BLOCK_REFCOUNTING: u32 = 0x0800_0000;

    let root = windows_volume_root_wide(existing);

    let mut flags = 0u32;
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut flags,
            std::ptr::null_mut(),
            0,
        )
    };
    let supported = ok != 0 && (flags & FILE_SUPPORTS_BLOCK_REFCOUNTING) != 0;
    Ok(ReflinkCapability {
        supported,
        mechanism: if supported {
            ReflinkMechanism::WindowsDuplicateExtents
        } else {
            ReflinkMechanism::CopyFallback
        },
        filesystem: fs_kind,
        block_size,
        detail: if supported {
            "volume reports FILE_SUPPORTS_BLOCK_REFCOUNTING".to_string()
        } else {
            "volume does not support block refcounting".to_string()
        },
    })
}

#[cfg(windows)]
fn windows_mark_sparse(file: &File, path: &Path) -> StoreResult<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;

    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle() as _,
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(StoreError::io_path(path, io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(windows)]
fn windows_compressed_file_size(path: &Path) -> StoreResult<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut high = 0u32;
    let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
    if low == INVALID_FILE_SIZE {
        let code = unsafe { GetLastError() };
        if code != 0 {
            return Err(StoreError::io_path(
                path,
                io::Error::from_raw_os_error(code as i32),
            ));
        }
    }
    Ok((u64::from(high) << 32) | u64::from(low))
}
