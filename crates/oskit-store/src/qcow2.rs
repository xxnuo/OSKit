use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::{StoreError, StoreResult};

pub const QCOW2_CLUSTER_BITS: u32 = 18; // 256 KiB
pub const QCOW2_CLUSTER_SIZE: u64 = 1 << QCOW2_CLUSTER_BITS;
pub const QCOW2_SUBCLUSTER_SIZE: u64 = QCOW2_CLUSTER_SIZE / 32; // 8 KiB (extended_l2=on)
pub const QCOW2_CREATE_OPTIONS: &str = "cluster_size=256k,lazy_refcounts=on,extended_l2=on";

const QCOW2_MAGIC: &[u8; 4] = b"QFI\xfb";
const QCOW2_VERSION_2: u32 = 2;
const QCOW2_VERSION_3: u32 = 3;
const QCOW2_HEADER_LEN_V3: u32 = 104;
const QCOW2_EXT_BACKING_FMT: u32 = 0xE279_2ACA;
const QCOW2_COMPAT_LAZY_REFCOUNTS: u64 = 1 << 0;
const QCOW2_INCOMPAT_DIRTY: u64 = 1 << 0;
const QCOW2_INCOMPAT_COMPRESSION: u64 = 1 << 3;
const QCOW2_INCOMPAT_EXTL2: u64 = 1 << 4;
const QCOW2_REFCOUNT_ORDER_16BIT: u32 = 4;
const QCOW2_OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;
const QCOW2_OFLAG_COMPRESSED: u64 = 1 << 62;
const QCOW2_MIN_CLUSTER_BITS: u32 = 9;
const QCOW2_MAX_CLUSTER_BITS: u32 = 21;
/// qcow2 specification maximum backing file name length (1023 bytes).
const QCOW2_MAX_BACKING_SIZE: usize = 1023;
/// Hard ceiling on L1 table allocation (64 MiB = 8,388,608 entries) to prevent header OOM.
const QCOW2_MAX_L1_TABLE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Qcow2CreateMethod {
    QemuImg,
    NativeRustHeader,
}

/// Locate `qemu-img` via `OSKIT_QEMU_IMG` or `PATH`.
pub fn find_qemu_img() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("OSKIT_QEMU_IMG") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(if cfg!(windows) {
            "qemu-img.exe"
        } else {
            "qemu-img"
        });
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Create a single-layer `qcow2 v3` overlay backed by `base_raw` with:
/// `cluster_size=256k,lazy_refcounts=on,extended_l2=on`.
/// Prefers `qemu-img`, falling back to the pure-Rust minimal valid qcow2 v3 writer.
pub fn create_qcow2_overlay(
    base_raw: &Path,
    overlay_path: &Path,
    virtual_size_bytes: Option<u64>,
) -> StoreResult<Qcow2CreateMethod> {
    if let Some(parent) = overlay_path.parent() {
        fs::create_dir_all(parent).map_err(|e| StoreError::io_path(parent, e))?;
    }
    let raw_canon = fs::canonicalize(base_raw).unwrap_or_else(|_| base_raw.to_path_buf());
    #[cfg(windows)]
    let base_abs = {
        let s = raw_canon.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            PathBuf::from(format!(r"\\{rest}"))
        } else if let Some(rest) = s.strip_prefix(r"\\?\") {
            PathBuf::from(rest)
        } else {
            raw_canon
        }
    };
    #[cfg(not(windows))]
    let base_abs = raw_canon;
    let base_size = fs::metadata(&base_abs)
        .map_err(|e| StoreError::io_path(&base_abs, e))?
        .len();
    let target_size = virtual_size_bytes.unwrap_or(base_size);
    if target_size < base_size {
        return Err(StoreError::CannotShrink {
            current: base_size,
            requested: target_size,
        });
    }

    if let Some(qemu_img) = find_qemu_img() {
        let mut cmd = Command::new(qemu_img);
        cmd.arg("create")
            .arg("-f")
            .arg("qcow2")
            .arg("-F")
            .arg("raw")
            .arg("-b")
            .arg(&base_abs)
            .arg("-o")
            .arg(QCOW2_CREATE_OPTIONS)
            .arg(overlay_path);
        if target_size > base_size {
            cmd.arg(target_size.to_string());
        }
        let output = cmd
            .output()
            .map_err(|e| StoreError::Qcow2(format!("failed to execute qemu-img: {e}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            return Err(StoreError::ToolFailed {
                tool: "qemu-img".to_string(),
                detail: format!("{}{}", stderr.trim(), stdout.trim()),
            });
        }
        return Ok(Qcow2CreateMethod::QemuImg);
    }

    create_qcow2_overlay_native(&base_abs, overlay_path, target_size)?;
    Ok(Qcow2CreateMethod::NativeRustHeader)
}

/// Pure-Rust minimal valid `qcow2 v3` overlay generator (`cluster_size=256k`,
/// `lazy_refcounts=on`, `extended_l2=on`, `backing_format=raw`).
pub fn create_qcow2_overlay_native(
    base_raw: &Path,
    overlay_path: &Path,
    virtual_size_bytes: u64,
) -> StoreResult<()> {
    if let Some(parent) = overlay_path.parent() {
        fs::create_dir_all(parent).map_err(|e| StoreError::io_path(parent, e))?;
    }
    let backing_str = base_raw.to_string_lossy();
    let backing_bytes = backing_str.as_bytes();
    if backing_bytes.is_empty() {
        return Err(StoreError::Qcow2("backing file path is empty".to_string()));
    }
    if backing_bytes.len() > QCOW2_MAX_BACKING_SIZE {
        return Err(StoreError::Qcow2(format!(
            "backing file path exceeds qcow2 {QCOW2_MAX_BACKING_SIZE}-byte limit"
        )));
    }

    // Header (104B) + backing format ext (16B) + end-of-ext marker (8B) = 128B.
    let backing_offset = 128u64;
    if backing_offset as usize + backing_bytes.len() > QCOW2_CLUSTER_SIZE as usize {
        return Err(StoreError::Qcow2(
            "backing file path exceeds first qcow2 cluster".to_string(),
        ));
    }

    // With extended_l2=on, each L2 entry is 16 bytes (64-bit addr + 64-bit subcluster bitmap).
    let l2_entries_per_cluster = QCOW2_CLUSTER_SIZE / 16;
    let l1_coverage = l2_entries_per_cluster * QCOW2_CLUSTER_SIZE; // 4 GiB per L1 entry
    let l1_size_u64 = if virtual_size_bytes == 0 {
        0u64
    } else {
        virtual_size_bytes.div_ceil(l1_coverage)
    };
    let l1_size = u32::try_from(l1_size_u64)
        .map_err(|_| StoreError::Qcow2("virtual disk size overflows qcow2 l1_size".to_string()))?;
    let l1_table_bytes = u64::from(l1_size) * 8;
    let l1_clusters = if l1_table_bytes == 0 {
        1u64
    } else {
        l1_table_bytes.div_ceil(QCOW2_CLUSTER_SIZE)
    };

    let l1_table_cluster = 1u64;
    let reftable_cluster = l1_table_cluster + l1_clusters;
    let refblock_cluster = reftable_cluster + 1;
    let total_clusters = refblock_cluster + 1;

    // 16-bit refcounts fit QCOW2_CLUSTER_SIZE / 2 entries per refcount block (131072 clusters).
    if total_clusters > QCOW2_CLUSTER_SIZE / 2 {
        return Err(StoreError::Qcow2(
            "virtual disk size exceeds single native refcount block layout".to_string(),
        ));
    }

    let mut header = vec![0u8; QCOW2_CLUSTER_SIZE as usize];
    header[0..4].copy_from_slice(QCOW2_MAGIC);
    header[4..8].copy_from_slice(&QCOW2_VERSION_3.to_be_bytes());
    header[8..16].copy_from_slice(&backing_offset.to_be_bytes());
    header[16..20].copy_from_slice(&(backing_bytes.len() as u32).to_be_bytes());
    header[20..24].copy_from_slice(&QCOW2_CLUSTER_BITS.to_be_bytes());
    header[24..32].copy_from_slice(&virtual_size_bytes.to_be_bytes());
    header[32..36].copy_from_slice(&0u32.to_be_bytes()); // crypt_method = none
    header[36..40].copy_from_slice(&l1_size.to_be_bytes());
    header[40..48].copy_from_slice(&(l1_table_cluster * QCOW2_CLUSTER_SIZE).to_be_bytes());
    header[48..56].copy_from_slice(&(reftable_cluster * QCOW2_CLUSTER_SIZE).to_be_bytes());
    header[56..60].copy_from_slice(&1u32.to_be_bytes()); // refcount_table_clusters
    header[60..64].copy_from_slice(&0u32.to_be_bytes()); // nb_snapshots
    header[64..72].copy_from_slice(&0u64.to_be_bytes()); // snapshots_offset
    header[72..80].copy_from_slice(&QCOW2_INCOMPAT_EXTL2.to_be_bytes());
    header[80..88].copy_from_slice(&QCOW2_COMPAT_LAZY_REFCOUNTS.to_be_bytes());
    header[88..96].copy_from_slice(&0u64.to_be_bytes()); // autoclear_features
    header[96..100].copy_from_slice(&QCOW2_REFCOUNT_ORDER_16BIT.to_be_bytes());
    header[100..104].copy_from_slice(&QCOW2_HEADER_LEN_V3.to_be_bytes());

    // Extension: backing file format = "raw" (padded to 8 bytes).
    header[104..108].copy_from_slice(&QCOW2_EXT_BACKING_FMT.to_be_bytes());
    header[108..112].copy_from_slice(&3u32.to_be_bytes());
    header[112..115].copy_from_slice(b"raw");
    // Bytes 115..120 remain zero padding; bytes 120..128 are end-of-extensions (0, 0).

    header[backing_offset as usize..backing_offset as usize + backing_bytes.len()]
        .copy_from_slice(backing_bytes);

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(overlay_path)
        .map_err(|e| StoreError::io_path(overlay_path, e))?;
    file.set_len(total_clusters * QCOW2_CLUSTER_SIZE)
        .map_err(|e| StoreError::io_path(overlay_path, e))?;

    file.seek(SeekFrom::Start(0))
        .map_err(|e| StoreError::io_path(overlay_path, e))?;
    file.write_all(&header)
        .map_err(|e| StoreError::io_path(overlay_path, e))?;

    // Refcount table entry 0 -> refcount block cluster offset.
    file.seek(SeekFrom::Start(reftable_cluster * QCOW2_CLUSTER_SIZE))
        .map_err(|e| StoreError::io_path(overlay_path, e))?;
    file.write_all(&(refblock_cluster * QCOW2_CLUSTER_SIZE).to_be_bytes())
        .map_err(|e| StoreError::io_path(overlay_path, e))?;

    // Refcount block: mark clusters 0..total_clusters each as refcount = 1 (u16 BE).
    file.seek(SeekFrom::Start(refblock_cluster * QCOW2_CLUSTER_SIZE))
        .map_err(|e| StoreError::io_path(overlay_path, e))?;
    let mut refs = Vec::with_capacity((total_clusters as usize) * 2);
    for _ in 0..total_clusters {
        refs.extend_from_slice(&1u16.to_be_bytes());
    }
    file.write_all(&refs)
        .map_err(|e| StoreError::io_path(overlay_path, e))?;

    Ok(())
}

/// Resize an existing qcow2 overlay (growing `virtual_size`), preferring `qemu-img resize`
/// and falling back to an in-place header update when the new L1 table fits in the existing L1 cluster(s).
pub fn resize_qcow2(overlay_path: &Path, target_size_bytes: u64) -> StoreResult<()> {
    if let Some(qemu_img) = find_qemu_img() {
        let output = Command::new(qemu_img)
            .arg("resize")
            .arg("-f")
            .arg("qcow2")
            .arg(overlay_path)
            .arg(target_size_bytes.to_string())
            .output()
            .map_err(|e| StoreError::Qcow2(format!("failed to execute qemu-img resize: {e}")))?;
        if !output.status.success() {
            return Err(StoreError::ToolFailed {
                tool: "qemu-img".to_string(),
                detail: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        return Ok(());
    }
    resize_qcow2_native(overlay_path, target_size_bytes)
}

/// Pure-Rust in-place qcow2 header resize (when the new L1 table fits in the existing L1 clusters).
pub fn resize_qcow2_native(overlay_path: &Path, target_size_bytes: u64) -> StoreResult<()> {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(overlay_path)
        .map_err(|e| StoreError::io_path(overlay_path, e))?;
    let file_len = f
        .metadata()
        .map_err(|e| StoreError::io_path(overlay_path, e))?
        .len();
    if file_len < 72 {
        return Err(StoreError::Qcow2(
            "qcow2 header truncated (< 72 bytes)".to_string(),
        ));
    }
    let mut hdr = [0u8; 104];
    let hdr_read = file_len.min(104) as usize;
    read_exact_at(&mut f, overlay_path, 0, &mut hdr[..hdr_read])?;
    if &hdr[0..4] != QCOW2_MAGIC {
        return Err(StoreError::Qcow2("invalid qcow2 magic".to_string()));
    }
    let version = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
    if version != QCOW2_VERSION_2 && version != QCOW2_VERSION_3 {
        return Err(StoreError::Qcow2(format!(
            "unsupported qcow2 version {version}"
        )));
    }
    if version == QCOW2_VERSION_3 && hdr_read < 104 {
        return Err(StoreError::Qcow2(
            "qcow2 v3 header truncated (< 104 bytes)".to_string(),
        ));
    }
    let cluster_bits = u32::from_be_bytes(hdr[20..24].try_into().unwrap());
    if !(QCOW2_MIN_CLUSTER_BITS..=QCOW2_MAX_CLUSTER_BITS).contains(&cluster_bits) {
        return Err(StoreError::Qcow2(format!(
            "invalid qcow2 cluster_bits {cluster_bits}"
        )));
    }
    let cur_size = u64::from_be_bytes(hdr[24..32].try_into().unwrap());
    if target_size_bytes < cur_size {
        return Err(StoreError::CannotShrink {
            current: cur_size,
            requested: target_size_bytes,
        });
    }
    if target_size_bytes == cur_size {
        return Ok(());
    }
    let old_l1_size = u32::from_be_bytes(hdr[36..40].try_into().unwrap());
    let cluster_size = 1u64 << cluster_bits;
    let ext_l2 = version == QCOW2_VERSION_3
        && (u64::from_be_bytes(hdr[72..80].try_into().unwrap()) & QCOW2_INCOMPAT_EXTL2) != 0;
    if ext_l2 && cluster_bits < 14 {
        return Err(StoreError::Qcow2(
            "extended_l2 requires cluster_bits >= 14".to_string(),
        ));
    }
    let l2_entry_bytes = if ext_l2 { 16u64 } else { 8u64 };
    let l2_entries_per_cluster = cluster_size / l2_entry_bytes;
    let l1_coverage = l2_entries_per_cluster
        .checked_mul(cluster_size)
        .filter(|&v| v > 0)
        .ok_or_else(|| StoreError::Qcow2("qcow2 l1 coverage overflow".to_string()))?;
    let new_l1_size_u64 = target_size_bytes.div_ceil(l1_coverage);
    let new_l1_size = u32::try_from(new_l1_size_u64)
        .map_err(|_| StoreError::Qcow2("target size overflows qcow2 l1_size".to_string()))?;
    let old_l1_bytes = u64::from(old_l1_size)
        .checked_mul(8)
        .ok_or_else(|| StoreError::Qcow2("qcow2 old l1 table size overflow".to_string()))?;
    let new_l1_bytes = u64::from(new_l1_size)
        .checked_mul(8)
        .ok_or_else(|| StoreError::Qcow2("qcow2 new l1 table size overflow".to_string()))?;
    if new_l1_bytes > QCOW2_MAX_L1_TABLE_BYTES {
        return Err(StoreError::Qcow2(format!(
            "qcow2 resized L1 table ({new_l1_bytes} bytes) exceeds limit"
        )));
    }
    let old_l1_clusters = old_l1_bytes.max(1).div_ceil(cluster_size);
    let new_l1_clusters = new_l1_bytes.max(1).div_ceil(cluster_size);
    if new_l1_clusters > old_l1_clusters {
        return Err(StoreError::Qcow2(
            "qemu-img required to reallocate multi-cluster qcow2 L1 table".to_string(),
        ));
    }
    write_all_at(&mut f, overlay_path, 24, &target_size_bytes.to_be_bytes())?;
    write_all_at(&mut f, overlay_path, 36, &new_l1_size.to_be_bytes())?;
    f.flush().map_err(|e| StoreError::io_path(overlay_path, e))?;
    Ok(())
}

/// Convert a qcow2 overlay + backing chain into a flattened raw disk image.
/// Prefers `qemu-img convert` when available, falling back to [`convert_qcow2_to_raw_native`].
pub fn convert_qcow2_to_raw(overlay_path: &Path, output_raw: &Path) -> StoreResult<()> {
    if let Some(qemu_img) = find_qemu_img() {
        let output = Command::new(qemu_img)
            .arg("convert")
            .arg("-f")
            .arg("qcow2")
            .arg("-O")
            .arg("raw")
            .arg(overlay_path)
            .arg(output_raw)
            .output()
            .map_err(|e| StoreError::Qcow2(format!("failed to execute qemu-img convert: {e}")))?;
        if !output.status.success() {
            return Err(StoreError::ToolFailed {
                tool: "qemu-img".to_string(),
                detail: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        return Ok(());
    }
    convert_qcow2_to_raw_native(overlay_path, output_raw)
}

fn read_exact_at(file: &mut File, path: &Path, offset: u64, buf: &mut [u8]) -> StoreResult<()> {
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(buf))
        .map_err(|e| StoreError::io_path(path, e))
}

fn write_all_at(file: &mut File, path: &Path, offset: u64, buf: &[u8]) -> StoreResult<()> {
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.write_all(buf))
        .map_err(|e| StoreError::io_path(path, e))
}

fn is_all_zero(buf: &[u8]) -> bool {
    let (prefix, aligned, suffix) = unsafe { buf.align_to::<u128>() };
    prefix.iter().all(|&b| b == 0)
        && aligned.iter().all(|&w| w == 0)
        && suffix.iter().all(|&b| b == 0)
}

/// Pure-Rust sparse qcow2 (v2/v3, standard & `extended_l2=on` 32-subcluster) -> raw flattener
/// supporting single-layer raw-backed overlays without requiring `qemu-img` on the host.
pub fn convert_qcow2_to_raw_native(overlay_path: &Path, output_raw: &Path) -> StoreResult<()> {
    if let Some(parent) = output_raw.parent() {
        fs::create_dir_all(parent).map_err(|e| StoreError::io_path(parent, e))?;
    }

    let mut ov = File::open(overlay_path).map_err(|e| StoreError::io_path(overlay_path, e))?;
    let ov_len = ov
        .metadata()
        .map_err(|e| StoreError::io_path(overlay_path, e))?
        .len();
    if ov_len < 72 {
        return Err(StoreError::Qcow2("qcow2 header truncated (< 72 bytes)".to_string()));
    }

    let mut hdr = [0u8; 112];
    let hdr_read = ov_len.min(112) as usize;
    read_exact_at(&mut ov, overlay_path, 0, &mut hdr[..hdr_read])?;

    if &hdr[0..4] != QCOW2_MAGIC {
        return Err(StoreError::Qcow2("invalid qcow2 magic".to_string()));
    }
    let version = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
    if version != QCOW2_VERSION_2 && version != QCOW2_VERSION_3 {
        return Err(StoreError::Qcow2(format!(
            "unsupported qcow2 version {version}"
        )));
    }
    let backing_offset = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
    let backing_size = u32::from_be_bytes(hdr[16..20].try_into().unwrap()) as usize;
    let cluster_bits = u32::from_be_bytes(hdr[20..24].try_into().unwrap());
    if !(QCOW2_MIN_CLUSTER_BITS..=QCOW2_MAX_CLUSTER_BITS).contains(&cluster_bits) {
        return Err(StoreError::Qcow2(format!(
            "invalid qcow2 cluster_bits {cluster_bits}"
        )));
    }
    if backing_size > QCOW2_MAX_BACKING_SIZE {
        return Err(StoreError::Qcow2(format!(
            "qcow2 backing_file_size {backing_size} exceeds {QCOW2_MAX_BACKING_SIZE}-byte limit"
        )));
    }
    if backing_offset != 0
        && backing_size > 0
        && backing_offset
            .checked_add(backing_size as u64)
            .is_none_or(|end| end > ov_len)
    {
        return Err(StoreError::Qcow2(
            "qcow2 backing file name exceeds file bounds".to_string(),
        ));
    }
    let cluster_size = 1u64 << cluster_bits;
    let virtual_size = u64::from_be_bytes(hdr[24..32].try_into().unwrap());
    let crypt_method = u32::from_be_bytes(hdr[32..36].try_into().unwrap());
    if crypt_method != 0 {
        return Err(StoreError::Qcow2(
            "encrypted qcow2 images require qemu-img".to_string(),
        ));
    }
    let l1_size = u32::from_be_bytes(hdr[36..40].try_into().unwrap()) as usize;
    let l1_table_offset = u64::from_be_bytes(hdr[40..48].try_into().unwrap());

    let (ext_l2, compression_type) = if version == QCOW2_VERSION_3 {
        if hdr_read < 104 {
            return Err(StoreError::Qcow2(
                "qcow2 v3 header truncated (< 104 bytes)".to_string(),
            ));
        }
        let incompat = u64::from_be_bytes(hdr[72..80].try_into().unwrap());
        let supported = QCOW2_INCOMPAT_DIRTY | QCOW2_INCOMPAT_COMPRESSION | QCOW2_INCOMPAT_EXTL2;
        if (incompat & !supported) != 0 {
            return Err(StoreError::Qcow2(format!(
                "unsupported qcow2 incompatible_features {incompat:#x}; install qemu-img"
            )));
        }
        let hdr_len = u32::from_be_bytes(hdr[100..104].try_into().unwrap()) as usize;
        let comp_type = if (incompat & QCOW2_INCOMPAT_COMPRESSION) != 0 {
            if hdr_len <= 104 || hdr_read <= 104 {
                return Err(StoreError::Qcow2(
                    "qcow2 compression_type feature set but header_length <= 104".to_string(),
                ));
            }
            hdr[104]
        } else {
            0
        };
        if comp_type > 1 {
            return Err(StoreError::Qcow2(format!(
                "unsupported qcow2 compression_type {comp_type}"
            )));
        }
        let ext = (incompat & QCOW2_INCOMPAT_EXTL2) != 0;
        if ext && cluster_bits < 14 {
            return Err(StoreError::Qcow2(
                "extended_l2 requires cluster_bits >= 14".to_string(),
            ));
        }
        (ext, comp_type)
    } else {
        (false, 0u8)
    };

    // Validate L1 table size against virtual_size, hard cap, and actual file size before allocating.
    let l2_entry_size = if ext_l2 { 16usize } else { 8usize };
    let l2_entries = (cluster_size as usize) / l2_entry_size;
    let l1_coverage = (l2_entries as u64)
        .checked_mul(cluster_size)
        .filter(|&v| v > 0)
        .ok_or_else(|| StoreError::Qcow2("qcow2 l1 coverage overflow".to_string()))?;
    let l1_table_bytes = (l1_size as u64)
        .checked_mul(8)
        .ok_or_else(|| StoreError::Qcow2("qcow2 l1_size overflow".to_string()))?;
    if l1_table_bytes > QCOW2_MAX_L1_TABLE_BYTES {
        return Err(StoreError::Qcow2(format!(
            "qcow2 L1 table size ({l1_table_bytes} bytes) exceeds limit"
        )));
    }
    if l1_size > 0 {
        let min_l1_entries = if virtual_size == 0 {
            0u64
        } else {
            virtual_size.div_ceil(l1_coverage)
        };
        let entries_per_l1_cluster = cluster_size / 8;
        let max_reasonable_l1 = min_l1_entries
            .max(1)
            .div_ceil(entries_per_l1_cluster)
            .saturating_mul(entries_per_l1_cluster);
        if (l1_size as u64) > max_reasonable_l1 {
            return Err(StoreError::Qcow2(format!(
                "qcow2 l1_size {l1_size} exceeds maximum {max_reasonable_l1} for virtual_size {virtual_size}"
            )));
        }
        if l1_table_offset
            .checked_add(l1_table_bytes)
            .is_none_or(|end| end > ov_len)
        {
            return Err(StoreError::Qcow2(
                "qcow2 L1 table extends beyond end of file".to_string(),
            ));
        }
    }

    // Validate backing path BEFORE creating/truncating output file.
    let validated_backing_path = if backing_offset != 0 && backing_size > 0 {
        let mut bpath_bytes = vec![0u8; backing_size];
        read_exact_at(&mut ov, overlay_path, backing_offset, &mut bpath_bytes)?;
        if bpath_bytes.contains(&0) {
            return Err(StoreError::Qcow2(
                "qcow2 backing path contains NUL byte".to_string(),
            ));
        }
        let raw_str = std::str::from_utf8(&bpath_bytes)
            .map_err(|e| StoreError::Qcow2(format!("invalid UTF-8 backing path: {e}")))?;
        let candidate = Path::new(raw_str);
        if !candidate.is_absolute()
            && candidate
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(StoreError::PathEscape {
                path: raw_str.to_string(),
            });
        }
        let backing_path = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            overlay_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(candidate)
        };
        let bmeta = fs::metadata(&backing_path)
            .map_err(|e| StoreError::io_path(&backing_path, e))?;
        if !bmeta.is_file() {
            return Err(StoreError::Qcow2(format!(
                "qcow2 backing path {:?} is not a regular file",
                backing_path
            )));
        }
        Some(backing_path)
    } else {
        None
    };

    let mut out = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(output_raw)
        .map_err(|e| StoreError::io_path(output_raw, e))?;
    out.set_len(virtual_size)
        .map_err(|e| StoreError::io_path(output_raw, e))?;

    // 1. Sparse-copy raw backing file up to `min(backing_len, virtual_size)`.
    let mut backing_copied_limit = 0u64;
    if let Some(backing_path) = validated_backing_path {
        let mut bf = File::open(&backing_path).map_err(|e| StoreError::io_path(&backing_path, e))?;
        let bf_len = bf
            .metadata()
            .map_err(|e| StoreError::io_path(&backing_path, e))?
            .len();
        if bf_len >= 4 {
            let mut magic = [0u8; 4];
            read_exact_at(&mut bf, &backing_path, 0, &mut magic)?;
            if &magic == QCOW2_MAGIC {
                return Err(StoreError::Qcow2(
                    "nested qcow2 backing chain requires qemu-img".to_string(),
                ));
            }
            bf.seek(SeekFrom::Start(0))
                .map_err(|e| StoreError::io_path(&backing_path, e))?;
        }
        let copy_limit = bf_len.min(virtual_size);
        let mut chunk = vec![0u8; (256 * 1024).min(copy_limit.max(1) as usize)];
        let mut pos = 0u64;
        while pos < copy_limit {
            let want = chunk.len().min((copy_limit - pos) as usize);
            bf.read_exact(&mut chunk[..want])
                .map_err(|e| StoreError::io_path(&backing_path, e))?;
            if !is_all_zero(&chunk[..want]) {
                write_all_at(&mut out, output_raw, pos, &chunk[..want])?;
            }
            pos += want as u64;
        }
        backing_copied_limit = copy_limit;
    }

    if l1_size == 0 || virtual_size == 0 {
        out.flush().map_err(|e| StoreError::io_path(output_raw, e))?;
        return Ok(());
    }

    // 2. Apply allocated & zeroed overlay clusters / extended-L2 subclusters.
    let mut l1_raw = vec![0u8; l1_table_bytes as usize];
    read_exact_at(&mut ov, overlay_path, l1_table_offset, &mut l1_raw)?;

    let mut l2_buf = vec![0u8; cluster_size as usize];
    let mut data_buf = vec![0u8; cluster_size as usize];
    let zero_cluster = vec![0u8; cluster_size as usize];

    for l1_idx in 0..l1_size {
        let l1_entry = u64::from_be_bytes(l1_raw[l1_idx * 8..(l1_idx + 1) * 8].try_into().unwrap());
        let l2_off = l1_entry & QCOW2_OFFSET_MASK;
        if l2_off == 0 {
            continue;
        }
        read_exact_at(&mut ov, overlay_path, l2_off, &mut l2_buf)?;

        for l2_idx in 0..l2_entries {
            let guest_off =
                ((l1_idx as u64) * (l2_entries as u64) + (l2_idx as u64)) * cluster_size;
            if guest_off >= virtual_size {
                break;
            }
            let e_off = l2_idx * l2_entry_size;
            let desc = u64::from_be_bytes(l2_buf[e_off..e_off + 8].try_into().unwrap());
            let cluster_valid = cluster_size.min(virtual_size - guest_off) as usize;
            if (desc & QCOW2_OFLAG_COMPRESSED) != 0 {
                // qcow2 spec: `x = 62 - (cluster_bits - 8)`; bits `0..x` = unaligned byte offset,
                // bits `x..62` = additional 512-byte sectors beyond the sector containing `c_off`.
                let csize_bits = cluster_bits - 8;
                let coff_bits = 62 - csize_bits;
                let c_off = desc & ((1u64 << coff_bits) - 1);
                let nb_csectors = ((desc >> coff_bits) & ((1u64 << csize_bits) - 1)) + 1;
                let max_avail = ov_len.saturating_sub(c_off);
                let c_bytes_len = (nb_csectors * 512)
                    .saturating_sub(c_off & 511)
                    .min(max_avail) as usize;
                let mut cbuf = vec![0u8; c_bytes_len];
                read_exact_at(&mut ov, overlay_path, c_off, &mut cbuf)?;
                decompress_qcow2_cluster(
                    compression_type,
                    &cbuf,
                    &mut data_buf[..cluster_valid],
                )?;
                if guest_off < backing_copied_limit || !is_all_zero(&data_buf[..cluster_valid]) {
                    write_all_at(&mut out, output_raw, guest_off, &data_buf[..cluster_valid])?;
                }
                continue;
            }
            let host_off = desc & QCOW2_OFFSET_MASK;

            if !ext_l2 {
                let zero_flag = (desc & 1) != 0;
                if zero_flag {
                    if guest_off < backing_copied_limit {
                        write_all_at(&mut out, output_raw, guest_off, &zero_cluster[..cluster_valid])?;
                    }
                } else if host_off != 0 {
                    read_exact_at(&mut ov, overlay_path, host_off, &mut data_buf[..cluster_valid])?;
                    if guest_off < backing_copied_limit || !is_all_zero(&data_buf[..cluster_valid]) {
                        write_all_at(&mut out, output_raw, guest_off, &data_buf[..cluster_valid])?;
                    }
                }
            } else {
                let bitmap =
                    u64::from_be_bytes(l2_buf[e_off + 8..e_off + 16].try_into().unwrap());
                let alloc_bits = (bitmap & 0xffff_ffff) as u32;
                let zero_bits = (bitmap >> 32) as u32;
                if alloc_bits == 0 && zero_bits == 0 {
                    continue;
                }
                if alloc_bits == 0xffff_ffff && zero_bits == 0 {
                    if host_off == 0 {
                        return Err(StoreError::Qcow2(
                            "corrupt qcow2 extended L2 cluster with zero host offset".to_string(),
                        ));
                    }
                    read_exact_at(&mut ov, overlay_path, host_off, &mut data_buf[..cluster_valid])?;
                    if guest_off < backing_copied_limit || !is_all_zero(&data_buf[..cluster_valid]) {
                        write_all_at(&mut out, output_raw, guest_off, &data_buf[..cluster_valid])?;
                    }
                    continue;
                }
                let sub_size = cluster_size / 32;
                for sub in 0..32u32 {
                    let sub_guest_off = guest_off + (sub as u64) * sub_size;
                    if sub_guest_off >= virtual_size {
                        break;
                    }
                    let sub_len = sub_size.min(virtual_size - sub_guest_off) as usize;
                    let bit = 1u32 << sub;
                    if (zero_bits & bit) != 0 {
                        if sub_guest_off < backing_copied_limit {
                            write_all_at(&mut out, output_raw, sub_guest_off, &zero_cluster[..sub_len])?;
                        }
                    } else if (alloc_bits & bit) != 0 {
                        if host_off == 0 {
                            return Err(StoreError::Qcow2(
                                "corrupt qcow2 extended L2 subcluster with zero host offset"
                                    .to_string(),
                            ));
                        }
                        let sub_host_off = host_off + (sub as u64) * sub_size;
                        read_exact_at(&mut ov, overlay_path, sub_host_off, &mut data_buf[..sub_len])?;
                        if sub_guest_off < backing_copied_limit || !is_all_zero(&data_buf[..sub_len])
                        {
                            write_all_at(&mut out, output_raw, sub_guest_off, &data_buf[..sub_len])?;
                        }
                    }
                }
            }
        }
    }

    out.flush().map_err(|e| StoreError::io_path(output_raw, e))?;
    Ok(())
}

fn decompress_qcow2_cluster(
    compression_type: u8,
    compressed: &[u8],
    dst: &mut [u8],
) -> StoreResult<()> {
    match compression_type {
        0 => {
            let mut dec = flate2::read::DeflateDecoder::new(compressed);
            let mut filled = 0usize;
            while filled < dst.len() {
                let n = dec
                    .read(&mut dst[filled..])
                    .map_err(|e| StoreError::Qcow2(format!("qcow2 deflate cluster error: {e}")))?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled < dst.len() {
                return Err(StoreError::Qcow2(format!(
                    "qcow2 deflate cluster underrun ({filled} < {})",
                    dst.len()
                )));
            }
            Ok(())
        }
        1 => {
            // Zstd compressed clusters may consist of one or more concatenated zstd frames.
            let mut cursor = std::io::Cursor::new(compressed);
            let mut filled = 0usize;
            while filled < dst.len() {
                let before_pos = cursor.position();
                let mut dec = ruzstd::decoding::StreamingDecoder::new(&mut cursor)
                    .map_err(|e| StoreError::Qcow2(format!("qcow2 zstd cluster init error: {e}")))?;
                loop {
                    if filled >= dst.len() {
                        break;
                    }
                    let n = dec
                        .read(&mut dst[filled..])
                        .map_err(|e| StoreError::Qcow2(format!("qcow2 zstd cluster error: {e}")))?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                if cursor.position() as usize >= compressed.len() || cursor.position() == before_pos
                {
                    break;
                }
            }
            if filled < dst.len() {
                return Err(StoreError::Qcow2(format!(
                    "qcow2 zstd cluster underrun ({filled} < {})",
                    dst.len()
                )));
            }
            Ok(())
        }
        other => Err(StoreError::Qcow2(format!(
            "unsupported qcow2 compression_type {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_qcow2_v3_extl2_flatten_matches_backing_writes_zeroes_and_qemu_img() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join(".tmp")
            .join(format!("qcow2-native-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let base_raw = dir.join("base.raw");
        let overlay = dir.join("overlay.qcow2");
        let flat_native = dir.join("flat-native.raw");

        let base_size = 4 * QCOW2_CLUSTER_SIZE; // 1 MiB
        let grown_size = 8 * QCOW2_CLUSTER_SIZE; // 2 MiB
        {
            let mut bf = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&base_raw)
                .unwrap();
            bf.set_len(base_size).unwrap();
            // Cluster 0: subcluster 0 = 0x11, subcluster 1 = 0x22, subcluster 2 = 0x33
            write_all_at(&mut bf, &base_raw, 0, &vec![0x11u8; QCOW2_SUBCLUSTER_SIZE as usize]).unwrap();
            write_all_at(
                &mut bf,
                &base_raw,
                QCOW2_SUBCLUSTER_SIZE,
                &vec![0x22u8; QCOW2_SUBCLUSTER_SIZE as usize],
            )
            .unwrap();
            write_all_at(
                &mut bf,
                &base_raw,
                2 * QCOW2_SUBCLUSTER_SIZE,
                &vec![0x33u8; QCOW2_SUBCLUSTER_SIZE as usize],
            )
            .unwrap();
            // Cluster 2: filled with 0x77 (untouched in overlay -> must survive)
            write_all_at(
                &mut bf,
                &base_raw,
                2 * QCOW2_CLUSTER_SIZE,
                &vec![0x77u8; QCOW2_CLUSTER_SIZE as usize],
            )
            .unwrap();
        }

        create_qcow2_overlay_native(&base_raw, &overlay, grown_size).unwrap();

        // Populate L1[0] -> L2 cluster 4, data cluster 5 (for guest cluster 0) and data cluster 6 (for guest cluster 6 beyond base_size).
        {
            let mut ov = OpenOptions::new().read(true).write(true).open(&overlay).unwrap();
            let l2_cluster = 4u64;
            let data_c0 = 5u64;
            let data_c6 = 6u64;
            ov.set_len(7 * QCOW2_CLUSTER_SIZE).unwrap();

            // L1[0] -> l2_cluster (with OFLAG_COPIED bit 63 set as QEMU does)
            let l1_val = (1u64 << 63) | (l2_cluster * QCOW2_CLUSTER_SIZE);
            write_all_at(&mut ov, &overlay, QCOW2_CLUSTER_SIZE, &l1_val.to_be_bytes()).unwrap();

            // Guest cluster 0: subcluster 0 allocated (0xAA), subcluster 1 zeroed (overwriting 0x22!), subcluster 2 untouched (stays 0x33!)
            let c0_desc = (1u64 << 63) | (data_c0 * QCOW2_CLUSTER_SIZE);
            let c0_bitmap: u64 = (1u64 << 0) | (1u64 << (32 + 1));
            let mut l2_e0 = [0u8; 16];
            l2_e0[0..8].copy_from_slice(&c0_desc.to_be_bytes());
            l2_e0[8..16].copy_from_slice(&c0_bitmap.to_be_bytes());
            write_all_at(&mut ov, &overlay, l2_cluster * QCOW2_CLUSTER_SIZE, &l2_e0).unwrap();
            write_all_at(
                &mut ov,
                &overlay,
                data_c0 * QCOW2_CLUSTER_SIZE,
                &vec![0xAAu8; QCOW2_SUBCLUSTER_SIZE as usize],
            )
            .unwrap();

            // Guest cluster 6 (in grown region > base_size): full cluster allocated (0xCC)
            let c6_desc = (1u64 << 63) | (data_c6 * QCOW2_CLUSTER_SIZE);
            let c6_bitmap: u64 = 0xffff_ffff;
            let mut l2_e6 = [0u8; 16];
            l2_e6[0..8].copy_from_slice(&c6_desc.to_be_bytes());
            l2_e6[8..16].copy_from_slice(&c6_bitmap.to_be_bytes());
            write_all_at(
                &mut ov,
                &overlay,
                l2_cluster * QCOW2_CLUSTER_SIZE + 6 * 16,
                &l2_e6,
            )
            .unwrap();
            write_all_at(
                &mut ov,
                &overlay,
                data_c6 * QCOW2_CLUSTER_SIZE,
                &vec![0xCCu8; QCOW2_CLUSTER_SIZE as usize],
            )
            .unwrap();
        }

        convert_qcow2_to_raw_native(&overlay, &flat_native).unwrap();
        let flat_bytes = fs::read(&flat_native).unwrap();
        assert_eq!(flat_bytes.len() as u64, grown_size);
        let sub = QCOW2_SUBCLUSTER_SIZE as usize;
        assert!(flat_bytes[0..sub].iter().all(|&b| b == 0xAA));
        assert!(flat_bytes[sub..2 * sub].iter().all(|&b| b == 0x00));
        assert!(flat_bytes[2 * sub..3 * sub].iter().all(|&b| b == 0x33));
        let c2 = (2 * QCOW2_CLUSTER_SIZE) as usize;
        let csz = QCOW2_CLUSTER_SIZE as usize;
        assert!(flat_bytes[c2..c2 + csz].iter().all(|&b| b == 0x77));
        let c6 = (6 * QCOW2_CLUSTER_SIZE) as usize;
        assert!(flat_bytes[c6..c6 + csz].iter().all(|&b| b == 0xCC));

        // Cross-check bit-for-bit parity against `qemu-img convert` when installed on host.
        if let Some(qemu_img) = find_qemu_img() {
            let flat_qemu = dir.join("flat-qemu.raw");
            let st = Command::new(qemu_img)
                .args(["convert", "-f", "qcow2", "-O", "raw"])
                .arg(&overlay)
                .arg(&flat_qemu)
                .status()
                .unwrap();
            if st.success() {
                assert_eq!(flat_bytes, fs::read(&flat_qemu).unwrap());
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_qcow2_compressed_clusters_deflate_and_zstd_match_qemu_img() {
        let Some(qemu_img) = find_qemu_img() else {
            return;
        };
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join(".tmp")
            .join(format!("qcow2-comp-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let src_raw = dir.join("src.raw");
        let mut raw_data = vec![0u8; 512 * 1024];
        for (i, b) in raw_data[..192 * 1024].iter_mut().enumerate() {
            *b = ((i * 31 + 7) & 0xFF) as u8;
        }
        for (i, b) in raw_data[256 * 1024..384 * 1024].iter_mut().enumerate() {
            *b = ((i * 13 + 99) & 0xFF) as u8;
        }
        fs::write(&src_raw, &raw_data).unwrap();

        for ctype in ["zlib", "zstd"] {
            let qcow = dir.join(format!("comp-{ctype}.qcow2"));
            let out_raw = dir.join(format!("flat-{ctype}.raw"));
            let st = Command::new(&qemu_img)
                .args([
                    "convert",
                    "-c",
                    "-f",
                    "raw",
                    "-O",
                    "qcow2",
                    "-o",
                    &format!("compression_type={ctype}"),
                ])
                .arg(&src_raw)
                .arg(&qcow)
                .status()
                .unwrap();
            if !st.success() {
                continue;
            }
            convert_qcow2_to_raw_native(&qcow, &out_raw).unwrap();
            assert_eq!(fs::read(&out_raw).unwrap(), raw_data, "mismatch for {ctype}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn qcow2_rejects_malformed_cluster_bits_huge_l1_long_backing_and_parent_escape() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join(".tmp")
            .join(format!("qcow2-hardening-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let make_header = |cluster_bits: u32,
                           virtual_size: u64,
                           l1_size: u32,
                           l1_off: u64,
                           backing_off: u64,
                           backing_size: u32| {
            let mut hdr = vec![0u8; 4096];
            hdr[0..4].copy_from_slice(QCOW2_MAGIC);
            hdr[4..8].copy_from_slice(&QCOW2_VERSION_3.to_be_bytes());
            hdr[8..16].copy_from_slice(&backing_off.to_be_bytes());
            hdr[16..20].copy_from_slice(&backing_size.to_be_bytes());
            hdr[20..24].copy_from_slice(&cluster_bits.to_be_bytes());
            hdr[24..32].copy_from_slice(&virtual_size.to_be_bytes());
            hdr[36..40].copy_from_slice(&l1_size.to_be_bytes());
            hdr[40..48].copy_from_slice(&l1_off.to_be_bytes());
            hdr[96..100].copy_from_slice(&QCOW2_REFCOUNT_ORDER_16BIT.to_be_bytes());
            hdr[100..104].copy_from_slice(&QCOW2_HEADER_LEN_V3.to_be_bytes());
            hdr
        };

        let out_raw = dir.join("out.raw");

        // 1. Invalid cluster_bits (64 -> shift panic if unchecked, 4 -> < 9).
        for bad_bits in [0u32, 4, 22, 64, 255] {
            let p = dir.join(format!("bad-bits-{bad_bits}.qcow2"));
            fs::write(&p, make_header(bad_bits, 1024 * 1024, 1, 512, 0, 0)).unwrap();
            assert!(matches!(
                resize_qcow2_native(&p, 2 * 1024 * 1024),
                Err(StoreError::Qcow2(_))
            ));
            assert!(matches!(
                convert_qcow2_to_raw_native(&p, &out_raw),
                Err(StoreError::Qcow2(_))
            ));
        }

        // 2. Huge l1_size (u32::MAX -> 32 GiB OOM if unchecked).
        let huge_l1 = dir.join("huge-l1.qcow2");
        fs::write(&huge_l1, make_header(16, 1024 * 1024, u32::MAX, 512, 0, 0)).unwrap();
        assert!(matches!(
            convert_qcow2_to_raw_native(&huge_l1, &out_raw),
            Err(StoreError::Qcow2(_))
        ));

        // 3. backing_size > 1023 must be rejected.
        let long_backing = dir.join("long-backing.qcow2");
        fs::write(&long_backing, make_header(16, 1024 * 1024, 0, 0, 128, 2000)).unwrap();
        assert!(matches!(
            convert_qcow2_to_raw_native(&long_backing, &out_raw),
            Err(StoreError::Qcow2(_))
        ));

        // 4. Relative backing path with `..` traversal must be rejected as PathEscape.
        let escape_backing = dir.join("escape-backing.qcow2");
        let bstr = b"../../etc/passwd";
        let mut hdr = make_header(16, 1024 * 1024, 0, 0, 128, bstr.len() as u32);
        hdr[128..128 + bstr.len()].copy_from_slice(bstr);
        fs::write(&escape_backing, hdr).unwrap();
        assert!(matches!(
            convert_qcow2_to_raw_native(&escape_backing, &out_raw),
            Err(StoreError::PathEscape { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
