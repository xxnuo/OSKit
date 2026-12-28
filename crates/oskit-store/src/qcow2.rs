use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::{StoreError, StoreResult};

pub const QCOW2_CLUSTER_BITS: u32 = 18; // 256 KiB
pub const QCOW2_CLUSTER_SIZE: u64 = 1 << QCOW2_CLUSTER_BITS;
pub const QCOW2_SUBCLUSTER_SIZE: u64 = QCOW2_CLUSTER_SIZE / 32; // 8 KiB (extended_l2=on)
pub const QCOW2_CREATE_OPTIONS: &str = "cluster_size=256k,lazy_refcounts=on,extended_l2=on";

const QCOW2_MAGIC: &[u8; 4] = b"QFI\xfb";
const QCOW2_VERSION_3: u32 = 3;
const QCOW2_HEADER_LEN_V3: u32 = 104;
const QCOW2_EXT_BACKING_FMT: u32 = 0xE279_2ACA;
const QCOW2_COMPAT_LAZY_REFCOUNTS: u64 = 1 << 0;
const QCOW2_INCOMPAT_EXTL2: u64 = 1 << 4;
const QCOW2_REFCOUNT_ORDER_16BIT: u32 = 4;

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
    let base_abs = fs::canonicalize(base_raw).unwrap_or_else(|_| base_raw.to_path_buf());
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
    let l1_size = if virtual_size_bytes == 0 {
        0u32
    } else {
        virtual_size_bytes.div_ceil(l1_coverage) as u32
    };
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

/// Resize an existing qcow2 overlay using `qemu-img resize`.
pub fn resize_qcow2(overlay_path: &Path, target_size_bytes: u64) -> StoreResult<()> {
    let qemu_img = find_qemu_img().ok_or_else(|| {
        StoreError::Qcow2("qemu-img not found; cannot resize qcow2 image".to_string())
    })?;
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
    Ok(())
}

/// Convert a qcow2 overlay + backing chain into a flattened raw disk image.
pub fn convert_qcow2_to_raw(overlay_path: &Path, output_raw: &Path) -> StoreResult<()> {
    let qemu_img = find_qemu_img().ok_or_else(|| {
        StoreError::Qcow2("qemu-img not found; cannot flatten qcow2 overlay".to_string())
    })?;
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
    Ok(())
}
