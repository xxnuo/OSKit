//! Pure-Rust unprivileged FAT32 and GPT/ESP disk image synthesizer and reader.
//!
//! Produces deterministic MBR (`0x0C` FAT32 LBA) and GPT+ESP (`EFI System Partition`)
//! images without external tools (`mkfs.vfat`, `mtools`, `xorriso`, or root mount).
//! Zero-filled regions are left sparse so a 64 MiB+ logical image occupies only a few
//! hundred KiB on disk while remaining strictly spec-compliant (`>= 65525` clusters).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flate2::Crc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::chunker::{SparseWriter, is_all_zero, sparse_allocated_bytes};
use crate::error::{ImageError, Result};

/// Standard disk sector size in bytes.
pub const SECTOR_SIZE: u64 = 512;
/// Default minimum virtual disk size (64 MiB) so FAT32 comfortably exceeds 65525 clusters.
pub const DEFAULT_MIN_DISK_BYTES: u64 = 64 * 1024 * 1024;
/// Minimum cluster count mandated by the Microsoft FAT32 specification.
pub const FAT32_MIN_CLUSTERS: u32 = 65_525;
/// Maximum valid cluster count for FAT32 (`0x0FFF_FFF5` reserved threshold).
pub const FAT32_MAX_CLUSTERS: u32 = 0x0FFF_FFF4;
/// Default 1 MiB alignment LBA for the first partition.
pub const DEFAULT_PARTITION_LBA_START: u64 = 2048;
/// Default FAT32 reserved sector count.
pub const FAT32_RESERVED_SECTORS: u16 = 32;
/// Standard GPT partition entry count.
pub const GPT_ENTRY_COUNT: u32 = 128;
/// Standard GPT partition entry byte size.
pub const GPT_ENTRY_SIZE: u32 = 128;
/// Sectors reserved for GPT header (1) + entry array (32) = 33 sectors.
pub const GPT_META_SECTORS: u64 = 33;
/// GPT header signature (`"EFI PART"`).
pub const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
/// UEFI EFI System Partition type GUID (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`) in mixed-endian bytes.
pub const EFI_SYSTEM_PARTITION_GUID_LE: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

const FAT32_EOC: u32 = 0x0FFF_FFFF;
const FAT32_MEDIA_ENTRY0: u32 = 0x0FFF_FFF8;
const FAT32_ROOT_CLUSTER: u32 = 2;
const FSINFO_LEAD_SIG: u32 = 0x4161_5252;
const FSINFO_STRUC_SIG: u32 = 0x6141_7272;
const FSINFO_TRAIL_SIG: u32 = 0xAA55_0000;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_LFN: u8 = 0x0F;
const MBR_TYPE_FAT32_LBA: u8 = 0x0C;
const MBR_TYPE_FAT32_CHS: u8 = 0x0B;
const MBR_TYPE_GPT_PROTECTIVE: u8 = 0xEE;
const ONE_MIB: u64 = 1024 * 1024;
const COPY_BUF_BYTES: usize = 64 * 1024;

/// Partition encapsulation scheme for generated FAT32 seed images.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionScheme {
    /// Standard MBR with a single `0x0C` (FAT32 LBA) partition starting at LBA 2048.
    SuperfloppyOrMbr,
    /// Protective MBR + GPT header/entries (CRC32 verified) + EFI System Partition.
    GptEsp,
}

/// Content source for a file written into a FAT32 seed image.
#[derive(Debug, Clone)]
pub enum SeedContent {
    /// In-memory file payload.
    Bytes(Vec<u8>),
    /// Host file streamed into the image at build time.
    File(PathBuf),
}

/// A single file entry to materialize inside a FAT32 seed image.
#[derive(Debug, Clone)]
pub struct SeedEntry {
    /// Relative POSIX path inside the FAT32 root (e.g., `"EFI/OC/config.plist"`).
    pub path: String,
    /// File contents.
    pub data: SeedContent,
}

impl SeedEntry {
    /// Creates an in-memory file entry.
    pub fn bytes(path: impl Into<String>, data: impl Into<Vec<u8>>) -> Self {
        Self {
            path: path.into(),
            data: SeedContent::Bytes(data.into()),
        }
    }

    /// Creates a file-backed entry streamed from `src`.
    pub fn file(path: impl Into<String>, src: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            data: SeedContent::File(src.into()),
        }
    }
}

/// Options controlling FAT32 / GPT-ESP seed image synthesis.
#[derive(Debug, Clone)]
pub struct FatSeedOptions {
    /// MBR FAT32 LBA or GPT EFI System Partition encapsulation.
    pub scheme: PartitionScheme,
    /// FAT32 volume label (up to 11 ASCII characters, uppercased and space-padded).
    pub volume_label: String,
    /// Minimum virtual disk size in bytes (auto-grown if payloads require more space).
    pub min_size_bytes: u64,
    /// Optional fixed mixed-endian GPT disk GUID (otherwise random v4 UUID).
    pub disk_guid: Option<[u8; 16]>,
    /// Optional fixed mixed-endian GPT partition GUID (otherwise random v4 UUID).
    pub partition_guid: Option<[u8; 16]>,
    /// FAT32 32-bit volume serial number (and MBR disk signature).
    pub volume_id: u32,
    /// Optional explicit sectors-per-cluster override (must be a power of two in 1..=128).
    pub sectors_per_cluster: Option<u8>,
    /// Optional raw payload written as GPT Partition 2 (`Basic Data`, 1 MiB-aligned, e.g. USTAR tar).
    pub extra_gpt_partition: Option<Vec<u8>>,
}

impl Default for FatSeedOptions {
    fn default() -> Self {
        Self {
            scheme: PartitionScheme::SuperfloppyOrMbr,
            volume_label: "OEMDRV".to_string(),
            min_size_bytes: DEFAULT_MIN_DISK_BYTES,
            disk_guid: None,
            partition_guid: None,
            volume_id: 0x4F53_4B54,
            sectors_per_cluster: None,
            extra_gpt_partition: None,
        }
    }
}

/// Summary report returned after synthesizing a FAT32 seed image.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FatSeedReport {
    pub image_path: PathBuf,
    pub scheme: PartitionScheme,
    pub virtual_size: u64,
    pub allocated_bytes: u64,
    pub partition_lba_start: u64,
    pub partition_sectors: u64,
    pub sectors_per_cluster: u8,
    pub cluster_count: u32,
    pub fat_sectors: u32,
    pub file_count: usize,
    pub dir_count: usize,
}

/// Directory entry metadata returned by [`list_fat32_dir`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fat32DirEntryInfo {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub first_cluster: u32,
}

/// Parsed GPT header and first partition entry metadata for verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GptHeaderInfo {
    pub signature: String,
    pub revision: u32,
    pub header_size: u32,
    pub header_crc32: u32,
    pub header_crc32_valid: bool,
    pub my_lba: u64,
    pub alternate_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub disk_guid: [u8; 16],
    pub partition_entry_lba: u64,
    pub num_partition_entries: u32,
    pub size_of_partition_entry: u32,
    pub partition_array_crc32: u32,
    pub partition_array_crc32_valid: bool,
    pub first_partition_type_guid: [u8; 16],
    pub first_partition_unique_guid: [u8; 16],
    pub first_partition_start_lba: u64,
    pub first_partition_end_lba: u64,
    pub first_partition_name: String,
}

/// Parsed FAT32 BPB geometry returned by [`inspect_fat32_bpb`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fat32BpbInfo {
    pub partition_lba_start: u64,
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub total_sectors: u32,
    pub fat_sectors: u32,
    pub root_cluster: u32,
    pub fs_info_sector: u16,
    pub backup_boot_sector: u16,
    pub cluster_count: u32,
    pub volume_label: String,
}

#[derive(Debug)]
struct DirNode {
    name: String,
    subdirs: BTreeMap<String, DirNode>,
    files: BTreeMap<String, FileNode>,
    first_cluster: u32,
}

impl DirNode {
    fn new(name: String) -> Self {
        Self {
            name,
            subdirs: BTreeMap::new(),
            files: BTreeMap::new(),
            first_cluster: 0,
        }
    }
}

#[derive(Debug)]
struct FileNode {
    name: String,
    size: u64,
    source: SeedContent,
    first_cluster: u32,
}

#[derive(Debug, Clone, Copy)]
struct FsLayout {
    total_sectors: u64,
    partition_lba_start: u64,
    partition_sectors: u64,
    sectors_per_cluster: u8,
    fat_sectors: u32,
    cluster_count: u32,
}

/// Synthesizes a sparse FAT32 disk image containing `entries` at `output_path`.
pub fn build_fat32_seed_image(
    output_path: &Path,
    entries: &[SeedEntry],
    opts: &FatSeedOptions,
) -> Result<FatSeedReport> {
    if let Some(spc) = opts.sectors_per_cluster
        && (spc == 0 || spc > 128 || !spc.is_power_of_two())
    {
        return Err(ImageError::InvalidManifest(format!(
            "invalid FAT32 sectors_per_cluster: {spc} (must be power of two in 1..=128)"
        )));
    }

    let volume_label = normalize_volume_label(&opts.volume_label);
    let mut root = DirNode::new(String::new());
    let mut file_count = 0usize;
    let mut dir_count = 0usize;

    for entry in entries {
        let components = split_validated_path(&entry.path)?;
        if components.is_empty() {
            return Err(ImageError::InvalidManifest(
                "FAT32 seed entry path must not be empty".to_string(),
            ));
        }
        let size = match &entry.data {
            SeedContent::Bytes(b) => b.len() as u64,
            SeedContent::File(p) => {
                if !p.exists() {
                    return Err(ImageError::ContextPathNotFound(p.clone()));
                }
                fs::metadata(p)?.len()
            }
        };

        let mut curr = &mut root;
        for dir_name in &components[..components.len() - 1] {
            let key = dir_name.to_ascii_lowercase();
            if curr.files.contains_key(&key) {
                return Err(ImageError::InvalidManifest(format!(
                    "path conflict in FAT32 tree: '{dir_name}' is both file and directory"
                )));
            }
            if !curr.subdirs.contains_key(&key) {
                dir_count += 1;
                curr.subdirs.insert(key.clone(), DirNode::new(dir_name.clone()));
            }
            curr = curr.subdirs.get_mut(&key).expect("subdir inserted");
        }

        let file_name = components.last().expect("non-empty components").clone();
        let file_key = file_name.to_ascii_lowercase();
        if curr.subdirs.contains_key(&file_key) || curr.files.contains_key(&file_key) {
            return Err(ImageError::InvalidManifest(format!(
                "duplicate FAT32 entry path (case-insensitive): '{}'",
                entry.path
            )));
        }
        curr.files.insert(
            file_key,
            FileNode {
                name: file_name,
                size,
                source: entry.data.clone(),
                first_cluster: 0,
            },
        );
        file_count += 1;
    }

    let layout = compute_layout(&root, opts)?;
    let bytes_per_cluster = layout.sectors_per_cluster as u64 * SECTOR_SIZE;
    let total_clusters = layout.cluster_count;

    // Assign clusters sequentially starting from root cluster 2.
    let mut next_cluster = FAT32_ROOT_CLUSTER;
    let mut fat_chains: Vec<(u32, u32)> = Vec::new();
    let mut dir_records: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut file_writes: Vec<(u32, u64, SeedContent)> = Vec::new();

    assign_tree(
        &mut root,
        0,
        Some(&volume_label),
        bytes_per_cluster,
        total_clusters,
        &mut next_cluster,
        &mut fat_chains,
        &mut dir_records,
        &mut file_writes,
    )?;

    let used_clusters = next_cluster - FAT32_ROOT_CLUSTER;
    let free_clusters = total_clusters.saturating_sub(used_clusters);
    let next_free_cluster = if next_cluster < total_clusters + FAT32_ROOT_CLUSTER {
        next_cluster
    } else {
        0xFFFF_FFFF
    };

    let virtual_size = layout.total_sectors * SECTOR_SIZE;
    let writer = SparseWriter::create(output_path, virtual_size)?;

    // 1. Write partition table (MBR or Protective MBR + Primary/Backup GPT).
    match opts.scheme {
        PartitionScheme::SuperfloppyOrMbr => {
            let mbr = build_standard_mbr(
                layout.partition_lba_start,
                layout.partition_sectors,
                opts.volume_id,
            )?;
            writer.write_sparse_at(0, &mbr)?;
        }
        PartitionScheme::GptEsp => {
            let disk_guid = opts
                .disk_guid
                .unwrap_or_else(|| Uuid::new_v4().to_bytes_le());
            let part_guid = opts
                .partition_guid
                .unwrap_or_else(|| Uuid::new_v4().to_bytes_le());
            let pmbr = build_protective_mbr(layout.total_sectors);
            writer.write_sparse_at(0, &pmbr)?;

            let mut entries_buf = build_gpt_entries_array(
                &EFI_SYSTEM_PARTITION_GUID_LE,
                &part_guid,
                layout.partition_lba_start,
                layout.partition_lba_start + layout.partition_sectors - 1,
                "EFI System Partition",
            );
            let backup_lba = layout.total_sectors - 1;
            let backup_entries_lba = layout.total_sectors - GPT_META_SECTORS;
            if let Some(ref raw_p2) = opts.extra_gpt_partition
                && !raw_p2.is_empty()
            {
                let p2_start = layout.partition_lba_start + layout.partition_sectors;
                let p2_end = backup_entries_lba - 1;
                // Basic Data Partition GUID `EBD0A0A2-B9E5-4433-87C0-68B6B72699C7` (mixed-endian).
                const BASIC_DATA_GUID_LE: [u8; 16] = [
                    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7,
                    0x26, 0x99, 0xC7,
                ];
                let p2_guid = Uuid::new_v4().to_bytes_le();
                let e2 = &mut entries_buf[128..256];
                e2[0..16].copy_from_slice(&BASIC_DATA_GUID_LE);
                e2[16..32].copy_from_slice(&p2_guid);
                e2[32..40].copy_from_slice(&p2_start.to_le_bytes());
                e2[40..48].copy_from_slice(&p2_end.to_le_bytes());
                for (i, u) in "OSKit Agent Tar".encode_utf16().take(36).enumerate() {
                    let off = 56 + i * 2;
                    e2[off..off + 2].copy_from_slice(&u.to_le_bytes());
                }
                writer.write_sparse_at(p2_start * SECTOR_SIZE, raw_p2)?;
            }
            let entries_crc = crc32_ieee(&entries_buf);

            let primary_lba = 1u64;

            let primary_hdr = build_gpt_header(
                primary_lba,
                backup_lba,
                GPT_META_SECTORS + 1,
                backup_entries_lba - 1,
                &disk_guid,
                2,
                entries_crc,
            );
            let backup_hdr = build_gpt_header(
                backup_lba,
                primary_lba,
                GPT_META_SECTORS + 1,
                backup_entries_lba - 1,
                &disk_guid,
                backup_entries_lba,
                entries_crc,
            );

            writer.write_sparse_at(primary_lba * SECTOR_SIZE, &primary_hdr)?;
            writer.write_sparse_at(2 * SECTOR_SIZE, &entries_buf)?;
            writer.write_sparse_at(backup_entries_lba * SECTOR_SIZE, &entries_buf)?;
            writer.write_sparse_at(backup_lba * SECTOR_SIZE, &backup_hdr)?;
        }
    }

    // 2. Write FAT32 boot sector, FSInfo, and backup copies (sectors 0/1/2 and 6/7/8).
    let part_offset = layout.partition_lba_start * SECTOR_SIZE;
    let boot_sector = build_fat32_boot_sector(&layout, opts.volume_id, &volume_label);
    let fsinfo_sector = build_fsinfo_sector(free_clusters, next_free_cluster);
    let mut boot_sig_sector = [0u8; 512];
    boot_sig_sector[510] = 0x55;
    boot_sig_sector[511] = 0xAA;

    writer.write_sparse_at(part_offset, &boot_sector)?;
    writer.write_sparse_at(part_offset + SECTOR_SIZE, &fsinfo_sector)?;
    writer.write_sparse_at(part_offset + 2 * SECTOR_SIZE, &boot_sig_sector)?;
    writer.write_sparse_at(part_offset + 6 * SECTOR_SIZE, &boot_sector)?;
    writer.write_sparse_at(part_offset + 7 * SECTOR_SIZE, &fsinfo_sector)?;
    writer.write_sparse_at(part_offset + 8 * SECTOR_SIZE, &boot_sig_sector)?;

    // 3. Write only the allocated prefix of FAT1 and FAT2 to keep disk footprint tiny.
    let fat_byte_len = next_cluster as usize * 4;
    let fat_aligned_len = fat_byte_len.div_ceil(SECTOR_SIZE as usize) * SECTOR_SIZE as usize;
    let mut fat_prefix = vec![0u8; fat_aligned_len];
    fat_prefix[0..4].copy_from_slice(&FAT32_MEDIA_ENTRY0.to_le_bytes());
    fat_prefix[4..8].copy_from_slice(&FAT32_EOC.to_le_bytes());
    for (cluster, val) in fat_chains {
        let idx = cluster as usize * 4;
        fat_prefix[idx..idx + 4].copy_from_slice(&val.to_le_bytes());
    }

    let fat1_offset = part_offset + FAT32_RESERVED_SECTORS as u64 * SECTOR_SIZE;
    let fat2_offset = fat1_offset + layout.fat_sectors as u64 * SECTOR_SIZE;
    writer.write_sparse_at(fat1_offset, &fat_prefix)?;
    writer.write_sparse_at(fat2_offset, &fat_prefix)?;

    // 4. Write directory clusters and file payloads sparsely.
    let data_offset = fat2_offset + layout.fat_sectors as u64 * SECTOR_SIZE;
    for (first_cluster, payload) in dir_records {
        let cluster_off = data_offset + (first_cluster - FAT32_ROOT_CLUSTER) as u64 * bytes_per_cluster;
        writer.write_sparse_at(cluster_off, &payload)?;
    }

    for (first_cluster, size, source) in file_writes {
        if size == 0 {
            continue;
        }
        let cluster_off = data_offset + (first_cluster - FAT32_ROOT_CLUSTER) as u64 * bytes_per_cluster;
        match source {
            SeedContent::Bytes(bytes) => {
                writer.write_sparse_at(cluster_off, &bytes)?;
            }
            SeedContent::File(path) => {
                let mut f = File::open(&path)?;
                let mut buf = vec![0u8; COPY_BUF_BYTES];
                let mut rel = 0u64;
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    if !is_all_zero(&buf[..n]) {
                        writer.write_sparse_at(cluster_off + rel, &buf[..n])?;
                    }
                    rel += n as u64;
                }
            }
        }
    }

    writer.sync_all()?;
    let allocated_bytes = sparse_allocated_bytes(output_path);

    Ok(FatSeedReport {
        image_path: output_path.to_path_buf(),
        scheme: opts.scheme,
        virtual_size,
        allocated_bytes,
        partition_lba_start: layout.partition_lba_start,
        partition_sectors: layout.partition_sectors,
        sectors_per_cluster: layout.sectors_per_cluster,
        cluster_count: layout.cluster_count,
        fat_sectors: layout.fat_sectors,
        file_count,
        dir_count,
    })
}

/// Reads a single file from an MBR FAT32, GPT/ESP FAT32, or superfloppy FAT32 disk image.
pub fn read_fat32_file(image_path: &Path, rel_path: &str) -> Result<Vec<u8>> {
    let parts = split_validated_path(rel_path)?;
    if parts.is_empty() {
        return Err(ImageError::InvalidManifest(
            "FAT32 read path must reference a file".to_string(),
        ));
    }

    let mut file = File::open(image_path)?;
    let bpb = read_bpb_from_file(&mut file)?;
    let mut curr_cluster = bpb.root_cluster;

    for (idx, part) in parts.iter().enumerate() {
        let is_last = idx + 1 == parts.len();
        let entries = read_dir_entries(&mut file, &bpb, curr_cluster)?;
        let target = entries
            .into_iter()
            .find(|e| e.name.eq_ignore_ascii_case(part))
            .ok_or_else(|| {
                ImageError::ImageNotFound(format!(
                    "FAT32 entry '{rel_path}' not found in '{}'",
                    image_path.display()
                ))
            })?;
        if is_last {
            if target.is_dir {
                return Err(ImageError::InvalidManifest(format!(
                    "FAT32 path '{rel_path}' is a directory, expected file"
                )));
            }
            if target.size == 0 || target.first_cluster < 2 {
                return Ok(Vec::new());
            }
            let mut data = read_cluster_chain(&mut file, &bpb, target.first_cluster)?;
            let want = target.size as usize;
            if data.len() < want {
                return Err(ImageError::InvalidManifest(format!(
                    "FAT32 cluster chain shorter than file size for '{rel_path}'"
                )));
            }
            data.truncate(want);
            return Ok(data);
        } else {
            if !target.is_dir {
                return Err(ImageError::InvalidManifest(format!(
                    "FAT32 component '{part}' in '{rel_path}' is not a directory"
                )));
            }
            curr_cluster = if target.first_cluster == 0 {
                bpb.root_cluster
            } else {
                target.first_cluster
            };
        }
    }

    unreachable!()
}

/// Lists entries in a directory inside a FAT32 disk image (`""` or `"/"` for root).
pub fn list_fat32_dir(image_path: &Path, rel_path: &str) -> Result<Vec<Fat32DirEntryInfo>> {
    let trimmed = rel_path.trim().trim_matches('/');
    let parts = if trimmed.is_empty() {
        Vec::new()
    } else {
        split_validated_path(trimmed)?
    };

    let mut file = File::open(image_path)?;
    let bpb = read_bpb_from_file(&mut file)?;
    let mut curr_cluster = bpb.root_cluster;

    for part in parts {
        let entries = read_dir_entries(&mut file, &bpb, curr_cluster)?;
        let target = entries
            .into_iter()
            .find(|e| e.name.eq_ignore_ascii_case(&part))
            .ok_or_else(|| {
                ImageError::ImageNotFound(format!(
                    "FAT32 directory '{rel_path}' not found in '{}'",
                    image_path.display()
                ))
            })?;
        if !target.is_dir {
            return Err(ImageError::InvalidManifest(format!(
                "FAT32 path '{rel_path}' is not a directory"
            )));
        }
        curr_cluster = if target.first_cluster == 0 {
            bpb.root_cluster
        } else {
            target.first_cluster
        };
    }

    read_dir_entries(&mut file, &bpb, curr_cluster)
}

/// Reads and verifies the primary GPT header and partition entry array CRC32s.
pub fn read_gpt_header(image_path: &Path) -> Result<GptHeaderInfo> {
    let mut file = File::open(image_path)?;
    let mut hdr = [0u8; 512];
    file.seek(SeekFrom::Start(SECTOR_SIZE))?;
    file.read_exact(&mut hdr)?;

    let sig_bytes: [u8; 8] = hdr[0..8].try_into().expect("slice len 8");
    if &sig_bytes != GPT_SIGNATURE {
        return Err(ImageError::InvalidManifest(format!(
            "invalid GPT header signature: {:?}",
            String::from_utf8_lossy(&sig_bytes)
        )));
    }
    let revision = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let header_size = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
    if !(92..=512).contains(&header_size) {
        return Err(ImageError::InvalidManifest(format!(
            "invalid GPT header size: {header_size}"
        )));
    }
    let header_crc32 = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
    let mut hdr_for_crc = hdr[..header_size as usize].to_vec();
    hdr_for_crc[16..20].fill(0);
    let computed_hdr_crc = crc32_ieee(&hdr_for_crc);

    let my_lba = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
    let alternate_lba = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
    let first_usable_lba = u64::from_le_bytes(hdr[40..48].try_into().unwrap());
    let last_usable_lba = u64::from_le_bytes(hdr[48..56].try_into().unwrap());
    let disk_guid: [u8; 16] = hdr[56..72].try_into().unwrap();
    let partition_entry_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
    let num_partition_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap());
    let size_of_partition_entry = u32::from_le_bytes(hdr[84..88].try_into().unwrap());
    let partition_array_crc32 = u32::from_le_bytes(hdr[88..92].try_into().unwrap());

    let array_len = (num_partition_entries as u64)
        .checked_mul(size_of_partition_entry as u64)
        .ok_or_else(|| ImageError::InvalidManifest("GPT partition array overflow".to_string()))?;
    if array_len > 16 * ONE_MIB {
        return Err(ImageError::InvalidManifest(
            "GPT partition array exceeds 16 MiB limit".to_string(),
        ));
    }
    let mut entries = vec![0u8; array_len as usize];
    file.seek(SeekFrom::Start(partition_entry_lba * SECTOR_SIZE))?;
    file.read_exact(&mut entries)?;
    let computed_array_crc = crc32_ieee(&entries);

    let mut first_type = [0u8; 16];
    let mut first_unique = [0u8; 16];
    let mut first_start = 0u64;
    let mut first_end = 0u64;
    let mut first_name = String::new();
    if entries.len() >= 128 {
        first_type.copy_from_slice(&entries[0..16]);
        first_unique.copy_from_slice(&entries[16..32]);
        first_start = u64::from_le_bytes(entries[32..40].try_into().unwrap());
        first_end = u64::from_le_bytes(entries[40..48].try_into().unwrap());
        let units: Vec<u16> = entries[56..128]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        first_name = String::from_utf16_lossy(&units);
    }

    Ok(GptHeaderInfo {
        signature: String::from_utf8_lossy(&sig_bytes).to_string(),
        revision,
        header_size,
        header_crc32,
        header_crc32_valid: header_crc32 == computed_hdr_crc,
        my_lba,
        alternate_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        partition_entry_lba,
        num_partition_entries,
        size_of_partition_entry,
        partition_array_crc32,
        partition_array_crc32_valid: partition_array_crc32 == computed_array_crc,
        first_partition_type_guid: first_type,
        first_partition_unique_guid: first_unique,
        first_partition_start_lba: first_start,
        first_partition_end_lba: first_end,
        first_partition_name: first_name,
    })
}

/// Inspects the FAT32 BIOS Parameter Block (BPB) of the image's FAT32 partition.
pub fn inspect_fat32_bpb(image_path: &Path) -> Result<Fat32BpbInfo> {
    let mut file = File::open(image_path)?;
    read_bpb_from_file(&mut file)
}

/// Computes the standard IEEE 802.3 CRC32 (used by UEFI GPT headers and entry arrays).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(data);
    crc.sum()
}

fn normalize_volume_label(raw: &str) -> [u8; 11] {
    let mut out = [b' '; 11];
    let mut idx = 0usize;
    for ch in raw.chars() {
        if idx >= 11 {
            break;
        }
        let b = if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | ' ') {
            ch.to_ascii_uppercase() as u8
        } else {
            b'_'
        };
        out[idx] = b;
        idx += 1;
    }
    if idx == 0 {
        out[..7].copy_from_slice(b"NO NAME");
    }
    out
}

fn split_validated_path(path: &str) -> Result<Vec<String>> {
    let normalized = path.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.contains('\0') || seg.contains(':') {
            return Err(ImageError::UnsafeArchivePath(path.to_string()));
        }
        if seg.chars().any(|c| c.is_control()) {
            return Err(ImageError::InvalidManifest(format!(
                "FAT32 entry name contains control characters: '{path}'"
            )));
        }
        parts.push(seg.to_string());
    }
    if normalized.starts_with('/') {
        return Err(ImageError::UnsafeArchivePath(path.to_string()));
    }
    Ok(parts)
}

fn estimate_clusters(dir: &DirNode, is_root: bool, bytes_per_cluster: u64) -> u64 {
    let mut total = 0u64;
    let mut entry_slots = if is_root { 1usize } else { 2usize }; // volume label or . and ..
    for sub in dir.subdirs.values() {
        entry_slots += entry_slot_count(&sub.name);
        total += estimate_clusters(sub, false, bytes_per_cluster);
    }
    for f in dir.files.values() {
        entry_slots += entry_slot_count(&f.name);
        if f.size > 0 {
            total += f.size.div_ceil(bytes_per_cluster);
        }
    }
    let dir_bytes = (entry_slots.max(1) as u64) * 32;
    total += dir_bytes.div_ceil(bytes_per_cluster);
    total
}

fn entry_slot_count(name: &str) -> usize {
    if is_exact_canonical_83(name) {
        1
    } else {
        let utf16_len = name.encode_utf16().count();
        1 + utf16_len.div_ceil(13)
    }
}

fn compute_layout(root: &DirNode, opts: &FatSeedOptions) -> Result<FsLayout> {
    let partition_lba_start = DEFAULT_PARTITION_LBA_START;
    let extra_p2_sectors = match (&opts.scheme, &opts.extra_gpt_partition) {
        (PartitionScheme::GptEsp, Some(p2)) if !p2.is_empty() => {
            let aligned_bytes = (p2.len() as u64).div_ceil(ONE_MIB) * ONE_MIB;
            aligned_bytes / SECTOR_SIZE
        }
        _ => 0u64,
    };
    let trailing_sectors = match opts.scheme {
        PartitionScheme::SuperfloppyOrMbr => 0u64,
        PartitionScheme::GptEsp => GPT_META_SECTORS + extra_p2_sectors,
    };

    let mut total_bytes = opts.min_size_bytes.max(DEFAULT_MIN_DISK_BYTES);
    total_bytes = total_bytes.div_ceil(ONE_MIB) * ONE_MIB;

    loop {
        let total_sectors = total_bytes / SECTOR_SIZE;
        if total_sectors <= partition_lba_start + trailing_sectors + 128 {
            total_bytes += ONE_MIB;
            continue;
        }
        let partition_sectors = total_sectors - partition_lba_start - trailing_sectors;
        if partition_sectors > u32::MAX as u64 {
            return Err(ImageError::InvalidManifest(
                "FAT32 partition exceeds 32-bit LBA sector limit".to_string(),
            ));
        }

        let spc_candidates: Vec<u8> = match opts.sectors_per_cluster {
            Some(spc) => vec![spc],
            None => {
                if partition_sectors < 532_480 {
                    vec![1]
                } else if partition_sectors < 16_777_216 {
                    vec![8, 4, 2, 1]
                } else if partition_sectors < 33_554_432 {
                    vec![16, 8, 4, 2, 1]
                } else if partition_sectors < 67_108_864 {
                    vec![32, 16, 8, 4, 2, 1]
                } else {
                    vec![64, 32, 16, 8, 4, 2, 1]
                }
            }
        };

        for spc in spc_candidates {
            let Some((fat_sectors, cluster_count)) = solve_fat32_geometry(partition_sectors, spc)
            else {
                continue;
            };
            if cluster_count < FAT32_MIN_CLUSTERS || cluster_count > FAT32_MAX_CLUSTERS {
                continue;
            }
            let needed = estimate_clusters(root, true, spc as u64 * SECTOR_SIZE);
            if needed <= cluster_count as u64 {
                return Ok(FsLayout {
                    total_sectors,
                    partition_lba_start,
                    partition_sectors,
                    sectors_per_cluster: spc,
                    fat_sectors,
                    cluster_count,
                });
            }
        }

        // Grow by an estimated headroom so large payloads converge in one iteration.
        let grow = (estimate_clusters(root, true, SECTOR_SIZE) * SECTOR_SIZE / 2).max(16 * ONE_MIB);
        let grow_aligned = grow.div_ceil(ONE_MIB) * ONE_MIB;
        total_bytes = total_bytes
            .checked_add(grow_aligned)
            .ok_or_else(|| ImageError::InvalidManifest("FAT32 image size overflow".to_string()))?;
    }
}

fn solve_fat32_geometry(partition_sectors: u64, spc: u8) -> Option<(u32, u32)> {
    let res = FAT32_RESERVED_SECTORS as u64;
    if partition_sectors <= res + 2 {
        return None;
    }
    let spc_u64 = spc as u64;
    // Closed-form lower-bound estimate:
    //   ((P - res - 2*F) / spc + 2) * 4 <= SECTOR_SIZE * F
    // => F >= (4*(P - res + 2*spc)) / (SECTOR_SIZE*spc + 8)
    let avail = partition_sectors - res;
    let numer = 4u128 * (avail as u128 + 2 * spc_u64 as u128);
    let denom = SECTOR_SIZE as u128 * spc_u64 as u128 + 8u128;
    let start_f = (numer / denom) as u64;
    let mut fat_sectors = start_f.saturating_sub(2).max(1);
    for _ in 0..32 {
        let data_sectors = partition_sectors.checked_sub(res + 2 * fat_sectors)?;
        let clusters = data_sectors / spc_u64;
        let needed_fat = ((clusters + 2) * 4).div_ceil(SECTOR_SIZE);
        if needed_fat <= fat_sectors {
            if clusters > u32::MAX as u64 || fat_sectors > u32::MAX as u64 {
                return None;
            }
            return Some((fat_sectors as u32, clusters as u32));
        }
        fat_sectors += 1;
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn assign_tree(
    node: &mut DirNode,
    parent_cluster: u32,
    volume_label: Option<&[u8; 11]>,
    bytes_per_cluster: u64,
    total_clusters: u32,
    next_cluster: &mut u32,
    fat_chains: &mut Vec<(u32, u32)>,
    dir_records: &mut Vec<(u32, Vec<u8>)>,
    file_writes: &mut Vec<(u32, u64, SeedContent)>,
) -> Result<()> {
    let mut used_short_names = HashSet::new();
    let mut slot_count = if volume_label.is_some() { 1usize } else { 2usize };
    for sub in node.subdirs.values() {
        slot_count += entry_slot_count(&sub.name);
    }
    for f in node.files.values() {
        slot_count += entry_slot_count(&f.name);
    }

    let dir_bytes = (slot_count.max(1) as u64) * 32;
    let dir_clusters = dir_bytes.div_ceil(bytes_per_cluster) as u32;
    let self_cluster = alloc_chain(dir_clusters, total_clusters, next_cluster, fat_chains)?;
    node.first_cluster = self_cluster;

    // Recurse into children first so every child has its assigned first_cluster.
    for sub in node.subdirs.values_mut() {
        assign_tree(
            sub,
            self_cluster,
            None,
            bytes_per_cluster,
            total_clusters,
            next_cluster,
            fat_chains,
            dir_records,
            file_writes,
        )?;
    }
    for f in node.files.values_mut() {
        if f.size > 0 {
            let clusters = f.size.div_ceil(bytes_per_cluster) as u32;
            f.first_cluster = alloc_chain(clusters, total_clusters, next_cluster, fat_chains)?;
            file_writes.push((f.first_cluster, f.size, f.source.clone()));
        } else {
            f.first_cluster = 0;
        }
    }

    let buf_len = dir_clusters as usize * bytes_per_cluster as usize;
    let mut dir_buf = Vec::with_capacity(buf_len);

    if let Some(label) = volume_label {
        dir_buf.extend_from_slice(&encode_short_dir_entry(label, ATTR_VOLUME_ID, 0, 0));
    } else {
        let mut dot = [b' '; 11];
        dot[0] = b'.';
        let mut dotdot = [b' '; 11];
        dotdot[0] = b'.';
        dotdot[1] = b'.';
        let parent_ref = if parent_cluster == FAT32_ROOT_CLUSTER {
            0
        } else {
            parent_cluster
        };
        dir_buf.extend_from_slice(&encode_short_dir_entry(&dot, ATTR_DIRECTORY, self_cluster, 0));
        dir_buf.extend_from_slice(&encode_short_dir_entry(
            &dotdot,
            ATTR_DIRECTORY,
            parent_ref,
            0,
        ));
    }

    for sub in node.subdirs.values() {
        let (short_name, needs_lfn) = generate_short_name(&sub.name, &mut used_short_names);
        if needs_lfn {
            dir_buf.extend_from_slice(&encode_lfn_entries(&sub.name, &short_name));
        }
        dir_buf.extend_from_slice(&encode_short_dir_entry(
            &short_name,
            ATTR_DIRECTORY,
            sub.first_cluster,
            0,
        ));
    }
    for f in node.files.values() {
        let (short_name, needs_lfn) = generate_short_name(&f.name, &mut used_short_names);
        if needs_lfn {
            dir_buf.extend_from_slice(&encode_lfn_entries(&f.name, &short_name));
        }
        let file_size = u32::try_from(f.size).map_err(|_| {
            ImageError::InvalidManifest(format!(
                "FAT32 file '{}' exceeds 4 GiB-1 limit ({} bytes)",
                f.name, f.size
            ))
        })?;
        dir_buf.extend_from_slice(&encode_short_dir_entry(
            &short_name,
            ATTR_ARCHIVE,
            f.first_cluster,
            file_size,
        ));
    }

    if dir_buf.len() < buf_len {
        dir_buf.resize(buf_len, 0);
    }
    dir_records.push((self_cluster, dir_buf));
    Ok(())
}

fn alloc_chain(
    count: u32,
    total_clusters: u32,
    next_cluster: &mut u32,
    fat_chains: &mut Vec<(u32, u32)>,
) -> Result<u32> {
    let start = *next_cluster;
    let end_exclusive = start
        .checked_add(count)
        .ok_or_else(|| ImageError::InvalidManifest("FAT32 cluster index overflow".to_string()))?;
    if end_exclusive > total_clusters + FAT32_ROOT_CLUSTER {
        return Err(ImageError::InvalidManifest(
            "FAT32 image ran out of clusters during allocation".to_string(),
        ));
    }
    for i in 0..count {
        let c = start + i;
        let next = if i + 1 == count { FAT32_EOC } else { c + 1 };
        fat_chains.push((c, next));
    }
    *next_cluster = end_exclusive;
    Ok(start)
}

fn is_valid_83_char(b: u8) -> bool {
    b.is_ascii_uppercase()
        || b.is_ascii_digit()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'-'
                | b'@'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'}'
                | b'~'
        )
}

fn is_exact_canonical_83(name: &str) -> bool {
    if name.is_empty() || !name.is_ascii() || name.contains(' ') {
        return false;
    }
    if name.starts_with('.') || name.ends_with('.') {
        return false;
    }
    let mut parts = name.split('.');
    let base = parts.next().unwrap_or("");
    let ext = parts.next();
    if parts.next().is_some() {
        return false;
    }
    if base.is_empty() || base.len() > 8 || !base.bytes().all(is_valid_83_char) {
        return false;
    }
    if let Some(ext) = ext
        && (ext.is_empty() || ext.len() > 3 || !ext.bytes().all(is_valid_83_char))
    {
        return false;
    }
    true
}

fn sanitize_83_component(input: &str, max_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_len);
    for ch in input.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch == ' ' || ch == '.' {
            continue;
        }
        let up = ch.to_ascii_uppercase();
        if up.is_ascii() && is_valid_83_char(up as u8) {
            out.push(up as u8);
        } else {
            out.push(b'_');
        }
    }
    out
}

fn generate_short_name(name: &str, used: &mut HashSet<[u8; 11]>) -> ([u8; 11], bool) {
    let exact = is_exact_canonical_83(name);
    let trimmed = name.trim_matches(|c| c == ' ' || c == '.');
    let (raw_base, raw_ext) = match trimmed.rsplit_once('.') {
        Some((b, e)) if !b.is_empty() => (b, e),
        _ => (trimmed, ""),
    };
    let mut base = sanitize_83_component(raw_base, 8);
    if base.is_empty() {
        base.push(b'_');
    }
    let ext = sanitize_83_component(raw_ext, 3);

    if exact {
        let candidate = pack_83(&base, &ext);
        if used.insert(candidate) {
            return (candidate, false);
        }
    }

    // Try canonical stem first only when it does not truncate and does not collide.
    let fits_without_tail = raw_base.len() <= 8
        && raw_ext.len() <= 3
        && !trimmed.contains('.')
        || (raw_base.len() <= 8 && raw_ext.len() <= 3 && !raw_base.contains('.'));
    if fits_without_tail && name.is_ascii() && !name.contains(' ') {
        let candidate = pack_83(&base, &ext);
        if used.insert(candidate) {
            return (candidate, true);
        }
    }

    for n in 1u32..=999_999 {
        let suffix = format!("~{n}");
        let keep = 8usize.saturating_sub(suffix.len());
        let mut stem = base[..base.len().min(keep)].to_vec();
        stem.extend_from_slice(suffix.as_bytes());
        let candidate = pack_83(&stem, &ext);
        if used.insert(candidate) {
            return (candidate, true);
        }
    }
    unreachable!("exhausted FAT 8.3 disambiguation space")
}

fn pack_83(base: &[u8], ext: &[u8]) -> [u8; 11] {
    let mut out = [b' '; 11];
    let b_len = base.len().min(8);
    let e_len = ext.len().min(3);
    out[..b_len].copy_from_slice(&base[..b_len]);
    out[8..8 + e_len].copy_from_slice(&ext[..e_len]);
    out
}

fn lfn_checksum(short_name: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &b in short_name {
        sum = (if (sum & 1) != 0 { 0x80u8 } else { 0u8 })
            .wrapping_add(sum >> 1)
            .wrapping_add(b);
    }
    sum
}

fn encode_lfn_entries(name: &str, short_name: &[u8; 11]) -> Vec<u8> {
    let checksum = lfn_checksum(short_name);
    let mut units: Vec<u16> = name.encode_utf16().collect();
    units.push(0x0000);
    while units.len() % 13 != 0 {
        units.push(0xFFFF);
    }
    let count = units.len() / 13;
    let mut out = Vec::with_capacity(count * 32);

    for idx in (0..count).rev() {
        let mut entry = [0u8; 32];
        let ordinal = (idx + 1) as u8 | if idx + 1 == count { 0x40 } else { 0 };
        entry[0] = ordinal;
        entry[11] = ATTR_LFN;
        entry[12] = 0;
        entry[13] = checksum;
        entry[26] = 0;
        entry[27] = 0;

        let slice = &units[idx * 13..(idx + 1) * 13];
        for (i, &u) in slice[0..5].iter().enumerate() {
            let off = 1 + i * 2;
            entry[off..off + 2].copy_from_slice(&u.to_le_bytes());
        }
        for (i, &u) in slice[5..11].iter().enumerate() {
            let off = 14 + i * 2;
            entry[off..off + 2].copy_from_slice(&u.to_le_bytes());
        }
        for (i, &u) in slice[11..13].iter().enumerate() {
            let off = 28 + i * 2;
            entry[off..off + 2].copy_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&entry);
    }
    out
}

fn encode_short_dir_entry(
    short_name: &[u8; 11],
    attr: u8,
    first_cluster: u32,
    file_size: u32,
) -> [u8; 32] {
    let mut entry = [0u8; 32];
    entry[0..11].copy_from_slice(short_name);
    entry[11] = attr;
    // Fixed deterministic DOS timestamp: 2025-01-01 00:00:00.
    let dos_time: u16 = 0x0000;
    let dos_date: u16 = ((2025u16 - 1980) << 9) | (1 << 5) | 1;
    entry[14..16].copy_from_slice(&dos_time.to_le_bytes());
    entry[16..18].copy_from_slice(&dos_date.to_le_bytes());
    entry[18..20].copy_from_slice(&dos_date.to_le_bytes());
    entry[20..22].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
    entry[22..24].copy_from_slice(&dos_time.to_le_bytes());
    entry[24..26].copy_from_slice(&dos_date.to_le_bytes());
    entry[26..28].copy_from_slice(&(first_cluster as u16).to_le_bytes());
    entry[28..32].copy_from_slice(&file_size.to_le_bytes());
    entry
}

fn build_standard_mbr(
    partition_lba_start: u64,
    partition_sectors: u64,
    disk_signature: u32,
) -> Result<[u8; 512]> {
    let start = u32::try_from(partition_lba_start)
        .map_err(|_| ImageError::InvalidManifest("MBR partition start exceeds u32".to_string()))?;
    let count = u32::try_from(partition_sectors)
        .map_err(|_| ImageError::InvalidManifest("MBR partition size exceeds u32".to_string()))?;
    let mut mbr = [0u8; 512];
    mbr[440..444].copy_from_slice(&disk_signature.to_le_bytes());
    let slot = &mut mbr[446..462];
    slot[0] = 0x00;
    slot[1..4].copy_from_slice(&lba_to_chs(start));
    slot[4] = MBR_TYPE_FAT32_LBA;
    slot[5..8].copy_from_slice(&lba_to_chs(start.saturating_add(count.saturating_sub(1))));
    slot[8..12].copy_from_slice(&start.to_le_bytes());
    slot[12..16].copy_from_slice(&count.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    Ok(mbr)
}

fn build_protective_mbr(total_sectors: u64) -> [u8; 512] {
    let mut mbr = [0u8; 512];
    let size = total_sectors.saturating_sub(1).min(u32::MAX as u64) as u32;
    let slot = &mut mbr[446..462];
    slot[0] = 0x00;
    slot[1..4].copy_from_slice(&[0x00, 0x02, 0x00]); // LBA 1
    slot[4] = MBR_TYPE_GPT_PROTECTIVE;
    slot[5..8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    slot[8..12].copy_from_slice(&1u32.to_le_bytes());
    slot[12..16].copy_from_slice(&size.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

fn lba_to_chs(lba: u32) -> [u8; 3] {
    let heads = 255u32;
    let spt = 63u32;
    let max_lba = 1024 * heads * spt - 1;
    let clamped = lba.min(max_lba);
    let cyl = clamped / (heads * spt);
    let rem = clamped % (heads * spt);
    let head = rem / spt;
    let sect = (rem % spt) + 1;
    [
        head as u8,
        ((sect & 0x3F) | ((cyl >> 2) & 0xC0)) as u8,
        (cyl & 0xFF) as u8,
    ]
}

fn build_gpt_entries_array(
    type_guid: &[u8; 16],
    unique_guid: &[u8; 16],
    start_lba: u64,
    end_lba: u64,
    name: &str,
) -> Vec<u8> {
    let mut arr = vec![0u8; (GPT_ENTRY_COUNT * GPT_ENTRY_SIZE) as usize];
    let e = &mut arr[0..128];
    e[0..16].copy_from_slice(type_guid);
    e[16..32].copy_from_slice(unique_guid);
    e[32..40].copy_from_slice(&start_lba.to_le_bytes());
    e[40..48].copy_from_slice(&end_lba.to_le_bytes());
    e[48..56].copy_from_slice(&0u64.to_le_bytes());
    for (i, u) in name.encode_utf16().take(36).enumerate() {
        let off = 56 + i * 2;
        e[off..off + 2].copy_from_slice(&u.to_le_bytes());
    }
    arr
}

fn build_gpt_header(
    my_lba: u64,
    alternate_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: &[u8; 16],
    partition_entry_lba: u64,
    partition_array_crc32: u32,
) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    hdr[0..8].copy_from_slice(GPT_SIGNATURE);
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    // CRC32 placeholder at 16..20 is zero during calculation.
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
    hdr[56..72].copy_from_slice(disk_guid);
    hdr[72..80].copy_from_slice(&partition_entry_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&GPT_ENTRY_COUNT.to_le_bytes());
    hdr[84..88].copy_from_slice(&GPT_ENTRY_SIZE.to_le_bytes());
    hdr[88..92].copy_from_slice(&partition_array_crc32.to_le_bytes());
    let crc = crc32_ieee(&hdr[0..92]);
    hdr[16..20].copy_from_slice(&crc.to_le_bytes());
    hdr
}

fn build_fat32_boot_sector(layout: &FsLayout, volume_id: u32, volume_label: &[u8; 11]) -> [u8; 512] {
    let mut bpb = [0u8; 512];
    bpb[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    bpb[3..11].copy_from_slice(b"MSDOS5.0");
    bpb[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
    bpb[13] = layout.sectors_per_cluster;
    bpb[14..16].copy_from_slice(&FAT32_RESERVED_SECTORS.to_le_bytes());
    bpb[16] = 2; // NumFATs
    bpb[17..19].copy_from_slice(&0u16.to_le_bytes()); // RootEntCnt = 0 for FAT32
    bpb[19..21].copy_from_slice(&0u16.to_le_bytes()); // TotSec16 = 0 for FAT32
    bpb[21] = 0xF8; // Media descriptor (fixed disk)
    bpb[22..24].copy_from_slice(&0u16.to_le_bytes()); // FATSz16 = 0 for FAT32
    bpb[24..26].copy_from_slice(&63u16.to_le_bytes()); // SecPerTrk
    bpb[26..28].copy_from_slice(&255u16.to_le_bytes()); // NumHeads
    bpb[28..32].copy_from_slice(&(layout.partition_lba_start as u32).to_le_bytes());
    bpb[32..36].copy_from_slice(&(layout.partition_sectors as u32).to_le_bytes());
    bpb[36..40].copy_from_slice(&layout.fat_sectors.to_le_bytes());
    bpb[40..42].copy_from_slice(&0u16.to_le_bytes()); // ExtFlags
    bpb[42..44].copy_from_slice(&0u16.to_le_bytes()); // FSVer
    bpb[44..48].copy_from_slice(&FAT32_ROOT_CLUSTER.to_le_bytes());
    bpb[48..50].copy_from_slice(&1u16.to_le_bytes()); // FSInfo sector
    bpb[50..52].copy_from_slice(&6u16.to_le_bytes()); // Backup boot sector
    bpb[64] = 0x80; // Drive number
    bpb[66] = 0x29; // Extended boot signature
    bpb[67..71].copy_from_slice(&volume_id.to_le_bytes());
    bpb[71..82].copy_from_slice(volume_label);
    bpb[82..90].copy_from_slice(b"FAT32   ");
    bpb[510] = 0x55;
    bpb[511] = 0xAA;
    bpb
}

fn build_fsinfo_sector(free_clusters: u32, next_free_cluster: u32) -> [u8; 512] {
    let mut fsinfo = [0u8; 512];
    fsinfo[0..4].copy_from_slice(&FSINFO_LEAD_SIG.to_le_bytes());
    fsinfo[484..488].copy_from_slice(&FSINFO_STRUC_SIG.to_le_bytes());
    fsinfo[488..492].copy_from_slice(&free_clusters.to_le_bytes());
    fsinfo[492..496].copy_from_slice(&next_free_cluster.to_le_bytes());
    fsinfo[508..512].copy_from_slice(&FSINFO_TRAIL_SIG.to_le_bytes());
    fsinfo
}

fn read_bpb_from_file(file: &mut File) -> Result<Fat32BpbInfo> {
    let mut sec0 = [0u8; 512];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut sec0)?;

    let partition_lba_start = if &sec0[82..90] == b"FAT32   " {
        0u64
    } else if sec0[510] == 0x55 && sec0[511] == 0xAA {
        let ptype = sec0[446 + 4];
        if ptype == MBR_TYPE_GPT_PROTECTIVE {
            let mut gpt_hdr = [0u8; 512];
            file.seek(SeekFrom::Start(SECTOR_SIZE))?;
            file.read_exact(&mut gpt_hdr)?;
            if &gpt_hdr[0..8] != GPT_SIGNATURE {
                return Err(ImageError::InvalidManifest(
                    "protective MBR present without valid GPT header".to_string(),
                ));
            }
            let entry_lba = u64::from_le_bytes(gpt_hdr[72..80].try_into().unwrap());
            let mut entry0 = [0u8; 128];
            file.seek(SeekFrom::Start(entry_lba * SECTOR_SIZE))?;
            file.read_exact(&mut entry0)?;
            u64::from_le_bytes(entry0[32..40].try_into().unwrap())
        } else if ptype == MBR_TYPE_FAT32_LBA || ptype == MBR_TYPE_FAT32_CHS {
            u32::from_le_bytes(sec0[446 + 8..446 + 12].try_into().unwrap()) as u64
        } else {
            return Err(ImageError::InvalidManifest(format!(
                "unsupported MBR partition type 0x{ptype:02x}"
            )));
        }
    } else {
        return Err(ImageError::InvalidManifest(
            "image is neither FAT32 superfloppy nor MBR/GPT disk".to_string(),
        ));
    };

    let mut bpb = [0u8; 512];
    file.seek(SeekFrom::Start(partition_lba_start * SECTOR_SIZE))?;
    file.read_exact(&mut bpb)?;
    if bpb[510] != 0x55 || bpb[511] != 0xAA || &bpb[82..90] != b"FAT32   " {
        return Err(ImageError::InvalidManifest(format!(
            "missing FAT32 signature at partition LBA {partition_lba_start}"
        )));
    }

    let bytes_per_sector = u16::from_le_bytes(bpb[11..13].try_into().unwrap());
    let sectors_per_cluster = bpb[13];
    let reserved_sectors = u16::from_le_bytes(bpb[14..16].try_into().unwrap());
    let num_fats = bpb[16];
    let total_sectors = u32::from_le_bytes(bpb[32..36].try_into().unwrap());
    let fat_sectors = u32::from_le_bytes(bpb[36..40].try_into().unwrap());
    let root_cluster = u32::from_le_bytes(bpb[44..48].try_into().unwrap());
    let fs_info_sector = u16::from_le_bytes(bpb[48..50].try_into().unwrap());
    let backup_boot_sector = u16::from_le_bytes(bpb[50..52].try_into().unwrap());
    if bytes_per_sector != 512 || sectors_per_cluster == 0 || num_fats == 0 {
        return Err(ImageError::InvalidManifest(
            "invalid FAT32 BPB geometry".to_string(),
        ));
    }
    let data_sectors = total_sectors
        .checked_sub(reserved_sectors as u32 + num_fats as u32 * fat_sectors)
        .ok_or_else(|| ImageError::InvalidManifest("FAT32 BPB sector count underflow".to_string()))?;
    let cluster_count = data_sectors / sectors_per_cluster as u32;
    let volume_label = String::from_utf8_lossy(&bpb[71..82]).trim_end().to_string();

    Ok(Fat32BpbInfo {
        partition_lba_start,
        bytes_per_sector,
        sectors_per_cluster,
        reserved_sectors,
        num_fats,
        total_sectors,
        fat_sectors,
        root_cluster,
        fs_info_sector,
        backup_boot_sector,
        cluster_count,
        volume_label,
    })
}

fn read_fat_entry(file: &mut File, bpb: &Fat32BpbInfo, cluster: u32) -> Result<u32> {
    let fat_off = bpb.partition_lba_start * bpb.bytes_per_sector as u64
        + bpb.reserved_sectors as u64 * bpb.bytes_per_sector as u64
        + cluster as u64 * 4;
    let mut raw = [0u8; 4];
    file.seek(SeekFrom::Start(fat_off))?;
    file.read_exact(&mut raw)?;
    Ok(u32::from_le_bytes(raw) & 0x0FFF_FFFF)
}

fn read_cluster_chain(file: &mut File, bpb: &Fat32BpbInfo, start_cluster: u32) -> Result<Vec<u8>> {
    let bpc = bpb.sectors_per_cluster as u64 * bpb.bytes_per_sector as u64;
    let data_start = bpb.partition_lba_start * bpb.bytes_per_sector as u64
        + (bpb.reserved_sectors as u64 + bpb.num_fats as u64 * bpb.fat_sectors as u64)
            * bpb.bytes_per_sector as u64;
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut curr = start_cluster;
    while (2..0x0FFF_FFF8).contains(&curr) {
        if !seen.insert(curr) {
            return Err(ImageError::InvalidManifest(
                "cycle detected in FAT32 cluster chain".to_string(),
            ));
        }
        let max_cluster = bpb.cluster_count.saturating_add(1);
        if curr > max_cluster {
            return Err(ImageError::InvalidManifest(format!(
                "FAT32 cluster {curr} out of bounds (max {max_cluster})"
            )));
        }
        let off = data_start + (curr - 2) as u64 * bpc;
        let mut buf = vec![0u8; bpc as usize];
        file.seek(SeekFrom::Start(off))?;
        file.read_exact(&mut buf)?;
        out.extend_from_slice(&buf);
        curr = read_fat_entry(file, bpb, curr)?;
    }
    Ok(out)
}

fn read_dir_entries(
    file: &mut File,
    bpb: &Fat32BpbInfo,
    dir_cluster: u32,
) -> Result<Vec<Fat32DirEntryInfo>> {
    let raw = read_cluster_chain(file, bpb, dir_cluster)?;
    let mut results = Vec::new();
    let mut lfn_parts: Vec<(u8, [u16; 13])> = Vec::new();
    let mut lfn_expected_checksum: Option<u8> = None;

    for chunk in raw.chunks_exact(32) {
        let first = chunk[0];
        if first == 0x00 {
            break;
        }
        if first == 0xE5 {
            lfn_parts.clear();
            lfn_expected_checksum = None;
            continue;
        }
        let attr = chunk[11];
        if attr == ATTR_LFN {
            let ordinal = first & 0x1F;
            let checksum = chunk[13];
            if (first & 0x40) != 0 {
                lfn_parts.clear();
                lfn_expected_checksum = Some(checksum);
            }
            if lfn_expected_checksum == Some(checksum) {
                let mut units = [0u16; 13];
                for i in 0..5 {
                    units[i] = u16::from_le_bytes([chunk[1 + i * 2], chunk[2 + i * 2]]);
                }
                for i in 0..6 {
                    units[5 + i] = u16::from_le_bytes([chunk[14 + i * 2], chunk[15 + i * 2]]);
                }
                for i in 0..2 {
                    units[11 + i] = u16::from_le_bytes([chunk[28 + i * 2], chunk[29 + i * 2]]);
                }
                lfn_parts.push((ordinal, units));
            }
            continue;
        }
        if (attr & ATTR_VOLUME_ID) != 0 {
            lfn_parts.clear();
            lfn_expected_checksum = None;
            continue;
        }

        let short_raw: [u8; 11] = chunk[0..11].try_into().unwrap();
        let name = if !lfn_parts.is_empty()
            && lfn_expected_checksum == Some(lfn_checksum(&short_raw))
        {
            lfn_parts.sort_by_key(|(ord, _)| *ord);
            let mut units = Vec::new();
            for (_, part) in &lfn_parts {
                for &u in part {
                    if u == 0x0000 {
                        break;
                    }
                    if u != 0xFFFF {
                        units.push(u);
                    }
                }
            }
            String::from_utf16_lossy(&units)
        } else {
            decode_short_name(&short_raw)
        };
        lfn_parts.clear();
        lfn_expected_checksum = None;

        if name == "." || name == ".." {
            continue;
        }
        let hi = u16::from_le_bytes([chunk[20], chunk[21]]) as u32;
        let lo = u16::from_le_bytes([chunk[26], chunk[27]]) as u32;
        let first_cluster = (hi << 16) | lo;
        let size = u32::from_le_bytes([chunk[28], chunk[29], chunk[30], chunk[31]]) as u64;
        results.push(Fat32DirEntryInfo {
            name,
            is_dir: (attr & ATTR_DIRECTORY) != 0,
            size,
            first_cluster,
        });
    }

    Ok(results)
}

fn decode_short_name(raw: &[u8; 11]) -> String {
    let base = String::from_utf8_lossy(&raw[0..8]).trim_end().to_string();
    let ext = String::from_utf8_lossy(&raw[8..11]).trim_end().to_string();
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

/// Ensures a parent directory exists and writes `bytes` atomically.
pub(crate) fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", Uuid::new_v4()));
    let res = (|| -> io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Synthesizes a flat ISO9660 + Joliet Level 3 (`%/E` UCS-2BE) read-only CD-ROM seed image
/// without external tools (`xorriso`/`mkisofs`). Used by Windows unattended Setup (`ide-cd` /
/// `scsi-cd`) so WinPE reads `Autounattend.xml` natively via `cdfs.sys` without claiming `DiskID 0`.
pub fn build_iso9660_joliet_seed_image(
    output_path: &Path,
    entries: &[SeedEntry],
    volume_label: &str,
) -> Result<u64> {
    const ISO_SECTOR: usize = 2048;

    fn put_both_u16(dst: &mut [u8], val: u16) {
        dst[0..2].copy_from_slice(&val.to_le_bytes());
        dst[2..4].copy_from_slice(&val.to_be_bytes());
    }
    fn put_both_u32(dst: &mut [u8], val: u32) {
        dst[0..4].copy_from_slice(&val.to_le_bytes());
        dst[4..8].copy_from_slice(&val.to_be_bytes());
    }
    fn encode_dir_record(extent_lba: u32, data_len: u32, is_dir: bool, ident: &[u8]) -> Vec<u8> {
        let rec_len = (33 + ident.len()) + ((33 + ident.len()) % 2);
        let mut rec = vec![0u8; rec_len];
        rec[0] = rec_len as u8;
        put_both_u32(&mut rec[2..10], extent_lba);
        put_both_u32(&mut rec[10..18], data_len);
        rec[18..25].copy_from_slice(&[126, 1, 1, 0, 0, 0, 0]);
        rec[25] = if is_dir { 0x02 } else { 0x00 };
        put_both_u16(&mut rec[28..32], 1);
        rec[32] = ident.len() as u8;
        rec[33..33 + ident.len()].copy_from_slice(ident);
        rec
    }
    fn pack_dir_sectors(records: &[Vec<u8>]) -> Vec<u8> {
        let mut buf = vec![0u8; ISO_SECTOR];
        let mut off = 0usize;
        for r in records {
            if (off % ISO_SECTOR) + r.len() > ISO_SECTOR {
                let next_sec = (off / ISO_SECTOR + 1) * ISO_SECTOR;
                buf.resize(next_sec + ISO_SECTOR, 0);
                off = next_sec;
            } else if off + r.len() > buf.len() {
                buf.resize(buf.len() + ISO_SECTOR, 0);
            }
            buf[off..off + r.len()].copy_from_slice(r);
            off += r.len();
        }
        buf
    }

    struct PreparedFile {
        flat_name: String,
        iso_ident: Vec<u8>,
        joliet_ident: Vec<u8>,
        bytes: Vec<u8>,
        lba: u32,
    }

    let mut files = Vec::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        let flat_name = entry
            .path
            .rsplit('/')
            .next()
            .unwrap_or(&entry.path)
            .trim()
            .to_string();
        if flat_name.is_empty() {
            continue;
        }
        let bytes = match &entry.data {
            SeedContent::Bytes(b) => b.clone(),
            SeedContent::File(p) => fs::read(p)?,
        };
        let up: String = flat_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .take(28)
            .collect();
        let iso_name = if up.is_empty() {
            format!("FILE{idx:02};1")
        } else {
            format!("{up};1")
        };
        let joliet_str = format!("{flat_name};1");
        let mut joliet_ident = Vec::with_capacity(joliet_str.len() * 2);
        for u in joliet_str.encode_utf16().take(100) {
            joliet_ident.extend_from_slice(&u.to_be_bytes());
        }
        files.push(PreparedFile {
            flat_name,
            iso_ident: iso_name.into_bytes(),
            joliet_ident,
            bytes,
            lba: 0,
        });
    }
    files.sort_by(|a, b| a.flat_name.to_ascii_uppercase().cmp(&b.flat_name.to_ascii_uppercase()));

    // Reserve LBAs: 0..16 system, 16 PVD, 17 Joliet SVD, 18 Terminator,
    // 19 PVD L-path, 20 PVD M-path, 21 Joliet L-path, 22 Joliet M-path, 23.. PVD root dir.
    let pvd_dir_lba = 23u32;
    let dummy_pvd_recs: Vec<Vec<u8>> = std::iter::once(encode_dir_record(pvd_dir_lba, ISO_SECTOR as u32, true, &[0]))
        .chain(std::iter::once(encode_dir_record(pvd_dir_lba, ISO_SECTOR as u32, true, &[1])))
        .chain(files.iter().map(|f| encode_dir_record(0, f.bytes.len() as u32, false, &f.iso_ident)))
        .collect();
    let pvd_dir_sectors = (pack_dir_sectors(&dummy_pvd_recs).len() / ISO_SECTOR) as u32;

    let jvd_dir_lba = pvd_dir_lba + pvd_dir_sectors;
    let dummy_jvd_recs: Vec<Vec<u8>> = std::iter::once(encode_dir_record(jvd_dir_lba, ISO_SECTOR as u32, true, &[0]))
        .chain(std::iter::once(encode_dir_record(jvd_dir_lba, ISO_SECTOR as u32, true, &[1])))
        .chain(files.iter().map(|f| encode_dir_record(0, f.bytes.len() as u32, false, &f.joliet_ident)))
        .collect();
    let jvd_dir_sectors = (pack_dir_sectors(&dummy_jvd_recs).len() / ISO_SECTOR) as u32;

    let mut cur_lba = jvd_dir_lba + jvd_dir_sectors;
    for f in &mut files {
        f.lba = cur_lba;
        let secs = f.bytes.len().div_ceil(ISO_SECTOR).max(1) as u32;
        cur_lba += secs;
    }
    let total_blocks = cur_lba;

    let pvd_dir_bytes = pvd_dir_sectors * (ISO_SECTOR as u32);
    let mut pvd_recs = Vec::with_capacity(files.len() + 2);
    pvd_recs.push(encode_dir_record(pvd_dir_lba, pvd_dir_bytes, true, &[0]));
    pvd_recs.push(encode_dir_record(pvd_dir_lba, pvd_dir_bytes, true, &[1]));
    for f in &files {
        pvd_recs.push(encode_dir_record(f.lba, f.bytes.len() as u32, false, &f.iso_ident));
    }
    let pvd_dir_buf = pack_dir_sectors(&pvd_recs);

    let jvd_dir_bytes = jvd_dir_sectors * (ISO_SECTOR as u32);
    let mut jvd_recs = Vec::with_capacity(files.len() + 2);
    jvd_recs.push(encode_dir_record(jvd_dir_lba, jvd_dir_bytes, true, &[0]));
    jvd_recs.push(encode_dir_record(jvd_dir_lba, jvd_dir_bytes, true, &[1]));
    for f in &files {
        jvd_recs.push(encode_dir_record(f.lba, f.bytes.len() as u32, false, &f.joliet_ident));
    }
    let jvd_dir_buf = pack_dir_sectors(&jvd_recs);

    let mut img = vec![0u8; (total_blocks as usize) * ISO_SECTOR];

    // Primary Volume Descriptor (LBA 16)
    {
        let vd = &mut img[16 * ISO_SECTOR..17 * ISO_SECTOR];
        vd[0] = 1;
        vd[1..6].copy_from_slice(b"CD001");
        vd[6] = 1;
        vd[8..40].fill(b' ');
        vd[8..13].copy_from_slice(b"OSKIT");
        vd[40..72].fill(b' ');
        let lbl: Vec<u8> = volume_label
            .bytes()
            .map(|b| if b.is_ascii_alphanumeric() || b == b'_' { b.to_ascii_uppercase() } else { b'_' })
            .take(32)
            .collect();
        vd[40..40 + lbl.len()].copy_from_slice(&lbl);
        put_both_u32(&mut vd[80..88], total_blocks);
        put_both_u16(&mut vd[120..124], 1);
        put_both_u16(&mut vd[124..128], 1);
        put_both_u16(&mut vd[128..132], ISO_SECTOR as u16);
        put_both_u32(&mut vd[132..140], 10);
        vd[140..144].copy_from_slice(&19u32.to_le_bytes());
        vd[148..152].copy_from_slice(&20u32.to_be_bytes());
        let root_rec = encode_dir_record(pvd_dir_lba, pvd_dir_bytes, true, &[0]);
        vd[156..156 + root_rec.len()].copy_from_slice(&root_rec);
        vd[881] = 1;
    }

    // Joliet Supplementary Volume Descriptor (LBA 17, UCS-2BE `%/E`)
    {
        let vd = &mut img[17 * ISO_SECTOR..18 * ISO_SECTOR];
        vd[0] = 2;
        vd[1..6].copy_from_slice(b"CD001");
        vd[6] = 1;
        for chunk in vd[8..72].chunks_exact_mut(2) {
            chunk.copy_from_slice(&0x0020u16.to_be_bytes());
        }
        for (i, u) in volume_label.encode_utf16().take(16).enumerate() {
            vd[40 + i * 2..42 + i * 2].copy_from_slice(&u.to_be_bytes());
        }
        put_both_u32(&mut vd[80..88], total_blocks);
        vd[88..91].copy_from_slice(b"%/E");
        put_both_u16(&mut vd[120..124], 1);
        put_both_u16(&mut vd[124..128], 1);
        put_both_u16(&mut vd[128..132], ISO_SECTOR as u16);
        put_both_u32(&mut vd[132..140], 10);
        vd[140..144].copy_from_slice(&21u32.to_le_bytes());
        vd[148..152].copy_from_slice(&22u32.to_be_bytes());
        let root_rec = encode_dir_record(jvd_dir_lba, jvd_dir_bytes, true, &[0]);
        vd[156..156 + root_rec.len()].copy_from_slice(&root_rec);
        vd[881] = 1;
    }

    // Volume Descriptor Set Terminator (LBA 18)
    {
        let term = &mut img[18 * ISO_SECTOR..19 * ISO_SECTOR];
        term[0] = 255;
        term[1..6].copy_from_slice(b"CD001");
        term[6] = 1;
    }

    // Path tables (LBA 19..=22)
    for (lba, dir_lba, big_endian) in [
        (19usize, pvd_dir_lba, false),
        (20usize, pvd_dir_lba, true),
        (21usize, jvd_dir_lba, false),
        (22usize, jvd_dir_lba, true),
    ] {
        let pt = &mut img[lba * ISO_SECTOR..lba * ISO_SECTOR + 10];
        pt[0] = 1;
        pt[1] = 0;
        if big_endian {
            pt[2..6].copy_from_slice(&dir_lba.to_be_bytes());
            pt[6..8].copy_from_slice(&1u16.to_be_bytes());
        } else {
            pt[2..6].copy_from_slice(&dir_lba.to_le_bytes());
            pt[6..8].copy_from_slice(&1u16.to_le_bytes());
        }
    }

    // Root directory extents & file payloads
    let pvd_off = (pvd_dir_lba as usize) * ISO_SECTOR;
    img[pvd_off..pvd_off + pvd_dir_buf.len()].copy_from_slice(&pvd_dir_buf);

    let jvd_off = (jvd_dir_lba as usize) * ISO_SECTOR;
    img[jvd_off..jvd_off + jvd_dir_buf.len()].copy_from_slice(&jvd_dir_buf);

    for f in &files {
        let start = (f.lba as usize) * ISO_SECTOR;
        img[start..start + f.bytes.len()].copy_from_slice(&f.bytes);
    }

    write_bytes_atomic(output_path, &img)?;
    Ok(img.len() as u64)
}

/// Locates the `(byte_offset, total_byte_len)` of a file inside an ISO9660 / Joliet image
/// (supports case-insensitive lookup and multi-extent ISO9660 Level 3 files > 4 GiB).
pub fn locate_iso9660_file_extents(iso_path: &Path, rel_path: &str) -> Result<Vec<(u64, u64)>> {
    const ISO_SECTOR: u64 = 2048;

    let parts: Vec<&str> = rel_path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(ImageError::InvalidManifest(
            "ISO9660 path must not be empty".to_string(),
        ));
    }

    let mut f = File::open(iso_path)?;
    let file_len = f.metadata()?.len();

    // Prefer Joliet SVD (exact Unicode names) when present, falling back to PVD (LBA 16..32).
    let mut pvd_root: Option<(u64, u64)> = None;
    let mut jvd_root: Option<(u64, u64)> = None;
    for lba in 16u64..32 {
        let off = lba * ISO_SECTOR;
        if off + ISO_SECTOR > file_len {
            break;
        }
        let mut vd = [0u8; 2048];
        f.seek(SeekFrom::Start(off))?;
        f.read_exact(&mut vd)?;
        if &vd[1..6] != b"CD001" {
            break;
        }
        match vd[0] {
            1 if pvd_root.is_none() => {
                let ext = u32::from_le_bytes(vd[158..162].try_into().unwrap()) as u64;
                let len = u32::from_le_bytes(vd[166..170].try_into().unwrap()) as u64;
                pvd_root = Some((ext, len));
            }
            2 if (&vd[88..91] == b"%/E" || &vd[88..91] == b"%/C" || &vd[88..91] == b"%/@")
                && jvd_root.is_none() =>
            {
                let ext = u32::from_le_bytes(vd[158..162].try_into().unwrap()) as u64;
                let len = u32::from_le_bytes(vd[166..170].try_into().unwrap()) as u64;
                jvd_root = Some((ext, len));
            }
            255 => break,
            _ => {}
        }
    }

    let candidates: Vec<(bool, (u64, u64))> = [
        jvd_root.map(|r| (true, r)),
        pvd_root.map(|r| (false, r)),
    ]
    .into_iter()
    .flatten()
    .collect();

    for (is_joliet, (mut dir_lba, mut dir_len)) in candidates {
        let mut found_extents = Vec::new();
        let mut ok_tree = true;

        for (depth, want_part) in parts.iter().enumerate() {
            let is_last = depth + 1 == parts.len();
            let dir_off = dir_lba * ISO_SECTOR;
            if dir_len == 0 || dir_len > 16 * 1024 * 1024 || dir_off + dir_len > file_len {
                ok_tree = false;
                break;
            }
            let mut buf = vec![0u8; dir_len as usize];
            f.seek(SeekFrom::Start(dir_off))?;
            f.read_exact(&mut buf)?;

            let mut pos = 0usize;
            let mut matched_dir: Option<(u64, u64)> = None;
            let mut extents = Vec::new();

            while pos < buf.len() {
                let rec_len = buf[pos] as usize;
                if rec_len == 0 {
                    let next_sec = ((pos / 2048) + 1) * 2048;
                    if next_sec <= pos || next_sec >= buf.len() {
                        break;
                    }
                    pos = next_sec;
                    continue;
                }
                if pos + rec_len > buf.len() || rec_len < 34 {
                    break;
                }
                let rec = &buf[pos..pos + rec_len];
                pos += rec_len;

                let ext_lba = u32::from_le_bytes(rec[2..6].try_into().unwrap()) as u64;
                let data_len = u32::from_le_bytes(rec[10..14].try_into().unwrap()) as u64;
                let flags = rec[25];
                let is_dir = (flags & 0x02) != 0;
                let id_len = rec[32] as usize;
                if 33 + id_len > rec.len() {
                    continue;
                }
                let raw_id = &rec[33..33 + id_len];
                if raw_id == [0] || raw_id == [1] {
                    continue;
                }

                let mut name = if is_joliet && id_len % 2 == 0 {
                    let u16s: Vec<u16> = raw_id
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect();
                    String::from_utf16_lossy(&u16s)
                } else {
                    String::from_utf8_lossy(raw_id).into_owned()
                };
                // Also inspect Rock Ridge `NM` alternate name in System Use area if present.
                let su_start = 33 + id_len + ((33 + id_len) % 2);
                if !is_joliet && su_start + 5 <= rec.len() {
                    let mut sp = su_start;
                    let mut rr_name = String::new();
                    while sp + 4 <= rec.len() {
                        let sig = &rec[sp..sp + 2];
                        let elen = rec[sp + 2] as usize;
                        if elen < 4 || sp + elen > rec.len() {
                            break;
                        }
                        if sig == b"NM" && elen > 5 {
                            rr_name.push_str(&String::from_utf8_lossy(&rec[sp + 5..sp + elen]));
                        }
                        sp += elen;
                    }
                    if !rr_name.is_empty() {
                        name = rr_name;
                    }
                }
                if let Some((base, _ver)) = name.split_once(';') {
                    name = base.to_string();
                }
                if let Some(stripped) = name.strip_suffix('.') {
                    if !want_part.ends_with('.') {
                        name = stripped.to_string();
                    }
                }

                if name.eq_ignore_ascii_case(want_part) {
                    if is_last && !is_dir {
                        extents.push((ext_lba * ISO_SECTOR, data_len));
                        if (flags & 0x80) == 0 {
                            break;
                        }
                    } else if !is_last && is_dir {
                        matched_dir = Some((ext_lba, data_len));
                        break;
                    }
                }
            }

            if is_last {
                if extents.is_empty() {
                    ok_tree = false;
                    break;
                }
                found_extents = extents;
            } else if let Some((next_lba, next_len)) = matched_dir {
                dir_lba = next_lba;
                dir_len = next_len;
            } else {
                ok_tree = false;
                break;
            }
        }

        if ok_tree && !found_extents.is_empty() {
            return Ok(found_extents);
        }
    }

    Err(ImageError::ImageNotFound(format!(
        "ISO9660 entry '{rel_path}' not found in '{}'",
        iso_path.display()
    )))
}

/// Streams a file from an ISO9660 / Joliet / Rock Ridge `.iso` image directly to `dest_path`.
pub fn extract_iso9660_file_to_path(
    iso_path: &Path,
    rel_path: &str,
    dest_path: &Path,
) -> Result<u64> {
    let extents = locate_iso9660_file_extents(iso_path, rel_path)?;
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut src = File::open(iso_path)?;
    let tmp = dest_path.with_extension(format!("tmp-{}", Uuid::new_v4()));
    let mut out = File::create(&tmp)?;
    let mut buf = vec![0u8; COPY_BUF_BYTES];
    let mut total = 0u64;

    let copy_res = (|| -> io::Result<()> {
        for (off, len) in extents {
            src.seek(SeekFrom::Start(off))?;
            let mut rem = len;
            while rem > 0 {
                let want = (rem as usize).min(buf.len());
                let n = src.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated ISO9660 extent",
                    ));
                }
                out.write_all(&buf[..n])?;
                rem -= n as u64;
                total += n as u64;
            }
        }
        out.sync_all()?;
        Ok(())
    })();

    drop(out);
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    fs::rename(&tmp, dest_path)?;
    Ok(total)
}
