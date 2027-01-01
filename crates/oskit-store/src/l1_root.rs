use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::aio::{
    AioBackend, DEFAULT_QUEUE_SIZE, DiskCacheConfig, DiskCachePolicy, resolve_num_queues,
};
use crate::error::{StoreError, StoreResult};
use crate::qcow2::{
    MAX_ROOT_QCOW2_BACKING_DEPTH, create_qcow2_overlay_with_format, detect_disk_format,
    inspect_qcow2_header, qcow2_backing_depth, resize_qcow2, rewrite_qcow2_backing_file,
};
use crate::reflink::{
    clone_or_fallback, clone_reflink_only, extend_sparse_raw, is_block_device, unseal_writable,
};

pub const ROOT_IOTHREAD_ID: &str = "io0";
pub const ROOT_DISK_SERIAL: &str = "oskit-root";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskFormat {
    Raw,
    Qcow2,
}

impl DiskFormat {
    pub fn as_qemu_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Qcow2 => "qcow2",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayStrategy {
    #[default]
    Auto,
    Reflink,
    Qcow2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskAttachment {
    pub path: PathBuf,
    pub format: DiskFormat,
    pub backing_path: Option<PathBuf>,
    pub virtual_size_bytes: u64,
    pub iothread_id: String,
    pub num_queues: u32,
    pub queue_size: u32,
    pub aio: AioBackend,
    pub cache_policy: DiskCachePolicy,
    pub cache_config: DiskCacheConfig,
    pub readonly: bool,
    pub serial: String,
    pub write_cache: bool,
    pub reflink_used: bool,
}

impl DiskAttachment {
    pub fn qemu_iothread_arg(&self) -> String {
        format!("iothread,id={}", self.iothread_id)
    }

    /// Build the QMP/CLI `blockdev` specification for this disk.
    /// Raw disks explicitly enforce `detect-zeroes=off` and `discard=ignore`.
    pub fn qemu_blockdev_json(&self, node_name: &str) -> Value {
        let file_node = format!("{node_name}-file");
        json!({
            "driver": self.format.as_qemu_str(),
            "node-name": node_name,
            "read-only": self.readonly,
            "cache": {
                "direct": self.cache_config.direct,
                "no-flush": self.cache_config.no_flush,
            },
            "detect-zeroes": if matches!(self.format, DiskFormat::Raw) {
                "off"
            } else {
                self.cache_config.detect_zeroes.as_qemu_str()
            },
            "discard": if matches!(self.format, DiskFormat::Raw) {
                "ignore"
            } else {
                self.cache_config.discard.as_qemu_str()
            },
            "file": {
                "driver": "file",
                "node-name": file_node,
                "filename": self.path,
                "aio": self.aio.as_qemu_str(),
                "cache": {
                    "direct": self.cache_config.direct,
                    "no-flush": self.cache_config.no_flush,
                }
            }
        })
    }

    pub fn qemu_device_arg(&self, drive_node: &str) -> String {
        format!(
            "virtio-blk-pci,drive={drive_node},iothread={},num-queues={},queue-size={},write-cache={},serial={}",
            self.iothread_id,
            self.num_queues,
            self.queue_size,
            if self.write_cache { "on" } else { "off" },
            self.serial
        )
    }
}

#[derive(Debug, Clone)]
pub struct RootDiskPrepareOpts {
    pub base_raw: PathBuf,
    pub instance_dir: PathBuf,
    pub target_size_bytes: Option<u64>,
    pub vcpus: u32,
    pub ephemeral: bool,
    pub strategy: OverlayStrategy,
}

#[derive(Debug, Clone, Default)]
pub struct RootDiskManager;

impl RootDiskManager {
    pub fn new() -> Self {
        Self
    }

    /// Prepare an instance writable root disk on top of read-only `base.raw` or read-only
    /// `base.qcow2` (whose backing points to a parent read-only `base.raw`).
    ///
    /// - When source is `base.raw`:
    ///   - Path A (preferred): 0ms CoW reflink clone to `instance.raw` (no qcow2 overhead).
    ///   - Path B (fallback or explicit `OverlayStrategy::Qcow2`): single-layer 256K `qcow2 v3`.
    /// - When source is read-only `base.qcow2`:
    ///   - Validates total backing depth will stay `<= 2` (`instance.qcow2 -> base.qcow2 -> base.raw`),
    ///     derives a single-layer 256K `instance.qcow2` with zero full-disk copy, and supports
    ///     growing virtual capacity via `target_size_bytes`.
    pub fn prepare_root_disk(&self, opts: &RootDiskPrepareOpts) -> StoreResult<DiskAttachment> {
        let base_meta =
            fs::metadata(&opts.base_raw).map_err(|e| StoreError::io_path(&opts.base_raw, e))?;
        let base_format = detect_disk_format(&opts.base_raw)?;
        let base_size = match base_format {
            DiskFormat::Raw => base_meta.len(),
            DiskFormat::Qcow2 => inspect_qcow2_header(&opts.base_raw)?.virtual_size,
        };
        let virtual_size = opts.target_size_bytes.unwrap_or(base_size);
        if virtual_size < base_size {
            return Err(StoreError::CannotShrink {
                current: base_size,
                requested: virtual_size,
            });
        }

        fs::create_dir_all(&opts.instance_dir)
            .map_err(|e| StoreError::io_path(&opts.instance_dir, e))?;

        let cache_policy = if opts.ephemeral {
            DiskCachePolicy::EphemeralUnsafe
        } else {
            DiskCachePolicy::Persistent
        };
        let num_queues = resolve_num_queues(opts.vcpus);

        if base_format == DiskFormat::Qcow2 {
            let base_depth = qcow2_backing_depth(&opts.base_raw)?;
            if base_depth + 1 > MAX_ROOT_QCOW2_BACKING_DEPTH {
                return Err(StoreError::Qcow2(format!(
                    "deriving instance.qcow2 from {:?} (depth {base_depth}) would exceed maximum backing depth {MAX_ROOT_QCOW2_BACKING_DEPTH}",
                    opts.base_raw
                )));
            }
            return prepare_qcow2_root(
                &opts.base_raw,
                DiskFormat::Qcow2,
                &opts.instance_dir,
                virtual_size,
                num_queues,
                cache_policy,
            );
        }

        match opts.strategy {
            OverlayStrategy::Auto => {
                let instance_raw = opts.instance_dir.join("instance.raw");
                match clone_reflink_only(&opts.base_raw, &instance_raw) {
                    Ok(_) => {
                        unseal_writable(&instance_raw)?;
                        if virtual_size > base_size {
                            extend_sparse_raw(&instance_raw, virtual_size)?;
                        }
                        Ok(build_root_attachment(
                            instance_raw,
                            DiskFormat::Raw,
                            None,
                            virtual_size,
                            num_queues,
                            cache_policy,
                            true,
                        ))
                    }
                    Err(StoreError::ReflinkUnsupported { .. }) => {
                        let _ = fs::remove_file(&instance_raw);
                        prepare_qcow2_root(
                            &opts.base_raw,
                            DiskFormat::Raw,
                            &opts.instance_dir,
                            virtual_size,
                            num_queues,
                            cache_policy,
                        )
                    }
                    Err(e) => Err(e),
                }
            }
            OverlayStrategy::Reflink => {
                let instance_raw = opts.instance_dir.join("instance.raw");
                clone_reflink_only(&opts.base_raw, &instance_raw)?;
                unseal_writable(&instance_raw)?;
                if virtual_size > base_size {
                    extend_sparse_raw(&instance_raw, virtual_size)?;
                }
                Ok(build_root_attachment(
                    instance_raw,
                    DiskFormat::Raw,
                    None,
                    virtual_size,
                    num_queues,
                    cache_policy,
                    true,
                ))
            }
            OverlayStrategy::Qcow2 => prepare_qcow2_root(
                &opts.base_raw,
                DiskFormat::Raw,
                &opts.instance_dir,
                virtual_size,
                num_queues,
                cache_policy,
            ),
        }
    }

    /// Independently clone an existing instance disk (`instance.raw` or `instance.qcow2`) into
    /// `dst_dir` for cold/live container fork (`oskit fork`).
    ///
    /// - `Raw`: prefers 0ms `clone_reflink_only`, falling back to sparse copy into `dst_dir/instance.raw`.
    /// - `Qcow2`: independently copies the source qcow2 overlay into `dst_dir/instance.qcow2`
    ///   (reflink first, sparse-copy fallback), preserving the exact same backing depth without
    ///   referencing `src_path`, so modifying or deleting the source container never affects the fork.
    pub fn clone_instance_disk(
        src_path: &Path,
        src_format: DiskFormat,
        dst_dir: &Path,
        target_size_bytes: Option<u64>,
        vcpus: u32,
        ephemeral: bool,
    ) -> StoreResult<DiskAttachment> {
        let src_meta = fs::metadata(src_path).map_err(|e| StoreError::io_path(src_path, e))?;
        if !src_meta.is_file() {
            return Err(StoreError::InvalidArgument(format!(
                "source instance disk {:?} is not a regular file",
                src_path
            )));
        }

        fs::create_dir_all(dst_dir).map_err(|e| StoreError::io_path(dst_dir, e))?;
        let cache_policy = if ephemeral {
            DiskCachePolicy::EphemeralUnsafe
        } else {
            DiskCachePolicy::Persistent
        };
        let num_queues = resolve_num_queues(vcpus);

        match src_format {
            DiskFormat::Raw => {
                let current_size = src_meta.len();
                let virtual_size = target_size_bytes.unwrap_or(current_size);
                if virtual_size < current_size {
                    return Err(StoreError::CannotShrink {
                        current: current_size,
                        requested: virtual_size,
                    });
                }
                let dst_path = dst_dir.join("instance.raw");
                let outcome = clone_or_fallback(src_path, &dst_path)?;
                unseal_writable(&dst_path)?;
                if virtual_size > current_size {
                    extend_sparse_raw(&dst_path, virtual_size)?;
                }
                Ok(build_root_attachment(
                    dst_path,
                    DiskFormat::Raw,
                    None,
                    virtual_size,
                    num_queues,
                    cache_policy,
                    outcome.reflink_used,
                ))
            }
            DiskFormat::Qcow2 => {
                let info = inspect_qcow2_header(src_path)?;
                let current_size = info.virtual_size;
                let virtual_size = target_size_bytes.unwrap_or(current_size);
                if virtual_size < current_size {
                    return Err(StoreError::CannotShrink {
                        current: current_size,
                        requested: virtual_size,
                    });
                }
                let dst_path = dst_dir.join("instance.qcow2");
                let outcome = clone_or_fallback(src_path, &dst_path)?;
                unseal_writable(&dst_path)?;

                // If the source qcow2 stored a relative backing path and was cloned to a different
                // directory, rewrite it to the canonicalized absolute path so the clone remains valid.
                if let (Some(backing_resolved), Some(backing_raw)) =
                    (info.backing_file.as_ref(), info.backing_file_raw.as_deref())
                    && !Path::new(backing_raw).is_absolute()
                    && src_path.parent() != dst_path.parent()
                {
                    let bfmt = match info.backing_format.as_deref() {
                        Some(f) if f.eq_ignore_ascii_case("qcow2") => DiskFormat::Qcow2,
                        Some(f) if f.eq_ignore_ascii_case("raw") => DiskFormat::Raw,
                        _ => detect_disk_format(backing_resolved)?,
                    };
                    rewrite_qcow2_backing_file(&dst_path, backing_resolved, bfmt)?;
                }

                if virtual_size > current_size {
                    resize_qcow2(&dst_path, virtual_size)?;
                }
                Ok(build_root_attachment(
                    dst_path,
                    DiskFormat::Qcow2,
                    info.backing_file,
                    virtual_size,
                    num_queues,
                    cache_policy,
                    outcome.reflink_used,
                ))
            }
        }
    }

    /// Grow an existing root disk image (`--storage-opt size=...`).
    pub fn resize_root_disk(
        path: &Path,
        format: DiskFormat,
        target_size_bytes: u64,
    ) -> StoreResult<()> {
        match format {
            DiskFormat::Raw => {
                extend_sparse_raw(path, target_size_bytes)?;
                Ok(())
            }
            DiskFormat::Qcow2 => resize_qcow2(path, target_size_bytes),
        }
    }

    /// Remove an instance writable disk file if it exists.
    pub fn cleanup_instance_disk(attachment: &DiskAttachment) -> StoreResult<()> {
        if attachment.path.exists() {
            let _ = unseal_writable(&attachment.path);
            fs::remove_file(&attachment.path)
                .map_err(|e| StoreError::io_path(&attachment.path, e))?;
        }
        Ok(())
    }
}

fn prepare_qcow2_root(
    backing_disk: &Path,
    backing_format: DiskFormat,
    instance_dir: &Path,
    virtual_size: u64,
    num_queues: u32,
    cache_policy: DiskCachePolicy,
) -> StoreResult<DiskAttachment> {
    let overlay_path = instance_dir.join("instance.qcow2");
    create_qcow2_overlay_with_format(
        backing_disk,
        backing_format,
        &overlay_path,
        Some(virtual_size),
    )?;
    Ok(build_root_attachment(
        overlay_path,
        DiskFormat::Qcow2,
        Some(backing_disk.to_path_buf()),
        virtual_size,
        num_queues,
        cache_policy,
        false,
    ))
}

fn build_root_attachment(
    path: PathBuf,
    format: DiskFormat,
    backing_path: Option<PathBuf>,
    virtual_size_bytes: u64,
    num_queues: u32,
    cache_policy: DiskCachePolicy,
    reflink_used: bool,
) -> DiskAttachment {
    let block_dev = is_block_device(&path);
    let cache_config = DiskCacheConfig::for_target(block_dev, cache_policy);
    DiskAttachment {
        path,
        format,
        backing_path,
        virtual_size_bytes,
        iothread_id: ROOT_IOTHREAD_ID.to_string(),
        num_queues,
        queue_size: DEFAULT_QUEUE_SIZE,
        aio: cache_config.aio,
        cache_policy,
        cache_config,
        readonly: false,
        serial: ROOT_DISK_SERIAL.to_string(),
        write_cache: true,
        reflink_used,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, SeekFrom, Write};

    use crate::qcow2::{
        QCOW2_CLUSTER_SIZE, convert_qcow2_to_raw_native, create_qcow2_overlay_native_with_format,
    };
    use crate::reflink::{create_sparse_raw, seal_readonly_base};

    fn test_dir(name: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/scratch")
            .join(format!("l1-root-{name}-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_qcow2_cluster_data(
        qcow2_path: &Path,
        cluster_idx: u64,
        fill_byte: u8,
        ext_l2: bool,
    ) {
        let csz = QCOW2_CLUSTER_SIZE;
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(qcow2_path)
            .unwrap();
        let file_len = f.metadata().unwrap().len();
        let next_cluster = file_len.div_ceil(csz);
        let l2_cluster = next_cluster;
        let data_cluster = next_cluster + 1;
        f.set_len((data_cluster + 1) * csz).unwrap();

        // Read L1 table offset from header[40..48]
        let mut l1_off_bytes = [0u8; 8];
        f.seek(SeekFrom::Start(40)).unwrap();
        f.read_exact(&mut l1_off_bytes).unwrap();
        let l1_off = u64::from_be_bytes(l1_off_bytes);

        // L1[0] -> l2_cluster
        let l1_entry = (1u64 << 63) | (l2_cluster * csz);
        f.seek(SeekFrom::Start(l1_off)).unwrap();
        f.write_all(&l1_entry.to_be_bytes()).unwrap();

        // L2[cluster_idx] -> data_cluster
        let desc = (1u64 << 63) | (data_cluster * csz);
        if ext_l2 {
            let mut entry = [0u8; 16];
            entry[0..8].copy_from_slice(&desc.to_be_bytes());
            entry[8..16].copy_from_slice(&0xffff_ffffu64.to_be_bytes());
            f.seek(SeekFrom::Start(l2_cluster * csz + cluster_idx * 16))
                .unwrap();
            f.write_all(&entry).unwrap();
        } else {
            f.seek(SeekFrom::Start(l2_cluster * csz + cluster_idx * 8))
                .unwrap();
            f.write_all(&desc.to_be_bytes()).unwrap();
        }

        f.seek(SeekFrom::Start(data_cluster * csz)).unwrap();
        f.write_all(&vec![fill_byte; csz as usize]).unwrap();
        f.sync_all().unwrap();
    }

    #[test]
    fn prepare_root_disk_from_readonly_base_qcow2_enforces_depth_and_growth() {
        let dir = test_dir("base-qcow2");
        let csz = QCOW2_CLUSTER_SIZE;
        let base_size = 4 * csz; // 1 MiB
        let grown_size = 6 * csz; // 1.5 MiB

        let parent_raw = dir.join("parent-base.raw");
        create_sparse_raw(&parent_raw, base_size).unwrap();
        {
            let mut f = OpenOptions::new().write(true).open(&parent_raw).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(&vec![0x11u8; csz as usize]).unwrap();
            f.seek(SeekFrom::Start(csz)).unwrap();
            f.write_all(&vec![0x22u8; csz as usize]).unwrap();
            f.sync_all().unwrap();
        }
        seal_readonly_base(&parent_raw).unwrap();

        // Build read-only base.qcow2 (depth 1: base.qcow2 -> parent-base.raw) modifying cluster 1 to 0xAA.
        let base_qcow2 = dir.join("base.qcow2");
        create_qcow2_overlay_native_with_format(&parent_raw, DiskFormat::Raw, &base_qcow2, base_size)
            .unwrap();
        write_qcow2_cluster_data(&base_qcow2, 1, 0xAA, true);
        seal_readonly_base(&base_qcow2).unwrap();
        assert_eq!(qcow2_backing_depth(&base_qcow2).unwrap(), 1);

        // Prepare instance A with grown virtual capacity (depth 2: instance.qcow2 -> base.qcow2 -> parent-base.raw).
        let mgr = RootDiskManager::new();
        let inst_a_dir = dir.join("inst-a");
        let att_a = mgr
            .prepare_root_disk(&RootDiskPrepareOpts {
                base_raw: base_qcow2.clone(),
                instance_dir: inst_a_dir,
                target_size_bytes: Some(grown_size),
                vcpus: 4,
                ephemeral: false,
                strategy: OverlayStrategy::Auto,
            })
            .unwrap();
        assert_eq!(att_a.format, DiskFormat::Qcow2);
        assert_eq!(att_a.virtual_size_bytes, grown_size);
        assert_eq!(att_a.backing_path.as_deref(), Some(base_qcow2.as_path()));
        assert!(!att_a.reflink_used);
        assert_eq!(qcow2_backing_depth(&att_a.path).unwrap(), 2);

        let info_a = inspect_qcow2_header(&att_a.path).unwrap();
        assert_eq!(info_a.virtual_size, grown_size);
        assert_eq!(info_a.backing_format.as_deref(), Some("qcow2"));

        // Flatten inst A via native converter -> cluster 0 = 0x11 (parent), cluster 1 = 0xAA (base.qcow2), len = grown_size.
        let flat_a = dir.join("flat-a.raw");
        convert_qcow2_to_raw_native(&att_a.path, &flat_a).unwrap();
        let bytes_a = fs::read(&flat_a).unwrap();
        assert_eq!(bytes_a.len() as u64, grown_size);
        assert!(bytes_a[0..csz as usize].iter().all(|&b| b == 0x11));
        assert!(bytes_a[csz as usize..(2 * csz) as usize].iter().all(|&b| b == 0xAA));
        assert!(bytes_a[(4 * csz) as usize..].iter().all(|&b| b == 0x00));

        // Trying to use depth-2 `att_a.path` as a base disk MUST be rejected (would exceed depth 2).
        let depth3_err = mgr.prepare_root_disk(&RootDiskPrepareOpts {
            base_raw: att_a.path.clone(),
            instance_dir: dir.join("inst-too-deep"),
            target_size_bytes: None,
            vcpus: 2,
            ephemeral: false,
            strategy: OverlayStrategy::Auto,
        });
        assert!(
            matches!(depth3_err, Err(StoreError::Qcow2(_))),
            "depth-3 chain must be rejected, got: {depth3_err:?}"
        );

        let _ = unseal_writable(&base_qcow2);
        let _ = unseal_writable(&parent_raw);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clone_instance_disk_raw_and_qcow2_are_independent_after_source_modify_or_delete() {
        let dir = test_dir("clone-instance");
        let csz = QCOW2_CLUSTER_SIZE;
        let orig_size = 4 * csz;
        let grown_size = 6 * csz;

        // 1. Raw instance disk cold clone.
        let src_raw = dir.join("src-raw/instance.raw");
        create_sparse_raw(&src_raw, orig_size).unwrap();
        {
            let mut f = OpenOptions::new().write(true).open(&src_raw).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(&vec![0x55u8; csz as usize]).unwrap();
            f.sync_all().unwrap();
        }
        let cloned_raw = RootDiskManager::clone_instance_disk(
            &src_raw,
            DiskFormat::Raw,
            &dir.join("dst-raw"),
            Some(grown_size),
            4,
            false,
        )
        .unwrap();
        assert_eq!(cloned_raw.format, DiskFormat::Raw);
        assert_eq!(cloned_raw.virtual_size_bytes, grown_size);
        assert_eq!(cloned_raw.backing_path, None);

        // Mutate then delete source raw -> clone must remain intact!
        {
            let mut f = OpenOptions::new().write(true).open(&src_raw).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(&vec![0xFFu8; csz as usize]).unwrap();
            f.sync_all().unwrap();
        }
        fs::remove_file(&src_raw).unwrap();

        let dst_raw_bytes = fs::read(&cloned_raw.path).unwrap();
        assert_eq!(dst_raw_bytes.len() as u64, grown_size);
        assert!(dst_raw_bytes[0..csz as usize].iter().all(|&b| b == 0x55));

        // 2. Qcow2 instance disk cold clone (with relative backing path to also verify path fixup).
        let base_raw = dir.join("src-qcow2/base.raw");
        create_sparse_raw(&base_raw, orig_size).unwrap();
        {
            let mut f = OpenOptions::new().write(true).open(&base_raw).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(&vec![0x33u8; csz as usize]).unwrap();
            f.seek(SeekFrom::Start(csz)).unwrap();
            f.write_all(&vec![0x44u8; csz as usize]).unwrap();
            f.sync_all().unwrap();
        }
        seal_readonly_base(&base_raw).unwrap();

        let src_qcow2 = dir.join("src-qcow2/instance.qcow2");
        create_qcow2_overlay_native_with_format(
            Path::new("base.raw"),
            DiskFormat::Raw,
            &src_qcow2,
            orig_size,
        )
        .unwrap();
        // Write cluster 1 = 0x77 into source qcow2 overlay.
        write_qcow2_cluster_data(&src_qcow2, 1, 0x77, true);

        let cloned_qcow2 = RootDiskManager::clone_instance_disk(
            &src_qcow2,
            DiskFormat::Qcow2,
            &dir.join("dst-qcow2"),
            Some(grown_size),
            2,
            true,
        )
        .unwrap();
        assert_eq!(cloned_qcow2.format, DiskFormat::Qcow2);
        assert_eq!(cloned_qcow2.virtual_size_bytes, grown_size);
        assert_eq!(cloned_qcow2.cache_policy, DiskCachePolicy::EphemeralUnsafe);
        assert_eq!(qcow2_backing_depth(&cloned_qcow2.path).unwrap(), 1);

        // Mutate and DELETE source qcow2 -> cloned qcow2 must still resolve base.raw + cluster 1 = 0x77!
        write_qcow2_cluster_data(&src_qcow2, 1, 0xEE, true);
        fs::remove_file(&src_qcow2).unwrap();

        let flat_cloned = dir.join("flat-cloned-qcow2.raw");
        convert_qcow2_to_raw_native(&cloned_qcow2.path, &flat_cloned).unwrap();
        let bytes = fs::read(&flat_cloned).unwrap();
        assert_eq!(bytes.len() as u64, grown_size);
        assert!(bytes[0..csz as usize].iter().all(|&b| b == 0x33));
        assert!(bytes[csz as usize..(2 * csz) as usize].iter().all(|&b| b == 0x77));

        let _ = unseal_writable(&base_raw);
        let _ = fs::remove_dir_all(&dir);
    }
}
