use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::aio::{
    AioBackend, DEFAULT_QUEUE_SIZE, DiskCacheConfig, DiskCachePolicy, resolve_num_queues,
};
use crate::error::{StoreError, StoreResult};
use crate::qcow2::{create_qcow2_overlay, resize_qcow2};
use crate::reflink::{clone_reflink_only, extend_sparse_raw, is_block_device, unseal_writable};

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

    /// Prepare an instance writable root disk on top of read-only `base.raw`.
    /// - Path A (preferred): 0ms CoW reflink clone to `instance.raw` (no qcow2 overhead).
    /// - Path B (fallback or explicit `OverlayStrategy::Qcow2`): single-layer 256K `qcow2 v3`.
    pub fn prepare_root_disk(&self, opts: &RootDiskPrepareOpts) -> StoreResult<DiskAttachment> {
        let base_meta =
            fs::metadata(&opts.base_raw).map_err(|e| StoreError::io_path(&opts.base_raw, e))?;
        let base_size = base_meta.len();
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
                &opts.instance_dir,
                virtual_size,
                num_queues,
                cache_policy,
            ),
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
    base_raw: &Path,
    instance_dir: &Path,
    virtual_size: u64,
    num_queues: u32,
    cache_policy: DiskCachePolicy,
) -> StoreResult<DiskAttachment> {
    let overlay_path = instance_dir.join("instance.qcow2");
    create_qcow2_overlay(base_raw, &overlay_path, Some(virtual_size))?;
    Ok(build_root_attachment(
        overlay_path,
        DiskFormat::Qcow2,
        Some(base_raw.to_path_buf()),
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
