//! OSKit three-tier high-performance storage engine.
//!
//! - L1 (`l1_root`): Reflink sparse raw root disk cloning or 256 KiB qcow2 v3 overlay.
//! - L2 (`l2_volume`): Docker-style Named Block Volumes with concurrent `:cow` snapshots.
//! - L3 (`l3_bind`): `vhost-user-fs` descriptor and sandboxed `HostFsServer` backend.

pub mod aio;
pub mod error;
pub mod l1_root;
pub mod l2_volume;
pub mod l3_bind;
pub mod qcow2;
pub mod reflink;
pub mod vhost_user_fs;

pub use aio::{
    AioBackend, DEFAULT_QUEUE_SIZE, DetectZeroesMode, DiscardMode, DiskCacheConfig,
    DiskCachePolicy, FUSE_OVER_IO_URING_ALLOWED, IoUringProbeResult, MAX_VIRTIO_BLK_QUEUES,
    probe_io_uring_1sqe, resolve_num_queues, select_file_aio_backend,
};
pub use error::{StoreError, StoreResult};
pub use l1_root::{
    DiskAttachment, DiskFormat, OverlayStrategy, ROOT_DISK_SERIAL, ROOT_IOTHREAD_ID,
    RootDiskManager, RootDiskPrepareOpts,
};
pub use l2_volume::{
    DEFAULT_VOLUME_SIZE_BYTES, VOLUME_IOTHREAD_ID, VolumeCowSession, VolumeCreateOpts,
    VolumeFsType, VolumeInfo, VolumeLease, VolumeManager, VolumeMetadata, VolumeMountMode,
    parse_size_bytes, validate_volume_name,
};
pub use l3_bind::{
    BATCH_MAX_ITEMS, BatchCreateWriteCloseResp, BatchCreateWriteItem, BatchItemStatus,
    BatchReleaseResp, BatchUnlinkResp, BatchWriteCloseResp, BatchWriteItem, BindMountSpec,
    BindMountTransport, DirEntryPlus, FileAttr, FileKind, HANDLE_SHARDS, HostFsServer,
    MAX_PREAD_LEN, OPENDIR_PLUS_MAX_BYTES, OpenFlags, OpendirPlusResp, SetAttrReq, StatFsResp,
    VhostUserFsDescriptor,
};
pub use qcow2::{
    MAX_ROOT_QCOW2_BACKING_DEPTH, QCOW2_CLUSTER_BITS, QCOW2_CLUSTER_SIZE, QCOW2_CREATE_OPTIONS,
    QCOW2_SUBCLUSTER_SIZE, Qcow2CreateMethod, Qcow2HeaderInfo, convert_qcow2_to_raw,
    convert_qcow2_to_raw_native, create_qcow2_overlay, create_qcow2_overlay_native,
    create_qcow2_overlay_native_with_format, create_qcow2_overlay_with_format, detect_disk_format,
    find_qemu_img, inspect_qcow2_header, is_qcow2_file, qcow2_backing_depth, resize_qcow2,
    resize_qcow2_native, rewrite_qcow2_backing_file,
};
pub use reflink::{
    CloneOutcome, FilesystemKind, PunchStats, ReflinkCapability, ReflinkMechanism, allocated_bytes,
    clone_or_fallback, clone_reflink_only, create_sparse_raw, extend_sparse_raw, is_block_device,
    probe_reflink_capability, punch_zero_holes, seal_readonly_base, unseal_writable,
};
pub use vhost_user_fs::{
    DEFAULT_MAX_WRITE, FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION,
    VHOST_USER_MAX_MEM_SLOTS, VHOST_USER_QUEUE_NUM, VhostUserFsDaemon,
};
