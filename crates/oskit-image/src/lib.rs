//! OSKit OCI chunked VM image distribution, local `images.db` store, and `OSKitfile` builder.

pub mod chunker;
pub mod error;
pub mod imagedb;
pub mod oskitfile;
pub mod reference;
pub mod registry;
pub mod spec;

pub use chunker::{
    DEFAULT_CHUNK_SIZE, DEFAULT_PULL_CONCURRENCY, LocalChunkSource, PackOptions, PackedBootLayer,
    PackedChunk, PackedDisk, SparseWriteStats, SparseWriter, StreamChunkWriter,
    apply_qcow2_delta_to_raw, copy_sparse_raw, decompress_zstd_chunk_to_sparse, is_all_zero,
    pack_boot_dir_to_tar_zstd, pack_sparse_raw_to_chunks, seal_file_readonly, sha256_file,
    sparse_allocated_bytes, unpack_boot_tar_zstd, unpack_chunks_to_sparse_raw,
};
pub use error::{ImageError, Result};
pub use imagedb::{
    ImageDb, ImageRecord, LocalImportRequest, PruneReport, RegistryConfig, RemoveReport,
};
pub use oskitfile::{
    BuildPlan, BuildStage, BuildStep, CopySpec, Instruction, OskitFile, ResourceSpec, ShellOrExec,
    apply_instruction_to_config, expand_vars, hash_context_sources, parse_byte_size,
    parse_oskitfile, parse_oskitfile_path, plan_build,
};
pub use reference::{
    ImageRef, Platform, is_loopback_host, normalize_arch, normalize_os, validate_digest,
};
pub use registry::{
    AuthChallenge, PullOptions, PushResult, RegistryClient, load_docker_config_auths,
    parse_www_authenticate,
};
pub use spec::{
    ANN_CHUNK_INDEX, ANN_CHUNK_OFFSET, ANN_CHUNK_RAW_SHA256, ANN_CHUNK_VIRTUAL_SIZE,
    ANN_DISK_VIRTUAL_SIZE, ANN_LAYER_SEQ, ANN_ROLE, BootMode, ContainerImageConfig,
    DeltaLayerMeta, DiskChunkMeta, MEDIA_TYPE_CONTAINER_CONFIG, MEDIA_TYPE_DOCKER_CONFIG,
    MEDIA_TYPE_DOCKER_LAYER_GZIP, MEDIA_TYPE_DOCKER_MANIFEST_LIST, MEDIA_TYPE_DOCKER_MANIFEST_V2,
    MEDIA_TYPE_OCI_INDEX, MEDIA_TYPE_OCI_LAYER_GZIP, MEDIA_TYPE_OCI_LAYER_TAR,
    MEDIA_TYPE_OCI_LAYER_ZSTD, MEDIA_TYPE_OCI_MANIFEST, MEDIA_TYPE_VM_BOOT, MEDIA_TYPE_VM_CONFIG,
    MEDIA_TYPE_VM_DISK_CHUNK, MEDIA_TYPE_VM_DISK_DELTA, ManifestDocument, OciDescriptor,
    OciImageIndex, OciImageManifest, OciPlatform, ROLE_BASE_DISK, ROLE_BOOT, ROLE_DELTA_LAYER,
    VmBootConfig, VmDefaultsConfig, VmHistoryEntry, VmImageConfig, VmRuntimeConfig,
    apply_container_layer_to_dir, digest_hex, sha256_digest,
};
