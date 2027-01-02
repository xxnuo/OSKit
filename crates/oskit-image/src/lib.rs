//! OSKit OCI chunked VM image distribution, local `images.db` store, and `OSKitfile` builder.

pub mod archive;
pub mod bootstrap;
pub mod chunker;
pub mod error;
pub mod fat_seed;
pub mod imagedb;
pub mod macrecovery;
pub mod oskitfile;
pub mod qcow2_delta;
pub mod reference;
pub mod registry;
pub mod spec;

pub use archive::{
    ArchiveExportReport, ArchiveImportReport, export_image_tar, import_image_tar,
};
pub use bootstrap::{
    AndroidBootstrapOpts, DEFAULT_LINUX_DISTRO_DISK_BYTES, DEFAULT_MACOS_DISK_BYTES,
    DEFAULT_MOBILE_DISK_BYTES, DEFAULT_VIRTIO_WIN_ISO_URL, DEFAULT_WINDOWS_ADMIN_PASSWORD,
    DEFAULT_WINDOWS_DISK_BYTES, LinuxBootstrapMode, LinuxBootstrapOpts, LinuxBootstrapWorkspace,
    MacosAmd64BootstrapOpts, MacosAmd64BootstrapWorkspace, MacosArm64BootstrapOpts,
    MacosArm64BootstrapWorkspace, MacosIpswMetadata, OpenHarmonyBootstrapOpts,
    WindowsBootstrapOpts, WindowsBootstrapWorkspace, bootstrap_android_image,
    bootstrap_openharmony_image, download_virtio_win_iso, generate_android_entry_script,
    generate_macos_agent_install_script, generate_macos_esp_autorun_script,
    generate_openharmony_entry_script, inspect_macos_ipsw_metadata, prepare_linux_bootstrap,
    prepare_macos_amd64_bootstrap, prepare_macos_arm64_bootstrap, prepare_windows_bootstrap,
};
pub use chunker::{
    DEFAULT_CHUNK_SIZE, DEFAULT_PULL_CONCURRENCY, DELTA_QCOW2_CLUSTER_BITS,
    DELTA_QCOW2_CLUSTER_SIZE, LocalChunkSource, PackOptions, PackedBootLayer, PackedChunk,
    PackedDeltaLayer, PackedDisk, SparseWriteStats, SparseWriter, StreamChunkWriter,
    apply_delta_qcow2_zstd, apply_qcow2_delta_in_place, apply_qcow2_delta_in_place_opts,
    apply_qcow2_delta_to_raw,
    clone_raw_cow_or_sparse, copy_sparse_raw, decompress_zstd_chunk_to_sparse, is_all_zero,
    materialize_delta_qcow2_backed, pack_boot_dir_to_tar_zstd, pack_delta_qcow2_zstd,
    pack_sparse_raw_to_chunks, seal_file_readonly, sha256_file, sparse_allocated_bytes,
    try_clone_raw_reflink, unpack_boot_tar_zstd, unpack_chunks_to_sparse_raw,
};
pub use error::{ImageError, Result};
pub use fat_seed::{
    DEFAULT_MIN_DISK_BYTES, DEFAULT_PARTITION_LBA_START, EFI_SYSTEM_PARTITION_GUID_LE,
    FAT32_MAX_CLUSTERS, FAT32_MIN_CLUSTERS, FAT32_RESERVED_SECTORS, Fat32BpbInfo,
    Fat32DirEntryInfo, FatSeedOptions, FatSeedReport, GPT_ENTRY_COUNT, GPT_ENTRY_SIZE,
    GPT_META_SECTORS, GPT_SIGNATURE, GptHeaderInfo, PartitionScheme, SECTOR_SIZE, SeedContent,
    SeedEntry, build_fat32_seed_image, build_iso9660_joliet_seed_image, crc32_ieee,
    extract_iso9660_file_to_path, inspect_fat32_bpb, list_fat32_dir, locate_iso9660_file_extents,
    read_fat32_file, read_gpt_header,
};
pub use imagedb::{
    DeltaImportRequest, ImageDb, ImageRecord, LocalImportRequest, ManifestListMember, PruneReport,
    RegistryConfig, RemoveReport, StagedManifestList,
};
pub use macrecovery::{
    CHUNKLIST_ENTRY_SIZE, CHUNKLIST_FILE_VER_V1, CHUNKLIST_HEADER_SIZE, CHUNKLIST_MAGIC,
    CHUNKLIST_METHOD_SHA256, ChunklistReport, DEFAULT_OSRECOVERY_BASE_URL, HeadlessRecoveryReport,
    INTERNET_RECOVERY_USER_AGENT, MACOS_RECOVERY_PRESETS, MacOsRecoveryPreset, MacRecoveryClient,
    OpenCoreOpts, RecoveryDownloadReport, RecoveryImageInfo, discover_cached_opencore_x64_dir,
    ensure_opencore_x64_tree, extract_and_patch_headless_recovery_dmg, find_recovery_preset,
    generate_macos_agent_launchdaemon_plist, generate_opencore_config_plist,
    parse_recovery_image_response, verify_apple_chunklist,
};
pub use oskitfile::{
    BuildPlan, BuildStage, BuildStep, CopySpec, Instruction, OskitFile, ResourceSpec, ShellOrExec,
    apply_instruction_to_config, expand_vars, hash_context_sources, parse_byte_size,
    parse_oskitfile, parse_oskitfile_path, parse_oskitfile_with_args, plan_build,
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
