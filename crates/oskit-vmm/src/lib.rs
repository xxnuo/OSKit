//! OSKit VMM driver layer:
//! - 6×6 host-guest platform matrix & `AccelPlan` (`Kvm`, `Whpx`, `Hvf`, `AppleVz`, `Mttcg`).
//! - Customized `oskit-qemu-{x86_64,aarch64}` & UEFI firmware discovery + `probe_host_capabilities()`.
//! - Golden-tuned `QemuCommandBuilder` (IOThreads `io0`/`io1`, 16 `null-co` hot-swap slots, `SharedRam` CoW).
//! - Async multiplexed `QmpClient` with event broadcast and `blockdev-reopen`.
//! - Async multiplexed `AgentClient` with 4 MiB credit-controlled `ExecHandle`, streaming `tar` archives,
//!   and bidirectional L3 `oskit-fs` (`HostFsServer`) micro-batch bridge.
//! - Cross-platform `SharedRam` CoW sub-second `SnapshotManager`.
//! - `darwin-arm64` `AppleVzMacDriver` (`Virtualization.framework`) and unified `VmManager` / `RunningVm`.

pub mod agent_client;
pub mod args;
pub mod binary;
pub mod error;
pub mod platform;
pub mod provider;
pub mod qmp;
pub mod snapshot;
pub mod vm;
pub mod vz_macos;

pub use agent_client::{AgentClient, AgentError, DEFAULT_AGENT_RPC_TIMEOUT, ExecHandle, ExecOutput};
pub use args::{
    AgentSerialEndpoint, AgentTransportKind, ArmGicVersion, BootConfig, ColdDiskBus,
    IncomingSource, MemoryBackendMode, NicModel, PREATTACHED_SLOT_COUNT, PreattachedSlotSpec,
    QemuCommandBuilder, QmpEndpoint, SerialConsole, StorageLayout, VncConfig, decode_applesmc_osk,
    escape_qemu_path, slot_device_id, slot_init_node_name, slot_iothread_id, slot_node_name,
    slot_null_node_name, slot_serial,
};
pub use binary::{
    HostCapabilitiesReport, QemuBinarySource, QemuRuntimePaths, ResolvedQemuBinary,
    UefiFirmwarePair, parse_qemu_version_output, probe_host_capabilities, probe_qemu_version,
};
pub use error::{VmmError, VmmResult};
pub use platform::{
    AccelBackend, AccelPlan, Arch, DEFAULT_MTTCG_TB_SIZE_MIB, ExecutionTier, GuestOs,
    GuestPlatform, HYPERV_ENLIGHTENMENTS, HostOs, HostPlatform, MACOS_AMD64_CPU_FEATURES,
    MAX_MTTCG_VCPUS, MTTCG_AMD64_CPU_MODEL, MTTCG_ARM64_CPU_MODEL, MTTCG_MACOS_ARM64_CPU_MODEL,
    MacosArm64Policy, PlatformError, TierPolicy, clamp_tcg_vcpus, format_macos_smp_arg,
};
pub use provider::{
    DEFAULT_PROVIDER_DISCOVERY_TIMEOUT, DEFAULT_PROVIDER_RPC_TIMEOUT, DiscoveredProvider,
    ExternalProviderClient, ExternalProviderRegistry, PROVIDER_BINARY_PREFIX, ProviderCapabilities,
    ProviderError, ProviderExecRequest, ProviderExecResult, ProviderForwardRequest,
    ProviderForwardResult, ProviderInstanceCreateRequest, ProviderInstanceInfo, ProviderMountSpec,
    ProviderPortMapping,
};
pub use qmp::{DEFAULT_QMP_RPC_TIMEOUT, QmpClient, QmpError, QmpEvent, QmpStatus, QmpVersion};
pub use snapshot::{
    ARM64_PFLASH_SIZE_BYTES, AttachedVolumeSpec, FORK_META_FILENAME, LiveForkOpts,
    LiveForkSnapshot, RAM_BIN_FILENAME, RestoreSnapshotRequest, RestoreTimings, RestoredVmBundle,
    SNAPSHOT_DEVICE_LAYOUT_REV, SNAPSHOT_FORMAT_VERSION, SNAPSHOT_META_FILENAME, SnapshotArtifacts,
    SnapshotBootRecord, SnapshotError, SnapshotKey, SnapshotManager, SnapshotMetadata,
    UEFI_VARS_FILENAME, VMSTATE_BIN_FILENAME, VZSTATE_BIN_FILENAME, WarmupSnapshotRequest,
    ensure_arm64_pflash_code, generate_entropy_seed, root_resize_target_slot,
    stage_writable_uefi_vars, stage_writable_vmapple_aux, validate_snapshot_dir,
    validate_snapshot_dir_full,
};
pub use vm::{
    BootKind, HostBindMountAttachment, PersistedVmRecord, RunningVm, StaleCleanupReport,
    StandbyVm, TIER2_ROOT_SERIAL, TIER2_TRANSLATOR_GUEST_DIR, Tier2MicroVmConfig, VmManager,
    VmManagerConfig, VmMetrics, VmSpec, VmState, generate_mobile_serial, is_vm_process_alive,
    read_process_start_token,
};
#[cfg(unix)]
pub use vz_macos::spawn_dgram_to_stream_l2_bridge;
pub use vz_macos::{
    AppleVzConfig, AppleVzInstallArtifacts, AppleVzInstallConfig, AppleVzMacDriver, VmmBackendKind,
};
