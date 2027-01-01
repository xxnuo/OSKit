use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitStatus as StdExitStatus;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oskit_net::NetBackendAttachment;
use oskit_proto::{GuestBindMountSpec, InitInstanceRequest, MountSpec, NetConfig, Tier2RootfsSpec};
use oskit_store::{
    BindMountSpec, BindMountTransport, DiskAttachment, HostFsServer, OverlayStrategy,
    RootDiskManager, RootDiskPrepareOpts, VhostUserFsDaemon, VhostUserFsDescriptor,
    allocated_bytes, create_sparse_raw, unseal_writable,
};
use serde::{Deserialize, Serialize};
use tokio::process::Child;
use tracing::{debug, info, warn};

use crate::agent_client::AgentClient;
use crate::args::{
    AgentSerialEndpoint, AgentTransportKind, BootConfig, ColdDiskBus, MemoryBackendMode, NicModel,
    PREATTACHED_SLOT_COUNT, QemuCommandBuilder, QmpEndpoint, SerialConsole, StorageLayout,
    VncConfig,
};
use crate::binary::{HostCapabilitiesReport, QemuRuntimePaths, probe_host_capabilities};
use crate::error::{VmmError, VmmResult};
use crate::platform::{
    AccelPlan, ExecutionTier, GuestOs, GuestPlatform, HostPlatform, MacosArm64Policy, TierPolicy,
};
use crate::qmp::QmpClient;
use crate::snapshot::{
    AttachedVolumeSpec, DummyNetStreamGuard, ProcessJobGuard, RestoreFailure,
    RestoreSnapshotRequest, RestoreTimings, SNAPSHOT_FORMAT_VERSION, SnapshotKey, SnapshotManager,
    SnapshotMetadata, UEFI_VARS_FILENAME, VZSTATE_BIN_FILENAME, WarmupSnapshotRequest,
    allocate_agent_serial_endpoint, allocate_qmp_endpoint, atomic_replace_snapshot_dir,
    cleanup_short_instance_sockets, compute_file_sha256, connect_agent_with_child_check,
    connect_qmp_with_child_check, ensure_arm64_pflash_code, format_failure_logs,
    generate_entropy_seed, now_unix_nanos, resolve_effective_agent_channel, spawn_qemu_process,
    stage_writable_uefi_vars, stage_writable_vmapple_aux, sync_dir_best_effort, sync_file_data,
    write_synced_metadata,
};
use crate::vz_macos::{AppleVzConfig, AppleVzMacDriver, VmmBackendKind};

const PERSISTED_STATE_FILENAME: &str = "vm.state.json";
const PID_FILENAME: &str = "vm.pid";

/// Fixed block device serial assigned to the cross-architecture target rootfs disk in Tier 2 cold boot.
pub const TIER2_ROOT_SERIAL: &str = "oskit-tier2-root";
/// Read-only L3 bind-mount path inside the Tier 2 micro-VM exposing static userspace translators.
pub const TIER2_TRANSLATOR_GUEST_DIR: &str = "/run/oskit-tier2";

/// Host-architecture Linux micro-VM configuration used when executing cross-architecture Linux
/// guests under [`ExecutionTier::Tier2UserspaceMicroVm`].
#[derive(Debug, Clone)]
pub struct Tier2MicroVmConfig {
    /// Host-architecture micro-VM image identifier (used in `+tier2` `SharedRam` `SnapshotKey`).
    pub host_image_id: String,
    /// Read-only `base.raw` disk of the host-architecture Linux micro-VM.
    pub host_base_raw_disk: PathBuf,
    /// Boot configuration (typically `BootConfig::DirectKernel`) for the host micro-VM.
    pub host_boot: BootConfig,
    /// Optional explicit host directory containing `oskit-user-{aarch64,x86_64}`.
    pub translator_host_dir: Option<PathBuf>,
    /// Optional filesystem hint for the cross-architecture rootfs disk.
    pub guest_fs_type: Option<String>,
    /// Mount the cross-architecture rootfs disk read-only.
    pub read_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootKind {
    Cold,
    WarmSnapshot,
    ColdFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmState {
    Running,
    Paused,
    Stopped,
}

#[derive(Clone)]
pub struct HostBindMountAttachment {
    pub vol_id: u32,
    pub spec: BindMountSpec,
    pub server: Arc<HostFsServer>,
    pub vhost_socket: Option<PathBuf>,
    pub dax_window_bytes: u64,
}

impl std::fmt::Debug for HostBindMountAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostBindMountAttachment")
            .field("vol_id", &self.vol_id)
            .field("spec", &self.spec)
            .field("vhost_socket", &self.vhost_socket)
            .field("dax_window_bytes", &self.dax_window_bytes)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct VmSpec {
    pub vm_id: String,
    pub image_id: String,
    pub guest: GuestPlatform,
    pub macos_arm64_policy: MacosArm64Policy,
    pub tier_policy: TierPolicy,
    pub requires_full_kernel: bool,
    pub tier2_microvm: Option<Tier2MicroVmConfig>,
    pub cpus: u32,
    pub memory_mib: u64,
    pub ephemeral: bool,
    pub base_raw_disk: Option<PathBuf>,
    pub root_disk_size_bytes: Option<u64>,
    pub root_disk_resize: bool,
    pub overlay_strategy: OverlayStrategy,
    pub cold_disk_bus: ColdDiskBus,
    pub boot: BootConfig,
    pub opencore_esp: Option<PathBuf>,
    pub rootstock_store_path: Option<PathBuf>,
    pub apple_vz_auxiliary_storage: Option<PathBuf>,
    pub apple_vz_hardware_model: Option<PathBuf>,
    pub apple_vz_machine_id: Option<PathBuf>,
    pub volumes: Vec<AttachedVolumeSpec>,
    pub bind_mounts: Vec<HostBindMountAttachment>,
    pub networks: Vec<NetBackendAttachment>,
    pub nic_model: NicModel,
    pub guest_net_config: Option<NetConfig>,
    pub hostname: Option<String>,
    pub env: Vec<(String, String)>,
    pub agent_transport: AgentTransportKind,
    pub vsock_cid: Option<u32>,
    pub start_paused: bool,
    pub vnc: Option<VncConfig>,
    pub wait_for_agent: bool,
    pub auto_warmup_on_miss: bool,
    pub agent_timeout: Duration,
    pub qmp_timeout: Duration,
    pub extra_qemu_args: Vec<String>,
}

impl VmSpec {
    pub fn new(vm_id: impl Into<String>, image_id: impl Into<String>, guest: GuestPlatform) -> Self {
        let host_cpus = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(2);
        let default_agent_timeout = match guest.os() {
            GuestOs::Linux => Duration::from_secs(60),
            GuestOs::Windows | GuestOs::Macos => Duration::from_secs(180),
        };
        Self {
            vm_id: vm_id.into(),
            image_id: image_id.into(),
            guest,
            macos_arm64_policy: MacosArm64Policy::Reject,
            tier_policy: TierPolicy::Auto,
            requires_full_kernel: false,
            tier2_microvm: None,
            cpus: GuestPlatform::default_cpus(host_cpus),
            memory_mib: guest.default_memory_mib(),
            ephemeral: false,
            base_raw_disk: None,
            root_disk_size_bytes: None,
            root_disk_resize: false,
            overlay_strategy: OverlayStrategy::Auto,
            cold_disk_bus: ColdDiskBus::VirtioBlk,
            boot: BootConfig::None,
            opencore_esp: None,
            rootstock_store_path: None,
            apple_vz_auxiliary_storage: None,
            apple_vz_hardware_model: None,
            apple_vz_machine_id: None,
            volumes: Vec::new(),
            bind_mounts: Vec::new(),
            networks: Vec::new(),
            nic_model: NicModel::VirtioNet,
            guest_net_config: None,
            hostname: None,
            env: Vec::new(),
            agent_transport: AgentTransportKind::VirtioSerial,
            vsock_cid: None,
            start_paused: false,
            vnc: None,
            wait_for_agent: true,
            auto_warmup_on_miss: false,
            agent_timeout: default_agent_timeout,
            qmp_timeout: Duration::from_secs(20),
            extra_qemu_args: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedVmRecord {
    pub vm_id: String,
    pub pid: u32,
    pub process_start_token: Option<String>,
    pub ephemeral: bool,
    pub instance_dir: PathBuf,
    pub root_disk_path: Option<PathBuf>,
    pub started_at_unix_ns: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleCleanupReport {
    pub alive_vms: Vec<String>,
    pub cleaned_vms: Vec<String>,
    pub removed_locks_and_sockets: usize,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmMetrics {
    pub vm_id: String,
    pub backend: VmmBackendKind,
    pub boot_kind: BootKind,
    pub state: VmState,
    pub pid: Option<u32>,
    pub alive: bool,
    pub cpus: u32,
    pub memory_mib: u64,
    pub rss_bytes: Option<u64>,
    pub root_disk_allocated_bytes: u64,
    pub boot_duration_ms: u64,
    pub restore_timings: Option<RestoreTimings>,
    pub uptime_ms: u64,
    pub vnc_endpoint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VmManagerConfig {
    pub state_root: PathBuf,
    pub runtime_override: Option<QemuRuntimePaths>,
    pub host_override: Option<HostPlatform>,
}

impl VmManagerConfig {
    pub fn new(state_root: impl Into<PathBuf>) -> Self {
        Self {
            state_root: state_root.into(),
            runtime_override: None,
            host_override: None,
        }
    }
}

/// High-level VM lifecycle orchestrator invoked directly by `oskitd`.
#[derive(Debug, Clone)]
pub struct VmManager {
    host: HostPlatform,
    has_host_override: bool,
    instances_dir: PathBuf,
    runtime: QemuRuntimePaths,
    root_disk_mgr: RootDiskManager,
    snapshots: SnapshotManager,
}

impl VmManager {
    pub fn new(config: VmManagerConfig) -> VmmResult<Self> {
        let has_host_override = config.host_override.is_some();
        let host = match config.host_override {
            Some(h) => h,
            None => HostPlatform::current()?,
        };
        let instances_dir = config.state_root.join("instances");
        fs::create_dir_all(&instances_dir)
            .map_err(|e| VmmError::io_path(&instances_dir, e))?;
        let canon_root = crate::qmp::strip_win32_verbatim_prefix(
            fs::canonicalize(&config.state_root).unwrap_or_else(|_| config.state_root.clone()),
        );
        let instances_dir = canon_root.join("instances");
        let snapshots_dir = canon_root.join("snapshots");
        let work_dir = canon_root.join("work");

        let runtime = config
            .runtime_override
            .unwrap_or_else(QemuRuntimePaths::discover);
        let root_disk_mgr = RootDiskManager::new();
        let snapshots = SnapshotManager::new(snapshots_dir, work_dir, root_disk_mgr.clone())?;

        Ok(Self {
            host,
            has_host_override,
            instances_dir,
            runtime,
            root_disk_mgr,
            snapshots,
        })
    }

    pub fn host_platform(&self) -> HostPlatform {
        self.host
    }

    pub fn instances_dir(&self) -> &Path {
        &self.instances_dir
    }

    pub fn runtime_paths(&self) -> &QemuRuntimePaths {
        &self.runtime
    }

    pub fn snapshots(&self) -> &SnapshotManager {
        &self.snapshots
    }

    pub fn host_capabilities(&self) -> HostCapabilitiesReport {
        probe_host_capabilities()
    }

    fn resolve_tier2_assets(
        &self,
        spec: &VmSpec,
    ) -> Result<(Tier2MicroVmConfig, PathBuf, String), String> {
        let Some(ref cfg) = spec.tier2_microvm else {
            return Err(format!(
                "Tier 2 execution for {} on host {} requires a local host-architecture Linux base image (`linux/{}`); import or pull a `linux/{}` base image first",
                spec.guest,
                self.host,
                self.host.arch().oci_str(),
                self.host.arch().oci_str(),
            ));
        };
        if !cfg.host_base_raw_disk.is_file() {
            return Err(format!(
                "Tier 2 host micro-VM base disk does not exist: {}",
                cfg.host_base_raw_disk.display()
            ));
        }

        let target_arch = spec.guest.arch();
        let candidates: &[&str] = match target_arch {
            crate::platform::Arch::Arm64 => &["oskit-user-aarch64", "qemu-aarch64-static"],
            crate::platform::Arch::Amd64 => &["oskit-user-x86_64", "qemu-x86_64-static"],
        };

        if let Some(ref explicit_dir) = cfg.translator_host_dir {
            for &name in candidates {
                if explicit_dir.join(name).is_file() {
                    return Ok((cfg.clone(), explicit_dir.clone(), name.to_string()));
                }
            }
            return Err(format!(
                "Tier 2 userspace translator for '{}' not found in {}",
                target_arch,
                explicit_dir.display()
            ));
        }

        if let Some((dir, fname)) = self.runtime.tier2_translator_for(target_arch) {
            return Ok((cfg.clone(), dir, fname));
        }

        Err(format!(
            "Tier 2 static userspace translator (`{}`) not found in runtime `share/tier2` directory",
            candidates[0]
        ))
    }

    /// Resolves the effective [`AccelPlan`] for `spec`, seamlessly falling back from `Tier 2` to
    /// `Tier 3` under [`TierPolicy::Auto`] when host micro-VM base assets or static translators
    /// are unavailable, or returning an actionable error when [`TierPolicy::Tier2`] was explicitly requested.
    pub fn resolve_plan_for_spec(&self, spec: &VmSpec) -> VmmResult<AccelPlan> {
        let plan = AccelPlan::resolve_with_tier(
            self.host,
            spec.guest,
            spec.macos_arm64_policy,
            spec.tier_policy,
            spec.requires_full_kernel,
        )?;
        if plan.execution_tier() == ExecutionTier::Tier2UserspaceMicroVm
            && let Err(reason) = self.resolve_tier2_assets(spec)
        {
            if spec.tier_policy == TierPolicy::Auto {
                warn!(
                    vm_id = %spec.vm_id,
                    guest = %spec.guest,
                    reason = %reason,
                    "Tier 2 micro-VM prerequisites unavailable under Auto policy; falling back to Tier 3 full-system emulation"
                );
                let mut fb = AccelPlan::resolve_with_tier(
                    self.host,
                    spec.guest,
                    spec.macos_arm64_policy,
                    TierPolicy::Tier3,
                    true,
                )?;
                fb.fallback_note = Some(reason);
                return Ok(fb);
            }
            return Err(VmmError::InvalidConfig(reason));
        }
        if !self.has_host_override && spec.tier_policy == TierPolicy::Auto && plan.backend.is_native()
        {
            let caps = probe_host_capabilities();
            let native_unavailable_reason = match plan.backend {
                crate::platform::AccelBackend::Kvm if !caps.kvm_available => {
                    Some("Linux /dev/kvm hardware hypervisor unavailable on this host")
                }
                crate::platform::AccelBackend::Whpx { .. } if !caps.whpx_available => {
                    Some("Windows Hypervisor Platform (WHPX) unavailable or disabled on this host")
                }
                crate::platform::AccelBackend::Hvf if !caps.hvf_available => {
                    Some("macOS Hypervisor.framework (HVF) unavailable on this host")
                }
                crate::platform::AccelBackend::AppleVz if !caps.apple_vz_available => {
                    Some("macOS Virtualization.framework (AppleVz) unavailable on this host")
                }
                _ => None,
            };
            if let Some(reason) = native_unavailable_reason {
                warn!(
                    vm_id = %spec.vm_id,
                    guest = %spec.guest,
                    reason,
                    "native hardware hypervisor unavailable under Auto policy; falling back to Tier 3 software MTTCG"
                );
                let mut fb = AccelPlan::resolve_with_tier(
                    self.host,
                    spec.guest,
                    spec.macos_arm64_policy,
                    TierPolicy::Tier3,
                    true,
                )?;
                fb.fallback_note = Some(reason.to_string());
                return Ok(fb);
            }
        }
        Ok(plan)
    }

    pub fn snapshot_key_for(&self, spec: &VmSpec) -> VmmResult<SnapshotKey> {
        let plan = self.resolve_plan_for_spec(spec)?;
        let is_tier2 = plan.execution_tier() == ExecutionTier::Tier2UserspaceMicroVm;
        let qemu_ver = if plan.uses_apple_vz() {
            "apple-vz".to_string()
        } else {
            let ver = self
                .runtime
                .binary_for(plan.effective_guest.arch())?
                .version
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            if is_tier2 {
                format!("{ver}+{}+tier2", plan.backend.label())
            } else {
                format!("{ver}+{}", plan.backend.label())
            }
        };
        let key_image_id = if is_tier2 {
            spec.tier2_microvm
                .as_ref()
                .map(|c| c.host_image_id.as_str())
                .unwrap_or(spec.image_id.as_str())
        } else {
            spec.image_id.as_str()
        };
        Ok(SnapshotKey::new(
            key_image_id,
            plan.effective_guest,
            spec.cpus,
            spec.memory_mib,
            qemu_ver,
        ))
    }

    /// Scans `<state_root>/instances/*` after `oskitd` startup or host reboot, checks PID
    /// liveness (verifying Linux `/proc/<pid>/stat` process start time against PID reuse),
    /// removes stale sockets/lock files, and reclaims orphaned `--ephemeral` VM disks.
    pub fn reconcile_stale_instances(&self) -> VmmResult<StaleCleanupReport> {
        let mut report = StaleCleanupReport::default();
        if !self.instances_dir.exists() {
            return Ok(report);
        }

        for entry in fs::read_dir(&self.instances_dir)
            .map_err(|e| VmmError::io_path(&self.instances_dir, e))?
        {
            let entry = entry.map_err(|e| VmmError::io_path(&self.instances_dir, e))?;
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let vm_id = entry.file_name().to_string_lossy().into_owned();
            let state_path = dir.join(PERSISTED_STATE_FILENAME);
            let pid_path = dir.join(PID_FILENAME);

            let record = fs::read(&state_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<PersistedVmRecord>(&b).ok());
            let pid = record.as_ref().map(|r| r.pid).or_else(|| {
                fs::read_to_string(&pid_path)
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
            });
            let token = record
                .as_ref()
                .and_then(|r| r.process_start_token.as_deref());

            if let Some(p) = pid
                && is_vm_process_alive(p, token)
            {
                report.alive_vms.push(vm_id);
                continue;
            }

            // Dead or crashed VM: clean stale sockets, PID/lock files, and ephemeral instance dirs.
            let ephemeral = record.as_ref().is_some_and(|r| r.ephemeral);
            cleanup_short_instance_sockets(&dir);
            if ephemeral {
                report.reclaimed_bytes = report
                    .reclaimed_bytes
                    .saturating_add(dir_allocated_bytes(&dir));
                unseal_and_remove_dir(&dir);
                report.removed_locks_and_sockets += 1;
            } else {
                for stale_name in ["qmp.sock", "agent.sock", PID_FILENAME, PERSISTED_STATE_FILENAME]
                {
                    let p = dir.join(stale_name);
                    if p.exists() && fs::remove_file(&p).is_ok() {
                        report.removed_locks_and_sockets += 1;
                    }
                }
                if let Ok(rd) = fs::read_dir(&dir) {
                    for item in rd.flatten() {
                        let name = item.file_name().to_string_lossy().into_owned();
                        if (name.ends_with(".lock")
                            || (name.starts_with("vfs-") && name.ends_with(".sock"))
                            || name == "cold-ram.bin")
                            && fs::remove_file(item.path()).is_ok()
                        {
                            report.removed_locks_and_sockets += 1;
                        }
                    }
                }
            }
            report.cleaned_vms.push(vm_id);
        }

        report.alive_vms.sort();
        report.cleaned_vms.sort();
        Ok(report)
    }

    /// Captures or refreshes a `SharedRam` CoW warmup snapshot (or native `AppleVz` state snapshot) for `spec`.
    pub async fn warmup(&self, spec: VmSpec) -> VmmResult<SnapshotMetadata> {
        let plan = self.resolve_plan_for_spec(&spec)?;
        if plan.uses_apple_vz() {
            return self.warmup_apple_vz(spec, plan).await;
        }
        let is_tier2 = plan.execution_tier() == ExecutionTier::Tier2UserspaceMicroVm;
        let qemu_bin = self.runtime.binary_for(plan.effective_guest.arch())?;
        let key = self.snapshot_key_for(&spec)?;
        let (warmup_base_raw, warmup_disk_size, warmup_boot_src) = if is_tier2 {
            let (cfg, _, _) = self
                .resolve_tier2_assets(&spec)
                .map_err(VmmError::InvalidConfig)?;
            (Some(cfg.host_base_raw_disk), None, cfg.host_boot)
        } else {
            (spec.base_raw_disk, spec.root_disk_size_bytes, spec.boot)
        };
        let boot = self.resolve_boot_config(
            &warmup_boot_src,
            plan.effective_guest.arch(),
            &PathBuf::new(),
        )?;
        self.snapshots
            .create_warmup_snapshot(WarmupSnapshotRequest {
                key,
                plan,
                qemu_bin: qemu_bin.path.clone(),
                share_dir: self.runtime.share_dir.clone(),
                base_raw_disk: warmup_base_raw,
                root_disk_size_bytes: warmup_disk_size,
                overlay_strategy: spec.overlay_strategy,
                boot,
                opencore_esp: spec.opencore_esp,
                rootstock_store_path: spec.rootstock_store_path,
                wait_for_agent: spec.wait_for_agent,
                agent_timeout: spec.agent_timeout,
                qmp_timeout: spec.qmp_timeout,
            })
            .await
    }

    /// Boots a VM directly from disk/kernel/UEFI (`ColdRam`).
    pub async fn boot_cold(&self, spec: VmSpec) -> VmmResult<RunningVm> {
        self.boot_cold_with_kind(spec, BootKind::Cold).await
    }

    /// Fast-boots a VM from a local `SharedRam` CoW snapshot (`0.15s ~ 1.5s`), automatically
    /// falling back to `boot_cold` (or building a warmup snapshot first if `auto_warmup_on_miss`
    /// is enabled) when no matching snapshot exists.
    pub async fn boot_warm(&self, spec: VmSpec) -> VmmResult<RunningVm> {
        let plan = self.resolve_plan_for_spec(&spec)?;
        if plan.uses_apple_vz() {
            return self.boot_warm_apple_vz(spec, plan).await;
        }
        let is_tier2 = plan.execution_tier() == ExecutionTier::Tier2UserspaceMicroVm;
        // VNC, `vhost-user-fs`, or non-VirtIO driverless fallback buses modify PCI topology
        // relative to the SharedRam snapshot template and therefore run cold.
        let has_vhost_fs = spec
            .bind_mounts
            .iter()
            .any(|m| m.spec.transport == BindMountTransport::VhostUserFs);
        let non_virtio_override = spec.cold_disk_bus != ColdDiskBus::VirtioBlk
            || spec.nic_model != NicModel::VirtioNet
            || spec.agent_transport != AgentTransportKind::VirtioSerial;
        // Pre-attached `null-co` warmup slots are 64 GiB (`DEFAULT_VOLUME_SIZE_BYTES`), and XNU /
        // Windows do not resize live block devices on QMP `blockdev-reopen` (nor can XNU perform
        // a writable `IOMedia` re-probe on a read-only VirtIO disk), so route custom-sized or
        // macOS read-only L2 volumes through `Direct` cold boot.
        let non_linux_vol_needs_cold = !matches!(
            plan.effective_guest,
            GuestPlatform::LinuxAmd64 | GuestPlatform::LinuxArm64
        ) && spec.volumes.iter().any(|v| {
            v.attachment.virtual_size_bytes != oskit_store::DEFAULT_VOLUME_SIZE_BYTES
                || (matches!(
                    plan.effective_guest,
                    GuestPlatform::MacosAmd64 | GuestPlatform::MacosArm64
                ) && v.attachment.readonly)
        });
        let tier2_vols_exceed_slots = is_tier2 && spec.volumes.len() >= PREATTACHED_SLOT_COUNT - 1;
        if spec.vnc.is_some()
            || has_vhost_fs
            || non_virtio_override
            || non_linux_vol_needs_cold
            || tier2_vols_exceed_slots
        {
            info!(
                vm_id = %spec.vm_id,
                vnc = spec.vnc.is_some(),
                vhost_user_fs = has_vhost_fs,
                non_virtio_override,
                non_linux_vol_needs_cold,
                tier2_vols_exceed_slots,
                "cold-only device topology requested; booting cold to preserve headless SharedRam snapshot"
            );
            return self.boot_cold_with_kind(spec, BootKind::Cold).await;
        }

        let key = self.snapshot_key_for(&spec)?;
        let snapshot_ready = match self.snapshots.inspect_snapshot(&key) {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(err) => {
                warn!(
                    vm_id = %spec.vm_id,
                    image = %spec.image_id,
                    error = %err,
                    "warm snapshot failed integrity validation; removing corrupted snapshot"
                );
                let _ = self.snapshots.remove_snapshot(&key);
                false
            }
        };
        if !snapshot_ready {
            if spec.auto_warmup_on_miss {
                info!(
                    vm_id = %spec.vm_id,
                    image = %spec.image_id,
                    "no valid warm snapshot found; auto_warmup_on_miss=true, capturing snapshot first"
                );
                if let Err(err) = self.warmup(spec.clone()).await {
                    warn!(
                        vm_id = %spec.vm_id,
                        image = %spec.image_id,
                        error = %err,
                        "auto_warmup_on_miss failed; seamlessly falling back to cold boot"
                    );
                    return self.boot_cold_with_kind(spec, BootKind::ColdFallback).await;
                }
            } else {
                debug!(
                    vm_id = %spec.vm_id,
                    image = %spec.image_id,
                    "no valid warm snapshot found; seamlessly falling back to cold boot"
                );
                return self.boot_cold_with_kind(spec, BootKind::ColdFallback).await;
            }
        }

        let qemu_bin = self
            .runtime
            .binary_for(plan.effective_guest.arch())?
            .path
            .clone();
        let instance_dir = self.instances_dir.join(&spec.vm_id);
        fs::create_dir_all(&instance_dir).map_err(|e| VmmError::io_path(&instance_dir, e))?;

        let effective_root_resize = should_request_root_resize(&spec);
        let mut restore_volumes = spec.volumes.clone();
        let mut restore_binds = spec.bind_mounts.clone();
        let mut tier2_cross_root: Option<DiskAttachment> = None;
        let mut tier2_rootfs_spec: Option<Tier2RootfsSpec> = None;

        let (restore_base_raw, restore_root_dir, restore_root_size) = if is_tier2 {
            let (tier2_cfg, translator_dir, translator_filename) = self
                .resolve_tier2_assets(&spec)
                .map_err(VmmError::InvalidConfig)?;
            let target_base = spec.base_raw_disk.as_ref().ok_or_else(|| {
                VmmError::InvalidConfig(
                    "Tier 2 execution requires a target cross-architecture base_raw_disk"
                        .to_string(),
                )
            })?;
            let mut cross_disk = self.root_disk_mgr.prepare_root_disk(&RootDiskPrepareOpts {
                base_raw: target_base.clone(),
                instance_dir: instance_dir.clone(),
                target_size_bytes: spec.root_disk_size_bytes,
                vcpus: spec.cpus,
                ephemeral: spec.ephemeral,
                strategy: spec.overlay_strategy,
            })?;
            cross_disk.serial = TIER2_ROOT_SERIAL.to_string();
            cross_disk.iothread_id = oskit_store::VOLUME_IOTHREAD_ID.to_string();
            cross_disk.readonly = tier2_cfg.read_only;
            cross_disk.write_cache = !tier2_cfg.read_only;

            restore_volumes.insert(
                0,
                AttachedVolumeSpec {
                    attachment: cross_disk.clone(),
                    mount: None,
                },
            );
            if let Err(err) = append_tier2_translator_bind(&mut restore_binds, &translator_dir) {
                cleanup_instance_files(&instance_dir, spec.ephemeral, Some(&cross_disk));
                return Err(err);
            }

            tier2_rootfs_spec = Some(Tier2RootfsSpec {
                guest_arch: spec.guest.arch().qemu_suffix().to_string(),
                disk_serial: crate::args::slot_serial(1),
                translator_bin: Some(format!(
                    "{TIER2_TRANSLATOR_GUEST_DIR}/{translator_filename}"
                )),
                fs_type: tier2_cfg.guest_fs_type,
                read_only: tier2_cfg.read_only,
            });
            tier2_cross_root = Some(cross_disk);

            (
                Some(tier2_cfg.host_base_raw_disk),
                Some(instance_dir.join("microvm")),
                None,
            )
        } else {
            (spec.base_raw_disk.clone(), None, spec.root_disk_size_bytes)
        };

        let (fs_servers, vhost_user_fs) = split_bind_mounts(&restore_binds);
        let guest_binds = guest_bind_mounts(&restore_binds);

        let t0 = Instant::now();
        let mut bundle = match self
            .snapshots
            .restore_from_snapshot_detailed(RestoreSnapshotRequest {
                vm_id: spec.vm_id.clone(),
                key: key.clone(),
                plan: plan.clone(),
                qemu_bin,
                share_dir: self.runtime.share_dir.clone(),
                instance_dir: instance_dir.clone(),
                ephemeral: spec.ephemeral || is_tier2,
                base_raw_disk: restore_base_raw,
                root_disk_instance_dir: restore_root_dir,
                root_disk_size_bytes: restore_root_size,
                root_disk_resize: effective_root_resize,
                tier2_rootfs: tier2_rootfs_spec,
                overlay_strategy: spec.overlay_strategy,
                volumes: restore_volumes,
                bind_mounts: guest_binds,
                fs_servers,
                vhost_user_fs,
                networks: spec.networks.clone(),
                opencore_esp: spec.opencore_esp.clone(),
                rootstock_store_path: spec.rootstock_store_path.clone(),
                vsock_cid: spec.vsock_cid,
                hostname: spec.hostname.clone(),
                guest_net_config: spec.guest_net_config.clone(),
                env: spec.env.clone(),
                wait_for_agent: spec.wait_for_agent,
                agent_timeout: spec.agent_timeout,
                qmp_timeout: spec.qmp_timeout,
            })
            .await
        {
            Ok(b) => b,
            Err(RestoreFailure::Tier2NotReady { warnings }) => {
                cleanup_instance_files(&instance_dir, spec.ephemeral, tier2_cross_root.as_ref());
                if spec.tier_policy == TierPolicy::Auto {
                    warn!(
                        vm_id = %spec.vm_id,
                        guest = %spec.guest,
                        warnings = ?warnings,
                        "Tier 2 warm restore reported tier2_ready=false under Auto policy; falling back to Tier 3 full-system boot"
                    );
                    let mut tier3_spec = spec.clone();
                    tier3_spec.tier_policy = TierPolicy::Tier3;
                    tier3_spec.requires_full_kernel = true;
                    return Box::pin(self.boot_cold_with_kind(tier3_spec, BootKind::ColdFallback))
                        .await;
                }
                return Err(RestoreFailure::Tier2NotReady { warnings }.into_vmm_error());
            }
            Err(RestoreFailure::SnapshotCorrupted(err)) => {
                warn!(
                    vm_id = %spec.vm_id,
                    image = %spec.image_id,
                    error = %err,
                    "warm snapshot restore failed; removing corrupted snapshot and falling back to cold boot"
                );
                cleanup_instance_files(&instance_dir, spec.ephemeral, tier2_cross_root.as_ref());
                let _ = self.snapshots.remove_snapshot(&key);
                return self.boot_cold_with_kind(spec, BootKind::ColdFallback).await;
            }
            Err(RestoreFailure::Other(err)) => {
                cleanup_instance_files(&instance_dir, spec.ephemeral, tier2_cross_root.as_ref());
                return Err(err);
            }
        };

        let effective_root_disk = tier2_cross_root.or(bundle.root_disk);
        let boot_duration_ms = t0.elapsed().as_millis() as u64;
        if let Some(pid) = bundle.child.id()
            && let Err(err) = write_persisted_state(
                &instance_dir,
                &spec.vm_id,
                pid,
                spec.ephemeral,
                effective_root_disk.as_ref().map(|d| d.path.clone()),
            )
        {
            let _ = bundle.child.kill().await;
            let _ = bundle.child.wait().await;
            drop(bundle.process_job);
            drop(bundle.dummy_net_guard);
            cleanup_instance_files(&instance_dir, spec.ephemeral, effective_root_disk.as_ref());
            return Err(err);
        }

        Ok(RunningVm {
            vm_id: spec.vm_id,
            plan,
            cpus: spec.cpus,
            memory_mib: spec.memory_mib,
            ephemeral: spec.ephemeral,
            instance_dir,
            root_disk: effective_root_disk,
            boot_kind: BootKind::WarmSnapshot,
            boot_duration_ms,
            restore_timings: Some(bundle.timings),
            started_at: Instant::now(),
            state: VmState::Running,
            vnc_endpoint: None,
            inner: RunningBackend::Qemu(Box::new(QemuRunningState {
                child: Some(bundle.child),
                qmp: Some(bundle.qmp),
                qmp_endpoint: bundle.qmp_endpoint,
                agent: bundle.agent,
                agent_endpoint: bundle.agent_endpoint,
                serial_log: bundle.serial_log,
                stderr_log: bundle.stderr_log,
                vhost_daemons: Vec::new(),
                dummy_net_guard: bundle.dummy_net_guard,
                process_job: bundle.process_job,
            })),
            cleaned: false,
        })
    }

    async fn boot_cold_with_kind(&self, spec: VmSpec, boot_kind: BootKind) -> VmmResult<RunningVm> {
        let plan = self.resolve_plan_for_spec(&spec)?;
        if plan.uses_apple_vz() {
            return self.boot_apple_vz(spec, plan, boot_kind).await;
        }

        let t0 = Instant::now();
        let is_tier2 = plan.execution_tier() == ExecutionTier::Tier2UserspaceMicroVm;
        let effective_root_resize = should_request_root_resize(&spec);
        let qemu_bin = self
            .runtime
            .binary_for(plan.effective_guest.arch())?
            .path
            .clone();
        let instance_dir = self.instances_dir.join(&spec.vm_id);
        fs::create_dir_all(&instance_dir).map_err(|e| VmmError::io_path(&instance_dir, e))?;

        let mut effective_bind_mounts = spec.bind_mounts.clone();
        let mut tier2_rootfs_spec: Option<Tier2RootfsSpec> = None;

        let (qemu_boot_root, tracked_root_disk, boot_src, mut direct_vols) = if is_tier2 {
            let (tier2_cfg, translator_dir, translator_filename) = self
                .resolve_tier2_assets(&spec)
                .map_err(VmmError::InvalidConfig)?;
            let target_base = spec.base_raw_disk.as_ref().ok_or_else(|| {
                VmmError::InvalidConfig(
                    "Tier 2 execution requires a target cross-architecture base_raw_disk"
                        .to_string(),
                )
            })?;
            let mut cross_disk = self.root_disk_mgr.prepare_root_disk(&RootDiskPrepareOpts {
                base_raw: target_base.clone(),
                instance_dir: instance_dir.clone(),
                target_size_bytes: spec.root_disk_size_bytes,
                vcpus: spec.cpus,
                ephemeral: spec.ephemeral,
                strategy: spec.overlay_strategy,
            })?;
            cross_disk.serial = TIER2_ROOT_SERIAL.to_string();
            cross_disk.iothread_id = oskit_store::VOLUME_IOTHREAD_ID.to_string();
            cross_disk.readonly = tier2_cfg.read_only;
            cross_disk.write_cache = !tier2_cfg.read_only;

            let microvm_dir = instance_dir.join("microvm");
            let microvm_root = match self.root_disk_mgr.prepare_root_disk(&RootDiskPrepareOpts {
                base_raw: tier2_cfg.host_base_raw_disk,
                instance_dir: microvm_dir,
                target_size_bytes: None,
                vcpus: spec.cpus,
                ephemeral: true,
                strategy: spec.overlay_strategy,
            }) {
                Ok(d) => d,
                Err(e) => {
                    cleanup_instance_files(&instance_dir, spec.ephemeral, Some(&cross_disk));
                    return Err(VmmError::Store(e));
                }
            };

            if let Err(e) = append_tier2_translator_bind(&mut effective_bind_mounts, &translator_dir)
            {
                cleanup_instance_files(&instance_dir, spec.ephemeral, Some(&cross_disk));
                return Err(e);
            }

            tier2_rootfs_spec = Some(Tier2RootfsSpec {
                guest_arch: spec.guest.arch().qemu_suffix().to_string(),
                disk_serial: TIER2_ROOT_SERIAL.to_string(),
                translator_bin: Some(format!(
                    "{TIER2_TRANSLATOR_GUEST_DIR}/{translator_filename}"
                )),
                fs_type: tier2_cfg.guest_fs_type,
                read_only: tier2_cfg.read_only,
            });

            let mut vols = Vec::with_capacity(1 + spec.volumes.len());
            vols.push(cross_disk.clone());
            vols.extend(spec.volumes.iter().map(|v| v.attachment.clone()));

            (Some(microvm_root), Some(cross_disk), tier2_cfg.host_boot, vols)
        } else {
            let root_disk = if let Some(ref base_raw) = spec.base_raw_disk {
                Some(self.root_disk_mgr.prepare_root_disk(&RootDiskPrepareOpts {
                    base_raw: base_raw.clone(),
                    instance_dir: instance_dir.clone(),
                    target_size_bytes: spec.root_disk_size_bytes,
                    vcpus: spec.cpus,
                    ephemeral: spec.ephemeral,
                    strategy: spec.overlay_strategy,
                })?)
            } else {
                None
            };
            let vols: Vec<DiskAttachment> =
                spec.volumes.iter().map(|v| v.attachment.clone()).collect();
            (root_disk.clone(), root_disk, spec.boot.clone(), vols)
        };
        let root_disk = tracked_root_disk;

        let boot = match self.resolve_boot_config(
            &boot_src,
            plan.effective_guest.arch(),
            &instance_dir,
        ) {
            Ok(b) => b,
            Err(e) => {
                cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
                return Err(e);
            }
        };
        let qmp_ep = match allocate_qmp_endpoint(&instance_dir) {
            Ok(ep) => ep,
            Err(e) => {
                cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
                return Err(e);
            }
        };
        let agent_ep = match allocate_agent_serial_endpoint(&instance_dir) {
            Ok(ep) => ep,
            Err(e) => {
                cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
                return Err(e);
            }
        };
        let (effective_vsock_cid, effective_agent_transport) =
            resolve_effective_agent_channel(&plan, spec.vsock_cid, spec.agent_transport);
        let serial_log = instance_dir.join("serial.log");
        let stderr_log = instance_dir.join("stderr.log");
        let (fs_servers, vhost_specs, vhost_guest_mounts) =
            match prepare_cold_bind_mounts(&effective_bind_mounts, &instance_dir, &self.instances_dir)
            {
                Ok(ok) => ok,
                Err(e) => {
                    cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
                    return Err(e);
                }
            };

        let vhost_user_fs: Vec<VhostUserFsDescriptor> =
            vhost_specs.iter().map(|(desc, _)| desc.clone()).collect();
        let mut vhost_daemons: Vec<VhostUserFsDaemon> = Vec::with_capacity(vhost_specs.len());
        for (desc, server) in &vhost_specs {
            let daemon = match VhostUserFsDaemon::spawn(&desc.socket_path, Arc::clone(server)) {
                Ok(d) => d,
                Err(e) => {
                    for prev in vhost_daemons.drain(..) {
                        prev.shutdown();
                        drop(prev);
                    }
                    cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
                    return Err(VmmError::Store(e));
                }
            };
            vhost_daemons.push(daemon);
        }

        let shared_ram_path = if !vhost_user_fs.is_empty()
            && matches!(plan.host, HostPlatform::DarwinAmd64 | HostPlatform::DarwinArm64)
        {
            let p = instance_dir.join("cold-ram.bin");
            if let Err(e) = create_sparse_raw(&p, spec.memory_mib.max(64) * 1024 * 1024) {
                for d in vhost_daemons.drain(..) {
                    d.shutdown();
                    drop(d);
                }
                cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
                return Err(VmmError::Store(e));
            }
            Some(p)
        } else {
            None
        };

        let _ = &mut direct_vols;

        let resolved_vnc = match spec.vnc {
            Some(ref v) => {
                let r = match v.resolve() {
                    Ok(r) => r,
                    Err(e) => {
                        for d in vhost_daemons.drain(..) {
                            d.shutdown();
                            drop(d);
                        }
                        cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
                        return Err(e);
                    }
                };
                if let VncConfig::Unix(ref sock_path) = r {
                    if let Some(parent) = sock_path.parent()
                        && let Err(e) = fs::create_dir_all(parent)
                    {
                        for d in vhost_daemons.drain(..) {
                            d.shutdown();
                            drop(d);
                        }
                        cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
                        return Err(VmmError::io_path(parent, e));
                    }
                    if sock_path.exists() {
                        let _ = fs::remove_file(sock_path);
                    }
                }
                Some(r)
            }
            None => None,
        };
        let vnc_endpoint = match resolved_vnc {
            Some(ref r) => match r.to_uri() {
                Ok(uri) => Some(uri),
                Err(e) => {
                    for d in vhost_daemons.drain(..) {
                        d.shutdown();
                        drop(d);
                    }
                    cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
                    return Err(e);
                }
            },
            None => None,
        };

        let args = match QemuCommandBuilder::new(plan.clone(), spec.cpus, spec.memory_mib)
            .memory_mode(MemoryBackendMode::ColdRam)
            .storage(StorageLayout::Direct {
                root: qemu_boot_root,
                volumes: direct_vols,
            })
            .cold_disk_bus(spec.cold_disk_bus)
            .boot(boot)
            .opencore_esp(spec.opencore_esp.clone())
            .rootstock_store_path(spec.rootstock_store_path.clone())
            .qmp(qmp_ep.clone())
            .agent_serial(agent_ep.clone())
            .agent_transport(effective_agent_transport)
            .vsock_cid(effective_vsock_cid)
            .networks(spec.networks.clone())
            .nic_model(spec.nic_model)
            .vhost_user_fs(vhost_user_fs)
            .serial_console(SerialConsole::File(serial_log.clone()))
            .share_dir(self.runtime.share_dir.clone())
            .shared_ram_path(shared_ram_path)
            .start_paused(spec.start_paused)
            .vnc(resolved_vnc)
            .extra_args(spec.extra_qemu_args.clone())
            .build()
        {
            Ok(a) => a,
            Err(e) => {
                for d in vhost_daemons.drain(..) {
                    d.shutdown();
                    drop(d);
                }
                cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
                return Err(e);
            }
        };

        let (mut child, process_job) = match spawn_qemu_process(&qemu_bin, &args, &stderr_log) {
            Ok(pair) => pair,
            Err(e) => {
                for d in vhost_daemons.drain(..) {
                    d.shutdown();
                    drop(d);
                }
                cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
                return Err(e);
            }
        };
        if let Some(pid) = child.id()
            && let Err(e) = write_persisted_state(
                &instance_dir,
                &spec.vm_id,
                pid,
                spec.ephemeral,
                root_disk.as_ref().map(|d| d.path.clone()),
            )
        {
            let _ = child.kill().await;
            let _ = child.wait().await;
            drop(process_job);
            for d in vhost_daemons.drain(..) {
                d.shutdown();
                drop(d);
            }
            cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
            return Err(e);
        }

        enum ColdStartupOutcome {
            Ready(Arc<QmpClient>, Option<Arc<AgentClient>>),
            Tier2NotReady(Vec<String>),
        }

        let startup_res: VmmResult<ColdStartupOutcome> = async {
            let qmp = Arc::new(
                connect_qmp_with_child_check(
                    &qmp_ep,
                    spec.qmp_timeout,
                    &mut child,
                    &stderr_log,
                    &serial_log,
                )
                .await?,
            );
            let agent = if spec.wait_for_agent && !spec.start_paused {
                let client = Arc::new(
                    connect_agent_with_child_check(
                        &agent_ep,
                        effective_vsock_cid,
                        crate::snapshot::default_vsock_port_for_guest(plan.effective_guest),
                        fs_servers,
                        spec.agent_timeout,
                        &mut child,
                        &stderr_log,
                        &serial_log,
                    )
                    .await?,
                );
                let mut mounts: Vec<MountSpec> = spec
                    .volumes
                    .iter()
                    .filter_map(|v| {
                        let mut m = v.mount.clone()?;
                        if m.serial.is_none()
                            && m.device.is_none()
                            && !v.attachment.serial.is_empty()
                        {
                            m.serial = Some(v.attachment.serial.clone());
                        }
                        Some(m)
                    })
                    .collect();
                mounts.extend(vhost_guest_mounts);
                let init_req = InitInstanceRequest {
                    entropy_seed: generate_entropy_seed(),
                    hostname: spec.hostname.clone().or_else(|| Some(spec.vm_id.clone())),
                    network: spec.guest_net_config.clone(),
                    mounts,
                    bind_mounts: guest_bind_mounts(&effective_bind_mounts),
                    env: spec.env.clone(),
                    unix_time_ns: Some(now_unix_nanos()),
                    root_disk_resize: effective_root_resize,
                    tier2_rootfs: tier2_rootfs_spec.clone(),
                };
                let init_resp = client.init_instance(&init_req).await?;
                if !init_resp.warnings.is_empty() {
                    warn!(vm_id = %spec.vm_id, warnings = ?init_resp.warnings, "OP_INIT_INSTANCE warnings");
                }
                if tier2_rootfs_spec.is_some() && !init_resp.tier2_ready {
                    return Ok(ColdStartupOutcome::Tier2NotReady(init_resp.warnings));
                }
                Some(client)
            } else {
                None
            };
            Ok(ColdStartupOutcome::Ready(qmp, agent))
        }
        .await;

        let (qmp, agent) = match startup_res {
            Ok(ColdStartupOutcome::Ready(qmp, agent)) => (qmp, agent),
            Ok(ColdStartupOutcome::Tier2NotReady(warnings)) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                drop(process_job);
                for d in vhost_daemons.drain(..) {
                    d.shutdown();
                    drop(d);
                }
                cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
                if spec.tier_policy == TierPolicy::Auto {
                    warn!(
                        vm_id = %spec.vm_id,
                        guest = %spec.guest,
                        warnings = ?warnings,
                        "Tier 2 cold boot reported tier2_ready=false under Auto policy; falling back to Tier 3 full-system boot"
                    );
                    let mut tier3_spec = spec.clone();
                    tier3_spec.tier_policy = TierPolicy::Tier3;
                    tier3_spec.requires_full_kernel = true;
                    return Box::pin(self.boot_cold_with_kind(tier3_spec, BootKind::ColdFallback))
                        .await;
                }
                return Err(VmmError::Backend(format!(
                    "Tier 2 rootfs setup failed inside micro-VM: {warnings:?}"
                )));
            }
            Err(err) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                drop(process_job);
                for d in vhost_daemons.drain(..) {
                    d.shutdown();
                    drop(d);
                }
                cleanup_cold_boot_failure(&instance_dir, spec.ephemeral, root_disk.as_ref());
                return Err(err);
            }
        };

        let initial_state = if spec.start_paused {
            VmState::Paused
        } else {
            VmState::Running
        };

        Ok(RunningVm {
            vm_id: spec.vm_id,
            plan,
            cpus: spec.cpus,
            memory_mib: spec.memory_mib,
            ephemeral: spec.ephemeral,
            instance_dir,
            root_disk,
            boot_kind,
            boot_duration_ms: t0.elapsed().as_millis() as u64,
            restore_timings: None,
            started_at: Instant::now(),
            state: initial_state,
            vnc_endpoint,
            inner: RunningBackend::Qemu(Box::new(QemuRunningState {
                child: Some(child),
                qmp: Some(qmp),
                qmp_endpoint: qmp_ep,
                agent,
                agent_endpoint: agent_ep,
                serial_log,
                stderr_log,
                vhost_daemons,
                dummy_net_guard: None,
                process_job,
            })),
            cleaned: false,
        })
    }

    async fn warmup_apple_vz(
        &self,
        spec: VmSpec,
        plan: AccelPlan,
    ) -> VmmResult<SnapshotMetadata> {
        use crate::snapshot::{SNAPSHOT_META_FILENAME, SnapshotBootRecord};
        use oskit_store::clone_or_fallback;

        let key = self.snapshot_key_for(&spec)?;
        let key_lock = self.snapshots.lock_for_key(&key);
        let _key_guard = key_lock.lock().await;

        let final_dir = self.snapshots.snapshot_dir_for(&key);
        let stage_dir = self
            .snapshots
            .snapshots_dir()
            .join(format!(".staging-vz-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&stage_dir).map_err(|e| VmmError::io_path(&stage_dir, e))?;

        let snap_root_path = stage_dir.join("vz_root.raw");
        let root_disk = if let Some(ref base_raw) = spec.base_raw_disk {
            let _ = clone_or_fallback(base_raw, &snap_root_path).map_err(VmmError::Store)?;
            let sz = fs::metadata(&snap_root_path)
                .map_err(|e| VmmError::io_path(&snap_root_path, e))?
                .len();
            Some(DiskAttachment {
                path: snap_root_path.clone(),
                format: oskit_store::DiskFormat::Raw,
                backing_path: None,
                virtual_size_bytes: sz,
                iothread_id: "io0".to_string(),
                num_queues: 1,
                queue_size: 256,
                aio: oskit_store::AioBackend::Threads,
                cache_policy: oskit_store::DiskCachePolicy::Persistent,
                cache_config: oskit_store::DiskCacheConfig {
                    aio: oskit_store::AioBackend::Threads,
                    policy: oskit_store::DiskCachePolicy::Persistent,
                    direct: false,
                    no_flush: false,
                    detect_zeroes: oskit_store::DetectZeroesMode::Off,
                    discard: oskit_store::DiscardMode::Unmap,
                    write_cache: true,
                    is_block_device: false,
                },
                readonly: false,
                serial: "oskit-root".to_string(),
                write_cache: true,
                reflink_used: true,
            })
        } else {
            None
        };

        let snap_aux = if let Some(ref aux_src) = spec.apple_vz_auxiliary_storage {
            let dst = stage_dir.join("auxiliary.img");
            let _ = clone_or_fallback(aux_src, &dst).map_err(VmmError::Store)?;
            Some(dst)
        } else {
            None
        };

        let vz_cfg = AppleVzConfig {
            vm_id: format!("vz-warmup-{}", &key.fingerprint()[..8]),
            cpus: spec.cpus,
            memory_mib: spec.memory_mib,
            root_disk: root_disk.clone(),
            auxiliary_storage: snap_aux,
            hardware_model: spec.apple_vz_hardware_model.clone(),
            machine_identifier: spec.apple_vz_machine_id.clone(),
            serial_log: Some(stage_dir.join("serial.log")),
            vsock_port: crate::snapshot::default_vsock_port_for_guest(spec.guest),
            networks: Vec::new(),
            ..AppleVzConfig::default()
        };

        let mut driver = match AppleVzMacDriver::start(vz_cfg).await {
            Ok(d) => d,
            Err(e) => {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(e);
            }
        };

        let vzstate_path = stage_dir.join(VZSTATE_BIN_FILENAME);
        let capture_res: VmmResult<()> = async {
            if spec.wait_for_agent {
                let client = driver
                    .connect_agent(HashMap::new(), spec.agent_timeout)
                    .await?;
                let _ = client.prepare_snapshot().await?;
                drop(client);
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            driver.pause().await?;
            driver.save_state(&vzstate_path).await?;
            Ok(())
        }
        .await;

        let _ = driver.stop().await;
        if let Err(e) = capture_res {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(e);
        }

        let vmstate_bytes = fs::metadata(&vzstate_path)
            .map_err(|e| VmmError::io_path(&vzstate_path, e))?
            .len();
        let vzstate_for_hash = vzstate_path.clone();
        let vmstate_sha256 = tokio::task::spawn_blocking(move || -> VmmResult<String> {
            sync_file_data(&vzstate_for_hash)?;
            compute_file_sha256(&vzstate_for_hash)
                .map_err(|e| VmmError::io_path(&vzstate_for_hash, e))
        })
        .await
        .map_err(|e| VmmError::Backend(format!("vzstate sha256 task failed: {e}")))??;

        let root_disk_size_bytes = root_disk.as_ref().map_or(0, |d| d.virtual_size_bytes);
        let ram_bytes = spec.memory_mib.saturating_mul(1024 * 1024);
        let ram_allocated_bytes = allocated_bytes(&vzstate_path).unwrap_or(vmstate_bytes);
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let meta = SnapshotMetadata {
            fingerprint: key.fingerprint(),
            key: key.clone(),
            host_platform: plan.host,
            accel_backend: plan.backend.label().to_string(),
            root_disk_size_bytes,
            ram_bytes,
            ram_allocated_bytes,
            ram_punched_zero_bytes: 0,
            vmstate_bytes,
            boot_record: SnapshotBootRecord::None,
            full_vmstate: false,
            created_at_unix: now_secs,
            format_version: SNAPSHOT_FORMAT_VERSION,
            vmstate_sha256: Some(vmstate_sha256),
            vmstate_size: Some(vmstate_bytes),
        };
        write_synced_metadata(&stage_dir.join(SNAPSHOT_META_FILENAME), &meta)?;
        sync_dir_best_effort(&stage_dir);
        atomic_replace_snapshot_dir(&stage_dir, &final_dir)?;
        Ok(meta)
    }

    async fn boot_warm_apple_vz(
        &self,
        spec: VmSpec,
        plan: AccelPlan,
    ) -> VmmResult<RunningVm> {
        use oskit_store::clone_or_fallback;

        // `VZVirtualMachine.restoreMachineStateFromURL:` requires identical device topology
        // (0 extra volumes and `VZNATNetworkDeviceAttachment`); fall back to APFS-cloned cold boot
        // when custom L2 volumes or `VZFileHandleNetworkDeviceAttachment` bridges are attached.
        if !spec.volumes.is_empty() || !spec.networks.is_empty() {
            return self.boot_apple_vz(spec, plan, BootKind::ColdFallback).await;
        }

        let key = self.snapshot_key_for(&spec)?;
        let snapshot_valid = match self.snapshots.inspect_snapshot(&key) {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(err) => {
                warn!(
                    vm_id = %spec.vm_id,
                    error = %err,
                    "AppleVz snapshot failed integrity validation; removing corrupted snapshot"
                );
                let _ = self.snapshots.remove_snapshot(&key);
                false
            }
        };
        if !snapshot_valid {
            if spec.auto_warmup_on_miss {
                if let Err(err) = self.warmup_apple_vz(spec.clone(), plan.clone()).await {
                    warn!(
                        vm_id = %spec.vm_id,
                        error = %err,
                        "AppleVz auto_warmup_on_miss failed; falling back to cold boot"
                    );
                    return self.boot_apple_vz(spec, plan, BootKind::ColdFallback).await;
                }
            } else {
                return self.boot_apple_vz(spec, plan, BootKind::ColdFallback).await;
            }
        }

        let snap_dir = self.snapshots.snapshot_dir_for(&key);
        let vzstate_path = snap_dir.join(VZSTATE_BIN_FILENAME);
        if !vzstate_path.is_file() {
            return self.boot_apple_vz(spec, plan, BootKind::ColdFallback).await;
        }

        let t0 = Instant::now();
        let t_clone = Instant::now();
        let instance_dir = self.instances_dir.join(&spec.vm_id);
        fs::create_dir_all(&instance_dir).map_err(|e| VmmError::io_path(&instance_dir, e))?;

        let snap_root = snap_dir.join("vz_root.raw");
        let inst_root_path = instance_dir.join("root.raw");
        let root_disk = if snap_root.is_file() {
            let _ = clone_or_fallback(&snap_root, &inst_root_path)
                .map_err(VmmError::Store)?;
            let sz = fs::metadata(&inst_root_path)
                .map_err(|e| VmmError::io_path(&inst_root_path, e))?
                .len();
            Some(DiskAttachment {
                path: inst_root_path,
                format: oskit_store::DiskFormat::Raw,
                backing_path: None,
                virtual_size_bytes: sz,
                iothread_id: "io0".to_string(),
                num_queues: 1,
                queue_size: 256,
                aio: oskit_store::AioBackend::Threads,
                cache_policy: oskit_store::DiskCachePolicy::EphemeralUnsafe,
                cache_config: oskit_store::DiskCacheConfig {
                    aio: oskit_store::AioBackend::Threads,
                    policy: oskit_store::DiskCachePolicy::EphemeralUnsafe,
                    direct: false,
                    no_flush: true,
                    detect_zeroes: oskit_store::DetectZeroesMode::Off,
                    discard: oskit_store::DiscardMode::Unmap,
                    write_cache: true,
                    is_block_device: false,
                },
                readonly: false,
                serial: "oskit-root".to_string(),
                write_cache: true,
                reflink_used: true,
            })
        } else {
            None
        };

        let snap_aux = snap_dir.join("auxiliary.img");
        let inst_aux = if snap_aux.is_file() {
            let dst = instance_dir.join("auxiliary.img");
            let _ = clone_or_fallback(&snap_aux, &dst).map_err(VmmError::Store)?;
            Some(dst)
        } else {
            None
        };
        let disk_clone_ms = t_clone.elapsed().as_millis() as u64;

        let t_load = Instant::now();
        let vz_cfg = AppleVzConfig {
            vm_id: spec.vm_id.clone(),
            cpus: spec.cpus,
            memory_mib: spec.memory_mib,
            root_disk: root_disk.clone(),
            auxiliary_storage: inst_aux,
            hardware_model: spec.apple_vz_hardware_model.clone(),
            machine_identifier: spec.apple_vz_machine_id.clone(),
            serial_log: Some(instance_dir.join("serial.log")),
            vsock_port: crate::snapshot::default_vsock_port_for_guest(spec.guest),
            restore_state_path: Some(vzstate_path),
            ..AppleVzConfig::default()
        };

        let mut driver = match AppleVzMacDriver::start(vz_cfg).await {
            Ok(d) => d,
            Err(err) => {
                warn!(
                    vm_id = %spec.vm_id,
                    error = %err,
                    "AppleVz restoreMachineState failed; removing bad snapshot and falling back to cold boot"
                );
                let _ = self.snapshots.remove_snapshot(&key);
                cleanup_instance_files(&instance_dir, spec.ephemeral, root_disk.as_ref());
                return self.boot_apple_vz(spec, plan, BootKind::ColdFallback).await;
            }
        };
        let vmstate_load_ms = t_load.elapsed().as_millis() as u64;

        let t_agent = Instant::now();
        let (fs_servers, _) = split_bind_mounts(&spec.bind_mounts);
        let agent = if spec.wait_for_agent {
            match self
                .connect_and_init_apple_vz_agent(&driver, &spec, fs_servers)
                .await
            {
                Ok(c) => Some(c),
                Err(e) => {
                    let _ = driver.stop().await;
                    cleanup_instance_files(&instance_dir, spec.ephemeral, root_disk.as_ref());
                    return Err(e);
                }
            }
        } else {
            None
        };
        let agent_init_ms = t_agent.elapsed().as_millis() as u64;
        let boot_duration_ms = t0.elapsed().as_millis() as u64;

        Ok(RunningVm {
            vm_id: spec.vm_id,
            plan,
            cpus: spec.cpus,
            memory_mib: spec.memory_mib,
            ephemeral: spec.ephemeral,
            instance_dir,
            root_disk,
            boot_kind: BootKind::WarmSnapshot,
            boot_duration_ms,
            restore_timings: Some(RestoreTimings {
                total_restore_ms: boot_duration_ms,
                disk_clone_ms,
                vmstate_load_ms,
                blockdev_reopen_ms: 0,
                agent_init_ms,
            }),
            started_at: Instant::now(),
            state: VmState::Running,
            vnc_endpoint: None,
            inner: RunningBackend::AppleVz { driver, agent },
            cleaned: false,
        })
    }

    async fn connect_and_init_apple_vz_agent(
        &self,
        driver: &AppleVzMacDriver,
        spec: &VmSpec,
        fs_servers: HashMap<u32, Arc<HostFsServer>>,
    ) -> VmmResult<Arc<AgentClient>> {
        let client = Arc::new(driver.connect_agent(fs_servers, spec.agent_timeout).await?);
        let mounts: Vec<MountSpec> = spec
            .volumes
            .iter()
            .filter_map(|v| {
                let mut m = v.mount.clone()?;
                if m.serial.is_none() && m.device.is_none() && !v.attachment.serial.is_empty() {
                    m.serial = Some(
                        v.attachment
                            .serial
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                            .take(20)
                            .collect(),
                    );
                }
                Some(m)
            })
            .collect();
        let init_req = InitInstanceRequest {
            entropy_seed: generate_entropy_seed(),
            hostname: spec.hostname.clone().or_else(|| Some(spec.vm_id.clone())),
            network: spec.guest_net_config.clone(),
            mounts,
            bind_mounts: guest_bind_mounts(&spec.bind_mounts),
            env: spec.env.clone(),
            unix_time_ns: Some(now_unix_nanos()),
            root_disk_resize: should_request_root_resize(spec),
            tier2_rootfs: None,
        };
        let _ = client.init_instance(&init_req).await?;
        Ok(client)
    }

    async fn boot_apple_vz(
        &self,
        spec: VmSpec,
        plan: AccelPlan,
        boot_kind: BootKind,
    ) -> VmmResult<RunningVm> {
        use oskit_store::clone_or_fallback;

        let t0 = Instant::now();
        let instance_dir = self.instances_dir.join(&spec.vm_id);
        fs::create_dir_all(&instance_dir).map_err(|e| VmmError::io_path(&instance_dir, e))?;

        let root_disk = if let Some(ref base_raw) = spec.base_raw_disk {
            Some(self.root_disk_mgr.prepare_root_disk(&RootDiskPrepareOpts {
                base_raw: base_raw.clone(),
                instance_dir: instance_dir.clone(),
                target_size_bytes: spec.root_disk_size_bytes,
                vcpus: spec.cpus,
                ephemeral: spec.ephemeral,
                strategy: spec.overlay_strategy,
            })?)
        } else {
            None
        };

        let instance_aux = if let Some(ref aux_src) = spec.apple_vz_auxiliary_storage {
            let dst = instance_dir.join("auxiliary.img");
            let _ = clone_or_fallback(aux_src, &dst).map_err(VmmError::Store)?;
            Some(dst)
        } else {
            None
        };

        let (linux_kernel, linux_initrd, linux_cmdline) = match &spec.boot {
            BootConfig::DirectKernel {
                kernel,
                initrd,
                cmdline,
            } => (Some(kernel.clone()), initrd.clone(), Some(cmdline.clone())),
            _ => (None, None, None),
        };

        let vz_cfg = AppleVzConfig {
            vm_id: spec.vm_id.clone(),
            cpus: spec.cpus,
            memory_mib: spec.memory_mib,
            root_disk: root_disk.clone(),
            volumes: spec.volumes.iter().map(|v| v.attachment.clone()).collect(),
            auxiliary_storage: instance_aux,
            hardware_model: spec.apple_vz_hardware_model.clone(),
            machine_identifier: spec.apple_vz_machine_id.clone(),
            linux_kernel,
            linux_initrd,
            linux_cmdline,
            serial_log: Some(instance_dir.join("serial.log")),
            vsock_port: crate::snapshot::default_vsock_port_for_guest(spec.guest),
            networks: spec.networks.clone(),
            ..AppleVzConfig::default()
        };

        let mut driver = match AppleVzMacDriver::start(vz_cfg).await {
            Ok(d) => d,
            Err(e) => {
                cleanup_instance_files(&instance_dir, spec.ephemeral, root_disk.as_ref());
                return Err(e);
            }
        };
        let (fs_servers, _) = split_bind_mounts(&spec.bind_mounts);
        let agent = if spec.wait_for_agent {
            match self
                .connect_and_init_apple_vz_agent(&driver, &spec, fs_servers)
                .await
            {
                Ok(c) => Some(c),
                Err(e) => {
                    let _ = driver.stop().await;
                    cleanup_instance_files(&instance_dir, spec.ephemeral, root_disk.as_ref());
                    return Err(e);
                }
            }
        } else {
            None
        };

        Ok(RunningVm {
            vm_id: spec.vm_id,
            plan,
            cpus: spec.cpus,
            memory_mib: spec.memory_mib,
            ephemeral: spec.ephemeral,
            instance_dir,
            root_disk,
            boot_kind,
            boot_duration_ms: t0.elapsed().as_millis() as u64,
            restore_timings: None,
            started_at: Instant::now(),
            state: VmState::Running,
            vnc_endpoint: None,
            inner: RunningBackend::AppleVz { driver, agent },
            cleaned: false,
        })
    }

    fn resolve_boot_config(
        &self,
        boot: &BootConfig,
        arch: crate::platform::Arch,
        instance_dir: &Path,
    ) -> VmmResult<BootConfig> {
        match boot {
            BootConfig::Uefi { code, vars } => {
                let raw_code = if code.as_os_str().is_empty() {
                    self.runtime.uefi_for(arch)?.code.clone()
                } else {
                    code.clone()
                };
                let resolved_code = if arch == crate::platform::Arch::Arm64 {
                    ensure_arm64_pflash_code(&raw_code, instance_dir)?
                } else {
                    raw_code
                };
                let preferred_tmpl = (!vars.as_os_str().is_empty() && vars.is_file())
                    .then_some(vars.clone())
                    .or_else(|| {
                        self.runtime
                            .uefi_for(arch)
                            .ok()
                            .and_then(|p| p.vars_template.clone())
                    });
                let vars_path = if !instance_dir.as_os_str().is_empty() {
                    let dst = instance_dir.join("uefi_vars.fd");
                    stage_writable_uefi_vars(
                        arch,
                        preferred_tmpl.as_deref(),
                        self.runtime.share_dir.as_deref(),
                        &dst,
                    )?;
                    dst
                } else if let Some(tmpl) = preferred_tmpl {
                    tmpl
                } else {
                    PathBuf::new()
                };
                Ok(BootConfig::Uefi {
                    code: resolved_code,
                    vars: vars_path,
                })
            }
            BootConfig::Vmapple {
                bios,
                aux,
                config_bundle,
                ecid,
                serial,
            } => {
                let resolved_bios = if bios.as_os_str().is_empty() {
                    self.runtime
                        .share_dir
                        .as_ref()
                        .map(|d| d.join("ambrosia.bin"))
                        .filter(|p| p.is_file())
                        .unwrap_or_else(|| PathBuf::from("ambrosia.bin"))
                } else {
                    bios.clone()
                };
                let resolved_aux = if !instance_dir.as_os_str().is_empty() {
                    let dst = instance_dir.join("vmapple_aux.img");
                    stage_writable_vmapple_aux(aux, &dst)?;
                    dst
                } else {
                    aux.clone()
                };
                Ok(BootConfig::Vmapple {
                    bios: resolved_bios,
                    aux: resolved_aux,
                    config_bundle: config_bundle.clone(),
                    ecid: *ecid,
                    serial: serial.clone(),
                })
            }
            other => Ok(other.clone()),
        }
    }
}

struct QemuRunningState {
    child: Option<Child>,
    qmp: Option<Arc<QmpClient>>,
    qmp_endpoint: QmpEndpoint,
    agent: Option<Arc<AgentClient>>,
    agent_endpoint: AgentSerialEndpoint,
    serial_log: PathBuf,
    stderr_log: PathBuf,
    vhost_daemons: Vec<VhostUserFsDaemon>,
    dummy_net_guard: Option<DummyNetStreamGuard>,
    process_job: Option<ProcessJobGuard>,
}

enum RunningBackend {
    Qemu(Box<QemuRunningState>),
    AppleVz {
        driver: AppleVzMacDriver,
        agent: Option<Arc<AgentClient>>,
    },
}

/// Active running VM handle exposing unified lifecycle, agent RPC, QMP control, and metrics.
pub struct RunningVm {
    vm_id: String,
    plan: AccelPlan,
    cpus: u32,
    memory_mib: u64,
    ephemeral: bool,
    instance_dir: PathBuf,
    root_disk: Option<DiskAttachment>,
    boot_kind: BootKind,
    boot_duration_ms: u64,
    restore_timings: Option<RestoreTimings>,
    started_at: Instant,
    state: VmState,
    vnc_endpoint: Option<String>,
    inner: RunningBackend,
    cleaned: bool,
}

impl std::fmt::Debug for RunningVm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningVm")
            .field("vm_id", &self.vm_id)
            .field("backend", &self.backend_kind())
            .field("boot_kind", &self.boot_kind)
            .field("state", &self.state)
            .field("pid", &self.pid())
            .finish()
    }
}

impl RunningVm {
    pub fn vm_id(&self) -> &str {
        &self.vm_id
    }

    pub fn accel_plan(&self) -> &AccelPlan {
        &self.plan
    }

    pub fn backend_kind(&self) -> VmmBackendKind {
        match self.inner {
            RunningBackend::Qemu(_) => VmmBackendKind::Qemu,
            RunningBackend::AppleVz { .. } => VmmBackendKind::AppleVz,
        }
    }

    pub fn boot_kind(&self) -> BootKind {
        self.boot_kind
    }

    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }

    pub fn state(&self) -> VmState {
        self.state
    }

    pub fn vnc_endpoint(&self) -> Option<&str> {
        self.vnc_endpoint.as_deref()
    }

    pub fn instance_dir(&self) -> &Path {
        &self.instance_dir
    }

    pub fn pid(&self) -> Option<u32> {
        match &self.inner {
            RunningBackend::Qemu(q) => q.child.as_ref().and_then(Child::id),
            RunningBackend::AppleVz { .. } => Some(std::process::id()),
        }
    }

    pub fn agent(&self) -> Option<&Arc<AgentClient>> {
        match &self.inner {
            RunningBackend::Qemu(q) => q.agent.as_ref(),
            RunningBackend::AppleVz { agent, .. } => agent.as_ref(),
        }
    }

    pub fn qmp(&self) -> Option<&Arc<QmpClient>> {
        match &self.inner {
            RunningBackend::Qemu(q) => q.qmp.as_ref(),
            RunningBackend::AppleVz { .. } => None,
        }
    }

    pub fn qmp_endpoint(&self) -> Option<&QmpEndpoint> {
        match &self.inner {
            RunningBackend::Qemu(q) => Some(&q.qmp_endpoint),
            RunningBackend::AppleVz { .. } => None,
        }
    }

    pub fn agent_endpoint(&self) -> Option<&AgentSerialEndpoint> {
        match &self.inner {
            RunningBackend::Qemu(q) => Some(&q.agent_endpoint),
            RunningBackend::AppleVz { .. } => None,
        }
    }

    pub async fn pause(&mut self) -> VmmResult<()> {
        if self.state == VmState::Stopped {
            return Err(VmmError::Backend("cannot pause a stopped VM".to_string()));
        }
        match &self.inner {
            RunningBackend::Qemu(q) => {
                let qmp = q
                    .qmp
                    .as_ref()
                    .ok_or_else(|| VmmError::Backend("QMP disconnected".to_string()))?;
                qmp.stop().await?;
            }
            RunningBackend::AppleVz { driver, .. } => {
                driver.pause().await?;
            }
        }
        self.state = VmState::Paused;
        Ok(())
    }

    pub async fn unpause(&mut self) -> VmmResult<()> {
        if self.state == VmState::Stopped {
            return Err(VmmError::Backend("cannot unpause a stopped VM".to_string()));
        }
        match &self.inner {
            RunningBackend::Qemu(q) => {
                let qmp = q
                    .qmp
                    .as_ref()
                    .ok_or_else(|| VmmError::Backend("QMP disconnected".to_string()))?;
                qmp.cont().await?;
            }
            RunningBackend::AppleVz { driver, .. } => {
                driver.resume().await?;
            }
        }
        self.state = VmState::Running;
        Ok(())
    }

    /// Gracefully stops the VM (`OP_SHUTDOWN` -> QMP `system_powerdown` -> QMP `quit` -> `SIGKILL`).
    pub async fn stop(&mut self, grace_timeout: Duration) -> VmmResult<()> {
        if self.state == VmState::Stopped {
            self.cleanup_on_exit();
            return Ok(());
        }

        match &mut self.inner {
            RunningBackend::Qemu(q) => {
                let half = (grace_timeout / 2).max(Duration::from_millis(200));
                let has_agent = q.agent.is_some();
                if let Some(ref agent) = q.agent {
                    let _ = agent.shutdown(false).await;
                    if wait_child_bounded(&mut q.child, half).await {
                        self.state = VmState::Stopped;
                        self.cleanup_on_exit();
                        return Ok(());
                    }
                }
                if let Some(ref qmp) = q.qmp {
                    let acpi_wait = if has_agent {
                        half
                    } else {
                        grace_timeout.max(Duration::from_millis(200))
                    };
                    let _ = qmp
                        .system_powerdown_with_timeout(Duration::from_secs(5))
                        .await;
                    if wait_child_bounded(&mut q.child, acpi_wait).await {
                        self.state = VmState::Stopped;
                        self.cleanup_on_exit();
                        return Ok(());
                    }
                    let _ = qmp.quit_with_timeout(Duration::from_secs(2)).await;
                    if wait_child_bounded(&mut q.child, Duration::from_secs(2)).await {
                        self.state = VmState::Stopped;
                        self.cleanup_on_exit();
                        return Ok(());
                    }
                }
                if let Some(mut child) = q.child.take() {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
            }
            RunningBackend::AppleVz { driver, agent } => {
                if let Some(a) = agent {
                    let _ = a.shutdown(false).await;
                }
                driver.stop().await?;
            }
        }

        self.state = VmState::Stopped;
        self.cleanup_on_exit();
        Ok(())
    }

    /// Immediately terminates the VM process (`SIGKILL` / `TerminateProcess`).
    pub async fn kill(&mut self) -> VmmResult<()> {
        match &mut self.inner {
            RunningBackend::Qemu(q) => {
                if let Some(mut child) = q.child.take() {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
            }
            RunningBackend::AppleVz { driver, .. } => {
                driver.stop().await?;
            }
        }
        self.state = VmState::Stopped;
        self.cleanup_on_exit();
        Ok(())
    }

    /// Waits for the underlying VM process to exit and performs post-exit cleanup.
    pub async fn wait(&mut self) -> VmmResult<Option<StdExitStatus>> {
        let status = match &mut self.inner {
            RunningBackend::Qemu(q) => match q.child.as_mut() {
                Some(child) => {
                    let st = child.wait().await?;
                    q.child = None;
                    Some(st)
                }
                None => None,
            },
            RunningBackend::AppleVz { driver, .. } => {
                while driver.is_running() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                None
            }
        };
        self.state = VmState::Stopped;
        self.cleanup_on_exit();
        Ok(status)
    }

    /// Samples live hypervisor process metrics, memory RSS, allocated disk bytes, and restore timings.
    pub fn inspect_metrics(&mut self) -> VmMetrics {
        let backend_kind = self.backend_kind();
        let (pid, alive) = match &mut self.inner {
            RunningBackend::Qemu(q) => match q.child.as_mut() {
                Some(child) => match child.try_wait() {
                    Ok(Some(_)) => {
                        self.state = VmState::Stopped;
                        (None, false)
                    }
                    Ok(None) => (child.id(), true),
                    Err(_) => (child.id(), false),
                },
                None => (None, false),
            },
            RunningBackend::AppleVz { driver, .. } => {
                let running = driver.is_running();
                if !running {
                    self.state = VmState::Stopped;
                }
                (Some(std::process::id()), running)
            }
        };

        let rss_bytes = pid.and_then(probe_process_rss_bytes);
        let root_disk_allocated_bytes = self
            .root_disk
            .as_ref()
            .and_then(|d| allocated_bytes(&d.path).ok())
            .unwrap_or(0);

        if !alive && self.state == VmState::Stopped {
            let _ = format_failure_logs_if_qemu(&self.inner);
        }

        VmMetrics {
            vm_id: self.vm_id.clone(),
            backend: backend_kind,
            boot_kind: self.boot_kind,
            state: self.state,
            pid,
            alive,
            cpus: self.cpus,
            memory_mib: self.memory_mib,
            rss_bytes,
            root_disk_allocated_bytes,
            boot_duration_ms: self.boot_duration_ms,
            restore_timings: self.restore_timings,
            uptime_ms: self.started_at.elapsed().as_millis() as u64,
            vnc_endpoint: self.vnc_endpoint.clone(),
        }
    }

    /// Advises the Linux kernel (`pidfd_open` + `process_madvise(MADV_COLD)`) to reclaim cold
    /// dirty pages of an idle long-running QEMU VM without evicting active working sets.
    pub fn advise_idle_memory(&self) -> std::io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            let Some(pid) = self.pid() else {
                return Ok(0);
            };
            advise_linux_qemu_cold(pid)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(0)
        }
    }

    fn cleanup_on_exit(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        if let RunningBackend::Qemu(ref mut q) = self.inner {
            q.qmp.take();
            q.agent.take();
            q.dummy_net_guard.take();
            for daemon in q.vhost_daemons.drain(..) {
                daemon.shutdown();
                drop(daemon);
            }
            q.process_job.take();
        }
        cleanup_instance_files(&self.instance_dir, self.ephemeral, self.root_disk.as_ref());
    }
}

impl Drop for RunningVm {
    fn drop(&mut self) {
        if let RunningBackend::Qemu(ref mut q) = self.inner
            && let Some(ref mut child) = q.child
            && let Ok(None) = child.try_wait()
        {
            let _ = child.start_kill();
            // Briefly poll `try_wait` so the OS reaps the child and releases file handles
            // (especially Windows exclusive locks on logs/disks) before deleting temp files.
            for _ in 0..20 {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        }
        self.cleanup_on_exit();
    }
}

fn format_failure_logs_if_qemu(backend: &RunningBackend) -> Option<String> {
    match backend {
        RunningBackend::Qemu(q) => Some(format_failure_logs(&q.stderr_log, &q.serial_log)),
        RunningBackend::AppleVz { .. } => None,
    }
}

async fn wait_child_bounded(child_slot: &mut Option<Child>, timeout: Duration) -> bool {
    let Some(ref mut child) = *child_slot else {
        return true;
    };
    if let Ok(Ok(_)) = tokio::time::timeout(timeout, child.wait()).await {
        *child_slot = None;
        true
    } else {
        false
    }
}

fn guest_bind_mounts(mounts: &[HostBindMountAttachment]) -> Vec<GuestBindMountSpec> {
    mounts
        .iter()
        .filter(|m| m.spec.transport == BindMountTransport::OskitFs)
        .map(|m| GuestBindMountSpec {
            vol_id: m.vol_id,
            target: m.spec.guest_path.clone(),
            read_only: m.spec.readonly,
        })
        .collect()
}

type ColdBindMounts = (
    HashMap<u32, Arc<HostFsServer>>,
    Vec<(VhostUserFsDescriptor, Arc<HostFsServer>)>,
    Vec<MountSpec>,
);

fn prepare_cold_bind_mounts(
    mounts: &[HostBindMountAttachment],
    instance_dir: &Path,
    instances_dir: &Path,
) -> VmmResult<ColdBindMounts> {
    let mut fs_servers = HashMap::new();
    let mut vhost_specs = Vec::new();
    let mut guest_mounts = Vec::new();

    for (idx, m) in mounts.iter().enumerate() {
        fs_servers.insert(m.vol_id, Arc::clone(&m.server));
        if m.spec.transport != BindMountTransport::VhostUserFs {
            continue;
        }
        let sock_path = match m.vhost_socket {
            Some(ref explicit) => {
                if let Some(parent) = explicit.parent() {
                    fs::create_dir_all(parent).map_err(|e| VmmError::io_path(parent, e))?;
                }
                explicit.clone()
            }
            None => {
                let direct = instance_dir.join(format!("vfs-{}.sock", m.vol_id));
                if direct.as_os_str().len() < 100 {
                    direct
                } else {
                    let short_dir = instances_dir
                        .parent()
                        .unwrap_or(instances_dir)
                        .join("work");
                    fs::create_dir_all(&short_dir).map_err(|e| VmmError::io_path(&short_dir, e))?;
                    let vm_key = instance_dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("vm");
                    let short_key = &vm_key[..vm_key.len().min(8)];
                    short_dir.join(format!("v-{short_key}-{}.sock", m.vol_id))
                }
            }
        };
        let tag = format!("oskitfs{idx}");
        // Keep `dax_window_bytes = 0` for pure virtqueue FUSE (no slave DAX channel required).
        let desc = m.spec.vhost_user_fs_descriptor(sock_path, tag.clone(), 0);
        vhost_specs.push((desc, Arc::clone(&m.server)));
        guest_mounts.push(MountSpec {
            device: Some(tag),
            label: None,
            serial: None,
            target: m.spec.guest_path.clone(),
            fs_type: Some("virtiofs".to_string()),
            options: Vec::new(),
            read_only: m.spec.readonly,
        });
    }

    Ok((fs_servers, vhost_specs, guest_mounts))
}

fn split_bind_mounts(
    mounts: &[HostBindMountAttachment],
) -> (
    HashMap<u32, Arc<HostFsServer>>,
    Vec<VhostUserFsDescriptor>,
) {
    let mut fs_servers = HashMap::new();
    let mut vhost_list = Vec::new();
    for (idx, m) in mounts.iter().enumerate() {
        fs_servers.insert(m.vol_id, Arc::clone(&m.server));
        if m.spec.transport == BindMountTransport::VhostUserFs
            && let Some(ref sock) = m.vhost_socket
        {
            let tag = format!("oskitfs{idx}");
            vhost_list.push(m.spec.vhost_user_fs_descriptor(
                sock.clone(),
                tag,
                m.dax_window_bytes,
            ));
        }
    }
    (fs_servers, vhost_list)
}

fn write_persisted_state(
    instance_dir: &Path,
    vm_id: &str,
    pid: u32,
    ephemeral: bool,
    root_disk_path: Option<PathBuf>,
) -> VmmResult<()> {
    let pid_path = instance_dir.join(PID_FILENAME);
    fs::write(&pid_path, format!("{pid}\n")).map_err(|e| VmmError::io_path(&pid_path, e))?;

    let rec = PersistedVmRecord {
        vm_id: vm_id.to_string(),
        pid,
        process_start_token: read_process_start_token(pid),
        ephemeral,
        instance_dir: instance_dir.to_path_buf(),
        root_disk_path,
        started_at_unix_ns: now_unix_nanos(),
    };
    let state_path = instance_dir.join(PERSISTED_STATE_FILENAME);
    let raw = serde_json::to_vec_pretty(&rec)
        .map_err(|e| VmmError::InvalidConfig(format!("failed serializing state: {e}")))?;
    fs::write(&state_path, raw).map_err(|e| VmmError::io_path(&state_path, e))?;
    Ok(())
}

fn should_request_root_resize(spec: &VmSpec) -> bool {
    if spec.root_disk_resize {
        return true;
    }
    let Some(target) = spec.root_disk_size_bytes else {
        return false;
    };
    let Some(ref base_raw) = spec.base_raw_disk else {
        return false;
    };
    fs::metadata(base_raw)
        .map(|m| m.len() > 0 && target > m.len())
        .unwrap_or(false)
}

fn append_tier2_translator_bind(
    mounts: &mut Vec<HostBindMountAttachment>,
    translator_dir: &Path,
) -> VmmResult<()> {
    let next_vol_id = mounts
        .iter()
        .map(|m| m.vol_id)
        .max()
        .map_or(0, |max_id| max_id.saturating_add(1));
    let server = Arc::new(HostFsServer::new(translator_dir, true).map_err(VmmError::Store)?);
    let mut spec = BindMountSpec::new(
        translator_dir.to_path_buf(),
        TIER2_TRANSLATOR_GUEST_DIR.to_string(),
        true,
        true,
    );
    spec.transport = BindMountTransport::OskitFs;
    mounts.push(HostBindMountAttachment {
        vol_id: next_vol_id,
        spec,
        server,
        vhost_socket: None,
        dax_window_bytes: 0,
    });
    Ok(())
}

fn cleanup_cold_boot_failure(
    instance_dir: &Path,
    ephemeral: bool,
    root_disk: Option<&DiskAttachment>,
) {
    cleanup_instance_files(instance_dir, ephemeral, root_disk);
    if !ephemeral {
        for name in [UEFI_VARS_FILENAME, "vmapple_aux.img", "net0-dummy.sock"] {
            let _ = fs::remove_file(instance_dir.join(name));
        }
    }
}

fn cleanup_instance_files(
    instance_dir: &Path,
    ephemeral: bool,
    root_disk: Option<&DiskAttachment>,
) {
    cleanup_short_instance_sockets(instance_dir);
    if ephemeral {
        if let Some(disk) = root_disk {
            let _ = RootDiskManager::cleanup_instance_disk(disk);
        }
        unseal_and_remove_dir(instance_dir);
    } else {
        let microvm_dir = instance_dir.join("microvm");
        if microvm_dir.exists() {
            unseal_and_remove_dir(&microvm_dir);
        }
        for name in [
            "qmp.sock",
            "agent.sock",
            "vnc.sock",
            "net0-dummy.sock",
            "cold-ram.bin",
            PID_FILENAME,
            PERSISTED_STATE_FILENAME,
        ] {
            let _ = fs::remove_file(instance_dir.join(name));
        }
        if let Ok(rd) = fs::read_dir(instance_dir) {
            for item in rd.flatten() {
                let name = item.file_name().to_string_lossy().into_owned();
                if name.starts_with("vfs-") && name.ends_with(".sock") {
                    let _ = fs::remove_file(item.path());
                }
            }
        }
    }
}

fn unseal_and_remove_dir(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                unseal_and_remove_dir(&p);
            } else {
                let _ = unseal_writable(&p);
            }
        }
    }
    let _ = fs::remove_dir_all(dir);
}

fn dir_allocated_bytes(dir: &Path) -> u64 {
    let mut sum = 0u64;
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                sum = sum.saturating_add(dir_allocated_bytes(&p));
            } else if let Ok(b) = allocated_bytes(&p) {
                sum = sum.saturating_add(b);
            }
        }
    }
    sum
}

/// Checks whether a persisted hypervisor PID is still alive and belongs to the original VM process
/// (guarding against PID wrap/reuse across host reboots via `/proc/<pid>/stat` start time).
pub fn is_vm_process_alive(pid: u32, expected_start_token: Option<&str>) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        // Reject zombie (`Z`) processes immediately because `kill(pid, 0)` still returns 0 for zombies!
        if let Some(state_ch) = read_linux_proc_state(pid)
            && state_ch == 'Z'
        {
            return false;
        }
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EPERM) {
                return false;
            }
        }
        if let Some(expected) = expected_start_token {
            return read_process_start_token(pid).as_deref() == Some(expected);
        }
        if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
            let lower = comm.trim().to_ascii_lowercase();
            return lower.contains("qemu") || lower.contains("oskit");
        }
        true
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = expected_start_token;
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            true
        } else {
            std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        let _ = expected_start_token;
        const STILL_ACTIVE: u32 = 259;
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(h, &mut code) };
        unsafe {
            CloseHandle(h);
        }
        ok != 0 && code == STILL_ACTIVE
    }
}

pub fn read_process_start_token(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rparen = stat.rfind(')')?;
        let fields: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
        // Field 22 in `/proc/<pid>/stat` (1-indexed) is index 19 after `(comm)`.
        fields.get(19).map(|s| (*s).to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

#[cfg(target_os = "linux")]
fn read_linux_proc_state(pid: u32) -> Option<char> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    stat[rparen + 1..].split_whitespace().next()?.chars().next()
}

fn probe_process_rss_bytes(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let statm = fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
        let rss_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page_size <= 0 {
            return None;
        }
        Some(rss_pages.saturating_mul(page_size as u64))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

#[cfg(target_os = "linux")]
fn advise_linux_qemu_cold(pid: u32) -> std::io::Result<usize> {
    const MADV_COLD: libc::c_int = 20;
    let maps = match fs::read_to_string(format!("/proc/{pid}/maps")) {
        Ok(m) => m,
        Err(_) => return Ok(0),
    };

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for line in maps.lines() {
        if !line.contains("ram.bin") && !line.contains("rw-p") {
            continue;
        }
        let Some(addr_part) = line.split_whitespace().next() else {
            continue;
        };
        let Some((start_hex, end_hex)) = addr_part.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(start_hex, 16),
            usize::from_str_radix(end_hex, 16),
        ) else {
            continue;
        };
        let len = end.saturating_sub(start);
        // Only target large guest RAM mappings (>= 32 MiB).
        if len >= 32 * 1024 * 1024 {
            ranges.push((start, len));
        }
    }
    if ranges.is_empty() {
        return Ok(0);
    }

    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if pidfd < 0 {
        return Ok(0);
    }

    let mut advised_total = 0usize;
    for (start, len) in ranges {
        let iov = libc::iovec {
            iov_base: start as *mut libc::c_void,
            iov_len: len,
        };
        let ret = unsafe {
            libc::syscall(
                libc::SYS_process_madvise,
                pidfd as libc::c_int,
                &iov as *const libc::iovec,
                1usize,
                MADV_COLD,
                0 as libc::c_uint,
            )
        };
        if ret > 0 {
            advised_total = advised_total.saturating_add(ret as usize);
        }
    }
    unsafe {
        libc::close(pidfd as libc::c_int);
    }
    Ok(advised_total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{
        RAM_BIN_FILENAME, SNAPSHOT_META_FILENAME, SnapshotBootRecord, VMSTATE_BIN_FILENAME,
    };
    use oskit_store::seal_readonly_base;
    use uuid::Uuid;

    fn test_tmp_dir(name: &str) -> PathBuf {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/test-vmm-unit")
            .join(format!("{name}-{}", Uuid::new_v4().simple()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create test tmp dir");
        base
    }

    #[tokio::test]
    async fn boot_warm_auto_removes_corrupted_snapshot_and_attempts_cold_fallback() {
        let dir = test_tmp_dir("vm-corrupt-heal");
        let fake_bin = dir.join("nonexistent-oskit-qemu-x86_64");
        let mut rt = QemuRuntimePaths::discover_with_options(None, None, None, None, false);
        rt.qemu_x86_64 = Some(crate::binary::ResolvedQemuBinary {
            path: fake_bin,
            source: crate::binary::QemuBinarySource::EnvRuntimeDir,
            version: Some("11.2.0".to_string()),
            is_customized: true,
        });

        let mgr = VmManager::new(VmManagerConfig {
            state_root: dir.join("state"),
            runtime_override: Some(rt),
            host_override: Some(HostPlatform::LinuxAmd64),
        })
        .unwrap();

        let mut spec = VmSpec::new("heal-01", "oskit/corrupt-test:1", GuestPlatform::LinuxAmd64);
        spec.cpus = 2;
        spec.memory_mib = 64;
        spec.ephemeral = true;
        spec.wait_for_agent = false;

        let key = mgr.snapshot_key_for(&spec).unwrap();
        let snap_dir = mgr.snapshots().snapshot_dir_for(&key);
        fs::create_dir_all(&snap_dir).unwrap();
        fs::write(snap_dir.join(VMSTATE_BIN_FILENAME), b"tampered-bytes").unwrap();
        let ram_path = snap_dir.join(RAM_BIN_FILENAME);
        create_sparse_raw(&ram_path, 64 * 1024 * 1024).unwrap();
        seal_readonly_base(&ram_path).unwrap();

        let bad_meta = SnapshotMetadata {
            fingerprint: key.fingerprint(),
            key: key.clone(),
            host_platform: HostPlatform::LinuxAmd64,
            accel_backend: "kvm".to_string(),
            root_disk_size_bytes: 64 * 1024 * 1024,
            ram_bytes: 64 * 1024 * 1024,
            ram_allocated_bytes: 0,
            ram_punched_zero_bytes: 64 * 1024 * 1024,
            vmstate_bytes: 14,
            boot_record: SnapshotBootRecord::None,
            full_vmstate: false,
            created_at_unix: 1_700_000_000,
            format_version: SNAPSHOT_FORMAT_VERSION,
            vmstate_sha256: Some("0000000000000000000000000000000000000000000000000000000000000000".to_string()),
            vmstate_size: Some(14),
        };
        write_synced_metadata(&snap_dir.join(SNAPSHOT_META_FILENAME), &bad_meta).unwrap();
        assert!(snap_dir.exists());

        // `boot_warm` must detect checksum mismatch, delete the corrupted snapshot directory,
        // and fall back to cold boot (which fails only when spawning our fake nonexistent binary).
        let err = mgr.boot_warm(spec).await.unwrap_err();
        assert!(
            !matches!(err, VmmError::Snapshot(_)),
            "boot_warm should have fallen back past snapshot error, got {err:?}"
        );
        assert!(
            !snap_dir.exists(),
            "corrupted snapshot directory must be deleted automatically"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn running_vm_stop_without_agent_sends_system_powerdown_before_quit() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let dir = test_tmp_dir("vm-stop-acpi");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<Vec<String>>();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (rd, mut wr) = stream.into_split();
            let mut reader = BufReader::new(rd);
            wr.write_all(
                b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":2,\"micro\":0},\"package\":\"test\"},\"capabilities\":[]}}\n",
            )
            .await
            .unwrap();

            let mut cmds = Vec::new();
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let cmd = req["execute"].as_str().unwrap().to_string();
                let id = req["id"].clone();
                cmds.push(cmd.clone());
                wr.write_all(
                    format!("{}\n", serde_json::json!({"return": {}, "id": id})).as_bytes(),
                )
                .await
                .unwrap();
                if cmd == "quit" {
                    break;
                }
            }
            let _ = seen_tx.send(cmds);
        });

        let qmp = Arc::new(QmpClient::connect_tcp(addr, Duration::from_secs(2)).await.unwrap());
        let (child, process_job) = {
            let stderr_log = dir.join("stderr.log");
            #[cfg(unix)]
            {
                spawn_qemu_process(Path::new("/bin/sleep"), &["30".to_string()], &stderr_log)
                    .unwrap()
            }
            #[cfg(windows)]
            {
                spawn_qemu_process(
                    Path::new("cmd.exe"),
                    &["/C".to_string(), "ping -n 30 127.0.0.1 >nul".to_string()],
                    &stderr_log,
                )
                .unwrap()
            }
        };

        let plan = AccelPlan::resolve(HostPlatform::LinuxAmd64, GuestPlatform::LinuxAmd64).unwrap();
        let mut vm = RunningVm {
            vm_id: "stop-acpi-test".to_string(),
            plan,
            cpus: 1,
            memory_mib: 64,
            ephemeral: true,
            instance_dir: dir.clone(),
            root_disk: None,
            boot_kind: BootKind::Cold,
            boot_duration_ms: 1,
            restore_timings: None,
            started_at: Instant::now(),
            state: VmState::Running,
            vnc_endpoint: None,
            inner: RunningBackend::Qemu(Box::new(QemuRunningState {
                child: Some(child),
                qmp: Some(qmp),
                qmp_endpoint: QmpEndpoint::Tcp(addr),
                agent: None,
                agent_endpoint: AgentSerialEndpoint::Tcp(addr),
                serial_log: dir.join("serial.log"),
                stderr_log: dir.join("stderr.log"),
                vhost_daemons: Vec::new(),
                dummy_net_guard: None,
                process_job,
            })),
            cleaned: false,
        };

        vm.stop(Duration::from_millis(250)).await.unwrap();
        assert_eq!(vm.state(), VmState::Stopped);
        let cmds = seen_rx.await.unwrap();
        let _ = srv.await;

        assert!(
            cmds.iter().any(|c| c == "system_powerdown"),
            "agent-less VM stop must still issue ACPI system_powerdown: {cmds:?}"
        );
        let pd_idx = cmds.iter().position(|c| c == "system_powerdown").unwrap();
        let quit_idx = cmds.iter().position(|c| c == "quit").unwrap();
        assert!(pd_idx < quit_idx, "system_powerdown must precede quit: {cmds:?}");
    }
}
