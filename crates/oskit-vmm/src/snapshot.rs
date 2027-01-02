use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use oskit_net::NetBackendAttachment;
use oskit_proto::{GuestBindMountSpec, InitInstanceRequest, MountSpec, NetConfig, Tier2RootfsSpec};
use oskit_store::{
    DiskAttachment, DiskFormat, HostFsServer, OverlayStrategy, ROOT_DISK_SERIAL, RootDiskManager,
    RootDiskPrepareOpts, VhostUserFsDescriptor, allocated_bytes, create_sparse_raw,
    punch_zero_holes, seal_readonly_base, unseal_writable,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::process::{Child, Command};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::agent_client::AgentClient;
use crate::args::{
    AgentSerialEndpoint, AgentTransportKind, BootConfig, IncomingSource, MemoryBackendMode,
    PREATTACHED_SLOT_COUNT, QemuCommandBuilder, QmpEndpoint, SerialConsole, StorageLayout,
    slot_init_node_name, slot_serial,
};
use crate::error::{VmmError, VmmResult};
use crate::platform::{AccelBackend, AccelPlan, GuestPlatform, HostPlatform};
use crate::qmp::QmpClient;

/// Bump whenever the pre-attached 16-slot PCI/virtio device topology changes.
pub const SNAPSHOT_DEVICE_LAYOUT_REV: u32 = 6;
/// Current snapshot metadata & integrity format version.
/// Older snapshots without `format_version` deserialize as `0` and remain readable.
pub const SNAPSHOT_FORMAT_VERSION: u32 = 2;

/// Allocates a collision-resistant `vhost-vsock-pci` guest CID (`>= 100_000`, `< u32::MAX`)
/// using a per-process randomized base plus a monotonic counter so high-concurrency VMs
/// within a single process never collide with adjacent PID ranges.
pub fn allocate_unique_vsock_cid() -> u32 {
    const CID_MIN: u32 = 100_000;
    const CID_SPAN: u32 = 2_000_000_000;
    static PROCESS_BASE: OnceLock<u32> = OnceLock::new();
    static NEXT_VSOCK_CID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    let base = *PROCESS_BASE.get_or_init(|| {
        let mut hasher = Sha256::new();
        hasher.update(std::process::id().to_le_bytes());
        hasher.update(Uuid::new_v4().as_bytes());
        let digest = hasher.finalize();
        let raw = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
        raw % CID_SPAN
    });
    let seq = NEXT_VSOCK_CID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    CID_MIN + (base.wrapping_add(seq) % CID_SPAN)
}

/// Returns the pre-attached `virtio-blk` slot index targeted by `root_disk_resize`:
/// - Standard Tier 1/3 warm restore: `slot0` holds the guest root disk.
/// - Tier 2 warm restore: `slot0` holds the host micro-VM disk and `slot1` holds the
///   cross-architecture target rootfs disk.
pub const fn root_resize_target_slot(is_tier2: bool) -> usize {
    if is_tier2 { 1 } else { 0 }
}

pub(crate) fn host_vhost_vsock_rw() -> bool {
    #[cfg(target_os = "linux")]
    {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/vhost-vsock")
            .is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Returns the default guest `AF_VSOCK` listen/connect port for `guest`.
pub const fn default_vsock_port_for_guest(guest: GuestPlatform) -> u32 {
    match guest {
        GuestPlatform::MacosArm64 => oskit_proto::MACOS_ARM64_VSOCK_PORT,
        _ => oskit_proto::DEFAULT_VSOCK_PORT,
    }
}

/// Selects the guest control channel for `(plan, explicit_vsock, explicit_transport)`.
/// - `macos/amd64` on Linux KVM with `/dev/vhost-vsock` uses `vhost-vsock-pci` (`AF_VSOCK`).
/// - `macos/amd64` without `vhost-vsock` falls back to driverless `isa-serial` COM2 (`/dev/cu.serial2`).
/// - `macos/arm64` (`-M vmapple`) uses `vhost-vsock-pci` (`AppleVirtIOSocket`) on Linux KVM/Rootstock/MTTCG when
///   `/dev/vhost-vsock` is accessible, and otherwise uses `oskit-vsock-pci` (`AppleVirtIOSocket` over QEMU chardev).
pub(crate) fn resolve_effective_agent_channel(
    plan: &AccelPlan,
    explicit_vsock: Option<u32>,
    explicit_transport: AgentTransportKind,
) -> (Option<u32>, AgentTransportKind) {
    if plan.effective_guest == GuestPlatform::MacosAmd64 {
        if explicit_vsock.is_some() {
            return (explicit_vsock, explicit_transport);
        }
        if explicit_transport == AgentTransportKind::IsaSerial {
            return (None, AgentTransportKind::IsaSerial);
        }
        if plan.backend == AccelBackend::Kvm && host_vhost_vsock_rw() {
            return (Some(allocate_unique_vsock_cid()), AgentTransportKind::VirtioSerial);
        }
        return (None, AgentTransportKind::IsaSerial);
    }
    if plan.effective_guest == GuestPlatform::MacosArm64 {
        if explicit_vsock.is_some() {
            return (explicit_vsock, explicit_transport);
        }
        if matches!(
            plan.backend,
            AccelBackend::Kvm | AccelBackend::Rootstock | AccelBackend::Mttcg { .. }
        ) && host_vhost_vsock_rw()
        {
            return (Some(allocate_unique_vsock_cid()), AgentTransportKind::VirtioSerial);
        }
        return (None, AgentTransportKind::VirtioSerial);
    }
    (explicit_vsock, explicit_transport)
}

/// Fixed template PCI MAC address baked into SharedRam snapshots; each restored VM
/// updates its guest NIC MAC via `OP_INIT_INSTANCE` immediately after `cont`.
pub const SNAPSHOT_TEMPLATE_NIC_MAC: [u8; 6] = [0x02, 0x4F, 0x00, 0x00, 0x00, 0x02];

pub const RAM_BIN_FILENAME: &str = "ram.bin";
pub const VMSTATE_BIN_FILENAME: &str = "vmstate.bin";
pub const VZSTATE_BIN_FILENAME: &str = "vzstate.vzvmsave";
pub const UEFI_VARS_FILENAME: &str = "uefi_vars.fd";
pub const SNAPSHOT_META_FILENAME: &str = "snapshot.meta.json";
pub const FORK_META_FILENAME: &str = "fork.meta.json";
pub(crate) const VMSTATE_STAT_FILENAME: &str = ".vmstate.stat.json";

fn default_fork_sync_timeout() -> Duration {
    Duration::from_secs(15)
}

fn default_fork_migrate_timeout() -> Duration {
    Duration::from_secs(60)
}

/// Options controlling `VmManager::capture_live_fork_snapshot_with_opts`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveForkOpts {
    #[serde(default = "default_fork_sync_timeout")]
    pub sync_timeout: Duration,
    #[serde(default = "default_fork_migrate_timeout")]
    pub migrate_timeout: Duration,
}

impl Default for LiveForkOpts {
    fn default() -> Self {
        Self {
            sync_timeout: default_fork_sync_timeout(),
            migrate_timeout: default_fork_migrate_timeout(),
        }
    }
}

/// Self-contained live fork snapshot captured from a running `PreattachedSlots` QEMU VM.
/// Holds the full dirty guest RAM + device state (`vmstate.bin`, `full_vmstate = true`)
/// alongside an immutable read-only (`0444`) clone of the source VM's root disk at the exact
/// frozen consistent point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveForkSnapshot {
    pub dir: PathBuf,
    pub metadata: SnapshotMetadata,
    pub root_disk_path: PathBuf,
    pub root_disk_format: DiskFormat,
    #[serde(default)]
    pub base_ram_path: Option<PathBuf>,
}

impl LiveForkSnapshot {
    pub fn vmstate_path(&self) -> PathBuf {
        self.dir.join(VMSTATE_BIN_FILENAME)
    }

    pub fn uefi_vars_path(&self) -> PathBuf {
        self.dir.join(UEFI_VARS_FILENAME)
    }

    pub fn meta_path(&self) -> PathBuf {
        self.dir.join(FORK_META_FILENAME)
    }

    pub fn save_metadata(&self) -> VmmResult<()> {
        let bytes = serde_json::to_vec_pretty(self).map_err(SnapshotError::Json)?;
        let meta_path = self.meta_path();
        let tmp = self.dir.join(format!(
            ".fork.meta.{}.tmp",
            &Uuid::new_v4().simple().to_string()[..8]
        ));
        {
            let mut f = File::create(&tmp).map_err(|e| VmmError::io_path(&tmp, e))?;
            f.write_all(&bytes).map_err(|e| VmmError::io_path(&tmp, e))?;
            f.sync_all().map_err(|e| VmmError::io_path(&tmp, e))?;
        }
        fs::rename(&tmp, &meta_path).map_err(|e| VmmError::io_path(&meta_path, e))?;
        sync_dir_best_effort(&self.dir);
        Ok(())
    }

    /// Loads and integrity-verifies a `LiveForkSnapshot` from `fork_dir/fork.meta.json`.
    pub fn load(fork_dir: &Path) -> VmmResult<Self> {
        let meta_path = fork_dir.join(FORK_META_FILENAME);
        let raw = fs::read(&meta_path).map_err(|e| SnapshotError::Invalid {
            dir: fork_dir.to_path_buf(),
            reason: format!("missing {FORK_META_FILENAME}: {e}"),
        })?;
        let mut snap: Self = serde_json::from_slice(&raw).map_err(|e| SnapshotError::Invalid {
            dir: fork_dir.to_path_buf(),
            reason: format!("malformed {FORK_META_FILENAME}: {e}"),
        })?;
        snap.dir = fork_dir.to_path_buf();
        snap.validate()?;
        Ok(snap)
    }

    /// Verifies that `vmstate.bin` (including SHA-256 checksum) and `root_disk_path` (when present)
    /// are intact on disk.
    pub fn validate(&self) -> VmmResult<()> {
        let vmstate = self.vmstate_path();
        let vmstate_meta = fs::metadata(&vmstate).map_err(|e| SnapshotError::Invalid {
            dir: self.dir.clone(),
            reason: format!("missing {VMSTATE_BIN_FILENAME}: {e}"),
        })?;
        if !vmstate_meta.is_file() || vmstate_meta.len() == 0 {
            return Err(SnapshotError::Invalid {
                dir: self.dir.clone(),
                reason: format!("{VMSTATE_BIN_FILENAME} is empty"),
            }
            .into());
        }
        verify_state_file_integrity(&self.dir, &vmstate, &vmstate_meta, &self.metadata, false)?;
        if !self.root_disk_path.as_os_str().is_empty() && !self.root_disk_path.is_file() {
            return Err(SnapshotError::Invalid {
                dir: self.dir.clone(),
                reason: format!("missing fork root disk {}", self.root_disk_path.display()),
            }
            .into());
        }
        Ok(())
    }

    /// Unseals and removes the fork snapshot directory from disk.
    pub fn cleanup(&self) -> std::io::Result<()> {
        if self.dir.exists() {
            unseal_dir_recursive(&self.dir);
            fs::remove_dir_all(&self.dir)?;
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("snapshot I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("snapshot JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("snapshot not found for fingerprint {fingerprint}")]
    NotFound { fingerprint: String },

    #[error("snapshot validation failed ({dir}): {reason}")]
    Invalid { dir: PathBuf, reason: String },

    #[error("too many attached volumes ({count}): max supported hot-swap volume slots is {max}")]
    TooManyVolumes { count: usize, max: usize },
}

/// Deterministic cache key identifying a `SharedRam` CoW snapshot template.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnapshotKey {
    pub image_id: String,
    pub guest_platform: GuestPlatform,
    pub cpus: u32,
    pub memory_mib: u64,
    pub device_layout_rev: u32,
    pub qemu_version: String,
}

impl SnapshotKey {
    pub fn new(
        image_id: impl Into<String>,
        guest_platform: GuestPlatform,
        cpus: u32,
        memory_mib: u64,
        qemu_version: impl Into<String>,
    ) -> Self {
        Self {
            image_id: image_id.into(),
            guest_platform,
            cpus: cpus.max(1),
            memory_mib: memory_mib.max(64),
            device_layout_rev: SNAPSHOT_DEVICE_LAYOUT_REV,
            qemu_version: qemu_version.into(),
        }
    }

    /// Computes a deterministic 64-hex SHA-256 fingerprint across all guest-visible fields.
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"oskit-sharedram-v1\0");
        hasher.update(self.image_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.guest_platform.as_str().as_bytes());
        hasher.update(b"\0");
        hasher.update(self.cpus.to_le_bytes());
        hasher.update(self.memory_mib.to_le_bytes());
        hasher.update(self.device_layout_rev.to_le_bytes());
        hasher.update(self.qemu_version.as_bytes());
        hex::encode(hasher.finalize())
    }

    pub fn dir_name(&self) -> String {
        let fp = self.fingerprint();
        let slug: String = self
            .image_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .take(32)
            .collect();
        let clean_slug = slug.trim_matches('-');
        let prefix = if clean_slug.is_empty() {
            "img"
        } else {
            clean_slug
        };
        format!("{prefix}-{}c-{}m-{}", self.cpus, self.memory_mib, &fp[..16])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SnapshotBootRecord {
    None,
    DirectKernel {
        kernel: PathBuf,
        initrd: Option<PathBuf>,
        cmdline: String,
    },
    Uefi {
        code: PathBuf,
        has_vars: bool,
        #[serde(default)]
        opencore_esp: Option<PathBuf>,
    },
    Vmapple {
        bios: PathBuf,
        has_aux: bool,
        #[serde(default)]
        config_bundle: Option<PathBuf>,
        ecid: u64,
        #[serde(default)]
        serial: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    pub key: SnapshotKey,
    pub fingerprint: String,
    pub host_platform: HostPlatform,
    pub accel_backend: String,
    pub root_disk_size_bytes: u64,
    pub ram_bytes: u64,
    pub ram_allocated_bytes: u64,
    pub ram_punched_zero_bytes: u64,
    pub vmstate_bytes: u64,
    pub boot_record: SnapshotBootRecord,
    #[serde(default)]
    pub full_vmstate: bool,
    pub created_at_unix: u64,
    #[serde(default)]
    pub format_version: u32,
    #[serde(default)]
    pub vmstate_sha256: Option<String>,
    #[serde(default)]
    pub vmstate_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotArtifacts {
    pub dir: PathBuf,
    pub ram_bin: PathBuf,
    pub vmstate_bin: PathBuf,
    pub uefi_vars: PathBuf,
    pub meta_json: PathBuf,
}

impl SnapshotArtifacts {
    pub fn from_dir(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            ram_bin: dir.join(RAM_BIN_FILENAME),
            vmstate_bin: dir.join(VMSTATE_BIN_FILENAME),
            uefi_vars: dir.join(UEFI_VARS_FILENAME),
            meta_json: dir.join(SNAPSHOT_META_FILENAME),
            dir,
        }
    }

    /// Path to the macOS `Virtualization.framework` saved machine state (`vzstate.vzvmsave`).
    pub fn vzstate_bin(&self) -> PathBuf {
        self.dir.join(VZSTATE_BIN_FILENAME)
    }
}

#[derive(Debug, Clone)]
pub struct AttachedVolumeSpec {
    pub attachment: DiskAttachment,
    pub mount: Option<MountSpec>,
}

#[derive(Debug, Clone)]
pub struct WarmupSnapshotRequest {
    pub key: SnapshotKey,
    pub plan: AccelPlan,
    pub qemu_bin: PathBuf,
    pub share_dir: Option<PathBuf>,
    pub base_raw_disk: Option<PathBuf>,
    pub root_disk_size_bytes: Option<u64>,
    pub overlay_strategy: OverlayStrategy,
    pub boot: BootConfig,
    pub opencore_esp: Option<PathBuf>,
    pub rootstock_store_path: Option<PathBuf>,
    pub wait_for_agent: bool,
    pub agent_timeout: Duration,
    pub qmp_timeout: Duration,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreTimings {
    pub total_restore_ms: u64,
    pub disk_clone_ms: u64,
    pub vmstate_load_ms: u64,
    pub blockdev_reopen_ms: u64,
    pub agent_init_ms: u64,
}

pub struct RestoreSnapshotRequest {
    pub vm_id: String,
    pub key: SnapshotKey,
    pub plan: AccelPlan,
    pub qemu_bin: PathBuf,
    pub share_dir: Option<PathBuf>,
    pub instance_dir: PathBuf,
    pub ephemeral: bool,
    pub mem_merge: bool,
    pub base_raw_disk: Option<PathBuf>,
    pub root_disk_instance_dir: Option<PathBuf>,
    pub root_disk_size_bytes: Option<u64>,
    pub root_disk_resize: bool,
    pub tier2_rootfs: Option<Tier2RootfsSpec>,
    pub overlay_strategy: OverlayStrategy,
    pub volumes: Vec<AttachedVolumeSpec>,
    pub bind_mounts: Vec<GuestBindMountSpec>,
    pub fs_servers: HashMap<u32, Arc<HostFsServer>>,
    pub vhost_user_fs: Vec<VhostUserFsDescriptor>,
    pub networks: Vec<NetBackendAttachment>,
    pub opencore_esp: Option<PathBuf>,
    pub rootstock_store_path: Option<PathBuf>,
    pub vsock_cid: Option<u32>,
    pub hostname: Option<String>,
    pub guest_net_config: Option<NetConfig>,
    pub env: Vec<(String, String)>,
    pub mobile_mode: Option<String>,
    pub mobile_serial: Option<String>,
    pub wait_for_agent: bool,
    pub agent_timeout: Duration,
    pub qmp_timeout: Duration,
}

pub struct RestoredVmBundle {
    pub child: Child,
    pub qmp: Arc<QmpClient>,
    pub qmp_endpoint: QmpEndpoint,
    pub agent: Option<Arc<AgentClient>>,
    pub agent_endpoint: AgentSerialEndpoint,
    pub root_disk: Option<DiskAttachment>,
    pub serial_log: PathBuf,
    pub stderr_log: PathBuf,
    pub timings: RestoreTimings,
    pub snapshot_meta: SnapshotMetadata,
    pub(crate) dummy_net_guard: Option<DummyNetStreamGuard>,
    pub(crate) process_job: Option<ProcessJobGuard>,
}

/// Internal classification of snapshot restore failures so [`crate::VmManager::boot_warm`]
/// can distinguish corrupt snapshots (auto-remove + cold fallback) from Tier 2 guest setup
/// failures (preserve micro-VM snapshot + Tier 3 fallback under `TierPolicy::Auto`).
pub(crate) enum RestoreFailure {
    Tier2NotReady { warnings: Vec<String> },
    SnapshotCorrupted(VmmError),
    Other(VmmError),
}

impl RestoreFailure {
    pub(crate) fn into_vmm_error(self) -> VmmError {
        match self {
            Self::Tier2NotReady { warnings } => VmmError::Backend(format!(
                "Tier 2 rootfs setup failed inside micro-VM: {warnings:?}"
            )),
            Self::SnapshotCorrupted(err) | Self::Other(err) => err,
        }
    }
}

/// Cross-platform `SharedRam` CoW snapshot engine (`0444` sparse `ram.bin` + `x-ignore-shared`
/// `vmstate.bin` + 16 pre-attached `null-co` `virtio-blk-pci` slots).
#[derive(Debug, Clone)]
pub struct SnapshotManager {
    snapshots_dir: PathBuf,
    work_dir: PathBuf,
    root_disk_mgr: RootDiskManager,
    key_locks: Arc<StdMutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

impl SnapshotManager {
    pub fn new(
        snapshots_dir: impl Into<PathBuf>,
        work_dir: impl Into<PathBuf>,
        root_disk_mgr: RootDiskManager,
    ) -> VmmResult<Self> {
        let snapshots_dir = snapshots_dir.into();
        let work_dir = work_dir.into();
        fs::create_dir_all(&snapshots_dir)
            .map_err(|e| VmmError::io_path(&snapshots_dir, e))?;
        fs::create_dir_all(&work_dir).map_err(|e| VmmError::io_path(&work_dir, e))?;
        let snapshots_dir = crate::qmp::strip_win32_verbatim_prefix(
            fs::canonicalize(&snapshots_dir).unwrap_or(snapshots_dir),
        );
        let work_dir = crate::qmp::strip_win32_verbatim_prefix(
            fs::canonicalize(&work_dir).unwrap_or(work_dir),
        );
        Ok(Self {
            snapshots_dir,
            work_dir,
            root_disk_mgr,
            key_locks: Arc::new(StdMutex::new(HashMap::new())),
        })
    }

    /// Returns a per-`SnapshotKey` in-process async mutex to serialize concurrent warmups.
    pub(crate) fn lock_for_key(&self, key: &SnapshotKey) -> Arc<tokio::sync::Mutex<()>> {
        let fp = key.fingerprint();
        let mut map = self.key_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(fp)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    pub fn snapshots_dir(&self) -> &Path {
        &self.snapshots_dir
    }

    pub fn snapshot_dir_for(&self, key: &SnapshotKey) -> PathBuf {
        self.snapshots_dir.join(key.dir_name())
    }

    /// Validates and loads an existing snapshot matching `key`.
    pub fn inspect_snapshot(
        &self,
        key: &SnapshotKey,
    ) -> Result<Option<(SnapshotArtifacts, SnapshotMetadata)>, SnapshotError> {
        let dir = self.snapshot_dir_for(key);
        if !dir.exists() {
            return Ok(None);
        }
        let (artifacts, meta) = validate_snapshot_dir(&dir, Some(key))?;
        Ok(Some((artifacts, meta)))
    }

    pub fn list_snapshots(&self) -> Result<Vec<(SnapshotArtifacts, SnapshotMetadata)>, SnapshotError> {
        let mut out = Vec::new();
        if !self.snapshots_dir.exists() {
            return Ok(out);
        }
        for entry in fs::read_dir(&self.snapshots_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            if let Ok(valid) = validate_snapshot_dir(&path, None) {
                out.push(valid);
            }
        }
        out.sort_by_key(|a| a.1.created_at_unix);
        Ok(out)
    }

    pub fn remove_snapshot(&self, key: &SnapshotKey) -> Result<bool, SnapshotError> {
        let dir = self.snapshot_dir_for(key);
        if !dir.exists() {
            return Ok(false);
        }
        unseal_dir_recursive(&dir);
        fs::remove_dir_all(&dir)?;
        Ok(true)
    }

    /// Cold-boots a staging VM with `memory-backend-file,share=on` + 16 pre-attached slots,
    /// quiesces `oskit-agent` (`OP_PREPARE_SNAPSHOT`), pauses vCPUs, switches `slot0` back to
    /// `null-co`, exports `~1-2.5 MiB` `vmstate.bin` (`x-ignore-shared`), punches zero holes in
    /// `ram.bin`, seals `ram.bin` `0444`, and atomically commits `snapshot.meta.json`.
    pub async fn create_warmup_snapshot(
        &self,
        req: WarmupSnapshotRequest,
    ) -> VmmResult<SnapshotMetadata> {
        let key_lock = self.lock_for_key(&req.key);
        let _key_guard = key_lock.lock().await;

        let run_tag = Uuid::new_v4().simple().to_string();
        let stage_snap_dir = self
            .snapshots_dir
            .join(format!(".stage-{}", &run_tag[..12]));
        let stage_run_dir = self.work_dir.join(format!("wu-{}", &run_tag[..12]));
        fs::create_dir_all(&stage_snap_dir)
            .map_err(|e| VmmError::io_path(&stage_snap_dir, e))?;
        fs::create_dir_all(&stage_run_dir)
            .map_err(|e| VmmError::io_path(&stage_run_dir, e))?;

        let res = self
            .capture_warmup_inner(&req, &stage_snap_dir, &stage_run_dir)
            .await;

        cleanup_short_instance_sockets(&stage_run_dir);
        let _ = fs::remove_dir_all(&stage_run_dir);
        if res.is_err() {
            unseal_dir_recursive(&stage_snap_dir);
            let _ = fs::remove_dir_all(&stage_snap_dir);
        }
        res
    }

    async fn capture_warmup_inner(
        &self,
        req: &WarmupSnapshotRequest,
        stage_snap_dir: &Path,
        stage_run_dir: &Path,
    ) -> VmmResult<SnapshotMetadata> {
        let ram_bytes = req.key.memory_mib.saturating_mul(1024 * 1024);
        let staging_artifacts = SnapshotArtifacts::from_dir(stage_snap_dir);
        // On macOS HVF + APFS, `memory-backend-file,share=on` stalls XNU userland under `hv_trap`;
        // use `memory-backend-ram` + 100 GiB/s full `migrate` stream instead (`0.84s` warm restore).
        let full_vmstate = matches!(
            req.plan.host,
            HostPlatform::DarwinArm64 | HostPlatform::DarwinAmd64
        );
        if !full_vmstate {
            create_sparse_raw(&staging_artifacts.ram_bin, ram_bytes)?;
        }

        // Prepare temporary writable warmup root disk if a base image is configured.
        let (warmup_root, root_size_bytes) = if let Some(ref base_raw) = req.base_raw_disk {
            let disk = self.root_disk_mgr.prepare_root_disk(&RootDiskPrepareOpts {
                base_raw: base_raw.clone(),
                instance_dir: stage_run_dir.join("root"),
                target_size_bytes: req.root_disk_size_bytes,
                vcpus: req.key.cpus,
                ephemeral: true,
                strategy: req.overlay_strategy,
            })?;
            let sz = disk.virtual_size_bytes;
            (Some(disk), sz)
        } else {
            let sz = req.root_disk_size_bytes.unwrap_or(64 * 1024 * 1024);
            (None, sz)
        };

        let storage_layout = match warmup_root.clone() {
            Some(disk) => StorageLayout::warmup_slots(disk),
            None => StorageLayout::all_null_slots(root_size_bytes),
        };

        // Stage writable UEFI vars copy when booting via UEFI.
        let (effective_boot, boot_record, staged_vars_path) = prepare_boot_for_run(
            req.plan.effective_guest.arch(),
            &req.boot,
            req.opencore_esp.as_deref(),
            req.share_dir.as_deref(),
            stage_run_dir,
        )?;

        let qmp_ep = allocate_qmp_endpoint(stage_run_dir)?;
        let agent_ep = allocate_agent_serial_endpoint(stage_run_dir)?;
        let (vsock_cid, agent_transport) =
            resolve_effective_agent_channel(&req.plan, None, AgentTransportKind::VirtioSerial);
        let (template_net, _dummy_net_guard) = bind_dummy_net_stream(stage_run_dir)?;
        let serial_log = stage_run_dir.join("serial.log");
        let stderr_log = stage_run_dir.join("stderr.log");

        let args = QemuCommandBuilder::new(req.plan.clone(), req.key.cpus, req.key.memory_mib)
            .memory_mode(if full_vmstate {
                MemoryBackendMode::ColdRam
            } else {
                MemoryBackendMode::WarmupCapture {
                    staging_ram_path: staging_artifacts.ram_bin.clone(),
                }
            })
            .storage(storage_layout)
            .boot(effective_boot)
            .opencore_esp(req.opencore_esp.clone())
            .rootstock_store_path(req.rootstock_store_path.clone())
            .qmp(qmp_ep.clone())
            .agent_serial(agent_ep.clone())
            .agent_transport(agent_transport)
            .vsock_cid(vsock_cid)
            .networks(vec![template_net])
            .serial_console(SerialConsole::File(serial_log.clone()))
            .share_dir(req.share_dir.clone())
            .build()?;

        let (mut child, _process_job) = spawn_qemu_process(&req.qemu_bin, &args, &stderr_log)?;

        let capture_res: VmmResult<()> = async {
            let qmp = connect_qmp_with_child_check(
                &qmp_ep,
                req.qmp_timeout,
                &mut child,
                &stderr_log,
                &serial_log,
            )
            .await?;

            if req.wait_for_agent {
                let agent = connect_agent_with_child_check(
                    &agent_ep,
                    vsock_cid,
                    default_vsock_port_for_guest(req.plan.effective_guest),
                    HashMap::new(),
                    req.agent_timeout,
                    &mut child,
                    &stderr_log,
                    &serial_log,
                )
                .await?;
                let prep = agent.prepare_snapshot().await?;
                debug!(
                    synced = prep.synced,
                    note = ?prep.note,
                    "guest OP_PREPARE_SNAPSHOT completed"
                );
                drop(agent);
                let settle_ms = if req.plan.effective_guest.is_linux_family() {
                    4
                } else {
                    60
                };
                tokio::time::sleep(Duration::from_millis(settle_ms)).await;
            }

            // Pause vCPUs and swap `slot0` back to `slot0-null` so no temporary host paths
            // remain in the saved VMState.
            qmp.stop().await?;
            if warmup_root.is_some() {
                let init_node = slot_init_node_name(0);
                qmp.detach_slot_to_null(0, Some(&init_node)).await?;
            }

            if full_vmstate {
                qmp.set_migration_capabilities(&[("events", true)]).await?;
                qmp.execute(
                    "migrate-set-parameters",
                    Some(serde_json::json!({ "max-bandwidth": 107_374_182_400u64 })),
                )
                .await?;
            } else {
                qmp.set_migration_capabilities(&[("x-ignore-shared", true), ("events", true)])
                    .await?;
            }
            qmp.migrate_to_file_with_timeout(&staging_artifacts.vmstate_bin, req.qmp_timeout)
                .await?;

            let _ = qmp.quit().await;
            Ok(())
        }
        .await;

        let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
        let _ = child.kill().await;
        let _ = child.wait().await;

        if let Some(ref disk) = warmup_root {
            let _ = RootDiskManager::cleanup_instance_disk(disk);
        }

        capture_res?;

        if let Some(vars_src) = staged_vars_path {
            fs::copy(&vars_src, &staging_artifacts.uefi_vars)
                .map_err(|e| VmmError::io_path(&staging_artifacts.uefi_vars, e))?;
            sync_file_data(&staging_artifacts.uefi_vars)?;
        }

        let vmstate_bytes = fs::metadata(&staging_artifacts.vmstate_bin)
            .map_err(|e| VmmError::io_path(&staging_artifacts.vmstate_bin, e))?
            .len();
        if vmstate_bytes == 0 {
            return Err(SnapshotError::Invalid {
                dir: stage_snap_dir.to_path_buf(),
                reason: "vmstate.bin is empty after migrate".to_string(),
            }
            .into());
        }
        let vmstate_path_for_hash = staging_artifacts.vmstate_bin.clone();
        let stage_dir_for_stat = stage_snap_dir.to_path_buf();
        let vmstate_sha256 = tokio::task::spawn_blocking(move || -> VmmResult<String> {
            sync_file_data(&vmstate_path_for_hash)?;
            let sha = compute_file_sha256(&vmstate_path_for_hash)
                .map_err(|e| VmmError::io_path(&vmstate_path_for_hash, e))?;
            record_verified_state_file(&stage_dir_for_stat, &vmstate_path_for_hash, &sha);
            Ok(sha)
        })
        .await
        .map_err(|e| VmmError::Backend(format!("vmstate sha256 task failed: {e}")))??;

        let (ram_allocated_bytes, ram_punched_zero_bytes) = if full_vmstate {
            (0, 0)
        } else {
            // Punch zero holes in `ram.bin`, flush to disk, and seal read-only (`0444`).
            let ram_path_for_punch = staging_artifacts.ram_bin.clone();
            let punch_stats = tokio::task::spawn_blocking(move || -> VmmResult<_> {
                let stats = punch_zero_holes(&ram_path_for_punch)?;
                sync_file_data(&ram_path_for_punch)?;
                seal_readonly_base(&ram_path_for_punch)?;
                let alloc = allocated_bytes(&ram_path_for_punch).unwrap_or(stats.logical_bytes);
                Ok((stats, alloc))
            })
            .await
            .map_err(|e| VmmError::Backend(format!("punch_zero_holes task failed: {e}")))??;
            (punch_stats.1, punch_stats.0.punched_bytes)
        };

        let meta = SnapshotMetadata {
            fingerprint: req.key.fingerprint(),
            key: req.key.clone(),
            host_platform: req.plan.host,
            accel_backend: req.plan.backend.label().to_string(),
            root_disk_size_bytes: root_size_bytes,
            ram_bytes,
            ram_allocated_bytes,
            ram_punched_zero_bytes,
            vmstate_bytes,
            boot_record,
            full_vmstate,
            created_at_unix: now_unix_secs(),
            format_version: SNAPSHOT_FORMAT_VERSION,
            vmstate_sha256: Some(vmstate_sha256),
            vmstate_size: Some(vmstate_bytes),
        };

        write_synced_metadata(&staging_artifacts.meta_json, &meta)?;
        sync_dir_best_effort(stage_snap_dir);

        let final_dir = self.snapshot_dir_for(&req.key);
        atomic_replace_snapshot_dir(stage_snap_dir, &final_dir)?;

        info!(
            dir = %final_dir.display(),
            vmstate_kib = vmstate_bytes / 1024,
            ram_mib = req.key.memory_mib,
            punched_mib = meta.ram_punched_zero_bytes / (1024 * 1024),
            "created SharedRam CoW snapshot (0444 ram.bin + x-ignore-shared vmstate.bin)"
        );
        Ok(meta)
    }

    /// Restores a running VM in milliseconds from a `0444` `ram.bin` (`MAP_PRIVATE` CoW) +
    /// `vmstate.bin`, hot-swaps the instance writable root disk (`slot0`) and L2 Named Block
    /// Volumes (`slot1..15`) via QMP `blockdev-reopen` while paused, resumes vCPUs, and
    /// immediately dispatches `OP_INIT_INSTANCE`.
    pub async fn restore_from_snapshot(
        &self,
        req: RestoreSnapshotRequest,
    ) -> VmmResult<RestoredVmBundle> {
        self.restore_from_snapshot_detailed(req)
            .await
            .map_err(RestoreFailure::into_vmm_error)
    }

    pub(crate) async fn restore_from_snapshot_detailed(
        &self,
        req: RestoreSnapshotRequest,
    ) -> Result<RestoredVmBundle, RestoreFailure> {
        let max_vols = PREATTACHED_SLOT_COUNT - 1;
        if req.volumes.len() > max_vols {
            return Err(RestoreFailure::Other(
                SnapshotError::TooManyVolumes {
                    count: req.volumes.len(),
                    max: max_vols,
                }
                .into(),
            ));
        }

        let t_total = Instant::now();
        let mgr_for_inspect = self.clone();
        let key_for_inspect = req.key.clone();
        let inspect_res = tokio::task::spawn_blocking(move || {
            mgr_for_inspect.inspect_snapshot(&key_for_inspect)
        })
        .await
        .map_err(|e| {
            RestoreFailure::Other(VmmError::Backend(format!(
                "snapshot inspect task failed: {e}"
            )))
        })?;
        let (artifacts, meta) = match inspect_res {
            Ok(Some(pair)) => pair,
            Ok(None) => {
                return Err(RestoreFailure::Other(
                    SnapshotError::NotFound {
                        fingerprint: req.key.fingerprint(),
                    }
                    .into(),
                ));
            }
            Err(err @ SnapshotError::Invalid { .. }) => {
                return Err(RestoreFailure::SnapshotCorrupted(err.into()));
            }
            Err(err) => return Err(RestoreFailure::Other(err.into())),
        };

        fs::create_dir_all(&req.instance_dir)
            .map_err(|e| RestoreFailure::Other(VmmError::io_path(&req.instance_dir, e)))?;

        // Step 1: 0ms Reflink (or 256K qcow2) clone of instance writable root disk.
        let t_clone = Instant::now();
        let root_disk_dir = req
            .root_disk_instance_dir
            .as_ref()
            .unwrap_or(&req.instance_dir);
        let root_disk = if let Some(ref base_raw) = req.base_raw_disk {
            let target_sz = req
                .root_disk_size_bytes
                .unwrap_or(meta.root_disk_size_bytes);
            let mut attachment = self
                .root_disk_mgr
                .prepare_root_disk(&RootDiskPrepareOpts {
                    base_raw: base_raw.clone(),
                    instance_dir: root_disk_dir.clone(),
                    target_size_bytes: Some(target_sz),
                    vcpus: req.key.cpus,
                    ephemeral: req.ephemeral,
                    strategy: req.overlay_strategy,
                })
                .map_err(|e| RestoreFailure::Other(VmmError::Store(e)))?;
            attachment.serial = ROOT_DISK_SERIAL.to_string();
            Some(attachment)
        } else {
            None
        };
        let disk_clone_ms = t_clone.elapsed().as_millis() as u64;

        let rollback_restore_artifacts = |disk: Option<&DiskAttachment>| {
            cleanup_short_instance_sockets(&req.instance_dir);
            for tmp in [
                "qmp.sock",
                "agent.sock",
                UEFI_VARS_FILENAME,
                "vmapple_aux.img",
                "net0-dummy.sock",
            ] {
                let _ = fs::remove_file(req.instance_dir.join(tmp));
            }
            if req.ephemeral
                && let Some(d) = disk
            {
                let _ = RootDiskManager::cleanup_instance_disk(d);
            }
        };

        let (boot, recorded_oc_esp) = match reconstruct_boot_for_restore(
            meta.key.guest_platform.arch(),
            &meta.boot_record,
            &artifacts,
            req.share_dir.as_deref(),
            &req.instance_dir,
        ) {
            Ok(ok) => ok,
            Err(err) => {
                rollback_restore_artifacts(root_disk.as_ref());
                return Err(RestoreFailure::Other(err));
            }
        };
        let effective_oc_esp = req.opencore_esp.clone().or(recorded_oc_esp);
        let qmp_ep = match allocate_qmp_endpoint(&req.instance_dir) {
            Ok(ep) => ep,
            Err(err) => {
                rollback_restore_artifacts(root_disk.as_ref());
                return Err(RestoreFailure::Other(err));
            }
        };
        let agent_ep = match allocate_agent_serial_endpoint(&req.instance_dir) {
            Ok(ep) => ep,
            Err(err) => {
                rollback_restore_artifacts(root_disk.as_ref());
                return Err(RestoreFailure::Other(err));
            }
        };
        let (vsock_cid, agent_transport) = resolve_effective_agent_channel(
            &req.plan,
            req.vsock_cid,
            AgentTransportKind::VirtioSerial,
        );
        let serial_log = req.instance_dir.join("serial.log");
        let stderr_log = req.instance_dir.join("stderr.log");

        // Ensure PCI NIC topology matches the baked template NIC (`SNAPSHOT_TEMPLATE_NIC_MAC`, MTU 9000).
        // Keep `dummy_net_guard` alive inside `RestoredVmBundle` / `RunningVm` for the lifetime of the VM.
        let (restore_networks, dummy_net_guard) =
            match normalize_template_networks(&req.networks, &req.instance_dir) {
                Ok(pair) => pair,
                Err(err) => {
                    rollback_restore_artifacts(root_disk.as_ref());
                    return Err(RestoreFailure::Other(err));
                }
            };

        // Step 2: Launch QEMU with `share=off,readonly=on,rom=off` (or `memory-backend-ram` for `full_vmstate`) + `-S -incoming defer`.
        let args = match QemuCommandBuilder::new(req.plan.clone(), req.key.cpus, req.key.memory_mib)
            .memory_mode(MemoryBackendMode::WarmRestore {
                readonly_ram_path: if meta.full_vmstate {
                    PathBuf::new()
                } else {
                    artifacts.ram_bin.clone()
                },
                incoming: IncomingSource::Defer,
            })
            .mem_merge(req.mem_merge)
            .storage(StorageLayout::all_null_slots(meta.root_disk_size_bytes))
            .boot(boot)
            .opencore_esp(effective_oc_esp)
            .rootstock_store_path(req.rootstock_store_path.clone())
            .qmp(qmp_ep.clone())
            .agent_serial(agent_ep.clone())
            .agent_transport(agent_transport)
            .vsock_cid(vsock_cid)
            .networks(restore_networks)
            .vhost_user_fs(req.vhost_user_fs.clone())
            .serial_console(SerialConsole::File(serial_log.clone()))
            .share_dir(req.share_dir.clone())
            .build()
        {
            Ok(a) => a,
            Err(err) => {
                drop(dummy_net_guard);
                rollback_restore_artifacts(root_disk.as_ref());
                return Err(RestoreFailure::Other(err));
            }
        };

        let (mut child, process_job) = match spawn_qemu_process(&req.qemu_bin, &args, &stderr_log) {
            Ok(pair) => pair,
            Err(err) => {
                drop(dummy_net_guard);
                rollback_restore_artifacts(root_disk.as_ref());
                return Err(RestoreFailure::Other(err));
            }
        };

        struct RestorePhaseOutput {
            qmp: Arc<QmpClient>,
            agent: Option<Arc<AgentClient>>,
            vmstate_load_ms: u64,
            blockdev_reopen_ms: u64,
            agent_init_ms: u64,
        }

        let restore_inner: Result<RestorePhaseOutput, RestoreFailure> =
            async {
                // Step 3: Load ~2.5 MiB VMState with `x-ignore-shared`.
                let t_load = Instant::now();
                let qmp = Arc::new(
                    connect_qmp_with_child_check(
                        &qmp_ep,
                        req.qmp_timeout,
                        &mut child,
                        &stderr_log,
                        &serial_log,
                    )
                    .await
                    .map_err(RestoreFailure::SnapshotCorrupted)?,
                );
                if meta.full_vmstate {
                    qmp.set_migration_capabilities(&[("events", true)])
                        .await
                        .map_err(|e| RestoreFailure::SnapshotCorrupted(e.into()))?;
                } else {
                    qmp.set_migration_capabilities(&[("x-ignore-shared", true), ("events", true)])
                        .await
                        .map_err(|e| RestoreFailure::SnapshotCorrupted(e.into()))?;
                }
                qmp.migrate_incoming_file_with_timeout(&artifacts.vmstate_bin, req.qmp_timeout)
                    .await
                    .map_err(|e| RestoreFailure::SnapshotCorrupted(e.into()))?;
                let vmstate_load_ms = t_load.elapsed().as_millis() as u64;

                // Step 4: While vCPUs remain paused (`-S`), hot-swap `slot0` root disk and
                // `slot1..=N` L2 Named Block Volumes via `blockdev-reopen`, pre-attach host
                // virtio-serial socket so `host_connected` is already true on wake, then `cont`!
                let t_reopen = Instant::now();
                if let Some(ref root) = root_disk {
                    qmp.attach_disk_to_slot(0, root, "inst-root")
                        .await
                        .map_err(|e| RestoreFailure::Other(e.into()))?;
                }
                for (idx, vol) in req.volumes.iter().enumerate() {
                    let slot_idx = idx + 1;
                    let node_name = format!("inst-vol{idx}");
                    qmp.attach_disk_to_slot(slot_idx, &vol.attachment, &node_name)
                        .await
                        .map_err(|e| RestoreFailure::Other(e.into()))?;
                }
                let blockdev_reopen_ms = t_reopen.elapsed().as_millis() as u64;

                #[cfg(unix)]
                let preconnected_unix = if req.wait_for_agent && vsock_cid.is_none() {
                    if let AgentSerialEndpoint::UnixSocket(ref path) = agent_ep {
                        tokio::net::UnixStream::connect(path).await.ok()
                    } else {
                        None
                    }
                } else {
                    None
                };
                let preconnected_tcp = if req.wait_for_agent && vsock_cid.is_none() {
                    if let AgentSerialEndpoint::Tcp(addr) = agent_ep {
                        let s = tokio::net::TcpStream::connect(addr).await.ok();
                        if let Some(ref tcp) = s {
                            let _ = tcp.set_nodelay(true);
                        }
                        s
                    } else {
                        None
                    }
                } else {
                    None
                };

                qmp.cont()
                    .await
                    .map_err(|e| RestoreFailure::SnapshotCorrupted(e.into()))?;

                let is_tier2 = req.tier2_rootfs.is_some();
                let resize_slot = root_resize_target_slot(is_tier2);
                if req.root_disk_resize && resize_slot == 0
                    && let Some(ref root) = root_disk
                    && root.virtual_size_bytes > 0
                {
                    let _ = qmp.notify_slot_resize(0, root.virtual_size_bytes).await;
                }
                for (idx, vol) in req.volumes.iter().enumerate() {
                    let slot_idx = idx + 1;
                    if vol.attachment.virtual_size_bytes > 0 {
                        let _ = qmp
                            .notify_slot_resize(slot_idx, vol.attachment.virtual_size_bytes)
                            .await;
                    }
                }

                // Step 5: Immediate `OP_INIT_INSTANCE` (fresh 32B entropy, hostname, net, L2 mounts, clock).
                let t_agent = Instant::now();
                let agent = if req.wait_for_agent {
                    #[cfg(unix)]
                    let client = if let Some(stream) = preconnected_unix {
                        let (rd, wr) = stream.into_split();
                        Arc::new(
                            AgentClient::from_io(
                                rd,
                                wr,
                                req.fs_servers.clone(),
                                req.agent_timeout,
                            )
                            .await
                            .map_err(|e| RestoreFailure::SnapshotCorrupted(e.into()))?,
                        )
                    } else if let Some(stream) = preconnected_tcp {
                        let (rd, wr) = stream.into_split();
                        Arc::new(
                            AgentClient::from_io(
                                rd,
                                wr,
                                req.fs_servers.clone(),
                                req.agent_timeout,
                            )
                            .await
                            .map_err(|e| RestoreFailure::SnapshotCorrupted(e.into()))?,
                        )
                    } else {
                        Arc::new(
                            connect_agent_with_child_check(
                                &agent_ep,
                                vsock_cid,
                                default_vsock_port_for_guest(req.plan.effective_guest),
                                req.fs_servers.clone(),
                                req.agent_timeout,
                                &mut child,
                                &stderr_log,
                                &serial_log,
                            )
                            .await
                            .map_err(RestoreFailure::SnapshotCorrupted)?,
                        )
                    };
                    #[cfg(not(unix))]
                    let client = if let Some(stream) = preconnected_tcp {
                        let (rd, wr) = stream.into_split();
                        Arc::new(
                            AgentClient::from_io(
                                rd,
                                wr,
                                req.fs_servers.clone(),
                                req.agent_timeout,
                            )
                            .await
                            .map_err(|e| RestoreFailure::SnapshotCorrupted(e.into()))?,
                        )
                    } else {
                        Arc::new(
                            connect_agent_with_child_check(
                                &agent_ep,
                                vsock_cid,
                                default_vsock_port_for_guest(req.plan.effective_guest),
                                req.fs_servers.clone(),
                                req.agent_timeout,
                                &mut child,
                                &stderr_log,
                                &serial_log,
                            )
                            .await
                            .map_err(RestoreFailure::SnapshotCorrupted)?,
                        )
                    };

                    let mut mounts = Vec::new();
                    for (idx, vol) in req.volumes.iter().enumerate() {
                        if let Some(mut m) = vol.mount.clone() {
                            if m.serial.is_none() {
                                m.serial = Some(slot_serial(idx + 1));
                            }
                            mounts.push(m);
                        }
                    }

                    let effective_resize = if is_tier2 {
                        req.root_disk_resize
                    } else {
                        req.root_disk_resize
                            || (meta.root_disk_size_bytes > 0
                                && req
                                    .root_disk_size_bytes
                                    .is_some_and(|sz| sz > meta.root_disk_size_bytes))
                    };
                    let init_req = InitInstanceRequest {
                        entropy_seed: generate_entropy_seed(),
                        hostname: req.hostname.clone().or_else(|| Some(req.vm_id.clone())),
                        network: req.guest_net_config.clone(),
                        mounts,
                        bind_mounts: req.bind_mounts.clone(),
                        env: req.env.clone(),
                        unix_time_ns: Some(now_unix_nanos()),
                        root_disk_resize: effective_resize,
                        tier2_rootfs: req.tier2_rootfs.clone(),
                        mobile_mode: req.mobile_mode.clone(),
                        mobile_serial: req.mobile_serial.clone(),
                    };
                    let init_resp = client
                        .init_instance(&init_req)
                        .await
                        .map_err(|e| RestoreFailure::Other(e.into()))?;
                    if !init_resp.warnings.is_empty() {
                        warn!(vm_id = %req.vm_id, warnings = ?init_resp.warnings, "OP_INIT_INSTANCE warnings");
                    }
                    if req.tier2_rootfs.is_some() && !init_resp.tier2_ready {
                        return Err(RestoreFailure::Tier2NotReady {
                            warnings: init_resp.warnings,
                        });
                    }
                    Some(client)
                } else {
                    None
                };
                let agent_init_ms = t_agent.elapsed().as_millis() as u64;

                Ok(RestorePhaseOutput {
                    qmp,
                    agent,
                    vmstate_load_ms,
                    blockdev_reopen_ms,
                    agent_init_ms,
                })
            }
            .await;

        let phase = match restore_inner {
            Ok(ok) => ok,
            Err(err) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                drop(process_job);
                drop(dummy_net_guard);
                rollback_restore_artifacts(root_disk.as_ref());
                return Err(err);
            }
        };

        let timings = RestoreTimings {
            total_restore_ms: t_total.elapsed().as_millis() as u64,
            disk_clone_ms,
            vmstate_load_ms: phase.vmstate_load_ms,
            blockdev_reopen_ms: phase.blockdev_reopen_ms,
            agent_init_ms: phase.agent_init_ms,
        };

        info!(
            vm_id = %req.vm_id,
            restore_ms = timings.total_restore_ms,
            vmstate_ms = timings.vmstate_load_ms,
            reopen_ms = timings.blockdev_reopen_ms,
            init_ms = timings.agent_init_ms,
            "restored VM from SharedRam CoW snapshot"
        );

        Ok(RestoredVmBundle {
            child,
            qmp: phase.qmp,
            qmp_endpoint: qmp_ep,
            agent: phase.agent,
            agent_endpoint: agent_ep,
            root_disk,
            serial_log,
            stderr_log,
            timings,
            snapshot_meta: meta,
            dummy_net_guard,
            process_job,
        })
    }
}

pub fn validate_snapshot_dir(
    dir: &Path,
    expected_key: Option<&SnapshotKey>,
) -> Result<(SnapshotArtifacts, SnapshotMetadata), SnapshotError> {
    validate_snapshot_dir_with_mode(dir, expected_key, false)
}

/// Validates a snapshot directory and unconditionally verifies the full SHA-256 digest of
/// `vmstate.bin` / `vzstate.vzvmsave` (bypassing the fast metadata + sample cache).
pub fn validate_snapshot_dir_full(
    dir: &Path,
    expected_key: Option<&SnapshotKey>,
) -> Result<(SnapshotArtifacts, SnapshotMetadata), SnapshotError> {
    validate_snapshot_dir_with_mode(dir, expected_key, true)
}

fn validate_snapshot_dir_with_mode(
    dir: &Path,
    expected_key: Option<&SnapshotKey>,
    force_full_sha256: bool,
) -> Result<(SnapshotArtifacts, SnapshotMetadata), SnapshotError> {
    let artifacts = SnapshotArtifacts::from_dir(dir);
    let raw_meta = fs::read(&artifacts.meta_json).map_err(|e| SnapshotError::Invalid {
        dir: dir.to_path_buf(),
        reason: format!("missing {SNAPSHOT_META_FILENAME}: {e}"),
    })?;
    let meta: SnapshotMetadata =
        serde_json::from_slice(&raw_meta).map_err(|e| SnapshotError::Invalid {
            dir: dir.to_path_buf(),
            reason: format!("malformed {SNAPSHOT_META_FILENAME}: {e}"),
        })?;

    if meta.format_version > SNAPSHOT_FORMAT_VERSION {
        return Err(SnapshotError::Invalid {
            dir: dir.to_path_buf(),
            reason: format!(
                "unsupported snapshot format_version {} (max supported {SNAPSHOT_FORMAT_VERSION})",
                meta.format_version
            ),
        });
    }

    if let Some(expected) = expected_key
        && (&meta.key != expected || meta.fingerprint != expected.fingerprint())
    {
        return Err(SnapshotError::Invalid {
            dir: dir.to_path_buf(),
            reason: "snapshot key or fingerprint mismatch".to_string(),
        });
    }

    let vzstate_path = artifacts.vzstate_bin();
    let is_apple_vz = meta.accel_backend == "apple-vz"
        || (!artifacts.vmstate_bin.is_file() && vzstate_path.is_file());

    if is_apple_vz {
        let vz_meta = fs::metadata(&vzstate_path).map_err(|e| SnapshotError::Invalid {
            dir: dir.to_path_buf(),
            reason: format!("missing {VZSTATE_BIN_FILENAME}: {e}"),
        })?;
        if !vz_meta.is_file() || vz_meta.len() == 0 {
            return Err(SnapshotError::Invalid {
                dir: dir.to_path_buf(),
                reason: format!("{VZSTATE_BIN_FILENAME} is empty"),
            });
        }
        verify_state_file_integrity(dir, &vzstate_path, &vz_meta, &meta, force_full_sha256)?;
        return Ok((artifacts, meta));
    }

    let vmstate_meta =
        fs::metadata(&artifacts.vmstate_bin).map_err(|e| SnapshotError::Invalid {
            dir: dir.to_path_buf(),
            reason: format!("missing {VMSTATE_BIN_FILENAME}: {e}"),
        })?;
    if !vmstate_meta.is_file() || vmstate_meta.len() == 0 {
        return Err(SnapshotError::Invalid {
            dir: dir.to_path_buf(),
            reason: format!("{VMSTATE_BIN_FILENAME} is empty"),
        });
    }
    verify_state_file_integrity(
        dir,
        &artifacts.vmstate_bin,
        &vmstate_meta,
        &meta,
        force_full_sha256,
    )?;

    match &meta.boot_record {
        SnapshotBootRecord::Uefi { has_vars: true, .. }
        | SnapshotBootRecord::Vmapple { has_aux: true, .. } => {
            let vars_meta =
                fs::metadata(&artifacts.uefi_vars).map_err(|e| SnapshotError::Invalid {
                    dir: dir.to_path_buf(),
                    reason: format!("missing required {UEFI_VARS_FILENAME}: {e}"),
                })?;
            if !vars_meta.is_file() || vars_meta.len() == 0 {
                return Err(SnapshotError::Invalid {
                    dir: dir.to_path_buf(),
                    reason: format!("{UEFI_VARS_FILENAME} is empty"),
                });
            }
        }
        _ => {}
    }

    if !meta.full_vmstate {
        let ram_meta = fs::metadata(&artifacts.ram_bin).map_err(|e| SnapshotError::Invalid {
            dir: dir.to_path_buf(),
            reason: format!("missing {RAM_BIN_FILENAME}: {e}"),
        })?;
        let expected_ram_bytes = meta.key.memory_mib.saturating_mul(1024 * 1024);
        if !ram_meta.is_file() || ram_meta.len() != expected_ram_bytes {
            return Err(SnapshotError::Invalid {
                dir: dir.to_path_buf(),
                reason: format!(
                    "{RAM_BIN_FILENAME} size mismatch (actual={}, expected={expected_ram_bytes})",
                    ram_meta.len()
                ),
            });
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = ram_meta.permissions().mode() & 0o777;
            if (mode & 0o222) != 0 {
                return Err(SnapshotError::Invalid {
                    dir: dir.to_path_buf(),
                    reason: format!(
                        "{RAM_BIN_FILENAME} has writable permissions {mode:04o} (expected 0444)"
                    ),
                });
            }
        }
        #[cfg(not(unix))]
        {
            if !ram_meta.permissions().readonly() {
                return Err(SnapshotError::Invalid {
                    dir: dir.to_path_buf(),
                    reason: format!("{RAM_BIN_FILENAME} is writable (expected read-only)"),
                });
            }
        }
    }

    Ok((artifacts, meta))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FileStatSnapshot {
    len: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    #[serde(default)]
    ctime_secs: Option<i64>,
    #[serde(default)]
    ctime_nanos: Option<u32>,
    #[serde(default)]
    dev: Option<u64>,
    #[serde(default)]
    ino: Option<u64>,
}

impl FileStatSnapshot {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                len: meta.len(),
                mtime_secs: meta.mtime(),
                mtime_nanos: meta.mtime_nsec().clamp(0, 999_999_999) as u32,
                ctime_secs: Some(meta.ctime()),
                ctime_nanos: Some(meta.ctime_nsec().clamp(0, 999_999_999) as u32),
                dev: Some(meta.dev()),
                ino: Some(meta.ino()),
            }
        }
        #[cfg(not(unix))]
        {
            let (mtime_secs, mtime_nanos) = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
                .unwrap_or((0, 0));
            Self {
                len: meta.len(),
                mtime_secs,
                mtime_nanos,
                ctime_secs: None,
                ctime_nanos: None,
                dev: None,
                ino: None,
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VerifiedStateRecord {
    sha256: String,
    stat: FileStatSnapshot,
    sample_sha256: String,
}

fn verified_state_cache() -> &'static StdMutex<HashMap<PathBuf, VerifiedStateRecord>> {
    static CACHE: OnceLock<StdMutex<HashMap<PathBuf, VerifiedStateRecord>>> = OnceLock::new();
    CACHE.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn force_full_snapshot_sha256_env() -> bool {
    std::env::var("OSKIT_VERIFY_SNAPSHOT_SHA256")
        .ok()
        .is_some_and(|v| {
            let trimmed = v.trim();
            trimmed == "1"
                || trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("yes")
        })
}

fn cache_key_for_state_path(state_path: &Path) -> PathBuf {
    fs::canonicalize(state_path).unwrap_or_else(|_| state_path.to_path_buf())
}

fn compute_state_sample_sha256(path: &Path, len: u64) -> std::io::Result<String> {
    use std::io::{Seek, SeekFrom};
    const SAMPLE_CHUNK: u64 = 4096;

    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    hasher.update(b"oskit-vmstate-sample-v1\0");
    hasher.update(len.to_le_bytes());

    if len <= SAMPLE_CHUNK * 3 {
        let mut buf = vec![0u8; len as usize];
        file.read_exact(&mut buf)?;
        hasher.update(&buf);
    } else {
        let mut buf = [0u8; SAMPLE_CHUNK as usize];
        let offsets = [0u64, (len - SAMPLE_CHUNK) / 2, len - SAMPLE_CHUNK];
        for off in offsets {
            file.seek(SeekFrom::Start(off))?;
            file.read_exact(&mut buf)?;
            hasher.update(buf);
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

fn write_verified_state_sidecar_best_effort(dir: &Path, record: &VerifiedStateRecord) {
    let Ok(bytes) = serde_json::to_vec(record) else {
        return;
    };
    let dst = dir.join(VMSTATE_STAT_FILENAME);
    let tmp = dir.join(format!(
        ".vmstate.stat.{}.tmp",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    if fs::write(&tmp, &bytes).is_ok() {
        if fs::rename(&tmp, &dst).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

fn read_verified_state_sidecar(dir: &Path) -> Option<VerifiedStateRecord> {
    let raw = fs::read(dir.join(VMSTATE_STAT_FILENAME)).ok()?;
    serde_json::from_slice(&raw).ok()
}

pub(crate) fn record_verified_state_file(dir: &Path, state_path: &Path, sha256: &str) {
    let Ok(meta) = fs::metadata(state_path) else {
        return;
    };
    let stat = FileStatSnapshot::from_metadata(&meta);
    let Ok(sample_sha256) = compute_state_sample_sha256(state_path, stat.len) else {
        return;
    };
    let record = VerifiedStateRecord {
        sha256: sha256.to_string(),
        stat,
        sample_sha256,
    };
    write_verified_state_sidecar_best_effort(dir, &record);
    let key = cache_key_for_state_path(state_path);
    if let Ok(mut guard) = verified_state_cache().lock() {
        if guard.len() > 512 {
            guard.clear();
        }
        guard.insert(key, record);
    }
}

fn verify_state_file_integrity(
    dir: &Path,
    state_path: &Path,
    state_meta: &fs::Metadata,
    meta: &SnapshotMetadata,
    force_full_sha256: bool,
) -> Result<(), SnapshotError> {
    let actual_len = state_meta.len();
    if meta.vmstate_bytes > 0 && actual_len != meta.vmstate_bytes {
        return Err(SnapshotError::Invalid {
            dir: dir.to_path_buf(),
            reason: format!(
                "{} size mismatch (actual={actual_len}, metadata.vmstate_bytes={})",
                state_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("vmstate"),
                meta.vmstate_bytes
            ),
        });
    }
    if let Some(expected_size) = meta.vmstate_size
        && actual_len != expected_size
    {
        return Err(SnapshotError::Invalid {
            dir: dir.to_path_buf(),
            reason: format!(
                "{} size mismatch (actual={actual_len}, expected={expected_size})",
                state_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("vmstate"),
            ),
        });
    }
    if let Some(ref expected_sha) = meta.vmstate_sha256 {
        let current_stat = FileStatSnapshot::from_metadata(state_meta);
        let cache_key = cache_key_for_state_path(state_path);

        if !force_full_sha256 && !force_full_snapshot_sha256_env() {
            let mem_hit = verified_state_cache()
                .lock()
                .ok()
                .and_then(|g| g.get(&cache_key).cloned());
            let mut from_sidecar = false;
            let candidate = match mem_hit {
                Some(rec) if rec.sha256.eq_ignore_ascii_case(expected_sha)
                    && rec.stat == current_stat =>
                {
                    Some(rec)
                }
                _ => {
                    from_sidecar = true;
                    read_verified_state_sidecar(dir).filter(|rec| {
                        rec.sha256.eq_ignore_ascii_case(expected_sha)
                            && rec.stat == current_stat
                    })
                }
            };
            if let Some(rec) = candidate
                && let Ok(sample) = compute_state_sample_sha256(state_path, actual_len)
                && sample.eq_ignore_ascii_case(&rec.sample_sha256)
            {
                if from_sidecar
                    && let Ok(mut guard) = verified_state_cache().lock()
                {
                    if guard.len() > 512 {
                        guard.clear();
                    }
                    guard.insert(cache_key, rec);
                }
                return Ok(());
            }
        }

        let actual_sha = compute_file_sha256(state_path).map_err(|e| SnapshotError::Invalid {
            dir: dir.to_path_buf(),
            reason: format!("failed hashing {}: {e}", state_path.display()),
        })?;
        if !actual_sha.eq_ignore_ascii_case(expected_sha) {
            if let Ok(mut guard) = verified_state_cache().lock() {
                guard.remove(&cache_key);
            }
            return Err(SnapshotError::Invalid {
                dir: dir.to_path_buf(),
                reason: format!(
                    "vmstate SHA-256 mismatch (actual={actual_sha}, expected={expected_sha})"
                ),
            });
        }
        if let Ok(sample_sha256) = compute_state_sample_sha256(state_path, actual_len) {
            let rec = VerifiedStateRecord {
                sha256: actual_sha,
                stat: current_stat,
                sample_sha256,
            };
            write_verified_state_sidecar_best_effort(dir, &rec);
            if let Ok(mut guard) = verified_state_cache().lock() {
                if guard.len() > 512 {
                    guard.clear();
                }
                guard.insert(cache_key, rec);
            }
        }
    }
    Ok(())
}

pub(crate) fn compute_file_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 512 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub(crate) fn sync_file_data(path: &Path) -> VmmResult<()> {
    #[cfg(windows)]
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| VmmError::io_path(path, e))?;
    #[cfg(not(windows))]
    let file = File::open(path).map_err(|e| VmmError::io_path(path, e))?;
    file.sync_all().map_err(|e| VmmError::io_path(path, e))
}

pub(crate) fn sync_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

pub(crate) fn write_synced_metadata(meta_path: &Path, meta: &SnapshotMetadata) -> VmmResult<()> {
    let meta_bytes = serde_json::to_vec_pretty(meta).map_err(SnapshotError::Json)?;
    let parent = meta_path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_meta = parent.join(format!(
        ".snapshot.meta.{}.tmp",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    {
        let mut f = File::create(&tmp_meta).map_err(|e| VmmError::io_path(&tmp_meta, e))?;
        f.write_all(&meta_bytes)
            .map_err(|e| VmmError::io_path(&tmp_meta, e))?;
        f.sync_all().map_err(|e| VmmError::io_path(&tmp_meta, e))?;
    }
    fs::rename(&tmp_meta, meta_path).map_err(|e| VmmError::io_path(meta_path, e))?;
    Ok(())
}

/// Atomically replaces `final_dir` with `stage_dir` by moving any existing `final_dir`
/// aside into a hidden `.old.<ts>` directory first, eliminating the remove-then-rename
/// window and preventing read-only file conflicts with concurrent warm restores.
pub(crate) fn atomic_replace_snapshot_dir(stage_dir: &Path, final_dir: &Path) -> VmmResult<()> {
    let parent = final_dir.parent().unwrap_or_else(|| Path::new("."));
    let dir_name = final_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("snap");

    if final_dir.exists() {
        let old_dir = parent.join(format!(
            ".old-{dir_name}-{}-{}",
            now_unix_nanos(),
            &Uuid::new_v4().simple().to_string()[..6]
        ));
        fs::rename(final_dir, &old_dir).map_err(|e| VmmError::io_path(&old_dir, e))?;
        if let Err(err) = fs::rename(stage_dir, final_dir) {
            let _ = fs::rename(&old_dir, final_dir);
            return Err(VmmError::io_path(final_dir, err));
        }
        sync_dir_best_effort(parent);
        unseal_dir_recursive(&old_dir);
        if let Err(e) = fs::remove_dir_all(&old_dir) {
            debug!(
                old_dir = %old_dir.display(),
                error = %e,
                "deferred cleanup of replaced snapshot directory (may still be mapped by active VM)"
            );
        }
    } else {
        fs::rename(stage_dir, final_dir).map_err(|e| VmmError::io_path(final_dir, e))?;
        sync_dir_best_effort(parent);
    }
    Ok(())
}

#[cfg(unix)]
fn resolve_short_unix_socket_path(
    run_dir: &Path,
    direct_name: &str,
    short_suffix: &str,
) -> Option<PathBuf> {
    let canon = fs::canonicalize(run_dir).unwrap_or_else(|_| run_dir.to_path_buf());
    let direct = canon.join(direct_name);
    if direct.as_os_str().len() < 100 {
        return Some(direct);
    }
    let base_parent = canon
        .parent()
        .and_then(|p| p.parent())
        .or_else(|| canon.parent())
        .unwrap_or(&canon);
    let short_dir = base_parent.join("s");
    let mut hasher = Sha256::new();
    hasher.update(canon.as_os_str().as_encoded_bytes());
    let hash = hex::encode(hasher.finalize());
    let candidate = short_dir.join(format!("{}-{short_suffix}", &hash[..16]));
    if candidate.as_os_str().len() < 100 && fs::create_dir_all(&short_dir).is_ok() {
        return Some(candidate);
    }
    None
}

pub(crate) fn cleanup_short_instance_sockets(run_dir: &Path) {
    #[cfg(unix)]
    {
        let canon = fs::canonicalize(run_dir).unwrap_or_else(|_| run_dir.to_path_buf());
        let base_parent = canon
            .parent()
            .and_then(|p| p.parent())
            .or_else(|| canon.parent())
            .unwrap_or(&canon);
        let short_dir = base_parent.join("s");
        if short_dir.is_dir() {
            let mut hasher = Sha256::new();
            hasher.update(canon.as_os_str().as_encoded_bytes());
            let hash = hex::encode(hasher.finalize());
            for suffix in ["q.s", "a.s"] {
                let _ = fs::remove_file(short_dir.join(format!("{}-{suffix}", &hash[..16])));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = run_dir;
}

fn allocate_ephemeral_tcp_addr() -> std::io::Result<SocketAddr> {
    static RECENT_PORTS: OnceLock<StdMutex<HashMap<u16, Instant>>> = OnceLock::new();
    let table = RECENT_PORTS.get_or_init(|| StdMutex::new(HashMap::new()));
    let now = Instant::now();
    let hold = Duration::from_secs(5);

    let mut held_listeners = Vec::new();
    for _ in 0..8 {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let addr = listener.local_addr()?;
        let mut guard = table.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, ts| now.saturating_duration_since(*ts) < hold);
        if let std::collections::hash_map::Entry::Vacant(slot) = guard.entry(addr.port()) {
            slot.insert(now);
            return Ok(addr);
        }
        drop(guard);
        held_listeners.push(listener);
    }
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    Ok(addr)
}

pub(crate) fn allocate_qmp_endpoint(run_dir: &Path) -> VmmResult<QmpEndpoint> {
    #[cfg(unix)]
    if let Some(sock) = resolve_short_unix_socket_path(run_dir, "qmp.sock", "q.s") {
        let _ = fs::remove_file(&sock);
        return Ok(QmpEndpoint::Unix(sock));
    }
    #[cfg(not(unix))]
    let _ = run_dir;
    Ok(QmpEndpoint::Tcp(allocate_ephemeral_tcp_addr()?))
}

pub(crate) fn allocate_agent_serial_endpoint(run_dir: &Path) -> VmmResult<AgentSerialEndpoint> {
    #[cfg(unix)]
    if let Some(sock) = resolve_short_unix_socket_path(run_dir, "agent.sock", "a.s") {
        let _ = fs::remove_file(&sock);
        return Ok(AgentSerialEndpoint::UnixSocket(sock));
    }
    #[cfg(not(unix))]
    let _ = run_dir;
    Ok(AgentSerialEndpoint::Tcp(allocate_ephemeral_tcp_addr()?))
}

/// Keeps a Windows Job Object handle with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` alive
/// for the lifetime of a spawned QEMU child process so daemon crashes never leave orphan VMs.
pub(crate) struct ProcessJobGuard {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for ProcessJobGuard {}
#[cfg(windows)]
unsafe impl Sync for ProcessJobGuard {}

#[cfg(windows)]
impl Drop for ProcessJobGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

#[cfg(not(windows))]
impl Drop for ProcessJobGuard {
    fn drop(&mut self) {}
}

#[cfg(windows)]
fn attach_windows_kill_on_close_job(child: &Child) -> Option<ProcessJobGuard> {
    use std::mem::{size_of, zeroed};
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };

    let proc_handle = child.raw_handle()? as HANDLE;
    unsafe {
        let job = CreateJobObjectW(ptr::null(), ptr::null());
        if job.is_null() {
            warn!(
                error = %std::io::Error::last_os_error(),
                "CreateJobObjectW failed; QEMU child will run without kill-on-close Job Object"
            );
            return None;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let set_ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if set_ok == 0 {
            warn!(
                error = %std::io::Error::last_os_error(),
                "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed"
            );
            CloseHandle(job);
            return None;
        }
        let assign_ok = AssignProcessToJobObject(job, proc_handle);
        if assign_ok == 0 {
            warn!(
                error = %std::io::Error::last_os_error(),
                "AssignProcessToJobObject failed; QEMU child will run without Job Object binding"
            );
            CloseHandle(job);
            return None;
        }
        Some(ProcessJobGuard { handle: job })
    }
}

pub(crate) fn spawn_qemu_process(
    qemu_bin: &Path,
    args: &[String],
    stderr_log: &Path,
) -> VmmResult<(Child, Option<ProcessJobGuard>)> {
    let stderr_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(stderr_log)
        .map_err(|e| VmmError::io_path(stderr_log, e))?;

    debug!(
        bin = %qemu_bin.display(),
        args = %args.join(" "),
        "spawning QEMU VM process"
    );

    let mut cmd = Command::new(qemu_bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .kill_on_drop(true);

    #[cfg(target_os = "linux")]
    {
        let parent_pid = unsafe { libc::getpid() };
        // SAFETY: Only async-signal-safe syscalls (`prctl`, `getppid`, `_exit`) are invoked
        // between `fork` and `exec` to guarantee no orphan QEMU survives daemon death.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    libc::_exit(1);
                }
                Ok(())
            });
        }
    }

    let child = cmd.spawn().map_err(|e| VmmError::io_path(qemu_bin, e))?;

    #[cfg(windows)]
    let job_guard = attach_windows_kill_on_close_job(&child);
    #[cfg(not(windows))]
    let job_guard: Option<ProcessJobGuard> = None;

    Ok((child, job_guard))
}

pub(crate) async fn connect_qmp_with_child_check(
    endpoint: &QmpEndpoint,
    timeout: Duration,
    child: &mut Child,
    stderr_log: &Path,
    serial_log: &Path,
) -> VmmResult<QmpClient> {
    tokio::select! {
        res = QmpClient::connect_endpoint(endpoint, timeout) => {
            match res {
                Ok(client) => Ok(client),
                Err(qmp_err) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    if let Ok(Some(status)) = child.try_wait() {
                        return Err(VmmError::PrematureExit {
                            status: status.to_string(),
                            detail: format_failure_logs(stderr_log, serial_log),
                        });
                    }
                    let detail = format_failure_logs(stderr_log, serial_log);
                    if !detail.is_empty() {
                        return Err(VmmError::Backend(format!("{qmp_err}: {detail}")));
                    }
                    Err(VmmError::Qmp(qmp_err))
                }
            }
        }
        exit_res = child.wait() => {
            let status_str = exit_res
                .map(|s| s.to_string())
                .unwrap_or_else(|e| format!("wait error: {e}"));
            Err(VmmError::PrematureExit {
                status: status_str,
                detail: format_failure_logs(stderr_log, serial_log),
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_agent_with_child_check(
    endpoint: &AgentSerialEndpoint,
    vsock_cid: Option<u32>,
    vsock_port: u32,
    fs_servers: HashMap<u32, Arc<HostFsServer>>,
    timeout: Duration,
    child: &mut Child,
    stderr_log: &Path,
    serial_log: &Path,
) -> VmmResult<AgentClient> {
    #[cfg(not(target_os = "linux"))]
    let _ = (vsock_cid, vsock_port);
    let connect_fut = async {
        #[cfg(target_os = "linux")]
        if let Some(cid) = vsock_cid {
            return AgentClient::connect_vsock(cid, vsock_port, fs_servers, timeout).await;
        }
        match endpoint {
            #[cfg(unix)]
            AgentSerialEndpoint::UnixSocket(path) => {
                AgentClient::connect_unix(path, fs_servers, timeout).await
            }
            #[cfg(not(unix))]
            AgentSerialEndpoint::UnixSocket(path) => Err(crate::agent_client::AgentError::Io(
                std::io::Error::other(format!(
                    "Unix socket {} unsupported on Windows",
                    path.display()
                )),
            )),
            AgentSerialEndpoint::Tcp(addr) => {
                AgentClient::connect_tcp(*addr, fs_servers, timeout).await
            }
            AgentSerialEndpoint::NamedPipe(pipe) => Err(crate::agent_client::AgentError::Io(
                std::io::Error::other(format!("named pipe {pipe} requires TCP/Unix endpoint")),
            )),
        }
    };

    tokio::select! {
        res = connect_fut => match res {
            Ok(client) => Ok(client),
            Err(err) => {
                let logs = format_failure_logs(stderr_log, serial_log);
                if logs.is_empty() {
                    Err(err.into())
                } else {
                    Err(VmmError::Timeout(format!(
                        "{err}\n--- guest logs ---\n{logs}"
                    )))
                }
            }
        },
        exit_res = child.wait() => {
            let status_str = exit_res
                .map(|s| s.to_string())
                .unwrap_or_else(|e| format!("wait error: {e}"));
            let detail = format_failure_logs(stderr_log, serial_log);
            Err(VmmError::PrematureExit {
                status: status_str,
                detail,
            })
        }
    }
}

pub(crate) fn format_failure_logs(stderr_log: &Path, serial_log: &Path) -> String {
    let stderr = read_tail(stderr_log, 2048);
    let serial = read_tail(serial_log, 2048);
    let mut out = String::new();
    if !stderr.is_empty() {
        out.push_str(&stderr);
    }
    if !serial.is_empty() {
        if !out.is_empty() {
            out.push_str("\n--- serial ---\n");
        }
        out.push_str(&serial);
    }
    out
}

fn read_tail(path: &Path, max_bytes: usize) -> String {
    let Ok(bytes) = fs::read(path) else {
        return String::new();
    };
    let slice = if bytes.len() > max_bytes {
        &bytes[bytes.len() - max_bytes..]
    } else {
        &bytes
    };
    String::from_utf8_lossy(slice).trim().to_string()
}

/// Required `pflash` image size (`64 MiB`) for each flash unit (`pflash0`, `pflash1`) on ARM `virt`.
pub const ARM64_PFLASH_SIZE_BYTES: u64 = 64 * 1024 * 1024;

/// Ensures an ARM64 UEFI `pflash0` code image is padded to [`ARM64_PFLASH_SIZE_BYTES`] (`64 MiB`)
/// when a distro firmware blob (such as 2 MiB `QEMU_EFI.fd`) is smaller than `virt.flash0`.
pub fn ensure_arm64_pflash_code(code: &Path, work_dir: &Path) -> VmmResult<PathBuf> {
    let len = fs::metadata(code)
        .map_err(|e| VmmError::io_path(code, e))?
        .len();
    if len == ARM64_PFLASH_SIZE_BYTES || work_dir.as_os_str().is_empty() {
        return Ok(code.to_path_buf());
    }
    let staged = work_dir.join("uefi_code.fd");
    if code != staged {
        let _ = unseal_writable(&staged);
        fs::copy(code, &staged).map_err(|e| VmmError::io_path(&staged, e))?;
    }
    let _ = unseal_writable(&staged);
    fs::OpenOptions::new()
        .write(true)
        .open(&staged)
        .and_then(|f| f.set_len(ARM64_PFLASH_SIZE_BYTES))
        .map_err(|e| VmmError::io_path(&staged, e))?;
    Ok(staged)
}

pub fn stage_writable_uefi_vars(
    arch: crate::platform::Arch,
    preferred_template: Option<&Path>,
    share_dir: Option<&Path>,
    dst: &Path,
) -> VmmResult<()> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = preferred_template.filter(|p| p.is_file()) {
        candidates.push(p.to_path_buf());
    }
    match arch {
        crate::platform::Arch::Amd64 => {
            if let Some(sd) = share_dir {
                for rel in [
                    "OVMF_VARS.fd",
                    "OVMF_VARS.4m.fd",
                    "firmware/OVMF_VARS.4m.fd",
                    "firmware/OVMF_VARS.fd",
                    "edk2-i386-vars.fd",
                ] {
                    let c = sd.join(rel);
                    if c.is_file() {
                        candidates.push(c);
                    }
                }
            }
            for sys in [
                "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
                "/usr/share/OVMF/OVMF_VARS_4M.fd",
                "/usr/share/OVMF/OVMF_VARS.fd",
                "/usr/share/edk2-ovmf/x64/OVMF_VARS.fd",
            ] {
                let p = Path::new(sys);
                if p.is_file() {
                    candidates.push(p.to_path_buf());
                }
            }
        }
        crate::platform::Arch::Arm64 => {
            if let Some(sd) = share_dir {
                for rel in [
                    "AAVMF_VARS.fd",
                    "QEMU_VARS.fd",
                    "firmware/AAVMF_VARS.fd",
                    "edk2-aarch64-vars.fd",
                    "edk2-arm-vars.fd",
                ] {
                    let c = sd.join(rel);
                    if c.is_file() {
                        candidates.push(c);
                    }
                }
            }
            for sys in [
                "/usr/share/AAVMF/AAVMF_VARS.fd",
                "/usr/share/edk2/aarch64/QEMU_VARS.fd",
                "/usr/share/edk2/aarch64/AAVMF_VARS.fd",
            ] {
                let p = Path::new(sys);
                if p.is_file() {
                    candidates.push(p.to_path_buf());
                }
            }
        }
    }
    if let Some(src) = candidates.first() {
        if src != dst {
            fs::copy(src, dst).map_err(|e| VmmError::io_path(dst, e))?;
        }
        let _ = unseal_writable(dst);
        if arch == crate::platform::Arch::Arm64 {
            let cur_len = fs::metadata(dst)
                .map_err(|e| VmmError::io_path(dst, e))?
                .len();
            if cur_len != ARM64_PFLASH_SIZE_BYTES {
                fs::OpenOptions::new()
                    .write(true)
                    .open(dst)
                    .and_then(|f| f.set_len(ARM64_PFLASH_SIZE_BYTES))
                    .map_err(|e| VmmError::io_path(dst, e))?;
            }
        }
    } else {
        let fallback_bytes = match arch {
            crate::platform::Arch::Amd64 => 540_672,
            crate::platform::Arch::Arm64 => ARM64_PFLASH_SIZE_BYTES,
        };
        create_sparse_raw(dst, fallback_bytes)?;
    }
    Ok(())
}

/// Copies or trims (skipping a 16 KiB `Virtualization.framework` header when present) a `vmapple`
/// auxiliary storage image into a per-instance writable `dst` file.
pub fn stage_writable_vmapple_aux(src: &Path, dst: &Path) -> VmmResult<()> {
    const VZ_HEADER_BYTES: u64 = 16 * 1024;
    const DEFAULT_AUX_BYTES: u64 = 32 * 1024 * 1024;

    let _ = unseal_writable(dst);
    if !src.as_os_str().is_empty() && src.is_file() {
        let len = fs::metadata(src).map_err(|e| VmmError::io_path(src, e))?.len();
        if len > VZ_HEADER_BYTES && (len % (1024 * 1024)) == VZ_HEADER_BYTES {
            use std::io::{Seek, SeekFrom, Write};
            let mut reader = fs::File::open(src).map_err(|e| VmmError::io_path(src, e))?;
            reader
                .seek(SeekFrom::Start(VZ_HEADER_BYTES))
                .map_err(|e| VmmError::io_path(src, e))?;
            let mut writer = fs::File::create(dst).map_err(|e| VmmError::io_path(dst, e))?;
            std::io::copy(&mut reader, &mut writer).map_err(|e| VmmError::io_path(dst, e))?;
            writer.flush().map_err(|e| VmmError::io_path(dst, e))?;
        } else if src != dst {
            fs::copy(src, dst).map_err(|e| VmmError::io_path(dst, e))?;
        }
        let _ = unseal_writable(dst);
    } else {
        create_sparse_raw(dst, DEFAULT_AUX_BYTES)?;
    }
    Ok(())
}

fn prepare_boot_for_run(
    arch: crate::platform::Arch,
    boot: &BootConfig,
    opencore_esp: Option<&Path>,
    share_dir: Option<&Path>,
    run_dir: &Path,
) -> VmmResult<(BootConfig, SnapshotBootRecord, Option<PathBuf>)> {
    match boot {
        BootConfig::None => Ok((BootConfig::None, SnapshotBootRecord::None, None)),
        BootConfig::DirectKernel {
            kernel,
            initrd,
            cmdline,
        } => Ok((
            boot.clone(),
            SnapshotBootRecord::DirectKernel {
                kernel: kernel.clone(),
                initrd: initrd.clone(),
                cmdline: cmdline.clone(),
            },
            None,
        )),
        BootConfig::Uefi { code, vars } => {
            let effective_code = if arch == crate::platform::Arch::Arm64 {
                ensure_arm64_pflash_code(code, run_dir)?
            } else {
                code.clone()
            };
            let instance_vars = run_dir.join(UEFI_VARS_FILENAME);
            let preferred = (!vars.as_os_str().is_empty() && vars.is_file()).then_some(vars.as_path());
            stage_writable_uefi_vars(arch, preferred, share_dir, &instance_vars)?;
            Ok((
                BootConfig::Uefi {
                    code: effective_code,
                    vars: instance_vars.clone(),
                },
                SnapshotBootRecord::Uefi {
                    code: code.clone(),
                    has_vars: true,
                    opencore_esp: opencore_esp.map(Path::to_path_buf),
                },
                Some(instance_vars),
            ))
        }
        BootConfig::Vmapple {
            bios,
            aux,
            config_bundle,
            ecid,
            serial,
        } => {
            let instance_aux = run_dir.join(UEFI_VARS_FILENAME);
            stage_writable_vmapple_aux(aux, &instance_aux)?;
            Ok((
                BootConfig::Vmapple {
                    bios: bios.clone(),
                    aux: instance_aux.clone(),
                    config_bundle: config_bundle.clone(),
                    ecid: *ecid,
                    serial: serial.clone(),
                },
                SnapshotBootRecord::Vmapple {
                    bios: bios.clone(),
                    has_aux: true,
                    config_bundle: config_bundle.clone(),
                    ecid: *ecid,
                    serial: serial.clone(),
                },
                Some(instance_aux),
            ))
        }
    }
}

pub(crate) fn reconstruct_boot_for_restore(
    arch: crate::platform::Arch,
    record: &SnapshotBootRecord,
    artifacts: &SnapshotArtifacts,
    share_dir: Option<&Path>,
    instance_dir: &Path,
) -> VmmResult<(BootConfig, Option<PathBuf>)> {
    match record {
        SnapshotBootRecord::None => Ok((BootConfig::None, None)),
        SnapshotBootRecord::DirectKernel {
            kernel,
            initrd,
            cmdline,
        } => Ok((
            BootConfig::DirectKernel {
                kernel: kernel.clone(),
                initrd: initrd.clone(),
                cmdline: cmdline.clone(),
            },
            None,
        )),
        SnapshotBootRecord::Uefi {
            code,
            has_vars,
            opencore_esp,
        } => {
            let effective_code = if arch == crate::platform::Arch::Arm64 {
                ensure_arm64_pflash_code(code, instance_dir)?
            } else {
                code.clone()
            };
            let instance_vars = instance_dir.join(UEFI_VARS_FILENAME);
            let preferred = (*has_vars && artifacts.uefi_vars.is_file())
                .then_some(artifacts.uefi_vars.as_path());
            stage_writable_uefi_vars(arch, preferred, share_dir, &instance_vars)?;
            Ok((
                BootConfig::Uefi {
                    code: effective_code,
                    vars: instance_vars,
                },
                opencore_esp.clone(),
            ))
        }
        SnapshotBootRecord::Vmapple {
            bios,
            has_aux,
            config_bundle,
            ecid,
            serial,
        } => {
            let instance_aux = instance_dir.join("vmapple_aux.img");
            let src = if *has_aux && artifacts.uefi_vars.is_file() {
                artifacts.uefi_vars.as_path()
            } else {
                Path::new("")
            };
            stage_writable_vmapple_aux(src, &instance_aux)?;
            Ok((
                BootConfig::Vmapple {
                    bios: bios.clone(),
                    aux: instance_aux,
                    config_bundle: config_bundle.clone(),
                    ecid: *ecid,
                    serial: serial.clone(),
                },
                None,
            ))
        }
    }
}

pub(crate) fn unseal_dir_recursive(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                unseal_dir_recursive(&p);
            } else {
                let _ = unseal_writable(&p);
            }
        }
    }
}

/// Generates 32 cryptographic random bytes from the OS CSPRNG via two v4 UUIDs / `/dev/urandom`.
pub fn generate_entropy_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = fs::File::open("/dev/urandom")
            && f.read_exact(&mut seed).is_ok()
        {
            return seed;
        }
    }
    let a = Uuid::new_v4().into_bytes();
    let b = Uuid::new_v4().into_bytes();
    seed[..16].copy_from_slice(&a);
    seed[16..].copy_from_slice(&b);
    seed
}

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Keeps a lightweight dummy `-netdev stream` server open while a warmup capture
/// or network-less restored VM runs, so the snapshot's baked `virtio-net-pci` device
/// always connects cleanly without blocking QEMU startup.
pub(crate) struct DummyNetStreamGuard {
    task: tokio::task::JoinHandle<()>,
    sock_path: Option<PathBuf>,
}

impl Drop for DummyNetStreamGuard {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(ref p) = self.sock_path {
            let _ = fs::remove_file(p);
        }
    }
}

pub(crate) fn bind_dummy_net_stream(
    dir: &Path,
) -> VmmResult<(NetBackendAttachment, DummyNetStreamGuard)> {
    #[cfg(unix)]
    {
        let sock = dir.join("net0-dummy.sock");
        if sock.as_os_str().len() < 95 {
            let _ = fs::remove_file(&sock);
            if let Ok(listener) = tokio::net::UnixListener::bind(&sock) {
                let task = tokio::spawn(async move {
                    let mut conns = Vec::new();
                    while let Ok((stream, _)) = listener.accept().await {
                        conns.push(stream);
                    }
                });
                return Ok((
                    NetBackendAttachment::StreamUnix {
                        socket_path: sock.clone(),
                        mac: SNAPSHOT_TEMPLATE_NIC_MAC,
                        mtu: 9000,
                    },
                    DummyNetStreamGuard {
                        task,
                        sock_path: Some(sock),
                    },
                ));
            }
        }
    }

    let std_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| VmmError::io_path(dir, e))?;
    let addr = std_listener
        .local_addr()
        .map_err(|e| VmmError::io_path(dir, e))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| VmmError::io_path(dir, e))?;
    let listener = tokio::net::TcpListener::from_std(std_listener)
        .map_err(|e| VmmError::io_path(dir, e))?;
    let task = tokio::spawn(async move {
        let mut conns = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            conns.push(stream);
        }
    });
    Ok((
        NetBackendAttachment::StreamTcp {
            addr,
            mac: SNAPSHOT_TEMPLATE_NIC_MAC,
            mtu: 9000,
        },
        DummyNetStreamGuard {
            task,
            sock_path: None,
        },
    ))
}

/// Ensures PCI NIC topology matches the baked template NIC (`SNAPSHOT_TEMPLATE_NIC_MAC`, MTU 9000).
/// When `networks` is empty, binds a lightweight dummy stream server so `virtio-net-pci` stays
/// topology-identical for `SharedRam` restores and `--forkable` cold boots.
pub(crate) fn normalize_template_networks(
    networks: &[NetBackendAttachment],
    dir: &Path,
) -> VmmResult<(Vec<NetBackendAttachment>, Option<DummyNetStreamGuard>)> {
    if networks.is_empty() {
        let (dummy, guard) = bind_dummy_net_stream(dir)?;
        return Ok((vec![dummy], Some(guard)));
    }
    let normalized = networks
        .iter()
        .enumerate()
        .map(|(i, n)| {
            if i == 0 {
                match n {
                    NetBackendAttachment::StreamUnix {
                        socket_path, mtu, ..
                    } => NetBackendAttachment::StreamUnix {
                        socket_path: socket_path.clone(),
                        mac: SNAPSHOT_TEMPLATE_NIC_MAC,
                        mtu: *mtu,
                    },
                    NetBackendAttachment::StreamTcp { addr, mtu, .. } => {
                        NetBackendAttachment::StreamTcp {
                            addr: *addr,
                            mac: SNAPSHOT_TEMPLATE_NIC_MAC,
                            mtu: *mtu,
                        }
                    }
                    NetBackendAttachment::TapVhost {
                        ifname,
                        mtu,
                        queues,
                        ..
                    } => NetBackendAttachment::TapVhost {
                        ifname: ifname.clone(),
                        mac: SNAPSHOT_TEMPLATE_NIC_MAC,
                        mtu: *mtu,
                        queues: *queues,
                    },
                }
            } else {
                n.clone()
            }
        })
        .collect();
    Ok((normalized, None))
}

/// Binds a standby network stream listener that parks QEMU's `net0` stream while paused, and
/// transparently bridges it to a real `StreamUnix`/`StreamTcp` `oskit-net` endpoint when the
/// returned `oneshot::Sender` is triggered during `activate_standby`.
pub(crate) fn bind_standby_net_stream(
    dir: &Path,
) -> VmmResult<(
    NetBackendAttachment,
    DummyNetStreamGuard,
    tokio::sync::oneshot::Sender<NetBackendAttachment>,
)> {
    let (relay_tx, relay_rx) = tokio::sync::oneshot::channel::<NetBackendAttachment>();

    #[cfg(unix)]
    {
        let sock = dir.join("net0-standby.sock");
        if sock.as_os_str().len() < 95 {
            let _ = fs::remove_file(&sock);
            if let Ok(listener) = tokio::net::UnixListener::bind(&sock) {
                let task = tokio::spawn(async move {
                    let Ok((mut qemu_stream, _)) = listener.accept().await else {
                        return;
                    };
                    let Ok(target) = relay_rx.await else {
                        // Keep socket open while standby remains unactivated / networkless.
                        let _hold = qemu_stream;
                        std::future::pending::<()>().await;
                        return;
                    };
                    bridge_standby_stream(&mut qemu_stream, target).await;
                });
                return Ok((
                    NetBackendAttachment::StreamUnix {
                        socket_path: sock.clone(),
                        mac: SNAPSHOT_TEMPLATE_NIC_MAC,
                        mtu: 9000,
                    },
                    DummyNetStreamGuard {
                        task,
                        sock_path: Some(sock),
                    },
                    relay_tx,
                ));
            }
        }
    }

    let std_listener = TcpListener::bind("127.0.0.1:0").map_err(|e| VmmError::io_path(dir, e))?;
    let addr = std_listener
        .local_addr()
        .map_err(|e| VmmError::io_path(dir, e))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| VmmError::io_path(dir, e))?;
    let listener =
        tokio::net::TcpListener::from_std(std_listener).map_err(|e| VmmError::io_path(dir, e))?;
    let task = tokio::spawn(async move {
        let Ok((mut qemu_stream, _)) = listener.accept().await else {
            return;
        };
        let _ = qemu_stream.set_nodelay(true);
        let Ok(target) = relay_rx.await else {
            let _hold = qemu_stream;
            std::future::pending::<()>().await;
            return;
        };
        bridge_standby_stream(&mut qemu_stream, target).await;
    });
    Ok((
        NetBackendAttachment::StreamTcp {
            addr,
            mac: SNAPSHOT_TEMPLATE_NIC_MAC,
            mtu: 9000,
        },
        DummyNetStreamGuard {
            task,
            sock_path: None,
        },
        relay_tx,
    ))
}

async fn bridge_standby_stream<S>(qemu_stream: &mut S, target: NetBackendAttachment)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    match target {
        #[cfg(unix)]
        NetBackendAttachment::StreamUnix { socket_path, .. } => {
            if let Ok(mut upstream) = tokio::net::UnixStream::connect(&socket_path).await {
                let _ = tokio::io::copy_bidirectional(qemu_stream, &mut upstream).await;
            }
        }
        #[cfg(not(unix))]
        NetBackendAttachment::StreamUnix { .. } => {}
        NetBackendAttachment::StreamTcp { addr, .. } => {
            if let Ok(mut upstream) = tokio::net::TcpStream::connect(addr).await {
                let _ = upstream.set_nodelay(true);
                let _ = tokio::io::copy_bidirectional(qemu_stream, &mut upstream).await;
            }
        }
        NetBackendAttachment::TapVhost { .. } => {
            warn!("standby net relay cannot transparently bridge TapVhost; keeping stream parked");
            std::future::pending::<()>().await;
        }
    }
}

pub(crate) fn boot_record_from_config(
    boot: &BootConfig,
    opencore_esp: Option<&Path>,
) -> SnapshotBootRecord {
    match boot {
        BootConfig::None => SnapshotBootRecord::None,
        BootConfig::DirectKernel {
            kernel,
            initrd,
            cmdline,
        } => SnapshotBootRecord::DirectKernel {
            kernel: kernel.clone(),
            initrd: initrd.clone(),
            cmdline: cmdline.clone(),
        },
        BootConfig::Uefi { code, vars } => SnapshotBootRecord::Uefi {
            code: code.clone(),
            has_vars: !vars.as_os_str().is_empty(),
            opencore_esp: opencore_esp.map(Path::to_path_buf),
        },
        BootConfig::Vmapple {
            bios,
            aux,
            config_bundle,
            ecid,
            serial,
        } => SnapshotBootRecord::Vmapple {
            bios: bios.clone(),
            has_aux: !aux.as_os_str().is_empty(),
            config_bundle: config_bundle.clone(),
            ecid: *ecid,
            serial: serial.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn test_tmp_dir(name: &str) -> PathBuf {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/test-vmm-unit")
            .join(format!("{name}-{}", Uuid::new_v4().simple()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create test tmp dir");
        base
    }

    fn write_valid_qemu_snapshot(
        dir: &Path,
        key: &SnapshotKey,
        vmstate_data: &[u8],
        with_checksum: bool,
        with_uefi_vars: bool,
    ) {
        fs::create_dir_all(dir).unwrap();
        let artifacts = SnapshotArtifacts::from_dir(dir);
        fs::write(&artifacts.vmstate_bin, vmstate_data).unwrap();
        let ram_bytes = key.memory_mib * 1024 * 1024;
        create_sparse_raw(&artifacts.ram_bin, ram_bytes).unwrap();
        seal_readonly_base(&artifacts.ram_bin).unwrap();
        if with_uefi_vars {
            fs::write(&artifacts.uefi_vars, vec![0xABu8; 4096]).unwrap();
        }
        let sha = compute_file_sha256(&artifacts.vmstate_bin).unwrap();
        let boot_record = if with_uefi_vars {
            SnapshotBootRecord::Uefi {
                code: PathBuf::from("/tmp/OVMF_CODE.fd"),
                has_vars: true,
                opencore_esp: None,
            }
        } else {
            SnapshotBootRecord::None
        };
        if with_checksum {
            let meta = SnapshotMetadata {
                fingerprint: key.fingerprint(),
                key: key.clone(),
                host_platform: HostPlatform::LinuxAmd64,
                accel_backend: "kvm".to_string(),
                root_disk_size_bytes: 64 * 1024 * 1024,
                ram_bytes,
                ram_allocated_bytes: 0,
                ram_punched_zero_bytes: ram_bytes,
                vmstate_bytes: vmstate_data.len() as u64,
                boot_record,
                full_vmstate: false,
                created_at_unix: 1_700_000_000,
                format_version: SNAPSHOT_FORMAT_VERSION,
                vmstate_sha256: Some(sha),
                vmstate_size: Some(vmstate_data.len() as u64),
            };
            write_synced_metadata(&artifacts.meta_json, &meta).unwrap();
        } else {
            // Simulate legacy v1 metadata JSON lacking `format_version`, `vmstate_sha256`, `vmstate_size`.
            let legacy_json = serde_json::json!({
                "key": key,
                "fingerprint": key.fingerprint(),
                "host_platform": HostPlatform::LinuxAmd64,
                "accel_backend": "kvm",
                "root_disk_size_bytes": 64u64 * 1024 * 1024,
                "ram_bytes": ram_bytes,
                "ram_allocated_bytes": 0u64,
                "ram_punched_zero_bytes": ram_bytes,
                "vmstate_bytes": vmstate_data.len() as u64,
                "boot_record": boot_record,
                "full_vmstate": false,
                "created_at_unix": 1_700_000_000u64,
            });
            fs::write(
                &artifacts.meta_json,
                serde_json::to_vec_pretty(&legacy_json).unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn legacy_snapshot_metadata_without_checksum_remains_valid() {
        let dir = test_tmp_dir("snap-legacy");
        let key = SnapshotKey::new("img-legacy", GuestPlatform::LinuxAmd64, 2, 64, "11.2.0+kvm");
        let snap_dir = dir.join(key.dir_name());
        write_valid_qemu_snapshot(&snap_dir, &key, b"legacy-vmstate-bytes", false, false);

        let (_, meta) = validate_snapshot_dir(&snap_dir, Some(&key)).expect("legacy snapshot valid");
        assert_eq!(meta.format_version, 0);
        assert_eq!(meta.vmstate_sha256, None);
        assert_eq!(meta.vmstate_size, None);

        unseal_dir_recursive(&dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupted_vmstate_checksum_size_and_missing_uefi_vars_are_rejected() {
        let dir = test_tmp_dir("snap-corrupt");
        let key = SnapshotKey::new("img-corrupt", GuestPlatform::LinuxAmd64, 2, 64, "11.2.0+kvm");
        let snap_dir = dir.join(key.dir_name());
        write_valid_qemu_snapshot(&snap_dir, &key, b"good-vmstate-payload", true, true);
        validate_snapshot_dir(&snap_dir, Some(&key)).expect("baseline valid");

        // 1. Flip a byte inside vmstate.bin (same length, wrong SHA-256).
        let vmstate_path = snap_dir.join(VMSTATE_BIN_FILENAME);
        fs::write(&vmstate_path, b"Xood-vmstate-payload").unwrap();
        let err = validate_snapshot_dir(&snap_dir, Some(&key)).unwrap_err();
        assert!(
            err.to_string().contains("SHA-256 mismatch"),
            "unexpected err: {err}"
        );

        // 2. Truncate vmstate.bin (wrong size).
        fs::write(&vmstate_path, b"short").unwrap();
        let err = validate_snapshot_dir(&snap_dir, Some(&key)).unwrap_err();
        assert!(
            err.to_string().contains("size mismatch"),
            "unexpected err: {err}"
        );

        // 3. Restore valid vmstate, delete required uefi_vars.fd.
        fs::write(&vmstate_path, b"good-vmstate-payload").unwrap();
        fs::remove_file(snap_dir.join(UEFI_VARS_FILENAME)).unwrap();
        let err = validate_snapshot_dir(&snap_dir, Some(&key)).unwrap_err();
        assert!(
            err.to_string().contains(UEFI_VARS_FILENAME),
            "unexpected err: {err}"
        );

        unseal_dir_recursive(&dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apple_vz_snapshot_is_visible_in_inspect_and_list_snapshots() {
        let dir = test_tmp_dir("snap-apple-vz");
        let mgr = SnapshotManager::new(
            dir.join("snapshots"),
            dir.join("work"),
            RootDiskManager::new(),
        )
        .unwrap();
        let key = SnapshotKey::new("macos-arm64", GuestPlatform::MacosArm64, 4, 4096, "apple-vz");
        let snap_dir = mgr.snapshot_dir_for(&key);
        fs::create_dir_all(&snap_dir).unwrap();

        let vz_payload = b"mock-vz-saved-machine-state";
        let vz_path = snap_dir.join(VZSTATE_BIN_FILENAME);
        fs::write(&vz_path, vz_payload).unwrap();
        let sha = compute_file_sha256(&vz_path).unwrap();
        let meta = SnapshotMetadata {
            fingerprint: key.fingerprint(),
            key: key.clone(),
            host_platform: HostPlatform::DarwinArm64,
            accel_backend: "apple-vz".to_string(),
            root_disk_size_bytes: 0,
            ram_bytes: 4096 * 1024 * 1024,
            ram_allocated_bytes: vz_payload.len() as u64,
            ram_punched_zero_bytes: 0,
            vmstate_bytes: vz_payload.len() as u64,
            boot_record: SnapshotBootRecord::None,
            full_vmstate: false,
            created_at_unix: 1_700_000_001,
            format_version: SNAPSHOT_FORMAT_VERSION,
            vmstate_sha256: Some(sha),
            vmstate_size: Some(vz_payload.len() as u64),
        };
        write_synced_metadata(&snap_dir.join(SNAPSHOT_META_FILENAME), &meta).unwrap();

        let (artifacts, loaded) = mgr
            .inspect_snapshot(&key)
            .expect("inspect ok")
            .expect("AppleVz snapshot found");
        assert_eq!(loaded.accel_backend, "apple-vz");
        assert_eq!(artifacts.vzstate_bin(), vz_path);

        let listed = mgr.list_snapshots().expect("list_snapshots ok");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].1.key, key);

        // Corrupting vzstate.vzvmsave must fail inspect_snapshot.
        fs::write(&vz_path, b"corrupted-vz-saved-machine!").unwrap();
        assert!(mgr.inspect_snapshot(&key).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn concurrent_key_locked_atomic_replace_preserves_valid_snapshot() {
        let dir = test_tmp_dir("snap-atomic");
        let mgr = SnapshotManager::new(
            dir.join("snapshots"),
            dir.join("work"),
            RootDiskManager::new(),
        )
        .unwrap();
        let key = SnapshotKey::new("img-atomic", GuestPlatform::LinuxAmd64, 2, 64, "11.2.0+kvm");

        let mut tasks = Vec::new();
        for idx in 0..6u32 {
            let m = mgr.clone();
            let k = key.clone();
            tasks.push(tokio::spawn(async move {
                let lock = m.lock_for_key(&k);
                let _guard = lock.lock().await;
                let stage = m
                    .snapshots_dir()
                    .join(format!(".stage-test-{idx}-{}", Uuid::new_v4().simple()));
                let payload = format!("vmstate-generation-{idx:04}");
                write_valid_qemu_snapshot(&stage, &k, payload.as_bytes(), true, false);
                let final_dir = m.snapshot_dir_for(&k);
                atomic_replace_snapshot_dir(&stage, &final_dir).expect("atomic replace succeeds");
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }

        let (_, meta) = mgr
            .inspect_snapshot(&key)
            .expect("inspect valid")
            .expect("snapshot exists");
        assert_eq!(meta.format_version, SNAPSHOT_FORMAT_VERSION);
        assert!(meta.vmstate_sha256.is_some());

        // No leftover `.old-*` or `.stage-*` directories after all replacements finish.
        let hidden: Vec<_> = fs::read_dir(mgr.snapshots_dir())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .collect();
        assert!(hidden.is_empty(), "leftover temp dirs: {hidden:?}");

        unseal_dir_recursive(&dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tier2_root_resize_slot_and_unique_vsock_cids() {
        assert_eq!(root_resize_target_slot(false), 0);
        assert_eq!(root_resize_target_slot(true), 1);

        let mut seen = HashSet::new();
        for _ in 0..512 {
            let cid = allocate_unique_vsock_cid();
            assert!((100_000..u32::MAX).contains(&cid));
            assert!(seen.insert(cid), "duplicate vsock CID allocated: {cid}");
        }
    }

    #[test]
    fn fast_stat_cache_and_sidecar_detect_mid_file_corruption_and_support_full_verify() {
        let dir = test_tmp_dir("snap-fast-verify");
        let key = SnapshotKey::new("img-fast", GuestPlatform::LinuxAmd64, 2, 64, "11.2.0+kvm");
        let snap_dir = dir.join(key.dir_name());
        // 64 KiB payload (> 3 * 4 KiB) to exercise head/mid/tail sample hashing.
        let mut payload = vec![0x3Cu8; 64 * 1024];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        write_valid_qemu_snapshot(&snap_dir, &key, &payload, true, false);

        // First validate populates cache + sidecar; second validate hits fast path.
        validate_snapshot_dir(&snap_dir, Some(&key)).expect("initial validate ok");
        assert!(snap_dir.join(VMSTATE_STAT_FILENAME).is_file());
        validate_snapshot_dir(&snap_dir, Some(&key)).expect("fast cached validate ok");

        // Clearing in-memory cache still hits sidecar fast path.
        verified_state_cache().lock().unwrap().clear();
        validate_snapshot_dir(&snap_dir, Some(&key)).expect("sidecar fast validate ok");

        // Explicit full verification also passes on intact snapshot.
        validate_snapshot_dir_full(&snap_dir, Some(&key)).expect("full validate ok");

        // Flip a byte in the exact middle of the file (same length) -> must be detected!
        let vmstate_path = snap_dir.join(VMSTATE_BIN_FILENAME);
        payload[32 * 1024] ^= 0xFF;
        fs::write(&vmstate_path, &payload).unwrap();
        let err = validate_snapshot_dir(&snap_dir, Some(&key)).unwrap_err();
        assert!(
            err.to_string().contains("SHA-256 mismatch"),
            "mid-file tamper must fail SHA-256: {err}"
        );

        unseal_dir_recursive(&dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore]
    fn perf_validate_snapshot_dir_128m_fast_vs_cold() {
        use std::io::BufWriter;
        const MIB: usize = 1024 * 1024;
        let dir = test_tmp_dir("snap-verify-128m");
        let snap_dir = dir.join("snap-128m");
        fs::create_dir_all(&snap_dir).unwrap();

        let vmstate_path = snap_dir.join(VMSTATE_BIN_FILENAME);
        let vmstate_bytes = (128 * MIB) as u64;
        let mut hasher = Sha256::new();
        {
            let mut w = BufWriter::with_capacity(MIB, File::create(&vmstate_path).unwrap());
            let mut block = vec![0u8; MIB];
            for i in 0..128u8 {
                block.fill(i.wrapping_mul(29).wrapping_add(1));
                w.write_all(&block).unwrap();
                hasher.update(&block);
            }
            w.flush().unwrap();
        }
        let vmstate_sha256 = hex::encode(hasher.finalize());
        let key = SnapshotKey::new(
            "perf-verify-128m",
            GuestPlatform::LinuxAmd64,
            2,
            512,
            "9.2.0",
        );
        let meta = SnapshotMetadata {
            fingerprint: key.fingerprint(),
            key: key.clone(),
            host_platform: HostPlatform::current().expect("HostPlatform::current"),
            accel_backend: "kvm".to_string(),
            root_disk_size_bytes: 4 * 1024 * 1024 * 1024,
            ram_bytes: 512 * 1024 * 1024,
            ram_allocated_bytes: 128 * 1024 * 1024,
            ram_punched_zero_bytes: 384 * 1024 * 1024,
            vmstate_bytes,
            boot_record: SnapshotBootRecord::None,
            full_vmstate: true,
            created_at_unix: 1_767_300_000,
            format_version: SNAPSHOT_FORMAT_VERSION,
            vmstate_sha256: Some(vmstate_sha256.clone()),
            vmstate_size: Some(vmstate_bytes),
        };
        fs::write(
            snap_dir.join(SNAPSHOT_META_FILENAME),
            serde_json::to_vec_pretty(&meta).unwrap(),
        )
        .unwrap();

        // Mode A: External snapshot without sidecar (same as perf_vmm_snapshot_verify_128m):
        // Round 1 verifies full SHA-256 + caches; Rounds 2..3 hit fast metadata + sample check.
        let mut ext_ms = Vec::new();
        for _ in 0..3 {
            let t0 = Instant::now();
            let (_, loaded) = validate_snapshot_dir(&snap_dir, Some(&key)).unwrap();
            ext_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            assert_eq!(loaded.vmstate_bytes, vmstate_bytes);
        }

        // Mode B: Capture-recorded sidecar (real warmup / LiveFork path, cold in-memory cache):
        verified_state_cache().lock().unwrap().clear();
        record_verified_state_file(&snap_dir, &vmstate_path, &vmstate_sha256);
        verified_state_cache().lock().unwrap().clear();
        let mut sidecar_ms = Vec::new();
        for _ in 0..3 {
            let t0 = Instant::now();
            let (_, loaded) = validate_snapshot_dir(&snap_dir, Some(&key)).unwrap();
            sidecar_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            assert_eq!(loaded.vmstate_bytes, vmstate_bytes);
        }

        let ext_avg = ext_ms.iter().sum::<f64>() / ext_ms.len() as f64;
        let sidecar_avg = sidecar_ms.iter().sum::<f64>() / sidecar_ms.len() as f64;
        eprintln!(
            "[perf_validate_snapshot_dir_128m]\n  \
             no-sidecar x3 (same as perf_vmm_snapshot_verify_128m): avg={ext_avg:.3} ms, samples={ext_ms:.3?}\n  \
             with-sidecar x3 (real capture/LiveFork path):          avg={sidecar_avg:.4} ms, samples={sidecar_ms:.4?}"
        );

        unseal_dir_recursive(&dir);
        let _ = fs::remove_dir_all(&dir);
    }
}
