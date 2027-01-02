use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use oskit_net::NetBackendAttachment;
use oskit_proto::VIRTIO_SERIAL_NAME;
use oskit_store::{
    DEFAULT_QUEUE_SIZE, DEFAULT_VOLUME_SIZE_BYTES, DiskAttachment, ROOT_IOTHREAD_ID,
    VOLUME_IOTHREAD_ID, VhostUserFsDescriptor, resolve_num_queues,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::{VmmError, VmmResult};
use crate::platform::{
    AccelBackend, AccelPlan, Arch, GuestPlatform, HostPlatform, clamp_tcg_vcpus,
    format_macos_smp_arg,
};

/// Cold-boot block controller override for guests without VirtIO storage drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColdDiskBus {
    #[default]
    VirtioBlk,
    Nvme,
    Ahci,
}

impl ColdDiskBus {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "nvme" => Self::Nvme,
            "ahci" | "sata" | "ide" => Self::Ahci,
            _ => Self::VirtioBlk,
        }
    }
}

/// NIC device model (`virtio-net-pci` high-throughput default or driverless `e1000e` fallback).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NicModel {
    #[default]
    VirtioNet,
    E1000e,
}

impl NicModel {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "e1000e" | "e1000" | "intel" => Self::E1000e,
            _ => Self::VirtioNet,
        }
    }
}

/// Guest agent serial device binding (`virtio-serial-pci` default or driverless `isa-serial` COM2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentTransportKind {
    #[default]
    VirtioSerial,
    IsaSerial,
}

impl AgentTransportKind {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "isa-serial" | "isa_serial" | "com2" | "uart" => Self::IsaSerial,
            _ => Self::VirtioSerial,
        }
    }
}

/// Number of pre-attached `virtio-blk-pci` hot-swap slots (`slot0..slot15`).
pub const PREATTACHED_SLOT_COUNT: usize = 16;

// ROT13-encoded 64-byte AppleSMC OSK key (decoded at runtime, never stored in literal plaintext).
const ROT13_APPLESMC_OSK: &str =
    "bheuneqjbexolgurfrjbeqfthneqrqcyrnfrqbagfgrny(p)NccyrPbzchgreVap";

pub fn decode_applesmc_osk() -> String {
    ROT13_APPLESMC_OSK
        .chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => ((c as u8) + 13) as char,
            'n'..='z' | 'N'..='Z' => ((c as u8) - 13) as char,
            other => other,
        })
        .collect()
}

pub fn slot_node_name(slot: usize) -> String {
    format!("slot{slot}")
}

pub fn slot_null_node_name(slot: usize) -> String {
    format!("slot{slot}-null")
}

pub fn slot_init_node_name(slot: usize) -> String {
    format!("slot{slot}-init")
}

pub fn slot_device_id(slot: usize) -> String {
    format!("vblk-slot{slot}")
}

pub fn slot_serial(slot: usize) -> String {
    format!("oskit-slot-{slot:02}")
}

pub const fn slot_iothread_id(slot: usize) -> &'static str {
    if slot == 0 {
        ROOT_IOTHREAD_ID
    } else {
        VOLUME_IOTHREAD_ID
    }
}

/// Escapes commas in filesystem paths for QEMU comma-delimited option values.
pub fn escape_qemu_path(path: &Path) -> String {
    path.to_string_lossy().replace(',', ",,")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmGicVersion {
    #[default]
    V3,
    Max,
}

impl ArmGicVersion {
    pub const fn as_qemu_str(self) -> &'static str {
        match self {
            Self::V3 => "3",
            Self::Max => "max",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncomingSource {
    /// `-incoming defer` (paired with QMP `migrate-set-capabilities` + `migrate-incoming`).
    Defer,
    /// `-incoming file:<vmstate.bin>`.
    File(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum MemoryBackendMode {
    /// Cold boot: `-object memory-backend-ram,id=ram0,size=<M>M -machine memory-backend=ram0`.
    #[default]
    ColdRam,
    /// Snapshot capture: `-object memory-backend-file,id=ram0,size=<M>M,mem-path=<staging_ram.bin>,share=on,prealloc=off`.
    WarmupCapture { staging_ram_path: PathBuf },
    /// Snapshot CoW restore: `-object memory-backend-file,id=ram0,size=<M>M,mem-path=<0444_ram.bin>,share=off,readonly=on,rom=off`.
    WarmRestore {
        readonly_ram_path: PathBuf,
        incoming: IncomingSource,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreattachedSlotSpec {
    /// Placeholder `driver=null-co,read-zeroes=on,size=...` backing `slot<N>`.
    NullCo { size_bytes: u64 },
    /// Initial backing disk (plus pre-registered `slot<N>-null` of matching size for pre-snapshot reopen).
    Disk(DiskAttachment),
}

impl Default for PreattachedSlotSpec {
    fn default() -> Self {
        Self::NullCo {
            size_bytes: DEFAULT_VOLUME_SIZE_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageLayout {
    /// Direct cold-boot attachment without pre-allocated null-co hot-swap slots.
    Direct {
        root: Option<DiskAttachment>,
        volumes: Vec<DiskAttachment>,
    },
    /// 16 pre-attached `virtio-blk-pci` slots (`slot0..slot15`, `serial=oskit-slot-00..15`)
    /// supporting sub-millisecond QMP `blockdev-reopen` after `SharedRam` snapshot restore.
    PreattachedSlots {
        slots: Box<[PreattachedSlotSpec; PREATTACHED_SLOT_COUNT]>,
    },
}

impl Default for StorageLayout {
    fn default() -> Self {
        Self::Direct {
            root: None,
            volumes: Vec::new(),
        }
    }
}

impl StorageLayout {
    pub fn all_null_slots(root_size_bytes: u64) -> Self {
        let mut slots: [PreattachedSlotSpec; PREATTACHED_SLOT_COUNT] =
            std::array::from_fn(|_| PreattachedSlotSpec::default());
        slots[0] = PreattachedSlotSpec::NullCo {
            size_bytes: root_size_bytes.max(4096),
        };
        Self::PreattachedSlots {
            slots: Box::new(slots),
        }
    }

    pub fn warmup_slots(warmup_root: DiskAttachment) -> Self {
        let mut slots: [PreattachedSlotSpec; PREATTACHED_SLOT_COUNT] =
            std::array::from_fn(|_| PreattachedSlotSpec::default());
        slots[0] = PreattachedSlotSpec::Disk(warmup_root);
        Self::PreattachedSlots {
            slots: Box::new(slots),
        }
    }

    /// Builds a 16-slot pre-attached layout seeded with an optional root disk (`slot0`) and
    /// up to 15 data volumes (`slot1..=15`) so cold-booted `--forkable` VMs match the exact
    /// device topology required for live fork capture and warm restore.
    pub fn preattached_with_disks(
        root: Option<DiskAttachment>,
        volumes: Vec<DiskAttachment>,
        default_root_size: u64,
    ) -> VmmResult<Self> {
        let max_vols = PREATTACHED_SLOT_COUNT - 1;
        if volumes.len() > max_vols {
            return Err(VmmError::InvalidConfig(format!(
                "preattached forkable layout supports at most {max_vols} data volumes (got {})",
                volumes.len()
            )));
        }
        let mut slots: [PreattachedSlotSpec; PREATTACHED_SLOT_COUNT] =
            std::array::from_fn(|_| PreattachedSlotSpec::default());
        slots[0] = match root {
            Some(disk) => PreattachedSlotSpec::Disk(disk),
            None => PreattachedSlotSpec::NullCo {
                size_bytes: default_root_size.max(4096),
            },
        };
        for (idx, vol) in volumes.into_iter().enumerate() {
            slots[idx + 1] = PreattachedSlotSpec::Disk(vol);
        }
        Ok(Self::PreattachedSlots {
            slots: Box::new(slots),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BootConfig {
    /// Bare / firmware-less start (used for QMP smoke tests or raw incoming tests).
    #[default]
    None,
    /// Linux Direct-Kernel Boot (`-kernel` + optional `-initrd` + `-append`).
    DirectKernel {
        kernel: PathBuf,
        initrd: Option<PathBuf>,
        cmdline: String,
    },
    /// UEFI `pflash` pair (`unit=0` readonly code + `unit=1` per-instance writable vars).
    Uefi { code: PathBuf, vars: PathBuf },
    /// QEMU 11.2 `-M vmapple` + `Ambrosia` firmware (`-bios ambrosia.bin`) for universal `macos/arm64`.
    Vmapple {
        bios: PathBuf,
        aux: PathBuf,
        config_bundle: Option<PathBuf>,
        ecid: u64,
        serial: Option<String>,
    },
}

impl BootConfig {
    pub fn linux_direct_default(arch: Arch, kernel: PathBuf, initrd: Option<PathBuf>) -> Self {
        let console = match arch {
            Arch::Amd64 => "ttyS0",
            Arch::Arm64 => "ttyAMA0",
        };
        Self::DirectKernel {
            kernel,
            initrd,
            cmdline: format!("console={console} root=/dev/vda rw quiet no_timer_check panic=-1"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QmpEndpoint {
    Unix(PathBuf),
    Tcp(SocketAddr),
}

impl QmpEndpoint {
    pub fn to_qemu_arg(&self) -> String {
        match self {
            Self::Unix(path) => format!("unix:{},server=on,wait=off", escape_qemu_path(path)),
            Self::Tcp(addr) => {
                format!("tcp:{}:{},server=on,wait=off,nodelay=on", addr.ip(), addr.port())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentSerialEndpoint {
    UnixSocket(PathBuf),
    NamedPipe(String),
    Tcp(SocketAddr),
}

impl AgentSerialEndpoint {
    pub fn to_chardev_arg(&self, id: &str) -> String {
        match self {
            Self::UnixSocket(path) => {
                format!(
                    "socket,id={id},path={},server=on,wait=off",
                    escape_qemu_path(path)
                )
            }
            Self::NamedPipe(pipe) => format!("pipe,id={id},path={pipe}"),
            Self::Tcp(addr) => format!(
                "socket,id={id},host={},port={},server=on,wait=off,nodelay=on",
                addr.ip(),
                addr.port()
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SerialConsole {
    #[default]
    Null,
    File(PathBuf),
    UnixSocket(PathBuf),
}

/// On-demand headless VNC server configuration for troubleshooting and image baking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VncConfig {
    /// Fixed TCP endpoint (`port` must be `>= 5900`, mapped to QEMU `-vnc <host>:<port - 5900>`).
    Tcp { host: String, port: u16 },
    /// Automatically allocates a free local TCP port in `5900..6100`.
    AutoTcp { host: String },
    /// Unix domain socket (`-vnc unix:<escaped_path>`).
    Unix(PathBuf),
}

impl VncConfig {
    /// Port range probed by [`VncConfig::AutoTcp`].
    pub const AUTO_PORT_START: u16 = 5900;
    pub const AUTO_PORT_END: u16 = 6100;

    /// Parses a user-supplied VNC specification:
    /// - `"auto"` -> `AutoTcp { host: "127.0.0.1" }`
    /// - `":1"` -> `Tcp { host: "127.0.0.1", port: 5901 }`
    /// - `"127.0.0.1:5901"` or `"[::1]:5901"` -> `Tcp { host, port }` (`port >= 5900`)
    /// - `"unix:/path/to/vnc.sock"` -> `Unix("/path/to/vnc.sock")`
    pub fn parse_spec(raw: &str) -> VmmResult<Self> {
        let spec = raw.trim();
        if spec.is_empty() {
            return Err(VmmError::InvalidConfig("VNC spec cannot be empty".to_string()));
        }
        if spec.eq_ignore_ascii_case("auto") {
            return Ok(Self::AutoTcp {
                host: "127.0.0.1".to_string(),
            });
        }
        if let Some(path) = spec.strip_prefix("unix:") {
            let trimmed = path.trim();
            if trimmed.is_empty() {
                return Err(VmmError::InvalidConfig(
                    "VNC unix socket path cannot be empty".to_string(),
                ));
            }
            return Ok(Self::Unix(PathBuf::from(trimmed)));
        }
        if let Some(display_str) = spec.strip_prefix(':') {
            let display: u16 = display_str.parse().map_err(|_| {
                VmmError::InvalidConfig(format!("invalid VNC display spec `{spec}`"))
            })?;
            let port = 5900u16.checked_add(display).ok_or_else(|| {
                VmmError::InvalidConfig(format!("VNC display `{spec}` overflows TCP port range"))
            })?;
            return Ok(Self::Tcp {
                host: "127.0.0.1".to_string(),
                port,
            });
        }
        let (host, port_str) = if let Some(rest) = spec.strip_prefix('[') {
            let (h, p) = rest.split_once("]:").ok_or_else(|| {
                VmmError::InvalidConfig(format!(
                    "invalid IPv6 VNC spec `{spec}` (expected `[host]:port`)"
                ))
            })?;
            (h, p)
        } else {
            spec.rsplit_once(':').ok_or_else(|| {
                VmmError::InvalidConfig(format!(
                    "invalid VNC spec `{spec}` (expected `auto`, `:N`, `host:port`, or `unix:/path`)"
                ))
            })?
        };
        if host.trim().is_empty() {
            return Err(VmmError::InvalidConfig(format!(
                "VNC host cannot be empty in `{spec}`"
            )));
        }
        let port: u16 = port_str.parse().map_err(|_| {
            VmmError::InvalidConfig(format!("invalid VNC TCP port in `{spec}`"))
        })?;
        if port < 5900 {
            return Err(VmmError::InvalidConfig(format!(
                "VNC TCP port must be >= 5900 (got {port} in `{spec}`); use `:N` for display offsets"
            )));
        }
        Ok(Self::Tcp {
            host: host.trim().to_string(),
            port,
        })
    }

    /// Resolves `AutoTcp` to a concrete free TCP port in `5900..6100`; leaves `Tcp`/`Unix` unchanged.
    /// Rotates the starting probe offset atomically across calls in the same process to reduce
    /// concurrent bind-and-drop port collisions.
    pub fn resolve(&self) -> VmmResult<Self> {
        use std::sync::atomic::{AtomicU16, Ordering};
        static NEXT_OFFSET: AtomicU16 = AtomicU16::new(0);

        match self {
            Self::AutoTcp { host } => {
                let range_len = Self::AUTO_PORT_END.saturating_sub(Self::AUTO_PORT_START);
                if range_len == 0 {
                    return Err(VmmError::InvalidConfig(
                        "empty VNC auto port range".to_string(),
                    ));
                }
                let start_offset = NEXT_OFFSET.fetch_add(1, Ordering::Relaxed) % range_len;
                for step in 0..range_len {
                    let port = Self::AUTO_PORT_START + ((start_offset + step) % range_len);
                    let bind_addr = if host.contains(':') {
                        format!("[{host}]:{port}")
                    } else {
                        format!("{host}:{port}")
                    };
                    if std::net::TcpListener::bind(&bind_addr).is_ok() {
                        return Ok(Self::Tcp {
                            host: host.clone(),
                            port,
                        });
                    }
                }
                Err(VmmError::InvalidConfig(format!(
                    "no free VNC TCP port available in {}..{} on {host}",
                    Self::AUTO_PORT_START,
                    Self::AUTO_PORT_END
                )))
            }
            Self::Tcp { host, port } => {
                if *port < 5900 {
                    return Err(VmmError::InvalidConfig(format!(
                        "VNC TCP port must be >= 5900 (got {port})"
                    )));
                }
                Ok(Self::Tcp {
                    host: host.clone(),
                    port: *port,
                })
            }
            Self::Unix(path) => Ok(Self::Unix(path.clone())),
        }
    }

    /// Formats the QEMU `-vnc <value>` argument. Resolves `AutoTcp` if still unresolved.
    pub fn to_qemu_arg(&self) -> VmmResult<String> {
        match self {
            Self::AutoTcp { .. } => self.resolve()?.to_qemu_arg(),
            Self::Tcp { host, port } => {
                if *port < 5900 {
                    return Err(VmmError::InvalidConfig(format!(
                        "VNC TCP port must be >= 5900 (got {port})"
                    )));
                }
                let display = port - 5900;
                if host.contains(':') {
                    Ok(format!("[{host}]:{display}"))
                } else {
                    Ok(format!("{host}:{display}"))
                }
            }
            Self::Unix(path) => Ok(format!("unix:{}", escape_qemu_path(path))),
        }
    }

    /// Formats the user-facing VNC connection URI (`vnc://host:port` or `unix:///path`).
    pub fn to_uri(&self) -> VmmResult<String> {
        match self {
            Self::AutoTcp { .. } => self.resolve()?.to_uri(),
            Self::Tcp { host, port } => {
                if host.contains(':') {
                    Ok(format!("vnc://[{host}]:{port}"))
                } else {
                    Ok(format!("vnc://{host}:{port}"))
                }
            }
            Self::Unix(path) => Ok(format!("unix://{}", path.display())),
        }
    }
}

/// Golden-tuned QEMU 11.2 command-line builder aligned with `02-qemu-customization.md`
/// and `03-storage-and-fastboot.md`.
#[derive(Debug, Clone)]
pub struct QemuCommandBuilder {
    plan: AccelPlan,
    cpus: u32,
    memory_mib: u64,
    memory_mode: MemoryBackendMode,
    mem_merge: bool,
    gic_version: ArmGicVersion,
    storage: StorageLayout,
    cold_disk_bus: ColdDiskBus,
    boot: BootConfig,
    opencore_esp: Option<PathBuf>,
    qmp: Option<QmpEndpoint>,
    agent_serial: Option<AgentSerialEndpoint>,
    agent_transport: AgentTransportKind,
    vsock_cid: Option<u32>,
    networks: Vec<NetBackendAttachment>,
    nic_model: NicModel,
    vhost_user_fs: Vec<VhostUserFsDescriptor>,
    serial_console: SerialConsole,
    share_dir: Option<PathBuf>,
    shared_ram_path: Option<PathBuf>,
    rootstock_store_path: Option<PathBuf>,
    start_paused: bool,
    no_reboot: bool,
    enable_ramfb: bool,
    vnc: Option<VncConfig>,
    extra_args: Vec<String>,
}

impl QemuCommandBuilder {
    pub fn new(plan: AccelPlan, cpus: u32, memory_mib: u64) -> Self {
        let enable_ramfb = matches!(
            plan.effective_guest,
            GuestPlatform::WindowsAmd64 | GuestPlatform::WindowsArm64 | GuestPlatform::MacosAmd64
        );
        Self {
            plan,
            cpus: cpus.max(1),
            memory_mib: memory_mib.max(64),
            memory_mode: MemoryBackendMode::ColdRam,
            mem_merge: false,
            gic_version: ArmGicVersion::V3,
            storage: StorageLayout::default(),
            cold_disk_bus: ColdDiskBus::VirtioBlk,
            boot: BootConfig::None,
            opencore_esp: None,
            qmp: None,
            agent_serial: None,
            agent_transport: AgentTransportKind::VirtioSerial,
            vsock_cid: None,
            networks: Vec::new(),
            nic_model: NicModel::VirtioNet,
            vhost_user_fs: Vec::new(),
            serial_console: SerialConsole::Null,
            share_dir: None,
            shared_ram_path: None,
            rootstock_store_path: None,
            start_paused: false,
            no_reboot: true,
            enable_ramfb,
            vnc: None,
            extra_args: Vec::new(),
        }
    }

    pub fn cold_disk_bus(mut self, bus: ColdDiskBus) -> Self {
        self.cold_disk_bus = bus;
        self
    }

    pub fn opencore_esp(mut self, esp: Option<PathBuf>) -> Self {
        self.opencore_esp = esp;
        self
    }

    pub fn agent_transport(mut self, kind: AgentTransportKind) -> Self {
        self.agent_transport = kind;
        self
    }

    pub fn nic_model(mut self, model: NicModel) -> Self {
        self.nic_model = model;
        self
    }

    pub fn memory_mode(mut self, mode: MemoryBackendMode) -> Self {
        self.memory_mode = mode;
        self
    }

    pub fn mem_merge(mut self, enable: bool) -> Self {
        self.mem_merge = enable;
        self
    }

    pub fn gic_version(mut self, version: ArmGicVersion) -> Self {
        self.gic_version = version;
        self
    }

    pub fn storage(mut self, layout: StorageLayout) -> Self {
        self.storage = layout;
        self
    }

    pub fn boot(mut self, boot: BootConfig) -> Self {
        self.boot = boot;
        self
    }

    pub fn qmp(mut self, endpoint: QmpEndpoint) -> Self {
        self.qmp = Some(endpoint);
        self
    }

    pub fn agent_serial(mut self, endpoint: AgentSerialEndpoint) -> Self {
        self.agent_serial = Some(endpoint);
        self
    }

    pub fn vsock_cid(mut self, cid: Option<u32>) -> Self {
        self.vsock_cid = cid;
        self
    }

    pub fn networks(mut self, networks: Vec<NetBackendAttachment>) -> Self {
        self.networks = networks;
        self
    }

    pub fn add_network(mut self, net: NetBackendAttachment) -> Self {
        self.networks.push(net);
        self
    }

    pub fn vhost_user_fs(mut self, mounts: Vec<VhostUserFsDescriptor>) -> Self {
        self.vhost_user_fs = mounts;
        self
    }

    pub fn serial_console(mut self, console: SerialConsole) -> Self {
        self.serial_console = console;
        self
    }

    pub fn share_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.share_dir = dir;
        self
    }

    pub fn shared_ram_path(mut self, path: Option<PathBuf>) -> Self {
        self.shared_ram_path = path;
        self
    }

    pub fn rootstock_store_path(mut self, path: Option<PathBuf>) -> Self {
        self.rootstock_store_path = path;
        self
    }

    fn is_vmapple(&self) -> bool {
        matches!(self.boot, BootConfig::Vmapple { .. })
    }

    pub fn start_paused(mut self, paused: bool) -> Self {
        self.start_paused = paused;
        self
    }

    pub fn no_reboot(mut self, no_reboot: bool) -> Self {
        self.no_reboot = no_reboot;
        self
    }

    pub fn enable_ramfb(mut self, enable: bool) -> Self {
        self.enable_ramfb = enable;
        self
    }

    pub fn vnc(mut self, vnc: Option<VncConfig>) -> Self {
        self.vnc = vnc;
        self
    }

    pub fn extra_args<I, S>(mut self, extra: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.extra_args.extend(extra.into_iter().map(Into::into));
        self
    }

    pub fn build(&self) -> VmmResult<Vec<String>> {
        if self.plan.uses_apple_vz() {
            return Err(VmmError::InvalidConfig(
                "AccelBackend::AppleVz must be launched via AppleVzMacDriver, not QEMU".to_string(),
            ));
        }
        if self.plan.uses_external_provider() {
            return Err(VmmError::InvalidConfig(format!(
                "guest platform '{}' requires an out-of-process External Provider plugin, not QEMU",
                self.plan.requested_guest
            )));
        }

        let mut args = Vec::with_capacity(96);

        if let Some(ref dir) = self.share_dir {
            args.push("-L".to_string());
            args.push(dir.to_string_lossy().into_owned());
            if self.vnc.is_some()
                && !dir.join("keymaps").join("en-us").is_file()
                && let Some(km_dir) = discover_vnc_keymap_dir(dir)
            {
                args.push("-L".to_string());
                args.push(km_dir.to_string_lossy().into_owned());
            }
        }

        // 1. Machine & Accelerator
        self.append_machine_and_accel(&mut args);

        // 2. CPU & SMP
        args.push("-cpu".to_string());
        args.push(self.plan.cpu_arg.clone());
        args.push("-smp".to_string());
        let effective_cpus = if matches!(self.plan.backend, AccelBackend::Mttcg { .. }) {
            clamp_tcg_vcpus(self.cpus)
        } else {
            self.cpus
        };
        if self.plan.effective_guest == GuestPlatform::MacosAmd64 {
            args.push(format_macos_smp_arg(effective_cpus));
        } else {
            args.push(effective_cpus.to_string());
        }

        // 3. Guest RAM & MemoryBackend (ColdRam / WarmupCapture / WarmRestore CoW)
        self.append_memory_backend(&mut args);

        // 4. Headless & Guest-Specific System Devices
        args.extend(["-display".to_string(), "none".to_string()]);
        if self.no_reboot {
            args.push("-no-reboot".to_string());
        }
        args.extend(["-rtc".to_string(), "base=utc".to_string()]);
        if !self.is_vmapple() {
            // Skip `virtio-rng-pci` on `-M vmapple`: `vmapple-cfg` provides boot entropy natively
            // and macOS 27 `AppleVirtIO` hangs/leaks on generic `virtio-rng-pci`.
            args.extend(["-device".to_string(), "virtio-rng-pci".to_string()]);
        } else if let BootConfig::Vmapple {
            serial: Some(ref hw_serial),
            ..
        } = self.boot
            && !hw_serial.is_empty()
        {
            args.extend([
                "-global".to_string(),
                format!("vmapple-cfg.serial={hw_serial}"),
            ]);
        }

        if self.plan.effective_guest == GuestPlatform::MacosAmd64 {
            args.extend([
                "-global".to_string(),
                "ICH9-LPC.disable_s3=1".to_string(),
                "-global".to_string(),
                "ICH9-LPC.disable_s4=1".to_string(),
                "-global".to_string(),
                "ICH9-LPC.acpi-pci-hotplug-with-bridge-support=off".to_string(),
                "-smbios".to_string(),
                "type=2".to_string(),
                "-device".to_string(),
                format!("isa-applesmc,osk={}", decode_applesmc_osk()),
            ]);
        }

        let need_ramfb = !self.is_vmapple()
            && (self.enable_ramfb
                || matches!(
                    self.plan.effective_guest,
                    GuestPlatform::WindowsAmd64
                        | GuestPlatform::WindowsArm64
                        | GuestPlatform::MacosAmd64
                )
                || self.vnc.is_some());
        if need_ramfb {
            args.push("-device".to_string());
            args.push("ramfb".to_string());
        }

        if let Some(ref vnc_cfg) = self.vnc {
            args.push("-vnc".to_string());
            args.push(vnc_cfg.to_qemu_arg()?);
            args.extend([
                "-device".to_string(),
                "qemu-xhci,id=vncxhci".to_string(),
                "-device".to_string(),
                "usb-kbd,bus=vncxhci.0".to_string(),
                "-device".to_string(),
                "usb-tablet,bus=vncxhci.0".to_string(),
            ]);
        }

        // 5. Boot Loader (Direct Kernel or UEFI pflash)
        self.append_boot_args(&mut args);

        // 6. Dedicated IOThreads (`io0` root + `io1` volumes) & Storage Slots
        self.append_storage_args(&mut args)?;

        // 7. L3 `vhost-user-fs` Host Bind Mounts
        for (idx, desc) in self.vhost_user_fs.iter().enumerate() {
            let chardev_id = format!("vfs{idx}");
            args.push("-chardev".to_string());
            args.push(format!(
                "socket,id={chardev_id},path={}",
                escape_qemu_path(&desc.socket_path)
            ));
            args.push("-device".to_string());
            args.push(desc.qemu_device_arg(&chardev_id));
        }

        // 8. Virtual Networking
        if self.networks.is_empty() {
            args.push("-nic".to_string());
            args.push("none".to_string());
            if self.is_vmapple() {
                // macOS 26/27 time sync & configd expect an `en0` Ethernet device even offline.
                args.push("-device".to_string());
                args.push("virtio-net-pci,id=net0,mac=02:4f:00:00:00:02,romfile=".to_string());
            }
        } else {
            for (idx, net) in self.networks.iter().enumerate() {
                let mut net_args = net.qemu_args(&format!("net{idx}"));
                if self.nic_model == NicModel::E1000e && net_args.len() >= 4 {
                    let mac_str = oskit_net::format_mac(net.mac());
                    net_args[3] = format!("e1000e,netdev=net{idx},mac={mac_str}");
                }
                args.extend(net_args);
            }
        }

        // 9. Control-Plane Channels: `virtio-serial-pci` (or driverless `isa-serial` COM2),
        //    plus optional Linux `vhost-vsock-pci`.
        //    Note: SerialConsole (`serial0`, COM1 `0x3f8`) MUST be emitted before any second
        //    `isa-serial` so the agent UART always lands deterministically on COM2 (`0x2f8` / `/dev/cu.serial2`).
        match &self.serial_console {
            SerialConsole::Null => {
                args.push("-serial".to_string());
                args.push("null".to_string());
            }
            SerialConsole::File(path) => {
                args.push("-chardev".to_string());
                args.push(format!("file,id=serial0,path={}", escape_qemu_path(path)));
                args.push("-serial".to_string());
                args.push("chardev:serial0".to_string());
            }
            SerialConsole::UnixSocket(path) => {
                args.push("-chardev".to_string());
                args.push(format!(
                    "socket,id=serial0,path={},server=on,wait=off",
                    escape_qemu_path(path)
                ));
                args.push("-serial".to_string());
                args.push("chardev:serial0".to_string());
            }
        }

        let skip_virtio_serial_for_macos_vsock = matches!(
            self.plan.effective_guest,
            GuestPlatform::MacosAmd64 | GuestPlatform::MacosArm64
        ) && self.vsock_cid.is_some()
            && self.agent_transport == AgentTransportKind::VirtioSerial;
        if let Some(ref serial_ep) = self.agent_serial
            && !skip_virtio_serial_for_macos_vsock
        {
            args.push("-chardev".to_string());
            args.push(serial_ep.to_chardev_arg("agent0"));
            match self.agent_transport {
                AgentTransportKind::VirtioSerial => {
                    if self.is_vmapple() {
                        args.push("-device".to_string());
                        args.push(format!(
                            "oskit-vsock-pci,id=vsock0,guest-cid=3,guest-port={},chardev=agent0",
                            oskit_proto::MACOS_ARM64_VSOCK_PORT
                        ));
                    } else {
                        args.push("-device".to_string());
                        args.push("virtio-serial-pci,id=vser0".to_string());
                        args.push("-device".to_string());
                        args.push(format!(
                            "virtserialport,bus=vser0.0,chardev=agent0,name={VIRTIO_SERIAL_NAME}"
                        ));
                    }
                }
                AgentTransportKind::IsaSerial => {
                    if self.plan.effective_guest.arch() == Arch::Arm64 {
                        // ARM `virt` has no ISA bus; a second `-serial` instantiates `VIRT_UART1`
                        // (PL011 at 0x09040000, exposed as `/dev/ttyAMA1` in DTB and `COM2` in ACPI).
                        args.push("-serial".to_string());
                        args.push("chardev:agent0".to_string());
                    } else {
                        args.push("-device".to_string());
                        args.push("isa-serial,chardev=agent0".to_string());
                    }
                }
            }
        }

        if let Some(cid) = self.vsock_cid {
            if cid <= 2 {
                return Err(VmmError::InvalidConfig(format!(
                    "vhost-vsock guest-cid must be >= 3 (got {cid})"
                )));
            }
            args.push("-device".to_string());
            args.push(format!("vhost-vsock-pci,id=vsock0,guest-cid={cid}"));
        }

        // 10. QMP
        if let Some(ref qmp) = self.qmp {
            args.push("-qmp".to_string());
            args.push(qmp.to_qemu_arg());
        }

        // 11. Pause & Incoming Restore State
        // Note: In `WarmRestore` mode we ALWAYS emit `-S` so vCPUs stay paused after
        // `migrate-incoming` finishes until QMP `blockdev-reopen` swaps in instance disks
        // and explicitly calls `cont`.
        let needs_pause =
            self.start_paused || matches!(self.memory_mode, MemoryBackendMode::WarmRestore { .. });
        if needs_pause {
            args.push("-S".to_string());
        }

        if let MemoryBackendMode::WarmRestore { incoming, .. } = &self.memory_mode {
            args.push("-incoming".to_string());
            match incoming {
                IncomingSource::Defer => args.push("defer".to_string()),
                IncomingSource::File(path) => {
                    args.push(format!("file:{}", path.to_string_lossy()))
                }
            }
        }

        args.extend(self.extra_args.iter().cloned());
        Ok(args)
    }

    fn append_machine_and_accel(&self, args: &mut Vec<String>) {
        if self.is_vmapple() {
            let ecid = match &self.boot {
                BootConfig::Vmapple { ecid, .. } if *ecid != 0 => *ecid,
                _ => 0x1234_5678_9abc_def0,
            };
            let mut machine = format!("vmapple,uuid=0x{ecid:016x}");
            if self.plan.backend == AccelBackend::Kvm {
                machine.push_str(",accel=kvm");
            }
            args.push("-M".to_string());
            args.push(machine);

            match self.plan.backend {
                AccelBackend::Kvm | AccelBackend::AppleVz | AccelBackend::ExternalProvider => {}
                AccelBackend::Hvf => {
                    args.push("-accel".to_string());
                    args.push("hvf,kernel-irqchip=on".to_string());
                }
                AccelBackend::Rootstock => {
                    args.push("-accel".to_string());
                    if let Some(ref store) = self.rootstock_store_path {
                        args.push(format!("rootstock,store={}", escape_qemu_path(store)));
                    } else {
                        args.push("rootstock".to_string());
                    }
                }
                other => {
                    if let Some(spec) = other.qemu_accel_spec() {
                        args.push("-accel".to_string());
                        args.push(spec);
                    }
                }
            }
            return;
        }

        // QEMU 11.2 forbids combining `-M ...,accel=...` with `-accel ...` on the same command line.
        // Backends without sub-options (`Kvm`, `Hvf`) embed `accel=` directly in `-M`;
        // backends with sub-options (`Whpx`, `Rootstock`, `Mttcg`) emit `-M` without `accel=` followed by `-accel`.
        let inline_accel = match self.plan.backend {
            AccelBackend::Kvm => Some("kvm"),
            AccelBackend::Hvf => Some("hvf"),
            AccelBackend::Whpx { .. }
            | AccelBackend::Rootstock
            | AccelBackend::Mttcg { .. }
            | AccelBackend::AppleVz
            | AccelBackend::ExternalProvider => None,
        };

        match self.plan.effective_guest.arch() {
            Arch::Amd64 => {
                let mut machine = String::from("q35");
                if let Some(acc) = inline_accel {
                    machine.push_str(&format!(",accel={acc}"));
                }
                if self.plan.effective_guest == GuestPlatform::MacosAmd64
                    && self.plan.backend == AccelBackend::Kvm
                {
                    machine.push_str(",kernel-irqchip=on");
                } else {
                    machine.push_str(",kernel-irqchip=split");
                }
                if matches!(self.plan.backend, AccelBackend::Whpx { .. }) {
                    machine.push_str(",pic=off,smm=off");
                }
                args.push("-M".to_string());
                args.push(machine);
            }
            Arch::Arm64 => {
                let mut machine = String::from("virt");
                if let Some(acc) = inline_accel {
                    machine.push_str(&format!(",accel={acc}"));
                }
                machine.push_str(&format!(",gic-version={}", self.gic_version.as_qemu_str()));
                args.push("-M".to_string());
                args.push(machine);
            }
        }

        if inline_accel.is_none() {
            if self.plan.backend == AccelBackend::Rootstock {
                args.push("-accel".to_string());
                if let Some(ref store) = self.rootstock_store_path {
                    args.push(format!("rootstock,store={}", escape_qemu_path(store)));
                } else {
                    args.push("rootstock".to_string());
                }
            } else if let Some(accel_arg) = self.plan.backend.qemu_accel_spec() {
                args.push("-accel".to_string());
                args.push(accel_arg);
            }
        }
    }

    fn append_memory_backend(&self, args: &mut Vec<String>) {
        let use_ksm = self.mem_merge
            && matches!(
                self.plan.host,
                HostPlatform::LinuxAmd64 | HostPlatform::LinuxArm64
            );
        let merge_sfx = if use_ksm { ",merge=on" } else { "" };

        args.push("-m".to_string());
        args.push(format!("{}M", self.memory_mib));

        args.push("-object".to_string());
        match &self.memory_mode {
            MemoryBackendMode::ColdRam => {
                if !self.vhost_user_fs.is_empty() {
                    if matches!(
                        self.plan.host,
                        HostPlatform::LinuxAmd64 | HostPlatform::LinuxArm64
                    ) {
                        args.push(format!(
                            "memory-backend-memfd,id=ram0,size={}M,share=on{merge_sfx}",
                            self.memory_mib
                        ));
                    } else if matches!(
                        self.plan.host,
                        HostPlatform::DarwinAmd64 | HostPlatform::DarwinArm64
                    ) {
                        let mem_path = self
                            .shared_ram_path
                            .clone()
                            .or_else(|| {
                                self.vhost_user_fs.first().and_then(|d| {
                                    d.socket_path.parent().map(|p| p.join("cold-ram.bin"))
                                })
                            })
                            .unwrap_or_else(|| PathBuf::from("cold-ram.bin"));
                        args.push(format!(
                            "memory-backend-file,id=ram0,size={}M,mem-path={},share=on",
                            self.memory_mib,
                            escape_qemu_path(&mem_path)
                        ));
                    } else {
                        args.push(format!(
                            "memory-backend-ram,id=ram0,size={}M",
                            self.memory_mib
                        ));
                    }
                } else {
                    args.push(format!(
                        "memory-backend-ram,id=ram0,size={}M{merge_sfx}",
                        self.memory_mib
                    ));
                }
            }
            MemoryBackendMode::WarmupCapture { staging_ram_path } => {
                args.push(format!(
                    "memory-backend-file,id=ram0,size={}M,mem-path={},share=on,prealloc=off",
                    self.memory_mib,
                    escape_qemu_path(staging_ram_path)
                ));
            }
            MemoryBackendMode::WarmRestore {
                readonly_ram_path, ..
            } => {
                if readonly_ram_path.as_os_str().is_empty() {
                    args.push(format!(
                        "memory-backend-ram,id=ram0,size={}M{merge_sfx}",
                        self.memory_mib
                    ));
                } else {
                    args.push(format!(
                        "memory-backend-file,id=ram0,size={}M,mem-path={},share=off,readonly=on,rom=off{merge_sfx}",
                        self.memory_mib,
                        escape_qemu_path(readonly_ram_path)
                    ));
                }
            }
        }

        args.push("-machine".to_string());
        if use_ksm {
            args.push("memory-backend=ram0,mem-merge=on".to_string());
        } else {
            args.push("memory-backend=ram0".to_string());
        }
    }

    fn append_boot_args(&self, args: &mut Vec<String>) {
        match &self.boot {
            BootConfig::None => {}
            BootConfig::DirectKernel {
                kernel,
                initrd,
                cmdline,
            } => {
                if matches!(
                    self.plan.effective_guest,
                    GuestPlatform::LinuxAmd64
                        | GuestPlatform::AndroidAmd64
                        | GuestPlatform::OpenHarmonyAmd64
                ) && self.vnc.is_none()
                    && self
                        .share_dir
                        .as_ref()
                        .is_some_and(|d| d.join("qboot.rom").is_file())
                {
                    args.push("-bios".to_string());
                    args.push("qboot.rom".to_string());
                }
                args.push("-kernel".to_string());
                args.push(kernel.to_string_lossy().into_owned());
                if let Some(initrd_path) = initrd {
                    args.push("-initrd".to_string());
                    args.push(initrd_path.to_string_lossy().into_owned());
                }
                if !cmdline.is_empty() {
                    args.push("-append".to_string());
                    args.push(cmdline.clone());
                }
            }
            BootConfig::Uefi { code, vars } => {
                args.push("-drive".to_string());
                args.push(format!(
                    "if=pflash,format=raw,unit=0,readonly=on,file={}",
                    escape_qemu_path(code)
                ));
                args.push("-drive".to_string());
                args.push(format!(
                    "if=pflash,format=raw,unit=1,file={}",
                    escape_qemu_path(vars)
                ));
            }
            BootConfig::Vmapple {
                bios,
                config_bundle,
                ..
            } => {
                args.push("-bios".to_string());
                args.push(bios.to_string_lossy().into_owned());
                // Do not overwrite restored guest physical RAM at 0x120000000 during WarmRestore.
                if !matches!(self.memory_mode, MemoryBackendMode::WarmRestore { .. })
                    && let Some(bundle) = config_bundle
                {
                    args.push("-device".to_string());
                    args.push(format!(
                        "loader,file={},addr=0x120000000,force-raw=on",
                        escape_qemu_path(bundle)
                    ));
                }
            }
        }
    }

    fn append_storage_args(&self, args: &mut Vec<String>) -> VmmResult<()> {
        // Always register dedicated IOThreads `io0` (root disk) and `io1` (data/cache volumes).
        args.push("-object".to_string());
        args.push(format!("iothread,id={ROOT_IOTHREAD_ID}"));
        args.push("-object".to_string());
        args.push(format!("iothread,id={VOLUME_IOTHREAD_ID}"));

        // Optional read-only OpenCore GPT+ESP boot image (`bootindex=0`) for `macos/amd64`.
        if let Some(ref esp_path) = self.opencore_esp {
            args.push("-drive".to_string());
            args.push(format!(
                "id=opencore,if=none,format=raw,readonly=on,file={}",
                escape_qemu_path(esp_path)
            ));
            args.push("-device".to_string());
            args.push("virtio-blk-pci,id=vblk-opencore,drive=opencore,bootindex=0".to_string());
        }

        // For `-M vmapple`, attach trimmed auxiliary storage as both pflash unit 0 (via a
        // read-only raw view over `vmapple-aux` to avoid write-lock conflicts) and `vmapple-virtio-blk-pci,variant=aux`.
        let vmapple_mode = if let BootConfig::Vmapple { ref aux, .. } = self.boot {
            args.push("-blockdev".to_string());
            args.push(
                json!({
                    "driver": "file",
                    "node-name": "vmapple-aux-file",
                    "filename": aux.to_string_lossy(),
                })
                .to_string(),
            );
            args.push("-blockdev".to_string());
            args.push(
                json!({
                    "driver": "raw",
                    "node-name": "vmapple-aux",
                    "file": "vmapple-aux-file",
                })
                .to_string(),
            );
            args.push("-drive".to_string());
            args.push(
                "if=pflash,unit=0,format=raw,readonly=on,file.driver=raw,file.file=vmapple-aux"
                    .to_string(),
            );
            args.push("-device".to_string());
            args.push("vmapple-virtio-blk-pci,id=vblk-aux,variant=aux,drive=vmapple-aux".to_string());
            true
        } else {
            false
        };

        match &self.storage {
            StorageLayout::Direct { root, volumes } => {
                // ARM `virt` has no ICH9 southbridge; map driverless `Ahci` requests to `Nvme`.
                let effective_bus = if self.plan.effective_guest.arch() == Arch::Arm64
                    && self.cold_disk_bus == ColdDiskBus::Ahci
                {
                    ColdDiskBus::Nvme
                } else {
                    self.cold_disk_bus
                };
                if !vmapple_mode
                    && effective_bus == ColdDiskBus::Ahci
                    && (root.is_some() || !volumes.is_empty())
                {
                    args.push("-device".to_string());
                    args.push("ich9-ahci,id=ahci0".to_string());
                }
                let mut ahci_port = 0usize;
                let emit_direct_dev = |disk: &DiskAttachment,
                                       node: &str,
                                       boot: bool,
                                       port: &mut usize|
                 -> String {
                    let boot_sfx = if boot { ",bootindex=1" } else { "" };
                    match effective_bus {
                        ColdDiskBus::VirtioBlk => format!("{}{boot_sfx}", disk.qemu_device_arg(node)),
                        ColdDiskBus::Nvme => {
                            format!("nvme,drive={node},serial={}{boot_sfx}", disk.serial)
                        }
                        ColdDiskBus::Ahci => {
                            let p = *port;
                            *port += 1;
                            format!("ide-hd,bus=ahci0.{p},drive={node}{boot_sfx}")
                        }
                    }
                };
                if let Some(root_disk) = root {
                    let node = "drive-root";
                    let blockdev_str = serde_json::to_string(&root_disk.qemu_blockdev_json(node))
                        .map_err(|e| VmmError::InvalidConfig(e.to_string()))?;
                    args.push("-blockdev".to_string());
                    args.push(blockdev_str);
                    if vmapple_mode {
                        args.push("-drive".to_string());
                        args.push(format!(
                            "if=pflash,unit=1,format=raw,readonly=on,file.driver=raw,file.file={node}"
                        ));
                        args.push("-device".to_string());
                        args.push(format!(
                            "vmapple-virtio-blk-pci,id=vblk-root,variant=root,drive={node}"
                        ));
                    } else {
                        args.push("-device".to_string());
                        args.push(emit_direct_dev(root_disk, node, true, &mut ahci_port));
                    }
                } else if vmapple_mode {
                    // Ensure `vmapple-bdif` always sees pflash unit 1 even on diskless QMP probes.
                    args.push("-blockdev".to_string());
                    args.push(
                        "driver=null-co,node-name=vmapple-empty-root,read-zeroes=on,size=65536"
                            .to_string(),
                    );
                    args.push("-drive".to_string());
                    args.push(
                        "if=pflash,unit=1,format=raw,readonly=on,file.driver=raw,file.file=vmapple-empty-root"
                            .to_string(),
                    );
                }
                for (idx, vol) in volumes.iter().enumerate() {
                    let node = format!("drive-vol{idx}");
                    let blockdev_str = serde_json::to_string(&vol.qemu_blockdev_json(&node))
                        .map_err(|e| VmmError::InvalidConfig(e.to_string()))?;
                    args.push("-blockdev".to_string());
                    args.push(blockdev_str);
                    args.push("-device".to_string());
                    args.push(emit_direct_dev(vol, &node, false, &mut ahci_port));
                }
            }
            StorageLayout::PreattachedSlots { slots } => {
                let num_queues = resolve_num_queues(self.cpus);
                for (slot_idx, spec) in slots.iter().enumerate() {
                    let null_node = slot_null_node_name(slot_idx);
                    let slot_node = slot_node_name(slot_idx);
                    let dev_id = slot_device_id(slot_idx);
                    let serial = slot_serial(slot_idx);
                    let iothread = slot_iothread_id(slot_idx);

                    match spec {
                        PreattachedSlotSpec::NullCo { size_bytes } => {
                            let sz = (*size_bytes).max(4096);
                            args.push("-blockdev".to_string());
                            args.push(format!(
                                "driver=null-co,node-name={null_node},read-zeroes=on,size={sz}"
                            ));
                            args.push("-blockdev".to_string());
                            args.push(
                                json!({
                                    "driver": "raw",
                                    "node-name": slot_node,
                                    "file": null_node,
                                })
                                .to_string(),
                            );
                        }
                        PreattachedSlotSpec::Disk(disk) => {
                            let sz = disk.virtual_size_bytes.max(4096);
                            let init_node = slot_init_node_name(slot_idx);
                            // Also pre-register `slot<N>-null` of exact virtual size so pre-snapshot
                            // `blockdev-reopen` can swap `slot0` cleanly back to `slot0-null`.
                            args.push("-blockdev".to_string());
                            args.push(format!(
                                "driver=null-co,node-name={null_node},read-zeroes=on,size={sz}"
                            ));
                            let disk_json = serde_json::to_string(&disk.qemu_blockdev_json(&init_node))
                                .map_err(|e| VmmError::InvalidConfig(e.to_string()))?;
                            args.push("-blockdev".to_string());
                            args.push(disk_json);
                            args.push("-blockdev".to_string());
                            args.push(
                                json!({
                                    "driver": "raw",
                                    "node-name": slot_node,
                                    "read-only": disk.readonly,
                                    "file": init_node,
                                })
                                .to_string(),
                            );
                        }
                    }

                    if vmapple_mode && slot_idx == 0 {
                        args.push("-drive".to_string());
                        args.push(format!(
                            "if=pflash,unit=1,format=raw,readonly=on,file.driver=raw,file.file={slot_node}"
                        ));
                        args.push("-device".to_string());
                        args.push(format!(
                            "vmapple-virtio-blk-pci,id={dev_id},variant=root,drive={slot_node}"
                        ));
                    } else {
                        let boot_suffix = if slot_idx == 0 { ",bootindex=1" } else { "" };
                        // Primary slots (`slot0` root + `slot1..=3` common data volumes) keep full
                        // multi-queue throughput; overflow slots (`slot4..=15`) use a single lean
                        // queue to cut PCI/MSI-X/virtqueue setup overhead during boot & restore.
                        let (slot_queues, slot_queue_size) = if slot_idx < 4 {
                            (num_queues, DEFAULT_QUEUE_SIZE)
                        } else {
                            (1, 64)
                        };
                        args.push("-device".to_string());
                        args.push(format!(
                            "virtio-blk-pci,id={dev_id},drive={slot_node},iothread={iothread},num-queues={slot_queues},queue-size={slot_queue_size},write-cache=on,serial={serial}{boot_suffix}"
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Locates a fallback QEMU data directory containing `keymaps/en-us` when `share_dir` omits
/// keymaps (required by QEMU 11.2's `-vnc` keyboard layout initialization).
fn discover_vnc_keymap_dir(share_dir: &Path) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    for anc in share_dir.ancestors().take(3) {
        candidates.push(anc.join("share/qemu"));
        candidates.push(anc.join("share"));
    }
    #[cfg(windows)]
    {
        candidates.push(PathBuf::from(r"C:\Program Files\qemu\share"));
    }
    #[cfg(not(windows))]
    {
        candidates.push(PathBuf::from("/usr/share/qemu"));
        candidates.push(PathBuf::from("/usr/local/share/qemu"));
        candidates.push(PathBuf::from("/opt/homebrew/share/qemu"));
    }
    candidates
        .into_iter()
        .find(|d| d != share_dir && d.join("keymaps").join("en-us").is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{GuestPlatform, HostPlatform, MacosArm64Policy};

    #[test]
    fn is_vmapple_stays_consistent_with_boot_config_vmapple() {
        let plan = AccelPlan::resolve_with_policy(
            HostPlatform::LinuxAmd64,
            GuestPlatform::MacosArm64,
            MacosArm64Policy::UniversalVmapple,
        )
        .unwrap();

        // Without BootConfig::Vmapple, builder must not half-enable `-M vmapple` without vmapple aux/storage.
        let none_builder = QemuCommandBuilder::new(plan.clone(), 2, 2048).boot(BootConfig::None);
        assert!(!none_builder.is_vmapple());
        let none_args = none_builder.build().unwrap().join(" ");
        assert!(!none_args.contains("-M vmapple"));

        // With BootConfig::Vmapple, builder enables `-M vmapple` and matching vmapple storage consistently.
        let vmapple_builder = QemuCommandBuilder::new(plan, 2, 2048).boot(BootConfig::Vmapple {
            bios: PathBuf::from("/tmp/ambrosia.bin"),
            aux: PathBuf::from("/tmp/aux.img"),
            config_bundle: None,
            ecid: 0x1234,
            serial: None,
        });
        assert!(vmapple_builder.is_vmapple());
        let vmapple_args = vmapple_builder.build().unwrap().join(" ");
        assert!(vmapple_args.contains("-M vmapple,uuid=0x0000000000001234"));
        assert!(vmapple_args.contains("vmapple-virtio-blk-pci,id=vblk-aux"));
    }

    #[test]
    fn vnc_auto_resolve_rotates_starting_ports() {
        let cfg = VncConfig::AutoTcp {
            host: "127.0.0.1".to_string(),
        };
        let p1 = match cfg.resolve().unwrap() {
            VncConfig::Tcp { port, .. } => port,
            other => panic!("expected Tcp, got {other:?}"),
        };
        let p2 = match cfg.resolve().unwrap() {
            VncConfig::Tcp { port, .. } => port,
            other => panic!("expected Tcp, got {other:?}"),
        };
        assert_ne!(p1, p2, "consecutive AutoTcp resolves should rotate probe offsets");
    }

    #[test]
    fn ksm_mem_merge_emits_linux_flags_only_when_enabled() {
        let linux_plan =
            AccelPlan::resolve(HostPlatform::LinuxAmd64, GuestPlatform::LinuxAmd64).unwrap();

        // Default off: no `mem-merge=on` or `merge=on`.
        let default_args = QemuCommandBuilder::new(linux_plan.clone(), 2, 512)
            .build()
            .unwrap()
            .join(" ");
        assert!(!default_args.contains("mem-merge=on"));
        assert!(!default_args.contains("merge=on"));

        // Enabled on Linux ColdRam.
        let cold_ksm = QemuCommandBuilder::new(linux_plan.clone(), 2, 512)
            .mem_merge(true)
            .build()
            .unwrap()
            .join(" ");
        assert!(cold_ksm.contains("memory-backend-ram,id=ram0,size=512M,merge=on"));
        assert!(cold_ksm.contains("-machine memory-backend=ram0,mem-merge=on"));

        // Enabled on Linux WarmRestore (memory-backend-file).
        let warm_ksm = QemuCommandBuilder::new(linux_plan, 2, 512)
            .mem_merge(true)
            .memory_mode(MemoryBackendMode::WarmRestore {
                readonly_ram_path: PathBuf::from("/var/lib/oskit/ram.bin"),
                incoming: IncomingSource::Defer,
            })
            .build()
            .unwrap()
            .join(" ");
        assert!(warm_ksm.contains(
            "memory-backend-file,id=ram0,size=512M,mem-path=/var/lib/oskit/ram.bin,share=off,readonly=on,rom=off,merge=on"
        ));
        assert!(warm_ksm.contains("-machine memory-backend=ram0,mem-merge=on"));

        // Non-Linux host ignores `mem_merge(true)`.
        let mac_plan =
            AccelPlan::resolve(HostPlatform::DarwinArm64, GuestPlatform::LinuxAmd64).unwrap();
        let mac_args = QemuCommandBuilder::new(mac_plan, 2, 512)
            .mem_merge(true)
            .build()
            .unwrap()
            .join(" ");
        assert!(!mac_args.contains("mem-merge=on"));
        assert!(!mac_args.contains("merge=on"));
    }

    #[test]
    fn preattached_with_disks_emits_16_slots_for_forkable_cold_boot() {
        let linux_plan =
            AccelPlan::resolve(HostPlatform::LinuxAmd64, GuestPlatform::LinuxAmd64).unwrap();
        let layout = StorageLayout::preattached_with_disks(None, Vec::new(), 64 * 1024 * 1024)
            .unwrap();
        let args = QemuCommandBuilder::new(linux_plan, 2, 512)
            .storage(layout)
            .build()
            .unwrap()
            .join(" ");
        assert!(args.contains("id=vblk-slot0,drive=slot0"));
        assert!(args.contains("id=vblk-slot15,drive=slot15"));
    }
}
