//! Optional Linux kernel-bypass `tap-vhost` detection, persistent TAP lifecycle
//! configuration, and QEMU network backend attachment descriptor for `oskit-vmm`.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::wire::{DEFAULT_MTU, format_mac, validate_mtu};

/// Default virtio-net ring size for high-throughput QEMU attachments.
pub const DEFAULT_QUEUE_SIZE: u16 = 1024;
/// Default queue count for `tap-vhost` multiqueue devices.
pub const DEFAULT_TAP_QUEUES: u16 = 4;
/// Maximum Linux network interface name length excluding trailing NUL (`IFNAMSIZ - 1`).
pub const MAX_TAP_IFNAME_LEN: usize = 15;

/// Diagnostic error returned when probing, validating, or provisioning `tap-vhost`.
#[derive(Debug, thiserror::Error)]
pub enum TapError {
    #[error("tap-vhost network driver is only supported on Linux hosts (current platform: {os})")]
    UnsupportedPlatform { os: String },

    #[error("tap-vhost permission/capability check failed (missing: {}): {hint}", missing.join(", "))]
    PermissionDenied {
        missing: Vec<String>,
        hint: String,
    },

    #[error("kernel device {device} is unavailable: {source}")]
    DeviceUnavailable {
        device: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid tap-vhost configuration: {0}")]
    InvalidConfig(String),

    #[error("TAP ioctl {op} on '{ifname}' failed: {source}")]
    Ioctl {
        op: &'static str,
        ifname: String,
        #[source]
        source: std::io::Error,
    },
}

/// Host kernel capabilities for Linux `TAP + vhost-net` bypass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TapVhostAvailability {
    pub tun_available: bool,
    pub vhost_net_available: bool,
    pub has_net_admin: bool,
}

impl TapVhostAvailability {
    /// Returns true when the host can attach a `TAP + vhost-net` backend.
    pub fn is_supported(&self) -> bool {
        self.tun_available && self.vhost_net_available && self.has_net_admin
    }

    /// Returns missing prerequisite labels in deterministic order.
    pub fn missing_prerequisites(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if !self.tun_available {
            missing.push("/dev/net/tun rw access".to_string());
        }
        if !self.vhost_net_available {
            missing.push("/dev/vhost-net rw access".to_string());
        }
        if !self.has_net_admin {
            missing.push("CAP_NET_ADMIN".to_string());
        }
        missing
    }

    /// Produces a human-readable diagnostic summary for `doctor` and CLI error messages.
    pub fn diagnostic_message(&self) -> String {
        #[cfg(not(target_os = "linux"))]
        {
            format!(
                "tap-vhost is only supported on Linux hosts (current platform: {})",
                std::env::consts::OS
            )
        }
        #[cfg(target_os = "linux")]
        {
            if self.is_supported() {
                "tap-vhost available (/dev/net/tun, /dev/vhost-net, CAP_NET_ADMIN)".to_string()
            } else {
                format!(
                    "tap-vhost unavailable (missing: {}); grant CAP_NET_ADMIN (e.g. `sudo setcap cap_net_admin+ep <oskit-bin>`) and ensure read/write access to /dev/net/tun and /dev/vhost-net",
                    self.missing_prerequisites().join(", ")
                )
            }
        }
    }

    /// Validates that `tap-vhost` can be used on the current host, returning a typed
    /// [`TapError::UnsupportedPlatform`] on non-Linux hosts or [`TapError::PermissionDenied`]
    /// with actionable remediation hints on unprivileged Linux hosts.
    pub fn ensure_supported(&self) -> Result<(), TapError> {
        #[cfg(not(target_os = "linux"))]
        {
            return Err(TapError::UnsupportedPlatform {
                os: std::env::consts::OS.to_string(),
            });
        }
        #[cfg(target_os = "linux")]
        {
            if self.is_supported() {
                Ok(())
            } else {
                Err(TapError::PermissionDenied {
                    missing: self.missing_prerequisites(),
                    hint: "grant CAP_NET_ADMIN (e.g. `sudo setcap cap_net_admin+ep <oskit-bin>` or run as root) and ensure /dev/net/tun and /dev/vhost-net are accessible (modprobe tun vhost_net)".to_string(),
                })
            }
        }
    }
}

/// Probes `/dev/net/tun`, `/dev/vhost-net`, and `CAP_NET_ADMIN` availability on Linux.
///
/// On non-Linux hosts, always reports unavailable.
pub fn detect_tap_vhost() -> TapVhostAvailability {
    #[cfg(target_os = "linux")]
    {
        let tun_available = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .is_ok();
        let vhost_net_available = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/vhost-net")
            .is_ok();
        let has_net_admin = check_cap_net_admin();
        TapVhostAvailability {
            tun_available,
            vhost_net_available,
            has_net_admin,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        TapVhostAvailability {
            tun_available: false,
            vhost_net_available: false,
            has_net_admin: false,
        }
    }
}

/// Probes host `tap-vhost` support and returns an actionable error if unsupported.
pub fn ensure_tap_vhost_available() -> Result<TapVhostAvailability, TapError> {
    let avail = detect_tap_vhost();
    avail.ensure_supported()?;
    Ok(avail)
}

#[cfg(target_os = "linux")]
fn check_cap_net_admin() -> bool {
    // Effective UID 0 holds CAP_NET_ADMIN unless dropped from CapEff; verify CapEff bit 12.
    const CAP_NET_ADMIN_BIT: u32 = 12;
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(hex) = line.strip_prefix("CapEff:") {
                if let Ok(mask) = u64::from_str_radix(hex.trim(), 16) {
                    return (mask & (1u64 << CAP_NET_ADMIN_BIT)) != 0;
                }
            }
        }
    }
    unsafe { libc::geteuid() == 0 }
}

/// Validates a Linux TAP interface name (`1..=15` safe ASCII characters, allowing `%d` kernel template).
pub fn validate_tap_ifname(ifname: &str) -> Result<(), TapError> {
    if ifname.is_empty() {
        return Err(TapError::InvalidConfig(
            "TAP interface name cannot be empty".to_string(),
        ));
    }
    if ifname.len() > MAX_TAP_IFNAME_LEN {
        return Err(TapError::InvalidConfig(format!(
            "TAP interface name '{ifname}' exceeds {MAX_TAP_IFNAME_LEN} bytes (IFNAMSIZ - 1)"
        )));
    }
    if ifname == "." || ifname == ".." {
        return Err(TapError::InvalidConfig(format!(
            "invalid TAP interface name '{ifname}'"
        )));
    }
    let valid_chars = ifname.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'%')
    });
    if !valid_chars {
        return Err(TapError::InvalidConfig(format!(
            "TAP interface name '{ifname}' contains invalid characters"
        )));
    }
    Ok(())
}

/// Validates parameters and constructs a [`NetBackendAttachment::TapVhost`] descriptor.
pub fn build_tap_vhost_attachment(
    ifname: impl Into<String>,
    mac: [u8; 6],
    mtu: u16,
    queues: u16,
) -> Result<NetBackendAttachment, TapError> {
    let ifname = ifname.into();
    validate_tap_ifname(&ifname)?;
    if ifname.contains('%') {
        return Err(TapError::InvalidConfig(format!(
            "QEMU TapVhost attachment requires a concrete resolved interface name, got template '{ifname}'"
        )));
    }
    validate_mtu(mtu).map_err(|e| TapError::InvalidConfig(e.to_string()))?;
    if queues == 0 {
        return Err(TapError::InvalidConfig(
            "tap-vhost queue count must be >= 1".to_string(),
        ));
    }
    Ok(NetBackendAttachment::TapVhost {
        ifname,
        mac,
        mtu,
        queues,
    })
}

/// Configuration for provisioning a Linux `TAP + vhost-net` host interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TapVhostConfig {
    /// Optional explicit interface name (or `osktap%d` template). Defaults to `osktap%d`.
    pub ifname: Option<String>,
    /// Guest virtual NIC MAC address.
    pub mac: [u8; 6],
    /// Negotiated link MTU (defaults to `DEFAULT_MTU` = 9000).
    pub mtu: u16,
    /// Multiqueue count for `vhost-net` (defaults to `DEFAULT_TAP_QUEUES` = 4).
    pub queues: u16,
    /// Optional host-side IPv4 gateway address and CIDR prefix length (e.g. `(10.88.0.1, 16)`).
    pub host_ipv4: Option<(Ipv4Addr, u8)>,
    /// Automatically bring the TAP interface `IFF_UP` after creation.
    pub bring_up: bool,
    /// Keep the persistent TAP interface after [`TapVhostHandle`] is dropped.
    pub persist_after_drop: bool,
}

impl TapVhostConfig {
    /// Creates a default `MTU 9000`, 4-queue `tap-vhost` configuration for `mac`.
    pub fn new(mac: [u8; 6]) -> Self {
        Self {
            ifname: None,
            mac,
            mtu: DEFAULT_MTU,
            queues: DEFAULT_TAP_QUEUES,
            host_ipv4: None,
            bring_up: true,
            persist_after_drop: false,
        }
    }
}

/// RAII handle for a provisioned Linux persistent TAP interface paired with its
/// ready-to-use [`NetBackendAttachment::TapVhost`] descriptor for `oskit-vmm`.
#[derive(Debug)]
pub struct TapVhostHandle {
    ifname: String,
    queues: u16,
    attachment: NetBackendAttachment,
    persist_after_drop: bool,
    cleaned_up: bool,
}

impl TapVhostHandle {
    /// Resolved kernel TAP interface name (e.g. `osktap0`).
    pub fn ifname(&self) -> &str {
        &self.ifname
    }

    /// Ready-to-use `oskit-vmm` network backend attachment (`vhost=on`).
    pub fn attachment(&self) -> &NetBackendAttachment {
        &self.attachment
    }

    /// Explicitly removes the persistent TAP device from the Linux kernel.
    pub fn teardown(mut self) -> Result<(), TapError> {
        self.cleaned_up = true;
        #[cfg(target_os = "linux")]
        {
            destroy_persistent_tap_linux(&self.ifname, self.queues)?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = self.queues;
        }
        Ok(())
    }
}

impl Drop for TapVhostHandle {
    fn drop(&mut self) {
        if !self.cleaned_up && !self.persist_after_drop {
            self.cleaned_up = true;
            #[cfg(target_os = "linux")]
            {
                let _ = destroy_persistent_tap_linux(&self.ifname, self.queues);
            }
        }
    }
}

/// Opens `/dev/net/tun` & `/dev/vhost-net`, provisions and configures a persistent Linux TAP
/// interface matching `cfg`, and returns a [`TapVhostHandle`] carrying [`NetBackendAttachment`].
///
/// - On non-Linux platforms, always returns [`TapError::UnsupportedPlatform`].
/// - On unprivileged Linux hosts lacking `/dev/net/tun`, `/dev/vhost-net`, or `CAP_NET_ADMIN`,
///   returns [`TapError::PermissionDenied`] or [`TapError::DeviceUnavailable`] with diagnostics.
pub fn prepare_tap_vhost(cfg: &TapVhostConfig) -> Result<TapVhostHandle, TapError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        return Err(TapError::UnsupportedPlatform {
            os: std::env::consts::OS.to_string(),
        });
    }
    #[cfg(target_os = "linux")]
    {
        prepare_tap_vhost_linux(cfg)
    }
}

#[cfg(target_os = "linux")]
const TUNSETIFF: u32 = 0x4004_54ca;
#[cfg(target_os = "linux")]
const TUNSETPERSIST: u32 = 0x4004_54cb;
#[cfg(target_os = "linux")]
const TUNGETFEATURES: u32 = 0x8004_54cf;
#[cfg(target_os = "linux")]
const TUNSETVNETHDRSZ: u32 = 0x4004_54d8;

#[cfg(target_os = "linux")]
const IFF_TAP: libc::c_short = 0x0002;
#[cfg(target_os = "linux")]
const IFF_MULTI_QUEUE: libc::c_short = 0x0100;
#[cfg(target_os = "linux")]
const IFF_NO_PI: libc::c_short = 0x1000;
#[cfg(target_os = "linux")]
const IFF_ONE_QUEUE: libc::c_short = 0x2000;
#[cfg(target_os = "linux")]
const IFF_VNET_HDR: libc::c_short = 0x4000;

#[cfg(target_os = "linux")]
const SIOCGIFFLAGS: u32 = 0x8913;
#[cfg(target_os = "linux")]
const SIOCSIFFLAGS: u32 = 0x8914;
#[cfg(target_os = "linux")]
const SIOCSIFADDR: u32 = 0x8916;
#[cfg(target_os = "linux")]
const SIOCSIFNETMASK: u32 = 0x891c;
#[cfg(target_os = "linux")]
const SIOCSIFMTU: u32 = 0x8922;

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
union RawIfru {
    flags: libc::c_short,
    mtu: libc::c_int,
    addr: libc::sockaddr_in,
    _align: [usize; 3],
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct RawIfreq {
    ifr_name: [u8; 16],
    ifr_ifru: RawIfru,
}

#[cfg(target_os = "linux")]
impl RawIfreq {
    fn zeroed_with_name(name: &str) -> Self {
        let mut ifr = Self {
            ifr_name: [0u8; 16],
            ifr_ifru: RawIfru { _align: [0; 3] },
        };
        let bytes = name.as_bytes();
        let copy_len = bytes.len().min(MAX_TAP_IFNAME_LEN);
        ifr.ifr_name[..copy_len].copy_from_slice(&bytes[..copy_len]);
        ifr
    }

    fn extract_name(&self) -> String {
        let end = self
            .ifr_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.ifr_name.len());
        String::from_utf8_lossy(&self.ifr_name[..end]).into_owned()
    }
}

#[cfg(target_os = "linux")]
fn map_open_device_err(device: &'static str, err: std::io::Error) -> TapError {
    if matches!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied
    ) || matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES))
    {
        TapError::PermissionDenied {
            missing: vec![format!("{device} rw access")],
            hint: format!("ensure current user has read/write permission on {device}"),
        }
    } else {
        TapError::DeviceUnavailable {
            device,
            source: err,
        }
    }
}

/// Size of `struct virtio_net_hdr_mrg_rxbuf` (required when QEMU passes `mrg_rxbuf=on`).
#[cfg(target_os = "linux")]
const VIRTIO_NET_HDR_MRG_RXBUF_LEN: libc::c_int = 12;

/// Pure flag selection helper for Linux `TUNSETIFF` ensuring mutually exclusive
/// `IFF_ONE_QUEUE` and `IFF_MULTI_QUEUE` are never set simultaneously.
#[cfg(target_os = "linux")]
pub(crate) fn select_tun_iff_flags(features: u32, queues: u16) -> libc::c_short {
    let mut flags: libc::c_short = IFF_TAP | IFF_NO_PI;
    if queues > 1 && (features & (IFF_MULTI_QUEUE as u32)) != 0 {
        flags |= IFF_MULTI_QUEUE;
    } else if (features & (IFF_ONE_QUEUE as u32)) != 0 {
        flags |= IFF_ONE_QUEUE;
    }
    if (features & (IFF_VNET_HDR as u32)) != 0 {
        flags |= IFF_VNET_HDR;
    }
    flags
}

#[cfg(target_os = "linux")]
fn compute_tun_iff_flags(tun_fd: libc::c_int, queues: u16) -> libc::c_short {
    let mut features: libc::c_uint = 0;
    let rc = unsafe { libc::ioctl(tun_fd, TUNGETFEATURES as _, &mut features) };
    if rc < 0 {
        features = 0;
    }
    select_tun_iff_flags(features as u32, queues)
}

#[cfg(target_os = "linux")]
fn prepare_tap_vhost_linux(cfg: &TapVhostConfig) -> Result<TapVhostHandle, TapError> {
    use std::os::unix::io::AsRawFd;

    let template = cfg.ifname.as_deref().unwrap_or("osktap%d");
    validate_tap_ifname(template)?;
    validate_mtu(cfg.mtu).map_err(|e| TapError::InvalidConfig(e.to_string()))?;
    if cfg.queues == 0 {
        return Err(TapError::InvalidConfig(
            "tap-vhost queue count must be >= 1".to_string(),
        ));
    }
    if let Some((_, prefix)) = cfg.host_ipv4
        && prefix > 32
    {
        return Err(TapError::InvalidConfig(format!(
            "invalid IPv4 prefix length /{prefix}"
        )));
    }

    // 1. Open /dev/net/tun and /dev/vhost-net directly to surface exact OS errors.
    let tun_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| map_open_device_err("/dev/net/tun", e))?;
    let vhost_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/vhost-net")
        .map_err(|e| map_open_device_err("/dev/vhost-net", e))?;
    drop(vhost_file);

    if !check_cap_net_admin() {
        return Err(TapError::PermissionDenied {
            missing: vec!["CAP_NET_ADMIN".to_string()],
            hint: "grant CAP_NET_ADMIN (e.g. `sudo setcap cap_net_admin+ep <oskit-bin>` or run as root) to create and configure TAP interfaces".to_string(),
        });
    }

    if !template.contains('%') && std::path::Path::new("/sys/class/net").join(template).exists() {
        return Err(TapError::InvalidConfig(format!(
            "TAP interface '{template}' already exists"
        )));
    }

    let tun_fd = tun_file.as_raw_fd();
    let mut ifr = RawIfreq::zeroed_with_name(template);
    let iff_flags = compute_tun_iff_flags(tun_fd, cfg.queues);
    ifr.ifr_ifru.flags = iff_flags;

    let rc = unsafe { libc::ioctl(tun_fd, TUNSETIFF as _, &mut ifr) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
            return Err(TapError::PermissionDenied {
                missing: vec!["CAP_NET_ADMIN".to_string()],
                hint: format!("TUNSETIFF rejected by kernel ({err}); grant CAP_NET_ADMIN"),
            });
        }
        return Err(TapError::Ioctl {
            op: "TUNSETIFF",
            ifname: template.to_string(),
            source: err,
        });
    }

    let actual_ifname = ifr.extract_name();

    // TUNSETVNETHDRSZ must be invoked AFTER TUNSETIFF (and set to 12 bytes for mrg_rxbuf=on).
    if (iff_flags & IFF_VNET_HDR) != 0 {
        let rc = unsafe {
            libc::ioctl(tun_fd, TUNSETVNETHDRSZ as _, &VIRTIO_NET_HDR_MRG_RXBUF_LEN)
        };
        if rc < 0 {
            return Err(TapError::Ioctl {
                op: "TUNSETVNETHDRSZ",
                ifname: actual_ifname,
                source: std::io::Error::last_os_error(),
            });
        }
    }

    let rc = unsafe { libc::ioctl(tun_fd, TUNSETPERSIST as _, 1 as libc::c_int) };
    if rc < 0 {
        return Err(TapError::Ioctl {
            op: "TUNSETPERSIST(1)",
            ifname: actual_ifname,
            source: std::io::Error::last_os_error(),
        });
    }

    // Release our queue FD so QEMU can attach all `queues` descriptors cleanly.
    drop(tun_file);

    if let Err(err) = configure_tap_netdev_linux(&actual_ifname, cfg) {
        let _ = destroy_persistent_tap_linux(&actual_ifname, cfg.queues);
        return Err(err);
    }

    let attachment = build_tap_vhost_attachment(&actual_ifname, cfg.mac, cfg.mtu, cfg.queues)?;
    Ok(TapVhostHandle {
        ifname: actual_ifname,
        queues: cfg.queues,
        attachment,
        persist_after_drop: cfg.persist_after_drop,
        cleaned_up: false,
    })
}

#[cfg(target_os = "linux")]
fn sockaddr_in_from_ipv4(ip: Ipv4Addr) -> libc::sockaddr_in {
    let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sin.sin_family = libc::AF_INET as libc::sa_family_t;
    sin.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
    sin
}

#[cfg(target_os = "linux")]
fn configure_tap_netdev_linux(ifname: &str, cfg: &TapVhostConfig) -> Result<(), TapError> {
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(TapError::Ioctl {
            op: "socket(AF_INET)",
            ifname: ifname.to_string(),
            source: std::io::Error::last_os_error(),
        });
    }

    struct SockGuard(libc::c_int);
    impl Drop for SockGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::close(self.0);
            }
        }
    }
    let _guard = SockGuard(sock);

    // 1. Configure MTU.
    let mut mtu_ifr = RawIfreq::zeroed_with_name(ifname);
    mtu_ifr.ifr_ifru.mtu = cfg.mtu as libc::c_int;
    if unsafe { libc::ioctl(sock, SIOCSIFMTU as _, &mtu_ifr) } < 0 {
        return Err(TapError::Ioctl {
            op: "SIOCSIFMTU",
            ifname: ifname.to_string(),
            source: std::io::Error::last_os_error(),
        });
    }

    // 2. Optionally configure host-side IPv4 gateway address and subnet mask.
    if let Some((ip, prefix)) = cfg.host_ipv4 {
        let mut addr_ifr = RawIfreq::zeroed_with_name(ifname);
        addr_ifr.ifr_ifru.addr = sockaddr_in_from_ipv4(ip);
        if unsafe { libc::ioctl(sock, SIOCSIFADDR as _, &addr_ifr) } < 0 {
            return Err(TapError::Ioctl {
                op: "SIOCSIFADDR",
                ifname: ifname.to_string(),
                source: std::io::Error::last_os_error(),
            });
        }

        let mask_u32 = if prefix == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix)
        };
        let mut mask_ifr = RawIfreq::zeroed_with_name(ifname);
        mask_ifr.ifr_ifru.addr = sockaddr_in_from_ipv4(Ipv4Addr::from(mask_u32));
        if unsafe { libc::ioctl(sock, SIOCSIFNETMASK as _, &mask_ifr) } < 0 {
            return Err(TapError::Ioctl {
                op: "SIOCSIFNETMASK",
                ifname: ifname.to_string(),
                source: std::io::Error::last_os_error(),
            });
        }
    }

    // 3. Optionally bring the interface UP.
    if cfg.bring_up {
        let mut fl_ifr = RawIfreq::zeroed_with_name(ifname);
        if unsafe { libc::ioctl(sock, SIOCGIFFLAGS as _, &mut fl_ifr) } < 0 {
            return Err(TapError::Ioctl {
                op: "SIOCGIFFLAGS",
                ifname: ifname.to_string(),
                source: std::io::Error::last_os_error(),
            });
        }
        unsafe {
            fl_ifr.ifr_ifru.flags |= libc::IFF_UP as libc::c_short;
        }
        if unsafe { libc::ioctl(sock, SIOCSIFFLAGS as _, &fl_ifr) } < 0 {
            return Err(TapError::Ioctl {
                op: "SIOCSIFFLAGS",
                ifname: ifname.to_string(),
                source: std::io::Error::last_os_error(),
            });
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn destroy_persistent_tap_linux(ifname: &str, queues: u16) -> Result<(), TapError> {
    use std::os::unix::io::AsRawFd;

    let tun_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| map_open_device_err("/dev/net/tun", e))?;
    let tun_fd = tun_file.as_raw_fd();
    let mut ifr = RawIfreq::zeroed_with_name(ifname);
    ifr.ifr_ifru.flags = compute_tun_iff_flags(tun_fd, queues);
    if unsafe { libc::ioctl(tun_fd, TUNSETIFF as _, &mut ifr) } < 0 {
        return Err(TapError::Ioctl {
            op: "TUNSETIFF(teardown)",
            ifname: ifname.to_string(),
            source: std::io::Error::last_os_error(),
        });
    }
    if unsafe { libc::ioctl(tun_fd, TUNSETPERSIST as _, 0 as libc::c_int) } < 0 {
        return Err(TapError::Ioctl {
            op: "TUNSETPERSIST(0)",
            ifname: ifname.to_string(),
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// Network backend descriptor consumed by `oskit-vmm` to build QEMU `-netdev`
/// and `-device virtio-net-pci` command-line arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetBackendAttachment {
    /// Unix domain socket `-netdev stream` (default on Linux and macOS).
    StreamUnix {
        socket_path: PathBuf,
        mac: [u8; 6],
        mtu: u16,
    },
    /// Loopback TCP `-netdev stream` (default on Windows, also usable cross-platform).
    StreamTcp {
        addr: SocketAddr,
        mac: [u8; 6],
        mtu: u16,
    },
    /// Optional Linux kernel-bypass `TAP + vhost-net` multiqueue device.
    TapVhost {
        ifname: String,
        mac: [u8; 6],
        mtu: u16,
        queues: u16,
    },
}

impl NetBackendAttachment {
    /// Returns the guest virtual NIC MAC address.
    pub fn mac(&self) -> [u8; 6] {
        match *self {
            Self::StreamUnix { mac, .. }
            | Self::StreamTcp { mac, .. }
            | Self::TapVhost { mac, .. } => mac,
        }
    }

    /// Returns the negotiated interface MTU.
    pub fn mtu(&self) -> u16 {
        match *self {
            Self::StreamUnix { mtu, .. }
            | Self::StreamTcp { mtu, .. }
            | Self::TapVhost { mtu, .. } => mtu,
        }
    }

    /// Generates QEMU `-netdev` and `-device virtio-net-pci` CLI arguments.
    pub fn qemu_args(&self, netdev_id: &str) -> Vec<String> {
        let mac_str = format_mac(self.mac());
        let mtu = self.mtu();
        match self {
            Self::StreamUnix { socket_path, .. } => {
                vec![
                    "-netdev".to_string(),
                    format!(
                        "stream,id={netdev_id},server=off,addr.type=unix,addr.path={}",
                        socket_path.display()
                    ),
                    "-device".to_string(),
                    format!(
                        "virtio-net-pci,netdev={netdev_id},mac={mac_str},rx_queue_size={DEFAULT_QUEUE_SIZE},tx_queue_size=256,host_mtu={mtu},mrg_rxbuf=on"
                    ),
                ]
            }
            Self::StreamTcp { addr, .. } => {
                vec![
                    "-netdev".to_string(),
                    format!(
                        "stream,id={netdev_id},server=off,addr.type=inet,addr.host={},addr.port={}",
                        addr.ip(),
                        addr.port()
                    ),
                    "-device".to_string(),
                    format!(
                        "virtio-net-pci,netdev={netdev_id},mac={mac_str},rx_queue_size={DEFAULT_QUEUE_SIZE},tx_queue_size=256,host_mtu={mtu},mrg_rxbuf=on"
                    ),
                ]
            }
            Self::TapVhost { ifname, queues, .. } => {
                let q = (*queues).max(1);
                let vectors = 2 * q + 2;
                vec![
                    "-netdev".to_string(),
                    format!(
                        "tap,id={netdev_id},ifname={ifname},script=no,downscript=no,vhost=on,queues={q}"
                    ),
                    "-device".to_string(),
                    format!(
                        "virtio-net-pci,netdev={netdev_id},mac={mac_str},mq=on,vectors={vectors},rx_queue_size={DEFAULT_QUEUE_SIZE},tx_queue_size={DEFAULT_QUEUE_SIZE},host_mtu={mtu},mrg_rxbuf=on"
                    ),
                ]
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn tun_iff_flags_never_combine_one_queue_and_multi_queue() {
        let all_features =
            (IFF_ONE_QUEUE as u32) | (IFF_MULTI_QUEUE as u32) | (IFF_VNET_HDR as u32);

        let mq_flags = select_tun_iff_flags(all_features, 4);
        assert_ne!(mq_flags & IFF_MULTI_QUEUE, 0);
        assert_eq!(
            mq_flags & IFF_ONE_QUEUE,
            0,
            "IFF_ONE_QUEUE and IFF_MULTI_QUEUE must not be set simultaneously"
        );
        assert_ne!(mq_flags & IFF_VNET_HDR, 0);

        let sq_flags = select_tun_iff_flags(all_features, 1);
        assert_ne!(sq_flags & IFF_ONE_QUEUE, 0);
        assert_eq!(sq_flags & IFF_MULTI_QUEUE, 0);
        assert_ne!(sq_flags & IFF_VNET_HDR, 0);

        assert_eq!(VIRTIO_NET_HDR_MRG_RXBUF_LEN, 12);
    }
}
