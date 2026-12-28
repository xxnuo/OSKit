//! Optional Linux kernel-bypass `tap-vhost` detection and QEMU network
//! backend attachment descriptor for `oskit-vmm`.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::wire::format_mac;

/// Default virtio-net ring size for high-throughput QEMU attachments.
pub const DEFAULT_QUEUE_SIZE: u16 = 1024;
/// Default queue count for `tap-vhost` multiqueue devices.
pub const DEFAULT_TAP_QUEUES: u16 = 4;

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
                        "virtio-net-pci,netdev={netdev_id},mac={mac_str},mq=on,rx_queue_size={DEFAULT_QUEUE_SIZE},tx_queue_size={DEFAULT_QUEUE_SIZE},host_mtu={mtu},mrg_rxbuf=on"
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
                        "virtio-net-pci,netdev={netdev_id},mac={mac_str},mq=on,rx_queue_size={DEFAULT_QUEUE_SIZE},tx_queue_size={DEFAULT_QUEUE_SIZE},host_mtu={mtu},mrg_rxbuf=on"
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
