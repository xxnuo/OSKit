//! Multi-network manager and zero-copy Layer-2 / Layer-3 virtual Ethernet switch.
//!
//! Multiple VMs attached to the same [`VirtualNetwork`] exchange Ethernet frames
//! directly over in-memory `Bytes` channels (bypassing `smoltcp` and the host
//! TCP stack) for full `MTU 9000` peer-to-peer throughput, while traffic directed
//! to the virtual gateway or external destinations flows through [`crate::stack`].

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::dhcp::DhcpLease;
use crate::dns::{DnsRegistry, DnsResolver};
use crate::ipam::{
    IpamError, Ipv4Subnet, SubnetIpam, SubnetPool, DEFAULT_BRIDGE_GATEWAY,
    DEFAULT_BRIDGE_HOST_ALIAS,
};
use crate::nat::NatPolicy;
use crate::port_forward::{BoundPortForward, PortForwardError, PortForwardManager, PortForwardSpec};
use crate::stack::{spawn_gateway, GatewayConfig, GatewayHandle, NetworkDirectory, DEFAULT_TCP_BUFFER_SIZE};
use crate::tap::NetBackendAttachment;
use crate::wire::{
    bind_tcp_stream_listener, encode_frame_into, eth_dst_mac, eth_src_mac, eth_type_and_offset,
    format_mac, is_multicast_or_broadcast, validate_mtu, FramedReader, WireError, DEFAULT_MTU,
    ETH_P_ARP, ETH_P_IPV4, GATEWAY_MAC, MAX_FRAME_LEN, MIN_FRAME_LEN,
};
#[cfg(unix)]
use crate::wire::bind_unix_stream_listener;

/// Name of the default bridge network created automatically by [`NetworkManager`].
pub const DEFAULT_BRIDGE_NAME: &str = "bridge";

/// High-level errors returned by [`NetworkManager`] and [`VirtualNetwork`].
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("network '{0}' already exists")]
    NetworkExists(String),
    #[error("network '{0}' not found")]
    NetworkNotFound(String),
    #[error("cannot remove default bridge network")]
    CannotRemoveDefaultNetwork,
    #[error("network '{0}' still has active attached VMs")]
    NetworkBusy(String),
    #[error("VM '{0}' is already attached to network '{1}'")]
    VmAlreadyAttached(String, String),
    #[error(transparent)]
    Ipam(#[from] IpamError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    PortForward(#[from] PortForwardError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Configuration for creating a [`VirtualNetwork`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub name: String,
    pub subnet: Option<Ipv4Subnet>,
    pub gateway: Option<Ipv4Addr>,
    pub host_alias_ip: Option<Ipv4Addr>,
    pub internal: bool,
    pub mtu: u16,
    pub tcp_buffer_size: usize,
    pub upstream_dns: Option<Vec<SocketAddr>>,
}

impl NetworkConfig {
    /// Creates a standard network config with `MTU 9000` and auto-allocated subnet.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            subnet: None,
            gateway: None,
            host_alias_ip: None,
            internal: false,
            mtu: DEFAULT_MTU,
            tcp_buffer_size: DEFAULT_TCP_BUFFER_SIZE,
            upstream_dns: None,
        }
    }

    /// Creates the default `bridge` network config (`10.88.0.0/16`, gw `10.88.0.1`, MTU `9000`).
    pub fn default_bridge() -> Self {
        Self {
            name: DEFAULT_BRIDGE_NAME.to_string(),
            subnet: Some(Ipv4Subnet::default_bridge()),
            gateway: Some(DEFAULT_BRIDGE_GATEWAY),
            host_alias_ip: Some(DEFAULT_BRIDGE_HOST_ALIAS),
            internal: false,
            mtu: DEFAULT_MTU,
            tcp_buffer_size: DEFAULT_TCP_BUFFER_SIZE,
            upstream_dns: None,
        }
    }
}

/// Configuration for attaching a VM endpoint to a [`VirtualNetwork`].
#[derive(Debug, Clone)]
pub struct VmEndpointConfig {
    pub vm_id: String,
    pub name: String,
    pub mac: [u8; 6],
    pub ip: Option<Ipv4Addr>,
    pub aliases: Vec<String>,
}

/// Serializable metadata snapshot describing a virtual network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInfo {
    pub id: String,
    pub name: String,
    pub subnet: Ipv4Subnet,
    pub gateway: Ipv4Addr,
    pub host_alias_ip: Ipv4Addr,
    pub internal: bool,
    pub mtu: u16,
    pub attached_vms: usize,
}

type PortId = u64;

/// Lightweight non-cryptographic hasher for trusted internal switch lookup tables
/// (PortId, 6-byte MAC, 4-byte IPv4) to eliminate SipHash overhead on the L2 hot path.
#[derive(Clone, Copy, Default)]
struct FastHasher(u64);

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = self.0;
        match bytes.len() {
            4 => {
                let v = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64;
                h = (h.rotate_left(5) ^ v).wrapping_mul(K);
            }
            6 => {
                let lo = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64;
                let hi = u16::from_ne_bytes([bytes[4], bytes[5]]) as u64;
                let v = lo | (hi << 32);
                h = (h.rotate_left(5) ^ v).wrapping_mul(K);
            }
            8 => {
                let v = u64::from_ne_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                h = (h.rotate_left(5) ^ v).wrapping_mul(K);
            }
            _ => {
                for &b in bytes {
                    h = (h.rotate_left(5) ^ (b as u64)).wrapping_mul(K);
                }
            }
        }
        self.0 = h;
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(K);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.write_u64(i as u64);
    }
}

#[derive(Clone, Copy, Default)]
struct FastBuildHasher;

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(0)
    }
}

type FastMap<K, V> = HashMap<K, V, FastBuildHasher>;

#[derive(Clone)]
struct PortEntry {
    port_id: PortId,
    tx: mpsc::Sender<Bytes>,
    mac: [u8; 6],
    primary_ip: Ipv4Addr,
}

/// Immutable Copy-on-Write snapshot of the virtual switch forwarding tables.
///
/// Rebuilt only on control-plane mutations (VM attach/detach or first-seen MAC/IP learning),
/// enabling single-lock, zero-allocation L2 unicast and broadcast forwarding on the hot path.
struct PortSnapshot {
    entries: Vec<PortEntry>,
    port_to_idx: FastMap<PortId, usize>,
    mac_to_idx: FastMap<[u8; 6], usize>,
    ip_to_idx: FastMap<Ipv4Addr, usize>,
    /// Mirror of learned `(ip -> mac)` bindings so the hot path avoids touching `directory.ip_to_mac`.
    ip_to_mac: FastMap<Ipv4Addr, [u8; 6]>,
    attached_vms: usize,
}

impl PortSnapshot {
    fn empty() -> Self {
        Self {
            entries: Vec::new(),
            port_to_idx: FastMap::default(),
            mac_to_idx: FastMap::default(),
            ip_to_idx: FastMap::default(),
            ip_to_mac: FastMap::default(),
            attached_vms: 0,
        }
    }
}

struct PortTable {
    ports: HashMap<PortId, mpsc::Sender<Bytes>>,
    mac_to_port: HashMap<[u8; 6], PortId>,
    port_to_mac: HashMap<PortId, [u8; 6]>,
    port_to_primary_ip: HashMap<PortId, Ipv4Addr>,
    ip_to_port: HashMap<Ipv4Addr, PortId>,
    ip_to_mac: HashMap<Ipv4Addr, [u8; 6]>,
    vm_to_port: HashMap<String, (PortId, [u8; 6], Ipv4Addr)>,
}

impl PortTable {
    fn new() -> Self {
        Self {
            ports: HashMap::new(),
            mac_to_port: HashMap::new(),
            port_to_mac: HashMap::new(),
            port_to_primary_ip: HashMap::new(),
            ip_to_port: HashMap::new(),
            ip_to_mac: HashMap::new(),
            vm_to_port: HashMap::new(),
        }
    }

    fn build_snapshot(&self) -> Arc<PortSnapshot> {
        let mut entries = Vec::with_capacity(self.ports.len());
        let mut port_to_idx = FastMap::with_capacity_and_hasher(self.ports.len(), FastBuildHasher);
        for (&port_id, tx) in &self.ports {
            let idx = entries.len();
            let mac = self.port_to_mac.get(&port_id).copied().unwrap_or([0; 6]);
            let primary_ip = self
                .port_to_primary_ip
                .get(&port_id)
                .copied()
                .unwrap_or(Ipv4Addr::UNSPECIFIED);
            entries.push(PortEntry {
                port_id,
                tx: tx.clone(),
                mac,
                primary_ip,
            });
            port_to_idx.insert(port_id, idx);
        }

        let mut mac_to_idx =
            FastMap::with_capacity_and_hasher(self.mac_to_port.len(), FastBuildHasher);
        for (&mac, &pid) in &self.mac_to_port {
            if let Some(&idx) = port_to_idx.get(&pid) {
                mac_to_idx.insert(mac, idx);
            }
        }

        let mut ip_to_idx =
            FastMap::with_capacity_and_hasher(self.ip_to_port.len(), FastBuildHasher);
        for (&ip, &pid) in &self.ip_to_port {
            if let Some(&idx) = port_to_idx.get(&pid) {
                ip_to_idx.insert(ip, idx);
            }
        }

        let mut ip_to_mac =
            FastMap::with_capacity_and_hasher(self.ip_to_mac.len(), FastBuildHasher);
        for (&ip, &mac) in &self.ip_to_mac {
            ip_to_mac.insert(ip, mac);
        }

        Arc::new(PortSnapshot {
            entries,
            port_to_idx,
            mac_to_idx,
            ip_to_idx,
            ip_to_mac,
            attached_vms: self.vm_to_port.len(),
        })
    }
}

/// A virtual L2/L3 Ethernet switch backed by an embedded gateway protocol stack.
pub struct VirtualNetwork {
    id: String,
    name: String,
    subnet: Ipv4Subnet,
    gateway_ip: Ipv4Addr,
    gateway_mac: [u8; 6],
    host_alias_ip: Ipv4Addr,
    internal: bool,
    mtu: u16,

    ipam: Mutex<SubnetIpam>,
    dns_registry: DnsRegistry,
    dns_resolver: DnsResolver,
    directory: Arc<NetworkDirectory>,
    ports_write: Mutex<PortTable>,
    port_snapshot: RwLock<Arc<PortSnapshot>>,
    next_port_id: AtomicU64,
    dropped_frames: AtomicU64,
    gateway: GatewayHandle,
    port_forwards: PortForwardManager,
    switch_tx: mpsc::Sender<Bytes>,
    gateway_forwarder: Mutex<Option<JoinHandle<()>>>,
}

impl VirtualNetwork {
    fn create(
        id: String,
        cfg: NetworkConfig,
        subnet: Ipv4Subnet,
        dns_registry: DnsRegistry,
    ) -> Result<Arc<Self>, NetError> {
        let mtu = validate_mtu(cfg.mtu)?;
        let gateway_ip = cfg.gateway.unwrap_or_else(|| subnet.default_gateway());
        let host_alias_ip = match cfg.host_alias_ip {
            Some(ip) => ip,
            None => subnet.default_host_alias(gateway_ip)?,
        };
        let ipam = SubnetIpam::new(subnet, gateway_ip, host_alias_ip)?;
        let gateway_mac = GATEWAY_MAC;
        let dns_resolver = DnsResolver::new(dns_registry.clone(), gateway_ip, cfg.upstream_dns);
        let directory = Arc::new(NetworkDirectory::new());
        let policy = NatPolicy {
            subnet,
            gateway_ip,
            host_alias_ip,
            internal: cfg.internal,
        };

        // Channel for frames emitted by the gateway stack back into the L2 switch.
        let (switch_tx, mut switch_rx) = mpsc::channel::<Bytes>(1024);

        let gateway = spawn_gateway(
            GatewayConfig {
                network_id: id.clone(),
                policy,
                gateway_mac,
                mtu,
                tcp_buffer_size: cfg.tcp_buffer_size,
                dns_resolver: dns_resolver.clone(),
                directory: Arc::clone(&directory),
            },
            switch_tx.clone(),
        );

        let net = Arc::new(Self {
            id,
            name: cfg.name,
            subnet,
            gateway_ip,
            gateway_mac,
            host_alias_ip,
            internal: cfg.internal,
            mtu,
            ipam: Mutex::new(ipam),
            dns_registry,
            dns_resolver,
            directory,
            ports_write: Mutex::new(PortTable::new()),
            port_snapshot: RwLock::new(Arc::new(PortSnapshot::empty())),
            next_port_id: AtomicU64::new(1),
            dropped_frames: AtomicU64::new(0),
            gateway,
            port_forwards: PortForwardManager::new(),
            switch_tx,
            gateway_forwarder: Mutex::new(None),
        });

        let weak_net = Arc::downgrade(&net);
        let handle = tokio::spawn(async move {
            while let Some(first) = switch_rx.recv().await {
                let Some(n) = weak_net.upgrade() else {
                    break;
                };
                n.dispatch_batch_from_gateway(first, &mut switch_rx);
            }
        });
        *net.gateway_forwarder.lock().expect("forwarder lock poisoned") = Some(handle);
        Ok(net)
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn subnet(&self) -> Ipv4Subnet {
        self.subnet
    }

    pub fn gateway_ip(&self) -> Ipv4Addr {
        self.gateway_ip
    }

    pub fn gateway_mac(&self) -> [u8; 6] {
        self.gateway_mac
    }

    pub fn host_alias_ip(&self) -> Ipv4Addr {
        self.host_alias_ip
    }

    pub fn internal(&self) -> bool {
        self.internal
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    pub fn dns_registry(&self) -> &DnsRegistry {
        &self.dns_registry
    }

    pub fn dns_resolver(&self) -> &DnsResolver {
        &self.dns_resolver
    }

    /// Returns the total number of frames dropped due to queue congestion or invalid frame length.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::Relaxed)
    }

    #[inline]
    fn record_drop(&self) {
        self.dropped_frames.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns a metadata snapshot of this network.
    pub fn info(&self) -> NetworkInfo {
        let attached_vms = self
            .port_snapshot
            .read()
            .expect("PortSnapshot lock poisoned")
            .attached_vms;
        NetworkInfo {
            id: self.id.clone(),
            name: self.name.clone(),
            subnet: self.subnet,
            gateway: self.gateway_ip,
            host_alias_ip: self.host_alias_ip,
            internal: self.internal,
            mtu: self.mtu,
            attached_vms,
        }
    }

    #[inline]
    fn publish_snapshot(&self, table: &PortTable) {
        let snap = table.build_snapshot();
        *self
            .port_snapshot
            .write()
            .expect("PortSnapshot lock poisoned") = snap;
    }

    /// Attaches a VM endpoint to this switch, allocating its IPv4 lease and DNS records.
    pub fn attach_vm(self: &Arc<Self>, cfg: VmEndpointConfig) -> Result<VmAttachment, NetError> {
        {
            let table = self.ports_write.lock().expect("PortTable lock poisoned");
            if table.vm_to_port.contains_key(&cfg.vm_id) {
                return Err(NetError::VmAlreadyAttached(cfg.vm_id, self.name.clone()));
            }
            if table.mac_to_port.contains_key(&cfg.mac) {
                return Err(NetError::Io(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "MAC {} is already in use on network '{}'",
                        format_mac(cfg.mac),
                        self.name
                    ),
                )));
            }
        }
        let ip = self
            .ipam
            .lock()
            .expect("SubnetIpam lock poisoned")
            .allocate(cfg.ip)?;
        let port_id = self.next_port_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<Bytes>(1024);

        // Atomically check-and-insert under write lock to eliminate attach_vm TOCTOU races.
        {
            let mut table = self.ports_write.lock().expect("PortTable lock poisoned");
            if table.vm_to_port.contains_key(&cfg.vm_id) {
                drop(table);
                self.ipam.lock().expect("SubnetIpam lock poisoned").release(ip);
                return Err(NetError::VmAlreadyAttached(cfg.vm_id, self.name.clone()));
            }
            if table.mac_to_port.contains_key(&cfg.mac) {
                drop(table);
                self.ipam.lock().expect("SubnetIpam lock poisoned").release(ip);
                return Err(NetError::Io(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "MAC {} is already in use on network '{}'",
                        format_mac(cfg.mac),
                        self.name
                    ),
                )));
            }
            table.ports.insert(port_id, tx);
            table.mac_to_port.insert(cfg.mac, port_id);
            table.port_to_mac.insert(port_id, cfg.mac);
            table.port_to_primary_ip.insert(port_id, ip);
            table.ip_to_port.insert(ip, port_id);
            table.ip_to_mac.insert(ip, cfg.mac);
            table.vm_to_port.insert(cfg.vm_id.clone(), (port_id, cfg.mac, ip));
            self.publish_snapshot(&table);
        }

        let lease = DhcpLease::new(
            ip,
            self.subnet.mask(),
            self.subnet.broadcast(),
            self.gateway_ip,
            if cfg.name.is_empty() {
                None
            } else {
                Some(cfg.name.clone())
            },
            self.mtu,
        );

        self.directory
            .dhcp_leases
            .write()
            .expect("dhcp_leases lock poisoned")
            .insert(cfg.mac, lease);
        self.directory
            .ip_to_mac
            .write()
            .expect("ip_to_mac lock poisoned")
            .insert(ip, cfg.mac);
        self.dns_registry.register(
            &self.id,
            &cfg.vm_id,
            &cfg.name,
            &cfg.vm_id,
            ip,
            &cfg.aliases,
        );

        Ok(VmAttachment {
            network: Arc::clone(self),
            port_id,
            vm_id: cfg.vm_id,
            name: cfg.name,
            mac: cfg.mac,
            ip,
            rx: Arc::new(Mutex::new(Some(rx))),
        })
    }

    /// Updates a VM's alias list in the network's Split-Horizon DNS registry.
    pub fn add_alias(&self, vm_id: &str, alias: &str) {
        self.dns_registry.add_alias(&self.id, vm_id, alias);
    }

    /// Removes a VM alias from the network's Split-Horizon DNS registry.
    pub fn remove_alias(&self, vm_id: &str, alias: &str) {
        self.dns_registry.remove_alias(&self.id, vm_id, alias);
    }

    /// Renames a VM in the network's Split-Horizon DNS registry.
    pub fn rename_vm(&self, vm_id: &str, new_name: &str) {
        self.dns_registry.rename(&self.id, vm_id, new_name);
    }

    /// Binds a host port forward into a guest VM on this network.
    pub async fn add_port_forward(&self, spec: PortForwardSpec) -> Result<BoundPortForward, NetError> {
        let bound = self
            .port_forwards
            .bind(
                spec,
                self.gateway.inbound_tcp_tx.clone(),
                self.gateway.inbound_udp_tx.clone(),
            )
            .await?;
        Ok(bound)
    }

    /// Lists active port forwards on this network.
    pub async fn list_port_forwards(&self) -> Vec<BoundPortForward> {
        self.port_forwards.list().await
    }

    /// Removes and stops a specific port forward by ID.
    pub async fn remove_port_forward(&self, id: u64) -> Option<BoundPortForward> {
        self.port_forwards.remove(id).await
    }

    /// Releases all port forwards bound to `vm_id`.
    pub async fn remove_vm_port_forwards(&self, vm_id: &str) {
        self.port_forwards.remove_for_vm(vm_id).await;
    }

    /// Detaches a VM cleanly, releasing its switch port, IP lease, DNS entries, and port forwards.
    pub async fn detach_vm(&self, vm_id: &str) {
        self.port_forwards.remove_for_vm(vm_id).await;
        self.detach_vm_sync(vm_id);
    }

    pub(crate) fn detach_vm_sync(&self, vm_id: &str) {
        let removed = {
            let mut table = self.ports_write.lock().expect("PortTable lock poisoned");
            if let Some((port_id, mac, ip)) = table.vm_to_port.remove(vm_id) {
                table.ports.remove(&port_id);
                table.port_to_mac.remove(&port_id);
                table.port_to_primary_ip.remove(&port_id);
                table.mac_to_port.retain(|_, &mut pid| pid != port_id);
                let mut removed_ips = Vec::new();
                table.ip_to_port.retain(|&addr, &mut pid| {
                    if pid == port_id {
                        removed_ips.push(addr);
                        false
                    } else {
                        true
                    }
                });
                for addr in removed_ips {
                    table.ip_to_mac.remove(&addr);
                }
                self.publish_snapshot(&table);
                Some((mac, ip))
            } else {
                None
            }
        };
        if let Some((mac, ip)) = removed {
            self.directory
                .dhcp_leases
                .write()
                .expect("dhcp_leases lock poisoned")
                .remove(&mac);
            self.directory
                .ip_to_mac
                .write()
                .expect("ip_to_mac lock poisoned")
                .remove(&ip);
            self.ipam.lock().expect("SubnetIpam lock poisoned").release(ip);
            self.dns_registry.unregister(&self.id, vm_id);
        }
    }

    #[inline]
    fn is_learnable_ip(&self, ip: Ipv4Addr) -> bool {
        !ip.is_unspecified()
            && ip != self.gateway_ip
            && ip != self.host_alias_ip
            && self.subnet.contains(ip)
    }

    #[inline]
    fn needs_binding_update(
        &self,
        snap: &PortSnapshot,
        src_port: PortId,
        src_mac: [u8; 6],
        src_ip: Option<Ipv4Addr>,
    ) -> bool {
        let src_idx = snap.port_to_idx.get(&src_port).copied();
        // Fast steady-state check: primary MAC and primary IP already match this port.
        if let Some(idx) = src_idx {
            let entry = &snap.entries[idx];
            if entry.mac == src_mac {
                match src_ip {
                    None => return false,
                    Some(ip) if ip == entry.primary_ip => return false,
                    Some(ip) if !self.is_learnable_ip(ip) => return false,
                    Some(ip) => {
                        return match snap.ip_to_idx.get(&ip) {
                            Some(&owner_idx) if snap.entries[owner_idx].port_id != src_port => {
                                false
                            }
                            Some(_) => snap.ip_to_mac.get(&ip) != Some(&src_mac),
                            None => true,
                        };
                    }
                }
            }
        }

        // MAC differs from recorded entry (e.g. post-restore MAC change) or port unknown.
        let mac_needs_update = !matches!(
            snap.mac_to_idx.get(&src_mac),
            Some(&owner_idx) if snap.entries[owner_idx].port_id != src_port
        );
        if mac_needs_update {
            return true;
        }
        if let Some(ip) = src_ip
            && self.is_learnable_ip(ip)
        {
            return match snap.ip_to_idx.get(&ip) {
                Some(&owner_idx) if snap.entries[owner_idx].port_id != src_port => false,
                Some(_) => snap.ip_to_mac.get(&ip) != Some(&src_mac),
                None => true,
            };
        }
        false
    }

    #[cold]
    fn learn_port_binding(&self, src_port: PortId, src_mac: [u8; 6], src_ip: Option<Ipv4Addr>) {
        let mut dir_update: Option<(Ipv4Addr, [u8; 6])> = None;
        {
            let mut table = self.ports_write.lock().expect("PortTable lock poisoned");
            let mut changed = false;

            // Update MAC mapping unless owned by another active port.
            if (table.mac_to_port.get(&src_mac) != Some(&src_port)
                || table.port_to_mac.get(&src_port) != Some(&src_mac))
                && table
                    .mac_to_port
                    .get(&src_mac)
                    .is_none_or(|&owner| owner == src_port)
            {
                table.mac_to_port.insert(src_mac, src_port);
                table.port_to_mac.insert(src_port, src_mac);
                changed = true;
            }

            // Learn source IP -> port & MAC unless owned by another active port.
            if let Some(ip) = src_ip
                && self.is_learnable_ip(ip)
            {
                let allowed = match table.ip_to_port.get(&ip).copied() {
                    Some(owner) if owner == src_port => true,
                    Some(_) => false,
                    None => {
                        table.ip_to_port.insert(ip, src_port);
                        changed = true;
                        true
                    }
                };
                if allowed && table.ip_to_mac.get(&ip) != Some(&src_mac) {
                    table.ip_to_mac.insert(ip, src_mac);
                    dir_update = Some((ip, src_mac));
                    changed = true;
                }
            }

            if changed {
                self.publish_snapshot(&table);
            }
        }
        if let Some((ip, mac)) = dir_update
            && let Ok(mut map) = self.directory.ip_to_mac.write()
        {
            map.insert(ip, mac);
        }
    }

    /// Dispatches a frame sent by VM port `src_port` with zero-copy `Bytes` cloning.
    ///
    /// Uses non-blocking `try_send` (standard L2 tail-drop on full queues) so a slow VM
    /// or gateway queue can never cause head-of-line blocking or circular channel deadlocks.
    pub async fn dispatch_from_port(&self, src_port: PortId, frame: Bytes) {
        if !(MIN_FRAME_LEN..=MAX_FRAME_LEN).contains(&frame.len()) {
            self.record_drop();
            warn!(
                network_id = %self.id,
                src_port,
                len = frame.len(),
                max = MAX_FRAME_LEN,
                "dropping invalid-length frame from VM port"
            );
            return;
        }
        let Some(dst_mac) = eth_dst_mac(&frame) else {
            return;
        };
        let src_mac = eth_src_mac(&frame);
        let (src_ip, dst_ip) = Self::extract_ipv4_endpoints(&frame);

        let needs_update = {
            let snap = self
                .port_snapshot
                .read()
                .expect("PortSnapshot lock poisoned");
            if let Some(smac) = src_mac
                && self.needs_binding_update(&snap, src_port, smac, src_ip)
            {
                true
            } else {
                self.dispatch_with_snapshot(&snap, src_port, dst_mac, dst_ip, frame);
                return;
            }
        };

        if needs_update && let Some(smac) = src_mac {
            self.learn_port_binding(src_port, smac, src_ip);
        }
        let snap = self
            .port_snapshot
            .read()
            .expect("PortSnapshot lock poisoned");
        self.dispatch_with_snapshot(&snap, src_port, dst_mac, dst_ip, frame);
    }

    #[inline]
    fn dispatch_with_snapshot(
        &self,
        snap: &PortSnapshot,
        src_port: PortId,
        dst_mac: [u8; 6],
        dst_ip: Option<Ipv4Addr>,
        frame: Bytes,
    ) {
        // Unicast directly to gateway MAC bypasses peer VM ports.
        if dst_mac == self.gateway_mac {
            if let Err(mpsc::error::TrySendError::Full(_)) = self.gateway.frame_in_tx.try_send(frame)
            {
                self.record_drop();
            }
            return;
        }

        // Broadcast / multicast floods to all peer VMs without allocating a temporary Vec.
        if is_multicast_or_broadcast(dst_mac) {
            for entry in &snap.entries {
                if entry.port_id != src_port
                    && let Err(mpsc::error::TrySendError::Full(_)) =
                        entry.tx.try_send(frame.clone())
                {
                    self.record_drop();
                }
            }
            if let Err(mpsc::error::TrySendError::Full(_)) = self.gateway.frame_in_tx.try_send(frame)
            {
                self.record_drop();
            }
            return;
        }

        // Known unicast peer VM: zero-copy L2 bypass directly to peer channel (tail-drop on full).
        let target_idx = dst_ip
            .and_then(|ip| snap.ip_to_idx.get(&ip).copied())
            .or_else(|| snap.mac_to_idx.get(&dst_mac).copied());
        if let Some(idx) = target_idx {
            let target = &snap.entries[idx];
            if target.port_id != src_port {
                if let Err(mpsc::error::TrySendError::Full(_)) = target.tx.try_send(frame) {
                    self.record_drop();
                }
                return;
            }
        }

        // Unknown unicast: flood peers and gateway without heap allocation.
        for entry in &snap.entries {
            if entry.port_id != src_port
                && let Err(mpsc::error::TrySendError::Full(_)) = entry.tx.try_send(frame.clone())
            {
                self.record_drop();
            }
        }
        if let Err(mpsc::error::TrySendError::Full(_)) = self.gateway.frame_in_tx.try_send(frame) {
            self.record_drop();
        }
    }

    fn dispatch_batch_from_gateway(
        &self,
        first: Bytes,
        switch_rx: &mut mpsc::Receiver<Bytes>,
    ) {
        const MAX_BATCH: usize = 64;
        let snap = self
            .port_snapshot
            .read()
            .expect("PortSnapshot lock poisoned");
        self.dispatch_from_gateway_with_snapshot(&snap, first);
        for _ in 1..MAX_BATCH {
            match switch_rx.try_recv() {
                Ok(frame) => self.dispatch_from_gateway_with_snapshot(&snap, frame),
                Err(_) => break,
            }
        }
    }

    #[inline]
    fn dispatch_from_gateway_with_snapshot(&self, snap: &PortSnapshot, mut frame: Bytes) {
        if !(MIN_FRAME_LEN..=MAX_FRAME_LEN).contains(&frame.len()) {
            self.record_drop();
            warn!(
                network_id = %self.id,
                len = frame.len(),
                max = MAX_FRAME_LEN,
                "dropping invalid-length frame from gateway"
            );
            return;
        }
        let Some(dst_mac) = eth_dst_mac(&frame) else {
            return;
        };

        if is_multicast_or_broadcast(dst_mac) {
            for entry in &snap.entries {
                if let Err(mpsc::error::TrySendError::Full(_)) = entry.tx.try_send(frame.clone()) {
                    self.record_drop();
                }
            }
            return;
        }

        let (_, dst_ip) = Self::extract_ipv4_endpoints(&frame);
        let target_idx = dst_ip
            .and_then(|ip| snap.ip_to_idx.get(&ip).copied())
            .or_else(|| snap.mac_to_idx.get(&dst_mac).copied());
        if let Some(idx) = target_idx {
            let entry = &snap.entries[idx];
            if entry.mac != dst_mac && frame.len() >= 6 {
                match frame.try_into_mut() {
                    Ok(mut bytes_mut) => {
                        bytes_mut[0..6].copy_from_slice(&entry.mac);
                        frame = bytes_mut.freeze();
                    }
                    Err(shared) => {
                        let mut buf = Vec::from(shared.as_ref());
                        buf[0..6].copy_from_slice(&entry.mac);
                        frame = Bytes::from(buf);
                    }
                }
            }
            if let Err(mpsc::error::TrySendError::Full(_)) = entry.tx.try_send(frame) {
                self.record_drop();
            }
        }
    }

    #[inline]
    fn extract_ipv4_endpoints(frame: &[u8]) -> (Option<Ipv4Addr>, Option<Ipv4Addr>) {
        let Some((et, l3)) = eth_type_and_offset(frame) else {
            return (None, None);
        };
        match et {
            ETH_P_IPV4 if frame.len() >= l3 + 20 => (
                Some(Ipv4Addr::new(
                    frame[l3 + 12],
                    frame[l3 + 13],
                    frame[l3 + 14],
                    frame[l3 + 15],
                )),
                Some(Ipv4Addr::new(
                    frame[l3 + 16],
                    frame[l3 + 17],
                    frame[l3 + 18],
                    frame[l3 + 19],
                )),
            ),
            ETH_P_ARP if frame.len() >= l3 + 28 => (
                Some(Ipv4Addr::new(
                    frame[l3 + 14],
                    frame[l3 + 15],
                    frame[l3 + 16],
                    frame[l3 + 17],
                )),
                Some(Ipv4Addr::new(
                    frame[l3 + 24],
                    frame[l3 + 25],
                    frame[l3 + 26],
                    frame[l3 + 27],
                )),
            ),
            _ => (None, None),
        }
    }

    /// Shuts down the gateway task, releases all port forwards, and clears DNS records.
    pub async fn shutdown(&self) {
        self.port_forwards.shutdown_all().await;
        let _ = self.gateway.shutdown_tx.send(true);
        let fwd = self
            .gateway_forwarder
            .lock()
            .expect("forwarder lock poisoned")
            .take();
        if let Some(h) = fwd {
            h.abort();
        }
        self.dns_registry.remove_network(&self.id);
        let _ = &self.switch_tx;
    }
}

impl Drop for VirtualNetwork {
    fn drop(&mut self) {
        self.port_forwards.shutdown_all_sync();
        let _ = self.gateway.shutdown_tx.send(true);
        if let Ok(mut guard) = self.gateway_forwarder.lock()
            && let Some(h) = guard.take() {
                h.abort();
            }
        self.dns_registry.remove_network(&self.id);
        if let Ok(mut table) = self.ports_write.lock() {
            table.ports.clear();
            table.mac_to_port.clear();
            table.port_to_mac.clear();
            table.port_to_primary_ip.clear();
            table.ip_to_port.clear();
            table.ip_to_mac.clear();
            table.vm_to_port.clear();
            if let Ok(mut snap) = self.port_snapshot.write() {
                *snap = Arc::new(PortSnapshot::empty());
            }
        }
        if let Ok(mut leases) = self.directory.dhcp_leases.write() {
            leases.clear();
        }
        if let Ok(mut map) = self.directory.ip_to_mac.write() {
            map.clear();
        }
    }
}

/// Attached VM endpoint handle returned by [`VirtualNetwork::attach_vm`].
pub struct VmAttachment {
    network: Arc<VirtualNetwork>,
    port_id: PortId,
    vm_id: String,
    name: String,
    mac: [u8; 6],
    ip: Ipv4Addr,
    rx: Arc<Mutex<Option<mpsc::Receiver<Bytes>>>>,
}

impl VmAttachment {
    pub fn vm_id(&self) -> &str {
        &self.vm_id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    pub fn ip(&self) -> Ipv4Addr {
        self.ip
    }

    pub fn subnet(&self) -> Ipv4Subnet {
        self.network.subnet()
    }

    pub fn gateway_ip(&self) -> Ipv4Addr {
        self.network.gateway_ip()
    }

    pub fn host_alias_ip(&self) -> Ipv4Addr {
        self.network.host_alias_ip()
    }

    pub fn mtu(&self) -> u16 {
        self.network.mtu()
    }

    pub fn network(&self) -> &Arc<VirtualNetwork> {
        &self.network
    }

    /// Takes ownership of the switch RX channel for wiring to a custom transport.
    pub fn take_rx(&self) -> Option<mpsc::Receiver<Bytes>> {
        self.rx.lock().expect("VmAttachment rx lock poisoned").take()
    }

    /// Sends a raw Ethernet frame from this VM into the virtual switch.
    pub async fn send_frame(&self, frame: impl Into<Bytes>) {
        self.network.dispatch_from_port(self.port_id, frame.into()).await;
    }

    /// Binds a host port forward targeting this VM's assigned IPv4 address.
    pub async fn add_port_forward(
        &self,
        host_ip: std::net::IpAddr,
        host_port: u16,
        guest_port: u16,
        protocol: crate::port_forward::Protocol,
    ) -> Result<BoundPortForward, NetError> {
        self.network
            .add_port_forward(PortForwardSpec {
                vm_id: self.vm_id.clone(),
                host_ip,
                host_port,
                guest_ip: self.ip,
                guest_port,
                protocol,
            })
            .await
    }

    /// Starts an in-memory bidirectional endpoint handle (ideal for unit/integration tests).
    pub fn connect_memory(&self) -> Option<MemoryVmEndpoint> {
        let rx = self.take_rx()?;
        Some(MemoryVmEndpoint {
            network: Arc::clone(&self.network),
            port_id: self.port_id,
            rx,
        })
    }

    /// Binds a Unix domain stream socket for QEMU `-netdev stream,addr.type=unix` and
    /// spawns the async framing pump.
    #[cfg(unix)]
    pub fn serve_unix_stream(
        &self,
        socket_path: &Path,
    ) -> Result<(NetBackendAttachment, StreamServerHandle), NetError> {
        let rx = self
            .take_rx()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "endpoint already wired"))?;
        let listener = match bind_unix_stream_listener(socket_path) {
            Ok(l) => l,
            Err(e) => {
                if let Ok(mut guard) = self.rx.lock() {
                    *guard = Some(rx);
                }
                return Err(e.into());
            }
        };
        let (stop_tx, stop_rx) = watch::channel(false);
        let network = Arc::clone(&self.network);
        let port_id = self.port_id;
        let path_owned = socket_path.to_path_buf();
        let rx_slot = Arc::clone(&self.rx);
        let task = tokio::spawn(run_unix_accept_loop(
            listener,
            network,
            port_id,
            rx,
            rx_slot,
            stop_rx,
            path_owned.clone(),
        ));
        Ok((
            NetBackendAttachment::StreamUnix {
                socket_path: path_owned.clone(),
                mac: self.mac,
                mtu: self.network.mtu(),
            },
            StreamServerHandle {
                stop_tx,
                task: Some(task),
                socket_path: Some(path_owned),
            },
        ))
    }

    /// Binds a loopback TCP stream socket (`127.0.0.1:<port>`) for Windows / cross-platform
    /// QEMU `-netdev stream,addr.type=inet` and spawns the async framing pump.
    pub async fn serve_tcp_stream(
        &self,
        port: u16,
    ) -> Result<(NetBackendAttachment, StreamServerHandle), NetError> {
        let rx = self
            .take_rx()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "endpoint already wired"))?;
        let (listener, addr) = match bind_tcp_stream_listener(port).await {
            Ok(pair) => pair,
            Err(e) => {
                if let Ok(mut guard) = self.rx.lock() {
                    *guard = Some(rx);
                }
                return Err(e.into());
            }
        };
        let (stop_tx, stop_rx) = watch::channel(false);
        let network = Arc::clone(&self.network);
        let port_id = self.port_id;
        let rx_slot = Arc::clone(&self.rx);
        let task = tokio::spawn(run_tcp_accept_loop(
            listener, network, port_id, rx, rx_slot, stop_rx,
        ));
        Ok((
            NetBackendAttachment::StreamTcp {
                addr,
                mac: self.mac,
                mtu: self.network.mtu(),
            },
            StreamServerHandle {
                stop_tx,
                task: Some(task),
                #[cfg(unix)]
                socket_path: None,
            },
        ))
    }

    /// Detaches the VM and releases all associated port forwards, IP lease, and DNS records.
    pub async fn detach(self) {
        if let Ok(mut guard) = self.rx.lock() {
            let _ = guard.take();
        }
        self.network.detach_vm(&self.vm_id).await;
    }

    /// Synchronously detaches switch port, IP lease, and DNS records (does not await port-forward tasks).
    pub fn detach_sync(&self) {
        if let Ok(mut guard) = self.rx.lock() {
            let _ = guard.take();
        }
        self.network.detach_vm_sync(&self.vm_id);
    }
}

/// Handle controlling a running QEMU `-netdev stream` listener task.
pub struct StreamServerHandle {
    stop_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    #[cfg(unix)]
    socket_path: Option<std::path::PathBuf>,
}

impl StreamServerHandle {
    /// Cleanly stops the stream listener task and removes any Unix socket file.
    pub async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        #[cfg(unix)]
        if let Some(path) = self.socket_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for StreamServerHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
        #[cfg(unix)]
        if let Some(path) = self.socket_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// In-memory bidirectional Layer-2 endpoint attached to a [`VirtualNetwork`].
pub struct MemoryVmEndpoint {
    network: Arc<VirtualNetwork>,
    port_id: PortId,
    rx: mpsc::Receiver<Bytes>,
}

impl MemoryVmEndpoint {
    /// Sends a raw Ethernet frame into the virtual switch.
    pub async fn send_frame(&self, frame: impl Into<Bytes>) {
        self.network.dispatch_from_port(self.port_id, frame.into()).await;
    }

    /// Receives the next Ethernet frame addressed to this VM.
    pub async fn recv_frame(&mut self) -> Option<Bytes> {
        self.rx.recv().await
    }

    /// Receives the next Ethernet frame within `timeout`.
    pub async fn recv_frame_timeout(&mut self, timeout: Duration) -> Option<Bytes> {
        tokio::time::timeout(timeout, self.rx.recv()).await.ok().flatten()
    }
}

fn is_fatal_accept_error(e: &io::Error) -> bool {
    #[cfg(unix)]
    {
        if let Some(code) = e.raw_os_error() {
            return matches!(code, libc::EBADF | libc::EINVAL | libc::ENOTSOCK);
        }
    }
    #[cfg(windows)]
    {
        if let Some(code) = e.raw_os_error() {
            return matches!(code, 10009 | 10022 | 10038);
        }
    }
    let _ = e;
    false
}

#[cfg(unix)]
async fn run_unix_accept_loop(
    listener: UnixListener,
    network: Arc<VirtualNetwork>,
    port_id: PortId,
    mut rx: mpsc::Receiver<Bytes>,
    rx_slot: Arc<Mutex<Option<mpsc::Receiver<Bytes>>>>,
    mut stop_rx: watch::Receiver<bool>,
    socket_path: std::path::PathBuf,
) {
    loop {
        if *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        pump_framed_stream(stream, &network, port_id, &mut rx, &mut stop_rx).await;
                    }
                    Err(e) if is_fatal_accept_error(&e) => {
                        warn!(error = %e, path = %socket_path.display(), "unix stream accept fatal error");
                        break;
                    }
                    Err(e) => {
                        warn!(error = %e, path = %socket_path.display(), "transient unix stream accept error; continuing");
                        tokio::select! {
                            res = stop_rx.changed() => {
                                if res.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                        }
                    }
                }
            }
        }
    }
    let _ = std::fs::remove_file(&socket_path);
    if let Ok(mut guard) = rx_slot.lock() {
        *guard = Some(rx);
    }
}

async fn run_tcp_accept_loop(
    listener: TcpListener,
    network: Arc<VirtualNetwork>,
    port_id: PortId,
    mut rx: mpsc::Receiver<Bytes>,
    rx_slot: Arc<Mutex<Option<mpsc::Receiver<Bytes>>>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    loop {
        if *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let _ = crate::wire::configure_fast_tcp(&stream);
                        pump_framed_stream(stream, &network, port_id, &mut rx, &mut stop_rx).await;
                    }
                    Err(e) if is_fatal_accept_error(&e) => {
                        warn!(error = %e, "TCP stream accept fatal error");
                        break;
                    }
                    Err(e) => {
                        warn!(error = %e, "transient TCP stream accept error; continuing");
                        tokio::select! {
                            res = stop_rx.changed() => {
                                if res.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                        }
                    }
                }
            }
        }
    }
    if let Ok(mut guard) = rx_slot.lock() {
        *guard = Some(rx);
    }
}

async fn pump_framed_stream<S>(
    stream: S,
    network: &Arc<VirtualNetwork>,
    port_id: PortId,
    rx: &mut mpsc::Receiver<Bytes>,
    stop_rx: &mut watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    const WRITE_BATCH_TARGET: usize = 64 * 1024;
    const MAX_READ_BURST: usize = 64;

    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut framed_reader = FramedReader::new();
    let mut write_buf = Vec::with_capacity(WRITE_BATCH_TARGET + MAX_FRAME_LEN + 4);
    loop {
        if *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            inbound = framed_reader.read_frame(&mut rd) => {
                match inbound {
                    Ok(Some(frame)) => {
                        network.dispatch_from_port(port_id, frame).await;
                        // Drain additional complete frames already batched in memory without extra syscalls.
                        for _ in 1..MAX_READ_BURST {
                            match framed_reader.try_next_frame() {
                                Ok(Some(next)) => {
                                    network.dispatch_from_port(port_id, next).await;
                                }
                                Ok(None) => break,
                                Err(e) => {
                                    warn!(error = %e, port_id, "QEMU stream framing error");
                                    return;
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        debug!(port_id, "QEMU stream endpoint closed");
                        break;
                    }
                    Err(e) => {
                        warn!(error = %e, port_id, "QEMU stream read error");
                        break;
                    }
                }
            }
            outbound = rx.recv() => {
                match outbound {
                    Some(frame) => {
                        write_buf.clear();
                        if encode_frame_into(&frame, &mut write_buf).is_err() {
                            network.record_drop();
                            warn!(port_id, len = frame.len(), max = MAX_FRAME_LEN, "dropping oversized/undersized outbound stream frame without disconnecting QEMU");
                        }
                        // Coalesce immediately queued outbound frames into a single batched write.
                        while let Ok(more) = rx.try_recv() {
                            if encode_frame_into(&more, &mut write_buf).is_err() {
                                network.record_drop();
                                warn!(port_id, len = more.len(), max = MAX_FRAME_LEN, "dropping oversized/undersized outbound stream frame without disconnecting QEMU");
                                continue;
                            }
                            if write_buf.len() >= WRITE_BATCH_TARGET {
                                if wr.write_all(&write_buf).await.is_err() {
                                    return;
                                }
                                write_buf.clear();
                            }
                        }
                        if !write_buf.is_empty() && wr.write_all(&write_buf).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }
}

/// Manages the default `bridge` network and user-created isolated virtual networks.
pub struct NetworkManager {
    subnet_pool: Mutex<SubnetPool>,
    dns_registry: DnsRegistry,
    networks_by_id: RwLock<HashMap<String, Arc<VirtualNetwork>>>,
    name_to_id: RwLock<HashMap<String, String>>,
    default_id: String,
    next_id: AtomicU64,
}

impl NetworkManager {
    /// Initializes a manager and automatically creates the default `bridge` network (`10.88.0.0/16`).
    pub fn new() -> Result<Self, NetError> {
        Self::with_default_config(NetworkConfig::default_bridge())
    }

    /// Initializes a manager with a customized default bridge configuration.
    pub fn with_default_config(bridge_cfg: NetworkConfig) -> Result<Self, NetError> {
        let mgr = Self {
            subnet_pool: Mutex::new(SubnetPool::new()),
            dns_registry: DnsRegistry::new(),
            networks_by_id: RwLock::new(HashMap::new()),
            name_to_id: RwLock::new(HashMap::new()),
            default_id: "net-bridge".to_string(),
            next_id: AtomicU64::new(1),
        };
        let subnet = bridge_cfg.subnet.unwrap_or_else(Ipv4Subnet::default_bridge);
        mgr.subnet_pool
            .lock()
            .expect("SubnetPool lock poisoned")
            .reserve(subnet)?;
        let net = VirtualNetwork::create(
            mgr.default_id.clone(),
            bridge_cfg,
            subnet,
            mgr.dns_registry.clone(),
        )?;
        let name = net.name().to_string();
        mgr.networks_by_id
            .write()
            .expect("networks_by_id lock poisoned")
            .insert(mgr.default_id.clone(), net);
        mgr.name_to_id
            .write()
            .expect("name_to_id lock poisoned")
            .insert(name, mgr.default_id.clone());
        Ok(mgr)
    }

    /// Returns the shared Split-Horizon DNS registry across all networks.
    pub fn dns_registry(&self) -> &DnsRegistry {
        &self.dns_registry
    }

    /// Returns the default `bridge` network (`10.88.0.0/16`).
    pub fn default_network(&self) -> Arc<VirtualNetwork> {
        self.networks_by_id
            .read()
            .expect("networks_by_id lock poisoned")
            .get(&self.default_id)
            .expect("default bridge network must exist")
            .clone()
    }

    /// Creates a new custom virtual network with non-overlapping IPAM subnet allocation.
    pub fn create_network(&self, cfg: NetworkConfig) -> Result<Arc<VirtualNetwork>, NetError> {
        let name = cfg.name.clone();
        {
            let names = self.name_to_id.read().expect("name_to_id lock poisoned");
            if names.contains_key(&name) {
                return Err(NetError::NetworkExists(name));
            }
        }
        let subnet = {
            let mut pool = self.subnet_pool.lock().expect("SubnetPool lock poisoned");
            match cfg.subnet {
                Some(explicit) => pool.reserve(explicit)?,
                None => pool.allocate_auto()?,
            }
        };
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let id = format!("net-{seq}");
        let net = match VirtualNetwork::create(id.clone(), cfg, subnet, self.dns_registry.clone()) {
            Ok(n) => n,
            Err(e) => {
                self.subnet_pool
                    .lock()
                    .expect("SubnetPool lock poisoned")
                    .release(subnet);
                return Err(e);
            }
        };
        // Atomically insert into both maps under write locks (consistent lock order: networks_by_id -> name_to_id).
        {
            let mut nets = self.networks_by_id.write().expect("networks_by_id lock poisoned");
            let mut names = self.name_to_id.write().expect("name_to_id lock poisoned");
            if names.contains_key(&name) {
                drop(names);
                drop(nets);
                self.subnet_pool
                    .lock()
                    .expect("SubnetPool lock poisoned")
                    .release(subnet);
                drop(net);
                return Err(NetError::NetworkExists(name));
            }
            nets.insert(id.clone(), Arc::clone(&net));
            names.insert(name, id);
        }
        Ok(net)
    }

    /// Looks up a network by ID or name.
    pub fn get_network(&self, name_or_id: &str) -> Option<Arc<VirtualNetwork>> {
        let nets = self.networks_by_id.read().expect("networks_by_id lock poisoned");
        if let Some(net) = nets.get(name_or_id) {
            return Some(Arc::clone(net));
        }
        let names = self.name_to_id.read().expect("name_to_id lock poisoned");
        let id = names.get(name_or_id)?;
        nets.get(id).cloned()
    }

    /// Lists metadata snapshots of all virtual networks.
    pub fn list_networks(&self) -> Vec<NetworkInfo> {
        self.networks_by_id
            .read()
            .expect("networks_by_id lock poisoned")
            .values()
            .map(|n| n.info())
            .collect()
    }

    /// Deletes a custom network when no VMs remain attached.
    pub async fn remove_network(&self, name_or_id: &str) -> Result<(), NetError> {
        let (net, subnet) = {
            let mut nets = self.networks_by_id.write().expect("networks_by_id lock poisoned");
            let mut names = self.name_to_id.write().expect("name_to_id lock poisoned");
            let id = if nets.contains_key(name_or_id) {
                name_or_id.to_string()
            } else if let Some(mapped) = names.get(name_or_id) {
                mapped.clone()
            } else {
                return Err(NetError::NetworkNotFound(name_or_id.to_string()));
            };
            if id == self.default_id {
                return Err(NetError::CannotRemoveDefaultNetwork);
            }
            let net = nets
                .get(&id)
                .cloned()
                .ok_or_else(|| NetError::NetworkNotFound(name_or_id.to_string()))?;
            if net.info().attached_vms > 0 {
                return Err(NetError::NetworkBusy(net.name().to_string()));
            }
            let name = net.name().to_string();
            let subnet = net.subnet();
            nets.remove(&id);
            names.remove(&name);
            (net, subnet)
        };
        self.subnet_pool
            .lock()
            .expect("SubnetPool lock poisoned")
            .release(subnet);
        net.shutdown().await;
        Ok(())
    }

    /// Cleanly stops every network gateway, stream pump, and host port forwarder.
    pub async fn shutdown_all(&self) {
        let all: Vec<Arc<VirtualNetwork>> = self
            .networks_by_id
            .read()
            .expect("networks_by_id lock poisoned")
            .values()
            .cloned()
            .collect();
        for net in all {
            net.shutdown().await;
        }
    }
}
