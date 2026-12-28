//! NAT policy, DNAT/SNAT flow tables, and UDP proxy engine for the user-mode gateway.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use smoltcp::iface::SocketHandle;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tracing::trace;

use crate::ipam::Ipv4Subnet;
use crate::wire::build_udp_frame;

/// Idle timeout for general outbound UDP NAT flows.
pub const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Idle timeout for inbound UDP port-forward client mappings.
pub const UDP_INBOUND_TIMEOUT: Duration = Duration::from_secs(60);
/// Start of DNAT port pool used for outbound TCP sockets inside `smoltcp`.
pub const DNAT_PORT_MIN: u16 = 10_000;
/// End of DNAT port pool (inclusive).
pub const DNAT_PORT_MAX: u16 = 59_999;
/// Start of ephemeral local port pool used for inbound TCP port-forward sockets.
pub const INBOUND_PORT_MIN: u16 = 60_000;
/// End of ephemeral local port pool (inclusive).
pub const INBOUND_PORT_MAX: u16 = 65_000;

/// Routing decision for traffic originating inside a guest VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatDecision {
    /// Embedded Split-Horizon DNS on `gateway:53` or `host_alias:53`.
    LocalDns,
    /// Transparent redirect to host loopback `127.0.0.1:<dst_port>`.
    LoopbackProxy(SocketAddr),
    /// Direct outbound connection to the requested IPv4 address and port.
    Direct(SocketAddr),
    /// Blocked by `--internal` network isolation policy.
    Drop,
}

/// Evaluates forwarding policy for a destination IP/port from a guest VM.
#[derive(Debug, Clone, Copy)]
pub struct NatPolicy {
    pub subnet: Ipv4Subnet,
    pub gateway_ip: Ipv4Addr,
    pub host_alias_ip: Ipv4Addr,
    pub internal: bool,
}

impl NatPolicy {
    /// Decides how to handle a packet destined for `(dst_ip, dst_port)`.
    pub fn decide(&self, dst_ip: Ipv4Addr, dst_port: u16) -> NatDecision {
        if dst_ip == self.gateway_ip || dst_ip == self.host_alias_ip {
            if dst_port == 53 {
                return NatDecision::LocalDns;
            }
            return NatDecision::LoopbackProxy(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                dst_port,
            ));
        }
        if self.internal && !self.subnet.contains(dst_ip) {
            return NatDecision::Drop;
        }
        NatDecision::Direct(SocketAddr::new(IpAddr::V4(dst_ip), dst_port))
    }

    /// Returns true if `ip` targets the virtual gateway or `host.oskit.internal` alias.
    pub fn is_gateway_or_host_alias(&self, ip: Ipv4Addr) -> bool {
        ip == self.gateway_ip || ip == self.host_alias_ip
    }
}

/// Key identifying an outbound guest TCP flow before DNAT rewriting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpFlowKey {
    pub guest_ip: Ipv4Addr,
    pub guest_port: u16,
    pub orig_dst_ip: Ipv4Addr,
    pub orig_dst_port: u16,
}

/// Reverse DNAT entry mapping a `smoltcp` local listening port back to the original tuple.
#[derive(Debug, Clone, Copy)]
pub struct TcpDnatEntry {
    pub key: TcpFlowKey,
    pub dnat_port: u16,
    pub handle: SocketHandle,
}

/// Tracks outbound TCP DNAT mappings and port pools for the `smoltcp` gateway.
pub struct TcpDnatTable {
    forward: HashMap<TcpFlowKey, u16>,
    reverse: HashMap<u16, TcpDnatEntry>,
    next_dnat_port: u16,
    next_inbound_port: u16,
}

impl Default for TcpDnatTable {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpDnatTable {
    pub fn new() -> Self {
        Self {
            forward: HashMap::new(),
            reverse: HashMap::new(),
            next_dnat_port: DNAT_PORT_MIN,
            next_inbound_port: INBOUND_PORT_MIN,
        }
    }

    pub fn lookup_forward(&self, key: &TcpFlowKey) -> Option<u16> {
        self.forward.get(key).copied()
    }

    pub fn lookup_reverse(&self, dnat_port: u16) -> Option<TcpDnatEntry> {
        self.reverse.get(&dnat_port).copied()
    }

    pub fn alloc_dnat_port(&mut self) -> Option<u16> {
        let span = (DNAT_PORT_MAX - DNAT_PORT_MIN) as usize + 1;
        for _ in 0..span {
            let p = self.next_dnat_port;
            self.next_dnat_port = if p >= DNAT_PORT_MAX {
                DNAT_PORT_MIN
            } else {
                p + 1
            };
            if !self.reverse.contains_key(&p) {
                return Some(p);
            }
        }
        None
    }

    pub fn alloc_inbound_port(&mut self, in_use: &HashMap<u16, SocketHandle>) -> Option<u16> {
        let span = (INBOUND_PORT_MAX - INBOUND_PORT_MIN) as usize + 1;
        for _ in 0..span {
            let p = self.next_inbound_port;
            self.next_inbound_port = if p >= INBOUND_PORT_MAX {
                INBOUND_PORT_MIN
            } else {
                p + 1
            };
            if !in_use.contains_key(&p) {
                return Some(p);
            }
        }
        None
    }

    pub fn insert(&mut self, key: TcpFlowKey, dnat_port: u16, handle: SocketHandle) {
        self.forward.insert(key, dnat_port);
        self.reverse.insert(
            dnat_port,
            TcpDnatEntry {
                key,
                dnat_port,
                handle,
            },
        );
    }

    pub fn remove_by_port(&mut self, dnat_port: u16) {
        if let Some(entry) = self.reverse.remove(&dnat_port) {
            self.forward.remove(&entry.key);
        }
    }
}

/// Key identifying an outbound guest UDP NAT flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpFlowKey {
    pub guest_ip: Ipv4Addr,
    pub guest_port: u16,
    pub orig_dst_ip: Ipv4Addr,
    pub orig_dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct InboundUdpKey {
    guest_ip: Ipv4Addr,
    guest_port: u16,
    client_addr: SocketAddr,
}

struct InboundUdpEntry {
    host_socket: Arc<UdpSocket>,
    client_addr: SocketAddr,
    last_active: Instant,
}

/// Async UDP NAT proxy and inbound UDP port-forward reply tracker.
pub struct UdpNatEngine {
    outbound: HashMap<UdpFlowKey, mpsc::Sender<Vec<u8>>>,
    inbound_to_vport: HashMap<InboundUdpKey, u16>,
    inbound_by_vport: HashMap<(Ipv4Addr, u16), InboundUdpEntry>,
    next_vport: u16,
    /// Shared cleanup queue updated when outbound UDP tasks expire.
    expired_tx: mpsc::UnboundedSender<UdpFlowKey>,
    expired_rx: Arc<Mutex<mpsc::UnboundedReceiver<UdpFlowKey>>>,
}

impl Default for UdpNatEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpNatEngine {
    pub fn new() -> Self {
        let (expired_tx, expired_rx) = mpsc::unbounded_channel();
        Self {
            outbound: HashMap::new(),
            inbound_to_vport: HashMap::new(),
            inbound_by_vport: HashMap::new(),
            next_vport: INBOUND_PORT_MIN,
            expired_tx,
            expired_rx: Arc::new(Mutex::new(expired_rx)),
        }
    }

    /// Reaps expired outbound UDP flows and stale inbound port-forward mappings.
    pub fn reap(&mut self) {
        if let Ok(mut rx) = self.expired_rx.try_lock() {
            while let Ok(key) = rx.try_recv() {
                self.outbound.remove(&key);
            }
        }
        let now = Instant::now();
        self.inbound_by_vport
            .retain(|_, entry| now.saturating_duration_since(entry.last_active) < UDP_INBOUND_TIMEOUT);
        let live_vports = &self.inbound_by_vport;
        self.inbound_to_vport
            .retain(|k, vp| live_vports.contains_key(&(k.guest_ip, *vp)));
    }

    /// Routes an inbound UDP port-forward datagram from a host socket toward a guest VM.
    pub fn register_inbound_datagram(
        &mut self,
        guest_ip: Ipv4Addr,
        guest_port: u16,
        client_addr: SocketAddr,
        host_socket: Arc<UdpSocket>,
    ) -> Option<u16> {
        self.reap();
        let key = InboundUdpKey {
            guest_ip,
            guest_port,
            client_addr,
        };
        if let Some(&vp) = self.inbound_to_vport.get(&key) {
            if let Some(entry) = self.inbound_by_vport.get_mut(&(guest_ip, vp)) {
                entry.last_active = Instant::now();
                entry.host_socket = host_socket;
                return Some(vp);
            }
        }
        let span = (INBOUND_PORT_MAX - INBOUND_PORT_MIN) as usize + 1;
        let mut chosen = None;
        for _ in 0..span {
            let vp = self.next_vport;
            self.next_vport = if vp >= INBOUND_PORT_MAX {
                INBOUND_PORT_MIN
            } else {
                vp + 1
            };
            if !self.inbound_by_vport.contains_key(&(guest_ip, vp)) {
                chosen = Some(vp);
                break;
            }
        }
        let vp = chosen?;
        self.inbound_to_vport.insert(key, vp);
        self.inbound_by_vport.insert(
            (guest_ip, vp),
            InboundUdpEntry {
                host_socket,
                client_addr,
                last_active: Instant::now(),
            },
        );
        Some(vp)
    }

    /// Checks whether a guest UDP packet replies to an active inbound port-forward mapping.
    ///
    /// Returns `true` if handled (forwarded asynchronously out the host socket).
    pub fn try_forward_inbound_reply(
        &mut self,
        guest_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        gateway_ip: Ipv4Addr,
        payload: &[u8],
    ) -> bool {
        if dst_ip != gateway_ip {
            return false;
        }
        let Some(entry) = self.inbound_by_vport.get_mut(&(guest_ip, dst_port)) else {
            return false;
        };
        entry.last_active = Instant::now();
        let sock = Arc::clone(&entry.host_socket);
        let client = entry.client_addr;
        let data = payload.to_vec();
        tokio::spawn(async move {
            let _ = sock.send_to(&data, client).await;
        });
        true
    }

    /// Forwards an outbound guest UDP datagram through a per-flow host `UdpSocket`.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_outbound(
        &mut self,
        key: UdpFlowKey,
        target: SocketAddr,
        guest_mac: [u8; 6],
        gw_mac: [u8; 6],
        payload: Vec<u8>,
        reply_tx: mpsc::Sender<Bytes>,
    ) {
        self.reap();
        if let Some(tx) = self.outbound.get(&key) {
            if tx.try_send(payload.clone()).is_ok() {
                return;
            }
            if !tx.is_closed() {
                return;
            }
            self.outbound.remove(&key);
        }

        let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await else {
            return;
        };
        if sock.connect(target).await.is_err() {
            return;
        }
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
        let _ = tx.try_send(payload);
        self.outbound.insert(key, tx);
        let expired_tx = self.expired_tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 16_384];
            loop {
                tokio::select! {
                    maybe_out = rx.recv() => {
                        match maybe_out {
                            Some(data) => {
                                let _ = sock.send(&data).await;
                            }
                            None => break,
                        }
                    }
                    res = tokio::time::timeout(UDP_IDLE_TIMEOUT, sock.recv(&mut buf)) => {
                        match res {
                            Ok(Ok(n)) => {
                                let frame = build_udp_frame(
                                    guest_mac,
                                    gw_mac,
                                    key.orig_dst_ip.octets(),
                                    key.orig_dst_port,
                                    key.guest_ip.octets(),
                                    key.guest_port,
                                    &buf[..n],
                                );
                                if reply_tx.send(Bytes::from(frame)).await.is_err() {
                                    break;
                                }
                            }
                            Ok(Err(_)) => break,
                            Err(_) => {
                                trace!(?key, "UDP NAT flow idle timeout");
                                break;
                            }
                        }
                    }
                }
            }
            let _ = expired_tx.send(key);
        });
    }
}
