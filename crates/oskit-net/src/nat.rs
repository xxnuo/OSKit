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
use crate::wire::{build_udp_frame, ETHERNET_HEADER_LEN, MAX_FRAME_LEN};

/// Idle timeout for general outbound UDP NAT flows.
pub const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Idle timeout for inbound UDP port-forward client mappings.
pub const UDP_INBOUND_TIMEOUT: Duration = Duration::from_secs(60);
/// Default maximum number of concurrent outbound UDP NAT flows per network.
pub const MAX_UDP_NAT_FLOWS: usize = 1024;
/// Default maximum number of concurrent inbound UDP port-forward mappings per network.
pub const MAX_INBOUND_UDP_MAPPINGS: usize = 1024;
/// Maximum UDP payload size that fits in a single wire frame (`MAX_FRAME_LEN - Eth - IPv4 - UDP`).
const MAX_UDP_FRAME_PAYLOAD: usize = MAX_FRAME_LEN - ETHERNET_HEADER_LEN - 20 - 8;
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
        // Embedded Split-Horizon DNS on gateway:53 / host_alias:53 is always served
        // locally (with external forwarding disabled when `self.internal` is true).
        if dst_port == 53 && self.is_gateway_or_host_alias(dst_ip) {
            return NatDecision::LocalDns;
        }
        // On `--internal` networks, block host loopback proxy (gateway/host_alias) and
        // all external/routed destinations. Same-subnet peer VMs communicate directly at L2.
        if self.internal {
            return NatDecision::Drop;
        }
        if self.is_gateway_or_host_alias(dst_ip) {
            return NatDecision::LoopbackProxy(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                dst_port,
            ));
        }
        // Never NAT traffic targeting our own virtual subnet (e.g. unallocated subnet IP)
        // out through the host's network stack.
        if self.subnet.contains(dst_ip) {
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

struct OutboundUdpEntry {
    tx: mpsc::Sender<Vec<u8>>,
    generation: u64,
}

/// Async UDP NAT proxy and inbound UDP port-forward reply tracker.
pub struct UdpNatEngine {
    outbound: HashMap<UdpFlowKey, OutboundUdpEntry>,
    inbound_to_vport: HashMap<InboundUdpKey, u16>,
    inbound_by_vport: HashMap<(Ipv4Addr, u16), InboundUdpEntry>,
    next_vport: u16,
    next_generation: u64,
    max_flows: usize,
    idle_timeout: Duration,
    /// Shared cleanup queue updated when outbound UDP tasks expire (key + generation prevents ABA).
    expired_tx: mpsc::Sender<(UdpFlowKey, u64)>,
    expired_rx: Arc<Mutex<mpsc::Receiver<(UdpFlowKey, u64)>>>,
}

impl Default for UdpNatEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpNatEngine {
    pub fn new() -> Self {
        Self::with_limits(MAX_UDP_NAT_FLOWS, UDP_IDLE_TIMEOUT)
    }

    /// Creates a `UdpNatEngine` with custom flow limit and idle timeout.
    pub fn with_limits(max_flows: usize, idle_timeout: Duration) -> Self {
        let cap = max_flows.max(1).saturating_mul(2).max(64);
        let (expired_tx, expired_rx) = mpsc::channel(cap);
        Self {
            outbound: HashMap::new(),
            inbound_to_vport: HashMap::new(),
            inbound_by_vport: HashMap::new(),
            next_vport: INBOUND_PORT_MIN,
            next_generation: 1,
            max_flows: max_flows.max(1),
            idle_timeout,
            expired_tx,
            expired_rx: Arc::new(Mutex::new(expired_rx)),
        }
    }

    /// Returns the number of currently tracked outbound UDP flows.
    pub fn active_outbound_flows(&self) -> usize {
        self.outbound.len()
    }

    /// Returns the number of currently tracked inbound UDP port-forward mappings.
    pub fn active_inbound_mappings(&self) -> usize {
        self.inbound_by_vport.len()
    }

    /// Returns `true` if any outbound or inbound UDP NAT entries exist and need periodic reaping.
    pub fn has_active_entries(&self) -> bool {
        !self.outbound.is_empty() || !self.inbound_by_vport.is_empty()
    }

    /// Reaps expired outbound UDP flows and stale inbound port-forward mappings.
    pub fn reap(&mut self) {
        if let Ok(mut rx) = self.expired_rx.try_lock() {
            while let Ok((key, generation)) = rx.try_recv() {
                if self
                    .outbound
                    .get(&key)
                    .is_some_and(|entry| entry.generation == generation)
                {
                    self.outbound.remove(&key);
                }
            }
        }
        // Also prune any flow whose background task already exited even if notification channel was full.
        self.outbound.retain(|_, entry| !entry.tx.is_closed());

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
        if self.inbound_by_vport.len() >= MAX_INBOUND_UDP_MAPPINGS {
            trace!(
                limit = MAX_INBOUND_UDP_MAPPINGS,
                "inbound UDP port-forward mapping limit reached; dropping new client"
            );
            return None;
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
    /// Returns `true` if handled (forwarded out the host socket).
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
        // Fast path: non-blocking send avoids allocating or spawning a task per datagram.
        match entry.host_socket.try_send_to(payload, entry.client_addr) {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let sock = Arc::clone(&entry.host_socket);
                let client = entry.client_addr;
                let data = payload.to_vec();
                tokio::spawn(async move {
                    let _ = sock.send_to(&data, client).await;
                });
                true
            }
            Err(_) => true,
        }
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
        if let Some(entry) = self.outbound.get(&key) {
            if entry.tx.try_send(payload.clone()).is_ok() {
                return;
            }
            if !entry.tx.is_closed() {
                return;
            }
            self.outbound.remove(&key);
        }

        if self.outbound.len() >= self.max_flows {
            trace!(
                ?key,
                limit = self.max_flows,
                "UDP NAT concurrent flow limit reached; dropping packet"
            );
            return;
        }

        let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await else {
            return;
        };
        if sock.connect(target).await.is_err() {
            return;
        }
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
        let _ = tx.try_send(payload);
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        self.outbound.insert(key, OutboundUdpEntry { tx, generation });
        let expired_tx = self.expired_tx.clone();
        let idle_timeout = self.idle_timeout;
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_UDP_FRAME_PAYLOAD + 1];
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
                    res = tokio::time::timeout(idle_timeout, sock.recv(&mut buf)) => {
                        match res {
                            Ok(Ok(n)) => {
                                if n > MAX_UDP_FRAME_PAYLOAD {
                                    trace!(?key, n, max = MAX_UDP_FRAME_PAYLOAD, "dropping oversized UDP NAT reply");
                                    continue;
                                }
                                let frame = build_udp_frame(
                                    guest_mac,
                                    gw_mac,
                                    key.orig_dst_ip.octets(),
                                    key.orig_dst_port,
                                    key.guest_ip.octets(),
                                    key.guest_port,
                                    &buf[..n],
                                );
                                match reply_tx.try_send(Bytes::from(frame)) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        trace!(?key, "switch queue full; dropping UDP NAT reply");
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => break,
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
            let _ = expired_tx.try_send((key, generation));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_policy_internal_blocks_gateway_host_alias_and_unallocated_subnet() {
        let subnet: Ipv4Subnet = "10.89.0.0/16".parse().unwrap();
        let gw = Ipv4Addr::new(10, 89, 0, 1);
        let host_alias = Ipv4Addr::new(10, 89, 0, 2);

        let internal = NatPolicy {
            subnet,
            gateway_ip: gw,
            host_alias_ip: host_alias,
            internal: true,
        };
        // Internal DNS on :53 remains allowed (external queries refused by DnsResolver).
        assert_eq!(internal.decide(gw, 53), NatDecision::LocalDns);
        assert_eq!(internal.decide(host_alias, 53), NatDecision::LocalDns);
        // Host loopback bypass via gateway or host_alias MUST be blocked.
        assert_eq!(internal.decide(gw, 8080), NatDecision::Drop);
        assert_eq!(internal.decide(host_alias, 22), NatDecision::Drop);
        // Public and unallocated subnet IPs are also dropped.
        assert_eq!(internal.decide(Ipv4Addr::new(1, 1, 1, 1), 443), NatDecision::Drop);
        assert_eq!(internal.decide(Ipv4Addr::new(10, 89, 0, 99), 80), NatDecision::Drop);

        let normal = NatPolicy {
            subnet,
            gateway_ip: gw,
            host_alias_ip: host_alias,
            internal: false,
        };
        assert_eq!(normal.decide(gw, 53), NatDecision::LocalDns);
        assert_eq!(
            normal.decide(gw, 8080),
            NatDecision::LoopbackProxy(SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)))
        );
        assert_eq!(
            normal.decide(host_alias, 8080),
            NatDecision::LoopbackProxy(SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)))
        );
        // Unallocated subnet IP must NOT fall through to NatDecision::Direct.
        assert_eq!(normal.decide(Ipv4Addr::new(10, 89, 0, 99), 80), NatDecision::Drop);
        // External IP routes Direct.
        assert_eq!(
            normal.decide(Ipv4Addr::new(1, 1, 1, 1), 443),
            NatDecision::Direct(SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)))
        );
    }

    #[tokio::test]
    async fn udp_nat_enforces_max_flows_and_prevents_aba_deletion() {
        let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = echo.local_addr().unwrap();
        let (reply_tx, _reply_rx) = mpsc::channel::<Bytes>(64);

        let mut engine = UdpNatEngine::with_limits(2, Duration::from_secs(30));
        let k1 = UdpFlowKey {
            guest_ip: Ipv4Addr::new(10, 88, 0, 10),
            guest_port: 40001,
            orig_dst_ip: Ipv4Addr::new(10, 88, 0, 2),
            orig_dst_port: target.port(),
        };
        let k2 = UdpFlowKey { guest_port: 40002, ..k1 };
        let k3 = UdpFlowKey { guest_port: 40003, ..k1 };

        engine
            .send_outbound(k1, target, [1; 6], [2; 6], b"a".to_vec(), reply_tx.clone())
            .await;
        engine
            .send_outbound(k2, target, [1; 6], [2; 6], b"b".to_vec(), reply_tx.clone())
            .await;
        assert_eq!(engine.active_outbound_flows(), 2);

        // 3rd distinct flow must be rejected by max_flows = 2.
        engine
            .send_outbound(k3, target, [1; 6], [2; 6], b"c".to_vec(), reply_tx.clone())
            .await;
        assert_eq!(engine.active_outbound_flows(), 2);
        assert!(!engine.outbound.contains_key(&k3));

        // Simulate ABA: stale expiration notice with an older generation ID for k1 must NOT evict live k1.
        let live_gen = engine.outbound.get(&k1).unwrap().generation;
        let stale_gen = live_gen.saturating_sub(1);
        engine.expired_tx.try_send((k1, stale_gen)).unwrap();
        engine.reap();
        assert!(
            engine.outbound.contains_key(&k1),
            "stale generation must not evict newer flow entry (ABA)"
        );

        // Matching generation ID DOES evict the entry on reap.
        engine.expired_tx.try_send((k1, live_gen)).unwrap();
        engine.reap();
        assert!(!engine.outbound.contains_key(&k1));
    }

    #[tokio::test]
    async fn udp_nat_short_idle_timeout_reaps_without_new_packets() {
        let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = echo.local_addr().unwrap();
        let (reply_tx, _reply_rx) = mpsc::channel::<Bytes>(16);

        let mut engine = UdpNatEngine::with_limits(8, Duration::from_millis(60));
        let k1 = UdpFlowKey {
            guest_ip: Ipv4Addr::new(10, 88, 0, 10),
            guest_port: 41000,
            orig_dst_ip: Ipv4Addr::new(10, 88, 0, 2),
            orig_dst_port: target.port(),
        };
        engine
            .send_outbound(k1, target, [1; 6], [2; 6], b"hi".to_vec(), reply_tx)
            .await;
        assert_eq!(engine.active_outbound_flows(), 1);

        tokio::time::sleep(Duration::from_millis(120)).await;
        engine.reap();
        assert_eq!(engine.active_outbound_flows(), 0);
    }
}
