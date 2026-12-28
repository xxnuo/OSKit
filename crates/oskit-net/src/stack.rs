//! User-mode gateway protocol stack (`smoltcp` + `tokio` async NAT/DNS/DHCP/ARP/ICMP).
//!
//! Runs inside a single lightweight `tokio` task per [`crate::switch::VirtualNetwork`]:
//! - Answers ARP for `gateway_ip` and `host_alias_ip` with `gateway_mac` (`52:55:0a:58:00:01`).
//! - Answers DHCPv4 in `< 1 ms` with assigned lease and Option 26 (`Interface MTU = 9000`).
//! - Answers ICMP Echo Requests targeting `gateway_ip` or `host_alias_ip`.
//! - Routes `:53` UDP and TCP to the embedded Split-Horizon [`DnsResolver`].
//! - Proxies outbound TCP via DNAT/SNAT through `smoltcp` (CUBIC + RFC 7323 window scaling)
//!   to `tokio::net::TcpStream` (mapping `gateway_ip` / `host_alias_ip` to `127.0.0.1`).
//! - Proxies outbound UDP via per-flow `tokio::net::UdpSocket`.
//! - Handles inbound TCP and UDP port forwards from [`crate::port_forward::PortForwardManager`].

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr, Ipv4Address, Ipv4Cidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Notify};
use tracing::{debug, trace, warn};

use crate::dhcp::{extract_dhcp_from_frame, handle_dhcp_payload, DhcpLease};
use crate::dns::DnsResolver;
use crate::nat::{NatDecision, NatPolicy, TcpDnatTable, TcpFlowKey, UdpFlowKey, UdpNatEngine};
use crate::port_forward::{InboundTcpCmd, InboundUdpCmd};
use crate::wire::{
    build_arp_reply, build_icmp_echo_reply, build_tcp_rst_ack, build_udp_frame,
    configure_fast_tcp, eth_src_mac, eth_type_and_offset, recompute_ipv4_l4_checksums,
    ETHERNET_HEADER_LEN, ETH_P_ARP, ETH_P_IPV4, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP,
};

/// Default per-direction TCP socket buffer size (4 MiB -> RFC 7323 window scaling).
pub const DEFAULT_TCP_BUFFER_SIZE: usize = 4 * 1024 * 1024;
/// Maximum number of buffered chunks in each direction between `smoltcp` and a host stream.
const RELAY_CHANNEL_CAP: usize = 64;
/// Chunk size read from host TCP streams.
const RELAY_READ_CHUNK: usize = 64 * 1024;
/// TCP socket idle/retransmission timeout inside `smoltcp`.
const TCP_TIMEOUT_SECS: u64 = 30;
/// Maximum sleep when `smoltcp` timers are active.
const MAX_ACTIVE_POLL_MS: u64 = 25;

/// Shared snapshot of known VM leases and IP-to-MAC bindings updated by `VirtualNetwork`.
#[derive(Default)]
pub struct NetworkDirectory {
    pub dhcp_leases: RwLock<HashMap<[u8; 6], DhcpLease>>,
    pub ip_to_mac: RwLock<HashMap<Ipv4Addr, [u8; 6]>>,
}

impl NetworkDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lookup_lease(&self, mac: &[u8; 6]) -> Option<DhcpLease> {
        self.dhcp_leases.read().ok()?.get(mac).cloned()
    }

    pub fn lookup_mac(&self, ip: Ipv4Addr) -> Option<[u8; 6]> {
        self.ip_to_mac.read().ok()?.get(&ip).copied()
    }
}

/// Configuration required to spawn a [`GatewayStack`].
pub struct GatewayConfig {
    pub network_id: String,
    pub policy: NatPolicy,
    pub gateway_mac: [u8; 6],
    pub mtu: u16,
    pub tcp_buffer_size: usize,
    pub dns_resolver: DnsResolver,
    pub directory: Arc<NetworkDirectory>,
}

/// Handles returned to `VirtualNetwork` for communicating with the running gateway task.
pub struct GatewayHandle {
    pub frame_in_tx: mpsc::Sender<Bytes>,
    pub inbound_tcp_tx: mpsc::Sender<InboundTcpCmd>,
    pub inbound_udp_tx: mpsc::Sender<InboundUdpCmd>,
    pub shutdown_tx: watch::Sender<bool>,
}

struct VirtualGatewayDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    max_eth_frame_size: usize,
}

impl VirtualGatewayDevice {
    fn new(mtu: u16) -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(256),
            tx_queue: VecDeque::with_capacity(256),
            max_eth_frame_size: mtu as usize + ETHERNET_HEADER_LEN,
        }
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
}

impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.tx_queue.push_back(buf);
        res
    }
}

impl Device for VirtualGatewayDevice {
    type RxToken<'a> = VecRxToken where Self: 'a;
    type TxToken<'a> = VecTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let buf = self.rx_queue.pop_front()?;
        Some((
            VecRxToken(buf),
            VecTxToken {
                tx_queue: &mut self.tx_queue,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken {
            tx_queue: &mut self.tx_queue,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.max_eth_frame_size;
        // Skip RX checksum checks (rewritten by DNAT and QEMU csum=off), always compute TX checksums.
        let mut csum = ChecksumCapabilities::ignored();
        csum.ipv4 = Checksum::Tx;
        csum.tcp = Checksum::Tx;
        csum.udp = Checksum::Tx;
        csum.icmpv4 = Checksum::Tx;
        caps.checksum = csum;
        caps
    }
}

enum GuestMsg {
    Data(Bytes),
    Eof,
    Abort,
}

enum HostMsg {
    Data(Bytes),
    Eof,
    Abort,
}

struct TcpRelay {
    handle: SocketHandle,
    dnat_port: Option<u16>,
    inbound_port: Option<u16>,
    to_host_tx: mpsc::Sender<GuestMsg>,
    from_host_rx: mpsc::Receiver<HostMsg>,
    pending_to_smol: Bytes,
    pending_offset: usize,
    to_host_closed: bool,
    from_host_eof: bool,
    host_abort: bool,
}

/// Spawns the gateway protocol stack task wired to `switch_out_tx` (frames destined for VMs).
pub fn spawn_gateway(
    cfg: GatewayConfig,
    switch_out_tx: mpsc::Sender<Bytes>,
) -> GatewayHandle {
    let (frame_in_tx, frame_in_rx) = mpsc::channel::<Bytes>(1024);
    let (inbound_tcp_tx, inbound_tcp_rx) = mpsc::channel::<InboundTcpCmd>(256);
    let (inbound_udp_tx, inbound_udp_rx) = mpsc::channel::<InboundUdpCmd>(512);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        let mut runner = GatewayRunner::new(
            cfg,
            switch_out_tx,
            frame_in_rx,
            inbound_tcp_rx,
            inbound_udp_rx,
            shutdown_rx,
        );
        runner.run().await;
    });

    GatewayHandle {
        frame_in_tx,
        inbound_tcp_tx,
        inbound_udp_tx,
        shutdown_tx,
    }
}

struct GatewayRunner {
    network_id: String,
    policy: NatPolicy,
    gw_mac: [u8; 6],
    tcp_buffer_size: usize,
    dns_resolver: DnsResolver,
    directory: Arc<NetworkDirectory>,

    switch_out_tx: mpsc::Sender<Bytes>,
    frame_in_rx: mpsc::Receiver<Bytes>,
    inbound_tcp_rx: mpsc::Receiver<InboundTcpCmd>,
    inbound_udp_rx: mpsc::Receiver<InboundUdpCmd>,
    shutdown_rx: watch::Receiver<bool>,

    start_time: Instant,
    device: VirtualGatewayDevice,
    iface: Interface,
    sockets: SocketSet<'static>,

    dnat: TcpDnatTable,
    inbound_ports: HashMap<u16, SocketHandle>,
    relays: Vec<TcpRelay>,
    relay_notify: Arc<Notify>,
    udp_nat: UdpNatEngine,
}

impl GatewayRunner {
    fn new(
        cfg: GatewayConfig,
        switch_out_tx: mpsc::Sender<Bytes>,
        frame_in_rx: mpsc::Receiver<Bytes>,
        inbound_tcp_rx: mpsc::Receiver<InboundTcpCmd>,
        inbound_udp_rx: mpsc::Receiver<InboundUdpCmd>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        let start_time = Instant::now();
        let mut device = VirtualGatewayDevice::new(cfg.mtu);
        let mut smol_cfg = Config::new(EthernetAddress(cfg.gateway_mac).into());
        smol_cfg.random_seed = rand::random::<u64>().max(1);
        let mut iface = Interface::new(smol_cfg, &mut device, SmolInstant::from_micros(0));
        let gw_octets = cfg.policy.gateway_ip.octets();
        let gw_cidr = Ipv4Cidr::new(
            Ipv4Address::new(gw_octets[0], gw_octets[1], gw_octets[2], gw_octets[3]),
            cfg.policy.subnet.prefix_len(),
        );
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::Ipv4(gw_cidr));
        });

        Self {
            network_id: cfg.network_id,
            policy: cfg.policy,
            gw_mac: cfg.gateway_mac,
            tcp_buffer_size: cfg.tcp_buffer_size.max(64 * 1024),
            dns_resolver: cfg.dns_resolver,
            directory: cfg.directory,
            switch_out_tx,
            frame_in_rx,
            inbound_tcp_rx,
            inbound_udp_rx,
            shutdown_rx,
            start_time,
            device,
            iface,
            sockets: SocketSet::new(Vec::with_capacity(64)),
            dnat: TcpDnatTable::new(),
            inbound_ports: HashMap::new(),
            relays: Vec::new(),
            relay_notify: Arc::new(Notify::new()),
            udp_nat: UdpNatEngine::new(),
        }
    }

    #[inline]
    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.start_time.elapsed().as_micros() as i64)
    }

    async fn run(&mut self) {
        loop {
            if *self.shutdown_rx.borrow() {
                break;
            }

            // Drain any queued frames and commands without blocking.
            while let Ok(frame) = self.frame_in_rx.try_recv() {
                self.handle_inbound_frame(&frame).await;
            }
            while let Ok(cmd) = self.inbound_tcp_rx.try_recv() {
                self.handle_inbound_tcp(cmd);
            }
            while let Ok(cmd) = self.inbound_udp_rx.try_recv() {
                self.handle_inbound_udp(cmd).await;
            }

            self.poll_stack().await;

            // Compute next wake timeout from smoltcp timers.
            let sleep_dur = match self.iface.poll_delay(self.now(), &self.sockets) {
                Some(d) => {
                    let ms = d.total_micros().div_ceil(1000).clamp(1, MAX_ACTIVE_POLL_MS);
                    Duration::from_millis(ms)
                }
                None => Duration::from_secs(3600),
            };

            tokio::select! {
                biased;
                _ = self.shutdown_rx.changed() => {
                    if *self.shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = self.relay_notify.notified() => {}
                maybe_frame = self.frame_in_rx.recv() => {
                    match maybe_frame {
                        Some(frame) => self.handle_inbound_frame(&frame).await,
                        None => break,
                    }
                }
                maybe_tcp = self.inbound_tcp_rx.recv() => {
                    if let Some(cmd) = maybe_tcp {
                        self.handle_inbound_tcp(cmd);
                    }
                }
                maybe_udp = self.inbound_udp_rx.recv() => {
                    if let Some(cmd) = maybe_udp {
                        self.handle_inbound_udp(cmd).await;
                    }
                }
                _ = tokio::time::sleep(sleep_dur) => {}
            }
        }
        debug!(network_id = %self.network_id, "gateway stack exited cleanly");
    }

    async fn poll_stack(&mut self) {
        for _ in 0..4 {
            self.iface.poll(self.now(), &mut self.device, &mut self.sockets);
            self.pump_relays();
            self.iface.poll(self.now(), &mut self.device, &mut self.sockets);
            let answered_arp = self.flush_tx().await;
            if !answered_arp {
                break;
            }
        }
    }

    async fn flush_tx(&mut self) -> bool {
        let mut answered_arp = false;
        while let Some(mut frame) = self.device.tx_queue.pop_front() {
            // Fast-path: answer smoltcp's own ARP requests from the switch directory to avoid RTT.
            if self.try_local_arp_for_smoltcp(&frame) {
                answered_arp = true;
                continue;
            }
            self.apply_snat(&mut frame);
            let _ = self.switch_out_tx.send(Bytes::from(frame)).await;
        }
        answered_arp
    }

    fn try_local_arp_for_smoltcp(&mut self, frame: &[u8]) -> bool {
        let Some((et, l3)) = eth_type_and_offset(frame) else {
            return false;
        };
        if et != ETH_P_ARP || frame.len() < l3 + 28 {
            return false;
        }
        let arp = &frame[l3..];
        let op = u16::from_be_bytes([arp[6], arp[7]]);
        if op != 1 {
            return false;
        }
        let target_ip = Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]);
        let sender_ip: [u8; 4] = arp[14..18].try_into().unwrap();
        let Some(known_mac) = self.directory.lookup_mac(target_ip) else {
            return false;
        };
        let reply = build_arp_reply(self.gw_mac, known_mac, target_ip.octets(), sender_ip);
        self.device.rx_queue.push_back(reply);
        true
    }

    fn apply_snat(&self, frame: &mut [u8]) {
        let Some((et, l3)) = eth_type_and_offset(frame) else {
            return;
        };
        if et != ETH_P_IPV4 || frame.len() < l3 + 20 {
            return;
        }
        let ihl = ((frame[l3] & 0x0f) as usize) * 4;
        if ihl < 20 || frame.len() < l3 + ihl + 20 {
            return;
        }
        if frame[l3 + 9] != IPPROTO_TCP {
            return;
        }
        let src_ip = Ipv4Addr::new(
            frame[l3 + 12],
            frame[l3 + 13],
            frame[l3 + 14],
            frame[l3 + 15],
        );
        if src_ip != self.policy.gateway_ip {
            return;
        }
        let l4 = l3 + ihl;
        let src_port = u16::from_be_bytes([frame[l4], frame[l4 + 1]]);
        let Some(entry) = self.dnat.lookup_reverse(src_port) else {
            return;
        };
        frame[l3 + 12..l3 + 16].copy_from_slice(&entry.key.orig_dst_ip.octets());
        frame[l4..l4 + 2].copy_from_slice(&entry.key.orig_dst_port.to_be_bytes());
        recompute_ipv4_l4_checksums(frame);
    }

    async fn handle_inbound_frame(&mut self, frame: &[u8]) {
        let Some((et, l3)) = eth_type_and_offset(frame) else {
            return;
        };
        match et {
            ETH_P_ARP => self.handle_arp(frame, l3).await,
            ETH_P_IPV4 => self.handle_ipv4(frame, l3).await,
            _ => {}
        }
    }

    async fn handle_arp(&mut self, frame: &[u8], l3: usize) {
        if frame.len() < l3 + 28 {
            return;
        }
        let arp = &frame[l3..];
        let op = u16::from_be_bytes([arp[6], arp[7]]);
        if op == 2 {
            // Feed ARP replies into smoltcp so neighbor cache stays fresh.
            self.device.rx_queue.push_back(frame.to_vec());
            return;
        }
        if op != 1 {
            return;
        }
        let sender_mac: [u8; 6] = arp[8..14].try_into().unwrap();
        let sender_ip: [u8; 4] = arp[14..18].try_into().unwrap();
        let target_ip = Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]);
        if self.policy.is_gateway_or_host_alias(target_ip) {
            let reply = build_arp_reply(sender_mac, self.gw_mac, target_ip.octets(), sender_ip);
            let _ = self.switch_out_tx.send(Bytes::from(reply)).await;
        }
    }

    async fn handle_ipv4(&mut self, frame: &[u8], l3: usize) {
        if frame.len() < l3 + 20 || (frame[l3] >> 4) != 4 {
            return;
        }
        let ihl = ((frame[l3] & 0x0f) as usize) * 4;
        let total_len = u16::from_be_bytes([frame[l3 + 2], frame[l3 + 3]]) as usize;
        if ihl < 20 || total_len < ihl || l3 + total_len > frame.len() {
            return;
        }
        let proto = frame[l3 + 9];
        let src_ip = Ipv4Addr::new(
            frame[l3 + 12],
            frame[l3 + 13],
            frame[l3 + 14],
            frame[l3 + 15],
        );
        let dst_ip = Ipv4Addr::new(
            frame[l3 + 16],
            frame[l3 + 17],
            frame[l3 + 18],
            frame[l3 + 19],
        );
        let guest_mac = match eth_src_mac(frame) {
            Some(m) => m,
            None => return,
        };
        let l4 = &frame[l3 + ihl..l3 + total_len];

        match proto {
            IPPROTO_UDP => {
                self.handle_udp(frame, guest_mac, src_ip, dst_ip, l4).await;
            }
            IPPROTO_ICMP => {
                if self.policy.is_gateway_or_host_alias(dst_ip) {
                    if let Some(reply) = build_icmp_echo_reply(
                        guest_mac,
                        self.gw_mac,
                        dst_ip.octets(),
                        src_ip.octets(),
                        l4,
                    ) {
                        let _ = self.switch_out_tx.send(Bytes::from(reply)).await;
                    }
                }
            }
            IPPROTO_TCP => {
                self.handle_tcp(frame, l3, ihl, guest_mac, src_ip, dst_ip, l4)
                    .await;
            }
            _ => {}
        }
    }

    async fn handle_udp(
        &mut self,
        full_frame: &[u8],
        guest_mac: [u8; 6],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        udp: &[u8],
    ) {
        if udp.len() < 8 {
            return;
        }
        // 1. DHCPv4 (< 1 ms fast path).
        if let Some((dhcp_payload, req_mac)) = extract_dhcp_from_frame(full_frame) {
            if let Some(lease) = self.directory.lookup_lease(&req_mac) {
                if let Some(reply) =
                    handle_dhcp_payload(dhcp_payload, req_mac, self.gw_mac, &lease)
                {
                    let _ = self.switch_out_tx.send(Bytes::from(reply)).await;
                }
            }
            return;
        }

        let src_port = u16::from_be_bytes([udp[0], udp[1]]);
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        if udp_len < 8 || udp_len > udp.len() {
            return;
        }
        let payload = &udp[8..udp_len];

        // 2. Reply to an inbound `-p host:guest/udp` mapping.
        if self.udp_nat.try_forward_inbound_reply(
            src_ip,
            dst_ip,
            dst_port,
            self.policy.gateway_ip,
            payload,
        ) {
            return;
        }

        // 3. Apply NAT policy.
        match self.policy.decide(dst_ip, dst_port) {
            NatDecision::LocalDns => {
                let resolver = self.dns_resolver.clone();
                let net_id = self.network_id.clone();
                let host_alias = self.policy.host_alias_ip;
                let allow_external = !self.policy.internal;
                let out_tx = self.switch_out_tx.clone();
                let gw_mac = self.gw_mac;
                let query = payload.to_vec();
                tokio::spawn(async move {
                    if let Some(answer) = resolver
                        .resolve_query(&query, &net_id, host_alias, allow_external)
                        .await
                    {
                        let frame = build_udp_frame(
                            guest_mac,
                            gw_mac,
                            dst_ip.octets(),
                            dst_port,
                            src_ip.octets(),
                            src_port,
                            &answer,
                        );
                        let _ = out_tx.send(Bytes::from(frame)).await;
                    }
                });
            }
            NatDecision::LoopbackProxy(target) | NatDecision::Direct(target) => {
                let key = UdpFlowKey {
                    guest_ip: src_ip,
                    guest_port: src_port,
                    orig_dst_ip: dst_ip,
                    orig_dst_port: dst_port,
                };
                self.udp_nat
                    .send_outbound(
                        key,
                        target,
                        guest_mac,
                        self.gw_mac,
                        payload.to_vec(),
                        self.switch_out_tx.clone(),
                    )
                    .await;
            }
            NatDecision::Drop => {
                trace!(%src_ip, %dst_ip, dst_port, "dropped outbound UDP on --internal network");
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_tcp(
        &mut self,
        full_frame: &[u8],
        l3: usize,
        ihl: usize,
        guest_mac: [u8; 6],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        tcp: &[u8],
    ) {
        if tcp.len() < 20 {
            return;
        }
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let flags = tcp[13];

        // 1. Packet belonging to an active inbound `-p` TCP socket owned by smoltcp.
        if dst_ip == self.policy.gateway_ip && self.inbound_ports.contains_key(&dst_port) {
            self.device.rx_queue.push_back(full_frame.to_vec());
            return;
        }

        let key = TcpFlowKey {
            guest_ip: src_ip,
            guest_port: src_port,
            orig_dst_ip: dst_ip,
            orig_dst_port: dst_port,
        };

        // 2. Existing outbound DNAT flow.
        if let Some(dnat_port) = self.dnat.lookup_forward(&key) {
            let mut rewritten = full_frame.to_vec();
            let l4 = l3 + ihl;
            rewritten[l3 + 16..l3 + 20].copy_from_slice(&self.policy.gateway_ip.octets());
            rewritten[l4 + 2..l4 + 4].copy_from_slice(&dnat_port.to_be_bytes());
            self.device.rx_queue.push_back(rewritten);
            return;
        }

        // 3. New outbound connection (pure SYN).
        let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
        if !is_syn {
            return;
        }

        let decision = self.policy.decide(dst_ip, dst_port);
        if decision == NatDecision::Drop {
            trace!(%src_ip, %dst_ip, dst_port, "rejected outbound TCP on --internal network");
            let rst = build_tcp_rst_ack(
                guest_mac,
                self.gw_mac,
                dst_ip.octets(),
                dst_port,
                src_ip.octets(),
                src_port,
                0,
                seq.wrapping_add(1),
            );
            let _ = self.switch_out_tx.send(Bytes::from(rst)).await;
            return;
        }

        let Some(dnat_port) = self.dnat.alloc_dnat_port() else {
            warn!("outbound TCP DNAT port pool exhausted");
            return;
        };

        let mut sock = self.new_tcp_socket();
        if let Err(e) = sock.listen(dnat_port) {
            warn!(error = ?e, dnat_port, "smoltcp listen failed");
            return;
        }
        let handle = self.sockets.add(sock);
        self.dnat.insert(key, dnat_port, handle);

        let (to_host_tx, to_host_rx) = mpsc::channel::<GuestMsg>(RELAY_CHANNEL_CAP);
        let (from_host_tx, from_host_rx) = mpsc::channel::<HostMsg>(RELAY_CHANNEL_CAP);
        let notify = Arc::clone(&self.relay_notify);

        match decision {
            NatDecision::LocalDns => {
                let resolver = self.dns_resolver.clone();
                let net_id = self.network_id.clone();
                let host_alias = self.policy.host_alias_ip;
                let allow_external = !self.policy.internal;
                tokio::spawn(async move {
                    let (a, b) = tokio::io::duplex(64 * 1024);
                    let dns_task = tokio::spawn(resolver.handle_tcp_duplex(
                        b,
                        net_id,
                        host_alias,
                        allow_external,
                    ));
                    relay_async_stream(a, to_host_rx, from_host_tx, notify).await;
                    dns_task.abort();
                });
            }
            NatDecision::LoopbackProxy(target) | NatDecision::Direct(target) => {
                tokio::spawn(async move {
                    match TcpStream::connect(target).await {
                        Ok(stream) => {
                            let _ = configure_fast_tcp(&stream);
                            relay_async_stream(stream, to_host_rx, from_host_tx, notify).await;
                        }
                        Err(e) => {
                            trace!(error = %e, %target, "outbound NAT TCP connect failed");
                            let _ = from_host_tx.send(HostMsg::Abort).await;
                            notify.notify_one();
                        }
                    }
                });
            }
            NatDecision::Drop => unreachable!(),
        }

        self.relays.push(TcpRelay {
            handle,
            dnat_port: Some(dnat_port),
            inbound_port: None,
            to_host_tx,
            from_host_rx,
            pending_to_smol: Bytes::new(),
            pending_offset: 0,
            to_host_closed: false,
            from_host_eof: false,
            host_abort: false,
        });

        let mut rewritten = full_frame.to_vec();
        let l4 = l3 + ihl;
        rewritten[l3 + 16..l3 + 20].copy_from_slice(&self.policy.gateway_ip.octets());
        rewritten[l4 + 2..l4 + 4].copy_from_slice(&dnat_port.to_be_bytes());
        self.device.rx_queue.push_back(rewritten);
    }

    fn handle_inbound_tcp(&mut self, cmd: InboundTcpCmd) {
        let Some(local_port) = self.dnat.alloc_inbound_port(&self.inbound_ports) else {
            warn!("inbound TCP ephemeral port pool exhausted");
            return;
        };
        let mut sock = self.new_tcp_socket();
        let g = cmd.guest_ip.octets();
        if let Err(e) = sock.connect(
            self.iface.context(),
            (IpAddress::Ipv4(Ipv4Address::new(g[0], g[1], g[2], g[3])), cmd.guest_port),
            local_port,
        ) {
            warn!(error = ?e, guest_ip = %cmd.guest_ip, guest_port = cmd.guest_port, "inbound smoltcp connect failed");
            return;
        }
        let handle = self.sockets.add(sock);
        self.inbound_ports.insert(local_port, handle);

        let (to_host_tx, to_host_rx) = mpsc::channel::<GuestMsg>(RELAY_CHANNEL_CAP);
        let (from_host_tx, from_host_rx) = mpsc::channel::<HostMsg>(RELAY_CHANNEL_CAP);
        let notify = Arc::clone(&self.relay_notify);
        tokio::spawn(async move {
            relay_async_stream(cmd.stream, to_host_rx, from_host_tx, notify).await;
        });

        self.relays.push(TcpRelay {
            handle,
            dnat_port: None,
            inbound_port: Some(local_port),
            to_host_tx,
            from_host_rx,
            pending_to_smol: Bytes::new(),
            pending_offset: 0,
            to_host_closed: false,
            from_host_eof: false,
            host_abort: false,
        });
    }

    async fn handle_inbound_udp(&mut self, cmd: InboundUdpCmd) {
        let Some(vport) = self.udp_nat.register_inbound_datagram(
            cmd.guest_ip,
            cmd.guest_port,
            cmd.client_addr,
            cmd.host_socket,
        ) else {
            return;
        };
        let Some(guest_mac) = self.directory.lookup_mac(cmd.guest_ip) else {
            return;
        };
        let frame = build_udp_frame(
            guest_mac,
            self.gw_mac,
            self.policy.gateway_ip.octets(),
            vport,
            cmd.guest_ip.octets(),
            cmd.guest_port,
            &cmd.payload,
        );
        let _ = self.switch_out_tx.send(Bytes::from(frame)).await;
    }

    fn new_tcp_socket(&self) -> tcp::Socket<'static> {
        let rx_buf = tcp::SocketBuffer::new(vec![0u8; self.tcp_buffer_size]);
        let tx_buf = tcp::SocketBuffer::new(vec![0u8; self.tcp_buffer_size]);
        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        sock.set_congestion_control(tcp::CongestionControl::Cubic);
        sock.set_timeout(Some(SmolDuration::from_secs(TCP_TIMEOUT_SECS)));
        sock
    }

    fn pump_relays(&mut self) {
        let mut i = 0;
        while i < self.relays.len() {
            let mut remove = false;
            {
                let relay = &mut self.relays[i];
                let sock = self.sockets.get_mut::<tcp::Socket>(relay.handle);

                // Drain messages coming from the host stream.
                while !relay.host_abort && relay.pending_offset >= relay.pending_to_smol.len() && !relay.from_host_eof {
                    match relay.from_host_rx.try_recv() {
                        Ok(HostMsg::Data(chunk)) => {
                            relay.pending_to_smol = chunk;
                            relay.pending_offset = 0;
                        }
                        Ok(HostMsg::Eof) => {
                            relay.from_host_eof = true;
                        }
                        Ok(HostMsg::Abort) | Err(mpsc::error::TryRecvError::Disconnected) => {
                            relay.host_abort = true;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }

                if relay.host_abort {
                    sock.abort();
                    if !relay.to_host_closed {
                        let _ = relay.to_host_tx.try_send(GuestMsg::Abort);
                        relay.to_host_closed = true;
                    }
                } else {
                    // Push pending host bytes into smoltcp.
                    while relay.pending_offset < relay.pending_to_smol.len() && sock.can_send() {
                        let slice = &relay.pending_to_smol[relay.pending_offset..];
                        match sock.send_slice(slice) {
                            Ok(0) => break,
                            Ok(n) => {
                                relay.pending_offset += n;
                                if relay.pending_offset >= relay.pending_to_smol.len() {
                                    relay.pending_to_smol = Bytes::new();
                                    relay.pending_offset = 0;
                                    // Immediately pull next queued chunk if available.
                                    match relay.from_host_rx.try_recv() {
                                        Ok(HostMsg::Data(chunk)) => {
                                            relay.pending_to_smol = chunk;
                                            relay.pending_offset = 0;
                                        }
                                        Ok(HostMsg::Eof) => relay.from_host_eof = true,
                                        Ok(HostMsg::Abort) => {
                                            relay.host_abort = true;
                                            sock.abort();
                                            break;
                                        }
                                        Err(_) => {}
                                    }
                                }
                            }
                            Err(_) => {
                                relay.host_abort = true;
                                sock.abort();
                                break;
                            }
                        }
                    }

                    // Propagate host EOF -> smoltcp FIN once buffered data is written.
                    if relay.from_host_eof
                        && relay.pending_offset >= relay.pending_to_smol.len()
                        && sock.may_send()
                    {
                        sock.close();
                    }

                    // Pull guest bytes from smoltcp into host channel with bounded backpressure.
                    while sock.can_recv() && !relay.to_host_closed && relay.to_host_tx.capacity() > 0 {
                        let mut out = None;
                        match sock.recv(|buf| {
                            let n = buf.len().min(RELAY_READ_CHUNK);
                            if n > 0 {
                                out = Some(Bytes::copy_from_slice(&buf[..n]));
                            }
                            (n, ())
                        }) {
                            Ok(()) => {
                                if let Some(chunk) = out {
                                    if relay.to_host_tx.try_send(GuestMsg::Data(chunk)).is_err() {
                                        relay.to_host_closed = true;
                                        sock.abort();
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }

                    // Guest sent FIN and we drained all bytes -> propagate EOF to host.
                    if !relay.to_host_closed
                        && !sock.can_recv()
                        && !sock.may_recv()
                        && !matches!(
                            sock.state(),
                            tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived
                        )
                    {
                        let _ = relay.to_host_tx.try_send(GuestMsg::Eof);
                        relay.to_host_closed = true;
                    }
                }

                if sock.state() == tcp::State::Closed {
                    remove = true;
                }
            }

            if remove {
                let relay = self.relays.swap_remove(i);
                self.sockets.remove(relay.handle);
                if let Some(dnat_port) = relay.dnat_port {
                    self.dnat.remove_by_port(dnat_port);
                }
                if let Some(inbound_port) = relay.inbound_port {
                    self.inbound_ports.remove(&inbound_port);
                }
            } else {
                i += 1;
            }
        }
    }
}

async fn relay_async_stream<S>(
    stream: S,
    mut to_host_rx: mpsc::Receiver<GuestMsg>,
    from_host_tx: mpsc::Sender<HostMsg>,
    notify: Arc<Notify>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let notify_r = Arc::clone(&notify);
    let read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; RELAY_READ_CHUNK];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) => {
                    let _ = from_host_tx.send(HostMsg::Eof).await;
                    notify_r.notify_one();
                    break;
                }
                Ok(n) => {
                    let chunk = Bytes::copy_from_slice(&buf[..n]);
                    if from_host_tx.send(HostMsg::Data(chunk)).await.is_err() {
                        break;
                    }
                    notify_r.notify_one();
                }
                Err(_) => {
                    let _ = from_host_tx.send(HostMsg::Abort).await;
                    notify_r.notify_one();
                    break;
                }
            }
        }
    });

    let read_abort = read_task.abort_handle();
    let write_task = tokio::spawn(async move {
        while let Some(msg) = to_host_rx.recv().await {
            notify.notify_one();
            match msg {
                GuestMsg::Data(chunk) => {
                    if wr.write_all(&chunk).await.is_err() {
                        read_abort.abort();
                        break;
                    }
                }
                GuestMsg::Eof => {
                    let _ = wr.shutdown().await;
                    break;
                }
                GuestMsg::Abort => {
                    read_abort.abort();
                    break;
                }
            }
        }
    });

    let _ = tokio::join!(read_task, write_task);
}
