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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use smoltcp::iface::{
    Config, Interface, PollIngressSingleResult, PollResult, SocketHandle, SocketSet,
};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr, Ipv4Address, Ipv4Cidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Notify, Semaphore};
use tracing::{debug, trace, warn};

use crate::dhcp::{extract_dhcp_from_frame, handle_dhcp_payload, DhcpLease};
use crate::dns::{truncate_dns_udp_reply, DnsResolver};
use crate::nat::{NatDecision, NatPolicy, TcpDnatTable, TcpFlowKey, UdpFlowKey, UdpNatEngine};
use crate::port_forward::{InboundTcpCmd, InboundUdpCmd};
use crate::wire::{
    build_arp_reply, build_icmp_echo_reply, build_tcp_rst_ack, build_udp_frame,
    configure_fast_tcp, eth_src_mac, eth_type_and_offset, nat_rewrite_ipv4_dst_at,
    nat_rewrite_ipv4_src_at, ETHERNET_HEADER_LEN, ETH_P_ARP, ETH_P_IPV4, IPPROTO_ICMP,
    IPPROTO_TCP, IPPROTO_UDP, MAX_FRAME_LEN, MIN_FRAME_LEN,
};

/// Default per-direction TCP socket buffer size (512 KiB -> 1 MiB per relay, supporting full MTU 9000 throughput).
pub const DEFAULT_TCP_BUFFER_SIZE: usize = 512 * 1024;
/// Default maximum number of concurrent TCP relays per virtual network gateway.
pub const MAX_CONCURRENT_TCP_RELAYS: usize = 512;
/// Maximum number of buffered chunks in each direction between `smoltcp` and a host stream.
const RELAY_CHANNEL_CAP: usize = 64;
/// Chunk size read from host TCP streams.
const RELAY_READ_CHUNK: usize = 64 * 1024;
/// TCP socket idle/retransmission timeout inside `smoltcp`.
const TCP_TIMEOUT_SECS: u64 = 30;
/// TCP keepalive probe interval inside `smoltcp` to reclaim silently dead connections.
const TCP_KEEPALIVE_SECS: u64 = 15;
/// Timeout for outbound host TCP `connect()` calls.
const OUTBOUND_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Background reap cadence for idle UDP NAT flows and inbound UDP mappings.
const UDP_REAP_INTERVAL: Duration = Duration::from_secs(15);
/// Maximum concurrent in-flight UDP DNS handler tasks spawned by the gateway.
const MAX_CONCURRENT_UDP_DNS_TASKS: usize = 256;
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

/// Maximum number of reusable RX frame buffers cached in `VirtualGatewayDevice`.
const RX_BUF_POOL_CAP: usize = 64;
/// Reusable arena chunk size for outgoing smoltcp Ethernet frames (sized to stay L2-cache hot).
const TX_ARENA_CAPACITY: usize = 256 * 1024;
/// Number of `AtomicU64` words covering all `MAX_CONCURRENT_TCP_RELAYS` slots.
const RELAY_BITMAP_WORDS: usize = MAX_CONCURRENT_TCP_RELAYS / 64;

const _: () = assert!(MAX_CONCURRENT_TCP_RELAYS.is_multiple_of(64));

/// Lock-free 512-bit active-relay bitmap paired with a `Notify` so `pump_relays` visits
/// only active relays (`O(active)`) instead of scanning all idle connections on every poll.
struct ActiveRelayNotify {
    bits: [AtomicU64; RELAY_BITMAP_WORDS],
    notify: Notify,
}

impl ActiveRelayNotify {
    fn new() -> Self {
        Self {
            bits: std::array::from_fn(|_| AtomicU64::new(0)),
            notify: Notify::new(),
        }
    }

    #[inline]
    fn mark_and_notify(&self, slot: usize) {
        let word = slot >> 6;
        let mask = 1u64 << (slot & 63);
        self.bits[word].fetch_or(mask, Ordering::Release);
        self.notify.notify_one();
    }

    #[inline]
    fn mark_local(&self, slot: usize) {
        let word = slot >> 6;
        let mask = 1u64 << (slot & 63);
        self.bits[word].fetch_or(mask, Ordering::Relaxed);
    }

    #[inline]
    fn take_all(&self) -> [u64; RELAY_BITMAP_WORDS] {
        let mut out = [0u64; RELAY_BITMAP_WORDS];
        for (dst, src) in out.iter_mut().zip(&self.bits) {
            *dst = src.swap(0, Ordering::AcqRel);
        }
        out
    }

    #[inline]
    fn has_any(&self) -> bool {
        self.bits.iter().any(|w| w.load(Ordering::Acquire) != 0)
    }

    #[inline]
    fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}

struct VirtualGatewayDevice {
    rx_queue: VecDeque<Vec<u8>>,
    rx_pool: Vec<Vec<u8>>,
    tx_queue: VecDeque<BytesMut>,
    tx_arena: BytesMut,
    max_eth_frame_size: usize,
}

impl VirtualGatewayDevice {
    fn new(mtu: u16) -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(256),
            rx_pool: Vec::with_capacity(RX_BUF_POOL_CAP),
            tx_queue: VecDeque::with_capacity(256),
            tx_arena: BytesMut::with_capacity(TX_ARENA_CAPACITY),
            max_eth_frame_size: mtu as usize + ETHERNET_HEADER_LEN,
        }
    }

    #[inline]
    fn take_rx_buf(&mut self, len: usize) -> Vec<u8> {
        match self.rx_pool.pop() {
            Some(mut buf) => {
                buf.clear();
                if buf.capacity() < len {
                    buf.reserve(len - buf.capacity());
                }
                buf
            }
            None => Vec::with_capacity(len.max(self.max_eth_frame_size)),
        }
    }

    #[inline]
    fn push_rx_slice(&mut self, frame: &[u8]) {
        let mut buf = self.take_rx_buf(frame.len());
        buf.extend_from_slice(frame);
        self.rx_queue.push_back(buf);
    }

    #[inline]
    fn push_rx_dnat(
        &mut self,
        frame: &[u8],
        l3: usize,
        ihl: usize,
        new_dst_ip: [u8; 4],
        new_dst_port: u16,
    ) {
        let mut buf = self.take_rx_buf(frame.len());
        buf.extend_from_slice(frame);
        nat_rewrite_ipv4_dst_at(&mut buf, l3, ihl, new_dst_ip, Some(new_dst_port));
        self.rx_queue.push_back(buf);
    }
}

struct PooledRxToken<'a> {
    buf: Vec<u8>,
    rx_pool: &'a mut Vec<Vec<u8>>,
}

impl RxToken for PooledRxToken<'_> {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let res = f(&self.buf);
        if self.rx_pool.len() < RX_BUF_POOL_CAP && self.buf.capacity() <= MAX_FRAME_LEN + 64 {
            self.buf.clear();
            self.rx_pool.push(self.buf);
        }
        res
    }
}

struct ArenaTxToken<'a> {
    tx_queue: &'a mut VecDeque<BytesMut>,
    tx_arena: &'a mut BytesMut,
}

impl TxToken for ArenaTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        // Reclaim arena memory in O(1) when previous frozen slices are dropped; otherwise allocate a fresh slab.
        if self.tx_arena.capacity() < len {
            self.tx_arena.reserve(len.max(TX_ARENA_CAPACITY));
        }
        self.tx_arena.resize(len, 0);
        let res = f(&mut self.tx_arena[..len]);
        let pkt = self.tx_arena.split_to(len);
        self.tx_queue.push_back(pkt);
        res
    }
}

impl Device for VirtualGatewayDevice {
    type RxToken<'a> = PooledRxToken<'a> where Self: 'a;
    type TxToken<'a> = ArenaTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let buf = self.rx_queue.pop_front()?;
        Some((
            PooledRxToken {
                buf,
                rx_pool: &mut self.rx_pool,
            },
            ArenaTxToken {
                tx_queue: &mut self.tx_queue,
                tx_arena: &mut self.tx_arena,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(ArenaTxToken {
            tx_queue: &mut self.tx_queue,
            tx_arena: &mut self.tx_arena,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingGuestCtrl {
    Eof,
    Abort,
}

#[derive(Clone, Copy)]
struct PollStackOutcome {
    made_progress: bool,
    more_egress_pending: bool,
    hit_backpressure: bool,
}

struct TcpRelay {
    handle: SocketHandle,
    dnat_port: Option<u16>,
    inbound_port: Option<u16>,
    to_host_tx: mpsc::Sender<GuestMsg>,
    from_host_rx: mpsc::Receiver<HostMsg>,
    force_abort: Arc<AtomicBool>,
    pending_to_smol: Bytes,
    pending_offset: usize,
    pending_guest_ctrl: Option<PendingGuestCtrl>,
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
    mtu: u16,
    tcp_buffer_size: usize,
    dns_resolver: DnsResolver,
    directory: Arc<NetworkDirectory>,

    switch_out_tx: mpsc::Sender<Bytes>,
    frame_in_rx: mpsc::Receiver<Bytes>,
    inbound_tcp_rx: mpsc::Receiver<InboundTcpCmd>,
    inbound_udp_rx: mpsc::Receiver<InboundUdpCmd>,
    inbound_tcp_closed: bool,
    inbound_udp_closed: bool,
    shutdown_rx: watch::Receiver<bool>,

    start_time: Instant,
    last_udp_reap: Instant,
    device: VirtualGatewayDevice,
    iface: Interface,
    sockets: SocketSet<'static>,

    dnat: TcpDnatTable,
    dnat_port_to_slot: HashMap<u16, usize>,
    inbound_ports: HashMap<u16, SocketHandle>,
    inbound_port_to_slot: HashMap<u16, usize>,
    relays: Vec<Option<TcpRelay>>,
    free_slots: Vec<usize>,
    active_relay_count: usize,
    relay_notify: Arc<ActiveRelayNotify>,
    udp_nat: UdpNatEngine,
    dns_udp_sem: Arc<Semaphore>,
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
            mtu: cfg.mtu,
            tcp_buffer_size: cfg.tcp_buffer_size.max(64 * 1024),
            dns_resolver: cfg.dns_resolver,
            directory: cfg.directory,
            switch_out_tx,
            frame_in_rx,
            inbound_tcp_rx,
            inbound_udp_rx,
            inbound_tcp_closed: false,
            inbound_udp_closed: false,
            shutdown_rx,
            start_time,
            last_udp_reap: start_time,
            device,
            iface,
            sockets: SocketSet::new(Vec::with_capacity(64)),
            dnat: TcpDnatTable::new(),
            dnat_port_to_slot: HashMap::new(),
            inbound_ports: HashMap::new(),
            inbound_port_to_slot: HashMap::new(),
            relays: Vec::with_capacity(32),
            free_slots: Vec::new(),
            active_relay_count: 0,
            relay_notify: Arc::new(ActiveRelayNotify::new()),
            udp_nat: UdpNatEngine::new(),
            dns_udp_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_DNS_TASKS)),
        }
    }

    #[inline]
    fn alloc_relay_slot(&mut self, relay: TcpRelay) -> usize {
        let slot = match self.free_slots.pop() {
            Some(s) => {
                self.relays[s] = Some(relay);
                s
            }
            None => {
                let s = self.relays.len();
                self.relays.push(Some(relay));
                s
            }
        };
        self.active_relay_count += 1;
        self.relay_notify.mark_local(slot);
        slot
    }

    #[inline]
    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.start_time.elapsed().as_micros() as i64)
    }

    /// Emits a frame from the gateway stack back to the L2 switch using non-blocking
    /// `try_send` so a slow VM cannot cause a bounded-channel circular deadlock.
    fn emit_to_switch_bytes(&self, frame: Bytes) {
        if !(MIN_FRAME_LEN..=MAX_FRAME_LEN).contains(&frame.len()) {
            warn!(
                network_id = %self.network_id,
                len = frame.len(),
                max = MAX_FRAME_LEN,
                "dropping invalid-length gateway frame"
            );
            return;
        }
        if let Err(mpsc::error::TrySendError::Full(_)) = self.switch_out_tx.try_send(frame) {
            trace!(network_id = %self.network_id, "switch_out_tx full; dropping gateway frame");
        }
    }

    #[inline]
    fn emit_to_switch(&self, frame: Vec<u8>) {
        self.emit_to_switch_bytes(Bytes::from(frame));
    }

    async fn run(&mut self) {
        let mut scan_all_relays = false;
        let mut backpressure_streak = 0u32;
        loop {
            if *self.shutdown_rx.borrow() {
                break;
            }

            // Drain any queued frames and commands without blocking.
            while let Ok(frame) = self.frame_in_rx.try_recv() {
                self.handle_inbound_frame(&frame).await;
            }
            while !self.inbound_tcp_closed {
                match self.inbound_tcp_rx.try_recv() {
                    Ok(cmd) => self.handle_inbound_tcp(cmd),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        self.inbound_tcp_closed = true;
                    }
                }
            }
            while !self.inbound_udp_closed {
                match self.inbound_udp_rx.try_recv() {
                    Ok(cmd) => self.handle_inbound_udp(cmd).await,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        self.inbound_udp_closed = true;
                    }
                }
            }

            if self.last_udp_reap.elapsed() >= UDP_REAP_INTERVAL {
                self.udp_nat.reap();
                self.last_udp_reap = Instant::now();
            }

            let poll_outcome = self.poll_stack(scan_all_relays);
            scan_all_relays = false;

            if poll_outcome.more_egress_pending {
                // Immediately yield so switch forwarder / guest endpoints drain frames & emit ACKs,
                // never stalling on a 1ms/25ms timer while segments are ready to send.
                if poll_outcome.hit_backpressure && !poll_outcome.made_progress {
                    backpressure_streak = backpressure_streak.saturating_add(1);
                    if backpressure_streak >= 8 {
                        tokio::time::sleep(Duration::from_micros(200)).await;
                    } else {
                        tokio::task::yield_now().await;
                    }
                } else {
                    backpressure_streak = 0;
                    tokio::task::yield_now().await;
                }
                continue;
            }
            backpressure_streak = 0;

            // If new relay/RX work arrived during egress emission, service it right away.
            if self.relay_notify.has_any() || !self.device.rx_queue.is_empty() {
                continue;
            }

            // Compute next wake timeout from smoltcp timers and UDP NAT reap schedule.
            let mut sleep_dur = match self.iface.poll_delay(self.now(), &self.sockets) {
                Some(d) if d.total_micros() == 0 => {
                    if poll_outcome.made_progress {
                        tokio::task::yield_now().await;
                        continue;
                    }
                    Duration::from_millis(1)
                }
                Some(d) => {
                    Duration::from_micros(d.total_micros()).min(Duration::from_millis(MAX_ACTIVE_POLL_MS))
                }
                None => Duration::from_secs(3600),
            };
            if self.udp_nat.has_active_entries() {
                let until_reap = UDP_REAP_INTERVAL.saturating_sub(self.last_udp_reap.elapsed());
                sleep_dur = sleep_dur.min(until_reap.max(Duration::from_millis(50)));
            }

            tokio::select! {
                biased;
                res = self.shutdown_rx.changed() => {
                    if res.is_err() || *self.shutdown_rx.borrow() {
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
                maybe_tcp = self.inbound_tcp_rx.recv(), if !self.inbound_tcp_closed => {
                    match maybe_tcp {
                        Some(cmd) => self.handle_inbound_tcp(cmd),
                        None => self.inbound_tcp_closed = true,
                    }
                }
                maybe_udp = self.inbound_udp_rx.recv(), if !self.inbound_udp_closed => {
                    match maybe_udp {
                        Some(cmd) => self.handle_inbound_udp(cmd).await,
                        None => self.inbound_udp_closed = true,
                    }
                }
                _ = tokio::time::sleep(sleep_dur) => {
                    // Timer expiry: scan active relays to catch keepalive/timeout closures.
                    scan_all_relays = self.active_relay_count > 0;
                }
            }
        }
        debug!(network_id = %self.network_id, "gateway stack exited cleanly");
    }

    fn poll_stack(&mut self, mut scan_all_relays: bool) -> PollStackOutcome {
        const MAX_EGRESS_BURST_STEPS: usize = 128;

        let mut egress_steps = 0usize;
        let mut made_progress = false;
        let mut hit_backpressure = false;

        loop {
            // 1. Drain all queued RX frames (guest ACKs/data/ARP replies) into smoltcp.
            let had_rx = !self.device.rx_queue.is_empty();
            if had_rx {
                let now = self.now();
                while self
                    .iface
                    .poll_ingress_single(now, &mut self.device, &mut self.sockets)
                    != PollIngressSingleResult::None
                {
                    made_progress = true;
                }
            }

            // 2. Pump only dirty relays (or all relays on timer wake) to move host <-> smoltcp bytes.
            if self.active_relay_count > 0 && self.pump_relays(scan_all_relays) {
                made_progress = true;
            }
            scan_all_relays = false;

            // 3. Emit egress segments in a tight burst so a full TCP window (e.g. 512 KiB / ~58
            // jumbo segments) drains immediately instead of emitting 1 segment per poll.
            let mut answered_arp = false;
            let now = self.now();
            while egress_steps < MAX_EGRESS_BURST_STEPS {
                if self.switch_out_tx.capacity() == 0 {
                    hit_backpressure = true;
                    break;
                }
                let res = self
                    .iface
                    .poll_egress(now, &mut self.device, &mut self.sockets);
                let (flushed_any, arp) = self.flush_tx();
                if flushed_any {
                    made_progress = true;
                }
                if arp {
                    answered_arp = true;
                    break;
                }
                if res == PollResult::None && !flushed_any {
                    break;
                }
                egress_steps += 1;
            }

            if answered_arp {
                continue;
            }

            // If new host data arrived in the bitmap during egress emission and we still have burst budget,
            // pump and emit it in the same turn.
            if !hit_backpressure
                && egress_steps < MAX_EGRESS_BURST_STEPS
                && self.active_relay_count > 0
                && self.relay_notify.has_any()
            {
                continue;
            }

            return PollStackOutcome {
                made_progress,
                more_egress_pending: hit_backpressure || egress_steps >= MAX_EGRESS_BURST_STEPS,
                hit_backpressure,
            };
        }
    }

    fn flush_tx(&mut self) -> (bool, bool) {
        let mut flushed_any = false;
        let mut answered_arp = false;
        while let Some(mut frame) = self.device.tx_queue.pop_front() {
            flushed_any = true;
            // Fast-path: answer smoltcp's own ARP requests from the switch directory to avoid RTT.
            if self.try_local_arp_for_smoltcp(&frame) {
                answered_arp = true;
                continue;
            }
            self.apply_snat(&mut frame);
            self.emit_to_switch_bytes(frame.freeze());
        }
        (flushed_any, answered_arp)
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
        nat_rewrite_ipv4_src_at(
            frame,
            l3,
            ihl,
            entry.key.orig_dst_ip.octets(),
            Some(entry.key.orig_dst_port),
        );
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
            self.device.push_rx_slice(frame);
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
            self.emit_to_switch(reply);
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
        // Ignore fragmented IPv4 packets (MF flag or non-zero fragment offset).
        let flags_frag = u16::from_be_bytes([frame[l3 + 6], frame[l3 + 7]]);
        if (flags_frag & 0x3fff) != 0 {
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
                if self.policy.is_gateway_or_host_alias(dst_ip)
                    && let Some(reply) = build_icmp_echo_reply(
                        guest_mac,
                        self.gw_mac,
                        dst_ip.octets(),
                        src_ip.octets(),
                        l4,
                    ) {
                        self.emit_to_switch(reply);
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
            if let Some(lease) = self.directory.lookup_lease(&req_mac)
                && let Some(reply) =
                    handle_dhcp_payload(dhcp_payload, req_mac, self.gw_mac, &lease)
                {
                    self.emit_to_switch(reply);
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
                let Ok(permit) = self.dns_udp_sem.clone().try_acquire_owned() else {
                    trace!(%src_ip, "UDP DNS concurrency cap reached; dropping query");
                    return;
                };
                let resolver = self.dns_resolver.clone();
                let net_id = self.network_id.clone();
                let host_alias = self.policy.host_alias_ip;
                let allow_external = !self.policy.internal;
                let out_tx = self.switch_out_tx.clone();
                let gw_mac = self.gw_mac;
                let max_dns_udp_len = (self.mtu as usize)
                    .saturating_sub(20 + 8)
                    .clamp(512, MAX_FRAME_LEN - ETHERNET_HEADER_LEN - 20 - 8);
                let query = payload.to_vec();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(answer) = resolver
                        .resolve_query(&query, &net_id, host_alias, allow_external)
                        .await
                    {
                        let safe_answer = truncate_dns_udp_reply(&answer, max_dns_udp_len);
                        let frame = build_udp_frame(
                            guest_mac,
                            gw_mac,
                            dst_ip.octets(),
                            dst_port,
                            src_ip.octets(),
                            src_port,
                            &safe_answer,
                        );
                        if (MIN_FRAME_LEN..=MAX_FRAME_LEN).contains(&frame.len()) {
                            let _ = out_tx.try_send(Bytes::from(frame));
                        }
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
            if let Some(&slot) = self.inbound_port_to_slot.get(&dst_port) {
                self.relay_notify.mark_local(slot);
            }
            self.device.push_rx_slice(full_frame);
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
            if let Some(&slot) = self.dnat_port_to_slot.get(&dnat_port) {
                self.relay_notify.mark_local(slot);
            }
            self.device.push_rx_dnat(
                full_frame,
                l3,
                ihl,
                self.policy.gateway_ip.octets(),
                dnat_port,
            );
            return;
        }

        // 3. New outbound connection (pure SYN).
        let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
        if !is_syn {
            return;
        }

        let decision = self.policy.decide(dst_ip, dst_port);
        if decision == NatDecision::Drop {
            trace!(%src_ip, %dst_ip, dst_port, "rejected outbound TCP on --internal/isolated policy");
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
            self.emit_to_switch(rst);
            return;
        }

        if self.active_relay_count >= MAX_CONCURRENT_TCP_RELAYS {
            warn!(
                network_id = %self.network_id,
                limit = MAX_CONCURRENT_TCP_RELAYS,
                %src_ip,
                %dst_ip,
                dst_port,
                "active TCP relay concurrency limit reached; rejecting outbound SYN"
            );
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
            self.emit_to_switch(rst);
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
        let force_abort = Arc::new(AtomicBool::new(false));
        let force_abort_task = Arc::clone(&force_abort);

        let slot = self.alloc_relay_slot(TcpRelay {
            handle,
            dnat_port: Some(dnat_port),
            inbound_port: None,
            to_host_tx,
            from_host_rx,
            force_abort,
            pending_to_smol: Bytes::new(),
            pending_offset: 0,
            pending_guest_ctrl: None,
            to_host_closed: false,
            from_host_eof: false,
            host_abort: false,
        });
        self.dnat_port_to_slot.insert(dnat_port, slot);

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
                    relay_async_stream(
                        a,
                        to_host_rx,
                        from_host_tx,
                        notify,
                        slot,
                        None,
                        force_abort_task,
                    )
                    .await;
                    dns_task.abort();
                });
            }
            NatDecision::LoopbackProxy(target) | NatDecision::Direct(target) => {
                tokio::spawn(async move {
                    match tokio::time::timeout(
                        OUTBOUND_TCP_CONNECT_TIMEOUT,
                        TcpStream::connect(target),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => {
                            let _ = configure_fast_tcp(&stream);
                            relay_async_stream(
                                stream,
                                to_host_rx,
                                from_host_tx,
                                notify,
                                slot,
                                None,
                                force_abort_task,
                            )
                            .await;
                        }
                        Ok(Err(e)) => {
                            trace!(error = %e, %target, "outbound NAT TCP connect failed");
                            force_abort_task.store(true, Ordering::Release);
                            let _ = from_host_tx.try_send(HostMsg::Abort);
                            notify.mark_and_notify(slot);
                        }
                        Err(_) => {
                            trace!(%target, "outbound NAT TCP connect timed out");
                            force_abort_task.store(true, Ordering::Release);
                            let _ = from_host_tx.try_send(HostMsg::Abort);
                            notify.mark_and_notify(slot);
                        }
                    }
                });
            }
            NatDecision::Drop => unreachable!(),
        }

        self.device.push_rx_dnat(
            full_frame,
            l3,
            ihl,
            self.policy.gateway_ip.octets(),
            dnat_port,
        );
    }

    fn handle_inbound_tcp(&mut self, cmd: InboundTcpCmd) {
        if self.active_relay_count >= MAX_CONCURRENT_TCP_RELAYS {
            warn!(
                network_id = %self.network_id,
                limit = MAX_CONCURRENT_TCP_RELAYS,
                guest_ip = %cmd.guest_ip,
                guest_port = cmd.guest_port,
                "active TCP relay concurrency limit reached; dropping inbound connection"
            );
            return;
        }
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
        let force_abort = Arc::new(AtomicBool::new(false));
        let force_abort_task = Arc::clone(&force_abort);
        let cancel_rx = cmd.cancel_rx;

        let slot = self.alloc_relay_slot(TcpRelay {
            handle,
            dnat_port: None,
            inbound_port: Some(local_port),
            to_host_tx,
            from_host_rx,
            force_abort,
            pending_to_smol: Bytes::new(),
            pending_offset: 0,
            pending_guest_ctrl: None,
            to_host_closed: false,
            from_host_eof: false,
            host_abort: false,
        });
        self.inbound_port_to_slot.insert(local_port, slot);

        tokio::spawn(async move {
            relay_async_stream(
                cmd.stream,
                to_host_rx,
                from_host_tx,
                notify,
                slot,
                cancel_rx,
                force_abort_task,
            )
            .await;
        });
    }

    async fn handle_inbound_udp(&mut self, cmd: InboundUdpCmd) {
        let max_udp_payload = MAX_FRAME_LEN - ETHERNET_HEADER_LEN - 20 - 8;
        if cmd.payload.len() > max_udp_payload {
            warn!(
                network_id = %self.network_id,
                len = cmd.payload.len(),
                max = max_udp_payload,
                "dropping oversized inbound UDP datagram"
            );
            return;
        }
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
        self.emit_to_switch(frame);
    }

    fn new_tcp_socket(&self) -> tcp::Socket<'static> {
        let rx_buf = tcp::SocketBuffer::new(vec![0u8; self.tcp_buffer_size]);
        let tx_buf = tcp::SocketBuffer::new(vec![0u8; self.tcp_buffer_size]);
        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        // Disable smoltcp-side CUBIC on the local host-to-guest virtual Ethernet link:
        // smoltcp 0.12's Cubic::pre_transmit runs a 20-iter f64 cube_root per segment and
        // prematurely clamps cwnd to 1 MSS; real WAN congestion control runs on the host TCP
        // socket while local flow control is enforced by TCP rwnd + bounded switch backpressure.
        sock.set_congestion_control(tcp::CongestionControl::None);
        sock.set_keep_alive(Some(SmolDuration::from_secs(TCP_KEEPALIVE_SECS)));
        sock.set_timeout(Some(SmolDuration::from_secs(TCP_TIMEOUT_SECS)));
        sock
    }

    fn pump_relays(&mut self, scan_all: bool) -> bool {
        let dirty_words = self.relay_notify.take_all();
        let mut progressed = false;

        if scan_all {
            for slot in 0..self.relays.len() {
                if self.relays[slot].is_some() && self.pump_relay_slot(slot) {
                    progressed = true;
                }
            }
            return progressed;
        }

        for (word_idx, mut bits) in dirty_words.into_iter().enumerate() {
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let slot = (word_idx << 6) + tz;
                if slot < self.relays.len() && self.relays[slot].is_some() && self.pump_relay_slot(slot) {
                    progressed = true;
                }
            }
        }
        progressed
    }

    fn pump_relay_slot(&mut self, slot: usize) -> bool {
        let mut remove = false;
        let mut progressed = false;
        {
            let relay = self.relays[slot].as_mut().expect("relay slot occupied");
            let sock = self.sockets.get_mut::<tcp::Socket>(relay.handle);

            // Immediate abort check (bypasses full data queues on port-forward removal / cancel).
            if relay.force_abort.load(Ordering::Acquire) {
                relay.host_abort = true;
            }

            // Flush any previously deferred Eof/Abort control signal first.
            if let Some(ctrl) = relay.pending_guest_ctrl {
                let msg = match ctrl {
                    PendingGuestCtrl::Eof => GuestMsg::Eof,
                    PendingGuestCtrl::Abort => GuestMsg::Abort,
                };
                match relay.to_host_tx.try_send(msg) {
                    Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {
                        relay.pending_guest_ctrl = None;
                        relay.to_host_closed = true;
                        progressed = true;
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {}
                }
            }

            // Drain messages coming from the host stream.
            while !relay.host_abort
                && relay.pending_offset >= relay.pending_to_smol.len()
                && !relay.from_host_eof
            {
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
                progressed = true;
                if !relay.to_host_closed && relay.pending_guest_ctrl != Some(PendingGuestCtrl::Abort) {
                    match relay.to_host_tx.try_send(GuestMsg::Abort) {
                        Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {
                            relay.pending_guest_ctrl = None;
                            relay.to_host_closed = true;
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            relay.pending_guest_ctrl = Some(PendingGuestCtrl::Abort);
                        }
                    }
                }
            } else {
                // Push pending host bytes into smoltcp.
                while relay.pending_offset < relay.pending_to_smol.len() && sock.can_send() {
                    let slice = &relay.pending_to_smol[relay.pending_offset..];
                    match sock.send_slice(slice) {
                        Ok(0) => break,
                        Ok(n) => {
                            progressed = true;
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
                    progressed = true;
                }

                // Pull guest bytes from smoltcp into host channel with bounded backpressure.
                // Always reserve 1 slot (`capacity() > 1`) so trailing Eof/Abort never gets dropped.
                while sock.can_recv()
                    && !relay.to_host_closed
                    && relay.pending_guest_ctrl.is_none()
                    && relay.to_host_tx.capacity() > 1
                {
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
                                progressed = true;
                                match relay.to_host_tx.try_send(GuestMsg::Data(chunk)) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        relay.to_host_closed = true;
                                        sock.abort();
                                        break;
                                    }
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        // Should not happen with capacity() > 1, but abort safely if ever hit.
                                        relay.host_abort = true;
                                        sock.abort();
                                        break;
                                    }
                                }
                            } else {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }

                // Guest sent FIN and we drained all bytes -> propagate EOF to host reliably.
                if !relay.to_host_closed
                    && relay.pending_guest_ctrl.is_none()
                    && !sock.can_recv()
                    && !sock.may_recv()
                    && !matches!(
                        sock.state(),
                        tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived
                    )
                {
                    match relay.to_host_tx.try_send(GuestMsg::Eof) {
                        Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {
                            relay.to_host_closed = true;
                            progressed = true;
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            relay.pending_guest_ctrl = Some(PendingGuestCtrl::Eof);
                        }
                    }
                }
            }

            // Keep relay alive until any pending GuestMsg::Eof has been delivered (unless aborted).
            let eof_still_pending =
                relay.pending_guest_ctrl == Some(PendingGuestCtrl::Eof) && !relay.host_abort;
            if sock.state() == tcp::State::Closed && !eof_still_pending {
                remove = true;
            }
        }

        if remove {
            let relay = self.relays[slot].take().expect("relay slot occupied");
            self.free_slots.push(slot);
            self.active_relay_count -= 1;
            self.sockets.remove(relay.handle);
            if let Some(dnat_port) = relay.dnat_port {
                self.dnat.remove_by_port(dnat_port);
                self.dnat_port_to_slot.remove(&dnat_port);
            }
            if let Some(inbound_port) = relay.inbound_port {
                self.inbound_ports.remove(&inbound_port);
                self.inbound_port_to_slot.remove(&inbound_port);
            }
        }
        progressed
    }
}

async fn wait_for_cancel(cancel_rx: &mut watch::Receiver<bool>) {
    loop {
        if *cancel_rx.borrow() {
            return;
        }
        if cancel_rx.changed().await.is_err() {
            return;
        }
    }
}

async fn relay_async_stream<S>(
    stream: S,
    mut to_host_rx: mpsc::Receiver<GuestMsg>,
    from_host_tx: mpsc::Sender<HostMsg>,
    notify: Arc<ActiveRelayNotify>,
    slot: usize,
    cancel_rx: Option<watch::Receiver<bool>>,
    force_abort: Arc<AtomicBool>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let read_done_flag = Arc::new(AtomicBool::new(false));
    let read_done_notify = Arc::new(Notify::new());

    let notify_r = Arc::clone(&notify);
    let read_done_flag_r = Arc::clone(&read_done_flag);
    let read_done_notify_r = Arc::clone(&read_done_notify);
    let from_host_tx_r = from_host_tx.clone();
    let read_task = tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(RELAY_READ_CHUNK * 4);
        loop {
            if buf.capacity() < RELAY_READ_CHUNK {
                buf.reserve(RELAY_READ_CHUNK * 4);
            }
            match AsyncReadExt::take(&mut rd, RELAY_READ_CHUNK as u64)
                .read_buf(&mut buf)
                .await
            {
                Ok(0) => {
                    let _ = from_host_tx_r.send(HostMsg::Eof).await;
                    notify_r.mark_and_notify(slot);
                    break;
                }
                Ok(_) => {
                    let chunk = buf.split().freeze();
                    if from_host_tx_r.send(HostMsg::Data(chunk)).await.is_err() {
                        break;
                    }
                    notify_r.mark_and_notify(slot);
                }
                Err(_) => {
                    let _ = from_host_tx_r.send(HostMsg::Abort).await;
                    notify_r.mark_and_notify(slot);
                    break;
                }
            }
        }
        read_done_flag_r.store(true, Ordering::Release);
        read_done_notify_r.notify_one();
    });

    let read_abort = read_task.abort_handle();
    let read_abort_w = read_abort.clone();
    let notify_w = Arc::clone(&notify);
    let read_done_flag_w = Arc::clone(&read_done_flag);
    let read_done_notify_w = Arc::clone(&read_done_notify);
    let write_task = tokio::spawn(async move {
        let mut wr_shut_down = false;
        loop {
            if wr_shut_down {
                if read_done_flag_w.load(Ordering::Acquire) {
                    break;
                }
                tokio::select! {
                    _ = read_done_notify_w.notified() => {
                        if read_done_flag_w.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    maybe_msg = to_host_rx.recv() => {
                        notify_w.mark_and_notify(slot);
                        match maybe_msg {
                            Some(GuestMsg::Abort) | None => {
                                read_abort_w.abort();
                                break;
                            }
                            Some(GuestMsg::Data(_) | GuestMsg::Eof) => {}
                        }
                    }
                }
                continue;
            }

            match to_host_rx.recv().await {
                Some(msg) => {
                    notify_w.mark_and_notify(slot);
                    match msg {
                        GuestMsg::Data(chunk) => {
                            if wr.write_all(&chunk).await.is_err() {
                                read_abort_w.abort();
                                break;
                            }
                        }
                        GuestMsg::Eof => {
                            let _ = wr.shutdown().await;
                            wr_shut_down = true;
                        }
                        GuestMsg::Abort => {
                            read_abort_w.abort();
                            break;
                        }
                    }
                }
                None => {
                    // Gateway dropped the relay (timeout/abort/shutdown): always abort read_task to prevent leaks.
                    read_abort_w.abort();
                    break;
                }
            }
        }
        // Final safeguard: never leave read_task dangling after write_task exits.
        if !read_done_flag_w.load(Ordering::Acquire) {
            read_abort_w.abort();
        }
    });

    let write_abort = write_task.abort_handle();

    if let Some(mut crx) = cancel_rx {
        tokio::select! {
            _ = async {
                let _ = tokio::join!(read_task, write_task);
            } => {}
            _ = wait_for_cancel(&mut crx) => {
                read_abort.abort();
                write_abort.abort();
                force_abort.store(true, Ordering::Release);
                let _ = from_host_tx.try_send(HostMsg::Abort);
                notify.mark_and_notify(slot);
            }
        }
    } else {
        let _ = tokio::join!(read_task, write_task);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::DnsRegistry;

    #[test]
    fn default_tcp_buffer_size_is_512kib() {
        assert_eq!(DEFAULT_TCP_BUFFER_SIZE, 512 * 1024);
        assert_eq!(MAX_CONCURRENT_TCP_RELAYS, 512);
    }

    #[tokio::test]
    async fn gateway_exits_when_shutdown_sender_dropped_without_sending_true() {
        let subnet = crate::ipam::Ipv4Subnet::default_bridge();
        let policy = NatPolicy {
            subnet,
            gateway_ip: crate::ipam::DEFAULT_BRIDGE_GATEWAY,
            host_alias_ip: crate::ipam::DEFAULT_BRIDGE_HOST_ALIAS,
            internal: false,
        };
        let (switch_out_tx, _switch_out_rx) = mpsc::channel::<Bytes>(16);
        let cfg = GatewayConfig {
            network_id: "net-watch-test".to_string(),
            policy,
            gateway_mac: crate::wire::GATEWAY_MAC,
            mtu: crate::wire::DEFAULT_MTU,
            tcp_buffer_size: DEFAULT_TCP_BUFFER_SIZE,
            dns_resolver: DnsResolver::new(DnsRegistry::new(), policy.gateway_ip, None),
            directory: Arc::new(NetworkDirectory::new()),
        };

        let (frame_in_tx, frame_in_rx) = mpsc::channel::<Bytes>(16);
        let (inbound_tcp_tx, inbound_tcp_rx) = mpsc::channel::<InboundTcpCmd>(16);
        let (inbound_udp_tx, inbound_udp_rx) = mpsc::channel::<InboundUdpCmd>(16);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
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

        // Keep frame/tcp/udp senders alive, drop ONLY shutdown_tx without sending `true`.
        drop(shutdown_tx);
        tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .expect("GatewayRunner must exit cleanly when shutdown_tx is dropped")
            .unwrap();
        drop((frame_in_tx, inbound_tcp_tx, inbound_udp_tx));
    }

    #[tokio::test]
    async fn relay_aborts_read_task_when_to_host_tx_dropped() {
        // Peer side stays open and never writes (simulates silent/stalled remote host).
        let (a, _b) = tokio::io::duplex(4096);
        let (to_host_tx, to_host_rx) = mpsc::channel::<GuestMsg>(4);
        let (from_host_tx, _from_host_rx) = mpsc::channel::<HostMsg>(4);
        let notify = Arc::new(ActiveRelayNotify::new());
        let force_abort = Arc::new(AtomicBool::new(false));

        let relay_task = tokio::spawn(relay_async_stream(
            a,
            to_host_rx,
            from_host_tx,
            notify,
            0,
            None,
            force_abort,
        ));

        // Dropping to_host_tx simulates gateway removing a timed-out/closed TcpRelay.
        drop(to_host_tx);
        tokio::time::timeout(Duration::from_millis(500), relay_task)
            .await
            .expect("relay_async_stream must abort read_task and exit when to_host_tx drops")
            .unwrap();
    }

    #[tokio::test]
    async fn relay_delivers_eof_and_exits_cleanly_on_cancel_rx() {
        let (a, mut b) = tokio::io::duplex(4096);
        let (to_host_tx, to_host_rx) = mpsc::channel::<GuestMsg>(4);
        let (from_host_tx, _from_host_rx) = mpsc::channel::<HostMsg>(4);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let notify = Arc::new(ActiveRelayNotify::new());
        let force_abort = Arc::new(AtomicBool::new(false));

        let relay_task = tokio::spawn(relay_async_stream(
            a,
            to_host_rx,
            from_host_tx,
            notify,
            0,
            Some(cancel_rx),
            Arc::clone(&force_abort),
        ));

        to_host_tx.send(GuestMsg::Data(Bytes::from_static(b"hello"))).await.unwrap();
        to_host_tx.send(GuestMsg::Eof).await.unwrap();

        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_millis(500), b.read_to_end(&mut received))
            .await
            .expect("host side should receive EOF after GuestMsg::Eof")
            .unwrap();
        assert_eq!(received, b"hello");

        // Trigger cancel_rx -> relay exits promptly and sets force_abort.
        cancel_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_millis(500), relay_task)
            .await
            .expect("relay_async_stream must exit immediately on cancel_rx")
            .unwrap();
        assert!(force_abort.load(Ordering::Acquire));
    }
}
