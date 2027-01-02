//! OSKit `oskit-net` performance benchmarks (`#[ignore]`).
//!
//! Run in release mode:
//! ```bash
//! cargo test --release -p oskit-net --test perf_net -- --ignored --nocapture
//! ```

use std::collections::VecDeque;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bytes::Bytes;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{
    Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken,
};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr, Ipv4Address, Ipv4Cidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixStream;

use oskit_net::{
    BROADCAST_MAC, DEFAULT_BRIDGE_HOST_ALIAS, DEFAULT_MTU, ETHERNET_HEADER_LEN, ETH_P_IPV4,
    FrameDecoder, GATEWAY_MAC, IPPROTO_UDP, MemoryVmEndpoint, NetworkManager, VmEndpointConfig,
    build_eth_ipv4, encode_frame_into, mac_for_ip, read_frame, write_frame,
};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve workspace root")
}

fn results_dir() -> PathBuf {
    let dir = workspace_root().join(".tmp/scratch/perf-oskit/results");
    fs::create_dir_all(&dir).expect("create results dir");
    dir
}

struct Stats {
    avg: f64,
    p50: f64,
    p95: f64,
    p99: f64,
    min: f64,
    max: f64,
}

fn compute_stats(samples: &[f64]) -> Stats {
    assert!(!samples.is_empty(), "samples must not be empty");
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let sum: f64 = sorted.iter().sum();
    let avg = sum / sorted.len() as f64;
    let pct = |p: f64| -> f64 {
        let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    };
    Stats {
        avg,
        p50: pct(0.50),
        p95: pct(0.95),
        p99: pct(0.99),
        min: sorted[0],
        max: sorted[sorted.len() - 1],
    }
}

struct GuestSmolDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    max_eth: usize,
}

impl GuestSmolDevice {
    fn new(mtu: u16) -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            max_eth: mtu as usize + ETHERNET_HEADER_LEN,
        }
    }
}

struct GuestRx(Vec<u8>);
impl RxToken for GuestRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct GuestTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for GuestTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for GuestSmolDevice {
    type RxToken<'a>
        = GuestRx
    where
        Self: 'a;
    type TxToken<'a>
        = GuestTx<'a>
    where
        Self: 'a;

    fn receive(&mut self, _t: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let f = self.rx.pop_front()?;
        Some((GuestRx(f), GuestTx(&mut self.tx)))
    }

    fn transmit(&mut self, _t: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(GuestTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.max_eth;
        let mut csum = ChecksumCapabilities::ignored();
        csum.ipv4 = Checksum::Tx;
        csum.tcp = Checksum::Tx;
        csum.udp = Checksum::Tx;
        csum.icmpv4 = Checksum::Tx;
        caps.checksum = csum;
        caps
    }
}

fn build_guest_iface(
    mac: [u8; 6],
    ip: Ipv4Addr,
    prefix: u8,
    gateway: Ipv4Addr,
    mtu: u16,
) -> (GuestSmolDevice, Interface) {
    let mut dev = GuestSmolDevice::new(mtu);
    let mut cfg = Config::new(EthernetAddress(mac).into());
    cfg.random_seed = 0x51a7_2027;
    let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_micros(0));
    let o = ip.octets();
    let g = gateway.octets();
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::Ipv4(Ipv4Cidr::new(
                Ipv4Address::new(o[0], o[1], o[2], o[3]),
                prefix,
            )))
            .unwrap();
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(g[0], g[1], g[2], g[3]))
        .unwrap();
    (dev, iface)
}

fn make_raw_eth_frame(dst: [u8; 6], src: [u8; 6], total_len: usize) -> Vec<u8> {
    assert!(total_len >= ETHERNET_HEADER_LEN);
    let mut frame = vec![0x5au8; total_len];
    frame[0..6].copy_from_slice(&dst);
    frame[6..12].copy_from_slice(&src);
    frame[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
    frame
}

#[cfg(unix)]
async fn bench_wire_pair(frame_count: usize, frame_len: usize, rounds: usize) -> (Stats, Stats) {
    let frame = make_raw_eth_frame(GATEWAY_MAC, [0x52, 0x55, 0x0a, 0x58, 0x00, 0x10], frame_len);
    let total_bytes = (frame_count * frame_len) as f64;
    let mut mbps_samples = Vec::with_capacity(rounds);
    let mut ns_per_frame_samples = Vec::with_capacity(rounds);

    for _ in 0..rounds {
        let (mut tx, mut rx) = UnixStream::pair().expect("UnixStream::pair");
        let send_frame = frame.clone();
        let start = Instant::now();
        let writer = tokio::spawn(async move {
            for _ in 0..frame_count {
                write_frame(&mut tx, &send_frame).await.unwrap();
            }
            tx.shutdown().await.unwrap();
        });
        let reader = tokio::spawn(async move {
            let mut got = 0usize;
            while let Some(f) = read_frame(&mut rx).await.unwrap() {
                assert_eq!(f.len(), frame_len);
                got += 1;
            }
            got
        });
        let (w, r) = tokio::join!(writer, reader);
        w.unwrap();
        assert_eq!(r.unwrap(), frame_count);
        let elapsed = start.elapsed();
        let secs = elapsed.as_secs_f64();
        mbps_samples.push(total_bytes / (1024.0 * 1024.0) / secs);
        ns_per_frame_samples.push(elapsed.as_nanos() as f64 / frame_count as f64);
    }

    (
        compute_stats(&mbps_samples),
        compute_stats(&ns_per_frame_samples),
    )
}

fn bench_frame_decoder(frame_count: usize, frame_len: usize, rounds: usize) -> (Stats, Stats) {
    let frame = make_raw_eth_frame(GATEWAY_MAC, [0x52, 0x55, 0x0a, 0x58, 0x00, 0x10], frame_len);
    let mut wire_buf = Vec::with_capacity(frame_count * (frame_len + 4));
    for _ in 0..frame_count {
        encode_frame_into(&frame, &mut wire_buf).unwrap();
    }
    let total_bytes = (frame_count * frame_len) as f64;
    let mut mbps_samples = Vec::with_capacity(rounds);
    let mut ns_per_frame_samples = Vec::with_capacity(rounds);

    for _ in 0..rounds {
        let mut dec = FrameDecoder::new();
        let mut decoded = 0usize;
        let start = Instant::now();
        for chunk in wire_buf.chunks(64 * 1024) {
            dec.push_bytes(chunk);
            while let Some(f) = dec.next_frame().unwrap() {
                debug_assert_eq!(f.len(), frame_len);
                decoded += 1;
            }
        }
        let elapsed = start.elapsed();
        assert_eq!(decoded, frame_count);
        mbps_samples.push(total_bytes / (1024.0 * 1024.0) / elapsed.as_secs_f64());
        ns_per_frame_samples.push(elapsed.as_nanos() as f64 / frame_count as f64);
    }

    (
        compute_stats(&mbps_samples),
        compute_stats(&ns_per_frame_samples),
    )
}

#[tokio::test]
#[ignore]
async fn perf_net_frame_codec_and_switch() {
    let rounds = 5usize;

    // 1. Wire read_frame / write_frame over real UnixStream::pair.
    let (wire_1400_mbps, wire_1400_ns) = bench_wire_pair(10_000, 1400, rounds).await;
    let (wire_8900_mbps, wire_8900_ns) = bench_wire_pair(4_000, 8900, rounds).await;

    // 2. User-space FrameDecoder throughput.
    let (dec_1400_mbps, dec_1400_ns) = bench_frame_decoder(10_000, 1400, rounds);
    let (dec_8900_mbps, dec_8900_ns) = bench_frame_decoder(4_000, 8900, rounds);

    // 3. VirtualNetwork 16-port switch unicast & broadcast benchmarks.
    let mgr = NetworkManager::new().expect("NetworkManager::new");
    let net = mgr.default_network();

    let port_count = 16usize;
    let mut attachments = Vec::with_capacity(port_count);
    let mut endpoints: Vec<MemoryVmEndpoint> = Vec::with_capacity(port_count);
    let mut macs = Vec::with_capacity(port_count);
    let mut ips = Vec::with_capacity(port_count);

    for idx in 0..port_count {
        let ip = Ipv4Addr::new(10, 88, 1, (10 + idx) as u8);
        let mac = mac_for_ip(ip);
        let att = net
            .attach_vm(VmEndpointConfig {
                vm_id: format!("perf-vm-{idx:02}"),
                name: format!("perf-vm-{idx:02}"),
                mac,
                ip: Some(ip),
                aliases: vec![],
            })
            .expect("attach_vm");
        let ep = att.connect_memory().expect("connect_memory");
        attachments.push(att);
        endpoints.push(ep);
        macs.push(mac);
        ips.push(ip);
    }

    // Separate sender (port 0) and receivers (ports 1..16).
    let mut rest_eps = endpoints.split_off(1);
    let mut ep0 = endpoints.pop().unwrap();
    let mut ep1 = rest_eps.remove(0);

    // 3a. Unicast throughput: 10,000 frames x 1400B in batches of 256 (0 drops).
    let unicast_frame = Bytes::from(build_eth_ipv4(
        macs[1],
        macs[0],
        ips[0].octets(),
        ips[1].octets(),
        IPPROTO_UDP,
        &vec![0x33u8; 1400 - ETHERNET_HEADER_LEN - 20],
    ));
    assert_eq!(unicast_frame.len(), 1400);

    let unicast_frames = 10_000usize;
    let batch_size = 256usize;
    let mut uni_mbps_samples = Vec::with_capacity(rounds);
    let mut uni_ns_samples = Vec::with_capacity(rounds);

    for _ in 0..rounds {
        let start = Instant::now();
        let mut sent = 0usize;
        while sent < unicast_frames {
            let chunk = (unicast_frames - sent).min(batch_size);
            for _ in 0..chunk {
                ep0.send_frame(unicast_frame.clone()).await;
            }
            for _ in 0..chunk {
                let f = ep1
                    .recv_frame_timeout(Duration::from_secs(2))
                    .await
                    .expect("unicast frame");
                debug_assert_eq!(f.len(), 1400);
            }
            sent += chunk;
        }
        let elapsed = start.elapsed();
        let total_bytes = (unicast_frames * 1400) as f64;
        uni_mbps_samples.push(total_bytes / (1024.0 * 1024.0) / elapsed.as_secs_f64());
        uni_ns_samples.push(elapsed.as_nanos() as f64 / unicast_frames as f64);
    }
    let uni_mbps = compute_stats(&uni_mbps_samples);
    let uni_ns = compute_stats(&uni_ns_samples);

    // 3b. Unicast single-frame RTT latency (500 samples).
    let reply_frame = Bytes::from(build_eth_ipv4(
        macs[0],
        macs[1],
        ips[1].octets(),
        ips[0].octets(),
        IPPROTO_UDP,
        &[0x44u8; 64],
    ));
    let mut uni_rtt_ns_samples = Vec::with_capacity(500);
    for _ in 0..500 {
        let t0 = Instant::now();
        ep0.send_frame(unicast_frame.clone()).await;
        let _ = ep1
            .recv_frame_timeout(Duration::from_secs(1))
            .await
            .expect("ping");
        ep1.send_frame(reply_frame.clone()).await;
        let _ = ep0
            .recv_frame_timeout(Duration::from_secs(1))
            .await
            .expect("pong");
        uni_rtt_ns_samples.push(t0.elapsed().as_nanos() as f64);
    }
    let uni_rtt_ns = compute_stats(&uni_rtt_ns_samples);

    // 3c. Broadcast throughput across all 15 peer ports: 2,000 frames x 256B in batches of 128.
    let mut bcast_receivers = Vec::with_capacity(port_count - 1);
    bcast_receivers.push(ep1);
    bcast_receivers.extend(rest_eps);

    let bcast_frame = Bytes::from(make_raw_eth_frame(BROADCAST_MAC, macs[0], 256));
    let bcast_frames = 2_000usize;
    let bcast_batch = 128usize;
    let mut bcast_ns_samples = Vec::with_capacity(rounds);
    let mut bcast_fps_samples = Vec::with_capacity(rounds);

    for _ in 0..rounds {
        let start = Instant::now();
        let mut sent = 0usize;
        while sent < bcast_frames {
            let chunk = (bcast_frames - sent).min(bcast_batch);
            for _ in 0..chunk {
                ep0.send_frame(bcast_frame.clone()).await;
            }
            for rx in &mut bcast_receivers {
                for _ in 0..chunk {
                    let f = rx
                        .recv_frame_timeout(Duration::from_secs(2))
                        .await
                        .expect("broadcast frame");
                    debug_assert_eq!(f.len(), 256);
                }
            }
            sent += chunk;
        }
        let elapsed = start.elapsed();
        bcast_ns_samples.push(elapsed.as_nanos() as f64 / bcast_frames as f64);
        bcast_fps_samples.push(bcast_frames as f64 / elapsed.as_secs_f64());
    }
    let bcast_ns = compute_stats(&bcast_ns_samples);
    let bcast_fps = compute_stats(&bcast_fps_samples);

    for att in attachments {
        att.detach().await;
    }
    mgr.shutdown_all().await;

    eprintln!(
        "[perf_net_frame_codec_and_switch]\n  \
         wire_1400B: avg={:.1} MB/s (p50={:.1}, p95={:.1}), {:.0} ns/frame\n  \
         wire_8900B: avg={:.1} MB/s (p50={:.1}, p95={:.1}), {:.0} ns/frame\n  \
         decoder_1400B: avg={:.1} MB/s, {:.0} ns/frame\n  \
         decoder_8900B: avg={:.1} MB/s, {:.0} ns/frame\n  \
         switch_16p_unicast_1400B: avg={:.1} MB/s (p50={:.1}), {:.0} ns/frame\n  \
         switch_16p_unicast_rtt: avg={:.0} ns (p50={:.0}, p95={:.0}, p99={:.0})\n  \
         switch_16p_bcast_256B: avg={:.0} ns/frame (p50={:.0}, p95={:.0}), {:.0} frames/s",
        wire_1400_mbps.avg,
        wire_1400_mbps.p50,
        wire_1400_mbps.p95,
        wire_1400_ns.avg,
        wire_8900_mbps.avg,
        wire_8900_mbps.p50,
        wire_8900_mbps.p95,
        wire_8900_ns.avg,
        dec_1400_mbps.avg,
        dec_1400_ns.avg,
        dec_8900_mbps.avg,
        dec_8900_ns.avg,
        uni_mbps.avg,
        uni_mbps.p50,
        uni_ns.avg,
        uni_rtt_ns.avg,
        uni_rtt_ns.p50,
        uni_rtt_ns.p95,
        uni_rtt_ns.p99,
        bcast_ns.avg,
        bcast_ns.p50,
        bcast_ns.p95,
        bcast_fps.avg,
    );

    let json = format!(
        concat!(
            "{{\n",
            "  \"wire_unix_1400b_10k\": {{ \"avg_mb_s\": {:.3}, \"p50_mb_s\": {:.3}, \"p95_mb_s\": {:.3}, \"avg_ns_per_frame\": {:.1}, \"p50_ns_per_frame\": {:.1} }},\n",
            "  \"wire_unix_8900b_4k\": {{ \"avg_mb_s\": {:.3}, \"p50_mb_s\": {:.3}, \"p95_mb_s\": {:.3}, \"avg_ns_per_frame\": {:.1}, \"p50_ns_per_frame\": {:.1} }},\n",
            "  \"frame_decoder_1400b_10k\": {{ \"avg_mb_s\": {:.3}, \"p50_mb_s\": {:.3}, \"avg_ns_per_frame\": {:.1} }},\n",
            "  \"frame_decoder_8900b_4k\": {{ \"avg_mb_s\": {:.3}, \"p50_mb_s\": {:.3}, \"avg_ns_per_frame\": {:.1} }},\n",
            "  \"switch_16p_unicast_1400b_10k\": {{ \"avg_mb_s\": {:.3}, \"p50_mb_s\": {:.3}, \"p95_mb_s\": {:.3}, \"avg_ns_per_frame\": {:.1} }},\n",
            "  \"switch_16p_unicast_rtt_ns\": {{ \"avg\": {:.1}, \"p50\": {:.1}, \"p95\": {:.1}, \"p99\": {:.1}, \"min\": {:.1}, \"max\": {:.1} }},\n",
            "  \"switch_16p_broadcast_256b_2k\": {{ \"avg_ns_per_frame\": {:.1}, \"p50_ns_per_frame\": {:.1}, \"p95_ns_per_frame\": {:.1}, \"avg_frames_per_sec\": {:.1} }}\n",
            "}}\n"
        ),
        wire_1400_mbps.avg,
        wire_1400_mbps.p50,
        wire_1400_mbps.p95,
        wire_1400_ns.avg,
        wire_1400_ns.p50,
        wire_8900_mbps.avg,
        wire_8900_mbps.p50,
        wire_8900_mbps.p95,
        wire_8900_ns.avg,
        wire_8900_ns.p50,
        dec_1400_mbps.avg,
        dec_1400_mbps.p50,
        dec_1400_ns.avg,
        dec_8900_mbps.avg,
        dec_8900_mbps.p50,
        dec_8900_ns.avg,
        uni_mbps.avg,
        uni_mbps.p50,
        uni_mbps.p95,
        uni_ns.avg,
        uni_rtt_ns.avg,
        uni_rtt_ns.p50,
        uni_rtt_ns.p95,
        uni_rtt_ns.p99,
        uni_rtt_ns.min,
        uni_rtt_ns.max,
        bcast_ns.avg,
        bcast_ns.p50,
        bcast_ns.p95,
        bcast_fps.avg,
    );
    fs::write(results_dir().join("net_codec_switch.json"), json)
        .expect("write net_codec_switch.json");
}

struct GatewayBenchTarget {
    guest_mac: [u8; 6],
    guest_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    host_alias_ip: Ipv4Addr,
    host_port: u16,
}

async fn run_gateway_tcp_download(
    ep: &mut MemoryVmEndpoint,
    target: &GatewayBenchTarget,
    streams: usize,
    bytes_per_stream: usize,
    base_src_port: u16,
) -> (f64, Duration) {
    let (mut dev, mut iface) = build_guest_iface(
        target.guest_mac,
        target.guest_ip,
        16,
        target.gateway_ip,
        DEFAULT_MTU,
    );
    let mut sockets = SocketSet::new(vec![]);
    let h = target.host_alias_ip.octets();
    let remote = (
        IpAddress::Ipv4(Ipv4Address::new(h[0], h[1], h[2], h[3])),
        target.host_port,
    );

    let mut handles = Vec::with_capacity(streams);
    for i in 0..streams {
        let mut s = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 512 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        s.set_nagle_enabled(false);
        s.set_ack_delay(None);
        s.connect(iface.context(), remote, base_src_port + i as u16)
            .expect("smoltcp connect");
        handles.push((sockets.add(s), false, 0usize));
    }

    let total_expected = streams * bytes_per_stream;
    let start = Instant::now();
    let deadline = start + Duration::from_secs(30);
    let mut total_received = 0usize;

    while total_received < total_expected {
        assert!(
            Instant::now() < deadline,
            "gateway TCP download timed out: {total_received}/{total_expected} bytes (streams={streams})"
        );
        let now = SmolInstant::from_micros(start.elapsed().as_micros() as i64);
        iface.poll(now, &mut dev, &mut sockets);

        for (h_sock, sent_req, got_bytes) in &mut handles {
            let s = sockets.get_mut::<tcp::Socket>(*h_sock);
            if !*sent_req && s.can_send() {
                let req = (bytes_per_stream as u64).to_be_bytes();
                if s.send_slice(&req).unwrap_or(0) == 8 {
                    *sent_req = true;
                }
            }
            while s.can_recv() {
                let n = s
                    .recv(|buf| (buf.len(), buf.len()))
                    .unwrap_or(0);
                *got_bytes += n;
                total_received += n;
            }
        }

        iface.poll(now, &mut dev, &mut sockets);

        let mut sent_any = false;
        while let Some(txf) = dev.tx.pop_front() {
            ep.send_frame(Bytes::from(txf)).await;
            sent_any = true;
        }

        if total_received >= total_expected {
            break;
        }

        let wait = if sent_any {
            Duration::from_micros(200)
        } else {
            Duration::from_millis(2)
        };
        if let Some(first) = ep.recv_frame_timeout(wait).await {
            dev.rx.push_back(first.to_vec());
            while let Some(more) = ep.recv_frame_timeout(Duration::from_micros(0)).await {
                dev.rx.push_back(more.to_vec());
                if dev.rx.len() >= 128 {
                    break;
                }
            }
        }
    }

    let elapsed = start.elapsed();
    let mb_s = (total_expected as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    (mb_s, elapsed)
}

#[tokio::test]
#[ignore]
async fn perf_net_gateway_tcp_throughput() {
    // Host TCP bulk download server: reads u64 BE requested length, streams zeros back.
    let bulk_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind bulk server");
    let bulk_port = bulk_listener.local_addr().unwrap().port();
    let bulk_task = tokio::spawn(async move {
        let chunk = vec![0x7au8; 256 * 1024];
        loop {
            let Ok((mut sock, _)) = bulk_listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
            let buf = chunk.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 8];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut rem = u64::from_be_bytes(hdr) as usize;
                while rem > 0 {
                    let step = rem.min(buf.len());
                    if sock.write_all(&buf[..step]).await.is_err() {
                        return;
                    }
                    rem -= step;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    // Host TCP echo server for short-request RTT.
    let rtt_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind rtt server");
    let rtt_port = rtt_listener.local_addr().unwrap().port();
    let rtt_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = rtt_listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while sock.read_exact(&mut buf).await.is_ok() {
                    if sock.write_all(&buf).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mgr = NetworkManager::new().expect("NetworkManager::new");
    let net = mgr.default_network();
    let guest_ip = Ipv4Addr::new(10, 88, 2, 20);
    let guest_mac = mac_for_ip(guest_ip);
    let att = net
        .attach_vm(VmEndpointConfig {
            vm_id: "perf-gw-guest".into(),
            name: "perf-gw-guest".into(),
            mac: guest_mac,
            ip: Some(guest_ip),
            aliases: vec![],
        })
        .expect("attach_vm");
    let mut ep = att.connect_memory().expect("connect_memory");

    let target = GatewayBenchTarget {
        guest_mac,
        guest_ip,
        gateway_ip: net.gateway_ip(),
        host_alias_ip: DEFAULT_BRIDGE_HOST_ALIAS,
        host_port: bulk_port,
    };

    // Warmup ARP/NAT path with a tiny transfer.
    let _ = run_gateway_tcp_download(&mut ep, &target, 1, 64 * 1024, 35_000).await;

    // 1. Single-stream 16 MiB TCP throughput (3 rounds).
    let rounds = 3usize;
    let total_bytes_1c = 16 * 1024 * 1024usize;
    let mut mbps_1c = Vec::with_capacity(rounds);
    for r in 0..rounds {
        let (mb_s, _) = run_gateway_tcp_download(
            &mut ep,
            &target,
            1,
            total_bytes_1c,
            40_000 + (r as u16) * 16,
        )
        .await;
        mbps_1c.push(mb_s);
    }
    let stats_1c = compute_stats(&mbps_1c);

    // 2. 4-concurrent x 4 MiB (16 MiB total) TCP throughput (3 rounds).
    let mut mbps_4c = Vec::with_capacity(rounds);
    for r in 0..rounds {
        let (mb_s, _) = run_gateway_tcp_download(
            &mut ep,
            &target,
            4,
            4 * 1024 * 1024,
            42_000 + (r as u16) * 16,
        )
        .await;
        mbps_4c.push(mb_s);
    }
    let stats_4c = compute_stats(&mbps_4c);

    // 3. Short-request TCP RTT (200 x 64B ping-pong over persistent NAT TCP connection).
    let (mut dev, mut iface) =
        build_guest_iface(guest_mac, guest_ip, 16, net.gateway_ip(), DEFAULT_MTU);
    let mut sockets = SocketSet::new(vec![]);
    let mut client = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
    );
    client.set_nagle_enabled(false);
    let h = DEFAULT_BRIDGE_HOST_ALIAS.octets();
    client
        .connect(
            iface.context(),
            (
                IpAddress::Ipv4(Ipv4Address::new(h[0], h[1], h[2], h[3])),
                rtt_port,
            ),
            45_000,
        )
        .expect("connect rtt");
    let sock_h = sockets.add(client);

    let t_base = Instant::now();
    // Wait for TCP handshake completion.
    let hs_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < hs_deadline, "RTT TCP handshake timed out");
        let now = SmolInstant::from_micros(t_base.elapsed().as_micros() as i64);
        iface.poll(now, &mut dev, &mut sockets);
        let ready = sockets.get::<tcp::Socket>(sock_h).can_send();
        while let Some(txf) = dev.tx.pop_front() {
            ep.send_frame(Bytes::from(txf)).await;
        }
        if ready {
            break;
        }
        if let Some(f) = ep.recv_frame_timeout(Duration::from_millis(2)).await {
            dev.rx.push_back(f.to_vec());
        }
    }

    let rtt_iters = 200usize;
    let payload = [0x42u8; 64];
    let mut rtt_ms_samples = Vec::with_capacity(rtt_iters);
    for _ in 0..rtt_iters {
        let req_start = Instant::now();
        {
            let s = sockets.get_mut::<tcp::Socket>(sock_h);
            assert_eq!(s.send_slice(&payload).unwrap(), 64);
        }
        let mut got = 0usize;
        let deadline = Instant::now() + Duration::from_secs(5);
        while got < 64 {
            assert!(Instant::now() < deadline, "RTT echo timed out");
            let now = SmolInstant::from_micros(t_base.elapsed().as_micros() as i64);
            iface.poll(now, &mut dev, &mut sockets);
            {
                let s = sockets.get_mut::<tcp::Socket>(sock_h);
                while s.can_recv() {
                    got += s.recv(|b| (b.len(), b.len())).unwrap_or(0);
                }
            }
            while let Some(txf) = dev.tx.pop_front() {
                ep.send_frame(Bytes::from(txf)).await;
            }
            if got >= 64 {
                break;
            }
            if let Some(f) = ep.recv_frame_timeout(Duration::from_millis(2)).await {
                dev.rx.push_back(f.to_vec());
            }
        }
        rtt_ms_samples.push(req_start.elapsed().as_secs_f64() * 1000.0);
    }
    let stats_rtt = compute_stats(&rtt_ms_samples);

    bulk_task.abort();
    rtt_task.abort();
    att.detach().await;
    mgr.shutdown_all().await;

    eprintln!(
        "[perf_net_gateway_tcp_throughput]\n  \
         tcp_1_stream_16m: avg={:.1} MB/s (p50={:.1}, p95={:.1})\n  \
         tcp_4_streams_16m: avg={:.1} MB/s (p50={:.1}, p95={:.1})\n  \
         tcp_64b_rtt_ms: avg={:.3} ms (p50={:.3}, p95={:.3}, p99={:.3})",
        stats_1c.avg,
        stats_1c.p50,
        stats_1c.p95,
        stats_4c.avg,
        stats_4c.p50,
        stats_4c.p95,
        stats_rtt.avg,
        stats_rtt.p50,
        stats_rtt.p95,
        stats_rtt.p99,
    );

    let json = format!(
        concat!(
            "{{\n",
            "  \"gateway_tcp_1_stream_16m\": {{ \"avg_mb_s\": {:.3}, \"p50_mb_s\": {:.3}, \"p95_mb_s\": {:.3}, \"min_mb_s\": {:.3}, \"max_mb_s\": {:.3} }},\n",
            "  \"gateway_tcp_4_streams_16m\": {{ \"avg_mb_s\": {:.3}, \"p50_mb_s\": {:.3}, \"p95_mb_s\": {:.3}, \"min_mb_s\": {:.3}, \"max_mb_s\": {:.3} }},\n",
            "  \"gateway_tcp_64b_rtt_ms\": {{ \"avg\": {:.4}, \"p50\": {:.4}, \"p95\": {:.4}, \"p99\": {:.4}, \"min\": {:.4}, \"max\": {:.4} }}\n",
            "}}\n"
        ),
        stats_1c.avg,
        stats_1c.p50,
        stats_1c.p95,
        stats_1c.min,
        stats_1c.max,
        stats_4c.avg,
        stats_4c.p50,
        stats_4c.p95,
        stats_4c.min,
        stats_4c.max,
        stats_rtt.avg,
        stats_rtt.p50,
        stats_rtt.p95,
        stats_rtt.p99,
        stats_rtt.min,
        stats_rtt.max,
    );
    fs::write(results_dir().join("net_gateway_tcp.json"), json)
        .expect("write net_gateway_tcp.json");
}
