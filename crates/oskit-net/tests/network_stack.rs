use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use bytes::Bytes;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr, Ipv4Address, Ipv4Cidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket, UnixStream};

use oskit_net::{
    build_dhcp_request_frame, build_dns_query, build_eth_ipv4, build_udp_frame, detect_tap_vhost,
    encode_frame, eth_type_and_offset, handle_dhcp_payload, mac_for_ip, parse_a_answers,
    parse_question, parse_resolv_conf, read_frame, write_frame, DhcpLease, FrameDecoder,
    MemoryVmEndpoint, NetBackendAttachment, NetError, NetworkConfig, NetworkManager,
    PortForwardSpec, Protocol, VmEndpointConfig, BROADCAST_MAC, DEFAULT_BRIDGE_GATEWAY,
    DEFAULT_BRIDGE_HOST_ALIAS, DEFAULT_MTU, ETHERNET_HEADER_LEN, ETH_P_ARP, ETH_P_IPV4,
    GATEWAY_MAC, HOST_DOCKER_INTERNAL, HOST_OSKIT_INTERNAL, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP,
    MAX_JUMBO_FRAME_LEN, QTYPE_A, QTYPE_AAAA, RCODE_NOERROR, RCODE_REFUSED, STANDARD_MTU,
};

fn test_tmp_dir(subdir: &str) -> PathBuf {
    let dir = PathBuf::from("/home/xxnuo/projects/OSKit/.tmp/test-net").join(subdir);
    std::fs::create_dir_all(&dir).expect("create .tmp/test-net dir");
    dir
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
impl<'a> TxToken for GuestTx<'a> {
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
    type RxToken<'a> = GuestRx where Self: 'a;
    type TxToken<'a> = GuestTx<'a> where Self: 'a;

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
    cfg.random_seed = 42;
    let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_micros(0));
    let o = ip.octets();
    let g = gateway.octets();
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::Ipv4(Ipv4Cidr::new(Ipv4Address::new(o[0], o[1], o[2], o[3]), prefix)))
            .unwrap();
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(g[0], g[1], g[2], g[3]))
        .unwrap();
    (dev, iface)
}

fn parse_dhcp_options(udp_payload: &[u8]) -> (u8, Vec<(u8, Vec<u8>)>) {
    assert_eq!(udp_payload[0], 2, "expected BOOTREPLY");
    assert_eq!(&udp_payload[236..240], &[99, 130, 83, 99]);
    let mut msg_type = 0u8;
    let mut opts = Vec::new();
    let mut i = 240;
    while i < udp_payload.len() {
        let opt = udp_payload[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        let len = udp_payload[i + 1] as usize;
        let val = udp_payload[i + 2..i + 2 + len].to_vec();
        if opt == 53 && len == 1 {
            msg_type = val[0];
        }
        opts.push((opt, val));
        i += 2 + len;
    }
    (msg_type, opts)
}

fn extract_udp_payload(frame: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16, &[u8])> {
    let (et, l3) = eth_type_and_offset(frame)?;
    if et != ETH_P_IPV4 || frame.len() < l3 + 20 {
        return None;
    }
    let ihl = ((frame[l3] & 0x0f) as usize) * 4;
    let total = u16::from_be_bytes([frame[l3 + 2], frame[l3 + 3]]) as usize;
    if frame[l3 + 9] != IPPROTO_UDP || l3 + total > frame.len() {
        return None;
    }
    let src_ip = Ipv4Addr::new(frame[l3 + 12], frame[l3 + 13], frame[l3 + 14], frame[l3 + 15]);
    let dst_ip = Ipv4Addr::new(frame[l3 + 16], frame[l3 + 17], frame[l3 + 18], frame[l3 + 19]);
    let udp = &frame[l3 + ihl..l3 + total];
    let sp = u16::from_be_bytes([udp[0], udp[1]]);
    let dp = u16::from_be_bytes([udp[2], udp[3]]);
    let ul = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    Some((src_ip, sp, dst_ip, dp, &udp[8..ul]))
}

fn build_arp_request(src_mac: [u8; 6], src_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
    let mut f = Vec::with_capacity(42);
    f.extend_from_slice(&BROADCAST_MAC);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&ETH_P_ARP.to_be_bytes());
    f.extend_from_slice(&1u16.to_be_bytes());
    f.extend_from_slice(&ETH_P_IPV4.to_be_bytes());
    f.push(6);
    f.push(4);
    f.extend_from_slice(&1u16.to_be_bytes()); // REQUEST
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&src_ip.octets());
    f.extend_from_slice(&[0u8; 6]);
    f.extend_from_slice(&target_ip.octets());
    f
}

#[test]
fn wire_framing_codec_and_jumbo_mtu_9000() {
    let mut jumbo = vec![0xaa; MAX_JUMBO_FRAME_LEN];
    jumbo[0..6].copy_from_slice(&BROADCAST_MAC);
    jumbo[6..12].copy_from_slice(&GATEWAY_MAC);
    jumbo[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());

    let mut standard = vec![0x55; STANDARD_MTU as usize + ETHERNET_HEADER_LEN];
    standard[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());

    let mut stream = encode_frame(&jumbo).unwrap();
    assert_eq!(u32::from_be_bytes(stream[0..4].try_into().unwrap()) as usize, MAX_JUMBO_FRAME_LEN);
    stream.extend_from_slice(&encode_frame(&standard).unwrap());

    let mut dec = FrameDecoder::new();
    // Feed in awkward chunk sizes to verify incremental decoding.
    for chunk in stream.chunks(137) {
        dec.push_bytes(chunk);
    }
    let f1 = dec.next_frame().unwrap().expect("jumbo frame");
    let f2 = dec.next_frame().unwrap().expect("standard frame");
    assert_eq!(f1, jumbo);
    assert_eq!(f2, standard);
    assert!(dec.next_frame().unwrap().is_none());

    // Invalid lengths rejected.
    assert!(encode_frame(&[0u8; 10]).is_err());
    dec.push_bytes(&10u32.to_be_bytes());
    assert!(dec.next_frame().is_err());
}

#[tokio::test]
async fn ipam_bridge_and_custom_subnets() {
    let mgr = NetworkManager::new().unwrap();
    let bridge = mgr.default_network();
    assert_eq!(bridge.name(), "bridge");
    assert_eq!(bridge.subnet().to_string(), "10.88.0.0/16");
    assert_eq!(bridge.gateway_ip(), DEFAULT_BRIDGE_GATEWAY);
    assert_eq!(bridge.host_alias_ip(), DEFAULT_BRIDGE_HOST_ALIAS);
    assert_eq!(bridge.mtu(), DEFAULT_MTU);

    let n1 = mgr.create_network(NetworkConfig::new("app-1")).unwrap();
    let n2 = mgr.create_network(NetworkConfig::new("app-2")).unwrap();
    assert_eq!(n1.subnet().to_string(), "10.89.0.0/16");
    assert_eq!(n2.subnet().to_string(), "10.90.0.0/16");

    let mut overlap_cfg = NetworkConfig::new("bad-overlap");
    overlap_cfg.subnet = Some("10.89.10.0/24".parse().unwrap());
    assert!(matches!(mgr.create_network(overlap_cfg), Err(NetError::Ipam(_))));

    let mut dup_cfg = NetworkConfig::new("app-1");
    dup_cfg.subnet = None;
    assert!(matches!(mgr.create_network(dup_cfg), Err(NetError::NetworkExists(_))));

    assert!(matches!(
        mgr.remove_network("bridge").await,
        Err(NetError::CannotRemoveDefaultNetwork)
    ));

    mgr.remove_network("app-2").await.unwrap();
    mgr.shutdown_all().await;
}

#[tokio::test]
async fn dhcp_discover_offer_request_ack_under_1ms_with_mtu_9000() {
    // 1. Direct protocol latency check (< 1 ms).
    let mac = [0x52, 0x55, 0x0a, 0x58, 0x00, 0x0a];
    let lease = DhcpLease::new(
        Ipv4Addr::new(10, 88, 0, 10),
        Ipv4Addr::new(255, 255, 0, 0),
        Ipv4Addr::new(10, 88, 255, 255),
        DEFAULT_BRIDGE_GATEWAY,
        Some("win-runner".into()),
        DEFAULT_MTU,
    );
    let discover = build_dhcp_request_frame(mac, [1, 2, 3, 4], 1, None, true);
    let start = Instant::now();
    let (_, payload) = extract_udp_payload(&discover).map(|(_, _, _, _, p)| ((), p)).unwrap();
    let offer_frame = handle_dhcp_payload(payload, mac, GATEWAY_MAC, &lease).expect("offer");
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_millis(1), "DHCP offer took {elapsed:?}");

    let (_, _, _, _, offer_udp) = extract_udp_payload(&offer_frame).unwrap();
    let (msg_type, opts) = parse_dhcp_options(offer_udp);
    assert_eq!(msg_type, 2); // DHCPOFFER
    assert_eq!(&offer_udp[16..20], &[10, 88, 0, 10]);
    let mtu_opt = opts.iter().find(|(k, _)| *k == 26).expect("Option 26 MTU");
    assert_eq!(u16::from_be_bytes([mtu_opt.1[0], mtu_opt.1[1]]), 9000);
    let dns_opt = opts.iter().find(|(k, _)| *k == 6).expect("Option 6 DNS");
    assert_eq!(dns_opt.1, vec![10, 88, 0, 1]);
    let host_opt = opts.iter().find(|(k, _)| *k == 12).expect("Option 12 hostname");
    assert_eq!(host_opt.1, b"win-runner");

    // 2. Full async roundtrip over VirtualNetwork switch.
    let mgr = NetworkManager::new().unwrap();
    let net = mgr.default_network();
    let att = net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-abcdef1234567890".into(),
            name: "builder-1".into(),
            mac,
            ip: Some(Ipv4Addr::new(10, 88, 0, 10)),
            aliases: vec![],
        })
        .unwrap();
    let mut ep = att.connect_memory().unwrap();

    ep.send_frame(discover).await;
    let offer = ep.recv_frame_timeout(Duration::from_secs(1)).await.expect("DHCPOFFER");
    let (_, _, _, _, off_p) = extract_udp_payload(&offer).unwrap();
    let (off_t, _) = parse_dhcp_options(off_p);
    assert_eq!(off_t, 2);

    let req = build_dhcp_request_frame(mac, [1, 2, 3, 4], 3, Some(Ipv4Addr::new(10, 88, 0, 10)), true);
    ep.send_frame(req).await;
    let ack = ep.recv_frame_timeout(Duration::from_secs(1)).await.expect("DHCPACK");
    let (_, _, _, _, ack_p) = extract_udp_payload(&ack).unwrap();
    let (ack_t, ack_opts) = parse_dhcp_options(ack_p);
    assert_eq!(ack_t, 5); // DHCPACK
    let ack_mtu = ack_opts.iter().find(|(k, _)| *k == 26).unwrap();
    assert_eq!(u16::from_be_bytes([ack_mtu.1[0], ack_mtu.1[1]]), 9000);

    // Wrong requested IP returns DHCPNAK (6).
    let bad_req = build_dhcp_request_frame(mac, [9, 9, 9, 9], 3, Some(Ipv4Addr::new(10, 88, 0, 99)), true);
    ep.send_frame(bad_req).await;
    let nak = ep.recv_frame_timeout(Duration::from_secs(1)).await.expect("DHCPNAK");
    let (_, _, _, _, nak_p) = extract_udp_payload(&nak).unwrap();
    assert_eq!(parse_dhcp_options(nak_p).0, 6);

    att.detach().await;
    mgr.shutdown_all().await;
}

#[tokio::test]
async fn arp_and_icmp_gateway_and_host_alias() {
    let mgr = NetworkManager::new().unwrap();
    let net = mgr.default_network();
    let mac = [0x52, 0x55, 0x0a, 0x58, 0x00, 0x0b];
    let att = net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-arp".into(),
            name: "arp-vm".into(),
            mac,
            ip: None,
            aliases: vec![],
        })
        .unwrap();
    let ip = att.ip();
    let mut ep = att.connect_memory().unwrap();

    // ARP for gateway and host alias.
    for target in [DEFAULT_BRIDGE_GATEWAY, DEFAULT_BRIDGE_HOST_ALIAS] {
        ep.send_frame(build_arp_request(mac, ip, target)).await;
        let reply = ep.recv_frame_timeout(Duration::from_secs(1)).await.expect("ARP reply");
        assert_eq!(eth_type_and_offset(&reply), Some((ETH_P_ARP, 14)));
        assert_eq!(&reply[20..22], &2u16.to_be_bytes()); // reply
        assert_eq!(&reply[22..28], &GATEWAY_MAC);
        assert_eq!(&reply[28..32], &target.octets());
    }

    // ICMP Echo Request to host alias.
    let mut icmp = vec![8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01];
    icmp.extend_from_slice(b"oskit-ping");
    let csum = oskit_net::ip_checksum(&icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    let ping = build_eth_ipv4(
        GATEWAY_MAC,
        mac,
        ip.octets(),
        DEFAULT_BRIDGE_HOST_ALIAS.octets(),
        IPPROTO_ICMP,
        &icmp,
    );
    ep.send_frame(ping).await;
    let pong = ep.recv_frame_timeout(Duration::from_secs(1)).await.expect("ICMP reply");
    assert_eq!(pong[14 + 9], IPPROTO_ICMP);
    assert_eq!(pong[14 + 20], 0); // Echo Reply
    assert_eq!(&pong[14 + 28..], b"oskit-ping");

    att.detach().await;
    mgr.shutdown_all().await;
}

#[tokio::test]
async fn split_horizon_dns_aliases_aaaa_and_upstream_forwarding() {
    // Verify resolv.conf parser keeps 127.0.0.53 and skips gateway IP & link-local IPv6.
    let sample = r#"
        # systemd-resolved stub
        nameserver 10.88.0.1
        nameserver 0.0.0.0
        nameserver fe80::1%eth0
        nameserver 127.0.0.53
        nameserver 8.8.8.8
    "#;
    let parsed = parse_resolv_conf(sample, DEFAULT_BRIDGE_GATEWAY);
    assert_eq!(
        parsed,
        vec![
            SocketAddr::from((Ipv4Addr::new(127, 0, 0, 53), 53)),
            SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 53)),
        ]
    );

    // Mock upstream DNS server returning 203.0.113.77 for example.test.
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, from)) = upstream.recv_from(&mut buf).await else { break };
            let q = parse_question(&buf[..n]).unwrap();
            let reply = oskit_net::dns::build_synthetic_ipv4_reply(
                &buf[..n],
                q.end,
                q.qtype,
                Ipv4Addr::new(203, 0, 113, 77),
                120,
            );
            let _ = upstream.send_to(&reply, from).await;
        }
    });

    let mgr = NetworkManager::new().unwrap();
    let mut net_cfg = NetworkConfig::new("svc-net");
    net_cfg.upstream_dns = Some(vec![upstream_addr]);
    let net = mgr.create_network(net_cfg).unwrap();

    let mut internal_cfg = NetworkConfig::new("isolated-net");
    internal_cfg.internal = true;
    internal_cfg.upstream_dns = Some(vec![upstream_addr]);
    let isolated = mgr.create_network(internal_cfg).unwrap();

    let vm_db = net
        .attach_vm(VmEndpointConfig {
            vm_id: "0123456789abcdef1111".into(),
            name: "postgres".into(),
            mac: [0x52, 0x55, 0x0a, 0x59, 0x00, 0x0a],
            ip: None,
            aliases: vec!["db".into(), "pg-primary".into()],
        })
        .unwrap();
    let vm_app = net
        .attach_vm(VmEndpointConfig {
            vm_id: "fedcba98765432102222".into(),
            name: "app".into(),
            mac: [0x52, 0x55, 0x0a, 0x59, 0x00, 0x0b],
            ip: None,
            aliases: vec![],
        })
        .unwrap();
    let db_ip = vm_db.ip();
    let mut app_ep = vm_app.connect_memory().unwrap();

    let query_udp = async |ep: &mut MemoryVmEndpoint, name: &str, qtype: u16| -> Vec<u8> {
        let q = build_dns_query(0x1337, name, qtype);
        let frame = build_udp_frame(
            GATEWAY_MAC,
            vm_app.mac(),
            vm_app.ip().octets(),
            53001,
            net.gateway_ip().octets(),
            53,
            &q,
        );
        ep.send_frame(frame).await;
        let reply = ep.recv_frame_timeout(Duration::from_secs(2)).await.expect("DNS reply");
        let (_, _, _, _, udp) = extract_udp_payload(&reply).unwrap();
        udp.to_vec()
    };

    // host.oskit.internal & host.docker.internal A + AAAA.
    for h in [HOST_OSKIT_INTERNAL, HOST_DOCKER_INTERNAL] {
        let a = query_udp(&mut app_ep, h, QTYPE_A).await;
        assert_eq!(a[3] & 0x0f, RCODE_NOERROR);
        assert_eq!(parse_a_answers(&a), vec![net.host_alias_ip()]);

        let aaaa = query_udp(&mut app_ep, h, QTYPE_AAAA).await;
        assert_eq!(aaaa[3] & 0x0f, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([aaaa[6], aaaa[7]]), 0);
    }

    // VM name, short container ID (12 chars), alias, and dynamic alias update.
    for target in ["postgres", "0123456789ab", "db", "pg-primary", "db.oskit.internal"] {
        let a = query_udp(&mut app_ep, target, QTYPE_A).await;
        assert_eq!(parse_a_answers(&a), vec![db_ip], "failed resolving {target}");
    }
    let aaaa_db = query_udp(&mut app_ep, "db", QTYPE_AAAA).await;
    assert_eq!(aaaa_db[3] & 0x0f, RCODE_NOERROR);
    assert_eq!(u16::from_be_bytes([aaaa_db[6], aaaa_db[7]]), 0);

    net.add_alias(vm_db.vm_id(), "database");
    let a_new = query_udp(&mut app_ep, "database", QTYPE_A).await;
    assert_eq!(parse_a_answers(&a_new), vec![db_ip]);

    // External domain forwarded to upstream.
    let ext = query_udp(&mut app_ep, "example.test", QTYPE_A).await;
    assert_eq!(parse_a_answers(&ext), vec![Ipv4Addr::new(203, 0, 113, 77)]);

    // Cross-network isolation: isolated network cannot see `db` and refuses external DNS.
    let vm_iso = isolated
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-iso".into(),
            name: "secret".into(),
            mac: [0x52, 0x55, 0x0a, 0x5a, 0x00, 0x0a],
            ip: None,
            aliases: vec![],
        })
        .unwrap();
    let iso_res = isolated
        .dns_resolver()
        .resolve_query(&build_dns_query(1, "db", QTYPE_A), isolated.id(), isolated.host_alias_ip(), false)
        .await
        .unwrap();
    assert_eq!(iso_res[3] & 0x0f, RCODE_REFUSED);
    let iso_self = isolated
        .dns_resolver()
        .resolve_query(&build_dns_query(2, "secret", QTYPE_A), isolated.id(), isolated.host_alias_ip(), false)
        .await
        .unwrap();
    assert_eq!(parse_a_answers(&iso_self), vec![vm_iso.ip()]);

    upstream_task.abort();
    vm_db.detach().await;
    vm_app.detach().await;
    vm_iso.detach().await;
    mgr.shutdown_all().await;
}

#[tokio::test]
async fn l2_direct_switching_over_unix_stream_mtu_9000() {
    let dir = test_tmp_dir("l2-unix");
    let sock1 = dir.join("vm-win.sock");
    let sock2 = dir.join("vm-db.sock");

    let mgr = NetworkManager::new().unwrap();
    let net = mgr.create_network(NetworkConfig::new("cluster")).unwrap();
    let other_net = mgr.create_network(NetworkConfig::new("other")).unwrap();

    let vm1 = net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-win".into(),
            name: "win".into(),
            mac: [0x52, 0x55, 0x0a, 0x59, 0x00, 0x10],
            ip: None,
            aliases: vec![],
        })
        .unwrap();
    let vm2 = net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-db".into(),
            name: "db".into(),
            mac: [0x52, 0x55, 0x0a, 0x59, 0x00, 0x11],
            ip: None,
            aliases: vec![],
        })
        .unwrap();
    let vm_other = other_net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-other".into(),
            name: "outsider".into(),
            mac: [0x52, 0x55, 0x0a, 0x5a, 0x00, 0x10],
            ip: None,
            aliases: vec![],
        })
        .unwrap();
    let mut other_ep = vm_other.connect_memory().unwrap();

    let (att1, h1) = vm1.serve_unix_stream(&sock1).unwrap();
    let (att2, h2) = vm2.serve_unix_stream(&sock2).unwrap();
    assert!(matches!(att1, NetBackendAttachment::StreamUnix { mtu: 9000, .. }));
    assert!(matches!(att2, NetBackendAttachment::StreamUnix { mtu: 9000, .. }));

    let mut s1 = UnixStream::connect(&sock1).await.unwrap();
    let mut s2 = UnixStream::connect(&sock2).await.unwrap();

    // 1. Broadcast ARP crosses L2 switch to peer VM on same network, NOT to other network.
    let arp = build_arp_request(vm1.mac(), vm1.ip(), vm2.ip());
    write_frame(&mut s1, &arp).await.unwrap();
    let got_arp = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut s2))
        .await
        .unwrap()
        .unwrap()
        .expect("peer ARP");
    assert_eq!(got_arp, arp);
    assert!(other_ep.recv_frame_timeout(Duration::from_millis(50)).await.is_none());

    // 2. Full MTU 9000 jumbo Ethernet frame (9014 bytes) switches directly unicast L2.
    let payload = vec![0x7e; 8980]; // 14 ETH + 20 IPv4 + 8980 = 9014 bytes
    let jumbo = build_eth_ipv4(
        vm2.mac(),
        vm1.mac(),
        vm1.ip().octets(),
        vm2.ip().octets(),
        IPPROTO_UDP,
        &payload,
    );
    assert_eq!(jumbo.len(), 9014);
    write_frame(&mut s1, &jumbo).await.unwrap();
    let got_jumbo = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut s2))
        .await
        .unwrap()
        .unwrap()
        .expect("peer jumbo frame");
    assert_eq!(got_jumbo, jumbo);

    h1.shutdown().await;
    h2.shutdown().await;
    vm1.detach().await;
    vm2.detach().await;
    vm_other.detach().await;
    mgr.shutdown_all().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn host_oskit_internal_tcp_http_loopback_proxy_and_internal_block() {
    // Host HTTP server serving a 256 KiB body (exercises MTU 9000 multi-segment TCP + window scaling).
    let http_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let body_pattern: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
    let body_srv = body_pattern.clone();
    let http_task = tokio::spawn(async move {
        let (mut sock, _) = http_listener.accept().await.unwrap();
        let mut req_buf = [0u8; 1024];
        let n = sock.read(&mut req_buf).await.unwrap();
        assert!(std::str::from_utf8(&req_buf[..n]).unwrap().contains("GET /cache HTTP/1.1"));
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_srv.len()
        );
        sock.write_all(hdr.as_bytes()).await.unwrap();
        sock.write_all(&body_srv).await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let mgr = NetworkManager::new().unwrap();
    let net = mgr.default_network();
    let guest_ip = Ipv4Addr::new(10, 88, 0, 20);
    let guest_mac = mac_for_ip(guest_ip);
    let att = net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-http".into(),
            name: "runner".into(),
            mac: guest_mac,
            ip: Some(guest_ip),
            aliases: vec![],
        })
        .unwrap();
    let mut ep = att.connect_memory().unwrap();

    // 1. Resolve host.oskit.internal via DNS.
    let q = build_dns_query(0x42, HOST_OSKIT_INTERNAL, QTYPE_A);
    ep.send_frame(build_udp_frame(
        GATEWAY_MAC,
        guest_mac,
        guest_ip.octets(),
        40000,
        net.gateway_ip().octets(),
        53,
        &q,
    ))
    .await;
    let dns_resp = ep.recv_frame_timeout(Duration::from_secs(1)).await.unwrap();
    let (_, _, _, _, dns_udp) = extract_udp_payload(&dns_resp).unwrap();
    let host_ip = parse_a_answers(dns_udp)[0];
    assert_eq!(host_ip, DEFAULT_BRIDGE_HOST_ALIAS);

    // 2. Drive a real smoltcp guest TCP client to `host_ip:http_port`.
    let (mut dev, mut iface) = build_guest_iface(guest_mac, guest_ip, 16, net.gateway_ip(), DEFAULT_MTU);
    let mut sockets = SocketSet::new(vec![]);
    let mut client = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 512 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
    );
    client.set_nagle_enabled(false);
    let h = host_ip.octets();
    client
        .connect(iface.context(), (IpAddress::Ipv4(Ipv4Address::new(h[0], h[1], h[2], h[3])), http_port), 45001)
        .unwrap();
    let sock_h = sockets.add(client);

    let start = Instant::now();
    let mut sent_req = false;
    let mut received = Vec::with_capacity(body_pattern.len() + 128);
    let deadline = start + Duration::from_secs(5);

    loop {
        assert!(Instant::now() < deadline, "HTTP over usernet timed out (got {} bytes)", received.len());
        let now = SmolInstant::from_micros(start.elapsed().as_micros() as i64);
        iface.poll(now, &mut dev, &mut sockets);
        {
            let s = sockets.get_mut::<tcp::Socket>(sock_h);
            if !sent_req && s.can_send() {
                s.send_slice(b"GET /cache HTTP/1.1\r\nHost: host.oskit.internal\r\n\r\n").unwrap();
                sent_req = true;
            }
            while s.can_recv() {
                let _ = s.recv(|buf| {
                    received.extend_from_slice(buf);
                    (buf.len(), ())
                });
            }
            if sent_req && !s.may_recv() && received.len() >= body_pattern.len() {
                break;
            }
        }
        iface.poll(now, &mut dev, &mut sockets);
        while let Some(txf) = dev.tx.pop_front() {
            ep.send_frame(Bytes::from(txf)).await;
        }
        while let Ok(rxf) = tokio::time::timeout(Duration::from_millis(2), ep.recv_frame()).await {
            match rxf {
                Some(f) => dev.rx.push_back(f.to_vec()),
                None => break,
            }
        }
    }

    http_task.await.unwrap();
    let sep = received.windows(4).position(|w| w == b"\r\n\r\n").expect("HTTP header separator");
    assert!(std::str::from_utf8(&received[..sep]).unwrap().starts_with("HTTP/1.1 200 OK"));
    assert_eq!(&received[sep + 4..], body_pattern.as_slice());

    // 3. Verify --internal network blocks outbound public IP with TCP RST+ACK.
    let mut iso_cfg = NetworkConfig::new("iso-nat");
    iso_cfg.internal = true;
    let iso = mgr.create_network(iso_cfg).unwrap();
    let iso_vm = iso
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-iso-nat".into(),
            name: "iso".into(),
            mac: [0x52, 0x55, 0x0a, 0x59, 0x00, 0x99],
            ip: None,
            aliases: vec![],
        })
        .unwrap();
    let mut iso_ep = iso_vm.connect_memory().unwrap();
    let mut syn = [0u8; 20];
    syn[0..2].copy_from_slice(&40001u16.to_be_bytes());
    syn[2..4].copy_from_slice(&80u16.to_be_bytes());
    syn[4..8].copy_from_slice(&100u32.to_be_bytes());
    syn[12] = 0x50;
    syn[13] = 0x02; // SYN
    let syn_frame = build_eth_ipv4(
        GATEWAY_MAC,
        iso_vm.mac(),
        iso_vm.ip().octets(),
        [1, 1, 1, 1],
        IPPROTO_TCP,
        &syn,
    );
    iso_ep.send_frame(syn_frame).await;
    let rst = iso_ep.recv_frame_timeout(Duration::from_secs(1)).await.expect("RST reply");
    assert_eq!(rst[14 + 9], IPPROTO_TCP);
    assert_eq!(rst[14 + 20 + 13], 0x14, "expected RST|ACK");

    iso_vm.detach().await;
    att.detach().await;
    mgr.shutdown_all().await;
}

#[tokio::test]
async fn inbound_port_forward_tcp_ephemeral_and_cleanup() {
    let mgr = NetworkManager::new().unwrap();
    let net = mgr.default_network();
    let guest_ip = Ipv4Addr::new(10, 88, 0, 30);
    let guest_mac = mac_for_ip(guest_ip);
    let att = net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-pf".into(),
            name: "web".into(),
            mac: guest_mac,
            ip: Some(guest_ip),
            aliases: vec![],
        })
        .unwrap();
    let mut ep = att.connect_memory().unwrap();

    // Parse helper check.
    let parsed_spec = PortForwardSpec::parse_mapping("vm-pf", guest_ip, "127.0.0.1:0:8080/tcp").unwrap();
    assert_eq!(parsed_spec.host_port, 0);
    assert_eq!(parsed_spec.guest_port, 8080);
    assert_eq!(parsed_spec.protocol, Protocol::Tcp);

    let bound = att
        .add_port_forward(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, 8080, Protocol::Tcp)
        .await
        .unwrap();
    let host_addr = bound.actual_host_addr;
    assert_ne!(host_addr.port(), 0);

    // Spawn host client connecting to the forwarded ephemeral port.
    let client_task = tokio::spawn(async move {
        let mut s = tokio::net::TcpStream::connect(host_addr).await.unwrap();
        s.write_all(b"hello-guest").await.unwrap();
        s.shutdown().await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        resp
    });

    // Guest smoltcp server listening on :8080.
    let (mut dev, mut iface) = build_guest_iface(guest_mac, guest_ip, 16, net.gateway_ip(), DEFAULT_MTU);
    let mut sockets = SocketSet::new(vec![]);
    let mut srv = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
    );
    srv.listen(8080).unwrap();
    let srv_h = sockets.add(srv);

    let start = Instant::now();
    let mut got = Vec::new();
    let mut replied = false;
    let deadline = start + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline, "inbound port forward timed out");
        let now = SmolInstant::from_micros(start.elapsed().as_micros() as i64);
        iface.poll(now, &mut dev, &mut sockets);
        {
            let s = sockets.get_mut::<tcp::Socket>(srv_h);
            while s.can_recv() {
                let _ = s.recv(|buf| {
                    got.extend_from_slice(buf);
                    (buf.len(), ())
                });
            }
            if !replied && got == b"hello-guest" && s.can_send() {
                s.send_slice(b"hello-host").unwrap();
                s.close();
                replied = true;
            }
        }
        iface.poll(now, &mut dev, &mut sockets);
        while let Some(txf) = dev.tx.pop_front() {
            ep.send_frame(Bytes::from(txf)).await;
        }
        if client_task.is_finished() {
            break;
        }
        while let Ok(rxf) = tokio::time::timeout(Duration::from_millis(2), ep.recv_frame()).await {
            match rxf {
                Some(f) => dev.rx.push_back(f.to_vec()),
                None => break,
            }
        }
    }

    assert_eq!(client_task.await.unwrap(), b"hello-host");

    // Detach VM and verify listener port is released cleanly.
    att.detach().await;
    assert!(net.list_port_forwards().await.is_empty());
    let rebind = TcpListener::bind(host_addr).await;
    assert!(rebind.is_ok(), "host port should be cleanly released after VM detach");

    mgr.shutdown_all().await;
}

#[tokio::test]
async fn outbound_and_inbound_udp_forwarding() {
    let mgr = NetworkManager::new().unwrap();
    let net = mgr.default_network();
    let guest_ip = Ipv4Addr::new(10, 88, 0, 40);
    let guest_mac = mac_for_ip(guest_ip);
    let att = net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-udp".into(),
            name: "udp".into(),
            mac: guest_mac,
            ip: Some(guest_ip),
            aliases: vec![],
        })
        .unwrap();
    let mut ep = att.connect_memory().unwrap();

    // 1. Outbound UDP to host.oskit.internal echo server.
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (n, from) = echo.recv_from(&mut buf).await.unwrap();
        echo.send_to(&buf[..n], from).await.unwrap();
    });

    ep.send_frame(build_udp_frame(
        GATEWAY_MAC,
        guest_mac,
        guest_ip.octets(),
        55000,
        DEFAULT_BRIDGE_HOST_ALIAS.octets(),
        echo_port,
        b"udp-out-ok",
    ))
    .await;
    let out_reply = ep.recv_frame_timeout(Duration::from_secs(1)).await.unwrap();
    let (sip, sp, dip, dp, payload) = extract_udp_payload(&out_reply).unwrap();
    assert_eq!((sip, sp, dip, dp), (DEFAULT_BRIDGE_HOST_ALIAS, echo_port, guest_ip, 55000));
    assert_eq!(payload, b"udp-out-ok");
    echo_task.await.unwrap();

    // 2. Inbound UDP port forward.
    let bound = att
        .add_port_forward(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, 9090, Protocol::Udp)
        .await
        .unwrap();
    let ext = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    ext.send_to(b"udp-in-ping", bound.actual_host_addr).await.unwrap();

    let in_frame = ep.recv_frame_timeout(Duration::from_secs(1)).await.unwrap();
    let (sip2, sp2, dip2, dp2, p2) = extract_udp_payload(&in_frame).unwrap();
    assert_eq!((sip2, dip2, dp2), (net.gateway_ip(), guest_ip, 9090));
    assert_eq!(p2, b"udp-in-ping");

    ep.send_frame(build_udp_frame(
        GATEWAY_MAC,
        guest_mac,
        guest_ip.octets(),
        9090,
        net.gateway_ip().octets(),
        sp2,
        b"udp-in-pong",
    ))
    .await;
    let mut rbuf = [0u8; 256];
    let (rn, _) = tokio::time::timeout(Duration::from_secs(1), ext.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..rn], b"udp-in-pong");

    att.detach().await;
    mgr.shutdown_all().await;
}

#[test]
fn tap_vhost_detection_and_qemu_args() {
    let _avail = detect_tap_vhost();
    let mac = [0x52, 0x55, 0x0a, 0x58, 0x00, 0x10];

    let unix = NetBackendAttachment::StreamUnix {
        socket_path: PathBuf::from("/home/xxnuo/projects/OSKit/.tmp/test-net/q.sock"),
        mac,
        mtu: 9000,
    };
    let unix_args = unix.qemu_args("net0");
    assert!(unix_args[1].contains("stream,id=net0,server=off,addr.type=unix"));
    assert!(unix_args[3].contains("virtio-net-pci,netdev=net0,mac=52:55:0a:58:00:10,rx_queue_size=1024,tx_queue_size=256,host_mtu=9000"));

    let tcp = NetBackendAttachment::StreamTcp {
        addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 12345)),
        mac,
        mtu: 9000,
    };
    assert!(tcp.qemu_args("net0")[1].contains("addr.type=inet,addr.host=127.0.0.1,addr.port=12345"));

    let tap = NetBackendAttachment::TapVhost {
        ifname: "oskit0".into(),
        mac,
        mtu: 9000,
        queues: 4,
    };
    let tap_args = tap.qemu_args("net0");
    assert!(tap_args[1].contains("tap,id=net0,ifname=oskit0,script=no,downscript=no,vhost=on,queues=4"));
    assert!(tap_args[3].contains("mq=on,vectors=10,rx_queue_size=1024,tx_queue_size=1024,host_mtu=9000"));
}

#[tokio::test]
async fn tcp_stream_transport_roundtrip() {
    let mgr = NetworkManager::new().unwrap();
    let net = mgr.default_network();
    let att = net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-tcp-wire".into(),
            name: "win-wire".into(),
            mac: [0x52, 0x55, 0x0a, 0x58, 0x00, 0x55],
            ip: None,
            aliases: vec![],
        })
        .unwrap();
    let (backend, handle) = att.serve_tcp_stream(0).await.unwrap();
    let addr = match backend {
        NetBackendAttachment::StreamTcp { addr, .. } => addr,
        other => panic!("expected StreamTcp, got {other:?}"),
    };
    assert_ne!(addr.port(), 0);
    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    write_frame(&mut client, &build_arp_request(att.mac(), att.ip(), DEFAULT_BRIDGE_GATEWAY))
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut client))
        .await
        .unwrap()
        .unwrap()
        .expect("ARP reply over TCP stream");
    assert_eq!(eth_type_and_offset(&reply), Some((ETH_P_ARP, 14)));
    assert_eq!(&reply[22..28], &GATEWAY_MAC);

    handle.shutdown().await;

    // Verify `VmAttachment` returns `rx` on clean `shutdown()` so warm->cold fallback can re-bind.
    let (backend2, handle2) = att.serve_tcp_stream(0).await.unwrap();
    let addr2 = match backend2 {
        NetBackendAttachment::StreamTcp { addr, .. } => addr,
        other => panic!("expected StreamTcp on rebind, got {other:?}"),
    };
    let mut client2 = tokio::net::TcpStream::connect(addr2).await.unwrap();
    write_frame(&mut client2, &build_arp_request(att.mac(), att.ip(), DEFAULT_BRIDGE_GATEWAY))
        .await
        .unwrap();
    let reply2 = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut client2))
        .await
        .unwrap()
        .unwrap()
        .expect("ARP reply after rebind");
    assert_eq!(eth_type_and_offset(&reply2), Some((ETH_P_ARP, 14)));

    handle2.shutdown().await;
    att.detach().await;
    mgr.shutdown_all().await;
}

#[tokio::test]
async fn dns_over_tcp_through_smoltcp_gateway() {
    let mgr = NetworkManager::new().unwrap();
    let net = mgr.default_network();
    let guest_ip = Ipv4Addr::new(10, 88, 0, 66);
    let guest_mac = mac_for_ip(guest_ip);
    let att = net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-dns-tcp".into(),
            name: "dns-tcp".into(),
            mac: guest_mac,
            ip: Some(guest_ip),
            aliases: vec![],
        })
        .unwrap();
    let mut ep = att.connect_memory().unwrap();

    let (mut dev, mut iface) = build_guest_iface(guest_mac, guest_ip, 16, net.gateway_ip(), DEFAULT_MTU);
    let mut sockets = SocketSet::new(vec![]);
    let mut client = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
    );
    let gw = net.gateway_ip().octets();
    client
        .connect(
            iface.context(),
            (IpAddress::Ipv4(Ipv4Address::new(gw[0], gw[1], gw[2], gw[3])), 53),
            45100,
        )
        .unwrap();
    let sock_h = sockets.add(client);

    let q = build_dns_query(0x7777, HOST_DOCKER_INTERNAL, QTYPE_A);
    let mut framed_q = Vec::with_capacity(2 + q.len());
    framed_q.extend_from_slice(&(q.len() as u16).to_be_bytes());
    framed_q.extend_from_slice(&q);

    let start = Instant::now();
    let deadline = start + Duration::from_secs(5);
    let mut sent = false;
    let mut resp = Vec::new();
    loop {
        assert!(Instant::now() < deadline, "DNS over TCP timed out");
        let now = SmolInstant::from_micros(start.elapsed().as_micros() as i64);
        iface.poll(now, &mut dev, &mut sockets);
        {
            let s = sockets.get_mut::<tcp::Socket>(sock_h);
            if !sent && s.can_send() {
                s.send_slice(&framed_q).unwrap();
                sent = true;
            }
            while s.can_recv() {
                let _ = s.recv(|buf| {
                    resp.extend_from_slice(buf);
                    (buf.len(), ())
                });
            }
            if resp.len() >= 2 {
                let want = u16::from_be_bytes([resp[0], resp[1]]) as usize + 2;
                if resp.len() >= want {
                    break;
                }
            }
        }
        iface.poll(now, &mut dev, &mut sockets);
        while let Some(txf) = dev.tx.pop_front() {
            ep.send_frame(Bytes::from(txf)).await;
        }
        while let Ok(rxf) = tokio::time::timeout(Duration::from_millis(2), ep.recv_frame()).await {
            match rxf {
                Some(f) => dev.rx.push_back(f.to_vec()),
                None => break,
            }
        }
    }

    let dns_len = u16::from_be_bytes([resp[0], resp[1]]) as usize;
    assert_eq!(parse_a_answers(&resp[2..2 + dns_len]), vec![DEFAULT_BRIDGE_HOST_ALIAS]);

    att.detach().await;
    mgr.shutdown_all().await;
}

#[test]
fn tap_vhost_validation_attachment_qemu_args_and_capability_diagnostics() {
    use oskit_net::{
        DEFAULT_TAP_QUEUES, TapError, TapVhostAvailability, TapVhostConfig,
        build_tap_vhost_attachment, ensure_tap_vhost_available, prepare_tap_vhost,
        validate_tap_ifname,
    };

    let mac = [0x52, 0x55, 0x0a, 0x58, 0x00, 0x77];

    // Interface name validation boundaries.
    assert!(validate_tap_ifname("osktap0").is_ok());
    assert!(validate_tap_ifname("osktap%d").is_ok());
    assert!(validate_tap_ifname("tap_12345678901").is_ok()); // 15 chars
    assert!(matches!(
        validate_tap_ifname(""),
        Err(TapError::InvalidConfig(_))
    ));
    assert!(matches!(
        validate_tap_ifname("tap_123456789012"), // 16 chars > IFNAMSIZ - 1
        Err(TapError::InvalidConfig(_))
    ));
    assert!(matches!(
        validate_tap_ifname("../eth0"),
        Err(TapError::InvalidConfig(_))
    ));

    // Concrete attachment rejects unresolved `%d` template and invalid MTU / 0 queues.
    assert!(matches!(
        build_tap_vhost_attachment("osktap%d", mac, DEFAULT_MTU, DEFAULT_TAP_QUEUES),
        Err(TapError::InvalidConfig(_))
    ));
    assert!(matches!(
        build_tap_vhost_attachment("osktap0", mac, 40, DEFAULT_TAP_QUEUES),
        Err(TapError::InvalidConfig(_))
    ));
    assert!(matches!(
        build_tap_vhost_attachment("osktap0", mac, DEFAULT_MTU, 0),
        Err(TapError::InvalidConfig(_))
    ));

    // Valid TapVhost attachment produces multiqueue vhost=on QEMU CLI arguments.
    let att = build_tap_vhost_attachment("osktap0", mac, DEFAULT_MTU, 4).unwrap();
    assert_eq!(att.mac(), mac);
    assert_eq!(att.mtu(), DEFAULT_MTU);
    let args = att.qemu_args("net0");
    assert_eq!(
        args,
        vec![
            "-netdev",
            "tap,id=net0,ifname=osktap0,script=no,downscript=no,vhost=on,queues=4",
            "-device",
            "virtio-net-pci,netdev=net0,mac=52:55:0a:58:00:77,mq=on,vectors=10,rx_queue_size=1024,tx_queue_size=1024,host_mtu=9000,mrg_rxbuf=on",
        ]
    );

    // Diagnostic reporting on synthetic availability permutations.
    let full = TapVhostAvailability {
        tun_available: true,
        vhost_net_available: true,
        has_net_admin: true,
    };
    assert!(full.is_supported());
    assert!(full.missing_prerequisites().is_empty());

    let no_cap = TapVhostAvailability {
        tun_available: true,
        vhost_net_available: false,
        has_net_admin: false,
    };
    assert!(!no_cap.is_supported());
    assert_eq!(
        no_cap.missing_prerequisites(),
        vec![
            "/dev/vhost-net rw access".to_string(),
            "CAP_NET_ADMIN".to_string()
        ]
    );
    let diag = no_cap.diagnostic_message();
    #[cfg(target_os = "linux")]
    {
        assert!(diag.contains("CAP_NET_ADMIN"));
        assert!(diag.contains("/dev/vhost-net"));
        assert!(matches!(
            no_cap.ensure_supported(),
            Err(TapError::PermissionDenied { .. })
        ));
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert!(diag.contains("only supported on Linux"));
        assert!(matches!(
            no_cap.ensure_supported(),
            Err(TapError::UnsupportedPlatform { .. })
        ));
    }

    // Real host probe & prepare_tap_vhost verification.
    let host_avail = detect_tap_vhost();
    let mut cfg = TapVhostConfig::new(mac);
    cfg.ifname = Some(format!("oskt{}", std::process::id() % 10_000));
    cfg.host_ipv4 = Some((Ipv4Addr::new(10, 199, 0, 1), 24));

    #[cfg(not(target_os = "linux"))]
    {
        assert!(!host_avail.is_supported());
        assert!(matches!(
            ensure_tap_vhost_available(),
            Err(TapError::UnsupportedPlatform { .. })
        ));
        assert!(matches!(
            prepare_tap_vhost(&cfg),
            Err(TapError::UnsupportedPlatform { .. })
        ));
    }

    #[cfg(target_os = "linux")]
    {
        if host_avail.is_supported() {
            ensure_tap_vhost_available().expect("host supports tap-vhost");
            let handle = prepare_tap_vhost(&cfg).expect("provision persistent TAP");
            assert!(handle.ifname().starts_with("oskt"));
            assert_eq!(handle.attachment().mtu(), DEFAULT_MTU);
            assert!(
                std::path::Path::new("/sys/class/net")
                    .join(handle.ifname())
                    .exists(),
                "TAP interface should appear in /sys/class/net"
            );
            let created_ifname = handle.ifname().to_string();
            handle.teardown().expect("teardown persistent TAP");
            assert!(
                !std::path::Path::new("/sys/class/net")
                    .join(&created_ifname)
                    .exists(),
                "TAP interface should be removed after teardown"
            );
        } else {
            let err = prepare_tap_vhost(&cfg).expect_err("unprivileged host must report diagnostic error");
            assert!(
                matches!(
                    err,
                    TapError::PermissionDenied { .. } | TapError::DeviceUnavailable { .. }
                ),
                "unexpected error variant: {err:?}"
            );
        }
    }
}

#[tokio::test]
async fn internal_network_blocks_gateway_and_host_alias_tcp_bypass() {
    // Bind a host loopback TCP listener to prove an --internal guest cannot reach 127.0.0.1
    // via either gateway_ip or host_alias_ip.
    let host_srv = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let host_port = host_srv.local_addr().unwrap().port();

    let mgr = NetworkManager::new().unwrap();
    let mut iso_cfg = NetworkConfig::new("iso-hardened");
    iso_cfg.internal = true;
    let iso = mgr.create_network(iso_cfg).unwrap();

    let vm = iso
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-iso-sec".into(),
            name: "iso-sec".into(),
            mac: [0x52, 0x55, 0x0a, 0x59, 0x01, 0x10],
            ip: None,
            aliases: vec![],
        })
        .unwrap();
    let mut ep = vm.connect_memory().unwrap();

    for (idx, target_ip) in [iso.gateway_ip(), iso.host_alias_ip()].into_iter().enumerate() {
        let mut syn = [0u8; 20];
        let src_port = 42000u16 + idx as u16;
        syn[0..2].copy_from_slice(&src_port.to_be_bytes());
        syn[2..4].copy_from_slice(&host_port.to_be_bytes());
        syn[4..8].copy_from_slice(&200u32.to_be_bytes());
        syn[12] = 0x50;
        syn[13] = 0x02; // SYN
        let syn_frame = build_eth_ipv4(
            GATEWAY_MAC,
            vm.mac(),
            vm.ip().octets(),
            target_ip.octets(),
            IPPROTO_TCP,
            &syn,
        );
        ep.send_frame(syn_frame).await;
        let rst = ep
            .recv_frame_timeout(Duration::from_secs(1))
            .await
            .expect("expected immediate TCP RST+ACK on --internal bypass attempt");
        assert_eq!(rst[14 + 9], IPPROTO_TCP);
        assert_eq!(rst[14 + 20 + 13], 0x14, "expected RST|ACK for {target_ip}");
    }

    // Internal DNS on gateway:53 still resolves same-network peers.
    let q = build_dns_query(0x2222, "iso-sec", QTYPE_A);
    ep.send_frame(build_udp_frame(
        GATEWAY_MAC,
        vm.mac(),
        vm.ip().octets(),
        53100,
        iso.gateway_ip().octets(),
        53,
        &q,
    ))
    .await;
    let dns_resp = ep.recv_frame_timeout(Duration::from_secs(1)).await.unwrap();
    let (_, _, _, _, dns_udp) = extract_udp_payload(&dns_resp).unwrap();
    assert_eq!(parse_a_answers(dns_udp), vec![vm.ip()]);

    // Confirm host listener never received any connection.
    assert!(
        tokio::time::timeout(Duration::from_millis(50), host_srv.accept())
            .await
            .is_err()
    );

    vm.detach().await;
    mgr.shutdown_all().await;
}

#[tokio::test]
async fn slow_vm_queue_tail_drops_without_head_of_line_deadlock() {
    let mgr = NetworkManager::new().unwrap();
    let net = mgr.create_network(NetworkConfig::new("no-deadlock")).unwrap();

    // Slow VM never drains its RX channel.
    let slow_vm = net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-slow".into(),
            name: "slow".into(),
            mac: [0x52, 0x55, 0x0a, 0x59, 0x02, 0x01],
            ip: None,
            aliases: vec![],
        })
        .unwrap();
    let _slow_ep = slow_vm.connect_memory().unwrap();

    let fast_vm = net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-fast".into(),
            name: "fast".into(),
            mac: [0x52, 0x55, 0x0a, 0x59, 0x02, 0x02],
            ip: None,
            aliases: vec![],
        })
        .unwrap();
    let mut fast_ep = fast_vm.connect_memory().unwrap();

    // Flood 1500 unicast frames (> 1024 channel capacity) to slow_vm: must complete rapidly without blocking.
    let payload = vec![0x42u8; 64];
    let frame = build_eth_ipv4(
        slow_vm.mac(),
        fast_vm.mac(),
        fast_vm.ip().octets(),
        slow_vm.ip().octets(),
        IPPROTO_UDP,
        &payload,
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        for _ in 0..1500 {
            fast_ep.send_frame(frame.clone()).await;
        }
    })
    .await
    .expect("unicast flood to slow VM must never deadlock");

    assert!(
        net.dropped_frames() > 0,
        "dropped_frames counter should reflect tail-dropped frames on full queue"
    );

    // Fast VM can still talk to the gateway immediately (zero HOL blocking).
    fast_ep
        .send_frame(build_arp_request(
            fast_vm.mac(),
            fast_vm.ip(),
            net.gateway_ip(),
        ))
        .await;
    let reply = fast_ep
        .recv_frame_timeout(Duration::from_secs(1))
        .await
        .expect("gateway must remain responsive while peer VM is stalled");
    assert_eq!(eth_type_and_offset(&reply), Some((ETH_P_ARP, 14)));

    slow_vm.detach().await;
    fast_vm.detach().await;
    mgr.shutdown_all().await;
}

#[tokio::test]
async fn oversized_frame_and_huge_dns_reply_do_not_disconnect_qemu_stream() {
    // Mock upstream DNS server that sets TC=1 on UDP and returns a huge (> 17 KiB) reply over TCP.
    let udp_up = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let up_port = udp_up.local_addr().unwrap().port();
    let tcp_up = TcpListener::bind((Ipv4Addr::LOCALHOST, up_port)).await.unwrap();
    let up_addr = udp_up.local_addr().unwrap();

    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, from)) = udp_up.recv_from(&mut buf).await else { break };
            let q = parse_question(&buf[..n]).unwrap();
            let mut tc_reply = buf[..q.end].to_vec();
            tc_reply[2] |= 0x82; // QR=1, TC=1
            tc_reply[3] = 0x80; // RA=1, NOERROR
            tc_reply[6..12].fill(0);
            let _ = udp_up.send_to(&tc_reply, from).await;
        }
    });
    let tcp_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tcp_up.accept().await else { break };
            tokio::spawn(async move {
                let mut lbuf = [0u8; 2];
                if s.read_exact(&mut lbuf).await.is_err() {
                    return;
                }
                let qlen = u16::from_be_bytes(lbuf) as usize;
                let mut qbuf = vec![0u8; qlen];
                if s.read_exact(&mut qbuf).await.is_err() {
                    return;
                }
                let q = parse_question(&qbuf).unwrap();
                // Build a 18,000-byte TCP DNS response (> MAX_FRAME_LEN = 16,384).
                let mut big = qbuf[..q.end].to_vec();
                big[2] = 0x81; // QR=1, RD=1
                big[3] = 0x80; // RA=1, NOERROR
                big[6..8].copy_from_slice(&1u16.to_be_bytes());
                big.resize(18_000, 0x33);
                let _ = s.write_all(&(big.len() as u16).to_be_bytes()).await;
                let _ = s.write_all(&big).await;
                let _ = s.flush().await;
            });
        }
    });

    let mgr = NetworkManager::new().unwrap();
    let mut cfg = NetworkConfig::new("big-dns");
    cfg.upstream_dns = Some(vec![up_addr]);
    let net = mgr.create_network(cfg).unwrap();

    let att = net
        .attach_vm(VmEndpointConfig {
            vm_id: "测试容器非ASCII-ID-123456".into(),
            name: "stream-vm".into(),
            mac: [0x52, 0x55, 0x0a, 0x59, 0x03, 0x01],
            ip: None,
            aliases: vec![],
        })
        .unwrap();

    let (backend, handle) = att.serve_tcp_stream(0).await.unwrap();
    let addr = match backend {
        NetBackendAttachment::StreamTcp { addr, .. } => addr,
        other => panic!("expected StreamTcp, got {other:?}"),
    };
    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();

    // 1. Send UDP DNS query triggering the 18 KiB upstream TCP fallback -> must return TC=1 UDP reply, NOT disconnect!
    let q = build_dns_query(0xabcd, "huge.example.test", QTYPE_A);
    let dns_frame = build_udp_frame(
        GATEWAY_MAC,
        att.mac(),
        att.ip().octets(),
        53444,
        net.gateway_ip().octets(),
        53,
        &q,
    );
    write_frame(&mut client, &dns_frame).await.unwrap();
    let dns_reply_frame = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut client))
        .await
        .unwrap()
        .unwrap()
        .expect("truncated DNS reply over intact QEMU stream");
    assert!(dns_reply_frame.len() <= oskit_net::MAX_FRAME_LEN);
    let (_, _, _, _, dns_udp) = extract_udp_payload(&dns_reply_frame).unwrap();
    assert_ne!(dns_udp[2] & 0x02, 0, "oversized DNS reply must set TC=1");

    // 2. Also inject an oversized frame directly through dispatch_from_port; verify stream stays healthy.
    let oversized = vec![0xffu8; oskit_net::MAX_FRAME_LEN + 500];
    att.send_frame(oversized).await;
    assert!(net.dropped_frames() >= 1);

    // 3. Verify QEMU stream connection is still completely alive via ARP roundtrip!
    write_frame(
        &mut client,
        &build_arp_request(att.mac(), att.ip(), net.gateway_ip()),
    )
    .await
    .unwrap();
    let arp_reply = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut client))
        .await
        .unwrap()
        .unwrap()
        .expect("ARP reply proving QEMU stream did not disconnect");
    assert_eq!(eth_type_and_offset(&arp_reply), Some((ETH_P_ARP, 14)));

    udp_task.abort();
    tcp_task.abort();
    handle.shutdown().await;
    att.detach().await;
    mgr.shutdown_all().await;
}

#[tokio::test]
async fn remove_port_forward_interrupts_active_tcp_connection() {
    let mgr = NetworkManager::new().unwrap();
    let net = mgr.default_network();
    let guest_ip = Ipv4Addr::new(10, 88, 0, 77);
    let guest_mac = mac_for_ip(guest_ip);
    let att = net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-pf-abort".into(),
            name: "pf-abort".into(),
            mac: guest_mac,
            ip: Some(guest_ip),
            aliases: vec![],
        })
        .unwrap();
    let mut ep = att.connect_memory().unwrap();

    let bound = att
        .add_port_forward(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, 8081, Protocol::Tcp)
        .await
        .unwrap();
    let host_addr = bound.actual_host_addr;

    // Connect host client and keep socket open waiting for data.
    let mut client = tokio::net::TcpStream::connect(host_addr).await.unwrap();
    client.write_all(b"ping").await.unwrap();

    // Drive guest smoltcp until handshake completes and receives "ping".
    let (mut dev, mut iface) =
        build_guest_iface(guest_mac, guest_ip, 16, net.gateway_ip(), DEFAULT_MTU);
    let mut sockets = SocketSet::new(vec![]);
    let mut srv = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
    );
    srv.listen(8081).unwrap();
    let srv_h = sockets.add(srv);

    let start = Instant::now();
    let mut got = Vec::new();
    while got.len() < 4 {
        assert!(start.elapsed() < Duration::from_secs(3), "handshake timed out");
        let now = SmolInstant::from_micros(start.elapsed().as_micros() as i64);
        iface.poll(now, &mut dev, &mut sockets);
        {
            let s = sockets.get_mut::<tcp::Socket>(srv_h);
            while s.can_recv() {
                let _ = s.recv(|buf| {
                    got.extend_from_slice(buf);
                    (buf.len(), ())
                });
            }
        }
        iface.poll(now, &mut dev, &mut sockets);
        while let Some(txf) = dev.tx.pop_front() {
            ep.send_frame(Bytes::from(txf)).await;
        }
        while let Ok(Some(f)) = tokio::time::timeout(Duration::from_millis(5), ep.recv_frame()).await
        {
            dev.rx.push_back(f.to_vec());
        }
    }
    assert_eq!(got, b"ping");

    // Now remove the port forward -> active host TCP connection MUST be interrupted promptly!
    assert!(net.remove_port_forward(bound.id).await.is_some());
    let mut buf = [0u8; 32];
    let read_res = tokio::time::timeout(Duration::from_secs(1), client.read(&mut buf))
        .await
        .expect("removing port forward must interrupt active TCP connection");
    assert!(
        matches!(read_res, Ok(0) | Err(_)),
        "expected EOF or reset after port forward removal, got {read_res:?}"
    );

    att.detach().await;
    mgr.shutdown_all().await;
}

#[cfg(unix)]
#[tokio::test]
async fn stream_handle_drop_removes_unix_socket_and_vnet_drop_cleans_resources() {
    let dir = test_tmp_dir("drop-cleanup");
    let sock_path = dir.join("drop-test.sock");

    let mgr = NetworkManager::new().unwrap();
    let net = mgr.create_network(NetworkConfig::new("ephemeral-net")).unwrap();
    let att = net
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-drop".into(),
            name: "drop-vm".into(),
            mac: [0x52, 0x55, 0x0a, 0x59, 0x04, 0x01],
            ip: None,
            aliases: vec![],
        })
        .unwrap();

    let (_backend, handle) = att.serve_unix_stream(&sock_path).unwrap();
    assert!(sock_path.exists(), "unix socket should exist while serving");

    // Dropping StreamServerHandle without .shutdown().await must clean up the socket file.
    drop(handle);
    assert!(
        !sock_path.exists(),
        "unix socket file should be removed when StreamServerHandle is dropped"
    );

    let bound = att
        .add_port_forward(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, 8082, Protocol::Tcp)
        .await
        .unwrap();
    let bound_addr = bound.actual_host_addr;
    let net_id = net.id().to_string();
    let dns_reg = mgr.dns_registry().clone();
    assert_eq!(dns_reg.lookup(&net_id, "drop-vm"), Some(att.ip()));

    // Drop the network without calling shutdown() -> Drop must clean DNS and stop port forwards.
    att.detach().await;
    drop(net);
    mgr.remove_network("ephemeral-net").await.unwrap();
    assert_eq!(dns_reg.lookup(&net_id, "drop-vm"), None);
    assert!(
        TcpListener::bind(bound_addr).await.is_ok(),
        "port forward listener must be released"
    );

    // Also verify raw Drop of VirtualNetwork (without calling shutdown_all) releases port forwards & DNS.
    let mgr2 = NetworkManager::new().unwrap();
    let net2 = mgr2.create_network(NetworkConfig::new("raw-drop-net")).unwrap();
    let att2 = net2
        .attach_vm(VmEndpointConfig {
            vm_id: "vm-raw-drop".into(),
            name: "raw-drop-vm".into(),
            mac: [0x52, 0x55, 0x0a, 0x59, 0x04, 0x02],
            ip: None,
            aliases: vec![],
        })
        .unwrap();
    let bound2 = att2
        .add_port_forward(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, 8083, Protocol::Tcp)
        .await
        .unwrap();
    let bound_addr2 = bound2.actual_host_addr;
    let net2_id = net2.id().to_string();
    let dns_reg2 = mgr2.dns_registry().clone();
    assert_eq!(dns_reg2.lookup(&net2_id, "raw-drop-vm"), Some(att2.ip()));
    drop(att2);
    drop(net2);
    drop(mgr2);
    // Allow aborted listener task a brief tick to release the OS socket.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(dns_reg2.lookup(&net2_id, "raw-drop-vm"), None);
    assert!(
        TcpListener::bind(bound_addr2).await.is_ok(),
        "VirtualNetwork::Drop must stop port forward listeners and release host port"
    );

    mgr.shutdown_all().await;
    let _ = std::fs::remove_dir_all(&dir);
}
