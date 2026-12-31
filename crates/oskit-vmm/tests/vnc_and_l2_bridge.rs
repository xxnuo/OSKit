use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use oskit_net::{
    BROADCAST_MAC, DHCP_OFFER, ETH_P_ARP, ETH_P_IPV4, GATEWAY_MAC, IPPROTO_UDP, NetworkManager,
    VmEndpointConfig, build_dhcp_request_frame, eth_type_and_offset,
};
use oskit_vmm::{
    AccelPlan, Arch, BootConfig, GuestPlatform, HostPlatform, MemoryBackendMode,
    QemuCommandBuilder, QemuRuntimePaths, QmpClient, QmpEndpoint, VncConfig,
};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::process::Command;

fn test_tmp_dir(name: &str) -> PathBuf {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.tmp/test-vmm-cli")
        .join(name)
        .join(format!("{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create .tmp/test-vmm-cli dir");
    base
}

fn build_arp_request(src_mac: [u8; 6], src_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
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
    f.extend_from_slice(&src_ip);
    f.extend_from_slice(&[0u8; 6]);
    f.extend_from_slice(&target_ip);
    f
}

fn parse_dhcp_msg_type_and_yiaddr(frame: &[u8]) -> Option<(u8, [u8; 4])> {
    let (et, l3) = eth_type_and_offset(frame)?;
    if et != ETH_P_IPV4 || frame.len() < l3 + 20 {
        return None;
    }
    let ihl = ((frame[l3] & 0x0f) as usize) * 4;
    let total = u16::from_be_bytes([frame[l3 + 2], frame[l3 + 3]]) as usize;
    if frame[l3 + 9] != IPPROTO_UDP || l3 + total > frame.len() {
        return None;
    }
    let udp = &frame[l3 + ihl..l3 + total];
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    if dst_port != 68 || udp.len() < 8 + 240 {
        return None;
    }
    let bootp = &udp[8..];
    if bootp[0] != 2 || &bootp[236..240] != &[99, 130, 83, 99] {
        return None;
    }
    let yiaddr = [bootp[16], bootp[17], bootp[18], bootp[19]];
    let mut i = 240;
    while i < bootp.len() {
        let opt = bootp[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        if i + 2 > bootp.len() {
            break;
        }
        let len = bootp[i + 1] as usize;
        if i + 2 + len > bootp.len() {
            break;
        }
        if opt == 53 && len == 1 {
            return Some((bootp[i + 2], yiaddr));
        }
        i += 2 + len;
    }
    None
}

#[tokio::test]
async fn real_oskit_qemu_vnc_rfb_handshake() {
    let runtime = QemuRuntimePaths::discover();
    let Ok(qemu_bin) = runtime.binary_for(Arch::Amd64) else {
        panic!("expected oskit-qemu-x86_64 or qemu-system-x86_64 to be discoverable");
    };
    let dir = test_tmp_dir("vnc-rfb");
    let qmp_sock = dir.join("qmp.sock");
    let vnc_cfg = VncConfig::AutoTcp {
        host: "127.0.0.1".to_string(),
    }
    .resolve()
    .expect("allocate free VNC port");
    let (host, port) = match &vnc_cfg {
        VncConfig::Tcp { host, port } => (host.clone(), *port),
        other => panic!("expected Tcp, got {other:?}"),
    };

    let plan = AccelPlan::resolve(HostPlatform::LinuxAmd64, GuestPlatform::LinuxAmd64).unwrap();
    let args = QemuCommandBuilder::new(plan, 1, 128)
        .memory_mode(MemoryBackendMode::ColdRam)
        .boot(BootConfig::None)
        .qmp(QmpEndpoint::Unix(qmp_sock.clone()))
        .share_dir(runtime.share_dir.clone())
        .start_paused(true)
        .vnc(Some(vnc_cfg))
        .build()
        .expect("build qemu args with VNC");

    let mut child = Command::new(&qemu_bin.path)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oskit-qemu-x86_64 with -vnc");

    let addr = format!("{host}:{port}");
    async {
        let mut last_err = None;
        for _ in 0..80 {
            if let Ok(Some(status)) = child.try_wait() {
                let mut err_buf = String::new();
                if let Some(mut se) = child.stderr.take() {
                    let _ = se.read_to_string(&mut err_buf).await;
                }
                panic!("QEMU exited early with {status}: {err_buf}");
            }
            match TcpStream::connect(&addr).await {
                Ok(mut stream) => {
                    let mut banner = [0u8; 12];
                    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut banner))
                        .await
                        .expect("RFB banner read timed out")
                        .expect("RFB banner read failed");
                    assert_eq!(&banner, b"RFB 003.008\n");
                    return;
                }
                Err(e) => {
                    last_err = Some(e);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
        panic!("failed connecting to VNC TCP {addr}: {last_err:?}");
    }
    .await;

    if let Ok(qmp) = QmpClient::connect_unix(&qmp_sock, Duration::from_secs(5)).await {
        let _ = qmp.quit().await;
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn dgram_to_stream_l2_bridge_dhcp_and_arp_with_oskit_net() {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::net::UnixDatagram;

    use oskit_vmm::spawn_dgram_to_stream_l2_bridge;

    let dir = test_tmp_dir("l2-bridge");
    let net_mgr = NetworkManager::new().expect("create NetworkManager");
    let bridge_net = net_mgr.default_network();
    let guest_mac = [0x02, 0x4f, 0x53, 0x00, 0x00, 0x77];
    let att = bridge_net
        .attach_vm(VmEndpointConfig {
            vm_id: "vz-mac-test".to_string(),
            name: "vz-mac".to_string(),
            mac: guest_mac,
            ip: None,
            aliases: vec!["vz-mac".to_string()],
        })
        .expect("attach VM to bridge");
    let expected_ip = att.ip();
    let gw_ip = att.gateway_ip();

    let sock_path = dir.join("net0.sock");
    let (backend, server_handle) = att.serve_unix_stream(&sock_path).expect("serve unix stream");

    let mut fds = [0 as libc::c_int; 2];
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) },
        0
    );
    let guest_sock = unsafe { UnixDatagram::from_raw_fd(fds[0]) };
    guest_sock
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set read timeout");
    let host_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    let bridge_task =
        spawn_dgram_to_stream_l2_bridge(host_fd, &backend).expect("spawn L2 bridge");

    // 1. Send ARP Request for gateway IP via SOCK_DGRAM and verify ARP Reply.
    let arp_req = build_arp_request(guest_mac, expected_ip.octets(), gw_ip.octets());
    guest_sock.send(&arp_req).expect("send ARP request");

    let arp_reply = tokio::task::spawn_blocking(move || {
        let mut buf = vec![0u8; 9216];
        let n = guest_sock.recv(&mut buf).expect("recv ARP reply");
        buf.truncate(n);
        (guest_sock, buf)
    })
    .await
    .expect("join ARP recv");
    let (guest_sock, arp_frame) = arp_reply;
    let (et, l3) = eth_type_and_offset(&arp_frame).expect("valid eth frame");
    assert_eq!(et, ETH_P_ARP);
    assert_eq!(u16::from_be_bytes([arp_frame[l3 + 6], arp_frame[l3 + 7]]), 2);
    assert_eq!(&arp_frame[l3 + 8..l3 + 14], &GATEWAY_MAC);
    assert_eq!(&arp_frame[l3 + 14..l3 + 18], &gw_ip.octets());

    // 2. Send DHCP Discover via SOCK_DGRAM and verify DHCP Offer.
    let dhcp_discover = build_dhcp_request_frame(guest_mac, 0x1234_5678u32.to_be_bytes(), 1, None, true);
    guest_sock.send(&dhcp_discover).expect("send DHCP discover");

    let dhcp_frame = tokio::task::spawn_blocking(move || {
        let mut buf = vec![0u8; 9216];
        let n = guest_sock.recv(&mut buf).expect("recv DHCP offer");
        buf.truncate(n);
        buf
    })
    .await
    .expect("join DHCP recv");
    let (msg_type, yiaddr) =
        parse_dhcp_msg_type_and_yiaddr(&dhcp_frame).expect("expected DHCP Offer frame");
    assert_eq!(msg_type, DHCP_OFFER);
    assert_eq!(yiaddr, expected_ip.octets());

    bridge_task.abort();
    server_handle.shutdown().await;
    net_mgr.shutdown_all().await;
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
#[tokio::test]
async fn apple_vz_ipsw_stubs_match_cross_platform_signature() {
    use oskit_vmm::{AppleVzInstallConfig, AppleVzMacDriver};
    assert!(!AppleVzMacDriver::is_supported());
    assert!(AppleVzMacDriver::fetch_latest_ipsw_url().await.is_err());
    let cfg = AppleVzInstallConfig::new("/nonexistent/restore.ipsw", "/nonexistent/out");
    assert!(AppleVzMacDriver::install_macos_from_ipsw(cfg).await.is_err());
}
