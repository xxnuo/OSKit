//! Ultra-fast (`< 1 ms`) DHCPv4 server responding with guest IP, gateway,
//! embedded DNS (`gateway:53`), optional hostname, and Option 26 (`MTU 9000`).

use std::net::Ipv4Addr;

use crate::wire::{build_udp_frame, eth_src_mac, eth_type_and_offset, BROADCAST_MAC, ETH_P_IPV4, IPPROTO_UDP};

/// Standard DHCPv4 magic cookie (`99.130.83.99`).
pub const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

/// DHCPv4 server port.
pub const DHCP_SERVER_PORT: u16 = 67;
/// DHCPv4 client port.
pub const DHCP_CLIENT_PORT: u16 = 68;
/// Default DHCP lease duration in seconds (24 hours).
pub const DEFAULT_LEASE_SECS: u32 = 86_400;

/// DHCPv4 message types (Option 53).
pub const DHCP_DISCOVER: u8 = 1;
pub const DHCP_OFFER: u8 = 2;
pub const DHCP_REQUEST: u8 = 3;
pub const DHCP_DECLINE: u8 = 4;
pub const DHCP_ACK: u8 = 5;
pub const DHCP_NAK: u8 = 6;
pub const DHCP_RELEASE: u8 = 7;
pub const DHCP_INFORM: u8 = 8;

/// Static lease parameters bound to a VM's MAC address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpLease {
    pub ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub broadcast: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub server_id: Ipv4Addr,
    pub dns_servers: Vec<Ipv4Addr>,
    pub hostname: Option<String>,
    pub mtu: u16,
    pub lease_time_secs: u32,
}

impl DhcpLease {
    /// Creates a lease with standard gateway DNS and default 24-hour lease time.
    pub fn new(
        ip: Ipv4Addr,
        subnet_mask: Ipv4Addr,
        broadcast: Ipv4Addr,
        gateway: Ipv4Addr,
        hostname: Option<String>,
        mtu: u16,
    ) -> Self {
        Self {
            ip,
            subnet_mask,
            broadcast,
            gateway,
            server_id: gateway,
            dns_servers: vec![gateway],
            hostname,
            mtu,
            lease_time_secs: DEFAULT_LEASE_SECS,
        }
    }
}

/// Parsed subset of a DHCPv4 request packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpPacket {
    pub msg_type: u8,
    pub xid: [u8; 4],
    pub flags: [u8; 2],
    pub ciaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub requested_ip: Option<Ipv4Addr>,
}

/// Parses a DHCPv4 BOOTREQUEST payload (starting after the UDP header).
pub fn parse_dhcp_request(dhcp: &[u8]) -> Option<DhcpPacket> {
    if dhcp.len() < 240 || dhcp[0] != 1 {
        return None;
    }
    if dhcp[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }
    let xid: [u8; 4] = dhcp[4..8].try_into().ok()?;
    let flags: [u8; 2] = dhcp[10..12].try_into().ok()?;
    let ciaddr = Ipv4Addr::new(dhcp[12], dhcp[13], dhcp[14], dhcp[15]);
    let chaddr: [u8; 6] = dhcp[28..34].try_into().ok()?;

    let mut msg_type = 0u8;
    let mut requested_ip = None;
    let mut i = 240;
    while i < dhcp.len() {
        let opt = dhcp[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= dhcp.len() {
            break;
        }
        let len = dhcp[i + 1] as usize;
        if i + 2 + len > dhcp.len() {
            break;
        }
        match opt {
            53 if len >= 1 => msg_type = dhcp[i + 2],
            50 if len == 4 => {
                requested_ip = Some(Ipv4Addr::new(
                    dhcp[i + 2],
                    dhcp[i + 3],
                    dhcp[i + 4],
                    dhcp[i + 5],
                ));
            }
            _ => {}
        }
        i += 2 + len;
    }

    if msg_type == 0 {
        return None;
    }

    Some(DhcpPacket {
        msg_type,
        xid,
        flags,
        ciaddr,
        chaddr,
        requested_ip,
    })
}

/// Encodes a DHCPv4 BOOTREPLY payload (`OFFER`, `ACK`, or `NAK`) including Option 26 (MTU).
pub fn build_dhcp_reply(req: &DhcpPacket, reply_type: u8, lease: &DhcpLease) -> Vec<u8> {
    let mut resp = vec![0u8; 240];
    resp[0] = 2; // BOOTREPLY
    resp[1] = 1; // Ethernet
    resp[2] = 6; // HLEN
    resp[4..8].copy_from_slice(&req.xid);
    resp[10..12].copy_from_slice(&req.flags);
    if reply_type != DHCP_NAK {
        if req.msg_type == DHCP_INFORM {
            resp[12..16].copy_from_slice(&req.ciaddr.octets());
        } else {
            resp[16..20].copy_from_slice(&lease.ip.octets()); // yiaddr
        }
        resp[20..24].copy_from_slice(&lease.server_id.octets()); // siaddr
    }
    resp[28..34].copy_from_slice(&req.chaddr);
    resp[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    // Option 53: DHCP Message Type
    resp.extend_from_slice(&[53, 1, reply_type]);
    // Option 54: Server Identifier
    resp.extend_from_slice(&[54, 4]);
    resp.extend_from_slice(&lease.server_id.octets());

    if reply_type != DHCP_NAK {
        if req.msg_type != DHCP_INFORM {
            // Option 51: IP Address Lease Time
            resp.extend_from_slice(&[51, 4]);
            resp.extend_from_slice(&lease.lease_time_secs.to_be_bytes());
        }
        // Option 1: Subnet Mask
        resp.extend_from_slice(&[1, 4]);
        resp.extend_from_slice(&lease.subnet_mask.octets());
        // Option 28: Broadcast Address
        resp.extend_from_slice(&[28, 4]);
        resp.extend_from_slice(&lease.broadcast.octets());
        // Option 3: Router (default gateway)
        resp.extend_from_slice(&[3, 4]);
        resp.extend_from_slice(&lease.gateway.octets());
        // Option 6: Domain Name Server
        if !lease.dns_servers.is_empty() {
            let count = lease.dns_servers.len().min(4);
            resp.extend_from_slice(&[6, (count * 4) as u8]);
            for dns in lease.dns_servers.iter().take(count) {
                resp.extend_from_slice(&dns.octets());
            }
        }
        // Option 12: Hostname
        if let Some(ref hostname) = lease.hostname {
            let bytes = hostname.as_bytes();
            let len = bytes.len().min(255);
            if len > 0 {
                resp.extend_from_slice(&[12, len as u8]);
                resp.extend_from_slice(&bytes[..len]);
            }
        }
        // Option 26: Interface MTU (e.g. 9000 for jumbo frames)
        resp.extend_from_slice(&[26, 2]);
        resp.extend_from_slice(&lease.mtu.to_be_bytes());
    }

    // Option 255: End
    resp.push(255);
    if resp.len() < 300 {
        resp.resize(300, 0);
    }
    resp
}

/// Processes a raw DHCPv4 UDP payload and returns the Ethernet reply frame if applicable.
pub fn handle_dhcp_payload(
    dhcp_payload: &[u8],
    guest_mac: [u8; 6],
    gw_mac: [u8; 6],
    lease: &DhcpLease,
) -> Option<Vec<u8>> {
    let req = parse_dhcp_request(dhcp_payload)?;
    let reply_type = match req.msg_type {
        DHCP_DISCOVER => DHCP_OFFER,
        DHCP_REQUEST => {
            if let Some(req_ip) = req.requested_ip {
                if req_ip != lease.ip {
                    DHCP_NAK
                } else {
                    DHCP_ACK
                }
            } else {
                DHCP_ACK
            }
        }
        DHCP_INFORM => DHCP_ACK,
        _ => return None,
    };

    let payload = build_dhcp_reply(&req, reply_type, lease);
    let broadcast_flag = (req.flags[0] & 0x80) != 0;
    let ciaddr_zero = req.ciaddr == Ipv4Addr::UNSPECIFIED;
    // RFC 2131: broadcast OFFER, NAK, or requests from unconfigured clients so
    // raw/AF_INET sockets bound to 0.0.0.0:68 always receive the reply.
    let use_broadcast =
        broadcast_flag || ciaddr_zero || reply_type == DHCP_OFFER || reply_type == DHCP_NAK;
    let dst_mac = if use_broadcast { BROADCAST_MAC } else { guest_mac };
    let dst_ip = if use_broadcast {
        Ipv4Addr::BROADCAST.octets()
    } else {
        lease.ip.octets()
    };
    Some(build_udp_frame(
        dst_mac,
        gw_mac,
        lease.server_id.octets(),
        DHCP_SERVER_PORT,
        dst_ip,
        DHCP_CLIENT_PORT,
        &payload,
    ))
}

/// Extracts `(dhcp_payload, guest_mac)` if `frame` is a DHCPv4 UDP packet (`*:68 -> *:67`).
pub fn extract_dhcp_from_frame(frame: &[u8]) -> Option<(&[u8], [u8; 6])> {
    let guest_mac = eth_src_mac(frame)?;
    let (et, l3) = eth_type_and_offset(frame)?;
    if et != ETH_P_IPV4 || frame.len() < l3 + 20 {
        return None;
    }
    let ihl = ((frame[l3] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([frame[l3 + 2], frame[l3 + 3]]) as usize;
    if ihl < 20 || total_len < ihl + 8 || l3 + total_len > frame.len() {
        return None;
    }
    if frame[l3 + 9] != IPPROTO_UDP {
        return None;
    }
    let udp = &frame[l3 + ihl..l3 + total_len];
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    if dst_port != DHCP_SERVER_PORT {
        return None;
    }
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < 8 || udp_len > udp.len() {
        return None;
    }
    Some((&udp[8..udp_len], guest_mac))
}

/// Builds a client DHCPv4 UDP frame for testing or loopback probes.
pub fn build_dhcp_request_frame(
    src_mac: [u8; 6],
    xid: [u8; 4],
    msg_type: u8,
    requested_ip: Option<Ipv4Addr>,
    broadcast_flag: bool,
) -> Vec<u8> {
    let mut bootp = vec![0u8; 240];
    bootp[0] = 1; // BOOTREQUEST
    bootp[1] = 1; // Ethernet
    bootp[2] = 6; // HLEN
    bootp[4..8].copy_from_slice(&xid);
    if broadcast_flag {
        bootp[10] = 0x80;
    }
    bootp[28..34].copy_from_slice(&src_mac);
    bootp[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
    bootp.extend_from_slice(&[53, 1, msg_type]);
    if let Some(ip) = requested_ip {
        bootp.extend_from_slice(&[50, 4]);
        bootp.extend_from_slice(&ip.octets());
    }
    bootp.push(255);
    if bootp.len() < 300 {
        bootp.resize(300, 0);
    }
    build_udp_frame(
        BROADCAST_MAC,
        src_mac,
        [0, 0, 0, 0],
        DHCP_CLIENT_PORT,
        [255, 255, 255, 255],
        DHCP_SERVER_PORT,
        &bootp,
    )
}
