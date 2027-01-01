//! QEMU `-netdev stream` / `socket` Layer-2 Ethernet framing and helpers.
//!
//! Wire format: 4-byte big-endian payload length (`u32 BE`) followed by the
//! raw Ethernet II frame (without FCS). Supports jumbo frames up to `MTU 9000`
//! (`9018` bytes including Ethernet + optional 802.1Q VLAN header) while
//! remaining fully backward compatible with standard `MTU 1500` frames.

use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::Path;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;

/// Standard Ethernet II header length without FCS (dst + src + ethertype).
pub const ETHERNET_HEADER_LEN: usize = 14;
/// Optional 802.1Q VLAN tag length.
pub const VLAN_TAG_LEN: usize = 4;
/// Default jumbo-frame IP MTU negotiated with guests.
pub const DEFAULT_MTU: u16 = 9000;
/// Standard Ethernet IP MTU for backward compatibility.
pub const STANDARD_MTU: u16 = 1500;
/// Minimum IPv4 MTU allowed by RFC 791.
pub const MIN_MTU: u16 = 68;
/// Maximum Ethernet frame size for `MTU 9000` jumbo frames (header + VLAN + payload).
pub const MAX_JUMBO_FRAME_LEN: usize = ETHERNET_HEADER_LEN + VLAN_TAG_LEN + DEFAULT_MTU as usize;
/// Minimum valid raw Ethernet frame length (header only).
pub const MIN_FRAME_LEN: usize = ETHERNET_HEADER_LEN;
/// Upper bound accepted by the wire codec (accommodates jumbo frames with margin).
pub const MAX_FRAME_LEN: usize = 16_384;
/// Maximum valid IPv4 MTU accepted by the wire codec.
pub const MAX_IP_MTU: u16 = (MAX_FRAME_LEN - ETHERNET_HEADER_LEN - VLAN_TAG_LEN) as u16;
/// Target kernel socket send/receive buffer size (4 MiB, best effort).
pub const SOCKET_BUF_BYTES: i32 = 4 * 1024 * 1024;

/// EtherType values.
pub const ETH_P_IPV4: u16 = 0x0800;
pub const ETH_P_ARP: u16 = 0x0806;
pub const ETH_P_VLAN: u16 = 0x8100;
pub const ETH_P_IPV6: u16 = 0x86DD;

/// IP protocol numbers.
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// Ethernet broadcast MAC address (`ff:ff:ff:ff:ff:ff`).
pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];
/// Default virtual gateway MAC address (`52:55:0a:58:00:01`).
pub const GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x58, 0x00, 0x01];

/// Error returned when encoding or decoding QEMU stream frames.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("invalid Ethernet frame length {0} (valid range {MIN_FRAME_LEN}..={MAX_FRAME_LEN})")]
    InvalidFrameLength(usize),
    #[error("invalid MAC address: {0}")]
    InvalidMac(String),
    #[error("invalid MTU {0} (valid range {MIN_MTU}..={MAX_IP_MTU})")]
    InvalidMtu(u16),
}

/// Validates an IP MTU value for virtual Ethernet links.
pub fn validate_mtu(mtu: u16) -> Result<u16, WireError> {
    if !(MIN_MTU..=MAX_IP_MTU).contains(&mtu) {
        return Err(WireError::InvalidMtu(mtu));
    }
    Ok(mtu)
}

/// Parses a colon-separated MAC address (`aa:bb:cc:dd:ee:ff`).
pub fn parse_mac(s: &str) -> Result<[u8; 6], WireError> {
    let mut mac = [0u8; 6];
    let mut parts = s.split(':');
    for slot in &mut mac {
        let part = parts
            .next()
            .ok_or_else(|| WireError::InvalidMac(s.to_string()))?;
        if part.len() != 2 {
            return Err(WireError::InvalidMac(s.to_string()));
        }
        *slot = u8::from_str_radix(part, 16)
            .map_err(|_| WireError::InvalidMac(s.to_string()))?;
    }
    if parts.next().is_some() {
        return Err(WireError::InvalidMac(s.to_string()));
    }
    Ok(mac)
}

/// Formats a MAC address as lowercase colon-separated hex.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Generates a deterministic locally administered unicast MAC address.
///
/// Prefix `52:55:0a` matches OSKit's virtual network namespace (`10.x.x.x`).
pub fn mac_for_ip(ip: std::net::Ipv4Addr) -> [u8; 6] {
    let o = ip.octets();
    [0x52, 0x55, o[0], o[1], o[2], o[3]]
}

/// Returns the destination MAC address of an Ethernet frame.
#[inline]
pub fn eth_dst_mac(frame: &[u8]) -> Option<[u8; 6]> {
    frame.get(0..6)?.try_into().ok()
}

/// Returns the source MAC address of an Ethernet frame.
#[inline]
pub fn eth_src_mac(frame: &[u8]) -> Option<[u8; 6]> {
    frame.get(6..12)?.try_into().ok()
}

/// Returns `(ethertype, payload_offset)`, skipping a single 802.1Q VLAN tag if present.
#[inline]
pub fn eth_type_and_offset(frame: &[u8]) -> Option<(u16, usize)> {
    if frame.len() < ETHERNET_HEADER_LEN {
        return None;
    }
    let et = u16::from_be_bytes([frame[12], frame[13]]);
    if et == ETH_P_VLAN {
        if frame.len() < ETHERNET_HEADER_LEN + VLAN_TAG_LEN {
            return None;
        }
        let inner = u16::from_be_bytes([frame[16], frame[17]]);
        Some((inner, ETHERNET_HEADER_LEN + VLAN_TAG_LEN))
    } else {
        Some((et, ETHERNET_HEADER_LEN))
    }
}

/// Returns true for broadcast or multicast Ethernet destination addresses.
#[inline]
pub fn is_multicast_or_broadcast(mac: [u8; 6]) -> bool {
    (mac[0] & 0x01) != 0
}

/// Encodes a raw Ethernet frame into a newly allocated `[u32 BE len][frame]` buffer.
pub fn encode_frame(frame: &[u8]) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::with_capacity(4 + frame.len());
    encode_frame_into(frame, &mut out)?;
    Ok(out)
}

/// Appends a raw Ethernet frame encoded as `[u32 BE len][frame]` into `out`.
pub fn encode_frame_into(frame: &[u8], out: &mut Vec<u8>) -> Result<(), WireError> {
    if !(MIN_FRAME_LEN..=MAX_FRAME_LEN).contains(&frame.len()) {
        return Err(WireError::InvalidFrameLength(frame.len()));
    }
    out.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    out.extend_from_slice(frame);
    Ok(())
}

/// Incremental decoder for QEMU `-netdev stream` length-prefixed Ethernet frames.
pub struct FrameDecoder {
    buf: Vec<u8>,
    head: usize,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    /// Creates an empty decoder pre-sized for jumbo frame bursts.
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(64 * 1024),
            head: 0,
        }
    }

    /// Clears all buffered bytes.
    pub fn clear(&mut self) {
        self.buf.clear();
        self.head = 0;
    }

    /// Returns the number of undecoded bytes currently buffered.
    #[inline]
    pub fn buffered_len(&self) -> usize {
        self.buf.len() - self.head
    }

    /// Appends raw wire bytes into the internal buffer.
    pub fn push_bytes(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.maybe_compact(data.len());
        self.buf.extend_from_slice(data);
    }

    /// Pops the next complete Ethernet frame if available.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, WireError> {
        let avail = self.buf.len() - self.head;
        if avail < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([
            self.buf[self.head],
            self.buf[self.head + 1],
            self.buf[self.head + 2],
            self.buf[self.head + 3],
        ]) as usize;
        if !(MIN_FRAME_LEN..=MAX_FRAME_LEN).contains(&len) {
            return Err(WireError::InvalidFrameLength(len));
        }
        if avail < 4 + len {
            return Ok(None);
        }
        let start = self.head + 4;
        let end = start + len;
        let frame = self.buf[start..end].to_vec();
        self.head = end;
        if self.head == self.buf.len() {
            self.buf.clear();
            self.head = 0;
        }
        Ok(Some(frame))
    }

    #[inline]
    fn maybe_compact(&mut self, needed: usize) {
        if self.head == self.buf.len() {
            self.buf.clear();
            self.head = 0;
            return;
        }
        if self.head > 0
            && (self.head >= 64 * 1024 || self.buf.capacity() - self.buf.len() < needed)
        {
            let remaining = self.buf.len() - self.head;
            self.buf.copy_within(self.head.., 0);
            self.buf.truncate(remaining);
            self.head = 0;
        }
    }
}

/// Reads a single `[u32 BE len][frame]` Ethernet frame asynchronously.
///
/// Returns `Ok(None)` on clean EOF before the next frame header.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if !(MIN_FRAME_LEN..=MAX_FRAME_LEN).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            WireError::InvalidFrameLength(len),
        ));
    }
    let mut frame = vec![0u8; len];
    reader.read_exact(&mut frame).await?;
    Ok(Some(frame))
}

/// Writes a single raw Ethernet frame prefixed by its 4-byte big-endian length.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &[u8]) -> io::Result<()> {
    if !(MIN_FRAME_LEN..=MAX_FRAME_LEN).contains(&frame.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            WireError::InvalidFrameLength(frame.len()),
        ));
    }
    let len_buf = (frame.len() as u32).to_be_bytes();
    writer.write_all(&len_buf).await?;
    writer.write_all(frame).await?;
    Ok(())
}

/// Computes the RFC 1071 Internet checksum over `data`.
pub fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes the IPv4 pseudo-header transport checksum (TCP/UDP).
pub fn transport_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u16::from_be_bytes([src[0], src[1]]) as u32;
    sum += u16::from_be_bytes([src[2], src[3]]) as u32;
    sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
    sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
    sum += proto as u32;
    sum += payload.len() as u32;
    let mut chunks = payload.chunks_exact(2);
    for pair in &mut chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Recomputes IPv4 header checksum and TCP/UDP checksum in-place after NAT rewriting.
pub fn recompute_ipv4_l4_checksums(frame: &mut [u8]) {
    let Some((et, l3_off)) = eth_type_and_offset(frame) else {
        return;
    };
    if et != ETH_P_IPV4 || frame.len() < l3_off + 20 {
        return;
    }
    let ihl = ((frame[l3_off] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([frame[l3_off + 2], frame[l3_off + 3]]) as usize;
    if ihl < 20 || total_len < ihl || l3_off + total_len > frame.len() {
        return;
    }
    let proto = frame[l3_off + 9];
    let src: [u8; 4] = frame[l3_off + 12..l3_off + 16].try_into().unwrap();
    let dst: [u8; 4] = frame[l3_off + 16..l3_off + 20].try_into().unwrap();
    frame[l3_off + 10..l3_off + 12].fill(0);
    let ip_csum = ip_checksum(&frame[l3_off..l3_off + ihl]);
    frame[l3_off + 10..l3_off + 12].copy_from_slice(&ip_csum.to_be_bytes());

    // Skip L4 checksum recomputation on fragmented IPv4 datagrams (MF bit or non-zero offset).
    let flags_frag = u16::from_be_bytes([frame[l3_off + 6], frame[l3_off + 7]]);
    if (flags_frag & 0x3fff) != 0 {
        return;
    }

    let l4 = &mut frame[l3_off + ihl..l3_off + total_len];
    match proto {
        IPPROTO_TCP if l4.len() >= 20 => {
            l4[16..18].fill(0);
            let csum = transport_checksum(src, dst, IPPROTO_TCP, l4);
            l4[16..18].copy_from_slice(&csum.to_be_bytes());
        }
        IPPROTO_UDP if l4.len() >= 8 => {
            l4[6..8].fill(0);
            let mut csum = transport_checksum(src, dst, IPPROTO_UDP, l4);
            if csum == 0 {
                csum = 0xffff;
            }
            l4[6..8].copy_from_slice(&csum.to_be_bytes());
        }
        _ => {}
    }
}

/// Builds an Ethernet II + IPv4 frame with valid IPv4 header checksum.
pub fn build_eth_ipv4(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = 20 + payload.len();
    let mut frame = Vec::with_capacity(ETHERNET_HEADER_LEN + total_len);
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETH_P_IPV4.to_be_bytes());

    let ip_start = frame.len();
    frame.push(0x45);
    frame.push(0);
    frame.extend_from_slice(&(total_len as u16).to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&0x4000u16.to_be_bytes());
    frame.push(64);
    frame.push(proto);
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    let csum = ip_checksum(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Builds an Ethernet II + IPv4 + UDP frame with valid checksums.
#[allow(clippy::too_many_arguments)]
pub fn build_udp_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    data: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + data.len()) as u16;
    let mut udp = Vec::with_capacity(udp_len as usize);
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(data);
    let mut csum = transport_checksum(src_ip, dst_ip, IPPROTO_UDP, &udp);
    if csum == 0 {
        csum = 0xffff;
    }
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    build_eth_ipv4(dst_mac, src_mac, src_ip, dst_ip, IPPROTO_UDP, &udp)
}

/// Builds an Ethernet II + ARP Reply frame.
pub fn build_arp_reply(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_ip: [u8; 4],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(42);
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETH_P_ARP.to_be_bytes());
    frame.extend_from_slice(&1u16.to_be_bytes()); // HTYPE: Ethernet
    frame.extend_from_slice(&ETH_P_IPV4.to_be_bytes()); // PTYPE: IPv4
    frame.push(6); // HLEN
    frame.push(4); // PLEN
    frame.extend_from_slice(&2u16.to_be_bytes()); // OPER: Reply
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&sender_ip);
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&target_ip);
    frame
}

/// Builds an Ethernet II + IPv4 + ICMP Echo Reply frame.
pub fn build_icmp_echo_reply(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    request_icmp: &[u8],
) -> Option<Vec<u8>> {
    if request_icmp.len() < 8 || request_icmp[0] != 8 || request_icmp[1] != 0 {
        return None;
    }
    let mut reply = request_icmp.to_vec();
    reply[0] = 0; // Echo Reply
    reply[2] = 0;
    reply[3] = 0;
    let csum = ip_checksum(&reply);
    reply[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(build_eth_ipv4(
        dst_mac,
        src_mac,
        src_ip,
        dst_ip,
        IPPROTO_ICMP,
        &reply,
    ))
}

/// Builds an Ethernet II + IPv4 + TCP RST+ACK frame to reject a disallowed connection.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_rst_ack(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    seq: u32,
    ack: u32,
) -> Vec<u8> {
    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50; // data offset = 5 (20 bytes)
    tcp[13] = 0x14; // RST | ACK
    let csum = transport_checksum(src_ip, dst_ip, IPPROTO_TCP, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    build_eth_ipv4(dst_mac, src_mac, src_ip, dst_ip, IPPROTO_TCP, &tcp)
}

/// Applies `TCP_NODELAY` and best-effort 4 MiB socket buffers to a TCP stream.
pub fn configure_fast_tcp(stream: &tokio::net::TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        tune_socket_buffers_raw(stream.as_raw_fd(), SOCKET_BUF_BYTES);
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        tune_socket_buffers_raw(stream.as_raw_socket(), SOCKET_BUF_BYTES);
    }
    Ok(())
}

#[cfg(unix)]
fn tune_socket_buffers_raw(fd: std::os::fd::RawFd, bytes: i32) {
    let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        // Best-effort tuning; ignore platform caps.
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&bytes as *const i32).cast(),
                len,
            );
        }
    }
}

#[cfg(windows)]
fn tune_socket_buffers_raw(sock: std::os::windows::io::RawSocket, bytes: i32) {
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *const u8,
            optlen: i32,
        ) -> i32;
    }
    const SOL_SOCKET: i32 = 0xffff;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;
    for opt in [SO_RCVBUF, SO_SNDBUF] {
        unsafe {
            let _ = setsockopt(
                sock as usize,
                SOL_SOCKET,
                opt,
                (&bytes as *const i32).cast::<u8>(),
                std::mem::size_of::<i32>() as i32,
            );
        }
    }
}

/// Binds a Unix domain stream listener for QEMU `-netdev stream,addr.type=unix`.
#[cfg(unix)]
pub fn bind_unix_stream_listener(path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    UnixListener::bind(path)
}

/// Binds a loopback TCP stream listener (`127.0.0.1:<port>`) for Windows and cross-platform QEMU `-netdev stream`.
pub async fn bind_tcp_stream_listener(port: u16) -> io::Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    let addr = listener.local_addr()?;
    Ok((listener, addr))
}
