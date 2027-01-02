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

use bytes::{Buf, Bytes, BytesMut};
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

/// Buffered streaming reader for QEMU `-netdev stream` length-prefixed Ethernet frames.
///
/// Coalesces multiple frames per `read_buf` syscall into a reusable `BytesMut` buffer
/// and yields zero-copy `Bytes` slices via `split_to().freeze()`.
///
/// Cancellation-safe: dropping the future returned by [`Self::read_frame`] preserves
/// all already-buffered bytes without losing frame alignment.
pub struct FramedReader {
    buf: BytesMut,
    read_chunk_cap: usize,
}

impl Default for FramedReader {
    fn default() -> Self {
        Self::new()
    }
}

impl FramedReader {
    /// Default read buffer capacity (64 KiB, holds ~7 jumbo frames or ~45 standard frames).
    pub const DEFAULT_CAPACITY: usize = 64 * 1024;

    /// Creates a buffered reader with the default 64 KiB capacity.
    pub fn new() -> Self {
        Self::with_capacity(Self::DEFAULT_CAPACITY)
    }

    /// Creates a buffered reader pre-sized for at least `cap` bytes.
    pub fn with_capacity(cap: usize) -> Self {
        let cap = cap.max(MAX_FRAME_LEN + 4);
        Self {
            buf: BytesMut::with_capacity(cap),
            read_chunk_cap: cap,
        }
    }

    /// Clears all undecoded buffered bytes.
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Returns the number of undecoded bytes currently buffered.
    #[inline]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Attempts to decode the next complete Ethernet frame already present in memory without I/O.
    #[inline]
    pub fn try_next_frame(&mut self) -> io::Result<Option<Bytes>> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if !(MIN_FRAME_LEN..=MAX_FRAME_LEN).contains(&len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                WireError::InvalidFrameLength(len),
            ));
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        self.buf.advance(4);
        Ok(Some(self.buf.split_to(len).freeze()))
    }

    /// Reads the next complete Ethernet frame from `reader`, issuing a batched `read_buf`
    /// only when the internal buffer does not already contain a full frame.
    ///
    /// Returns `Ok(None)` on clean EOF before the next frame header.
    pub async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> io::Result<Option<Bytes>> {
        loop {
            if let Some(frame) = self.try_next_frame()? {
                return Ok(Some(frame));
            }
            if self.buf.capacity() - self.buf.len() < MAX_FRAME_LEN + 4 {
                self.buf.reserve(self.read_chunk_cap);
            }
            let n = reader.read_buf(&mut self.buf).await?;
            if n == 0 {
                if self.buf.len() < 4 {
                    self.buf.clear();
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading Ethernet frame body",
                ));
            }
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
    // Read directly into uninitialized spare capacity via `read_buf`, avoiding zero-fill of jumbo frames.
    let mut frame = Vec::with_capacity(len);
    let mut remaining = len;
    while remaining > 0 {
        let n = AsyncReadExt::take(&mut *reader, remaining as u64)
            .read_buf(&mut frame)
            .await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading Ethernet frame body",
            ));
        }
        remaining -= n;
    }
    Ok(Some(frame))
}

/// Writes a single raw Ethernet frame prefixed by its 4-byte big-endian length.
///
/// Uses vectored I/O (`write_vectored`) when supported to coalesce the 4-byte header
/// and frame payload into a single syscall.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &[u8]) -> io::Result<()> {
    if !(MIN_FRAME_LEN..=MAX_FRAME_LEN).contains(&frame.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            WireError::InvalidFrameLength(frame.len()),
        ));
    }
    let len_buf = (frame.len() as u32).to_be_bytes();
    if writer.is_write_vectored() {
        let total = 4 + frame.len();
        let mut written = 0usize;
        while written < total {
            let n = if written < 4 {
                let bufs = [io::IoSlice::new(&len_buf[written..]), io::IoSlice::new(frame)];
                writer.write_vectored(&bufs).await?
            } else {
                writer.write(&frame[written - 4..]).await?
            };
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole Ethernet frame",
                ));
            }
            written += n;
        }
        Ok(())
    } else {
        writer.write_all(&len_buf).await?;
        writer.write_all(frame).await?;
        Ok(())
    }
}

/// Computes the RFC 1071 Internet checksum over `data`.
pub fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for pair in chunks {
        sum += u16::from_be_bytes(*pair) as u32;
    }
    if let Some(&rem) = remainder.first() {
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
    let (chunks, remainder) = payload.as_chunks::<2>();
    for pair in chunks {
        sum += u16::from_be_bytes(*pair) as u32;
    }
    if let Some(&rem) = remainder.first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
fn fold_ones_complement(mut sum: u32) -> u16 {
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    sum as u16
}

/// Incrementally updates an RFC 1071 Internet checksum (RFC 1624 Eq. 3) when a single
/// 16-bit aligned word changes from `old_val` to `new_val`.
#[inline]
pub fn csum_update_u16(old_csum: u16, old_val: u16, new_val: u16) -> u16 {
    let sum = (!old_csum) as u32 + (!old_val) as u32 + (new_val as u32);
    !fold_ones_complement(sum)
}

/// Incrementally updates an RFC 1071 checksum (RFC 1624 Eq. 3) when a 4-byte IPv4 address
/// changes from `old_ip` to `new_ip`.
#[inline]
pub fn csum_update_ipv4(old_csum: u16, old_ip: [u8; 4], new_ip: [u8; 4]) -> u16 {
    let old_hi = u16::from_be_bytes([old_ip[0], old_ip[1]]);
    let old_lo = u16::from_be_bytes([old_ip[2], old_ip[3]]);
    let new_hi = u16::from_be_bytes([new_ip[0], new_ip[1]]);
    let new_lo = u16::from_be_bytes([new_ip[2], new_ip[3]]);
    let sum = (!old_csum) as u32
        + (!old_hi) as u32
        + (!old_lo) as u32
        + (new_hi as u32)
        + (new_lo as u32);
    !fold_ones_complement(sum)
}

/// Incrementally updates an RFC 1071 transport checksum (RFC 1624 Eq. 3) when both a 4-byte
/// IPv4 address (pseudo-header) and a 2-byte TCP/UDP port change.
#[inline]
pub fn csum_update_ipv4_port(
    old_csum: u16,
    old_ip: [u8; 4],
    new_ip: [u8; 4],
    old_port: u16,
    new_port: u16,
) -> u16 {
    let old_hi = u16::from_be_bytes([old_ip[0], old_ip[1]]);
    let old_lo = u16::from_be_bytes([old_ip[2], old_ip[3]]);
    let new_hi = u16::from_be_bytes([new_ip[0], new_ip[1]]);
    let new_lo = u16::from_be_bytes([new_ip[2], new_ip[3]]);
    let sum = (!old_csum) as u32
        + (!old_hi) as u32
        + (!old_lo) as u32
        + (!old_port) as u32
        + (new_hi as u32)
        + (new_lo as u32)
        + (new_port as u32);
    !fold_ones_complement(sum)
}

/// Performs in-place IPv4 SNAT/DNAT rewriting with O(1) RFC 1624 incremental checksum updates
/// at known `(l3_off, ihl)`.
#[inline]
fn nat_rewrite_ipv4_at(
    frame: &mut [u8],
    l3_off: usize,
    ihl: usize,
    ip_field_off: usize,
    port_field_off: usize,
    new_ip: [u8; 4],
    new_port: Option<u16>,
) -> bool {
    if ihl < 20 || frame.len() < l3_off + ihl {
        return false;
    }
    let total_len = u16::from_be_bytes([frame[l3_off + 2], frame[l3_off + 3]]) as usize;
    if total_len < ihl || l3_off + total_len > frame.len() {
        return false;
    }

    let ip_pos = l3_off + ip_field_off;
    let old_ip: [u8; 4] = [
        frame[ip_pos],
        frame[ip_pos + 1],
        frame[ip_pos + 2],
        frame[ip_pos + 3],
    ];
    frame[ip_pos..ip_pos + 4].copy_from_slice(&new_ip);

    let old_ip_csum = u16::from_be_bytes([frame[l3_off + 10], frame[l3_off + 11]]);
    let new_ip_csum = csum_update_ipv4(old_ip_csum, old_ip, new_ip);
    frame[l3_off + 10..l3_off + 12].copy_from_slice(&new_ip_csum.to_be_bytes());

    // Skip L4 checksum updates on fragmented IPv4 datagrams (MF bit or non-zero offset).
    let flags_frag = u16::from_be_bytes([frame[l3_off + 6], frame[l3_off + 7]]);
    if (flags_frag & 0x3fff) != 0 {
        return true;
    }

    let proto = frame[l3_off + 9];
    let l4 = &mut frame[l3_off + ihl..l3_off + total_len];
    match proto {
        IPPROTO_TCP if l4.len() >= 20 => {
            let old_port = u16::from_be_bytes([l4[port_field_off], l4[port_field_off + 1]]);
            let dst_port_val = new_port.unwrap_or(old_port);
            if let Some(p) = new_port {
                l4[port_field_off..port_field_off + 2].copy_from_slice(&p.to_be_bytes());
            }
            let old_csum = u16::from_be_bytes([l4[16], l4[17]]);
            let new_csum = csum_update_ipv4_port(old_csum, old_ip, new_ip, old_port, dst_port_val);
            l4[16..18].copy_from_slice(&new_csum.to_be_bytes());
        }
        IPPROTO_UDP if l4.len() >= 8 => {
            let old_port = u16::from_be_bytes([l4[port_field_off], l4[port_field_off + 1]]);
            let dst_port_val = new_port.unwrap_or(old_port);
            if let Some(p) = new_port {
                l4[port_field_off..port_field_off + 2].copy_from_slice(&p.to_be_bytes());
            }
            let old_csum = u16::from_be_bytes([l4[6], l4[7]]);
            // RFC 768: a zero UDP checksum means checksum was omitted and must remain zero.
            if old_csum != 0 {
                let mut new_csum =
                    csum_update_ipv4_port(old_csum, old_ip, new_ip, old_port, dst_port_val);
                if new_csum == 0 {
                    new_csum = 0xffff;
                }
                l4[6..8].copy_from_slice(&new_csum.to_be_bytes());
            }
        }
        _ => {}
    }
    true
}

/// Rewrites the IPv4 source address (and optional TCP/UDP source port) in-place using O(1)
/// RFC 1624 incremental checksum updates.
#[inline]
pub fn nat_rewrite_ipv4_src_at(
    frame: &mut [u8],
    l3_off: usize,
    ihl: usize,
    new_src_ip: [u8; 4],
    new_src_port: Option<u16>,
) -> bool {
    nat_rewrite_ipv4_at(frame, l3_off, ihl, 12, 0, new_src_ip, new_src_port)
}

/// Rewrites the IPv4 destination address (and optional TCP/UDP destination port) in-place using
/// O(1) RFC 1624 incremental checksum updates.
#[inline]
pub fn nat_rewrite_ipv4_dst_at(
    frame: &mut [u8],
    l3_off: usize,
    ihl: usize,
    new_dst_ip: [u8; 4],
    new_dst_port: Option<u16>,
) -> bool {
    nat_rewrite_ipv4_at(frame, l3_off, ihl, 16, 2, new_dst_ip, new_dst_port)
}

/// Rewrites an Ethernet II + IPv4 frame's source IP (and optional L4 source port) using
/// RFC 1624 incremental checksum updates.
pub fn nat_rewrite_ipv4_src(
    frame: &mut [u8],
    new_src_ip: [u8; 4],
    new_src_port: Option<u16>,
) -> bool {
    let Some((et, l3_off)) = eth_type_and_offset(frame) else {
        return false;
    };
    if et != ETH_P_IPV4 || frame.len() < l3_off + 20 {
        return false;
    }
    let ihl = ((frame[l3_off] & 0x0f) as usize) * 4;
    nat_rewrite_ipv4_src_at(frame, l3_off, ihl, new_src_ip, new_src_port)
}

/// Rewrites an Ethernet II + IPv4 frame's destination IP (and optional L4 destination port) using
/// RFC 1624 incremental checksum updates.
pub fn nat_rewrite_ipv4_dst(
    frame: &mut [u8],
    new_dst_ip: [u8; 4],
    new_dst_port: Option<u16>,
) -> bool {
    let Some((et, l3_off)) = eth_type_and_offset(frame) else {
        return false;
    };
    if et != ETH_P_IPV4 || frame.len() < l3_off + 20 {
        return false;
    }
    let ihl = ((frame[l3_off] & 0x0f) as usize) * 4;
    nat_rewrite_ipv4_dst_at(frame, l3_off, ihl, new_dst_ip, new_dst_port)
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

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    fn build_tcp_frame(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
        ip_opt_words: usize,
        vlan: bool,
    ) -> Vec<u8> {
        let ihl = 20 + ip_opt_words * 4;
        let tcp_len = 20 + payload.len();
        let total_len = ihl + tcp_len;
        let mut frame = Vec::with_capacity(ETHERNET_HEADER_LEN + 4 + total_len);
        frame.extend_from_slice(&GATEWAY_MAC);
        frame.extend_from_slice(&[0x52, 0x55, 0x0a, 0x58, 0x00, 0x22]);
        if vlan {
            frame.extend_from_slice(&ETH_P_VLAN.to_be_bytes());
            frame.extend_from_slice(&0x0064u16.to_be_bytes());
        }
        frame.extend_from_slice(&ETH_P_IPV4.to_be_bytes());

        let l3 = frame.len();
        frame.push(0x40 | ((ihl / 4) as u8));
        frame.push(0);
        frame.extend_from_slice(&(total_len as u16).to_be_bytes());
        frame.extend_from_slice(&0x1234u16.to_be_bytes());
        frame.extend_from_slice(&0x4000u16.to_be_bytes());
        frame.push(64);
        frame.push(IPPROTO_TCP);
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&dst_ip);
        for i in 0..(ip_opt_words * 4) {
            frame.push((i as u8).wrapping_mul(37).wrapping_add(1));
        }

        let mut tcp = Vec::with_capacity(tcp_len);
        tcp.extend_from_slice(&src_port.to_be_bytes());
        tcp.extend_from_slice(&dst_port.to_be_bytes());
        tcp.extend_from_slice(&0xdead_beefu32.to_be_bytes());
        tcp.extend_from_slice(&0x0102_0304u32.to_be_bytes());
        tcp.push(0x50);
        tcp.push(0x18); // PSH | ACK
        tcp.extend_from_slice(&0x4000u16.to_be_bytes());
        tcp.extend_from_slice(&0u16.to_be_bytes());
        tcp.extend_from_slice(&0u16.to_be_bytes());
        tcp.extend_from_slice(payload);
        frame.extend_from_slice(&tcp);

        recompute_ipv4_l4_checksums(&mut frame);
        let _ = l3;
        frame
    }

    #[test]
    fn rfc1624_incremental_checksum_matches_full_recompute_across_random_packets() {
        let mut rng = StdRng::seed_from_u64(0x2027_0102_1624);

        // Edge IPs and ports including 0x0000 / 0xFFFF bit patterns.
        let special_ips: [[u8; 4]; 6] = [
            [0, 0, 0, 0],
            [255, 255, 255, 255],
            [0, 255, 255, 0],
            [10, 88, 0, 1],
            [192, 168, 255, 255],
            [127, 0, 0, 1],
        ];
        let special_ports: [u16; 6] = [0, 1, 80, 0x7fff, 0xfffe, 0xffff];

        // 1. Randomized TCP frames: varied lengths (0..=8960, odd/even), IP options, VLAN, SNAT & DNAT.
        let lengths = [0usize, 1, 2, 3, 7, 15, 16, 63, 64, 65, 511, 512, 1459, 1460, 1461, 8959, 8960];
        for iter in 0..400 {
            let payload_len = if iter < lengths.len() * 4 {
                lengths[iter % lengths.len()]
            } else {
                rng.gen_range(0..=2048)
            };
            let mut payload = vec![0u8; payload_len];
            rng.fill(&mut payload[..]);

            let src_ip: [u8; 4] = if iter % 7 == 0 {
                special_ips[iter % special_ips.len()]
            } else {
                rng.r#gen()
            };
            let dst_ip: [u8; 4] = if iter % 11 == 0 {
                special_ips[(iter + 2) % special_ips.len()]
            } else {
                rng.r#gen()
            };
            let src_port: u16 = if iter % 5 == 0 {
                special_ports[iter % special_ports.len()]
            } else {
                rng.r#gen()
            };
            let dst_port: u16 = if iter % 9 == 0 {
                special_ports[(iter + 3) % special_ports.len()]
            } else {
                rng.r#gen()
            };
            let ip_opt_words = if iter % 8 == 0 { rng.gen_range(1..=4) } else { 0 };
            let vlan = iter % 10 == 0;

            let orig = build_tcp_frame(src_ip, src_port, dst_ip, dst_port, &payload, ip_opt_words, vlan);

            // SNAT comparison
            let new_src_ip: [u8; 4] = if iter % 6 == 0 {
                special_ips[(iter + 1) % special_ips.len()]
            } else {
                rng.r#gen()
            };
            let new_src_port: u16 = if iter % 4 == 0 {
                special_ports[(iter + 1) % special_ports.len()]
            } else {
                rng.r#gen()
            };
            let mut inc = orig.clone();
            assert!(nat_rewrite_ipv4_src(&mut inc, new_src_ip, Some(new_src_port)));

            let mut full = orig.clone();
            let (_, l3) = eth_type_and_offset(&full).unwrap();
            let ihl = ((full[l3] & 0x0f) as usize) * 4;
            full[l3 + 12..l3 + 16].copy_from_slice(&new_src_ip);
            full[l3 + ihl..l3 + ihl + 2].copy_from_slice(&new_src_port.to_be_bytes());
            recompute_ipv4_l4_checksums(&mut full);
            assert_eq!(inc, full, "TCP SNAT mismatch at iter {iter} (len={payload_len})");

            // DNAT comparison
            let new_dst_ip: [u8; 4] = rng.r#gen();
            let new_dst_port: u16 = rng.r#gen();
            let mut inc_d = orig.clone();
            assert!(nat_rewrite_ipv4_dst(&mut inc_d, new_dst_ip, Some(new_dst_port)));

            let mut full_d = orig;
            full_d[l3 + 16..l3 + 20].copy_from_slice(&new_dst_ip);
            full_d[l3 + ihl + 2..l3 + ihl + 4].copy_from_slice(&new_dst_port.to_be_bytes());
            recompute_ipv4_l4_checksums(&mut full_d);
            assert_eq!(inc_d, full_d, "TCP DNAT mismatch at iter {iter} (len={payload_len})");
        }

        // 2. Randomized UDP frames (with non-zero checksums, odd/even payload lengths, SNAT & DNAT).
        for iter in 0..300 {
            let payload_len = if iter < lengths.len() * 2 {
                lengths[iter % lengths.len()]
            } else {
                rng.gen_range(0..=1500)
            };
            let mut payload = vec![0u8; payload_len];
            rng.fill(&mut payload[..]);
            let src_ip: [u8; 4] = rng.r#gen();
            let dst_ip: [u8; 4] = rng.r#gen();
            let src_port: u16 = rng.r#gen();
            let dst_port: u16 = rng.r#gen();

            let orig = build_udp_frame(
                GATEWAY_MAC,
                [0x52, 0x55, 0x0a, 0x58, 0x00, 0x33],
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                &payload,
            );

            let new_src_ip: [u8; 4] = rng.r#gen();
            let new_src_port: u16 = rng.r#gen();
            let mut inc = orig.clone();
            assert!(nat_rewrite_ipv4_src(&mut inc, new_src_ip, Some(new_src_port)));

            let mut full = orig.clone();
            full[ETHERNET_HEADER_LEN + 12..ETHERNET_HEADER_LEN + 16].copy_from_slice(&new_src_ip);
            full[ETHERNET_HEADER_LEN + 20..ETHERNET_HEADER_LEN + 22]
                .copy_from_slice(&new_src_port.to_be_bytes());
            recompute_ipv4_l4_checksums(&mut full);
            assert_eq!(inc, full, "UDP SNAT mismatch at iter {iter}");

            let new_dst_ip: [u8; 4] = rng.r#gen();
            let new_dst_port: u16 = rng.r#gen();
            let mut inc_d = orig.clone();
            assert!(nat_rewrite_ipv4_dst(&mut inc_d, new_dst_ip, Some(new_dst_port)));

            let mut full_d = orig;
            full_d[ETHERNET_HEADER_LEN + 16..ETHERNET_HEADER_LEN + 20].copy_from_slice(&new_dst_ip);
            full_d[ETHERNET_HEADER_LEN + 22..ETHERNET_HEADER_LEN + 24]
                .copy_from_slice(&new_dst_port.to_be_bytes());
            recompute_ipv4_l4_checksums(&mut full_d);
            assert_eq!(inc_d, full_d, "UDP DNAT mismatch at iter {iter}");
        }
    }

    #[test]
    fn rfc1624_handles_udp_zero_and_0xffff_boundaries_and_icmp_and_fragments() {
        // 1. UDP checksum == 0x0000 (omitted) MUST remain 0x0000 after NAT rewrite.
        let mut udp_zero = build_udp_frame(
            GATEWAY_MAC,
            [0x52, 0x55, 0x0a, 0x58, 0x00, 0x10],
            [10, 88, 0, 10],
            12345,
            [10, 88, 0, 1],
            53,
            b"hello-udp",
        );
        let l4 = ETHERNET_HEADER_LEN + 20;
        udp_zero[l4 + 6..l4 + 8].copy_from_slice(&0u16.to_be_bytes());
        assert!(nat_rewrite_ipv4_src(&mut udp_zero, [1, 1, 1, 1], Some(5353)));
        assert_eq!(&udp_zero[l4 + 6..l4 + 8], &[0, 0]);
        // IPv4 header checksum must still be valid!
        assert_eq!(ip_checksum(&udp_zero[ETHERNET_HEADER_LEN..ETHERNET_HEADER_LEN + 20]), 0);

        // 2. Construct exact boundary where UDP computed checksum hits 0x0000 -> encoded as 0xFFFF,
        // then NAT-rewrite away from 0xFFFF and back to 0xFFFF.
        let base_src = [10, 88, 0, 10];
        let base_dst = [10, 88, 0, 2];
        let mut payload = [0u8; 2];
        // Find a 2-byte payload that makes UDP checksum == 0xFFFF (computed sum == 0xFFFF -> 0x0000 -> 0xFFFF).
        let probe = build_udp_frame(GATEWAY_MAC, GATEWAY_MAC, base_src, 1000, base_dst, 2000, &payload);
        let cur_csum = u16::from_be_bytes([probe[l4 + 6], probe[l4 + 7]]);
        // Adding `cur_csum` to payload raises ones-complement sum to 0xFFFF -> checksum 0x0000 -> UDP 0xFFFF.
        payload = cur_csum.to_be_bytes();
        let mut udp_ffff = build_udp_frame(GATEWAY_MAC, GATEWAY_MAC, base_src, 1000, base_dst, 2000, &payload);
        assert_eq!(u16::from_be_bytes([udp_ffff[l4 + 6], udp_ffff[l4 + 7]]), 0xffff);

        // Rewrite from 0xFFFF to another tuple and compare against full recompute.
        let mut full = udp_ffff.clone();
        assert!(nat_rewrite_ipv4_src(&mut udp_ffff, [203, 0, 113, 9], Some(65535)));
        full[ETHERNET_HEADER_LEN + 12..ETHERNET_HEADER_LEN + 16].copy_from_slice(&[203, 0, 113, 9]);
        full[l4..l4 + 2].copy_from_slice(&65535u16.to_be_bytes());
        recompute_ipv4_l4_checksums(&mut full);
        assert_eq!(udp_ffff, full);

        // Rewrite back to original tuple -> must land exactly back on 0xFFFF (never 0x0000!).
        assert!(nat_rewrite_ipv4_src(&mut udp_ffff, base_src, Some(1000)));
        assert_eq!(u16::from_be_bytes([udp_ffff[l4 + 6], udp_ffff[l4 + 7]]), 0xffff);

        // 3. Construct exact boundary where TCP checksum == 0x0000 (not turned into 0xFFFF!).
        let tcp_probe = build_tcp_frame(base_src, 1000, base_dst, 2000, &[0, 0], 0, false);
        let tcp_cur = u16::from_be_bytes([tcp_probe[l4 + 16], tcp_probe[l4 + 17]]);
        let mut tcp_zero_csum = build_tcp_frame(base_src, 1000, base_dst, 2000, &tcp_cur.to_be_bytes(), 0, false);
        assert_eq!(u16::from_be_bytes([tcp_zero_csum[l4 + 16], tcp_zero_csum[l4 + 17]]), 0x0000);

        let mut tcp_full = tcp_zero_csum.clone();
        assert!(nat_rewrite_ipv4_dst(&mut tcp_zero_csum, [198, 51, 100, 42], Some(443)));
        tcp_full[ETHERNET_HEADER_LEN + 16..ETHERNET_HEADER_LEN + 20].copy_from_slice(&[198, 51, 100, 42]);
        tcp_full[l4 + 2..l4 + 4].copy_from_slice(&443u16.to_be_bytes());
        recompute_ipv4_l4_checksums(&mut tcp_full);
        assert_eq!(tcp_zero_csum, tcp_full);

        // Rewrite back to original tuple -> TCP checksum must land back on 0x0000!
        assert!(nat_rewrite_ipv4_dst(&mut tcp_zero_csum, base_dst, Some(2000)));
        assert_eq!(u16::from_be_bytes([tcp_zero_csum[l4 + 16], tcp_zero_csum[l4 + 17]]), 0x0000);

        // 4. ICMPv4: only IPv4 header checksum updates, ICMP checksum remains untouched.
        let mut icmp = vec![8u8, 0, 0, 0, 0x11, 0x22, 0x00, 0x01, 0xaa, 0xbb, 0xcc];
        let icmp_csum = ip_checksum(&icmp);
        icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());
        let mut icmp_frame = build_eth_ipv4(GATEWAY_MAC, GATEWAY_MAC, [10, 88, 0, 10], [8, 8, 8, 8], IPPROTO_ICMP, &icmp);
        let mut icmp_full = icmp_frame.clone();
        assert!(nat_rewrite_ipv4_src(&mut icmp_frame, [198, 51, 100, 1], None));
        icmp_full[ETHERNET_HEADER_LEN + 12..ETHERNET_HEADER_LEN + 16].copy_from_slice(&[198, 51, 100, 1]);
        recompute_ipv4_l4_checksums(&mut icmp_full);
        assert_eq!(icmp_frame, icmp_full);
        assert_eq!(&icmp_frame[l4 + 2..l4 + 4], &icmp_csum.to_be_bytes());

        // 5. Fragmented IPv4 packet: IPv4 header checksum updates, L4 bytes untouched.
        let mut frag = build_tcp_frame([10, 88, 0, 10], 1111, [1, 1, 1, 1], 443, b"fragment-body", 0, false);
        frag[ETHERNET_HEADER_LEN + 6..ETHERNET_HEADER_LEN + 8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF=1
        recompute_ipv4_l4_checksums(&mut frag);
        let orig_l4 = frag[l4..].to_vec();
        let mut frag_full = frag.clone();
        assert!(nat_rewrite_ipv4_src(&mut frag, [10, 88, 0, 99], Some(9999)));
        frag_full[ETHERNET_HEADER_LEN + 12..ETHERNET_HEADER_LEN + 16].copy_from_slice(&[10, 88, 0, 99]);
        recompute_ipv4_l4_checksums(&mut frag_full);
        assert_eq!(frag, frag_full);
        assert_eq!(&frag[l4..], &orig_l4[..]);
    }

    #[tokio::test]
    async fn framed_reader_and_vectored_write_frame_roundtrip_and_batching() {
        let (mut a, mut b) = tokio::io::duplex(256 * 1024);
        let mut frames = Vec::new();
        for len in [MIN_FRAME_LEN, 64, 1514, 4096, MAX_JUMBO_FRAME_LEN] {
            let mut f = vec![(len & 0xff) as u8; len];
            f[0..6].copy_from_slice(&GATEWAY_MAC);
            frames.push(f);
        }
        let expected = frames.clone();
        let writer = tokio::spawn(async move {
            for f in &frames {
                write_frame(&mut a, f).await.unwrap();
            }
            a.shutdown().await.unwrap();
        });

        let mut reader = FramedReader::new();
        let mut got = Vec::new();
        while let Some(f) = reader.read_frame(&mut b).await.unwrap() {
            got.push(f.to_vec());
        }
        writer.await.unwrap();
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn read_frame_and_framed_reader_reject_truncated_body_and_invalid_len() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        // Header claims 100 bytes, only 20 bytes follow.
        a.write_all(&100u32.to_be_bytes()).await.unwrap();
        a.write_all(&[0xaa; 20]).await.unwrap();
        a.shutdown().await.unwrap();
        let mut fr = FramedReader::new();
        let err = fr.read_frame(&mut b).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        let (mut a2, mut b2) = tokio::io::duplex(1024);
        a2.write_all(&((MAX_FRAME_LEN + 1) as u32).to_be_bytes()).await.unwrap();
        a2.shutdown().await.unwrap();
        let mut fr2 = FramedReader::new();
        let err2 = fr2.read_frame(&mut b2).await.unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
    }
}
