//! Embedded Split-Horizon DNS server (`:53` UDP and TCP) with per-network
//! dynamic service discovery and async upstream forwarding.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

/// Built-in hostname resolving to the network's host alias IP.
pub const HOST_OSKIT_INTERNAL: &str = "host.oskit.internal";
/// Docker-compatible alias resolving to the network's host alias IP.
pub const HOST_DOCKER_INTERNAL: &str = "host.docker.internal";
/// Optional local domain suffix stripped when resolving peer container names.
pub const OSKIT_INTERNAL_SUFFIX: &str = ".oskit.internal";

/// DNS record TTL for synthetic internal responses (seconds).
pub const INTERNAL_TTL_SECS: u32 = 60;

/// Delay before launching the next upstream resolver (Happy-Eyeballs failover).
const UPSTREAM_STAGGER: Duration = Duration::from_millis(400);
/// Total budget across all upstream DNS servers for a single query.
const UPSTREAM_BUDGET: Duration = Duration::from_millis(2400);

/// DNS query/response types.
pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;

/// DNS RCODEs.
pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

#[derive(Debug, Clone)]
struct DnsEntry {
    ip: Ipv4Addr,
    name: String,
    short_id: String,
    aliases: Vec<String>,
}

/// Thread-safe per-network DNS registry for VM names, short container IDs, and aliases.
#[derive(Debug, Default, Clone)]
pub struct DnsRegistry {
    // network_id -> vm_id -> DnsEntry
    inner: Arc<RwLock<HashMap<String, HashMap<String, DnsEntry>>>>,
}

impl DnsRegistry {
    /// Creates an empty DNS registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or replaces a VM's DNS records in `network_id`.
    ///
    /// Automatically indexes `name`, `container_id[..12]`, and all `aliases`.
    pub fn register(
        &self,
        network_id: &str,
        vm_id: &str,
        name: &str,
        container_id: &str,
        ip: Ipv4Addr,
        aliases: &[String],
    ) {
        let short_len = container_id.len().min(12);
        let entry = DnsEntry {
            ip,
            name: normalize_dns_name(name),
            short_id: normalize_dns_name(&container_id[..short_len]),
            aliases: aliases
                .iter()
                .map(|a| normalize_dns_name(a))
                .filter(|a| !a.is_empty())
                .collect(),
        };
        let mut guard = self.inner.write().expect("DnsRegistry lock poisoned");
        guard
            .entry(network_id.to_string())
            .or_default()
            .insert(vm_id.to_string(), entry);
    }

    /// Removes a VM's DNS records from `network_id`.
    pub fn unregister(&self, network_id: &str, vm_id: &str) {
        let mut guard = self.inner.write().expect("DnsRegistry lock poisoned");
        if let Some(net) = guard.get_mut(network_id) {
            net.remove(vm_id);
            if net.is_empty() {
                guard.remove(network_id);
            }
        }
    }

    /// Removes a VM from all networks.
    pub fn unregister_vm_everywhere(&self, vm_id: &str) {
        let mut guard = self.inner.write().expect("DnsRegistry lock poisoned");
        guard.retain(|_, net| {
            net.remove(vm_id);
            !net.is_empty()
        });
    }

    /// Updates a VM's hostname record in `network_id`.
    pub fn rename(&self, network_id: &str, vm_id: &str, new_name: &str) {
        let mut guard = self.inner.write().expect("DnsRegistry lock poisoned");
        if let Some(entry) = guard.get_mut(network_id).and_then(|n| n.get_mut(vm_id)) {
            entry.name = normalize_dns_name(new_name);
        }
    }

    /// Adds a network alias for a VM in `network_id`.
    pub fn add_alias(&self, network_id: &str, vm_id: &str, alias: &str) {
        let norm = normalize_dns_name(alias);
        if norm.is_empty() {
            return;
        }
        let mut guard = self.inner.write().expect("DnsRegistry lock poisoned");
        if let Some(entry) = guard.get_mut(network_id).and_then(|n| n.get_mut(vm_id)) {
            if !entry.aliases.iter().any(|a| a == &norm) {
                entry.aliases.push(norm);
            }
        }
    }

    /// Removes a network alias for a VM in `network_id`.
    pub fn remove_alias(&self, network_id: &str, vm_id: &str, alias: &str) {
        let norm = normalize_dns_name(alias);
        let mut guard = self.inner.write().expect("DnsRegistry lock poisoned");
        if let Some(entry) = guard.get_mut(network_id).and_then(|n| n.get_mut(vm_id)) {
            entry.aliases.retain(|a| a != &norm);
        }
    }

    /// Looks up a peer VM IPv4 address within `network_id`.
    ///
    /// Matches bare VM name, 12-char short container ID, alias, or `<name>.oskit.internal`.
    pub fn lookup(&self, network_id: &str, query_name: &str) -> Option<Ipv4Addr> {
        let norm = normalize_dns_name(query_name);
        let bare = norm.strip_suffix(OSKIT_INTERNAL_SUFFIX).unwrap_or(&norm);
        let guard = self.inner.read().expect("DnsRegistry lock poisoned");
        let net = guard.get(network_id)?;
        for entry in net.values() {
            if (!entry.name.is_empty() && entry.name == bare)
                || (!entry.short_id.is_empty() && entry.short_id == bare)
                || entry.aliases.iter().any(|a| a == bare)
            {
                return Some(entry.ip);
            }
        }
        None
    }

    /// Drops all records for a deleted network.
    pub fn remove_network(&self, network_id: &str) {
        let mut guard = self.inner.write().expect("DnsRegistry lock poisoned");
        guard.remove(network_id);
    }
}

/// Split-horizon DNS resolver backed by [`DnsRegistry`] and host upstream resolvers.
#[derive(Clone)]
pub struct DnsResolver {
    registry: DnsRegistry,
    upstream_override: Option<Vec<SocketAddr>>,
    gateway_ip: Ipv4Addr,
}

impl DnsResolver {
    /// Creates a resolver using `registry` and either explicit `upstream_override`
    /// or the host's `/etc/resolv.conf` (with public fallback).
    pub fn new(
        registry: DnsRegistry,
        gateway_ip: Ipv4Addr,
        upstream_override: Option<Vec<SocketAddr>>,
    ) -> Self {
        Self {
            registry,
            upstream_override,
            gateway_ip,
        }
    }

    /// Resolves a raw DNS wire query asynchronously for `network_id`.
    ///
    /// - `host.oskit.internal` / `host.docker.internal` -> `host_alias_ip` (`A`), empty `NOERROR` (`AAAA`).
    /// - Same-network VM name / `container_id[..12]` / alias -> VM IPv4 (`A`), empty `NOERROR` (`AAAA`).
    /// - External names -> forwarded asynchronously to host upstream DNS unless `allow_external` is false (`REFUSED`).
    pub async fn resolve_query(
        &self,
        query: &[u8],
        network_id: &str,
        host_alias_ip: Ipv4Addr,
        allow_external: bool,
    ) -> Option<Vec<u8>> {
        let q = parse_question(query)?;
        if q.qr || q.opcode != 0 || q.qdcount != 1 {
            return Some(build_error_reply(query, q.end, RCODE_FORMERR));
        }

        let name = normalize_dns_name(&q.name);

        // Built-in host aliases always map to the subnet's host alias IP.
        if name == HOST_OSKIT_INTERNAL || name == HOST_DOCKER_INTERNAL {
            return Some(build_synthetic_ipv4_reply(
                query,
                q.end,
                q.qtype,
                host_alias_ip,
                INTERNAL_TTL_SECS,
            ));
        }

        // Same-network service discovery lookup.
        if let Some(peer_ip) = self.registry.lookup(network_id, &name) {
            return Some(build_synthetic_ipv4_reply(
                query,
                q.end,
                q.qtype,
                peer_ip,
                INTERNAL_TTL_SECS,
            ));
        }

        // Block external DNS resolution on `--internal` isolated networks.
        if !allow_external {
            return Some(build_error_reply(query, q.end, RCODE_REFUSED));
        }

        let servers = self
            .upstream_override
            .clone()
            .unwrap_or_else(|| load_host_upstreams(self.gateway_ip));
        match forward_to_upstreams(query, &servers, UPSTREAM_STAGGER, UPSTREAM_BUDGET).await {
            Some(reply) => Some(reply),
            None => Some(build_error_reply(query, q.end, RCODE_SERVFAIL)),
        }
    }

    /// Serves RFC 1035 §4.2.2 length-prefixed DNS queries over a bidirectional async stream (TCP `:53`).
    pub async fn handle_tcp_duplex<S>(
        self,
        mut stream: S,
        network_id: String,
        host_alias_ip: Ipv4Addr,
        allow_external: bool,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut len_buf = [0u8; 2];
        let mut qbuf = vec![0u8; 4096];
        loop {
            if stream.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let qlen = u16::from_be_bytes(len_buf) as usize;
            if !(12..=4096).contains(&qlen) {
                break;
            }
            if stream.read_exact(&mut qbuf[..qlen]).await.is_err() {
                break;
            }
            let Some(reply) = self
                .resolve_query(&qbuf[..qlen], &network_id, host_alias_ip, allow_external)
                .await
            else {
                continue;
            };
            let rlen = reply.len().min(u16::MAX as usize);
            if stream.write_all(&(rlen as u16).to_be_bytes()).await.is_err() {
                break;
            }
            if stream.write_all(&reply[..rlen]).await.is_err() {
                break;
            }
            let _ = stream.flush().await;
        }
    }
}

/// Normalizes a DNS name to lowercase without trailing dots.
pub fn normalize_dns_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Parsed DNS header + first question.
#[derive(Debug, Clone)]
pub struct ParsedQuestion {
    pub qr: bool,
    pub opcode: u8,
    pub qdcount: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub end: usize,
}

/// Parses the first DNS question from a raw DNS wire message.
pub fn parse_question(msg: &[u8]) -> Option<ParsedQuestion> {
    if msg.len() < 12 {
        return None;
    }
    let qr = (msg[2] & 0x80) != 0;
    let opcode = (msg[2] >> 3) & 0x0f;
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount == 0 {
        return Some(ParsedQuestion {
            qr,
            opcode,
            qdcount,
            name: String::new(),
            qtype: 0,
            qclass: 0,
            end: 12,
        });
    }

    let mut i = 12;
    let mut name = String::new();
    let mut jumps = 0;
    let mut after_name = None;
    loop {
        let len = *msg.get(i)?;
        if len & 0xc0 == 0xc0 {
            if jumps >= 8 {
                return None;
            }
            let b2 = *msg.get(i + 1)?;
            let ptr = (((len & 0x3f) as usize) << 8) | (b2 as usize);
            if ptr >= msg.len() {
                return None;
            }
            if after_name.is_none() {
                after_name = Some(i + 2);
            }
            i = ptr;
            jumps += 1;
            continue;
        }
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        let end_label = i + len as usize;
        let label = msg.get(i..end_label)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
        i = end_label;
    }
    let qstart = after_name.unwrap_or(i);
    if qstart + 4 > msg.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([msg[qstart], msg[qstart + 1]]);
    let qclass = u16::from_be_bytes([msg[qstart + 2], msg[qstart + 3]]);
    Some(ParsedQuestion {
        qr,
        opcode,
        qdcount,
        name,
        qtype,
        qclass,
        end: qstart + 4,
    })
}

/// Builds a synthetic `NOERROR` reply: an `A` record for `QTYPE_A`, or an empty
/// `NOERROR` answer (`ANCOUNT = 0`) for `AAAA` and other record types so
/// dual-stack glibc/musl resolvers fall back immediately to IPv4.
pub fn build_synthetic_ipv4_reply(
    query: &[u8],
    question_end: usize,
    qtype: u16,
    ip: Ipv4Addr,
    ttl_secs: u32,
) -> Vec<u8> {
    let q_end = question_end.min(query.len());
    let has_answer = qtype == QTYPE_A;
    let mut r = Vec::with_capacity(q_end + if has_answer { 16 } else { 0 });
    r.extend_from_slice(&query[..2]); // ID
    // QR=1, AA=1, RD copied from query
    r.push(0x84 | (query[2] & 0x01));
    // RA=1, RCODE=NOERROR
    r.push(0x80 | RCODE_NOERROR);
    r.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    r.extend_from_slice(&(has_answer as u16).to_be_bytes()); // ANCOUNT
    r.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    r.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    r.extend_from_slice(&query[12..q_end]);
    if has_answer {
        r.extend_from_slice(&[0xc0, 12]); // Pointer to question name
        r.extend_from_slice(&QTYPE_A.to_be_bytes()); // TYPE A
        r.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        r.extend_from_slice(&ttl_secs.to_be_bytes()); // TTL
        r.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        r.extend_from_slice(&ip.octets()); // RDATA
    }
    r
}

/// Builds a DNS error reply preserving query ID, opcode, RD, and question section.
pub fn build_error_reply(query: &[u8], question_end: usize, rcode: u8) -> Vec<u8> {
    let q_end = question_end.min(query.len()).max(12.min(query.len()));
    let mut r = Vec::with_capacity(q_end);
    r.extend_from_slice(&query[..2]);
    r.push(0x80 | (query[2] & 0x79));
    r.push(0x80 | (rcode & 0x0f));
    if q_end > 12 {
        r.extend_from_slice(&1u16.to_be_bytes());
    } else {
        r.extend_from_slice(&0u16.to_be_bytes());
    }
    r.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    if q_end > 12 {
        r.extend_from_slice(&query[12..q_end]);
    }
    r
}

/// Parses `nameserver` entries from `/etc/resolv.conf` text.
///
/// Preserves host loopback resolvers such as `127.0.0.53` (`systemd-resolved`)
/// while skipping unspecified addresses, link-local IPv6 addresses, and `skip_ip`
/// (to prevent self-relay loops).
pub fn parse_resolv_conf(content: &str, skip_ip: Ipv4Addr) -> Vec<SocketAddr> {
    let mut port = 53u16;
    let mut ips = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("port") => {
                if let Some(p) = parts.next().and_then(|s| s.parse::<u16>().ok()) {
                    if p > 0 {
                        port = p;
                    }
                }
            }
            Some("nameserver") => {
                let Some(token) = parts.next() else { continue };
                if let Ok(ip4) = token.parse::<Ipv4Addr>() {
                    if !ip4.is_unspecified() && ip4 != skip_ip {
                        ips.push(IpAddr::V4(ip4));
                    }
                } else if !token.contains('%') {
                    if let Ok(ip6) = token.parse::<Ipv6Addr>() {
                        if !ip6.is_unspecified() && !ip6.is_unicast_link_local() {
                            ips.push(IpAddr::V6(ip6));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
}

/// Loads upstream DNS servers from `/etc/resolv.conf`, falling back to public resolvers.
pub fn load_host_upstreams(skip_ip: Ipv4Addr) -> Vec<SocketAddr> {
    let path = Path::new("/etc/resolv.conf");
    if let Ok(content) = std::fs::read_to_string(path) {
        let servers = parse_resolv_conf(&content, skip_ip);
        if !servers.is_empty() {
            return servers;
        }
    }
    vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
    ]
}

/// Forwards a DNS wire query to `servers` with Happy-Eyeballs staggering and TCP fallback on `TC=1`.
pub async fn forward_to_upstreams(
    query: &[u8],
    servers: &[SocketAddr],
    stagger: Duration,
    budget: Duration,
) -> Option<Vec<u8>> {
    if servers.is_empty() || query.len() < 12 {
        return None;
    }
    let txid = [query[0], query[1]];
    let deadline = Instant::now() + budget;
    let (tx, mut rx) = mpsc::channel::<Result<Vec<u8>, Vec<u8>>>(servers.len().max(1));
    let mut handles = Vec::with_capacity(servers.len());
    let mut first_err = None;
    let mut completed = 0usize;

    let mut next_idx = 0usize;
    let mut next_launch = Instant::now();

    loop {
        while next_idx < servers.len() && (handles.is_empty() || Instant::now() >= next_launch) {
            let server = servers[next_idx];
            next_idx += 1;
            let q = query.to_vec();
            let tx_i = tx.clone();
            handles.push(tokio::spawn(async move {
                let res = query_single_upstream(&q, txid, server, deadline).await;
                if let Some(outcome) = res {
                    let _ = tx_i.send(outcome).await;
                }
            }));
            next_launch = Instant::now() + stagger;
        }

        if completed >= handles.len() && next_idx >= servers.len() {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let wait_until = if next_idx < servers.len() {
            deadline.min(next_launch)
        } else {
            deadline
        };
        let sleep_dur = wait_until.saturating_duration_since(now);
        match tokio::time::timeout(sleep_dur, rx.recv()).await {
            Ok(Some(Ok(reply))) => {
                for h in handles {
                    h.abort();
                }
                return Some(reply);
            }
            Ok(Some(Err(err_reply))) => {
                completed += 1;
                if first_err.is_none() {
                    first_err = Some(err_reply);
                }
                // Fail over immediately rather than waiting the remaining stagger window.
                next_launch = Instant::now();
            }
            Ok(None) => break,
            Err(_) => {
                if Instant::now() >= deadline {
                    break;
                }
            }
        }
    }

    for h in handles {
        h.abort();
    }
    first_err
}

async fn query_single_upstream(
    query: &[u8],
    txid: [u8; 2],
    server: SocketAddr,
    deadline: Instant,
) -> Option<Result<Vec<u8>, Vec<u8>>> {
    let bind: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(server).await.ok()?;
    sock.send(query).await.ok()?;
    let mut buf = vec![0u8; 4096];
    let remaining = deadline.saturating_duration_since(Instant::now());
    let n = tokio::time::timeout(remaining, sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n < 12 || buf[..2] != txid || (buf[2] & 0x80) == 0 {
        return None;
    }
    buf.truncate(n);
    let rcode = buf[3] & 0x0f;
    if matches!(rcode, RCODE_SERVFAIL | RCODE_REFUSED) {
        return Some(Err(buf));
    }
    // Truncated UDP response (`TC=1`): retry over TCP for the full answer.
    if (buf[2] & 0x02) != 0 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if let Ok(full) = query_upstream_tcp(query, txid, server, rem).await {
            return Some(Ok(full));
        }
    }
    Some(Ok(buf))
}

async fn query_upstream_tcp(
    query: &[u8],
    txid: [u8; 2],
    server: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    if timeout.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "DNS TCP budget exhausted"));
    }
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(server).await?;
        let qlen = u16::try_from(query.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS query too large"))?;
        stream.write_all(&qlen.to_be_bytes()).await?;
        stream.write_all(query).await?;
        stream.flush().await?;
        let mut rlen = [0u8; 2];
        stream.read_exact(&mut rlen).await?;
        let n = u16::from_be_bytes(rlen) as usize;
        if !(12..=65_535).contains(&n) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid DNS TCP length"));
        }
        let mut buf = vec![0u8; n];
        stream.read_exact(&mut buf).await?;
        if buf[..2] != txid || (buf[2] & 0x80) == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "mismatched DNS TCP reply"));
        }
        Ok(buf)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP timeout"))?
}

/// Helper to build a standard single-question DNS wire query (used by tests and probes).
pub fn build_dns_query(txid: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if !label.is_empty() {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    pkt
}

/// Extracts all IPv4 `A` records from the answer section of a simple DNS reply.
pub fn parse_a_answers(msg: &[u8]) -> Vec<Ipv4Addr> {
    let Some(q) = parse_question(msg) else {
        return Vec::new();
    };
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut out = Vec::new();
    let mut i = q.end;
    for _ in 0..ancount {
        if i >= msg.len() {
            break;
        }
        // Skip compressed pointer or label sequence.
        if (msg[i] & 0xc0) == 0xc0 {
            i += 2;
        } else {
            while i < msg.len() && msg[i] != 0 {
                i += 1 + msg[i] as usize;
            }
            i += 1;
        }
        if i + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[i], msg[i + 1]]);
        let rdlen = u16::from_be_bytes([msg[i + 8], msg[i + 9]]) as usize;
        i += 10;
        if i + rdlen > msg.len() {
            break;
        }
        if rtype == QTYPE_A && rdlen == 4 {
            out.push(Ipv4Addr::new(msg[i], msg[i + 1], msg[i + 2], msg[i + 3]));
        }
        i += rdlen;
    }
    out
}
