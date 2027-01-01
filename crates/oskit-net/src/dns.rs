//! Embedded Split-Horizon DNS server (`:53` UDP and TCP) with per-network
//! dynamic service discovery and async upstream forwarding.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(not(target_os = "windows"))]
use std::path::Path;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};
#[cfg(not(target_os = "windows"))]
use std::time::SystemTime;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};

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
/// Maximum concurrent in-flight upstream DNS queries per resolver.
pub const MAX_CONCURRENT_UPSTREAM_DNS: usize = 128;
/// Maximum number of upstream servers queried per single request.
const MAX_UPSTREAM_SERVERS_PER_QUERY: usize = 8;
/// Minimum interval between stat/probe checks on host DNS configuration.
#[cfg(not(target_os = "windows"))]
const UPSTREAM_CHECK_COOLDOWN: Duration = Duration::from_secs(2);
/// Cache TTL for OS-command DNS discovery (macOS `scutil` / Windows `netsh`).
#[cfg(any(target_os = "macos", target_os = "windows"))]
const OS_DNS_PROBE_TTL: Duration = Duration::from_secs(30);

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
        let short_raw: String = container_id.chars().take(12).collect();
        let entry = DnsEntry {
            ip,
            name: normalize_dns_name(name),
            short_id: normalize_dns_name(&short_raw),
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
        if let Some(entry) = guard.get_mut(network_id).and_then(|n| n.get_mut(vm_id))
            && !entry.aliases.iter().any(|a| a == &norm) {
                entry.aliases.push(norm);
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
    upstream_sem: Arc<Semaphore>,
}

impl DnsResolver {
    /// Creates a resolver using `registry` and either explicit `upstream_override`
    /// or the host's DNS configuration (with public fallback).
    pub fn new(
        registry: DnsRegistry,
        gateway_ip: Ipv4Addr,
        upstream_override: Option<Vec<SocketAddr>>,
    ) -> Self {
        Self::with_max_concurrent_upstreams(
            registry,
            gateway_ip,
            upstream_override,
            MAX_CONCURRENT_UPSTREAM_DNS,
        )
    }

    /// Creates a resolver with an explicit upper bound on concurrent in-flight upstream queries.
    pub fn with_max_concurrent_upstreams(
        registry: DnsRegistry,
        gateway_ip: Ipv4Addr,
        upstream_override: Option<Vec<SocketAddr>>,
        max_concurrent_upstreams: usize,
    ) -> Self {
        Self {
            registry,
            upstream_override,
            gateway_ip,
            upstream_sem: Arc::new(Semaphore::new(max_concurrent_upstreams.max(1))),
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

        // Bound concurrent in-flight upstream queries to prevent FD/task exhaustion.
        let _permit = match tokio::time::timeout(
            Duration::from_millis(200),
            self.upstream_sem.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            _ => return Some(build_error_reply(query, q.end, RCODE_SERVFAIL)),
        };

        let servers = self
            .upstream_override
            .clone()
            .unwrap_or_else(|| load_host_upstreams(self.gateway_ip));
        let bounded_servers = &servers[..servers.len().min(MAX_UPSTREAM_SERVERS_PER_QUERY)];
        match forward_to_upstreams(query, bounded_servers, UPSTREAM_STAGGER, UPSTREAM_BUDGET).await {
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
    let id0 = query.first().copied().unwrap_or(0);
    let id1 = query.get(1).copied().unwrap_or(0);
    let flags0 = query.get(2).copied().unwrap_or(0);
    let q_slice = if query.len() >= 12 && question_end > 12 {
        &query[12..question_end.min(query.len())]
    } else {
        &[]
    };
    let has_question = !q_slice.is_empty();
    let has_answer = has_question && qtype == QTYPE_A;
    let mut r = Vec::with_capacity(12 + q_slice.len() + if has_answer { 16 } else { 0 });
    r.push(id0);
    r.push(id1);
    // QR=1, AA=1, RD copied from query
    r.push(0x84 | (flags0 & 0x01));
    // RA=1, RCODE=NOERROR
    r.push(0x80 | RCODE_NOERROR);
    r.extend_from_slice(&(has_question as u16).to_be_bytes()); // QDCOUNT
    r.extend_from_slice(&(has_answer as u16).to_be_bytes()); // ANCOUNT
    r.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    r.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    r.extend_from_slice(q_slice);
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
    let id0 = query.first().copied().unwrap_or(0);
    let id1 = query.get(1).copied().unwrap_or(0);
    let flags0 = query.get(2).copied().unwrap_or(0);
    let q_slice = if query.len() >= 12 && question_end > 12 {
        &query[12..question_end.min(query.len())]
    } else {
        &[]
    };
    let mut r = Vec::with_capacity(12 + q_slice.len());
    r.push(id0);
    r.push(id1);
    r.push(0x80 | (flags0 & 0x79));
    r.push(0x80 | (rcode & 0x0f));
    r.extend_from_slice(&((!q_slice.is_empty()) as u16).to_be_bytes());
    r.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    r.extend_from_slice(q_slice);
    r
}

/// Ensures a DNS reply fits within `max_udp_len` bytes for UDP delivery.
///
/// If `reply.len() > max_udp_len`, returns a valid truncated response with `TC=1`
/// (preserving the header and question section when it fits) so stub resolvers
/// cleanly fall back to DNS-over-TCP instead of dropping the link.
pub fn truncate_dns_udp_reply(reply: &[u8], max_udp_len: usize) -> Vec<u8> {
    if reply.len() <= max_udp_len || reply.len() < 12 || max_udp_len < 12 {
        return reply.to_vec();
    }
    let q_end = parse_question(reply)
        .filter(|q| q.qdcount >= 1 && q.end <= max_udp_len)
        .map(|q| q.end)
        .unwrap_or(12);
    let mut out = Vec::with_capacity(q_end);
    out.extend_from_slice(&reply[..12]);
    // Set QR=1 and TC=1 (truncated).
    out[2] |= 0x82;
    let qdcount: u16 = if q_end > 12 { 1 } else { 0 };
    out[4..6].copy_from_slice(&qdcount.to_be_bytes());
    out[6..12].fill(0); // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    if q_end > 12 {
        out.extend_from_slice(&reply[12..q_end]);
    }
    out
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
                if let Some(p) = parts.next().and_then(|s| s.parse::<u16>().ok())
                    && p > 0 {
                        port = p;
                    }
            }
            Some("nameserver") => {
                let Some(token) = parts.next() else { continue };
                if let Ok(ip4) = token.parse::<Ipv4Addr>() {
                    if !ip4.is_unspecified() && ip4 != skip_ip {
                        ips.push(IpAddr::V4(ip4));
                    }
                } else if !token.contains('%')
                    && let Ok(ip6) = token.parse::<Ipv6Addr>()
                        && !ip6.is_unspecified() && !ip6.is_unicast_link_local() {
                            ips.push(IpAddr::V6(ip6));
                        }
            }
            _ => {}
        }
    }
    ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
}

/// Parses `nameserver[N] : <ip>` entries from macOS `scutil --dns` output.
pub fn parse_scutil_dns(content: &str, skip_ip: Ipv4Addr) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut in_scoped_section = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.starts_with("DNS configuration (for scoped queries)") {
            in_scoped_section = true;
            continue;
        }
        if in_scoped_section {
            continue;
        }
        if let Some(rest) = line.strip_prefix("nameserver[") {
            let Some((_, rhs)) = rest.split_once(':') else {
                continue;
            };
            let token = rhs.trim();
            if let Ok(ip4) = token.parse::<Ipv4Addr>() {
                if !ip4.is_unspecified() && ip4 != skip_ip {
                    let addr = SocketAddr::new(IpAddr::V4(ip4), 53);
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
            } else if !token.contains('%')
                && let Ok(ip6) = token.parse::<Ipv6Addr>()
                && !ip6.is_unspecified()
                && !ip6.is_unicast_link_local()
            {
                let addr = SocketAddr::new(IpAddr::V6(ip6), 53);
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
    }
    out
}

/// Parses IPv4/IPv6 DNS server addresses from Windows `netsh` / `ipconfig` / PowerShell output.
pub fn parse_windows_dns_output(content: &str, skip_ip: Ipv4Addr) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for raw_line in content.lines() {
        for token in raw_line.split_whitespace() {
            let cleaned = token.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
            if cleaned.is_empty() || cleaned.contains('%') {
                continue;
            }
            if let Ok(ip4) = cleaned.parse::<Ipv4Addr>() {
                if !ip4.is_unspecified() && ip4 != skip_ip {
                    let addr = SocketAddr::new(IpAddr::V4(ip4), 53);
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
            } else if cleaned.contains(':')
                && let Ok(ip6) = cleaned.parse::<Ipv6Addr>()
                && !ip6.is_unspecified()
                && !ip6.is_unicast_link_local()
            {
                let addr = SocketAddr::new(IpAddr::V6(ip6), 53);
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
    }
    out
}

fn default_fallback_upstreams() -> Vec<SocketAddr> {
    vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
    ]
}

fn filter_skip_ip(servers: &[SocketAddr], skip_ip: Ipv4Addr) -> Vec<SocketAddr> {
    let filtered: Vec<SocketAddr> = servers
        .iter()
        .copied()
        .filter(|addr| addr.ip() != IpAddr::V4(skip_ip))
        .collect();
    if filtered.is_empty() {
        default_fallback_upstreams()
    } else {
        filtered
    }
}

#[derive(Debug)]
struct CachedUpstreams {
    #[cfg(not(target_os = "windows"))]
    file_stamp: Option<(Option<SystemTime>, u64)>,
    last_checked: Instant,
    servers: Vec<SocketAddr>,
}

#[cfg(not(target_os = "windows"))]
fn file_stamp(path: &Path) -> Option<(Option<SystemTime>, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok(), meta.len()))
}

#[cfg(target_os = "macos")]
fn probe_macos_scutil_upstreams() -> Vec<SocketAddr> {
    let Ok(output) = std::process::Command::new("scutil")
        .arg("--dns")
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    parse_scutil_dns(&String::from_utf8_lossy(&output.stdout), Ipv4Addr::UNSPECIFIED)
}

#[cfg(target_os = "windows")]
fn probe_windows_upstreams() -> Vec<SocketAddr> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    if let Ok(output) = std::process::Command::new("netsh")
        .args(["interface", "ip", "show", "dnsservers"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if output.status.success() {
            let parsed = parse_windows_dns_output(
                &String::from_utf8_lossy(&output.stdout),
                Ipv4Addr::UNSPECIFIED,
            );
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    Vec::new()
}

/// Loads upstream DNS servers from the host OS configuration with mtime-based caching,
/// falling back to public resolvers when none are found.
pub fn load_host_upstreams(skip_ip: Ipv4Addr) -> Vec<SocketAddr> {
    static CACHE: OnceLock<RwLock<Option<CachedUpstreams>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(None));
    let now = Instant::now();

    #[cfg(not(target_os = "windows"))]
    {
        let path = Path::new("/etc/resolv.conf");
        if let Ok(guard) = cache.read()
            && let Some(entry) = guard.as_ref()
            && now.saturating_duration_since(entry.last_checked) < UPSTREAM_CHECK_COOLDOWN
        {
            return filter_skip_ip(&entry.servers, skip_ip);
        }

        let current_stamp = file_stamp(path);
        if let Ok(mut guard) = cache.write() {
            if let Some(entry) = guard.as_mut() {
                let same_file = current_stamp.is_some() && entry.file_stamp == current_stamp;
                #[cfg(target_os = "macos")]
                let fresh_os_probe = current_stamp.is_none()
                    && now.saturating_duration_since(entry.last_checked) < OS_DNS_PROBE_TTL;
                #[cfg(not(target_os = "macos"))]
                let fresh_os_probe = false;

                if same_file || fresh_os_probe {
                    entry.last_checked = now;
                    return filter_skip_ip(&entry.servers, skip_ip);
                }
            }

            let mut servers = std::fs::read_to_string(path)
                .ok()
                .map(|c| parse_resolv_conf(&c, Ipv4Addr::UNSPECIFIED))
                .unwrap_or_default();

            #[cfg(target_os = "macos")]
            if servers.is_empty() {
                servers = probe_macos_scutil_upstreams();
            }

            if servers.is_empty() {
                servers = default_fallback_upstreams();
            }

            let out = filter_skip_ip(&servers, skip_ip);
            *guard = Some(CachedUpstreams {
                file_stamp: current_stamp,
                last_checked: now,
                servers,
            });
            return out;
        }
        default_fallback_upstreams()
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(guard) = cache.read()
            && let Some(entry) = guard.as_ref()
            && now.saturating_duration_since(entry.last_checked) < OS_DNS_PROBE_TTL
        {
            return filter_skip_ip(&entry.servers, skip_ip);
        }
        if let Ok(mut guard) = cache.write() {
            if let Some(entry) = guard.as_ref()
                && now.saturating_duration_since(entry.last_checked) < OS_DNS_PROBE_TTL
            {
                return filter_skip_ip(&entry.servers, skip_ip);
            }
            let mut servers = probe_windows_upstreams();
            if servers.is_empty() {
                servers = default_fallback_upstreams();
            }
            let out = filter_skip_ip(&servers, skip_ip);
            *guard = Some(CachedUpstreams {
                last_checked: now,
                servers,
            });
            return out;
        }
        default_fallback_upstreams()
    }
}

enum UpstreamOutcome {
    Ok(Vec<u8>),
    ErrReply(Vec<u8>),
    Failed,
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
    let (tx, mut rx) = mpsc::channel::<UpstreamOutcome>(servers.len().max(1));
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
                let outcome = match query_single_upstream(&q, txid, server, deadline).await {
                    Some(Ok(reply)) => UpstreamOutcome::Ok(reply),
                    Some(Err(err_reply)) => UpstreamOutcome::ErrReply(err_reply),
                    None => UpstreamOutcome::Failed,
                };
                let _ = tx_i.send(outcome).await;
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
            Ok(Some(UpstreamOutcome::Ok(reply))) => {
                for h in handles {
                    h.abort();
                }
                return Some(reply);
            }
            Ok(Some(UpstreamOutcome::ErrReply(err_reply))) => {
                completed += 1;
                if first_err.is_none() {
                    first_err = Some(err_reply);
                }
                // Fail over immediately rather than waiting the remaining stagger window.
                next_launch = Instant::now();
            }
            Ok(Some(UpstreamOutcome::Failed)) => {
                completed += 1;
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

fn skip_dns_name(msg: &[u8], mut i: usize) -> Option<usize> {
    let mut steps = 0usize;
    while i < msg.len() {
        steps += 1;
        if steps > 128 {
            return None;
        }
        let len = msg[i];
        if len == 0 {
            return Some(i + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if i + 2 > msg.len() {
                return None;
            }
            return Some(i + 2);
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        i = i.checked_add(1 + len as usize)?;
    }
    None
}

/// Extracts all IPv4 `A` records from the answer section of a DNS reply,
/// properly handling label sequences, compression pointers, and mixed label+pointer names.
pub fn parse_a_answers(msg: &[u8]) -> Vec<Ipv4Addr> {
    let Some(q) = parse_question(msg) else {
        return Vec::new();
    };
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut out = Vec::new();
    let mut i = q.end;
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(msg, i) else {
            break;
        };
        i = next;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_registry_non_ascii_container_id_does_not_panic() {
        let reg = DnsRegistry::new();
        let ip = Ipv4Addr::new(10, 88, 0, 55);
        // Multi-byte UTF-8 container IDs where byte index 12 lands inside a char.
        reg.register(
            "net-1",
            "vm-zh",
            "数据库服务",
            "容器名称一二三四五六七八九十",
            ip,
            &["缓存".to_string()],
        );
        assert_eq!(reg.lookup("net-1", "数据库服务"), Some(ip));
        assert_eq!(reg.lookup("net-1", "容器名称一二三四五六七八"), Some(ip));
        assert_eq!(reg.lookup("net-1", "缓存"), Some(ip));

        reg.register(
            "net-1",
            "vm-emoji",
            "app",
            "αβγδεζηθικλμνξο",
            Ipv4Addr::new(10, 88, 0, 56),
            &[],
        );
        assert_eq!(
            reg.lookup("net-1", "αβγδεζηθικλμ"),
            Some(Ipv4Addr::new(10, 88, 0, 56))
        );
    }

    #[test]
    fn short_packet_builders_never_panic() {
        for len in 0..=14 {
            let short = vec![0xab; len];
            for q_end in [0usize, 1, 5, 11, 12, 13, 100] {
                let r1 = build_synthetic_ipv4_reply(
                    &short,
                    q_end,
                    QTYPE_A,
                    Ipv4Addr::new(10, 88, 0, 2),
                    60,
                );
                assert!(r1.len() >= 12);
                let r2 = build_error_reply(&short, q_end, RCODE_FORMERR);
                assert!(r2.len() >= 12);
            }
        }
    }

    #[test]
    fn parse_a_answers_handles_mixed_label_and_compression_pointer() {
        // Question: example.com (offset 12 = \x07example\x03com\x00)
        let q = build_dns_query(0x1234, "example.com", QTYPE_A);
        let mut reply = q.clone();
        reply[2] = 0x81; // QR=1, RD=1
        reply[3] = 0x80; // RA=1, NOERROR
        reply[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT = 2

        // Answer 1: mixed label + compression pointer: \x03www + 0xc0 0x0c -> www.example.com
        reply.extend_from_slice(&[3, b'w', b'w', b'w', 0xc0, 12]);
        reply.extend_from_slice(&QTYPE_A.to_be_bytes());
        reply.extend_from_slice(&1u16.to_be_bytes()); // IN
        reply.extend_from_slice(&60u32.to_be_bytes()); // TTL
        reply.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        reply.extend_from_slice(&[203, 0, 113, 42]);

        // Answer 2: pure compression pointer 0xc0 0x0c -> example.com
        reply.extend_from_slice(&[0xc0, 12]);
        reply.extend_from_slice(&QTYPE_A.to_be_bytes());
        reply.extend_from_slice(&1u16.to_be_bytes());
        reply.extend_from_slice(&60u32.to_be_bytes());
        reply.extend_from_slice(&4u16.to_be_bytes());
        reply.extend_from_slice(&[203, 0, 113, 43]);

        let ips = parse_a_answers(&reply);
        assert_eq!(
            ips,
            vec![
                Ipv4Addr::new(203, 0, 113, 42),
                Ipv4Addr::new(203, 0, 113, 43),
            ]
        );
    }

    #[test]
    fn parse_scutil_and_windows_dns_outputs() {
        let scutil = r#"
DNS configuration
resolver #1
  nameserver[0] : 10.88.0.1
  nameserver[1] : 192.168.1.1
  nameserver[2] : fe80::1%en0
  nameserver[3] : 2606:4700:4700::1111
DNS configuration (for scoped queries)
resolver #1
  nameserver[0] : 10.0.0.53
"#;
        let mac_servers = parse_scutil_dns(scutil, Ipv4Addr::new(10, 88, 0, 1));
        assert_eq!(
            mac_servers,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 53),
                SocketAddr::new(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()), 53),
            ]
        );

        let netsh = r#"
Configuration for interface "Ethernet"
    Statically Configured DNS Servers:    10.88.0.1
                                          192.168.50.1
                                          1.1.1.1
"#;
        let win_servers = parse_windows_dns_output(netsh, Ipv4Addr::new(10, 88, 0, 1));
        assert_eq!(
            win_servers,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1)), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            ]
        );
    }

    #[test]
    fn truncate_dns_udp_reply_sets_tc_bit() {
        let q = build_dns_query(0x55aa, "huge.example.test", QTYPE_A);
        let mut huge = q.clone();
        huge[2] = 0x81;
        huge[3] = 0x80;
        huge[6..8].copy_from_slice(&100u16.to_be_bytes());
        huge.resize(18_000, 0x11);

        let truncated = truncate_dns_udp_reply(&huge, 8972);
        assert!(truncated.len() <= 8972);
        assert_eq!(&truncated[..2], &0x55aau16.to_be_bytes());
        assert_ne!(truncated[2] & 0x02, 0, "TC bit must be set");
        assert_eq!(u16::from_be_bytes([truncated[6], truncated[7]]), 0);
        let parsed = parse_question(&truncated).unwrap();
        assert_eq!(parsed.name, "huge.example.test");
    }

    #[tokio::test]
    async fn fast_fail_all_upstreams_returns_servfail_immediately() {
        // Bind and immediately drop two localhost UDP sockets so packets trigger immediate ICMP port unreachable
        // (or spawn SERVFAIL-returning mock servers so behavior is deterministic across kernels/firewalls).
        let mut addrs = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            addrs.push(sock.local_addr().unwrap());
            tasks.push(tokio::spawn(async move {
                let mut buf = [0u8; 512];
                if let Ok((n, from)) = sock.recv_from(&mut buf).await {
                    let q = parse_question(&buf[..n]).unwrap();
                    let err = build_error_reply(&buf[..n], q.end, RCODE_SERVFAIL);
                    let _ = sock.send_to(&err, from).await;
                }
            }));
        }

        let resolver = DnsResolver::new(DnsRegistry::new(), Ipv4Addr::new(10, 88, 0, 1), Some(addrs));
        let query = build_dns_query(0x9999, "fail.example.test", QTYPE_A);
        let t0 = Instant::now();
        let reply = resolver
            .resolve_query(&query, "net-1", Ipv4Addr::new(10, 88, 0, 2), true)
            .await
            .expect("SERVFAIL reply");
        let elapsed = t0.elapsed();
        assert_eq!(reply[3] & 0x0f, RCODE_SERVFAIL);
        assert!(
            elapsed < Duration::from_millis(500),
            "fast-failing upstreams took {elapsed:?} instead of returning immediately"
        );
        for t in tasks {
            t.abort();
        }
    }

    #[tokio::test]
    async fn fast_fail_on_network_error_returns_immediately_without_2400ms_wait() {
        // Mock upstream that replies with garbage (triggers `None` in query_single_upstream -> UpstreamOutcome::Failed).
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = sock.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((_n, from)) = sock.recv_from(&mut buf).await {
                // Send 4-byte malformed reply -> query_single_upstream returns None -> UpstreamOutcome::Failed.
                let _ = sock.send_to(&[0, 0, 0, 0], from).await;
            }
        });

        let resolver = DnsResolver::new(
            DnsRegistry::new(),
            Ipv4Addr::new(10, 88, 0, 1),
            Some(vec![addr]),
        );
        let query = build_dns_query(0x1111, "malformed.example.test", QTYPE_A);
        let t0 = Instant::now();
        let reply = resolver
            .resolve_query(&query, "net-1", Ipv4Addr::new(10, 88, 0, 2), true)
            .await
            .expect("SERVFAIL reply");
        let elapsed = t0.elapsed();
        assert_eq!(reply[3] & 0x0f, RCODE_SERVFAIL);
        assert!(
            elapsed < Duration::from_millis(500),
            "UpstreamOutcome::Failed should return immediately, took {elapsed:?}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn upstream_concurrency_semaphore_caps_inflight_queries() {
        // Silent blackhole upstream: never replies.
        let blackhole = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = blackhole.local_addr().unwrap();

        let resolver = DnsResolver::with_max_concurrent_upstreams(
            DnsRegistry::new(),
            Ipv4Addr::new(10, 88, 0, 1),
            Some(vec![addr]),
            1,
        );
        let q1 = build_dns_query(1, "slow1.example.test", QTYPE_A);
        let q2 = build_dns_query(2, "slow2.example.test", QTYPE_A);

        let r1 = resolver.clone();
        let holder = tokio::spawn(async move {
            r1.resolve_query(&q1, "net-1", Ipv4Addr::new(10, 88, 0, 2), true)
                .await
        });

        // Give holder a moment to acquire the single permit.
        tokio::time::sleep(Duration::from_millis(30)).await;

        let t0 = Instant::now();
        let second = resolver
            .resolve_query(&q2, "net-1", Ipv4Addr::new(10, 88, 0, 2), true)
            .await
            .expect("SERVFAIL when semaphore exhausted");
        let elapsed = t0.elapsed();
        assert_eq!(second[3] & 0x0f, RCODE_SERVFAIL);
        assert!(
            elapsed < Duration::from_millis(600),
            "excess concurrent DNS query should fail fast on semaphore timeout, took {elapsed:?}"
        );
        holder.abort();
        drop(blackhole);
    }
}
