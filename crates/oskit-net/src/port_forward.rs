//! Inbound host-to-guest port forwarding (`-p host_ip:host_port:guest_port[/tcp|/udp]`).

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::wire::{ETHERNET_HEADER_LEN, MAX_FRAME_LEN};

/// Maximum UDP payload size that fits in a single Ethernet wire frame.
const MAX_INBOUND_UDP_PAYLOAD: usize = MAX_FRAME_LEN - ETHERNET_HEADER_LEN - 20 - 8;
/// Backoff duration after transient resource exhaustion errors (e.g. EMFILE/ENOBUFS).
const TRANSIENT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Transport protocol for an inbound port-forward rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("tcp"),
            Self::Udp => f.write_str("udp"),
        }
    }
}

impl FromStr for Protocol {
    type Err = PortForwardError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            other => Err(PortForwardError::InvalidProtocol(other.to_string())),
        }
    }
}

/// Errors returned while parsing or binding port forwards.
#[derive(Debug, thiserror::Error)]
pub enum PortForwardError {
    #[error("invalid port mapping specification: {0}")]
    InvalidSpec(String),
    #[error("invalid protocol: {0} (expected tcp or udp)")]
    InvalidProtocol(String),
    #[error("failed to bind host port {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: io::Error,
    },
    #[error("virtual network gateway is no longer running")]
    GatewayClosed,
}

/// Specification for binding a host port and forwarding traffic into a guest VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardSpec {
    pub vm_id: String,
    pub host_ip: IpAddr,
    /// Pass `0` to let the OS assign an ephemeral port returned in [`BoundPortForward::actual_host_addr`].
    pub host_port: u16,
    pub guest_ip: Ipv4Addr,
    pub guest_port: u16,
    pub protocol: Protocol,
}

impl PortForwardSpec {
    /// Parses Docker-style `-p` strings:
    /// - `"8080:80"`
    /// - `"8080:80/udp"`
    /// - `"127.0.0.1:0:5432/tcp"`
    /// - `"[::1]:8080:80"` / `"[::]:8080:80/udp"`
    pub fn parse_mapping(
        vm_id: impl Into<String>,
        guest_ip: Ipv4Addr,
        mapping: &str,
    ) -> Result<Self, PortForwardError> {
        let (addr_part, protocol) = match mapping.split_once('/') {
            Some((a, p)) => (a, p.parse::<Protocol>()?),
            None => (mapping, Protocol::Tcp),
        };
        let (host_ip, host_port, guest_port) = if let Some(rest) = addr_part.strip_prefix('[') {
            let (ip_str, after_bracket) = rest
                .split_once(']')
                .ok_or_else(|| PortForwardError::InvalidSpec(mapping.to_string()))?;
            let ports_str = after_bracket
                .strip_prefix(':')
                .ok_or_else(|| PortForwardError::InvalidSpec(mapping.to_string()))?;
            let (hp, gp) = ports_str
                .split_once(':')
                .ok_or_else(|| PortForwardError::InvalidSpec(mapping.to_string()))?;
            if gp.contains(':') {
                return Err(PortForwardError::InvalidSpec(mapping.to_string()));
            }
            let ip6 = ip_str
                .parse::<Ipv6Addr>()
                .map_err(|_| PortForwardError::InvalidSpec(mapping.to_string()))?;
            (
                IpAddr::V6(ip6),
                hp.parse::<u16>()
                    .map_err(|_| PortForwardError::InvalidSpec(mapping.to_string()))?,
                gp.parse::<u16>()
                    .map_err(|_| PortForwardError::InvalidSpec(mapping.to_string()))?,
            )
        } else {
            let parts: Vec<&str> = addr_part.split(':').collect();
            match parts.as_slice() {
                [hp, gp] => (
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    hp.parse::<u16>()
                        .map_err(|_| PortForwardError::InvalidSpec(mapping.to_string()))?,
                    gp.parse::<u16>()
                        .map_err(|_| PortForwardError::InvalidSpec(mapping.to_string()))?,
                ),
                [hip, hp, gp] => (
                    hip.parse::<IpAddr>()
                        .map_err(|_| PortForwardError::InvalidSpec(mapping.to_string()))?,
                    hp.parse::<u16>()
                        .map_err(|_| PortForwardError::InvalidSpec(mapping.to_string()))?,
                    gp.parse::<u16>()
                        .map_err(|_| PortForwardError::InvalidSpec(mapping.to_string()))?,
                ),
                _ => return Err(PortForwardError::InvalidSpec(mapping.to_string())),
            }
        };
        if guest_port == 0 {
            return Err(PortForwardError::InvalidSpec(mapping.to_string()));
        }
        Ok(Self {
            vm_id: vm_id.into(),
            host_ip,
            host_port,
            guest_ip,
            guest_port,
            protocol,
        })
    }
}

/// An active host port listener with its resolved OS-assigned address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundPortForward {
    pub id: u64,
    pub spec: PortForwardSpec,
    /// Actual bound address on the host (reflects the assigned port when `spec.host_port == 0`).
    pub actual_host_addr: SocketAddr,
}

/// Inbound TCP connection command sent from a host listener to the gateway stack.
pub struct InboundTcpCmd {
    pub guest_ip: Ipv4Addr,
    pub guest_port: u16,
    pub stream: TcpStream,
    /// Optional shutdown signal tied to the owning port-forward rule; when triggered,
    /// active TCP relays for this forward are immediately torn down.
    pub cancel_rx: Option<watch::Receiver<bool>>,
}

/// Inbound UDP datagram command sent from a host UDP socket to the gateway stack.
pub struct InboundUdpCmd {
    pub guest_ip: Ipv4Addr,
    pub guest_port: u16,
    pub client_addr: SocketAddr,
    pub host_socket: Arc<UdpSocket>,
    pub payload: Vec<u8>,
}

struct ActiveForward {
    info: BoundPortForward,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

/// Manages host-side TCP and UDP listeners forwarding traffic into guest VMs.
#[derive(Clone, Default)]
pub struct PortForwardManager {
    inner: Arc<Mutex<HashMap<u64, ActiveForward>>>,
    next_id: Arc<AtomicU64>,
}

impl PortForwardManager {
    /// Creates an empty port-forward manager.
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds a host TCP or UDP listener for `spec` and begins forwarding to the gateway.
    pub async fn bind(
        &self,
        spec: PortForwardSpec,
        tcp_cmd_tx: mpsc::Sender<InboundTcpCmd>,
        udp_cmd_tx: mpsc::Sender<InboundUdpCmd>,
    ) -> Result<BoundPortForward, PortForwardError> {
        if spec.guest_port == 0 {
            return Err(PortForwardError::InvalidSpec("guest_port cannot be 0".into()));
        }
        let bind_addr = SocketAddr::new(spec.host_ip, spec.host_port);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (stop_tx, stop_rx) = watch::channel(false);

        let (actual_host_addr, task) = match spec.protocol {
            Protocol::Tcp => {
                let listener = TcpListener::bind(bind_addr)
                    .await
                    .map_err(|source| PortForwardError::Bind { addr: bind_addr, source })?;
                let actual = listener
                    .local_addr()
                    .map_err(|source| PortForwardError::Bind { addr: bind_addr, source })?;
                let guest_ip = spec.guest_ip;
                let guest_port = spec.guest_port;
                let task = tokio::spawn(run_tcp_listener(
                    listener,
                    guest_ip,
                    guest_port,
                    tcp_cmd_tx,
                    stop_rx,
                ));
                (actual, task)
            }
            Protocol::Udp => {
                let socket = Arc::new(
                    UdpSocket::bind(bind_addr)
                        .await
                        .map_err(|source| PortForwardError::Bind { addr: bind_addr, source })?,
                );
                let actual = socket
                    .local_addr()
                    .map_err(|source| PortForwardError::Bind { addr: bind_addr, source })?;
                let guest_ip = spec.guest_ip;
                let guest_port = spec.guest_port;
                let task = tokio::spawn(run_udp_listener(
                    socket,
                    guest_ip,
                    guest_port,
                    udp_cmd_tx,
                    stop_rx,
                ));
                (actual, task)
            }
        };

        let info = BoundPortForward {
            id,
            spec,
            actual_host_addr,
        };
        debug!(
            id,
            vm_id = %info.spec.vm_id,
            host = %info.actual_host_addr,
            guest = %SocketAddr::from((info.spec.guest_ip, info.spec.guest_port)),
            proto = %info.spec.protocol,
            "bound port forward"
        );
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).insert(
            id,
            ActiveForward {
                info: info.clone(),
                stop_tx,
                task,
            },
        );
        Ok(info)
    }

    /// Lists all active port forwards.
    pub async fn list(&self) -> Vec<BoundPortForward> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|f| f.info.clone())
            .collect()
    }

    /// Lists active port forwards belonging to `vm_id`.
    pub async fn list_for_vm(&self, vm_id: &str) -> Vec<BoundPortForward> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|f| f.info.spec.vm_id == vm_id)
            .map(|f| f.info.clone())
            .collect()
    }

    /// Stops and removes a single port forward by ID (and interrupts active TCP connections).
    pub async fn remove(&self, id: u64) -> Option<BoundPortForward> {
        let entry = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id)?;
        let _ = entry.stop_tx.send(true);
        let _ = entry.task.await;
        Some(entry.info)
    }

    /// Stops and releases all host listeners bound for `vm_id`.
    pub async fn remove_for_vm(&self, vm_id: &str) {
        let removed: Vec<ActiveForward> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<u64> = guard
                .iter()
                .filter(|(_, f)| f.info.spec.vm_id == vm_id)
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter().filter_map(|id| guard.remove(&id)).collect()
        };
        for entry in removed {
            let _ = entry.stop_tx.send(true);
            let _ = entry.task.await;
        }
    }

    /// Stops and releases every active port forward listener.
    pub async fn shutdown_all(&self) {
        let all: Vec<ActiveForward> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, f)| f).collect()
        };
        for entry in all {
            let _ = entry.stop_tx.send(true);
            let _ = entry.task.await;
        }
    }

    /// Synchronously cancels and aborts every active port forward listener (safe to call from `Drop`).
    pub fn shutdown_all_sync(&self) {
        let all: Vec<ActiveForward> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, f)| f).collect()
        };
        for entry in all {
            let _ = entry.stop_tx.send(true);
            entry.task.abort();
        }
    }
}

fn is_fatal_socket_error(e: &io::Error) -> bool {
    #[cfg(unix)]
    {
        if let Some(code) = e.raw_os_error() {
            return matches!(code, libc::EBADF | libc::EINVAL | libc::ENOTSOCK);
        }
    }
    #[cfg(windows)]
    {
        if let Some(code) = e.raw_os_error() {
            // WSAEBADF (10009), WSAEINVAL (10022), WSAENOTSOCK (10038)
            return matches!(code, 10009 | 10022 | 10038);
        }
    }
    let _ = e;
    false
}

fn needs_backoff_error(e: &io::Error) -> bool {
    if matches!(e.kind(), io::ErrorKind::OutOfMemory) {
        return true;
    }
    #[cfg(unix)]
    {
        if let Some(code) = e.raw_os_error() {
            return matches!(code, libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM);
        }
    }
    #[cfg(windows)]
    {
        if let Some(code) = e.raw_os_error() {
            // WSAEMFILE (10024), WSAENOBUFS (10055)
            return matches!(code, 10024 | 10055);
        }
    }
    false
}

async fn sleep_or_stop(dur: Duration, stop_rx: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        res = stop_rx.changed() => res.is_err() || *stop_rx.borrow(),
        _ = tokio::time::sleep(dur) => *stop_rx.borrow(),
    }
}

async fn run_tcp_listener(
    listener: TcpListener,
    guest_ip: Ipv4Addr,
    guest_port: u16,
    tcp_cmd_tx: mpsc::Sender<InboundTcpCmd>,
    mut stop_rx: watch::Receiver<bool>,
) {
    loop {
        if *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let _ = crate::wire::configure_fast_tcp(&stream);
                        let cmd = InboundTcpCmd {
                            guest_ip,
                            guest_port,
                            stream,
                            cancel_rx: Some(stop_rx.clone()),
                        };
                        tokio::select! {
                            res = stop_rx.changed() => {
                                if res.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            send_res = tcp_cmd_tx.send(cmd) => {
                                if send_res.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) if is_fatal_socket_error(&e) => {
                        warn!(error = %e, %guest_ip, guest_port, "port forward TCP listener fatal error");
                        break;
                    }
                    Err(e) => {
                        warn!(error = %e, %guest_ip, guest_port, "transient port forward TCP accept error; continuing");
                        let backoff = if needs_backoff_error(&e) {
                            TRANSIENT_ERROR_BACKOFF
                        } else {
                            Duration::from_millis(5)
                        };
                        if sleep_or_stop(backoff, &mut stop_rx).await {
                            break;
                        }
                    }
                }
            }
        }
    }
}

async fn run_udp_listener(
    socket: Arc<UdpSocket>,
    guest_ip: Ipv4Addr,
    guest_port: u16,
    udp_cmd_tx: mpsc::Sender<InboundUdpCmd>,
    mut stop_rx: watch::Receiver<bool>,
) {
    // Accommodates jumbo UDP payloads up to wire limit (+1 to detect oversized datagrams).
    let mut buf = vec![0u8; MAX_INBOUND_UDP_PAYLOAD + 1];
    loop {
        if *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            recv = socket.recv_from(&mut buf) => {
                match recv {
                    Ok((n, client_addr)) => {
                        if n > MAX_INBOUND_UDP_PAYLOAD {
                            trace!(n, max = MAX_INBOUND_UDP_PAYLOAD, %guest_ip, guest_port, "dropping oversized inbound UDP datagram");
                            continue;
                        }
                        let cmd = InboundUdpCmd {
                            guest_ip,
                            guest_port,
                            client_addr,
                            host_socket: Arc::clone(&socket),
                            payload: buf[..n].to_vec(),
                        };
                        tokio::select! {
                            res = stop_rx.changed() => {
                                if res.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            send_res = udp_cmd_tx.send(cmd) => {
                                if send_res.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) if is_fatal_socket_error(&e) => {
                        warn!(error = %e, %guest_ip, guest_port, "port forward UDP listener fatal error");
                        break;
                    }
                    Err(e) => {
                        // Ignore transient errors such as Windows WSAECONNRESET (10054) from prior ICMP unreachable.
                        if e.kind() == io::ErrorKind::ConnectionReset || e.raw_os_error() == Some(10054) {
                            trace!(error = %e, %guest_ip, guest_port, "ignoring transient UDP WSAECONNRESET");
                            continue;
                        }
                        warn!(error = %e, %guest_ip, guest_port, "transient port forward UDP recv error; continuing");
                        let backoff = if needs_backoff_error(&e) {
                            TRANSIENT_ERROR_BACKOFF
                        } else {
                            Duration::from_millis(5)
                        };
                        if sleep_or_stop(backoff, &mut stop_rx).await {
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mapping_ipv4_and_ipv6_specs() {
        let guest = Ipv4Addr::new(10, 88, 0, 10);

        let v6_loopback =
            PortForwardSpec::parse_mapping("vm1", guest, "[::1]:8080:80").unwrap();
        assert_eq!(v6_loopback.host_ip, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(v6_loopback.host_port, 8080);
        assert_eq!(v6_loopback.guest_port, 80);
        assert_eq!(v6_loopback.protocol, Protocol::Tcp);

        let v6_any_udp =
            PortForwardSpec::parse_mapping("vm1", guest, "[::]:0:5353/udp").unwrap();
        assert_eq!(v6_any_udp.host_ip, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(v6_any_udp.host_port, 0);
        assert_eq!(v6_any_udp.guest_port, 5353);
        assert_eq!(v6_any_udp.protocol, Protocol::Udp);

        let v4_default = PortForwardSpec::parse_mapping("vm1", guest, "9000:90").unwrap();
        assert_eq!(v4_default.host_ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(v4_default.host_port, 9000);
        assert_eq!(v4_default.guest_port, 90);

        // Invalid IPv6 / bracketed / zero-guest-port specs must fail cleanly.
        assert!(PortForwardSpec::parse_mapping("vm1", guest, "[::1]:8080").is_err());
        assert!(PortForwardSpec::parse_mapping("vm1", guest, "[::1]:8080:0").is_err());
        assert!(PortForwardSpec::parse_mapping("vm1", guest, "[127.0.0.1]:8080:80").is_err());
        assert!(PortForwardSpec::parse_mapping("vm1", guest, "::1:8080:80").is_err());
        assert!(PortForwardSpec::parse_mapping("vm1", guest, "[::1]:8080:80:90").is_err());
    }

    #[tokio::test]
    async fn watch_sender_drop_exits_listeners_without_busy_loop() {
        let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let (tcp_tx, _tcp_rx) = mpsc::channel(4);
        let (stop_tx_tcp, stop_rx_tcp) = watch::channel(false);
        let tcp_task = tokio::spawn(run_tcp_listener(
            tcp_listener,
            Ipv4Addr::new(10, 88, 0, 10),
            80,
            tcp_tx,
            stop_rx_tcp,
        ));

        let udp_socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let udp_addr = udp_socket.local_addr().unwrap();
        let (udp_tx, _udp_rx) = mpsc::channel(4);
        let (stop_tx_udp, stop_rx_udp) = watch::channel(false);
        let udp_task = tokio::spawn(run_udp_listener(
            udp_socket,
            Ipv4Addr::new(10, 88, 0, 10),
            53,
            udp_tx,
            stop_rx_udp,
        ));

        // Drop senders without sending `true` -> both tasks must exit immediately (no 100% CPU loop).
        drop(stop_tx_tcp);
        drop(stop_tx_udp);

        tokio::time::timeout(Duration::from_millis(500), tcp_task)
            .await
            .expect("TCP listener must exit when watch sender drops")
            .unwrap();
        tokio::time::timeout(Duration::from_millis(500), udp_task)
            .await
            .expect("UDP listener must exit when watch sender drops")
            .unwrap();

        // Ports must be released immediately after exit.
        assert!(TcpListener::bind(tcp_addr).await.is_ok());
        assert!(UdpSocket::bind(udp_addr).await.is_ok());
    }
}
