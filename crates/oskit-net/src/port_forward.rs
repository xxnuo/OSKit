//! Inbound host-to-guest port forwarding (`-p host_ip:host_port:guest_port[/tcp|/udp]`).

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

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
    pub fn parse_mapping(
        vm_id: impl Into<String>,
        guest_ip: Ipv4Addr,
        mapping: &str,
    ) -> Result<Self, PortForwardError> {
        let (addr_part, protocol) = match mapping.split_once('/') {
            Some((a, p)) => (a, p.parse::<Protocol>()?),
            None => (mapping, Protocol::Tcp),
        };
        let parts: Vec<&str> = addr_part.split(':').collect();
        let (host_ip, host_port, guest_port) = match parts.as_slice() {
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
        self.inner.lock().await.insert(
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
            .await
            .values()
            .map(|f| f.info.clone())
            .collect()
    }

    /// Lists active port forwards belonging to `vm_id`.
    pub async fn list_for_vm(&self, vm_id: &str) -> Vec<BoundPortForward> {
        self.inner
            .lock()
            .await
            .values()
            .filter(|f| f.info.spec.vm_id == vm_id)
            .map(|f| f.info.clone())
            .collect()
    }

    /// Stops and removes a single port forward by ID.
    pub async fn remove(&self, id: u64) -> Option<BoundPortForward> {
        let entry = self.inner.lock().await.remove(&id)?;
        let _ = entry.stop_tx.send(true);
        let _ = entry.task.await;
        Some(entry.info)
    }

    /// Stops and releases all host listeners bound for `vm_id`.
    pub async fn remove_for_vm(&self, vm_id: &str) {
        let removed: Vec<ActiveForward> = {
            let mut guard = self.inner.lock().await;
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
            let mut guard = self.inner.lock().await;
            guard.drain().map(|(_, f)| f).collect()
        };
        for entry in all {
            let _ = entry.stop_tx.send(true);
            let _ = entry.task.await;
        }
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
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let _ = crate::wire::configure_fast_tcp(&stream);
                        if tcp_cmd_tx
                            .send(InboundTcpCmd {
                                guest_ip,
                                guest_port,
                                stream,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, %guest_ip, guest_port, "port forward TCP accept error");
                        break;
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
    // Accommodates jumbo UDP payloads up to MTU 9000.
    let mut buf = vec![0u8; 16_384];
    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            recv = socket.recv_from(&mut buf) => {
                match recv {
                    Ok((n, client_addr)) => {
                        if udp_cmd_tx
                            .send(InboundUdpCmd {
                                guest_ip,
                                guest_port,
                                client_addr,
                                host_socket: Arc::clone(&socket),
                                payload: buf[..n].to_vec(),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, %guest_ip, guest_port, "port forward UDP recv error");
                        break;
                    }
                }
            }
        }
    }
}
