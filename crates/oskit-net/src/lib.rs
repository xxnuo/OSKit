//! OSKit unprivileged jumbo-frame (`MTU 9000`) user-mode virtual network stack.
//!
//! Provides:
//! - [`wire`]: QEMU `-netdev stream` / `socket` `u32 BE` Ethernet framing codec.
//! - [`ipam`]: Conflict-free IPv4 subnet and address allocator.
//! - [`dhcp`]: Ultra-fast `< 1 ms` DHCPv4 server advertising Option 26 (`MTU 9000`).
//! - [`dns`]: Embedded Split-Horizon DNS (`:53` UDP/TCP) with service discovery.
//! - [`nat`]: Outbound TCP/UDP NAT policy, DNAT/SNAT tables, and UDP proxy engine.
//! - [`port_forward`]: Inbound host-to-guest `-p` port forwarder with ephemeral ports.
//! - [`stack`]: User-mode `smoltcp` + `tokio` gateway protocol stack.
//! - [`switch`]: Multi-network manager and zero-copy L2/L3 virtual switch.
//! - [`tap`]: Optional Linux `TAP + vhost-net` detection and QEMU argument builder.

pub mod dhcp;
pub mod dns;
pub mod ipam;
pub mod nat;
pub mod port_forward;
pub mod stack;
pub mod switch;
pub mod tap;
pub mod wire;

pub use dhcp::{
    build_dhcp_reply, build_dhcp_request_frame, extract_dhcp_from_frame, handle_dhcp_payload,
    parse_dhcp_request, DhcpLease, DhcpPacket, DEFAULT_LEASE_SECS, DHCP_ACK, DHCP_CLIENT_PORT,
    DHCP_DISCOVER, DHCP_INFORM, DHCP_NAK, DHCP_OFFER, DHCP_REQUEST, DHCP_SERVER_PORT,
};
pub use dns::{
    build_dns_query, load_host_upstreams, normalize_dns_name, parse_a_answers, parse_question,
    parse_resolv_conf, parse_scutil_dns, parse_windows_dns_output, truncate_dns_udp_reply,
    DnsRegistry, DnsResolver, HOST_DOCKER_INTERNAL, HOST_OSKIT_INTERNAL,
    MAX_CONCURRENT_UPSTREAM_DNS, QTYPE_A, QTYPE_AAAA, RCODE_NOERROR, RCODE_REFUSED, RCODE_SERVFAIL,
};
pub use ipam::{
    IpamError, Ipv4Subnet, SubnetIpam, SubnetPool, DEFAULT_BRIDGE_GATEWAY,
    DEFAULT_BRIDGE_HOST_ALIAS, DEFAULT_BRIDGE_SUBNET,
};
pub use nat::{
    NatDecision, NatPolicy, TcpDnatTable, TcpFlowKey, UdpFlowKey, UdpNatEngine,
    MAX_INBOUND_UDP_MAPPINGS, MAX_UDP_NAT_FLOWS,
};
pub use port_forward::{
    BoundPortForward, InboundTcpCmd, InboundUdpCmd, PortForwardError, PortForwardManager,
    PortForwardSpec, Protocol,
};
pub use stack::{
    spawn_gateway, GatewayConfig, GatewayHandle, NetworkDirectory, DEFAULT_TCP_BUFFER_SIZE,
    MAX_CONCURRENT_TCP_RELAYS,
};
pub use switch::{
    MemoryVmEndpoint, NetError, NetworkConfig, NetworkInfo, NetworkManager, StreamServerHandle,
    VirtualNetwork, VmAttachment, VmEndpointConfig, DEFAULT_BRIDGE_NAME,
};
pub use tap::{
    DEFAULT_QUEUE_SIZE, DEFAULT_TAP_QUEUES, MAX_TAP_IFNAME_LEN, NetBackendAttachment, TapError,
    TapVhostAvailability, TapVhostConfig, TapVhostHandle, build_tap_vhost_attachment,
    detect_tap_vhost, ensure_tap_vhost_available, prepare_tap_vhost, validate_tap_ifname,
};
pub use wire::{
    bind_tcp_stream_listener, build_arp_reply, build_eth_ipv4, build_icmp_echo_reply,
    build_tcp_rst_ack, build_udp_frame, configure_fast_tcp, csum_update_ipv4,
    csum_update_ipv4_port, csum_update_u16, encode_frame, encode_frame_into, eth_dst_mac,
    eth_src_mac, eth_type_and_offset, format_mac, ip_checksum, mac_for_ip, nat_rewrite_ipv4_dst,
    nat_rewrite_ipv4_dst_at, nat_rewrite_ipv4_src, nat_rewrite_ipv4_src_at, parse_mac, read_frame,
    recompute_ipv4_l4_checksums, transport_checksum, validate_mtu, write_frame, FrameDecoder,
    FramedReader, WireError, BROADCAST_MAC, DEFAULT_MTU, ETHERNET_HEADER_LEN, ETH_P_ARP,
    ETH_P_IPV4, ETH_P_IPV6, ETH_P_VLAN, GATEWAY_MAC, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP,
    MAX_FRAME_LEN, MAX_JUMBO_FRAME_LEN, MIN_FRAME_LEN, MIN_MTU, STANDARD_MTU,
};
#[cfg(unix)]
pub use wire::bind_unix_stream_listener;
