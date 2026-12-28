//! IPv4 subnet math and conflict-free IPAM allocator for virtual networks.

use std::collections::HashSet;
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Default Docker-compatible bridge network CIDR (`10.88.0.0/16`).
pub const DEFAULT_BRIDGE_SUBNET: &str = "10.88.0.0/16";
/// Default gateway IP for the default bridge network (`10.88.0.1`).
pub const DEFAULT_BRIDGE_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 88, 0, 1);
/// Default host alias IP (`host.oskit.internal` / `host.docker.internal`) on bridge (`10.88.0.2`).
pub const DEFAULT_BRIDGE_HOST_ALIAS: Ipv4Addr = Ipv4Addr::new(10, 88, 0, 2);

/// First guest host offset reserved inside a `/16` or `/24` subnet (`.0.10`).
const FIRST_GUEST_OFFSET: u32 = 10;

/// IPAM errors returned during subnet or address allocation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IpamError {
    #[error("invalid CIDR subnet: {0}")]
    InvalidSubnet(String),
    #[error("subnet {0} overlaps with existing network subnet {1}")]
    SubnetConflict(Ipv4Subnet, Ipv4Subnet),
    #[error("no available /16 subnet left in 10.89.0.0..10.255.0.0")]
    SubnetPoolExhausted,
    #[error("address {0} is outside subnet {1}")]
    AddressOutOfSubnet(Ipv4Addr, Ipv4Subnet),
    #[error("address {0} is reserved or already allocated")]
    AddressUnavailable(Ipv4Addr),
    #[error("subnet {0} has no free IPv4 addresses")]
    AddressPoolExhausted(Ipv4Subnet),
}

/// Canonical IPv4 CIDR subnet (host bits zeroed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Ipv4Subnet {
    network: Ipv4Addr,
    prefix_len: u8,
}

impl Ipv4Subnet {
    /// Creates a canonical subnet by masking off host bits.
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, IpamError> {
        if prefix_len > 30 {
            return Err(IpamError::InvalidSubnet(format!("{addr}/{prefix_len}")));
        }
        let mask = prefix_mask(prefix_len);
        let network = Ipv4Addr::from(u32::from(addr) & mask);
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Returns the default bridge subnet (`10.88.0.0/16`).
    pub fn default_bridge() -> Self {
        Self {
            network: Ipv4Addr::new(10, 88, 0, 0),
            prefix_len: 16,
        }
    }

    /// Network address (host bits zeroed).
    pub fn network(&self) -> Ipv4Addr {
        self.network
    }

    /// CIDR prefix length (`0..=30`).
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Subnet mask corresponding to `prefix_len`.
    pub fn mask(&self) -> Ipv4Addr {
        Ipv4Addr::from(prefix_mask(self.prefix_len))
    }

    /// Broadcast address for this subnet.
    pub fn broadcast(&self) -> Ipv4Addr {
        let mask = prefix_mask(self.prefix_len);
        Ipv4Addr::from(u32::from(self.network) | !mask)
    }

    /// Default gateway address (network + 1).
    pub fn default_gateway(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) + 1)
    }

    /// Default host alias address (`host.oskit.internal`), choosing the first
    /// usable address that does not collide with `gateway`.
    pub fn default_host_alias(&self, gateway: Ipv4Addr) -> Result<Ipv4Addr, IpamError> {
        let net = u32::from(self.network);
        let bcast = u32::from(self.broadcast());
        for candidate in [net + 2, net + 3, net + 1] {
            if candidate > net && candidate < bcast && candidate != u32::from(gateway) {
                return Ok(Ipv4Addr::from(candidate));
            }
        }
        Err(IpamError::AddressPoolExhausted(*self))
    }

    /// Returns true if `ip` belongs to this subnet.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = prefix_mask(self.prefix_len);
        (u32::from(ip) & mask) == u32::from(self.network)
    }

    /// Returns true if this subnet overlaps with `other`.
    pub fn overlaps(&self, other: &Self) -> bool {
        let min_prefix = self.prefix_len.min(other.prefix_len);
        let mask = prefix_mask(min_prefix);
        (u32::from(self.network) & mask) == (u32::from(other.network) & mask)
    }

    /// Returns the total number of addresses in this subnet (as `u64`).
    pub fn size(&self) -> u64 {
        1u64 << (32 - self.prefix_len as u32)
    }
}

impl fmt::Display for Ipv4Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl FromStr for Ipv4Subnet {
    type Err = IpamError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ip_str, prefix_str) = s
            .trim()
            .split_once('/')
            .ok_or_else(|| IpamError::InvalidSubnet(s.to_string()))?;
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| IpamError::InvalidSubnet(s.to_string()))?;
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|_| IpamError::InvalidSubnet(s.to_string()))?;
        Self::new(ip, prefix_len)
    }
}

#[inline]
fn prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

/// Global subnet pool allocator that prevents overlapping virtual networks.
#[derive(Debug, Default)]
pub struct SubnetPool {
    allocated: Vec<Ipv4Subnet>,
}

impl SubnetPool {
    /// Creates an empty subnet pool.
    pub fn new() -> Self {
        Self {
            allocated: Vec::new(),
        }
    }

    /// Reserves an explicit subnet, returning an error if it overlaps an existing one.
    pub fn reserve(&mut self, subnet: Ipv4Subnet) -> Result<Ipv4Subnet, IpamError> {
        for existing in &self.allocated {
            if existing.overlaps(&subnet) {
                return Err(IpamError::SubnetConflict(subnet, *existing));
            }
        }
        self.allocated.push(subnet);
        Ok(subnet)
    }

    /// Automatically allocates the next non-overlapping `/16` subnet starting at `10.89.0.0/16`.
    pub fn allocate_auto(&mut self) -> Result<Ipv4Subnet, IpamError> {
        for second_octet in 89u8..=254u8 {
            let candidate = Ipv4Subnet::new(Ipv4Addr::new(10, second_octet, 0, 0), 16)?;
            if self.allocated.iter().all(|s| !s.overlaps(&candidate)) {
                self.allocated.push(candidate);
                return Ok(candidate);
            }
        }
        Err(IpamError::SubnetPoolExhausted)
    }

    /// Releases a previously reserved subnet.
    pub fn release(&mut self, subnet: Ipv4Subnet) {
        self.allocated.retain(|s| *s != subnet);
    }

    /// Returns all currently allocated subnets.
    pub fn allocated(&self) -> &[Ipv4Subnet] {
        &self.allocated
    }
}

/// Per-subnet IPv4 address allocator tracking gateway, host alias, and guest leases.
#[derive(Debug)]
pub struct SubnetIpam {
    subnet: Ipv4Subnet,
    gateway: Ipv4Addr,
    host_alias: Ipv4Addr,
    reserved: HashSet<Ipv4Addr>,
    allocated: HashSet<Ipv4Addr>,
    next_offset: u32,
}

impl SubnetIpam {
    /// Creates an IPAM allocator for `subnet`, reserving network, broadcast, `gateway`, and `host_alias`.
    pub fn new(
        subnet: Ipv4Subnet,
        gateway: Ipv4Addr,
        host_alias: Ipv4Addr,
    ) -> Result<Self, IpamError> {
        if !subnet.contains(gateway) {
            return Err(IpamError::AddressOutOfSubnet(gateway, subnet));
        }
        if !subnet.contains(host_alias) {
            return Err(IpamError::AddressOutOfSubnet(host_alias, subnet));
        }
        let mut reserved = HashSet::new();
        reserved.insert(subnet.network());
        reserved.insert(subnet.broadcast());
        reserved.insert(gateway);
        reserved.insert(host_alias);

        let usable_start = if subnet.size() > FIRST_GUEST_OFFSET as u64 + 2 {
            FIRST_GUEST_OFFSET
        } else {
            1
        };

        Ok(Self {
            subnet,
            gateway,
            host_alias,
            reserved,
            allocated: HashSet::new(),
            next_offset: usable_start,
        })
    }

    /// Returns the managed subnet.
    pub fn subnet(&self) -> Ipv4Subnet {
        self.subnet
    }

    /// Returns the gateway IP.
    pub fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }

    /// Returns the host alias IP (`host.oskit.internal`).
    pub fn host_alias(&self) -> Ipv4Addr {
        self.host_alias
    }

    /// Allocates either `requested` IP or the next available address in the subnet.
    pub fn allocate(&mut self, requested: Option<Ipv4Addr>) -> Result<Ipv4Addr, IpamError> {
        if let Some(ip) = requested {
            if !self.subnet.contains(ip) {
                return Err(IpamError::AddressOutOfSubnet(ip, self.subnet));
            }
            if self.reserved.contains(&ip) || self.allocated.contains(&ip) {
                return Err(IpamError::AddressUnavailable(ip));
            }
            self.allocated.insert(ip);
            return Ok(ip);
        }

        let net = u32::from(self.subnet.network());
        let bcast = u32::from(self.subnet.broadcast());
        let span = bcast.saturating_sub(net).saturating_sub(1);
        if span == 0 {
            return Err(IpamError::AddressPoolExhausted(self.subnet));
        }

        for step in 0..span {
            let offset = 1 + ((self.next_offset.saturating_sub(1) + step) % span);
            let candidate = Ipv4Addr::from(net + offset);
            if !self.reserved.contains(&candidate) && !self.allocated.contains(&candidate) {
                self.allocated.insert(candidate);
                self.next_offset = 1 + (offset % span);
                return Ok(candidate);
            }
        }
        Err(IpamError::AddressPoolExhausted(self.subnet))
    }

    /// Releases a previously allocated guest address.
    pub fn release(&mut self, ip: Ipv4Addr) {
        self.allocated.remove(&ip);
    }
}
