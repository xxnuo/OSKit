//! Shared binary multiplexed protocol between OSKit host and guest agent.

pub const PROTOCOL_VERSION: u8 = 1;
pub const MAGIC: u16 = 0x4F4B; // "OK"
pub const DEFAULT_VSOCK_PORT: u32 = 1024;
pub const VIRTIO_SERIAL_NAME: &str = "org.oskit.agent.0";
