//! Shared binary multiplexed host-guest protocol for OSKit.
//!
//! Provides:
//! - A 24-byte fixed little-endian [`FrameHeader`] with sync (`std::io`) and
//!   optional async (`feature = "tokio"`) vectored read/write helpers.
//! - Control-plane opcodes (`0x01..=0x1F`) and payload structs for handshake,
//!   snapshot warm-restore initialization, exec/PTY streaming with 4 MiB credit
//!   backpressure, streaming tar/tar.gz archives, sync/trim, snapshot quiesce,
//!   and graceful shutdown.
//! - Micro-batch `oskit-fs` host bind-mount opcodes (`0x20..=0x4F`) and compact
//!   binary payload codecs.

pub mod control;
pub mod frame;
pub mod fs;

pub use control::*;
pub use frame::*;
pub use fs::*;

pub const PROTOCOL_VERSION: u8 = VERSION;
pub const DEFAULT_VSOCK_PORT: u32 = 1024;
/// Default `AF_VSOCK` port for `macos/arm64` (`VirtualMac2,1`), avoiding Apple's built-in port `1024` daemon on Sequoia 15.
pub const MACOS_ARM64_VSOCK_PORT: u32 = 10240;
pub const VIRTIO_SERIAL_NAME: &str = "org.oskit.agent.0";
