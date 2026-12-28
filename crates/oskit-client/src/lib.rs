//! Pure-Rust client SDK for OSKit daemon (Docker Engine API v1.48 + OSKit VM extensions).

pub mod archive;
pub mod client;
pub mod error;
pub mod transport;
pub mod types;

pub use archive::TarInput;
pub use client::{DEFAULT_API_VERSION, EventStream, OskitClient};
pub use error::{ClientError, Result};
pub use transport::{
    ByteStream, Endpoint, HeaderMap, HijackedReader, HijackedStream, HijackedWriter, LogFrame,
    LogStream, MuxDecoder, MuxReader, NdjsonStream, StreamType, Transport, TransportStream,
    encode_mux_frame,
};
pub use types::*;
