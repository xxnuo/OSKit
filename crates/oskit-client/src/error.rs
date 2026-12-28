//! Error types for `oskit-client`.

use thiserror::Error;

/// Result alias using [`ClientError`].
pub type Result<T> = std::result::Result<T, ClientError>;

/// Errors returned by [`crate::OskitClient`] and its transport/stream helpers.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Endpoint URI could not be parsed or is unsupported.
    #[error("invalid endpoint `{0}`")]
    InvalidEndpoint(String),

    /// Transport is not available on the current OS.
    #[error("unsupported transport on this platform: {0}")]
    UnsupportedPlatform(String),

    /// Underlying socket, pipe, or filesystem I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Malformed HTTP/1.1 response, chunked stream, or Docker multiplexed frame.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Non-2xx response returned by the daemon.
    #[error("api error (HTTP {status}): {message}")]
    Api {
        /// HTTP status code.
        status: u16,
        /// Extracted daemon error message or raw body snippet.
        message: String,
    },

    /// HTTP connection upgrade (`101 Switching Protocols` / `200 OK` hijack) failed.
    #[error("connection upgrade failed (HTTP {status}): {body}")]
    UpgradeFailed {
        /// HTTP status code returned by the server.
        status: u16,
        /// Response body snippet, if any.
        body: String,
    },

    /// Tar packing or unpacking failure.
    #[error("archive error: {0}")]
    Archive(String),

    /// Base64 encoding error.
    #[error("encoding error: {0}")]
    Encoding(String),
}

impl ClientError {
    /// Returns the HTTP status code when this error originated from a server response.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } | Self::UpgradeFailed { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// Returns `true` for HTTP 404 Not Found responses.
    pub fn is_not_found(&self) -> bool {
        self.status() == Some(404)
    }

    /// Returns `true` for HTTP 409 Conflict responses.
    pub fn is_conflict(&self) -> bool {
        self.status() == Some(409)
    }
}
