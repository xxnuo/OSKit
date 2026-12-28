//! Error types for `oskit-image`.

use std::path::PathBuf;

/// Errors returned by OCI image, chunking, local database, and OSKitfile operations.
#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    #[error("invalid image reference '{input}': {reason}")]
    InvalidReference { input: String, reason: String },

    #[error("invalid platform '{0}'")]
    InvalidPlatform(String),

    #[error("invalid digest '{0}'")]
    InvalidDigest(String),

    #[error("digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },

    #[error("image not found: {0}")]
    ImageNotFound(String),

    #[error("platform {platform} not found in image index for {reference}")]
    PlatformNotFound { platform: String, reference: String },

    #[error("unsupported media type: {0}")]
    UnsupportedMediaType(String),

    #[error("invalid manifest or config: {0}")]
    InvalidManifest(String),

    #[error("registry error ({status}) at {url}: {body}")]
    RegistryHttp {
        status: u16,
        url: String,
        body: String,
    },

    #[error("registry authentication failed for {url}: {reason}")]
    RegistryAuth { url: String, reason: String },

    #[error("oskitfile parse error at line {line}: {message}")]
    OskitfileParse { line: usize, message: String },

    #[error("build context path not found: {0}")]
    ContextPathNotFound(PathBuf),

    #[error("external tool '{tool}' failed: {message}")]
    ExternalTool { tool: String, message: String },

    #[error("path traversal detected in archive entry: {0}")]
    UnsafeArchivePath(String),

    #[error("image is still referenced by tags: {0}")]
    ImageInUse(String),

    #[error("database error: {0}")]
    Database(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
}

/// Crate-wide result alias.
pub type Result<T> = std::result::Result<T, ImageError>;
