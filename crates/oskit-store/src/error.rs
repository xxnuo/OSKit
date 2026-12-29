use std::path::PathBuf;

use thiserror::Error;

pub type StoreResult<T> = Result<T, StoreError>;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("I/O error at {path:?}: {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("reflink clone is not supported on {path:?}: {reason}")]
    ReflinkUnsupported { path: PathBuf, reason: String },

    #[error("invalid disk size request: current={current} bytes, requested={requested} bytes")]
    CannotShrink { current: u64, requested: u64 },

    #[error("invalid volume name {name:?}: {reason}")]
    InvalidVolumeName { name: String, reason: String },

    #[error("volume {name:?} already exists")]
    VolumeExists { name: String },

    #[error("volume {name:?} not found")]
    VolumeNotFound { name: String },

    #[error("volume {name:?} is busy or conflicted: {reason}")]
    VolumeConflict { name: String, reason: String },

    #[error("invalid size specification {spec:?}: {reason}")]
    InvalidSizeSpec { spec: String, reason: String },

    #[error("external tool {tool:?} failed: {detail}")]
    ToolFailed { tool: String, detail: String },

    #[error("qcow2 operation error: {0}")]
    Qcow2(String),

    #[error("path escapes sandbox root: {path:?}")]
    PathEscape { path: String },

    #[error("filesystem is mounted read-only")]
    ReadOnly,

    #[error("invalid file handle: {0}")]
    BadHandle(u64),

    #[error("batch size {count} exceeds maximum {max}")]
    BatchTooLarge { count: usize, max: usize },

    #[error("symlink loop encountered while resolving {path:?}")]
    SymlinkLoop { path: String },

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("unsupported operation: {0}")]
    Unsupported(String),
}

impl StoreError {
    pub(crate) fn io_path(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::IoPath {
            path: path.into(),
            source,
        }
    }
}
