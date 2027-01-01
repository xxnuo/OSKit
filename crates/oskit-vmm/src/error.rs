use std::path::PathBuf;

use thiserror::Error;

use crate::agent_client::AgentError;
use crate::platform::PlatformError;
use crate::provider::ProviderError;
use crate::qmp::QmpError;
use crate::snapshot::SnapshotError;

pub type VmmResult<T> = Result<T, VmmError>;

#[derive(Debug, Error)]
pub enum VmmError {
    #[error(transparent)]
    Platform(#[from] PlatformError),

    #[error(transparent)]
    Provider(#[from] ProviderError),

    #[error(transparent)]
    Qmp(#[from] QmpError),

    #[error(transparent)]
    Agent(#[from] AgentError),

    #[error(transparent)]
    Snapshot(#[from] SnapshotError),

    #[error("storage error: {0}")]
    Store(#[from] oskit_store::StoreError),

    #[error("protocol error: {0}")]
    Proto(#[from] oskit_proto::ProtoError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("I/O error at {path}: {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid VM configuration: {0}")]
    InvalidConfig(String),

    #[error("VM process exited prematurely ({status}): {detail}")]
    PrematureExit { status: String, detail: String },

    #[error("VM operation timed out: {0}")]
    Timeout(String),

    #[error("VM backend error: {0}")]
    Backend(String),
}

impl VmmError {
    pub fn io_path(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::IoPath {
            path: path.into(),
            source,
        }
    }
}
