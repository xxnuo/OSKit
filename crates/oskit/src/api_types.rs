//! Docker Engine API v1.48 & OSKit extension wire types.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

pub use oskit_client::*;

/// Request body for `POST /oskit/v1/images/import-local`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalImageImportRequest {
    pub tag: String,
    pub base_raw_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uefi_vars_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opencore_esp_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auxiliary_img_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_model_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambrosia_bundle_tcg_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambrosia_bundle_kvm_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    #[serde(default)]
    pub auto_warmup: bool,
}

/// Response from `POST /oskit/v1/images/import-local`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalImageImportResponse {
    pub id: String,
    pub tags: Vec<String>,
    pub os: String,
    pub architecture: String,
    pub disk_virtual_size: u64,
    pub allocated_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warmup_snapshot_id: Option<String>,
}

/// Response from `POST /containers/prune`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContainerPruneResponse {
    pub containers_deleted: Vec<String>,
    pub space_reclaimed: i64,
}

/// Response from `POST /images/prune`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ImagePruneResponse {
    pub images_deleted: Vec<HashMap<String, String>>,
    pub space_reclaimed: i64,
}

/// Response from `POST /networks/prune`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct NetworkPruneResponse {
    pub networks_deleted: Vec<String>,
}

/// Status payload returned by `oskit engine status --json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineStatusResponse {
    pub running: bool,
    pub pid: Option<u32>,
    pub endpoint: String,
    pub home_dir: String,
    pub api_version: Option<String>,
    pub version: Option<String>,
}

/// Request body for `POST /oskit/v1/images/bootstrap-mobile` (`android` / `openharmony`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MobileBootstrapRequest {
    /// Target mobile OS (`"android"` or `"openharmony"`).
    pub target: String,
    /// Target architecture (`"amd64"` or `"arm64"`).
    pub arch: String,
    /// Target image tag (e.g. `"oskit/android:15-amd64"`).
    pub tag: String,
    /// Optional local unpacked open-source rootfs directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rootfs_dir: Option<String>,
    /// Optional local open-source rootfs tar archive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rootfs_tar: Option<String>,
    /// Optional local external NativeBridge overlay directory (Android only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_bridge_dir: Option<String>,
    /// Virtual disk size in GiB (`None` or `0` uses default).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_gb: Option<u64>,
    /// Prebuilt Linux static `oskit-agent` binary matching `arch`.
    pub agent_binary: String,
    /// Automatically capture a `SharedRam` warmup snapshot after bootstrap import.
    pub warmup: bool,
}
