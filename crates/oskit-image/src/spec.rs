//! OCI VM image specification, media types, manifests, and container compatibility.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::Archive;

use crate::error::{ImageError, Result};
use crate::reference::{Platform, normalize_arch, normalize_os};

// ---- OCI / Docker MediaTypes ----

pub const MEDIA_TYPE_OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const MEDIA_TYPE_OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const MEDIA_TYPE_DOCKER_MANIFEST_LIST: &str =
    "application/vnd.docker.distribution.manifest.list.v2+json";
pub const MEDIA_TYPE_DOCKER_MANIFEST_V2: &str =
    "application/vnd.docker.distribution.manifest.v2+json";

pub const MEDIA_TYPE_VM_CONFIG: &str = "application/vnd.oskit.vm.config.v1+json";
pub const MEDIA_TYPE_CONTAINER_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
pub const MEDIA_TYPE_DOCKER_CONFIG: &str = "application/vnd.docker.container.image.v1+json";

pub const MEDIA_TYPE_VM_BOOT: &str = "application/vnd.oskit.vm.boot.v1.tar+zstd";
pub const MEDIA_TYPE_VM_DISK_CHUNK: &str = "application/vnd.oskit.vm.disk.chunk.v1.raw+zstd";
pub const MEDIA_TYPE_VM_DISK_DELTA: &str = "application/vnd.oskit.vm.disk.delta.v1.qcow2+zstd";

pub const MEDIA_TYPE_OCI_LAYER_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
pub const MEDIA_TYPE_OCI_LAYER_ZSTD: &str = "application/vnd.oci.image.layer.v1.tar+zstd";
pub const MEDIA_TYPE_OCI_LAYER_TAR: &str = "application/vnd.oci.image.layer.v1.tar";
pub const MEDIA_TYPE_DOCKER_LAYER_GZIP: &str =
    "application/vnd.docker.image.rootfs.diff.tar.gzip";

// ---- OSKit Layer Annotations ----

pub const ANN_ROLE: &str = "io.oskit.role";
pub const ROLE_BOOT: &str = "boot";
pub const ROLE_BASE_DISK: &str = "base-disk";
pub const ROLE_DELTA_LAYER: &str = "delta-layer";

pub const ANN_CHUNK_INDEX: &str = "io.oskit.chunk.index";
pub const ANN_CHUNK_OFFSET: &str = "io.oskit.chunk.offset";
pub const ANN_CHUNK_VIRTUAL_SIZE: &str = "io.oskit.chunk.virtual_size";
pub const ANN_DISK_VIRTUAL_SIZE: &str = "io.oskit.disk.virtual_size";
pub const ANN_CHUNK_RAW_SHA256: &str = "io.oskit.chunk.raw_sha256";
pub const ANN_LAYER_SEQ: &str = "io.oskit.layer.seq";

/// Computes a lowercase `sha256:<hex>` digest for `bytes`.
pub fn sha256_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Returns the bare hex component of a `sha256:<hex>` digest.
pub fn digest_hex(digest: &str) -> Result<&str> {
    let Some((algo, hex_part)) = digest.split_once(':') else {
        return Err(ImageError::InvalidDigest(digest.to_string()));
    };
    if algo != "sha256" || hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(ImageError::InvalidDigest(digest.to_string()));
    }
    Ok(hex_part)
}

/// OCI content descriptor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OciDescriptor {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<OciPlatform>,
}

impl OciDescriptor {
    /// Reads an annotation string by key.
    pub fn annotation(&self, key: &str) -> Option<&str> {
        self.annotations
            .as_ref()
            .and_then(|m| m.get(key))
            .map(String::as_str)
    }

    /// Reads a `u64` annotation value by key.
    pub fn annotation_u64(&self, key: &str) -> Option<u64> {
        self.annotation(key).and_then(|v| v.parse().ok())
    }
}

/// OCI platform descriptor (supports `macos` <-> `darwin` alias normalization).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OciPlatform {
    pub os: String,
    pub architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(default, rename = "os.version", skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
}

impl OciPlatform {
    /// Returns a copy with normalized OS and architecture identifiers.
    pub fn normalized(&self) -> Self {
        Self {
            os: normalize_os(&self.os),
            architecture: normalize_arch(&self.architecture),
            variant: self.variant.clone(),
            os_version: self.os_version.clone(),
        }
    }

    /// Returns true if this descriptor matches the requested [`Platform`].
    pub fn matches(&self, target: &Platform) -> bool {
        let lhs = self.normalized();
        lhs.os == normalize_os(&target.os)
            && lhs.architecture == normalize_arch(&target.architecture)
            && match (&target.variant, &lhs.variant) {
                (Some(tv), Some(lv)) => tv.eq_ignore_ascii_case(lv),
                (Some(_), None) => false,
                (None, _) => true,
            }
    }
}

/// OCI multi-platform image index (`application/vnd.oci.image.index.v1+json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OciImageIndex {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    pub manifests: Vec<OciDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
}

impl OciImageIndex {
    /// Creates a new OCI v1 multi-arch image index.
    pub fn new(manifests: Vec<OciDescriptor>) -> Self {
        Self {
            schema_version: 2,
            media_type: Some(MEDIA_TYPE_OCI_INDEX.to_string()),
            manifests,
            annotations: None,
        }
    }

    /// Selects the manifest descriptor matching `target`, normalizing `macos` <-> `darwin`.
    pub fn select_platform(&self, target: &Platform) -> Option<&OciDescriptor> {
        self.manifests
            .iter()
            .find(|desc| desc.platform.as_ref().is_some_and(|p| p.matches(target)))
    }
}

/// Parsed metadata for a `raw+zstd` base disk chunk layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskChunkMeta {
    pub index: u32,
    pub offset: u64,
    pub virtual_size: u64,
    pub disk_virtual_size: u64,
    pub compressed_size: u64,
    pub digest: String,
    pub raw_sha256: Option<String>,
}

/// Parsed metadata for a `qcow2+zstd` delta layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaLayerMeta {
    pub seq: u32,
    pub compressed_size: u64,
    pub digest: String,
}

/// OCI image manifest (`application/vnd.oci.image.manifest.v1+json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OciImageManifest {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    pub config: OciDescriptor,
    pub layers: Vec<OciDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
}

impl OciImageManifest {
    /// Creates a new OSKit OCI VM image manifest.
    pub fn new_vm(config: OciDescriptor, layers: Vec<OciDescriptor>) -> Self {
        Self {
            schema_version: 2,
            media_type: Some(MEDIA_TYPE_OCI_MANIFEST.to_string()),
            config,
            layers,
            annotations: None,
        }
    }

    /// Returns true if this manifest represents an OSKit VM image.
    pub fn is_oskit_vm(&self) -> bool {
        self.config.media_type == MEDIA_TYPE_VM_CONFIG
            || self.layers.iter().any(|l| {
                matches!(
                    l.media_type.as_str(),
                    MEDIA_TYPE_VM_BOOT | MEDIA_TYPE_VM_DISK_CHUNK | MEDIA_TYPE_VM_DISK_DELTA
                )
            })
    }

    /// Returns true if this manifest represents a standard Docker/OCI container image.
    pub fn is_container_image(&self) -> bool {
        !self.is_oskit_vm()
            && self.layers.iter().any(|l| {
                matches!(
                    l.media_type.as_str(),
                    MEDIA_TYPE_OCI_LAYER_GZIP
                        | MEDIA_TYPE_OCI_LAYER_ZSTD
                        | MEDIA_TYPE_OCI_LAYER_TAR
                        | MEDIA_TYPE_DOCKER_LAYER_GZIP
                )
            })
    }

    /// Returns the boot tarball layer (`application/vnd.oskit.vm.boot.v1.tar+zstd`), if present.
    pub fn boot_layer(&self) -> Option<&OciDescriptor> {
        self.layers
            .iter()
            .find(|l| l.media_type == MEDIA_TYPE_VM_BOOT)
    }

    /// Extracts and sorts base disk chunk descriptors by chunk index / offset.
    pub fn disk_chunks(&self) -> Result<Vec<DiskChunkMeta>> {
        let mut chunks = Vec::new();
        for layer in self
            .layers
            .iter()
            .filter(|l| l.media_type == MEDIA_TYPE_VM_DISK_CHUNK)
        {
            let index = layer
                .annotation_u64(ANN_CHUNK_INDEX)
                .ok_or_else(|| {
                    ImageError::InvalidManifest(format!(
                        "chunk {} missing {ANN_CHUNK_INDEX}",
                        layer.digest
                    ))
                })? as u32;
            let offset = layer.annotation_u64(ANN_CHUNK_OFFSET).ok_or_else(|| {
                ImageError::InvalidManifest(format!(
                    "chunk {} missing {ANN_CHUNK_OFFSET}",
                    layer.digest
                ))
            })?;
            let virtual_size = layer
                .annotation_u64(ANN_CHUNK_VIRTUAL_SIZE)
                .ok_or_else(|| {
                    ImageError::InvalidManifest(format!(
                        "chunk {} missing {ANN_CHUNK_VIRTUAL_SIZE}",
                        layer.digest
                    ))
                })?;
            let disk_virtual_size = layer
                .annotation_u64(ANN_DISK_VIRTUAL_SIZE)
                .ok_or_else(|| {
                    ImageError::InvalidManifest(format!(
                        "chunk {} missing {ANN_DISK_VIRTUAL_SIZE}",
                        layer.digest
                    ))
                })?;
            chunks.push(DiskChunkMeta {
                index,
                offset,
                virtual_size,
                disk_virtual_size,
                compressed_size: layer.size,
                digest: layer.digest.clone(),
                raw_sha256: layer.annotation(ANN_CHUNK_RAW_SHA256).map(str::to_string),
            });
        }
        chunks.sort_by_key(|c| (c.offset, c.index));
        Ok(chunks)
    }

    /// Extracts and sorts delta `qcow2+zstd` layers by `io.oskit.layer.seq`.
    pub fn delta_layers(&self) -> Vec<DeltaLayerMeta> {
        let mut deltas: Vec<DeltaLayerMeta> = self
            .layers
            .iter()
            .enumerate()
            .filter(|(_, l)| l.media_type == MEDIA_TYPE_VM_DISK_DELTA)
            .map(|(i, l)| DeltaLayerMeta {
                seq: l.annotation_u64(ANN_LAYER_SEQ).unwrap_or(i as u64) as u32,
                compressed_size: l.size,
                digest: l.digest.clone(),
            })
            .collect();
        deltas.sort_by_key(|d| d.seq);
        deltas
    }

    /// Returns standard OCI/Docker container rootfs layer descriptors in application order.
    pub fn container_layers(&self) -> Vec<&OciDescriptor> {
        self.layers
            .iter()
            .filter(|l| {
                matches!(
                    l.media_type.as_str(),
                    MEDIA_TYPE_OCI_LAYER_GZIP
                        | MEDIA_TYPE_OCI_LAYER_ZSTD
                        | MEDIA_TYPE_OCI_LAYER_TAR
                        | MEDIA_TYPE_DOCKER_LAYER_GZIP
                )
            })
            .collect()
    }

    /// Computes total virtual disk size announced by the latest disk chunk or delta annotations, if any.
    pub fn disk_virtual_size(&self) -> Option<u64> {
        self.layers
            .iter()
            .rev()
            .filter(|l| {
                matches!(
                    l.media_type.as_str(),
                    MEDIA_TYPE_VM_DISK_CHUNK | MEDIA_TYPE_VM_DISK_DELTA
                )
            })
            .find_map(|l| l.annotation_u64(ANN_DISK_VIRTUAL_SIZE))
    }
}

/// Either an image index (multi-arch) or a single-platform manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestDocument {
    Index(OciImageIndex),
    Manifest(OciImageManifest),
}

impl ManifestDocument {
    /// Parses a manifest or index payload using the `Content-Type` header and JSON fallback.
    pub fn parse(bytes: &[u8], content_type: Option<&str>) -> Result<Self> {
        let ct = content_type
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if ct == MEDIA_TYPE_OCI_INDEX || ct == MEDIA_TYPE_DOCKER_MANIFEST_LIST {
            return Ok(Self::Index(serde_json::from_slice(bytes)?));
        }
        if ct == MEDIA_TYPE_OCI_MANIFEST || ct == MEDIA_TYPE_DOCKER_MANIFEST_V2 {
            return Ok(Self::Manifest(serde_json::from_slice(bytes)?));
        }
        let value: serde_json::Value = serde_json::from_slice(bytes)?;
        if value.get("manifests").is_some() {
            Ok(Self::Index(serde_json::from_value(value)?))
        } else if value.get("config").is_some() && value.get("layers").is_some() {
            Ok(Self::Manifest(serde_json::from_value(value)?))
        } else {
            Err(ImageError::InvalidManifest(
                "document is neither an OCI index nor manifest".to_string(),
            ))
        }
    }
}

/// VM boot mode stored in `vm.config.v1+json`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum BootMode {
    #[default]
    DirectKernel,
    Uefi,
    AppleVz,
    Vmapple,
}

/// Bootloader and hardware platform settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VmBootConfig {
    pub mode: BootMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    #[serde(default)]
    pub hyperv_enlightenments: bool,
    #[serde(default = "default_disk_bus")]
    pub disk_bus: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
}

fn default_disk_bus() -> String {
    "virtio-blk".to_string()
}

impl Default for VmBootConfig {
    fn default() -> Self {
        Self {
            mode: BootMode::DirectKernel,
            machine: None,
            kernel_filename: Some("vmlinuz".to_string()),
            initrd_filename: Some("initramfs".to_string()),
            cmdline: None,
            hyperv_enlightenments: false,
            disk_bus: default_disk_bus(),
            ecid: None,
            serial_number: None,
        }
    }
}

/// Default virtual hardware allocation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VmDefaultsConfig {
    pub cpus: u32,
    pub memory_mib: u64,
    pub disk_gb: u64,
}

impl Default for VmDefaultsConfig {
    fn default() -> Self {
        Self {
            cpus: 4,
            memory_mib: 4096,
            disk_gb: 64,
        }
    }
}

/// Guest runtime execution defaults.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct VmRuntimeConfig {
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default)]
    pub exposed_ports: Vec<String>,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub auto_warmup_snapshot: bool,
}

/// Build history entry matching OCI convention.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VmHistoryEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default)]
    pub empty_layer: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// OSKit VM image configuration (`application/vnd.oskit.vm.config.v1+json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VmImageConfig {
    pub os: String,
    pub architecture: String,
    pub boot: VmBootConfig,
    pub defaults: VmDefaultsConfig,
    #[serde(default)]
    pub runtime: VmRuntimeConfig,
    #[serde(default)]
    pub rootfs_diff_ids: Vec<String>,
    #[serde(default)]
    pub history: Vec<VmHistoryEntry>,
}

impl VmImageConfig {
    /// Constructs a sensible default config for a given OS and architecture.
    pub fn default_for(os: &str, architecture: &str) -> Self {
        let os = normalize_os(os);
        let architecture = normalize_arch(architecture);
        let (boot, defaults) = match os.as_str() {
            "windows" => (
                VmBootConfig {
                    mode: BootMode::Uefi,
                    machine: Some(if architecture == "arm64" {
                        "virt".to_string()
                    } else {
                        "q35".to_string()
                    }),
                    kernel_filename: None,
                    initrd_filename: None,
                    cmdline: None,
                    hyperv_enlightenments: architecture == "amd64",
                    disk_bus: default_disk_bus(),
                    ecid: None,
                    serial_number: None,
                },
                VmDefaultsConfig {
                    cpus: 4,
                    memory_mib: 6144,
                    disk_gb: 64,
                },
            ),
            "darwin" => (
                VmBootConfig {
                    mode: if architecture == "arm64" {
                        BootMode::AppleVz
                    } else {
                        BootMode::Uefi
                    },
                    machine: if architecture == "arm64" {
                        None
                    } else {
                        Some("q35".to_string())
                    },
                    kernel_filename: None,
                    initrd_filename: None,
                    cmdline: None,
                    hyperv_enlightenments: false,
                    disk_bus: default_disk_bus(),
                    ecid: None,
                    serial_number: None,
                },
                VmDefaultsConfig {
                    cpus: 4,
                    memory_mib: 6144,
                    disk_gb: 64,
                },
            ),
            _ => (
                VmBootConfig {
                    mode: BootMode::DirectKernel,
                    machine: Some(if architecture == "arm64" {
                        "virt".to_string()
                    } else {
                        "q35".to_string()
                    }),
                    kernel_filename: Some("vmlinuz".to_string()),
                    initrd_filename: Some("initramfs".to_string()),
                    cmdline: Some(if architecture == "arm64" {
                        "console=ttyAMA0 root=/dev/vda rw quiet".to_string()
                    } else {
                        "console=ttyS0 root=/dev/vda rw quiet".to_string()
                    }),
                    hyperv_enlightenments: false,
                    disk_bus: default_disk_bus(),
                    ecid: None,
                    serial_number: None,
                },
                VmDefaultsConfig::default(),
            ),
        };
        Self {
            os,
            architecture,
            boot,
            defaults,
            runtime: VmRuntimeConfig::default(),
            rootfs_diff_ids: Vec::new(),
            history: Vec::new(),
        }
    }

    /// Returns the normalized [`Platform`] for this VM config.
    pub fn platform(&self) -> Platform {
        Platform::new(&self.os, &self.architecture)
    }

    /// Serializes this config as canonical JSON bytes and computes its descriptor.
    pub fn to_json_and_descriptor(&self) -> Result<(Vec<u8>, OciDescriptor)> {
        let bytes = serde_json::to_vec(self)?;
        let digest = sha256_digest(&bytes);
        let desc = OciDescriptor {
            media_type: MEDIA_TYPE_VM_CONFIG.to_string(),
            digest,
            size: bytes.len() as u64,
            annotations: None,
            platform: None,
        };
        Ok((bytes, desc))
    }
}

/// Minimal representation of a standard OCI/Docker container image config JSON.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct ContainerImageConfig {
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub architecture: Option<String>,
    #[serde(default)]
    pub config: Option<ContainerRuntimeFields>,
    #[serde(default)]
    pub rootfs: Option<ContainerRootfs>,
    #[serde(default)]
    pub history: Vec<VmHistoryEntry>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ContainerRuntimeFields {
    #[serde(rename = "Env", default)]
    pub env: Vec<String>,
    #[serde(rename = "WorkingDir", default)]
    pub working_dir: Option<String>,
    #[serde(rename = "Entrypoint", default)]
    pub entrypoint: Vec<String>,
    #[serde(rename = "Cmd", default)]
    pub cmd: Vec<String>,
    #[serde(rename = "User", default)]
    pub user: Option<String>,
    #[serde(rename = "ExposedPorts", default)]
    pub exposed_ports: BTreeMap<String, serde_json::Value>,
    #[serde(rename = "Volumes", default)]
    pub volumes: BTreeMap<String, serde_json::Value>,
    #[serde(rename = "Labels", default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ContainerRootfs {
    #[serde(default)]
    pub diff_ids: Vec<String>,
}

impl ContainerImageConfig {
    /// Converts a standard container config into an OSKit [`VmImageConfig`].
    pub fn into_vm_config(self) -> VmImageConfig {
        let os = self.os.unwrap_or_else(|| "linux".to_string());
        let arch = self
            .architecture
            .unwrap_or_else(|| std::env::consts::ARCH.to_string());
        let mut vm = VmImageConfig::default_for(&os, &arch);
        if let Some(cfg) = self.config {
            vm.runtime.env = cfg.env;
            vm.runtime.workdir = cfg.working_dir.filter(|s| !s.is_empty());
            vm.runtime.entrypoint = cfg.entrypoint;
            vm.runtime.cmd = cfg.cmd;
            vm.runtime.user = cfg.user.filter(|s| !s.is_empty());
            vm.runtime.exposed_ports = cfg.exposed_ports.into_keys().collect();
            vm.runtime.volumes = cfg.volumes.into_keys().collect();
            vm.runtime.labels = cfg.labels;
        }
        if let Some(rootfs) = self.rootfs {
            vm.rootfs_diff_ids = rootfs.diff_ids;
        }
        vm.history = self.history;
        vm
    }
}

/// Applies a single OCI/Docker container rootfs tar layer (`tar`, `tar+gzip`, or `tar+zstd`)
/// onto `dest_dir`, honoring whiteout markers (`.wh.*`) and rejecting path traversal.
pub fn apply_container_layer_to_dir(
    layer_path: &Path,
    media_type: &str,
    dest_dir: &Path,
) -> Result<()> {
    fs::create_dir_all(dest_dir)?;
    let file = File::open(layer_path)?;
    match media_type {
        MEDIA_TYPE_OCI_LAYER_GZIP | MEDIA_TYPE_DOCKER_LAYER_GZIP => {
            let decoder = GzDecoder::new(file);
            extract_oci_tar_reader(decoder, dest_dir)
        }
        MEDIA_TYPE_OCI_LAYER_ZSTD => {
            let decoder = zstd::stream::read::Decoder::new(file)?;
            extract_oci_tar_reader(decoder, dest_dir)
        }
        MEDIA_TYPE_OCI_LAYER_TAR => extract_oci_tar_reader(file, dest_dir),
        other => Err(ImageError::UnsupportedMediaType(other.to_string())),
    }
}

fn extract_oci_tar_reader<R: Read>(reader: R, dest_dir: &Path) -> Result<()> {
    let mut archive = Archive::new(reader);
    archive.set_preserve_permissions(true);
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();
        let rel = sanitize_archive_path(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }

        if let Some(name) = rel.file_name().and_then(|n| n.to_str()) {
            let parent = rel.parent().unwrap_or_else(|| Path::new(""));
            if name == ".wh..wh..opq" {
                let target_dir = dest_dir.join(parent);
                if target_dir.is_dir() {
                    for child in fs::read_dir(&target_dir)? {
                        let child_path = child?.path();
                        if child_path.is_dir() {
                            let _ = fs::remove_dir_all(&child_path);
                        } else {
                            let _ = fs::remove_file(&child_path);
                        }
                    }
                }
                continue;
            }
            if let Some(victim) = name.strip_prefix(".wh.") {
                let victim_path = dest_dir.join(parent).join(victim);
                if victim_path.is_dir() {
                    let _ = fs::remove_dir_all(&victim_path);
                } else if victim_path.exists() || fs::symlink_metadata(&victim_path).is_ok() {
                    let _ = fs::remove_file(&victim_path);
                }
                continue;
            }
        }

        let target = dest_dir.join(&rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        entry.unpack(&target)?;
    }
    Ok(())
}

/// Validates and normalizes an archive entry path so it cannot escape the extraction root.
pub(crate) fn sanitize_archive_path(path: &Path) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ImageError::UnsafeArchivePath(path.display().to_string()));
            }
        }
    }
    Ok(clean)
}
