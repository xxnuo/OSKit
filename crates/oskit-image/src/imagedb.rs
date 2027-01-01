//! Crash-safe local image database (`images.db`) backed by `redb`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::archive::{ArchiveExportReport, ArchiveImportReport, export_image_tar, import_image_tar};
use crate::chunker::{
    DEFAULT_PULL_CONCURRENCY, LocalChunkSource, PackOptions, apply_qcow2_delta_in_place,
    apply_qcow2_delta_to_raw, copy_sparse_raw, make_file_writable, pack_boot_dir_to_tar_zstd,
    pack_delta_qcow2_zstd, pack_sparse_raw_to_chunks, seal_file_readonly, sparse_allocated_bytes,
    try_clone_raw_reflink, unpack_chunks_to_sparse_raw,
};
use crate::error::{ImageError, Result};
use crate::qcow2_delta::materialize_delta_disk_from_parent;
use crate::reference::{ImageRef, is_loopback_host, normalize_arch, normalize_os, strip_port};
use crate::spec::{
    MEDIA_TYPE_OCI_MANIFEST, MEDIA_TYPE_VM_DISK_CHUNK, MEDIA_TYPE_VM_DISK_DELTA, OciDescriptor,
    OciImageIndex, OciImageManifest, OciPlatform, VmImageConfig, digest_hex, sha256_digest,
};

const TABLE_IMAGES: TableDefinition<&str, &str> = TableDefinition::new("images");
const TABLE_TAGS: TableDefinition<&str, &str> = TableDefinition::new("tags");
const TABLE_BLOB_REFS: TableDefinition<&str, u64> = TableDefinition::new("blob_refs");
const TABLE_BUILD_CACHE: TableDefinition<&str, &str> = TableDefinition::new("build_cache");
const TABLE_MANIFEST_LISTS: TableDefinition<&str, &str> = TableDefinition::new("manifest_lists");
const TABLE_CONFIG: TableDefinition<&str, &str> = TableDefinition::new("config");

const KEY_REGISTRY_CONFIG: &str = "registry_config";
const PRUNE_TMP_TTL: Duration = Duration::from_secs(3600);

/// Persisted registry configuration (`insecure_registries` and `registry_mirrors`).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RegistryConfig {
    #[serde(default)]
    pub insecure_registries: Vec<String>,
    #[serde(default)]
    pub registry_mirrors: BTreeMap<String, Vec<String>>,
}

impl RegistryConfig {
    /// Returns `true` when plain HTTP is permitted for `host`.
    ///
    /// Loopback hosts (`127.0.0.1`, `localhost`, `[::1]`, `::1`) are always allowed.
    pub fn is_insecure(&self, host: &str) -> bool {
        if is_loopback_host(host) {
            return true;
        }
        let target = host.trim().to_ascii_lowercase();
        let target_bare = strip_port(&target);
        self.insecure_registries.iter().any(|entry| {
            let e = entry.trim().to_ascii_lowercase();
            e == target || (!e.contains(':') && e == target_bare)
        })
    }

    /// Returns configured mirror endpoints for `registry` (empty if none).
    pub fn mirrors_for(&self, registry: &str) -> Vec<String> {
        let key = normalize_upstream_registry_key(registry);
        if let Some(list) = self.registry_mirrors.get(&key) {
            return list.clone();
        }
        let raw_key = registry.trim().to_ascii_lowercase();
        self.registry_mirrors
            .get(&raw_key)
            .cloned()
            .unwrap_or_default()
    }
}

fn normalize_upstream_registry_key(upstream: &str) -> String {
    let clean = upstream
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if matches!(clean.as_str(), "index.docker.io" | "registry-1.docker.io") {
        "docker.io".to_string()
    } else {
        clean
    }
}

fn normalize_mirror_endpoint(mirror: &str) -> String {
    mirror.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn strip_mirror_scheme(mirror: &str) -> &str {
    mirror
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/')
}

/// Metadata record persisted for each local OSKit image.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageRecord {
    /// Immutable image identifier (manifest `sha256:...` digest).
    pub id: String,
    pub config_digest: String,
    pub config: VmImageConfig,
    pub manifest: OciImageManifest,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Path to the locally materialized base disk (`images/<id>/base.raw` when `base_disk_format`
    /// is `None`/`Some("raw")`, or `images/<id>/base.qcow2` when `base_disk_format` is
    /// `Some("qcow2")` on non-Reflink filesystems). Keeping the active base disk path here allows
    /// downstream callers (`RootDiskManager::prepare_root_disk`) to seamlessly accept both formats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_raw_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_dir: Option<PathBuf>,
    #[serde(default)]
    pub disk_virtual_size: u64,
    #[serde(default)]
    pub allocated_size: u64,
    #[serde(default)]
    pub chunk_digests: Vec<String>,
    #[serde(default)]
    pub blob_digests: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_fingerprint: Option<String>,
    /// When this image's materialized disk is a read-only `base.qcow2` backed by a parent image's
    /// `base.raw`, stores that parent image's ID so `remove` and `prune` protect the parent base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_base_image_id: Option<String>,
    /// Local materialized base disk format (`"raw"` or `"qcow2"`; `None` defaults to `"raw"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_disk_format: Option<String>,
    /// Ordered digest list of base-disk `raw+zstd` chunks forming this image's foundation, used
    /// when pulling derived images to match an already-local parent `base.raw` with zero re-download.
    #[serde(default)]
    pub base_chunk_digests: Vec<String>,
    pub created_at: String,
}

impl ImageRecord {
    /// Returns the materialized base disk format (`"raw"` or `"qcow2"`), defaulting legacy records
    /// with `base_disk_format == None` to `"raw"`.
    pub fn base_disk_format_or_default(&self) -> &str {
        self.base_disk_format.as_deref().unwrap_or("raw")
    }

    /// Returns `true` when this image's locally materialized disk is a backed read-only `base.qcow2`.
    pub fn is_qcow2_base_disk(&self) -> bool {
        self.base_disk_format_or_default()
            .eq_ignore_ascii_case("qcow2")
    }

    /// Returns the base-disk chunk digests used for parent matching, falling back to
    /// `chunk_digests` for records persisted prior to `base_chunk_digests`.
    pub fn effective_base_chunk_digests(&self) -> &[String] {
        if !self.base_chunk_digests.is_empty() {
            &self.base_chunk_digests
        } else {
            &self.chunk_digests
        }
    }

    /// Resolves the materialized base disk path inside `image_dir`, supporting both `base.raw`
    /// and read-only `base.qcow2`.
    pub fn resolved_base_disk_path(&self, image_dir: &Path) -> PathBuf {
        if let Some(ref p) = self.base_raw_path
            && p.is_file()
        {
            return p.clone();
        }
        let qcow2 = image_dir.join("base.qcow2");
        let raw = image_dir.join("base.raw");
        if self.is_qcow2_base_disk() {
            if qcow2.is_file() {
                return qcow2;
            }
            if raw.is_file() {
                return raw;
            }
            return qcow2;
        }
        if raw.is_file() {
            return raw;
        }
        if qcow2.is_file() {
            return qcow2;
        }
        self.base_raw_path.clone().unwrap_or(raw)
    }
}

/// Request parameters for [`ImageDb::import_local_raw_image`].
#[derive(Debug, Clone)]
pub struct LocalImportRequest {
    pub tag: ImageRef,
    pub config: VmImageConfig,
    pub raw_path: PathBuf,
    pub boot_dir: Option<PathBuf>,
    pub pack_options: PackOptions,
    pub seal_readonly: bool,
}

/// Request parameters for [`ImageDb::import_delta_image`].
#[derive(Debug, Clone)]
pub struct DeltaImportRequest {
    /// Parent image reference or ID in `ImageDb`.
    pub parent_ref_or_id: String,
    /// Optional tag to assign to the newly imported image (`None` for untagged build cache steps).
    pub tag: Option<ImageRef>,
    /// Updated VM configuration for the derived image.
    pub config: VmImageConfig,
    /// Modified disk path (`instance.qcow2` overlay or Reflink-cloned `instance.raw`).
    /// When `None` or identical to parent's `base.raw`, zero new delta blobs are emitted and the
    /// parent image's disk layers are inherited directly.
    pub modified_disk_path: Option<PathBuf>,
    /// Optional replacement boot directory (`None` inherits the parent's boot layer & directory).
    pub boot_dir: Option<PathBuf>,
    /// Compression options (`zstd_level`, `threads`).
    pub pack_options: PackOptions,
    /// Seal materialized `images/<id>/base.raw` as `0444` read-only.
    pub seal_readonly: bool,
}

/// Member descriptor inside a locally staged multi-architecture manifest list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestListMember {
    pub reference: String,
    pub digest: String,
    pub size: u64,
    pub media_type: String,
    pub platform: OciPlatform,
}

/// Locally staged multi-architecture OCI Image Index (`oskit manifest create` / `inspect` / `push`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StagedManifestList {
    pub name: String,
    pub members: Vec<ManifestListMember>,
    pub index: OciImageIndex,
    pub digest: String,
    pub updated_at: String,
}

/// Summary returned by [`ImageDb::remove`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoveReport {
    pub untagged: Vec<String>,
    pub removed_image_id: Option<String>,
    pub removed_blobs: usize,
    pub freed_bytes: u64,
}

/// Summary returned by [`ImageDb::prune`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub removed_images: Vec<String>,
    pub removed_blobs: usize,
    pub freed_bytes: u64,
}

/// Crash-safe `redb` local image store.
#[derive(Clone)]
pub struct ImageDb {
    root_dir: PathBuf,
    db: Arc<Database>,
}

impl ImageDb {
    /// Opens or creates `images.db` under `root_dir` and ensures directory layout exists.
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self> {
        let root_dir = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(root_dir.join("blobs").join("sha256"))?;
        fs::create_dir_all(root_dir.join("images"))?;
        fs::create_dir_all(root_dir.join("tmp"))?;

        let db_path = root_dir.join("images.db");
        let db = Database::create(&db_path).map_err(db_err)?;

        let write_txn = db.begin_write().map_err(db_err)?;
        {
            let _ = write_txn.open_table(TABLE_IMAGES).map_err(db_err)?;
            let _ = write_txn.open_table(TABLE_TAGS).map_err(db_err)?;
            let _ = write_txn.open_table(TABLE_BLOB_REFS).map_err(db_err)?;
            let _ = write_txn.open_table(TABLE_BUILD_CACHE).map_err(db_err)?;
            let _ = write_txn.open_table(TABLE_MANIFEST_LISTS).map_err(db_err)?;
            let _ = write_txn.open_table(TABLE_CONFIG).map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;

        Ok(Self {
            root_dir,
            db: Arc::new(db),
        })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.root_dir.join("blobs").join("sha256")
    }

    pub fn staging_dir(&self) -> PathBuf {
        self.root_dir.join("tmp")
    }

    pub fn blob_path(&self, digest: &str) -> Result<PathBuf> {
        let hex_part = digest_hex(digest)?;
        Ok(self.blobs_dir().join(hex_part))
    }

    pub fn has_blob(&self, digest: &str) -> bool {
        self.blob_path(digest).is_ok_and(|p| p.is_file())
    }

    pub fn read_blob(&self, digest: &str) -> Result<Vec<u8>> {
        Ok(fs::read(self.blob_path(digest)?)?)
    }

    /// Writes `bytes` content-addressed into `blobs/sha256/<hex>` and returns `(digest, size, path)`.
    pub fn write_blob_bytes(&self, bytes: &[u8]) -> Result<(String, u64, PathBuf)> {
        let digest = sha256_digest(bytes);
        let path = self.blob_path(&digest)?;
        if !path.exists() {
            fs::create_dir_all(self.blobs_dir())?;
            let tmp = self.blobs_dir().join(format!(
                ".blob-{}-{}.tmp",
                std::process::id(),
                uuid::Uuid::new_v4()
            ));
            fs::write(&tmp, bytes)?;
            if let Err(err) = fs::rename(&tmp, &path) {
                let _ = fs::remove_file(&tmp);
                return Err(err.into());
            }
        }
        Ok((digest, bytes.len() as u64, path))
    }

    pub fn image_dir(&self, image_id: &str) -> Result<PathBuf> {
        let hex_part = digest_hex(image_id)?;
        Ok(self.root_dir.join("images").join(hex_part))
    }

    /// Resolves the materialized base disk path (`base.raw` or read-only `base.qcow2`) for `record`.
    pub fn resolved_base_disk_path(&self, record: &ImageRecord) -> Result<PathBuf> {
        let dir = self.image_dir(&record.id)?;
        Ok(record.resolved_base_disk_path(&dir))
    }

    /// Finds a locally stored VM image whose base-disk chunks match `wanted_base_chunks`, whose
    /// materialized base disk is a standalone `base.raw` (NOT `base.qcow2`), and whose delta layers
    /// are a prefix of `wanted_delta_digests`. Prefers the candidate matching the longest delta
    /// prefix so pulling derived images skips downloading both base chunks and already-applied deltas.
    pub fn find_matching_base_parent(
        &self,
        wanted_base_chunks: &[String],
        wanted_delta_digests: &[String],
    ) -> Result<Option<(ImageRecord, usize)>> {
        if wanted_base_chunks.is_empty() {
            return Ok(None);
        }
        let mut best: Option<(ImageRecord, usize)> = None;
        for rec in self.list()? {
            if !rec.manifest.is_oskit_vm() || rec.is_qcow2_base_disk() {
                continue;
            }
            if rec.effective_base_chunk_digests() != wanted_base_chunks {
                continue;
            }
            let Ok(disk_path) = self.resolved_base_disk_path(&rec) else {
                continue;
            };
            if !disk_path.is_file() || oskit_store::is_qcow2_file(&disk_path).unwrap_or(true) {
                continue;
            }
            let rec_deltas: Vec<String> = rec
                .manifest
                .delta_layers()
                .into_iter()
                .map(|d| d.digest)
                .collect();
            if !wanted_delta_digests.starts_with(&rec_deltas) {
                continue;
            }
            let matched = rec_deltas.len();
            if best.as_ref().is_none_or(|(_, best_len)| matched > *best_len) {
                best = Some((rec, matched));
            }
        }
        Ok(best)
    }

    /// Registers a local `base.raw` (and optional `boot_dir`) as an OCI chunked OSKit image.
    ///
    /// Packs `base.raw` into sparse `raw+zstd` chunks (skipping all-zero chunks), writes config
    /// and manifest blobs, stores a read-only copy of `base.raw` under `images/<id>/` (preferring
    /// OS-level CoW Reflink cloning and falling back to sparse copy), and records everything
    /// transactionally in `images.db`.
    pub fn import_local_raw_image(&self, req: LocalImportRequest) -> Result<ImageRecord> {
        let blobs_dir = self.blobs_dir();
        let mut layers = Vec::new();
        let mut blob_digests = Vec::new();
        let mut chunk_digests = Vec::new();

        if let Some(ref boot_src) = req.boot_dir {
            let boot_layer = pack_boot_dir_to_tar_zstd(
                boot_src,
                &blobs_dir,
                req.pack_options.zstd_level,
                req.pack_options.threads,
            )?;
            blob_digests.push(boot_layer.digest.clone());
            layers.push(boot_layer.to_descriptor());
        }

        let packed_disk = pack_sparse_raw_to_chunks(&req.raw_path, &blobs_dir, &req.pack_options)?;
        for chunk in &packed_disk.chunks {
            chunk_digests.push(chunk.digest.clone());
            blob_digests.push(chunk.digest.clone());
            layers.push(chunk.to_descriptor(packed_disk.disk_virtual_size));
        }

        let (config_bytes, config_desc) = req.config.to_json_and_descriptor()?;
        let (config_digest, _, _) = self.write_blob_bytes(&config_bytes)?;
        blob_digests.push(config_digest.clone());

        let manifest = OciImageManifest::new_vm(config_desc, layers);
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let (image_id, _, _) = self.write_blob_bytes(&manifest_bytes)?;
        blob_digests.push(image_id.clone());

        let img_dir = self.image_dir(&image_id)?;
        fs::create_dir_all(&img_dir)?;

        let dest_raw = img_dir.join("base.raw");
        if !dest_raw.exists() {
            if try_clone_raw_reflink(&req.raw_path, &dest_raw)? {
                if req.seal_readonly {
                    seal_file_readonly(&dest_raw)?;
                }
            } else {
                copy_sparse_raw(&req.raw_path, &dest_raw, req.seal_readonly)?;
            }
        } else if req.seal_readonly {
            seal_file_readonly(&dest_raw)?;
        }

        let dest_boot = if let Some(ref boot_src) = req.boot_dir {
            let target = img_dir.join("boot");
            copy_dir_recursive(boot_src, &target)?;
            Some(target)
        } else {
            None
        };

        fs::write(img_dir.join("config.json"), &config_bytes)?;
        fs::write(img_dir.join("manifest.json"), &manifest_bytes)?;

        let allocated_size = sparse_allocated_bytes(&dest_raw);
        let raw_fingerprint = compute_raw_fingerprint(&dest_raw)?;
        let base_chunk_digests = chunk_digests.clone();

        let record = ImageRecord {
            id: image_id,
            config_digest,
            config: req.config,
            manifest,
            tags: vec![req.tag.canonical()],
            base_raw_path: Some(dest_raw),
            boot_dir: dest_boot,
            rootfs_dir: None,
            disk_virtual_size: packed_disk.disk_virtual_size,
            allocated_size,
            chunk_digests,
            blob_digests,
            raw_fingerprint: Some(raw_fingerprint),
            parent_base_image_id: None,
            base_disk_format: Some("raw".to_string()),
            base_chunk_digests,
            created_at: now_rfc3339(),
        };

        self.put_image(record.clone(), Some(&req.tag))?;
        Ok(record)
    }

    /// Creates a derived VM image inheriting its parent's `boot` layer, `base-disk` chunks, and
    /// prior `delta-layer`s while appending at most one compact `qcow2+zstd` delta layer
    /// (`application/vnd.oskit.vm.disk.delta.v1.qcow2+zstd`).
    ///
    /// Delegates to [`ImageDb::import_delta_image_with_opts`] with `flatten = false`.
    pub fn import_delta_image(&self, req: DeltaImportRequest) -> Result<ImageRecord> {
        self.import_delta_image_with_opts(req, false)
    }

    /// Like [`ImageDb::import_delta_image`], with explicit control over non-Reflink flattening:
    ///
    /// - On filesystems supporting CoW Reflink (Linux Btrfs/XFS, macOS APFS, Windows ReFS):
    ///   0ms Reflink-clones the parent `base.raw` and applies the delta in place into `base.raw`.
    /// - On filesystems without Reflink (ext4 / NTFS):
    ///   - `flatten == false`: materializes a space-saving read-only (`0444`) `base.qcow2` backed
    ///     by the parent's `base.raw` (only when the parent itself is `base.raw`; if the parent is
    ///     already `base.qcow2`, automatically flattens to `base.raw` so backing depth stays `<= 2`).
    ///   - `flatten == true`: sparse-copies the parent's disk and applies the delta into a
    ///     standalone flat read-only `base.raw`.
    pub fn import_delta_image_with_opts(
        &self,
        req: DeltaImportRequest,
        flatten: bool,
    ) -> Result<ImageRecord> {
        self.import_delta_image_inner(req, true, flatten)
    }

    pub(crate) fn import_delta_image_inner(
        &self,
        req: DeltaImportRequest,
        allow_reflink: bool,
        flatten: bool,
    ) -> Result<ImageRecord> {
        let parent = self.inspect(&req.parent_ref_or_id)?;
        let parent_disk = {
            let candidate = self.resolved_base_disk_path(&parent)?;
            if candidate.is_file() {
                candidate
            } else {
                self.materialize_base_raw(&parent.id, DEFAULT_PULL_CONCURRENCY, true)?
            }
        };
        let parent_is_qcow2 = parent.is_qcow2_base_disk()
            || oskit_store::is_qcow2_file(&parent_disk).unwrap_or(false);

        // When the parent's local disk is `base.qcow2`, flatten it to a temporary raw file so
        // delta diffing compares against the true logical disk AND the derived image flattens to
        // `base.raw` (strictly keeping backing chain depth <= 2).
        let mut temp_parent_raw_guard: Option<PathBuf> = None;
        let parent_base_raw = if parent_is_qcow2 {
            let tmp_raw = self.staging_dir().join(format!(
                ".parent-flat-{}-{}.raw.tmp",
                std::process::id(),
                uuid::Uuid::new_v4()
            ));
            fs::create_dir_all(self.staging_dir())?;
            oskit_store::convert_qcow2_to_raw(&parent_disk, &tmp_raw).map_err(|e| {
                let _ = fs::remove_file(&tmp_raw);
                ImageError::InvalidManifest(format!(
                    "failed flattening parent base.qcow2 '{}': {e}",
                    parent_disk.display()
                ))
            })?;
            temp_parent_raw_guard = Some(tmp_raw.clone());
            tmp_raw
        } else {
            parent_disk
        };

        let result = (|| -> Result<ImageRecord> {
            let blobs_dir = self.blobs_dir();
            let next_seq = parent
                .manifest
                .delta_layers()
                .iter()
                .map(|d| d.seq)
                .max()
                .unwrap_or(0)
                + 1;

            let maybe_delta = match req.modified_disk_path {
                Some(ref mod_disk) => pack_delta_qcow2_zstd(
                    &parent_base_raw,
                    mod_disk,
                    &blobs_dir,
                    next_seq,
                    &req.pack_options,
                )?,
                None => None,
            };

            let mut layers: Vec<OciDescriptor> = Vec::new();
            let mut blob_digests: Vec<String> = Vec::new();
            let mut chunk_digests: Vec<String> = Vec::new();

            // 1. Boot layer (override if requested, otherwise inherit parent's boot layer).
            if let Some(ref boot_override) = req.boot_dir {
                let boot_layer = pack_boot_dir_to_tar_zstd(
                    boot_override,
                    &blobs_dir,
                    req.pack_options.zstd_level,
                    req.pack_options.threads,
                )?;
                blob_digests.push(boot_layer.digest.clone());
                layers.push(boot_layer.to_descriptor());
            } else if let Some(parent_boot_desc) = parent.manifest.boot_layer() {
                blob_digests.push(parent_boot_desc.digest.clone());
                layers.push(parent_boot_desc.clone());
            }

            // 2. Inherit parent's base-disk chunks and historical delta-layers in order.
            for layer in &parent.manifest.layers {
                match layer.media_type.as_str() {
                    MEDIA_TYPE_VM_DISK_CHUNK => {
                        chunk_digests.push(layer.digest.clone());
                        blob_digests.push(layer.digest.clone());
                        layers.push(layer.clone());
                    }
                    MEDIA_TYPE_VM_DISK_DELTA => {
                        blob_digests.push(layer.digest.clone());
                        layers.push(layer.clone());
                    }
                    _ => {}
                }
            }

            // 3. Append the new delta-layer when disk clusters changed.
            let disk_virtual_size = if let Some(ref delta) = maybe_delta {
                blob_digests.push(delta.digest.clone());
                layers.push(delta.to_descriptor());
                delta.disk_virtual_size
            } else {
                parent.disk_virtual_size
            };

            let (config_bytes, config_desc) = req.config.to_json_and_descriptor()?;
            let (config_digest, _, _) = self.write_blob_bytes(&config_bytes)?;
            blob_digests.push(config_digest.clone());

            let manifest = OciImageManifest::new_vm(config_desc, layers);
            let manifest_bytes = serde_json::to_vec(&manifest)?;
            let (image_id, _, _) = self.write_blob_bytes(&manifest_bytes)?;
            blob_digests.push(image_id.clone());

            let img_dir = self.image_dir(&image_id)?;
            fs::create_dir_all(&img_dir)?;

            // Enforce depth <= 2: if parent is already `base.qcow2`, auto-flatten to `base.raw`.
            let effective_flatten = flatten || parent_is_qcow2;
            let (dest_disk, disk_format, parent_base_image_id) = if parent_is_qcow2 {
                // We already flattened parent into `parent_base_raw` in staging_dir; apply delta
                // onto a copy/move to `img_dir/base.raw`.
                let dest_raw = img_dir.join("base.raw");
                let dest_qcow2 = img_dir.join("base.qcow2");
                let tmp_out = img_dir.join(format!(
                    ".flat-child-{}-{}.raw.tmp",
                    std::process::id(),
                    uuid::Uuid::new_v4()
                ));
                let mat_res = (|| -> Result<()> {
                    if let Some(ref delta) = maybe_delta {
                        if !try_clone_raw_reflink(&parent_base_raw, &tmp_out)? {
                            copy_sparse_raw(&parent_base_raw, &tmp_out, false)?;
                        }
                        apply_qcow2_delta_in_place(&tmp_out, &delta.blob_path)?;
                    } else if !try_clone_raw_reflink(&parent_base_raw, &tmp_out)? {
                        copy_sparse_raw(&parent_base_raw, &tmp_out, false)?;
                    }
                    if req.seal_readonly {
                        seal_file_readonly(&tmp_out)?;
                    }
                    if dest_raw.exists() {
                        let _ = make_file_writable(&dest_raw);
                    }
                    fs::rename(&tmp_out, &dest_raw)?;
                    if dest_qcow2.exists() {
                        let _ = make_file_writable(&dest_qcow2);
                        let _ = fs::remove_file(&dest_qcow2);
                    }
                    Ok(())
                })();
                if mat_res.is_err() {
                    let _ = make_file_writable(&tmp_out);
                    let _ = fs::remove_file(&tmp_out);
                }
                mat_res?;
                (dest_raw, "raw".to_string(), None)
            } else {
                let mat = materialize_delta_disk_from_parent(
                    &parent_base_raw,
                    maybe_delta.as_ref().map(|d| d.blob_path.as_path()),
                    &img_dir,
                    disk_virtual_size,
                    req.seal_readonly,
                    effective_flatten,
                    allow_reflink,
                )?;
                let parent_ref = if mat.backed_by_parent {
                    Some(parent.id.clone())
                } else {
                    None
                };
                (mat.path, mat.format.to_string(), parent_ref)
            };

            let boot_src_to_copy = req.boot_dir.as_ref().or(parent.boot_dir.as_ref());
            let dest_boot = if let Some(boot_src) = boot_src_to_copy.filter(|p| p.is_dir()) {
                let target = img_dir.join("boot");
                if boot_src != &target {
                    copy_dir_recursive(boot_src, &target)?;
                }
                Some(target)
            } else {
                None
            };

            fs::write(img_dir.join("config.json"), &config_bytes)?;
            fs::write(img_dir.join("manifest.json"), &manifest_bytes)?;

            let allocated_size = sparse_allocated_bytes(&dest_disk);
            let raw_fingerprint = compute_raw_fingerprint(&dest_disk)?;
            let initial_tags = req
                .tag
                .as_ref()
                .map(|t| vec![t.canonical()])
                .unwrap_or_default();
            let base_chunk_digests = chunk_digests.clone();

            let record = ImageRecord {
                id: image_id,
                config_digest,
                config: req.config,
                manifest,
                tags: initial_tags,
                base_raw_path: Some(dest_disk),
                boot_dir: dest_boot,
                rootfs_dir: None,
                disk_virtual_size,
                allocated_size,
                chunk_digests,
                blob_digests,
                raw_fingerprint: Some(raw_fingerprint),
                parent_base_image_id,
                base_disk_format: Some(disk_format),
                base_chunk_digests,
                created_at: now_rfc3339(),
            };

            self.put_image(record.clone(), req.tag.as_ref())?;
            Ok(record)
        })();

        if let Some(tmp_raw) = temp_parent_raw_guard {
            let _ = make_file_writable(&tmp_raw);
            let _ = fs::remove_file(&tmp_raw);
        }
        result
    }

    /// Reconstructs `images/<id>/base.raw` from locally stored chunk and delta blobs.
    pub fn materialize_base_raw(
        &self,
        ref_or_id: &str,
        concurrency: usize,
        seal_readonly: bool,
    ) -> Result<PathBuf> {
        let record = self.inspect(ref_or_id)?;
        let img_dir = self.image_dir(&record.id)?;
        fs::create_dir_all(&img_dir)?;
        let dest_raw = img_dir.join("base.raw");
        let existing_qcow2 = img_dir.join("base.qcow2");
        if dest_raw.exists() {
            let _ = make_file_writable(&dest_raw);
        }
        let chunks = record.manifest.disk_chunks()?;
        let deltas = record.manifest.delta_layers();

        let all_blobs_present = chunks.iter().all(|c| self.has_blob(&c.digest))
            && deltas.iter().all(|d| self.has_blob(&d.digest));
        if !all_blobs_present && existing_qcow2.is_file() {
            oskit_store::convert_qcow2_to_raw(&existing_qcow2, &dest_raw).map_err(|e| {
                ImageError::InvalidManifest(format!(
                    "failed flattening base.qcow2 '{}': {e}",
                    existing_qcow2.display()
                ))
            })?;
            if seal_readonly {
                seal_file_readonly(&dest_raw)?;
            }
            return Ok(dest_raw);
        }
        let mut sources = Vec::with_capacity(chunks.len());
        for c in chunks {
            sources.push(LocalChunkSource {
                offset: c.offset,
                virtual_size: c.virtual_size,
                expected_digest: Some(c.digest.clone()),
                expected_raw_sha256: c.raw_sha256.clone(),
                blob_path: self.blob_path(&c.digest)?,
            });
        }
        let workers = if concurrency == 0 {
            DEFAULT_PULL_CONCURRENCY
        } else {
            concurrency
        };
        if deltas.is_empty() {
            unpack_chunks_to_sparse_raw(
                &sources,
                &dest_raw,
                record.disk_virtual_size,
                workers,
                seal_readonly,
            )?;
        } else {
            let mut current_raw = img_dir.join(format!(
                ".mat-base-{}-{}.raw.tmp",
                std::process::id(),
                uuid::Uuid::new_v4()
            ));
            unpack_chunks_to_sparse_raw(
                &sources,
                &current_raw,
                record.disk_virtual_size,
                workers,
                false,
            )?;
            for (idx, delta) in deltas.iter().enumerate() {
                let is_last = idx + 1 == deltas.len();
                let next_raw = if is_last {
                    dest_raw.clone()
                } else {
                    img_dir.join(format!(
                        ".mat-delta-{}-{}.raw.tmp",
                        idx,
                        uuid::Uuid::new_v4()
                    ))
                };
                let delta_blob = self.blob_path(&delta.digest)?;
                let res = apply_qcow2_delta_to_raw(
                    &current_raw,
                    &delta_blob,
                    &next_raw,
                    is_last && seal_readonly,
                );
                let _ = make_file_writable(&current_raw);
                let _ = fs::remove_file(&current_raw);
                res?;
                current_raw = next_raw;
            }
        }
        Ok(dest_raw)
    }

    /// Streams one or more images from `ImageDb` into a dual Docker + OCI tar archive (`docker save`).
    pub fn export_image_tar<W: Write>(
        &self,
        refs: &[String],
        writer: W,
    ) -> Result<ArchiveExportReport> {
        export_image_tar(self, refs, writer)
    }

    /// Imports one or more images from a Docker / OCI tar stream (`docker load`), verifying
    /// SHA-256 digests and reconstructing sparse `base.raw` images.
    pub fn import_image_tar<R: Read>(&self, reader: R) -> Result<ArchiveImportReport> {
        import_image_tar(self, reader)
    }

    /// Persists an [`ImageRecord`], updates tag mapping, and atomically adjusts blob refcounts.
    pub fn put_image(&self, mut record: ImageRecord, tag: Option<&ImageRef>) -> Result<()> {
        let unique_blobs: BTreeSet<String> = record.blob_digests.iter().cloned().collect();
        record.blob_digests = unique_blobs.iter().cloned().collect();

        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut images = write_txn.open_table(TABLE_IMAGES).map_err(db_err)?;
            let mut tags = write_txn.open_table(TABLE_TAGS).map_err(db_err)?;
            let mut refs = write_txn.open_table(TABLE_BLOB_REFS).map_err(db_err)?;

            let old_blobs: BTreeSet<String> = images
                .get(record.id.as_str())
                .map_err(db_err)?
                .and_then(|g| serde_json::from_str::<ImageRecord>(g.value()).ok())
                .map(|r| r.blob_digests.into_iter().collect())
                .unwrap_or_default();

            for added in unique_blobs.difference(&old_blobs) {
                let cur = refs.get(added.as_str()).map_err(db_err)?.map_or(0, |v| v.value());
                refs.insert(added.as_str(), cur.saturating_add(1))
                    .map_err(db_err)?;
            }
            for removed in old_blobs.difference(&unique_blobs) {
                let cur = refs
                    .get(removed.as_str())
                    .map_err(db_err)?
                    .map_or(0, |v| v.value());
                if cur <= 1 {
                    refs.remove(removed.as_str()).map_err(db_err)?;
                } else {
                    refs.insert(removed.as_str(), cur - 1).map_err(db_err)?;
                }
            }

            if let Some(t) = tag {
                let canonical = t.canonical();
                // If tag previously pointed at another image, drop its reverse tag list later via read.
                tags.insert(canonical.as_str(), record.id.as_str())
                    .map_err(db_err)?;
            }

            let mut all_tags = Vec::new();
            for item in tags.iter().map_err(db_err)? {
                let (k, v) = item.map_err(db_err)?;
                if v.value() == record.id {
                    all_tags.push(k.value().to_string());
                }
            }
            record.tags = all_tags;

            let json = serde_json::to_string(&record)?;
            images
                .insert(record.id.as_str(), json.as_str())
                .map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Assigns a new tag pointing to an existing image (tag or id).
    pub fn tag(&self, source_ref_or_id: &str, target: &ImageRef) -> Result<ImageRecord> {
        let mut record = self.inspect(source_ref_or_id)?;
        let canonical = target.canonical();
        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut tags = write_txn.open_table(TABLE_TAGS).map_err(db_err)?;
            let mut images = write_txn.open_table(TABLE_IMAGES).map_err(db_err)?;
            tags.insert(canonical.as_str(), record.id.as_str())
                .map_err(db_err)?;
            let mut all_tags = Vec::new();
            for item in tags.iter().map_err(db_err)? {
                let (k, v) = item.map_err(db_err)?;
                if v.value() == record.id {
                    all_tags.push(k.value().to_string());
                }
            }
            record.tags = all_tags;
            let json = serde_json::to_string(&record)?;
            images
                .insert(record.id.as_str(), json.as_str())
                .map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;
        Ok(record)
    }

    /// Inspects a local image by full ID, short hex prefix, or image reference tag.
    pub fn inspect(&self, ref_or_id: &str) -> Result<ImageRecord> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let images = read_txn.open_table(TABLE_IMAGES).map_err(db_err)?;
        let tags = read_txn.open_table(TABLE_TAGS).map_err(db_err)?;

        let resolved_id = resolve_image_id(&images, &tags, ref_or_id)?
            .ok_or_else(|| ImageError::ImageNotFound(ref_or_id.to_string()))?;

        let raw_json = images
            .get(resolved_id.as_str())
            .map_err(db_err)?
            .ok_or_else(|| ImageError::ImageNotFound(ref_or_id.to_string()))?;
        let mut record: ImageRecord = serde_json::from_str(raw_json.value())?;

        let mut current_tags = Vec::new();
        for item in tags.iter().map_err(db_err)? {
            let (k, v) = item.map_err(db_err)?;
            if v.value() == resolved_id {
                current_tags.push(k.value().to_string());
            }
        }
        record.tags = current_tags;
        Ok(record)
    }

    /// Lists all locally stored images sorted by creation timestamp (newest first).
    pub fn list(&self) -> Result<Vec<ImageRecord>> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let images = read_txn.open_table(TABLE_IMAGES).map_err(db_err)?;
        let tags = read_txn.open_table(TABLE_TAGS).map_err(db_err)?;

        let mut tag_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for item in tags.iter().map_err(db_err)? {
            let (k, v) = item.map_err(db_err)?;
            tag_map
                .entry(v.value().to_string())
                .or_default()
                .push(k.value().to_string());
        }

        let mut out = Vec::new();
        for item in images.iter().map_err(db_err)? {
            let (_, v) = item.map_err(db_err)?;
            let mut rec: ImageRecord = serde_json::from_str(v.value())?;
            rec.tags = tag_map.remove(&rec.id).unwrap_or_default();
            out.push(rec);
        }
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    /// Removes a tag or deletes an image and any unreferenced blobs/files.
    pub fn remove(&self, ref_or_id: &str, force: bool) -> Result<RemoveReport> {
        let mut report = RemoveReport::default();
        let canonical_tag = ImageRef::parse(ref_or_id).ok().map(|r| r.canonical());
        let mut blobs_to_delete = Vec::new();
        let mut image_id_to_purge: Option<String> = None;

        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut images = write_txn.open_table(TABLE_IMAGES).map_err(db_err)?;
            let mut tags = write_txn.open_table(TABLE_TAGS).map_err(db_err)?;
            let mut refs = write_txn.open_table(TABLE_BLOB_REFS).map_err(db_err)?;

            let target_id = resolve_image_id_rw(&images, &tags, ref_or_id)?
                .ok_or_else(|| ImageError::ImageNotFound(ref_or_id.to_string()))?;

            let existing_tags: Vec<String> = tags
                .iter()
                .map_err(db_err)?
                .filter_map(|res| res.ok())
                .filter(|(_, v)| v.value() == target_id)
                .map(|(k, _)| k.value().to_string())
                .collect();

            let removing_by_tag = canonical_tag
                .as_ref()
                .is_some_and(|t| existing_tags.contains(t));

            if removing_by_tag && existing_tags.len() > 1 && !force {
                let tag_name = canonical_tag.expect("checked");
                tags.remove(tag_name.as_str()).map_err(db_err)?;
                report.untagged.push(tag_name);
            } else if !removing_by_tag && existing_tags.len() > 1 && !force {
                return Err(ImageError::ImageInUse(existing_tags.join(", ")));
            } else {
                // Protect parent base images still referenced by derived child `base.qcow2` images.
                if !force {
                    let mut dependent_children = Vec::new();
                    for item in images.iter().map_err(db_err)? {
                        let (k, v) = item.map_err(db_err)?;
                        if k.value() == target_id {
                            continue;
                        }
                        if let Ok(rec) = serde_json::from_str::<ImageRecord>(v.value())
                            && rec.parent_base_image_id.as_deref() == Some(target_id.as_str())
                        {
                            let label = rec
                                .tags
                                .first()
                                .cloned()
                                .unwrap_or_else(|| rec.id.clone());
                            dependent_children.push(label);
                        }
                    }
                    if !dependent_children.is_empty() {
                        return Err(ImageError::ImageInUse(format!(
                            "referenced as backing base by child image(s): {}",
                            dependent_children.join(", ")
                        )));
                    }
                }
                for t in existing_tags {
                    tags.remove(t.as_str()).map_err(db_err)?;
                    report.untagged.push(t);
                }
                if let Some(raw_json) = images.remove(target_id.as_str()).map_err(db_err)? {
                    let record: ImageRecord = serde_json::from_str(raw_json.value())?;
                    for blob in record.blob_digests {
                        let cur = refs.get(blob.as_str()).map_err(db_err)?.map_or(0, |v| v.value());
                        if cur <= 1 {
                            refs.remove(blob.as_str()).map_err(db_err)?;
                            blobs_to_delete.push(blob);
                        } else {
                            refs.insert(blob.as_str(), cur - 1).map_err(db_err)?;
                        }
                    }
                }
                image_id_to_purge = Some(target_id);
            }
        }
        write_txn.commit().map_err(db_err)?;

        if let Some(ref img_id) = image_id_to_purge {
            if let Ok(dir) = self.image_dir(img_id) {
                report.freed_bytes += remove_tree_readonly(&dir);
            }
            report.removed_image_id = Some(img_id.clone());
        }

        for digest in blobs_to_delete {
            if let Ok(path) = self.blob_path(&digest)
                && path.exists() {
                    let freed = sparse_allocated_bytes(&path);
                    if fs::remove_file(&path).is_ok() {
                        report.removed_blobs += 1;
                        report.freed_bytes += freed;
                    }
                }
        }

        Ok(report)
    }

    /// Returns true if `digest` is currently referenced in `TABLE_BLOB_REFS`.
    pub(crate) fn is_blob_referenced(&self, digest: &str) -> bool {
        let Ok(read_txn) = self.db.begin_read() else {
            return false;
        };
        let Ok(refs) = read_txn.open_table(TABLE_BLOB_REFS) else {
            return false;
        };
        refs.get(digest)
            .ok()
            .flatten()
            .is_some_and(|v| v.value() > 0)
    }

    /// Removes untagged images, unreferenced blobs, leftover `images/` directories, expired
    /// `tmp/` staging files (> 1h), and dead `TABLE_BUILD_CACHE` references.
    pub fn prune(&self) -> Result<PruneReport> {
        self.prune_with_tmp_ttl(PRUNE_TMP_TTL)
    }

    /// Like [`ImageDb::prune`], with an explicit age threshold before deleting temporary/staging files.
    pub fn prune_with_tmp_ttl(&self, tmp_ttl: Duration) -> Result<PruneReport> {
        let mut report = PruneReport::default();
        // Fixed-point untagged prune: never delete a parent image still referenced via
        // `parent_base_image_id` by any live child image (even if the parent itself is untagged).
        loop {
            let all = self.list()?;
            let referenced_parents: BTreeSet<String> = all
                .iter()
                .filter_map(|rec| rec.parent_base_image_id.clone())
                .collect();
            let mut removed_any = false;
            for rec in all {
                if rec.tags.is_empty()
                    && !referenced_parents.contains(&rec.id)
                    && let Ok(rem) = self.remove(&rec.id, false)
                {
                    if let Some(id) = rem.removed_image_id {
                        report.removed_images.push(id);
                        removed_any = true;
                    }
                    report.removed_blobs += rem.removed_blobs;
                    report.freed_bytes += rem.freed_bytes;
                }
            }
            if !removed_any {
                break;
            }
        }

        // Collect live image IDs, image directory hexes, and referenced blob hexes.
        let (live_image_ids, live_image_hexes, live_hexes): (
            BTreeSet<String>,
            BTreeSet<String>,
            BTreeSet<String>,
        ) = {
            let read_txn = self.db.begin_read().map_err(db_err)?;
            let images_tbl = read_txn.open_table(TABLE_IMAGES).map_err(db_err)?;
            let refs_tbl = read_txn.open_table(TABLE_BLOB_REFS).map_err(db_err)?;

            let mut img_ids = BTreeSet::new();
            let mut img_hexes = BTreeSet::new();
            let mut blob_hexes = BTreeSet::new();

            for item in images_tbl.iter().map_err(db_err)? {
                let (k, v) = item.map_err(db_err)?;
                let id = k.value().to_string();
                if let Ok(h) = digest_hex(&id) {
                    img_hexes.insert(h.to_string());
                }
                img_ids.insert(id);
                if let Ok(rec) = serde_json::from_str::<ImageRecord>(v.value()) {
                    for d in &rec.blob_digests {
                        if let Ok(h) = digest_hex(d) {
                            blob_hexes.insert(h.to_string());
                        }
                    }
                }
            }
            for item in refs_tbl.iter().map_err(db_err)? {
                let (k, v) = item.map_err(db_err)?;
                if v.value() > 0
                    && let Ok(h) = digest_hex(k.value())
                {
                    blob_hexes.insert(h.to_string());
                }
            }
            (img_ids, img_hexes, blob_hexes)
        };

        // Prune dead `TABLE_BUILD_CACHE` references pointing at deleted/missing image IDs.
        {
            let write_txn = self.db.begin_write().map_err(db_err)?;
            {
                let mut cache = write_txn.open_table(TABLE_BUILD_CACHE).map_err(db_err)?;
                let dead_keys: Vec<String> = cache
                    .iter()
                    .map_err(db_err)?
                    .filter_map(|r| r.ok())
                    .filter(|(_, v)| !live_image_ids.contains(v.value()))
                    .map(|(k, _)| k.value().to_string())
                    .collect();
                for k in dead_keys {
                    let _ = cache.remove(k.as_str()).map_err(db_err)?;
                }
            }
            write_txn.commit().map_err(db_err)?;
        }

        // Clean unreferenced blobs while skipping recently created `.tmp` files in flight.
        let blobs_dir = self.blobs_dir();
        if blobs_dir.is_dir() {
            for entry in fs::read_dir(&blobs_dir)? {
                let entry = entry?;
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    if is_path_older_than(&path, tmp_ttl) {
                        let freed = sparse_allocated_bytes(&path);
                        if fs::remove_file(&path).is_ok() {
                            report.freed_bytes += freed;
                        }
                    }
                    continue;
                }
                if !live_hexes.contains(&name) {
                    let freed = sparse_allocated_bytes(&path);
                    if fs::remove_file(&path).is_ok() {
                        report.removed_blobs += 1;
                        report.freed_bytes += freed;
                    }
                }
            }
        }

        // Scan and clean leftover `images/<hex>` directories not tracked in `TABLE_IMAGES`,
        // skipping any directory containing a recent `.tmp` file from an in-flight pull/import.
        let images_dir = self.root_dir.join("images");
        if images_dir.is_dir() {
            for entry in fs::read_dir(&images_dir)? {
                let entry = entry?;
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if live_image_hexes.contains(&name) {
                    continue;
                }
                if name.starts_with('.') {
                    if is_path_older_than(&path, tmp_ttl) {
                        report.freed_bytes += remove_tree_readonly(&path);
                    }
                    continue;
                }
                if path.is_dir() && dir_contains_recent_tmp(&path, tmp_ttl) {
                    continue;
                }
                report.freed_bytes += remove_tree_readonly(&path);
            }
        }

        // Clean expired staging files/directories in `tmp/` (> tmp_ttl).
        let tmp_dir = self.staging_dir();
        if tmp_dir.is_dir() {
            for entry in fs::read_dir(&tmp_dir)? {
                let entry = entry?;
                let path = entry.path();
                if is_path_older_than(&path, tmp_ttl) {
                    report.freed_bytes += remove_tree_readonly(&path);
                }
            }
        }

        Ok(report)
    }

    /// Looks up a cached image ID for a deterministic build step cache key.
    pub fn get_build_cache(&self, key: &str) -> Result<Option<String>> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let cache = read_txn.open_table(TABLE_BUILD_CACHE).map_err(db_err)?;
        Ok(cache.get(key).map_err(db_err)?.map(|v| v.value().to_string()))
    }

    /// Records a build step cache mapping (`step_cache_key -> image_id`).
    pub fn set_build_cache(&self, key: &str, image_id: &str) -> Result<()> {
        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut cache = write_txn.open_table(TABLE_BUILD_CACHE).map_err(db_err)?;
            cache.insert(key, image_id).map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Loads persisted registry configuration.
    pub fn registry_config(&self) -> Result<RegistryConfig> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let cfg = read_txn.open_table(TABLE_CONFIG).map_err(db_err)?;
        match cfg.get(KEY_REGISTRY_CONFIG).map_err(db_err)? {
            Some(v) => Ok(serde_json::from_str(v.value())?),
            None => Ok(RegistryConfig::default()),
        }
    }

    /// Saves registry configuration atomically.
    pub fn save_registry_config(&self, config: &RegistryConfig) -> Result<()> {
        let json = serde_json::to_string(config)?;
        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut cfg = write_txn.open_table(TABLE_CONFIG).map_err(db_err)?;
            cfg.insert(KEY_REGISTRY_CONFIG, json.as_str())
                .map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Adds a registry host (e.g. `192.168.1.10:5000`) to `insecure_registries`.
    pub fn add_insecure_registry(&self, host: &str) -> Result<RegistryConfig> {
        let normalized = host.trim().to_ascii_lowercase();
        let mut cfg = self.registry_config()?;
        if !cfg.insecure_registries.contains(&normalized) {
            cfg.insecure_registries.push(normalized);
            cfg.insecure_registries.sort();
            self.save_registry_config(&cfg)?;
        }
        Ok(cfg)
    }

    /// Removes a registry host from `insecure_registries`.
    pub fn remove_insecure_registry(&self, host: &str) -> Result<RegistryConfig> {
        let normalized = host.trim().to_ascii_lowercase();
        let mut cfg = self.registry_config()?;
        cfg.insecure_registries.retain(|h| h != &normalized);
        self.save_registry_config(&cfg)?;
        Ok(cfg)
    }

    /// Returns true if plain HTTP is allowed for `host` (including loopback addresses).
    pub fn is_insecure_registry(&self, host: &str) -> Result<bool> {
        Ok(self.registry_config()?.is_insecure(host))
    }

    /// Registers a mirror endpoint for `upstream` (preserving explicit `http://` or `https://`).
    pub fn add_registry_mirror(&self, upstream: &str, mirror: &str) -> Result<RegistryConfig> {
        let key = normalize_upstream_registry_key(upstream);
        let val = normalize_mirror_endpoint(mirror);
        if key.is_empty() || val.is_empty() {
            return Err(ImageError::InvalidReference {
                input: format!("{upstream}={mirror}"),
                reason: "upstream and mirror cannot be empty".to_string(),
            });
        }
        let mut cfg = self.registry_config()?;
        let entry = cfg.registry_mirrors.entry(key).or_default();
        let val_bare = strip_mirror_scheme(&val);
        if let Some(existing) = entry
            .iter_mut()
            .find(|e| e.as_str() == val || strip_mirror_scheme(e) == val_bare)
        {
            *existing = val;
        } else {
            entry.push(val);
        }
        self.save_registry_config(&cfg)?;
        Ok(cfg)
    }

    /// Removes a specific `mirror` from `upstream` when `mirror` is `Some`, or removes all
    /// configured mirrors for `upstream` when `mirror` is `None`.
    pub fn remove_registry_mirror(
        &self,
        upstream: &str,
        mirror: Option<&str>,
    ) -> Result<RegistryConfig> {
        let key = normalize_upstream_registry_key(upstream);
        let mut cfg = self.registry_config()?;
        match mirror {
            None => {
                cfg.registry_mirrors.remove(&key);
            }
            Some(target) => {
                let norm_target = normalize_mirror_endpoint(target);
                let target_bare = strip_mirror_scheme(&norm_target);
                if let Some(list) = cfg.registry_mirrors.get_mut(&key) {
                    list.retain(|entry| {
                        entry != &norm_target && strip_mirror_scheme(entry) != target_bare
                    });
                    if list.is_empty() {
                        cfg.registry_mirrors.remove(&key);
                    }
                }
            }
        }
        self.save_registry_config(&cfg)?;
        Ok(cfg)
    }

    /// Returns all configured `upstream -> [mirror...]` mappings.
    pub fn list_registry_mirrors(&self) -> Result<BTreeMap<String, Vec<String>>> {
        Ok(self.registry_config()?.registry_mirrors)
    }

    /// Creates or amends a locally staged multi-architecture manifest list (`oskit manifest create`).
    pub fn create_manifest_list(
        &self,
        list_ref: &str,
        member_refs: &[String],
        amend: bool,
    ) -> Result<StagedManifestList> {
        if member_refs.is_empty() {
            return Err(ImageError::InvalidManifest(
                "manifest list requires at least one member image".to_string(),
            ));
        }
        let target_canonical = ImageRef::parse(list_ref)?.canonical();

        let mut members: Vec<ManifestListMember> = if amend {
            self.get_manifest_list(&target_canonical)
                .map(|existing| existing.members)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        for raw_member in member_refs {
            let rec = self.inspect(raw_member)?;
            let member_canonical = ImageRef::parse(raw_member)
                .map(|r| r.canonical())
                .unwrap_or_else(|_| rec.id.clone());
            let mf_bytes = serde_json::to_vec(&rec.manifest)?;
            let digest = sha256_digest(&mf_bytes);
            let size = mf_bytes.len() as u64;
            let media_type = rec
                .manifest
                .media_type
                .clone()
                .unwrap_or_else(|| MEDIA_TYPE_OCI_MANIFEST.to_string());
            let platform = OciPlatform {
                os: normalize_os(&rec.config.os),
                architecture: normalize_arch(&rec.config.architecture),
                variant: None,
                os_version: None,
            };

            let new_member = ManifestListMember {
                reference: member_canonical,
                digest,
                size,
                media_type,
                platform: platform.clone(),
            };

            if let Some(pos) = members.iter().position(|m| {
                m.reference == new_member.reference || m.platform == platform
            }) {
                members[pos] = new_member;
            } else {
                members.push(new_member);
            }
        }

        let staged = build_staged_manifest_list(target_canonical, members)?;
        self.put_manifest_list(staged.clone())?;
        Ok(staged)
    }

    /// Stores a [`StagedManifestList`] directly into `images.db`.
    pub fn put_manifest_list(&self, mut list: StagedManifestList) -> Result<()> {
        if let Ok(parsed) = ImageRef::parse(&list.name) {
            list.name = parsed.canonical();
        }
        let index_bytes = serde_json::to_vec(&list.index)?;
        list.digest = sha256_digest(&index_bytes);
        let json = serde_json::to_string(&list)?;

        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut tbl = write_txn.open_table(TABLE_MANIFEST_LISTS).map_err(db_err)?;
            tbl.insert(list.name.as_str(), json.as_str())
                .map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Retrieves a locally staged manifest list by reference name.
    pub fn get_manifest_list(&self, list_ref: &str) -> Result<StagedManifestList> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let tbl = read_txn.open_table(TABLE_MANIFEST_LISTS).map_err(db_err)?;
        if let Some(val) = tbl.get(list_ref).map_err(db_err)? {
            return Ok(serde_json::from_str(val.value())?);
        }
        if let Ok(parsed) = ImageRef::parse(list_ref) {
            let canonical = parsed.canonical();
            if let Some(val) = tbl.get(canonical.as_str()).map_err(db_err)? {
                return Ok(serde_json::from_str(val.value())?);
            }
        }
        Err(ImageError::ImageNotFound(list_ref.to_string()))
    }

    /// Alias of [`ImageDb::get_manifest_list`] for `oskit manifest inspect`.
    pub fn inspect_manifest_list(&self, list_ref: &str) -> Result<StagedManifestList> {
        self.get_manifest_list(list_ref)
    }

    /// Lists all locally staged manifest lists sorted by canonical name.
    pub fn list_manifest_lists(&self) -> Result<Vec<StagedManifestList>> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let tbl = read_txn.open_table(TABLE_MANIFEST_LISTS).map_err(db_err)?;
        let mut out: Vec<StagedManifestList> = Vec::new();
        for item in tbl.iter().map_err(db_err)? {
            let (_, v) = item.map_err(db_err)?;
            out.push(serde_json::from_str(v.value())?);
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Deletes a locally staged manifest list, returning `true` if it existed.
    pub fn remove_manifest_list(&self, list_ref: &str) -> Result<bool> {
        let canonical = ImageRef::parse(list_ref).ok().map(|r| r.canonical());
        let write_txn = self.db.begin_write().map_err(db_err)?;
        let removed = {
            let mut tbl = write_txn.open_table(TABLE_MANIFEST_LISTS).map_err(db_err)?;
            let mut did_remove = tbl.remove(list_ref).map_err(db_err)?.is_some();
            if !did_remove
                && let Some(ref c) = canonical
            {
                did_remove = tbl.remove(c.as_str()).map_err(db_err)?.is_some();
            }
            did_remove
        };
        write_txn.commit().map_err(db_err)?;
        Ok(removed)
    }
}

fn build_staged_manifest_list(
    name: String,
    members: Vec<ManifestListMember>,
) -> Result<StagedManifestList> {
    let descriptors: Vec<OciDescriptor> = members
        .iter()
        .map(|m| OciDescriptor {
            media_type: m.media_type.clone(),
            digest: m.digest.clone(),
            size: m.size,
            annotations: None,
            platform: Some(m.platform.clone()),
        })
        .collect();
    let index = OciImageIndex::new(descriptors);
    let index_bytes = serde_json::to_vec(&index)?;
    let digest = sha256_digest(&index_bytes);
    Ok(StagedManifestList {
        name,
        members,
        index,
        digest,
        updated_at: now_rfc3339(),
    })
}

fn db_err(e: impl std::fmt::Display) -> ImageError {
    ImageError::Database(e.to_string())
}

fn resolve_image_id<T: ReadableTable<&'static str, &'static str>>(
    images: &T,
    tags: &T,
    query: &str,
) -> Result<Option<String>> {
    if images.get(query).map_err(db_err)?.is_some() {
        return Ok(Some(query.to_string()));
    }
    if let Some(v) = tags.get(query).map_err(db_err)? {
        return Ok(Some(v.value().to_string()));
    }
    if let Ok(parsed) = ImageRef::parse(query) {
        let canonical = parsed.canonical();
        if let Some(v) = tags.get(canonical.as_str()).map_err(db_err)? {
            return Ok(Some(v.value().to_string()));
        }
    }
    let needle = query.strip_prefix("sha256:").unwrap_or(query);
    if needle.len() >= 6 && needle.bytes().all(|b| b.is_ascii_hexdigit()) {
        for item in images.iter().map_err(db_err)? {
            let (k, _) = item.map_err(db_err)?;
            let id = k.value();
            if let Some(hex_part) = id.strip_prefix("sha256:")
                && hex_part.starts_with(needle) {
                    return Ok(Some(id.to_string()));
                }
        }
    }
    Ok(None)
}

fn resolve_image_id_rw(
    images: &redb::Table<'_, &str, &str>,
    tags: &redb::Table<'_, &str, &str>,
    query: &str,
) -> Result<Option<String>> {
    resolve_image_id(images, tags, query)
}

/// Computes a fast fingerprint of a raw disk image using its size and head/tail samples.
pub(crate) fn compute_raw_fingerprint(path: &Path) -> Result<String> {
    use std::io::{Seek, SeekFrom};
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let mut hasher = Sha256::new();
    hasher.update(len.to_le_bytes());

    let sample_len = 64 * 1024usize;
    let mut buf = vec![0u8; sample_len];
    let n = f.read(&mut buf)?;
    hasher.update(&buf[..n]);
    if len > sample_len as u64 {
        let mid = (len / 2).saturating_sub((sample_len / 2) as u64);
        f.seek(SeekFrom::Start(mid))?;
        let n = f.read(&mut buf)?;
        hasher.update(&buf[..n]);

        let tail = len.saturating_sub(sample_len as u64);
        f.seek(SeekFrom::Start(tail))?;
        let n = f.read(&mut buf)?;
        hasher.update(&buf[..n]);
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn remove_tree_readonly(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    let mut freed = 0u64;
    if path.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                freed += remove_tree_readonly(&entry.path());
            }
        }
        let _ = fs::remove_dir(path);
    } else {
        freed += sparse_allocated_bytes(path);
        let _ = make_file_writable(path);
        let _ = fs::remove_file(path);
    }
    freed
}

/// Formats current UTC time as a lightweight RFC3339 timestamp without external crates.
pub(crate) fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

// Howard Hinnant's Gregorian civil date algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

fn is_path_older_than(path: &Path, ttl: Duration) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .is_ok_and(|age| age >= ttl)
}

fn dir_contains_recent_tmp(dir: &Path, ttl: Duration) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if (name.starts_with('.') || name.ends_with(".tmp"))
            && !is_path_older_than(&entry.path(), ttl)
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_cleans_leftover_images_expired_tmp_and_dead_build_cache_while_protecting_recent_tmp() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".tmp")
            .join("scratch")
            .join(format!("imagedb-prune-{}", uuid::Uuid::new_v4()));
        let db = ImageDb::open(&root).unwrap();

        // 1. Dead build cache entry pointing at non-existent image ID.
        db.set_build_cache("dead-step-key", "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap();

        // 2. Leftover failed image directory (not in TABLE_IMAGES, no active .tmp).
        let dead_img_dir = root
            .join("images")
            .join("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
        fs::create_dir_all(&dead_img_dir).unwrap();
        fs::write(dead_img_dir.join("base.raw"), vec![1u8; 4096]).unwrap();

        // 3. In-flight pull image directory with a fresh `.pull-1.raw.tmp` -> MUST be skipped!
        let inflight_img_dir = root
            .join("images")
            .join("1111111111111111111111111111111111111111111111111111111111111111");
        fs::create_dir_all(&inflight_img_dir).unwrap();
        fs::write(inflight_img_dir.join(".pull-1.raw.tmp"), vec![2u8; 1024]).unwrap();

        // 4. Fresh `.blob-x.tmp` in blobs/sha256/ -> MUST be skipped under default 1h TTL!
        let fresh_blob_tmp = db.blobs_dir().join(".blob-inflight.tmp");
        fs::write(&fresh_blob_tmp, b"partial").unwrap();

        // 5. Fresh file in tmp/ -> MUST be skipped under default 1h TTL, cleaned under 0s TTL!
        let staging_file = db.staging_dir().join("old-staging.tmp");
        fs::write(&staging_file, vec![3u8; 2048]).unwrap();

        let rep = db.prune().unwrap();
        assert!(!dead_img_dir.exists(), "leftover dead image dir should be pruned");
        assert!(inflight_img_dir.exists(), "in-flight image dir with recent .tmp must be preserved");
        assert!(fresh_blob_tmp.exists(), "recent .blob.tmp must be preserved");
        assert!(staging_file.exists(), "recent tmp/ file must be preserved under 1h TTL");
        assert!(
            db.get_build_cache("dead-step-key").unwrap().is_none(),
            "dead build cache reference should be removed"
        );
        let _ = rep;

        // Now prune with 0s TTL (simulating >1h old tmp files).
        let _ = db.prune_with_tmp_ttl(Duration::ZERO).unwrap();
        assert!(!fresh_blob_tmp.exists(), "expired .blob.tmp should be removed");
        assert!(!staging_file.exists(), "expired tmp/ file should be removed");
        assert!(!inflight_img_dir.exists(), "expired inflight image dir should be removed");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn no_reflink_delta_image_materializes_readonly_base_qcow2_vs_flatten_and_auto_flattens_grandchild() {
        use std::io::{Seek, SeekFrom};
        use crate::chunker::{DELTA_QCOW2_CLUSTER_SIZE, sha256_file};

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/scratch")
            .join(format!("imagedb-noreflink-{}", uuid::Uuid::new_v4().simple()));
        let db = ImageDb::open(&root).unwrap();

        let csz = DELTA_QCOW2_CLUSTER_SIZE; // 256 KiB
        let disk_size = 16 * csz; // 4 MiB filled with non-zero pattern
        let src_parent = root.join("src-parent.raw");
        {
            let mut f = File::create(&src_parent).unwrap();
            let mut pattern = vec![0u8; csz as usize];
            for idx in 0..16u64 {
                for (i, b) in pattern.iter_mut().enumerate() {
                    *b = ((idx as usize * 37 + i * 13 + 5) & 0xFF) as u8;
                }
                f.write_all(&pattern).unwrap();
            }
            f.sync_all().unwrap();
        }

        let pack_opts = PackOptions {
            chunk_size: 2 * 1024 * 1024,
            zstd_level: 1,
            threads: 2,
            skip_zero_chunks: true,
        };
        let parent_tag = ImageRef::parse("127.0.0.1:5000/oskit/base:v0").unwrap();
        let parent_rec = db
            .import_local_raw_image(LocalImportRequest {
                tag: parent_tag,
                config: VmImageConfig::default_for("linux", "amd64"),
                raw_path: src_parent.clone(),
                boot_dir: None,
                pack_options: pack_opts.clone(),
                seal_readonly: true,
            })
            .unwrap();
        assert_eq!(parent_rec.base_disk_format.as_deref(), Some("raw"));
        assert!(!parent_rec.base_chunk_digests.is_empty());
        assert_eq!(parent_rec.base_chunk_digests, parent_rec.chunk_digests);

        // Create modified disk changing only cluster 2 (256 KiB out of 4 MiB).
        let mod_v1 = root.join("mod-v1.raw");
        fs::copy(&src_parent, &mod_v1).unwrap();
        {
            let mut f = fs::OpenOptions::new().write(true).open(&mod_v1).unwrap();
            f.seek(SeekFrom::Start(2 * csz)).unwrap();
            f.write_all(&vec![0xABu8; csz as usize]).unwrap();
            f.sync_all().unwrap();
        }

        // 1. Simulated no-Reflink with flatten=false -> read-only base.qcow2 backed by parent base.raw.
        let mut cfg_v1 = parent_rec.config.clone();
        cfg_v1.runtime.env.push("MODE=qcow2".to_string());
        let child_qcow2_rec = db
            .import_delta_image_inner(
                DeltaImportRequest {
                    parent_ref_or_id: parent_rec.id.clone(),
                    tag: Some(ImageRef::parse("127.0.0.1:5000/oskit/app:v1-qcow2").unwrap()),
                    config: cfg_v1,
                    modified_disk_path: Some(mod_v1.clone()),
                    boot_dir: None,
                    pack_options: pack_opts.clone(),
                    seal_readonly: true,
                },
                false, // simulate ext4/NTFS (no Reflink)
                false, // default space-saving mode
            )
            .unwrap();

        assert_eq!(child_qcow2_rec.base_disk_format.as_deref(), Some("qcow2"));
        assert_eq!(
            child_qcow2_rec.parent_base_image_id.as_deref(),
            Some(parent_rec.id.as_str())
        );
        assert_eq!(child_qcow2_rec.base_chunk_digests, parent_rec.base_chunk_digests);

        let qcow2_path = db.resolved_base_disk_path(&child_qcow2_rec).unwrap();
        assert_eq!(qcow2_path.file_name().and_then(|n| n.to_str()), Some("base.qcow2"));
        assert!(oskit_store::is_qcow2_file(&qcow2_path).unwrap());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&qcow2_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o444, "base.qcow2 must be sealed read-only 0444");
        }

        // Verify base.qcow2 physical size is significantly smaller than 4 MiB parent base.raw.
        let parent_file_size = fs::metadata(parent_rec.base_raw_path.as_ref().unwrap())
            .unwrap()
            .len();
        let child_file_size = fs::metadata(&qcow2_path).unwrap().len();
        assert!(
            child_file_size < parent_file_size / 2,
            "expected base.qcow2 ({child_file_size}) << parent base.raw ({parent_file_size})"
        );

        // Verify backing header points to parent's base.raw with depth == 1 and flattened content matches 100%.
        let hdr = oskit_store::inspect_qcow2_header(&qcow2_path).unwrap();
        assert_eq!(hdr.backing_format.as_deref(), Some("raw"));
        assert_eq!(
            fs::canonicalize(hdr.backing_file.unwrap()).unwrap(),
            fs::canonicalize(parent_rec.base_raw_path.as_ref().unwrap()).unwrap()
        );
        assert_eq!(oskit_store::qcow2_backing_depth(&qcow2_path).unwrap(), 1);

        let verified_raw = root.join("verify-v1.raw");
        oskit_store::convert_qcow2_to_raw(&qcow2_path, &verified_raw).unwrap();
        assert_eq!(sha256_file(&verified_raw).unwrap(), sha256_file(&mod_v1).unwrap());

        // Derive two isolated instances from read-only base.qcow2 via RootDiskManager (depth <= 2!).
        let mgr = oskit_store::RootDiskManager::new();
        let grown = disk_size + 2 * csz;
        let inst1 = mgr
            .prepare_root_disk(&oskit_store::RootDiskPrepareOpts {
                base_raw: qcow2_path.clone(),
                instance_dir: root.join("inst-1"),
                target_size_bytes: Some(grown),
                vcpus: 2,
                ephemeral: false,
                strategy: oskit_store::OverlayStrategy::Auto,
            })
            .unwrap();
        let inst2 = mgr
            .prepare_root_disk(&oskit_store::RootDiskPrepareOpts {
                base_raw: qcow2_path.clone(),
                instance_dir: root.join("inst-2"),
                target_size_bytes: None,
                vcpus: 2,
                ephemeral: false,
                strategy: oskit_store::OverlayStrategy::Auto,
            })
            .unwrap();
        assert_eq!(inst1.format, oskit_store::DiskFormat::Qcow2);
        assert_eq!(inst1.virtual_size_bytes, grown);
        assert_eq!(oskit_store::qcow2_backing_depth(&inst1.path).unwrap(), 2);
        assert_eq!(oskit_store::qcow2_backing_depth(&inst2.path).unwrap(), 2);
        assert_ne!(inst1.path, inst2.path);

        // 2. Simulated no-Reflink with flatten=true -> standalone flat base.raw!
        let mut cfg_flat = parent_rec.config.clone();
        cfg_flat.runtime.env.push("MODE=flatten".to_string());
        let child_flat_rec = db
            .import_delta_image_inner(
                DeltaImportRequest {
                    parent_ref_or_id: parent_rec.id.clone(),
                    tag: Some(ImageRef::parse("127.0.0.1:5000/oskit/app:v1-flat").unwrap()),
                    config: cfg_flat,
                    modified_disk_path: Some(mod_v1.clone()),
                    boot_dir: None,
                    pack_options: pack_opts.clone(),
                    seal_readonly: true,
                },
                false, // simulate no Reflink
                true,  // --flatten
            )
            .unwrap();
        assert_eq!(child_flat_rec.base_disk_format.as_deref(), Some("raw"));
        assert_eq!(child_flat_rec.parent_base_image_id, None);
        let flat_path = db.resolved_base_disk_path(&child_flat_rec).unwrap();
        assert_eq!(flat_path.file_name().and_then(|n| n.to_str()), Some("base.raw"));
        assert!(!oskit_store::is_qcow2_file(&flat_path).unwrap());
        assert_eq!(sha256_file(&flat_path).unwrap(), sha256_file(&mod_v1).unwrap());

        // 3. Grandchild derived from `base.qcow2` parent MUST auto-flatten to `base.raw` (depth <= 2 invariant).
        let mod_v2 = root.join("mod-v2.raw");
        fs::copy(&mod_v1, &mod_v2).unwrap();
        {
            let mut f = fs::OpenOptions::new().write(true).open(&mod_v2).unwrap();
            f.seek(SeekFrom::Start(5 * csz)).unwrap();
            f.write_all(&vec![0xCDu8; csz as usize]).unwrap();
            f.sync_all().unwrap();
        }
        let mut cfg_v2 = child_qcow2_rec.config.clone();
        cfg_v2.runtime.env.push("STEP=2".to_string());
        let grandchild_rec = db
            .import_delta_image_inner(
                DeltaImportRequest {
                    parent_ref_or_id: child_qcow2_rec.id.clone(),
                    tag: Some(ImageRef::parse("127.0.0.1:5000/oskit/app:v2").unwrap()),
                    config: cfg_v2,
                    modified_disk_path: Some(mod_v2.clone()),
                    boot_dir: None,
                    pack_options: pack_opts,
                    seal_readonly: true,
                },
                false, // no Reflink
                false, // even with flatten=false, parent is qcow2 so grandchild must auto-flatten!
            )
            .unwrap();
        assert_eq!(grandchild_rec.base_disk_format.as_deref(), Some("raw"));
        assert_eq!(grandchild_rec.parent_base_image_id, None);
        let gc_path = db.resolved_base_disk_path(&grandchild_rec).unwrap();
        assert!(!oskit_store::is_qcow2_file(&gc_path).unwrap());
        assert_eq!(sha256_file(&gc_path).unwrap(), sha256_file(&mod_v2).unwrap());

        let _ = remove_tree_readonly(&root);
    }

    #[test]
    fn parent_base_image_protected_from_remove_and_prune_while_child_qcow2_exists() {
        use std::io::{Seek, SeekFrom};
        use crate::chunker::DELTA_QCOW2_CLUSTER_SIZE;

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/scratch")
            .join(format!("imagedb-protect-{}", uuid::Uuid::new_v4().simple()));
        let db = ImageDb::open(&root).unwrap();

        let csz = DELTA_QCOW2_CLUSTER_SIZE;
        let src_parent = root.join("parent.raw");
        fs::write(&src_parent, vec![0x42u8; (4 * csz) as usize]).unwrap();

        let pack_opts = PackOptions {
            chunk_size: 2 * 1024 * 1024,
            zstd_level: 1,
            threads: 2,
            skip_zero_chunks: true,
        };
        let parent_tag = ImageRef::parse("127.0.0.1:5000/oskit/parent:v0").unwrap();
        let parent_rec = db
            .import_local_raw_image(LocalImportRequest {
                tag: parent_tag.clone(),
                config: VmImageConfig::default_for("linux", "amd64"),
                raw_path: src_parent.clone(),
                boot_dir: None,
                pack_options: pack_opts.clone(),
                seal_readonly: true,
            })
            .unwrap();

        let mod_raw = root.join("child.raw");
        fs::copy(&src_parent, &mod_raw).unwrap();
        {
            let mut f = fs::OpenOptions::new().write(true).open(&mod_raw).unwrap();
            f.seek(SeekFrom::Start(csz)).unwrap();
            f.write_all(&vec![0x99u8; csz as usize]).unwrap();
            f.sync_all().unwrap();
        }

        let child_tag = ImageRef::parse("127.0.0.1:5000/oskit/child:v1").unwrap();
        let child_rec = db
            .import_delta_image_inner(
                DeltaImportRequest {
                    parent_ref_or_id: parent_rec.id.clone(),
                    tag: Some(child_tag),
                    config: parent_rec.config.clone(),
                    modified_disk_path: Some(mod_raw),
                    boot_dir: None,
                    pack_options: pack_opts,
                    seal_readonly: true,
                },
                false, // no Reflink -> creates base.qcow2 referencing parent_rec.id
                false,
            )
            .unwrap();
        assert_eq!(
            child_rec.parent_base_image_id.as_deref(),
            Some(parent_rec.id.as_str())
        );

        // 1. Removing parent without force MUST be rejected with ImageInUse!
        let err = db.remove(&parent_rec.id, false).unwrap_err();
        assert!(
            matches!(err, ImageError::ImageInUse(_)),
            "expected ImageInUse, got {err:?}"
        );
        assert!(parent_rec.base_raw_path.as_ref().unwrap().is_file());

        // 2. Even if parent becomes untagged, prune() MUST NOT delete parent while child is live!
        {
            let write_txn = db.db.begin_write().unwrap();
            {
                let mut tags = write_txn.open_table(TABLE_TAGS).unwrap();
                tags.remove(parent_tag.canonical().as_str()).unwrap();
            }
            write_txn.commit().unwrap();
        }
        assert!(db.inspect(&parent_rec.id).unwrap().tags.is_empty());

        let prune_rep = db.prune().unwrap();
        assert!(
            !prune_rep.removed_images.contains(&parent_rec.id),
            "prune must never delete a parent image still referenced by child base.qcow2"
        );
        assert!(db.inspect(&parent_rec.id).is_ok());
        assert!(parent_rec.base_raw_path.as_ref().unwrap().is_file());

        // 3. Once the child image is removed, the untagged parent CAN now be pruned cleanly.
        db.remove(&child_rec.id, false).unwrap();
        let prune_rep2 = db.prune().unwrap();
        assert!(prune_rep2.removed_images.contains(&parent_rec.id));
        assert!(matches!(
            db.inspect(&parent_rec.id),
            Err(ImageError::ImageNotFound(_))
        ));

        let _ = remove_tree_readonly(&root);
    }
}
