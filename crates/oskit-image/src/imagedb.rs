//! Crash-safe local image database (`images.db`) backed by `redb`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::chunker::{
    DEFAULT_PULL_CONCURRENCY, LocalChunkSource, PackOptions, copy_sparse_raw,
    make_file_writable, pack_boot_dir_to_tar_zstd, pack_sparse_raw_to_chunks, seal_file_readonly,
    sparse_allocated_bytes, unpack_chunks_to_sparse_raw,
};
use crate::error::{ImageError, Result};
use crate::reference::{ImageRef, is_loopback_host, strip_port};
use crate::spec::{
    OciImageManifest, VmImageConfig, digest_hex, sha256_digest,
};

const TABLE_IMAGES: TableDefinition<&str, &str> = TableDefinition::new("images");
const TABLE_TAGS: TableDefinition<&str, &str> = TableDefinition::new("tags");
const TABLE_BLOB_REFS: TableDefinition<&str, u64> = TableDefinition::new("blob_refs");
const TABLE_BUILD_CACHE: TableDefinition<&str, &str> = TableDefinition::new("build_cache");
const TABLE_CONFIG: TableDefinition<&str, &str> = TableDefinition::new("config");

const KEY_REGISTRY_CONFIG: &str = "registry_config";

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

    /// Returns configured mirror hosts for `registry` (empty if none).
    pub fn mirrors_for(&self, registry: &str) -> Vec<String> {
        let key = registry.trim().to_ascii_lowercase();
        self.registry_mirrors
            .get(&key)
            .cloned()
            .unwrap_or_default()
    }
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
    pub created_at: String,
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

    /// Registers a local `base.raw` (and optional `boot_dir`) as an OCI chunked OSKit image.
    ///
    /// Packs `base.raw` into sparse `raw+zstd` chunks (skipping all-zero chunks), writes config
    /// and manifest blobs, stores a read-only sparse copy of `base.raw` under `images/<id>/`,
    /// and records everything transactionally in `images.db`.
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
            copy_sparse_raw(&req.raw_path, &dest_raw, req.seal_readonly)?;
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
            created_at: now_rfc3339(),
        };

        self.put_image(record.clone(), Some(&req.tag))?;
        Ok(record)
    }

    /// Reconstructs `images/<id>/base.raw` from locally stored chunk blobs if missing.
    pub fn materialize_base_raw(
        &self,
        ref_or_id: &str,
        concurrency: usize,
        seal_readonly: bool,
    ) -> Result<PathBuf> {
        let record = self.inspect(ref_or_id)?;
        let img_dir = self.image_dir(&record.id)?;
        let dest_raw = img_dir.join("base.raw");
        let chunks = record.manifest.disk_chunks()?;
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
        unpack_chunks_to_sparse_raw(
            &sources,
            &dest_raw,
            record.disk_virtual_size,
            workers,
            seal_readonly,
        )?;
        Ok(dest_raw)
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
            if let Ok(path) = self.blob_path(&digest) {
                if path.exists() {
                    let freed = sparse_allocated_bytes(&path);
                    if fs::remove_file(&path).is_ok() {
                        report.removed_blobs += 1;
                        report.freed_bytes += freed;
                    }
                }
            }
        }

        Ok(report)
    }

    /// Removes untagged images and unreferenced blob files from disk.
    pub fn prune(&self) -> Result<PruneReport> {
        let mut report = PruneReport::default();
        let all = self.list()?;
        for rec in all {
            if rec.tags.is_empty() {
                if let Ok(rem) = self.remove(&rec.id, true) {
                    if let Some(id) = rem.removed_image_id {
                        report.removed_images.push(id);
                    }
                    report.removed_blobs += rem.removed_blobs;
                    report.freed_bytes += rem.freed_bytes;
                }
            }
        }

        let live_hexes: BTreeSet<String> = {
            let read_txn = self.db.begin_read().map_err(db_err)?;
            let refs = read_txn.open_table(TABLE_BLOB_REFS).map_err(db_err)?;
            refs.iter()
                .map_err(db_err)?
                .filter_map(|r| r.ok())
                .filter(|(_, v)| v.value() > 0)
                .filter_map(|(k, _)| digest_hex(k.value()).ok().map(str::to_string))
                .collect()
        };

        let blobs_dir = self.blobs_dir();
        if blobs_dir.is_dir() {
            for entry in fs::read_dir(&blobs_dir)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    let _ = fs::remove_file(entry.path());
                    continue;
                }
                if !live_hexes.contains(&name) {
                    let path = entry.path();
                    let freed = sparse_allocated_bytes(&path);
                    if fs::remove_file(&path).is_ok() {
                        report.removed_blobs += 1;
                        report.freed_bytes += freed;
                    }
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

    /// Registers a mirror endpoint for `registry`.
    pub fn add_registry_mirror(&self, registry: &str, mirror: &str) -> Result<RegistryConfig> {
        let key = registry.trim().to_ascii_lowercase();
        let val = mirror.trim().to_ascii_lowercase();
        let mut cfg = self.registry_config()?;
        let entry = cfg.registry_mirrors.entry(key).or_default();
        if !entry.contains(&val) {
            entry.push(val);
        }
        self.save_registry_config(&cfg)?;
        Ok(cfg)
    }

    /// Removes all configured mirrors for `registry`.
    pub fn remove_registry_mirror(&self, registry: &str) -> Result<RegistryConfig> {
        let key = registry.trim().to_ascii_lowercase();
        let mut cfg = self.registry_config()?;
        cfg.registry_mirrors.remove(&key);
        self.save_registry_config(&cfg)?;
        Ok(cfg)
    }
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
            if let Some(hex_part) = id.strip_prefix("sha256:") {
                if hex_part.starts_with(needle) {
                    return Ok(Some(id.to_string()));
                }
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
