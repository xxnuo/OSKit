//! Streaming Docker (`manifest.json`, `repositories`) + OCI Image Layout v1.0 (`oci-layout`,
//! `index.json`, `blobs/sha256/*`) dual-compatible tar exporter (`docker save`) and SHA-256
//! verified tar importer (`docker load`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::{Archive, Builder as TarBuilder, Header as TarHeader};

use crate::chunker::{
    DEFAULT_PULL_CONCURRENCY, LocalChunkSource, PackOptions, apply_qcow2_delta_to_raw,
    make_file_writable, pack_boot_dir_to_tar_zstd, pack_sparse_raw_to_chunks,
    sparse_allocated_bytes, unpack_boot_tar_zstd, unpack_chunks_to_sparse_raw,
};
use crate::error::{ImageError, Result};
use crate::imagedb::{ImageDb, ImageRecord, compute_raw_fingerprint, now_rfc3339};
use crate::reference::{ImageRef, normalize_arch, normalize_os};
use crate::spec::{
    ContainerImageConfig, MEDIA_TYPE_OCI_INDEX, MEDIA_TYPE_OCI_LAYER_GZIP,
    MEDIA_TYPE_OCI_LAYER_TAR, MEDIA_TYPE_OCI_LAYER_ZSTD, MEDIA_TYPE_OCI_MANIFEST,
    ManifestDocument, OciDescriptor, OciImageIndex, OciImageManifest, OciPlatform, VmImageConfig,
    apply_container_layer_to_dir, digest_hex, sanitize_archive_path, sha256_digest,
};

const ANN_OCI_REF_NAME: &str = "org.opencontainers.image.ref.name";
const ANN_CONTAINERD_IMAGE_NAME: &str = "io.containerd.image.name";
const ANN_OSKIT_TAGS_JSON: &str = "io.oskit.image.tags";
const MAX_META_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_OCI_INDEX_DEPTH: usize = 16;

/// Summary returned by [`export_image_tar`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveExportReport {
    pub image_count: usize,
    pub blob_count: usize,
    pub exported_tags: Vec<String>,
}

/// Summary returned by [`import_image_tar`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArchiveImportReport {
    /// Human-readable identifiers (`tag` or `sha256:...`) suitable for `Loaded image: ...` lines.
    pub loaded_images: Vec<String>,
    /// Imported `ImageRecord`s stored in `ImageDb`.
    pub records: Vec<ImageRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OciLayoutFile {
    #[serde(rename = "imageLayoutVersion")]
    image_layout_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DockerSaveManifestEntry {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "RepoTags")]
    repo_tags: Option<Vec<String>>,
    #[serde(rename = "Layers")]
    layers: Vec<String>,
    #[serde(
        rename = "OskitManifest",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    oskit_manifest: Option<String>,
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        remove_dir_writable(&self.0);
    }
}

fn remove_dir_writable(path: &Path) {
    if !path.exists() {
        return;
    }
    if path.is_dir() {
        if let Ok(rd) = fs::read_dir(path) {
            for entry in rd.flatten() {
                remove_dir_writable(&entry.path());
            }
        }
        let _ = fs::remove_dir(path);
    } else {
        let _ = make_file_writable(path);
        let _ = fs::remove_file(path);
    }
}

struct PreparedExportImage {
    manifest: OciImageManifest,
    manifest_bytes: Vec<u8>,
    manifest_digest: String,
    config_bytes: Vec<u8>,
    config_digest: String,
    tags: Vec<String>,
    os: String,
    arch: String,
    blob_sources: Vec<(String, PathBuf)>,
}

/// Streams one or more images from `db` into a dual Docker (`manifest.json`, `repositories`) +
/// OCI Image Layout (`oci-layout`, `index.json`, `blobs/sha256/*`) uncompressed tar archive.
///
/// - If `refs` is empty, exports all images currently stored in `db`.
/// - Deduplicates shared content blobs across multiple images so each `blobs/sha256/<hex>` is
///   streamed at most once directly from disk without buffering whole chunks in RAM.
pub fn export_image_tar<W: Write>(
    db: &ImageDb,
    refs: &[String],
    writer: W,
) -> Result<ArchiveExportReport> {
    // Resolve all requested image records up-front so missing images fail cleanly before any tar bytes are emitted.
    let targets: Vec<(ImageRecord, Vec<String>)> = if refs.is_empty() {
        db.list()?
            .into_iter()
            .map(|rec| {
                let tags = rec.tags.clone();
                (rec, tags)
            })
            .collect()
    } else {
        let mut by_id: BTreeMap<String, (ImageRecord, Vec<String>)> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();
        for raw_ref in refs {
            let rec = db.inspect(raw_ref)?;
            let matched_tag = ImageRef::parse(raw_ref)
                .ok()
                .map(|r| r.canonical())
                .filter(|canon| rec.tags.contains(canon));
            let entry = by_id.entry(rec.id.clone()).or_insert_with(|| {
                order.push(rec.id.clone());
                (rec.clone(), Vec::new())
            });
            if let Some(t) = matched_tag {
                if !entry.1.contains(&t) {
                    entry.1.push(t);
                }
            } else {
                for t in &rec.tags {
                    if !entry.1.contains(t) {
                        entry.1.push(t.clone());
                    }
                }
            }
        }
        order
            .into_iter()
            .filter_map(|id| by_id.remove(&id))
            .collect()
    };

    let stage_dir = db
        .staging_dir()
        .join(format!("export-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
    fs::create_dir_all(&stage_dir)?;
    let _guard = TempDirGuard(stage_dir.clone());

    let mut prepared = Vec::with_capacity(targets.len());
    for (rec, tags) in targets {
        prepared.push(prepare_image_for_export(db, &rec, tags, &stage_dir)?);
    }

    let mut tar = TarBuilder::new(writer);
    tar.mode(tar::HeaderMode::Deterministic);

    // 1. `oci-layout`
    let oci_layout_bytes = serde_json::to_vec(&OciLayoutFile {
        image_layout_version: "1.0.0".to_string(),
    })?;
    append_bytes_entry(&mut tar, "oci-layout", &oci_layout_bytes)?;

    // 2. Stream deduplicated `blobs/sha256/<hex>` entries.
    let mut emitted_blobs: BTreeSet<String> = BTreeSet::new();
    let mut index_manifests: Vec<OciDescriptor> = Vec::new();
    let mut docker_entries: Vec<DockerSaveManifestEntry> = Vec::new();
    let mut repositories: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut exported_tags: Vec<String> = Vec::new();

    for item in &prepared {
        let cfg_hex = digest_hex(&item.config_digest)?;
        let cfg_archive_path = format!("blobs/sha256/{cfg_hex}");
        if emitted_blobs.insert(item.config_digest.clone()) {
            append_bytes_entry(&mut tar, &cfg_archive_path, &item.config_bytes)?;
        }

        let mut layer_paths = Vec::with_capacity(item.manifest.layers.len());
        for (digest, src_path) in &item.blob_sources {
            let hex_part = digest_hex(digest)?;
            let archive_path = format!("blobs/sha256/{hex_part}");
            if emitted_blobs.insert(digest.clone()) {
                append_file_entry(&mut tar, &archive_path, src_path)?;
            }
            layer_paths.push(archive_path);
        }

        let mf_hex = digest_hex(&item.manifest_digest)?;
        let mf_archive_path = format!("blobs/sha256/{mf_hex}");
        if emitted_blobs.insert(item.manifest_digest.clone()) {
            append_bytes_entry(&mut tar, &mf_archive_path, &item.manifest_bytes)?;
        }

        let media_type = item
            .manifest
            .media_type
            .clone()
            .unwrap_or_else(|| MEDIA_TYPE_OCI_MANIFEST.to_string());
        let platform = Some(OciPlatform {
            os: normalize_os(&item.os),
            architecture: normalize_arch(&item.arch),
            variant: None,
            os_version: None,
        });

        let mut annotations = BTreeMap::new();
        if !item.tags.is_empty() {
            annotations.insert(ANN_OCI_REF_NAME.to_string(), item.tags[0].clone());
            annotations.insert(ANN_CONTAINERD_IMAGE_NAME.to_string(), item.tags[0].clone());
            annotations.insert(
                ANN_OSKIT_TAGS_JSON.to_string(),
                serde_json::to_string(&item.tags)?,
            );
        }
        index_manifests.push(OciDescriptor {
            media_type,
            digest: item.manifest_digest.clone(),
            size: item.manifest_bytes.len() as u64,
            annotations: if annotations.is_empty() {
                None
            } else {
                Some(annotations)
            },
            platform,
        });

        for t in &item.tags {
            if !exported_tags.contains(t) {
                exported_tags.push(t.clone());
            }
            if let Ok(parsed) = ImageRef::parse(t)
                && let Some(tag_name) = parsed.tag.as_deref()
            {
                let repo_key = format!("{}/{}", parsed.registry, parsed.repository);
                repositories
                    .entry(repo_key)
                    .or_default()
                    .insert(tag_name.to_string(), mf_hex.to_string());
            }
        }

        docker_entries.push(DockerSaveManifestEntry {
            config: cfg_archive_path,
            repo_tags: if item.tags.is_empty() {
                None
            } else {
                Some(item.tags.clone())
            },
            layers: layer_paths,
            oskit_manifest: Some(mf_archive_path),
        });
    }

    // 3. `index.json` (OCI Image Index v1)
    let index = OciImageIndex {
        schema_version: 2,
        media_type: Some(MEDIA_TYPE_OCI_INDEX.to_string()),
        manifests: index_manifests,
        annotations: None,
    };
    let index_bytes = serde_json::to_vec(&index)?;
    append_bytes_entry(&mut tar, "index.json", &index_bytes)?;

    // 4. `manifest.json` & `repositories` (Docker CLI `docker load` / `docker save` compatibility)
    let docker_manifest_bytes = serde_json::to_vec(&docker_entries)?;
    append_bytes_entry(&mut tar, "manifest.json", &docker_manifest_bytes)?;

    let repositories_bytes = serde_json::to_vec(&repositories)?;
    append_bytes_entry(&mut tar, "repositories", &repositories_bytes)?;

    tar.finish()?;

    Ok(ArchiveExportReport {
        image_count: prepared.len(),
        blob_count: emitted_blobs.len(),
        exported_tags,
    })
}

fn prepare_image_for_export(
    db: &ImageDb,
    rec: &ImageRecord,
    tags: Vec<String>,
    stage_dir: &Path,
) -> Result<PreparedExportImage> {
    let config_bytes = if db.has_blob(&rec.config_digest) {
        db.read_blob(&rec.config_digest)?
    } else {
        serde_json::to_vec(&rec.config)?
    };
    let config_digest = sha256_digest(&config_bytes);

    let all_layers_present = rec
        .manifest
        .layers
        .iter()
        .all(|layer| db.has_blob(&layer.digest));

    if all_layers_present {
        let mut blob_sources = Vec::with_capacity(rec.manifest.layers.len());
        for layer in &rec.manifest.layers {
            blob_sources.push((layer.digest.clone(), db.blob_path(&layer.digest)?));
        }
        let manifest_bytes = if db.has_blob(&rec.id) {
            db.read_blob(&rec.id)?
        } else {
            serde_json::to_vec(&rec.manifest)?
        };
        let manifest_digest = sha256_digest(&manifest_bytes);
        return Ok(PreparedExportImage {
            manifest: rec.manifest.clone(),
            manifest_bytes,
            manifest_digest,
            config_bytes,
            config_digest,
            tags,
            os: rec.config.os.clone(),
            arch: rec.config.architecture.clone(),
            blob_sources,
        });
    }

    // Fallback for streamed-pull VM images whose compressed chunk blobs were unpacked directly
    // into `images/<id>/base.raw` without retaining redundant compressed blobs on disk.
    if rec.manifest.is_oskit_vm() {
        let Some(ref raw_path) = rec.base_raw_path else {
            return Err(ImageError::InvalidManifest(format!(
                "image {} is missing both layer blobs and base.raw",
                rec.id
            )));
        };
        let pack_opts = PackOptions::default();
        let mut layers = Vec::new();
        let mut blob_sources = Vec::new();

        if let Some(ref boot_dir) = rec.boot_dir
            && boot_dir.is_dir()
        {
            let boot_packed = pack_boot_dir_to_tar_zstd(
                boot_dir,
                stage_dir,
                pack_opts.zstd_level,
                pack_opts.threads,
            )?;
            layers.push(boot_packed.to_descriptor());
            blob_sources.push((boot_packed.digest, boot_packed.blob_path));
        }

        let effective_raw = if rec.is_qcow2_base_disk()
            || oskit_store::is_qcow2_file(raw_path).unwrap_or(false)
        {
            let flat = stage_dir.join(format!(
                ".export-flat-{}.raw",
                uuid::Uuid::new_v4().simple()
            ));
            oskit_store::convert_qcow2_to_raw(raw_path, &flat).map_err(|e| {
                ImageError::InvalidManifest(format!(
                    "failed flattening base.qcow2 '{}' for export: {e}",
                    raw_path.display()
                ))
            })?;
            flat
        } else {
            raw_path.clone()
        };
        let packed_disk = pack_sparse_raw_to_chunks(&effective_raw, stage_dir, &pack_opts)?;
        for chunk in &packed_disk.chunks {
            layers.push(chunk.to_descriptor(packed_disk.disk_virtual_size));
            blob_sources.push((chunk.digest.clone(), chunk.blob_path.clone()));
        }

        let cfg_desc = OciDescriptor {
            media_type: rec.manifest.config.media_type.clone(),
            digest: config_digest.clone(),
            size: config_bytes.len() as u64,
            annotations: None,
            platform: None,
        };
        let rebuilt_manifest = OciImageManifest::new_vm(cfg_desc, layers);
        let manifest_bytes = serde_json::to_vec(&rebuilt_manifest)?;
        let manifest_digest = sha256_digest(&manifest_bytes);

        return Ok(PreparedExportImage {
            manifest: rebuilt_manifest,
            manifest_bytes,
            manifest_digest,
            config_bytes,
            config_digest,
            tags,
            os: rec.config.os.clone(),
            arch: rec.config.architecture.clone(),
            blob_sources,
        });
    }

    let missing = rec
        .manifest
        .layers
        .iter()
        .find(|l| !db.has_blob(&l.digest))
        .map(|l| l.digest.clone())
        .unwrap_or_default();
    Err(ImageError::InvalidManifest(format!(
        "missing local blob {missing} for image {}",
        rec.id
    )))
}

fn append_bytes_entry<W: Write>(tar: &mut TarBuilder<W>, path: &str, data: &[u8]) -> Result<()> {
    let mut header = TarHeader::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_cksum();
    tar.append_data(&mut header, path, data)?;
    Ok(())
}

fn append_file_entry<W: Write>(tar: &mut TarBuilder<W>, archive_path: &str, src: &Path) -> Result<()> {
    let mut file = File::open(src)?;
    let len = file.metadata()?.len();
    let mut header = TarHeader::new_gnu();
    header.set_size(len);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_cksum();
    tar.append_data(&mut header, archive_path, &mut file)?;
    Ok(())
}

/// Imports one or more images from a Docker / OCI tar stream (auto-detecting raw `.tar`,
/// `.tar.gz`, or `.tar.zst`), verifying every SHA-256 content blob before committing to `db`
/// and reconstructing sparse `0444 base.raw` disks.
///
/// On corrupt tar streams, path traversal attempts, or digest mismatches, atomically cleans up
/// all staging files without polluting `db`.
pub fn import_image_tar<R: Read>(db: &ImageDb, mut reader: R) -> Result<ArchiveImportReport> {
    let mut magic = [0u8; 4];
    let mut magic_len = 0usize;
    while magic_len < magic.len() {
        let n = reader.read(&mut magic[magic_len..])?;
        if n == 0 {
            break;
        }
        magic_len += n;
    }
    if magic_len == 0 {
        return Err(ImageError::InvalidManifest(
            "empty image tar archive stream".to_string(),
        ));
    }

    let chained = io::Cursor::new(magic[..magic_len].to_vec()).chain(reader);
    if magic_len >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        import_uncompressed_tar(db, GzDecoder::new(chained))
    } else if magic_len == 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        let dec = zstd::stream::read::Decoder::new(chained)?;
        import_uncompressed_tar(db, dec)
    } else {
        import_uncompressed_tar(db, chained)
    }
}

struct HashingFileWriter {
    file: File,
    hasher: Sha256,
    written: u64,
}

impl HashingFileWriter {
    fn create(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        Ok(Self {
            file,
            hasher: Sha256::new(),
            written: 0,
        })
    }

    fn finish(mut self) -> Result<(String, u64)> {
        self.file.flush()?;
        Ok((
            format!("sha256:{}", hex::encode(self.hasher.finalize())),
            self.written,
        ))
    }
}

impl Write for HashingFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.written += n as u64;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn import_uncompressed_tar<R: Read>(db: &ImageDb, reader: R) -> Result<ArchiveImportReport> {
    let stage_dir = db
        .staging_dir()
        .join(format!("load-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
    let staged_blobs_dir = stage_dir.join("blobs");
    let staged_files_dir = stage_dir.join("files");
    fs::create_dir_all(&staged_blobs_dir)?;
    fs::create_dir_all(&staged_files_dir)?;
    let _guard = TempDirGuard(stage_dir.clone());

    let mut archive = Archive::new(reader);
    let mut index_json_bytes: Option<Vec<u8>> = None;
    let mut docker_manifest_bytes: Option<Vec<u8>> = None;
    let mut other_blobs: BTreeMap<PathBuf, (String, PathBuf)> = BTreeMap::new();

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let raw_path = entry.path()?.into_owned();
        let clean_rel = sanitize_archive_path(&raw_path)?;
        if clean_rel.as_os_str().is_empty() {
            continue;
        }

        if clean_rel == Path::new("index.json") {
            index_json_bytes = Some(read_bounded_bytes(&mut entry, MAX_META_FILE_BYTES)?);
            continue;
        }
        if clean_rel == Path::new("manifest.json") {
            docker_manifest_bytes = Some(read_bounded_bytes(&mut entry, MAX_META_FILE_BYTES)?);
            continue;
        }
        if clean_rel == Path::new("oci-layout") || clean_rel == Path::new("repositories") {
            let _ = read_bounded_bytes(&mut entry, MAX_META_FILE_BYTES)?;
            continue;
        }

        // Content-addressed OCI blobs: `blobs/sha256/<hex>` -> stream to disk & verify SHA-256!
        let comps: Vec<String> = clean_rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        if comps.len() == 3 && comps[0] == "blobs" && comps[1] == "sha256" {
            let expected_hex = comps[2].to_ascii_lowercase();
            let expected_digest = format!("sha256:{expected_hex}");
            let _ = digest_hex(&expected_digest)?;

            let dst = staged_blobs_dir.join(&expected_hex);
            let mut hw = HashingFileWriter::create(&dst)?;
            io::copy(&mut entry, &mut hw)?;
            let (actual_digest, _) = hw.finish()?;
            if actual_digest != expected_digest {
                return Err(ImageError::DigestMismatch {
                    expected: expected_digest,
                    actual: actual_digest,
                });
            }
            other_blobs.insert(clean_rel, (actual_digest, dst));
        } else {
            // Legacy Docker save paths (e.g. `<id>/layer.tar`, `<cfg>.json`).
            let dst = staged_files_dir.join(&clean_rel);
            let mut hw = HashingFileWriter::create(&dst)?;
            io::copy(&mut entry, &mut hw)?;
            let (actual_digest, _) = hw.finish()?;
            other_blobs.insert(clean_rel, (actual_digest, dst));
        }
    }

    let docker_entries: Vec<DockerSaveManifestEntry> = match docker_manifest_bytes {
        Some(ref bytes) => serde_json::from_slice(bytes)?,
        None => Vec::new(),
    };

    // Map `OskitManifest` or `Config` path -> RepoTags from Docker's `manifest.json`.
    let mut tags_by_manifest_hex: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut tags_by_config_hex: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for de in &docker_entries {
        let tags = de.repo_tags.clone().unwrap_or_default();
        if let Some(ref mf_path) = de.oskit_manifest
            && let Some(hex_part) = mf_path.strip_prefix("blobs/sha256/")
        {
            tags_by_manifest_hex
                .entry(hex_part.to_ascii_lowercase())
                .or_default()
                .extend(tags.clone());
        }
        if let Some(hex_part) = de.config.strip_prefix("blobs/sha256/") {
            tags_by_config_hex
                .entry(hex_part.to_ascii_lowercase())
                .or_default()
                .extend(tags);
        }
    }

    if let Some(ref idx_bytes) = index_json_bytes {
        let index: OciImageIndex = serde_json::from_slice(idx_bytes)?;
        if index.manifests.is_empty() && docker_entries.is_empty() {
            return Err(ImageError::InvalidManifest(
                "OCI index.json contains zero manifests".to_string(),
            ));
        }

        // Phase 1: Validate all referenced manifests and blobs before mutating `db`.
        let mut to_import: Vec<StagedOciManifest> = Vec::new();
        let mut active_indexes: BTreeSet<String> = BTreeSet::new();
        collect_oci_index_manifests(
            db,
            &index,
            &staged_blobs_dir,
            &tags_by_manifest_hex,
            &tags_by_config_hex,
            0,
            &mut active_indexes,
            &mut to_import,
        )?;

        // Phase 2: Move verified staged blobs atomically into `db.blobs_dir()`.
        let newly_committed_blobs = commit_staged_blobs(db, &staged_blobs_dir)?;

        // Phase 3: Materialize images and commit metadata into `db`, rolling back on failure.
        let mut report = ArchiveImportReport::default();
        let mut committed_ids: Vec<String> = Vec::new();
        for (image_id, manifest, manifest_bytes, config_bytes, raw_tags) in to_import {
            let rec = match materialize_imported_manifest(
                db,
                image_id.clone(),
                manifest,
                &manifest_bytes,
                &config_bytes,
                &raw_tags,
            ) {
                Ok(r) => r,
                Err(err) => {
                    rollback_failed_import(db, &committed_ids, &image_id, &newly_committed_blobs);
                    return Err(err);
                }
            };
            committed_ids.push(rec.id.clone());
            if rec.tags.is_empty() {
                report.loaded_images.push(rec.id.clone());
            } else {
                for t in &rec.tags {
                    if !report.loaded_images.contains(t) {
                        report.loaded_images.push(t.clone());
                    }
                }
            }
            report.records.push(rec);
        }
        return Ok(report);
    }

    if !docker_entries.is_empty() {
        return import_legacy_docker_entries(db, &docker_entries, &other_blobs, &staged_blobs_dir);
    }

    Err(ImageError::InvalidManifest(
        "tar archive contains neither OCI index.json nor Docker manifest.json".to_string(),
    ))
}

type StagedOciManifest = (String, OciImageManifest, Vec<u8>, Vec<u8>, Vec<String>);

#[allow(clippy::too_many_arguments)]
fn collect_oci_index_manifests(
    db: &ImageDb,
    index: &OciImageIndex,
    staged_blobs_dir: &Path,
    tags_by_manifest_hex: &BTreeMap<String, Vec<String>>,
    tags_by_config_hex: &BTreeMap<String, Vec<String>>,
    depth: usize,
    active_indexes: &mut BTreeSet<String>,
    out: &mut Vec<StagedOciManifest>,
) -> Result<()> {
    if depth > MAX_OCI_INDEX_DEPTH {
        return Err(ImageError::InvalidManifest(format!(
            "nested OCI image index exceeds maximum depth ({MAX_OCI_INDEX_DEPTH})"
        )));
    }
    for desc in &index.manifests {
        let mf_hex = digest_hex(&desc.digest)?;
        let mf_bytes = read_staged_or_db_blob(db, staged_blobs_dir, &desc.digest)?;
        let actual_mf_digest = sha256_digest(&mf_bytes);
        if actual_mf_digest != desc.digest {
            return Err(ImageError::DigestMismatch {
                expected: desc.digest.clone(),
                actual: actual_mf_digest,
            });
        }

        match ManifestDocument::parse(&mf_bytes, Some(&desc.media_type))? {
            ManifestDocument::Index(nested) => {
                if depth >= MAX_OCI_INDEX_DEPTH {
                    return Err(ImageError::InvalidManifest(format!(
                        "nested OCI image index exceeds maximum depth ({MAX_OCI_INDEX_DEPTH})"
                    )));
                }
                if !active_indexes.insert(desc.digest.clone()) {
                    return Err(ImageError::InvalidManifest(format!(
                        "cycle detected in nested OCI image index at {}",
                        desc.digest
                    )));
                }
                let res = collect_oci_index_manifests(
                    db,
                    &nested,
                    staged_blobs_dir,
                    tags_by_manifest_hex,
                    tags_by_config_hex,
                    depth + 1,
                    active_indexes,
                    out,
                );
                active_indexes.remove(&desc.digest);
                res?;
            }
            ManifestDocument::Manifest(manifest) => {
                let cfg_bytes =
                    read_staged_or_db_blob(db, staged_blobs_dir, &manifest.config.digest)?;
                let actual_cfg_digest = sha256_digest(&cfg_bytes);
                if actual_cfg_digest != manifest.config.digest {
                    return Err(ImageError::DigestMismatch {
                        expected: manifest.config.digest.clone(),
                        actual: actual_cfg_digest,
                    });
                }

                for layer in &manifest.layers {
                    if !has_staged_or_db_blob(db, staged_blobs_dir, &layer.digest)? {
                        return Err(ImageError::InvalidManifest(format!(
                            "archive missing layer blob {} referenced by manifest {}",
                            layer.digest, desc.digest
                        )));
                    }
                }

                let mut tags = Vec::new();
                if let Some(json_tags) = desc.annotation(ANN_OSKIT_TAGS_JSON)
                    && let Ok(parsed) = serde_json::from_str::<Vec<String>>(json_tags)
                {
                    for t in parsed {
                        push_unique(&mut tags, t);
                    }
                }
                for key in [ANN_CONTAINERD_IMAGE_NAME, ANN_OCI_REF_NAME] {
                    if let Some(t) = desc.annotation(key)
                        && !t.is_empty()
                    {
                        push_unique(&mut tags, t.to_string());
                    }
                }
                if let Some(extra) = tags_by_manifest_hex.get(mf_hex) {
                    for t in extra {
                        push_unique(&mut tags, t.clone());
                    }
                }
                let cfg_hex = digest_hex(&manifest.config.digest)?;
                if let Some(extra) = tags_by_config_hex.get(cfg_hex) {
                    for t in extra {
                        push_unique(&mut tags, t.clone());
                    }
                }

                out.push((desc.digest.clone(), manifest, mf_bytes, cfg_bytes, tags));
            }
        }
    }
    Ok(())
}

fn import_legacy_docker_entries(
    db: &ImageDb,
    docker_entries: &[DockerSaveManifestEntry],
    other_blobs: &BTreeMap<PathBuf, (String, PathBuf)>,
    staged_blobs_dir: &Path,
) -> Result<ArchiveImportReport> {
    let mut prepared = Vec::with_capacity(docker_entries.len());
    for entry in docker_entries {
        let cfg_rel = sanitize_archive_path(Path::new(&entry.config))?;
        let (cfg_digest, cfg_path) = other_blobs.get(&cfg_rel).ok_or_else(|| {
            ImageError::InvalidManifest(format!("missing Docker config '{}'", entry.config))
        })?;
        let cfg_bytes = fs::read(cfg_path)?;
        stage_blob_copy(staged_blobs_dir, cfg_digest, cfg_path)?;

        let mut layers = Vec::with_capacity(entry.layers.len());
        for layer_str in &entry.layers {
            let layer_rel = sanitize_archive_path(Path::new(layer_str))?;
            let (layer_digest, layer_path) = other_blobs.get(&layer_rel).ok_or_else(|| {
                ImageError::InvalidManifest(format!("missing Docker layer '{layer_str}'"))
            })?;
            let size = fs::metadata(layer_path)?.len();
            let media_type = sniff_layer_media_type(layer_path)?;
            stage_blob_copy(staged_blobs_dir, layer_digest, layer_path)?;
            layers.push(OciDescriptor {
                media_type,
                digest: layer_digest.clone(),
                size,
                annotations: None,
                platform: None,
            });
        }

        let cfg_media = if serde_json::from_slice::<VmImageConfig>(&cfg_bytes).is_ok() {
            crate::spec::MEDIA_TYPE_VM_CONFIG.to_string()
        } else {
            crate::spec::MEDIA_TYPE_CONTAINER_CONFIG.to_string()
        };
        let manifest = OciImageManifest {
            schema_version: 2,
            media_type: Some(MEDIA_TYPE_OCI_MANIFEST.to_string()),
            config: OciDescriptor {
                media_type: cfg_media,
                digest: cfg_digest.clone(),
                size: cfg_bytes.len() as u64,
                annotations: None,
                platform: None,
            },
            layers,
            annotations: None,
        };
        let mf_bytes = serde_json::to_vec(&manifest)?;
        let (mf_digest, _, _) = db.write_blob_bytes(&mf_bytes)?;
        let tags = entry.repo_tags.clone().unwrap_or_default();
        prepared.push((mf_digest, manifest, mf_bytes, cfg_bytes, tags));
    }

    let newly_committed_blobs = commit_staged_blobs(db, staged_blobs_dir)?;

    let mut report = ArchiveImportReport::default();
    let mut committed_ids: Vec<String> = Vec::new();
    for (image_id, manifest, mf_bytes, cfg_bytes, tags) in prepared {
        let rec = match materialize_imported_manifest(
            db,
            image_id.clone(),
            manifest,
            &mf_bytes,
            &cfg_bytes,
            &tags,
        ) {
            Ok(r) => r,
            Err(err) => {
                rollback_failed_import(db, &committed_ids, &image_id, &newly_committed_blobs);
                return Err(err);
            }
        };
        committed_ids.push(rec.id.clone());
        if rec.tags.is_empty() {
            report.loaded_images.push(rec.id.clone());
        } else {
            for t in &rec.tags {
                if !report.loaded_images.contains(t) {
                    report.loaded_images.push(t.clone());
                }
            }
        }
        report.records.push(rec);
    }
    Ok(report)
}

fn materialize_imported_manifest(
    db: &ImageDb,
    image_id: String,
    manifest: OciImageManifest,
    manifest_bytes: &[u8],
    config_bytes: &[u8],
    raw_tags: &[String],
) -> Result<ImageRecord> {
    let (stored_mf_digest, _, _) = db.write_blob_bytes(manifest_bytes)?;
    let (config_digest, _, _) = db.write_blob_bytes(config_bytes)?;

    let parsed_tags: Vec<ImageRef> = raw_tags
        .iter()
        .filter_map(|t| ImageRef::parse(t).ok())
        .collect();

    let img_dir = db.image_dir(&image_id)?;
    fs::create_dir_all(&img_dir)?;
    fs::write(img_dir.join("manifest.json"), manifest_bytes)?;
    fs::write(img_dir.join("config.json"), config_bytes)?;

    let mut blob_digests = vec![stored_mf_digest, config_digest.clone()];
    for layer in &manifest.layers {
        blob_digests.push(layer.digest.clone());
    }

    if manifest.is_oskit_vm() {
        let vm_config: VmImageConfig = serde_json::from_slice(config_bytes)?;
        let chunks = manifest.disk_chunks()?;
        let deltas = manifest.delta_layers();
        let disk_virtual_size = manifest
            .disk_virtual_size()
            .or_else(|| chunks.first().map(|c| c.disk_virtual_size))
            .unwrap_or_else(|| vm_config.defaults.disk_gb.saturating_mul(1024 * 1024 * 1024));
        let chunk_digests: Vec<String> = chunks.iter().map(|c| c.digest.clone()).collect();

        let boot_dir = if let Some(boot_layer) = manifest.boot_layer() {
            let target_boot = img_dir.join("boot");
            let boot_file = File::open(db.blob_path(&boot_layer.digest)?)?;
            unpack_boot_tar_zstd(boot_file, &target_boot, Some(&boot_layer.digest))?;
            Some(target_boot)
        } else {
            None
        };

        let final_raw = img_dir.join("base.raw");
        if !chunks.is_empty() || !deltas.is_empty() {
            if final_raw.exists() {
                let _ = make_file_writable(&final_raw);
                let _ = fs::remove_file(&final_raw);
            }

            let sources: Vec<LocalChunkSource> = chunks
                .iter()
                .map(|c| -> Result<LocalChunkSource> {
                    Ok(LocalChunkSource {
                        offset: c.offset,
                        virtual_size: c.virtual_size,
                        expected_digest: Some(c.digest.clone()),
                        expected_raw_sha256: c.raw_sha256.clone(),
                        blob_path: db.blob_path(&c.digest)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;

            if deltas.is_empty() {
                unpack_chunks_to_sparse_raw(
                    &sources,
                    &final_raw,
                    disk_virtual_size,
                    DEFAULT_PULL_CONCURRENCY,
                    true,
                )?;
            } else {
                let mut current_raw = img_dir.join(format!(
                    ".load-base-{}-{}.raw.tmp",
                    std::process::id(),
                    uuid::Uuid::new_v4()
                ));
                unpack_chunks_to_sparse_raw(
                    &sources,
                    &current_raw,
                    disk_virtual_size,
                    DEFAULT_PULL_CONCURRENCY,
                    false,
                )?;
                for (idx, delta) in deltas.iter().enumerate() {
                    let is_last = idx + 1 == deltas.len();
                    let next_raw = if is_last {
                        final_raw.clone()
                    } else {
                        img_dir.join(format!(
                            ".load-delta-{}-{}.raw.tmp",
                            idx,
                            uuid::Uuid::new_v4()
                        ))
                    };
                    let delta_path = db.blob_path(&delta.digest)?;
                    let res = apply_qcow2_delta_to_raw(&current_raw, &delta_path, &next_raw, is_last);
                    let _ = make_file_writable(&current_raw);
                    let _ = fs::remove_file(&current_raw);
                    res?;
                    current_raw = next_raw;
                }
            }
        }

        let (base_raw_path, allocated_size, raw_fingerprint) = if final_raw.exists() {
            (
                Some(final_raw.clone()),
                sparse_allocated_bytes(&final_raw),
                Some(compute_raw_fingerprint(&final_raw)?),
            )
        } else {
            (None, 0, None)
        };

        let first_tag = parsed_tags.first();
        let base_chunk_digests = chunk_digests.clone();
        let record = ImageRecord {
            id: image_id.clone(),
            config_digest,
            config: vm_config,
            manifest,
            tags: Vec::new(),
            base_raw_path,
            boot_dir,
            rootfs_dir: None,
            disk_virtual_size,
            allocated_size,
            chunk_digests,
            blob_digests,
            raw_fingerprint,
            parent_base_image_id: None,
            base_disk_format: Some("raw".to_string()),
            base_chunk_digests,
            created_at: now_rfc3339(),
        };
        db.put_image(record, first_tag)?;
        for extra_tag in parsed_tags.iter().skip(1) {
            db.tag(&image_id, extra_tag)?;
        }
        db.inspect(&image_id)
    } else if manifest.is_container_image() {
        let container_cfg: ContainerImageConfig = serde_json::from_slice(config_bytes)?;
        let vm_config = container_cfg.into_vm_config();
        let target_rootfs = img_dir.join("rootfs");
        fs::create_dir_all(&target_rootfs)?;
        for layer in manifest.container_layers() {
            let layer_path = db.blob_path(&layer.digest)?;
            apply_container_layer_to_dir(&layer_path, &layer.media_type, &target_rootfs)?;
        }

        let first_tag = parsed_tags.first();
        let record = ImageRecord {
            id: image_id.clone(),
            config_digest,
            config: vm_config,
            manifest,
            tags: Vec::new(),
            base_raw_path: None,
            boot_dir: None,
            rootfs_dir: Some(target_rootfs),
            disk_virtual_size: 0,
            allocated_size: 0,
            chunk_digests: Vec::new(),
            blob_digests,
            raw_fingerprint: None,
            parent_base_image_id: None,
            base_disk_format: None,
            base_chunk_digests: Vec::new(),
            created_at: now_rfc3339(),
        };
        db.put_image(record, first_tag)?;
        for extra_tag in parsed_tags.iter().skip(1) {
            db.tag(&image_id, extra_tag)?;
        }
        db.inspect(&image_id)
    } else {
        Err(ImageError::UnsupportedMediaType(
            manifest.config.media_type.clone(),
        ))
    }
}

fn has_staged_or_db_blob(db: &ImageDb, staged_blobs_dir: &Path, digest: &str) -> Result<bool> {
    let hex_part = digest_hex(digest)?;
    Ok(staged_blobs_dir.join(hex_part).is_file() || db.has_blob(digest))
}

fn read_staged_or_db_blob(db: &ImageDb, staged_blobs_dir: &Path, digest: &str) -> Result<Vec<u8>> {
    let hex_part = digest_hex(digest)?;
    let staged = staged_blobs_dir.join(hex_part);
    if staged.is_file() {
        Ok(fs::read(staged)?)
    } else if db.has_blob(digest) {
        db.read_blob(digest)
    } else {
        Err(ImageError::InvalidManifest(format!(
            "missing blob {digest} in tar archive"
        )))
    }
}

fn stage_blob_copy(staged_blobs_dir: &Path, digest: &str, src: &Path) -> Result<()> {
    let hex_part = digest_hex(digest)?;
    let dst = staged_blobs_dir.join(hex_part);
    if !dst.exists() {
        fs::copy(src, dst)?;
    }
    Ok(())
}

fn commit_staged_blobs(db: &ImageDb, staged_blobs_dir: &Path) -> Result<Vec<String>> {
    let mut newly_committed = Vec::new();
    if !staged_blobs_dir.is_dir() {
        return Ok(newly_committed);
    }
    fs::create_dir_all(db.blobs_dir())?;
    for entry in fs::read_dir(staged_blobs_dir)? {
        let entry = entry?;
        let fname = entry.file_name();
        let dst = db.blobs_dir().join(&fname);
        if dst.exists() {
            let _ = fs::remove_file(entry.path());
        } else {
            fs::rename(entry.path(), &dst)?;
            newly_committed.push(format!("sha256:{}", fname.to_string_lossy()));
        }
    }
    Ok(newly_committed)
}

fn rollback_failed_import(
    db: &ImageDb,
    committed_ids: &[String],
    failed_image_id: &str,
    newly_committed_blobs: &[String],
) {
    for id in committed_ids {
        let _ = db.remove(id, true);
    }
    if db.inspect(failed_image_id).is_err()
        && let Ok(img_dir) = db.image_dir(failed_image_id)
    {
        remove_dir_writable(&img_dir);
    }
    for digest in newly_committed_blobs {
        if !db.is_blob_referenced(digest)
            && let Ok(path) = db.blob_path(digest)
        {
            let _ = fs::remove_file(path);
        }
    }
}

fn sniff_layer_media_type(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut hdr = [0u8; 4];
    let n = f.read(&mut hdr)?;
    if n >= 2 && hdr[0] == 0x1f && hdr[1] == 0x8b {
        Ok(MEDIA_TYPE_OCI_LAYER_GZIP.to_string())
    } else if n == 4 && hdr == [0x28, 0xb5, 0x2f, 0xfd] {
        Ok(MEDIA_TYPE_OCI_LAYER_ZSTD.to_string())
    } else {
        Ok(MEDIA_TYPE_OCI_LAYER_TAR.to_string())
    }
}

fn read_bounded_bytes<R: Read>(reader: &mut R, max_bytes: u64) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let n = reader.take(max_bytes + 1).read_to_end(&mut buf)?;
    if (n as u64) > max_bytes {
        return Err(ImageError::InvalidManifest(format!(
            "archive metadata file exceeds {max_bytes} bytes limit"
        )));
    }
    Ok(buf)
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_nested_index_tar(levels: usize) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        let mut tar = TarBuilder::new(&mut tar_buf);

        // Leaf is an empty index; wrap `levels` times.
        let mut cur_bytes = serde_json::to_vec(&OciImageIndex::new(Vec::new())).unwrap();
        let mut cur_digest = sha256_digest(&cur_bytes);
        append_bytes_entry(
            &mut tar,
            &format!("blobs/sha256/{}", digest_hex(&cur_digest).unwrap()),
            &cur_bytes,
        )
        .unwrap();

        for _ in 0..levels {
            let idx = OciImageIndex::new(vec![OciDescriptor {
                media_type: MEDIA_TYPE_OCI_INDEX.to_string(),
                digest: cur_digest.clone(),
                size: cur_bytes.len() as u64,
                annotations: None,
                platform: None,
            }]);
            cur_bytes = serde_json::to_vec(&idx).unwrap();
            cur_digest = sha256_digest(&cur_bytes);
            append_bytes_entry(
                &mut tar,
                &format!("blobs/sha256/{}", digest_hex(&cur_digest).unwrap()),
                &cur_bytes,
            )
            .unwrap();
        }

        append_bytes_entry(&mut tar, "index.json", &cur_bytes).unwrap();
        tar.finish().unwrap();
        drop(tar);
        tar_buf
    }

    #[test]
    fn nested_oci_index_exceeding_max_depth_is_rejected() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".tmp")
            .join("scratch")
            .join(format!("archive-depth-{}", uuid::Uuid::new_v4()));
        let db = ImageDb::open(&root).unwrap();
        let tar_bytes = build_nested_index_tar(MAX_OCI_INDEX_DEPTH + 2);
        let err = import_image_tar(&db, &tar_bytes[..]).unwrap_err();
        assert!(
            err.to_string().contains("maximum depth"),
            "expected max depth error, got: {err}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn nested_oci_index_cycle_detection_rejects_cycles() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".tmp")
            .join("scratch")
            .join(format!("archive-cycle-{}", uuid::Uuid::new_v4()));
        let db = ImageDb::open(&root).unwrap();

        // Directly unit-test cycle detection on `collect_oci_index_manifests` with an
        // index digest already present in `active_indexes`.
        let leaf_idx = OciImageIndex::new(Vec::new());
        let leaf_bytes = serde_json::to_vec(&leaf_idx).unwrap();
        let leaf_digest = sha256_digest(&leaf_bytes);
        let staged = root.join("tmp").join("cycle-blobs");
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join(digest_hex(&leaf_digest).unwrap()), &leaf_bytes).unwrap();

        let parent = OciImageIndex::new(vec![OciDescriptor {
            media_type: MEDIA_TYPE_OCI_INDEX.to_string(),
            digest: leaf_digest.clone(),
            size: leaf_bytes.len() as u64,
            annotations: None,
            platform: None,
        }]);
        let mut active = BTreeSet::new();
        active.insert(leaf_digest.clone());
        let mut out = Vec::new();
        let err = collect_oci_index_manifests(
            &db,
            &parent,
            &staged,
            &BTreeMap::new(),
            &BTreeMap::new(),
            0,
            &mut active,
            &mut out,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("cycle detected"),
            "expected cycle detection error, got: {err}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase3_failure_rolls_back_newly_committed_blobs_and_image_dir() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".tmp")
            .join("scratch")
            .join(format!("archive-rollback-{}", uuid::Uuid::new_v4()));
        let db = ImageDb::open(&root).unwrap();

        // Build an OCI archive whose manifest has an unsupported config media type so Phase 1
        // & Phase 2 succeed, then Phase 3 fails during `materialize_imported_manifest`.
        let cfg_bytes = b"{}".to_vec();
        let cfg_digest = sha256_digest(&cfg_bytes);
        let mf = OciImageManifest {
            schema_version: 2,
            media_type: Some(MEDIA_TYPE_OCI_MANIFEST.to_string()),
            config: OciDescriptor {
                media_type: "application/vnd.unknown.unsupported+json".to_string(),
                digest: cfg_digest.clone(),
                size: cfg_bytes.len() as u64,
                annotations: None,
                platform: None,
            },
            layers: Vec::new(),
            annotations: None,
        };
        let mf_bytes = serde_json::to_vec(&mf).unwrap();
        let mf_digest = sha256_digest(&mf_bytes);
        let idx = OciImageIndex::new(vec![OciDescriptor {
            media_type: MEDIA_TYPE_OCI_MANIFEST.to_string(),
            digest: mf_digest.clone(),
            size: mf_bytes.len() as u64,
            annotations: None,
            platform: None,
        }]);
        let idx_bytes = serde_json::to_vec(&idx).unwrap();

        let mut tar_buf = Vec::new();
        {
            let mut tar = TarBuilder::new(&mut tar_buf);
            append_bytes_entry(
                &mut tar,
                &format!("blobs/sha256/{}", digest_hex(&cfg_digest).unwrap()),
                &cfg_bytes,
            )
            .unwrap();
            append_bytes_entry(
                &mut tar,
                &format!("blobs/sha256/{}", digest_hex(&mf_digest).unwrap()),
                &mf_bytes,
            )
            .unwrap();
            append_bytes_entry(&mut tar, "index.json", &idx_bytes).unwrap();
            tar.finish().unwrap();
        }

        let err = import_image_tar(&db, &tar_buf[..]).unwrap_err();
        assert!(matches!(err, ImageError::UnsupportedMediaType(_)));
        assert!(!db.has_blob(&cfg_digest), "newly committed config blob must be rolled back");
        assert!(!db.has_blob(&mf_digest), "newly committed manifest blob must be rolled back");
        assert!(
            !db.image_dir(&mf_digest).unwrap().exists(),
            "partial image dir must be cleaned up on Phase 3 failure"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
