use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::aio::{DEFAULT_QUEUE_SIZE, DiskCacheConfig, DiskCachePolicy, resolve_num_queues};
use crate::error::{StoreError, StoreResult};
use crate::l1_root::{DiskAttachment, DiskFormat};
use crate::qcow2::{convert_qcow2_to_raw, create_qcow2_overlay};
use crate::reflink::{
    PunchStats, allocated_bytes, clone_reflink_only, create_sparse_raw, is_block_device,
    punch_zero_holes, seal_readonly_base, unseal_writable,
};

pub const DEFAULT_VOLUME_SIZE_BYTES: u64 = 64 * 1024 * 1024 * 1024; // 64 GiB
pub const VOLUME_IOTHREAD_ID: &str = "io1";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeFsType {
    Ext4,
    #[default]
    Ext4FastCache,
    Ntfs,
    Apfs,
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeMountMode {
    ExclusiveRw,
    ReadOnly,
    SharedCow,
    SharedCowTransient,
}

impl VolumeMountMode {
    /// Returns `true` for CoW overlay modes (`SharedCow` and `SharedCowTransient`).
    pub fn is_cow(self) -> bool {
        matches!(self, Self::SharedCow | Self::SharedCowTransient)
    }

    /// Returns `true` when the CoW session may be promoted to a new baseline generation (`:cow`).
    pub fn allows_promotion(self) -> bool {
        matches!(self, Self::SharedCow)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VolumeCreateOpts {
    pub size_bytes: Option<u64>,
    pub fs_type: VolumeFsType,
    pub driver_opts: BTreeMap<String, String>,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMetadata {
    pub name: String,
    pub size_bytes: u64,
    pub fs_type: VolumeFsType,
    pub driver_opts: BTreeMap<String, String>,
    pub labels: BTreeMap<String, String>,
    pub generation: u64,
    pub baseline_file: String,
    pub formatted: bool,
    pub format_note: Option<String>,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeInfo {
    pub metadata: VolumeMetadata,
    pub path: PathBuf,
    pub allocated_bytes: u64,
    pub active_exclusive_owner: Option<String>,
    pub active_readonly_count: usize,
    pub active_cow_sessions: usize,
}

#[derive(Default)]
struct VolumeRuntimeState {
    exclusive_owner: Option<String>,
    readonly_count: usize,
    cow_sessions: usize,
    generation_refs: HashMap<u64, usize>,
}

#[derive(Default)]
struct LockRegistry {
    volumes: HashMap<String, VolumeRuntimeState>,
}

struct GenerationHold {
    registry: Arc<Mutex<LockRegistry>>,
    volume_name: String,
    volume_dir: PathBuf,
    generation: u64,
    _gen_lock: Option<OsFileLock>,
    active: bool,
}

impl GenerationHold {
    /// Releases in-process accounting and the per-generation shared OS lock without
    /// acquiring `.meta.lock` (used when caller already holds `.meta.lock` and will run GC itself).
    fn release_without_gc(&mut self) -> Vec<u64> {
        if !self.active {
            return Vec::new();
        }
        self.active = false;
        let active_gens = {
            let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
            let state = reg.volumes.entry(self.volume_name.clone()).or_default();
            state.cow_sessions = state.cow_sessions.saturating_sub(1);
            if let Some(count) = state.generation_refs.get_mut(&self.generation) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.generation_refs.remove(&self.generation);
                }
            }
            state.generation_refs.keys().copied().collect()
        };
        self._gen_lock.take();
        active_gens
    }
}

impl Drop for GenerationHold {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let active_gens = self.release_without_gc();
        let meta_lock_path = self.volume_dir.join(".meta.lock");
        if let Ok(_meta_lock) = OsFileLock::try_lock_exclusive(&meta_lock_path) {
            let _ = gc_old_generations(&self.volume_dir, &active_gens);
        }
    }
}

pub struct VolumeCowSession {
    pub volume_name: String,
    pub vm_id: String,
    pub session_id: String,
    pub mode: VolumeMountMode,
    pub base_generation: u64,
    pub base_path: PathBuf,
    pub overlay_path: PathBuf,
    pub format: DiskFormat,
    pub reflink_used: bool,
    pub attachment: DiskAttachment,
    gen_hold: Option<GenerationHold>,
    volume_lock: Option<OsFileLock>,
    keep_overlay_on_drop: bool,
}

impl Drop for VolumeCowSession {
    fn drop(&mut self) {
        if !self.keep_overlay_on_drop && self.overlay_path.exists() {
            let _ = unseal_writable(&self.overlay_path);
            let _ = fs::remove_file(&self.overlay_path);
        }
        self.gen_hold.take();
        self.volume_lock.take();
    }
}

pub struct VolumeLease {
    pub volume_name: String,
    pub vm_id: String,
    pub mode: VolumeMountMode,
    pub attachment: DiskAttachment,
    registry: Arc<Mutex<LockRegistry>>,
    file_lock: Option<OsFileLock>,
    ro_lock: Option<OsFileLock>,
    cow_session: Option<VolumeCowSession>,
    released: bool,
}

impl VolumeLease {
    pub fn cow_session(&self) -> Option<&VolumeCowSession> {
        self.cow_session.as_ref()
    }

    /// Detach `(mode, session)` from this lease, setting `keep_overlay_on_drop = true`
    /// and transferring the shared volume lock to the returned session so the overlay
    /// stays protected until `commit_cow_session` or `discard_cow_session` finishes.
    pub fn take_cow_session(&mut self) -> Option<(VolumeMountMode, VolumeCowSession)> {
        let mut session = self.cow_session.take()?;
        session.keep_overlay_on_drop = true;
        if session.volume_lock.is_none() {
            session.volume_lock = self.file_lock.take();
        }
        let mode = self.mode;
        self.release_inner();
        Some((mode, session))
    }

    /// Detach the underlying `VolumeCowSession` so it can be passed to `VolumeManager::commit_cow_session`.
    pub fn into_cow_session(mut self) -> Option<VolumeCowSession> {
        self.take_cow_session().map(|(_, session)| session)
     }

    /// Explicitly release this mount lease (locks and any un-detached transient CoW overlay).
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        // Drop any un-detached transient CoW overlay first.
        self.cow_session.take();
        if matches!(
            self.mode,
            VolumeMountMode::ExclusiveRw | VolumeMountMode::ReadOnly
        ) {
            let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(state) = reg.volumes.get_mut(&self.volume_name) {
                match self.mode {
                    VolumeMountMode::ExclusiveRw => {
                        if state.exclusive_owner.as_deref() == Some(self.vm_id.as_str()) {
                            state.exclusive_owner = None;
                        }
                    }
                    VolumeMountMode::ReadOnly => {
                        state.readonly_count = state.readonly_count.saturating_sub(1);
                    }
                    VolumeMountMode::SharedCow | VolumeMountMode::SharedCowTransient => {}
                }
            }
        }
        self.ro_lock.take();
        self.file_lock.take();
    }
}

impl Drop for VolumeLease {
    fn drop(&mut self) {
        self.release_inner();
    }
}

#[derive(Clone)]
pub struct VolumeManager {
    volumes_dir: PathBuf,
    registry: Arc<Mutex<LockRegistry>>,
}

impl VolumeManager {
    pub fn new(volumes_dir: impl Into<PathBuf>) -> StoreResult<Self> {
        let dir = volumes_dir.into();
        fs::create_dir_all(&dir).map_err(|e| StoreError::io_path(&dir, e))?;
        let mgr = Self {
            volumes_dir: dir,
            registry: Arc::new(Mutex::new(LockRegistry::default())),
        };
        if let Err(err) = mgr.cleanup_orphan_overlays() {
            tracing::warn!("failed cleaning orphan volume CoW overlays during startup: {err}");
        }
        Ok(mgr)
    }

    /// Scans all volume `cow/` directories and removes unpromoted orphan overlay files left behind
    /// by a crashed daemon whenever the volume has no active lock (`OsFileLock::try_lock_exclusive`).
    pub fn cleanup_orphan_overlays(&self) -> StoreResult<usize> {
        if !self.volumes_dir.exists() {
            return Ok(0);
        }
        let mut removed = 0usize;
        for entry in
            fs::read_dir(&self.volumes_dir).map_err(|e| StoreError::io_path(&self.volumes_dir, e))?
        {
            let entry = entry.map_err(|e| StoreError::io_path(&self.volumes_dir, e))?;
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let vol_dir = entry.path();
            if !vol_dir.join("meta.json").is_file() {
                continue;
            }
            let vol_name = entry.file_name().to_string_lossy().into_owned();
            {
                let reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(state) = reg.volumes.get(&vol_name)
                    && (state.exclusive_owner.is_some()
                        || state.readonly_count > 0
                        || state.cow_sessions > 0)
                {
                    continue;
                }
            }

            let cow_dir = vol_dir.join("cow");
            let gen_dir = vol_dir.join("generations");
            let has_cow_entries = cow_dir
                .is_dir()
                .then(|| fs::read_dir(&cow_dir).ok())
                .flatten()
                .is_some_and(|mut rd| rd.next().is_some());
            let has_gen_tmp = gen_dir
                .is_dir()
                .then(|| fs::read_dir(&gen_dir).ok())
                .flatten()
                .is_some_and(|rd| {
                    rd.flatten().any(|e| {
                        let n = e.file_name();
                        let s = n.to_string_lossy();
                        s.starts_with(".gen-") && s.ends_with(".tmp")
                    })
                });

            if !has_cow_entries && !has_gen_tmp {
                continue;
            }

            let lock_path = vol_dir.join(".volume.lock");
            let Ok(_lock) = OsFileLock::try_lock_exclusive(&lock_path) else {
                continue;
            };
            let meta_lock_path = vol_dir.join(".meta.lock");
            let Ok(_meta_lock) = OsFileLock::try_lock_exclusive(&meta_lock_path) else {
                continue;
            };

            if cow_dir.is_dir()
                && let Ok(rd) = fs::read_dir(&cow_dir)
            {
                for item in rd.flatten() {
                    let p = item.path();
                    if p.is_dir() {
                        if fs::remove_dir_all(&p).is_ok() {
                            removed += 1;
                        }
                    } else {
                        let _ = unseal_writable(&p);
                        if fs::remove_file(&p).is_ok() {
                            removed += 1;
                        }
                    }
                }
            }

            if gen_dir.is_dir()
                && let Ok(rd) = fs::read_dir(&gen_dir)
            {
                for item in rd.flatten() {
                    let fname = item.file_name();
                    let s = fname.to_string_lossy();
                    if s.starts_with(".gen-") && s.ends_with(".tmp") {
                        let p = item.path();
                        let _ = unseal_writable(&p);
                        if fs::remove_file(&p).is_ok() {
                            removed += 1;
                        }
                    }
                }
            }

            let _ = gc_old_generations(&vol_dir, &[]);
        }
        Ok(removed)
    }

    pub fn volumes_dir(&self) -> &Path {
        &self.volumes_dir
    }

    pub fn create_volume(&self, name: &str, opts: VolumeCreateOpts) -> StoreResult<VolumeInfo> {
        validate_volume_name(name)?;
        let vol_dir = self.volume_dir(name);
        if vol_dir.exists() {
            return Err(StoreError::VolumeExists {
                name: name.to_string(),
            });
        }

        let size_bytes = match opts.size_bytes {
            Some(sz) => sz,
            None => match opts.driver_opts.get("size") {
                Some(spec) => parse_size_bytes(spec)?,
                None => DEFAULT_VOLUME_SIZE_BYTES,
            },
        };
        if size_bytes == 0 {
            return Err(StoreError::InvalidArgument(
                "volume size must be greater than zero".to_string(),
            ));
        }

        fs::create_dir_all(vol_dir.join("cow"))
            .map_err(|e| StoreError::io_path(vol_dir.join("cow"), e))?;
        fs::create_dir_all(vol_dir.join("generations"))
            .map_err(|e| StoreError::io_path(vol_dir.join("generations"), e))?;

        let raw_path = vol_dir.join("volume.raw");
        if let Err(e) = create_sparse_raw(&raw_path, size_bytes) {
            let _ = fs::remove_dir_all(&vol_dir);
            return Err(e);
        }

        let (formatted, format_note) = match maybe_format_volume(&raw_path, opts.fs_type) {
            Ok(res) => res,
            Err(e) => {
                let _ = fs::remove_dir_all(&vol_dir);
                return Err(e);
            }
        };

        let now = now_unix_secs();
        let meta = VolumeMetadata {
            name: name.to_string(),
            size_bytes,
            fs_type: opts.fs_type,
            driver_opts: opts.driver_opts,
            labels: opts.labels,
            generation: 0,
            baseline_file: "volume.raw".to_string(),
            formatted,
            format_note,
            created_at_unix: now,
            updated_at_unix: now,
        };
        write_metadata(&vol_dir, &meta)?;
        self.build_info(&meta)
    }

    pub fn inspect_volume(&self, name: &str) -> StoreResult<VolumeInfo> {
        validate_volume_name(name)?;
        let vol_dir = self.volume_dir(name);
        let meta = read_metadata(&vol_dir, name)?;
        self.build_info(&meta)
    }

    pub fn list_volumes(&self) -> StoreResult<Vec<VolumeInfo>> {
        let mut out = Vec::new();
        if !self.volumes_dir.exists() {
            return Ok(out);
        }
        for entry in
            fs::read_dir(&self.volumes_dir).map_err(|e| StoreError::io_path(&self.volumes_dir, e))?
        {
            let entry = entry.map_err(|e| StoreError::io_path(&self.volumes_dir, e))?;
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.path().join("meta.json").is_file()
                && let Ok(meta) = read_metadata(&entry.path(), &name)
            {
                out.push(self.build_info(&meta)?);
            }
        }
        out.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
        Ok(out)
    }

    pub fn acquire_mount(
        &self,
        name: &str,
        vm_id: &str,
        mode: VolumeMountMode,
    ) -> StoreResult<VolumeLease> {
        self.acquire_mount_with_opts(name, vm_id, mode, 4, false)
    }

    pub fn acquire_mount_with_opts(
        &self,
        name: &str,
        vm_id: &str,
        mode: VolumeMountMode,
        vcpus: u32,
        ephemeral: bool,
    ) -> StoreResult<VolumeLease> {
        validate_volume_name(name)?;
        let vol_dir = self.volume_dir(name);
        if !vol_dir.join("meta.json").is_file() {
            return Err(StoreError::VolumeNotFound {
                name: name.to_string(),
            });
        }
        let lock_path = vol_dir.join(".volume.lock");
        let ro_lock_path = vol_dir.join(".ro.lock");
        let meta_lock_path = vol_dir.join(".meta.lock");
        let num_queues = resolve_num_queues(vcpus);
        let cache_policy = if ephemeral {
            DiskCachePolicy::EphemeralUnsafe
        } else {
            DiskCachePolicy::Persistent
        };

        match mode {
            VolumeMountMode::ExclusiveRw => {
                // Step 1: check & reserve in-process registry.
                {
                    let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                    let state = reg.volumes.entry(name.to_string()).or_default();
                    if let Some(owner) = &state.exclusive_owner {
                        return Err(StoreError::VolumeConflict {
                            name: name.to_string(),
                            reason: format!("already exclusively mounted by {owner}"),
                        });
                    }
                    if state.readonly_count > 0 || state.cow_sessions > 0 {
                        return Err(StoreError::VolumeConflict {
                            name: name.to_string(),
                            reason: format!(
                                "volume has active readers (ro={}, cow={})",
                                state.readonly_count, state.cow_sessions
                            ),
                        });
                    }
                    state.exclusive_owner = Some(vm_id.to_string());
                }

                // Step 2: acquire cross-process OS exclusive file lock.
                let file_lock = match OsFileLock::try_lock_exclusive(&lock_path) {
                    Ok(fl) => fl,
                    Err(e) => {
                        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(state) = reg.volumes.get_mut(name) {
                            state.exclusive_owner = None;
                        }
                        return Err(StoreError::VolumeConflict {
                            name: name.to_string(),
                            reason: format!("failed to acquire exclusive file lock: {e}"),
                        });
                    }
                };

                // Re-read metadata under exclusive lock and promote latest generation back to volume.raw if needed.
                let mut meta = match read_metadata(&vol_dir, name) {
                    Ok(m) => m,
                    Err(e) => {
                        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(state) = reg.volumes.get_mut(name) {
                            state.exclusive_owner = None;
                        }
                        return Err(e);
                    }
                };
                let current_path = vol_dir.join(&meta.baseline_file);
                let canonical_raw = vol_dir.join("volume.raw");
                if current_path != canonical_raw {
                    if canonical_raw.exists() {
                        let _ = unseal_writable(&canonical_raw);
                        let _ = fs::remove_file(&canonical_raw);
                    }
                    if let Err(e) = fs::rename(&current_path, &canonical_raw)
                        .map_err(|e| StoreError::io_path(&canonical_raw, e))
                    {
                        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(state) = reg.volumes.get_mut(name) {
                            state.exclusive_owner = None;
                        }
                        return Err(e);
                    }
                    meta.baseline_file = "volume.raw".to_string();
                    meta.updated_at_unix = now_unix_secs();
                    if let Err(e) = write_metadata(&vol_dir, &meta) {
                        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(state) = reg.volumes.get_mut(name) {
                            state.exclusive_owner = None;
                        }
                        return Err(e);
                    }
                }
                if let Err(e) = unseal_writable(&canonical_raw) {
                    let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(state) = reg.volumes.get_mut(name) {
                        state.exclusive_owner = None;
                    }
                    return Err(e);
                }

                let attachment = build_volume_attachment(
                    name,
                    canonical_raw,
                    DiskFormat::Raw,
                    None,
                    meta.size_bytes,
                    num_queues,
                    cache_policy,
                    false,
                    false,
                );
                Ok(VolumeLease {
                    volume_name: name.to_string(),
                    vm_id: vm_id.to_string(),
                    mode,
                    attachment,
                    registry: Arc::clone(&self.registry),
                    file_lock: Some(file_lock),
                    ro_lock: None,
                    cow_session: None,
                    released: false,
                })
            }
            VolumeMountMode::ReadOnly => {
                {
                    let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                    let state = reg.volumes.entry(name.to_string()).or_default();
                    if let Some(owner) = &state.exclusive_owner {
                        return Err(StoreError::VolumeConflict {
                            name: name.to_string(),
                            reason: format!("exclusively mounted by {owner}"),
                        });
                    }
                    state.readonly_count += 1;
                }
                let file_lock = match OsFileLock::try_lock_shared(&lock_path) {
                    Ok(fl) => fl,
                    Err(e) => {
                        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(state) = reg.volumes.get_mut(name) {
                            state.readonly_count = state.readonly_count.saturating_sub(1);
                        }
                        return Err(StoreError::VolumeConflict {
                            name: name.to_string(),
                            reason: format!("failed to acquire shared file lock: {e}"),
                        });
                    }
                };
                let ro_lock = match OsFileLock::try_lock_shared(&ro_lock_path) {
                    Ok(rl) => rl,
                    Err(e) => {
                        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(state) = reg.volumes.get_mut(name) {
                            state.readonly_count = state.readonly_count.saturating_sub(1);
                        }
                        return Err(StoreError::VolumeConflict {
                            name: name.to_string(),
                            reason: format!("failed to acquire read-only lock: {e}"),
                        });
                    }
                };
                let meta = match read_metadata(&vol_dir, name) {
                    Ok(m) => m,
                    Err(e) => {
                        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(state) = reg.volumes.get_mut(name) {
                            state.readonly_count = state.readonly_count.saturating_sub(1);
                        }
                        return Err(e);
                    }
                };
                let baseline_path = vol_dir.join(&meta.baseline_file);
                let attachment = build_volume_attachment(
                    name,
                    baseline_path,
                    DiskFormat::Raw,
                    None,
                    meta.size_bytes,
                    num_queues,
                    cache_policy,
                    true,
                    false,
                );
                Ok(VolumeLease {
                    volume_name: name.to_string(),
                    vm_id: vm_id.to_string(),
                    mode,
                    attachment,
                    registry: Arc::clone(&self.registry),
                    file_lock: Some(file_lock),
                    ro_lock: Some(ro_lock),
                    cow_session: None,
                    released: false,
                })
            }
            VolumeMountMode::SharedCow | VolumeMountMode::SharedCowTransient => {
                // Hold shared OS lock for the entire lifetime of the CoW lease (and detached
                // session) so concurrent cross-process `cleanup_orphan_overlays`, `ExclusiveRw`,
                // and `reclaim_volume` cannot delete active overlays or mutate the baseline.
                let shared_lock = OsFileLock::try_lock_shared(&lock_path).map_err(|e| {
                    StoreError::VolumeConflict {
                        name: name.to_string(),
                        reason: format!("volume locked by exclusive writer: {e}"),
                    }
                })?;

                let gen_dir = vol_dir.join("generations");
                fs::create_dir_all(&gen_dir).map_err(|e| StoreError::io_path(&gen_dir, e))?;

                // Read consistent metadata and pin the base generation under `.meta.lock` (shared)
                // so concurrent GC cannot delete the baseline before our generation lock is held.
                let (mut meta, base_generation, base_path, gen_lock) = {
                    let _meta_rd = OsFileLock::lock_shared(&meta_lock_path).map_err(|e| {
                        StoreError::io_path(&meta_lock_path, e)
                    })?;
                    let meta = read_metadata(&vol_dir, name)?;
                    let base_generation = meta.generation;
                    let base_path = vol_dir.join(&meta.baseline_file);
                    let gen_lock_path = gen_dir.join(format!(".gen-{base_generation}.lock"));
                    let gen_lock = OsFileLock::try_lock_shared(&gen_lock_path)
                        .map_err(|e| StoreError::io_path(&gen_lock_path, e))?;
                    (meta, base_generation, base_path, gen_lock)
                };

                {
                    let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                    let state = reg.volumes.entry(name.to_string()).or_default();
                    if let Some(owner) = &state.exclusive_owner {
                        return Err(StoreError::VolumeConflict {
                            name: name.to_string(),
                            reason: format!("exclusively mounted by {owner}"),
                        });
                    }
                    state.cow_sessions += 1;
                    *state.generation_refs.entry(base_generation).or_insert(0) += 1;
                }

                let gen_hold = GenerationHold {
                    registry: Arc::clone(&self.registry),
                    volume_name: name.to_string(),
                    volume_dir: vol_dir.clone(),
                    generation: base_generation,
                    _gen_lock: Some(gen_lock),
                    active: true,
                };

                let session_id = Uuid::new_v4().simple().to_string();
                let safe_vm = sanitize_filename_token(vm_id);
                let cow_dir = vol_dir.join("cow");
                fs::create_dir_all(&cow_dir).map_err(|e| StoreError::io_path(&cow_dir, e))?;
                let overlay_raw = cow_dir.join(format!("{safe_vm}-{session_id}.raw"));

                let (overlay_path, format, backing_path, reflink_used) =
                    match clone_reflink_only(&base_path, &overlay_raw) {
                        Ok(_) => {
                            unseal_writable(&overlay_raw)?;
                            (overlay_raw, DiskFormat::Raw, None, true)
                        }
                        Err(StoreError::ReflinkUnsupported { .. }) => {
                            let _ = fs::remove_file(&overlay_raw);
                            // Ensure immutable backing file for qcow2 CoW overlay under exclusive
                            // `.meta.lock` so concurrent SharedCow mounts never race writing gen-0.raw.
                            let immutable_base = ensure_immutable_generation(
                                &vol_dir,
                                &mut meta,
                                &base_path,
                            )?;
                            let overlay_qcow2 =
                                cow_dir.join(format!("{safe_vm}-{session_id}.qcow2"));
                            create_qcow2_overlay(
                                &immutable_base,
                                &overlay_qcow2,
                                Some(meta.size_bytes),
                            )?;
                            (
                                overlay_qcow2,
                                DiskFormat::Qcow2,
                                Some(immutable_base),
                                false,
                            )
                        }
                        Err(e) => return Err(e),
                    };

                let attachment = build_volume_attachment(
                    name,
                    overlay_path.clone(),
                    format,
                    backing_path.clone(),
                    meta.size_bytes,
                    num_queues,
                    DiskCachePolicy::EphemeralUnsafe,
                    false,
                    reflink_used,
                );
                let session = VolumeCowSession {
                    volume_name: name.to_string(),
                    vm_id: vm_id.to_string(),
                    session_id,
                    mode,
                    base_generation,
                    base_path: backing_path.unwrap_or(base_path),
                    overlay_path,
                    format,
                    reflink_used,
                    attachment: attachment.clone(),
                    gen_hold: Some(gen_hold),
                    volume_lock: None,
                    keep_overlay_on_drop: false,
                };
                Ok(VolumeLease {
                    volume_name: name.to_string(),
                    vm_id: vm_id.to_string(),
                    mode,
                    attachment,
                    registry: Arc::clone(&self.registry),
                    file_lock: Some(shared_lock),
                    ro_lock: None,
                    cow_session: Some(session),
                    released: false,
                })
            }
        }
    }

    /// Attempts to promote a finished `SharedCow` session into the next immutable baseline
    /// generation. On conflict or validation error, returns `(err, session)` so the caller
    /// may explicitly invoke [`VolumeManager::discard_cow_session`].
    // Preserved as `(StoreError, VolumeCowSession)` for backward compatibility with downstream
    // callers (`crates/oskit` daemon) that destructure the tuple directly.
    #[allow(clippy::result_large_err)]
    pub fn try_commit_cow_session(
        &self,
        mut session: VolumeCowSession,
    ) -> Result<VolumeMetadata, (StoreError, VolumeCowSession)> {
        if let Err(e) = validate_volume_name(&session.volume_name) {
            return Err((e, session));
        }
        if !session.mode.allows_promotion() {
            let err = StoreError::VolumeConflict {
                name: session.volume_name.clone(),
                reason: "transient SharedCowTransient (:cow-ro) session cannot be promoted"
                    .to_string(),
            };
            return Err((err, session));
        }
        let vol_dir = self.volume_dir(&session.volume_name);
        let lock_path = vol_dir.join(".volume.lock");
        let ro_lock_path = vol_dir.join(".ro.lock");
        let meta_lock_path = vol_dir.join(".meta.lock");

        {
            let reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(state) = reg.volumes.get(&session.volume_name) {
                if let Some(owner) = &state.exclusive_owner {
                    let err = StoreError::VolumeConflict {
                        name: session.volume_name.clone(),
                        reason: format!("exclusive writer {owner} is active"),
                    };
                    return Err((err, session));
                }
                if state.readonly_count > 0 {
                    let err = StoreError::VolumeConflict {
                        name: session.volume_name.clone(),
                        reason: "read-only mounts are active".to_string(),
                    };
                    return Err((err, session));
                }
            }
        }

        // Acquire shared volume lock (blocks ExclusiveRw/reclaim/orphan cleanup while allowing
        // sibling SharedCow VMs on older immutable generations), exclusive RO lock (blocks
        // cross-process ReadOnly mounts), and exclusive metadata lock (serializes promotion + GC).
        let _vol_lock = match OsFileLock::try_lock_shared(&lock_path) {
            Ok(lock) => lock,
            Err(e) => {
                let err = StoreError::VolumeConflict {
                    name: session.volume_name.clone(),
                    reason: format!("failed to acquire volume lock for CoW commit: {e}"),
                };
                return Err((err, session));
            }
        };
        let _ro_lock = match OsFileLock::try_lock_exclusive(&ro_lock_path) {
            Ok(lock) => lock,
            Err(e) => {
                let err = StoreError::VolumeConflict {
                    name: session.volume_name.clone(),
                    reason: format!("read-only mounts are active across processes: {e}"),
                };
                return Err((err, session));
            }
        };
        let _meta_lock = match OsFileLock::try_lock_exclusive(&meta_lock_path) {
            Ok(lock) => lock,
            Err(e) => {
                let err = StoreError::VolumeConflict {
                    name: session.volume_name.clone(),
                    reason: format!("failed to acquire metadata lock for CoW commit: {e}"),
                };
                return Err((err, session));
            }
        };

        let mut meta = match read_metadata(&vol_dir, &session.volume_name) {
            Ok(m) => m,
            Err(e) => return Err((e, session)),
        };
        if meta.generation != session.base_generation {
            let err = StoreError::VolumeConflict {
                name: session.volume_name.clone(),
                reason: format!(
                    "stale generation: session based on gen {}, current is gen {}",
                    session.base_generation, meta.generation
                ),
            };
            return Err((err, session));
        }

        let new_gen = meta.generation + 1;
        let gen_dir = vol_dir.join("generations");
        if let Err(e) = fs::create_dir_all(&gen_dir).map_err(|e| StoreError::io_path(&gen_dir, e)) {
            return Err((e, session));
        }
        let new_rel = format!("generations/gen-{new_gen}.raw");
        let new_abs = vol_dir.join(&new_rel);

        let moved_raw_overlay = match session.format {
            DiskFormat::Raw => {
                if let Err(e) = fs::rename(&session.overlay_path, &new_abs)
                    .map_err(|e| StoreError::io_path(&new_abs, e))
                {
                    return Err((e, session));
                }
                true
            }
            DiskFormat::Qcow2 => {
                let tmp_raw =
                    gen_dir.join(format!(".gen-{new_gen}.{}.tmp", Uuid::new_v4().simple()));
                if let Err(e) = convert_qcow2_to_raw(&session.overlay_path, &tmp_raw) {
                    let _ = fs::remove_file(&tmp_raw);
                    return Err((e, session));
                }
                if let Err(e) = fs::rename(&tmp_raw, &new_abs) {
                    let _ = fs::remove_file(&tmp_raw);
                    return Err((StoreError::io_path(&new_abs, e), session));
                }
                false
            }
        };

        if let Err(e) = seal_readonly_base(&new_abs) {
            let _ = unseal_writable(&new_abs);
            if moved_raw_overlay {
                let _ = fs::rename(&new_abs, &session.overlay_path);
            } else {
                let _ = fs::remove_file(&new_abs);
            }
            return Err((e, session));
        }
        meta.generation = new_gen;
        meta.baseline_file = new_rel;
        meta.updated_at_unix = now_unix_secs();
        if let Err(e) = write_metadata(&vol_dir, &meta) {
            let _ = unseal_writable(&new_abs);
            if moved_raw_overlay {
                let _ = fs::rename(&new_abs, &session.overlay_path);
            } else {
                let _ = fs::remove_file(&new_abs);
            }
            return Err((e, session));
        }

        // Metadata now points to `new_abs`; clean up qcow2 overlay file if applicable.
        if !moved_raw_overlay {
            let _ = unseal_writable(&session.overlay_path);
            let _ = fs::remove_file(&session.overlay_path);
        }

        // Session overlay has been promoted; release generation hold & run GC inside `_meta_lock`.
        session.keep_overlay_on_drop = true;
        let active_gens = session
            .gen_hold
            .take()
            .map(|mut h| h.release_without_gc())
            .unwrap_or_else(|| {
                let reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                reg.volumes
                    .get(&session.volume_name)
                    .map(|s| s.generation_refs.keys().copied().collect::<Vec<_>>())
                    .unwrap_or_default()
            });
        let _ = gc_old_generations(&vol_dir, &active_gens);

        Ok(meta)
    }

    /// Atomically promote a finished `SharedCow` session into the next immutable baseline generation.
    /// Fails with `StoreError::VolumeConflict` if another writer advanced the generation meanwhile,
    /// automatically discarding the unpromoted transient overlay so zero orphan files remain.
    pub fn commit_cow_session(&self, session: VolumeCowSession) -> StoreResult<VolumeMetadata> {
        match self.try_commit_cow_session(session) {
            Ok(meta) => Ok(meta),
            Err((err, session)) => {
                let _ = self.discard_cow_session(session);
                Err(err)
            }
        }
    }

    pub fn discard_cow_session(&self, mut session: VolumeCowSession) -> StoreResult<()> {
        session.keep_overlay_on_drop = false;
        drop(session);
        Ok(())
    }

    pub fn remove_volume(&self, name: &str, force: bool) -> StoreResult<()> {
        validate_volume_name(name)?;
        let vol_dir = self.volume_dir(name);
        if !vol_dir.exists() {
            return Err(StoreError::VolumeNotFound {
                name: name.to_string(),
            });
        }
        if !force {
            let reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(state) = reg.volumes.get(name)
                && (state.exclusive_owner.is_some()
                    || state.readonly_count > 0
                    || state.cow_sessions > 0)
            {
                return Err(StoreError::VolumeConflict {
                    name: name.to_string(),
                    reason: "volume is currently mounted".to_string(),
                });
            }
        }
        // Unseal immutable generation files before recursive removal (required on Windows).
        let gen_dir = vol_dir.join("generations");
        if gen_dir.is_dir()
            && let Ok(rd) = fs::read_dir(&gen_dir)
        {
            for entry in rd.flatten() {
                let _ = unseal_writable(&entry.path());
            }
        }
        let raw = vol_dir.join("volume.raw");
        if raw.exists() {
            let _ = unseal_writable(&raw);
        }
        fs::remove_dir_all(&vol_dir).map_err(|e| StoreError::io_path(&vol_dir, e))?;
        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        reg.volumes.remove(name);
        Ok(())
    }

    pub fn prune_volumes(&self) -> StoreResult<Vec<String>> {
        let infos = self.list_volumes()?;
        let mut removed = Vec::new();
        for info in infos {
            let in_use = info.active_exclusive_owner.is_some()
                || info.active_readonly_count > 0
                || info.active_cow_sessions > 0;
            if !in_use {
                self.remove_volume(&info.metadata.name, false)?;
                removed.push(info.metadata.name);
            }
        }
        Ok(removed)
    }

    /// Punch zero holes in the volume's current baseline image to reclaim physical disk space.
    pub fn reclaim_volume(&self, name: &str) -> StoreResult<PunchStats> {
        validate_volume_name(name)?;
        let vol_dir = self.volume_dir(name);
        if !vol_dir.join("meta.json").is_file() {
            return Err(StoreError::VolumeNotFound {
                name: name.to_string(),
            });
        }
        {
            let reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(state) = reg.volumes.get(name) {
                if let Some(owner) = &state.exclusive_owner {
                    return Err(StoreError::VolumeConflict {
                        name: name.to_string(),
                        reason: format!("cannot reclaim while exclusively mounted by {owner}"),
                    });
                }
                if state.readonly_count > 0 || state.cow_sessions > 0 {
                    return Err(StoreError::VolumeConflict {
                        name: name.to_string(),
                        reason: format!(
                            "cannot reclaim while volume has active readers (ro={}, cow={})",
                            state.readonly_count, state.cow_sessions
                        ),
                    });
                }
            }
        }
        let lock_path = vol_dir.join(".volume.lock");
        let _lock = OsFileLock::try_lock_exclusive(&lock_path).map_err(|e| {
            StoreError::VolumeConflict {
                name: name.to_string(),
                reason: format!("cannot reclaim locked volume: {e}"),
            }
        })?;
        // Read metadata strictly under the exclusive lock.
        let meta = read_metadata(&vol_dir, name)?;
        let baseline_path = vol_dir.join(&meta.baseline_file);
        let was_readonly = fs::metadata(&baseline_path)
            .map_err(|e| StoreError::io_path(&baseline_path, e))?
            .permissions()
            .readonly();
        if was_readonly {
            unseal_writable(&baseline_path)?;
        }
        let res = punch_zero_holes(&baseline_path);
        if was_readonly {
            let _ = seal_readonly_base(&baseline_path);
        }
        res
    }

    fn volume_dir(&self, name: &str) -> PathBuf {
        self.volumes_dir.join(name)
    }

    fn build_info(&self, meta: &VolumeMetadata) -> StoreResult<VolumeInfo> {
        let vol_dir = self.volume_dir(&meta.name);
        let path = vol_dir.join(&meta.baseline_file);
        let alloc = if path.exists() {
            allocated_bytes(&path)?
        } else {
            0
        };
        let reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        let (active_exclusive_owner, active_readonly_count, active_cow_sessions) =
            match reg.volumes.get(&meta.name) {
                Some(s) => (
                    s.exclusive_owner.clone(),
                    s.readonly_count,
                    s.cow_sessions,
                ),
                None => (None, 0, 0),
            };
        Ok(VolumeInfo {
            metadata: meta.clone(),
            path,
            allocated_bytes: alloc,
            active_exclusive_owner,
            active_readonly_count,
            active_cow_sessions,
        })
    }
}

pub fn validate_volume_name(name: &str) -> StoreResult<()> {
    if name.is_empty() {
        return Err(StoreError::InvalidVolumeName {
            name: name.to_string(),
            reason: "name cannot be empty".to_string(),
        });
    }
    if name.len() > 128 {
        return Err(StoreError::InvalidVolumeName {
            name: name.to_string(),
            reason: "name exceeds 128 bytes".to_string(),
        });
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return Err(StoreError::InvalidVolumeName {
            name: name.to_string(),
            reason: "must start with an ASCII letter or digit".to_string(),
        });
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')) {
        return Err(StoreError::InvalidVolumeName {
            name: name.to_string(),
            reason: "contains invalid characters (allowed: [a-zA-Z0-9_.-])".to_string(),
        });
    }
    Ok(())
}

pub fn parse_size_bytes(spec: &str) -> StoreResult<u64> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidSizeSpec {
            spec: spec.to_string(),
            reason: "empty string".to_string(),
        });
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let num_part = &trimmed[..split_idx];
    let unit_part = trimmed[split_idx..].trim().to_ascii_lowercase();
    let value: u64 = num_part.parse().map_err(|e| StoreError::InvalidSizeSpec {
        spec: spec.to_string(),
        reason: format!("invalid number: {e}"),
    })?;
    let mult: u64 = match unit_part.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "ki" | "kib" => 1024,
        "m" | "mb" | "mi" | "mib" => 1024 * 1024,
        "g" | "gb" | "gi" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "ti" | "tib" => 1024 * 1024 * 1024 * 1024,
        other => {
            return Err(StoreError::InvalidSizeSpec {
                spec: spec.to_string(),
                reason: format!("unknown unit {other:?}"),
            });
        }
    };
    value.checked_mul(mult).ok_or_else(|| StoreError::InvalidSizeSpec {
        spec: spec.to_string(),
        reason: "integer overflow".to_string(),
    })
}

fn ensure_immutable_generation(
    vol_dir: &Path,
    meta: &mut VolumeMetadata,
    base_path: &Path,
) -> StoreResult<PathBuf> {
    let meta_lock_path = vol_dir.join(".meta.lock");
    let _meta_lock = OsFileLock::lock_exclusive(&meta_lock_path)
        .map_err(|e| StoreError::io_path(&meta_lock_path, e))?;

    // Re-read metadata under the exclusive lock so concurrent SharedCow mounts on non-reflink
    // filesystems never race writing `gen-0.raw` or `meta.json`.
    let latest = read_metadata(vol_dir, &meta.name)?;
    let target_gen = meta.generation;
    let rel = format!("generations/gen-{target_gen}.raw");
    let target = vol_dir.join(&rel);
    if target.exists() {
        if latest.generation == target_gen {
            *meta = latest;
        }
        return Ok(target);
    }
    let effective_src = if base_path.exists() {
        base_path.to_path_buf()
    } else {
        vol_dir.join(&latest.baseline_file)
    };
    if effective_src == target {
        return Ok(target);
    }
    let gen_dir = vol_dir.join("generations");
    fs::create_dir_all(&gen_dir).map_err(|e| StoreError::io_path(&gen_dir, e))?;
    let tmp_path = gen_dir.join(format!(".gen-{target_gen}.{}.tmp", Uuid::new_v4().simple()));
    if let Err(e) = crate::reflink::clone_or_fallback(&effective_src, &tmp_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = seal_readonly_base(&tmp_path) {
        let _ = unseal_writable(&tmp_path);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, &target) {
        let _ = unseal_writable(&tmp_path);
        let _ = fs::remove_file(&tmp_path);
        return Err(StoreError::io_path(&target, e));
    }
    if latest.generation == target_gen {
        meta.baseline_file = rel;
        meta.updated_at_unix = now_unix_secs();
        write_metadata(vol_dir, meta)?;
    }
    Ok(target)
}

fn gc_old_generations(vol_dir: &Path, active_gens: &[u64]) -> StoreResult<()> {
    let meta_path = vol_dir.join("meta.json");
    if !meta_path.is_file() {
        return Ok(());
    }
    let raw = fs::read_to_string(&meta_path).map_err(|e| StoreError::io_path(&meta_path, e))?;
    let meta: VolumeMetadata = serde_json::from_str(&raw)?;
    let keep_file = meta
        .baseline_file
        .strip_prefix("generations/")
        .map(str::to_string);
    let gen_dir = vol_dir.join("generations");
    if !gen_dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(&gen_dir).map_err(|e| StoreError::io_path(&gen_dir, e))? {
        let entry = entry.map_err(|e| StoreError::io_path(&gen_dir, e))?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if keep_file.as_deref() == Some(fname.as_str()) {
            continue;
        }
        if let Some(num_str) = fname
            .strip_prefix("gen-")
            .and_then(|s| s.strip_suffix(".raw"))
            && let Ok(gen_num) = num_str.parse::<u64>()
            && !active_gens.contains(&gen_num)
        {
            // Verify no other process holds a shared lock on this generation before deleting it.
            let gen_lock_path = gen_dir.join(format!(".gen-{gen_num}.lock"));
            let Ok(_gen_guard) = OsFileLock::try_lock_exclusive(&gen_lock_path) else {
                continue;
            };
            let path = entry.path();
            let _ = unseal_writable(&path);
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

const DEFERRED_FORMAT_NOTE: &str = "deferred to guest oskit-agent auto-format on first mount";

fn maybe_format_volume(raw_path: &Path, fs_type: VolumeFsType) -> StoreResult<(bool, Option<String>)> {
    match fs_type {
        VolumeFsType::Ext4 | VolumeFsType::Ext4FastCache => {
            let tool = find_tool_with_fallbacks(
                &["mkfs.ext4", "mke2fs"],
                &[
                    "/opt/homebrew/opt/e2fsprogs/sbin",
                    "/usr/local/opt/e2fsprogs/sbin",
                ],
            );
            if let Some((tool_name, tool_path)) = tool {
                let mut cmd = Command::new(&tool_path);
                if tool_name == "mke2fs" {
                    cmd.arg("-t").arg("ext4");
                }
                cmd.arg("-F");
                if matches!(fs_type, VolumeFsType::Ext4FastCache) {
                    cmd.arg("-O").arg("^has_journal,fast_commit");
                }
                cmd.arg("-m")
                    .arg("0")
                    .arg("-E")
                    .arg("lazy_itable_init=1")
                    .arg(raw_path);
                let output = cmd.output().map_err(|e| StoreError::ToolFailed {
                    tool: tool_name.to_string(),
                    detail: e.to_string(),
                })?;
                if !output.status.success() {
                    return Err(StoreError::ToolFailed {
                        tool: tool_name.to_string(),
                        detail: format_cmd_output(&output),
                    });
                }
                return Ok((true, Some(format!("formatted with {tool_name} on host"))));
            }
            Ok((false, Some(DEFERRED_FORMAT_NOTE.to_string())))
        }
        VolumeFsType::Ntfs => {
            let tool = find_tool_with_fallbacks(&["mkfs.ntfs", "mkntfs"], &[]);
            if let Some((tool_name, tool_path)) = tool {
                let output = Command::new(&tool_path)
                    .arg("-F")
                    .arg("-Q")
                    .arg(raw_path)
                    .output()
                    .map_err(|e| StoreError::ToolFailed {
                        tool: tool_name.to_string(),
                        detail: e.to_string(),
                    })?;
                if !output.status.success() {
                    return Err(StoreError::ToolFailed {
                        tool: tool_name.to_string(),
                        detail: format_cmd_output(&output),
                    });
                }
                return Ok((true, Some(format!("formatted with {tool_name} on host"))));
            }
            Ok((false, Some(DEFERRED_FORMAT_NOTE.to_string())))
        }
        VolumeFsType::Apfs => maybe_format_apfs(raw_path),
        VolumeFsType::Raw => Ok((false, None)),
    }
}

#[cfg(target_os = "macos")]
fn maybe_format_apfs(raw_path: &Path) -> StoreResult<(bool, Option<String>)> {
    let (Some(hdiutil), Some(newfs_apfs)) = (find_tool("hdiutil"), find_tool("newfs_apfs")) else {
        return Ok((false, Some(DEFERRED_FORMAT_NOTE.to_string())));
    };
    let attach = Command::new(&hdiutil)
        .args(["attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nomount"])
        .arg(raw_path)
        .output();
    let Ok(attach_out) = attach else {
        return Ok((false, Some(DEFERRED_FORMAT_NOTE.to_string())));
    };
    if !attach_out.status.success() {
        return Ok((false, Some(DEFERRED_FORMAT_NOTE.to_string())));
    }
    let dev = String::from_utf8_lossy(&attach_out.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .find(|tok| tok.starts_with("/dev/disk"))
        .map(str::to_string);
    let Some(dev) = dev else {
        return Ok((false, Some(DEFERRED_FORMAT_NOTE.to_string())));
    };
    let fmt_out = Command::new(&newfs_apfs)
        .args(["-v", "oskit", &dev])
        .output();
    let _ = Command::new(&hdiutil).args(["detach", &dev]).output();
    match fmt_out {
        Ok(out) if out.status.success() => {
            Ok((true, Some("formatted with newfs_apfs on host".to_string())))
        }
        _ => Ok((false, Some(DEFERRED_FORMAT_NOTE.to_string()))),
    }
}

#[cfg(not(target_os = "macos"))]
fn maybe_format_apfs(_raw_path: &Path) -> StoreResult<(bool, Option<String>)> {
    Ok((false, Some(DEFERRED_FORMAT_NOTE.to_string())))
}

fn format_cmd_output(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let s = stderr.trim();
    let o = stdout.trim();
    if s.is_empty() {
        o.to_string()
    } else if o.is_empty() {
        s.to_string()
    } else {
        format!("{s} {o}")
    }
}

fn find_tool_with_fallbacks<'a>(
    names: &[&'a str],
    extra_dirs: &[&str],
) -> Option<(&'a str, PathBuf)> {
    for &name in names {
        if let Some(p) = find_tool(name) {
            return Some((name, p));
        }
    }
    #[cfg(target_os = "macos")]
    for &dir in extra_dirs {
        for &name in names {
            let candidate = Path::new(dir).join(name);
            if is_executable_file(&candidate) {
                return Some((name, candidate));
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = extra_dirs;
    None
}

fn find_tool(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{name}.exe"));
            if is_executable_file(&exe) {
                return Some(exe);
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn sanitize_filename_token(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        out.push_str("vm");
    }
    out.truncate(32);
    out
}

fn volume_disk_serial(vol_name: &str) -> String {
    let direct = format!("oskit-vol-{vol_name}");
    if direct.len() <= 20 {
        return direct;
    }
    // QEMU virtio-blk/nvme truncates serial strings at 20 bytes; hash long volume names
    // into a deterministic 20-byte ASCII identifier so guest serial lookup never mismatches.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in vol_name.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("oskit-v-{:012x}", h & 0xffff_ffff_ffff)
}

#[allow(clippy::too_many_arguments)]
fn build_volume_attachment(
    vol_name: &str,
    path: PathBuf,
    format: DiskFormat,
    backing_path: Option<PathBuf>,
    virtual_size_bytes: u64,
    num_queues: u32,
    cache_policy: DiskCachePolicy,
    readonly: bool,
    reflink_used: bool,
) -> DiskAttachment {
    let cache_config = DiskCacheConfig::for_target(is_block_device(&path), cache_policy);
    DiskAttachment {
        path,
        format,
        backing_path,
        virtual_size_bytes,
        iothread_id: VOLUME_IOTHREAD_ID.to_string(),
        num_queues,
        queue_size: DEFAULT_QUEUE_SIZE,
        aio: cache_config.aio,
        cache_policy,
        cache_config,
        readonly,
        serial: volume_disk_serial(vol_name),
        write_cache: !readonly,
        reflink_used,
    }
}

fn write_metadata(vol_dir: &Path, meta: &VolumeMetadata) -> StoreResult<()> {
    let target = vol_dir.join("meta.json");
    let tmp = vol_dir.join(format!(".meta.{}.tmp", Uuid::new_v4().simple()));
    let json = serde_json::to_vec_pretty(meta)?;
    fs::write(&tmp, json).map_err(|e| StoreError::io_path(&tmp, e))?;
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(StoreError::io_path(&target, e));
    }
    Ok(())
}

fn read_metadata(vol_dir: &Path, name: &str) -> StoreResult<VolumeMetadata> {
    let path = vol_dir.join("meta.json");
    if !path.is_file() {
        return Err(StoreError::VolumeNotFound {
            name: name.to_string(),
        });
    }
    let data = fs::read_to_string(&path).map_err(|e| StoreError::io_path(&path, e))?;
    let meta: VolumeMetadata = serde_json::from_str(&data)?;
    Ok(meta)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct OsFileLock {
    _file: File,
}

impl OsFileLock {
    #[cfg(unix)]
    fn try_lock_exclusive(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::io::AsRawFd;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if ret != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { _file: file })
    }

    #[cfg(unix)]
    fn try_lock_shared(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::io::AsRawFd;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
        if ret != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { _file: file })
    }

    #[cfg(unix)]
    fn lock_exclusive(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::io::AsRawFd;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        loop {
            let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if ret == 0 {
                return Ok(Self { _file: file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    #[cfg(unix)]
    fn lock_shared(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::io::AsRawFd;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        loop {
            let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) };
            if ret == 0 {
                return Ok(Self { _file: file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    #[cfg(windows)]
    fn lock_exclusive(path: &Path) -> std::io::Result<Self> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{LOCKFILE_EXCLUSIVE_LOCK, LockFileEx};
        use windows_sys::Win32::System::IO::OVERLAPPED;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            LockFileEx(
                file.as_raw_handle() as _,
                LOCKFILE_EXCLUSIVE_LOCK,
                0,
                1,
                0,
                &mut overlapped,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { _file: file })
    }

    #[cfg(windows)]
    fn lock_shared(path: &Path) -> std::io::Result<Self> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::LockFileEx;
        use windows_sys::Win32::System::IO::OVERLAPPED;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        let ok = unsafe { LockFileEx(file.as_raw_handle() as _, 0, 0, 1, 0, &mut overlapped) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { _file: file })
    }

    #[cfg(windows)]
    fn try_lock_exclusive(path: &Path) -> std::io::Result<Self> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
        };
        use windows_sys::Win32::System::IO::OVERLAPPED;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            LockFileEx(
                file.as_raw_handle() as _,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut overlapped,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { _file: file })
    }

    #[cfg(windows)]
    fn try_lock_shared(path: &Path) -> std::io::Result<Self> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{LOCKFILE_FAIL_IMMEDIATELY, LockFileEx};
        use windows_sys::Win32::System::IO::OVERLAPPED;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            LockFileEx(
                file.as_raw_handle() as _,
                LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut overlapped,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { _file: file })
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn ensure_immutable_generation_serializes_concurrent_writers() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/test-store")
            .join(format!("l2-gen0-race-{}", Uuid::new_v4().simple()));
        let mgr = VolumeManager::new(dir.join("volumes")).unwrap();
        mgr.create_volume(
            "race-vol",
            VolumeCreateOpts {
                size_bytes: Some(2 * 1024 * 1024),
                fs_type: VolumeFsType::Raw,
                driver_opts: BTreeMap::new(),
                labels: BTreeMap::new(),
            },
        )
        .unwrap();

        let vol_dir = dir.join("volumes/race-vol");
        let base_path = vol_dir.join("volume.raw");
        let barrier = Arc::new(Barrier::new(6));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let vd = vol_dir.clone();
            let bp = base_path.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let mut meta = read_metadata(&vd, "race-vol").unwrap();
                b.wait();
                ensure_immutable_generation(&vd, &mut meta, &bp).unwrap()
            }));
        }
        let expected = vol_dir.join("generations/gen-0.raw");
        for h in handles {
            assert_eq!(h.join().unwrap(), expected);
        }
        assert!(expected.is_file());
        let final_meta = read_metadata(&vol_dir, "race-vol").unwrap();
        assert_eq!(final_meta.baseline_file, "generations/gen-0.raw");

        // No leftover `.gen-0.*.tmp` files.
        let leftover_tmps = fs::read_dir(vol_dir.join("generations"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftover_tmps, 0);

        let _ = mgr.remove_volume("race-vol", true);
        let _ = fs::remove_dir_all(&dir);
    }
}
