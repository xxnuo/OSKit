//! Container cold/live fork (`POST /oskit/v1/containers/{id}/fork`) and pre-warmed
//! paused standby VM pools (`POST/GET /oskit/v1/standby`) for `OskitEngine`.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use oskit_client::{
    ContainerConfig, ContainerForkRequest, ContainerForkResponse, ForkedContainerInfo, HostConfig,
    StandbyPoolSpec, StandbyPoolStatus, WarmupRequest,
};
use oskit_net::{StreamServerHandle, VirtualNetwork, VmEndpointConfig, format_mac};
use oskit_proto::{MountSpec, NetConfig};
use oskit_store::{
    BindMountSpec, BindMountTransport, DiskFormat, HostFsServer, RootDiskManager, VolumeFsType,
    VolumeLease, VolumeMountMode, convert_qcow2_to_raw, detect_disk_format, inspect_qcow2_header,
};
use oskit_vmm::{
    AgentTransportKind, AttachedVolumeSpec, ColdDiskBus, ExecutionTier, HostBindMountAttachment,
    LiveForkSnapshot, NicModel, StandbyVm, TierPolicy, VmmError, read_process_start_token,
};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tokio::task::JoinSet;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::daemon::builder::parse_env_pairs;
use crate::daemon::engine::{
    ActiveContainerRuntime, OskitEngine, is_external_provider_platform, is_linux_family_os,
    mac_from_container_id, merge_env_lists, now_unix_millis, resolve_container_command,
};
use crate::daemon::http::{HttpError, HttpResp};
use crate::daemon::logs::ContainerIoHub;
use crate::daemon::statedb::{
    PersistedContainer, PersistedMountKind, PersistedNetworkEndpoint,
};
use crate::paths::{now_rfc3339, now_unix_secs};

const MAX_FORK_COUNT: u32 = 64;
const MAX_STANDBY_COUNT: u32 = 32;

/// Unique key identifying a homogeneous pre-warmed paused standby VM pool.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct StandbyPoolKey {
    pub image_id: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub mem_merge: bool,
}

/// Runtime state of a configured standby VM pool.
pub(crate) struct StandbyPoolEntry {
    pub image_label: String,
    pub target_count: u32,
    pub ready: VecDeque<StandbyVm>,
    pub in_flight: usize,
    pub hits: u64,
    pub total_activate_ms: u64,
    pub generation: u64,
}

impl StandbyPoolEntry {
    fn status(&self, key: &StandbyPoolKey) -> StandbyPoolStatus {
        let avg_activate_ms = self
            .total_activate_ms
            .checked_div(self.hits)
            .unwrap_or(0);
        StandbyPoolStatus {
            image: self.image_label.clone(),
            image_id: key.image_id.clone(),
            cpus: key.cpus,
            memory_mib: key.memory_mib,
            mem_merge: key.mem_merge,
            target_count: self.target_count,
            ready_count: self.ready.len() as u32,
            hits: self.hits,
            avg_activate_ms,
        }
    }
}

/// RAII cleanup guard for temporary live-fork snapshot directories.
struct ForkDirCleanup {
    dir: PathBuf,
    armed: bool,
}

impl ForkDirCleanup {
    fn new(dir: PathBuf) -> Self {
        Self { dir, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ForkDirCleanup {
    fn drop(&mut self) {
        if self.armed && self.dir.exists() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

impl OskitEngine {
    // -----------------------------------------------------------------------
    // Standby Pool Management (`POST/GET /oskit/v1/standby`)
    // -----------------------------------------------------------------------

    pub(crate) async fn handle_standby_set(
        self: &Arc<Self>,
        spec: StandbyPoolSpec,
    ) -> Result<HttpResp, HttpError> {
        let img_name = spec.image.trim();
        if img_name.is_empty() {
            return Err(HttpError::bad_request("standby `image` cannot be empty"));
        }
        if spec.count > MAX_STANDBY_COUNT {
            return Err(HttpError::bad_request(format!(
                "standby `count` ({}) exceeds maximum allowed ({MAX_STANDBY_COUNT})",
                spec.count
            )));
        }

        let record = self
            .image_db
            .inspect(img_name)
            .map_err(|_| HttpError::not_found(format!("No such image: {img_name}")))?;
        let image_label = record
            .tags
            .first()
            .cloned()
            .unwrap_or_else(|| record.id.clone());
        let cpus = spec.cpus.unwrap_or(record.config.defaults.cpus).max(1);
        let memory_mib = spec
            .memory_mib
            .unwrap_or(record.config.defaults.memory_mib)
            .max(64);
        let key = StandbyPoolKey {
            image_id: record.id.clone(),
            cpus,
            memory_mib,
            mem_merge: spec.mem_merge,
        };

        if spec.count == 0 {
            let mut to_kill: Vec<StandbyVm> = Vec::new();
            let mut last_hits = 0u64;
            let mut last_avg = 0u64;
            {
                let mut pools = self.standby_pools.lock().await;
                if let Some(mut removed) = pools.remove(&key) {
                    last_hits = removed.hits;
                    last_avg = removed
                        .total_activate_ms
                        .checked_div(removed.hits)
                        .unwrap_or(0);
                    to_kill.extend(removed.ready.drain(..));
                } else if spec.cpus.is_none() && spec.memory_mib.is_none() {
                    let matching_keys: Vec<StandbyPoolKey> = pools
                        .keys()
                        .filter(|k| k.image_id == record.id)
                        .cloned()
                        .collect();
                    for mk in matching_keys {
                        if let Some(mut removed) = pools.remove(&mk) {
                            last_hits += removed.hits;
                            to_kill.extend(removed.ready.drain(..));
                        }
                    }
                }
            }
            for mut vm in to_kill {
                let _ = vm.kill().await;
            }
            let status = StandbyPoolStatus {
                image: image_label,
                image_id: record.id,
                cpus,
                memory_mib,
                mem_merge: spec.mem_merge,
                target_count: 0,
                ready_count: 0,
                hits: last_hits,
                avg_activate_ms: last_avg,
            };
            return HttpResp::json(200, &status);
        }

        // Ensure a matching SharedRam snapshot exists before spawning paused standby VMs.
        let probe_spec = self.build_vm_spec_for_image(
            &format!("standby-probe-{}", &Uuid::new_v4().simple().to_string()[..8]),
            &record,
            cpus,
            memory_mib,
            None,
            true,
        )?;
        let snap_key = self
            .vm_mgr
            .snapshot_key_for(&probe_spec)
            .map_err(|e| HttpError::bad_request(e.to_string()))?;
        let has_snapshot = self
            .vm_mgr
            .snapshots()
            .inspect_snapshot(&snap_key)
            .ok()
            .flatten()
            .is_some();
        if !has_snapshot {
            self.warmup_image(WarmupRequest {
                image: record.id.clone(),
                cpus: Some(cpus),
                memory_mib: Some(memory_mib),
                force: false,
            })
            .await?;
        }

        let mut excess_vms: Vec<StandbyVm> = Vec::new();
        let status = {
            let mut pools = self.standby_pools.lock().await;
            let entry = pools.entry(key.clone()).or_insert_with(|| StandbyPoolEntry {
                image_label: image_label.clone(),
                target_count: spec.count,
                ready: VecDeque::new(),
                in_flight: 0,
                hits: 0,
                total_activate_ms: 0,
                generation: 1,
            });
            entry.image_label = image_label;
            let old_target = entry.target_count;
            entry.target_count = spec.count;
            if spec.count < old_target {
                entry.generation = entry.generation.wrapping_add(1);
            }
            // Drop any dead standby VMs first.
            let mut live_queue = VecDeque::with_capacity(entry.ready.len());
            while let Some(mut vm) = entry.ready.pop_front() {
                if vm.is_alive() {
                    live_queue.push_back(vm);
                } else {
                    excess_vms.push(vm);
                }
            }
            entry.ready = live_queue;
            while entry.ready.len() > spec.count as usize {
                if let Some(vm) = entry.ready.pop_back() {
                    excess_vms.push(vm);
                }
            }
            entry.status(&key)
        };

        for mut vm in excess_vms {
            let _ = vm.kill().await;
        }

        self.spawn_standby_refill(key);
        HttpResp::json(200, &status)
    }

    pub(crate) async fn handle_standby_list(self: &Arc<Self>) -> Result<HttpResp, HttpError> {
        let mut dead_vms: Vec<StandbyVm> = Vec::new();
        let mut refill_keys: Vec<StandbyPoolKey> = Vec::new();
        let mut out: Vec<StandbyPoolStatus> = Vec::new();

        {
            let mut pools = self.standby_pools.lock().await;
            for (key, entry) in pools.iter_mut() {
                let mut live = VecDeque::with_capacity(entry.ready.len());
                while let Some(mut vm) = entry.ready.pop_front() {
                    if vm.is_alive() {
                        live.push_back(vm);
                    } else {
                        dead_vms.push(vm);
                    }
                }
                entry.ready = live;
                if (entry.ready.len() + entry.in_flight) < entry.target_count as usize
                    && !self.is_shutting_down()
                {
                    refill_keys.push(key.clone());
                }
                out.push(entry.status(key));
            }
        }

        for mut vm in dead_vms {
            let _ = vm.kill().await;
        }
        for key in refill_keys {
            self.spawn_standby_refill(key);
        }

        out.sort_by(|a, b| {
            a.image
                .cmp(&b.image)
                .then_with(|| a.cpus.cmp(&b.cpus))
                .then_with(|| a.memory_mib.cmp(&b.memory_mib))
                .then_with(|| a.mem_merge.cmp(&b.mem_merge))
        });
        HttpResp::json(200, &out)
    }

    pub(crate) async fn try_pop_standby_vm(
        self: &Arc<Self>,
        key: &StandbyPoolKey,
    ) -> Option<StandbyVm> {
        let mut dead_vms: Vec<StandbyVm> = Vec::new();
        let popped = {
            let mut pools = self.standby_pools.lock().await;
            let entry = pools.get_mut(key)?;
            let mut found = None;
            while let Some(mut vm) = entry.ready.pop_front() {
                if vm.is_alive() {
                    found = Some(vm);
                    break;
                } else {
                    dead_vms.push(vm);
                }
            }
            found
        };

        for mut dead in dead_vms {
            let _ = dead.kill().await;
        }

        if popped.is_some() {
            self.spawn_standby_refill(key.clone());
        }
        popped
    }

    pub(crate) async fn record_standby_hit(&self, key: &StandbyPoolKey, activate_ms: u64) {
        let mut pools = self.standby_pools.lock().await;
        if let Some(entry) = pools.get_mut(key) {
            entry.hits += 1;
            entry.total_activate_ms = entry.total_activate_ms.saturating_add(activate_ms);
        }
    }

    pub(crate) fn spawn_standby_refill(self: &Arc<Self>, key: StandbyPoolKey) {
        if self.is_shutting_down() {
            return;
        }
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                if engine.is_shutting_down() {
                    break;
                }
                let gen_opt: Option<u64> = {
                    let mut pools = engine.standby_pools.lock().await;
                    match pools.get_mut(&key) {
                        Some(entry)
                            if (entry.ready.len() + entry.in_flight)
                                < entry.target_count as usize =>
                        {
                            entry.in_flight += 1;
                            Some(entry.generation)
                        }
                        _ => None,
                    }
                };
                let Some(expected_gen) = gen_opt else {
                    break;
                };

                let boot_res: Result<StandbyVm, String> = async {
                    let _permit = engine
                        .boot_semaphore
                        .acquire()
                        .await
                        .map_err(|_| "boot semaphore closed".to_string())?;
                    if engine.is_shutting_down() {
                        return Err("engine shutting down".to_string());
                    }
                    let record = engine
                        .image_db
                        .inspect(&key.image_id)
                        .map_err(|e| format!("image missing: {e}"))?;
                    let sb_id = format!("sb-{}", &Uuid::new_v4().simple().to_string()[..12]);
                    let mut vm_spec = engine
                        .build_vm_spec_for_image(
                            &sb_id,
                            &record,
                            key.cpus,
                            key.memory_mib,
                            None,
                            true,
                        )
                        .map_err(|e| e.message)?;
                    vm_spec.mem_merge = key.mem_merge;
                    let sb_dir = engine.paths.standby_dir().join(&sb_id);
                    engine
                        .vm_mgr
                        .boot_standby_paused(&vm_spec, &sb_dir)
                        .await
                        .map_err(|e| e.to_string())
                }
                .await;

                match boot_res {
                    Ok(mut sb_vm) => {
                        let keep = {
                            let mut pools = engine.standby_pools.lock().await;
                            if let Some(entry) = pools.get_mut(&key) {
                                entry.in_flight = entry.in_flight.saturating_sub(1);
                                if !engine.is_shutting_down()
                                    && entry.generation == expected_gen
                                    && entry.ready.len() < entry.target_count as usize
                                    && sb_vm.is_alive()
                                {
                                    entry.ready.push_back(sb_vm);
                                    None
                                } else {
                                    Some(sb_vm)
                                }
                            } else {
                                Some(sb_vm)
                            }
                        };
                        if let Some(mut discard) = keep {
                            let _ = discard.kill().await;
                            break;
                        }
                        debug!(
                            image_id = %key.image_id,
                            cpus = key.cpus,
                            memory_mib = key.memory_mib,
                            "standby paused VM ready"
                        );
                    }
                    Err(err) => {
                        {
                            let mut pools = engine.standby_pools.lock().await;
                            if let Some(entry) = pools.get_mut(&key) {
                                entry.in_flight = entry.in_flight.saturating_sub(1);
                            }
                        }
                        if !engine.is_shutting_down() {
                            warn!(
                                image_id = %key.image_id,
                                error = %err,
                                "standby VM pre-warm failed"
                            );
                        }
                        break;
                    }
                }
            }
        });
    }

    pub(crate) async fn shutdown_standby_pools(&self) {
        let mut all_vms: Vec<StandbyVm> = Vec::new();
        {
            let mut pools = self.standby_pools.lock().await;
            for (_, mut entry) in pools.drain() {
                all_vms.extend(entry.ready.drain(..));
            }
        }
        for mut vm in all_vms {
            let _ = vm.kill().await;
        }
        if let Ok(entries) = fs::read_dir(self.paths.standby_dir()) {
            for ent in entries.flatten() {
                let _ = fs::remove_dir_all(ent.path());
            }
        }
    }

    // -----------------------------------------------------------------------
    // Container Cold & Live Fork (`POST /oskit/v1/containers/{id}/fork`)
    // -----------------------------------------------------------------------

    pub(crate) async fn handle_container_fork(
        self: &Arc<Self>,
        source_id_or_name: &str,
        req: ContainerForkRequest,
    ) -> Result<HttpResp, HttpError> {
        let count = req.count.unwrap_or(1);
        if count == 0 || count > MAX_FORK_COUNT {
            return Err(HttpError::bad_request(format!(
                "fork `count` must be between 1 and {MAX_FORK_COUNT} (got {count})"
            )));
        }

        let src = self
            .state_db
            .find_container(source_id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| {
                HttpError::not_found(format!("No such container: {source_id_or_name}"))
            })?;

        if is_external_provider_platform(&src.platform) {
            return Err(HttpError::bad_request(format!(
                "container '{}' runs via an external provider ({}) which does not support QEMU VM fork",
                src.name, src.platform
            )));
        }

        if req.live {
            self.fork_container_live(src, req, count).await
        } else {
            self.fork_container_cold(src, req, count).await
        }
    }

    fn plan_child_names(
        &self,
        src_name: &str,
        requested_name: Option<&str>,
        count: u32,
        child_ids: &[String],
    ) -> Result<Vec<String>, HttpError> {
        let mut names = Vec::with_capacity(count as usize);
        if let Some(raw) = requested_name.map(str::trim).filter(|s| !s.is_empty()) {
            let base = raw.trim_start_matches('/');
            if base.is_empty() {
                return Err(HttpError::bad_request("invalid empty fork `name`"));
            }
            if count == 1 {
                if self
                    .state_db
                    .container_name_exists(base)
                    .map_err(|e| HttpError::internal(e.to_string()))?
                {
                    return Err(HttpError::conflict(format!(
                        "Conflict. The container name \"/{base}\" is already in use."
                    )));
                }
                names.push(base.to_string());
            } else {
                for idx in 1..=count {
                    let cand = format!("{base}-{idx}");
                    if self
                        .state_db
                        .container_name_exists(&cand)
                        .map_err(|e| HttpError::internal(e.to_string()))?
                    {
                        return Err(HttpError::conflict(format!(
                            "Conflict. The container name \"/{cand}\" is already in use."
                        )));
                    }
                    names.push(cand);
                }
            }
        } else {
            // Try clean `{src_name}-fork-1..=N`; if any collides, disambiguate with short ID.
            let mut all_free = true;
            for idx in 1..=count {
                let cand = format!("{src_name}-fork-{idx}");
                if self
                    .state_db
                    .container_name_exists(&cand)
                    .map_err(|e| HttpError::internal(e.to_string()))?
                {
                    all_free = false;
                    break;
                }
            }
            if all_free {
                for idx in 1..=count {
                    names.push(format!("{src_name}-fork-{idx}"));
                }
            } else {
                let batch = &child_ids[0][..6];
                for idx in 1..=count {
                    names.push(format!("{src_name}-fork-{batch}-{idx}"));
                }
            }
        }
        Ok(names)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_forked_container_record(
        &self,
        src: &PersistedContainer,
        image_rec: &oskit_image::ImageRecord,
        child_id: String,
        child_name: String,
        req: &ContainerForkRequest,
        initial_status: &str,
        live_fork: bool,
    ) -> Result<(PersistedContainer, Arc<ContainerIoHub>), HttpError> {
        let mut labels = src.config.labels.clone().unwrap_or_default();
        if let Some(mm) = req.mem_merge {
            labels.insert("io.oskit.mem_merge".to_string(), mm.to_string());
        }
        if live_fork {
            labels.insert("io.oskit.forkable".to_string(), "true".to_string());
        }
        labels.insert("io.oskit.fork_parent".to_string(), src.id.clone());

        let merged_env = merge_env_lists(
            src.config.env.as_deref().unwrap_or(&[]),
            (!req.env.is_empty()).then_some(req.env.as_slice()),
        );

        let (effective_cmd, path, args, command_display) = if let Some(ref new_cmd) = req.cmd {
            resolve_container_command(
                src.config.entrypoint.as_deref(),
                Some(new_cmd.as_slice()),
                &image_rec.config.runtime.entrypoint,
                &image_rec.config.runtime.cmd,
            )
        } else {
            (
                src.config.cmd.clone().unwrap_or_default(),
                src.path.clone(),
                src.args.clone(),
                src.command_display.clone(),
            )
        };

        let child_hostname = child_id[..12].to_string();
        let tty = src.config.tty.unwrap_or(false);
        let config = ContainerConfig {
            hostname: Some(child_hostname),
            env: Some(merged_env),
            cmd: if effective_cmd.is_empty() {
                None
            } else {
                Some(effective_cmd)
            },
            labels: Some(labels),
            ..src.config.clone()
        };

        // Clear host port bindings on forked clones so multiple children do not collide on host ports.
        let mut host_config: HostConfig = src.host_config.clone();
        host_config.port_bindings = None;

        // Preserve network membership (same virtual networks), clearing custom DNS aliases so
        // children do not hijack the source container's service aliases.
        let mut networks = HashMap::new();
        for (net_k, ep) in &src.networks {
            networks.insert(
                net_k.clone(),
                PersistedNetworkEndpoint {
                    network_id: ep.network_id.clone(),
                    network_name: ep.network_name.clone(),
                    endpoint_id: String::new(),
                    ip_address: String::new(),
                    ip_prefix_len: 0,
                    gateway: String::new(),
                    mac_address: String::new(),
                    aliases: Vec::new(),
                },
            );
        }

        let container_dir = self.paths.container_dir(&child_id);
        let io_hub = Arc::new(
            ContainerIoHub::new(&container_dir, tty, None)
                .map_err(|e| HttpError::internal(format!("failed creating child logs: {e}")))?,
        );
        let log_path = io_hub.console_log_path().to_path_buf();

        let record = PersistedContainer {
            id: child_id,
            name: child_name,
            image: src.image.clone(),
            image_id: src.image_id.clone(),
            platform: src.platform.clone(),
            command_display,
            path,
            args,
            created_unix: now_unix_secs(),
            created_rfc3339: now_rfc3339(),
            started_at: "0001-01-01T00:00:00Z".to_string(),
            finished_at: "0001-01-01T00:00:00Z".to_string(),
            status: initial_status.to_string(),
            exit_code: 0,
            error: String::new(),
            restart_count: 0,
            pid: None,
            process_start_token: None,
            boot_kind: None,
            vnc_endpoint: None,
            cpus: src.cpus,
            memory_mib: src.memory_mib,
            root_disk_size_bytes: src.root_disk_size_bytes,
            ephemeral: src.ephemeral,
            auto_remove: false,
            config,
            host_config,
            mounts: src.mounts.clone(),
            networks,
            active_ports: HashMap::new(),
            log_path,
            health: None,
        };
        Ok((record, io_hub))
    }

    async fn fork_container_cold(
        self: &Arc<Self>,
        src: PersistedContainer,
        req: ContainerForkRequest,
        count: u32,
    ) -> Result<HttpResp, HttpError> {
        let t_total = Instant::now();

        let op_lock = self.container_lock(&src.id);
        let _op_guard = op_lock.lock().await;

        let src = self
            .state_db
            .find_container(&src.id)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {}", src.id)))?;

        let is_live_state = matches!(src.status.as_str(), "running" | "starting" | "paused")
            || self
                .running
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&src.id);
        if is_live_state {
            return Err(HttpError::conflict(format!(
                "Container '{}' is currently {}; pass `live: true` (`--live`) for live fork or stop the container first",
                src.name, src.status
            )));
        }

        let image_rec = self
            .image_db
            .inspect(&src.image_id)
            .or_else(|_| self.image_db.inspect(&src.image))
            .map_err(|_| HttpError::not_found(format!("No such image: {}", src.image)))?;

        // Inspect whether the source container already has a materialized instance disk.
        let src_inst_dir = self.vm_mgr.instances_dir().join(&src.id);
        let src_disk_opt: Option<(PathBuf, DiskFormat)> = {
            let raw_p = src_inst_dir.join("instance.raw");
            let qcow2_p = src_inst_dir.join("instance.qcow2");
            if raw_p.is_file() {
                Some((raw_p, DiskFormat::Raw))
            } else if qcow2_p.is_file() {
                Some((qcow2_p, DiskFormat::Qcow2))
            } else {
                None
            }
        };

        let child_ids: Vec<String> = (0..count).map(|_| self.alloc_hex64_id()).collect();

        // Reserve names and persist created child records atomically under `container_create_lock`.
        let created_children: Vec<PersistedContainer> = {
            let _create_guard = self
                .container_create_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let child_names =
                self.plan_child_names(&src.name, req.name.as_deref(), count, &child_ids)?;
            let mut records = Vec::with_capacity(count as usize);
            let mut hubs = Vec::with_capacity(count as usize);
            for (cid, cname) in child_ids.iter().zip(child_names) {
                let (rec, hub) = self.build_forked_container_record(
                    &src,
                    &image_rec,
                    cid.clone(),
                    cname,
                    &req,
                    "created",
                    false,
                )?;
                records.push(rec);
                hubs.push((cid.clone(), hub));
            }
            for rec in &records {
                self.state_db
                    .put_container(rec)
                    .map_err(|e| HttpError::internal(e.to_string()))?;
            }
            let mut io_map = self.io_hubs.write().unwrap_or_else(|e| e.into_inner());
            for (cid, hub) in hubs {
                io_map.insert(cid, hub);
            }
            records
        };

        // Clone the source instance disk independently for each child when present.
        if let Some((src_disk_path, src_fmt)) = src_disk_opt {
            // If `src_disk_path` is a qcow2 whose backing points inside `src_inst_dir` (e.g. a
            // previous `fork-seed.qcow2`), flatten it into a temporary raw first so deleting the
            // source container can never invalidate any forked child!
            let mut temp_flat_raw: Option<PathBuf> = None;
            let (clone_src_path, clone_src_fmt) = if src_fmt == DiskFormat::Qcow2
                && inspect_qcow2_header(&src_disk_path)
                    .ok()
                    .and_then(|h| h.backing_file)
                    .is_some_and(|bf| bf.starts_with(&src_inst_dir))
            {
                let flat = self
                    .paths
                    .forks_dir()
                    .join(format!("cold-flat-{}.raw", Uuid::new_v4().simple()));
                if let Some(parent) = flat.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let src_for_flat = src_disk_path.clone();
                let dst_for_flat = flat.clone();
                tokio::task::spawn_blocking(move || convert_qcow2_to_raw(&src_for_flat, &dst_for_flat))
                    .await
                    .map_err(|e| HttpError::internal(format!("cold fork flatten join error: {e}")))?
                    .map_err(|e| HttpError::internal(format!("cold fork flatten failed: {e}")))?;
                temp_flat_raw = Some(flat.clone());
                (flat, DiskFormat::Raw)
            } else {
                (src_disk_path, src_fmt)
            };

            let mut clone_err: Option<HttpError> = None;
            for child in &created_children {
                let dst_dir = self.vm_mgr.instances_dir().join(&child.id);
                let src_p = clone_src_path.clone();
                let target_sz = child.root_disk_size_bytes;
                let cpus = child.cpus;
                let ephemeral = child.ephemeral;
                let res = tokio::task::spawn_blocking(move || {
                    RootDiskManager::clone_instance_disk(
                        &src_p,
                        clone_src_fmt,
                        &dst_dir,
                        target_sz,
                        cpus,
                        ephemeral,
                    )
                })
                .await
                .map_err(|e| HttpError::internal(format!("cold fork disk clone join error: {e}")))
                .and_then(|r| {
                    r.map_err(|e| HttpError::internal(format!("cold fork disk clone failed: {e}")))
                });
                if let Err(err) = res {
                    clone_err = Some(err);
                    break;
                }
            }

            if let Some(flat) = temp_flat_raw {
                let _ = fs::remove_file(flat);
            }

            if let Some(err) = clone_err {
                for child in &created_children {
                    let _ = self.remove_container_by_id(&child.id, true, false).await;
                }
                return Err(err);
            }
        }

        for child in &created_children {
            let mut attrs = child.config.labels.clone().unwrap_or_default();
            attrs.insert("image".to_string(), child.image.clone());
            attrs.insert("name".to_string(), child.name.clone());
            self.emit_event("container", "create", &child.id, attrs);
        }

        drop(_op_guard);

        let mut infos = Vec::with_capacity(created_children.len());
        if req.start {
            let mut join_set = JoinSet::new();
            for (idx, child) in created_children.iter().enumerate() {
                let eng = Arc::clone(self);
                let cid = child.id.clone();
                let cname = child.name.clone();
                join_set.spawn(async move {
                    let t0 = Instant::now();
                    let res = eng.start_container_by_id(&cid).await;
                    let boot_ms = t0.elapsed().as_millis() as u64;
                    (idx, cid, cname, boot_ms, res)
                });
            }
            let mut indexed: Vec<(usize, ForkedContainerInfo)> =
                Vec::with_capacity(created_children.len());
            let mut first_err: Option<HttpError> = None;
            while let Some(joined) = join_set.join_next().await {
                match joined {
                    Ok((idx, cid, cname, boot_ms, Ok(()))) => {
                        indexed.push((
                            idx,
                            ForkedContainerInfo {
                                id: cid,
                                name: cname,
                                status: "running".to_string(),
                                boot_ms: Some(boot_ms),
                            },
                        ));
                    }
                    Ok((_, _, _, _, Err(e))) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(HttpError::internal(format!(
                                "cold fork start task failed: {e}"
                            )));
                        }
                    }
                }
            }
            if let Some(err) = first_err {
                for child in &created_children {
                    let _ = self.remove_container_by_id(&child.id, true, false).await;
                }
                return Err(err);
            }
            indexed.sort_by_key(|(idx, _)| *idx);
            infos = indexed.into_iter().map(|(_, info)| info).collect();
        } else {
            for child in created_children {
                infos.push(ForkedContainerInfo {
                    id: child.id,
                    name: child.name,
                    status: "created".to_string(),
                    boot_ms: None,
                });
            }
        }

        let resp = ContainerForkResponse {
            source_id: src.id,
            live: false,
            capture_ms: None,
            total_ms: t_total.elapsed().as_millis() as u64,
            containers: infos,
        };
        HttpResp::json(201, &resp)
    }

    async fn fork_container_live(
        self: &Arc<Self>,
        src: PersistedContainer,
        req: ContainerForkRequest,
        count: u32,
    ) -> Result<HttpResp, HttpError> {
        let t_total = Instant::now();

        let src_rt = {
            let guard = self.running.read().unwrap_or_else(|e| e.into_inner());
            guard.get(&src.id).cloned()
        }
        .ok_or_else(|| {
            HttpError::conflict(format!(
                "Container '{}' is not running (status: {}); live fork requires a running container",
                src.name, src.status
            ))
        })?;

        if src.status != "running" {
            return Err(HttpError::conflict(format!(
                "Container '{}' status is '{}'; live fork requires a running container",
                src.name, src.status
            )));
        }

        let image_rec = self
            .image_db
            .inspect(&src.image_id)
            .or_else(|_| self.image_db.inspect(&src.image))
            .map_err(|_| HttpError::not_found(format!("No such image: {}", src.image)))?;

        // 1. Reserve child names & persist initial records before capturing snapshot so name
        //    conflicts fail fast without touching the source VM.
        let child_ids: Vec<String> = (0..count).map(|_| self.alloc_hex64_id()).collect();
        let created_children: Vec<(PersistedContainer, Arc<ContainerIoHub>)> = {
            let _create_guard = self
                .container_create_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let child_names =
                self.plan_child_names(&src.name, req.name.as_deref(), count, &child_ids)?;
            let mut pairs = Vec::with_capacity(count as usize);
            for (cid, cname) in child_ids.iter().zip(child_names) {
                let (rec, hub) = self.build_forked_container_record(
                    &src,
                    &image_rec,
                    cid.clone(),
                    cname,
                    &req,
                    "starting",
                    true,
                )?;
                self.state_db
                    .put_container(&rec)
                    .map_err(|e| HttpError::internal(e.to_string()))?;
                pairs.push((rec, hub));
            }
            let mut io_map = self.io_hubs.write().unwrap_or_else(|e| e.into_inner());
            for (rec, hub) in &pairs {
                io_map.insert(rec.id.clone(), Arc::clone(hub));
            }
            pairs
        };

        // 2. Capture consistent live fork snapshot from the running source VM.
        let fork_id = format!("fork-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let fork_dir = self.paths.forks_dir().join(&fork_id);
        let mut fork_dir_guard = ForkDirCleanup::new(fork_dir.clone());

        let t_cap = Instant::now();
        let snapshot_res = {
            let mut vm = src_rt.vm.lock().await;
            self.vm_mgr
                .capture_live_fork_snapshot(&mut vm, &fork_dir)
                .await
        };
        let snapshot = match snapshot_res {
            Ok(snap) => Arc::new(snap),
            Err(err) => {
                for (child, _) in &created_children {
                    let _ = self.remove_container_by_id(&child.id, true, false).await;
                }
                return Err(match err {
                    VmmError::InvalidConfig(msg) => HttpError::conflict(msg),
                    other => HttpError::internal(format!("live fork snapshot capture failed: {other}")),
                });
            }
        };
        let capture_ms = t_cap.elapsed().as_millis() as u64;

        // 3. Concurrently boot 1..N independent child VMs from `LiveForkSnapshot`, throttled by
        //    `self.boot_semaphore`.
        let mut join_set = JoinSet::new();
        let override_cmd = req.cmd.clone();
        for (idx, (child, io_hub)) in created_children.iter().cloned().enumerate() {
            let eng = Arc::clone(self);
            let snap = Arc::clone(&snapshot);
            let img = image_rec.clone();
            let cmd_opt = override_cmd.clone();
            join_set.spawn(async move {
                let t0 = Instant::now();
                let res = eng
                    .boot_live_fork_child(child, io_hub, img, snap, cmd_opt)
                    .await;
                let boot_ms = t0.elapsed().as_millis() as u64;
                (idx, boot_ms, res)
            });
        }

        let mut indexed: Vec<(usize, ForkedContainerInfo, bool)> =
            Vec::with_capacity(created_children.len());
        let mut first_err: Option<HttpError> = None;

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((idx, boot_ms, Ok((cid, cname, backing_uses_fork_dir)))) => {
                    indexed.push((
                        idx,
                        ForkedContainerInfo {
                            id: cid,
                            name: cname,
                            status: "running".to_string(),
                            boot_ms: Some(boot_ms),
                        },
                        backing_uses_fork_dir,
                    ));
                }
                Ok((_, _, Err(e))) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(HttpError::internal(format!(
                            "live fork child task panicked: {e}"
                        )));
                    }
                }
            }
        }

        if let Some(err) = first_err {
            for (child, _) in &created_children {
                let _ = self.remove_container_by_id(&child.id, true, false).await;
            }
            return Err(err);
        }

        // Remove temporary `fork_dir` once all children have loaded `vmstate.bin` and cloned disks.
        // If any child's qcow2 backing unexpectedly still references `fork_dir` (non-reflink Raw edge
        // case), delete `vmstate.bin` + metadata and keep only the backing disk file.
        let any_backing_in_fork_dir = indexed.iter().any(|(_, _, uses)| *uses);
        if any_backing_in_fork_dir {
            fork_dir_guard.disarm();
            let _ = fs::remove_file(snapshot.vmstate_path());
            let _ = fs::remove_file(snapshot.uefi_vars_path());
            let _ = fs::remove_file(snapshot.meta_path());
        } else {
            drop(fork_dir_guard);
        }

        indexed.sort_by_key(|(idx, _, _)| *idx);
        let containers: Vec<ForkedContainerInfo> =
            indexed.into_iter().map(|(_, info, _)| info).collect();

        let resp = ContainerForkResponse {
            source_id: src.id,
            live: true,
            capture_ms: Some(capture_ms),
            total_ms: t_total.elapsed().as_millis() as u64,
            containers,
        };
        HttpResp::json(201, &resp)
    }

    async fn boot_live_fork_child(
        self: &Arc<Self>,
        mut child: PersistedContainer,
        io_hub: Arc<ContainerIoHub>,
        image_rec: oskit_image::ImageRecord,
        snapshot: Arc<LiveForkSnapshot>,
        override_cmd: Option<Vec<String>>,
    ) -> Result<(String, String, bool), HttpError> {
        let mut child_spec = self.build_vm_spec_for_image(
            &child.id,
            &image_rec,
            child.cpus,
            child.memory_mib,
            child.root_disk_size_bytes,
            child.ephemeral,
        )?;
        child_spec.hostname = child.config.hostname.clone();
        child_spec.env = parse_env_pairs(child.config.env.as_deref().unwrap_or(&[]));
        child_spec.forkable = true;
        if let Some(labels) = child.config.labels.as_ref() {
            if let Some(bus) = labels.get("io.oskit.disk_bus") {
                child_spec.cold_disk_bus = ColdDiskBus::parse(bus);
            }
            if let Some(nic) = labels.get("io.oskit.nic") {
                child_spec.nic_model = NicModel::parse(nic);
            }
            if let Some(tr) = labels.get("io.oskit.agent_transport") {
                child_spec.agent_transport = AgentTransportKind::parse(tr);
            }
            if let Some(raw_tier) = labels
                .get("io.oskit.tier")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                child_spec.tier_policy = TierPolicy::from_str(raw_tier)
                    .map_err(|e| HttpError::bad_request(e.to_string()))?;
            }
            if labels
                .get("io.oskit.mem_merge")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
            {
                child_spec.mem_merge = true;
            }
        }

        let target_is_linux = is_linux_family_os(&image_rec.config.os);
        let mut volume_leases: Vec<VolumeLease> = Vec::new();
        let mut attached_vols: Vec<AttachedVolumeSpec> = Vec::new();
        let mut bind_mounts: Vec<HostBindMountAttachment> = Vec::new();

        for pm in &child.mounts {
            match &pm.kind {
                PersistedMountKind::NamedVolume {
                    volume_name, mode, ..
                } => {
                    let mount_mode = match mode.as_str() {
                        "ro" => VolumeMountMode::ReadOnly,
                        "cow" => VolumeMountMode::SharedCow,
                        "cow-ro" | "cow_ro" => VolumeMountMode::SharedCowTransient,
                        _ => VolumeMountMode::ExclusiveRw,
                    };
                    let lease = match self.volume_mgr.acquire_mount_with_opts(
                        volume_name,
                        &child.id,
                        mount_mode,
                        child.cpus,
                        child.ephemeral,
                    ) {
                        Ok(l) => l,
                        Err(e) => {
                            self.finalize_volume_leases(volume_leases, false);
                            return Err(HttpError::conflict(format!(
                                "cannot attach volume `{volume_name}` to forked child: {e}"
                            )));
                        }
                    };
                    let vol_info = self.volume_mgr.inspect_volume(volume_name).ok();
                    let guest_os_lc = image_rec.config.os.to_ascii_lowercase();
                    let fs_type_str = match vol_info.as_ref().map(|v| v.metadata.fs_type) {
                        Some(VolumeFsType::Ext4 | VolumeFsType::Ext4FastCache) | None => {
                            if guest_os_lc == "windows" {
                                Some("ntfs".to_string())
                            } else if guest_os_lc == "darwin" || guest_os_lc == "macos" {
                                Some("apfs".to_string())
                            } else {
                                Some("ext4".to_string())
                            }
                        }
                        Some(VolumeFsType::Ntfs) => Some("ntfs".to_string()),
                        Some(VolumeFsType::Apfs) => Some("apfs".to_string()),
                        Some(VolumeFsType::Raw) => None,
                    };
                    let mspec = MountSpec {
                        device: None,
                        label: None,
                        serial: None, // snapshot restore assigns `oskit-slot-01..N`
                        target: pm.destination.clone(),
                        fs_type: fs_type_str,
                        options: Vec::new(),
                        read_only: pm.read_only,
                    };
                    attached_vols.push(AttachedVolumeSpec {
                        attachment: lease.attachment.clone(),
                        mount: Some(mspec),
                    });
                    volume_leases.push(lease);
                }
                PersistedMountKind::BindMount { host_path } => {
                    let vol_id = bind_mounts.len() as u32;
                    let server = match HostFsServer::new(host_path, pm.read_only) {
                        Ok(s) => Arc::new(s),
                        Err(e) => {
                            self.finalize_volume_leases(volume_leases, false);
                            return Err(HttpError::bad_request(e.to_string()));
                        }
                    };
                    let mut spec = BindMountSpec::new(
                        host_path.clone(),
                        pm.destination.clone(),
                        pm.read_only,
                        target_is_linux,
                    );
                    // Live fork uses PreattachedSlots topology; keep `oskit-fs` transport.
                    spec.transport = BindMountTransport::OskitFs;
                    bind_mounts.push(HostBindMountAttachment {
                        vol_id,
                        spec,
                        server,
                        vhost_socket: None,
                        dax_window_bytes: 0,
                    });
                }
            }
        }
        child_spec.volumes = attached_vols;
        child_spec.bind_mounts = bind_mounts;

        // Attach child to independent network endpoint(s) so it receives a fresh IP and MAC.
        let mut attached_networks: Vec<Arc<VirtualNetwork>> = Vec::new();
        let mut stream_handles: Vec<StreamServerHandle> = Vec::new();
        let mut updated_net_endpoints: HashMap<String, PersistedNetworkEndpoint> = HashMap::new();
        let mut primary_net_cfg: Option<NetConfig> = None;
        let mut primary_net_backend = None;

        let inst_dir = self.vm_mgr.instances_dir().join(&child.id);
        let _ = fs::create_dir_all(&inst_dir);

        let net_names: Vec<String> = child.networks.keys().cloned().collect();
        for (idx, net_key) in net_names.into_iter().enumerate() {
            let Some(vnet) = self.net_mgr.get_network(&net_key) else {
                continue;
            };
            let mac = mac_from_container_id(&child.id, idx as u8);
            let short_id = child.id[..12].to_string();
            let vm_att = match vnet.attach_vm(VmEndpointConfig {
                vm_id: child.id.clone(),
                name: child.name.clone(),
                mac,
                ip: None,
                aliases: vec![short_id.clone()],
            }) {
                Ok(a) => a,
                Err(e) => {
                    for h in stream_handles.drain(..) {
                        h.shutdown().await;
                    }
                    for net in &attached_networks {
                        net.detach_vm(&child.id).await;
                    }
                    self.finalize_volume_leases(volume_leases, false);
                    return Err(HttpError::conflict(e.to_string()));
                }
            };
            let ip = vm_att.ip();
            let prefix_len = vm_att.subnet().prefix_len() as i64;
            let gw = vm_att.gateway_ip();

            if idx == 0 {
                primary_net_cfg = Some(NetConfig {
                    iface: target_is_linux.then(|| "eth0".to_string()),
                    mac: Some(format_mac(mac)),
                    ip_cidr: Some(format!("{ip}/{prefix_len}")),
                    gateway: Some(gw.to_string()),
                    dns: vec![gw.to_string()],
                    mtu: Some(vm_att.mtu() as u32),
                });

                #[cfg(unix)]
                {
                    let direct_sock = inst_dir.join("net0.sock");
                    let sock = if direct_sock.as_os_str().len() < 95 {
                        direct_sock
                    } else {
                        self.paths.run_dir().join(format!(
                            "{}-n0.s",
                            &child.id[..child.id.len().min(12)]
                        ))
                    };
                    if sock.as_os_str().len() < 95
                        && let Ok((backend, handle)) = vm_att.serve_unix_stream(&sock)
                    {
                        stream_handles.push(handle);
                        primary_net_backend = Some(backend);
                    }
                }
                if primary_net_backend.is_none()
                    && let Ok((backend, handle)) = vm_att.serve_tcp_stream(0).await
                {
                    stream_handles.push(handle);
                    primary_net_backend = Some(backend);
                }
            }

            updated_net_endpoints.insert(
                vnet.name().to_string(),
                PersistedNetworkEndpoint {
                    network_id: vnet.id().to_string(),
                    network_name: vnet.name().to_string(),
                    endpoint_id: format!("ep-{}-{idx}", &child.id[..16]),
                    ip_address: ip.to_string(),
                    ip_prefix_len: prefix_len,
                    gateway: gw.to_string(),
                    mac_address: format_mac(mac),
                    aliases: vec![short_id],
                },
            );
            attached_networks.push(vnet);
        }
        child_spec.guest_net_config = primary_net_cfg;

        let running_vm = {
            let _permit = self
                .boot_semaphore
                .acquire()
                .await
                .map_err(|_| HttpError::internal("boot semaphore closed"))?;
            match self
                .vm_mgr
                .boot_from_fork_snapshot(&snapshot, &child_spec, &inst_dir, primary_net_backend)
                .await
            {
                Ok(vm) => vm,
                Err(e) => {
                    for h in stream_handles.drain(..) {
                        h.shutdown().await;
                    }
                    for net in &attached_networks {
                        net.detach_vm(&child.id).await;
                    }
                    self.finalize_volume_leases(volume_leases, false);
                    return Err(HttpError::internal(format!(
                        "live fork child VM boot failed: {e}"
                    )));
                }
            }
        };

        let backing_uses_fork_dir = running_vm
            .root_disk()
            .and_then(|d| d.backing_path.as_ref())
            .is_some_and(|p| p.starts_with(&snapshot.dir));

        let pid = running_vm.pid();
        let start_token = pid.and_then(read_process_start_token);
        let execution_tier: ExecutionTier = running_vm.accel_plan().execution_tier();
        let agent = running_vm.agent().cloned();

        child.status = "running".to_string();
        child.started_at = now_rfc3339();
        child.finished_at = "0001-01-01T00:00:00Z".to_string();
        child.exit_code = 0;
        child.error.clear();
        child.pid = pid;
        child.process_start_token = start_token;
        child.boot_kind = Some("live_fork".to_string());
        child.networks = updated_net_endpoints;
        self.state_db
            .put_container(&child)
            .map_err(|e| HttpError::internal(e.to_string()))?;

        let now_ms = now_unix_millis();
        let (health_stop, _) = watch::channel(false);
        let (finalized_done, _) = watch::channel(false);
        let runtime = Arc::new(ActiveContainerRuntime {
            vm: Arc::new(AsyncMutex::new(running_vm)),
            agent: agent.clone(),
            volume_leases: Mutex::new(volume_leases),
            stream_handles: AsyncMutex::new(stream_handles),
            tap_handles: Mutex::new(Vec::new()),
            attached_networks: Mutex::new(attached_networks),
            stop_requested: Notify::new(),
            stopped_by_user: AtomicBool::new(false),
            killed_by_user: AtomicBool::new(false),
            finalized: AtomicBool::new(false),
            finalized_done,
            started_instant: Instant::now(),
            main_signal_tx: Mutex::new(None),
            main_exit_notify: Notify::new(),
            main_exit_code: Mutex::new(None),
            health_stop,
            last_active_unix_ms: AtomicU64::new(now_ms),
            last_cold_advised_ms: AtomicU64::new(0),
            active_streams: AtomicUsize::new(0),
            cold_advise_count: AtomicU64::new(0),
            cold_advised_bytes: AtomicU64::new(0),
            execution_tier,
        });
        self.running
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(child.id.clone(), Arc::clone(&runtime));

        let mut attrs = child.config.labels.clone().unwrap_or_default();
        attrs.insert("image".to_string(), child.image.clone());
        attrs.insert("name".to_string(), child.name.clone());
        self.emit_event("container", "create", &child.id, attrs.clone());
        self.emit_event("container", "start", &child.id, attrs);

        let cid = child.id.clone();
        let cname = child.name.clone();
        self.spawn_container_supervisor(child, runtime, io_hub, agent, override_cmd)
            .await?;

        Ok((cid, cname, backing_uses_fork_dir))
    }
}

/// Safely stages an existing instance root disk (`instance.raw` / `instance.qcow2`) inside
/// `inst_dir` into a seed file so `VmManager::boot_cold` preserves all prior writes (such as
/// cold-forked root disks or stopped containers restarted later) instead of overwriting them
/// from the base image.
pub(crate) struct StagedExistingDisk {
    pub seed_path: PathBuf,
    pub original_path: PathBuf,
    pub remove_seed_if_raw: bool,
    pub flattened_temp: bool,
}

impl StagedExistingDisk {
    pub fn prepare(inst_dir: &Path) -> Result<Option<Self>, HttpError> {
        let raw_p = inst_dir.join("instance.raw");
        let qcow2_p = inst_dir.join("instance.qcow2");
        let existing = if raw_p.is_file() {
            raw_p
        } else if qcow2_p.is_file() {
            qcow2_p
        } else {
            return Ok(None);
        };

        let fmt = detect_disk_format(&existing)
            .map_err(|e| HttpError::internal(format!("failed inspecting existing disk: {e}")))?;
        match fmt {
            DiskFormat::Raw => {
                let seed = inst_dir.join("fork-seed.raw");
                let _ = fs::remove_file(&seed);
                fs::rename(&existing, &seed).map_err(|e| {
                    HttpError::internal(format!("failed staging existing instance.raw: {e}"))
                })?;
                Ok(Some(Self {
                    seed_path: seed,
                    original_path: existing,
                    remove_seed_if_raw: true,
                    flattened_temp: false,
                }))
            }
            DiskFormat::Qcow2 => {
                let depth = oskit_store::qcow2_backing_depth(&existing).unwrap_or(2);
                if depth < 2 {
                    let seed = inst_dir.join("fork-seed.qcow2");
                    let _ = fs::remove_file(&seed);
                    fs::rename(&existing, &seed).map_err(|e| {
                        HttpError::internal(format!("failed staging existing instance.qcow2: {e}"))
                    })?;
                    Ok(Some(Self {
                        seed_path: seed,
                        original_path: existing,
                        remove_seed_if_raw: false,
                        flattened_temp: false,
                    }))
                } else {
                    // Depth >= 2: flatten into a standalone raw seed so backing chain never exceeds 2.
                    let seed = inst_dir.join("fork-seed.raw");
                    let _ = fs::remove_file(&seed);
                    convert_qcow2_to_raw(&existing, &seed).map_err(|e| {
                        HttpError::internal(format!(
                            "failed flattening deep instance.qcow2 before start: {e}"
                        ))
                    })?;
                    let _ = fs::remove_file(&existing);
                    let _ = fs::remove_file(inst_dir.join("fork-seed.qcow2"));
                    Ok(Some(Self {
                        seed_path: seed,
                        original_path: existing,
                        remove_seed_if_raw: true,
                        flattened_temp: true,
                    }))
                }
            }
        }
    }

    pub fn on_boot_success(self, new_root_format: Option<DiskFormat>) {
        if self.remove_seed_if_raw && new_root_format == Some(DiskFormat::Raw) {
            let _ = fs::remove_file(&self.seed_path);
        }
    }

    pub fn rollback_on_failure(self) {
        if !self.flattened_temp && !self.original_path.exists() && self.seed_path.exists() {
            let _ = fs::rename(&self.seed_path, &self.original_path);
        }
    }
}
