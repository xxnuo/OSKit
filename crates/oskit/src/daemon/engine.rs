//! Core Docker Engine API v1.48 & `/oskit/v1/*` orchestrator (`OskitEngine`).

use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs;
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use base64::Engine as _;
use bytes::Bytes;
use oskit_client::{
    BlkioStatEntry, BlkioStats, ContainerConfig, ContainerCreateRequest, ContainerCreateResponse,
    ContainerInspect, ContainerPort, ContainerState, ContainerStats, ContainerSummary,
    ContainerWaitResponse, CpuStats, CpuUsage, EndpointSettings, EventActor, EventMessage,
    ExecCreateRequest, ExecCreateResponse, ExecInspect, ExecProcessConfig,
    ExecStartRequest as ApiExecStartRequest, Health, HostConfig, MemoryStats, Mount, MountPoint,
    NetworkSettings, PidsStats, PortBinding, StorageStats, StreamType, SystemDataUsage, SystemInfo,
    VersionComponent, VersionPlatform, VersionResponse, encode_mux_frame,
};
use oskit_image::{BootMode, ImageDb, ImageRecord, ImageRef, Platform, normalize_arch, normalize_os};
use oskit_net::{
    NetworkConfig, NetworkManager, Protocol, StreamServerHandle, TapVhostConfig, TapVhostHandle,
    VirtualNetwork, VmEndpointConfig, ensure_tap_vhost_available, format_mac, mac_for_ip,
    prepare_tap_vhost,
};
use oskit_proto::{ArchiveCompression, ExecStartRequest as ProtoExecStartRequest, MountSpec, NetConfig};
use oskit_store::{
    BindMountSpec, BindMountTransport, HostFsServer, OverlayStrategy, ROOT_DISK_SERIAL,
    RootDiskManager, RootDiskPrepareOpts, StoreError, VolumeCreateOpts, VolumeFsType, VolumeLease,
    VolumeManager, VolumeMountMode, parse_size_bytes, probe_reflink_capability,
};
use oskit_vmm::{
    AgentClient, AgentTransportKind, Arch, AttachedVolumeSpec, BootConfig, BootKind, ColdDiskBus,
    DEFAULT_PROVIDER_RPC_TIMEOUT, ExecOutput as VmmExecOutput, ExecutionTier,
    ExternalProviderClient, ExternalProviderRegistry, GuestPlatform,
    HostBindMountAttachment, NicModel, ProviderExecRequest, ProviderForwardRequest,
    ProviderInstanceCreateRequest, ProviderInstanceInfo, ProviderMountSpec, ProviderPortMapping,
    QemuRuntimePaths, RunningVm, Tier2MicroVmConfig, TierPolicy, VmManager, VmManagerConfig,
    VmSpec, VmState, VncConfig, probe_host_capabilities, read_process_start_token,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, broadcast, mpsc, watch};
use tracing::warn;
use uuid::Uuid;

use crate::api_types::ContainerPruneResponse;
use crate::daemon::builder::{BuildVmSession, parse_env_pairs};
use crate::daemon::filters::{
    CompiledPattern, HealthTracker, build_healthcheck_command, is_sigkill, is_termination_signal,
    matches_label_filters, matches_negated_label_filters, parse_docker_timestamp_millis,
    parse_docker_timestamp_secs, parse_signal_number, restart_backoff_duration,
    should_restart_container,
};
use crate::daemon::fork_standby::{StagedExistingDisk, StandbyPoolEntry, StandbyPoolKey};
use crate::daemon::http::{
    API_VERSION, HttpError, HttpReq, HttpResp, PrefixedIo, RequestHandler, StreamBodyReader,
};
use crate::daemon::logs::{
    ContainerIoHub, LiveLogEvent, LogReadOptions, format_log_payload_with_timestamps,
};
use crate::daemon::statedb::{
    PersistedContainer, PersistedMount, PersistedMountKind, PersistedNetworkEndpoint,
    PersistedVolumeRecord, StateDb,
};
use crate::paths::{OskitPaths, now_rfc3339, now_unix_nanos, now_unix_secs, user_home_dir};

const EVENT_HISTORY_CAP: usize = 512;
const MAX_RECENT_EXITS: usize = 1024;
const RECENT_EXIT_TTL: Duration = Duration::from_secs(600);
const MAX_EXEC_SESSIONS: usize = 1024;
const EXEC_SESSION_TTL: Duration = Duration::from_secs(1800);
const DEFAULT_STOP_TIMEOUT_SECS: u64 = 10;
const DEFAULT_IDLE_PATROL_INTERVAL_MS: u64 = 10_000;
const DEFAULT_IDLE_THRESHOLD_MS: u64 = 30_000;
const DEFAULT_IDLE_COOLDOWN_MS: u64 = 60_000;
const CONTAINER_STATS_CACHE_TTL: Duration = Duration::from_millis(500);
const MAX_STATS_CACHE_ENTRIES: usize = 256;

#[derive(Clone)]
pub(crate) struct CachedContainerStatsSample {
    sampled_at: Instant,
    read_rfc3339: String,
    alive: bool,
    rss_bytes: u64,
    disk_bytes: u64,
    cpu_stats: CpuStats,
}

pub(crate) fn now_unix_millis() -> u64 {
    (now_unix_nanos() / 1_000_000).max(0) as u64
}

/// Live runtime handles held in memory while a container/VM is running or paused.
pub(crate) struct ActiveContainerRuntime {
    pub vm: Arc<AsyncMutex<RunningVm>>,
    pub agent: Option<Arc<AgentClient>>,
    pub volume_leases: Mutex<Vec<VolumeLease>>,
    pub stream_handles: AsyncMutex<Vec<StreamServerHandle>>,
    pub tap_handles: Mutex<Vec<TapVhostHandle>>,
    pub attached_networks: Mutex<Vec<Arc<VirtualNetwork>>>,
    pub stop_requested: Notify,
    pub stopped_by_user: AtomicBool,
    pub killed_by_user: AtomicBool,
    pub finalized: AtomicBool,
    pub finalized_done: watch::Sender<bool>,
    pub started_instant: Instant,
    pub main_signal_tx: Mutex<Option<mpsc::Sender<i32>>>,
    pub main_exit_notify: Notify,
    pub main_exit_code: Mutex<Option<i64>>,
    pub health_stop: watch::Sender<bool>,
    pub last_active_unix_ms: AtomicU64,
    pub last_cold_advised_ms: AtomicU64,
    pub active_streams: AtomicUsize,
    pub cold_advise_count: AtomicU64,
    pub cold_advised_bytes: AtomicU64,
    pub execution_tier: ExecutionTier,
}

impl ActiveContainerRuntime {
    pub fn touch_activity(&self) {
        self.last_active_unix_ms
            .store(now_unix_millis(), Ordering::Relaxed);
    }
}

/// RAII guard tracking active client streams (`attach`, interactive `exec`, `archive`) on a running VM
/// so the background idle-memory patrol never touches VMs with active interactive I/O.
struct ActiveStreamGuard {
    rt: Option<Arc<ActiveContainerRuntime>>,
}

impl ActiveStreamGuard {
    fn acquire(engine: &OskitEngine, container_id: &str) -> Self {
        let rt = engine
            .running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(container_id)
            .cloned();
        if let Some(ref r) = rt {
            r.active_streams.fetch_add(1, Ordering::Relaxed);
            r.touch_activity();
        }
        Self { rt }
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        if let Some(ref r) = self.rt {
            r.active_streams.fetch_sub(1, Ordering::Relaxed);
            r.touch_activity();
        }
    }
}

/// Live runtime handle for a container delegated to an out-of-process External Provider plugin.
pub(crate) struct ExternalProviderRuntime {
    pub provider_name: String,
    pub provider_license: String,
    pub binary_path: PathBuf,
    pub client: Arc<ExternalProviderClient>,
    pub info: AsyncMutex<ProviderInstanceInfo>,
}

/// Active or completed `docker exec` session tracked by `OskitEngine`.
pub(crate) struct ExecSessionRecord {
    pub id: String,
    pub container_id: String,
    pub req: ExecCreateRequest,
    pub created_at: Instant,
    pub finished_at: Mutex<Option<Instant>>,
    pub started: Mutex<bool>,
    pub running: Mutex<bool>,
    pub exit_code: Mutex<Option<i64>>,
    pub pid: Mutex<Option<i64>>,
    pub resize_tx: Mutex<Option<mpsc::UnboundedSender<(u16, u16)>>>,
}

/// Central daemon engine shared across all HTTP listener connections.
pub struct OskitEngine {
    pub paths: OskitPaths,
    pub state_db: StateDb,
    pub image_db: ImageDb,
    pub volume_mgr: VolumeManager,
    pub net_mgr: NetworkManager,
    pub vm_mgr: VmManager,
    pub(crate) daemon_id: String,
    pub(crate) running: RwLock<HashMap<String, Arc<ActiveContainerRuntime>>>,
    pub(crate) external_runtimes: RwLock<HashMap<String, Arc<ExternalProviderRuntime>>>,
    pub(crate) io_hubs: RwLock<HashMap<String, Arc<ContainerIoHub>>>,
    pub(crate) recent_exits: RwLock<HashMap<String, (i64, Instant)>>,
    pub(crate) stats_cache: RwLock<HashMap<String, CachedContainerStatsSample>>,
    pub(crate) exec_sessions: RwLock<HashMap<String, Arc<ExecSessionRecord>>>,
    pub(crate) container_op_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    pub(crate) container_create_lock: Mutex<()>,
    pub(crate) restart_cancels: Mutex<HashMap<String, watch::Sender<bool>>>,
    pub(crate) active_build_sessions:
        AsyncMutex<HashMap<String, Arc<AsyncMutex<Option<BuildVmSession>>>>>,
    pub(crate) shutting_down: AtomicBool,
    pub(crate) event_seq: AtomicU64,
    pub(crate) event_tx: broadcast::Sender<(u64, EventMessage)>,
    pub(crate) event_history: Mutex<VecDeque<(u64, EventMessage)>>,
    pub(crate) patrol_shutdown: Notify,
    pub(crate) patrol_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub(crate) id_seq: AtomicU64,
    pub(crate) max_concurrent_boots: usize,
    pub(crate) boot_semaphore: Arc<Semaphore>,
    pub(crate) standby_pools: Arc<AsyncMutex<HashMap<StandbyPoolKey, StandbyPoolEntry>>>,
}

impl OskitEngine {
    pub fn new(paths: OskitPaths) -> Result<Arc<Self>> {
        Self::new_with_max_concurrent_boots(paths, None)
    }

    pub fn new_with_max_concurrent_boots(
        paths: OskitPaths,
        max_concurrent_boots: Option<usize>,
    ) -> Result<Arc<Self>> {
        paths.ensure_dirs()?;

        let resolved_max_boots = max_concurrent_boots
            .or_else(|| {
                env::var("OSKIT_MAX_CONCURRENT_BOOTS")
                    .ok()
                    .and_then(|s| s.trim().parse::<usize>().ok())
            })
            .filter(|&n| n > 0)
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get().min(4))
                    .unwrap_or(2)
            })
            .max(1);

        let state_db = StateDb::open(paths.state_db_path())?;
        let image_db = ImageDb::open(paths.images_dir())?;
        let volume_mgr = VolumeManager::new(paths.volumes_dir())?;
        let net_mgr = NetworkManager::new()?;

        let runtime_paths = discover_runtime_paths_robust();
        let vm_mgr = VmManager::new(VmManagerConfig {
            state_root: paths.vmm_dir(),
            runtime_override: Some(runtime_paths),
            host_override: None,
        })?;

        let (event_tx, _) = broadcast::channel(512);
        let engine = Arc::new(Self {
            paths,
            state_db,
            image_db,
            volume_mgr,
            net_mgr,
            vm_mgr,
            daemon_id: Uuid::new_v4().to_string(),
            running: RwLock::new(HashMap::new()),
            external_runtimes: RwLock::new(HashMap::new()),
            io_hubs: RwLock::new(HashMap::new()),
            recent_exits: RwLock::new(HashMap::new()),
            stats_cache: RwLock::new(HashMap::new()),
            exec_sessions: RwLock::new(HashMap::new()),
            container_op_locks: Mutex::new(HashMap::new()),
            container_create_lock: Mutex::new(()),
            restart_cancels: Mutex::new(HashMap::new()),
            active_build_sessions: AsyncMutex::new(HashMap::new()),
            shutting_down: AtomicBool::new(false),
            event_seq: AtomicU64::new(0),
            event_tx,
            event_history: Mutex::new(VecDeque::with_capacity(EVENT_HISTORY_CAP)),
            patrol_shutdown: Notify::new(),
            patrol_handle: Mutex::new(None),
            id_seq: AtomicU64::new(1),
            max_concurrent_boots: resolved_max_boots,
            boot_semaphore: Arc::new(Semaphore::new(resolved_max_boots)),
            standby_pools: Arc::new(AsyncMutex::new(HashMap::new())),
        });

        engine.reconcile_on_startup()?;
        Self::spawn_idle_memory_patrol(&engine);
        Ok(engine)
    }

    pub fn max_concurrent_boots(&self) -> usize {
        self.max_concurrent_boots
    }

    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    pub(crate) async fn register_build_session(
        &self,
        key: String,
        slot: Arc<AsyncMutex<Option<BuildVmSession>>>,
    ) {
        self.active_build_sessions.lock().await.insert(key, slot);
    }

    pub(crate) async fn unregister_build_session(&self, key: &str) {
        self.active_build_sessions.lock().await.remove(key);
    }

    pub(crate) async fn cleanup_build_sessions_with_prefix(&self, prefix: &str) {
        let slots: Vec<Arc<AsyncMutex<Option<BuildVmSession>>>> = {
            let mut guard = self.active_build_sessions.lock().await;
            let keys: Vec<String> = guard
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect();
            keys.into_iter().filter_map(|k| guard.remove(&k)).collect()
        };
        for slot in slots {
            if let Some(mut sess) = slot.lock().await.take() {
                sess.kill().await;
            }
        }
    }

    pub(crate) fn container_lock(&self, container_id: &str) -> Arc<AsyncMutex<()>> {
        let mut guard = self
            .container_op_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            guard
                .entry(container_id.to_string())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    pub(crate) fn cancel_pending_restart(&self, container_id: &str) {
        let tx_opt = self
            .restart_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(container_id);
        if let Some(tx) = tx_opt {
            let _ = tx.send(true);
        }
    }

    pub(crate) fn record_recent_exit(&self, container_id: &str, exit_code: i64) {
        let now = Instant::now();
        {
            let mut guard = self
                .recent_exits
                .write()
                .unwrap_or_else(|e| e.into_inner());
            guard.insert(container_id.to_string(), (exit_code, now));
        }
        self.prune_recent_exits();
    }

    pub(crate) fn lookup_recent_exit(&self, container_id: &str) -> Option<i64> {
        let now = Instant::now();
        let guard = self.recent_exits.read().unwrap_or_else(|e| e.into_inner());
        guard.get(container_id).and_then(|&(code, ts)| {
            (now.saturating_duration_since(ts) <= RECENT_EXIT_TTL).then_some(code)
        })
    }

    pub(crate) fn prune_recent_exits(&self) {
        let now = Instant::now();
        let mut guard = self
            .recent_exits
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, (_, ts)| now.saturating_duration_since(*ts) <= RECENT_EXIT_TTL);
        if guard.len() > MAX_RECENT_EXITS {
            let excess = guard.len() - MAX_RECENT_EXITS;
            let mut by_age: Vec<(String, Instant)> = guard
                .iter()
                .map(|(k, (_, ts))| (k.clone(), *ts))
                .collect();
            by_age.sort_by_key(|(_, ts)| *ts);
            for (k, _) in by_age.into_iter().take(excess) {
                guard.remove(&k);
            }
        }
    }

    pub(crate) fn prune_exec_sessions(&self) {
        let now = Instant::now();
        let mut guard = self
            .exec_sessions
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, sess| {
            let running = *sess.running.lock().unwrap_or_else(|e| e.into_inner());
            if running {
                return true;
            }
            let ref_ts = sess
                .finished_at
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .unwrap_or(sess.created_at);
            now.saturating_duration_since(ref_ts) <= EXEC_SESSION_TTL
        });
        if guard.len() > MAX_EXEC_SESSIONS {
            let excess = guard.len() - MAX_EXEC_SESSIONS;
            let mut evictable: Vec<(String, Instant)> = guard
                .iter()
                .filter_map(|(k, sess)| {
                    let running = *sess.running.lock().unwrap_or_else(|e| e.into_inner());
                    if running {
                        None
                    } else {
                        let ref_ts = sess
                            .finished_at
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .unwrap_or(sess.created_at);
                        Some((k.clone(), ref_ts))
                    }
                })
                .collect();
            evictable.sort_by_key(|(_, ts)| *ts);
            for (k, _) in evictable.into_iter().take(excess) {
                guard.remove(&k);
            }
        }
    }

    fn spawn_idle_memory_patrol(engine: &Arc<Self>) {
        let Ok(rt_handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let weak = Arc::downgrade(engine);
        let interval_ms = env::var("OSKIT_IDLE_PATROL_INTERVAL_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_IDLE_PATROL_INTERVAL_MS)
            .max(200);
        let idle_threshold_ms = env::var("OSKIT_IDLE_THRESHOLD_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_IDLE_THRESHOLD_MS)
            .max(100);
        let cooldown_ms = env::var("OSKIT_IDLE_COOLDOWN_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_IDLE_COOLDOWN_MS)
            .max(100);

        let handle = rt_handle.spawn(async move {
            loop {
                let Some(eng) = weak.upgrade() else {
                    break;
                };
                if eng.is_shutting_down() {
                    break;
                }
                tokio::select! {
                    _ = eng.patrol_shutdown.notified() => break,
                    _ = tokio::time::sleep(Duration::from_millis(interval_ms)) => {}
                }
                if eng.is_shutting_down() {
                    break;
                }
                eng.prune_recent_exits();
                eng.prune_exec_sessions();
                let candidates: Vec<Arc<ActiveContainerRuntime>> = {
                    let guard = eng.running.read().unwrap_or_else(|e| e.into_inner());
                    guard.values().cloned().collect()
                };
                let now_ms = now_unix_millis();
                for rt in candidates {
                    if rt.active_streams.load(Ordering::Relaxed) > 0 {
                        continue;
                    }
                    let last_act = rt.last_active_unix_ms.load(Ordering::Relaxed);
                    if now_ms.saturating_sub(last_act) < idle_threshold_ms {
                        continue;
                    }
                    let last_cold = rt.last_cold_advised_ms.load(Ordering::Relaxed);
                    if last_cold != 0 && now_ms.saturating_sub(last_cold) < cooldown_ms {
                        continue;
                    }
                    let vm = rt.vm.lock().await;
                    if vm.state() == VmState::Running
                        && let Ok(bytes) = vm.advise_idle_memory()
                    {
                        rt.cold_advise_count.fetch_add(1, Ordering::Relaxed);
                        rt.cold_advised_bytes
                            .fetch_add(bytes as u64, Ordering::Relaxed);
                        rt.last_cold_advised_ms
                            .store(now_unix_millis(), Ordering::Relaxed);
                    }
                }
            }
        });
        *engine
            .patrol_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(handle);
    }

    fn reconcile_on_startup(&self) -> Result<()> {
        // 1. Reconcile stale hypervisor PIDs, locks, sockets, and transient disks.
        let stale_report = self.vm_mgr.reconcile_stale_instances()?;

        // 2. Restore persisted custom networks into NetworkManager.
        for persisted_net in self.state_db.list_networks()? {
            if self.net_mgr.get_network(&persisted_net.name).is_some() {
                continue;
            }
            let mut cfg = NetworkConfig::new(&persisted_net.name);
            cfg.internal = persisted_net.internal;
            if let Some(ref cidr) = persisted_net.subnet_cidr
                && let Ok(sub) = cidr.parse()
            {
                cfg.subnet = Some(sub);
            }
            if let Some(ref gw) = persisted_net.gateway
                && let Ok(ip) = gw.parse()
            {
                cfg.gateway = Some(ip);
            }
            let _ = self.net_mgr.create_network(cfg);
        }

        // 3. Reconcile container records in state.db and terminate any orphan VM PIDs from a prior crash.
        for mut c in self.state_db.list_containers()? {
            let was_active = matches!(
                c.status.as_str(),
                "running" | "paused" | "starting" | "restarting"
            );
            if was_active {
                if let Some(pid) = c.pid {
                    let terminated =
                        terminate_orphan_container_pid(pid, c.process_start_token.as_deref());
                    if terminated {
                        warn!(
                            container_id = %c.id,
                            pid = pid,
                            "terminated orphan hypervisor process during startup reconciliation"
                        );
                    }
                } else if stale_report.alive_vms.contains(&c.id) {
                    warn!(
                        container_id = %c.id,
                        "orphan instance reported alive without persisted PID; marking exited"
                    );
                }

                if c.auto_remove {
                    let _ = fs::remove_dir_all(self.paths.container_dir(&c.id));
                    let _ = fs::remove_dir_all(self.vm_mgr.instances_dir().join(&c.id));
                    let _ = self.state_db.remove_container(&c.id);
                    continue;
                }
                c.status = "exited".to_string();
                c.pid = None;
                c.process_start_token = None;
                c.vnc_endpoint = None;
                c.finished_at = now_rfc3339();
                if c.exit_code == 0 {
                    c.exit_code = 137;
                }
                self.state_db.put_container(&c)?;
            }

            let initial_exit = (c.status == "exited").then_some(c.exit_code);
            let tty = c.config.tty.unwrap_or(false);
            if let Ok(hub) = ContainerIoHub::new(&self.paths.container_dir(&c.id), tty, initial_exit)
            {
                self.io_hubs
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(c.id.clone(), Arc::new(hub));
            }
        }

        // Re-run stale instance cleanup after terminating any surviving orphan PIDs.
        let _ = self.vm_mgr.reconcile_stale_instances();

        // Clean leftover temporary fork/standby directories from any previous unclean exit.
        for dir in [self.paths.forks_dir(), self.paths.standby_dir()] {
            if let Ok(entries) = fs::read_dir(&dir) {
                for ent in entries.flatten() {
                    let _ = fs::remove_dir_all(ent.path());
                }
            }
        }

        Ok(())
    }

    pub async fn shutdown_all(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        self.patrol_shutdown.notify_waiters();
        let patrol_jh = self
            .patrol_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(jh) = patrol_jh {
            let _ = tokio::time::timeout(Duration::from_secs(2), jh).await;
        }

        // Terminate and clean up all pre-warmed paused standby VMs first.
        self.shutdown_standby_pools().await;

        // Cancel all pending restart backoff timers.
        let restart_txs: Vec<watch::Sender<bool>> = {
            let mut guard = self
                .restart_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, tx)| tx).collect()
        };
        for tx in restart_txs {
            let _ = tx.send(true);
        }

        // Stop any in-flight `POST /build` VMs cleanly.
        let build_slots: Vec<Arc<AsyncMutex<Option<BuildVmSession>>>> = {
            let mut guard = self.active_build_sessions.lock().await;
            guard.drain().map(|(_, slot)| slot).collect()
        };
        for slot in build_slots {
            if let Some(mut sess) = slot.lock().await.take() {
                sess.kill().await;
            }
        }

        let active: Vec<(String, Arc<ActiveContainerRuntime>)> = {
            let mut guard = self.running.write().unwrap_or_else(|e| e.into_inner());
            guard.drain().collect()
        };
        for (cid, rt) in active {
            rt.stopped_by_user.store(true, Ordering::SeqCst);
            rt.finalized.store(true, Ordering::SeqCst);
            let _ = rt.health_stop.send(true);
            rt.stop_requested.notify_waiters();

            let mut persisted = self.state_db.find_container(&cid).ok().flatten();
            let grace_secs = persisted
                .as_ref()
                .and_then(|c| c.config.stop_timeout)
                .and_then(|t| u64::try_from(t).ok())
                .unwrap_or(5)
                .clamp(1, 10);

            {
                let mut vm = rt.vm.lock().await;
                let vm_inst_dir = vm.instance_dir().to_path_buf();
                if let Some(ref ag) = rt.agent {
                    let _ = tokio::time::timeout(Duration::from_secs(3), ag.sync_fs()).await;
                }
                let _ = vm.stop(Duration::from_secs(grace_secs)).await;
                if vm_inst_dir.starts_with(self.paths.standby_dir()) {
                    let _ = fs::remove_dir_all(&vm_inst_dir);
                }
            }

            let handles: Vec<StreamServerHandle> = {
                let mut sh = rt.stream_handles.lock().await;
                std::mem::take(&mut *sh)
            };
            for h in handles {
                h.shutdown().await;
            }
            let nets: Vec<Arc<VirtualNetwork>> = {
                let mut an = rt.attached_networks.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *an)
            };
            for net in nets {
                net.detach_vm(&cid).await;
            }
            let taps: Vec<TapVhostHandle> = {
                let mut th = rt.tap_handles.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *th)
            };
            drop(taps);
            let leases: Vec<VolumeLease> = {
                let mut vl = rt.volume_leases.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *vl)
            };
            self.finalize_volume_leases(leases, false);

            if let Some(mut c) = persisted.take() {
                c.status = "exited".to_string();
                c.pid = None;
                c.process_start_token = None;
                c.vnc_endpoint = None;
                c.finished_at = now_rfc3339();
                if let Err(e) = self.state_db.put_container(&c) {
                    warn!(container_id = %cid, error = %e, "failed persisting container exited state during shutdown");
                }
            }
            if let Some(hub) = self
                .io_hubs
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&cid)
                .cloned()
            {
                hub.notify_exited(0);
            }
        }

        // Destroy and shut down all out-of-process External Provider instances to prevent zombies.
        let ext_active: Vec<(String, Arc<ExternalProviderRuntime>)> = {
            let mut guard = self
                .external_runtimes
                .write()
                .unwrap_or_else(|e| e.into_inner());
            guard.drain().collect()
        };
        for (cid, ext) in ext_active {
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                ext.client.instance_stop(&cid),
            )
            .await;
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                ext.client.instance_destroy(&cid),
            )
            .await;
            ext.client.shutdown().await;
            if let Ok(Some(mut c)) = self.state_db.find_container(&cid) {
                c.status = "exited".to_string();
                c.pid = None;
                c.process_start_token = None;
                c.finished_at = now_rfc3339();
                let _ = self.state_db.put_container(&c);
            }
            if let Some(hub) = self
                .io_hubs
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&cid)
                .cloned()
            {
                hub.notify_exited(0);
            }
        }

        self.net_mgr.shutdown_all().await;
    }

    pub(crate) fn finalize_volume_leases(&self, leases: Vec<VolumeLease>, promote_cow: bool) {
        for mut lease in leases {
            if lease.mode.is_cow() {
                if let Some((mode, session)) = lease.take_cow_session() {
                    if promote_cow && mode.allows_promotion() {
                        match self.volume_mgr.try_commit_cow_session(session) {
                            Ok(_meta) => {}
                            Err((StoreError::VolumeConflict { ref name, ref reason }, sess)) => {
                                warn!(
                                    volume = %name,
                                    reason = %reason,
                                    "SharedCow promotion skipped due to concurrent baseline update; discarding transient overlay"
                                );
                                let _ = self.volume_mgr.discard_cow_session(sess);
                            }
                            Err((err, sess)) => {
                                warn!(
                                    error = %err,
                                    "SharedCow promotion failed; discarding transient overlay"
                                );
                                let _ = self.volume_mgr.discard_cow_session(sess);
                            }
                        }
                    } else {
                        let _ = self.volume_mgr.discard_cow_session(session);
                    }
                }
            } else {
                lease.release();
            }
        }
    }

    // -----------------------------------------------------------------------
    // Event emission
    // -----------------------------------------------------------------------

    pub(crate) fn emit_event(
        &self,
        obj_type: &str,
        action: &str,
        actor_id: &str,
        mut attributes: HashMap<String, String>,
    ) {
        let secs = now_unix_secs();
        let nanos = now_unix_nanos();
        let from = attributes.get("image").cloned();
        if obj_type == "container" && !attributes.contains_key("name")
            && let Ok(Some(c)) = self.state_db.find_container(actor_id) {
                attributes.insert("name".to_string(), c.name);
            }
        let ev = EventMessage {
            r#type: obj_type.to_string(),
            action: action.to_string(),
            actor: Some(EventActor {
                id: actor_id.to_string(),
                attributes,
            }),
            scope: Some("local".to_string()),
            time: secs,
            time_nano: nanos,
            status: Some(action.to_string()),
            id: Some(actor_id.to_string()),
            from,
        };
        let seq = self.event_seq.fetch_add(1, Ordering::SeqCst) + 1;
        {
            let mut hist = self.event_history.lock().unwrap_or_else(|e| e.into_inner());
            if hist.len() >= EVENT_HISTORY_CAP {
                hist.pop_front();
            }
            hist.push_back((seq, ev.clone()));
            // Send while holding `event_history` lock so subscribers snapshotting history never
            // miss or duplicate events in the subscribe window.
            let _ = self.event_tx.send((seq, ev));
        }
    }

    // -----------------------------------------------------------------------
    // VM Spec Builder helpers
    // -----------------------------------------------------------------------

    pub(crate) fn resolve_image_base_raw(&self, record: &ImageRecord) -> Result<PathBuf, HttpError> {
        if let Ok(resolved) = self.image_db.resolved_base_disk_path(record)
            && resolved.is_file()
        {
            return Ok(resolved);
        }
        if let Some(ref p) = record.base_raw_path
            && p.is_file()
        {
            return Ok(p.clone());
        }
        if !record.chunk_digests.is_empty() {
            return self
                .image_db
                .materialize_base_raw(&record.id, 0, true)
                .map_err(|e| HttpError::internal(format!("failed materializing base.raw: {e}")));
        }
        Err(HttpError::bad_request(format!(
            "image `{}` has no bootable VM disk layer",
            record.id
        )))
    }

    pub(crate) fn provider_extra_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        if let Some(ref share_dir) = self.vm_mgr.runtime_paths().share_dir
            && let Some(rt_dir) = share_dir.parent()
        {
            dirs.push(rt_dir.join("plugins"));
        }
        dirs.push(self.paths.root.join("runtime").join("plugins"));
        dirs.push(self.paths.root.join("plugins"));
        dirs
    }

    pub(crate) async fn discover_external_providers(&self) -> ExternalProviderRegistry {
        let extra = self.provider_extra_dirs();
        ExternalProviderRegistry::discover(&extra).await
    }

    pub(crate) fn missing_provider_error(&self, platform: &str) -> HttpError {
        let plugin_dir = self
            .vm_mgr
            .runtime_paths()
            .share_dir
            .as_ref()
            .and_then(|d| d.parent().map(|rt| rt.join("plugins")))
            .unwrap_or_else(|| self.paths.root.join("runtime").join("plugins"));
        HttpError::new(
            501,
            format!(
                "No external runtime provider installed for platform '{platform}'. \
                 Install an executable plugin at `{}/oskit-provider-<name>` or add its directory to `OSKIT_PROVIDER_DIRS`. \
                 License boundary: OSKit core is strictly Apache-2.0; proprietary toolchains (Xcode CoreSimulator, DevEco) and copyleft (GPL/AGPL) runtimes are isolated out-of-process as external providers.",
                plugin_dir.display()
            ),
        )
    }

    pub(crate) fn guest_platform_for_image(record: &ImageRecord) -> Result<GuestPlatform, HttpError> {
        let os_lc = record.config.os.trim().to_ascii_lowercase();
        let arch = record.config.architecture.as_str();
        let norm_os = match os_lc.as_str() {
            "darwin" => "macos",
            "ohos" => "openharmony",
            other => other,
        };
        GuestPlatform::from_str(&format!("{norm_os}/{arch}"))
            .map_err(|e| HttpError::bad_request(e.to_string()))
    }

    pub(crate) fn build_vm_spec_for_image(
        &self,
        vm_id: &str,
        record: &ImageRecord,
        cpus: u32,
        memory_mib: u64,
        root_disk_size_bytes: Option<u64>,
        ephemeral: bool,
    ) -> Result<VmSpec, HttpError> {
        let guest = Self::guest_platform_for_image(record)?;
        let base_raw = self.resolve_image_base_raw(record).ok();

        let boot = match record.config.boot.mode {
            BootMode::DirectKernel => {
                let kernel_name = record
                    .config
                    .boot
                    .kernel_filename
                    .as_deref()
                    .unwrap_or("vmlinuz");
                let kernel_path = record.boot_dir.as_ref().map(|d| d.join(kernel_name));
                if let Some(kp) = kernel_path.filter(|p| p.is_file()) {
                    let initrd = record
                        .config
                        .boot
                        .initrd_filename
                        .as_deref()
                        .and_then(|iname| record.boot_dir.as_ref().map(|d| d.join(iname)))
                        .filter(|p| p.is_file());
                    let cmdline = record
                        .config
                        .boot
                        .cmdline
                        .clone()
                        .unwrap_or_else(|| default_linux_kernel_cmdline(guest));
                    BootConfig::DirectKernel {
                        kernel: kp,
                        initrd,
                        cmdline,
                    }
                } else if guest.os().uses_mobile_linux_kernel() {
                    BootConfig::DirectKernel {
                        kernel: PathBuf::new(),
                        initrd: None,
                        cmdline: record.config.boot.cmdline.clone().unwrap_or_default(),
                    }
                } else {
                    BootConfig::None
                }
            }
            BootMode::Uefi => {
                let vars = record
                    .boot_dir
                    .as_ref()
                    .map(|d| d.join("uefi_vars.fd"))
                    .filter(|p| p.is_file())
                    .unwrap_or_default();
                BootConfig::Uefi {
                    code: PathBuf::new(),
                    vars,
                }
            }
            BootMode::AppleVz => {
                let kernel_name = record
                    .config
                    .boot
                    .kernel_filename
                    .as_deref()
                    .unwrap_or("vmlinuz");
                let kernel_path = record
                    .boot_dir
                    .as_ref()
                    .map(|d| d.join(kernel_name))
                    .filter(|p| p.is_file());
                if let Some(kp) = kernel_path {
                    let initrd = record
                        .config
                        .boot
                        .initrd_filename
                        .as_deref()
                        .and_then(|iname| record.boot_dir.as_ref().map(|d| d.join(iname)))
                        .filter(|p| p.is_file());
                    let cmdline = record
                        .config
                        .boot
                        .cmdline
                        .clone()
                        .unwrap_or_else(|| default_linux_kernel_cmdline(guest));
                    BootConfig::DirectKernel {
                        kernel: kp,
                        initrd,
                        cmdline,
                    }
                } else if guest.os().uses_mobile_linux_kernel() {
                    BootConfig::DirectKernel {
                        kernel: PathBuf::new(),
                        initrd: None,
                        cmdline: record.config.boot.cmdline.clone().unwrap_or_default(),
                    }
                } else {
                    BootConfig::None
                }
            }
            BootMode::Vmapple => {
                let bios = record
                    .boot_dir
                    .as_ref()
                    .map(|d| d.join("ambrosia.bin"))
                    .filter(|p| p.is_file())
                    .or_else(|| {
                        self.vm_mgr
                            .runtime_paths()
                            .share_dir
                            .as_ref()
                            .map(|d| d.join("ambrosia.bin"))
                            .filter(|p| p.is_file())
                    })
                    .unwrap_or_default();
                let aux = record
                    .boot_dir
                    .as_ref()
                    .and_then(|d| {
                        ["auxiliary.img", "aux.img.trimmed"]
                            .into_iter()
                            .map(|n| d.join(n))
                            .find(|p| p.is_file())
                    })
                    .unwrap_or_default();
                let host_needs_kvm_patch = matches!(
                    (std::env::consts::OS, std::env::consts::ARCH),
                    ("linux", "aarch64") | ("windows", "aarch64")
                );
                let config_bundle = record.boot_dir.as_ref().and_then(|d| {
                    let order = if host_needs_kvm_patch {
                        ["ambrosia-kvm.cpio", "ambrosia-tcg.cpio", "config.cpio"]
                    } else {
                        ["ambrosia-tcg.cpio", "config.cpio", "ambrosia-kvm.cpio"]
                    };
                    order.into_iter().map(|n| d.join(n)).find(|p| p.is_file())
                });
                BootConfig::Vmapple {
                    bios,
                    aux,
                    config_bundle,
                    ecid: record.config.boot.ecid.unwrap_or(0x1234_5678_9abc_def0),
                    serial: record.config.boot.serial_number.clone(),
                }
            }
        };

        let mut spec = VmSpec::new(vm_id, record.id.clone(), guest);
        if record.config.boot.mode == BootMode::Vmapple {
            let want_rootstock = std::env::var("OSKIT_MACOS_ARM64_ACCEL")
                .ok()
                .is_some_and(|v| v.eq_ignore_ascii_case("rootstock"))
                || (std::env::consts::OS == "linux"
                    && std::env::consts::ARCH == "x86_64"
                    && std::env::var("OSKIT_DISABLE_ROOTSTOCK").is_err()
                    && self.should_use_rootstock_for_macos());
            if want_rootstock {
                spec.macos_arm64_policy = oskit_vmm::MacosArm64Policy::PreferRootstock;
                let cache_dir = self.paths.root.join("cache").join("rootstock");
                let _ = fs::create_dir_all(&cache_dir);
                let safe_id = record.id.replace([':', '/'], "-");
                spec.rootstock_store_path = Some(cache_dir.join(format!("{safe_id}.cache")));
            } else {
                spec.macos_arm64_policy = oskit_vmm::MacosArm64Policy::UniversalVmapple;
            }
        }
        spec.cpus = cpus.max(1);
        spec.memory_mib = memory_mib.max(64);
        spec.ephemeral = ephemeral;
        spec.base_raw_disk = base_raw;
        spec.root_disk_size_bytes = root_disk_size_bytes;
        if let Some(req_sz) = root_disk_size_bytes
            && record.disk_virtual_size > 0
            && req_sz > record.disk_virtual_size
        {
            spec.root_disk_resize = true;
        }
        if let Some(raw_tier) = record.config.runtime.labels.get("io.oskit.tier") {
            spec.tier_policy = TierPolicy::from_str(raw_tier)
                .map_err(|e| HttpError::bad_request(e.to_string()))?;
        }
        if record
            .config
            .runtime
            .labels
            .get("io.oskit.requires_full_kernel")
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
        {
            spec.requires_full_kernel = true;
        }
        spec.tier2_microvm = self.discover_tier2_host_microvm_config(guest);
        spec.overlay_strategy = OverlayStrategy::Auto;
        spec.cold_disk_bus = ColdDiskBus::parse(&record.config.boot.disk_bus);
        spec.boot = boot;
        spec.opencore_esp = record
            .boot_dir
            .as_ref()
            .map(|d| d.join("opencore-esp.raw"))
            .filter(|p| p.is_file());
        spec.apple_vz_auxiliary_storage = record
            .boot_dir
            .as_ref()
            .map(|d| d.join("auxiliary.img"))
            .filter(|p| p.is_file());
        spec.apple_vz_hardware_model = record
            .boot_dir
            .as_ref()
            .map(|d| d.join("hardware_model.bin"))
            .filter(|p| p.is_file());
        spec.apple_vz_machine_id = record
            .boot_dir
            .as_ref()
            .map(|d| d.join("machine_id.bin"))
            .filter(|p| p.is_file());
        spec.wait_for_agent = true;
        Ok(spec)
    }

    pub(crate) fn discover_tier2_host_microvm_config(
        &self,
        guest: GuestPlatform,
    ) -> Option<Tier2MicroVmConfig> {
        let host_arch = self.vm_mgr.host_platform().arch();
        if !guest.is_linux_family() || guest.arch() == host_arch {
            return None;
        }

        let host_arch_oci = host_arch.oci_str();
        let host_linux_guest = match host_arch {
            Arch::Amd64 => GuestPlatform::LinuxAmd64,
            Arch::Arm64 => GuestPlatform::LinuxArm64,
        };
        let runtime_kernel = if guest.os().uses_mobile_linux_kernel() {
            self.vm_mgr
                .runtime_paths()
                .mobile_kernel_for(host_arch)
                .ok()
                .cloned()
        } else {
            let kernel_filename = match host_arch {
                Arch::Amd64 => "oskit-vmlinuz-x86_64",
                Arch::Arm64 => "oskit-vmlinuz-aarch64",
            };
            self.vm_mgr
                .runtime_paths()
                .share_dir
                .as_ref()
                .map(|d| d.join("kernels").join(kernel_filename))
                .filter(|p| p.is_file())
        };

        if let Some(env_raw) = env::var_os("OSKIT_TIER2_HOST_BASE_RAW")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
        {
            let sibling_kernel = env_raw
                .parent()
                .map(|d| d.join("vmlinuz"))
                .filter(|p| p.is_file());
            let kp = runtime_kernel.or(sibling_kernel)?;
            return Some(Tier2MicroVmConfig {
                host_image_id: format!("env-host-{host_arch_oci}"),
                host_base_raw_disk: env_raw,
                host_boot: BootConfig::DirectKernel {
                    kernel: kp,
                    initrd: None,
                    cmdline: default_linux_kernel_cmdline(host_linux_guest),
                },
                translator_host_dir: None,
                guest_fs_type: None,
                read_only: false,
            });
        }

        let mut candidates: Vec<ImageRecord> = self
            .image_db
            .list()
            .ok()?
            .into_iter()
            .filter(|rec| {
                let norm_os = normalize_os(&rec.config.os);
                let os_ok = norm_os == "linux"
                    || (guest.os().uses_mobile_linux_kernel()
                        && norm_os == guest.os().as_str());
                os_ok && normalize_arch(&rec.config.architecture) == host_arch_oci
            })
            .collect();

        candidates.sort_by_key(|rec| {
            let is_direct = rec.config.boot.mode == BootMode::DirectKernel;
            let is_base_tag = rec.tags.iter().any(|t| {
                let lc = t.to_ascii_lowercase();
                lc.contains("base") || lc.contains("alpine") || lc.contains("microvm")
            });
            (!is_direct, !is_base_tag)
        });

        for rec in candidates {
            let Ok(base_raw) = self.resolve_image_base_raw(&rec) else {
                continue;
            };
            let rec_kernel = rec
                .boot_dir
                .as_ref()
                .map(|d| {
                    d.join(
                        rec.config
                            .boot
                            .kernel_filename
                            .as_deref()
                            .unwrap_or("vmlinuz"),
                    )
                })
                .filter(|p| p.is_file());
            let Some(kernel_path) = runtime_kernel.clone().or(rec_kernel) else {
                continue;
            };
            let initrd = rec
                .config
                .boot
                .initrd_filename
                .as_deref()
                .and_then(|iname| rec.boot_dir.as_ref().map(|d| d.join(iname)))
                .filter(|p| p.is_file());
            let cmdline = rec
                .config
                .boot
                .cmdline
                .clone()
                .unwrap_or_else(|| default_linux_kernel_cmdline(host_linux_guest));

            return Some(Tier2MicroVmConfig {
                host_image_id: rec.id.clone(),
                host_base_raw_disk: base_raw,
                host_boot: BootConfig::DirectKernel {
                    kernel: kernel_path,
                    initrd,
                    cmdline,
                },
                translator_host_dir: None,
                guest_fs_type: None,
                read_only: false,
            });
        }

        None
    }

    fn should_use_rootstock_for_macos(&self) -> bool {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            if std::env::var("OSKIT_MACOS_ARM64_ACCEL")
                .ok()
                .is_some_and(|v| v.eq_ignore_ascii_case("tcg") || v.eq_ignore_ascii_case("mttcg"))
            {
                return false;
            }
            let rt = self.vm_mgr.runtime_paths();
            let Some(ref share) = rt.share_dir else {
                return false;
            };
            if !share.join("rootstock.bin").is_file() {
                return false;
            }
            let Ok(qemu) = rt.binary_for(oskit_vmm::Arch::Arm64) else {
                return false;
            };
            // Fast 50ms probe (`-machine none -accel rootstock,check=26.6.2`): exits 0 when this
            // x86_64 CPU + `/dev/kvm` supports Rootstock for macOS arm64e guests.
            let mut cmd = std::process::Command::new(&qemu.path);
            cmd.arg("-L")
                .arg(share)
                .args(["-machine", "none", "-accel", "rootstock,check=26.6.2"]);
            cmd.output().is_ok_and(|o| o.status.success())
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            false
        }
    }

    // -----------------------------------------------------------------------
    // System & Events Handlers
    // -----------------------------------------------------------------------

    fn handle_version(&self) -> Result<HttpResp, HttpError> {
        let kernel = read_host_kernel_release();
        let resp = VersionResponse {
            platform: Some(VersionPlatform {
                name: "OSKit Virtualization Engine".to_string(),
            }),
            components: vec![VersionComponent {
                name: "Engine".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                details: Some(HashMap::from([
                    ("ApiVersion".to_string(), json!(API_VERSION)),
                    ("MinAPIVersion".to_string(), json!("1.24")),
                    ("Os".to_string(), json!("linux")),
                    ("Arch".to_string(), json!(go_arch_name())),
                    ("KernelVersion".to_string(), json!(kernel)),
                ])),
            }],
            version: env!("CARGO_PKG_VERSION").to_string(),
            api_version: API_VERSION.to_string(),
            min_api_version: Some("1.24".to_string()),
            git_commit: Some("oskit-main".to_string()),
            go_version: Some(format!("rustc-{}", env!("CARGO_PKG_VERSION"))),
            os: Some("linux".to_string()),
            arch: Some(go_arch_name().to_string()),
            kernel_version: Some(kernel),
            build_time: None,
        };
        HttpResp::json(200, &resp)
    }

    fn handle_info(&self) -> Result<HttpResp, HttpError> {
        let containers = self
            .state_db
            .list_containers()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        let images = self
            .image_db
            .list()
            .map_err(|e| HttpError::internal(e.to_string()))?;

        let mut running = 0i64;
        let mut paused = 0i64;
        let mut stopped = 0i64;
        for c in &containers {
            match c.status.as_str() {
                "running" => running += 1,
                "paused" => paused += 1,
                _ => stopped += 1,
            }
        }

        let caps = probe_host_capabilities();
        let reflink_supported =
            probe_reflink_capability(&self.paths.images_dir()).is_ok_and(|r| r.supported);
        let driver = if reflink_supported {
            "oskit-reflink"
        } else {
            "oskit-qcow2"
        };
        let accel = if caps.kvm_available {
            "kvm"
        } else if caps.whpx_available {
            "whpx"
        } else if caps.apple_vz_available {
            "apple-vz"
        } else if caps.hvf_available {
            "hvf"
        } else {
            "mttcg"
        };

        let mut extra = HashMap::new();
        extra.insert("Accelerator".to_string(), json!(accel));
        extra.insert("ReflinkSupported".to_string(), json!(reflink_supported));
        extra.insert("IoUringAvailable".to_string(), json!(caps.io_uring_available));

        let info = SystemInfo {
            id: self.daemon_id.clone(),
            containers: containers.len() as i64,
            containers_running: running,
            containers_paused: paused,
            containers_stopped: stopped,
            images: images.len() as i64,
            driver: Some(driver.to_string()),
            operating_system: Some(format!("OSKit ({})", std::env::consts::OS)),
            os_type: Some("linux".to_string()),
            architecture: Some(std::env::consts::ARCH.to_string()),
            ncpu: Some(caps.host_cpus as i64),
            mem_total: Some(read_host_total_memory_bytes() as i64),
            name: Some(read_host_hostname()),
            server_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            kernel_version: Some(read_host_kernel_release()),
            docker_root_dir: Some(self.paths.root.display().to_string()),
            default_runtime: Some("oskit-vmm".to_string()),
            labels: vec![format!("io.oskit.accel={accel}")],
            experimental_build: Some(false),
            index_server_address: Some("https://index.docker.io/v1/".to_string()),
            extra,
        };
        HttpResp::json(200, &info)
    }

    fn handle_events(&self, req: &HttpReq) -> Result<HttpResp, HttpError> {
        let filters = req.query_map_vec("filters").map_err(HttpError::bad_request)?;
        let now_secs = now_unix_secs();
        let since = match req.query_param("since").map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(
                parse_docker_timestamp_secs(raw, now_secs)
                    .ok_or_else(|| HttpError::bad_request(format!("invalid `since` timestamp `{raw}`")))?,
            ),
            None => None,
        };
        let until = match req.query_param("until").map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(
                parse_docker_timestamp_secs(raw, now_secs)
                    .ok_or_else(|| HttpError::bad_request(format!("invalid `until` timestamp `{raw}`")))?,
            ),
            None => None,
        };

        // Subscribe WHILE holding `event_history` lock so zero events are dropped between
        // reading historical events and listening to the live broadcast stream.
        let (historical, last_hist_seq, mut rx): (
            Vec<EventMessage>,
            u64,
            broadcast::Receiver<(u64, EventMessage)>,
        ) = {
            let hist = self.event_history.lock().unwrap_or_else(|e| e.into_inner());
            let rx = self.event_tx.subscribe();
            let last_seq = hist.back().map(|(s, _)| *s).unwrap_or(0);
            let matched = hist
                .iter()
                .filter(|(_, ev)| {
                    since.is_none_or(|s| ev.time >= s)
                        && until.is_none_or(|u| ev.time <= u)
                        && event_matches_filters(ev, &filters)
                })
                .map(|(_, ev)| ev.clone())
                .collect();
            (matched, last_seq, rx)
        };

        let (tx, resp) = HttpResp::ndjson_stream();

        tokio::spawn(async move {
            for ev in historical {
                if let Ok(mut line) = serde_json::to_vec(&ev) {
                    line.push(b'\n');
                    if tx.send(Bytes::from(line)).await.is_err() {
                        return;
                    }
                }
            }

            if let Some(u) = until
                && now_unix_secs() >= u
            {
                return;
            }

            loop {
                let wait_until = until.map(|u| {
                    let rem = (u - now_unix_secs()).max(0) as u64;
                    Duration::from_secs(rem)
                });
                let next_ev = if let Some(dur) = wait_until {
                    match tokio::time::timeout(dur, rx.recv()).await {
                        Ok(res) => res,
                        Err(_) => break,
                    }
                } else {
                    rx.recv().await
                };

                match next_ev {
                    Ok((seq, ev)) => {
                        if seq <= last_hist_seq {
                            continue;
                        }
                        if let Some(s) = since
                            && ev.time < s
                        {
                            continue;
                        }
                        if let Some(u) = until
                            && ev.time > u
                        {
                            break;
                        }
                        if event_matches_filters(&ev, &filters)
                            && let Ok(mut line) = serde_json::to_vec(&ev)
                        {
                            line.push(b'\n');
                            if tx.send(Bytes::from(line)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        Ok(resp)
    }

    fn handle_df(&self) -> Result<HttpResp, HttpError> {
        let images = self.build_image_summaries(true)?;
        let layers_size: i64 = images.iter().map(|i| i.size).sum();
        let containers = self.build_container_summaries(true, &HashMap::new())?;
        let volumes = self.build_volume_list()?.volumes;
        let usage = SystemDataUsage {
            layers_size,
            images,
            containers,
            volumes,
            build_cache: Vec::new(),
        };
        HttpResp::json(200, &usage)
    }

    // -----------------------------------------------------------------------
    // Container Lifecycle Handlers
    // -----------------------------------------------------------------------

    pub(crate) fn alloc_hex64_id(&self) -> String {
        let seq = self.id_seq.fetch_add(1, Ordering::Relaxed);
        let a = Uuid::new_v4().simple().to_string();
        let b = Uuid::new_v4().simple().to_string();
        let mut out = format!("{a}{b}");
        let suffix = format!("{seq:08x}");
        out.replace_range(56..64, &suffix);
        out
    }

    async fn handle_container_create(
        self: &Arc<Self>,
        req: &HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let create_req: ContainerCreateRequest = req.json_body()?;
        let image_ref = create_req
            .image
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HttpError::bad_request("Image is required"))?
            .to_string();

        let requested_platform = match req.query_param("platform").filter(|s| !s.trim().is_empty()) {
            Some(p) => Some(
                Platform::parse(p)
                    .map_err(|e| HttpError::bad_request(format!("invalid platform `{p}`: {e}")))?,
            ),
            None => None,
        };

        let requested_plat_str = requested_platform.as_ref().map(|p| p.to_string());
        let local_image_opt = self.image_db.inspect(&image_ref).ok();

        let resolved_ext_platform = requested_plat_str
            .as_deref()
            .filter(|p| is_external_provider_platform(p))
            .map(str::to_string)
            .or_else(|| {
                local_image_opt.as_ref().and_then(|rec| {
                    let p = format!("{}/{}", rec.config.os, rec.config.architecture);
                    is_external_provider_platform(&p).then_some(p)
                })
            });

        if let Some(ext_platform) = resolved_ext_platform {
            return self
                .create_external_provider_container(
                    req,
                    create_req,
                    &image_ref,
                    local_image_opt,
                    ext_platform,
                )
                .await;
        }

        let image_ref = image_ref.as_str();
        let mut image_rec = local_image_opt
            .ok_or_else(|| HttpError::not_found(format!("No such image: {image_ref}")))?;

        if let Some(ref target_plat) = requested_platform {
            let matches_plat = |rec: &ImageRecord| {
                normalize_os(&rec.config.os) == normalize_os(&target_plat.os)
                    && normalize_arch(&rec.config.architecture)
                        == normalize_arch(&target_plat.architecture)
            };
            if !matches_plat(&image_rec) {
                let canonical_ref = ImageRef::parse(image_ref).ok().map(|r| r.canonical());
                let matched_alt = self.image_db.list().ok().and_then(|all| {
                    all.into_iter().find(|rec| {
                        matches_plat(rec)
                            && (rec.id == image_ref
                                || rec.tags.iter().any(|t| {
                                    t == image_ref
                                        || canonical_ref.as_deref() == Some(t.as_str())
                                }))
                    })
                });
                match matched_alt {
                    Some(found) => image_rec = found,
                    None => {
                        return Err(HttpError::not_found(format!(
                            "No such image: {image_ref} for platform {target_plat} (local image is {}/{})",
                            image_rec.config.os, image_rec.config.architecture
                        )));
                    }
                }
            }
        }

        let id = self.alloc_hex64_id();
        let name = match req.query_param("name").map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw_name) => {
                let clean = raw_name.trim_start_matches('/');
                if clean.is_empty() {
                    return Err(HttpError::bad_request("invalid empty container name"));
                }
                if self
                    .state_db
                    .container_name_exists(clean)
                    .map_err(|e| HttpError::internal(e.to_string()))?
                {
                    return Err(HttpError::conflict(format!(
                        "Conflict. The container name \"/{clean}\" is already in use."
                    )));
                }
                clean.to_string()
            }
            None => format!("oskit-{}", &id[..12]),
        };

        let host_cfg = create_req.host_config.clone().unwrap_or_default();
        let cpus = if let Some(nano) = host_cfg.nano_cpus.filter(|&n| n > 0) {
            (((nano + 999_999_999) / 1_000_000_000).max(1)) as u32
        } else if let Some(cnt) = host_cfg.cpu_count.filter(|&c| c > 0) {
            cnt as u32
        } else {
            image_rec.config.defaults.cpus.max(1)
        };

        let memory_mib = if let Some(mem_bytes) = host_cfg.memory.filter(|&m| m > 0) {
            ((mem_bytes as u64) / (1024 * 1024)).max(64)
        } else {
            image_rec.config.defaults.memory_mib.max(64)
        };

        let root_disk_size_bytes = match host_cfg
            .storage_opt
            .as_ref()
            .and_then(|m| m.get("size"))
        {
            Some(sz_str) => {
                let parsed = parse_size_bytes(sz_str)
                    .map_err(|e| HttpError::bad_request(format!("invalid StorageOpt.size: {e}")))?;
                if image_rec.disk_virtual_size > 0 && parsed < image_rec.disk_virtual_size {
                    return Err(HttpError::bad_request(format!(
                        "StorageOpt.size ({parsed} bytes) cannot be smaller than base image virtual size ({} bytes)",
                        image_rec.disk_virtual_size
                    )));
                }
                Some(parsed)
            }
            None => None,
        };

        let mut merged_labels: HashMap<String, String> = image_rec
            .config
            .runtime
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if let Some(ref req_labels) = create_req.labels {
            for (k, v) in req_labels {
                merged_labels.insert(k.clone(), v.clone());
            }
        }

        if let Some(raw_tier) = merged_labels
            .get("io.oskit.tier")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let policy = TierPolicy::from_str(raw_tier)
                .map_err(|e| HttpError::bad_request(e.to_string()))?;
            let mut probe_spec = self.build_vm_spec_for_image(
                &id,
                &image_rec,
                cpus,
                memory_mib,
                root_disk_size_bytes,
                true,
            )?;
            probe_spec.tier_policy = policy;
            probe_spec.requires_full_kernel = merged_labels
                .get("io.oskit.requires_full_kernel")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
            self.vm_mgr
                .resolve_plan_for_spec(&probe_spec)
                .map_err(|e| HttpError::bad_request(e.to_string()))?;
        }

        if let Some(net_drv) = merged_labels
            .get("io.oskit.network_driver")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            if net_drv.eq_ignore_ascii_case("tap-vhost") {
                ensure_tap_vhost_available()
                    .map_err(|e| HttpError::bad_request(e.to_string()))?;
            } else if !matches!(
                net_drv.to_ascii_lowercase().as_str(),
                "bridge" | "oskit" | "user"
            ) {
                return Err(HttpError::bad_request(format!(
                    "unsupported network driver `{net_drv}` (expected `bridge` or `tap-vhost`)"
                )));
            }
        }

        let auto_remove = host_cfg.auto_remove.unwrap_or(false);
        let label_ephemeral = merged_labels
            .get("io.oskit.ephemeral")
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
        let ephemeral = auto_remove || label_ephemeral;

        let merged_env = merge_env_lists(&image_rec.config.runtime.env, create_req.env.as_deref());
        let working_dir = create_req
            .working_dir
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| image_rec.config.runtime.workdir.clone());

        let (effective_cmd, path, args, command_display) = resolve_container_command(
            create_req.entrypoint.as_deref(),
            create_req.cmd.as_deref(),
            &image_rec.config.runtime.entrypoint,
            &image_rec.config.runtime.cmd,
        );

        let mounts = self.parse_container_mounts(
            &host_cfg,
            create_req.volumes.as_ref(),
            &image_rec.config.os,
        )?;

        let hostname = create_req
            .hostname
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| id[..12].to_string());
        let tty = create_req.tty.unwrap_or(false);

        let config = ContainerConfig {
            hostname: Some(hostname),
            domainname: create_req.domainname.clone(),
            user: create_req
                .user
                .clone()
                .or_else(|| image_rec.config.runtime.user.clone()),
            attach_stdin: create_req.attach_stdin,
            attach_stdout: create_req.attach_stdout.or(Some(true)),
            attach_stderr: create_req.attach_stderr.or(Some(true)),
            exposed_ports: create_req.exposed_ports.clone(),
            tty: Some(tty),
            open_stdin: create_req.open_stdin,
            stdin_once: create_req.stdin_once,
            env: Some(merged_env),
            cmd: create_req.cmd.clone().or({
                if effective_cmd.is_empty() {
                    None
                } else {
                    Some(effective_cmd)
                }
            }),
            image: Some(image_ref.to_string()),
            volumes: create_req.volumes.clone(),
            working_dir,
            entrypoint: create_req.entrypoint.clone(),
            labels: Some(merged_labels.clone()),
            stop_signal: create_req.stop_signal.clone(),
            stop_timeout: create_req.stop_timeout,
            healthcheck: create_req.healthcheck.clone(),
        };

        // Pre-populate requested network endpoints (e.g. aliases from NetworkingConfig / NetworkMode).
        let mut initial_networks = HashMap::new();
        let net_disabled = create_req.network_disabled.unwrap_or(false)
            || host_cfg
                .network_mode
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("none"));
        if !net_disabled {
            let primary_net_name = match host_cfg.network_mode.as_deref() {
                None | Some("") | Some("default") | Some("bridge") => "bridge".to_string(),
                Some(custom) => custom.to_string(),
            };
            let mut aliases = Vec::new();
            if let Some(ref nc) = create_req.networking_config {
                for (net_k, ep_cfg) in &nc.endpoints_config {
                    let net_aliases = ep_cfg.aliases.clone().unwrap_or_default();
                    if net_k == &primary_net_name || net_k == "default" {
                        aliases.extend(net_aliases);
                    } else {
                        initial_networks.insert(
                            net_k.clone(),
                            PersistedNetworkEndpoint {
                                network_name: net_k.clone(),
                                aliases: net_aliases,
                                ..Default::default()
                            },
                        );
                    }
                }
            }
            initial_networks.insert(
                primary_net_name.clone(),
                PersistedNetworkEndpoint {
                    network_name: primary_net_name,
                    aliases,
                    ..Default::default()
                },
            );
        }

        let container_dir = self.paths.container_dir(&id);
        let io_hub = Arc::new(
            ContainerIoHub::new(&container_dir, tty, None)
                .map_err(|e| HttpError::internal(format!("failed creating container logs: {e}")))?,
        );
        let log_path = io_hub.console_log_path().to_path_buf();

        let platform = req
            .query_param("platform")
            .map(str::to_string)
            .unwrap_or_else(|| {
                format!(
                    "{}/{}",
                    image_rec.config.os, image_rec.config.architecture
                )
            });

        let created_unix = now_unix_secs();
        let created_rfc = now_rfc3339();
        let active_ports = host_cfg.port_bindings.clone().unwrap_or_default();

        let persisted = PersistedContainer {
            id: id.clone(),
            name: name.clone(),
            image: image_ref.to_string(),
            image_id: image_rec.id.clone(),
            platform,
            command_display,
            path,
            args,
            created_unix,
            created_rfc3339: created_rfc,
            started_at: "0001-01-01T00:00:00Z".to_string(),
            finished_at: "0001-01-01T00:00:00Z".to_string(),
            status: "created".to_string(),
            exit_code: 0,
            error: String::new(),
            restart_count: 0,
            pid: None,
            process_start_token: None,
            boot_kind: None,
            vnc_endpoint: None,
            cpus,
            memory_mib,
            root_disk_size_bytes,
            ephemeral,
            auto_remove,
            config,
            host_config: host_cfg,
            mounts,
            networks: initial_networks,
            active_ports,
            log_path,
            health: None,
        };

        {
            let _create_guard = self
                .container_create_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self
                .state_db
                .container_name_exists(&persisted.name)
                .map_err(|e| HttpError::internal(e.to_string()))?
            {
                return Err(HttpError::conflict(format!(
                    "Conflict. The container name \"/{}\" is already in use.",
                    persisted.name
                )));
            }
            self.state_db
                .put_container(&persisted)
                .map_err(|e| HttpError::internal(e.to_string()))?;
        }
        self.io_hubs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), io_hub);

        let mut attrs = merged_labels;
        attrs.insert("image".to_string(), persisted.image.clone());
        attrs.insert("name".to_string(), name);
        self.emit_event("container", "create", &id, attrs);

        HttpResp::json(
            201,
            &ContainerCreateResponse {
                id,
                warnings: Vec::new(),
            },
        )
    }

    fn parse_container_mounts(
        &self,
        host_cfg: &HostConfig,
        declared_volumes: Option<&HashMap<String, serde_json::Value>>,
        guest_os: &str,
    ) -> Result<Vec<PersistedMount>, HttpError> {
        let mut out = Vec::new();
        let mut seen_targets = std::collections::HashSet::new();

        if let Some(ref binds) = host_cfg.binds {
            for bind in binds {
                let parsed = self.parse_single_bind_spec(bind, guest_os)?;
                if seen_targets.insert(parsed.destination.clone()) {
                    out.push(parsed);
                }
            }
        }

        if let Some(ref mounts) = host_cfg.mounts {
            for m in mounts {
                let target = m
                    .target
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| HttpError::bad_request("Mount target is required"))?
                    .to_string();
                if !seen_targets.insert(target.clone()) {
                    continue;
                }
                let src = m.source.clone().unwrap_or_default();
                let mtype = m.r#type.as_deref().unwrap_or("volume");
                let ro = m.read_only.unwrap_or(false);
                if mtype.eq_ignore_ascii_case("bind") || is_host_filesystem_path(&src) {
                    let host_path = PathBuf::from(&src);
                    if !host_path.exists() {
                        fs::create_dir_all(&host_path).map_err(|e| {
                            HttpError::bad_request(format!(
                                "bind source `{}` invalid: {e}",
                                host_path.display()
                            ))
                        })?;
                    }
                    out.push(PersistedMount {
                        kind: PersistedMountKind::BindMount { host_path },
                        source: src,
                        destination: target,
                        read_only: ro,
                        mode: if ro { "ro" } else { "rw" }.to_string(),
                        transport: None,
                    });
                } else {
                    let is_anonymous = src.is_empty();
                    let vol_name = if is_anonymous {
                        format!("vol-{}", &Uuid::new_v4().simple().to_string()[..12])
                    } else {
                        src
                    };
                    self.ensure_volume_exists_for_os(&vol_name, guest_os, is_anonymous)?;
                    let vol_info = self
                        .volume_mgr
                        .inspect_volume(&vol_name)
                        .map_err(|e| HttpError::bad_request(e.to_string()))?;
                    let mode_opt = vol_info
                        .metadata
                        .driver_opts
                        .get("mode")
                        .map(|s| s.as_str())
                        .unwrap_or(if ro { "ro" } else { "rw" });
                    let mode = if ro { "ro" } else { mode_opt }.to_string();
                    out.push(PersistedMount {
                        kind: PersistedMountKind::NamedVolume {
                            volume_name: vol_name.clone(),
                            mode: mode.clone(),
                            anonymous: is_anonymous,
                        },
                        source: vol_info.path.display().to_string(),
                        destination: target,
                        read_only: ro,
                        mode,
                        transport: None,
                    });
                }
            }
        }

        // Materialize anonymous volumes declared in `ContainerCreateRequest.Volumes` (`-v /data`).
        if let Some(vols) = declared_volumes {
            for target_raw in vols.keys() {
                let target = target_raw.trim().to_string();
                if target.is_empty() || !seen_targets.insert(target.clone()) {
                    continue;
                }
                let vol_name = format!("vol-{}", &Uuid::new_v4().simple().to_string()[..16]);
                self.ensure_volume_exists_for_os(&vol_name, guest_os, true)?;
                let vol_info = self
                    .volume_mgr
                    .inspect_volume(&vol_name)
                    .map_err(|e| HttpError::bad_request(e.to_string()))?;
                out.push(PersistedMount {
                    kind: PersistedMountKind::NamedVolume {
                        volume_name: vol_name,
                        mode: "rw".to_string(),
                        anonymous: true,
                    },
                    source: vol_info.path.display().to_string(),
                    destination: target,
                    read_only: false,
                    mode: "rw".to_string(),
                    transport: None,
                });
            }
        }

        Ok(out)
    }

    fn parse_single_bind_spec(
        &self,
        spec: &str,
        guest_os: &str,
    ) -> Result<PersistedMount, HttpError> {
        let (src, dst, opts) = split_docker_bind(spec)
            .ok_or_else(|| HttpError::bad_request(format!("invalid volume bind spec `{spec}`")))?;
        let mut ro = false;
        let mut cow = false;
        let mut cow_ro = false;
        let mut transport: Option<String> = None;
        if let Some(opt_str) = opts {
            for tok in opt_str.split(',') {
                match tok.trim().to_ascii_lowercase().as_str() {
                    "ro" | "readonly" => ro = true,
                    "cow" => cow = true,
                    "cow-ro" | "cow_ro" | "cowro" => cow_ro = true,
                    "virtiofs" => transport = Some("virtiofs".to_string()),
                    "oskitfs" | "oskit-fs" => transport = Some("oskitfs".to_string()),
                    "rw" | "z" | "cached" | "delegated" | "consistent" | "" => {}
                    _ => {}
                }
            }
        }

        if is_host_filesystem_path(src) {
            let host_path = PathBuf::from(src);
            if !host_path.exists() {
                fs::create_dir_all(&host_path).map_err(|e| {
                    HttpError::bad_request(format!(
                        "failed creating host bind path `{}`: {e}",
                        host_path.display()
                    ))
                })?;
            }
            let canon = fs::canonicalize(&host_path).unwrap_or(host_path);
            Ok(PersistedMount {
                source: canon.display().to_string(),
                kind: PersistedMountKind::BindMount { host_path: canon },
                destination: dst.to_string(),
                read_only: ro,
                mode: if ro { "ro" } else { "rw" }.to_string(),
                transport,
            })
        } else {
            self.ensure_named_volume_exists_for_os(src, guest_os)?;
            let vol_info = self
                .volume_mgr
                .inspect_volume(src)
                .map_err(|e| HttpError::bad_request(e.to_string()))?;
            let opt_mode = vol_info
                .metadata
                .driver_opts
                .get("mode")
                .map(|m| m.trim().to_ascii_lowercase());
            let default_cow = opt_mode.as_deref() == Some("cow");
            let default_cow_ro = matches!(opt_mode.as_deref(), Some("cow-ro" | "cow_ro"));
            let mode = if ro {
                "ro"
            } else if cow_ro || default_cow_ro {
                "cow-ro"
            } else if cow || default_cow {
                "cow"
            } else {
                "rw"
            };
            Ok(PersistedMount {
                kind: PersistedMountKind::NamedVolume {
                    volume_name: src.to_string(),
                    mode: mode.to_string(),
                    anonymous: false,
                },
                source: vol_info.path.display().to_string(),
                destination: dst.to_string(),
                read_only: ro,
                mode: mode.to_string(),
                transport: None,
            })
        }
    }

    #[allow(dead_code)]
    pub(crate) fn ensure_named_volume_exists(&self, name: &str) -> Result<(), HttpError> {
        self.ensure_volume_exists_for_os(name, "linux", false)
    }

    pub(crate) fn ensure_named_volume_exists_for_os(
        &self,
        name: &str,
        guest_os: &str,
    ) -> Result<(), HttpError> {
        self.ensure_volume_exists_for_os(name, guest_os, false)
    }

    pub(crate) fn ensure_volume_exists_for_os(
        &self,
        name: &str,
        guest_os: &str,
        anonymous: bool,
    ) -> Result<(), HttpError> {
        if self.volume_mgr.inspect_volume(name).is_ok() {
            return Ok(());
        }
        let fs_type = match guest_os.trim().to_ascii_lowercase().as_str() {
            "windows" => VolumeFsType::Ntfs,
            "darwin" | "macos" => VolumeFsType::Apfs,
            _ => VolumeFsType::Ext4FastCache,
        };
        self.volume_mgr
            .create_volume(
                name,
                VolumeCreateOpts {
                    size_bytes: Some(1024 * 1024 * 1024), // 1 GiB sparse default for auto-created volumes
                    fs_type,
                    ..Default::default()
                },
            )
            .map(|_| ())
            .map_err(|e| HttpError::bad_request(format!("failed creating volume `{name}`: {e}")))?;
        let _ = self.state_db.put_volume(&PersistedVolumeRecord {
            name: name.to_string(),
            driver: "oskit".to_string(),
            labels: HashMap::new(),
            options: HashMap::new(),
            created_rfc3339: now_rfc3339(),
            anonymous,
        });
        Ok(())
    }

    pub(crate) async fn start_container_by_id(
        self: &Arc<Self>,
        id_or_name: &str,
    ) -> Result<(), HttpError> {
        let initial = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;
        let cid = initial.id.clone();

        // Serialize concurrent `POST /containers/{id}/start` calls per container to eliminate
        // TOCTOU races that could otherwise spawn two QEMU VMs against the same instance dir.
        let op_lock = self.container_lock(&cid);
        let _op_guard = op_lock.lock().await;
        self.cancel_pending_restart(&cid);

        let mut container = self
            .state_db
            .find_container(&cid)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;

        if container.status == "running"
            || container.status == "starting"
            || self
                .running
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&cid)
        {
            return Err(HttpError::not_modified("container already started"));
        }

        let prev_status = container.status.clone();
        container.status = "starting".to_string();
        container.error.clear();
        self.state_db
            .put_container(&container)
            .map_err(|e| HttpError::internal(e.to_string()))?;

        match self.start_container_locked(container).await {
            Ok(()) => Ok(()),
            Err(err) => {
                if let Ok(Some(mut rollback)) = self.state_db.find_container(&cid)
                    && rollback.status == "starting"
                {
                    rollback.status = if prev_status == "restarting" {
                        "exited".to_string()
                    } else {
                        prev_status
                    };
                    rollback.error = err.message.clone();
                    let _ = self.state_db.put_container(&rollback);
                }
                Err(err)
            }
        }
    }

    async fn create_external_provider_container(
        self: &Arc<Self>,
        req: &HttpReq,
        create_req: ContainerCreateRequest,
        image_ref: &str,
        local_image: Option<ImageRecord>,
        ext_platform: String,
    ) -> Result<HttpResp, HttpError> {
        let registry = self.discover_external_providers().await;
        let Some(provider) = registry.find_for_platform(&ext_platform) else {
            return Err(self.missing_provider_error(&ext_platform));
        };

        let id = self.alloc_hex64_id();
        let name = match req.query_param("name").map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw_name) => {
                let clean = raw_name.trim_start_matches('/');
                if clean.is_empty() {
                    return Err(HttpError::bad_request("invalid empty container name"));
                }
                if self
                    .state_db
                    .container_name_exists(clean)
                    .map_err(|e| HttpError::internal(e.to_string()))?
                {
                    return Err(HttpError::conflict(format!(
                        "Conflict. The container name \"/{clean}\" is already in use."
                    )));
                }
                clean.to_string()
            }
            None => format!("oskit-{}", &id[..12]),
        };

        let host_cfg = create_req.host_config.clone().unwrap_or_default();
        let default_cpus = local_image
            .as_ref()
            .map(|r| r.config.defaults.cpus)
            .unwrap_or(2)
            .max(1);
        let default_mem = local_image
            .as_ref()
            .map(|r| r.config.defaults.memory_mib)
            .unwrap_or(4096)
            .max(64);
        let cpus = if let Some(nano) = host_cfg.nano_cpus.filter(|&n| n > 0) {
            (((nano + 999_999_999) / 1_000_000_000).max(1)) as u32
        } else if let Some(cnt) = host_cfg.cpu_count.filter(|&c| c > 0) {
            cnt as u32
        } else {
            default_cpus
        };
        let memory_mib = if let Some(mem_bytes) = host_cfg.memory.filter(|&m| m > 0) {
            ((mem_bytes as u64) / (1024 * 1024)).max(64)
        } else {
            default_mem
        };

        let mut merged_labels: HashMap<String, String> = local_image
            .as_ref()
            .map(|r| {
                r.config
                    .runtime
                    .labels
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(ref req_labels) = create_req.labels {
            for (k, v) in req_labels {
                merged_labels.insert(k.clone(), v.clone());
            }
        }
        merged_labels.insert(
            "io.oskit.provider".to_string(),
            provider.capabilities.name.clone(),
        );
        merged_labels.insert(
            "io.oskit.provider.license".to_string(),
            provider.capabilities.license.clone(),
        );

        let base_env = local_image
            .as_ref()
            .map(|r| r.config.runtime.env.as_slice())
            .unwrap_or(&[]);
        let merged_env = merge_env_lists(base_env, create_req.env.as_deref());
        let working_dir = create_req
            .working_dir
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                local_image
                    .as_ref()
                    .and_then(|r| r.config.runtime.workdir.clone())
            });

        let img_ep = local_image
            .as_ref()
            .map(|r| r.config.runtime.entrypoint.as_slice())
            .unwrap_or(&[]);
        let img_cmd = local_image
            .as_ref()
            .map(|r| r.config.runtime.cmd.as_slice())
            .unwrap_or(&[]);
        let (effective_cmd, path, args, command_display) = resolve_container_command(
            create_req.entrypoint.as_deref(),
            create_req.cmd.as_deref(),
            img_ep,
            img_cmd,
        );

        let mounts = self.parse_container_mounts(&host_cfg, create_req.volumes.as_ref(), "linux")?;
        let hostname = create_req
            .hostname
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| id[..12].to_string());
        let tty = create_req.tty.unwrap_or(false);
        let auto_remove = host_cfg.auto_remove.unwrap_or(false);

        let config = ContainerConfig {
            hostname: Some(hostname),
            domainname: create_req.domainname.clone(),
            user: create_req.user.clone(),
            attach_stdin: create_req.attach_stdin,
            attach_stdout: create_req.attach_stdout.or(Some(true)),
            attach_stderr: create_req.attach_stderr.or(Some(true)),
            exposed_ports: create_req.exposed_ports.clone(),
            tty: Some(tty),
            open_stdin: create_req.open_stdin,
            stdin_once: create_req.stdin_once,
            env: Some(merged_env),
            cmd: create_req.cmd.clone().or({
                if effective_cmd.is_empty() {
                    None
                } else {
                    Some(effective_cmd)
                }
            }),
            image: Some(image_ref.to_string()),
            volumes: create_req.volumes.clone(),
            working_dir,
            entrypoint: create_req.entrypoint.clone(),
            labels: Some(merged_labels.clone()),
            stop_signal: create_req.stop_signal.clone(),
            stop_timeout: create_req.stop_timeout,
            healthcheck: create_req.healthcheck.clone(),
        };

        let container_dir = self.paths.container_dir(&id);
        let io_hub = Arc::new(
            ContainerIoHub::new(&container_dir, tty, None)
                .map_err(|e| HttpError::internal(format!("failed creating container logs: {e}")))?,
        );
        let log_path = io_hub.console_log_path().to_path_buf();
        let active_ports = host_cfg.port_bindings.clone().unwrap_or_default();
        let image_id = local_image
            .as_ref()
            .map(|r| r.id.clone())
            .unwrap_or_else(|| format!("external:{image_ref}"));

        let persisted = PersistedContainer {
            id: id.clone(),
            name: name.clone(),
            image: image_ref.to_string(),
            image_id,
            platform: ext_platform,
            command_display,
            path,
            args,
            created_unix: now_unix_secs(),
            created_rfc3339: now_rfc3339(),
            started_at: "0001-01-01T00:00:00Z".to_string(),
            finished_at: "0001-01-01T00:00:00Z".to_string(),
            status: "created".to_string(),
            exit_code: 0,
            error: String::new(),
            restart_count: 0,
            pid: None,
            process_start_token: None,
            boot_kind: Some(format!("external-provider:{}", provider.capabilities.name)),
            vnc_endpoint: None,
            cpus,
            memory_mib,
            root_disk_size_bytes: None,
            ephemeral: auto_remove,
            auto_remove,
            config,
            host_config: host_cfg,
            mounts,
            networks: HashMap::new(),
            active_ports,
            log_path,
            health: None,
        };

        {
            let _create_guard = self
                .container_create_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self
                .state_db
                .container_name_exists(&persisted.name)
                .map_err(|e| HttpError::internal(e.to_string()))?
            {
                return Err(HttpError::conflict(format!(
                    "Conflict. The container name \"/{}\" is already in use.",
                    persisted.name
                )));
            }
            self.state_db
                .put_container(&persisted)
                .map_err(|e| HttpError::internal(e.to_string()))?;
        }
        self.io_hubs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), io_hub);

        let mut attrs = merged_labels;
        attrs.insert("image".to_string(), persisted.image.clone());
        attrs.insert("name".to_string(), name);
        self.emit_event("container", "create", &id, attrs);

        HttpResp::json(
            201,
            &ContainerCreateResponse {
                id,
                warnings: Vec::new(),
            },
        )
    }

    async fn start_external_provider_container(
        self: &Arc<Self>,
        mut container: PersistedContainer,
    ) -> Result<(), HttpError> {
        let io_hub = self.get_or_create_io_hub(&container)?;
        io_hub.reset_for_start();

        let existing = self
            .external_runtimes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&container.id)
            .cloned();

        let (ext_rt, info, supports_forward) = if let Some(ext) = existing {
            let info = ext
                .client
                .instance_start(&container.id)
                .await
                .map_err(|e| {
                    HttpError::internal(format!(
                        "external provider `{}` instance.start failed: {e}",
                        ext.provider_name
                    ))
                })?;
            *ext.info.lock().await = info.clone();
            (ext, info, false)
        } else {
            let registry = self.discover_external_providers().await;
            let Some(provider) = registry.find_for_platform(&container.platform) else {
                return Err(self.missing_provider_error(&container.platform));
            };
            let client = Arc::new(
                ExternalProviderClient::spawn(
                    &provider.binary_path,
                    &[],
                    DEFAULT_PROVIDER_RPC_TIMEOUT,
                )
                .map_err(|e| {
                    HttpError::internal(format!(
                        "failed spawning external provider `{}` ({}): {e}",
                        provider.capabilities.name,
                        provider.binary_path.display()
                    ))
                })?,
            );

            let mut ports = Vec::new();
            if let Some(ref pb_map) = container.host_config.port_bindings {
                for (port_proto, bindings_opt) in pb_map {
                    if let Some((guest_port, proto)) = parse_port_proto(port_proto)
                        && let Some(bindings) = bindings_opt
                    {
                        let proto_s = match proto {
                            Protocol::Tcp => "tcp",
                            Protocol::Udp => "udp",
                        };
                        for b in bindings {
                            let host_port = b
                                .host_port
                                .as_deref()
                                .and_then(|s| s.parse::<u16>().ok())
                                .unwrap_or(0);
                            ports.push(ProviderPortMapping {
                                host_ip: b.host_ip.clone().filter(|s| !s.is_empty()),
                                host_port,
                                guest_port,
                                protocol: Some(proto_s.to_string()),
                            });
                        }
                    }
                }
            }

            let mounts: Vec<ProviderMountSpec> = container
                .mounts
                .iter()
                .map(|m| ProviderMountSpec {
                    source: m.source.clone(),
                    target: m.destination.clone(),
                    read_only: m.read_only,
                })
                .collect();

            let env_pairs = parse_env_pairs(container.config.env.as_deref().unwrap_or(&[]));
            let image_or_fw = self
                .image_db
                .inspect(&container.image_id)
                .ok()
                .and_then(|rec| self.resolve_image_base_raw(&rec).ok())
                .map(|p| p.display().to_string())
                .or_else(|| Some(container.image.clone()));

            let create_req = ProviderInstanceCreateRequest {
                instance_id: container.id.clone(),
                platform: container.platform.clone(),
                image_or_firmware_path: image_or_fw,
                cpus: Some(container.cpus),
                memory_mib: Some(container.memory_mib),
                ports,
                mounts,
                env: env_pairs,
                extra: json!({
                    "name": container.name,
                    "image": container.image,
                    "labels": container.config.labels,
                }),
            };

            if let Err(err) = client.instance_create(&create_req).await {
                client.shutdown().await;
                return Err(HttpError::internal(format!(
                    "external provider `{}` instance.create failed: {err}",
                    provider.capabilities.name
                )));
            }

            let info = match client.instance_start(&container.id).await {
                Ok(i) => i,
                Err(err) => {
                    let _ = client.instance_destroy(&container.id).await;
                    client.shutdown().await;
                    return Err(HttpError::internal(format!(
                        "external provider `{}` instance.start failed: {err}",
                        provider.capabilities.name
                    )));
                }
            };

            let ext = Arc::new(ExternalProviderRuntime {
                provider_name: provider.capabilities.name.clone(),
                provider_license: provider.capabilities.license.clone(),
                binary_path: provider.binary_path.clone(),
                client,
                info: AsyncMutex::new(info.clone()),
            });
            self.external_runtimes
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(container.id.clone(), Arc::clone(&ext));
            (ext, info, provider.capabilities.supports_forward)
        };

        let mut updated_ports = container.host_config.port_bindings.clone().unwrap_or_default();
        if supports_forward && let Some(ref pb_map) = container.host_config.port_bindings {
            for (port_proto, bindings_opt) in pb_map {
                let Some((guest_port, proto)) = parse_port_proto(port_proto) else {
                    continue;
                };
                let Some(bindings) = bindings_opt else {
                    continue;
                };
                let proto_s = match proto {
                    Protocol::Tcp => "tcp",
                    Protocol::Udp => "udp",
                };
                let mut bound = Vec::with_capacity(bindings.len());
                for b in bindings {
                    let req_port = b
                        .host_port
                        .as_deref()
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(0);
                    let fwd_req = ProviderForwardRequest {
                        instance_id: container.id.clone(),
                        host_ip: b.host_ip.clone().filter(|s| !s.is_empty()),
                        host_port: req_port,
                        guest_port,
                        protocol: Some(proto_s.to_string()),
                    };
                    if let Ok(res) = ext_rt.client.instance_forward(&fwd_req).await {
                        bound.push(PortBinding {
                            host_ip: Some(res.host_addr),
                            host_port: Some(res.host_port.to_string()),
                        });
                    }
                }
                if !bound.is_empty() {
                    updated_ports.insert(port_proto.clone(), Some(bound));
                }
            }
        }

        let pid = ext_rt.client.pid().await;
        container.status = "running".to_string();
        container.started_at = now_rfc3339();
        container.finished_at = "0001-01-01T00:00:00Z".to_string();
        container.exit_code = 0;
        container.error.clear();
        container.pid = pid;
        container.process_start_token = pid.and_then(read_process_start_token);
        container.boot_kind = Some(format!("external-provider:{}", ext_rt.provider_name));
        container.active_ports = updated_ports;
        self.state_db
            .put_container(&container)
            .map_err(|e| HttpError::internal(e.to_string()))?;

        if let Some(ref ep) = info.endpoint {
            io_hub.append_output(
                StreamType::Stdout,
                Bytes::from(format!(
                    "[external-provider:{}] instance started (endpoint={ep})\n",
                    ext_rt.provider_name
                )),
            );
        }

        let mut start_attrs = container.config.labels.clone().unwrap_or_default();
        start_attrs.insert("image".to_string(), container.image.clone());
        start_attrs.insert("name".to_string(), container.name.clone());
        start_attrs.insert("provider".to_string(), ext_rt.provider_name.clone());
        self.emit_event("container", "start", &container.id, start_attrs);
        Ok(())
    }

    async fn start_container_locked(
        self: &Arc<Self>,
        mut container: PersistedContainer,
    ) -> Result<(), HttpError> {
        if is_external_provider_platform(&container.platform) {
            return self.start_external_provider_container(container).await;
        }

        let image_rec = self
            .image_db
            .inspect(&container.image_id)
            .or_else(|_| self.image_db.inspect(&container.image))
            .map_err(|_| {
                HttpError::not_found(format!("No such image: {}", container.image))
            })?;

        let io_hub = self.get_or_create_io_hub(&container)?;
        io_hub.reset_for_start();

        let mut base_spec = self.build_vm_spec_for_image(
            &container.id,
            &image_rec,
            container.cpus,
            container.memory_mib,
            container.root_disk_size_bytes,
            container.ephemeral || container.auto_remove,
        )?;
        base_spec.hostname = container.config.hostname.clone();
        base_spec.env = parse_env_pairs(container.config.env.as_deref().unwrap_or(&[]));
        if let Some(labels) = container.config.labels.as_ref() {
            if let Some(raw_vnc) = labels
                .get("io.oskit.vnc")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                base_spec.vnc = Some(
                    VncConfig::parse_spec(raw_vnc)
                        .map_err(|e| HttpError::bad_request(format!("invalid io.oskit.vnc: {e}")))?,
                );
            }
            if let Some(bus) = labels.get("io.oskit.disk_bus") {
                base_spec.cold_disk_bus = ColdDiskBus::parse(bus);
            }
            if let Some(nic) = labels.get("io.oskit.nic") {
                base_spec.nic_model = NicModel::parse(nic);
            }
            if let Some(tr) = labels.get("io.oskit.agent_transport") {
                base_spec.agent_transport = AgentTransportKind::parse(tr);
            }
            if let Some(raw_tier) = labels
                .get("io.oskit.tier")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                base_spec.tier_policy = TierPolicy::from_str(raw_tier)
                    .map_err(|e| HttpError::bad_request(e.to_string()))?;
            }
            if labels
                .get("io.oskit.requires_full_kernel")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
            {
                base_spec.requires_full_kernel = true;
            }
            if labels
                .get("io.oskit.forkable")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
            {
                base_spec.forkable = true;
            }
            if labels
                .get("io.oskit.mem_merge")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
            {
                base_spec.mem_merge = true;
            }
        }

        // Preserve any existing modified instance disk (e.g. cold-forked root disk or a stopped
        // container being restarted) by staging it as the cold-boot seed disk.
        let container_inst_dir = self.vm_mgr.instances_dir().join(&container.id);
        let staged_existing = StagedExistingDisk::prepare(&container_inst_dir)?;
        let has_existing_instance_disk = staged_existing.is_some();
        if let Some(ref staged) = staged_existing {
            base_spec.base_raw_disk = Some(staged.seed_path.clone());
        }

        let resolved_plan = self
            .vm_mgr
            .resolve_plan_for_spec(&base_spec)
            .map_err(|e| HttpError::bad_request(e.to_string()))?;
        let is_tier2 = resolved_plan.execution_tier() == ExecutionTier::Tier2UserspaceMicroVm;

        // Check whether a SharedRam CoW warmup snapshot is available for `(image_id, guest, cpus, memory_mib)`.
        let snap_key = self
            .vm_mgr
            .snapshot_key_for(&base_spec)
            .map_err(|e| HttpError::bad_request(e.to_string()))?;
        let has_warm_snapshot = self
            .vm_mgr
            .snapshots()
            .inspect_snapshot(&snap_key)
            .ok()
            .flatten()
            .is_some();

        // 1. Acquire L2 Named Block Volume leases & L3 HostFsServer mounts.
        let mut volume_leases: Vec<VolumeLease> = Vec::new();
        let mut raw_vol_mounts: Vec<(oskit_store::DiskAttachment, MountSpec)> = Vec::new();
        let mut bind_mounts: Vec<HostBindMountAttachment> = Vec::new();

        let storage_opt_bind = container
            .host_config
            .storage_opt
            .as_ref()
            .and_then(|m| m.get("bind"))
            .map(|s| s.trim());
        let label_bind = container
            .config
            .labels
            .as_ref()
            .and_then(|m| m.get("io.oskit.bind"))
            .map(|s| s.trim());
        let default_virtiofs = storage_opt_bind
            .or(label_bind)
            .is_some_and(|v| v.eq_ignore_ascii_case("virtiofs"));
        let target_is_linux = is_linux_family_os(&image_rec.config.os);

        for pm in &container.mounts {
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
                        &container.id,
                        mount_mode,
                        container.cpus,
                        container.ephemeral,
                    ) {
                        Ok(l) => l,
                        Err(e) => return Err(HttpError::conflict(e.to_string())),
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
                        serial: Some(lease.attachment.serial.clone()),
                        target: pm.destination.clone(),
                        fs_type: fs_type_str,
                        options: Vec::new(),
                        read_only: pm.read_only,
                    };
                    raw_vol_mounts.push((lease.attachment.clone(), mspec));
                    volume_leases.push(lease);
                }
                PersistedMountKind::BindMount { host_path } => {
                    let vol_id = bind_mounts.len() as u32;
                    let server = Arc::new(
                        HostFsServer::new(host_path, pm.read_only)
                            .map_err(|e| HttpError::bad_request(e.to_string()))?,
                    );
                    let mut spec = BindMountSpec::new(
                        host_path.clone(),
                        pm.destination.clone(),
                        pm.read_only,
                        target_is_linux,
                    );
                    // Keep `oskit-fs` as default for zero-PCI warm snapshots and all guest OSes.
                    // Switch to embedded `vhost-user-fs` (`virtiofs`) when explicitly requested on Linux guests.
                    let want_virtiofs = match pm.transport.as_deref() {
                        Some(t) if t.eq_ignore_ascii_case("virtiofs") => true,
                        Some(t) if t.eq_ignore_ascii_case("oskitfs") || t.eq_ignore_ascii_case("oskit-fs") => false,
                        _ => default_virtiofs,
                    };
                    spec.transport = if want_virtiofs
                        && cfg!(any(target_os = "linux", target_os = "macos"))
                        && target_is_linux
                    {
                        BindMountTransport::VhostUserFs
                    } else {
                        BindMountTransport::OskitFs
                    };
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
        base_spec.bind_mounts = bind_mounts;

        // 2. Attach container to `oskit-net` virtual switch, register Split-Horizon DNS,
        //    and bind `-p` host port forwarders.
        let mut attached_networks: Vec<Arc<VirtualNetwork>> = Vec::new();
        let mut vm_attachments = Vec::new();
        let mut tap_handles: Vec<TapVhostHandle> = Vec::new();
        let mut updated_net_endpoints: HashMap<String, PersistedNetworkEndpoint> = HashMap::new();
        let mut updated_ports: HashMap<String, Option<Vec<PortBinding>>> =
            container.host_config.port_bindings.clone().unwrap_or_default();
        let mut primary_net_cfg: Option<NetConfig> = None;

        let label_wants_tap = container
            .config
            .labels
            .as_ref()
            .and_then(|l| l.get("io.oskit.network_driver"))
            .is_some_and(|d| d.trim().eq_ignore_ascii_case("tap-vhost"));

        let net_names: Vec<(String, Vec<String>)> = container
            .networks
            .iter()
            .map(|(k, v)| (k.clone(), v.aliases.clone()))
            .collect();

        for (idx, (net_key, mut aliases)) in net_names.into_iter().enumerate() {
            let vnet = self
                .net_mgr
                .get_network(&net_key)
                .ok_or_else(|| HttpError::not_found(format!("network `{net_key}` not found")))?;
            let net_is_tap = label_wants_tap
                || self
                    .state_db
                    .find_network(vnet.name())
                    .ok()
                    .flatten()
                    .is_some_and(|pn| pn.driver.eq_ignore_ascii_case("tap-vhost"));
            if net_is_tap
                && let Err(e) = ensure_tap_vhost_available() {
                    for net in &attached_networks {
                        net.detach_vm(&container.id).await;
                    }
                    self.finalize_volume_leases(volume_leases, false);
                    return Err(HttpError::bad_request(e.to_string()));
                }
            let short_id = container.id[..12].to_string();
            if !aliases.contains(&short_id) {
                aliases.push(short_id);
            }
            // Generate deterministic unique MAC before IP allocation using container ID + index,
            // or allocate IP via attach_vm with locally administered MAC.
            let mac = mac_from_container_id(&container.id, idx as u8);
            let _ = mac_for_ip;
            let vm_att = match vnet.attach_vm(VmEndpointConfig {
                vm_id: container.id.clone(),
                name: container.name.clone(),
                mac,
                ip: None,
                aliases: aliases.clone(),
            }) {
                Ok(a) => a,
                Err(e) => {
                    for net in &attached_networks {
                        net.detach_vm(&container.id).await;
                    }
                    self.finalize_volume_leases(volume_leases, false);
                    return Err(HttpError::conflict(e.to_string()));
                }
            };

            let ip = vm_att.ip();
            let prefix_len = vm_att.subnet().prefix_len() as i64;
            let gw = vm_att.gateway_ip();

            if net_is_tap {
                let mut tap_cfg = TapVhostConfig::new(mac);
                tap_cfg.mtu = vm_att.mtu();
                tap_cfg.queues = (container.cpus.clamp(1, 8)) as u16;
                match prepare_tap_vhost(&tap_cfg) {
                    Ok(th) => {
                        base_spec.networks.push(th.attachment().clone());
                        tap_handles.push(th);
                    }
                    Err(e) => {
                        for net in &attached_networks {
                            net.detach_vm(&container.id).await;
                        }
                        vnet.detach_vm(&container.id).await;
                        self.finalize_volume_leases(volume_leases, false);
                        return Err(HttpError::bad_request(e.to_string()));
                    }
                }
            }

            if idx == 0 {
                primary_net_cfg = Some(NetConfig {
                    iface: target_is_linux.then(|| "eth0".to_string()),
                    mac: Some(format_mac(mac)),
                    ip_cidr: Some(format!("{ip}/{prefix_len}")),
                    gateway: Some(gw.to_string()),
                    dns: vec![gw.to_string()],
                    mtu: Some(vm_att.mtu() as u32),
                });

                // Bind `-p` PortBindings on primary network!
                if let Some(ref pb_map) = container.host_config.port_bindings {
                    for (port_proto, bindings_opt) in pb_map {
                        let Some((guest_port, proto)) = parse_port_proto(port_proto) else {
                            continue;
                        };
                        let Some(bindings) = bindings_opt else {
                            continue;
                        };
                        let mut bound_list = Vec::with_capacity(bindings.len());
                        for b in bindings {
                            let host_ip: IpAddr = b
                                .host_ip
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .unwrap_or("0.0.0.0")
                                .parse()
                                .unwrap_or_else(|_| IpAddr::from([0, 0, 0, 0]));
                            let req_port: u16 = b
                                .host_port
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .unwrap_or("0")
                                .parse()
                                .unwrap_or(0);
                            let bound = match vm_att
                                .add_port_forward(host_ip, req_port, guest_port, proto)
                                .await
                            {
                                Ok(bf) => bf,
                                Err(e) => {
                                    for net in &attached_networks {
                                        net.detach_vm(&container.id).await;
                                    }
                                    vnet.detach_vm(&container.id).await;
                                    return Err(HttpError::internal(format!(
                                        "port forward bind failed for {port_proto}: {e}"
                                    )));
                                }
                            };
                            bound_list.push(PortBinding {
                                host_ip: Some(bound.actual_host_addr.ip().to_string()),
                                host_port: Some(bound.actual_host_addr.port().to_string()),
                            });
                        }
                        updated_ports.insert(port_proto.clone(), Some(bound_list));
                    }
                }
            }

            updated_net_endpoints.insert(
                vnet.name().to_string(),
                PersistedNetworkEndpoint {
                    network_id: vnet.id().to_string(),
                    network_name: vnet.name().to_string(),
                    endpoint_id: format!("ep-{}-{idx}", &container.id[..16]),
                    ip_address: ip.to_string(),
                    ip_prefix_len: prefix_len,
                    gateway: gw.to_string(),
                    mac_address: format_mac(mac),
                    aliases,
                },
            );
            attached_networks.push(vnet);
            if !net_is_tap {
                vm_attachments.push(vm_att);
            }
        }

        base_spec.guest_net_config = primary_net_cfg;

        // 3. Boot VM: prefer SharedRam `boot_warm` whenever a matching snapshot exists and
        //    at most one NIC is attached (matching the snapshot's baked template `virtio-net-pci`
        //    while live-connecting `oskit-net` for `host.oskit.internal`, DNS, `-p`, and custom nets).
        let _ = is_tier2;
        let has_vhost_fs = base_spec
            .bind_mounts
            .iter()
            .any(|m| m.spec.transport == BindMountTransport::VhostUserFs);
        let non_linux_vol_needs_cold = !target_is_linux
            && raw_vol_mounts.iter().any(|(att, m)| {
                att.virtual_size_bytes != oskit_store::DEFAULT_VOLUME_SIZE_BYTES
                    || ((image_rec.config.os.eq_ignore_ascii_case("macos")
                        || image_rec.config.os.eq_ignore_ascii_case("darwin"))
                        && (att.readonly || m.read_only))
            });
        let prefer_warm = has_warm_snapshot
            && !has_existing_instance_disk
            && tap_handles.is_empty()
            && vm_attachments.len() <= 1
            && base_spec.vnc.is_none()
            && !has_vhost_fs
            && !non_linux_vol_needs_cold;

        let mut stream_handles: Vec<StreamServerHandle> = Vec::new();
        let mut standby_activated = false;
        let running_vm = if prefer_warm {
            let mut warm_spec = base_spec.clone();
            warm_spec.volumes = raw_vol_mounts
                .iter()
                .map(|(att, m)| {
                    let mut warm_m = m.clone();
                    warm_m.serial = None; // snapshot restore assigns `oskit-slot-01..N`
                    AttachedVolumeSpec {
                        attachment: att.clone(),
                        mount: Some(warm_m),
                    }
                })
                .collect();
            let inst_dir = self.vm_mgr.instances_dir().join(&warm_spec.vm_id);
            let _ = fs::create_dir_all(&inst_dir);
            let mut primary_net_backend = None;
            if let Some(att) = vm_attachments.first() {
                #[cfg(unix)]
                {
                    let direct_sock = inst_dir.join("net0.sock");
                    let sock = if direct_sock.as_os_str().len() < 95 {
                        direct_sock
                    } else {
                        self.paths.run_dir().join(format!(
                            "{}-n0.s",
                            &container.id[..container.id.len().min(12)]
                        ))
                    };
                    if sock.as_os_str().len() < 95
                        && let Ok((backend, handle)) = att.serve_unix_stream(&sock)
                    {
                        stream_handles.push(handle);
                        primary_net_backend = Some(backend);
                    }
                }
                if primary_net_backend.is_none()
                    && let Ok((backend, handle)) = att.serve_tcp_stream(0).await
                {
                    stream_handles.push(handle);
                    primary_net_backend = Some(backend);
                }
                if let Some(ref backend) = primary_net_backend {
                    warm_spec.networks.push(backend.clone());
                }
            }

            // Fast path: try popping a pre-warmed paused StandbyVm from matching standby pool.
            let standby_eligible =
                warm_spec.tier_policy == TierPolicy::Auto && !warm_spec.requires_full_kernel;
            let standby_key = StandbyPoolKey {
                image_id: image_rec.id.clone(),
                cpus: container.cpus,
                memory_mib: container.memory_mib,
                mem_merge: warm_spec.mem_merge,
            };
            let popped_standby = if standby_eligible {
                self.try_pop_standby_vm(&standby_key).await
            } else {
                None
            };

            let standby_vm_opt = if let Some(sb_vm) = popped_standby {
                let target_root_sz = warm_spec
                    .root_disk_size_bytes
                    .unwrap_or(sb_vm.snapshot_meta().root_disk_size_bytes);
                let root_disk_res = if let Some(ref base_raw) = warm_spec.base_raw_disk {
                    RootDiskManager::new()
                        .prepare_root_disk(&RootDiskPrepareOpts {
                            base_raw: base_raw.clone(),
                            instance_dir: inst_dir.clone(),
                            target_size_bytes: Some(target_root_sz),
                            vcpus: warm_spec.cpus,
                            ephemeral: warm_spec.ephemeral,
                            strategy: warm_spec.overlay_strategy,
                        })
                        .map(|mut d| {
                            d.serial = ROOT_DISK_SERIAL.to_string();
                            Some(d)
                        })
                } else {
                    Ok(None)
                };
                match root_disk_res {
                    Ok(root_disk) => {
                        let data_vols = warm_spec.volumes.clone();
                        let t_act = Instant::now();
                        let act_res = {
                            let _boot_permit = self
                                .boot_semaphore
                                .acquire()
                                .await
                                .map_err(|_| HttpError::internal("boot semaphore closed"))?;
                            self.vm_mgr
                                .activate_standby(
                                    sb_vm,
                                    &warm_spec,
                                    root_disk,
                                    data_vols,
                                    primary_net_backend.clone(),
                                )
                                .await
                        };
                        match act_res {
                            Ok(vm) => {
                                let act_ms = t_act.elapsed().as_millis() as u64;
                                self.record_standby_hit(&standby_key, act_ms).await;
                                standby_activated = true;
                                Some(vm)
                            }
                            Err(act_err) => {
                                warn!(
                                    container_id = %container.id,
                                    error = %act_err,
                                    "standby VM activation failed; falling back to boot_warm"
                                );
                                None
                            }
                        }
                    }
                    Err(disk_err) => {
                        let mut sb_vm = sb_vm;
                        let _ = sb_vm.kill().await;
                        warn!(
                            container_id = %container.id,
                            error = %disk_err,
                            "standby root disk prepare failed; falling back to boot_warm"
                        );
                        None
                    }
                }
            } else {
                None
            };

            if let Some(vm) = standby_vm_opt {
                vm
            } else {
                let warm_boot_res = {
                    let _boot_permit = self
                        .boot_semaphore
                        .acquire()
                        .await
                        .map_err(|_| HttpError::internal("boot semaphore closed"))?;
                    self.vm_mgr.boot_warm(warm_spec).await
                };
                match warm_boot_res {
                    Ok(vm) => vm,
                    Err(warm_err) => {
                        for h in stream_handles.drain(..) {
                            h.shutdown().await;
                        }
                        warn!(
                            container_id = %container.id,
                            error = %warm_err,
                            "boot_warm failed; seamlessly falling back to boot_cold"
                        );
                        match self
                            .boot_cold_with_networks(
                                base_spec,
                                &raw_vol_mounts,
                                &vm_attachments,
                                &mut stream_handles,
                            )
                            .await
                        {
                            Ok(vm) => vm,
                            Err(e) => {
                                if let Some(staged) = staged_existing {
                                    staged.rollback_on_failure();
                                }
                                for h in stream_handles.drain(..) {
                                    h.shutdown().await;
                                }
                                for net in &attached_networks {
                                    net.detach_vm(&container.id).await;
                                }
                                self.finalize_volume_leases(volume_leases, false);
                                return Err(e);
                            }
                        }
                    }
                }
            }
        } else {
            match self
                .boot_cold_with_networks(
                    base_spec,
                    &raw_vol_mounts,
                    &vm_attachments,
                    &mut stream_handles,
                )
                .await
            {
                Ok(vm) => vm,
                Err(e) => {
                    if let Some(staged) = staged_existing {
                        staged.rollback_on_failure();
                    }
                    for h in stream_handles.drain(..) {
                        h.shutdown().await;
                    }
                    for net in &attached_networks {
                        net.detach_vm(&container.id).await;
                    }
                    self.finalize_volume_leases(volume_leases, false);
                    return Err(e);
                }
            }
        };

        if let Some(staged) = staged_existing {
            staged.on_boot_success(running_vm.root_disk().map(|d| d.format));
        }

        let pid = running_vm.pid();
        let start_token = pid.and_then(read_process_start_token);
        let execution_tier = running_vm.accel_plan().execution_tier();
        let boot_kind_str = if standby_activated {
            "standby".to_string()
        } else {
            match running_vm.boot_kind() {
                BootKind::Cold => "cold",
                BootKind::WarmSnapshot => "warm_snapshot",
                BootKind::ColdFallback => "cold_fallback",
            }
            .to_string()
        };
        let vnc_endpoint = running_vm.vnc_endpoint().map(str::to_string);
        let agent = running_vm.agent().cloned();

        let initial_health = container
            .config
            .healthcheck
            .as_ref()
            .and_then(|hc| hc.test.as_deref())
            .and_then(|test| build_healthcheck_command(test, &image_rec.config.os))
            .map(|_| Health {
                status: "starting".to_string(),
                failing_streak: 0,
                log: Vec::new(),
            });

        container.status = "running".to_string();
        container.started_at = now_rfc3339();
        container.finished_at = "0001-01-01T00:00:00Z".to_string();
        container.exit_code = 0;
        container.error.clear();
        container.pid = pid;
        container.process_start_token = start_token;
        container.boot_kind = Some(boot_kind_str);
        container.vnc_endpoint = vnc_endpoint;
        container.networks = updated_net_endpoints;
        container.active_ports = updated_ports;
        container.health = initial_health;
        self.state_db
            .put_container(&container)
            .map_err(|e| HttpError::internal(e.to_string()))?;

        let now_ms = now_unix_millis();
        let (health_stop, health_stop_rx) = watch::channel(false);
        let (finalized_done, _) = watch::channel(false);
        let runtime = Arc::new(ActiveContainerRuntime {
            vm: Arc::new(AsyncMutex::new(running_vm)),
            agent: agent.clone(),
            volume_leases: Mutex::new(volume_leases),
            stream_handles: AsyncMutex::new(stream_handles),
            tap_handles: Mutex::new(tap_handles),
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
            .insert(container.id.clone(), Arc::clone(&runtime));

        let mut start_attrs = container.config.labels.clone().unwrap_or_default();
        start_attrs.insert("image".to_string(), container.image.clone());
        start_attrs.insert("name".to_string(), container.name.clone());
        self.emit_event("container", "start", &container.id, start_attrs);

        // 4. Launch Healthcheck background probe loop if configured.
        if let (Some(hc), Some(ag)) = (container.config.healthcheck.clone(), agent.clone())
            && let Some(test) = hc.test.as_deref()
            && let Some(cmd) = build_healthcheck_command(test, &image_rec.config.os)
        {
            self.spawn_healthcheck_loop(
                container.id.clone(),
                hc,
                cmd,
                container.config.env.clone().unwrap_or_default(),
                container.config.working_dir.clone(),
                container.config.user.clone(),
                ag,
                Arc::clone(&runtime),
                health_stop_rx,
            );
        }

        // 5. Launch main process inside guest (if configured) or supervise long-lived OS VM.
        let main_cmd = compute_guest_main_command(&container, &image_rec);
        self.spawn_container_supervisor(container, runtime, io_hub, agent, main_cmd)
            .await?;

        Ok(())
    }

    async fn boot_cold_with_networks(
        &self,
        mut spec: VmSpec,
        raw_vol_mounts: &[(oskit_store::DiskAttachment, MountSpec)],
        vm_attachments: &[oskit_net::VmAttachment],
        stream_handles: &mut Vec<StreamServerHandle>,
    ) -> Result<RunningVm, HttpError> {
        spec.volumes = raw_vol_mounts
            .iter()
            .map(|(att, m)| {
                let mut m_cold = m.clone();
                m_cold.serial = Some(att.serial.clone());
                AttachedVolumeSpec {
                    attachment: att.clone(),
                    mount: Some(m_cold),
                }
            })
            .collect();

        let inst_dir = self.vm_mgr.instances_dir().join(&spec.vm_id);
        let _ = fs::create_dir_all(&inst_dir);

        for (idx, att) in vm_attachments.iter().enumerate() {
            #[cfg(not(unix))]
            let _ = idx;
            #[cfg(unix)]
            {
                let direct_sock = inst_dir.join(format!("net{idx}.sock"));
                let sock = if direct_sock.as_os_str().len() < 95 {
                    direct_sock
                } else {
                    self.paths.run_dir().join(format!(
                        "{}-n{idx}.s",
                        &spec.vm_id[..spec.vm_id.len().min(12)]
                    ))
                };
                if sock.as_os_str().len() < 95 {
                    let (backend, handle) = att
                        .serve_unix_stream(&sock)
                        .map_err(|e| HttpError::internal(format!("net stream bind failed: {e}")))?;
                    spec.networks.push(backend);
                    stream_handles.push(handle);
                    continue;
                }
            }
            let (backend, handle) = att
                .serve_tcp_stream(0)
                .await
                .map_err(|e| HttpError::internal(format!("net TCP stream bind failed: {e}")))?;
            spec.networks.push(backend);
            stream_handles.push(handle);
        }

        let _boot_permit = self
            .boot_semaphore
            .acquire()
            .await
            .map_err(|_| HttpError::internal("boot semaphore closed"))?;
        self.vm_mgr
            .boot_cold(spec)
            .await
            .map_err(|e| HttpError::internal(format!("VM cold boot failed: {e}")))
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_healthcheck_loop(
        self: &Arc<Self>,
        cid: String,
        hc: oskit_client::HealthConfig,
        cmd: Vec<String>,
        env_list: Vec<String>,
        workdir: Option<String>,
        user: Option<String>,
        agent: Arc<AgentClient>,
        runtime: Arc<ActiveContainerRuntime>,
        mut stop_rx: watch::Receiver<bool>,
    ) {
        let engine = Arc::clone(self);
        let interval = hc
            .interval
            .filter(|&v| v > 0)
            .map(|ns| Duration::from_nanos(ns as u64).max(Duration::from_millis(100)))
            .unwrap_or(Duration::from_secs(30));
        let start_interval = hc
            .start_interval
            .filter(|&v| v > 0)
            .map(|ns| Duration::from_nanos(ns as u64).max(Duration::from_millis(100)));
        let timeout = hc
            .timeout
            .filter(|&v| v > 0)
            .map(|ns| Duration::from_nanos(ns as u64).max(Duration::from_millis(100)))
            .unwrap_or(Duration::from_secs(30));
        let retries = hc.retries.filter(|&v| v > 0).unwrap_or(3);
        let start_period = hc
            .start_period
            .filter(|&v| v > 0)
            .map(|ns| Duration::from_nanos(ns as u64))
            .unwrap_or(Duration::ZERO);
        let env_pairs = parse_env_pairs(&env_list);

        tokio::spawn(async move {
            let mut tracker = HealthTracker::new(retries, start_period);
            let started = runtime.started_instant;

            loop {
                let sleep_dur = if tracker.state.status == "starting"
                    && started.elapsed() < start_period
                {
                    start_interval.unwrap_or(interval)
                } else {
                    interval
                };

                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = engine.patrol_shutdown.notified() => break,
                    _ = tokio::time::sleep(sleep_dur) => {}
                }

                if runtime.finalized.load(Ordering::SeqCst) || *stop_rx.borrow() {
                    break;
                }

                // Skip probes while paused.
                if let Ok(Some(rec)) = engine.state_db.find_container(&cid)
                    && rec.status == "paused"
                {
                    continue;
                }

                let probe_start = now_rfc3339();
                let probe_fut = async {
                    let mut handle = agent
                        .exec_start(&ProtoExecStartRequest {
                            cmd: cmd.clone(),
                            env: env_pairs.clone(),
                            workdir: workdir.clone(),
                            user: user.clone(),
                            tty: false,
                            cols: 80,
                            rows: 24,
                            stdin: false,
                        })
                        .await
                        .map_err(|e| e.to_string())?;
                    let mut out_buf = Vec::new();
                    while let Some(chunk) = handle.output_rx.recv().await {
                        let data = match chunk {
                            VmmExecOutput::Stdout(b) | VmmExecOutput::Stderr(b) => b,
                        };
                        if out_buf.len() < 4096 {
                            let take = (4096 - out_buf.len()).min(data.len());
                            out_buf.extend_from_slice(&data[..take]);
                        }
                    }
                    let exit = handle
                        .wait()
                        .await
                        .map(|s| s.exit_code as i64)
                        .unwrap_or(1);
                    Ok::<(i64, String), String>((
                        exit,
                        String::from_utf8_lossy(&out_buf).into_owned(),
                    ))
                };

                let (exit_code, output) = match tokio::time::timeout(timeout, probe_fut).await {
                    Ok(Ok((code, out))) => (code, out),
                    Ok(Err(err)) => (1, format!("healthcheck exec error: {err}")),
                    Err(_) => (1, format!("Health check exceeded timeout ({timeout:?})")),
                };
                let probe_end = now_rfc3339();

                if runtime.finalized.load(Ordering::SeqCst) || *stop_rx.borrow() {
                    break;
                }

                let transition = tracker.record_probe(
                    probe_start,
                    probe_end,
                    exit_code,
                    output,
                    started.elapsed(),
                );

                if let Ok(Some(mut rec)) = engine.state_db.find_container(&cid) {
                    rec.health = Some(tracker.state.clone());
                    let _ = engine.state_db.put_container(&rec);
                    if let Some(new_status) = transition {
                        let mut attrs = rec.config.labels.clone().unwrap_or_default();
                        attrs.insert("image".to_string(), rec.image.clone());
                        attrs.insert("name".to_string(), rec.name.clone());
                        attrs.insert("health_status".to_string(), new_status.clone());
                        engine.emit_event(
                            "container",
                            &format!("health_status: {new_status}"),
                            &cid,
                            attrs,
                        );
                    }
                }
            }
        });
    }

    pub(crate) async fn spawn_container_supervisor(
        self: &Arc<Self>,
        container: PersistedContainer,
        runtime: Arc<ActiveContainerRuntime>,
        io_hub: Arc<ContainerIoHub>,
        agent: Option<Arc<AgentClient>>,
        main_cmd: Option<Vec<String>>,
    ) -> Result<(), HttpError> {
        let engine = Arc::clone(self);
        let cid = container.id.clone();

        if let (Some(cmd_vec), Some(ag)) = (main_cmd, agent) {
            let tty = container.config.tty.unwrap_or(false);
            let open_stdin = container.config.open_stdin.unwrap_or(false);
            let env_pairs = parse_env_pairs(container.config.env.as_deref().unwrap_or(&[]));
            let workdir = container.config.working_dir.clone();
            let user = container.config.user.clone();

            let mut exec_handle = match ag
                .exec_start(&ProtoExecStartRequest {
                    cmd: cmd_vec,
                    env: env_pairs,
                    workdir,
                    user,
                    tty,
                    cols: 80,
                    rows: 24,
                    stdin: open_stdin,
                })
                .await
            {
                Ok(h) => h,
                Err(err) => {
                    let msg = format!("failed starting container main process: {err}");
                    io_hub.append_output(StreamType::Stderr, Bytes::from(format!("{msg}\n")));
                    engine
                        .finalize_container_exit_for_runtime(&cid, Some(runtime), 127, Some(msg))
                        .await;
                    return Ok(());
                }
            };

            let stdin_sender = exec_handle.stdin_tx.clone();
            let (resize_tx, mut resize_rx) = mpsc::unbounded_channel::<(u16, u16)>();
            io_hub
                .bind_process_controls(stdin_sender, Some(resize_tx))
                .await;

            let (sig_tx, mut sig_rx) = mpsc::channel::<i32>(8);
            *runtime
                .main_signal_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(sig_tx);

            let rt_for_out = Arc::clone(&runtime);
            tokio::spawn(async move {
                let mut out_open = true;
                let mut resize_open = true;
                let mut sig_open = true;
                while out_open {
                    tokio::select! {
                        maybe_out = exec_handle.output_rx.recv(), if out_open => {
                            match maybe_out {
                                Some(VmmExecOutput::Stdout(b)) => {
                                    rt_for_out.touch_activity();
                                    io_hub.append_output(StreamType::Stdout, b);
                                }
                                Some(VmmExecOutput::Stderr(b)) => {
                                    rt_for_out.touch_activity();
                                    io_hub.append_output(StreamType::Stderr, b);
                                }
                                None => {
                                    out_open = false;
                                }
                            }
                        }
                        maybe_sz = resize_rx.recv(), if resize_open => {
                            match maybe_sz {
                                Some((cols, rows)) => {
                                    let _ = exec_handle.resize_pty(cols, rows).await;
                                }
                                None => {
                                    resize_open = false;
                                }
                            }
                        }
                        maybe_sig = sig_rx.recv(), if sig_open => {
                            match maybe_sig {
                                Some(sig) => {
                                    let _ = exec_handle.send_signal(sig).await;
                                }
                                None => {
                                    sig_open = false;
                                }
                            }
                        }
                    }
                }

                let exit_code = match exec_handle.wait().await {
                    Ok(st) => st.exit_code as i64,
                    Err(_) => 137,
                };
                *rt_for_out
                    .main_signal_tx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                *rt_for_out
                    .main_exit_code
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(exit_code);
                rt_for_out.main_exit_notify.notify_waiters();

                engine
                    .finalize_container_exit_for_runtime(&cid, Some(rt_for_out), exit_code, None)
                    .await;
            });
        } else {
            // Long-lived OS VM mode: watch for VM process exit or explicit stop/kill.
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = runtime.stop_requested.notified() => {
                            break;
                        }
                        _ = tokio::time::sleep(Duration::from_millis(250)) => {
                            if runtime.finalized.load(Ordering::SeqCst) {
                                break;
                            }
                            let alive = {
                                let mut vm = runtime.vm.lock().await;
                                vm.inspect_metrics().alive
                            };
                            if !alive {
                                engine
                                    .finalize_container_exit_for_runtime(&cid, Some(Arc::clone(&runtime)), 0, None)
                                    .await;
                                break;
                            }
                        }
                    }
                }
            });
        }

        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) async fn finalize_container_exit(
        self: &Arc<Self>,
        container_id: &str,
        exit_code: i64,
        error_msg: Option<String>,
    ) {
        self.finalize_container_exit_for_runtime(container_id, None, exit_code, error_msg)
            .await;
    }

    pub(crate) async fn finalize_container_exit_for_runtime(
        self: &Arc<Self>,
        container_id: &str,
        rt_hint: Option<Arc<ActiveContainerRuntime>>,
        exit_code: i64,
        error_msg: Option<String>,
    ) {
        struct FinalizeDoneGuard {
            engine: Arc<OskitEngine>,
            container_id: String,
            rt: Arc<ActiveContainerRuntime>,
        }
        impl Drop for FinalizeDoneGuard {
            fn drop(&mut self) {
                {
                    let mut map = self
                        .engine
                        .running
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    if map
                        .get(&self.container_id)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &self.rt))
                    {
                        map.remove(&self.container_id);
                    }
                }
                let _ = self.rt.finalized_done.send(true);
            }
        }

        let target_rt = match rt_hint {
            Some(rt) => Some(rt),
            None => self
                .running
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(container_id)
                .cloned(),
        };

        let Some(rt) = target_rt else {
            // Already finalized and removed by another caller; avoid emitting duplicate `die`
            // events or overwriting the recorded exit code.
            return;
        };

        // Idempotent gate: only the FIRST caller (supervisor OR stop/kill) executes finalization.
        // Subsequent callers MUST wait until the winner finishes persisting `state_db` so that
        // `POST /stop` -> `DELETE /containers/{id}` never races on a stale `"running"` status.
        if rt.finalized.swap(true, Ordering::SeqCst) {
            let mut rx = rt.finalized_done.subscribe();
            let _ = tokio::time::timeout(Duration::from_secs(30), rx.wait_for(|&done| done)).await;
            return;
        }

        let _done_guard = FinalizeDoneGuard {
            engine: Arc::clone(self),
            container_id: container_id.to_string(),
            rt: Arc::clone(&rt),
        };
        let rt_opt = Some(rt);

        if let Some(ref rt) = rt_opt {
            let _ = rt.health_stop.send(true);
            rt.stop_requested.notify_waiters();
        }

        let stopped_by_user = rt_opt
            .as_ref()
            .is_some_and(|rt| rt.stopped_by_user.load(Ordering::SeqCst));
        let uptime = rt_opt
            .as_ref()
            .map(|rt| rt.started_instant.elapsed())
            .unwrap_or(Duration::ZERO);

        let mut auto_remove = false;
        let mut die_attrs = HashMap::new();
        let mut persisted_rec = self.state_db.find_container(container_id).ok().flatten();
        if let Some(ref c) = persisted_rec {
            auto_remove = c.auto_remove;
        }

        let (has_exclusive_rw_vol, has_any_cow_vol, has_promotable_cow, was_killed) =
            match rt_opt.as_ref() {
                Some(rt) => {
                    let vl = rt.volume_leases.lock().unwrap_or_else(|e| e.into_inner());
                    let excl = vl.iter().any(|l| l.mode == VolumeMountMode::ExclusiveRw);
                    let any_cow = vl.iter().any(|l| l.mode.is_cow());
                    let prom_cow = vl.iter().any(|l| l.mode.allows_promotion());
                    let killed = rt.killed_by_user.load(Ordering::SeqCst);
                    (excl, any_cow, prom_cow, killed)
                }
                None => (false, false, false, false),
            };
        let promote_cow = exit_code == 0 && !was_killed && has_promotable_cow;
        let has_win_rw_bind = persisted_rec.as_ref().is_some_and(|c| {
            c.mounts
                .iter()
                .any(|m| !m.read_only && matches!(m.kind, PersistedMountKind::BindMount { .. }))
                && self
                    .image_db
                    .inspect(&c.image_id)
                    .or_else(|_| self.image_db.inspect(&c.image))
                    .is_ok_and(|img| img.config.os.eq_ignore_ascii_case("windows"))
        });
        let needs_guest_sync = has_exclusive_rw_vol || has_win_rw_bind || promote_cow;

        // Fast path for `--rm` containers without CoW volume leases, exclusive RW volumes, or Windows DirSync mutations:
        // record exit and wake `/attach` + `/wait` immediately while tearing down QEMU & NICs in parallel.
        let fast_ephemeral_exit = auto_remove && !needs_guest_sync && !has_any_cow_vol;
        if fast_ephemeral_exit {
            self.record_recent_exit(container_id, exit_code);
            if let Some(mut c) = persisted_rec.take() {
                c.status = "exited".to_string();
                c.pid = None;
                c.process_start_token = None;
                c.vnc_endpoint = None;
                c.exit_code = exit_code;
                if let Some(ref err) = error_msg {
                    c.error = err.clone();
                }
                c.finished_at = now_rfc3339();
                die_attrs = c.config.labels.clone().unwrap_or_default();
                die_attrs.insert("image".to_string(), c.image.clone());
                die_attrs.insert("name".to_string(), c.name.clone());
                die_attrs.insert("exitCode".to_string(), exit_code.to_string());
                if let Err(e) = self.state_db.put_container(&c) {
                    warn!(container_id = %container_id, error = %e, "failed persisting container exit");
                }
            }
            if let Some(hub) = self
                .io_hubs
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(container_id)
                .cloned()
            {
                hub.notify_exited(exit_code);
            }
            self.emit_event("container", "die", container_id, die_attrs);

            let engine = Arc::clone(self);
            let cid = container_id.to_string();
            tokio::spawn(async move {
                if let Some(rt) = rt_opt {
                    rt.stop_requested.notify_waiters();
                    {
                        let mut vm = rt.vm.lock().await;
                        let vm_inst_dir = vm.instance_dir().to_path_buf();
                        let _ = vm.kill().await;
                        if vm_inst_dir.starts_with(engine.paths.standby_dir()) {
                            let _ = fs::remove_dir_all(&vm_inst_dir);
                        }
                    }
                    let handles: Vec<StreamServerHandle> = {
                        let mut sh = rt.stream_handles.lock().await;
                        std::mem::take(&mut *sh)
                    };
                    for h in handles {
                        h.shutdown().await;
                    }
                    let nets: Vec<Arc<VirtualNetwork>> = {
                        let mut an = rt.attached_networks.lock().unwrap_or_else(|e| e.into_inner());
                        std::mem::take(&mut *an)
                    };
                    for net in nets {
                        net.detach_vm(&cid).await;
                    }
                    let taps: Vec<TapVhostHandle> = {
                        let mut th = rt.tap_handles.lock().unwrap_or_else(|e| e.into_inner());
                        std::mem::take(&mut *th)
                    };
                    drop(taps);
                    let leases: Vec<VolumeLease> = {
                        let mut vl = rt.volume_leases.lock().unwrap_or_else(|e| e.into_inner());
                        std::mem::take(&mut *vl)
                    };
                    engine.finalize_volume_leases(leases, false);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = engine.remove_container_by_id(&cid, true, false).await;
            });
            return;
        }

        if let Some(rt) = rt_opt {
            rt.stop_requested.notify_waiters();
            {
                let mut vm = rt.vm.lock().await;
                let vm_inst_dir = vm.instance_dir().to_path_buf();
                if (promote_cow || !vm.is_ephemeral() || needs_guest_sync)
                    && let Some(ag) = rt.agent.as_ref()
                {
                    let sync_timeout = if promote_cow {
                        Duration::from_secs(5)
                    } else {
                        Duration::from_millis(8000)
                    };
                    let _ = tokio::time::timeout(sync_timeout, ag.sync_fs()).await;
                }
                let _ = vm.kill().await;
                if vm_inst_dir.starts_with(self.paths.standby_dir()) {
                    let _ = fs::remove_dir_all(&vm_inst_dir);
                }
            }
            let handles: Vec<StreamServerHandle> = {
                let mut sh = rt.stream_handles.lock().await;
                std::mem::take(&mut *sh)
            };
            for h in handles {
                h.shutdown().await;
            }
            let nets: Vec<Arc<VirtualNetwork>> = {
                let mut an = rt.attached_networks.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *an)
            };
            for net in nets {
                net.detach_vm(container_id).await;
            }
            let taps: Vec<TapVhostHandle> = {
                let mut th = rt.tap_handles.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *th)
            };
            drop(taps);
            let leases: Vec<VolumeLease> = {
                let mut vl = rt.volume_leases.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *vl)
            };
            self.finalize_volume_leases(leases, promote_cow);
        }

        self.record_recent_exit(container_id, exit_code);

        let mut schedule_restart: Option<i64> = None;
        if let Some(mut c) = persisted_rec {
            let will_restart = !auto_remove
                && !self.is_shutting_down()
                && should_restart_container(
                    c.host_config.restart_policy.as_ref(),
                    exit_code,
                    stopped_by_user,
                    c.restart_count,
                );
            c.status = if will_restart {
                "restarting".to_string()
            } else {
                "exited".to_string()
            };
            c.pid = None;
            c.process_start_token = None;
            c.vnc_endpoint = None;
            c.exit_code = exit_code;
            if let Some(err) = error_msg {
                c.error = err;
            }
            c.finished_at = now_rfc3339();
            if will_restart {
                let backoff_attempt = if uptime >= Duration::from_secs(10) {
                    0
                } else {
                    c.restart_count
                };
                c.restart_count += 1;
                schedule_restart = Some(backoff_attempt);
            }
            auto_remove = c.auto_remove;
            die_attrs = c.config.labels.clone().unwrap_or_default();
            die_attrs.insert("image".to_string(), c.image.clone());
            die_attrs.insert("name".to_string(), c.name.clone());
            die_attrs.insert("exitCode".to_string(), exit_code.to_string());
            if let Err(e) = self.state_db.put_container(&c) {
                warn!(container_id = %container_id, error = %e, "failed persisting container exit state");
            }
        }

        if let Some(hub) = self
            .io_hubs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(container_id)
            .cloned()
        {
            hub.notify_exited(exit_code);
        }

        self.emit_event("container", "die", container_id, die_attrs.clone());

        if let Some(attempt) = schedule_restart {
            self.schedule_container_restart(container_id.to_string(), attempt);
        } else if auto_remove {
            // Brief yield so concurrent attach/wait listeners flush final output frames cleanly.
            let engine = Arc::clone(self);
            let cid = container_id.to_string();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                let _ = engine.remove_container_by_id(&cid, true, false).await;
            });
        }
    }

    fn schedule_container_restart(self: &Arc<Self>, cid: String, attempt: i64) {
        let backoff = restart_backoff_duration(attempt);
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        {
            let mut guard = self
                .restart_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = guard.insert(cid.clone(), cancel_tx) {
                let _ = prev.send(true);
            }
        }
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                changed = cancel_rx.changed() => {
                    if changed.is_err() || *cancel_rx.borrow() {
                        return;
                    }
                }
                _ = engine.patrol_shutdown.notified() => return,
            }

            if engine.is_shutting_down() || *cancel_rx.borrow() {
                return;
            }
            {
                let mut guard = engine
                    .restart_cancels
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.remove(&cid);
            }

            let still_restarting = engine
                .state_db
                .find_container(&cid)
                .ok()
                .flatten()
                .is_some_and(|c| c.status == "restarting");
            if !still_restarting {
                return;
            }

            if let Err(err) = engine.start_container_by_id(&cid).await {
                warn!(
                    container_id = %cid,
                    error = %err,
                    "RestartPolicy automatic restart failed"
                );
                if let Ok(Some(mut rec)) = engine.state_db.find_container(&cid)
                    && rec.status == "restarting"
                {
                    rec.status = "exited".to_string();
                    rec.error = err.message;
                    let _ = engine.state_db.put_container(&rec);
                }
            }
        });
    }

    async fn handle_container_stop(
        self: &Arc<Self>,
        id_or_name: &str,
        timeout_secs: Option<u64>,
    ) -> Result<HttpResp, HttpError> {
        let c = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;

        self.cancel_pending_restart(&c.id);

        if c.status == "restarting" {
            let mut updated = c.clone();
            updated.status = "exited".to_string();
            updated.finished_at = now_rfc3339();
            self.state_db
                .put_container(&updated)
                .map_err(|e| HttpError::internal(e.to_string()))?;
            let mut attrs = c.config.labels.unwrap_or_default();
            attrs.insert("image".to_string(), c.image);
            attrs.insert("name".to_string(), c.name);
            self.emit_event("container", "stop", &c.id, attrs);
            return Ok(HttpResp::empty(204));
        }

        if c.status != "running" && c.status != "paused" {
            return Err(HttpError::not_modified("container already stopped"));
        }

        let ext_opt = self
            .external_runtimes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&c.id)
            .cloned();
        if let Some(ext) = ext_opt {
            if let Err(err) = ext.client.instance_stop(&c.id).await {
                warn!(
                    container_id = %c.id,
                    provider = %ext.provider_name,
                    error = %err,
                    "external provider instance.stop reported error"
                );
            } else {
                let mut info = ext.info.lock().await;
                info.state = "stopped".to_string();
                info.ready = false;
            }
            if let Ok(Some(mut rec)) = self.state_db.find_container(&c.id) {
                rec.status = "exited".to_string();
                rec.pid = None;
                rec.process_start_token = None;
                rec.exit_code = 0;
                rec.finished_at = now_rfc3339();
                let _ = self.state_db.put_container(&rec);
            }
            self.record_recent_exit(&c.id, 0);
            if let Some(hub) = self
                .io_hubs
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&c.id)
                .cloned()
            {
                hub.notify_exited(0);
            }
            let mut attrs = c.config.labels.unwrap_or_default();
            attrs.insert("image".to_string(), c.image);
            attrs.insert("name".to_string(), c.name);
            self.emit_event("container", "die", &c.id, attrs.clone());
            self.emit_event("container", "stop", &c.id, attrs);
            return Ok(HttpResp::empty(204));
        }

        let grace_secs = timeout_secs
            .or_else(|| c.config.stop_timeout.and_then(|t| u64::try_from(t).ok()))
            .unwrap_or(DEFAULT_STOP_TIMEOUT_SECS);
        let stop_sig = c
            .config
            .stop_signal
            .as_deref()
            .and_then(parse_signal_number)
            .unwrap_or(15); // SIGTERM

        let rt_opt = self
            .running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&c.id)
            .cloned();

        if let Some(rt) = rt_opt {
            rt.stopped_by_user.store(true, Ordering::SeqCst);
            let exit_code: i64 = if grace_secs == 0 || is_sigkill(stop_sig) {
                rt.killed_by_user.store(true, Ordering::SeqCst);
                rt.stop_requested.notify_waiters();
                let mut vm = rt.vm.lock().await;
                let _ = vm.kill().await;
                137
            } else {
                let grace = Duration::from_secs(grace_secs);
                if c.status == "paused" {
                    let mut vm = rt.vm.lock().await;
                    let _ = vm.unpause().await;
                }

                let sig_tx = rt
                    .main_signal_tx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(tx) = sig_tx {
                    let notified = rt.main_exit_notify.notified();
                    let _ = tx.send(stop_sig).await;
                    let exited_gracefully = tokio::time::timeout(grace, notified).await.is_ok();
                    if exited_gracefully {
                        rt.main_exit_code
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .unwrap_or(128 + stop_sig as i64)
                    } else {
                        rt.killed_by_user.store(true, Ordering::SeqCst);
                        rt.stop_requested.notify_waiters();
                        let mut vm = rt.vm.lock().await;
                        if let Some(ref ag) = rt.agent {
                            let _ = tokio::time::timeout(Duration::from_secs(2), ag.sync_fs()).await;
                        }
                        let _ = vm.kill().await;
                        137
                    }
                } else {
                    // Long-lived OS VM without a main guest command.
                    rt.stop_requested.notify_waiters();
                    let mut vm = rt.vm.lock().await;
                    if let Some(ref ag) = rt.agent {
                        let _ = tokio::time::timeout(Duration::from_secs(3), ag.sync_fs()).await;
                        let _ = tokio::time::timeout(Duration::from_secs(2), ag.shutdown(false)).await;
                    }
                    let deadline = Instant::now() + grace;
                    let mut exited_gracefully = false;
                    while Instant::now() < deadline {
                        if !vm.inspect_metrics().alive {
                            exited_gracefully = true;
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    if exited_gracefully {
                        128 + stop_sig as i64
                    } else {
                        rt.killed_by_user.store(true, Ordering::SeqCst);
                        let _ = vm.stop(Duration::from_millis(100)).await;
                        137
                    }
                }
            };

            self.finalize_container_exit_for_runtime(&c.id, Some(rt), exit_code, None)
                .await;
        } else {
            // Runtime already gone (e.g. crashed/exited right before stop); ensure state.db is exited.
            if let Ok(Some(mut rec)) = self.state_db.find_container(&c.id)
                && (rec.status == "running" || rec.status == "paused")
            {
                rec.status = "exited".to_string();
                rec.pid = None;
                rec.process_start_token = None;
                rec.finished_at = now_rfc3339();
                let _ = self.state_db.put_container(&rec);
            }
        }

        let mut attrs = c.config.labels.unwrap_or_default();
        attrs.insert("image".to_string(), c.image);
        attrs.insert("name".to_string(), c.name);
        self.emit_event("container", "stop", &c.id, attrs);
        Ok(HttpResp::empty(204))
    }

    async fn handle_container_kill(
        self: &Arc<Self>,
        id_or_name: &str,
        signal_param: Option<&str>,
    ) -> Result<HttpResp, HttpError> {
        let sig_raw = signal_param
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("SIGKILL");
        let sig_num = parse_signal_number(sig_raw)
            .ok_or_else(|| HttpError::bad_request(format!("Invalid signal: {sig_raw}")))?;

        let c = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;

        if c.status != "running" && c.status != "paused" && c.status != "restarting" {
            return Err(HttpError::conflict(format!(
                "Container {} is not running",
                c.id
            )));
        }

        if is_termination_signal(sig_num) {
            self.cancel_pending_restart(&c.id);
        }

        let mut attrs = c.config.labels.clone().unwrap_or_default();
        attrs.insert("image".to_string(), c.image.clone());
        attrs.insert("name".to_string(), c.name.clone());
        attrs.insert("signal".to_string(), sig_num.to_string());
        self.emit_event("container", "kill", &c.id, attrs);

        let ext_opt = self
            .external_runtimes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&c.id)
            .cloned();
        if let Some(ext) = ext_opt {
            if is_termination_signal(sig_num) {
                let _ = ext.client.instance_stop(&c.id).await;
                let exit_code = if is_sigkill(sig_num) {
                    137
                } else {
                    128 + sig_num as i64
                };
                if let Ok(Some(mut rec)) = self.state_db.find_container(&c.id) {
                    rec.status = "exited".to_string();
                    rec.pid = None;
                    rec.process_start_token = None;
                    rec.exit_code = exit_code;
                    rec.finished_at = now_rfc3339();
                    let _ = self.state_db.put_container(&rec);
                }
                self.record_recent_exit(&c.id, exit_code);
                if let Some(hub) = self
                    .io_hubs
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&c.id)
                    .cloned()
                {
                    hub.notify_exited(exit_code);
                }
                let mut die_attrs = c.config.labels.unwrap_or_default();
                die_attrs.insert("image".to_string(), c.image);
                die_attrs.insert("name".to_string(), c.name);
                die_attrs.insert("exitCode".to_string(), exit_code.to_string());
                self.emit_event("container", "die", &c.id, die_attrs);
            }
            return Ok(HttpResp::empty(204));
        }

        let rt_opt = self
            .running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&c.id)
            .cloned();

        if let Some(rt) = rt_opt {
            if is_sigkill(sig_num) {
                rt.stopped_by_user.store(true, Ordering::SeqCst);
                rt.killed_by_user.store(true, Ordering::SeqCst);
                rt.stop_requested.notify_waiters();
                let mut vm = rt.vm.lock().await;
                let vm_inst_dir = vm.instance_dir().to_path_buf();
                let _ = vm.kill().await;
                drop(vm);
                if vm_inst_dir.starts_with(self.paths.standby_dir()) {
                    let _ = fs::remove_dir_all(&vm_inst_dir);
                }
                self.finalize_container_exit_for_runtime(&c.id, Some(rt), 137, None)
                    .await;
            } else {
                if is_termination_signal(sig_num) {
                    rt.stopped_by_user.store(true, Ordering::SeqCst);
                }
                let sig_tx = rt
                    .main_signal_tx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(tx) = sig_tx {
                    let _ = tx.send(sig_num).await;
                } else if is_termination_signal(sig_num) {
                    // Graceful termination signal sent to long-lived OS VM without a main command.
                    rt.stop_requested.notify_waiters();
                    let mut vm = rt.vm.lock().await;
                    if let Some(ref ag) = rt.agent {
                        let _ = tokio::time::timeout(Duration::from_secs(3), ag.sync_fs()).await;
                        let _ = tokio::time::timeout(Duration::from_secs(2), ag.shutdown(false)).await;
                    }
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let mut exited_gracefully = false;
                    while Instant::now() < deadline {
                        if !vm.inspect_metrics().alive {
                            exited_gracefully = true;
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    let exit_code = if exited_gracefully {
                        128 + sig_num as i64
                    } else {
                        rt.killed_by_user.store(true, Ordering::SeqCst);
                        let _ = vm.kill().await;
                        137
                    };
                    drop(vm);
                    self.finalize_container_exit_for_runtime(&c.id, Some(rt), exit_code, None)
                        .await;
                }
            }
        } else if c.status == "restarting" && is_termination_signal(sig_num) {
            let mut updated = c.clone();
            updated.status = "exited".to_string();
            updated.exit_code = if is_sigkill(sig_num) {
                137
            } else {
                128 + sig_num as i64
            };
            updated.finished_at = now_rfc3339();
            let _ = self.state_db.put_container(&updated);
        }

        Ok(HttpResp::empty(204))
    }

    fn handle_container_rename(
        &self,
        id_or_name: &str,
        req: &HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let raw_name = req
            .query_param("name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HttpError::bad_request("missing `name` query parameter"))?;
        let new_name = raw_name.trim_start_matches('/');
        if !is_valid_container_name(new_name) {
            return Err(HttpError::bad_request(format!(
                "Invalid container name ({new_name}), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed"
            )));
        }

        let (cid, old_name, image, labels) = {
            let _guard = self
                .container_create_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut c = self
                .state_db
                .find_container(id_or_name)
                .map_err(|e| HttpError::internal(e.to_string()))?
                .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;

            if c.name == new_name {
                return Err(HttpError::conflict(
                    "Renaming a container with the same name as its current name",
                ));
            }
            if self
                .state_db
                .container_name_exists(new_name)
                .map_err(|e| HttpError::internal(e.to_string()))?
            {
                return Err(HttpError::conflict(format!(
                    "Conflict. The container name \"/{new_name}\" is already in use."
                )));
            }
            let old = c.name.clone();
            c.name = new_name.to_string();
            self.state_db
                .put_container(&c)
                .map_err(|e| HttpError::internal(e.to_string()))?;
            (
                c.id,
                old,
                c.image,
                c.config.labels.unwrap_or_default(),
            )
        };

        let mut attrs = labels;
        attrs.insert("image".to_string(), image);
        attrs.insert("name".to_string(), new_name.to_string());
        attrs.insert("oldName".to_string(), format!("/{old_name}"));
        self.emit_event("container", "rename", &cid, attrs);
        Ok(HttpResp::empty(204))
    }

    async fn sample_container_stats(
        &self,
        c: &PersistedContainer,
        prev_cpu: Option<CpuStats>,
        prev_read: Option<String>,
    ) -> ContainerStats {
        let preread = prev_read.unwrap_or_else(|| "0001-01-01T00:00:00Z".to_string());
        let mem_limit = c.memory_mib.saturating_mul(1024 * 1024);

        let rt_opt = self
            .running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&c.id)
            .cloned();

        let sample = if let Some(rt) = rt_opt {
            let cached = {
                let guard = self.stats_cache.read().unwrap_or_else(|e| e.into_inner());
                guard
                    .get(&c.id)
                    .filter(|s| s.sampled_at.elapsed() < CONTAINER_STATS_CACHE_TTL)
                    .cloned()
            };
            if let Some(hit) = cached {
                hit
            } else {
                let (pid, alive, rss_bytes, disk_bytes, online_cpus) = {
                    let mut vm = rt.vm.lock().await;
                    let m = vm.inspect_metrics();
                    (
                        m.pid,
                        m.alive,
                        m.rss_bytes.unwrap_or(0),
                        m.root_disk_allocated_bytes,
                        m.cpus.max(1),
                    )
                };
                let (proc_user_ns, proc_sys_ns) = pid
                    .and_then(read_proc_cpu_usage_nanos)
                    .unwrap_or((0, 0));
                let sys_cpu_ns = read_host_system_cpu_nanos().unwrap_or(0);
                let fresh = CachedContainerStatsSample {
                    sampled_at: Instant::now(),
                    read_rfc3339: now_rfc3339(),
                    alive,
                    rss_bytes,
                    disk_bytes,
                    cpu_stats: CpuStats {
                        cpu_usage: CpuUsage {
                            total_usage: proc_user_ns.saturating_add(proc_sys_ns),
                            usage_in_usermode: proc_user_ns,
                            usage_in_kernelmode: proc_sys_ns,
                        },
                        system_cpu_usage: sys_cpu_ns,
                        online_cpus,
                    },
                };
                let mut guard = self.stats_cache.write().unwrap_or_else(|e| e.into_inner());
                if guard.len() >= MAX_STATS_CACHE_ENTRIES {
                    guard.retain(|_, s| s.sampled_at.elapsed() < CONTAINER_STATS_CACHE_TTL);
                }
                guard.insert(c.id.clone(), fresh.clone());
                fresh
            }
        } else {
            self.stats_cache
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&c.id);
            let sys_cpu_ns = read_host_system_cpu_nanos().unwrap_or(0);
            CachedContainerStatsSample {
                sampled_at: Instant::now(),
                read_rfc3339: now_rfc3339(),
                alive: false,
                rss_bytes: 0,
                disk_bytes: 0,
                cpu_stats: CpuStats {
                    cpu_usage: CpuUsage {
                        total_usage: 0,
                        usage_in_usermode: 0,
                        usage_in_kernelmode: 0,
                    },
                    system_cpu_usage: sys_cpu_ns,
                    online_cpus: c.cpus.max(1),
                },
            }
        };

        let precpu_stats = prev_cpu.unwrap_or_default();

        let mut mem_extra = HashMap::new();
        mem_extra.insert("rss".to_string(), sample.rss_bytes);

        let mut blkio_entries = Vec::new();
        if sample.disk_bytes > 0 {
            blkio_entries.push(BlkioStatEntry {
                major: 254,
                minor: 0,
                op: "Write".to_string(),
                value: sample.disk_bytes,
            });
        }

        let mut networks = HashMap::new();
        for (idx, net_name) in c.networks.keys().enumerate() {
            networks.insert(
                format!("eth{idx}"),
                oskit_client::NetworkStats {
                    rx_bytes: 0,
                    rx_packets: 0,
                    tx_bytes: 0,
                    tx_packets: 0,
                },
            );
            let _ = net_name;
        }

        ContainerStats {
            read: sample.read_rfc3339,
            preread,
            id: c.id.clone(),
            name: format!("/{}", c.name),
            pids_stats: PidsStats {
                current: Some(if sample.alive { 1 } else { 0 }),
                limit: None,
            },
            cpu_stats: sample.cpu_stats,
            precpu_stats,
            memory_stats: MemoryStats {
                usage: sample.rss_bytes,
                max_usage: sample.rss_bytes,
                limit: mem_limit,
                stats: mem_extra,
            },
            networks,
            blkio_stats: BlkioStats {
                io_service_bytes_recursive: blkio_entries,
            },
            storage_stats: StorageStats {
                read_size_bytes: Some(0),
                write_size_bytes: Some(sample.disk_bytes),
            },
        }
    }

    async fn handle_container_stats(
        self: &Arc<Self>,
        id_or_name: &str,
        req: &HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let c = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;

        let stream = req.query_bool_default("stream", true);
        if !stream {
            let stats = self.sample_container_stats(&c, None, None).await;
            return HttpResp::json(200, &stats);
        }

        let (tx, resp) = HttpResp::ndjson_stream();
        let engine = Arc::clone(self);
        let cid = c.id.clone();
        tokio::spawn(async move {
            let mut prev_cpu: Option<CpuStats> = None;
            let mut prev_read: Option<String> = None;
            loop {
                let Ok(Some(cur)) = engine.state_db.find_container(&cid) else {
                    break;
                };
                let stats = engine
                    .sample_container_stats(&cur, prev_cpu.take(), prev_read.take())
                    .await;
                prev_cpu = Some(stats.cpu_stats.clone());
                prev_read = Some(stats.read.clone());

                if let Ok(mut line) = serde_json::to_vec(&stats) {
                    line.push(b'\n');
                    if tx.send(Bytes::from(line)).await.is_err() {
                        break;
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    _ = engine.patrol_shutdown.notified() => break,
                }
                if engine.is_shutting_down() {
                    break;
                }
            }
        });
        Ok(resp)
    }

    async fn handle_container_restart(
        self: &Arc<Self>,
        id_or_name: &str,
        timeout_secs: Option<u64>,
    ) -> Result<HttpResp, HttpError> {
        let c = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;

        if c.status == "running" || c.status == "paused" {
            let _ = self.handle_container_stop(&c.id, timeout_secs).await;
        }
        if let Ok(Some(mut rec)) = self.state_db.find_container(&c.id) {
            rec.restart_count += 1;
            let _ = self.state_db.put_container(&rec);
        }
        self.start_container_by_id(&c.id).await?;
        let mut attrs = c.config.labels.unwrap_or_default();
        attrs.insert("image".to_string(), c.image);
        attrs.insert("name".to_string(), c.name);
        self.emit_event("container", "restart", &c.id, attrs);
        Ok(HttpResp::empty(204))
    }

    async fn handle_container_pause(
        &self,
        id_or_name: &str,
        pause: bool,
    ) -> Result<HttpResp, HttpError> {
        let mut c = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;

        if pause && c.status != "running" {
            return Err(HttpError::conflict(format!(
                "Container {} is not running",
                c.id
            )));
        }
        if !pause && c.status != "paused" {
            return Err(HttpError::conflict(format!(
                "Container {} is not paused",
                c.id
            )));
        }

        let rt = self
            .running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&c.id)
            .cloned()
            .ok_or_else(|| HttpError::conflict("container runtime handle missing"))?;

        {
            let mut vm = rt.vm.lock().await;
            if pause {
                vm.pause()
                    .await
                    .map_err(|e| HttpError::internal(e.to_string()))?;
            } else {
                vm.unpause()
                    .await
                    .map_err(|e| HttpError::internal(e.to_string()))?;
            }
        }

        c.status = if pause { "paused" } else { "running" }.to_string();
        self.state_db
            .put_container(&c)
            .map_err(|e| HttpError::internal(e.to_string()))?;

        let mut attrs = c.config.labels.unwrap_or_default();
        attrs.insert("image".to_string(), c.image);
        attrs.insert("name".to_string(), c.name);
        self.emit_event(
            "container",
            if pause { "pause" } else { "unpause" },
            &c.id,
            attrs,
        );
        Ok(HttpResp::empty(204))
    }

    async fn handle_container_wait(
        self: &Arc<Self>,
        id_or_name: &str,
        req: &HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let condition = req
            .query_param("condition")
            .unwrap_or("not-running")
            .to_string();
        let maybe_c = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?;

        let Some(c) = maybe_c else {
            // Check if container was just auto-removed (`--rm`) right after exiting.
            if let Some(code) = self.lookup_recent_exit(id_or_name) {
                return HttpResp::json(
                    200,
                    &ContainerWaitResponse {
                        status_code: code,
                        error: None,
                    },
                );
            }
            return Err(HttpError::not_found(format!(
                "No such container: {id_or_name}"
            )));
        };

        // Per Docker Engine API spec, `POST /containers/{id}/wait` MUST flush HTTP 200 headers
        // immediately so clients (`docker run --rm`) know the wait is registered before calling
        // `POST /containers/{id}/start`, then emit the JSON body once the condition is met.
        let (tx, resp) = HttpResp::chunked_stream("application/json");
        let engine = Arc::clone(self);
        let cid = c.id.clone();
        let initial_status = c.status.clone();
        let initial_exit_code = c.exit_code;
        let hub = self.get_or_create_io_hub(&c)?;
        let mut exit_rx = hub.subscribe_exit();

        tokio::spawn(async move {
            let code = if condition == "not-running"
                && (initial_status == "exited" || initial_status == "dead")
            {
                initial_exit_code
            } else if condition == "not-running" && initial_status == "created" {
                // `docker run` without `--rm` sends `condition=next-exit` or `not-running`; if
                // already exited return immediately, otherwise wait for exit.
                loop {
                    if let Some(ec) = *exit_rx.borrow() {
                        break ec;
                    }
                    if exit_rx.changed().await.is_err() {
                        break engine.lookup_recent_exit(&cid).unwrap_or(0);
                    }
                }
            } else {
                // `next-exit` or `removed`: wait until the next exit transition.
                loop {
                    if exit_rx.changed().await.is_err() {
                        break engine.lookup_recent_exit(&cid).unwrap_or(0);
                    }
                    if let Some(ec) = *exit_rx.borrow() {
                        break ec;
                    }
                }
            };

            if condition == "removed" {
                for _ in 0..40 {
                    if engine.state_db.find_container(&cid).ok().flatten().is_none() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }

            let mut body = serde_json::to_vec(&ContainerWaitResponse {
                status_code: code,
                error: None,
            })
            .unwrap_or_else(|_| b"{\"StatusCode\":0}".to_vec());
            body.push(b'\n');
            let _ = tx.send(Bytes::from(body)).await;
        });

        Ok(resp)
    }

    fn handle_container_resize(&self, id_or_name: &str, req: &HttpReq) -> Result<HttpResp, HttpError> {
        let c = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;
        let cols: u16 = req
            .query_param("w")
            .and_then(|s| s.parse().ok())
            .unwrap_or(80);
        let rows: u16 = req
            .query_param("h")
            .and_then(|s| s.parse().ok())
            .unwrap_or(24);
        if let Ok(hub) = self.get_or_create_io_hub(&c) {
            hub.resize_tty(cols, rows);
        }
        Ok(HttpResp::empty(200))
    }

    pub(crate) async fn remove_container_by_id(
        self: &Arc<Self>,
        id_or_name: &str,
        force: bool,
        remove_volumes: bool,
    ) -> Result<(), HttpError> {
        let c = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;

        self.cancel_pending_restart(&c.id);

        if c.status == "running" || c.status == "paused" || c.status == "restarting" {
            if !force {
                return Err(HttpError::conflict(format!(
                    "You cannot remove a running container {}. Stop the container before attempting removal or force remove",
                    c.id
                )));
            }
            let rt_opt = self
                .running
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&c.id);
            if let Some(rt) = rt_opt {
                rt.stopped_by_user.store(true, Ordering::SeqCst);
                rt.killed_by_user.store(true, Ordering::SeqCst);
                rt.finalized.store(true, Ordering::SeqCst);
                let _ = rt.health_stop.send(true);
                rt.stop_requested.notify_waiters();
                let mut vm = rt.vm.lock().await;
                let vm_inst_dir = vm.instance_dir().to_path_buf();
                let _ = vm.kill().await;
                drop(vm);
                if vm_inst_dir.starts_with(self.paths.standby_dir()) {
                    let _ = fs::remove_dir_all(&vm_inst_dir);
                }
                let handles: Vec<StreamServerHandle> = {
                    let mut sh = rt.stream_handles.lock().await;
                    std::mem::take(&mut *sh)
                };
                for h in handles {
                    h.shutdown().await;
                }
                let nets: Vec<Arc<VirtualNetwork>> = {
                    let mut an = rt.attached_networks.lock().unwrap_or_else(|e| e.into_inner());
                    std::mem::take(&mut *an)
                };
                for net in nets {
                    net.detach_vm(&c.id).await;
                }
                let taps: Vec<TapVhostHandle> = {
                    let mut th = rt.tap_handles.lock().unwrap_or_else(|e| e.into_inner());
                    std::mem::take(&mut *th)
                };
                drop(taps);
                let leases: Vec<VolumeLease> = {
                    let mut vl = rt.volume_leases.lock().unwrap_or_else(|e| e.into_inner());
                    std::mem::take(&mut *vl)
                };
                self.finalize_volume_leases(leases, false);
            }
        }

        // Destroy and shut down any out-of-process External Provider instance & process.
        let ext_opt = self
            .external_runtimes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&c.id);
        if let Some(ext) = ext_opt {
            if c.status == "running" {
                let _ = tokio::time::timeout(
                    Duration::from_secs(5),
                    ext.client.instance_stop(&c.id),
                )
                .await;
            }
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                ext.client.instance_destroy(&c.id),
            )
            .await;
            ext.client.shutdown().await;
        }

        self.io_hubs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&c.id);
        self.stats_cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&c.id);
        self.container_op_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&c.id);
        let _ = self.state_db.remove_container(&c.id);
        let _ = fs::remove_dir_all(self.paths.container_dir(&c.id));
        let inst_dir = self.vm_mgr.instances_dir().join(&c.id);
        if inst_dir.exists() {
            let _ = fs::remove_dir_all(&inst_dir);
        }

        // Remove unreferenced anonymous volumes associated with this container when `?v=1`.
        if remove_volumes {
            let remaining = self.state_db.list_containers().unwrap_or_default();
            for m in &c.mounts {
                if let PersistedMountKind::NamedVolume {
                    volume_name,
                    anonymous,
                    ..
                } = &m.kind
                {
                    let is_anon = *anonymous
                        || self
                            .state_db
                            .get_volume(volume_name)
                            .ok()
                            .flatten()
                            .is_some_and(|v| v.anonymous);
                    if !is_anon {
                        continue;
                    }
                    let still_referenced = remaining.iter().any(|other| {
                        other.mounts.iter().any(|om| {
                            matches!(
                                &om.kind,
                                PersistedMountKind::NamedVolume { volume_name: vn, .. } if vn == volume_name
                            )
                        })
                    });
                    if !still_referenced
                        && self.volume_mgr.remove_volume(volume_name, false).is_ok()
                    {
                        let _ = self.state_db.remove_volume(volume_name);
                        self.emit_event("volume", "destroy", volume_name, HashMap::new());
                    }
                }
            }
        }

        let mut attrs = c.config.labels.unwrap_or_default();
        attrs.insert("image".to_string(), c.image);
        attrs.insert("name".to_string(), c.name);
        self.emit_event("container", "destroy", &c.id, attrs);
        Ok(())
    }

    async fn handle_containers_prune(
        self: &Arc<Self>,
        filters: &HashMap<String, Vec<String>>,
    ) -> Result<HttpResp, HttpError> {
        let now_secs = now_unix_secs();
        let until_ts = match filters.get("until").and_then(|v| v.last()) {
            Some(raw) => Some(
                parse_docker_timestamp_secs(raw, now_secs)
                    .ok_or_else(|| HttpError::bad_request(format!("invalid `until` filter `{raw}`")))?,
            ),
            None => None,
        };

        let all = self
            .state_db
            .list_containers()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        let mut deleted = Vec::new();
        let mut reclaimed = 0i64;
        for c in all {
            if matches!(c.status.as_str(), "running" | "paused" | "restarting" | "starting") {
                continue;
            }
            if let Some(exprs) = filters.get("label")
                && !exprs.is_empty()
                && !matches_label_filters(c.config.labels.as_ref(), exprs)
            {
                continue;
            }
            if let Some(neg_exprs) = filters.get("label!")
                && !neg_exprs.is_empty()
                && !matches_negated_label_filters(c.config.labels.as_ref(), neg_exprs)
            {
                continue;
            }
            if let Some(u) = until_ts
                && c.created_unix >= u
            {
                continue;
            }
            let inst_dir = self.vm_mgr.instances_dir().join(&c.id);
            reclaimed += dir_size_bytes(&inst_dir) as i64;
            reclaimed += dir_size_bytes(&self.paths.container_dir(&c.id)) as i64;
            if self.remove_container_by_id(&c.id, true, false).await.is_ok() {
                deleted.push(c.id);
            }
        }
        HttpResp::json(
            200,
            &ContainerPruneResponse {
                containers_deleted: deleted,
                space_reclaimed: reclaimed,
            },
        )
    }

    // -----------------------------------------------------------------------
    // Container List, Inspect, Logs, Attach & Archive (`cp`)
    // -----------------------------------------------------------------------

    pub(crate) fn build_container_summaries(
        &self,
        all: bool,
        filters: &HashMap<String, Vec<String>>,
    ) -> Result<Vec<ContainerSummary>, HttpError> {
        let compiled = CompiledContainerFilters::compile(filters);
        let status_filter_present = filters.contains_key("status");
        let list = self
            .state_db
            .filter_containers(|c| {
                if !all && !status_filter_present && c.status != "running" && c.status != "paused" {
                    return false;
                }
                compiled.matches(c)
            })
            .map_err(|e| HttpError::internal(e.to_string()))?;
        let mut out = Vec::with_capacity(list.len());

        for c in list {

            let mut ports = Vec::new();
            for (port_proto, bindings_opt) in &c.active_ports {
                if let Some((priv_port, proto)) = parse_port_proto(port_proto) {
                    let proto_str = match proto {
                        Protocol::Tcp => "tcp",
                        Protocol::Udp => "udp",
                    };
                    if let Some(bindings) = bindings_opt
                        && !bindings.is_empty()
                    {
                        for b in bindings {
                            ports.push(ContainerPort {
                                ip: b.host_ip.clone(),
                                private_port: priv_port,
                                public_port: b.host_port.as_deref().and_then(|p| p.parse().ok()),
                                r#type: proto_str.to_string(),
                            });
                        }
                    } else {
                        ports.push(ContainerPort {
                            ip: None,
                            private_port: priv_port,
                            public_port: None,
                            r#type: proto_str.to_string(),
                        });
                    }
                }
            }

            let status_human = match c.status.as_str() {
                "running" => match c.health.as_ref().map(|h| h.status.as_str()) {
                    Some("healthy") => "Up (healthy)".to_string(),
                    Some("unhealthy") => "Up (unhealthy)".to_string(),
                    Some("starting") => "Up (health: starting)".to_string(),
                    _ => "Up".to_string(),
                },
                "paused" => "Up (Paused)".to_string(),
                "restarting" => "Restarting".to_string(),
                "created" => "Created".to_string(),
                _ => format!("Exited ({})", c.exit_code),
            };

            let mounts: Vec<Mount> = c
                .mounts
                .iter()
                .map(|m| Mount {
                    target: Some(m.destination.clone()),
                    source: Some(match &m.kind {
                        PersistedMountKind::NamedVolume { volume_name, .. } => volume_name.clone(),
                        PersistedMountKind::BindMount { .. } => m.source.clone(),
                    }),
                    r#type: Some(
                        match m.kind {
                            PersistedMountKind::NamedVolume { .. } => "volume",
                            PersistedMountKind::BindMount { .. } => "bind",
                        }
                        .to_string(),
                    ),
                    read_only: Some(m.read_only),
                    ..Default::default()
                })
                .collect();

            let mut net_map = HashMap::new();
            for (nname, ep) in &c.networks {
                net_map.insert(nname.clone(), persisted_ep_to_api(ep));
            }

            out.push(ContainerSummary {
                id: c.id,
                names: vec![format!("/{}", c.name)],
                image: c.image,
                image_id: c.image_id,
                command: c.command_display,
                created: c.created_unix,
                ports,
                labels: c.config.labels.unwrap_or_default(),
                state: c.status,
                status: status_human,
                size_rw: None,
                size_root_fs: None,
                host_config: Some(json!({
                    "NetworkMode": c.host_config.network_mode.unwrap_or_else(|| "bridge".to_string())
                })),
                network_settings: Some(json!({ "Networks": net_map })),
                mounts,
            });
        }
        Ok(out)
    }

    fn handle_container_inspect(&self, id_or_name: &str) -> Result<HttpResp, HttpError> {
        let c = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;

        let running = c.status == "running";
        let paused = c.status == "paused";
        let restarting = c.status == "restarting";
        let state = ContainerState {
            status: c.status.clone(),
            running: running || paused,
            paused,
            restarting,
            oom_killed: false,
            dead: c.status == "dead",
            pid: c.pid.unwrap_or(0) as i64,
            exit_code: c.exit_code,
            error: c.error.clone(),
            started_at: c.started_at.clone(),
            finished_at: c.finished_at.clone(),
            health: c.health.as_ref().and_then(|h| serde_json::to_value(h).ok()),
        };

        let mounts: Vec<MountPoint> = c
            .mounts
            .iter()
            .map(|m| match &m.kind {
                PersistedMountKind::NamedVolume {
                    volume_name, mode, ..
                } => MountPoint {
                    r#type: Some("volume".to_string()),
                    name: Some(volume_name.clone()),
                    source: Some(m.source.clone()),
                    destination: Some(m.destination.clone()),
                    driver: Some("oskit".to_string()),
                    mode: Some(mode.clone()),
                    rw: Some(!m.read_only),
                    propagation: Some("".to_string()),
                },
                PersistedMountKind::BindMount { .. } => MountPoint {
                    r#type: Some("bind".to_string()),
                    name: None,
                    source: Some(m.source.clone()),
                    destination: Some(m.destination.clone()),
                    driver: None,
                    mode: Some(m.mode.clone()),
                    rw: Some(!m.read_only),
                    propagation: Some("rprivate".to_string()),
                },
            })
            .collect();

        let mut net_map = HashMap::new();
        let mut primary_ip = None;
        let mut primary_gw = None;
        let mut primary_mac = None;
        for (idx, (nname, ep)) in c.networks.iter().enumerate() {
            if idx == 0 || nname == "bridge" {
                primary_ip = Some(ep.ip_address.clone());
                primary_gw = Some(ep.gateway.clone());
                primary_mac = Some(ep.mac_address.clone());
            }
            net_map.insert(nname.clone(), persisted_ep_to_api(ep));
        }

        let net_settings = NetworkSettings {
            bridge: Some("oskit0".to_string()),
            sandbox_id: Some(c.id.clone()),
            ports: Some(c.active_ports.clone()),
            ip_address: primary_ip,
            gateway: primary_gw,
            mac_address: primary_mac,
            networks: net_map,
        };

        let mut extra = HashMap::new();
        extra.insert("LogPath".to_string(), json!(c.log_path.display().to_string()));
        if let Some(ref bk) = c.boot_kind {
            extra.insert("OskitBootKind".to_string(), json!(bk));
        }
        if let Some(ref vnc_ep) = c.vnc_endpoint {
            extra.insert("OskitVncEndpoint".to_string(), json!(vnc_ep));
        }
        if let Some(rt) = self
            .running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&c.id)
        {
            extra.insert("OskitExecutionTier".to_string(), json!(rt.execution_tier));
            extra.insert(
                "OskitIdleAdviseCount".to_string(),
                json!(rt.cold_advise_count.load(Ordering::Relaxed)),
            );
            extra.insert(
                "OskitIdleAdvisedBytes".to_string(),
                json!(rt.cold_advised_bytes.load(Ordering::Relaxed)),
            );
        } else if let Some(ext) = self
            .external_runtimes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&c.id)
            .cloned()
        {
            extra.insert(
                "OskitExecutionTier".to_string(),
                json!(ExecutionTier::ExternalProvider),
            );
            extra.insert("OskitExternalProvider".to_string(), json!(ext.provider_name));
            extra.insert(
                "OskitExternalProviderLicense".to_string(),
                json!(ext.provider_license),
            );
            extra.insert(
                "OskitExternalProviderBinary".to_string(),
                json!(ext.binary_path.display().to_string()),
            );
            if let Ok(info) = ext.info.try_lock() {
                if let Some(ref ep) = info.endpoint {
                    extra.insert("OskitExternalEndpoint".to_string(), json!(ep));
                }
                if let Some(ref did) = info.device_id {
                    extra.insert("OskitExternalDeviceId".to_string(), json!(did));
                }
            }
        }

        let inspect = ContainerInspect {
            id: c.id,
            created: c.created_rfc3339,
            path: c.path,
            args: c.args,
            state: Some(state),
            image: c.image_id,
            name: format!("/{}", c.name),
            restart_count: c.restart_count,
            driver: Some("oskit-vmm".to_string()),
            platform: Some(c.platform),
            exec_ids: None,
            host_config: Some(c.host_config),
            mounts,
            config: Some(c.config),
            network_settings: Some(net_settings),
            size_rw: None,
            size_root_fs: None,
            extra,
        };
        HttpResp::json(200, &inspect)
    }

    pub(crate) fn get_or_create_io_hub(&self, c: &PersistedContainer) -> Result<Arc<ContainerIoHub>, HttpError> {
        if let Some(existing) = self
            .io_hubs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&c.id)
            .cloned()
        {
            return Ok(existing);
        }
        let initial_exit = (c.status == "exited").then_some(c.exit_code);
        let tty = c.config.tty.unwrap_or(false);
        let hub = Arc::new(
            ContainerIoHub::new(&self.paths.container_dir(&c.id), tty, initial_exit)
                .map_err(|e| HttpError::internal(e.to_string()))?,
        );
        self.io_hubs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(c.id.clone(), Arc::clone(&hub));
        Ok(hub)
    }

    async fn handle_container_logs(
        &self,
        id_or_name: &str,
        req: &HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let c = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;

        let want_stdout = req.query_bool_default("stdout", true);
        let want_stderr = req.query_bool_default("stderr", true);
        if !want_stdout && !want_stderr {
            return Err(HttpError::bad_request(
                "you must choose at least one stream",
            ));
        }
        let follow = req.query_bool("follow");
        let timestamps = req.query_bool("timestamps");
        let tail = req.query_param("tail").map(str::to_string);
        let now_ms = now_unix_nanos() / 1_000_000;
        let since_ms = match req.query_param("since").map(str::trim).filter(|s| !s.is_empty()) {
            Some("0") => None,
            Some(raw) => Some(
                parse_docker_timestamp_millis(raw, now_ms)
                    .ok_or_else(|| HttpError::bad_request(format!("invalid `since` value `{raw}`")))?,
            ),
            None => None,
        };
        let until_ms = match req.query_param("until").map(str::trim).filter(|s| !s.is_empty()) {
            Some("0") => None,
            Some(raw) => Some(
                parse_docker_timestamp_millis(raw, now_ms)
                    .ok_or_else(|| HttpError::bad_request(format!("invalid `until` value `{raw}`")))?,
            ),
            None => None,
        };

        let tty = c.config.tty.unwrap_or(false);
        let hub = self.get_or_create_io_hub(&c)?;
        // Subscribe BEFORE reading on-disk history; deduplicate with `max_hist_seq` so
        // no frame is ever dropped or emitted twice.
        let mut live_rx = if follow {
            Some(hub.subscribe_output())
        } else {
            None
        };
        let opts = LogReadOptions {
            want_stdout,
            want_stderr,
            tail,
            since_ms,
            until_ms,
            max_bytes: None,
        };
        let hub_for_read = Arc::clone(&hub);
        let (history, max_hist_seq) =
            tokio::task::spawn_blocking(move || hub_for_read.read_history_filtered(&opts))
                .await
                .map_err(|e| HttpError::internal(format!("log reader task failed: {e}")))?;

        let is_active = matches!(
            c.status.as_str(),
            "running" | "paused" | "created" | "starting" | "restarting"
        );

        let ct = if tty {
            "application/vnd.docker.raw-stream"
        } else {
            "application/vnd.docker.multiplexed-stream"
        };
        let (tx, resp) = HttpResp::chunked_stream(ct);

        tokio::spawn(async move {
            let mut stdout_line_start = true;
            let mut stderr_line_start = true;
            let emit_frame = |sf: crate::daemon::logs::SequencedLogFrame,
                              out_ls: &mut bool,
                              err_ls: &mut bool|
             -> Bytes {
                let payload = if timestamps {
                    let ls = match sf.frame.stream {
                        StreamType::Stderr => err_ls,
                        _ => out_ls,
                    };
                    format_log_payload_with_timestamps(&sf.frame.data, sf.timestamp_ms, ls)
                } else {
                    sf.frame.data
                };
                if tty {
                    payload
                } else {
                    encode_mux_frame(sf.frame.stream, &payload)
                }
            };

            for sf in history {
                let bytes = emit_frame(sf, &mut stdout_line_start, &mut stderr_line_start);
                if tx.send(bytes).await.is_err() {
                    return;
                }
            }
            if follow
                && is_active
                && let Some(ref mut rx) = live_rx
            {
                loop {
                    if let Some(u) = until_ms
                        && (now_unix_nanos() / 1_000_000) >= u
                    {
                        break;
                    }
                    let next_ev = if let Some(u) = until_ms {
                        let rem_ms = (u - (now_unix_nanos() / 1_000_000)).max(0) as u64;
                        match tokio::time::timeout(Duration::from_millis(rem_ms), rx.recv()).await {
                            Ok(res) => res,
                            Err(_) => break,
                        }
                    } else {
                        rx.recv().await
                    };

                    match next_ev {
                        Ok(LiveLogEvent::Frame(sf)) => {
                            // Deduplicate frames already included in disk history!
                            if sf.seq <= max_hist_seq {
                                continue;
                            }
                            let ok = match sf.frame.stream {
                                StreamType::Stdout | StreamType::Stdin => want_stdout,
                                StreamType::Stderr => want_stderr,
                            };
                            if !ok {
                                continue;
                            }
                            if let Some(s) = since_ms
                                && sf.timestamp_ms.is_some_and(|ts| ts < s)
                            {
                                continue;
                            }
                            if let Some(u) = until_ms
                                && sf.timestamp_ms.is_some_and(|ts| ts > u)
                            {
                                break;
                            }
                            let bytes =
                                emit_frame(sf, &mut stdout_line_start, &mut stderr_line_start);
                            if tx.send(bytes).await.is_err() {
                                break;
                            }
                        }
                        Ok(LiveLogEvent::Eof) | Err(broadcast::error::RecvError::Closed) => break,
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    }
                }
            }
        });

        Ok(resp)
    }

    async fn handle_container_attach(
        &self,
        id_or_name: &str,
        req: &HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let c = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;

        let tty = c.config.tty.unwrap_or(false);
        let want_stdin = req.query_bool("stdin");
        let want_stdout = req.query_bool_default("stdout", true);
        let want_stderr = req.query_bool_default("stderr", true);
        let want_logs = req.query_bool("logs");
        let want_stream = req.query_bool_default("stream", true);
        let stdin_once = c.config.stdin_once.unwrap_or(false);

        let hub = self.get_or_create_io_hub(&c)?;
        let mut live_rx = hub.subscribe_output();
        let mut exit_rx = hub.subscribe_exit();
        let (history, max_hist_seq) = if want_logs {
            let hub_read = Arc::clone(&hub);
            let opts = LogReadOptions {
                want_stdout,
                want_stderr,
                ..Default::default()
            };
            tokio::task::spawn_blocking(move || hub_read.read_history_filtered(&opts))
                .await
                .map_err(|e| HttpError::internal(format!("attach log reader failed: {e}")))?
        } else {
            (Vec::new(), 0)
        };

        let stream_guard = ActiveStreamGuard::acquire(self, &c.id);
        let upgrade = req.wants_upgrade();
        Ok(HttpResp::hijack(tty, upgrade, move |io: PrefixedIo| async move {
            let _stream_guard = stream_guard;
            let (mut rd, mut wr) = tokio::io::split(io);

            for sf in history {
                let payload = if tty {
                    sf.frame.data
                } else {
                    encode_mux_frame(sf.frame.stream, &sf.frame.data)
                };
                if wr.write_all(&payload).await.is_err() {
                    return;
                }
            }
            let _ = wr.flush().await;

            if !want_stream {
                let _ = wr.shutdown().await;
                return;
            }

            let hub_for_in = Arc::clone(&hub);
            let stdin_task = if want_stdin {
                Some(tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        match rd.read(&mut buf).await {
                            Ok(0) | Err(_) => {
                                if stdin_once {
                                    hub_for_in.close_stdin();
                                }
                                break;
                            }
                            Ok(n) => {
                                hub_for_in.push_stdin(buf[..n].to_vec()).await;
                            }
                        }
                    }
                }))
            } else {
                None
            };

            loop {
                tokio::select! {
                    ev = live_rx.recv() => {
                        match ev {
                            Ok(LiveLogEvent::Frame(sf)) => {
                                if sf.seq <= max_hist_seq {
                                    continue;
                                }
                                let include = match sf.frame.stream {
                                    StreamType::Stdout | StreamType::Stdin => want_stdout,
                                    StreamType::Stderr => want_stderr,
                                };
                                if !include {
                                    continue;
                                }
                                let payload = if tty {
                                    sf.frame.data
                                } else {
                                    encode_mux_frame(sf.frame.stream, &sf.frame.data)
                                };
                                if wr.write_all(&payload).await.is_err() || wr.flush().await.is_err() {
                                    break;
                                }
                            }
                            Ok(LiveLogEvent::Eof) | Err(broadcast::error::RecvError::Closed) => break,
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        }
                    }
                    changed = exit_rx.changed() => {
                        if changed.is_err() || exit_rx.borrow().is_some() {
                            // Drain any remaining buffered output frames before closing.
                            while let Ok(LiveLogEvent::Frame(sf)) = live_rx.try_recv() {
                                if sf.seq <= max_hist_seq {
                                    continue;
                                }
                                let payload = if tty {
                                    sf.frame.data
                                } else {
                                    encode_mux_frame(sf.frame.stream, &sf.frame.data)
                                };
                                let _ = wr.write_all(&payload).await;
                            }
                            let _ = wr.flush().await;
                            break;
                        }
                    }
                }
            }

            if let Some(t) = stdin_task {
                t.abort();
            }
            let _ = wr.shutdown().await;
        }))
    }

    async fn require_running_agent(
        &self,
        id_or_name: &str,
    ) -> Result<(PersistedContainer, Arc<AgentClient>), HttpError> {
        let c = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;

        let rt = self
            .running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&c.id)
            .cloned()
            .ok_or_else(|| {
                HttpError::conflict(format!("Container {} is not running", c.id))
            })?;

        let agent = rt
            .agent
            .clone()
            .ok_or_else(|| HttpError::conflict("guest agent is not connected"))?;
        Ok((c, agent))
    }

    async fn stat_guest_path_header(
        &self,
        agent: &AgentClient,
        guest_path: &str,
    ) -> Result<String, HttpError> {
        let is_windows = agent.guest_info().os.eq_ignore_ascii_case("windows");
        let cmd = if is_windows {
            let ps_path = format!("'{}'", guest_path.replace('\'', "''"));
            let script = format!(
                "$p = {ps_path}; if (-not (Test-Path -LiteralPath $p)) {{ exit 1 }}; \
                 $it = Get-Item -LiteralPath $p -Force; \
                 if ($it.PSIsContainer) {{ [Console]::Out.Write('D:0') }} \
                 else {{ [Console]::Out.Write('F:' + $it.Length) }}"
            );
            vec![
                "powershell.exe".to_string(),
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                script,
            ]
        } else {
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "if [ -d \"$1\" ]; then printf 'D:0'; elif [ -e \"$1\" ]; then printf 'F:'; wc -c < \"$1\" | tr -d ' \\n'; else exit 1; fi".to_string(),
                "sh".to_string(),
                guest_path.to_string(),
            ]
        };
        let mut handle = agent
            .exec_start(&ProtoExecStartRequest {
                cmd,
                env: Vec::new(),
                workdir: None,
                user: None,
                tty: false,
                cols: 80,
                rows: 24,
                stdin: false,
            })
            .await
            .map_err(|e| HttpError::internal(format!("stat exec failed: {e}")))?;

        let mut out = Vec::new();
        while let Some(chunk) = handle.output_rx.recv().await {
            if let VmmExecOutput::Stdout(b) = chunk {
                out.extend_from_slice(&b);
            }
        }
        let st = handle
            .wait()
            .await
            .map_err(|e| HttpError::internal(e.to_string()))?;
        if st.exit_code != 0 {
            return Err(HttpError::not_found(format!(
                "Could not find the file {guest_path} in container"
            )));
        }
        let text = String::from_utf8_lossy(&out);
        // Go `os.FileMode`: `ModeDir = 1 << 31 = 2147483648`.
        let (mode, size): (u64, u64) = if text.starts_with("D:") {
            (2_147_483_648u64 | 0o755, 0)
        } else {
            let sz = text
                .strip_prefix("F:")
                .unwrap_or("0")
                .trim()
                .parse::<u64>()
                .unwrap_or(0);
            (0o644, sz)
        };
        let name = Path::new(guest_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("/");
        let stat_json = json!({
            "name": name,
            "size": size,
            "mode": mode,
            "mtime": now_rfc3339(),
            "linkTarget": ""
        });
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&stat_json).unwrap_or_default());
        Ok(encoded)
    }

    async fn handle_archive_head(
        &self,
        id_or_name: &str,
        req: &HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let path = req
            .query_param("path")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HttpError::bad_request("missing `path` query parameter"))?;
        let (_, agent) = self.require_running_agent(id_or_name).await?;
        let stat_b64 = self.stat_guest_path_header(&agent, path).await?;
        Ok(HttpResp::empty(200).with_header("X-Docker-Container-Path-Stat", stat_b64))
    }

    async fn handle_archive_get(
        &self,
        id_or_name: &str,
        req: &HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let path = req
            .query_param("path")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HttpError::bad_request("missing `path` query parameter"))?
            .to_string();
        let (c, agent) = self.require_running_agent(id_or_name).await?;
        let stream_guard = ActiveStreamGuard::acquire(self, &c.id);
        let stat_b64 = self.stat_guest_path_header(&agent, &path).await?;

        let (duplex_client, mut duplex_server) = tokio::io::duplex(64 * 1024);
        let (tx, resp) = HttpResp::chunked_stream("application/x-tar");

        tokio::spawn(async move {
            let _stream_guard = stream_guard;
            let _ = agent.get_archive(&path, duplex_client).await;
        });

        tokio::spawn(async move {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match duplex_server.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(resp.with_header("X-Docker-Container-Path-Stat", stat_b64))
    }

    async fn handle_archive_put(
        &self,
        id_or_name: &str,
        mut req: HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let path = req
            .query_param("path")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HttpError::bad_request("missing `path` query parameter"))?
            .to_string();
        let (c, agent) = self.require_running_agent(id_or_name).await?;
        let _stream_guard = ActiveStreamGuard::acquire(self, &c.id);

        if let Some(rx) = req.body_stream.take() {
            let reader = StreamBodyReader::new(rx);
            // Sniff gzip magic or pass None; standard Docker `PUT /archive` sends uncompressed tar
            // (or gzipped tar). Inspecting first 2 bytes handles both `docker cp` and `put_archive`!
            let mut peek_reader = PeekableArchiveReader::new(reader).await.map_err(|e| {
                HttpError::bad_request(format!("failed reading archive upload: {e}"))
            })?;
            let compression = if peek_reader.is_gzip() {
                ArchiveCompression::Gzip
            } else {
                ArchiveCompression::None
            };
            agent
                .put_archive(&path, compression, &mut peek_reader)
                .await
                .map_err(|e| HttpError::internal(format!("put_archive failed: {e}")))?;
        } else {
            let compression = if req.body.len() >= 2 && req.body[0] == 0x1f && req.body[1] == 0x8b {
                ArchiveCompression::Gzip
            } else {
                ArchiveCompression::None
            };
            agent
                .put_archive(&path, compression, &req.body[..])
                .await
                .map_err(|e| HttpError::internal(format!("put_archive failed: {e}")))?;
        }
        Ok(HttpResp::empty(200))
    }

    // -----------------------------------------------------------------------
    // Exec Handlers
    // -----------------------------------------------------------------------

    async fn handle_exec_create(
        &self,
        container_id_or_name: &str,
        req: &HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let c = self
            .state_db
            .find_container(container_id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| {
                HttpError::not_found(format!("No such container: {container_id_or_name}"))
            })?;

        let is_ext_running = c.status == "running"
            && self
                .external_runtimes
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&c.id);
        if !is_ext_running {
            let _ = self.require_running_agent(&c.id).await?;
        }

        let exec_req: ExecCreateRequest = req.json_body()?;
        if exec_req.cmd.is_empty() {
            return Err(HttpError::bad_request("exec command cannot be empty"));
        }

        let exec_id = self.alloc_hex64_id();
        let rec = Arc::new(ExecSessionRecord {
            id: exec_id.clone(),
            container_id: c.id,
            req: exec_req,
            created_at: Instant::now(),
            finished_at: Mutex::new(None),
            started: Mutex::new(false),
            running: Mutex::new(false),
            exit_code: Mutex::new(None),
            pid: Mutex::new(None),
            resize_tx: Mutex::new(None),
        });
        self.exec_sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(exec_id.clone(), rec);
        self.prune_exec_sessions();

        HttpResp::json(201, &ExecCreateResponse { id: exec_id })
    }

    async fn handle_exec_start(&self, exec_id: &str, req: &HttpReq) -> Result<HttpResp, HttpError> {
        let session = self
            .exec_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(exec_id)
            .cloned()
            .ok_or_else(|| HttpError::not_found(format!("No such exec instance: {exec_id}")))?;

        {
            let mut started = session.started.lock().unwrap_or_else(|e| e.into_inner());
            if *started {
                return Err(HttpError::conflict("exec session already started"));
            }
            *started = true;
        }

        let start_req: ApiExecStartRequest = req.json_body()?;

        // External Provider non-interactive exec path (`instance.exec` JSON-RPC 2.0).
        let ext_opt = self
            .external_runtimes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session.container_id)
            .cloned();
        if let Some(ext_rt) = ext_opt {
            let c = self
                .state_db
                .find_container(&session.container_id)
                .map_err(|e| HttpError::internal(e.to_string()))?
                .ok_or_else(|| {
                    HttpError::not_found(format!("No such container: {}", session.container_id))
                })?;
            if c.status != "running" {
                return Err(HttpError::conflict(format!(
                    "Container {} is not running",
                    c.id
                )));
            }
            let tty = start_req.tty || session.req.tty.unwrap_or(false);
            let detach = start_req.detach;
            let attach_stdout = session.req.attach_stdout.unwrap_or(true);
            let attach_stderr = session.req.attach_stderr.unwrap_or(true);
            let merged_env = merge_env_lists(
                c.config.env.as_deref().unwrap_or(&[]),
                session.req.env.as_deref(),
            );
            let env_pairs = parse_env_pairs(&merged_env);
            let workdir = session
                .req
                .working_dir
                .clone()
                .filter(|s| !s.is_empty())
                .or_else(|| c.config.working_dir.clone());
            let exec_rpc = ProviderExecRequest {
                instance_id: c.id.clone(),
                cmd: session.req.cmd.clone(),
                env: env_pairs,
                workdir,
                timeout_ms: None,
            };

            *session.running.lock().unwrap_or_else(|e| e.into_inner()) = true;

            if detach {
                let sess_bg = Arc::clone(&session);
                tokio::spawn(async move {
                    let code = match ext_rt.client.instance_exec(&exec_rpc).await {
                        Ok(res) => res.exit_code as i64,
                        Err(_) => 127,
                    };
                    *sess_bg.exit_code.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
                    *sess_bg.running.lock().unwrap_or_else(|e| e.into_inner()) = false;
                    *sess_bg
                        .finished_at
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
                });
                return Ok(HttpResp::empty(200));
            }

            let res = ext_rt.client.instance_exec(&exec_rpc).await.map_err(|e| {
                *session.exit_code.lock().unwrap_or_else(|e| e.into_inner()) = Some(127);
                *session.running.lock().unwrap_or_else(|e| e.into_inner()) = false;
                *session
                    .finished_at
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
                HttpError::internal(format!(
                    "external provider `{}` instance.exec failed: {e}",
                    ext_rt.provider_name
                ))
            })?;

            *session.exit_code.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(res.exit_code as i64);
            *session.running.lock().unwrap_or_else(|e| e.into_inner()) = false;
            *session
                .finished_at
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());

            let upgrade = req.wants_upgrade();
            return Ok(HttpResp::hijack(tty, upgrade, move |mut io: PrefixedIo| async move {
                if attach_stdout && !res.stdout.is_empty() {
                    let data = res.stdout.as_bytes();
                    let payload = if tty {
                        Bytes::copy_from_slice(data)
                    } else {
                        encode_mux_frame(StreamType::Stdout, data)
                    };
                    let _ = io.write_all(&payload).await;
                }
                if attach_stderr && !res.stderr.is_empty() {
                    let data = res.stderr.as_bytes();
                    let payload = if tty {
                        Bytes::copy_from_slice(data)
                    } else {
                        encode_mux_frame(StreamType::Stderr, data)
                    };
                    let _ = io.write_all(&payload).await;
                }
                let _ = io.flush().await;
                let _ = io.shutdown().await;
            }));
        }

        let (c, agent) = self.require_running_agent(&session.container_id).await?;
        let stream_guard = ActiveStreamGuard::acquire(self, &c.id);

        let tty = start_req.tty || session.req.tty.unwrap_or(false);
        let detach = start_req.detach;
        let attach_stdin = session.req.attach_stdin.unwrap_or(false) && !detach;
        let attach_stdout = session.req.attach_stdout.unwrap_or(true);
        let attach_stderr = session.req.attach_stderr.unwrap_or(true);

        let merged_env = merge_env_lists(
            c.config.env.as_deref().unwrap_or(&[]),
            session.req.env.as_deref(),
        );
        let env_pairs = parse_env_pairs(&merged_env);
        let workdir = session
            .req
            .working_dir
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| c.config.working_dir.clone());
        let user = session
            .req
            .user
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| c.config.user.clone());

        let (rows, cols) = match start_req.console_size {
            Some([h, w]) if h > 0 && w > 0 => (h as u16, w as u16),
            _ => (24, 80),
        };

        let mut handle = agent
            .exec_start(&ProtoExecStartRequest {
                cmd: session.req.cmd.clone(),
                env: env_pairs,
                workdir,
                user,
                tty,
                cols,
                rows,
                stdin: attach_stdin,
            })
            .await
            .map_err(|e| HttpError::internal(format!("exec_start failed: {e}")))?;

        *session.running.lock().unwrap_or_else(|e| e.into_inner()) = true;
        *session.pid.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle.pid as i64);

        if detach {
            let sess_bg = Arc::clone(&session);
            tokio::spawn(async move {
                let _stream_guard = stream_guard;
                while handle.output_rx.recv().await.is_some() {}
                let code = handle
                    .wait()
                    .await
                    .map(|s| s.exit_code as i64)
                    .unwrap_or(137);
                *sess_bg.exit_code.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
                *sess_bg.running.lock().unwrap_or_else(|e| e.into_inner()) = false;
                *sess_bg.finished_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
            });
            return Ok(HttpResp::empty(200));
        }

        let (resize_tx, mut resize_rx) = mpsc::unbounded_channel::<(u16, u16)>();
        *session.resize_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(resize_tx);

        let upgrade = req.wants_upgrade();
        let sess_hijack = Arc::clone(&session);

        Ok(HttpResp::hijack(tty, upgrade, move |io: PrefixedIo| async move {
            let _stream_guard = stream_guard;
            let (mut rd, mut wr) = tokio::io::split(io);
            let stdin_tx = handle.stdin_tx.take();

            let stdin_pump = stdin_tx.map(|tx| tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        match rd.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if tx.send(buf[..n].to_vec()).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }));

            let mut out_open = true;
            let mut resize_open = true;
            while out_open {
                tokio::select! {
                    maybe_out = handle.output_rx.recv(), if out_open => {
                        match maybe_out {
                            Some(VmmExecOutput::Stdout(b)) => {
                                if attach_stdout {
                                    let frame = if tty {
                                        b
                                    } else {
                                        encode_mux_frame(StreamType::Stdout, &b)
                                    };
                                    if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some(VmmExecOutput::Stderr(b)) => {
                                if attach_stderr {
                                    let frame = if tty {
                                        b
                                    } else {
                                        encode_mux_frame(StreamType::Stderr, &b)
                                    };
                                    if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                                        break;
                                    }
                                }
                            }
                            None => {
                                out_open = false;
                            }
                        }
                    }
                    maybe_sz = resize_rx.recv(), if resize_open => {
                        match maybe_sz {
                            Some((w, h)) => {
                                let _ = handle.resize_pty(w, h).await;
                            }
                            None => {
                                resize_open = false;
                            }
                        }
                    }
                }
            }

            let code = handle
                .wait()
                .await
                .map(|s| s.exit_code as i64)
                .unwrap_or(137);
            // Record final exit code BEFORE closing hijacked stream so an immediate
            // `GET /exec/{id}/json` sees `Running: false` and `ExitCode` right away!
            *sess_hijack
                .exit_code
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(code);
            *sess_hijack
                .running
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = false;
            *sess_hijack
                .finished_at
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
            *sess_hijack
                .resize_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;

            if let Some(p) = stdin_pump {
                p.abort();
            }
            let _ = wr.shutdown().await;
        }))
    }

    fn handle_exec_resize(&self, exec_id: &str, req: &HttpReq) -> Result<HttpResp, HttpError> {
        let session = self
            .exec_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(exec_id)
            .cloned()
            .ok_or_else(|| HttpError::not_found(format!("No such exec instance: {exec_id}")))?;
        let cols: u16 = req
            .query_param("w")
            .and_then(|s| s.parse().ok())
            .unwrap_or(80);
        let rows: u16 = req
            .query_param("h")
            .and_then(|s| s.parse().ok())
            .unwrap_or(24);
        if let Some(ref tx) = *session.resize_tx.lock().unwrap_or_else(|e| e.into_inner()) {
            let _ = tx.send((cols, rows));
        }
        Ok(HttpResp::empty(200))
    }

    fn handle_exec_inspect(&self, exec_id: &str) -> Result<HttpResp, HttpError> {
        let session = self
            .exec_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(exec_id)
            .cloned()
            .ok_or_else(|| HttpError::not_found(format!("No such exec instance: {exec_id}")))?;

        let started = *session.started.lock().unwrap_or_else(|e| e.into_inner());
        let running = *session.running.lock().unwrap_or_else(|e| e.into_inner());
        let exit_code = *session.exit_code.lock().unwrap_or_else(|e| e.into_inner());
        let pid = *session.pid.lock().unwrap_or_else(|e| e.into_inner());
        let entrypoint = session.req.cmd.first().cloned().unwrap_or_default();
        let arguments = if session.req.cmd.len() > 1 {
            session.req.cmd[1..].to_vec()
        } else {
            Vec::new()
        };

        let inspect = ExecInspect {
            id: session.id.clone(),
            running,
            exit_code: if !started || running {
                None
            } else {
                Some(exit_code.unwrap_or(0))
            },
            process_config: Some(ExecProcessConfig {
                privileged: session.req.privileged.unwrap_or(false),
                user: session.req.user.clone(),
                tty: session.req.tty.unwrap_or(false),
                entrypoint,
                arguments,
            }),
            open_stdin: session.req.attach_stdin.unwrap_or(false),
            open_stderr: session.req.attach_stderr.unwrap_or(true),
            open_stdout: session.req.attach_stdout.unwrap_or(true),
            can_remove: Some(!running),
            container_id: session.container_id.clone(),
            detach_keys: session.req.detach_keys.clone(),
            pid,
        };
        HttpResp::json(200, &inspect)
    }

    // -----------------------------------------------------------------------
    // Main HTTP Request Router
    // -----------------------------------------------------------------------

    pub async fn route(self: Arc<Self>, req: HttpReq) -> Result<HttpResp, HttpError> {
        let method = req.method.as_str();
        let path = req.path.as_str();

        // 1. System & Events
        match (method, path) {
            ("GET" | "HEAD", "/_ping") => {
                return Ok(HttpResp::text(200, "OK").with_header("Builder-Version", "1"));
            }
            ("GET", "/version") => return self.handle_version(),
            ("GET", "/info") => return self.handle_info(),
            ("GET", "/events") => return self.handle_events(&req),
            ("GET", "/system/df") => return self.handle_df(),
            _ => {}
        }

        // 2. OSKit `/oskit/v1/*` VM Extensions
        if path.starts_with("/oskit/v1/") {
            return self.route_oskit_v1(req).await;
        }

        // 3. Containers
        if method == "GET" && path == "/containers/json" {
            let all = req.query_bool("all");
            let filters = req.query_map_vec("filters").map_err(HttpError::bad_request)?;
            let list = self.build_container_summaries(all, &filters)?;
            return HttpResp::json(200, &list);
        }
        if method == "POST" && path == "/containers/create" {
            return self.handle_container_create(&req).await;
        }
        if method == "POST" && path == "/containers/prune" {
            let filters = req.query_map_vec("filters").map_err(HttpError::bad_request)?;
            return self.handle_containers_prune(&filters).await;
        }
        if let Some(rest) = path.strip_prefix("/containers/") {
            if let Some(id) = rest.strip_suffix("/json")
                && method == "GET"
            {
                return self.handle_container_inspect(id);
            }
            if let Some(id) = rest.strip_suffix("/start")
                && method == "POST"
            {
                self.start_container_by_id(id).await?;
                return Ok(HttpResp::empty(204));
            }
            if let Some(id) = rest.strip_suffix("/stop")
                && method == "POST"
            {
                let t = req.query_param("t").and_then(|s| s.parse::<u64>().ok());
                return self.handle_container_stop(id, t).await;
            }
            if let Some(id) = rest.strip_suffix("/kill")
                && method == "POST"
            {
                let sig = req.query_param("signal");
                return self.handle_container_kill(id, sig).await;
            }
            if let Some(id) = rest.strip_suffix("/restart")
                && method == "POST"
            {
                let t = req.query_param("t").and_then(|s| s.parse::<u64>().ok());
                return self.handle_container_restart(id, t).await;
            }
            if let Some(id) = rest.strip_suffix("/pause")
                && method == "POST"
            {
                return self.handle_container_pause(id, true).await;
            }
            if let Some(id) = rest.strip_suffix("/unpause")
                && method == "POST"
            {
                return self.handle_container_pause(id, false).await;
            }
            if let Some(id) = rest.strip_suffix("/rename")
                && method == "POST"
            {
                return self.handle_container_rename(id, &req);
            }
            if let Some(id) = rest.strip_suffix("/stats")
                && method == "GET"
            {
                return self.handle_container_stats(id, &req).await;
            }
            if let Some(id) = rest.strip_suffix("/wait")
                && method == "POST"
            {
                return self.handle_container_wait(id, &req).await;
            }
            if let Some(id) = rest.strip_suffix("/resize")
                && method == "POST"
            {
                return self.handle_container_resize(id, &req);
            }
            if let Some(id) = rest.strip_suffix("/logs")
                && method == "GET"
            {
                return self.handle_container_logs(id, &req).await;
            }
            if let Some(id) = rest.strip_suffix("/attach")
                && method == "POST"
            {
                return self.handle_container_attach(id, &req).await;
            }
            if let Some(id) = rest.strip_suffix("/exec")
                && method == "POST"
            {
                return self.handle_exec_create(id, &req).await;
            }
            if let Some(id) = rest.strip_suffix("/archive") {
                let id_owned = id.to_string();
                return match method {
                    "HEAD" => self.handle_archive_head(&id_owned, &req).await,
                    "GET" => self.handle_archive_get(&id_owned, &req).await,
                    "PUT" => self.handle_archive_put(&id_owned, req).await,
                    _ => Err(HttpError::bad_request("unsupported archive method")),
                };
            }
            if method == "DELETE" && !rest.contains('/') {
                let force = req.query_bool("force");
                let v = req.query_bool("v");
                self.remove_container_by_id(rest, force, v).await?;
                return Ok(HttpResp::empty(204));
            }
        }

        // 4. Exec
        if let Some(rest) = path.strip_prefix("/exec/") {
            if let Some(id) = rest.strip_suffix("/start")
                && method == "POST"
            {
                return self.handle_exec_start(id, &req).await;
            }
            if let Some(id) = rest.strip_suffix("/resize")
                && method == "POST"
            {
                return self.handle_exec_resize(id, &req);
            }
            if let Some(id) = rest.strip_suffix("/json")
                && method == "GET"
            {
                return self.handle_exec_inspect(id);
            }
        }

        // 5. Images, Build, Commit, Volumes, Networks
        self.route_resources(req).await
    }
}

impl RequestHandler for OskitEngine {
    fn handle(
        &self,
        req: HttpReq,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResp, HttpError>> + Send>> {
        // Reconstruct an Arc<OskitEngine> via an internal wrapper? Wait: RequestHandler receives `&self`,
        // so let's implement RequestHandler for `Arc<OskitEngine>` or pass `Arc<OskitEngine>` directly!
        let _ = req;
        Box::pin(async {
            Err(HttpError::internal(
                "use Arc<OskitEngine> via EngineHandler",
            ))
        })
    }
}

// ---------------------------------------------------------------------------
// Utility Helpers
// ---------------------------------------------------------------------------

struct PeekableArchiveReader<R> {
    prefix: [u8; 2],
    prefix_len: usize,
    prefix_pos: usize,
    inner: R,
}

impl<R: tokio::io::AsyncRead + Unpin> PeekableArchiveReader<R> {
    async fn new(mut inner: R) -> std::io::Result<Self> {
        let mut prefix = [0u8; 2];
        let mut filled = 0;
        while filled < 2 {
            let n = inner.read(&mut prefix[filled..]).await?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        Ok(Self {
            prefix,
            prefix_len: filled,
            prefix_pos: 0,
            inner,
        })
    }

    fn is_gzip(&self) -> bool {
        self.prefix_len == 2 && self.prefix[0] == 0x1f && self.prefix[1] == 0x8b
    }
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PeekableArchiveReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.prefix_pos < self.prefix_len {
            let rem = self.prefix_len - self.prefix_pos;
            let take = rem.min(buf.remaining());
            buf.put_slice(&self.prefix[self.prefix_pos..self.prefix_pos + take]);
            self.prefix_pos += take;
            return std::task::Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

pub(crate) fn discover_runtime_paths_robust() -> QemuRuntimePaths {
    let env_rt = env::var_os("OSKIT_RUNTIME_DIR").map(PathBuf::from);
    let home = user_home_dir();
    let cwd = env::current_dir().ok();

    let mut workspace = cwd.clone();
    if workspace
        .as_ref()
        .is_none_or(|d| !d.ancestors().take(4).any(|a| a.join(".tmp/runtime").is_dir()))
        && let Ok(exe) = env::current_exe()
    {
        for anc in exe.ancestors().take(6) {
            if anc.join(".tmp/runtime").is_dir() {
                workspace = Some(anc.to_path_buf());
                break;
            }
        }
    }

    QemuRuntimePaths::discover_with_options(
        env_rt.as_deref(),
        home.as_deref(),
        workspace.as_deref(),
        env::var_os("PATH").as_deref(),
        true,
    )
}

pub(crate) fn default_linux_kernel_cmdline(guest: GuestPlatform) -> String {
    let console = match guest.arch() {
        oskit_vmm::Arch::Amd64 => "ttyS0",
        oskit_vmm::Arch::Arm64 => "ttyAMA0",
    };
    format!(
        "console={console} root=/dev/vda rootfstype=ext4 rw rootwait init=/sbin/oskit-init quiet loglevel=3 random.trust_cpu=on"
    )
}

pub(crate) fn is_linux_family_os(os: &str) -> bool {
    matches!(
        os.trim().to_ascii_lowercase().as_str(),
        "linux" | "android" | "openharmony" | "ohos"
    )
}

pub(crate) fn is_external_provider_platform(platform: &str) -> bool {
    let trimmed = platform.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(gp) = GuestPlatform::from_str(trimmed)
        && gp.requires_external_provider()
    {
        return true;
    }
    let lc = trimmed.to_ascii_lowercase();
    lc.starts_with("ios/")
        || lc.starts_with("harmonyos/")
        || lc.starts_with("watchos/")
        || lc.starts_with("tvos/")
}

pub(crate) fn is_guest_init_binary(ep: &[String]) -> bool {
    ep.len() == 1
        && matches!(
            ep[0].as_str(),
            "/sbin/oskit-init"
                | "/sbin/oskit-agent"
                | "/sbin/init"
                | "/init"
                | "oskit-init"
                | "/oskit/android-entry.sh"
                | "/oskit/ohos-entry.sh"
        )
}

pub(crate) fn resolve_container_command(
    req_ep: Option<&[String]>,
    req_cmd: Option<&[String]>,
    img_ep: &[String],
    img_cmd: &[String],
) -> (Vec<String>, String, Vec<String>, String) {
    let mut full = Vec::new();
    if let Some(ep) = req_ep.filter(|s| !s.is_empty()) {
        full.extend_from_slice(ep);
        if let Some(c) = req_cmd {
            full.extend_from_slice(c);
        } else {
            full.extend_from_slice(img_cmd);
        }
    } else if let Some(c) = req_cmd.filter(|s| !s.is_empty()) {
        if !img_ep.is_empty() && !is_guest_init_binary(img_ep) {
            full.extend_from_slice(img_ep);
        }
        full.extend_from_slice(c);
    } else {
        if !img_ep.is_empty() && !is_guest_init_binary(img_ep) {
            full.extend_from_slice(img_ep);
        }
        full.extend_from_slice(img_cmd);
    }

    if full.is_empty() {
        let init_path = img_ep
            .first()
            .cloned()
            .unwrap_or_else(|| "/sbin/oskit-init".to_string());
        (Vec::new(), init_path.clone(), Vec::new(), init_path)
    } else {
        let path = full[0].clone();
        let args = full[1..].to_vec();
        let display = full.join(" ");
        (full, path, args, display)
    }
}

fn compute_guest_main_command(
    container: &PersistedContainer,
    image_rec: &ImageRecord,
) -> Option<Vec<String>> {
    let req_ep = container.config.entrypoint.as_deref();
    let req_cmd = container.config.cmd.as_deref();
    let (full, _, _, _) = resolve_container_command(
        req_ep,
        req_cmd,
        &image_rec.config.runtime.entrypoint,
        &image_rec.config.runtime.cmd,
    );
    if full.is_empty() || is_guest_init_binary(&full) {
        None
    } else {
        Some(full)
    }
}

pub(crate) fn merge_env_lists(base: &[String], overrides: Option<&[String]>) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    let mut map: HashMap<String, String> = HashMap::new();
    for item in base {
        let (k, v) = item.split_once('=').unwrap_or((item.as_str(), ""));
        if !map.contains_key(k) {
            keys.push(k.to_string());
        }
        map.insert(k.to_string(), v.to_string());
    }
    if let Some(ov) = overrides {
        for item in ov {
            let (k, v) = item.split_once('=').unwrap_or((item.as_str(), ""));
            if !map.contains_key(k) {
                keys.push(k.to_string());
            }
            map.insert(k.to_string(), v.to_string());
        }
    }
    keys.into_iter()
        .filter_map(|k| map.remove(&k).map(|v| format!("{k}={v}")))
        .collect()
}

fn is_host_filesystem_path(s: &str) -> bool {
    if s.starts_with('/') || s.starts_with("./") || s.starts_with("../") || s == "." || s == ".." {
        return true;
    }
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn split_docker_bind(spec: &str) -> Option<(&str, &str, Option<&str>)> {
    // Handle Windows drive letter prefix like `C:\host:/guest[:opts]`.
    let bytes = spec.as_bytes();
    let first_colon = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        spec[2..].find(':').map(|i| i + 2)?
    } else {
        spec.find(':')?
    };
    let src = &spec[..first_colon];
    let rest = &spec[first_colon + 1..];
    if src.is_empty() || rest.is_empty() {
        return None;
    }
    let rest_bytes = rest.as_bytes();
    let second_colon = if rest_bytes.len() >= 2
        && rest_bytes[0].is_ascii_alphabetic()
        && rest_bytes[1] == b':'
        && (rest_bytes.len() == 2 || rest_bytes[2] == b'\\' || rest_bytes[2] == b'/')
    {
        rest[2..].find(':').map(|i| i + 2)
    } else {
        rest.find(':')
    };
    match second_colon {
        Some(idx) => {
            let dst = &rest[..idx];
            let opts = &rest[idx + 1..];
            (!dst.is_empty()).then_some((src, dst, Some(opts)))
        }
        None => Some((src, rest, None)),
    }
}

pub(crate) fn parse_port_proto(s: &str) -> Option<(u16, Protocol)> {
    let (p_str, proto_str) = s.split_once('/').unwrap_or((s, "tcp"));
    let port = p_str.trim().parse::<u16>().ok()?;
    let proto = if proto_str.eq_ignore_ascii_case("udp") {
        Protocol::Udp
    } else {
        Protocol::Tcp
    };
    Some((port, proto))
}

pub(crate) fn mac_from_container_id(container_id: &str, iface_idx: u8) -> [u8; 6] {
    let b = hex::decode(&container_id[..container_id.len().min(8)]).unwrap_or_else(|_| vec![1, 2, 3, 4]);
    [
        0x02,
        0x4F,
        b.first().copied().unwrap_or(1),
        b.get(1).copied().unwrap_or(2),
        b.get(2).copied().unwrap_or(3),
        b.get(3).copied().unwrap_or(4).wrapping_add(iface_idx),
    ]
}

pub(crate) fn persisted_ep_to_api(ep: &PersistedNetworkEndpoint) -> EndpointSettings {
    EndpointSettings {
        aliases: if ep.aliases.is_empty() {
            None
        } else {
            Some(ep.aliases.clone())
        },
        network_id: Some(ep.network_id.clone()),
        endpoint_id: Some(ep.endpoint_id.clone()),
        ip_address: Some(ep.ip_address.clone()),
        ip_prefix_len: Some(ep.ip_prefix_len),
        gateway: Some(ep.gateway.clone()),
        mac_address: Some(ep.mac_address.clone()),
        ipam_config: None,
        links: None,
    }
}

/// Pre-compiled Docker `/containers/json` filter set so regexes and integer codes
/// are parsed once per query instead of once per container.
struct CompiledContainerFilters<'a> {
    raw: &'a HashMap<String, Vec<String>>,
    name_patterns: Option<Vec<CompiledPattern>>,
    exited_codes: Option<Vec<Option<i64>>>,
}

impl<'a> CompiledContainerFilters<'a> {
    fn compile(raw: &'a HashMap<String, Vec<String>>) -> Self {
        let name_patterns = raw
            .get("name")
            .filter(|v| !v.is_empty())
            .map(|vals| vals.iter().map(|v| CompiledPattern::compile(v)).collect());
        let exited_codes = raw
            .get("exited")
            .filter(|v| !v.is_empty())
            .map(|vals| vals.iter().map(|v| v.parse::<i64>().ok()).collect());
        Self {
            raw,
            name_patterns,
            exited_codes,
        }
    }

    fn matches(&self, c: &PersistedContainer) -> bool {
        for (key, vals) in self.raw {
            if vals.is_empty() {
                continue;
            }
            let matched = match key.as_str() {
                "id" => vals.iter().any(|v| c.id == *v || c.id.starts_with(v)),
                "name" => self
                    .name_patterns
                    .as_ref()
                    .is_some_and(|pats| pats.iter().any(|p| p.is_match_container_name(&c.name))),
                "status" => vals
                    .iter()
                    .any(|v| c.status.eq_ignore_ascii_case(v.trim())),
                "label" => matches_label_filters(c.config.labels.as_ref(), vals),
                "label!" => matches_negated_label_filters(c.config.labels.as_ref(), vals),
                "health" => {
                    let status = c
                        .health
                        .as_ref()
                        .map(|h| h.status.as_str())
                        .unwrap_or("none");
                    vals.iter().any(|v| status.eq_ignore_ascii_case(v.trim()))
                }
                "network" => vals.iter().any(|v| {
                    c.networks.values().any(|ep| {
                        ep.network_name == *v
                            || ep.network_id == *v
                            || ep.network_id.starts_with(v)
                    })
                }),
                "volume" => vals.iter().any(|v| {
                    c.mounts.iter().any(|m| {
                        m.destination == *v
                            || m.source == *v
                            || matches!(&m.kind, PersistedMountKind::NamedVolume { volume_name, .. } if volume_name == v)
                    })
                }),
                "ancestor" => vals
                    .iter()
                    .any(|v| c.image == *v || c.image_id == *v || c.image_id.contains(v)),
                "exited" => {
                    c.status == "exited"
                        && self
                            .exited_codes
                            .as_ref()
                            .is_some_and(|codes| codes.contains(&Some(c.exit_code)))
                }
                _ => true,
            };
            if !matched {
                return false;
            }
        }
        true
    }
}

fn event_matches_filters(
    ev: &EventMessage,
    filters: &HashMap<String, Vec<String>>,
) -> bool {
    for (k, vals) in filters {
        if vals.is_empty() {
            continue;
        }
        let ok = match k.as_str() {
            "type" => vals.iter().any(|v| ev.r#type.eq_ignore_ascii_case(v)),
            "event" => vals.contains(&ev.action),
            "container" => {
                let actor = ev.actor.as_ref();
                vals.iter().any(|v| {
                    if ev.r#type.eq_ignore_ascii_case("container") {
                        actor.is_some_and(|a| {
                            a.id == *v
                                || a.id.starts_with(v)
                                || a.attributes.get("name").is_some_and(|n| n == v)
                        })
                    } else if ev.r#type.eq_ignore_ascii_case("network") {
                        actor.is_some_and(|a| {
                            a.attributes
                                .get("container")
                                .is_some_and(|cid| cid == v || cid.starts_with(v))
                        })
                    } else {
                        false
                    }
                })
            }
            "image" => {
                let actor = ev.actor.as_ref();
                vals.iter().any(|v| {
                    if ev.r#type.eq_ignore_ascii_case("image") {
                        actor.is_some_and(|a| {
                            a.id == *v
                                || a.id.starts_with(v)
                                || a.attributes.get("name").is_some_and(|n| n == v)
                        })
                    } else if ev.r#type.eq_ignore_ascii_case("container") {
                        actor.is_some_and(|a| a.attributes.get("image").is_some_and(|im| im == v))
                            || ev.from.as_deref() == Some(v.as_str())
                    } else {
                        false
                    }
                })
            }
            "volume" => {
                let actor = ev.actor.as_ref();
                ev.r#type.eq_ignore_ascii_case("volume")
                    && vals.iter().any(|v| {
                        actor.is_some_and(|a| {
                            a.id == *v || a.attributes.get("name").is_some_and(|n| n == v)
                        })
                    })
            }
            "network" => {
                let actor = ev.actor.as_ref();
                ev.r#type.eq_ignore_ascii_case("network")
                    && vals.iter().any(|v| {
                        actor.is_some_and(|a| {
                            a.id == *v
                                || a.id.starts_with(v)
                                || a.attributes.get("name").is_some_and(|n| n == v)
                        })
                    })
            }
            "label" => {
                let attrs = ev.actor.as_ref().map(|a| &a.attributes);
                matches_label_filters(attrs, vals)
            }
            "label!" => {
                let attrs = ev.actor.as_ref().map(|a| &a.attributes);
                matches_negated_label_filters(attrs, vals)
            }
            _ => true,
        };
        if !ok {
            return false;
        }
    }
    true
}

fn is_valid_container_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Verifies process identity and terminates an orphan hypervisor PID left behind by a prior daemon crash.
fn terminate_orphan_container_pid(pid: u32, expected_start_token: Option<&str>) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return false;
    }
    // Verify identity to guarantee we NEVER kill a recycled unrelated PID.
    let token_matches = expected_start_token
        .and_then(|exp| read_process_start_token(pid).map(|actual| actual == exp));
    if token_matches == Some(false) {
        return false;
    }
    let looks_like_hypervisor = process_looks_like_hypervisor(pid);
    if token_matches.is_none() && !looks_like_hypervisor {
        return false;
    }

    #[cfg(unix)]
    {
        // Check process is still alive before signaling.
        let alive = unsafe { libc::kill(pid as libc::pid_t, 0) } == 0;
        if !alive {
            return false;
        }
        unsafe {
            let _ = libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < deadline {
            if unsafe { libc::kill(pid as libc::pid_t, 0) } != 0 {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        unsafe {
            let _ = libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        // Brief grace for kernel to reap.
        std::thread::sleep(Duration::from_millis(50));
        true
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_TERMINATE, TerminateProcess,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if handle.is_null() {
                return false;
            }
            let ok = TerminateProcess(handle, 137) != 0;
            let _ = CloseHandle(handle);
            ok
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (pid, expected_start_token);
        false
    }
}

fn process_looks_like_hypervisor(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
            let c = comm.trim().to_ascii_lowercase();
            if c.contains("qemu") || c.contains("oskit") || c.contains("vfkit") {
                return true;
            }
        }
        if let Ok(cmd) = fs::read(format!("/proc/{pid}/cmdline")) {
            let s = String::from_utf8_lossy(&cmd).to_ascii_lowercase();
            if s.contains("qemu-system") || s.contains("oskit") {
                return true;
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

fn read_proc_cpu_usage_nanos(pid: u32) -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rparen = raw.rfind(')')?;
        let after = raw.get(rparen + 2..)?;
        let fields: Vec<&str> = after.split_whitespace().collect();
        // Field 14 = utime (index 11 after ')'), field 15 = stime (index 12 after ')').
        let utime: u64 = fields.get(11)?.parse().ok()?;
        let stime: u64 = fields.get(12)?.parse().ok()?;
        let ticks_per_sec = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let ns_per_tick = 1_000_000_000u64 / ticks_per_sec;
        Some((
            utime.saturating_mul(ns_per_tick),
            stime.saturating_mul(ns_per_tick),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

fn read_host_system_cpu_nanos() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string("/proc/stat").ok()?;
        let first = raw.lines().next()?;
        let mut sum: u64 = 0;
        for tok in first.split_whitespace().skip(1) {
            if let Ok(v) = tok.parse::<u64>() {
                sum = sum.saturating_add(v);
            }
        }
        let ticks_per_sec = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let ns_per_tick = 1_000_000_000u64 / ticks_per_sec;
        Some(sum.saturating_mul(ns_per_tick))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub(crate) fn dir_size_bytes(dir: &Path) -> u64 {
    let mut sum = 0u64;
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                sum = sum.saturating_add(dir_size_bytes(&p));
            } else if let Ok(b) = oskit_store::allocated_bytes(&p) {
                sum = sum.saturating_add(b);
            } else if let Ok(meta) = fs::metadata(&p) {
                sum = sum.saturating_add(meta.len());
            }
        }
    }
    sum
}

fn go_arch_name() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn read_host_kernel_release() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(rel) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        return rel.trim().to_string();
    }
    std::env::consts::OS.to_string()
}

fn read_host_hostname() -> String {
    #[cfg(unix)]
    if let Ok(h) = fs::read_to_string("/etc/hostname") {
        let t = h.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    env::var("HOSTNAME")
        .or_else(|_| env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "oskit-host".to_string())
}

fn read_host_total_memory_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:")
                && let Some(kb_str) = rest.split_whitespace().next()
                && let Ok(kb) = kb_str.parse::<u64>()
            {
                return kb * 1024;
            }
        }
    }
    8 * 1024 * 1024 * 1024
}

#[cfg(test)]
mod bind_parse_tests {
    use super::*;

    #[test]
    fn split_docker_bind_handles_unix_and_windows_drive_destinations() {
        assert_eq!(
            split_docker_bind("/host/src:/workspace:ro"),
            Some(("/host/src", "/workspace", Some("ro")))
        );
        assert_eq!(
            split_docker_bind(r"/host/src:C:\workspace"),
            Some(("/host/src", r"C:\workspace", None))
        );
        assert_eq!(
            split_docker_bind(r"/host/src:C:\workspace:ro"),
            Some(("/host/src", r"C:\workspace", Some("ro")))
        );
        assert_eq!(
            split_docker_bind(r"winvol:D:\cache:rw"),
            Some(("winvol", r"D:\cache", Some("rw")))
        );
        assert_eq!(
            split_docker_bind(r"C:\host\dir:D:\guest\dir:ro"),
            Some((r"C:\host\dir", r"D:\guest\dir", Some("ro")))
        );
    }

    #[tokio::test]
    async fn bounded_recent_exits_and_exec_sessions_evict_overflow_without_dropping_running() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".tmp")
            .join("scratch")
            .join(format!("engine-bounds-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let engine = OskitEngine::new(OskitPaths::from_root(dir.clone())).unwrap();

        for i in 0..(MAX_RECENT_EXITS + 50) {
            engine.record_recent_exit(&format!("cid-{i}"), (i % 255) as i64);
        }
        assert!(
            engine.recent_exits.read().unwrap().len() <= MAX_RECENT_EXITS,
            "recent_exits must stay bounded"
        );

        // Insert 1 active running exec session + MAX_EXEC_SESSIONS + 20 finished ones.
        let running_sess = Arc::new(ExecSessionRecord {
            id: "exec-live".to_string(),
            container_id: "c1".to_string(),
            req: ExecCreateRequest::default(),
            created_at: Instant::now() - Duration::from_secs(7200),
            finished_at: Mutex::new(None),
            started: Mutex::new(true),
            running: Mutex::new(true),
            exit_code: Mutex::new(None),
            pid: Mutex::new(Some(100)),
            resize_tx: Mutex::new(None),
        });
        engine
            .exec_sessions
            .write()
            .unwrap()
            .insert("exec-live".to_string(), running_sess);

        for i in 0..(MAX_EXEC_SESSIONS + 20) {
            let sess = Arc::new(ExecSessionRecord {
                id: format!("exec-{i}"),
                container_id: "c1".to_string(),
                req: ExecCreateRequest::default(),
                created_at: Instant::now(),
                finished_at: Mutex::new(Some(Instant::now())),
                started: Mutex::new(true),
                running: Mutex::new(false),
                exit_code: Mutex::new(Some(0)),
                pid: Mutex::new(None),
                resize_tx: Mutex::new(None),
            });
            engine
                .exec_sessions
                .write()
                .unwrap()
                .insert(format!("exec-{i}"), sess);
        }
        engine.prune_exec_sessions();
        let guard = engine.exec_sessions.read().unwrap();
        assert!(guard.len() <= MAX_EXEC_SESSIONS, "exec_sessions must stay bounded");
        assert!(guard.contains_key("exec-live"), "active running exec session must never be evicted");
        drop(guard);

        let _ = fs::remove_dir_all(&dir);
    }
}
