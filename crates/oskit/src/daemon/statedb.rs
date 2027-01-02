//! Crash-safe `redb` state store (`state.db`) for containers/VMs, custom networks, and volumes.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Context, Result};
use oskit_client::{ContainerConfig, Health, HostConfig, PortBinding};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

const TABLE_CONTAINERS: TableDefinition<&str, &str> = TableDefinition::new("containers");
const TABLE_CONTAINER_NAMES: TableDefinition<&str, &str> = TableDefinition::new("container_names");
const TABLE_NETWORKS: TableDefinition<&str, &str> = TableDefinition::new("networks");
const TABLE_VOLUMES: TableDefinition<&str, &str> = TableDefinition::new("volumes");

/// Mount classification persisted for each container/VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistedMountKind {
    /// L2 Named Block Volume (`:rw`, `:ro`, or `:cow`).
    NamedVolume {
        volume_name: String,
        mode: String,
        #[serde(default)]
        anonymous: bool,
    },
    /// L3 Host filesystem bind mount (`oskit-fs` / `vhost-user-fs`).
    BindMount {
        host_path: PathBuf,
    },
}

/// Persisted mount specification attached to a container/VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedMount {
    pub kind: PersistedMountKind,
    pub source: String,
    pub destination: String,
    pub read_only: bool,
    pub mode: String,
    #[serde(default)]
    pub transport: Option<String>,
}

/// Per-network endpoint record persisted for a container/VM.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedNetworkEndpoint {
    pub network_id: String,
    pub network_name: String,
    pub endpoint_id: String,
    pub ip_address: String,
    pub ip_prefix_len: i64,
    pub gateway: String,
    pub mac_address: String,
    pub aliases: Vec<String>,
}

/// Complete crash-safe record persisted in `state.db` for a container/VM instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedContainer {
    pub id: String,
    /// Normalized container name without leading `/`.
    pub name: String,
    pub image: String,
    pub image_id: String,
    pub platform: String,
    pub command_display: String,
    pub path: String,
    pub args: Vec<String>,
    pub created_unix: i64,
    pub created_rfc3339: String,
    pub started_at: String,
    pub finished_at: String,
    /// `"created"`, `"running"`, `"paused"`, `"exited"`, or `"dead"`.
    pub status: String,
    pub exit_code: i64,
    pub error: String,
    pub restart_count: i64,
    pub pid: Option<u32>,
    pub process_start_token: Option<String>,
    pub boot_kind: Option<String>,
    #[serde(default)]
    pub vnc_endpoint: Option<String>,
    pub cpus: u32,
    pub memory_mib: u64,
    pub root_disk_size_bytes: Option<u64>,
    pub ephemeral: bool,
    pub auto_remove: bool,
    pub config: ContainerConfig,
    pub host_config: HostConfig,
    pub mounts: Vec<PersistedMount>,
    pub networks: HashMap<String, PersistedNetworkEndpoint>,
    pub active_ports: HashMap<String, Option<Vec<PortBinding>>>,
    pub log_path: PathBuf,
    #[serde(default)]
    pub health: Option<Health>,
}

/// Custom user-created network record persisted in `state.db`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedNetwork {
    pub id: String,
    pub name: String,
    pub driver: String,
    pub subnet_cidr: Option<String>,
    pub gateway: Option<String>,
    pub internal: bool,
    pub attachable: bool,
    pub labels: HashMap<String, String>,
    pub options: HashMap<String, String>,
    pub created_rfc3339: String,
}

/// Volume metadata record persisted in `state.db` alongside `VolumeManager`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedVolumeRecord {
    pub name: String,
    pub driver: String,
    pub labels: HashMap<String, String>,
    pub options: HashMap<String, String>,
    pub created_rfc3339: String,
    #[serde(default)]
    pub anonymous: bool,
}

/// In-memory hot index mirroring `TABLE_CONTAINERS` and `TABLE_CONTAINER_NAMES`.
///
/// All write transactions are serialized by `StateDb::write_mu` so `redb` and the in-memory
/// index never diverge or deadlock; read paths only take a lightweight `RwLock::read()`.
#[derive(Default)]
struct ContainerMemIndex {
    by_id: HashMap<String, PersistedContainer>,
    /// Normalized container name (without leading `/`) -> container ID.
    by_name: HashMap<String, String>,
}

/// Thread-safe `redb` wrapper backing `oskitd`.
#[derive(Clone)]
pub struct StateDb {
    db: Arc<Database>,
    write_mu: Arc<Mutex<()>>,
    containers: Arc<RwLock<ContainerMemIndex>>,
}

impl StateDb {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let db = Database::create(path)
            .with_context(|| format!("failed opening state.db at {}", path.display()))?;

        let mut index = ContainerMemIndex::default();
        let txn = db.begin_write()?;
        {
            let tbl = txn.open_table(TABLE_CONTAINERS)?;
            let mut name_tbl = txn.open_table(TABLE_CONTAINER_NAMES)?;
            let _ = txn.open_table(TABLE_NETWORKS)?;
            let _ = txn.open_table(TABLE_VOLUMES)?;

            for entry in tbl.iter()? {
                let (_, val) = entry?;
                let rec: PersistedContainer = serde_json::from_str(val.value())?;
                let clean = rec.name.trim_start_matches('/').to_string();
                index.by_name.insert(clean, rec.id.clone());
                index.by_id.insert(rec.id.clone(), rec);
            }

            // Reconcile persistent secondary index `TABLE_CONTAINER_NAMES` with `TABLE_CONTAINERS`
            // (handles upgrades from older state.db files and guarantees crash consistency).
            let mut stale_names: Vec<String> = Vec::new();
            for entry in name_tbl.iter()? {
                let (k, v) = entry?;
                let name = k.value();
                let id = v.value();
                if index.by_name.get(name).map(String::as_str) != Some(id) {
                    stale_names.push(name.to_string());
                }
            }
            for stale in stale_names {
                let _ = name_tbl.remove(stale.as_str())?;
            }
            for (name, id) in &index.by_name {
                let needs_update = name_tbl
                    .get(name.as_str())?
                    .is_none_or(|g| g.value() != id.as_str());
                if needs_update {
                    name_tbl.insert(name.as_str(), id.as_str())?;
                }
            }
        }
        txn.commit()?;

        Ok(Self {
            db: Arc::new(db),
            write_mu: Arc::new(Mutex::new(())),
            containers: Arc::new(RwLock::new(index)),
        })
    }

    // -----------------------------------------------------------------------
    // Containers
    // -----------------------------------------------------------------------

    pub fn put_container(&self, container: &PersistedContainer) -> Result<()> {
        let raw = serde_json::to_string(container)?;
        let new_clean = container.name.trim_start_matches('/');

        let _wguard = self.write_mu.lock().unwrap_or_else(|e| e.into_inner());
        let old_clean: Option<String> = {
            let guard = self.containers.read().unwrap_or_else(|e| e.into_inner());
            guard
                .by_id
                .get(&container.id)
                .map(|prev| prev.name.trim_start_matches('/').to_string())
        };

        let mut txn = self.db.begin_write()?;
        if container.auto_remove || container.ephemeral {
            let _ = txn.set_durability(redb::Durability::None);
        }
        {
            let mut tbl = txn.open_table(TABLE_CONTAINERS)?;
            let mut name_tbl = txn.open_table(TABLE_CONTAINER_NAMES)?;
            if let Some(ref prev_name) = old_clean
                && prev_name.as_str() != new_clean
                && name_tbl
                    .get(prev_name.as_str())?
                    .is_some_and(|g| g.value() == container.id.as_str())
            {
                let _ = name_tbl.remove(prev_name.as_str())?;
            }
            tbl.insert(container.id.as_str(), raw.as_str())?;
            name_tbl.insert(new_clean, container.id.as_str())?;
        }
        txn.commit()?;

        let mut guard = self.containers.write().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = guard.by_id.insert(container.id.clone(), container.clone()) {
            let prev_clean = prev.name.trim_start_matches('/');
            if prev_clean != new_clean
                && guard.by_name.get(prev_clean).map(String::as_str) == Some(container.id.as_str())
            {
                guard.by_name.remove(prev_clean);
            }
        }
        guard
            .by_name
            .insert(new_clean.to_string(), container.id.clone());
        Ok(())
    }

    pub fn remove_container(&self, id: &str) -> Result<Option<PersistedContainer>> {
        let _wguard = self.write_mu.lock().unwrap_or_else(|e| e.into_inner());
        let txn = self.db.begin_write()?;
        let removed = {
            let mut tbl = txn.open_table(TABLE_CONTAINERS)?;
            let mut name_tbl = txn.open_table(TABLE_CONTAINER_NAMES)?;
            let rec = tbl
                .remove(id)?
                .map(|g| serde_json::from_str::<PersistedContainer>(g.value()))
                .transpose()?;
            if let Some(ref c) = rec {
                let clean = c.name.trim_start_matches('/');
                if name_tbl
                    .get(clean)?
                    .is_some_and(|g| g.value() == c.id.as_str())
                {
                    let _ = name_tbl.remove(clean)?;
                }
            }
            rec
        };
        txn.commit()?;

        let mut guard = self.containers.write().unwrap_or_else(|e| e.into_inner());
        let mem_removed = guard.by_id.remove(id);
        if let Some(rec) = removed.as_ref().or(mem_removed.as_ref()) {
            let clean = rec.name.trim_start_matches('/');
            if guard.by_name.get(clean).map(String::as_str) == Some(id) {
                guard.by_name.remove(clean);
            }
        }
        Ok(removed)
    }

    pub fn list_containers(&self) -> Result<Vec<PersistedContainer>> {
        let mut out: Vec<PersistedContainer> = {
            let guard = self.containers.read().unwrap_or_else(|e| e.into_inner());
            guard.by_id.values().cloned().collect()
        };
        out.sort_by(|a, b| {
            b.created_unix
                .cmp(&a.created_unix)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    /// Filters containers directly against the in-memory index, cloning only matching entries.
    pub fn filter_containers<F>(&self, mut pred: F) -> Result<Vec<PersistedContainer>>
    where
        F: FnMut(&PersistedContainer) -> bool,
    {
        let mut out: Vec<PersistedContainer> = {
            let guard = self.containers.read().unwrap_or_else(|e| e.into_inner());
            guard
                .by_id
                .values()
                .filter(|c| pred(c))
                .cloned()
                .collect()
        };
        out.sort_by(|a, b| {
            b.created_unix
                .cmp(&a.created_unix)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    /// Resolves a container by exact ID, `/name` or `name`, or unambiguous hex ID prefix (>= 3 chars).
    pub fn find_container(&self, id_or_name: &str) -> Result<Option<PersistedContainer>> {
        let needle = id_or_name.trim();
        if needle.is_empty() {
            return Ok(None);
        }
        let clean_name = needle.trim_start_matches('/');
        let guard = self.containers.read().unwrap_or_else(|e| e.into_inner());

        // 1. O(1) exact container ID lookup.
        if let Some(exact) = guard.by_id.get(needle) {
            return Ok(Some(exact.clone()));
        }

        // 2. O(1) exact normalized container name lookup.
        if let Some(id) = guard.by_name.get(clean_name)
            && let Some(rec) = guard.by_id.get(id)
        {
            return Ok(Some(rec.clone()));
        }

        // 3. Unambiguous hex ID prefix scan over in-memory keys (zero disk I/O / JSON decode).
        if needle.len() >= 3 && needle.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut matched_id: Option<&str> = None;
            for k in guard.by_id.keys() {
                if k.starts_with(needle) {
                    if matched_id.is_some() {
                        return Ok(None);
                    }
                    matched_id = Some(k.as_str());
                }
            }
            if let Some(id) = matched_id {
                return Ok(guard.by_id.get(id).cloned());
            }
        }

        Ok(None)
    }

    pub fn container_name_exists(&self, name: &str) -> Result<bool> {
        let clean = name.trim_start_matches('/');
        let guard = self.containers.read().unwrap_or_else(|e| e.into_inner());
        Ok(guard.by_name.contains_key(clean))
    }

    // -----------------------------------------------------------------------
    // Custom Networks
    // -----------------------------------------------------------------------

    pub fn put_network(&self, net: &PersistedNetwork) -> Result<()> {
        let raw = serde_json::to_string(net)?;
        let txn = self.db.begin_write()?;
        {
            let mut tbl = txn.open_table(TABLE_NETWORKS)?;
            tbl.insert(net.id.as_str(), raw.as_str())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn remove_network(&self, id: &str) -> Result<Option<PersistedNetwork>> {
        let txn = self.db.begin_write()?;
        let removed = {
            let mut tbl = txn.open_table(TABLE_NETWORKS)?;
            
            tbl
                .remove(id)?
                .map(|g| serde_json::from_str::<PersistedNetwork>(g.value()))
                .transpose()?
        };
        txn.commit()?;
        Ok(removed)
    }

    pub fn list_networks(&self) -> Result<Vec<PersistedNetwork>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(TABLE_NETWORKS)?;
        let mut out: Vec<PersistedNetwork> = Vec::new();
        for entry in tbl.iter()? {
            let (_, v) = entry?;
            out.push(serde_json::from_str(v.value())?);
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn find_network(&self, id_or_name: &str) -> Result<Option<PersistedNetwork>> {
        let all = self.list_networks()?;
        for net in &all {
            if net.id == id_or_name || net.name == id_or_name {
                return Ok(Some(net.clone()));
            }
        }
        if id_or_name.len() >= 4 {
            let matches: Vec<_> = all
                .into_iter()
                .filter(|n| n.id.starts_with(id_or_name))
                .collect();
            if matches.len() == 1 {
                return Ok(matches.into_iter().next());
            }
        }
        Ok(None)
    }

    // -----------------------------------------------------------------------
    // Volumes
    // -----------------------------------------------------------------------

    pub fn put_volume(&self, vol: &PersistedVolumeRecord) -> Result<()> {
        let raw = serde_json::to_string(vol)?;
        let txn = self.db.begin_write()?;
        {
            let mut tbl = txn.open_table(TABLE_VOLUMES)?;
            tbl.insert(vol.name.as_str(), raw.as_str())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn get_volume(&self, name: &str) -> Result<Option<PersistedVolumeRecord>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(TABLE_VOLUMES)?;
        Ok(tbl
            .get(name)?
            .map(|g| serde_json::from_str(g.value()))
            .transpose()?)
    }

    pub fn remove_volume(&self, name: &str) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut tbl = txn.open_table(TABLE_VOLUMES)?;
            let _ = tbl.remove(name)?;
        }
        txn.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db_path(tag: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".tmp")
            .join("scratch")
            .join(format!("statedb-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("state.db")
    }

    fn sample_container(id: &str, name: &str, created_unix: i64, status: &str) -> PersistedContainer {
        PersistedContainer {
            id: id.to_string(),
            name: name.to_string(),
            image: "ubuntu:24.04".to_string(),
            image_id: "sha256:0000".to_string(),
            platform: "linux/amd64".to_string(),
            command_display: "/bin/sh".to_string(),
            path: "/bin/sh".to_string(),
            args: Vec::new(),
            created_unix,
            created_rfc3339: "2027-01-02T00:00:00Z".to_string(),
            started_at: String::new(),
            finished_at: String::new(),
            status: status.to_string(),
            exit_code: 0,
            error: String::new(),
            restart_count: 0,
            pid: None,
            process_start_token: None,
            boot_kind: None,
            vnc_endpoint: None,
            cpus: 2,
            memory_mib: 512,
            root_disk_size_bytes: None,
            ephemeral: false,
            auto_remove: false,
            config: ContainerConfig::default(),
            host_config: HostConfig::default(),
            mounts: Vec::new(),
            networks: HashMap::new(),
            active_ports: HashMap::new(),
            log_path: PathBuf::from("console.log"),
            health: None,
        }
    }

    #[test]
    fn mem_index_crud_rename_and_reopen_persistence() {
        let db_path = temp_db_path("crud");
        let dir = db_path.parent().unwrap().to_path_buf();

        let id_a = "aaaa111122223333444455556666777788889999aaaabbbbccccddddeeee0001";
        let id_b = "aaaa999922223333444455556666777788889999aaaabbbbccccddddeeee0002";
        let id_c = "bbbb111122223333444455556666777788889999aaaabbbbccccddddeeee0003";

        {
            let db = StateDb::open(&db_path).unwrap();
            let mut c_a = sample_container(id_a, "alpha", 100, "running");
            let c_b = sample_container(id_b, "beta", 200, "exited");
            let c_c = sample_container(id_c, "gamma", 300, "running");

            db.put_container(&c_a).unwrap();
            db.put_container(&c_b).unwrap();
            db.put_container(&c_c).unwrap();

            // Exact ID, exact name, leading slash name, unambiguous prefix, ambiguous prefix.
            assert_eq!(db.find_container(id_a).unwrap().unwrap().name, "alpha");
            assert_eq!(db.find_container("alpha").unwrap().unwrap().id, id_a);
            assert_eq!(db.find_container("/alpha").unwrap().unwrap().id, id_a);
            assert_eq!(db.find_container("aaaa11").unwrap().unwrap().id, id_a);
            assert!(db.find_container("aaaa").unwrap().is_none()); // ambiguous between id_a & id_b
            assert_eq!(db.find_container("bbb").unwrap().unwrap().id, id_c);
            assert!(db.container_name_exists("alpha").unwrap());
            assert!(db.container_name_exists("/beta").unwrap());
            assert!(!db.container_name_exists("missing").unwrap());

            // Rename & update status.
            c_a.name = "alpha-renamed".to_string();
            c_a.status = "exited".to_string();
            c_a.exit_code = 42;
            db.put_container(&c_a).unwrap();

            assert!(!db.container_name_exists("alpha").unwrap());
            assert!(db.container_name_exists("alpha-renamed").unwrap());
            assert!(db.find_container("alpha").unwrap().is_none());
            let found = db.find_container("alpha-renamed").unwrap().unwrap();
            assert_eq!(found.id, id_a);
            assert_eq!(found.exit_code, 42);

            // Remove container B.
            let removed = db.remove_container(id_b).unwrap().unwrap();
            assert_eq!(removed.name, "beta");
            assert!(!db.container_name_exists("beta").unwrap());
            assert!(db.find_container(id_b).unwrap().is_none());
            // Prefix "aaaa" is now unambiguous and resolves to id_a!
            assert_eq!(db.find_container("aaaa").unwrap().unwrap().id, id_a);

            // List ordering (descending created_unix).
            let list = db.list_containers().unwrap();
            assert_eq!(list.len(), 2);
            assert_eq!(list[0].id, id_c);
            assert_eq!(list[1].id, id_a);

            // Filtered query clones only matching entries.
            let running = db.filter_containers(|c| c.status == "running").unwrap();
            assert_eq!(running.len(), 1);
            assert_eq!(running[0].id, id_c);
        }

        // Reopen from disk and verify 100% persistence consistency + secondary index table.
        {
            let db = StateDb::open(&db_path).unwrap();
            assert!(!db.container_name_exists("alpha").unwrap());
            assert!(!db.container_name_exists("beta").unwrap());
            assert!(db.container_name_exists("alpha-renamed").unwrap());
            assert!(db.container_name_exists("gamma").unwrap());

            let found_a = db.find_container("alpha-renamed").unwrap().unwrap();
            assert_eq!(found_a.id, id_a);
            assert_eq!(found_a.status, "exited");
            assert_eq!(found_a.exit_code, 42);

            let list = db.list_containers().unwrap();
            assert_eq!(list.len(), 2);
            assert_eq!(list[0].id, id_c);
            assert_eq!(list[1].id, id_a);

            // Verify TABLE_CONTAINER_NAMES on disk matches exactly.
            let txn = db.db.begin_read().unwrap();
            let name_tbl = txn.open_table(TABLE_CONTAINER_NAMES).unwrap();
            assert!(name_tbl.get("alpha").unwrap().is_none());
            assert!(name_tbl.get("beta").unwrap().is_none());
            assert_eq!(name_tbl.get("alpha-renamed").unwrap().unwrap().value(), id_a);
            assert_eq!(name_tbl.get("gamma").unwrap().unwrap().value(), id_c);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
