//! Crash-safe `redb` state store (`state.db`) for containers/VMs, custom networks, and volumes.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use oskit_client::{ContainerConfig, Health, HostConfig, PortBinding};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

const TABLE_CONTAINERS: TableDefinition<&str, &str> = TableDefinition::new("containers");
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

/// Thread-safe `redb` wrapper backing `oskitd`.
#[derive(Clone)]
pub struct StateDb {
    db: Arc<Database>,
}

impl StateDb {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let db = Database::create(path)
            .with_context(|| format!("failed opening state.db at {}", path.display()))?;

        let txn = db.begin_write()?;
        {
            let _ = txn.open_table(TABLE_CONTAINERS)?;
            let _ = txn.open_table(TABLE_NETWORKS)?;
            let _ = txn.open_table(TABLE_VOLUMES)?;
        }
        txn.commit()?;

        Ok(Self { db: Arc::new(db) })
    }

    // -----------------------------------------------------------------------
    // Containers
    // -----------------------------------------------------------------------

    pub fn put_container(&self, container: &PersistedContainer) -> Result<()> {
        let raw = serde_json::to_string(container)?;
        let mut txn = self.db.begin_write()?;
        if container.auto_remove || container.ephemeral {
            let _ = txn.set_durability(redb::Durability::None);
        }
        {
            let mut tbl = txn.open_table(TABLE_CONTAINERS)?;
            tbl.insert(container.id.as_str(), raw.as_str())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn remove_container(&self, id: &str) -> Result<Option<PersistedContainer>> {
        let txn = self.db.begin_write()?;
        let removed = {
            let mut tbl = txn.open_table(TABLE_CONTAINERS)?;
            let val = tbl
                .remove(id)?
                .map(|g| serde_json::from_str::<PersistedContainer>(g.value()))
                .transpose()?;
            val
        };
        txn.commit()?;
        Ok(removed)
    }

    pub fn list_containers(&self) -> Result<Vec<PersistedContainer>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(TABLE_CONTAINERS)?;
        let mut out = Vec::new();
        for entry in tbl.iter()? {
            let (_, val) = entry?;
            let rec: PersistedContainer = serde_json::from_str(val.value())?;
            out.push(rec);
        }
        out.sort_by(|a, b| b.created_unix.cmp(&a.created_unix).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    /// Resolves a container by exact ID, `/name` or `name`, or unambiguous hex ID prefix (>= 3 chars).
    pub fn find_container(&self, id_or_name: &str) -> Result<Option<PersistedContainer>> {
        let needle = id_or_name.trim();
        if needle.is_empty() {
            return Ok(None);
        }
        let clean_name = needle.trim_start_matches('/');
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(TABLE_CONTAINERS)?;

        if let Some(exact) = tbl.get(needle)? {
            return Ok(Some(serde_json::from_str(exact.value())?));
        }

        let mut prefix_match: Option<PersistedContainer> = None;
        let mut ambiguous_prefix = false;
        let is_hex = needle.len() >= 3 && needle.bytes().all(|b| b.is_ascii_hexdigit());

        for entry in tbl.iter()? {
            let (k, v) = entry?;
            let rec: PersistedContainer = serde_json::from_str(v.value())?;
            if rec.name == clean_name {
                return Ok(Some(rec));
            }
            if is_hex && k.value().starts_with(needle) {
                if prefix_match.is_some() {
                    ambiguous_prefix = true;
                } else {
                    prefix_match = Some(rec);
                }
            }
        }

        if ambiguous_prefix {
            return Ok(None);
        }
        Ok(prefix_match)
    }

    pub fn container_name_exists(&self, name: &str) -> Result<bool> {
        let clean = name.trim_start_matches('/');
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(TABLE_CONTAINERS)?;
        for entry in tbl.iter()? {
            let (_, v) = entry?;
            let rec: PersistedContainer = serde_json::from_str(v.value())?;
            if rec.name == clean {
                return Ok(true);
            }
        }
        Ok(false)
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
            let val = tbl
                .remove(id)?
                .map(|g| serde_json::from_str::<PersistedNetwork>(g.value()))
                .transpose()?;
            val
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
