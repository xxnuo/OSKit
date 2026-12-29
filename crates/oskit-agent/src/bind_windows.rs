//! Driverless L3 host directory bind mount for Windows guests.
//!
//! - The bidirectional projection sync engine (`DirSyncEngine` / `DirSyncHandle`) is
//!   pure Rust and compiles on all platforms for automated testing.
//! - On Windows, `mount_bind_mounts` first probes for an existing VirtIO-FS (`WinFsp` /
//!   `viofs`) share labeled `oskitfs<vol_id>` and links it via a directory junction;
//!   otherwise it falls back to `DirSyncHandle` backed by `Arc<HostRpcClient>`.

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oskit_proto::{
    FileKind, GetattrReq, GuestBindMountSpec, MkdirReq, NodeTarget, Opcode, OpenReq, OpenResp,
    OpendirReq, OpendirResp, PathTarget, ReadReq, ReaddirPlusReq, ReaddirPlusResp, ReleasedirReq,
    ReleaseReq, RenameReq, RmdirReq, StatAttr, UnlinkReq, WriteHeader, WriteReq, WriteResp,
    PROTO_O_CREAT, PROTO_O_RDONLY, PROTO_O_RDWR, PROTO_O_TRUNC,
};

use crate::server::HostRpcClient;

const MAX_IO_CHUNK: usize = 64 * 1024;
const HASH_READ_LIMIT: u64 = 4 * 1024 * 1024;
const HOST_HASH_PROBE_LIMIT: u64 = 256 * 1024;
const SYNC_TMP_PREFIX: &str = ".oskit-sync-tmp.";

#[derive(Debug, Clone, PartialEq, Eq)]
struct HostMeta {
    is_dir: bool,
    size: u64,
    mtime_sec: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalMeta {
    is_dir: bool,
    size: u64,
    mtime_ns: i128,
}

#[derive(Debug, Clone)]
struct BaselineEntry {
    is_dir: bool,
    host_size: u64,
    host_mtime_sec: i64,
    local_size: u64,
    local_mtime_ns: i128,
    content_hash: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncStats {
    pub pulled: usize,
    pub pushed: usize,
    pub renamed: usize,
    pub deleted_local: usize,
    pub deleted_host: usize,
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn mtime_ns_of(meta: &fs::Metadata) -> i128 {
    match meta.modified() {
        Ok(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_nanos() as i128,
            Err(e) => -(e.duration().as_nanos() as i128),
        },
        Err(_) => 0,
    }
}

fn set_readonly_flag(path: &Path, readonly: bool) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_readonly(readonly);
        let _ = fs::set_permissions(path, perms);
    }
}

fn remove_local_file(path: &Path) {
    set_readonly_flag(path, false);
    let _ = fs::remove_file(path);
}

fn remove_local_dir_recursive(path: &Path) {
    if !path.exists() {
        return;
    }
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let child = entry.path();
            if child.is_dir() {
                remove_local_dir_recursive(&child);
            } else {
                remove_local_file(&child);
            }
        }
    }
    set_readonly_flag(path, false);
    let _ = fs::remove_dir(path);
}

fn write_local_atomic(path: &Path, data: &[u8], read_only: bool) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("missing parent for {}", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("mkdir {} failed: {e}", parent.display()))?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!("{SYNC_TMP_PREFIX}{}-{stamp}", std::process::id());
    let tmp_path = parent.join(tmp_name);
    {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("create temp {} failed: {e}", tmp_path.display()))?;
        f.write_all(data)
            .map_err(|e| format!("write temp {} failed: {e}", tmp_path.display()))?;
        let _ = f.sync_all();
    }
    if path.exists() {
        set_readonly_flag(path, false);
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename {} -> {} failed: {e}", tmp_path.display(), path.display())
    })?;
    if read_only {
        set_readonly_flag(path, true);
    }
    Ok(())
}

fn join_rel(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

fn local_path_for(root: &Path, rel: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        p.push(seg);
    }
    p
}

fn depth_of(rel: &str) -> usize {
    rel.split('/').filter(|s| !s.is_empty()).count()
}

fn is_temp_name(name: &str) -> bool {
    name.starts_with(SYNC_TMP_PREFIX)
}

fn scan_local_tree(root: &Path) -> Result<HashMap<String, LocalMeta>, String> {
    let mut out = HashMap::new();
    if !root.exists() {
        return Ok(out);
    }
    scan_local_dir(root, "", &mut out)?;
    Ok(out)
}

fn scan_local_dir(
    root: &Path,
    rel: &str,
    out: &mut HashMap<String, LocalMeta>,
) -> Result<(), String> {
    let dir_path = if rel.is_empty() {
        root.to_path_buf()
    } else {
        local_path_for(root, rel)
    };
    let entries = fs::read_dir(&dir_path)
        .map_err(|e| format!("read_dir {} failed: {e}", dir_path.display()))?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_temp_name(&name) {
            continue;
        }
        let child_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&child_path) else {
            continue;
        };
        let child_rel = join_rel(rel, &name);
        if meta.is_dir() {
            out.insert(
                child_rel.clone(),
                LocalMeta {
                    is_dir: true,
                    size: 0,
                    mtime_ns: mtime_ns_of(&meta),
                },
            );
            scan_local_dir(root, &child_rel, out)?;
        } else if meta.is_file() {
            out.insert(
                child_rel,
                LocalMeta {
                    is_dir: false,
                    size: meta.len(),
                    mtime_ns: mtime_ns_of(&meta),
                },
            );
        }
    }
    Ok(())
}

/// Pure-Rust bidirectional directory projection sync state machine.
pub struct DirSyncEngine {
    root: PathBuf,
    vol_id: u32,
    read_only: bool,
    rpc: Arc<HostRpcClient>,
    baseline: HashMap<String, BaselineEntry>,
}

impl DirSyncEngine {
    pub fn new(root: PathBuf, vol_id: u32, read_only: bool, rpc: Arc<HostRpcClient>) -> Self {
        Self {
            root,
            vol_id,
            read_only,
            rpc,
            baseline: HashMap::new(),
        }
    }

    pub fn initial_pull(&mut self) -> Result<usize, String> {
        fs::create_dir_all(&self.root)
            .map_err(|e| format!("mkdir {} failed: {e}", self.root.display()))?;
        let host_tree = self.list_host_tree()?;
        let mut keys: Vec<String> = host_tree.keys().cloned().collect();
        keys.sort_by_key(|k| (depth_of(k), k.clone()));

        self.baseline.clear();
        let mut count = 0usize;
        for rel in keys {
            let hmeta = &host_tree[&rel];
            if hmeta.is_dir {
                let p = local_path_for(&self.root, &rel);
                fs::create_dir_all(&p)
                    .map_err(|e| format!("mkdir {} failed: {e}", p.display()))?;
                let lm = fs::metadata(&p).ok();
                self.baseline.insert(
                    rel,
                    BaselineEntry {
                        is_dir: true,
                        host_size: 0,
                        host_mtime_sec: hmeta.mtime_sec,
                        local_size: 0,
                        local_mtime_ns: lm.as_ref().map(mtime_ns_of).unwrap_or(0),
                        content_hash: None,
                    },
                );
                count += 1;
            } else {
                self.pull_file(&rel, hmeta)?;
                count += 1;
            }
        }
        Ok(count)
    }

    pub fn sync_once(&mut self) -> Result<SyncStats, String> {
        let host_tree = self.list_host_tree()?;
        let guest_tree = scan_local_tree(&self.root)?;
        let mut stats = SyncStats::default();

        let mut all_paths = BTreeSet::new();
        all_paths.extend(self.baseline.keys().cloned());
        all_paths.extend(host_tree.keys().cloned());
        all_paths.extend(guest_tree.keys().cloned());

        // Detect guest-side file renames: baseline file removed on guest while an identical
        // new file appeared on guest (only when writable).
        let mut rename_pairs: Vec<(String, String)> = Vec::new();
        let mut skip_paths: BTreeSet<String> = BTreeSet::new();
        if !self.read_only {
            let mut missing_guest: Vec<(String, u64, u64)> = Vec::new();
            let mut new_guest: Vec<(String, u64, u64)> = Vec::new();
            for rel in &all_paths {
                let in_base = self.baseline.get(rel);
                let in_host = host_tree.get(rel);
                let in_guest = guest_tree.get(rel);
                if let (Some(b), Some(_h), None) = (in_base, in_host, in_guest)
                    && !b.is_dir
                    && let Some(hash) = b.content_hash
                {
                    missing_guest.push((rel.clone(), b.local_size, hash));
                } else if let (None, None, Some(g)) = (in_base, in_host, in_guest)
                    && !g.is_dir
                    && g.size <= HASH_READ_LIMIT
                    && let Ok(bytes) = fs::read(local_path_for(&self.root, rel))
                {
                    new_guest.push((rel.clone(), g.size, fnv1a_64(&bytes)));
                }
            }
            for (old_rel, old_sz, old_hash) in missing_guest {
                if let Some(pos) = new_guest
                    .iter()
                    .position(|(nr, sz, h)| *sz == old_sz && *h == old_hash && !skip_paths.contains(nr))
                {
                    let (new_rel, _, _) = new_guest.remove(pos);
                    if self.host_rename(&old_rel, &new_rel).is_ok() {
                        if let Some(mut entry) = self.baseline.remove(&old_rel) {
                            if let Ok(hm) = self.host_getattr(&new_rel) {
                                entry.host_size = hm.size;
                                entry.host_mtime_sec = hm.mtime_sec;
                            }
                            if let Ok(lm) = fs::metadata(local_path_for(&self.root, &new_rel)) {
                                entry.local_size = lm.len();
                                entry.local_mtime_ns = mtime_ns_of(&lm);
                            }
                            self.baseline.insert(new_rel.clone(), entry);
                        }
                        skip_paths.insert(old_rel.clone());
                        skip_paths.insert(new_rel.clone());
                        rename_pairs.push((old_rel, new_rel));
                        stats.renamed += 1;
                    }
                }
            }
        }

        // First pass: creates & updates ordered shallow -> deep so parent dirs exist first.
        let mut forward: Vec<String> = all_paths
            .iter()
            .filter(|p| !skip_paths.contains(*p))
            .cloned()
            .collect();
        forward.sort_by_key(|k| (depth_of(k), k.clone()));

        let mut delete_local: Vec<String> = Vec::new();
        let mut delete_host: Vec<(String, bool)> = Vec::new();

        for rel in forward {
            let base = self.baseline.get(&rel).cloned();
            let host = host_tree.get(&rel);
            let guest = guest_tree.get(&rel);

            match (base, host, guest) {
                // New on guest only
                (None, None, Some(g)) => {
                    if self.read_only {
                        delete_local.push(rel);
                    } else if g.is_dir {
                        self.host_mkdir(&rel)?;
                        let hm = self.host_getattr(&rel)?;
                        self.baseline.insert(
                            rel,
                            BaselineEntry {
                                is_dir: true,
                                host_size: 0,
                                host_mtime_sec: hm.mtime_sec,
                                local_size: 0,
                                local_mtime_ns: g.mtime_ns,
                                content_hash: None,
                            },
                        );
                        stats.pushed += 1;
                    } else {
                        self.push_file(&rel)?;
                        stats.pushed += 1;
                    }
                }
                // New on host only
                (None, Some(h), None) => {
                    if h.is_dir {
                        let p = local_path_for(&self.root, &rel);
                        fs::create_dir_all(&p)
                            .map_err(|e| format!("mkdir {} failed: {e}", p.display()))?;
                        let lm = fs::metadata(&p).ok();
                        self.baseline.insert(
                            rel,
                            BaselineEntry {
                                is_dir: true,
                                host_size: 0,
                                host_mtime_sec: h.mtime_sec,
                                local_size: 0,
                                local_mtime_ns: lm.as_ref().map(mtime_ns_of).unwrap_or(0),
                                content_hash: None,
                            },
                        );
                    } else {
                        self.pull_file(&rel, h)?;
                    }
                    stats.pulled += 1;
                }
                // Present on both with no baseline: host wins initial reconciliation.
                (None, Some(h), Some(g)) => {
                    if h.is_dir && g.is_dir {
                        self.baseline.insert(
                            rel,
                            BaselineEntry {
                                is_dir: true,
                                host_size: 0,
                                host_mtime_sec: h.mtime_sec,
                                local_size: 0,
                                local_mtime_ns: g.mtime_ns,
                                content_hash: None,
                            },
                        );
                    } else if !h.is_dir && !g.is_dir {
                        self.pull_file(&rel, h)?;
                        stats.pulled += 1;
                    } else {
                        let p = local_path_for(&self.root, &rel);
                        if g.is_dir {
                            remove_local_dir_recursive(&p);
                        } else {
                            remove_local_file(&p);
                        }
                        if h.is_dir {
                            fs::create_dir_all(&p)
                                .map_err(|e| format!("mkdir {} failed: {e}", p.display()))?;
                            let lm = fs::metadata(&p).ok();
                            self.baseline.insert(
                                rel,
                                BaselineEntry {
                                    is_dir: true,
                                    host_size: 0,
                                    host_mtime_sec: h.mtime_sec,
                                    local_size: 0,
                                    local_mtime_ns: lm.as_ref().map(mtime_ns_of).unwrap_or(0),
                                    content_hash: None,
                                },
                            );
                        } else {
                            self.pull_file(&rel, h)?;
                        }
                        stats.pulled += 1;
                    }
                }
                // Deleted on both
                (Some(_), None, None) => {
                    self.baseline.remove(&rel);
                }
                // Deleted on host
                (Some(_), None, Some(_)) => {
                    delete_local.push(rel);
                }
                // Deleted on guest
                (Some(b), Some(h), None) => {
                    if self.read_only {
                        if h.is_dir {
                            let p = local_path_for(&self.root, &rel);
                            fs::create_dir_all(&p)
                                .map_err(|e| format!("mkdir {} failed: {e}", p.display()))?;
                        } else {
                            self.pull_file(&rel, h)?;
                        }
                        stats.pulled += 1;
                    } else {
                        delete_host.push((rel, b.is_dir));
                    }
                }
                // Present on both with baseline
                (Some(b), Some(h), Some(g)) => {
                    if h.is_dir && g.is_dir {
                        self.baseline.insert(
                            rel,
                            BaselineEntry {
                                is_dir: true,
                                host_size: 0,
                                host_mtime_sec: h.mtime_sec,
                                local_size: 0,
                                local_mtime_ns: g.mtime_ns,
                                content_hash: None,
                            },
                        );
                        continue;
                    }
                    if h.is_dir != g.is_dir {
                        let p = local_path_for(&self.root, &rel);
                        if g.is_dir {
                            remove_local_dir_recursive(&p);
                        } else {
                            remove_local_file(&p);
                        }
                        if h.is_dir {
                            fs::create_dir_all(&p)
                                .map_err(|e| format!("mkdir {} failed: {e}", p.display()))?;
                        } else {
                            self.pull_file(&rel, h)?;
                        }
                        stats.pulled += 1;
                        continue;
                    }

                    let host_changed =
                        h.size != b.host_size || h.mtime_sec != b.host_mtime_sec;
                    let mut guest_changed =
                        g.size != b.local_size || g.mtime_ns != b.local_mtime_ns;

                    // Detect same-second, same-size guest modifications via content hash.
                    let local_path = local_path_for(&self.root, &rel);
                    if !guest_changed && g.size <= HASH_READ_LIMIT && b.content_hash.is_some() {
                        if let Ok(bytes) = fs::read(&local_path) {
                            if fnv1a_64(&bytes) != b.content_hash.unwrap_or(0) {
                                guest_changed = true;
                            }
                        }
                    }
                    // Detect same-second, same-size host modifications for small files.
                    if !host_changed && !guest_changed && h.size <= HOST_HASH_PROBE_LIMIT && b.content_hash.is_some() {
                        if let Ok(hbytes) = self.read_host_file(&rel) {
                            if fnv1a_64(&hbytes) != b.content_hash.unwrap_or(0) {
                                write_local_atomic(&local_path, &hbytes, self.read_only)?;
                                let lm = fs::metadata(&local_path).ok();
                                self.baseline.insert(
                                    rel,
                                    BaselineEntry {
                                        is_dir: false,
                                        host_size: hbytes.len() as u64,
                                        host_mtime_sec: h.mtime_sec,
                                        local_size: hbytes.len() as u64,
                                        local_mtime_ns: lm.as_ref().map(mtime_ns_of).unwrap_or(0),
                                        content_hash: Some(fnv1a_64(&hbytes)),
                                    },
                                );
                                stats.pulled += 1;
                                continue;
                            }
                        }
                    }

                    match (host_changed, guest_changed) {
                        (false, false) => {}
                        (true, false) => {
                            self.pull_file(&rel, h)?;
                            stats.pulled += 1;
                        }
                        (false, true) => {
                            if self.read_only {
                                self.pull_file(&rel, h)?;
                                stats.pulled += 1;
                            } else {
                                self.push_file(&rel)?;
                                stats.pushed += 1;
                            }
                        }
                        (true, true) => {
                            // Conflict: read-only always restores host; writable favors host on tie.
                            let guest_sec = (g.mtime_ns / 1_000_000_000) as i64;
                            if self.read_only || h.mtime_sec >= guest_sec {
                                self.pull_file(&rel, h)?;
                                stats.pulled += 1;
                            } else {
                                self.push_file(&rel)?;
                                stats.pushed += 1;
                            }
                        }
                    }
                }
                (None, None, None) => {}
            }
        }

        // Second pass: deletes ordered deep -> shallow so files vanish before parent dirs.
        delete_local.sort_by_key(|k| (std::cmp::Reverse(depth_of(k)), k.clone()));
        for rel in delete_local {
            let p = local_path_for(&self.root, &rel);
            if p.is_dir() {
                remove_local_dir_recursive(&p);
            } else if p.exists() {
                remove_local_file(&p);
            }
            self.baseline.remove(&rel);
            stats.deleted_local += 1;
        }

        delete_host.sort_by_key(|(k, _)| (std::cmp::Reverse(depth_of(k)), k.clone()));
        for (rel, is_dir) in delete_host {
            let res = if is_dir {
                self.host_rmdir(&rel)
            } else {
                self.host_unlink(&rel)
            };
            if res.is_ok() {
                self.baseline.remove(&rel);
                stats.deleted_host += 1;
            }
        }

        let _ = rename_pairs;
        Ok(stats)
    }

    fn pull_file(&mut self, rel: &str, hmeta: &HostMeta) -> Result<(), String> {
        let data = self.read_host_file(rel)?;
        let local_path = local_path_for(&self.root, rel);
        write_local_atomic(&local_path, &data, self.read_only)?;
        let lm = fs::metadata(&local_path).ok();
        let hash = ((data.len() as u64) <= HASH_READ_LIMIT).then(|| fnv1a_64(&data));
        self.baseline.insert(
            rel.to_string(),
            BaselineEntry {
                is_dir: false,
                host_size: data.len() as u64,
                host_mtime_sec: hmeta.mtime_sec,
                local_size: lm.as_ref().map(|m| m.len()).unwrap_or(data.len() as u64),
                local_mtime_ns: lm.as_ref().map(mtime_ns_of).unwrap_or(0),
                content_hash: hash,
            },
        );
        Ok(())
    }

    fn push_file(&mut self, rel: &str) -> Result<(), String> {
        let local_path = local_path_for(&self.root, rel);
        let data = fs::read(&local_path)
            .map_err(|e| format!("read local {} failed: {e}", local_path.display()))?;
        let lm = fs::metadata(&local_path)
            .map_err(|e| format!("stat local {} failed: {e}", local_path.display()))?;

        let open_req = OpenReq {
            vol_id: self.vol_id,
            rel_path: rel.to_string(),
            flags: PROTO_O_RDWR | PROTO_O_CREAT | PROTO_O_TRUNC,
            mode: 0o644,
        }
        .encode()
        .map_err(|e| e.to_string())?;
        let open_raw = self
            .rpc
            .call(Opcode::Open, &open_req)
            .map_err(|e| format!("host open({rel}) failed: errno {e}"))?;
        let opened = OpenResp::decode(&open_raw).map_err(|e| e.to_string())?;

        let mut offset = 0u64;
        while (offset as usize) < data.len() {
            let end = (offset as usize + MAX_IO_CHUNK).min(data.len());
            let wreq = WriteReq {
                header: WriteHeader {
                    vol_id: self.vol_id,
                    fh: opened.fh,
                    offset,
                    write_flags: 0,
                },
                data: data[offset as usize..end].to_vec(),
            }
            .encode()
            .map_err(|e| e.to_string())?;
            let wraw = match self.rpc.call(Opcode::Write, &wreq) {
                Ok(b) => b,
                Err(e) => {
                    self.host_release(opened.fh);
                    return Err(format!("host write({rel}) failed: errno {e}"));
                }
            };
            let wresp = WriteResp::decode(&wraw).map_err(|e| e.to_string())?;
            let step = wresp.written.max(1) as u64;
            offset = offset.saturating_add(step);
        }
        self.host_release(opened.fh);

        let hm = self.host_getattr(rel)?;
        let hash = ((data.len() as u64) <= HASH_READ_LIMIT).then(|| fnv1a_64(&data));
        self.baseline.insert(
            rel.to_string(),
            BaselineEntry {
                is_dir: false,
                host_size: hm.size,
                host_mtime_sec: hm.mtime_sec,
                local_size: lm.len(),
                local_mtime_ns: mtime_ns_of(&lm),
                content_hash: hash,
            },
        );
        Ok(())
    }

    fn read_host_file(&self, rel: &str) -> Result<Vec<u8>, String> {
        let open_req = OpenReq {
            vol_id: self.vol_id,
            rel_path: rel.to_string(),
            flags: PROTO_O_RDONLY,
            mode: 0o644,
        }
        .encode()
        .map_err(|e| e.to_string())?;
        let open_raw = self
            .rpc
            .call(Opcode::Open, &open_req)
            .map_err(|e| format!("host open({rel}) failed: errno {e}"))?;
        let opened = OpenResp::decode(&open_raw).map_err(|e| e.to_string())?;

        let mut out = Vec::with_capacity(opened.attr.size as usize);
        let mut offset = 0u64;
        loop {
            let rreq = ReadReq {
                vol_id: self.vol_id,
                fh: opened.fh,
                offset,
                size: MAX_IO_CHUNK as u32,
            }
            .encode();
            let chunk = match self.rpc.call(Opcode::Read, &rreq) {
                Ok(b) => b,
                Err(e) => {
                    self.host_release(opened.fh);
                    return Err(format!("host read({rel}) failed: errno {e}"));
                }
            };
            if chunk.is_empty() {
                break;
            }
            offset = offset.saturating_add(chunk.len() as u64);
            out.extend_from_slice(&chunk);
            if chunk.len() < MAX_IO_CHUNK {
                break;
            }
        }
        self.host_release(opened.fh);
        Ok(out)
    }

    fn host_getattr(&self, rel: &str) -> Result<StatAttr, String> {
        let req = GetattrReq {
            target: NodeTarget::Path(PathTarget::new(self.vol_id, rel)),
        }
        .encode()
        .map_err(|e| e.to_string())?;
        let raw = self
            .rpc
            .call(Opcode::Getattr, &req)
            .map_err(|e| format!("host getattr({rel}) failed: errno {e}"))?;
        StatAttr::decode(&raw).map_err(|e| e.to_string())
    }

    fn host_mkdir(&self, rel: &str) -> Result<(), String> {
        let req = MkdirReq {
            vol_id: self.vol_id,
            rel_path: rel.to_string(),
            mode: 0o755,
            umask: 0,
        }
        .encode()
        .map_err(|e| e.to_string())?;
        let _ = self
            .rpc
            .call(Opcode::Mkdir, &req)
            .map_err(|e| format!("host mkdir({rel}) failed: errno {e}"))?;
        Ok(())
    }

    fn host_unlink(&self, rel: &str) -> Result<(), String> {
        let req = UnlinkReq::new(self.vol_id, rel)
            .encode()
            .map_err(|e| e.to_string())?;
        let _ = self
            .rpc
            .call(Opcode::Unlink, &req)
            .map_err(|e| format!("host unlink({rel}) failed: errno {e}"))?;
        Ok(())
    }

    fn host_rmdir(&self, rel: &str) -> Result<(), String> {
        let req = RmdirReq::new(self.vol_id, rel)
            .encode()
            .map_err(|e| e.to_string())?;
        let _ = self
            .rpc
            .call(Opcode::Rmdir, &req)
            .map_err(|e| format!("host rmdir({rel}) failed: errno {e}"))?;
        Ok(())
    }

    fn host_rename(&self, old_rel: &str, new_rel: &str) -> Result<(), String> {
        let req = RenameReq {
            vol_id: self.vol_id,
            old_path: old_rel.to_string(),
            new_path: new_rel.to_string(),
            flags: 0,
        }
        .encode()
        .map_err(|e| e.to_string())?;
        let _ = self
            .rpc
            .call(Opcode::Rename, &req)
            .map_err(|e| format!("host rename({old_rel} -> {new_rel}) failed: errno {e}"))?;
        Ok(())
    }

    fn host_release(&self, fh: u64) {
        let req = ReleaseReq {
            vol_id: self.vol_id,
            fh,
            flags: 0,
        }
        .encode();
        let _ = self.rpc.call(Opcode::Release, &req);
    }

    fn list_host_tree(&self) -> Result<HashMap<String, HostMeta>, String> {
        let mut out = HashMap::new();
        self.walk_host_dir("", &mut out)?;
        Ok(out)
    }

    fn walk_host_dir(&self, rel: &str, out: &mut HashMap<String, HostMeta>) -> Result<(), String> {
        let req = OpendirReq::new(self.vol_id, rel)
            .encode()
            .map_err(|e| e.to_string())?;
        let raw = self
            .rpc
            .call(Opcode::Opendir, &req)
            .map_err(|e| format!("host opendir({rel}) failed: errno {e}"))?;
        let (dh, initial_opt) = OpendirResp::decode_ext(&raw).map_err(|e| e.to_string())?;
        let mut entries = Vec::new();
        let mut next_cookie = 0u64;
        let mut eof = false;
        if let Some(init) = initial_opt {
            if let Some(last) = init.entries.last() {
                next_cookie = last.off;
            }
            eof = init.eof;
            entries.extend(init.entries);
        }
        while !eof {
            let rreq = ReaddirPlusReq {
                vol_id: self.vol_id,
                dh,
                offset: next_cookie,
                max_bytes: 256 * 1024,
            }
            .encode();
            let page_raw = match self.rpc.call(Opcode::Readdirplus, &rreq) {
                Ok(b) => b,
                Err(e) => {
                    let _ = self.rpc.call(
                        Opcode::Releasedir,
                        &ReleasedirReq {
                            vol_id: self.vol_id,
                            dh,
                        }
                        .encode(),
                    );
                    return Err(format!("host readdirplus({rel}) failed: errno {e}"));
                }
            };
            let page = ReaddirPlusResp::decode(&page_raw).map_err(|e| e.to_string())?;
            if let Some(last) = page.entries.last() {
                next_cookie = last.off;
            }
            let empty = page.entries.is_empty();
            entries.extend(page.entries);
            if page.eof || empty {
                eof = true;
            }
        }
        let _ = self.rpc.call(
            Opcode::Releasedir,
            &ReleasedirReq {
                vol_id: self.vol_id,
                dh,
            }
            .encode(),
        );

        for item in entries {
            if item.name == "." || item.name == ".." || is_temp_name(&item.name) {
                continue;
            }
            let child_rel = join_rel(rel, &item.name);
            match item.kind {
                FileKind::Directory => {
                    out.insert(
                        child_rel.clone(),
                        HostMeta {
                            is_dir: true,
                            size: 0,
                            mtime_sec: item.attr.mtime_sec,
                        },
                    );
                    self.walk_host_dir(&child_rel, out)?;
                }
                FileKind::Regular => {
                    out.insert(
                        child_rel,
                        HostMeta {
                            is_dir: false,
                            size: item.attr.size,
                            mtime_sec: item.attr.mtime_sec,
                        },
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Background polling handle running `DirSyncEngine` until dropped.
pub struct DirSyncHandle {
    target: String,
    engine: Arc<Mutex<DirSyncEngine>>,
    stop: Arc<(Mutex<bool>, Condvar)>,
    worker: Option<JoinHandle<()>>,
}

impl DirSyncHandle {
    pub fn start(
        spec: &GuestBindMountSpec,
        rpc: Arc<HostRpcClient>,
        poll_interval: Duration,
    ) -> Result<Self, String> {
        let root = PathBuf::from(&spec.target);
        let mut engine = DirSyncEngine::new(root, spec.vol_id, spec.read_only, rpc);
        engine.initial_pull()?;
        let engine = Arc::new(Mutex::new(engine));
        let engine_bg = Arc::clone(&engine);

        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let stop_bg = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name(format!("oskit-sync-{}", spec.vol_id))
            .spawn(move || {
                let (lock, cvar) = &*stop_bg;
                loop {
                    let guard = match lock.lock() {
                        Ok(g) => g,
                        Err(e) => e.into_inner(),
                    };
                    if *guard {
                        break;
                    }
                    let (guard, _) = match cvar.wait_timeout(guard, poll_interval) {
                        Ok(r) => r,
                        Err(e) => e.into_inner(),
                    };
                    if *guard {
                        break;
                    }
                    drop(guard);
                    if let Ok(mut eng) = engine_bg.lock() {
                        let _ = eng.sync_once();
                    }
                }
            })
            .map_err(|e| format!("spawn sync worker failed: {e}"))?;

        Ok(Self {
            target: spec.target.clone(),
            engine,
            stop,
            worker: Some(worker),
        })
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn flush_now(&self) {
        if let Ok(mut eng) = self.engine.lock() {
            let _ = eng.sync_once();
        }
    }

    pub fn stop(&mut self) {
        let (lock, cvar) = &*self.stop;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for DirSyncHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

// ============================================================================
// Windows Platform Integration (VirtIO-FS Junction + DirSync Fallback)
// ============================================================================

#[cfg(windows)]
pub enum WindowsBindMount {
    Junction { target: String },
    Sync(DirSyncHandle),
}

#[cfg(windows)]
impl WindowsBindMount {
    pub fn target(&self) -> &str {
        match self {
            Self::Junction { target } => target,
            Self::Sync(h) => h.target(),
        }
    }

    pub fn flush_now(&self) {
        if let Self::Sync(h) = self {
            h.flush_now();
        }
    }
}

#[cfg(windows)]
impl Drop for WindowsBindMount {
    fn drop(&mut self) {
        if let Self::Junction { target } = self {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let _ = std::process::Command::new("cmd.exe")
                .args(["/C", "rmdir", target])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn find_virtiofs_share(vol_id: u32) -> Option<String> {
    use std::ptr;
    use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, GetVolumeInformationW};

    let want_tag = format!("oskitfs{vol_id}");
    let mask = unsafe { GetLogicalDrives() };
    for idx in 0..26u32 {
        if (mask & (1u32 << idx)) == 0 {
            continue;
        }
        let letter = (b'A' + idx as u8) as char;
        let root = format!("{letter}:\\");
        let root_w = to_wide(&root);
        let mut vol_name = [0u16; 260];
        let mut fs_name = [0u16; 64];
        let ok = unsafe {
            GetVolumeInformationW(
                root_w.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as u32,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };
        if ok == 0 {
            continue;
        }
        let vlen = vol_name.iter().position(|&c| c == 0).unwrap_or(vol_name.len());
        let vname = String::from_utf16_lossy(&vol_name[..vlen]);
        let flen = fs_name.iter().position(|&c| c == 0).unwrap_or(fs_name.len());
        let fname = String::from_utf16_lossy(&fs_name[..flen]);
        let is_virtiofs = fname.eq_ignore_ascii_case("virtiofs")
            || fname.eq_ignore_ascii_case("winfsp-virtiofs")
            || vname.eq_ignore_ascii_case(&want_tag);
        if is_virtiofs && (vname.eq_ignore_ascii_case(&want_tag) || vname.eq_ignore_ascii_case("oskitfs")) {
            return Some(root);
        }
    }
    None
}

#[cfg(windows)]
fn create_junction(target: &str, source: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let norm_target = target.replace('/', "\\");
    let norm_source = source.replace('/', "\\");
    let target_path = Path::new(&norm_target);
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir {} failed: {e}", parent.display()))?;
    }
    if target_path.exists() {
        let is_empty = fs::read_dir(target_path)
            .map(|mut it| it.next().is_none())
            .unwrap_or(false);
        if is_empty {
            let _ = fs::remove_dir(target_path);
        }
    }
    let st = std::process::Command::new("cmd.exe")
        .args(["/C", "mklink", "/J", &norm_target, &norm_source])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("spawn mklink failed: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("mklink /J {norm_target} -> {norm_source} exited with {:?}", st.code()))
    }
}

#[cfg(windows)]
pub fn mount_bind_mounts(
    specs: &[GuestBindMountSpec],
    rpc: &Arc<HostRpcClient>,
    active_mounts: &mut Vec<WindowsBindMount>,
) -> (Vec<String>, Vec<String>) {
    let mut mounted = Vec::new();
    let mut warnings = Vec::new();
    for spec in specs {
        active_mounts.retain(|m| m.target() != spec.target);
        if let Some(src) = find_virtiofs_share(spec.vol_id) {
            if create_junction(&spec.target, &src).is_ok() {
                mounted.push(spec.target.clone());
                active_mounts.push(WindowsBindMount::Junction {
                    target: spec.target.clone(),
                });
                continue;
            }
        }
        match DirSyncHandle::start(spec, Arc::clone(rpc), Duration::from_millis(250)) {
            Ok(handle) => {
                mounted.push(spec.target.clone());
                active_mounts.push(WindowsBindMount::Sync(handle));
            }
            Err(err) => {
                warnings.push(format!("windows bind mount {} failed: {err}", spec.target));
            }
        }
    }
    (mounted, warnings)
}
