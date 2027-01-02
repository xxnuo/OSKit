use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::error::{StoreError, StoreResult};

pub const HANDLE_SHARDS: usize = 16;
pub const OPENDIR_PLUS_MAX_BYTES: usize = 256 * 1024;
pub const BATCH_MAX_ITEMS: usize = 64;
/// Upper bound for a single `pread` allocation to prevent guest-triggered host OOM.
pub const MAX_PREAD_LEN: u32 = 16 * 1024 * 1024;
const MAX_SYMLINK_DEPTH: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindMountTransport {
    VhostUserFs,
    OskitFs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindMountSpec {
    pub host_path: PathBuf,
    pub guest_path: String,
    pub readonly: bool,
    pub transport: BindMountTransport,
}

impl BindMountSpec {
    pub fn new(
        host_path: impl Into<PathBuf>,
        guest_path: impl Into<String>,
        readonly: bool,
        target_is_linux: bool,
    ) -> Self {
        let transport = if cfg!(any(target_os = "linux", target_os = "macos")) && target_is_linux {
            BindMountTransport::VhostUserFs
        } else {
            BindMountTransport::OskitFs
        };
        Self {
            host_path: host_path.into(),
            guest_path: guest_path.into(),
            readonly,
            transport,
        }
    }

    pub fn vhost_user_fs_descriptor(
        &self,
        socket_path: impl Into<PathBuf>,
        tag: impl Into<String>,
        dax_window_bytes: u64,
    ) -> VhostUserFsDescriptor {
        VhostUserFsDescriptor {
            socket_path: socket_path.into(),
            tag: tag.into(),
            shared_dir: self.host_path.clone(),
            readonly: self.readonly,
            cache_mode: "auto".to_string(),
            dax_window_bytes,
            queue_size: 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VhostUserFsDescriptor {
    pub socket_path: PathBuf,
    pub tag: String,
    pub shared_dir: PathBuf,
    pub readonly: bool,
    pub cache_mode: String,
    pub dax_window_bytes: u64,
    pub queue_size: u32,
}

impl VhostUserFsDescriptor {
    pub fn qemu_device_arg(&self, chardev_id: &str) -> String {
        let mut s = format!(
            "vhost-user-fs-pci,queue-size={},chardev={chardev_id},tag={}",
            self.queue_size, self.tag
        );
        if self.dax_window_bytes > 0 {
            s.push_str(&format!(",cache-size={}", self.dax_window_bytes));
        }
        s
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Regular,
    Directory,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAttr {
    pub dev: u64,
    pub ino: u64,
    pub kind: FileKind,
    pub mode: u32,
    pub nlink: u64,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub blocks: u64,
    pub blksize: u64,
    pub atime_sec: i64,
    pub mtime_sec: i64,
    pub ctime_sec: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SetAttrReq {
    pub mode: Option<u32>,
    pub size: Option<u64>,
    pub atime_sec: Option<i64>,
    pub mtime_sec: Option<i64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct OpenFlags {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub create_new: bool,
    pub truncate: bool,
    pub append: bool,
    pub no_follow: bool,
    pub mode: u32,
}

impl Default for OpenFlags {
    fn default() -> Self {
        Self {
            read: true,
            write: false,
            create: false,
            create_new: false,
            truncate: false,
            append: false,
            no_follow: false,
            mode: 0o644,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntryPlus {
    pub name: String,
    pub attr: FileAttr,
    pub cookie: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpendirPlusResp {
    pub fh: u64,
    pub entries: Vec<DirEntryPlus>,
    pub eof: bool,
    pub next_cookie: u64,
    pub piggyback_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatFsResp {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u64,
    pub namelen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchCreateWriteItem {
    pub path: String,
    pub mode: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchWriteItem {
    pub fh: u64,
    pub offset: u64,
    pub data: Vec<u8>,
    pub fsync: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchItemStatus {
    pub index: usize,
    pub ok: bool,
    pub bytes_written: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchCreateWriteCloseResp {
    pub results: Vec<BatchItemStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchWriteCloseResp {
    pub results: Vec<BatchItemStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchUnlinkResp {
    pub results: Vec<BatchItemStatus>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchReleaseResp {
    pub released: usize,
}

enum OpenHandle {
    File {
        file: Arc<File>,
        writable: bool,
    },
    Dir {
        entries: Arc<Vec<(String, FileAttr)>>,
    },
}

/// High-concurrency sandboxed host filesystem server backing `oskit-fs` (L3 Bind Mount).
///
/// - Enforces strict confinement inside `root_dir` (rejects `..`, absolute paths, escaping symlinks).
/// - Uses a 16-shard `Mutex<HashMap<u64, OpenHandle>>` table (no global lock, no `RwLock` reentrancy).
/// - Supports `opendir_plus` 256 KiB entry piggyback and 64-item micro-batch RPCs.
pub struct HostFsServer {
    root_dir: PathBuf,
    readonly: bool,
    next_fh: AtomicU64,
    handles: [Mutex<HashMap<u64, OpenHandle>>; HANDLE_SHARDS],
}

impl HostFsServer {
    pub fn new(root_dir: impl Into<PathBuf>, readonly: bool) -> StoreResult<Self> {
        let raw = root_dir.into();
        let canonical = fs::canonicalize(&raw).map_err(|e| StoreError::io_path(&raw, e))?;
        if !canonical.is_dir() {
            return Err(StoreError::InvalidArgument(format!(
                "bind mount root {canonical:?} is not a directory"
            )));
        }
        Ok(Self {
            root_dir: canonical,
            readonly,
            next_fh: AtomicU64::new(1),
            handles: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn is_readonly(&self) -> bool {
        self.readonly
    }

    pub fn active_handle_count(&self) -> usize {
        self.handles
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }

    pub fn lookup(&self, path: &str) -> StoreResult<FileAttr> {
        self.getattr(path)
    }

    pub fn getattr(&self, path: &str) -> StoreResult<FileAttr> {
        let resolved = self.resolve_safe_path(path, false)?;
        let meta = fs::symlink_metadata(&resolved).map_err(|e| StoreError::io_path(&resolved, e))?;
        Ok(meta_to_attr(&meta))
    }

    pub fn setattr(&self, path: &str, req: &SetAttrReq) -> StoreResult<FileAttr> {
        self.ensure_writable()?;
        let resolved = self.resolve_safe_path(path, false)?;
        let initial_meta =
            fs::symlink_metadata(&resolved).map_err(|e| StoreError::io_path(&resolved, e))?;

        // For size/mode mutations, never follow an escaping terminal symlink. If the terminal
        // entry is a symlink, validate and resolve it strictly within `self.root_dir` first,
        // and open the resulting non-symlink path with `O_NOFOLLOW` on Unix to prevent TOCTOU.
        let target = if (req.size.is_some() || req.mode.is_some())
            && initial_meta.file_type().is_symlink()
        {
            self.resolve_safe_path(path, true)?
        } else {
            resolved.clone()
        };

        if let Some(size) = req.size {
            let mut opts = OpenOptions::new();
            opts.write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let file = opts
                .open(&target)
                .map_err(|e| StoreError::io_path(&target, e))?;
            file.set_len(size)
                .map_err(|e| StoreError::io_path(&target, e))?;
        }
        #[cfg(unix)]
        if let Some(mode) = req.mode {
            set_file_mode_nofollow_unix(&target, mode & 0o7777)?;
        }
        #[cfg(unix)]
        if req.atime_sec.is_some() || req.mtime_sec.is_some() {
            let cur = fs::symlink_metadata(&resolved)
                .map_err(|e| StoreError::io_path(&resolved, e))?;
            let cur_attr = meta_to_attr(&cur);
            let atime = req.atime_sec.unwrap_or(cur_attr.atime_sec);
            let mtime = req.mtime_sec.unwrap_or(cur_attr.mtime_sec);
            set_file_times_unix(&resolved, atime, mtime)?;
        }
        #[cfg(not(unix))]
        let _ = (req.mode, req.atime_sec, req.mtime_sec);

        let meta = fs::symlink_metadata(&resolved).map_err(|e| StoreError::io_path(&resolved, e))?;
        Ok(meta_to_attr(&meta))
    }

    pub fn mkdir(&self, path: &str, mode: u32) -> StoreResult<FileAttr> {
        self.ensure_writable()?;
        let resolved = self.resolve_safe_path(path, false)?;
        fs::create_dir(&resolved).map_err(|e| StoreError::io_path(&resolved, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&resolved, fs::Permissions::from_mode(mode & 0o7777));
        }
        #[cfg(not(unix))]
        let _ = mode;
        let meta = fs::symlink_metadata(&resolved).map_err(|e| StoreError::io_path(&resolved, e))?;
        Ok(meta_to_attr(&meta))
    }

    pub fn unlink(&self, path: &str) -> StoreResult<()> {
        self.ensure_writable()?;
        let resolved = self.resolve_safe_path(path, false)?;
        if resolved == self.root_dir {
            return Err(StoreError::InvalidArgument(
                "cannot unlink sandbox root directory".to_string(),
            ));
        }
        fs::remove_file(&resolved).map_err(|e| StoreError::io_path(&resolved, e))?;
        Ok(())
    }

    pub fn rmdir(&self, path: &str) -> StoreResult<()> {
        self.ensure_writable()?;
        let resolved = self.resolve_safe_path(path, false)?;
        if resolved == self.root_dir {
            return Err(StoreError::InvalidArgument(
                "cannot remove sandbox root directory".to_string(),
            ));
        }
        fs::remove_dir(&resolved).map_err(|e| StoreError::io_path(&resolved, e))?;
        Ok(())
    }

    pub fn rename(&self, from: &str, to: &str) -> StoreResult<()> {
        self.ensure_writable()?;
        let src = self.resolve_safe_path(from, false)?;
        let dst = self.resolve_safe_path(to, false)?;
        if src == self.root_dir || dst == self.root_dir {
            return Err(StoreError::InvalidArgument(
                "cannot rename sandbox root directory".to_string(),
            ));
        }
        fs::rename(&src, &dst).map_err(|e| StoreError::io_path(&dst, e))?;
        Ok(())
    }

    pub fn link(&self, existing: &str, new_path: &str) -> StoreResult<FileAttr> {
        self.ensure_writable()?;
        let src = self.resolve_safe_path(existing, false)?;
        let dst = self.resolve_safe_path(new_path, false)?;
        fs::hard_link(&src, &dst).map_err(|e| StoreError::io_path(&dst, e))?;
        let meta = fs::symlink_metadata(&dst).map_err(|e| StoreError::io_path(&dst, e))?;
        Ok(meta_to_attr(&meta))
    }

    pub fn symlink(&self, link_path: &str, target: &str) -> StoreResult<FileAttr> {
        self.ensure_writable()?;
        if target.contains('\0') {
            return Err(StoreError::InvalidArgument(
                "symlink target contains NUL".to_string(),
            ));
        }
        let resolved = self.resolve_safe_path(link_path, false)?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, &resolved)
                .map_err(|e| StoreError::io_path(&resolved, e))?;
        }
        #[cfg(windows)]
        {
            let target_path = Path::new(target);
            if target_path.is_dir() {
                std::os::windows::fs::symlink_dir(target_path, &resolved)
                    .map_err(|e| StoreError::io_path(&resolved, e))?;
            } else {
                std::os::windows::fs::symlink_file(target_path, &resolved)
                    .map_err(|e| StoreError::io_path(&resolved, e))?;
            }
        }
        let meta = fs::symlink_metadata(&resolved).map_err(|e| StoreError::io_path(&resolved, e))?;
        Ok(meta_to_attr(&meta))
    }

    pub fn readlink(&self, path: &str) -> StoreResult<String> {
        let resolved = self.resolve_safe_path(path, false)?;
        let target = fs::read_link(&resolved).map_err(|e| StoreError::io_path(&resolved, e))?;
        Ok(target.to_string_lossy().into_owned())
    }

    pub fn open(&self, path: &str, flags: OpenFlags) -> StoreResult<(u64, FileAttr)> {
        if flags.write || flags.create || flags.create_new || flags.truncate || flags.append {
            self.ensure_writable()?;
        }
        let resolved = self.resolve_safe_path(path, !flags.no_follow)?;
        let mut opts = OpenOptions::new();
        opts.read(flags.read)
            .write(flags.write)
            .create(flags.create)
            .create_new(flags.create_new)
            .truncate(flags.truncate)
            .append(flags.append);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(flags.mode & 0o7777);
            // `resolve_safe_path` has already resolved any allowed in-sandbox symlinks, so
            // always passing `O_NOFOLLOW` prevents TOCTOU symlink swaps at open time.
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts
            .open(&resolved)
            .map_err(|e| StoreError::io_path(&resolved, e))?;
        let meta = file
            .metadata()
            .map_err(|e| StoreError::io_path(&resolved, e))?;
        let attr = meta_to_attr(&meta);
        let fh = self.alloc_fh();
        let shard = self.shard_for(fh);
        shard.lock().unwrap_or_else(|e| e.into_inner()).insert(
            fh,
            OpenHandle::File {
                file: Arc::new(file),
                writable: flags.write || flags.append,
            },
        );
        Ok((fh, attr))
    }

    pub fn pread(&self, fh: u64, offset: u64, len: u32) -> StoreResult<Vec<u8>> {
        let mut buf = Vec::new();
        self.pread_into(fh, offset, len, &mut buf)?;
        Ok(buf)
    }

    /// Reads up to `len.min(MAX_PREAD_LEN)` bytes at `offset` directly into the tail of `out`,
    /// avoiding intermediate buffer allocations on hot paths such as `vhost-user-fs`.
    pub fn pread_into(
        &self,
        fh: u64,
        offset: u64,
        len: u32,
        out: &mut Vec<u8>,
    ) -> StoreResult<usize> {
        let file = self.clone_file_handle(fh)?.0;
        let clamped_len = len.min(MAX_PREAD_LEN) as usize;
        let start = out.len();
        out.resize(start + clamped_len, 0);
        match read_at(&file, &mut out[start..start + clamped_len], offset) {
            Ok(n) => {
                out.truncate(start + n);
                Ok(n)
            }
            Err(err) => {
                out.truncate(start);
                Err(err)
            }
        }
    }

    pub fn pwrite(&self, fh: u64, offset: u64, data: &[u8]) -> StoreResult<usize> {
        self.ensure_writable()?;
        let (file, writable) = self.clone_file_handle(fh)?;
        if !writable {
            return Err(StoreError::ReadOnly);
        }
        write_at(&file, data, offset)
    }

    pub fn fsync(&self, fh: u64, datasync: bool) -> StoreResult<()> {
        let (file, _) = self.clone_file_handle(fh)?;
        if datasync {
            file.sync_data()?;
        } else {
            file.sync_all()?;
        }
        Ok(())
    }

    pub fn release(&self, fh: u64) -> StoreResult<()> {
        let removed = self
            .shard_for(fh)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&fh);
        if removed.is_none() {
            return Err(StoreError::BadHandle(fh));
        }
        Ok(())
    }

    pub fn statfs(&self) -> StoreResult<StatFsResp> {
        platform_statfs(&self.root_dir)
    }

    /// Open a directory and piggyback up to 256 KiB of entries + attributes in the first response.
    pub fn opendir_plus(&self, path: &str) -> StoreResult<OpendirPlusResp> {
        let resolved = self.resolve_safe_path(path, true)?;
        let mut entries = Vec::new();
        for item in fs::read_dir(&resolved).map_err(|e| StoreError::io_path(&resolved, e))? {
            let item = item.map_err(|e| StoreError::io_path(&resolved, e))?;
            let name = item.file_name().to_string_lossy().into_owned();
            let meta = match fs::symlink_metadata(item.path()) {
                Ok(m) => m,
                Err(_) => continue,
            };
            entries.push((name, meta_to_attr(&meta)));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let entries_arc = Arc::new(entries);
        let fh = self.alloc_fh();
        self.shard_for(fh)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                fh,
                OpenHandle::Dir {
                    entries: Arc::clone(&entries_arc),
                },
            );

        Ok(pack_dir_entries(fh, &entries_arc, 0, OPENDIR_PLUS_MAX_BYTES))
    }

    pub fn readdir_plus(
        &self,
        fh: u64,
        cookie: u64,
        max_bytes: usize,
    ) -> StoreResult<OpendirPlusResp> {
        let entries_arc = {
            let shard = self.shard_for(fh).lock().unwrap_or_else(|e| e.into_inner());
            match shard.get(&fh) {
                Some(OpenHandle::Dir { entries }) => Arc::clone(entries),
                _ => return Err(StoreError::BadHandle(fh)),
            }
        };
        let cap = max_bytes.min(OPENDIR_PLUS_MAX_BYTES);
        Ok(pack_dir_entries(fh, &entries_arc, cookie, cap))
    }

    /// Micro-batch: create, write, and close up to 64 small files in one call.
    pub fn batch_create_write_close(
        &self,
        items: Vec<BatchCreateWriteItem>,
    ) -> StoreResult<BatchCreateWriteCloseResp> {
        self.ensure_writable()?;
        if items.len() > BATCH_MAX_ITEMS {
            return Err(StoreError::BatchTooLarge {
                count: items.len(),
                max: BATCH_MAX_ITEMS,
            });
        }
        let mut results = Vec::with_capacity(items.len());
        for (index, item) in items.into_iter().enumerate() {
            let res = (|| -> StoreResult<usize> {
                let resolved = self.resolve_safe_path(&item.path, false)?;
                if let Ok(meta) = fs::symlink_metadata(&resolved)
                    && meta.file_type().is_symlink()
                {
                    return Err(StoreError::PathEscape {
                        path: item.path.clone(),
                    });
                }
                let mut opts = OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(item.mode & 0o7777);
                    opts.custom_flags(libc::O_NOFOLLOW);
                }
                let file = opts
                    .open(&resolved)
                    .map_err(|e| StoreError::io_path(&resolved, e))?;
                write_all_at(&file, &item.data, 0)?;
                Ok(item.data.len())
            })();
            match res {
                Ok(written) => results.push(BatchItemStatus {
                    index,
                    ok: true,
                    bytes_written: written,
                    error: None,
                }),
                Err(err) => results.push(BatchItemStatus {
                    index,
                    ok: false,
                    bytes_written: 0,
                    error: Some(err.to_string()),
                }),
            }
        }
        Ok(BatchCreateWriteCloseResp { results })
    }

    /// Micro-batch: write to open handles, optionally fsync, and close up to 64 handles.
    pub fn batch_write_close(
        &self,
        items: Vec<BatchWriteItem>,
    ) -> StoreResult<BatchWriteCloseResp> {
        self.ensure_writable()?;
        if items.len() > BATCH_MAX_ITEMS {
            return Err(StoreError::BatchTooLarge {
                count: items.len(),
                max: BATCH_MAX_ITEMS,
            });
        }
        let mut results = Vec::with_capacity(items.len());
        for (index, item) in items.into_iter().enumerate() {
            let handle = self
                .shard_for(item.fh)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&item.fh);
            let res = match handle {
                Some(OpenHandle::File { file, writable }) => {
                    if !writable {
                        Err(StoreError::ReadOnly)
                    } else {
                        write_all_at(&file, &item.data, item.offset).and_then(|_| {
                            if item.fsync {
                                file.sync_data()?;
                            }
                            Ok(item.data.len())
                        })
                    }
                }
                _ => Err(StoreError::BadHandle(item.fh)),
            };
            match res {
                Ok(written) => results.push(BatchItemStatus {
                    index,
                    ok: true,
                    bytes_written: written,
                    error: None,
                }),
                Err(err) => results.push(BatchItemStatus {
                    index,
                    ok: false,
                    bytes_written: 0,
                    error: Some(err.to_string()),
                }),
            }
        }
        Ok(BatchWriteCloseResp { results })
    }

    /// Micro-batch: unlink up to 64 files in one call.
    pub fn batch_unlink(&self, paths: Vec<String>) -> StoreResult<BatchUnlinkResp> {
        self.ensure_writable()?;
        if paths.len() > BATCH_MAX_ITEMS {
            return Err(StoreError::BatchTooLarge {
                count: paths.len(),
                max: BATCH_MAX_ITEMS,
            });
        }
        let mut results = Vec::with_capacity(paths.len());
        for (index, path) in paths.into_iter().enumerate() {
            match self.unlink(&path) {
                Ok(()) => results.push(BatchItemStatus {
                    index,
                    ok: true,
                    bytes_written: 0,
                    error: None,
                }),
                Err(err) => results.push(BatchItemStatus {
                    index,
                    ok: false,
                    bytes_written: 0,
                    error: Some(err.to_string()),
                }),
            }
        }
        Ok(BatchUnlinkResp { results })
    }

    /// Micro-batch: close multiple open file or directory handles in one call.
    pub fn batch_release(&self, fhs: &[u64]) -> StoreResult<BatchReleaseResp> {
        if fhs.len() > BATCH_MAX_ITEMS {
            return Err(StoreError::BatchTooLarge {
                count: fhs.len(),
                max: BATCH_MAX_ITEMS,
            });
        }
        let mut released = 0usize;
        for &fh in fhs {
            if self
                .shard_for(fh)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&fh)
                .is_some()
            {
                released += 1;
            }
        }
        Ok(BatchReleaseResp { released })
    }

    fn ensure_writable(&self) -> StoreResult<()> {
        if self.readonly {
            return Err(StoreError::ReadOnly);
        }
        Ok(())
    }

    fn alloc_fh(&self) -> u64 {
        self.next_fh.fetch_add(1, Ordering::Relaxed)
    }

    fn shard_for(&self, fh: u64) -> &Mutex<HashMap<u64, OpenHandle>> {
        &self.handles[(fh as usize) & (HANDLE_SHARDS - 1)]
    }

    fn clone_file_handle(&self, fh: u64) -> StoreResult<(Arc<File>, bool)> {
        let shard = self.shard_for(fh).lock().unwrap_or_else(|e| e.into_inner());
        match shard.get(&fh) {
            Some(OpenHandle::File { file, writable }) => Ok((Arc::clone(file), *writable)),
            _ => Err(StoreError::BadHandle(fh)),
        }
    }

    /// Strictly validate and resolve a guest-supplied relative path inside `self.root_dir`.
    /// Rejects NULs, absolute paths, `..`, and any symlink traversal escaping `self.root_dir`.
    pub fn resolve_safe_path(&self, rel: &str, follow_last: bool) -> StoreResult<PathBuf> {
        if rel.contains('\0') {
            return Err(StoreError::PathEscape {
                path: rel.to_string(),
            });
        }
        let normalized_input = rel.replace('\\', "/");
        if normalized_input.starts_with('/') {
            return Err(StoreError::PathEscape {
                path: rel.to_string(),
            });
        }

        enum PendingItem {
            Seg(String),
            ParentFromSymlink,
        }

        let mut pending: Vec<PendingItem> = Vec::new();
        for comp in Path::new(&normalized_input).components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    pending.push(PendingItem::Seg(seg.to_string_lossy().into_owned()))
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(StoreError::PathEscape {
                        path: rel.to_string(),
                    });
                }
            }
        }
        // Reverse so we can pop from the end in O(1).
        pending.reverse();

        let mut current = self.root_dir.clone();
        let mut symlink_hops = 0usize;

        while let Some(item) = pending.pop() {
            let seg = match item {
                PendingItem::ParentFromSymlink => {
                    if current == self.root_dir || !current.pop() || !current.starts_with(&self.root_dir) {
                        return Err(StoreError::PathEscape {
                            path: rel.to_string(),
                        });
                    }
                    continue;
                }
                PendingItem::Seg(s) => s,
            };
            let is_last = pending.is_empty();
            let candidate = current.join(&seg);
            match fs::symlink_metadata(&candidate) {
                Ok(meta) if meta.file_type().is_symlink() && (!is_last || follow_last) => {
                    symlink_hops += 1;
                    if symlink_hops > MAX_SYMLINK_DEPTH {
                        return Err(StoreError::SymlinkLoop {
                            path: rel.to_string(),
                        });
                    }
                    let target =
                        fs::read_link(&candidate).map_err(|e| StoreError::io_path(&candidate, e))?;
                    if target.is_absolute() {
                        return Err(StoreError::PathEscape {
                            path: rel.to_string(),
                        });
                    }
                    let mut expanded = Vec::new();
                    for tcomp in target.components() {
                        match tcomp {
                            Component::CurDir => {}
                            Component::Normal(s) => {
                                expanded.push(PendingItem::Seg(s.to_string_lossy().into_owned()));
                            }
                            Component::ParentDir => {
                                expanded.push(PendingItem::ParentFromSymlink);
                            }
                            Component::RootDir | Component::Prefix(_) => {
                                return Err(StoreError::PathEscape {
                                    path: rel.to_string(),
                                });
                            }
                        }
                    }
                    for entry in expanded.into_iter().rev() {
                        pending.push(entry);
                    }
                }
                Ok(_) | Err(_) => {
                    // Component either doesn't exist yet (for create/mkdir) or is non-symlink.
                    current = candidate;
                    if !current.starts_with(&self.root_dir) {
                        return Err(StoreError::PathEscape {
                            path: rel.to_string(),
                        });
                    }
                }
            }
        }

        if !current.starts_with(&self.root_dir) {
            return Err(StoreError::PathEscape {
                path: rel.to_string(),
            });
        }
        Ok(current)
    }
}

fn pack_dir_entries(
    fh: u64,
    entries: &[(String, FileAttr)],
    start_cookie: u64,
    max_bytes: usize,
) -> OpendirPlusResp {
    const ATTR_WIRE_ESTIMATE: usize = 128;
    let start_idx = start_cookie as usize;
    let mut out = Vec::new();
    let mut used = 0usize;
    let mut idx = start_idx;

    while idx < entries.len() {
        let (name, attr) = &entries[idx];
        let est = ATTR_WIRE_ESTIMATE + name.len() + 16;
        if !out.is_empty() && used + est > max_bytes {
            break;
        }
        used += est;
        out.push(DirEntryPlus {
            name: name.clone(),
            attr: attr.clone(),
            cookie: (idx + 1) as u64,
        });
        idx += 1;
    }
    let eof = idx >= entries.len();
    OpendirPlusResp {
        fh,
        entries: out,
        eof,
        next_cookie: idx as u64,
        piggyback_bytes: used,
    }
}

fn read_at(file: &File, buf: &mut [u8], offset: u64) -> StoreResult<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        Ok(file.read_at(buf, offset)?)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        Ok(file.seek_read(buf, offset)?)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, buf, offset);
        Err(StoreError::InvalidArgument("unsupported platform".to_string()))
    }
}

fn write_at(file: &File, data: &[u8], offset: u64) -> StoreResult<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        Ok(file.write_at(data, offset)?)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        Ok(file.seek_write(data, offset)?)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, data, offset);
        Err(StoreError::InvalidArgument("unsupported platform".to_string()))
    }
}

fn write_all_at(file: &File, data: &[u8], mut offset: u64) -> StoreResult<()> {
    let mut pos = 0usize;
    while pos < data.len() {
        let n = write_at(file, &data[pos..], offset)?;
        if n == 0 {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            )));
        }
        pos += n;
        offset += n as u64;
    }
    Ok(())
}

fn meta_to_attr(meta: &fs::Metadata) -> FileAttr {
    let ft = meta.file_type();
    let kind = if ft.is_dir() {
        FileKind::Directory
    } else if ft.is_file() {
        FileKind::Regular
    } else if ft.is_symlink() {
        FileKind::Symlink
    } else {
        FileKind::Other
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        FileAttr {
            dev: meta.dev(),
            ino: meta.ino(),
            kind,
            mode: meta.mode(),
            nlink: meta.nlink(),
            uid: meta.uid(),
            gid: meta.gid(),
            size: meta.size(),
            blocks: meta.blocks(),
            blksize: meta.blksize(),
            atime_sec: meta.atime(),
            mtime_sec: meta.mtime(),
            ctime_sec: meta.ctime(),
        }
    }
    #[cfg(not(unix))]
    {
        use std::time::UNIX_EPOCH;
        let mtime_sec = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let atime_sec = meta
            .accessed()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(mtime_sec);
        let mode = match kind {
            FileKind::Directory => 0o040755,
            FileKind::Symlink => 0o120777,
            _ if meta.permissions().readonly() => 0o100444,
            _ => 0o100644,
        };
        FileAttr {
            dev: 0,
            ino: 0,
            kind,
            mode,
            nlink: 1,
            uid: 0,
            gid: 0,
            size: meta.len(),
            blocks: meta.len().div_ceil(512),
            blksize: 4096,
            atime_sec,
            mtime_sec,
            ctime_sec: mtime_sec,
        }
    }
}

#[cfg(unix)]
fn set_file_mode_nofollow_unix(path: &Path, mode: u32) -> StoreResult<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| StoreError::InvalidArgument("path contains NUL".to_string()))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        let rc = unsafe { libc::fchmod(fd, mode as libc::mode_t) };
        let err = if rc != 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        unsafe {
            libc::close(fd);
        }
        return match err {
            None => Ok(()),
            Some(e) => Err(StoreError::io_path(path, e)),
        };
    }
    let open_err = std::io::Error::last_os_error();
    if open_err.raw_os_error() == Some(libc::ELOOP) {
        return Err(StoreError::PathEscape {
            path: path.display().to_string(),
        });
    }
    if open_err.raw_os_error() == Some(libc::EACCES) {
        // Handle files with mode `0o000` that cannot be opened `O_RDONLY`, after verifying
        // the terminal entry is still not a symlink.
        let meta = fs::symlink_metadata(path).map_err(|e| StoreError::io_path(path, e))?;
        if meta.file_type().is_symlink() {
            return Err(StoreError::PathEscape {
                path: path.display().to_string(),
            });
        }
        return fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| StoreError::io_path(path, e));
    }
    Err(StoreError::io_path(path, open_err))
}

#[cfg(unix)]
fn set_file_times_unix(path: &Path, atime_sec: i64, mtime_sec: i64) -> StoreResult<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| StoreError::InvalidArgument("path contains NUL".to_string()))?;
    let times = [
        libc::timespec {
            tv_sec: atime_sec as _,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: mtime_sec as _,
            tv_nsec: 0,
        },
    ];
    let ret = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if ret != 0 {
        return Err(StoreError::io_path(path, std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(unix)]
fn platform_statfs(root: &Path) -> StoreResult<StatFsResp> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| StoreError::InvalidArgument("path contains NUL".to_string()))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return Err(StoreError::io_path(root, std::io::Error::last_os_error()));
    }
    Ok(StatFsResp {
        blocks: stat.f_blocks as u64,
        bfree: stat.f_bfree as u64,
        bavail: stat.f_bavail as u64,
        files: stat.f_files as u64,
        ffree: stat.f_ffree as u64,
        bsize: if stat.f_frsize > 0 {
            stat.f_frsize as u64
        } else {
            stat.f_bsize as u64
        },
        namelen: stat.f_namemax as u64,
    })
}

#[cfg(windows)]
fn platform_statfs(root: &Path) -> StoreResult<StatFsResp> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide: Vec<u16> = root.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut avail = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) };
    if ok == 0 {
        return Err(StoreError::io_path(root, std::io::Error::last_os_error()));
    }
    let bsize = 4096u64;
    Ok(StatFsResp {
        blocks: total / bsize,
        bfree: free / bsize,
        bavail: avail / bsize,
        files: 0,
        ffree: 0,
        bsize,
        namelen: 255,
    })
}
