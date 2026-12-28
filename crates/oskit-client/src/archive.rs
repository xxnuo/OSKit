//! Pure-Rust tar archive helpers for `put_archive`, `get_archive`, and `build_image`.

use std::path::{Component, Path, PathBuf};

use bytes::Bytes;

use crate::error::{ClientError, Result};

/// Source archive payload for `put_archive` and `build_image`.
#[derive(Debug, Clone)]
pub enum TarInput {
    /// Pre-built tar archive bytes.
    Bytes(Bytes),
    /// Host filesystem file or directory path to pack automatically.
    Path(PathBuf),
}

impl From<Bytes> for TarInput {
    fn from(value: Bytes) -> Self {
        Self::Bytes(value)
    }
}

impl From<Vec<u8>> for TarInput {
    fn from(value: Vec<u8>) -> Self {
        Self::Bytes(Bytes::from(value))
    }
}

impl From<&[u8]> for TarInput {
    fn from(value: &[u8]) -> Self {
        Self::Bytes(Bytes::copy_from_slice(value))
    }
}

impl From<PathBuf> for TarInput {
    fn from(value: PathBuf) -> Self {
        Self::Path(value)
    }
}

impl From<&Path> for TarInput {
    fn from(value: &Path) -> Self {
        Self::Path(value.to_path_buf())
    }
}

/// Pack a host file or directory for container/VM copy (`copy_to_vm` / `put_archive`).
///
/// A file at `/a/b/foo.txt` is stored as `foo.txt`.
/// A directory at `/a/b/dir` is stored as `dir/...`.
pub async fn pack_path_for_copy(path: &Path) -> Result<Bytes> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || pack_path_for_copy_sync(&path))
        .await
        .map_err(|e| ClientError::Archive(format!("tar worker failed: {e}")))?
}

/// Pack the contents of a directory directly at the tar root (for `build_image` contexts).
pub async fn pack_dir_contents(dir: &Path) -> Result<Bytes> {
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || pack_dir_contents_sync(&dir))
        .await
        .map_err(|e| ClientError::Archive(format!("tar worker failed: {e}")))?
}

/// Safely unpack tar bytes into `dst_dir`, rejecting path traversal entries.
pub async fn unpack_tar_to_dir(tar_bytes: Bytes, dst_dir: &Path) -> Result<()> {
    let dst_dir = dst_dir.to_path_buf();
    tokio::task::spawn_blocking(move || unpack_tar_to_dir_sync(&tar_bytes, &dst_dir))
        .await
        .map_err(|e| ClientError::Archive(format!("untar worker failed: {e}")))?
}

fn pack_path_for_copy_sync(path: &Path) -> Result<Bytes> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| ClientError::Archive(format!("stat `{}` failed: {e}", path.display())))?;
    let name = path
        .file_name()
        .ok_or_else(|| ClientError::Archive(format!("path `{}` has no base name", path.display())))?;

    let mut buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut buf);
        builder.follow_symlinks(false);
        if meta.is_dir() {
            builder
                .append_dir_all(name, path)
                .map_err(|e| ClientError::Archive(format!("pack dir `{}`: {e}", path.display())))?;
        } else {
            builder
                .append_path_with_name(path, name)
                .map_err(|e| ClientError::Archive(format!("pack file `{}`: {e}", path.display())))?;
        }
        builder
            .finish()
            .map_err(|e| ClientError::Archive(format!("finish tar: {e}")))?;
    }
    Ok(Bytes::from(buf))
}

fn pack_dir_contents_sync(dir: &Path) -> Result<Bytes> {
    let meta = std::fs::metadata(dir)
        .map_err(|e| ClientError::Archive(format!("stat `{}` failed: {e}", dir.display())))?;
    if !meta.is_dir() {
        return Err(ClientError::Archive(format!(
            "build context `{}` is not a directory",
            dir.display()
        )));
    }

    let mut buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut buf);
        builder.follow_symlinks(false);
        builder
            .append_dir_all(".", dir)
            .map_err(|e| ClientError::Archive(format!("pack context `{}`: {e}", dir.display())))?;
        builder
            .finish()
            .map_err(|e| ClientError::Archive(format!("finish tar: {e}")))?;
    }
    Ok(Bytes::from(buf))
}

fn validate_safe_relative_path(entry_path: &Path) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in entry_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ClientError::Archive(format!(
                    "refusing unsafe tar entry path `{}`",
                    entry_path.display()
                )));
            }
        }
    }
    Ok(clean)
}

fn unpack_tar_to_dir_sync(tar_bytes: &[u8], dst_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dst_dir)
        .map_err(|e| ClientError::Archive(format!("create dir `{}`: {e}", dst_dir.display())))?;

    let mut archive = tar::Archive::new(tar_bytes);
    let entries = archive
        .entries()
        .map_err(|e| ClientError::Archive(format!("read tar entries: {e}")))?;

    for entry in entries {
        let mut entry = entry.map_err(|e| ClientError::Archive(format!("read tar entry: {e}")))?;
        let raw_path = entry
            .path()
            .map_err(|e| ClientError::Archive(format!("read tar entry path: {e}")))?;
        let rel = validate_safe_relative_path(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dst_dir.join(&rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                ClientError::Archive(format!("create parent `{}`: {e}", parent.display()))
            })?;
        }
        entry
            .unpack(&target)
            .map_err(|e| ClientError::Archive(format!("unpack `{}`: {e}", target.display())))?;
    }
    Ok(())
}
