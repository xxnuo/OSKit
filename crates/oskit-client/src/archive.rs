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
    tokio::task::spawn_blocking(move || pack_path_for_copy_sync(&path, None))
        .await
        .map_err(|e| ClientError::Archive(format!("tar worker failed: {e}")))?
}

/// Pack a host file or directory under a specific archive root entry name (`rename_to`),
/// matching `docker cp src container:/dir/new_name`.
pub async fn pack_path_with_name(path: &Path, rename_to: &str) -> Result<Bytes> {
    let path = path.to_path_buf();
    let name = rename_to.to_string();
    tokio::task::spawn_blocking(move || pack_path_for_copy_sync(&path, Some(&name)))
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

/// Unpack a downloaded container archive to a destination file or directory path
/// (`docker cp container:/src/file.txt ./dst_file.txt`).
pub async fn unpack_tar_to_path(tar_bytes: Bytes, dst_path: &Path) -> Result<()> {
    let dst_path = dst_path.to_path_buf();
    tokio::task::spawn_blocking(move || unpack_tar_to_path_sync(&tar_bytes, &dst_path))
        .await
        .map_err(|e| ClientError::Archive(format!("untar worker failed: {e}")))?
}

fn pack_path_for_copy_sync(path: &Path, override_name: Option<&str>) -> Result<Bytes> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| ClientError::Archive(format!("stat `{}` failed: {e}", path.display())))?;
    let name: &Path = match override_name {
        Some(n) if !n.is_empty() => Path::new(n),
        _ => Path::new(path.file_name().ok_or_else(|| {
            ClientError::Archive(format!("path `{}` has no base name", path.display()))
        })?),
    };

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

fn unpack_tar_to_path_sync(tar_bytes: &[u8], dst_path: &Path) -> Result<()> {
    let mut probe = tar::Archive::new(tar_bytes);
    let mut count = 0usize;
    let mut first_is_dir = false;
    for entry in probe
        .entries()
        .map_err(|e| ClientError::Archive(format!("read tar entries: {e}")))?
    {
        let entry = entry.map_err(|e| ClientError::Archive(format!("read tar entry: {e}")))?;
        let raw_path = entry
            .path()
            .map_err(|e| ClientError::Archive(format!("read tar entry path: {e}")))?;
        let rel = validate_safe_relative_path(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        if count == 0 {
            first_is_dir = entry.header().entry_type().is_dir();
        }
        count += 1;
        if count > 1 {
            break;
        }
    }

    if count == 1 && !first_is_dir {
        if let Some(parent) = dst_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| {
                ClientError::Archive(format!("create parent `{}`: {e}", parent.display()))
            })?;
        }
        if dst_path.is_file() {
            let _ = std::fs::remove_file(dst_path);
        }
        let mut archive = tar::Archive::new(tar_bytes);
        for entry in archive
            .entries()
            .map_err(|e| ClientError::Archive(format!("read tar entries: {e}")))?
        {
            let mut entry =
                entry.map_err(|e| ClientError::Archive(format!("read tar entry: {e}")))?;
            let raw_path = entry
                .path()
                .map_err(|e| ClientError::Archive(format!("read tar entry path: {e}")))?;
            let rel = validate_safe_relative_path(&raw_path)?;
            if rel.as_os_str().is_empty() {
                continue;
            }
            entry.unpack(dst_path).map_err(|e| {
                ClientError::Archive(format!("unpack `{}`: {e}", dst_path.display()))
            })?;
            break;
        }
        return Ok(());
    }

    // Multi-entry / directory archive: strip top-level root component into `dst_path`.
    std::fs::create_dir_all(dst_path)
        .map_err(|e| ClientError::Archive(format!("create dir `{}`: {e}", dst_path.display())))?;
    let mut archive = tar::Archive::new(tar_bytes);
    for entry in archive
        .entries()
        .map_err(|e| ClientError::Archive(format!("read tar entries: {e}")))?
    {
        let mut entry = entry.map_err(|e| ClientError::Archive(format!("read tar entry: {e}")))?;
        let raw_path = entry
            .path()
            .map_err(|e| ClientError::Archive(format!("read tar entry path: {e}")))?;
        let rel = validate_safe_relative_path(&raw_path)?;
        let mut comps = rel.components();
        if comps.next().is_none() {
            continue;
        }
        let stripped = comps.as_path();
        if stripped.as_os_str().is_empty() {
            continue;
        }
        let target = dst_path.join(stripped);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_file_rename_pack_and_unpack_to_file_path() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp")
            .join(format!("archive-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let src = root.join("orig.txt");
        std::fs::write(&src, b"hello-cp\n").unwrap();
        let tar = pack_path_for_copy_sync(&src, Some("renamed.txt")).unwrap();

        let dst_file = root.join("out").join("final.txt");
        unpack_tar_to_path_sync(&tar, &dst_file).unwrap();
        assert!(dst_file.is_file());
        assert_eq!(std::fs::read(&dst_file).unwrap(), b"hello-cp\n");

        let _ = std::fs::remove_dir_all(&root);
    }
}
