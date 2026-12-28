//! Non-intrusive Docker Context registration (`~/.docker/contexts/meta/<sha256("oskit")>/meta.json`).
//!
//! Never modifies or replaces the host's `/var/run/docker.sock`. Preserves all existing
//! `~/.docker/config.json` keys (registry logins, credential helpers, plugins) when `--use`
//! updates `currentContext`.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::paths::{OskitPaths, user_home_dir};

pub const OSKIT_CONTEXT_NAME: &str = "oskit";
pub const OSKIT_CONTEXT_DESCRIPTION: &str =
    "OSKit multi-OS virtualization engine (Docker Engine API v1.48)";

/// Summary returned by [`setup_docker_context`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextSetupReport {
    pub context_name: String,
    pub endpoint_host: String,
    pub meta_file: PathBuf,
    pub config_file: PathBuf,
    pub activated: bool,
}

/// Resolves Docker CLI configuration directory (`$DOCKER_CONFIG` or `~/.docker`).
pub fn docker_config_dir() -> io::Result<PathBuf> {
    if let Some(cfg) = env::var_os("DOCKER_CONFIG").filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(cfg));
    }
    let home = user_home_dir().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "neither DOCKER_CONFIG nor HOME/USERPROFILE is set",
        )
    })?;
    Ok(home.join(".docker"))
}

/// Computes lowercase hex SHA-256 of a Docker context name, matching `docker context` storage.
pub fn context_name_sha256(name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    hex::encode(hasher.finalize())
}

/// Returns `<docker_dir>/contexts/meta/<sha256(name)>`.
pub fn context_meta_dir(docker_dir: &Path, name: &str) -> PathBuf {
    docker_dir
        .join("contexts")
        .join("meta")
        .join(context_name_sha256(name))
}

/// Registers the `oskit` Docker context in `docker_dir` and optionally switches `currentContext`.
pub fn setup_docker_context_in(
    docker_dir: &Path,
    endpoint_host: &str,
    activate: bool,
) -> io::Result<ContextSetupReport> {
    let meta_dir = context_meta_dir(docker_dir, OSKIT_CONTEXT_NAME);
    let meta_file = meta_dir.join("meta.json");
    let meta_json = json!({
        "Name": OSKIT_CONTEXT_NAME,
        "Metadata": {
            "Description": OSKIT_CONTEXT_DESCRIPTION,
        },
        "Endpoints": {
            "docker": {
                "Host": endpoint_host,
                "SkipTLSVerify": false,
            }
        }
    });
    write_json_atomic(&meta_file, &meta_json)?;

    let config_file = docker_dir.join("config.json");
    if activate {
        set_current_context(&config_file, OSKIT_CONTEXT_NAME)?;
    }

    Ok(ContextSetupReport {
        context_name: OSKIT_CONTEXT_NAME.to_string(),
        endpoint_host: endpoint_host.to_string(),
        meta_file,
        config_file,
        activated: activate,
    })
}

/// Registers the `oskit` Docker context for `paths` using `$DOCKER_CONFIG` or `~/.docker`.
pub fn setup_docker_context(paths: &OskitPaths, activate: bool) -> io::Result<ContextSetupReport> {
    let docker_dir = docker_config_dir()?;
    let host_uri = paths.docker_host_uri();
    setup_docker_context_in(&docker_dir, &host_uri, activate)
}

/// Updates `currentContext` inside `config.json` without disturbing any other fields.
pub fn set_current_context(config_path: &Path, context_name: &str) -> io::Result<()> {
    let mut cfg = read_json_or_empty(config_path)?;
    let obj = cfg.as_object_mut().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: expected JSON object", config_path.display()),
        )
    })?;
    if context_name == "default" {
        obj.remove("currentContext");
    } else {
        obj.insert(
            "currentContext".to_string(),
            Value::String(context_name.to_string()),
        );
    }
    write_json_atomic(config_path, &cfg)
}

/// Reads the active `currentContext` from `config.json`, if configured.
pub fn current_context(docker_dir: &Path) -> Option<String> {
    let cfg = read_json_or_empty(&docker_dir.join("config.json")).ok()?;
    cfg.get("currentContext")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)
}

fn read_json_or_empty(path: &Path) -> io::Result<Value> {
    match fs::read(path) {
        Ok(bytes) => {
            let trimmed = strip_utf8_bom(&bytes);
            if trimmed.iter().all(|b| b.is_ascii_whitespace()) {
                return Ok(json!({}));
            }
            serde_json::from_slice(trimmed).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: {e}", path.display()),
                )
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(json!({})),
        Err(e) => Err(e),
    }
}

fn write_json_atomic(path: &Path, value: &Value) -> io::Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("meta.json");
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{filename}.oskit-tmp-{}-{seq}",
        std::process::id()
    ));
    let mut payload = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    payload.push(b'\n');
    let res = fs::write(&tmp, payload).and_then(|()| fs::rename(&tmp, path));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_context_writes_docker_meta_and_preserves_existing_config() {
        let ws_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let test_dir = ws_root
            .join(".tmp/test-oskit/dockerctx")
            .join(format!("{}", std::process::id()));
        let _ = fs::remove_dir_all(&test_dir);
        fs::create_dir_all(&test_dir).unwrap();

        let existing_cfg = json!({
            "auths": {
                "ghcr.io": { "auth": "dXNlcjpwYXNz" }
            },
            "currentContext": "desktop-linux"
        });
        write_json_atomic(&test_dir.join("config.json"), &existing_cfg).unwrap();

        // Without --use: currentContext remains untouched.
        let rep = setup_docker_context_in(&test_dir, "unix:///home/test/.oskit/run/docker.sock", false)
            .unwrap();
        assert!(!rep.activated);
        assert!(rep.meta_file.is_file());
        assert_eq!(current_context(&test_dir).as_deref(), Some("desktop-linux"));

        let meta_val: Value = serde_json::from_slice(&fs::read(&rep.meta_file).unwrap()).unwrap();
        assert_eq!(meta_val["Name"], "oskit");
        assert_eq!(
            meta_val["Endpoints"]["docker"]["Host"],
            "unix:///home/test/.oskit/run/docker.sock"
        );

        // With --use: currentContext switches to "oskit" and auths stay intact.
        let rep2 = setup_docker_context_in(&test_dir, "unix:///home/test/.oskit/run/docker.sock", true)
            .unwrap();
        assert!(rep2.activated);
        assert_eq!(current_context(&test_dir).as_deref(), Some("oskit"));
        let updated_cfg: Value =
            serde_json::from_slice(&fs::read(test_dir.join("config.json")).unwrap()).unwrap();
        assert_eq!(updated_cfg["auths"]["ghcr.io"]["auth"], "dXNlcjpwYXNz");

        let _ = fs::remove_dir_all(&test_dir);
    }
}
