//! Filesystem layout, endpoint discovery, and timestamp helpers for `oskit` and `oskitd`.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use oskit_client::Endpoint;

/// Canonical directory layout rooted at `~/.oskit` (or `OSKIT_HOME`).
#[derive(Debug, Clone)]
pub struct OskitPaths {
    pub root: PathBuf,
}

impl OskitPaths {
    /// Resolves OSKit state root from `OSKIT_HOME`, falling back to `$HOME/.oskit`
    /// (or `%USERPROFILE%\.oskit` on Windows).
    pub fn resolve() -> Self {
        if let Some(explicit) = env::var_os("OSKIT_HOME").filter(|s| !s.is_empty()) {
            return Self::from_root(PathBuf::from(explicit));
        }
        let user_home = user_home_dir().unwrap_or_else(|| PathBuf::from("."));
        Self::from_root(user_home.join(".oskit"))
    }

    /// Resolves paths using an optional CLI `--home` override, then `Self::resolve()`.
    pub fn resolve_with_override(home_override: Option<&Path>) -> Self {
        match home_override {
            Some(dir) => Self::from_root(dir.to_path_buf()),
            None => Self::resolve(),
        }
    }

    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn ensure_dirs(&self) -> io::Result<()> {
        for dir in [
            self.root.clone(),
            self.run_dir(),
            self.containers_dir(),
            self.images_dir(),
            self.volumes_dir(),
            self.vmm_dir(),
            self.builds_dir(),
            self.forks_dir(),
            self.standby_dir(),
        ] {
            fs::create_dir_all(dir)?;
        }
        Ok(())
    }

    pub fn run_dir(&self) -> PathBuf {
        self.root.join("run")
    }

    pub fn unix_socket_path(&self) -> PathBuf {
        self.run_dir().join("docker.sock")
    }

    pub fn pid_file(&self) -> PathBuf {
        self.run_dir().join("oskitd.pid")
    }

    pub fn endpoint_file(&self) -> PathBuf {
        self.run_dir().join("oskitd.endpoint")
    }

    pub fn daemon_log_file(&self) -> PathBuf {
        self.run_dir().join("oskitd.log")
    }

    pub fn state_db_path(&self) -> PathBuf {
        self.root.join("state.db")
    }

    pub fn containers_dir(&self) -> PathBuf {
        self.root.join("containers")
    }

    pub fn container_dir(&self, container_id: &str) -> PathBuf {
        self.containers_dir().join(container_id)
    }

    pub fn container_console_log(&self, container_id: &str) -> PathBuf {
        self.container_dir(container_id).join("console.log")
    }

    pub fn container_mux_log(&self, container_id: &str) -> PathBuf {
        self.container_dir(container_id).join("console.mux")
    }

    pub fn images_dir(&self) -> PathBuf {
        self.root.join("images")
    }

    pub fn volumes_dir(&self) -> PathBuf {
        self.root.join("volumes")
    }

    pub fn vmm_dir(&self) -> PathBuf {
        self.root.join("vmm")
    }

    pub fn builds_dir(&self) -> PathBuf {
        self.root.join("builds")
    }

    pub fn forks_dir(&self) -> PathBuf {
        self.root.join("forks")
    }

    pub fn standby_dir(&self) -> PathBuf {
        self.root.join("standby")
    }

    /// Returns the default client [`Endpoint`] for this `OskitPaths` root.
    pub fn default_endpoint(&self) -> Endpoint {
        if let Ok(raw) = fs::read_to_string(self.endpoint_file()) {
            let trimmed = raw.trim();
            if !trimmed.is_empty()
                && let Ok(ep) = Endpoint::parse(trimmed)
            {
                return ep;
            }
        }
        #[cfg(windows)]
        {
            Endpoint::NamedPipe(r"\\.\pipe\oskit".to_string())
        }
        #[cfg(not(windows))]
        {
            Endpoint::Unix(self.unix_socket_path())
        }
    }

    /// Formats the Docker `DOCKER_HOST` / context URI corresponding to `default_endpoint`.
    pub fn docker_host_uri(&self) -> String {
        match self.default_endpoint() {
            Endpoint::Unix(p) => format!("unix://{}", p.display()),
            Endpoint::NamedPipe(pipe) => {
                let clean = pipe.replace('\\', "/");
                let stripped = clean.trim_start_matches('/');
                format!("npipe:////{stripped}")
            }
            Endpoint::Tcp { host, port, .. } => format!("tcp://{host}:{port}"),
        }
    }

    /// Resolves the target [`Endpoint`] honoring `OSKIT_HOST`, `DOCKER_HOST`, or `self.default_endpoint()`.
    pub fn client_endpoint(&self) -> anyhow::Result<Endpoint> {
        if let Ok(raw) = env::var("OSKIT_HOST") {
            let t = raw.trim();
            if !t.is_empty() {
                return Ok(Endpoint::parse(t)?);
            }
        }
        if let Ok(raw) = env::var("DOCKER_HOST") {
            let t = raw.trim();
            if !t.is_empty() {
                return Ok(Endpoint::parse(t)?);
            }
        }
        Ok(self.default_endpoint())
    }
}

pub fn user_home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .or_else(|| env::var_os("USERPROFILE").filter(|s| !s.is_empty()))
        .map(PathBuf::from)
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_unix_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// Formats a UTC `SystemTime` (or current time) as RFC3339 (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`).
pub fn now_rfc3339() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_unix_rfc3339(dur.as_secs() as i64, dur.subsec_nanos())
}

pub fn format_unix_rfc3339(secs: i64, nanos: u32) -> String {
    let total_days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400) as u32;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    let (year, month, day) = civil_from_days(total_days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{nanos:09}Z")
}

/// Howard Hinnant's civil date algorithm from days since 1970-01-01.
fn civil_from_days(z_in: i64) -> (i64, u32, u32) {
    let z = z_in + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}
