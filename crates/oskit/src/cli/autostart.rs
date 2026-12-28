//! Daemon process management (`oskit engine start|stop|restart|status`) and `< 200ms` auto-start.

use std::env;
use std::fs::{self, OpenOptions};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use oskit_client::{Endpoint, OskitClient};
use oskit_vmm::is_vm_process_alive;

use crate::api_types::EngineStatusResponse;
use crate::paths::OskitPaths;

/// Connects to `oskitd`, automatically launching `oskit daemon` in the background if not running.
pub async fn connect_or_autostart(
    paths: &OskitPaths,
    host_override: Option<&str>,
) -> Result<OskitClient> {
    if let Some(explicit) = host_override.filter(|s| !s.trim().is_empty()) {
        let ep = Endpoint::parse(explicit)?;
        return Ok(OskitClient::new(ep));
    }

    let env_host = env::var("OSKIT_HOST")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env::var("DOCKER_HOST").ok().filter(|s| !s.trim().is_empty()));

    if let Some(raw_env) = env_host {
        let ep = Endpoint::parse(&raw_env)?;
        let client = OskitClient::new(ep.clone());
        if client.ping().await.is_ok() {
            return Ok(client);
        }
        // Only auto-start when pointing at our own local socket/pipe, not a remote TCP host.
        if matches!(ep, Endpoint::Tcp { .. }) {
            return Ok(client);
        }
    }

    let client = OskitClient::new(paths.default_endpoint());
    if client.ping().await.is_ok() {
        return Ok(client);
    }

    start_daemon_background(paths, None).await?;
    Ok(OskitClient::new(paths.default_endpoint()))
}

/// Spawns `oskit daemon` detached in the background and waits until `/_ping` responds.
pub async fn start_daemon_background(
    paths: &OskitPaths,
    tcp_addr: Option<SocketAddr>,
) -> Result<u32> {
    paths.ensure_dirs()?;

    let existing_client = OskitClient::new(paths.default_endpoint());
    if existing_client.ping().await.is_ok() {
        let pid = read_daemon_pid(paths).unwrap_or(0);
        return Ok(pid);
    }

    let exe = env::current_exe().context("failed locating current `oskit` executable")?;
    let log_path = paths.daemon_log_file();
    let log_out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("failed opening {}", log_path.display()))?;
    let log_err = log_out.try_clone()?;

    let mut cmd = Command::new(&exe);
    cmd.arg("--home")
        .arg(&paths.root)
        .arg("daemon");
    if let Some(addr) = tcp_addr {
        cmd.arg("--tcp").arg(addr.to_string());
    }
    cmd.env("OSKIT_HOME", &paths.root)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }

    let child = cmd.spawn().context("failed spawning background `oskit daemon`")?;
    let pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let client = OskitClient::new(paths.default_endpoint());
        if client.ping().await.is_ok() {
            return Ok(read_daemon_pid(paths).unwrap_or(pid));
        }
        if Instant::now() >= deadline {
            let tail = fs::read_to_string(&log_path).unwrap_or_default();
            bail!(
                "timed out waiting for `oskitd` (pid {pid}) to become ready on {}. Log:\n{}",
                paths.docker_host_uri(),
                tail
            );
        }
        tokio::time::sleep(Duration::from_millis(8)).await;
    }
}

/// Gracefully stops a running `oskitd` background process.
pub async fn stop_daemon(paths: &OskitPaths) -> Result<bool> {
    let pid_opt = read_daemon_pid(paths);
    let client = OskitClient::new(paths.default_endpoint());
    let reachable = client.ping().await.is_ok();

    let Some(pid) = pid_opt else {
        if !reachable {
            cleanup_stale_files(paths);
            return Ok(false);
        }
        bail!(
            "oskitd is responding at {} but {} is missing",
            paths.docker_host_uri(),
            paths.pid_file().display()
        );
    };

    if !is_vm_process_alive(pid, None) && !reachable {
        cleanup_stale_files(paths);
        return Ok(false);
    }

    terminate_pid(pid, false);

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !is_vm_process_alive(pid, None) && client.ping().await.is_err() {
            cleanup_stale_files(paths);
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    terminate_pid(pid, true);
    tokio::time::sleep(Duration::from_millis(50)).await;
    cleanup_stale_files(paths);
    Ok(true)
}

pub async fn query_engine_status(paths: &OskitPaths) -> EngineStatusResponse {
    let pid = read_daemon_pid(paths).filter(|&p| is_vm_process_alive(p, None));
    let endpoint = paths.docker_host_uri();
    let client = OskitClient::new(paths.default_endpoint());
    let ver = client.version().await.ok();
    let running = ver.is_some() || client.ping().await.is_ok();

    EngineStatusResponse {
        running,
        pid,
        endpoint,
        home_dir: paths.root.display().to_string(),
        api_version: ver.as_ref().map(|v| v.api_version.clone()),
        version: ver.map(|v| v.version),
    }
}

pub fn read_daemon_pid(paths: &OskitPaths) -> Option<u32> {
    fs::read_to_string(paths.pid_file())
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

fn cleanup_stale_files(paths: &OskitPaths) {
    let _ = fs::remove_file(paths.pid_file());
    let _ = fs::remove_file(paths.endpoint_file());
    #[cfg(unix)]
    {
        let _ = fs::remove_file(paths.unix_socket_path());
    }
}

fn terminate_pid(pid: u32, force: bool) {
    #[cfg(unix)]
    {
        let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
        unsafe {
            let _ = libc::kill(pid as libc::pid_t, sig);
        }
    }
    #[cfg(windows)]
    {
        let _ = force;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if !h.is_null() {
                let _ = TerminateProcess(h, 0);
                CloseHandle(h);
            }
        }
    }
}
