//! `oskitd` daemon server binding Unix Domain Socket, optional TCP listener, and Windows Named Pipe.

pub mod builder;
pub mod engine;
pub mod engine_resources;
pub mod filters;
pub mod fork_standby;
pub mod http;
pub mod logs;
pub mod statedb;

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::daemon::engine::OskitEngine;
use crate::daemon::engine_resources::EngineHttpHandler;
use crate::daemon::http::{BoxIo, serve_connection};
use crate::paths::OskitPaths;

/// Configuration for starting an `oskitd` daemon instance.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub paths: OskitPaths,
    pub unix_socket: Option<PathBuf>,
    pub tcp_addr: Option<SocketAddr>,
    #[cfg(windows)]
    pub named_pipe: Option<String>,
    pub max_concurrent_boots: Option<usize>,
}

impl DaemonConfig {
    pub fn from_paths(paths: OskitPaths, tcp_addr: Option<SocketAddr>) -> Self {
        #[cfg(unix)]
        let unix_socket = Some(paths.unix_socket_path());
        #[cfg(not(unix))]
        let unix_socket = None;

        #[cfg(windows)]
        let named_pipe = Some(r"\\.\pipe\oskit".to_string());

        Self {
            paths,
            unix_socket,
            tcp_addr,
            #[cfg(windows)]
            named_pipe,
            max_concurrent_boots: None,
        }
    }

    pub fn with_max_concurrent_boots(mut self, max_concurrent_boots: Option<usize>) -> Self {
        self.max_concurrent_boots = max_concurrent_boots;
        self
    }
}

/// Running `oskitd` daemon handle with graceful shutdown control.
pub struct RunningDaemon {
    pub engine: Arc<OskitEngine>,
    pub endpoint_uri: String,
    pub tcp_local_addr: Option<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    conn_tasks: Arc<tokio::sync::Mutex<tokio::task::JoinSet<()>>>,
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn track_conn_task(
    conn_tasks: &Arc<tokio::sync::Mutex<tokio::task::JoinSet<()>>>,
    io: BoxIo,
    handler: Arc<EngineHttpHandler>,
    mut rx: watch::Receiver<bool>,
) {
    let mut set = conn_tasks.lock().await;
    // Reap already-finished connection handles so long-running daemons never accumulate tasks.
    while set.try_join_next().is_some() {}
    set.spawn(async move {
        tokio::select! {
            _ = serve_connection(io, handler) => {}
            _ = wait_for_shutdown(&mut rx) => {}
        }
    });
}

impl RunningDaemon {
    /// Starts `oskitd` listeners asynchronously and writes `oskitd.pid` + `oskitd.endpoint`.
    pub async fn start(config: DaemonConfig) -> Result<Self> {
        config.paths.ensure_dirs()?;
        let engine = OskitEngine::new_with_max_concurrent_boots(
            config.paths.clone(),
            config.max_concurrent_boots,
        )?;
        let http_handler = Arc::new(EngineHttpHandler(Arc::clone(&engine)));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();
        let conn_tasks = Arc::new(tokio::sync::Mutex::new(tokio::task::JoinSet::new()));
        let mut primary_endpoint: Option<String> = None;
        let mut tcp_local_addr: Option<SocketAddr> = None;

        #[cfg(unix)]
        if let Some(ref sock_path) = config.unix_socket {
            if let Some(parent) = sock_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if sock_path.exists() {
                let _ = fs::remove_file(sock_path);
            }
            let listener = UnixListener::bind(sock_path)
                .with_context(|| format!("failed binding Unix socket {}", sock_path.display()))?;
            primary_endpoint = Some(format!("unix://{}", sock_path.display()));
            info!(socket = %sock_path.display(), "oskitd listening on Unix socket");

            let eng = Arc::clone(&http_handler);
            let mut rx = shutdown_rx.clone();
            let sp = sock_path.clone();
            let ct = Arc::clone(&conn_tasks);
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                        res = listener.accept() => {
                            match res {
                                Ok((stream, _)) => {
                                    let handler = Arc::clone(&eng);
                                    let io: BoxIo = Box::new(stream);
                                    track_conn_task(&ct, io, handler, rx.clone()).await;
                                }
                                Err(e) => {
                                    warn!(error = %e, "Unix socket accept error");
                                    break;
                                }
                            }
                        }
                    }
                }
                let _ = fs::remove_file(&sp);
            }));
        }

        #[cfg(windows)]
        if let Some(ref pipe_name) = config.named_pipe {
            use tokio::net::windows::named_pipe::ServerOptions;
            let mut first = true;
            let pipe_str = pipe_name.clone();
            let clean = pipe_str.replace('\\', "/");
            let stripped = clean.trim_start_matches('/');
            primary_endpoint = Some(format!("npipe:////{stripped}"));

            let eng = Arc::clone(&http_handler);
            let mut rx = shutdown_rx.clone();
            let ct = Arc::clone(&conn_tasks);
            tasks.push(tokio::spawn(async move {
                loop {
                    let server = match ServerOptions::new()
                        .first_pipe_instance(first)
                        .create(&pipe_str)
                    {
                        Ok(s) => s,
                        Err(e) => {
                            warn!(error = %e, pipe = %pipe_str, "failed creating named pipe");
                            break;
                        }
                    };
                    first = false;
                    tokio::select! {
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                        res = server.connect() => {
                            match res {
                                Ok(()) => {
                                    let handler = Arc::clone(&eng);
                                    let io: BoxIo = Box::new(server);
                                    track_conn_task(&ct, io, handler, rx.clone()).await;
                                }
                                Err(e) => {
                                    warn!(error = %e, "named pipe connect error");
                                    break;
                                }
                            }
                        }
                    }
                }
            }));
        }

        if let Some(addr) = config.tcp_addr {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("failed binding TCP {addr}"))?;
            let local = listener.local_addr()?;
            tcp_local_addr = Some(local);
            let tcp_uri = format!("tcp://{}:{}", local.ip(), local.port());
            if primary_endpoint.is_none() {
                primary_endpoint = Some(tcp_uri.clone());
            }
            info!(addr = %local, "oskitd listening on TCP");

            let eng = Arc::clone(&http_handler);
            let mut rx = shutdown_rx.clone();
            let ct = Arc::clone(&conn_tasks);
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                        res = listener.accept() => {
                            match res {
                                Ok((stream, _)) => {
                                    let _ = stream.set_nodelay(true);
                                    let handler = Arc::clone(&eng);
                                    let io: BoxIo = Box::new(stream);
                                    track_conn_task(&ct, io, handler, rx.clone()).await;
                                }
                                Err(e) => {
                                    warn!(error = %e, "TCP accept error");
                                    break;
                                }
                            }
                        }
                    }
                }
            }));
        }

        let endpoint_uri = primary_endpoint
            .unwrap_or_else(|| config.paths.docker_host_uri());

        fs::write(config.paths.pid_file(), format!("{}\n", std::process::id()))?;
        fs::write(config.paths.endpoint_file(), format!("{endpoint_uri}\n"))?;

        Ok(Self {
            engine,
            endpoint_uri,
            tcp_local_addr,
            shutdown_tx,
            tasks,
            conn_tasks,
        })
    }

    pub fn shutdown_handle(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    /// Gracefully stops listeners, drains in-flight connections, shuts down running VMs
    /// and virtual networks, and cleans PID files.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
        {
            let mut set = self.conn_tasks.lock().await;
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while set.join_next().await.is_some() {}
            })
            .await;
            set.abort_all();
            while set.join_next().await.is_some() {}
        }
        self.engine.shutdown_all().await;
        let _ = fs::remove_file(self.engine.paths.pid_file());
        let _ = fs::remove_file(self.engine.paths.endpoint_file());
    }
}
