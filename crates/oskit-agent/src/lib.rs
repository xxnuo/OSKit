pub mod batch_release;
#[cfg(target_os = "linux")]
pub mod fuse_linux;
#[cfg(unix)]
pub mod nfsv3_unix;
pub mod bind_windows;
pub mod platform;
pub mod server;
pub mod transport;

use std::env;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use oskit_proto::DEFAULT_VSOCK_PORT;

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub vsock_port: Option<u32>,
    pub virtio_path: Option<String>,
    pub unix_socket: Option<String>,
    pub tcp_addr: Option<String>,
    pub once: bool,
    pub service: bool,
}

pub fn parse_args() -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vsock-port" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--vsock-port requires a value".to_string())?;
                cfg.vsock_port = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --vsock-port '{raw}': {e}"))?,
                );
            }
            "--virtio-path" => {
                cfg.virtio_path = Some(
                    args.next()
                        .ok_or_else(|| "--virtio-path requires a path".to_string())?,
                );
            }
            "--unix-socket" => {
                cfg.unix_socket = Some(
                    args.next()
                        .ok_or_else(|| "--unix-socket requires a path".to_string())?,
                );
            }
            "--tcp" => {
                cfg.tcp_addr = Some(
                    args.next()
                        .ok_or_else(|| "--tcp requires host:port".to_string())?,
                );
            }
            "--once" => cfg.once = true,
            "--service" => cfg.service = true,
            "--version" | "-V" => {
                println!("oskit-agent {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--help" | "-h" => {
                println!(
                    "oskit-agent {}\n\
                     Options:\n  \
                     --vsock-port <port>    Connect to AF_VSOCK CID 2 (default {DEFAULT_VSOCK_PORT} or cmdline oskit.port=)\n  \
                     --virtio-path <path>   Override VirtIO-Serial device path\n  \
                     --unix-socket <path>   Connect to a Unix domain socket (test/host mode)\n  \
                     --tcp <addr>           Connect to a TCP address (test/host mode)\n  \
                     --once                 Handle a single connection and exit\n  \
                     --service              Run as Windows native service",
                    env!("CARGO_PKG_VERSION")
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(cfg)
}

pub fn run_agent_loop(cfg: &Config, stop: &Arc<AtomicBool>) -> Result<(), String> {
    let state = Arc::new(server::AgentState::new());
    #[cfg(target_os = "linux")]
    if std::process::id() == 1 {
        platform::init_pid1();
        platform::start_pid1_reaper(Arc::clone(stop));
    }

    let mut backoff_ms = 2u64;
    while !stop.load(Ordering::Relaxed) {
        match transport::connect_with_stop(cfg, stop) {
            Ok(conn) => {
                backoff_ms = 2;
                let res = server::serve_connection(conn, Arc::clone(&state), stop);
                if let Err(err) = res {
                    eprintln!("oskit-agent: connection closed: {err}");
                }
                if cfg.once {
                    return Ok(());
                }
            }
            Err(err) => {
                if cfg.once {
                    return Err(format!("failed to connect: {err}"));
                }
                eprintln!("oskit-agent: connect failed ({err}), retrying in {backoff_ms}ms");
                let mut waited = 0u64;
                while waited < backoff_ms && !stop.load(Ordering::Relaxed) {
                    let step = (backoff_ms - waited).min(15);
                    thread::sleep(Duration::from_millis(step));
                    waited += step;
                }
                backoff_ms = (backoff_ms * 2).min(250);
            }
        }
    }
    Ok(())
}
