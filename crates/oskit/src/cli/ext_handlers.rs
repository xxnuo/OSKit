//! Volume, Network, System, Compose, Daemon, and OSKit VM extension CLI subcommands.

use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use oskit_client::{
    ContainerForkRequest, EventFilters, Ipam, IpamConfig, ManifestCreateRequest,
    ManifestPushRequest, NetworkCreateRequest, StandbyPoolSpec, Transport, VolumeCreateRequest,
    WarmupRequest,
};
use oskit_image::{
    AndroidBootstrapOpts, ImageDb, ImageError, LinuxBootstrapMode, LinuxBootstrapOpts,
    MacRecoveryClient, MacosAmd64BootstrapOpts, MacosArm64BootstrapOpts, OpenHarmonyBootstrapOpts,
    WindowsBootstrapOpts, bootstrap_android_image, bootstrap_openharmony_image, copy_sparse_raw,
    discover_cached_opencore_x64_dir, download_virtio_win_iso, ensure_opencore_x64_tree,
    extract_and_patch_headless_recovery_dmg, normalize_arch, prepare_linux_bootstrap,
    prepare_macos_amd64_bootstrap, prepare_macos_arm64_bootstrap, prepare_windows_bootstrap,
    verify_apple_chunklist,
};
use oskit_store::{
    AioBackend, DEFAULT_QUEUE_SIZE, DiskAttachment, DiskCacheConfig, DiskCachePolicy, DiskFormat,
    ROOT_DISK_SERIAL, ROOT_IOTHREAD_ID, VOLUME_IOTHREAD_ID, convert_qcow2_to_raw,
    parse_size_bytes, resolve_num_queues,
};
use oskit_vmm::{
    AccelPlan, AgentSerialEndpoint, AppleVzInstallConfig, AppleVzMacDriver, Arch, BootConfig,
    GuestPlatform, HostPlatform, MemoryBackendMode, QemuCommandBuilder, QemuRuntimePaths,
    SerialConsole, StorageLayout, VncConfig, escape_qemu_path,
};

use crate::api_types::{
    ContainerPruneResponse, ImagePruneResponse, LocalImageImportRequest, LocalImageImportResponse,
    MobileBootstrapRequest, NetworkPruneResponse,
};
use crate::cli::autostart::{
    connect_or_autostart, query_engine_status, start_daemon_background, stop_daemon,
};
use crate::cli::handlers::{
    cmd_images, cmd_load, cmd_save, format_human_bytes, is_json_format, parse_cli_filters,
    short_digest,
};
use crate::cli::{
    AndroidBootstrapArgs, BootstrapTarget, EngineCommand, ForkArgs, ImageCommand,
    LegacyBootstrapArgs, ManifestCommand, NetworkCommand, OpenHarmonyBootstrapArgs,
    ProviderCommand, RegistryCommand, RegistryInsecureCommand, RegistryMirrorCommand,
    SnapshotCommand, StandbyCommand, StorageCommand, SystemCommand, VolumeCommand,
};
use crate::daemon::{DaemonConfig, RunningDaemon};
use crate::dockerctx::setup_docker_context;
use crate::paths::OskitPaths;

// ---------------------------------------------------------------------------
// Volume & Network Commands
// ---------------------------------------------------------------------------

pub async fn cmd_volume(
    paths: &OskitPaths,
    host_override: Option<&str>,
    sub: VolumeCommand,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    match sub {
        VolumeCommand::Create {
            driver,
            opts,
            labels,
            name,
        } => {
            let mut req = VolumeCreateRequest {
                name,
                driver: Some(driver.unwrap_or_else(|| "oskit".to_string())),
                driver_opts: None,
                labels: None,
            };
            for kv in opts {
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("invalid -o/--opt `{kv}` (expected k=v)"))?;
                req = req.with_opt(k, v);
            }
            for kv in labels {
                let (k, v) = kv.split_once('=').unwrap_or((kv.as_str(), ""));
                req = req.with_label(k, v);
            }
            let vol = client.create_volume(&req).await?;
            println!("{}", vol.name);
        }
        VolumeCommand::Ls { quiet, format } => {
            let resp = client.list_volumes().await?;
            if quiet {
                for v in resp.volumes {
                    println!("{}", v.name);
                }
            } else if is_json_format(format.as_deref()) {
                println!("{}", serde_json::to_string_pretty(&resp.volumes)?);
            } else {
                println!("{:<14} VOLUME NAME", "DRIVER");
                for v in resp.volumes {
                    println!("{:<14} {}", v.driver, v.name);
                }
            }
        }
        VolumeCommand::Inspect { names } => {
            let mut out = Vec::with_capacity(names.len());
            for n in &names {
                out.push(client.inspect_volume(n).await?);
            }
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        VolumeCommand::Rm { force, names } => {
            for n in &names {
                client.remove_volume(n, force).await?;
                println!("{n}");
            }
        }
        VolumeCommand::Prune { force: _ } => {
            let rep = client.prune_volumes().await?;
            for v in &rep.volumes_deleted {
                println!("{v}");
            }
            println!(
                "Total reclaimed space: {}",
                format_human_bytes(rep.space_reclaimed.max(0) as u64)
            );
        }
        VolumeCommand::Reclaim { name, json } => {
            let rep = client.storage_reclaim(Some(&name)).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                for line in &rep.details {
                    println!("{line}");
                }
                println!(
                    "Reclaimed physical space: {}",
                    format_human_bytes(rep.reclaimed_bytes)
                );
            }
        }
    }
    Ok(0)
}

pub async fn cmd_network(
    paths: &OskitPaths,
    host_override: Option<&str>,
    sub: NetworkCommand,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    match sub {
        NetworkCommand::Create {
            driver,
            subnet,
            gateway,
            internal,
            labels,
            name,
        } => {
            let mut label_map = HashMap::new();
            for kv in labels {
                let (k, v) = kv.split_once('=').unwrap_or((kv.as_str(), ""));
                label_map.insert(k.to_string(), v.to_string());
            }
            let ipam = if subnet.is_some() || gateway.is_some() {
                Some(Ipam {
                    driver: Some("default".to_string()),
                    config: Some(vec![IpamConfig {
                        subnet,
                        ip_range: None,
                        gateway,
                        auxiliary_addresses: None,
                    }]),
                    options: None,
                })
            } else {
                None
            };
            let resp = client
                .create_network(&NetworkCreateRequest {
                    name,
                    driver: Some(driver.unwrap_or_else(|| "bridge".to_string())),
                    internal: Some(internal),
                    ipam,
                    labels: (!label_map.is_empty()).then_some(label_map),
                    ..Default::default()
                })
                .await?;
            println!("{}", resp.id);
        }
        NetworkCommand::Ls { quiet, format } => {
            let list = client.list_networks().await?;
            if quiet {
                for n in list {
                    println!("{}", n.id);
                }
            } else if is_json_format(format.as_deref()) {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                println!("{:<16} {:<24} {:<12} SCOPE", "NETWORK ID", "NAME", "DRIVER");
                for n in list {
                    println!(
                        "{:<16} {:<24} {:<12} {}",
                        &n.id[..n.id.len().min(12)],
                        n.name,
                        n.driver.unwrap_or_else(|| "bridge".to_string()),
                        n.scope.unwrap_or_else(|| "local".to_string()),
                    );
                }
            }
        }
        NetworkCommand::Inspect { names } => {
            let mut out = Vec::with_capacity(names.len());
            for n in &names {
                out.push(client.inspect_network(n).await?);
            }
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        NetworkCommand::Connect {
            aliases,
            network,
            container,
        } => {
            let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
            client
                .connect_network(
                    &network,
                    &container,
                    (!alias_refs.is_empty()).then_some(&alias_refs),
                )
                .await?;
        }
        NetworkCommand::Disconnect {
            force,
            network,
            container,
        } => {
            client
                .disconnect_network(&network, &container, force)
                .await?;
        }
        NetworkCommand::Rm { names } => {
            for n in &names {
                client.remove_network(n).await?;
                println!("{n}");
            }
        }
        NetworkCommand::Prune { force: _ } => {
            let transport = Transport::new(client.endpoint().clone(), client.api_version());
            let resp = transport
                .request("POST", &transport.versioned_path("/networks/prune"), &[], None)
                .await?;
            if !resp.is_success() {
                return Err(resp.into_api_error().await.into());
            }
            let parsed: NetworkPruneResponse =
                serde_json::from_slice(&resp.read_all_bytes().await?)?;
            for n in parsed.networks_deleted {
                println!("{n}");
            }
        }
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// Info, Version, Events, System, Compose
// ---------------------------------------------------------------------------

pub async fn cmd_info(
    paths: &OskitPaths,
    host_override: Option<&str>,
    format: Option<&str>,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let info = client.info().await?;
    if is_json_format(format) {
        println!("{}", serde_json::to_string_pretty(&info)?);
        return Ok(0);
    }
    println!("Client: OSKit CLI v{}", env!("CARGO_PKG_VERSION"));
    println!("Server:");
    println!(" Containers: {}", info.containers);
    println!("  Running: {}", info.containers_running);
    println!("  Paused: {}", info.containers_paused);
    println!("  Stopped: {}", info.containers_stopped);
    println!(" Images: {}", info.images);
    println!(" Server Version: {}", info.server_version.unwrap_or_default());
    println!(" Storage Driver: {}", info.driver.unwrap_or_default());
    println!(" Default Runtime: {}", info.default_runtime.unwrap_or_default());
    println!(" Operating System: {}", info.operating_system.unwrap_or_default());
    println!(" OSType: {}", info.os_type.unwrap_or_default());
    println!(" Architecture: {}", info.architecture.unwrap_or_default());
    println!(" CPUs: {}", info.ncpu.unwrap_or(0));
    println!(
        " Total Memory: {}",
        format_human_bytes(info.mem_total.unwrap_or(0).max(0) as u64)
    );
    println!(" OSKit Root Dir: {}", info.docker_root_dir.unwrap_or_default());
    Ok(0)
}

pub async fn cmd_version(
    paths: &OskitPaths,
    host_override: Option<&str>,
    format: Option<&str>,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let ver = client.version().await?;
    if is_json_format(format) {
        println!("{}", serde_json::to_string_pretty(&ver)?);
        return Ok(0);
    }
    println!("Client: OSKit Engine CLI");
    println!(" Version:       {}", env!("CARGO_PKG_VERSION"));
    println!(" API version:   {}", client.api_version().trim_start_matches('v'));
    println!();
    println!("Server: {}", ver.platform.map(|p| p.name).unwrap_or_else(|| "OSKit".to_string()));
    println!(" Version:       {}", ver.version);
    println!(
        " API version:   {} (minimum version {})",
        ver.api_version,
        ver.min_api_version.unwrap_or_else(|| "1.24".to_string())
    );
    println!(" OS/Arch:       {}/{}", ver.os.unwrap_or_default(), ver.arch.unwrap_or_default());
    Ok(0)
}

pub async fn cmd_events(
    paths: &OskitPaths,
    host_override: Option<&str>,
    raw_filters: &[String],
    format: Option<&str>,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let parsed_map = parse_cli_filters(raw_filters)?;
    let filters = EventFilters(parsed_map);
    let mut stream = client
        .events((!filters.is_empty()).then_some(&filters))
        .await?;
    let json_out = is_json_format(format);

    while let Some(item) = stream.next().await {
        let ev = item?;
        if json_out {
            println!("{}", serde_json::to_string(&ev)?);
        } else {
            let actor_id = ev.actor.as_ref().map(|a| a.id.as_str()).unwrap_or("");
            println!("{} {} {} {}", ev.time, ev.r#type, ev.action, actor_id);
        }
    }
    Ok(0)
}

pub async fn cmd_system(
    paths: &OskitPaths,
    host_override: Option<&str>,
    sub: SystemCommand,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    match sub {
        SystemCommand::Df { format } => {
            let df = client.df().await?;
            if is_json_format(format.as_deref()) {
                println!("{}", serde_json::to_string_pretty(&df)?);
                return Ok(0);
            }
            println!("{:<18} {:<10} SIZE", "TYPE", "TOTAL");
            println!(
                "{:<18} {:<10} {}",
                "Images",
                df.images.len(),
                format_human_bytes(df.layers_size.max(0) as u64)
            );
            println!("{:<18} {:<10} -", "Containers", df.containers.len());
            let vol_bytes: u64 = df
                .volumes
                .iter()
                .filter_map(|v| v.usage_data.as_ref().map(|u| u.size.max(0) as u64))
                .sum();
            println!(
                "{:<18} {:<10} {}",
                "Local Volumes",
                df.volumes.len(),
                format_human_bytes(vol_bytes)
            );
        }
        SystemCommand::Prune {
            all: _,
            force: _,
            volumes,
        } => {
            let transport = Transport::new(client.endpoint().clone(), client.api_version());
            let mut total_reclaimed: i64 = 0;

            let c_resp = transport
                .request("POST", &transport.versioned_path("/containers/prune"), &[], None)
                .await?;
            if c_resp.is_success()
                && let Ok(cp) =
                    serde_json::from_slice::<ContainerPruneResponse>(&c_resp.read_all_bytes().await?)
            {
                total_reclaimed += cp.space_reclaimed;
            }

            let n_resp = transport
                .request("POST", &transport.versioned_path("/networks/prune"), &[], None)
                .await?;
            if n_resp.is_success() {
                let _ = n_resp.read_all_bytes().await;
            }

            if volumes && let Ok(vp) = client.prune_volumes().await {
                total_reclaimed += vp.space_reclaimed;
            }

            let i_resp = transport
                .request("POST", &transport.versioned_path("/images/prune"), &[], None)
                .await?;
            if i_resp.is_success()
                && let Ok(ip) =
                    serde_json::from_slice::<ImagePruneResponse>(&i_resp.read_all_bytes().await?)
            {
                total_reclaimed += ip.space_reclaimed;
            }

            if let Ok(sp) = client.prune_snapshots().await {
                total_reclaimed += sp.space_reclaimed_bytes as i64;
            }

            println!(
                "Total reclaimed space: {}",
                format_human_bytes(total_reclaimed.max(0) as u64)
            );
        }
    }
    Ok(0)
}

pub async fn cmd_compose(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: &[String],
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let docker_host = match client.endpoint() {
        oskit_client::Endpoint::Unix(p) => format!("unix://{}", p.display()),
        oskit_client::Endpoint::NamedPipe(pipe) => {
            let clean = pipe.replace('\\', "/");
            format!("npipe:////{}", clean.trim_start_matches('/'))
        }
        oskit_client::Endpoint::Tcp { host, port, .. } => format!("tcp://{host}:{port}"),
    };

    let status = Command::new("docker")
        .arg("compose")
        .args(args)
        .env("DOCKER_HOST", docker_host)
        .env_remove("DOCKER_CONTEXT")
        .status()
        .context("failed invoking `docker compose` (ensure `docker` CLI with compose plugin is installed)")?;

    Ok(status.code().unwrap_or(1))
}

// ---------------------------------------------------------------------------
// OSKit Exclusive Extension Commands
// ---------------------------------------------------------------------------

pub fn cmd_setup(paths: &OskitPaths, use_context: bool) -> Result<i32> {
    let report = setup_docker_context(paths, use_context)?;
    println!(
        "Registered Docker context `{}` -> {}",
        report.context_name, report.endpoint_host
    );
    println!("Metadata written to: {}", report.meta_file.display());
    if report.activated {
        println!(
            "Active Docker context switched to `{}` in {}",
            report.context_name,
            report.config_file.display()
        );
    } else {
        println!("Host default `/var/run/docker.sock` left untouched.");
        println!("Run `docker --context oskit info` or `oskit setup --use` to make it default.");
    }
    Ok(0)
}

pub async fn cmd_engine(paths: &OskitPaths, sub: EngineCommand) -> Result<i32> {
    match sub {
        EngineCommand::Start { tcp } => {
            let pid = start_daemon_background(paths, tcp).await?;
            println!("oskitd running (pid={pid}, endpoint={})", paths.docker_host_uri());
        }
        EngineCommand::Stop => {
            let stopped = stop_daemon(paths).await?;
            if stopped {
                println!("oskitd stopped");
            } else {
                println!("oskitd is not running");
            }
        }
        EngineCommand::Restart { tcp } => {
            let _ = stop_daemon(paths).await?;
            let pid = start_daemon_background(paths, tcp).await?;
            println!(
                "oskitd restarted (pid={pid}, endpoint={})",
                paths.docker_host_uri()
            );
        }
        EngineCommand::Status { json } => {
            let st = query_engine_status(paths).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else if st.running {
                println!(
                    "oskitd is running (pid={}, endpoint={}, api={})",
                    st.pid.map(|p| p.to_string()).unwrap_or_else(|| "?".to_string()),
                    st.endpoint,
                    st.api_version.unwrap_or_else(|| "1.48".to_string())
                );
            } else {
                println!("oskitd is stopped (endpoint={})", st.endpoint);
            }
        }
        EngineCommand::InstallService {
            tcp,
            dry_run,
            output_dir,
        } => {
            let rep = crate::cli::service::install_service(
                paths,
                tcp,
                dry_run,
                output_dir.as_deref(),
            )?;
            println!(
                "Service platform: {} | file: {}",
                rep.platform,
                rep.unit_path.display()
            );
            for cmd in &rep.commands {
                println!("  cmd: {cmd}");
            }
            if let Some(note) = &rep.note {
                println!("  note: {note}");
            } else if rep.registered {
                println!("oskitd background service installed and enabled.");
            }
        }
        EngineCommand::UninstallService {
            dry_run,
            output_dir,
        } => {
            let rep = crate::cli::service::uninstall_service(paths, dry_run, output_dir.as_deref())?;
            println!(
                "Service platform: {} | file: {}",
                rep.platform,
                rep.unit_path.display()
            );
            for cmd in &rep.commands {
                println!("  cmd: {cmd}");
            }
            if let Some(note) = &rep.note {
                println!("  note: {note}");
            } else {
                println!("oskitd background service uninstalled.");
            }
        }
    }
    Ok(0)
}

pub async fn cmd_daemon(
    paths: OskitPaths,
    tcp: Option<SocketAddr>,
    windows_service: bool,
    max_concurrent_boots: Option<usize>,
) -> Result<i32> {
    if windows_service {
        return tokio::task::spawn_blocking(move || {
            crate::cli::service::run_windows_service(paths, tcp)
        })
        .await?;
    }

    let cfg = DaemonConfig::from_paths(paths, tcp).with_max_concurrent_boots(max_concurrent_boots);
    let daemon = RunningDaemon::start(cfg).await?;

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    daemon.shutdown().await;
    Ok(0)
}

pub async fn cmd_fork(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: ForkArgs,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let req = ContainerForkRequest {
        name: args.name,
        count: Some(args.count),
        live: args.live,
        start: args.start || args.live,
        env: args.env,
        cmd: (!args.command.is_empty()).then_some(args.command),
        mem_merge: args.mem_merge.then_some(true),
    };
    let resp = client.fork_container(&args.source, &req).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        let mode = if resp.live { "live" } else { "cold" };
        if let Some(cap_ms) = resp.capture_ms {
            println!(
                "Forked {} -> {} container(s) [mode={mode}, capture={}ms, total={}ms]",
                &resp.source_id[..resp.source_id.len().min(12)],
                resp.containers.len(),
                cap_ms,
                resp.total_ms
            );
        } else {
            println!(
                "Forked {} -> {} container(s) [mode={mode}, total={}ms]",
                &resp.source_id[..resp.source_id.len().min(12)],
                resp.containers.len(),
                resp.total_ms
            );
        }
        println!("{:<14} {:<28} {:<10} BOOT(ms)", "CONTAINER ID", "NAME", "STATUS");
        for c in &resp.containers {
            let boot = c
                .boot_ms
                .map(|ms| ms.to_string())
                .unwrap_or_else(|| "-".to_string());
            println!(
                "{:<14} {:<28} {:<10} {}",
                &c.id[..c.id.len().min(12)],
                c.name,
                c.status,
                boot
            );
        }
    }
    Ok(0)
}

pub async fn cmd_standby(
    paths: &OskitPaths,
    host_override: Option<&str>,
    sub: StandbyCommand,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    match sub {
        StandbyCommand::Set {
            image,
            count,
            cpus,
            memory_mib,
            mem_merge,
            json,
        } => {
            let status = client
                .set_standby_pool(&StandbyPoolSpec {
                    image,
                    count,
                    cpus,
                    memory_mib,
                    mem_merge,
                })
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else if status.target_count == 0 {
                println!(
                    "Removed standby pool for {} (cpus={}, memory={} MiB, mem_merge={})",
                    status.image, status.cpus, status.memory_mib, status.mem_merge
                );
            } else {
                println!(
                    "Standby pool configured: image={} cpus={} memory={} MiB mem_merge={} target={} ready={}",
                    status.image,
                    status.cpus,
                    status.memory_mib,
                    status.mem_merge,
                    status.target_count,
                    status.ready_count
                );
            }
        }
        StandbyCommand::Ls { json } => {
            let pools = client.list_standby_pools().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&pools)?);
            } else {
                println!(
                    "{:<30} {:<6} {:<10} {:<10} {:<11} {:<8} AVG_ACT(ms)",
                    "IMAGE", "CPUS", "RAM(MiB)", "MEM_MERGE", "READY/TGT", "HITS"
                );
                for p in pools {
                    println!(
                        "{:<30} {:<6} {:<10} {:<10} {:<11} {:<8} {}",
                        p.image,
                        p.cpus,
                        p.memory_mib,
                        p.mem_merge,
                        format!("{}/{}", p.ready_count, p.target_count),
                        p.hits,
                        p.avg_activate_ms
                    );
                }
            }
        }
        StandbyCommand::Rm {
            image,
            cpus,
            memory_mib,
            mem_merge,
        } => {
            let status = client
                .set_standby_pool(&StandbyPoolSpec {
                    image,
                    count: 0,
                    cpus,
                    memory_mib,
                    mem_merge,
                })
                .await?;
            println!(
                "Removed standby pool for {} (cpus={}, memory={} MiB)",
                status.image, status.cpus, status.memory_mib
            );
        }
    }
    Ok(0)
}

pub async fn cmd_vnc(
    paths: &OskitPaths,
    host_override: Option<&str>,
    container: &str,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let resp = client.container_vnc(container).await?;
    if resp.enabled
        && let Some(ep) = resp.endpoint
    {
        println!("{ep}");
        return Ok(0);
    }
    if let Some(spec) = resp.spec {
        eprintln!(
            "VNC is configured (`{spec}`) for `{container}`, but the VM is not currently running."
        );
    } else {
        eprintln!(
            "VNC is not enabled for `{container}`. Start a VM with `--vnc auto` or `-l io.oskit.vnc=auto`."
        );
    }
    Ok(1)
}

pub async fn cmd_warmup(
    paths: &OskitPaths,
    host_override: Option<&str>,
    image: &str,
    cpus: Option<u32>,
    memory_mib: Option<u64>,
    tier: Option<&str>,
    force: bool,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let resp = client
        .warmup_snapshot_with_tier(
            &WarmupRequest {
                image: image.to_string(),
                cpus,
                memory_mib,
                force,
            },
            tier,
        )
        .await?;
    println!(
        "Snapshot: {} (image={}, cpus={}, memory={} MiB, size={}, reused={})",
        &resp.snapshot_id[..resp.snapshot_id.len().min(16)],
        resp.image,
        resp.cpus,
        resp.memory_mib,
        format_human_bytes(resp.size_bytes),
        resp.reused
    );
    Ok(0)
}

pub async fn cmd_snapshot(
    paths: &OskitPaths,
    host_override: Option<&str>,
    sub: SnapshotCommand,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    match sub {
        SnapshotCommand::Ls { json } => {
            let list = client.list_snapshots().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                println!(
                    "{:<18} {:<30} {:<6} {:<10} {:<12} PLATFORM",
                    "SNAPSHOT ID", "IMAGE", "CPUS", "RAM(MiB)", "DISK SIZE"
                );
                for s in list {
                    let plat = format!(
                        "{}/{}",
                        s.os.unwrap_or_else(|| "linux".to_string()),
                        s.arch.unwrap_or_else(|| {
                            if cfg!(target_arch = "aarch64") {
                                "arm64".to_string()
                            } else {
                                "amd64".to_string()
                            }
                        })
                    );
                    println!(
                        "{:<18} {:<30} {:<6} {:<10} {:<12} {}",
                        &s.id[..s.id.len().min(16)],
                        s.image,
                        s.cpus,
                        s.memory_mib,
                        format_human_bytes(s.size_bytes),
                        plat
                    );
                }
            }
        }
        SnapshotCommand::Rm { ids } => {
            for id in &ids {
                client.remove_snapshot(id).await?;
                println!("{id}");
            }
        }
        SnapshotCommand::Prune => {
            let rep = client.prune_snapshots().await?;
            for d in &rep.deleted {
                println!("{d}");
            }
            println!(
                "Reclaimed snapshot space: {}",
                format_human_bytes(rep.space_reclaimed_bytes)
            );
        }
    }
    Ok(0)
}

pub async fn cmd_image(
    paths: &OskitPaths,
    host_override: Option<&str>,
    sub: ImageCommand,
) -> Result<i32> {
    match sub {
        ImageCommand::Ls(args) => cmd_images(paths, host_override, args).await,
        ImageCommand::ImportBase {
            tag,
            disk,
            kernel,
            initrd,
            os,
            arch,
            cmdline,
            cpus,
            memory_mib,
            warmup,
        } => {
            let resp = invoke_import_local(
                paths,
                host_override,
                LocalImageImportRequest {
                    tag,
                    base_raw_path: canonical_str(&disk)?,
                    kernel_path: kernel.as_deref().map(canonical_str).transpose()?,
                    initrd_path: initrd.as_deref().map(canonical_str).transpose()?,
                    os: Some(os),
                    arch: Some(arch),
                    cmdline,
                    cpus,
                    memory_mib,
                    auto_warmup: warmup,
                    ..Default::default()
                },
            )
            .await?;
            println!(
                "Imported {} ({}/{}, virtual={}, allocated={})",
                short_digest(&resp.id),
                resp.os,
                resp.architecture,
                format_human_bytes(resp.disk_virtual_size),
                format_human_bytes(resp.allocated_size)
            );
            if let Some(snap_id) = resp.warmup_snapshot_id {
                println!("Warmup snapshot ready: {}", &snap_id[..snap_id.len().min(16)]);
            }
            Ok(0)
        }
        ImageCommand::Bootstrap(target_cmd) => match target_cmd {
            BootstrapTarget::Android(args) => {
                cmd_bootstrap_android(paths, host_override, args).await
            }
            BootstrapTarget::Openharmony(args) => {
                cmd_bootstrap_openharmony(paths, host_override, args).await
            }
            BootstrapTarget::Linux(args) => {
                cmd_bootstrap_legacy(paths, host_override, "linux", args).await
            }
            BootstrapTarget::Windows(args) => {
                cmd_bootstrap_legacy(paths, host_override, "windows", args).await
            }
            BootstrapTarget::Macos(args) => {
                cmd_bootstrap_legacy(paths, host_override, "macos", args).await
            }
        },
        ImageCommand::PushMultiarch {
            tag,
            images,
            no_push_members,
        } => push_multiarch_impl(paths, host_override, tag, images, !no_push_members, false).await,
        ImageCommand::Save { output, images } => {
            cmd_save(paths, host_override, &images, output.as_deref()).await
        }
        ImageCommand::Load { input, quiet } => {
            cmd_load(paths, host_override, input.as_deref(), quiet).await
        }
    }
}

async fn cmd_bootstrap_android(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: AndroidBootstrapArgs,
) -> Result<i32> {
    let target_arch = normalize_arch(&args.arch);
    if target_arch != "amd64" && target_arch != "arm64" {
        bail!("android bootstrap supports amd64/arm64, got `{target_arch}`");
    }
    if args.rootfs_dir.is_none() && args.rootfs_tar.is_none() {
        bail!(
            "android bootstrap requires an open-source local rootfs via `--rootfs-dir <DIR>` or `--rootfs-tar <FILE>` (OSKit does not download proprietary GMS/libndk assets)"
        );
    }
    let agent_name = format!("oskit-agent-linux-{target_arch}");
    let agent_binary = discover_agent_binary(&agent_name).ok_or_else(|| {
        anyhow::anyhow!(
            "static Linux guest agent `{agent_name}` not found; build it with `cargo run -p xtask -- build-agents --release` or set `OSKIT_RUNTIME_DIR`"
        )
    })?;

    let req = MobileBootstrapRequest {
        target: "android".to_string(),
        arch: target_arch.clone(),
        tag: args.tag.clone(),
        rootfs_dir: args.rootfs_dir.as_deref().map(canonical_str).transpose()?,
        rootfs_tar: args.rootfs_tar.as_deref().map(canonical_str).transpose()?,
        native_bridge_dir: args
            .native_bridge_dir
            .as_deref()
            .map(canonical_str)
            .transpose()?,
        disk_gb: args.disk_gb,
        agent_binary: canonical_str(&agent_binary)?,
        warmup: args.warmup,
    };

    let resp = invoke_bootstrap_mobile(paths, host_override, req).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!(
            "Bootstrapped Android ({target_arch}) image `{}` -> {} (virtual={}, allocated={})",
            args.tag,
            short_digest(&resp.id),
            format_human_bytes(resp.disk_virtual_size),
            format_human_bytes(resp.allocated_size)
        );
        if let Some(snap_id) = resp.warmup_snapshot_id {
            println!("Warmup snapshot ready: {}", &snap_id[..snap_id.len().min(16)]);
        }
    }
    Ok(0)
}

async fn cmd_bootstrap_openharmony(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: OpenHarmonyBootstrapArgs,
) -> Result<i32> {
    let target_arch = normalize_arch(&args.arch);
    if target_arch != "amd64" && target_arch != "arm64" {
        bail!("openharmony bootstrap supports arm64/amd64, got `{target_arch}`");
    }
    if args.rootfs_dir.is_none() && args.rootfs_tar.is_none() {
        bail!(
            "openharmony bootstrap requires a local rootfs via `--rootfs-dir <DIR>` or `--rootfs-tar <FILE>`"
        );
    }
    let agent_name = format!("oskit-agent-linux-{target_arch}");
    let agent_binary = discover_agent_binary(&agent_name).ok_or_else(|| {
        anyhow::anyhow!(
            "static Linux guest agent `{agent_name}` not found; build it with `cargo run -p xtask -- build-agents --release` or set `OSKIT_RUNTIME_DIR`"
        )
    })?;

    let req = MobileBootstrapRequest {
        target: "openharmony".to_string(),
        arch: target_arch.clone(),
        tag: args.tag.clone(),
        rootfs_dir: args.rootfs_dir.as_deref().map(canonical_str).transpose()?,
        rootfs_tar: args.rootfs_tar.as_deref().map(canonical_str).transpose()?,
        native_bridge_dir: None,
        disk_gb: args.disk_gb,
        agent_binary: canonical_str(&agent_binary)?,
        warmup: args.warmup,
    };

    let resp = invoke_bootstrap_mobile(paths, host_override, req).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!(
            "Bootstrapped OpenHarmony ({target_arch}) image `{}` -> {} (virtual={}, allocated={})",
            args.tag,
            short_digest(&resp.id),
            format_human_bytes(resp.disk_virtual_size),
            format_human_bytes(resp.allocated_size)
        );
        if let Some(snap_id) = resp.warmup_snapshot_id {
            println!("Warmup snapshot ready: {}", &snap_id[..snap_id.len().min(16)]);
        }
    }
    Ok(0)
}

async fn invoke_bootstrap_mobile(
    paths: &OskitPaths,
    host_override: Option<&str>,
    req: MobileBootstrapRequest,
) -> Result<LocalImageImportResponse> {
    let daemon_active = host_override.is_some() || query_engine_status(paths).await.running;
    if daemon_active {
        let client = connect_or_autostart(paths, host_override).await?;
        let transport = Transport::new(client.endpoint().clone(), "");
        let payload = serde_json::to_vec(&req)?;
        let resp = transport
            .request(
                "POST",
                "/oskit/v1/images/bootstrap-mobile",
                &[("Content-Type", "application/json")],
                Some(&payload),
            )
            .await?;
        if !resp.is_success() {
            return Err(resp.into_api_error().await.into());
        }
        let bytes = resp.read_all_bytes().await?;
        return Ok(serde_json::from_slice(&bytes)?);
    }

    // Local offline bootstrap directly into `ImageDb` when no daemon holds the redb lock.
    paths.ensure_dirs()?;
    let images_dir = paths.images_dir();
    let req_clone = req.clone();
    let record = tokio::task::spawn_blocking(move || -> Result<oskit_image::ImageRecord> {
        let db = ImageDb::open(&images_dir)?;
        let disk_size_bytes = req_clone
            .disk_gb
            .unwrap_or(0)
            .saturating_mul(1024 * 1024 * 1024);
        match req_clone.target.as_str() {
            "android" => {
                let mut opts = AndroidBootstrapOpts::new(
                    &req_clone.arch,
                    &req_clone.tag,
                    &req_clone.agent_binary,
                );
                opts.rootfs_dir = req_clone.rootfs_dir.map(PathBuf::from);
                opts.rootfs_tar = req_clone.rootfs_tar.map(PathBuf::from);
                opts.native_bridge_dir = req_clone.native_bridge_dir.map(PathBuf::from);
                opts.disk_size_bytes = disk_size_bytes;
                Ok(bootstrap_android_image(&db, &opts)?)
            }
            "openharmony" => {
                let mut opts = OpenHarmonyBootstrapOpts::new(
                    &req_clone.arch,
                    &req_clone.tag,
                    &req_clone.agent_binary,
                );
                opts.rootfs_dir = req_clone.rootfs_dir.map(PathBuf::from);
                opts.rootfs_tar = req_clone.rootfs_tar.map(PathBuf::from);
                opts.disk_size_bytes = disk_size_bytes;
                Ok(bootstrap_openharmony_image(&db, &opts)?)
            }
            other => bail!("unsupported mobile bootstrap target `{other}`"),
        }
    })
    .await??;

    let warmup_snapshot_id = if req.warmup {
        let client = connect_or_autostart(paths, host_override).await?;
        let wu = client
            .warmup_snapshot(&WarmupRequest {
                image: record.id.clone(),
                cpus: Some(record.config.defaults.cpus),
                memory_mib: Some(record.config.defaults.memory_mib),
                force: true,
            })
            .await?;
        Some(wu.snapshot_id)
    } else {
        None
    };

    Ok(LocalImageImportResponse {
        id: record.id,
        tags: record.tags,
        os: record.config.os,
        architecture: record.config.architecture,
        disk_virtual_size: record.disk_virtual_size,
        allocated_size: record.allocated_size,
        warmup_snapshot_id,
    })
}

async fn cmd_bootstrap_legacy(
    paths: &OskitPaths,
    host_override: Option<&str>,
    target: &str,
    args: LegacyBootstrapArgs,
) -> Result<i32> {
    let LegacyBootstrapArgs {
        tag,
        arch,
        disk,
        kernel,
        warmup,
        work_dir,
        iso,
        virtio_iso,
        download_virtio,
        recovery_dmg,
        fetch_recovery,
        macos_version,
        opencore_dir,
        ipsw,
        fetch_ipsw,
        disk_size,
        vnc,
        prepare_only,
        json,
    } = args;
    let norm_os = target.trim().to_ascii_lowercase();
            let raw_arch = arch.unwrap_or_else(|| {
                if std::env::consts::ARCH == "aarch64" {
                    "arm64".to_string()
                } else {
                    "amd64".to_string()
                }
            });
            let target_arch = normalize_arch(&raw_arch);
            let parsed_disk_bytes = match disk_size.as_deref() {
                Some(sz) => parse_size_bytes(sz)
                    .with_context(|| format!("invalid --disk-size `{sz}`"))?,
                None => 0,
            };

            match norm_os.as_str() {
                "linux" => {
                    if target_arch != "amd64" && target_arch != "arm64" {
                        bail!("linux bootstrap supports amd64/arm64, got `{target_arch}`");
                    }
                    let target_tag =
                        tag.unwrap_or_else(|| format!("oskit/linux-base:{target_arch}"));

                    let needs_distro_bootstrap = iso.is_some()
                        || prepare_only
                        || disk.as_ref().is_some_and(|d| {
                            kernel.is_none()
                                && !d
                                    .parent()
                                    .map(|p| p.join("vmlinuz").is_file())
                                    .unwrap_or(false)
                                && (file_has_qcow2_magic(d) || disk_has_gpt_header(d))
                        });

                    if needs_distro_bootstrap {
                        let resolved_work_dir = work_dir.unwrap_or_else(|| {
                            paths
                                .root
                                .join("bootstrap")
                                .join(format!("linux-{target_arch}"))
                        });
                        std::fs::create_dir_all(&resolved_work_dir).with_context(|| {
                            format!("failed creating work dir {}", resolved_work_dir.display())
                        })?;

                        let existing_base_raw = if iso.is_none()
                            && let Some(ref src_disk) = disk
                        {
                            if !src_disk.is_file() {
                                bail!("Linux disk image not found: {}", src_disk.display());
                            }
                            let staged_raw = resolved_work_dir.join("base.raw");
                            if file_has_qcow2_magic(src_disk) {
                                if !json {
                                    eprintln!(
                                        "Flattening qcow2 cloud image {} -> {} ...",
                                        src_disk.display(),
                                        staged_raw.display()
                                    );
                                }
                                let src_c = src_disk.clone();
                                let dst_c = staged_raw.clone();
                                tokio::task::spawn_blocking(move || {
                                    convert_qcow2_to_raw(&src_c, &dst_c)
                                })
                                .await??;
                            } else if std::fs::canonicalize(src_disk).ok()
                                != std::fs::canonicalize(&staged_raw).ok()
                            {
                                let src_c = src_disk.clone();
                                let dst_c = staged_raw.clone();
                                tokio::task::spawn_blocking(move || {
                                    copy_sparse_raw(&src_c, &dst_c, false)
                                })
                                .await??;
                            }
                            Some(staged_raw)
                        } else {
                            None
                        };

                        let agent_name = format!("oskit-agent-linux-{target_arch}");
                        let agent_binary = discover_agent_binary(&agent_name);
                        let mut opts = LinuxBootstrapOpts::new(&target_arch, &resolved_work_dir);
                        opts.existing_base_raw = existing_base_raw;
                        opts.install_iso = iso.clone();
                        opts.agent_binary = agent_binary;
                        opts.disk_size_bytes = parsed_disk_bytes;
                        let ws = prepare_linux_bootstrap(&opts)?;

                        if prepare_only || (iso.is_none() && disk.is_none()) {
                            if json {
                                println!("{}", serde_json::to_string_pretty(&ws)?);
                            } else {
                                println!(
                                    "Prepared Linux ({target_arch}) bootstrap workspace: {}",
                                    ws.work_dir.display()
                                );
                                println!("  base.raw:       {}", ws.base_raw_path.display());
                                println!("  cidata.iso:     {}", ws.cidata_iso_path.display());
                                println!("  user-data:      {}", ws.user_data_path.display());
                                println!("  agent embedded: {}", ws.agent_binary_included);
                            }
                            return Ok(0);
                        }

                        if !ws.agent_binary_included {
                            bail!(
                                "Linux cloudimg/ISO bootstrap requires `{agent_name}` (run `cargo run -p xtask -- build-agents --release`)"
                            );
                        }
                        run_linux_qemu_bootstrap(&ws, &target_arch, vnc.as_deref()).await?;

                        let uefi_vars_cand = ws.work_dir.join("uefi_vars.fd");
                        let resp = invoke_import_local(
                            paths,
                            host_override,
                            LocalImageImportRequest {
                                tag: target_tag.clone(),
                                base_raw_path: canonical_str(&ws.base_raw_path)?,
                                uefi_vars_path: uefi_vars_cand
                                    .is_file()
                                    .then(|| canonical_str(&uefi_vars_cand))
                                    .transpose()?,
                                boot_mode: Some("uefi".to_string()),
                                os: Some("linux".to_string()),
                                arch: Some(target_arch),
                                auto_warmup: warmup,
                                ..Default::default()
                            },
                        )
                        .await?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&resp)?);
                        } else {
                            println!(
                                "Bootstrapped Linux UEFI image `{target_tag}` -> {}",
                                resp.id
                            );
                        }
                        return Ok(0);
                    }

                    // Resolve explicit --disk or discover workspace `.tmp/base-linux-<arch>/base.raw`.
                    let resolved_disk = match disk {
                        Some(d) => d,
                        None => discover_workspace_base_linux(&target_arch).ok_or_else(|| {
                            anyhow::anyhow!(
                                "no local Linux base disk provided; pass `--disk <base.raw|cloudimg.img>` or `--iso <ubuntu-live-server.iso>`"
                            )
                        })?,
                    };
                    let resolved_kernel = kernel.or_else(|| {
                        resolved_disk
                            .parent()
                            .map(|p| p.join("vmlinuz"))
                            .filter(|p| p.is_file())
                    });
                    let resp = invoke_import_local(
                        paths,
                        host_override,
                        LocalImageImportRequest {
                            tag: target_tag.clone(),
                            base_raw_path: canonical_str(&resolved_disk)?,
                            kernel_path: resolved_kernel.as_deref().map(canonical_str).transpose()?,
                            os: Some("linux".to_string()),
                            arch: Some(target_arch),
                            auto_warmup: warmup,
                            ..Default::default()
                        },
                    )
                    .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    } else {
                        println!("Bootstrapped Linux base image `{target_tag}` -> {}", resp.id);
                    }
                }
                "windows" => {
                    if target_arch != "amd64" && target_arch != "arm64" {
                        bail!("windows bootstrap supports amd64/arm64, got `{target_arch}`");
                    }
                    let target_tag =
                        tag.unwrap_or_else(|| format!("oskit/windows-base:{target_arch}"));
                    if let Some(ready_disk) = disk
                        && !prepare_only {
                            let resp = invoke_import_local(
                                paths,
                                host_override,
                                LocalImageImportRequest {
                                    tag: target_tag.clone(),
                                    base_raw_path: canonical_str(&ready_disk)?,
                                    os: Some("windows".to_string()),
                                    arch: Some(target_arch),
                                    auto_warmup: warmup,
                                    ..Default::default()
                                },
                            )
                            .await?;
                            if json {
                                println!("{}", serde_json::to_string_pretty(&resp)?);
                            } else {
                                println!(
                                    "Bootstrapped Windows base image `{target_tag}` -> {}",
                                    resp.id
                                );
                            }
                            return Ok(0);
                        }

                    let resolved_work_dir = work_dir
                        .unwrap_or_else(|| paths.root.join("bootstrap").join(format!("windows-{target_arch}")));
                    std::fs::create_dir_all(&resolved_work_dir).with_context(|| {
                        format!("failed creating work dir {}", resolved_work_dir.display())
                    })?;

                    let mut resolved_virtio_iso = virtio_iso;
                    if download_virtio && resolved_virtio_iso.is_none() {
                        let dst = resolved_work_dir.join("virtio-win.iso");
                        if !json {
                            eprintln!("Downloading virtio-win.iso -> {} ...", dst.display());
                        }
                        download_virtio_win_iso(&dst, None).await?;
                        resolved_virtio_iso = Some(dst);
                    }

                    let agent_name = format!("oskit-agent-windows-{target_arch}.exe");
                    let agent_binary = discover_agent_binary(&agent_name);
                    let template_dir = discover_workspace_dir("templates/windows");

                    let mut opts = WindowsBootstrapOpts::new(&target_arch, &resolved_work_dir);
                    opts.install_iso = iso.clone();
                    opts.virtio_win_iso = resolved_virtio_iso.clone();
                    opts.agent_binary = agent_binary;
                    opts.template_dir = template_dir;
                    opts.disk_size_bytes = parsed_disk_bytes;
                    let ws = prepare_windows_bootstrap(&opts)?;

                    if prepare_only || iso.is_none() {
                        if json {
                            println!("{}", serde_json::to_string_pretty(&ws)?);
                        } else {
                            println!("Prepared Windows ({target_arch}) bootstrap workspace: {}", ws.work_dir.display());
                            println!("  base.raw:              {}", ws.base_raw_path.display());
                            println!("  autounattend-seed.raw: {}", ws.seed_image_path.display());
                            println!("  Autounattend.xml:      {}", ws.autounattend_path.display());
                            println!("  setup-oskit-agent.ps1: {}", ws.setup_script_path.display());
                            println!("  agent embedded:        {}", ws.agent_binary_included);
                            if let Some(ref v_iso) = ws.virtio_win_iso {
                                println!("  virtio-win.iso:        {}", v_iso.display());
                            }
                            if iso.is_none() && !prepare_only {
                                eprintln!(
                                    "Hint: pass `--iso <windows.iso>` to launch unattended QEMU installation, or `--disk <ready.raw>` to import."
                                );
                            }
                        }
                        return Ok(0);
                    }

                    let install_iso = iso.expect("checked Some");
                    if !install_iso.is_file() {
                        bail!("Windows ISO not found: {}", install_iso.display());
                    }
                    run_windows_qemu_bootstrap(
                        &ws,
                        &target_arch,
                        &install_iso,
                        ws.virtio_win_iso.as_deref(),
                        vnc.as_deref(),
                    )
                    .await?;

                    let uefi_vars_cand = ws.work_dir.join("uefi_vars.fd");
                    let resp = invoke_import_local(
                        paths,
                        host_override,
                        LocalImageImportRequest {
                            tag: target_tag.clone(),
                            base_raw_path: canonical_str(&ws.base_raw_path)?,
                            uefi_vars_path: uefi_vars_cand
                                .is_file()
                                .then(|| canonical_str(&uefi_vars_cand))
                                .transpose()?,
                            os: Some("windows".to_string()),
                            arch: Some(target_arch),
                            auto_warmup: warmup,
                            ..Default::default()
                        },
                    )
                    .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    } else {
                        println!("Bootstrapped Windows base image `{target_tag}` -> {}", resp.id);
                    }
                }
                "macos" | "darwin" => {
                    if target_arch != "amd64" && target_arch != "arm64" {
                        bail!("macos bootstrap supports amd64/arm64, got `{target_arch}`");
                    }
                    let target_tag =
                        tag.unwrap_or_else(|| format!("oskit/macos-base:{target_arch}"));
                    if let Some(ready_disk) = disk
                        && !prepare_only {
                            let resp = invoke_import_local(
                                paths,
                                host_override,
                                LocalImageImportRequest {
                                    tag: target_tag.clone(),
                                    base_raw_path: canonical_str(&ready_disk)?,
                                    os: Some("macos".to_string()),
                                    arch: Some(target_arch),
                                    auto_warmup: warmup,
                                    ..Default::default()
                                },
                            )
                            .await?;
                            if json {
                                println!("{}", serde_json::to_string_pretty(&resp)?);
                            } else {
                                println!("Bootstrapped macOS base image `{target_tag}` -> {}", resp.id);
                            }
                            return Ok(0);
                        }

                    let preset = macos_version
                        .unwrap_or_else(|| "sequoia".to_string())
                        .to_ascii_lowercase();
                    let resolved_work_dir = work_dir
                        .unwrap_or_else(|| paths.root.join("bootstrap").join(format!("macos-{target_arch}")));
                    std::fs::create_dir_all(&resolved_work_dir).with_context(|| {
                        format!("failed creating work dir {}", resolved_work_dir.display())
                    })?;

                    if target_arch == "arm64" {
                        let mut resolved_ipsw = ipsw;
                        if fetch_ipsw && resolved_ipsw.is_none() {
                            let url = AppleVzMacDriver::fetch_latest_ipsw_url().await?;
                            let dst = resolved_work_dir.join("restore.ipsw");
                            if !json {
                                eprintln!("Downloading Apple IPSW {url} -> {} ...", dst.display());
                            }
                            download_virtio_win_iso(&dst, Some(&url)).await?;
                            resolved_ipsw = Some(dst);
                        }

                        let agent_binary = discover_agent_binary("oskit-agent-darwin-arm64");
                        let mut opts = MacosArm64BootstrapOpts::new(&resolved_work_dir);
                        opts.disk_size_bytes = parsed_disk_bytes;
                        opts.ipsw_path = resolved_ipsw.clone();
                        opts.agent_binary = agent_binary.clone();
                        opts.recovery_preset = Some(preset);
                        let ws = prepare_macos_arm64_bootstrap(&opts)?;

                        if prepare_only || resolved_ipsw.is_none() {
                            if json {
                                println!("{}", serde_json::to_string_pretty(&ws)?);
                            } else {
                                println!("Prepared macOS (arm64) bootstrap workspace: {}", ws.work_dir.display());
                                println!("  base.raw:             {}", ws.base_raw_path.display());
                                println!("  oskit-agent-seed.raw: {}", ws.agent_seed_path.display());
                                println!("  agent embedded:       {}", ws.agent_binary_included);
                                if let Some(ref p) = ws.ipsw_path {
                                    println!("  ipsw:                 {}", p.display());
                                }
                                if resolved_ipsw.is_none() && !prepare_only {
                                    eprintln!(
                                        "Hint: pass `--ipsw <restore.ipsw>` to bootstrap offline via `oskit-ipsw-restore` (all 6 hosts) or via `Virtualization.framework` (Apple Silicon)."
                                    );
                                }
                            }
                            return Ok(0);
                        }

                        let ipsw_path = resolved_ipsw.expect("checked Some");
                        let force_vmapple = std::env::var("OSKIT_MACOS_BOOTSTRAP_BACKEND")
                            .ok()
                            .is_some_and(|v| v.eq_ignore_ascii_case("vmapple"));
                        let use_vmapple =
                            !cfg!(all(target_os = "macos", target_arch = "aarch64")) || force_vmapple;

                        let resp = if use_vmapple {
                            let req = bootstrap_macos_arm64_via_vmapple(
                                &ipsw_path,
                                &resolved_work_dir,
                                parsed_disk_bytes,
                                4,
                                8192,
                                agent_binary.as_deref(),
                                &target_tag,
                                warmup,
                                json,
                            )
                            .await?;
                            invoke_import_local(paths, host_override, req).await?
                        } else {
                            let mut inst_cfg =
                                AppleVzInstallConfig::new(ipsw_path, &resolved_work_dir);
                            if parsed_disk_bytes > 0 {
                                inst_cfg.disk_size_bytes = parsed_disk_bytes;
                            }
                            inst_cfg.cpus = 4;
                            inst_cfg.memory_mib = 8192;
                            inst_cfg.agent_binary_path = agent_binary;
                            let artifacts =
                                AppleVzMacDriver::install_macos_from_ipsw(inst_cfg).await?;
                            invoke_import_local(
                                paths,
                                host_override,
                                LocalImageImportRequest {
                                    tag: target_tag.clone(),
                                    base_raw_path: canonical_str(&artifacts.base_raw_path)?,
                                    auxiliary_img_path: artifacts
                                        .auxiliary_storage_path
                                        .is_file()
                                        .then(|| canonical_str(&artifacts.auxiliary_storage_path))
                                        .transpose()?,
                                    hardware_model_path: artifacts
                                        .hardware_model_path
                                        .is_file()
                                        .then(|| canonical_str(&artifacts.hardware_model_path))
                                        .transpose()?,
                                    machine_id_path: artifacts
                                        .machine_identifier_path
                                        .is_file()
                                        .then(|| canonical_str(&artifacts.machine_identifier_path))
                                        .transpose()?,
                                    boot_mode: Some("apple-vz".to_string()),
                                    os: Some("macos".to_string()),
                                    arch: Some("arm64".to_string()),
                                    auto_warmup: warmup,
                                    ..Default::default()
                                },
                            )
                            .await?
                        };
                        if json {
                            println!("{}", serde_json::to_string_pretty(&resp)?);
                        } else {
                            println!("Bootstrapped macOS (arm64) base image `{target_tag}` -> {}", resp.id);
                        }
                    } else {
                        let mut resolved_dmg = recovery_dmg;
                        let mut resolved_chunklist = resolved_dmg.as_ref().and_then(|d| {
                            let cand = d.with_extension("chunklist");
                            cand.is_file().then_some(cand)
                        });
                        if fetch_recovery && resolved_dmg.is_none() {
                            let rec_dir = resolved_work_dir.join("recovery");
                            if !json {
                                eprintln!(
                                    "Fetching macOS `{preset}` recovery image from osrecovery.apple.com -> {} ...",
                                    rec_dir.display()
                                );
                            }
                            let rep = MacRecoveryClient::new()
                                .download_recovery(&preset, &rec_dir, true)
                                .await?;
                            resolved_dmg = Some(rep.dmg_path);
                            resolved_chunklist = Some(rep.chunklist_path);
                        }

                        if !fetch_recovery
                            && let (Some(dmg), Some(cl)) = (&resolved_dmg, &resolved_chunklist)
                            && let Err(ImageError::DigestMismatch { .. }) =
                                verify_apple_chunklist(dmg, cl)
                        {
                            if !json {
                                eprintln!(
                                    "Warning: sibling chunklist digest mismatch on user-supplied `{}` (likely pre-patched); skipping chunklist check.",
                                    dmg.display()
                                );
                            }
                            resolved_chunklist = None;
                        }

                        let mut resolved_opencore_dir =
                            opencore_dir.or_else(discover_cached_opencore_x64_dir);
                        if resolved_opencore_dir.is_none()
                            && !prepare_only
                            && resolved_dmg.is_some()
                        {
                            let oc_cache = paths.root.join("cache").join("opencore");
                            if !json {
                                eprintln!(
                                    "Fetching open-source OpenCore 1.0.7 + kexts -> {} ...",
                                    oc_cache.display()
                                );
                            }
                            resolved_opencore_dir = Some(ensure_opencore_x64_tree(&oc_cache).await?);
                        }

                        let agent_binary = discover_agent_binary("oskit-agent-darwin-amd64");
                        let mut opts = MacosAmd64BootstrapOpts::new(&resolved_work_dir);
                        if vnc.is_none() && env::var_os("OSKIT_MACOS_VERBOSE").is_none() {
                            opts.opencore_opts.verbose = false;
                            opts.opencore_opts.serial_console = false;
                        }
                        opts.disk_size_bytes = parsed_disk_bytes;
                        opts.base_system_dmg = resolved_dmg.clone();
                        opts.base_system_chunklist = resolved_chunklist;
                        opts.opencore_overlay_dir = resolved_opencore_dir;
                        opts.agent_binary = agent_binary;
                        opts.recovery_preset = Some(preset);
                        let ws = prepare_macos_amd64_bootstrap(&opts)?;

                        if prepare_only || resolved_dmg.is_none() {
                            if json {
                                println!("{}", serde_json::to_string_pretty(&ws)?);
                            } else {
                                println!("Prepared macOS (amd64) bootstrap workspace: {}", ws.work_dir.display());
                                println!("  base.raw:             {}", ws.base_raw_path.display());
                                println!("  opencore-esp.raw:     {}", ws.opencore_esp_path.display());
                                println!("  config.plist:         {}", ws.opencore_config_path.display());
                                println!("  oskit-agent-seed.raw: {}", ws.agent_seed_path.display());
                                println!("  agent embedded:       {}", ws.agent_binary_included);
                                if let Some(ref dmg) = ws.base_system_dmg {
                                    println!("  BaseSystem.dmg:       {}", dmg.display());
                                }
                                if resolved_dmg.is_none() && !prepare_only {
                                    eprintln!(
                                        "Hint: pass `--recovery-dmg <BaseSystem.dmg>` or `--fetch-recovery` to build a headless macOS image (add `--vnc auto` for interactive GUI install)."
                                    );
                                }
                            }
                            return Ok(0);
                        }

                        let dmg_path = resolved_dmg.expect("checked Some");
                        if vnc.is_some() {
                            run_macos_amd64_qemu_bootstrap(&ws, &dmg_path, vnc.as_deref()).await?;
                        } else {
                            if !ws.agent_binary_included {
                                bail!(
                                    "headless macOS amd64 bootstrap requires `oskit-agent-darwin-amd64` (run `cargo run -p xtask -- build-agents --release` or pass `--vnc auto` for interactive install)"
                                );
                            }
                            let dmg_in = dmg_path.clone();
                            let raw_out = ws.base_raw_path.clone();
                            let min_sz = (parsed_disk_bytes > 0).then_some(parsed_disk_bytes);
                            if !json {
                                eprintln!(
                                    "Synthesizing headless macOS (amd64) base disk from {} -> {} ...",
                                    dmg_in.display(),
                                    raw_out.display()
                                );
                            }
                            let rep = tokio::task::spawn_blocking(move || {
                                extract_and_patch_headless_recovery_dmg(&dmg_in, &raw_out, min_sz)
                            })
                            .await??;
                            if !json {
                                eprintln!(
                                    "Extracted {} UDIF runs ({}, rc_patched={}, recoveryosd_patched={})",
                                    rep.runs_extracted,
                                    format_human_bytes(rep.extracted_bytes),
                                    rep.rc_cdrom_patched,
                                    rep.recoveryosd_patched
                                );
                            }
                        }

                        let uefi_vars_cand = ws.work_dir.join("uefi_vars.fd");
                        let resp = invoke_import_local(
                            paths,
                            host_override,
                            LocalImageImportRequest {
                                tag: target_tag.clone(),
                                base_raw_path: canonical_str(&ws.base_raw_path)?,
                                uefi_vars_path: uefi_vars_cand
                                    .is_file()
                                    .then(|| canonical_str(&uefi_vars_cand))
                                    .transpose()?,
                                opencore_esp_path: ws
                                    .opencore_esp_path
                                    .is_file()
                                    .then(|| canonical_str(&ws.opencore_esp_path))
                                    .transpose()?,
                                os: Some("macos".to_string()),
                                arch: Some("amd64".to_string()),
                                auto_warmup: warmup,
                                ..Default::default()
                            },
                        )
                        .await?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&resp)?);
                        } else {
                            println!("Bootstrapped macOS (amd64) base image `{target_tag}` -> {}", resp.id);
                        }
                    }
                }
                other => bail!(
                    "unsupported bootstrap target `{other}` (expected `linux`, `windows`, `macos`, `android`, or `openharmony`)"
                ),
            }
            Ok(0)
}

pub async fn cmd_manifest(
    paths: &OskitPaths,
    host_override: Option<&str>,
    sub: ManifestCommand,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    match sub {
        ManifestCommand::Create {
            amend,
            list_ref,
            images,
        } => {
            let resp = client
                .manifest_create(&ManifestCreateRequest {
                    target: list_ref,
                    sources: images,
                    amend,
                })
                .await?;
            println!("Created manifest list {}", resp.name);
            Ok(0)
        }
        ManifestCommand::Inspect {
            insecure,
            remote,
            reference,
        } => {
            let doc = client.manifest_inspect(&reference, insecure, remote).await?;
            println!("{}", serde_json::to_string_pretty(&doc)?);
            Ok(0)
        }
        ManifestCommand::Push {
            target,
            images,
            no_push_members,
            purge,
        } => push_multiarch_impl(paths, host_override, target, images, !no_push_members, purge).await,
    }
}

async fn push_multiarch_impl(
    paths: &OskitPaths,
    host_override: Option<&str>,
    target: String,
    sources: Vec<String>,
    push_members: bool,
    purge: bool,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let resp = client
        .push_multiarch_manifest_with_opts(
            &ManifestPushRequest {
                target,
                sources,
                push_members,
            },
            purge,
        )
        .await?;
    println!("Pushed OCI Image Index: {}", resp.target);
    println!("Digest: {}", resp.digest);
    for m in &resp.manifests {
        println!(
            "  - {}/{} {} ({} bytes) [{}]",
            m.os, m.architecture, m.digest, m.size, m.reference
        );
    }
    Ok(0)
}

async fn invoke_import_local(
    paths: &OskitPaths,
    host_override: Option<&str>,
    req: LocalImageImportRequest,
) -> Result<LocalImageImportResponse> {
    let client = connect_or_autostart(paths, host_override).await?;
    let transport = Transport::new(client.endpoint().clone(), "");
    let payload = serde_json::to_vec(&req)?;
    let resp = transport
        .request(
            "POST",
            "/oskit/v1/images/import-local",
            &[("Content-Type", "application/json")],
            Some(&payload),
        )
        .await?;
    if !resp.is_success() {
        return Err(resp.into_api_error().await.into());
    }
    let bytes = resp.read_all_bytes().await?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn canonical_str(path: &Path) -> Result<String> {
    let canon = std::fs::canonicalize(path)
        .with_context(|| format!("path `{}` does not exist", path.display()))?;
    Ok(canon.display().to_string())
}

fn discover_workspace_base_linux(arch: &str) -> Option<PathBuf> {
    discover_workspace_file(&format!(".tmp/base-linux-{arch}/base.raw"))
}

fn discover_workspace_dir(rel: &str) -> Option<PathBuf> {
    if let Ok(cwd) = env::current_dir() {
        for anc in cwd.ancestors().take(5) {
            let cand = anc.join(rel);
            if cand.is_dir() {
                return Some(cand);
            }
        }
    }
    None
}

fn discover_workspace_file(rel: &str) -> Option<PathBuf> {
    if let Ok(cwd) = env::current_dir() {
        for anc in cwd.ancestors().take(5) {
            let cand = anc.join(rel);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn discover_agent_binary(filename: &str) -> Option<PathBuf> {
    if let Ok(rt) = env::var("OSKIT_RUNTIME_DIR") {
        let cand = PathBuf::from(rt).join("agents").join(filename);
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Ok(exe) = env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        for cand in [
            exe_dir.join("agents").join(filename),
            exe_dir.join("../agents").join(filename),
        ] {
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    if let Some(home) = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
    {
        let cand = home.join(".oskit/runtime/agents").join(filename);
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Some(found) = discover_workspace_file(&format!(".tmp/runtime/agents/{filename}"))
        .or_else(|| discover_workspace_file(&format!(".tmp/agents/{filename}")))
    {
        return Some(found);
    }
    // Also check locally compiled static musl target outputs for Linux agents.
    let musl_triple = match filename {
        "oskit-agent-linux-amd64" => Some("x86_64-unknown-linux-musl"),
        "oskit-agent-linux-arm64" => Some("aarch64-unknown-linux-musl"),
        _ => None,
    };
    if let Some(triple) = musl_triple {
        for profile in ["release", "debug"] {
            if let Some(found) =
                discover_workspace_file(&format!("target/{triple}/{profile}/oskit-agent"))
            {
                return Some(found);
            }
        }
    }
    None
}

fn bootstrap_disk_attachment(
    path: PathBuf,
    iothread_id: &str,
    serial: &str,
    readonly: bool,
    vcpus: u32,
) -> Result<DiskAttachment> {
    let virtual_size_bytes = std::fs::metadata(&path)
        .with_context(|| format!("stat disk image {}", path.display()))?
        .len()
        .max(4096);
    Ok(DiskAttachment {
        path,
        format: DiskFormat::Raw,
        backing_path: None,
        virtual_size_bytes,
        iothread_id: iothread_id.to_string(),
        num_queues: resolve_num_queues(vcpus),
        queue_size: DEFAULT_QUEUE_SIZE,
        aio: AioBackend::Threads,
        cache_policy: DiskCachePolicy::Persistent,
        cache_config: DiskCacheConfig::for_target(false, DiskCachePolicy::Persistent),
        readonly,
        serial: serial.to_string(),
        write_cache: !readonly,
        reflink_used: false,
    })
}

fn prepare_uefi_boot(runtime: &QemuRuntimePaths, arch: Arch, work_dir: &Path) -> Result<BootConfig> {
    let pair = runtime
        .uefi_for(arch)
        .map_err(|e| anyhow::anyhow!("UEFI firmware unavailable for {arch:?}: {e}"))?;
    let code_path = if arch == Arch::Arm64 {
        oskit_vmm::ensure_arm64_pflash_code(&pair.code, work_dir)
            .map_err(|e| anyhow::anyhow!("prepare ARM64 UEFI code {}: {e}", pair.code.display()))?
    } else {
        pair.code.clone()
    };
    let vars_dst = work_dir.join("uefi_vars.fd");
    oskit_vmm::stage_writable_uefi_vars(
        arch,
        pair.vars_template.as_deref(),
        runtime.share_dir.as_deref(),
        &vars_dst,
    )
    .map_err(|e| anyhow::anyhow!("stage UEFI vars {}: {e}", vars_dst.display()))?;
    Ok(BootConfig::Uefi {
        code: code_path,
        vars: vars_dst,
    })
}

fn resolve_bootstrap_vnc(raw_vnc: Option<&str>) -> Result<Option<VncConfig>> {
    match raw_vnc {
        Some(spec) => {
            let resolved = VncConfig::parse_spec(spec)
                .map_err(|e| anyhow::anyhow!("invalid --vnc `{spec}`: {e}"))?
                .resolve()
                .map_err(|e| anyhow::anyhow!("failed resolving --vnc `{spec}`: {e}"))?;
            if let VncConfig::Unix(ref sock) = resolved
                && let Some(parent) = sock.parent()
            {
                std::fs::create_dir_all(parent)?;
                let _ = std::fs::remove_file(sock);
            }
            Ok(Some(resolved))
        }
        None => Ok(None),
    }
}

fn bootstrap_agent_endpoint(work_dir: &Path) -> Result<AgentSerialEndpoint> {
    #[cfg(unix)]
    {
        let sock = work_dir.join("agent.sock");
        if sock.as_os_str().len() < 100 {
            let _ = std::fs::remove_file(&sock);
            return Ok(AgentSerialEndpoint::UnixSocket(sock));
        }
    }
    #[cfg(not(unix))]
    let _ = work_dir;
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    drop(listener);
    Ok(AgentSerialEndpoint::Tcp(addr))
}

async fn run_qemu_bootstrap_until_exit(
    qemu_bin: &Path,
    args: &[String],
    stderr_log: &Path,
    label: &str,
    vnc_uri: Option<&str>,
) -> Result<()> {
    if let Some(uri) = vnc_uri {
        eprintln!("[bootstrap] {label} VNC display: {uri}");
    }
    eprintln!("[bootstrap] launching {} ({})", qemu_bin.display(), label);
    let stderr_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(stderr_log)
        .with_context(|| format!("open {}", stderr_log.display()))?;
    let mut child = tokio::process::Command::new(qemu_bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(stderr_file))
        .spawn()
        .with_context(|| format!("spawn {}", qemu_bin.display()))?;
    let status = tokio::time::timeout(Duration::from_secs(7200), child.wait())
        .await
        .map_err(|_| anyhow::anyhow!("{label} timed out after 2 hours"))??;
    if !status.success() {
        let tail = std::fs::read_to_string(stderr_log).unwrap_or_default();
        bail!("{label} exited with {status}: {}", tail.trim());
    }
    Ok(())
}

async fn run_windows_qemu_bootstrap(
    ws: &oskit_image::WindowsBootstrapWorkspace,
    target_arch: &str,
    install_iso: &Path,
    virtio_iso: Option<&Path>,
    raw_vnc: Option<&str>,
) -> Result<()> {
    let host = HostPlatform::current().map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let (guest, arch) = if target_arch == "arm64" {
        (GuestPlatform::WindowsArm64, Arch::Arm64)
    } else {
        (GuestPlatform::WindowsAmd64, Arch::Amd64)
    };
    let plan = AccelPlan::resolve(host, guest).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let runtime = QemuRuntimePaths::discover();
    let qemu_bin = runtime
        .binary_for(arch)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?
        .path
        .clone();
    let boot = prepare_uefi_boot(&runtime, arch, &ws.work_dir)?;
    let vnc = resolve_bootstrap_vnc(raw_vnc)?;
    let vnc_uri = vnc.as_ref().and_then(|v| v.to_uri().ok());
    let cpus = std::thread::available_parallelism()
        .map(|n| (n.get() as u32).clamp(4, 8))
        .unwrap_or(4);
    let memory_mib = 6144u64;

    let root_att =
        bootstrap_disk_attachment(ws.base_raw_path.clone(), ROOT_IOTHREAD_ID, ROOT_DISK_SERIAL, false, cpus)?;
    let seed_cd = if ws.seed_iso_path.is_file() {
        ws.seed_iso_path.as_path()
    } else {
        ws.seed_image_path.as_path()
    };

    // Attach installation media and `autounattend-seed.iso` as native CD-ROMs (`ide-cd` on
    // `ich9-ahci` for x64, `usb-storage` on `qemu-xhci` for arm64) so WinPE reads
    // `Autounattend.xml` driverlessly via `cdfs.sys` while `base.raw` (`virtio-blk-pci`)
    // remains the sole `DiskDrive` (`DiskID 0`) once `viostor.sys` loads.
    let mut extra = Vec::new();
    if arch == Arch::Arm64 {
        // Use `usb-bot` + `scsi-cd` (SCSI peripheral type `0x05` CD-ROM over standard driverless
        // USB Bulk-Only Transport) rather than `usb-storage` (`0x00` USB Hard Drive) so WinPE
        // never enumerates read-only ISOs as `DiskID 0` ahead of `virtio-blk-pci` `base.raw`.
        extra.extend([
            "-device".to_string(),
            "qemu-xhci,id=instxhci".to_string(),
        ]);
        if vnc.is_none() {
            extra.extend(["-device".to_string(), "usb-kbd,bus=instxhci.0".to_string()]);
        }
        extra.extend([
            "-drive".to_string(),
            format!(
                "if=none,id=cd0,media=cdrom,readonly=on,file={}",
                escape_qemu_path(install_iso)
            ),
            "-device".to_string(),
            "usb-bot,id=bot0,bus=instxhci.0".to_string(),
            "-device".to_string(),
            "scsi-cd,id=instcd0,bus=bot0.0,lun=0,drive=cd0,bootindex=0".to_string(),
            "-drive".to_string(),
            format!(
                "if=none,id=cdseed,media=cdrom,readonly=on,file={}",
                escape_qemu_path(seed_cd)
            ),
            "-device".to_string(),
            "usb-bot,id=bot1,bus=instxhci.0".to_string(),
            "-device".to_string(),
            "scsi-cd,id=instcdseed,bus=bot1.0,lun=0,drive=cdseed,bootindex=2".to_string(),
        ]);
        if let Some(v_iso) = virtio_iso {
            extra.extend([
                "-drive".to_string(),
                format!(
                    "if=none,id=cd1,media=cdrom,readonly=on,file={}",
                    escape_qemu_path(v_iso)
                ),
                "-device".to_string(),
                "usb-bot,id=bot2,bus=instxhci.0".to_string(),
                "-device".to_string(),
                "scsi-cd,id=instcd1,bus=bot2.0,lun=0,drive=cd1,bootindex=3".to_string(),
            ]);
        }
    } else {
        // Attach directly to `q35`'s built-in ICH9 AHCI controller (`00:1f.2`, buses `ide.0..ide.5`)
        // so both OVMF BDS and WinPE `storahci.sys` + `cdfs.sys` enumerate all CD-ROMs natively.
        if vnc.is_none() {
            extra.extend([
                "-device".to_string(),
                "qemu-xhci,id=instxhci".to_string(),
                "-device".to_string(),
                "usb-kbd,bus=instxhci.0".to_string(),
            ]);
        }
        extra.extend([
            "-drive".to_string(),
            format!(
                "if=none,id=cd0,media=cdrom,readonly=on,file={}",
                escape_qemu_path(install_iso)
            ),
            "-device".to_string(),
            "ide-cd,id=instcd0,bus=ide.0,drive=cd0,bootindex=0".to_string(),
            "-drive".to_string(),
            format!(
                "if=none,id=cdseed,media=cdrom,readonly=on,file={}",
                escape_qemu_path(seed_cd)
            ),
            "-device".to_string(),
            "ide-cd,bus=ide.1,drive=cdseed,bootindex=2".to_string(),
        ]);
        if let Some(v_iso) = virtio_iso {
            extra.extend([
                "-drive".to_string(),
                format!(
                    "if=none,id=cd1,media=cdrom,readonly=on,file={}",
                    escape_qemu_path(v_iso)
                ),
                "-device".to_string(),
                "ide-cd,bus=ide.2,drive=cd1,bootindex=3".to_string(),
            ]);
        }
    }

    let qmp_ep = bootstrap_qmp_endpoint(&ws.work_dir)?;
    let serial_log = ws.work_dir.join("serial.log");
    let stderr_log = ws.work_dir.join("stderr.log");
    let agent_ep = bootstrap_agent_endpoint(&ws.work_dir)?;
    let args = QemuCommandBuilder::new(plan, cpus, memory_mib)
        .no_reboot(false)
        .memory_mode(MemoryBackendMode::ColdRam)
        .storage(StorageLayout::Direct {
            root: Some(root_att),
            volumes: Vec::new(),
        })
        .boot(boot)
        .qmp(qmp_ep.clone())
        .agent_serial(agent_ep)
        .serial_console(SerialConsole::File(serial_log.clone()))
        .share_dir(runtime.share_dir.clone())
        .vnc(vnc)
        .extra_args(extra)
        .build()
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;

    run_windows_qemu_with_qmp_supervisor(
        &qemu_bin,
        &args,
        &qmp_ep,
        &ws.base_raw_path,
        &serial_log,
        &stderr_log,
        &format!("windows-{target_arch} unattended install"),
        vnc_uri.as_deref(),
    )
    .await
}

fn bootstrap_qmp_endpoint(work_dir: &Path) -> Result<oskit_vmm::QmpEndpoint> {
    #[cfg(unix)]
    {
        let sock = work_dir.join("qmp.sock");
        if sock.as_os_str().len() < 100 {
            let _ = std::fs::remove_file(&sock);
            return Ok(oskit_vmm::QmpEndpoint::Unix(sock));
        }
    }
    #[cfg(not(unix))]
    let _ = work_dir;
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    drop(listener);
    Ok(oskit_vmm::QmpEndpoint::Tcp(addr))
}

fn file_has_qcow2_magic(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok() && magic == *b"QFI\xfb"
}

fn disk_has_gpt_header(path: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut sig = [0u8; 8];
    f.seek(SeekFrom::Start(512)).is_ok()
        && f.read_exact(&mut sig).is_ok()
        && &sig == b"EFI PART"
}

async fn run_linux_qemu_bootstrap(
    ws: &oskit_image::LinuxBootstrapWorkspace,
    target_arch: &str,
    raw_vnc: Option<&str>,
) -> Result<()> {
    let host = HostPlatform::current().map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let (guest, arch) = if target_arch == "arm64" {
        (GuestPlatform::LinuxArm64, Arch::Arm64)
    } else {
        (GuestPlatform::LinuxAmd64, Arch::Amd64)
    };
    let plan = AccelPlan::resolve(host, guest).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let runtime = QemuRuntimePaths::discover();
    let qemu_bin = runtime
        .binary_for(arch)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?
        .path
        .clone();
    let boot = prepare_uefi_boot(&runtime, arch, &ws.work_dir)?;
    let vnc = resolve_bootstrap_vnc(raw_vnc)?;
    let cpus = std::thread::available_parallelism()
        .map(|n| (n.get() as u32).clamp(2, 8))
        .unwrap_or(4);
    let memory_mib = if ws.mode == LinuxBootstrapMode::LiveIso {
        4096u64
    } else {
        2048u64
    };
    let root_att = bootstrap_disk_attachment(
        ws.base_raw_path.clone(),
        ROOT_IOTHREAD_ID,
        ROOT_DISK_SERIAL,
        false,
        cpus,
    )?;

    let mut extra = Vec::new();
    if arch == Arch::Arm64 {
        extra.extend([
            "-device".to_string(),
            "qemu-xhci,id=instxhci".to_string(),
            "-drive".to_string(),
            format!(
                "if=none,id=cdseed,media=cdrom,readonly=on,file={}",
                escape_qemu_path(&ws.cidata_iso_path)
            ),
            "-device".to_string(),
            "usb-bot,id=botseed,bus=instxhci.0".to_string(),
            "-device".to_string(),
            "scsi-cd,bus=botseed.0,lun=0,drive=cdseed".to_string(),
        ]);
        if let Some(ref iso) = ws.install_iso {
            extra.extend([
                "-drive".to_string(),
                format!(
                    "if=none,id=cd0,media=cdrom,readonly=on,file={}",
                    escape_qemu_path(iso)
                ),
                "-device".to_string(),
                "usb-bot,id=bot0,bus=instxhci.0".to_string(),
                "-device".to_string(),
                "scsi-cd,id=instcd0,bus=bot0.0,lun=0,drive=cd0".to_string(),
            ]);
        }
    } else {
        extra.extend([
            "-drive".to_string(),
            format!(
                "if=none,id=cdseed,media=cdrom,readonly=on,file={}",
                escape_qemu_path(&ws.cidata_iso_path)
            ),
            "-device".to_string(),
            "ide-cd,bus=ide.1,drive=cdseed".to_string(),
        ]);
        if let Some(ref iso) = ws.install_iso {
            extra.extend([
                "-drive".to_string(),
                format!(
                    "if=none,id=cd0,media=cdrom,readonly=on,file={}",
                    escape_qemu_path(iso)
                ),
                "-device".to_string(),
                "ide-cd,id=instcd0,bus=ide.0,drive=cd0".to_string(),
            ]);
        }
    }

    if ws.mode == LinuxBootstrapMode::LiveIso
        && let (Some(k), Some(i)) = (&ws.extracted_kernel_path, &ws.extracted_initrd_path)
    {
        let console = if arch == Arch::Arm64 {
            "ttyAMA0,115200n8"
        } else {
            "ttyS0,115200n8"
        };
        extra.extend([
            "-kernel".to_string(),
            k.display().to_string(),
            "-initrd".to_string(),
            i.display().to_string(),
            "-append".to_string(),
            format!("autoinstall ds=nocloud console={console}"),
        ]);
    }

    let qmp_ep = bootstrap_qmp_endpoint(&ws.work_dir)?;
    let serial_log = ws.work_dir.join("serial.log");
    let stderr_log = ws.work_dir.join("stderr.log");
    let agent_ep = bootstrap_agent_endpoint(&ws.work_dir)?;
    let args = QemuCommandBuilder::new(plan, cpus, memory_mib)
        .no_reboot(true)
        .memory_mode(MemoryBackendMode::ColdRam)
        .storage(StorageLayout::Direct {
            root: Some(root_att),
            volumes: Vec::new(),
        })
        .boot(boot)
        .qmp(qmp_ep)
        .agent_serial(agent_ep)
        .serial_console(SerialConsole::File(serial_log.clone()))
        .share_dir(runtime.share_dir.clone())
        .vnc(vnc)
        .extra_args(extra)
        .build()
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;

    let label = match ws.mode {
        LinuxBootstrapMode::CloudImage => format!("linux-{target_arch} cloud-init seal"),
        LinuxBootstrapMode::LiveIso => format!("linux-{target_arch} autoinstall"),
    };
    eprintln!("[bootstrap] launching {} ({label})", qemu_bin.display());
    let _ = std::fs::write(&serial_log, b"");
    let stderr_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&stderr_log)
        .with_context(|| format!("open {}", stderr_log.display()))?;
    let mut child = tokio::process::Command::new(&qemu_bin)
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(stderr_file))
        .spawn()
        .with_context(|| format!("spawn {}", qemu_bin.display()))?;

    let status = tokio::time::timeout(Duration::from_secs(3600), child.wait())
        .await
        .map_err(|_| anyhow::anyhow!("{label} timed out after 1 hour"))??;
    if !status.success() {
        let tail = std::fs::read_to_string(&stderr_log).unwrap_or_default();
        bail!("{label} exited with {status}: {}", tail.trim());
    }
    let serial_text = String::from_utf8_lossy(&std::fs::read(&serial_log).unwrap_or_default()).into_owned();
    if serial_text.contains("[oskit-linux-bootstrap] FATAL:") {
        bail!("{label} failed during guest cloud-init setup; inspect {}", serial_log.display());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_windows_qemu_with_qmp_supervisor(
    qemu_bin: &Path,
    args: &[String],
    qmp_ep: &oskit_vmm::QmpEndpoint,
    base_raw_path: &Path,
    serial_log: &Path,
    stderr_log: &Path,
    label: &str,
    vnc_uri: Option<&str>,
) -> Result<()> {
    if let Some(uri) = vnc_uri {
        eprintln!("[bootstrap] {label} VNC display: {uri}");
    }
    eprintln!("[bootstrap] launching {} ({label})", qemu_bin.display());
    let _ = std::fs::write(serial_log, b"");
    let stderr_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(stderr_log)
        .with_context(|| format!("open {}", stderr_log.display()))?;
    let mut child = tokio::process::Command::new(qemu_bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(stderr_file))
        .spawn()
        .with_context(|| format!("spawn {}", qemu_bin.display()))?;

    let qmp_ep_bg = qmp_ep.clone();
    let base_bg = base_raw_path.to_path_buf();
    let screen_ppm = base_raw_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("screen.ppm");
    let serial_bg = serial_log.to_path_buf();
    let sup_task = tokio::spawn(async move {
        let Ok(qmp) =
            oskit_vmm::QmpClient::connect_endpoint(&qmp_ep_bg, Duration::from_secs(15)).await
        else {
            return;
        };
        let mut events = qmp.subscribe_events();
        let mut cd_ejected = false;
        let mut key_ticks = 0u32;
        let mut loop_ticks = 0u32;
        let mut serial_pos = 0usize;
        let mut tick = tokio::time::interval(Duration::from_millis(800));
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    loop_ticks = loop_ticks.wrapping_add(1);
                    if loop_ticks.is_multiple_of(20) {
                        let _ = qmp
                            .execute(
                                "screendump",
                                Some(serde_json::json!({
                                    "filename": screen_ppm.to_string_lossy()
                                })),
                            )
                            .await;
                    }
                    if let Ok(bytes) = std::fs::read(&serial_bg)
                        && bytes.len() > serial_pos
                    {
                        let chunk = String::from_utf8_lossy(&bytes[serial_pos..]);
                        serial_pos = bytes.len();
                        for line in chunk.lines() {
                            let t = line.trim();
                            if !t.is_empty() {
                                eprintln!("[bootstrap:serial] {t}");
                            }
                        }
                    }
                    // Answer retail `cdboot.efi` ("Press any key to boot from CD or DVD...")
                    // with harmless `.` keystrokes only while `base.raw` is still unpartitioned.
                    if !cd_ejected && key_ticks < 60 && !disk_has_gpt_header(&base_bg) {
                        key_ticks += 1;
                        let _ = qmp
                            .execute(
                                "send-key",
                                Some(serde_json::json!({
                                    "keys": [{ "type": "qcode", "data": "dot" }]
                                })),
                            )
                            .await;
                    }
                }
                ev = events.recv() => {
                    match ev {
                        Ok(oskit_vmm::QmpEvent::Other { ref event, .. }) if event == "RESET" => {
                            if !cd_ejected && disk_has_gpt_header(&base_bg) {
                                let _ = qmp
                                    .execute(
                                        "eject",
                                        Some(serde_json::json!({ "device": "cd0", "force": true })),
                                    )
                                    .await;
                                cd_ejected = true;
                                eprintln!("[bootstrap] WinPE install complete; ejected install ISO for first boot");
                            }
                        }
                        Ok(oskit_vmm::QmpEvent::Shutdown { .. }) | Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    let status = tokio::time::timeout(Duration::from_secs(7200), child.wait())
        .await
        .map_err(|_| anyhow::anyhow!("{label} timed out after 2 hours"))??;
    sup_task.abort();
    if !status.success() {
        let tail = std::fs::read_to_string(stderr_log).unwrap_or_default();
        bail!("{label} exited with {status}: {}", tail.trim());
    }
    let serial_text =
        String::from_utf8_lossy(&std::fs::read(serial_log).unwrap_or_default()).into_owned();
    if serial_text.contains("[oskit-setup] FATAL:") {
        bail!(
            "{label} guest setup reported FATAL error; inspect {}",
            serial_log.display()
        );
    }
    Ok(())
}

async fn run_macos_amd64_qemu_bootstrap(
    ws: &oskit_image::MacosAmd64BootstrapWorkspace,
    base_system_dmg: &Path,
    raw_vnc: Option<&str>,
) -> Result<()> {
    if !base_system_dmg.is_file() {
        bail!("BaseSystem.dmg not found: {}", base_system_dmg.display());
    }
    let host = HostPlatform::current().map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let plan = AccelPlan::resolve(host, GuestPlatform::MacosAmd64)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let runtime = QemuRuntimePaths::discover();
    let qemu_bin = runtime
        .binary_for(Arch::Amd64)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?
        .path
        .clone();
    let boot = prepare_uefi_boot(&runtime, Arch::Amd64, &ws.work_dir)?;
    let vnc = resolve_bootstrap_vnc(raw_vnc)?;
    let vnc_uri = vnc.as_ref().and_then(|v| v.to_uri().ok());
    let cpus = 4u32;
    let memory_mib = 6144u64;

    let root_att =
        bootstrap_disk_attachment(ws.base_raw_path.clone(), ROOT_IOTHREAD_ID, ROOT_DISK_SERIAL, false, cpus)?;
    let seed_att =
        bootstrap_disk_attachment(ws.agent_seed_path.clone(), VOLUME_IOTHREAD_ID, "oskit-seed", true, cpus)?;

    let raw_sibling = base_system_dmg.with_extension("raw");
    let (rec_file, rec_fmt) = if base_system_dmg
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("raw"))
    {
        (base_system_dmg.to_path_buf(), "raw")
    } else if raw_sibling.is_file() {
        (raw_sibling, "raw")
    } else {
        (base_system_dmg.to_path_buf(), "dmg")
    };

    let extra = vec![
        "-drive".to_string(),
        format!(
            "id=recovery,if=none,format={rec_fmt},readonly=on,file={}",
            escape_qemu_path(&rec_file)
        ),
        "-device".to_string(),
        "virtio-blk-pci,drive=recovery,bootindex=2".to_string(),
        "-netdev".to_string(),
        "user,id=instnet".to_string(),
        "-device".to_string(),
        "virtio-net-pci,netdev=instnet".to_string(),
    ];

    let serial_log = ws.work_dir.join("serial.log");
    let stderr_log = ws.work_dir.join("stderr.log");
    let agent_ep = bootstrap_agent_endpoint(&ws.work_dir)?;
    let mut args = QemuCommandBuilder::new(plan, cpus, memory_mib)
        .memory_mode(MemoryBackendMode::ColdRam)
        .storage(StorageLayout::Direct {
            root: Some(root_att),
            volumes: vec![seed_att],
        })
        .boot(boot)
        .opencore_esp(Some(ws.opencore_esp_path.clone()))
        .agent_serial(agent_ep)
        .serial_console(SerialConsole::File(serial_log))
        .share_dir(runtime.share_dir.clone())
        .vnc(vnc)
        .extra_args(extra)
        .build()
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    // Remove `-nic none` emitted when `networks` is empty since we attached `-netdev user,id=instnet`.
    if let Some(pos) = args.iter().position(|a| a == "-nic")
        && pos + 1 < args.len() && args[pos + 1] == "none" {
            args.drain(pos..=pos + 1);
        }

    run_qemu_bootstrap_until_exit(
        &qemu_bin,
        &args,
        &stderr_log,
        "macos-amd64 OpenCore recovery install",
        vnc_uri.as_deref(),
    )
    .await
}

fn discover_ipsw_restore_binary() -> Result<PathBuf> {
    let exe_name = if cfg!(windows) {
        "oskit-ipsw-restore.exe"
    } else {
        "oskit-ipsw-restore"
    };
    let mut candidates = Vec::new();
    if let Some(rt) = std::env::var_os("OSKIT_RUNTIME_DIR") {
        let rt_dir = PathBuf::from(rt);
        candidates.push(rt_dir.join("bin").join(exe_name));
        candidates.push(rt_dir.join(exe_name));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join(exe_name));
        for anc in dir.ancestors().take(4) {
            candidates.push(anc.join(".tmp/runtime/bin").join(exe_name));
            candidates.push(anc.join("tools/oskit-ipsw-restore/target/release").join(exe_name));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for anc in cwd.ancestors().take(4) {
            candidates.push(anc.join(".tmp/runtime/bin").join(exe_name));
            candidates.push(anc.join("tools/oskit-ipsw-restore/target/release").join(exe_name));
        }
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let h = PathBuf::from(home);
        candidates.push(h.join(".oskit/runtime/bin").join(exe_name));
    }
    for cand in candidates {
        if cand.is_file() {
            return Ok(cand);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(exe_name);
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    anyhow::bail!(
        "`{exe_name}` binary not found (checked OSKIT_RUNTIME_DIR/bin, .tmp/runtime/bin, ~/.oskit/runtime/bin, PATH)"
    )
}

#[allow(clippy::too_many_arguments)]
async fn bootstrap_macos_arm64_via_vmapple(
    ipsw_path: &Path,
    work_dir: &Path,
    disk_size_bytes: u64,
    cpus: u32,
    memory_mib: u64,
    agent_binary: Option<&Path>,
    target_tag: &str,
    warmup: bool,
    quiet_json: bool,
) -> Result<LocalImageImportRequest> {
    use oskit_store::{AioBackend, DiskCacheConfig, DiskCachePolicy, DiskFormat};
    use oskit_vmm::{
        AccelBackend, AccelPlan, Arch, BootConfig, GuestPlatform, HostPlatform, MacosArm64Policy,
        MemoryBackendMode, QemuCommandBuilder, QemuRuntimePaths, SerialConsole, StorageLayout,
    };

    let restore_bin = discover_ipsw_restore_binary()?;
    let restore_dir = work_dir.join("vmapple-restore");
    if restore_dir.exists() {
        std::fs::remove_dir_all(&restore_dir)
            .with_context(|| format!("failed cleaning {}", restore_dir.display()))?;
    }
    std::fs::create_dir_all(&restore_dir)?;

    let effective_disk_bytes = if disk_size_bytes >= 32 * 1024 * 1024 * 1024 {
        disk_size_bytes
    } else {
        64 * 1024 * 1024 * 1024
    };

    if !quiet_json {
        eprintln!(
            "Restoring IPSW {} -> {} via oskit-ipsw-restore ...",
            ipsw_path.display(),
            restore_dir.display()
        );
    }

    let mut cmd = tokio::process::Command::new(&restore_bin);
    cmd.arg("restore")
        .arg("--ipsw")
        .arg(ipsw_path)
        .arg("--out-dir")
        .arg(&restore_dir)
        .arg("--disk-size-bytes")
        .arg(effective_disk_bytes.to_string())
        .arg("--skip-setup-assistant")
        .arg("--json");
    if let Some(agent) = agent_binary.filter(|p| p.is_file()) {
        cmd.arg("--agent-bin").arg(agent);
    }
    let out = cmd
        .output()
        .await
        .with_context(|| format!("failed invoking {}", restore_bin.display()))?;
    if !out.status.success() {
        anyhow::bail!(
            "oskit-ipsw-restore failed (exit {:?}):\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout)
        .context("failed parsing oskit-ipsw-restore JSON metadata")?;

    let ecid = meta
        .get("ecid")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0x1234_5678_9abc_def0);
    let disk_path = PathBuf::from(
        meta.get("disk_path")
            .and_then(serde_json::Value::as_str)
            .context("missing disk_path in restore metadata")?,
    );
    let aux_trimmed_path = PathBuf::from(
        meta.get("aux_trimmed_path")
            .and_then(serde_json::Value::as_str)
            .context("missing aux_trimmed_path in restore metadata")?,
    );
    let bundle_tcg = PathBuf::from(
        meta.get("bundle_tcg")
            .and_then(serde_json::Value::as_str)
            .context("missing bundle_tcg in restore metadata")?,
    );
    let bundle_kvm = PathBuf::from(
        meta.get("bundle_kvm")
            .and_then(serde_json::Value::as_str)
            .context("missing bundle_kvm in restore metadata")?,
    );
    let bundle_firstboot_tcg = PathBuf::from(
        meta.get("bundle_firstboot_tcg")
            .and_then(serde_json::Value::as_str)
            .context("missing bundle_firstboot_tcg in restore metadata")?,
    );
    let bundle_firstboot_kvm = PathBuf::from(
        meta.get("bundle_firstboot_kvm")
            .and_then(serde_json::Value::as_str)
            .context("missing bundle_firstboot_kvm in restore metadata")?,
    );

    let host = HostPlatform::current().map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let runtime = QemuRuntimePaths::discover();
    let qemu_bin = runtime
        .binary_for(Arch::Arm64)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?
        .path
        .clone();
    let ambrosia_bios = runtime
        .share_dir
        .as_ref()
        .map(|d| d.join("ambrosia.bin"))
        .filter(|p| p.is_file())
        .context("`ambrosia.bin` not found in runtime share directory")?;

    let rootstock_supported = host == HostPlatform::LinuxAmd64
        && std::env::var("OSKIT_DISABLE_ROOTSTOCK").is_err()
        && !std::env::var("OSKIT_MACOS_ARM64_ACCEL")
            .ok()
            .is_some_and(|v| v.eq_ignore_ascii_case("tcg") || v.eq_ignore_ascii_case("mttcg"))
        && runtime
            .share_dir
            .as_ref()
            .is_some_and(|d| d.join("rootstock.bin").is_file())
        && std::process::Command::new(&qemu_bin)
            .arg("-L")
            .arg(runtime.share_dir.as_ref().unwrap())
            .args(["-machine", "none", "-accel", "rootstock,check=26.6.2"])
            .output()
            .is_ok_and(|o| o.status.success());

    let policy = if rootstock_supported {
        MacosArm64Policy::PreferRootstock
    } else {
        MacosArm64Policy::UniversalVmapple
    };
    let plan = AccelPlan::resolve_with_policy(host, GuestPlatform::MacosArm64, policy)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let firstboot_bundle = if matches!(plan.backend, AccelBackend::Kvm | AccelBackend::Whpx { .. })
    {
        bundle_firstboot_kvm.clone()
    } else {
        bundle_firstboot_tcg.clone()
    };

    // Run automated EACS first-boot + `finish-eacs` loop (max 3 attempts).
    for attempt in 1..=3 {
        if !quiet_json {
            eprintln!(
                "Running EACS first-boot (attempt {attempt}/3, accel={}) to initialize APFS Data volume ...",
                plan.backend.label()
            );
        }
        let cache_cfg = DiskCacheConfig::for_target(false, DiskCachePolicy::Persistent);
        let root_att = oskit_store::DiskAttachment {
            path: disk_path.clone(),
            format: DiskFormat::Raw,
            backing_path: None,
            virtual_size_bytes: effective_disk_bytes,
            iothread_id: oskit_store::ROOT_IOTHREAD_ID.to_string(),
            num_queues: 1,
            queue_size: 256,
            aio: AioBackend::Threads,
            cache_policy: DiskCachePolicy::Persistent,
            cache_config: cache_cfg,
            readonly: false,
            serial: oskit_store::ROOT_DISK_SERIAL.to_string(),
            write_cache: true,
            reflink_used: false,
        };
        let serial_log = restore_dir.join(format!("eacs-firstboot-{attempt}.serial.log"));
        let stderr_log = restore_dir.join(format!("eacs-firstboot-{attempt}.stderr.log"));
        let rs_store = rootstock_supported.then(|| restore_dir.join("rootstock-firstboot.cache"));
        let args = QemuCommandBuilder::new(plan.clone(), cpus.max(2), memory_mib.max(6144))
            .memory_mode(MemoryBackendMode::ColdRam)
            .storage(StorageLayout::Direct {
                root: Some(root_att),
                volumes: Vec::new(),
            })
            .boot(BootConfig::Vmapple {
                bios: ambrosia_bios.clone(),
                aux: aux_trimmed_path.clone(),
                config_bundle: Some(firstboot_bundle.clone()),
                ecid,
                serial: None,
            })
            .rootstock_store_path(rs_store)
            .serial_console(SerialConsole::File(serial_log.clone()))
            .share_dir(runtime.share_dir.clone())
            .no_reboot(true)
            .build()
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;

        let boot_res = run_qemu_bootstrap_until_exit(
            &qemu_bin,
            &args,
            &stderr_log,
            "macos-arm64 vmapple EACS first boot",
            None,
        )
        .await;
        let cut_short = boot_res.is_err();

        let fin_out = tokio::process::Command::new(&restore_bin)
            .arg("finish-eacs")
            .arg("--dir")
            .arg(&restore_dir)
            .args(if cut_short {
                vec!["--cut-short", "--json"]
            } else {
                vec!["--json"]
            })
            .output()
            .await
            .context("failed running `oskit-ipsw-restore finish-eacs`")?;
        if !fin_out.status.success() {
            anyhow::bail!(
                "`oskit-ipsw-restore finish-eacs` failed:\n{}",
                String::from_utf8_lossy(&fin_out.stderr).trim()
            );
        }
        let fin_json: serde_json::Value = serde_json::from_slice(&fin_out.stdout)
            .context("failed parsing finish-eacs JSON output")?;
        let status = fin_json
            .get("status")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        if status == "ready" {
            if !quiet_json {
                eprintln!("EACS Data volume initialized and LocalPolicy finalized.");
            }
            break;
        }
        if attempt == 3 {
            anyhow::bail!(
                "EACS first boot did not reach ready state after 3 attempts (last status: {status})"
            );
        }
    }

    Ok(LocalImageImportRequest {
        tag: target_tag.to_string(),
        base_raw_path: canonical_str(&disk_path)?,
        auxiliary_img_path: Some(canonical_str(&aux_trimmed_path)?),
        ambrosia_bundle_tcg_path: Some(canonical_str(&bundle_tcg)?),
        ambrosia_bundle_kvm_path: Some(canonical_str(&bundle_kvm)?),
        ecid: Some(ecid),
        boot_mode: Some("vmapple".to_string()),
        os: Some("macos".to_string()),
        arch: Some("arm64".to_string()),
        cpus: Some(cpus.max(2)),
        memory_mib: Some(memory_mib.max(6144)),
        auto_warmup: warmup,
        ..Default::default()
    })
}

pub async fn cmd_registry(
    paths: &OskitPaths,
    host_override: Option<&str>,
    sub: RegistryCommand,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    match sub {
        RegistryCommand::Insecure(RegistryInsecureCommand::Add { host_port }) => {
            let cfg = client.registry_insecure_add(&host_port).await?;
            println!("Insecure registries: {}", cfg.insecure_registries.join(", "));
        }
        RegistryCommand::Insecure(RegistryInsecureCommand::Rm { host_port }) => {
            let cfg = client.registry_insecure_remove(&host_port).await?;
            println!("Insecure registries: {}", cfg.insecure_registries.join(", "));
        }
        RegistryCommand::Insecure(RegistryInsecureCommand::Ls) => {
            let cfg = client.registry_config_get().await?;
            for entry in cfg.insecure_registries {
                println!("{entry}");
            }
        }
        RegistryCommand::Mirror(RegistryMirrorCommand::Add { upstream, mirror }) => {
            let cfg = client.registry_mirror_add(&upstream, &mirror).await?;
            println!("Configured registry mirrors: {}", cfg.mirrors.join(", "));
        }
        RegistryCommand::Mirror(RegistryMirrorCommand::Rm { upstream, mirror }) => {
            let cfg = client
                .registry_mirror_remove(&upstream, mirror.as_deref())
                .await?;
            println!("Configured registry mirrors: {}", cfg.mirrors.join(", "));
        }
        RegistryCommand::Mirror(RegistryMirrorCommand::Ls { json }) => {
            let cfg = client.registry_config_get().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&cfg.registry_mirrors)?);
            } else if !cfg.registry_mirrors.is_empty() {
                for (upstream, list) in &cfg.registry_mirrors {
                    for m in list {
                        println!("{upstream} -> {m}");
                    }
                }
            } else {
                for entry in cfg.mirrors {
                    println!("{entry}");
                }
            }
        }
    }
    Ok(0)
}

pub async fn cmd_storage(
    paths: &OskitPaths,
    host_override: Option<&str>,
    sub: StorageCommand,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    match sub {
        StorageCommand::Status { json } => {
            let st = client.storage_status().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("Root Dir:          {}", st.root_dir);
                println!("Reflink CoW:       {}", st.reflink_supported);
                println!("Images Allocated:  {}", format_human_bytes(st.images_bytes));
                println!("Snapshots (RAM):   {}", format_human_bytes(st.snapshots_bytes));
                println!("Volumes Allocated: {}", format_human_bytes(st.volumes_bytes));
                println!("Containers Disk:   {}", format_human_bytes(st.containers_bytes));
                println!("Filesystem Free:   {}", format_human_bytes(st.free_bytes));
            }
        }
        StorageCommand::Reclaim { volume, json } => {
            let rep = client.storage_reclaim(volume.as_deref()).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                for line in &rep.details {
                    println!("{line}");
                }
                println!(
                    "Reclaimed physical space: {}",
                    format_human_bytes(rep.reclaimed_bytes)
                );
            }
        }
    }
    Ok(0)
}

pub async fn cmd_provider(
    paths: &OskitPaths,
    host_override: Option<&str>,
    sub: ProviderCommand,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    match sub {
        ProviderCommand::Ls { json } => {
            let providers = client.list_providers().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&providers)?);
            } else if providers.is_empty() {
                println!("No external runtime providers discovered.");
                println!(
                    "Install `oskit-provider-<name>` executables under `~/.oskit/runtime/plugins` or set `OSKIT_PROVIDER_DIRS`."
                );
            } else {
                println!(
                    "{:<22} {:<10} {:<14} {:<28} {:<18} BINARY",
                    "NAME", "VERSION", "LICENSE", "PLATFORMS", "CAPABILITIES"
                );
                for p in providers {
                    let mut caps = Vec::new();
                    if p.supports_snapshots {
                        caps.push("snap");
                    }
                    if p.supports_port_forward {
                        caps.push("fwd");
                    }
                    if p.supports_file_sync {
                        caps.push("sync");
                    }
                    let cap_str = if caps.is_empty() {
                        "-".to_string()
                    } else {
                        caps.join(",")
                    };
                    println!(
                        "{:<22} {:<10} {:<14} {:<28} {:<18} {}",
                        p.name,
                        p.version,
                        p.license,
                        p.platforms.join(","),
                        cap_str,
                        p.binary_path
                    );
                }
            }
        }
    }
    Ok(0)
}

pub async fn cmd_doctor(
    paths: &OskitPaths,
    host_override: Option<&str>,
    json: bool,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let report = client.doctor().await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "OSKit Doctor — Platform: {} ({}) | Accel: {} | Healthy: {}",
            report.platform,
            report.arch,
            report.accelerator.as_deref().unwrap_or("none"),
            report.healthy
        );
        for chk in &report.checks {
            println!("  [{:<4}] {:<18} {}", chk.status.to_uppercase(), chk.name, chk.message);
            if let Some(ref hint) = chk.hint {
                println!("         Hint: {hint}");
            }
        }
    }
    Ok(if report.healthy { 0 } else { 1 })
}
