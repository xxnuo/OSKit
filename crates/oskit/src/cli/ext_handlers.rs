//! Volume, Network, System, Compose, Daemon, and OSKit VM extension CLI subcommands.

use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use oskit_client::{
    EventFilters, Ipam, IpamConfig, NetworkCreateRequest, Transport, VolumeCreateRequest,
    WarmupRequest,
};

use crate::api_types::{
    ContainerPruneResponse, ImagePruneResponse, LocalImageImportRequest, LocalImageImportResponse,
    NetworkPruneResponse,
};
use crate::cli::autostart::{
    connect_or_autostart, query_engine_status, start_daemon_background, stop_daemon,
};
use crate::cli::handlers::{
    cmd_images, format_human_bytes, is_json_format, parse_cli_filters, short_digest,
};
use crate::cli::{
    EngineCommand, ImageCommand, NetworkCommand, RegistryCommand, RegistryInsecureCommand,
    SnapshotCommand, StorageCommand, SystemCommand, VolumeCommand,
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
                println!("{:<14} {}", "DRIVER", "VOLUME NAME");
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
                println!("{:<16} {:<24} {:<12} {}", "NETWORK ID", "NAME", "DRIVER", "SCOPE");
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
            println!("{:<18} {:<10} {}", "TYPE", "TOTAL", "SIZE");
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
    }
    Ok(0)
}

pub async fn cmd_daemon(paths: OskitPaths, tcp: Option<SocketAddr>) -> Result<i32> {
    let cfg = DaemonConfig::from_paths(paths, tcp);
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
        let _ = tokio::signal::ctrl_c().await;
    }

    daemon.shutdown().await;
    Ok(0)
}

pub async fn cmd_warmup(
    paths: &OskitPaths,
    host_override: Option<&str>,
    image: &str,
    cpus: Option<u32>,
    memory_mib: Option<u64>,
    force: bool,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let resp = client
        .warmup_snapshot(&WarmupRequest {
            image: image.to_string(),
            cpus,
            memory_mib,
            force,
        })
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
                    "{:<18} {:<30} {:<6} {:<10} {:<12} {}",
                    "SNAPSHOT ID", "IMAGE", "CPUS", "RAM(MiB)", "DISK SIZE", "PLATFORM"
                );
                for s in list {
                    let plat = format!(
                        "{}/{}",
                        s.os.unwrap_or_else(|| "linux".to_string()),
                        s.arch.unwrap_or_else(|| "amd64".to_string())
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
        ImageCommand::Bootstrap {
            target,
            tag,
            arch,
            disk,
            kernel,
            warmup,
        } => {
            let norm_os = target.trim().to_ascii_lowercase();
            let target_arch = arch.unwrap_or_else(|| {
                if std::env::consts::ARCH == "aarch64" {
                    "arm64".to_string()
                } else {
                    "amd64".to_string()
                }
            });
            match norm_os.as_str() {
                "linux" => {
                    // Resolve explicit --disk or discover workspace `.tmp/base-linux-<arch>/base.raw`.
                    let resolved_disk = match disk {
                        Some(d) => d,
                        None => discover_workspace_base_linux(&target_arch).ok_or_else(|| {
                            anyhow::anyhow!(
                                "no local Linux base disk provided; pass `--disk <base.raw>` or run `templates/linux/bootstrap-rootfs.sh` first"
                            )
                        })?,
                    };
                    let resolved_kernel = kernel.or_else(|| {
                        resolved_disk
                            .parent()
                            .map(|p| p.join("vmlinuz"))
                            .filter(|p| p.is_file())
                    });
                    let target_tag =
                        tag.unwrap_or_else(|| format!("oskit/linux-base:{target_arch}"));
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
                    println!("Bootstrapped Linux base image `{target_tag}` -> {}", resp.id);
                }
                "windows" => {
                    println!("OSKit Windows Base Image Automated Preparation Workflow:");
                    println!("  1. Unattended answer file: templates/windows/autounattend.{target_arch}.xml");
                    println!("  2. VirtIO + Guest Agent installer: templates/windows/setup-oskit-agent.ps1");
                    println!("  3. Post-import CI recipe: templates/windows/OSKitfile.msvc-ci");
                    println!("  4. Once `base.raw` is prepared, register with:");
                    println!(
                        "     oskit image import-base --tag {} --disk <windows-base.raw> --os windows --arch {target_arch} --warmup",
                        tag.unwrap_or_else(|| format!("oskit/windows-base:{target_arch}"))
                    );
                }
                "macos" | "darwin" => {
                    println!("OSKit macOS Base Image Automated Preparation Workflow (Apple SLA compliant):");
                    if let Some(recipe_path) = discover_workspace_file("templates/macos/bootstrap-recipe.toml")
                        && let Ok(raw) = std::fs::read_to_string(&recipe_path)
                        && let Ok(parsed) = toml::from_str::<toml::Table>(&raw)
                    {
                        println!(
                            "  Loaded recipe: {} ({} sections)",
                            recipe_path.display(),
                            parsed.len()
                        );
                    }
                    println!("  1. IPSW / OpenCore recipe: templates/macos/bootstrap-recipe.toml");
                    println!("  2. Xcode CI image recipe:  templates/macos/OSKitfile.xcode-ci");
                    println!("  3. Once `base.raw` is prepared on Apple hardware, register with:");
                    println!(
                        "     oskit image import-base --tag {} --disk <macos-base.raw> --os macos --arch {target_arch}",
                        tag.unwrap_or_else(|| format!("oskit/macos-base:{target_arch}"))
                    );
                }
                other => bail!(
                    "unsupported bootstrap target `{other}` (expected `linux`, `windows`, or `macos`)"
                ),
            }
            Ok(0)
        }
    }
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
        StorageCommand::Reclaim { volume } => {
            let rep = client.storage_reclaim(volume.as_deref()).await?;
            for line in &rep.details {
                println!("{line}");
            }
            println!(
                "Reclaimed physical space: {}",
                format_human_bytes(rep.reclaimed_bytes)
            );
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
