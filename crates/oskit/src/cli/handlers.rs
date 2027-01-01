//! Docker-compatible CLI subcommand implementations (`run`, `exec`, `ps`, `logs`, `attach`,
//! `start/stop/restart/kill/pause/unpause/rm/wait`, `inspect`, `cp`, `images/pull/push/tag/rmi`,
//! `build`, `commit`).

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use oskit_client::{
    ClientError, ContainerCreateRequest, EndpointSettings, ExecCreateRequest, HostConfig,
    NetworkingConfig, OskitClient, PortBinding, StreamType, TarInput,
};
use oskit_store::parse_size_bytes;
use serde_json::{Value, json};

use crate::cli::autostart::connect_or_autostart;
use crate::cli::term::pump_interactive_stream;
use crate::cli::{
    AttachArgs, BuildArgs, CommitArgs, ExecArgs, ImagesArgs, LogsArgs, PsArgs, RunArgs, StatsArgs,
};
use crate::paths::OskitPaths;

fn build_create_request_from_run_args(args: &RunArgs, attach_io: bool) -> Result<ContainerCreateRequest> {
    let mut labels = HashMap::new();
    for item in &args.label {
        match item.split_once('=') {
            Some((k, v)) => {
                labels.insert(k.to_string(), v.to_string());
            }
            None => {
                labels.insert(item.clone(), String::new());
            }
        }
    }
    if args.ephemeral {
        labels.insert("io.oskit.ephemeral".to_string(), "true".to_string());
    }
    if args.forkable {
        labels.insert("io.oskit.forkable".to_string(), "true".to_string());
    }
    if args.mem_merge {
        labels.insert("io.oskit.mem_merge".to_string(), "true".to_string());
    }
    if let Some(ref vnc_spec) = args.vnc {
        labels.insert("io.oskit.vnc".to_string(), vnc_spec.clone());
    }
    if let Some(ref net_drv) = args.network_driver {
        labels.insert("io.oskit.network_driver".to_string(), net_drv.clone());
    }
    if let Some(ref tier) = args.tier {
        labels.insert("io.oskit.tier".to_string(), tier.clone());
    }

    let mut exposed_ports: HashMap<String, Value> = HashMap::new();
    let mut port_bindings: HashMap<String, Option<Vec<PortBinding>>> = HashMap::new();
    for pub_spec in &args.publish {
        let (container_key, binding) = parse_publish_flag(pub_spec)?;
        exposed_ports.insert(container_key.clone(), json!({}));
        port_bindings
            .entry(container_key)
            .or_insert_with(|| Some(Vec::new()))
            .as_mut()
            .expect("some")
            .push(binding);
    }

    let mut storage_opt = HashMap::new();
    for opt in &args.storage_opt {
        let Some((k, v)) = opt.split_once('=') else {
            bail!("invalid --storage-opt `{opt}` (expected key=value)");
        };
        storage_opt.insert(k.to_string(), v.to_string());
    }

    let nano_cpus = args.cpus.map(|c| (c * 1_000_000_000.0).round() as i64);
    let memory_bytes = match args.memory.as_deref() {
        Some(m) => Some(parse_size_bytes(m).with_context(|| format!("invalid --memory `{m}`"))? as i64),
        None => None,
    };

    let host_config = HostConfig {
        binds: (!args.volume.is_empty()).then(|| args.volume.clone()),
        port_bindings: (!port_bindings.is_empty()).then_some(port_bindings),
        network_mode: args.network.clone(),
        auto_remove: Some(args.rm),
        nano_cpus,
        memory: memory_bytes,
        storage_opt: (!storage_opt.is_empty()).then_some(storage_opt),
        ..Default::default()
    };

    let networking_config = if !args.network_alias.is_empty() {
        let net_name = args.network.as_deref().unwrap_or("bridge").to_string();
        let mut endpoints_config = HashMap::new();
        endpoints_config.insert(
            net_name,
            EndpointSettings {
                aliases: Some(args.network_alias.clone()),
                ..Default::default()
            },
        );
        Some(NetworkingConfig { endpoints_config })
    } else {
        None
    };

    let entrypoint = args.entrypoint.as_ref().map(|ep| {
        if ep.is_empty() {
            Vec::new()
        } else {
            vec![ep.clone()]
        }
    });

    Ok(ContainerCreateRequest {
        image: Some(args.image.clone()),
        cmd: (!args.command.is_empty()).then(|| args.command.clone()),
        entrypoint,
        env: (!args.env.is_empty()).then(|| args.env.clone()),
        working_dir: args.workdir.clone(),
        hostname: args.hostname.clone(),
        tty: Some(args.tty),
        open_stdin: Some(args.interactive),
        stdin_once: Some(args.interactive && !args.detach),
        attach_stdin: Some(args.interactive && attach_io),
        attach_stdout: Some(attach_io),
        attach_stderr: Some(attach_io),
        exposed_ports: (!exposed_ports.is_empty()).then_some(exposed_ports),
        labels: (!labels.is_empty()).then_some(labels),
        host_config: Some(host_config),
        networking_config,
        ..Default::default()
    })
}

pub async fn cmd_create(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: RunArgs,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let create_req = build_create_request_from_run_args(&args, false)?;
    let created = match client
        .create_container(
            args.name.as_deref(),
            args.platform.as_deref(),
            &create_req,
        )
        .await
    {
        Ok(c) => c,
        Err(ClientError::Api { status: 404, .. }) => {
            eprintln!("Unable to find image '{}' locally", args.image);
            pull_with_progress(&client, &args.image, args.platform.as_deref(), false).await?;
            client
                .create_container(
                    args.name.as_deref(),
                    args.platform.as_deref(),
                    &create_req,
                )
                .await?
        }
        Err(e) => return Err(e.into()),
    };
    println!("{}", created.id);
    Ok(0)
}

pub async fn cmd_run(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: RunArgs,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let attach_io = !args.detach;
    let create_req = build_create_request_from_run_args(&args, attach_io)?;

    let created = match client
        .create_container(
            args.name.as_deref(),
            args.platform.as_deref(),
            &create_req,
        )
        .await
    {
        Ok(c) => c,
        Err(ClientError::Api { status: 404, .. }) => {
            eprintln!("Unable to find image '{}' locally", args.image);
            pull_with_progress(&client, &args.image, args.platform.as_deref(), false).await?;
            client
                .create_container(
                    args.name.as_deref(),
                    args.platform.as_deref(),
                    &create_req,
                )
                .await?
        }
        Err(e) => return Err(e.into()),
    };
    let cid = created.id;

    if args.detach {
        client.start_container(&cid).await?;
        println!("{cid}");
        return Ok(0);
    }

    // Foreground run: attach BEFORE start so zero early stdout bytes are lost, and register
    // `/wait` concurrently so `--rm` containers still yield their exact exit code!
    let hijacked = client.attach_container(&cid, args.tty).await?;
    let wait_client = client.clone();
    let cid_wait = cid.clone();
    let wait_fut = tokio::spawn(async move { wait_client.wait_container(&cid_wait).await });

    client.start_container(&cid).await?;

    let resize_client = client.clone();
    let cid_resize = cid.clone();
    pump_interactive_stream(hijacked, args.interactive, args.tty, move |cols, rows| {
        let rc = resize_client.clone();
        let id = cid_resize.clone();
        async move {
            let _ = rc.resize_container_tty(&id, cols, rows).await;
        }
    })
    .await?;

    let wait_resp = wait_fut.await??;
    Ok(wait_resp.status_code as i32)
}

pub async fn cmd_exec(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: ExecArgs,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let req = ExecCreateRequest {
        attach_stdin: Some(args.interactive && !args.detach),
        attach_stdout: Some(!args.detach),
        attach_stderr: Some(!args.detach),
        tty: Some(args.tty),
        env: (!args.env.is_empty()).then(|| args.env.clone()),
        cmd: args.command,
        user: args.user,
        working_dir: args.workdir,
        ..Default::default()
    };

    let created = client.create_exec(&args.container, &req).await?;
    if args.detach {
        let _ = client.start_exec(&created.id, true, args.tty).await?;
        return Ok(0);
    }

    let stream = client.start_exec(&created.id, false, args.tty).await?;
    let resize_client = client.clone();
    let eid = created.id.clone();
    pump_interactive_stream(stream, args.interactive, args.tty, move |cols, rows| {
        let rc = resize_client.clone();
        let id = eid.clone();
        async move {
            let _ = rc.resize_exec(&id, cols, rows).await;
        }
    })
    .await?;

    let mut inspect = client.inspect_exec(&created.id).await?;
    for _ in 0..100 {
        if !inspect.running {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        inspect = client.inspect_exec(&created.id).await?;
    }
    Ok(inspect.exit_code.unwrap_or(0) as i32)
}

pub async fn cmd_ps(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: PsArgs,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let filter_map = parse_cli_filters(&args.filters)?;
    let list = client
        .list_containers(
            args.all,
            (!filter_map.is_empty()).then_some(&filter_map),
        )
        .await?;

    if args.quiet {
        for c in list {
            println!("{}", &c.id[..c.id.len().min(12)]);
        }
        return Ok(0);
    }

    if is_json_format(args.format.as_deref()) {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(0);
    }

    println!(
        "{:<14} {:<26} {:<22} {:<16} NAMES",
        "CONTAINER ID", "IMAGE", "COMMAND", "STATUS"
    );
    for c in list {
        let short_id = &c.id[..c.id.len().min(12)];
        let img = truncate_cell(&c.image, 24);
        let cmd = truncate_cell(&format!("\"{}\"", c.command), 20);
        let status = truncate_cell(&c.status, 14);
        let names: Vec<&str> = c
            .names
            .iter()
            .map(|n| n.trim_start_matches('/'))
            .collect();
        println!(
            "{:<14} {:<26} {:<22} {:<16} {}",
            short_id,
            img,
            cmd,
            status,
            names.join(",")
        );
    }
    Ok(0)
}

pub async fn cmd_logs(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: LogsArgs,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let mut stream = client
        .container_logs_with_opts(
            &args.container,
            args.follow,
            true,
            true,
            args.tail.as_deref(),
            args.since.as_deref(),
            args.until.as_deref(),
            args.timestamps,
        )
        .await?;

    while let Some(item) = stream.next().await {
        let frame = item?;
        match frame.stream {
            StreamType::Stderr => {
                let mut err = io::stderr().lock();
                err.write_all(&frame.data)?;
                err.flush()?;
            }
            _ => {
                let mut out = io::stdout().lock();
                out.write_all(&frame.data)?;
                out.flush()?;
            }
        }
    }
    Ok(0)
}

pub async fn cmd_attach(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: AttachArgs,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let inspect = client.inspect_container(&args.container).await?;
    let tty = inspect
        .config
        .as_ref()
        .and_then(|c| c.tty)
        .unwrap_or(false);
    let stream = client.attach_container(&inspect.id, tty).await?;

    let rc = client.clone();
    let cid = inspect.id.clone();
    pump_interactive_stream(stream, !args.no_stdin, tty, move |cols, rows| {
        let c = rc.clone();
        let id = cid.clone();
        async move {
            let _ = c.resize_container_tty(&id, cols, rows).await;
        }
    })
    .await?;

    let wait_resp = client.wait_container(&inspect.id).await?;
    Ok(wait_resp.status_code as i32)
}

pub async fn cmd_containers_simple(
    paths: &OskitPaths,
    host_override: Option<&str>,
    containers: &[String],
    op: &str,
    timeout: Option<u64>,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    for c in containers {
        let res = match op {
            "start" => client.start_container(c).await,
            "stop" => client.stop_container(c, timeout).await,
            "restart" => client.restart_container(c, timeout).await,
            "pause" => client.pause_container(c).await,
            "unpause" => client.unpause_container(c).await,
            _ => Ok(()),
        };
        match res {
            Ok(()) | Err(ClientError::Api { status: 304, .. }) => println!("{c}"),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(0)
}

pub async fn cmd_kill(
    paths: &OskitPaths,
    host_override: Option<&str>,
    containers: &[String],
    signal: Option<&str>,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    for c in containers {
        client.kill_container(c, signal).await?;
        println!("{c}");
    }
    Ok(0)
}

pub async fn cmd_rm(
    paths: &OskitPaths,
    host_override: Option<&str>,
    containers: &[String],
    force: bool,
    volumes: bool,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    for c in containers {
        client.remove_container(c, force, volumes).await?;
        println!("{c}");
    }
    Ok(0)
}

pub async fn cmd_wait(
    paths: &OskitPaths,
    host_override: Option<&str>,
    containers: &[String],
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    for c in containers {
        let resp = client.wait_container(c).await?;
        println!("{}", resp.status_code);
    }
    Ok(0)
}

pub async fn cmd_rename(
    paths: &OskitPaths,
    host_override: Option<&str>,
    container: &str,
    new_name: &str,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    client.rename_container(container, new_name).await?;
    Ok(0)
}

pub async fn cmd_stats(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: StatsArgs,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let target_ids: Vec<String> = if args.containers.is_empty() {
        client
            .list_containers(false, None)
            .await?
            .into_iter()
            .map(|c| c.id)
            .collect()
    } else {
        args.containers.clone()
    };

    let json_mode = is_json_format(args.format.as_deref());
    let format_mib = |b: u64| format!("{:.1}MiB", (b as f64) / (1024.0 * 1024.0));
    let print_table = |rows: &[oskit_client::ContainerStats]| {
        println!(
            "{:<14} {:<20} {:<10} {:<22} {:<8}",
            "CONTAINER ID", "NAME", "CPU %", "MEM USAGE / LIMIT", "PIDS"
        );
        for st in rows {
            let short_id = &st.id[..st.id.len().min(12)];
            let name = truncate_cell(st.name.trim_start_matches('/'), 18);
            let cpu_delta = st
                .cpu_stats
                .cpu_usage
                .total_usage
                .saturating_sub(st.precpu_stats.cpu_usage.total_usage);
            let sys_delta = st
                .cpu_stats
                .system_cpu_usage
                .saturating_sub(st.precpu_stats.system_cpu_usage);
            let cpu_pct = if sys_delta > 0 && st.cpu_stats.online_cpus > 0 {
                (cpu_delta as f64 / sys_delta as f64) * (st.cpu_stats.online_cpus as f64) * 100.0
            } else {
                0.0
            };
            let mem_str = format!(
                "{} / {}",
                format_mib(st.memory_stats.usage),
                format_mib(st.memory_stats.limit)
            );
            let pids = st.pids_stats.current.unwrap_or(0);
            println!(
                "{:<14} {:<20} {:<10} {:<22} {:<8}",
                short_id,
                name,
                format!("{cpu_pct:.2}%"),
                mem_str,
                pids
            );
        }
    };

    if args.no_stream {
        let mut snapshots = Vec::with_capacity(target_ids.len());
        for cid in &target_ids {
            snapshots.push(client.container_stats(cid).await?);
        }
        if json_mode {
            for st in &snapshots {
                println!("{}", serde_json::to_string(st)?);
            }
        } else {
            print_table(&snapshots);
        }
        return Ok(0);
    }

    if target_ids.len() == 1 {
        let mut stream = client.container_stats_stream(&target_ids[0]).await?;
        while let Some(item) = stream.next().await {
            let st = item?;
            if json_mode {
                println!("{}", serde_json::to_string(&st)?);
            } else {
                print_table(&[st]);
            }
        }
        return Ok(0);
    }

    loop {
        let mut snapshots = Vec::with_capacity(target_ids.len());
        for cid in &target_ids {
            if let Ok(st) = client.container_stats(cid).await {
                snapshots.push(st);
            }
        }
        if json_mode {
            for st in &snapshots {
                println!("{}", serde_json::to_string(st)?);
            }
        } else {
            print_table(&snapshots);
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    Ok(0)
}

pub async fn cmd_inspect(
    paths: &OskitPaths,
    host_override: Option<&str>,
    names: &[String],
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let mut results: Vec<Value> = Vec::with_capacity(names.len());

    for name in names {
        if let Ok(c) = client.inspect_container(name).await {
            results.push(serde_json::to_value(c)?);
            continue;
        }
        if let Ok(img) = client.inspect_image(name).await {
            results.push(serde_json::to_value(img)?);
            continue;
        }
        if let Ok(vol) = client.inspect_volume(name).await {
            results.push(serde_json::to_value(vol)?);
            continue;
        }
        if let Ok(net) = client.inspect_network(name).await {
            results.push(serde_json::to_value(net)?);
            continue;
        }
        bail!("Error: No such object: {name}");
    }

    println!("{}", serde_json::to_string_pretty(&results)?);
    Ok(0)
}

fn split_guest_parent_and_name(guest_path: &str) -> (&str, &str) {
    let trimmed = guest_path.trim_end_matches(['/', '\\']);
    if let Some(idx) = trimmed.rfind(['/', '\\']) {
        let sep = &trimmed[idx..idx + 1];
        let left = &trimmed[..idx];
        let name = &trimmed[idx + 1..];
        let parent = if left.is_empty() {
            sep
        } else if left.len() == 2 && left.as_bytes()[1] == b':' {
            // Preserve Windows drive root `C:\`
            &trimmed[..idx + 1]
        } else {
            left
        };
        (parent, name)
    } else {
        (".", trimmed)
    }
}

pub async fn cmd_cp(
    paths: &OskitPaths,
    host_override: Option<&str>,
    src: &str,
    dest: &str,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let src_parts = split_cp_endpoint(src);
    let dst_parts = split_cp_endpoint(dest);

    match (src_parts, dst_parts) {
        (Some((cid, vm_src)), None) => {
            let dst_path = Path::new(dest);
            let tar_bytes = client.get_archive(cid, vm_src).await?;
            if dest.ends_with('/') || dest.ends_with('\\') || dst_path.is_dir() {
                oskit_client::archive::unpack_tar_to_dir(tar_bytes, dst_path).await?;
            } else {
                oskit_client::archive::unpack_tar_to_path(tar_bytes, dst_path).await?;
            }
        }
        (None, Some((cid, vm_dst))) => {
            let src_path = Path::new(src);
            let explicit_dir = vm_dst.ends_with('/')
                || vm_dst.ends_with('\\')
                || vm_dst == "."
                || vm_dst == "/";
            let remote_is_dir = if explicit_dir {
                true
            } else {
                client
                    .stat_archive_is_dir(cid, vm_dst)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(false)
            };
            if remote_is_dir {
                client.copy_to_vm(cid, src_path, vm_dst).await?;
            } else {
                let (parent_dir, target_name) = split_guest_parent_and_name(vm_dst);
                if target_name.is_empty() {
                    client.copy_to_vm(cid, src_path, vm_dst).await?;
                } else {
                    let tar_bytes =
                        oskit_client::archive::pack_path_with_name(src_path, target_name).await?;
                    client.put_archive(cid, parent_dir, tar_bytes).await?;
                }
            }
        }
        _ => bail!("cp requires exactly one `<container>:<path>` endpoint and one host path"),
    }
    Ok(0)
}

pub async fn cmd_images(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: ImagesArgs,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let list = client.list_images(args.all).await?;

    if args.quiet {
        for img in list {
            println!("{}", short_digest(&img.id));
        }
        return Ok(0);
    }

    if is_json_format(args.format.as_deref()) {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(0);
    }

    println!(
        "{:<34} {:<16} {:<16} SIZE",
        "REPOSITORY", "TAG", "IMAGE ID"
    );
    for img in list {
        let short_id = short_digest(&img.id);
        let size_str = format_human_bytes(img.size.max(0) as u64);
        let tags = img
            .repo_tags
            .unwrap_or_else(|| vec!["<none>:<none>".to_string()]);
        for rt in tags {
            let (repo, tag) = split_repo_and_tag(&rt);
            println!("{:<34} {:<16} {:<16} {}", repo, tag, short_id, size_str);
        }
    }
    Ok(0)
}

pub async fn cmd_pull(
    paths: &OskitPaths,
    host_override: Option<&str>,
    image: &str,
    platform: Option<&str>,
    flatten: bool,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    pull_with_progress(&client, image, platform, flatten).await?;
    Ok(0)
}

async fn pull_with_progress(
    client: &OskitClient,
    image: &str,
    platform: Option<&str>,
    flatten: bool,
) -> Result<()> {
    let mut stream = client
        .pull_image_with_opts(image, None, platform, None, flatten)
        .await?;
    while let Some(item) = stream.next().await {
        let prog = item?;
        if let Some(err) = prog.error {
            bail!("{err}");
        }
        if let Some(status) = prog.status {
            if let Some(id) = prog.id {
                println!("{id}: {status}");
            } else {
                println!("{status}");
            }
        }
    }
    Ok(())
}

pub async fn cmd_push(
    paths: &OskitPaths,
    host_override: Option<&str>,
    image: &str,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let mut stream = client.push_image(image, None, None).await?;
    while let Some(item) = stream.next().await {
        let prog = item?;
        if let Some(err) = prog.error {
            bail!("{err}");
        }
        if let Some(status) = prog.status {
            println!("{status}");
        }
    }
    Ok(0)
}

pub async fn cmd_tag(
    paths: &OskitPaths,
    host_override: Option<&str>,
    source: &str,
    target: &str,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let (repo, tag) = split_repo_and_tag(target);
    client.tag_image(source, repo, Some(tag)).await?;
    Ok(0)
}

pub async fn cmd_rmi(
    paths: &OskitPaths,
    host_override: Option<&str>,
    images: &[String],
    force: bool,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    for img in images {
        let entries = client.remove_image(img, force).await?;
        for entry in entries {
            if let Some(u) = entry.get("Untagged").and_then(Value::as_str) {
                println!("Untagged: {u}");
            }
            if let Some(d) = entry.get("Deleted").and_then(Value::as_str) {
                println!("Deleted: {d}");
            }
        }
    }
    Ok(0)
}

pub async fn cmd_build(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: BuildArgs,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let mut bargs = HashMap::new();
    for kv in &args.build_args {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("invalid --build-arg `{kv}` (expected KEY=VAL)"))?;
        bargs.insert(k.to_string(), v.to_string());
    }

    let rel_dockerfile = match args.file.as_deref() {
        Some(f) => {
            let fp = Path::new(f);
            let canon_ctx = std::fs::canonicalize(&args.context).ok();
            let canon_f = std::fs::canonicalize(fp).ok();
            if let (Some(c_ctx), Some(c_f)) = (canon_ctx.as_ref(), canon_f.as_ref())
                && let Ok(rel) = c_f.strip_prefix(c_ctx)
            {
                Some(rel.to_string_lossy().replace('\\', "/"))
            } else if let Ok(rel) = fp.strip_prefix(&args.context) {
                Some(rel.to_string_lossy().replace('\\', "/"))
            } else {
                Some(f.to_string())
            }
        }
        None => None,
    };

    let primary_tag = args.tags.first().map(String::as_str);
    let mut stream = client
        .build_image_with_flatten(
            TarInput::Path(args.context.clone()),
            rel_dockerfile.as_deref(),
            primary_tag,
            args.platform.as_deref(),
            (!bargs.is_empty()).then_some(&bargs),
            args.no_cache,
            args.squash,
            args.flatten,
        )
        .await?;

    let mut built_id: Option<String> = None;
    while let Some(item) = stream.next().await {
        let prog = item?;
        if let Some(err) = prog.error {
            bail!("{err}");
        }
        if let Some(ref aux) = prog.aux
            && let Some(id) = aux.get("ID").and_then(Value::as_str)
        {
            built_id = Some(id.to_string());
        }
        if let Some(s) = prog.stream {
            print!("{s}");
            let _ = io::stdout().flush();
        }
    }

    if let Some(ref id) = built_id
        && args.tags.len() > 1
    {
        for extra_tag in &args.tags[1..] {
            let (repo, tag) = split_repo_and_tag(extra_tag);
            client.tag_image(id, repo, Some(tag)).await?;
        }
    }
    Ok(0)
}

pub async fn cmd_commit(
    paths: &OskitPaths,
    host_override: Option<&str>,
    args: CommitArgs,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let (repo, tag) = match args.repository.as_deref() {
        Some(r) => {
            let (rp, tg) = split_repo_and_tag(r);
            (Some(rp), Some(tg))
        }
        None => (None, None),
    };
    let change_refs: Vec<&str> = args.changes.iter().map(String::as_str).collect();
    let resp = client
        .commit_container_with_flatten(
            &args.container,
            repo,
            tag,
            args.message.as_deref(),
            (!change_refs.is_empty()).then_some(&change_refs),
            args.squash,
            args.flatten,
        )
        .await?;
    println!("{}", resp.id);
    Ok(0)
}

pub async fn cmd_save(
    paths: &OskitPaths,
    host_override: Option<&str>,
    images: &[String],
    output: Option<&Path>,
) -> Result<i32> {
    use tokio::io::AsyncWriteExt;

    if output.is_none() && io::IsTerminal::is_terminal(&io::stdout()) {
        bail!("cowardly refusing to save to a terminal. Use the -o flag or redirect");
    }

    let client = connect_or_autostart(paths, host_override).await?;
    let mut stream = client.save_images_stream(images).await?;

    if let Some(out_path) = output {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut file = tokio::fs::File::create(out_path)
            .await
            .with_context(|| format!("failed creating output file `{}`", out_path.display()))?;
        while let Some(chunk) = stream.next().await {
            let bytes = chunk?;
            file.write_all(&bytes).await?;
        }
        file.flush().await?;
    } else {
        let mut out = tokio::io::stdout();
        while let Some(chunk) = stream.next().await {
            let bytes = chunk?;
            out.write_all(&bytes).await?;
        }
        out.flush().await?;
    }
    Ok(0)
}

pub async fn cmd_load(
    paths: &OskitPaths,
    host_override: Option<&str>,
    input: Option<&Path>,
    quiet: bool,
) -> Result<i32> {
    let client = connect_or_autostart(paths, host_override).await?;
    let mut stream = if let Some(in_path) = input {
        let file = tokio::fs::File::open(in_path)
            .await
            .with_context(|| format!("failed opening archive `{}`", in_path.display()))?;
        client.load_images_stream(file, quiet).await?
    } else {
        client
            .load_images_stream(tokio::io::stdin(), quiet)
            .await?
    };

    while let Some(item) = stream.next().await {
        let prog = item?;
        if let Some(err) = prog.error {
            bail!("{err}");
        }
        if let Some(s) = prog.stream {
            print!("{s}");
            let _ = io::stdout().flush();
        } else if let Some(st) = prog.status {
            println!("{st}");
        }
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// Parsing & Formatting Helpers
// ---------------------------------------------------------------------------

fn parse_publish_flag(raw: &str) -> Result<(String, PortBinding)> {
    let (ports_part, proto) = match raw.rsplit_once('/') {
        Some((p, pr)) => (p, pr.to_ascii_lowercase()),
        None => (raw, "tcp".to_string()),
    };
    let segs: Vec<&str> = ports_part.split(':').collect();
    let (host_ip, host_port, guest_port) = match segs.as_slice() {
        [gp] => ("0.0.0.0", "0", *gp),
        [hp, gp] => ("0.0.0.0", *hp, *gp),
        [hip, hp, gp] => (*hip, *hp, *gp),
        _ => bail!("invalid -p/--publish spec `{raw}`"),
    };
    let gp_num: u16 = guest_port
        .parse()
        .with_context(|| format!("invalid container port in `{raw}`"))?;
    Ok((
        format!("{gp_num}/{proto}"),
        PortBinding {
            host_ip: Some(host_ip.to_string()),
            host_port: Some(host_port.to_string()),
        },
    ))
}

pub(crate) fn parse_cli_filters(raw_filters: &[String]) -> Result<HashMap<String, Vec<String>>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for item in raw_filters {
        let Some((k, v)) = item.split_once('=') else {
            bail!("invalid --filter `{item}` (expected key=value)");
        };
        map.entry(k.to_string()).or_default().push(v.to_string());
    }
    Ok(map)
}

pub(crate) fn is_json_format(fmt: Option<&str>) -> bool {
    fmt.is_some_and(|f| {
        let t = f.trim();
        t.eq_ignore_ascii_case("json") || t.contains("json .")
    })
}

fn split_cp_endpoint(arg: &str) -> Option<(&str, &str)> {
    let bytes = arg.as_bytes();
    // Ignore Windows drive letters (`C:\...`).
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return None;
    }
    if arg.starts_with('/') || arg.starts_with("./") || arg.starts_with("../") {
        return None;
    }
    let (container, path) = arg.split_once(':')?;
    if container.is_empty() || path.is_empty() {
        return None;
    }
    Some((container, path))
}

pub(crate) fn split_repo_and_tag(image: &str) -> (&str, &str) {
    let last_slash = image.rfind('/').map(|i| i + 1).unwrap_or(0);
    if let Some(rel_colon) = image[last_slash..].rfind(':') {
        let idx = last_slash + rel_colon;
        (&image[..idx], &image[idx + 1..])
    } else {
        (image, "latest")
    }
}

pub(crate) fn short_digest(id: &str) -> &str {
    let hex = id.strip_prefix("sha256:").unwrap_or(id);
    &hex[..hex.len().min(12)]
}

pub(crate) fn format_human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn truncate_cell(s: &str, max_width: usize) -> String {
    if s.chars().count() <= max_width {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max_width.saturating_sub(3)).collect();
        format!("{prefix}...")
    }
}
