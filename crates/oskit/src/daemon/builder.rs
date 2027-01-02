//! Declarative `OSKitfile` / `Dockerfile` VM image builder backing `POST /build`.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use oskit_client::{BuildProgress, ErrorDetail};
use oskit_image::{
    CopySpec, DeltaImportRequest, ImageRecord, ImageRef, Instruction, LocalImportRequest,
    PackOptions, PullOptions, RegistryClient, ShellOrExec, VmImageConfig,
    apply_instruction_to_config, parse_oskitfile_with_args, plan_build,
};
use oskit_net::{StreamServerHandle, VirtualNetwork, VmEndpointConfig};
use oskit_proto::{ArchiveCompression, ExecStartRequest, NetConfig};
use oskit_store::{OverlayStrategy, clone_or_fallback, convert_qcow2_to_raw, unseal_writable};
use oskit_vmm::{ExecOutput, RunningVm};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::api_types::WarmupRequest;
use crate::daemon::engine::OskitEngine;
use crate::daemon::http::StreamBodyReader;

pub(crate) struct BuildVmSession {
    vm: RunningVm,
    ephemeral: bool,
    stream_handle: Option<StreamServerHandle>,
    attached_net: Option<(Arc<VirtualNetwork>, String)>,
}

impl BuildVmSession {
    async fn prepare_for_disk_export(&mut self, is_darwin: bool) -> Result<(), String> {
        if let Some(agent) = self.vm.agent().cloned() {
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                agent.trim_fs(vec!["/".to_string()]),
            )
            .await;
            let _ = tokio::time::timeout(Duration::from_secs(5), agent.sync_fs()).await;
            if is_darwin {
                let _ = tokio::time::timeout(
                    Duration::from_secs(5),
                    run_guest_quiet(
                        &agent,
                        &[
                            "/bin/sh",
                            "-c",
                            "sync; nohup /sbin/shutdown -h now >/dev/null 2>&1 </dev/null &",
                        ],
                    ),
                )
                .await;
            }
        }
        if is_darwin {
            self.vm
                .stop(Duration::from_secs(40))
                .await
                .map_err(|e| format!("failed shutting down macOS build VM cleanly for APFS commit: {e}"))
        } else {
            self.vm
                .pause()
                .await
                .map_err(|e| format!("failed pausing build VM for disk export: {e}"))
        }
    }

    pub(crate) async fn kill(&mut self) {
        let inst_dir = self.vm.instance_dir().to_path_buf();
        let _ = self.vm.kill().await;
        if let Some(h) = self.stream_handle.take() {
            h.shutdown().await;
        }
        if let Some((vnet, vm_id)) = self.attached_net.take() {
            vnet.detach_vm(&vm_id).await;
        }
        if !self.ephemeral && inst_dir.exists() {
            if let Ok(disk) = find_instance_disk_path(&inst_dir) {
                let _ = unseal_writable(&disk);
            }
            let _ = fs::remove_dir_all(&inst_dir);
        }
    }
}

impl std::ops::Deref for BuildVmSession {
    type Target = RunningVm;
    fn deref(&self) -> &Self::Target {
        &self.vm
    }
}

impl std::ops::DerefMut for BuildVmSession {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.vm
    }
}

pub struct BuildRequestParams {
    pub dockerfile: Option<String>,
    pub tags: Vec<String>,
    pub platform: Option<String>,
    pub build_args: HashMap<String, String>,
    pub no_cache: bool,
    pub squash: bool,
    pub flatten: bool,
}

pub async fn run_build_pipeline(
    engine: Arc<OskitEngine>,
    params: BuildRequestParams,
    mut body_reader: StreamBodyReader,
    tx: mpsc::Sender<Bytes>,
) {
    let build_id = Uuid::new_v4().simple().to_string();
    let work_dir = engine.paths.builds_dir().join(&build_id);
    let context_dir = work_dir.join("context");

    let result = execute_build_inner(
        &engine,
        &build_id,
        &params,
        &mut body_reader,
        &work_dir,
        &context_dir,
        &tx,
    )
    .await;
    engine
        .cleanup_build_sessions_with_prefix(&format!("build-{}", &build_id[..build_id.len().min(12)]))
        .await;
    if let Err(err_msg) = result {
        send_progress(
            &tx,
            &BuildProgress {
                error: Some(err_msg.clone()),
                error_detail: Some(ErrorDetail {
                    code: Some(1),
                    message: Some(err_msg),
                }),
                ..Default::default()
            },
        )
        .await;
    }

    let _ = fs::remove_dir_all(&work_dir);
}

async fn execute_build_inner(
    engine: &Arc<OskitEngine>,
    build_id: &str,
    params: &BuildRequestParams,
    body_reader: &mut StreamBodyReader,
    work_dir: &Path,
    context_dir: &Path,
    tx: &mpsc::Sender<Bytes>,
) -> Result<(), String> {
    fs::create_dir_all(context_dir).map_err(|e| format!("failed creating build dir: {e}"))?;

    // 1. Stream context tar archive asynchronously with large buffering to disk and unpack safely.
    let tar_path = work_dir.join("context.tar");
    {
        let tar_file = tokio::fs::File::create(&tar_path)
            .await
            .map_err(|e| format!("failed creating context.tar: {e}"))?;
        let mut writer = tokio::io::BufWriter::with_capacity(256 * 1024, tar_file);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = body_reader
                .read(&mut buf)
                .await
                .map_err(|e| format!("failed reading build context stream: {e}"))?;
            if n == 0 {
                break;
            }
            writer
                .write_all(&buf[..n])
                .await
                .map_err(|e| format!("failed writing context.tar: {e}"))?;
        }
        writer
            .flush()
            .await
            .map_err(|e| format!("failed flushing context.tar: {e}"))?;
    }

    let tp = tar_path.clone();
    let cd = context_dir.to_path_buf();
    tokio::task::spawn_blocking(move || unpack_context_tar(&tp, &cd))
        .await
        .map_err(|e| format!("untar worker failed: {e}"))??;
    let _ = fs::remove_file(&tar_path);

    // 2. Locate OSKitfile / Dockerfile.
    let df_rel = match params.dockerfile.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(explicit) => explicit.to_string(),
        None => {
            if context_dir.join("OSKitfile").is_file() {
                "OSKitfile".to_string()
            } else {
                "Dockerfile".to_string()
            }
        }
    };
    let df_path = context_dir.join(df_rel.trim_start_matches('/'));
    let df_text = fs::read_to_string(&df_path)
        .map_err(|e| format!("cannot read `{df_rel}` in build context: {e}"))?;

    let sorted_args: BTreeMap<String, String> = params
        .build_args
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let oskitfile = parse_oskitfile_with_args(&df_text, &sorted_args)
        .map_err(|e| format!("failed parsing `{df_rel}`: {e}"))?;

    // Track completed stages (`stage_name_or_index -> image_id`) for multi-stage builds.
    let mut stage_outputs: HashMap<String, String> = HashMap::new();
    let mut final_image_id = String::new();
    let total_stages = oskitfile.stages.len();

    for stage_idx in 0..total_stages {
        let stage = &oskitfile.stages[stage_idx];
        send_stream_line(
            tx,
            &format!(
                "Stage {}/{}: FROM {}{}",
                stage_idx + 1,
                total_stages,
                stage.base_image,
                stage
                    .name
                    .as_ref()
                    .map(|n| format!(" AS {n}"))
                    .unwrap_or_default()
            ),
        )
        .await;

        // Resolve base image (from previous stage, local ImageDb, or remote Registry).
        let base_lookup = stage_outputs
            .get(&stage.base_image)
            .cloned()
            .unwrap_or_else(|| stage.base_image.clone());

        let base_record = match engine.image_db.inspect(&base_lookup) {
            Ok(rec) => rec,
            Err(_) => {
                send_stream_line(
                    tx,
                    &format!("Pulling missing base image {} ...", stage.base_image),
                )
                .await;
                let parsed_ref = ImageRef::parse(&stage.base_image)
                    .map_err(|e| format!("invalid base image `{}`: {e}", stage.base_image))?;
                let reg_client = RegistryClient::from_db(&engine.image_db)
                    .map_err(|e| format!("registry client init failed: {e}"))?;
                let mut pull_opts = PullOptions {
                    flatten: params.flatten,
                    ..PullOptions::default()
                };
                if let Some(plat_str) = stage.platform.as_deref().or(params.platform.as_deref()) {
                    pull_opts.platform = Some(
                        oskit_image::Platform::parse(plat_str)
                            .map_err(|e| format!("invalid platform `{plat_str}`: {e}"))?,
                    );
                }
                reg_client
                    .pull(&engine.image_db, &parsed_ref, pull_opts)
                    .await
                    .map_err(|e| format!("failed pulling base image `{}`: {e}", stage.base_image))?
            }
        };

        let plan = plan_build(
            &oskitfile,
            Some(stage_idx),
            &base_record.id,
            &base_record.config,
            context_dir,
            &sorted_args,
        )
        .map_err(|e| format!("build planning failed: {e}"))?;

        let mut active_record = base_record;
        let mut current_cfg = active_record.config.clone();
        let build_vm_key = format!("build-{}-{stage_idx}", &build_id[..build_id.len().min(12)]);
        let mut builder_vm: Option<Arc<tokio::sync::Mutex<Option<BuildVmSession>>>> = None;
        let mut wants_warmup = false;
        let mut last_cache_key: Option<String> = None;
        let squash_this_stage = params.squash && (stage_idx + 1 == total_stages);

        for (step_pos, step) in plan.steps.iter().enumerate() {
            if engine.is_shutting_down() {
                if let Some(slot) = builder_vm.take() {
                    engine.unregister_build_session(&build_vm_key).await;
                    if let Some(mut sess) = slot.lock().await.take() {
                        sess.kill().await;
                    }
                }
                return Err("daemon is shutting down; build aborted".to_string());
            }
            send_stream_line(
                tx,
                &format!(
                    "Step {}/{}: {}",
                    step_pos + 1,
                    plan.steps.len(),
                    describe_instruction(&step.instruction)
                ),
            )
            .await;

            if matches!(step.instruction, Instruction::WarmupSnapshot) {
                wants_warmup = true;
                last_cache_key = Some(step.cache_key.clone());
                continue;
            }

            // Fast-forward zero-VM step cache hits across any number of prior cached RUN/COPY steps.
            if !params.no_cache
                && builder_vm.is_none()
                && let Ok(Some(cached_id)) = engine.image_db.get_build_cache(&step.cache_key)
                && let Ok(cached_rec) = engine.image_db.inspect(&cached_id)
            {
                send_stream_line(tx, &format!(" ---> Using cache {}", short_id(&cached_rec.id)))
                    .await;
                active_record = cached_rec;
                current_cfg = active_record.config.clone();
                last_cache_key = Some(step.cache_key.clone());
                continue;
            }

            let needs_vm = matches!(
                step.instruction,
                Instruction::Copy(_) | Instruction::Add(_) | Instruction::Run(_)
            );

            if !needs_vm {
                apply_instruction_to_config(&mut current_cfg, &step.instruction);
                last_cache_key = Some(step.cache_key.clone());
                continue;
            }

            // Ensure ephemeral builder VM is booted (`cache.no-flush=on`) from `active_record`
            // and attached to the default `bridge` network so `RUN` commands have full DNS/NAT
            // and `host.oskit.internal` connectivity.
            if builder_vm.is_none() {
                send_stream_line(tx, " ---> Booting ephemeral build VM ...").await;
                let vm_id = format!("build-{}-{stage_idx}", &build_id[..12]);
                let is_darwin_guest = current_cfg.os.eq_ignore_ascii_case("darwin");
                let vm_ephemeral = !is_darwin_guest;
                let mut spec = engine
                    .build_vm_spec_for_image(
                        &vm_id,
                        &active_record,
                        current_cfg.defaults.cpus,
                        current_cfg.defaults.memory_mib,
                        Some(current_cfg.defaults.disk_gb.saturating_mul(1024 * 1024 * 1024)),
                        vm_ephemeral,
                    )
                    .map_err(|e| format!("failed preparing build VM spec: {e}"))?;
                spec.overlay_strategy = OverlayStrategy::Auto;

                let mut stream_handle: Option<StreamServerHandle> = None;
                let mut attached_net: Option<(Arc<VirtualNetwork>, String)> = None;
                if let Some(vnet) = engine.net_mgr.get_network("bridge") {
                    let b = hex::decode(&build_id[..build_id.len().min(6)])
                        .unwrap_or_else(|_| vec![1, 2, 3]);
                    let mac = [
                        0x02,
                        0x4F,
                        0x42,
                        b.first().copied().unwrap_or(1),
                        b.get(1).copied().unwrap_or(2),
                        b.get(2).copied().unwrap_or(3).wrapping_add(stage_idx as u8),
                    ];
                    if let Ok(vm_att) = vnet.attach_vm(VmEndpointConfig {
                        vm_id: vm_id.clone(),
                        name: vm_id.clone(),
                        mac,
                        ip: None,
                        aliases: Vec::new(),
                    }) {
                        let target_is_linux = current_cfg.os.eq_ignore_ascii_case("linux");
                        let ip = vm_att.ip();
                        let prefix_len = vm_att.subnet().prefix_len();
                        let gw = vm_att.gateway_ip();
                        let mac_str = format!(
                            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                        );

                        let inst_dir = engine.vm_mgr.instances_dir().join(&vm_id);
                        let _ = fs::create_dir_all(&inst_dir);
                        let mut bound_backend = None;
                        #[cfg(unix)]
                        {
                            let direct_sock = inst_dir.join("net0.sock");
                            let sock = if direct_sock.as_os_str().len() < 95 {
                                direct_sock
                            } else {
                                engine
                                    .paths
                                    .run_dir()
                                    .join(format!("b{}-{stage_idx}.s", &build_id[..8]))
                            };
                            if sock.as_os_str().len() < 95
                                && let Ok((backend, handle)) = vm_att.serve_unix_stream(&sock)
                            {
                                stream_handle = Some(handle);
                                bound_backend = Some(backend);
                            }
                        }
                        if bound_backend.is_none()
                            && let Ok((backend, handle)) = vm_att.serve_tcp_stream(0).await
                        {
                            stream_handle = Some(handle);
                            bound_backend = Some(backend);
                        }
                        if let Some(backend) = bound_backend {
                            spec.networks.push(backend);
                            spec.guest_net_config = Some(NetConfig {
                                iface: target_is_linux.then(|| "eth0".to_string()),
                                mac: Some(mac_str),
                                ip_cidr: Some(format!("{ip}/{prefix_len}")),
                                gateway: Some(gw.to_string()),
                                dns: vec![gw.to_string()],
                                mtu: Some(vm_att.mtu() as u32),
                            });
                            attached_net = Some((vnet, vm_id.clone()));
                        } else {
                            vnet.detach_vm(&vm_id).await;
                        }
                    }
                }

                // Always cold-boot image builder VMs (`boot_cold`) rather than restoring a warm
                // RAM snapshot whose in-memory filesystem driver state (`vmstate.bin`) diverged
                // from `base.raw` during `warmup`, ensuring exported disk layers have 100%
                // consistent on-disk filesystem metadata (critical for macOS APFS + Ambrosia).
                let vm = match engine.vm_mgr.boot_cold(spec).await {
                    Ok(v) => v,
                    Err(e) => {
                        if let Some(h) = stream_handle.take() {
                            h.shutdown().await;
                        }
                        if let Some((vnet, vid)) = attached_net.take() {
                            vnet.detach_vm(&vid).await;
                        }
                        return Err(format!("failed booting build VM: {e}"));
                    }
                };
                let slot = Arc::new(tokio::sync::Mutex::new(Some(BuildVmSession {
                    vm,
                    ephemeral: vm_ephemeral,
                    stream_handle,
                    attached_net,
                })));
                engine
                    .register_build_session(build_vm_key.clone(), Arc::clone(&slot))
                    .await;
                builder_vm = Some(slot);
            }

            let vm_slot = Arc::clone(builder_vm.as_ref().expect("builder_vm initialized"));
            let mut vm_guard = vm_slot.lock().await;
            let Some(vm) = vm_guard.as_mut() else {
                return Err("build VM terminated by daemon shutdown".to_string());
            };
            let agent = vm
                .agent()
                .cloned()
                .ok_or_else(|| "build VM guest agent is unavailable".to_string())?;

            match &step.instruction {
                Instruction::Copy(spec) | Instruction::Add(spec) => {
                    let copy_tar_path = work_dir.join(format!("copy-{stage_idx}-{step_pos}.tar"));
                    let ctx_dir = context_dir.to_path_buf();
                    let spec_clone = spec.clone();
                    let workdir_clone = current_cfg.runtime.workdir.clone();
                    let tar_out = copy_tar_path.clone();
                    let dst_dir = tokio::task::spawn_blocking(move || {
                        build_copy_tar_file(&ctx_dir, &spec_clone, &workdir_clone, &tar_out)
                    })
                    .await
                    .map_err(|e| format!("COPY tar worker failed: {e}"))??;

                    // Ensure target directory exists inside guest before extracting archive.
                    if current_cfg.os == "windows" {
                        let win_dir = dst_dir.replace('/', "\\");
                        let cmd_line = format!("if not exist \"{win_dir}\" mkdir \"{win_dir}\"");
                        let _ = run_guest_quiet(&agent, &["cmd.exe", "/C", &cmd_line]).await;
                    } else {
                        let _ = run_guest_quiet(&agent, &["mkdir", "-p", &dst_dir]).await;
                    }

                    let put_res = async {
                        let file = tokio::fs::File::open(&copy_tar_path)
                            .await
                            .map_err(|e| format!("open staged COPY tar: {e}"))?;
                        let reader = tokio::io::BufReader::with_capacity(256 * 1024, file);
                        agent
                            .put_archive(&dst_dir, ArchiveCompression::None, reader)
                            .await
                            .map_err(|e| format!("COPY/ADD to `{dst_dir}` failed: {e}"))
                    }
                    .await;
                    let _ = fs::remove_file(&copy_tar_path);
                    if let Err(e) = put_res {
                        let _ = vm.kill().await;
                        return Err(e);
                    }
                }
                Instruction::Run(cmd_form) => {
                    let cmd_vec = match cmd_form {
                        ShellOrExec::Shell(s) => {
                            if current_cfg.os == "windows" {
                                vec!["cmd.exe".to_string(), "/C".to_string(), s.clone()]
                            } else {
                                vec!["/bin/sh".to_string(), "-c".to_string(), s.clone()]
                            }
                        }
                        ShellOrExec::Exec(v) => v.clone(),
                    };
                    let env_pairs = parse_env_pairs(&current_cfg.runtime.env);
                    let mut handle = match agent
                        .exec_start(&ExecStartRequest {
                            cmd: cmd_vec.clone(),
                            env: env_pairs,
                            workdir: current_cfg.runtime.workdir.clone(),
                            user: current_cfg.runtime.user.clone(),
                            tty: false,
                            cols: 120,
                            rows: 40,
                            stdin: false,
                        })
                        .await
                    {
                        Ok(h) => h,
                        Err(e) => {
                            let _ = vm.kill().await;
                            return Err(format!("RUN exec_start failed: {e}"));
                        }
                    };

                    while let Some(chunk) = handle.output_rx.recv().await {
                        let bytes = match chunk {
                            ExecOutput::Stdout(b) | ExecOutput::Stderr(b) => b,
                        };
                        let text = String::from_utf8_lossy(&bytes).into_owned();
                        send_progress(
                            tx,
                            &BuildProgress {
                                stream: Some(text),
                                ..Default::default()
                            },
                        )
                        .await;
                    }

                    let exit = match handle.wait().await {
                        Ok(st) => st,
                        Err(e) => {
                            let _ = vm.kill().await;
                            return Err(format!("RUN wait failed: {e}"));
                        }
                    };
                    if exit.exit_code != 0 {
                        let _ = vm.kill().await;
                        return Err(format!(
                            "The command `{}` returned a non-zero code: {}",
                            cmd_vec.join(" "),
                            exit.exit_code
                        ));
                    }
                }
                other => {
                    apply_instruction_to_config(&mut current_cfg, other);
                }
            }
            apply_instruction_to_config(&mut current_cfg, &step.instruction);
            last_cache_key = Some(step.cache_key.clone());

            let has_more_steps = step_pos + 1 < plan.steps.len();
            let more_vm_steps = plan.steps[step_pos + 1..].iter().any(|s| {
                matches!(
                    s.instruction,
                    Instruction::Copy(_) | Instruction::Add(_) | Instruction::Run(_)
                )
            });

            // Per-step incremental delta cache export (`sync_fs()` + `pause()` -> delta -> `unpause()`).
            let is_darwin_stage = current_cfg.os.eq_ignore_ascii_case("darwin");
            if !params.no_cache
                && has_more_steps
                && active_record.manifest.is_oskit_vm()
                && (!is_darwin_stage || !more_vm_steps)
            {
                if is_darwin_stage {
                    if let Err(e) = vm.prepare_for_disk_export(true).await {
                        let _ = vm.kill().await;
                        return Err(e);
                    }
                } else {
                    if !more_vm_steps {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            agent.trim_fs(vec!["/".to_string()]),
                        )
                        .await;
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(5), agent.sync_fs()).await;
                    if let Err(e) = vm.pause().await {
                        let _ = vm.kill().await;
                        return Err(format!("failed pausing build VM for step cache export: {e}"));
                    }
                }
                let inst_disk = match find_instance_disk_path(vm.instance_dir()) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = vm.kill().await;
                        return Err(e);
                    }
                };
                let step_rec = match export_delta_step_image(
                    &engine.image_db,
                    &active_record.id,
                    None,
                    current_cfg.clone(),
                    Some(inst_disk),
                    active_record.boot_dir.clone(),
                    params.flatten,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = vm.kill().await;
                        return Err(e);
                    }
                };
                let _ = engine.image_db.set_build_cache(&step.cache_key, &step_rec.id);
                active_record = step_rec;

                if more_vm_steps {
                    if let Err(e) = vm.unpause().await {
                        let _ = vm.kill().await;
                        drop(vm_guard);
                        engine.unregister_build_session(&build_vm_key).await;
                        return Err(format!("failed resuming build VM after step cache export: {e}"));
                    }
                } else {
                    if let Some(mut finished_vm) = vm_guard.take() {
                        finished_vm.kill().await;
                    }
                    drop(vm_guard);
                    builder_vm = None;
                    engine.unregister_build_session(&build_vm_key).await;
                }
            }
        }

        // 3. Finalize stage image if modified (either VM still holds unexported changes, `--squash` requested, or metadata config changed).
        let stage_tag = select_stage_tag(params, stage_idx, total_stages, build_id)?;
        let stage_image_id = if let Some(slot) = builder_vm.take() {
            engine.unregister_build_session(&build_vm_key).await;
            let Some(mut vm) = slot.lock().await.take() else {
                return Err("build VM terminated by daemon shutdown".to_string());
            };
            let is_darwin_stage = plan.final_config.os.eq_ignore_ascii_case("darwin");
            send_stream_line(tx, " ---> Trimming & syncing guest filesystem ...").await;
            if let Err(e) = vm.prepare_for_disk_export(is_darwin_stage).await {
                let _ = vm.kill().await;
                return Err(e);
            }

            let inst_dir = vm.instance_dir().to_path_buf();
            let imported = if squash_this_stage || !active_record.manifest.is_oskit_vm() {
                let staged_raw = work_dir.join(format!("stage-{stage_idx}.raw"));
                let export_res = export_instance_disk_to_raw(&inst_dir, &staged_raw).await;
                let _ = vm.kill().await;
                export_res?;

                let db = engine.image_db.clone();
                let cfg = plan.final_config.clone();
                let boot_dir = active_record.boot_dir.clone();
                let sr = staged_raw.clone();
                let st = stage_tag.clone();
                let res = tokio::task::spawn_blocking(move || {
                    db.import_local_raw_image(LocalImportRequest {
                        tag: st,
                        config: cfg,
                        raw_path: sr,
                        boot_dir,
                        pack_options: PackOptions::default(),
                        seal_readonly: true,
                    })
                })
                .await
                .map_err(|e| format!("commit worker failed: {e}"))?
                .map_err(|e| format!("failed committing squashed VM image: {e}"));
                let _ = fs::remove_file(&staged_raw);
                res?
            } else {
                let inst_disk = match find_instance_disk_path(&inst_dir) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = vm.kill().await;
                        return Err(e);
                    }
                };
                let export_res = export_delta_step_image(
                    &engine.image_db,
                    &active_record.id,
                    Some(stage_tag.clone()),
                    plan.final_config.clone(),
                    Some(inst_disk),
                    active_record.boot_dir.clone(),
                    params.flatten,
                )
                .await;
                let _ = vm.kill().await;
                export_res?
            };

            if !params.no_cache
                && let Some(ref ck) = last_cache_key
            {
                let _ = engine.image_db.set_build_cache(ck, &imported.id);
            }
            imported.id
        } else if squash_this_stage {
            let base_raw = engine
                .resolve_image_base_raw(&active_record)
                .map_err(|e| format!("missing base raw disk: {e}"))?;
            let db = engine.image_db.clone();
            let cfg = plan.final_config.clone();
            let boot_dir = active_record.boot_dir.clone();
            let st = stage_tag.clone();
            let imported = tokio::task::spawn_blocking(move || {
                db.import_local_raw_image(LocalImportRequest {
                    tag: st,
                    config: cfg,
                    raw_path: base_raw,
                    boot_dir,
                    pack_options: PackOptions::default(),
                    seal_readonly: true,
                })
            })
            .await
            .map_err(|e| format!("squash worker failed: {e}"))?
            .map_err(|e| format!("failed committing squashed VM image: {e}"))?;
            if !params.no_cache
                && let Some(ref ck) = last_cache_key
            {
                let _ = engine.image_db.set_build_cache(ck, &imported.id);
            }
            imported.id
        } else if current_cfg != active_record.config {
            let imported = if active_record.manifest.is_oskit_vm() {
                export_delta_step_image(
                    &engine.image_db,
                    &active_record.id,
                    Some(stage_tag.clone()),
                    plan.final_config.clone(),
                    None,
                    active_record.boot_dir.clone(),
                    params.flatten,
                )
                .await?
            } else {
                let base_raw = engine
                    .resolve_image_base_raw(&active_record)
                    .map_err(|e| format!("missing base raw disk: {e}"))?;
                engine
                    .image_db
                    .import_local_raw_image(LocalImportRequest {
                        tag: stage_tag.clone(),
                        config: plan.final_config.clone(),
                        raw_path: base_raw,
                        boot_dir: active_record.boot_dir.clone(),
                        pack_options: PackOptions::default(),
                        seal_readonly: true,
                    })
                    .map_err(|e| format!("failed saving metadata-updated image: {e}"))?
            };
            if !params.no_cache
                && let Some(ref ck) = last_cache_key
            {
                let _ = engine.image_db.set_build_cache(ck, &imported.id);
            }
            imported.id
        } else {
            let _ = engine.image_db.tag(&active_record.id, &stage_tag);
            active_record.id.clone()
        };

        stage_outputs.insert(stage_idx.to_string(), stage_image_id.clone());
        if let Some(ref name) = stage.name {
            stage_outputs.insert(name.clone(), stage_image_id.clone());
        }

        if stage_idx + 1 == total_stages {
            // Apply all requested `-t` tags to the final stage image.
            for tag_str in &params.tags {
                let parsed = ImageRef::parse(tag_str)
                    .map_err(|e| format!("invalid tag `{tag_str}`: {e}"))?;
                engine
                    .image_db
                    .tag(&stage_image_id, &parsed)
                    .map_err(|e| format!("failed tagging `{tag_str}`: {e}"))?;
                send_stream_line(tx, &format!("Successfully tagged {}", parsed.canonical())).await;
            }
            // Remove temporary internal build tag if user supplied explicit tags.
            if !params.tags.is_empty() {
                let temp_tag = format!("oskit-build-tmp:{build_id}-{stage_idx}");
                let _ = engine.image_db.remove(&temp_tag, false);
            }

            if wants_warmup || plan.final_config.runtime.auto_warmup_snapshot {
                send_stream_line(
                    tx,
                    " ---> Capturing SharedRam CoW warmup snapshot (WARMUP SNAPSHOT) ...",
                )
                .await;
                let warmup_resp = engine
                    .warmup_image(WarmupRequest {
                        image: stage_image_id.clone(),
                        cpus: Some(plan.final_config.defaults.cpus),
                        memory_mib: Some(plan.final_config.defaults.memory_mib),
                        force: true,
                    })
                    .await
                    .map_err(|e| format!("WARMUP SNAPSHOT failed: {e}"))?;
                send_stream_line(
                    tx,
                    &format!(" ---> Warmup snapshot ready: {}", warmup_resp.snapshot_id),
                )
                .await;
            }

            final_image_id = stage_image_id;
        }
    }

    send_progress(
        tx,
        &BuildProgress {
            aux: Some(json!({ "ID": final_image_id })),
            ..Default::default()
        },
    )
    .await;
    send_stream_line(tx, &format!("Successfully built {}", short_id(&final_image_id))).await;
    Ok(())
}

pub(crate) fn find_instance_disk_path(inst_dir: &Path) -> Result<PathBuf, String> {
    let qcow2_candidate = inst_dir.join("instance.qcow2");
    if qcow2_candidate.is_file() {
        return Ok(qcow2_candidate);
    }
    let raw_candidate = inst_dir.join("instance.raw");
    if raw_candidate.is_file() {
        return Ok(raw_candidate);
    }
    Err(format!(
        "no writable instance disk found in {}",
        inst_dir.display()
    ))
}

async fn export_delta_step_image(
    image_db: &oskit_image::ImageDb,
    parent_id: &str,
    tag: Option<ImageRef>,
    config: VmImageConfig,
    modified_disk_path: Option<PathBuf>,
    boot_dir: Option<PathBuf>,
    flatten: bool,
) -> Result<ImageRecord, String> {
    let db = image_db.clone();
    let pid = parent_id.to_string();
    tokio::task::spawn_blocking(move || {
        db.import_delta_image_with_opts(
            DeltaImportRequest {
                parent_ref_or_id: pid,
                tag,
                config,
                modified_disk_path,
                boot_dir,
                pack_options: PackOptions::default(),
                seal_readonly: true,
            },
            flatten,
        )
    })
    .await
    .map_err(|e| format!("delta export worker failed: {e}"))?
    .map_err(|e| format!("failed exporting delta VM image: {e}"))
}

pub(crate) async fn export_instance_disk_to_raw(
    inst_dir: &Path,
    dest_raw: &Path,
) -> Result<(), String> {
    let raw_candidate = inst_dir.join("instance.raw");
    let qcow2_candidate = inst_dir.join("instance.qcow2");
    let dst = dest_raw.to_path_buf();

    if raw_candidate.is_file() {
        tokio::task::spawn_blocking(move || {
            clone_or_fallback(&raw_candidate, &dst)
                .and_then(|_| unseal_writable(&dst))
                .map_err(|e| format!("failed cloning instance.raw: {e}"))
        })
        .await
        .map_err(|e| format!("disk export task failed: {e}"))?
    } else if qcow2_candidate.is_file() {
        tokio::task::spawn_blocking(move || {
            convert_qcow2_to_raw(&qcow2_candidate, &dst)
                .map_err(|e| format!("failed converting instance.qcow2 to raw: {e}"))
        })
        .await
        .map_err(|e| format!("qcow2 convert task failed: {e}"))?
    } else {
        Err(format!(
            "no writable instance disk found in {}",
            inst_dir.display()
        ))
    }
}

fn select_stage_tag(
    params: &BuildRequestParams,
    stage_idx: usize,
    total_stages: usize,
    build_id: &str,
) -> Result<ImageRef, String> {
    if stage_idx + 1 == total_stages
        && let Some(first_tag) = params.tags.first()
    {
        return ImageRef::parse(first_tag).map_err(|e| format!("invalid tag `{first_tag}`: {e}"));
    }
    ImageRef::parse(&format!("oskit-build-tmp:{build_id}-{stage_idx}"))
        .map_err(|e| e.to_string())
}

fn unpack_context_tar(tar_path: &Path, dst_dir: &Path) -> Result<(), String> {
    let file = File::open(tar_path).map_err(|e| format!("open context.tar: {e}"))?;
    let mut archive = tar::Archive::new(file);
    let entries = archive
        .entries()
        .map_err(|e| format!("read tar entries: {e}"))?;
    for item in entries {
        let mut entry = item.map_err(|e| format!("tar entry error: {e}"))?;
        let raw_path = entry
            .path()
            .map_err(|e| format!("tar entry path error: {e}"))?;
        let mut clean = PathBuf::new();
        for comp in raw_path.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(p) => clean.push(p),
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(format!("unsafe path in build context tar: {}", raw_path.display()));
                }
            }
        }
        if clean.as_os_str().is_empty() {
            continue;
        }
        let target = dst_dir.join(&clean);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        entry
            .unpack(&target)
            .map_err(|e| format!("unpack `{}`: {e}", target.display()))?;
    }
    Ok(())
}

fn is_windows_abs_path(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':') || p.starts_with("\\\\")
}

fn resolve_guest_path(dest: &str, workdir: &Option<String>) -> String {
    if dest.starts_with('/') || is_windows_abs_path(dest) {
        dest.replace('\\', "/")
    } else {
        let base = workdir.as_deref().unwrap_or("/").replace('\\', "/");
        let trimmed_base = base.trim_end_matches('/');
        let rel = dest
            .trim_start_matches("./")
            .trim_start_matches(".\\")
            .replace('\\', "/");
        if trimmed_base.is_empty() {
            format!("/{rel}")
        } else {
            format!("{trimmed_base}/{rel}")
        }
    }
}

fn build_copy_tar_file(
    context_dir: &Path,
    spec: &CopySpec,
    workdir: &Option<String>,
    tar_out_path: &Path,
) -> Result<String, String> {
    let full_dest = resolve_guest_path(&spec.destination, workdir);
    let dest_is_dir_hint =
        spec.destination.ends_with('/') || spec.sources.len() > 1 || spec.destination == ".";

    let chmod_mode = spec
        .chmod
        .as_deref()
        .and_then(|s| u32::from_str_radix(s.trim_start_matches('0'), 8).ok());

    let out_file =
        File::create(tar_out_path).map_err(|e| format!("create staged COPY tar: {e}"))?;
    let mut writer = BufWriter::with_capacity(256 * 1024, out_file);
    let dst_dir: String;
    {
        let mut builder = tar::Builder::new(&mut writer);
        builder.follow_symlinks(false);

        if spec.sources.len() == 1 && !dest_is_dir_hint {
            let src_rel = spec.sources[0].trim_start_matches('/');
            let src_path = if src_rel.is_empty() || src_rel == "." {
                context_dir.to_path_buf()
            } else {
                context_dir.join(src_rel)
            };
            let meta = fs::symlink_metadata(&src_path)
                .map_err(|e| format!("COPY source `{}` not found: {e}", spec.sources[0]))?;
            if meta.is_dir() {
                dst_dir = normalize_guest_dir(&full_dest);
                builder
                    .append_dir_all(".", &src_path)
                    .map_err(|e| format!("pack COPY dir: {e}"))?;
            } else {
                let (parent, name) = split_guest_parent_and_name(&full_dest);
                dst_dir = parent;
                append_file_to_tar(&mut builder, &src_path, &name, chmod_mode)?;
            }
        } else {
            dst_dir = normalize_guest_dir(&full_dest);
            for raw_src in &spec.sources {
                let src_rel = raw_src.trim_start_matches('/');
                let src_path = if src_rel.is_empty() || src_rel == "." {
                    context_dir.to_path_buf()
                } else {
                    context_dir.join(src_rel)
                };
                let meta = fs::symlink_metadata(&src_path)
                    .map_err(|e| format!("COPY source `{raw_src}` not found: {e}"))?;
                if meta.is_dir() {
                    builder
                        .append_dir_all(".", &src_path)
                        .map_err(|e| format!("pack COPY dir `{raw_src}`: {e}"))?;
                } else {
                    let fname = src_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .ok_or_else(|| format!("invalid COPY filename `{raw_src}`"))?;
                    append_file_to_tar(&mut builder, &src_path, fname, chmod_mode)?;
                }
            }
        }
        builder.finish().map_err(|e| e.to_string())?;
    }
    writer
        .flush()
        .map_err(|e| format!("flush staged COPY tar: {e}"))?;
    Ok(dst_dir)
}

fn normalize_guest_dir(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn split_guest_parent_and_name(full_path: &str) -> (String, String) {
    let trimmed = full_path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some(("", name)) => ("/".to_string(), name.to_string()),
        Some((parent, name)) => (parent.to_string(), name.to_string()),
        None => ("/".to_string(), trimmed.to_string()),
    }
}

fn append_file_to_tar<W: Write>(
    builder: &mut tar::Builder<W>,
    src_path: &Path,
    archive_name: &str,
    chmod_mode: Option<u32>,
) -> Result<(), String> {
    if let Some(mode) = chmod_mode {
        let file = File::open(src_path).map_err(|e| e.to_string())?;
        let len = file.metadata().map_err(|e| e.to_string())?.len();
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(len);
        hdr.set_mode(mode);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, archive_name, &mut reader)
            .map_err(|e| e.to_string())?;
    } else {
        builder
            .append_path_with_name(src_path, archive_name)
            .map_err(|e| format!("pack COPY file `{}`: {e}", src_path.display()))?;
    }
    Ok(())
}

async fn run_guest_quiet(
    agent: &oskit_vmm::AgentClient,
    cmd: &[&str],
) -> Result<(), String> {
    let mut h = agent
        .exec_start(&ExecStartRequest {
            cmd: cmd.iter().map(|s| (*s).to_string()).collect(),
            env: Vec::new(),
            workdir: None,
            user: None,
            tty: false,
            cols: 80,
            rows: 24,
            stdin: false,
        })
        .await
        .map_err(|e| e.to_string())?;
    while h.output_rx.recv().await.is_some() {}
    let _ = h.wait().await;
    Ok(())
}

pub(crate) fn parse_env_pairs(env_list: &[String]) -> Vec<(String, String)> {
    env_list
        .iter()
        .map(|entry| match entry.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (entry.clone(), String::new()),
        })
        .collect()
}

fn describe_instruction(inst: &Instruction) -> String {
    match inst {
        Instruction::Arg { name, default } => match default {
            Some(v) => format!("ARG {name}={v}"),
            None => format!("ARG {name}"),
        },
        Instruction::Resources(r) => {
            format!(
                "RESOURCES cpus={:?} memory_mib={:?} disk_gb={:?}",
                r.cpus, r.memory_mib, r.disk_gb
            )
        }
        Instruction::Copy(c) => format!("COPY {} {}", c.sources.join(" "), c.destination),
        Instruction::Add(c) => format!("ADD {} {}", c.sources.join(" "), c.destination),
        Instruction::Run(ShellOrExec::Shell(s)) => format!("RUN {s}"),
        Instruction::Run(ShellOrExec::Exec(v)) => format!("RUN {:?}", v),
        Instruction::Env(pairs) => {
            let s: Vec<_> = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!("ENV {}", s.join(" "))
        }
        Instruction::Workdir(w) => format!("WORKDIR {w}"),
        Instruction::Entrypoint(e) => format!("ENTRYPOINT {:?}", e),
        Instruction::Cmd(c) => format!("CMD {:?}", c),
        Instruction::User(u) => format!("USER {u}"),
        Instruction::Label(l) => format!("LABEL {:?}", l),
        Instruction::Expose(p) => format!("EXPOSE {}", p.join(" ")),
        Instruction::Volume(v) => format!("VOLUME {:?}", v),
        Instruction::WarmupSnapshot => "WARMUP SNAPSHOT".to_string(),
    }
}

fn short_id(id: &str) -> &str {
    let hex = id.strip_prefix("sha256:").unwrap_or(id);
    &hex[..hex.len().min(12)]
}

async fn send_stream_line(tx: &mpsc::Sender<Bytes>, line: &str) {
    let msg = if line.ends_with('\n') {
        line.to_string()
    } else {
        format!("{line}\n")
    };
    send_progress(
        tx,
        &BuildProgress {
            stream: Some(msg),
            ..Default::default()
        },
    )
    .await;
}

async fn send_progress(tx: &mpsc::Sender<Bytes>, prog: &BuildProgress) {
    if let Ok(mut vec) = serde_json::to_vec(prog) {
        vec.push(b'\n');
        let _ = tx.send(Bytes::from(vec)).await;
    }
}
