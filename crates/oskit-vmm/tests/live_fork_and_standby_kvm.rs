//! Real KVM + QEMU 11.2 end-to-end integration tests for:
//! 1. KSM (`mem_merge = true`) + `--forkable` cold boot -> `capture_live_fork_snapshot` ->
//!    source VM survival & isolation -> 1-to-2 `boot_from_fork_snapshot` inheriting live tmpfs RAM,
//!    running background process, and root disk state with independent hostnames & zero interference.
//! 2. Pre-warmed `boot_standby_paused` -> `activate_standby` sub-second activation with real
//!    `blockdev-reopen` + `qmp.cont()` + `OP_INIT_INSTANCE`.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use oskit_proto::ExecStartRequest;
use oskit_store::{OverlayStrategy, RootDiskManager, RootDiskPrepareOpts};
use oskit_vmm::{
    BootConfig, ExecOutput, GuestPlatform, LiveForkSnapshot, QemuRuntimePaths, VmManager,
    VmManagerConfig, VmSpec, VmState, is_vm_process_alive,
};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn find_kvm_linux_assets() -> Option<(PathBuf, PathBuf)> {
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping KVM integration test: /dev/kvm unavailable");
        return None;
    }
    let ws = workspace_root();
    let base_dir = ws.join(".tmp/base-linux-amd64");
    let base_raw = base_dir.join("base.raw");
    let vmlinuz = base_dir.join("vmlinuz");
    let qemu_bin = ws.join(".tmp/runtime/bin/oskit-qemu-x86_64");
    if !base_raw.is_file() || !vmlinuz.is_file() || !qemu_bin.is_file() {
        eprintln!(
            "skipping KVM integration test: missing local runtime assets (base_raw={}, vmlinuz={}, qemu={})",
            base_raw.display(),
            vmlinuz.display(),
            qemu_bin.display()
        );
        return None;
    }
    Some((base_raw, vmlinuz))
}

fn linux_direct_boot(vmlinuz: &Path) -> BootConfig {
    BootConfig::DirectKernel {
        kernel: vmlinuz.to_path_buf(),
        initrd: None,
        cmdline: "console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/sbin/oskit-init quiet loglevel=3 random.trust_cpu=on".to_string(),
    }
}

async fn guest_exec(vm: &oskit_vmm::RunningVm, script: &str) -> (i32, String, String) {
    let agent = vm.agent().expect("VM agent must be connected");
    let mut handle = agent
        .exec_start(&ExecStartRequest {
            cmd: vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()],
            env: Vec::new(),
            workdir: None,
            user: None,
            tty: false,
            cols: 80,
            rows: 24,
            stdin: false,
        })
        .await
        .expect("exec_start in guest");

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    while let Some(ev) = handle.output_rx.recv().await {
        match ev {
            ExecOutput::Stdout(b) => stdout.extend_from_slice(&b),
            ExecOutput::Stderr(b) => stderr.extend_from_slice(&b),
        }
    }
    let st = handle.wait().await.expect("wait guest exec");
    (
        st.exit_code,
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    )
}

#[tokio::test]
async fn real_kvm_live_fork_snapshot_one_to_two_and_ksm_mem_merge() {
    let Some((base_raw, vmlinuz)) = find_kvm_linux_assets() else {
        return;
    };

    // Keep path short so Unix domain sockets stay well below 108 bytes.
    let ws = workspace_root();
    let test_dir = ws
        .join(".tmp/test-vmm")
        .join(format!("lfk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&test_dir);
    fs::create_dir_all(&test_dir).unwrap();

    let mgr = VmManager::new(VmManagerConfig {
        state_root: test_dir.join("st"),
        runtime_override: Some(QemuRuntimePaths::discover()),
        host_override: None,
    })
    .expect("create VmManager");

    // 1. Boot a forkable + KSM mem_merge Linux VM.
    let mut src_spec = VmSpec::new("src", "oskit/linux-base:amd64", GuestPlatform::LinuxAmd64);
    src_spec.cpus = 2;
    src_spec.memory_mib = 256;
    src_spec.ephemeral = true;
    src_spec.forkable = true;
    src_spec.mem_merge = true;
    src_spec.base_raw_disk = Some(base_raw.clone());
    src_spec.boot = linux_direct_boot(&vmlinuz);
    src_spec.hostname = Some("fork-source".to_string());
    src_spec.agent_timeout = Duration::from_secs(30);

    let mut src_vm = mgr.boot_cold(src_spec).await.expect("boot forkable source VM");
    assert_eq!(src_vm.state(), VmState::Running);
    assert!(src_vm.is_forkable(), "source VM must use PreattachedSlots");
    assert!(src_vm.mem_merge_enabled(), "source VM must track mem_merge");
    assert_eq!(
        src_vm.advise_idle_memory().unwrap(),
        0,
        "mem_merge VM must skip aggressive MADV_COLD"
    );
    let src_pid = src_vm.pid().expect("source QEMU pid");

    // 2. Populate live in-memory tmpfs state, a resident background process, and root disk state.
    let (code, bg_pid_out, stderr) = guest_exec(
        &src_vm,
        concat!(
            "set -eu; ",
            "mkdir -p /tmp; ",
            "printf 'mem-origin-42' > /tmp/live_mem_state; ",
            "printf 'disk-origin-42' > /fork_disk_marker; ",
            "sync; ",
            "nohup /bin/sh -c 'sleep 300' >/dev/null 2>&1 & ",
            "BG=$!; ",
            "printf '%s' \"$BG\" > /tmp/bg_pid; ",
            "printf '%s' \"$BG\""
        ),
    )
    .await;
    assert_eq!(code, 0, "seed source VM state failed: {stderr}");
    let bg_pid = bg_pid_out.trim().to_string();
    assert!(!bg_pid.is_empty(), "background pid must be recorded");

    // 3. Capture LiveForkSnapshot (brief pause -> full dirty RAM + root disk clone -> resume).
    let fork_dir = test_dir.join("fork-snap");
    let t_capture = Instant::now();
    let fork_snap = mgr
        .capture_live_fork_snapshot(&mut src_vm, &fork_dir)
        .await
        .expect("capture_live_fork_snapshot");
    let capture_ms = t_capture.elapsed().as_millis();
    assert!(fork_snap.metadata.full_vmstate);
    assert!(fork_snap.metadata.vmstate_sha256.is_some());
    assert!(fork_snap.root_disk_path.is_file());
    let reloaded = LiveForkSnapshot::load(&fork_dir).expect("reload and verify fork.meta.json");
    assert_eq!(reloaded.metadata.vmstate_sha256, fork_snap.metadata.vmstate_sha256);

    // 4. Verify source VM survived untouched, remains Running, and can exec & mutate state.
    assert_eq!(src_vm.state(), VmState::Running);
    let (code, src_check, src_err) = guest_exec(
        &src_vm,
        concat!(
            "set -eu; ",
            "printf 'mem-source-mutated' > /tmp/live_mem_state; ",
            "printf 'src-only' > /source_after_fork; ",
            "BG=$(cat /tmp/bg_pid); ",
            "kill -0 \"$BG\"; ",
            "printf '%s|%s' \"$(hostname)\" \"$(cat /fork_disk_marker)\""
        ),
    )
    .await;
    assert_eq!(code, 0, "source VM post-fork exec failed: {src_err}");
    assert_eq!(src_check.trim(), "fork-source|disk-origin-42");

    // 5. Boot 2 independent child VMs from the same LiveForkSnapshot.
    let make_child_spec = |id: &str, host: &str, role: &str| {
        let mut s = VmSpec::new(id, "oskit/linux-base:amd64", GuestPlatform::LinuxAmd64);
        s.cpus = 2;
        s.memory_mib = 256;
        s.ephemeral = true;
        s.mem_merge = true;
        s.hostname = Some(host.to_string());
        s.env = vec![("FORK_ROLE".to_string(), role.to_string())];
        s.agent_timeout = Duration::from_secs(30);
        s
    };

    let spec_a = make_child_spec("c-a", "fork-child-a", "alpha");
    let spec_b = make_child_spec("c-b", "fork-child-b", "beta");

    let inst_a = test_dir.join("inst-a");
    let inst_b = test_dir.join("inst-b");
    let t_fork_boot = Instant::now();
    let (mut child_a, mut child_b) = tokio::try_join!(
        mgr.boot_from_fork_snapshot(&fork_snap, &spec_a, &inst_a, None),
        mgr.boot_from_fork_snapshot(&fork_snap, &spec_b, &inst_b, None),
    )
    .expect("boot 2 concurrent children from LiveForkSnapshot");
    let parallel_fork_boot_ms = t_fork_boot.elapsed().as_millis();
    let pid_a = child_a.pid().expect("child_a pid");
    let pid_b = child_b.pid().expect("child_b pid");

    // 6. Both children inherit source tmpfs memory, resident process, and disk marker,
    //    have distinct hostnames & env, and do NOT see post-fork source mutations.
    for (vm, expected_host, expected_role) in [
        (&child_a, "fork-child-a", "alpha"),
        (&child_b, "fork-child-b", "beta"),
    ] {
        let (code, out, err) = guest_exec(
            vm,
            concat!(
                "set -eu; ",
                "BG=$(cat /tmp/bg_pid); ",
                "kill -0 \"$BG\"; ",
                "test ! -e /source_after_fork; ",
                "printf '%s|%s|%s|%s' \"$(hostname)\" \"$FORK_ROLE\" \"$(cat /tmp/live_mem_state)\" \"$(cat /fork_disk_marker)\""
            ),
        )
        .await;
        assert_eq!(code, 0, "child {expected_host} verification failed: {err}");
        assert_eq!(
            out.trim(),
            format!("{expected_host}|{expected_role}|mem-origin-42|disk-origin-42")
        );
    }

    // 7. Mutate child A memory + disk and confirm child B is completely isolated.
    let (code, _, err) = guest_exec(
        &child_a,
        "printf 'only-a-mem' > /tmp/child_a_only && printf 'only-a-disk' > /disk_a_only && sync",
    )
    .await;
    assert_eq!(code, 0, "child A mutation failed: {err}");

    let (code, out_b, err_b) = guest_exec(
        &child_b,
        "test ! -e /tmp/child_a_only && test ! -e /disk_a_only && printf 'isolated'",
    )
    .await;
    assert_eq!(code, 0, "child B isolation check failed: {err_b}");
    assert_eq!(out_b.trim(), "isolated");

    eprintln!(
        "[OSKit KVM LiveFork] capture_ms={capture_ms} | parallel_2x_boot_ms={parallel_fork_boot_ms} | bg_pid={bg_pid}"
    );

    // 8. Clean shutdown of all 3 VMs and verify zero lingering QEMU processes.
    src_vm.stop(Duration::from_secs(5)).await.unwrap();
    child_a.stop(Duration::from_secs(5)).await.unwrap();
    child_b.stop(Duration::from_secs(5)).await.unwrap();
    assert!(!is_vm_process_alive(src_pid, None));
    assert!(!is_vm_process_alive(pid_a, None));
    assert!(!is_vm_process_alive(pid_b, None));

    fork_snap.cleanup().unwrap();
    let _ = fs::remove_dir_all(&test_dir);
}

#[tokio::test]
async fn real_kvm_standby_paused_and_fast_activate() {
    let Some((base_raw, vmlinuz)) = find_kvm_linux_assets() else {
        return;
    };

    let ws = workspace_root();
    let test_dir = ws
        .join(".tmp/test-vmm")
        .join(format!("sby-{}", std::process::id()));
    let _ = fs::remove_dir_all(&test_dir);
    fs::create_dir_all(&test_dir).unwrap();

    let mgr = VmManager::new(VmManagerConfig {
        state_root: test_dir.join("st"),
        runtime_override: Some(QemuRuntimePaths::discover()),
        host_override: None,
    })
    .expect("create VmManager");

    // 1. Capture SharedRam warmup snapshot.
    let mut base_spec = VmSpec::new("wu", "oskit/linux-standby:amd64", GuestPlatform::LinuxAmd64);
    base_spec.cpus = 2;
    base_spec.memory_mib = 256;
    base_spec.ephemeral = true;
    base_spec.base_raw_disk = Some(base_raw.clone());
    base_spec.boot = linux_direct_boot(&vmlinuz);
    base_spec.agent_timeout = Duration::from_secs(30);

    let snap_meta = mgr
        .warmup(base_spec.clone())
        .await
        .expect("capture SharedRam warmup snapshot");
    assert_eq!(snap_meta.ram_bytes, 256 * 1024 * 1024);

    // 2. Pre-warm a StandbyVm parked in `paused` state.
    let standby_dir = test_dir.join("sby-slot");
    let mut standby = mgr
        .boot_standby_paused(&base_spec, &standby_dir)
        .await
        .expect("boot_standby_paused");
    assert!(standby.is_alive(), "StandbyVm process must be alive while paused");
    let sby_pid = standby.pid().expect("standby pid");

    // 3. Prepare an independent writable instance root disk for the incoming job.
    let job_disk_dir = test_dir.join("job-disk");
    let root_disk = RootDiskManager::new()
        .prepare_root_disk(&RootDiskPrepareOpts {
            base_raw: base_raw.clone(),
            instance_dir: job_disk_dir.clone(),
            target_size_bytes: Some(snap_meta.root_disk_size_bytes),
            vcpus: base_spec.cpus,
            ephemeral: true,
            strategy: OverlayStrategy::Auto,
        })
        .expect("prepare job root disk");

    // 4. Activate standby in milliseconds (`blockdev-reopen` -> `cont` -> `OP_INIT_INSTANCE`).
    let mut job_spec = base_spec.clone();
    job_spec.vm_id = "job-01".to_string();
    job_spec.hostname = Some("standby-job-01".to_string());
    job_spec.env = vec![("JOB_TOKEN".to_string(), "fast-wake-99".to_string())];

    let t_act = Instant::now();
    let mut active_vm = mgr
        .activate_standby(standby, &job_spec, root_disk, Vec::new(), None)
        .await
        .expect("activate_standby");
    let activate_ms = t_act.elapsed().as_millis();
    assert_eq!(active_vm.state(), VmState::Running);
    assert_eq!(active_vm.pid(), Some(sby_pid));

    // 5. Verify guest immediately runs with injected hostname and env.
    let (code, out, err) = guest_exec(
        &active_vm,
        "printf '%s|%s' \"$(hostname)\" \"$JOB_TOKEN\"",
    )
    .await;
    assert_eq!(code, 0, "activated standby guest exec failed: {err}");
    assert_eq!(out.trim(), "standby-job-01|fast-wake-99");

    let metrics = active_vm.inspect_metrics();
    eprintln!(
        "[OSKit KVM Standby] activate_ms={activate_ms} | timings={:?}",
        metrics.restore_timings
    );

    // 6. Clean up VM, snapshot, and temp directory.
    active_vm.stop(Duration::from_secs(5)).await.unwrap();
    assert!(!is_vm_process_alive(sby_pid, None));
    let key = mgr.snapshot_key_for(&base_spec).unwrap();
    let _ = mgr.snapshots().remove_snapshot(&key);
    let _ = fs::remove_dir_all(&test_dir);
}
