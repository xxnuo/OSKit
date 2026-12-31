use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use oskit_proto::MountSpec;
use oskit_store::{
    VolumeCreateOpts, VolumeFsType, VolumeManager, VolumeMountMode, create_sparse_raw,
    seal_readonly_base,
};
use oskit_vmm::{
    Arch, AttachedVolumeSpec, BootKind, GuestPlatform, PersistedVmRecord, QemuRuntimePaths,
    VmManager, VmManagerConfig, VmSpec, VmState, probe_host_capabilities,
};

fn test_tmp_dir(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root");
    let base = root
        .join(".tmp/test-vmm")
        .join(name)
        .join(format!("{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create .tmp/test-vmm dir");
    base
}

#[tokio::test]
async fn real_qemu_qmp_smoke_and_shared_ram_snapshot_blockdev_reopen_e2e() {
    let report = probe_host_capabilities();
    let Ok(qemu_x64) = report.runtime.binary_for(Arch::Amd64) else {
        eprintln!("skipping real QEMU smoke test: no oskit-qemu-x86_64 or qemu-system-x86_64 installed");
        return;
    };
    assert!(qemu_x64.path.is_file());

    let dir = test_tmp_dir("qemu-e2e");
    let mgr = VmManager::new(VmManagerConfig {
        state_root: dir.join("state"),
        runtime_override: Some(QemuRuntimePaths::discover()),
        host_override: None,
    })
    .unwrap();

    // ------------------------------------------------------------------------
    // Part 1: Real empty QEMU QMP cold boot -> query-status -> stop -> cont -> quit
    // ------------------------------------------------------------------------
    let mut smoke_spec = VmSpec::new("smoke-01", "oskit/bare:latest", GuestPlatform::LinuxAmd64);
    smoke_spec.cpus = 2;
    smoke_spec.memory_mib = 64;
    smoke_spec.ephemeral = true;
    smoke_spec.wait_for_agent = false;

    let mut vm = mgr.boot_cold(smoke_spec).await.expect("boot_cold smoke VM");
    assert_eq!(vm.boot_kind(), BootKind::Cold);
    assert_eq!(vm.state(), VmState::Running);

    let qmp = vm.qmp().expect("QMP handle").clone();
    let st_running = qmp.query_status().await.unwrap();
    assert!(st_running.running);

    vm.pause().await.expect("pause via QMP stop");
    assert_eq!(vm.state(), VmState::Paused);
    let st_paused = qmp.query_status().await.unwrap();
    assert!(!st_paused.running);
    assert_eq!(st_paused.status, "paused");

    vm.unpause().await.expect("unpause via QMP cont");
    assert_eq!(vm.state(), VmState::Running);
    let st_resumed = qmp.query_status().await.unwrap();
    assert!(st_resumed.running);

    let metrics = vm.inspect_metrics();
    assert!(metrics.alive);
    assert!(metrics.pid.is_some());

    vm.stop(Duration::from_secs(3)).await.expect("stop via QMP quit");
    assert_eq!(vm.state(), VmState::Stopped);
    assert!(!vm.instance_dir().exists(), "ephemeral instance dir must be cleaned");

    // ------------------------------------------------------------------------
    // Part 2: Real QEMU 11.2 SharedRam CoW Snapshot Capture (`punch_zero_holes` + `0444`)
    //         + Warm Restore with L1 Root Disk (`slot0`) & L2 Volume (`slot1`) `blockdev-reopen`!
    // ------------------------------------------------------------------------
    let base_raw = dir.join("base.raw");
    create_sparse_raw(&base_raw, 64 * 1024 * 1024).unwrap();
    seal_readonly_base(&base_raw).unwrap();

    let vol_mgr = VolumeManager::new(dir.join("volumes")).unwrap();
    vol_mgr
        .create_volume(
            "cargo-cache",
            VolumeCreateOpts {
                size_bytes: Some(64 * 1024 * 1024),
                fs_type: VolumeFsType::Raw,
                ..Default::default()
            },
        )
        .unwrap();

    let mut snap_spec = VmSpec::new("warm-01", "oskit/linux-runner:base", GuestPlatform::LinuxAmd64);
    snap_spec.cpus = 2;
    snap_spec.memory_mib = 64;
    snap_spec.ephemeral = true;
    snap_spec.base_raw_disk = Some(base_raw.clone());
    snap_spec.wait_for_agent = false;

    // Create warmup snapshot
    let snap_meta = mgr
        .warmup(snap_spec.clone())
        .await
        .expect("create SharedRam warmup snapshot");
    assert_eq!(snap_meta.ram_bytes, 64 * 1024 * 1024);
    let key = mgr.snapshot_key_for(&snap_spec).unwrap();
    let (artifacts, _) = mgr.snapshots().inspect_snapshot(&key).unwrap().unwrap();
    if snap_meta.full_vmstate {
        assert!(
            snap_meta.vmstate_bytes > 0 && artifacts.vmstate_bin.is_file(),
            "full_vmstate snapshot must persist vmstate.bin"
        );
    } else {
        assert!(
            snap_meta.vmstate_bytes > 0 && snap_meta.vmstate_bytes < 16 * 1024 * 1024,
            "x-ignore-shared vmstate.bin must skip 64 MiB guest RAM (actual {} bytes)",
            snap_meta.vmstate_bytes
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&artifacts.ram_bin).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o444, "ram.bin must be sealed 0444 read-only");
        }
    }

    // Acquire L2 volume in SharedCow mode and hot-restore two concurrent VMs from the same 0444 ram.bin!
    let lease_a = vol_mgr
        .acquire_mount_with_opts("cargo-cache", "warm-a", VolumeMountMode::SharedCow, 2, true)
        .unwrap();
    let lease_b = vol_mgr
        .acquire_mount_with_opts("cargo-cache", "warm-b", VolumeMountMode::SharedCow, 2, true)
        .unwrap();

    let mut spec_a = snap_spec.clone();
    spec_a.vm_id = "warm-a".to_string();
    spec_a.volumes = vec![AttachedVolumeSpec {
        attachment: lease_a.attachment.clone(),
        mount: Some(MountSpec {
            device: None,
            label: None,
            serial: None,
            target: "/cache".to_string(),
            fs_type: None,
            options: Vec::new(),
            read_only: false,
        }),
    }];

    let mut spec_b = snap_spec.clone();
    spec_b.vm_id = "warm-b".to_string();
    spec_b.volumes = vec![AttachedVolumeSpec {
        attachment: lease_b.attachment.clone(),
        mount: None,
    }];

    let (mut vm_a, mut vm_b) = tokio::try_join!(mgr.boot_warm(spec_a), mgr.boot_warm(spec_b))
        .expect("concurrent SharedRam CoW warm restore");

    assert_eq!(vm_a.boot_kind(), BootKind::WarmSnapshot);
    assert_eq!(vm_b.boot_kind(), BootKind::WarmSnapshot);

    let metrics_a = vm_a.inspect_metrics();
    assert!(metrics_a.alive);
    assert!(metrics_a.restore_timings.is_some());

    let qmp_a = vm_a.qmp().unwrap();
    assert!(qmp_a.query_status().await.unwrap().running);
    let qmp_b = vm_b.qmp().unwrap();
    assert!(qmp_b.query_status().await.unwrap().running);

    vm_a.stop(Duration::from_secs(3)).await.unwrap();
    vm_b.stop(Duration::from_secs(3)).await.unwrap();
    drop(lease_a);
    drop(lease_b);

    assert!(mgr.snapshots().remove_snapshot(&key).unwrap());
    let _ = oskit_store::unseal_writable(&base_raw);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stale_pid_reconciliation_cleans_dead_ephemeral_and_persistent_locks() {
    let dir = test_tmp_dir("stale-reconcile");
    let mgr = VmManager::new(VmManagerConfig::new(dir.join("state"))).unwrap();

    // Fake dead ephemeral instance
    let dead_ephemeral = mgr.instances_dir().join("dead-ephem");
    fs::create_dir_all(&dead_ephemeral).unwrap();
    fs::write(dead_ephemeral.join("instance.raw"), vec![0x55u8; 65536]).unwrap();
    fs::write(dead_ephemeral.join("qmp.sock"), b"").unwrap();
    let rec_ephem = PersistedVmRecord {
        vm_id: "dead-ephem".to_string(),
        pid: 999_999_991,
        process_start_token: Some("invalid-tick".to_string()),
        ephemeral: true,
        instance_dir: dead_ephemeral.clone(),
        root_disk_path: Some(dead_ephemeral.join("instance.raw")),
        started_at_unix_ns: 1,
    };
    fs::write(
        dead_ephemeral.join("vm.state.json"),
        serde_json::to_vec(&rec_ephem).unwrap(),
    )
    .unwrap();

    // Fake dead persistent instance (keep disk, remove stale sockets & locks)
    let dead_persist = mgr.instances_dir().join("dead-persist");
    fs::create_dir_all(&dead_persist).unwrap();
    fs::write(dead_persist.join("instance.raw"), b"keep-me").unwrap();
    fs::write(dead_persist.join("qmp.sock"), b"").unwrap();
    fs::write(dead_persist.join("agent.sock"), b"").unwrap();
    fs::write(dead_persist.join("disk.lock"), b"").unwrap();
    let rec_persist = PersistedVmRecord {
        vm_id: "dead-persist".to_string(),
        pid: 999_999_992,
        process_start_token: Some("invalid-tick".to_string()),
        ephemeral: false,
        instance_dir: dead_persist.clone(),
        root_disk_path: Some(dead_persist.join("instance.raw")),
        started_at_unix_ns: 1,
    };
    fs::write(
        dead_persist.join("vm.state.json"),
        serde_json::to_vec(&rec_persist).unwrap(),
    )
    .unwrap();

    let report = mgr.reconcile_stale_instances().unwrap();
    assert_eq!(report.cleaned_vms, vec!["dead-ephem", "dead-persist"]);
    assert!(!dead_ephemeral.exists());
    assert!(dead_persist.join("instance.raw").is_file());
    assert!(!dead_persist.join("qmp.sock").exists());
    assert!(!dead_persist.join("agent.sock").exists());
    assert!(!dead_persist.join("disk.lock").exists());

    let _ = fs::remove_dir_all(&dir);
}
