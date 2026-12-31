//! Real KVM + QEMU 11.2 + Linux 6.18.71 (`CONFIG_VIRTIO_FS=y`) end-to-end test
//! verifying embedded `oskit_store::VhostUserFsDaemon` <-> `oskit-vmm` <-> `oskit-agent`
//! `mount -t virtiofs` for both read-write and read-only host bind mounts.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oskit_proto::ExecStartRequest;
use oskit_store::{BindMountSpec, BindMountTransport, HostFsServer};
use oskit_vmm::{
    BootConfig, BootKind, ExecOutput, GuestPlatform, HostBindMountAttachment, QemuRuntimePaths,
    VmManager, VmManagerConfig, VmSpec, VmState,
};
use sha2::{Digest, Sha256};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn deterministic_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        out.push((val >> 56) as u8);
    }
    out
}

async fn guest_exec(
    vm: &oskit_vmm::RunningVm,
    script: &str,
) -> (i32, String, String) {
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

#[cfg(target_os = "linux")]
#[tokio::test]
async fn real_kvm_vhost_user_fs_virtiofs_mount_rw_and_ro() {
    let ws = workspace_root();
    let base_dir = ws.join(".tmp/base-linux-amd64");
    let base_raw = base_dir.join("base.raw");
    let vmlinuz = base_dir.join("vmlinuz");
    let qemu_bin = ws.join(".tmp/runtime/bin/oskit-qemu-x86_64");

    assert!(
        base_raw.is_file() && vmlinuz.is_file(),
        "missing .tmp/base-linux-amd64 artifacts at {}",
        base_dir.display()
    );
    assert!(
        qemu_bin.is_file(),
        "missing customized QEMU binary at {}",
        qemu_bin.display()
    );
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping real KVM virtiofs test: /dev/kvm unavailable");
        return;
    }

    // Keep path short so Linux Unix domain sockets stay well below sun_path (108 bytes).
    let test_dir = ws
        .join(".tmp/test-vmm")
        .join(format!("vfs-{}", std::process::id()));
    let _ = fs::remove_dir_all(&test_dir);
    let rw_host = test_dir.join("rw");
    let ro_host = test_dir.join("ro");
    fs::create_dir_all(&rw_host).expect("create rw host dir");
    fs::create_dir_all(&ro_host).expect("create ro host dir");

    // Seed 128 KiB deterministic random payload on host for both rw and ro checks.
    let host_seed_bytes = deterministic_random_bytes(128 * 1024, 0xA5A5_1337_CAFE_BABE);
    let host_seed_sha = sha256_hex(&host_seed_bytes);
    fs::write(rw_host.join("seed_rw.bin"), &host_seed_bytes).expect("write rw seed");
    fs::write(ro_host.join("seed_ro.bin"), &host_seed_bytes).expect("write ro seed");

    let mgr = VmManager::new(VmManagerConfig {
        state_root: test_dir.join("st"),
        runtime_override: Some(QemuRuntimePaths::discover()),
        host_override: None,
    })
    .expect("create VmManager");

    let rw_spec = BindMountSpec {
        host_path: rw_host.clone(),
        guest_path: "/mnt/vfs_rw".to_string(),
        readonly: false,
        transport: BindMountTransport::VhostUserFs,
    };
    let ro_spec = BindMountSpec {
        host_path: ro_host.clone(),
        guest_path: "/mnt/vfs_ro".to_string(),
        readonly: true,
        transport: BindMountTransport::VhostUserFs,
    };

    let mut spec = VmSpec::new("v1", "oskit/linux-base:amd64", GuestPlatform::LinuxAmd64);
    spec.cpus = 2;
    spec.memory_mib = 512;
    spec.ephemeral = true;
    spec.base_raw_disk = Some(base_raw);
    spec.boot = BootConfig::DirectKernel {
        kernel: vmlinuz,
        initrd: None,
        cmdline: "console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/sbin/oskit-init quiet loglevel=3 random.trust_cpu=on".to_string(),
    };
    spec.bind_mounts = vec![
        HostBindMountAttachment {
            vol_id: 0,
            spec: rw_spec,
            server: Arc::new(HostFsServer::new(&rw_host, false).expect("HostFsServer rw")),
            vhost_socket: None,
            dax_window_bytes: 0,
        },
        HostBindMountAttachment {
            vol_id: 1,
            spec: ro_spec,
            server: Arc::new(HostFsServer::new(&ro_host, true).expect("HostFsServer ro")),
            vhost_socket: None,
            dax_window_bytes: 0,
        },
    ];
    spec.agent_timeout = Duration::from_secs(30);

    // Invoke `boot_warm` to confirm `vhost-user-fs` automatically routes to cold boot.
    let mut vm = mgr.boot_warm(spec).await.expect("boot KVM VM with vhost-user-fs");
    assert_eq!(vm.boot_kind(), BootKind::Cold);
    assert_eq!(vm.state(), VmState::Running);
    let inst_dir = vm.instance_dir().to_path_buf();
    let vfs0_sock = inst_dir.join("vfs-0.sock");
    let vfs1_sock = inst_dir.join("vfs-1.sock");
    assert!(vfs0_sock.exists(), "expected vfs-0.sock while running");
    assert!(vfs1_sock.exists(), "expected vfs-1.sock while running");
    let qemu_pid = vm.pid().expect("QEMU pid");

    // 1. Verify /proc/mounts reports filesystem type `virtiofs` for both mounts.
    let (code, mounts_out, mounts_err) =
        guest_exec(&vm, "grep -E ' /mnt/vfs_(rw|ro) ' /proc/mounts").await;
    assert_eq!(code, 0, "grep /proc/mounts failed: {mounts_err}");
    let rw_line = mounts_out
        .lines()
        .find(|l| l.contains(" /mnt/vfs_rw "))
        .expect("missing /mnt/vfs_rw in /proc/mounts");
    let ro_line = mounts_out
        .lines()
        .find(|l| l.contains(" /mnt/vfs_ro "))
        .expect("missing /mnt/vfs_ro in /proc/mounts");
    assert!(rw_line.contains(" virtiofs "), "unexpected rw mount line: {rw_line}");
    assert!(ro_line.contains(" virtiofs "), "unexpected ro mount line: {ro_line}");
    assert!(ro_line.contains(" ro,") || ro_line.contains(" ro "), "ro mount must be read-only: {ro_line}");

    // 2. Verify 128 KiB host -> guest read SHA-256 on both rw and ro mounts.
    let (code, sha_out, sha_err) =
        guest_exec(&vm, "sha256sum /mnt/vfs_rw/seed_rw.bin /mnt/vfs_ro/seed_ro.bin").await;
    assert_eq!(code, 0, "sha256sum seed files failed: {sha_err}");
    for line in sha_out.lines() {
        let got = line.split_whitespace().next().unwrap_or("");
        assert_eq!(got, host_seed_sha, "seed SHA-256 mismatch: {line}");
    }

    // 3. Guest writes 128 KiB random file via /dev/urandom, verifies SHA-256 on host.
    let (code, guest_sha_out, guest_sha_err) = guest_exec(
        &vm,
        "dd if=/dev/urandom of=/mnt/vfs_rw/guest_128k.bin bs=4096 count=32 2>/dev/null && sync && sha256sum /mnt/vfs_rw/guest_128k.bin",
    )
    .await;
    assert_eq!(code, 0, "guest 128 KiB write failed: {guest_sha_err}");
    let guest_sha = guest_sha_out.split_whitespace().next().expect("guest sha");
    let host_readback = fs::read(rw_host.join("guest_128k.bin")).expect("host read guest_128k.bin");
    assert_eq!(host_readback.len(), 128 * 1024);
    assert_eq!(sha256_hex(&host_readback), guest_sha, "128 KiB guest->host SHA-256 mismatch");

    // 4. Multi-level mkdir, file creation, READDIR, rename, unlink, and host sync checks.
    let (code, dir_out, dir_err) = guest_exec(
        &vm,
        concat!(
            "set -eu; ",
            "mkdir -p /mnt/vfs_rw/a/b/c; ",
            "printf 'alpha' > /mnt/vfs_rw/a/b/c/file1.txt; ",
            "printf 'beta' > /mnt/vfs_rw/a/b/c/keep.txt; ",
            "printf 'gamma' > /mnt/vfs_rw/a/b/c/del.txt; ",
            "ls -1 /mnt/vfs_rw/a/b/c | sort; ",
            "mv /mnt/vfs_rw/a/b/c/file1.txt /mnt/vfs_rw/a/b/c/file2.txt; ",
            "rm /mnt/vfs_rw/a/b/c/del.txt; ",
            "sync"
        ),
    )
    .await;
    assert_eq!(code, 0, "directory ops failed: {dir_err}");
    let listed: Vec<&str> = dir_out.lines().collect();
    assert_eq!(listed, vec!["del.txt", "file1.txt", "keep.txt"]);

    assert!(!rw_host.join("a/b/c/file1.txt").exists());
    assert!(!rw_host.join("a/b/c/del.txt").exists());
    assert_eq!(
        fs::read_to_string(rw_host.join("a/b/c/file2.txt")).unwrap(),
        "alpha"
    );
    assert_eq!(
        fs::read_to_string(rw_host.join("a/b/c/keep.txt")).unwrap(),
        "beta"
    );

    // 5. Verify read-only mount rejects writes with EROFS (`Read-only file system`).
    let (code, _ro_out, ro_err) = guest_exec(
        &vm,
        "echo forbidden > /mnt/vfs_ro/blocked.txt",
    )
    .await;
    assert_ne!(code, 0, "write to read-only virtiofs mount must fail");
    assert!(
        ro_err.to_ascii_lowercase().contains("read-only"),
        "expected Read-only file system error, got stderr: {ro_err}"
    );
    assert!(!ro_host.join("blocked.txt").exists());

    // 6. Stop VM and confirm zero lingering socket files or QEMU process.
    vm.stop(Duration::from_secs(5)).await.expect("stop KVM VM");
    assert_eq!(vm.state(), VmState::Stopped);
    assert!(!vfs0_sock.exists(), "vfs-0.sock leaked after stop");
    assert!(!vfs1_sock.exists(), "vfs-1.sock leaked after stop");
    assert!(!inst_dir.exists(), "ephemeral instance dir leaked after stop");
    assert!(
        !oskit_vmm::is_vm_process_alive(qemu_pid, None),
        "QEMU process {qemu_pid} still alive after stop"
    );

    eprintln!(
        "[OSKit virtiofs KVM] rw={rw_line} | ro={ro_line} | 128KiB sha256={guest_sha}"
    );
    let _ = fs::remove_dir_all(&test_dir);
}
