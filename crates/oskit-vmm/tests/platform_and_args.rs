use std::fs;
use std::path::{Path, PathBuf};

use oskit_net::NetBackendAttachment;
use oskit_proto::VIRTIO_SERIAL_NAME;
use oskit_store::{
    AioBackend, BindMountSpec, DiskAttachment, DiskCacheConfig, DiskCachePolicy, DiskFormat,
    ROOT_DISK_SERIAL, ROOT_IOTHREAD_ID, VOLUME_IOTHREAD_ID,
};
use oskit_vmm::{
    AccelBackend, AccelPlan, AgentSerialEndpoint, Arch, BootConfig, DEFAULT_MTTCG_TB_SIZE_MIB,
    GuestPlatform, HYPERV_ENLIGHTENMENTS, HostPlatform, IncomingSource, MACOS_AMD64_CPU_FEATURES,
    MTTCG_AMD64_CPU_MODEL, MTTCG_ARM64_CPU_MODEL, MacosArm64Policy, MemoryBackendMode,
    PREATTACHED_SLOT_COUNT, PlatformError, QemuBinarySource, QemuCommandBuilder, QemuRuntimePaths,
    QmpEndpoint, SerialConsole, StorageLayout, decode_applesmc_osk,
};

fn test_tmp_dir(name: &str) -> PathBuf {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.tmp/test-vmm")
        .join(name)
        .join(format!("{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create .tmp/test-vmm dir");
    base
}

fn sample_disk(path: PathBuf, iothread_id: &str, serial: &str) -> DiskAttachment {
    let cache_config = DiskCacheConfig {
        aio: AioBackend::Threads,
        policy: DiskCachePolicy::EphemeralUnsafe,
        direct: false,
        no_flush: true,
        detect_zeroes: oskit_store::DetectZeroesMode::Off,
        discard: oskit_store::DiscardMode::Ignore,
        write_cache: true,
        is_block_device: false,
    };
    DiskAttachment {
        path,
        format: DiskFormat::Raw,
        backing_path: None,
        virtual_size_bytes: 10 * 1024 * 1024 * 1024,
        iothread_id: iothread_id.to_string(),
        num_queues: 4,
        queue_size: 256,
        aio: AioBackend::Threads,
        cache_policy: DiskCachePolicy::EphemeralUnsafe,
        cache_config,
        readonly: false,
        serial: serial.to_string(),
        write_cache: true,
        reflink_used: true,
    }
}

#[test]
fn accel_plan_resolves_full_6x6_matrix() {
    for host in HostPlatform::ALL {
        for guest in GuestPlatform::ALL {
            if guest == GuestPlatform::MacosArm64 && host != HostPlatform::DarwinArm64 {
                // Strict default rejects non-Apple-Silicon `macos/arm64` with explicit fallback advice.
                let err = AccelPlan::resolve(host, guest).unwrap_err();
                assert_eq!(
                    err,
                    PlatformError::MacosArm64RequiresAppleSilicon {
                        host,
                        guest: GuestPlatform::MacosArm64,
                        fallback: GuestPlatform::MacosAmd64,
                    }
                );
                assert!(err.to_string().contains("macos/amd64"));

                // Fallback policy automatically substitutes `macos/amd64`.
                let fb = AccelPlan::resolve_with_policy(
                    host,
                    guest,
                    MacosArm64Policy::FallbackToMacosAmd64,
                )
                .expect("fallback policy must succeed");
                assert_eq!(fb.effective_guest, GuestPlatform::MacosAmd64);
                assert!(fb.fallback_note.is_some());
                assert!(fb.cpu_arg.contains(MACOS_AMD64_CPU_FEATURES));
                continue;
            }

            let plan = AccelPlan::resolve(host, guest).expect("valid matrix entry");
            assert_eq!(plan.effective_guest, guest);

            if host == HostPlatform::DarwinArm64 && guest == GuestPlatform::MacosArm64 {
                assert_eq!(plan.backend, AccelBackend::AppleVz);
                assert!(plan.uses_apple_vz());
                continue;
            }

            if host.arch() == guest.arch() {
                match host {
                    HostPlatform::LinuxAmd64 | HostPlatform::LinuxArm64 => {
                        assert_eq!(plan.backend, AccelBackend::Kvm);
                    }
                    HostPlatform::WindowsAmd64 | HostPlatform::WindowsArm64 => {
                        assert_eq!(plan.backend, AccelBackend::Whpx { migration_on: true });
                    }
                    HostPlatform::DarwinAmd64 | HostPlatform::DarwinArm64 => {
                        assert_eq!(plan.backend, AccelBackend::Hvf);
                    }
                }
            } else {
                assert_eq!(
                    plan.backend,
                    AccelBackend::Mttcg {
                        tb_size_mib: DEFAULT_MTTCG_TB_SIZE_MIB
                    }
                );
                match guest.arch() {
                    Arch::Amd64 => {
                        if guest == GuestPlatform::MacosAmd64 {
                            assert!(plan.cpu_arg.contains(MACOS_AMD64_CPU_FEATURES));
                            assert!(plan.cpu_arg.contains("l3-cache=off,-avx512f"));
                        } else {
                            assert!(plan.cpu_arg.starts_with(MTTCG_AMD64_CPU_MODEL));
                        }
                    }
                    Arch::Arm64 => {
                        assert_eq!(plan.cpu_arg, MTTCG_ARM64_CPU_MODEL);
                    }
                }
            }

            if guest == GuestPlatform::WindowsAmd64 {
                for flag in HYPERV_ENLIGHTENMENTS {
                    assert!(
                        plan.cpu_arg.contains(flag),
                        "missing Hyper-V enlightenment {flag} in {}",
                        plan.cpu_arg
                    );
                }
            }

            if guest == GuestPlatform::MacosAmd64 {
                assert!(plan.cpu_arg.contains(MACOS_AMD64_CPU_FEATURES));
            }
        }
    }
}

#[test]
fn runtime_discovery_respects_strict_priority_order() {
    let dir = test_tmp_dir("binary-priority");
    let env_rt = dir.join("env-rt");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let path_dir = dir.join("path-bin");

    let make_exec = |p: &Path| {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"#!/bin/sh\necho 'QEMU emulator version 11.2.0'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }
    };

    let suffix = if cfg!(windows) { ".exe" } else { "" };
    let custom_x64 = format!("oskit-qemu-x86_64{suffix}");
    let sys_x64 = format!("qemu-system-x86_64{suffix}");

    let p_sys = path_dir.join(&sys_x64);
    make_exec(&p_sys);

    let r5 = QemuRuntimePaths::discover_with_options(
        Some(&env_rt),
        Some(&home),
        Some(&ws),
        Some(path_dir.as_os_str()),
        false,
    );
    assert_eq!(
        r5.binary_for(Arch::Amd64).unwrap().source,
        QemuBinarySource::SystemQemuFallback
    );

    let p_path_custom = path_dir.join(&custom_x64);
    make_exec(&p_path_custom);
    let r4 = QemuRuntimePaths::discover_with_options(
        Some(&env_rt),
        Some(&home),
        Some(&ws),
        Some(path_dir.as_os_str()),
        false,
    );
    assert_eq!(
        r4.binary_for(Arch::Amd64).unwrap().source,
        QemuBinarySource::PathOskitQemu
    );

    let p_ws = ws.join(".tmp/runtime/bin").join(&custom_x64);
    make_exec(&p_ws);
    let r3 = QemuRuntimePaths::discover_with_options(
        Some(&env_rt),
        Some(&home),
        Some(&ws),
        Some(path_dir.as_os_str()),
        false,
    );
    assert_eq!(
        r3.binary_for(Arch::Amd64).unwrap().source,
        QemuBinarySource::WorkspaceTmpRuntime
    );

    let p_home = home.join(".oskit/runtime/bin").join(&custom_x64);
    make_exec(&p_home);
    let r2 = QemuRuntimePaths::discover_with_options(
        Some(&env_rt),
        Some(&home),
        Some(&ws),
        Some(path_dir.as_os_str()),
        false,
    );
    assert_eq!(
        r2.binary_for(Arch::Amd64).unwrap().source,
        QemuBinarySource::UserRuntimeDir
    );

    let p_env = env_rt.join("bin").join(&custom_x64);
    make_exec(&p_env);
    let fw_x64 = env_rt.join("share/firmware/OVMF_CODE.4m.fd");
    let fw_arm = env_rt.join("share/firmware/AAVMF_CODE.fd");
    fs::create_dir_all(fw_x64.parent().unwrap()).unwrap();
    fs::write(&fw_x64, b"ovmf").unwrap();
    fs::write(&fw_arm, b"aavmf").unwrap();

    let r1 = QemuRuntimePaths::discover_with_options(
        Some(&env_rt),
        Some(&home),
        Some(&ws),
        Some(path_dir.as_os_str()),
        false,
    );
    let b1 = r1.binary_for(Arch::Amd64).unwrap();
    assert_eq!(b1.source, QemuBinarySource::EnvRuntimeDir);
    assert!(b1.is_customized);
    assert_eq!(b1.version.as_deref(), Some("11.2.0"));
    assert_eq!(r1.uefi_for(Arch::Amd64).unwrap().code, fw_x64);
    assert_eq!(r1.uefi_for(Arch::Arm64).unwrap().code, fw_arm);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn qemu_command_builder_emits_golden_args_for_all_guests_and_snapshot_modes() {
    let dir = test_tmp_dir("cmd-builder");
    let root_disk = sample_disk(dir.join("instance.raw"), ROOT_IOTHREAD_ID, ROOT_DISK_SERIAL);
    let vol_disk = sample_disk(dir.join("cache.raw"), VOLUME_IOTHREAD_ID, "oskit-vol-cache");

    // 1. Cold Linux Direct-Kernel Boot with L1 + L2 + L3 vhost-user-fs + vsock + virtserialport + net
    let linux_plan = AccelPlan::resolve(HostPlatform::LinuxAmd64, GuestPlatform::LinuxAmd64).unwrap();
    let bind = BindMountSpec::new(dir.clone(), "/workspace", false, true);
    let vfs_desc = bind.vhost_user_fs_descriptor(dir.join("vfs.sock"), "oskitfs0", 0);
    let net = NetBackendAttachment::StreamUnix {
        socket_path: dir.join("net.sock"),
        mac: [0x02, 0x4F, 0x53, 0x00, 0x00, 0x01],
        mtu: 9000,
    };

    let cold_args = QemuCommandBuilder::new(linux_plan, 4, 4096)
        .memory_mode(MemoryBackendMode::ColdRam)
        .storage(StorageLayout::Direct {
            root: Some(root_disk.clone()),
            volumes: vec![vol_disk],
        })
        .boot(BootConfig::linux_direct_default(
            Arch::Amd64,
            dir.join("vmlinuz"),
            Some(dir.join("initrd.img")),
        ))
        .qmp(QmpEndpoint::Unix(dir.join("qmp.sock")))
        .agent_serial(AgentSerialEndpoint::UnixSocket(dir.join("agent.sock")))
        .vsock_cid(Some(42))
        .add_network(net)
        .vhost_user_fs(vec![vfs_desc])
        .serial_console(SerialConsole::File(dir.join("serial.log")))
        .build()
        .unwrap();

    let joined = cold_args.join(" ");
    assert!(joined.contains("-M q35,accel=kvm,kernel-irqchip=split"));
    assert!(joined.contains("-object memory-backend-ram,id=ram0,size=4096M"));
    assert!(joined.contains("-machine memory-backend=ram0"));
    assert!(joined.contains("-object iothread,id=io0"));
    assert!(joined.contains("-object iothread,id=io1"));
    assert!(joined.contains(&format!("name={VIRTIO_SERIAL_NAME}")));
    assert!(joined.contains("vhost-vsock-pci,id=vsock0,guest-cid=42"));
    assert!(joined.contains("vhost-user-fs-pci"));
    assert!(joined.contains("host_mtu=9000"));
    assert!(joined.contains("-kernel"));
    assert!(joined.contains("no_timer_check"));

    // 2. WarmupCapture + WarmRestore with 16 pre-attached slots
    let warmup_args = QemuCommandBuilder::new(
        AccelPlan::resolve(HostPlatform::LinuxAmd64, GuestPlatform::LinuxAmd64).unwrap(),
        4,
        2048,
    )
    .memory_mode(MemoryBackendMode::WarmupCapture {
        staging_ram_path: dir.join("staging_ram.bin"),
    })
    .storage(StorageLayout::warmup_slots(root_disk))
    .build()
    .unwrap();
    let warmup_joined = warmup_args.join(" ");
    assert!(warmup_joined.contains("memory-backend-file,id=ram0,size=2048M,mem-path="));
    assert!(warmup_joined.contains(",share=on,prealloc=off"));
    for slot in 0..PREATTACHED_SLOT_COUNT {
        assert!(warmup_joined.contains(&format!("serial=oskit-slot-{slot:02}")));
    }

    let restore_args = QemuCommandBuilder::new(
        AccelPlan::resolve(HostPlatform::LinuxAmd64, GuestPlatform::LinuxAmd64).unwrap(),
        4,
        2048,
    )
    .memory_mode(MemoryBackendMode::WarmRestore {
        readonly_ram_path: dir.join("ram.bin"),
        incoming: IncomingSource::Defer,
    })
    .storage(StorageLayout::all_null_slots(10 * 1024 * 1024 * 1024))
    .build()
    .unwrap();
    let restore_joined = restore_args.join(" ");
    assert!(restore_joined.contains(",share=off,readonly=on,rom=off"));
    assert!(restore_joined.contains("-S -incoming defer"));

    // 3. Windows WHPX x86_64 (`pic=off,smm=off` + `-accel whpx,migration=on` + Hyper-V)
    let win_plan =
        AccelPlan::resolve(HostPlatform::WindowsAmd64, GuestPlatform::WindowsAmd64).unwrap();
    let win_args = QemuCommandBuilder::new(win_plan, 4, 6144)
        .boot(BootConfig::Uefi {
            code: dir.join("OVMF_CODE.4m.fd"),
            vars: dir.join("OVMF_VARS.fd"),
        })
        .build()
        .unwrap();
    let win_joined = win_args.join(" ");
    assert!(win_joined.contains("-M q35,kernel-irqchip=split,pic=off,smm=off"));
    assert!(win_joined.contains("-accel whpx,migration=on"));
    assert!(win_joined.contains("hv_synic,hv_stimer,hv_ipi,hv_tlbflush,hv_frequencies"));
    assert!(win_joined.contains("if=pflash,format=raw,unit=0,readonly=on"));

    // 4. Windows ARM64 (`virt,gic-version=3` + auto `-device ramfb`)
    let win_arm_plan =
        AccelPlan::resolve(HostPlatform::WindowsArm64, GuestPlatform::WindowsArm64).unwrap();
    let win_arm_args = QemuCommandBuilder::new(win_arm_plan, 4, 6144).build().unwrap();
    let win_arm_joined = win_arm_args.join(" ");
    assert!(win_arm_joined.contains("-M virt,gic-version=3"));
    assert!(win_arm_joined.contains("-device ramfb"));

    // 5. macOS amd64 (`isa-applesmc,osk=<64 chars>` + Haswell-noTSX)
    let osk = decode_applesmc_osk();
    assert_eq!(osk.len(), 64);
    let mac_plan =
        AccelPlan::resolve(HostPlatform::DarwinArm64, GuestPlatform::MacosAmd64).unwrap();
    let mac_args = QemuCommandBuilder::new(mac_plan, 4, 6144).build().unwrap();
    let mac_joined = mac_args.join(" ");
    assert!(mac_joined.contains("-accel tcg,thread=multi,tb-size=1024"));
    assert!(mac_joined.contains(&format!("isa-applesmc,osk={osk}")));
    assert!(mac_joined.contains(MACOS_AMD64_CPU_FEATURES));

    let _ = fs::remove_dir_all(&dir);
}
