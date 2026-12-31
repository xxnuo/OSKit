use std::fs;
use std::path::{Path, PathBuf};

use oskit_net::NetBackendAttachment;
use oskit_proto::VIRTIO_SERIAL_NAME;
use oskit_store::{
    AioBackend, BindMountSpec, DiskAttachment, DiskCacheConfig, DiskCachePolicy, DiskFormat,
    ROOT_DISK_SERIAL, ROOT_IOTHREAD_ID, VOLUME_IOTHREAD_ID,
};
use oskit_vmm::{
    AccelBackend, AccelPlan, AgentSerialEndpoint, AgentTransportKind, Arch, BootConfig,
    ColdDiskBus, DEFAULT_MTTCG_TB_SIZE_MIB, ExecutionTier, GuestPlatform, HYPERV_ENLIGHTENMENTS,
    HostPlatform, IncomingSource, MACOS_AMD64_CPU_FEATURES, MTTCG_AMD64_CPU_MODEL,
    MTTCG_ARM64_CPU_MODEL, MacosArm64Policy, MemoryBackendMode,
    NicModel, PREATTACHED_SLOT_COUNT, PlatformError, QemuBinarySource, QemuCommandBuilder,
    QemuRuntimePaths, QmpEndpoint, SerialConsole, StorageLayout, TierPolicy, VncConfig,
    decode_applesmc_osk,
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
    assert!(joined.contains("-object memory-backend-memfd,id=ram0,size=4096M,share=on"));
    assert!(joined.contains("-machine memory-backend=ram0"));
    assert!(joined.contains("-object iothread,id=io0"));
    assert!(joined.contains("-object iothread,id=io1"));
    assert!(joined.contains(&format!("name={VIRTIO_SERIAL_NAME}")));
    assert!(joined.contains("vhost-vsock-pci,id=vsock0,guest-cid=42"));
    assert!(joined.contains("vhost-user-fs-pci"));
    assert!(joined.contains("host_mtu=9000"));
    assert!(joined.contains("-kernel"));
    assert!(joined.contains("no_timer_check"));

    // Cold boot without `vhost-user-fs` keeps plain `memory-backend-ram`.
    let plain_cold = QemuCommandBuilder::new(
        AccelPlan::resolve(HostPlatform::LinuxAmd64, GuestPlatform::LinuxAmd64).unwrap(),
        2,
        1024,
    )
    .memory_mode(MemoryBackendMode::ColdRam)
    .build()
    .unwrap();
    assert!(
        plain_cold
            .join(" ")
            .contains("-object memory-backend-ram,id=ram0,size=1024M")
    );

    // Cold boot with `vhost-user-fs` on macOS uses `memory-backend-file,...,share=on`.
    let mac_vfs = bind.vhost_user_fs_descriptor(dir.join("mac-vfs.sock"), "oskitfs0", 0);
    let mac_cold_vfs = QemuCommandBuilder::new(
        AccelPlan::resolve(HostPlatform::DarwinArm64, GuestPlatform::LinuxArm64).unwrap(),
        2,
        1024,
    )
    .memory_mode(MemoryBackendMode::ColdRam)
    .vhost_user_fs(vec![mac_vfs])
    .shared_ram_path(Some(dir.join("mac-cold-ram.bin")))
    .build()
    .unwrap();
    let mac_vfs_joined = mac_cold_vfs.join(" ");
    assert!(mac_vfs_joined.contains("memory-backend-file,id=ram0,size=1024M,mem-path="));
    assert!(mac_vfs_joined.contains("mac-cold-ram.bin,share=on"));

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

#[test]
fn vnc_config_parsing_and_qemu_command_builder() {
    // Parsing valid and invalid VNC specs.
    assert_eq!(
        VncConfig::parse_spec("auto").unwrap(),
        VncConfig::AutoTcp {
            host: "127.0.0.1".to_string()
        }
    );
    assert_eq!(
        VncConfig::parse_spec(":1").unwrap(),
        VncConfig::Tcp {
            host: "127.0.0.1".to_string(),
            port: 5901
        }
    );
    assert_eq!(
        VncConfig::parse_spec("127.0.0.1:5905").unwrap().to_qemu_arg().unwrap(),
        "127.0.0.1:5"
    );
    assert_eq!(
        VncConfig::parse_spec("[::1]:5902").unwrap().to_qemu_arg().unwrap(),
        "[::1]:2"
    );
    assert_eq!(
        VncConfig::parse_spec("unix:/a/b,c.sock").unwrap().to_qemu_arg().unwrap(),
        "unix:/a/b,,c.sock"
    );
    assert!(VncConfig::parse_spec("127.0.0.1:5899").is_err());
    assert!(VncConfig::parse_spec("127.0.0.1:1").is_err());
    assert!(VncConfig::parse_spec("").is_err());

    let auto_resolved = VncConfig::parse_spec("auto").unwrap().resolve().unwrap();
    match auto_resolved {
        VncConfig::Tcp { ref host, port } => {
            assert_eq!(host, "127.0.0.1");
            assert!((VncConfig::AUTO_PORT_START..VncConfig::AUTO_PORT_END).contains(&port));
        }
        other => panic!("expected resolved Tcp, got {other:?}"),
    }

    // Default headless Linux build emits zero VNC / ramfb / USB HID devices.
    let linux_plan =
        AccelPlan::resolve(HostPlatform::LinuxAmd64, GuestPlatform::LinuxAmd64).unwrap();
    let headless = QemuCommandBuilder::new(linux_plan.clone(), 2, 1024)
        .build()
        .unwrap();
    assert!(!headless.iter().any(|a| a == "-vnc"));
    assert!(!headless.iter().any(|a| a == "ramfb"));
    assert!(!headless.iter().any(|a| a.starts_with("qemu-xhci")));

    // Linux with VNC emits `-display none -vnc ...`, single `ramfb`, and USB HID devices.
    let vnc_args = QemuCommandBuilder::new(linux_plan, 2, 1024)
        .vnc(Some(VncConfig::parse_spec("127.0.0.1:5901").unwrap()))
        .build()
        .unwrap();
    let vnc_joined = vnc_args.join(" ");
    assert!(vnc_joined.contains("-display none"));
    assert!(vnc_joined.contains("-vnc 127.0.0.1:1"));
    assert_eq!(vnc_args.iter().filter(|a| a.as_str() == "ramfb").count(), 1);
    assert!(vnc_joined.contains("-device qemu-xhci,id=vncxhci"));
    assert!(vnc_joined.contains("-device usb-kbd,bus=vncxhci.0"));
    assert!(vnc_joined.contains("-device usb-tablet,bus=vncxhci.0"));

    // Windows ARM64 enables `ramfb` by default; turning on VNC MUST NOT add a duplicate `ramfb`.
    let win_arm_plan =
        AccelPlan::resolve(HostPlatform::WindowsArm64, GuestPlatform::WindowsArm64).unwrap();
    let win_arm_vnc = QemuCommandBuilder::new(win_arm_plan, 4, 4096)
        .vnc(Some(VncConfig::parse_spec(":3").unwrap()))
        .build()
        .unwrap();
    assert_eq!(
        win_arm_vnc.iter().filter(|a| a.as_str() == "ramfb").count(),
        1
    );
    assert!(win_arm_vnc.join(" ").contains("-vnc 127.0.0.1:3"));
}

#[test]
fn linux_x64_host_tri_guest_calibrations_and_driverless_fallbacks() {
    let dir = test_tmp_dir("linux-x64-tri-guest");
    let root_disk = sample_disk(dir.join("instance.raw"), ROOT_IOTHREAD_ID, ROOT_DISK_SERIAL);
    let vol_disk = sample_disk(dir.join("data.raw"), VOLUME_IOTHREAD_ID, "oskit-v-data");

    // 1. macOS amd64 on Linux KVM: kernel-irqchip=on, XNU SMP normalization (3 -> 2),
    //    ICH9-LPC ACPI hotplug off, ramfb GOP, OpenCore ESP bootindex=0, COM1 before COM2.
    let mac_plan =
        AccelPlan::resolve(HostPlatform::LinuxAmd64, GuestPlatform::MacosAmd64).unwrap();
    let mac_args = QemuCommandBuilder::new(mac_plan, 3, 4096)
        .storage(StorageLayout::Direct {
            root: Some(root_disk.clone()),
            volumes: vec![vol_disk.clone()],
        })
        .boot(BootConfig::Uefi {
            code: dir.join("OVMF_CODE.4m.fd"),
            vars: dir.join("OVMF_VARS.fd"),
        })
        .opencore_esp(Some(dir.join("opencore-esp.raw")))
        .serial_console(SerialConsole::File(dir.join("serial.log")))
        .agent_serial(AgentSerialEndpoint::UnixSocket(dir.join("agent.sock")))
        .agent_transport(AgentTransportKind::IsaSerial)
        .build()
        .unwrap();
    let mac_joined = mac_args.join(" ");
    assert!(mac_joined.contains("-M q35,accel=kvm,kernel-irqchip=on"));
    assert!(mac_joined.contains("-smp 2,sockets=1,dies=1,cores=2,threads=1"));
    assert!(mac_joined.contains("ICH9-LPC.acpi-pci-hotplug-with-bridge-support=off"));
    assert_eq!(mac_args.iter().filter(|a| a.as_str() == "ramfb").count(), 1);
    assert!(mac_joined.contains("virtio-blk-pci,id=vblk-opencore,drive=opencore,bootindex=0"));
    let pos_com1 = mac_args.iter().position(|a| a == "-serial").unwrap();
    let pos_com2 = mac_args
        .iter()
        .position(|a| a.starts_with("isa-serial,chardev=agent0"))
        .unwrap();
    assert!(pos_com1 < pos_com2, "COM1 (-serial) must precede COM2 (agent0)");

    // 2. Windows amd64 on Linux KVM: default ramfb, Hyper-V enlightenments, AHCI/NVMe + e1000e fallbacks.
    let win_plan =
        AccelPlan::resolve(HostPlatform::LinuxAmd64, GuestPlatform::WindowsAmd64).unwrap();
    let net = NetBackendAttachment::StreamUnix {
        socket_path: dir.join("net.sock"),
        mac: [0x02, 0x4F, 0x53, 0x10, 0x20, 0x30],
        mtu: 1500,
    };
    let win_ahci = QemuCommandBuilder::new(win_plan.clone(), 4, 4096)
        .storage(StorageLayout::Direct {
            root: Some(root_disk.clone()),
            volumes: vec![vol_disk],
        })
        .cold_disk_bus(ColdDiskBus::Ahci)
        .nic_model(NicModel::E1000e)
        .add_network(net)
        .agent_serial(AgentSerialEndpoint::UnixSocket(dir.join("win-agent.sock")))
        .agent_transport(AgentTransportKind::IsaSerial)
        .vnc(Some(VncConfig::parse_spec(":4").unwrap()))
        .build()
        .unwrap();
    let win_joined = win_ahci.join(" ");
    assert!(win_joined.contains("-M q35,accel=kvm,kernel-irqchip=split"));
    assert_eq!(win_ahci.iter().filter(|a| a.as_str() == "ramfb").count(), 1);
    assert!(win_joined.contains("ich9-ahci,id=ahci0"));
    assert!(win_joined.contains("ide-hd,bus=ahci0.0,drive=drive-root,bootindex=1"));
    assert!(win_joined.contains("ide-hd,bus=ahci0.1,drive=drive-vol0"));
    assert!(win_joined.contains("e1000e,netdev=net0,mac=02:4f:53:10:20:30"));
    assert!(win_joined.contains("isa-serial,chardev=agent0"));

    let win_nvme = QemuCommandBuilder::new(win_plan, 2, 2048)
        .storage(StorageLayout::Direct {
            root: Some(root_disk),
            volumes: Vec::new(),
        })
        .cold_disk_bus(ColdDiskBus::Nvme)
        .build()
        .unwrap()
        .join(" ");
    assert!(win_nvme.contains(&format!(
        "nvme,drive=drive-root,serial={ROOT_DISK_SERIAL},bootindex=1"
    )));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn linux_arm64_host_multi_guest_calibrations_and_pflash_padding() {
    let dir = test_tmp_dir("linux-arm64-multi-guest");
    let root_disk = sample_disk(dir.join("instance.raw"), ROOT_IOTHREAD_ID, ROOT_DISK_SERIAL);

    // 1. Native Linux arm64 on Linux ARM64 KVM (`virt,accel=kvm,gic-version=3` + `-cpu host` + `ttyAMA0`).
    let lin_arm_plan =
        AccelPlan::resolve(HostPlatform::LinuxArm64, GuestPlatform::LinuxArm64).unwrap();
    assert_eq!(lin_arm_plan.backend, AccelBackend::Kvm);
    assert_eq!(lin_arm_plan.cpu_arg, "host");
    let lin_arm_args = QemuCommandBuilder::new(lin_arm_plan, 4, 2048)
        .boot(BootConfig::linux_direct_default(
            Arch::Arm64,
            dir.join("vmlinuz"),
            None,
        ))
        .build()
        .unwrap()
        .join(" ");
    assert!(lin_arm_args.contains("-M virt,accel=kvm,gic-version=3"));
    assert!(lin_arm_args.contains("-cpu host"));
    assert!(lin_arm_args.contains("console=ttyAMA0"));
    assert!(!lin_arm_args.contains("qboot.rom"));

    // 2. Native Windows arm64 on Linux ARM64 KVM with driverless overrides:
    //    `ColdDiskBus::Ahci` maps cleanly to `nvme` (no ICH9 on ARM `virt`),
    //    `AgentTransportKind::IsaSerial` emits second `-serial chardev:agent0` (PL011 UART1 / ACPI COM2),
    //    and no x86 Hyper-V `hv_*` flags or `isa-serial` devices are emitted.
    let win_arm_plan =
        AccelPlan::resolve(HostPlatform::LinuxArm64, GuestPlatform::WindowsArm64).unwrap();
    assert_eq!(win_arm_plan.backend, AccelBackend::Kvm);
    assert!(!win_arm_plan.cpu_arg.contains("hv_"));
    let net = NetBackendAttachment::StreamUnix {
        socket_path: dir.join("net.sock"),
        mac: [0x02, 0x4F, 0x53, 0xAA, 0x64, 0x01],
        mtu: 1500,
    };
    let win_arm_vec = QemuCommandBuilder::new(win_arm_plan, 4, 4096)
        .storage(StorageLayout::Direct {
            root: Some(root_disk),
            volumes: Vec::new(),
        })
        .cold_disk_bus(ColdDiskBus::Ahci)
        .nic_model(NicModel::E1000e)
        .add_network(net)
        .agent_serial(AgentSerialEndpoint::UnixSocket(dir.join("agent.sock")))
        .agent_transport(AgentTransportKind::IsaSerial)
        .build()
        .unwrap();
    let win_arm_joined = win_arm_vec.join(" ");
    assert!(win_arm_joined.contains("-M virt,accel=kvm,gic-version=3"));
    assert_eq!(win_arm_vec.iter().filter(|a| a.as_str() == "ramfb").count(), 1);
    assert!(win_arm_joined.contains(&format!(
        "nvme,drive=drive-root,serial={ROOT_DISK_SERIAL},bootindex=1"
    )));
    assert!(!win_arm_joined.contains("ich9-ahci"));
    assert!(!win_arm_joined.contains("ide-hd"));
    assert!(!win_arm_joined.contains("isa-serial"));
    assert!(win_arm_joined.contains("e1000e,netdev=net0,mac=02:4f:53:aa:64:01"));
    assert!(win_arm_joined.contains("-serial null -chardev"));
    assert!(win_arm_joined.contains("-serial chardev:agent0"));

    // 3. Cross-arch Linux amd64 on Linux ARM64 host via MTTCG (`q35` + `tcg,thread=multi,tb-size=1024`).
    let cross_x64_plan =
        AccelPlan::resolve(HostPlatform::LinuxArm64, GuestPlatform::LinuxAmd64).unwrap();
    assert_eq!(
        cross_x64_plan.backend,
        AccelBackend::Mttcg {
            tb_size_mib: DEFAULT_MTTCG_TB_SIZE_MIB
        }
    );
    let cross_x64_joined = QemuCommandBuilder::new(cross_x64_plan, 2, 1024)
        .build()
        .unwrap()
        .join(" ");
    assert!(cross_x64_joined.contains("-M q35,kernel-irqchip=split"));
    assert!(cross_x64_joined.contains("-accel tcg,thread=multi,tb-size=1024"));

    // 4. ARM64 64 MiB `pflash` code & vars padding (`ensure_arm64_pflash_code` + `stage_writable_uefi_vars`).
    let short_code = dir.join("QEMU_EFI_2M.fd");
    fs::write(&short_code, vec![0xAAu8; 2 * 1024 * 1024]).unwrap();
    let padded_code = oskit_vmm::ensure_arm64_pflash_code(&short_code, &dir).unwrap();
    assert_eq!(
        fs::metadata(&padded_code).unwrap().len(),
        oskit_vmm::ARM64_PFLASH_SIZE_BYTES
    );
    let vars_dst = dir.join("uefi_vars.fd");
    oskit_vmm::stage_writable_uefi_vars(Arch::Arm64, None, None, &vars_dst).unwrap();
    assert_eq!(
        fs::metadata(&vars_dst).unwrap().len(),
        oskit_vmm::ARM64_PFLASH_SIZE_BYTES
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn universal_vmapple_and_three_tier_dispatch_across_all_six_hosts() {
    use oskit_vmm::{
        ExecutionTier, MTTCG_MACOS_ARM64_CPU_MODEL, clamp_tcg_vcpus, stage_writable_vmapple_aux,
    };

    assert_eq!(clamp_tcg_vcpus(0), 1);
    assert_eq!(clamp_tcg_vcpus(4), 4);
    assert_eq!(clamp_tcg_vcpus(32), 8);

    let dir = test_tmp_dir("vmapple-matrix");
    let bios = dir.join("ambrosia.bin");
    let aux = dir.join("aux.img.trimmed");
    let bundle = dir.join("ambrosia-tcg.cpio");
    let root = dir.join("disk.raw");
    fs::write(&bios, b"ambrosia").unwrap();
    fs::write(&aux, vec![0u8; 4096]).unwrap();
    fs::write(&bundle, b"070701").unwrap();
    fs::write(&root, vec![0u8; 65536]).unwrap();

    // Verify 16 KiB AppleVz auxiliary header trimming (`32 MiB + 16 KiB` -> `32 MiB`).
    let vz_aux = dir.join("vz_aux.img");
    let mut vz_bytes = vec![0xEEu8; 16 * 1024];
    vz_bytes.extend(vec![0x5Au8; 1024 * 1024]);
    fs::write(&vz_aux, &vz_bytes).unwrap();
    let trimmed_dst = dir.join("trimmed_out.img");
    stage_writable_vmapple_aux(&vz_aux, &trimmed_dst).unwrap();
    let trimmed_read = fs::read(&trimmed_dst).unwrap();
    assert_eq!(trimmed_read.len(), 1024 * 1024);
    assert!(trimmed_read.iter().all(|b| *b == 0x5A));

    for host in HostPlatform::ALL {
        let plan = AccelPlan::resolve_with_policy(
            host,
            GuestPlatform::MacosArm64,
            MacosArm64Policy::UniversalVmapple,
        )
        .expect("UniversalVmapple must resolve on all 6 hosts");
        assert_eq!(plan.effective_guest, GuestPlatform::MacosArm64);

        match host {
            HostPlatform::DarwinArm64 => {
                assert_eq!(plan.backend, AccelBackend::Hvf);
                assert_eq!(plan.execution_tier(), ExecutionTier::Tier1Native);
            }
            HostPlatform::LinuxArm64 => {
                assert_eq!(plan.backend, AccelBackend::Kvm);
                assert_eq!(plan.execution_tier(), ExecutionTier::Tier1Native);
            }
            HostPlatform::WindowsArm64 => {
                assert_eq!(plan.backend, AccelBackend::Whpx { migration_on: true });
                assert_eq!(plan.execution_tier(), ExecutionTier::Tier1Native);
            }
            HostPlatform::LinuxAmd64 | HostPlatform::WindowsAmd64 | HostPlatform::DarwinAmd64 => {
                assert_eq!(
                    plan.backend,
                    AccelBackend::Mttcg {
                        tb_size_mib: DEFAULT_MTTCG_TB_SIZE_MIB
                    }
                );
                assert_eq!(plan.cpu_arg, MTTCG_MACOS_ARM64_CPU_MODEL);
                assert_eq!(plan.execution_tier(), ExecutionTier::Tier3FullSystem);
            }
        }

        let cmd = QemuCommandBuilder::new(plan, 16, 8192)
            .storage(StorageLayout::Direct {
                root: Some(sample_disk(root.clone(), ROOT_IOTHREAD_ID, ROOT_DISK_SERIAL)),
                volumes: Vec::new(),
            })
            .boot(BootConfig::Vmapple {
                bios: bios.clone(),
                aux: aux.clone(),
                config_bundle: Some(bundle.clone()),
                ecid: 0x0123_4567_89ab_cdef,
                serial: Some("OSKITMAC27".to_string()),
            })
            .build()
            .unwrap()
            .join(" ");

        assert!(cmd.contains("vmapple,uuid=0x0123456789abcdef"));
        assert!(cmd.contains("-bios"));
        assert!(cmd.contains("addr=0x120000000,force-raw=on"));
        assert!(cmd.contains("vmapple-virtio-blk-pci,id=vblk-aux,variant=aux,drive=vmapple-aux"));
        assert!(cmd.contains("vmapple-virtio-blk-pci,id=vblk-root,variant=root,drive=drive-root"));
        assert!(cmd.contains("vmapple-cfg.serial=OSKITMAC27"));
        assert!(!cmd.contains("virtio-rng-pci"));
        assert!(!cmd.contains("ramfb"));
        if host.arch() == Arch::Amd64 {
            assert!(cmd.contains("-smp 8"));
        }
    }

    // Verify `PreferRootstock` on `linux-amd64` and WarmRestore omitting `-device loader`.
    let rs_plan = AccelPlan::resolve_with_policy(
        HostPlatform::LinuxAmd64,
        GuestPlatform::MacosArm64,
        MacosArm64Policy::PreferRootstock,
    )
    .unwrap();
    assert_eq!(rs_plan.backend, AccelBackend::Rootstock);
    assert_eq!(rs_plan.execution_tier(), ExecutionTier::Tier3FullSystem);
    let rs_warm = QemuCommandBuilder::new(rs_plan, 8, 8192)
        .memory_mode(MemoryBackendMode::WarmRestore {
            readonly_ram_path: dir.join("ram.bin"),
            incoming: IncomingSource::Defer,
        })
        .storage(StorageLayout::all_null_slots(64 * 1024 * 1024 * 1024))
        .boot(BootConfig::Vmapple {
            bios,
            aux,
            config_bundle: Some(bundle),
            ecid: 0xfeed_beef,
            serial: None,
        })
        .agent_serial(AgentSerialEndpoint::Tcp("127.0.0.1:19001".parse().unwrap()))
        .rootstock_store_path(Some(dir.join("rs.cache")))
        .build()
        .unwrap()
        .join(" ");
    assert!(rs_warm.contains("-accel rootstock,store="));
    assert!(!rs_warm.contains("addr=0x120000000"), "WarmRestore must not overwrite restored RAM at 0x120000000");
    assert!(rs_warm.contains("vmapple-virtio-blk-pci,id=vblk-slot0,variant=root,drive=slot0"));
    assert!(rs_warm.contains("oskit-vsock-pci,id=vsock0,guest-cid=3,guest-port=10240,chardev=agent0"));

    let rs_key = oskit_vmm::SnapshotKey::new(
        "sha256:test",
        GuestPlatform::MacosArm64,
        4,
        8192,
        format!("11.2.0+{}", AccelBackend::Rootstock.label()),
    );
    let tcg_key = oskit_vmm::SnapshotKey::new(
        "sha256:test",
        GuestPlatform::MacosArm64,
        4,
        8192,
        format!("11.2.0+{}", AccelBackend::Mttcg { tb_size_mib: 1024 }.label()),
    );
    assert_ne!(rs_key.fingerprint(), tcg_key.fingerprint());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn three_tier_policy_resolution_supports_tier1_tier2_tier3_and_auto() {
    assert_eq!("auto".parse::<TierPolicy>().unwrap(), TierPolicy::Auto);
    assert_eq!("1".parse::<TierPolicy>().unwrap(), TierPolicy::Tier1);
    assert_eq!("tier2".parse::<TierPolicy>().unwrap(), TierPolicy::Tier2);
    assert_eq!("3".parse::<TierPolicy>().unwrap(), TierPolicy::Tier3);
    assert!("invalid".parse::<TierPolicy>().is_err());

    // Cross-arch Linux under Auto (without requires_full_kernel) routes to Tier 2 micro-VM!
    for (host, guest, expected_microvm_guest, expected_accel) in [
        (
            HostPlatform::LinuxAmd64,
            GuestPlatform::LinuxArm64,
            GuestPlatform::LinuxAmd64,
            AccelBackend::Kvm,
        ),
        (
            HostPlatform::LinuxArm64,
            GuestPlatform::LinuxAmd64,
            GuestPlatform::LinuxArm64,
            AccelBackend::Kvm,
        ),
        (
            HostPlatform::DarwinArm64,
            GuestPlatform::LinuxAmd64,
            GuestPlatform::LinuxArm64,
            AccelBackend::Hvf,
        ),
        (
            HostPlatform::WindowsAmd64,
            GuestPlatform::LinuxArm64,
            GuestPlatform::LinuxAmd64,
            AccelBackend::Whpx { migration_on: true },
        ),
    ] {
        let auto_t2 = AccelPlan::resolve_with_tier(
            host,
            guest,
            MacosArm64Policy::UniversalVmapple,
            TierPolicy::Auto,
            false,
        )
        .unwrap();
        assert_eq!(auto_t2.requested_guest, guest);
        assert_eq!(auto_t2.effective_guest, expected_microvm_guest);
        assert_eq!(auto_t2.backend, expected_accel);
        assert_eq!(
            auto_t2.execution_tier(),
            ExecutionTier::Tier2UserspaceMicroVm
        );

        let explicit_t2 = AccelPlan::resolve_with_tier(
            host,
            guest,
            MacosArm64Policy::UniversalVmapple,
            TierPolicy::Tier2,
            false,
        )
        .unwrap();
        assert_eq!(
            explicit_t2.execution_tier(),
            ExecutionTier::Tier2UserspaceMicroVm
        );

        // When `requires_full_kernel = true`, Auto falls back to Tier 3 full-system!
        let auto_k = AccelPlan::resolve_with_tier(
            host,
            guest,
            MacosArm64Policy::UniversalVmapple,
            TierPolicy::Auto,
            true,
        )
        .unwrap();
        assert_eq!(auto_k.effective_guest, guest);
        assert_eq!(auto_k.execution_tier(), ExecutionTier::Tier3FullSystem);

        // Explicit `--tier 3` routes to Tier 3 full-system!
        let explicit_t3 = AccelPlan::resolve_with_tier(
            host,
            guest,
            MacosArm64Policy::UniversalVmapple,
            TierPolicy::Tier3,
            false,
        )
        .unwrap();
        assert_eq!(explicit_t3.effective_guest, guest);
        assert_eq!(explicit_t3.execution_tier(), ExecutionTier::Tier3FullSystem);

        // Explicit `--tier 1` on cross-arch must fail clearly.
        assert!(
            AccelPlan::resolve_with_tier(
                host,
                guest,
                MacosArm64Policy::UniversalVmapple,
                TierPolicy::Tier1,
                false,
            )
            .is_err()
        );
    }

    // Non-Linux guests reject explicit `--tier 2` and use Tier 3 under Auto when cross-arch.
    assert!(
        AccelPlan::resolve_with_tier(
            HostPlatform::LinuxAmd64,
            GuestPlatform::WindowsArm64,
            MacosArm64Policy::UniversalVmapple,
            TierPolicy::Tier2,
            false,
        )
        .is_err()
    );
    let win_cross = AccelPlan::resolve_with_tier(
        HostPlatform::LinuxAmd64,
        GuestPlatform::WindowsArm64,
        MacosArm64Policy::UniversalVmapple,
        TierPolicy::Auto,
        false,
    )
    .unwrap();
    assert_eq!(win_cross.execution_tier(), ExecutionTier::Tier3FullSystem);
}
