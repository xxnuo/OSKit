# QEMU 11.2.0 深度裁剪、跨平台加速与定制开发方案

## 1. 源码目录、GitHub Fork 与 Git Submodule 跟踪策略

按已确认决策，我们在 GitHub 下建立 **`https://github.com/xxnuo/QEMU.git` Fork**（基于上游 `v11.2.0` tag 拉出 `oskit-11.2` 定制开发分支），并将 `QEMU/` 作为 **Git Submodule** 挂载到主仓中进行源码跟踪与定制开发；同时在 `qemu-custom/` 中保留白名单 Kconfig、跨平台构建脚本与补丁导出工具（便于后续升级上游大版本时审阅 diff 与 rebase）：

```text
OSKit/
├── .gitmodules                    # 绑定 OSKit/QEMU -> https://github.com/xxnuo/QEMU.git (branch = oskit-11.2)
├── QEMU/                          # Git Submodule：完整 QEMU 11.2.0 定制源码树
└── qemu-custom/                   # OSKit 裁剪配置、补丁导出备份与跨平台自动化构建脚本
    ├── VERSION                    # 锁定上游基线版本、commit hash 与依赖库版本 (libslirp, liburing, zstd)
    ├── configs/
    │   ├── x86_64-oskit.mak       # x86_64-softmmu 最小白名单设备 Kconfig (仅 Q35)
    │   └── aarch64-oskit.mak      # aarch64-softmmu 最小白名单设备 Kconfig (仅 virt + 无头 vmapple)
    ├── patches/
    │   ├── common/                # 全平台通用性能与快启补丁 (AIO 线程池预热、QMP 快路径等)
    │   ├── linux/                 # Linux KVM / io_uring / vhost 优化补丁
    │   ├── windows/               # WHPX x64 & ARM64 暂停态快照迁移、Win32 文件通道与 CoW 映射补丁
    │   └── macos/                 # HVF 快照时钟/invtsc 兼容与 QoS 线程优先级补丁
    └── scripts/
        ├── sync-patches.py        # 从 OSKit/QEMU git 提交双向导出/校验补丁序列
        ├── build-linux.sh         # 构建 Linux amd64/arm64 零动态依赖 musl 静态二进制
        ├── build-windows.sh       # 构建 Windows amd64/arm64 原生可执行文件与最小运行时
        └── build-macos.sh         # 构建 macOS arm64/amd64 原生可执行文件并自动注入 HVF entitlement
```

### 为什么选定 QEMU `v11.2.0` 作为基线

1. `anymacfs` 已在 QEMU `11.2.0` 上完成了 Linux KVM 与 Windows WHPX x64 的裁剪构建验证。
2. 经核查 `11.2.0` 源码，其已原生包含 **Windows ARM64 WHPX 后端**（`target/arm/whpx/`，支持 Windows 11 24H2+）以及 **macOS ARM64 HVF 虚拟机状态迁移支持**（`target/arm/hvf/hvf.c`）。
3. 原生集成稳定的 `io_uring` 块后端、`zstd` QCOW2 簇压缩以及 QMP `x-ignore-shared` 共享内存跳过迁移能力。

---

## 2. 极致裁剪方案（编译开关与 Kconfig 白名单）

OSKit **不做通用虚拟化**，拒绝一切历史包袱硬件。每个宿主机发行包仅包含两个高度精简的无头可执行文件：`oskit-qemu-x86_64` 与 `oskit-qemu-aarch64`（外加总计 `< 4 MiB` 的精简固件文件）。

### 2.1 全局 Configure 裁剪策略

- **仅保留的目标架构**：`--target-list=x86_64-softmmu,aarch64-softmmu`（移除全部 `*-linux-user`、`*-bsd-user` 及 30 余种冷门指令集）。
- **彻底禁用的子系统**：
  - 图形与显示客户端：`--disable-gtk --disable-sdl --disable-spice --disable-spice-protocol --disable-curses --disable-opengl --disable-virglrenderer`（仅保留极简内置 `--enable-vnc` 无密码本地 Unix Socket / 回环绑定选项作为可选无头排障帧缓冲查看，默认运行时 `-display none`）。
  - 音频子系统：`--audio-drv-list=`，`--disable-alsa --disable-pa --disable-oss --disable-coreaudio --disable-dsound --disable-pipewire`。
  - 冗余块格式与网络块协议：`--disable-vdi --disable-vvfat --disable-qcow1 --disable-qed --disable-parallels --disable-bochs --disable-cloop --disable-rbd --disable-libiscsi --disable-libnfs --disable-libssh --disable-glusterfs --disable-curl`。
  - 外设、安全芯片与调试膨胀依赖：`--disable-smartcard --disable-libusb --disable-usb-redir --disable-tpm --disable-brlapi --disable-capstone --disable-docs --disable-guest-agent --disable-tools --disable-xen`。
- **显式开启的性能与核心特性**：
  - 压缩与镜像：`--enable-zstd --enable-bzip2 --enable-dmg`。
  - 编译优化：`--enable-lto`（或平台支持的 ThinLTO）+ `--extra-cflags="-O3 -fno-plt"`（AMD64 默认 `-march=x86-64-v2`，ARM64 默认 `-mcpu=generic+crypto+lse`）。
  - 平台专属加速开关：
    - **Linux**：`--static --enable-kvm --enable-vhost-net --enable-vhost-kernel --enable-vhost-user --enable-linux-aio --enable-linux-io-uring --enable-virtfs --enable-slirp`
    - **Windows**：`--enable-whpx --enable-slirp`
    - **macOS**：`--enable-hvf --enable-vhost-user --enable-slirp`

### 2.2 `x86_64-oskit.mak` 设备白名单（仅保留 Q35）

关闭 `CONFIG_PCI_DEVICES=n` 自动全量拉取，仅精确开启以下设备：

| 类别 | 保留项 (`=y`) | 裁剪项 (`=n`) | 保留原因 |
|---|---|---|---|
| **主板芯片组** | `CONFIG_Q35` | `I440FX`, `ISAPC`, `MICROVM`, `NITRO_ENCLAVE`, `XEN_EMU` | Q35 原生支持 PCIe、现代 UEFI、Windows 11、Linux 与 macOS |
| **系统与特殊设备** | `CONFIG_APPLESMC`, `CONFIG_HYPERV`, `CONFIG_ACPI_PCI` | `ISA_IPMI_*`, `PARALLEL`, `FDC`, `SEV`, `SGX`, `TDX`, `VMPORT`, `VMMOUSE`, `AMD_IOMMU`, `VTD` | `APPLESMC` 用于 `macos/amd64`；`HYPERV` 用于 Windows 启蒙定时器与中断加速 |
| **存储控制器** | `CONFIG_VIRTIO_PCI`, `CONFIG_VIRTIO_BLK`, `CONFIG_NVME_PCI`, `CONFIG_AHCI_ICH9` | `VIRTIO_SCSI`, `VHOST_SCSI`, `LSI_SCSI`, `MEGASAS`, `IDE_*`, `NVDIMM`, `VIRTIO_PMEM` | `virtio-blk` 为主力极速盘；`NVME` 与 `ICH9_AHCI`（仅数十 KB）保障原版 Windows/macOS 安装镜像免驱引导 |
| **网络与通信** | `CONFIG_VIRTIO_NET`, `CONFIG_VIRTIO_SERIAL`, `CONFIG_VHOST_VSOCK` (Linux) | `E1000*`, `RTL8139`, `VMXNET3`, `NE2000`, `PCNET`, `ROCKER` | 全线统一 VirtIO 高吞吐网卡，`vsock`/`virtio-serial` 承载 `oskit-agent` |
| **宿主目录与内存** | `CONFIG_VHOST_USER_FS` (POSIX), `CONFIG_VIRTIO_9P` (Linux), `CONFIG_VIRTIO_BALLOON`, `CONFIG_VIRTIO_RNG` | `VIRTIO_CRYPTO`, `VIRTIO_IOMMU`, `VIRTIO_SND`, `VIRTIO_MEM` | `VIRTIO_RNG` 加速客体熵池初始化；`BALLOON` 支持长驻实例动态回收空闲内存 |
| **显示与最小 USB** | `CONFIG_RAMFB`, `CONFIG_USB_XHCI_PCI`, `CONFIG_USB_XHCI_NEC`, `CONFIG_USB_STORAGE_*`, `CONFIG_USB_HID` | `VGA_PCI`, `QXL`, `VIRTIO_VGA`, `VIRTIO_GPU`, `BOCHS_DISPLAY`, `ATI_VGA`, `USB_AUDIO`, `USB_SMARTCARD`, `USB_U2F` | `RAMFB` 仅数千行代码，满足 Windows UEFI GOP 帧缓冲硬性要求及构建镜像排障 |

### 2.3 `aarch64-oskit.mak` 设备白名单（仅保留 ARM `virt` 与跨平台无头 `vmapple`）

上游 `aarch64-softmmu/default.mak` 默认会 `include ../arm-softmmu/default.mak` 拉入超过 60 款嵌入式 32/64 位开发板。OSKit 直接基于 `minimal.mak` 构建：

- **保留机器**：`CONFIG_ARM_VIRT=y`（Linux/Windows ARM64 客体主力机型）与 `CONFIG_VMAPPLE=y`（跨平台无头 `vmapple` 机型，搭配 `Ambrosia` / `Rootstock` / `HVF` / `KVM` / `MTTCG` 在全部 6 个宿主机平台支持无头运行 `macos/arm64`；`darwin-arm64` 宿主机同时保留原生 `AppleVzMacDriver` 作为可选引擎）。
- **中断与固件**：`CONFIG_ARM_GIC=y`、`CONFIG_ARM_GICV3=y`、`CONFIG_ARM_GIC_KVM=y`（Linux）、`CONFIG_PCI_EXPRESS_GENERIC_BRIDGE=y`、`CONFIG_PL011=y`（串口）、`CONFIG_PL031=y`（RTC）、`CONFIG_GPIO_PL061=y`（ACPI 电源键优雅关机）。
- **PCIe 设备集合**：与 `x86_64-oskit.mak` 完全对齐（`VIRTIO_PCI`、`VIRTIO_BLK`、`NVME_PCI`、`VIRTIO_NET`、`E1000E_PCI_EXPRESS`、`VIRTIO_SERIAL`、`VHOST_VSOCK`、`VHOST_USER_FS`、`VIRTIO_BALLOON`、`VIRTIO_RNG`、`RAMFB`、`USB_XHCI_NEC`）。

---

## 3. 六大宿主机原生虚拟化调优与跨架构 MTTCG 策略

### 3.1 原生同构加速（极小性能损失配置）

1. **Linux (`amd64` & `arm64`) — KVM**：
   - CPU 参数：`-accel kvm -cpu host,migratable=on`（Windows 客体自动追加 `hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time,hv_vpindex,hv_runtime,hv_synic,hv_stimer,hv_ipi,hv_tlbflush,hv_frequencies`；macOS `amd64` 客体使用经 OpenCore 验证的 `Haswell-noTSX`/`Penryn` + 宿主机指令集透传 `+avx,+avx2,+aes,+bmi1,+bmi2,+fma,+movbe,+xsave`）。
   - 网络与通信直通：启用 `/dev/vhost-vsock` 零拷贝控制面；具备权限或 `CAP_NET_ADMIN` 时可无缝启用 `vhost-net` 内核态数据包收发。
2. **Windows (`amd64` & `arm64`) — WHPX**：
   - 运行参数：`-accel whpx,migration=on`（可选高性能本地编译模式追加 `ssd=off` 关闭额外 BTB 刷新开销，大幅降低 MMIO 退出延迟）。
   - `x86_64` 主板参数：`-M q35,pic=off,smm=off` + 纯 UEFI 引导，彻底规避 Windows 10/11 WHPX 下传统 8259 PIC 中断无法唤醒 HLT 的上游已知缺陷。
   - `arm64` 主板参数：要求 Windows 11 24H2（2025-05 更新后正式版 WHPX ARM64 API），`-M virt -cpu host`，强制挂载 `-device ramfb` 满足 Windows ARM64 UEFI GOP 线性帧缓冲要求。
3. **macOS (`arm64` & `amd64`) — HVF + VZ 协同**：
   - QEMU HVF 参数：`-accel hvf -cpu host,-invtsc`（显式关闭 `invtsc` 以放行 `target/i386/hvf` VMState 快照保存与恢复）。
   - 线程调度优化：借鉴 `kiri-vmm/src/qos.rs`，在 QEMU vCPU 线程与 IOThread 启动时设置 `QOS_CLASS_USER_INITIATED`，确保在 Apple Silicon 大小核架构下优先调度至 P-Core（性能核），防止 CI 编译任务落入 E-Core 导致速度腰斩。
   - `darwin-arm64` 运行 `macos/arm64` 专属引擎：`crates/oskit-vmm` 内建 `AppleVzMacDriver`，调用 macOS 原生 `Virtualization.framework`，进程构建后自动附加 `com.apple.security.virtualization` 签名权限。

### 3.2 跨架构虚拟化（现阶段内置开关最大化，不深改翻译器）

当宿主机架构与目标镜像架构不一致（例如在 `darwin-arm64` Mac mini 上临时跑 `linux/amd64` 或 `windows/amd64`，或在 `linux-amd64` 服务器上构建测试 `linux/arm64`）时，OSKit 不拒绝运行，自动切换至 QEMU 内置多核并行翻译模式：

- 加速器参数：`-accel tcg,thread=multi,tb-size=1024`（分配 1 GiB 翻译块缓存，彻底避免大型编译任务期间频繁清空重译 TB 缓存，并让每个 Guest vCPU 映射到独立宿主机 OS 线程并行执行）。
- CPU 模型减负：
  - 模拟 `amd64` 时使用 `-cpu max,l3-cache=off,-avx512f`（保留 AVX2/AES，避免昂贵的宽向量软件模拟拖慢常规整数代码）。
  - 模拟 `arm64` 时使用 `-cpu max,sve=off,sme=off,pauth=off`（关闭指针认证 `pauth` 的逐函数签名计算开销与 SVE 大向量开销，实测可令 QEMU ARM64 TCG 整数编译吞吐提升 30%~45%）。
- 后续演进边界：诸如 `box64`/`Rosetta`/跨架构系统调用旁路或 TCG JIT 深度算子融合留待二期专项迭代，一期绝不在此分散主线精力。

---

## 4. `OSKit/QEMU` 核心定制补丁清单

所有对 `OSKit/QEMU` 的修改聚焦于**启动延迟、存储并发、跨平台 CoW 快照与无头跨架构 `vmapple`/`Rootstock` 运行时**，通过 `uv run python qemu-custom/scripts/sync-patches.py [--verify]` 与 `QEMU/` 子模块 (`v11.2.0..HEAD`) 保持 100% 确定性双向同步：

1. **`windows/0001-whpx-x86-allow-opt-in-paused-snapshot-migration-with-full-vcpu-a.patch`**（继承自 `anymacfs` 并实机闭环）：
   - 开放 `-accel whpx,migration=on`，解决暂停态脏页收敛、x2APIC LDR/DFR 恢复报错 `0xc0350005`、多核 AP `StartupSuspend` 唤醒、`WHvX64RegisterTscDeadline` 恢复、RFLAGS 算术标志位覆盖及 `XCR0/XSAVE` 提交顺序共 7 处上游缺陷。
2. **`windows/0002-io-channel-file-enable-binary-file-migration-channels-on-windows.patch`**（继承自 `anymacfs`）：
   - 修复 Windows CRT `QIOChannelFile` 缺少 `O_BINARY` 损坏二进制 `vmstate.bin`、`set_blocking` 报错与 GLib 文件描述符轮询不支持问题。
3. **`windows/0003-whpx-arm64-support-opt-in-paused-snapshot-migration-with-vgicv3.patch`**（OSKit 新增）：
   - 为 `target/arm/whpx/whpx-all.c` 补齐 `-accel whpx,migration=on` 暂停态全量系统寄存器与虚拟 GICv3/Arch Timer 状态导出与恢复，打通 Windows on ARM 宿主机的快照秒启。
4. **`windows/0004-mem-win32-support-cow-file-backed-ram-mapping-for-memory-backend.patch`**（OSKit 新增）：
   - 在 Windows 平台下的 `memory-backend-file`（`util/mmap-alloc.c` / `system/physmem.c`）支持基于只读 `ram.bin` 的 `PAGE_WRITECOPY` + `FILE_MAP_COPY` 操作系统级写时复制映射，对齐 POSIX `mmap(MAP_PRIVATE)` 语义，使 Windows 宿主机热恢复彻底告别全量内存流式读取。
5. **`common/0005-util-thread-pool-prewarm-aio-workers-and-set-macos-p-core-qos.patch`**（OSKit 新增）：
   - 提高 QEMU 块层异步 I/O 线程池默认常驻下限（`min_threads` 由 `0` 调为 `min(host_cpus, 8)`），消除冷启动首波高并发磁盘 I/O 时的逐线程 `pthread_create` 抖动；在 macOS 上为 vCPU 与 IOThread 注入 `pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0)`。
6. **`common/0006-vmapple-rootstock-port-headless-vmapple-rootstock-accel-ascendin.patch`**（OSKit 新增）：
   - 移植并适配跨平台无头 `vmapple` 机型（`CONFIG_VMAPPLE=y`，内置纯软件 AES 实现解除 macOS Security.framework 硬绑定，支持全部 6 宿主运行 `macos/arm64`）、新增 `linux-amd64` 异构 ARM64 硬件页表加速后端 `-accel rootstock`、修正 VirtIO PCI capability 升序排列以兼容 XNU `AppleVirtIO` 驱动。
7. **`common/0007-virtio-rootstock-whpx-add-oskit-vsock-pci-sharedram-multi-restor.patch`**（OSKit 新增）：
   - 新增免特权全平台 `oskit-vsock-pci` 虚拟设备（含 `25 ms -> 200 ms` 指数退避宿主机 Socket 重连）、完善 `SharedRam` 多轮热恢复状态一致性，并在 `virtio_init_region_cache()` 非迁移态显式对未初始化队列零初始化 `VRingUsed.idx`（根治 XNU `AppleVirtIO` 未初始化 `event_vq` 导致恢复断言崩溃）。
8. **`common/0008-backends-meson-enable-hostmem-file-on-windows-for-cow-sharedram.patch`**（OSKit 新增）：
   - 在 `backends/meson.build` 中放开 Windows 平台对 `hostmem-file.c`（`memory-backend-file`）的编译，使补丁 `0004` 的 Win32 `PAGE_WRITECOPY` + `FILE_MAP_COPY` 写时复制内存快照在 Windows 宿主机上完整生效。
