# 三档自动分流总体架构与全平台 `macos/arm64` 实施方案

## 1. 核心目标与总体设计原则

在完成一期（Linux / Windows / `macos-amd64` 基础虚拟化、三层存储、`SharedRam` CoW 热快照、Docker Engine API 兼容）与二期（定制 Linux 6.18 极速内核、L3 FUSE 直挂、双宿主 21/21 镜像矩阵验证）后，本阶段攻克跨平台虚拟化最核心的硬骨头：

1. **在三大操作系统（Linux / macOS / Windows）× 两大处理器架构（AMD64 / ARM64）全部 6 类宿主机上，完整运行 `macos/arm64`（覆盖 macOS 15 Sequoia、macOS 26 Tahoe、macOS 27）**，且支持在无真 Mac 参与的任意宿主上从官方 `.ipsw` 离线制盘与无人值守注入 `oskit-agent`。
2. **建立「QEMU 11.2.0 唯一统一底座 + 三档自动分流调度器」架构**：拒绝一刀切全系统软模拟——**能走真 CPU 绝不翻译，能只翻译用户态软件绝不翻译系统内核，逼不得已跨架构运行完整异构内核时优先走硬件页表加速（Rootstock）并用 `SharedRam` 热快照抹平冷启耗时，需要图形桌面时将绘图指令甩给宿主机真显卡（Vulkan / Metal）**。

```mermaid
flowchart TB
    Req["用户请求: oskit run / docker --context oskit run (--platform / --gpu / --tier)"]
    Sched["OSKit 三档自动分流调度器 (oskit-vmm::tier)"]

    subgraph T1["第一档：满速同构档 (真机 95%+ 性能)"]
        T1_Native["QEMU 11.2 原生硬件虚拟化 (-accel kvm / hvf / whpx)"]
        T1_VZ["darwin-arm64 双擎: AppleVzMacDriver 或 QEMU -M vmapple -accel hvf"]
        T1_Prism["windows-arm64 客体内置 Prism 原生转译普通 x64 .exe"]
    end

    subgraph T2["第二档：高速用户态转译档 (较硬模拟快 4~10 倍)"]
        T2_MicroVM["秒启同架构 4KB 页 Linux 6.18 微虚拟机 (180~450ms SharedRam 热启)"]
        T2_X2A["ARM64 跑 x64: Apple Rosetta 2 / FEX-Emu (1GB 缓存) / Box64 / ARM64 Wine+FEX"]
        T2_A2X["x64 跑 ARM64: Rootstock 进程模式 / Digitalis (Berberis) / Dynarmic"]
        T2_IKernel["受限宿主跑 macOS 用户态: ikernel 静态用户态 XNU + 离线去 PAC + Fast-SVC"]
    end

    subgraph T3["第三档：异构全系统硬啃档 (完整异构内核 + 热快照 + 真 GPU)"]
        T3_Rootstock["x64 Linux KVM 硬件页表加速 (-accel rootstock, 达原生 50%~80%)"]
        T3_MTTCG["QEMU 11.2 MTTCG (-accel tcg,thread=multi, 限 4~8 核, pauth-null=on)"]
        T3_Snap["默认无头模式: SharedRam CoW 固化冷启 -> 1.5~4s 秒级热恢复"]
        T3_GPU["显式 --gpu 模式: Reims vGPU (metal2vulkan) / Yttrium VirtIO-GPU (Venus)"]
    end

    Req --> Sched
    Sched -->|"同架构完整系统 (x64->x64, arm64->arm64)"| T1
    Sched -->|"跨架构跑软件/容器/CLI 且无需异构内核驱动"| T2
    Sched -->|"跨架构必须跑完整异构内核 (.kext / .sys / 原版 OS)"| T3
    T1_Native & T1_VZ --> T1_Prism
    T2_MicroVM --> T2_X2A & T2_A2X & T2_IKernel
    T3_Rootstock & T3_MTTCG --> T3_Snap & T3_GPU
```

---

## 2. 三档自动分流总体架构规范

调度器位于 `crates/oskit-vmm/src/platform.rs`（新增 `ExecutionTier` 与 `TierPolicy`），根据 **宿主机芯片架构 + 宿主机 Hypervisor 能力集 + 目标镜像平台与负载特征（是否要求完整异构内核 / 是否开启 `--gpu`）** 自动分流：

### 2.1 第一档：满速档（同架构跑完整系统，性能达真机 95%+）

- **触发条件**：
  - `amd64` 宿主运行 `linux/amd64`、`windows/amd64`、`macos/amd64`；
  - `arm64` 宿主运行 `linux/arm64`、`windows/arm64`、**`macos/arm64`**；
  - 在 `arm64` 宿主上运行无需 `.sys` 内核驱动的普通 Windows `x64` 应用时，优先引导进入 `windows/arm64`（Windows 11 25H2 ARM64），由微软内置 **Prism** 直接转译运行 `.exe`。
- **底层执行机制**：
  - Linux 开启 `-accel kvm`，macOS 开启 `-accel hvf`（或 `AppleVzMacDriver`），Windows 开启 `-accel whpx,migration=on`。
  - 默认无头 CI 模式全部走 `SharedRam` CoW 热快照（Linux `0.18~0.45s`、macOS `0.8~2.2s`、Windows `8~20s`）；显式开启 `--gpu` 时，Windows 客体挂载 `Yttrium` VirtIO-GPU，macOS 客体挂载 `reims-graphics-pci`（或原生 VZ PVG）。

### 2.2 第二档：高速档（同架构 4KB 微虚拟机 + 用户态转译，比全系统软模拟快 4~10 倍）

- **触发条件**：
  - 跨架构运行 Linux 容器、CLI 编译工具链、Docker 镜像、Android 应用或免内核驱动的桌面/游戏负载（无需加载异构 `.ko` / `.sys` / `.kext`）；
  - 或在硬件缺失 `TGran16`（不支持 16KB Stage-1 页表）且 WHPX/KVM 无法直跑 `vmapple` 的受限 `arm64` 宿主上运行纯用户态 `macos/arm64` 任务。
- **底层执行机制**：
  - **绝不模拟异构内核与异构 MMU 页表**：直接复用第一档硬件加速，在 `180~450 ms` 内热恢复一台与宿主机同架构的 **4KB 页定制 Linux 6.18 微虚拟机**（吃满原生内核、VirtIO 块存储、L3 `/dev/fuse` 目录直挂与 Vulkan 直通速度），在 Guest 用户态通过 `binfmt_misc` 或运行时入口调用用户态转译器：
    1. **`arm64` 宿主跑 `amd64` 负载**：
       - `darwin-arm64` 优先通过 `VZLinuxRosettaDirectoryShare` 挂载宿主机原生 **Rosetta 2**（面向未来 macOS 淘汰 Rosetta 2 的后路无缝切换至 `FEX-Emu`）；
       - `linux-arm64` / `windows-arm64` 微虚机内运行 **FEX-Emu**（配 1 GiB 持久化 JIT 磁盘缓存；跑 Windows 游戏/应用时采用原生 `arm64` Wine + `libarm64ecfex.dll` 路线，对齐 `Hangover` / `Hadron`）或 **Box64**（2 GiB DynaCache）；极轻量 POSIX CLI 场景可选单文件 `Blink`。
    2. **`amd64` 宿主跑 `arm64` 负载**：
       - 运行 `arm64` Linux 程序：优先使用 **Rootstock 用户态进程模式**（支持 `arm64` 与带指针签名的 `arm64e` ELF）或静态 `qemu-aarch64` binfmt；
       - 运行 `arm64` Android 应用：注入开源 **Digitalis**（基于 AOSP 16 Berberis 的开源 `arm64 -> x86_64` 双档 JIT 后端）或闭源 `libndk_translation` / `libhoudini`；嵌入式纯 CPU 场景可内嵌 `Dynarmic`。
    3. **跨架构 / 受限宿主跑 `macos/arm64` 用户态（可选演进快道）**：
       - 借鉴 `iDroid` (`ikernel`) + `WinDroid` + `Droidmony` 范式：在 4KB Linux 微虚机内运行纯静态用户态 XNU 运行时（离线剥离 `arm64e` PAC 指令 + `svc #0x80` / `mrs tpidrro_el0` 2ns 用户态跳板热重写 + `private_file_tail` 16K 尾页零填充 + 320 GiB VA 预留 + 固定基址 `memfd` Commpage/Arena），免去异构 XNU 内核与软件 MMU 开销。

### 2.3 第三档：兜底硬啃档（跨架构跑完整异构系统内核 + 热快照抹平冷启 + 真显卡直通）

- **触发条件**：
  - 必须在 `amd64` 宿主（或不支持 16K 页表的 `windows/arm64` 宿主）上运行**完整原版 `macos/arm64` XNU 内核与系统服务**；
  - 必须在 `arm64` 宿主上运行**原版 `windows/amd64` 内核或 `.sys` 内核驱动**。
- **底层调优铁律**：
  1. **硬件页表优先于 SoftMMU**：在具备 `/dev/kvm` 的 `linux-amd64` 宿主机上，优先启用 **`-accel rootstock,store=<vm_dir>/translated-code`**（借用 x86-64 KVM 硬件页表直接承载转译后的 `arm64`/`arm64e` 内核与用户态，彻底消除 QEMU SoftMMU 软件 TLB 查表开销，实测达原生速度 **50% ~ 80%**）。
  2. **MTTCG 锁争用与指令减负治理**：在 `windows-amd64`、`darwin-amd64` 或无 KVM 的环境下回退 QEMU 11.2 多线程软翻译 `-accel tcg,thread=multi,tb-size=1024`：
     - **严格钳制 vCPU 数量在 `4..=8` 核**（`clamp_tcg_vcpus()`，防止多核争抢内部锁与 `tlbi` 广播导致反降速）；
     - 模拟 `arm64` / `arm64e` 时强制使用 **`-cpu max,sve=off,sme=off,pauth-null=on`**（通过 `pauth-null=on` 让 PAC 指令走零成本空签名语义，干掉拖慢一倍的 QARMA 软件哈希计算，同时关闭 `sme` 规避 macOS 14 `zone_create: element size too large: 74328` 崩溃）；
     - 模拟 `amd64` 时强制使用 **`-cpu max,l3-cache=off,-avx512f`**。
  3. **无头 `SharedRam` 快照与 `--gpu` 真显卡直通严格解耦**：
     - 半虚拟化显卡（`reims-graphics-pci` / `apple-gfx` / `Yttrium` VirtIO-GPU Venus）持有宿主机活跃 Vulkan Pipeline 上下文，在 QEMU 中带迁移阻断（或需多通道重型状态保存），不适合亚秒级 `SharedRam` `x-ignore-shared` 快照。
     - **默认无头模式（CI / Agent / 沙箱）**：不挂 vGPU，`Ambrosia` 自动从 DeviceTree 移除 `gfx` 与 `iosurface-mapper` 节点，macOS 全套后台守护进程、网络、APFS 块盘、`AppleVirtIOSocket` (`oskit-agent`) 100% 正常就绪。通过 `oskit warmup` 一次性跑完 TCG 冷启动（90~150 秒）并固化只读 `ram.bin` + `vmstate.bin`，**后续每次 `oskit run` 仅需 `1.5 ~ 4 秒` 即可完成 CoW 热恢复并开始执行命令**。
     - **显式 `--gpu` 图形模式**：`amd64` 硬跑 `macos/arm64` 挂载 **`reims-graphics-pci` (`reims-vgpu` + `metal2vulkan`)** 将 Metal 实时转译给宿主机 Vulkan 真显卡（macOS 宿主走 KosmicKrisp）；`arm64` 硬跑 `windows/amd64` 挂载 **`Yttrium VirtIO-GPU`**（Linux 宿主走 VirtIO Venus -> Vulkan，macOS 宿主走 DXMT / Metal 后端）。

---

## 3. `macos/arm64`（macOS 15 / 26 / 27）跨六大宿主机全通技术方案

### 3.1 关键技术选型依据：为什么选 `QEMU 11.2 vmapple + Ambrosia + reims-restore`

经对 9 个社区项目源码及本地 3 款官方恢复镜像（`UniversalMac_15.6.1_24G90_Restore.ipsw`、`UniversalMac_26.6.2_25G83_Restore.ipsw`、`UniversalMac_27.3.1_26C91_Restore.ipsw`）的逐一核查：

1. **无需模拟 Apple 私有 AIC / GXF / APRR / SEP**：所有官方 `UniversalMac_*.ipsw` 均内置苹果为虚拟化编译的官方签名内核 **`kernelcache.release.vma2`（`VirtualMac2,1`，对应 QEMU `-M vmapple`）**。该内核原生使用**标准 ARM `GICv3`、标准 ECAM PCIe、`PL011` 串口及苹果内置 `AppleVirtIO{BlockStorage,Network,Socket,Console}` 驱动**（而 `QEMUAppleSilicon` / `vphone-linux` 的 `apple-gxf` + `SEP` 仅针对 iOS `vresearch101` SPTM/TXM）。
2. **`Ambrosia`（`GPL-2.0-or-later OR LGPL-3.0-or-later`）彻底淘汰闭源 `AVPBooter` 并免除宿主机内核补丁**：
   - `Ambrosia`（`-bios ambrosia.bin`）作为开源 Rust 引导固件直接从客体 APFS Preboot 卷读取并加载 `kernelcache.release.vma2`，不运行 `AVPBooter` 与 `iBoot`。
   - 固件在跳入 XNU 前原地完成三项关键修补：① 将 macOS 14+ 中 19 处因 Hypervisor 未实现私有 PAC hypercall（`0xC1000000..0xC1000006`）而死循环的 `hvc #0; cbnz x0, .` 替换为 `nop`；② 向 DeviceTree 追加 `/filesystems/DoNotUseSEP`（消除 macOS 15+ 未加密 Data 卷 APFS panic）；③ 移除 `avp-ctrr`（及无头模式下的 `gfx`/`iosurface-mapper`），并在 **SIP 保持开启** 的前提下通过内存 Auxiliary Kernel Collection 注入 `config.cpio`（含 LocalPolicy 证书锚点补丁与修复上游 Linux KVM GICv3 预变址写指令崩溃的 `kvm.plist`）。
3. **`reims-restore` + `reims-apfs` 实现 Linux / Windows / macOS 全平台纯 Rust 免 Mac 离线制盘**：
   - 无需 Apple Silicon 真机、无需 `hdiutil` 或 `Virtualization.framework`，直接在任意平台流式解析 `.ipsw`（ZIP64 + AEA 解密 + UDIF 随机读取 + Image4 拼接 + Apple TSS 个性化票据请求），由纯 Rust APFS 写入器写出完整 3 分区 GPT（`iBootSystemContainer`、`Container`、`RecoveryOSContainer`）、重封 System 卷 `root_hash.img4`、自签 `LocalPolicy` 并产出 `aux.img` 与 `config.cpio`。
4. **同基线零摩擦融合**：`steelbrain/qemu-reims-vgpu` 分支与 `OSKit/QEMU` **同处 `QEMU v11.2.0` 基线**，许可证同为 `GPL-2.0-or-later`，可按最小白名单精准合入 `OSKit/QEMU` `oskit-11.2` 分支。

### 3.2 六大宿主机 `macos/arm64` 运行矩阵（升级版）

| 宿主机平台 | 主力执行引擎（真 `vma2` XNU 内核，支持 15 / 26 / 27） | 备选 / 降级兜底引擎 | 冷启动耗时（预期） | `SharedRam` / VZ 热恢复目标 |
|---|---|---|---|---|
| **`darwin-arm64`** (`ssh tm` M4) | **双擎**：① 原生 `AppleVzMacDriver`（零损耗官方支持）；② `oskit-qemu-aarch64 -M vmapple -accel hvf,kernel-irqchip=on` + `Ambrosia`（统一 `SharedRam` 快照） | — | `10 ~ 22 s` | **`0.8 ~ 1.8 s`** |
| **`linux-arm64`** (具备 PAC + 16K 页) | `oskit-qemu-aarch64 -M vmapple -accel kvm` + `Ambrosia`（自动附带 `kvm.plist` GIC 补丁） | 无 PAC 芯片走 `-accel rootstock`；无 `TGran16` 芯片走 Tier 2 微 VM 或 MTTCG + `SharedRam` | `12 ~ 25 s` | **`0.8 ~ 1.8 s`** |
| **`windows-arm64`** (Win11 24H2+) | `oskit-qemu-aarch64 -M vmapple -accel whpx,migration=on` + `Ambrosia`（修补 `whpx-all.c` 动态 GIC 基址 + `kvm.plist`） | 若宿主芯片/WHPX 限制 4K 页表或拦截 PAC，自动降级 `-accel tcg,thread=multi` (`pauth-null=on`) + `SharedRam`（或 Tier 2 微 VM） | WHPX `15 ~ 30 s`<br>TCG `90 ~ 150 s` | WHPX **`1.2 ~ 2.5 s`**<br>TCG **`2.0 ~ 4.0 s`** |
| **`linux-amd64`** | **优先**：`-M vmapple -accel rootstock,store=<cache>`（借 KVM 硬件页表，原生 50%~80% 速度）；<br>**通用**：`-M vmapple -accel tcg,thread=multi` (`-smp 4..8 -cpu max,sme=off,pauth-null=on`) | Tier 2 `linux/amd64` 180ms 微 VM + 用户态转译 | Rootstock `30 ~ 50 s`<br>TCG `80 ~ 130 s` | **`1.5 ~ 3.5 s`** |
| **`windows-amd64`** | `oskit-qemu-aarch64 -M vmapple -accel tcg,thread=multi,tb-size=1024 -smp 4..8 -cpu max,sme=off,pauth-null=on` + `Ambrosia` | Tier 2 `linux/amd64` WHPX 微 VM + 用户态转译 | `90 ~ 150 s`（仅 `warmup` 一次） | **`2.0 ~ 4.0 s`** |
| **`darwin-amd64`** | `oskit-qemu-aarch64 -M vmapple -accel tcg,thread=multi,tb-size=1024 -smp 4..8 -cpu max,sme=off,pauth-null=on` + `Ambrosia` | 同构原生跑 `macos/amd64`（15 Sequoia / 26 Tahoe） | `90 ~ 150 s`（仅 `warmup` 一次） | **`2.0 ~ 4.0 s`** |

### 3.3 `OSKit/QEMU 11.2.0` (`oskit-11.2`) 定制改造清单

在保持 `oskit-qemu-aarch64` 无头轻量（`< 22 MiB`）的前提下，在 `OSKit/QEMU` 与 `qemu-custom/configs/aarch64-oskit.mak` 中实施以下精确改动：

1. **`hw/vmapple` 跨平台解耦与内存布局升级**：
   - `hw/vmapple/Kconfig`：移除 `depends on HVF` 与硬性的 `select MAC_PVG_MMIO`（改为 `imply MAC_PVG_MMIO`，使 Linux / Windows / macOS 无头构建均可开启 `CONFIG_VMAPPLE=y`）；开启 `CONFIG_ARM_GICV2M=y`。
   - `hw/vmapple/vmapple.c`：
     - 将 `VMAPPLE_MEM` 基址移至 `0x100000000ULL`（4 GiB），将 `VMAPPLE_PCIE_MMIO` 扩展为 `0x50000000..0x100000000`（`0xb0000000`），满足 XNU PCI BAR `< 4 GiB` 分配器与 `Ambrosia` 内存校验；
     - 在 `0x004ffff8` 映射 8 字节 `create_unimplemented_device("vmapple-dma-doorbell", ...)`，防止 TCG / KVM 下平台驱动探测触发外部中止 panic；
     - 在 `0x1fff0000` 实例化 `arm-gicv2m` 并置位 `V2M_MSI_TYPER` bit 31，打通 macOS 14~27 PCIe MSI 中断（VirtIO 块/网/vsock 必需）；
     - 新增 `hw/vmapple/rtc.c`（`avp-rtc` at `0x30240000`，ID `0xf001`，微秒级 Unix 纪元计数器 + NVRAM 偏移寄存器），消除 `timed` 时钟重置与 TCG 外部中止；
     - 默认 CPU 类型改为在 HVF/KVM/WHPX 下走 `"host"`、TCG/Rootstock 下走 `"max"`（并对 `max` 默认关闭 `sme`）；HVF 下请求 40-bit IPA（`TCR_EL1.IPS`），KVM 下自动取宿主最大 IPA 位宽；
     - 支持加载 `Ambrosia` `config.cpio` 配置包至物理地址 `0x120000000`（或通过 `-device loader` 注入）。
2. **macOS 26 / 27 VirtIO 与 AES 兼容性补丁**：
   - **VirtIO PCI Capabilities 升序链表**：修改 VirtIO PCI modern capability 挂载顺序为由低偏移向高偏移递增链接（解决 **macOS 27** `AppleVirtIO` 枚举死循环/跳过设备问题，确保 `vmapple-virtio-blk-pci`、`virtio-net-pci`、`vhost-vsock-pci` / `virtio-serial-pci` 在 macOS 27 全数就绪）；
   - **`virtio-net-pci` 关闭控制队列选项**：在 `vmapple` 机型上默认关闭 `virtio-net` 的 `ctrl_vq` 及依赖特性，消除 macOS 26.6 / 27.x `configd` 偶发丢中断导致 DHCP 不启动问题；
   - **内置零外部库依赖 AES-256-CBC / SHA 支撑**：`QEMU/crypto/` 在无 `gnutls` 时走内置软件 AES（核查并放开 `qcrypto` 内置 AES-CBC 对 `hw/vmapple/aes.c` 的支持，避免为静态 musl / Windows 构建引入庞大的 `gnutls` 动态链，保障 macOS 26+ 挂载根卷时 `hw/vmapple/aes.c` 命令正常返回）。
3. **TCG `pauth-null=on` 与通用计时器精度补丁**：
   - `target/arm/cpu.c` & `pauth_helper.c`：引入 `pauth-null=on` 属性，在 TCG 下将 PAC 签名/验签简化为确定性轻量位变换（保留指针认证故障语义但砍掉 QARMA 轮函数计算）；
   - `target/arm/gtimer`：修复 `1 GHz` / `24 MHz` 计数器整除 41ns 导致的 1.6% 时钟偏快问题；
   - `target/arm/hvf`：补齐 `ISV=0` 复合访存指令（`ldp`/`stp`/SIMD/预后变址）MMIO 解码仿真，消除 macOS 13+ 在 HVF 下访问设备寄存器触发 `unhandled ISV=0 data abort`。
4. **Windows ARM64 WHPX 动态 GICv3 基址补丁**：
   - `target/arm/whpx/whpx-all.c`：解除 `0x08000000`（`virt` 硬编码）GICD/GICR 地址假设，改为从当前机器的 `GICv3State` 动态读取 Distributor（`vmapple` 为 `0x10000000`）与 Redistributor（`0x10010000`）基址，使 `-M vmapple` 与 `-M virt` 均可复用 WHPX 内核态 vGICv3。
5. **VMState / `SharedRam` 快照兼容性**：
   - 为新增的 `avp-rtc`、`vmapple-cfg`、`vmapple-bdif`、`vmapple-aes` 补齐完整 `VMStateDescription`，确保 `-M vmapple` 在 KVM、HVF、WHPX、Rootstock 与 MTTCG 下 100% 支持 OSKit `SharedRam`（`ram.bin` + `x-ignore-shared` `vmstate.bin`）亚秒/秒级热恢复。

### 3.4 跨平台离线 IPSW 制盘与无人值守 `oskit-agent` 注入流水线

统一 `oskit image bootstrap macos --arch arm64 --ipsw <path>` 在 Linux、Windows、macOS 三端的工作流：

1. **双通道制盘策略**：
   - **通用跨平台离线通道（默认，适用于全部 6 宿主 `-M vmapple + Ambrosia`）**：
     - 将 `reims-restore` + `reims-apfs` 整合为独立工具/子crate（`oskit-ipsw-restore`，遵循 LGPL-3.0 边界或独立进程调用）：读取本地 `.ipsw`，向 Apple TSS 获取 `vma2macosap` 签名票据，写出 `base.raw`（GPT + 3 个 APFS 容器）、`auxiliary.img`、`ecid` 与 `config.cpio`（含 LocalPolicy 锚点补丁；KVM/WHPX 运行时自动叠加 `kvm.plist`）。
     - **零人工干预 `oskit-agent` 预埋**：在写出 `Macintosh HD` System 卷并计算我们自有的 `root_hash.img4` 封印之前，直接向 System 卷内的 Data 卷模板目录 `/System/Library/Templates/Data/` 注入：
       - `usr/local/bin/oskit-agent`（`aarch64-apple-darwin` 静态 Mach-O，`0755`）
       - `Library/LaunchDaemons/io.oskit.agent.plist`（`RunAtLoad=true`, `KeepAlive=true`，`0644` root:wheel）
       - `private/var/db/.AppleSetupDone`（跳过 Setup Assistant 首次向导）
     - **自动两阶段首启封盘（`EACS` + `finish_eacs`）**：
       - 第 1 次引导带 `-no-reboot`，macOS 内置 `EACS` 自动创建 `Macintosh HD - Data` 卷并将上述模板中的 `oskit-agent`、`io.oskit.agent.plist` 与 `.AppleSetupDone` 原生铺设进 Data 卷，随后触发 `guest-reset` 退出 QEMU；
       - 宿主机执行 `finish_eacs()` 恢复被 EACS 清理的 `LocalPolicy` 与 NVRAM nonces；
       - 第 2 次引导直接进入完整就绪系统，`launchd` 自动拉起 `oskit-agent` 并通过 `AppleVirtIOSocket`（`AF_VSOCK` 端口 `10240`）完成握手；随即自动或按需执行 `oskit warmup` 生成 `SharedRam` 热快照。
   - **Apple Silicon 原生 `AppleVz` 通道（`darwin-arm64` 可选 `--backend vz`）**：
     - 调用 `VZMacOSInstaller` 完成官方恢复安装（产出 Apple 官方密钥签名的 `base.raw`、`auxiliary.img`、`hardware_model.bin`、`machine_id.bin`）；
     - 安装完成后由宿主机通过 `hdiutil attach -nomount` 挂载 `base.raw` 中的未加密 `Data` 卷，一键写入 `oskit-agent`、`io.oskit.agent.plist` 与 `.AppleSetupDone` 后卸载，实现 100% 免 GUI 无人值守闭环。

### 3.5 `AppleVzMacDriver` (`vz_macos.rs`) 现存 6 项缺口补全清单

在 `ssh tm`（Apple M4, macOS 27.3.1）上落地并实测修复审计发现的全部缺口：

1. **`boot_apple_vz` 补齐 `agent.init_instance()` 调用**（`crates/oskit-vmm/src/vm.rs`）：与 QEMU `boot_cold_with_kind` 对齐，连接 vsock `oskit-agent` 后立即下发 `InitInstanceRequest`，打通 VZ 下的 hostname、时钟、静态 IP/网关/DNS/MTU 9000、L2 APFS 块卷自动格式化挂载与 L3 回环 NFSv3 目录共享。
2. **构建与分发自动签名 `com.apple.security.virtualization`**：在 `xtask` 及 macOS 构建脚本中为 `oskit` 二进制自动执行 `codesign --entitlements` 注入 `com.apple.security.virtualization`（QEMU 二进制继续注入 `com.apple.security.hypervisor`）。
3. **IPSW 安装后自动注入 `oskit-agent`**：在 `install_macos_from_ipsw` 完成后自动挂载客体 `Data` 卷注入 `aarch64-apple-darwin` 版 `oskit-agent`、LaunchDaemon plist 与 `.AppleSetupDone`。
4. **L2 块设备序列号透传**：在 `vz_macos.rs` 构建 `VZVirtioBlockDeviceConfiguration` 时调用 `setBlockDeviceIdentifier:` 写入 `DiskAttachment.serial`，使 Guest `ioreg` 精确匹配多块 L2 数据卷。
5. **VZ 原生热快照闭环**：接通 APFS `clonefile`（0ms 克隆 `base.raw` + `auxiliary.img`）配合 `saveMachineStateToURL:` / `restoreMachineStateFromURL:`，对齐 `oskit warmup` 与热启动语义。
6. **无头串口与错误诊断加固**：完善 VZ 串口日志落盘与安装进度回调，确保 CI 无头环境下可精确追踪引导耗时与内核输出。

---

## 4. 社区前沿参考生态与在 OSKit 中的定位总表

| 领域 | 项目与仓库 | 许可证 | 在 OSKit 架构中的明确定位 |
|---|---|---|---|
| **唯一核心底座** | `QEMU 11.2.0` (`OSKit/QEMU` `oskit-11.2`) | GPL-2.0 | 跨 Win/macOS/Linux 六宿主唯一 VMM 核心底座（保留 `q35`、`virt`、跨平台 `vmapple`） |
| **`macos/arm64` 引导与制盘** | `steelbrain/ambrosia` · `reims-restore` (`steelbrain/reims-vgpu`) | GPL-2.0 / LGPL-3.0 | **核心采纳**：开源 `-bios ambrosia.bin` 固件与全平台免 Mac 纯 Rust IPSW 离线恢复引擎（通吃 macOS 14~27.3） |
| **x64 硬件页表跨架构加速** | `steelbrain/rootstock` · `avisi-group/captive` | GPL-2.0 / LGPL-3.0 | **核心采纳（Rootstock）**：作为 `linux-amd64`（及无 PAC `linux-arm64`）跑 `arm64`/`arm64e` 完整 VM（含 macOS 14~27）的 KVM 硬件页表 JIT 加速器 |
| **跨平台真 GPU 直通** | `steelbrain/reims-vgpu` (`metal2vulkan`) · `arehnman/yttrium-virtio-gpu` · `3Shain/dxmt` | GPL-2.0 / LGPL-3.0 | **按需 `--gpu` 插件**：`reims-vgpu` 负责 macOS 客体 Metal->Vulkan；`Yttrium` 负责 Windows 客体 D3D9/10/11->VirtIO Venus Vulkan |
| **开源 XNU / 内核模块路线** | `UniXNU/UniXNU` · `AFK-surf/xnulinux` | BSD-2 / APSL-2.0 | 备选参考：`UniXNU` 验证了 4K 页表跑 XNU 与标准 QARMA PAC/缺失指令陷入仿真；`xnulinux` 验证了 4K Linux EL1 承载 `vm16k=1` 真 XNU |
| **用户态异构内核范式** | `tiann/iDroid` · `WindySha/WinDroid` · `NarYuki/Droidmony` | GPL-3.0 | **第二档技术参考**：离线去 PAC（`NoPauth` + 惰性 `pacga` SipHash 桩）、2ns Fast-SVC 跳板、`private_file_tail` 16K 尾页补齐、固定基址 `memfd` Arena |
| **第二档微 VM 与用户态转译** | `containers/libkrun` · `AsahiLinux/muvm` · `FEX-Emu/FEX` · `ptitSeb/box64` · `Broyojo/hadron` · `DigitalisX64/digitalis` · `jart/blink` | MIT / Apache-2.0 / GPL | **第二档组件参考**：4KB 同构 Linux 微虚机内接入 Rosetta 2 / `FEX-Emu`（x64->arm64）与 `Rootstock` / `Digitalis`（arm64->x64） |
| **特定场景对照参考** | `YahiaAngelo/vphone-linux` · `riftaway7-code/anathema` · `utmapp/UTM` · `lima-vm/lima` · `tamnd/ruvm` · `arancini` | GPL / MIT | `vphone-linux` 用于后续扩展 iOS (`vresearch101`)；`anathema` 作为 `macos/amd64` 27.3 延续参考；`Lima`/`UTM` 参考多档调度 UX |

---

## 5. 分步实践与真机验收路线图（Step-by-Step Execution Plan）

严格遵循“每完成一个完整闭环即真机验证、单测回归、独立 Commit 并 Push”的工程纪律推进：

### Phase 1：`darwin-arm64`（`ssh tm` Apple M4）原生 `AppleVz` 闭环与 3 款 IPSW 真机基准线
- **代码改动**：
  1. 修复 `crates/oskit-vmm/src/vm.rs` 中 `boot_apple_vz` 漏调 `init_instance()` 问题；
  2. 在 `crates/oskit-vmm/src/vz_macos.rs` 补齐 `setBlockDeviceIdentifier:` L2 序列号透传、VZ 状态保存/恢复 API 接线及安装后客体 `Data` 卷无人值守 `oskit-agent` + `.AppleSetupDone` 注入；
  3. 在 `xtask` / 构建流程补齐 macOS `com.apple.security.virtualization` 自动签名；
  4. 放开 `platform.rs` 的多档策略抽象骨架（`ExecutionTier`）。
- **真机验收（`ssh tm`）**：在 Apple M4 上实机编译 `oskit` + `oskit-agent`，使用 IPSW（优先 `26.6.2` / `27.3.1` / `15.6.1`）完成无人值守安装、冷启动、`AF_VSOCK` 握手、静态网络、L2 APFS 卷、L3 回环 NFSv3 目录直挂与 VZ 快照热恢复验证。

### Phase 2：`OSKit/QEMU 11.2.0` 跨平台 `-M vmapple` 改造与 `Ambrosia` 固件集成
- **代码改动**：
  1. 在 `OSKit/QEMU` (`oskit-11.2`) 合入跨平台无头 `vmapple` 改造（解耦 HVF/PVG、4 GiB RAM 布局、`avp-rtc`、`DMA doorbell`、`GICv2m` MSI、`virtio-net` 无 `ctrl_vq`、VirtIO PCI capability 升序链表、TCG `pauth-null=on`、内置 crypto AES-256-CBC、`whpx-all.c` 动态 GICv3 基址及完整 VMState 快照支持），同步导出补丁至 `qemu-custom/patches/` 并开启 `aarch64-oskit.mak` 中 `CONFIG_VMAPPLE=y`；
  2. 编译打包 `Ambrosia` 固件（`ambrosia.bin`）纳入 OSKit `runtime/share/` 固件分发目录；
  3. 在 `crates/oskit-vmm`（`platform.rs`, `args.rs`, `vm.rs`）新增 `BootMode::Vmapple` 与三档自动分流调度器（`darwin-arm64` 支持 `AppleVz` / `Vmapple+HVF`，`linux-arm64` 走 `Vmapple+KVM`，`windows-arm64` 走 `Vmapple+WHPX/TCG`，三大 `amd64` 宿主走 `Vmapple+Rootstock/MTTCG` 并自动钳制 4~8 核与 `pauth-null=on`）。
- **构建验收**：在本机 `linux-amd64`、远端 `linux-arm64`（`nvidia@lzc-pod-plsaEK.lan`）与 `darwin-arm64`（`ssh tm`）完成新版 `oskit-qemu-aarch64` 编译与 QMP `-M vmapple` 自检。

### Phase 3：纯 Rust 全平台免 Mac 离线 IPSW 制盘与无人值守 `oskit-agent` 封盘
- **代码改动**：
  1. 集成 `reims-restore` + `reims-apfs` 构建离线恢复工具 `oskit-ipsw-restore`（或内建子模块），扩展其 System 卷构建管线以在重封 `root_hash.img4` 前向 `/System/Library/Templates/Data/` 自动注入 `oskit-agent`、`io.oskit.agent.plist` 与 `.AppleSetupDone`；
  2. 打通 `oskit image bootstrap macos --arch arm64 --ipsw <file>` 在 Linux / Windows / macOS 全平台上的「离线写盘 -> 首启 EACS 自动建 Data 卷 -> `finish_eacs` -> 次启 `oskit-agent` 就绪并固化 `SharedRam` 快照」全自动流水线。
- **真机验收**：在 **无 Mac 参与的 Linux 宿主机** 上直接从本地 `UniversalMac_*.ipsw` 离线生成可启动 `macos/arm64` 镜像。

### Phase 4：跨架构与异构宿主真机全链路验证（`kompiler.lan`、`lzc-pod-plsaEK.lan`、`ssh tm`）+ `Rootstock` 加速接入
- **三台专用真机分工**：
  - **`amd64` Linux KVM 主力编译与跨架构测试机**：`ssh xxnuo@kompiler.lan`（高速多核编译 QEMU / Rust 产物，执行 `Rootstock` 硬件页表加速与 MTTCG + `SharedRam` 秒级热恢复实测）；
  - **`arm64` Linux KVM 真机测试机**：`ssh nvidia@lzc-pod-plsaEK.lan`（执行 ARMv9 KVM `-M vmapple` + `Ambrosia` `kvm.plist` 原生满速实测）；
  - **`arm64` macOS (Apple Silicon) 真机测试机**：`ssh tm`（Apple M4，执行 `AppleVzMacDriver` 与 `-M vmapple -accel hvf` 双擎实测）。
- **代码改动与真机验收**：
  1. 在 **`linux-arm64`（`nvidia@lzc-pod-plsaEK.lan` KVM）** 上实机启动 `macos/arm64`（验证 `kvm.plist`、冷启动、`AF_VSOCK` / `virtio-serial` `oskit-agent`、网络、L2 APFS、L3 NFSv3 与 `SharedRam` 秒级热恢复）；
  2. 在 **`linux-amd64`（`xxnuo@kompiler.lan` MTTCG + `pauth-null=on`）** 上实机冷启动 `macos/arm64` 并执行 `oskit warmup` 生成 `SharedRam` CoW 快照，实测 **`1.5 ~ 4 秒` 跨架构热恢复执行 `uname -m` (`arm64`) 与 `sw_vers`**；
  3. 编译并接入 **`Rootstock`（`-accel rootstock`）**，在 `xxnuo@kompiler.lan` KVM 上对比验证硬件页表 JIT 加速运行 `macos/arm64` 与 `linux/arm64` 的性能跃升；
  4. 在 **`darwin-arm64`（`ssh tm`）** 上同时验证 `AppleVz` 与 `oskit-qemu-aarch64 -M vmapple -accel hvf` 双路径，交叉编译 Windows `oskit` / `oskit-qemu-aarch64` 产物并完成全工作区单测回归与推送。

---

## 6. 三台物理真机实测验收结果（全部 PASS）

已在三类核心物理宿主上使用三代官方 Apple `.ipsw`（macOS 15.6.1 Sequoia、macOS 26.6.2 Tahoe、macOS 27.2.1）完成端到端无人值守制盘、冷热启动、网络、L2 APFS 持久化块卷、L3 回环 NFSv3 目录直挂与 `oskit cp`/`exec` 全链路验收：

| 宿主机硬件与系统 | 客体 IPSW 版本 | 执行引擎与加速器 | 免 Mac / 零特权制盘耗时 | 冷启动耗时 | 热快照恢复耗时 | L2 APFS / L3 NFSv3 / 网络 / `cp` |
|---|---|---|---|---|---|---|
| **`linux-amd64`** (`xxnuo@kompiler.lan`, Ryzen 9 9950X Zen 5 16C/32T, Btrfs) | **macOS 26.6.2 Tahoe** (`25G83`, `arm64`) | **Mode A**: `QEMU 11.2 -M vmapple -accel rootstock` (KVM 硬件页表, 4C/8GiB) | **`188.49 s`** (`21.44 GiB`, 免 Mac 纯 Linux 离线制盘) | **`18.82 s`** | **`3.36 s`** (`SharedRam` CoW `4.22 GiB`, 提速 `5.6x`) | **PASS**（`en0` MTU 9000、L2 `/mnt/data`、L3 `/mnt/bind` & `/tmp/bind`、`cp`） |
| **`linux-amd64`** (`xxnuo@kompiler.lan`, Ryzen 9 9950X Zen 5 16C/32T, Btrfs) | **macOS 26.6.2 Tahoe** (`25G83`, `arm64`) | **Mode B**: `QEMU 11.2 -M vmapple -accel tcg,thread=multi` (`pauth-null=on`, 4C/8GiB) | 同上复用 | `136.37 s` | **`5.48 s`** (`SharedRam` CoW, 提速 **`24.9x`**) | **PASS**（`en0` IPv4、L2 `/mnt/data`、L3 `/mnt/bind`、`cp`） |
| **`darwin-arm64`** (`ssh tm`, Apple M4 10C/32GiB, macOS 27.3.1, APFS) | **macOS 27.2.1** (`26B131`, `arm64`) | **Engine 1**: 原生 `AppleVzMacDriver` (`Virtualization.framework`, 4C/6GiB) | `374.46 s`（免 `sudo` 纯 Rust APFS Fletcher-64 `0:0` 封盘） | **`16.10 s`** | —（无头锁定会话自动回退 APFS 0ms 克隆冷启） | **PASS**（`en0` IPv4、L2 `/mnt/l2` 裸/GPT APFS、L3 `/mnt/host` `15.92 s`、`cp`） |
| **`darwin-arm64`** (`ssh tm`, Apple M4 10C/32GiB, macOS 27.3.1, APFS) | **macOS 27.2.1** (`26B131`, `arm64`) | **Engine 2**: `QEMU 11.2 -M vmapple -accel hvf` + `Ambrosia` + `oskit-vsock-pci` (4C/6GiB) | `329.23 s`（纯 Rust 离线制盘 + EACS 首启） | **`12.98 s`** | **`0.841 s`**（免钥匙串无头 SSH 快照，提速 **`15.4x`**） | **PASS**（`en0` MTU 9000、L2 `/mnt/l2`、热恢复直挂 L3 `/mnt/host` **`0.891 s`**、`cp`） |
| **`linux-arm64`** (`nvidia@lzc-pod-plsaEK.lan`, 14C Tegra ARMv9, 16KB KVM, 无 `vhost_vsock`) | **macOS 15.6.1 Sequoia** (`24G90`, `arm64`) | `QEMU 11.2 -M vmapple -accel kvm` + `Ambrosia` (`kvm.plist`) + 纯用户态 `oskit-vsock-pci` (`port 10240`) | `514.13 s` (`18.53 GiB`, 免 Mac 纯 Linux 离线制盘) | **`19.77 s`** | **`1.024 s`** (`SharedRam` CoW `4.23 GiB`, 提速 **`19.3x`**) | **PASS**（`en0` MTU 9000、L2 `/mnt/l2`、热恢复直挂 L3 `/mnt/host` `1.326 s`、`cp` `58 ms`） |

