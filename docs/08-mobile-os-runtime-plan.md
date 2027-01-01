# 移动操作系统运行时架构规划（Android / OpenHarmony / iOS）

## 1. 目标与现实边界声明

在完成 6 宿主 × 6 客体（Linux / Windows / macOS × AMD64 / ARM64）桌面与服务器级虚拟化底座及三档自动分流架构（详见 [07-three-tier-dispatch-and-universal-macos-arm64.md](./07-three-tier-dispatch-and-universal-macos-arm64.md)）后，本文档规划 OSKit 向三大移动操作系统（Android、OpenHarmony / HarmonyOS、iOS）扩展的工程方案。

移动端生态在内核 ABI、固件签名、硬件信任根与软件许可证上与桌面/服务器 OS 存在本质差异。为确保路线务实、可施工、不偏离 OSKit 轻量无头与快速启动定位，本规划在开工前确立两条不可逾越的技术红线：

1. **纯开源跨宿主高速闭环域（纳入 OSKit 主线微虚机底座）**：
   - **Android（P0）**：基于 AOSP / Redroid / LineageOS GSI 等开源用户态，运行在 OSKit 定制 Linux 6.18 `mobile` 微虚机内。全 6 类宿主机均可通过原生硬件加速（KVM / HVF / WHPX）免嵌套虚拟化运行，并完整继承 `SharedRam` CoW 亚秒/秒级热恢复、L2 持久化块卷、L3 宿主机目录直挂与用户态网络端口直通能力。
   - **OpenHarmony 标准系统（P1）**：基于 Apache-2.0 开源标准系统，复用 `mobile` Linux 6.18 微虚机与热快照底座，原生面向无头构建、`.hap` 自动化测试与 CI 流水线。
2. **强依赖闭源固件 / 签名证书 / 特定宿主工具链域（仅通过外部 Provider / 进程外插件承接）**：
   - **商业 HarmonyOS 7 / NEXT（P3）**：强依赖闭源固件、硬件签名证书与移动端特定 GPU 驱动（且社区用户态适配项目多为 AGPL-3.0 强传染协议），不纳入 OSKit 核心虚拟化引擎，仅保留外部 Provider 适配契约（如封装官方 DevEco Emulator CLI）。
   - **iOS（P2 / P3）**：不存在“纯开源、跨六宿主、免闭源固件、轻量级”的通用全功能方案。按场景拆分为三条受控路径：`arm64` 宿主通过进程外 GPL-3.0 插件挂接 `iDroid`（`ikernel`）、macOS 宿主通过外部 Provider 封装官方 `CoreSimulator`（`xcrun simctl`），而 `vphone-linux` 全系统虚拟化因与主线无头 `-M vmapple` 架构冲突巨大暂不并入主线 QEMU。

### 1.1 移动三系统能力总览与分级矩阵

| 目标系统 | 平台标识 | 开源 / 闭源属性 | OSKit 执行归属 | 宿主机覆盖范围 | 预计冷 / 热启动 | 优先级 |
|---|---|---|---|---|---|---|
| **Android（开源用户态）** | `android/amd64`, `android/arm64` | 纯开源闭环（GMS / `libndk` / `libhoudini` 为外部可选挂载） | 主线内置：同构 **Tier 1**；x64 跑 arm64 APK 走 **Tier 2**（`Digitalis`） | 全 6 宿主原生加速（无嵌套虚拟化） | 冷启 10~25 s<br>热恢复 **0.5~2.0 s** | **P0（首选落地）** |
| **OpenHarmony 标准系统** | `openharmony/arm64`, `openharmony/amd64` | 纯开源闭环（Apache-2.0） | 主线内置：复用 `mobile` Linux 6.18 微虚机（同构 **Tier 1** / 跨架构 **Tier 2/3**） | `arm64` 宿主最优，`amd64` 宿主可用 | 冷启 12~30 s<br>热恢复 **1.0~3.0 s** | **P1（次选落地）** |
| **iOS（`arm64` 用户态插件）** | `ios/arm64` | 依赖苹果闭源 IPSW；插件本体 `GPL-3.0-or-later`；仅未加密 `.ipa` | 进程外 **Runtime Plugin**（运行于 OSKit `arm64` Linux 6.18 微虚机内） | **仅 `arm64` 宿主**（`darwin-arm64` / `linux-arm64` / `windows-arm64`） | 冷启 < 60 s（有缓存）<br>热恢复目标 **1~3 s** | **P2（按需插件）** |
| **iOS（Simulator Provider）** | `ios/simulator` | 依赖苹果闭源 Xcode / `CoreSimulator`；仅 Simulator ABI `.app` | 进程外 **External Provider**（封装 `xcrun simctl`） | **仅 macOS 宿主**（`darwin-arm64` / `darwin-amd64`） | **1~4 s**（共享宿主 XNU） | **P2（macOS CI 封装）** |
| **商业 HarmonyOS 7 / NEXT** | `harmonyos/*` | 依赖闭源固件与真机证书；社区 `Droidmony` 为 `AGPL-3.0` | 进程外 **External Provider**（仅规划封装 DevEco Emulator CLI） | 受限于官方工具链支持宿主 | 取决于外部模拟器 | **P3（仅外部对接）** |
| **iOS（全系统研究型 VM）** | `ios/arm64` (`vresearch101`) | 依赖闭源 IPSW 与重改 `QEMUAppleSilicon`（GXF/SEP） | **暂不并入主线**（评估结论见第 5.3 节） | `linux-amd64` (TCG) / 打补丁内核的 Apple Silicon Linux | x86 TCG 解锁 3~5 min | **P3（暂缓）** |

---

## 2. 开源许可证合规与进程外隔离架构

### 2.1 许可证合规红线

OSKit 主仓 Rust Workspace（`crates/*`、`xtask`、`kernel-custom` 配置脚本等）统一采用 **`Apache-2.0`** 许可证发布；定制 QEMU 底座（`OSKit/QEMU`）遵循 **`GPL-2.0-or-later`**，以独立子进程方式被 `oskit-vmm` 调起，边界清晰。

在引入移动生态组件时，必须严格遵守以下四条合规红线：

1. **严禁 GPL-3.0 / AGPL-3.0 源码混编与静态链接**：
   - 严禁将 `GPL-3.0-or-later`（如 `tiann/iDroid`、`ikernel`、`WindySha/WinDroid`）或 `AGPL-3.0`（如 `NarYuki/Droidmony`）项目的任何源码、头文件、静态库或翻译产物并入 OSKit 主仓 crates。
   - 若项目需要协同上述工具工作，必须保持独立代码仓库与独立构建分发，运行时严格通过操作系统进程边界通信。
2. **严禁主仓分发闭源商业固件与专有转译库**：
   - OSKit 仓库、Release 产物与官方镜像索引严禁包含或镜像分发苹果 `.ipsw`、华为商业 HarmonyOS 固件、Google GMS / Play Store APK、Intel `libhoudini` 或 Google 闭源 `libndk_translation`。
   - 所有闭源资产只能由终端用户在本地依据对应厂商许可自行获取，通过显式路径参数或挂载钩子注入运行时实例。
3. **内核产物遵循 GPL-2.0 独立源码配置透明原则**：
   - `kernel-custom/` 仅维护面向标准上游 Linux 6.18 LTS 的白名单 Kconfig 片段、构建脚本与独立开源补丁；构建产物 `oskit-vmlinuz-mobile-*` 随对应 `.config` 一并输出。
4. **CI 静态门禁护栏**：
   - 后续落地移动特性时，必须在仓库检查流程中纳入依赖许可证白名单核查（禁止 Cargo 依赖树引入 GPL-3.0 / AGPL-3.0），并核对默认构建产物中无未授权闭源二进制。

### 2.2 进程外 Runtime Plugin / External Provider 契约接口

为在不污染 `Apache-2.0` 主仓的前提下，统一纳管外部模拟器、受限许可插件与宿主专有工具链，在 `crates/oskit-vmm` 规划一层轻量级、进程外通信的 **External Runtime Provider 协议**（基于 `stdio` JSON-RPC 2.0 行协议或本地 Unix Domain Socket / Named Pipe）：

```mermaid
flowchart LR
    Core["OSKit 主控引擎 (Apache-2.0)\noskit / oskit-vmm"]
    InTree["主线微虚机底座\nQEMU 11.2 + Linux 6.18 mobile\n(Android / OpenHarmony)"]
    Proto["External Provider 协议\nJSON-RPC 2.0 over stdio / IPC\n严格进程隔离"]
    P_iDroid["独立插件进程: oskit-provider-idroid\n(GPL-3.0 外部仓库, ARM64 Linux 微VM内)"]
    P_Sim["独立插件进程: oskit-provider-simctl\n(macOS 宿主封装 xcrun simctl)"]
    P_DevEco["独立插件进程: oskit-provider-deveco\n(外部封装 DevEco Emulator CLI)"]

    Core -->|"直接托管 (Tier 1/2/3)"| InTree
    Core -->|"OS 进程边界"| Proto
    Proto --> P_iDroid
    Proto --> P_Sim
    Proto --> P_DevEco
```

#### 插件发现与最小方法集

- **发现机制**：OSKit 按约定扫描 `<runtime_dir>/plugins/oskit-provider-<name>`（或环境变量 `OSKIT_PROVIDER_DIRS` 指定目录），不自动下载第三方非 Apache-2.0 二进制，由用户显式安装启用。
- **契约方法（JSON-RPC 2.0）**：

| 方法名 | 方向 | 语义与最小字段 |
|---|---|---|
| `provider.capabilities` | Core -> Plugin | 返回插件名称、版本、声明许可证、支持的 `GuestPlatform` 列表、所需宿主机条件、是否支持快照/端口转发/文件同步 |
| `instance.create` | Core -> Plugin | 传入实例 ID、外部固件或镜像路径（用户本地路径）、CPU/内存上限、端口映射表、挂载目录列表、环境变量 |
| `instance.start` / `instance.stop` | Core -> Plugin | 启动或优雅停止实例，返回就绪状态与调试端点（如 `adb`/`hdc`/设备 UDID） |
| `instance.exec` | Core -> Plugin | 在目标移动环境内执行非交互命令（或附加流式输出），返回退出码与标准输出/错误 |
| `instance.forward` | Core -> Plugin | 建立或查询宿主机到客体调试/服务端口的转发映射 |
| `instance.destroy` | Core -> Plugin | 清理实例磁盘与全部子进程，保证零进程残留 |

该契约使 `oskit ps`、`oskit exec`、`oskit stop`、`oskit rm` 以及 RunnerKit 调度层能以一致模型管理外部运行时，同时从架构上彻底隔离许可证传染风险与崩溃故障域。

---

## 3. P0：Android 高效微虚机与跨架构转译方案（`android/arm64`、`android/amd64`）

Android 是当前与 OSKit 三档架构契合度最高、可 100% 纯开源闭环落地的移动系统。设计核心是：**摒弃“传统模拟手机全套硬件 + 嵌套虚拟化”的笨重路径，直接利用 OSKit 同构 4KB 页 Linux 6.18 微虚机原生承载 Android 用户态，结合 `SharedRam` 快照实现秒级可用，跨架构场景则由同构微虚机 + 开源用户态二进制转译（`Digitalis`）承接。**

### 3.1 `kernel-custom` 独立 `mobile` Linux 6.18.71 内核变体

#### 为什么要独立变体，而非修改现有极简内核

OSKit 现有主线内核（`kernel-custom/VERSION` 锚定 `6.18.71`，`allnoconfig` 白名单 + `CONFIG_MODULES=n`）已针对无头容器微虚机极致瘦身：
- `oskit-vmlinuz-x86_64`：**6.2 MiB**
- `oskit-vmlinuz-aarch64`：**9.8 MiB**
- `kernel-custom/scripts/build-kernels.sh` 硬性门禁为 `MAX_KERNEL_BYTES = 12 MiB`，`aarch64` 仅余约 **2.2 MiB** 空间。

Android 必需的 `binderfs`、`dma-buf`、`erofs`、`DRM` + `VKMS` 与 `uinput` 等子系统一旦强行塞入主线极简内核，必然导致 `aarch64` 突破 12 MiB 门禁，同时拖慢普通 Linux 微虚机的冷启动与页表驻留内存。因此采用**双变体构建策略**：

- **保留主线极简内核不动**：`oskit-vmlinuz-{x86_64,aarch64}` 继续维持 `<= 12 MiB` 门禁，专供标准 Linux 客体与 Tier 2 Linux 转译微虚机。
- **新增 `mobile` 独立内核变体**：在 `kernel-custom/configs/` 新增 `mobile-oskit.config`，构建时合并 `common-oskit.config + <arch>-oskit.config + mobile-oskit.config`，产出 `oskit-vmlinuz-mobile-{x86_64,aarch64}`（通过 `./kernel-custom/scripts/build-kernels.sh --variant mobile` 触发，默认不阻塞无头内核构建）。

#### `mobile-oskit.config` 精确 Kconfig 增量清单与体积预算

OSKit 现有 `common-oskit.config` 已开启 `CONFIG_SECCOMP_FILTER=y`、`CONFIG_SHMEM=y`、`CONFIG_BINFMT_MISC=y`、`CONFIG_PSI=y`（满足 Android `lmkd` 低内存监测）、`CONFIG_TMPFS_XATTR=y`、`CONFIG_OVERLAY_FS=y`、`CONFIG_FUSE_FS=y`、`CONFIG_VIRTIO_VSOCKETS=y`、`CONFIG_BPF_SYSCALL=y` 以及完整 `NAMESPACES` / `CGROUPS` / `NETFILTER`。`mobile-oskit.config` 仅需增量开启以下选项：

| 功能子系统 | 精确 Kconfig 增量项 | 作用说明 | 预计体积增量（`x86_64` bzImage / `arm64` Image） |
|---|---|---|---|
| **Android Binder IPC** | `CONFIG_ANDROID_BINDER_IPC=y`<br>`CONFIG_ANDROID_BINDERFS=y`<br>`CONFIG_ANDROID_BINDER_DEVICES="binder,hwbinder,vndbinder"` | Android / OpenHarmony 核心跨进程通信机制；通过 `binderfs` 在微虚机内隔离多实例 Binder 命名空间 | `+0.15 MiB` / `+0.45 MiB` |
| **DMA-BUF 与图形同步** | `CONFIG_SYNC_FILE=y`<br>`CONFIG_DMA_SHARED_BUFFER=y`<br>`CONFIG_DMABUF_HEAPS=y`<br>`CONFIG_DMABUF_HEAPS_SYSTEM=y` | `SurfaceFlinger` / `gralloc` / `BufferQueue` 必需的跨进程帧缓冲共享与显式围栏同步 | `+0.10 MiB` / `+0.30 MiB` |
| **只读压缩与移动文件系统** | `CONFIG_EROFS_FS=y`<br>`CONFIG_EROFS_FS_XATTR=y`<br>`CONFIG_EROFS_FS_ZIP=y`<br>`CONFIG_EROFS_FS_ZIP_LZ4=y`<br>`CONFIG_SQUASHFS=y`<br>`CONFIG_SQUASHFS_LZ4=y`<br>`CONFIG_SQUASHFS_ZSTD=y`<br>`CONFIG_F2FS_FS=y`（可选） | 原生挂载现代 Android 13–15 / GSI / APEX 的 EROFS 系统镜像与 SquashFS 分区；`F2FS` 按需供移动数据卷测试 | `+0.35 MiB` / `+1.10 MiB` |
| **无头虚拟显示（DRM + VKMS）** | `CONFIG_DRM=y`<br>`CONFIG_DRM_KMS_HELPER=y`<br>`CONFIG_DRM_FBDEV_EMULATION=y`<br>`CONFIG_DRM_VKMS=y` | 为 Android `hwcomposer` / `SurfaceFlinger` 提供无硬件依赖的虚拟 KMS/CRTC/Plane，**零迁移阻断**，100% 兼容 `SharedRam` 快照 | `+0.90 MiB` / `+2.60 MiB` |
| **输入事件与自动化注入** | `CONFIG_INPUT=y`<br>`CONFIG_INPUT_EVDEV=y`<br>`CONFIG_INPUT_UINPUT=y`<br>`CONFIG_INPUT_MISC=y` | 支持虚拟触摸屏、按键、UI Automator 与远程输入事件注入 | `+0.15 MiB` / `+0.45 MiB` |
| **内存共享（替代 Ashmem）** | 复用已开启的 `CONFIG_SHMEM=y` + `CONFIG_MEMFD_CREATE`（无额外 Kconfig） | **关键避坑**：Linux 6.18 主线已彻底移除 staging `CONFIG_ASHMEM`。禁止强行移植过时 staging 驱动；Android 12–15 / Redroid 原生使用 `memfd` 并在用户态通过 `ashmem_memfd` shim 兼容旧调用 | `+0 MiB` / `+0 MiB` |
| **网络流量与服务辅助** | `CONFIG_CGROUP_BPF=y`<br>`CONFIG_IP_NF_MATCH_AH=n`<br>`CONFIG_NETFILTER_XT_MATCH_OWNER=y`<br>`CONFIG_IP6_NF_IPTABLES=y`<br>`CONFIG_IP6_NF_FILTER=y` | 满足 Android `netd` / `ConnectivityService` UID 流量记账与基础 IPv6 规则校验 | `+0.15 MiB` / `+0.40 MiB` |
| **可选 GPU 直通扩展（默认关闭）** | `CONFIG_DRM_VIRTIO_GPU=y`（`mobile-gpu` 扩展项或实测体积余量充足时编入） | 仅在 `--gpu` 模式搭配 QEMU `virtio-gpu` Venus/virgl 使用 | `+0.25 MiB` / `+0.75 MiB` |

- **体积预算与门禁**：
  - 现有基准：`x86_64` 6.2 MiB，`aarch64` 9.8 MiB。
  - `mobile` 变体预计产物：**`oskit-vmlinuz-mobile-x86_64` 约 8.0~9.0 MiB**，**`oskit-vmlinuz-mobile-aarch64` 约 15.0~16.5 MiB**。
  - `build-kernels.sh` 为 `mobile` 变体设置独立门禁：`MAX_MOBILE_KERNEL_BYTES_X86_64 = 12 MiB`、`MAX_MOBILE_KERNEL_BYTES_AARCH64 = 18 MiB`（`arm64` 保持非压缩 `Image` 以便直接跳入，消除解压开销）。
- **关于 SELinux 的务实取舍**：在 OSKit 微虚机容器化运行 AOSP/Redroid 时，外层已有硬件虚拟化（KVM/HVF/WHPX）提供强安全边界；默认不启用重型 `CONFIG_SECURITY_SELINUX=y`，通过 Android 容器化常规参数（`androidboot.selinux=permissive` 与只读空 `/sys/fs/selinux` stub）避免内核体积与冷启策略加载膨胀。若后续需运行强校验 SELinux 的未改版官方 GSI，再单独评估开启。

### 3.2 `GuestOs::Android` 平台枚举与同构微虚机运行链路

#### 平台模型与调度扩展

在 `crates/oskit-vmm/src/platform.rs` 中扩展平台枚举：
- `GuestOs` 新增 `Android`（`as_str() -> "android"`，`oci_os() -> "android"`）；
- `GuestPlatform` 新增 `AndroidAmd64`（`android/amd64`）与 `AndroidArm64`（`android/arm64`）；
- 默认内存推荐：无头 Android 实例默认 `4096 MiB`（`zygote` + `system_server` + DEX 缓存安全水位），`default_cpus` 沿用现有公式。
- `VmSpec` / `BootMode` 根据 `GuestOs::Android` 自动选用 `oskit-vmlinuz-mobile-{x86_64,aarch64}` 内核与 `BootMode::DirectKernel`。

#### 微虚机内部双层托管架构

```mermaid
flowchart TB
    Host["宿主机 OSKit 引擎 (Linux / macOS / Windows x AMD64 / ARM64)"]
    Net["oskit-net 免特权用户态网络\n-p 5555:5555 -> adb 端口直通"]
    Store["三层存储\nL1: rootfs + Android system/vendor.img (Reflink/qcow2)\nL2: /data 持久化 ext4 块卷\nL3: 宿主机目录直挂 (/mnt/host)"]

    subgraph VM["OSKit 同构 4KB Linux 6.18 mobile 微虚机 (KVM / HVF / WHPX)"]
        Agent["外层 PID 1: oskit-agent\n负责 vsock 控制面、OP_INIT_INSTANCE、挂载 binderfs/L2/L3、拉起内层 Android"]
        subgraph NS["独立 Linux Namespace (PID / MNT / UTS / IPC / NET 共享或 veth)"]
            Init["Android /init (AOSP / Redroid / LineageOS GSI)"]
            Sys["servicemanager / binderfs / SurfaceFlinger (VKMS+SwiftShader) / zygote / system_server"]
            Adbd["adbd (监听 TCP 5555)"]
            NB["NativeBridge 槽位 (Tier 2 跨架构时注入 Digitalis)"]
        end
    end

    Host <-->|"vhost-vsock / virtio-serial"| Agent
    Host <-->|"TCP 127.0.0.1:HOST_PORT"| Net
    Net <--> Adbd
    Store <--> VM
    Agent -->|"unshare + pivot_root / chroot"| Init
    Init --> Sys & Adbd & NB
```

关键运行机制：
1. **外层 `oskit-agent` 保活与解耦**：`oskit-agent` 作为微虚机真正的 PID 1 启动，不修改 Android 自身的 `/init` 二进制；完成网络、时钟、L2 `/data` 块卷挂载与 `mount -t binder binder /dev/binderfs` 后，在隔离的 PID/MNT/UTS/IPC namespace 中 `pivot_root` 启动 Android `/init`。
2. **`SharedRam` 亚秒/秒级热启动**：
   - `oskit warmup <android-image>` 一次性冷启动微虚机并轮询 Android 属性 `sys.boot_completed == 1` 与 `adbd` 端口 `5555` 就绪（冷启通常 10~25 s），随即通过 QEMU `x-ignore-shared` 固化只读 `0444` `ram.bin` + 轻量 `vmstate.bin`。
   - 后续每次 `oskit run` 从该快照执行 CoW 热恢复，在 **0.5~2.0 s** 内即恢复到 `sys.boot_completed == 1` 的就绪态；`oskit-agent` 接收 `OP_INIT_INSTANCE` 后在毫秒内完成新实例 IP/DNS、主机名、随机设备序列号（`ro.serialno` / `adb` 标识）重置与按需 L2 `/data` 重挂。
   - 该机制同时天然兼容 `oskit fork --live`：可基于已预装待测 APK 并登录好测试态的运行中 Android 实例，毫秒级热分叉出多台并发子设备执行分片 UI/集成测试。
3. **`adb` (5555) 端口直通**：
   - Android 容器内默认以 TCP 模式拉起 `adbd`（`service.adb.tcp.port=5555`），免去复杂的宿主机 USB 透传驱动。
   - 借助 `oskit-net` 免特权用户态网络 `-p <host_port>:5555` 映射（或 `oskit` 自动分配高端口），宿主机直接执行 `adb connect 127.0.0.1:<host_port>`，无缝对接 Android Studio、Gradle `connectedAndroidTest`、Appium 与 CI 脚本。

### 3.3 跨架构 Tier 2 路线：`amd64` 宿主运行 `arm64-v8a` APK

在 `amd64` 宿主机（CI 主力服务器或 x86 开发机）运行仅提供 `arm64-v8a` `.so` 的 Android 应用时，**绝不退回 QEMU MTTCG 整机软模拟 `android/arm64`**（ART/zygote 叠加 SoftMMU 会导致 10 倍以上性能劣化）。OSKit 三档调度器自动分流至 **Tier 2**：

1. **底座同构满速**：调度器启动同架构 `android/amd64` 微虚机（KVM / HVF / WHPX 原生执行 Linux 6.18 内核、Java/Kotlin Dalvik 字节码、ART `x86_64` 编译代码与全部系统服务）。
2. **开源转译注入（`Digitalis` / AOSP Berberis）**：
   - 在 `android/amd64` 用户态通过 Android 标准 `NativeBridge` 机制（`ro.product.cpu.abilist=x86_64,x86,arm64-v8a,armeabi-v7a` 与 `ro.dalvik.vm.native.bridge=libdigitalis.so`）注入开源 **`Digitalis`**（基于 AOSP 16 Berberis 的 `arm64 -> x86_64` 双档 JIT 后端）。
   - 仅当应用加载 `arm64-v8a` 原生 JNI `.so` 时才触发用户态指令转译，系统框架与 I/O 全程保持原生速度，兼顾纯开源合规与高性能。
3. **闭源组件外部挂接钩子（不内置、不分发）**：
   - 对确需 Google Play Services（GMS）或商业级兼容性（`libndk_translation` / `libhoudini`）的场景，OSKit 仅在镜像 overlay 目录结构中预留标准的只读扩展挂接点（例如通过 `-v <local_nb_dir>:/oskit/android-overlay/nativebridge:ro` 或 `OSKitfile` 本地层叠合），由用户在本地自行提供合规二进制并覆盖 `ro.dalvik.vm.native.bridge` 属性。

### 3.4 可选无头渲染与 `--gpu` 真显卡直通扩展点

遵循 [07-three-tier-dispatch-and-universal-macos-arm64.md](./07-three-tier-dispatch-and-universal-macos-arm64.md) 确立的 **“无头快照与 `--gpu` 严格解耦”** 铁律：

- **默认无头模式（CI / 自动化回归 / 并发集群）**：
  - 使用内核 `DRM_VKMS` 虚拟显示管线 + Android 用户态 Mesa SwiftShader（CPU 软件 OpenGL ES / Vulkan 渲染）或 headless `hwcomposer`。
  - 优点：不依赖宿主机物理显卡，支持在无显卡 Linux CI 服务器批量运行数十台并发实例，且 100% 兼容 `SharedRam` CoW 热快照与 `oskit fork --live`。
- **显式 `--gpu` 图形直通扩展点（桌面调试 / 图形重负载）**：
  - 仅在用户显式指定 `--gpu`（同时自动关闭 `SharedRam` 热快照迁移）时启用：
    - QEMU 侧（`qemu-custom/configs/{x86_64,aarch64}-oskit.mak` 新增可选 GPU profile）：开启 `CONFIG_VIRTIO_GPU=y`、`CONFIG_VIRTIO_INPUT=y`（按需开启 `CONFIG_VHOST_USER_GPU=y`、`CONFIG_VIRTIO_SND=y`）；
    - 内核侧：启用 `CONFIG_DRM_VIRTIO_GPU=y`；
    - Android 用户态侧：切换 `gralloc` / `hwcomposer` 至 `minigbm` + Mesa VirtIO-GPU（virgl / Venus Vulkan）直通宿主机物理 GPU，并可通过 `scrcpy`（走 `adb` 5555 端口）直接输出低延迟交互画面，无需在 QEMU 内引入 GTK/SDL GUI 依赖。

---

## 4. P1 / P3：OpenHarmony 标准系统 vs 商业 HarmonyOS 分级方案

“鸿蒙生态”在工程实现上存在截然不同的两套技术体系，必须严格拆分，避免概念混淆导致不可控的架构债务。

### 4.1 P1：OpenHarmony 标准系统（Apache-2.0，纯开源可闭环）

OpenHarmony 标准系统面向富设备，底层采用标准 Linux 内核（配合 HDF 驱动框架、Binder/IPC、SAMGR、ArkUI、ArkTS 运行时与 `hdc` 调试工具链），在架构形态上与 Android 微虚机方案高度同构：

1. **平台枚举与宿主机适配**：
   - 在 `crates/oskit-vmm/src/platform.rs` 新增 `GuestOs::OpenHarmony` 及 `GuestPlatform::{OpenHarmonyArm64, OpenHarmonyAmd64}`。
   - **架构现实**：OpenHarmony 上游预编译发行版与生态库以 `arm64` 为绝对主力，`x86_64` 生态组件较少。因此 `arm64` 宿主机（`linux-arm64` / `darwin-arm64` / `windows-arm64`）走 **Tier 1** 同构原生加速为最优路径；`amd64` 宿主机运行 `openharmony/arm64` 可在纯 CLI / 单元测试场景走 **Tier 2**（同构 Linux 微虚机 + `binfmt_misc` / `Rootstock` 用户态转译），在完整系统服务测试场景走 **Tier 3**（`Rootstock` KVM 硬件页表或 MTTCG + `SharedRam` 快照）。
2. **复用 `mobile` Linux 6.18 微虚机底座**：
   - 直接复用 P0 建设的 `oskit-vmlinuz-mobile-*`（已具备 `binderfs`、`dma-buf`、`erofs`、`vkms`、`uinput`、`memfd`）。
   - 对 OpenHarmony 特有的少量内核差异（如 HDF 字符设备节点、HiLog 环形缓冲或特定 IPC 补丁），若上游标准系统用户态可配置降级至标准 Linux 接口则优先走用户态适配；若确需内核补丁，则作为独立 `kernel-custom/patches/openharmony/` 可选变体（`oskit-vmlinuz-ohos-*`）独立构建，严禁反向侵入主线无头内核与 Android 内核。
3. **`hdc` 端口映射与无头 CI 闭环**：
   - 微虚机外层由 `oskit-agent` 统一托管网络、L2 `/data` 持久化卷与 L3 宿主机源码目录直挂；内层 namespace 启动 OpenHarmony `init`、`samgr` 与 `hdcd`（TCP 模式监听 `8710` 端口）。
   - 经 `oskit-net` 将 `8710` 映射至宿主机本地端口，宿主机直接使用官方 `hdc tconn 127.0.0.1:<port>`、`hdc install <app.hap>` 与 `hdc shell aa test` 驱动 Hypium / ArkTS 自动化测试。
   - 结合 `oskit warmup` 固化 `SharedRam` CoW 快照，目标将 OpenHarmony 标准系统启动时间压缩至 **1.0~3.0 s**，无缝接入 RunnerKit 自动化 CI 流水线。

### 4.2 P3：商业 HarmonyOS 7 / NEXT（闭源强约束，仅规划外部 Provider）

经对社区用户态项目（如 `Droidmony`）与官方工具链的事实核查，商业 HarmonyOS 7 / NEXT 虽有部分用户态接口走类 Linux ABI（如 `seccomp` 系统调用改写、`memfd` 替代 ashmem、自研 Binder 与软 TEE），但存在三条无法绕过的硬红线，决定其**不可纳入 OSKit 主线引擎**：

1. **强传染性许可证冲突**：`Droidmony` 采用 **`AGPL-3.0`**，与 OSKit `Apache-2.0` 主仓绝对不兼容，禁止源码参考混编或静态整合。
2. **闭源固件与真机证书限制**：商业固件严禁二次分发；非真机环境缺少华为硬件信任根证书，导致 AppGallery 无法登录下载应用，只能用于开发态侧载签名 `.hap`。
3. **重度图形与平台耦合**：现有社区实现深度耦合 Android 宿主服务（AAudio / MediaCodec / Camera2）及特定移动 GPU 内核驱动接口（Adreno `/dev/kgsl-3d0` Turnip、Mali `/dev/mali0` PanVK），在通用服务器/桌面无头微虚机和 `virtio-gpu` 上缺少可用图形前端，维护成本远超收益。

**工程落地定位（P3）**：
- OSKit 主仓与内核不针对商业 HarmonyOS 做任何专有适配；
- 仅按第 2.2 节的 **External Provider 协议** 规划一个极薄的外部插件规范（例如 `oskit-provider-deveco`），在本机已由用户自行安装官方 DevEco Studio / DevEco Emulator 的前提下，封装其 CLI 启停、`hdc` 连接与日志抓取，供统一工作流调用。

---

## 5. P2 / P3：iOS 运行方案与架构取舍

iOS 体系同时具备苹果私有硬件抽象（PAC / GXF / SEP）、闭源 IPSW 固件、FairPlay 应用加密以及 Xcode 工具链独占约束。不存在单一方案能同时满足“纯开源 + 全六宿主 + 高性能 + 完整生态”。OSKit 采取**清晰分场景、严守主线边界**的三路取舍方案。

### 5.1 方案 A（P2，`arm64` 宿主外部插件）：OSKit `arm64` 微虚机 + `iDroid` (`ikernel`)

#### 架构契合点与运行链路

`tiann/iDroid` 通过纯静态 C++20 `arm64` 用户态 XNU 替身 `ikernel`、`seccomp` 拦截 `svc #0x80`、共享内存 Arena 以及离线 dyld 共享缓存重基址/去 PAC 处理，在普通 `arm64` Linux 内核上直接运行未修改的 iOS 用户态进程（上游已验证 `linux/arm64` 容器模式）。

OSKit 现有 `arm64` Linux 6.18.71 微虚机（`kernel-custom/configs/aarch64-oskit.config` + `common-oskit.config`）天然满足其全部内核前置条件：
- `CONFIG_ARM64_4K_PAGES=y`、`CONFIG_ARM64_VA_BITS_48=y`
- `CONFIG_ARM64_PTR_AUTH=n`（满足 `iDroid` 无 PAuth 环境下内核 `>= 4.19` 的要求，且避免 PAC 硬件陷入）
- `CONFIG_SECCOMP=y`、`CONFIG_SECCOMP_FILTER=y`、`CONFIG_SHMEM=y`

运行架构设计：
1. **许可证与进程隔离**：由于 `iDroid` 为 **`GPL-3.0-or-later`**，绝不将 `iDroid` 源码合入 OSKit 主仓。通过第 2.2 节的 External Provider 协议（`oskit-provider-idroid` 独立仓库），在 OSKit 标准的 `linux/arm64` 微虚机内按需挂载用户本地准备好的 `ikernel` 运行时与解包 IPSW 数据卷。
2. **启动加速潜力**：离线 dyld 缓存预重基址与首次初始化耗时较长（冷启 `< 1 min`）；结合 OSKit 原生 `SharedRam` CoW 快照固化用户态已就绪内存页后，可在 `arm64` 宿主机上将重复拉起压降至 **1~3 s** 级热恢复。

#### 明确现实边界（必须在 CLI 与文档显式提示）

- **宿主机架构硬限制**：**仅支持 `arm64` 宿主机**（`darwin-arm64`、`linux-arm64`、`windows-arm64`）；`amd64` 宿主机无法直接运行 `ikernel`。
- **闭源固件外部提供**：用户须自行从官方渠道下载对应版本的 iOS `.ipsw`（约 11 GiB）完成离线解包与 dyld 缓存预处理，OSKit 不提供固件下载镜像。
- **应用格式限制**：仅支持**未加密的 `.ipa`**（自编译 Debug/Release 包或解密包），无法运行 App Store FairPlay 加密应用。
- **渲染边界**：无 GPU 直通环境下仅能退回慢速 CPU 软件渲染；完整图形加速需额外衔接外部 `reims-vgpu` / `metal2vulkan` 渲染栈，默认用于无头 CLI / 用户态框架测试或实验验证。

### 5.2 方案 B（P2，macOS 宿主外部 Provider）：封装官方 `CoreSimulator`（`xcrun simctl`）

对于绝大多数工程团队而言，iOS 侧最核心的刚需是 **CI/CD 中的 `xcodebuild test`、XCTest / XCUITest 自动化回归与构建验证**。针对该场景，在 macOS 宿主上引入虚拟化反而得不偿失。

- **架构设计**：以 External Provider 形态实现 `oskit-provider-simctl`（极轻量封装，仅在 `darwin-arm64` / `darwin-amd64` 宿主激活）：
  - `instance.create` -> 映射 `xcrun simctl create` 或从预热基准设备执行 `xcrun simctl clone`（APFS 级秒级克隆）；
  - `instance.start` / `stop` / `destroy` -> 映射 `simctl boot`（配 `bootstatus -b` 等待就绪）/ `shutdown` / `delete`；
  - `instance.exec` -> 映射 `simctl spawn` / `install` / `launch` / `io screenshot`；
  - 无缝对接 RunnerKit 任务调度，实现单台 Apple Silicon 构建机上多个隔离 Simulator 实例的自动回收与状态清理。
- **适用边界**：共享宿主 XNU 内核，稳定性与苹果官方 SDK 兼容性最高；硬边界是**仅限安装有 Xcode 的 macOS 宿主机**，且仅能运行编译为 `iphonesimulator` ABI 的 `.app`，无法跨宿主迁移到 Linux 或 Windows。

### 5.3 方案 C（P3 评估结论）：`vphone-linux` 全系统虚拟化暂不并入主线

针对社区唯一能在无 Mac 的 `linux-amd64` 上运行完整 iOS 内核的 `vphone-linux`（基于 `QEMUAppleSilicon` `-M vresearch101` PCC 研究型虚拟平台），经源码与工程代价评估，结论为 **暂不并入 OSKit 主线 `OSKit/QEMU` (`oskit-11.2`)**，核心依据如下：

1. **与现有 `-M vmapple` 无头基线严重冲突**：
   - OSKit 已在 `oskit-11.2` 中落地的 `-M vmapple` 面向苹果官方虚拟化内核 `vma2`（标准 ARM `GICv3`、标准 ECAM PCIe、无私有协处理器），将 `oskit-qemu-aarch64` 体积严控在 `< 22 MiB` 且全六宿主共享同一套精简补丁。
   - `vresearch101` 需在 QEMU 中深度侵入并新增 `apple-gxf`（SPRR / GENTER / GEXIT 特权域模拟）、SEP 安全协处理器及其独立 GICv3 路由、`vpiop`、`VSTR`、`vusb` / USB-IP DFU 恢复链路以及重型 `reims-vgpu` / `metal2vulkan` 图形管道。合入主线会急剧扩大 QEMU 补丁面与升级冲突风险。
2. **宿主前置条件与冷启动成本极高**：
   - 无 Mac 环境下离线准备镜像需 root 权限、约 **60 GiB** 磁盘空间与约 **1 小时** 预处理；
   - `x86_64` TCG 软模拟下 `vphoned` 首答需 1~2 分钟、解锁至桌面需 **3~5 分钟**；
   - 在 Apple Silicon Linux 上启用 KVM 满速需要用户自行编译并替换打补丁的宿主机内核（`linux-aurora-kvm`），违背 OSKit“免特权、免改宿主内核、开箱即用”的核心设计原则；
   - 图形链路目前仅在特定 NVIDIA Vulkan 环境下得到较充分验证，跨卡与跨 OS 通用性不足。
3. **演进预留**：
   - 如未来存在强研究/安全分析需求必须在 `linux-amd64` 上运行真机研究型 iOS 内核，应保持独立外部 QEMU 构建分支，通过第 2.2 节的 External Provider 协议以独立插件接入，绝不污染 OSKit 主线精简无头 QEMU。

---

## 6. 分期里程碑与真机验收门禁

遵循 OSKit“先开源高收益闭环、后扩展异构插件、每阶段真机实测过门禁”的交付原则，分为三个独立阶段推进：

```mermaid
flowchart LR
    M1["Phase M1 (P0)\nAndroid mobile 内核与 adb 真机闭环\nTier 1 同构 + Tier 2 Digitalis"]
    M2["Phase M2 (P1)\nOpenHarmony 标准系统微虚机闭环\nhdc 直通 + SharedRam 快照"]
    M3["Phase M3 (P2/P3)\nExternal Provider 协议落地\nCoreSimulator / iDroid 插件验证"]

    M1 --> M2 --> M3
```

### Phase M1（P0）：Android 底座、`mobile` 内核与 `adb` 真机闭环

- **核心工程交付**：
  1. `kernel-custom/` 新增 `configs/mobile-oskit.config`，扩展 `scripts/build-kernels.sh` 支持 `--variant mobile` 产出 `oskit-vmlinuz-mobile-{x86_64,aarch64}`（主线极简内核保持零改动）；
  2. `crates/oskit-vmm/src/platform.rs`、`args.rs`、`vm.rs` 新增 `GuestOs::Android` 与 `GuestPlatform::{AndroidAmd64, AndroidArm64}`，自动选择 `mobile` 内核并兼容三档调度器；
  3. `crates/oskit-agent` 新增 Android namespace 启动子模块（挂载 `binderfs`、L2 `/data`、L3 目录、拉起 Android `/init`、检测 `sys.boot_completed` 与 `adbd` 就绪）；
  4. 提供基于开源 AOSP / Redroid userland 的无头基础镜像构建脚本（`android/amd64` 与 `android/arm64`），并在 `android/amd64` 镜像集成开源 `Digitalis` `NativeBridge` 配置与闭源外部挂载钩子文档；
  5. 打通 `oskit warmup` `SharedRam` 快照、`oskit fork --live` 与 `-p <port>:5555` `adb` 直通。
- **真机验收门禁（全部必须实机 PASS）**：
  - **内核门禁**：现有 `oskit-vmlinuz-{x86_64,aarch64}` 字节级回归不变且 `< 12 MiB`；新变体 `oskit-vmlinuz-mobile-x86_64 <= 12 MiB`、`oskit-vmlinuz-mobile-aarch64 <= 18 MiB`；
  - **同构闭环（`linux-amd64` 与 `linux-arm64` / `darwin-arm64` 实机）**：冷启动到达 `sys.boot_completed == 1`；宿主机 `adb connect`、`adb shell getprop`、安装并启动开源测试 APK 全通；L2 `/data` 重启持久化校验通过；
  - **热恢复与分叉门禁**：`SharedRam` CoW 热恢复至 `adb` 可响应耗时 **`<= 2.5 s`**；并发 `oskit fork --live --count 2` 后源实例与两个子实例各自拥有独立 `adb` 端口、独立 IP 且互不干扰；
  - **跨架构 Tier 2 门禁（`linux-amd64` 宿主）**：在同构 `android/amd64` 微虚机内通过开源 `Digitalis` 成功加载并运行仅含 `arm64-v8a` JNI `.so` 的测试 APK，返回预期计算校验值；
  - **合规门禁**：主仓及镜像中零闭源 GMS / `libndk` / `libhoudini` 文件，Cargo 依赖树无 GPL-3.0 / AGPL-3.0。

### Phase M2（P1）：OpenHarmony 标准系统微虚机与 `hdc` 闭环

- **核心工程交付**：
  1. `crates/oskit-vmm/src/platform.rs` 扩展 `GuestOs::OpenHarmony`（`openharmony/arm64`、`openharmony/amd64`）；
  2. 复用 `oskit-vmlinuz-mobile-*`（如有最小 OpenHarmony 专有补丁则落入独立可选变体，不污染现有内核）；
  3. `crates/oskit-agent` 支持 OpenHarmony 标准系统 namespace 启动、`hdcd` TCP 端口就绪探针与实例身份重置；
  4. 提供开源 OpenHarmony 标准系统无头镜像制作脚本与 RunnerKit CI 示例配置。
- **真机验收门禁（全部必须实机 PASS）**：
  - **`arm64` 宿主真机闭环**：同构微虚机冷启动拉起 `samgr` 与 `hdcd`，宿主机 `hdc tconn` 连接成功、完成开源测试 `.hap` 安装与命令行拉起执行；
  - **热恢复与存储门禁**：`SharedRam` CoW 热恢复至 `hdc` 可执行耗时 **`<= 3.5 s`**；L2 `/data` 持久化卷与 L3 宿主机目录直挂读写正常；
  - **跨架构验证**：`linux-amd64` 宿主机能够通过 Tier 2/3 路径跑通 OpenHarmony `arm64` 无头 CLI 测试用例并明确记录耗时基线；
  - **隔离门禁**：现有 Android 与桌面/服务器 6×6 回归测试 100% 通过。

### Phase M3（P2 / P3）：External Provider 协议与 iOS（`CoreSimulator` / `iDroid`）插件化验证

- **核心工程交付**：
  1. 在 `crates/oskit-vmm` 落地第 2.2 节定义的进程外 External Provider JSON-RPC 2.0 协议客户端与插件发现机制；
  2. 交付 `oskit-provider-simctl`（封装 macOS `xcrun simctl`），打通 `oskit run/exec/stop/rm` 与 RunnerKit 在 Apple Silicon 宿主上的标准 iOS CI 调度；
  3. 依据独立外部插件仓库契约，完成 `oskit-provider-idroid` 与 OSKit `arm64` Linux 6.18 微虚机的集成验证指南（明确 `GPL-3.0-or-later` 独立分发、本地自备 IPSW 与未加密 `.ipa` 约束）；
  4. 同步发布外部 Provider 开发模板，为后续社区按需扩展 `oskit-provider-deveco`（商业 HarmonyOS）或其他专有模拟器提供标准接入规范。
- **真机验收门禁（全部必须实机 PASS）**：
  - **协议隔离门禁**：OSKit 主仓零 `GPL-3.0` / `AGPL-3.0` 源码与依赖；插件进程异常退出时 OSKit 主守护进程稳定存活并能准确回收子资源；
  - **macOS `CoreSimulator` 闭环（`darwin-arm64` 真机）**：通过 `oskit` 统一接口拉起隔离 Simulator 实例、安装并运行开源 Simulator `.app` 单元测试、销毁后 `xcrun simctl list` 无残留实例；
  - **`arm64` `iDroid` 插件联调（`linux-arm64` 或 `darwin-arm64` 微虚机）**：验证外部插件在 OSKit `arm64` 4KB 无 PAuth Linux 6.18 微虚机内按契约完成生命周期控制与未加密测试 `.ipa` 启动，且 `SharedRam` 热恢复链路可用。
