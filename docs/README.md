# OSKit 与 RunnerKit 架构决策与总体规划总览

## 1. 背景与核心目标

当前团队在 CI/CD、跨平台编译与 GitHub Actions 流水线上面临大量构建任务排队等待的瓶颈，同时内部拥有多台不同操作系统（Windows、Linux、macOS）与不同处理器架构（AMD64、ARM64）的闲置设备。现有方案无法用一套统一、极速、强隔离且低维护成本的运行时把这些异构闲置设备盘活。

本项目分两步解决该痛点：

1. **OSKit（`/home/xxnuo/projects/OSKit`）**：使用 Rust 编写、底层基于深度裁剪与定制补丁的 **QEMU 11.2.0** 的高性能虚拟化框架。不做通用全功能桌面虚拟化，专注于**一键虚拟机与自动化构建底座**：提供与 Docker 完全一致的极简概念与接口（`run`、`exec`、`ps`、`logs`、`build`、`commit`、`pull`、`push`、`volume`、`network`）、原生虚拟化极低损耗、彻底解决 QEMU 磁盘 I/O 瓶颈、实现接近容器级的冷热启动速度，并通过标准 OCI 镜像仓库分发和二开定制各大操作系统镜像。
2. **RunnerKit v2（`/home/xxnuo/projects/RunnerKit`）**：在 OSKit 核心底座就绪后，基于 OSKit 全面重构现有 RunnerKit。当前阶段全力聚焦高性能底座（暂不开发 Web 监控面板，留待下一阶段），采用纯 Rust 守护进程实现多池统一调度、并发任务发现与 Webhook 触发、按需毫秒级拉起干净的 OSKit 虚拟机执行 Self-Hosted GitHub Actions 编译任务、多槽位 CoW 共享工具链缓存以及本地局域网级 `actions/cache` 加速服务。

---

## 2. 宿主机 × 客体机 6×6 支持矩阵

OSKit 覆盖 **2 大处理器架构（AMD64 / ARM64）× 3 大操作系统（Linux / Windows / macOS）**：

| 宿主机 \ 客体机 | `linux/amd64` | `linux/arm64` | `windows/amd64` | `windows/arm64` | `macos/amd64` | `macos/arm64` |
|---|---|---|---|---|---|---|
| **`linux-amd64`** | 原生 KVM | Rootstock 硬件页表加速 / MTTCG | 原生 KVM + Hyper-V 启蒙 | Rootstock / 跨架构 MTTCG | 原生 KVM (Q35+AppleSMC) | **QEMU `-M vmapple` + `Ambrosia`（Rootstock / MTTCG + `SharedRam` 秒级热启）** |
| **`linux-arm64`** | Tier 2 微 VM (FEX) / MTTCG | 原生 KVM (GICv3) | 跨架构 MTTCG | 原生 KVM (GICv3) | 跨架构 MTTCG (Q35+AppleSMC) | **QEMU `-M vmapple` + `Ambrosia`（原生 KVM / 无 PAC 芯片挂 Rootstock）** |
| **`windows-amd64`** | 原生 WHPX | 跨架构 MTTCG | 原生 WHPX + Hyper-V 启蒙 | 跨架构 MTTCG | 原生 WHPX (Q35+AppleSMC) | **QEMU `-M vmapple` + `Ambrosia`（MTTCG `pauth-null=on` + `SharedRam` 秒级热启）** |
| **`windows-arm64`** | Tier 2 微 VM (FEX) / MTTCG | 原生 WHPX (Win11 24H2+) | 跨架构 MTTCG (普通 `.exe` 走 Prism) | 原生 WHPX (Win11 24H2+) | 跨架构 MTTCG (Q35+AppleSMC) | **QEMU `-M vmapple` + `Ambrosia`（动态 GIC WHPX / MTTCG + `SharedRam`）** |
| **`darwin-amd64`** | 原生 HVF | 跨架构 MTTCG | 原生 HVF + Hyper-V 启蒙 | 跨架构 MTTCG | 原生 HVF (Q35+AppleSMC) | **QEMU `-M vmapple` + `Ambrosia`（MTTCG `pauth-null=on` + `SharedRam` 秒级热启）** |
| **`darwin-arm64`** | Tier 2 微 VM (Rosetta 2 / FEX) / MTTCG | 原生 HVF | 跨架构 MTTCG | 原生 HVF | 跨架构 MTTCG (Q35+AppleSMC) | **双擎：原生 `AppleVzMacDriver` 或 QEMU `-M vmapple` (`-accel hvf`)** |

> [!IMPORTANT]
> **关于 `macos/arm64` 六宿主全通与三档自动分流升级（详见 `07-three-tier-dispatch-and-universal-macos-arm64.md`）**：
> 1. 所有官方 `UniversalMac_*.ipsw`（14 / 15 Sequoia / 26 Tahoe / 27）均内置半虚拟化内核 `kernelcache.release.vma2`（`VirtualMac2,1`，即 QEMU `-M vmapple`），原生采用标准 ARM `GICv3`、ECAM PCIe、`PL011` 与 `AppleVirtIO*`（不依赖 AIC/GXF/APRR/SEP）。通过将 `OSKit/QEMU 11.2.0` 的 `hw/vmapple` 与 HVF/PVG 解耦，配合开源 Rust 固件 **`Ambrosia`** 与纯 Rust 离线恢复器 **`reims-restore`**，即可在全部 6 类宿主机上免真 Mac 制盘并直接引导原版 `macos/arm64`。
> 2. 跨平台遵循**三档自动分流原则**：同构走原生硬件虚拟化（KVM/HVF/WHPX/VZ）；跨架构跑纯用户态软件/容器优先走同构 4KB Linux 微虚拟机 + 用户态转译（Rosetta 2 / FEX / Rootstock / Digitalis / `ikernel`）；跨架构跑完整异构内核走 `Rootstock`（x64 Linux KVM 硬件页表 JIT）或调优版 MTTCG（`4~8` 核 + `pauth-null=on`），默认无头模式用 `SharedRam` CoW 快照将冷启动固化为 `1.5~4s` 热恢复，`--gpu` 模式按需接入 `reims-vgpu` / `Yttrium` 真显卡直通。

---

## 3. 核心架构决策记录（ADR 汇总）

| 编号 | 决策主题 | 最终决策 | 关键依据与参考来源 |
|---|---|---|---|
| **ADR-01** | QEMU 基线与源码管理 | 在 GitHub 建立 `xxnuo/QEMU` Fork（锚定上游 **QEMU `v11.2.0`**，维护 `oskit-11.2` 定制分支），将 `OSKit/QEMU` 作为 **Git Submodule** 挂载跟踪；同时在 `OSKit/qemu-custom/` 维护最小 Kconfig、跨平台构建脚本及补丁导出同步工具 | 主仓轻量、直接在 `OSKit/QEMU` 内分支开发跟踪，同时保留上游升级时的补丁校验能力 |
| **ADR-02** | 设备模型极致裁剪 | 仅编译 `x86_64-softmmu`（仅保留 `q35`）与 `aarch64-softmmu`（仅保留 `virt`），启用 `CONFIG_PCI_DEVICES=n` 白名单机制，剔除全部 GUI/音频/传统网卡/传统磁盘格式/远程块驱动 | 砍掉约 80% 无用编译单元，单二进制压缩至 12~18 MiB，QEMU 进程自身初始化耗时降至 `< 15 ms` |
| **ADR-03** | 跨处理器架构策略 | 保留双 target 同捆与 `--enable-tcg`，跨架构运行时自动开启 `-accel tcg,thread=multi,tb-size=1024` 与编译期 `-O3` + LTO；现阶段不改写 TCG 指令翻译器 | 满足跨架构运行刚需，把全部研发精力聚焦在同架构原生虚拟化（KVM/WHPX/HVF）的极致压榨上 |
| **ADR-04** | 系统盘与块存储加速 | 基础镜像预展开为 `0444` 稀疏 `raw`；支持宿主机 CoW Reflink（APFS / btrfs / XFS / ReFS）时 0ms 克隆直接挂 `format=raw`，不支持时回退 `cluster_size=256k` 单层 `qcow2`；绑定独立 `IOThread` + 多队列 `virtio-blk-pci`；一次性任务支持 `--ephemeral` (`cache.no-flush=on`) | 消除多层 `qcow2` L2 查找与 BQL 锁竞争；严守 `anymacfs` Round 6 实证红线（普通文件禁用 `O_DIRECT` 防 inode 排他锁退化，`raw` 禁用 `detect-zeroes=unmap`） |
| **ADR-05** | 数据卷与宿主共享目录 | 双形态卷：**Named Block Volume**（Guest 原生文件系统块盘 + CoW 多并发共享，承载 CI 编译缓存）+ **Host Bind Mount**（Linux/macOS->Linux 走内置 `vhost-user-fs`，全平台通用走 `oskit-fs` 24B 二进制多路复用微批 RPC） | 彻底避开跨 OS 文件系统（如 NTFS/APFS <-> POSIX）海量小文件元数据转换瓶颈，让编译缓存达到裸盘 NVMe 90%+ 性能 |
| **ADR-06** | 亚秒/秒级热启动引擎 | 全平台推行 `SharedRam`（`0444` `ram.bin` 操作系统级写时复制映射 + `x-ignore-shared` ~2.5 MiB `vmstate.bin`）+ 预置 16 槽位 `null-co` `blockdev-reopen` 动态挂盘；补齐并实机闭环 Windows WHPX x64/ARM64 快照恢复补丁 | 零解压、零全量内存拷贝，多并发 VM 共享同一份物理干净页缓存，热恢复压降至 Linux `0.15~0.4s`、Win/macOS `0.5~1.5s` |
| **ADR-07** | Kiri 同级 Docker 兼容与免 SSH 控制面 | **协议级兼容 Docker Engine HTTP API (v1.24~1.48)** 并注册 `oskit` Docker Context，支持原版 `docker` CLI、`docker compose` 及标准 Docker SDK 直连操控虚拟机；客体内部运行 6 平台零依赖静态代理 `oskit-agent`（`< 1.5 MiB`），经 `vhost-vsock` / `virtio-serial` 承载二进制帧协议 `oskit-proto` | 做到与 `kiri` 同一兼容等级，零学习成本复用整个 Docker 客户端生态；彻底取代慢速脆弱的 DHCP+SSH 轮询，`< 10 ms` 完成身份重置与 PTY/ConPTY 执行 |
| **ADR-08** | 用户态高性能网络栈 | 纯 Rust 免特权用户态网络栈（支持 `MTU 9000` 巨帧、窗口缩放、`< 1 ms` DHCP、Split-Horizon DNS、`-p` 端口映射、子网域名互通、`host.oskit.internal`）；Linux 特权环境可选自动升级 `TAP + vhost-net` | 无需管理员安装虚拟网卡驱动或申请受限系统权限即可开箱即用（融合 `kiri-vmm/src/usernet.rs` 与 `anymacfs/src/net/usernet.rs`） |
| **ADR-09** | OCI 镜像分发与二开 | 采用标准 OCI Image Manifest v1（`1 GiB` 稀疏分块 `zstd` 基础盘层 + `qcow2+zstd` 增量层），支持 `oskit build` / `docker --context oskit build` 声明式二开与 `commit` 交互打包；开发与验证阶段使用**本地/局域网临时 OCI Registry**（暂不推送到公网 GHCR）；macOS 镜像坚持官方源本地构建 | 直接兼容标准 OCI Distribution v2 Registry 协议，支持内网高速分发构建环境 |
| **ADR-10** | RunnerKit v2 底座重构 | 废弃 `docker`/`tart`/`local` 旧后端，全面切换至 OSKit 引擎；单守护进程管理多 Runner Pool 与宿主资源水位；并发 ETag + Webhook 双模调度；内置 L1 CoW 块缓存卷 + L2 本地 `actions/cache` 服务端；**一期专注打磨守护进程与 CLI 底座，监控面板留待下一阶段** | 先把虚拟化与 CI 执行底座做到极致稳定高效，结合本机 Linux KVM 与手头 macOS / Windows / ARM64 闲置真机完成全场景实战验证 |
| **ADR-11** | 三档自动分流调度架构 | 在 `oskit-vmm` 建立三档自动分流：Tier 1 同构原生加速（KVM/HVF/WHPX/VZ）；Tier 2 同构 4KB Linux 6.18 微虚机 + 用户态转译（Rosetta 2 / FEX / Rootstock / Digitalis）；Tier 3 异构全系统（`linux-amd64` 优先 `-accel rootstock` 硬件页表加速，其余走 4~8 核 MTTCG + `pauth-null=on`），默认无头走 `SharedRam` 秒级热恢复，`--gpu` 按需挂 `reims-vgpu` / `Yttrium` | 能走真 CPU 绝不翻译，能只译用户态绝不译内核，异构全系统靠硬件页表与 `SharedRam` CoW 快照彻底消除冷启动与 SoftMMU 痛点 |
| **ADR-12** | 六宿主全通 `macos/arm64` | 解耦 `OSKit/QEMU 11.2.0` 的 `hw/vmapple`（4 GiB RAM、`avp-rtc`、`GICv2m` MSI、升序 VirtIO capability、WHPX 动态 GIC），集成开源 Rust 固件 `Ambrosia` 与纯 Rust 离线恢复器 `reims-restore`（System 卷 Data 模板预埋 `oskit-agent`）；`darwin-arm64` 同时保留 `AppleVzMacDriver` 双擎 | 免除 Apple AIC/GXF/SEP 模拟与真 Mac 制盘依赖，一套 `vma2` 官方签名内核通吃三大操作系统 × 两大架构（macOS 15 / 26 / 27） |

---

## 4. 核心性能目标（SLA 门禁）

| 指标维度 | 目标值 | 对标参考 |
|---|---|---|
| **Linux VM 热启动（命令开始执行）** | **`150 ms ~ 400 ms`** | 接近 Docker 容器启动体感 |
| **Windows / macOS VM 热启动（命令开始执行）** | **`500 ms ~ 1,500 ms`** | 较传统冷启动（30s~60s）提速 **30x ~ 80x** |
| **Linux Direct-Kernel 冷启动** | **`300 ms ~ 800 ms`** | 跳过 UEFI POST 直入内核与 `oskit-agent` |
| **顺序读写吞吐（系统盘 / Named Block Volume）** | **原生 NVMe 的 `90% ~ 98%`** | 独立 IOThread + 多队列 VirtIO-Blk + 原生 Reflink Raw |
| **4K 随机写 IOPS（Ephemeral CI 模式）** | **原生页缓存级（`> 75k IOPS`）** | `cache.no-flush=on` 消除构建期无意义刷盘阻塞 |
| **并发实例物理内存开销（4GB 规格 VM）** | **首实例 `~1.0 GiB`，每增开 1 台仅增脏页 `~300-600 MiB`** | `0444` `ram.bin` `MAP_PRIVATE` 跨进程页缓存共享 |
| **同构原生 CPU 计算损耗（编译负载）** | **`< 3%`** | KVM / WHPX / HVF 原生直通 + Hyper-V/KVM 时钟与中断启蒙 |

---

## 5. 文档目录导航

- [01-architecture.md](file:///home/xxnuo/projects/OSKit/docs/01-architecture.md)：OSKit 总体架构、Rust Workspace 模块划分、Kiri 同级 Docker Engine API (v1.48) 协议兼容层与 `oskit-proto` / `oskit-agent` 设计
- [02-qemu-customization.md](file:///home/xxnuo/projects/OSKit/docs/02-qemu-customization.md)：`xxnuo/QEMU` Fork + `OSKit/QEMU` Submodule 管理、Kconfig 极致裁剪矩阵、6 平台加速器配置与定制 C 补丁规划
- [03-storage-and-fastboot.md](file:///home/xxnuo/projects/OSKit/docs/03-storage-and-fastboot.md)：三层极速存储引擎设计、`anymacfs` 实证经验继承与红线、跨平台 `SharedRam` CoW 内存快照方案
- [04-oci-and-networking.md](file:///home/xxnuo/projects/OSKit/docs/04-oci-and-networking.md)：OCI 虚拟机分块镜像规范（本地临时 Registry 验证）、`OSKitfile` 二开定制工作流与免特权高性能网络栈
- [05-runnerkit-integration-and-roadmap.md](file:///home/xxnuo/projects/OSKit/docs/05-runnerkit-integration-and-roadmap.md)：RunnerKit v2 守护进程底座重构架构、双层 CI 缓存、5 阶段实施路线图与本机 + 异构真机联调验收方案
- [06-phase2-plan.md](file:///home/xxnuo/projects/OSKit/docs/06-phase2-plan.md)：第二阶段（二期）架构规划——定制 10 MiB Linux 6.18 双架构内核、`linux/arm64` 跨架构与多架构 OCI Index、L3 `/dev/fuse` 宿主目录直挂闭环、跨平台交付包及 RunnerKit v2 多机集群与实时 Web 监控面板
- [07-three-tier-dispatch-and-universal-macos-arm64.md](file:///home/xxnuo/projects/OSKit/docs/07-three-tier-dispatch-and-universal-macos-arm64.md)：三档自动分流总体架构与跨三大操作系统两大架构（6 宿主）运行 `macos/arm64`（macOS 15 / 26 / 27）完整技术方案与分步实施计划
