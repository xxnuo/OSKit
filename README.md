# OSKit

OSKit 是基于 Rust 与深度裁剪定制版 QEMU 11.2.0 构建的高性能跨平台虚拟化引擎。它专注于一键虚拟机与自动化构建场景，以与 Docker 完全一致的命令语义与 HTTP API（v1.24 至 v1.48）统一操控 Linux、Windows 与 macOS（AMD64 / ARM64）虚拟机，结合写时复制块存储、`SharedRam` 共享内存快照、免 SSH 二进制控制面与 OCI 分块增量镜像体系，在异构宿主机上提供接近容器级的启动延迟与原生级磁盘/计算吞吐。

---

## 核心特性

- **6 x 6 全平台矩阵覆盖**：横跨 Linux、Windows、macOS 三大操作系统与 AMD64、ARM64 两大架构，支持同构原生硬件加速与跨架构执行。
- **三档自动分流（Tier 1 / Tier 2 / Tier 3）**：自动在同构原生硬件虚拟化、同构 4KB Linux 6.18 微虚机加静态用户态转译、以及异构全系统虚拟化（Rootstock 硬件页表加速或调优 MTTCG）之间选择最优执行路径。
- **三层高性能存储架构**：L1 系统盘支持 0ms CoW Reflink Raw 克隆（或 256 KiB 单层 qcow2 回退）与在线自动扩容；L2 命名块卷支持独占读写、只读、多并发 `:cow` 原子代数晋升及 `:cow-ro` 瞬态沙箱；L3 宿主目录共享支持内置 `vhost-user-fs` 与全平台 `oskit-fs` 多路复用微批 RPC。
- **亚秒至秒级 `SharedRam` 热启动**：通过只读 `0444` 稀疏 `ram.bin` 写时复制映射、`x-ignore-shared` 轻量 `vmstate.bin` 与 16 个预挂 `null-co` 热插拔槽位，消除内存解压与全量拷贝开销，并内置空闲 VM 冷页回收巡检。
- **协议级 Docker Engine API v1.48 兼容**：支持 `oskit setup` 一键注册 `oskit` Docker Context（不触碰宿主机默认 `/var/run/docker.sock`），原版 `docker` CLI、`docker compose` 与标准 Docker SDK 可直连管理虚拟机生命周期。
- **OCI 分块与 `qcow2+zstd` 增量二开**：基础镜像采用 1 GiB 稀疏分块 `zstd` 去重分发，`oskit build`（`OSKitfile` 逐步骤缓存）与 `oskit commit` 默认产出紧凑的 `qcow2+zstd` 增量层，同时支持 `--squash` 全盘拍平、`save`/`load` 离线归档、`registry mirror` 镜像加速与 `manifest` 多架构索引发布。

---

## 系统架构与 Workspace 模块

```text
+-----------------------------------------------------------------------------------+
|  Clients: oskit CLI  |  docker --context oskit  |  docker compose  |  RunnerKit   |
+-----------------------------------------+-----------------------------------------+
                                          | Docker Engine API v1.24..v1.48 + /oskit/v1/*
                                          v
+-----------------------------------------------------------------------------------+
|  oskit (oskitd Daemon & CLI)                                                      |
|  - 容器/虚机生命周期编排、空闲内存巡检 (MADV_COLD)、OSKitfile 增量构建器            |
+-------------------+-------------------+---------------------+---------------------+
                    |                   |                     |
                    v                   v                     v
          +-----------------+  +-----------------+   +-----------------+
          |    oskit-vmm    |  |   oskit-store   |   |   oskit-image   |
          | - 三档自动分流   |  | - L1 Reflink/   |   | - OCI 分块与    |
          | - SharedRam 快照|  |   256K qcow2    |   |   qcow2+zstd 层 |
          | - QMP 热插拔槽位 |  | - L2 :cow/:cow-ro|  | - save / load   |
          | - AppleVZ 驱动  |  | - L3 oskit-fs   |   | - mirror/index  |
          +--------+--------+  +-----------------+   +-----------------+
                   |
                   +------------------------+------------------------+
                   |                        |                        |
                   v                        v                        v
        +--------------------+    +-------------------+    +-------------------+
        |  oskit-net         |    |  oskit-proto &    |    |  Customized QEMU  |
        | - 免特权用户态交换机|    |  oskit-agent (x6) |    |  11.2.0 & Linux   |
        | - MTU 9000 / DNS   |    | - vsock/virtio-ser|    |  6.18 Micro-VM    |
        | - 可选 tap-vhost   |    | - PTY/ConPTY/同步 |    |  Kernels          |
        +--------------------+    +-------------------+    +-------------------+
```

| 模块路径 | 说明 |
|---|---|
| `crates/oskit-proto` | 宿主机与客体机之间的二进制多路复用控制协议（`OP_INIT_INSTANCE`、PTY/ConPTY 执行、流式 Tar 归档、`oskit-fs` RPC、在线扩容与 Tier 2 根盘挂载指令） |
| `crates/oskit-agent` | 6 平台（Linux / Windows / macOS x AMD64 / ARM64）零运行时依赖客体静态代理，内置极速 PID 1 初始化、网络配置、GPT/MBR/APFS 在线扩容、文件系统 `FITRIM` 与 Tier 2 `binfmt_misc` (`F` 标志) `chroot` 执行引擎 |
| `crates/oskit-store` | L1 系统盘克隆与扩容、L2 命名块卷多代数原子 CoW 晋升与稀疏打洞回收、L3 `HostFsServer` 目录映射引擎 |
| `crates/oskit-net` | 纯 Rust 免特权用户态虚拟交换机（`MTU 9000`、`< 1 ms` DHCP、Split-Horizon DNS、`-p` 端口转发、`host.oskit.internal`）及 Linux 可选 `tap-vhost` 内核旁路驱动 |
| `crates/oskit-image` | `images.db`（`redb`）本地存储、1 GiB 稀疏分块打包、纯 Rust `qcow2+zstd` 增量层生成与合并、双兼容 `docker save`/`load` 流式归档、Registry Mirror 回退、多架构 Manifest List 与三大系统 `bootstrap` 工作流 |
| `crates/oskit-vmm` | 平台能力探测、三档执行策略解析、QEMU 11.2.0 参数构建、QMP 槽位热切换、`SharedRam` 快照制作与恢复、macOS `AppleVzMacDriver` 原生桥接 |
| `crates/oskit-client` | 异步 Rust SDK，支持 Unix Socket、Windows Named Pipe 与 TCP 连接，供 CLI 与外部调度器（如 RunnerKit）调用 |
| `crates/oskit` | 单二进制融合 `oskit` CLI 与 `oskitd` 守护进程，提供完整 Docker 兼容路由及 `/oskit/v1/*` 虚拟化扩展端点 |
| `qemu-custom/` | 深度裁剪版 QEMU 11.2.0 Kconfig 白名单、定制补丁集与三平台构建脚本 |
| `kernel-custom/` | 针对秒级 Direct-Kernel 启动与 Tier 2 微虚机定制的精简 Linux 6.18 双架构内核配置与构建脚本 |
| `tools/oskit-ipsw-restore/` | 纯 Rust 免真 Mac 离线提取 Apple 官方 `UniversalMac_*.ipsw` 并预置 `Ambrosia` 引导资产与 `oskit-agent` 的制盘工具 |

---

## 宿主机 x 客体机 6 x 6 支持矩阵

| 宿主机 \ 客体机 | `linux/amd64` | `linux/arm64` | `windows/amd64` | `windows/arm64` | `macos/amd64` | `macos/arm64` |
|---|---|---|---|---|---|---|
| **`linux-amd64`** | Tier 1: KVM | Tier 2: KVM 微虚机 + 静态转译 / Tier 3: Rootstock 或 MTTCG | Tier 1: KVM + Hyper-V 启蒙 | Tier 3: Rootstock 或 MTTCG | Tier 1: KVM (Q35 + AppleSMC) | Tier 3: QEMU `-M vmapple` + `Ambrosia` (Rootstock / MTTCG + `SharedRam`) |
| **`linux-arm64`** | Tier 2: KVM 微虚机 + 静态转译 / Tier 3: MTTCG | Tier 1: KVM (GICv3) | Tier 3: MTTCG | Tier 1: KVM (GICv3) | Tier 3: MTTCG (Q35 + AppleSMC) | Tier 1/3: QEMU `-M vmapple` + `Ambrosia` (原生 KVM 或 Rootstock) |
| **`windows-amd64`** | Tier 1: WHPX | Tier 2: WHPX 微虚机 + 静态转译 / Tier 3: MTTCG | Tier 1: WHPX + Hyper-V 启蒙 | Tier 3: MTTCG | Tier 1: WHPX (Q35 + AppleSMC) | Tier 3: QEMU `-M vmapple` + `Ambrosia` (MTTCG `pauth-null=on` + `SharedRam`) |
| **`windows-arm64`** | Tier 2: WHPX 微虚机 + 静态转译 / Tier 3: MTTCG | Tier 1: WHPX | Tier 3: MTTCG | Tier 1: WHPX | Tier 3: MTTCG (Q35 + AppleSMC) | Tier 3: QEMU `-M vmapple` + `Ambrosia` (动态 GIC WHPX / MTTCG + `SharedRam`) |
| **`darwin-amd64`** | Tier 1: HVF | Tier 2: HVF 微虚机 + 静态转译 / Tier 3: MTTCG | Tier 1: HVF + Hyper-V 启蒙 | Tier 3: MTTCG | Tier 1: HVF (Q35 + AppleSMC) | Tier 3: QEMU `-M vmapple` + `Ambrosia` (MTTCG `pauth-null=on` + `SharedRam`) |
| **`darwin-arm64`** | Tier 2: HVF 微虚机 + 静态转译 / Tier 3: MTTCG | Tier 1: HVF | Tier 3: MTTCG | Tier 1: HVF | Tier 3: MTTCG (Q35 + AppleSMC) | Tier 1: 双擎原生 `AppleVzMacDriver` 或 QEMU `-M vmapple` (`-accel hvf`) |

---

## 三档自动分流调度（Tier 1 / Tier 2 / Tier 3）

OSKit 遵循“能走硬件虚拟化绝不软件翻译、能只转译用户态绝不模拟异构内核”的原则，可通过 `oskit run --tier <auto|1|2|3>` 或镜像/容器 Label `io.oskit.tier=<auto|1|2|3>` 控制：

1. **Tier 1（`Tier1NativeHv`，同构原生硬件虚拟化）**：宿主机与客体架构一致时，直通 Linux KVM、Windows WHPX、macOS HVF 或 `Virtualization.framework`，CPU 计算损耗低于 3%。
2. **Tier 2（`Tier2UserspaceMicroVm`，跨架构 Linux 用户态微虚机）**：在跨架构运行 `linux/arm64` 或 `linux/amd64` 工作负载时，自动拉起**宿主机同架构原生硬件加速**的精简 Linux 6.18 微虚机（支持独立 `+tier2` `SharedRam` 快照），将目标跨架构根盘作为 VirtIO 块设备挂载至 `/mnt/tier2-root`，并通过只读 L3 通道注入零动态依赖静态转译器（`oskit-user-aarch64` / `oskit-user-x86_64`），以 `binfmt_misc` `F`（`fix_binary`）标志在内核注册解释器句柄——全程零异构内核模拟、零 SoftMMU 开销、零用户根盘文件污染，系统调用与磁盘/网络 I/O 均由宿主机原生硬件虚拟化内核直接执行。
3. **Tier 3（`Tier3FullSystemEmulation`，跨架构完整系统虚拟化）**：针对跨架构 Windows / macOS 或显式要求完整异构内核（`io.oskit.requires_full_kernel=true` / `--tier 3`）的场景，在 `linux-amd64` 宿主机优先启用 `-accel rootstock` 硬件页表加速，其余平台启用多核 MTTCG（`thread=multi,tb-size=1024` 与 `pauth-null=on`），配合 `SharedRam` 热快照跳过漫长冷启动。

---

## 三层存储与在线空间管理

### L1 系统盘（Root Disk）
- 基础镜像落盘为只读 `0444` 稀疏 `base.raw`。
- 在 APFS、btrfs、XFS（`reflink=1`）、ReFS 文件系统上执行 0ms CoW Reflink 克隆并直接挂载 `format=raw`；在 ext4 / NTFS 等无 Reflink 文件系统上自动回退单层 `cluster_size=256k` `qcow2 v3` 增量盘。
- 支持 `--ephemeral`（或 `--rm`）临时构建盘 `cache.no-flush=on`，将编译期随机写吞吐提升至宿主机页缓存级。
- 支持 `oskit run --storage-opt size=20G ...` 在线无损扩容：宿主机扩展稀疏实例盘后，`oskit-agent` 在冷启动或热恢复初始化阶段自动扩展客体 GPT/MBR 分区表与文件系统（Linux `resize2fs`/`xfs_growfs`/`btrfs`、Windows `Resize-Partition`、macOS `diskutil apfs resizeContainer`）。

### L2 命名块卷（Named Block Volume）
将编译缓存（如 Cargo、Gradle、ccache、npm 缓存）直接存放在格式化为客体原生文件系统（ext4 / NTFS / APFS）的独立多队列 VirtIO 块设备上，支持四种挂载模式：
- `-v cache:/data:rw`（`ExclusiveRw`）：单实例独占读写。
- `-v cache:/data:ro`（`ReadOnly`）：多实例并发只读共享。
- `-v cache:/data:cow`（`SharedCow`）：多实例基于当前只读基线代数并发派生瞬态 CoW 视图；当容器以 `exit_code == 0` 正常退出（非 `kill` 强杀）时，自动刷盘并以乐观锁原子晋升为新一代 `gen-(N+1).raw` 基线；若退出码非零或并发写者已先行晋升（`VolumeConflict`），则静默丢弃当前瞬态层且不阻塞任务。
- `-v cache:/data:cow-ro`（`SharedCowTransient`）：客体内完全可写，容器退出后无条件丢弃全部写入，适用于不可信测试与污染隔离。
- `oskit volume reclaim <name>` / `oskit storage reclaim`：在线向运行中客体发送 `FITRIM` + `sync_fs`，并对底层稀疏文件执行全零块打洞（`FALLOC_FL_PUNCH_HOLE` / `FSCTL_SET_ZERO_DATA`）回收宿主机物理磁盘空间。

### L3 宿主目录挂载（Host Bind Mount）
- `-v /path/on/host:/workspace` 默认使用全平台通用的 `oskit-fs` 二进制多路复用协议（无需特权辅助进程，天然兼容 `SharedRam` 热快照）。
- 在 Linux / macOS 宿主机运行 Linux 客体时，可通过 `-v /path/on/host:/workspace:virtiofs` 切换至内置 `vhost-user-fs` 后端。

---

## `SharedRam` 热快照与空闲内存巡检

```bash
# 为镜像预热生成 SharedRam 写时复制热快照（Tier 2 跨架构亦可显式指定 --tier 2）
oskit warmup my-linux:latest --cpus 4 --memory-mib 4096

# 查看与清理本地热快照
oskit snapshot ls
oskit snapshot prune
```

- **写时复制共享物理内存**：快照目录下的 `ram.bin` 经全零页打洞后以 `0444` 封存，热恢复时通过 `MAP_PRIVATE` 映射，多台并发虚拟机共享同一份宿主机物理页缓存，仅脏页按需分配物理内存。
- **零冲突设备重绑定**：快照模板预置 16 个 `null-co` `virtio-blk-pci` 槽位与模板网卡，热恢复在数十毫秒内通过 QMP `blockdev-reopen` 动态挂载本次实例盘与 L2 数据卷，并通过 `OP_INIT_INSTANCE` 注入全新 32 字节随机数种子、主机名、时钟与网络配置。
- **后台空闲内存巡检**：`oskitd` 内置后台巡检协程（默认每 10s 检查一次），对无活跃交互流且持续空闲满 30s（冷却间隔 60s）的长驻 Linux QEMU 进程自动调用 `pidfd_open` + `process_madvise(MADV_COLD)`，在不中断服务的前提下协助宿主机内核优先回收冷页。

---

## 快速上手与 Docker 无缝兼容

### 1. 编译与环境自检

```bash
# 编译 oskit 单二进制（同时包含 CLI 与 oskitd 守护进程）
cargo build --release -p oskit

# 检查宿主机硬件虚拟化加速器、QEMU 运行时、Reflink 与网络能力
./target/release/oskit doctor
```

### 2. 注册 Docker Context（与原版 Docker 共存）

```bash
# 注册名为 oskit 的 Docker Context，绝不修改宿主机默认 /var/run/docker.sock
oskit setup

# 直接使用原版 docker CLI 或 docker compose 操控 OSKit 虚拟机
docker --context oskit info
docker --context oskit run --rm my-linux:latest uname -a
docker --context oskit compose -f compose.yaml up -d
```

### 3. 常用生命周期与网络命令

```bash
# 启动并在线扩容根盘至 16 GiB，挂载 CoW 缓存卷与端口映射
oskit run --rm \
  --cpus 4 --memory 4G \
  --storage-opt size=16G \
  -v build-cache:/cache:cow \
  -p 8080:8080 \
  my-linux:latest /bin/sh -c "df -h / && uname -m"

# 显式指定 Tier 2 微虚机模式跨架构运行 linux/arm64 镜像
oskit run --rm --platform linux/arm64 --tier 2 my-arm64-image:latest uname -m

# 在具备 CAP_NET_ADMIN 与 /dev/vhost-net 的 Linux 宿主机上创建可选 tap-vhost 高吞吐网络
oskit network create -d tap-vhost fastnet
oskit run --rm --network fastnet --network-driver tap-vhost my-linux:latest ip addr
```

---

## OCI 增量二开、离线归档与多架构分发

### 1. `OSKitfile` 逐步骤缓存构建与 `commit`

`oskit build` 与 `oskit commit` 默认对比父镜像只读 `base.raw`，仅将发生变化的 `256 KiB` 簇打包为独立 `application/vnd.oskit.vm.disk.delta.v1.qcow2+zstd` 增量层，二次分发体积通常仅数 MiB 至数十 MiB；传入 `--squash` 可将全部增量拍平为全新 `1 GiB` 稀疏分块基础层。

```dockerfile
# OSKitfile
FROM my-linux:latest
RESOURCES cpus=4 memory=4G
COPY ./scripts /opt/scripts
RUN /opt/scripts/install-toolchain.sh
ENV PATH=/opt/toolchain/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
CMD ["/bin/sh"]
```

```bash
# 逐步骤增量缓存构建（修改后续步骤时自动命中前序缓存步骤，零 VM 重复执行）
oskit build -t registry.example.internal:5000/ci/runner:v1 -f OSKitfile .

# 交互式修改运行中/已停止虚拟机并提交为增量镜像（或加 --squash 拍平）
oskit commit my-vm-container registry.example.internal:5000/ci/runner:patched
```

### 2. `save` / `load` 双兼容离线归档

导出的 Tar 归档同时包含 Docker（`manifest.json`、`repositories`）与 OCI Image Layout v1.0（`oci-layout`、`index.json`、`blobs/sha256/*`）元数据，跨多镜像自动去重共享分块：

```bash
oskit save -o runner-v1.tar registry.example.internal:5000/ci/runner:v1
oskit load -i runner-v1.tar

# 原版 docker CLI 同样可直接流式导出与导入
docker --context oskit save registry.example.internal:5000/ci/runner:v1 -o runner-v1.tar
docker --context oskit load -i runner-v1.tar
```

### 3. Registry Mirror 与多架构 Manifest List

```bash
# 配置本地/内网拉取加速 Mirror（Mirror 不可达或 404/5xx 时自动无感回退上游源站）
oskit registry mirror add docker.io http://127.0.0.1:5000
oskit registry mirror ls
oskit registry mirror rm docker.io http://127.0.0.1:5000

# 创建、查看并推送多架构 OCI Image Index（支持单标签汇聚 amd64/arm64 及多 OS 镜像）
oskit manifest create registry.example.internal:5000/ci/base:latest \
  registry.example.internal:5000/ci/base:linux-amd64 \
  registry.example.internal:5000/ci/base:linux-arm64
oskit manifest inspect registry.example.internal:5000/ci/base:latest
oskit manifest push registry.example.internal:5000/ci/base:latest
```

---

## 三大操作系统基础镜像引导（`image bootstrap`）

OSKit 提供免手工配置的一键基础镜像制盘与导入流水线，自动注入对应平台的静态 `oskit-agent`：

```bash
# 1. Linux (amd64 / arm64)：秒级生成 Direct-Kernel 极简基础镜像并可选预热快照
oskit image bootstrap linux --arch amd64 --tag oskit/linux-base:amd64 --warmup
oskit image bootstrap linux --arch arm64 --tag oskit/linux-base:arm64

# 2. Windows (amd64 / arm64)：基于官方安装 ISO + VirtIO 驱动自动生成无人值守应答盘并导入
oskit image bootstrap windows \
  --arch amd64 \
  --iso /path/to/Win11_x64.iso \
  --download-virtio \
  --tag oskit/windows-base:amd64

# 3. macOS arm64（六宿主通用 vmapple + Ambrosia 离线提取 Apple 官方 IPSW，无需真 Mac 制盘）
oskit image bootstrap macos \
  --arch arm64 \
  --ipsw /path/to/UniversalMac_Restore.ipsw \
  --tag oskit/macos-base:arm64

# 4. macOS amd64（基于 Apple 官方 Recovery 镜像 + OpenCore 无头引导工作流）
oskit image bootstrap macos \
  --arch amd64 \
  --fetch-recovery \
  --macos-version sonoma \
  --tag oskit/macos-base:amd64
```

---

## 架构与设计文档导航

详细架构设计、实证红线与协议规范请参阅 [`docs/`](docs/README.md)：

- [`docs/README.md`](docs/README.md)：架构决策记录（ADR-01 至 ADR-12）与核心 SLA 性能指标总览
- [`docs/01-architecture.md`](docs/01-architecture.md)：总体分层架构、Docker Engine API v1.48 兼容层与 `oskit-proto` / `oskit-agent` 协议细节
- [`docs/02-qemu-customization.md`](docs/02-qemu-customization.md)：QEMU 11.2.0 裁剪白名单、跨平台加速器配置与定制补丁说明
- [`docs/03-storage-and-fastboot.md`](docs/03-storage-and-fastboot.md)：L1/L2/L3 三层存储引擎、块 I/O 调优红线与 `SharedRam` CoW 热快照机制
- [`docs/04-oci-and-networking.md`](docs/04-oci-and-networking.md)：OCI 分块/增量镜像规范、`OSKitfile` 二开构建流水线与用户态/`tap-vhost` 网络栈
- [`docs/05-runnerkit-integration-and-roadmap.md`](docs/05-runnerkit-integration-and-roadmap.md)：RunnerKit v2 异构 CI 调度底座集成与双层编译缓存架构
- [`docs/06-phase2-plan.md`](docs/06-phase2-plan.md)：定制 Linux 6.18 双架构内核、多架构镜像分发与跨平台运行时交付规范
- [`docs/07-three-tier-dispatch-and-universal-macos-arm64.md`](docs/07-three-tier-dispatch-and-universal-macos-arm64.md)：三档自动分流调度与六宿主通用 `macos/arm64`（`vmapple` + `Ambrosia`）技术方案
