# RunnerKit v2 底座重构方案与分阶段实施路线图

在 `OSKit` 核心虚拟化、极速存储、跨平台热快照、Kiri 同级 Docker Engine API (v1.48) 与 OCI 镜像能力完备后，我们将全面重构 `RunnerKit`，在真实的 Self-Hosted GitHub Actions 场景（Linux KVM + macOS / Windows / ARM64 异构闲置真机联调）中充分验证底座。

> [!NOTE]
> **当前落地状态**：OSKit 虚拟化底座与 RunnerKit v2 纯 Rust 守护进程调度/双层缓存底座均已落地；同时内嵌暗色 SSE 集群 Web 监控面板（支持多机 Fleet Hub / Worker 聚合、实时任务流日志与资源水位监控）已随 RunnerKit v2 一并实现，与 CLI 结构化状态接口（`runnerkit status --json`）及实时流日志命令（`runnerkit logs -f`）共享同一套控制与观测接口。

---

## 1. 现有 RunnerKit 痛点复盘与重构对照

基于对原有 `RunnerKit`（v1）代码库的完整审计，重构前后对比如下：

| 痛点维度 | 现有 RunnerKit (`v1`) 现状与缺陷 | 基于 OSKit 的 RunnerKit (`v2`) 解决方案 |
|---|---|---|
| **虚拟化与隔离底座** | 严重割裂：Linux 调外部 `docker`（无法跑 Win/macOS 任务）；macOS 绑死外部 `tart` + 慢速 `SSH_ASKPASS` 轮询；Windows 仅支持 `local` 宿主机裸跑（污染环境、硬编码本机工具链路径） | **全平台统一为 `OSKit` 底座**：任何闲置 Linux / Windows / macOS 设备均可通过 `oskit-client` 在 `< 1.5s` 内热拉起强隔离、用完即毁的任意三大系统干净 VM，免 SSH 毫秒级注入任务 |
| **守护进程与轮询架构** | 每个 `--name` 启动独立进程各自串行轮询 GitHub API，多仓库/多池时延迟高且重复消耗请求；无 Webhook | **单守护进程（`runnerkitd`）统一托管多 Runner Pool**：共享单个带 ETag 的 `FuturesUnordered` 并发轮询引擎，并原生支持 **GitHub Webhook (`workflow_job.queued`) 毫秒级零延迟触发** |
| **资源控制与防过载** | 仅按固定 `--concurrency` 槽位数放行，多 Pool 并发时无视宿主机真实空闲内存/CPU，易引发宿主机 OOM | **全局宿主机资源预算调度器**：实时追踪宿主机可用 CPU/RAM/磁盘水位，按每个 Pool 镜像声明的资源规格动态准入，榨干闲置算力同时保护宿主机稳定 |
| **环境定制与分发** | `linux-*.Dockerfile` 与 `tart` 初始化 bash 脚本通过 `include_str!` 硬编码进 Rust 二进制，改一个工具版本需重编 RunnerKit | **全面解耦至 OSKit OCI 镜像（`OSKitfile`）**：Runner Pool 直接绑定 OCI 镜像 tag（如 `ghcr.io/myorg/rk-win-rust:1.2`），支持团队任意二开、版本回滚与多机自动同步拉取 |
| **编译缓存体系** | 按 `cache/slot-<n>` 硬隔离，4 并发就要存 4 份重复的 Rust/Gradle/Android SDK 缓存；且不支持加速官方 `actions/cache` 步骤 | **双层极速缓存**：**L1** 基于 OSKit Named Block Volume `cow` 模式多槽位零冗余共享工具链；**L2** 内置本地局域网级 **`actions/cache` 兼容缓存服务端**，经 `host.oskit.internal` 达数 GB/s 吞吐 |
| **异常生命周期可靠性** | 先申请 `generate-jitconfig` 再克隆 VM/等 SSH，超时即在 GitHub 残留僵尸 runner；满槽或网络抖动误入 300s 冷却锁死重试；强杀残留孤儿 VM | **持久化 `redb` 任务状态机**：资源就绪后再申请 JIT 配置并在 `< 1.5s` 快照恢复后立即消费；精确区分“满槽等待”、“瞬时错误退避重试”与“已消费”；启动时自动清扫孤儿实例 |
| **可观测性与运维接口** | 仅支持简单读取服务存活与静态日志尾行，无结构化运行时指标与历史任务记录 | **提供 `redb` 任务审计记录 + 结构化 `runnerkit status --json` / `logs -f` 实时流、本地状态 Socket，以及已随 RunnerKit v2 落地的内嵌暗色 SSE 集群 Web 监控面板** |

---

## 2. RunnerKit v2 核心架构设计

```mermaid
flowchart TB
    subgraph GitHub["GitHub Cloud / Enterprise"]
        GQL["GraphQL + ETag 并发活跃仓库发现"]
        WH["Webhook (workflow_job.queued, 可选)"]
        JIT["REST generate-jitconfig"]
    end

    subgraph RKDaemon["RunnerKit v2 守护进程 (runnerkitd)"]
        Ops["本地控制 Socket & CLI 状态/实时日志接口 (status --json / logs -f)"]
        Sched["多池资源预算调度器 & redb 任务状态机"]
        CacheSrv["L2: 本地 Actions Cache 兼容服务端 (Twirp/REST)"]
        Client["oskit-client / Docker Engine API Socket"]
    end

    subgraph OSKitRuntime["OSKit 守护进程 (oskitd)"]
        Snap["SharedRam CoW 快照池 (< 1.5s 热唤醒)"]
        VolL1["L1: Named Block Volume (工具链 CoW 共享块卷)"]
        EphVM["瞬态编译 VM (--rm --ephemeral cache=unsafe)"]
    end

    WH --> Sched
    GQL --> Sched
    Sched -->|"1. 锁定宿主 CPU/RAM 预算"| Client
    Sched -->|"2. 签发一次性 JIT Token"| JIT
    Client -->|"3. 快照秒启 + 挂载 L1 卷 + 注入 JIT"| Snap
    Snap --> EphVM
    VolL1 <-->|"virtio-blk 多队列"| EphVM
    CacheSrv <-->|"host.oskit.internal 高速内网"| EphVM
    EphVM -->|"实时 stdout/stderr 流"| Ops
```

### 2.1 多池统一配置模型（`~/.runnerkit/config.toml`）

一台 32GB 内存的闲置 Linux x64 主机可以同时承载 Linux、Windows 乃至 macOS 构建池：

```toml
[node]
name = "office-idle-workstation-01"
max_vcpus = 16
max_memory_mib = 26624          # 为宿主机预留约 6 GiB 安全水位
local_actions_cache_max_gb = 80

[github]
scope = "all"                   # 自动发现个人账号与所属组织活跃仓库，亦支持指定 orgs/repos
poll_interval_secs = 5
webhook_secret_env = "RUNNERKIT_WEBHOOK_SECRET"

[[pools]]
name = "linux-x64-fast"
image = "127.0.0.1:5000/oskit/rk-linux-amd64:latest"
labels = ["self-hosted", "linux", "x64"]
cpus = 4
memory_mib = 6144
max_concurrency = 4
toolchain_volume = "rk-toolchain-linux-amd64"

[[pools]]
name = "windows-x64-msvc"
image = "127.0.0.1:5000/oskit/rk-windows-amd64:latest"
labels = ["self-hosted", "windows", "x64"]
cpus = 4
memory_mib = 8192
max_concurrency = 2
toolchain_volume = "rk-toolchain-win-amd64"

[[pools]]
name = "macos-x64-sequoia"
image = "127.0.0.1:5000/oskit/rk-macos-sequoia:amd64"
labels = ["self-hosted", "macOS", "X64"]
cpus = 4
memory_mib = 8192
max_concurrency = 2
toolchain_volume = "rk-toolchain-macos-amd64"
```

### 2.2 双层缓存架构详情

1. **L1 共享工具链块卷（OSKit Named Block Volume）**：
   - 每个 Pool 绑定一个 OSKit 原生文件系统块卷（如 `rk-toolchain-linux-amd64`），映射环境变量 `RUNNER_TOOL_CACHE`、`CARGO_HOME`、`RUSTUP_HOME`、`GRADLE_USER_HOME`、`GOMODCACHE`、`GOCACHE`、`PNPM_HOME`、`SCCACHE_DIR`、`HOMEBREW_CACHE`。
   - 多任务并发时利用 OSKit 的 `:cow` 快照叠加挂载，所有并发 Job 立享已有工具链与依赖包缓存，不再按 `slot-0..N` 重复下载 N 份。
   - 支持配置最大卷配额与定期空闲整理策略。
2. **L2 本地极速 `actions/cache` 服务端**：
   - GitHub Actions 工作流中广泛使用的 `actions/cache@v4`、`Swatinem/rust-cache`、`actions/setup-node` 等，默认会将数 GB 缓存上传/下载至 GitHub 公网 Azure Blob（跨洋带宽慢且受 10 GiB 总容量驱逐限制）。
   - `runnerkitd` 内置兼容 GitHub Actions Cache API（REST + v2 Twirp Blob 分块上传下载协议）的高速本地缓存服务，存储在宿主机 NVMe `~/.runnerkit/actions-cache/`（带 LRU 水位自动淘汰）。
   - VM 启动时自动注入本地高速端点配置，通过 `oskit-net` `MTU 9000` `host.oskit.internal` 通道传输，实测缓存保存与恢复速度可达公网的 **10x ~ 30x**。

### 2.3 CLI 可观测接口与内嵌 SSE Web 监控面板

- **CLI 与控制 Socket 接口**：在 `runnerkitd` 内部将宿主机负载、各 Pool 活跃槽位、历史 Job 耗时明细、L1/L2 缓存空间与命中率写入 `redb` 并通过本地控制 Socket 暴露给 CLI：
  - `runnerkit status [--json]`：输出实时节点预算、各 Pool 槽位占用、快照就绪态与缓存命中统计；
  - `runnerkit jobs [--limit 50] [--json]`：查看近期任务排队耗时、VM 热启动耗时与执行结果；
  - `runnerkit logs --job <job_id> -f`：实时流式跟踪正在构建的 VM 内部输出；
  - `runnerkit cache status | prune`：查看与清理 L1 工具链卷与 L2 本地 `actions/cache` 存储。
- **内嵌暗色 SSE 集群 Web 监控面板（已落地）**：随 RunnerKit v2 一并实现，通过 `[dashboard]` 配置启用，支持单机及 Fleet Hub / Worker 多机异构集群聚合视图、实时 SSE 状态推送、流式任务日志追踪与安全访问控制。

---

## 3. 全局五阶段实施路线图与验收门禁

整个一期底座工程按依赖递进拆分为 **5 个实施阶段**。开发策略为：**先在本机 `Linux x86_64 (KVM)` 完成全链路开发与真机压测、交叉编译出其余平台产物，并在对应节点接入现有的 macOS / Windows / ARM64 闲置设备联调实测；镜像推拉全程使用本地/局域网临时 OCI Registry 测试（暂不推 GHCR）**。

### Phase 1：`xxnuo/QEMU` Fork + `OSKit/QEMU` Submodule 就位、深度裁剪与跨平台定制构建
- **交付内容**：
  1. 建立定制 QEMU Fork（基于上游 `v11.2.0` 创建 `oskit-11.2` 分支），挂载为 `OSKit/QEMU` Git Submodule，并建立 `qemu-custom/` Kconfig 与构建工具链。
  2. 编写 `x86_64-oskit.mak`（仅 Q35）与 `aarch64-oskit.mak`（仅 virt）白名单设备配置。
  3. 在 `OSKit/QEMU` 落地 WHPX x64/ARM64 暂停快照迁移补丁、Win32 文件迁移通道与 `FILE_MAP_COPY` CoW 内存映射补丁、AIO 线程池预热与 macOS QoS 补丁。
  4. 打通本机 Linux（静态 `musl` 零动态依赖）原生编译、Windows（MinGW64）交叉编译及 macOS 构建脚本。
- **验收门禁**：
  - 裁剪后单架构 QEMU 可执行文件体积 `< 20 MiB`（Linux 静态版 `readelf -d` `0 NEEDED`）；
  - `oskit-qemu-* --version` 与最小空载启动至 QMP 就绪耗时 `< 25 ms`。

### Phase 2：`OSKit` 核心虚拟化运行时、免 SSH 代理与极速存储/热快照引擎
- **交付内容**：
  1. 搭建 `OSKit` Rust Workspace（`oskit`, `oskit-client`, `oskit-vmm`, `oskit-store`, `oskit-proto`, `oskit-agent`）与 `redb` 崩溃安全状态持久化。
  2. 实现并交叉编译 6 平台零依赖 `oskit-agent` 与 `oskit-proto` 多路复用帧协议（`OP_INIT_INSTANCE`、PTY/ConPTY `exec`、流式日志、`cp`）。
  3. 实现三层极速存储（Reflink 稀疏 `raw` 克隆、`256K` 簇 `qcow2` 回退、独立 `IOThread` + 多队列 `virtio-blk`、`--ephemeral` 无刷盘加速、Named Block Volume 与 `oskit-fs` 宿主目录挂载）。
  4. 打通全平台 `SharedRam` CoW 内存快照保存与秒级恢复（含 `blockdev-reopen` 16 槽位瞬间切盘，以及 `darwin-arm64` `AppleVzMacDriver`）。
- **验收门禁**：
  - Linux VM 热启动并执行首条命令返回 `< 400 ms`，Windows / macOS VM 热启动返回 `< 1,500 ms`；
  - `fio` 存储基准测试：顺序读写达宿主机原生磁盘 `>= 85%~95%`，并发压测零 I/O 错误与零死锁。

### Phase 3：Kiri 同级 Docker Engine API (v1.48)、用户态巨帧网络与本地 OCI Registry 二开体系
- **交付内容**：
  1. 实现与 `kiri` 同等级的 **Docker Engine HTTP API (v1.24~1.48)** 服务端与 `oskit` Docker Context 注册，支持原版 `docker` CLI、`docker compose` 与 `oskit` CLI 全套命令无缝操控虚拟机。
  2. 实现 `oskit-net`（`MTU 9000` 用户态网络、`-p` 端口映射、自定义子网 DNS 互通、`host.oskit.internal` / `host.docker.internal`）。
  3. 实现 `oskit-image`（OCI 分块并发拉取/推送、`oskit registry insecure`、`OSKitfile` 声明式构建 `build` 与 `commit`）。
  4. 启动本地临时 OCI Registry，制备并验证 Linux、Windows、macOS 三大系统基准镜像模板与一键 bootstrap 工具。
- **验收门禁**：
  - 原版 `docker --context oskit run / exec / cp / logs / volume / network` 及 `docker --context oskit compose up` 端到端测试全绿；
  - 基于本地临时 OCI Registry 完成 `build -> push -> rmi -> pull -> < 1.5s 热启动` 全链路验证。

### Phase 4：`RunnerKit` v2 守护进程底座重构与双层缓存落地
- **交付内容**：
  1. 在 `RunnerKit` 中接入 OSKit 引擎，彻底替换旧 `docker`/`tart`/`local` 后端。
  2. 实现单守护进程 `runnerkitd` 多 Pool 管理、宿主机 CPU/RAM 资源预算动态准入控制、`redb` 可靠任务状态机与孤儿 VM 自动清扫。
  3. 实现 GraphQL + `ETag` 并发轮询与 GitHub Webhook 双模零延迟触发。
  4. 实现 L1 OSKit CoW 共享工具链块卷集成 + L2 内置本地 `actions/cache` 兼容缓存服务端。
  5. 完善 `runnerkit status --json` / `jobs` / `logs -f` / `cache` CLI 运维接口与三平台原生系统服务管理。
- **验收门禁**：
  - 模拟满槽、网络中断、进程 `SIGKILL` 强杀重启等异常场景：零 GitHub 僵尸 JIT runner 残留、零孤儿 QEMU 进程残留、未消费任务不误入长冷却。

### Phase 5：本机 KVM + 异构闲置真机联调与真实 GitHub Actions 全场景实战验证
- **交付内容**：
  1. 先在本机 `Linux x86_64` 完成多系统 Pool 与本地临时 OCI Registry 全闭环压测；随后将交叉编译产物部署至可联调的 macOS / Windows / ARM64 闲置设备完成原生加速与热快照真机闭环。
  2. 接入真实 GitHub Actions 工作流（覆盖多平台编译测试、`actions/cache` 高速读写、多并发矩阵 Job 抢占）进行持续实战验证与基准测试。
- **验收门禁**：
  - 真实多平台 GitHub Actions 任务稳定跑通，任务结束宿主机 `0` 脏残留、空闲期 `0` 虚拟机驻留开销，输出完整实测基准数据。
