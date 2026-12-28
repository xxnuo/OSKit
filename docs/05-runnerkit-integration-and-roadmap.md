# RunnerKit v2 重构方案、监控面板设计与分阶段实施路线图

在 `OSKit` 核心虚拟化、极速存储、跨平台热快照与 OCI 镜像能力完备后，我们将全面重构 `/home/xxnuo/projects/RunnerKit`，在真实的 Self-Hosted GitHub Actions 生产场景中检验 OSKit 并彻底解决团队编译排队痛点。

---

## 1. 现有 RunnerKit 痛点复盘与重构对照

基于对现有 `/home/xxnuo/projects/RunnerKit` 代码库的完整审计，重构前后对比如下：

| 痛点维度 | 现有 RunnerKit (`v1`) 现状与缺陷 | 基于 OSKit 的 RunnerKit (`v2`) 解决方案 |
|---|---|---|
| **虚拟化与隔离底座** | 严重割裂：Linux 调外部 `docker`（无法跑 Win/macOS 任务）；macOS 绑死外部 `tart` + 慢速 `SSH_ASKPASS` 轮询；Windows 仅支持 `local` 宿主机裸跑（污染环境、硬编码本机工具链路径） | **全平台统一为 `OSKit` 底座**：任何闲置 Linux / Windows / macOS 设备均可通过 `oskit-client` 在 `< 1.5s` 内热拉起强隔离、用完即毁的任意三大系统干净 VM，免 SSH 毫秒级注入任务 |
| **守护进程与轮询架构** | 每个 `--name` 启动独立进程各自串行轮询 GitHub API，多仓库/多池时延迟高且重复消耗请求；无 Webhook | **单守护进程（`runnerkitd`）统一托管多 Runner Pool**：共享单个带 ETag 的 `FuturesUnordered` 并发轮询引擎，并原生支持 **GitHub Webhook (`workflow_job.queued`) 毫秒级零延迟触发** |
| **资源控制与防过载** | 仅按固定 `--concurrency` 槽位数放行，多 Pool 并发时无视宿主机真实空闲内存/CPU，易引发宿主机 OOM | **全局宿主机资源预算调度器**：实时追踪宿主机可用 CPU/RAM/磁盘水位，按每个 Pool 镜像声明的资源规格动态准入，榨干闲置算力同时保护宿主机稳定 |
| **环境定制与分发** | `linux-*.Dockerfile` 与 `tart` 初始化 bash 脚本通过 `include_str!` 硬编码进 Rust 二进制，改一个工具版本需重编 RunnerKit | **全面解耦至 OSKit OCI 镜像（`OSKitfile`）**：Runner Pool 直接绑定 OCI 镜像 tag（如 `ghcr.io/myorg/rk-win-rust:1.2`），支持团队任意二开、版本回滚与多机自动同步拉取 |
| **编译缓存体系** | 按 `cache/slot-<n>` 硬隔离，4 并发就要存 4 份重复的 Rust/Gradle/Android SDK 缓存；且不支持加速官方 `actions/cache` 步骤 | **双层极速缓存**：**L1** 基于 OSKit Named Block Volume `cow` 模式多槽位零冗余共享工具链；**L2** 内置本地局域网级 **`actions/cache` 兼容缓存服务端**，经 `host.oskit.internal` 达数 GB/s 吞吐 |
| **异常生命周期可靠性** | 先申请 `generate-jitconfig` 再克隆 VM/等 SSH，超时即在 GitHub 残留僵尸 runner；满槽或网络抖动误入 300s 冷却锁死重试；强杀残留孤儿 VM | **持久化 `redb` 任务状态机**：资源就绪后再申请 JIT 配置并在 `< 1.5s` 快照恢复后立即消费；精确区分“满槽等待”、“瞬时错误退避重试”与“已消费”；启动时自动清扫孤儿实例 |
| **可观测性与控制面板** | 无任何 Web UI、HTTP API 或历史指标，只能 `tail` 日志文件 | **内置实时 Web 监控与控制面板**：实时观测闲置设备集群负载、各 Pool 槽位动画、实时构建终端流（SSE）、任务耗时分布、缓存命中率与一键运维操作 |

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
        Panel["内置 Web 监控面板 & Axum 控制面 API (:9420)"]
        Sched["多池资源预算调度器 & redb 任务状态机"]
        CacheSrv["L2: 本地 Actions Cache 兼容服务端 (Twirp/REST)"]
        Client["oskit-client SDK"]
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
    EphVM -->|"实时 stdout/stderr 流"| Panel
```

### 2.1 多池统一配置模型（`~/.runnerkit/config.toml`）

一台 32GB 内存的闲置 Linux x64 主机可以同时承载 Linux、Windows 乃至 macOS 构建池：

```toml
[node]
name = "office-idle-workstation-01"
max_vcpus = 16
max_memory_mib = 26624          # 为宿主机预留约 6 GiB 安全水位
listen_panel = "127.0.0.1:9420" # 可配置局域网绑定或接入中心聚合面板
local_actions_cache_max_gb = 80

[github]
scope = "all"                   # 自动发现个人账号与所属组织活跃仓库，亦支持指定 orgs/repos
poll_interval_secs = 5
webhook_secret_env = "RUNNERKIT_WEBHOOK_SECRET"

[[pools]]
name = "linux-x64-fast"
image = "ghcr.io/xxnuo/rk-linux-amd64:latest"
labels = ["self-hosted", "linux", "x64"]
cpus = 4
memory_mib = 6144
max_concurrency = 4
toolchain_volume = "rk-toolchain-linux-amd64"

[[pools]]
name = "windows-x64-msvc"
image = "ghcr.io/xxnuo/rk-windows-amd64:latest"
labels = ["self-hosted", "windows", "x64"]
cpus = 4
memory_mib = 8192
max_concurrency = 2
toolchain_volume = "rk-toolchain-win-amd64"

[[pools]]
name = "macos-x64-sequoia"
image = "local/rk-macos-sequoia:amd64"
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

### 2.3 实时监控面板与多设备汇聚（Dashboard）

- **技术选型**：与 `anymacfs` 技术栈保持一致，守护进程内建 `Axum` API + SSE 实时流，前端静态资源直接内嵌进单一 `runnerkit` 二进制，零 Node/外部 Web 服务器运行时依赖。
- **单机与多闲置设备集群双视图**：
  - 支持多台闲置设备（例如家里的 Windows 台式机、办公室的 Mac mini、机房的闲置 Linux 服务器）将各自的 `runnerkitd` 配置为 `hub_url = "https://rk-hub.internal:9420"` 上报心跳、资源水位与实时日志流，在一块面板上统揽全局算力：
  - **核心面板模块**：
    1. **算力总览（Cluster & Host Overview）**：各闲置节点的在线状态、CPU/RAM/NVMe 实时利用率、今日完成 Job 数、平均排队等待时长（目标趋近 `0s`）与平均 VM 热启动耗时。
    2. **运行池与槽位矩阵（Pools & Live Slots）**：展示每个 Pool 的预热快照状态（`Warm` / `Building`）、活跃 VM 实例、一键暂停/恢复接单、一键触发镜像更新与快照重建（`Warmup`）。
    3. **任务流水与实时终端（Jobs & Live Console）**：正在运行与历史 Job 列表（仓库、分支、Workflow、匹配标签、排队耗时、启动耗时、执行耗时、退出状态），点击任意 Job 实时流式查看 `oskit-agent` 回传的彩色终端构建输出。
    4. **缓存治理中心（Cache Governance）**：L1 工具链卷与 L2 Actions Cache 的空间占用、命中率统计及一键按仓库/Key 清理。

---

## 3. 全局六阶段实施路线图与验收门禁

整个工程按依赖递进拆分为 **6 个实施阶段**，每个阶段均设定明确的自动化验证门禁，前序门禁全绿后推进下一阶段：

### Phase 1：`OSKit/QEMU` 源码就位、深度裁剪与跨平台定制构建
- **交付内容**：
  1. 克隆上游 QEMU `v11.2.0` 至 `/home/xxnuo/projects/OSKit/QEMU`，初始化定制开发分支与 `qemu-custom/` 补丁同步工具。
  2. 编写 `x86_64-oskit.mak`（仅 Q35）与 `aarch64-oskit.mak`（仅 virt）白名单设备配置。
  3. 落地 WHPX x64/ARM64 暂停快照迁移补丁、Win32 文件迁移通道与 `FILE_MAP_COPY` CoW 内存映射补丁、AIO 线程池预热与 macOS QoS 补丁。
  4. 打通 Linux（静态 `musl` 零动态依赖）、Windows、macOS 双架构裁剪版 QEMU 自动化构建脚本。
- **验收门禁**：
  - 裁剪后单架构 QEMU 可执行文件体积 `< 20 MiB`（Linux 静态版 `readelf -d` `0 NEEDED`）；
  - `oskit-qemu-* --version` 与最小空载启动至 QMP 就绪耗时 `< 25 ms`。

### Phase 2：`OSKit` 核心运行时、免 SSH 代理与极速存储/热快照引擎
- **交付内容**：
  1. 搭建 `OSKit` Rust Workspace（`oskit`, `oskit-client`, `oskit-vmm`, `oskit-store`, `oskit-proto`, `oskit-agent`）与 `redb` 状态持久化。
  2. 实现 6 平台零依赖 `oskit-agent` 与 `oskit-proto` 多路复用帧协议（`OP_INIT_INSTANCE`、PTY/ConPTY `exec`、流式日志、`cp`）。
  3. 实现三层极速存储（Reflink 稀疏 `raw` 克隆、`256K` 簇 `qcow2` 回退、独立 `IOThread` + 多队列 `virtio-blk`、`--ephemeral` 无刷盘加速、Named Block Volume 与 `oskit-fs` 宿主目录挂载）。
  4. 打通全平台 `SharedRam` CoW 内存快照保存与秒级恢复（含 `blockdev-reopen` 16 槽位瞬间切盘，以及 `darwin-arm64` `AppleVzMacDriver`）。
- **验收门禁**：
  - Linux VM 热启动并执行首条命令返回 `< 400 ms`，Windows / macOS VM 热启动返回 `< 1,500 ms`；
  - `fio` 存储基准测试：顺序读写达宿主机原生磁盘 `>= 85%~95%`，并发压测零 I/O 错误与零死锁。

### Phase 3：Docker 兼容 CLI/API、用户态巨帧网络与 OCI 二开体系
- **交付内容**：
  1. 实现 `oskit-net`（`MTU 9000` 用户态网络、`-p` 端口映射、自定义子网 DNS 互通、`host.oskit.internal`）。
  2. 实现 `oskit-image`（OCI 分块并发拉取/推送、`OSKitfile` 声明式构建 `oskit build`、`oskit commit`）。
  3. 补齐全部 Docker 风格 CLI（`run/ps/exec/logs/stop/rm/cp/pull/push/build/commit/images/volume/network/warmup/doctor`）。
  4. 制备并验证 Linux、Windows、macOS 三大系统基准镜像模板与一键 bootstrap 工具。
- **验收门禁**：
  - 使用 `oskit build -f OSKitfile` 完成二开镜像构建、推送至 Registry、清理本地后重新 `oskit pull` 并 `< 1.5s` 热启动成功；
  - 跨 VM 域名互访、宿主机端口映射与 `host.oskit.internal` 大流量吞吐压测通过。

### Phase 4：`RunnerKit` v2 核心守护进程重构与双层缓存落地
- **交付内容**：
  1. 在 `/home/xxnuo/projects/RunnerKit` 中引入 `oskit-client`，重构替换旧 `docker`/`tart`/`local` 后端。
  2. 实现单守护进程多 Pool 管理、宿主机 CPU/RAM 资源预算动态准入控制、`redb` 可靠任务状态机与孤儿 VM 自动清扫。
  3. 实现 GraphQL + `ETag` 并发轮询与 GitHub Webhook 双模零延迟触发。
  4. 实现 L1 OSKit CoW 共享工具链块卷集成 + L2 内置本地 `actions/cache` 兼容缓存服务端。
  5. 保留并升级三平台原生后台服务一键安装与干净卸载（`systemd` / `launchd` / Windows 服务或计划任务）。
- **验收门禁**：
  - 模拟满槽、网络中断、进程 `SIGKILL` 强杀重启等异常场景：零 GitHub 僵尸 JIT runner 残留、零孤儿 QEMU 进程残留、未消费任务不误入长冷却。

### Phase 5：`RunnerKit` v2 实时 Web 监控面板与多设备汇聚
- **交付内容**：
  1. 实现 `RunnerKit` 控制面 REST + SSE 实时日志/状态流 API。
  2. 开发并内嵌实时 Web 监控面板（支持单节点自治监控与多闲置设备 Worker 汇聚到中心 Hub 面板统一查看与操作）。
- **验收门禁**：
  - 浏览器端 E2E 自动化验证：实时槽位状态跳变、构建日志毫秒级流式滚动、Pool 启停与缓存清理操作全部闭环。

### Phase 6：真实 Self-Hosted GitHub Actions 全场景实战验证
- **交付内容**：
  1. 使用真实 GitHub 仓库与多系统矩阵 Workflow（覆盖 Rust 编译测试、跨平台打包、`actions/cache` 读写、并发多 Job 抢占）接入基于 OSKit 的 RunnerKit 节点。
  2. 输出完整端到端实战基准报告（冷/热启动耗时、编译总耗时对比 GitHub Hosted Runner、L1/L2 缓存命中提速比、多并发内存共享收益）。
- **验收门禁**：
  - 真实多系统 GitHub Actions 矩阵流水线连续稳定跑通，任务结束宿主机 `0` 脏残留、空闲期 `0` 虚拟机驻留开销。
