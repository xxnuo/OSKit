# OSKit 总体架构、Crate 划分与 Docker 兼容接口设计

OSKit 在使用体验和系统架构上完整借鉴 Docker 与 `kiri`（纯 Rust 容器运行时），将**一台完整的 Linux / Windows / macOS 虚拟机**抽象为像 Docker 容器一样轻量、可编排、秒启秒毁的一等公民。

---

## 1. 总体架构拓扑

```mermaid
flowchart LR
    subgraph Clients["客户端与上层调用方 (Kiri 同级 Docker 协议兼容)"]
        DockerCLI["原版 docker CLI / docker compose (--context oskit)"]
        CLI["oskit CLI (无缝透传 Docker 命令 + VM 专属增强命令)"]
        RK["RunnerKit v2 (oskit-client / Docker Socket)"]
    end

    subgraph HostDaemon["宿主机守护进程 (oskitd)"]
        API["Docker Engine HTTP API (v1.24~1.48) & Hijack 流升级层"]
        Engine["Engine 状态机 (redb: state.db / images.db)"]
        Img["oskit-image (OCI 分块拉取/推送/OSKitfile 构建)"]
        Store["oskit-store (Reflink Raw / 256K QCOW2 / Block Volume)"]
        Net["oskit-net (MTU 9000 用户态网络 / DNS / 端口转发)"]
        VMM["oskit-vmm (定制 QEMU QMP 编排 + darwin-arm64 VZ)"]
    end

    subgraph GuestVM["客体虚拟机 (Linux / Windows / macOS × amd64 / arm64)"]
        Agent["oskit-agent (零依赖静态代理 < 1.5 MiB)"]
        Proc["用户任务进程 / PTY / ConPTY / Actions Runner"]
    end

    DockerCLI --> API
    CLI --> API
    RK --> API
    API --> Engine
    Engine --> Img
    Engine --> Store
    Engine --> Net
    Engine --> VMM
    VMM -->|"Linux: vhost-vsock / 跨平台: virtio-serial"| Agent
    Net <-->|"virtio-net 多队列 / stream"| GuestVM
    Store <-->|"virtio-blk 多队列 + IOThread / oskit-fs"| GuestVM
    Agent --> Proc
```

---

## 2. Rust Workspace 目录与 Crate 划分

参考 `kiri` 与 `anymacfs` 的高内聚分层实践，`OSKit` 采用单一 Cargo Workspace（Rust 2024 Edition）：

```text
OSKit/
├── Cargo.toml                     # Workspace 根配置 ([profile.release] fat LTO, [profile.fast] 增量极速构建)
├── QEMU/                          # 定制跟踪的 QEMU 11.2.0 源码树
├── qemu-custom/                   # Kconfig 白名单、跨平台补丁集与构建脚本
├── docs/                          # 架构决策与工程文档
├── templates/                     # 官方三大系统六架构 OSKitfile 与无人值守基础构建模板
├── xtask/                         # 跨平台一键构建任务 (QEMU 编译、6 平台 agent 交叉编译、签名打包)
└── crates/
    ├── oskit/                     # 主二进制：统一包含 `oskit` CLI 与 `oskit daemon` 守护进程
    ├── oskit-client/              # 轻量级纯 Rust SDK（供 CLI 与 RunnerKit 零开销调用守护进程 API）
    ├── oskit-vmm/                 # 虚拟化后端抽象：定制 QEMU 生命周期、QMP 异步客户端、SharedRam 快照、AppleVzMacDriver
    ├── oskit-store/               # 三层存储引擎：Reflink 探测与克隆、QCOW2 overlay、Named Block Volume、oskit-fs 宿主挂载服务端
    ├── oskit-net/                 # 免特权用户态网络栈（MTU 9000、端口转发、子网网桥、Split-Horizon DNS、Linux vhost-net 升级）
    ├── oskit-image/               # OCI Registry 客户端、分块流式 zstd 编解码、镜像缓存与 OSKitfile 构建引擎
    ├── oskit-proto/               # `no_std` 零分配主机-客体二进制多路复用帧协议（控制流 + 文件系统微批 RPC）
    └── oskit-agent/               # 运行于 Guest 内部的零依赖静态守护代理（支持 Linux/Windows/macOS × amd64/arm64）
```

### 关键工程规范继承

1. **嵌入式崩溃安全状态库（借鉴 `kiri` `statedb.rs` / `imagedb.rs`）**：
   - 使用纯 Rust CoW 键值数据库 **`redb`**（`state.db` 存放 VM 实例、网络、数据卷状态；`images.db` 存放 OCI 镜像层索引与快照指纹）。
   - 采用异步接力刷盘策略避免生命周期热路径被同步 `fsync` 拖慢，同时保证 `SIGKILL` 崩溃后重启不丢元数据、不产生双 VM 并发打开同一块可写盘的数据损坏（重启前严格校验旧 QEMU PID/锁文件已退出）。
2. **双构建 Profile（借鉴 `kiri/Cargo.toml`）**：
   - `[profile.fast]`：日常开发与增量验证使用，开启 `opt-level = 3` + 16 并行 `codegen-units` + `incremental = true`，秒级编译且运行性能接近发布版。
   - `[profile.release]`：正式交付使用，`lto = "fat"` + `codegen-units = 1` + `panic = "abort"` + `strip = "debuginfo"`（保留函数符号名便于崩溃栈诊断）。
3. **单一自包含分发体验（借鉴 `anymacfs`）**：
   - 支持将当前宿主平台对应的裁剪版 `oskit-qemu-x86_64`、`oskit-qemu-aarch64`、最小 UEFI 固件以及 6 平台 `oskit-agent` 静态二进制打包为压缩运行时包（或按需释放到 `~/.oskit/runtime/<version>/`），宿主机无需预装系统版 QEMU。

---

## 3. Kiri 同等级的 Docker Engine API (v1.48) 协议级兼容体系

按明确决策，OSKit 的 Docker 兼容层**直接对齐 `kiri` 的完整兼容等级**：不仅 `oskit` CLI 命令与 Docker 一致，守护进程 `oskitd` 更直接在底层实现 **Docker Engine HTTP API（v1.24 ~ v1.48）** 并自动注册 `oskit` Docker Context（`docker context create oskit`）。

这意味着：**原版 `docker` CLI、`docker compose` 以及任何标准 Docker SDK 均无需修改即可直连 `oskitd`，像编排容器一样编排 Linux / Windows / macOS 虚拟机**（例如通过一份 `compose.yaml` 用 `docker --context oskit compose up -d` 同时拉起一台 Windows 构建机 + 一台 Linux 服务机并自动内网互通）。

### 3.1 CLI 路由与 Docker Context 协同（借鉴 `kiri/src/docker.rs` + `daemon/`）

- **标准 Docker 生态直连**：
  - `oskit setup` 自动创建名为 `oskit` 的非侵入式 Docker Context（指向 `~/.oskit/run/docker.sock` 或 Windows `npipe:////./pipe/oskit`，绝不强改宿主机已有 Docker Engine 的 `/var/run/docker.sock`）。
  - 用户可直接运行 `docker --context oskit run --rm -it ...` 或切换上下文后直接用 `docker`、`docker compose`。
- **`oskit` CLI 双模调度**：
  - 当执行 40+ 个标准 Docker 子命令（`oskit run`、`oskit ps`、`oskit exec`、`oskit logs`、`oskit attach`、`oskit stop`、`oskit rm`、`oskit cp`、`oskit pull`、`oskit push`、`oskit images`、`oskit commit`、`oskit compose`、`oskit volume`、`oskit network` 等）时：支持与 `kiri` 一致地绑定 `DOCKER_HOST` 驱动标准客户端或内置轻量协议层，100% 保留 TTY、信号透传与退出码语义；`oskit build` 直接路由至内置 VM 镜像构建器（处理 `OSKitfile` / `Dockerfile`）。
  - 同时提供虚拟机专属增强子命令：
    - `oskit engine start | stop | restart | status [--json]`
    - `oskit warmup <image>` / `oskit snapshot ls | rm | prune`（管理本地 `SharedRam` CoW 快照）
    - `oskit image bootstrap linux | windows | macos`（从官方源合成基准 VM 镜像）
    - `oskit registry insecure | mirror ...`（配置本地/局域网临时 OCI Registry 与镜像源）
    - `oskit storage status | reclaim`（在线空间回收与稀疏打洞）
    - `oskit doctor [--json]`（硬件虚拟化 KVM/WHPX/HVF 权限与依赖一键诊断）

### 3.2 Docker Engine API v1.48 端点与虚拟机语义映射

参考 `kiri/crates/kiri/src/daemon/{http.rs, api.rs, ops.rs}`，内置零重型框架开销的高性能 HTTP/1.1 服务端（支持 `Content-Length`、`Transfer-Encoding: chunked`、`100-continue`、大文件 tar 流以及 `Connection: Upgrade` TCP/tty 双向流劫持）：

| Docker Engine API 路由域 | 核心端点 | OSKit 虚拟机底层映射语义 |
|---|---|---|
| **Containers (VMs)** | `POST /containers/create`, `/start`, `/stop`, `/kill`, `/restart`, `/pause`, `/unpause`, `/wait`, `DELETE /containers/{id}`, `GET /containers/json`, `/containers/{id}/json` | 每个 Container ID 对应一台 OSKit VM 实例；`pause/unpause` 映射为 QMP `stop`/`cont`；`HostConfig.NanoCpus` -> `-smp`；`HostConfig.Memory` -> Guest RAM；`--storage-opt size=80G` -> 根盘在线扩容；`--rm` / `AutoRemove` -> 启用 `--ephemeral` (`cache.no-flush=on`) 并在退出时销毁实例盘 |
| **Exec & Streams** | `POST /containers/{id}/exec`, `/exec/{id}/start`, `/exec/{id}/resize`, `/exec/{id}/json`, `/containers/{id}/attach`, `/containers/{id}/logs` | HTTP Hijack 升级为裸双向流（支持 Docker 8 字节 multiplexed stream 头与 raw TTY 模式），直接桥接至 `oskit-proto` 的 `OP_EXEC_START` / `OP_STDIN` / `OP_STDOUT` / `OP_RESIZE_PTY` |
| **Archive (`docker cp`)** | `GET / PUT /containers/{id}/archive` | 宿主机与 Guest `oskit-agent` 之间直接流式解包/打包 tar 流，落盘至目标路径 |
| **Images & Build** | `POST /images/create` (pull), `/images/{name}/push`, `/images/{name}/tag`, `/commit`, `/build`, `/images/load`, `GET /images/get`, `/images/json` | 对接 `oskit-image` OCI 分块推拉引擎与 `OSKitfile` 构建器；支持 `?platform=windows/amd64`、`linux/arm64`、`darwin/amd64`、`darwin/arm64` 跨系统多架构选择 |
| **Volumes** | `POST /volumes/create`, `GET /volumes`, `/volumes/{name}`, `DELETE /volumes/{name}`, `/volumes/prune` | 默认创建原生高性能块设备卷（Named Block Volume，`DriverOpts` 支持 `size=100G`、`mode=cow`、`fs=ext4\|ntfs\|apfs`）；`HostConfig.Binds` 宿主机路径自动路由至 `vhost-user-fs` / `oskit-fs` |
| **Networks** | `POST /networks/create`, `GET /networks`, `/networks/{id}/connect`, `/disconnect`, `DELETE /networks/{id}` | 对接 `oskit-net` 用户态虚拟交换机、IPAM 地址池、嵌入式 DNS 服务发现与 `PortBindings` (`-p`) |
| **System & Events** | `GET /_ping`, `/version`, `/info`, `/events`, `/system/df` | 报告 Engine API `1.48`、宿主机硬件加速能力与存储占用；`/events` 实时推送 VM `create/start/die/destroy` 事件流供 `docker compose` 与 `RunnerKit` 订阅 |

### 3.3 智能高性能默认参数（一键开箱即用）

用户执行一行最简命令 `oskit run -it local-reg:5000/oskit/windows:11`（或 `docker --context oskit run -it ...`）时，OSKit 自动完成全部调优，无需传任何底层虚拟化开关：

- **架构与加速器自动决策**：检测镜像 `os/architecture` 与宿主机平台，同构自动启用 `KVM` / `WHPX` / `HVF`（`darwin-arm64` 跑 `darwin/arm64` 自动路由至 `AppleVzMacDriver`），异构自动启用 `MTTCG (tb-size=1024)`。
- **动态资源配比**：未显式传 `--cpus` / `--memory` 时，按客体系统类型分配黄金默认值（Linux 默认 `min(4, host_cpus/2)` 核 + `4 GiB` 内存；Windows / macOS 默认 `min(4, host_cpus/2)` 核 + `6 GiB` 内存）。
- **热快照自动命中**：若该镜像与资源规格已存在本地 `FAST_BOOT` 快照，自动走 `SharedRam` CoW 亚秒/秒级热恢复；若不存在，冷启动并在首次就绪时支持自动生成快照缓存。

---

## 4. 免 SSH 客体控制面：`oskit-proto` 与 `oskit-agent`

传统虚拟机管理工具（如 Vagrant、Tart）依赖“等待虚拟机网卡获取 DHCP IP -> 轮询 22 端口 -> SSH 密码/密钥登录”来执行命令，不仅耗时数秒到十余秒，还会因为 Guest 内防火墙、VPN、网络配置变化或 Windows OpenSSH 服务启动慢而频繁超时失败。

OSKit 彻底摒弃 SSH 控制面，采用与 `kiri-init` / `anymacfs-agent` 一脉相承的**内置零依赖原生代理架构**：

### 4.1 跨平台物理传输通道选择

1. **Linux 宿主机**：优先使用内核级 **`vhost-vsock-pci`（`AF_VSOCK`）**（`anymacfs` 实测吞吐达 `3.8~7.3 GiB/s`，4K RTT 仅 `22~31 us`，零 TCP/IP 协议栈开销）。
2. **Windows / macOS 宿主机（QEMU 后端）**：使用 **`virtio-serial-pci`（`virtserialport`，宿主机侧映射为本地 Unix Socket 或 Named Pipe）** 作为零网络依赖控制通道；大吞吐文件传输（如 `oskit-fs` 挂载）可并行复用 `MTU 9000` 高速数据通道。
3. **`darwin-arm64`（`AppleVzMacDriver`）**：使用原生 **`VZVirtioSocketDevice`（macOS Virtualization.framework vsock）**。

### 4.2 `oskit-proto` 二进制多路复用帧格式

融合 `kiri-proto` 的零分配头部与 `anymacfs-proto` 的多路复用 `req_id` 设计：

```text
+----------------+----------------+----------------+------------------------+------------------------+
| magic (2B)     | op_code (2B)   | flags (4B)     | stream_id / req_id(8B) | payload_len (4B LE)    |
+----------------+----------------+----------------+------------------------+------------------------+
|                                      payload (0 .. 4 MiB)                                          |
+----------------------------------------------------------------------------------------------------+
```

- **单连接多路复用 + 4 MiB 信用窗口背压**：同一条通道可同时承载多个并发 `oskit exec` 终端会话、主进程日志输出、心跳监控与 `oskit cp` 文件流，利用 `InputConsumed` 滑动窗口机制防止快发送端打爆慢消费端内存。
- **核心指令集**：
  - `OP_HELLO` / `OP_PING`：协议版本协商、客体 OS/内核信息上报与存活探测。
  - `OP_INIT_INSTANCE`：**快照热克隆后的首帧初始化（耗时 `< 10 ms`）**——重新注入宿主机真随机熵源（防止从同一快照克隆的多个 VM 产生相同 TLS/密钥随机数）、更新 Hostname、配置网卡 IP/网关/DNS、挂载本次通过 `blockdev-reopen` 动态接入的数据卷与缓存卷。
  - `OP_EXEC_START` / `OP_STDIN` / `OP_STDOUT` / `OP_STDERR` / `OP_RESIZE_PTY` / `OP_SIGNAL` / `OP_EXIT`：完整终端与进程生命周期控制。
  - `OP_SHUTDOWN` / `OP_SYNC_FS`：安全刷盘（`sync` / `FlushFileBuffers`）与优雅停机或快照冻结前静默化（Quiesce）。
  - `OP_FS_*`（`0x20..0x4F`）：宿主机 Bind Mount 目录共享微批操作集。

### 4.3 `oskit-agent` 六平台适配实现

通过 `cargo-zigbuild` 与 Windows交叉工具链统一构建 6 个单文件零动态依赖二进制（体积均控制在 `< 1.5 MiB`）：

- `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`：以 systemd 高优先级服务或极简模式 PID 1 运行，基于 `openpty` + `pidfd` 管理子进程。
- `x86_64-pc-windows-msvc`（或 `-gnu`）/ `aarch64-pc-windows-msvc`：注册为开机最早启动的 Windows Native Service（`OSKitAgent`），打开 `\\.\Global\org.oskit.agent.0` VirtIO-Serial 设备，基于 **Windows ConPTY (`CreatePseudoConsole`)** + Job Object（确保任务取消时干净杀死整棵子进程树，绝不残留僵尸 `msbuild.exe`/`rustc.exe`）执行命令。
- `x86_64-apple-darwin` / `aarch64-apple-darwin`：作为 `LaunchDaemon`（`/Library/LaunchDaemons/io.oskit.agent.plist`）运行，基于 POSIX `openpty` 与进程组信号管理子进程。
