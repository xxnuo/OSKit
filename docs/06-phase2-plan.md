# 第二阶段（二期）架构规划与实施方案

在一期完成 `OSKit`（裁剪版 `QEMU 11.2.0`、三层存储、`SharedRam` CoW 秒级快照、Docker Engine API v1.48、本地 OCI 分块镜像）与 `RunnerKit v2`（单机多池预算调度、`redb` 状态机、L1/L2 双层缓存）底座并全部通过本机 Linux KVM 真机验收后，第二阶段聚焦**极致冷热启动压榨、跨架构异构运行闭环、宿主机目录直挂 Guest 文件系统闭环、多机闲置算力集群聚合与实时可视化 Web 监控面板**五大目标。

---

## 1. 二期五大核心建设目标

```mermaid
flowchart TB
    subgraph Fleet["RunnerKit v2 多机集群与可视化控制中心"]
        UI["实时 Web 监控面板 (内嵌单二进制 UI / SSE 实时流)"]
        Hub["Fleet Hub (多节点心跳聚合 / Webhook 统一分发 / 缓存治理)"]
        W1["Worker Node A (Linux amd64 KVM + ARM64 MTTCG)"]
        W2["Worker Node B (Windows amd64/arm64 WHPX)"]
        W3["Worker Node C (macOS arm64 VZ/HVF)"]
    end

    subgraph OSKitP2["OSKit 二期内核、存储与多架构升级"]
        K618["定制 10 MiB Linux 6.18 LTS 双架构内核 (LZ4 + VirtIO hrtimer 极速复位)"]
        MultiArch["多架构 OCI Image Index (linux/amd64 + linux/arm64 跨架构闭环)"]
        FuseL3["L3 Guest 内核 /dev/fuse 直挂桥接器 (-v /host:/guest 零外部依赖)"]
        CrossDist["多平台交叉编译交付包 (Linux amd64/arm64 + Windows amd64)"]
    end

    UI <-->|"HTTP REST + SSE 实时日志/指标"| Hub
    Hub <-->|"Bearer 鉴权心跳 & 状态同步"| W1
    Hub <-->|"Bearer 鉴权心跳 & 状态同步"| W2
    Hub <-->|"Bearer 鉴权心跳 & 状态同步"| W3
    W1 --> K618
    W1 --> MultiArch
    W1 --> FuseL3
    CrossDist --> W1 & W2 & W3
```

### 1.1 定制 10 MiB 级 Linux `6.18 LTS` 双架构极速内核（`OSKit/kernel-custom/`）

一期使用宿主机通用发行版内核（16.7 MiB + `.ko` 模块加载），Direct-Kernel 冷启动端到端耗时约 `926 ms`（其中内核自身解压与 18 个预置 VirtIO PCI 设备的 `msleep(1)` 逐 tick 复位占去约 `550 ms`）。二期建立 `OSKit/kernel-custom/`：

- **最小白名单 `allnoconfig` 内建驱动**：将 `VIRTIO_PCI`、`VIRTIO_BLK`、`VIRTIO_NET`、`VIRTIO_CONSOLE`、`VIRTIO_VSOCKETS`、`EXT4_FS`、`FUSE_FS`、`OVERLAY_FS`、`CGROUPS`、`NAMESPACES`、`BINFMT_ELF`、`TMPFS` 全部编译为内建 `=y`，彻底移除模块加载阶段与冗余总线探测。
- **VirtIO PCI `hrtimer` 微秒级复位补丁**：将 `drivers/virtio/virtio_pci_modern*.c` 设备复位轮询中的 `msleep(1)`（在 `HZ=250` 下每次膨胀为 `4~8 ms`）替换为 `usleep_range(10, 50)`，一次性削减 16 槽位预置虚拟机冷启动耗时 `200~350 ms`。
- **`LZ4` 极速自解压（`x86_64` `bzImage`）与 `arm64` `Image` 双架构同源产出**：统一产出 `< 12 MiB` 的 `oskit-vmlinuz-x86_64` 与 `oskit-vmlinuz-aarch64`。

### 1.2 跨处理器架构虚拟化（`linux/arm64` on `amd64`）与多架构 OCI 镜像索引闭环

- 扩展 `cargo xtask build-linux-base --arch amd64|arm64` 免 root 一键生成 `linux/amd64` 与 `linux/arm64` 双架构基准镜像。
- 验证 `oskit-qemu-aarch64`（`17.92 MiB` 静态 `musl`，开启 `-accel tcg,thread=multi,tb-size=1024 -cpu max,sve=off,sme=off,pauth=off`）在 `x86_64` 宿主机上运行 `linux/arm64` 客体机（含冷启动、`SharedRam` CoW 快照热启动、`oskit run --platform linux/arm64`）。
- 在 `oskit` CLI 与 `oskitd` 新增 `oskit manifest create / push / inspect`（或 `oskit image push-multiarch`），通过标准 `application/vnd.oci.image.index.v1+json` 在同一 tag 下发布双架构 VM 镜像并按 `--platform` 自动匹配拉取。

### 1.3 L3 宿主机目录直挂（`-v /host/dir:/guest/dir`）Guest 侧 `/dev/fuse` 零依赖闭环

- 一期已完成宿主机侧 16 分片防穿越沙箱 `HostFsServer` 及 `AgentClient` `0x20..=0x4F` `OP_FS_*` 异步桥接。
- 二期在 `oskit-agent` 内置**零外部 C 库依赖的纯 Rust Linux `/dev/fuse` 内核协议服务端**（直接读写 `/dev/fuse` 字符设备并调用 `mount("oskitfs", target, "fuse", ...)`）：
  - `OP_INIT_INSTANCE` 新增 `bind_mounts: Vec<GuestBindMountSpec>`，VM 冷启动或 `SharedRam` 快照热恢复后 `< 5 ms` 自动完成挂载；
  - 将 Guest 内核 FUSE `LOOKUP`、`GETATTR`、`SETATTR`、`READDIR`（对接 256 KiB `OP_OPENDIR` 首包捎带缓存）、`OPEN`、`READ`、`WRITE`、`CREATE`、`MKDIR`、`UNLINK`、`RMDIR`、`RENAME`、`SYMLINK`、`READLINK`、`FSYNC`、`STATFS` 实时映射至宿主机 `HostFsServer`，使 `oskit run -v /host/src:/workspace` 与 `docker --context oskit run -v /host/src:/workspace` 开箱即用。

### 1.4 跨平台全量构建交付包（`xtask dist-cross`）

- 保证 `OSKit` 与 `RunnerKit` 在 `x86_64-unknown-linux-musl` / `x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-musl` 及 `x86_64-pc-windows-gnu` 目标下零编译错误，产出跨平台可执行分发包（`dist/`），方便手头 Windows / ARM64 / Linux 闲置设备直接拉起节点。

### 1.5 `RunnerKit v2` 多机异构集群（Fleet Hub + Worker）与实时 Web 监控面板

- **设计风格一致性**：严格对齐已有 `kiri` 暗色工业级视觉体系（`--bg:#0F1419`、`--rail:#131920`、`--surface:#171E26`、`--ember:#E0B420`、`--moss:#5CC99A`、`--bad:#F28B82`、`Cascadia Mono` 等宽指标字体，纯中文无表情符号界面），零外部 Node 运行时，单 HTML/CSS/JS 内嵌进 `runnerkit` 二进制。
- **多机集群聚合（Fleet Hub & Worker）**：
  - 支持单机独立模式（`standalone`）、集群中心模式（`hub`，可同时兼任本机 `worker`）与边缘计算节点模式（`worker`）；
  - 各闲置设备 `worker` 定时及状态变更时向 `hub` 发送带 Bearer Token 鉴权的心跳快照（`POST /api/v1/fleet/heartbeat`），上报节点 OS/架构、CPU/RAM 实时水位、各构建池活跃槽位、近期 Job 明细及 L1/L2 缓存统计；
  - `hub` 支持统一接收 GitHub Webhook (`workflow_job.queued`) 并广播唤醒拥有匹配标签的在线 `worker` 节点，同时支持从面板跨节点代理拉取任意任务的实时构建日志。
- **实时 Web 监控面板（`http://<listen_addr>/`）**：
  - 基于 REST (`/api/v1/overview`, `/api/v1/nodes`, `/api/v1/jobs`, `/api/v1/cache`) + **SSE 实时事件流** (`/api/v1/events/stream`, `/api/v1/jobs/{job_id}/logs/stream`)；
  - 实时呈现集群总算力水位、多机节点健康卡片、跨系统构建池并发槽位与 `vm_boot_ms` 热启动延迟、任务历史与实时滚动终端输出抽屉、L1/L2 缓存命中率及在线缓存清理。

---

## 2. 二期 SLA 与验收门禁

| 验收维度 | 二期门禁目标 | 验证手段 |
|---|---|---|
| **定制 6.18 内核 Direct-Kernel 冷启动** | `oskit-agent` 握手 `< 450 ms`，端到端 `oskit run --rm` `< 650 ms` | 本机 KVM 实测 |
| **定制 6.18 内核 `SharedRam` CoW 热启动** | 端到端 `oskit run --rm` P50 **`< 280 ms`** | 连续 5 轮热启动压测 |
| **跨架构 `linux/arm64` 虚拟机运行** | `x86_64` 宿主通过 `oskit-qemu-aarch64` MTTCG 成功引导 `linux/arm64` 并通过多架构 OCI Index 自动拉取运行 | 本地临时 OCI Registry + 真机模拟实测 |
| **L3 `-v /host/dir:/guest/dir` 目录直挂** | 宿主机与 Guest 双向文件创建、读写、目录遍历、重命名、删除 100% 实时可见且防路径逃逸 | `oskit` & `docker --context oskit` 端到端测试 |
| **RunnerKit v2 多机集群与 Web 面板** | 双节点（Hub + Worker）心跳聚合、SSE 实时指标与实时 VM 构建日志流、面板缓存清理与鉴权测试全绿 | 自动化多节点联调 + 真实 HTTP/SSE 面板校验 |
