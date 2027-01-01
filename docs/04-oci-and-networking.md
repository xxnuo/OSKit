# OCI 虚拟机镜像规范、二开定制与高性能网络栈设计

## 1. OCI 虚拟机镜像分发规范

为了直接兼容现有的容器镜像生态（开发与跨设备联调阶段优先使用**本地/局域网临时 OCI Registry**，暂不推送公网 GHCR；生产可无缝对接任意 Harbor、Docker Registry v2、GHCR 等），OSKit 采用**完全兼容 OCI Image Specification v1** 的清单结构分发系统镜像与二开定制层，并内置 `oskit registry insecure add <host:port>`（参考 `kiri registry insecure`）开箱支持局域网无 TLS 临时镜像仓库。

### 1.1 Manifest 与 MediaType 定义

支持单架构 `application/vnd.oci.image.manifest.v1+json` 以及多架构索引 `application/vnd.oci.image.index.v1+json`（同一 tag 如 `ghcr.io/myorg/runner-ubuntu:24.04` 可同时包含 `amd64` 与 `arm64` 两个变体，`oskit pull` 自动匹配宿主机架构或响应 `--platform` 参数）：

```json
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.manifest.v1+json",
  "config": {
    "mediaType": "application/vnd.oskit.vm.config.v1+json",
    "digest": "sha256:...",
    "size": 1842
  },
  "layers": [
    {
      "mediaType": "application/vnd.oskit.vm.boot.v1.tar+zstd",
      "digest": "sha256:...",
      "size": 10485760,
      "annotations": { "io.oskit.role": "boot" }
    },
    {
      "mediaType": "application/vnd.oskit.vm.disk.chunk.v1.raw+zstd",
      "digest": "sha256:...",
      "size": 241591910,
      "annotations": {
        "io.oskit.role": "base-disk",
        "io.oskit.chunk.index": "0",
        "io.oskit.chunk.offset": "0",
        "io.oskit.chunk.virtual_size": "1073741824",
        "io.oskit.disk.virtual_size": "68719476736"
      }
    },
    {
      "mediaType": "application/vnd.oskit.vm.disk.delta.v1.qcow2+zstd",
      "digest": "sha256:...",
      "size": 158334912,
      "annotations": {
        "io.oskit.role": "delta-layer",
        "io.oskit.layer.seq": "1"
      }
    }
  ]
}
```

### 1.2 为什么基础盘采用分块稀疏 `raw+zstd` 而增量层采用 `qcow2+zstd`

1. **突破单层超大 Blob 限制与拉取满速并发**：
   - 一个完整的 Windows 或 Xcode 虚拟机磁盘往往有 `15 ~ 40 GiB`。若打成单个巨型 layer，不仅无法并行下载、断网重传代价极高，还会触发部分公有 Registry 的单 Blob 大小限制（如某些仓库限制单层 5~10 GiB）。
   - OSKit 将基础系统盘按逻辑区间（默认每 `1 GiB` 虚拟偏移切为一个稀疏 Chunk，全零区间直接跳过不生成层或仅记录稀疏孔洞元数据）使用多线程 `zstd` 压缩。
   - **边拉取边并行直写稀疏 `base.raw`**：`oskit pull` 可开启 8 并发连接同时拉取不同偏移的分块，流式解压后通过 `pwrite` 直接写入目标 `base.raw` 的对应 `offset`，**无需在宿主机磁盘上同时保存一份压缩包和一份解压盘**（借鉴 `kiri-image` 防双倍占盘思想）！
2. **二开增量层轻量秒推**：
   - 用户基于基础镜像安装 Rust / Node / Visual Studio Build Tools / Android SDK 时，仅将新增/修改的块导出为紧凑的 `qcow2+zstd` 增量层推送到 Registry，无需重新上传几十 GB 的操作系统底座；客户端拉取增量层后在本地自动合并（`commit`）进本地只读 `base.raw` 模板，确保运行时始终保持零多层链损耗的最高 I/O 速度！

### 1.3 `vm.config.v1+json` 核心字段

```json
{
  "os": "windows",
  "architecture": "amd64",
  "boot": {
    "mode": "uefi",
    "machine": "q35",
    "hyperv_enlightenments": true,
    "disk_bus": "virtio-blk"
  },
  "defaults": {
    "cpus": 4,
    "memory_mib": 6144,
    "disk_gb": 64
  },
  "runtime": {
    "env": [
      "CARGO_HOME=C:\\cache\\cargo",
      "RUSTUP_HOME=C:\\cache\\rustup"
    ],
    "workdir": "C:\\workspace",
    "entrypoint": ["pwsh.exe", "-NoLogo", "-Command"],
    "cmd": ["Write-Host 'OSKit Windows Ready'"],
    "auto_warmup_snapshot": true
  }
}
```

---

## 2. 二开定制体系（`OSKitfile` 与 `oskit commit`）

为了支撑定制特定用途系统及后续 `RunnerKit` 的专用编译机镜像，OSKit 提供与 Docker 完全同构的两种二开手段：

### 2.1 声明式构建：`oskit build -t <tag> -f OSKitfile .`

语法直观对齐 `Dockerfile`，专为完整操作系统扩展了 `RESOURCES` 与 `WARMUP` 指令：

```dockerfile
FROM oskit/linux-base:amd64

# 指定构建期与未来运行期的推荐默认硬件规格
RESOURCES cpus=4 memory=8G disk=80G

# 注入宿主机脚本或工具包（底层经 oskit-agent 高速流直接落盘）
COPY scripts/setup-ci.sh /tmp/setup-ci.sh

# 在真实原生加速临时 VM（自动开启 cache=unsafe 极速写）中执行安装命令
RUN chmod +x /tmp/setup-ci.sh && /tmp/setup-ci.sh && rm -f /tmp/setup-ci.sh

ENV CARGO_HOME=/cache/cargo \
    RUSTUP_HOME=/cache/rustup \
    PATH=/cache/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

WORKDIR /workspace
ENTRYPOINT ["/bin/bash", "-lc"]

# 标记客户端拉取后自动预热本地 FAST_BOOT SharedRam 快照
WARMUP SNAPSHOT
```

**构建执行流水线**：
1. 基于 `FROM` 基础镜像的 `base.raw` 创建一层临时 `qcow2` 构建增量层，以 `--ephemeral`（`cache.no-flush=on`）瞬间热拉起构建 VM；
2. 逐条执行 `COPY` / `RUN`（支持指令级哈希缓存：若前序指令与输入文件哈希未变，直接复用本地构建层缓存）；
3. 构建末尾由 `oskit-agent` 自动清理临时缓存、调用 `fstrim` / 零页打洞回收删除文件留下的空白扇区，安全刷盘关机；
4. 将生成的增量层用 `zstd` 压缩封装进 OCI 层并写入本地 `images.db`，随时可 `oskit push` 到团队镜像仓库。

### 2.2 交互式定制：`oskit commit`

对于某些必须在图形界面或复杂交互安装器下配置的软件（例如特定版本的 Xcode 组件、Windows 专有驱动或闭源编译 SDK）：
1. 启动交互式定制实例（可选开启本地 VNC 端口排障查看画面）：`oskit run -it --name win-sdk --vnc 127.0.0.1:5900 oskit/windows-base:amd64 pwsh`
2. 安装调试完毕后执行：`oskit commit win-sdk 127.0.0.1:5000/ci/runner-win-msvc:2026`
3. OSKit 自动调用 `oskit-agent` 执行 `fstrim`/文件静默刷盘，提取增量块生成全新 OCI 镜像。

### 2.3 三大操作系统基准镜像制备与合规策略

| 操作系统 | 支持架构 | 基准镜像制备机制与合规策略 |
|---|---|---|
| **Linux** | `amd64`, `arm64` | 官方提供自动化脚本从 Ubuntu 24.04 / Debian 13 / Alpine 云镜像注入定制 6.18 极速内核与 `oskit-agent`，可直接公开发布至公开 OCI Registry |
| **Windows** | `amd64`, `arm64` | 提供 `oskit image bootstrap windows` 一键构建器：自动拉取微软官方评估版/正式版 ISO（支持传入企业自有授权 ISO），自动合成无人值守 `autounattend.xml`、注入签名 `virtio-win` 全套驱动与 `oskit-agent` 服务、关闭 Defender/SysMain/动画与 TPM 阻断，生成的镜像推送到团队**私有** OCI Registry 内部复用 |
| **macOS** | `amd64`, `arm64` | **严守零 Apple 版权文件公开发布红线**（延续 `anymacfs` 合规准则）：OSKit 公开仓库仅分发开源构建配方、`OpenCore` / `Ambrosia` 引导配置与 `oskit-agent`；用户或内网构建机执行 `oskit image bootstrap macos --arch arm64 --ipsw <UniversalMac_Restore.ipsw>`（或 `--arch amd64 --version sequoia`）直接从 Apple 官方 `.ipsw` / CDN 获取并校验完整性。其中 `macos/amd64` 构建 Q35+AppleSMC 镜像；**`macos/arm64` 已支持全部 6 类宿主机免真 Mac 离线制盘与通用 `vmapple + Ambrosia` 引导**（`darwin/arm64` 宿主机同时保留原生 Apple VZ 双擎），产物仅存入本机或团队**内网私有** OCI Registry |

---

## 3. 免特权高性能网络栈设计（`oskit-net`）

参考 Docker 的网络易用性与 `kiri-vmm/src/usernet.rs`、`anymacfs/src/net/usernet.rs` 的工程成果，`oskit-net` 实现**零管理员配置、跨三大宿主机一致的高吞吐虚拟网络**：

### 3.1 默认用户态巨帧网络（零 root / 零内核虚拟网卡依赖）

- **告别慢速默认 SLIRP**：传统 QEMU `-netdev user`（`libslirp`）默认 `MTU 1500`、小 TCP 缓冲区且单线程处理，大文件拉取和包下载吞吐受限。
- **纯 Rust 用户态协议栈（`oskit-net`）**：
  - 通过本地高速 `socketpair` / `-netdev stream` 对接 QEMU `virtio-net-pci`（开启多队列与大描述符环 `rx_queue_size=1024,tx_queue_size=1024`）。
  - 默认协商 **`MTU 9000` Jumbo Frame** + **`4 MiB` TCP 窗口缩放（RFC 7323）**，将大流量下载（如拉取 Git 仓库、Rust crates、Docker 层、本地缓存产物）的分包与系统调用次数降低 6 倍！
  - 内置极速 DHCP（`< 1 ms` 完成地址分配，默认网段 `10.88.0.0/16`，无需漫长 DAD/ARP 超时等待）。

### 3.2 Docker 同款网络特性

1. **端口映射（`-p <host_port>:<guest_port>[/tcp|/udp]`）**：
   - 宿主机监听指定端口，入站流量零阻塞转发至目标虚拟机内部端口。
2. **自定义虚拟子网与多虚拟机域名互通（`oskit network create <net>`）**：
   - 同一自定义网络下的多台虚拟机（例如一台 Windows 测试机 + 一台 Linux 数据库 VM）拥有二层/三层虚拟交换能力。
   - **嵌入式 Split-Horizon DNS（网关 `:53`）**：
     - 自动按虚拟机 `--name` 和 `--network-alias` 解析内网 IP；
     - 自动解析 **`host.oskit.internal`**（兼容别名 **`host.docker.internal`**）指向宿主机回环服务（这对 `RunnerKit` 让虚拟机内部以数 GB/s 局域网速度访问宿主机上的本地 `actions/cache` 缓存服务至关重要！）；
     - 外网域名请求并发转发至宿主机系统解析器（兼容企业内网 VPN DNS 与代理环境，借鉴 `kiri/src/daemon/dns.rs`）。
3. **Linux 宿主机可选内核态旁路加速**：
   - 当检测到 Linux 宿主机具备 `CAP_NET_ADMIN` / `/dev/net/tun` 与 `/dev/vhost-net` 权限且用户显式配置 `--network-driver tap-vhost` 时，自动升级为 `TAP + vhost-net` 内核直通数据面，获得接近物理网卡线速的吞吐。
