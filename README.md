# OSKit

基于 Rust 与裁剪版 QEMU 11.2.0 构建的跨平台虚拟化引擎。以与 Docker 完全一致的命令语义和 Engine API（v1.24 至 v1.48）统一运行 Linux、Windows 与 macOS（AMD64 / ARM64）虚拟机，提供接近容器级的启动速度与原生级磁盘/计算性能。

![OSKit 预览](./docs/images/preview.png)

## 核心特性

- **6 x 6 跨平台覆盖**：支持 Linux、Windows、macOS 宿主机与客体机（AMD64 / ARM64）任意组合，含六宿主通用 `macos/arm64`（`vmapple` + `Ambrosia`）。
- **三档自动分流**：按 `--tier <auto|1|2|3>` 自动调度至原生硬件虚拟化（Tier 1：KVM / WHPX / HVF / Apple VZ）、同构 4KB Linux 6.18 微虚机 + `binfmt_misc` 静态用户态转译（Tier 2）或全系统虚拟化（Tier 3：Rootstock / MTTCG）。
- **亚秒级 `SharedRam` 热快照**：基于只读稀疏 `ram.bin` 写时复制映射与 QMP 热插拔槽位，多并发共享宿主机物理页缓存，并内置空闲内存 `MADV_COLD` 巡检回收。
- **三层高性能存储**：L1 系统盘支持 0ms Reflink 克隆与 `--storage-opt size=...` 在线扩容；L2 命名块卷支持 `:rw`、`:ro`、`:cow`（`exit 0` 原子晋升新代数）与 `:cow-ro`；L3 目录共享支持全平台 `oskit-fs` 与 `virtiofs`。
- **原版 Docker 无缝兼容**：`oskit setup` 注册独立 `oskit` Docker Context，不触碰默认 `/var/run/docker.sock`，可直接配合 `docker` CLI、`docker compose` 与标准 SDK 使用。
- **OCI 增量二开与分发**：支持 `OSKitfile` 逐步骤缓存构建、`qcow2+zstd` 紧凑增量层、`save`/`load` 双兼容归档、`registry mirror` 加速回退与多架构 `manifest` 发布。

## 安装与环境自检

```bash
# 一键安装（Linux / macOS；Windows 使用 irm .../install.ps1 | iex）
./install.sh

# 或从源码编译单二进制（内置 oskit CLI 与 oskitd 守护进程）
cargo build --release -p oskit

# 检测宿主机硬件虚拟化、QEMU 运行时、Reflink 与网络能力
./target/release/oskit doctor

# 注册名为 oskit 的 Docker Context（与原版 Docker 共存）
./target/release/oskit setup
docker --context oskit info
```

## 快速开始

### 1. 准备基础镜像

```bash
# Linux（Direct-Kernel 秒级构建并预热快照）
oskit image bootstrap linux --arch amd64 --tag oskit/linux-base:amd64 --warmup

# Windows（基于官方 ISO + VirtIO 无人值守自动制盘）
oskit image bootstrap windows --arch amd64 --iso /path/to/Win11_x64.iso --download-virtio --tag oskit/windows-base:amd64

# macOS arm64（免真 Mac，离线提取 Apple 官方 IPSW）
oskit image bootstrap macos --arch arm64 --ipsw /path/to/UniversalMac_Restore.ipsw --tag oskit/macos-base:arm64
```

### 2. 运行虚拟机与热快照

```bash
# 预热 SharedRam 写时复制快照
oskit warmup oskit/linux-base:amd64 --cpus 4 --memory-mib 4096

# 启动实例：在线扩容根盘、挂载 CoW 工具链缓存卷并映射端口
oskit run --rm \
  --cpus 4 --memory 4G \
  --storage-opt size=16G \
  -v build-cache:/cache:cow \
  -p 8080:8080 \
  oskit/linux-base:amd64 sh -c "uname -smr && df -h /"

# 跨架构运行 linux/arm64（显式启用 Tier 2 微虚机加速）
oskit run --rm --platform linux/arm64 --tier 2 oskit/linux-base:arm64 uname -m

# 使用原版 docker CLI 直接操控
docker --context oskit run --rm oskit/linux-base:amd64 uname -a
```

### 3. 增量二开与离线分发

```dockerfile
# OSKitfile
FROM oskit/linux-base:amd64
RESOURCES cpus=4 memory=4G
COPY ./scripts /opt/scripts
RUN /opt/scripts/install-toolchain.sh
CMD ["/bin/sh"]
```

```bash
# 逐步骤缓存构建并导出 qcow2+zstd 增量层（加 --squash 拍平全盘）
oskit build -t registry.example.internal:5000/ci/runner:v1 -f OSKitfile .

# 离线归档导入导出（兼容原版 docker save / load）
oskit save -o runner-v1.tar registry.example.internal:5000/ci/runner:v1
oskit load -i runner-v1.tar

# 配置拉取 Mirror（故障自动回退源站）与多架构 Manifest List
oskit registry mirror add docker.io http://127.0.0.1:5000
oskit manifest create registry.example.internal:5000/ci/base:latest \
  registry.example.internal:5000/ci/base:linux-amd64 \
  registry.example.internal:5000/ci/base:linux-arm64
```

## 常用命令速查

| 场景 | 命令示例 |
|---|---|
| 生命周期 | `oskit run` / `create` / `ps` / `exec` / `logs` / `stats` / `rename` / `stop` / `rm` |
| 实例分叉 | `oskit fork <source> [--count N] [--live] [--start]`（支持冷克隆与运行态热分叉） |
| 热快照与待命池 | `oskit warmup <image> --cpus 4 --memory-mib 4096` / `oskit standby set <image> --count 2` / `oskit snapshot ls\|prune` |
| 存储与回收 | `oskit volume ls` / `oskit volume reclaim <name>` / `oskit storage reclaim` |
| 网络配置 | `oskit network create -d tap-vhost fastnet`（Linux 可选内核旁路） |
| 镜像与补全 | `oskit commit <container> <tag>` / `oskit completions <bash\|zsh\|fish\|powershell>` |

## 平台支持概览

| 宿主机 | 同构客体 (Tier 1) | 跨架构 Linux (Tier 2) | 跨架构 Win / macOS (Tier 3) |
|---|---|---|---|
| Linux (`amd64` / `arm64`) | KVM | KVM 微虚机 + 静态转译 | Rootstock / MTTCG |
| macOS (`arm64` / `amd64`) | HVF / Apple VZ | HVF 微虚机 + 静态转译 | MTTCG（`arm64` 宿主 `macos/arm64` 为 Tier 1） |
| Windows (`amd64` / `arm64`) | WHPX | WHPX 微虚机 + 静态转译 | MTTCG |

## 进阶文档

详细架构设计、性能红线、QEMU 裁剪补丁及与 [RunnerKit](https://github.com/xxnuo/RunnerKit) 的集成方案见 [`docs/`](docs/README.md)：

- [架构总览与 ADR 决策](docs/README.md) · [总体分层与控制协议](docs/01-architecture.md)
- [QEMU 11.2.0 裁剪与补丁](docs/02-qemu-customization.md) · [三层存储与热启动](docs/03-storage-and-fastboot.md)
- [OCI 增量镜像与网络栈](docs/04-oci-and-networking.md) · [三档分流与通用 macOS ARM64](docs/07-three-tier-dispatch-and-universal-macos-arm64.md)
- [RunnerKit 集成方案](docs/05-runnerkit-integration-and-roadmap.md) · [移动三系统运行时规划](docs/08-mobile-os-runtime-plan.md) · [工作区开发指南](AGENTS.md)
