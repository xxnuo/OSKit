# OSKit Agent Guide

本文件汇总 OSKit 仓库的架构约束、构建验证命令与实战排障红线，供协作者与编码代理在改动前快速对齐。

## 仓库结构

- `crates/oskit-proto`：宿主机与客体机二进制控制协议（`OP_INIT_INSTANCE`、PTY/ConPTY、流式 tar、`oskit-fs`、在线扩容、Tier 2 根盘挂载）。
- `crates/oskit-agent`：6 平台（Linux / Windows / macOS × AMD64 / ARM64）静态客体代理，必须保持无外部运行时依赖且体积精简。
- `crates/oskit-store`：L1 系统盘（Reflink / 256 KiB qcow2）、L2 命名块卷（`:rw` / `:ro` / `:cow` / `:cow-ro` 与原子代数晋升）、L3 `HostFsServer`。
- `crates/oskit-net`：免特权用户态交换机（`MTU 9000`、DHCP、Split-Horizon DNS、`host.oskit.internal`）及可选 Linux `tap-vhost`。
- `crates/oskit-image`：`redb` 元数据、1 GiB 稀疏分块、纯 Rust `qcow2+zstd` 增量层、Docker/OCI 双兼容 `save`/`load`、Mirror、Manifest List 与 `bootstrap`。
- `crates/oskit-vmm`：三档分流（Tier 1 / 2 / 3）、QEMU 11.2.0 参数构造、QMP 槽位热切、`SharedRam` 快照与 macOS `AppleVzMacDriver`。
- `crates/oskit`：单二进制融合 CLI 与 `oskitd` 守护进程（Docker Engine API v1.24..v1.48 + `/oskit/v1/*`）。
- `QEMU/`：定制 QEMU 11.2.0 子模块（分支 `oskit-11.2`），配套补丁序列与构建脚本在 `qemu-custom/`。
- `xtask/`：6 宿主机发行构建与 `xtask dist --archive` 打包工具。

## 常用构建与校验命令

```bash
# 全工作区单测
cargo test --workspace

# 校验 QEMU 子模块提交与 qemu-custom/patches/series 一致性（改动 QEMU 后必跑）
uv run python qemu-custom/scripts/sync-patches.py --verify

# 编译主程序与检查宿主机能力
cargo build --release -p oskit
./target/release/oskit doctor
```

## 实战避坑红线

### 1. Windows 宿主机（WHPX / 守护进程 / 路径 / QEMU）
- **WHPX 假阳性**：未启用 Hyper-V 的 Windows 11 仍存在 `WinHvPlatform.dll`，不可仅用 `LoadLibraryW` 判断可用性；必须调用 `WHvGetCapability(WHvCapabilityCodeHypervisorPresent)` 验证运行态，不可用时自动回退 MTTCG。
- **扩展路径前缀**：`std::fs::canonicalize` 在 Windows 返回 `\\?\C:\...`，拼入 QEMU `file:` URI 或传给 MinGW C 运行时前必须剥离 `\\?\` 前缀，否则 `open()` 会失败。
- **无控制台守护进程信号与句柄泄漏**：以 `CREATE_NO_WINDOW` 启动的后台守护进程中，`tokio::signal::ctrl_c().await` 会立刻返回 `Err` 导致进程自杀，须回退 `std::future::pending()`；自动拉起守护进程必须使用 `CreateProcessW(..., bInheritHandles = 0)`，避免子进程继承调用方 stdout/stderr 管道致使 CLI 卡死。
- **Win32 `hostmem-file` 条件编译**：上游 QEMU `backends/meson.build` 将 `hostmem-file.c` 限定在 `host_os != 'windows'`，定制 Win32 `FILE_MAP_COPY` CoW 补丁时必须保留 Windows 放开条件。

### 2. macOS 宿主机与 `macos/arm64`（`vmapple` + `HVF` + `Ambrosia`）
- **HVF 共享内存挂死**：Apple Silicon HVF + APFS 组合下，`memory-backend-file,share=on` 会导致客体挂死在 `hv_trap`；Darwin 宿主热快照应走 `memory-backend-ram` + `full_vmstate`，不可强制切回 `share=on`。
- **热恢复后动态 MAC 与 DNS**：`AppleVirtIONetwork` 热恢复后网卡硬件过滤仍保持快照模板 MAC；`oskit-net` `PortTable` 必须按客体实际学习到的源 MAC 与 IP-to-port 映射重写网关回包目的 MAC，客体初始化需通过 `scutil` 写入 `State:/Network/Global/{IPv4,DNS}` 激活 `mDNSResponder`。
- **APFS 封盘与 SSV 顶层目录**：macOS `oskit build` 禁止在热快照内存脏态直接截盘导出增量层（否则 APFS `NXSB` `xid` 不一致导致 `Ambrosia` 拒引），必须冷启动并在导出前执行干净 `shutdown -h now`；SSV 只读根卷新增顶层挂载点（如 `/cache`、`/workspace`）须写入 `/etc/synthetic.conf` 并触发 `apfs.util -t`。

### 3. Linux 客体、存储与补丁同步
- **L2 `:cow` 原子晋升刷盘**：容器正常退出（`exit_code == 0` 且非强杀）晋升 L2 `:cow` 卷前，必须在终止 VM 前调用 `agent.sync_fs()` 刷盘；失败或并发写冲突（`VolumeConflict`）时只丢弃当前瞬态 overlay，绝不阻塞退出。
- **Ubuntu `systemd-resolved` 悬空链接**：部分基础镜像中 `/etc/resolv.conf` 指向不存在的 stub 文件，客体代理写入 DNS 前须先检测并删除悬空软链。
- **`OSKitfile` 构建变量**：`--build-arg` 需贯穿 `ARG`/`FROM`/`LABEL`/`RUN`/`ENV`，同时 `RUN` 中未声明的运行时 shell 变量（如 `$PATH`、`$HOME`）必须原样保留给客体 shell 展开。
- **QEMU 补丁同步**：修改 `QEMU/` 子模块后必须执行 `sync-patches.py --export` 更新 `qemu-custom/patches/`，再执行 `--verify` 确认零偏差。
