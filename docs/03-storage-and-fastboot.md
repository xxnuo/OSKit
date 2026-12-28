# 存储性能彻底优化与亚秒级冷热启动方案

QEMU 在默认用法下被长期诟病的两大硬伤是**“磁盘 I/O 远慢于原生”**与**“完整操作系统启动动辄数十秒”**。本章结合 `anymacfs` 六轮真机压测实证数据与 `kiri` 极速运行时经验，给出 OSKit 根治这两大问题的完整工程方案。

---

## 1. 传统 QEMU 磁盘慢的四大根因

1. **格式层写放大与锁竞争**：多层 `qcow2` backing chain 每次 4K 随机写都要查 L1/L2 元数据表、分配新簇（默认 `64 KiB` 簇引发高达 16 倍 CoW 写放大）并更新引用计数。
2. **宿主机缓存与锁退化**：对普通文件镜像盲目开启 `cache=none`（`O_DIRECT`）在宿主机 `btrfs`、`APFS`、`NTFS`、`exFAT` 上会触发文件系统排他 `inode_lock` 串行化（`anymacfs` 实测顺序写暴跌至 `38~164 MiB/s`，`p99` 延迟飙至秒级）；而默认配置又会在 CI 临时编译任务中忠实执行数万次 Guest `fsync`，把 NVMe 拖入同步刷盘泥潭。
3. **QEMU 主线程 BQL 争用**：未绑定独立 `IOThread` 且未开启 VirtIO 多队列时，所有块中断与描述符环处理全部挤在主线程大锁（Big QEMU Lock）上与 vCPU 互锁。
4. **跨系统目录共享元数据灾难**：使用传统 `9p`、单线程 FUSE 或 SMB 将宿主机目录挂入 VM 存放 `node_modules`、`target/`、`CARGO_HOME` 时，数十万次小文件 `stat`/`open`/`unlink` 产生海量 VM Exit 与 POSIX/NTFS/APFS 语义转换开销，比原生磁盘慢 10~50 倍。

---

## 2. OSKit 三层极速存储架构

```mermaid
flowchart TD
    Guest["Guest OS (Linux / Windows / macOS)"]
    Guest -->|"系统根盘 / 构建工作区"| L1["L1: 原生块设备引擎 (virtio-blk-pci 多队列 + 独立 IOThread io0)"]
    Guest -->|"CI 编译缓存 / 数据库卷"| L2["L2: Named Block Volume (virtio-blk-pci 多队列 + 独立 IOThread io1)"]
    Guest -->|"宿主机源码目录直挂 (-v /host:/guest)"| L3["L3: Host Bind Mount (vhost-user-fs / oskit-fs 24B 微批协议)"]

    L1 -->|"宿主机支持 Reflink (APFS/btrfs/XFS/ReFS)"| RawClone["0ms CoW 克隆稀疏 Raw 盘 (零 QCOW2 开销)"]
    L1 -->|"宿主机无 Reflink (ext4/NTFS)"| Qcow2Fast["单层 256KiB 簇 lazy_refcounts QCOW2 Overlay"]

    L2 -->|"单实例独占或并发 CoW 叠加"| VolRaw["Guest 原生文件系统稀疏块盘 (ext4 / NTFS / APFS)"]
    L3 -->|"15s 租约缓存 + 256KB 目录首包捎带 + 微批写关"| HostFS["宿主机文件系统目录"]
```

### 2.1 第一层（L1）：系统根盘与构建工作盘优化（目标：原生 NVMe `90%~98%`）

1. **基础层全量预解包为只读稀疏 `raw`**：
   - OCI 镜像拉取落盘时，`oskit-image` 直接将分块 `zstd` 盘流式写出为稀疏 `base.raw` 并设为 `0444` 只读权限，彻底消灭运行期实时解压与多层链式查找。
2. **实例可写层双路径自适应（优先消灭 `qcow2`）**：
   - **路径 A（宿主机原生 Reflink 优先）**：自动探测存储目录所在文件系统能力：
     - macOS `APFS`：调用 `clonefile(2)`（`anymacfs` 实测 256 MiB 克隆仅 `1.93 ms`）；
     - Linux `btrfs` / `XFS`（`reflink=1`）：调用 `ioctl(FICLONE)`；
     - Windows 11 `ReFS` / Dev Drive：调用 `FSCTL_DUPLICATE_EXTENTS_TO_FILE`。
     - 克隆成功后，QEMU **直接以 `format=raw` 挂载实例盘**，彻底绕过 QEMU 用户态 `qcow2` 驱动的一切元数据表开销。
   - **路径 B（通用文件系统回退：Linux `ext4` / Windows `NTFS`）**：
     - 在只读 `base.raw` 之上生成单层轻量 `qcow2 v3` 增量盘，强制启用大簇与扩展 L2 表：`cluster_size=256k,lazy_refcounts=on,extended_l2=on`（将 subcluster 分配粒度保持在 `8 KiB` 兼顾低写放大，同时把元数据查找和引用计数更新开销降低 4 倍以上）。
3. **独立 `IOThread` + 多队列 `virtio-blk-pci` 黄金配置**：
   - 系统盘固定绑定 `-object iothread,id=io0`，设备参数统一为：
     `virtio-blk-pci,iothread=io0,num-queues=<min(vcpus,8)>,queue-size=256,write-cache=on`
   - `raw` 镜像显式保持 `detect-zeroes=off`、`discard=ignore`（吸取 `anymacfs` Round 5 教训，避免每次写入在热路径全内存扫零消耗 CPU）。
4. **跨平台自适应 AIO 与双档刷盘策略**：
   - **AIO 自动探测优先级**：
     - Linux 普通文件：`aio=io_uring`（启动前执行一次 1-SQE 真实探测，若受宿主容器 seccomp 拦截则无缝降级 `aio=threads`）；Linux 物理裸盘（`S_IFBLK`）：`cache=none,aio=native`。
     - Windows / macOS 普通文件：`aio=threads`（配合定制补丁 `0005` 预热常驻 AIO 线程池，消除突发 I/O 建线程抖动）。
   - **双档缓存模式（CI 提速杀手锏）**：
     - **持久模式（默认 `oskit run`）**：`cache.direct=off,cache.no-flush=off`（利用宿主机页缓存聚合随机写，同时严格透传 Guest `fsync` 保证崩溃一致性）。
     - **瞬态构建模式（`oskit run --rm` / `--ephemeral`，RunnerKit 默认模式）**：对用完即毁的根盘自动开启 **`cache.direct=off,cache.no-flush=on`（`cache=unsafe`）**！编译期 `git`、`cargo`、`npm`、`rustc`、`clang`、`msbuild` 产生的数万次同步刷盘指令在宿主机内存中 0 微秒返回，构建任务整体 I/O 耗时直接缩短 **2x ~ 5x**；因为若宿主机断电，整个临时 Runner VM 本就会被丢弃重跑，不存在半成品状态腐化风险。

### 2.2 第二层（L2）：Docker 风格 Named Block Volume（解决 CI 编译缓存慢痛点）

对于 `oskit volume create cargo-cache` 创建的命名数据卷，OSKit **不采用低效的宿主机目录映射**，而是将其实现为**原生块设备卷**（`~/.oskit/volumes/<name>/volume.raw`）：

- **零语义阻抗**：Linux 卷格式化为 `ext4`（缓存卷可选 `-O ^has_journal,fast_commit`），Windows 卷格式化为 `NTFS` / `ReFS`，macOS 卷格式化为 `APFS`。Guest 内核使用自己的原生文件系统驱动直接读写第二块绑定在独立 `iothread=io1` 上的多队列 `virtio-blk-pci`！
- **多并发实例 CoW 共享挂载（`-v cargo-cache:/cache:cow`）**：
  - 传统方案（如旧版 RunnerKit）在 `concurrency=4` 时必须维护 `slot-0` ~ `slot-3` 四份完全隔离的缓存目录，占用 4 倍磁盘且新槽位冷编译极慢。
  - OSKit 支持对同一个 Named Volume 以 **`cow` 模式**并发挂载给 N 台同时运行的虚拟机：每台 VM 基于卷的最新冻结快照生成瞬态 CoW 叠加盘，立即享有 100% 预热缓存；当某台被选为 `cache-writer` 的任务正常完成且本地无写冲突时，支持后台原子归并或生成新一代快照基线。
- **在线弹性扩容与空间回收**：参考 `kiri` `data.img` 机制，默认创建 64 GiB 稀疏文件（仅按实际写入块占宿主机空间），`oskit volume reclaim` 通过 Guest `fstrim` / 宿主机 `FALLOC_FL_PUNCH_HOLE` / `F_PUNCHHOLE` 归还空闲块。

### 2.3 第三层（L3）：宿主机目录直挂（Host Bind Mount `-v /host/dir:/guest/dir`）

当用户开发调试确需将宿主机本地目录实时映射进虚拟机时：

1. **Linux / macOS 宿主机 -> Linux 客体机（极速路径）**：
   - 启用内嵌纯 Rust `vhost-user-fs` 服务端对接 QEMU `vhost-user-fs-pci`，开启 DAX / 页缓存策略，并借鉴 `kiri` 的宿主机 `inotify` / `FSEvents` 监听机制实现文件变更精准失效与高命中元数据缓存。
2. **全平台通用路径（覆盖 Windows 宿主机及 Windows / macOS 客体机）**：
   - 直接复用并反向适配 `anymacfs-proto` 经过 255 万次并发混沌测试验证的 **24 字节帧多路复用二进制协议（升级为 `oskit-fs`）**：
     - 保留 `OP_OPENDIR` 256 KiB 目录项首包捎带；
     - 保留 `OP_BATCH_CREATE_WRITE_CLOSE`、`OP_BATCH_UNLINK`、`OP_BATCH_WRITE_CLOSE` 微批合并器；
     - 保留 32 槽条带预读与 16 分片无锁化句柄表；
     - 在 Guest 侧通过 `oskit-agent` 暴露为免内核驱动的本地回环挂载（macOS/Linux Guest 可选内嵌用户态 NFSv3 回环挂载免装第三方 kext/macFUSE，借鉴 `kiri/src/daemon/nfs.rs`；Linux 亦可用 FUSE3；Windows Guest 对接 WinFsp 或本地 SMB 回环）。

### 2.4 继承自 `anymacfs` 的存储安全红线（严禁重踩）

1. **严禁开启 Linux `FUSE-over-io_uring`**（`/sys/module/fuse/parameters/enable_uring` 保持关闭，规避 Linux 7.3.x `dev_uring.c` 不可中断 D 态内核死锁）。
2. **严禁在 `ivshmem` BAR2 或第二块共享 `virtio-blk` 环形文件上自造 IPC 数据面**（`anymacfs` 实测比 `vhost-vsock` 慢 3x~20x，且在无 `sysextd` 的 macOS 环境下无法用户态映射）。
3. **严格遵守分层锁序规范**，杜绝 Rust `RwLockReadGuard` 同线程重入死锁。

---

## 3. 接近 Docker 速度的冷启动与热启动设计

### 3.1 热启动（Warm Boot）：跨平台 `SharedRam` CoW 内存快照引擎

这是让完整 Windows、macOS 和 Linux 虚拟机拥有**容器级秒启体验（`0.15s ~ 1.5s`）**的核心机制：

```mermaid
sequenceDiagram
    participant CLI as oskit run
    participant Daemon as oskitd
    participant QEMU as oskit-qemu (-incoming)
    participant OS as Host Kernel (mmap/FileMapping CoW)
    participant Agent as Guest oskit-agent

    Note over Daemon,OS: 预热期已生成只读 0444 ram.bin (稀疏) + vmstate.bin (~2.5 MiB) + 16 个 null-co 盘槽
    CLI->>Daemon: POST /v1/vms/run (image, cmd, env, volumes)
    Daemon->>Daemon: 0ms Reflink 克隆根盘 (或创建 256K qcow2 overlay)
    Daemon->>QEMU: 启动进程 (mem-path=ram.bin,share=off,readonly=on + -incoming file:vmstate.bin)
    QEMU->>OS: 建立写时复制虚拟内存映射 (0 字节物理内存拷贝，耗时 < 20ms)
    QEMU->>QEMU: 恢复 2.5 MiB CPU/设备寄存器状态 (耗时 ~50-90ms)
    Daemon->>QEMU: QMP blockdev-reopen 将真实工作盘与缓存卷热切入预置槽位 + cont
    Daemon->>Agent: vsock/serial 发送 OP_INIT_INSTANCE (重置 RNG/Hostname/IP/挂载卷, < 10ms)
    Daemon->>Agent: 发送 OP_EXEC 启动目标命令并双向流式转发 stdio/PTY
```

#### 核心技术要点与跨平台闭环

1. **零解压、零全量内存加载**：
   - 生成快照时（`oskit warmup <image>` 或首次拉取后后台自动预热）：QEMU 使用 `memory-backend-file,mem-path=<staging>/ram.bin,share=on` 启动（Linux 下暂存于 `tmpfs` 避免写盘抖动），待 Guest 完成全部内核、服务与 `oskit-agent` 初始化进入静默态后，暂停 VM，开启 QMP `x-ignore-shared` 导出仅 `~2.5 MiB` 的设备状态 `vmstate.bin`，再将 `ram.bin` 稀疏打洞（剔除全零页）并落盘设为 `0444` 只读。
   - 恢复实例时：使用 `memory-backend-file,mem-path=ram.bin,share=off,readonly=on,rom=off`。宿主机内核仅建立页表指向 `ram.bin` 的页缓存，Guest 读取未修改内存直接命中共享物理页，写入时由硬件缺页中断按 4K/16K 页粒度触发 `MAP_PRIVATE`（Windows 经补丁 `0004` 走 `FILE_MAP_COPY`）私有化复制！
2. **多实例极省内存**：
   - 同一台宿主机并发运行 4 台 `8 GiB` 内存配额的编译虚拟机时，操作系统内核、系统服务等公共只读内存页在物理 RAM 中**仅占 1 份**，极大提升闲置设备的并发承载密度。
   - 空闲长驻 VM（非 `--rm` 模式）在无负载 30 秒后，Linux 宿主机自动通过 `pidfd_open` + `process_madvise(MADV_COLD)` 温和回收冷脏页。
3. **预置热切盘槽位（彻底绕过 PCI 热插拔慢枚举）**：
   - 快照模板内预先挂载好多个处于 `null-co` 零占用的多队列 `virtio-blk-pci` 槽位。`oskit run -v vol1:/cache -v vol2:/data` 恢复快照暂停期间，通过 QMP `blockdev-reopen` 在数毫秒内将槽位后端替换为真实卷文件，再执行 `cont` 恢复 vCPU，Guest 无需等待漫长的 PCI/ACPI 热插拔总线重扫描。
4. **补齐 Windows 与 macOS 宿主机真机验证**：
   - **Linux KVM (`amd64`/`arm64`)**：直接沿用已验证链路，热恢复 `< 400 ms`。
   - **Windows WHPX (`amd64`/`arm64`)**：在 `OSKit/QEMU` 落地补丁 `0001`~`0004` 并开启 `-accel whpx,migration=on`，编写自动化真机回归测试闭环 `anymacfs` 此前遗留的未启用分支。
   - **macOS HVF (`arm64`/`amd64`) & VZ (`macos/arm64`)**：QEMU 侧走 POSIX `MAP_PRIVATE` + HVF VMState 迁移；`AppleVzMacDriver` 走原生 `VZVirtualMachine.restoreMachineStateFromURL` + APFS `clonefile`。

### 3.2 冷启动（Cold Boot）极致压缩

即使在不命中本地内存快照的首次冷启动或 `oskit build` 构建阶段，OSKit 也通过三条手段大幅砍掉冷启动耗时：

1. **Linux 镜像默认支持 Direct Kernel Boot**：参考 `kiri/guest/kernel/`，提供定制裁剪的 `10 MiB` 级 Linux `6.18 LTS` 内核（内建 VirtIO 全家桶驱动与 `hrtimer` 快速 VirtIO 复位补丁），彻底跳过 BIOS/UEFI 固件自检与 GRUB 菜单，冷启动至 `oskit-agent` 握手仅需 **`300 ms ~ 800 ms`**。
2. **精简无网络/无 PXE 的极速 EDK2 UEFI 固件**：为 Windows、标准发行版 Linux 云镜像及 `macos/amd64` 配备裁剪版 `OVMF` / `AAVMF`（移除 PXE 网络栈、移除等待按键超时 `Timeout=0`），将固件阶段耗时压缩至 `< 350 ms`。
3. **镜像预置静默优化（Sysprep / Golden Image 裁剪）**：官方基础镜像模板关闭首次登录动画、开机磁盘自检等待、后台遥测与自动更新扫描，使 Windows / macOS 冷启动直接进入 `oskit-agent` 就绪态。
