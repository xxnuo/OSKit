# OSKit 移动操作系统模板与 External Provider 指南

本目录提供面向无头 CI、热快照恢复与并发分片测试的移动系统模板，以及进程外 External Runtime Provider 的构建与接入规范：

| 文件 / 目录 | 适用平台 | 说明 |
| :--- | :--- | :--- |
| `OSKitfile.android-ci` | `android/amd64`, `android/arm64` | 基于开源 Android 用户态的 CI 镜像配方，暴露 `5555/tcp` (`adb`)、预置 `/cache` 环境变量、支持本地挂接开源 `Digitalis` 或外部 `NativeBridge` overlay |
| `OSKitfile.openharmony-ci` | `openharmony/arm64`, `openharmony/amd64` | 基于 Apache-2.0 OpenHarmony 标准系统的 CI 镜像配方，暴露 `8710/tcp` (`hdc`)、预置 `/cache` 工具链缓存变量 |
| `../../tools/oskit-provider-simctl/` | `ios/simulator` | 纯 Apache-2.0 参考 External Provider，在 macOS 宿主封装 `xcrun simctl`，并提供 `--mock` 自测模式 |

---

## 1. 编译 `mobile` 双架构内核

OSKit 主线极简无头内核（`oskit-vmlinuz-{x86_64,aarch64}`）保持原样不变。运行 Android 或 OpenHarmony 微虚机前，先编译独立的 `mobile` 内核变体（开启 `binderfs`、`dma-buf`/`dma_heap`、`erofs`、`squashfs`、`DRM_VKMS`、`uinput` 等子系统）：

```bash
./kernel-custom/scripts/build-kernels.sh --variant mobile
```

编译完成后会产出：

- `oskit-vmlinuz-mobile-x86_64`（体积门禁 `<= 12 MiB`）
- `oskit-vmlinuz-mobile-aarch64`（体积门禁 `<= 18 MiB`）

将构建产物同步至运行时内核目录（如 `<OSKIT_RUNTIME_DIR>/share/kernels/`），`oskit-vmm` 会在检测到 `android/*` 或 `openharmony/*` 平台时自动选用对应的 `mobile` 内核。

---

## 2. 制作镜像、端口直通、`SharedRam` 预热与 `fork --live` 分片

### 2.1 Android（`android/amd64` / `android/arm64`）

1. **从本地开源 rootfs（AOSP / Redroid / LineageOS GSI）制作基础镜像**：

```bash
# 纯开源 android/amd64 基础镜像
oskit image bootstrap android \
  --arch amd64 \
  --tag oskit/android:15-amd64 \
  --rootfs-dir ./android-rootfs \
  --agent ./oskit-agent-linux-amd64

# 可选：在 amd64 上挂接本地构建的开源 Digitalis (AOSP Berberis) NativeBridge overlay
oskit image bootstrap android \
  --arch amd64 \
  --tag oskit/android:15-amd64-digitalis \
  --rootfs-dir ./android-rootfs \
  --agent ./oskit-agent-linux-amd64 \
  --native-bridge-dir ./local-digitalis-overlay
```

2. **使用 CI 配方构建并触发 `SharedRam` 预热快照**：

```bash
oskit build \
  -t oskit/android-ci:15-amd64 \
  -f templates/mobile/OSKitfile.android-ci \
  --build-arg BASE_IMAGE=oskit/android:15-amd64 \
  templates/mobile

# 也可显式对任意基础镜像执行 SharedRam 预热
oskit warmup oskit/android-ci:15-amd64
```

3. **启动实例并直通 `adb`（5555）端口**：

```bash
oskit run -d --name android-base -p 15555:5555 oskit/android-ci:15-amd64

# 宿主机直接通过 TCP 连接 adbd，无需 USB 透传
adb connect 127.0.0.1:15555
adb -s 127.0.0.1:15555 shell /oskit/bin/android-ci-check
```

4. **基于热实例执行 `oskit fork --live` 并发测试分片**：

当基准实例已预装待测 APK 并完成初始化后，可毫秒级热分叉多个独立子实例（各自获得独立设备序列号与独立宿主机 `adb` 端口），并行执行分片 UI / 仪器测试：

```bash
oskit fork --live android-base --name android-shard-1 -p 15556:5555
oskit fork --live android-base --name android-shard-2 -p 15557:5555

adb connect 127.0.0.1:15556
adb connect 127.0.0.1:15557
```

### 2.2 OpenHarmony 标准系统（`openharmony/arm64` / `openharmony/amd64`）

1. **从本地 Apache-2.0 OpenHarmony 标准系统 rootfs 制作基础镜像**：

```bash
oskit image bootstrap openharmony \
  --arch arm64 \
  --tag oskit/openharmony:5.0-arm64 \
  --rootfs-dir ./ohos-rootfs \
  --agent ./oskit-agent-linux-arm64
```

2. **使用 CI 配方构建并预热 `SharedRam` 快照**：

```bash
oskit build \
  -t oskit/openharmony-ci:5.0-arm64 \
  -f templates/mobile/OSKitfile.openharmony-ci \
  --build-arg BASE_IMAGE=oskit/openharmony:5.0-arm64 \
  templates/mobile

oskit warmup oskit/openharmony-ci:5.0-arm64
```

3. **启动实例、直通 `hdc`（8710）端口并执行并发分片**：

```bash
oskit run -d --name ohos-base -p 18710:8710 oskit/openharmony-ci:5.0-arm64

# 宿主机通过官方 hdc 连接容器内 hdcd
hdc tconn 127.0.0.1:18710
hdc -t 127.0.0.1:18710 shell /oskit/bin/ohos-ci-check

# 热分叉并发执行多路 Hypium / ArkTS 测试分片
oskit fork --live ohos-base --name ohos-shard-1 -p 18711:8710
oskit fork --live ohos-base --name ohos-shard-2 -p 18712:8710
```

---

## 3. 编译安装 `oskit-provider-simctl` 并验证

`tools/oskit-provider-simctl` 是纯 Apache-2.0 的参考进程外 Provider，用于在安装了 Xcode 的 macOS 宿主机上通过 `xcrun simctl` 纳管 `ios/simulator` 实例。

### 3.1 编译与安装

```bash
cd tools/oskit-provider-simctl
cargo build --release

mkdir -p ~/.oskit/runtime/plugins
cp target/release/oskit-provider-simctl ~/.oskit/runtime/plugins/
chmod +x ~/.oskit/runtime/plugins/oskit-provider-simctl
```

也可将插件所在目录加入环境变量 `OSKIT_PROVIDER_DIRS`（多个目录以系统路径分隔符拼接）。

### 3.2 验证插件发现

```bash
oskit provider ls
oskit provider ls --json
```

预期可看到 `name = "simctl"`、`license = "Apache-2.0"`、`supported_platforms = ["ios/simulator"]` 与 `host_requirements = ["macOS with Xcode (xcrun simctl)"]`。

### 3.3 非 macOS 环境的协议自测（Mock 模式）

在 Linux / Windows CI 环境中，可使用 `--mock` 或环境变量 `OSKIT_SIMCTL_MOCK=1` 完整演练 JSON-RPC 2.0 生命周期状态机（`created -> running -> stopped -> destroyed`）：

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"provider.capabilities","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"instance.create","params":{"instance_id":"demo-1","platform":"ios/simulator"}}' \
  '{"jsonrpc":"2.0","id":3,"method":"instance.start","params":{"instance_id":"demo-1"}}' \
  '{"jsonrpc":"2.0","id":4,"method":"instance.exec","params":{"instance_id":"demo-1","cmd":["echo","ok"]}}' \
  '{"jsonrpc":"2.0","id":5,"method":"instance.stop","params":{"instance_id":"demo-1"}}' \
  '{"jsonrpc":"2.0","id":6,"method":"instance.destroy","params":{"instance_id":"demo-1"}}' \
  | ./tools/oskit-provider-simctl/target/release/oskit-provider-simctl --mock
```

---

## 4. 外部独立仓库插件接入规范与许可证红线

### 4.1 发现与进程隔离约定

- 可执行文件命名必须以 `oskit-provider-` 开头（例如 `oskit-provider-idroid`、`oskit-provider-deveco`）。
- 扫描顺序：`OSKIT_PROVIDER_DIRS`、`<OSKIT_RUNTIME_DIR>/plugins`、可执行文件同级或上级 `plugins/`、`~/.oskit/runtime/plugins`、`~/.oskit/plugins`。
- 主进程通过 stdin/stdout 换行分隔的 **JSON-RPC 2.0** 行协议与插件进程通信；所有诊断日志必须写往 `stderr`，禁止向 `stdout` 输出非 JSON-RPC 内容。
- 当 `stdin` 关闭（EOF）时，插件必须优雅清理并退出，避免遗留孤儿或僵尸子进程。

### 4.2 JSON-RPC 2.0 方法契约

| 方法名 | 请求关键字段 | 响应关键字段 |
| :--- | :--- | :--- |
| `provider.capabilities` | `{}` | `name`, `version`, `license`, `supported_platforms`（支持精确匹配或 `<os>/*`）, `host_requirements`, `supports_snapshot`, `supports_forward`, `supports_file_sync`, `description` |
| `instance.create` | `instance_id`, `platform`, `image_or_firmware_path`, `cpus`, `memory_mib`, `ports`, `mounts`, `env`, `extra` | `instance_id`, `state` (`"created"`), `ready` (`false`), `endpoint`, `device_id`, `metadata` |
| `instance.start` | `instance_id` | `instance_id`, `state` (`"running"`), `ready` (`true`), `endpoint`, `device_id`, `metadata` |
| `instance.exec` | `instance_id`, `cmd`, `env`, `workdir`, `timeout_ms` | `exit_code`, `stdout`, `stderr` |
| `instance.forward` | `instance_id`, `host_ip`, `host_port`, `guest_port`, `protocol` | `host_addr`, `host_port`, `guest_port`, `protocol` |
| `instance.stop` | `instance_id` | `instance_id`, `state` (`"stopped"`), `ready` (`false`), `endpoint`, `device_id`, `metadata` |
| `instance.destroy` | `instance_id` | `{"destroyed": true}`（幂等清理全部子进程与临时状态） |

未知方法必须返回标准 JSON-RPC 错误码 `-32601`（`method not found`）；参数错误返回 `-32602`；服务端或底层工具错误返回 `-32000` 至 `-32099` 范围内的应用错误码并附带清晰说明。

### 4.3 典型外部插件定位与许可证红线

| 外部插件示例 | 声明平台 | 仓库归属与许可证 | 宿主机与资产边界 |
| :--- | :--- | :--- | :--- |
| `oskit-provider-simctl` | `ios/simulator` | 本仓库 `tools/`，纯 `Apache-2.0` | 仅 macOS + Xcode；共享宿主 XNU，仅运行 `iphonesimulator` ABI `.app` |
| `oskit-provider-idroid` | `ios/arm64` | 必须独立外部仓库维护（`GPL-3.0-or-later`） | 仅 `arm64` 宿主机；用户须自备本地 `.ipsw` 与未加密 `.ipa` |
| `oskit-provider-deveco` | `harmonyos/*` | 必须独立外部仓库维护（封装官方 DevEco Emulator CLI） | 需用户本地已安装官方 DevEco 工具链与合规签名配置 |

**合规红线**：

1. OSKit 主仓严格保持 `Apache-2.0`，严禁将 `GPL-3.0` / `AGPL-3.0` 项目源码或依赖并入主仓 crates。
2. 严禁在仓库、模板或发行包中内置或分发闭源固件（`.ipsw`、商业 HarmonyOS 固件）、Google GMS、`libhoudini` 或闭源 `libndk_translation`；用户须按厂商许可在本地自行准备并通过外部挂载或插件参数传入。
