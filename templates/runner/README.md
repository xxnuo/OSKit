# OSKit GitHub Actions Runner 三系统镜像模板

基于 OSKit 基准镜像制备 Linux、macOS、Windows（`amd64` / `arm64`）生产级瞬态 Self-Hosted GitHub Actions Runner 镜像，统一预置非特权运行环境、64 GiB L1 `:cow` 工具链共享卷环境变量、L2 本地 `actions/cache` 预加载重定向钩子与 `SharedRam` CoW 热快照。

## 模板文件清单

| 文件 | 适用系统与架构 | 说明 |
| :--- | :--- | :--- |
| `OSKitfile.github-runner-linux` | `linux/amd64`, `linux/arm64` | Linux Runner 声明式镜像配方（`RESOURCES cpus=4 memory=6G disk=64G` + `WARMUP SNAPSHOT`） |
| `bootstrap-actions-runner.sh` | `x64`, `arm64` | 下载并 SHA-256 校验 `actions-runner-linux-*.tar.gz`，创建非 root `runner` 用户，安装 `/opt/oskit-runner/cache-redirect.cjs` 与 `/usr/local/bin/oskit-runner-entrypoint` |
| `OSKitfile.github-runner-macos` | `darwin/arm64`, `darwin/amd64` | macOS Runner 声明式镜像配方（`RESOURCES cpus=4 memory=8G disk=64G` + `WARMUP SNAPSHOT`） |
| `bootstrap-actions-runner-macos.sh` | `osx-arm64`, `osx-x64` | 兼容 macOS Bash 3.2，校验安装 `actions-runner-osx-*.tar.gz`，通过 `sysadminctl`/`dscl` 创建 `runner` 用户，预置 LaunchDaemon 模板、`/cache` 环境变量与 `/usr/local/bin/oskit-runner-entrypoint` |
| `OSKitfile.github-runner-windows` | `windows/amd64`, `windows/arm64` | Windows Runner 声明式镜像配方（`RESOURCES cpus=4 memory=8G disk=64G` + `WARMUP SNAPSHOT`） |
| `bootstrap-actions-runner-windows.ps1` | `win-x64`, `win-arm64` | 校验安装 `actions-runner-win-*.zip` 至 `C:\actions-runner`，预置 `C:\cache` 目录、`C:\oskit-runner\cache-redirect.cjs` 与纯原生批处理入口 `C:\actions-runner\oskit-runner-entrypoint.cmd` |

## 构建三系统 Runner 镜像

### 1. Linux Runner（`amd64` / `arm64`）

```bash
# Linux amd64
oskit build \
  -t 127.0.0.1:5000/oskit/gh-runner-linux-amd64:v1 \
  -f templates/runner/OSKitfile.github-runner-linux \
  --build-arg BASE_IMAGE=oskit/linux-base:24.04-amd64 \
  --build-arg RUNNER_VERSION=2.323.0 \
  --build-arg RUNNER_ARCH=x64 \
  --build-arg RUNNER_SHA256=<64-hex-sha256> \
  templates/runner

# Linux arm64
oskit build \
  -t 127.0.0.1:5000/oskit/gh-runner-linux-arm64:v1 \
  -f templates/runner/OSKitfile.github-runner-linux \
  --build-arg BASE_IMAGE=oskit/linux-base:24.04-arm64 \
  --build-arg RUNNER_VERSION=2.323.0 \
  --build-arg RUNNER_ARCH=arm64 \
  --build-arg RUNNER_SHA256=<64-hex-sha256> \
  templates/runner

# 推送并合成多架构 OCI Image Index
oskit push 127.0.0.1:5000/oskit/gh-runner-linux-amd64:v1
oskit push 127.0.0.1:5000/oskit/gh-runner-linux-arm64:v1
oskit manifest push \
  127.0.0.1:5000/oskit/gh-runner-linux:latest \
  127.0.0.1:5000/oskit/gh-runner-linux-amd64:v1 \
  127.0.0.1:5000/oskit/gh-runner-linux-arm64:v1
```

### 2. macOS Runner（`osx-arm64` / `osx-x64`）

```bash
# macOS arm64 (Apple Silicon / vmapple)
oskit build \
  -t 127.0.0.1:5000/oskit/gh-runner-macos-arm64:v1 \
  -f templates/runner/OSKitfile.github-runner-macos \
  --build-arg BASE_IMAGE=oskit/macos-base:15-arm64 \
  --build-arg RUNNER_VERSION=2.323.0 \
  --build-arg RUNNER_ARCH=arm64 \
  --build-arg RUNNER_SHA256=<64-hex-sha256> \
  templates/runner

# macOS x64
oskit build \
  -t 127.0.0.1:5000/oskit/gh-runner-macos-amd64:v1 \
  -f templates/runner/OSKitfile.github-runner-macos \
  --build-arg BASE_IMAGE=oskit/macos-base:15-amd64 \
  --build-arg RUNNER_VERSION=2.323.0 \
  --build-arg RUNNER_ARCH=x64 \
  --build-arg RUNNER_SHA256=<64-hex-sha256> \
  templates/runner
```

### 3. Windows Runner（`win-x64` / `win-arm64`）

```bash
# Windows x64
oskit build \
  -t 127.0.0.1:5000/oskit/gh-runner-windows-amd64:v1 \
  -f templates/runner/OSKitfile.github-runner-windows \
  --build-arg BASE_IMAGE=oskit/windows-base:ltsc2025-amd64 \
  --build-arg RUNNER_VERSION=2.323.0 \
  --build-arg RUNNER_ARCH=x64 \
  --build-arg RUNNER_SHA256=<64-hex-sha256> \
  templates/runner

# Windows arm64
oskit build \
  -t 127.0.0.1:5000/oskit/gh-runner-windows-arm64:v1 \
  -f templates/runner/OSKitfile.github-runner-windows \
  --build-arg BASE_IMAGE=oskit/windows-base:win11-25h2-arm64 \
  --build-arg RUNNER_VERSION=2.323.0 \
  --build-arg RUNNER_ARCH=arm64 \
  --build-arg RUNNER_SHA256=<64-hex-sha256> \
  templates/runner
```

### 4. 离线构建用法

在无外网构建环境中，可通过 `--tarball`（Linux/macOS）或 `-ZipPath`（Windows）直接指定本地预下载的官方发行包：

```bash
# Linux
./bootstrap-actions-runner.sh \
  --version 2.323.0 \
  --arch x64 \
  --tarball /mnt/pkg/actions-runner-linux-x64-2.323.0.tar.gz \
  --sha256 <64-hex-sha256>

# macOS
./bootstrap-actions-runner-macos.sh \
  --version 2.323.0 \
  --arch arm64 \
  --tarball /mnt/pkg/actions-runner-osx-arm64-2.323.0.tar.gz \
  --sha256 <64-hex-sha256>
```

```powershell
# Windows
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\bootstrap-actions-runner-windows.ps1 `
  -Version 2.323.0 `
  -Arch x64 `
  -ZipPath C:\pkg\actions-runner-win-x64-2.323.0.zip `
  -Sha256 <64-hex-sha256>
```

## 入口协议与 L1/L2 双层缓存机制

1. **安全 JIT 入口**：
   - Linux / macOS：`/usr/local/bin/oskit-runner-entrypoint` 解析 `--jitconfig <val>`、`--jitconfig=<val>` 或 `RUNNERKIT_JIT_CONFIG`，修正新挂载 L1 `/cache` 顶层目录属主，通过安装目录内 `0600` 一次性文件安全传递 JIT 凭证并降权至非 root `runner` 用户执行 `./run.sh --jitconfig ...`。
   - Windows：`C:\actions-runner\oskit-runner-entrypoint.cmd` 采用零 `powershell.exe` 派生的纯原生批处理实现，保持毫秒级热快照恢复开销。
2. **L1 64 GiB `:cow` 工具链共享卷**：
   - Linux / macOS 挂载 `/cache`（`ext4` / `apfs`），Windows 挂载 `C:\cache`（`ntfs`），默认逻辑容量对齐 OSKit 64 GiB 热启动预置块槽位（稀疏文件零额外物理空间占用，避免非 Linux 客体热启动降级）。
3. **L2 `actions/cache` 透明重定向**：
   - 官方 `Runner.Worker` 执行步骤时会用云端 `PlanEnvironment` 覆盖子进程的 `ACTIONS_CACHE_URL`、`ACTIONS_RESULTS_URL` 与 `ACTIONS_RUNTIME_TOKEN`。
   - 模板内置 `/opt/oskit-runner/cache-redirect.cjs`（Windows 为 `C:\oskit-runner\cache-redirect.cjs`）并同步至固定短路径 `/tmp/rk-cache-hook.cjs`（Windows 为 `C:\Windows\Temp\rk-cache-hook.cjs`），配合 `RunnerKit` 注入的 `NODE_OPTIONS` 预加载钩子、3 段式 HS256 JWT（含 `ac` 读写权限声明）及 `ACTIONS_RUNNER_HOOK_JOB_STARTED` 钩子，使 `actions/cache@v3`、`actions/cache@v4`、`Swatinem/rust-cache` 与 `actions/setup-*` 100% 命中宿主机本地高速 L2 缓存服务。

## 接入 RunnerKit v2 异构集群

### Hub 节点配置（兼管本地构建池与内嵌 SSE 监控面板）

```toml
[node]
name = "ci-hub-linux-01"
max_vcpus = 16
max_memory_mib = 24576
reserve_memory_mib = 4096
local_actions_cache_max_gb = 80
cache_listen_addr = "0.0.0.0:17880"
cache_advertise_host = "host.oskit.internal"

[dashboard]
enabled = true
listen_addr = "0.0.0.0:9080"

[fleet]
role = "hub"
token_env = "RUNNERKIT_FLEET_TOKEN"
heartbeat_interval_secs = 3
node_ttl_secs = 15

[github]
scope = "repos"
repos = ["example-org/example-repo"]
token_env = "RUNNERKIT_TOKEN"
poll_interval_secs = 5
webhook_listen_addr = "0.0.0.0:17882"
webhook_secret_env = "RUNNERKIT_WEBHOOK_SECRET"

[[pools]]
name = "linux-amd64-fast"
platform = "linux"
image = "127.0.0.1:5000/oskit/gh-runner-linux:latest"
labels = ["self-hosted", "linux", "x64"]
cpus = 4
memory_mib = 6144
max_concurrency = 2
toolchain_volume = "rk-toolchain-linux-amd64"
toolchain_size_gb = 64
auto_warmup = true
```

### macOS / Windows Worker 节点配置示例

```toml
[node]
name = "ci-worker-macos-01"
max_vcpus = 8
max_memory_mib = 16384
reserve_memory_mib = 4096
local_actions_cache_max_gb = 80

[dashboard]
enabled = true
listen_addr = "0.0.0.0:9080"

[fleet]
role = "worker"
hub_url = "http://runner-hub.example.internal:9080"
advertise_url = "http://macos-worker-01.example.internal:9080"
token_env = "RUNNERKIT_FLEET_TOKEN"
heartbeat_interval_secs = 3

[github]
scope = "repos"
repos = ["example-org/example-repo"]
token_env = "RUNNERKIT_TOKEN"

[[pools]]
name = "macos-arm64-fast"
platform = "macos"
image = "127.0.0.1:5000/oskit/gh-runner-macos-arm64:v1"
labels = ["self-hosted", "macOS", "ARM64"]
cpus = 4
memory_mib = 8192
max_concurrency = 1
toolchain_volume = "rk-toolchain-macos-arm64"
toolchain_size_gb = 64
auto_warmup = true
```

Windows 宿主机节点如需使用原生 Named Pipe 控制通道，可在 `[node]` 中指定：

```toml
control_addr = "npipe:////./pipe/runnerkit"
```

### 常用启动与运维命令

```bash
export RUNNERKIT_FLEET_TOKEN="<shared-fleet-secret>"
export RUNNERKIT_TOKEN="<github-token>"

# 启动统一守护进程
runnerkit daemon --home ~/.runnerkit --config ~/.runnerkit/config.toml

# 查看集群在线节点、本地预算与双层缓存命中统计
runnerkit fleet nodes
runnerkit status
runnerkit jobs --limit 20
runnerkit logs --job <job-id> -f
runnerkit cache status
```
