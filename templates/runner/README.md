# OSKit GitHub Actions Runner 镜像模板

基于 OSKit Linux 基准镜像制备生产级 Self-Hosted GitHub Actions Runner，内置非 root `runner` 账户、L1 工具链缓存环境变量及 `SharedRam` CoW 热快照。

## 文件说明

- `bootstrap-actions-runner.sh`: 按目标架构 (`x64`/`arm64`) 下载并校验官方 `actions/runner` 发行包（支持 `--tarball` 离线构建），安装基础依赖 (`bash`, `git`, `curl`, `ca-certificates`, `tar`, `gzip`, `zstd`, `jq`) 并生成 `/usr/local/bin/oskit-runner-entrypoint`。
- `OSKitfile.github-runner-linux`: 声明式镜像配方（`RESOURCES cpus=4 memory=6G disk=64G`、`COPY`、`RUN`、L1 缓存环境变量、`WARMUP SNAPSHOT`）。

## 构建镜像

### 1. 在线构建（推荐传入固定 SHA-256）

```bash
# amd64
oskit build \
  -t 127.0.0.1:5000/oskit/gh-runner-linux-amd64:v1 \
  -f templates/runner/OSKitfile.github-runner-linux \
  --build-arg BASE_IMAGE=oskit/linux-base:24.04-amd64 \
  --build-arg RUNNER_VERSION=2.323.0 \
  --build-arg RUNNER_ARCH=x64 \
  --build-arg RUNNER_SHA256=<64-hex-sha256> \
  templates/runner

# arm64
oskit build \
  -t 127.0.0.1:5000/oskit/gh-runner-linux-arm64:v1 \
  -f templates/runner/OSKitfile.github-runner-linux \
  --build-arg BASE_IMAGE=oskit/linux-base:24.04-arm64 \
  --build-arg RUNNER_VERSION=2.323.0 \
  --build-arg RUNNER_ARCH=arm64 \
  --build-arg RUNNER_SHA256=<64-hex-sha256> \
  templates/runner
```

### 2. 发布多架构 Image Index

```bash
oskit push 127.0.0.1:5000/oskit/gh-runner-linux-amd64:v1
oskit push 127.0.0.1:5000/oskit/gh-runner-linux-arm64:v1
oskit manifest push \
  127.0.0.1:5000/oskit/gh-runner-linux:latest \
  127.0.0.1:5000/oskit/gh-runner-linux-amd64:v1 \
  127.0.0.1:5000/oskit/gh-runner-linux-arm64:v1
```

### 3. 离线构建

将对应架构的 `actions-runner-linux-{x64,arm64}-<ver>.tar.gz` 放入镜像或通过 `-v` 挂载后执行：

```bash
./bootstrap-actions-runner.sh \
  --version 2.323.0 \
  --arch x64 \
  --tarball /mnt/cache/actions-runner-linux-x64-2.323.0.tar.gz \
  --sha256 <64-hex-sha256>
```

## 入口调用约定

`/usr/local/bin/oskit-runner-entrypoint` 自动读取 `--jitconfig <val>`、`--jitconfig=<val>` 或环境变量 `RUNNERKIT_JIT_CONFIG`，通过 `/opt/actions-runner` 下的短生命周期 `0600` 文件安全传递配置并切换到非 root `runner` 用户执行 `./run.sh --jitconfig ...`。

## 多机闲置设备接入 RunnerKit v2

### Hub 节点配置（开启 Web Dashboard 与集群汇聚）

```toml
[node]
name = "hub-workstation-01"
max_vcpus = 16
max_memory_mib = 24576
reserve_memory_mib = 4096
local_actions_cache_max_gb = 80

[dashboard]
enabled = true
listen_addr = "127.0.0.1:17890"

[fleet]
role = "hub"
token_env = "RUNNERKIT_FLEET_TOKEN"
heartbeat_interval_secs = 2

[github]
scope = "repos"
repos = ["your-org/your-repo"]
token_env = "RUNNERKIT_TOKEN"

[[pools]]
name = "linux-amd64-fast"
platform = "linux"
image = "127.0.0.1:5000/oskit/gh-runner-linux:latest"
labels = ["self-hosted", "linux", "x64"]
cpus = 4
memory_mib = 6144
max_concurrency = 2
toolchain_volume = "rk-toolchain-linux-amd64"
runner_cmd = ["/usr/local/bin/oskit-runner-entrypoint", "--jitconfig", "{jit}"]
auto_warmup = true
```

### Worker 节点配置（闲置设备通过心跳注册至 Hub）

```toml
[node]
name = "idle-device-02"
max_vcpus = 8
max_memory_mib = 12288
reserve_memory_mib = 2048

[fleet]
role = "worker"
hub_url = "http://<hub-ip>:17890"
token_env = "RUNNERKIT_FLEET_TOKEN"
heartbeat_interval_secs = 2

[github]
scope = "repos"
repos = ["your-org/your-repo"]
token_env = "RUNNERKIT_TOKEN"

[[pools]]
name = "linux-arm64-idle"
platform = "linux"
image = "127.0.0.1:5000/oskit/gh-runner-linux:latest"
labels = ["self-hosted", "linux", "arm64"]
cpus = 4
memory_mib = 6144
max_concurrency = 1
toolchain_volume = "rk-toolchain-linux-arm64"
runner_cmd = ["/usr/local/bin/oskit-runner-entrypoint", "--jitconfig", "{jit}"]
auto_warmup = true
```

启动守护进程：

```bash
export RUNNERKIT_FLEET_TOKEN="<shared-secret>"
export RUNNERKIT_TOKEN="<github-token>"
runnerkit daemon --home ~/.runnerkit --config ~/.runnerkit/config.toml
```

监控端点：

- `GET /` — 监控面板页面
- `GET /api/v1/overview` — 节点聚合列表、全局资源预算与缓存统计
- `GET /api/v1/jobs` — 任务队列、执行状态与耗时指标
- `GET /api/v1/events/stream` — SSE 实时遥测流
