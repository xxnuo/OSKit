//! Pure Apache-2.0 out-of-process External Runtime Provider protocol client & discovery registry.
//!
//! Isolates third-party / proprietary / copyleft mobile runtimes (such as macOS `CoreSimulator`
//! via `xcrun simctl`, `iDroid`/`ikernel`, or vendor emulators) strictly across an OS process
//! boundary communicating via newline-delimited JSON-RPC 2.0 over stdio.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

/// Prefix required for discoverable out-of-process provider executables.
pub const PROVIDER_BINARY_PREFIX: &str = "oskit-provider-";

/// Default per-RPC timeout when talking to an external provider.
pub const DEFAULT_PROVIDER_RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Default timeout for probing `provider.capabilities` during discovery.
pub const DEFAULT_PROVIDER_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);

const MAX_CAPTURED_STDERR_BYTES: usize = 16 * 1024;

#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("failed to spawn external provider '{path}': {source}")]
    SpawnFailed {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("external provider RPC '{method}' timed out after {timeout:?}")]
    Timeout { method: String, timeout: Duration },

    #[error("external provider crashed during '{method}' ({status}): {stderr}")]
    ProcessCrashed {
        method: String,
        status: String,
        stderr: String,
    },

    #[error("external provider protocol error: {0}")]
    ProtocolError(String),

    #[error("external provider RPC error ({code}): {message}")]
    RpcError {
        code: i64,
        message: String,
        data: Option<Value>,
    },

    #[error("no installed external provider handles platform '{platform}'")]
    NotFound { platform: String },

    #[error("external provider I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Capability advertisement returned by `provider.capabilities`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderCapabilities {
    pub name: String,
    pub version: String,
    pub license: String,
    pub supported_platforms: Vec<String>,
    #[serde(default)]
    pub host_requirements: Vec<String>,
    #[serde(default)]
    pub supports_snapshot: bool,
    #[serde(default)]
    pub supports_forward: bool,
    #[serde(default)]
    pub supports_file_sync: bool,
    #[serde(default)]
    pub description: Option<String>,
}

impl ProviderCapabilities {
    /// Returns `true` if `platform` matches any entry in `supported_platforms`
    /// (supporting exact case-insensitive match or `<prefix>/*` wildcard).
    pub fn supports_platform(&self, platform: &str) -> bool {
        let needle = platform.trim().to_ascii_lowercase();
        self.supported_platforms.iter().any(|entry| {
            let pat = entry.trim().to_ascii_lowercase();
            if pat == needle {
                true
            } else if let Some(prefix) = pat.strip_suffix("/*") {
                needle
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
            } else {
                false
            }
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderPortMapping {
    #[serde(default)]
    pub host_ip: Option<String>,
    pub host_port: u16,
    pub guest_port: u16,
    #[serde(default)]
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderMountSpec {
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProviderInstanceCreateRequest {
    pub instance_id: String,
    pub platform: String,
    #[serde(default)]
    pub image_or_firmware_path: Option<String>,
    #[serde(default)]
    pub cpus: Option<u32>,
    #[serde(default)]
    pub memory_mib: Option<u64>,
    #[serde(default)]
    pub ports: Vec<ProviderPortMapping>,
    #[serde(default)]
    pub mounts: Vec<ProviderMountSpec>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default)]
    pub extra: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProviderInstanceInfo {
    pub instance_id: String,
    pub state: String,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub metadata: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProviderExecRequest {
    pub instance_id: String,
    pub cmd: Vec<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProviderExecResult {
    pub exit_code: i32,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProviderForwardRequest {
    pub instance_id: String,
    #[serde(default)]
    pub host_ip: Option<String>,
    #[serde(default)]
    pub host_port: u16,
    pub guest_port: u16,
    #[serde(default)]
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProviderForwardResult {
    pub host_addr: String,
    pub host_port: u16,
    pub guest_port: u16,
    #[serde(default)]
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredProvider {
    pub binary_path: PathBuf,
    pub capabilities: ProviderCapabilities,
}

#[derive(Debug, Deserialize)]
struct JsonRpcResponse {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    result: Option<Value>,
    error: Option<JsonRpcErrorObj>,
}

#[derive(Debug, Deserialize)]
struct JsonRpcErrorObj {
    code: i64,
    message: String,
    #[serde(default)]
    data: Option<Value>,
}

struct ProviderTransport {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr_buf: Arc<std::sync::Mutex<Vec<u8>>>,
    stderr_task: Option<JoinHandle<()>>,
}

impl ProviderTransport {
    fn captured_stderr(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|b| String::from_utf8_lossy(&b).trim().to_string())
            .unwrap_or_default()
    }

    async fn reap_exit_status(&mut self) -> String {
        let Some(child) = self.child.as_mut() else {
            return "already exited".to_string();
        };
        if let Ok(Some(st)) = child.try_wait() {
            return format_exit_status(st);
        }
        match tokio::time::timeout(Duration::from_millis(500), child.wait()).await {
            Ok(Ok(st)) => format_exit_status(st),
            Ok(Err(e)) => format!("wait failed: {e}"),
            Err(_) => {
                let _ = child.kill().await;
                match child.wait().await {
                    Ok(st) => format!("killed after hang ({})", format_exit_status(st)),
                    Err(e) => format!("killed after hang (wait failed: {e})"),
                }
            }
        }
    }

    async fn kill_and_reap(&mut self) {
        self.stdin.take();
        if let Some(mut child) = self.child.take() {
            if let Ok(None) = child.try_wait() {
                let _ = child.kill().await;
            }
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        }
        if let Some(task) = self.stderr_task.take() {
            task.abort();
        }
    }
}

impl Drop for ProviderTransport {
    fn drop(&mut self) {
        self.stdin.take();
        if let Some(mut child) = self.child.take()
            && let Ok(None) = child.try_wait()
        {
            let _ = child.start_kill();
            for _ in 0..10 {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        }
        if let Some(task) = self.stderr_task.take() {
            task.abort();
        }
    }
}

fn format_exit_status(status: std::process::ExitStatus) -> String {
    if let Some(code) = status.code() {
        return format!("exit code {code}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return format!("signal {sig}");
        }
    }
    status.to_string()
}

/// Async JSON-RPC 2.0 over stdio client connected to a single out-of-process provider executable.
pub struct ExternalProviderClient {
    binary_path: PathBuf,
    default_timeout: Duration,
    next_id: AtomicU64,
    transport: Mutex<ProviderTransport>,
}

impl std::fmt::Debug for ExternalProviderClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalProviderClient")
            .field("binary_path", &self.binary_path)
            .field("default_timeout", &self.default_timeout)
            .finish()
    }
}

impl ExternalProviderClient {
    /// Spawns `binary_path` with `args` and establishes a JSON-RPC 2.0 stdio channel.
    /// `kill_on_drop(true)` is always enabled to prevent orphaned provider processes.
    pub fn spawn(
        binary_path: impl Into<PathBuf>,
        args: &[String],
        default_timeout: Duration,
    ) -> Result<Self, ProviderError> {
        let binary_path = binary_path.into();
        let mut cmd = Command::new(&binary_path);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|source| ProviderError::SpawnFailed {
            path: binary_path.clone(),
            source,
        })?;

        let stdin = child.stdin.take().ok_or_else(|| {
            ProviderError::ProtocolError("provider child missing stdin pipe".into())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            ProviderError::ProtocolError("provider child missing stdout pipe".into())
        })?;
        let stderr = child.stderr.take();

        let stderr_buf = Arc::new(std::sync::Mutex::new(Vec::new()));
        let stderr_task = stderr.map(|mut err_pipe| {
            let buf = Arc::clone(&stderr_buf);
            tokio::spawn(async move {
                let mut chunk = [0u8; 1024];
                loop {
                    match err_pipe.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Ok(mut guard) = buf.lock() {
                                if guard.len() + n > MAX_CAPTURED_STDERR_BYTES {
                                    let keep = MAX_CAPTURED_STDERR_BYTES.saturating_sub(n);
                                    let drop_len = guard.len().saturating_sub(keep);
                                    guard.drain(..drop_len);
                                }
                                guard.extend_from_slice(&chunk[..n]);
                            }
                        }
                    }
                }
            })
        });

        Ok(Self {
            binary_path,
            default_timeout: default_timeout.max(Duration::from_millis(50)),
            next_id: AtomicU64::new(1),
            transport: Mutex::new(ProviderTransport {
                child: Some(child),
                stdin: Some(stdin),
                stdout: BufReader::new(stdout),
                stderr_buf,
                stderr_task,
            }),
        })
    }

    pub fn binary_path(&self) -> &Path {
        &self.binary_path
    }

    /// Returns the OS PID of the provider child process if still tracked.
    pub async fn pid(&self) -> Option<u32> {
        let guard = self.transport.lock().await;
        guard.child.as_ref().and_then(Child::id)
    }

    /// Invokes an arbitrary JSON-RPC 2.0 method with a per-call timeout.
    pub async fn call_with_timeout<P: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        params: &P,
        timeout: Duration,
    ) -> Result<R, ProviderError> {
        let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        });
        let mut wire = serde_json::to_string(&payload)
            .map_err(|e| ProviderError::ProtocolError(format!("encode request failed: {e}")))?;
        wire.push('\n');

        let mut guard = self.transport.lock().await;
        let rpc_fut = async {
            {
                let stdin = guard.stdin.as_mut().ok_or_else(|| {
                    ProviderError::ProtocolError("provider stdin already closed".into())
                })?;
                if let Err(err) = stdin.write_all(wire.as_bytes()).await {
                    let status = guard.reap_exit_status().await;
                    let stderr = guard.captured_stderr();
                    return Err(ProviderError::ProcessCrashed {
                        method: method.to_string(),
                        status: format!("{status}; write error: {err}"),
                        stderr,
                    });
                }
                if let Err(err) = stdin.flush().await {
                    let status = guard.reap_exit_status().await;
                    let stderr = guard.captured_stderr();
                    return Err(ProviderError::ProcessCrashed {
                        method: method.to_string(),
                        status: format!("{status}; flush error: {err}"),
                        stderr,
                    });
                }
            }

            let mut line = String::new();
            loop {
                line.clear();
                let n = guard.stdout.read_line(&mut line).await?;
                if n == 0 {
                    let status = guard.reap_exit_status().await;
                    // Give stderr reader a brief moment to flush final lines.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let stderr = guard.captured_stderr();
                    return Err(ProviderError::ProcessCrashed {
                        method: method.to_string(),
                        status,
                        stderr,
                    });
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let resp: JsonRpcResponse = serde_json::from_str(trimmed).map_err(|e| {
                    ProviderError::ProtocolError(format!(
                        "invalid JSON-RPC response from provider for '{method}': {e} (line: {trimmed})"
                    ))
                })?;

                // Ignore server-side notifications (`id == None`) while waiting for our reply.
                let Some(resp_id) = resp.id else {
                    continue;
                };
                if resp_id.as_u64() != Some(req_id) {
                    return Err(ProviderError::ProtocolError(format!(
                        "mismatched JSON-RPC id for '{method}': expected {req_id}, got {resp_id}"
                    )));
                }
                if let Some(err) = resp.error {
                    return Err(ProviderError::RpcError {
                        code: err.code,
                        message: err.message,
                        data: err.data,
                    });
                }
                let val = resp.result.unwrap_or(Value::Null);
                return serde_json::from_value::<R>(val).map_err(|e| {
                    ProviderError::ProtocolError(format!(
                        "failed to decode result for '{method}': {e}"
                    ))
                });
            }
        };

        match tokio::time::timeout(timeout, rpc_fut).await {
            Ok(res) => res,
            Err(_) => {
                warn!(
                    provider = %self.binary_path.display(),
                    method,
                    timeout_ms = timeout.as_millis() as u64,
                    "external provider RPC timed out; terminating hung provider process"
                );
                guard.kill_and_reap().await;
                Err(ProviderError::Timeout {
                    method: method.to_string(),
                    timeout,
                })
            }
        }
    }

    pub async fn capabilities(&self) -> Result<ProviderCapabilities, ProviderError> {
        self.call_with_timeout("provider.capabilities", &json!({}), self.default_timeout)
            .await
    }

    pub async fn instance_create(
        &self,
        req: &ProviderInstanceCreateRequest,
    ) -> Result<ProviderInstanceInfo, ProviderError> {
        self.call_with_timeout("instance.create", req, self.default_timeout)
            .await
    }

    pub async fn instance_start(
        &self,
        instance_id: &str,
    ) -> Result<ProviderInstanceInfo, ProviderError> {
        self.call_with_timeout(
            "instance.start",
            &json!({ "instance_id": instance_id }),
            self.default_timeout,
        )
        .await
    }

    pub async fn instance_stop(
        &self,
        instance_id: &str,
    ) -> Result<ProviderInstanceInfo, ProviderError> {
        self.call_with_timeout(
            "instance.stop",
            &json!({ "instance_id": instance_id }),
            self.default_timeout,
        )
        .await
    }

    pub async fn instance_exec(
        &self,
        req: &ProviderExecRequest,
    ) -> Result<ProviderExecResult, ProviderError> {
        let timeout = req
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.default_timeout);
        self.call_with_timeout("instance.exec", req, timeout).await
    }

    pub async fn instance_forward(
        &self,
        req: &ProviderForwardRequest,
    ) -> Result<ProviderForwardResult, ProviderError> {
        self.call_with_timeout("instance.forward", req, self.default_timeout)
            .await
    }

    pub async fn instance_destroy(&self, instance_id: &str) -> Result<(), ProviderError> {
        let _: Value = self
            .call_with_timeout(
                "instance.destroy",
                &json!({ "instance_id": instance_id }),
                self.default_timeout,
            )
            .await?;
        Ok(())
    }

    /// Gracefully closes stdin and ensures the child process is terminated and reaped (zero zombies).
    pub async fn shutdown(&self) {
        let mut guard = self.transport.lock().await;
        guard.stdin.take();
        if let Some(child) = guard.child.as_mut()
            && tokio::time::timeout(Duration::from_millis(300), child.wait())
                .await
                .is_ok()
        {
            guard.child.take();
            if let Some(task) = guard.stderr_task.take() {
                task.abort();
            }
            return;
        }
        guard.kill_and_reap().await;
    }
}

/// Discovered out-of-process external providers indexed by capability.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExternalProviderRegistry {
    providers: Vec<DiscoveredProvider>,
    probe_errors: Vec<(PathBuf, String)>,
}

impl ExternalProviderRegistry {
    /// Discovers installed `oskit-provider-*` executables across:
    /// 1. `extra_dirs`
    /// 2. `OSKIT_PROVIDER_DIRS`
    /// 3. `<OSKIT_RUNTIME_DIR>/plugins`
    /// 4. Adjacent executable `<prefix>/plugins`
    /// 5. `~/.oskit/runtime/plugins` and `~/.oskit/plugins`
    /// 6. Workspace `.tmp/runtime/plugins`
    pub async fn discover(extra_dirs: &[PathBuf]) -> Self {
        let dirs = default_provider_search_dirs(extra_dirs);
        Self::discover_in_dirs(&dirs, DEFAULT_PROVIDER_DISCOVERY_TIMEOUT).await
    }

    /// Testable discovery entry point scanning only explicit `search_dirs` with `probe_timeout`.
    pub async fn discover_in_dirs(search_dirs: &[PathBuf], probe_timeout: Duration) -> Self {
        let mut seen = HashSet::new();
        let mut candidates = Vec::new();

        for dir in search_dirs {
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.starts_with(PROVIDER_BINARY_PREFIX) {
                    continue;
                }
                if !is_executable_file(&path) {
                    continue;
                }
                let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                if seen.insert(key) {
                    candidates.push(path);
                }
            }
        }

        candidates.sort();

        let mut providers = Vec::new();
        let mut probe_errors = Vec::new();

        for path in candidates {
            match probe_provider_capabilities(&path, probe_timeout).await {
                Ok(capabilities) => {
                    debug!(
                        name = %capabilities.name,
                        version = %capabilities.version,
                        license = %capabilities.license,
                        platforms = ?capabilities.supported_platforms,
                        path = %path.display(),
                        "discovered external provider"
                    );
                    providers.push(DiscoveredProvider {
                        binary_path: path,
                        capabilities,
                    });
                }
                Err(err) => {
                    warn!(
                        path = %path.display(),
                        error = %err,
                        "external provider capability probe failed"
                    );
                    probe_errors.push((path, err.to_string()));
                }
            }
        }

        Self {
            providers,
            probe_errors,
        }
    }

    pub fn providers(&self) -> &[DiscoveredProvider] {
        &self.providers
    }

    pub fn probe_errors(&self) -> &[(PathBuf, String)] {
        &self.probe_errors
    }

    pub fn find_for_platform(&self, platform: &str) -> Option<&DiscoveredProvider> {
        self.providers
            .iter()
            .find(|p| p.capabilities.supports_platform(platform))
    }

    pub fn spawn_for_platform(
        &self,
        platform: &str,
        timeout: Duration,
    ) -> Result<ExternalProviderClient, ProviderError> {
        let provider = self
            .find_for_platform(platform)
            .ok_or_else(|| ProviderError::NotFound {
                platform: platform.to_string(),
            })?;
        ExternalProviderClient::spawn(&provider.binary_path, &[], timeout)
    }
}

async fn probe_provider_capabilities(
    path: &Path,
    timeout: Duration,
) -> Result<ProviderCapabilities, ProviderError> {
    let client = ExternalProviderClient::spawn(path, &[], timeout)?;
    let res = client.capabilities().await;
    client.shutdown().await;
    res
}

fn default_provider_search_dirs(extra_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push = |p: PathBuf| {
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    };

    for d in extra_dirs {
        push(d.clone());
    }
    if let Some(raw) = env::var_os("OSKIT_PROVIDER_DIRS") {
        for p in env::split_paths(&raw) {
            if !p.as_os_str().is_empty() {
                push(p);
            }
        }
    }
    if let Some(rt) = env::var_os("OSKIT_RUNTIME_DIR") {
        push(PathBuf::from(rt).join("plugins"));
    }
    if let Ok(exe) = env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        push(exe_dir.join("plugins"));
        if let Some(prefix) = exe_dir.parent() {
            push(prefix.join("plugins"));
        }
    }
    if let Some(home) = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
    {
        push(home.join(".oskit").join("runtime").join("plugins"));
        push(home.join(".oskit").join("plugins"));
    }
    if let Ok(cwd) = env::current_dir() {
        for anc in cwd.ancestors().take(4) {
            push(anc.join(".tmp").join("runtime").join("plugins"));
        }
    }
    dirs
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn test_tmp_dir(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/scratch/test-provider")
            .join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_executable_script(path: &Path, script: &str) {
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn mock_provider_script() -> &'static str {
        r#"#!/usr/bin/env python3
import json, sys, time

instances = {}

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    req = json.loads(raw)
    rid = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}

    if method == "provider.capabilities":
        res = {
            "name": "mock-simctl",
            "version": "0.1.0",
            "license": "Apache-2.0",
            "supported_platforms": ["ios/simulator", "harmonyos/*"],
            "host_requirements": ["macos"],
            "supports_snapshot": False,
            "supports_forward": True,
            "supports_file_sync": True,
            "description": "Mock external provider for integration tests",
        }
    elif method == "instance.create":
        iid = params["instance_id"]
        instances[iid] = {"state": "created", "platform": params["platform"]}
        res = {
            "instance_id": iid,
            "state": "created",
            "ready": False,
            "endpoint": None,
            "device_id": "UDID-MOCK-001",
            "metadata": {"platform": params["platform"]},
        }
    elif method == "instance.start":
        iid = params["instance_id"]
        instances[iid]["state"] = "running"
        res = {
            "instance_id": iid,
            "state": "running",
            "ready": True,
            "endpoint": "simctl://UDID-MOCK-001",
            "device_id": "UDID-MOCK-001",
            "metadata": {},
        }
    elif method == "instance.exec":
        cmd = params.get("cmd", [])
        if cmd == ["__hang__"]:
            time.sleep(10)
        if cmd == ["__crash__"]:
            sys.stderr.write("fatal: simulated provider crash\n")
            sys.stderr.flush()
            sys.exit(137)
        res = {
            "exit_code": 0,
            "stdout": "exec:" + " ".join(cmd),
            "stderr": "",
        }
    elif method == "instance.forward":
        res = {
            "host_addr": params.get("host_ip") or "127.0.0.1",
            "host_port": params.get("host_port") or 18710,
            "guest_port": params["guest_port"],
            "protocol": params.get("protocol") or "tcp",
        }
    elif method == "instance.stop":
        iid = params["instance_id"]
        instances[iid]["state"] = "stopped"
        res = {
            "instance_id": iid,
            "state": "stopped",
            "ready": False,
            "endpoint": None,
            "device_id": "UDID-MOCK-001",
            "metadata": {},
        }
    elif method == "instance.destroy":
        iid = params["instance_id"]
        instances.pop(iid, None)
        res = {"destroyed": True}
    else:
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}}), flush=True)
        continue

    print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}), flush=True)
"#
    }

    #[tokio::test]
    async fn external_provider_full_lifecycle_and_discovery() {
        let dir = test_tmp_dir("lifecycle");
        let bin = dir.join("oskit-provider-mocksim");
        write_executable_script(&bin, mock_provider_script());

        // Non-matching executable must be ignored.
        let ignored = dir.join("other-tool");
        write_executable_script(&ignored, "#!/bin/sh\nexit 1\n");

        let registry =
            ExternalProviderRegistry::discover_in_dirs(std::slice::from_ref(&dir), Duration::from_secs(5))
                .await;
        assert_eq!(registry.providers().len(), 1);
        assert!(registry.probe_errors().is_empty());

        let found = registry.find_for_platform("ios/simulator").expect("ios/simulator");
        assert_eq!(found.capabilities.name, "mock-simctl");
        assert_eq!(found.capabilities.license, "Apache-2.0");
        assert!(registry.find_for_platform("harmonyos/arm64").is_some());
        assert!(registry.find_for_platform("ios/arm64").is_none());

        let client = registry
            .spawn_for_platform("ios/simulator", Duration::from_secs(5))
            .expect("spawn provider");

        let caps = client.capabilities().await.unwrap();
        assert_eq!(caps.name, "mock-simctl");

        let created = client
            .instance_create(&ProviderInstanceCreateRequest {
                instance_id: "sim-01".into(),
                platform: "ios/simulator".into(),
                cpus: Some(4),
                memory_mib: Some(4096),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(created.state, "created");
        assert_eq!(created.device_id.as_deref(), Some("UDID-MOCK-001"));

        let started = client.instance_start("sim-01").await.unwrap();
        assert!(started.ready);
        assert_eq!(started.state, "running");

        let exec_res = client
            .instance_exec(&ProviderExecRequest {
                instance_id: "sim-01".into(),
                cmd: vec!["uname".into(), "-a".into()],
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(exec_res.exit_code, 0);
        assert_eq!(exec_res.stdout, "exec:uname -a");

        let fwd = client
            .instance_forward(&ProviderForwardRequest {
                instance_id: "sim-01".into(),
                host_ip: Some("127.0.0.1".into()),
                host_port: 15555,
                guest_port: 5555,
                protocol: Some("tcp".into()),
            })
            .await
            .unwrap();
        assert_eq!(fwd.host_port, 15555);
        assert_eq!(fwd.guest_port, 5555);

        let stopped = client.instance_stop("sim-01").await.unwrap();
        assert_eq!(stopped.state, "stopped");

        client.instance_destroy("sim-01").await.unwrap();
        client.shutdown().await;

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn external_provider_handles_crash_and_timeout_without_zombies() {
        let dir = test_tmp_dir("faults");
        let bin = dir.join("oskit-provider-faulty");
        write_executable_script(&bin, mock_provider_script());

        // 1. Mid-RPC crash (exit 137): client returns ProcessCrashed and reaps child cleanly.
        let crash_client =
            ExternalProviderClient::spawn(&bin, &[], Duration::from_secs(5)).unwrap();
        let crash_pid = crash_client.pid().await.unwrap();
        let err = crash_client
            .instance_exec(&ProviderExecRequest {
                instance_id: "c1".into(),
                cmd: vec!["__crash__".into()],
                ..Default::default()
            })
            .await
            .unwrap_err();
        match err {
            ProviderError::ProcessCrashed {
                method,
                status,
                stderr,
            } => {
                assert_eq!(method, "instance.exec");
                assert!(status.contains("137"), "expected exit 137 in '{status}'");
                assert!(
                    stderr.contains("simulated provider crash"),
                    "expected stderr diagnostics, got '{stderr}'"
                );
            }
            other => panic!("expected ProcessCrashed, got {other:?}"),
        }
        crash_client.shutdown().await;
        // Verify process is fully reaped (no zombie in /proc/<pid>/stat).
        #[cfg(target_os = "linux")]
        {
            let proc_stat = PathBuf::from(format!("/proc/{crash_pid}/stat"));
            assert!(
                !proc_stat.exists(),
                "crashed provider pid {crash_pid} should be reaped with no zombie left"
            );
        }

        // 2. Per-RPC timeout: hung provider is killed and reaped cleanly.
        let timeout_client =
            ExternalProviderClient::spawn(&bin, &[], Duration::from_secs(5)).unwrap();
        let hang_pid = timeout_client.pid().await.unwrap();
        let err = timeout_client
            .instance_exec(&ProviderExecRequest {
                instance_id: "t1".into(),
                cmd: vec!["__hang__".into()],
                timeout_ms: Some(150),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, ProviderError::Timeout { ref method, .. } if method == "instance.exec"),
            "expected Timeout, got {err:?}"
        );
        timeout_client.shutdown().await;
        #[cfg(target_os = "linux")]
        {
            let proc_stat = PathBuf::from(format!("/proc/{hang_pid}/stat"));
            assert!(
                !proc_stat.exists(),
                "timed-out provider pid {hang_pid} should be killed and reaped"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
