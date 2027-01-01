//! Pure Apache-2.0 out-of-process OSKit External Runtime Provider for macOS CoreSimulator
//! (`xcrun simctl`).
//!
//! Communicates via newline-delimited JSON-RPC 2.0 over stdin/stdout, matching the contract
//! defined in `crates/oskit-vmm/src/provider.rs`.
//!
//! Modes:
//! - Default (macOS host with Xcode): wraps `xcrun simctl` (`create`/`clone`, `boot` +
//!   `bootstatus -b`, `spawn`, `shutdown`, `delete`).
//! - Mock self-test mode (`--mock` or `OSKIT_SIMCTL_MOCK=1`): exercises the full JSON-RPC 2.0
//!   lifecycle state machine (`created -> running -> stopped -> destroyed`) on any OS without
//!   requiring macOS or Xcode.

use std::collections::{HashMap, HashSet};
use std::env;
use std::io::{self, BufRead, BufReader, Write};
use std::process::{Command, ExitCode};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const PROVIDER_NAME: &str = "simctl";
const PROVIDER_VERSION: &str = env!("CARGO_PKG_VERSION");
const PROVIDER_LICENSE: &str = "Apache-2.0";
const SUPPORTED_PLATFORM: &str = "ios/simulator";
const HOST_REQUIREMENT: &str = "macOS with Xcode (xcrun simctl)";
const DEFAULT_SIMCTL_DEVICE_TYPE: &str = "com.apple.CoreSimulator.SimDeviceType.iPhone-15";

const ERR_PARSE_ERROR: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_SIMCTL_FAILED: i64 = -32001;
const ERR_UNSUPPORTED_PLATFORM: i64 = -32002;
const ERR_HOST_UNSUPPORTED: i64 = -32003;
const ERR_INSTANCE_NOT_FOUND: i64 = -32004;
const ERR_INVALID_STATE: i64 = -32005;

// ---------------------------------------------------------------------------
// Wire types aligned 1:1 with `crates/oskit-vmm/src/provider.rs`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ProviderCapabilities {
    name: String,
    version: String,
    license: String,
    supported_platforms: Vec<String>,
    #[serde(default)]
    host_requirements: Vec<String>,
    #[serde(default)]
    supports_snapshot: bool,
    #[serde(default)]
    supports_forward: bool,
    #[serde(default)]
    supports_file_sync: bool,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ProviderPortMapping {
    #[serde(default)]
    host_ip: Option<String>,
    host_port: u16,
    guest_port: u16,
    #[serde(default)]
    protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ProviderMountSpec {
    source: String,
    target: String,
    #[serde(default)]
    read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
struct ProviderInstanceCreateRequest {
    instance_id: String,
    platform: String,
    #[serde(default)]
    image_or_firmware_path: Option<String>,
    #[serde(default)]
    cpus: Option<u32>,
    #[serde(default)]
    memory_mib: Option<u64>,
    #[serde(default)]
    ports: Vec<ProviderPortMapping>,
    #[serde(default)]
    mounts: Vec<ProviderMountSpec>,
    #[serde(default)]
    env: Vec<(String, String)>,
    #[serde(default)]
    extra: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
struct ProviderInstanceInfo {
    instance_id: String,
    state: String,
    #[serde(default)]
    ready: bool,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    metadata: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
struct ProviderExecRequest {
    instance_id: String,
    cmd: Vec<String>,
    #[serde(default)]
    env: Vec<(String, String)>,
    #[serde(default)]
    workdir: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
struct ProviderExecResult {
    exit_code: i32,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
struct ProviderForwardRequest {
    instance_id: String,
    #[serde(default)]
    host_ip: Option<String>,
    #[serde(default)]
    host_port: u16,
    guest_port: u16,
    #[serde(default)]
    protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
struct ProviderForwardResult {
    host_addr: String,
    host_port: u16,
    guest_port: u16,
    #[serde(default)]
    protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

#[derive(Debug, Deserialize)]
struct InstanceIdParams {
    instance_id: String,
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcErrorObj {
    code: i64,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcErrorObj>,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcErrorObj {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

#[derive(Debug)]
struct RpcFailure {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcFailure {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    fn with_data(code: i64, message: impl Into<String>, data: Value) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(data),
        }
    }
}

// ---------------------------------------------------------------------------
// Instance state machine & backend abstraction
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstanceState {
    Created,
    Running,
    Stopped,
}

impl InstanceState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Running => "running",
            Self::Stopped => "stopped",
        }
    }
}

#[derive(Debug, Clone)]
struct ManagedInstance {
    instance_id: String,
    platform: String,
    device_id: String,
    device_name: String,
    cloned_from: Option<String>,
    state: InstanceState,
    env: Vec<(String, String)>,
    ports: Vec<ProviderPortMapping>,
}

impl ManagedInstance {
    fn to_info(&self, mode: &str) -> ProviderInstanceInfo {
        let ready = self.state == InstanceState::Running;
        let endpoint = if ready {
            Some(format!("simctl://{}", self.device_id))
        } else {
            None
        };
        let mut meta = json!({
            "platform": self.platform,
            "mode": mode,
            "device_name": self.device_name,
            "shared_host_loopback": true,
        });
        if let Some(ref base) = self.cloned_from {
            meta["cloned_from"] = json!(base);
        }
        if !self.ports.is_empty() {
            meta["ports"] = json!(self.ports);
        }
        ProviderInstanceInfo {
            instance_id: self.instance_id.clone(),
            state: self.state.as_str().to_string(),
            ready,
            endpoint,
            device_id: Some(self.device_id.clone()),
            metadata: meta,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeMode {
    Simctl,
    Mock,
}

impl RuntimeMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Simctl => "simctl",
            Self::Mock => "mock",
        }
    }
}

struct ProviderServer {
    mode: RuntimeMode,
    next_mock_seq: u64,
    instances: HashMap<String, ManagedInstance>,
    destroyed_ids: HashSet<String>,
}

impl ProviderServer {
    fn new(mode: RuntimeMode) -> Self {
        Self {
            mode,
            next_mock_seq: 1,
            instances: HashMap::new(),
            destroyed_ids: HashSet::new(),
        }
    }

    fn capabilities(&self) -> ProviderCapabilities {
        let description = match self.mode {
            RuntimeMode::Simctl => {
                "Pure Apache-2.0 out-of-process iOS Simulator provider wrapping macOS xcrun simctl"
            }
            RuntimeMode::Mock => {
                "Pure Apache-2.0 out-of-process iOS Simulator provider (mock self-test mode)"
            }
        };
        ProviderCapabilities {
            name: PROVIDER_NAME.to_string(),
            version: PROVIDER_VERSION.to_string(),
            license: PROVIDER_LICENSE.to_string(),
            supported_platforms: vec![SUPPORTED_PLATFORM.to_string()],
            host_requirements: vec![HOST_REQUIREMENT.to_string()],
            supports_snapshot: false,
            supports_forward: true,
            supports_file_sync: false,
            description: Some(description.to_string()),
        }
    }

    fn handle_line(&mut self, line: &str) -> Option<JsonRpcResponse> {
        let req: JsonRpcRequest = match serde_json::from_str(line) {
            Ok(req) => req,
            Err(err) => {
                return Some(JsonRpcResponse::err(
                    Value::Null,
                    ERR_PARSE_ERROR,
                    format!("invalid JSON payload: {err}"),
                    None,
                ));
            }
        };

        // Per JSON-RPC 2.0, notifications omit `id` and expect no reply.
        let id = req.id?;

        if let Some(ref version) = req.jsonrpc
            && version != "2.0"
        {
            return Some(JsonRpcResponse::err(
                id,
                ERR_INVALID_REQUEST,
                format!("unsupported jsonrpc version '{version}', expected '2.0'"),
                None,
            ));
        }

        let Some(method) = req.method else {
            return Some(JsonRpcResponse::err(
                id,
                ERR_INVALID_REQUEST,
                "missing JSON-RPC method",
                None,
            ));
        };

        match self.dispatch(&method, req.params) {
            Ok(val) => Some(JsonRpcResponse::ok(id, val)),
            Err(err) => Some(JsonRpcResponse::err(id, err.code, err.message, err.data)),
        }
    }

    fn dispatch(&mut self, method: &str, params: Value) -> Result<Value, RpcFailure> {
        match method {
            "provider.capabilities" => serde_json::to_value(self.capabilities())
                .map_err(|e| RpcFailure::new(ERR_SIMCTL_FAILED, e.to_string())),
            "instance.create" => {
                let req: ProviderInstanceCreateRequest = parse_params(params)?;
                let info = self.instance_create(req)?;
                to_json_value(info)
            }
            "instance.start" => {
                let req: InstanceIdParams = parse_params(params)?;
                let info = self.instance_start(&req.instance_id)?;
                to_json_value(info)
            }
            "instance.exec" => {
                let req: ProviderExecRequest = parse_params(params)?;
                let res = self.instance_exec(req)?;
                to_json_value(res)
            }
            "instance.stop" => {
                let req: InstanceIdParams = parse_params(params)?;
                let info = self.instance_stop(&req.instance_id)?;
                to_json_value(info)
            }
            "instance.forward" => {
                let req: ProviderForwardRequest = parse_params(params)?;
                let res = self.instance_forward(req)?;
                to_json_value(res)
            }
            "instance.destroy" => {
                let req: InstanceIdParams = parse_params(params)?;
                let res = self.instance_destroy(&req.instance_id)?;
                Ok(res)
            }
            other => Err(RpcFailure::new(
                ERR_METHOD_NOT_FOUND,
                format!("method not found: {other}"),
            )),
        }
    }

    fn instance_create(
        &mut self,
        req: ProviderInstanceCreateRequest,
    ) -> Result<ProviderInstanceInfo, RpcFailure> {
        let instance_id = req.instance_id.trim().to_string();
        if instance_id.is_empty() {
            return Err(RpcFailure::new(
                ERR_INVALID_PARAMS,
                "instance_id must not be empty",
            ));
        }
        let platform_norm = req.platform.trim().to_ascii_lowercase();
        if platform_norm != SUPPORTED_PLATFORM {
            return Err(RpcFailure::new(
                ERR_UNSUPPORTED_PLATFORM,
                format!(
                    "unsupported platform '{}'; simctl provider only supports '{}'",
                    req.platform, SUPPORTED_PLATFORM
                ),
            ));
        }
        if self.instances.contains_key(&instance_id) {
            return Err(RpcFailure::new(
                ERR_INVALID_STATE,
                format!("instance '{instance_id}' already exists"),
            ));
        }

        let extra_obj = req.extra.as_object();
        let device_name = extra_obj
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("oskit-sim-{instance_id}"));

        let clone_from = extra_obj
            .and_then(|m| m.get("clone_from").or_else(|| m.get("base_device")))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                req.image_or_firmware_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            });

        let device_type = extra_obj
            .and_then(|m| m.get("device_type"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let runtime = extra_obj
            .and_then(|m| m.get("runtime"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let device_id = match self.mode {
            RuntimeMode::Mock => {
                let seq = self.next_mock_seq;
                self.next_mock_seq += 1;
                format_mock_udid(seq, &instance_id)
            }
            RuntimeMode::Simctl => {
                ensure_macos_host()?;
                if let Some(ref base_udid) = clone_from {
                    simctl_clone(base_udid, &device_name)?
                } else {
                    let chosen_type =
                        device_type.unwrap_or_else(|| DEFAULT_SIMCTL_DEVICE_TYPE.to_string());
                    simctl_create(&device_name, &chosen_type, runtime.as_deref())?
                }
            }
        };

        self.destroyed_ids.remove(&instance_id);
        let inst = ManagedInstance {
            instance_id: instance_id.clone(),
            platform: SUPPORTED_PLATFORM.to_string(),
            device_id,
            device_name,
            cloned_from: clone_from,
            state: InstanceState::Created,
            env: req.env,
            ports: req.ports,
        };
        let info = inst.to_info(self.mode.as_str());
        self.instances.insert(instance_id, inst);
        Ok(info)
    }

    fn instance_start(&mut self, instance_id: &str) -> Result<ProviderInstanceInfo, RpcFailure> {
        let mode = self.mode;
        let inst = self.get_instance_mut(instance_id)?;
        if inst.state == InstanceState::Running {
            return Ok(inst.to_info(mode.as_str()));
        }

        if mode == RuntimeMode::Simctl {
            ensure_macos_host()?;
            simctl_boot(&inst.device_id)?;
            simctl_bootstatus(&inst.device_id)?;
        }

        inst.state = InstanceState::Running;
        Ok(inst.to_info(mode.as_str()))
    }

    fn instance_exec(&self, req: ProviderExecRequest) -> Result<ProviderExecResult, RpcFailure> {
        if req.cmd.is_empty() {
            return Err(RpcFailure::new(
                ERR_INVALID_PARAMS,
                "exec cmd must contain at least one argument",
            ));
        }
        let inst = self.get_instance(&req.instance_id)?;
        if inst.state != InstanceState::Running {
            return Err(RpcFailure::new(
                ERR_INVALID_STATE,
                format!(
                    "instance '{}' is in state '{}', expected 'running' for instance.exec",
                    inst.instance_id,
                    inst.state.as_str()
                ),
            ));
        }

        let mut merged_env = inst.env.clone();
        for (k, v) in req.env {
            if let Some(existing) = merged_env.iter_mut().find(|(ek, _)| ek == &k) {
                existing.1 = v;
            } else {
                merged_env.push((k, v));
            }
        }

        match self.mode {
            RuntimeMode::Mock => Ok(mock_exec(
                &inst.device_id,
                &req.cmd,
                &merged_env,
                req.workdir.as_deref(),
            )),
            RuntimeMode::Simctl => {
                ensure_macos_host()?;
                simctl_spawn(
                    &inst.device_id,
                    &req.cmd,
                    &merged_env,
                    req.workdir.as_deref(),
                )
            }
        }
    }

    fn instance_stop(&mut self, instance_id: &str) -> Result<ProviderInstanceInfo, RpcFailure> {
        let mode = self.mode;
        let inst = self.get_instance_mut(instance_id)?;
        if inst.state == InstanceState::Stopped {
            return Ok(inst.to_info(mode.as_str()));
        }

        if mode == RuntimeMode::Simctl {
            ensure_macos_host()?;
            simctl_shutdown(&inst.device_id, true)?;
        }

        inst.state = InstanceState::Stopped;
        Ok(inst.to_info(mode.as_str()))
    }

    fn instance_forward(
        &self,
        req: ProviderForwardRequest,
    ) -> Result<ProviderForwardResult, RpcFailure> {
        if req.guest_port == 0 {
            return Err(RpcFailure::new(
                ERR_INVALID_PARAMS,
                "guest_port must be non-zero",
            ));
        }
        let inst = self.get_instance(&req.instance_id)?;
        let host_addr = req
            .host_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1")
            .to_string();
        let protocol = req
            .protocol
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        let host_port = if req.host_port == 0 {
            req.guest_port
        } else {
            req.host_port
        };
        let note = if host_port == req.guest_port {
            format!(
                "CoreSimulator device '{}' shares the macOS host loopback interface ({host_addr}:{guest_port}/{protocol}); no NAT tunnel is required",
                inst.device_id,
                guest_port = req.guest_port
            )
        } else {
            format!(
                "CoreSimulator device '{}' shares the macOS host loopback interface directly on port {}; requested host_port {} is recorded for caller compatibility",
                inst.device_id, req.guest_port, host_port
            )
        };

        Ok(ProviderForwardResult {
            host_addr,
            host_port,
            guest_port: req.guest_port,
            protocol,
            note: Some(note),
        })
    }

    fn instance_destroy(&mut self, instance_id: &str) -> Result<Value, RpcFailure> {
        let Some(inst) = self.instances.remove(instance_id) else {
            let already_destroyed = self.destroyed_ids.contains(instance_id);
            return Ok(json!({
                "instance_id": instance_id,
                "state": "destroyed",
                "destroyed": true,
                "already_absent": !already_destroyed,
            }));
        };

        if self.mode == RuntimeMode::Simctl {
            ensure_macos_host()?;
            // Shutdown first, ignoring already-shutdown devices, then delete.
            let _ = simctl_shutdown(&inst.device_id, true);
            simctl_delete(&inst.device_id)?;
        }

        self.destroyed_ids.insert(inst.instance_id.clone());
        Ok(json!({
            "instance_id": inst.instance_id,
            "device_id": inst.device_id,
            "state": "destroyed",
            "destroyed": true,
        }))
    }

    fn get_instance(&self, instance_id: &str) -> Result<&ManagedInstance, RpcFailure> {
        if let Some(inst) = self.instances.get(instance_id) {
            Ok(inst)
        } else if self.destroyed_ids.contains(instance_id) {
            Err(RpcFailure::new(
                ERR_INVALID_STATE,
                format!("instance '{instance_id}' has already been destroyed"),
            ))
        } else {
            Err(RpcFailure::new(
                ERR_INSTANCE_NOT_FOUND,
                format!("instance '{instance_id}' not found"),
            ))
        }
    }

    fn get_instance_mut(&mut self, instance_id: &str) -> Result<&mut ManagedInstance, RpcFailure> {
        if self.instances.contains_key(instance_id) {
            Ok(self.instances.get_mut(instance_id).expect("checked"))
        } else if self.destroyed_ids.contains(instance_id) {
            Err(RpcFailure::new(
                ERR_INVALID_STATE,
                format!("instance '{instance_id}' has already been destroyed"),
            ))
        } else {
            Err(RpcFailure::new(
                ERR_INSTANCE_NOT_FOUND,
                format!("instance '{instance_id}' not found"),
            ))
        }
    }
}

fn parse_params<T: for<'de> Deserialize<'de>>(params: Value) -> Result<T, RpcFailure> {
    serde_json::from_value(params)
        .map_err(|e| RpcFailure::new(ERR_INVALID_PARAMS, format!("invalid params: {e}")))
}

fn to_json_value<T: Serialize>(value: T) -> Result<Value, RpcFailure> {
    serde_json::to_value(value)
        .map_err(|e| RpcFailure::new(ERR_SIMCTL_FAILED, format!("serialize response failed: {e}")))
}

fn format_mock_udid(seq: u64, instance_id: &str) -> String {
    // Simple deterministic FNV-1a 48-bit suffix for reproducible mock UDIDs.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in instance_id.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let tail = hash & 0x0000_ffff_ffff_ffff;
    format!("00000000-{seq:04X}-4000-8000-{tail:012X}")
}

fn mock_exec(
    device_id: &str,
    cmd: &[String],
    env: &[(String, String)],
    workdir: Option<&str>,
) -> ProviderExecResult {
    match cmd[0].as_str() {
        "echo" => ProviderExecResult {
            exit_code: 0,
            stdout: format!("{}\n", cmd[1..].join(" ")),
            stderr: String::new(),
        },
        "false" => ProviderExecResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: String::new(),
        },
        "pwd" => ProviderExecResult {
            exit_code: 0,
            stdout: format!("{}\n", workdir.unwrap_or("/")),
            stderr: String::new(),
        },
        "env" => {
            let mut out = String::new();
            for (k, v) in env {
                out.push_str(&format!("{k}={v}\n"));
            }
            ProviderExecResult {
                exit_code: 0,
                stdout: out,
                stderr: String::new(),
            }
        }
        _ => ProviderExecResult {
            exit_code: 0,
            stdout: format!("[simctl-mock:{device_id}] {}\n", cmd.join(" ")),
            stderr: String::new(),
        },
    }
}

// ---------------------------------------------------------------------------
// macOS `xcrun simctl` command wrappers
// ---------------------------------------------------------------------------

fn ensure_macos_host() -> Result<(), RpcFailure> {
    if cfg!(target_os = "macos") {
        Ok(())
    } else {
        Err(RpcFailure::new(
            ERR_HOST_UNSUPPORTED,
            "xcrun simctl requires a macOS host with Xcode installed (use --mock or OSKIT_SIMCTL_MOCK=1 for self-test mode)",
        ))
    }
}

fn run_simctl(args: &[&str]) -> Result<std::process::Output, RpcFailure> {
    let mut cmd = Command::new("xcrun");
    cmd.arg("simctl").args(args);
    cmd.output().map_err(|e| {
        RpcFailure::new(
            ERR_SIMCTL_FAILED,
            format!("failed to invoke 'xcrun simctl {}': {e}", args.join(" ")),
        )
    })
}

fn simctl_create(
    device_name: &str,
    device_type: &str,
    runtime: Option<&str>,
) -> Result<String, RpcFailure> {
    let mut args = vec!["create", device_name, device_type];
    if let Some(rt) = runtime {
        args.push(rt);
    }
    let output = run_simctl(&args)?;
    if !output.status.success() {
        return Err(simctl_command_error("create", &output));
    }
    let udid = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if udid.is_empty() {
        return Err(RpcFailure::new(
            ERR_SIMCTL_FAILED,
            "xcrun simctl create returned empty UDID",
        ));
    }
    Ok(udid)
}

fn simctl_clone(base_udid: &str, device_name: &str) -> Result<String, RpcFailure> {
    let output = run_simctl(&["clone", base_udid, device_name])?;
    if !output.status.success() {
        return Err(simctl_command_error("clone", &output));
    }
    let udid = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if udid.is_empty() {
        return Err(RpcFailure::new(
            ERR_SIMCTL_FAILED,
            "xcrun simctl clone returned empty UDID",
        ));
    }
    Ok(udid)
}

fn simctl_boot(udid: &str) -> Result<(), RpcFailure> {
    let output = run_simctl(&["boot", udid])?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("current state: Booted") {
        return Ok(());
    }
    Err(simctl_command_error("boot", &output))
}

fn simctl_bootstatus(udid: &str) -> Result<(), RpcFailure> {
    let output = run_simctl(&["bootstatus", udid, "-b"])?;
    if output.status.success() {
        return Ok(());
    }
    Err(simctl_command_error("bootstatus", &output))
}

fn simctl_spawn(
    udid: &str,
    cmd_args: &[String],
    env: &[(String, String)],
    workdir: Option<&str>,
) -> Result<ProviderExecResult, RpcFailure> {
    let mut cmd = Command::new("xcrun");
    cmd.arg("simctl").arg("spawn").arg(udid).args(cmd_args);
    for (k, v) in env {
        cmd.env(format!("SIMCTL_CHILD_{k}"), v);
    }
    if let Some(dir) = workdir
        && !dir.trim().is_empty()
    {
        cmd.current_dir(dir);
    }
    let output = cmd.output().map_err(|e| {
        RpcFailure::new(
            ERR_SIMCTL_FAILED,
            format!("failed to invoke 'xcrun simctl spawn {udid}': {e}"),
        )
    })?;
    Ok(ProviderExecResult {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn simctl_shutdown(udid: &str, ignore_already_shutdown: bool) -> Result<(), RpcFailure> {
    let output = run_simctl(&["shutdown", udid])?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if ignore_already_shutdown
        && (stderr.contains("current state: Shutdown") || stderr.contains("Invalid device"))
    {
        return Ok(());
    }
    Err(simctl_command_error("shutdown", &output))
}

fn simctl_delete(udid: &str) -> Result<(), RpcFailure> {
    let output = run_simctl(&["delete", udid])?;
    if output.status.success() {
        return Ok(());
    }
    Err(simctl_command_error("delete", &output))
}

fn simctl_command_error(subcmd: &str, output: &std::process::Output) -> RpcFailure {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if !stderr.is_empty() { stderr } else { stdout };
    RpcFailure::with_data(
        ERR_SIMCTL_FAILED,
        format!(
            "xcrun simctl {subcmd} failed (exit {:?}): {detail}",
            output.status.code()
        ),
        json!({
            "subcommand": subcmd,
            "exit_code": output.status.code(),
        }),
    )
}

// ---------------------------------------------------------------------------
// CLI parsing & stdio loop
// ---------------------------------------------------------------------------

fn env_flag_enabled(name: &str) -> bool {
    env::var(name)
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn parse_cli_args(args: &[String]) -> Result<Option<RuntimeMode>, String> {
    let mut mock = env_flag_enabled("OSKIT_SIMCTL_MOCK");
    for arg in args.iter().skip(1) {
        match arg.as_str() {
            "--mock" => mock = true,
            "-h" | "--help" => {
                println!(
                    "oskit-provider-simctl {PROVIDER_VERSION}\n\
                     Pure Apache-2.0 OSKit External Runtime Provider for macOS CoreSimulator (xcrun simctl).\n\n\
                     USAGE:\n  oskit-provider-simctl [--mock]\n\n\
                     OPTIONS:\n  --mock       Run in platform-independent mock mode (also via OSKIT_SIMCTL_MOCK=1)\n  -V, --version Print version information\n  -h, --help    Print help information"
                );
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("oskit-provider-simctl {PROVIDER_VERSION}");
                return Ok(None);
            }
            other => {
                return Err(format!("unknown argument '{other}' (use --help for usage)"));
            }
        }
    }
    Ok(Some(if mock {
        RuntimeMode::Mock
    } else {
        RuntimeMode::Simctl
    }))
}

fn serve_stdio<R: BufRead, W: Write>(
    mode: RuntimeMode,
    mut reader: R,
    mut writer: W,
) -> io::Result<()> {
    let mut server = ProviderServer::new(mode);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = server.handle_line(trimmed) {
            let encoded = serde_json::to_string(&resp)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            writer.write_all(encoded.as_bytes())?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mode = match parse_cli_args(&args) {
        Ok(Some(mode)) => mode,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = stdout.lock();

    if let Err(err) = serve_stdio(mode, reader, writer) {
        eprintln!("oskit-provider-simctl I/O error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call_server(server: &mut ProviderServer, id: u64, method: &str, params: Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let resp = server
            .handle_line(&req.to_string())
            .expect("request with id must yield response");
        serde_json::to_value(resp).unwrap()
    }

    #[test]
    fn unit_mock_state_machine_and_error_handling() {
        let mut server = ProviderServer::new(RuntimeMode::Mock);

        // 1. capabilities
        let caps_resp = call_server(&mut server, 1, "provider.capabilities", json!({}));
        let caps: ProviderCapabilities =
            serde_json::from_value(caps_resp["result"].clone()).unwrap();
        assert_eq!(caps.name, "simctl");
        assert_eq!(caps.license, "Apache-2.0");
        assert_eq!(caps.supported_platforms, vec!["ios/simulator"]);
        assert_eq!(
            caps.host_requirements,
            vec!["macOS with Xcode (xcrun simctl)"]
        );
        assert!(caps.supports_forward);

        // 2. unsupported platform rejected
        let bad_plat = call_server(
            &mut server,
            2,
            "instance.create",
            json!({
                "instance_id": "bad-1",
                "platform": "android/amd64",
            }),
        );
        assert_eq!(bad_plat["error"]["code"], ERR_UNSUPPORTED_PLATFORM);

        // 3. create -> created
        let created_resp = call_server(
            &mut server,
            3,
            "instance.create",
            json!({
                "instance_id": "sim-unit-1",
                "platform": "ios/simulator",
                "env": [["CI", "1"]],
                "extra": { "clone_from": "BASE-UDID-001" }
            }),
        );
        let created: ProviderInstanceInfo =
            serde_json::from_value(created_resp["result"].clone()).unwrap();
        assert_eq!(created.instance_id, "sim-unit-1");
        assert_eq!(created.state, "created");
        assert!(!created.ready);
        assert!(created.device_id.is_some());
        assert_eq!(created.metadata["cloned_from"], "BASE-UDID-001");

        // 4. exec before start must fail with invalid state
        let early_exec = call_server(
            &mut server,
            4,
            "instance.exec",
            json!({
                "instance_id": "sim-unit-1",
                "cmd": ["echo", "hi"],
            }),
        );
        assert_eq!(early_exec["error"]["code"], ERR_INVALID_STATE);

        // 5. start -> running
        let started_resp = call_server(
            &mut server,
            5,
            "instance.start",
            json!({ "instance_id": "sim-unit-1" }),
        );
        let started: ProviderInstanceInfo =
            serde_json::from_value(started_resp["result"].clone()).unwrap();
        assert_eq!(started.state, "running");
        assert!(started.ready);
        assert!(
            started
                .endpoint
                .as_deref()
                .unwrap_or_default()
                .starts_with("simctl://")
        );

        // 6. exec echo, env, false
        let echo_resp = call_server(
            &mut server,
            6,
            "instance.exec",
            json!({
                "instance_id": "sim-unit-1",
                "cmd": ["echo", "hello", "oskit"],
            }),
        );
        let echo: ProviderExecResult = serde_json::from_value(echo_resp["result"].clone()).unwrap();
        assert_eq!(echo.exit_code, 0);
        assert_eq!(echo.stdout, "hello oskit\n");

        let env_resp = call_server(
            &mut server,
            7,
            "instance.exec",
            json!({
                "instance_id": "sim-unit-1",
                "cmd": ["env"],
                "env": [["RUNNER", "simctl"]],
            }),
        );
        let env_res: ProviderExecResult =
            serde_json::from_value(env_resp["result"].clone()).unwrap();
        assert!(env_res.stdout.contains("CI=1"));
        assert!(env_res.stdout.contains("RUNNER=simctl"));

        let fail_resp = call_server(
            &mut server,
            8,
            "instance.exec",
            json!({
                "instance_id": "sim-unit-1",
                "cmd": ["false"],
            }),
        );
        let fail_res: ProviderExecResult =
            serde_json::from_value(fail_resp["result"].clone()).unwrap();
        assert_eq!(fail_res.exit_code, 1);

        // 7. forward
        let fwd_resp = call_server(
            &mut server,
            9,
            "instance.forward",
            json!({
                "instance_id": "sim-unit-1",
                "host_ip": "127.0.0.1",
                "host_port": 0,
                "guest_port": 8100,
                "protocol": "tcp",
            }),
        );
        let fwd: ProviderForwardResult =
            serde_json::from_value(fwd_resp["result"].clone()).unwrap();
        assert_eq!(fwd.host_addr, "127.0.0.1");
        assert_eq!(fwd.host_port, 8100);
        assert_eq!(fwd.guest_port, 8100);
        assert_eq!(fwd.protocol, "tcp");
        assert!(fwd.note.as_deref().unwrap_or_default().contains("loopback"));

        // 8. stop -> stopped
        let stopped_resp = call_server(
            &mut server,
            10,
            "instance.stop",
            json!({ "instance_id": "sim-unit-1" }),
        );
        let stopped: ProviderInstanceInfo =
            serde_json::from_value(stopped_resp["result"].clone()).unwrap();
        assert_eq!(stopped.state, "stopped");
        assert!(!stopped.ready);

        // 9. destroy -> destroyed
        let destroyed_resp = call_server(
            &mut server,
            11,
            "instance.destroy",
            json!({ "instance_id": "sim-unit-1" }),
        );
        assert_eq!(destroyed_resp["result"]["destroyed"], true);
        assert_eq!(destroyed_resp["result"]["state"], "destroyed");

        // 10. start after destroy fails
        let after_destroy = call_server(
            &mut server,
            12,
            "instance.start",
            json!({ "instance_id": "sim-unit-1" }),
        );
        assert_eq!(after_destroy["error"]["code"], ERR_INVALID_STATE);

        // 11. unknown method -> -32601
        let unknown = call_server(&mut server, 13, "provider.does_not_exist", json!({}));
        assert_eq!(unknown["error"]["code"], ERR_METHOD_NOT_FOUND);

        // 12. notification without id yields no response
        assert!(
            server
                .handle_line(r#"{"jsonrpc":"2.0","method":"provider.capabilities","params":{}}"#)
                .is_none()
        );

        // 13. invalid JSON yields -32700 parse error with null id
        let parse_err = serde_json::to_value(
            server
                .handle_line("{not-json")
                .expect("parse error must return response"),
        )
        .unwrap();
        assert_eq!(parse_err["id"], Value::Null);
        assert_eq!(parse_err["error"]["code"], ERR_PARSE_ERROR);
    }

    #[test]
    fn unit_simctl_mode_capabilities_works_cross_platform() {
        let mut server = ProviderServer::new(RuntimeMode::Simctl);
        let caps_resp = call_server(&mut server, 1, "provider.capabilities", json!({}));
        let caps: ProviderCapabilities =
            serde_json::from_value(caps_resp["result"].clone()).unwrap();
        assert_eq!(caps.name, "simctl");
        assert_eq!(caps.license, "Apache-2.0");
        assert_eq!(caps.supported_platforms, vec!["ios/simulator"]);
        assert_eq!(
            caps.host_requirements,
            vec!["macOS with Xcode (xcrun simctl)"]
        );

        #[cfg(not(target_os = "macos"))]
        {
            let create_resp = call_server(
                &mut server,
                2,
                "instance.create",
                json!({
                    "instance_id": "non-macos-1",
                    "platform": "ios/simulator"
                }),
            );
            assert_eq!(create_resp["error"]["code"], ERR_HOST_UNSUPPORTED);
        }
    }

    #[test]
    fn unit_cli_arg_parsing() {
        assert_eq!(
            parse_cli_args(&["oskit-provider-simctl".into(), "--mock".into()]).unwrap(),
            Some(RuntimeMode::Mock)
        );
        assert_eq!(
            parse_cli_args(&["oskit-provider-simctl".into(), "--version".into()]).unwrap(),
            None
        );
        assert!(parse_cli_args(&["oskit-provider-simctl".into(), "--bogus".into()]).is_err());
    }
}
