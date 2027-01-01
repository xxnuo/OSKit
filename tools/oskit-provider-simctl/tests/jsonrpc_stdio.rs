//! Subprocess stdin/stdout JSON-RPC 2.0 integration tests for `oskit-provider-simctl`.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde::Deserialize;
use serde_json::{Value, json};

// Exact mirror of the response types in `crates/oskit-vmm/src/provider.rs` to verify
// byte-level protocol compatibility with `ExternalProviderClient`.
#[derive(Debug, Deserialize)]
struct ClientCapabilities {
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

#[derive(Debug, Deserialize)]
struct ClientInstanceInfo {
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

#[derive(Debug, Deserialize)]
struct ClientExecResult {
    exit_code: i32,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
}

#[derive(Debug, Deserialize)]
struct ClientForwardResult {
    host_addr: String,
    host_port: u16,
    guest_port: u16,
    #[serde(default)]
    protocol: String,
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_oskit-provider-simctl")
}

#[test]
fn subprocess_full_jsonrpc_lifecycle_with_mock_flag() {
    let mut child = Command::new(bin_path())
        .arg("--mock")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oskit-provider-simctl --mock");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let mut rpc = |id: u64, method: &str, params: Value| -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();

        let mut resp_line = String::new();
        let n = reader.read_line(&mut resp_line).unwrap();
        assert!(n > 0, "unexpected EOF on method {method}");
        let v: Value = serde_json::from_str(resp_line.trim()).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], id);
        v
    };

    // 1. provider.capabilities
    let caps_val = rpc(1, "provider.capabilities", json!({}));
    let caps: ClientCapabilities = serde_json::from_value(caps_val["result"].clone()).unwrap();
    assert_eq!(caps.name, "simctl");
    assert_eq!(caps.version, "0.1.0");
    assert_eq!(caps.license, "Apache-2.0");
    assert_eq!(caps.supported_platforms, vec!["ios/simulator"]);
    assert_eq!(
        caps.host_requirements,
        vec!["macOS with Xcode (xcrun simctl)"]
    );
    assert!(!caps.supports_snapshot);
    assert!(caps.supports_forward);
    assert!(!caps.supports_file_sync);
    assert!(caps.description.is_some());

    // 2. instance.create
    let created_val = rpc(
        2,
        "instance.create",
        json!({
            "instance_id": "ci-sim-01",
            "platform": "ios/simulator",
            "image_or_firmware_path": null,
            "cpus": 4,
            "memory_mib": 4096,
            "ports": [{
                "host_ip": "127.0.0.1",
                "host_port": 18100,
                "guest_port": 8100,
                "protocol": "tcp"
            }],
            "mounts": [],
            "env": [["XCTEST_ENV", "ci"]],
            "extra": {
                "clone_from": "BASE-DEVICE-UDID"
            }
        }),
    );
    let created: ClientInstanceInfo =
        serde_json::from_value(created_val["result"].clone()).unwrap();
    assert_eq!(created.instance_id, "ci-sim-01");
    assert_eq!(created.state, "created");
    assert!(!created.ready);
    assert!(created.device_id.is_some());
    assert_eq!(created.metadata["cloned_from"], "BASE-DEVICE-UDID");

    // 3. instance.start
    let started_val = rpc(3, "instance.start", json!({ "instance_id": "ci-sim-01" }));
    let started: ClientInstanceInfo =
        serde_json::from_value(started_val["result"].clone()).unwrap();
    assert_eq!(started.state, "running");
    assert!(started.ready);
    assert!(
        started
            .endpoint
            .as_deref()
            .unwrap_or_default()
            .starts_with("simctl://")
    );

    // 4. instance.exec
    let exec_val = rpc(
        4,
        "instance.exec",
        json!({
            "instance_id": "ci-sim-01",
            "cmd": ["echo", "hello-simctl"],
            "env": [["EXTRA_VAR", "42"]],
            "workdir": "/workspace",
            "timeout_ms": 5000
        }),
    );
    let exec_res: ClientExecResult = serde_json::from_value(exec_val["result"].clone()).unwrap();
    assert_eq!(exec_res.exit_code, 0);
    assert_eq!(exec_res.stdout, "hello-simctl\n");
    assert!(exec_res.stderr.is_empty());

    // 5. instance.forward (verified against exact ExternalProviderClient schema)
    let fwd_val = rpc(
        5,
        "instance.forward",
        json!({
            "instance_id": "ci-sim-01",
            "host_ip": "127.0.0.1",
            "host_port": 18100,
            "guest_port": 8100,
            "protocol": "tcp"
        }),
    );
    let fwd: ClientForwardResult = serde_json::from_value(fwd_val["result"].clone()).unwrap();
    assert_eq!(fwd.host_addr, "127.0.0.1");
    assert_eq!(fwd.host_port, 18100);
    assert_eq!(fwd.guest_port, 8100);
    assert_eq!(fwd.protocol, "tcp");

    // 6. instance.stop
    let stopped_val = rpc(6, "instance.stop", json!({ "instance_id": "ci-sim-01" }));
    let stopped: ClientInstanceInfo =
        serde_json::from_value(stopped_val["result"].clone()).unwrap();
    assert_eq!(stopped.state, "stopped");
    assert!(!stopped.ready);
    assert!(stopped.endpoint.is_none());

    // 7. instance.destroy
    let destroyed_val = rpc(7, "instance.destroy", json!({ "instance_id": "ci-sim-01" }));
    assert_eq!(destroyed_val["result"]["destroyed"], true);
    assert_eq!(destroyed_val["result"]["state"], "destroyed");

    // 8. unknown method returns standard JSON-RPC -32601
    let unknown = rpc(8, "provider.nonexistent", json!({}));
    assert_eq!(unknown["error"]["code"], -32601);

    // 9. close stdin -> graceful exit 0
    drop(stdin);
    let status = child.wait().expect("wait child");
    assert!(status.success(), "expected exit 0, got {status}");
}

#[test]
fn subprocess_env_var_mock_mode_and_cli_flags() {
    let mut child = Command::new(bin_path())
        .env("OSKIT_SIMCTL_MOCK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn with OSKIT_SIMCTL_MOCK=1");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "instance.create",
            "params": {
                "instance_id": "env-mock-01",
                "platform": "ios/simulator"
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let resp: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(resp["result"]["state"], "created");
    assert_eq!(resp["result"]["metadata"]["mode"], "mock");

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());

    // --version exits 0
    let ver = Command::new(bin_path()).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("oskit-provider-simctl 0.1.0"));

    // unknown flag exits 2
    let bad = Command::new(bin_path()).arg("--invalid").output().unwrap();
    assert_eq!(bad.status.code(), Some(2));
}
