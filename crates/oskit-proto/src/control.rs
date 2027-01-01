use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::frame::ProtoError;

// Guest capability bits reported in `HelloResponse::capabilities`.
pub const CAP_PTY: u64 = 1 << 0;
pub const CAP_ARCHIVE: u64 = 1 << 1;
pub const CAP_TRIM: u64 = 1 << 2;
pub const CAP_SNAPSHOT_INIT: u64 = 1 << 3;
pub const CAP_OSKIT_FS: u64 = 1 << 4;
pub const CAP_SIGNAL_PGID: u64 = 1 << 5;

#[inline]
pub fn encode_json<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtoError> {
    Ok(serde_json::to_vec(value)?)
}

#[inline]
pub fn decode_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ProtoError> {
    Ok(serde_json::from_slice(bytes)?)
}

/// Optional host metadata carried in `OP_HELLO` requests.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct HelloRequest {
    #[serde(default)]
    pub host_version: Option<String>,
    #[serde(default)]
    pub protocol_version: Option<u8>,
}

/// Guest capabilities and identity returned in `OP_HELLO` responses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelloResponse {
    pub protocol_version: u8,
    pub os: String,
    pub arch: String,
    pub kernel_release: String,
    pub cpu_cores: u32,
    pub ram_bytes: u64,
    pub agent_version: String,
    pub capabilities: u64,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub hostname: Option<String>,
}

/// Block device mount specification injected during `OP_INIT_INSTANCE`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MountSpec {
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub serial: Option<String>,
    pub target: String,
    #[serde(default)]
    pub fs_type: Option<String>,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub read_only: bool,
}

/// L3 host bind-mount specification mounted inside the guest via `/dev/fuse` (`oskit-fs`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestBindMountSpec {
    pub vol_id: u32,
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
}

/// Guest network configuration applied during `OP_INIT_INSTANCE`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NetConfig {
    #[serde(default)]
    pub iface: Option<String>,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub ip_cidr: Option<String>,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
}

/// Tier 2 cross-architecture rootfs specification mounted inside a native Linux micro-VM
/// with `binfmt_misc` (`F` / fix_binary) userspace translation and `chroot` scoping.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Tier2RootfsSpec {
    /// Target guest architecture (e.g. `"aarch64"`/`"arm64"` or `"x86_64"`/`"amd64"`).
    pub guest_arch: String,
    /// Block device serial identifying the cross-architecture rootfs disk.
    pub disk_serial: String,
    /// Optional path to the static userspace translator binary inside the micro-VM.
    #[serde(default)]
    pub translator_bin: Option<String>,
    /// Optional filesystem type hint (probes ext4/xfs/btrfs when omitted).
    #[serde(default)]
    pub fs_type: Option<String>,
    /// Whether to mount the cross-architecture rootfs read-only.
    #[serde(default)]
    pub read_only: bool,
}

/// First-frame instance reconfiguration payload sent after SharedRam snapshot restore.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[derive(Default)]
pub struct InitInstanceRequest {
    pub entropy_seed: [u8; 32],
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub network: Option<NetConfig>,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    #[serde(default)]
    pub bind_mounts: Vec<GuestBindMountSpec>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default)]
    pub unix_time_ns: Option<u64>,
    #[serde(default)]
    pub root_disk_resize: bool,
    #[serde(default)]
    pub tier2_rootfs: Option<Tier2RootfsSpec>,
    /// Optional mobile guest runtime mode (`"android"` or `"openharmony"`).
    #[serde(default)]
    pub mobile_mode: Option<String>,
    /// Optional mobile device serial number (e.g. for Android `ro.serialno` / `adb` or OpenHarmony).
    #[serde(default)]
    pub mobile_serial: Option<String>,
}


#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct InitInstanceResponse {
    pub entropy_injected: bool,
    pub hostname_set: bool,
    pub network_configured: bool,
    pub clock_set: bool,
    #[serde(default)]
    pub root_disk_resized: bool,
    #[serde(default)]
    pub tier2_ready: bool,
    #[serde(default)]
    pub mounted: Vec<String>,
    #[serde(default)]
    pub bind_mounted: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Whether the inner mobile runtime (Android `adbd` / OpenHarmony `hdcd`) reported ready.
    #[serde(default)]
    pub mobile_ready: bool,
    /// Guest-local endpoint reported by the mobile runtime (e.g. `"tcp://127.0.0.1:5555"`).
    #[serde(default)]
    pub mobile_endpoint: Option<String>,
    /// Probed mobile kernel capabilities inside the guest (e.g. `binderfs`, `vkms`, `uinput`, `dma_heap`, `erofs`, `memfd`).
    #[serde(default)]
    pub mobile_capabilities: Vec<String>,
}

/// `OP_EXEC_START` request to launch a process inside the guest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecStartRequest {
    pub cmd: Vec<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub tty: bool,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
    #[serde(default)]
    pub stdin: bool,
}

const fn default_cols() -> u16 {
    80
}

const fn default_rows() -> u16 {
    24
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecStartResponse {
    pub pid: u32,
}

/// Compact 4-byte `OP_INPUT_CONSUMED` credit return frame payload.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct InputConsumed {
    pub bytes: u32,
}

impl InputConsumed {
    pub const ENCODED_LEN: usize = 4;

    #[inline]
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        self.bytes.to_le_bytes()
    }

    #[inline]
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(ProtoError::MalformedPayload(
                "OP_INPUT_CONSUMED payload must be 4 bytes",
            ));
        }
        Ok(Self {
            bytes: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        })
    }
}

/// Compact 4-byte `OP_RESIZE_PTY` frame payload.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResizePty {
    pub cols: u16,
    pub rows: u16,
}

impl ResizePty {
    pub const ENCODED_LEN: usize = 4;

    #[inline]
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..2].copy_from_slice(&self.cols.to_le_bytes());
        out[2..4].copy_from_slice(&self.rows.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(ProtoError::MalformedPayload(
                "OP_RESIZE_PTY payload must be 4 bytes",
            ));
        }
        Ok(Self {
            cols: u16::from_le_bytes([bytes[0], bytes[1]]),
            rows: u16::from_le_bytes([bytes[2], bytes[3]]),
        })
    }
}

/// Compact 4-byte `OP_SIGNAL` frame payload.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignalRequest {
    pub signal: i32,
}

impl SignalRequest {
    pub const ENCODED_LEN: usize = 4;

    #[inline]
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        self.signal.to_le_bytes()
    }

    #[inline]
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(ProtoError::MalformedPayload(
                "OP_SIGNAL payload must be 4 bytes",
            ));
        }
        Ok(Self {
            signal: i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        })
    }
}

/// `OP_EXIT` notification emitted once a spawned process has drained output and exited.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitStatus {
    pub exit_code: i32,
    #[serde(default)]
    pub signal: Option<i32>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveCompression {
    #[default]
    None,
    Gzip,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchivePutBeginRequest {
    pub path: String,
    #[serde(default)]
    pub compression: ArchiveCompression,
    #[serde(default)]
    pub no_overwrite_dir_non_dir: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ArchivePutEndResponse {
    pub bytes_written: u64,
    pub entries: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchiveGetRequest {
    pub path: String,
    #[serde(default)]
    pub compression: ArchiveCompression,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ArchiveGetEndResponse {
    pub bytes_sent: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SyncFsResponse {
    pub synced: bool,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TrimFsRequest {
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TrimFsResponse {
    pub trimmed_bytes: u64,
    #[serde(default)]
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PrepareSnapshotResponse {
    pub synced: bool,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ShutdownRequest {
    #[serde(default)]
    pub reboot: bool,
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorResponse {
    pub code: i32,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_compact_codecs_roundtrip() {
        let ic = InputConsumed { bytes: 65536 };
        assert_eq!(InputConsumed::decode(&ic.encode()).unwrap(), ic);
        assert!(InputConsumed::decode(&[1, 2]).is_err());

        let rs = ResizePty {
            cols: 132,
            rows: 43,
        };
        assert_eq!(ResizePty::decode(&rs.encode()).unwrap(), rs);
        assert!(ResizePty::decode(&[0; 3]).is_err());

        let sig = SignalRequest { signal: 15 };
        assert_eq!(SignalRequest::decode(&sig.encode()).unwrap(), sig);
        assert!(SignalRequest::decode(&[0; 5]).is_err());
    }

    #[test]
    fn control_json_codecs_roundtrip() {
        let hello = HelloResponse {
            protocol_version: 1,
            os: "linux".into(),
            arch: "x86_64".into(),
            kernel_release: "6.18.0".into(),
            cpu_cores: 8,
            ram_bytes: 8 * 1024 * 1024 * 1024,
            agent_version: "0.1.0".into(),
            capabilities: CAP_PTY | CAP_ARCHIVE | CAP_TRIM | CAP_SNAPSHOT_INIT,
            pid: 1,
            hostname: Some("vm-01".into()),
        };
        assert_eq!(
            decode_json::<HelloResponse>(&encode_json(&hello).unwrap()).unwrap(),
            hello
        );

        let init = InitInstanceRequest {
            entropy_seed: [0x5A; 32],
            hostname: Some("runner-42".into()),
            network: Some(NetConfig {
                iface: Some("eth0".into()),
                mac: Some("02:4f:00:00:00:42".into()),
                ip_cidr: Some("10.88.0.2/24".into()),
                gateway: Some("10.88.0.1".into()),
                dns: vec!["10.88.0.1".into()],
                mtu: Some(9000),
            }),
            mounts: vec![MountSpec {
                device: Some("/dev/vdb".into()),
                label: None,
                serial: Some("OSKIT-CACHE".into()),
                target: "/cache".into(),
                fs_type: Some("ext4".into()),
                options: vec!["noatime".into()],
                read_only: false,
            }],
            bind_mounts: vec![GuestBindMountSpec {
                vol_id: 0,
                target: "/mnt/host".into(),
                read_only: false,
            }],
            env: vec![("CI".into(), "true".into())],
            unix_time_ns: Some(1_760_000_000_000_000_000),
            root_disk_resize: true,
            tier2_rootfs: Some(Tier2RootfsSpec {
                guest_arch: "aarch64".into(),
                disk_serial: "OSKIT-TIER2-ROOT".into(),
                translator_bin: Some("/usr/bin/qemu-aarch64-static".into()),
                fs_type: Some("ext4".into()),
                read_only: false,
            }),
            mobile_mode: Some("android".into()),
            mobile_serial: Some("OSKIT0123456789AB".into()),
        };
        assert_eq!(
            decode_json::<InitInstanceRequest>(&encode_json(&init).unwrap()).unwrap(),
            init
        );

        let legacy_init_json = r#"{"entropy_seed":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32]}"#;
        let legacy_init: InitInstanceRequest = decode_json(legacy_init_json.as_bytes()).unwrap();
        assert!(!legacy_init.root_disk_resize);
        assert!(legacy_init.tier2_rootfs.is_none());
        assert!(legacy_init.mobile_mode.is_none());
        assert!(legacy_init.mobile_serial.is_none());

        let init_resp = InitInstanceResponse {
            entropy_injected: true,
            hostname_set: true,
            network_configured: true,
            clock_set: true,
            root_disk_resized: true,
            tier2_ready: true,
            mounted: vec!["/dev/vdb -> /cache".into()],
            bind_mounted: vec!["/work".into()],
            warnings: Vec::new(),
            mobile_ready: true,
            mobile_endpoint: Some("tcp://127.0.0.1:5555".into()),
            mobile_capabilities: vec![
                "binderfs".into(),
                "vkms".into(),
                "uinput".into(),
                "dma_heap".into(),
                "erofs".into(),
                "memfd".into(),
            ],
        };
        assert_eq!(
            decode_json::<InitInstanceResponse>(&encode_json(&init_resp).unwrap()).unwrap(),
            init_resp
        );

        let legacy_resp_json = r#"{"entropy_injected":true,"hostname_set":true,"network_configured":false,"clock_set":true}"#;
        let legacy_resp: InitInstanceResponse = decode_json(legacy_resp_json.as_bytes()).unwrap();
        assert!(!legacy_resp.mobile_ready);
        assert!(legacy_resp.mobile_endpoint.is_none());
        assert!(legacy_resp.mobile_capabilities.is_empty());

        let exec = ExecStartRequest {
            cmd: vec!["/bin/sh".into(), "-c".into(), "echo hi".into()],
            env: vec![("FOO".into(), "bar".into())],
            workdir: Some("/work".into()),
            user: Some("root".into()),
            tty: true,
            cols: 120,
            rows: 36,
            stdin: true,
        };
        assert_eq!(
            decode_json::<ExecStartRequest>(&encode_json(&exec).unwrap()).unwrap(),
            exec
        );

        let exit = ExitStatus {
            exit_code: 143,
            signal: Some(15),
        };
        assert_eq!(
            decode_json::<ExitStatus>(&encode_json(&exit).unwrap()).unwrap(),
            exit
        );

        let put = ArchivePutBeginRequest {
            path: "/app".into(),
            compression: ArchiveCompression::Gzip,
            no_overwrite_dir_non_dir: true,
        };
        assert_eq!(
            decode_json::<ArchivePutBeginRequest>(&encode_json(&put).unwrap()).unwrap(),
            put
        );

        let trim = TrimFsResponse {
            trimmed_bytes: 1024 * 1024 * 128,
            details: vec!["/: 128 MiB".into()],
        };
        assert_eq!(
            decode_json::<TrimFsResponse>(&encode_json(&trim).unwrap()).unwrap(),
            trim
        );
    }
}
