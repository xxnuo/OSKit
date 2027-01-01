use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;

use oskit_proto::{
    ExecStartRequest, GuestBindMountSpec, HelloResponse, InitInstanceRequest, InitInstanceResponse,
    MountSpec, PrepareSnapshotResponse, SyncFsResponse, Tier2RootfsSpec, TrimFsRequest,
    TrimFsResponse,
};

#[cfg(target_os = "linux")]
pub mod mobile_linux;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub(crate) use unix::*;
#[cfg(unix)]
pub use unix::cidr_to_ip_and_netmask;
#[cfg(windows)]
pub(crate) use windows::*;
#[cfg(windows)]
pub use windows::{run_windows_service, try_run_windows_service_auto};

pub trait PtyControl: Send + Sync {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()>;
}

pub trait SignalControl: Send + Sync {
    fn send_signal(&self, signal: i32) -> io::Result<()>;
}

pub trait ProcessWaiter: Send {
    fn wait(self: Box<Self>) -> (i32, Option<i32>);
}

pub struct SpawnedProcess {
    pub pid: u32,
    pub stdin: Option<Box<dyn Write + Send>>,
    pub stdout: Box<dyn Read + Send>,
    pub stderr: Option<Box<dyn Read + Send>>,
    pub pty: Option<Arc<dyn PtyControl>>,
    pub signal: Arc<dyn SignalControl>,
    pub waiter: Box<dyn ProcessWaiter>,
}

pub fn guest_info() -> HelloResponse {
    impl_guest_info()
}

pub fn init_instance(req: &InitInstanceRequest) -> InitInstanceResponse {
    impl_init_instance(req)
}

pub fn setup_tier2_rootfs(
    spec: &Tier2RootfsSpec,
    mounts: &[MountSpec],
    bind_mounts: &[GuestBindMountSpec],
    root_disk_resize: bool,
    root_disk_resized: &mut bool,
    warnings: &mut Vec<String>,
) -> bool {
    impl_setup_tier2_rootfs(
        spec,
        mounts,
        bind_mounts,
        root_disk_resize,
        root_disk_resized,
        warnings,
    )
}

pub fn map_guest_path(path: &str) -> PathBuf {
    impl_map_guest_path(path)
}

pub fn spawn_exec(
    req: &ExecStartRequest,
    env: &[(String, String)],
) -> io::Result<SpawnedProcess> {
    impl_spawn_exec(req, env)
}

pub fn sync_fs() -> SyncFsResponse {
    impl_sync_fs()
}

pub fn trim_fs(req: &TrimFsRequest) -> TrimFsResponse {
    impl_trim_fs(req)
}

pub fn prepare_snapshot() -> PrepareSnapshotResponse {
    impl_prepare_snapshot()
}

pub fn maybe_poweroff(reboot: bool, force: bool) {
    impl_maybe_poweroff(reboot, force)
}

/// Fixed template PCI MAC baked into OSKit SharedRam / live-fork snapshots (`02:4F:00:00:00:02`).
pub const SNAPSHOT_TEMPLATE_MAC_HEX: &str = "024F00000002";

#[allow(dead_code)]
pub(crate) fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| {
            let trimmed = v.trim();
            trimmed == "1"
                || trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("yes")
        })
        .unwrap_or(false)
}

/// Normalizes a MAC address string (accepting `:`, `-`, `.`, or bare hex) into 12 uppercase hex chars.
pub fn normalize_mac_hex(mac: &str) -> Result<String, String> {
    let hex: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex.len() != 12 {
        return Err(format!("invalid MAC address '{mac}'"));
    }
    Ok(hex)
}

/// Decides whether Windows network setup can skip the expensive `powershell.exe` +
/// `Restart-NetAdapter` + up-poll path when updating a NIC MAC address.
///
/// Skips when:
/// - the adapter already holds `target_mac`, OR
/// - `!force_hw_mac` and the adapter currently holds OSKit's snapshot template MAC
///   (`02:4F:00:00:00:02`), because the host `oskit-net` switch dynamically learns guest MACs.
pub fn should_skip_windows_mac_update(
    current_mac_hex: Option<&str>,
    target_mac: &str,
    force_hw_mac: bool,
) -> Result<bool, String> {
    let target_hex = normalize_mac_hex(target_mac)?;
    let Some(cur_raw) = current_mac_hex else {
        return Ok(false);
    };
    let Ok(cur_hex) = normalize_mac_hex(cur_raw) else {
        return Ok(false);
    };
    if cur_hex == target_hex {
        return Ok(true);
    }
    if !force_hw_mac && cur_hex == SNAPSHOT_TEMPLATE_MAC_HEX {
        return Ok(true);
    }
    Ok(false)
}

/// Parses a Windows physical drive number hint from strings like `"1"`, `"disk1"`,
/// `"PhysicalDrive1"`, or `"\\.\PhysicalDrive1"`.
pub fn parse_windows_disk_number_hint(s: &str) -> Option<u32> {
    let lower = s.trim().to_ascii_lowercase();
    if let Ok(n) = lower.parse::<u32>() {
        return Some(n);
    }
    for prefix in ["\\\\.\\physicaldrive", "physicaldrive", "disk"] {
        if let Some(rest) = lower.strip_prefix(prefix)
            && let Ok(n) = rest.trim().parse::<u32>()
        {
            return Some(n);
        }
    }
    None
}

/// Builds a prioritized list of Windows `PhysicalDrive<N>` numbers to probe for `spec`,
/// putting explicit device/slot hints first so hot-attached slots hit on the very first IOCTL
/// instead of unconditionally scanning `PhysicalDrive0..31`.
pub fn preferred_windows_disk_candidates(spec: &MountSpec) -> Vec<u32> {
    let mut out = Vec::with_capacity(32);
    let mut push_unique = |n: u32| {
        if n < 32 && !out.contains(&n) {
            out.push(n);
        }
    };

    if let Some(ref dev) = spec.device
        && let Some(n) = parse_windows_disk_number_hint(dev)
    {
        push_unique(n);
    }
    if let Some(ref serial) = spec.serial {
        let lower = serial.trim().to_ascii_lowercase();
        if lower == "oskit-root" {
            push_unique(0);
        } else if let Some(rest) = lower
            .strip_prefix("oskit-slot-")
            .or_else(|| lower.strip_prefix("oskit-slot"))
            && let Ok(slot_num) = rest.parse::<u32>()
        {
            push_unique(slot_num);
        }
    }
    for n in 0..32u32 {
        push_unique(n);
    }
    out
}

/// Constructs a single-transaction `/usr/sbin/scutil` stdin batch script that atomically updates
/// `State:/Network/Global/IPv4`, `State:/Network/Service/<svc>/IPv4`, and DNS keys in one process.
pub fn build_macos_scutil_batch_script(
    iface: &str,
    service_id: &str,
    ip: Option<&str>,
    mask: Option<&str>,
    gateway: Option<&str>,
    dns: &[String],
) -> String {
    if ip.is_none() && gateway.is_none() && dns.is_empty() {
        return String::new();
    }
    let svc_id = if service_id.trim().is_empty() {
        "oskit-primary"
    } else {
        service_id.trim()
    };
    let mut script = String::with_capacity(512);
    script.push_str("d.init\n");
    script.push_str(&format!("d.add PrimaryInterface {iface}\n"));
    script.push_str(&format!("d.add PrimaryService {svc_id}\n"));
    if let Some(gw) = gateway {
        script.push_str(&format!("d.add Router {gw}\n"));
    }
    script.push_str("set State:/Network/Global/IPv4\n");

    if let Some(addr) = ip {
        script.push_str("d.init\n");
        script.push_str(&format!("d.add Addresses * {addr}\n"));
        script.push_str(&format!("d.add InterfaceName {iface}\n"));
        if let Some(m) = mask {
            script.push_str(&format!("d.add SubnetMasks * {m}\n"));
        }
        if let Some(gw) = gateway {
            script.push_str(&format!("d.add Router {gw}\n"));
        }
        script.push_str(&format!("set State:/Network/Service/{svc_id}/IPv4\n"));
    }

    if !dns.is_empty() {
        let joined = dns.join(" ");
        script.push_str("d.init\n");
        script.push_str(&format!("d.add ServerAddresses * {joined}\n"));
        script.push_str(&format!("set State:/Network/Service/{svc_id}/DNS\n"));
        script.push_str("set State:/Network/Global/DNS\n");
    }
    script.push_str("quit\n");
    script
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacosIfaceState {
    pub is_up: bool,
    pub ipv4: Option<String>,
    pub netmask: Option<String>,
    pub mtu: Option<u32>,
    pub mac_hex: Option<String>,
}

/// Parses `ifconfig <iface>` output on macOS to detect whether IP/netmask/MTU/MAC/UP actually changed.
pub fn parse_macos_ifconfig_state(output: &str) -> MacosIfaceState {
    let mut state = MacosIfaceState::default();
    for line in output.lines() {
        let trimmed = line.trim();
        if state.mtu.is_none() && trimmed.contains("flags=") {
            if let Some(start) = trimmed.find('<')
                && let Some(end) = trimmed[start..].find('>')
            {
                let flags = &trimmed[start + 1..start + end];
                state.is_up = flags.split(',').any(|f| f == "UP");
            }
            if let Some(idx) = trimmed.find("mtu ") {
                let rest = &trimmed[idx + 4..];
                if let Some(tok) = rest.split_whitespace().next()
                    && let Ok(m) = tok.parse::<u32>()
                {
                    state.mtu = Some(m);
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("ether ") {
            if let Some(mac) = rest.split_whitespace().next()
                && let Ok(hex) = normalize_mac_hex(mac)
            {
                state.mac_hex = Some(hex);
            }
        } else if let Some(rest) = trimmed.strip_prefix("inet ")
            && state.ipv4.is_none()
        {
            let mut parts = rest.split_whitespace();
            if let Some(ip) = parts.next() {
                state.ipv4 = Some(ip.to_string());
            }
            while let Some(tok) = parts.next() {
                if tok == "netmask"
                    && let Some(raw_mask) = parts.next()
                {
                    state.netmask = parse_macos_netmask(raw_mask);
                    break;
                }
            }
        }
    }
    state
}

fn parse_macos_netmask(raw: &str) -> Option<String> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))
        && let Ok(v) = u32::from_str_radix(hex, 16)
    {
        return Some(format!(
            "{}.{}.{}.{}",
            (v >> 24) & 0xFF,
            (v >> 16) & 0xFF,
            (v >> 8) & 0xFF,
            v & 0xFF
        ));
    }
    (!t.is_empty()).then(|| t.to_string())
}

/// Extracts the active default IPv4 gateway from `route -n get default` output on macOS.
pub fn parse_macos_default_gateway(route_output: &str) -> Option<String> {
    for line in route_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            let gw = rest.trim();
            if !gw.is_empty() {
                return Some(gw.to_string());
            }
        }
    }
    None
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacosDiskEntry {
    pub device_id: String,
    pub whole_disk: String,
    pub volume_name: Option<String>,
    pub mount_point: Option<String>,
    pub content: Option<String>,
    pub is_whole: bool,
}

fn extract_plist_xml_tag<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = line.find(&open)? + open.len();
    let end = line[start..].find(&close)? + start;
    Some(line[start..end].trim())
}

/// Lightweight zero-dependency parser for `diskutil list -plist` XML output, extracting every
/// disk and partition entry (`DeviceIdentifier`, `VolumeName`, `MountPoint`, `Content`) in one pass.
pub fn parse_macos_diskutil_plist(plist_xml: &str) -> Vec<MacosDiskEntry> {
    let mut entries = Vec::new();
    let mut current_whole: Option<String> = None;
    let mut in_all_disks_and_parts = false;
    let mut array_depth: usize = 0;
    let mut dict_stack: Vec<MacosDiskEntry> = Vec::new();
    let mut pending_key: Option<String> = None;

    for raw_line in plist_xml.lines() {
        let line = raw_line.trim();
        if let Some(key) = extract_plist_xml_tag(line, "key") {
            if key == "AllDisksAndPartitions" {
                in_all_disks_and_parts = true;
            }
            pending_key = Some(key.to_string());
            continue;
        }
        if !in_all_disks_and_parts {
            continue;
        }
        if line == "<array>" {
            array_depth += 1;
            pending_key = None;
            continue;
        }
        if line == "</array>" {
            array_depth = array_depth.saturating_sub(1);
            if array_depth == 0 {
                in_all_disks_and_parts = false;
            }
            pending_key = None;
            continue;
        }
        if line == "<dict>" {
            let is_whole = dict_stack.is_empty();
            dict_stack.push(MacosDiskEntry {
                is_whole,
                whole_disk: if is_whole {
                    String::new()
                } else {
                    current_whole.clone().unwrap_or_default()
                },
                ..Default::default()
            });
            pending_key = None;
            continue;
        }
        if line == "</dict>" {
            if let Some(mut entry) = dict_stack.pop() {
                if !entry.device_id.is_empty() {
                    if entry.whole_disk.is_empty() {
                        entry.whole_disk = entry
                            .device_id
                            .split_once('s')
                            .map(|(w, _)| w.to_string())
                            .unwrap_or_else(|| entry.device_id.clone());
                    }
                    entries.push(entry);
                }
                if dict_stack.is_empty() {
                    current_whole = None;
                }
            }
            pending_key = None;
            continue;
        }
        if let Some(val) = extract_plist_xml_tag(line, "string")
            && let Some(key) = pending_key.take()
            && let Some(cur) = dict_stack.last_mut()
        {
            match key.as_str() {
                "DeviceIdentifier" => {
                    cur.device_id = val.to_string();
                    if cur.is_whole {
                        cur.whole_disk = val.to_string();
                        current_whole = Some(val.to_string());
                    }
                }
                "VolumeName" => cur.volume_name = Some(val.to_string()),
                "MountPoint" => cur.mount_point = Some(val.to_string()),
                "Content" => cur.content = Some(val.to_string()),
                _ => {}
            }
        }
    }
    entries
}

/// Resolves a macOS block device from a pre-parsed `diskutil list -plist` snapshot by explicit
/// device path, volume label (`VolumeName`), or first unmounted non-root disk (`diskN`, `N >= 1`).
pub fn resolve_macos_disk_from_plist(
    entries: &[MacosDiskEntry],
    spec: &MountSpec,
) -> Option<String> {
    if let Some(ref dev) = spec.device {
        return Some(dev.clone());
    }
    if let Some(ref label) = spec.label {
        let want = label.trim();
        if let Some(found) = entries.iter().find(|e| {
            e.volume_name
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case(want))
        }) {
            return Some(format!("/dev/{}", found.device_id));
        }
    }
    if spec.serial.is_none() && spec.label.is_none() {
        // Fallback: pick first unmounted external/data whole disk (`disk1`, `disk2`, ...).
        for entry in entries.iter().filter(|e| e.is_whole) {
            if entry.device_id == "disk0" {
                continue;
            }
            let any_mounted = entries
                .iter()
                .any(|e| e.whole_disk == entry.device_id && e.mount_point.is_some());
            if !any_mounted {
                return Some(format!("/dev/{}", entry.device_id));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_template_mac_skip_decision() {
        // Already matches target MAC -> skip regardless of force flag.
        assert!(
            should_skip_windows_mac_update(Some("02:4f:aa:bb:cc:dd"), "02:4F:AA:BB:CC:DD", false)
                .unwrap()
        );
        assert!(
            should_skip_windows_mac_update(Some("024FAABBCCDD"), "02-4f-aa-bb-cc-dd", true).unwrap()
        );

        // Snapshot template MAC (`02:4F:00:00:00:02`) -> skip when not forced, update when forced.
        assert!(
            should_skip_windows_mac_update(Some("024F00000002"), "02:4F:00:00:00:99", false)
                .unwrap()
        );
        assert!(
            should_skip_windows_mac_update(Some("02:4f:00:00:00:02"), "02:4F:00:00:00:99", false)
                .unwrap()
        );
        assert!(
            !should_skip_windows_mac_update(Some("024F00000002"), "02:4F:00:00:00:99", true)
                .unwrap()
        );

        // Distinct non-template MAC -> do not skip.
        assert!(
            !should_skip_windows_mac_update(Some("024F11223344"), "02:4F:00:00:00:99", false)
                .unwrap()
        );
        assert!(!should_skip_windows_mac_update(None, "02:4F:00:00:00:99", false).unwrap());

        // Invalid target MAC -> Err.
        assert!(should_skip_windows_mac_update(Some("024F00000002"), "bad-mac", false).is_err());
    }

    #[test]
    fn windows_disk_candidates_prioritize_slot_and_device_hints() {
        let spec = MountSpec {
            device: Some(r"\\.\PhysicalDrive7".to_string()),
            serial: Some("oskit-slot-03".to_string()),
            label: None,
            target: "D:\\".to_string(),
            fs_type: None,
            options: Vec::new(),
            read_only: false,
        };
        let cands = preferred_windows_disk_candidates(&spec);
        assert_eq!(cands.len(), 32);
        assert_eq!(cands[0], 7);
        assert_eq!(cands[1], 3);

        let slot_only = MountSpec {
            device: None,
            serial: Some("oskit-slot-02".to_string()),
            label: None,
            target: "E:\\".to_string(),
            fs_type: None,
            options: Vec::new(),
            read_only: false,
        };
        let cands2 = preferred_windows_disk_candidates(&slot_only);
        assert_eq!(cands2[0], 2);
    }

    #[test]
    fn macos_scutil_batch_script_writes_ipv4_and_dns_in_single_transaction() {
        let dns = vec!["10.88.0.1".to_string(), "1.1.1.1".to_string()];
        let script = build_macos_scutil_batch_script(
            "en0",
            "svc-1234",
            Some("10.88.0.12"),
            Some("255.255.255.0"),
            Some("10.88.0.1"),
            &dns,
        );
        assert!(script.contains("d.add PrimaryInterface en0\n"));
        assert!(script.contains("d.add PrimaryService svc-1234\n"));
        assert!(script.contains("set State:/Network/Global/IPv4\n"));
        assert!(script.contains("d.add Addresses * 10.88.0.12\n"));
        assert!(script.contains("d.add SubnetMasks * 255.255.255.0\n"));
        assert!(script.contains("set State:/Network/Service/svc-1234/IPv4\n"));
        assert!(script.contains("d.add ServerAddresses * 10.88.0.1 1.1.1.1\n"));
        assert!(script.contains("set State:/Network/Service/svc-1234/DNS\n"));
        assert!(script.contains("set State:/Network/Global/DNS\n"));
        assert!(script.ends_with("quit\n"));
        // Single transaction must terminate with exactly one `quit`.
        assert_eq!(script.matches("quit\n").count(), 1);
    }

    #[test]
    fn macos_ifconfig_and_route_parsers_detect_existing_config() {
        let ifconfig_out = "\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 9000
\toptions=400<CHANNEL_IO>
\tether 02:4f:00:00:00:02
\tinet 10.88.0.15 netmask 0xffffff00 broadcast 10.88.0.255
\tstatus: active
";
        let st = parse_macos_ifconfig_state(ifconfig_out);
        assert!(st.is_up);
        assert_eq!(st.mtu, Some(9000));
        assert_eq!(st.mac_hex.as_deref(), Some("024F00000002"));
        assert_eq!(st.ipv4.as_deref(), Some("10.88.0.15"));
        assert_eq!(st.netmask.as_deref(), Some("255.255.255.0"));

        let route_out = "   route to: default\n  gateway: 10.88.0.1\ninterface: en0\n";
        assert_eq!(
            parse_macos_default_gateway(route_out).as_deref(),
            Some("10.88.0.1")
        );
    }

    #[test]
    fn macos_diskutil_plist_batch_parser_resolves_volumes() {
        let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>AllDisksAndPartitions</key>
    <array>
        <dict>
            <key>DeviceIdentifier</key>
            <string>disk0</string>
            <key>Partitions</key>
            <array>
                <dict>
                    <key>DeviceIdentifier</key>
                    <string>disk0s1</string>
                    <key>MountPoint</key>
                    <string>/</string>
                </dict>
            </array>
        </dict>
        <dict>
            <key>DeviceIdentifier</key>
            <string>disk2</string>
            <key>Partitions</key>
            <array>
                <dict>
                    <key>DeviceIdentifier</key>
                    <string>disk2s1</string>
                    <key>VolumeName</key>
                    <string>CARGO_CACHE</string>
                    <key>Content</key>
                    <string>Apple_APFS</string>
                </dict>
            </array>
        </dict>
    </array>
</dict>
</plist>"#;
        let entries = parse_macos_diskutil_plist(plist);
        assert!(entries.len() >= 4);
        let by_label = MountSpec {
            device: None,
            serial: None,
            label: Some("cargo_cache".to_string()),
            target: "/cache".to_string(),
            fs_type: None,
            options: Vec::new(),
            read_only: false,
        };
        assert_eq!(
            resolve_macos_disk_from_plist(&entries, &by_label).as_deref(),
            Some("/dev/disk2s1")
        );
        let fallback = MountSpec {
            device: None,
            serial: None,
            label: None,
            target: "/data".to_string(),
            fs_type: None,
            options: Vec::new(),
            read_only: false,
        };
        assert_eq!(
            resolve_macos_disk_from_plist(&entries, &fallback).as_deref(),
            Some("/dev/disk2")
        );
    }
}
