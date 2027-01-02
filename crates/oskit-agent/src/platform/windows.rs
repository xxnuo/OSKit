use std::ffi::c_void;
use std::fs;
use std::io::{self, Read, Write};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use oskit_proto::{
    ExecStartRequest, GuestBindMountSpec, HelloResponse, InitInstanceRequest, InitInstanceResponse,
    MountSpec, NetConfig, PrepareSnapshotResponse, SyncFsResponse, Tier2RootfsSpec, TrimFsRequest,
    TrimFsResponse, CAP_ARCHIVE, CAP_OSKIT_FS, CAP_PTY, CAP_SNAPSHOT_INIT, CAP_TRIM,
    PROTOCOL_VERSION,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, GetLastError, SetHandleInformation, ERROR_BROKEN_PIPE,
    ERROR_BUFFER_OVERFLOW, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, NO_ERROR, SYSTEMTIME, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DeleteVolumeMountPointW, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose,
    FlushFileBuffers, GetDriveTypeW, GetLogicalDrives, ReadFile, SetVolumeMountPointW, WriteFile,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    ClosePseudoConsole, CreatePseudoConsole, ResizePseudoConsole, COORD, HPCON,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, IOCTL_STORAGE_QUERY_PROPERTY,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, SetInformationJobObject, TerminateJobObject,
    JobObjectExtendedLimitInformation, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsHostname, GetComputerNameExW, GlobalMemoryStatusEx, SetComputerNameExW,
    SetSystemTime, MEMORYSTATUSEX,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, ResumeThread, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
};

use super::{ProcessWaiter, PtyControl, SignalControl, SpawnedProcess};
use crate::{run_agent_loop, Config};

const SERVICE_NAME: &str = "OSKitAgent";
const DRIVE_FIXED: u32 = 3;
static WIN_L2_VOLUMES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

struct HandleGuard(HANDLE);

unsafe impl Send for HandleGuard {}
unsafe impl Sync for HandleGuard {}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct PipeReader(HandleGuard);

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut n: u32 = 0;
        let want = buf.len().min(u32::MAX as usize) as u32;
        let ok = unsafe { ReadFile(self.0.0, buf.as_mut_ptr(), want, &mut n, ptr::null_mut()) };
        if ok != 0 {
            return Ok(n as usize);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED {
            return Ok(0);
        }
        Err(io::Error::from_raw_os_error(err as i32))
    }
}

struct PipeWriter(HandleGuard);

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut n: u32 = 0;
        let want = buf.len().min(u32::MAX as usize) as u32;
        let ok = unsafe { WriteFile(self.0.0, buf.as_ptr(), want, &mut n, ptr::null_mut()) };
        if ok != 0 {
            return Ok(n as usize);
        }
        Err(io::Error::last_os_error())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_hostname() -> Option<String> {
    let mut size: u32 = 0;
    unsafe {
        GetComputerNameExW(ComputerNameDnsHostname, ptr::null_mut(), &mut size);
    }
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u16; size as usize];
    let ok = unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut size) };
    if ok == 0 {
        return None;
    }
    String::from_utf16(&buf[..size as usize]).ok()
}

fn query_ram_bytes() -> u64 {
    let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    if unsafe { GlobalMemoryStatusEx(&mut status) } != 0 {
        status.ullTotalPhys
    } else {
        0
    }
}

pub(super) fn impl_guest_info() -> HelloResponse {
    let cpu_cores = thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    HelloResponse {
        protocol_version: PROTOCOL_VERSION,
        os: "windows".to_string(),
        arch: std::env::consts::ARCH.to_string(),
        kernel_release: std::env::var("OS").unwrap_or_else(|_| "Windows_NT".into()),
        cpu_cores,
        ram_bytes: query_ram_bytes(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        capabilities: CAP_PTY | CAP_ARCHIVE | CAP_SNAPSHOT_INIT | CAP_TRIM | CAP_OSKIT_FS,
        pid: std::process::id(),
        hostname: read_hostname(),
    }
}

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn run_powershell(script: &str) -> Result<String, String> {
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("powershell spawn failed: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!(
            "powershell failed ({:?}): {}",
            out.status.code(),
            if stderr.is_empty() { stdout } else { stderr }
        ))
    }
}

fn run_tool(prog: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(prog)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("{prog} spawn failed: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!(
            "{prog} {:?} failed ({:?}): {}",
            args,
            out.status.code(),
            if stderr.is_empty() { stdout } else { stderr }
        ))
    }
}

fn unix_ns_to_systemtime(unix_time_ns: u64) -> SYSTEMTIME {
    let total_secs = unix_time_ns / 1_000_000_000;
    let millis = ((unix_time_ns % 1_000_000_000) / 1_000_000) as u16;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = (secs_of_day / 3600) as u16;
    let minute = ((secs_of_day % 3600) / 60) as u16;
    let second = (secs_of_day % 60) as u16;
    // Howard Hinnant civil-from-days algorithm (UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    // 1970-01-01 was Thursday (4, with Sunday = 0).
    let dow = ((days + 4).rem_euclid(7)) as u16;
    SYSTEMTIME {
        wYear: year as u16,
        wMonth: m as u16,
        wDayOfWeek: dow,
        wDay: d as u16,
        wHour: hour,
        wMinute: minute,
        wSecond: second,
        wMilliseconds: millis,
    }
}

fn set_system_clock_utc(unix_time_ns: u64, warnings: &mut Vec<String>) -> bool {
    let st = unix_ns_to_systemtime(unix_time_ns);
    if unsafe { SetSystemTime(&st) } != 0 {
        true
    } else {
        warnings.push(format!(
            "SetSystemTime failed: {}",
            io::Error::last_os_error()
        ));
        false
    }
}

fn parse_ipv4_cidr(cidr: &str) -> Result<(String, String), String> {
    let trimmed = cidr.trim();
    let (ip_str, prefix_len) = match trimmed.split_once('/') {
        Some((ip, p)) => {
            let len: u32 = p
                .parse()
                .map_err(|e| format!("invalid CIDR prefix '{p}' in '{cidr}': {e}"))?;
            if len > 32 {
                return Err(format!("IPv4 CIDR prefix out of range: {len}"));
            }
            (ip.trim(), len)
        }
        None => (trimmed, 24),
    };
    let octets: Vec<u8> = ip_str
        .split('.')
        .map(|s| s.parse::<u8>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid IPv4 address '{ip_str}': {e}"))?;
    if octets.len() != 4 {
        return Err(format!("invalid IPv4 address '{ip_str}'"));
    }
    let mask_u32: u32 = if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    };
    let m = mask_u32.to_be_bytes();
    Ok((
        format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]),
        format!("{}.{}.{}.{}", m[0], m[1], m[2], m[3]),
    ))
}

// Win32 Disk/Volume IOCTL constants (winioctl.h)
const IOCTL_DISK_GET_DRIVE_GEOMETRY: u32 = 0x0007_0000;
const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: u32 = 0x0007_0050;
const IOCTL_DISK_UPDATE_PROPERTIES: u32 = 0x0007_0140;
const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
const IOCTL_DISK_GROW_PARTITION: u32 = 0x0007_C0D0;
const IOCTL_DISK_SET_DISK_ATTRIBUTES: u32 = 0x0007_C0F4;
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const FSCTL_EXTEND_VOLUME: u32 = 0x0009_00F0;

const DISK_ATTRIBUTE_OFFLINE: u64 = 0x0000_0000_0000_0001;
const DISK_ATTRIBUTE_READ_ONLY: u64 = 0x0000_0000_0000_0002;
const PARTITION_STYLE_MBR: u32 = 0;
const PARTITION_STYLE_GPT: u32 = 1;
const PARTITION_STYLE_RAW: u32 = 2;

const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_TUNNEL: u32 = 131;
const IF_OPER_STATUS_UP: u32 = 1;
const GAA_FLAG_SKIP_UNICAST: u32 = 0x0001;
const GAA_FLAG_SKIP_ANYCAST: u32 = 0x0002;
const GAA_FLAG_SKIP_MULTICAST: u32 = 0x0004;
const GAA_FLAG_SKIP_DNS_SERVER: u32 = 0x0008;

#[repr(C)]
struct IpAdapterAddressesPrefix {
    length: u32,
    if_index: u32,
    next: *const IpAdapterAddressesPrefix,
    adapter_name: *const u8,
    first_unicast: *const c_void,
    first_anycast: *const c_void,
    first_multicast: *const c_void,
    first_dns_server: *const c_void,
    dns_suffix: *const u16,
    description: *const u16,
    friendly_name: *const u16,
    physical_address: [u8; 8],
    physical_address_length: u32,
    flags: u32,
    mtu: u32,
    if_type: u32,
    oper_status: u32,
}

#[derive(Debug, Clone)]
struct WinNetAdapter {
    if_index: Option<u32>,
    friendly_name: String,
    description: String,
    mac_hex: Option<String>,
    if_type: u32,
    oper_status: u32,
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 1024 && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

fn enumerate_adapters_win32() -> Option<Vec<WinNetAdapter>> {
    type GetAdaptersAddressesFn = unsafe extern "system" fn(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        adapter_addresses: *mut IpAdapterAddressesPrefix,
        size_pointer: *mut u32,
    ) -> u32;

    let dll_w = to_wide("iphlpapi.dll");
    let module = unsafe { LoadLibraryW(dll_w.as_ptr()) };
    if module.is_null() {
        return None;
    }
    let proc_ptr = unsafe { GetProcAddress(module, c"GetAdaptersAddresses".as_ptr().cast()) };
    let Some(raw_fn) = proc_ptr else {
        unsafe { FreeLibrary(module) };
        return None;
    };
    let get_adapters: GetAdaptersAddressesFn = unsafe { std::mem::transmute(raw_fn) };

    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    let mut buf_len: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];
    let mut rc = unsafe {
        get_adapters(
            0,
            flags,
            ptr::null_mut(),
            buf.as_mut_ptr().cast::<IpAdapterAddressesPrefix>(),
            &mut buf_len,
        )
    };
    if rc == ERROR_BUFFER_OVERFLOW {
        buf.resize((buf_len as usize).max(16 * 1024), 0);
        rc = unsafe {
            get_adapters(
                0,
                flags,
                ptr::null_mut(),
                buf.as_mut_ptr().cast::<IpAdapterAddressesPrefix>(),
                &mut buf_len,
            )
        };
    }
    if rc != NO_ERROR {
        unsafe { FreeLibrary(module) };
        return None;
    }

    let mut adapters = Vec::new();
    let mut cur = buf.as_ptr().cast::<IpAdapterAddressesPrefix>();
    while !cur.is_null() {
        let node = unsafe { &*cur };
        let friendly_name = unsafe { wide_ptr_to_string(node.friendly_name) };
        let description = unsafe { wide_ptr_to_string(node.description) };
        let mac_hex = if node.physical_address_length == 6 {
            let mut s = String::with_capacity(12);
            for b in &node.physical_address[..6] {
                s.push_str(&format!("{b:02X}"));
            }
            Some(s)
        } else {
            None
        };
        adapters.push(WinNetAdapter {
            if_index: (node.if_index != 0).then_some(node.if_index),
            friendly_name,
            description,
            mac_hex,
            if_type: node.if_type,
            oper_status: node.oper_status,
        });
        cur = node.next;
    }
    unsafe { FreeLibrary(module) };
    Some(adapters)
}

fn select_primary_adapter_win32(
    adapters: &[WinNetAdapter],
    requested: Option<&str>,
) -> Option<WinNetAdapter> {
    if let Some(req) = requested
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("eth0"))
    {
        let req_l = req.to_ascii_lowercase();
        if let Some(found) = adapters.iter().find(|a| {
            a.friendly_name.eq_ignore_ascii_case(req)
                || a.description.to_ascii_lowercase().contains(&req_l)
        }) {
            return Some(found.clone());
        }
    }
    let non_loopback: Vec<&WinNetAdapter> = adapters
        .iter()
        .filter(|a| {
            a.if_type != IF_TYPE_SOFTWARE_LOOPBACK
                && a.if_type != IF_TYPE_TUNNEL
                && !a.description.to_ascii_lowercase().contains("loopback")
        })
        .collect();
    if let Some(found) = non_loopback.iter().find(|a| {
        let d = a.description.to_ascii_lowercase();
        d.contains("virtio")
            || d.contains("red hat")
            || d.contains("netkvm")
            || d.contains("pro/1000")
            || d.contains("82574l")
    }) {
        return Some((*found).clone());
    }
    if let Some(found) = non_loopback
        .iter()
        .find(|a| a.oper_status == IF_OPER_STATUS_UP && a.if_type == IF_TYPE_ETHERNET_CSMACD)
    {
        return Some((*found).clone());
    }
    if let Some(found) = non_loopback
        .iter()
        .find(|a| a.oper_status == IF_OPER_STATUS_UP)
    {
        return Some((*found).clone());
    }
    non_loopback.first().map(|a| (*a).clone())
}

fn flush_dns_cache_win32() -> bool {
    type DnsFlushResolverCacheFn = unsafe extern "system" fn() -> i32;
    let dll_w = to_wide("dnsapi.dll");
    let module = unsafe { LoadLibraryW(dll_w.as_ptr()) };
    if module.is_null() {
        return false;
    }
    let ok = if let Some(raw_fn) =
        unsafe { GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) }
    {
        let flush: DnsFlushResolverCacheFn = unsafe { std::mem::transmute(raw_fn) };
        unsafe { flush() != 0 }
    } else {
        false
    };
    unsafe { FreeLibrary(module) };
    ok
}

fn run_stdin_tool(prog: &str, args: &[&str], stdin_script: &str) -> Result<String, String> {
    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("{prog} spawn failed: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_script.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("{prog} wait failed: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!(
            "{prog} exited {:?}: {}",
            out.status.code(),
            if stderr.is_empty() { stdout } else { stderr }
        ))
    }
}

fn detect_primary_adapter(requested: Option<&str>) -> Result<WinNetAdapter, String> {
    // Fast native Win32 path (< 2 ms, zero powershell.exe process spawn).
    if let Some(adapters) = enumerate_adapters_win32()
        && let Some(selected) = select_primary_adapter_win32(&adapters, requested)
    {
        return Ok(selected);
    }

    // Fallback via PowerShell only if Win32 iphlpapi enumeration failed.
    if let Some(req) = requested
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("eth0"))
    {
        let q = ps_quote(req);
        let script = format!(
            "$a = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -eq {q} -or $_.InterfaceDescription -like ('*' + {q} + '*') }} | Select-Object -First 1; \
             if ($a) {{ $a.Name }}"
        );
        if let Ok(name) = run_powershell(&script)
            && !name.is_empty()
        {
            return Ok(WinNetAdapter {
                if_index: None,
                friendly_name: name,
                description: String::new(),
                mac_hex: None,
                if_type: IF_TYPE_ETHERNET_CSMACD,
                oper_status: IF_OPER_STATUS_UP,
            });
        }
    }
    let fallback_script = "$all = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -notmatch 'Loopback' -and $_.Status -ne 'Disabled' }; \
         $a = $all | Where-Object { $_.InterfaceDescription -match 'VirtIO|Red Hat|NetKVM|Intel\\(R\\) PRO/1000|82574L' } | Select-Object -First 1; \
         if (-not $a) { $a = $all | Where-Object { $_.Status -eq 'Up' -and $_.PhysicalMediaType -match '802.3|Unspecified' } | Select-Object -First 1 }; \
         if (-not $a) { $a = $all | Select-Object -First 1 }; \
         if ($a) { $a.Name }";
    let name = run_powershell(fallback_script)?;
    if name.is_empty() {
        Err("no matching network adapter found".into())
    } else {
        Ok(WinNetAdapter {
            if_index: None,
            friendly_name: name,
            description: String::new(),
            mac_hex: None,
            if_type: IF_TYPE_ETHERNET_CSMACD,
            oper_status: IF_OPER_STATUS_UP,
        })
    }
}

fn configure_network(net: &NetConfig, warnings: &mut Vec<String>) -> bool {
    let adapter = match detect_primary_adapter(net.iface.as_deref()) {
        Ok(a) => a,
        Err(e) => {
            warnings.push(e);
            return false;
        }
    };
    let alias = adapter.friendly_name.clone();
    // Numeric interface index is pure ASCII and locale-independent in `netsh.exe`.
    let netsh_iface = adapter
        .if_index
        .map(|i| i.to_string())
        .unwrap_or_else(|| format!("\"{alias}\""));
    let mut ok = true;

    // 1. MAC address: fast-skip via Win32 GetAdaptersAddresses when already matching,
    //    or when the NIC holds OSKit's snapshot template MAC (`02:4F:00:00:00:02`) and
    //    hardware MAC override is not forced (host `oskit-net` dynamically learns guest MACs).
    if let Some(ref mac) = net.mac {
        let force_hw_mac = super::env_flag_enabled("OSKIT_FORCE_HW_MAC");
        match super::should_skip_windows_mac_update(adapter.mac_hex.as_deref(), mac, force_hw_mac) {
            Ok(true) => {}
            Ok(false) => {
                let mac_hex = super::normalize_mac_hex(mac).unwrap_or_default();
                let script = format!(
                    "$name = {name}; $mac = {mac}; \
                     $cur = ((Get-NetAdapter -Name $name -ErrorAction SilentlyContinue).MacAddress -replace '[^0-9A-Fa-f]','').ToUpper(); \
                     if ($cur -eq $mac) {{ Write-Output 'UNCHANGED'; exit 0 }}; \
                     $set = $false; \
                     try {{ Set-NetAdapterAdvancedProperty -Name $name -RegistryKeyword 'NetworkAddress' -RegistryValue $mac -NoRestart -ErrorAction Stop; $set = $true }} catch {{}}; \
                     if (-not $set) {{ Set-NetAdapter -Name $name -MacAddress $mac -Confirm:$false -ErrorAction Stop }}; \
                     Restart-NetAdapter -Name $name -Confirm:$false -ErrorAction Stop; \
                     for ($i = 0; $i -lt 40; $i++) {{ \
                       if ((Get-NetAdapter -Name $name -ErrorAction SilentlyContinue).Status -eq 'Up') {{ break }}; \
                       Start-Sleep -Milliseconds 25 \
                     }}",
                    name = ps_quote(&alias),
                    mac = ps_quote(&mac_hex)
                );
                if let Err(e) = run_powershell(&script) {
                    warnings.push(format!("set MAC on {alias} failed: {e}"));
                    ok = false;
                }
            }
            Err(e) => {
                warnings.push(e);
                ok = false;
            }
        }
    }

    // 2. Single-process `netsh.exe` batch for MTU + IPv4 + gateway + DNS (zero PowerShell).
    let parsed_ip = match net.ip_cidr.as_deref() {
        Some(cidr) => match parse_ipv4_cidr(cidr) {
            Ok(pair) => Some(pair),
            Err(e) => {
                warnings.push(e);
                ok = false;
                None
            }
        },
        None => None,
    };

    let mut batch = String::with_capacity(512);
    if let Some(mtu) = net.mtu {
        batch.push_str(&format!(
            "interface ipv4 set subinterface {netsh_iface} mtu={mtu} store=persistent\n"
        ));
    }
    if let Some((ref ip, ref mask)) = parsed_ip {
        if let Some(ref gw) = net.gateway {
            batch.push_str(&format!(
                "interface ipv4 set address name={netsh_iface} source=static address={ip} mask={mask} gateway={gw} gwmetric=1\n"
            ));
        } else {
            batch.push_str(&format!(
                "interface ipv4 set address name={netsh_iface} source=static address={ip} mask={mask}\n"
            ));
        }
    } else if let Some(ref gw) = net.gateway {
        batch.push_str(&format!(
            "interface ipv4 delete route 0.0.0.0/0 interface={netsh_iface}\n\
             interface ipv4 add route 0.0.0.0/0 interface={netsh_iface} nexthop={gw}\n"
        ));
    }
    if !net.dns.is_empty() {
        batch.push_str(&format!(
            "interface ipv4 set dnsservers name={netsh_iface} source=static address={} register=primary validate=no\n",
            net.dns[0]
        ));
        for (idx, dns) in net.dns.iter().enumerate().skip(1) {
            batch.push_str(&format!(
                "interface ipv4 add dnsservers name={netsh_iface} address={dns} index={} validate=no\n",
                idx + 1
            ));
        }
    }

    let batch_ok = if batch.is_empty() {
        true
    } else {
        run_stdin_tool("netsh.exe", &[], &batch).is_ok()
    };

    if !batch_ok {
        let target_id = adapter
            .if_index
            .map(|i| i.to_string())
            .unwrap_or_else(|| alias.clone());
        let name_arg = format!("name={target_id}");

        if let Some(mtu) = net.mtu {
            let mtu_arg = format!("mtu={mtu}");
            if let Err(e) = run_tool(
                "netsh.exe",
                &[
                    "interface",
                    "ipv4",
                    "set",
                    "subinterface",
                    &target_id,
                    &mtu_arg,
                    "store=persistent",
                ],
            ) {
                if let Err(e2) = run_tool(
                    "netsh.exe",
                    &[
                        "interface",
                        "ipv4",
                        "set",
                        "subinterface",
                        &name_arg,
                        &mtu_arg,
                        "store=persistent",
                    ],
                ) {
                    warnings.push(format!("set MTU failed: {e}; {e2}"));
                    ok = false;
                }
            }
        }

        if let Some((ref ip, ref mask)) = parsed_ip {
            let addr_arg = format!("address={ip}");
            let mask_arg = format!("mask={mask}");
            let mut args = vec![
                "interface",
                "ipv4",
                "set",
                "address",
                &name_arg,
                "source=static",
                &addr_arg,
                &mask_arg,
            ];
            let gw_arg;
            if let Some(ref gw) = net.gateway {
                gw_arg = format!("gateway={gw}");
                args.push(&gw_arg);
                args.push("gwmetric=1");
            }
            if let Err(e) = run_tool("netsh.exe", &args) {
                warnings.push(format!("set static IPv4 on {alias} failed: {e}"));
                ok = false;
            }
        } else if let Some(ref gw) = net.gateway {
            let iface_arg = format!("interface={target_id}");
            let hop_arg = format!("nexthop={gw}");
            let _ = run_tool(
                "netsh.exe",
                &["interface", "ipv4", "delete", "route", "0.0.0.0/0", &iface_arg],
            );
            if let Err(e) = run_tool(
                "netsh.exe",
                &[
                    "interface",
                    "ipv4",
                    "add",
                    "route",
                    "0.0.0.0/0",
                    &iface_arg,
                    &hop_arg,
                ],
            ) {
                warnings.push(format!("set default gateway on {alias} failed: {e}"));
                ok = false;
            }
        }

        if !net.dns.is_empty() {
            let dns0 = format!("address={}", net.dns[0]);
            if let Err(e) = run_tool(
                "netsh.exe",
                &[
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    &name_arg,
                    "source=static",
                    &dns0,
                    "register=primary",
                    "validate=no",
                ],
            ) {
                warnings.push(format!("set DNS on {alias} failed: {e}"));
                ok = false;
            }
            for (idx, dns) in net.dns.iter().enumerate().skip(1) {
                let addr_arg = format!("address={dns}");
                let idx_arg = format!("index={}", idx + 1);
                if let Err(e) = run_tool(
                    "netsh.exe",
                    &[
                        "interface",
                        "ipv4",
                        "add",
                        "dnsservers",
                        &name_arg,
                        &addr_arg,
                        &idx_arg,
                        "validate=no",
                    ],
                ) {
                    warnings.push(format!("add DNS {dns} on {alias} failed: {e}"));
                    ok = false;
                }
            }
        }
    }

    if !net.dns.is_empty() && !flush_dns_cache_win32() {
        let _ = run_tool("ipconfig.exe", &["/flushdns"]);
    }

    ok
}

fn read_physical_drive_serial(disk_num: u32) -> Option<String> {
    let path = format!("\\\\.\\PhysicalDrive{disk_num}");
    let wide = to_wide(&path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let _guard = HandleGuard(handle);

    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out_buf = [0u8; 4096];
    let mut bytes_returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast(),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            out_buf.as_mut_ptr().cast(),
            out_buf.len() as u32,
            &mut bytes_returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 || (bytes_returned as usize) < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return None;
    }
    let desc = unsafe { ptr::read_unaligned(out_buf.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()) };
    let off = desc.SerialNumberOffset as usize;
    if off == 0 || off >= bytes_returned as usize {
        return None;
    }
    let tail = &out_buf[off..bytes_returned as usize];
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    let serial = String::from_utf8_lossy(&tail[..end]).trim().to_string();
    (!serial.is_empty()).then_some(serial)
}

fn resolve_windows_disk_number(spec: &MountSpec) -> Result<u32, String> {
    if spec.serial.is_none()
        && let Some(ref dev) = spec.device
        && let Some(n) = super::parse_windows_disk_number_hint(dev)
    {
        return Ok(n);
    }
    if let Some(ref serial) = spec.serial {
        let want = serial.trim();
        let trunc = if want.len() > 20 { &want[..20] } else { want };
        // Probe hinted slot/device drive numbers first to short-circuit on the first IOCTL.
        for disk_num in super::preferred_windows_disk_candidates(spec) {
            if let Some(found) = read_physical_drive_serial(disk_num) {
                if found.eq_ignore_ascii_case(want) || found.eq_ignore_ascii_case(trunc) {
                    return Ok(disk_num);
                }
            }
        }
        let script = format!(
            "$s = {want}; $t = {trunc}; \
             $d = Get-Disk | Where-Object {{ $_.SerialNumber -and ($_.SerialNumber.Trim() -ieq $s -or $_.SerialNumber.Trim() -ieq $t -or $_.SerialNumber.Trim() -ilike ('*' + $t + '*')) }} | Select-Object -First 1; \
             if ($d) {{ $d.Number }}",
            want = ps_quote(want),
            trunc = ps_quote(trunc),
        );
        if let Ok(out) = run_powershell(&script) {
            if let Ok(n) = out.trim().parse::<u32>() {
                return Ok(n);
            }
        }
    }
    if let Some(ref dev) = spec.device
        && let Some(n) = super::parse_windows_disk_number_hint(dev)
    {
        return Ok(n);
    }
    if let Some(ref label) = spec.label {
        let script = format!(
            "$v = Get-Volume -FileSystemLabel {lbl} -ErrorAction SilentlyContinue | Select-Object -First 1; \
             if ($v) {{ $p = Get-Partition -Volume $v -ErrorAction SilentlyContinue | Select-Object -First 1; if ($p) {{ $p.DiskNumber }} }}",
            lbl = ps_quote(label)
        );
        if let Ok(out) = run_powershell(&script) {
            if let Ok(n) = out.trim().parse::<u32>() {
                return Ok(n);
            }
        }
    }
    Err("could not resolve target Windows disk number".into())
}

fn parse_drive_letter(target: &str) -> Option<char> {
    let t = target.trim();
    let bytes = t.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
        return Some((bytes[0] as char).to_ascii_uppercase());
    }
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some((bytes[0] as char).to_ascii_uppercase());
    }
    if bytes.len() == 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return Some((bytes[0] as char).to_ascii_uppercase());
    }
    None
}

#[repr(C)]
struct SetDiskAttributes {
    version: u32,
    persist: u8,
    reserved1: [u8; 3],
    attributes: u64,
    attributes_mask: u64,
    reserved2: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DiskExtent {
    disk_number: u32,
    _pad: u32,
    starting_offset: i64,
    extent_length: i64,
}

#[repr(C)]
struct VolumeDiskExtentsHeader {
    number_of_disk_extents: u32,
    _pad: u32,
    extents: [DiskExtent; 1],
}

#[repr(C)]
struct DiskGrowPartition {
    partition_number: u32,
    _pad: u32,
    bytes_to_grow: i64,
}

#[repr(C)]
struct DiskGeometry {
    cylinders: i64,
    media_type: u32,
    tracks_per_cylinder: u32,
    sectors_per_track: u32,
    bytes_per_sector: u32,
}

fn open_device_handle(path: &str, access: u32) -> Option<HandleGuard> {
    let wide = to_wide(path);
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        None
    } else {
        Some(HandleGuard(h))
    }
}

fn ioctl_disk_update_properties(handle: HANDLE) {
    let mut returned: u32 = 0;
    unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_UPDATE_PROPERTIES,
            ptr::null(),
            0,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
        );
    }
}

fn ioctl_set_disk_online_rw(handle: HANDLE, read_only: bool) -> bool {
    let attrs = SetDiskAttributes {
        version: std::mem::size_of::<SetDiskAttributes>() as u32,
        persist: 1,
        reserved1: [0; 3],
        attributes: if read_only { DISK_ATTRIBUTE_READ_ONLY } else { 0 },
        attributes_mask: DISK_ATTRIBUTE_OFFLINE | DISK_ATTRIBUTE_READ_ONLY,
        reserved2: [0; 4],
    };
    let mut returned: u32 = 0;
    unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_SET_DISK_ATTRIBUTES,
            (&attrs as *const SetDiskAttributes).cast(),
            std::mem::size_of::<SetDiskAttributes>() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
        ) != 0
    }
}

fn query_volume_primary_extent(vol_dev_no_slash: &str) -> Option<DiskExtent> {
    let guard = open_device_handle(vol_dev_no_slash, 0)
        .or_else(|| open_device_handle(vol_dev_no_slash, GENERIC_READ))?;
    let mut buf = [0u8; 512];
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            guard.0,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            ptr::null(),
            0,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 || (returned as usize) < std::mem::size_of::<VolumeDiskExtentsHeader>() {
        return None;
    }
    let hdr = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<VolumeDiskExtentsHeader>()) };
    if hdr.number_of_disk_extents == 0 {
        return None;
    }
    Some(hdr.extents[0])
}

/// Scans `FindFirstVolumeW` + `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` to find the largest
/// existing volume (`\\?\Volume{GUID}\`) residing on `disk_num`.
fn find_largest_volume_guid_on_disk(disk_num: u32) -> Option<String> {
    let mut buf = [0u16; 260];
    let h = unsafe { FindFirstVolumeW(buf.as_mut_ptr(), buf.len() as u32) };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut best: Option<(i64, String)> = None;
    loop {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        if len > 0 {
            let vol_with_slash = String::from_utf16_lossy(&buf[..len]);
            let vol_dev = vol_with_slash.trim_end_matches('\\');
            if let Some(ext) = query_volume_primary_extent(vol_dev)
                && ext.disk_number == disk_num
            {
                let replace = best
                    .as_ref()
                    .map(|(best_len, _)| ext.extent_length > *best_len)
                    .unwrap_or(true);
                if replace {
                    let normalized = if vol_with_slash.ends_with('\\') {
                        vol_with_slash
                    } else {
                        format!("{vol_with_slash}\\")
                    };
                    best = Some((ext.extent_length, normalized));
                }
            }
        }
        buf.fill(0);
        if unsafe { FindNextVolumeW(h, buf.as_mut_ptr(), buf.len() as u32) } == 0 {
            break;
        }
    }
    unsafe {
        let _ = FindVolumeClose(h);
    }
    best.map(|(_, guid)| guid)
}

#[derive(Debug, Clone, Copy)]
struct ParsedPartitionInfo {
    partition_number: u32,
    starting_offset: i64,
    partition_length: i64,
}

struct ParsedDriveLayout {
    partition_style: u32,
    gpt_usable_end: Option<i64>,
    partitions: Vec<ParsedPartitionInfo>,
}

fn query_drive_layout_ex(disk_handle: HANDLE) -> Option<ParsedDriveLayout> {
    let mut buf = vec![0u8; 16 * 1024];
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            disk_handle,
            IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
            ptr::null(),
            0,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 || (returned as usize) < 48 {
        return None;
    }
    let partition_style = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    let partition_count = u32::from_le_bytes(buf[4..8].try_into().unwrap()) as usize;
    let gpt_usable_end = if partition_style == PARTITION_STYLE_GPT {
        let start_usable = i64::from_le_bytes(buf[24..32].try_into().unwrap());
        let usable_len = i64::from_le_bytes(buf[32..40].try_into().unwrap());
        start_usable.checked_add(usable_len)
    } else {
        None
    };

    const ENTRY_STRIDE: usize = 144;
    let max_entries = ((returned as usize).saturating_sub(48)) / ENTRY_STRIDE;
    let count = partition_count.min(max_entries);
    let mut partitions = Vec::new();
    for i in 0..count {
        let off = 48 + i * ENTRY_STRIDE;
        let starting_offset = i64::from_le_bytes(buf[off + 8..off + 16].try_into().unwrap());
        let partition_length = i64::from_le_bytes(buf[off + 16..off + 24].try_into().unwrap());
        let partition_number = u32::from_le_bytes(buf[off + 24..off + 28].try_into().unwrap());
        if partition_number > 0 && partition_length > 0 {
            partitions.push(ParsedPartitionInfo {
                partition_number,
                starting_offset,
                partition_length,
            });
        }
    }
    Some(ParsedDriveLayout {
        partition_style,
        gpt_usable_end,
        partitions,
    })
}

fn query_disk_length_bytes(handle: HANDLE) -> Option<i64> {
    let mut length: i64 = 0;
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_LENGTH_INFO,
            ptr::null(),
            0,
            (&mut length as *mut i64).cast(),
            std::mem::size_of::<i64>() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    (ok != 0 && returned >= 8 && length > 0).then_some(length)
}

fn query_bytes_per_sector(handle: HANDLE) -> i64 {
    let mut geom: DiskGeometry = unsafe { std::mem::zeroed() };
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY,
            ptr::null(),
            0,
            (&mut geom as *mut DiskGeometry).cast(),
            std::mem::size_of::<DiskGeometry>() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok != 0 && geom.bytes_per_sector >= 512 {
        i64::from(geom.bytes_per_sector)
    } else {
        512
    }
}

/// Fast native Win32 mount path for already-partitioned/formatted L2 volumes (0 powershell.exe).
/// Returns `Ok(Some(dev))` on success, `Ok(None)` if the disk is unformatted RAW and needs init.
fn try_mount_volume_win32_fast(
    disk_num: u32,
    spec: &MountSpec,
    drive_letter: Option<char>,
    norm_dir: &str,
) -> Result<Option<String>, String> {
    let disk_path = format!("\\\\.\\PhysicalDrive{disk_num}");
    let disk_guard = open_device_handle(&disk_path, GENERIC_READ | GENERIC_WRITE)
        .ok_or_else(|| format!("open {disk_path} failed: {}", io::Error::last_os_error()))?;

    ioctl_disk_update_properties(disk_guard.0);
    let _ = ioctl_set_disk_online_rw(disk_guard.0, spec.read_only);
    ioctl_disk_update_properties(disk_guard.0);

    let layout = query_drive_layout_ex(disk_guard.0);
    let is_raw = layout.as_ref().is_some_and(|l| {
        l.partition_style == PARTITION_STYLE_RAW || l.partitions.is_empty()
    });
    if is_raw {
        return Ok(None);
    }

    // Wait briefly for Windows Volume Manager to expose the volume after Online transition.
    let mut vol_guid = find_largest_volume_guid_on_disk(disk_num);
    if vol_guid.is_none() {
        const BACKOFF_MS: &[u64] = &[5, 10, 25];
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        let mut backoff_idx = 0usize;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            let delay = Duration::from_millis(BACKOFF_MS[backoff_idx]).min(left);
            backoff_idx = (backoff_idx + 1).min(BACKOFF_MS.len() - 1);
            thread::sleep(delay);
            vol_guid = find_largest_volume_guid_on_disk(disk_num);
            if vol_guid.is_some() {
                break;
            }
        }
    }
    let Some(vol_guid) = vol_guid else {
        return Ok(None);
    };

    if let Some(letter) = drive_letter {
        let mount_path = format!("{letter}:\\");
        let mp_w = to_wide(&mount_path);
        let vol_w = to_wide(&vol_guid);
        unsafe {
            let _ = DeleteVolumeMountPointW(mp_w.as_ptr());
        }
        if unsafe { SetVolumeMountPointW(mp_w.as_ptr(), vol_w.as_ptr()) } == 0 {
            return Err(format!(
                "SetVolumeMountPointW({mount_path}, {vol_guid}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let dev_path = format!("\\\\.\\{letter}:");
        if let Ok(mut list) = WIN_L2_VOLUMES.lock()
            && !list.iter().any(|p| p.eq_ignore_ascii_case(&dev_path))
        {
            list.push(dev_path);
        }
    } else {
        let mount_path = if norm_dir.ends_with('\\') {
            norm_dir.to_string()
        } else {
            format!("{norm_dir}\\")
        };
        let mp_w = to_wide(&mount_path);
        let vol_w = to_wide(&vol_guid);
        unsafe {
            let _ = DeleteVolumeMountPointW(mp_w.as_ptr());
        }
        if unsafe { SetVolumeMountPointW(mp_w.as_ptr(), vol_w.as_ptr()) } == 0 {
            return Err(format!(
                "SetVolumeMountPointW({mount_path}, {vol_guid}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let vol_dev = vol_guid.trim_end_matches('\\');
        if !vol_dev.is_empty()
            && let Ok(mut list) = WIN_L2_VOLUMES.lock()
            && !list.iter().any(|p| p.eq_ignore_ascii_case(vol_dev))
        {
            list.push(vol_dev.to_string());
        }
    }

    Ok(Some(format!("PhysicalDrive{disk_num}")))
}

fn mount_volume(spec: &MountSpec) -> Result<String, String> {
    let disk_num = resolve_windows_disk_number(spec)?;
    let drive_letter = parse_drive_letter(&spec.target);

    let mut norm_dir = spec.target.replace('/', "\\");
    if drive_letter.is_none() && norm_dir.starts_with('\\') && !norm_dir.starts_with("\\\\") {
        let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        norm_dir = format!("{}{norm_dir}", sys_drive.trim_end_matches('\\'));
    }
    if drive_letter.is_none() {
        fs::create_dir_all(&norm_dir)
            .map_err(|e| format!("mkdir {} failed: {e}", norm_dir))?;
    }

    // Fast native Win32 path: IOCTL_DISK_SET_DISK_ATTRIBUTES + FindFirstVolumeW +
    // IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS + SetVolumeMountPointW (0 powershell.exe spawns).
    if let Ok(Some(mounted_dev)) = try_mount_volume_win32_fast(disk_num, spec, drive_letter, &norm_dir)
    {
        return Ok(mounted_dev);
    }

    // Fallback to single PowerShell script only for brand-new unpartitioned RAW volumes
    // (or if Win32 mount point assignment failed).
    let fs_name = match spec.fs_type.as_deref().map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("refs") => "ReFS",
        Some("exfat") => "exFAT",
        Some("fat32") | Some("vfat") => "FAT32",
        _ => "NTFS",
    };
    let label = spec.label.as_deref().unwrap_or("");
    let ro_bool = if spec.read_only { "$true" } else { "$false" };

    let init_script = format!(
        "Update-Disk -Number {disk_num} -ErrorAction SilentlyContinue; \
         $disk = Get-Disk -Number {disk_num} -ErrorAction Stop; \
         if ($disk.IsOffline) {{ Set-Disk -Number {disk_num} -IsOffline $false -ErrorAction Stop }}; \
         if (-not {ro_bool} -and $disk.IsReadOnly) {{ Set-Disk -Number {disk_num} -IsReadOnly $false -ErrorAction Stop }}; \
         Update-Disk -Number {disk_num} -ErrorAction SilentlyContinue; \
         $disk = Get-Disk -Number {disk_num} -ErrorAction Stop; \
         if ($disk.PartitionStyle -eq 'RAW') {{ \
           if ({ro_bool}) {{ throw 'cannot mount uninitialized RAW disk read-only' }}; \
           Initialize-Disk -Number {disk_num} -PartitionStyle GPT -ErrorAction Stop | Out-Null; \
           $part = New-Partition -DiskNumber {disk_num} -UseMaximumSize -ErrorAction Stop; \
           $fmtParams = @{{ Partition = $part; FileSystem = {fs}; Confirm = $false; ErrorAction = 'Stop' }}; \
           if ({lbl} -ne '') {{ $fmtParams['NewFileSystemLabel'] = {lbl} }}; \
           Format-Volume @fmtParams | Out-Null; \
         }}; \
         $part = Get-Partition -DiskNumber {disk_num} -ErrorAction Stop | Where-Object {{ $_.Type -notin @('Reserved','System','Unknown') }} | Sort-Object Size -Descending | Select-Object -First 1; \
         if (-not $part) {{ $part = Get-Partition -DiskNumber {disk_num} -ErrorAction Stop | Sort-Object Size -Descending | Select-Object -First 1 }}; \
         if (-not $part) {{ throw 'no usable partition on disk' }}; \
         if ({ro_bool}) {{ Set-Disk -Number {disk_num} -IsReadOnly $true -ErrorAction Stop }}; \
         $vol = Get-Volume -Partition $part -ErrorAction SilentlyContinue; \
         $vpath = if ($vol -and $vol.Path) {{ $vol.Path }} else {{ ($part.AccessPaths | Where-Object {{ $_ -like '\\\\?\\Volume*' }} | Select-Object -First 1) }}; \
         Write-Output ($part.PartitionNumber.ToString() + '|' + $(if ($vpath) {{ $vpath }} else {{ '' }}))",
        disk_num = disk_num,
        ro_bool = ro_bool,
        fs = ps_quote(fs_name),
        lbl = ps_quote(label),
    );
    let info = run_powershell(&init_script)?;
    let (part_num_str, vol_guid_path) = info.split_once('|').unwrap_or((info.as_str(), ""));
    let part_num: u32 = part_num_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid partition number output: '{info}'"))?;
    let vol_guid = vol_guid_path.trim();

    if let Some(letter) = drive_letter {
        let mount_path = format!("{letter}:\\");
        let mp_w = to_wide(&mount_path);
        let mut mounted = false;
        if !vol_guid.is_empty() {
            let vol_norm = if vol_guid.ends_with('\\') {
                vol_guid.to_string()
            } else {
                format!("{vol_guid}\\")
            };
            let vol_w = to_wide(&vol_norm);
            unsafe {
                let _ = DeleteVolumeMountPointW(mp_w.as_ptr());
                mounted = SetVolumeMountPointW(mp_w.as_ptr(), vol_w.as_ptr()) != 0;
            }
        }
        if !mounted {
            let assign_script = format!(
                "$p = Get-Partition -DiskNumber {disk_num} -PartitionNumber {part_num} -ErrorAction Stop; \
                 if ($p.DriveLetter -ne '{letter}') {{ \
                   Set-Partition -DiskNumber {disk_num} -PartitionNumber {part_num} -NewDriveLetter '{letter}' -ErrorAction Stop \
                 }}"
            );
            run_powershell(&assign_script)?;
        }
        let dev_path = format!("\\\\.\\{letter}:");
        if let Ok(mut list) = WIN_L2_VOLUMES.lock()
            && !list.iter().any(|p| p.eq_ignore_ascii_case(&dev_path))
        {
            list.push(dev_path);
        }
    } else {
        let mount_path = if norm_dir.ends_with('\\') {
            norm_dir.clone()
        } else {
            format!("{norm_dir}\\")
        };
        let mut mounted = false;
        if !vol_guid.is_empty() {
            let vol_norm = if vol_guid.ends_with('\\') {
                vol_guid.to_string()
            } else {
                format!("{vol_guid}\\")
            };
            let mp_w = to_wide(&mount_path);
            let vol_w = to_wide(&vol_norm);
            unsafe {
                let _ = DeleteVolumeMountPointW(mp_w.as_ptr());
                mounted = SetVolumeMountPointW(mp_w.as_ptr(), vol_w.as_ptr()) != 0;
            }
        }
        if !mounted {
            let access_script = format!(
                "$existing = (Get-Partition -DiskNumber {disk_num} -PartitionNumber {part_num} -ErrorAction SilentlyContinue).AccessPaths; \
                 if (-not ($existing -and ($existing -contains {mp_slash} -or $existing -contains {mp}))) {{ \
                   Add-PartitionAccessPath -DiskNumber {disk_num} -PartitionNumber {part_num} -AccessPath {mp} -ErrorAction Stop \
                 }}",
                mp = ps_quote(&norm_dir),
                mp_slash = ps_quote(&mount_path),
            );
            run_powershell(&access_script)?;
        }
        let vol_dev = vol_guid.trim_end_matches('\\');
        if !vol_dev.is_empty()
            && let Ok(mut list) = WIN_L2_VOLUMES.lock()
            && !list.iter().any(|p| p.eq_ignore_ascii_case(vol_dev))
        {
            list.push(vol_dev.to_string());
        }
    }

    Ok(format!("PhysicalDrive{disk_num}"))
}

fn try_resize_windows_root_win32(letter: char) -> Result<(), String> {
    let vol_dev = format!("\\\\.\\{letter}:");
    let extent = query_volume_primary_extent(&vol_dev)
        .ok_or_else(|| format!("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS({vol_dev}) failed"))?;

    let disk_path = format!("\\\\.\\PhysicalDrive{}", extent.disk_number);
    let disk_guard = open_device_handle(&disk_path, GENERIC_READ | GENERIC_WRITE)
        .ok_or_else(|| format!("open {disk_path} failed: {}", io::Error::last_os_error()))?;

    ioctl_disk_update_properties(disk_guard.0);
    let disk_len = query_disk_length_bytes(disk_guard.0)
        .ok_or_else(|| format!("IOCTL_DISK_GET_LENGTH_INFO({disk_path}) failed"))?;
    let sector_bytes = query_bytes_per_sector(disk_guard.0);
    let layout = query_drive_layout_ex(disk_guard.0)
        .ok_or_else(|| format!("IOCTL_DISK_GET_DRIVE_LAYOUT_EX({disk_path}) failed"))?;

    let target_part = layout
        .partitions
        .iter()
        .find(|p| p.starting_offset == extent.starting_offset)
        .copied()
        .ok_or_else(|| "could not locate root partition in drive layout".to_string())?;

    let default_end = if layout.partition_style == PARTITION_STYLE_GPT {
        let gpt_reserve = 33 * sector_bytes;
        let max_by_disk = disk_len.saturating_sub(gpt_reserve);
        layout
            .gpt_usable_end
            .map(|u| u.max(max_by_disk))
            .unwrap_or(max_by_disk)
    } else if layout.partition_style == PARTITION_STYLE_MBR {
        disk_len
    } else {
        return Err("unsupported root partition style".into());
    };

    let mut max_end = default_end;
    for p in &layout.partitions {
        if p.starting_offset > target_part.starting_offset && p.starting_offset < max_end {
            max_end = p.starting_offset;
        }
    }

    let current_end = target_part
        .starting_offset
        .saturating_add(target_part.partition_length);
    let raw_grow = max_end.saturating_sub(current_end);
    // Align growth down to 1 MiB boundary to stay cleanly within GPT usable bounds.
    let bytes_to_grow = (raw_grow / (1024 * 1024)) * (1024 * 1024);

    if bytes_to_grow >= 1024 * 1024 {
        let grow = DiskGrowPartition {
            partition_number: target_part.partition_number,
            _pad: 0,
            bytes_to_grow,
        };
        let mut returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                disk_guard.0,
                IOCTL_DISK_GROW_PARTITION,
                (&grow as *const DiskGrowPartition).cast(),
                std::mem::size_of::<DiskGrowPartition>() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "IOCTL_DISK_GROW_PARTITION failed: {}",
                io::Error::last_os_error()
            ));
        }
        ioctl_disk_update_properties(disk_guard.0);
    }

    let vol_guard = open_device_handle(&vol_dev, GENERIC_READ | GENERIC_WRITE)
        .ok_or_else(|| format!("open {vol_dev} failed: {}", io::Error::last_os_error()))?;
    let new_vol_bytes = query_disk_length_bytes(vol_guard.0)
        .unwrap_or_else(|| target_part.partition_length.saturating_add(bytes_to_grow));
    let new_sectors: i64 = new_vol_bytes / sector_bytes.max(512);
    if new_sectors > 0 {
        let mut returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                vol_guard.0,
                FSCTL_EXTEND_VOLUME,
                (&new_sectors as *const i64).cast(),
                std::mem::size_of::<i64>() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "FSCTL_EXTEND_VOLUME failed: {}",
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

fn resize_windows_root_volume(warnings: &mut Vec<String>) -> bool {
    let letter = std::env::var("SystemDrive")
        .ok()
        .and_then(|s| s.chars().next())
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('C');

    match try_resize_windows_root_win32(letter) {
        Ok(()) => return true,
        Err(ioctl_err) => {
            // Single `diskpart.exe` fallback handles GPT backup-header relocation cleanly.
            let script = format!("select volume {letter}\nextend\nexit\n");
            match run_stdin_tool("diskpart.exe", &[], &script) {
                Ok(_) => return true,
                Err(dp_err) => {
                    warnings.push(format!(
                        "resize {letter}: failed (win32: {ioctl_err}; diskpart: {dp_err})"
                    ));
                    return false;
                }
            }
        }
    }
}

pub(super) fn impl_setup_tier2_rootfs(
    _spec: &Tier2RootfsSpec,
    _mounts: &[MountSpec],
    _bind_mounts: &[GuestBindMountSpec],
    _root_disk_resize: bool,
    _root_disk_resized: &mut bool,
    warnings: &mut Vec<String>,
) -> bool {
    warnings.push("tier2 chroot + binfmt_misc runtime is only supported on Linux guests".into());
    false
}

pub(super) fn impl_map_guest_path(path: &str) -> PathBuf {
    PathBuf::from(path)
}

pub(super) fn impl_init_instance(req: &InitInstanceRequest) -> InitInstanceResponse {
    let mut resp = InitInstanceResponse {
        entropy_injected: true, // Windows CNG draws from kernel pool continuously
        ..Default::default()
    };
    if let Some(ns) = req.unix_time_ns {
        resp.clock_set = set_system_clock_utc(ns, &mut resp.warnings);
    }
    if let Some(ref host) = req.hostname {
        let wide = to_wide(host);
        if unsafe { SetComputerNameExW(ComputerNameDnsHostname, wide.as_ptr()) } != 0 {
            resp.hostname_set = true;
        } else {
            resp.warnings.push(format!(
                "SetComputerNameExW({host}) failed: {}",
                io::Error::last_os_error()
            ));
        }
    }
    if let Some(ref net) = req.network {
        resp.network_configured = configure_network(net, &mut resp.warnings);
    }
    if req.root_disk_resize {
        resp.root_disk_resized = resize_windows_root_volume(&mut resp.warnings);
    }
    for m in &req.mounts {
        match mount_volume(m) {
            Ok(dev) => resp.mounted.push(format!("{dev} -> {}", m.target)),
            Err(e) => resp.warnings.push(format!("mount {} failed: {e}", m.target)),
        }
    }
    resp
}

fn create_inheritable_pipe() -> io::Result<(HandleGuard, HandleGuard)> {
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };
    let mut r: HANDLE = ptr::null_mut();
    let mut w: HANDLE = ptr::null_mut();
    if unsafe { CreatePipe(&mut r, &mut w, &mut sa, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((HandleGuard(r), HandleGuard(w)))
}

fn create_kill_on_close_job() -> io::Result<Arc<HandleGuard>> {
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let ok = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        let err = io::Error::last_os_error();
        unsafe { CloseHandle(job) };
        return Err(err);
    }
    Ok(Arc::new(HandleGuard(job)))
}

fn build_cmdline(cmd: &[String]) -> String {
    let mut out = String::new();
    for (i, arg) in cmd.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            out.push_str(arg);
            continue;
        }
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    out.extend(std::iter::repeat_n('\\', backslashes));
                    backslashes = 0;
                    out.push(ch);
                }
            }
        }
        out.extend(std::iter::repeat_n('\\', backslashes * 2));
        out.push('"');
    }
    out
}

fn build_env_block(env: &[(String, String)]) -> Vec<u16> {
    let mut block = Vec::new();
    for (k, v) in env {
        let line = format!("{k}={v}");
        block.extend(line.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

struct ConPtyGuard(HPCON);

unsafe impl Send for ConPtyGuard {}
unsafe impl Sync for ConPtyGuard {}

impl Drop for ConPtyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                ClosePseudoConsole(self.0);
            }
        }
    }
}

struct WinPty {
    hpc: std::sync::Mutex<Option<ConPtyGuard>>,
}

impl PtyControl for WinPty {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        let guard = self
            .hpc
            .lock()
            .map_err(|_| io::Error::other("conpty mutex poisoned"))?;
        if let Some(ref hpc) = *guard {
            let size = COORD {
                X: cols.max(1) as i16,
                Y: rows.max(1) as i16,
            };
            let hr = unsafe { ResizePseudoConsole(hpc.0, size) };
            if hr != 0 {
                return Err(io::Error::from_raw_os_error(hr));
            }
        }
        Ok(())
    }
}

struct WinSignal {
    job: Arc<HandleGuard>,
}

impl SignalControl for WinSignal {
    fn send_signal(&self, _signal: i32) -> io::Result<()> {
        if unsafe { TerminateJobObject(self.job.0, 137) } != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

struct WinWaiter {
    process: HandleGuard,
    job: Arc<HandleGuard>,
    pty: Option<Arc<WinPty>>,
}

impl ProcessWaiter for WinWaiter {
    fn wait(self: Box<Self>) -> (i32, Option<i32>) {
        let wait_rc = unsafe { WaitForSingleObject(self.process.0, INFINITE) };
        let mut code: u32 = 0;
        let exit_code = if wait_rc == WAIT_OBJECT_0
            && unsafe { GetExitCodeProcess(self.process.0, &mut code) } != 0
        {
            code as i32
        } else {
            -1
        };
        // Close ConPTY handle before waiter exits so stdout reader sees EOF.
        if let Some(pty) = self.pty {
            if let Ok(mut g) = pty.hpc.lock() {
                drop(g.take());
            }
        }
        // Explicitly terminate remaining job members when the root process exits.
        unsafe {
            TerminateJobObject(self.job.0, exit_code as u32);
        }
        (exit_code, None)
    }
}

pub(super) fn impl_spawn_exec(
    req: &ExecStartRequest,
    env: &[(String, String)],
) -> io::Result<SpawnedProcess> {
    let job = create_kill_on_close_job()?;
    let mut cmdline_w = to_wide(&build_cmdline(&req.cmd));
    let env_block = build_env_block(env);
    let cwd_w = req
        .workdir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|raw| {
            let mut norm = raw.replace('/', "\\");
            if norm.starts_with('\\') && !norm.starts_with("\\\\") {
                let sys = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
                norm = format!("{}{norm}", sys.trim_end_matches('\\'));
            }
            if std::path::Path::new(&norm).is_dir() {
                Some(to_wide(&norm))
            } else {
                None
            }
        });
    let cwd_ptr = cwd_w.as_ref().map_or(ptr::null(), |v| v.as_ptr());

    if req.tty {
        let (in_read, in_write) = create_inheritable_pipe()?;
        let (out_read, out_write) = create_inheritable_pipe()?;
        unsafe {
            SetHandleInformation(in_write.0, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(out_read.0, HANDLE_FLAG_INHERIT, 0);
        }
        let mut hpc: HPCON = 0;
        let size = COORD {
            X: req.cols.max(1) as i16,
            Y: req.rows.max(1) as i16,
        };
        let hr = unsafe { CreatePseudoConsole(size, in_read.0, out_write.0, 0, &mut hpc) };
        if hr != 0 {
            return Err(io::Error::from_raw_os_error(hr));
        }
        let pty = Arc::new(WinPty {
            hpc: std::sync::Mutex::new(Some(ConPtyGuard(hpc))),
        });

        let mut attr_size: usize = 0;
        unsafe {
            InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut attr_size);
        }
        let mut attr_buf = vec![0u8; attr_size];
        let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let upd = unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                hpc as *mut _,
                std::mem::size_of::<HPCON>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if upd == 0 {
            let err = io::Error::last_os_error();
            unsafe { DeleteProcThreadAttributeList(attr_list) };
            return Err(err);
        }

        let mut si_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si_ex.lpAttributeList = attr_list;
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        let ok = unsafe {
            CreateProcessW(
                ptr::null(),
                cmdline_w.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
                env_block.as_ptr().cast(),
                cwd_ptr,
                &si_ex.StartupInfo,
                &mut pi,
            )
        };
        unsafe {
            DeleteProcThreadAttributeList(attr_list);
        }
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let h_proc = HandleGuard(pi.hProcess);
        let h_thread = HandleGuard(pi.hThread);
        let _ = unsafe { AssignProcessToJobObject(job.0, h_proc.0) };
        unsafe {
            ResumeThread(h_thread.0);
        }
        drop(in_read);
        drop(out_write);

        let pty_ctl: Arc<dyn PtyControl> = Arc::clone(&pty) as Arc<dyn PtyControl>;
        Ok(SpawnedProcess {
            pid: pi.dwProcessId,
            stdin: if req.stdin {
                Some(Box::new(PipeWriter(in_write)))
            } else {
                None
            },
            stdout: Box::new(PipeReader(out_read)),
            stderr: None,
            pty: Some(pty_ctl),
            signal: Arc::new(WinSignal {
                job: Arc::clone(&job),
            }),
            waiter: Box::new(WinWaiter {
                process: h_proc,
                job,
                pty: Some(pty),
            }),
        })
    } else {
        let (in_read, in_write) = create_inheritable_pipe()?;
        let (out_read, out_write) = create_inheritable_pipe()?;
        let (err_read, err_write) = create_inheritable_pipe()?;
        unsafe {
            SetHandleInformation(in_write.0, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(out_read.0, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(err_read.0, HANDLE_FLAG_INHERIT, 0);
        }

        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = in_read.0;
        si.hStdOutput = out_write.0;
        si.hStdError = err_write.0;

        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            CreateProcessW(
                ptr::null(),
                cmdline_w.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED | CREATE_NO_WINDOW,
                env_block.as_ptr().cast(),
                cwd_ptr,
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let h_proc = HandleGuard(pi.hProcess);
        let h_thread = HandleGuard(pi.hThread);
        let _ = unsafe { AssignProcessToJobObject(job.0, h_proc.0) };
        unsafe {
            ResumeThread(h_thread.0);
        }
        drop(in_read);
        drop(out_write);
        drop(err_write);

        Ok(SpawnedProcess {
            pid: pi.dwProcessId,
            stdin: if req.stdin {
                Some(Box::new(PipeWriter(in_write)))
            } else {
                None
            },
            stdout: Box::new(PipeReader(out_read)),
            stderr: Some(Box::new(PipeReader(err_read))),
            pty: None,
            signal: Arc::new(WinSignal {
                job: Arc::clone(&job),
            }),
            waiter: Box::new(WinWaiter {
                process: h_proc,
                job,
                pty: None,
            }),
        })
    }
}

fn fixed_drive_letters() -> Vec<char> {
    let mask = unsafe { GetLogicalDrives() };
    let mut letters = Vec::new();
    for idx in 0..26u32 {
        if (mask & (1u32 << idx)) == 0 {
            continue;
        }
        let letter = (b'A' + idx as u8) as char;
        let root_w = to_wide(&format!("{letter}:\\"));
        if unsafe { GetDriveTypeW(root_w.as_ptr()) } == DRIVE_FIXED {
            letters.push(letter);
        }
    }
    letters
}

fn fixed_volume_guid_devices() -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = [0u16; 260];
    let h = unsafe { FindFirstVolumeW(buf.as_mut_ptr(), buf.len() as u32) };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return out;
    }
    loop {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        if len > 0 && unsafe { GetDriveTypeW(buf.as_ptr()) } == DRIVE_FIXED {
            let s = String::from_utf16_lossy(&buf[..len]);
            let dev = s.trim_end_matches('\\').to_string();
            if !dev.is_empty() && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(&dev)) {
                out.push(dev);
            }
        }
        buf.fill(0);
        if unsafe { FindNextVolumeW(h, buf.as_mut_ptr(), buf.len() as u32) } == 0 {
            break;
        }
    }
    unsafe {
        let _ = FindVolumeClose(h);
    }
    out
}

fn flush_fixed_volumes() -> (usize, Vec<String>) {
    let mut targets: Vec<String> = Vec::new();
    // Flush attached L2 Named Block Volumes (including folder-mounted `\\?\Volume{GUID}` without
    // drive letters) FIRST so persistent volume writes always commit before container teardown.
    if let Ok(guard) = WIN_L2_VOLUMES.lock() {
        for v in guard.iter() {
            if !targets.iter().any(|t| t.eq_ignore_ascii_case(v)) {
                targets.push(v.clone());
            }
        }
    }
    for guid_dev in fixed_volume_guid_devices() {
        if !targets.iter().any(|t| t.eq_ignore_ascii_case(&guid_dev)) {
            targets.push(guid_dev);
        }
    }
    for letter in fixed_drive_letters() {
        let drv = format!("\\\\.\\{letter}:");
        if !targets.iter().any(|t| t.eq_ignore_ascii_case(&drv)) {
            targets.push(drv);
        }
    }

    let mut flushed = 0usize;
    let mut notes = Vec::new();
    for vol_path in targets {
        let wide = to_wide(&vol_path);
        let mut handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                )
            };
        }
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            notes.push(format!("{vol_path}: open failed ({})", io::Error::last_os_error()));
            continue;
        }
        let ok = unsafe { FlushFileBuffers(handle) };
        unsafe { CloseHandle(handle) };
        if ok != 0 {
            flushed += 1;
            notes.push(format!("{vol_path}: flushed"));
        } else {
            notes.push(format!(
                "{vol_path}: FlushFileBuffers failed ({})",
                io::Error::last_os_error()
            ));
        }
    }
    (flushed, notes)
}

pub(super) fn impl_sync_fs() -> SyncFsResponse {
    let (flushed, notes) = flush_fixed_volumes();
    SyncFsResponse {
        synced: flushed > 0 || notes.is_empty(),
        note: Some(notes.join("; ")),
    }
}

pub(super) fn impl_trim_fs(req: &TrimFsRequest) -> TrimFsResponse {
    let default_sys_letter = std::env::var("SystemDrive")
        .ok()
        .and_then(|s| s.chars().next())
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('C');
    let letters: Vec<char> = if req.paths.is_empty() {
        fixed_drive_letters()
    } else {
        let mut out = Vec::new();
        for p in &req.paths {
            let trimmed = p.trim();
            let ch_opt = if trimmed == "/" || trimmed == "\\" || trimmed.is_empty() {
                Some(default_sys_letter)
            } else {
                trimmed.chars().next().filter(|c| c.is_ascii_alphabetic())
            };
            if let Some(ch) = ch_opt {
                let up = ch.to_ascii_uppercase();
                if !out.contains(&up) {
                    out.push(up);
                }
            }
        }
        if out.is_empty() {
            out.push(default_sys_letter);
        }
        out
    };

    let mut details = Vec::new();
    for letter in letters {
        let script = format!("Optimize-Volume -DriveLetter {letter} -ReTrim -Verbose 4>&1 | Out-String");
        match run_powershell(&script) {
            Ok(out) => {
                let summary = out
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join(" | ");
                details.push(format!("{letter}: {}", if summary.is_empty() { "retrimmed" } else { &summary }));
            }
            Err(e) => details.push(format!("{letter}: {e}")),
        }
    }
    TrimFsResponse {
        trimmed_bytes: 0,
        details,
    }
}

pub(super) fn impl_prepare_snapshot() -> PrepareSnapshotResponse {
    let (flushed, notes) = flush_fixed_volumes();
    PrepareSnapshotResponse {
        synced: flushed > 0 || notes.is_empty(),
        note: Some(format!("windows snapshot flush complete ({})", notes.join("; "))),
    }
}

pub(super) fn impl_maybe_poweroff(reboot: bool, force: bool) {
    if std::env::var_os("OSKIT_NO_POWEROFF").is_some() {
        return;
    }
    let mut cmd = std::process::Command::new("shutdown.exe");
    cmd.arg(if reboot { "/r" } else { "/s" });
    if force || super::env_flag_enabled("OSKIT_FORCE_SHUTDOWN") {
        cmd.arg("/f");
    }
    cmd.args(["/t", "0"]);
    let _ = cmd.spawn();
}

static SERVICE_CFG: OnceLock<Config> = OnceLock::new();
static SERVICE_STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static SERVICE_STATUS_HANDLE_VAL: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(ptr::null_mut());

fn set_service_state(state: u32, exit_code: u32) {
    let accepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    let handle = SERVICE_STATUS_HANDLE_VAL.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
    if !handle.is_null() {
        unsafe {
            SetServiceStatus(handle, &status);
        }
    }
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(stop) = SERVICE_STOP.get() {
                stop.store(true, Ordering::SeqCst);
            }
            set_service_state(SERVICE_STOPPED, NO_ERROR);
            std::process::exit(0);
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => NO_ERROR,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name_w = to_wide(SERVICE_NAME);
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(name_w.as_ptr(), Some(service_ctrl_handler), ptr::null())
    };
    SERVICE_STATUS_HANDLE_VAL.store(handle as *mut core::ffi::c_void, Ordering::SeqCst);
    set_service_state(SERVICE_START_PENDING, NO_ERROR);
    let stop = Arc::new(AtomicBool::new(false));
    let _ = SERVICE_STOP.set(Arc::clone(&stop));
    set_service_state(SERVICE_RUNNING, NO_ERROR);

    let cfg = SERVICE_CFG.get().cloned().unwrap_or_default();
    let res = run_agent_loop(&cfg, &stop);
    set_service_state(SERVICE_STOPPED, if res.is_ok() { NO_ERROR } else { 1 });
}

pub fn run_windows_service(cfg: Config) -> Result<(), String> {
    let _ = SERVICE_CFG.set(cfg);
    let mut name_w = to_wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name_w.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        Err(io::Error::last_os_error().to_string())
    } else {
        Ok(())
    }
}

/// Attempts to attach to the Windows Service Control Manager (`StartServiceCtrlDispatcherW`).
/// Returns `Ok(true)` if started by SCM and the service ran to completion, or `Ok(false)` when
/// `GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT` (`1063`, interactive/CLI launch).
pub fn try_run_windows_service_auto(cfg: Config) -> Result<bool, String> {
    const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: u32 = 1063;
    let _ = SERVICE_CFG.set(cfg);
    let mut name_w = to_wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name_w.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok != 0 {
        return Ok(true);
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
        Ok(false)
    } else {
        Err(io::Error::from_raw_os_error(err as i32).to_string())
    }
}
