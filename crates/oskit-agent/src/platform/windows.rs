use std::fs;
use std::io::{self, Read, Write};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;

use oskit_proto::{
    ExecStartRequest, HelloResponse, InitInstanceRequest, InitInstanceResponse, MountSpec,
    NetConfig, PrepareSnapshotResponse, SyncFsResponse, TrimFsRequest, TrimFsResponse,
    CAP_ARCHIVE, CAP_OSKIT_FS, CAP_PTY, CAP_SNAPSHOT_INIT, CAP_TRIM, PROTOCOL_VERSION,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetHandleInformation, ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED,
    GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, NO_ERROR,
    SYSTEMTIME, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, FlushFileBuffers,
    GetDriveTypeW, GetLogicalDrives, ReadFile, SetVolumeMountPointW, WriteFile, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    ClosePseudoConsole, CreatePseudoConsole, ResizePseudoConsole, COORD, HPCON,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, IOCTL_STORAGE_QUERY_PROPERTY,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
};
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

fn detect_primary_adapter(requested: Option<&str>) -> Result<String, String> {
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
            return Ok(name);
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
        Ok(name)
    }
}

fn configure_network(net: &NetConfig, warnings: &mut Vec<String>) -> bool {
    let alias = match detect_primary_adapter(net.iface.as_deref()) {
        Ok(a) => a,
        Err(e) => {
            warnings.push(e);
            return false;
        }
    };
    let mut ok = true;

    if let Some(ref mac) = net.mac {
        let mac_hex: String = mac
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if mac_hex.len() == 12 {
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
        } else {
            warnings.push(format!("invalid MAC address '{mac}'"));
            ok = false;
        }
    }

    if let Some(mtu) = net.mtu {
        let name_arg = format!("name={alias}");
        let mtu_arg = format!("mtu={mtu}");
        if let Err(e) = run_tool(
            "netsh.exe",
            &[
                "interface",
                "ipv4",
                "set",
                "subinterface",
                &alias,
                &mtu_arg,
                "store=persistent",
            ],
        ) {
            // Fallback with explicit name= syntax across locales.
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

    if let Some(ref ip_cidr) = net.ip_cidr {
        match parse_ipv4_cidr(ip_cidr) {
            Ok((ip, mask)) => {
                let name_arg = format!("name={alias}");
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
            }
            Err(e) => {
                warnings.push(e);
                ok = false;
            }
        }
    } else if let Some(ref gw) = net.gateway {
        let script = format!(
            "Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceAlias {a} -Confirm:$false -ErrorAction SilentlyContinue; \
             New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceAlias {a} -NextHop {gw} -ErrorAction Stop",
            a = ps_quote(&alias),
            gw = ps_quote(gw),
        );
        if let Err(e) = run_powershell(&script) {
            warnings.push(format!("set default gateway on {alias} failed: {e}"));
            ok = false;
        }
    }

    if !net.dns.is_empty() {
        let name_arg = format!("name={alias}");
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

fn parse_disk_number_hint(s: &str) -> Option<u32> {
    let lower = s.trim().to_ascii_lowercase();
    if let Ok(n) = lower.parse::<u32>() {
        return Some(n);
    }
    for prefix in ["\\\\.\\physicaldrive", "physicaldrive", "disk"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            if let Ok(n) = rest.trim().parse::<u32>() {
                return Some(n);
            }
        }
    }
    None
}

fn resolve_windows_disk_number(spec: &MountSpec) -> Result<u32, String> {
    if let Some(ref serial) = spec.serial {
        let want = serial.trim();
        let trunc = if want.len() > 20 { &want[..20] } else { want };
        for disk_num in 0..32u32 {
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
    if let Some(ref dev) = spec.device {
        if let Some(n) = parse_disk_number_hint(dev) {
            return Ok(n);
        }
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

fn mount_volume(spec: &MountSpec) -> Result<String, String> {
    let disk_num = resolve_windows_disk_number(spec)?;
    let fs_name = match spec.fs_type.as_deref().map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("refs") => "ReFS",
        Some("exfat") => "exFAT",
        Some("fat32") | Some("vfat") => "FAT32",
        _ => "NTFS",
    };
    let label = spec.label.as_deref().unwrap_or("");
    let ro_bool = if spec.read_only { "$true" } else { "$false" };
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

    // Refresh partition manager cache (`IOCTL_DISK_UPDATE_PROPERTIES`), bring disk online,
    // reconcile readonly flag, and initialize RAW blank disks when writable.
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
        let assign_script = format!(
            "$p = Get-Partition -DiskNumber {disk_num} -PartitionNumber {part_num} -ErrorAction Stop; \
             if ($p.DriveLetter -ne '{letter}') {{ \
               Set-Partition -DiskNumber {disk_num} -PartitionNumber {part_num} -NewDriveLetter '{letter}' -ErrorAction Stop \
             }}"
        );
        run_powershell(&assign_script)?;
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
        let access_script = format!(
            "$existing = (Get-Partition -DiskNumber {disk_num} -PartitionNumber {part_num} -ErrorAction SilentlyContinue).AccessPaths; \
             if (-not ($existing -and ($existing -contains {mp_slash} -or $existing -contains {mp}))) {{ \
               Add-PartitionAccessPath -DiskNumber {disk_num} -PartitionNumber {part_num} -AccessPath {mp} -ErrorAction Stop \
             }}",
            mp = ps_quote(&norm_dir),
            mp_slash = ps_quote(&mount_path),
        );
        if let Err(ps_err) = run_powershell(&access_script) {
            if !vol_guid.is_empty() {
                let mp_w = to_wide(&mount_path);
                let vol_w = to_wide(vol_guid);
                if unsafe { SetVolumeMountPointW(mp_w.as_ptr(), vol_w.as_ptr()) } == 0 {
                    return Err(format!(
                        "Add-PartitionAccessPath failed ({ps_err}); SetVolumeMountPointW failed ({})",
                        io::Error::last_os_error()
                    ));
                }
            } else {
                return Err(ps_err);
            }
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
    if force {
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
