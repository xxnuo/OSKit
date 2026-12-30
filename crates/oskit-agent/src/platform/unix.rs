#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs::{self, File};
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;
use std::ptr;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread;

#[cfg(target_os = "linux")]
use oskit_proto::CAP_TRIM;
use oskit_proto::{
    ExecStartRequest, HelloResponse, InitInstanceRequest, InitInstanceResponse, MountSpec,
    NetConfig, PrepareSnapshotResponse, SyncFsResponse, TrimFsRequest, TrimFsResponse,
    CAP_ARCHIVE, CAP_OSKIT_FS, CAP_PTY, CAP_SIGNAL_PGID, CAP_SNAPSHOT_INIT, PROTOCOL_VERSION,
};

use super::{ProcessWaiter, PtyControl, SignalControl, SpawnedProcess};

#[cfg(target_os = "linux")]
struct Pid1ReaperState {
    reaped: HashMap<i32, i32>,
    active_children: usize,
}

#[cfg(target_os = "linux")]
static PID1_REAPER: OnceLock<(Mutex<Pid1ReaperState>, Condvar)> = OnceLock::new();

#[cfg(target_os = "linux")]
pub fn init_pid1() {
    let mounts: &[(&str, &str, &str, libc::c_ulong, &str)] = &[
        ("proc", "/proc", "proc", 0, ""),
        ("sysfs", "/sys", "sysfs", 0, ""),
        ("devtmpfs", "/dev", "devtmpfs", 0, "mode=0755"),
        ("devpts", "/dev/pts", "devpts", 0, "gid=5,mode=0620"),
        ("tmpfs", "/dev/shm", "tmpfs", 0, "mode=1777"),
        ("tmpfs", "/tmp", "tmpfs", 0, "mode=1777"),
        ("tmpfs", "/run", "tmpfs", 0, "mode=0755"),
    ];
    for (src, target, fstype, flags, data) in mounts {
        let _ = fs::create_dir_all(target);
        let (Ok(c_src), Ok(c_tgt), Ok(c_fs), Ok(c_data)) = (
            CString::new(*src),
            CString::new(*target),
            CString::new(*fstype),
            CString::new(*data),
        ) else {
            continue;
        };
        let data_ptr = if data.is_empty() {
            ptr::null()
        } else {
            c_data.as_ptr().cast::<libc::c_void>()
        };
        unsafe {
            libc::mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), *flags, data_ptr);
        }
    }
    let _ = PID1_REAPER.set((
        Mutex::new(Pid1ReaperState {
            reaped: HashMap::new(),
            active_children: 0,
        }),
        Condvar::new(),
    ));
}

#[cfg(target_os = "linux")]
pub fn start_pid1_reaper(stop: Arc<AtomicBool>) {
    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            let mut status: libc::c_int = 0;
            // Blocking waitpid(-1, ..., 0) wakes immediately on kernel SIGCHLD without hrtimer/nanosleep jitter.
            let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
            if pid > 0 {
                if let Some((lock, cvar)) = PID1_REAPER.get() {
                    if let Ok(mut st) = lock.lock() {
                        st.active_children = st.active_children.saturating_sub(1);
                        st.reaped.insert(pid, status);
                        cvar.notify_all();
                    }
                }
            } else {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc::EINTR {
                    continue;
                }
                // ECHILD: block on futex Condvar (zero timer/nanosleep) until a child is spawned.
                if let Some((lock, cvar)) = PID1_REAPER.get() {
                    if let Ok(mut st) = lock.lock() {
                        while st.active_children == 0 && !stop.load(Ordering::Relaxed) {
                            st = match cvar.wait(st) {
                                Ok(g) => g,
                                Err(e) => e.into_inner(),
                            };
                        }
                    }
                }
            }
        }
    });
}

fn cstr_array_to_string(buf: &[libc::c_char]) -> String {
    unsafe {
        CStr::from_ptr(buf.as_ptr())
            .to_string_lossy()
            .into_owned()
    }
}

fn read_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8(buf[..end].to_vec()).ok()
}

fn query_ram_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    unsafe {
        let pages = libc::sysconf(libc::_SC_PHYS_PAGES);
        let page_size = libc::sysconf(libc::_SC_PAGESIZE);
        if pages > 0 && page_size > 0 {
            return (pages as u64).saturating_mul(page_size as u64);
        }
        0
    }
    #[cfg(target_os = "macos")]
    unsafe {
        let mut val: u64 = 0;
        let mut size = std::mem::size_of::<u64>();
        let name = c"hw.memsize";
        if libc::sysctlbyname(
            name.as_ptr(),
            (&mut val as *mut u64).cast(),
            &mut size,
            ptr::null_mut(),
            0,
        ) == 0
        {
            val
        } else {
            0
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

pub(super) fn impl_guest_info() -> HelloResponse {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    let kernel_release = if unsafe { libc::uname(&mut uts) } == 0 {
        cstr_array_to_string(&uts.release)
    } else {
        String::from("unknown")
    };
    let cpu_cores = thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);

    #[allow(unused_mut)]
    let mut caps = CAP_PTY | CAP_ARCHIVE | CAP_SNAPSHOT_INIT | CAP_SIGNAL_PGID;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        caps |= CAP_OSKIT_FS;
    }
    #[cfg(target_os = "linux")]
    {
        caps |= CAP_TRIM;
    }

    HelloResponse {
        protocol_version: PROTOCOL_VERSION,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        kernel_release,
        cpu_cores,
        ram_bytes: query_ram_bytes(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        capabilities: caps,
        pid: std::process::id(),
        hostname: read_hostname(),
    }
}

pub(super) fn impl_init_instance(req: &InitInstanceRequest) -> InitInstanceResponse {
    let mut resp = InitInstanceResponse::default();

    // 1. Entropy injection
    resp.entropy_injected = inject_entropy(&req.entropy_seed, &mut resp.warnings);

    // 2. Clock adjustment
    if let Some(ns) = req.unix_time_ns {
        resp.clock_set = set_system_clock(ns, &mut resp.warnings);
    }

    // 3. Hostname
    if let Some(ref host) = req.hostname {
        let rc = unsafe { libc::sethostname(host.as_ptr().cast(), host.len() as _) };
        if rc == 0 {
            resp.hostname_set = true;
        } else {
            resp.warnings.push(format!(
                "sethostname({host}) failed: {}",
                io::Error::last_os_error()
            ));
        }
    }

    // 4. Network configuration
    if let Some(ref net) = req.network {
        resp.network_configured = configure_network(net, &mut resp.warnings);
    }

    // 5. Dynamic block device mounts
    for m in &req.mounts {
        match mount_volume(m) {
            Ok(dev) => resp.mounted.push(format!("{dev} -> {}", m.target)),
            Err(e) => resp.warnings.push(format!("mount {} failed: {e}", m.target)),
        }
    }

    resp
}

fn inject_entropy(seed: &[u8; 32], warnings: &mut Vec<String>) -> bool {
    #[cfg(target_os = "linux")]
    {
        #[repr(C)]
        struct RandPoolInfo {
            entropy_count: libc::c_int,
            buf_size: libc::c_int,
            buf: [u8; 32],
        }
        // RNDADDENTROPY = _IOW('R', 0x03, int[2]) = 0x40085203
        const RNDADDENTROPY: libc::c_ulong = 0x4008_5203;

        let Ok(mut f) = OpenOptions::new().write(true).open("/dev/urandom") else {
            warnings.push("failed to open /dev/urandom".into());
            return false;
        };
        let info = RandPoolInfo {
            entropy_count: 256,
            buf_size: 32,
            buf: *seed,
        };
        let rc = unsafe { libc::ioctl(f.as_raw_fd(), RNDADDENTROPY as _, &info) };
        if rc == 0 {
            return true;
        }
        use std::io::Write;
        if f.write_all(seed).is_ok() {
            return true;
        }
        warnings.push(format!(
            "entropy injection failed: {}",
            io::Error::last_os_error()
        ));
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (seed, warnings);
        false
    }
}

fn set_system_clock(unix_time_ns: u64, warnings: &mut Vec<String>) -> bool {
    #[allow(deprecated)]
    let tv_sec = (unix_time_ns / 1_000_000_000) as libc::time_t;
    let tv_nsec = (unix_time_ns % 1_000_000_000) as libc::c_long;
    #[cfg(target_os = "linux")]
    {
        let ts = libc::timespec { tv_sec, tv_nsec };
        if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } == 0 {
            true
        } else {
            warnings.push(format!(
                "clock_settime failed: {}",
                io::Error::last_os_error()
            ));
            false
        }
    }
    #[cfg(target_os = "macos")]
    {
        let tv = libc::timeval {
            tv_sec,
            tv_usec: (tv_nsec / 1000) as libc::suseconds_t,
        };
        if unsafe { libc::settimeofday(&tv, ptr::null()) } == 0 {
            true
        } else {
            warnings.push(format!(
                "settimeofday failed: {}",
                io::Error::last_os_error()
            ));
            false
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (tv_sec, tv_nsec, warnings);
        false
    }
}

pub fn cidr_to_ip_and_netmask(cidr: &str) -> Result<(String, String), String> {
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

fn detect_primary_iface() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let entries = fs::read_dir("/sys/class/net").ok()?;
        let mut names: Vec<String> = entries
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "lo")
            .collect();
        names.sort();
        names.into_iter().next()
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(en) = wait_macos_primary_iface(std::time::Duration::from_secs(20)) {
            return Some(en);
        }
        Some(String::from("en0"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Some(String::from("en0"))
    }
}

fn configure_network(net: &NetConfig, warnings: &mut Vec<String>) -> bool {
    #[cfg(target_os = "linux")]
    {
        let requested_iface = net
            .iface
            .as_deref()
            .filter(|i| !i.is_empty() && Path::new(&format!("/sys/class/net/{i}")).exists())
            .map(str::to_string);
        let Some(iface) = requested_iface.or_else(detect_primary_iface) else {
            warnings.push("no network interface found".into());
            return false;
        };
        // `virtio_net` advertises `IFF_LIVE_ADDR_CHANGE`, so update MAC live without `down`
        // (avoiding `virtnet_close` -> `synchronize_net()` ~40ms RCU grace stall); fall back
        // to `down -> address -> up` below if a non-virtio driver rejects live MAC change.
        let mut batch = String::with_capacity(256);
        if let Some(ref mac) = net.mac {
            batch.push_str(&format!("link set dev {iface} address {mac}\n"));
        }
        batch.push_str(&format!("link set {iface} up\n"));
        if let Some(mtu) = net.mtu {
            batch.push_str(&format!("link set {iface} mtu {mtu}\n"));
        }
        if let Some(ref ip_cidr) = net.ip_cidr {
            batch.push_str(&format!("addr replace {ip_cidr} dev {iface}\n"));
        }
        if let Some(ref gw) = net.gateway {
            batch.push_str(&format!("route replace default via {gw} dev {iface}\n"));
        }
        let batch_ok = Command::new("ip")
            .args(["-batch", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .and_then(|mut child| {
                if let Some(mut stdin) = child.stdin.take() {
                    use std::io::Write;
                    let _ = stdin.write_all(batch.as_bytes());
                }
                child.wait()
            })
            .map(|st| st.success())
            .unwrap_or(false);

        let mut ok = true;
        if !batch_ok {
            if let Some(ref mac) = net.mac {
                let _ = run_cmd("ip", &["link", "set", "dev", &iface, "down"]);
                if let Err(e) = run_cmd("ip", &["link", "set", "dev", &iface, "address", mac]) {
                    warnings.push(e);
                    ok = false;
                }
            }
            if let Err(e) = run_cmd("ip", &["link", "set", &iface, "up"]) {
                warnings.push(e);
                ok = false;
            }
            if let Some(mtu) = net.mtu {
                let mtu_s = mtu.to_string();
                if let Err(e) = run_cmd("ip", &["link", "set", &iface, "mtu", &mtu_s]) {
                    warnings.push(e);
                    ok = false;
                }
            }
            if let Some(ref ip_cidr) = net.ip_cidr {
                if let Err(e) = run_cmd("ip", &["addr", "replace", ip_cidr, "dev", &iface]) {
                    warnings.push(e);
                    ok = false;
                }
            }
            if let Some(ref gw) = net.gateway {
                if let Err(e) =
                    run_cmd("ip", &["route", "replace", "default", "via", gw, "dev", &iface])
                {
                    warnings.push(e);
                    ok = false;
                }
            }
        }
        if !net.dns.is_empty() {
            let content: String = net
                .dns
                .iter()
                .map(|d| format!("nameserver {d}\n"))
                .collect();
            if let Err(e) = fs::write("/etc/resolv.conf", content) {
                warnings.push(format!("write /etc/resolv.conf failed: {e}"));
                ok = false;
            }
        }
        ok
    }
    #[cfg(target_os = "macos")]
    {
        let requested_iface = net
            .iface
            .as_deref()
            .filter(|i| !i.is_empty() && !i.eq_ignore_ascii_case("eth0"))
            .filter(|i| run_cmd("ifconfig", &[i]).is_ok())
            .map(str::to_string);
        let Some(iface) = requested_iface.or_else(detect_primary_iface) else {
            warnings.push("no network interface found".into());
            return false;
        };
        let mut ok = true;
        if let Some(ref mac) = net.mac {
            if run_cmd("ifconfig", &[&iface, "lladdr", mac]).is_err() {
                if let Err(e) = run_cmd("ifconfig", &[&iface, "ether", mac]) {
                    warnings.push(e);
                    ok = false;
                }
            }
        }
        if let Some(mtu) = net.mtu {
            let mut mtu_ok = false;
            for cand in [mtu, 4096, 1500] {
                let mtu_s = cand.to_string();
                if run_cmd("ifconfig", &[&iface, "mtu", &mtu_s]).is_ok() {
                    mtu_ok = true;
                    break;
                }
            }
            if !mtu_ok {
                warnings.push(format!("failed setting MTU ({mtu}/4096/1500) on {iface}"));
            }
        }
        if let Some(ref ip_cidr) = net.ip_cidr {
            match cidr_to_ip_and_netmask(ip_cidr) {
                Ok((ip, mask)) => {
                    if let Err(e) =
                        run_cmd("ifconfig", &[&iface, "inet", &ip, "netmask", &mask, "up"])
                    {
                        warnings.push(e);
                        ok = false;
                    }
                }
                Err(e) => {
                    warnings.push(e);
                    ok = false;
                }
            }
        } else if let Err(e) = run_cmd("ifconfig", &[&iface, "up"]) {
            warnings.push(e);
            ok = false;
        }
        if let Some(ref gw) = net.gateway {
            let _ = run_cmd("route", &["-n", "delete", "default"]);
            if let Err(e) = run_cmd("route", &["-n", "add", "default", gw]) {
                warnings.push(e);
                ok = false;
            }
        }
        if !net.dns.is_empty() {
            let content: String = net
                .dns
                .iter()
                .map(|d| format!("nameserver {d}\n"))
                .collect();
            if let Err(e) = fs::write("/etc/resolv.conf", content) {
                warnings.push(format!("write /etc/resolv.conf failed: {e}"));
                ok = false;
            }
            if let Some(service) = macos_network_service_for_iface(&iface) {
                let mut args: Vec<&str> = Vec::with_capacity(2 + net.dns.len());
                args.push("-setdnsservers");
                args.push(&service);
                for d in &net.dns {
                    args.push(d.as_str());
                }
                let _ = run_cmd("networksetup", &args);
            }
        }
        ok
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (net, detect_primary_iface());
        warnings.push("network reconfiguration unsupported on this unix platform".into());
        false
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_cmd(prog: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(prog)
        .args(args)
        .status()
        .map_err(|e| format!("{prog} spawn failed: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{prog} {:?} exited with {:?}", args, status.code()))
    }
}

#[cfg(target_os = "macos")]
fn wait_macos_primary_iface(timeout: std::time::Duration) -> Option<String> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Ok(out) = Command::new("/sbin/ifconfig").arg("-l").output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(en) = text
                .split_whitespace()
                .find(|n| *n != "lo0" && n.starts_with("en"))
            {
                return Some(en.to_string());
            }
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[cfg(target_os = "macos")]
fn wait_macos_diskarbitration_ready(timeout: std::time::Duration) {
    let diskutil = macos_diskutil_bin();
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Ok(out) = Command::new(diskutil).arg("list").output()
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("/dev/disk0")
        {
            break;
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(150));
    }
}

#[cfg(target_os = "macos")]
fn macos_network_service_for_iface(iface: &str) -> Option<String> {
    let out = Command::new("networksetup")
        .arg("-listallhardwareports")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut current_port: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Hardware Port:") {
            current_port = Some(rest.trim().to_string());
        } else if let Some(rest) = trimmed.strip_prefix("Device:") {
            if rest.trim() == iface {
                return current_port;
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_first_64k_all_zero(path: &str) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut remaining = 64 * 1024usize;
    let mut buf = [0u8; 8192];
    let mut total_read = 0usize;
    while remaining > 0 {
        let want = remaining.min(buf.len());
        match f.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => {
                if buf[..n].iter().any(|&b| b != 0) {
                    return false;
                }
                total_read += n;
                remaining -= n;
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    total_read > 0
}

#[cfg(target_os = "linux")]
fn format_linux_volume(dev: &str, fs_type: &str, label: Option<&str>) -> Result<(), String> {
    let (prog, mut args): (String, Vec<String>) = match fs_type {
        "ext4" => (
            "mkfs.ext4".to_string(),
            vec![
                "-F".to_string(),
                "-m".to_string(),
                "0".to_string(),
                "-E".to_string(),
                "lazy_itable_init=1,lazy_journal_init=1".to_string(),
            ],
        ),
        "xfs" => ("mkfs.xfs".to_string(), vec!["-f".to_string()]),
        "btrfs" => ("mkfs.btrfs".to_string(), vec!["-f".to_string()]),
        "vfat" | "fat32" => ("mkfs.vfat".to_string(), Vec::new()),
        other => (format!("mkfs.{other}"), Vec::new()),
    };
    if let Some(lbl) = label.filter(|s| !s.is_empty()) {
        if matches!(fs_type, "vfat" | "fat32") {
            args.push("-n".to_string());
        } else {
            args.push("-L".to_string());
        }
        args.push(lbl.to_string());
    }
    args.push(dev.to_string());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_cmd(&prog, &arg_refs)
}

#[cfg(target_os = "linux")]
fn try_linux_mount(dev: &str, spec: &MountSpec) -> Result<(), String> {
    let mut flags: libc::c_ulong = 0;
    let mut data_opts = Vec::new();
    if spec.read_only {
        flags |= libc::MS_RDONLY;
    }
    for opt in &spec.options {
        match opt.as_str() {
            "ro" => flags |= libc::MS_RDONLY,
            "noatime" => flags |= libc::MS_NOATIME,
            "nosuid" => flags |= libc::MS_NOSUID,
            "nodev" => flags |= libc::MS_NODEV,
            "noexec" => flags |= libc::MS_NOEXEC,
            other => data_opts.push(other.to_string()),
        }
    }
    let data_joined = data_opts.join(",");
    let c_dev = CString::new(dev).map_err(|e| e.to_string())?;
    let c_tgt = CString::new(spec.target.as_str()).map_err(|e| e.to_string())?;
    let c_data = CString::new(data_joined.as_str()).map_err(|e| e.to_string())?;
    let data_ptr = if data_joined.is_empty() {
        ptr::null()
    } else {
        c_data.as_ptr().cast::<libc::c_void>()
    };
    let candidates: Vec<&str> = match spec.fs_type.as_deref() {
        Some(fs_t) => vec![fs_t],
        None => vec!["ext4", "xfs", "btrfs", "vfat"],
    };
    let mut last_err = String::new();
    for fs_t in candidates {
        let c_fs = CString::new(fs_t).map_err(|e| e.to_string())?;
        let rc = unsafe {
            libc::mount(
                c_dev.as_ptr(),
                c_tgt.as_ptr(),
                c_fs.as_ptr(),
                flags,
                data_ptr,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        last_err = io::Error::last_os_error().to_string();
    }
    // Fallback to system `mount` utility if available.
    let mut cmd = Command::new("mount");
    if let Some(ref fs_t) = spec.fs_type {
        cmd.args(["-t", fs_t]);
    }
    let mut opts = spec.options.clone();
    if spec.read_only && !opts.iter().any(|o| o == "ro") {
        opts.push("ro".into());
    }
    if !opts.is_empty() {
        cmd.args(["-o", &opts.join(",")]);
    }
    cmd.args([dev, &spec.target]);
    if let Ok(st) = cmd.status() {
        if st.success() {
            return Ok(());
        }
    }
    Err(last_err)
}

#[cfg(any(target_os = "macos", test))]
fn is_macos_whole_disk_name(name: &str) -> bool {
    let stripped = name.strip_prefix("/dev/").unwrap_or(name);
    let rest = stripped
        .strip_prefix("rdisk")
        .or_else(|| stripped.strip_prefix("disk"));
    rest.is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(any(target_os = "macos", test))]
fn is_macos_disk_slice_name(name: &str) -> bool {
    let stripped = name.strip_prefix("/dev/").unwrap_or(name);
    let Some(rest) = stripped
        .strip_prefix("rdisk")
        .or_else(|| stripped.strip_prefix("disk"))
    else {
        return false;
    };
    let Some((disk_num, slice_rest)) = rest.split_once('s') else {
        return false;
    };
    !disk_num.is_empty()
        && disk_num.bytes().all(|b| b.is_ascii_digit())
        && !slice_rest.is_empty()
        && slice_rest.bytes().next().is_some_and(|b| b.is_ascii_digit())
}

#[cfg(target_os = "macos")]
static MACOS_L2_MOUNTS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[cfg(target_os = "macos")]
fn macos_diskutil_bin() -> &'static str {
    if Path::new("/usr/sbin/diskutil").exists() {
        "/usr/sbin/diskutil"
    } else {
        "diskutil"
    }
}

#[cfg(target_os = "macos")]
fn macos_raw_disk_path(whole_disk: &str) -> Option<String> {
    let rest = whole_disk.strip_prefix("/dev/disk")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!("/dev/rdisk{rest}"))
}

#[cfg(target_os = "macos")]
fn macos_raw_has_known_fs(whole_disk: &str) -> bool {
    let raw = macos_raw_disk_path(whole_disk).unwrap_or_else(|| whole_disk.to_string());
    let Ok(mut f) = File::open(&raw).or_else(|_| File::open(whole_disk)) else {
        return false;
    };
    let mut buf = [0u8; 8192];
    let Ok(n) = f.read(&mut buf) else {
        return false;
    };
    if n < 1024 {
        return false;
    }
    // GPT primary header (512B or 4Kn sectors), raw APFS container (`NXSB`), ExFAT/FAT32, or HFS+.
    // Note: Linux `ext4` (`0xEF53` at offset 1080) returns `false` so Linux-preformatted L2
    // volumes are cleanly formatted as APFS on first attach to a macOS guest.
    &buf[512..520] == b"EFI PART"
        || (n >= 4104 && &buf[4096..4104] == b"EFI PART")
        || &buf[32..36] == b"NXSB"
        || &buf[3..11] == b"EXFAT   "
        || &buf[82..87] == b"FAT32"
        || (n >= 1026 && (&buf[1024..1026] == b"H+" || &buf[1024..1026] == b"HX"))
}

#[cfg(target_os = "macos")]
fn macos_find_disk_by_label(label: &str) -> Option<String> {
    let out = Command::new(macos_diskutil_bin())
        .args(["info", label])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("Device Node:") {
            let node = rest.trim();
            if node.starts_with("/dev/disk") {
                return Some(node.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn macos_root_excluded_whole_disks() -> Vec<String> {
    let mut excluded = Vec::new();
    let Ok(out) = Command::new(macos_diskutil_bin()).args(["info", "/"]).output() else {
        return excluded;
    };
    if !out.status.success() {
        return excluded;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        for prefix in ["Part of Whole:", "APFS Physical Store:"] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let tok = rest.trim().split_whitespace().next().unwrap_or("");
                let dev = tok.strip_prefix("/dev/").unwrap_or(tok);
                if let Some(after_disk) = dev.strip_prefix("disk") {
                    let num_end = after_disk
                        .find(|c: char| !c.is_ascii_digit())
                        .unwrap_or(after_disk.len());
                    if num_end > 0 {
                        let whole = format!("/dev/disk{}", &after_disk[..num_end]);
                        if !excluded.contains(&whole) {
                            excluded.push(whole);
                        }
                    }
                }
            }
        }
    }
    excluded
}

#[cfg(target_os = "macos")]
fn macos_find_unmounted_external_disk() -> Option<String> {
    let out = Command::new(macos_diskutil_bin()).arg("list").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let excluded = macos_root_excluded_whole_disks();
    let text = String::from_utf8_lossy(&out.stdout);
    let mut candidates: Vec<(String, bool)> = Vec::new();
    let mut cur: Option<(String, bool)> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(dev) = trimmed.split_whitespace().next()
            && dev.starts_with("/dev/disk")
            && is_macos_whole_disk_name(dev)
        {
            if let Some((prev_dev, is_system_disk)) = cur.take()
                && !is_system_disk
            {
                candidates.push((prev_dev, true));
            }
            if !trimmed.contains("synthesized")
                && (trimmed.contains("external") || trimmed.contains("physical"))
                && !excluded.iter().any(|e| e == dev)
            {
                cur = Some((dev.to_string(), false));
            }
            continue;
        }
        if let Some((_, ref mut is_system_disk)) = cur
            && (trimmed.contains("Apple_APFS_ISC")
                || trimmed.contains("Apple_APFS_Recovery")
                || trimmed.contains("Macintosh HD"))
        {
            *is_system_disk = true;
        }
    }
    if let Some((prev_dev, is_system_disk)) = cur.take()
        && !is_system_disk
    {
        candidates.push((prev_dev, true));
    }
    for (disk, _) in candidates {
        if macos_disk_is_mounted(&disk) {
            continue;
        }
        return Some(disk);
    }
    None
}

#[cfg(target_os = "macos")]
fn macos_disk_is_mounted(dev: &str) -> bool {
    let Ok(out) = Command::new(macos_diskutil_bin()).args(["info", dev]).output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .any(|l| l.trim().starts_with("Mounted:") && l.contains("Yes"))
}

#[cfg(target_os = "macos")]
fn macos_disk_is_blank(dev: &str) -> bool {
    if macos_raw_has_known_fs(dev) {
        return false;
    }
    let raw = macos_raw_disk_path(dev).unwrap_or_else(|| dev.to_string());
    if is_first_64k_all_zero(&raw) {
        return true;
    }
    let Ok(out) = Command::new(macos_diskutil_bin()).args(["list", dev]).output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // An unpartitioned whole disk (or host-preformatted ext4 volume) lists no macOS slices.
    let slice_count = text
        .lines()
        .filter(|l| {
            let t = l.trim();
            t.starts_with("1:") || t.starts_with("2:") || t.contains("APFS") || t.contains("ExFAT")
        })
        .count();
    slice_count == 0
}

#[cfg(target_os = "macos")]
fn macos_reprobe_raw_disk(whole_disk: &str, read_only: bool) {
    let Some(raw) = macos_raw_disk_path(whole_disk) else {
        return;
    };
    let Ok(c_path) = CString::new(raw) else {
        return;
    };
    let flags = if read_only {
        libc::O_RDONLY | libc::O_CLOEXEC
    } else {
        libc::O_RDWR | libc::O_CLOEXEC
    };
    let mut fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    let mut writable = fd >= 0 && !read_only;
    if fd < 0 && !read_only {
        fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        writable = false;
    }
    if fd >= 0 {
        // XNU `IOMedia::handleClose` only emits `kIOMessageMediaParametersHaveChanged` to
        // re-probe GPT/APFS after QMP `blockdev-reopen` when `IOMedia::write` set `_isModified`.
        // Re-writing the identical first 4 KiB block while unmounted triggers IOKit re-matching
        // without altering a single bit on disk.
        if writable {
            let mut blk0 = [0u8; 4096];
            let nr = unsafe { libc::pread(fd, blk0.as_mut_ptr().cast(), blk0.len(), 0) };
            if nr == blk0.len() as isize {
                let _ = unsafe { libc::pwrite(fd, blk0.as_ptr().cast(), blk0.len(), 0) };
            }
        }
        unsafe {
            libc::close(fd);
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_find_mountable_slice(whole_disk: &str) -> String {
    let Ok(out) = Command::new(macos_diskutil_bin()).args(["list", whole_disk]).output() else {
        return whole_disk.to_string();
    };
    if !out.status.success() {
        return whole_disk.to_string();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut apfs_vol: Option<String> = None;
    let mut apfs_container: Option<String> = None;
    let mut best: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.contains("APFS Volume") {
            if let Some(last) = trimmed.split_whitespace().last()
                && is_macos_disk_slice_name(last)
            {
                apfs_vol = Some(format!("/dev/{last}"));
            }
            continue;
        }
        if let Some(idx) = trimmed.find("Apple_APFS Container ") {
            let after = &trimmed[idx + "Apple_APFS Container ".len()..];
            if let Some(tok) = after.split_whitespace().next()
                && is_macos_whole_disk_name(tok)
            {
                apfs_container = Some(tok.to_string());
            }
            continue;
        }
        if trimmed.contains("EFI") {
            continue;
        }
        if let Some(last) = trimmed.split_whitespace().last()
            && is_macos_disk_slice_name(last)
        {
            best = Some(format!("/dev/{last}"));
        }
    }
    if let Some(v) = apfs_vol {
        return v;
    }
    if let Some(container) = apfs_container {
        if let Ok(c_out) = Command::new(macos_diskutil_bin()).args(["list", &container]).output()
            && c_out.status.success()
        {
            let c_text = String::from_utf8_lossy(&c_out.stdout);
            for line in c_text.lines() {
                let trimmed = line.trim();
                if trimmed.contains("APFS Volume")
                    && let Some(last) = trimmed.split_whitespace().last()
                    && is_macos_disk_slice_name(last)
                {
                    return format!("/dev/{last}");
                }
            }
        }
        return format!("/dev/{container}s1");
    }
    if let Some(vol) = macos_find_synthesized_apfs_volume(whole_disk) {
        return vol;
    }
    best.unwrap_or_else(|| whole_disk.to_string())
}

#[cfg(target_os = "macos")]
fn macos_find_synthesized_apfs_volume(whole_disk: &str) -> Option<String> {
    let out = Command::new(macos_diskutil_bin()).arg("list").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_synthesized_apfs_volume(&text, whole_disk)
}

#[cfg(any(target_os = "macos", test))]
fn parse_synthesized_apfs_volume(text: &str, whole_disk: &str) -> Option<String> {
    let stem = whole_disk.strip_prefix("/dev/").unwrap_or(whole_disk);
    let slice_prefix = format!("{stem}s");
    let mut in_synth = false;
    let mut matched_store = false;
    let mut first_vol: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("/dev/disk") {
            if in_synth && matched_store && first_vol.is_some() {
                return first_vol;
            }
            in_synth = trimmed.contains("(synthesized)");
            matched_store = false;
            first_vol = None;
            continue;
        }
        if !in_synth {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Physical Store ") {
            let store = rest.split_whitespace().next().unwrap_or("");
            if store == stem
                || (store.starts_with(&slice_prefix) && is_macos_disk_slice_name(store))
            {
                matched_store = true;
            }
            continue;
        }
        if first_vol.is_none()
            && trimmed.contains("APFS Volume")
            && let Some(last) = trimmed.split_whitespace().last()
            && is_macos_disk_slice_name(last)
        {
            first_vol = Some(format!("/dev/{last}"));
        }
    }
    if in_synth && matched_store {
        return first_vol;
    }
    None
}

#[cfg(target_os = "macos")]
fn macos_wait_mountable_slice(whole_disk: &str) -> String {
    let expects_slice = macos_raw_has_known_fs(whole_disk);
    for attempt in 0..50 {
        let slice = macos_find_mountable_slice(whole_disk);
        if slice != whole_disk || !expects_slice {
            return slice;
        }
        if attempt == 15 {
            macos_reprobe_raw_disk(whole_disk, false);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    macos_find_mountable_slice(whole_disk)
}

#[cfg(target_os = "macos")]
fn contains_serial_boundary(haystack: &str, needle: &str) -> bool {
    let tag = needle.trim();
    if tag.is_empty() || tag.len() > haystack.len() {
        return false;
    }
    let hay = haystack.as_bytes();
    let ndl = tag.as_bytes();
    let is_tok = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    for start in 0..=(hay.len() - ndl.len()) {
        if !hay[start..start + ndl.len()].eq_ignore_ascii_case(ndl) {
            continue;
        }
        let left_ok = start == 0 || !is_tok(hay[start - 1]);
        let end = start + ndl.len();
        let right_ok = end == hay.len() || !is_tok(hay[end]);
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn macos_find_disk_by_serial(serial: &str) -> Option<String> {
    let want = serial.trim();
    if want.is_empty() {
        return None;
    }
    let trunc = if want.len() > 20 { &want[..20] } else { want };
    let out = Command::new("/usr/sbin/ioreg")
        .args(["-lw0", "-r", "-c", "IOMedia"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut cur_matched = false;
    let mut cur_whole = false;
    let mut cur_bsd: Option<String> = None;
    let flush = |matched: bool, whole: bool, bsd: &Option<String>| -> Option<String> {
        if matched && whole {
            if let Some(ref dev) = *bsd {
                if dev.starts_with("disk") && !dev[4..].contains('s') {
                    return Some(format!("/dev/{dev}"));
                }
            }
        }
        None
    };

    for line in text.lines() {
        let t = line.trim();
        if t.contains("+-o ") {
            if let Some(found) = flush(cur_matched, cur_whole, &cur_bsd) {
                return Some(found);
            }
            cur_matched =
                contains_serial_boundary(t, want) || contains_serial_boundary(t, trunc);
            cur_whole = false;
            cur_bsd = None;
            continue;
        }
        if contains_serial_boundary(t, want) || contains_serial_boundary(t, trunc) {
            cur_matched = true;
        }
        if t.contains("\"Whole\" = Yes") {
            cur_whole = true;
        } else if let Some(idx) = t.find("\"BSD Name\" = \"") {
            let rest = &t[idx + 14..];
            if let Some(end) = rest.find('"') {
                cur_bsd = Some(rest[..end].to_string());
            }
        }
    }
    if let Some(found) = flush(cur_matched, cur_whole, &cur_bsd) {
        return Some(found);
    }
    let out_blk = Command::new("/usr/sbin/ioreg")
        .args(["-lw0", "-c", "IOBlockStorageDevice"])
        .output()
        .ok()?;
    if !out_blk.status.success() {
        return None;
    }
    let blk_text = String::from_utf8_lossy(&out_blk.stdout);
    let mut in_matched_dev = false;
    for line in blk_text.lines() {
        let t = line.trim();
        if t.contains("+-o ") && t.contains("IOBlockStorageDevice") {
            in_matched_dev =
                contains_serial_boundary(t, want) || contains_serial_boundary(t, trunc);
            continue;
        }
        if contains_serial_boundary(t, want) || contains_serial_boundary(t, trunc) {
            in_matched_dev = true;
        }
        if in_matched_dev
            && let Some(idx) = t.find("\"BSD Name\" = \"")
        {
            let rest = &t[idx + 14..];
            if let Some(end) = rest.find('"') {
                let dev = &rest[..end];
                if dev.starts_with("disk") && !dev[4..].contains('s') {
                    return Some(format!("/dev/{dev}"));
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn resolve_macos_disk(spec: &MountSpec) -> Option<String> {
    if let Some(ref dev) = spec.device {
        return Some(dev.clone());
    }
    if let Some(ref serial) = spec.serial {
        if let Some(dev) = macos_find_disk_by_serial(serial) {
            return Some(dev);
        }
    }
    if let Some(ref label) = spec.label {
        if let Some(dev) = macos_find_disk_by_label(label) {
            return Some(dev);
        }
    }
    macos_find_unmounted_external_disk()
}

#[cfg(target_os = "linux")]
fn resolve_mount_device(spec: &MountSpec) -> Option<String> {
    if let Some(ref dev) = spec.device {
        return Some(dev.clone());
    }
    if let Some(ref label) = spec.label {
        let p = format!("/dev/disk/by-label/{label}");
        if Path::new(&p).exists() {
            return Some(p);
        }
    }
    if let Some(ref serial) = spec.serial {
        let trunc = if serial.len() > 20 { &serial[..20] } else { serial.as_str() };
        if let Ok(entries) = fs::read_dir("/sys/block") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.starts_with("vd") && !name.starts_with("nvme") && !name.starts_with("sd") {
                    continue;
                }
                let serial_path = entry.path().join("serial");
                if let Ok(found) = fs::read_to_string(serial_path) {
                    let f = found.trim();
                    if f == serial || f == trunc {
                        return Some(format!("/dev/{name}"));
                    }
                }
            }
        }
    }
    None
}

fn mount_volume(spec: &MountSpec) -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        let dev = resolve_mount_device(spec)
            .ok_or_else(|| "could not resolve block device".to_string())?;
        fs::create_dir_all(&spec.target)
            .map_err(|e| format!("mkdir {} failed: {e}", spec.target))?;
        if try_linux_mount(&dev, spec).is_ok() {
            return Ok(dev);
        }
        if !spec.read_only && is_first_64k_all_zero(&dev) {
            let target_fs = spec.fs_type.as_deref().unwrap_or("ext4");
            format_linux_volume(&dev, target_fs, spec.label.as_deref())?;
            try_linux_mount(&dev, spec)?;
            return Ok(dev);
        }
        try_linux_mount(&dev, spec).map(|()| dev)
    }
    #[cfg(target_os = "macos")]
    {
        wait_macos_diskarbitration_ready(std::time::Duration::from_secs(15));
        let diskutil = macos_diskutil_bin();
        let dev = (0..50)
            .find_map(|i| {
                if i > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                resolve_macos_disk(spec)
            })
            .ok_or_else(|| "could not resolve macOS block device".to_string())?;
        macos_reprobe_raw_disk(&dev, spec.read_only);
        fs::create_dir_all(&spec.target)
            .map_err(|e| format!("mkdir {} failed: {e}", spec.target))?;

        if !spec.read_only && macos_disk_is_blank(&dev) {
            let label = spec
                .label
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("OSKIT_DATA");
            let fs_kind = match spec.fs_type.as_deref().map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("exfat") | Some("vfat") | Some("fat32") => "ExFAT",
                _ => "APFS",
            };
            if fs_kind == "APFS" {
                if run_cmd(diskutil, &["eraseDisk", "APFS", label, "GPT", &dev]).is_err() {
                    run_cmd(diskutil, &["apfs", "create", &dev, label])?;
                }
            } else if run_cmd(diskutil, &["eraseDisk", fs_kind, label, "GPT", &dev]).is_err() {
                run_cmd(diskutil, &["eraseDisk", fs_kind, label, "MBRFormat", &dev])?;
            }
        }

        let target_dev = if is_macos_whole_disk_name(&dev) {
            macos_wait_mountable_slice(&dev)
        } else {
            dev.clone()
        };
        let mount_point = fs::canonicalize(&spec.target)
            .ok()
            .and_then(|p| p.into_os_string().into_string().ok())
            .unwrap_or_else(|| spec.target.clone());
        let _ = run_cmd(diskutil, &["unmount", "force", &target_dev]);
        let _ = Command::new("/sbin/umount").args(["-f", &target_dev]).status();
        let mut args = vec!["mount"];
        if spec.read_only {
            args.push("readOnly");
        }
        args.push("-mountPoint");
        args.push(&mount_point);
        args.push(&target_dev);
        if run_cmd(diskutil, &args).is_err() {
            let mut mnt_args = Vec::new();
            if spec.read_only {
                mnt_args.extend(["-o", "rdonly"]);
            }
            mnt_args.extend([target_dev.as_str(), mount_point.as_str()]);
            run_cmd("/sbin/mount_apfs", &mnt_args)?;
        }
        if let Ok(mut list) = MACOS_L2_MOUNTS.lock()
            && !list.iter().any(|p| p == &mount_point)
        {
            list.push(mount_point);
        }
        Ok(target_dev)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = spec;
        Err("block mount unsupported on this unix platform".into())
    }
}

struct UnixPty {
    master_fd: libc::c_int,
}

impl PtyControl for UnixPty {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = unsafe { libc::ioctl(self.master_fd, libc::TIOCSWINSZ as _, &ws) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

struct UnixSignal {
    pid: libc::pid_t,
}

impl SignalControl for UnixSignal {
    fn send_signal(&self, signal: i32) -> io::Result<()> {
        let rc = unsafe { libc::kill(-self.pid, signal) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            let rc2 = unsafe { libc::kill(self.pid, signal) };
            if rc2 == 0 {
                return Ok(());
            }
            return Err(io::Error::last_os_error());
        }
        Err(err)
    }
}

struct UnixWaiter {
    pid: libc::pid_t,
}

fn decode_wait_status(status: libc::c_int) -> (i32, Option<i32>) {
    if libc::WIFEXITED(status) {
        (libc::WEXITSTATUS(status), None)
    } else if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        (128 + sig, Some(sig))
    } else {
        (status, None)
    }
}

impl ProcessWaiter for UnixWaiter {
    fn wait(self: Box<Self>) -> (i32, Option<i32>) {
        #[cfg(target_os = "linux")]
        if let Some((lock, cvar)) = PID1_REAPER.get() {
            if let Ok(mut st) = lock.lock() {
                loop {
                    if let Some(status) = st.reaped.remove(&self.pid) {
                        return decode_wait_status(status);
                    }
                    st = match cvar.wait(st) {
                        Ok(g) => g,
                        Err(e) => e.into_inner(),
                    };
                }
            }
        }
        let mut status: libc::c_int = 0;
        loop {
            let rc = unsafe { libc::waitpid(self.pid, &mut status, 0) };
            if rc == self.pid {
                return decode_wait_status(status);
            }
            if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return (-1, None);
        }
    }
}

fn make_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    #[cfg(target_os = "linux")]
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    #[cfg(not(target_os = "linux"))]
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
    }
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

struct PtyMasterReader {
    file: File,
    _keep_alive: Arc<OwnedFd>,
}

impl Read for PtyMasterReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.file.read(buf) {
            Ok(n) => Ok(n),
            // Reading PTY master returns EIO when the slave closes.
            Err(ref e) if e.raw_os_error() == Some(libc::EIO) => Ok(0),
            Err(e) => Err(e),
        }
    }
}

struct PtyMasterWriter {
    file: File,
    _keep_alive: Arc<OwnedFd>,
}

impl io::Write for PtyMasterWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn resolve_executable(cmd: &str, env: &[(String, String)]) -> io::Result<CString> {
    if cmd.contains('/') {
        return CString::new(cmd)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in command path"));
    }
    let path_var = env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.as_str())
        .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    for dir in path_var.split(':') {
        let candidate = Path::new(dir).join(cmd);
        let Ok(cpath) = CString::new(candidate.as_os_str().as_bytes()) else {
            continue;
        };
        if unsafe { libc::access(cpath.as_ptr(), libc::X_OK) } == 0 {
            return Ok(cpath);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("executable not found in PATH: {cmd}"),
    ))
}

fn resolve_user_ids(user: &str) -> io::Result<(libc::uid_t, libc::gid_t)> {
    if let Some((uid_s, gid_s)) = user.split_once(':') {
        if let (Ok(u), Ok(g)) = (uid_s.parse::<u32>(), gid_s.parse::<u32>()) {
            return Ok((u, g));
        }
    }
    if let Ok(u) = user.parse::<u32>() {
        return Ok((u, u));
    }
    let c_user = CString::new(user)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in user name"))?;
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = ptr::null_mut();
    let rc = unsafe {
        libc::getpwnam_r(
            c_user.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() {
        Ok((pwd.pw_uid, pwd.pw_gid))
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("user not found: {user}"),
        ))
    }
}

pub(super) fn impl_spawn_exec(
    req: &ExecStartRequest,
    env: &[(String, String)],
) -> io::Result<SpawnedProcess> {
    let prog = resolve_executable(&req.cmd[0], env)?;
    let argv_cstrs: Vec<CString> = req
        .cmd
        .iter()
        .map(|s| {
            CString::new(s.as_str())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in cmd argument"))
        })
        .collect::<io::Result<_>>()?;
    let mut argv_ptrs: Vec<*const libc::c_char> = argv_cstrs.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(ptr::null());

    let env_cstrs: Vec<CString> = env
        .iter()
        .map(|(k, v)| {
            CString::new(format!("{k}={v}"))
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in env entry"))
        })
        .collect::<io::Result<_>>()?;
    let mut env_ptrs: Vec<*const libc::c_char> = env_cstrs.iter().map(|c| c.as_ptr()).collect();
    env_ptrs.push(ptr::null());

    let chdir_cstr = match req.workdir.as_deref() {
        Some(dir) if !dir.is_empty() => Some(
            CString::new(dir)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in workdir"))?,
        ),
        _ => None,
    };
    let uid_gid = match req.user.as_deref() {
        Some(u) if !u.is_empty() => Some(resolve_user_ids(u)?),
        _ => None,
    };

    let (exec_err_r, exec_err_w) = make_cloexec_pipe()?;

    let mut pty_master_opt: Option<OwnedFd> = None;
    let mut pty_slave_opt: Option<OwnedFd> = None;
    let mut stdin_pair: Option<(OwnedFd, OwnedFd)> = None;
    let mut stdout_pair: Option<(OwnedFd, OwnedFd)> = None;
    let mut stderr_pair: Option<(OwnedFd, OwnedFd)> = None;

    if req.tty {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let mut ws = libc::winsize {
            ws_row: req.rows.max(1),
            ws_col: req.cols.max(1),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut ws,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
            pty_master_opt = Some(OwnedFd::from_raw_fd(master));
            pty_slave_opt = Some(OwnedFd::from_raw_fd(slave));
        }
    } else {
        if req.stdin {
            stdin_pair = Some(make_cloexec_pipe()?);
        }
        stdout_pair = Some(make_cloexec_pipe()?);
        stderr_pair = Some(make_cloexec_pipe()?);
    }

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }

    if pid == 0 {
        // Child process: strictly async-signal-safe operations only.
        unsafe {
            let err_fd = exec_err_w.as_raw_fd();
            libc::close(exec_err_r.as_raw_fd());

            let _ = libc::setsid();

            if let (Some(master), Some(slave)) = (&pty_master_opt, &pty_slave_opt) {
                let sfd = slave.as_raw_fd();
                libc::close(master.as_raw_fd());
                let _ = libc::ioctl(sfd, libc::TIOCSCTTY as _, 0);
                libc::dup2(sfd, 0);
                libc::dup2(sfd, 1);
                libc::dup2(sfd, 2);
                if sfd > 2 {
                    libc::close(sfd);
                }
            } else {
                if let Some((sr, sw)) = &stdin_pair {
                    libc::close(sw.as_raw_fd());
                    libc::dup2(sr.as_raw_fd(), 0);
                    if sr.as_raw_fd() > 2 {
                        libc::close(sr.as_raw_fd());
                    }
                } else {
                    let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                    if devnull >= 0 {
                        libc::dup2(devnull, 0);
                        if devnull > 2 {
                            libc::close(devnull);
                        }
                    }
                }
                if let Some((or, ow)) = &stdout_pair {
                    libc::close(or.as_raw_fd());
                    libc::dup2(ow.as_raw_fd(), 1);
                    if ow.as_raw_fd() > 2 {
                        libc::close(ow.as_raw_fd());
                    }
                }
                if let Some((er, ew)) = &stderr_pair {
                    libc::close(er.as_raw_fd());
                    libc::dup2(ew.as_raw_fd(), 2);
                    if ew.as_raw_fd() > 2 {
                        libc::close(ew.as_raw_fd());
                    }
                }
            }

            if let Some(ref dir) = chdir_cstr {
                if libc::chdir(dir.as_ptr()) != 0 {
                    let errno = (*__errno_location_compat()).to_le_bytes();
                    libc::write(err_fd, errno.as_ptr().cast(), 4);
                    libc::_exit(127);
                }
            }

            if let Some((uid, gid)) = uid_gid {
                let cur_uid = libc::geteuid();
                let cur_gid = libc::getegid();
                if gid != cur_gid && libc::setgid(gid) != 0 {
                    let errno = (*__errno_location_compat()).to_le_bytes();
                    libc::write(err_fd, errno.as_ptr().cast(), 4);
                    libc::_exit(127);
                }
                if uid != cur_uid && libc::setuid(uid) != 0 {
                    let errno = (*__errno_location_compat()).to_le_bytes();
                    libc::write(err_fd, errno.as_ptr().cast(), 4);
                    libc::_exit(127);
                }
            }

            libc::execve(prog.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
            let errno = (*__errno_location_compat()).to_le_bytes();
            libc::write(err_fd, errno.as_ptr().cast(), 4);
            libc::_exit(127);
        }
    }

    // Parent: close child-side fds and check exec-error pipe.
    drop(exec_err_w);
    drop(pty_slave_opt);

    let mut err_buf = [0u8; 4];
    let mut err_file = File::from(exec_err_r);
    let mut read_n = 0;
    while read_n < 4 {
        match err_file.read(&mut err_buf[read_n..]) {
            Ok(0) => break,
            Ok(n) => read_n += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if read_n == 4 {
        let child_errno = i32::from_le_bytes(err_buf);
        let mut st = 0;
        unsafe {
            libc::waitpid(pid, &mut st, 0);
        }
        return Err(io::Error::from_raw_os_error(child_errno));
    }

    #[cfg(target_os = "linux")]
    if let Some((lock, cvar)) = PID1_REAPER.get() {
        if let Ok(mut st) = lock.lock() {
            st.active_children += 1;
            cvar.notify_all();
        }
    }

    let signal: Arc<dyn SignalControl> = Arc::new(UnixSignal { pid });
    let waiter: Box<dyn ProcessWaiter> = Box::new(UnixWaiter { pid });

    if let Some(master_fd) = pty_master_opt {
        let raw_fd = master_fd.as_raw_fd();
        let master = Arc::new(master_fd);
        let dup_read = unsafe { libc::dup(raw_fd) };
        if dup_read < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            libc::fcntl(dup_read, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        let reader_file = unsafe { File::from_raw_fd(dup_read) };

        let stdin_writer: Option<Box<dyn io::Write + Send>> = if req.stdin {
            let dup_write = unsafe { libc::dup(raw_fd) };
            if dup_write < 0 {
                return Err(io::Error::last_os_error());
            }
            unsafe {
                libc::fcntl(dup_write, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            Some(Box::new(PtyMasterWriter {
                file: unsafe { File::from_raw_fd(dup_write) },
                _keep_alive: Arc::clone(&master),
            }))
        } else {
            None
        };

        let pty_ctl: Arc<dyn PtyControl> = Arc::new(UnixPty { master_fd: raw_fd });
        Ok(SpawnedProcess {
            pid: pid as u32,
            stdin: stdin_writer,
            stdout: Box::new(PtyMasterReader {
                file: reader_file,
                _keep_alive: master,
            }),
            stderr: None,
            pty: Some(pty_ctl),
            signal,
            waiter,
        })
    } else {
        let stdin_writer: Option<Box<dyn io::Write + Send>> =
            stdin_pair.map(|(_, sw)| Box::new(File::from(sw)) as Box<dyn io::Write + Send>);
        let (or, _) = stdout_pair.expect("stdout pipe created");
        let (er, _) = stderr_pair.expect("stderr pipe created");
        Ok(SpawnedProcess {
            pid: pid as u32,
            stdin: stdin_writer,
            stdout: Box::new(File::from(or)),
            stderr: Some(Box::new(File::from(er))),
            pty: None,
            signal,
            waiter,
        })
    }
}

#[cfg(target_os = "linux")]
#[inline]
unsafe fn __errno_location_compat() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}

#[cfg(target_os = "macos")]
#[inline]
unsafe fn __errno_location_compat() -> *mut libc::c_int {
    unsafe { libc::__error() }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[inline]
unsafe fn __errno_location_compat() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}

#[cfg(target_os = "macos")]
fn macos_fullfsync_mounts() {
    let mut targets = vec!["/".to_string()];
    if let Ok(guard) = MACOS_L2_MOUNTS.lock() {
        for p in guard.iter() {
            if !targets.iter().any(|t| t == p) {
                targets.push(p.clone());
            }
        }
    }
    for path in targets {
        let Ok(c_path) = CString::new(path) else {
            continue;
        };
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd >= 0 {
            unsafe {
                let _ = libc::fcntl(fd, libc::F_FULLFSYNC);
                libc::close(fd);
            }
        }
    }
}

pub(super) fn impl_sync_fs() -> SyncFsResponse {
    unsafe { libc::sync() };
    #[cfg(target_os = "macos")]
    macos_fullfsync_mounts();
    SyncFsResponse {
        synced: true,
        note: None,
    }
}

pub(super) fn impl_trim_fs(req: &TrimFsRequest) -> TrimFsResponse {
    #[cfg(target_os = "linux")]
    {
        #[repr(C)]
        struct FstrimRange {
            start: u64,
            len: u64,
            minlen: u64,
        }
        // FITRIM = _IOWR('X', 121, struct fstrim_range) = 0xC0185879
        const FITRIM: libc::c_ulong = 0xC018_5879;

        let targets: Vec<String> = if req.paths.is_empty() {
            discover_trimmable_mounts()
        } else {
            req.paths.clone()
        };

        let mut total = 0u64;
        let mut details = Vec::new();
        for p in targets {
            let Ok(dir) = File::open(&p) else {
                details.push(format!("{p}: open failed"));
                continue;
            };
            let mut range = FstrimRange {
                start: 0,
                len: u64::MAX,
                minlen: 0,
            };
            let rc = unsafe { libc::ioctl(dir.as_raw_fd(), FITRIM as _, &mut range) };
            if rc == 0 {
                total = total.saturating_add(range.len);
                details.push(format!("{p}: {} bytes", range.len));
            } else {
                details.push(format!("{p}: {}", io::Error::last_os_error()));
            }
        }
        TrimFsResponse {
            trimmed_bytes: total,
            details,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = req;
        TrimFsResponse {
            trimmed_bytes: 0,
            details: vec!["FITRIM not supported on this platform".into()],
        }
    }
}

#[cfg(target_os = "linux")]
fn discover_trimmable_mounts() -> Vec<String> {
    let Ok(text) = fs::read_to_string("/proc/mounts") else {
        return vec!["/".into()];
    };
    let mut paths = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(_dev) = parts.next() else { continue };
        let Some(mp) = parts.next() else { continue };
        let Some(fstype) = parts.next() else { continue };
        if matches!(fstype, "ext4" | "xfs" | "btrfs" | "f2fs") {
            paths.push(mp.to_string());
        }
    }
    if paths.is_empty() {
        paths.push("/".into());
    }
    paths
}

pub(super) fn impl_prepare_snapshot() -> PrepareSnapshotResponse {
    #[cfg(target_os = "macos")]
    {
        // Under zero-TCP `AF_VSOCK`, `oskit-agent` answers `OP_HELLO` seconds before `configd`
        // (`InterfaceNamer`) registers `en0` and `diskarbitrationd` finishes starting; wait once
        // before freezing VM RAM so warm snapshots restore with `en0` and `diskutil` ready in 0 ms.
        let _ = wait_macos_primary_iface(std::time::Duration::from_secs(25));
        wait_macos_diskarbitration_ready(std::time::Duration::from_secs(25));
    }
    unsafe { libc::sync() };
    #[cfg(target_os = "macos")]
    macos_fullfsync_mounts();
    PrepareSnapshotResponse {
        synced: true,
        note: Some("filesystems synced".into()),
    }
}

pub(super) fn impl_maybe_poweroff(reboot: bool, _force: bool) {
    if std::env::var_os("OSKIT_NO_POWEROFF").is_some() {
        return;
    }
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    unsafe { libc::sync() };
    #[cfg(target_os = "linux")]
    if std::process::id() == 1 {
        let cmd = if reboot {
            libc::RB_AUTOBOOT
        } else {
            libc::RB_POWER_OFF
        };
        unsafe {
            libc::reboot(cmd);
        }
        return;
    }
    let arg = if reboot { "-r" } else { "-h" };
    let _ = Command::new("shutdown").args([arg, "now"]).spawn();
}

#[cfg(test)]
mod tests {
    use super::{
        is_macos_disk_slice_name, is_macos_whole_disk_name, parse_synthesized_apfs_volume,
    };

    #[test]
    fn macos_disk_and_slice_name_classification() {
        assert!(is_macos_whole_disk_name("disk1"));
        assert!(is_macos_whole_disk_name("/dev/disk12"));
        assert!(is_macos_whole_disk_name("/dev/rdisk35"));
        assert!(!is_macos_whole_disk_name("disk1s2"));
        assert!(!is_macos_whole_disk_name("/dev/disk35s1"));
        assert!(!is_macos_whole_disk_name("disk"));

        assert!(is_macos_disk_slice_name("disk1s2"));
        assert!(is_macos_disk_slice_name("/dev/disk35s1"));
        assert!(is_macos_disk_slice_name("disk3s1s1"));
        assert!(!is_macos_disk_slice_name("disk1"));
        assert!(!is_macos_disk_slice_name("/dev/disk1"));
        assert!(!is_macos_disk_slice_name("/dev/disk35"));
    }

    #[test]
    fn macos_synthesized_apfs_physical_store_resolution() {
        let sample = "\
/dev/disk0 (internal, virtual):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:      GUID_partition_scheme                        +68.7 GB    disk0
   1:             Apple_APFS_ISC                         524.3 MB   disk0s1
   2:                 Apple_APFS Container disk3         62.8 GB    disk0s2

/dev/disk1 (external, virtual):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:                                                   +2.1 GB     disk1

/dev/disk2 (synthesized):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:      APFS Container Scheme -                      +2.1 GB     disk2
                                 Physical Store disk1
   1:                APFS Volume OSKIT_VOL               24.6 KB    disk2s1

/dev/disk3 (synthesized):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:      APFS Container Scheme -                      +62.8 GB    disk3
                                 Physical Store disk0s2
   1:                APFS Volume Macintosh HD            11.2 GB    disk3s1
";
        assert_eq!(
            parse_synthesized_apfs_volume(sample, "/dev/disk1"),
            Some("/dev/disk2s1".to_string())
        );
        assert_eq!(
            parse_synthesized_apfs_volume(sample, "/dev/disk0"),
            Some("/dev/disk3s1".to_string())
        );
        assert_eq!(parse_synthesized_apfs_volume(sample, "/dev/disk9"), None);
    }
}
