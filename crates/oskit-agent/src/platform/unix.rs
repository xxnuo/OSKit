#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs::{self, File};
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
use std::io::{self, Read};
#[cfg(any(target_os = "linux", test))]
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::ptr;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::{Condvar, Mutex, OnceLock, RwLock};
use std::thread;

#[cfg(target_os = "linux")]
use oskit_proto::CAP_TRIM;
use oskit_proto::{
    ExecStartRequest, GuestBindMountSpec, HelloResponse, InitInstanceRequest, InitInstanceResponse,
    MountSpec, NetConfig, PrepareSnapshotResponse, SyncFsResponse, Tier2RootfsSpec, TrimFsRequest,
    TrimFsResponse, CAP_ARCHIVE, CAP_OSKIT_FS, CAP_PTY, CAP_SIGNAL_PGID, CAP_SNAPSHOT_INIT,
    PROTOCOL_VERSION,
};

use super::{ProcessWaiter, PtyControl, SignalControl, SpawnedProcess};

#[cfg(any(target_os = "linux", test))]
pub const TIER2_CHROOT_DIR: &str = "/mnt/tier2-root";

#[cfg(target_os = "linux")]
static TIER2_CHROOT: RwLock<Option<String>> = RwLock::new(None);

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
    crate::transport::populate_linux_virtio_port_symlinks(
        Path::new("/sys/class/virtio-ports"),
        Path::new("/dev"),
    );
    bring_up_loopback_interface();
    let _ = PID1_REAPER.set((
        Mutex::new(Pid1ReaperState {
            reaped: HashMap::new(),
            active_children: 0,
        }),
        Condvar::new(),
    ));
}

#[cfg(target_os = "linux")]
fn bring_up_loopback_interface() {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return;
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        ifr.ifr_name[0] = b'l' as libc::c_char;
        ifr.ifr_name[1] = b'o' as libc::c_char;
        if libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut ifr) == 0 {
            ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            let _ = libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &ifr);
        }
        libc::close(fd);
    }
}

#[cfg(target_os = "linux")]
pub fn start_pid1_reaper(stop: Arc<AtomicBool>) {
    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            let mut status: libc::c_int = 0;
            // Blocking waitpid(-1, ..., 0) wakes immediately on kernel SIGCHLD without hrtimer/nanosleep jitter.
            let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
            if pid > 0 {
                if let Some((lock, cvar)) = PID1_REAPER.get()
                    && let Ok(mut st) = lock.lock() {
                        st.active_children = st.active_children.saturating_sub(1);
                        st.reaped.insert(pid, status);
                        cvar.notify_all();
                    }
            } else {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc::EINTR {
                    continue;
                }
                // ECHILD: block on futex Condvar (zero timer/nanosleep) until a child is spawned.
                if let Some((lock, cvar)) = PID1_REAPER.get()
                    && let Ok(mut st) = lock.lock() {
                        while st.active_children == 0 && !stop.load(Ordering::Relaxed) {
                            st = match cvar.wait(st) {
                                Ok(g) => g,
                                Err(e) => e.into_inner(),
                            };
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

    // 5. Wait for macOS diskarbitrationd at most once across root resize + all L2 mounts.
    #[cfg(target_os = "macos")]
    let need_disk_arb =
        (req.root_disk_resize && req.tier2_rootfs.is_none()) || !req.mounts.is_empty();
    #[cfg(target_os = "macos")]
    if need_disk_arb {
        wait_macos_diskarbitration_ready(std::time::Duration::from_secs(15));
    }

    // 6. Online root disk resize (when requested and not overridden by Tier 2 rootfs)
    if req.root_disk_resize && req.tier2_rootfs.is_none() {
        resp.root_disk_resized = resize_root_disk(&mut resp.warnings);
    }

    // 7. Dynamic block device mounts
    #[cfg(target_os = "macos")]
    let mut macos_disk_cache = if !req.mounts.is_empty() {
        Some(MacosDiskScanCache::capture())
    } else {
        None
    };
    for m in &req.mounts {
        #[cfg(target_os = "macos")]
        let res = mount_volume_macos(m, macos_disk_cache.as_mut());
        #[cfg(not(target_os = "macos"))]
        let res = mount_volume(m);
        match res {
            Ok(dev) => resp.mounted.push(format!("{dev} -> {}", m.target)),
            Err(e) => resp.warnings.push(format!("mount {} failed: {e}", m.target)),
        }
    }

    // 8. Mobile Linux guest runtime initialization (Android / OpenHarmony)
    #[cfg(target_os = "linux")]
    if req.mobile_mode.is_some() || req.mobile_serial.is_some() {
        let mobile = super::mobile_linux::init_mobile_runtime(
            req.mobile_mode.as_deref(),
            req.mobile_serial.as_deref(),
            &mut resp.warnings,
        );
        resp.mobile_ready = mobile.ready;
        resp.mobile_endpoint = mobile.endpoint;
        resp.mobile_capabilities = mobile.capabilities;
    }

    resp
}

// ============================================================================
// Online Root Disk Resize (Linux GPT/MBR + resize2fs, macOS APFS)
// ============================================================================

#[cfg(any(target_os = "linux", test))]
fn split_linux_partition_device(dev: &str) -> Option<(String, u32)> {
    let trimmed = dev.trim();
    if !trimmed.starts_with("/dev/") {
        return None;
    }
    let name = &trimmed[5..];
    if name.is_empty() {
        return None;
    }
    // nvme0n1p1, mmcblk0p2, loop0p1, nbd0p1
    for prefix in ["nvme", "mmcblk", "loop", "nbd"] {
        if name.starts_with(prefix) {
            if let Some((base, pnum)) = name.rsplit_once('p')
                && !base.is_empty()
                && base.bytes().last().is_some_and(|b| b.is_ascii_digit())
                && !pnum.is_empty()
                && pnum.bytes().all(|b| b.is_ascii_digit())
                && let Ok(num) = pnum.parse::<u32>()
                && num > 0
            {
                return Some((format!("/dev/{base}"), num));
            }
            return None;
        }
    }
    // vda1, sda2, xvda1, hda1
    let digit_start = name
        .rfind(|c: char| !c.is_ascii_digit())
        .map(|i| i + 1)
        .unwrap_or(0);
    if digit_start > 0 && digit_start < name.len() {
        let base = &name[..digit_start];
        let pnum = &name[digit_start..];
        if let Ok(num) = pnum.parse::<u32>()
            && num > 0
        {
            return Some((format!("/dev/{base}"), num));
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn ieee_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(any(target_os = "linux", test))]
fn grow_gpt_or_mbr_partition_in_stream<F: Read + Write + Seek>(
    stream: &mut F,
    disk_bytes: u64,
    sector_size: u64,
    part_num: u32,
) -> Result<Option<(u64, u64)>, String> {
    if part_num == 0 || sector_size < 512 || !sector_size.is_power_of_two() {
        return Err(format!(
            "invalid partition parameters (part_num={part_num}, sector_size={sector_size})"
        ));
    }
    let total_sectors = disk_bytes / sector_size;
    if total_sectors < 68 {
        return Err(format!("disk too small for partition table ({disk_bytes} bytes)"));
    }

    let sec = sector_size as usize;
    let mut lba0_and_1 = vec![0u8; sec * 2];
    stream
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek LBA 0 failed: {e}"))?;
    stream
        .read_exact(&mut lba0_and_1)
        .map_err(|e| format!("read LBA 0..1 failed: {e}"))?;

    // Check GPT signature ("EFI PART") at LBA 1
    if &lba0_and_1[sec..sec + 8] == b"EFI PART" {
        let mut hdr = lba0_and_1[sec..sec * 2].to_vec();
        let hdr_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
        if hdr_size < 92 || hdr_size > sec {
            return Err(format!("invalid GPT header size: {hdr_size}"));
        }
        let first_usable = u64::from_le_bytes(hdr[40..48].try_into().unwrap());
        let old_last_usable = u64::from_le_bytes(hdr[48..56].try_into().unwrap());
        let entry_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
        let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as usize;
        let entry_size = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as usize;

        if num_entries == 0 || !(128..=1024).contains(&entry_size) {
            return Err(format!(
                "unsupported GPT entry layout ({num_entries} x {entry_size})"
            ));
        }
        let idx = (part_num - 1) as usize;
        if idx >= num_entries {
            return Err(format!(
                "partition {part_num} exceeds GPT entry count {num_entries}"
            ));
        }

        let entries_bytes_len = num_entries
            .checked_mul(entry_size)
            .ok_or_else(|| "GPT entries size overflow".to_string())?;
        let entry_sectors = (entries_bytes_len as u64).div_ceil(sector_size);
        let new_alt_lba = total_sectors - 1;
        let new_backup_entries_lba = new_alt_lba
            .checked_sub(entry_sectors)
            .ok_or_else(|| "disk too small for backup GPT".to_string())?;
        let new_last_usable = new_backup_entries_lba
            .checked_sub(1)
            .ok_or_else(|| "disk too small for GPT usable area".to_string())?;
        if new_last_usable < first_usable {
            return Err("invalid GPT usable LBA range".into());
        }

        let mut entries_buf = vec![0u8; entries_bytes_len];
        stream
            .seek(SeekFrom::Start(entry_lba * sector_size))
            .map_err(|e| format!("seek GPT entries failed: {e}"))?;
        stream
            .read_exact(&mut entries_buf)
            .map_err(|e| format!("read GPT entries failed: {e}"))?;

        let target_off = idx * entry_size;
        let target_type = &entries_buf[target_off..target_off + 16];
        if target_type.iter().all(|&b| b == 0) {
            return Err(format!("GPT partition {part_num} is empty"));
        }
        let part_start = u64::from_le_bytes(
            entries_buf[target_off + 32..target_off + 40]
                .try_into()
                .unwrap(),
        );
        let part_end = u64::from_le_bytes(
            entries_buf[target_off + 40..target_off + 48]
                .try_into()
                .unwrap(),
        );

        // Find the nearest following partition so we never overlap another partition.
        let mut max_end = new_last_usable;
        for i in 0..num_entries {
            if i == idx {
                continue;
            }
            let off = i * entry_size;
            if entries_buf[off..off + 16].iter().all(|&b| b == 0) {
                continue;
            }
            let other_start =
                u64::from_le_bytes(entries_buf[off + 32..off + 40].try_into().unwrap());
            if other_start > part_start && other_start - 1 < max_end {
                max_end = other_start - 1;
            }
        }

        if max_end <= part_end && new_last_usable <= old_last_usable {
            return Ok(None);
        }
        let final_end = max_end.max(part_end);
        entries_buf[target_off + 40..target_off + 48].copy_from_slice(&final_end.to_le_bytes());

        let entries_crc = ieee_crc32(&entries_buf);
        // Update primary GPT header
        hdr[32..40].copy_from_slice(&new_alt_lba.to_le_bytes()); // AlternateLBA
        hdr[48..56].copy_from_slice(&new_last_usable.to_le_bytes()); // LastUsableLBA
        hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes()); // PartitionEntryArrayCRC32
        hdr[16..20].copy_from_slice(&0u32.to_le_bytes());
        let primary_crc = ieee_crc32(&hdr[..hdr_size]);
        hdr[16..20].copy_from_slice(&primary_crc.to_le_bytes());

        // Construct backup GPT header
        let mut backup_hdr = hdr.clone();
        backup_hdr[24..32].copy_from_slice(&new_alt_lba.to_le_bytes()); // MyLBA
        backup_hdr[32..40].copy_from_slice(&1u64.to_le_bytes()); // AlternateLBA
        backup_hdr[72..80].copy_from_slice(&new_backup_entries_lba.to_le_bytes()); // PartitionEntryLBA
        backup_hdr[16..20].copy_from_slice(&0u32.to_le_bytes());
        let backup_crc = ieee_crc32(&backup_hdr[..hdr_size]);
        backup_hdr[16..20].copy_from_slice(&backup_crc.to_le_bytes());

        // Update protective MBR 0xEE entry size if present
        let mut mbr = lba0_and_1[..sec].to_vec();
        if mbr[510] == 0x55 && mbr[511] == 0xAA {
            for slot in 0..4usize {
                let off = 446 + slot * 16;
                if mbr[off + 4] == 0xEE {
                    let prot_sectors = (total_sectors.saturating_sub(1)).min(u64::from(u32::MAX)) as u32;
                    mbr[off + 12..off + 16].copy_from_slice(&prot_sectors.to_le_bytes());
                }
            }
        }

        // Write backup entries, backup header, primary entries, primary header, protective MBR.
        stream
            .seek(SeekFrom::Start(new_backup_entries_lba * sector_size))
            .map_err(|e| format!("seek backup GPT entries failed: {e}"))?;
        stream
            .write_all(&entries_buf)
            .map_err(|e| format!("write backup GPT entries failed: {e}"))?;

        stream
            .seek(SeekFrom::Start(new_alt_lba * sector_size))
            .map_err(|e| format!("seek backup GPT header failed: {e}"))?;
        stream
            .write_all(&backup_hdr)
            .map_err(|e| format!("write backup GPT header failed: {e}"))?;

        stream
            .seek(SeekFrom::Start(entry_lba * sector_size))
            .map_err(|e| format!("seek primary GPT entries failed: {e}"))?;
        stream
            .write_all(&entries_buf)
            .map_err(|e| format!("write primary GPT entries failed: {e}"))?;

        stream
            .seek(SeekFrom::Start(sector_size))
            .map_err(|e| format!("seek primary GPT header failed: {e}"))?;
        stream
            .write_all(&hdr)
            .map_err(|e| format!("write primary GPT header failed: {e}"))?;

        stream
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek protective MBR failed: {e}"))?;
        stream
            .write_all(&mbr)
            .map_err(|e| format!("write protective MBR failed: {e}"))?;

        let start_bytes = part_start * sector_size;
        let len_bytes = (final_end - part_start + 1) * sector_size;
        return Ok(Some((start_bytes, len_bytes)));
    }

    // Fallback: MBR partition table (primary partitions 1..=4)
    if lba0_and_1[510] == 0x55 && lba0_and_1[511] == 0xAA {
        if !(1..=4).contains(&part_num) {
            return Err(format!("MBR only supports primary partitions 1..=4, got {part_num}"));
        }
        let mut mbr = lba0_and_1[..sec].to_vec();
        let idx = (part_num - 1) as usize;
        let off = 446 + idx * 16;
        let ptype = mbr[off + 4];
        if ptype == 0 || ptype == 0xEE {
            return Err(format!("MBR partition {part_num} is empty or protective"));
        }
        let start_lba = u32::from_le_bytes(mbr[off + 8..off + 12].try_into().unwrap()) as u64;
        let cur_sectors = u32::from_le_bytes(mbr[off + 12..off + 16].try_into().unwrap()) as u64;
        if start_lba == 0 || cur_sectors == 0 {
            return Err(format!("MBR partition {part_num} has zero start or size"));
        }
        let mut max_end_exclusive = total_sectors.min(u64::from(u32::MAX));
        for slot in 0..4usize {
            if slot == idx {
                continue;
            }
            let o = 446 + slot * 16;
            if mbr[o + 4] == 0 {
                continue;
            }
            let other_start = u32::from_le_bytes(mbr[o + 8..o + 12].try_into().unwrap()) as u64;
            if other_start > start_lba && other_start < max_end_exclusive {
                max_end_exclusive = other_start;
            }
        }
        let new_sectors = max_end_exclusive
            .saturating_sub(start_lba)
            .min(u64::from(u32::MAX));
        if new_sectors <= cur_sectors {
            return Ok(None);
        }
        mbr[off + 12..off + 16].copy_from_slice(&(new_sectors as u32).to_le_bytes());
        stream
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek MBR failed: {e}"))?;
        stream
            .write_all(&mbr)
            .map_err(|e| format!("write MBR failed: {e}"))?;

        return Ok(Some((start_lba * sector_size, new_sectors * sector_size)));
    }

    Err("no recognized GPT or MBR partition table on disk".into())
}

#[cfg(target_os = "linux")]
fn find_linux_tool(candidates: &[&str]) -> Option<String> {
    for &c in candidates {
        if c.contains('/') {
            if Path::new(c).exists() {
                return Some(c.to_string());
            }
        } else if let Ok(path_env) = std::env::var("PATH") {
            for dir in path_env.split(':') {
                let p = Path::new(dir).join(c);
                if p.exists() {
                    return Some(p.to_string_lossy().into_owned());
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_blkpg_resize_partition(
    disk_file: &File,
    part_num: u32,
    start_bytes: u64,
    len_bytes: u64,
) -> Result<(), String> {
    #[repr(C)]
    struct BlkpgPartition {
        start: i64,
        length: i64,
        pno: libc::c_int,
        devname: [u8; 64],
        volname: [u8; 64],
    }
    #[repr(C)]
    struct BlkpgIoctlArg {
        op: libc::c_int,
        flags: libc::c_int,
        datalen: libc::c_int,
        data: *mut libc::c_void,
    }
    // BLKPG = _IO(0x12, 105) = 0x1269, BLKPG_RESIZE_PARTITION = 3
    const BLKPG: libc::c_ulong = 0x1269;
    const BLKPG_RESIZE_PARTITION: libc::c_int = 3;

    let mut part = BlkpgPartition {
        start: start_bytes as i64,
        length: len_bytes as i64,
        pno: part_num as libc::c_int,
        devname: [0u8; 64],
        volname: [0u8; 64],
    };
    let mut arg = BlkpgIoctlArg {
        op: BLKPG_RESIZE_PARTITION,
        flags: 0,
        datalen: std::mem::size_of::<BlkpgPartition>() as libc::c_int,
        data: (&mut part as *mut BlkpgPartition).cast(),
    };
    let rc = unsafe { libc::ioctl(disk_file.as_raw_fd(), BLKPG as _, &mut arg) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "BLKPG_RESIZE_PARTITION failed: {}",
            io::Error::last_os_error()
        ))
    }
}

#[cfg(target_os = "linux")]
fn grow_linux_partition(parent_disk: &str, part_num: u32) -> Result<(), String> {
    // 1. Prefer system `growpart` if installed.
    if let Some(growpart) = find_linux_tool(&["growpart", "/usr/bin/growpart", "/sbin/growpart"]) {
        let pnum = part_num.to_string();
        if let Ok(out) = Command::new(&growpart).args([parent_disk, &pnum]).output() {
            if out.status.success() {
                return Ok(());
            }
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if out.status.code() == Some(1) && combined.contains("NOCHANGE") {
                return Ok(());
            }
        }
    }

    // 2. Pure-Rust GPT/MBR tail-partition resize + kernel BLKPG notification.
    // BLKGETSIZE64 = _IOR(0x12, 114, size_t) = 0x80081272
    // BLKSSZGET    = _IO(0x12, 104)          = 0x1268
    const BLKGETSIZE64: libc::c_ulong = 0x8008_1272;
    const BLKSSZGET: libc::c_ulong = 0x1268;

    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(parent_disk)
        .map_err(|e| format!("open {parent_disk} failed: {e}"))?;

    let mut disk_bytes: u64 = 0;
    if unsafe { libc::ioctl(f.as_raw_fd(), BLKGETSIZE64 as _, &mut disk_bytes) } != 0 {
        return Err(format!(
            "BLKGETSIZE64({parent_disk}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    let mut sector_size: libc::c_int = 512;
    if unsafe { libc::ioctl(f.as_raw_fd(), BLKSSZGET as _, &mut sector_size) } != 0
        || sector_size < 512
    {
        sector_size = 512;
    }

    if let Some((start_bytes, len_bytes)) =
        grow_gpt_or_mbr_partition_in_stream(&mut f, disk_bytes, sector_size as u64, part_num)?
    {
        let _ = f.sync_all();
        if linux_blkpg_resize_partition(&f, part_num, start_bytes, len_bytes).is_err()
            && let Some(partx) = find_linux_tool(&["partx", "/sbin/partx", "/usr/sbin/partx"])
        {
            let _ = run_cmd(&partx, &["-u", parent_disk]);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn discover_linux_root_device() -> Option<(String, String)> {
    let text = fs::read_to_string("/proc/mounts").ok()?;
    let mut fallback: Option<(String, String)> = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(dev) = parts.next() else { continue };
        let Some(mp) = parts.next() else { continue };
        let Some(fstype) = parts.next() else { continue };
        if mp != "/" {
            continue;
        }
        if matches!(dev, "rootfs" | "none" | "overlay" | "tmpfs") {
            continue;
        }
        if dev == "/dev/root" {
            fallback = Some((dev.to_string(), fstype.to_string()));
            continue;
        }
        if dev.starts_with("/dev/") {
            let resolved = fs::canonicalize(dev)
                .ok()
                .and_then(|p| p.into_os_string().into_string().ok())
                .unwrap_or_else(|| dev.to_string());
            return Some((resolved, fstype.to_string()));
        }
    }
    // Resolve /dev/root via stat("/") device major:minor -> /sys/dev/block/<maj>:<min>
    if let Some((_, fstype)) = fallback {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::stat(c"/".as_ptr(), &mut st) } == 0 {
            let maj = libc::major(st.st_dev);
            let min = libc::minor(st.st_dev);
            let sys_link = format!("/sys/dev/block/{maj}:{min}");
            if let Ok(target) = fs::read_link(&sys_link)
                && let Some(name) = target.file_name().and_then(|n| n.to_str())
            {
                let dev_path = format!("/dev/{name}");
                if Path::new(&dev_path).exists() {
                    return Some((dev_path, fstype));
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_block_device_size_bytes(dev: &str) -> Option<u64> {
    const BLKGETSIZE64: libc::c_ulong = 0x8008_1272;
    let f = File::open(dev).ok()?;
    let mut size: u64 = 0;
    if unsafe { libc::ioctl(f.as_raw_fd(), BLKGETSIZE64 as _, &mut size) } == 0 {
        Some(size)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn linux_flush_block_bufs(dev: &str) {
    // BLKFLSBUF = _IO(0x12, 97) = 0x1261
    const BLKFLSBUF: libc::c_ulong = 0x1261;
    if let Ok(f) = File::open(dev) {
        unsafe {
            let _ = libc::ioctl(f.as_raw_fd(), BLKFLSBUF as _);
        }
    }
}

#[cfg(target_os = "linux")]
fn wait_linux_block_resize_visible(dev: &str, mount_point: &str) {
    const BACKOFF_MS: &[u64] = &[1, 2, 5, 10, 15, 25];
    let target_blk = split_linux_partition_device(dev)
        .map(|(parent, _)| parent)
        .unwrap_or_else(|| dev.to_string());
    let Ok(c_mp) = CString::new(mount_point) else {
        return;
    };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_mp.as_ptr(), &mut st) } != 0 {
        return;
    }
    let fs_bytes = (st.f_blocks as u64).saturating_mul(st.f_frsize as u64);
    let threshold = fs_bytes.saturating_add(4 * 1024 * 1024);

    for &delay_ms in BACKOFF_MS {
        if linux_block_device_size_bytes(&target_blk).is_some_and(|sz| sz > threshold) {
            return;
        }
        thread::sleep(std::time::Duration::from_millis(delay_ms));
    }
}

#[cfg(target_os = "linux")]
fn resize_linux_block_and_fs(
    dev: &str,
    fstype: &str,
    mount_point: &str,
    warnings: &mut Vec<String>,
) -> bool {
    wait_linux_block_resize_visible(dev, mount_point);
    if let Some((parent_disk, part_num)) = split_linux_partition_device(dev)
        && let Err(e) = grow_linux_partition(&parent_disk, part_num) {
            warnings.push(format!(
                "grow partition {dev} ({parent_disk} #{part_num}) failed: {e}"
            ));
        }
    let res = match fstype {
        "ext4" | "ext3" | "ext2" => {
            if let Some(bin) =
                find_linux_tool(&["resize2fs", "/sbin/resize2fs", "/usr/sbin/resize2fs"])
            {
                run_cmd(&bin, &[dev])
            } else {
                Err("resize2fs binary not found in guest".into())
            }
        }
        "xfs" => {
            if let Some(bin) =
                find_linux_tool(&["xfs_growfs", "/sbin/xfs_growfs", "/usr/sbin/xfs_growfs"])
            {
                run_cmd(&bin, &[mount_point])
            } else {
                Err("xfs_growfs binary not found in guest".into())
            }
        }
        "btrfs" => {
            if let Some(bin) = find_linux_tool(&["btrfs", "/sbin/btrfs", "/usr/bin/btrfs"]) {
                run_cmd(&bin, &["filesystem", "resize", "max", mount_point])
            } else {
                Err("btrfs binary not found in guest".into())
            }
        }
        other => Err(format!("online resize unsupported for filesystem '{other}'")),
    };
    match res {
        Ok(()) => true,
        Err(e) => {
            warnings.push(format!("resize root filesystem {dev} ({fstype}) failed: {e}"));
            false
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_root_apfs_disks(info_text: &str) -> (Option<String>, Option<String>) {
    let mut container_disk: Option<String> = None;
    let mut physical_whole: Option<String> = None;
    for line in info_text.lines() {
        let trimmed = line.trim();
        if container_disk.is_none()
            && let Some(rest) = trimmed.strip_prefix("Part of Whole:")
        {
            let tok = rest.split_whitespace().next().unwrap_or("");
            let dev = tok.strip_prefix("/dev/").unwrap_or(tok);
            if is_macos_whole_disk_name(dev) {
                container_disk = Some(dev.to_string());
            }
        } else if physical_whole.is_none()
            && let Some(rest) = trimmed.strip_prefix("APFS Physical Store:")
        {
            let tok = rest.split_whitespace().next().unwrap_or("");
            let dev = tok.strip_prefix("/dev/").unwrap_or(tok);
            if let Some(after_disk) = dev.strip_prefix("disk") {
                let num_end = after_disk
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(after_disk.len());
                if num_end > 0 {
                    physical_whole = Some(format!("disk{}", &after_disk[..num_end]));
                }
            }
        }
    }
    (container_disk, physical_whole)
}

fn resize_root_disk(warnings: &mut Vec<String>) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Some((dev, fstype)) = discover_linux_root_device() else {
            warnings.push("could not determine Linux root block device for online resize".into());
            return false;
        };
        resize_linux_block_and_fs(&dev, &fstype, "/", warnings)
    }
    #[cfg(target_os = "macos")]
    {
        let diskutil = macos_diskutil_bin();
        let Ok(out) = Command::new(diskutil).args(["info", "/"]).output() else {
            warnings.push("diskutil info / failed to spawn".into());
            return false;
        };
        if !out.status.success() {
            warnings.push(format!(
                "diskutil info / failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
            return false;
        }
        let info_text = String::from_utf8_lossy(&out.stdout);
        let (container_opt, physical_opt) = parse_macos_root_apfs_disks(&info_text);

        // Non-interactive `diskutil repairDisk` updates the GPT backup header to the enlarged size.
        if let Some(ref phys_disk) = physical_opt {
            let repair_res = Command::new(diskutil)
                .args(["repairDisk", phys_disk])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .and_then(|mut child| {
                    if let Some(mut stdin) = child.stdin.take() {
                        use std::io::Write;
                        let _ = stdin.write_all(b"y\n");
                    }
                    child.wait_with_output()
                });
            if let Ok(rep) = repair_res
                && !rep.status.success()
            {
                warnings.push(format!(
                    "diskutil repairDisk {phys_disk} warning: {}",
                    String::from_utf8_lossy(&rep.stderr).trim()
                ));
            }
        }

        let Some(container) = container_opt else {
            warnings.push("could not determine macOS root APFS container disk".into());
            return false;
        };
        match Command::new(diskutil)
            .args(["apfs", "resizeContainer", &container, "0"])
            .output()
        {
            Ok(res) if res.status.success() => true,
            Ok(res) => {
                let msg = String::from_utf8_lossy(&res.stderr);
                let out_msg = String::from_utf8_lossy(&res.stdout);
                // Already at maximum size is idempotent success.
                if msg.contains("no free space")
                    || out_msg.contains("no free space")
                    || msg.contains("Error: -69743")
                {
                    true
                } else {
                    warnings.push(format!(
                        "diskutil apfs resizeContainer {container} 0 failed: {}",
                        msg.trim()
                    ));
                    false
                }
            }
            Err(e) => {
                warnings.push(format!("diskutil apfs resizeContainer spawn failed: {e}"));
                false
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        warnings.push("online root disk resize unsupported on this unix platform".into());
        false
    }
}

// ============================================================================
// Tier 2 Cross-Arch chroot + binfmt_misc (F flag) Runtime
// ============================================================================

#[cfg(target_os = "linux")]
pub(super) fn active_chroot() -> Option<String> {
    TIER2_CHROOT
        .read()
        .ok()
        .and_then(|g| g.clone())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn active_chroot() -> Option<String> {
    None
}

fn map_path_with_root(root: Option<&str>, path: &str) -> PathBuf {
    let Some(root) = root else {
        return PathBuf::from(path);
    };
    let mut normalized = PathBuf::new();
    for comp in Path::new(path).components() {
        match comp {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(seg) => {
                normalized.push(seg);
            }
        }
    }
    Path::new(root).join(normalized)
}

pub(super) fn impl_map_guest_path(path: &str) -> PathBuf {
    let root = active_chroot();
    map_path_with_root(root.as_deref(), path)
}

#[cfg(any(target_os = "linux", test))]
fn format_binfmt_register_line(
    guest_arch: &str,
    translator_bin: &str,
    flags: &str,
) -> Result<(String, String), String> {
    if translator_bin.is_empty() || translator_bin.contains(':') || translator_bin.contains('\n') {
        return Err(format!("invalid translator binary path: '{translator_bin}'"));
    }
    let normalized = guest_arch.trim().to_ascii_lowercase();
    let (name, magic, mask) = match normalized.as_str() {
        "aarch64" | "arm64" => (
            "oskit-aarch64",
            r"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00",
            r"\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff",
        ),
        "x86_64" | "amd64" => (
            "oskit-x86_64",
            r"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00",
            r"\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff",
        ),
        other => {
            return Err(format!(
                "unsupported Tier 2 binfmt_misc guest architecture: '{other}'"
            ));
        }
    };
    Ok((
        name.to_string(),
        format!(":{name}:M::{magic}:{mask}:{translator_bin}:{flags}"),
    ))
}

#[cfg(target_os = "linux")]
fn resolve_tier2_translator(guest_arch: &str, override_bin: Option<&str>) -> Result<String, String> {
    if let Some(bin) = override_bin.map(str::trim).filter(|s| !s.is_empty()) {
        if Path::new(bin).is_file() {
            return Ok(bin.to_string());
        }
        return Err(format!("configured Tier 2 translator not found: {bin}"));
    }
    let candidates: &[&str] = match guest_arch.trim().to_ascii_lowercase().as_str() {
        "aarch64" | "arm64" => &[
            "/usr/bin/qemu-aarch64-static",
            "/usr/local/bin/qemu-aarch64-static",
            "/usr/bin/qemu-aarch64",
            "/bin/qemu-aarch64-static",
        ],
        "x86_64" | "amd64" => &[
            "/mnt/rosetta/rosetta",
            "/usr/bin/qemu-x86_64-static",
            "/usr/local/bin/qemu-x86_64-static",
            "/usr/bin/box64",
            "/usr/bin/qemu-x86_64",
            "/bin/qemu-x86_64-static",
        ],
        other => {
            return Err(format!("unsupported Tier 2 guest architecture: '{other}'"));
        }
    };
    for &c in candidates {
        if Path::new(c).is_file() {
            return Ok(c.to_string());
        }
    }
    Err(format!(
        "no userspace translator binary found for '{guest_arch}' (searched: {})",
        candidates.join(", ")
    ))
}

#[cfg(target_os = "linux")]
fn register_binfmt_misc(guest_arch: &str, translator_override: Option<&str>) -> Result<String, String> {
    let register_path = Path::new("/proc/sys/fs/binfmt_misc/register");
    if !register_path.exists() {
        let _ = fs::create_dir_all("/proc/sys/fs/binfmt_misc");
        let rc = unsafe {
            libc::mount(
                c"binfmt_misc".as_ptr(),
                c"/proc/sys/fs/binfmt_misc".as_ptr(),
                c"binfmt_misc".as_ptr(),
                0,
                ptr::null(),
            )
        };
        if rc != 0 && !register_path.exists() {
            return Err(format!(
                "mount binfmt_misc failed: {}",
                io::Error::last_os_error()
            ));
        }
    }

    let translator = resolve_tier2_translator(guest_arch, translator_override)?;
    let (entry_name, _) = format_binfmt_register_line(guest_arch, &translator, "F")?;
    let existing_entry = format!("/proc/sys/fs/binfmt_misc/{entry_name}");
    if Path::new(&existing_entry).exists() {
        let _ = fs::write(&existing_entry, b"-1");
    }

    let mut last_err = String::new();
    for flags in ["OCF", "CF", "F"] {
        let (_, line) = format_binfmt_register_line(guest_arch, &translator, flags)?;
        match fs::write(register_path, line.as_bytes()) {
            Ok(()) => return Ok(format!("{entry_name} -> {translator} ({flags})")),
            Err(e) => last_err = format!("register({flags}) failed: {e}"),
        }
    }
    Err(last_err)
}

#[cfg(target_os = "linux")]
fn linux_bind_mount(src: &str, dst: &str, recursive: bool) -> Result<(), String> {
    if !Path::new(src).exists() {
        return Err(format!("bind source does not exist: {src}"));
    }
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {dst} failed: {e}"))?;
    let c_src = CString::new(src).map_err(|e| e.to_string())?;
    let c_dst = CString::new(dst).map_err(|e| e.to_string())?;
    let flags = if recursive {
        libc::MS_BIND | libc::MS_REC
    } else {
        libc::MS_BIND
    };
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_dst.as_ptr(),
            ptr::null(),
            flags,
            ptr::null(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "bind mount {src} -> {dst} failed: {}",
            io::Error::last_os_error()
        ))
    }
}

#[cfg(target_os = "linux")]
fn sync_file_into_chroot(host_file: &str, chroot_file: &str) {
    let Ok(bytes) = fs::read(host_file) else {
        return;
    };
    let dst = Path::new(chroot_file);
    if let Some(parent) = dst.parent() {
        let _ = fs::create_dir_all(parent);
    }
    // Replace dangling symlinks (e.g. systemd-resolved `/etc/resolv.conf`).
    if let Ok(meta) = fs::symlink_metadata(dst)
        && meta.file_type().is_symlink()
    {
        let _ = fs::remove_file(dst);
    }
    let _ = fs::write(dst, bytes);
}

#[cfg(target_os = "linux")]
fn mount_tier2_device(
    base_dev: &str,
    spec: &Tier2RootfsSpec,
) -> Result<(String, String), String> {
    let mut candidates = vec![base_dev.to_string()];
    let p1 = if base_dev.bytes().last().is_some_and(|b| b.is_ascii_digit()) {
        format!("{base_dev}p1")
    } else {
        format!("{base_dev}1")
    };
    if Path::new(&p1).exists() {
        candidates.push(p1);
    }
    let fs_candidates: Vec<&str> = match spec.fs_type.as_deref() {
        Some(f) if !f.is_empty() => vec![f],
        _ => vec!["ext4", "xfs", "btrfs"],
    };
    let mut flags: libc::c_ulong = 0;
    if spec.read_only {
        flags |= libc::MS_RDONLY;
    }
    let c_tgt = CString::new(TIER2_CHROOT_DIR).map_err(|e| e.to_string())?;
    let mut last_err = String::new();
    for dev in candidates {
        let c_dev = CString::new(dev.as_str()).map_err(|e| e.to_string())?;
        for &fs_t in &fs_candidates {
            let c_fs = CString::new(fs_t).map_err(|e| e.to_string())?;
            let rc = unsafe {
                libc::mount(
                    c_dev.as_ptr(),
                    c_tgt.as_ptr(),
                    c_fs.as_ptr(),
                    flags,
                    ptr::null(),
                )
            };
            if rc == 0 {
                return Ok((dev, fs_t.to_string()));
            }
            if spec.read_only {
                for ro_opt in [c"norecovery", c"noload"] {
                    let rc_ro = unsafe {
                        libc::mount(
                            c_dev.as_ptr(),
                            c_tgt.as_ptr(),
                            c_fs.as_ptr(),
                            flags,
                            ro_opt.as_ptr().cast::<libc::c_void>(),
                        )
                    };
                    if rc_ro == 0 {
                        return Ok((dev, fs_t.to_string()));
                    }
                }
            }
            last_err = format!("mount({dev}, {fs_t}): {}", io::Error::last_os_error());
        }
    }
    Err(last_err)
}

pub(super) fn impl_setup_tier2_rootfs(
    spec: &Tier2RootfsSpec,
    mounts: &[MountSpec],
    bind_mounts: &[GuestBindMountSpec],
    root_disk_resize: bool,
    root_disk_resized: &mut bool,
    warnings: &mut Vec<String>,
) -> bool {
    #[cfg(target_os = "linux")]
    {
        let lookup_spec = MountSpec {
            device: None,
            label: None,
            serial: Some(spec.disk_serial.clone()),
            target: TIER2_CHROOT_DIR.to_string(),
            fs_type: spec.fs_type.clone(),
            options: Vec::new(),
            read_only: spec.read_only,
        };
        let Some(base_dev) = resolve_mount_device(&lookup_spec) else {
            warnings.push(format!(
                "tier2 rootfs disk with serial '{}' not found",
                spec.disk_serial
            ));
            return false;
        };

        if let Ok(c_root) = CString::new(TIER2_CHROOT_DIR) {
            unsafe {
                let _ = libc::umount2(c_root.as_ptr(), libc::MNT_DETACH);
            }
        }
        if let Err(e) = fs::create_dir_all(TIER2_CHROOT_DIR) {
            warnings.push(format!("mkdir {TIER2_CHROOT_DIR} failed: {e}"));
            return false;
        }

        let (mounted_dev, mounted_fs) = match mount_tier2_device(&base_dev, spec) {
            Ok(pair) => pair,
            Err(e) => {
                warnings.push(format!("mount tier2 rootfs {base_dev} failed: {e}"));
                return false;
            }
        };

        if root_disk_resize && !spec.read_only {
            *root_disk_resized =
                resize_linux_block_and_fs(&mounted_dev, &mounted_fs, TIER2_CHROOT_DIR, warnings);
        }

        // Mount fresh proc inside chroot (fallback to bind-mount if restricted).
        let chroot_proc = format!("{TIER2_CHROOT_DIR}/proc");
        let _ = fs::create_dir_all(&chroot_proc);
        let proc_rc = CString::new(chroot_proc.as_str())
            .map(|c_dst| unsafe {
                libc::mount(
                    c"proc".as_ptr(),
                    c_dst.as_ptr(),
                    c"proc".as_ptr(),
                    0,
                    ptr::null(),
                )
            })
            .unwrap_or(-1);
        if proc_rc != 0
            && let Err(e) = linux_bind_mount("/proc", &chroot_proc, true) {
                warnings.push(e);
            }

        for (src, rel, rec) in [
            ("/sys", "sys", true),
            ("/dev", "dev", true),
            ("/dev/pts", "dev/pts", false),
            ("/dev/shm", "dev/shm", false),
        ] {
            let dst = format!("{TIER2_CHROOT_DIR}/{rel}");
            if Path::new(src).exists()
                && let Err(e) = linux_bind_mount(src, &dst, rec) {
                    warnings.push(e);
                }
        }

        sync_file_into_chroot("/etc/resolv.conf", &format!("{TIER2_CHROOT_DIR}/etc/resolv.conf"));
        sync_file_into_chroot("/etc/hosts", &format!("{TIER2_CHROOT_DIR}/etc/hosts"));

        // Propagate all L2 named block mounts and L3 host bind mounts into `/mnt/tier2-root/<target>`.
        for m in mounts {
            let rel = m.target.trim_start_matches('/');
            if rel.is_empty() {
                continue;
            }
            let dst = format!("{TIER2_CHROOT_DIR}/{rel}");
            if let Err(e) = linux_bind_mount(&m.target, &dst, true) {
                warnings.push(format!("tier2 propagate L2 {}: {e}", m.target));
            }
        }
        for b in bind_mounts {
            let rel = b.target.trim_start_matches('/');
            if rel.is_empty() {
                continue;
            }
            if b.target == "/run/oskit-tier2" || b.target.starts_with("/run/oskit-tier2/") {
                continue;
            }
            let dst = format!("{TIER2_CHROOT_DIR}/{rel}");
            if let Err(e) = linux_bind_mount(&b.target, &dst, true) {
                warnings.push(format!("tier2 propagate L3 {}: {e}", b.target));
            }
        }

        // Register binfmt_misc with F (fix_binary) so chroot children execute cross-arch ELFs
        // without copying any translator binary into `/mnt/tier2-root`.
        if let Err(e) = register_binfmt_misc(&spec.guest_arch, spec.translator_bin.as_deref()) {
            warnings.push(format!("tier2 binfmt_misc setup failed: {e}"));
            return false;
        }

        if let Ok(mut guard) = TIER2_CHROOT.write() {
            *guard = Some(TIER2_CHROOT_DIR.to_string());
        }
        true
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (spec, mounts, bind_mounts, root_disk_resize, root_disk_resized);
        warnings.push("tier2 chroot + binfmt_misc runtime is only supported on Linux guests".into());
        false
    }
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

#[cfg(target_os = "linux")]
fn parse_mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = mac.trim().split(':');
    for slot in &mut out {
        let tok = parts.next()?;
        *slot = u8::from_str_radix(tok, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

#[cfg(target_os = "linux")]
fn parse_ipv4_octets(ip: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = ip.trim().split('.');
    for slot in &mut out {
        let tok = parts.next()?;
        *slot = tok.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

#[cfg(target_os = "linux")]
fn make_ifreq(iface: &str) -> Result<libc::ifreq, String> {
    let bytes = iface.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
        return Err(format!("invalid interface name '{iface}'"));
    }
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (i, &b) in bytes.iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }
    Ok(ifr)
}

#[cfg(target_os = "linux")]
fn make_sockaddr_in(ip: [u8; 4]) -> libc::sockaddr {
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(ip),
    };
    unsafe { std::mem::transmute(sa) }
}

#[cfg(target_os = "linux")]
fn read_linux_default_routes() -> Vec<(String, [u8; 4])> {
    let mut out = Vec::new();
    let Ok(text) = fs::read_to_string("/proc/net/route") else {
        return out;
    };
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        // Destination == 00000000 and RTF_UP (0x1) set.
        if cols[1] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        if (flags & 0x1) == 0 {
            continue;
        }
        if let Ok(gw_raw) = u32::from_str_radix(cols[2], 16) {
            out.push((cols[0].to_string(), gw_raw.to_ne_bytes()));
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn configure_linux_network_ioctl(iface: &str, net: &NetConfig) -> Result<(), String> {
    // Reject IPv6 CIDRs/gateways so they cleanly fall through to `ip`.
    if net.ip_cidr.as_deref().is_some_and(|s| s.contains(':'))
        || net.gateway.as_deref().is_some_and(|s| s.contains(':'))
    {
        return Err("ipv6 fallback".into());
    }

    let raw_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(format!(
            "socket(AF_INET) failed: {}",
            io::Error::last_os_error()
        ));
    }
    let sock = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd = sock.as_raw_fd();

    // 1. MAC address (try live update first to avoid virtnet_close RCU grace stall).
    if let Some(ref mac_str) = net.mac {
        let mac = parse_mac_bytes(mac_str)
            .ok_or_else(|| format!("invalid MAC address '{mac_str}'"))?;
        let mut ifr = make_ifreq(iface)?;
        unsafe {
            ifr.ifr_ifru.ifru_hwaddr.sa_family = libc::ARPHRD_ETHER;
            for (i, &b) in mac.iter().enumerate() {
                ifr.ifr_ifru.ifru_hwaddr.sa_data[i] = b as libc::c_char;
            }
        }
        if unsafe { libc::ioctl(fd, libc::SIOCSIFHWADDR as _, &mut ifr) } != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EBUSY) {
                let mut fl = make_ifreq(iface)?;
                if unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut fl) } == 0 {
                    unsafe {
                        fl.ifr_ifru.ifru_flags &= !(libc::IFF_UP as libc::c_short);
                    }
                    let _ = unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &mut fl) };
                }
                if unsafe { libc::ioctl(fd, libc::SIOCSIFHWADDR as _, &mut ifr) } != 0 {
                    return Err(format!(
                        "SIOCSIFHWADDR({iface}) failed: {}",
                        io::Error::last_os_error()
                    ));
                }
            } else {
                return Err(format!("SIOCSIFHWADDR({iface}) failed: {err}"));
            }
        }
    }

    // 2. MTU
    if let Some(mtu) = net.mtu {
        let mut ifr = make_ifreq(iface)?;
        ifr.ifr_ifru.ifru_mtu = mtu as libc::c_int;
        if unsafe { libc::ioctl(fd, libc::SIOCSIFMTU as _, &mut ifr) } != 0 {
            return Err(format!(
                "SIOCSIFMTU({iface}, {mtu}) failed: {}",
                io::Error::last_os_error()
            ));
        }
    }

    // 3. Bring interface UP
    {
        let mut ifr = make_ifreq(iface)?;
        if unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut ifr) } != 0 {
            return Err(format!(
                "SIOCGIFFLAGS({iface}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let need_up = unsafe { (ifr.ifr_ifru.ifru_flags & (libc::IFF_UP as libc::c_short)) == 0 };
        if need_up {
            unsafe {
                ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            }
            if unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &mut ifr) } != 0 {
                return Err(format!(
                    "SIOCSIFFLAGS({iface}, UP) failed: {}",
                    io::Error::last_os_error()
                ));
            }
        }
    }

    // 4. IPv4 address + netmask
    if let Some(ref ip_cidr) = net.ip_cidr {
        let (ip_str, mask_str) = cidr_to_ip_and_netmask(ip_cidr)?;
        let ip = parse_ipv4_octets(&ip_str).ok_or_else(|| format!("bad ipv4 '{ip_str}'"))?;
        let mask =
            parse_ipv4_octets(&mask_str).ok_or_else(|| format!("bad netmask '{mask_str}'"))?;

        let mut ifr = make_ifreq(iface)?;
        ifr.ifr_ifru.ifru_addr = make_sockaddr_in(ip);
        if unsafe { libc::ioctl(fd, libc::SIOCSIFADDR as _, &mut ifr) } != 0 {
            return Err(format!(
                "SIOCSIFADDR({iface}, {ip_str}) failed: {}",
                io::Error::last_os_error()
            ));
        }

        let mut ifr_mask = make_ifreq(iface)?;
        ifr_mask.ifr_ifru.ifru_netmask = make_sockaddr_in(mask);
        if unsafe { libc::ioctl(fd, libc::SIOCSIFNETMASK as _, &mut ifr_mask) } != 0 {
            return Err(format!(
                "SIOCSIFNETMASK({iface}, {mask_str}) failed: {}",
                io::Error::last_os_error()
            ));
        }
    }

    // 5. Default gateway
    if let Some(ref gw_str) = net.gateway {
        let gw = parse_ipv4_octets(gw_str).ok_or_else(|| format!("bad gateway '{gw_str}'"))?;
        let existing = read_linux_default_routes();
        let already_exact = existing.len() == 1 && existing[0].0 == iface && existing[0].1 == gw;
        if !already_exact {
            for (old_dev, old_gw) in existing {
                let c_old_dev = CString::new(old_dev).ok();
                let mut rt_del: libc::rtentry = unsafe { std::mem::zeroed() };
                rt_del.rt_dst = make_sockaddr_in([0, 0, 0, 0]);
                rt_del.rt_genmask = make_sockaddr_in([0, 0, 0, 0]);
                rt_del.rt_gateway = make_sockaddr_in(old_gw);
                rt_del.rt_flags = (libc::RTF_UP | libc::RTF_GATEWAY) as libc::c_ushort;
                if let Some(ref c) = c_old_dev {
                    rt_del.rt_dev = c.as_ptr() as *mut libc::c_char;
                }
                unsafe {
                    let _ = libc::ioctl(fd, libc::SIOCDELRT as _, &mut rt_del);
                }
            }
            let c_dev = CString::new(iface).map_err(|e| e.to_string())?;
            let mut rt_add: libc::rtentry = unsafe { std::mem::zeroed() };
            rt_add.rt_dst = make_sockaddr_in([0, 0, 0, 0]);
            rt_add.rt_genmask = make_sockaddr_in([0, 0, 0, 0]);
            rt_add.rt_gateway = make_sockaddr_in(gw);
            rt_add.rt_flags = (libc::RTF_UP | libc::RTF_GATEWAY) as libc::c_ushort;
            rt_add.rt_dev = c_dev.as_ptr() as *mut libc::c_char;
            if unsafe { libc::ioctl(fd, libc::SIOCADDRT as _, &mut rt_add) } != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EEXIST) {
                    return Err(format!("SIOCADDRT({iface}, via {gw_str}) failed: {err}"));
                }
            }
        }
    }

    Ok(())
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

        // Fast native AF_INET ioctl path: configures MAC (live), MTU, UP, IPv4, and default
        // gateway in <0.2ms with zero child process spawns (works on Alpine, Debian, BusyBox, Android).
        let mut ok = true;
        if configure_linux_network_ioctl(&iface, net).is_err() {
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

            if !batch_ok {
                if let Some(ref mac) = net.mac
                    && run_cmd("ip", &["link", "set", "dev", &iface, "address", mac]).is_err()
                {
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
                if let Some(ref ip_cidr) = net.ip_cidr
                    && let Err(e) = run_cmd("ip", &["addr", "replace", ip_cidr, "dev", &iface])
                {
                    warnings.push(e);
                    ok = false;
                }
                if let Some(ref gw) = net.gateway
                    && let Err(e) =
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
            if fs::symlink_metadata("/etc/resolv.conf")
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                let _ = fs::remove_file("/etc/resolv.conf");
            }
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
            .map(str::to_string);
        let (iface, current_state) = if let Some(req_if) = requested_iface {
            if let Some(st) = macos_read_iface_state(&req_if) {
                (req_if, st)
            } else if let Some(primary) = detect_primary_iface() {
                let st = macos_read_iface_state(&primary).unwrap_or_default();
                (primary, st)
            } else {
                warnings.push("no network interface found".into());
                return false;
            }
        } else if let Some(primary) = detect_primary_iface() {
            let st = macos_read_iface_state(&primary).unwrap_or_default();
            (primary, st)
        } else {
            warnings.push("no network interface found".into());
            return false;
        };

        let mut ok = true;
        if let Some(ref mac) = net.mac {
            let force_hw_mac = super::env_flag_enabled("OSKIT_FORCE_HW_MAC");
            let skip_mac = super::should_skip_windows_mac_update(
                current_state.mac_hex.as_deref(),
                mac,
                force_hw_mac,
            )
            .unwrap_or(false);
            if !skip_mac && run_cmd("ifconfig", &[&iface, "lladdr", mac]).is_err() {
                if let Err(e) = run_cmd("ifconfig", &[&iface, "ether", mac]) {
                    warnings.push(format!("runtime MAC update unsupported on {iface}: {e}"));
                }
            }
        }
        if let Some(mtu) = net.mtu
            && current_state.mtu != Some(mtu)
        {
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
        let mut applied_ip_mask: Option<(String, String)> = None;
        if let Some(ref ip_cidr) = net.ip_cidr {
            match cidr_to_ip_and_netmask(ip_cidr) {
                Ok((ip, mask)) => {
                    let ip_unchanged = current_state.is_up
                        && current_state.ipv4.as_deref() == Some(ip.as_str())
                        && current_state.netmask.as_deref() == Some(mask.as_str());
                    if ip_unchanged {
                        applied_ip_mask = Some((ip, mask));
                    } else if let Err(e) =
                        run_cmd("ifconfig", &[&iface, "inet", &ip, "netmask", &mask, "up"])
                    {
                        warnings.push(e);
                        ok = false;
                    } else {
                        applied_ip_mask = Some((ip, mask));
                    }
                }
                Err(e) => {
                    warnings.push(e);
                    ok = false;
                }
            }
        } else if !current_state.is_up
            && let Err(e) = run_cmd("ifconfig", &[&iface, "up"])
        {
            warnings.push(e);
            ok = false;
        }
        if let Some(ref gw) = net.gateway {
            let current_gw = macos_read_default_gateway();
            if current_gw.as_deref() != Some(gw.as_str()) {
                let _ = run_cmd("route", &["-n", "delete", "default"]);
                if let Err(e) = run_cmd("route", &["-n", "add", "default", gw]) {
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
            let resolv_unchanged = fs::read_to_string("/etc/resolv.conf")
                .map(|existing| existing == content)
                .unwrap_or(false);
            if !resolv_unchanged {
                if fs::symlink_metadata("/etc/resolv.conf")
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    let _ = fs::remove_file("/etc/resolv.conf");
                }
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
        }
        macos_sync_scutil_network(
            &iface,
            applied_ip_mask.as_ref().map(|(ip, _)| ip.as_str()),
            applied_ip_mask.as_ref().map(|(_, mask)| mask.as_str()),
            net.gateway.as_deref(),
            &net.dns,
        );
        if net.gateway.as_deref() == Some("10.88.0.1") {
            ensure_host_oskit_internal_in_etc_hosts("10.88.0.2");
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
    const BACKOFF_MS: &[u64] = &[10, 20, 50];
    let deadline = std::time::Instant::now() + timeout;
    let mut backoff_idx = 0usize;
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
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return None;
        }
        let delay = std::time::Duration::from_millis(BACKOFF_MS[backoff_idx]).min(left);
        backoff_idx = (backoff_idx + 1).min(BACKOFF_MS.len() - 1);
        thread::sleep(delay);
    }
}

#[cfg(target_os = "macos")]
fn wait_macos_diskarbitration_ready(timeout: std::time::Duration) {
    const BACKOFF_MS: &[u64] = &[10, 20, 50];
    let diskutil = macos_diskutil_bin();
    let deadline = std::time::Instant::now() + timeout;
    let mut backoff_idx = 0usize;
    loop {
        if let Ok(out) = Command::new(diskutil).arg("list").output()
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("/dev/disk0")
        {
            break;
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        let delay = std::time::Duration::from_millis(BACKOFF_MS[backoff_idx]).min(left);
        backoff_idx = (backoff_idx + 1).min(BACKOFF_MS.len() - 1);
        thread::sleep(delay);
    }
}

#[cfg(target_os = "macos")]
fn macos_read_iface_state(iface: &str) -> Option<super::MacosIfaceState> {
    let out = Command::new("/sbin/ifconfig").arg(iface).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(super::parse_macos_ifconfig_state(&String::from_utf8_lossy(
        &out.stdout,
    )))
}

#[cfg(target_os = "macos")]
fn macos_read_default_gateway() -> Option<String> {
    let out = Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    super::parse_macos_default_gateway(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(target_os = "macos")]
fn ensure_host_oskit_internal_in_etc_hosts(host_alias_ip: &str) {
    let existing = fs::read_to_string("/etc/hosts").unwrap_or_default();
    if existing.contains("host.oskit.internal") {
        return;
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(&format!("{host_alias_ip}\thost.oskit.internal\n"));
    let _ = fs::write("/etc/hosts", updated);
}

#[cfg(target_os = "macos")]
fn macos_primary_scutil_service_id() -> &'static str {
    use std::io::Write as _;
    use std::process::Stdio;
    use std::sync::OnceLock;

    static CACHED_SVC_ID: OnceLock<String> = OnceLock::new();
    CACHED_SVC_ID.get_or_init(|| {
        if let Ok(mut child) = Command::new("/usr/sbin/scutil")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(b"list Setup:/Network/Service/[^/]+/IPv4\nquit\n");
            }
            if let Ok(out) = child.wait_with_output() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if let Some(idx) = line.find("Setup:/Network/Service/") {
                        let rest = &line[idx + "Setup:/Network/Service/".len()..];
                        if let Some((svc, _)) = rest.split_once('/')
                            && !svc.trim().is_empty()
                        {
                            return svc.trim().to_string();
                        }
                    }
                }
            }
        }
        "oskit-primary".to_string()
    })
}

#[cfg(target_os = "macos")]
fn macos_sync_scutil_network(
    iface: &str,
    ip: Option<&str>,
    mask: Option<&str>,
    gateway: Option<&str>,
    dns: &[String],
) {
    use std::io::Write as _;
    use std::process::Stdio;

    let svc_id = macos_primary_scutil_service_id();
    let script = super::build_macos_scutil_batch_script(iface, svc_id, ip, mask, gateway, dns);
    if script.is_empty() {
        return;
    }

    if let Ok(mut child) = Command::new("/usr/sbin/scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(script.as_bytes());
        }
        let _ = child.wait();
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
        if (flags & libc::MS_RDONLY) != 0 {
            for extra in ["norecovery", "noload"] {
                let merged = if data_joined.is_empty() {
                    extra.to_string()
                } else {
                    format!("{data_joined},{extra}")
                };
                if let Ok(c_ro_data) = CString::new(merged) {
                    let rc_ro = unsafe {
                        libc::mount(
                            c_dev.as_ptr(),
                            c_tgt.as_ptr(),
                            c_fs.as_ptr(),
                            flags,
                            c_ro_data.as_ptr().cast::<libc::c_void>(),
                        )
                    };
                    if rc_ro == 0 {
                        return Ok(());
                    }
                }
            }
        }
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
    if let Ok(st) = cmd.status()
        && st.success() {
            return Ok(());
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
fn macos_ensure_synthetic_root_dir(target: &str) {
    let Some(stripped) = target.strip_prefix('/') else {
        return;
    };
    let top = stripped.split('/').next().unwrap_or("").trim();
    if top.is_empty() || !Path::new("/System/Volumes/Data").is_dir() {
        return;
    }
    let root_entry = format!("/{top}");
    if Path::new(&root_entry).exists() || fs::symlink_metadata(&root_entry).is_ok() {
        return;
    }
    let data_dir = format!("/System/Volumes/Data/{top}");
    let _ = fs::create_dir_all(&data_dir);
    let existing = fs::read_to_string("/etc/synthetic.conf").unwrap_or_default();
    let already_listed = existing
        .lines()
        .any(|line| line.split('\t').next().map(str::trim) == Some(top));
    if !already_listed {
        let mut updated = existing;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(&format!("{top}\tSystem/Volumes/Data/{top}\n"));
        let _ = fs::write("/etc/synthetic.conf", updated);
    }
    let apfs_util = "/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs.util";
    if Path::new(apfs_util).exists() {
        let _ = Command::new(apfs_util).arg("-t").output();
    }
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
        std::thread::sleep(std::time::Duration::from_millis(50));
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
struct MacosDiskScanCache {
    plist_entries: Vec<super::MacosDiskEntry>,
    ioreg_iomedia: Option<String>,
    ioreg_blkdev: Option<String>,
}

#[cfg(target_os = "macos")]
impl MacosDiskScanCache {
    fn capture() -> Self {
        let plist_entries = Command::new(macos_diskutil_bin())
            .args(["list", "-plist"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| super::parse_macos_diskutil_plist(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default();
        Self {
            plist_entries,
            ioreg_iomedia: None,
            ioreg_blkdev: None,
        }
    }

    fn refresh(&mut self) {
        *self = Self::capture();
    }

    fn find_by_serial(&mut self, serial: &str) -> Option<String> {
        let want = serial.trim();
        if want.is_empty() {
            return None;
        }
        if self.ioreg_iomedia.is_none() {
            self.ioreg_iomedia = Command::new("/usr/sbin/ioreg")
                .args(["-lw0", "-r", "-c", "IOMedia"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        }
        if let Some(ref text) = self.ioreg_iomedia
            && let Some(found) = parse_macos_iomedia_serial(text, want)
        {
            return Some(found);
        }
        if self.ioreg_blkdev.is_none() {
            self.ioreg_blkdev = Command::new("/usr/sbin/ioreg")
                .args(["-lw0", "-c", "IOBlockStorageDevice"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        }
        if let Some(ref text) = self.ioreg_blkdev
            && let Some(found) = parse_macos_ioblkdev_serial(text, want)
        {
            return Some(found);
        }
        None
    }

    fn resolve(&mut self, spec: &MountSpec) -> Option<String> {
        if let Some(ref dev) = spec.device {
            return Some(dev.clone());
        }
        if let Some(ref serial) = spec.serial
            && let Some(dev) = self.find_by_serial(serial)
        {
            return Some(dev);
        }
        if let Some(dev) = super::resolve_macos_disk_from_plist(&self.plist_entries, spec) {
            return Some(dev);
        }
        if let Some(ref label) = spec.label
            && let Some(dev) = macos_find_disk_by_label(label)
        {
            return Some(dev);
        }
        macos_find_unmounted_external_disk()
    }
}

#[cfg(target_os = "macos")]
fn parse_macos_iomedia_serial(text: &str, want: &str) -> Option<String> {
    let trunc = if want.len() > 20 { &want[..20] } else { want };
    let mut cur_matched = false;
    let mut cur_whole = false;
    let mut cur_bsd: Option<String> = None;
    let flush = |matched: bool, whole: bool, bsd: &Option<String>| -> Option<String> {
        if matched && whole
            && let Some(ref dev) = *bsd
            && dev.starts_with("disk")
            && !dev[4..].contains('s')
        {
            return Some(format!("/dev/{dev}"));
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
    flush(cur_matched, cur_whole, &cur_bsd)
}

#[cfg(target_os = "macos")]
fn parse_macos_ioblkdev_serial(blk_text: &str, want: &str) -> Option<String> {
    let trunc = if want.len() > 20 { &want[..20] } else { want };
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

#[cfg(target_os = "macos")]
fn mount_volume_macos(
    spec: &MountSpec,
    cache: Option<&mut MacosDiskScanCache>,
) -> Result<String, String> {
    let diskutil = macos_diskutil_bin();
    let mut local_cache;
    let active_cache = match cache {
        Some(c) => c,
        None => {
            local_cache = MacosDiskScanCache::capture();
            &mut local_cache
        }
    };
    let dev = (0..50)
        .find_map(|i| {
            if i > 0 {
                std::thread::sleep(std::time::Duration::from_millis(50));
                active_cache.refresh();
            }
            active_cache.resolve(spec)
        })
        .ok_or_else(|| "could not resolve macOS block device".to_string())?;
    macos_reprobe_raw_disk(&dev, spec.read_only);
    macos_ensure_synthetic_root_dir(&spec.target);
    fs::create_dir_all(&spec.target)
        .map_err(|e| format!("mkdir {} failed: {e}", spec.target))?;

    if !spec.read_only && macos_disk_is_blank(&dev) {
        let label = spec
            .label
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("OSKIT_DATA");
        let fs_kind = match spec
            .fs_type
            .as_deref()
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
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

#[cfg(target_os = "linux")]
fn wait_resolve_mount_device(spec: &MountSpec) -> Option<String> {
    const BACKOFF_MS: &[u64] = &[1, 2, 5, 10, 10, 20];
    if let Some(dev) = resolve_mount_device(spec) {
        return Some(dev);
    }
    for &delay_ms in BACKOFF_MS {
        thread::sleep(std::time::Duration::from_millis(delay_ms));
        if let Some(dev) = resolve_mount_device(spec) {
            return Some(dev);
        }
    }
    None
}

#[cfg(not(target_os = "macos"))]
fn mount_volume(spec: &MountSpec) -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        const RETRY_BACKOFF_MS: &[u64] = &[1, 2, 5, 10, 10, 20];
        let dev = wait_resolve_mount_device(spec)
            .ok_or_else(|| "could not resolve block device".to_string())?;
        fs::create_dir_all(&spec.target)
            .map_err(|e| format!("mkdir {} failed: {e}", spec.target))?;

        // Flush any stale zero pages cached from the pre-attached `null-co` placeholder.
        linux_flush_block_bufs(&dev);
        if try_linux_mount(&dev, spec).is_ok() {
            return Ok(dev);
        }

        if !spec.read_only && is_first_64k_all_zero(&dev) {
            let target_fs = spec.fs_type.as_deref().unwrap_or("ext4");
            let mut last_fmt_err = String::new();
            let mut formatted = false;
            for attempt in 0..=4usize {
                if attempt > 0 {
                    let delay = [2u64, 5, 10, 20][attempt - 1];
                    thread::sleep(std::time::Duration::from_millis(delay));
                    linux_flush_block_bufs(&dev);
                }
                match format_linux_volume(&dev, target_fs, spec.label.as_deref()) {
                    Ok(()) => {
                        formatted = true;
                        break;
                    }
                    Err(e) => last_fmt_err = e,
                }
            }
            if !formatted {
                return Err(last_fmt_err);
            }
            try_linux_mount(&dev, spec)?;
            return Ok(dev);
        }

        // If the VirtIO config-change resize IRQ was still in flight, retry briefly with short backoff.
        let mut last_err = String::new();
        for &delay_ms in RETRY_BACKOFF_MS {
            thread::sleep(std::time::Duration::from_millis(delay_ms));
            linux_flush_block_bufs(&dev);
            match try_linux_mount(&dev, spec) {
                Ok(()) => return Ok(dev),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
    #[cfg(not(target_os = "linux"))]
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
        if let Some((lock, cvar)) = PID1_REAPER.get()
            && let Ok(mut st) = lock.lock() {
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

fn resolve_executable(
    cmd: &str,
    env: &[(String, String)],
    chroot_root: Option<&str>,
) -> io::Result<CString> {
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
        let in_guest = Path::new(dir).join(cmd);
        let probe_path = match chroot_root {
            Some(root) => map_path_with_root(Some(root), &in_guest.to_string_lossy()),
            None => in_guest.clone(),
        };
        let Ok(c_probe) = CString::new(probe_path.as_os_str().as_bytes()) else {
            continue;
        };
        if unsafe { libc::access(c_probe.as_ptr(), libc::X_OK) } == 0 {
            return CString::new(in_guest.as_os_str().as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in command path"));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("executable not found in PATH: {cmd}"),
    ))
}

fn resolve_user_ids(user: &str, chroot_root: Option<&str>) -> io::Result<(libc::uid_t, libc::gid_t)> {
    if let Some((uid_s, gid_s)) = user.split_once(':')
        && let (Ok(u), Ok(g)) = (uid_s.parse::<u32>(), gid_s.parse::<u32>()) {
            return Ok((u, g));
        }
    if let Ok(u) = user.parse::<u32>() {
        return Ok((u, u));
    }
    if let Some(root) = chroot_root {
        let passwd_path = Path::new(root).join("etc/passwd");
        if let Ok(text) = fs::read_to_string(&passwd_path) {
            for line in text.lines() {
                let mut cols = line.split(':');
                let Some(name) = cols.next() else { continue };
                if name != user {
                    continue;
                }
                let _pw = cols.next();
                if let (Some(u_s), Some(g_s)) = (cols.next(), cols.next())
                    && let (Ok(u), Ok(g)) = (u_s.parse::<u32>(), g_s.parse::<u32>())
                {
                    return Ok((u, g));
                }
            }
        }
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
    let chroot_root = active_chroot();
    let chroot_cstr = match chroot_root.as_deref() {
        Some(r) => Some(
            CString::new(r)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in chroot path"))?,
        ),
        None => None,
    };

    let prog = resolve_executable(&req.cmd[0], env, chroot_root.as_deref())?;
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
        Some(u) if !u.is_empty() => Some(resolve_user_ids(u, chroot_root.as_deref())?),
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
        #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
        let mut ws = libc::winsize {
            ws_row: req.rows.max(1),
            ws_col: req.cols.max(1),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        #[cfg(target_os = "macos")]
        let ws_ptr: *mut libc::winsize = &mut ws;
        #[cfg(not(target_os = "macos"))]
        let ws_ptr: *const libc::winsize = &ws;
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                ptr::null_mut(),
                ptr::null_mut(),
                ws_ptr,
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

            if let Some(ref root) = chroot_cstr {
                if libc::chroot(root.as_ptr()) != 0 {
                    let errno = (*__errno_location_compat()).to_le_bytes();
                    libc::write(err_fd, errno.as_ptr().cast(), 4);
                    libc::_exit(127);
                }
                if libc::chdir(c"/".as_ptr()) != 0 {
                    let errno = (*__errno_location_compat()).to_le_bytes();
                    libc::write(err_fd, errno.as_ptr().cast(), 4);
                    libc::_exit(127);
                }
            }

            if let Some(ref dir) = chdir_cstr
                && libc::chdir(dir.as_ptr()) != 0 {
                    let errno = (*__errno_location_compat()).to_le_bytes();
                    libc::write(err_fd, errno.as_ptr().cast(), 4);
                    libc::_exit(127);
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
    if let Some((lock, cvar)) = PID1_REAPER.get()
        && let Ok(mut st) = lock.lock() {
            st.active_children += 1;
            cvar.notify_all();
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

#[cfg(target_os = "linux")]
fn linux_checkpoint_nonroot_block_journals() {
    // FIFREEZE = _IOWR('X', 119, int) = 0xC0045877
    // FITHAW   = _IOWR('X', 120, int) = 0xC0045878
    const FIFREEZE: libc::c_ulong = 0xC004_5877;
    const FITHAW: libc::c_ulong = 0xC004_5878;

    let Ok(text) = fs::read_to_string("/proc/mounts") else {
        return;
    };
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(dev) = parts.next() else { continue };
        let Some(mp) = parts.next() else { continue };
        let Some(fstype) = parts.next() else { continue };
        let Some(opts) = parts.next() else { continue };
        if mp == "/" || !dev.starts_with("/dev/") {
            continue;
        }
        if !matches!(fstype, "ext4" | "ext3" | "xfs" | "btrfs" | "f2fs") {
            continue;
        }
        if opts.split(',').any(|o| o == "ro") {
            continue;
        }
        if let Ok(dir) = File::open(mp) {
            let fd = dir.as_raw_fd();
            if unsafe { libc::ioctl(fd, FIFREEZE as _, 0 as libc::c_int) } == 0 {
                unsafe {
                    let _ = libc::ioctl(fd, FITHAW as _, 0 as libc::c_int);
                }
            }
        }
    }
}

pub(super) fn impl_sync_fs() -> SyncFsResponse {
    unsafe { libc::sync() };
    #[cfg(target_os = "linux")]
    linux_checkpoint_nonroot_block_journals();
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
    use std::io::Cursor;
    use std::path::PathBuf;

    use super::{
        format_binfmt_register_line, grow_gpt_or_mbr_partition_in_stream, ieee_crc32,
        is_macos_disk_slice_name, is_macos_whole_disk_name, map_path_with_root,
        parse_macos_root_apfs_disks, parse_synthesized_apfs_volume, split_linux_partition_device,
        TIER2_CHROOT_DIR,
    };

    #[test]
    fn linux_partition_device_splitting() {
        assert_eq!(split_linux_partition_device("/dev/vda"), None);
        assert_eq!(split_linux_partition_device("/dev/nvme0n1"), None);
        assert_eq!(
            split_linux_partition_device("/dev/vda1"),
            Some(("/dev/vda".to_string(), 1))
        );
        assert_eq!(
            split_linux_partition_device("/dev/sda12"),
            Some(("/dev/sda".to_string(), 12))
        );
        assert_eq!(
            split_linux_partition_device("/dev/nvme0n1p3"),
            Some(("/dev/nvme0n1".to_string(), 3))
        );
        assert_eq!(
            split_linux_partition_device("/dev/mmcblk0p2"),
            Some(("/dev/mmcblk0".to_string(), 2))
        );
    }

    #[test]
    fn pure_rust_gpt_tail_partition_grow_updates_headers_and_crc() {
        let sector = 512usize;
        let old_sectors = 2048u64;
        let new_sectors = 8192u64;
        let mut disk = vec![0u8; new_sectors as usize * sector];

        // Protective MBR
        disk[510] = 0x55;
        disk[511] = 0xAA;
        disk[446 + 4] = 0xEE;
        disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        disk[446 + 12..446 + 16].copy_from_slice(&((old_sectors - 1) as u32).to_le_bytes());

        // Partition entries at LBA 2 (128 entries x 128 bytes = 32 sectors)
        let entries_off = 2 * sector;
        // Entry 0 (part 1): start 2048? Use start 64..=1000
        let p0 = entries_off;
        disk[p0..p0 + 16].copy_from_slice(&[0x0F; 16]);
        disk[p0 + 32..p0 + 40].copy_from_slice(&64u64.to_le_bytes());
        disk[p0 + 40..p0 + 48].copy_from_slice(&1000u64.to_le_bytes());

        // Entry 1 (part 2, tail partition): start 1001..=2014
        let p1 = entries_off + 128;
        disk[p1..p1 + 16].copy_from_slice(&[0x20; 16]);
        disk[p1 + 32..p1 + 40].copy_from_slice(&1001u64.to_le_bytes());
        disk[p1 + 40..p1 + 48].copy_from_slice(&2014u64.to_le_bytes());

        let entries_crc = ieee_crc32(&disk[entries_off..entries_off + 128 * 128]);

        // Primary GPT header at LBA 1
        let h = sector;
        disk[h..h + 8].copy_from_slice(b"EFI PART");
        disk[h + 12..h + 16].copy_from_slice(&92u32.to_le_bytes());
        disk[h + 24..h + 32].copy_from_slice(&1u64.to_le_bytes());
        disk[h + 32..h + 40].copy_from_slice(&(old_sectors - 1).to_le_bytes());
        disk[h + 40..h + 48].copy_from_slice(&34u64.to_le_bytes());
        disk[h + 48..h + 56].copy_from_slice(&(old_sectors - 34).to_le_bytes());
        disk[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes());
        disk[h + 80..h + 84].copy_from_slice(&128u32.to_le_bytes());
        disk[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
        disk[h + 88..h + 92].copy_from_slice(&entries_crc.to_le_bytes());
        let hcrc = ieee_crc32(&disk[h..h + 92]);
        disk[h + 16..h + 20].copy_from_slice(&hcrc.to_le_bytes());

        let mut cur = Cursor::new(disk);
        let grown = grow_gpt_or_mbr_partition_in_stream(
            &mut cur,
            new_sectors * sector as u64,
            sector as u64,
            2,
        )
        .unwrap()
        .expect("partition 2 should grow");

        let expected_last_usable = new_sectors - 1 - 32 - 1; // 8158
        assert_eq!(grown.0, 1001 * 512);
        assert_eq!(grown.1, (expected_last_usable - 1001 + 1) * 512);

        let buf = cur.into_inner();
        // Verify primary header updated
        let alt_lba = u64::from_le_bytes(buf[h + 32..h + 40].try_into().unwrap());
        let last_usable = u64::from_le_bytes(buf[h + 48..h + 56].try_into().unwrap());
        assert_eq!(alt_lba, new_sectors - 1);
        assert_eq!(last_usable, expected_last_usable);
        let new_entries_crc = ieee_crc32(&buf[entries_off..entries_off + 128 * 128]);
        assert_eq!(
            u32::from_le_bytes(buf[h + 88..h + 92].try_into().unwrap()),
            new_entries_crc
        );
        // Verify backup header written at last sector
        let bh = (new_sectors as usize - 1) * sector;
        assert_eq!(&buf[bh..bh + 8], b"EFI PART");
        assert_eq!(
            u64::from_le_bytes(buf[bh + 24..bh + 32].try_into().unwrap()),
            new_sectors - 1
        );
        assert_eq!(
            u64::from_le_bytes(buf[bh + 32..bh + 40].try_into().unwrap()),
            1
        );
    }

    #[test]
    fn pure_rust_mbr_partition_grow_extends_to_disk_end() {
        let sector = 512usize;
        let new_sectors = 4096u64;
        let mut disk = vec![0u8; new_sectors as usize * sector];
        disk[510] = 0x55;
        disk[511] = 0xAA;
        let off = 446;
        disk[off + 4] = 0x83; // Linux
        disk[off + 8..off + 12].copy_from_slice(&2048u32.to_le_bytes());
        disk[off + 12..off + 16].copy_from_slice(&1024u32.to_le_bytes());

        let mut cur = Cursor::new(disk);
        let grown = grow_gpt_or_mbr_partition_in_stream(
            &mut cur,
            new_sectors * sector as u64,
            sector as u64,
            1,
        )
        .unwrap()
        .expect("MBR partition 1 should grow");
        assert_eq!(grown.0, 2048 * 512);
        assert_eq!(grown.1, (new_sectors - 2048) * 512);
    }

    #[test]
    fn macos_root_apfs_info_parsing() {
        let info = "\
   Device Identifier:         disk3s1s1
   Device Node:               /dev/disk3s1s1
   Whole:                     No
   Part of Whole:             disk3
   APFS Container:            disk3
   APFS Physical Store:       disk0s2
";
        let (container, phys) = parse_macos_root_apfs_disks(info);
        assert_eq!(container.as_deref(), Some("disk3"));
        assert_eq!(phys.as_deref(), Some("disk0"));
    }

    #[test]
    fn tier2_binfmt_and_chroot_path_mapping() {
        let (name_arm, line_arm) =
            format_binfmt_register_line("arm64", "/usr/bin/qemu-aarch64-static", "OCF").unwrap();
        assert_eq!(name_arm, "oskit-aarch64");
        assert!(line_arm.contains(r"\xb7\x00"));
        assert!(line_arm.ends_with(":/usr/bin/qemu-aarch64-static:OCF"));

        let (name_x64, line_x64) =
            format_binfmt_register_line("amd64", "/mnt/rosetta/rosetta", "F").unwrap();
        assert_eq!(name_x64, "oskit-x86_64");
        assert!(line_x64.contains(r"\x3e\x00"));
        assert!(line_x64.ends_with(":/mnt/rosetta/rosetta:F"));

        assert_eq!(
            map_path_with_root(None, "/etc/os-release"),
            PathBuf::from("/etc/os-release")
        );
        assert_eq!(
            map_path_with_root(Some(TIER2_CHROOT_DIR), "/etc/os-release"),
            PathBuf::from("/mnt/tier2-root/etc/os-release")
        );
        // Prevent `..` traversal from escaping chroot root
        assert_eq!(
            map_path_with_root(Some(TIER2_CHROOT_DIR), "/../../etc/shadow"),
            PathBuf::from("/mnt/tier2-root/etc/shadow")
        );
    }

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
