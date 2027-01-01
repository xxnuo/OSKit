//! Linux-only mobile guest runtime bootstrap & kernel capability probing
//! (Android / OpenHarmony standard system inside OSKit `mobile` Linux micro-VMs).

use std::ffi::CString;
use std::fs;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

pub const MOBILE_SERIAL_PATH: &str = "/run/oskit-mobile-serial";
pub const ANDROID_ADB_PORT: u16 = 5555;
pub const OPENHARMONY_HDC_PORT: u16 = 8710;
pub const DEFAULT_MOBILE_READY_TIMEOUT_MS: u64 = 1500;

const BINDER_SYMLINK_NAMES: &[&str] = &["binder", "hwbinder", "vndbinder"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MobileInitResult {
    pub ready: bool,
    pub endpoint: Option<String>,
    pub capabilities: Vec<String>,
}

/// Persists the mobile device serial number so inner Android / OpenHarmony entry scripts
/// can populate `ro.serialno` / `adb` / `hdc` device identity.
pub fn write_mobile_serial(path: &Path, serial: &str) -> io::Result<()> {
    let trimmed = serial.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mobile serial must not be empty",
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, format!("{trimmed}\n"))
}

/// Ensures `/dev/binderfs` is mounted (when running on Linux with binderfs kernel support)
/// and creates `/dev/{binder,hwbinder,vndbinder}` symlinks pointing to `/dev/binderfs/*`.
pub fn ensure_binderfs_mounted(
    binderfs_dir: &Path,
    dev_dir: &Path,
    warnings: &mut Vec<String>,
) -> bool {
    let already_mounted = binderfs_dir.join("binder-control").exists()
        || binderfs_dir.join("binder").exists();

    if !already_mounted {
        if let Err(err) = fs::create_dir_all(binderfs_dir) {
            warnings.push(format!(
                "mkdir {} failed: {err}",
                binderfs_dir.display()
            ));
        } else if let Ok(c_target) = CString::new(binderfs_dir.to_string_lossy().as_bytes()) {
            let rc = unsafe {
                libc::mount(
                    c"binder".as_ptr(),
                    c_target.as_ptr(),
                    c"binder".as_ptr(),
                    0,
                    ptr::null(),
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                // EBUSY means binderfs is already mounted at this mountpoint.
                if err.raw_os_error() != Some(libc::EBUSY) {
                    warnings.push(format!(
                        "mount binderfs at {} failed: {err}",
                        binderfs_dir.display()
                    ));
                }
            }
        }
    }

    ensure_binderfs_symlinks(binderfs_dir, dev_dir, warnings);

    binderfs_dir.join("binder-control").exists()
        || binderfs_dir.join("binder").exists()
        || dev_dir.join("binder").exists()
}

/// Creates `/dev/{binder,hwbinder,vndbinder}` symlinks for any corresponding device nodes
/// present under `binderfs_dir`.
pub fn ensure_binderfs_symlinks(
    binderfs_dir: &Path,
    dev_dir: &Path,
    warnings: &mut Vec<String>,
) {
    for name in BINDER_SYMLINK_NAMES {
        let src = binderfs_dir.join(name);
        let dst = dev_dir.join(name);
        if src.exists() && fs::symlink_metadata(&dst).is_err()
            && let Err(err) = symlink(&src, &dst)
        {
            warnings.push(format!(
                "symlink {} -> {} failed: {err}",
                dst.display(),
                src.display()
            ));
        }
    }
}

/// Checks whether the running Linux kernel supports `memfd_create(2)`.
pub fn probe_memfd_support() -> bool {
    let fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"oskit-mobile-probe".as_ptr(),
            libc::MFD_CLOEXEC as libc::c_uint,
        )
    };
    if fd >= 0 {
        unsafe {
            libc::close(fd as libc::c_int);
        }
        true
    } else {
        false
    }
}

/// Checks whether `/proc/filesystems` (or a test fixture) advertises `fs_name`.
pub fn proc_filesystems_has(proc_filesystems: &Path, fs_name: &str) -> bool {
    let Ok(content) = fs::read_to_string(proc_filesystems) else {
        return false;
    };
    content.lines().any(|line| {
        line.split_whitespace()
            .last()
            .is_some_and(|tok| tok == fs_name)
    })
}

/// Probes mobile kernel capabilities using standard Linux paths (`/dev`, `/proc/filesystems`).
pub fn probe_mobile_capabilities() -> Vec<String> {
    probe_mobile_capabilities_at(Path::new("/dev"), Path::new("/proc/filesystems"))
}

/// Testable capability probe parameterized by `dev_dir` and `proc_filesystems`.
pub fn probe_mobile_capabilities_at(dev_dir: &Path, proc_filesystems: &Path) -> Vec<String> {
    let mut caps = Vec::with_capacity(6);

    let binderfs_dir = dev_dir.join("binderfs");
    if binderfs_dir.join("binder-control").exists()
        || binderfs_dir.join("binder").exists()
        || dev_dir.join("binder").exists()
        || proc_filesystems_has(proc_filesystems, "binder")
    {
        caps.push("binderfs".to_string());
    }

    if dev_dir.join("dri").join("card0").exists() {
        caps.push("vkms".to_string());
    }

    if dev_dir.join("uinput").exists() {
        caps.push("uinput".to_string());
    }

    if dev_dir.join("dma_heap").join("system").exists() {
        caps.push("dma_heap".to_string());
    }

    if proc_filesystems_has(proc_filesystems, "erofs") {
        caps.push("erofs".to_string());
    }

    if probe_memfd_support() {
        caps.push("memfd".to_string());
    }

    caps
}

/// Polls `127.0.0.1:<port>` until a TCP connection succeeds or `timeout` elapses.
pub fn probe_local_tcp_port(port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + timeout;
    loop {
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        let step = remaining.min(Duration::from_millis(100)).max(Duration::from_millis(1));
        if TcpStream::connect_timeout(&addr, step).is_ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(40).min(deadline.saturating_duration_since(Instant::now())));
    }
}

fn mobile_ready_timeout() -> Duration {
    std::env::var("OSKIT_MOBILE_READY_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or_else(|| Duration::from_millis(DEFAULT_MOBILE_READY_TIMEOUT_MS))
}

fn find_unshare_binary() -> Option<&'static str> {
    ["/usr/bin/unshare", "/bin/unshare"]
        .into_iter()
        .find(|cand| Path::new(cand).is_file())
}

fn spawn_mobile_entry(
    entry_path: &Path,
    mode: &str,
    serial: Option<&str>,
    extra_args: &[&str],
    warnings: &mut Vec<String>,
) -> bool {
    let use_unshare = std::process::id() == 1
        && find_unshare_binary().is_some()
        && std::env::var("OSKIT_MOBILE_NO_UNSHARE").is_err();

    let mut cmd = if use_unshare {
        let unshare = find_unshare_binary().unwrap();
        let mut c = Command::new(unshare);
        c.args(["--fork", "--pid", "--mount-proc", "--uts", "--ipc"]);
        c.arg(entry_path);
        c.args(extra_args);
        c
    } else {
        let mut c = Command::new(entry_path);
        c.args(extra_args);
        c
    };

    cmd.env("OSKIT_MOBILE_MODE", mode);
    if let Some(s) = serial {
        cmd.env("OSKIT_MOBILE_SERIAL", s);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    match cmd.spawn() {
        Ok(_child) => true,
        Err(err) => {
            warnings.push(format!(
                "spawn mobile entry {} failed: {err}",
                entry_path.display()
            ));
            false
        }
    }
}

/// Executes mobile guest initialization during `OP_INIT_INSTANCE` on Linux:
/// 1. Persists `mobile_serial` to `/run/oskit-mobile-serial`.
/// 2. Mounts `/dev/binderfs` and creates `/dev/{binder,hwbinder,vndbinder}` symlinks.
/// 3. Probes kernel mobile capabilities (`binderfs`, `vkms`, `uinput`, `dma_heap`, `erofs`, `memfd`).
/// 4. Optionally launches inner Android / OpenHarmony entrypoints in background and polls
///    local TCP readiness (`5555` for Android `adbd`, `8710` for OpenHarmony `hdcd`).
pub fn init_mobile_runtime(
    mode: Option<&str>,
    serial: Option<&str>,
    warnings: &mut Vec<String>,
) -> MobileInitResult {
    let serial_trimmed = serial.map(str::trim).filter(|s| !s.is_empty());
    if let Some(s) = serial_trimmed
        && let Err(err) = write_mobile_serial(Path::new(MOBILE_SERIAL_PATH), s)
    {
        warnings.push(format!("write {MOBILE_SERIAL_PATH} failed: {err}"));
    }

    let Some(raw_mode) = mode.map(str::trim).filter(|m| !m.is_empty()) else {
        return MobileInitResult {
            ready: false,
            endpoint: None,
            capabilities: probe_mobile_capabilities(),
        };
    };

    let norm_mode = raw_mode.to_ascii_lowercase();
    let _ = ensure_binderfs_mounted(Path::new("/dev/binderfs"), Path::new("/dev"), warnings);
    let capabilities = probe_mobile_capabilities();

    let (port, entry_candidates): (u16, &[(&str, &[&str])]) = match norm_mode.as_str() {
        "android" => (
            ANDROID_ADB_PORT,
            &[
                ("/oskit/android-entry.sh", &[]),
                ("/system/bin/app_process", &[]),
            ],
        ),
        "openharmony" | "ohos" => (
            OPENHARMONY_HDC_PORT,
            &[
                ("/oskit/ohos-entry.sh", &[]),
                ("/system/bin/hdcd", &["-m"]),
            ],
        ),
        other => {
            warnings.push(format!("unrecognized mobile_mode '{other}'"));
            return MobileInitResult {
                ready: false,
                endpoint: None,
                capabilities,
            };
        }
    };

    let endpoint = format!("tcp://127.0.0.1:{port}");

    // Fast path: already listening (e.g. restored from a SharedRam warm snapshot).
    if probe_local_tcp_port(port, Duration::from_millis(80)) {
        return MobileInitResult {
            ready: true,
            endpoint: Some(endpoint),
            capabilities,
        };
    }

    // Attempt inner mobile bootstrap if a standard entry script or daemon is present.
    let mut launched = false;
    for &(candidate, extra_args) in entry_candidates {
        let path = Path::new(candidate);
        if path.is_file() {
            // Only directly exec `/system/bin/app_process` when a dedicated Android `/init`
            // exists; otherwise prefer `/oskit/android-entry.sh` or `/init`.
            if candidate == "/system/bin/app_process" {
                let android_init = Path::new("/init");
                if android_init.is_file() {
                    launched = spawn_mobile_entry(
                        android_init,
                        &norm_mode,
                        serial_trimmed,
                        &[],
                        warnings,
                    );
                }
            } else {
                launched = spawn_mobile_entry(
                    path,
                    &norm_mode,
                    serial_trimmed,
                    extra_args,
                    warnings,
                );
            }
            if launched {
                break;
            }
        }
    }

    let ready = if launched {
        probe_local_tcp_port(port, mobile_ready_timeout())
    } else {
        false
    };

    MobileInitResult {
        ready,
        endpoint: Some(endpoint),
        capabilities,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::path::PathBuf;

    fn test_tmp_dir(name: &str) -> PathBuf {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/scratch/test-agent-mobile")
            .join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn probe_mobile_capabilities_detects_all_nodes_and_filesystems() {
        let root = test_tmp_dir("caps-all");
        let dev = root.join("dev");
        fs::create_dir_all(dev.join("binderfs")).unwrap();
        fs::create_dir_all(dev.join("dri")).unwrap();
        fs::create_dir_all(dev.join("dma_heap")).unwrap();

        fs::write(dev.join("binderfs/binder-control"), b"").unwrap();
        fs::write(dev.join("dri/card0"), b"").unwrap();
        fs::write(dev.join("uinput"), b"").unwrap();
        fs::write(dev.join("dma_heap/system"), b"").unwrap();

        let proc_fs = root.join("filesystems");
        fs::write(&proc_fs, "nodev\tbinder\n\text4\n\terofs\n").unwrap();

        let caps = probe_mobile_capabilities_at(&dev, &proc_fs);
        for expected in ["binderfs", "vkms", "uinput", "dma_heap", "erofs", "memfd"] {
            assert!(
                caps.iter().any(|c| c == expected),
                "missing expected capability '{expected}' in {caps:?}"
            );
        }

        // Empty dev dir + minimal filesystems reports only memfd on modern Linux kernels.
        let empty_dev = root.join("empty-dev");
        fs::create_dir_all(&empty_dev).unwrap();
        let min_fs = root.join("min-filesystems");
        fs::write(&min_fs, "\text4\nnodev\tproc\n").unwrap();
        let min_caps = probe_mobile_capabilities_at(&empty_dev, &min_fs);
        assert!(!min_caps.iter().any(|c| c == "binderfs"));
        assert!(!min_caps.iter().any(|c| c == "vkms"));
        assert!(!min_caps.iter().any(|c| c == "uinput"));
        assert!(!min_caps.iter().any(|c| c == "dma_heap"));
        assert!(!min_caps.iter().any(|c| c == "erofs"));
        assert!(min_caps.iter().any(|c| c == "memfd"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ensure_binderfs_symlinks_creates_and_is_idempotent() {
        let root = test_tmp_dir("binder-links");
        let dev = root.join("dev");
        let binderfs = dev.join("binderfs");
        fs::create_dir_all(&binderfs).unwrap();
        for name in BINDER_SYMLINK_NAMES {
            fs::write(binderfs.join(name), b"").unwrap();
        }

        let mut warnings = Vec::new();
        ensure_binderfs_symlinks(&binderfs, &dev, &mut warnings);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

        for name in BINDER_SYMLINK_NAMES {
            let link = dev.join(name);
            assert_eq!(fs::read_link(&link).unwrap(), binderfs.join(name));
        }

        // Second pass must be idempotent without warnings.
        ensure_binderfs_symlinks(&binderfs, &dev, &mut warnings);
        assert!(warnings.is_empty(), "second pass warnings: {warnings:?}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn write_mobile_serial_persists_trimmed_value_and_rejects_empty() {
        let root = test_tmp_dir("serial");
        let path = root.join("nested/oskit-mobile-serial");

        write_mobile_serial(&path, "  OSKIT99887766AABB  ").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "OSKIT99887766AABB\n");

        assert!(write_mobile_serial(&path, "   ").is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_local_tcp_port_detects_open_and_closed_ports() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        assert!(probe_local_tcp_port(port, Duration::from_millis(300)));

        drop(listener);
        assert!(!probe_local_tcp_port(port, Duration::from_millis(120)));
    }
}
