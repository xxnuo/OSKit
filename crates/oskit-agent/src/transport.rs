use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::AtomicBool;

use crate::Config;

pub struct Transport {
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
}

impl Transport {
    pub fn from_halves(reader: Box<dyn Read + Send>, writer: Box<dyn Write + Send>) -> Self {
        Self { reader, writer }
    }

    pub fn split(self) -> (Box<dyn Read + Send>, Box<dyn Write + Send>) {
        (self.reader, self.writer)
    }

    fn from_tcp(addr: &str) -> io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        let _ = stream.set_nodelay(true);
        let writer = stream.try_clone()?;
        Ok(Self::from_halves(Box::new(stream), Box::new(writer)))
    }
}

pub fn connect(cfg: &Config) -> io::Result<Transport> {
    static NEVER_STOP: AtomicBool = AtomicBool::new(false);
    connect_with_stop(cfg, &NEVER_STOP)
}

pub fn connect_with_stop(cfg: &Config, stop: &AtomicBool) -> io::Result<Transport> {
    if let Some(addr) = cfg.tcp_addr.as_deref() {
        return Transport::from_tcp(addr);
    }
    #[cfg(unix)]
    {
        unix::connect(cfg, stop)
    }
    #[cfg(windows)]
    {
        let _ = stop;
        windows::connect(cfg)
    }
}

#[cfg(target_os = "linux")]
pub use unix::{discover_linux_virtio_port_in, populate_linux_virtio_port_symlinks};

#[cfg(unix)]
mod unix {
    use super::Transport;
    use crate::Config;
    use oskit_proto::VIRTIO_SERIAL_NAME;
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    #[cfg(target_os = "linux")]
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    #[cfg(target_os = "macos")]
    use std::sync::atomic::Ordering;
    #[cfg(target_os = "macos")]
    use std::sync::{Mutex, OnceLock};

    const VMADDR_CID_HOST: u32 = 2;
    #[cfg(target_os = "macos")]
    const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;

    #[cfg(target_os = "linux")]
    const AF_VSOCK: libc::c_int = libc::AF_VSOCK;
    #[cfg(target_os = "macos")]
    const AF_VSOCK: libc::c_int = 40;

    #[cfg(target_os = "macos")]
    #[repr(C)]
    struct SockaddrVm {
        svm_len: u8,
        svm_family: u8,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_zero: [u8; 4],
    }

    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct SockaddrVm {
        svm_family: u16,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_flags: u8,
        svm_zero: [u8; 3],
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[repr(C)]
    struct SockaddrVm {
        svm_family: u16,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_zero: [u8; 4],
    }

    fn make_sockaddr_vm(cid: u32, port: u32) -> SockaddrVm {
        #[cfg(target_os = "macos")]
        {
            SockaddrVm {
                svm_len: std::mem::size_of::<SockaddrVm>() as u8,
                svm_family: AF_VSOCK as u8,
                svm_reserved1: 0,
                svm_port: port,
                svm_cid: cid,
                svm_zero: [0; 4],
            }
        }
        #[cfg(target_os = "linux")]
        {
            SockaddrVm {
                svm_family: AF_VSOCK as u16,
                svm_reserved1: 0,
                svm_port: port,
                svm_cid: cid,
                svm_flags: 0,
                svm_zero: [0; 3],
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            SockaddrVm {
                svm_family: 40,
                svm_reserved1: 0,
                svm_port: port,
                svm_cid: cid,
                svm_zero: [0; 4],
            }
        }
    }

    fn cmdline_uart_path() -> Option<String> {
        #[cfg(target_os = "linux")]
        {
            let content = fs::read_to_string("/proc/cmdline").ok()?;
            for tok in content.split_whitespace() {
                if let Some(val) = tok.strip_prefix("oskit.uart=")
                    && !val.trim().is_empty()
                {
                    return Some(val.trim().to_string());
                }
            }
            None
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    fn cmdline_vsock_port() -> Option<u32> {
        #[cfg(target_os = "linux")]
        {
            let content = fs::read_to_string("/proc/cmdline").ok()?;
            for tok in content.split_whitespace() {
                if let Some(val) = tok.strip_prefix("oskit.port=")
                    && let Ok(port) = val.parse::<u32>() {
                        return Some(port);
                    }
            }
            None
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    fn connect_vsock(port: u32) -> io::Result<Transport> {
        let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        let sa = make_sockaddr_vm(VMADDR_CID_HOST, port);
        let rc = unsafe {
            libc::connect(
                fd,
                (&sa as *const SockaddrVm).cast::<libc::sockaddr>(),
                std::mem::size_of::<SockaddrVm>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(err);
        }
        // SAFETY: `fd` is an open connected socket exclusively owned here.
        let reader = unsafe { File::from_raw_fd(fd) };
        let writer = reader.try_clone()?;
        Ok(Transport::from_halves(Box::new(reader), Box::new(writer)))
    }

    fn open_virtio_serial(path: &Path) -> io::Result<Transport> {
        open_serial_device(path, false)
    }

    fn open_serial_device(path: &Path, raw_uart: bool) -> io::Result<Transport> {
        let reader = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(path)?;
        if raw_uart {
            configure_raw_uart(reader.as_raw_fd())?;
        }
        let writer = reader.try_clone()?;
        Ok(Transport::from_halves(Box::new(reader), Box::new(writer)))
    }

    fn configure_raw_uart(fd: libc::c_int) -> io::Result<()> {
        unsafe {
            let mut tio: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut tio) != 0 {
                return Err(io::Error::last_os_error());
            }
            libc::cfmakeraw(&mut tio);
            let _ = libc::cfsetispeed(&mut tio, libc::B115200);
            let _ = libc::cfsetospeed(&mut tio, libc::B115200);
            tio.c_cflag |= libc::CLOCAL | libc::CREAD | libc::CS8;
            tio.c_cflag &= !(libc::PARENB | libc::CSTOPB);
            tio.c_cc[libc::VMIN] = 1;
            tio.c_cc[libc::VTIME] = 0;
            if libc::tcsetattr(fd, libc::TCSANOW, &tio) != 0 {
                return Err(io::Error::last_os_error());
            }
            let flags = libc::fcntl(fd, libc::F_GETFL, 0);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn tune_macos_vsock_sysctls_once() {
        static TUNED: OnceLock<()> = OnceLock::new();
        TUNED.get_or_init(|| unsafe {
            for (name, mut val) in [
                (c"net.vsock.recvspace", 262_144i32),
                (c"net.vsock.sendspace", 2_097_152i32),
            ] {
                let _ = libc::sysctlbyname(
                    name.as_ptr(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    (&mut val as *mut i32).cast(),
                    std::mem::size_of::<i32>(),
                );
            }
        });
    }

    /// Persistent `AF_VSOCK` `(VMADDR_CID_ANY, port)` listener for `macos/amd64` on Linux KVM,
    /// where the host connects inbound via `AgentClient::connect_vsock(guest_cid, port)` (both on
    /// cold boot and after `SharedRam` CoW snapshot restore with a freshly assigned `guest-cid`).
    #[cfg(target_os = "macos")]
    fn accept_vsock_from_host(port: u32, stop: &AtomicBool) -> io::Result<Transport> {
        static LISTENER: OnceLock<Mutex<Option<(u32, libc::c_int)>>> = OnceLock::new();
        tune_macos_vsock_sysctls_once();

        let lock = LISTENER.get_or_init(|| Mutex::new(None));
        let listen_fd = {
            let mut guard = lock.lock().map_err(|_| io::Error::other("vsock lock"))?;
            if let Some((bound_port, fd)) = *guard {
                if bound_port == port {
                    fd
                } else {
                    unsafe { libc::close(fd) };
                    *guard = None;
                    -1
                }
            } else {
                -1
            }
        };

        let listen_fd = if listen_fd >= 0 {
            listen_fd
        } else {
            let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            unsafe {
                let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                let flags = libc::fcntl(fd, libc::F_GETFL, 0);
                if flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
                let one: libc::c_int = 1;
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            let sa = make_sockaddr_vm(VMADDR_CID_ANY, port);
            let brc = unsafe {
                libc::bind(
                    fd,
                    (&sa as *const SockaddrVm).cast::<libc::sockaddr>(),
                    std::mem::size_of::<SockaddrVm>() as libc::socklen_t,
                )
            };
            if brc < 0 || unsafe { libc::listen(fd, 32) } < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(err);
            }
            let mut guard = lock.lock().map_err(|_| io::Error::other("vsock lock"))?;
            *guard = Some((port, fd));
            fd
        };

        loop {
            if stop.load(Ordering::Relaxed) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "agent stopping"));
            }
            let mut pfd = libc::pollfd {
                fd: listen_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let prc = unsafe { libc::poll(&mut pfd, 1, 200) };
            if prc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if prc == 0 {
                continue;
            }
            let client_fd =
                unsafe { libc::accept(listen_fd, std::ptr::null_mut(), std::ptr::null_mut()) };
            if client_fd < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted
                {
                    continue;
                }
                return Err(err);
            }
            // BSD/Darwin `accept(2)` inherits `O_NONBLOCK` from the listening socket; restore
            // blocking mode so `serve_connection`'s synchronous frame reader/writer never hits `EAGAIN`.
            unsafe {
                let _ = libc::fcntl(client_fd, libc::F_SETFD, libc::FD_CLOEXEC);
                let flags = libc::fcntl(client_fd, libc::F_GETFL, 0);
                if flags >= 0 {
                    let _ = libc::fcntl(client_fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
                }
            }
            let reader = unsafe { File::from_raw_fd(client_fd) };
            let writer = reader.try_clone()?;
            return Ok(Transport::from_halves(Box::new(reader), Box::new(writer)));
        }
    }

    pub fn connect(cfg: &Config, stop: &AtomicBool) -> io::Result<Transport> {
        #[cfg(not(target_os = "macos"))]
        let _ = stop;
        if let Some(path) = cfg.unix_socket.as_deref() {
            let stream = UnixStream::connect(path)?;
            let writer = stream.try_clone()?;
            return Ok(Transport::from_halves(Box::new(stream), Box::new(writer)));
        }

        if let Some(path) = cfg.virtio_path.as_deref() {
            let is_uart =
                path.contains("cu.serial") || path.contains("ttyS") || path.contains("ttyAMA");
            return open_serial_device(Path::new(path), is_uart);
        }

        if let Some(uart_path) = cmdline_uart_path() {
            let p = Path::new(&uart_path);
            if p.exists() {
                return open_serial_device(p, true);
            }
        }

        #[cfg(target_os = "macos")]
        tune_macos_vsock_sysctls_once();

        let explicit_vsock = cfg.vsock_port.or_else(cmdline_vsock_port);
        if let Some(port) = explicit_vsock
            && let Ok(t) = connect_vsock(port)
        {
            return Ok(t);
        }

        #[cfg(target_os = "linux")]
        {
            let named = PathBuf::from(format!("/dev/virtio-ports/{VIRTIO_SERIAL_NAME}"));
            let mut candidates = vec![named];
            if let Some(discovered) = discover_linux_virtio_port_in(
                Path::new("/sys/class/virtio-ports"),
                Path::new("/dev"),
                VIRTIO_SERIAL_NAME,
                true,
            ) && !candidates.contains(&discovered)
            {
                candidates.push(discovered);
            }
            let fallback = PathBuf::from("/dev/vport0p1");
            if !candidates.contains(&fallback) {
                candidates.push(fallback);
            }
            for candidate in &candidates {
                if candidate.exists()
                    && let Ok(t) = open_virtio_serial(candidate)
                {
                    return Ok(t);
                }
            }
        }

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        const PLATFORM_DEFAULT_VSOCK_PORT: u32 = oskit_proto::MACOS_ARM64_VSOCK_PORT;
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        const PLATFORM_DEFAULT_VSOCK_PORT: u32 = oskit_proto::DEFAULT_VSOCK_PORT;

        let port = explicit_vsock.unwrap_or(PLATFORM_DEFAULT_VSOCK_PORT);
        if explicit_vsock.is_none()
            && let Ok(t) = connect_vsock(port)
        {
            return Ok(t);
        }

        #[cfg(target_os = "macos")]
        {
            let _ = VIRTIO_SERIAL_NAME;
            static HAS_APPLE_VSOCK_KEXT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            let has_vsock_kext = *HAS_APPLE_VSOCK_KEXT.get_or_init(|| {
                std::process::Command::new("/usr/sbin/ioreg")
                    .args(["-r", "-c", "AppleVirtIOSocket"])
                    .output()
                    .map(|o| !o.stdout.is_empty())
                    .unwrap_or(false)
            });
            if has_vsock_kext {
                if let Ok(t) = accept_vsock_from_host(port, stop) {
                    return Ok(t);
                }
            }
            if let Ok(entries) = fs::read_dir("/dev") {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let s = name.to_string_lossy();
                    if s.starts_with("cu.virtio") {
                        if let Ok(t) = open_virtio_serial(&entry.path()) {
                            return Ok(t);
                        }
                    }
                }
            }
            if Path::new("/dev/cu.serial2").exists() {
                if let Ok(t) = open_serial_device(Path::new("/dev/cu.serial2"), true) {
                    return Ok(t);
                }
            }
            if !has_vsock_kext {
                if let Ok(t) = accept_vsock_from_host(port, stop) {
                    return Ok(t);
                }
            }
        }

        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no vsock (port {port}) or virtio-serial channel available"),
        ))
    }

    #[cfg(target_os = "linux")]
    pub fn discover_linux_virtio_port_in(
        sys_virtio_ports: &Path,
        dev_root: &Path,
        target_name: &str,
        create_symlink: bool,
    ) -> Option<PathBuf> {
        let mut entries: Vec<String> = fs::read_dir(sys_virtio_ports)
            .ok()?
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|name| name.starts_with("vport"))
            .collect();
        entries.sort();

        for dev_name in entries {
            let name_file = sys_virtio_ports.join(&dev_name).join("name");
            let Ok(raw_name) = fs::read_to_string(&name_file) else {
                continue;
            };
            if raw_name.trim() != target_name {
                continue;
            }
            let dev_path = dev_root.join(&dev_name);
            if !dev_path.exists() {
                continue;
            }
            if create_symlink {
                let ports_dir = dev_root.join("virtio-ports");
                if fs::create_dir_all(&ports_dir).is_ok() {
                    let link_path = ports_dir.join(target_name);
                    if !link_path.exists() {
                        let _ = std::os::unix::fs::symlink(&dev_path, &link_path);
                    }
                }
            }
            return Some(dev_path);
        }
        None
    }

    #[cfg(target_os = "linux")]
    pub fn populate_linux_virtio_port_symlinks(sys_virtio_ports: &Path, dev_root: &Path) {
        let Ok(rd) = fs::read_dir(sys_virtio_ports) else {
            return;
        };
        let ports_dir = dev_root.join("virtio-ports");
        for entry in rd.flatten() {
            let Ok(dev_name) = entry.file_name().into_string() else {
                continue;
            };
            if !dev_name.starts_with("vport") {
                continue;
            }
            let Ok(raw_name) = fs::read_to_string(entry.path().join("name")) else {
                continue;
            };
            let port_name = raw_name.trim();
            if port_name.is_empty()
                || port_name.contains('/')
                || port_name == "."
                || port_name == ".."
            {
                continue;
            }
            let dev_path = dev_root.join(&dev_name);
            if !dev_path.exists() {
                continue;
            }
            if fs::create_dir_all(&ports_dir).is_ok() {
                let link_path = ports_dir.join(port_name);
                if !link_path.exists() {
                    let _ = std::os::unix::fs::symlink(&dev_path, &link_path);
                }
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_virtio_port_tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn test_tmp_dir(name: &str) -> PathBuf {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/scratch/test-agent-transport")
            .join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn discovers_non_zero_vport_by_sysfs_name_and_creates_symlink() {
        let root = test_tmp_dir("discover-vport");
        let sys_ports = root.join("sys/class/virtio-ports");
        let dev_root = root.join("dev");
        fs::create_dir_all(sys_ports.join("vport0p1")).unwrap();
        fs::create_dir_all(sys_ports.join("vport3p1")).unwrap();
        fs::create_dir_all(&dev_root).unwrap();

        fs::write(sys_ports.join("vport0p1/name"), "org.other.console\n").unwrap();
        fs::write(sys_ports.join("vport3p1/name"), "org.oskit.agent.0\n").unwrap();
        fs::write(dev_root.join("vport0p1"), b"").unwrap();
        fs::write(dev_root.join("vport3p1"), b"").unwrap();

        let found = discover_linux_virtio_port_in(
            &sys_ports,
            &dev_root,
            "org.oskit.agent.0",
            true,
        );
        assert_eq!(found.as_deref(), Some(dev_root.join("vport3p1").as_path()));

        let symlink = dev_root.join("virtio-ports/org.oskit.agent.0");
        assert!(symlink.is_symlink());
        assert_eq!(fs::read_link(&symlink).unwrap(), dev_root.join("vport3p1"));

        let missing = discover_linux_virtio_port_in(
            &sys_ports,
            &dev_root,
            "org.oskit.nonexistent",
            true,
        );
        assert!(missing.is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn populate_virtio_port_symlinks_skips_missing_dev_nodes_and_maps_valid_ports() {
        let root = test_tmp_dir("populate-vports");
        let sys_ports = root.join("sys/class/virtio-ports");
        let dev_root = root.join("dev");
        fs::create_dir_all(sys_ports.join("vport2p1")).unwrap();
        fs::create_dir_all(sys_ports.join("vport5p1")).unwrap();
        fs::create_dir_all(&dev_root).unwrap();

        fs::write(sys_ports.join("vport2p1/name"), "org.oskit.agent.0\n").unwrap();
        fs::write(sys_ports.join("vport5p1/name"), "org.oskit.missing\n").unwrap();
        fs::write(dev_root.join("vport2p1"), b"").unwrap();

        populate_linux_virtio_port_symlinks(&sys_ports, &dev_root);

        let valid_link = dev_root.join("virtio-ports/org.oskit.agent.0");
        assert!(valid_link.is_symlink());
        assert_eq!(fs::read_link(&valid_link).unwrap(), dev_root.join("vport2p1"));
        assert!(!dev_root.join("virtio-ports/org.oskit.missing").exists());

        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(windows)]
mod windows {
    use super::Transport;
    use crate::Config;
    use oskit_proto::VIRTIO_SERIAL_NAME;
    use std::io::{self, Read, Write};
    use std::ptr;
    use std::sync::Arc;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING,
        ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Threading::CreateEventW;

    struct HandleGuard(HANDLE);

    // SAFETY: Windows file/device handles can be sent and shared across threads
    // when used with independent OVERLAPPED structures and events.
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

    struct OverlappedHalf {
        device: Arc<HandleGuard>,
        event: HandleGuard,
    }

    unsafe impl Send for OverlappedHalf {}

    impl OverlappedHalf {
        fn new(device: Arc<HandleGuard>) -> io::Result<Self> {
            let ev = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if ev.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                device,
                event: HandleGuard(ev),
            })
        }

        fn make_overlapped(&self) -> OVERLAPPED {
            OVERLAPPED {
                Internal: 0,
                InternalHigh: 0,
                Anonymous: unsafe { std::mem::zeroed() },
                hEvent: self.event.0,
            }
        }
    }

    impl Read for OverlappedHalf {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let mut ov = self.make_overlapped();
            let mut read: u32 = 0;
            let want = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe {
                ReadFile(
                    self.device.0,
                    buf.as_mut_ptr(),
                    want,
                    &mut read,
                    &mut ov,
                )
            };
            if ok != 0 {
                return Ok(read as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                let wait_ok = unsafe { GetOverlappedResult(self.device.0, &ov, &mut read, 1) };
                if wait_ok != 0 {
                    return Ok(read as usize);
                }
                let err2 = unsafe { GetLastError() };
                if matches!(
                    err2,
                    ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | 232 | 995 | 1167
                ) {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(err2 as i32));
            }
            if matches!(
                err,
                ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | 232 | 995 | 1167
            ) {
                return Ok(0);
            }
            Err(io::Error::from_raw_os_error(err as i32))
        }
    }

    impl Write for OverlappedHalf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let mut ov = self.make_overlapped();
            let mut written: u32 = 0;
            let want = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe {
                WriteFile(
                    self.device.0,
                    buf.as_ptr(),
                    want,
                    &mut written,
                    &mut ov,
                )
            };
            if ok != 0 {
                return Ok(written as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                let wait_ok = unsafe { GetOverlappedResult(self.device.0, &ov, &mut written, 1) };
                if wait_ok != 0 {
                    return Ok(written as usize);
                }
                let err2 = unsafe { GetLastError() };
                return Err(io::Error::from_raw_os_error(err2 as i32));
            }
            Err(io::Error::from_raw_os_error(err as i32))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[repr(C)]
    struct Win32Dcb {
        dcb_length: u32,
        baud_rate: u32,
        flags: u32,
        w_reserved: u16,
        xon_lim: u16,
        xoff_lim: u16,
        byte_size: u8,
        parity: u8,
        stop_bits: u8,
        xon_char: i8,
        xoff_char: i8,
        error_char: i8,
        eof_char: i8,
        evt_char: i8,
        w_reserved1: u16,
    }

    #[repr(C)]
    struct Win32CommTimeouts {
        read_interval_timeout: u32,
        read_total_timeout_multiplier: u32,
        read_total_timeout_constant: u32,
        write_total_timeout_multiplier: u32,
        write_total_timeout_constant: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCommState(h_file: HANDLE, lp_dcb: *mut Win32Dcb) -> i32;
        fn SetCommState(h_file: HANDLE, lp_dcb: *const Win32Dcb) -> i32;
        fn SetCommTimeouts(h_file: HANDLE, lp_comm_timeouts: *const Win32CommTimeouts) -> i32;
    }

    fn configure_com_port(handle: HANDLE) -> io::Result<()> {
        let mut dcb: Win32Dcb = unsafe { std::mem::zeroed() };
        dcb.dcb_length = std::mem::size_of::<Win32Dcb>() as u32;
        if unsafe { GetCommState(handle, &mut dcb) } == 0 {
            return Err(io::Error::last_os_error());
        }
        dcb.baud_rate = 115_200;
        // bit 0 = fBinary (1), clear parity/CTS/DSR/XON/XOFF flow control bits.
        dcb.flags = 0x0001;
        dcb.byte_size = 8;
        dcb.parity = 0;
        dcb.stop_bits = 0;
        if unsafe { SetCommState(handle, &dcb) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let timeouts = Win32CommTimeouts {
            read_interval_timeout: 1,
            read_total_timeout_multiplier: 0,
            read_total_timeout_constant: 0,
            write_total_timeout_multiplier: 0,
            write_total_timeout_constant: 0,
        };
        if unsafe { SetCommTimeouts(handle, &timeouts) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn open_win_handle(path: &str, is_com: bool) -> io::Result<Transport> {
        let wide = to_wide(path);
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                if is_com { 0 } else { FILE_SHARE_READ | FILE_SHARE_WRITE },
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let device = Arc::new(HandleGuard(handle));
        if is_com {
            configure_com_port(device.0)?;
        }
        let reader = OverlappedHalf::new(Arc::clone(&device))?;
        let writer = OverlappedHalf::new(device)?;
        Ok(Transport::from_halves(Box::new(reader), Box::new(writer)))
    }

    pub fn connect(cfg: &Config) -> io::Result<Transport> {
        if let Some(explicit) = cfg.virtio_path.as_deref() {
            let is_com = explicit.to_ascii_uppercase().contains("COM");
            return open_win_handle(explicit, is_com);
        }
        let candidates = [
            format!(r"\\.\Global\{VIRTIO_SERIAL_NAME}"),
            format!(r"\\.\{VIRTIO_SERIAL_NAME}"),
            r"\\.\Global\vport0p1".to_string(),
            r"\\.\vport0p1".to_string(),
        ];
        let mut last_err = None;
        for cand in &candidates {
            match open_win_handle(cand, false) {
                Ok(t) => return Ok(t),
                Err(e) => {
                    if last_err.is_none() {
                        last_err = Some(e);
                    }
                }
            }
        }
        // Fallback to driverless `isa-serial` COM2 when `vioser.sys` is not installed.
        if let Ok(com) = open_win_handle(r"\\.\COM2", true) {
            return Ok(com);
        }
        Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no agent transport")))
    }
}
