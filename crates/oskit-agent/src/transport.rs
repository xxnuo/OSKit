use std::io::{self, Read, Write};
use std::net::TcpStream;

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
    if let Some(addr) = cfg.tcp_addr.as_deref() {
        return Transport::from_tcp(addr);
    }
    #[cfg(unix)]
    {
        unix::connect(cfg)
    }
    #[cfg(windows)]
    {
        windows::connect(cfg)
    }
}

#[cfg(unix)]
mod unix {
    use super::Transport;
    use crate::Config;
    use oskit_proto::{DEFAULT_VSOCK_PORT, VIRTIO_SERIAL_NAME};
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::Path;

    const VMADDR_CID_HOST: u32 = 2;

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

    fn cmdline_vsock_port() -> Option<u32> {
        #[cfg(target_os = "linux")]
        {
            let content = fs::read_to_string("/proc/cmdline").ok()?;
            for tok in content.split_whitespace() {
                if let Some(val) = tok.strip_prefix("oskit.port=") {
                    if let Ok(port) = val.parse::<u32>() {
                        return Some(port);
                    }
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
        let reader = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(path)?;
        let writer = reader.try_clone()?;
        Ok(Transport::from_halves(Box::new(reader), Box::new(writer)))
    }

    pub fn connect(cfg: &Config) -> io::Result<Transport> {
        if let Some(path) = cfg.unix_socket.as_deref() {
            let stream = UnixStream::connect(path)?;
            let writer = stream.try_clone()?;
            return Ok(Transport::from_halves(Box::new(stream), Box::new(writer)));
        }

        if let Some(path) = cfg.virtio_path.as_deref() {
            return open_virtio_serial(Path::new(path));
        }

        let explicit_vsock = cfg.vsock_port.or_else(cmdline_vsock_port);
        if let Some(port) = explicit_vsock
            && let Ok(t) = connect_vsock(port)
        {
            return Ok(t);
        }

        #[cfg(target_os = "linux")]
        {
            let named = format!("/dev/virtio-ports/{VIRTIO_SERIAL_NAME}");
            for candidate in [named.as_str(), "/dev/vport0p1"] {
                let p = Path::new(candidate);
                if p.exists() {
                    if let Ok(t) = open_virtio_serial(p) {
                        return Ok(t);
                    }
                }
            }
        }

        let port = explicit_vsock.unwrap_or(DEFAULT_VSOCK_PORT);
        if explicit_vsock.is_none()
            && let Ok(t) = connect_vsock(port)
        {
            return Ok(t);
        }

        #[cfg(target_os = "macos")]
        {
            let _ = VIRTIO_SERIAL_NAME;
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
        }

        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no vsock (port {port}) or virtio-serial channel available"),
        ))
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
                if err2 == ERROR_BROKEN_PIPE || err2 == ERROR_PIPE_NOT_CONNECTED {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(err2 as i32));
            }
            if err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED {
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

    pub fn connect(cfg: &Config) -> io::Result<Transport> {
        let default_path = format!(r"\\.\Global\{VIRTIO_SERIAL_NAME}");
        let path = cfg.virtio_path.as_deref().unwrap_or(&default_path);
        let wide = to_wide(path);
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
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
        let reader = OverlappedHalf::new(Arc::clone(&device))?;
        let writer = OverlappedHalf::new(device)?;
        Ok(Transport::from_halves(Box::new(reader), Box::new(writer)))
    }
}
