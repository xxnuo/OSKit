use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oskit_net::NetBackendAttachment;
use oskit_proto::DEFAULT_VSOCK_PORT;
use oskit_store::{DiskAttachment, HostFsServer};
use serde::{Deserialize, Serialize};

use crate::agent_client::AgentClient;
use crate::error::{VmmError, VmmResult};
use crate::platform::{GuestPlatform, HostPlatform, PlatformError};

/// Datagram buffer size for L2 Ethernet frames (`MTU 9000` jumbo frames + headers + headroom).
pub const L2_DGRAM_BUF_LEN: usize = 9216;
/// Target send/receive buffer size (`1 MiB`) for `AF_UNIX, SOCK_DGRAM` Virtualization.framework links.
#[cfg(unix)]
const DGRAM_SOCKET_BUF_BYTES: i32 = 1024 * 1024;

/// Unified hypervisor backend discriminator across QEMU 11.2 and Apple Virtualization.framework.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmmBackendKind {
    Qemu,
    AppleVz,
}

#[derive(Debug, Clone)]
pub struct AppleVzConfig {
    pub vm_id: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub root_disk: Option<DiskAttachment>,
    pub volumes: Vec<DiskAttachment>,
    pub auxiliary_storage: Option<PathBuf>,
    pub hardware_model: Option<PathBuf>,
    pub machine_identifier: Option<PathBuf>,
    pub linux_kernel: Option<PathBuf>,
    pub linux_initrd: Option<PathBuf>,
    pub linux_cmdline: Option<String>,
    pub mac_address: Option<String>,
    pub serial_log: Option<PathBuf>,
    pub vsock_port: u32,
    pub networks: Vec<NetBackendAttachment>,
    pub restore_state_path: Option<PathBuf>,
}

impl Default for AppleVzConfig {
    fn default() -> Self {
        Self {
            vm_id: String::new(),
            cpus: 4,
            memory_mib: 6144,
            root_disk: None,
            volumes: Vec::new(),
            auxiliary_storage: None,
            hardware_model: None,
            machine_identifier: None,
            linux_kernel: None,
            linux_initrd: None,
            linux_cmdline: None,
            mac_address: None,
            serial_log: None,
            vsock_port: DEFAULT_VSOCK_PORT,
            networks: Vec::new(),
            restore_state_path: None,
        }
    }
}

/// Configuration for restoring a clean macOS base disk from a local Apple `.ipsw` image.
#[derive(Debug, Clone)]
pub struct AppleVzInstallConfig {
    pub ipsw_path: PathBuf,
    pub output_dir: PathBuf,
    pub disk_size_bytes: u64,
    pub cpus: u32,
    pub memory_mib: u64,
    pub timeout: Duration,
}

impl AppleVzInstallConfig {
    pub fn new(ipsw_path: impl Into<PathBuf>, output_dir: impl Into<PathBuf>) -> Self {
        Self {
            ipsw_path: ipsw_path.into(),
            output_dir: output_dir.into(),
            disk_size_bytes: 64 * 1024 * 1024 * 1024,
            cpus: 4,
            memory_mib: 6144,
            timeout: Duration::from_secs(1800),
        }
    }
}

/// Artifact paths produced by [`AppleVzMacDriver::install_macos_from_ipsw`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleVzInstallArtifacts {
    pub base_raw_path: PathBuf,
    pub auxiliary_storage_path: PathBuf,
    pub hardware_model_path: PathBuf,
    pub machine_identifier_path: PathBuf,
    pub macos_version: Option<String>,
}

// ============================================================================
// Cross-Unix L2 datagram <-> `oskit-net` length-prefixed stream bridge
// ============================================================================

#[cfg(unix)]
pub(crate) fn tune_dgram_socket_buffers(fd: std::os::fd::RawFd) {
    let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
        // Best-effort tuning; ignore host sysctl caps.
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&DGRAM_SOCKET_BUF_BYTES as *const libc::c_int).cast(),
                len,
            );
        }
    }
}

/// Bridges one end of an `AF_UNIX, SOCK_DGRAM` socket pair (carrying raw Layer-2 Ethernet frames
/// up to `MTU 9000` / `9216` bytes) to an `oskit-net` `StreamServerHandle` endpoint using QEMU's
/// 4-byte big-endian length-prefixed Ethernet framing.
#[cfg(unix)]
pub fn spawn_dgram_to_stream_l2_bridge(
    dgram_fd: std::os::fd::OwnedFd,
    stream_endpoint: &NetBackendAttachment,
) -> VmmResult<tokio::task::JoinHandle<VmmResult<()>>> {
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixDatagram as StdUnixDatagram;

    use oskit_net::{ETHERNET_HEADER_LEN, configure_fast_tcp, encode_frame, read_frame};
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpStream, UnixDatagram, UnixStream};

    tune_dgram_socket_buffers(dgram_fd.as_raw_fd());
    let std_dgram = StdUnixDatagram::from(dgram_fd);
    std_dgram.set_nonblocking(true)?;
    let dgram = Arc::new(UnixDatagram::from_std(std_dgram)?);

    enum ConnectedStream {
        Unix(UnixStream),
        Tcp(TcpStream),
    }

    let stream = match stream_endpoint {
        NetBackendAttachment::StreamUnix { socket_path, .. } => {
            let std_stream = std::os::unix::net::UnixStream::connect(socket_path).map_err(|e| {
                VmmError::Backend(format!(
                    "failed connecting L2 bridge to oskit-net unix socket {}: {e}",
                    socket_path.display()
                ))
            })?;
            std_stream.set_nonblocking(true)?;
            ConnectedStream::Unix(UnixStream::from_std(std_stream)?)
        }
        NetBackendAttachment::StreamTcp { addr, .. } => {
            let std_stream = std::net::TcpStream::connect(addr).map_err(|e| {
                VmmError::Backend(format!(
                    "failed connecting L2 bridge to oskit-net tcp endpoint {addr}: {e}"
                ))
            })?;
            std_stream.set_nonblocking(true)?;
            let tcp = TcpStream::from_std(std_stream)?;
            let _ = configure_fast_tcp(&tcp);
            ConnectedStream::Tcp(tcp)
        }
        NetBackendAttachment::TapVhost { ifname, .. } => {
            return Err(VmmError::InvalidConfig(format!(
                "TapVhost interface `{ifname}` cannot use the userspace SOCK_DGRAM L2 bridge"
            )));
        }
    };

    async fn pump<R, W>(
        dgram: Arc<UnixDatagram>,
        mut stream_rd: R,
        mut stream_wr: W,
    ) -> VmmResult<()>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        let dgram_tx = Arc::clone(&dgram);
        let d2s = async move {
            let mut buf = vec![0u8; L2_DGRAM_BUF_LEN];
            loop {
                match dgram.recv(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if n < ETHERNET_HEADER_LEN {
                            continue;
                        }
                        let encoded = encode_frame(&buf[..n]).map_err(|e| {
                            VmmError::Backend(format!("L2 bridge frame encode error: {e}"))
                        })?;
                        stream_wr.write_all(&encoded).await?;
                        stream_wr.flush().await?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::BrokenPipe
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::NotConnected
                        ) =>
                    {
                        break;
                    }
                    Err(e) => return Err(VmmError::Io(e)),
                }
            }
            Ok::<(), VmmError>(())
        };

        let s2d = async move {
            while let Some(frame) = read_frame(&mut stream_rd).await? {
                if frame.len() < ETHERNET_HEADER_LEN || frame.len() > L2_DGRAM_BUF_LEN {
                    continue;
                }
                match dgram_tx.send(&frame).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => continue,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::BrokenPipe
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::NotConnected
                        ) =>
                    {
                        break;
                    }
                    Err(e) => return Err(VmmError::Io(e)),
                }
            }
            Ok::<(), VmmError>(())
        };

        tokio::select! {
            res = d2s => res,
            res = s2d => res,
        }
    }

    Ok(tokio::spawn(async move {
        match stream {
            ConnectedStream::Unix(u) => {
                let (rd, wr) = u.into_split();
                pump(dgram, rd, wr).await
            }
            ConnectedStream::Tcp(t) => {
                let (rd, wr) = t.into_split();
                pump(dgram, rd, wr).await
            }
        }
    }))
}

// ============================================================================
// Native `darwin-arm64` Virtualization.framework driver (`objc2-virtualization`)
// ============================================================================

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod imp {
    use std::fs::OpenOptions;
    use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
    use std::sync::mpsc;

    use block2::RcBlock;
    use dispatch2::{DispatchQueue, DispatchQueueAttr, DispatchRetained};
    use objc2::rc::Retained;
    use objc2::runtime::{AnyClass, AnyObject};
    use objc2::{AllocAnyThread, msg_send};
    use objc2_foundation::{NSArray, NSError, NSFileHandle, NSString, NSURL};
    use objc2_virtualization::*;
    use oskit_net::format_mac;
    use oskit_store::create_sparse_raw;
    use tokio::net::UnixStream;
    use tokio::task::JoinHandle;

    use super::*;

    struct OnQueue<T>(T);
    // SAFETY: All Objective-C Virtualization.framework objects inside `OnQueue` are created,
    // mutated, and dropped strictly on the private serial `DispatchQueue`.
    unsafe impl<T> Send for OnQueue<T> {}
    unsafe impl<T> Sync for OnQueue<T> {}

    pub struct AppleVzMacDriver {
        vm_id: String,
        vsock_port: u32,
        queue: DispatchRetained<DispatchQueue>,
        vm: Option<OnQueue<Retained<VZVirtualMachine>>>,
        net_bridges: Vec<JoinHandle<VmmResult<()>>>,
    }

    impl std::fmt::Debug for AppleVzMacDriver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AppleVzMacDriver")
                .field("vm_id", &self.vm_id)
                .field("vsock_port", &self.vsock_port)
                .field("net_bridges", &self.net_bridges.len())
                .finish()
        }
    }

    impl AppleVzMacDriver {
        pub fn is_supported() -> bool {
            unsafe { VZVirtualMachine::isSupported() }
        }

        /// Queries Apple's catalog via `VZMacOSRestoreImage::fetchLatestSupportedWithCompletionHandler:`
        /// for the latest official `.ipsw` restore image URL supported by this Mac.
        pub async fn fetch_latest_ipsw_url() -> VmmResult<String> {
            if !Self::is_supported() {
                return Err(VmmError::Backend(
                    "VZVirtualMachine.isSupported returned false".to_string(),
                ));
            }
            let (tx, rx) = mpsc::sync_channel::<Result<String, String>>(1);
            let cls = AnyClass::get(c"VZMacOSRestoreImage")
                .ok_or_else(|| VmmError::Backend("VZMacOSRestoreImage unavailable".to_string()))?;
            let block = RcBlock::new(move |image: *mut AnyObject, err: *mut NSError| {
                if let Some(e) = unsafe { err.as_ref() } {
                    let _ = tx.try_send(Err(e.localizedDescription().to_string()));
                    return;
                }
                if image.is_null() {
                    let _ = tx.try_send(Err("VZMacOSRestoreImage returned nil".to_string()));
                    return;
                }
                let url_ptr: *mut AnyObject = unsafe { msg_send![image, URL] };
                if url_ptr.is_null() {
                    let _ = tx.try_send(Err("restore image URL is nil".to_string()));
                    return;
                }
                let abs_str: Option<Retained<NSString>> =
                    unsafe { msg_send![url_ptr, absoluteString] };
                match abs_str {
                    Some(s) => {
                        let _ = tx.try_send(Ok(s.to_string()));
                    }
                    None => {
                        let _ = tx.try_send(Err("restore image URL absoluteString is nil".to_string()));
                    }
                }
            });
            unsafe {
                let _: () = msg_send![cls, fetchLatestSupportedWithCompletionHandler: &*block];
            }
            tokio::task::spawn_blocking(move || {
                rx.recv_timeout(Duration::from_secs(60))
                    .map_err(|_| VmmError::Timeout("fetchLatestSupported IPSW timed out".to_string()))?
                    .map_err(VmmError::Backend)
            })
            .await
            .map_err(|e| VmmError::Backend(e.to_string()))?
        }

        /// Restores a clean macOS disk image (`base.raw`) and hardware identity artifacts from a
        /// local `.ipsw` archive using `VZMacOSRestoreImage` and `VZMacOSInstaller`.
        pub async fn install_macos_from_ipsw(
            cfg: AppleVzInstallConfig,
        ) -> VmmResult<AppleVzInstallArtifacts> {
            if !Self::is_supported() {
                return Err(VmmError::Backend(
                    "VZVirtualMachine.isSupported returned false".to_string(),
                ));
            }
            if !cfg.ipsw_path.is_file() {
                return Err(VmmError::InvalidConfig(format!(
                    "IPSW file not found: {}",
                    cfg.ipsw_path.display()
                )));
            }
            std::fs::create_dir_all(&cfg.output_dir)
                .map_err(|e| VmmError::io_path(&cfg.output_dir, e))?;

            let base_raw_path = cfg.output_dir.join("base.raw");
            let auxiliary_storage_path = cfg.output_dir.join("auxiliary.img");
            let hardware_model_path = cfg.output_dir.join("hardware_model.bin");
            let machine_identifier_path = cfg.output_dir.join("machine_id.bin");
            create_sparse_raw(&base_raw_path, cfg.disk_size_bytes)?;

            let queue = DispatchQueue::new("io.oskit.vz.install", DispatchQueueAttr::SERIAL);
            let q_for_vm = queue.clone();
            let ipsw_str = cfg.ipsw_path.to_string_lossy().into_owned();
            let base_str = base_raw_path.to_string_lossy().into_owned();
            let aux_str = auxiliary_storage_path.to_string_lossy().into_owned();
            let hw_out = hardware_model_path.clone();
            let id_out = machine_identifier_path.clone();
            let req_cpus = cfg.cpus.max(1) as usize;
            let req_mem = cfg.memory_mib.max(4096) * 1024 * 1024;
            let timeout = cfg.timeout;

            struct InstallHandle {
                _vm: Retained<VZVirtualMachine>,
                _installer: Retained<AnyObject>,
            }
            // SAFETY: Kept alive until dropped explicitly on `queue`.
            unsafe impl Send for InstallHandle {}

            let (prep_tx, prep_rx) =
                mpsc::sync_channel::<Result<(InstallHandle, Option<String>), String>>(1);
            let (done_tx, done_rx) = mpsc::sync_channel::<Result<(), String>>(1);

            queue.exec_async(move || {
                let Some(img_cls) = AnyClass::get(c"VZMacOSRestoreImage") else {
                    let _ = prep_tx.try_send(Err("VZMacOSRestoreImage unavailable".to_string()));
                    return;
                };
                let ipsw_url = NSURL::fileURLWithPath(&NSString::from_str(&ipsw_str));
                let ipsw_url_cb = ipsw_url.clone();
                let load_blk = RcBlock::new(move |image: *mut AnyObject, err: *mut NSError| {
                    if let Some(e) = unsafe { err.as_ref() } {
                        let _ = prep_tx.try_send(Err(e.localizedDescription().to_string()));
                        return;
                    }
                    if image.is_null() {
                        let _ = prep_tx.try_send(Err("loadFileURL returned nil restore image".to_string()));
                        return;
                    }
                    let build_res = unsafe {
                        build_ipsw_installer(
                            image,
                            &ipsw_url_cb,
                            &base_str,
                            &aux_str,
                            &hw_out,
                            &id_out,
                            req_cpus,
                            req_mem,
                            &q_for_vm,
                        )
                    };
                    match build_res {
                        Ok((vm, installer, ver)) => {
                            let d_tx = done_tx.clone();
                            let install_blk = RcBlock::new(move |inst_err: *mut NSError| {
                                let r = unsafe { inst_err.as_ref() }
                                    .map_or(Ok(()), |e| Err(e.localizedDescription().to_string()));
                                let _ = d_tx.try_send(r);
                            });
                            unsafe {
                                let _: () = msg_send![&*installer, installWithCompletionHandler: &*install_blk];
                            }
                            let _ = prep_tx.try_send(Ok((
                                InstallHandle {
                                    _vm: vm,
                                    _installer: installer,
                                },
                                ver,
                            )));
                        }
                        Err(e) => {
                            let _ = prep_tx.try_send(Err(e));
                        }
                    }
                });
                unsafe {
                    let _: () = msg_send![img_cls, loadFileURL: &*ipsw_url, completionHandler: &*load_blk];
                }
            });

            let (handle, macos_version) = tokio::task::spawn_blocking(move || {
                prep_rx
                    .recv_timeout(Duration::from_secs(120))
                    .map_err(|_| VmmError::Timeout("VZMacOSRestoreImage loadFileURL timed out".to_string()))?
                    .map_err(VmmError::Backend)
            })
            .await
            .map_err(|e| VmmError::Backend(e.to_string()))??;

            let install_res = tokio::task::spawn_blocking(move || {
                done_rx
                    .recv_timeout(timeout)
                    .map_err(|_| VmmError::Timeout("VZMacOSInstaller timed out".to_string()))?
                    .map_err(VmmError::Backend)
            })
            .await
            .map_err(|e| VmmError::Backend(e.to_string()))?;

            queue.exec_sync(move || drop(handle));
            install_res?;

            Ok(AppleVzInstallArtifacts {
                base_raw_path,
                auxiliary_storage_path,
                hardware_model_path,
                machine_identifier_path,
                macos_version,
            })
        }

        pub async fn start(cfg: AppleVzConfig) -> VmmResult<Self> {
            if !Self::is_supported() {
                return Err(VmmError::Backend(
                    "VZVirtualMachine.isSupported returned false (missing com.apple.security.virtualization entitlement?)".to_string(),
                ));
            }

            // Prepare `AF_UNIX, SOCK_DGRAM` socket pairs and spawn `oskit-net` L2 bridges on the
            // caller's Tokio runtime before moving guest file descriptors onto the VZ DispatchQueue.
            let mut guest_net_fds: Vec<(OwnedFd, String)> = Vec::with_capacity(cfg.networks.len());
            let mut net_bridges: Vec<JoinHandle<VmmResult<()>>> = Vec::with_capacity(cfg.networks.len());
            for (idx, net_att) in cfg.networks.iter().enumerate() {
                let mut fds = [0 as libc::c_int; 2];
                let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
                if rc != 0 {
                    for h in net_bridges.drain(..) {
                        h.abort();
                    }
                    return Err(VmmError::Io(std::io::Error::last_os_error()));
                }
                for fd in fds {
                    unsafe {
                        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                    }
                    tune_dgram_socket_buffers(fd);
                }
                let guest_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
                let host_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
                let handle = match spawn_dgram_to_stream_l2_bridge(host_fd, net_att) {
                    Ok(h) => h,
                    Err(e) => {
                        for h in net_bridges.drain(..) {
                            h.abort();
                        }
                        return Err(e);
                    }
                };
                let mac = if idx == 0 {
                    cfg.mac_address
                        .clone()
                        .unwrap_or_else(|| format_mac(net_att.mac()))
                } else {
                    format_mac(net_att.mac())
                };
                guest_net_fds.push((guest_fd, mac));
                net_bridges.push(handle);
            }

            let queue = DispatchQueue::new("io.oskit.vz", DispatchQueueAttr::SERIAL);
            let (tx, rx) = mpsc::sync_channel::<Result<OnQueue<Retained<VZVirtualMachine>>, String>>(1);
            let q_clone = queue.clone();
            let vm_id = cfg.vm_id.clone();
            let vsock_port = cfg.vsock_port;

            queue.exec_async(move || {
                let built = unsafe { build_vz_vm(&cfg, guest_net_fds, &q_clone) };
                match built {
                    Ok(vm) => {
                        let vm_for_cb = vm.clone();
                        let tx_cb = tx.clone();
                        if let Some(ref state_path) = cfg.restore_state_path {
                            let ns_path = NSString::from_str(&state_path.to_string_lossy());
                            let url = NSURL::fileURLWithPath(&ns_path);
                            let block = RcBlock::new(move |err: *mut NSError| {
                                if let Some(e) = unsafe { err.as_ref() } {
                                    let _ = tx_cb.try_send(Err(e.localizedDescription().to_string()));
                                } else {
                                    let tx_resume = tx_cb.clone();
                                    let vm_resumed = vm_for_cb.clone();
                                    let resume_blk = RcBlock::new(move |err2: *mut NSError| {
                                        if let Some(e2) = unsafe { err2.as_ref() } {
                                            let _ = tx_resume.try_send(Err(e2.localizedDescription().to_string()));
                                        } else {
                                            let _ = tx_resume.try_send(Ok(OnQueue(vm_resumed.clone())));
                                        }
                                    });
                                    unsafe { vm_for_cb.resumeWithCompletionHandler(&resume_blk) };
                                }
                            });
                            unsafe {
                                let _: () = msg_send![&*vm, restoreMachineStateFromURL: &*url, completionHandler: &*block];
                            }
                        } else {
                            let block = RcBlock::new(move |err: *mut NSError| {
                                if let Some(e) = unsafe { err.as_ref() } {
                                    let _ = tx_cb.try_send(Err(e.localizedDescription().to_string()));
                                } else {
                                    let _ = tx_cb.try_send(Ok(OnQueue(vm_for_cb.clone())));
                                }
                            });
                            unsafe { vm.startWithCompletionHandler(&block) };
                        }
                    }
                    Err(e) => {
                        let _ = tx.try_send(Err(e));
                    }
                }
            });

            let vm = match tokio::task::spawn_blocking(move || {
                rx.recv_timeout(Duration::from_secs(30))
                    .map_err(|_| VmmError::Timeout("AppleVzMacDriver start timed out".to_string()))?
                    .map_err(VmmError::Backend)
            })
            .await
            .map_err(|e| VmmError::Backend(e.to_string()))
            .and_then(|r| r)
            {
                Ok(vm) => vm,
                Err(err) => {
                    for h in net_bridges.drain(..) {
                        h.abort();
                    }
                    return Err(err);
                }
            };

            Ok(Self {
                vm_id,
                vsock_port,
                queue,
                vm: Some(vm),
                net_bridges,
            })
        }

        pub fn is_running(&self) -> bool {
            let Some(ref vm) = self.vm else {
                return false;
            };
            let vm_ref = OnQueue(&vm.0);
            let mut running = false;
            let out = OnQueue(&mut running);
            self.queue.exec_sync(move || {
                let (vm_ref, out) = (vm_ref, out);
                *out.0 = unsafe { vm_ref.0.state() } == VZVirtualMachineState::Running;
            });
            running
        }

        pub async fn pause(&self) -> VmmResult<()> {
            self.run_state_transition("pause", |vm, block| unsafe {
                vm.pauseWithCompletionHandler(block);
            })
            .await
        }

        pub async fn resume(&self) -> VmmResult<()> {
            self.run_state_transition("resume", |vm, block| unsafe {
                vm.resumeWithCompletionHandler(block);
            })
            .await
        }

        pub async fn save_state(&self, dst: &Path) -> VmmResult<()> {
            let Some(ref vm) = self.vm else {
                return Err(VmmError::Backend("VZ VM already disposed".to_string()));
            };
            let vm_clone = OnQueue(vm.0.clone());
            let dst_str = dst.to_string_lossy().into_owned();
            let (tx, rx) = mpsc::sync_channel::<Result<(), String>>(1);
            self.queue.exec_async(move || {
                let vm_clone = vm_clone;
                let ns_path = NSString::from_str(&dst_str);
                let url = NSURL::fileURLWithPath(&ns_path);
                let block = RcBlock::new(move |err: *mut NSError| {
                    let res = unsafe { err.as_ref() }
                        .map_or(Ok(()), |e| Err(e.localizedDescription().to_string()));
                    let _ = tx.try_send(res);
                });
                unsafe {
                    let _: () = msg_send![&*vm_clone.0, saveMachineStateToURL: &*url, completionHandler: &*block];
                }
            });
            tokio::task::spawn_blocking(move || {
                rx.recv_timeout(Duration::from_secs(60))
                    .map_err(|_| VmmError::Timeout("VZ saveMachineState timed out".to_string()))?
                    .map_err(VmmError::Backend)
            })
            .await
            .map_err(|e| VmmError::Backend(e.to_string()))?
        }

        pub async fn stop(&mut self) -> VmmResult<()> {
            if self.is_running() {
                let _ = self
                    .run_state_transition("stop", |vm, block| unsafe {
                        if vm.canStop() {
                            vm.stopWithCompletionHandler(block);
                        } else {
                            block.call((std::ptr::null_mut(),));
                        }
                    })
                    .await;
            }
            if let Some(vm) = self.vm.take() {
                self.queue.exec_sync(move || drop(vm));
            }
            for h in self.net_bridges.drain(..) {
                h.abort();
            }
            Ok(())
        }

        pub async fn connect_agent(
            &self,
            fs_servers: HashMap<u32, Arc<HostFsServer>>,
            timeout: Duration,
        ) -> VmmResult<AgentClient> {
            let Some(ref vm) = self.vm else {
                return Err(VmmError::Backend("VZ VM not running".to_string()));
            };
            let port = self.vsock_port;
            let start = std::time::Instant::now();
            loop {
                let vm_clone = OnQueue(vm.0.clone());
                let (tx, rx) = mpsc::sync_channel::<Result<i32, String>>(1);
                self.queue.exec_async(move || unsafe {
                    let vm_clone = vm_clone;
                    let dev = vm_clone.0.socketDevices().firstObject();
                    let Some(sock_dev) =
                        dev.and_then(|d| Retained::downcast::<VZVirtioSocketDevice>(d).ok())
                    else {
                        let _ = tx.try_send(Err("VZVirtioSocketDevice missing".to_string()));
                        return;
                    };
                    let block =
                        RcBlock::new(move |conn: *mut VZVirtioSocketConnection, err: *mut NSError| {
                            if let Some(c) = conn.as_ref() {
                                let dup_fd = libc::fcntl(c.fileDescriptor(), libc::F_DUPFD_CLOEXEC, 0);
                                if dup_fd >= 0 {
                                    let _ = tx.try_send(Ok(dup_fd));
                                } else {
                                    let _ = tx.try_send(Err("fcntl(F_DUPFD_CLOEXEC) failed".to_string()));
                                }
                            } else if let Some(e) = err.as_ref() {
                                let _ = tx.try_send(Err(e.localizedDescription().to_string()));
                            } else {
                                let _ = tx.try_send(Err("vsock connect failed".to_string()));
                            }
                        });
                    sock_dev.connectToPort_completionHandler(port, &block);
                });

                let attempt = tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(2)))
                    .await
                    .map_err(|e| VmmError::Backend(e.to_string()))?;

                match attempt {
                    Ok(Ok(fd)) => {
                        let std_stream =
                            unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
                        std_stream.set_nonblocking(true)?;
                        let stream = UnixStream::from_std(std_stream)?;
                        let (rd, wr) = stream.into_split();
                        let rem = timeout
                            .saturating_sub(start.elapsed())
                            .max(Duration::from_millis(200));
                        return Ok(AgentClient::from_io(rd, wr, fs_servers, rem).await?);
                    }
                    _ => {
                        if start.elapsed() >= timeout {
                            return Err(VmmError::Timeout(
                                "AppleVz vsock connect_agent timed out".to_string(),
                            ));
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }

        async fn run_state_transition<F>(&self, label: &'static str, op: F) -> VmmResult<()>
        where
            F: FnOnce(&VZVirtualMachine, &RcBlock<dyn Fn(*mut NSError)>) + Send + 'static,
        {
            let Some(ref vm) = self.vm else {
                return Err(VmmError::Backend("VZ VM disposed".to_string()));
            };
            let vm_clone = OnQueue(vm.0.clone());
            let (tx, rx) = mpsc::sync_channel::<Result<(), String>>(1);
            self.queue.exec_async(move || {
                let vm_clone = vm_clone;
                let block = RcBlock::new(move |err: *mut NSError| {
                    let res = unsafe { err.as_ref() }
                        .map_or(Ok(()), |e| Err(e.localizedDescription().to_string()));
                    let _ = tx.try_send(res);
                });
                op(&vm_clone.0, &block);
            });
            tokio::task::spawn_blocking(move || {
                rx.recv_timeout(Duration::from_secs(15))
                    .map_err(|_| VmmError::Timeout(format!("VZ {label} timed out")))?
                    .map_err(VmmError::Backend)
            })
            .await
            .map_err(|e| VmmError::Backend(e.to_string()))?
        }
    }

    impl Drop for AppleVzMacDriver {
        fn drop(&mut self) {
            if let Some(vm) = self.vm.take() {
                self.queue.exec_sync(move || drop(vm));
            }
            for h in self.net_bridges.drain(..) {
                h.abort();
            }
        }
    }

    unsafe fn nsdata_to_vec(data: *mut AnyObject) -> Option<Vec<u8>> {
        if data.is_null() {
            return None;
        }
        let len: usize = unsafe { msg_send![data, length] };
        let ptr: *const u8 = unsafe { msg_send![data, bytes] };
        if ptr.is_null() || len == 0 {
            return Some(Vec::new());
        }
        Some(unsafe { std::slice::from_raw_parts(ptr, len).to_vec() })
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn build_ipsw_installer(
        image: *mut AnyObject,
        ipsw_url: &NSURL,
        base_raw_path: &str,
        aux_storage_path: &str,
        hw_out: &Path,
        id_out: &Path,
        req_cpus: usize,
        req_mem_bytes: u64,
        queue: &DispatchQueue,
    ) -> Result<(Retained<VZVirtualMachine>, Retained<AnyObject>, Option<String>), String> {
        let cfg_req: *mut AnyObject = unsafe { msg_send![image, mostFeaturefulSupportedConfiguration] };
        if cfg_req.is_null() {
            return Err("IPSW has no supported configuration for this Mac".to_string());
        }
        let hw_model: *mut AnyObject = unsafe { msg_send![cfg_req, hardwareModel] };
        if hw_model.is_null() {
            return Err("IPSW configuration missing hardwareModel".to_string());
        }
        let hw_data: *mut AnyObject = unsafe { msg_send![hw_model, dataRepresentation] };
        let hw_bytes = unsafe { nsdata_to_vec(hw_data) }
            .ok_or_else(|| "failed extracting VZMacHardwareModel dataRepresentation".to_string())?;
        std::fs::write(hw_out, &hw_bytes)
            .map_err(|e| format!("failed writing {}: {e}", hw_out.display()))?;

        let min_cpus: usize = unsafe { msg_send![cfg_req, minimumSupportedCPUCount] };
        let min_mem: u64 = unsafe { msg_send![cfg_req, minimumSupportedMemorySize] };
        let build_ver: Option<Retained<NSString>> = unsafe { msg_send![image, buildVersion] };
        let macos_version = build_ver.map(|s| s.to_string());

        let id_cls = AnyClass::get(c"VZMacMachineIdentifier")
            .ok_or_else(|| "VZMacMachineIdentifier unavailable".to_string())?;
        let mach_id: Retained<AnyObject> = unsafe { msg_send![id_cls, new] };
        let id_data: *mut AnyObject = unsafe { msg_send![&*mach_id, dataRepresentation] };
        let id_bytes = unsafe { nsdata_to_vec(id_data) }
            .ok_or_else(|| "failed extracting VZMacMachineIdentifier dataRepresentation".to_string())?;
        std::fs::write(id_out, &id_bytes)
            .map_err(|e| format!("failed writing {}: {e}", id_out.display()))?;

        let aux_cls = AnyClass::get(c"VZMacAuxiliaryStorage")
            .ok_or_else(|| "VZMacAuxiliaryStorage unavailable".to_string())?;
        let aux_url = NSURL::fileURLWithPath(&NSString::from_str(aux_storage_path));
        let mut aux_err: *mut NSError = std::ptr::null_mut();
        let aux_alloc: *mut AnyObject = unsafe { msg_send![aux_cls, alloc] };
        // `VZMacAuxiliaryStorageInitializationOptionAllowOverwrite = 1`
        let aux_obj: Option<Retained<AnyObject>> = unsafe {
            msg_send![
                aux_alloc,
                initCreatingStorageAtURL: &*aux_url,
                hardwareModel: hw_model,
                options: 1usize,
                error: &mut aux_err
            ]
        };
        let aux_storage = match aux_obj {
            Some(a) => a,
            None => {
                let msg = unsafe { aux_err.as_ref() }
                    .map(|e| e.localizedDescription().to_string())
                    .unwrap_or_else(|| "failed creating VZMacAuxiliaryStorage".to_string());
                return Err(msg);
            }
        };

        let mac_loader_cls = AnyClass::get(c"VZMacOSBootLoader")
            .ok_or_else(|| "VZMacOSBootLoader unavailable".to_string())?;
        let loader: Retained<VZBootLoader> = unsafe { msg_send![mac_loader_cls, new] };

        let mac_plat_cls = AnyClass::get(c"VZMacPlatformConfiguration")
            .ok_or_else(|| "VZMacPlatformConfiguration unavailable".to_string())?;
        let platform: Retained<VZPlatformConfiguration> = unsafe { msg_send![mac_plat_cls, new] };
        unsafe {
            let _: () = msg_send![&*platform, setHardwareModel: hw_model];
            let _: () = msg_send![&*platform, setMachineIdentifier: &*mach_id];
            let _: () = msg_send![&*platform, setAuxiliaryStorage: &*aux_storage];
        }

        let vz_cfg = unsafe { VZVirtualMachineConfiguration::new() };
        unsafe {
            vz_cfg.setCPUCount(req_cpus.max(min_cpus).max(1));
            vz_cfg.setMemorySize(req_mem_bytes.max(min_mem));
            vz_cfg.setBootLoader(Some(&loader));
            vz_cfg.setPlatform(&platform);
        }

        let disk_url = NSURL::fileURLWithPath(&NSString::from_str(base_raw_path));
        let disk_att = unsafe {
            VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
                VZDiskImageStorageDeviceAttachment::alloc(),
                &disk_url,
                false,
            )
        }
        .map_err(|e| e.localizedDescription().to_string())?;
        let blk = unsafe {
            VZVirtioBlockDeviceConfiguration::initWithAttachment(
                VZVirtioBlockDeviceConfiguration::alloc(),
                &disk_att,
            )
        };
        let storage_super: Retained<VZStorageDeviceConfiguration> = Retained::into_super(blk);
        unsafe { vz_cfg.setStorageDevices(&NSArray::from_retained_slice(&[storage_super])) };

        let rng_cfg: Retained<VZEntropyDeviceConfiguration> =
            Retained::into_super(unsafe { VZVirtioEntropyDeviceConfiguration::new() });
        unsafe { vz_cfg.setEntropyDevices(&NSArray::from_retained_slice(&[rng_cfg])) };

        let net_cfg = unsafe { VZVirtioNetworkDeviceConfiguration::new() };
        let nat_att = unsafe { VZNATNetworkDeviceAttachment::new() };
        unsafe { net_cfg.setAttachment(Some(&nat_att)) };
        let net_super: Retained<VZNetworkDeviceConfiguration> = Retained::into_super(net_cfg);
        unsafe { vz_cfg.setNetworkDevices(&NSArray::from_retained_slice(&[net_super])) };

        unsafe { vz_cfg.validateWithError() }.map_err(|e| e.localizedDescription().to_string())?;
        let vm = unsafe {
            VZVirtualMachine::initWithConfiguration_queue(VZVirtualMachine::alloc(), &vz_cfg, queue)
        };

        let installer_cls = AnyClass::get(c"VZMacOSInstaller")
            .ok_or_else(|| "VZMacOSInstaller unavailable".to_string())?;
        let inst_alloc: *mut AnyObject = unsafe { msg_send![installer_cls, alloc] };
        let installer: Option<Retained<AnyObject>> = unsafe {
            msg_send![
                inst_alloc,
                initWithVirtualMachine: &*vm,
                restoreImageURL: ipsw_url
            ]
        };
        let installer = installer.ok_or_else(|| "VZMacOSInstaller init returned nil".to_string())?;
        Ok((vm, installer, macos_version))
    }

    unsafe fn build_vz_vm(
        cfg: &AppleVzConfig,
        guest_net_fds: Vec<(OwnedFd, String)>,
        queue: &DispatchQueue,
    ) -> Result<Retained<VZVirtualMachine>, String> {
        let vz_cfg = unsafe { VZVirtualMachineConfiguration::new() };
        unsafe {
            vz_cfg.setCPUCount(cfg.cpus.max(1) as usize);
            vz_cfg.setMemorySize(cfg.memory_mib.max(512) * 1024 * 1024);
        }

        // Boot loader + Platform: `VZMacOSBootLoader` + `VZMacPlatformConfiguration` for macOS
        // guests (looked up dynamically via Objective-C runtime), or `VZLinuxBootLoader`.
        if let Some(ref kernel) = cfg.linux_kernel {
            let k_url = NSURL::fileURLWithPath(&NSString::from_str(&kernel.to_string_lossy()));
            let loader = unsafe { VZLinuxBootLoader::initWithKernelURL(VZLinuxBootLoader::alloc(), &k_url) };
            if let Some(ref initrd) = cfg.linux_initrd {
                let i_url = NSURL::fileURLWithPath(&NSString::from_str(&initrd.to_string_lossy()));
                unsafe { loader.setInitialRamdiskURL(Some(&i_url)) };
            }
            if let Some(ref cmdline) = cfg.linux_cmdline {
                unsafe { loader.setCommandLine(&NSString::from_str(cmdline)) };
            }
            let platform = unsafe { VZGenericPlatformConfiguration::new() };
            unsafe {
                vz_cfg.setBootLoader(Some(&loader));
                vz_cfg.setPlatform(&platform);
            }
        } else {
            let mac_loader_cls = AnyClass::get(c"VZMacOSBootLoader")
                .ok_or_else(|| "VZMacOSBootLoader unavailable in Virtualization.framework".to_string())?;
            let loader: Retained<VZBootLoader> = unsafe { msg_send![mac_loader_cls, new] };

            let mac_plat_cls = AnyClass::get(c"VZMacPlatformConfiguration")
                .ok_or_else(|| "VZMacPlatformConfiguration unavailable".to_string())?;
            let platform: Retained<VZPlatformConfiguration> = unsafe { msg_send![mac_plat_cls, new] };

            if let Some(ref hw_path) = cfg.hardware_model
                && let Ok(bytes) = std::fs::read(hw_path)
                && let Some(hw_cls) = AnyClass::get(c"VZMacHardwareModel")
                && let Some(nsdata_cls) = AnyClass::get(c"NSData")
            {
                let data: Retained<AnyObject> = unsafe {
                    msg_send![nsdata_cls, dataWithBytes: bytes.as_ptr().cast::<libc::c_void>(), length: bytes.len()]
                };
                let model: Option<Retained<AnyObject>> =
                    unsafe { msg_send![hw_cls, alloc] }.and_then(|obj: Retained<AnyObject>| unsafe {
                        msg_send![obj, initWithDataRepresentation: &*data]
                    });
                if let Some(m) = model {
                    let _: () = unsafe { msg_send![&*platform, setHardwareModel: &*m] };
                }
            }
            if let Some(ref id_path) = cfg.machine_identifier
                && let Ok(bytes) = std::fs::read(id_path)
                && let Some(id_cls) = AnyClass::get(c"VZMacMachineIdentifier")
                && let Some(nsdata_cls) = AnyClass::get(c"NSData")
            {
                let data: Retained<AnyObject> = unsafe {
                    msg_send![nsdata_cls, dataWithBytes: bytes.as_ptr().cast::<libc::c_void>(), length: bytes.len()]
                };
                let ident: Option<Retained<AnyObject>> =
                    unsafe { msg_send![id_cls, alloc] }.and_then(|obj: Retained<AnyObject>| unsafe {
                        msg_send![obj, initWithDataRepresentation: &*data]
                    });
                if let Some(id) = ident {
                    let _: () = unsafe { msg_send![&*platform, setMachineIdentifier: &*id] };
                }
            }
            if let Some(ref aux_path) = cfg.auxiliary_storage
                && let Some(aux_cls) = AnyClass::get(c"VZMacAuxiliaryStorage")
            {
                let url = NSURL::fileURLWithPath(&NSString::from_str(&aux_path.to_string_lossy()));
                let aux: Option<Retained<AnyObject>> =
                    unsafe { msg_send![aux_cls, alloc] }.and_then(|obj: Retained<AnyObject>| unsafe {
                        msg_send![obj, initWithURL: &*url]
                    });
                if let Some(a) = aux {
                    let _: () = unsafe { msg_send![&*platform, setAuxiliaryStorage: &*a] };
                }
            }

            unsafe {
                vz_cfg.setBootLoader(Some(&loader));
                vz_cfg.setPlatform(&platform);
            }
        }

        // Storage devices (`root_disk` + `volumes`)
        let mut storage_devs: Vec<Retained<VZStorageDeviceConfiguration>> = Vec::new();
        for disk in cfg.root_disk.iter().chain(cfg.volumes.iter()) {
            let url = NSURL::fileURLWithPath(&NSString::from_str(&disk.path.to_string_lossy()));
            let att = unsafe {
                VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
                    VZDiskImageStorageDeviceAttachment::alloc(),
                    &url,
                    disk.readonly,
                )
            }
            .map_err(|e| e.localizedDescription().to_string())?;
            let blk = unsafe {
                VZVirtioBlockDeviceConfiguration::initWithAttachment(
                    VZVirtioBlockDeviceConfiguration::alloc(),
                    &att,
                )
            };
            storage_devs.push(Retained::into_super(blk));
        }
        unsafe { vz_cfg.setStorageDevices(&NSArray::from_retained_slice(&storage_devs)) };

        // Virtio vsock, entropy, balloon, NAT NIC, and optional serial log
        let vsock_cfg: Retained<VZSocketDeviceConfiguration> =
            Retained::into_super(unsafe { VZVirtioSocketDeviceConfiguration::new() });
        unsafe { vz_cfg.setSocketDevices(&NSArray::from_retained_slice(&[vsock_cfg])) };

        let rng_cfg: Retained<VZEntropyDeviceConfiguration> =
            Retained::into_super(unsafe { VZVirtioEntropyDeviceConfiguration::new() });
        unsafe { vz_cfg.setEntropyDevices(&NSArray::from_retained_slice(&[rng_cfg])) };

        let balloon_cfg: Retained<VZMemoryBalloonDeviceConfiguration> = Retained::into_super(
            unsafe { VZVirtioTraditionalMemoryBalloonDeviceConfiguration::new() },
        );
        unsafe { vz_cfg.setMemoryBalloonDevices(&NSArray::from_retained_slice(&[balloon_cfg])) };

        let mut net_devs: Vec<Retained<VZNetworkDeviceConfiguration>> = Vec::new();
        if guest_net_fds.is_empty() {
            let net_cfg = unsafe { VZVirtioNetworkDeviceConfiguration::new() };
            let nat_att = unsafe { VZNATNetworkDeviceAttachment::new() };
            unsafe { net_cfg.setAttachment(Some(&nat_att)) };
            if let Some(ref mac) = cfg.mac_address
                && let Some(parsed) = unsafe {
                    VZMACAddress::initWithString(VZMACAddress::alloc(), &NSString::from_str(mac))
                }
            {
                unsafe { net_cfg.setMACAddress(&parsed) };
            }
            net_devs.push(Retained::into_super(net_cfg));
        } else {
            for (guest_fd, mac) in guest_net_fds {
                let net_cfg = unsafe { VZVirtioNetworkDeviceConfiguration::new() };
                let fh = unsafe {
                    NSFileHandle::initWithFileDescriptor_closeOnDealloc(
                        NSFileHandle::alloc(),
                        guest_fd.into_raw_fd(),
                        true,
                    )
                };
                let fh_att = unsafe {
                    VZFileHandleNetworkDeviceAttachment::initWithFileHandle(
                        VZFileHandleNetworkDeviceAttachment::alloc(),
                        &fh,
                    )
                };
                unsafe { net_cfg.setAttachment(Some(&fh_att)) };
                if let Some(parsed) = unsafe {
                    VZMACAddress::initWithString(VZMACAddress::alloc(), &NSString::from_str(&mac))
                } {
                    unsafe { net_cfg.setMACAddress(&parsed) };
                }
                net_devs.push(Retained::into_super(net_cfg));
            }
        }
        unsafe { vz_cfg.setNetworkDevices(&NSArray::from_retained_slice(&net_devs)) };

        if let Some(ref log_path) = cfg.serial_log
            && let Ok(log_file) = OpenOptions::new().create(true).append(true).open(log_path)
            && let Ok(null_in) = OpenOptions::new().read(true).open("/dev/null")
        {
            let fh_in = unsafe {
                NSFileHandle::initWithFileDescriptor_closeOnDealloc(
                    NSFileHandle::alloc(),
                    null_in.into_raw_fd(),
                    true,
                )
            };
            let fh_out = unsafe {
                NSFileHandle::initWithFileDescriptor_closeOnDealloc(
                    NSFileHandle::alloc(),
                    log_file.into_raw_fd(),
                    true,
                )
            };
            let att = unsafe {
                VZFileHandleSerialPortAttachment::initWithFileHandleForReading_fileHandleForWriting(
                    VZFileHandleSerialPortAttachment::alloc(),
                    Some(&fh_in),
                    Some(&fh_out),
                )
            };
            let serial_cfg = unsafe { VZVirtioConsoleDeviceSerialPortConfiguration::new() };
            unsafe { serial_cfg.setAttachment(Some(&att)) };
            let serial_super: Retained<VZSerialPortConfiguration> = Retained::into_super(serial_cfg);
            unsafe { vz_cfg.setSerialPorts(&NSArray::from_retained_slice(&[serial_super])) };
        }

        unsafe { vz_cfg.validateWithError() }.map_err(|e| e.localizedDescription().to_string())?;
        Ok(unsafe { VZVirtualMachine::initWithConfiguration_queue(VZVirtualMachine::alloc(), &vz_cfg, queue) })
    }
}

// ============================================================================
// Clean cross-platform stub for Linux, Windows, and Intel macOS
// ============================================================================

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
mod imp {
    use super::*;

    #[derive(Debug)]
    pub struct AppleVzMacDriver {
        _private: (),
    }

    impl AppleVzMacDriver {
        pub const fn is_supported() -> bool {
            false
        }

        pub async fn fetch_latest_ipsw_url() -> VmmResult<String> {
            Err(VmmError::Backend(
                "VZMacOSRestoreImage is only available on darwin-arm64".to_string(),
            ))
        }

        pub async fn install_macos_from_ipsw(
            _cfg: AppleVzInstallConfig,
        ) -> VmmResult<AppleVzInstallArtifacts> {
            let host = HostPlatform::current().unwrap_or(HostPlatform::LinuxAmd64);
            Err(VmmError::Platform(
                PlatformError::MacosArm64RequiresAppleSilicon {
                    host,
                    guest: GuestPlatform::MacosArm64,
                    fallback: GuestPlatform::MacosAmd64,
                },
            ))
        }

        pub async fn start(_cfg: AppleVzConfig) -> VmmResult<Self> {
            let host = HostPlatform::current().unwrap_or(HostPlatform::LinuxAmd64);
            Err(VmmError::Platform(
                PlatformError::MacosArm64RequiresAppleSilicon {
                    host,
                    guest: GuestPlatform::MacosArm64,
                    fallback: GuestPlatform::MacosAmd64,
                },
            ))
        }

        pub const fn is_running(&self) -> bool {
            false
        }

        pub async fn pause(&self) -> VmmResult<()> {
            Err(VmmError::Backend(
                "AppleVzMacDriver is only available on darwin-arm64".to_string(),
            ))
        }

        pub async fn resume(&self) -> VmmResult<()> {
            Err(VmmError::Backend(
                "AppleVzMacDriver is only available on darwin-arm64".to_string(),
            ))
        }

        pub async fn save_state(&self, _dst: &Path) -> VmmResult<()> {
            Err(VmmError::Backend(
                "AppleVzMacDriver is only available on darwin-arm64".to_string(),
            ))
        }

        pub async fn stop(&mut self) -> VmmResult<()> {
            Ok(())
        }

        pub async fn connect_agent(
            &self,
            _fs_servers: HashMap<u32, Arc<HostFsServer>>,
            _timeout: Duration,
        ) -> VmmResult<AgentClient> {
            Err(VmmError::Backend(
                "AppleVzMacDriver is only available on darwin-arm64".to_string(),
            ))
        }
    }
}

pub use imp::AppleVzMacDriver;
