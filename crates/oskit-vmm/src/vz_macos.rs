use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oskit_proto::DEFAULT_VSOCK_PORT;
use oskit_store::{DiskAttachment, HostFsServer};
use serde::{Deserialize, Serialize};

use crate::agent_client::AgentClient;
use crate::error::{VmmError, VmmResult};
use crate::platform::{GuestPlatform, HostPlatform, PlatformError};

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
            restore_state_path: None,
        }
    }
}

// ============================================================================
// Native `darwin-arm64` Virtualization.framework driver (`objc2-virtualization`)
// ============================================================================

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod imp {
    use std::fs::OpenOptions;
    use std::os::fd::{FromRawFd, IntoRawFd};
    use std::sync::mpsc;

    use block2::RcBlock;
    use dispatch2::{DispatchQueue, DispatchQueueAttr, DispatchRetained};
    use objc2::rc::Retained;
    use objc2::runtime::{AnyClass, AnyObject};
    use objc2::{AllocAnyThread, msg_send};
    use objc2_foundation::{NSArray, NSError, NSFileHandle, NSString, NSURL};
    use objc2_virtualization::*;
    use tokio::net::UnixStream;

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
    }

    impl std::fmt::Debug for AppleVzMacDriver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AppleVzMacDriver")
                .field("vm_id", &self.vm_id)
                .field("vsock_port", &self.vsock_port)
                .finish()
        }
    }

    impl AppleVzMacDriver {
        pub fn is_supported() -> bool {
            unsafe { VZVirtualMachine::isSupported() }
        }

        pub async fn start(cfg: AppleVzConfig) -> VmmResult<Self> {
            if !Self::is_supported() {
                return Err(VmmError::Backend(
                    "VZVirtualMachine.isSupported returned false (missing com.apple.security.virtualization entitlement?)".to_string(),
                ));
            }
            let queue = DispatchQueue::new("io.oskit.vz", DispatchQueueAttr::SERIAL);
            let (tx, rx) = mpsc::sync_channel::<Result<OnQueue<Retained<VZVirtualMachine>>, String>>(1);
            let q_clone = queue.clone();
            let vm_id = cfg.vm_id.clone();
            let vsock_port = cfg.vsock_port;

            queue.exec_async(move || {
                let built = unsafe { build_vz_vm(&cfg, &q_clone) };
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

            let vm = tokio::task::spawn_blocking(move || {
                rx.recv_timeout(Duration::from_secs(30))
                    .map_err(|_| VmmError::Timeout("AppleVzMacDriver start timed out".to_string()))?
                    .map_err(VmmError::Backend)
            })
            .await
            .map_err(|e| VmmError::Backend(e.to_string()))??;

            Ok(Self {
                vm_id,
                vsock_port,
                queue,
                vm: Some(vm),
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
        }
    }

    unsafe fn build_vz_vm(
        cfg: &AppleVzConfig,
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

        let net_cfg = unsafe { VZVirtioNetworkDeviceConfiguration::new() };
        let nat_att = unsafe { VZNATNetworkDeviceAttachment::new() };
        unsafe { net_cfg.setAttachment(Some(&nat_att)) };
        if let Some(ref mac) = cfg.mac_address
            && let Some(parsed) =
                unsafe { VZMACAddress::initWithString(VZMACAddress::alloc(), &NSString::from_str(mac)) }
        {
            unsafe { net_cfg.setMACAddress(&parsed) };
        }
        let net_super: Retained<VZNetworkDeviceConfiguration> = Retained::into_super(net_cfg);
        unsafe { vz_cfg.setNetworkDevices(&NSArray::from_retained_slice(&[net_super])) };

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
