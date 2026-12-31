use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;

use oskit_proto::{
    ExecStartRequest, GuestBindMountSpec, HelloResponse, InitInstanceRequest, InitInstanceResponse,
    MountSpec, PrepareSnapshotResponse, SyncFsResponse, Tier2RootfsSpec, TrimFsRequest,
    TrimFsResponse,
};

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
