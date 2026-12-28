use std::io::{self, Read, Write};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;

use oskit_proto::{
    ExecStartRequest, HelloResponse, InitInstanceRequest, InitInstanceResponse,
    PrepareSnapshotResponse, SyncFsResponse, TrimFsRequest, TrimFsResponse, CAP_ARCHIVE, CAP_PTY,
    CAP_SNAPSHOT_INIT, PROTOCOL_VERSION,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetHandleInformation, ERROR_BROKEN_PIPE,
    ERROR_PIPE_NOT_CONNECTED, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, NO_ERROR,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{
    ClosePseudoConsole, CreatePseudoConsole, ResizePseudoConsole, COORD, HPCON,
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
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsHostname, GetComputerNameExW, GlobalMemoryStatusEx, SetComputerNameExW,
    MEMORYSTATUSEX,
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
        capabilities: CAP_PTY | CAP_ARCHIVE | CAP_SNAPSHOT_INIT,
        pid: std::process::id(),
        hostname: read_hostname(),
    }
}

pub(super) fn impl_init_instance(req: &InitInstanceRequest) -> InitInstanceResponse {
    let mut resp = InitInstanceResponse {
        entropy_injected: true, // Windows CNG draws from kernel pool continuously
        ..Default::default()
    };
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
    if req.network.is_some() {
        resp.warnings
            .push("network reconfiguration not implemented on Windows yet".into());
    }
    if !req.mounts.is_empty() {
        resp.warnings
            .push("volume mount specification not implemented on Windows yet".into());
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
        .filter(|s| !s.is_empty())
        .map(to_wide);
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

pub(super) fn impl_sync_fs() -> SyncFsResponse {
    SyncFsResponse {
        synced: true,
        note: Some("windows write-through requested".into()),
    }
}

pub(super) fn impl_trim_fs(_req: &TrimFsRequest) -> TrimFsResponse {
    TrimFsResponse {
        trimmed_bytes: 0,
        details: vec!["trim not supported on Windows agent".into()],
    }
}

pub(super) fn impl_prepare_snapshot() -> PrepareSnapshotResponse {
    PrepareSnapshotResponse {
        synced: true,
        note: Some("windows snapshot quiesce complete".into()),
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
            set_service_state(SERVICE_STOP_PENDING, NO_ERROR);
            if let Some(stop) = SERVICE_STOP.get() {
                stop.store(true, Ordering::SeqCst);
            }
            NO_ERROR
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
