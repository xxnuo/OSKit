//! Native host background service installation and removal for `oskitd`:
//! - Linux: `~/.config/systemd/user/oskitd.service` (`systemctl --user`)
//! - macOS: `~/Library/LaunchAgents/io.oskit.daemon.plist` (`launchctl`)
//! - Windows: `sc.exe` / `schtasks` registration + Win32 SCM `StartServiceCtrlDispatcherW` entry.

use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::paths::{OskitPaths, user_home_dir};

pub const SYSTEMD_UNIT_NAME: &str = "oskitd.service";
pub const LAUNCHD_LABEL: &str = "io.oskit.daemon";
pub const LAUNCHD_PLIST_NAME: &str = "io.oskit.daemon.plist";
pub const WINDOWS_SERVICE_NAME: &str = "oskitd";
pub const WINDOWS_SCRIPT_NAME: &str = "install-oskitd-service.cmd";

#[derive(Debug, Clone)]
pub struct ServiceActionReport {
    pub platform: &'static str,
    pub unit_path: PathBuf,
    pub dry_run: bool,
    pub registered: bool,
    pub commands: Vec<String>,
    pub note: Option<String>,
}

/// Renders a user-level systemd unit file for `oskitd`.
pub fn render_systemd_unit(exe: &Path, home: &Path, tcp: Option<SocketAddr>) -> String {
    let exe_q = quote_systemd_arg(&exe.display().to_string());
    let home_str = home.display().to_string();
    let home_q = quote_systemd_arg(&home_str);
    let mut exec = format!("{exe_q} --home {home_q} daemon");
    if let Some(addr) = tcp {
        exec.push_str(&format!(" --tcp {addr}"));
    }
    format!(
        "[Unit]\n\
Description=OSKit Virtualization Engine Daemon\n\
After=network.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={exec}\n\
Environment=OSKIT_HOME={home_q}\n\
Restart=on-failure\n\
RestartSec=3\n\
\n\
[Install]\n\
WantedBy=default.target\n"
    )
}

/// Renders a macOS `launchd` LaunchAgent XML plist for `oskitd`.
pub fn render_launchd_plist(
    exe: &Path,
    home: &Path,
    log_path: &Path,
    tcp: Option<SocketAddr>,
) -> String {
    let mut args_xml = String::new();
    for arg in [
        exe.display().to_string(),
        "--home".to_string(),
        home.display().to_string(),
        "daemon".to_string(),
    ] {
        args_xml.push_str(&format!("        <string>{}</string>\n", xml_escape(&arg)));
    }
    if let Some(addr) = tcp {
        args_xml.push_str("        <string>--tcp</string>\n");
        args_xml.push_str(&format!(
            "        <string>{}</string>\n",
            xml_escape(&addr.to_string())
        ));
    }
    let home_xml = xml_escape(&home.display().to_string());
    let log_xml = xml_escape(&log_path.display().to_string());

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
    <key>Label</key>
    <string>{LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args_xml}    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>OSKIT_HOME</key>
        <string>{home_xml}</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log_xml}</string>
    <key>StandardErrorPath</key>
    <string>{log_xml}</string>
</dict>
</plist>
"
    )
}

/// Renders a Windows SCM (`sc.exe`) registration script with `schtasks` non-admin fallback notes.
pub fn render_windows_service_script(exe: &Path, home: &Path, tcp: Option<SocketAddr>) -> String {
    let bin_path = build_windows_service_binpath(exe, home, tcp);
    let schtasks_tr = build_windows_schtasks_cmd(exe, home, tcp);
    format!(
        "@echo off\r\n\
rem OSKit Virtualization Engine Daemon Windows service registration\r\n\
sc.exe create {WINDOWS_SERVICE_NAME} binPath= \"{bin_path}\" start= auto DisplayName= \"OSKit Virtualization Engine\"\r\n\
sc.exe description {WINDOWS_SERVICE_NAME} \"Docker-compatible multi-OS virtualization daemon\"\r\n\
sc.exe failure {WINDOWS_SERVICE_NAME} reset= 86400 actions= restart/3000/restart/3000/restart/3000\r\n\
sc.exe start {WINDOWS_SERVICE_NAME}\r\n\
rem Non-admin fallback (user logon task):\r\n\
rem schtasks /Create /TN {WINDOWS_SERVICE_NAME} /SC ONLOGON /TR \"{schtasks_tr}\" /F\r\n"
    )
}

fn build_windows_service_binpath(exe: &Path, home: &Path, tcp: Option<SocketAddr>) -> String {
    let mut s = format!(
        "\\\"{}\\\" --home \\\"{}\\\" daemon --windows-service",
        exe.display(),
        home.display()
    );
    if let Some(addr) = tcp {
        s.push_str(&format!(" --tcp {addr}"));
    }
    s
}

fn build_windows_schtasks_cmd(exe: &Path, home: &Path, tcp: Option<SocketAddr>) -> String {
    let mut s = format!(
        "\\\"{}\\\" --home \\\"{}\\\" daemon",
        exe.display(),
        home.display()
    );
    if let Some(addr) = tcp {
        s.push_str(&format!(" --tcp {addr}"));
    }
    s
}

/// Resolves the target directory and filename for the current platform's service definition.
pub fn default_service_unit_path(output_dir: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = output_dir {
        #[cfg(target_os = "macos")]
        return Ok(dir.join(LAUNCHD_PLIST_NAME));
        #[cfg(windows)]
        return Ok(dir.join(WINDOWS_SCRIPT_NAME));
        #[cfg(all(not(target_os = "macos"), not(windows)))]
        return Ok(dir.join(SYSTEMD_UNIT_NAME));
    }

    let home = user_home_dir().context("cannot determine user home directory")?;
    #[cfg(target_os = "macos")]
    {
        Ok(home.join("Library").join("LaunchAgents").join(LAUNCHD_PLIST_NAME))
    }
    #[cfg(windows)]
    {
        Ok(home.join(".oskit").join("service").join(WINDOWS_SCRIPT_NAME))
    }
    #[cfg(all(not(target_os = "macos"), not(windows)))]
    {
        let xdg = env::var_os("XDG_CONFIG_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        Ok(xdg.join("systemd").join("user").join(SYSTEMD_UNIT_NAME))
    }
}

/// Generates and optionally registers `oskitd` as a background host service.
pub fn install_service(
    paths: &OskitPaths,
    tcp: Option<SocketAddr>,
    dry_run: bool,
    output_dir: Option<&Path>,
) -> Result<ServiceActionReport> {
    let exe = env::current_exe().context("failed locating current `oskit` executable")?;
    let unit_path = default_service_unit_path(output_dir)?;
    if let Some(parent) = unit_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed creating {}", parent.display()))?;
    }

    #[cfg(target_os = "macos")]
    {
        let content = render_launchd_plist(&exe, &paths.root, &paths.daemon_log_file(), tcp);
        fs::write(&unit_path, content)
            .with_context(|| format!("failed writing {}", unit_path.display()))?;
        let cmds = vec![format!("launchctl load -w {}", unit_path.display())];
        if dry_run {
            return Ok(ServiceActionReport {
                platform: "macos-launchd",
                unit_path,
                dry_run: true,
                registered: false,
                commands: cmds,
                note: Some("dry-run: launchd plist generated without loading".to_string()),
            });
        }
        let status = Command::new("launchctl")
            .args(["load", "-w"])
            .arg(&unit_path)
            .status()
            .context("failed invoking `launchctl`")?;
        if !status.success() {
            bail!("`launchctl load -w {}` failed with status {status}", unit_path.display());
        }
        return Ok(ServiceActionReport {
            platform: "macos-launchd",
            unit_path,
            dry_run: false,
            registered: true,
            commands: cmds,
            note: None,
        });
    }

    #[cfg(windows)]
    {
        let content = render_windows_service_script(&exe, &paths.root, tcp);
        fs::write(&unit_path, content)
            .with_context(|| format!("failed writing {}", unit_path.display()))?;
        let bin_path = format!(
            "\"{}\" --home \"{}\" daemon --windows-service{}",
            exe.display(),
            paths.root.display(),
            tcp.map(|a| format!(" --tcp {a}")).unwrap_or_default()
        );
        let cmds = vec![
            format!(
                "sc.exe create {WINDOWS_SERVICE_NAME} binPath= {bin_path} start= auto DisplayName= \"OSKit Virtualization Engine\""
            ),
            format!("sc.exe start {WINDOWS_SERVICE_NAME}"),
        ];
        if dry_run {
            return Ok(ServiceActionReport {
                platform: "windows-scm",
                unit_path,
                dry_run: true,
                registered: false,
                commands: cmds,
                note: Some("dry-run: Windows service script generated without registration".to_string()),
            });
        }
        let create_status = Command::new("sc.exe")
            .args([
                "create",
                WINDOWS_SERVICE_NAME,
                "binPath=",
                &bin_path,
                "start=",
                "auto",
                "DisplayName=",
                "OSKit Virtualization Engine",
            ])
            .status()
            .context("failed invoking `sc.exe`")?;
        if create_status.success() {
            let _ = Command::new("sc.exe")
                .args([
                    "description",
                    WINDOWS_SERVICE_NAME,
                    "Docker-compatible multi-OS virtualization daemon",
                ])
                .status();
            let _ = Command::new("sc.exe")
                .args([
                    "failure",
                    WINDOWS_SERVICE_NAME,
                    "reset=",
                    "86400",
                    "actions=",
                    "restart/3000/restart/3000/restart/3000",
                ])
                .status();
            let start_status = Command::new("sc.exe")
                .args(["start", WINDOWS_SERVICE_NAME])
                .status()
                .context("failed invoking `sc.exe start`")?;
            if !start_status.success() {
                bail!("`sc.exe start {WINDOWS_SERVICE_NAME}` failed with status {start_status}");
            }
            return Ok(ServiceActionReport {
                platform: "windows-scm",
                unit_path,
                dry_run: false,
                registered: true,
                commands: cmds,
                note: None,
            });
        }

        // Fallback to user-level logon scheduled task when running without Administrator privileges.
        let tr = format!(
            "\"{}\" --home \"{}\" daemon{}",
            exe.display(),
            paths.root.display(),
            tcp.map(|a| format!(" --tcp {a}")).unwrap_or_default()
        );
        let task_status = Command::new("schtasks")
            .args([
                "/Create",
                "/TN",
                WINDOWS_SERVICE_NAME,
                "/SC",
                "ONLOGON",
                "/TR",
                &tr,
                "/F",
            ])
            .status()
            .context("failed invoking `schtasks` fallback after `sc.exe create` failed")?;
        if !task_status.success() {
            bail!(
                "both `sc.exe create` ({create_status}) and `schtasks /Create` ({task_status}) failed"
            );
        }
        return Ok(ServiceActionReport {
            platform: "windows-schtasks",
            unit_path,
            dry_run: false,
            registered: true,
            commands: vec![format!("schtasks /Create /TN {WINDOWS_SERVICE_NAME} /SC ONLOGON /TR {tr} /F")],
            note: Some("registered user logon task via schtasks (run elevated for Win32 SCM service)".to_string()),
        });
    }

    #[cfg(all(not(target_os = "macos"), not(windows)))]
    {
        let content = render_systemd_unit(&exe, &paths.root, tcp);
        fs::write(&unit_path, content)
            .with_context(|| format!("failed writing {}", unit_path.display()))?;
        let cmds = vec![
            "systemctl --user daemon-reload".to_string(),
            format!("systemctl --user enable --now {SYSTEMD_UNIT_NAME}"),
        ];
        if dry_run {
            return Ok(ServiceActionReport {
                platform: "linux-systemd",
                unit_path,
                dry_run: true,
                registered: false,
                commands: cmds,
                note: Some("dry-run: systemd user unit generated without calling systemctl".to_string()),
            });
        }
        if !has_systemd_user_session() {
            return Ok(ServiceActionReport {
                platform: "linux-systemd",
                unit_path,
                dry_run: false,
                registered: false,
                commands: cmds,
                note: Some(
                    "unit file written; no active `systemctl --user` session detected, enable manually when systemd user bus is available".to_string(),
                ),
            });
        }
        let reload = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status()
            .context("failed invoking `systemctl --user daemon-reload`")?;
        if !reload.success() {
            bail!("`systemctl --user daemon-reload` failed with status {reload}");
        }
        let enable = Command::new("systemctl")
            .args(["--user", "enable", "--now", SYSTEMD_UNIT_NAME])
            .status()
            .context("failed invoking `systemctl --user enable --now`")?;
        if !enable.success() {
            bail!("`systemctl --user enable --now {SYSTEMD_UNIT_NAME}` failed with status {enable}");
        }
        Ok(ServiceActionReport {
            platform: "linux-systemd",
            unit_path,
            dry_run: false,
            registered: true,
            commands: cmds,
            note: None,
        })
    }
}

/// Unregisters and removes the `oskitd` background host service.
pub fn uninstall_service(
    _paths: &OskitPaths,
    dry_run: bool,
    output_dir: Option<&Path>,
) -> Result<ServiceActionReport> {
    let unit_path = default_service_unit_path(output_dir)?;

    #[cfg(target_os = "macos")]
    {
        let cmds = vec![
            format!("launchctl unload -w {}", unit_path.display()),
            format!("rm -f {}", unit_path.display()),
        ];
        if dry_run {
            return Ok(ServiceActionReport {
                platform: "macos-launchd",
                unit_path,
                dry_run: true,
                registered: false,
                commands: cmds,
                note: Some("dry-run: no launchctl or file removal executed".to_string()),
            });
        }
        if unit_path.exists() {
            let _ = Command::new("launchctl")
                .args(["unload", "-w"])
                .arg(&unit_path)
                .status();
            fs::remove_file(&unit_path)
                .with_context(|| format!("failed removing {}", unit_path.display()))?;
        }
        return Ok(ServiceActionReport {
            platform: "macos-launchd",
            unit_path,
            dry_run: false,
            registered: false,
            commands: cmds,
            note: None,
        });
    }

    #[cfg(windows)]
    {
        let cmds = vec![
            format!("sc.exe stop {WINDOWS_SERVICE_NAME}"),
            format!("sc.exe delete {WINDOWS_SERVICE_NAME}"),
            format!("schtasks /Delete /TN {WINDOWS_SERVICE_NAME} /F"),
        ];
        if dry_run {
            return Ok(ServiceActionReport {
                platform: "windows-scm",
                unit_path,
                dry_run: true,
                registered: false,
                commands: cmds,
                note: Some("dry-run: no sc.exe/schtasks removal executed".to_string()),
            });
        }
        let _ = Command::new("sc.exe")
            .args(["stop", WINDOWS_SERVICE_NAME])
            .status();
        let _ = Command::new("sc.exe")
            .args(["delete", WINDOWS_SERVICE_NAME])
            .status();
        let _ = Command::new("schtasks")
            .args(["/Delete", "/TN", WINDOWS_SERVICE_NAME, "/F"])
            .status();
        if unit_path.exists() {
            let _ = fs::remove_file(&unit_path);
        }
        return Ok(ServiceActionReport {
            platform: "windows-scm",
            unit_path,
            dry_run: false,
            registered: false,
            commands: cmds,
            note: None,
        });
    }

    #[cfg(all(not(target_os = "macos"), not(windows)))]
    {
        let cmds = vec![
            format!("systemctl --user disable --now {SYSTEMD_UNIT_NAME}"),
            format!("rm -f {}", unit_path.display()),
            "systemctl --user daemon-reload".to_string(),
        ];
        if dry_run {
            return Ok(ServiceActionReport {
                platform: "linux-systemd",
                unit_path,
                dry_run: true,
                registered: false,
                commands: cmds,
                note: Some("dry-run: no systemctl or file removal executed".to_string()),
            });
        }
        if has_systemd_user_session() {
            let _ = Command::new("systemctl")
                .args(["--user", "disable", "--now", SYSTEMD_UNIT_NAME])
                .status();
        }
        if unit_path.exists() {
            fs::remove_file(&unit_path)
                .with_context(|| format!("failed removing {}", unit_path.display()))?;
        }
        if has_systemd_user_session() {
            let _ = Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .status();
        }
        Ok(ServiceActionReport {
            platform: "linux-systemd",
            unit_path,
            dry_run: false,
            registered: false,
            commands: cmds,
            note: None,
        })
    }
}

#[cfg(all(not(target_os = "macos"), not(windows)))]
fn has_systemd_user_session() -> bool {
    Command::new("systemctl")
        .args(["--user", "show-environment"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn quote_systemd_arg(arg: &str) -> String {
    if arg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '@'))
    {
        arg.to_string()
    } else {
        let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

// ============================================================================
// Win32 Service Control Manager (SCM) entrypoint (`--windows-service`)
// ============================================================================

#[cfg(windows)]
pub fn run_windows_service(paths: OskitPaths, tcp: Option<SocketAddr>) -> Result<i32> {
    use std::ffi::c_void;
    use std::sync::{Mutex, OnceLock};

    use tokio::sync::watch;
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
        SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
        SetServiceStatus, StartServiceCtrlDispatcherW,
    };

    use crate::daemon::{DaemonConfig, RunningDaemon};

    struct ServiceCtx {
        paths: OskitPaths,
        tcp: Option<SocketAddr>,
        stop_tx: Mutex<Option<watch::Sender<bool>>>,
        status_handle: Mutex<isize>,
    }

    static SERVICE_CTX: OnceLock<ServiceCtx> = OnceLock::new();

    fn report_status(
        handle: SERVICE_STATUS_HANDLE,
        state: u32,
        accepted: u32,
        exit_code: u32,
        wait_hint: u32,
    ) {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepted,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint,
        };
        unsafe {
            let _ = SetServiceStatus(handle, &status);
        }
    }

    unsafe extern "system" fn ctrl_handler(
        dw_control: u32,
        _dw_event_type: u32,
        _lp_event_data: *mut c_void,
        _lp_context: *mut c_void,
    ) -> u32 {
        match dw_control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Some(ctx) = SERVICE_CTX.get() {
                    if let Ok(g) = ctx.status_handle.lock()
                        && *g != 0
                    {
                        report_status(*g as SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, 0, NO_ERROR, 10_000);
                    }
                    if let Ok(g) = ctx.stop_tx.lock()
                        && let Some(ref tx) = *g
                    {
                        let _ = tx.send(true);
                    }
                }
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => NO_ERROR,
        }
    }

    unsafe extern "system" fn service_main(
        _argc: u32,
        _argv: *mut windows_sys::core::PWSTR,
    ) {
        let Some(ctx) = SERVICE_CTX.get() else {
            return;
        };
        let svc_name: Vec<u16> = format!("{WINDOWS_SERVICE_NAME}\0").encode_utf16().collect();
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(svc_name.as_ptr(), Some(ctrl_handler), std::ptr::null())
        };
        if handle.is_null() {
            return;
        }
        if let Ok(mut g) = ctx.status_handle.lock() {
            *g = handle as isize;
        }
        report_status(handle, SERVICE_START_PENDING, 0, NO_ERROR, 10_000);

        let (stop_tx, mut stop_rx) = watch::channel(false);
        if let Ok(mut g) = ctx.stop_tx.lock() {
            *g = Some(stop_tx);
        }

        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(_) => {
                report_status(handle, SERVICE_STOPPED, 0, 1, 0);
                return;
            }
        };

        let cfg = DaemonConfig::from_paths(ctx.paths.clone(), ctx.tcp);
        let exit_code = rt.block_on(async move {
            let daemon = match RunningDaemon::start(cfg).await {
                Ok(d) => d,
                Err(_) => return 1u32,
            };
            report_status(
                handle,
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                NO_ERROR,
                0,
            );
            while !*stop_rx.borrow() {
                if stop_rx.changed().await.is_err() {
                    break;
                }
            }
            report_status(handle, SERVICE_STOP_PENDING, 0, NO_ERROR, 10_000);
            daemon.shutdown().await;
            NO_ERROR
        });

        report_status(handle, SERVICE_STOPPED, 0, exit_code, 0);
    }

    let _ = SERVICE_CTX.set(ServiceCtx {
        paths,
        tcp,
        stop_tx: Mutex::new(None),
        status_handle: Mutex::new(0),
    });

    let mut svc_name: Vec<u16> = format!("{WINDOWS_SERVICE_NAME}\0").encode_utf16().collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: svc_name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];

    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        bail!(
            "StartServiceCtrlDispatcherW failed ({err}); pass `--windows-service` only when launched by the Windows Service Control Manager"
        );
    }
    Ok(0)
}

#[cfg(not(windows))]
pub fn run_windows_service(_paths: OskitPaths, _tcp: Option<SocketAddr>) -> Result<i32> {
    bail!("`--windows-service` is only supported on Windows")
}
