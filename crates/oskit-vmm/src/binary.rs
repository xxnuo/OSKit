use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use oskit_net::{TapVhostAvailability, detect_tap_vhost};
use oskit_store::probe_io_uring_1sqe;
use serde::{Deserialize, Serialize};

use crate::platform::{Arch, HostPlatform, PlatformError};
use crate::vz_macos::AppleVzMacDriver;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QemuBinarySource {
    EnvRuntimeDir,
    AdjacentExeRuntime,
    UserRuntimeDir,
    WorkspaceTmpRuntime,
    PathOskitQemu,
    SystemQemuFallback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedQemuBinary {
    pub path: PathBuf,
    pub source: QemuBinarySource,
    pub is_customized: bool,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UefiFirmwarePair {
    pub code: PathBuf,
    pub vars_template: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QemuRuntimePaths {
    pub qemu_x86_64: Option<ResolvedQemuBinary>,
    pub qemu_aarch64: Option<ResolvedQemuBinary>,
    pub uefi_x86_64: Option<UefiFirmwarePair>,
    pub uefi_aarch64: Option<UefiFirmwarePair>,
    #[serde(default)]
    pub mobile_kernel_x86_64: Option<PathBuf>,
    #[serde(default)]
    pub mobile_kernel_aarch64: Option<PathBuf>,
    pub share_dir: Option<PathBuf>,
    searched_bins: Vec<String>,
    searched_firmware: Vec<String>,
    #[serde(default)]
    searched_mobile_kernels: Vec<String>,
}

impl QemuRuntimePaths {
    /// Discovers customized `oskit-qemu-*` (or fallback `qemu-system-*`) binaries and UEFI
    /// firmware in strict priority order:
    /// 1. `OSKIT_RUNTIME_DIR`
    /// 2. `~/.oskit/runtime/bin/oskit-qemu-{x86_64,aarch64}[.exe]`
    /// 3. Workspace `.tmp/runtime/bin/oskit-qemu-*`
    /// 4. System `PATH` `oskit-qemu-*`
    /// 5. Fallback system `qemu-system-{x86_64,aarch64}[.exe]`
    pub fn discover() -> Self {
        let cwd = env::current_dir().ok();
        Self::discover_with_options(
            env::var_os("OSKIT_RUNTIME_DIR").map(PathBuf::from).as_deref(),
            home_dir().as_deref(),
            cwd.as_deref(),
            env::var_os("PATH").as_deref(),
            true,
        )
    }

    /// Testable discovery entry point with explicit directory overrides.
    pub fn discover_with_options(
        env_runtime_dir: Option<&Path>,
        user_home: Option<&Path>,
        workspace_dir: Option<&Path>,
        path_var: Option<&std::ffi::OsStr>,
        include_system_fallbacks: bool,
    ) -> Self {
        let mut searched_bins = Vec::new();
        let qemu_x86_64 = discover_arch_binary(
            Arch::Amd64,
            env_runtime_dir,
            user_home,
            workspace_dir,
            path_var,
            include_system_fallbacks,
            &mut searched_bins,
        );
        let qemu_aarch64 = discover_arch_binary(
            Arch::Arm64,
            env_runtime_dir,
            user_home,
            workspace_dir,
            path_var,
            include_system_fallbacks,
            &mut searched_bins,
        );

        let mut fw_dirs = Vec::new();
        if let Some(rt) = env_runtime_dir {
            push_runtime_share_dirs(rt, &mut fw_dirs);
        }
        if let Some(adj) = adjacent_exe_runtime_root() {
            push_runtime_share_dirs(&adj, &mut fw_dirs);
        }
        if let Some(home) = user_home {
            push_runtime_share_dirs(&home.join(".oskit").join("runtime"), &mut fw_dirs);
            push_runtime_share_dirs(
                &home.join(".oskit").join("runtime").join("current"),
                &mut fw_dirs,
            );
        }
        if let Some(ws) = workspace_dir {
            for anc in ws.ancestors().take(4) {
                let candidate = anc.join(".tmp").join("runtime");
                if candidate.is_dir() {
                    push_runtime_share_dirs(&candidate, &mut fw_dirs);
                }
            }
        }
        for resolved in [&qemu_x86_64, &qemu_aarch64].into_iter().flatten() {
            if let Some(bin_dir) = resolved.path.parent()
                && let Some(prefix) = bin_dir.parent()
            {
                push_runtime_share_dirs(prefix, &mut fw_dirs);
            }
        }
        if include_system_fallbacks {
            for sys in system_firmware_dirs() {
                fw_dirs.push(PathBuf::from(sys));
            }
        }

        let mut searched_firmware = Vec::new();
        let uefi_x86_64 = discover_uefi_pair(Arch::Amd64, &fw_dirs, &mut searched_firmware);
        let uefi_aarch64 = discover_uefi_pair(Arch::Arm64, &fw_dirs, &mut searched_firmware);

        let mut searched_mobile_kernels = Vec::new();
        let mobile_kernel_x86_64 = discover_mobile_kernel(
            Arch::Amd64,
            env_runtime_dir,
            user_home,
            workspace_dir,
            &[qemu_x86_64.as_ref(), qemu_aarch64.as_ref()],
            &mut searched_mobile_kernels,
        );
        let mobile_kernel_aarch64 = discover_mobile_kernel(
            Arch::Arm64,
            env_runtime_dir,
            user_home,
            workspace_dir,
            &[qemu_x86_64.as_ref(), qemu_aarch64.as_ref()],
            &mut searched_mobile_kernels,
        );

        let has_custom_bin = qemu_x86_64.as_ref().is_some_and(|b| b.is_customized)
            || qemu_aarch64.as_ref().is_some_and(|b| b.is_customized);
        let share_dir = if has_custom_bin {
            fw_dirs.into_iter().find(|d| {
                d.join("bios-256k.bin").is_file()
                    || d.join("kvmvapic.bin").is_file()
                    || d.join("efi-virtio.rom").is_file()
                    || d.join("AAVMF_CODE.fd").is_file()
                    || d.join("edk2-aarch64-code.fd").is_file()
                    || d.join("keymaps").join("en-us").is_file()
            })
        } else {
            None
        };

        Self {
            qemu_x86_64,
            qemu_aarch64,
            uefi_x86_64,
            uefi_aarch64,
            mobile_kernel_x86_64,
            mobile_kernel_aarch64,
            share_dir,
            searched_bins,
            searched_firmware,
            searched_mobile_kernels,
        }
    }

    pub fn binary_for(&self, arch: Arch) -> Result<&ResolvedQemuBinary, PlatformError> {
        let slot = match arch {
            Arch::Amd64 => self.qemu_x86_64.as_ref(),
            Arch::Arm64 => self.qemu_aarch64.as_ref(),
        };
        slot.ok_or_else(|| PlatformError::QemuBinaryNotFound {
            arch,
            searched: self.searched_bins.clone(),
        })
    }

    pub fn uefi_for(&self, arch: Arch) -> Result<&UefiFirmwarePair, PlatformError> {
        let slot = match arch {
            Arch::Amd64 => self.uefi_x86_64.as_ref(),
            Arch::Arm64 => self.uefi_aarch64.as_ref(),
        };
        slot.ok_or_else(|| PlatformError::UefiFirmwareNotFound {
            arch,
            searched: self.searched_firmware.clone(),
        })
    }

    /// Returns the discovered `mobile` Linux kernel (`oskit-vmlinuz-mobile-{x86_64,aarch64}`)
    /// for `arch`, or an actionable error instructing how to build it.
    pub fn mobile_kernel_for(&self, arch: Arch) -> Result<&PathBuf, PlatformError> {
        let slot = match arch {
            Arch::Amd64 => self.mobile_kernel_x86_64.as_ref(),
            Arch::Arm64 => self.mobile_kernel_aarch64.as_ref(),
        };
        slot.ok_or_else(|| PlatformError::MobileKernelNotFound {
            arch,
            searched: self.searched_mobile_kernels.clone(),
        })
    }

    /// Resolves the host `share/tier2` directory and static userspace translator filename
    /// (e.g. `oskit-user-aarch64` or `oskit-user-x86_64`) for `guest_arch`.
    pub fn tier2_translator_for(&self, guest_arch: Arch) -> Option<(PathBuf, String)> {
        let candidates: &[&str] = match guest_arch {
            Arch::Arm64 => &["oskit-user-aarch64", "qemu-aarch64-static"],
            Arch::Amd64 => &["oskit-user-x86_64", "qemu-x86_64-static"],
        };

        let mut tier2_dirs = Vec::new();
        if let Some(ref sd) = self.share_dir {
            tier2_dirs.push(sd.join("tier2"));
            if let Some(parent) = sd.parent() {
                tier2_dirs.push(parent.join("tier2"));
                tier2_dirs.push(parent.join("share").join("tier2"));
            }
        }
        if let Some(rt) = env::var_os("OSKIT_RUNTIME_DIR") {
            let rt_dir = PathBuf::from(rt);
            tier2_dirs.push(rt_dir.join("share").join("tier2"));
            tier2_dirs.push(rt_dir.join("tier2"));
        }
        for bin in [&self.qemu_x86_64, &self.qemu_aarch64].into_iter().flatten() {
            if let Some(bin_dir) = bin.path.parent()
                && let Some(prefix) = bin_dir.parent()
            {
                tier2_dirs.push(prefix.join("share").join("tier2"));
                tier2_dirs.push(prefix.join("tier2"));
            }
        }
        if let Some(home) = home_dir() {
            tier2_dirs.push(
                home.join(".oskit")
                    .join("runtime")
                    .join("share")
                    .join("tier2"),
            );
        }
        if let Ok(cwd) = env::current_dir() {
            for anc in cwd.ancestors().take(4) {
                tier2_dirs.push(anc.join(".tmp/runtime/share/tier2"));
            }
        }

        for dir in tier2_dirs {
            if !dir.is_dir() {
                continue;
            }
            for &name in candidates {
                let p = dir.join(name);
                if p.is_file() {
                    return Some((dir, name.to_string()));
                }
            }
        }
        None
    }
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

fn discover_arch_binary(
    arch: Arch,
    env_runtime_dir: Option<&Path>,
    user_home: Option<&Path>,
    workspace_dir: Option<&Path>,
    path_var: Option<&std::ffi::OsStr>,
    include_system_fallbacks: bool,
    searched: &mut Vec<String>,
) -> Option<ResolvedQemuBinary> {
    let custom_name = exe_name(&format!("oskit-qemu-{}", arch.qemu_suffix()));
    let system_name = exe_name(&format!("qemu-system-{}", arch.qemu_suffix()));

    // 1. OSKIT_RUNTIME_DIR
    if let Some(rt) = env_runtime_dir {
        for cand in [rt.join("bin").join(&custom_name), rt.join(&custom_name)] {
            if let Some(res) = check_bin(cand, QemuBinarySource::EnvRuntimeDir, true, searched) {
                return Some(res);
            }
        }
    }

    // 1b. Dist bundle adjacent to the running `oskit[.exe]` binary (`<prefix>/bin/oskit[.exe]`)
    if let Some(exe_path) = env::current_exe().ok()
        && let Some(exe_dir) = exe_path.parent()
    {
        let mut adj_candidates = vec![exe_dir.join(&custom_name)];
        if let Some(prefix) = exe_dir.parent() {
            let bin_cand = prefix.join("bin").join(&custom_name);
            if !adj_candidates.contains(&bin_cand) {
                adj_candidates.push(bin_cand);
            }
        }
        for cand in adj_candidates {
            if cand.is_file()
                && let Some(res) =
                    check_bin(cand, QemuBinarySource::AdjacentExeRuntime, true, searched)
            {
                return Some(res);
            }
        }
    }

    // 2. ~/.oskit/runtime/bin/oskit-qemu-*
    if let Some(home) = user_home {
        for cand in [
            home.join(".oskit")
                .join("runtime")
                .join("bin")
                .join(&custom_name),
            home.join(".oskit")
                .join("runtime")
                .join("current")
                .join("bin")
                .join(&custom_name),
        ] {
            if let Some(res) = check_bin(cand, QemuBinarySource::UserRuntimeDir, true, searched) {
                return Some(res);
            }
        }
    }

    // 3. Workspace .tmp/runtime/bin/oskit-qemu-*
    if let Some(ws) = workspace_dir {
        for anc in ws.ancestors().take(4) {
            let cand = anc
                .join(".tmp")
                .join("runtime")
                .join("bin")
                .join(&custom_name);
            if let Some(res) =
                check_bin(cand, QemuBinarySource::WorkspaceTmpRuntime, true, searched)
            {
                return Some(res);
            }
        }
    }

    let path_dirs: Vec<PathBuf> = path_var
        .map(|v| env::split_paths(v).collect())
        .unwrap_or_default();

    // 4. System PATH `oskit-qemu-*`
    for dir in &path_dirs {
        let cand = dir.join(&custom_name);
        if let Some(res) = check_bin(cand, QemuBinarySource::PathOskitQemu, true, searched) {
            return Some(res);
        }
    }

    // 5. Fallback system `qemu-system-*`
    for dir in &path_dirs {
        let cand = dir.join(&system_name);
        if let Some(res) = check_bin(cand, QemuBinarySource::SystemQemuFallback, false, searched) {
            return Some(res);
        }
    }

    if include_system_fallbacks {
        for dir in standard_qemu_bin_dirs() {
            let cand = Path::new(dir).join(&system_name);
            if let Some(res) =
                check_bin(cand, QemuBinarySource::SystemQemuFallback, false, searched)
            {
                return Some(res);
            }
        }
    }

    None
}

fn check_bin(
    path: PathBuf,
    source: QemuBinarySource,
    is_customized: bool,
    searched: &mut Vec<String>,
) -> Option<ResolvedQemuBinary> {
    if is_executable_file(&path) {
        let version = probe_qemu_version(&path);
        Some(ResolvedQemuBinary {
            path,
            source,
            is_customized,
            version,
        })
    } else {
        searched.push(path.display().to_string());
        None
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn push_runtime_share_dirs(prefix: &Path, out: &mut Vec<PathBuf>) {
    for rel in [
        "share/firmware",
        "firmware",
        "share/qemu",
        "share/edk2",
        "share",
    ] {
        let d = prefix.join(rel);
        if d.is_dir() && !out.contains(&d) {
            out.push(d);
        }
    }
}

fn standard_qemu_bin_dirs() -> &'static [&'static str] {
    #[cfg(windows)]
    {
        &[r"C:\Program Files\qemu", r"C:\Program Files (x86)\qemu"]
    }
    #[cfg(not(windows))]
    {
        &["/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"]
    }
}

fn system_firmware_dirs() -> &'static [&'static str] {
    #[cfg(windows)]
    {
        &[r"C:\Program Files\qemu\share"]
    }
    #[cfg(not(windows))]
    {
        &[
            "/usr/share/edk2/x64",
            "/usr/share/edk2-ovmf/x64",
            "/usr/share/OVMF",
            "/usr/share/OVMF/x64",
            "/usr/share/edk2/aarch64",
            "/usr/share/AAVMF",
            "/usr/share/qemu-efi-aarch64",
            "/usr/share/qemu",
            "/opt/homebrew/share/qemu",
            "/usr/local/share/qemu",
        ]
    }
}

fn discover_mobile_kernel(
    arch: Arch,
    env_runtime_dir: Option<&Path>,
    user_home: Option<&Path>,
    workspace_dir: Option<&Path>,
    resolved_bins: &[Option<&ResolvedQemuBinary>],
    searched: &mut Vec<String>,
) -> Option<PathBuf> {
    let filename = format!("oskit-vmlinuz-mobile-{}", arch.qemu_suffix());
    let mut dirs = Vec::new();
    let mut push_dir = |d: PathBuf| {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    };

    if let Some(rt) = env_runtime_dir {
        push_dir(rt.join("share").join("kernels"));
        push_dir(rt.join("kernels"));
    }
    if let Some(adj) = adjacent_exe_runtime_root() {
        push_dir(adj.join("share").join("kernels"));
        push_dir(adj.join("kernels"));
    }
    if let Some(home) = user_home {
        push_dir(home.join(".oskit").join("runtime").join("share").join("kernels"));
        push_dir(
            home.join(".oskit")
                .join("runtime")
                .join("current")
                .join("share")
                .join("kernels"),
        );
    }
    if let Some(ws) = workspace_dir {
        for anc in ws.ancestors().take(4) {
            push_dir(anc.join(".tmp").join("runtime").join("share").join("kernels"));
            push_dir(anc.join(".tmp").join("kernels"));
        }
    }
    for bin in resolved_bins.iter().flatten() {
        if let Some(bin_dir) = bin.path.parent()
            && let Some(prefix) = bin_dir.parent()
        {
            push_dir(prefix.join("share").join("kernels"));
            push_dir(prefix.join("kernels"));
        }
    }

    for dir in dirs {
        let cand = dir.join(&filename);
        if cand.is_file() {
            return Some(cand);
        }
        searched.push(cand.display().to_string());
    }
    None
}

fn discover_uefi_pair(
    arch: Arch,
    dirs: &[PathBuf],
    searched: &mut Vec<String>,
) -> Option<UefiFirmwarePair> {
    let candidates: &[(&str, &[&str])] = match arch {
        Arch::Amd64 => &[
            (
                "OVMF_CODE.4m.fd",
                &["OVMF_VARS.4m.fd", "OVMF_VARS_4M.fd", "OVMF_VARS.fd"],
            ),
            (
                "OVMF_CODE_4M.fd",
                &["OVMF_VARS_4M.fd", "OVMF_VARS.4m.fd", "OVMF_VARS.fd"],
            ),
            ("OVMF_CODE.fd", &["OVMF_VARS.fd", "OVMF_VARS.4m.fd"]),
            (
                "edk2-x86_64-code.fd",
                &["edk2-i386-vars.fd", "OVMF_VARS.fd"],
            ),
        ],
        Arch::Arm64 => &[
            ("AAVMF_CODE.fd", &["AAVMF_VARS.fd", "QEMU_VARS.fd"]),
            ("AAVMF_CODE.ms.fd", &["AAVMF_VARS.ms.fd", "AAVMF_VARS.fd"]),
            ("QEMU_EFI.fd", &["QEMU_VARS.fd", "AAVMF_VARS.fd"]),
            (
                "edk2-aarch64-code.fd",
                &["edk2-aarch64-vars.fd", "edk2-arm-vars.fd", "AAVMF_VARS.fd"],
            ),
        ],
    };

    for dir in dirs {
        for (code_name, vars_names) in candidates {
            let code_path = dir.join(code_name);
            if code_path.is_file() {
                let vars_template = vars_names
                    .iter()
                    .map(|v| dir.join(v))
                    .find(|p| p.is_file());
                return Some(UefiFirmwarePair {
                    code: code_path,
                    vars_template,
                });
            }
            searched.push(code_path.display().to_string());
        }
    }
    None
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn adjacent_exe_runtime_root() -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    if exe_dir.join("share").is_dir() {
        return Some(exe_dir.to_path_buf());
    }
    let parent = exe_dir.parent()?;
    if parent.join("share").is_dir() {
        return Some(parent.to_path_buf());
    }
    None
}

/// Invokes `<qemu_bin> --version` and parses the semantic version string (e.g. `"11.2.0"`).
///
/// Results for concrete filesystem binaries are cached in-process keyed by
/// `(path, file_len, mtime_secs, mtime_nanos)` so repeated VM creation never re-spawns QEMU.
pub fn probe_qemu_version(qemu_bin: &Path) -> Option<String> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::UNIX_EPOCH;

    #[derive(Hash, PartialEq, Eq)]
    struct VersionCacheKey {
        path: PathBuf,
        len: u64,
        mtime_secs: i64,
        mtime_nanos: u32,
    }

    static CACHE: OnceLock<Mutex<HashMap<VersionCacheKey, String>>> = OnceLock::new();

    let cache_key = fs::metadata(qemu_bin).ok().map(|meta| {
        let (mtime_secs, mtime_nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
            .unwrap_or((0, 0));
        VersionCacheKey {
            path: fs::canonicalize(qemu_bin).unwrap_or_else(|_| qemu_bin.to_path_buf()),
            len: meta.len(),
            mtime_secs,
            mtime_nanos,
        }
    });

    if let Some(ref key) = cache_key
        && let Ok(guard) = CACHE.get_or_init(|| Mutex::new(HashMap::new())).lock()
        && let Some(cached) = guard.get(key)
    {
        return Some(cached.clone());
    }

    let output = Command::new(qemu_bin).arg("--version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed = parse_qemu_version_output(&stdout)?;

    if let Some(key) = cache_key
        && let Ok(mut guard) = CACHE.get_or_init(|| Mutex::new(HashMap::new())).lock()
    {
        if guard.len() > 64 {
            guard.clear();
        }
        guard.insert(key, parsed.clone());
    }
    Some(parsed)
}

pub fn parse_qemu_version_output(stdout: &str) -> Option<String> {
    let first_line = stdout.lines().next()?.trim();
    if let Some(rest) = first_line.strip_prefix("QEMU emulator version ") {
        return rest.split_whitespace().next().map(str::to_string);
    }
    first_line
        .split_whitespace()
        .find(|tok| tok.chars().next().is_some_and(|c| c.is_ascii_digit()) && tok.contains('.'))
        .map(str::to_string)
}

/// Structured host virtualization diagnostic report backing `oskit doctor` and `GET /info`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostCapabilitiesReport {
    pub host_platform: Option<HostPlatform>,
    pub host_cpus: u32,
    pub kvm_available: bool,
    pub vhost_vsock_available: bool,
    pub vhost_net_available: bool,
    pub tap_vhost: TapVhostAvailability,
    pub io_uring_available: bool,
    pub whpx_available: bool,
    pub hvf_available: bool,
    pub apple_vz_available: bool,
    pub runtime: QemuRuntimePaths,
}

impl HostCapabilitiesReport {
    /// Returns true if native hardware-assisted virtualization is operational on this host.
    pub fn has_native_hypervisor(&self) -> bool {
        self.kvm_available || self.whpx_available || self.hvf_available || self.apple_vz_available
    }
}

pub fn probe_host_capabilities() -> HostCapabilitiesReport {
    let host_platform = HostPlatform::current().ok();
    let host_cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let runtime = QemuRuntimePaths::discover();

    let kvm_available = probe_dev_rw("/dev/kvm");
    let vhost_vsock_available = probe_dev_rw("/dev/vhost-vsock");
    let tap_vhost = detect_tap_vhost();
    let vhost_net_available = tap_vhost.vhost_net_available || probe_dev_rw("/dev/vhost-net");
    let io_uring_available = probe_io_uring_1sqe().available;
    let whpx_available = probe_whpx_available(&runtime);
    let hvf_available = probe_hvf_available();
    let apple_vz_available = AppleVzMacDriver::is_supported();

    HostCapabilitiesReport {
        host_platform,
        host_cpus,
        kvm_available,
        vhost_vsock_available,
        vhost_net_available,
        tap_vhost,
        io_uring_available,
        whpx_available,
        hvf_available,
        apple_vz_available,
        runtime,
    }
}

fn probe_dev_rw(path: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

fn probe_whpx_available(runtime: &QemuRuntimePaths) -> bool {
    #[cfg(windows)]
    {
        let _ = runtime;
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

        // `WHvCapabilityCodeHypervisorPresent` = 0x00000000 in `<WinHvPlatformDefs.h>`.
        // Note: `C:\Windows\System32\WinHvPlatform.dll` is present on Windows 11 even when
        // the `HypervisorPlatform` optional feature / Hyper-V hypervisor is disabled, so we
        // must query `WHvGetCapability(0, ...)` to confirm WHPX is actually operational.
        type WhvGetCapabilityFn = unsafe extern "system" fn(
            capability_code: i32,
            capability_buffer: *mut core::ffi::c_void,
            capability_buffer_size_in_bytes: u32,
            written_size_in_bytes: *mut u32,
        ) -> i32;

        let dll: Vec<u16> = "WinHvPlatform.dll\0".encode_utf16().collect();
        let h = unsafe { LoadLibraryW(dll.as_ptr()) };
        if h.is_null() {
            return false;
        }
        let ok = unsafe {
            let sym = GetProcAddress(h, c"WHvGetCapability".as_ptr().cast());
            if let Some(raw_fn) = sym {
                let func: WhvGetCapabilityFn = core::mem::transmute(raw_fn);
                let mut present: u32 = 0;
                let mut written: u32 = 0;
                let hr = func(
                    0,
                    (&mut present as *mut u32).cast(),
                    core::mem::size_of::<u32>() as u32,
                    &mut written,
                );
                hr >= 0 && present != 0
            } else {
                false
            }
        };
        unsafe {
            FreeLibrary(h);
        }
        ok
    }
    #[cfg(not(windows))]
    {
        let _ = runtime;
        false
    }
}

fn probe_hvf_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        let Ok(name) = CString::new("kern.hv_support") else {
            return false;
        };
        let mut val: i32 = 0;
        let mut size = std::mem::size_of::<i32>();
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                (&mut val as *mut i32).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        rc == 0 && val != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_tmp_dir(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/scratch/test-binary-mobile")
            .join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn mobile_kernel_discovery_checks_runtime_and_workspace_tmp_kernels() {
        let dir = test_tmp_dir("mobile-kernels");
        let rt = dir.join("rt");
        let ws = dir.join("ws");

        // 1. Discovers x86_64 from `<rt>/share/kernels/` and aarch64 from `<ws>/.tmp/kernels/`.
        let k_x64 = rt.join("share/kernels/oskit-vmlinuz-mobile-x86_64");
        let k_arm = ws.join(".tmp/kernels/oskit-vmlinuz-mobile-aarch64");
        fs::create_dir_all(k_x64.parent().unwrap()).unwrap();
        fs::create_dir_all(k_arm.parent().unwrap()).unwrap();
        fs::write(&k_x64, b"x64-mobile").unwrap();
        fs::write(&k_arm, b"arm64-mobile").unwrap();

        let paths =
            QemuRuntimePaths::discover_with_options(Some(&rt), None, Some(&ws), None, false);
        assert_eq!(paths.mobile_kernel_x86_64.as_deref(), Some(k_x64.as_path()));
        assert_eq!(
            paths.mobile_kernel_aarch64.as_deref(),
            Some(k_arm.as_path())
        );
        assert_eq!(paths.mobile_kernel_for(Arch::Amd64).unwrap(), &k_x64);
        assert_eq!(paths.mobile_kernel_for(Arch::Arm64).unwrap(), &k_arm);

        // 2. Missing kernel returns clear build hint.
        let empty = dir.join("empty");
        fs::create_dir_all(&empty).unwrap();
        let miss =
            QemuRuntimePaths::discover_with_options(Some(&empty), None, Some(&empty), None, false);
        let err = miss.mobile_kernel_for(Arch::Amd64).unwrap_err();
        assert!(
            err.to_string()
                .contains("./kernel-custom/scripts/build-kernels.sh --variant mobile"),
            "missing build hint: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn probe_qemu_version_caches_by_file_metadata_and_invalidates_on_change() {
        use std::os::unix::fs::PermissionsExt;

        let dir = test_tmp_dir("qemu-ver-cache");
        let fake_qemu = dir.join("fake-qemu.sh");
        let counter_file = dir.join("invocations.txt");
        let script_v1 = format!(
            "#!/bin/sh\necho x >> \"{}\"\necho 'QEMU emulator version 11.2.0 (oskit)'\n",
            counter_file.display()
        );
        fs::write(&fake_qemu, script_v1).unwrap();
        fs::set_permissions(&fake_qemu, fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(probe_qemu_version(&fake_qemu).as_deref(), Some("11.2.0"));
        assert_eq!(probe_qemu_version(&fake_qemu).as_deref(), Some("11.2.0"));
        let count_after_two = fs::read_to_string(&counter_file).unwrap().lines().count();
        assert_eq!(count_after_two, 1, "second call should hit version cache");

        // Update binary content (different length) -> must invalidate cache and re-probe.
        let script_v2 = format!(
            "#!/bin/sh\necho x >> \"{}\"\necho 'QEMU emulator version 11.3.1 (oskit-updated)'\n",
            counter_file.display()
        );
        fs::write(&fake_qemu, script_v2).unwrap();
        assert_eq!(probe_qemu_version(&fake_qemu).as_deref(), Some("11.3.1"));
        let count_after_update = fs::read_to_string(&counter_file).unwrap().lines().count();
        assert_eq!(count_after_update, 2, "updated binary must invalidate cache");

        let _ = fs::remove_dir_all(&dir);
    }
}
