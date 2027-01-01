use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use sha2::{Digest, Sha256};

const REQUIRED_LINUX_MODULES: &[&str] = &[
    "failover",
    "net_failover",
    "virtio_net",
    "vsock",
    "vmw_vsock_virtio_transport_common",
    "vmw_vsock_virtio_transport",
];

const AGENT_TARGETS: &[(&str, &str)] = &[
    ("x86_64-unknown-linux-musl", "oskit-agent-linux-amd64"),
    ("aarch64-unknown-linux-musl", "oskit-agent-linux-arm64"),
    ("x86_64-pc-windows-gnu", "oskit-agent-windows-amd64.exe"),
    (
        "aarch64-pc-windows-gnullvm",
        "oskit-agent-windows-arm64.exe",
    ),
    ("x86_64-apple-darwin", "oskit-agent-darwin-amd64"),
    ("aarch64-apple-darwin", "oskit-agent-darwin-arm64"),
];

const ALPINE_FALLBACK_AMD64_URL: &str =
    "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/alpine-minirootfs-3.21.3-x86_64.tar.gz";

const ALPINE_LATEST_ARM64_YAML: &str =
    "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/aarch64/latest-releases.yaml";

const ALPINE_FALLBACK_ARM64_URL: &str =
    "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/aarch64/alpine-minirootfs-3.25.1-aarch64.tar.gz";

const ALPINE_FALLBACK_ARM64_SHA256: &str =
    "ec3045bc27d4fdb0a6f4405f7f8a71058477832225c03f853f062e949d442964";

const DEFAULT_LINUX_PACKAGES: &[&str] = &["bash", "curl", "fio", "iproute2"];

#[derive(Parser)]
#[command(name = "xtask", about = "Cross-platform build and packaging tasks for OSKit")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Cross-compile all 6 oskit-agent binaries using cargo zigbuild
    BuildAgents {
        /// Build with --release profile
        #[arg(long)]
        release: bool,
        /// Output directory for agent binaries and manifest.json
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Build stripped OSKit QEMU binary via qemu-custom/scripts/build-<platform>.sh
    BuildQemu {
        /// Target platform script to invoke (defaults to host OS)
        #[arg(long, value_enum)]
        platform: Option<QemuPlatform>,
    },
    /// Collect lean UEFI firmware files (OVMF/MICROVM/AAVMF) into runtime share directory
    CollectFirmware {
        /// Output directory for firmware files
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Build custom OSKit Linux LTS guest kernels (x86_64 bzImage / arm64 Image)
    BuildKernels {
        /// Target architecture(s) to build
        #[arg(long, value_enum, default_value_t = KernelArch::All)]
        arch: KernelArch,
    },
    /// Build a rootless Direct-Kernel Linux base image (vmlinuz, base.raw, vm.config.json)
    BuildLinuxBase {
        /// Target guest architecture (amd64 or arm64)
        #[arg(long, value_enum, default_value_t = BaseArch::Amd64)]
        arch: BaseArch,
        /// Output directory for vmlinuz, base.raw, vm.config.json, and rootfs staging
        #[arg(long)]
        output: Option<PathBuf>,
        /// Virtual disk size in GiB
        #[arg(long, default_value_t = 4)]
        size_gb: u64,
        /// Path to static oskit-agent-linux-<arch> binary
        #[arg(long)]
        agent: Option<PathBuf>,
        /// Path to Linux kernel image (bzImage for amd64, Image for arm64)
        #[arg(long)]
        kernel: Option<PathBuf>,
        /// Path to host kernel modules directory (/lib/modules/<kver>); skipped for custom module-less kernels
        #[arg(long)]
        modules_dir: Option<PathBuf>,
        /// Docker Alpine image to export rootfs from
        #[arg(long, default_value = "alpine:latest")]
        alpine_image: String,
        /// Skip installing extra Alpine packages (bash, curl, fio, iproute2)
        #[arg(long)]
        skip_packages: bool,
    },
    /// Build/archive cross-platform oskit binaries, 6 agents, kernels, and QEMU runtimes
    Dist {
        /// Output directory for staged distribution artifacts and dist-manifest.json
        #[arg(long = "out-dir", visible_alias = "output")]
        out_dir: Option<PathBuf>,
        /// Comma-separated host targets to include (default: all 6 targets; accepts linux-amd64,linux-arm64,darwin-arm64,darwin-amd64,windows-amd64,windows-arm64 and x86_64/aarch64 aliases)
        #[arg(long)]
        targets: Option<String>,
        /// Linux amd64 runtime directory (defaults to .tmp/runtime)
        #[arg(long)]
        runtime_dir: Option<PathBuf>,
        /// Linux ARM64 runtime directory (defaults to .tmp/runtime-linux-arm64)
        #[arg(long)]
        arm64_runtime_dir: Option<PathBuf>,
        /// macOS ARM64 runtime directory (defaults to .tmp/runtime-darwin-arm64)
        #[arg(long)]
        darwin_arm64_runtime_dir: Option<PathBuf>,
        /// macOS AMD64 runtime directory (defaults to .tmp/runtime-darwin-amd64)
        #[arg(long)]
        darwin_amd64_runtime_dir: Option<PathBuf>,
        /// Windows AMD64 WHPX runtime directory (defaults to .tmp/runtime-windows)
        #[arg(long)]
        windows_runtime_dir: Option<PathBuf>,
        /// Windows ARM64 WHPX runtime directory (defaults to .tmp/runtime-windows-arm64)
        #[arg(long)]
        windows_arm64_runtime_dir: Option<PathBuf>,
        /// Explicit path to the Linux x86_64 oskit main binary
        #[arg(long)]
        bin: Option<PathBuf>,
        /// Skip building host CLI/daemon binaries and archive existing build outputs
        #[arg(long)]
        skip_build: bool,
        /// Emit self-contained compressed runtime archives (.tar.gz for Linux/macOS, .zip for Windows)
        #[arg(long)]
        archive: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum KernelArch {
    All,
    Amd64,
    Arm64,
}

impl KernelArch {
    fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum BaseArch {
    Amd64,
    Arm64,
}

impl BaseArch {
    fn as_str(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }

    fn kernel_arch(self) -> &'static str {
        match self {
            Self::Amd64 => "x86_64",
            Self::Arm64 => "aarch64",
        }
    }

    fn agent_filename(self) -> &'static str {
        match self {
            Self::Amd64 => "oskit-agent-linux-amd64",
            Self::Arm64 => "oskit-agent-linux-arm64",
        }
    }

    fn machine(self) -> &'static str {
        match self {
            Self::Amd64 => "q35",
            Self::Arm64 => "virt",
        }
    }

    fn console_dev(self) -> &'static str {
        match self {
            Self::Amd64 => "ttyS0",
            Self::Arm64 => "ttyAMA0",
        }
    }

    fn docker_platform(self) -> &'static str {
        match self {
            Self::Amd64 => "linux/amd64",
            Self::Arm64 => "linux/arm64",
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum QemuPlatform {
    Linux,
    Windows,
    Macos,
}

impl QemuPlatform {
    fn host_default() -> Result<Self> {
        match env::consts::OS {
            "linux" => Ok(Self::Linux),
            "windows" => Ok(Self::Windows),
            "macos" => Ok(Self::Macos),
            other => bail!("unsupported host OS for build-qemu: {other}"),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Macos => "macos",
        }
    }
}

#[derive(Serialize)]
struct FileEntry {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    size_bytes: u64,
    sha256: String,
}

#[derive(Serialize)]
struct AgentsManifest {
    version: String,
    profile: String,
    agents: Vec<FileEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DistTarget {
    LinuxAmd64,
    LinuxArm64,
    DarwinArm64,
    DarwinAmd64,
    WindowsAmd64,
    WindowsArm64,
}

impl DistTarget {
    const ALL: &[Self] = &[
        Self::LinuxAmd64,
        Self::LinuxArm64,
        Self::DarwinArm64,
        Self::DarwinAmd64,
        Self::WindowsAmd64,
        Self::WindowsArm64,
    ];

    fn parse_one(token: &str) -> Result<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "linux-amd64" | "linux-x86_64" | "x86_64-unknown-linux-musl"
            | "x86_64-unknown-linux-gnu" => Ok(Self::LinuxAmd64),
            "linux-arm64" | "linux-aarch64" | "linux-aarch64-musl"
            | "aarch64-unknown-linux-musl" => Ok(Self::LinuxArm64),
            "darwin-arm64" | "darwin-aarch64" | "macos-arm64" | "aarch64-apple-darwin" => {
                Ok(Self::DarwinArm64)
            }
            "darwin-amd64" | "darwin-x86_64" | "macos-amd64" | "macos-x86_64"
            | "x86_64-apple-darwin" => Ok(Self::DarwinAmd64),
            "windows-amd64" | "windows-x86_64" | "windows-x86_64-gnu"
            | "x86_64-pc-windows-gnu" => Ok(Self::WindowsAmd64),
            "windows-arm64" | "windows-aarch64" | "windows-aarch64-gnullvm"
            | "aarch64-pc-windows-gnullvm" => Ok(Self::WindowsArm64),
            other => bail!(
                "unknown dist target '{other}' (expected one of: linux-amd64, linux-arm64, darwin-arm64, darwin-amd64, windows-amd64, windows-arm64, all)"
            ),
        }
    }

    fn parse_list(raw: Option<&str>) -> Result<(Vec<Self>, bool)> {
        let Some(spec) = raw else {
            return Ok((Self::ALL.to_vec(), false));
        };
        let trimmed = spec.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
            return Ok((Self::ALL.to_vec(), true));
        }
        let mut out = Vec::new();
        for tok in trimmed.split(',') {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            if tok.eq_ignore_ascii_case("all") {
                return Ok((Self::ALL.to_vec(), true));
            }
            let t = Self::parse_one(tok)?;
            if !out.contains(&t) {
                out.push(t);
            }
        }
        if out.is_empty() {
            bail!("--targets resolved to an empty list");
        }
        Ok((out, true))
    }

    fn slug(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "linux-amd64",
            Self::LinuxArm64 => "linux-arm64",
            Self::DarwinArm64 => "darwin-arm64",
            Self::DarwinAmd64 => "darwin-amd64",
            Self::WindowsAmd64 => "windows-amd64",
            Self::WindowsArm64 => "windows-arm64",
        }
    }

    fn cargo_triple(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "x86_64-unknown-linux-musl",
            Self::LinuxArm64 => "aarch64-unknown-linux-musl",
            Self::DarwinArm64 => "aarch64-apple-darwin",
            Self::DarwinAmd64 => "x86_64-apple-darwin",
            Self::WindowsAmd64 => "x86_64-pc-windows-gnu",
            Self::WindowsArm64 => "aarch64-pc-windows-gnullvm",
        }
    }

    fn exe_name(self) -> &'static str {
        if self.is_windows() {
            "oskit.exe"
        } else {
            "oskit"
        }
    }

    fn is_windows(self) -> bool {
        matches!(self, Self::WindowsAmd64 | Self::WindowsArm64)
    }

    fn is_macos(self) -> bool {
        matches!(self, Self::DarwinArm64 | Self::DarwinAmd64)
    }

    fn archive_format(self) -> &'static str {
        if self.is_windows() { "zip" } else { "tar.gz" }
    }

    fn dist_runtime_dir_name(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "runtime-linux-amd64",
            Self::LinuxArm64 => "runtime-linux-arm64",
            Self::DarwinArm64 => "runtime-darwin-arm64",
            Self::DarwinAmd64 => "runtime-darwin-amd64",
            Self::WindowsAmd64 => "runtime-windows-amd64",
            Self::WindowsArm64 => "runtime-windows-arm64",
        }
    }

    fn default_runtime_dir(self, root: &Path) -> PathBuf {
        match self {
            Self::LinuxAmd64 => root.join(".tmp/runtime"),
            Self::LinuxArm64 => root.join(".tmp/runtime-linux-arm64"),
            Self::DarwinArm64 => root.join(".tmp/runtime-darwin-arm64"),
            Self::DarwinAmd64 => root.join(".tmp/runtime-darwin-amd64"),
            Self::WindowsAmd64 => root.join(".tmp/runtime-windows"),
            Self::WindowsArm64 => root.join(".tmp/runtime-windows-arm64"),
        }
    }

    fn required_tier2_translators(self) -> &'static [&'static str] {
        match self {
            Self::LinuxAmd64 | Self::DarwinAmd64 | Self::WindowsAmd64 => &["oskit-user-aarch64"],
            Self::LinuxArm64 | Self::DarwinArm64 | Self::WindowsArm64 => &["oskit-user-x86_64"],
        }
    }
}

#[derive(Serialize)]
struct DistFileEntry {
    path: String,
    category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    size_bytes: u64,
    sha256: String,
}

#[derive(Serialize)]
struct DistArchiveEntry {
    target: String,
    triple: String,
    format: String,
    path: String,
    size_bytes: u64,
    sha256: String,
}

#[derive(Serialize)]
struct DistManifest {
    version: String,
    generated_at_unix: u64,
    targets: Vec<String>,
    total_files: usize,
    total_bytes: u64,
    category_bytes: BTreeMap<String, u64>,
    archives: Vec<DistArchiveEntry>,
    files: Vec<DistFileEntry>,
}

#[derive(Serialize)]
struct VmImageConfig {
    os: String,
    architecture: String,
    boot: VmBootConfig,
    defaults: VmDefaultsConfig,
    runtime: VmRuntimeConfig,
    rootfs_diff_ids: Vec<String>,
    history: Vec<VmHistoryEntry>,
}

#[derive(Serialize)]
struct VmBootConfig {
    mode: &'static str,
    machine: String,
    kernel_filename: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    initrd_filename: Option<String>,
    cmdline: String,
    hyperv_enlightenments: bool,
    disk_bus: String,
}

#[derive(Serialize)]
struct VmDefaultsConfig {
    cpus: u32,
    memory_mib: u64,
    disk_gb: u64,
}

#[derive(Serialize)]
struct VmRuntimeConfig {
    env: Vec<String>,
    workdir: String,
    entrypoint: Vec<String>,
    cmd: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    exposed_ports: Vec<String>,
    volumes: Vec<String>,
    labels: BTreeMap<String, String>,
    auto_warmup_snapshot: bool,
}

#[derive(Serialize)]
struct VmHistoryEntry {
    created_by: String,
    empty_layer: bool,
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask crate must live inside workspace root")
        .to_path_buf()
}

fn sha256_file(path: &Path) -> Result<(u64, String)> {
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("read {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {mode:#o} {}", path.display()))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

fn ensure_success(cmd: &mut Command, label: &str) -> Result<()> {
    let status = cmd
        .status()
        .with_context(|| format!("failed to spawn {label}"))?;
    if !status.success() {
        bail!("{label} exited with status {status}");
    }
    Ok(())
}

fn run_capture(cmd: &mut Command, label: &str) -> Result<String> {
    let output = cmd
        .output()
        .with_context(|| format!("failed to spawn {label}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("{label} exited with {}: {}", output.status, stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn host_kernel_release() -> Result<String> {
    run_capture(Command::new("uname").arg("-r"), "uname -r")
}

fn copy_file_with_mode(src: &Path, dst: &Path, mode: u32) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).with_context(|| format!("mkdir {}", parent.display()))?;
    }
    fs::copy(src, dst)
        .with_context(|| format!("copy {} -> {}", src.display(), dst.display()))?;
    set_mode(dst, mode)
}

fn cmd_build_agents(release: bool, output: Option<PathBuf>) -> Result<()> {
    let root = workspace_root();
    let out_dir = output.unwrap_or_else(|| root.join(".tmp/runtime/agents"));
    fs::create_dir_all(&out_dir).with_context(|| format!("mkdir {}", out_dir.display()))?;

    let target_root = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"));
    let profile = if release { "release" } else { "debug" };

    let mut entries = Vec::with_capacity(AGENT_TARGETS.len());
    for &(triple, artifact_name) in AGENT_TARGETS {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(&root)
            .args(["zigbuild", "-p", "oskit-agent", "--bin", "oskit-agent", "--target", triple]);
        if release {
            cmd.arg("--release");
        }
        eprintln!("building {artifact_name} ({triple}, {profile})...");
        ensure_success(&mut cmd, &format!("cargo zigbuild {triple}"))?;

        let bin_name = if triple.contains("windows") {
            "oskit-agent.exe"
        } else {
            "oskit-agent"
        };
        let built = target_root.join(triple).join(profile).join(bin_name);
        if !built.is_file() {
            bail!("expected built agent binary not found: {}", built.display());
        }
        let dst = out_dir.join(artifact_name);
        copy_file_with_mode(&built, &dst, 0o755)?;
        let (size_bytes, sha256) = sha256_file(&dst)?;
        println!("{artifact_name}\t{size_bytes} bytes\tsha256:{sha256}");
        entries.push(FileEntry {
            name: artifact_name.to_string(),
            target: Some(triple.to_string()),
            size_bytes,
            sha256,
        });
    }

    let manifest = AgentsManifest {
        version: env!("CARGO_PKG_VERSION").to_string(),
        profile: profile.to_string(),
        agents: entries,
    };
    let manifest_path = out_dir.join("manifest.json");
    let json = serde_json::to_vec_pretty(&manifest)?;
    fs::write(&manifest_path, json)
        .with_context(|| format!("write {}", manifest_path.display()))?;
    println!("wrote {}", manifest_path.display());
    Ok(())
}

fn cmd_build_kernels(arch: KernelArch) -> Result<()> {
    let root = workspace_root();
    let script = root.join("kernel-custom/scripts/build-kernels.sh");
    if !script.is_file() {
        bail!("kernel build script not found: {}", script.display());
    }
    let mut cmd = Command::new("bash");
    cmd.current_dir(&root)
        .arg(&script)
        .args(["--arch", arch.as_str()]);
    ensure_success(&mut cmd, &format!("bash {} --arch {}", script.display(), arch.as_str()))
}

fn cmd_build_qemu(platform: Option<QemuPlatform>) -> Result<()> {
    let root = workspace_root();
    let platform = match platform {
        Some(p) => p,
        None => QemuPlatform::host_default()?,
    };
    let script = root
        .join("qemu-custom/scripts")
        .join(format!("build-{}.sh", platform.as_str()));
    if !script.is_file() {
        bail!(
            "QEMU build script not found: {} (expected script for platform '{}')",
            script.display(),
            platform.as_str()
        );
    }
    let mut cmd = Command::new("bash");
    cmd.current_dir(&root).arg(&script);
    ensure_success(&mut cmd, &format!("bash {}", script.display()))
}

fn cmd_collect_firmware(output: Option<PathBuf>) -> Result<()> {
    let root = workspace_root();
    let out_dir = output.unwrap_or_else(|| root.join(".tmp/runtime/share/firmware"));
    fs::create_dir_all(&out_dir).with_context(|| format!("mkdir {}", out_dir.display()))?;

    let groups: &[(&str, &[&str])] = &[
        (
            "OVMF_CODE.4m.fd",
            &[
                "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
                "/usr/share/OVMF/OVMF_CODE_4M.fd",
                "/usr/share/OVMF/OVMF_CODE.fd",
                "/usr/share/edk2/ovmf/OVMF_CODE.fd",
                "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
            ],
        ),
        (
            "OVMF_VARS.4m.fd",
            &[
                "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
                "/usr/share/OVMF/OVMF_VARS_4M.fd",
                "/usr/share/OVMF/OVMF_VARS.fd",
                "/usr/share/edk2/ovmf/OVMF_VARS.fd",
                "/opt/homebrew/share/qemu/edk2-i386-vars.fd",
            ],
        ),
        (
            "MICROVM.4m.fd",
            &["/usr/share/edk2/x64/MICROVM.4m.fd"],
        ),
        (
            "AAVMF_CODE.fd",
            &[
                "/usr/share/edk2/aarch64/QEMU_EFI.fd",
                "/usr/share/edk2/aarch64/AAVMF_CODE.fd",
                "/usr/share/AAVMF/AAVMF_CODE.fd",
                "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd",
                "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
            ],
        ),
        (
            "AAVMF_VARS.fd",
            &[
                "/usr/share/edk2/aarch64/QEMU_VARS.fd",
                "/usr/share/edk2/aarch64/AAVMF_VARS.fd",
                "/usr/share/AAVMF/AAVMF_VARS.fd",
                "/opt/homebrew/share/qemu/edk2-arm-vars.fd",
            ],
        ),
    ];

    let mut collected = 0usize;
    const AAVMF_PFLASH_BYTES: u64 = 64 * 1024 * 1024;
    for &(dest_name, candidates) in groups {
        let Some(src) = candidates.iter().map(Path::new).find(|p| p.is_file()) else {
            if dest_name == "AAVMF_VARS.fd" && out_dir.join("AAVMF_CODE.fd").is_file() {
                let dst = out_dir.join(dest_name);
                File::create(&dst)
                    .and_then(|f| f.set_len(AAVMF_PFLASH_BYTES))
                    .with_context(|| format!("create 64 MiB {}", dst.display()))?;
                set_mode(&dst, 0o644)?;
                collected += 1;
            }
            continue;
        };
        let dst = out_dir.join(dest_name);
        copy_file_with_mode(src, &dst, 0o644)?;
        if dest_name.starts_with("AAVMF_") && fs::metadata(&dst)?.len() != AAVMF_PFLASH_BYTES {
            fs::OpenOptions::new()
                .write(true)
                .open(&dst)
                .and_then(|f| f.set_len(AAVMF_PFLASH_BYTES))
                .with_context(|| format!("pad {} to 64 MiB", dst.display()))?;
        }
        let (size_bytes, sha256) = sha256_file(&dst)?;
        println!(
            "collected {} -> {} ({} bytes, sha256:{})",
            src.display(),
            dst.display(),
            size_bytes,
            sha256
        );
        collected += 1;
    }

    if collected == 0 {
        bail!("no UEFI firmware files found in standard host locations");
    }
    Ok(())
}

struct ContainerGuard {
    name: String,
    active: bool,
}

impl ContainerGuard {
    fn new(name: String) -> Self {
        Self { name, active: true }
    }
}

impl Drop for ContainerGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new("docker")
                .args(["rm", "-f", &self.name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn export_docker_container(container_name: &str, rootfs_dir: &Path) -> Result<()> {
    let mut exporter = Command::new("docker")
        .args(["export", container_name])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn docker export")?;
    let stdout = exporter
        .stdout
        .take()
        .context("capture docker export stdout")?;

    let tar = Command::new("tar")
        .args(["-xpf", "-", "-C"])
        .arg(rootfs_dir)
        .stdin(Stdio::from(stdout))
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn tar extract")?;

    let tar_out = tar.wait_with_output().context("wait tar extract")?;
    let exp_out = exporter
        .wait_with_output()
        .context("wait docker export")?;

    if !exp_out.status.success() {
        bail!(
            "docker export failed ({}): {}",
            exp_out.status,
            String::from_utf8_lossy(&exp_out.stderr).trim()
        );
    }
    if !tar_out.status.success() {
        bail!(
            "tar extract failed ({}): {}",
            tar_out.status,
            String::from_utf8_lossy(&tar_out.stderr).trim()
        );
    }
    Ok(())
}

fn fetch_latest_alpine_arm64_minirootfs() -> (String, Option<String>) {
    let yaml_res = Command::new("curl")
        .args(["-fsSL", "--retry", "2", "--max-time", "15", ALPINE_LATEST_ARM64_YAML])
        .output();
    if let Ok(out) = yaml_res
        && out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut in_minirootfs = false;
            let mut file_name: Option<String> = None;
            let mut sha256: Option<String> = None;
            for raw in text.lines() {
                let line = raw.trim();
                if line == "-" {
                    if let Some(f) = file_name.take() {
                        let url = format!(
                            "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/aarch64/{f}"
                        );
                        return (url, sha256.take());
                    }
                    in_minirootfs = false;
                    sha256 = None;
                    continue;
                }
                if line == "flavor: alpine-minirootfs" {
                    in_minirootfs = true;
                } else if in_minirootfs {
                    if let Some(rest) = line.strip_prefix("file:") {
                        file_name = Some(rest.trim().trim_matches('"').to_string());
                    } else if let Some(rest) = line.strip_prefix("sha256:") {
                        sha256 = Some(rest.trim().trim_matches('"').to_string());
                    }
                }
            }
            if let Some(f) = file_name {
                let url = format!(
                    "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/aarch64/{f}"
                );
                return (url, sha256);
            }
        }
    (
        ALPINE_FALLBACK_ARM64_URL.to_string(),
        Some(ALPINE_FALLBACK_ARM64_SHA256.to_string()),
    )
}

fn download_and_extract_minirootfs(
    arch: BaseArch,
    output_dir: &Path,
    rootfs_dir: &Path,
) -> Result<()> {
    let cache_dir = output_dir.join(".cache");
    fs::create_dir_all(&cache_dir).with_context(|| format!("mkdir {}", cache_dir.display()))?;

    let (url, expected_sha256, cache_name) = match arch {
        BaseArch::Amd64 => (
            ALPINE_FALLBACK_AMD64_URL.to_string(),
            None,
            "alpine-minirootfs-x86_64.tar.gz",
        ),
        BaseArch::Arm64 => {
            let (u, s) = fetch_latest_alpine_arm64_minirootfs();
            (u, s, "alpine-minirootfs-aarch64.tar.gz")
        }
    };

    let tarball = cache_dir.join(cache_name);
    let need_download = if tarball.is_file() {
        if let Some(ref want) = expected_sha256 {
            let (_, got) = sha256_file(&tarball)?;
            if &got != want {
                eprintln!("cached {} sha256 mismatch, re-downloading...", tarball.display());
                true
            } else {
                false
            }
        } else {
            false
        }
    } else {
        true
    };

    if need_download {
        let part = cache_dir.join(format!("{cache_name}.part"));
        eprintln!("downloading {url}...");
        ensure_success(
            Command::new("curl")
                .args(["-fSL", "--retry", "3", "--retry-delay", "2", "-o"])
                .arg(&part)
                .arg(&url),
            "curl alpine-minirootfs",
        )?;
        if let Some(ref want) = expected_sha256 {
            let (_, got) = sha256_file(&part)?;
            if &got != want {
                let _ = fs::remove_file(&part);
                bail!("alpine-minirootfs sha256 mismatch: expected {want}, got {got}");
            }
            println!("verified {} sha256:{got}", cache_name);
        }
        fs::rename(&part, &tarball)
            .with_context(|| format!("rename {} -> {}", part.display(), tarball.display()))?;
    }

    ensure_success(
        Command::new("tar")
            .args(["-xzpf"])
            .arg(&tarball)
            .arg("-C")
            .arg(rootfs_dir),
        "tar extract alpine-minirootfs",
    )
}

fn populate_alpine_rootfs(
    arch: BaseArch,
    output_dir: &Path,
    rootfs_dir: &Path,
    alpine_image: &str,
    skip_packages: bool,
) -> Result<()> {
    if rootfs_dir.exists() {
        fs::remove_dir_all(rootfs_dir)
            .with_context(|| format!("clean stale {}", rootfs_dir.display()))?;
    }
    fs::create_dir_all(rootfs_dir)
        .with_context(|| format!("mkdir {}", rootfs_dir.display()))?;

    // For arm64 on a non-arm64 host, prefer the verified official Alpine minirootfs tarball directly
    // (fast, deterministic, no binfmt_misc emulation required).
    if arch == BaseArch::Arm64 && env::consts::ARCH != "aarch64" {
        return download_and_extract_minirootfs(arch, output_dir, rootfs_dir);
    }

    let docker_ok = Command::new("docker")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if docker_ok {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let cname = format!("oskit-alpine-base-{}-{}-{stamp}", arch.as_str(), std::process::id());
        let mut exported = false;

        if !skip_packages {
            let guard = ContainerGuard::new(cname.clone());
            let pkg_cmd = format!(
                "apk add --no-cache {} && rm -rf /var/cache/apk/*",
                DEFAULT_LINUX_PACKAGES.join(" ")
            );
            eprintln!(
                "preparing Alpine {} rootfs with packages ({})...",
                arch.as_str(),
                DEFAULT_LINUX_PACKAGES.join(", ")
            );
            let run_res = Command::new("docker")
                .args([
                    "run",
                    "--platform",
                    arch.docker_platform(),
                    "--name",
                    &cname,
                    alpine_image,
                    "sh",
                    "-c",
                    &pkg_cmd,
                ])
                .status();
            match run_res {
                Ok(status) if status.success() => {
                    export_docker_container(&cname, rootfs_dir)?;
                    exported = true;
                }
                Ok(status) => {
                    eprintln!(
                        "warning: apk package install exited with {status}; retrying bare docker export"
                    );
                }
                Err(err) => {
                    eprintln!("warning: docker run failed ({err}); retrying bare docker export");
                }
            }
            drop(guard);
        }

        if !exported {
            let bare_name = format!("oskit-alpine-bare-{}-{}-{stamp}", arch.as_str(), std::process::id());
            let guard = ContainerGuard::new(bare_name.clone());
            eprintln!("exporting bare Alpine {} rootfs from {alpine_image}...", arch.as_str());
            let created = Command::new("docker")
                .args([
                    "create",
                    "--platform",
                    arch.docker_platform(),
                    "--name",
                    &bare_name,
                    alpine_image,
                ])
                .stdout(Stdio::null())
                .status();
            if let Ok(status) = created
                && status.success() {
                    export_docker_container(&bare_name, rootfs_dir)?;
                    exported = true;
                }
            drop(guard);
        }

        if exported {
            let _ = fs::remove_file(rootfs_dir.join(".dockerenv"));
            let _ = fs::remove_file(rootfs_dir.join("etc/resolv.conf"));
            return Ok(());
        }
    }

    // Fallback: fetch official alpine-minirootfs tarball inside output cache (never /tmp).
    download_and_extract_minirootfs(arch, output_dir, rootfs_dir)
}

fn module_stem(rel_path: &str) -> &str {
    let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
    for ext in [".ko.zst", ".ko.xz", ".ko.gz", ".ko"] {
        if let Some(stem) = fname.strip_suffix(ext) {
            return stem;
        }
    }
    fname
}

fn strip_compression_ext(rel_path: &str) -> &str {
    for ext in [".zst", ".xz", ".gz"] {
        if let Some(stripped) = rel_path.strip_suffix(ext) {
            return stripped;
        }
    }
    rel_path
}

fn resolve_module_load_order(modules_dir: &Path, requested: &[&str]) -> Result<Vec<String>> {
    let dep_file = modules_dir.join("modules.dep");
    let content = fs::read_to_string(&dep_file)
        .with_context(|| format!("read {}", dep_file.display()))?;

    let mut deps_map: HashMap<String, Vec<String>> = HashMap::new();
    let mut name_to_path: HashMap<String, String> = HashMap::new();

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((mod_path, rest)) = line.split_once(':') else {
            continue;
        };
        let mod_path = mod_path.trim().to_string();
        let deps: Vec<String> = rest.split_whitespace().map(str::to_string).collect();
        let stem = module_stem(&mod_path).to_string();
        name_to_path.insert(stem, mod_path.clone());
        deps_map.insert(mod_path, deps);
    }

    fn visit(
        node: &str,
        deps_map: &HashMap<String, Vec<String>>,
        visited: &mut BTreeSet<String>,
        visiting: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) -> Result<()> {
        if visited.contains(node) {
            return Ok(());
        }
        if !visiting.insert(node.to_string()) {
            bail!("cycle detected in modules.dep involving {node}");
        }
        if let Some(deps) = deps_map.get(node) {
            for dep in deps {
                visit(dep, deps_map, visited, visiting, order)?;
            }
        }
        visiting.remove(node);
        visited.insert(node.to_string());
        order.push(node.to_string());
        Ok(())
    }

    let mut visited = BTreeSet::new();
    let mut visiting = BTreeSet::new();
    let mut order = Vec::new();

    for &name in requested {
        let Some(mod_path) = name_to_path.get(name) else {
            bail!("required kernel module '{name}' not found in {}", dep_file.display());
        };
        visit(mod_path, &deps_map, &mut visited, &mut visiting, &mut order)?;
    }

    Ok(order)
}

fn decompress_to_file(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).with_context(|| format!("mkdir {}", parent.display()))?;
    }
    let name = src.to_string_lossy();
    if name.ends_with(".zst") {
        ensure_success(
            Command::new("zstd")
                .args(["-d", "-q", "-f", "-o"])
                .arg(dst)
                .arg(src),
            &format!("zstd -d {}", src.display()),
        )
    } else if name.ends_with(".xz") || name.ends_with(".gz") {
        let tool = if name.ends_with(".xz") { "xz" } else { "gzip" };
        let out_file = File::create(dst).with_context(|| format!("create {}", dst.display()))?;
        ensure_success(
            Command::new(tool)
                .args(["-d", "-c"])
                .arg(src)
                .stdout(Stdio::from(out_file)),
            &format!("{tool} -d {}", src.display()),
        )
    } else {
        copy_file_with_mode(src, dst, 0o644)
    }
}

fn install_kernel_modules(rootfs_dir: &Path, modules_dir: &Path) -> Result<(String, Vec<String>)> {
    let kver = modules_dir
        .file_name()
        .context("invalid modules_dir path")?
        .to_string_lossy()
        .to_string();
    let ordered = resolve_module_load_order(modules_dir, REQUIRED_LINUX_MODULES)?;
    let mut guest_paths = Vec::with_capacity(ordered.len());

    for rel in ordered {
        let src = modules_dir.join(&rel);
        if !src.is_file() {
            bail!("kernel module file missing: {}", src.display());
        }
        let rel_ko = strip_compression_ext(&rel);
        let dst = rootfs_dir.join("lib/modules").join(&kver).join(rel_ko);
        decompress_to_file(&src, &dst)?;
        set_mode(&dst, 0o644)?;
        let guest_path = format!("/lib/modules/{kver}/{rel_ko}");
        println!("module: {guest_path}");
        guest_paths.push(guest_path);
    }

    let load_file = rootfs_dir.join("etc/oskit/modules.load");
    if let Some(parent) = load_file.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = guest_paths.join("\n") + "\n";
    fs::write(&load_file, body).with_context(|| format!("write {}", load_file.display()))?;
    Ok((kver, guest_paths))
}

fn write_oskit_init(
    rootfs_dir: &Path,
    arch: BaseArch,
    kver: &str,
    size_gb: u64,
    builtin_kernel: bool,
) -> Result<()> {
    for dir in [
        "proc",
        "sys",
        "dev",
        "dev/pts",
        "dev/shm",
        "run",
        "tmp",
        "root",
        "sbin",
        "usr/local/bin",
        "usr/local/sbin",
        "etc/oskit",
        "workspace",
        "cache",
    ] {
        fs::create_dir_all(rootfs_dir.join(dir))
            .with_context(|| format!("mkdir {dir}"))?;
    }
    set_mode(&rootfs_dir.join("tmp"), 0o1777)?;
    set_mode(&rootfs_dir.join("dev/shm"), 0o1777)?;

    let module_loader = if builtin_kernel {
        ""
    } else {
        r#"
# Load VirtIO networking and vsock modules in resolved dependency order.
if [ -f /etc/oskit/modules.load ]; then
    while IFS= read -r mod; do
        [ -n "$mod" ] && [ -f "$mod" ] && insmod "$mod" 2>/dev/null || true
    done < /etc/oskit/modules.load
fi
"#
    };

    let init_script = format!(
        r#"#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export HOME=/root
export TERM=xterm-256color

mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs -o mode=0755 devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /dev/virtio-ports /run /tmp /workspace /cache
mount -t devpts -o gid=5,mode=620 devpts /dev/pts 2>/dev/null || true
mount -t tmpfs -o mode=1777 tmpfs /dev/shm 2>/dev/null || true
mount -t tmpfs -o mode=0755 tmpfs /run 2>/dev/null || true
mount -t tmpfs -o mode=1777 tmpfs /tmp 2>/dev/null || true
{module_loader}
# Create /dev/virtio-ports/<name> symlinks without udev.
for port in /sys/class/virtio-ports/*; do
    [ -e "$port/name" ] || continue
    name="$(cat "$port/name" 2>/dev/null || true)"
    dev="$(basename "$port")"
    if [ -n "$name" ] && [ -e "/dev/$dev" ]; then
        ln -sf "/dev/$dev" "/dev/virtio-ports/$name"
    fi
done

hostname oskit-vm 2>/dev/null || true
ip link set lo up 2>/dev/null || true

if grep -qw 'oskit.dhcp=1' /proc/cmdline 2>/dev/null; then
    for nic in /sys/class/net/*; do
        name="$(basename "$nic")"
        [ "$name" = "lo" ] && continue
        ip link set "$name" up 2>/dev/null || true
        udhcpc -b -q -i "$name" -s /usr/share/udhcpc/default.script 2>/dev/null || true
        break
    done
fi

exec /usr/local/bin/oskit-agent
"#
    );

    let init_path = rootfs_dir.join("sbin/oskit-init");
    fs::write(&init_path, init_script)
        .with_context(|| format!("write {}", init_path.display()))?;
    set_mode(&init_path, 0o755)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let local_sbin_link = rootfs_dir.join("usr/local/sbin/oskit-init");
        let _ = fs::remove_file(&local_sbin_link);
        symlink("/sbin/oskit-init", &local_sbin_link)?;
        let root_init_link = rootfs_dir.join("init");
        if !root_init_link.exists() && fs::symlink_metadata(&root_init_link).is_err() {
            symlink("/sbin/oskit-init", &root_init_link)?;
        }
        let mtab_link = rootfs_dir.join("etc/mtab");
        if !mtab_link.exists() && fs::symlink_metadata(&mtab_link).is_err() {
            symlink("/proc/mounts", &mtab_link)?;
        }
    }

    fs::write(rootfs_dir.join("etc/hostname"), "oskit-vm\n")?;
    fs::write(
        rootfs_dir.join("etc/hosts"),
        "127.0.0.1 localhost oskit-vm\n::1 localhost ip6-localhost ip6-loopback\n",
    )?;
    fs::write(
        rootfs_dir.join("etc/oskit/image-meta.env"),
        format!(
            "OSKIT_ARCH={}\nOSKIT_KERNEL={kver}\nOSKIT_DISK_GB={size_gb}\n",
            arch.as_str()
        ),
    )?;
    let _ = fs::remove_dir_all(rootfs_dir.join("var/cache/apk"));
    fs::create_dir_all(rootfs_dir.join("var/cache/apk"))?;
    Ok(())
}

fn find_default_agent(root: &Path, arch: BaseArch) -> Result<PathBuf> {
    let fname = arch.agent_filename();
    let candidates = [
        root.join(".tmp/runtime/agents").join(fname),
        root.join(".tmp/agents").join(fname),
    ];
    for c in candidates {
        if c.is_file() {
            return Ok(c);
        }
    }
    bail!(
        "{fname} not found (checked .tmp/runtime/agents and .tmp/agents); pass --agent or run cargo xtask build-agents"
    )
}

fn read_custom_kernel_version(root: &Path) -> Option<String> {
    let v = fs::read_to_string(root.join("kernel-custom/VERSION")).ok()?;
    let trimmed = v.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(format!("{trimmed}-oskit"))
    }
}

fn find_default_kernel(root: &Path, arch: BaseArch, host_kver: Option<&str>) -> Result<(PathBuf, bool)> {
    let custom_name = format!("oskit-vmlinuz-{}", arch.kernel_arch());
    let custom_candidates = [
        root.join(".tmp/kernels").join(&custom_name),
        root.join(".tmp/runtime/share/kernels").join(&custom_name),
    ];
    for c in custom_candidates {
        if c.is_file() {
            return Ok((c, true));
        }
    }

    if arch == BaseArch::Amd64 {
        let mut host_candidates = vec![PathBuf::from("/boot/vmlinuz-linux")];
        if let Some(kver) = host_kver {
            host_candidates.push(PathBuf::from(format!("/boot/vmlinuz-{kver}")));
        }
        host_candidates.push(PathBuf::from("/boot/vmlinuz"));
        for c in host_candidates {
            if c.is_file() {
                return Ok((c, false));
            }
        }
    }

    bail!(
        "no kernel image found for {} (expected .tmp/kernels/{custom_name}); run cargo xtask build-kernels or pass --kernel",
        arch.as_str()
    )
}

fn is_custom_kernel_path(root: &Path, path: &Path) -> bool {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    for dir in [
        root.join(".tmp/kernels"),
        root.join(".tmp/runtime/share/kernels"),
    ] {
        let dir_canon = fs::canonicalize(&dir).unwrap_or(dir);
        if canon.starts_with(&dir_canon) {
            return true;
        }
    }
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("oskit-vmlinuz-"))
}

#[allow(clippy::too_many_arguments)]
fn cmd_build_linux_base(
    arch: BaseArch,
    output: Option<PathBuf>,
    size_gb: u64,
    agent: Option<PathBuf>,
    kernel: Option<PathBuf>,
    modules_dir: Option<PathBuf>,
    alpine_image: String,
    skip_packages: bool,
) -> Result<()> {
    if size_gb == 0 {
        bail!("--size-gb must be greater than 0");
    }
    let root = workspace_root();
    let out_dir = output.unwrap_or_else(|| root.join(format!(".tmp/base-linux-{}", arch.as_str())));
    fs::create_dir_all(&out_dir).with_context(|| format!("mkdir {}", out_dir.display()))?;

    let host_kver = host_kernel_release().ok();
    let agent_path = match agent {
        Some(p) => p,
        None => find_default_agent(&root, arch)?,
    };
    if !agent_path.is_file() {
        bail!("agent binary not found: {}", agent_path.display());
    }
    let (kernel_path, mut is_custom_kernel) = match kernel {
        Some(p) => {
            let custom = is_custom_kernel_path(&root, &p);
            (p, custom)
        }
        None => find_default_kernel(&root, arch, host_kver.as_deref())?,
    };
    if !kernel_path.is_file() {
        bail!("kernel image not found: {}", kernel_path.display());
    }
    if modules_dir.is_some() {
        is_custom_kernel = false;
    }

    let rootfs_dir = out_dir.join("rootfs");
    populate_alpine_rootfs(arch, &out_dir, &rootfs_dir, &alpine_image, skip_packages)?;

    // Inject static oskit-agent binary.
    let agent_dst = rootfs_dir.join("usr/local/bin/oskit-agent");
    copy_file_with_mode(&agent_path, &agent_dst, 0o755)?;

    // Skip host .ko injection when using a custom module-less built-in kernel (or arm64 without explicit --modules-dir).
    let (kver, loaded_modules) = if is_custom_kernel || (arch == BaseArch::Arm64 && modules_dir.is_none()) {
        let label = read_custom_kernel_version(&root).unwrap_or_else(|| {
            kernel_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("custom-oskit")
                .to_string()
        });
        println!("using built-in module-less kernel ({label}): skipping /lib/modules injection");
        (label, Vec::new())
    } else {
        let mod_dir = match modules_dir {
            Some(p) => p,
            None => {
                let kver = host_kver
                    .clone()
                    .context("failed to detect host kernel release for /lib/modules")?;
                PathBuf::from(format!("/lib/modules/{kver}"))
            }
        };
        if !mod_dir.is_dir() {
            bail!("modules directory not found: {}", mod_dir.display());
        }
        install_kernel_modules(&rootfs_dir, &mod_dir)?
    };

    // Write fast /sbin/oskit-init and metadata.
    let builtin_kernel = loaded_modules.is_empty();
    write_oskit_init(&rootfs_dir, arch, &kver, size_gb, builtin_kernel)?;

    // Create sparse ext4 image without root/sudo mount.
    let raw_tmp = out_dir.join("base.raw.tmp");
    let raw_final = out_dir.join("base.raw");
    let _ = fs::remove_file(&raw_tmp);
    let size_arg = format!("{size_gb}G");
    eprintln!("creating sparse ext4 image {} ({size_arg})...", raw_final.display());
    ensure_success(
        Command::new("mkfs.ext4")
            .args([
                "-F",
                "-q",
                "-L",
                "oskit-root",
                "-O",
                "^has_journal,fast_commit",
                "-E",
                "lazy_itable_init=1",
                "-d",
            ])
            .arg(&rootfs_dir)
            .arg(&raw_tmp)
            .arg(&size_arg),
        "mkfs.ext4",
    )?;
    set_mode(&raw_tmp, 0o644)?;
    fs::rename(&raw_tmp, &raw_final)
        .with_context(|| format!("rename {} -> {}", raw_tmp.display(), raw_final.display()))?;

    // Copy kernel image.
    let vmlinuz_dst = out_dir.join("vmlinuz");
    copy_file_with_mode(&kernel_path, &vmlinuz_dst, 0o644)?;

    // Write vm.config.json compatible with oskit-image's VmImageConfig schema.
    let mut labels = BTreeMap::new();
    labels.insert("io.oskit.kernel".to_string(), kver.clone());
    labels.insert("io.oskit.agent".to_string(), arch.agent_filename().to_string());
    labels.insert("io.oskit.modules".to_string(), loaded_modules.len().to_string());

    let cmdline = format!(
        "console={} root=/dev/vda rootfstype=ext4 rw rootwait init=/sbin/oskit-init quiet loglevel=3 random.trust_cpu=on",
        arch.console_dev()
    );
    let origin = if arch == BaseArch::Arm64 && env::consts::ARCH != "aarch64" {
        "alpine-minirootfs-aarch64"
    } else {
        alpine_image.as_str()
    };

    let vm_cfg = VmImageConfig {
        os: "linux".to_string(),
        architecture: arch.as_str().to_string(),
        boot: VmBootConfig {
            mode: "direct-kernel",
            machine: arch.machine().to_string(),
            kernel_filename: "vmlinuz".to_string(),
            initrd_filename: None,
            cmdline,
            hyperv_enlightenments: false,
            disk_bus: "virtio-blk".to_string(),
        },
        defaults: VmDefaultsConfig {
            cpus: 2,
            memory_mib: 1024,
            disk_gb: size_gb,
        },
        runtime: VmRuntimeConfig {
            env: vec![
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
                "HOME=/root".to_string(),
            ],
            workdir: "/workspace".to_string(),
            entrypoint: vec!["/sbin/oskit-init".to_string()],
            cmd: Vec::new(),
            user: None,
            exposed_ports: Vec::new(),
            volumes: vec!["/workspace".to_string(), "/cache".to_string()],
            labels,
            auto_warmup_snapshot: false,
        },
        rootfs_diff_ids: Vec::new(),
        history: vec![VmHistoryEntry {
            created_by: format!("xtask build-linux-base --arch {} ({origin}, kernel {kver})", arch.as_str()),
            empty_layer: false,
        }],
    };
    let cfg_path = out_dir.join("vm.config.json");
    fs::write(&cfg_path, serde_json::to_vec_pretty(&vm_cfg)?)
        .with_context(|| format!("write {}", cfg_path.display()))?;

    println!("built Linux {} base image in {}", arch.as_str(), out_dir.display());
    println!("  vmlinuz:        {}", vmlinuz_dst.display());
    println!("  base.raw:       {}", raw_final.display());
    println!("  vm.config.json: {}", cfg_path.display());
    Ok(())
}

fn find_oskit_bin(root: &Path, explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p);
        }
        bail!("oskit binary not found: {}", p.display());
    }
    let exe = if cfg!(windows) { "oskit.exe" } else { "oskit" };
    let target_root = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"));
    for profile in ["release", "fast", "debug"] {
        let candidate = target_root.join(profile).join(exe);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    bail!("oskit binary not found under target/{{release,fast,debug}}/{exe}; build oskit or pass --bin")
}

fn is_executable_runtime_file(parent_dir: &Path, name: &str) -> bool {
    let parent_name = parent_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    match parent_name {
        "bin" => !name.ends_with(".dll"),
        "agents" => name.starts_with("oskit-agent-"),
        "tier2" => name.starts_with("oskit-user-") || name.starts_with("qemu-"),
        _ => false,
    }
}

fn copy_tree_recursive(
    src_root: &Path,
    dst_root: &Path,
    dist_base: &Path,
    category: &str,
    target_triple: Option<&str>,
    files_out: &mut Vec<DistFileEntry>,
) -> Result<usize> {
    if !src_root.is_dir() {
        return Ok(0);
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(src_root)
        .with_context(|| format!("readdir {}", src_root.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();

    let mut count = 0usize;
    for path in entries {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if !path.is_file() {
                continue;
            }
            let dst = dst_root.join(name);
            let mode = if is_executable_runtime_file(src_root, name) {
                0o755
            } else {
                0o644
            };
            copy_file_with_mode(&path, &dst, mode)?;
            let (size_bytes, sha256) = sha256_file(&dst)?;
            let rel = dst
                .strip_prefix(dist_base)
                .unwrap_or(&dst)
                .to_string_lossy()
                .replace('\\', "/");
            files_out.push(DistFileEntry {
                path: rel,
                category: category.to_string(),
                target: target_triple.map(str::to_string),
                size_bytes,
                sha256,
            });
            count += 1;
        } else if path.is_dir() {
            count += copy_tree_recursive(
                &path,
                &dst_root.join(name),
                dist_base,
                category,
                target_triple,
                files_out,
            )?;
        } else if path.is_file() {
            let dst = dst_root.join(name);
            let mode = if is_executable_runtime_file(src_root, name) {
                0o755
            } else {
                0o644
            };
            copy_file_with_mode(&path, &dst, mode)?;
            let (size_bytes, sha256) = sha256_file(&dst)?;
            let rel = dst
                .strip_prefix(dist_base)
                .unwrap_or(&dst)
                .to_string_lossy()
                .replace('\\', "/");
            files_out.push(DistFileEntry {
                path: rel,
                category: category.to_string(),
                target: target_triple.map(str::to_string),
                size_bytes,
                sha256,
            });
            count += 1;
        }
    }
    Ok(count)
}

fn ensure_cargo_tmp_dir(root: &Path) -> Result<PathBuf> {
    let dir = root.join(".tmp/cargo-tmp");
    fs::create_dir_all(&dir).with_context(|| format!("mkdir {}", dir.display()))?;
    Ok(dir)
}

fn record_dist_file(
    src: &Path,
    dst: &Path,
    dist_base: &Path,
    category: &str,
    target: Option<&str>,
    mode: u32,
    files_out: &mut Vec<DistFileEntry>,
) -> Result<()> {
    copy_file_with_mode(src, dst, mode)?;
    let (size_bytes, sha256) = sha256_file(dst)?;
    let rel = dst
        .strip_prefix(dist_base)
        .unwrap_or(dst)
        .to_string_lossy()
        .replace('\\', "/");
    if let Some(existing) = files_out.iter_mut().find(|e| e.path == rel) {
        existing.size_bytes = size_bytes;
        existing.sha256 = sha256;
        existing.category = category.to_string();
        existing.target = target.map(str::to_string);
    } else {
        files_out.push(DistFileEntry {
            path: rel,
            category: category.to_string(),
            target: target.map(str::to_string),
            size_bytes,
            sha256,
        });
    }
    Ok(())
}

fn build_or_locate_oskit_bin(
    root: &Path,
    target_root: &Path,
    cargo_tmp: &Path,
    target: DistTarget,
    runtime_src_dir: &Path,
    explicit_linux_x64_bin: Option<&Path>,
    skip_build: bool,
) -> Result<Option<(PathBuf, &'static str)>> {
    let triple = target.cargo_triple();
    let exe = target.exe_name();

    if target == DistTarget::LinuxAmd64
        && let Some(p) = explicit_linux_x64_bin {
            if !p.is_file() {
                bail!("oskit binary not found: {}", p.display());
            }
            return Ok(Some((p.to_path_buf(), triple)));
        }

    if !skip_build {
        match target {
            DistTarget::LinuxAmd64 => {
                let zigbuild_ok = Command::new("cargo")
                    .args(["zigbuild", "--version"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
                if zigbuild_ok {
                    eprintln!("building oskit for {triple} (cargo zigbuild --release)...");
                    let mut cmd = Command::new("cargo");
                    cmd.current_dir(root)
                        .env("TMPDIR", cargo_tmp)
                        .env("RUSTC_WRAPPER", "")
                        .args(["zigbuild", "--release", "-p", "oskit", "--target", triple]);
                    ensure_success(&mut cmd, "cargo zigbuild x86_64-unknown-linux-musl oskit")?;
                } else if env::consts::OS == "linux" && env::consts::ARCH == "x86_64" {
                    eprintln!("building oskit for Linux x86_64 (--release)...");
                    let mut cmd = Command::new("cargo");
                    cmd.current_dir(root)
                        .env("TMPDIR", cargo_tmp)
                        .env("RUSTC_WRAPPER", "")
                        .args(["build", "--release", "-p", "oskit"]);
                    ensure_success(&mut cmd, "cargo build --release -p oskit")?;
                }
            }
            DistTarget::LinuxArm64 => {
                eprintln!("building oskit for {triple} (cargo zigbuild --release)...");
                let mut cmd = Command::new("cargo");
                cmd.current_dir(root)
                    .env("TMPDIR", cargo_tmp)
                    .env("RUSTC_WRAPPER", "")
                    .args(["zigbuild", "--release", "-p", "oskit", "--target", triple]);
                ensure_success(&mut cmd, "cargo zigbuild aarch64-unknown-linux-musl oskit")?;
            }
            DistTarget::WindowsAmd64 => {
                eprintln!("building oskit.exe for {triple} (--release)...");
                let mut cmd = Command::new("cargo");
                cmd.current_dir(root)
                    .env("TMPDIR", cargo_tmp)
                    .env("RUSTC_WRAPPER", "")
                    .args(["build", "--release", "-p", "oskit", "--target", triple]);
                ensure_success(&mut cmd, "cargo build x86_64-pc-windows-gnu oskit")?;
            }
            DistTarget::WindowsArm64 => {
                eprintln!("building oskit.exe for {triple} (cargo zigbuild --release)...");
                let mut cmd = Command::new("cargo");
                cmd.current_dir(root)
                    .env("TMPDIR", cargo_tmp)
                    .env("RUSTC_WRAPPER", "")
                    .args(["zigbuild", "--release", "-p", "oskit", "--target", triple]);
                ensure_success(&mut cmd, "cargo zigbuild aarch64-pc-windows-gnullvm oskit")?;
            }
            DistTarget::DarwinArm64 | DistTarget::DarwinAmd64 => {
                if env::consts::OS == "macos" {
                    eprintln!("building oskit for {triple} (native macOS --release)...");
                    let mut cmd = Command::new("cargo");
                    cmd.current_dir(root)
                        .env("TMPDIR", cargo_tmp)
                        .env("RUSTC_WRAPPER", "")
                        .args(["build", "--release", "-p", "oskit", "--target", triple]);
                    ensure_success(&mut cmd, &format!("cargo build {triple} oskit"))?;
                    let built = target_root.join(triple).join("release").join(exe);
                    let sign_script = root.join("scripts/sign_macos_vz.sh");
                    if sign_script.is_file() && built.is_file() {
                        ensure_success(
                            Command::new("bash").arg(&sign_script).arg(&built),
                            "scripts/sign_macos_vz.sh",
                        )?;
                    }
                } else {
                    eprintln!(
                        "note: skipping native macOS cargo build for {} on {}; using prebuilt signed runtime binary if present",
                        target.slug(),
                        env::consts::OS
                    );
                }
            }
        }
    }

    // For macOS targets on non-macOS hosts, prefer the pre-signed binary in .tmp/runtime-darwin-*/bin/oskit.
    if target.is_macos() && env::consts::OS != "macos" {
        let rt_bin = runtime_src_dir.join("bin").join(exe);
        if rt_bin.is_file() {
            return Ok(Some((rt_bin, triple)));
        }
    }

    let triple_release = target_root.join(triple).join("release").join(exe);
    if triple_release.is_file() {
        return Ok(Some((triple_release, triple)));
    }

    let rt_bin = runtime_src_dir.join("bin").join(exe);
    if rt_bin.is_file() {
        return Ok(Some((rt_bin, triple)));
    }

    if target == DistTarget::LinuxAmd64 && env::consts::OS == "linux" && env::consts::ARCH == "x86_64"
        && let Ok(found) = find_oskit_bin(root, None) {
            return Ok(Some((found, "x86_64-unknown-linux-gnu")));
        }

    Ok(None)
}

fn create_zip_archive(out_dir: &Path, bundle_name: &str, archive_path: &Path) -> Result<()> {
    let zip_ok = Command::new("zip")
        .arg("-v")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let archive_name = archive_path
        .file_name()
        .context("invalid archive path")?;
    if zip_ok {
        return ensure_success(
            Command::new("zip")
                .current_dir(out_dir)
                .args(["-r", "-q"])
                .arg(archive_name)
                .arg(bundle_name),
            &format!("zip -rq {}", archive_path.display()),
        );
    }

    let py_script = r#"
import os, sys, zipfile
root_dir, bundle_name, out_zip = sys.argv[1], sys.argv[2], sys.argv[3]
src = os.path.join(root_dir, bundle_name)
with zipfile.ZipFile(out_zip, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames.sort()
        filenames.sort()
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root_dir)
            zf.write(full, rel)
"#;
    ensure_success(
        Command::new("uv")
            .args(["run", "python", "-c", py_script])
            .arg(out_dir)
            .arg(bundle_name)
            .arg(archive_path),
        &format!("python zipfile {}", archive_path.display()),
    )
}

fn package_runtime_archive(
    out_dir: &Path,
    target: DistTarget,
    triple: &str,
    version: &str,
) -> Result<DistArchiveEntry> {
    let rt_dir = out_dir.join(target.dist_runtime_dir_name());
    if !rt_dir.is_dir() {
        bail!(
            "cannot archive {}: runtime directory {} is missing",
            target.slug(),
            rt_dir.display()
        );
    }

    let bundle_name = format!("oskit-runtime-{}-{version}", target.slug());
    let ext = target.archive_format();
    let archive_filename = format!("{bundle_name}.{ext}");
    let archive_path = out_dir.join(&archive_filename);
    let _ = fs::remove_file(&archive_path);

    let staged_bundle_dir = out_dir.join(&bundle_name);
    if staged_bundle_dir.exists() {
        fs::remove_dir_all(&staged_bundle_dir)
            .with_context(|| format!("clean {}", staged_bundle_dir.display()))?;
    }
    fs::rename(&rt_dir, &staged_bundle_dir).with_context(|| {
        format!(
            "stage rename {} -> {}",
            rt_dir.display(),
            staged_bundle_dir.display()
        )
    })?;

    let pack_res = if target.is_windows() {
        create_zip_archive(out_dir, &bundle_name, &archive_path)
    } else {
        ensure_success(
            Command::new("tar")
                .args(["-czf"])
                .arg(&archive_path)
                .args(["-C"])
                .arg(out_dir)
                .arg(&bundle_name),
            &format!("tar -czf {archive_filename}"),
        )
    };

    let restore_res = fs::rename(&staged_bundle_dir, &rt_dir).with_context(|| {
        format!(
            "restore rename {} -> {}",
            staged_bundle_dir.display(),
            rt_dir.display()
        )
    });
    pack_res?;
    restore_res?;

    let (size_bytes, sha256) = sha256_file(&archive_path)?;
    let sha_path = out_dir.join(format!("{archive_filename}.sha256"));
    fs::write(&sha_path, format!("{sha256}  {archive_filename}\n"))
        .with_context(|| format!("write {}", sha_path.display()))?;
    println!(
        "archive [{}]: {} ({size_bytes} bytes, sha256:{sha256})",
        target.slug(),
        archive_path.display()
    );

    Ok(DistArchiveEntry {
        target: target.slug().to_string(),
        triple: triple.to_string(),
        format: ext.to_string(),
        path: archive_filename,
        size_bytes,
        sha256,
    })
}

#[allow(clippy::too_many_arguments)]
fn cmd_dist(
    out_dir: Option<PathBuf>,
    targets_raw: Option<String>,
    runtime_dir: Option<PathBuf>,
    arm64_runtime_dir: Option<PathBuf>,
    darwin_arm64_runtime_dir: Option<PathBuf>,
    darwin_amd64_runtime_dir: Option<PathBuf>,
    windows_runtime_dir: Option<PathBuf>,
    windows_arm64_runtime_dir: Option<PathBuf>,
    bin: Option<PathBuf>,
    skip_build: bool,
    archive: bool,
) -> Result<()> {
    let root = workspace_root();
    let out_dir = match out_dir {
        Some(p) if p.is_relative() => env::current_dir()
            .unwrap_or_else(|_| root.clone())
            .join(p),
        Some(p) => p,
        None => root.join(".tmp/dist"),
    };
    let (requested_targets, explicit_targets) = DistTarget::parse_list(targets_raw.as_deref())?;

    let mut runtime_dirs = BTreeMap::<DistTarget, PathBuf>::new();
    runtime_dirs.insert(
        DistTarget::LinuxAmd64,
        runtime_dir.unwrap_or_else(|| DistTarget::LinuxAmd64.default_runtime_dir(&root)),
    );
    runtime_dirs.insert(
        DistTarget::LinuxArm64,
        arm64_runtime_dir.unwrap_or_else(|| DistTarget::LinuxArm64.default_runtime_dir(&root)),
    );
    runtime_dirs.insert(
        DistTarget::DarwinArm64,
        darwin_arm64_runtime_dir
            .unwrap_or_else(|| DistTarget::DarwinArm64.default_runtime_dir(&root)),
    );
    runtime_dirs.insert(
        DistTarget::DarwinAmd64,
        darwin_amd64_runtime_dir
            .unwrap_or_else(|| DistTarget::DarwinAmd64.default_runtime_dir(&root)),
    );
    runtime_dirs.insert(
        DistTarget::WindowsAmd64,
        windows_runtime_dir.unwrap_or_else(|| DistTarget::WindowsAmd64.default_runtime_dir(&root)),
    );
    runtime_dirs.insert(
        DistTarget::WindowsArm64,
        windows_arm64_runtime_dir
            .unwrap_or_else(|| DistTarget::WindowsArm64.default_runtime_dir(&root)),
    );

    let linux_rt_dir = runtime_dirs[&DistTarget::LinuxAmd64].clone();
    let cargo_tmp = ensure_cargo_tmp_dir(&root)?;
    let target_root = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"));

    if out_dir.exists() {
        fs::remove_dir_all(&out_dir)
            .with_context(|| format!("clean {}", out_dir.display()))?;
    }
    fs::create_dir_all(&out_dir).with_context(|| format!("mkdir {}", out_dir.display()))?;

    let mut files = Vec::<DistFileEntry>::new();

    // 1. Archive 6-platform oskit-agent binaries (.tmp/runtime/agents)
    let agents_src = if linux_rt_dir.join("agents").is_dir() {
        linux_rt_dir.join("agents")
    } else {
        root.join(".tmp/agents")
    };
    let mut agent_entries: Vec<PathBuf> = fs::read_dir(&agents_src)
        .with_context(|| format!("readdir {}", agents_src.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("oskit-agent-"))
        })
        .collect();
    agent_entries.sort();
    if agent_entries.is_empty() {
        bail!("no oskit-agent-* binaries found in {}", agents_src.display());
    }
    for agent_path in &agent_entries {
        let fname = agent_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let target = AGENT_TARGETS
            .iter()
            .find(|&&(_, name)| name == fname)
            .map(|&(triple, _)| triple);
        record_dist_file(
            agent_path,
            &out_dir.join("agents").join(fname),
            &out_dir,
            "agent",
            target,
            0o755,
            &mut files,
        )?;
    }

    // 2. Archive dual-arch Linux LTS & mobile kernels (`.tmp/kernels` and `.tmp/runtime/share/kernels`)
    let kernels_src = root.join(".tmp/kernels");
    let runtime_kernels_src = linux_rt_dir.join("share/kernels");
    let mut discovered_kernels = BTreeMap::<String, PathBuf>::new();
    for dir in [&kernels_src, &runtime_kernels_src] {
        if !dir.is_dir() {
            continue;
        }
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n.starts_with("oskit-vmlinuz-"))
            })
            .collect();
        entries.sort();
        for kp in entries {
            if let Some(fname) = kp.file_name().and_then(|s| s.to_str()) {
                discovered_kernels.entry(fname.to_string()).or_insert(kp);
            }
        }
    }
    let mut kernel_images = Vec::<PathBuf>::new();
    let mut kernel_count = 0usize;
    for (fname, kp) in discovered_kernels {
        let arch_target = if fname.ends_with(".config") {
            None
        } else if fname.contains("aarch64") {
            kernel_images.push(kp.clone());
            Some("aarch64-linux")
        } else if fname.contains("x86_64") {
            kernel_images.push(kp.clone());
            Some("x86_64-linux")
        } else {
            None
        };
        record_dist_file(
            &kp,
            &out_dir.join("kernels").join(&fname),
            &out_dir,
            "kernel",
            arch_target,
            0o644,
            &mut files,
        )?;
        kernel_count += 1;
    }
    if kernel_count == 0 {
        eprintln!(
            "warning: no oskit-vmlinuz-* files found in {} or {}",
            kernels_src.display(),
            runtime_kernels_src.display()
        );
    }

    let tier2_src = linux_rt_dir.join("share/tier2");
    let ambrosia_src = linux_rt_dir.join("share/ambrosia.bin");

    // 3. Stage each requested host target (oskit binary + self-contained runtime tree)
    let mut packaged_targets = Vec::<(DistTarget, &'static str)>::new();
    for target in requested_targets {
        let rt_src = &runtime_dirs[&target];
        let maybe_bin = build_or_locate_oskit_bin(
            &root,
            &target_root,
            &cargo_tmp,
            target,
            rt_src,
            bin.as_deref(),
            skip_build,
        )?;

        let has_rt = rt_src.is_dir();
        if maybe_bin.is_none() || !has_rt {
            if explicit_targets {
                bail!(
                    "target {} is incomplete (oskit_bin_present={}, runtime_dir={} exists={})",
                    target.slug(),
                    maybe_bin.is_some(),
                    rt_src.display(),
                    has_rt
                );
            }
            eprintln!(
                "warning: skipping target {} (oskit_bin_present={}, runtime_dir={} exists={})",
                target.slug(),
                maybe_bin.is_some(),
                rt_src.display(),
                has_rt
            );
            continue;
        }

        let (oskit_bin_path, actual_triple) = maybe_bin.unwrap();
        let slug = target.slug();
        let exe = target.exe_name();
        let rt_dst_name = target.dist_runtime_dir_name();
        let rt_dst = out_dir.join(rt_dst_name);

        // 3a. Standalone bin/<slug>/oskit[.exe]
        record_dist_file(
            &oskit_bin_path,
            &out_dir.join("bin").join(slug).join(exe),
            &out_dir,
            "oskit-bin",
            Some(actual_triple),
            0o755,
            &mut files,
        )?;

        // 3b. Full runtime-<slug>/ tree
        let rt_count = copy_tree_recursive(
            rt_src,
            &rt_dst,
            &out_dir,
            rt_dst_name,
            Some(actual_triple),
            &mut files,
        )?;
        if rt_count == 0 {
            bail!("runtime directory for {} is empty: {}", slug, rt_src.display());
        }

        // 3c. Ensure runtime-<slug>/bin/oskit[.exe] matches the latest built oskit binary
        record_dist_file(
            &oskit_bin_path,
            &rt_dst.join("bin").join(exe),
            &out_dir,
            rt_dst_name,
            Some(actual_triple),
            0o755,
            &mut files,
        )?;

        // 3d. Ensure runtime-<slug> embeds latest 6 agents, dual kernels, ambrosia.bin, and required tier2 translator
        for agent_path in &agent_entries {
            let fname = agent_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            record_dist_file(
                agent_path,
                &rt_dst.join("agents").join(fname),
                &out_dir,
                rt_dst_name,
                Some(actual_triple),
                0o755,
                &mut files,
            )?;
        }
        let agents_manifest = agents_src.join("manifest.json");
        if agents_manifest.is_file() {
            record_dist_file(
                &agents_manifest,
                &rt_dst.join("agents/manifest.json"),
                &out_dir,
                rt_dst_name,
                Some(actual_triple),
                0o644,
                &mut files,
            )?;
        }
        for kp in &kernel_images {
            let fname = kp.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            record_dist_file(
                kp,
                &rt_dst.join("share/kernels").join(fname),
                &out_dir,
                rt_dst_name,
                Some(actual_triple),
                0o644,
                &mut files,
            )?;
        }
        if ambrosia_src.is_file() {
            record_dist_file(
                &ambrosia_src,
                &rt_dst.join("share/ambrosia.bin"),
                &out_dir,
                rt_dst_name,
                Some(actual_triple),
                0o644,
                &mut files,
            )?;
        }
        for translator in target.required_tier2_translators() {
            let src_t = tier2_src.join(translator);
            if src_t.is_file() {
                record_dist_file(
                    &src_t,
                    &rt_dst.join("share/tier2").join(translator),
                    &out_dir,
                    rt_dst_name,
                    Some(actual_triple),
                    0o755,
                    &mut files,
                )?;
            }
        }

        packaged_targets.push((target, actual_triple));
    }

    if packaged_targets.is_empty() {
        bail!("no host targets were packaged; ensure runtime directories and binaries exist");
    }

    // 4. Emit compressed self-contained runtime archives for each packaged host target
    let version = env!("CARGO_PKG_VERSION").to_string();
    let mut archives = Vec::<DistArchiveEntry>::new();
    if archive {
        for &(target, actual_triple) in &packaged_targets {
            let entry = package_runtime_archive(&out_dir, target, actual_triple, &version)?;
            files.push(DistFileEntry {
                path: entry.path.clone(),
                category: "archive".to_string(),
                target: Some(actual_triple.to_string()),
                size_bytes: entry.size_bytes,
                sha256: entry.sha256.clone(),
            });
            archives.push(entry);
        }
    }

    // 5. Compute totals and write dist-manifest.json
    let mut category_bytes = BTreeMap::<String, u64>::new();
    let mut total_bytes = 0u64;
    for f in &files {
        total_bytes = total_bytes.saturating_add(f.size_bytes);
        *category_bytes.entry(f.category.clone()).or_insert(0) += f.size_bytes;
    }
    let generated_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let manifest = DistManifest {
        version: version.clone(),
        generated_at_unix,
        targets: packaged_targets
            .iter()
            .map(|(t, _)| t.slug().to_string())
            .collect(),
        total_files: files.len(),
        total_bytes,
        category_bytes,
        archives,
        files,
    };
    let manifest_path = out_dir.join("dist-manifest.json");
    fs::write(&manifest_path, serde_json::to_vec_pretty(&manifest)?)
        .with_context(|| format!("write {}", manifest_path.display()))?;

    println!(
        "archived {} files ({} bytes) across {} host target(s) into {}",
        manifest.total_files,
        manifest.total_bytes,
        manifest.targets.len(),
        out_dir.display()
    );
    for (cat, bytes) in &manifest.category_bytes {
        println!("  {cat:<22} {bytes} bytes");
    }
    println!("manifest: {}", manifest_path.display());

    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::BuildKernels { arch } => cmd_build_kernels(arch),
        Commands::BuildAgents { release, output } => cmd_build_agents(release, output),
        Commands::BuildQemu { platform } => cmd_build_qemu(platform),
        Commands::CollectFirmware { output } => cmd_collect_firmware(output),
        Commands::BuildLinuxBase {
            arch,
            output,
            size_gb,
            agent,
            kernel,
            modules_dir,
            alpine_image,
            skip_packages,
        } => cmd_build_linux_base(
            arch,
            output,
            size_gb,
            agent,
            kernel,
            modules_dir,
            alpine_image,
            skip_packages,
        ),
        Commands::Dist {
            out_dir,
            targets,
            runtime_dir,
            arm64_runtime_dir,
            darwin_arm64_runtime_dir,
            darwin_amd64_runtime_dir,
            windows_runtime_dir,
            windows_arm64_runtime_dir,
            bin,
            skip_build,
            archive,
        } => cmd_dist(
            out_dir,
            targets,
            runtime_dir,
            arm64_runtime_dir,
            darwin_arm64_runtime_dir,
            darwin_amd64_runtime_dir,
            windows_runtime_dir,
            windows_arm64_runtime_dir,
            bin,
            skip_build,
            archive,
        ),
    }
}
