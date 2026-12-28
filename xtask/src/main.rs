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

const ALPINE_FALLBACK_URL: &str =
    "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/alpine-minirootfs-3.21.3-x86_64.tar.gz";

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
    /// Build a rootless Direct-Kernel Linux amd64 base image (vmlinuz, base.raw, vm.config.json)
    BuildLinuxBase {
        /// Output directory for vmlinuz, base.raw, vm.config.json, and rootfs staging
        #[arg(long)]
        output: Option<PathBuf>,
        /// Virtual disk size in GiB
        #[arg(long, default_value_t = 4)]
        size_gb: u64,
        /// Path to static oskit-agent-linux-amd64 binary
        #[arg(long)]
        agent: Option<PathBuf>,
        /// Path to Linux kernel image (bzImage)
        #[arg(long)]
        kernel: Option<PathBuf>,
        /// Path to host kernel modules directory (/lib/modules/<kver>)
        #[arg(long)]
        modules_dir: Option<PathBuf>,
        /// Docker Alpine image to export rootfs from
        #[arg(long, default_value = "alpine:latest")]
        alpine_image: String,
        /// Skip installing extra Alpine packages (bash, curl, fio, iproute2)
        #[arg(long)]
        skip_packages: bool,
    },
    /// Package oskit, oskit-qemu-*, firmware, and 6-platform agents into a runtime archive
    Dist {
        /// Output directory for the archive and .sha256 checksum
        #[arg(long)]
        output: Option<PathBuf>,
        /// Runtime staging directory containing bin/, share/firmware/, and agents/
        #[arg(long)]
        runtime_dir: Option<PathBuf>,
        /// Explicit path to the oskit main binary
        #[arg(long)]
        bin: Option<PathBuf>,
    },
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

#[derive(Serialize)]
struct DistManifest {
    version: String,
    host_os: String,
    host_arch: String,
    files: Vec<FileEntry>,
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
    for &(dest_name, candidates) in groups {
        let Some(src) = candidates.iter().map(Path::new).find(|p| p.is_file()) else {
            continue;
        };
        let dst = out_dir.join(dest_name);
        copy_file_with_mode(src, &dst, 0o644)?;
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

fn populate_alpine_rootfs(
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
        let cname = format!("oskit-alpine-base-{}-{stamp}", std::process::id());
        let mut exported = false;

        if !skip_packages {
            let guard = ContainerGuard::new(cname.clone());
            let pkg_cmd = format!(
                "apk add --no-cache {} && rm -rf /var/cache/apk/*",
                DEFAULT_LINUX_PACKAGES.join(" ")
            );
            eprintln!("preparing Alpine rootfs with packages ({})...", DEFAULT_LINUX_PACKAGES.join(", "));
            let run_res = Command::new("docker")
                .args(["run", "--name", &cname, alpine_image, "sh", "-c", &pkg_cmd])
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
            let bare_name = format!("oskit-alpine-bare-{}-{stamp}", std::process::id());
            let guard = ContainerGuard::new(bare_name.clone());
            eprintln!("exporting bare Alpine rootfs from {alpine_image}...");
            let created = Command::new("docker")
                .args(["create", "--name", &bare_name, alpine_image])
                .stdout(Stdio::null())
                .status();
            if let Ok(status) = created {
                if status.success() {
                    export_docker_container(&bare_name, rootfs_dir)?;
                    exported = true;
                }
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
    let cache_dir = output_dir.join(".cache");
    fs::create_dir_all(&cache_dir).with_context(|| format!("mkdir {}", cache_dir.display()))?;
    let tarball = cache_dir.join("alpine-minirootfs-x86_64.tar.gz");
    if !tarball.is_file() {
        eprintln!("downloading fallback {ALPINE_FALLBACK_URL}...");
        ensure_success(
            Command::new("curl")
                .args(["-fsSL", "-o"])
                .arg(&tarball)
                .arg(ALPINE_FALLBACK_URL),
            "curl alpine-minirootfs",
        )?;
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

fn write_oskit_init(rootfs_dir: &Path, kver: &str, size_gb: u64) -> Result<()> {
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

    let init_script = r#"#!/bin/sh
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

# Load VirtIO networking and vsock modules in resolved dependency order.
if [ -f /etc/oskit/modules.load ]; then
    while IFS= read -r mod; do
        [ -n "$mod" ] && [ -f "$mod" ] && insmod "$mod" 2>/dev/null || true
    done < /etc/oskit/modules.load
fi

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
"#;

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
        format!("OSKIT_ARCH=amd64\nOSKIT_KERNEL={kver}\nOSKIT_DISK_GB={size_gb}\n"),
    )?;
    let _ = fs::remove_dir_all(rootfs_dir.join("var/cache/apk"));
    fs::create_dir_all(rootfs_dir.join("var/cache/apk"))?;
    Ok(())
}

fn find_default_agent(root: &Path) -> Result<PathBuf> {
    let candidates = [
        root.join(".tmp/runtime/agents/oskit-agent-linux-amd64"),
        root.join(".tmp/agents/oskit-agent-linux-amd64"),
    ];
    for c in candidates {
        if c.is_file() {
            return Ok(c);
        }
    }
    bail!(
        "oskit-agent-linux-amd64 not found (checked .tmp/runtime/agents and .tmp/agents); pass --agent or run cargo xtask build-agents"
    )
}

fn find_default_kernel(kver: &str) -> Result<PathBuf> {
    let candidates = [
        PathBuf::from("/boot/vmlinuz-linux"),
        PathBuf::from(format!("/boot/vmlinuz-{kver}")),
        PathBuf::from("/boot/vmlinuz"),
    ];
    for c in candidates {
        if c.is_file() {
            return Ok(c);
        }
    }
    bail!("no readable Linux kernel image found under /boot; pass --kernel")
}

fn cmd_build_linux_base(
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
    let out_dir = output.unwrap_or_else(|| root.join(".tmp/base-linux-amd64"));
    fs::create_dir_all(&out_dir).with_context(|| format!("mkdir {}", out_dir.display()))?;

    let kver_host = host_kernel_release()?;
    let agent_path = match agent {
        Some(p) => p,
        None => find_default_agent(&root)?,
    };
    if !agent_path.is_file() {
        bail!("agent binary not found: {}", agent_path.display());
    }
    let kernel_path = match kernel {
        Some(p) => p,
        None => find_default_kernel(&kver_host)?,
    };
    if !kernel_path.is_file() {
        bail!("kernel image not found: {}", kernel_path.display());
    }
    let modules_dir = modules_dir.unwrap_or_else(|| PathBuf::from(format!("/lib/modules/{kver_host}")));
    if !modules_dir.is_dir() {
        bail!("modules directory not found: {}", modules_dir.display());
    }

    let rootfs_dir = out_dir.join("rootfs");
    populate_alpine_rootfs(&out_dir, &rootfs_dir, &alpine_image, skip_packages)?;

    // Inject static oskit-agent binary.
    let agent_dst = rootfs_dir.join("usr/local/bin/oskit-agent");
    copy_file_with_mode(&agent_path, &agent_dst, 0o755)?;

    // Decompress and install VirtIO net/vsock kernel modules in dependency order.
    let (kver, loaded_modules) = install_kernel_modules(&rootfs_dir, &modules_dir)?;

    // Write fast /sbin/oskit-init and metadata.
    write_oskit_init(&rootfs_dir, &kver, size_gb)?;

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
    labels.insert("io.oskit.agent".to_string(), "oskit-agent-linux-amd64".to_string());
    labels.insert("io.oskit.modules".to_string(), loaded_modules.len().to_string());

    let vm_cfg = VmImageConfig {
        os: "linux".to_string(),
        architecture: "amd64".to_string(),
        boot: VmBootConfig {
            mode: "direct-kernel",
            machine: "q35".to_string(),
            kernel_filename: "vmlinuz".to_string(),
            initrd_filename: None,
            cmdline: "console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/sbin/oskit-init quiet loglevel=3 random.trust_cpu=on".to_string(),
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
            created_by: format!("xtask build-linux-base ({alpine_image}, kernel {kver})"),
            empty_layer: false,
        }],
    };
    let cfg_path = out_dir.join("vm.config.json");
    fs::write(&cfg_path, serde_json::to_vec_pretty(&vm_cfg)?)
        .with_context(|| format!("write {}", cfg_path.display()))?;

    println!("built Linux base image in {}", out_dir.display());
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

fn copy_dir_files(
    src_dir: &Path,
    dst_dir: &Path,
    rel_prefix: &str,
    predicate: impl Fn(&str) -> bool,
    mode: u32,
    files_out: &mut Vec<FileEntry>,
) -> Result<usize> {
    if !src_dir.is_dir() {
        return Ok(0);
    }
    let mut names: Vec<PathBuf> = fs::read_dir(src_dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .collect();
    names.sort();

    let mut count = 0usize;
    for path in names {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        if !predicate(&fname) {
            continue;
        }
        let dst = dst_dir.join(&fname);
        copy_file_with_mode(&path, &dst, mode)?;
        let (size_bytes, sha256) = sha256_file(&dst)?;
        files_out.push(FileEntry {
            name: format!("{rel_prefix}/{fname}"),
            target: None,
            size_bytes,
            sha256,
        });
        count += 1;
    }
    Ok(count)
}

fn cmd_dist(
    output: Option<PathBuf>,
    runtime_dir: Option<PathBuf>,
    bin: Option<PathBuf>,
) -> Result<()> {
    let root = workspace_root();
    let out_dir = output.unwrap_or_else(|| root.join("dist"));
    let runtime_dir = runtime_dir.unwrap_or_else(|| root.join(".tmp/runtime"));
    fs::create_dir_all(&out_dir).with_context(|| format!("mkdir {}", out_dir.display()))?;

    let oskit_bin = find_oskit_bin(&root, bin)?;
    let version = env!("CARGO_PKG_VERSION");
    let bundle_name = format!(
        "oskit-runtime-{}-{}-{version}",
        env::consts::OS,
        env::consts::ARCH
    );

    let stage_parent = out_dir.join(".oskit-dist-stage");
    if stage_parent.exists() {
        fs::remove_dir_all(&stage_parent)?;
    }
    let stage_root = stage_parent.join(&bundle_name);
    fs::create_dir_all(stage_root.join("bin"))?;

    let result = (|| -> Result<()> {
        let mut files = Vec::new();

        // 1. oskit main binary
        let oskit_fname = oskit_bin
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("oskit")
            .to_string();
        let oskit_dst = stage_root.join("bin").join(&oskit_fname);
        copy_file_with_mode(&oskit_bin, &oskit_dst, 0o755)?;
        let (size_bytes, sha256) = sha256_file(&oskit_dst)?;
        files.push(FileEntry {
            name: format!("bin/{oskit_fname}"),
            target: None,
            size_bytes,
            sha256,
        });

        // 2. oskit-qemu-* binaries
        let qemu_count = copy_dir_files(
            &runtime_dir.join("bin"),
            &stage_root.join("bin"),
            "bin",
            |n| n.starts_with("oskit-qemu-"),
            0o755,
            &mut files,
        )?;
        if qemu_count == 0 {
            eprintln!(
                "warning: no oskit-qemu-* binaries found in {}",
                runtime_dir.join("bin").display()
            );
        }

        // 3. UEFI firmware files
        let fw_count = copy_dir_files(
            &runtime_dir.join("share/firmware"),
            &stage_root.join("share/firmware"),
            "share/firmware",
            |_| true,
            0o644,
            &mut files,
        )?;
        if fw_count == 0 {
            eprintln!(
                "warning: no firmware files found in {}",
                runtime_dir.join("share/firmware").display()
            );
        }

        // 4. 6-platform oskit-agent binaries (prefer runtime_dir/agents, fallback .tmp/agents)
        let agents_src = if runtime_dir.join("agents").is_dir() {
            runtime_dir.join("agents")
        } else {
            root.join(".tmp/agents")
        };
        let agent_count = copy_dir_files(
            &agents_src,
            &stage_root.join("agents"),
            "agents",
            |n| n.starts_with("oskit-agent-"),
            0o755,
            &mut files,
        )?;
        if agent_count == 0 {
            bail!(
                "no oskit-agent-* binaries found in {} (run cargo xtask build-agents)",
                agents_src.display()
            );
        }
        let manifest_src = agents_src.join("manifest.json");
        if manifest_src.is_file() {
            let dst = stage_root.join("agents/manifest.json");
            copy_file_with_mode(&manifest_src, &dst, 0o644)?;
        }

        let manifest = DistManifest {
            version: version.to_string(),
            host_os: env::consts::OS.to_string(),
            host_arch: env::consts::ARCH.to_string(),
            files,
        };
        fs::write(
            stage_root.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest)?,
        )?;

        let archive_name = format!("{bundle_name}.tar.gz");
        let archive_path = out_dir.join(&archive_name);
        ensure_success(
            Command::new("tar")
                .args(["-czf"])
                .arg(&archive_path)
                .args(["-C"])
                .arg(&stage_parent)
                .arg(&bundle_name),
            "tar -czf",
        )?;

        let (archive_size, archive_sha) = sha256_file(&archive_path)?;
        let sha_path = out_dir.join(format!("{archive_name}.sha256"));
        fs::write(&sha_path, format!("{archive_sha}  {archive_name}\n"))
            .with_context(|| format!("write {}", sha_path.display()))?;

        println!(
            "packaged {} ({} bytes, sha256:{})",
            archive_path.display(),
            archive_size,
            archive_sha
        );
        println!("checksum: {}", sha_path.display());
        Ok(())
    })();

    let _ = fs::remove_dir_all(&stage_parent);
    result
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::BuildAgents { release, output } => cmd_build_agents(release, output),
        Commands::BuildQemu { platform } => cmd_build_qemu(platform),
        Commands::CollectFirmware { output } => cmd_collect_firmware(output),
        Commands::BuildLinuxBase {
            output,
            size_gb,
            agent,
            kernel,
            modules_dir,
            alpine_image,
            skip_packages,
        } => cmd_build_linux_base(
            output,
            size_gb,
            agent,
            kernel,
            modules_dir,
            alpine_image,
            skip_packages,
        ),
        Commands::Dist {
            output,
            runtime_dir,
            bin,
        } => cmd_dist(output, runtime_dir, bin),
    }
}
