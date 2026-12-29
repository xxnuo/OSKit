//! Automated base-image bootstrap workspace planners for Windows (`amd64` / `arm64`),
//! macOS `amd64` (QEMU `q35` + OpenCore), and macOS `arm64` (`AppleVzMacDriver`).

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::chunker::SparseWriter;
use crate::error::{ImageError, Result};
use crate::fat_seed::{
    DEFAULT_MIN_DISK_BYTES, FatSeedOptions, FatSeedReport, PartitionScheme, SeedEntry,
    build_fat32_seed_image, build_iso9660_joliet_seed_image, write_bytes_atomic,
};
use crate::macrecovery::{
    ChunklistReport, OpenCoreOpts, discover_cached_opencore_x64_dir,
    generate_macos_agent_launchdaemon_plist, generate_opencore_config_plist,
    verify_apple_chunklist, xml_escape,
};
use crate::reference::normalize_arch;

/// Official Fedora stable `virtio-win.iso` download URL.
pub const DEFAULT_VIRTIO_WIN_ISO_URL: &str =
    "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso";
/// Default sparse base disk size for Windows guests (`64 GiB`).
pub const DEFAULT_WINDOWS_DISK_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Default sparse base disk size for macOS guests (`80 GiB`).
pub const DEFAULT_MACOS_DISK_BYTES: u64 = 80 * 1024 * 1024 * 1024;

/// Inputs for [`prepare_windows_bootstrap`].
#[derive(Debug, Clone)]
pub struct WindowsBootstrapOpts {
    /// Target architecture (`"amd64"` or `"arm64"`, aliases normalized).
    pub arch: String,
    /// Output directory where `base.raw`, templates, and `autounattend-seed.raw` are created.
    pub work_dir: PathBuf,
    /// Optional path to the Windows installation ISO.
    pub install_iso: Option<PathBuf>,
    /// Optional path to `virtio-win.iso`.
    pub virtio_win_iso: Option<PathBuf>,
    /// Optional prebuilt `oskit-agent-windows-{amd64,arm64}.exe` embedded into the seed disk.
    pub agent_binary: Option<PathBuf>,
    /// Optional directory containing custom `autounattend.{arch}.xml` / `autounattend.xml` and/or `setup-oskit-agent.ps1`.
    pub template_dir: Option<PathBuf>,
    /// Virtual disk size for sparse `base.raw` (`0` uses [`DEFAULT_WINDOWS_DISK_BYTES`]).
    pub disk_size_bytes: u64,
    /// FAT32 volume label for `autounattend-seed.raw` (default `"OEMDRV"`).
    pub volume_label: String,
    /// Power off the guest gracefully (`shutdown /s /t 5`) once first-logon setup completes.
    pub shutdown_when_done: bool,
    /// Administrator password injected into `Autounattend.xml` (default `"oskit"`).
    pub admin_password: String,
}

impl WindowsBootstrapOpts {
    /// Creates default Windows bootstrap options for `arch` and `work_dir`.
    pub fn new(arch: impl Into<String>, work_dir: impl Into<PathBuf>) -> Self {
        Self {
            arch: arch.into(),
            work_dir: work_dir.into(),
            install_iso: None,
            virtio_win_iso: None,
            agent_binary: None,
            template_dir: None,
            disk_size_bytes: DEFAULT_WINDOWS_DISK_BYTES,
            volume_label: "OEMDRV".to_string(),
            shutdown_when_done: true,
            admin_password: "oskit".to_string(),
        }
    }
}

/// Generated Windows unattended bootstrap workspace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsBootstrapWorkspace {
    pub arch: String,
    pub work_dir: PathBuf,
    pub base_raw_path: PathBuf,
    pub disk_size_bytes: u64,
    pub install_iso: Option<PathBuf>,
    pub virtio_win_iso: Option<PathBuf>,
    pub virtio_win_download_url: String,
    pub agent_binary_included: bool,
    pub autounattend_path: PathBuf,
    pub setup_script_path: PathBuf,
    pub seed_image_path: PathBuf,
    #[serde(default)]
    pub seed_iso_path: PathBuf,
    pub seed_report: FatSeedReport,
}

/// Inputs for [`prepare_macos_amd64_bootstrap`].
#[derive(Debug, Clone)]
pub struct MacosAmd64BootstrapOpts {
    /// Output directory for `base.raw`, `opencore-esp.raw`, and `oskit-agent-seed.raw`.
    pub work_dir: PathBuf,
    /// Virtual disk size for sparse `base.raw` (`0` uses [`DEFAULT_MACOS_DISK_BYTES`]).
    pub disk_size_bytes: u64,
    /// Optional path to `BaseSystem.dmg`.
    pub base_system_dmg: Option<PathBuf>,
    /// Optional path to `BaseSystem.chunklist`.
    pub base_system_chunklist: Option<PathBuf>,
    /// Verify `BaseSystem.dmg` against `BaseSystem.chunklist` when both are provided.
    pub verify_chunklist: bool,
    /// OpenCore `config.plist` generation parameters.
    pub opencore_opts: OpenCoreOpts,
    /// Optional user-supplied OpenCore tree merged into the generated GPT+ESP image.
    pub opencore_overlay_dir: Option<PathBuf>,
    /// Optional prebuilt `oskit-agent` Mach-O (`x86_64`) embedded into `oskit-agent-seed.raw`.
    pub agent_binary: Option<PathBuf>,
    /// Target macOS recovery preset label (default `"sequoia"`).
    pub recovery_preset: Option<String>,
}

impl MacosAmd64BootstrapOpts {
    /// Creates default macOS `amd64` bootstrap options for `work_dir`.
    pub fn new(work_dir: impl Into<PathBuf>) -> Self {
        Self {
            work_dir: work_dir.into(),
            disk_size_bytes: DEFAULT_MACOS_DISK_BYTES,
            base_system_dmg: None,
            base_system_chunklist: None,
            verify_chunklist: true,
            opencore_opts: OpenCoreOpts::default(),
            opencore_overlay_dir: None,
            agent_binary: None,
            recovery_preset: Some("sequoia".to_string()),
        }
    }
}

/// Generated macOS `amd64` bootstrap workspace (QEMU `q35` + OpenCore GPT+ESP).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacosAmd64BootstrapWorkspace {
    pub work_dir: PathBuf,
    pub recovery_preset: String,
    pub base_raw_path: PathBuf,
    pub disk_size_bytes: u64,
    pub opencore_config_path: PathBuf,
    pub opencore_esp_path: PathBuf,
    pub opencore_esp_report: FatSeedReport,
    pub agent_seed_path: PathBuf,
    pub agent_seed_report: FatSeedReport,
    pub agent_binary_included: bool,
    pub base_system_dmg: Option<PathBuf>,
    pub base_system_chunklist: Option<PathBuf>,
    pub chunklist_report: Option<ChunklistReport>,
}

/// Inputs for [`prepare_macos_arm64_bootstrap`].
#[derive(Debug, Clone)]
pub struct MacosArm64BootstrapOpts {
    /// Output directory for `AppleVzMacDriver` bootstrap artifacts.
    pub work_dir: PathBuf,
    /// Virtual disk size for sparse `base.raw` (`0` uses [`DEFAULT_MACOS_DISK_BYTES`]).
    pub disk_size_bytes: u64,
    /// Optional local Apple Silicon restore `.ipsw` path.
    pub ipsw_path: Option<PathBuf>,
    /// Optional prebuilt `oskit-agent` Mach-O (`arm64`) embedded into `oskit-agent-seed.raw`.
    pub agent_binary: Option<PathBuf>,
    /// Target macOS release label (default `"sequoia"`).
    pub recovery_preset: Option<String>,
}

impl MacosArm64BootstrapOpts {
    /// Creates default macOS `arm64` bootstrap options for `work_dir`.
    pub fn new(work_dir: impl Into<PathBuf>) -> Self {
        Self {
            work_dir: work_dir.into(),
            disk_size_bytes: DEFAULT_MACOS_DISK_BYTES,
            ipsw_path: None,
            agent_binary: None,
            recovery_preset: Some("sequoia".to_string()),
        }
    }
}

/// Generated macOS `arm64` bootstrap workspace (`AppleVzMacDriver`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacosArm64BootstrapWorkspace {
    pub work_dir: PathBuf,
    pub recovery_preset: String,
    pub base_raw_path: PathBuf,
    pub disk_size_bytes: u64,
    pub auxiliary_img_path: PathBuf,
    pub hardware_model_path: PathBuf,
    pub machine_id_path: PathBuf,
    pub ipsw_path: Option<PathBuf>,
    pub agent_seed_path: PathBuf,
    pub agent_seed_report: FatSeedReport,
    pub agent_binary_included: bool,
}

/// Streams Fedora's official stable `virtio-win.iso` (or an override URL) to `dest_path`.
pub async fn download_virtio_win_iso(dest_path: &Path, url: Option<&str>) -> Result<PathBuf> {
    let target_url = url.unwrap_or(DEFAULT_VIRTIO_WIN_ISO_URL);
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let client = reqwest::Client::new();
    let resp = client.get(target_url).send().await?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(ImageError::RegistryHttp {
            status: status.as_u16(),
            url: target_url.to_string(),
            body,
        });
    }

    let tmp = dest_path.with_extension(format!("part-{}", Uuid::new_v4()));
    let mut out = File::create(&tmp)?;
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e.into());
            }
        };
        if let Err(e) = out.write_all(&chunk) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
    }
    if let Err(e) = out.sync_all() {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    drop(out);
    fs::rename(&tmp, dest_path)?;
    Ok(dest_path.to_path_buf())
}

/// Prepares a Windows unattended installation workspace (`base.raw` + `autounattend-seed.raw`).
pub fn prepare_windows_bootstrap(
    opts: &WindowsBootstrapOpts,
) -> Result<WindowsBootstrapWorkspace> {
    let arch = normalize_arch(&opts.arch);
    if arch != "amd64" && arch != "arm64" {
        return Err(ImageError::InvalidPlatform(format!(
            "windows bootstrap supports amd64/arm64, got '{arch}'"
        )));
    }
    let disk_size_bytes = if opts.disk_size_bytes == 0 {
        DEFAULT_WINDOWS_DISK_BYTES
    } else {
        opts.disk_size_bytes
    };

    fs::create_dir_all(&opts.work_dir)?;
    let base_raw_path = opts.work_dir.join("base.raw");
    SparseWriter::create(&base_raw_path, disk_size_bytes)?.sync_all()?;

    let autounattend_xml = load_or_render_autounattend(&arch, opts)?;
    let setup_ps1 = load_or_render_windows_setup_script(opts)?;

    let autounattend_path = opts.work_dir.join("Autounattend.xml");
    let setup_script_path = opts.work_dir.join("setup-oskit-agent.ps1");
    write_bytes_atomic(&autounattend_path, autounattend_xml.as_bytes())?;
    write_bytes_atomic(&setup_script_path, setup_ps1.as_bytes())?;

    let mut seed_entries = vec![
        SeedEntry::bytes("Autounattend.xml", autounattend_xml.into_bytes()),
        SeedEntry::bytes("setup-oskit-agent.ps1", setup_ps1.into_bytes()),
    ];
    let mut agent_binary_included = false;
    if let Some(agent_path) = &opts.agent_binary {
        if !agent_path.exists() {
            return Err(ImageError::ContextPathNotFound(agent_path.clone()));
        }
        seed_entries.push(SeedEntry::file("oskit-agent.exe", agent_path.clone()));
        agent_binary_included = true;
    }

    let seed_image_path = opts.work_dir.join("autounattend-seed.raw");
    let seed_opts = FatSeedOptions {
        scheme: PartitionScheme::SuperfloppyOrMbr,
        volume_label: opts.volume_label.clone(),
        min_size_bytes: DEFAULT_MIN_DISK_BYTES,
        ..Default::default()
    };
    let seed_report = build_fat32_seed_image(&seed_image_path, &seed_entries, &seed_opts)?;
    let seed_iso_path = opts.work_dir.join("autounattend-seed.iso");
    let _ = build_iso9660_joliet_seed_image(&seed_iso_path, &seed_entries, &opts.volume_label)?;

    Ok(WindowsBootstrapWorkspace {
        arch,
        work_dir: opts.work_dir.clone(),
        base_raw_path,
        disk_size_bytes,
        install_iso: opts.install_iso.clone(),
        virtio_win_iso: opts.virtio_win_iso.clone(),
        virtio_win_download_url: DEFAULT_VIRTIO_WIN_ISO_URL.to_string(),
        agent_binary_included,
        autounattend_path,
        setup_script_path,
        seed_image_path,
        seed_iso_path,
        seed_report,
    })
}

/// Prepares a macOS `amd64` bootstrap workspace (`base.raw`, GPT+ESP `opencore-esp.raw`,
/// and `oskit-agent-seed.raw`).
pub fn prepare_macos_amd64_bootstrap(
    opts: &MacosAmd64BootstrapOpts,
) -> Result<MacosAmd64BootstrapWorkspace> {
    let disk_size_bytes = if opts.disk_size_bytes == 0 {
        DEFAULT_MACOS_DISK_BYTES
    } else {
        opts.disk_size_bytes
    };
    let preset = opts
        .recovery_preset
        .clone()
        .unwrap_or_else(|| "sequoia".to_string());

    let chunklist_report = match (
        opts.verify_chunklist,
        &opts.base_system_dmg,
        &opts.base_system_chunklist,
    ) {
        (true, Some(dmg), Some(cl)) => Some(verify_apple_chunklist(dmg, cl)?),
        _ => None,
    };

    fs::create_dir_all(&opts.work_dir)?;
    let base_raw_path = opts.work_dir.join("base.raw");
    SparseWriter::create(&base_raw_path, disk_size_bytes)?.sync_all()?;

    let mut oc_opts = opts.opencore_opts.clone();
    let mut overlay_entries = Vec::new();
    let mut seen_paths = HashSet::new();
    let effective_overlay = opts
        .opencore_overlay_dir
        .clone()
        .or_else(discover_cached_opencore_x64_dir);
    if let Some(ref overlay_dir) = effective_overlay {
        if !overlay_dir.is_dir() {
            return Err(ImageError::ContextPathNotFound(overlay_dir.clone()));
        }
        collect_overlay_entries(
            overlay_dir,
            overlay_dir,
            &mut overlay_entries,
            &mut seen_paths,
            &mut oc_opts,
        )?;
    }

    let config_plist = generate_opencore_config_plist(&oc_opts);
    let opencore_config_path = opts.work_dir.join("config.plist");
    write_bytes_atomic(&opencore_config_path, config_plist.as_bytes())?;

    let mut esp_entries = vec![SeedEntry::bytes(
        "EFI/OC/config.plist",
        config_plist.into_bytes(),
    )];
    let config_key = "efi/oc/config.plist".to_string();
    for entry in overlay_entries {
        let lower = entry.path.to_ascii_lowercase();
        if lower == config_key
            || lower == "efi/oskit/oskit-agent"
            || lower == "efi/oskit/run.sh"
        {
            continue;
        }
        esp_entries.push(entry);
    }
    let mut extra_tar_partition = None;
    if let Some(ref agent_path) = opts.agent_binary {
        if !agent_path.exists() {
            return Err(ImageError::ContextPathNotFound(agent_path.clone()));
        }
        let run_sh_bytes = generate_macos_esp_autorun_script().into_bytes();
        esp_entries.push(SeedEntry::file("EFI/OSKIT/oskit-agent", agent_path.clone()));
        esp_entries.push(SeedEntry::bytes("EFI/OSKIT/run.sh", run_sh_bytes.clone()));
        extra_tar_partition = Some(build_macos_agent_ustar(agent_path, &run_sh_bytes)?);
    }

    let opencore_esp_path = opts.work_dir.join("opencore-esp.raw");
    let esp_opts = FatSeedOptions {
        scheme: PartitionScheme::GptEsp,
        volume_label: "EFI".to_string(),
        min_size_bytes: DEFAULT_MIN_DISK_BYTES,
        extra_gpt_partition: extra_tar_partition,
        ..Default::default()
    };
    let opencore_esp_report = build_fat32_seed_image(&opencore_esp_path, &esp_entries, &esp_opts)?;

    let agent_seed_path = opts.work_dir.join("oskit-agent-seed.raw");
    let (agent_seed_report, agent_binary_included) =
        build_macos_agent_seed(&agent_seed_path, opts.agent_binary.as_deref())?;

    Ok(MacosAmd64BootstrapWorkspace {
        work_dir: opts.work_dir.clone(),
        recovery_preset: preset,
        base_raw_path,
        disk_size_bytes,
        opencore_config_path,
        opencore_esp_path,
        opencore_esp_report,
        agent_seed_path,
        agent_seed_report,
        agent_binary_included,
        base_system_dmg: opts.base_system_dmg.clone(),
        base_system_chunklist: opts.base_system_chunklist.clone(),
        chunklist_report,
    })
}

/// Prepares a macOS `arm64` bootstrap workspace for `AppleVzMacDriver`.
pub fn prepare_macos_arm64_bootstrap(
    opts: &MacosArm64BootstrapOpts,
) -> Result<MacosArm64BootstrapWorkspace> {
    let disk_size_bytes = if opts.disk_size_bytes == 0 {
        DEFAULT_MACOS_DISK_BYTES
    } else {
        opts.disk_size_bytes
    };
    let preset = opts
        .recovery_preset
        .clone()
        .unwrap_or_else(|| "sequoia".to_string());

    fs::create_dir_all(&opts.work_dir)?;
    let base_raw_path = opts.work_dir.join("base.raw");
    SparseWriter::create(&base_raw_path, disk_size_bytes)?.sync_all()?;

    let auxiliary_img_path = opts.work_dir.join("auxiliary.img");
    let hardware_model_path = opts.work_dir.join("hardware_model.bin");
    let machine_id_path = opts.work_dir.join("machine_id.bin");

    let agent_seed_path = opts.work_dir.join("oskit-agent-seed.raw");
    let (agent_seed_report, agent_binary_included) =
        build_macos_agent_seed(&agent_seed_path, opts.agent_binary.as_deref())?;

    Ok(MacosArm64BootstrapWorkspace {
        work_dir: opts.work_dir.clone(),
        recovery_preset: preset,
        base_raw_path,
        disk_size_bytes,
        auxiliary_img_path,
        hardware_model_path,
        machine_id_path,
        ipsw_path: opts.ipsw_path.clone(),
        agent_seed_path,
        agent_seed_report,
        agent_binary_included,
    })
}

/// Generates the headless recovery auto-launch script (`EFI/OSKIT/run.sh` & `oskit/run.sh`) embedded in `opencore-esp.raw`.
pub fn generate_macos_esp_autorun_script() -> String {
    r#"#!/bin/sh
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

/bin/mkdir /tmp/.okl 2>/dev/null || exit 0
cd /tmp || exit 1
exec >>/var/log/oskit-agent.log 2>&1

/sbin/mount -uw / 2>/dev/null || true
/bin/mkdir -p /workspace /usr/local/bin 2>/dev/null || true
/sbin/ifconfig lo0 127.0.0.1 up 2>/dev/null || true
/usr/sbin/sysctl -w net.vsock.recvspace=262144 net.vsock.sendspace=2097152 >/dev/null 2>&1 || true
ulimit -n 65536 2>/dev/null || ulimit -n 10240 2>/dev/null || true

SRC=""
for p in /tmp/oskit/oskit-agent /tmp/.e/EFI/OSKIT/oskit-agent /Volumes/*/EFI/OSKIT/oskit-agent; do
    if [ -f "$p" ]; then
        SRC="$p"
        break
    fi
done
if [ -z "$SRC" ]; then
    echo "oskit-agent missing on OpenCore ESP"
    exit 1
fi

/bin/cp -f "$SRC" /tmp/oskit-agent || exit 1
/bin/chmod 0755 /tmp/oskit-agent
/bin/rm -rf /tmp/oskit 2>/dev/null || true
/bin/cp -f /tmp/oskit-agent /usr/local/bin/oskit-agent 2>/dev/null || true
if [ -x /usr/bin/codesign ]; then
    /usr/bin/codesign -f -s - /tmp/oskit-agent >/dev/null 2>&1 || true
fi

exec /bin/sh -c '/sbin/umount /tmp/.e >/dev/null 2>&1 || /sbin/umount -f /tmp/.e >/dev/null 2>&1 || true; exec /tmp/oskit-agent'
"#
    .to_string()
}

fn build_macos_agent_ustar(agent_path: &Path, run_sh_bytes: &[u8]) -> Result<Vec<u8>> {
    let agent_bytes = fs::read(agent_path)?;
    let mut builder = tar::Builder::new(Vec::with_capacity(agent_bytes.len() + 8192));
    for (rel, data) in [
        ("oskit/run.sh", run_sh_bytes),
        ("oskit/oskit-agent", agent_bytes.as_slice()),
    ] {
        let mut hdr = tar::Header::new_ustar();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o755);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_mtime(1_735_689_600);
        hdr.set_cksum();
        builder.append_data(&mut hdr, rel, data)?;
    }
    Ok(builder.into_inner()?)
}

/// Generates the guest-side POSIX installer script embedded in `oskit-agent-seed.raw`.
pub fn generate_macos_agent_install_script() -> String {
    r#"#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PLIST_SRC="${SCRIPT_DIR}/Library/LaunchDaemons/io.oskit.agent.plist"
AGENT_SRC="${SCRIPT_DIR}/oskit-agent"
AGENT_DST="/usr/local/bin/oskit-agent"
PLIST_DST="/Library/LaunchDaemons/io.oskit.agent.plist"

if [ "$(id -u)" -ne 0 ]; then
    echo "install-oskit-agent.sh must run as root" >&2
    exit 1
fi

mkdir -p /usr/local/bin /Library/LaunchDaemons

if [ -f "${AGENT_SRC}" ]; then
    cp "${AGENT_SRC}" "${AGENT_DST}"
    chmod 0755 "${AGENT_DST}"
    chown root:wheel "${AGENT_DST}"
else
    echo "warning: ${AGENT_SRC} not found; skipping binary copy" >&2
fi

if [ -f "${PLIST_SRC}" ]; then
    cp "${PLIST_SRC}" "${PLIST_DST}"
    chmod 0644 "${PLIST_DST}"
    chown root:wheel "${PLIST_DST}"
    if launchctl print system/io.oskit.agent >/dev/null 2>&1; then
        launchctl bootout system/io.oskit.agent >/dev/null 2>&1 || true
    fi
    launchctl bootstrap system "${PLIST_DST}" 2>/dev/null || launchctl load -w "${PLIST_DST}"
fi
"#
    .to_string()
}

fn build_macos_agent_seed(
    output_path: &Path,
    agent_binary: Option<&Path>,
) -> Result<(FatSeedReport, bool)> {
    let plist = generate_macos_agent_launchdaemon_plist();
    let script = generate_macos_agent_install_script();
    let mut entries = vec![
        SeedEntry::bytes(
            "Library/LaunchDaemons/io.oskit.agent.plist",
            plist.into_bytes(),
        ),
        SeedEntry::bytes("install-oskit-agent.sh", script.into_bytes()),
    ];
    let mut included = false;
    if let Some(agent_path) = agent_binary {
        if !agent_path.exists() {
            return Err(ImageError::ContextPathNotFound(agent_path.to_path_buf()));
        }
        entries.push(SeedEntry::file("oskit-agent", agent_path.to_path_buf()));
        included = true;
    }

    let seed_opts = FatSeedOptions {
        scheme: PartitionScheme::SuperfloppyOrMbr,
        volume_label: "OSKITSEED".to_string(),
        min_size_bytes: DEFAULT_MIN_DISK_BYTES,
        ..Default::default()
    };
    let report = build_fat32_seed_image(output_path, &entries, &seed_opts)?;
    Ok((report, included))
}

fn collect_overlay_entries(
    base: &Path,
    dir: &Path,
    entries: &mut Vec<SeedEntry>,
    seen_paths: &mut HashSet<String>,
    oc_opts: &mut OpenCoreOpts,
) -> Result<()> {
    let base_is_efi_dir = base
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case("EFI"));

    for item in fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(ImageError::UnsafeArchivePath(path.display().to_string()));
        }
        if meta.is_dir() {
            // Auto-register any injected `.kext` bundle discovered under `EFI/OC/Kexts/`.
            let rel = path
                .strip_prefix(base)
                .map_err(|_| ImageError::UnsafeArchivePath(path.display().to_string()))?;
            let rel_posix = rel_to_posix(rel, base_is_efi_dir);
            if rel_posix
                .to_ascii_lowercase()
                .starts_with("efi/oc/kexts/")
                && rel_posix.to_ascii_lowercase().ends_with(".kext")
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && !oc_opts.kexts.iter().any(|k| k.eq_ignore_ascii_case(name))
            {
                // Skip nested sub-kexts inside another `.kext/Contents/PlugIns/`.
                let depth = rel_posix.matches('/').count();
                if depth == 3 {
                    let stem = name.strip_suffix(".kext").unwrap_or(name);
                    if !path.join("Contents/MacOS").join(stem).is_file()
                        && !oc_opts
                            .codeless_kexts
                            .iter()
                            .any(|c| c.eq_ignore_ascii_case(name))
                    {
                        oc_opts.codeless_kexts.push(name.to_string());
                    }
                    oc_opts.kexts.push(name.to_string());
                }
            }
            collect_overlay_entries(base, &path, entries, seen_paths, oc_opts)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base)
                .map_err(|_| ImageError::UnsafeArchivePath(path.display().to_string()))?;
            let rel_posix = rel_to_posix(rel, base_is_efi_dir);
            if rel_posix
                .to_ascii_lowercase()
                .starts_with("efi/oc/acpi/")
                && rel_posix.to_ascii_lowercase().ends_with(".aml")
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && !oc_opts
                    .acpi_tables
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(name))
            {
                oc_opts.acpi_tables.push(name.to_string());
            }
            if rel_posix
                .to_ascii_lowercase()
                .starts_with("efi/oc/drivers/")
                && rel_posix.to_ascii_lowercase().ends_with(".efi")
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && !oc_opts
                    .uefi_drivers
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(name))
            {
                oc_opts.uefi_drivers.push(name.to_string());
            }
            let key = rel_posix.to_ascii_lowercase();
            if seen_paths.insert(key) {
                entries.push(SeedEntry::file(rel_posix, path));
            }
        }
    }
    Ok(())
}

fn rel_to_posix(rel: &Path, prepend_efi: bool) -> String {
    let joined = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    if prepend_efi {
        format!("EFI/{joined}")
    } else {
        joined
    }
}

fn load_or_render_autounattend(arch: &str, opts: &WindowsBootstrapOpts) -> Result<String> {
    let mut xml = if opts.admin_password == "oskit"
        && opts.shutdown_when_done
        && let Some(tpl_dir) = &opts.template_dir
    {
        let arch_file = tpl_dir.join(format!("autounattend.{arch}.xml"));
        let generic_file = tpl_dir.join("autounattend.xml");
        if arch_file.is_file() {
            fs::read_to_string(arch_file)?
        } else if generic_file.is_file() {
            fs::read_to_string(generic_file)?
        } else {
            render_windows_autounattend_xml(arch, &opts.admin_password, opts.shutdown_when_done)
        }
    } else {
        render_windows_autounattend_xml(arch, &opts.admin_password, opts.shutdown_when_done)
    };

    // When an installation ISO is provided, inspect its embedded `install.wim` XML manifest so
    // non-en-US ISOs (e.g. `en-GB` EnglishInternational, `zh-CN`) and multi-edition retail ISOs
    // (where Index 1 is Home and Pro is Index 6) install unattended without prompting.
    if let Some(ref iso_path) = opts.install_iso
        && iso_path.is_file()
        && let Some((ui_lang, image_index)) = inspect_windows_iso_wim_metadata(iso_path)
    {
        if !ui_lang.is_empty() && !ui_lang.eq_ignore_ascii_case("en-US") {
            xml = xml.replace(">en-US<", &format!(">{ui_lang}<"));
        }
        if image_index > 1 {
            xml = xml.replace(
                "<Key>/IMAGE/INDEX</Key>\n              <Value>1</Value>",
                &format!("<Key>/IMAGE/INDEX</Key>\n              <Value>{image_index}</Value>"),
            );
            xml = xml.replace(
                "<Key>/IMAGE/INDEX</Key><Value>1</Value>",
                &format!("<Key>/IMAGE/INDEX</Key><Value>{image_index}</Value>"),
            );
        }
    }
    Ok(xml)
}

fn parse_wim_xml_language_and_edition(xml: &str) -> Option<(String, u32)> {
    if !xml.contains("<WINDOWS>") && !xml.contains("<INSTALLATIONTYPE>") {
        return None;
    }
    let mut ui_lang = String::new();
    if let Some(d_start) = xml.find("<DEFAULT>")
        && let Some(d_end) = xml[d_start + 9..].find("</DEFAULT>")
    {
        ui_lang = xml[d_start + 9..d_start + 9 + d_end].trim().to_string();
    }

    let mut editions: Vec<(u32, String)> = Vec::new();
    let mut rest = xml;
    while let Some(img_pos) = rest.find("<IMAGE INDEX=\"") {
        let after_attr = &rest[img_pos + 14..];
        let Some(q_end) = after_attr.find('"') else {
            break;
        };
        let idx_num = after_attr[..q_end].parse::<u32>().unwrap_or(0);
        let body_rest = &after_attr[q_end + 1..];
        let end_img = body_rest.find("</IMAGE>").unwrap_or(body_rest.len());
        let img_block = &body_rest[..end_img];
        if idx_num > 0
            && let Some(n_start) = img_block.find("<NAME>")
            && let Some(n_end) = img_block[n_start + 6..].find("</NAME>")
        {
            let name = img_block[n_start + 6..n_start + 6 + n_end]
                .trim()
                .to_string();
            editions.push((idx_num, name));
        }
        rest = &body_rest[end_img..];
    }

    if editions.is_empty()
        || editions.iter().any(|(_, n)| {
            n.contains("Windows PE")
                || n.contains("Windows Setup")
                || n.contains("Recovery Environment")
                || n.contains("Boot Resource")
        })
    {
        return None;
    }

    // Prefer non-N Pro -> Enterprise -> Server Datacenter -> Server Standard -> Index 1.
    let pick = editions
        .iter()
        .find(|(_, n)| n.ends_with(" Pro"))
        .or_else(|| editions.iter().find(|(_, n)| n.ends_with(" Enterprise")))
        .or_else(|| {
            editions
                .iter()
                .find(|(_, n)| n.contains("Datacenter") && n.contains("Desktop"))
        })
        .or_else(|| editions.iter().find(|(_, n)| n.contains("Datacenter")))
        .or_else(|| editions.iter().find(|(_, n)| n.contains("Standard")))
        .map(|(idx, _)| *idx)
        .unwrap_or(1);
    Some((ui_lang, pick))
}

fn inspect_windows_iso_wim_metadata(iso_path: &Path) -> Option<(String, u32)> {
    use std::io::{Read, Seek, SeekFrom};

    const WIM_MAGIC: &[u8; 8] = b"MSWIM\0\0\0";
    const CHUNK: usize = 4 * 1024 * 1024;

    let mut f = File::open(iso_path).ok()?;
    let file_len = f.metadata().ok()?.len();
    let mut buf = vec![0u8; CHUNK + 8];
    let mut offset = 0u64;

    while offset < file_len {
        f.seek(SeekFrom::Start(offset)).ok()?;
        let mut filled = 0usize;
        while filled < buf.len() {
            match f.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(_) => return None,
            }
        }
        if filled < 16 {
            break;
        }
        let scan_limit = filled.saturating_sub(8);
        let mut pos = 0usize;
        while pos <= scan_limit {
            let Some(rel) = buf[pos..filled]
                .windows(8)
                .position(|w| w == WIM_MAGIC)
            else {
                break;
            };
            let hit = pos + rel;
            pos = hit + 8;
            let wim_off = offset + hit as u64;
            let mut hdr = [0u8; 208];
            if f.seek(SeekFrom::Start(wim_off)).is_ok()
                && f.read_exact(&mut hdr).is_ok()
                && u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) == 208
            {
                let raw_size = u64::from_le_bytes([
                    hdr[72], hdr[73], hdr[74], hdr[75], hdr[76], hdr[77], hdr[78], 0,
                ]);
                let xml_rel = u64::from_le_bytes([
                    hdr[80], hdr[81], hdr[82], hdr[83], hdr[84], hdr[85], hdr[86], hdr[87],
                ]);
                if (64..=4 * 1024 * 1024).contains(&raw_size)
                    && let Some(xml_pos) = wim_off.checked_add(xml_rel)
                    && xml_pos.saturating_add(raw_size) <= file_len
                {
                    let mut raw_xml = vec![0u8; raw_size as usize];
                    if f.seek(SeekFrom::Start(xml_pos)).is_ok()
                        && f.read_exact(&mut raw_xml).is_ok()
                    {
                        let u16s: Vec<u16> = raw_xml
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        let slice = if u16s.first() == Some(&0xFEFF) {
                            &u16s[1..]
                        } else {
                            &u16s[..]
                        };
                        let xml = String::from_utf16_lossy(slice);
                        if let Some(found) = parse_wim_xml_language_and_edition(&xml) {
                            return Some(found);
                        }
                    }
                }
            }
        }
        offset = offset.saturating_add(CHUNK as u64);
    }
    None
}

fn load_or_render_windows_setup_script(opts: &WindowsBootstrapOpts) -> Result<String> {
    if let Some(tpl_dir) = &opts.template_dir {
        let script_file = tpl_dir.join("setup-oskit-agent.ps1");
        if script_file.is_file() {
            return Ok(fs::read_to_string(script_file)?);
        }
    }
    Ok(render_windows_setup_script())
}

fn render_windows_autounattend_xml(
    arch: &str,
    admin_password: &str,
    shutdown_when_done: bool,
) -> String {
    let virtio_arch = if arch == "arm64" { "ARM64" } else { "amd64" };
    let computer_name = if arch == "arm64" {
        "oskit-win-arm64"
    } else {
        "oskit-win"
    };
    let shutdown_switch = if shutdown_when_done {
        " -ShutdownWhenDone"
    } else {
        ""
    };
    let pw = xml_escape(admin_password);

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="{arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <SetupUILanguage>
        <UILanguage>en-US</UILanguage>
      </SetupUILanguage>
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-PnpCustomizationsWinPE" processorArchitecture="{arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <DriverPaths>
        <PathAndCredentials wcm:action="add" wcm:keyValue="1"><Path>D:\viostor\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="2"><Path>E:\viostor\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="3"><Path>F:\viostor\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="4"><Path>G:\viostor\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="5"><Path>D:\viostor\w10\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="6"><Path>E:\viostor\w10\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="7"><Path>D:\NetKVM\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="8"><Path>E:\NetKVM\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="9"><Path>F:\NetKVM\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="10"><Path>D:\vioserial\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="11"><Path>E:\vioserial\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="12"><Path>F:\vioserial\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="13"><Path>E:\Balloon\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="14"><Path>D:\viorng\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="15"><Path>E:\viorng\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="16"><Path>E:\viofs\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="17"><Path>F:\virtio\{virtio_arch}</Path></PathAndCredentials>
      </DriverPaths>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="{arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <DynamicUpdate><Enable>false</Enable><WillShowUI>Never</WillShowUI></DynamicUpdate>
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add"><Order>1</Order><Description>Bypass TPM check</Description><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>2</Order><Description>Bypass SecureBoot check</Description><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>3</Order><Description>Bypass RAM check</Description><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>4</Order><Description>Bypass CPU check</Description><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassCPUCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>5</Order><Description>Bypass Storage check</Description><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassStorageCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>6</Order><Description>Bypass Disk check</Description><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassDiskCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
      </RunSynchronous>
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>EFI</Type><Size>260</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Type>MSR</Type><Size>128</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallTo><DiskID>0</DiskID><PartitionID>3</PartitionID></InstallTo>
          <InstallFrom><MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>1</Value></MetaData></InstallFrom>
        </OSImage>
      </ImageInstall>
      <UserData>
        <ProductKey><Key></Key><WillShowUI>Never</WillShowUI></ProductKey>
        <AcceptEula>true</AcceptEula>
        <Organization>OSKit</Organization>
      </UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="{arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>{computer_name}</ComputerName>
      <TimeZone>UTC</TimeZone>
    </component>
    <component name="Microsoft-Windows-Deployment" processorArchitecture="{arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add"><Order>1</Order><Description>Allow offline local account creation</Description><Path>reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>2</Order><Description>Disable UAC prompt</Description><Path>reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /t REG_DWORD /d 0 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>3</Order><Description>Suppress network location wizard</Description><Path>reg add HKLM\SYSTEM\CurrentControlSet\Control\Network\NewNetworkWindowOff /f</Path></RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="{arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="{arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <AdministratorPassword><Value>{pw}</Value><PlainText>true</PlainText></AdministratorPassword>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>oskit</Name>
            <DisplayName>OSKit Admin</DisplayName>
            <Group>Administrators</Group>
            <Password><Value>{pw}</Value><PlainText>true</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <LogonCount>1</LogonCount>
        <Username>oskit</Username>
        <Password><Value>{pw}</Value><PlainText>true</PlainText></Password>
      </AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>Configure OSKitAgent and gracefully shut down after first boot</Description>
          <CommandLine>powershell.exe -NoProfile -ExecutionPolicy Bypass -Command &quot;foreach ($d in @(&apos;C&apos;,&apos;D&apos;,&apos;E&apos;,&apos;F&apos;,&apos;G&apos;)) {{ $p = $d + &apos;:\setup-oskit-agent.ps1&apos;; if (Test-Path $p) {{ &amp; $p{shutdown_switch}; break }} }}&quot;</CommandLine>
          <RequiresUserInput>false</RequiresUserInput>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"#
    )
}

fn render_windows_setup_script() -> String {
    r#"#Requires -RunAsAdministrator
param(
    [string]$AgentSource = "",
    [string]$InstallDir = "C:\Program Files\OSKit",
    [switch]$ShutdownWhenDone
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $InstallDir, "C:\workspace", "C:\cache\cargo", "C:\cache\rustup" | Out-Null

if ([string]::IsNullOrWhiteSpace($AgentSource)) {
    foreach ($drive in @("C", "D", "E", "F", "G")) {
        $candidate = "${drive}:\oskit-agent.exe"
        if (Test-Path $candidate) {
            $AgentSource = $candidate
            break
        }
    }
}

$drvArch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "ARM64" } else { "amd64" }
foreach ($drive in @("C", "D", "E", "F", "G")) {
    $virtioRoot = "${drive}:\"
    if (Test-Path (Join-Path $virtioRoot "vioserial")) {
        Get-ChildItem -Path $virtioRoot -Recurse -Filter "*.inf" -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match "(w11|w10|2k22|2k25)[\\/]$drvArch([\\/]|$)" } |
            ForEach-Object {
                & pnputil.exe /add-driver $_.FullName /install | Out-Null
                $global:LASTEXITCODE = 0
            }
        break
    }
}

if (-not [string]::IsNullOrWhiteSpace($AgentSource) -and (Test-Path $AgentSource)) {
    $agentDest = Join-Path $InstallDir "oskit-agent.exe"
    Copy-Item -Force $AgentSource $agentDest
    if (Get-Service -Name "OSKitAgent" -ErrorAction SilentlyContinue) {
        Stop-Service -Name "OSKitAgent" -Force -ErrorAction SilentlyContinue
        sc.exe delete OSKitAgent | Out-Null
        Start-Sleep -Milliseconds 300
    }
    $binCmd = '"' + $agentDest + '" --service'
    New-Service -Name "OSKitAgent" -BinaryPathName $binCmd -DisplayName "OSKit Guest Control Agent" -StartupType Automatic | Out-Null
    sc.exe failure OSKitAgent reset= 86400 actions= restart/1000/restart/1000/restart/5000 | Out-Null
    Start-Service -Name "OSKitAgent"
}

try {
    $defenderPolicy = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender"
    New-Item -Path $defenderPolicy -Force -ErrorAction SilentlyContinue | Out-Null
    Set-ItemProperty -Path $defenderPolicy -Name "DisableAntiSpyware" -Type DWord -Value 1 -ErrorAction SilentlyContinue
    $rtPolicy = Join-Path $defenderPolicy "Real-Time Protection"
    New-Item -Path $rtPolicy -Force -ErrorAction SilentlyContinue | Out-Null
    Set-ItemProperty -Path $rtPolicy -Name "DisableRealtimeMonitoring" -Type DWord -Value 1 -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $rtPolicy -Name "DisableBehaviorMonitoring" -Type DWord -Value 1 -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $rtPolicy -Name "DisableOnAccessProtection" -Type DWord -Value 1 -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $rtPolicy -Name "DisableScanOnRealtimeEnable" -Type DWord -Value 1 -ErrorAction SilentlyContinue

    foreach ($svc in @("SysMain", "WSearch", "DiagTrack", "dmwappushservice", "wuauserv")) {
        if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
            Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
            Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
        }
    }
    powercfg.exe /hibernate off | Out-Null
    powercfg.exe /setactive SCHEME_MIN | Out-Null
    New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" -Force -ErrorAction SilentlyContinue | Out-Null
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" -Name "HiberbootEnabled" -Type DWord -Value 0 -ErrorAction SilentlyContinue
    netsh.exe advfirewall set allprofiles state off | Out-Null
    net.exe user Administrator /active:yes | Out-Null
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation" -Name "RealTimeIsUniversal" -Type DWord -Value 1 -ErrorAction SilentlyContinue
    fsutil.exe behavior set disablelastaccess 1 | Out-Null
    bcdedit.exe /set "{current}" bootstatuspolicy ignoreallfailures | Out-Null
    bcdedit.exe /timeout 0 | Out-Null
} catch {} finally {
    if ($ShutdownWhenDone) {
        shutdown /s /t 5 /f
    }
}
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::parse_wim_xml_language_and_edition;

    #[test]
    fn wim_xml_extracts_default_language_and_pro_index() {
        let boot_wim = r#"<WIM>
          <IMAGE INDEX="1"><NAME>Microsoft Windows PE (amd64)</NAME><WINDOWS><LANGUAGES><DEFAULT>en-GB</DEFAULT></LANGUAGES></WINDOWS></IMAGE>
          <IMAGE INDEX="2"><NAME>Microsoft Windows Setup (amd64)</NAME><WINDOWS><LANGUAGES><DEFAULT>en-GB</DEFAULT></LANGUAGES></WINDOWS></IMAGE>
        </WIM>"#;
        assert_eq!(parse_wim_xml_language_and_edition(boot_wim), None);

        let sample = r#"<WIM>
          <IMAGE INDEX="1"><NAME>Windows 11 Home</NAME><WINDOWS><LANGUAGES><LANGUAGE>en-GB</LANGUAGE><DEFAULT>en-GB</DEFAULT></LANGUAGES></WINDOWS></IMAGE>
          <IMAGE INDEX="6"><NAME>Windows 11 Pro</NAME><WINDOWS><LANGUAGES><LANGUAGE>en-GB</LANGUAGE><DEFAULT>en-GB</DEFAULT></LANGUAGES></WINDOWS></IMAGE>
          <IMAGE INDEX="7"><NAME>Windows 11 Pro N</NAME><WINDOWS><LANGUAGES><LANGUAGE>en-GB</LANGUAGE><DEFAULT>en-GB</DEFAULT></LANGUAGES></WINDOWS></IMAGE>
        </WIM>"#;
        assert_eq!(
            parse_wim_xml_language_and_edition(sample),
            Some(("en-GB".to_string(), 6))
        );
    }
}
