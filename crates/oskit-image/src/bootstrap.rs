//! Automated base-image bootstrap workspace planners for Windows (`amd64` / `arm64`),
//! macOS `amd64` (QEMU `q35` + OpenCore), and macOS `arm64` (`AppleVzMacDriver`).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::chunker::{PackOptions, SparseWriter};
use crate::error::{ImageError, Result};
use crate::fat_seed::{
    DEFAULT_MIN_DISK_BYTES, FatSeedOptions, FatSeedReport, PartitionScheme, SeedEntry,
    build_fat32_seed_image, build_iso9660_joliet_seed_image, extract_iso9660_file_to_path,
    locate_iso9660_file_extents, write_bytes_atomic,
};
use crate::imagedb::{ImageDb, ImageRecord, LocalImportRequest};
use crate::macrecovery::{
    ChunklistReport, OpenCoreOpts, discover_cached_opencore_x64_dir,
    generate_macos_agent_launchdaemon_plist, generate_opencore_config_plist,
    verify_apple_chunklist, xml_escape,
};
use crate::reference::{ImageRef, normalize_arch};
use crate::spec::{
    BootMode, LimitedTarReader, MEDIA_TYPE_OCI_LAYER_GZIP, MEDIA_TYPE_OCI_LAYER_TAR,
    MEDIA_TYPE_OCI_LAYER_ZSTD, VmDefaultsConfig, VmImageConfig, ensure_components_confined,
    sanitize_archive_path, validate_symlink_target,
};

/// Default sparse base disk size for Linux distro / cloud-image / ISO guests (`16 GiB`).
pub const DEFAULT_LINUX_DISTRO_DISK_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Default sparse root disk size for Android & OpenHarmony mobile guests (`8 GiB`).
pub const DEFAULT_MOBILE_DISK_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MIN_MOBILE_DISK_BYTES: u64 = 4 * 1024 * 1024;
/// Default Windows Administrator / local `oskit` password satisfying Windows 11 & Windows Server 2022/2025 complexity policies.
pub const DEFAULT_WINDOWS_ADMIN_PASSWORD: &str = "Oskit@2026!";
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
            admin_password: DEFAULT_WINDOWS_ADMIN_PASSWORD.to_string(),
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

/// Parsed `Restore.plist` metadata from an Apple Silicon `.ipsw` archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosIpswMetadata {
    pub product_version: String,
    pub product_build_version: String,
    pub supported_product_types: Vec<String>,
    pub archive_entry_count: u64,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipsw_metadata: Option<MacosIpswMetadata>,
    pub agent_seed_path: PathBuf,
    pub agent_seed_report: FatSeedReport,
    pub agent_binary_included: bool,
}

/// Bootstrap mode for external Linux images (`cloudimg` vs Live Server `autoinstall` ISO).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxBootstrapMode {
    CloudImage,
    LiveIso,
}

/// Inputs for [`prepare_linux_bootstrap`].
#[derive(Debug, Clone)]
pub struct LinuxBootstrapOpts {
    pub arch: String,
    pub work_dir: PathBuf,
    /// Optional path to a pre-flattened or to-be-used `base.raw` (for cloud images, caller may flatten qcow2 into `work_dir/base.raw` first).
    pub existing_base_raw: Option<PathBuf>,
    /// Optional Ubuntu / Subiquity Live Server `.iso` for unattended `autoinstall`.
    pub install_iso: Option<PathBuf>,
    /// Optional prebuilt `oskit-agent-linux-{amd64,arm64}` embedded into `cidata.iso`.
    pub agent_binary: Option<PathBuf>,
    /// Target virtual disk size (`0` uses [`DEFAULT_LINUX_DISTRO_DISK_BYTES`]).
    pub disk_size_bytes: u64,
}

impl LinuxBootstrapOpts {
    pub fn new(arch: impl Into<String>, work_dir: impl Into<PathBuf>) -> Self {
        Self {
            arch: arch.into(),
            work_dir: work_dir.into(),
            existing_base_raw: None,
            install_iso: None,
            agent_binary: None,
            disk_size_bytes: DEFAULT_LINUX_DISTRO_DISK_BYTES,
        }
    }
}

/// Generated Linux NoCloud / Subiquity `autoinstall` bootstrap workspace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinuxBootstrapWorkspace {
    pub arch: String,
    pub mode: LinuxBootstrapMode,
    pub work_dir: PathBuf,
    pub base_raw_path: PathBuf,
    pub disk_size_bytes: u64,
    pub install_iso: Option<PathBuf>,
    pub cidata_iso_path: PathBuf,
    pub user_data_path: PathBuf,
    pub meta_data_path: PathBuf,
    pub extracted_kernel_path: Option<PathBuf>,
    pub extracted_initrd_path: Option<PathBuf>,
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

    let ipsw_metadata = match &opts.ipsw_path {
        Some(p) => {
            if !p.is_file() {
                return Err(ImageError::ContextPathNotFound(p.clone()));
            }
            Some(inspect_macos_ipsw_metadata(p)?)
        }
        None => None,
    };

    Ok(MacosArm64BootstrapWorkspace {
        work_dir: opts.work_dir.clone(),
        recovery_preset: preset,
        base_raw_path,
        disk_size_bytes,
        auxiliary_img_path,
        hardware_model_path,
        machine_id_path,
        ipsw_path: opts.ipsw_path.clone(),
        ipsw_metadata,
        agent_seed_path,
        agent_seed_report,
        agent_binary_included,
    })
}

/// Prepares a Linux UEFI cloud-image (`cloud-init` NoCloud) or Live Server ISO (`autoinstall`) workspace.
pub fn prepare_linux_bootstrap(opts: &LinuxBootstrapOpts) -> Result<LinuxBootstrapWorkspace> {
    let arch = normalize_arch(&opts.arch);
    if arch != "amd64" && arch != "arm64" {
        return Err(ImageError::InvalidPlatform(format!(
            "linux bootstrap supports amd64/arm64, got '{arch}'"
        )));
    }
    fs::create_dir_all(&opts.work_dir)?;

    let mode = if opts.install_iso.is_some() {
        LinuxBootstrapMode::LiveIso
    } else {
        LinuxBootstrapMode::CloudImage
    };

    let base_raw_path = match &opts.existing_base_raw {
        Some(p) => p.clone(),
        None => opts.work_dir.join("base.raw"),
    };
    let req_bytes = if opts.disk_size_bytes == 0 {
        DEFAULT_LINUX_DISTRO_DISK_BYTES
    } else {
        opts.disk_size_bytes
    };
    let disk_size_bytes = if base_raw_path.is_file() && mode == LinuxBootstrapMode::CloudImage {
        let cur_len = fs::metadata(&base_raw_path)?.len();
        if req_bytes > cur_len {
            let f = fs::OpenOptions::new().write(true).open(&base_raw_path)?;
            f.set_len(req_bytes)?;
            f.sync_all()?;
            req_bytes
        } else {
            cur_len
        }
    } else {
        SparseWriter::create(&base_raw_path, req_bytes)?.sync_all()?;
        req_bytes
    };

    let mut extracted_kernel_path = None;
    let mut extracted_initrd_path = None;
    if let Some(ref iso) = opts.install_iso {
        if !iso.is_file() {
            return Err(ImageError::ContextPathNotFound(iso.clone()));
        }
        let k_dst = opts.work_dir.join("casper-vmlinuz");
        let i_dst = opts.work_dir.join("casper-initrd");
        let k_ok = ["casper/vmlinuz", "casper/hwe-vmlinuz", "casper/vmlinuz.efi"]
            .iter()
            .any(|cand| extract_iso9660_file_to_path(iso, cand, &k_dst).is_ok());
        let i_ok = [
            "casper/initrd",
            "casper/hwe-initrd",
            "casper/initrd.lz",
            "casper/initrd.gz",
        ]
        .iter()
        .any(|cand| extract_iso9660_file_to_path(iso, cand, &i_dst).is_ok());
        if k_ok && i_ok {
            // Ubuntu 22.04 ARM64 (Linux 5.15, pre-EFI_ZBOOT) ships `casper/vmlinuz` as gzip-wrapped
            // PE32+ `Image.gz` (`1f 8b`); gunzip so AAVMF `QemuKernelLoaderFsDxe` boots via EFI stub.
            if let Ok(raw_k) = fs::read(&k_dst)
                && raw_k.starts_with(&[0x1F, 0x8B])
            {
                const MAX_LINUX_KERNEL_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
                use flate2::read::GzDecoder;
                use std::io::Read;
                let dec = GzDecoder::new(&raw_k[..]);
                let mut uncomp = Vec::new();
                if dec
                    .take(MAX_LINUX_KERNEL_UNCOMPRESSED_BYTES + 1)
                    .read_to_end(&mut uncomp)
                    .is_ok()
                {
                    if (uncomp.len() as u64) > MAX_LINUX_KERNEL_UNCOMPRESSED_BYTES {
                        return Err(ImageError::InvalidManifest(
                            "gzipped Linux kernel exceeds 256 MiB decompressed size limit"
                                .to_string(),
                        ));
                    }
                    if uncomp.starts_with(b"MZ") {
                        write_bytes_atomic(&k_dst, &uncomp)?;
                    }
                }
            }
            extracted_kernel_path = Some(k_dst);
            extracted_initrd_path = Some(i_dst);
        }
    }

    let meta_data = "instance-id: oskit-bootstrap\nlocal-hostname: oskit\n";
    let user_data = match mode {
        LinuxBootstrapMode::CloudImage => render_linux_cloud_init_user_data(),
        LinuxBootstrapMode::LiveIso => render_linux_subiquity_autoinstall_user_data(),
    };

    let meta_data_path = opts.work_dir.join("meta-data");
    let user_data_path = opts.work_dir.join("user-data");
    write_bytes_atomic(&meta_data_path, meta_data.as_bytes())?;
    write_bytes_atomic(&user_data_path, user_data.as_bytes())?;

    let mut seed_entries = vec![
        SeedEntry::bytes("meta-data", meta_data.as_bytes().to_vec()),
        SeedEntry::bytes("user-data", user_data.into_bytes()),
    ];
    let mut agent_binary_included = false;
    if let Some(ref agent_path) = opts.agent_binary {
        if !agent_path.exists() {
            return Err(ImageError::ContextPathNotFound(agent_path.clone()));
        }
        seed_entries.push(SeedEntry::file("oskit-agent", agent_path.clone()));
        agent_binary_included = true;
    }

    let cidata_iso_path = opts.work_dir.join("cidata.iso");
    build_iso9660_joliet_seed_image(&cidata_iso_path, &seed_entries, "cidata")?;

    Ok(LinuxBootstrapWorkspace {
        arch,
        mode,
        work_dir: opts.work_dir.clone(),
        base_raw_path,
        disk_size_bytes,
        install_iso: opts.install_iso.clone(),
        cidata_iso_path,
        user_data_path,
        meta_data_path,
        extracted_kernel_path,
        extracted_initrd_path,
        agent_binary_included,
    })
}

/// Parses `Restore.plist` from a standard ZIP or ZIP64 `.ipsw` archive without extracting multi-GiB DMGs.
pub fn inspect_macos_ipsw_metadata(ipsw_path: &Path) -> Result<MacosIpswMetadata> {
    use flate2::read::DeflateDecoder;
    use std::io::{Read, Seek, SeekFrom};

    let mut f = File::open(ipsw_path)?;
    let file_len = f.metadata()?.len();
    if file_len < 22 {
        return Err(ImageError::InvalidManifest(format!(
            "IPSW archive too small: {}",
            ipsw_path.display()
        )));
    }
    let tail_len = file_len.min(65_557) as usize;
    let mut tail = vec![0u8; tail_len];
    f.seek(SeekFrom::Start(file_len - tail_len as u64))?;
    f.read_exact(&mut tail)?;

    let eocd_pos = tail
        .windows(4)
        .rposition(|w| w == [0x50, 0x4B, 0x05, 0x06])
        .ok_or_else(|| {
            ImageError::InvalidManifest(format!(
                "missing ZIP EOCD signature in '{}'",
                ipsw_path.display()
            ))
        })?;
    let eocd = &tail[eocd_pos..];
    if eocd.len() < 22 {
        return Err(ImageError::InvalidManifest("truncated ZIP EOCD".to_string()));
    }
    let mut cd_entries = u16::from_le_bytes([eocd[10], eocd[11]]) as u64;
    let mut cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
    let mut cd_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;

    // ZIP64 EOCD Locator sits 20 bytes immediately before standard EOCD (`0x07064b50`).
    if (cd_offset == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF || cd_entries == 0xFFFF)
        && eocd_pos >= 20
        && tail[eocd_pos - 20..eocd_pos - 16] == [0x50, 0x4B, 0x06, 0x07]
    {
        let loc = &tail[eocd_pos - 20..eocd_pos];
        let z64_off = u64::from_le_bytes(loc[8..16].try_into().unwrap());
        let mut z64 = [0u8; 56];
        f.seek(SeekFrom::Start(z64_off))?;
        f.read_exact(&mut z64)?;
        if z64[0..4] != [0x50, 0x4B, 0x06, 0x06] {
            return Err(ImageError::InvalidManifest(
                "invalid ZIP64 EOCD header".to_string(),
            ));
        }
        cd_entries = u64::from_le_bytes(z64[32..40].try_into().unwrap());
        cd_size = u64::from_le_bytes(z64[40..48].try_into().unwrap());
        cd_offset = u64::from_le_bytes(z64[48..56].try_into().unwrap());
    }

    if cd_size > 64 * 1024 * 1024 || cd_offset.saturating_add(cd_size) > file_len {
        return Err(ImageError::InvalidManifest(
            "ZIP central directory out of bounds".to_string(),
        ));
    }
    let mut cd = vec![0u8; cd_size as usize];
    f.seek(SeekFrom::Start(cd_offset))?;
    f.read_exact(&mut cd)?;

    let mut pos = 0usize;
    let mut restore_entry: Option<(u16, u64, u64, u64)> = None;
    while pos + 46 <= cd.len() {
        if cd[pos..pos + 4] != [0x50, 0x4B, 0x01, 0x02] {
            break;
        }
        let method = u16::from_le_bytes([cd[pos + 10], cd[pos + 11]]);
        let mut comp_sz = u32::from_le_bytes(cd[pos + 20..pos + 24].try_into().unwrap()) as u64;
        let mut uncomp_sz = u32::from_le_bytes(cd[pos + 24..pos + 28].try_into().unwrap()) as u64;
        let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        let mut lhdr_off = u32::from_le_bytes(cd[pos + 42..pos + 46].try_into().unwrap()) as u64;

        if pos + 46 + name_len + extra_len > cd.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd[pos + 46..pos + 46 + name_len]);
        let extra = &cd[pos + 46 + name_len..pos + 46 + name_len + extra_len];
        if uncomp_sz == 0xFFFF_FFFF || comp_sz == 0xFFFF_FFFF || lhdr_off == 0xFFFF_FFFF {
            let mut ep = 0usize;
            while ep + 4 <= extra.len() {
                let tag = u16::from_le_bytes([extra[ep], extra[ep + 1]]);
                let sz = u16::from_le_bytes([extra[ep + 2], extra[ep + 3]]) as usize;
                if ep + 4 + sz > extra.len() {
                    break;
                }
                if tag == 0x0001 {
                    let mut zf = &extra[ep + 4..ep + 4 + sz];
                    if uncomp_sz == 0xFFFF_FFFF && zf.len() >= 8 {
                        uncomp_sz = u64::from_le_bytes(zf[..8].try_into().unwrap());
                        zf = &zf[8..];
                    }
                    if comp_sz == 0xFFFF_FFFF && zf.len() >= 8 {
                        comp_sz = u64::from_le_bytes(zf[..8].try_into().unwrap());
                        zf = &zf[8..];
                    }
                    if lhdr_off == 0xFFFF_FFFF && zf.len() >= 8 {
                        lhdr_off = u64::from_le_bytes(zf[..8].try_into().unwrap());
                    }
                    break;
                }
                ep += 4 + sz;
            }
        }
        if name == "Restore.plist"
            || (restore_entry.is_none() && name.ends_with("/Restore.plist"))
        {
            restore_entry = Some((method, comp_sz, uncomp_sz, lhdr_off));
            if name == "Restore.plist" {
                break;
            }
        }
        pos += 46 + name_len + extra_len + comment_len;
    }

    let (method, comp_sz, uncomp_sz, lhdr_off) = restore_entry.ok_or_else(|| {
        ImageError::InvalidManifest(format!(
            "Restore.plist not found in IPSW '{}'",
            ipsw_path.display()
        ))
    })?;
    const MAX_RESTORE_PLIST_BYTES: u64 = 32 * 1024 * 1024;
    if comp_sz > 16 * 1024 * 1024 || uncomp_sz > MAX_RESTORE_PLIST_BYTES {
        return Err(ImageError::InvalidManifest(
            "Restore.plist unexpectedly large".to_string(),
        ));
    }
    let mut lhdr = [0u8; 30];
    f.seek(SeekFrom::Start(lhdr_off))?;
    f.read_exact(&mut lhdr)?;
    if lhdr[0..4] != [0x50, 0x4B, 0x03, 0x04] {
        return Err(ImageError::InvalidManifest(
            "invalid ZIP local file header".to_string(),
        ));
    }
    let lname_len = u16::from_le_bytes([lhdr[26], lhdr[27]]) as u64;
    let lextra_len = u16::from_le_bytes([lhdr[28], lhdr[29]]) as u64;
    f.seek(SeekFrom::Start(lhdr_off + 30 + lname_len + lextra_len))?;
    let mut raw_comp = vec![0u8; comp_sz as usize];
    f.read_exact(&mut raw_comp)?;

    let plist_bytes = match method {
        0 => raw_comp,
        8 => {
            let dec = DeflateDecoder::new(&raw_comp[..]);
            let mut out = Vec::with_capacity((uncomp_sz as usize).min(1024 * 1024));
            dec.take(MAX_RESTORE_PLIST_BYTES + 1).read_to_end(&mut out)?;
            if (out.len() as u64) > MAX_RESTORE_PLIST_BYTES {
                return Err(ImageError::InvalidManifest(
                    "Restore.plist decompressed payload exceeds 32 MiB limit".to_string(),
                ));
            }
            out
        }
        other => {
            return Err(ImageError::InvalidManifest(format!(
                "unsupported ZIP compression method {other} for Restore.plist"
            )));
        }
    };
    let xml = String::from_utf8_lossy(&plist_bytes);
    let product_version = extract_plist_string_key(&xml, "ProductVersion").unwrap_or_default();
    let product_build_version =
        extract_plist_string_key(&xml, "ProductBuildVersion").unwrap_or_default();
    let supported_product_types = extract_plist_string_array_key(&xml, "SupportedProductTypes");
    if product_version.is_empty() && product_build_version.is_empty() {
        return Err(ImageError::InvalidManifest(
            "Restore.plist missing ProductVersion/ProductBuildVersion".to_string(),
        ));
    }

    Ok(MacosIpswMetadata {
        product_version,
        product_build_version,
        supported_product_types,
        archive_entry_count: cd_entries,
    })
}

fn extract_plist_string_key(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let pos = xml.find(&needle)?;
    let rest = &xml[pos + needle.len()..];
    let s_open = rest.find("<string>")?;
    let after = &rest[s_open + 8..];
    let s_close = after.find("</string>")?;
    Some(after[..s_close].trim().to_string())
}

fn extract_plist_string_array_key(xml: &str, key: &str) -> Vec<String> {
    let needle = format!("<key>{key}</key>");
    let Some(pos) = xml.find(&needle) else {
        return Vec::new();
    };
    let rest = &xml[pos + needle.len()..];
    let Some(a_open) = rest.find("<array>") else {
        return Vec::new();
    };
    let after = &rest[a_open + 7..];
    let Some(a_close) = after.find("</array>") else {
        return Vec::new();
    };
    let mut items = Vec::new();
    let mut cur = &after[..a_close];
    while let Some(so) = cur.find("<string>") {
        let rem = &cur[so + 8..];
        let Some(sc) = rem.find("</string>") else {
            break;
        };
        items.push(rem[..sc].trim().to_string());
        cur = &rem[sc + 9..];
    }
    items
}

fn render_linux_cloud_init_user_data() -> String {
    r#"#cloud-config
bootcmd:
  - systemctl mask --now systemd-networkd-wait-online.service NetworkManager-wait-online.service 2>/dev/null || true
users:
  - name: oskit
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    lock_passwd: false
    plain_text_passwd: Oskit@2026!
chpasswd:
  expire: false
runcmd:
  - |
    set -eux
    exec >/dev/console 2>&1 || true
    echo "[oskit-linux-bootstrap] starting cloud-init agent seal..."
    mkdir -p /mnt/cidata /usr/local/bin /etc/modules-load.d /etc/systemd/system /etc/cloud
    DEV=$(blkid -L cidata || blkid -L CIDATA || true)
    if [ -n "$DEV" ]; then mount -o ro "$DEV" /mnt/cidata || true; fi
    SRC=""
    for p in /mnt/cidata/oskit-agent /mnt/cidata/OSKIT_AGENT /var/lib/cloud/seed/nocloud/oskit-agent; do
      if [ -f "$p" ]; then SRC="$p"; break; fi
    done
    if [ -z "$SRC" ]; then
      echo "[oskit-linux-bootstrap] FATAL: oskit-agent binary missing from cidata"
      poweroff -f
      exit 1
    fi
    cp -f "$SRC" /usr/local/bin/oskit-agent
    chmod 0755 /usr/local/bin/oskit-agent
    umount /mnt/cidata 2>/dev/null || true
    printf '%s\n' virtio_console vmw_vsock_virtio_transport fuse virtiofs > /etc/modules-load.d/oskit.conf
    printf '%s\n' \
      '[Unit]' \
      'Description=OSKit Guest Control Agent' \
      'DefaultDependencies=no' \
      'After=local-fs.target systemd-modules-load.service systemd-udevd.service' \
      'Before=sysinit.target multi-user.target' \
      '' \
      '[Service]' \
      'Type=simple' \
      'ExecStartPre=-/sbin/modprobe -a virtio_console vmw_vsock_virtio_transport fuse virtiofs' \
      'ExecStart=/usr/local/bin/oskit-agent' \
      'Restart=always' \
      'RestartSec=0.2' \
      '' \
      '[Install]' \
      'WantedBy=sysinit.target multi-user.target' \
      > /etc/systemd/system/oskit-agent.service
    systemctl daemon-reload
    systemctl enable oskit-agent.service
    touch /etc/cloud/cloud-init.disabled
    systemctl disable --now systemd-networkd-wait-online.service NetworkManager-wait-online.service 2>/dev/null || true
    systemctl mask systemd-networkd-wait-online.service 2>/dev/null || true
    rm -f /etc/systemd/system/network-online.target.wants/systemd-networkd-wait-online.service
    if [ -f /etc/default/grub ]; then
      sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=0/' /etc/default/grub
      grep -q '^GRUB_RECORDFAIL_TIMEOUT=' /etc/default/grub && sed -i 's/^GRUB_RECORDFAIL_TIMEOUT=.*/GRUB_RECORDFAIL_TIMEOUT=0/' /etc/default/grub || echo 'GRUB_RECORDFAIL_TIMEOUT=0' >> /etc/default/grub
      update-grub 2>/dev/null || true
    fi
    fstrim -av 2>/dev/null || true
    sync
    echo "[oskit-linux-bootstrap] cloud-init seal complete; powering off..."
    poweroff -f
"#
    .to_string()
}

fn render_linux_subiquity_autoinstall_user_data() -> String {
    r#"#cloud-config
autoinstall:
  version: 1
  locale: en_US.UTF-8
  keyboard:
    layout: us
  apt:
    fallback: offline-install
    geoip: false
  source:
    search_drivers: false
  identity:
    hostname: oskit-ubuntu
    username: oskit
    password: "$6$oskit$N6Y9V2L3X8C0M7B5W1Q4E6R8T0Y2U4I6O8P0A2S4D6F8G0H2J4K6L8Z0X2C4V6B8N0M2Q4W6E8R0T2Y4U6I8O/"
  ssh:
    install-server: false
  storage:
    layout:
      name: direct
  late-commands:
    - |
      /bin/sh -euxc '
        mkdir -p /mnt/cidata /target/usr/local/bin /target/etc/modules-load.d /target/etc/systemd/system /target/etc/cloud
        DEV=$(blkid -L cidata || blkid -L CIDATA || true)
        if [ -n "$DEV" ]; then mount -o ro "$DEV" /mnt/cidata || true; fi
        SRC=""
        for p in /mnt/cidata/oskit-agent /mnt/cidata/OSKIT_AGENT /var/lib/cloud/seed/nocloud/oskit-agent /cdrom/oskit-agent; do
          if [ -f "$p" ]; then SRC="$p"; break; fi
        done
        test -n "$SRC"
        cp -f "$SRC" /target/usr/local/bin/oskit-agent
        chmod 0755 /target/usr/local/bin/oskit-agent
        umount /mnt/cidata 2>/dev/null || true
        printf "%s\n" virtio_console vmw_vsock_virtio_transport fuse virtiofs > /target/etc/modules-load.d/oskit.conf
        printf "%s\n" \
          "[Unit]" \
          "Description=OSKit Guest Control Agent" \
          "DefaultDependencies=no" \
          "After=local-fs.target systemd-modules-load.service systemd-udevd.service" \
          "Before=sysinit.target multi-user.target" \
          "" \
          "[Service]" \
          "Type=simple" \
          "ExecStartPre=-/sbin/modprobe -a virtio_console vmw_vsock_virtio_transport fuse virtiofs" \
          "ExecStart=/usr/local/bin/oskit-agent" \
          "Restart=always" \
          "RestartSec=0.2" \
          "" \
          "[Install]" \
          "WantedBy=sysinit.target multi-user.target" \
          > /target/etc/systemd/system/oskit-agent.service
        mkdir -p /target/etc/systemd/system/multi-user.target.wants /target/etc/systemd/system/sysinit.target.wants
        ln -sf /etc/systemd/system/oskit-agent.service /target/etc/systemd/system/multi-user.target.wants/oskit-agent.service
        ln -sf /etc/systemd/system/oskit-agent.service /target/etc/systemd/system/sysinit.target.wants/oskit-agent.service
        touch /target/etc/cloud/cloud-init.disabled
        rm -f /target/etc/systemd/system/network-online.target.wants/systemd-networkd-wait-online.service
        ln -sf /dev/null /target/etc/systemd/system/systemd-networkd-wait-online.service
        if [ -f /target/etc/default/grub ]; then
          sed -i "s/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=0/" /target/etc/default/grub
          echo "GRUB_RECORDFAIL_TIMEOUT=0" >> /target/etc/default/grub
          curtin in-target --target=/target -- update-grub || true
        fi
      '
  shutdown: poweroff
"#
    .to_string()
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
    let mut xml = if opts.admin_password == DEFAULT_WINDOWS_ADMIN_PASSWORD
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
    // non-en-US ISOs (e.g. `en-GB` EnglishInternational, `zh-CN`), multi-edition retail ISOs, and
    // Windows Server 2022/2025 ISOs select the exact single matching VirtIO driver subdirectory
    // (avoiding ConX WinPE `0x80070103 - 0x40031` duplicate `.inf` conflicts).
    if let Some(ref iso_path) = opts.install_iso
        && iso_path.is_file()
        && let Some((ui_lang, image_index, drv_os_tag, is_eval)) =
            inspect_windows_iso_wim_metadata(iso_path)
    {
        xml = apply_wim_metadata_to_autounattend_xml(xml, &ui_lang, image_index, drv_os_tag, is_eval);
    }
    Ok(xml)
}

fn apply_wim_metadata_to_autounattend_xml(
    mut xml: String,
    ui_lang: &str,
    image_index: u32,
    drv_os_tag: &str,
    is_eval: bool,
) -> String {
    if !ui_lang.is_empty() && !ui_lang.eq_ignore_ascii_case("en-US") {
        let escaped_lang = xml_escape(ui_lang);
        xml = xml.replace(">en-US<", &format!(">{escaped_lang}<"));
    }
    if drv_os_tag != "w11" {
        let escaped_tag = xml_escape(drv_os_tag);
        xml = xml.replace(r"\w11\", &format!(r"\{escaped_tag}\"));
    }
    if is_eval {
        // Microsoft Evaluation ISOs (`sources/EI.CFG` `[Channel] Eval`) carry only Evaluation
        // EULAs; an empty `<Key></Key>` overrides `EI.CFG` and triggers "Windows cannot find
        // the Microsoft Software License Terms". Removing `<ProductKey>` preserves `Eval`.
        while let Some(pk_start) = xml.find("<ProductKey>") {
            if let Some(pk_rel_end) = xml[pk_start..].find("</ProductKey>") {
                let pk_end = pk_start + pk_rel_end + "</ProductKey>".len();
                xml.replace_range(pk_start..pk_end, "");
            } else {
                break;
            }
        }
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
    xml
}

fn parse_wim_xml_language_and_edition(xml: &str) -> Option<(String, u32, &'static str, bool)> {
    if !xml.contains("<WINDOWS>") && !xml.contains("<INSTALLATIONTYPE>") {
        return None;
    }
    let mut ui_lang = String::new();
    if let Some(d_start) = xml.find("<DEFAULT>")
        && let Some(d_end) = xml[d_start + 9..].find("</DEFAULT>")
    {
        ui_lang = xml[d_start + 9..d_start + 9 + d_end].trim().to_string();
    }

    struct WimImageEntry {
        idx: u32,
        name: String,
        display: String,
        edition_id: String,
    }

    let mut editions: Vec<WimImageEntry> = Vec::new();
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
            let display = img_block
                .find("<DISPLAYNAME>")
                .and_then(|ds| {
                    img_block[ds + 13..]
                        .find("</DISPLAYNAME>")
                        .map(|de| img_block[ds + 13..ds + 13 + de].trim().to_string())
                })
                .unwrap_or_default();
            let edition_id = img_block
                .find("<EDITIONID>")
                .and_then(|es| {
                    img_block[es + 11..]
                        .find("</EDITIONID>")
                        .map(|ee| img_block[es + 11..es + 11 + ee].trim().to_string())
                })
                .unwrap_or_default();
            editions.push(WimImageEntry {
                idx: idx_num,
                name,
                display,
                edition_id,
            });
        }
        rest = &body_rest[end_img..];
    }

    if editions.is_empty()
        || editions.iter().any(|e| {
            e.name.contains("Windows PE")
                || e.name.contains("Windows Setup")
                || e.name.contains("Recovery Environment")
                || e.name.contains("Boot Resource")
        })
    {
        return None;
    }

    let is_server_core = |e: &WimImageEntry| e.name.to_ascii_uppercase().ends_with("CORE");
    let has_datacenter = |e: &WimImageEntry| {
        e.name.to_ascii_uppercase().contains("DATACENTER")
            || e.display.to_ascii_uppercase().contains("DATACENTER")
    };
    let has_standard = |e: &WimImageEntry| {
        e.name.to_ascii_uppercase().contains("STANDARD")
            || e.display.to_ascii_uppercase().contains("STANDARD")
    };

    // Prefer non-N Pro -> Enterprise -> Server Datacenter (Desktop) -> Server Standard (Desktop)
    // -> Server Datacenter (Core) -> Server Standard (Core) -> Index 1.
    let picked_entry = editions
        .iter()
        .find(|e| e.name.ends_with(" Pro") || e.name == "Windows 11 Pro" || e.name == "Windows 10 Pro")
        .or_else(|| editions.iter().find(|e| e.name.contains(" Pro ") && !e.name.ends_with(" N")))
        .or_else(|| editions.iter().find(|e| e.name.ends_with(" Enterprise")))
        .or_else(|| editions.iter().find(|e| has_datacenter(e) && !is_server_core(e)))
        .or_else(|| editions.iter().find(|e| has_standard(e) && !is_server_core(e)))
        .or_else(|| editions.iter().find(|e| has_datacenter(e)))
        .or_else(|| editions.iter().find(|e| has_standard(e)))
        .or_else(|| editions.first());
    let (pick, drv_tag, is_eval) = match picked_entry {
        Some(e) => {
            let combined = format!("{} {}", e.name, e.display);
            let tag = if combined.contains("2025") {
                "2k25"
            } else if combined.contains("2022") {
                "2k22"
            } else if combined.contains("Windows 10") {
                "w10"
            } else {
                "w11"
            };
            let eval = e.edition_id.to_ascii_lowercase().ends_with("eval")
                || e.display.to_ascii_lowercase().contains("evaluation")
                || e.name.to_ascii_lowercase().contains("evaluation");
            (e.idx, tag, eval)
        }
        None => (1, "w11", false),
    };
    Some((ui_lang, pick, drv_tag, is_eval))
}

fn read_wim_xml_at_offset(
    f: &mut File,
    file_len: u64,
    wim_off: u64,
) -> Option<(String, u32, &'static str, bool)> {
    use std::io::{Read, Seek, SeekFrom};

    let mut hdr = [0u8; 208];
    if f.seek(SeekFrom::Start(wim_off)).is_err() || f.read_exact(&mut hdr).is_err() {
        return None;
    }
    if &hdr[0..8] != b"MSWIM\0\0\0"
        || u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) != 208
    {
        return None;
    }
    let raw_size = u64::from_le_bytes([
        hdr[72], hdr[73], hdr[74], hdr[75], hdr[76], hdr[77], hdr[78], 0,
    ]);
    let xml_rel = u64::from_le_bytes([
        hdr[80], hdr[81], hdr[82], hdr[83], hdr[84], hdr[85], hdr[86], hdr[87],
    ]);
    if !(64..=4 * 1024 * 1024).contains(&raw_size) {
        return None;
    }
    let xml_pos = wim_off.checked_add(xml_rel)?;
    if xml_pos.saturating_add(raw_size) > file_len {
        return None;
    }
    let mut raw_xml = vec![0u8; raw_size as usize];
    f.seek(SeekFrom::Start(xml_pos)).ok()?;
    f.read_exact(&mut raw_xml).ok()?;
    let u16s: Vec<u16> = raw_xml
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let slice = if u16s.first() == Some(&0xFEFF) {
        &u16s[1..]
    } else {
        &u16s[..]
    };
    let xml = String::from_utf16_lossy(slice);
    parse_wim_xml_language_and_edition(&xml)
}

fn inspect_windows_iso_wim_metadata(iso_path: &Path) -> Option<(String, u32, &'static str, bool)> {
    use std::io::{Read, Seek, SeekFrom};

    const WIM_MAGIC: &[u8; 8] = b"MSWIM\0\0\0";
    const CHUNK: usize = 8 * 1024 * 1024;

    let mut f = File::open(iso_path).ok()?;
    let file_len = f.metadata().ok()?.len();

    // Fast path (<1 ms): jump directly to `sources/install.wim` via ISO9660 / Joliet directory.
    if let Ok(extents) = locate_iso9660_file_extents(iso_path, "sources/install.wim")
        && let Some(&(wim_off, _)) = extents.first()
        && let Some(found) = read_wim_xml_at_offset(&mut f, file_len, wim_off)
    {
        return Some(found);
    }

    // Fallback for UDF-only ISOs where ISO9660 bridge hides >4 GiB `install.wim`.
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
            if let Some(found) = read_wim_xml_at_offset(&mut f, file_len, wim_off) {
                return Some(found);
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
        <PathAndCredentials wcm:action="add" wcm:keyValue="5"><Path>D:\NetKVM\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="6"><Path>E:\NetKVM\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="7"><Path>F:\NetKVM\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="8"><Path>G:\NetKVM\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="9"><Path>D:\vioserial\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="10"><Path>E:\vioserial\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="11"><Path>F:\vioserial\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="12"><Path>G:\vioserial\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="13"><Path>D:\Balloon\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="14"><Path>E:\Balloon\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="15"><Path>F:\Balloon\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="16"><Path>D:\viorng\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="17"><Path>E:\viorng\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="18"><Path>F:\viorng\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="19"><Path>D:\viofs\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="20"><Path>E:\viofs\w11\{virtio_arch}</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="21"><Path>F:\viofs\w11\{virtio_arch}</Path></PathAndCredentials>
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
function Write-OskitLog([string]$msg) {
    Write-Host "[oskit-setup] $msg"
    try {
        $bytes = [System.Text.Encoding]::ASCII.GetBytes("[oskit-setup] $msg`r`n")
        $port = New-Object System.IO.Ports.SerialPort("COM1", 115200)
        $port.Open()
        $port.Write($bytes, 0, $bytes.Length)
        $port.Close()
    } catch {}
}
$osCaption = ""
try { $osCaption = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption } catch {}
$preferredOsTag = if ($osCaption -match "2025") { "2k25" } elseif ($osCaption -match "2022") { "2k22" } else { "w11" }
foreach ($drive in @("C", "D", "E", "F", "G")) {
    $virtioRoot = "${drive}:\"
    if (Test-Path (Join-Path $virtioRoot "vioserial")) {
        Write-OskitLog "Installing VirtIO ($preferredOsTag/$drvArch) drivers from $virtioRoot ..."
        $coreDirs = @("viostor", "vioserial", "NetKVM", "viorng", "viofs", "Balloon", "vioscsi", "viosock", "fwcfg", "qemufwcfg")
        foreach ($sub in $coreDirs) {
            $subPath = Join-Path $virtioRoot $sub
            if (Test-Path $subPath) {
                $exact = Join-Path (Join-Path $subPath $preferredOsTag) $drvArch
                $fallbackW11 = Join-Path (Join-Path $subPath "w11") $drvArch
                $fallbackW10 = Join-Path (Join-Path $subPath "w10") $drvArch
                $pickDir = if (Test-Path $exact) { $exact } elseif (Test-Path $fallbackW11) { $fallbackW11 } elseif (Test-Path $fallbackW10) { $fallbackW10 } else { "" }
                if ($pickDir -ne "") {
                    Get-ChildItem -Path $pickDir -Filter "*.inf" -ErrorAction SilentlyContinue |
                        ForEach-Object {
                            & pnputil.exe /add-driver $_.FullName /install | Out-Null
                            $global:LASTEXITCODE = 0
                        }
                }
            }
        }
        break
    }
}

try {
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
        $svcState = (Get-Service -Name "OSKitAgent").Status
        Write-OskitLog "OSKitAgent service state: $svcState"
        if ($svcState -ne "Running") {
            Write-OskitLog "FATAL: OSKitAgent failed to reach Running state (got $svcState)"
        }
    }
} catch {
    Write-OskitLog ("FATAL: OSKitAgent setup exception: " + $_.Exception.Message)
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

/// Inputs for [`bootstrap_android_image`].
#[derive(Debug, Clone)]
pub struct AndroidBootstrapOpts {
    /// Target architecture (`"amd64"` or `"arm64"`, aliases normalized).
    pub arch: String,
    /// Target image tag (e.g. `"oskit/android:15-amd64"`).
    pub tag: String,
    /// Optional local unpacked open-source Android rootfs directory (AOSP / Redroid / LineageOS).
    pub rootfs_dir: Option<PathBuf>,
    /// Optional local open-source Android rootfs tar archive (`.tar`, `.tar.gz`/`.tgz`, `.tar.zst`).
    pub rootfs_tar: Option<PathBuf>,
    /// Optional local external NativeBridge overlay directory (e.g. open-source Digitalis or user-supplied local overlay),
    /// copied into `/oskit/android-overlay/nativebridge`.
    pub native_bridge_dir: Option<PathBuf>,
    /// Virtual disk size for sparse ext4 `base.raw` (`0` uses [`DEFAULT_MOBILE_DISK_BYTES`]).
    pub disk_size_bytes: u64,
    /// Prebuilt `oskit-agent` Linux binary matching `arch`, injected into `/sbin/oskit-agent`.
    pub agent_binary: PathBuf,
}

impl AndroidBootstrapOpts {
    /// Creates default Android bootstrap options for `arch`, `tag`, and `agent_binary`.
    pub fn new(
        arch: impl Into<String>,
        tag: impl Into<String>,
        agent_binary: impl Into<PathBuf>,
    ) -> Self {
        Self {
            arch: arch.into(),
            tag: tag.into(),
            rootfs_dir: None,
            rootfs_tar: None,
            native_bridge_dir: None,
            disk_size_bytes: DEFAULT_MOBILE_DISK_BYTES,
            agent_binary: agent_binary.into(),
        }
    }
}

/// Inputs for [`bootstrap_openharmony_image`].
#[derive(Debug, Clone)]
pub struct OpenHarmonyBootstrapOpts {
    /// Target architecture (`"arm64"` or `"amd64"`, aliases normalized).
    pub arch: String,
    /// Target image tag (e.g. `"oskit/openharmony:5.0-arm64"`).
    pub tag: String,
    /// Optional local unpacked OpenHarmony standard-system rootfs directory.
    pub rootfs_dir: Option<PathBuf>,
    /// Optional local OpenHarmony rootfs tar archive (`.tar`, `.tar.gz`/`.tgz`, `.tar.zst`).
    pub rootfs_tar: Option<PathBuf>,
    /// Virtual disk size for sparse ext4 `base.raw` (`0` uses [`DEFAULT_MOBILE_DISK_BYTES`]).
    pub disk_size_bytes: u64,
    /// Prebuilt `oskit-agent` Linux binary matching `arch`, injected into `/sbin/oskit-agent`.
    pub agent_binary: PathBuf,
}

impl OpenHarmonyBootstrapOpts {
    /// Creates default OpenHarmony bootstrap options for `arch`, `tag`, and `agent_binary`.
    pub fn new(
        arch: impl Into<String>,
        tag: impl Into<String>,
        agent_binary: impl Into<PathBuf>,
    ) -> Self {
        Self {
            arch: arch.into(),
            tag: tag.into(),
            rootfs_dir: None,
            rootfs_tar: None,
            disk_size_bytes: DEFAULT_MOBILE_DISK_BYTES,
            agent_binary: agent_binary.into(),
        }
    }
}

/// Generates the default Android guest entrypoint hook (`/oskit/android-entry.sh`).
pub fn generate_android_entry_script() -> String {
    r#"#!/bin/sh
set -eu

PATH=/system/bin:/system/xbin:/vendor/bin:/sbin:/usr/sbin:/bin:/usr/bin
export PATH

# Ensure binderfs and binder device symlinks are ready for Android IPC.
mkdir -p /dev/binderfs /dev/shm /run /data /oskit/android-overlay
if [ ! -e /dev/binderfs/binder-control ]; then
    mount -t binder binder /dev/binderfs 2>/dev/null || true
fi
for dev in binder hwbinder vndbinder; do
    if [ -e "/dev/binderfs/${dev}" ] && [ ! -e "/dev/${dev}" ]; then
        ln -sf "/dev/binderfs/${dev}" "/dev/${dev}" 2>/dev/null || true
    fi
done

# Resolve per-instance Android serial number injected by oskit-agent.
SERIAL="${OSKIT_MOBILE_SERIAL:-}"
if [ -z "${SERIAL}" ] && [ -r /run/oskit-mobile-serial ]; then
    SERIAL="$(tr -d '\r\n' < /run/oskit-mobile-serial 2>/dev/null || true)"
fi
if [ -z "${SERIAL}" ]; then
    SERIAL="oskit-android-$(hostname 2>/dev/null || echo 0001)"
fi
export OSKIT_MOBILE_SERIAL="${SERIAL}"
export ANDROID_SERIAL="${SERIAL}"

# Expose optional external NativeBridge overlay directory when present.
if [ -d /oskit/android-overlay/nativebridge ]; then
    export OSKIT_ANDROID_NATIVE_BRIDGE_DIR="/oskit/android-overlay/nativebridge"
fi

# Configure ADB over TCP 5555 when setprop/adbd are available.
if command -v setprop >/dev/null 2>&1; then
    setprop ro.serialno "${SERIAL}" 2>/dev/null || true
    setprop service.adb.tcp.port 5555 2>/dev/null || true
    setprop persist.adb.tcp.port 5555 2>/dev/null || true
fi

if [ -x /init ]; then
    exec /init \
        "androidboot.serialno=${SERIAL}" \
        "androidboot.selinux=permissive" \
        "service.adb.tcp.port=5555"
fi

if command -v adbd >/dev/null 2>&1; then
    exec adbd --root_seclabel=u:r:su:s0
fi

echo "[oskit-android-entry] ready (serial=${SERIAL}, adb_port=5555)"
exec /bin/sh
"#
    .to_string()
}

/// Generates the default OpenHarmony guest entrypoint hook (`/oskit/ohos-entry.sh`).
pub fn generate_openharmony_entry_script() -> String {
    r#"#!/bin/sh
set -eu

PATH=/system/bin:/bin:/sbin:/usr/sbin:/usr/bin
export PATH

mkdir -p /dev/binderfs /dev/shm /run /data /oskit
if [ ! -e /dev/binderfs/binder-control ]; then
    mount -t binder binder /dev/binderfs 2>/dev/null || true
fi

SERIAL="${OSKIT_MOBILE_SERIAL:-}"
if [ -z "${SERIAL}" ] && [ -r /run/oskit-mobile-serial ]; then
    SERIAL="$(tr -d '\r\n' < /run/oskit-mobile-serial 2>/dev/null || true)"
fi
if [ -z "${SERIAL}" ]; then
    SERIAL="oskit-ohos-$(hostname 2>/dev/null || echo 0001)"
fi
export OSKIT_MOBILE_SERIAL="${SERIAL}"
export HDC_SERVER_PORT="${HDC_SERVER_PORT:-8710}"

if command -v param >/dev/null 2>&1; then
    param set persist.hdc.mode tcp 2>/dev/null || true
    param set persist.hdc.port 8710 2>/dev/null || true
    param set const.product.serial "${SERIAL}" 2>/dev/null || true
fi

if [ -x /bin/init ]; then
    exec /bin/init
elif [ -x /init ]; then
    exec /init
fi

if command -v hdcd >/dev/null 2>&1; then
    exec hdcd -t -p 8710
fi

echo "[oskit-ohos-entry] ready (serial=${SERIAL}, hdc_port=8710)"
exec /bin/sh
"#
    .to_string()
}

/// Builds a sparse ext4 root disk from an open-source Android rootfs directory and/or tar archive,
/// injects `oskit-agent` (`/sbin/oskit-agent`), `/oskit/android-entry.sh`, and optional local
/// `native_bridge_dir` overlay (`/oskit/android-overlay/nativebridge`), then imports it into [`ImageDb`].
pub fn bootstrap_android_image(db: &ImageDb, opts: &AndroidBootstrapOpts) -> Result<ImageRecord> {
    let arch = normalize_arch(&opts.arch);
    if arch != "amd64" && arch != "arm64" {
        return Err(ImageError::InvalidPlatform(format!(
            "android bootstrap supports amd64/arm64, got '{arch}'"
        )));
    }
    let tag_ref = ImageRef::parse(&opts.tag)?;
    let disk_size_bytes = resolve_mobile_disk_size(opts.disk_size_bytes)?;

    validate_mobile_inputs(
        opts.rootfs_dir.as_deref(),
        opts.rootfs_tar.as_deref(),
        &opts.agent_binary,
    )?;
    if let Some(ref nb_dir) = opts.native_bridge_dir
        && !nb_dir.is_dir()
    {
        return Err(ImageError::ContextPathNotFound(nb_dir.clone()));
    }

    let work_dir = db
        .staging_dir()
        .join(format!("android-bootstrap-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&work_dir)?;
    let _guard = TempDirGuard::new(work_dir.clone());

    let staging_rootfs = work_dir.join("rootfs");
    fs::create_dir_all(&staging_rootfs)?;
    let staging_root = fs::canonicalize(&staging_rootfs)?;

    let mut deferred_symlinks = stage_mobile_rootfs(
        &staging_root,
        opts.rootfs_dir.as_deref(),
        opts.rootfs_tar.as_deref(),
        &opts.agent_binary,
    )?;

    ensure_entry_script(
        &staging_root,
        "oskit/android-entry.sh",
        &generate_android_entry_script(),
        &mut deferred_symlinks,
    )?;

    if let Some(ref nb_dir) = opts.native_bridge_dir {
        let overlay_dst = ensure_confined_dir(&staging_root, "oskit/android-overlay/nativebridge")?;
        copy_tree_confined_deferred(
            nb_dir,
            &overlay_dst,
            Path::new("oskit/android-overlay/nativebridge"),
            &mut deferred_symlinks,
        )?;
    }

    materialize_deferred_symlinks(&staging_root, &deferred_symlinks)?;

    let raw_path = work_dir.join("base.raw");
    build_sparse_ext4_root_disk(&staging_root, &raw_path, disk_size_bytes, "oskit-android")?;

    let mut config = VmImageConfig::default_for("android", &arch);
    config.os = "android".to_string();
    config.architecture = arch.clone();
    config.boot.mode = BootMode::DirectKernel;
    config.boot.machine = Some(if arch == "arm64" {
        "virt".to_string()
    } else {
        "q35".to_string()
    });
    config.boot.kernel_filename = Some("vmlinuz".to_string());
    config.boot.initrd_filename = None;
    let console = if arch == "arm64" { "ttyAMA0" } else { "ttyS0" };
    config.boot.cmdline = Some(format!(
        "console={console} root=/dev/vda rootfstype=ext4 rw rootwait init=/sbin/oskit-agent androidboot.selinux=permissive quiet loglevel=3 random.trust_cpu=on"
    ));
    config.defaults = VmDefaultsConfig {
        cpus: 4,
        memory_mib: 4096,
        disk_gb: disk_size_bytes.div_ceil(1024 * 1024 * 1024).max(1),
    };
    config.runtime.exposed_ports = vec!["5555/tcp".to_string()];
    config.runtime.entrypoint = vec!["/oskit/android-entry.sh".to_string()];
    config
        .runtime
        .labels
        .insert("io.oskit.mobile.mode".to_string(), "android".to_string());
    config
        .runtime
        .labels
        .insert("io.oskit.mobile.adb_port".to_string(), "5555".to_string());
    if opts.native_bridge_dir.is_some() {
        config.runtime.labels.insert(
            "io.oskit.android.native_bridge".to_string(),
            "custom".to_string(),
        );
    }

    db.import_local_raw_image(LocalImportRequest {
        tag: tag_ref,
        config,
        raw_path,
        boot_dir: None,
        pack_options: PackOptions::default(),
        seal_readonly: true,
    })
}

/// Builds a sparse ext4 root disk from an OpenHarmony standard-system rootfs directory and/or
/// tar archive, injects `oskit-agent` (`/sbin/oskit-agent`) and `/oskit/ohos-entry.sh`, then
/// imports it into [`ImageDb`].
pub fn bootstrap_openharmony_image(
    db: &ImageDb,
    opts: &OpenHarmonyBootstrapOpts,
) -> Result<ImageRecord> {
    let arch = normalize_arch(&opts.arch);
    if arch != "amd64" && arch != "arm64" {
        return Err(ImageError::InvalidPlatform(format!(
            "openharmony bootstrap supports arm64/amd64, got '{arch}'"
        )));
    }
    let tag_ref = ImageRef::parse(&opts.tag)?;
    let disk_size_bytes = resolve_mobile_disk_size(opts.disk_size_bytes)?;

    validate_mobile_inputs(
        opts.rootfs_dir.as_deref(),
        opts.rootfs_tar.as_deref(),
        &opts.agent_binary,
    )?;

    let work_dir = db
        .staging_dir()
        .join(format!("openharmony-bootstrap-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&work_dir)?;
    let _guard = TempDirGuard::new(work_dir.clone());

    let staging_rootfs = work_dir.join("rootfs");
    fs::create_dir_all(&staging_rootfs)?;
    let staging_root = fs::canonicalize(&staging_rootfs)?;

    let mut deferred_symlinks = stage_mobile_rootfs(
        &staging_root,
        opts.rootfs_dir.as_deref(),
        opts.rootfs_tar.as_deref(),
        &opts.agent_binary,
    )?;

    ensure_entry_script(
        &staging_root,
        "oskit/ohos-entry.sh",
        &generate_openharmony_entry_script(),
        &mut deferred_symlinks,
    )?;

    materialize_deferred_symlinks(&staging_root, &deferred_symlinks)?;

    let raw_path = work_dir.join("base.raw");
    build_sparse_ext4_root_disk(&staging_root, &raw_path, disk_size_bytes, "oskit-ohos")?;

    let mut config = VmImageConfig::default_for("openharmony", &arch);
    config.os = "openharmony".to_string();
    config.architecture = arch.clone();
    config.boot.mode = BootMode::DirectKernel;
    config.boot.machine = Some(if arch == "arm64" {
        "virt".to_string()
    } else {
        "q35".to_string()
    });
    config.boot.kernel_filename = Some("vmlinuz".to_string());
    config.boot.initrd_filename = None;
    let console = if arch == "arm64" { "ttyAMA0" } else { "ttyS0" };
    config.boot.cmdline = Some(format!(
        "console={console} root=/dev/vda rootfstype=ext4 rw rootwait init=/sbin/oskit-agent quiet loglevel=3 random.trust_cpu=on"
    ));
    config.defaults = VmDefaultsConfig {
        cpus: 4,
        memory_mib: 4096,
        disk_gb: disk_size_bytes.div_ceil(1024 * 1024 * 1024).max(1),
    };
    config.runtime.exposed_ports = vec!["8710/tcp".to_string()];
    config.runtime.entrypoint = vec!["/oskit/ohos-entry.sh".to_string()];
    config.runtime.labels.insert(
        "io.oskit.mobile.mode".to_string(),
        "openharmony".to_string(),
    );
    config
        .runtime
        .labels
        .insert("io.oskit.mobile.hdc_port".to_string(), "8710".to_string());

    db.import_local_raw_image(LocalImportRequest {
        tag: tag_ref,
        config,
        raw_path,
        boot_dir: None,
        pack_options: PackOptions::default(),
        seal_readonly: true,
    })
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn resolve_mobile_disk_size(requested: u64) -> Result<u64> {
    if requested == 0 {
        return Ok(DEFAULT_MOBILE_DISK_BYTES);
    }
    if requested < MIN_MOBILE_DISK_BYTES {
        return Err(ImageError::InvalidManifest(format!(
            "mobile root disk size must be at least {MIN_MOBILE_DISK_BYTES} bytes, got {requested}"
        )));
    }
    Ok(requested)
}

fn validate_mobile_inputs(
    rootfs_dir: Option<&Path>,
    rootfs_tar: Option<&Path>,
    agent_binary: &Path,
) -> Result<()> {
    if rootfs_dir.is_none() && rootfs_tar.is_none() {
        return Err(ImageError::InvalidManifest(
            "at least one of rootfs_dir or rootfs_tar must be provided".to_string(),
        ));
    }
    if let Some(dir) = rootfs_dir
        && !dir.is_dir()
    {
        return Err(ImageError::ContextPathNotFound(dir.to_path_buf()));
    }
    if let Some(tar_path) = rootfs_tar
        && !tar_path.is_file()
    {
        return Err(ImageError::ContextPathNotFound(tar_path.to_path_buf()));
    }
    if !agent_binary.is_file() {
        return Err(ImageError::ContextPathNotFound(agent_binary.to_path_buf()));
    }
    Ok(())
}

fn detect_tar_media_type(tar_path: &Path) -> Result<&'static str> {
    let mut f = File::open(tar_path)?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic)?;
    if n >= 2 && magic[0] == 0x1F && magic[1] == 0x8B {
        Ok(MEDIA_TYPE_OCI_LAYER_GZIP)
    } else if n >= 4 && magic == [0x28, 0xB5, 0x2F, 0xFD] {
        Ok(MEDIA_TYPE_OCI_LAYER_ZSTD)
    } else {
        Ok(MEDIA_TYPE_OCI_LAYER_TAR)
    }
}

const MAX_MOBILE_ROOTFS_UNPACK_BYTES: u64 = 16 * 1024 * 1024 * 1024;

fn stage_mobile_rootfs(
    staging_root: &Path,
    rootfs_dir: Option<&Path>,
    rootfs_tar: Option<&Path>,
    agent_binary: &Path,
) -> Result<BTreeMap<PathBuf, PathBuf>> {
    let mut deferred_symlinks: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    if let Some(tar_path) = rootfs_tar {
        let media_type = detect_tar_media_type(tar_path)?;
        extract_mobile_rootfs_tar_deferred(
            tar_path,
            media_type,
            staging_root,
            &mut deferred_symlinks,
        )?;
    }
    if let Some(dir_path) = rootfs_dir {
        copy_tree_confined_deferred(dir_path, staging_root, Path::new(""), &mut deferred_symlinks)?;
    }

    for base_dir in ["sbin", "oskit", "dev", "proc", "sys", "tmp", "run", "data"] {
        let rel = sanitize_archive_path(Path::new(base_dir))?;
        deferred_symlinks.remove(&rel);
        let _ = ensure_confined_dir(staging_root, base_dir)?;
    }

    deferred_symlinks.remove(Path::new("sbin/oskit-agent"));
    inject_agent_binary(staging_root, agent_binary)?;
    Ok(deferred_symlinks)
}

/// Validates a guest rootfs symlink target (supporting guest-internal absolute targets such as
/// `etc -> /system/etc` or `bin/sh -> /bin/busybox` common in AOSP / Redroid / OpenHarmony)
/// while rejecting any traversal escaping the guest root `/` or Windows prefixes.
///
/// Safety relies on two-phase staging: regular files and directories are unpacked first without
/// creating symlinks in `staging_root`, and validated symlinks are materialized only right before
/// `mkfs.ext4 -d` so host writes can never follow a guest-absolute symlink onto the host FS.
fn validate_guest_rootfs_symlink_target(entry_rel: &Path, target: &Path) -> Result<()> {
    if target.as_os_str().is_empty() {
        return Err(ImageError::UnsafeArchivePath(format!(
            "{} -> <empty>",
            entry_rel.display()
        )));
    }
    if target.to_string_lossy().contains('\0') {
        return Err(ImageError::UnsafeArchivePath(format!(
            "{} -> {}",
            entry_rel.display(),
            target.display()
        )));
    }
    if target
        .components()
        .any(|c| matches!(c, Component::Prefix(_)))
    {
        return Err(ImageError::UnsafeArchivePath(format!(
            "{} -> {}",
            entry_rel.display(),
            target.display()
        )));
    }
    if target.is_absolute() {
        let mut depth: isize = 0;
        for comp in target.components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(_) => depth += 1,
                Component::ParentDir => {
                    depth -= 1;
                    if depth < 0 {
                        return Err(ImageError::UnsafeArchivePath(format!(
                            "{} -> {}",
                            entry_rel.display(),
                            target.display()
                        )));
                    }
                }
                Component::Prefix(_) => {
                    return Err(ImageError::UnsafeArchivePath(format!(
                        "{} -> {}",
                        entry_rel.display(),
                        target.display()
                    )));
                }
            }
        }
        return Ok(());
    }
    validate_symlink_target(entry_rel, target)
}

fn ensure_no_deferred_symlink_ancestor(
    rel: &Path,
    deferred_symlinks: &BTreeMap<PathBuf, PathBuf>,
) -> Result<()> {
    let mut cur = PathBuf::new();
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            if let Component::Normal(part) = comp {
                cur.push(part);
                if deferred_symlinks.contains_key(&cur) {
                    return Err(ImageError::UnsafeArchivePath(rel.display().to_string()));
                }
            }
        }
    }
    Ok(())
}

fn extract_mobile_rootfs_tar_deferred(
    layer_path: &Path,
    media_type: &str,
    dest_root: &Path,
    deferred_symlinks: &mut BTreeMap<PathBuf, PathBuf>,
) -> Result<()> {
    let file = File::open(layer_path)?;
    match media_type {
        MEDIA_TYPE_OCI_LAYER_ZSTD => {
            let dec = zstd::stream::read::Decoder::new(file)?;
            extract_mobile_tar_reader_deferred(dec, dest_root, deferred_symlinks)
        }
        MEDIA_TYPE_OCI_LAYER_GZIP => {
            let dec = flate2::read::GzDecoder::new(file);
            extract_mobile_tar_reader_deferred(dec, dest_root, deferred_symlinks)
        }
        MEDIA_TYPE_OCI_LAYER_TAR => {
            extract_mobile_tar_reader_deferred(file, dest_root, deferred_symlinks)
        }
        other => Err(ImageError::UnsupportedMediaType(other.to_string())),
    }
}

fn extract_mobile_tar_reader_deferred<R: Read>(
    reader: R,
    dest_root: &Path,
    deferred_symlinks: &mut BTreeMap<PathBuf, PathBuf>,
) -> Result<()> {
    let mut limited = LimitedTarReader::new(reader, MAX_MOBILE_ROOTFS_UNPACK_BYTES);
    let mut archive = tar::Archive::new(&mut limited);
    archive.set_preserve_permissions(true);

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();
        let rel = sanitize_archive_path(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
        ensure_components_confined(dest_root, parent)?;
        ensure_no_deferred_symlink_ancestor(&rel, deferred_symlinks)?;

        if let Some(name) = rel.file_name().and_then(|n| n.to_str()) {
            if name == ".wh..wh..opq" {
                let target_dir = dest_root.join(parent);
                if let Ok(meta) = fs::symlink_metadata(&target_dir)
                    && meta.is_dir()
                {
                    for child in fs::read_dir(&target_dir)? {
                        let p = child?.path();
                        if fs::symlink_metadata(&p)
                            .map(|m| m.is_dir())
                            .unwrap_or(false)
                        {
                            let _ = fs::remove_dir_all(&p);
                        } else {
                            let _ = fs::remove_file(&p);
                        }
                    }
                }
                deferred_symlinks.retain(|k, _| k.parent() != Some(parent));
                continue;
            }
            if let Some(victim) = name.strip_prefix(".wh.") {
                if victim.is_empty()
                    || victim == "."
                    || victim == ".."
                    || victim.contains('/')
                    || victim.contains('\\')
                {
                    return Err(ImageError::UnsafeArchivePath(raw_path.display().to_string()));
                }
                let victim_rel = parent.join(victim);
                deferred_symlinks.remove(&victim_rel);
                let victim_path = dest_root.join(&victim_rel);
                if let Ok(meta) = fs::symlink_metadata(&victim_path) {
                    if meta.is_dir() {
                        let _ = fs::remove_dir_all(&victim_path);
                    } else {
                        let _ = fs::remove_file(&victim_path);
                    }
                }
                continue;
            }
        }

        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() {
            let link_name = entry
                .link_name()?
                .ok_or_else(|| ImageError::UnsafeArchivePath(rel.display().to_string()))?
                .into_owned();
            validate_guest_rootfs_symlink_target(&rel, &link_name)?;
            let target = dest_root.join(&rel);
            if let Ok(meta) = fs::symlink_metadata(&target) {
                if meta.is_dir() {
                    let _ = fs::remove_dir_all(&target);
                } else {
                    let _ = fs::remove_file(&target);
                }
            }
            deferred_symlinks.insert(rel, link_name);
            continue;
        }
        if entry_type.is_hard_link() {
            let link_name = entry
                .link_name()?
                .ok_or_else(|| ImageError::UnsafeArchivePath(rel.display().to_string()))?;
            let clean_link = sanitize_archive_path(&link_name)?;
            if clean_link.as_os_str().is_empty()
                || deferred_symlinks.contains_key(&clean_link)
            {
                return Err(ImageError::UnsafeArchivePath(link_name.display().to_string()));
            }
            ensure_components_confined(dest_root, &clean_link)?;
            let dst = dest_root.join(&rel);
            if let Some(p) = dst.parent() {
                fs::create_dir_all(p)?;
            }
            deferred_symlinks.remove(&rel);
            if fs::symlink_metadata(&dst).is_ok() {
                let _ = fs::remove_file(&dst);
            }
            fs::hard_link(dest_root.join(&clean_link), &dst)?;
            continue;
        }
        if entry_type.is_dir() || entry_type.is_file() {
            deferred_symlinks.remove(&rel);
            let dst = dest_root.join(&rel);
            if let Some(p) = dst.parent() {
                fs::create_dir_all(p)?;
            }
            if let Ok(meta) = fs::symlink_metadata(&dst)
                && meta.file_type().is_symlink()
            {
                fs::remove_file(&dst)?;
            }
            entry.unpack(&dst)?;
        }
    }
    if limited.exceeded {
        return Err(ImageError::InvalidManifest(format!(
            "tar archive exceeds maximum unpacked size ({MAX_MOBILE_ROOTFS_UNPACK_BYTES} bytes)"
        )));
    }
    Ok(())
}

fn materialize_deferred_symlinks(
    staging_root: &Path,
    deferred_symlinks: &BTreeMap<PathBuf, PathBuf>,
) -> Result<()> {
    for (rel, link_target) in deferred_symlinks {
        let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
        ensure_components_confined(staging_root, parent_rel)?;
        let dst_path = staging_root.join(rel);
        if let Some(parent) = dst_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = fs::symlink_metadata(&dst_path) {
            if meta.is_dir() {
                let _ = fs::remove_dir_all(&dst_path);
            } else {
                let _ = fs::remove_file(&dst_path);
            }
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(link_target, &dst_path)?;
        }
        #[cfg(not(unix))]
        {
            return Err(ImageError::UnsafeArchivePath(format!(
                "symlinks are unsupported on this host: {} -> {}",
                rel.display(),
                link_target.display()
            )));
        }
    }
    Ok(())
}

fn ensure_confined_dir(rootfs_root: &Path, rel_str: &str) -> Result<PathBuf> {
    let rel = sanitize_archive_path(Path::new(rel_str))?;
    ensure_components_confined(rootfs_root, &rel)?;
    let full = rootfs_root.join(&rel);
    if let Ok(meta) = fs::symlink_metadata(&full) {
        if meta.file_type().is_symlink() {
            return Err(ImageError::UnsafeArchivePath(rel.display().to_string()));
        }
        if !meta.is_dir() {
            return Err(ImageError::InvalidManifest(format!(
                "expected directory at '{}' inside rootfs",
                rel.display()
            )));
        }
    } else {
        fs::create_dir_all(&full)?;
    }
    Ok(full)
}

fn inject_agent_binary(rootfs_root: &Path, agent_binary: &Path) -> Result<()> {
    let rel = Path::new("sbin/oskit-agent");
    ensure_components_confined(rootfs_root, rel)?;
    let dst = rootfs_root.join(rel);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(&dst)
        && meta.file_type().is_symlink()
    {
        fs::remove_file(&dst)?;
    }
    fs::copy(agent_binary, &dst)?;
    set_executable_mode(&dst, 0o755)?;
    Ok(())
}

fn ensure_entry_script(
    rootfs_root: &Path,
    rel_path: &str,
    default_content: &str,
    deferred_symlinks: &mut BTreeMap<PathBuf, PathBuf>,
) -> Result<()> {
    let rel = sanitize_archive_path(Path::new(rel_path))?;
    ensure_components_confined(rootfs_root, &rel)?;
    if deferred_symlinks.contains_key(&rel) {
        return Ok(());
    }
    let dst = rootfs_root.join(&rel);
    match fs::symlink_metadata(&dst) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                let link_target = fs::read_link(&dst)?;
                validate_guest_rootfs_symlink_target(&rel, &link_target)?;
            }
            return Ok(());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&dst, default_content.as_bytes())?;
    set_executable_mode(&dst, 0o755)?;
    Ok(())
}

fn set_executable_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

fn copy_tree_confined_deferred(
    src_root: &Path,
    dst_root: &Path,
    prefix_under_staging: &Path,
    deferred_symlinks: &mut BTreeMap<PathBuf, PathBuf>,
) -> Result<()> {
    fs::create_dir_all(dst_root)?;
    let canonical_dst = fs::canonicalize(dst_root)?;
    copy_tree_confined_deferred_inner(
        src_root,
        src_root,
        &canonical_dst,
        prefix_under_staging,
        deferred_symlinks,
    )
}

fn copy_tree_confined_deferred_inner(
    src_base: &Path,
    cur_src: &Path,
    dst_root: &Path,
    prefix_under_staging: &Path,
    deferred_symlinks: &mut BTreeMap<PathBuf, PathBuf>,
) -> Result<()> {
    for entry_res in fs::read_dir(cur_src)? {
        let entry = entry_res?;
        let src_path = entry.path();
        let raw_rel = src_path
            .strip_prefix(src_base)
            .map_err(|_| ImageError::UnsafeArchivePath(src_path.display().to_string()))?;
        let rel = sanitize_archive_path(raw_rel)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let full_rel = if prefix_under_staging.as_os_str().is_empty() {
            rel.clone()
        } else {
            prefix_under_staging.join(&rel)
        };
        let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
        ensure_components_confined(dst_root, parent_rel)?;
        ensure_no_deferred_symlink_ancestor(&full_rel, deferred_symlinks)?;

        let meta = fs::symlink_metadata(&src_path)?;
        let dst_path = dst_root.join(&rel);
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&src_path)?;
            validate_guest_rootfs_symlink_target(&full_rel, &link_target)?;
            deferred_symlinks.insert(full_rel, link_target);
        } else if meta.is_dir() {
            deferred_symlinks.remove(&full_rel);
            if let Ok(existing) = fs::symlink_metadata(&dst_path)
                && existing.file_type().is_symlink()
            {
                return Err(ImageError::UnsafeArchivePath(rel.display().to_string()));
            }
            fs::create_dir_all(&dst_path)?;
            copy_tree_confined_deferred_inner(
                src_base,
                &src_path,
                dst_root,
                prefix_under_staging,
                deferred_symlinks,
            )?;
        } else if meta.is_file() {
            deferred_symlinks.remove(&full_rel);
            if let Some(parent) = dst_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if let Ok(existing) = fs::symlink_metadata(&dst_path)
                && existing.file_type().is_symlink()
            {
                fs::remove_file(&dst_path)?;
            }
            fs::copy(&src_path, &dst_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let src_mode = meta.permissions().mode() & 0o777;
                fs::set_permissions(&dst_path, fs::Permissions::from_mode(src_mode))?;
            }
        }
    }
    Ok(())
}

fn find_ext4_mkfs_tool() -> Option<(&'static str, PathBuf)> {
    let candidates = ["mkfs.ext4", "mke2fs"];
    let fallback_dirs = [
        "/sbin",
        "/usr/sbin",
        "/opt/homebrew/opt/e2fsprogs/sbin",
        "/usr/local/opt/e2fsprogs/sbin",
    ];
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            for name in candidates {
                let p = dir.join(name);
                if p.is_file() {
                    return Some((name, p));
                }
            }
        }
    }
    for dir in fallback_dirs {
        for name in candidates {
            let p = Path::new(dir).join(name);
            if p.is_file() {
                return Some((name, p));
            }
        }
    }
    None
}

fn build_sparse_ext4_root_disk(
    staging_rootfs: &Path,
    raw_path: &Path,
    disk_size_bytes: u64,
    volume_label: &str,
) -> Result<()> {
    SparseWriter::create(raw_path, disk_size_bytes)?.sync_all()?;
    let Some((tool_name, tool_path)) = find_ext4_mkfs_tool() else {
        return Err(ImageError::ExternalTool {
            tool: "mkfs.ext4".to_string(),
            message: "neither mkfs.ext4 nor mke2fs found in PATH or standard e2fsprogs locations"
                .to_string(),
        });
    };

    let mut cmd = Command::new(&tool_path);
    if tool_name == "mke2fs" {
        cmd.arg("-t").arg("ext4");
    }
    cmd.arg("-F")
        .arg("-d")
        .arg(staging_rootfs)
        .arg("-L")
        .arg(volume_label)
        .arg("-m")
        .arg("0")
        .arg("-E")
        .arg("root_owner=0:0,lazy_itable_init=1,nodiscard")
        .arg(raw_path);

    let output = cmd.output().map_err(|e| ImageError::ExternalTool {
        tool: tool_name.to_string(),
        message: format!("failed to spawn {tool_name}: {e}"),
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(ImageError::ExternalTool {
            tool: tool_name.to_string(),
            message: format!(
                "exit {}: {}{}",
                output.status,
                stderr.trim(),
                if stdout.trim().is_empty() {
                    String::new()
                } else {
                    format!(" ({})", stdout.trim())
                }
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        AndroidBootstrapOpts, OpenHarmonyBootstrapOpts, bootstrap_android_image,
        bootstrap_openharmony_image, parse_wim_xml_language_and_edition,
    };
    use crate::error::ImageError;
    use crate::imagedb::ImageDb;
    use crate::spec::BootMode;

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
            Some(("en-GB".to_string(), 6, "w11", false))
        );

        let server_2025 = r#"<WIM>
          <IMAGE INDEX="1"><NAME>Windows Server 2025 SERVERSTANDARDCORE</NAME><DISPLAYNAME>Windows Server 2025 Standard Evaluation</DISPLAYNAME><EDITIONID>ServerStandardEval</EDITIONID><WINDOWS><LANGUAGES><DEFAULT>en-US</DEFAULT></LANGUAGES></WINDOWS></IMAGE>
          <IMAGE INDEX="2"><NAME>Windows Server 2025 SERVERSTANDARD</NAME><DISPLAYNAME>Windows Server 2025 Standard Evaluation (Desktop Experience)</DISPLAYNAME><EDITIONID>ServerStandardEval</EDITIONID><WINDOWS><LANGUAGES><DEFAULT>en-US</DEFAULT></LANGUAGES></WINDOWS></IMAGE>
          <IMAGE INDEX="3"><NAME>Windows Server 2025 SERVERDATACENTERCORE</NAME><DISPLAYNAME>Windows Server 2025 Datacenter Evaluation</DISPLAYNAME><EDITIONID>ServerDatacenterEval</EDITIONID><WINDOWS><LANGUAGES><DEFAULT>en-US</DEFAULT></LANGUAGES></WINDOWS></IMAGE>
          <IMAGE INDEX="4"><NAME>Windows Server 2025 SERVERDATACENTER</NAME><DISPLAYNAME>Windows Server 2025 Datacenter Evaluation (Desktop Experience)</DISPLAYNAME><EDITIONID>ServerDatacenterEval</EDITIONID><WINDOWS><LANGUAGES><DEFAULT>en-US</DEFAULT></LANGUAGES></WINDOWS></IMAGE>
        </WIM>"#;
        assert_eq!(
            parse_wim_xml_language_and_edition(server_2025),
            Some(("en-US".to_string(), 4, "2k25", true))
        );
    }

    #[test]
    fn autounattend_xml_escapes_malicious_ui_lang() {
        let base_xml = "<UILanguage>en-US</UILanguage><SystemLocale>en-US</SystemLocale>";
        let injected = super::apply_wim_metadata_to_autounattend_xml(
            base_xml.to_string(),
            "en-GB</UILanguage><RunSynchronous>&\"'",
            1,
            "w11",
            false,
        );
        assert!(
            !injected.contains("<RunSynchronous>"),
            "raw XML injection must be escaped: {injected}"
        );
        assert!(injected.contains("&lt;/UILanguage&gt;&lt;RunSynchronous&gt;&amp;&quot;&apos;"));
    }

    #[test]
    fn ipsw_deflate_bomb_rejected_by_take_limit() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;

        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/test-image")
            .join(format!("ipsw-bomb-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let ipsw = dir.join("bomb.ipsw");

        // Compress 33 MiB of zeros (compresses to ~35 KiB) while lying in ZIP header that uncomp_sz = 100.
        let mut comp = Vec::new();
        {
            let mut enc = DeflateEncoder::new(&mut comp, Compression::fast());
            let zeros = vec![0u8; 1024 * 1024];
            for _ in 0..33 {
                enc.write_all(&zeros).unwrap();
            }
            enc.finish().unwrap();
        }
        let name = b"Restore.plist";
        let mut zip = Vec::new();
        // Local File Header
        zip.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        zip.extend_from_slice(&20u16.to_le_bytes()); // version
        zip.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip.extend_from_slice(&8u16.to_le_bytes()); // method = deflate
        zip.extend_from_slice(&0u32.to_le_bytes()); // time/date
        zip.extend_from_slice(&0u32.to_le_bytes()); // crc
        zip.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        zip.extend_from_slice(&100u32.to_le_bytes()); // spoofed small uncomp_sz
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
        zip.extend_from_slice(name);
        zip.extend_from_slice(&comp);

        let cd_off = zip.len() as u32;
        // Central Directory Header
        zip.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&8u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        zip.extend_from_slice(&100u32.to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes()); // lfh offset = 0
        zip.extend_from_slice(name);
        let cd_size = (zip.len() as u32) - cd_off;

        // EOCD
        zip.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_off.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());

        std::fs::write(&ipsw, &zip).unwrap();
        let err = super::inspect_macos_ipsw_metadata(&ipsw);
        assert!(err.is_err(), "33 MiB deflate bomb in Restore.plist must be rejected");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn mobile_test_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/test-image")
            .join(format!("{tag}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn read_ext4_magic(raw_path: &std::path::Path) -> u16 {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(raw_path).unwrap();
        f.seek(SeekFrom::Start(1024 + 56)).unwrap();
        let mut buf = [0u8; 2];
        f.read_exact(&mut buf).unwrap();
        u16::from_le_bytes(buf)
    }

    fn debugfs_cat(raw_path: &std::path::Path, guest_path: &str) -> Option<String> {
        let out = std::process::Command::new("debugfs")
            .arg("-R")
            .arg(format!("cat {guest_path}"))
            .arg(raw_path)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    #[test]
    fn android_bootstrap_dir_and_native_bridge_overlay_imports_ext4() {
        let dir = mobile_test_dir("android-dir-nb");
        let db = ImageDb::open(dir.join("db")).unwrap();

        let rootfs = dir.join("android-rootfs");
        std::fs::create_dir_all(rootfs.join("system/bin")).unwrap();
        std::fs::write(rootfs.join("system/build.prop"), b"ro.build.version.release=15\n").unwrap();

        let nb_dir = dir.join("digitalis-overlay");
        std::fs::create_dir_all(nb_dir.join("lib64")).unwrap();
        std::fs::write(
            nb_dir.join("lib64/libdigitalis.so"),
            b"fake-digitalis-bridge-binary",
        )
        .unwrap();

        let agent = dir.join("oskit-agent-amd64");
        std::fs::write(&agent, b"#!/bin/sh\necho fake-agent\n").unwrap();

        let mut opts = AndroidBootstrapOpts::new("x86_64", "oskit/android:15-amd64", &agent);
        opts.rootfs_dir = Some(rootfs);
        opts.native_bridge_dir = Some(nb_dir);
        opts.disk_size_bytes = 32 * 1024 * 1024;

        let rec = bootstrap_android_image(&db, &opts).unwrap();
        assert_eq!(rec.config.os, "android");
        assert_eq!(rec.config.architecture, "amd64");
        assert_eq!(rec.config.boot.mode, BootMode::DirectKernel);
        assert!(rec.config.runtime.exposed_ports.contains(&"5555/tcp".to_string()));
        assert_eq!(
            rec.config.runtime.labels.get("io.oskit.mobile.mode").map(String::as_str),
            Some("android")
        );
        assert_eq!(
            rec.config.runtime.labels.get("io.oskit.mobile.adb_port").map(String::as_str),
            Some("5555")
        );
        assert_eq!(
            rec.config
                .runtime
                .labels
                .get("io.oskit.android.native_bridge")
                .map(String::as_str),
            Some("custom")
        );
        assert_eq!(rec.disk_virtual_size, 32 * 1024 * 1024);

        let raw_path = rec.base_raw_path.as_ref().unwrap();
        assert_eq!(read_ext4_magic(raw_path), 0xEF53);

        if let Some(agent_content) = debugfs_cat(raw_path, "/sbin/oskit-agent") {
            assert!(agent_content.contains("fake-agent"));
            let entry_script = debugfs_cat(raw_path, "/oskit/android-entry.sh").unwrap();
            assert!(entry_script.contains("binderfs"));
            assert!(entry_script.contains("ro.serialno"));
            assert!(entry_script.contains("5555"));
            let nb_file =
                debugfs_cat(raw_path, "/oskit/android-overlay/nativebridge/lib64/libdigitalis.so")
                    .unwrap();
            assert_eq!(nb_file, "fake-digitalis-bridge-binary");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn android_bootstrap_tar_gz_preserves_custom_entry_script_and_omits_nb_label() {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let dir = mobile_test_dir("android-tar");
        let db = ImageDb::open(dir.join("db")).unwrap();

        let tar_path = dir.join("android-rootfs.tar.gz");
        {
            let file = std::fs::File::create(&tar_path).unwrap();
            let enc = GzEncoder::new(file, Compression::fast());
            let mut builder = tar::Builder::new(enc);

            let custom_entry = b"#!/bin/sh\necho custom-android-entry\n";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(custom_entry.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, "oskit/android-entry.sh", &custom_entry[..])
                .unwrap();

            let prop = b"ro.product.name=aosp_arm64\n";
            let mut phdr = tar::Header::new_gnu();
            phdr.set_size(prop.len() as u64);
            phdr.set_mode(0o644);
            phdr.set_cksum();
            builder
                .append_data(&mut phdr, "system/build.prop", &prop[..])
                .unwrap();

            builder.finish().unwrap();
        }

        let agent = dir.join("oskit-agent-arm64");
        std::fs::write(&agent, b"fake-arm64-agent").unwrap();

        let mut opts = AndroidBootstrapOpts::new("aarch64", "oskit/android:15-arm64", &agent);
        opts.rootfs_tar = Some(tar_path);
        opts.disk_size_bytes = 32 * 1024 * 1024;

        let rec = bootstrap_android_image(&db, &opts).unwrap();
        assert_eq!(rec.config.os, "android");
        assert_eq!(rec.config.architecture, "arm64");
        assert_eq!(rec.config.boot.mode, BootMode::DirectKernel);
        assert!(rec.config.runtime.exposed_ports.contains(&"5555/tcp".to_string()));
        assert!(!rec.config.runtime.labels.contains_key("io.oskit.android.native_bridge"));

        let raw_path = rec.base_raw_path.as_ref().unwrap();
        assert_eq!(read_ext4_magic(raw_path), 0xEF53);
        if let Some(entry_script) = debugfs_cat(raw_path, "/oskit/android-entry.sh") {
            assert!(entry_script.contains("custom-android-entry"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn openharmony_bootstrap_dir_and_tar_import_metadata() {
        let dir = mobile_test_dir("ohos-bootstrap");
        let db = ImageDb::open(dir.join("db")).unwrap();

        let rootfs = dir.join("ohos-rootfs");
        std::fs::create_dir_all(rootfs.join("system/etc")).unwrap();
        std::fs::write(rootfs.join("system/etc/ohos-release"), b"OpenHarmony 5.0\n").unwrap();

        let agent = dir.join("oskit-agent-arm64");
        std::fs::write(&agent, b"fake-ohos-agent").unwrap();

        let mut opts =
            OpenHarmonyBootstrapOpts::new("arm64", "oskit/openharmony:5.0-arm64", &agent);
        opts.rootfs_dir = Some(rootfs);
        opts.disk_size_bytes = 32 * 1024 * 1024;

        let rec = bootstrap_openharmony_image(&db, &opts).unwrap();
        assert_eq!(rec.config.os, "openharmony");
        assert_eq!(rec.config.architecture, "arm64");
        assert_eq!(rec.config.boot.mode, BootMode::DirectKernel);
        assert!(rec.config.runtime.exposed_ports.contains(&"8710/tcp".to_string()));
        assert_eq!(
            rec.config.runtime.labels.get("io.oskit.mobile.mode").map(String::as_str),
            Some("openharmony")
        );
        assert_eq!(
            rec.config.runtime.labels.get("io.oskit.mobile.hdc_port").map(String::as_str),
            Some("8710")
        );

        let raw_path = rec.base_raw_path.as_ref().unwrap();
        assert_eq!(read_ext4_magic(raw_path), 0xEF53);
        if let Some(entry_script) = debugfs_cat(raw_path, "/oskit/ohos-entry.sh") {
            assert!(entry_script.contains("8710"));
            assert!(entry_script.contains("hdcd"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mobile_bootstrap_rejects_invalid_arch_missing_inputs_and_escaping_symlink() {
        let dir = mobile_test_dir("mobile-errors");
        let db = ImageDb::open(dir.join("db")).unwrap();

        let agent = dir.join("oskit-agent");
        std::fs::write(&agent, b"agent").unwrap();
        let rootfs = dir.join("rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();

        // 1. Unsupported architecture.
        let mut bad_arch = AndroidBootstrapOpts::new("riscv64", "oskit/android:bad", &agent);
        bad_arch.rootfs_dir = Some(rootfs.clone());
        assert!(matches!(
            bootstrap_android_image(&db, &bad_arch),
            Err(ImageError::InvalidPlatform(_))
        ));

        let mut bad_ohos_arch =
            OpenHarmonyBootstrapOpts::new("mips64", "oskit/ohos:bad", &agent);
        bad_ohos_arch.rootfs_dir = Some(rootfs.clone());
        assert!(matches!(
            bootstrap_openharmony_image(&db, &bad_ohos_arch),
            Err(ImageError::InvalidPlatform(_))
        ));

        // 2. Neither rootfs_dir nor rootfs_tar provided.
        let empty_android = AndroidBootstrapOpts::new("amd64", "oskit/android:empty", &agent);
        assert!(matches!(
            bootstrap_android_image(&db, &empty_android),
            Err(ImageError::InvalidManifest(_))
        ));

        let empty_ohos = OpenHarmonyBootstrapOpts::new("arm64", "oskit/ohos:empty", &agent);
        assert!(matches!(
            bootstrap_openharmony_image(&db, &empty_ohos),
            Err(ImageError::InvalidManifest(_))
        ));

        // 3. Nonexistent paths.
        let mut missing_dir = AndroidBootstrapOpts::new("amd64", "oskit/android:missing", &agent);
        missing_dir.rootfs_dir = Some(dir.join("does-not-exist"));
        assert!(matches!(
            bootstrap_android_image(&db, &missing_dir),
            Err(ImageError::ContextPathNotFound(_))
        ));

        let mut missing_nb = AndroidBootstrapOpts::new("amd64", "oskit/android:missing-nb", &agent);
        missing_nb.rootfs_dir = Some(rootfs.clone());
        missing_nb.native_bridge_dir = Some(dir.join("missing-nb"));
        assert!(matches!(
            bootstrap_android_image(&db, &missing_nb),
            Err(ImageError::ContextPathNotFound(_))
        ));

        // 4. Escaping symlinks (relative `..` or absolute `/..` escaping guest `/`) must be rejected,
        // while guest-internal absolute symlinks (e.g. `etc -> /system/etc`, `bin/sh -> /bin/busybox`
        // common in AOSP / Redroid / OpenHarmony) are safely preserved in ext4 without following on host.
        #[cfg(unix)]
        {
            let evil_rel_rootfs = dir.join("evil-rel-rootfs");
            std::fs::create_dir_all(&evil_rel_rootfs).unwrap();
            std::os::unix::fs::symlink("../../../etc/passwd", evil_rel_rootfs.join("escape"))
                .unwrap();
            let mut evil_opts = AndroidBootstrapOpts::new("amd64", "oskit/android:evil-rel", &agent);
            evil_opts.rootfs_dir = Some(evil_rel_rootfs);
            evil_opts.disk_size_bytes = 32 * 1024 * 1024;
            assert!(matches!(
                bootstrap_android_image(&db, &evil_opts),
                Err(ImageError::UnsafeArchivePath(_))
            ));

            let evil_abs_rootfs = dir.join("evil-abs-rootfs");
            std::fs::create_dir_all(&evil_abs_rootfs).unwrap();
            std::os::unix::fs::symlink("/../../etc/passwd", evil_abs_rootfs.join("escape"))
                .unwrap();
            let mut evil_abs_opts =
                AndroidBootstrapOpts::new("amd64", "oskit/android:evil-abs", &agent);
            evil_abs_opts.rootfs_dir = Some(evil_abs_rootfs);
            evil_abs_opts.disk_size_bytes = 32 * 1024 * 1024;
            assert!(matches!(
                bootstrap_android_image(&db, &evil_abs_opts),
                Err(ImageError::UnsafeArchivePath(_))
            ));

            // Valid guest-internal absolute symlinks (common in AOSP / Redroid / OpenHarmony).
            let aosp_rootfs = dir.join("aosp-abs-symlinks");
            std::fs::create_dir_all(aosp_rootfs.join("system/etc")).unwrap();
            std::fs::create_dir_all(aosp_rootfs.join("bin")).unwrap();
            std::fs::write(aosp_rootfs.join("system/etc/hosts"), b"127.0.0.1 localhost\n")
                .unwrap();
            std::fs::write(aosp_rootfs.join("bin/busybox"), b"#!/bin/sh\n").unwrap();
            std::os::unix::fs::symlink("/system/etc", aosp_rootfs.join("etc")).unwrap();
            std::os::unix::fs::symlink("/bin/busybox", aosp_rootfs.join("bin/sh")).unwrap();

            let mut aosp_opts =
                AndroidBootstrapOpts::new("amd64", "oskit/android:abs-symlink", &agent);
            aosp_opts.rootfs_dir = Some(aosp_rootfs);
            aosp_opts.disk_size_bytes = 32 * 1024 * 1024;
            let rec = bootstrap_android_image(&db, &aosp_opts).expect("guest absolute symlinks ok");
            let base_raw = db.resolved_base_disk_path(&rec).unwrap();
            if let Ok(out) = std::process::Command::new("debugfs")
                .arg("-R")
                .arg("stat /etc")
                .arg(&base_raw)
                .output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                assert!(
                    text.contains("/system/etc"),
                    "expected /etc symlink to point to /system/etc, got: {text}"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
