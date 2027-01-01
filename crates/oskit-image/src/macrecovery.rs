//! Official Apple `osrecovery.apple.com` recovery client, Chunklist v1 verifier,
//! OpenCore `config.plist` generator (tailored for OSKit QEMU `q35` + VirtIO), and
//! macOS `LaunchDaemon` plist generator.
//!
//! Zero Apple copyrighted binaries are stored in this repository; recovery images are
//! fetched directly from Apple's official recovery service and verified chunk-by-chunk
//! against the accompanying `.chunklist`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use futures_util::StreamExt;
use reqwest::header::{COOKIE, CONTENT_TYPE, SET_COOKIE, USER_AGENT};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{ImageError, Result};

/// Default official Apple Internet Recovery service endpoint.
pub const DEFAULT_OSRECOVERY_BASE_URL: &str = "http://osrecovery.apple.com";
/// Standard Internet Recovery `User-Agent` header.
pub const INTERNET_RECOVERY_USER_AGENT: &str = "InternetRecovery/1.0";
/// XNU Apple Chunklist magic (`0x4C4B4E43`, ASCII bytes `"CNKL"` little-endian).
pub const CHUNKLIST_MAGIC: u32 = 0x4C4B_4E43;
/// Apple Chunklist v1 header byte length (`0x24`).
pub const CHUNKLIST_HEADER_SIZE: u32 = 36;
/// Apple Chunklist file format version 1.
pub const CHUNKLIST_FILE_VER_V1: u8 = 1;
/// Apple Chunklist hashing method 1 (`SHA-256`).
pub const CHUNKLIST_METHOD_SHA256: u8 = 1;
/// Byte size of one chunk entry (`u32 chunk_size` + `32-byte SHA-256`).
pub const CHUNKLIST_ENTRY_SIZE: u64 = 36;
/// Maximum allowed `.chunklist` file size (64 MiB).
const MAX_CHUNKLIST_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum allowed single chunk size in a `.chunklist` entry (64 MiB, preventing 4 GiB OOM).
const MAX_CHUNKLIST_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum uncompressed size of a single ZIP entry extracted by OpenCore/kext helpers (128 MiB).
const MAX_ZIP_ENTRY_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum total uncompressed bytes across all entries in one ZIP archive (512 MiB).
const MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

/// Public board-id / MLB recovery preset for an official macOS release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MacOsRecoveryPreset {
    pub name: &'static str,
    pub version: &'static str,
    pub board_id: &'static str,
    pub mlb: &'static str,
    pub os_type: &'static str,
}

/// Built-in official macOS recovery presets (`tahoe`, `sequoia`, `sonoma`, `ventura`).
pub const MACOS_RECOVERY_PRESETS: &[MacOsRecoveryPreset] = &[
    MacOsRecoveryPreset {
        name: "tahoe",
        version: "26",
        board_id: "Mac-27AD2F918AE68F61",
        mlb: "00000000000000000",
        os_type: "default",
    },
    MacOsRecoveryPreset {
        name: "sequoia",
        version: "15",
        board_id: "Mac-937A206F2EE63C01",
        mlb: "00000000000000000",
        os_type: "default",
    },
    MacOsRecoveryPreset {
        name: "sonoma",
        version: "14",
        board_id: "Mac-226CB3C6A851A671",
        mlb: "00000000000000000",
        os_type: "default",
    },
    MacOsRecoveryPreset {
        name: "ventura",
        version: "13",
        board_id: "Mac-B4831CEBD52A0C4C",
        mlb: "00000000000000000",
        os_type: "default",
    },
];

/// Resolves a built-in preset name (`"sequoia"`, `"sonoma"`, `"ventura"`).
pub fn find_recovery_preset(name: &str) -> Option<&'static MacOsRecoveryPreset> {
    let key = name.trim().to_ascii_lowercase();
    MACOS_RECOVERY_PRESETS
        .iter()
        .find(|p| p.name == key || p.version == key)
}

/// Parsed recovery asset metadata returned by `POST /InstallationPayload/RecoveryImage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryImageInfo {
    pub product_id: Option<String>,
    pub dmg_url: String,
    pub dmg_token: String,
    pub dmg_hash: Option<String>,
    pub chunklist_url: String,
    pub chunklist_token: String,
    pub chunklist_hash: Option<String>,
    pub raw_fields: BTreeMap<String, String>,
}

/// Report returned after downloading and optionally verifying `BaseSystem.dmg`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryDownloadReport {
    pub preset: String,
    pub info: RecoveryImageInfo,
    pub dmg_path: PathBuf,
    pub chunklist_path: PathBuf,
    pub chunklist_report: Option<ChunklistReport>,
}

/// Verification summary produced by [`verify_apple_chunklist`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunklistReport {
    pub magic: u32,
    pub file_version: u8,
    pub chunk_method: u8,
    pub sig_method: u8,
    pub chunk_count: u64,
    pub verified_bytes: u64,
    pub signature_offset: u64,
    pub signature_bytes: u64,
}

/// Client for Apple's official `osrecovery.apple.com` HTTP protocol.
#[derive(Debug, Clone)]
pub struct MacRecoveryClient {
    base_url: String,
    http: reqwest::Client,
}

impl Default for MacRecoveryClient {
    fn default() -> Self {
        Self::new()
    }
}

impl MacRecoveryClient {
    /// Creates a client targeting `http://osrecovery.apple.com`.
    pub fn new() -> Self {
        Self::with_base_url(DEFAULT_OSRECOVERY_BASE_URL)
    }

    /// Creates a client targeting a custom base URL (useful for proxies or local mock servers).
    pub fn with_base_url(base_url: impl Into<String>) -> Self {
        let http = reqwest::Client::builder()
            .user_agent(INTERNET_RECOVERY_USER_AGENT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http,
        }
    }

    /// Obtains an `AssetToken` session cookie from `/InstallationPayload/OSInstaller`.
    pub async fn fetch_session_cookie(&self) -> Result<String> {
        let url = format!("{}/InstallationPayload/OSInstaller", self.base_url);
        let resp = self
            .http
            .get(&url)
            .header(USER_AGENT, INTERNET_RECOVERY_USER_AGENT)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ImageError::RegistryHttp {
                status: status.as_u16(),
                url,
                body,
            });
        }
        for val in resp.headers().get_all(SET_COOKIE) {
            if let Ok(s) = val.to_str()
                && let Some(tok) = extract_cookie_value(s, "session")
            {
                return Ok(tok);
            }
        }
        Err(ImageError::InvalidManifest(
            "osrecovery response missing 'session' Set-Cookie header".to_string(),
        ))
    }

    /// Queries `/InstallationPayload/RecoveryImage` for download URLs and asset tokens.
    pub async fn query_recovery_image(
        &self,
        preset: &MacOsRecoveryPreset,
    ) -> Result<RecoveryImageInfo> {
        self.query_recovery_image_raw(preset.board_id, preset.mlb, preset.os_type)
            .await
    }

    /// Queries `/InstallationPayload/RecoveryImage` with explicit `bid`, `mlb`, and `os` values.
    pub async fn query_recovery_image_raw(
        &self,
        board_id: &str,
        mlb: &str,
        os_type: &str,
    ) -> Result<RecoveryImageInfo> {
        let session = self.fetch_session_cookie().await?;
        let cid = random_hex_upper(8);
        let k = random_hex_upper(32);
        let fg = random_hex_upper(32);
        let body = format!(
            "cid={cid}\nsn={mlb}\nbid={board_id}\nk={k}\nfg={fg}\nos={os_type}\n"
        );
        let url = format!("{}/InstallationPayload/RecoveryImage", self.base_url);
        let resp = self
            .http
            .post(&url)
            .header(USER_AGENT, INTERNET_RECOVERY_USER_AGENT)
            .header(CONTENT_TYPE, "text/plain")
            .header(COOKIE, format!("session={session}"))
            .body(body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(ImageError::RegistryHttp {
                status: status.as_u16(),
                url,
                body: text,
            });
        }
        parse_recovery_image_response(&text)
    }

    /// Streams a recovery asset (`BaseSystem.dmg` or `BaseSystem.chunklist`) to `dest_path`.
    pub async fn download_asset(
        &self,
        url: &str,
        asset_token: &str,
        dest_path: &Path,
    ) -> Result<u64> {
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let resp = self
            .http
            .get(url)
            .header(USER_AGENT, INTERNET_RECOVERY_USER_AGENT)
            .header(COOKIE, format!("AssetToken={asset_token}"))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ImageError::RegistryHttp {
                status: status.as_u16(),
                url: url.to_string(),
                body,
            });
        }

        let tmp = dest_path.with_extension(format!("part-{}", Uuid::new_v4()));
        let mut out = File::create(&tmp)?;
        let mut written = 0u64;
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
            written += chunk.len() as u64;
        }
        if let Err(e) = out.sync_all() {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        drop(out);
        fs::rename(&tmp, dest_path)?;
        Ok(written)
    }

    /// Downloads `BaseSystem.dmg` and `BaseSystem.chunklist` for `preset_name` into `out_dir`,
    /// optionally validating every chunk via [`verify_apple_chunklist`].
    pub async fn download_recovery(
        &self,
        preset_name: &str,
        out_dir: &Path,
        verify: bool,
    ) -> Result<RecoveryDownloadReport> {
        let preset = find_recovery_preset(preset_name).ok_or_else(|| {
            ImageError::InvalidPlatform(format!(
                "unknown macOS recovery preset '{preset_name}' (supported: sequoia, sonoma, ventura)"
            ))
        })?;
        fs::create_dir_all(out_dir)?;
        let info = self.query_recovery_image(preset).await?;
        let dmg_path = out_dir.join("BaseSystem.dmg");
        let chunklist_path = out_dir.join("BaseSystem.chunklist");

        self.download_asset(&info.chunklist_url, &info.chunklist_token, &chunklist_path)
            .await?;
        self.download_asset(&info.dmg_url, &info.dmg_token, &dmg_path)
            .await?;

        let chunklist_report = if verify {
            Some(verify_apple_chunklist(&dmg_path, &chunklist_path)?)
        } else {
            None
        };

        Ok(RecoveryDownloadReport {
            preset: preset.name.to_string(),
            info,
            dmg_path,
            chunklist_path,
            chunklist_report,
        })
    }
}

/// Parses Apple's `KEY: VALUE` recovery response payload.
pub fn parse_recovery_image_response(text: &str) -> Result<RecoveryImageInfo> {
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            fields.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let dmg_url = fields
        .get("AU")
        .cloned()
        .ok_or_else(|| ImageError::InvalidManifest("missing 'AU' DMG URL in osrecovery response".to_string()))?;
    let dmg_token = fields.get("AT").cloned().unwrap_or_default();
    let chunklist_url = fields.get("CU").cloned().ok_or_else(|| {
        ImageError::InvalidManifest("missing 'CU' chunklist URL in osrecovery response".to_string())
    })?;
    let chunklist_token = fields.get("CT").cloned().unwrap_or_default();

    Ok(RecoveryImageInfo {
        product_id: fields.get("AP").cloned(),
        dmg_url,
        dmg_token,
        dmg_hash: fields.get("AH").cloned(),
        chunklist_url,
        chunklist_token,
        chunklist_hash: fields.get("CH").cloned(),
        raw_fields: fields,
    })
}

/// Parses an Apple Chunklist v1 file (`CNKL` magic, `0x4C4B4E43` LE) and verifies
/// every SHA-256 chunk digest against `dmg_path`.
pub fn verify_apple_chunklist(dmg_path: &Path, chunklist_path: &Path) -> Result<ChunklistReport> {
    let cl_meta = fs::metadata(chunklist_path)?;
    if cl_meta.len() > MAX_CHUNKLIST_FILE_BYTES {
        return Err(ImageError::InvalidManifest(format!(
            "chunklist file size {} exceeds {MAX_CHUNKLIST_FILE_BYTES}-byte limit",
            cl_meta.len()
        )));
    }
    let cl_bytes = fs::read(chunklist_path)?;
    if cl_bytes.len() < CHUNKLIST_HEADER_SIZE as usize {
        return Err(ImageError::InvalidManifest(format!(
            "chunklist file too short ({} bytes, need at least {})",
            cl_bytes.len(),
            CHUNKLIST_HEADER_SIZE
        )));
    }

    let magic = u32::from_le_bytes(cl_bytes[0..4].try_into().unwrap());
    if magic != CHUNKLIST_MAGIC {
        return Err(ImageError::InvalidManifest(format!(
            "invalid chunklist magic 0x{magic:08X} (expected 0x{CHUNKLIST_MAGIC:08X} 'CNKL')"
        )));
    }
    let header_size = u32::from_le_bytes(cl_bytes[4..8].try_into().unwrap());
    if header_size != CHUNKLIST_HEADER_SIZE {
        return Err(ImageError::InvalidManifest(format!(
            "unsupported chunklist header size {header_size} (expected {CHUNKLIST_HEADER_SIZE})"
        )));
    }
    let file_ver = cl_bytes[8];
    if file_ver != CHUNKLIST_FILE_VER_V1 {
        return Err(ImageError::InvalidManifest(format!(
            "unsupported chunklist version {file_ver} (expected {CHUNKLIST_FILE_VER_V1})"
        )));
    }
    let chunk_method = cl_bytes[9];
    if chunk_method != CHUNKLIST_METHOD_SHA256 {
        return Err(ImageError::InvalidManifest(format!(
            "unsupported chunklist hash method {chunk_method} (expected SHA-256 = 1)"
        )));
    }
    let sig_method = cl_bytes[10];
    let chunk_count = u64::from_le_bytes(cl_bytes[12..20].try_into().unwrap());
    let chunk_offset = u64::from_le_bytes(cl_bytes[20..28].try_into().unwrap());
    let sig_offset = u64::from_le_bytes(cl_bytes[28..36].try_into().unwrap());
    let cl_len = cl_bytes.len() as u64;

    if chunk_offset < header_size as u64 {
        return Err(ImageError::InvalidManifest(format!(
            "invalid chunk_offset {chunk_offset} < header_size {header_size}"
        )));
    }
    let entries_bytes = chunk_count
        .checked_mul(CHUNKLIST_ENTRY_SIZE)
        .ok_or_else(|| ImageError::InvalidManifest("chunklist entry table overflow".to_string()))?;
    let entries_end = chunk_offset
        .checked_add(entries_bytes)
        .ok_or_else(|| ImageError::InvalidManifest("chunklist offset overflow".to_string()))?;
    if entries_end > sig_offset || sig_offset > cl_len {
        return Err(ImageError::InvalidManifest(format!(
            "invalid chunklist bounds: entries_end={entries_end}, sig_offset={sig_offset}, file_len={cl_len}"
        )));
    }

    let mut dmg = File::open(dmg_path)?;
    let dmg_len = dmg.metadata()?.len();
    let mut verified_bytes = 0u64;
    let mut buf = Vec::new();

    for idx in 0..chunk_count {
        let off = (chunk_offset + idx * CHUNKLIST_ENTRY_SIZE) as usize;
        let chunk_size = u32::from_le_bytes(cl_bytes[off..off + 4].try_into().unwrap()) as u64;
        let expected = &cl_bytes[off + 4..off + 36];

        if chunk_size == 0
            || chunk_size > MAX_CHUNKLIST_CHUNK_BYTES
            || verified_bytes.saturating_add(chunk_size) > dmg_len
        {
            return Err(ImageError::InvalidManifest(format!(
                "chunk {idx} size {chunk_size} invalid or exceeds DMG/limit (limit={MAX_CHUNKLIST_CHUNK_BYTES}, dmg_len={dmg_len}, offset={verified_bytes})"
            )));
        }

        buf.resize(chunk_size as usize, 0);
        dmg.read_exact(&mut buf)?;
        let actual = Sha256::digest(&buf);
        if actual.as_slice() != expected {
            return Err(ImageError::DigestMismatch {
                expected: format!("chunk[{idx}]:sha256:{}", hex::encode(expected)),
                actual: format!("chunk[{idx}]:sha256:{}", hex::encode(actual)),
            });
        }
        verified_bytes += chunk_size;
    }

    if verified_bytes != dmg_len {
        return Err(ImageError::InvalidManifest(format!(
            "DMG length mismatch: chunklist covers {verified_bytes} bytes, file has {dmg_len} bytes"
        )));
    }

    Ok(ChunklistReport {
        magic,
        file_version: file_ver,
        chunk_method,
        sig_method,
        chunk_count,
        verified_bytes,
        signature_offset: sig_offset,
        signature_bytes: cl_len - sig_offset,
    })
}

/// Options controlling generated OpenCore `config.plist` for OSKit QEMU `q35` guests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenCoreOpts {
    /// Emit verbose boot flags (`-v keepsyms=1 debug=0x100`).
    pub verbose: bool,
    /// Route kernel logs to serial console (`serial=3`).
    pub serial_console: bool,
    /// Additional kernel boot arguments appended after defaults.
    pub extra_boot_args: Option<String>,
    /// GOP output resolution (e.g., `"1920x1080"` or `"Max"`).
    pub resolution: String,
    /// SMBIOS product name (default `"MacPro7,1"`).
    pub smbios_model: String,
    /// Optional SMBIOS serial number (generated placeholder if unset).
    pub serial_number: Option<String>,
    /// Optional MLB board serial (generated placeholder if unset).
    pub mlb: Option<String>,
    /// Optional SMBIOS system UUID (generated v4 if unset).
    pub system_uuid: Option<String>,
    /// SIP `csr-active-config` raw bytes encoded as base64 (default `00000000`).
    pub csr_active_config_hex: String,
    /// Boot picker timeout in seconds (default `3`).
    pub timeout_seconds: u32,
    /// Show OpenCore boot picker UI.
    pub show_picker: bool,
    /// Optional kext bundle filenames under `EFI/OC/Kexts/` to enable in `Kernel -> Add`.
    pub kexts: Vec<String>,
    /// Subset of `kexts` that have no Mach-O binary (`Contents/MacOS/<stem>`), e.g. `AppleMCEReporterDisabler.kext`.
    #[serde(default)]
    pub codeless_kexts: Vec<String>,
    /// Optional ACPI table filenames under `EFI/OC/ACPI/` (e.g. `SSDT-EC-USBX.aml`).
    #[serde(default)]
    pub acpi_tables: Vec<String>,
    /// Optional UEFI driver filenames under `EFI/OC/Drivers/` (default includes `OpenRuntime.efi`).
    pub uefi_drivers: Vec<String>,
}

impl Default for OpenCoreOpts {
    fn default() -> Self {
        Self {
            verbose: true,
            serial_console: true,
            extra_boot_args: None,
            resolution: String::new(),
            smbios_model: "MacPro7,1".to_string(),
            serial_number: None,
            mlb: None,
            system_uuid: None,
            csr_active_config_hex: "03080000".to_string(),
            timeout_seconds: 1,
            show_picker: false,
            kexts: Vec::new(),
            codeless_kexts: Vec::new(),
            acpi_tables: Vec::new(),
            uefi_drivers: vec!["OpenRuntime.efi".to_string()],
        }
    }
}

fn kext_load_priority(name: &str) -> u8 {
    let lower = name.to_ascii_lowercase();
    if lower == "lilu.kext" {
        0
    } else if lower == "virtualsmc.kext" {
        1
    } else if lower == "vmhide.kext" {
        2
    } else if lower == "cryptexfixup.kext" {
        3
    } else {
        10
    }
}

/// Generates an OpenCore XML `config.plist` tailored for OSKit's trimmed QEMU 11.2.0
/// `q35` + `isa-applesmc` + VirtIO block/network/vsock topology.
pub fn generate_opencore_config_plist(opts: &OpenCoreOpts) -> String {
    let mut boot_args_parts = vec![
        "amfi_get_out_of_my_way=1",
        "keepsyms=1",
        "-lilubetaall",
        "-wegbeta",
        "-no_compat_check",
        "vmhState=enabled",
    ];
    if opts.verbose {
        boot_args_parts.push("-v");
        boot_args_parts.push("debug=0x100");
    }
    if opts.serial_console {
        boot_args_parts.push("serial=3");
    }
    let mut boot_args = boot_args_parts.join(" ");
    if let Some(extra) = opts.extra_boot_args.as_deref() {
        let extra = extra.trim();
        if !extra.is_empty() {
            boot_args.push(' ');
            boot_args.push_str(extra);
        }
    }

    let csr_bytes = hex::decode(opts.csr_active_config_hex.trim())
        .ok()
        .filter(|b| b.len() == 4)
        .unwrap_or_else(|| vec![0x03, 0x08, 0x00, 0x00]);
    let csr_b64 = base64_encode(&csr_bytes);
    let rom_b64 = base64_encode(&[0x00, 0x16, 0xCB, 0x12, 0x34, 0x56]);
    let lang_b64 = base64_encode(b"en-US:0");

    let serial = opts
        .serial_number
        .clone()
        .unwrap_or_else(|| "C02YW0OSKTHX".to_string());
    let mlb = opts
        .mlb
        .clone()
        .unwrap_or_else(|| "C02920102GUJG361M".to_string());
    let sys_uuid = opts
        .system_uuid
        .clone()
        .unwrap_or_else(|| Uuid::new_v4().to_string().to_ascii_uppercase());
    // Bit 0 (1) = enable logging, bit 1 (2) = console, bit 4 (16) = serial.
    // Never set bit 6 (64 = file) because `opencore-esp.raw` is attached read-only.
    let debug_target: u32 = if opts.verbose || opts.serial_console {
        19
    } else {
        0
    };

    let mut acpi_xml = String::new();
    for aml in &opts.acpi_tables {
        let clean = aml.trim();
        if clean.is_empty() {
            continue;
        }
        acpi_xml.push_str(&format!(
            "            <dict>\n\
                <key>Comment</key><string>{0}</string>\n\
                <key>Enabled</key><true/>\n\
                <key>Path</key><string>{0}</string>\n\
            </dict>\n",
            xml_escape(clean),
        ));
    }

    let mut ordered_kexts: Vec<String> = opts
        .kexts
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    ordered_kexts.sort_by(|a, b| {
        kext_load_priority(a)
            .cmp(&kext_load_priority(b))
            .then_with(|| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()))
    });

    let mut kexts_xml = String::new();
    for clean in &ordered_kexts {
        let is_codeless = opts
            .codeless_kexts
            .iter()
            .any(|c| c.eq_ignore_ascii_case(clean))
            || clean.eq_ignore_ascii_case("AppleMCEReporterDisabler.kext");
        let stem = clean.strip_suffix(".kext").unwrap_or(clean);
        let exec = if is_codeless {
            String::new()
        } else {
            format!("Contents/MacOS/{stem}")
        };
        kexts_xml.push_str(&format!(
            "            <dict>\n\
                <key>Arch</key><string>Any</string>\n\
                <key>BundlePath</key><string>{}</string>\n\
                <key>Comment</key><string>OSKit injected kext</string>\n\
                <key>Enabled</key><true/>\n\
                <key>ExecutablePath</key><string>{}</string>\n\
                <key>MaxKernel</key><string></string>\n\
                <key>MinKernel</key><string></string>\n\
                <key>PlistPath</key><string>Contents/Info.plist</string>\n\
            </dict>\n",
            xml_escape(clean),
            xml_escape(&exec),
        ));
    }

    let mut drivers = if opts.uefi_drivers.is_empty() {
        vec!["OpenRuntime.efi".to_string()]
    } else {
        opts.uefi_drivers.clone()
    };
    drivers.sort_by_key(|d| {
        let lower = d.trim().to_ascii_lowercase();
        if lower == "openhfsplus.efi" {
            0u8
        } else if lower == "openruntime.efi" {
            1u8
        } else {
            2u8
        }
    });
    let mut drivers_xml = String::new();
    for drv in &drivers {
        let clean = drv.trim();
        if clean.is_empty() {
            continue;
        }
        drivers_xml.push_str(&format!(
            "            <dict>\n\
                <key>Arguments</key><string></string>\n\
                <key>Comment</key><string>{0}</string>\n\
                <key>Enabled</key><true/>\n\
                <key>LoadEarly</key><false/>\n\
                <key>Path</key><string>{0}</string>\n\
            </dict>\n",
            xml_escape(clean),
        ));
    }

    let show_picker = if opts.show_picker { "<true/>" } else { "<false/>" };
    let debug_bool = if opts.verbose || opts.serial_console {
        "<true/>"
    } else {
        "<false/>"
    };
    let display_level: u64 = if opts.verbose || opts.serial_console {
        2_147_483_714
    } else {
        2_147_483_650
    };

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>ACPI</key>
    <dict>
        <key>Add</key>
        <array>
{acpi_xml}        </array>
        <key>Delete</key><array/>
        <key>Patch</key><array/>
        <key>Quirks</key>
        <dict>
            <key>FadtEnableReset</key><false/>
            <key>NormalizeHeaders</key><false/>
            <key>RebaseRegions</key><false/>
            <key>ResetHwSig</key><false/>
            <key>ResetLogoStatus</key><false/>
            <key>SyncTableIds</key><false/>
        </dict>
    </dict>
    <key>Booter</key>
    <dict>
        <key>MmioWhitelist</key><array/>
        <key>Patch</key><array/>
        <key>Quirks</key>
        <dict>
            <key>AllowRelocationBlock</key><false/>
            <key>AvoidRuntimeDefrag</key><true/>
            <key>ClearTaskSwitchBit</key><false/>
            <key>DevirtualiseMmio</key><false/>
            <key>DisableSingleUser</key><false/>
            <key>DisableVariableWrite</key><false/>
            <key>DiscardHibernateMap</key><false/>
            <key>EnableSafeModeSlide</key><false/>
            <key>EnableWriteUnprotector</key><true/>
            <key>FixupAppleEfiImages</key><false/>
            <key>ForceBooterSignature</key><false/>
            <key>ForceExitBootServices</key><false/>
            <key>ProtectMemoryRegions</key><false/>
            <key>ProtectSecureBoot</key><false/>
            <key>ProtectUefiServices</key><false/>
            <key>ProvideCustomSlide</key><false/>
            <key>ProvideMaxSlide</key><integer>0</integer>
            <key>RebuildAppleMemoryMap</key><false/>
            <key>ResizeAppleGpuBars</key><integer>0</integer>
            <key>SetupVirtualMap</key><false/>
            <key>SignalAppleOS</key><false/>
            <key>SyncRuntimePermissions</key><false/>
        </dict>
    </dict>
    <key>DeviceProperties</key>
    <dict>
        <key>Add</key><dict/>
        <key>Delete</key><dict/>
    </dict>
    <key>Kernel</key>
    <dict>
        <key>Add</key>
        <array>
{kexts_xml}        </array>
        <key>Block</key><array/>
        <key>Emulate</key>
        <dict>
            <key>Cpuid1Data</key><data></data>
            <key>Cpuid1Mask</key><data></data>
            <key>DummyPowerManagement</key><true/>
            <key>MaxKernel</key><string></string>
            <key>MinKernel</key><string></string>
        </dict>
        <key>Force</key><array/>
        <key>Patch</key><array/>
        <key>Quirks</key>
        <dict>
            <key>AppleCpuPmCfgLock</key><false/>
            <key>AppleXcpmCfgLock</key><false/>
            <key>AppleXcpmExtraMsrs</key><false/>
            <key>AppleXcpmForceBoost</key><false/>
            <key>CustomPciSerialDevice</key><false/>
            <key>CustomSMBIOSGuid</key><false/>
            <key>DisableIoMapper</key><false/>
            <key>DisableIoMapperMapping</key><false/>
            <key>DisableLinkeditJettison</key><true/>
            <key>DisableRtcChecksum</key><false/>
            <key>ExtendBTFeatureFlags</key><false/>
            <key>ExternalDiskIcons</key><false/>
            <key>ForceAquantiaEthernet</key><false/>
            <key>ForceSecureBootScheme</key><true/>
            <key>IncreasePciBarSize</key><false/>
            <key>LapicKernelPanic</key><false/>
            <key>LegacyCommpage</key><false/>
            <key>PanicNoKextDump</key><false/>
            <key>PowerTimeoutKernelPanic</key><false/>
            <key>ProvideCurrentCpuInfo</key><true/>
            <key>SetApfsTrimTimeout</key><integer>-1</integer>
            <key>ThirdPartyDrives</key><false/>
            <key>XhciPortLimit</key><false/>
        </dict>
        <key>Scheme</key>
        <dict>
            <key>CustomKernel</key><false/>
            <key>FuzzyMatch</key><true/>
            <key>KernelArch</key><string>Auto</string>
            <key>KernelCache</key><string>Auto</string>
        </dict>
    </dict>
    <key>Misc</key>
    <dict>
        <key>BlessOverride</key><array/>
        <key>Boot</key>
        <dict>
            <key>ConsoleAttributes</key><integer>0</integer>
            <key>HibernateMode</key><string>None</string>
            <key>HibernateSkipsPicker</key><false/>
            <key>HideAuxiliary</key><true/>
            <key>InstanceIdentifier</key><string></string>
            <key>LauncherOption</key><string>Disabled</string>
            <key>LauncherPath</key><string>Default</string>
            <key>PickerAttributes</key><integer>17</integer>
            <key>PickerAudioAssist</key><false/>
            <key>PickerMode</key><string>External</string>
            <key>PickerVariant</key><string>Auto</string>
            <key>PollAppleHotKeys</key><false/>
            <key>ShowPicker</key>{show_picker}
            <key>TakeoffDelay</key><integer>0</integer>
            <key>Timeout</key><integer>{timeout}</integer>
        </dict>
        <key>Debug</key>
        <dict>
            <key>AppleDebug</key>{debug_bool}
            <key>ApplePanic</key>{debug_bool}
            <key>DisableWatchDog</key>{debug_bool}
            <key>DisplayDelay</key><integer>0</integer>
            <key>DisplayLevel</key><integer>{display_level}</integer>
            <key>LogModules</key><string>*</string>
            <key>SysReport</key><false/>
            <key>Target</key><integer>{debug_target}</integer>
        </dict>
        <key>Entries</key><array/>
        <key>Security</key>
        <dict>
            <key>AllowSetDefault</key><true/>
            <key>ApECID</key><integer>0</integer>
            <key>AuthRestart</key><false/>
            <key>BlacklistAppleUpdate</key><true/>
            <key>DmgLoading</key><string>Any</string>
            <key>EnablePassword</key><false/>
            <key>ExposeSensitiveData</key><integer>6</integer>
            <key>HaltLevel</key><integer>2147483648</integer>
            <key>PasswordHash</key><data></data>
            <key>PasswordSalt</key><data></data>
            <key>ScanPolicy</key><integer>769</integer>
            <key>SecureBootModel</key><string>Disabled</string>
            <key>Vault</key><string>Optional</string>
        </dict>
        <key>Serial</key>
        <dict>
            <key>Init</key>{serial_init}
            <key>Override</key>{serial_init}
        </dict>
        <key>Tools</key><array/>
    </dict>
    <key>NVRAM</key>
    <dict>
        <key>Add</key>
        <dict>
            <key>4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14</key>
            <dict>
                <key>DefaultBackgroundColor</key><data>AAAAAA==</data>
            </dict>
            <key>4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102</key>
            <dict>
                <key>rtc-blacklist</key><data></data>
            </dict>
            <key>7C436110-AB2A-4BBB-A880-FE41995C9F82</key>
            <dict>
                <key>ForceDisplayRotationInEFI</key><integer>0</integer>
                <key>SystemAudioVolume</key><data>Rg==</data>
                <key>boot-args</key><string>{boot_args}</string>
                <key>csr-active-config</key><data>{csr_b64}</data>
                <key>prev-lang:kbd</key><data>{lang_b64}</data>
                <key>run-efi-updater</key><string>No</string>
            </dict>
        </dict>
        <key>Delete</key>
        <dict>
            <key>4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14</key>
            <array>
                <string>DefaultBackgroundColor</string>
            </array>
            <key>4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102</key>
            <array>
                <string>rtc-blacklist</string>
            </array>
            <key>7C436110-AB2A-4BBB-A880-FE41995C9F82</key>
            <array>
                <string>boot-args</string>
                <string>csr-active-config</string>
                <string>ForceDisplayRotationInEFI</string>
            </array>
        </dict>
        <key>LegacyOverwrite</key><false/>
        <key>LegacySchema</key>
        <dict>
            <key>7C436110-AB2A-4BBB-A880-FE41995C9F82</key>
            <array>
                <string>prev-lang:kbd</string>
                <string>SystemAudioVolume</string>
            </array>
            <key>8BE4DF61-93CA-11D2-AA0D-00E098032B8C</key>
            <array>
                <string>Boot0080</string>
                <string>Boot0081</string>
                <string>Boot0082</string>
                <string>BootNext</string>
                <string>BootOrder</string>
            </array>
        </dict>
        <key>WriteFlash</key><true/>
    </dict>
    <key>PlatformInfo</key>
    <dict>
        <key>Automatic</key><true/>
        <key>CustomMemory</key><false/>
        <key>Generic</key>
        <dict>
            <key>AdviseFeatures</key><false/>
            <key>MLB</key><string>{mlb}</string>
            <key>MaxBIOSVersion</key><false/>
            <key>ProcessorType</key><integer>0</integer>
            <key>ROM</key><data>{rom_b64}</data>
            <key>SpoofVendor</key><true/>
            <key>SystemMemoryStatus</key><string>Auto</string>
            <key>SystemProductName</key><string>{smbios}</string>
            <key>SystemSerialNumber</key><string>{serial}</string>
            <key>SystemUUID</key><string>{sys_uuid}</string>
        </dict>
        <key>UpdateDataHub</key><true/>
        <key>UpdateNVRAM</key><true/>
        <key>UpdateSMBIOS</key><true/>
        <key>UpdateSMBIOSMode</key><string>Create</string>
        <key>UseRawUuidEncoding</key><false/>
    </dict>
    <key>UEFI</key>
    <dict>
        <key>APFS</key>
        <dict>
            <key>EnableJumpstart</key><true/>
            <key>GlobalConnect</key><false/>
            <key>HideVerbose</key><true/>
            <key>JumpstartHotPlug</key><false/>
            <key>MinDate</key><integer>-1</integer>
            <key>MinVersion</key><integer>-1</integer>
        </dict>
        <key>AppleInput</key>
        <dict>
            <key>AppleEvent</key><string>Builtin</string>
            <key>CustomDelays</key><false/>
            <key>GraphicsInputMirroring</key><true/>
            <key>KeyInitialDelay</key><integer>50</integer>
            <key>KeySubsequentDelay</key><integer>5</integer>
            <key>PointerDwellClickTimeout</key><integer>0</integer>
            <key>PointerDwellDoubleClickTimeout</key><integer>0</integer>
            <key>PointerDwellRadius</key><integer>0</integer>
            <key>PointerPollMask</key><integer>-1</integer>
            <key>PointerPollMax</key><integer>80</integer>
            <key>PointerPollMin</key><integer>10</integer>
            <key>PointerSpeedDiv</key><integer>1</integer>
            <key>PointerSpeedMul</key><integer>1</integer>
        </dict>
        <key>Audio</key>
        <dict>
            <key>AudioCodec</key><integer>0</integer>
            <key>AudioDevice</key><string>PciRoot(0x0)/Pci(0x1b,0x0)</string>
            <key>AudioOutMask</key><integer>1</integer>
            <key>AudioSupport</key><false/>
            <key>DisconnectHda</key><false/>
            <key>MaximumGain</key><integer>-15</integer>
            <key>MinimumAssistGain</key><integer>-30</integer>
            <key>MinimumAudibleGain</key><integer>-55</integer>
            <key>PlayChime</key><string>Auto</string>
            <key>ResetTrafficClass</key><false/>
            <key>SetupDelay</key><integer>0</integer>
        </dict>
        <key>ConnectDrivers</key><true/>
        <key>Drivers</key>
        <array>
{drivers_xml}        </array>
        <key>Input</key>
        <dict>
            <key>KeyFiltering</key><false/>
            <key>KeyForgetThreshold</key><integer>5</integer>
            <key>KeySupport</key><true/>
            <key>KeySupportMode</key><string>Auto</string>
            <key>KeySwap</key><false/>
            <key>PointerSupport</key><false/>
            <key>PointerSupportMode</key><string>ASUS</string>
            <key>TimerResolution</key><integer>50000</integer>
        </dict>
        <key>Output</key>
        <dict>
            <key>ClearScreenOnModeSwitch</key><false/>
            <key>ConsoleFont</key><string></string>
            <key>ConsoleMode</key><string></string>
            <key>DirectGopRendering</key><false/>
            <key>ForceResolution</key><false/>
            <key>GopBurstMode</key><false/>
            <key>GopPassThrough</key><string>Disabled</string>
            <key>IgnoreTextInGraphics</key><false/>
            <key>InitialMode</key><string>Auto</string>
            <key>ProvideConsoleGop</key><false/>
            <key>ReconnectGraphicsOnConnect</key><false/>
            <key>ReconnectOnResChange</key><false/>
            <key>ReplaceTabWithSpace</key><false/>
            <key>Resolution</key><string>{resolution}</string>
            <key>SanitiseClearScreen</key><false/>
            <key>TextRenderer</key><string>SystemText</string>
            <key>UIScale</key><integer>0</integer>
            <key>UgaPassThrough</key><false/>
        </dict>
        <key>ProtocolOverrides</key>
        <dict>
            <key>AppleAudio</key><false/>
            <key>AppleBootPolicy</key><false/>
            <key>AppleDebugLog</key><false/>
            <key>AppleEg2Info</key><false/>
            <key>AppleFramebufferInfo</key><false/>
            <key>AppleImageConversion</key><false/>
            <key>AppleImg4Verification</key><false/>
            <key>AppleKeyMap</key><false/>
            <key>AppleRtcRam</key><false/>
            <key>AppleSecureBoot</key><false/>
            <key>AppleSmcIo</key><false/>
            <key>AppleUserInterfaceTheme</key><false/>
            <key>DataHub</key><false/>
            <key>DeviceProperties</key><false/>
            <key>FirmwareVolume</key><true/>
            <key>HashServices</key><false/>
            <key>OSInfo</key><false/>
            <key>PciIo</key><false/>
            <key>UnicodeCollation</key><false/>
        </dict>
        <key>Quirks</key>
        <dict>
            <key>ActivateHpetSupport</key><false/>
            <key>DisableSecurityPolicy</key><false/>
            <key>EnableVectorAcceleration</key><true/>
            <key>EnableVmx</key><false/>
            <key>ExitBootServicesDelay</key><integer>0</integer>
            <key>ForceOcWriteFlash</key><false/>
            <key>ForgeUefiSupport</key><false/>
            <key>IgnoreInvalidFlexRatio</key><false/>
            <key>ReleaseUsbOwnership</key><false/>
            <key>ReloadOptionRoms</key><false/>
            <key>RequestBootVarRouting</key><true/>
            <key>ResizeGpuBars</key><integer>-1</integer>
            <key>ResizeUsePciRbIo</key><false/>
            <key>ShimRetainProtocol</key><false/>
            <key>TscSyncTimeout</key><integer>0</integer>
            <key>UnblockFsConnect</key><false/>
        </dict>
        <key>ReservedMemory</key><array/>
        <key>Unload</key><array/>
    </dict>
</dict>
</plist>
"#,
        timeout = opts.timeout_seconds,
        serial_init = if opts.serial_console {
            "<true/>"
        } else {
            "<false/>"
        },
        boot_args = xml_escape(&boot_args),
        mlb = xml_escape(&mlb),
        smbios = xml_escape(&opts.smbios_model),
        serial = xml_escape(&serial),
        sys_uuid = xml_escape(&sys_uuid),
        resolution = xml_escape(&opts.resolution),
    )
}

/// Generates the `io.oskit.agent.plist` macOS `LaunchDaemon` definition.
pub fn generate_macos_agent_launchdaemon_plist() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.oskit.agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/oskit-agent</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>Nice</key>
    <integer>-10</integer>
    <key>StandardOutPath</key>
    <string>/var/log/oskit-agent.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/oskit-agent.err</string>
</dict>
</plist>
"#
    .to_string()
}

/// Escapes special XML characters inside plist/unattend text nodes.
pub(crate) fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn extract_cookie_value(set_cookie: &str, name: &str) -> Option<String> {
    let first = set_cookie.split(';').next()?.trim();
    let (k, v) = first.split_once('=')?;
    if k.trim() == name && !v.trim().is_empty() {
        Some(v.trim().to_string())
    } else {
        None
    }
}

fn random_hex_upper(byte_len: usize) -> String {
    let mut bytes = Vec::with_capacity(byte_len);
    while bytes.len() < byte_len {
        bytes.extend_from_slice(Uuid::new_v4().as_bytes());
    }
    bytes.truncate(byte_len);
    hex::encode_upper(bytes)
}

fn is_valid_opencore_tree(dir: &Path) -> bool {
    let efi = if dir.file_name().is_some_and(|n| n.eq_ignore_ascii_case("EFI")) {
        dir.to_path_buf()
    } else {
        dir.join("EFI")
    };
    efi.join("BOOT/BOOTx64.efi").is_file() && efi.join("OC/OpenCore.efi").is_file()
}

/// Discovers a cached open-source OpenCore x64 directory (`EFI/BOOT/BOOTx64.efi` + `EFI/OC/OpenCore.efi`).
pub fn discover_cached_opencore_x64_dir() -> Option<PathBuf> {
    if let Ok(env_dir) = std::env::var("OSKIT_OPENCORE_DIR") {
        let p = PathBuf::from(env_dir);
        if is_valid_opencore_tree(&p) {
            return Some(p);
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    if let Some(ref h) = home {
        for rel in [".oskit/cache/opencore", ".oskit/runtime/opencore"] {
            let p = h.join(rel);
            if is_valid_opencore_tree(&p) {
                return Some(p);
            }
        }
    }
    for sys in [
        "/usr/local/share/oskit/opencore",
        "/usr/local/share/anymacfs/opencore",
    ] {
        let p = PathBuf::from(sys);
        if is_valid_opencore_tree(&p) {
            return Some(p);
        }
    }
    if let Some(ref h) = home {
        let am_rt = h.join(".cache/anymacfs/runtime");
        if let Ok(entries) = fs::read_dir(am_rt) {
            for entry in entries.flatten() {
                let oc = entry.path().join("opencore");
                if is_valid_opencore_tree(&oc) {
                    return Some(oc);
                }
            }
        }
    }
    None
}

/// Downloads and unpacks open-source OpenCore 1.0.7 + Lilu/VirtualSMC/VMHide/CryptexFixup/MCE
/// from official GitHub releases into `dest_dir` using an embedded pure-Rust ZIP extractor.
pub async fn ensure_opencore_x64_tree(dest_dir: &Path) -> Result<PathBuf> {
    if is_valid_opencore_tree(dest_dir) {
        return Ok(dest_dir.to_path_buf());
    }
    if let Some(cached) = discover_cached_opencore_x64_dir() {
        return Ok(cached);
    }

    fs::create_dir_all(dest_dir.join("EFI/BOOT"))?;
    fs::create_dir_all(dest_dir.join("EFI/OC/ACPI"))?;
    fs::create_dir_all(dest_dir.join("EFI/OC/Drivers"))?;
    fs::create_dir_all(dest_dir.join("EFI/OC/Kexts"))?;

    let http = reqwest::Client::new();
    let fetch_zip = |url: &'static str| {
        let client = http.clone();
        async move {
            let resp = client.get(url).send().await?;
            if !resp.status().is_success() {
                return Err(ImageError::RegistryHttp {
                    status: resp.status().as_u16(),
                    url: url.to_string(),
                    body: String::new(),
                });
            }
            Ok::<Vec<u8>, ImageError>(resp.bytes().await?.to_vec())
        }
    };

    let oc_zip = fetch_zip("https://github.com/acidanthera/OpenCorePkg/releases/download/1.0.7/OpenCore-1.0.7-RELEASE.zip").await?;
    extract_zip_selected(&oc_zip, &[
        ("X64/EFI/BOOT/BOOTx64.efi", &dest_dir.join("EFI/BOOT/BOOTx64.efi")),
        ("X64/EFI/OC/OpenCore.efi", &dest_dir.join("EFI/OC/OpenCore.efi")),
        ("X64/EFI/OC/Drivers/OpenRuntime.efi", &dest_dir.join("EFI/OC/Drivers/OpenRuntime.efi")),
        ("X64/EFI/OC/Drivers/OpenHfsPlus.efi", &dest_dir.join("EFI/OC/Drivers/OpenHfsPlus.efi")),
        ("X64/EFI/OC/Drivers/ResetNvramEntry.efi", &dest_dir.join("EFI/OC/Drivers/ResetNvramEntry.efi")),
        ("Docs/AcpiSamples/Binaries/SSDT-EC-USBX.aml", &dest_dir.join("EFI/OC/ACPI/SSDT-EC-USBX.aml")),
    ])?;

    for (url, strip_prefix) in [
        ("https://github.com/acidanthera/Lilu/releases/download/1.7.2/Lilu-1.7.2-RELEASE.zip", ""),
        ("https://github.com/acidanthera/VirtualSMC/releases/download/1.3.8/VirtualSMC-1.3.8-RELEASE.zip", "Kexts/"),
        ("https://github.com/Carnations-Botanica/VMHide/releases/download/2.0.0/VMHide-2.0.0-RELEASE.zip", ""),
        ("https://github.com/acidanthera/CryptexFixup/releases/download/1.0.5/CryptexFixup-1.0.5-RELEASE.zip", ""),
        ("https://github.com/acidanthera/bugtracker/files/3703498/AppleMCEReporterDisabler.kext.zip", ""),
    ] {
        let zip_bytes = fetch_zip(url).await?;
        extract_zip_kext_bundle(&zip_bytes, strip_prefix, &dest_dir.join("EFI/OC/Kexts"))?;
    }

    Ok(dest_dir.to_path_buf())
}

fn iter_zip_entries(zip: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    use flate2::read::DeflateDecoder;
    if zip.len() < 22 {
        return Err(ImageError::InvalidManifest(
            "invalid ZIP archive: shorter than 22-byte EOCD".into(),
        ));
    }
    // Locate End of Central Directory (PK\x05\x06) scanning backwards up to 64 KiB comment window.
    let min_off = zip.len().saturating_sub(65_557);
    let max_eocd_start = zip.len() - 22;
    let eocd = (min_off..=max_eocd_start)
        .rev()
        .find(|&i| zip.get(i..i + 4) == Some(b"PK\x05\x06".as_slice()))
        .ok_or_else(|| ImageError::InvalidManifest("invalid ZIP archive: missing EOCD".into()))?;
    let total_entries = u16::from_le_bytes([zip[eocd + 10], zip[eocd + 11]]) as usize;
    let cd_offset =
        u32::from_le_bytes([zip[eocd + 16], zip[eocd + 17], zip[eocd + 18], zip[eocd + 19]])
            as usize;
    if cd_offset > zip.len() {
        return Err(ImageError::InvalidManifest(
            "corrupt ZIP central directory offset out of bounds".into(),
        ));
    }

    let mut pos = cd_offset;
    let mut out = Vec::with_capacity(total_entries.min(4096));
    let mut total_uncompressed: u64 = 0;
    for _ in 0..total_entries {
        let header_end = pos
            .checked_add(46)
            .ok_or_else(|| ImageError::InvalidManifest("ZIP central directory overflow".into()))?;
        if header_end > zip.len() || &zip[pos..pos + 4] != b"PK\x01\x02" {
            return Err(ImageError::InvalidManifest(
                "corrupt ZIP central directory".into(),
            ));
        }
        let method = u16::from_le_bytes([zip[pos + 10], zip[pos + 11]]);
        let comp_size =
            u32::from_le_bytes([zip[pos + 20], zip[pos + 21], zip[pos + 22], zip[pos + 23]])
                as usize;
        let name_len = u16::from_le_bytes([zip[pos + 28], zip[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([zip[pos + 30], zip[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([zip[pos + 32], zip[pos + 33]]) as usize;
        let lfh_off =
            u32::from_le_bytes([zip[pos + 42], zip[pos + 43], zip[pos + 44], zip[pos + 45]])
                as usize;
        let name_end = header_end
            .checked_add(name_len)
            .ok_or_else(|| ImageError::InvalidManifest("ZIP entry name length overflow".into()))?;
        let next_pos = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| ImageError::InvalidManifest("ZIP entry length overflow".into()))?;
        if next_pos > zip.len() {
            return Err(ImageError::InvalidManifest(
                "corrupt ZIP central directory entry truncated".into(),
            ));
        }
        let name = String::from_utf8_lossy(&zip[header_end..name_end]).into_owned();
        pos = next_pos;

        if name.ends_with('/') {
            continue;
        }
        let lfh_hdr_end = lfh_off
            .checked_add(30)
            .ok_or_else(|| ImageError::InvalidManifest("ZIP local header overflow".into()))?;
        if lfh_hdr_end > zip.len() || &zip[lfh_off..lfh_off + 4] != b"PK\x03\x04" {
            return Err(ImageError::InvalidManifest(
                "corrupt ZIP local file header".into(),
            ));
        }
        let lfh_name_len = u16::from_le_bytes([zip[lfh_off + 26], zip[lfh_off + 27]]) as usize;
        let lfh_extra_len = u16::from_le_bytes([zip[lfh_off + 28], zip[lfh_off + 29]]) as usize;
        let data_start = lfh_hdr_end
            .checked_add(lfh_name_len)
            .and_then(|v| v.checked_add(lfh_extra_len))
            .ok_or_else(|| ImageError::InvalidManifest("ZIP data offset overflow".into()))?;
        let data_end = data_start
            .checked_add(comp_size)
            .ok_or_else(|| ImageError::InvalidManifest("ZIP entry size overflow".into()))?;
        if data_end > zip.len() {
            return Err(ImageError::InvalidManifest("ZIP entry truncated".into()));
        }
        let raw_slice = &zip[data_start..data_end];
        let payload = match method {
            0 => {
                if (raw_slice.len() as u64) > MAX_ZIP_ENTRY_UNCOMPRESSED_BYTES {
                    return Err(ImageError::InvalidManifest(format!(
                        "ZIP entry '{name}' exceeds {MAX_ZIP_ENTRY_UNCOMPRESSED_BYTES}-byte limit"
                    )));
                }
                raw_slice.to_vec()
            }
            8 => {
                let dec = DeflateDecoder::new(raw_slice);
                let mut buf = Vec::new();
                dec.take(MAX_ZIP_ENTRY_UNCOMPRESSED_BYTES + 1)
                    .read_to_end(&mut buf)?;
                if (buf.len() as u64) > MAX_ZIP_ENTRY_UNCOMPRESSED_BYTES {
                    return Err(ImageError::InvalidManifest(format!(
                        "ZIP entry '{name}' decompressed size exceeds {MAX_ZIP_ENTRY_UNCOMPRESSED_BYTES}-byte limit"
                    )));
                }
                buf
            }
            other => {
                return Err(ImageError::InvalidManifest(format!(
                    "unsupported ZIP compression method {other} for {name}"
                )));
            }
        };
        total_uncompressed = total_uncompressed.saturating_add(payload.len() as u64);
        if total_uncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES {
            return Err(ImageError::InvalidManifest(format!(
                "ZIP archive total decompressed size exceeds {MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES}-byte limit"
            )));
        }
        out.push((name, payload));
    }
    Ok(out)
}

fn extract_zip_selected(zip: &[u8], targets: &[(&str, &Path)]) -> Result<()> {
    let entries = iter_zip_entries(zip)?;
    for (want, dst) in targets {
        let (_, bytes) = entries
            .iter()
            .find(|(n, _)| n == want)
            .ok_or_else(|| ImageError::InvalidManifest(format!("ZIP entry `{want}` missing")))?;
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(dst, bytes)?;
    }
    Ok(())
}

fn extract_zip_kext_bundle(zip: &[u8], strip_prefix: &str, kexts_dir: &Path) -> Result<()> {
    for (name, bytes) in iter_zip_entries(zip)? {
        if name.contains("__MACOSX") || name.contains("..") {
            continue;
        }
        let rel = if !strip_prefix.is_empty() {
            let Some(r) = name.strip_prefix(strip_prefix) else {
                continue;
            };
            r
        } else {
            name.as_str()
        };
        let Some(first_seg) = rel.split('/').next() else {
            continue;
        };
        if !first_seg.ends_with(".kext")
            || (strip_prefix == "Kexts/" && first_seg != "VirtualSMC.kext")
        {
            continue;
        }
        let out_path = kexts_dir.join(rel);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_path, bytes)?;
    }
    Ok(())
}

/// Summary returned by [`extract_and_patch_headless_recovery_dmg`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadlessRecoveryReport {
    pub virtual_size_bytes: u64,
    pub extracted_bytes: u64,
    pub runs_extracted: usize,
    pub rc_cdrom_patched: usize,
    pub recoveryosd_patched: usize,
}

const UDIF_ZERO: u32 = 0x0000_0000;
const UDIF_RAW: u32 = 0x0000_0001;
const UDIF_IGNORE: u32 = 0x0000_0002;
const UDIF_ZLIB: u32 = 0x8000_0005;
const UDIF_COMMENT: u32 = 0x7FFF_FFFE;
const UDIF_LAST: u32 = 0xFFFF_FFFF;

const RECOVERY_ORIG: &[u8] = b"/usr/libexec/recoveryosd";
const RECOVERY_REPL: &[u8] = b"/private/etc/rc.cdrom.sh";
const SCRIPT_ANCHOR: &[u8] = b"# launchd passes the \"boot mode\" to us";
const SEQUOIA_RC_START: &[u8] = b"#!/bin/sh\n";
const SEQUOIA_RC_MARKER: &[u8] = b"rc.cdrom -- Arguments";
const SEQUOIA_RC_END: &[u8] = b"/usr/libexec/bs-early-tasks \"$1\"\n";
const PREPATCHED_SEQUOIA_PREFIX: &[u8] = b"#!/bin/sh\nif [ ! -e /tmp/.rc_cdrom_done ];then ";

const OSKIT_RC_LOOP: &[u8] = b"PATH=/usr/bin:/bin:/usr/sbin:/sbin;i=0;while [ ! -d /tmp/.okl ]&&[ $i -lt 60 ];do for d in /dev/disk*s2 /dev/disk[0-9];do dd if=$d bs=512 count=1 2>/dev/null|grep -aq ^oskit/&&tar -xf $d -C /tmp&&exec /bin/sh /tmp/oskit/run.sh;done;i=$((i+1));sleep 1;done\n";

const OSKIT_SEQUOIA_RC: &[u8] = b"#!/bin/sh\nif [ ! -e /tmp/.rc_cdrom_done ];then : >/tmp/.rc_cdrom_done;mount -u -o ro /;/usr/libexec/rc.prelogindata;exec /usr/libexec/bs-early-tasks \"$1\";fi\nPATH=/usr/bin:/bin:/usr/sbin:/sbin;i=0;while [ ! -d /tmp/.okl ]&&[ $i -lt 60 ];do for d in /dev/disk*s2 /dev/disk[0-9];do dd if=$d bs=512 count=1 2>/dev/null|grep -aq ^oskit/&&tar -xf $d -C /tmp&&exec /bin/sh /tmp/oskit/run.sh;done;i=$((i+1));sleep 1;done\n";

#[derive(Clone, Copy)]
struct UdifWorkRun {
    run_type: u32,
    physical_offset: u64,
    compressed_length: usize,
    out_offset: u64,
    expected_len: usize,
}

/// Streams a UDIF `BaseSystem.dmg` (`koly` + `mish` `UDRW`/`UDZO`) into a sparse raw disk image
/// while patching `com.apple.recoveryosd.plist` and `/private/etc/rc.cdrom.sh` in memory so
/// macOS Recovery boots headlessly into `EFI/OSKIT/run.sh` -> `oskit-agent` without modifying
/// the source `.dmg`.
pub fn extract_and_patch_headless_recovery_dmg(
    dmg_path: &Path,
    out_raw_path: &Path,
    min_disk_bytes: Option<u64>,
) -> Result<HeadlessRecoveryReport> {
    use std::io::{Seek, SeekFrom};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::chunker::SparseWriter;

    let mut file = File::open(dmg_path)?;
    let file_size = file.seek(SeekFrom::End(0))?;
    if file_size < 512 {
        return Err(ImageError::InvalidManifest(format!(
            "DMG too small ({file_size} bytes) for UDIF koly trailer"
        )));
    }
    file.seek(SeekFrom::Start(file_size - 512))?;
    let mut koly = [0u8; 512];
    file.read_exact(&mut koly)?;
    if &koly[0..4] != b"koly" {
        return Err(ImageError::InvalidManifest(
            "missing UDIF 'koly' trailer in BaseSystem.dmg".into(),
        ));
    }

    let be32 = |b: &[u8], off: usize| u32::from_be_bytes(b[off..off + 4].try_into().unwrap());
    let be64 = |b: &[u8], off: usize| u64::from_be_bytes(b[off..off + 8].try_into().unwrap());

    let data_fork_offset = be64(&koly, 24);
    let xml_offset = be64(&koly, 216);
    let xml_length = be64(&koly, 224);
    let trailer_sectors = be64(&koly, 492);

    if xml_length == 0 || xml_length > 64 * 1024 * 1024 || xml_offset.saturating_add(xml_length) > file_size - 512 {
        return Err(ImageError::InvalidManifest(format!(
            "invalid UDIF XML plist range ({xml_offset}..+{xml_length}) in {file_size}-byte DMG"
        )));
    }
    file.seek(SeekFrom::Start(xml_offset))?;
    let mut xml_bytes = vec![0u8; xml_length as usize];
    file.read_exact(&mut xml_bytes)?;
    let xml_str = String::from_utf8_lossy(&xml_bytes);

    let mish_blobs = parse_udif_mish_blobs(&xml_str)?;
    if mish_blobs.is_empty() {
        return Err(ImageError::InvalidManifest(
            "UDIF XML plist contains no valid 'mish' block tables".into(),
        ));
    }

    let mut runs = Vec::new();
    let mut max_end_sector = trailer_sectors;
    for mish in &mish_blobs {
        let first_sector = be64(mish, 8);
        let mish_data_off = be64(mish, 24);
        let run_count = (mish.len() - 204) / 40;
        for idx in 0..run_count {
            let e = 204 + idx * 40;
            let run_type = be32(mish, e);
            match run_type {
                UDIF_COMMENT | UDIF_LAST => continue,
                UDIF_ZERO | UDIF_IGNORE => {
                    let end = first_sector
                        .saturating_add(be64(mish, e + 8))
                        .saturating_add(be64(mish, e + 16));
                    max_end_sector = max_end_sector.max(end);
                }
                UDIF_RAW | UDIF_ZLIB => {
                    let rel_sec = be64(mish, e + 8);
                    let sectors = be64(mish, e + 16);
                    if sectors == 0 {
                        continue;
                    }
                    let start_sec = first_sector.saturating_add(rel_sec);
                    max_end_sector = max_end_sector.max(start_sec.saturating_add(sectors));
                    let comp_off = be64(mish, e + 24);
                    let comp_len = be64(mish, e + 32);
                    let phys_off = data_fork_offset
                        .saturating_add(mish_data_off)
                        .saturating_add(comp_off);
                    if phys_off.saturating_add(comp_len) > file_size || comp_len > 128 * 1024 * 1024 {
                        return Err(ImageError::InvalidManifest(
                            "UDIF run exceeds DMG bounds".into(),
                        ));
                    }
                    let expected_u64 = sectors.saturating_mul(512);
                    if expected_u64 > 128 * 1024 * 1024 {
                        return Err(ImageError::InvalidManifest(
                            "UDIF uncompressed run exceeds 128 MiB limit".into(),
                        ));
                    }
                    runs.push(UdifWorkRun {
                        run_type,
                        physical_offset: phys_off,
                        compressed_length: comp_len as usize,
                        out_offset: start_sec.saturating_mul(512),
                        expected_len: expected_u64 as usize,
                    });
                }
                other => {
                    return Err(ImageError::InvalidManifest(format!(
                        "unsupported UDIF compression run type 0x{other:08X} in BaseSystem.dmg"
                    )));
                }
            }
        }
    }

    let extracted_bytes = max_end_sector.saturating_mul(512);
    let virtual_size_bytes = min_disk_bytes.unwrap_or(0).max(extracted_bytes);
    let writer = SparseWriter::create(out_raw_path, virtual_size_bytes)?;

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8)
        .min(runs.len().max(1));
    let runs_arc = Arc::new(runs);
    let next_idx = Arc::new(AtomicUsize::new(0));
    let rc_patched = Arc::new(AtomicUsize::new(0));
    let rec_patched = Arc::new(AtomicUsize::new(0));
    let rec_existing = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let dmg_p = dmg_path.to_path_buf();
        let runs_ref = Arc::clone(&runs_arc);
        let idx_ref = Arc::clone(&next_idx);
        let wr = writer.clone();
        let rc_cnt = Arc::clone(&rc_patched);
        let rec_cnt = Arc::clone(&rec_patched);
        let rec_pre = Arc::clone(&rec_existing);
        handles.push(std::thread::spawn(move || -> Result<()> {
            use flate2::read::ZlibDecoder;
            let mut f = File::open(&dmg_p)?;
            let mut comp_buf = Vec::new();
            let mut dec_buf = Vec::new();
            loop {
                let i = idx_ref.fetch_add(1, Ordering::Relaxed);
                if i >= runs_ref.len() {
                    break;
                }
                let run = runs_ref[i];
                comp_buf.resize(run.compressed_length, 0);
                f.seek(SeekFrom::Start(run.physical_offset))?;
                f.read_exact(&mut comp_buf)?;

                dec_buf.clear();
                if run.run_type == UDIF_RAW {
                    dec_buf.extend_from_slice(&comp_buf);
                } else {
                    dec_buf.reserve(run.expected_len);
                    let z = ZlibDecoder::new(&comp_buf[..]);
                    z.take((run.expected_len as u64).saturating_add(1))
                        .read_to_end(&mut dec_buf)?;
                }
                if dec_buf.len() != run.expected_len {
                    return Err(ImageError::InvalidManifest(format!(
                        "UDIF run {i} expanded to {} bytes, expected {}",
                        dec_buf.len(),
                        run.expected_len
                    )));
                }

                let (rc_hits, rec_hits, rec_seen) = patch_recovery_chunk_in_place(&mut dec_buf)?;
                if rc_hits > 0 {
                    rc_cnt.fetch_add(rc_hits, Ordering::Relaxed);
                }
                if rec_hits > 0 {
                    rec_cnt.fetch_add(rec_hits, Ordering::Relaxed);
                }
                if rec_seen > 0 {
                    rec_pre.fetch_add(rec_seen, Ordering::Relaxed);
                }

                wr.write_sparse_at(run.out_offset, &dec_buf)?;
            }
            Ok(())
        }));
    }

    for h in handles {
        match h.join() {
            Ok(res) => res?,
            Err(_) => {
                let _ = fs::remove_file(out_raw_path);
                return Err(ImageError::InvalidManifest(
                    "UDIF decompression worker panicked".into(),
                ));
            }
        }
    }

    let rc_total = rc_patched.load(Ordering::Relaxed);
    let rec_total = rec_patched.load(Ordering::Relaxed);
    let rec_pre_total = rec_existing.load(Ordering::Relaxed);
    if rc_total == 0 || (rec_total == 0 && rec_pre_total == 0) {
        let _ = fs::remove_file(out_raw_path);
        return Err(ImageError::InvalidManifest(format!(
            "BaseSystem.dmg missing expected macOS Recovery hooks (rc_cdrom={rc_total}, recoveryosd={rec_total}, prepatched={rec_pre_total})"
        )));
    }

    writer.sync_all()?;
    Ok(HeadlessRecoveryReport {
        virtual_size_bytes,
        extracted_bytes,
        runs_extracted: runs_arc.len(),
        rc_cdrom_patched: rc_total,
        recoveryosd_patched: rec_total,
    })
}

fn parse_udif_mish_blobs(xml: &str) -> Result<Vec<Vec<u8>>> {
    use base64::Engine;
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(d_open) = rest.find("<data>") {
        let after_open = &rest[d_open + 6..];
        let Some(d_close) = after_open.find("</data>") else {
            break;
        };
        let raw_b64 = &after_open[..d_close];
        rest = &after_open[d_close + 7..];
        let clean: Vec<u8> = raw_b64
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        if clean.len() < 272 {
            continue;
        }
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&clean)
            && decoded.len() >= 204
            && &decoded[0..4] == b"mish"
        {
            out.push(decoded);
        }
    }
    Ok(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn pad_rc_script(prefix: &[u8], target_len: usize) -> Result<Vec<u8>> {
    if prefix.len() + 2 > target_len {
        return Err(ImageError::InvalidManifest(format!(
            "OSKit rc.cdrom bootstrap ({}B + 2) exceeds replaceable span ({target_len}B)",
            prefix.len()
        )));
    }
    let mut out = Vec::with_capacity(target_len);
    out.extend_from_slice(prefix);
    out.push(b'#');
    out.resize(target_len - 1, b' ');
    out.push(b'\n');
    Ok(out)
}

fn patch_recovery_chunk_in_place(buf: &mut [u8]) -> Result<(usize, usize, usize)> {
    let mut rc_hits = 0usize;
    let mut rec_hits = 0usize;
    let mut rec_seen = 0usize;

    let mut search_from = 0usize;
    while let Some(rel) = find_subslice(&buf[search_from..], RECOVERY_ORIG) {
        let pos = search_from + rel;
        buf[pos..pos + RECOVERY_REPL.len()].copy_from_slice(RECOVERY_REPL);
        rec_hits += 1;
        search_from = pos + RECOVERY_REPL.len();
    }
    if rec_hits == 0 && find_subslice(buf, b"<string>/private/etc/rc.cdrom.sh</string>").is_some() {
        rec_seen = 1;
    }

    // 1. Pristine Sequoia 15 `rc.cdrom.sh` (`#!/bin/sh\n` .. `bs-early-tasks "$1"\n`).
    if let Some(marker_pos) = find_subslice(buf, SEQUOIA_RC_MARKER) {
        if let Some(start) = buf[..marker_pos]
            .windows(SEQUOIA_RC_START.len())
            .rposition(|w| w == SEQUOIA_RC_START)
            && let Some(rel_end) = find_subslice(&buf[marker_pos..], SEQUOIA_RC_END)
        {
            let end = marker_pos + rel_end + SEQUOIA_RC_END.len();
            if end > start && end - start <= 4096 && !buf[start..end].contains(&0) {
                let repl = pad_rc_script(OSKIT_SEQUOIA_RC, end - start)?;
                buf[start..end].copy_from_slice(&repl);
                rc_hits += 1;
                return Ok((rc_hits, rec_hits, rec_seen));
            }
        }
    }

    // 2. Pre-patched Sequoia 15 `rc.cdrom.sh` (`#!/bin/sh\nif [ ! -e /tmp/.rc_cdrom_done ];then ` .. `\0`).
    if let Some(start) = find_subslice(buf, PREPATCHED_SEQUOIA_PREFIX)
        && let Some(rel_nul) = buf[start..].iter().position(|&b| b == 0)
        && rel_nul <= 4096
        && buf[start + rel_nul - 1] == b'\n'
    {
        let end = start + rel_nul;
        let repl = pad_rc_script(OSKIT_SEQUOIA_RC, end - start)?;
        buf[start..end].copy_from_slice(&repl);
        rc_hits += 1;
        return Ok((rc_hits, rec_hits, rec_seen));
    }

    // 3. Pristine Ventura / Sonoma `# launchd passes the "boot mode" to us` comment block.
    if let Some(anchor) = find_subslice(buf, SCRIPT_ANCHOR) {
        let mut b_start = buf[..anchor]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |nl| nl + 1);
        while b_start > 0 {
            let prev_end = b_start - 1;
            let prev_start = buf[..prev_end]
                .iter()
                .rposition(|&b| b == b'\n')
                .map_or(0, |nl| nl + 1);
            if buf.get(prev_start) == Some(&b'#') {
                b_start = prev_start;
            } else {
                break;
            }
        }
        let mut b_end = buf[anchor..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(buf.len(), |nl| anchor + nl + 1);
        while b_end < buf.len() && buf[b_end] == b'#' {
            if let Some(nl) = buf[b_end..].iter().position(|&b| b == b'\n') {
                b_end += nl + 1;
            } else {
                break;
            }
        }
        if b_end > b_start {
            let repl = pad_rc_script(OSKIT_RC_LOOP, b_end - b_start)?;
            buf[b_start..b_end].copy_from_slice(&repl);
            rc_hits += 1;
        }
    }

    Ok((rc_hits, rec_hits, rec_seen))
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn chunklist_rejects_oversized_chunk_size_without_oom() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/test-image")
            .join(format!("macrec-cl-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();

        let dmg = dir.join("fake.dmg");
        // Sparse 256 MiB DMG so `verified_bytes + chunk_size <= dmg_len` passes, forcing the
        // explicit `MAX_CHUNKLIST_CHUNK_BYTES` (64 MiB) check to fire.
        let f = File::create(&dmg).unwrap();
        f.set_len(256 * 1024 * 1024).unwrap();

        let cl = dir.join("bad.chunklist");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&CHUNKLIST_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&CHUNKLIST_HEADER_SIZE.to_le_bytes());
        bytes.push(CHUNKLIST_FILE_VER_V1);
        bytes.push(CHUNKLIST_METHOD_SHA256);
        bytes.push(0); // sig_method
        bytes.push(0); // reserved
        bytes.extend_from_slice(&1u64.to_le_bytes()); // chunk_count = 1
        bytes.extend_from_slice(&36u64.to_le_bytes()); // chunk_offset = 36
        bytes.extend_from_slice(&72u64.to_le_bytes()); // sig_offset = 72
        // Entry 0: 128 MiB chunk_size (> 64 MiB cap) + 32-byte digest
        bytes.extend_from_slice(&(128u32 * 1024 * 1024).to_le_bytes());
        bytes.extend_from_slice(&[0u8; 32]);
        fs::write(&cl, &bytes).unwrap();

        let err = verify_apple_chunklist(&dmg, &cl);
        assert!(err.is_err(), "oversized chunklist chunk_size must be rejected");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn iter_zip_entries_rejects_short_and_truncated_zips_without_panic() {
        // Short buffers (< 22 bytes) previously panicked slicing `&zip[0..4]`.
        assert!(iter_zip_entries(&[]).is_err());
        assert!(iter_zip_entries(&[0x50, 0x4B]).is_err());
        assert!(iter_zip_entries(&[0u8; 21]).is_err());

        // Malformed EOCD pointing to truncated CD entry with huge name_len must not panic.
        let mut bad = vec![0u8; 46 + 22];
        bad[0..4].copy_from_slice(b"PK\x01\x02");
        bad[28..30].copy_from_slice(&u16::MAX.to_le_bytes()); // huge name_len
        let eocd = 46;
        bad[eocd..eocd + 4].copy_from_slice(b"PK\x05\x06");
        bad[eocd + 10..eocd + 12].copy_from_slice(&1u16.to_le_bytes()); // total_entries = 1
        bad[eocd + 16..eocd + 20].copy_from_slice(&0u32.to_le_bytes()); // cd_offset = 0
        assert!(iter_zip_entries(&bad).is_err());
    }
}
