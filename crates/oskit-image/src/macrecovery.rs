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

/// Public board-id / MLB recovery preset for an official macOS release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MacOsRecoveryPreset {
    pub name: &'static str,
    pub version: &'static str,
    pub board_id: &'static str,
    pub mlb: &'static str,
    pub os_type: &'static str,
}

/// Built-in official macOS recovery presets (`sequoia`, `sonoma`, `ventura`).
pub const MACOS_RECOVERY_PRESETS: &[MacOsRecoveryPreset] = &[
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

        if chunk_size == 0 || verified_bytes.saturating_add(chunk_size) > dmg_len {
            return Err(ImageError::InvalidManifest(format!(
                "chunk {idx} size {chunk_size} exceeds DMG length {dmg_len} at offset {verified_bytes}"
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
    /// Optional UEFI driver filenames under `EFI/OC/Drivers/` (default includes `OpenRuntime.efi`).
    pub uefi_drivers: Vec<String>,
}

impl Default for OpenCoreOpts {
    fn default() -> Self {
        Self {
            verbose: true,
            serial_console: true,
            extra_boot_args: None,
            resolution: "1920x1080".to_string(),
            smbios_model: "MacPro7,1".to_string(),
            serial_number: None,
            mlb: None,
            system_uuid: None,
            csr_active_config_hex: "00000000".to_string(),
            timeout_seconds: 3,
            show_picker: true,
            kexts: Vec::new(),
            uefi_drivers: vec!["OpenRuntime.efi".to_string()],
        }
    }
}

/// Generates an OpenCore XML `config.plist` tailored for OSKit's trimmed QEMU 11.2.0
/// `q35` + `isa-applesmc` + VirtIO block/network/serial topology.
pub fn generate_opencore_config_plist(opts: &OpenCoreOpts) -> String {
    let mut boot_args_parts = Vec::new();
    if opts.verbose {
        boot_args_parts.push("-v");
        boot_args_parts.push("keepsyms=1");
        boot_args_parts.push("debug=0x100");
    }
    boot_args_parts.push("npci=0x2000");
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
        .unwrap_or_else(|| vec![0, 0, 0, 0]);
    let csr_b64 = base64_encode(&csr_bytes);
    let rom_b64 = base64_encode(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    let lang_b64 = base64_encode(b"en-US:0");

    let serial = opts
        .serial_number
        .clone()
        .unwrap_or_else(|| "C02OSKIT0001".to_string());
    let mlb = opts
        .mlb
        .clone()
        .unwrap_or_else(|| "C0200000000OSKIT1".to_string());
    let sys_uuid = opts
        .system_uuid
        .clone()
        .unwrap_or_else(|| Uuid::new_v4().to_string().to_ascii_uppercase());
    let debug_target: u32 = if opts.verbose || opts.serial_console {
        67
    } else {
        0
    };

    let mut kexts_xml = String::new();
    for kext in &opts.kexts {
        let clean = kext.trim();
        if clean.is_empty() {
            continue;
        }
        let stem = clean.strip_suffix(".kext").unwrap_or(clean);
        let exec = format!("Contents/MacOS/{stem}");
        kexts_xml.push_str(&format!(
            "            <dict>\n\
                <key>Arch</key><string>x86_64</string>\n\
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

    let drivers = if opts.uefi_drivers.is_empty() {
        vec!["OpenRuntime.efi".to_string()]
    } else {
        opts.uefi_drivers.clone()
    };
    let mut drivers_xml = String::new();
    for drv in &drivers {
        let clean = drv.trim();
        if clean.is_empty() {
            continue;
        }
        drivers_xml.push_str(&format!(
            "            <dict>\n\
                <key>Arguments</key><string></string>\n\
                <key>Comment</key><string>OSKit UEFI driver</string>\n\
                <key>Enabled</key><true/>\n\
                <key>LoadEarly</key><false/>\n\
                <key>Path</key><string>{}</string>\n\
            </dict>\n",
            xml_escape(clean),
        ));
    }

    let show_picker = if opts.show_picker { "<true/>" } else { "<false/>" };

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>ACPI</key>
    <dict>
        <key>Add</key><array/>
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
            <key>AvoidRuntimeDefrag</key><true/>
            <key>DevirtualiseMmio</key><false/>
            <key>DisableVariableWrite</key><false/>
            <key>EnableSafeModeSlide</key><true/>
            <key>ProvideCustomSlide</key><true/>
            <key>RebuildAppleMemoryMap</key><true/>
            <key>SetupVirtualMap</key><false/>
            <key>SyncRuntimePermissions</key><true/>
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
        </dict>
        <key>Patch</key><array/>
        <key>Quirks</key>
        <dict>
            <key>AppleCpuPmCfgLock</key><false/>
            <key>AppleXcpmCfgLock</key><false/>
            <key>DisableIoMapper</key><true/>
            <key>PanicNoKextDump</key><true/>
            <key>PowerTimeoutKernelPanic</key><true/>
            <key>ProvideCurrentCpuInfo</key><true/>
            <key>XhciPortLimit</key><false/>
        </dict>
        <key>Scheme</key>
        <dict>
            <key>KernelArch</key><string>x86_64</string>
            <key>KernelCache</key><string>Auto</string>
        </dict>
    </dict>
    <key>Misc</key>
    <dict>
        <key>Boot</key>
        <dict>
            <key>ConsoleAttributes</key><integer>0</integer>
            <key>HibernateMode</key><string>None</string>
            <key>HideAuxiliary</key><false/>
            <key>PickerMode</key><string>Builtin</string>
            <key>PollAppleHotKeys</key><false/>
            <key>ShowPicker</key>{show_picker}
            <key>TakeoffDelay</key><integer>0</integer>
            <key>Timeout</key><integer>{timeout}</integer>
        </dict>
        <key>Debug</key>
        <dict>
            <key>AppleDebug</key><true/>
            <key>ApplePanic</key><true/>
            <key>DisableWatchDog</key><true/>
            <key>DisplayLevel</key><integer>2147483650</integer>
            <key>Target</key><integer>{debug_target}</integer>
        </dict>
        <key>Security</key>
        <dict>
            <key>AllowSetDefault</key><true/>
            <key>DmgLoading</key><string>Any</string>
            <key>ScanPolicy</key><integer>0</integer>
            <key>SecureBootModel</key><string>Disabled</string>
            <key>Vault</key><string>Optional</string>
        </dict>
        <key>Serial</key>
        <dict>
            <key>Init</key>{serial_init}
            <key>Override</key><false/>
        </dict>
    </dict>
    <key>NVRAM</key>
    <dict>
        <key>Add</key>
        <dict>
            <key>7C436110-AB2A-4BBB-A880-FE41995C9F82</key>
            <dict>
                <key>boot-args</key><string>{boot_args}</string>
                <key>csr-active-config</key><data>{csr_b64}</data>
                <key>prev-lang:kbd</key><data>{lang_b64}</data>
                <key>run-efi-updater</key><string>No</string>
            </dict>
        </dict>
        <key>Delete</key>
        <dict>
            <key>7C436110-AB2A-4BBB-A880-FE41995C9F82</key>
            <array>
                <string>boot-args</string>
                <string>csr-active-config</string>
            </array>
        </dict>
        <key>LegacyOverwrite</key><false/>
        <key>WriteFlash</key><true/>
    </dict>
    <key>PlatformInfo</key>
    <dict>
        <key>Automatic</key><true/>
        <key>Generic</key>
        <dict>
            <key>MLB</key><string>{mlb}</string>
            <key>ROM</key><data>{rom_b64}</data>
            <key>SpoofVendor</key><true/>
            <key>SystemProductName</key><string>{smbios}</string>
            <key>SystemSerialNumber</key><string>{serial}</string>
            <key>SystemUUID</key><string>{sys_uuid}</string>
        </dict>
        <key>UpdateDataHub</key><true/>
        <key>UpdateNVRAM</key><true/>
        <key>UpdateSMBIOS</key><true/>
        <key>UpdateSMBIOSMode</key><string>Create</string>
    </dict>
    <key>UEFI</key>
    <dict>
        <key>APFS</key>
        <dict>
            <key>EnableJumpstart</key><true/>
            <key>HideVerbose</key><false/>
            <key>JumpstartHotPlug</key><false/>
            <key>MinDate</key><integer>-1</integer>
            <key>MinVersion</key><integer>-1</integer>
        </dict>
        <key>ConnectDrivers</key><true/>
        <key>Drivers</key>
        <array>
{drivers_xml}        </array>
        <key>Output</key>
        <dict>
            <key>ProvideConsoleGop</key><true/>
            <key>Resolution</key><string>{resolution}</string>
            <key>TextRenderer</key><string>BuiltinGraphics</string>
        </dict>
        <key>Quirks</key>
        <dict>
            <key>ReleaseUsbOwnership</key><false/>
            <key>RequestBootVarRouting</key><true/>
        </dict>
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
