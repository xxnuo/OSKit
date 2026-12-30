//! `oskit-ipsw-restore`: pure-Rust cross-platform macOS IPSW restore and unattended
//! `oskit-agent` provisioning CLI built on `reims-restore`.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use anyhow::{Context, Result, bail};
use reims_restore::ambrosia::{self, AGENT_LAUNCH_DAEMON_PLIST, FIRST_BOOT_ARGS};
use reims_restore::pipeline::{
    self, AUX, AUX_TRIMMED, CONFIG, DISK, Event, ExtraSystemFile, Finish, GiveUp, Restore,
};
use serde_json::json;

const DEFAULT_DISK_SIZE_BYTES: u64 = 64 << 30;
const SETUP_DONE_PATH: &str = "System/Library/Templates/Data/private/var/db/.AppleSetupDone";
const SYNTHETIC_CONF_PATH: &str = "System/Library/Templates/Data/private/etc/synthetic.conf";
const SYNTHETIC_MNT_KEEP_PATH: &str = "System/Library/Templates/Data/private/var/mnt/.oskit_keep";
const AGENT_BIN_PATH: &str = "System/Library/Templates/Data/usr/local/bin/oskit-agent";
const AGENT_PLIST_PATH: &str =
    "System/Library/Templates/Data/Library/LaunchDaemons/io.oskit.agent.plist";
const VOLUME_POLICY_DB_PATH: &str =
    "System/Library/Templates/Data/Library/Application Support/com.apple.TCC/TCC.db";
const VOLUME_POLICY_TEMPLATE_ZLIB: &[u8] = include_bytes!("../tcc_v29_template.zlib");

const BUNDLE_TCG: &str = "ambrosia-tcg.cpio";
const BUNDLE_KVM: &str = "ambrosia-kvm.cpio";
const BUNDLE_FIRSTBOOT_TCG: &str = "ambrosia-firstboot-tcg.cpio";
const BUNDLE_FIRSTBOOT_KVM: &str = "ambrosia-firstboot-kvm.cpio";
const METADATA_FILE: &str = "restore-metadata.json";

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("restore") => cmd_restore(&args[1..]),
        Some("finish-eacs") => cmd_finish_eacs(&args[1..]),
        Some("-h" | "--help" | "help") | None => {
            print_usage();
            Ok(())
        }
        Some(other) => {
            print_usage();
            bail!("unknown subcommand: {other}");
        }
    }
}

fn print_usage() {
    eprintln!(
        "usage:\n  \
         oskit-ipsw-restore restore --ipsw <FILE> --out-dir <DIR> [--disk-size-bytes <N>] [--ecid <U64>] [--agent-bin <FILE>] [--skip-setup-assistant] [--json]\n  \
         oskit-ipsw-restore finish-eacs --dir <DIR> [--cut-short] [--json]"
    );
}

fn take_value<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .with_context(|| format!("missing value for {flag}"))
}

fn parse_u64_auto(s: &str) -> Result<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).with_context(|| format!("invalid hex u64: {s:?}"))
    } else {
        s.parse::<u64>().with_context(|| format!("invalid u64: {s:?}"))
    }
}

fn build_extra_system_files(
    agent_bin: Option<&Path>,
    skip_setup_assistant: bool,
) -> Result<Vec<ExtraSystemFile>> {
    let mut files = Vec::new();
    if agent_bin.is_some() || skip_setup_assistant {
        files.push(ExtraSystemFile {
            path: SETUP_DONE_PATH.to_owned(),
            mode: 0o644,
            data: b"oskit\n".to_vec(),
        });
        files.push(ExtraSystemFile {
            path: SYNTHETIC_CONF_PATH.to_owned(),
            mode: 0o644,
            data: b"mnt\tprivate/var/mnt\n".to_vec(),
        });
        files.push(ExtraSystemFile {
            path: SYNTHETIC_MNT_KEEP_PATH.to_owned(),
            mode: 0o644,
            data: Vec::new(),
        });
    }
    if let Some(bin_path) = agent_bin {
        let raw = std::fs::read(bin_path)
            .with_context(|| format!("read agent binary {}", bin_path.display()))?;
        let data = normalize_macho_adhoc_signature(raw, "oskit-agent");
        if let Some(cdhash) = extract_macho_cdhash(&data) {
            let db = build_volume_policy_db(&cdhash)?;
            files.push(ExtraSystemFile {
                path: VOLUME_POLICY_DB_PATH.to_owned(),
                mode: 0o644,
                data: db,
            });
        }
        files.push(ExtraSystemFile {
            path: AGENT_BIN_PATH.to_owned(),
            mode: 0o755,
            data,
        });
        files.push(ExtraSystemFile {
            path: AGENT_PLIST_PATH.to_owned(),
            mode: 0o644,
            data: AGENT_LAUNCH_DAEMON_PLIST.as_bytes().to_vec(),
        });
    }
    Ok(files)
}

fn cmd_restore(args: &[String]) -> Result<()> {
    let mut ipsw: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut disk_size_bytes = DEFAULT_DISK_SIZE_BYTES;
    let mut ecid: Option<u64> = None;
    let mut agent_bin: Option<PathBuf> = None;
    let mut skip_setup_assistant = false;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ipsw" => ipsw = Some(PathBuf::from(take_value(args, &mut i, "--ipsw")?)),
            "--out-dir" => out_dir = Some(PathBuf::from(take_value(args, &mut i, "--out-dir")?)),
            "--disk-size-bytes" => {
                disk_size_bytes = parse_u64_auto(take_value(args, &mut i, "--disk-size-bytes")?)?;
            }
            "--ecid" => ecid = Some(parse_u64_auto(take_value(args, &mut i, "--ecid")?)?),
            "--agent-bin" => {
                agent_bin = Some(PathBuf::from(take_value(args, &mut i, "--agent-bin")?));
            }
            "--skip-setup-assistant" => skip_setup_assistant = true,
            "--json" => json_out = true,
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            other => bail!("unknown flag for restore: {other}"),
        }
        i += 1;
    }

    let ipsw = ipsw.context("missing required --ipsw <FILE>")?;
    let out_dir = out_dir.context("missing required --out-dir <DIR>")?;
    std::fs::create_dir_all(&out_dir)
        .with_context(|| format!("create output directory {}", out_dir.display()))?;
    let out_dir = std::fs::canonicalize(&out_dir).unwrap_or(out_dir);

    let extra_system_files = build_extra_system_files(agent_bin.as_deref(), skip_setup_assistant)?;
    let restore = Restore {
        ipsw,
        dir: out_dir.clone(),
        disk_size: disk_size_bytes,
        ecid,
        extra_system_files,
    };

    let cancel = AtomicBool::new(false);
    let mut last_pct: Option<(String, u64)> = None;
    let mut on_event = |event: Event| match event {
        Event::Step(s) => {
            last_pct = None;
            eprintln!("[step] {s}");
        }
        Event::Note(n) => eprintln!("[note] {n}"),
        Event::Progress { what, done, total } => {
            let pct = if total == 0 { 100 } else { done.saturating_mul(100) / total };
            let bucket = pct / 5 * 5;
            let emit = match &last_pct {
                Some((prev_what, prev_bucket)) if prev_what == &what && *prev_bucket == bucket => {
                    done == total
                }
                _ => true,
            };
            if emit {
                last_pct = Some((what.clone(), bucket));
                eprintln!("[progress] {what}: {pct}% ({done}/{total})");
            }
        }
    };

    let restored = pipeline::run(&restore, &mut on_event, &cancel)?;

    let vm_config_path = out_dir.join(CONFIG);
    let vm_config = std::fs::read(&vm_config_path)
        .with_context(|| format!("read {}", vm_config_path.display()))?;
    for (name, kvm, boot_args) in [
        (BUNDLE_TCG, false, None),
        (BUNDLE_KVM, true, None),
        (BUNDLE_FIRSTBOOT_TCG, false, Some(FIRST_BOOT_ARGS)),
        (BUNDLE_FIRSTBOOT_KVM, true, Some(FIRST_BOOT_ARGS)),
    ] {
        let bundle = ambrosia::build_headless_bundle(&vm_config, kvm, boot_args)
            .with_context(|| format!("build {name}"))?;
        let dest = out_dir.join(name);
        std::fs::write(&dest, bundle).with_context(|| format!("write {}", dest.display()))?;
    }

    let path_str = |name: &str| out_dir.join(name).to_string_lossy().into_owned();
    let metadata = json!({
        "ecid": restored.ecid,
        "ecid_hex": format!("0x{:016x}", restored.ecid),
        "version": restored.version,
        "build": restored.build,
        "disk_path": path_str(DISK),
        "aux_path": path_str(AUX),
        "aux_trimmed_path": path_str(AUX_TRIMMED),
        "bundle_tcg": path_str(BUNDLE_TCG),
        "bundle_kvm": path_str(BUNDLE_KVM),
        "bundle_firstboot_tcg": path_str(BUNDLE_FIRSTBOOT_TCG),
        "bundle_firstboot_kvm": path_str(BUNDLE_FIRSTBOOT_KVM),
    });
    let metadata_bytes = serde_json::to_vec_pretty(&metadata)?;
    let metadata_path = out_dir.join(METADATA_FILE);
    std::fs::write(&metadata_path, &metadata_bytes)
        .with_context(|| format!("write {}", metadata_path.display()))?;

    if json_out {
        println!("{}", String::from_utf8(metadata_bytes)?);
    } else {
        println!(
            "restored macOS {} ({}) ecid=0x{:016x} into {}",
            restored.version,
            restored.build,
            restored.ecid,
            out_dir.display()
        );
    }
    Ok(())
}

fn cmd_finish_eacs(args: &[String]) -> Result<()> {
    let mut dir: Option<PathBuf> = None;
    let mut cut_short = false;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => dir = Some(PathBuf::from(take_value(args, &mut i, "--dir")?)),
            "--cut-short" => cut_short = true,
            "--json" => json_out = true,
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            other => bail!("unknown flag for finish-eacs: {other}"),
        }
        i += 1;
    }

    let dir = dir.context("missing required --dir <DIR>")?;
    let payload = match pipeline::finish_eacs(&dir, cut_short) {
        Ok(Finish::Ready) => json!({ "status": "ready" }),
        Ok(Finish::FirstBootLeft) => json!({ "status": "run_first_boot" }),
        Ok(Finish::BootAgain(reason)) => {
            json!({ "status": "retry_after_failure", "reason": reason })
        }
        Err(err) => {
            if let Some(give_up) = err.downcast_ref::<GiveUp>() {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string(&json!({
                            "status": "give_up",
                            "reason": give_up.0,
                        }))?
                    );
                }
                return Err(err);
            }
            return Err(err);
        }
    };
    // Always print JSON for finish-eacs (matching CLI contract).
    let _ = json_out;
    println!("{}", serde_json::to_string(&payload)?);
    Ok(())
}

fn build_volume_policy_db(cdhash: &[u8; 20]) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut dec = flate2::read::ZlibDecoder::new(VOLUME_POLICY_TEMPLATE_ZLIB);
    let mut raw = Vec::new();
    dec.read_to_end(&mut raw)
        .context("inflate volume policy template")?;
    let placeholder = [0xa5u8; 20];
    let mut replaced = 0usize;
    let mut pos = 0usize;
    while pos + 20 <= raw.len() {
        if raw[pos..pos + 20] == placeholder {
            raw[pos..pos + 20].copy_from_slice(cdhash);
            replaced += 1;
            pos += 20;
        } else {
            pos += 1;
        }
    }
    anyhow::ensure!(
        replaced == 4,
        "expected 4 placeholder hashes in volume policy template, replaced {replaced}"
    );
    Ok(raw)
}

fn extract_macho_cdhash(src: &[u8]) -> Option<[u8; 20]> {
    use sha2::{Digest, Sha256};

    const MH_MAGIC_64: u32 = 0xfeed_facf;
    const LC_CODE_SIGNATURE: u32 = 0x1d;
    const CSMAGIC_SUPERBLOB: u32 = 0xfade_0cc0;
    const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
    const CSSLOT_CODEDIRECTORY: u32 = 0;

    let read_u32_le = |b: &[u8], o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
    };
    let read_u32_be = |b: &[u8], o: usize| -> Option<u32> {
        Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
    };

    if read_u32_le(src, 0) != Some(MH_MAGIC_64) {
        return None;
    }
    let ncmds = read_u32_le(src, 16)?;
    let mut off = 32usize;
    let mut sig_range = None;
    for _ in 0..ncmds {
        let cmd = read_u32_le(src, off)?;
        let cmdsize = read_u32_le(src, off + 4)? as usize;
        if cmdsize < 8 {
            return None;
        }
        if cmd == LC_CODE_SIGNATURE {
            let doff = read_u32_le(src, off + 8)? as usize;
            let dsz = read_u32_le(src, off + 12)? as usize;
            sig_range = Some((doff, dsz));
            break;
        }
        off = off.saturating_add(cmdsize);
    }
    let (sig_off, sig_sz) = sig_range?;
    let sb = src.get(sig_off..sig_off.checked_add(sig_sz)?)?;
    if read_u32_be(sb, 0) != Some(CSMAGIC_SUPERBLOB) {
        return None;
    }
    let count = read_u32_be(sb, 8)? as usize;
    for i in 0..count {
        let idx = 12 + i * 8;
        let slot = read_u32_be(sb, idx)?;
        let cd_off = read_u32_be(sb, idx + 4)? as usize;
        if slot == CSSLOT_CODEDIRECTORY {
            if read_u32_be(sb, cd_off) != Some(CSMAGIC_CODEDIRECTORY) {
                return None;
            }
            let cd_len = read_u32_be(sb, cd_off + 4)? as usize;
            let cd_blob = sb.get(cd_off..cd_off.checked_add(cd_len)?)?;
            let digest = Sha256::digest(cd_blob);
            let mut out = [0u8; 20];
            out.copy_from_slice(&digest[..20]);
            return Some(out);
        }
    }
    None
}

fn normalize_macho_adhoc_signature(src: Vec<u8>, ident: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};

    const MH_MAGIC_64: u32 = 0xfeed_facf;
    const LC_SEGMENT_64: u32 = 0x19;
    const LC_CODE_SIGNATURE: u32 = 0x1d;
    const CSMAGIC_SUPERBLOB: u32 = 0xfade_0cc0;
    const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
    const CSMAGIC_REQUIREMENTS: u32 = 0xfade_0c01;
    const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;
    const CSSLOT_CODEDIRECTORY: u32 = 0;
    const CSSLOT_REQUIREMENTS: u32 = 2;
    const CSSLOT_SIGNATURESLOT: u32 = 0x10000;
    const CS_ADHOC: u32 = 0x2;
    const CS_LINKER_SIGNED: u32 = 0x2_0000;
    const CD_VERSION_EXECSEG: u32 = 0x2_0400;

    let read_u32_le = |b: &[u8], o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
    };
    let read_u32_be = |b: &[u8], o: usize| -> Option<u32> {
        Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
    };
    let read_u64_le = |b: &[u8], o: usize| -> Option<u64> {
        Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
    };
    let read_u64_be = |b: &[u8], o: usize| -> Option<u64> {
        Some(u64::from_be_bytes(b.get(o..o + 8)?.try_into().ok()?))
    };

    if read_u32_le(&src, 0) != Some(MH_MAGIC_64) {
        return src;
    }
    let Some(ncmds) = read_u32_le(&src, 16) else {
        return src;
    };
    let mut off = 32usize;
    let mut linkedit_off = None;
    let mut sig_cmd_off = None;
    let mut sig_dataoff = 0usize;
    let mut sig_datasize = 0usize;
    for _ in 0..ncmds {
        let (Some(cmd), Some(cmdsize)) = (read_u32_le(&src, off), read_u32_le(&src, off + 4))
        else {
            return src;
        };
        if cmdsize < 8 {
            return src;
        }
        if cmd == LC_SEGMENT_64 && src.get(off + 8..off + 18) == Some(b"__LINKEDIT") {
            linkedit_off = Some(off);
        } else if cmd == LC_CODE_SIGNATURE {
            let (Some(doff), Some(dsz)) = (read_u32_le(&src, off + 8), read_u32_le(&src, off + 12))
            else {
                return src;
            };
            sig_cmd_off = Some(off);
            sig_dataoff = doff as usize;
            sig_datasize = dsz as usize;
        }
        off = off.saturating_add(cmdsize as usize);
    }
    let (Some(linkedit_off), Some(sig_cmd_off)) = (linkedit_off, sig_cmd_off) else {
        return src;
    };
    if sig_dataoff % 16 != 0 || sig_dataoff.saturating_add(sig_datasize) != src.len() {
        return src;
    }
    let Some(old_sb) = src.get(sig_dataoff..src.len()) else {
        return src;
    };
    if read_u32_be(old_sb, 0) != Some(CSMAGIC_SUPERBLOB) {
        return src;
    }
    let Some(sb_count) = read_u32_be(old_sb, 8) else {
        return src;
    };
    let mut old_cd_off = None;
    for i in 0..sb_count as usize {
        let idx = 12 + i * 8;
        let (Some(slot), Some(soff)) = (read_u32_be(old_sb, idx), read_u32_be(old_sb, idx + 4))
        else {
            return src;
        };
        if slot == CSSLOT_SIGNATURESLOT
            && read_u32_be(old_sb, soff as usize + 4).unwrap_or(0) > 8
        {
            return src;
        }
        if slot == CSSLOT_CODEDIRECTORY {
            old_cd_off = Some(soff as usize);
        }
    }
    let Some(old_cd_off) = old_cd_off else {
        return src;
    };
    if read_u32_be(old_sb, old_cd_off) != Some(CSMAGIC_CODEDIRECTORY) {
        return src;
    };
    let (Some(old_ver), Some(old_flags)) = (
        read_u32_be(old_sb, old_cd_off + 8),
        read_u32_be(old_sb, old_cd_off + 12),
    ) else {
        return src;
    };
    if (old_flags & CS_LINKER_SIGNED) == 0 || old_ver < CD_VERSION_EXECSEG {
        return src;
    }
    let (Some(es_base), Some(es_lim), Some(es_flags)) = (
        read_u64_be(old_sb, old_cd_off + 64),
        read_u64_be(old_sb, old_cd_off + 72),
        read_u64_be(old_sb, old_cd_off + 80),
    ) else {
        return src;
    };
    let Some(le_fileoff) = read_u64_le(&src, linkedit_off + 40) else {
        return src;
    };

    let code_limit = sig_dataoff;
    let page_log: u8 = 12;
    let page_size = 1usize << page_log;
    let hash_size: u8 = 32;
    let hash_type: u8 = 2;
    let n_special = 2u32;
    let n_code = code_limit.div_ceil(page_size) as u32;

    let mut ident_bytes = ident.as_bytes().to_vec();
    ident_bytes.push(0);
    while ident_bytes.len() % 4 != 0 {
        ident_bytes.push(0);
    }

    let req_blob = [
        CSMAGIC_REQUIREMENTS.to_be_bytes(),
        12u32.to_be_bytes(),
        0u32.to_be_bytes(),
    ]
    .concat();
    let cms_blob = [CSMAGIC_BLOBWRAPPER.to_be_bytes(), 8u32.to_be_bytes()].concat();
    let req_hash: [u8; 32] = Sha256::digest(&req_blob).into();
    let info_hash = [0u8; 32];

    let ident_off = 88u32;
    let hash_off = ident_off + ident_bytes.len() as u32 + n_special * hash_size as u32;
    let cd_len = hash_off + n_code * hash_size as u32;
    let cd_off = (12 + 3 * 8) as u32;
    let req_off = cd_off + cd_len;
    let cms_off = req_off + req_blob.len() as u32;
    let sb_len = cms_off + cms_blob.len() as u32;

    let mut out = src[..code_limit].to_vec();
    out[sig_cmd_off + 12..sig_cmd_off + 16].copy_from_slice(&sb_len.to_le_bytes());
    let new_le_filesize = (code_limit as u64 + sb_len as u64) - le_fileoff;
    let new_le_vmsize = (new_le_filesize + 0x3fff) & !0x3fff;
    out[linkedit_off + 32..linkedit_off + 40].copy_from_slice(&new_le_vmsize.to_le_bytes());
    out[linkedit_off + 48..linkedit_off + 56].copy_from_slice(&new_le_filesize.to_le_bytes());

    let mut sb = Vec::with_capacity(sb_len as usize);
    sb.extend_from_slice(&CSMAGIC_SUPERBLOB.to_be_bytes());
    sb.extend_from_slice(&sb_len.to_be_bytes());
    sb.extend_from_slice(&3u32.to_be_bytes());
    sb.extend_from_slice(&CSSLOT_CODEDIRECTORY.to_be_bytes());
    sb.extend_from_slice(&cd_off.to_be_bytes());
    sb.extend_from_slice(&CSSLOT_REQUIREMENTS.to_be_bytes());
    sb.extend_from_slice(&req_off.to_be_bytes());
    sb.extend_from_slice(&CSSLOT_SIGNATURESLOT.to_be_bytes());
    sb.extend_from_slice(&cms_off.to_be_bytes());

    sb.extend_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    sb.extend_from_slice(&cd_len.to_be_bytes());
    sb.extend_from_slice(&CD_VERSION_EXECSEG.to_be_bytes());
    sb.extend_from_slice(&CS_ADHOC.to_be_bytes());
    sb.extend_from_slice(&hash_off.to_be_bytes());
    sb.extend_from_slice(&ident_off.to_be_bytes());
    sb.extend_from_slice(&n_special.to_be_bytes());
    sb.extend_from_slice(&n_code.to_be_bytes());
    sb.extend_from_slice(&(code_limit as u32).to_be_bytes());
    sb.push(hash_size);
    sb.push(hash_type);
    sb.push(0);
    sb.push(page_log);
    sb.extend_from_slice(&0u32.to_be_bytes());
    sb.extend_from_slice(&0u32.to_be_bytes());
    sb.extend_from_slice(&0u32.to_be_bytes());
    sb.extend_from_slice(&0u32.to_be_bytes());
    sb.extend_from_slice(&0u64.to_be_bytes());
    sb.extend_from_slice(&es_base.to_be_bytes());
    sb.extend_from_slice(&es_lim.to_be_bytes());
    sb.extend_from_slice(&es_flags.to_be_bytes());
    sb.extend_from_slice(&ident_bytes);
    sb.extend_from_slice(&req_hash);
    sb.extend_from_slice(&info_hash);

    let mut pos = 0usize;
    while pos < code_limit {
        let end = (pos + page_size).min(code_limit);
        let digest = Sha256::digest(&out[pos..end]);
        sb.extend_from_slice(&digest);
        pos = end;
    }
    sb.extend_from_slice(&req_blob);
    sb.extend_from_slice(&cms_blob);
    debug_assert_eq!(sb.len(), sb_len as usize);

    out.extend_from_slice(&sb);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_policy_template_inflates_and_substitutes_cdhash() {
        let cdhash = [0x42u8; 20];
        let db = build_volume_policy_db(&cdhash).unwrap();
        assert_eq!(&db[..16], b"SQLite format 3\0");
        let count = db.windows(20).filter(|w| *w == cdhash).count();
        assert_eq!(count, 4);
    }
}
