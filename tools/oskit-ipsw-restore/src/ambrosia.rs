//! Headless Ambrosia configuration bundle builder (`newc` cpio containing `config.plist`).
//!
//! Combines the Rosetta refusal patch from `ambrosia/config.plist` (without `Graphics > Driver`
//! or `Graphics > DisplayNode`, since headless guests do not load `ReimsGraphics.elf` or display
//! kexts), the VM's anchor/nonce `Kernel > Patch` entries from `config.cpio`, and optionally
//! `ambrosia/kvm.plist`'s GICv3 patch and `BootArgs` for first boot.

use std::io::Cursor;

use anyhow::{Context, Result, bail};
use plist::{Dictionary, Value};

use crate::anchors;

/// Embedded `firmware/ambrosia/config.plist` from `reims-vgpu`.
pub const AMBROSIA_CONFIG_PLIST: &[u8] = include_bytes!("../ambrosia/config.plist");
/// Embedded `firmware/ambrosia/kvm.plist` from `reims-vgpu`.
pub const AMBROSIA_KVM_PLIST: &[u8] = include_bytes!("../ambrosia/kvm.plist");
/// First-boot kernel arguments matching `reims-ctl`'s `FIRST_BOOT_ARGS`.
pub const FIRST_BOOT_ARGS: &str = "serial=3";

/// XML LaunchDaemon plist for `/Library/LaunchDaemons/io.oskit.agent.plist`.
pub const AGENT_LAUNCH_DAEMON_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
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
	<key>StandardOutPath</key>
	<string>/var/log/oskit-agent.log</string>
	<key>StandardErrorPath</key>
	<string>/var/log/oskit-agent.log</string>
</dict>
</plist>
"#;

/// Extract the `config.plist` payload from the first member of a `newc` cpio archive.
pub fn parse_newc_config_plist(bytes: &[u8]) -> Result<&[u8]> {
    let header = bytes
        .get(..110)
        .and_then(|h| std::str::from_utf8(h).ok())
        .filter(|h| h.starts_with("070701"))
        .context("not a configuration bundle: no newc header at start")?;
    let field = |i: usize| {
        usize::from_str_radix(&header[6 + 8 * i..14 + 8 * i], 16)
            .context("not a configuration bundle: newc header field is not hex")
    };
    let (size, name_size) = (field(6)?, field(11)?);
    let name = bytes
        .get(110..110 + name_size)
        .context("not a configuration bundle: truncated first entry name")?;
    if name != b"config.plist\0" {
        bail!("not a configuration bundle: first file is not config.plist");
    }
    let at = (110 + name_size).next_multiple_of(4);
    bytes
        .get(at..at + size)
        .context("not a configuration bundle: truncated config.plist data")
}

/// Extract `Kernel > Patch` from a plist byte slice.
fn read_kernel_patches(xml: &[u8], label: &str, only_kernel_patch: bool) -> Result<Vec<Value>> {
    let value = Value::from_reader(Cursor::new(xml))
        .with_context(|| format!("parse {label} as property list"))?;
    let dict = value
        .as_dictionary()
        .with_context(|| format!("{label} root is not a dictionary"))?;
    if only_kernel_patch && let Some(k) = dict.keys().find(|k| k.as_str() != "Kernel") {
        bail!("{label} has unexpected top-level key {k:?}; expected only Kernel > Patch");
    }
    let kernel = dict
        .get("Kernel")
        .and_then(Value::as_dictionary)
        .with_context(|| format!("{label} has no Kernel dictionary"))?;
    if only_kernel_patch && let Some(k) = kernel.keys().find(|k| k.as_str() != "Patch") {
        bail!("{label} has unexpected Kernel key {k:?}; expected only Kernel > Patch");
    }
    match kernel.get("Patch") {
        Some(Value::Array(patches)) => Ok(patches.clone()),
        _ => bail!("{label} has no Kernel > Patch array"),
    }
}

/// Build a headless Ambrosia `newc` cpio bundle containing `config.plist`.
///
/// Omits `Graphics > Driver` and `Graphics > DisplayNode` (and `ExportVtableDiscriminators`)
/// because headless guests do not ship `ReimsGraphics.elf` or display kexts.
pub fn build_headless_bundle(
    vm_config_cpio: &[u8],
    kvm: bool,
    boot_args: Option<&str>,
) -> Result<Vec<u8>> {
    let mut patches = read_kernel_patches(
        AMBROSIA_CONFIG_PLIST,
        "ambrosia/config.plist",
        false,
    )?;
    let vm_plist = parse_newc_config_plist(vm_config_cpio).context("read VM config.cpio")?;
    patches.extend(read_kernel_patches(vm_plist, "config.cpio's config.plist", true)?);
    if kvm {
        patches.extend(read_kernel_patches(
            AMBROSIA_KVM_PLIST,
            "ambrosia/kvm.plist",
            true,
        )?);
    }

    let mut kernel = Dictionary::new();
    kernel.insert("Patch".into(), Value::Array(patches));
    let mut config = Dictionary::new();
    config.insert("Kernel".into(), Value::Dictionary(kernel));
    if let Some(args) = boot_args {
        config.insert("BootArgs".into(), Value::String(args.to_owned()));
    }
    anchors::config_bundle(&config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn sample_vm_config() -> Vec<u8> {
        let mut entry = Dictionary::new();
        entry.insert("Identifier".into(), Value::String("com.example.test".into()));
        entry.insert("Find".into(), Value::Data(b"find".to_vec()));
        entry.insert("Replace".into(), Value::Data(b"repl".to_vec()));
        entry.insert("Expect".into(), Value::Integer(1.into()));
        let mut kernel = Dictionary::new();
        kernel.insert("Patch".into(), Value::Array(vec![Value::Dictionary(entry)]));
        let mut cfg = Dictionary::new();
        cfg.insert("Kernel".into(), Value::Dictionary(kernel));
        anchors::config_bundle(&cfg).unwrap()
    }

    #[test]
    fn builds_headless_tcg_kvm_and_firstboot_bundles() {
        let vm = sample_vm_config();
        let gic_find = base64::engine::general_purpose::STANDARD
            .decode("CcCvEgkNCLgJAKFSCYEAuQ==")
            .unwrap();
        let gic_repl = base64::engine::general_purpose::STANDARD
            .decode("CcCvEgmBALkJAKFSCQEBuQ==")
            .unwrap();

        for (kvm, boot_args) in [
            (false, None),
            (true, None),
            (false, Some(FIRST_BOOT_ARGS)),
            (true, Some(FIRST_BOOT_ARGS)),
        ] {
            let bundle = build_headless_bundle(&vm, kvm, boot_args).unwrap();
            let xml = parse_newc_config_plist(&bundle).unwrap();
            let dict = Value::from_reader(Cursor::new(xml))
                .unwrap()
                .into_dictionary()
                .unwrap();

            assert!(!dict.contains_key("Graphics"), "headless must omit Graphics");
            assert_eq!(
                dict.get("BootArgs").and_then(Value::as_string),
                boot_args
            );

            let kernel = dict["Kernel"].as_dictionary().unwrap();
            assert!(!kernel.contains_key("ExportVtableDiscriminators"));
            let patches = kernel["Patch"].as_array().unwrap();
            let expected_len = if kvm { 3 } else { 2 };
            assert_eq!(patches.len(), expected_len);

            // Patch 0: Rosetta refusal.
            assert_eq!(
                patches[0].as_dictionary().unwrap()["Find"].as_data().unwrap(),
                b"/usr/libexec/rosetta/runtime\0"
            );
            // Patch 1: VM anchor/nonce patch.
            assert_eq!(
                patches[1].as_dictionary().unwrap()["Identifier"].as_string(),
                Some("com.example.test")
            );
            if kvm {
                let p = patches[2].as_dictionary().unwrap();
                assert_eq!(p["Find"].as_data().unwrap(), gic_find);
                assert_eq!(p["Replace"].as_data().unwrap(), gic_repl);
                assert_eq!(p["Expect"].as_signed_integer(), Some(1));
            }
        }
    }

    #[test]
    fn agent_launch_daemon_plist_parses_cleanly() {
        let dict = Value::from_reader(Cursor::new(AGENT_LAUNCH_DAEMON_PLIST.as_bytes()))
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(dict["Label"].as_string(), Some("io.oskit.agent"));
        assert_eq!(
            dict["ProgramArguments"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_string)
                .collect::<Vec<_>>(),
            vec!["/usr/local/bin/oskit-agent"]
        );
        assert_eq!(dict["RunAtLoad"].as_boolean(), Some(true));
        assert_eq!(dict["KeepAlive"].as_boolean(), Some(true));
        assert_eq!(
            dict["StandardOutPath"].as_string(),
            Some("/var/log/oskit-agent.log")
        );
        assert_eq!(
            dict["StandardErrorPath"].as_string(),
            Some("/var/log/oskit-agent.log")
        );
    }

    #[test]
    fn rejects_vm_config_with_extra_keys() {
        let mut cfg = Dictionary::new();
        cfg.insert("Kernel".into(), Value::Dictionary(Dictionary::new()));
        cfg.insert("BootArgs".into(), Value::String("bad".into()));
        let bad = anchors::config_bundle(&cfg).unwrap();
        assert!(build_headless_bundle(&bad, false, None).is_err());
    }
}
