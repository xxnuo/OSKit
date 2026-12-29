//! Automated CLI tests for `oskit image bootstrap windows|macos --prepare-only`
//! validating generated FAT32 and GPT+ESP seed disks against `.tmp/agents/*`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use oskit_image::{
    EFI_SYSTEM_PARTITION_GUID_LE, GPT_SIGNATURE, MacosAmd64BootstrapWorkspace,
    MacosArm64BootstrapWorkspace, WindowsBootstrapWorkspace, read_fat32_file, read_gpt_header,
};
use sha2::{Digest, Sha256};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve workspace root")
}

fn test_tmp_dir(name: &str) -> PathBuf {
    let dir = workspace_root()
        .join(".tmp/test-oskit/bootstrap-cli")
        .join(name)
        .join(format!("{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create bootstrap test dir");
    dir
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn cli_bootstrap_windows_amd64_and_arm64_prepare_only_seed_disks() {
    let ws_root = workspace_root();
    let oskit_bin = env!("CARGO_BIN_EXE_oskit");

    for arch in ["amd64", "arm64"] {
        let dir = test_tmp_dir(&format!("win-{arch}"));
        let work_dir = dir.join("work");
        let oskit_home = dir.join("home");

        let output = Command::new(oskit_bin)
            .current_dir(&ws_root)
            .args([
                "--home",
                oskit_home.to_str().unwrap(),
                "image",
                "bootstrap",
                "windows",
                "--arch",
                arch,
                "--prepare-only",
                "--work-dir",
                work_dir.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("run oskit image bootstrap windows --prepare-only");
        assert!(
            output.status.success(),
            "windows {arch} bootstrap failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );

        let ws: WindowsBootstrapWorkspace =
            serde_json::from_slice(&output.stdout).expect("parse WindowsBootstrapWorkspace JSON");
        assert_eq!(ws.arch, arch);
        assert!(ws.base_raw_path.is_file());
        assert!(ws.seed_image_path.is_file());
        assert!(ws.agent_binary_included, "expected real oskit-agent-windows-{arch}.exe embedded");

        let xml = String::from_utf8(
            read_fat32_file(&ws.seed_image_path, "Autounattend.xml")
                .expect("read Autounattend.xml from FAT32 seed"),
        )
        .unwrap();
        assert!(xml.contains("unattend"), "Autounattend.xml missing root element");
        let ps1 = String::from_utf8(
            read_fat32_file(&ws.seed_image_path, "setup-oskit-agent.ps1")
                .expect("read setup-oskit-agent.ps1 from FAT32 seed"),
        )
        .unwrap();
        assert!(ps1.contains("oskit-agent.exe"));

        let embedded_agent =
            read_fat32_file(&ws.seed_image_path, "oskit-agent.exe").expect("read embedded agent");
        let agent_name = format!("oskit-agent-windows-{arch}.exe");
        let agent_src = ws_root.join(".tmp/runtime/agents").join(&agent_name);
        let expected_agent = fs::read(if agent_src.is_file() {
            agent_src
        } else {
            ws_root.join(".tmp/agents").join(&agent_name)
        })
        .expect("read source windows agent");
        assert_eq!(embedded_agent.len(), expected_agent.len());
        assert_eq!(sha256_hex(&embedded_agent), sha256_hex(&expected_agent));

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn cli_bootstrap_macos_amd64_and_arm64_prepare_only_seed_disks() {
    let ws_root = workspace_root();
    let oskit_bin = env!("CARGO_BIN_EXE_oskit");

    // macOS amd64 (QEMU q35 + OpenCore GPT+ESP + agent seed)
    {
        let dir = test_tmp_dir("macos-amd64");
        let work_dir = dir.join("work");
        let oskit_home = dir.join("home");

        let output = Command::new(oskit_bin)
            .current_dir(&ws_root)
            .args([
                "--home",
                oskit_home.to_str().unwrap(),
                "image",
                "bootstrap",
                "macos",
                "--arch",
                "amd64",
                "--prepare-only",
                "--macos-version",
                "sequoia",
                "--work-dir",
                work_dir.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("run oskit image bootstrap macos amd64 --prepare-only");
        assert!(
            output.status.success(),
            "macos amd64 bootstrap failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );

        let ws: MacosAmd64BootstrapWorkspace = serde_json::from_slice(&output.stdout)
            .expect("parse MacosAmd64BootstrapWorkspace JSON");
        assert_eq!(ws.recovery_preset, "sequoia");
        assert!(ws.base_raw_path.is_file());
        assert!(ws.opencore_esp_path.is_file());
        assert!(ws.agent_seed_path.is_file());
        assert!(ws.agent_binary_included);

        let gpt = read_gpt_header(&ws.opencore_esp_path).expect("read GPT header from opencore-esp.raw");
        assert_eq!(gpt.signature.as_bytes(), GPT_SIGNATURE);
        assert!(gpt.header_crc32_valid);
        assert!(gpt.partition_array_crc32_valid);
        assert_eq!(gpt.first_partition_type_guid, EFI_SYSTEM_PARTITION_GUID_LE);

        let oc_plist = String::from_utf8(
            read_fat32_file(&ws.opencore_esp_path, "EFI/OC/config.plist")
                .expect("read EFI/OC/config.plist"),
        )
        .unwrap();
        assert!(oc_plist.contains("<plist version=\"1.0\">"));

        let launchd_plist = String::from_utf8(
            read_fat32_file(
                &ws.agent_seed_path,
                "Library/LaunchDaemons/io.oskit.agent.plist",
            )
            .expect("read launchd plist"),
        )
        .unwrap();
        assert!(launchd_plist.contains("io.oskit.agent"));

        let embedded_agent =
            read_fat32_file(&ws.agent_seed_path, "oskit-agent").expect("read darwin-amd64 agent");
        let darwin_amd64_src = ws_root.join(".tmp/runtime/agents/oskit-agent-darwin-amd64");
        let expected_agent = fs::read(if darwin_amd64_src.is_file() {
            darwin_amd64_src
        } else {
            ws_root.join(".tmp/agents/oskit-agent-darwin-amd64")
        })
        .unwrap();
        assert_eq!(embedded_agent.len(), expected_agent.len());
        assert_eq!(sha256_hex(&embedded_agent), sha256_hex(&expected_agent));

        let _ = fs::remove_dir_all(&dir);
    }

    // macOS arm64 (AppleVz workspace + agent seed)
    {
        let dir = test_tmp_dir("macos-arm64");
        let work_dir = dir.join("work");
        let oskit_home = dir.join("home");

        let output = Command::new(oskit_bin)
            .current_dir(&ws_root)
            .args([
                "--home",
                oskit_home.to_str().unwrap(),
                "image",
                "bootstrap",
                "macos",
                "--arch",
                "arm64",
                "--prepare-only",
                "--work-dir",
                work_dir.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("run oskit image bootstrap macos arm64 --prepare-only");
        assert!(
            output.status.success(),
            "macos arm64 bootstrap failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );

        let ws: MacosArm64BootstrapWorkspace = serde_json::from_slice(&output.stdout)
            .expect("parse MacosArm64BootstrapWorkspace JSON");
        assert!(ws.base_raw_path.is_file());
        assert!(ws.agent_seed_path.is_file());
        assert!(ws.agent_binary_included);

        let install_sh = String::from_utf8(
            read_fat32_file(&ws.agent_seed_path, "install-oskit-agent.sh")
                .expect("read install-oskit-agent.sh"),
        )
        .unwrap();
        assert!(install_sh.contains("io.oskit.agent.plist"));

        let embedded_agent =
            read_fat32_file(&ws.agent_seed_path, "oskit-agent").expect("read darwin-arm64 agent");
        let darwin_arm64_src = ws_root.join(".tmp/runtime/agents/oskit-agent-darwin-arm64");
        let expected_agent = fs::read(if darwin_arm64_src.is_file() {
            darwin_arm64_src
        } else {
            ws_root.join(".tmp/agents/oskit-agent-darwin-arm64")
        })
        .unwrap();
        assert_eq!(embedded_agent.len(), expected_agent.len());
        assert_eq!(sha256_hex(&embedded_agent), sha256_hex(&expected_agent));

        let _ = fs::remove_dir_all(&dir);
    }
}
