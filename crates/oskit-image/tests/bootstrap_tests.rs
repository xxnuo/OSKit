//! Tests for pure-Rust FAT32/GPT-ESP synthesis, Apple recovery/chunklist verification,
//! and Windows / macOS (`amd64` & `arm64`) bootstrap workspace planners.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use oskit_image::{
    CHUNKLIST_FILE_VER_V1, CHUNKLIST_HEADER_SIZE, CHUNKLIST_MAGIC, CHUNKLIST_METHOD_SHA256,
    DEFAULT_MIN_DISK_BYTES, DEFAULT_VIRTIO_WIN_ISO_URL, EFI_SYSTEM_PARTITION_GUID_LE,
    FAT32_MIN_CLUSTERS, FatSeedOptions, GPT_ENTRY_COUNT, GPT_ENTRY_SIZE, GPT_SIGNATURE,
    ImageError, MacRecoveryClient, MacosAmd64BootstrapOpts, MacosArm64BootstrapOpts, OpenCoreOpts,
    PartitionScheme, SECTOR_SIZE, SeedEntry, WindowsBootstrapOpts, build_fat32_seed_image,
    crc32_ieee, extract_and_patch_headless_recovery_dmg, find_recovery_preset,
    generate_macos_agent_launchdaemon_plist, generate_opencore_config_plist, inspect_fat32_bpb,
    list_fat32_dir, prepare_macos_amd64_bootstrap, prepare_macos_arm64_bootstrap,
    prepare_windows_bootstrap, read_fat32_file, read_gpt_header, sparse_allocated_bytes,
    verify_apple_chunklist,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(name: &str) -> Self {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".tmp")
            .join("test-image")
            .join(format!("{name}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&base).expect("create test temp dir under workspace .tmp");
        Self { path: base }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn build_synthetic_chunklist(data: &[u8], chunk_size: usize, sig_bytes: &[u8]) -> Vec<u8> {
    let chunks: Vec<&[u8]> = data.chunks(chunk_size).collect();
    let chunk_count = chunks.len() as u64;
    let chunk_offset = CHUNKLIST_HEADER_SIZE as u64;
    let sig_offset = chunk_offset + chunk_count * 36;

    let mut out = Vec::with_capacity((sig_offset as usize) + sig_bytes.len());
    out.extend_from_slice(&CHUNKLIST_MAGIC.to_le_bytes());
    out.extend_from_slice(&CHUNKLIST_HEADER_SIZE.to_le_bytes());
    out.push(CHUNKLIST_FILE_VER_V1);
    out.push(CHUNKLIST_METHOD_SHA256);
    out.push(1); // RSA-2048 sig method tag
    out.push(0); // reserved
    out.extend_from_slice(&chunk_count.to_le_bytes());
    out.extend_from_slice(&chunk_offset.to_le_bytes());
    out.extend_from_slice(&sig_offset.to_le_bytes());

    for c in chunks {
        out.extend_from_slice(&(c.len() as u32).to_le_bytes());
        out.extend_from_slice(&Sha256::digest(c));
    }
    out.extend_from_slice(sig_bytes);
    out
}

fn assert_well_formed_xml_subset(xml: &str) {
    assert!(xml.starts_with("<?xml version=\"1.0\""), "missing XML declaration");
    let mut stack: Vec<String> = Vec::new();
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let end = xml[i..].find('>').expect("unclosed XML tag") + i;
            let raw = xml[i + 1..end].trim();
            i = end + 1;
            if raw.starts_with('?') || raw.starts_with('!') || raw.ends_with('/') {
                continue;
            }
            if let Some(closing) = raw.strip_prefix('/') {
                let tag = closing.trim();
                let open = stack.pop().expect("unexpected closing tag");
                assert_eq!(open, tag, "mismatched XML tag </{tag}> for <{open}>");
            } else {
                let tag = raw.split_whitespace().next().unwrap_or("");
                assert!(!tag.is_empty(), "empty XML tag");
                stack.push(tag.to_string());
            }
        } else {
            i += 1;
        }
    }
    assert!(stack.is_empty(), "unclosed XML tags: {stack:?}");
}

#[test]
fn fat32_mbr_lfn_nested_roundtrip_and_sparseness() {
    let dir = TestTempDir::new("fat32-mbr");
    let img_path = dir.path().join("seed-mbr.raw");

    let long_payload = (0..12_345usize)
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect::<Vec<_>>();
    let host_bin_path = dir.path().join("host-agent.bin");
    fs::write(&host_bin_path, &long_payload).unwrap();

    // Multiple colliding long filenames sharing an identical 8.3 prefix.
    let entries = vec![
        SeedEntry::bytes("Autounattend.xml", b"<unattend/>".to_vec()),
        SeedEntry::bytes("setup-oskit-agent.ps1", b"Write-Host 'ok'\n".to_vec()),
        SeedEntry::bytes("deep/nested/LongFileName_One_CaseSensitive.txt", b"first".to_vec()),
        SeedEntry::bytes("deep/nested/LongFileName_Two_CaseSensitive.txt", b"second".to_vec()),
        SeedEntry::bytes("deep/nested/LongFileName_Three_CaseSensitive.txt", b"third".to_vec()),
        SeedEntry::bytes("deep/nested/EMPTY.TXT", Vec::new()),
        SeedEntry::file("oskit-agent.exe", &host_bin_path),
    ];

    let report = build_fat32_seed_image(
        &img_path,
        &entries,
        &FatSeedOptions {
            scheme: PartitionScheme::SuperfloppyOrMbr,
            volume_label: "OEMDRV".to_string(),
            min_size_bytes: DEFAULT_MIN_DISK_BYTES,
            ..Default::default()
        },
    )
    .expect("build MBR FAT32 seed image");

    assert_eq!(report.virtual_size, DEFAULT_MIN_DISK_BYTES);
    assert!(report.cluster_count >= FAT32_MIN_CLUSTERS);
    assert_eq!(report.file_count, 7);
    assert_eq!(report.dir_count, 2);

    // Verify MBR type 0x0C and boot signature 0x55AA.
    let mut f = File::open(&img_path).unwrap();
    let mut mbr = [0u8; 512];
    f.read_exact(&mut mbr).unwrap();
    assert_eq!(&mbr[510..512], &[0x55, 0xAA]);
    assert_eq!(mbr[446 + 4], 0x0C);
    let lba_start = u32::from_le_bytes(mbr[446 + 8..446 + 12].try_into().unwrap());
    assert_eq!(lba_start as u64, report.partition_lba_start);

    // Verify FAT32 BPB geometry and backup boot sector.
    let bpb = inspect_fat32_bpb(&img_path).unwrap();
    assert_eq!(bpb.bytes_per_sector, 512);
    assert!(bpb.cluster_count >= FAT32_MIN_CLUSTERS);
    assert_eq!(bpb.volume_label, "OEMDRV");
    assert_eq!(bpb.backup_boot_sector, 6);

    // Verify exact backup boot sector copy.
    let mut boot0 = [0u8; 512];
    let mut boot6 = [0u8; 512];
    f.seek(SeekFrom::Start(report.partition_lba_start * SECTOR_SIZE))
        .unwrap();
    f.read_exact(&mut boot0).unwrap();
    f.seek(SeekFrom::Start((report.partition_lba_start + 6) * SECTOR_SIZE))
        .unwrap();
    f.read_exact(&mut boot6).unwrap();
    assert_eq!(boot0, boot6);

    // Verify directory listing preserves exact LFN casing.
    let root_entries = list_fat32_dir(&img_path, "").unwrap();
    let root_names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
    assert!(root_names.contains(&"Autounattend.xml"));
    assert!(root_names.contains(&"setup-oskit-agent.ps1"));
    assert!(root_names.contains(&"oskit-agent.exe"));
    assert!(root_names.contains(&"deep"));

    let nested = list_fat32_dir(&img_path, "deep/nested").unwrap();
    let nested_names: Vec<&str> = nested.iter().map(|e| e.name.as_str()).collect();
    assert!(nested_names.contains(&"LongFileName_One_CaseSensitive.txt"));
    assert!(nested_names.contains(&"LongFileName_Two_CaseSensitive.txt"));
    assert!(nested_names.contains(&"LongFileName_Three_CaseSensitive.txt"));
    assert!(nested_names.contains(&"EMPTY.TXT"));

    // Verify byte-exact SHA-256 roundtrip including multi-cluster file.
    assert_eq!(
        sha256_hex(&read_fat32_file(&img_path, "oskit-agent.exe").unwrap()),
        sha256_hex(&long_payload)
    );
    assert_eq!(
        read_fat32_file(&img_path, "deep/nested/LongFileName_Two_CaseSensitive.txt").unwrap(),
        b"second"
    );
    assert!(read_fat32_file(&img_path, "deep/nested/EMPTY.TXT").unwrap().is_empty());

    // Sparse footprint must stay far smaller than 64 MiB logical size.
    #[cfg(unix)]
    {
        let alloc = sparse_allocated_bytes(&img_path);
        assert!(
            alloc < 8 * 1024 * 1024,
            "expected sparse physical allocation << 64 MiB, got {alloc} bytes"
        );
    }

    verify_with_host_tools_if_available(&img_path, false, report.partition_lba_start);
}

#[test]
fn fat32_gpt_esp_headers_crc32_and_backup_gpt_valid() {
    let dir = TestTempDir::new("fat32-gpt-esp");
    let img_path = dir.path().join("opencore-esp.raw");

    let boot_efi = vec![0x4Du8, 0x5A, 0x90, 0x00, 0xAA, 0xBB, 0xCC, 0xDD];
    let config_plist = generate_opencore_config_plist(&OpenCoreOpts::default());
    let entries = vec![
        SeedEntry::bytes("EFI/BOOT/BOOTx64.efi", boot_efi.clone()),
        SeedEntry::bytes("EFI/OC/config.plist", config_plist.as_bytes().to_vec()),
        SeedEntry::bytes(
            "EFI/OC/Kexts/VirtualSMC.kext/Contents/Info.plist",
            b"<plist/>".to_vec(),
        ),
    ];

    let report = build_fat32_seed_image(
        &img_path,
        &entries,
        &FatSeedOptions {
            scheme: PartitionScheme::GptEsp,
            volume_label: "EFI".to_string(),
            min_size_bytes: DEFAULT_MIN_DISK_BYTES,
            ..Default::default()
        },
    )
    .expect("build GPT/ESP FAT32 image");

    // Verify Protective MBR (0xEE).
    let mut f = File::open(&img_path).unwrap();
    let mut pmbr = [0u8; 512];
    f.read_exact(&mut pmbr).unwrap();
    assert_eq!(&pmbr[510..512], &[0x55, 0xAA]);
    assert_eq!(pmbr[446 + 4], 0xEE);

    // Verify primary GPT header, CRC32s, and ESP type GUID.
    let gpt = read_gpt_header(&img_path).unwrap();
    assert_eq!(gpt.signature.as_bytes(), GPT_SIGNATURE);
    assert!(gpt.header_crc32_valid, "primary GPT header CRC32 invalid");
    assert!(
        gpt.partition_array_crc32_valid,
        "primary GPT partition array CRC32 invalid"
    );
    assert_eq!(gpt.num_partition_entries, GPT_ENTRY_COUNT);
    assert_eq!(gpt.size_of_partition_entry, GPT_ENTRY_SIZE);
    assert_eq!(gpt.first_partition_type_guid, EFI_SYSTEM_PARTITION_GUID_LE);
    assert_eq!(gpt.first_partition_start_lba, report.partition_lba_start);
    assert_eq!(
        gpt.first_partition_end_lba,
        report.partition_lba_start + report.partition_sectors - 1
    );
    assert_eq!(gpt.first_partition_name, "EFI System Partition");

    // Verify backup GPT header CRC32 matches specification.
    let mut backup_hdr = [0u8; 512];
    f.seek(SeekFrom::Start(gpt.alternate_lba * SECTOR_SIZE))
        .unwrap();
    f.read_exact(&mut backup_hdr).unwrap();
    assert_eq!(&backup_hdr[0..8], GPT_SIGNATURE);
    let stored_backup_crc = u32::from_le_bytes(backup_hdr[16..20].try_into().unwrap());
    let mut backup_for_crc = backup_hdr[..92].to_vec();
    backup_for_crc[16..20].fill(0);
    assert_eq!(stored_backup_crc, crc32_ieee(&backup_for_crc));

    // Roundtrip reads inside nested EFI directories.
    assert_eq!(
        read_fat32_file(&img_path, "EFI/BOOT/BOOTx64.efi").unwrap(),
        boot_efi
    );
    assert_eq!(
        sha256_hex(&read_fat32_file(&img_path, "EFI/OC/config.plist").unwrap()),
        sha256_hex(config_plist.as_bytes())
    );
    assert_eq!(
        read_fat32_file(&img_path, "EFI/OC/Kexts/VirtualSMC.kext/Contents/Info.plist").unwrap(),
        b"<plist/>"
    );

    #[cfg(unix)]
    assert!(sparse_allocated_bytes(&img_path) < 8 * 1024 * 1024);

    verify_with_host_tools_if_available(&img_path, true, report.partition_lba_start);
}

fn verify_with_host_tools_if_available(img_path: &Path, is_gpt: bool, part_lba_start: u64) {
    use std::process::Command;

    if is_gpt
        && let Ok(out) = Command::new("sgdisk").args(["-v", "-p"]).arg(img_path).output()
    {
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "sgdisk failed:\n{text}");
        assert!(
            text.contains("No problems found"),
            "sgdisk reported issues:\n{text}"
        );
    }

    let offset_bytes = part_lba_start * SECTOR_SIZE;
    let spec = format!("{}@@{}", img_path.display(), offset_bytes);
    if let Ok(out) = Command::new("mdir").args(["-i", &spec, "::/"]).output() {
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "mdir failed:\n{text}");
    }

    if let Some(parent) = img_path.parent() {
        let part_slice = parent.join("fat-part-slice.img");
        let mut src = File::open(img_path).unwrap();
        let meta = src.metadata().unwrap();
        let slice_len = if is_gpt {
            meta.len() - offset_bytes - 33 * SECTOR_SIZE
        } else {
            meta.len() - offset_bytes
        };
        let mut dst = File::create(&part_slice).unwrap();
        src.seek(SeekFrom::Start(offset_bytes)).unwrap();
        let mut limited = src.take(slice_len);
        std::io::copy(&mut limited, &mut dst).unwrap();
        drop(dst);

        if let Ok(out) = Command::new("fsck.vfat").args(["-n"]).arg(&part_slice).output() {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success(), "fsck.vfat failed:\n{text}");
        }
        let _ = fs::remove_file(&part_slice);
    }
}

#[test]
fn chunklist_v1_verifies_valid_multichunk_and_rejects_tampering() {
    let dir = TestTempDir::new("chunklist");
    let dmg_path = dir.path().join("BaseSystem.dmg");
    let cl_path = dir.path().join("BaseSystem.chunklist");

    let payload: Vec<u8> = (0..(1024 * 250 + 37))
        .map(|i| ((i * 17 + 5) & 0xFF) as u8)
        .collect();
    fs::write(&dmg_path, &payload).unwrap();

    let sig = [0xABu8; 256];
    let cl_bytes = build_synthetic_chunklist(&payload, 65_536, &sig);
    fs::write(&cl_path, &cl_bytes).unwrap();

    let report = verify_apple_chunklist(&dmg_path, &cl_path).expect("valid chunklist passes");
    assert_eq!(report.magic, CHUNKLIST_MAGIC);
    assert_eq!(report.file_version, CHUNKLIST_FILE_VER_V1);
    assert_eq!(report.chunk_method, CHUNKLIST_METHOD_SHA256);
    assert_eq!(report.chunk_count, 4);
    assert_eq!(report.verified_bytes, payload.len() as u64);
    assert_eq!(report.signature_bytes, sig.len() as u64);

    // Flip a single byte in the middle of chunk 2 and ensure rejection.
    let mut tampered = payload.clone();
    tampered[65_536 * 2 + 123] ^= 0x01;
    fs::write(&dmg_path, &tampered).unwrap();
    let err = verify_apple_chunklist(&dmg_path, &cl_path).expect_err("tampered DMG must fail");
    assert!(
        matches!(err, ImageError::DigestMismatch { .. }),
        "expected DigestMismatch, got {err:?}"
    );
}

#[tokio::test]
async fn macrecovery_client_downloads_and_verifies_via_mock_http() {
    let dir = TestTempDir::new("macrecovery-http");
    let payload: Vec<u8> = (0..150_000usize).map(|i| (i % 251) as u8).collect();
    let cl_bytes = build_synthetic_chunklist(&payload, 65_536, &[0xCDu8; 256]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let base_url_srv = base_url.clone();

    let server = tokio::spawn(async move {
        for _ in 0..4 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut sock).await;
            let first_line = req.lines().next().unwrap_or("");
            let req_lower = req.to_ascii_lowercase();

            if first_line.starts_with("GET /InstallationPayload/OSInstaller ") {
                let resp = "HTTP/1.1 200 OK\r\nSet-Cookie: session=abc123; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                sock.write_all(resp.as_bytes()).await.unwrap();
            } else if first_line.starts_with("POST /InstallationPayload/RecoveryImage ") {
                assert!(req_lower.contains("cookie: session=abc123"));
                assert!(req.contains("bid=Mac-937A206F2EE63C01"));
                let body = format!(
                    "AP: 694-12345\nAU: {base_url_srv}/assets/BaseSystem.dmg\nAT: dmg-tok\nCU: {base_url_srv}/assets/BaseSystem.chunklist\nCT: cl-tok\n"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            } else if first_line.starts_with("GET /assets/BaseSystem.chunklist ") {
                assert!(req_lower.contains("cookie: assettoken=cl-tok"));
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    cl_bytes.len()
                );
                sock.write_all(hdr.as_bytes()).await.unwrap();
                sock.write_all(&cl_bytes).await.unwrap();
            } else if first_line.starts_with("GET /assets/BaseSystem.dmg ") {
                assert!(req_lower.contains("cookie: assettoken=dmg-tok"));
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                sock.write_all(hdr.as_bytes()).await.unwrap();
                sock.write_all(&payload).await.unwrap();
            } else {
                panic!("unexpected mock request: {first_line}");
            }
        }
    });

    assert!(find_recovery_preset("tahoe").is_some());
    assert!(find_recovery_preset("26").is_some());
    assert!(find_recovery_preset("sequoia").is_some());
    assert!(find_recovery_preset("sonoma").is_some());
    assert!(find_recovery_preset("ventura").is_some());

    let client = MacRecoveryClient::with_base_url(&base_url);
    let report = client
        .download_recovery("sequoia", dir.path(), true)
        .await
        .expect("mock recovery download & verify");
    server.await.unwrap();

    assert_eq!(report.preset, "sequoia");
    assert_eq!(report.chunklist_report.unwrap().chunk_count, 3);
    assert!(report.dmg_path.is_file());
    assert!(report.chunklist_path.is_file());
}

async fn read_http_request(sock: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let mut expected_total: Option<usize> = None;
    loop {
        let n = sock.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if expected_total.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let header_end = pos + 4;
            let headers = String::from_utf8_lossy(&buf[..header_end]);
            let content_len = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            expected_total = Some(header_end + content_len);
        }
        if let Some(total) = expected_total
            && buf.len() >= total
        {
            break;
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

#[test]
fn windows_bootstrap_amd64_and_arm64_generate_valid_seed_disks() {
    let dir = TestTempDir::new("win-bootstrap");
    let fake_agent = dir.path().join("oskit-agent-windows-amd64.exe");
    let agent_bytes = b"MZ-FAKE-WINDOWS-AGENT";
    fs::write(&fake_agent, agent_bytes).unwrap();

    for (arch, virtio_arch) in [("amd64", "amd64"), ("arm64", "ARM64")] {
        let work_dir = dir.path().join(arch);
        let mut opts = WindowsBootstrapOpts::new(arch, &work_dir);
        opts.agent_binary = Some(fake_agent.clone());
        opts.disk_size_bytes = 64 * 1024 * 1024 * 1024;
        let ws = prepare_windows_bootstrap(&opts).expect("prepare windows bootstrap");

        assert_eq!(ws.arch, arch);
        assert_eq!(ws.virtio_win_download_url, DEFAULT_VIRTIO_WIN_ISO_URL);
        assert!(ws.agent_binary_included);
        assert_eq!(fs::metadata(&ws.base_raw_path).unwrap().len(), opts.disk_size_bytes);

        #[cfg(unix)]
        assert_eq!(sparse_allocated_bytes(&ws.base_raw_path), 0);

        let xml = String::from_utf8(read_fat32_file(&ws.seed_image_path, "Autounattend.xml").unwrap())
            .unwrap();
        assert_well_formed_xml_subset(&xml);
        assert!(xml.contains(&format!("processorArchitecture=\"{arch}\"")));
        assert!(xml.contains(&format!(r"E:\viostor\w11\{virtio_arch}")));
        assert!(xml.contains(&format!(r"E:\NetKVM\w11\{virtio_arch}")));
        assert!(xml.contains(&format!(r"E:\vioserial\w11\{virtio_arch}")));
        assert!(xml.contains("Oskit@2026!"));
        assert!(xml.contains("-ShutdownWhenDone"));

        let ps1 =
            String::from_utf8(read_fat32_file(&ws.seed_image_path, "setup-oskit-agent.ps1").unwrap())
                .unwrap();
        assert!(ps1.contains("New-Service -Name \"OSKitAgent\""));
        assert!(ps1.contains("shutdown /s /t 5"));

        assert_eq!(
            read_fat32_file(&ws.seed_image_path, "oskit-agent.exe").unwrap(),
            agent_bytes
        );

        // Verify ISO9660 + Joliet Level 3 `autounattend-seed.iso` for driverless WinPE `cdfs.sys`.
        let iso_bytes = fs::read(&ws.seed_iso_path).expect("read autounattend-seed.iso");
        assert_eq!(&iso_bytes[16 * 2048..16 * 2048 + 6], b"\x01CD001");
        assert_eq!(&iso_bytes[17 * 2048..17 * 2048 + 6], b"\x02CD001");
        assert_eq!(&iso_bytes[17 * 2048 + 88..17 * 2048 + 91], b"%/E");
        assert!(
            iso_bytes
                .windows(xml.as_bytes().len())
                .any(|w| w == xml.as_bytes()),
            "Autounattend.xml payload missing inside autounattend-seed.iso"
        );
        assert!(
            iso_bytes
                .windows(agent_bytes.len())
                .any(|w| w == agent_bytes),
            "oskit-agent.exe payload missing inside autounattend-seed.iso"
        );
    }
}

#[test]
fn macos_amd64_and_arm64_bootstrap_generate_opencore_esp_and_agent_seed() {
    let dir = TestTempDir::new("macos-bootstrap");
    let fake_agent = dir.path().join("oskit-agent");
    let agent_bytes = b"\xcf\xfa\xed\xfe-FAKE-MACHO";
    fs::write(&fake_agent, agent_bytes).unwrap();

    // Prepare fake OpenCore overlay tree.
    let overlay = dir.path().join("oc-overlay");
    fs::create_dir_all(overlay.join("EFI/BOOT")).unwrap();
    fs::create_dir_all(overlay.join("EFI/OC/Kexts/Lilu.kext/Contents/MacOS")).unwrap();
    fs::write(overlay.join("EFI/BOOT/BOOTx64.efi"), b"BOOTX64").unwrap();
    fs::write(
        overlay.join("EFI/OC/Kexts/Lilu.kext/Contents/MacOS/Lilu"),
        b"LILU-BIN",
    )
    .unwrap();

    // Prepare synthetic DMG + valid chunklist.
    let dmg_path = dir.path().join("BaseSystem.dmg");
    let cl_path = dir.path().join("BaseSystem.chunklist");
    let dmg_bytes = vec![0x42u8; 100_000];
    fs::write(&dmg_path, &dmg_bytes).unwrap();
    fs::write(&cl_path, build_synthetic_chunklist(&dmg_bytes, 32_768, &[1u8; 64])).unwrap();

    let mut amd64_opts = MacosAmd64BootstrapOpts::new(dir.path().join("amd64"));
    amd64_opts.base_system_dmg = Some(dmg_path);
    amd64_opts.base_system_chunklist = Some(cl_path);
    amd64_opts.opencore_overlay_dir = Some(overlay);
    amd64_opts.agent_binary = Some(fake_agent.clone());

    let amd64_ws = prepare_macos_amd64_bootstrap(&amd64_opts).expect("prepare macos amd64");
    assert!(amd64_ws.agent_binary_included);
    assert_eq!(amd64_ws.chunklist_report.unwrap().chunk_count, 4);

    let esp_gpt = read_gpt_header(&amd64_ws.opencore_esp_path).unwrap();
    assert!(esp_gpt.header_crc32_valid);
    assert!(esp_gpt.partition_array_crc32_valid);
    assert_eq!(esp_gpt.first_partition_type_guid, EFI_SYSTEM_PARTITION_GUID_LE);

    let config_plist = String::from_utf8(
        read_fat32_file(&amd64_ws.opencore_esp_path, "EFI/OC/config.plist").unwrap(),
    )
    .unwrap();
    assert_well_formed_xml_subset(&config_plist);
    assert!(config_plist.contains("Lilu.kext"));
    assert!(config_plist.contains("-lilubetaall"));
    assert!(config_plist.contains("-no_compat_check"));
    assert!(config_plist.contains("MacPro7,1"));
    assert!(config_plist.contains("vmhState=enabled"));
    assert!(!config_plist.contains("npci=0x2000"));
    assert!(config_plist.contains("serial=3"));
    assert_eq!(
        read_fat32_file(&amd64_ws.opencore_esp_path, "EFI/BOOT/BOOTx64.efi").unwrap(),
        b"BOOTX64"
    );
    assert_eq!(
        read_fat32_file(&amd64_ws.opencore_esp_path, "EFI/OSKIT/oskit-agent").unwrap(),
        agent_bytes
    );
    let esp_run_sh = String::from_utf8(
        read_fat32_file(&amd64_ws.opencore_esp_path, "EFI/OSKIT/run.sh").unwrap(),
    )
    .unwrap();
    assert!(esp_run_sh.contains("net.vsock.recvspace=262144"));
    assert!(esp_run_sh.contains("exec /tmp/oskit-agent"));

    let daemon_plist = String::from_utf8(
        read_fat32_file(
            &amd64_ws.agent_seed_path,
            "Library/LaunchDaemons/io.oskit.agent.plist",
        )
        .unwrap(),
    )
    .unwrap();
    assert_well_formed_xml_subset(&daemon_plist);
    assert_eq!(daemon_plist, generate_macos_agent_launchdaemon_plist());
    assert_eq!(
        read_fat32_file(&amd64_ws.agent_seed_path, "oskit-agent").unwrap(),
        agent_bytes
    );

    // ARM64 AppleVzMacDriver workspace.
    let mut arm64_opts = MacosArm64BootstrapOpts::new(dir.path().join("arm64"));
    arm64_opts.agent_binary = Some(fake_agent);
    let arm64_ws = prepare_macos_arm64_bootstrap(&arm64_opts).expect("prepare macos arm64");
    assert!(arm64_ws.agent_binary_included);
    assert!(arm64_ws.auxiliary_img_path.ends_with("auxiliary.img"));
    assert!(arm64_ws.hardware_model_path.ends_with("hardware_model.bin"));
    assert!(arm64_ws.machine_id_path.ends_with("machine_id.bin"));
    assert!(
        read_fat32_file(&arm64_ws.agent_seed_path, "install-oskit-agent.sh")
            .unwrap()
            .starts_with(b"#!/bin/sh")
    );
    assert_eq!(
        read_fat32_file(&arm64_ws.agent_seed_path, "oskit-agent").unwrap(),
        agent_bytes
    );
}

#[test]
fn udif_headless_recovery_dmg_extracts_and_patches_sequoia_without_mutating_dmg() {
    use base64::Engine;
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    let dir = TestTempDir::new("udif-headless");
    let dmg_path = dir.path().join("BaseSystem.dmg");
    let out_raw = dir.path().join("base.raw");

    // Sector 0..4 (2048B) raw run with launchd recoveryosd plist; sector 8..12 (2048B) zlib run with Sequoia rc.cdrom.sh.
    let mut run0 = vec![0u8; 2048];
    let plist_snip = b"<array><string>/usr/libexec/recoveryosd</string></array>";
    run0[64..64 + plist_snip.len()].copy_from_slice(plist_snip);

    let mut run1_plain = vec![0u8; 2048];
    let mut sequoia_rc = Vec::new();
    sequoia_rc.extend_from_slice(b"#!/bin/sh\n# rc.cdrom -- Arguments: boot_mode\n");
    sequoia_rc.resize(476, b'#');
    sequoia_rc.push(b'\n');
    sequoia_rc.extend_from_slice(b"/usr/libexec/bs-early-tasks \"$1\"\n");
    assert_eq!(sequoia_rc.len(), 510);
    run1_plain[128..128 + sequoia_rc.len()].copy_from_slice(&sequoia_rc);

    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(&run1_plain).unwrap();
    let run1_zlib = z.finish().unwrap();

    let mut data_fork = Vec::new();
    data_fork.extend_from_slice(&run0);
    let run1_off = data_fork.len() as u64;
    data_fork.extend_from_slice(&run1_zlib);

    // Build `mish` table (204B header + 3 x 40B runs: UDRW, UDZO, UDIF_LAST).
    let mut mish = vec![0u8; 204 + 3 * 40];
    mish[0..4].copy_from_slice(b"mish");
    mish[4..8].copy_from_slice(&1u32.to_be_bytes());
    mish[16..24].copy_from_slice(&16u64.to_be_bytes()); // sector count
    mish[200..204].copy_from_slice(&3u32.to_be_bytes());

    let put_run = |buf: &mut [u8], idx: usize, rtype: u32, sec: u64, secs: u64, off: u64, len: u64| {
        let e = 204 + idx * 40;
        buf[e..e + 4].copy_from_slice(&rtype.to_be_bytes());
        buf[e + 8..e + 16].copy_from_slice(&sec.to_be_bytes());
        buf[e + 16..e + 24].copy_from_slice(&secs.to_be_bytes());
        buf[e + 24..e + 32].copy_from_slice(&off.to_be_bytes());
        buf[e + 32..e + 40].copy_from_slice(&len.to_be_bytes());
    };
    put_run(&mut mish, 0, 0x0000_0001, 0, 4, 0, run0.len() as u64);
    put_run(&mut mish, 1, 0x8000_0005, 8, 4, run1_off, run1_zlib.len() as u64);
    put_run(&mut mish, 2, 0xFFFF_FFFF, 0, 0, 0, 0);

    let mish_b64 = base64::engine::general_purpose::STANDARD.encode(&mish);
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>resource-fork</key><dict><key>blkx</key><array><dict><key>Data</key><data>{mish_b64}</data></dict></array></dict></dict></plist>"
    );

    let mut dmg_bytes = data_fork;
    let xml_offset = dmg_bytes.len() as u64;
    let xml_len = xml.len() as u64;
    dmg_bytes.extend_from_slice(xml.as_bytes());
    let mut koly = [0u8; 512];
    koly[0..4].copy_from_slice(b"koly");
    koly[4..8].copy_from_slice(&4u32.to_be_bytes());
    koly[8..12].copy_from_slice(&512u32.to_be_bytes());
    koly[216..224].copy_from_slice(&xml_offset.to_be_bytes());
    koly[224..232].copy_from_slice(&xml_len.to_be_bytes());
    koly[492..500].copy_from_slice(&16u64.to_be_bytes());
    dmg_bytes.extend_from_slice(&koly);
    let dmg_sha_before = sha256_hex(&dmg_bytes);
    fs::write(&dmg_path, &dmg_bytes).unwrap();

    let rep = extract_and_patch_headless_recovery_dmg(&dmg_path, &out_raw, None)
        .expect("extract & patch UDIF DMG");
    assert_eq!(rep.runs_extracted, 2);
    assert_eq!(rep.rc_cdrom_patched, 1);
    assert_eq!(rep.recoveryosd_patched, 1);
    assert_eq!(rep.extracted_bytes, 16 * 512);
    assert_eq!(sha256_hex(&fs::read(&dmg_path).unwrap()), dmg_sha_before);

    let raw_bytes = fs::read(&out_raw).unwrap();
    assert_eq!(raw_bytes.len(), 16 * 512);
    assert!(
        raw_bytes
            .windows(b"<string>/private/etc/rc.cdrom.sh</string>".len())
            .any(|w| w == b"<string>/private/etc/rc.cdrom.sh</string>")
    );
    assert!(
        !raw_bytes
            .windows(b"/usr/libexec/recoveryosd".len())
            .any(|w| w == b"/usr/libexec/recoveryosd")
    );
    let patched_rc = &raw_bytes[8 * 512 + 128..8 * 512 + 128 + sequoia_rc.len()];
    assert!(
        patched_rc
            .windows(b"exec /usr/libexec/bs-early-tasks \"$1\"".len())
            .any(|w| w == b"exec /usr/libexec/bs-early-tasks \"$1\"")
    );
    assert!(
        patched_rc
            .windows(b"/tmp/oskit/run.sh".len())
            .any(|w| w == b"/tmp/oskit/run.sh")
    );
}

#[test]
fn linux_cloudimg_and_live_iso_bootstrap_and_iso9660_extractor_work() {
    use oskit_image::{
        LinuxBootstrapMode, LinuxBootstrapOpts, build_iso9660_joliet_seed_image,
        extract_iso9660_file_to_path, prepare_linux_bootstrap,
    };

    let dir = TestTempDir::new("linux-bootstrap");
    let fake_agent = dir.path().join("oskit-agent-linux-amd64");
    fs::write(&fake_agent, b"\x7fELF-FAKE-LINUX-AGENT").unwrap();

    // 1. Cloud-image NoCloud workspace
    let mut cloud_opts = LinuxBootstrapOpts::new("amd64", dir.path().join("cloud"));
    cloud_opts.agent_binary = Some(fake_agent.clone());
    cloud_opts.disk_size_bytes = 8 * 1024 * 1024 * 1024;
    let cloud_ws = prepare_linux_bootstrap(&cloud_opts).expect("prepare linux cloudimg");
    assert_eq!(cloud_ws.mode, LinuxBootstrapMode::CloudImage);
    assert!(cloud_ws.agent_binary_included);
    assert!(cloud_ws.cidata_iso_path.is_file());
    let extracted_ud = dir.path().join("extracted-user-data");
    extract_iso9660_file_to_path(&cloud_ws.cidata_iso_path, "user-data", &extracted_ud)
        .expect("extract user-data from cidata.iso");
    let ud_str = fs::read_to_string(&extracted_ud).unwrap();
    assert!(ud_str.contains("#cloud-config"));
    assert!(ud_str.contains("oskit-agent.service"));
    assert!(ud_str.contains("GRUB_RECORDFAIL_TIMEOUT=0"));
    let extracted_ag = dir.path().join("extracted-agent");
    extract_iso9660_file_to_path(&cloud_ws.cidata_iso_path, "oskit-agent", &extracted_ag)
        .expect("extract oskit-agent from cidata.iso");
    assert_eq!(fs::read(&extracted_ag).unwrap(), b"\x7fELF-FAKE-LINUX-AGENT");

    // 2. Live ISO workspace (synthetic flat ISO check + autoinstall user-data)
    let fake_iso = dir.path().join("ubuntu-live.iso");
    build_iso9660_joliet_seed_image(
        &fake_iso,
        &[SeedEntry::bytes("README.TXT", b"ubuntu-iso".to_vec())],
        "UBUNTU",
    )
    .unwrap();
    let mut iso_opts = LinuxBootstrapOpts::new("arm64", dir.path().join("live-iso"));
    iso_opts.install_iso = Some(fake_iso);
    iso_opts.agent_binary = Some(fake_agent);
    let iso_ws = prepare_linux_bootstrap(&iso_opts).expect("prepare linux live-iso");
    assert_eq!(iso_ws.mode, LinuxBootstrapMode::LiveIso);
    let auto_ud = fs::read_to_string(&iso_ws.user_data_path).unwrap();
    assert!(auto_ud.contains("autoinstall:"));
    assert!(auto_ud.contains("offline-install"));
}
