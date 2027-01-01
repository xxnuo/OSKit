use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::Command;

use oskit_store::*;
use uuid::Uuid;

fn test_root(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../.tmp/test-store")
        .join(format!("{name}-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&dir).expect("create test root under .tmp/test-store");
    dir
}

struct CleanupDir(PathBuf);

impl Drop for CleanupDir {
    fn drop(&mut self) {
        if let Ok(rd) = fs::read_dir(&self.0) {
            for entry in rd.flatten() {
                let path = entry.path();
                if path.is_file() {
                    let _ = unseal_writable(&path);
                }
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn btrfs_reflink_1gib_clone_and_isolation() {
    let dir = test_root("btrfs-reflink-1g");
    let _guard = CleanupDir(dir.clone());

    let cap = probe_reflink_capability(&dir).expect("probe reflink capability");
    println!("reflink capability: {cap:?}");
    #[cfg(target_os = "linux")]
    if matches!(cap.filesystem, FilesystemKind::Btrfs) {
        assert!(cap.supported, "btrfs should support FICLONE");
        assert_eq!(cap.mechanism, ReflinkMechanism::LinuxFiclone);
    }

    let base = dir.join("base.raw");
    let one_gib = 1024u64 * 1024 * 1024;
    create_sparse_raw(&base, one_gib).expect("create 1 GiB sparse raw");

    // Write marker blocks at offset 0 and offset 512 MiB, then seal as 0444.
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&base).unwrap();
        f.write_all(&[0x11u8; 4096]).unwrap();
        f.seek(SeekFrom::Start(512 * 1024 * 1024)).unwrap();
        f.write_all(&[0x22u8; 4096]).unwrap();
        f.sync_all().unwrap();
    }
    seal_readonly_base(&base).expect("seal readonly base");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&base).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o444);
    }

    let dst = dir.join("instance.raw");
    let outcome = clone_or_fallback(&base, &dst).expect("clone 1 GiB base.raw");
    println!(
        "1 GiB clone outcome: reflink_used={}, mechanism={:?}, elapsed={:?} ({:.3} ms)",
        outcome.reflink_used,
        outcome.mechanism,
        outcome.elapsed,
        outcome.elapsed.as_secs_f64() * 1000.0
    );
    assert_eq!(outcome.logical_bytes, one_gib);
    if cap.supported {
        assert!(outcome.reflink_used);
        assert!(
            outcome.elapsed.as_millis() < 200,
            "reflink clone should be near-instant, got {:?}",
            outcome.elapsed
        );
    }

    // Mutate cloned image and verify base.raw remains untouched.
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&dst).unwrap();
        f.write_all(&[0x99u8; 4096]).unwrap();
        f.sync_all().unwrap();
    }

    let mut base_head = [0u8; 4096];
    let mut dst_head = [0u8; 4096];
    fs::File::open(&base).unwrap().read_exact(&mut base_head).unwrap();
    fs::File::open(&dst).unwrap().read_exact(&mut dst_head).unwrap();
    assert_eq!(base_head, [0x11u8; 4096]);
    assert_eq!(dst_head, [0x99u8; 4096]);

    // Verify sparse tail block at 512 MiB was faithfully shared/cloned.
    let mut dst_mid = [0u8; 4096];
    let mut f = fs::File::open(&dst).unwrap();
    f.seek(SeekFrom::Start(512 * 1024 * 1024)).unwrap();
    f.read_exact(&mut dst_mid).unwrap();
    assert_eq!(dst_mid, [0x22u8; 4096]);

    // Verify L1 RootDiskManager Path A + sparse expansion.
    let mgr = RootDiskManager::new();
    let inst_dir = dir.join("inst-a");
    let att = mgr
        .prepare_root_disk(&RootDiskPrepareOpts {
            base_raw: base.clone(),
            instance_dir: inst_dir,
            target_size_bytes: Some(2 * one_gib),
            vcpus: 12,
            ephemeral: true,
            strategy: OverlayStrategy::Auto,
        })
        .expect("prepare root disk");
    assert_eq!(att.format, if cap.supported { DiskFormat::Raw } else { DiskFormat::Qcow2 });
    assert_eq!(att.virtual_size_bytes, 2 * one_gib);
    assert_eq!(att.num_queues, 8);
    assert_eq!(att.queue_size, 256);
    assert_eq!(att.iothread_id, "io0");
    assert_eq!(att.serial, "oskit-root");
    assert!(!att.cache_config.direct);
    assert!(att.cache_config.no_flush);
    let bdev = att.qemu_blockdev_json("root0");
    assert_eq!(bdev["detect-zeroes"], "off");
    assert_eq!(bdev["discard"], "ignore");
    assert_eq!(bdev["cache"]["direct"], false);
    assert_eq!(bdev["cache"]["no-flush"], true);
    RootDiskManager::cleanup_instance_disk(&att).expect("cleanup instance disk");
}

#[test]
fn qcow2_256k_fallback_and_native_header_validation() {
    let dir = test_root("qcow2-256k");
    let _guard = CleanupDir(dir.clone());

    let base = dir.join("base.raw");
    let base_size = 64u64 * 1024 * 1024;
    create_sparse_raw(&base, base_size).unwrap();
    {
        let mut f = OpenOptions::new().write(true).open(&base).unwrap();
        f.write_all(&[0x5Au8; 4096]).unwrap();
    }
    seal_readonly_base(&base).unwrap();

    // Path B via RootDiskManager (prefers qemu-img with 256k/lazy_refcounts/extended_l2).
    let mgr = RootDiskManager::new();
    let att = mgr
        .prepare_root_disk(&RootDiskPrepareOpts {
            base_raw: base.clone(),
            instance_dir: dir.join("inst-qcow2"),
            target_size_bytes: Some(128 * 1024 * 1024),
            vcpus: 4,
            ephemeral: false,
            strategy: OverlayStrategy::Qcow2,
        })
        .expect("prepare qcow2 overlay");
    assert_eq!(att.format, DiskFormat::Qcow2);
    assert!(!att.reflink_used);
    assert_eq!(att.backing_path.as_deref(), Some(base.as_path()));
    assert!(!att.cache_config.direct);
    assert!(!att.cache_config.no_flush);

    // Pure-Rust minimal valid qcow2 v3 header generator.
    let native_overlay = dir.join("native.qcow2");
    create_qcow2_overlay_native(&base, &native_overlay, 128 * 1024 * 1024)
        .expect("create native qcow2 v3 header");

    if let Some(qemu_img) = find_qemu_img() {
        for qpath in [&att.path, &native_overlay] {
            let info_out = Command::new(&qemu_img)
                .args(["info", "--output=json"])
                .arg(qpath)
                .output()
                .expect("run qemu-img info");
            assert!(
                info_out.status.success(),
                "qemu-img info failed for {qpath:?}: {}",
                String::from_utf8_lossy(&info_out.stderr)
            );
            let info: serde_json::Value = serde_json::from_slice(&info_out.stdout).unwrap();
            assert_eq!(info["format"], "qcow2");
            assert_eq!(info["cluster-size"], QCOW2_CLUSTER_SIZE);
            assert_eq!(info["virtual-size"], 128 * 1024 * 1024);
            assert_eq!(info["format-specific"]["data"]["extended-l2"], true);
            assert_eq!(info["format-specific"]["data"]["lazy-refcounts"], true);

            let check_out = Command::new(&qemu_img)
                .args(["check"])
                .arg(qpath)
                .output()
                .expect("run qemu-img check");
            assert!(
                check_out.status.success(),
                "qemu-img check failed for {qpath:?}: {}{}",
                String::from_utf8_lossy(&check_out.stdout),
                String::from_utf8_lossy(&check_out.stderr)
            );
        }
    }
}

#[test]
fn io_uring_1sqe_probe_and_cache_policy_redlines() {
    let probe = probe_io_uring_1sqe();
    println!("io_uring 1-SQE probe: {probe:?}");
    #[cfg(target_os = "linux")]
    if probe.available {
        assert_eq!(probe.backend, AioBackend::IoUring);
    } else {
        assert_eq!(probe.backend, AioBackend::Threads);
    }

    const {
        assert!(!FUSE_OVER_IO_URING_ALLOWED);
    }

    let persistent = DiskCacheConfig::for_target(false, DiskCachePolicy::Persistent);
    assert!(!persistent.direct);
    assert!(!persistent.no_flush);
    assert_eq!(persistent.qemu_cache_opts(), "cache.direct=off,cache.no-flush=off");

    let ephemeral = DiskCacheConfig::for_target(false, DiskCachePolicy::EphemeralUnsafe);
    assert!(!ephemeral.direct);
    assert!(ephemeral.no_flush);
    assert_eq!(ephemeral.qemu_cache_opts(), "cache.direct=off,cache.no-flush=on");

    #[cfg(target_os = "linux")]
    {
        let blk = DiskCacheConfig::for_target(true, DiskCachePolicy::Persistent);
        assert!(blk.direct);
        assert_eq!(blk.aio, AioBackend::Native);
    }

    assert_eq!(resolve_num_queues(0), 1);
    assert_eq!(resolve_num_queues(4), 4);
    assert_eq!(resolve_num_queues(32), 8);
}

#[test]
fn volume_fastcache_cow_four_way_commit_and_reclaim() {
    let dir = test_root("l2-volume");
    let _guard = CleanupDir(dir.clone());
    let vols = VolumeManager::new(dir.join("volumes")).expect("create VolumeManager");

    let mut labels = BTreeMap::new();
    labels.insert("role".to_string(), "cargo-cache".to_string());
    let info = vols
        .create_volume(
            "cargo-cache",
            VolumeCreateOpts {
                size_bytes: Some(32 * 1024 * 1024),
                fs_type: VolumeFsType::Ext4FastCache,
                driver_opts: BTreeMap::new(),
                labels,
            },
        )
        .expect("create Ext4FastCache volume");
    assert_eq!(info.metadata.size_bytes, 32 * 1024 * 1024);
    assert_eq!(info.metadata.generation, 0);
    #[cfg(target_os = "linux")]
    assert!(info.metadata.formatted, "expected host mkfs.ext4 formatting");

    // Verify ExclusiveRw prevents a second ExclusiveRw or ReadOnly mount.
    {
        let ex1 = vols
            .acquire_mount("cargo-cache", "vm-ex1", VolumeMountMode::ExclusiveRw)
            .expect("exclusive mount 1");
        assert!(matches!(
            vols.acquire_mount("cargo-cache", "vm-ex2", VolumeMountMode::ExclusiveRw),
            Err(StoreError::VolumeConflict { .. })
        ));
        assert!(matches!(
            vols.acquire_mount("cargo-cache", "vm-ro", VolumeMountMode::ReadOnly),
            Err(StoreError::VolumeConflict { .. })
        ));
        // Second VolumeManager instance must also be blocked by OS file lock.
        let vols2 = VolumeManager::new(dir.join("volumes")).unwrap();
        assert!(matches!(
            vols2.acquire_mount("cargo-cache", "vm-ex3", VolumeMountMode::ExclusiveRw),
            Err(StoreError::VolumeConflict { .. })
        ));

        // Write a marker block in exclusive mode at 16 MiB.
        let mut f = OpenOptions::new().write(true).open(&ex1.attachment.path).unwrap();
        f.seek(SeekFrom::Start(16 * 1024 * 1024)).unwrap();
        f.write_all(&[0x33u8; 4096]).unwrap();
        f.sync_all().unwrap();
        ex1.release();
    }

    // 4 concurrent SharedCow overlays must be completely isolated from each other.
    let mut leases = Vec::new();
    for i in 0..4 {
        let lease = vols
            .acquire_mount("cargo-cache", &format!("vm-cow-{i}"), VolumeMountMode::SharedCow)
            .expect("acquire SharedCow lease");
        assert_eq!(lease.attachment.iothread_id, "io1");
        assert_eq!(lease.attachment.queue_size, 256);

        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lease.attachment.path)
            .unwrap();
        let mut marker = [0u8; 4096];
        f.seek(SeekFrom::Start(16 * 1024 * 1024)).unwrap();
        f.read_exact(&mut marker).unwrap();
        assert_eq!(marker, [0x33u8; 4096], "vm-cow-{i} should see warm baseline");

        // Each VM writes a distinct byte at offset 17 MiB.
        f.seek(SeekFrom::Start(17 * 1024 * 1024)).unwrap();
        f.write_all(&[0xA0 + i as u8; 4096]).unwrap();
        f.sync_all().unwrap();
        leases.push(lease);
    }

    let mid_info = vols.inspect_volume("cargo-cache").unwrap();
    assert_eq!(mid_info.active_cow_sessions, 4);

    // Promote vm-cow-0 to generation 1.
    let mut iter = leases.into_iter();
    let s0 = iter.next().unwrap().into_cow_session().unwrap();
    let s1 = iter.next().unwrap().into_cow_session().unwrap();
    let s2 = iter.next().unwrap();
    let s3 = iter.next().unwrap();

    // Cross-check isolation before commit.
    let mut b2 = [0u8; 4096];
    let mut f2 = fs::File::open(&s2.attachment.path).unwrap();
    f2.seek(SeekFrom::Start(17 * 1024 * 1024)).unwrap();
    f2.read_exact(&mut b2).unwrap();
    assert_eq!(b2, [0xA2u8; 4096]);

    let promoted = vols
        .commit_cow_session(s0)
        .expect("commit vm-cow-0 to gen 1");
    assert_eq!(promoted.generation, 1);

    // Stale commit from vm-cow-1 (still based on gen 0) must be rejected.
    assert!(matches!(
        vols.commit_cow_session(s1),
        Err(StoreError::VolumeConflict { .. })
    ));

    // Drop remaining leases cleanly.
    drop(s2);
    drop(s3);

    // A new SharedCow session mounted after commit must see vm-cow-0's write (0xA0).
    let fresh = vols
        .acquire_mount("cargo-cache", "vm-fresh", VolumeMountMode::SharedCow)
        .expect("fresh cow lease after commit");
    let mut seen = [0u8; 4096];
    let mut ff = fs::File::open(&fresh.attachment.path).unwrap();
    ff.seek(SeekFrom::Start(17 * 1024 * 1024)).unwrap();
    ff.read_exact(&mut seen).unwrap();
    assert_eq!(seen, [0xA0u8; 4096]);
    fresh.release();

    // Reclaim zero holes test on a dedicated raw volume.
    vols.create_volume(
        "zero-reclaim",
        VolumeCreateOpts {
            size_bytes: Some(16 * 1024 * 1024),
            fs_type: VolumeFsType::Raw,
            driver_opts: BTreeMap::new(),
            labels: BTreeMap::new(),
        },
    )
    .unwrap();
    {
        let ex = vols
            .acquire_mount("zero-reclaim", "vm-zero", VolumeMountMode::ExclusiveRw)
            .unwrap();
        let mut f = OpenOptions::new().write(true).open(&ex.attachment.path).unwrap();
        // Materialize 8 MiB of zeros and 1 non-zero marker block.
        f.write_all(&vec![0u8; 8 * 1024 * 1024]).unwrap();
        f.write_all(&[0x77u8; 4096]).unwrap();
        f.sync_all().unwrap();
        ex.release();
    }
    let before = allocated_bytes(&vols.inspect_volume("zero-reclaim").unwrap().path).unwrap();
    let stats = vols.reclaim_volume("zero-reclaim").expect("reclaim zero holes");
    let after = allocated_bytes(&vols.inspect_volume("zero-reclaim").unwrap().path).unwrap();
    println!("punch_zero_holes stats: before={before}, after={after}, stats={stats:?}");
    assert!(stats.punched_bytes >= 8 * 1024 * 1024);
    assert!(after < before, "physical allocated bytes should shrink after hole punch");

    // Non-zero marker at 8 MiB must be intact.
    let mut marker = [0u8; 4096];
    let mut f = fs::File::open(vols.inspect_volume("zero-reclaim").unwrap().path).unwrap();
    f.seek(SeekFrom::Start(8 * 1024 * 1024)).unwrap();
    f.read_exact(&mut marker).unwrap();
    assert_eq!(marker, [0x77u8; 4096]);

    // Prune removes unused volumes.
    let pruned = vols.prune_volumes().expect("prune volumes");
    assert_eq!(pruned.len(), 2);
    assert!(vols.list_volumes().unwrap().is_empty());
}

#[test]
fn host_fs_sandbox_escape_and_microbatch_roundtrip() {
    let dir = test_root("l3-hostfs");
    let _guard = CleanupDir(dir.clone());
    let root = dir.join("shared");
    let outside = dir.join("outside.txt");
    fs::create_dir_all(&root).unwrap();
    fs::write(&outside, b"TOP_SECRET").unwrap();

    let server = HostFsServer::new(&root, false).expect("start HostFsServer");

    // Path traversal rejections.
    assert!(matches!(
        server.lookup("../outside.txt"),
        Err(StoreError::PathEscape { .. })
    ));
    assert!(matches!(
        server.lookup("sub/../../outside.txt"),
        Err(StoreError::PathEscape { .. })
    ));
    assert!(matches!(
        server.lookup("/etc/passwd"),
        Err(StoreError::PathEscape { .. })
    ));
    assert!(matches!(
        server.open("bad\0name", OpenFlags::default()),
        Err(StoreError::PathEscape { .. })
    ));

    // Symlink escape rejections (absolute and relative).
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, root.join("abs_escape")).unwrap();
        std::os::unix::fs::symlink("../outside.txt", root.join("rel_escape")).unwrap();
        server.mkdir("nested", 0o755).unwrap();
        std::os::unix::fs::symlink("../../outside.txt", root.join("nested/deep_escape")).unwrap();

        // getattr uses lstat semantics and does not follow escaping symlinks.
        assert_eq!(server.getattr("abs_escape").unwrap().kind, FileKind::Symlink);
        assert_eq!(server.readlink("rel_escape").unwrap(), "../outside.txt");

        // Opening/following any escaping symlink must fail with PathEscape.
        for bad in ["abs_escape", "rel_escape", "nested/deep_escape"] {
            assert!(
                matches!(
                    server.open(bad, OpenFlags::default()),
                    Err(StoreError::PathEscape { .. })
                ),
                "expected PathEscape when opening {bad}"
            );
        }

        // Valid internal relative symlink must succeed.
        server
            .batch_create_write_close(vec![BatchCreateWriteItem {
                path: "nested/hello.txt".to_string(),
                mode: 0o644,
                data: b"inside-ok".to_vec(),
            }])
            .unwrap();
        server.symlink("link_ok", "nested/hello.txt").unwrap();
        let (fh, _) = server.open("link_ok", OpenFlags::default()).unwrap();
        assert_eq!(server.pread(fh, 0, 64).unwrap(), b"inside-ok");
        server.release(fh).unwrap();
    }

    // Batch limit enforcement (> 64).
    let too_many: Vec<BatchCreateWriteItem> = (0..65)
        .map(|i| BatchCreateWriteItem {
            path: format!("overflow-{i}"),
            mode: 0o644,
            data: Vec::new(),
        })
        .collect();
    assert!(matches!(
        server.batch_create_write_close(too_many),
        Err(StoreError::BatchTooLarge { count: 65, max: 64 })
    ));

    // Micro-batch create/write/close of 64 small files.
    server.mkdir("batch", 0o755).unwrap();
    let items: Vec<BatchCreateWriteItem> = (0..64)
        .map(|i| BatchCreateWriteItem {
            path: format!("batch/file-{i:02}.txt"),
            mode: 0o644,
            data: format!("payload-{i:02}").into_bytes(),
        })
        .collect();
    let created = server
        .batch_create_write_close(items)
        .expect("batch create 64 files");
    assert_eq!(created.results.len(), 64);
    assert!(created.results.iter().all(|r| r.ok));

    // opendir_plus 256 KiB piggyback check.
    let dir_resp = server.opendir_plus("batch").expect("opendir_plus");
    assert!(dir_resp.eof);
    assert_eq!(dir_resp.entries.len(), 64);
    assert!(dir_resp.piggyback_bytes <= OPENDIR_PLUS_MAX_BYTES);
    server.release(dir_resp.fh).unwrap();

    // Open 64 files, batch_write_close with updated contents.
    let mut write_items = Vec::new();
    for i in 0..64 {
        let (fh, _) = server
            .open(
                &format!("batch/file-{i:02}.txt"),
                OpenFlags {
                    read: true,
                    write: true,
                    ..Default::default()
                },
            )
            .unwrap();
        write_items.push(BatchWriteItem {
            fh,
            offset: 0,
            data: format!("updated-{i:02}").into_bytes(),
            fsync: false,
        });
    }
    let wres = server
        .batch_write_close(write_items)
        .expect("batch write close 64 handles");
    assert!(wres.results.iter().all(|r| r.ok));
    assert_eq!(server.active_handle_count(), 0);

    // Read back all 64 files and batch_release.
    let mut read_fhs = Vec::new();
    for i in 0..64 {
        let (fh, _) = server
            .open(&format!("batch/file-{i:02}.txt"), OpenFlags::default())
            .unwrap();
        let data = server.pread(fh, 0, 64).unwrap();
        assert_eq!(data, format!("updated-{i:02}").as_bytes());
        read_fhs.push(fh);
    }
    assert_eq!(server.active_handle_count(), 64);
    assert_eq!(server.batch_release(&read_fhs).unwrap().released, 64);
    assert_eq!(server.active_handle_count(), 0);

    // Micro-batch unlink all 64 files.
    let unlink_paths: Vec<String> = (0..64).map(|i| format!("batch/file-{i:02}.txt")).collect();
    let ures = server.batch_unlink(unlink_paths).expect("batch unlink 64");
    assert!(ures.results.iter().all(|r| r.ok));

    let dir_after = server.opendir_plus("batch").unwrap();
    assert!(dir_after.entries.is_empty());
    server.release(dir_after.fh).unwrap();

    // Readonly enforcement check.
    let ro = HostFsServer::new(&root, true).unwrap();
    assert!(matches!(ro.mkdir("nope", 0o755), Err(StoreError::ReadOnly)));
    assert!(ro.statfs().unwrap().bsize > 0);
}

#[test]
fn volume_cow_take_session_conflict_discard_transient_and_orphan_cleanup() {
    let dir = test_root("l2-cow-lifecycle");
    let _guard = CleanupDir(dir.clone());
    let volumes_root = dir.join("volumes");
    let vols = VolumeManager::new(&volumes_root).expect("create VolumeManager");

    vols.create_volume(
        "rk-toolchain",
        VolumeCreateOpts {
            size_bytes: Some(8 * 1024 * 1024),
            fs_type: VolumeFsType::Raw,
            driver_opts: BTreeMap::new(),
            labels: BTreeMap::new(),
        },
    )
    .expect("create rk-toolchain volume");

    let cow_dir = volumes_root.join("rk-toolchain/cow");

    // 1. Concurrent SharedCow promotion + VolumeConflict + discard_cow_session zero residue.
    let mut lease_a = vols
        .acquire_mount("rk-toolchain", "job-a", VolumeMountMode::SharedCow)
        .unwrap();
    let mut lease_b = vols
        .acquire_mount("rk-toolchain", "job-b", VolumeMountMode::SharedCow)
        .unwrap();
    let mut lease_c = vols
        .acquire_mount("rk-toolchain", "job-c", VolumeMountMode::SharedCow)
        .unwrap();

    // Write distinct markers into each session overlay.
    for (path, byte) in [
        (&lease_a.attachment.path, 0xA1u8),
        (&lease_b.attachment.path, 0xB2u8),
        (&lease_c.attachment.path, 0xC3u8),
    ] {
        let mut f = OpenOptions::new().read(true).write(true).open(path).unwrap();
        f.seek(SeekFrom::Start(4096)).unwrap();
        f.write_all(&[byte; 4096]).unwrap();
        f.sync_all().unwrap();
    }

    let (mode_a, sess_a) = lease_a.take_cow_session().expect("take session a");
    assert_eq!(mode_a, VolumeMountMode::SharedCow);
    assert!(mode_a.is_cow() && mode_a.allows_promotion());
    assert!(lease_a.take_cow_session().is_none(), "second take must be None");
    // Overlay stays alive on disk after `take_cow_session` even if `lease_a` is dropped.
    let overlay_a = sess_a.overlay_path.clone();
    drop(lease_a);
    assert!(overlay_a.exists(), "overlay_a must survive lease drop");

    let (mode_b, sess_b) = lease_b.take_cow_session().expect("take session b");
    assert_eq!(mode_b, VolumeMountMode::SharedCow);
    let overlay_b = sess_b.overlay_path.clone();
    drop(lease_b);

    let (_, sess_c) = lease_c.take_cow_session().expect("take session c");
    let overlay_c = sess_c.overlay_path.clone();
    drop(lease_c);

    // Promote session A -> generation 1.
    let meta1 = vols.commit_cow_session(sess_a).expect("promote session a");
    assert_eq!(meta1.generation, 1);
    assert!(!overlay_a.exists(), "promoted overlay_a moved out of cow/");

    // Session B fails via try_commit_cow_session with VolumeConflict -> explicit discard_cow_session leaves 0 residue.
    let (conflict_err, sess_b_back) = vols
        .try_commit_cow_session(sess_b)
        .expect_err("stale session b must fail with VolumeConflict");
    assert!(matches!(conflict_err, StoreError::VolumeConflict { .. }));
    vols.discard_cow_session(sess_b_back)
        .expect("discard stale session b");
    assert!(!overlay_b.exists(), "discarded overlay_b must be deleted");

    // Session C fails via commit_cow_session with VolumeConflict -> auto-discarded with 0 residue.
    assert!(matches!(
        vols.commit_cow_session(sess_c),
        Err(StoreError::VolumeConflict { .. })
    ));
    assert!(!overlay_c.exists(), "auto-discarded overlay_c must be deleted");
    assert_eq!(
        fs::read_dir(&cow_dir).unwrap().count(),
        0,
        "cow/ directory must have zero residual files after conflict handling"
    );
    assert_eq!(vols.inspect_volume("rk-toolchain").unwrap().active_cow_sessions, 0);

    // 2. SharedCowTransient (:cow-ro): writable at runtime, always discarded on exit, baseline untouched.
    let mut lease_ro_cow = vols
        .acquire_mount("rk-toolchain", "job-transient", VolumeMountMode::SharedCowTransient)
        .unwrap();
    assert!(!lease_ro_cow.attachment.readonly, ":cow-ro overlay must be writable at runtime");
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lease_ro_cow.attachment.path)
            .unwrap();
        let mut inherited = [0u8; 4096];
        f.seek(SeekFrom::Start(4096)).unwrap();
        f.read_exact(&mut inherited).unwrap();
        assert_eq!(inherited, [0xA1u8; 4096], "transient CoW sees promoted gen 1");
        f.seek(SeekFrom::Start(4096)).unwrap();
        f.write_all(&[0xEEu8; 4096]).unwrap();
        f.sync_all().unwrap();
    }
    let (t_mode, t_sess) = lease_ro_cow.take_cow_session().unwrap();
    assert_eq!(t_mode, VolumeMountMode::SharedCowTransient);
    assert!(t_mode.is_cow() && !t_mode.allows_promotion());
    let t_overlay = t_sess.overlay_path.clone();
    // Even if accidentally passed to commit_cow_session, SharedCowTransient is rejected and cleaned up!
    assert!(matches!(
        vols.commit_cow_session(t_sess),
        Err(StoreError::VolumeConflict { .. })
    ));
    assert!(!t_overlay.exists());
    assert_eq!(vols.inspect_volume("rk-toolchain").unwrap().metadata.generation, 1);

    // Verify baseline still holds 0xA1, not 0xEE.
    let verify_ro = vols
        .acquire_mount("rk-toolchain", "verify-ro", VolumeMountMode::ReadOnly)
        .unwrap();
    let mut check_buf = [0u8; 4096];
    let mut vf = fs::File::open(&verify_ro.attachment.path).unwrap();
    vf.seek(SeekFrom::Start(4096)).unwrap();
    vf.read_exact(&mut check_buf).unwrap();
    assert_eq!(check_buf, [0xA1u8; 4096]);
    verify_ro.release();

    // 3. Crash orphan cleanup in VolumeManager::new:
    // Simulate a crashed daemon that left behind orphan `.raw` / `.qcow2` files in `cow/`
    // and an incomplete `.gen-2.tmp` in `generations/`.
    let orphan_raw = cow_dir.join("crashed-vm-deadbeef.raw");
    let orphan_qcow2 = cow_dir.join("crashed-vm-feedface.qcow2");
    let orphan_gen_tmp = volumes_root.join("rk-toolchain/generations/.gen-2.tmp");
    fs::write(&orphan_raw, vec![0x77u8; 4096]).unwrap();
    seal_readonly_base(&orphan_raw).unwrap();
    fs::write(&orphan_qcow2, vec![0x88u8; 4096]).unwrap();
    fs::write(&orphan_gen_tmp, vec![0x99u8; 4096]).unwrap();

    // While an active ReadOnly lock is held on the volume, startup scan must NOT touch locked volume.
    let active_ro = vols
        .acquire_mount("rk-toolchain", "active-holder", VolumeMountMode::ReadOnly)
        .unwrap();
    let _vols_while_locked = VolumeManager::new(&volumes_root).unwrap();
    assert!(orphan_raw.exists(), "locked volume must not have cow/ touched");
    active_ro.release();
    drop(vols);

    // Once unlocked (simulating daemon restart after crash), VolumeManager::new cleans all orphans!
    let vols_restarted = VolumeManager::new(&volumes_root).expect("restart VolumeManager");
    assert!(!orphan_raw.exists(), "orphan raw overlay must be cleaned on startup");
    assert!(!orphan_qcow2.exists(), "orphan qcow2 overlay must be cleaned on startup");
    assert!(!orphan_gen_tmp.exists(), "orphan .gen-2.tmp must be cleaned on startup");
    assert_eq!(fs::read_dir(&cow_dir).unwrap().count(), 0);
    assert_eq!(
        vols_restarted.inspect_volume("rk-toolchain").unwrap().metadata.generation,
        1
    );
}

#[cfg(unix)]
#[test]
fn l3_setattr_batch_create_symlink_escape_and_pread_oom_clamping() {
    use std::os::unix::fs::PermissionsExt;

    let dir = test_root("l3-hardening");
    let _guard = CleanupDir(dir.clone());
    let root = dir.join("shared");
    fs::create_dir_all(&root).unwrap();

    let outside = dir.join("victim.txt");
    fs::write(&outside, b"SENSITIVE_HOST_DATA_12345").unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();

    let server = HostFsServer::new(&root, false).unwrap();
    server
        .symlink("escape", outside.to_str().unwrap())
        .expect("creating symlink entry itself is allowed");

    // 1. setattr(size) on escaping symlink must fail with PathEscape without truncating host file.
    let trunc_res = server.setattr(
        "escape",
        &SetAttrReq {
            size: Some(0),
            ..Default::default()
        },
    );
    assert!(
        matches!(trunc_res, Err(StoreError::PathEscape { .. })),
        "expected PathEscape on setattr(size), got {trunc_res:?}"
    );
    assert_eq!(fs::read(&outside).unwrap(), b"SENSITIVE_HOST_DATA_12345");

    // 2. setattr(mode) on escaping symlink must fail with PathEscape without chmodding host file.
    let chmod_res = server.setattr(
        "escape",
        &SetAttrReq {
            mode: Some(0o777),
            ..Default::default()
        },
    );
    assert!(
        matches!(chmod_res, Err(StoreError::PathEscape { .. })),
        "expected PathEscape on setattr(mode), got {chmod_res:?}"
    );
    assert_eq!(
        fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 3. batch_create_write_close must refuse overwriting through a terminal symlink.
    let batch_res = server
        .batch_create_write_close(vec![BatchCreateWriteItem {
            path: "escape".to_string(),
            mode: 0o644,
            data: b"OVERWRITTEN".to_vec(),
        }])
        .unwrap();
    assert!(!batch_res.results[0].ok);
    assert_eq!(fs::read(&outside).unwrap(), b"SENSITIVE_HOST_DATA_12345");

    // 4. pread with u32::MAX (4 GiB) must clamp to MAX_PREAD_LEN and never OOM.
    fs::write(root.join("small.txt"), b"hello-clamp").unwrap();
    let (fh, _) = server.open("small.txt", OpenFlags::default()).unwrap();
    let data = server.pread(fh, 0, u32::MAX).expect("clamped pread");
    assert_eq!(data, b"hello-clamp");
    server.release(fh).unwrap();
}

#[test]
fn l2_cow_leases_hold_cross_process_shared_lock_protecting_overlays_and_baseline() {
    let dir = test_root("l2-cow-shared-lock");
    let _guard = CleanupDir(dir.clone());
    let volumes_root = dir.join("volumes");

    let vols_proc_a = VolumeManager::new(&volumes_root).unwrap();
    vols_proc_a
        .create_volume(
            "shared-cache",
            VolumeCreateOpts {
                size_bytes: Some(8 * 1024 * 1024),
                fs_type: VolumeFsType::Raw,
                driver_opts: BTreeMap::new(),
                labels: BTreeMap::new(),
            },
        )
        .unwrap();

    // Simulate Process A running both SharedCow and SharedCowTransient VMs.
    let mut lease_cow = vols_proc_a
        .acquire_mount("shared-cache", "vm-cow", VolumeMountMode::SharedCow)
        .unwrap();
    let lease_transient = vols_proc_a
        .acquire_mount(
            "shared-cache",
            "vm-ro-cow",
            VolumeMountMode::SharedCowTransient,
        )
        .unwrap();
    let overlay_cow = lease_cow.attachment.path.clone();
    let overlay_transient = lease_transient.attachment.path.clone();
    assert!(overlay_cow.exists());
    assert!(overlay_transient.exists());

    // Simulate Process B opening an independent VolumeManager (fresh in-memory LockRegistry).
    let vols_proc_b = VolumeManager::new(&volumes_root).unwrap();
    assert_eq!(vols_proc_b.cleanup_orphan_overlays().unwrap(), 0);
    assert!(
        overlay_cow.exists(),
        "cross-process cleanup_orphan_overlays must not delete active SharedCow overlay"
    );
    assert!(
        overlay_transient.exists(),
        "cross-process cleanup_orphan_overlays must not delete active SharedCowTransient overlay"
    );

    // Cross-process ExclusiveRw and reclaim_volume must be blocked by the held LOCK_SH.
    assert!(matches!(
        vols_proc_b.acquire_mount("shared-cache", "vm-ex", VolumeMountMode::ExclusiveRw),
        Err(StoreError::VolumeConflict { .. })
    ));
    assert!(matches!(
        vols_proc_b.reclaim_volume("shared-cache"),
        Err(StoreError::VolumeConflict { .. })
    ));

    // Even after detaching the CoW session via take_cow_session() before commit/discard,
    // the transferred shared lock must still protect the overlay from Process B's cleanup.
    let (_, sess_cow) = lease_cow.take_cow_session().unwrap();
    drop(lease_cow);
    drop(lease_transient);
    assert_eq!(vols_proc_b.cleanup_orphan_overlays().unwrap(), 0);
    assert!(
        overlay_cow.exists(),
        "detached pending CoW session overlay must remain protected until commit/discard"
    );
    assert!(matches!(
        vols_proc_b.acquire_mount("shared-cache", "vm-ex", VolumeMountMode::ExclusiveRw),
        Err(StoreError::VolumeConflict { .. })
    ));

    // After committing, no CoW leases remain -> ExclusiveRw and reclaim succeed.
    let meta1 = vols_proc_a.commit_cow_session(sess_cow).unwrap();
    assert_eq!(meta1.generation, 1);

    let ex = vols_proc_b
        .acquire_mount("shared-cache", "vm-ex", VolumeMountMode::ExclusiveRw)
        .expect("ExclusiveRw succeeds once all CoW sessions finish");
    ex.release();
    vols_proc_b
        .reclaim_volume("shared-cache")
        .expect("reclaim succeeds once unlocked");
}
