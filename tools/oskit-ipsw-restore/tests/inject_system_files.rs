use std::collections::HashMap;
use std::sync::Arc;

use reims_apfs::Container;
use reims_apfs::canon::{
    ExtraSystemFile, file_infos, inject_files_into_sealed_set, sealed_set_until,
};
use reims_apfs::fs;
use reims_apfs::ondisk::{apfs, rec};
use reims_apfs::seal;
use reims_apfs::source::ReadAt;
use reims_apfs::write::{self as apfs_write, VolumeDef, fsbuild, geometry, sealed, volume};
use reims_restore::ambrosia::AGENT_LAUNCH_DAEMON_PLIST;

struct MemDisk(Vec<u8>);

impl ReadAt for MemDisk {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= self.0.len() {
            return Ok(0);
        }
        let n = buf.len().min(self.0.len() - start);
        buf[..n].copy_from_slice(&self.0[start..start + n]);
        Ok(n)
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let start = usize::try_from(offset)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "offset overflow"))?;
        let end = start.checked_add(buf.len()).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "range overflow")
        })?;
        let slice = self
            .0
            .get(start..end)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "short read"))?;
        buf.copy_from_slice(slice);
        Ok(())
    }
}

fn build_unsealed_system_container(block_count: u64) -> Vec<u8> {
    let existing_payload = b"hello existing template".to_vec();
    let items = vec![
        fsbuild::Item {
            path: "System".into(),
            kind: fsbuild::Kind::Dir,
            mode: 0o755,
            uid: 0,
            gid: 0,
        },
        fsbuild::Item {
            path: "System/Library".into(),
            kind: fsbuild::Kind::Dir,
            mode: 0o755,
            uid: 0,
            gid: 0,
        },
        fsbuild::Item {
            path: "System/Library/Templates".into(),
            kind: fsbuild::Kind::Dir,
            mode: 0o755,
            uid: 0,
            gid: 0,
        },
        fsbuild::Item {
            path: "System/Library/Templates/Data".into(),
            kind: fsbuild::Kind::Dir,
            mode: 0o755,
            uid: 0,
            gid: 0,
        },
        fsbuild::Item {
            path: "System/Library/Templates/Data/existing.txt".into(),
            kind: fsbuild::Kind::File {
                len: existing_payload.len() as u64,
            },
            mode: 0o644,
            uid: 0,
            gid: 0,
        },
    ];
    let built = fsbuild::build(&items, 1_000).unwrap();
    let mut def = VolumeDef::of("Macintosh HD", [1; 16], apfs::ROLE_SYSTEM, built);
    def.system = true;
    def.group = [2; 16];
    let formed = apfs_write::container(
        block_count,
        [3; 16],
        1_000,
        apfs_write::key_os_version("24G90").unwrap(),
        vec![def],
        None,
    )
    .unwrap();

    let bs = geometry::BLOCK_SIZE as usize;
    let mut disk = vec![0u8; block_count as usize * bs];
    for (addr, b) in formed.blocks {
        let off = addr as usize * bs;
        disk[off..off + b.len()].copy_from_slice(&b);
    }
    let runs = &formed.stream_blocks[0][0];
    let off = runs[0].start as usize * bs;
    disk[off..off + existing_payload.len()].copy_from_slice(&existing_payload);
    disk
}

#[test]
fn injects_agent_plist_setup_done_and_empty_file_into_sealed_system_volume() {
    let block_count = 4096u64;
    let bs = geometry::BLOCK_SIZE as usize;
    let raw = Arc::new(MemDisk(build_unsealed_system_container(block_count)));
    let src_container = Container::open(raw.clone(), 0, raw.len()).unwrap();
    let src_sys = src_container.system_volume().unwrap();

    let canon_t = 1_700_000_000_000_000_000u64;
    let mut set = sealed_set_until(&src_sys, canon_t, &|| false, &|_, _| ()).unwrap();
    let orig_dirs = set.counts.directories;
    let orig_files = set.counts.files;
    let orig_next_oid = set.next_obj_id;

    // > 16 KiB and non-4 KiB aligned to exercise multiple FILE_INFO segments + zero padding.
    let agent_bytes: Vec<u8> = (0..(16 * 1024 + 5003))
        .map(|i| ((i * 73 + 19) & 0xff) as u8)
        .collect();
    let plist_bytes = AGENT_LAUNCH_DAEMON_PLIST.as_bytes().to_vec();
    let setup_done_bytes = b"oskit\n".to_vec();
    let empty_bytes = Vec::new();

    let extras = vec![
        ExtraSystemFile {
            path: "System/Library/Templates/Data/private/var/db/.AppleSetupDone".into(),
            mode: 0o644,
            data: setup_done_bytes.clone(),
        },
        ExtraSystemFile {
            path: "System/Library/Templates/Data/usr/local/bin/oskit-agent".into(),
            mode: 0o755,
            data: agent_bytes.clone(),
        },
        ExtraSystemFile {
            path: "System/Library/Templates/Data/Library/LaunchDaemons/io.oskit.agent.plist".into(),
            mode: 0o644,
            data: plist_bytes.clone(),
        },
        ExtraSystemFile {
            path: "/System/Library/Templates/Data/empty-marker".into(),
            mode: 0o600,
            data: empty_bytes.clone(),
        },
    ];

    inject_files_into_sealed_set(&mut set, canon_t, &extras).unwrap();

    // Created intermediate dirs: private, var, db, usr, local, bin, Library, LaunchDaemons = 8.
    assert_eq!(set.counts.directories, orig_dirs + 8);
    assert_eq!(set.counts.files, orig_files + 4);
    assert_eq!(set.next_obj_id, orig_next_oid + 12);

    // Keys must remain strictly sorted for seal::build.
    for w in set.records.windows(2) {
        assert_eq!(
            fs::compare_keys(&w[0].key, &w[1].key),
            std::cmp::Ordering::Less
        );
    }

    let tree = seal::build(&set.records, 0);
    seal::verify(&tree).unwrap();
    let expected_root_hash = tree.root_hash;

    // Collect stream bytes: source runs or injected `held` buffers.
    let stream_defs: Vec<volume::Stream> = set
        .streams
        .iter()
        .map(|s| volume::Stream {
            id: s.id,
            owner: s.owner,
            len: s.blocks * geometry::BLOCK_SIZE,
        })
        .collect();
    let mut stream_payloads: Vec<Vec<u8>> = Vec::with_capacity(set.streams.len());
    for s in &set.streams {
        let len = (s.blocks * geometry::BLOCK_SIZE) as usize;
        if let Some(held) = &s.held {
            assert_eq!(held.len() as usize, len);
            stream_payloads.push(held.to_vec());
        } else {
            let mut buf = vec![0u8; len];
            let mut at = 0usize;
            for r in &s.runs {
                let n = r.len as usize;
                if let Some(p) = r.phys {
                    raw.read_exact_at(p * geometry::BLOCK_SIZE, &mut buf[at..at + n])
                        .unwrap();
                }
                at += n;
            }
            stream_payloads.push(buf);
        }
    }

    let seal = sealed::Seal {
        tree,
        streams: stream_defs,
        snapshot: "com.apple.os.update-TEST".into(),
        snapshot_uuid: [7; 16],
        inum: set.next_obj_id,
        next_doc_id: set.next_doc_id,
    };
    let def = VolumeDef::sealed("Macintosh HD", [1; 16], [2; 16], set.counts, seal);
    let formed = apfs_write::container(
        block_count,
        [4; 16],
        canon_t,
        apfs_write::key_os_version("24G90").unwrap(),
        vec![def],
        None,
    )
    .unwrap();

    let mut out_disk = vec![0u8; block_count as usize * bs];
    for (addr, b) in formed.blocks {
        let off = addr as usize * bs;
        out_disk[off..off + b.len()].copy_from_slice(&b);
    }
    for (runs, data) in formed.stream_blocks[0].iter().zip(stream_payloads.iter()) {
        let mut at = 0usize;
        for r in runs {
            let n = ((r.end - r.start) as usize * bs).min(data.len() - at);
            let off = r.start as usize * bs;
            out_disk[off..off + n].copy_from_slice(&data[at..at + n]);
            at += n;
        }
        assert_eq!(at, data.len());
    }

    // Reopen sealed container and verify seal hash + all file contents & metadata.
    let out_arc = Arc::new(MemDisk(out_disk));
    let reopened = Container::open(out_arc.clone(), 0, out_arc.len()).unwrap();
    let sys = reopened.system_volume().unwrap();
    assert!(sys.sb.is_sealed());
    assert_eq!(sys.root_hash(), Some(expected_root_hash.as_slice()));
    assert_eq!(
        sys.read_file("System/Library/Templates/Data/existing.txt")
            .unwrap(),
        b"hello existing template"
    );
    assert_eq!(
        sys.read_file("System/Library/Templates/Data/private/var/db/.AppleSetupDone")
            .unwrap(),
        setup_done_bytes
    );
    assert_eq!(
        sys.read_file("System/Library/Templates/Data/usr/local/bin/oskit-agent")
            .unwrap(),
        agent_bytes
    );
    assert_eq!(
        sys.read_file("System/Library/Templates/Data/Library/LaunchDaemons/io.oskit.agent.plist")
            .unwrap(),
        plist_bytes
    );
    assert_eq!(
        sys.read_file("System/Library/Templates/Data/empty-marker")
            .unwrap(),
        empty_bytes
    );

    // Check metadata on injected files.
    let agent = sys
        .lookup("System/Library/Templates/Data/usr/local/bin/oskit-agent")
        .unwrap();
    assert_eq!(agent.inode.mode, 0o100755);
    assert_eq!((agent.inode.owner, agent.inode.group), (0, 0));
    assert_eq!(agent.inode.nchildren_or_nlink, 1);
    assert_eq!(agent.inode.write_generation_counter, 1);
    assert_eq!(agent.inode.create_time, canon_t);
    assert_eq!(agent.inode.mod_time, canon_t);
    assert_eq!(agent.inode.change_time, canon_t);
    assert_eq!(agent.inode.access_time, canon_t);
    let ds = agent.inode.dstream().unwrap();
    assert_eq!(ds.size, agent_bytes.len() as u64);
    assert_eq!(ds.alloced_size, (agent_bytes.len() as u64).div_ceil(4096) * 4096);
    assert_eq!((ds.total_bytes_written, ds.total_bytes_read), (1, 1));

    let empty = sys
        .lookup("System/Library/Templates/Data/empty-marker")
        .unwrap();
    assert_eq!(empty.inode.mode, 0o100600);
    assert!(empty.inode.dstream().is_none());

    // Parent directory child count: existing.txt + private + usr + Library + empty-marker = 5.
    let data_dir = sys.lookup("System/Library/Templates/Data").unwrap();
    assert_eq!(data_dir.inode.nchildren_or_nlink, 5);

    // Verify DSTREAM_ID and FILE_INFO records match canon::file_infos.
    let recs = sys.fs_tree_records().unwrap();
    let mut dstreams: HashMap<u64, u32> = HashMap::new();
    let mut finfos: HashMap<u64, Vec<(Vec<u8>, Vec<u8>)>> = HashMap::new();
    for (k, v) in recs {
        let (oid, ty) = fs::key_header(&k);
        if ty == rec::DSTREAM_ID {
            dstreams.insert(oid, u32::from_le_bytes(v.try_into().unwrap()));
        } else if ty == rec::FILE_INFO {
            finfos.entry(oid).or_default().push((k, v));
        }
    }
    assert_eq!(dstreams.get(&agent.id), Some(&1));
    assert!(!dstreams.contains_key(&empty.id));
    assert!(!finfos.contains_key(&empty.id));

    let want_agent_info: Vec<(Vec<u8>, Vec<u8>)> = file_infos(agent.id, &agent_bytes, bs)
        .into_iter()
        .map(|r| (r.key, r.val))
        .collect();
    assert_eq!(finfos.get(&agent.id), Some(&want_agent_info));
    assert_eq!(want_agent_info.len(), 2);
}

#[test]
fn rejects_conflicts_and_invalid_paths_atomically() {
    let block_count = 4096u64;
    let raw = Arc::new(MemDisk(build_unsealed_system_container(block_count)));
    let src_container = Container::open(raw.clone(), 0, raw.len()).unwrap();
    let src_sys = src_container.system_volume().unwrap();
    let mut set = sealed_set_until(&src_sys, 42, &|| false, &|_, _| ()).unwrap();
    let orig_len = set.records.len();
    let orig_streams = set.streams.len();
    let orig_dirs = set.counts.directories;
    let orig_files = set.counts.files;
    let orig_next = set.next_obj_id;

    let cases = [
        // Existing file (exact and case-insensitive).
        vec![ExtraSystemFile {
            path: "System/Library/Templates/Data/existing.txt".into(),
            mode: 0o644,
            data: b"x".to_vec(),
        }],
        vec![ExtraSystemFile {
            path: "System/Library/Templates/Data/EXISTING.TXT".into(),
            mode: 0o644,
            data: b"x".to_vec(),
        }],
        // Duplicate in same batch (case-insensitive).
        vec![
            ExtraSystemFile {
                path: "System/Library/Templates/Data/new/foo".into(),
                mode: 0o644,
                data: b"a".to_vec(),
            },
            ExtraSystemFile {
                path: "System/Library/Templates/Data/new/FOO".into(),
                mode: 0o644,
                data: b"b".to_vec(),
            },
        ],
        // Intermediate component is a regular file.
        vec![ExtraSystemFile {
            path: "System/Library/Templates/Data/existing.txt/child".into(),
            mode: 0o644,
            data: b"c".to_vec(),
        }],
        // Invalid paths.
        vec![ExtraSystemFile {
            path: "System/../etc/passwd".into(),
            mode: 0o644,
            data: b"c".to_vec(),
        }],
        vec![ExtraSystemFile {
            path: "".into(),
            mode: 0o644,
            data: b"c".to_vec(),
        }],
    ];

    for case in cases {
        assert!(inject_files_into_sealed_set(&mut set, 42, &case).is_err());
        assert_eq!(set.records.len(), orig_len);
        assert_eq!(set.streams.len(), orig_streams);
        assert_eq!(set.counts.directories, orig_dirs);
        assert_eq!(set.counts.files, orig_files);
        assert_eq!(set.next_obj_id, orig_next);
    }
}
