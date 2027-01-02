//! OSKit `oskit-image` performance benchmarks (`#[ignore]`).
//!
//! Run in release mode:
//! ```bash
//! cargo test --release -p oskit-image --test perf_image -- --ignored --nocapture
//! ```

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use oskit_image::{
    PackOptions, SparseWriter, apply_qcow2_delta_in_place, pack_delta_qcow2_zstd,
    pack_sparse_raw_to_chunks, sparse_allocated_bytes,
};

const MIB: usize = 1024 * 1024;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve workspace root")
}

fn scratch_root() -> PathBuf {
    let dir = workspace_root().join(".tmp/scratch/perf-oskit");
    fs::create_dir_all(&dir).expect("create perf-oskit scratch dir");
    dir
}

fn results_dir() -> PathBuf {
    let dir = scratch_root().join("results");
    fs::create_dir_all(&dir).expect("create perf-oskit results dir");
    dir
}

struct WorkDir(PathBuf);

impl WorkDir {
    fn new(name: &str) -> Self {
        let dir = scratch_root().join(format!("{name}-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).expect("create benchmark workdir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Stats {
    avg: f64,
    p50: f64,
    p95: f64,
    min: f64,
    max: f64,
}

fn compute_stats(samples: &[f64]) -> Stats {
    assert!(!samples.is_empty());
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let avg = s.iter().sum::<f64>() / s.len() as f64;
    let pct = |p: f64| -> f64 {
        let idx = (((s.len() - 1) as f64) * p).round() as usize;
        s[idx.min(s.len() - 1)]
    };
    Stats {
        avg,
        p50: pct(0.50),
        p95: pct(0.95),
        min: s[0],
        max: s[s.len() - 1],
    }
}

/// Deterministic fast PRNG (xorshift64) to generate semi-compressible & pseudo-random disk data.
fn fill_semi_compressible(buf: &mut [u8], seed: u64) {
    let half = buf.len() / 2;
    // First half: structured repeating blocks (compressible like OS binaries/text), mixed with seed.
    let pattern = b"OSKIT_PERF_BLOCK_HEADER_2027_01_02_/usr/lib/x86_64-linux-gnu/libc.so.6\n";
    let seed_mix = ((seed ^ (seed >> 8) ^ (seed >> 16)) as u8)
        .wrapping_mul(13)
        .wrapping_add(3);
    for (i, b) in buf[..half].iter_mut().enumerate() {
        *b = pattern[i % pattern.len()] ^ (((i / 4096) as u8).wrapping_mul(7)) ^ seed_mix;
        if *b == 0 {
            *b = 1;
        }
    }
    // Second half: high-entropy pseudo-random bytes (less compressible).
    let mut x = seed.max(1);
    for chunk in buf[half..].chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let bytes = x.to_le_bytes();
        for (dst, &src) in chunk.iter_mut().zip(bytes.iter()) {
            *dst = if src == 0 { 0x55 } else { src };
        }
    }
}

#[test]
#[ignore]
fn perf_image_sparse_and_chunker() {
    let work = WorkDir::new("image-sparse-chunker");
    let rounds = 3usize;

    // -----------------------------------------------------------------------
    // 1. SparseWriter::write_sparse_at: 128 MiB (64 MiB non-zero + 64 MiB holes)
    // -----------------------------------------------------------------------
    let total_bytes = 128 * MIB;
    let mut mixed_buf = vec![0u8; total_bytes];
    // Interleave 8 x (8 MiB non-zero + 8 MiB zero hole) = 64 MiB non-zero + 64 MiB zero.
    for seg in 0..8usize {
        let off = seg * 16 * MIB;
        fill_semi_compressible(&mut mixed_buf[off..off + 8 * MIB], 0x100 + seg as u64);
    }

    let mut sparse_ms = Vec::with_capacity(rounds);
    let mut sparse_mb_s = Vec::with_capacity(rounds);
    let mut last_alloc_bytes = 0u64;

    for r in 0..rounds {
        let dst = work.path().join(format!("sparse-out-{r}.raw"));
        let t0 = Instant::now();
        let writer = SparseWriter::create(&dst, total_bytes as u64).expect("SparseWriter::create");
        // Write in 1 MiB slices (representative of decompressed chunk streaming).
        for (idx, slice) in mixed_buf.chunks(MIB).enumerate() {
            writer
                .write_sparse_at((idx * MIB) as u64, slice)
                .expect("write_sparse_at");
        }
        writer.sync_all().expect("sync_all");
        let elapsed = t0.elapsed();
        let stats = writer.stats();
        assert_eq!(stats.bytes_written, (64 * MIB) as u64);
        assert_eq!(stats.bytes_zero_skipped, (64 * MIB) as u64);
        last_alloc_bytes = sparse_allocated_bytes(&dst);
        let _ = fs::remove_file(&dst);

        sparse_ms.push(elapsed.as_secs_f64() * 1000.0);
        sparse_mb_s.push((total_bytes as f64 / MIB as f64) / elapsed.as_secs_f64());
    }
    let sparse_ms_stats = compute_stats(&sparse_ms);
    let sparse_mb_stats = compute_stats(&sparse_mb_s);

    // -----------------------------------------------------------------------
    // 2. Chunk packing (64 MiB single chunk via public pack_sparse_raw_to_chunks)
    //    Case A: 64 MiB physically allocated all-zero file (bypasses SEEK_DATA skip so
    //            pack_single_chunk actually executes and scans/compresses the zero block).
    //    Case B: 64 MiB semi-compressible data block.
    // -----------------------------------------------------------------------
    let chunk_size = (64 * MIB) as u64;
    let zero_file_path = work.path().join("chunk-64m-allzero.raw");
    {
        let mut f = File::create(&zero_file_path).unwrap();
        let zeros = vec![0u8; MIB];
        for _ in 0..64 {
            f.write_all(&zeros).unwrap();
        }
        f.sync_all().unwrap();
    }

    let data_file_path = work.path().join("chunk-64m-semi.raw");
    {
        let mut data = vec![0u8; 64 * MIB];
        fill_semi_compressible(&mut data, 0x9999_2027);
        let mut f = File::create(&data_file_path).unwrap();
        f.write_all(&data).unwrap();
        f.sync_all().unwrap();
    }

    let pack_opts = PackOptions {
        chunk_size,
        zstd_level: 3,
        threads: 4,
        skip_zero_chunks: true,
    };

    let mut zero_chunk_ms = Vec::with_capacity(rounds);
    for r in 0..rounds {
        let out_dir = work.path().join(format!("pack-zero-{r}"));
        let t0 = Instant::now();
        let packed = pack_sparse_raw_to_chunks(&zero_file_path, &out_dir, &pack_opts)
            .expect("pack zero chunk");
        let elapsed = t0.elapsed();
        assert_eq!(packed.chunks.len(), 0);
        assert_eq!(packed.skipped_zero_chunks, 1);
        zero_chunk_ms.push(elapsed.as_secs_f64() * 1000.0);
        let _ = fs::remove_dir_all(&out_dir);
    }
    let zero_chunk_stats = compute_stats(&zero_chunk_ms);

    let mut data_chunk_ms = Vec::with_capacity(rounds);
    let mut data_chunk_mb_s = Vec::with_capacity(rounds);
    let mut compressed_bytes = 0u64;
    for r in 0..rounds {
        let out_dir = work.path().join(format!("pack-semi-{r}"));
        let t0 = Instant::now();
        let packed = pack_sparse_raw_to_chunks(&data_file_path, &out_dir, &pack_opts)
            .expect("pack semi-compressible chunk");
        let elapsed = t0.elapsed();
        assert_eq!(packed.chunks.len(), 1);
        compressed_bytes = packed.chunks[0].compressed_size;
        data_chunk_ms.push(elapsed.as_secs_f64() * 1000.0);
        data_chunk_mb_s.push(64.0 / elapsed.as_secs_f64());
        let _ = fs::remove_dir_all(&out_dir);
    }
    let data_chunk_ms_stats = compute_stats(&data_chunk_ms);
    let data_chunk_mb_stats = compute_stats(&data_chunk_mb_s);

    eprintln!(
        "[perf_image_sparse_and_chunker]\n  \
         sparse_write_128m_mixed: avg={:.1} ms (p50={:.1}, p95={:.1}), {:.1} MB/s (alloc={} MiB)\n  \
         pack_chunk_64m_allzero: avg={:.1} ms (p50={:.1}, p95={:.1})\n  \
         pack_chunk_64m_semi: avg={:.1} ms (p50={:.1}, p95={:.1}), {:.1} MB/s (compressed={} MiB)",
        sparse_ms_stats.avg,
        sparse_ms_stats.p50,
        sparse_ms_stats.p95,
        sparse_mb_stats.avg,
        last_alloc_bytes / (MIB as u64),
        zero_chunk_stats.avg,
        zero_chunk_stats.p50,
        zero_chunk_stats.p95,
        data_chunk_ms_stats.avg,
        data_chunk_ms_stats.p50,
        data_chunk_ms_stats.p95,
        data_chunk_mb_stats.avg,
        compressed_bytes / (MIB as u64),
    );

    let json = serde_json::json!({
        "sparse_write_128m_mixed": {
            "logical_bytes": total_bytes,
            "nonzero_bytes": 64 * MIB,
            "zero_bytes": 64 * MIB,
            "allocated_bytes": last_alloc_bytes,
            "avg_ms": sparse_ms_stats.avg,
            "p50_ms": sparse_ms_stats.p50,
            "p95_ms": sparse_ms_stats.p95,
            "min_ms": sparse_ms_stats.min,
            "max_ms": sparse_ms_stats.max,
            "avg_mb_s": sparse_mb_stats.avg,
            "p50_mb_s": sparse_mb_stats.p50
        },
        "pack_chunk_64m_allzero": {
            "chunk_bytes": chunk_size,
            "avg_ms": zero_chunk_stats.avg,
            "p50_ms": zero_chunk_stats.p50,
            "p95_ms": zero_chunk_stats.p95,
            "min_ms": zero_chunk_stats.min,
            "max_ms": zero_chunk_stats.max
        },
        "pack_chunk_64m_semi_compressible": {
            "chunk_bytes": chunk_size,
            "compressed_bytes": compressed_bytes,
            "avg_ms": data_chunk_ms_stats.avg,
            "p50_ms": data_chunk_ms_stats.p50,
            "p95_ms": data_chunk_ms_stats.p95,
            "min_ms": data_chunk_ms_stats.min,
            "max_ms": data_chunk_ms_stats.max,
            "avg_mb_s": data_chunk_mb_stats.avg,
            "p50_mb_s": data_chunk_mb_stats.p50
        }
    });
    fs::write(
        results_dir().join("image_sparse_chunker.json"),
        serde_json::to_string_pretty(&json).unwrap(),
    )
    .expect("write image_sparse_chunker.json");
}

#[test]
#[ignore]
fn perf_image_qcow2_delta_roundtrip() {
    let work = WorkDir::new("image-qcow2-delta");
    let rounds = 3usize;

    // 1. Construct 128 MiB sparse base.raw with 64 MiB initial non-zero content.
    let base_raw = work.path().join("base.raw");
    let base_size = (128 * MIB) as u64;
    {
        let mut f = File::create(&base_raw).unwrap();
        f.set_len(base_size).unwrap();
        let mut block = vec![0u8; 8 * MIB];
        for seg in 0..8usize {
            fill_semi_compressible(&mut block, 0x2000 + seg as u64);
            f.seek(SeekFrom::Start((seg * 16 * MIB) as u64)).unwrap();
            f.write_all(&block).unwrap();
        }
        f.sync_all().unwrap();
    }

    // 2. Construct qcow2 overlay backed by base.raw with 32 MiB of realistic semi-compressible
    //    modified clusters (16 disjoint 2 MiB regions = 128 x 256 KiB clusters).
    let modified_raw = work.path().join("modified.raw");
    oskit_image::copy_sparse_raw(&base_raw, &modified_raw, false).expect("copy base to modified");
    let mut region_checksums: Vec<(u64, Vec<u8>)> = Vec::new();
    {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&modified_raw)
            .unwrap();
        let mut patch = vec![0u8; 2 * MIB];
        for i in 0..16usize {
            let offset = (i * 8 * MIB) as u64;
            fill_semi_compressible(&mut patch, 0x7000 + i as u64);
            f.seek(SeekFrom::Start(offset)).unwrap();
            f.write_all(&patch).unwrap();
            if i == 0 || i == 15 {
                region_checksums.push((offset, patch[..4096].to_vec()));
            }
        }
        f.sync_all().unwrap();
    }

    let overlay_qcow2 = work.path().join("overlay.qcow2");
    let convert_out = Command::new("qemu-img")
        .args(["convert", "-f", "raw", "-O", "qcow2", "-b"])
        .arg(&base_raw)
        .args(["-F", "raw"])
        .arg(&modified_raw)
        .arg(&overlay_qcow2)
        .output()
        .expect("qemu-img convert overlay");
    let convert_out = if convert_out.status.success() {
        convert_out
    } else {
        Command::new("qemu-img")
            .args(["convert", "-f", "raw", "-O", "qcow2", "-B"])
            .arg(&base_raw)
            .args(["-F", "raw"])
            .arg(&modified_raw)
            .arg(&overlay_qcow2)
            .output()
            .expect("qemu-img convert overlay fallback -B")
    };
    assert!(
        convert_out.status.success(),
        "qemu-img convert failed: {}",
        String::from_utf8_lossy(&convert_out.stderr)
    );
    let _ = fs::remove_file(&modified_raw);

    let pack_opts = PackOptions {
        chunk_size: (64 * MIB) as u64,
        zstd_level: 3,
        threads: 4,
        skip_zero_chunks: true,
    };

    // 3. Benchmark pack_delta_qcow2_zstd (3 rounds).
    let mut pack_ms = Vec::with_capacity(rounds);
    let mut pack_mb_s = Vec::with_capacity(rounds);
    let mut compressed_size = 0u64;
    let mut uncompressed_size = 0u64;
    let mut changed_clusters = 0u64;
    let mut last_blob_path = PathBuf::new();

    for r in 0..rounds {
        let out_dir = work.path().join(format!("delta-out-{r}"));
        let t0 = Instant::now();
        let packed = pack_delta_qcow2_zstd(&base_raw, &overlay_qcow2, &out_dir, 1, &pack_opts)
            .expect("pack_delta_qcow2_zstd")
            .expect("expected non-empty delta");
        let elapsed = t0.elapsed();

        assert_eq!(packed.changed_clusters, 128, "expected 128 x 256 KiB = 32 MiB changed clusters");
        compressed_size = packed.compressed_size;
        uncompressed_size = packed.uncompressed_qcow2_size;
        changed_clusters = packed.changed_clusters;
        last_blob_path = packed.blob_path;

        pack_ms.push(elapsed.as_secs_f64() * 1000.0);
        pack_mb_s.push(32.0 / elapsed.as_secs_f64());
    }
    let pack_ms_stats = compute_stats(&pack_ms);
    let pack_mb_stats = compute_stats(&pack_mb_s);

    // 4. Benchmark apply_qcow2_delta_in_place (3 rounds on fresh copies of base.raw).
    let mut apply_ms = Vec::with_capacity(rounds);
    let mut apply_mb_s = Vec::with_capacity(rounds);

    for r in 0..rounds {
        let target_raw = work.path().join(format!("target-{r}.raw"));
        oskit_image::copy_sparse_raw(&base_raw, &target_raw, false).expect("copy base to target");

        let t0 = Instant::now();
        apply_qcow2_delta_in_place(&target_raw, &last_blob_path)
            .expect("apply_qcow2_delta_in_place");
        let elapsed = t0.elapsed();

        // Spot-check modified regions against expected semi-compressible patch bytes.
        let mut f = File::open(&target_raw).unwrap();
        let mut check = vec![0u8; 4096];
        for (offset, expected) in &region_checksums {
            f.seek(SeekFrom::Start(*offset)).unwrap();
            f.read_exact(&mut check).unwrap();
            assert_eq!(&check, expected, "region at offset {offset} mismatch");
        }

        let _ = fs::remove_file(&target_raw);
        apply_ms.push(elapsed.as_secs_f64() * 1000.0);
        apply_mb_s.push(32.0 / elapsed.as_secs_f64());
    }
    let apply_ms_stats = compute_stats(&apply_ms);
    let apply_mb_stats = compute_stats(&apply_mb_s);

    eprintln!(
        "[perf_image_qcow2_delta_roundtrip]\n  \
         pack_delta_32m_over_128m: avg={:.1} ms (p50={:.1}, p95={:.1}), {:.1} MB/s (clusters={}, qcow2={}B, zst={}B)\n  \
         apply_delta_in_place_32m: avg={:.1} ms (p50={:.1}, p95={:.1}), {:.1} MB/s",
        pack_ms_stats.avg,
        pack_ms_stats.p50,
        pack_ms_stats.p95,
        pack_mb_stats.avg,
        changed_clusters,
        uncompressed_size,
        compressed_size,
        apply_ms_stats.avg,
        apply_ms_stats.p50,
        apply_ms_stats.p95,
        apply_mb_stats.avg,
    );

    let json = serde_json::json!({
        "pack_delta_32m_over_128m": {
            "base_bytes": base_size,
            "changed_bytes": 32 * MIB,
            "changed_clusters": changed_clusters,
            "uncompressed_qcow2_bytes": uncompressed_size,
            "compressed_zstd_bytes": compressed_size,
            "avg_ms": pack_ms_stats.avg,
            "p50_ms": pack_ms_stats.p50,
            "p95_ms": pack_ms_stats.p95,
            "avg_mb_s": pack_mb_stats.avg,
            "p50_mb_s": pack_mb_stats.p50
        },
        "apply_qcow2_delta_in_place_32m": {
            "changed_bytes": 32 * MIB,
            "avg_ms": apply_ms_stats.avg,
            "p50_ms": apply_ms_stats.p50,
            "p95_ms": apply_ms_stats.p95,
            "avg_mb_s": apply_mb_stats.avg,
            "p50_mb_s": apply_mb_stats.p50
        }
    });
    fs::write(
        results_dir().join("image_qcow2_delta.json"),
        serde_json::to_string_pretty(&json).unwrap(),
    )
    .expect("write image_qcow2_delta.json");
}
