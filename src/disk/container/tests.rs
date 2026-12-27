//! Unit tests and 300-round random-corruption fuzz test for all 6 virtual disk containers.

#[path = "../../../tests/common/containers.rs"]
mod builders;

use crate::safety::reader::BlockReader;
use std::{fs, path::Path, time::Instant};

fn sample_disk(size: usize) -> Vec<u8> {
    let mut out = vec![0u8; size];
    // Mix non-zero varied chunks and sparse zero blocks.
    for chunk_idx in [0usize, 2, 3, 5, 7] {
        let start = chunk_idx * 4096;
        if start + 4096 <= size {
            for (i, b) in out[start..start + 4096].iter_mut().enumerate() {
                *b = ((chunk_idx * 37 + i * 13 + (i >> 8) * 7) & 0xFF) as u8;
                if *b == 0 {
                    *b = 1;
                }
            }
        }
    }
    out
}

fn read_all(path: &Path) -> (Option<&'static str>, Vec<u8>) {
    let meta = path.metadata().unwrap();
    let mut reader = BlockReader::open(path, &meta).unwrap();
    let fmt = reader.container_format();
    let mut buf = vec![0u8; reader.length as usize];
    reader.read(0, &mut buf).unwrap();
    (fmt, buf)
}

#[test]
fn round_trips_all_six_container_formats_without_extensions() {
    let dir = tempfile::tempdir().unwrap();
    let raw = sample_disk(2 * 1024 * 1024); // 2 MiB (matches 1 MiB VHDX blocks cleanly)

    let cases: Vec<(&str, &str, Vec<u8>)> = vec![
        ("blob_0", "vhd-fixed", builders::build_vhd_fixed(&raw)),
        (
            "blob_1",
            "vhd-dynamic",
            builders::build_vhd_dynamic(&raw, 64 * 1024),
        ),
        (
            "blob_2",
            "vhdx-dynamic",
            builders::build_vhdx(&raw, 1024 * 1024, false, false, [0; 16]),
        ),
        (
            "blob_3",
            "vhdx-fixed",
            builders::build_vhdx(&raw, 1024 * 1024, true, false, [0; 16]),
        ),
        (
            "blob_4",
            "qcow2-v3",
            builders::build_qcow2(&raw, 14, 3, true, false),
        ),
        (
            "blob_5",
            "qcow2",
            builders::build_qcow2(&raw, 14, 2, true, false),
        ),
        ("blob_6", "qcow", builders::build_qcow1(&raw, 12, true)),
        (
            "blob_7",
            "vmdk-sparse",
            builders::build_vmdk_sparse(&raw, 8, false),
        ),
        (
            "blob_8",
            "vmdk-stream-optimized",
            builders::build_vmdk_sparse(&raw, 8, true),
        ),
        (
            "blob_9",
            "vdi-dynamic",
            builders::build_vdi(&raw, 64 * 1024, false),
        ),
        (
            "blob_10",
            "vdi-fixed",
            builders::build_vdi(&raw, 64 * 1024, true),
        ),
        ("blob_11", "dmg", builders::build_dmg(&raw, 8, true, None)),
    ];

    for (name, expected_fmt, bytes) in cases {
        let p = dir.path().join(name);
        fs::write(&p, &bytes).unwrap();
        let (fmt, got) = read_all(&p);
        assert_eq!(fmt, Some(expected_fmt), "{name}");
        assert_eq!(got.len(), raw.len(), "{name}");
        assert_eq!(got, raw, "mismatch for {expected_fmt}");
    }

    // Also test safe single-extent VMDK flat descriptor.
    let flat_path = dir.path().join("disk-flat.bin");
    fs::write(&flat_path, &raw).unwrap();
    let desc_path = dir.path().join("disk.vmdk");
    fs::write(
        &desc_path,
        format!(
            "# Disk DescriptorFile\nversion=1\ncreateType=\"monolithicFlat\"\nRW {} FLAT \"disk-flat.bin\" 0\n",
            raw.len() / 512
        ),
    )
    .unwrap();
    let (fmt, got) = read_all(&desc_path);
    assert_eq!(fmt, Some("vmdk-flat"));
    assert_eq!(got, raw);
}

#[test]
fn refuses_unsupported_backing_encrypted_and_traversal_containers_honestly() {
    let dir = tempfile::tempdir().unwrap();
    let open_err = |name: &str, bytes: &[u8]| -> String {
        let p = dir.path().join(name);
        fs::write(&p, bytes).unwrap();
        let meta = p.metadata().unwrap();
        BlockReader::open(&p, &meta)
            .err()
            .expect("expected error")
            .to_string()
    };

    // Differencing VHD.
    assert!(open_err("diff.vhd", &builders::build_vhd_differencing()).contains("backing file"));

    // Differencing VHDX and pending log replay VHDX.
    let small = vec![1u8; 1024 * 1024];
    assert!(
        open_err(
            "diff.vhdx",
            &builders::build_vhdx(&small, 1024 * 1024, false, true, [0; 16])
        )
        .contains("backing file")
    );
    assert!(
        open_err(
            "log.vhdx",
            &builders::build_vhdx(&small, 1024 * 1024, false, false, [9; 16])
        )
        .contains("LogGuid")
    );

    // QCOW2 backing file, encrypted, and zstd compression.
    let mut backing = builders::build_qcow2(&vec![1u8; 16384], 12, 3, false, false);
    backing[0x08..0x10].copy_from_slice(&100u64.to_be_bytes());
    backing[0x10..0x14].copy_from_slice(&4u32.to_be_bytes());
    assert!(open_err("back.qcow2", &backing).contains("backing file"));

    let mut enc = builders::build_qcow2(&vec![1u8; 16384], 12, 3, false, false);
    enc[0x20..0x24].copy_from_slice(&1u32.to_be_bytes());
    assert!(open_err("enc.qcow2", &enc).contains("encrypted"));

    let mut zstd = builders::build_qcow2(&vec![1u8; 16384], 12, 3, false, false);
    zstd[0x48..0x50].copy_from_slice(&(1u64 << 3).to_be_bytes());
    zstd[0x64..0x68].copy_from_slice(&105u32.to_be_bytes());
    zstd[0x68] = 1; // zstd
    assert!(open_err("zstd.qcow2", &zstd).contains("compression type 1"));

    // QCOW2 dirty emits warning without failing.
    let dirty_path = dir.path().join("dirty.qcow2");
    let dirty_bytes = builders::build_qcow2(&vec![7u8; 16384], 12, 3, false, true);
    fs::write(&dirty_path, &dirty_bytes).unwrap();
    let reader = BlockReader::open(&dirty_path, &dirty_path.metadata().unwrap()).unwrap();
    assert!(
        reader
            .container_warnings()
            .iter()
            .any(|w| w.contains("CONTAINER_DIRTY"))
    );

    // VMDK path traversal and parent hint.
    assert!(
        open_err(
            "trav.vmdk",
            b"# Disk DescriptorFile\nversion=1\nRW 8 FLAT \"../secret.img\" 0\n"
        )
        .contains("escapes")
    );
    assert!(
        open_err(
            "parent.vmdk",
            b"# Disk DescriptorFile\nversion=1\nparentFileNameHint=\"base.vmdk\"\nRW 8 FLAT \"child.bin\" 0\n"
        )
        .contains("backing file")
    );

    // DMG encrypted and bzip2.
    assert!(open_err("enc.dmg", b"encrcdsa01234567").contains("encrypted"));
    let bzip = builders::build_dmg(&vec![1u8; 4096], 8, false, Some(0x8000_0006));
    assert!(open_err("bz.dmg", &bzip).contains("bzip2"));
}

#[test]
fn fuzz_300_corrupted_containers_without_panics_or_hangs() {
    let dir = tempfile::tempdir().unwrap();
    let raw = sample_disk(1024 * 1024);
    let seeds = [
        builders::build_vhd_dynamic(&raw, 64 * 1024),
        builders::build_vhdx(&raw, 1024 * 1024, false, false, [0; 16]),
        builders::build_qcow2(&raw, 14, 3, true, false),
        builders::build_vmdk_sparse(&raw, 8, true),
        builders::build_vdi(&raw, 64 * 1024, false),
        builders::build_dmg(&raw, 8, true, None),
    ];

    let started = Instant::now();
    let mut state = 0x517c_c1b7_2722_0a95u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let path = dir.path().join("fuzz.bin");
    for round in 0..300 {
        assert!(
            started.elapsed().as_secs() < 60,
            "fuzz test exceeded 60s budget at round {round}"
        );
        let mut image = seeds[round % seeds.len()].clone();
        let mutations = 1 + (next() % 8) as usize;
        for _ in 0..mutations {
            let idx = (next() as usize) % image.len();
            image[idx] ^= (next() as u8).max(1);
        }
        if round % 15 == 0 {
            let cut = ((next() as usize) % image.len()).max(16);
            image.truncate(cut);
        }
        fs::write(&path, &image).unwrap();
        let meta = path.metadata().unwrap();
        if let Ok(mut reader) = BlockReader::open(&path, &meta) {
            let read_len = reader.length.min(128 * 1024) as usize;
            let mut buf = vec![0u8; read_len];
            let _ = reader.read(0, &mut buf);
        }
    }
}
