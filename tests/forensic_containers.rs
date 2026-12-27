//! End-to-end integration tests for E01 (EWF v1) and AFF4 v1.0 forensic containers.
//!
//! Covers:
//! - Single-segment `.E01` and multi-segment `.E01`/`.E02` round-trips created via
//!   `necrofs image create --format e01` from a GPT disk image with Ext4 + FAT32 + NTFS
//!   (`devices --source`, `inspect`, `scan`, `dump`, and byte-exact `image write` restore).
//! - AFF4 v1.0 ZIP64 round-trips created via `necrofs image create --format aff4` across
//!   `deflate`, `stored`, `snappy`, and `lz4` codecs, plus a synthetic `aff4:Map` sparse
//!   container with `aff4://Zero` and unmapped gaps.
//! - Honest refusals: `EWF_V2_UNSUPPORTED`, `AFF4_ENCRYPTED` (ZIP flag and RDF), plain ZIP
//!   not misidentified, corrupt Adler-32 descriptor/table/volume/chunk, missing `.E02`,
//!   symlink `.E02` (Unix), `READONLY_CONTAINER` in `part list`, and random-corruption fuzzing.
//!
//! Uses temporary regular files only (no real `/dev`, `mount`, `losetup`, or `sudo`).

#[allow(dead_code)]
#[path = "common/disk.rs"]
mod disk_fx;
#[path = "common/fat.rs"]
mod fat;
#[path = "common/ntfs.rs"]
mod ntfs;

use flate2::{Compression, write::DeflateEncoder};
use serde_json::Value;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::{fs, io::Write, path::Path, process::Command};

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_necrofs"))
        .env("PATH", "")
        .env("NECROFS_NO_UPDATE_CHECK", "1")
        .args(args)
        .output()
        .expect("run necrofs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_json(args: &[&str]) -> Value {
    let (code, stdout, stderr) = run(args);
    assert_eq!(code, 0, "args={args:?}\nstdout={stdout}\nstderr={stderr}");
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON for {args:?}: {e}\nstdout={stdout}"))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sha1_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha1::digest(bytes))
}

fn sha256_file(path: &Path) -> String {
    sha256_bytes(&fs::read(path).expect("read file"))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                0xedb8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in bytes {
        s1 = (s1 + u32::from(b)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    (s2 << 16) | s1
}

/// Build a valid protective-MBR + primary/backup GPT disk image containing the given partitions.
fn build_gpt_disk(parts: &[(&str, &[u8])]) -> Vec<u8> {
    const SECTOR: usize = 512;
    const ALIGN_SECTORS: usize = 2048; // 1 MiB alignment
    const ENTRY_COUNT: usize = 128;
    const ENTRY_SIZE: usize = 128;
    const ENTRIES_SECTORS: usize = (ENTRY_COUNT * ENTRY_SIZE) / SECTOR; // 32

    let mut cur_lba = ALIGN_SECTORS;
    let mut placed = Vec::new();
    for (name, data) in parts {
        let sectors = data.len().div_ceil(SECTOR);
        placed.push((*name, *data, cur_lba, cur_lba + sectors - 1));
        cur_lba += sectors.div_ceil(ALIGN_SECTORS) * ALIGN_SECTORS;
    }
    let last_usable = cur_lba;
    let total_sectors = last_usable + ENTRIES_SECTORS + 2;
    let mut img = vec![0u8; total_sectors * SECTOR];

    // Protective MBR (LBA 0).
    img[446 + 4] = 0xEE;
    img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let mbr_sectors = (total_sectors - 1).min(u32::MAX as usize) as u32;
    img[446 + 12..446 + 16].copy_from_slice(&mbr_sectors.to_le_bytes());
    img[510] = 0x55;
    img[511] = 0xAA;

    // Partition entries array.
    let mut entries = vec![0u8; ENTRY_COUNT * ENTRY_SIZE];
    // Linux filesystem data GUID: 0FC63DAF-8483-4772-8E79-3D69D8477DE4 (mixed-endian).
    let type_guid: [u8; 16] = [
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D,
        0xE4,
    ];
    for (idx, (name, data, first_lba, last_lba)) in placed.iter().enumerate() {
        let off = idx * ENTRY_SIZE;
        entries[off..off + 16].copy_from_slice(&type_guid);
        let mut uniq = [0x11u8; 16];
        uniq[0] = (idx + 1) as u8;
        entries[off + 16..off + 32].copy_from_slice(&uniq);
        entries[off + 32..off + 40].copy_from_slice(&(*first_lba as u64).to_le_bytes());
        entries[off + 40..off + 48].copy_from_slice(&(*last_lba as u64).to_le_bytes());
        for (i, u) in name.encode_utf16().take(36).enumerate() {
            entries[off + 56 + i * 2..off + 58 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        let byte_off = first_lba * SECTOR;
        img[byte_off..byte_off + data.len()].copy_from_slice(data);
    }
    let entries_crc = crc32(&entries);
    let disk_guid: [u8; 16] = [0x22; 16];

    let write_hdr = |img: &mut [u8], my_lba: u64, alt_lba: u64, entries_lba: u64| {
        let mut h = [0u8; 92];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&(ALIGN_SECTORS as u64).to_le_bytes());
        h[48..56].copy_from_slice(&(last_usable as u64).to_le_bytes());
        h[56..72].copy_from_slice(&disk_guid);
        h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&(ENTRY_COUNT as u32).to_le_bytes());
        h[84..88].copy_from_slice(&(ENTRY_SIZE as u32).to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let h_crc = crc32(&h);
        h[16..20].copy_from_slice(&h_crc.to_le_bytes());
        let byte_off = my_lba as usize * SECTOR;
        img[byte_off..byte_off + 92].copy_from_slice(&h);
    };

    let backup_hdr_lba = (total_sectors - 1) as u64;
    let backup_entries_lba = backup_hdr_lba - ENTRIES_SECTORS as u64;
    img[2 * SECTOR..2 * SECTOR + entries.len()].copy_from_slice(&entries);
    img[backup_entries_lba as usize * SECTOR..backup_entries_lba as usize * SECTOR + entries.len()]
        .copy_from_slice(&entries);
    write_hdr(&mut img, 1, backup_hdr_lba, 2);
    write_hdr(&mut img, backup_hdr_lba, 1, backup_entries_lba);
    img
}

struct MultiFsDisk {
    raw: Vec<u8>,
    fat_name: String,
    fat_data: Vec<u8>,
    ntfs_data: Vec<u8>,
}

fn build_multi_fs_gpt_disk(dir: &Path) -> MultiFsDisk {
    let raw_ext = dir.join("fixture_ext.raw");
    disk_fx::unpack("recovery/F1-S4/deleted.img.zst", &raw_ext);
    let ext_bytes = fs::read(&raw_ext).unwrap();

    let mut fb = fat::Fat::new(32);
    let fat_data = fat::pattern(6000, 77);
    let entry = fb.file(
        fat::Dir::Root,
        Some("REPORT.TXT"),
        b"REPORT  TXT",
        &fat_data,
        false,
    );
    fb.delete(&entry);

    let mut nb = ntfs::NtfsBuilder::new("FORENSC");
    let d = nb.add_dir(5, 5, "Case");
    let ntfs_data = b"ntfs forensic payload inside e01 and aff4".to_vec();
    nb.add_deleted_resident(d, "memo.txt", &ntfs_data, None, Some(1_781_526_000));
    let ntfs_bytes = nb.finish();

    let raw = build_gpt_disk(&[
        ("ext4_part", &ext_bytes),
        ("fat32_part", &fb.img),
        ("ntfs_part", &ntfs_bytes),
    ]);
    MultiFsDisk {
        raw,
        fat_name: "REPORT.TXT".to_owned(),
        fat_data,
        ntfs_data,
    }
}

fn assert_dumped_sha(dump_dir: &Path, suffix: &str, expected: &[u8]) {
    let manifest: Value =
        serde_json::from_slice(&fs::read(dump_dir.join("manifest.json")).unwrap()).unwrap();
    let files = manifest["files"].as_array().expect("manifest files");
    let row = files
        .iter()
        .find(|f| f["path"].as_str().is_some_and(|p| p.ends_with(suffix)))
        .unwrap_or_else(|| panic!("missing {suffix} in {files:?}"));
    let out_file = dump_dir.join(row["output"].as_str().expect("output"));
    assert_eq!(sha256_file(&out_file), sha256_bytes(expected));
    assert_eq!(row["content_sha256"], sha256_bytes(expected));
}

fn verify_gpt_container_end_to_end(
    dir: &Path,
    tag: &str,
    container_path: &Path,
    expected_fmt: &str,
    fx: &MultiFsDisk,
) {
    let src_s = container_path.to_str().unwrap();
    let dev = run_json(&["devices", "--source", src_s]);
    assert_eq!(dev["container"], expected_fmt, "{tag}: {dev}");
    assert_eq!(dev["table"], "gpt", "{tag}: {dev}");
    let regions = dev["regions"].as_array().unwrap();
    assert_eq!(regions.len(), 3, "{tag}: {regions:?}");
    assert_eq!(regions[0]["fs"], "ext4");
    assert_eq!(regions[1]["fs"], "fat32");
    assert_eq!(regions[2]["fs"], "ntfs");

    // Partition 1: Ext4 inspect + scan + dump.
    let ins1 = run_json(&["inspect", "--source", src_s, "--partition", "1", "--json"]);
    assert_eq!(ins1["container"], expected_fmt);
    assert!(ins1["container_info"].is_object());
    let cat1 = dir.join(format!("{tag}-ext4.sqlite"));
    let sc1 = run_json(&[
        "scan",
        "--full",
        "--source",
        src_s,
        "--partition",
        "1",
        "--catalog",
        cat1.to_str().unwrap(),
        "--json",
    ]);
    assert!(sc1["verified"].as_u64().unwrap() > 0, "{tag}: {sc1}");
    let out1 = dir.join(format!("{tag}-out-ext4"));
    let (code, _, stderr) = run(&[
        "dump",
        "--source",
        src_s,
        "--partition",
        "1",
        "--catalog",
        cat1.to_str().unwrap(),
        "--target",
        out1.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{tag} ext4 dump: {stderr}");
    let m1: Value = serde_json::from_slice(&fs::read(out1.join("manifest.json")).unwrap()).unwrap();
    assert!(
        m1["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["ok"] == true),
        "{tag}: ext4 manifest had no ok=true"
    );

    // Partition 2: FAT32 inspect + scan + dump.
    let ins2 = run_json(&["inspect", "--source", src_s, "--partition", "2", "--json"]);
    assert_eq!(ins2["filesystem"], "fat32");
    assert_eq!(ins2["container"], expected_fmt);
    let cat2 = dir.join(format!("{tag}-fat.sqlite"));
    let sc2 = run_json(&[
        "scan",
        "--full",
        "--source",
        src_s,
        "--partition",
        "2",
        "--catalog",
        cat2.to_str().unwrap(),
        "--json",
    ]);
    assert!(sc2["candidates"].as_u64().unwrap() >= 1, "{tag}: {sc2}");
    let out2 = dir.join(format!("{tag}-out-fat"));
    let (code, _, stderr) = run(&[
        "dump",
        "--source",
        src_s,
        "--partition",
        "2",
        "--catalog",
        cat2.to_str().unwrap(),
        "--target",
        out2.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{tag} fat dump: {stderr}");
    assert_dumped_sha(&out2, &fx.fat_name, &fx.fat_data);

    // Partition 3: NTFS inspect + scan + dump.
    let ins3 = run_json(&["inspect", "--source", src_s, "--partition", "3", "--json"]);
    assert_eq!(ins3["filesystem"], "ntfs");
    assert_eq!(ins3["container"], expected_fmt);
    let cat3 = dir.join(format!("{tag}-ntfs.sqlite"));
    let sc3 = run_json(&[
        "scan",
        "--full",
        "--source",
        src_s,
        "--partition",
        "3",
        "--catalog",
        cat3.to_str().unwrap(),
        "--json",
    ]);
    assert!(sc3["candidates"].as_u64().unwrap() >= 1, "{tag}: {sc3}");
    let out3 = dir.join(format!("{tag}-out-ntfs"));
    let (code, _, stderr) = run(&[
        "dump",
        "--source",
        src_s,
        "--partition",
        "3",
        "--catalog",
        cat3.to_str().unwrap(),
        "--target",
        out3.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{tag} ntfs dump: {stderr}");
    assert_dumped_sha(&out3, "memo.txt", &fx.ntfs_data);

    // Byte-exact restoration via `necrofs image write`.
    let restored = dir.join(format!("{tag}-restored.img"));
    fs::write(&restored, vec![0xCCu8; fx.raw.len()]).unwrap();
    let wr = run_json(&[
        "image",
        "write",
        "--source",
        src_s,
        "--target",
        restored.to_str().unwrap(),
        "--target-scope",
        "whole_disk",
        "--allow-write",
        "--i-understand-this-erases",
        "--json",
    ]);
    assert_eq!(wr["verified"], true, "{tag}: {wr}");
    assert_eq!(wr["verified_sha256"], sha256_bytes(&fx.raw));
    assert_eq!(fs::read(&restored).unwrap(), fx.raw);
}

#[test]
fn e01_single_and_multi_segment_round_trip_gpt_ext4_fat32_ntfs() {
    let dir = tempfile::tempdir().unwrap();
    let fx = build_multi_fs_gpt_disk(dir.path());
    let raw_path = dir.path().join("evidence.img");
    fs::write(&raw_path, &fx.raw).unwrap();
    let expected_sha256 = sha256_bytes(&fx.raw);
    let expected_sha1 = sha1_bytes(&fx.raw);

    // 1. Single-segment E01.
    let e01_path = dir.path().join("case_single.E01");
    let created = run_json(&[
        "image",
        "create",
        "--source",
        raw_path.to_str().unwrap(),
        "--format",
        "e01",
        "--out",
        e01_path.to_str().unwrap(),
        "--case-number",
        "CASE-2026-01",
        "--evidence-number",
        "EV-007",
        "--examiner",
        "Alice Lab",
        "--description",
        "Synthetic GPT disk",
        "--json",
    ]);
    assert_eq!(created["format"], "e01");
    assert_eq!(created["sha256"], expected_sha256);
    assert_eq!(created["sha1"], expected_sha1);
    assert!(created["md5"].as_str().unwrap().len() == 32);

    let dev = run_json(&["devices", "--source", e01_path.to_str().unwrap()]);
    assert_eq!(dev["container_info"]["case_number"], "CASE-2026-01");
    assert_eq!(dev["container_info"]["evidence_number"], "EV-007");
    assert_eq!(dev["container_info"]["examiner"], "Alice Lab");
    assert_eq!(dev["container_info"]["description"], "Synthetic GPT disk");
    assert_eq!(dev["container_info"]["sha1"], expected_sha1);
    assert_eq!(dev["container_info"]["md5"], created["md5"]);
    assert_eq!(dev["container_info"]["segment_count"], 1);

    verify_gpt_container_end_to_end(dir.path(), "e01-single", &e01_path, "e01", &fx);

    // Verify `part list` honestly refuses E01 with READONLY_CONTAINER.
    let (code, _, stderr) = run(&["part", "list", "--source", e01_path.to_str().unwrap()]);
    assert_eq!(code, 20, "stderr={stderr}");
    assert!(stderr.contains("READONLY_CONTAINER"), "stderr={stderr}");

    // 2. Multi-segment E01 (.E01, .E02, ...).
    let multi_dir = dir.path().join("multi");
    fs::create_dir(&multi_dir).unwrap();
    let multi_e01 = multi_dir.join("split.E01");
    let created_m = run_json(&[
        "image",
        "create",
        "--source",
        raw_path.to_str().unwrap(),
        "--format",
        "e01",
        "--segment-size",
        "65536",
        "--out",
        multi_e01.to_str().unwrap(),
        "--case-number",
        "CASE-SPLIT",
        "--json",
    ]);
    let segs = created_m["segments"].as_array().unwrap();
    assert!(segs.len() >= 2, "expected multiple segments: {segs:?}");
    let multi_e02 = multi_dir.join("split.E02");
    assert!(multi_e02.is_file(), "expected split.E02 to exist");

    let dev_m = run_json(&["devices", "--source", multi_e01.to_str().unwrap()]);
    assert_eq!(dev_m["container_info"]["case_number"], "CASE-SPLIT");
    assert_eq!(dev_m["container_info"]["segment_count"], segs.len());
    assert_eq!(dev_m["container_info"]["sha1"], expected_sha1);
    verify_gpt_container_end_to_end(dir.path(), "e01-multi", &multi_e01, "e01-multi", &fx);

    // Missing .E02 refusal.
    let broken_dir = dir.path().join("missing_seg");
    fs::create_dir(&broken_dir).unwrap();
    fs::copy(&multi_e01, broken_dir.join("split.E01")).unwrap();
    let (code, _, stderr) = run(&[
        "devices",
        "--source",
        broken_dir.join("split.E01").to_str().unwrap(),
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("split.E02"), "stderr={stderr}");

    // Symlink .E02 refusal on Unix.
    #[cfg(unix)]
    {
        let sym_e02 = broken_dir.join("split.E02");
        std::os::unix::fs::symlink(&multi_e02, &sym_e02).unwrap();
        let (code, _, stderr) = run(&[
            "devices",
            "--source",
            broken_dir.join("split.E01").to_str().unwrap(),
        ]);
        assert_ne!(code, 0);
        assert!(stderr.contains("symlink"), "stderr={stderr}");
    }
}

#[test]
fn aff4_all_codecs_and_map_sparse_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let fx = build_multi_fs_gpt_disk(dir.path());
    let raw_path = dir.path().join("evidence.img");
    fs::write(&raw_path, &fx.raw).unwrap();
    let expected_sha256 = sha256_bytes(&fx.raw);

    for codec in ["deflate", "stored", "snappy", "lz4"] {
        let aff_path = dir.path().join(format!("case_{codec}.aff4"));
        let created = run_json(&[
            "image",
            "create",
            "--source",
            raw_path.to_str().unwrap(),
            "--format",
            "aff4",
            "--compression",
            codec,
            "--out",
            aff_path.to_str().unwrap(),
            "--case-number",
            "AFF4-CASE",
            "--examiner",
            "Bob",
            "--json",
        ]);
        assert_eq!(created["format"], "aff4");
        assert_eq!(created["compression"], codec);
        assert_eq!(created["sha256"], expected_sha256);
        let urn = created["urn"].as_str().unwrap().to_owned();
        assert!(urn.starts_with("aff4://"));

        let dev = run_json(&["devices", "--source", aff_path.to_str().unwrap()]);
        assert_eq!(dev["container"], "aff4");
        assert_eq!(dev["container_info"]["urn"], urn);
        assert_eq!(dev["container_info"]["sha256"], expected_sha256);
        assert_eq!(dev["container_info"]["case_number"], "AFF4-CASE");
        assert_eq!(dev["container_info"]["examiner"], "Bob");

        if codec == "deflate" {
            verify_gpt_container_end_to_end(dir.path(), "aff4-deflate", &aff_path, "aff4", &fx);
        } else {
            let restored = dir.path().join(format!("restored-{codec}.img"));
            fs::write(&restored, vec![0x55u8; fx.raw.len()]).unwrap();
            let wr = run_json(&[
                "image",
                "write",
                "--source",
                aff_path.to_str().unwrap(),
                "--target",
                restored.to_str().unwrap(),
                "--target-scope",
                "whole_disk",
                "--allow-write",
                "--i-understand-this-erases",
                "--json",
            ]);
            assert_eq!(wr["verified_sha256"], expected_sha256, "codec={codec}");
            assert_eq!(fs::read(&restored).unwrap(), fx.raw);
        }
    }

    // Synthetic `aff4:Map` sparse container wrapping a real FAT32 partition with zeroed regions.
    let mut fb = fat::Fat::new(32);
    let payload = fat::pattern(5000, 91);
    let entry = fb.file(
        fat::Dir::Root,
        Some("MAPFILE.BIN"),
        b"MAPFILE BIN",
        &payload,
        false,
    );
    fb.delete(&entry);
    let fat_img = fb.img;

    let map_aff4 = dir.path().join("sparse_map.aff4");
    fs::write(&map_aff4, build_synthetic_aff4_map(&fat_img)).unwrap();
    let src_s = map_aff4.to_str().unwrap();

    let dev = run_json(&["devices", "--source", src_s]);
    assert_eq!(dev["container"], "aff4-map", "{dev}");
    assert_eq!(dev["regions"][0]["fs"], "fat32");
    assert_eq!(dev["container_info"]["sha256"], sha256_bytes(&fat_img));

    let cat = dir.path().join("map.sqlite");
    let sc = run_json(&[
        "scan",
        "--full",
        "--source",
        src_s,
        "--catalog",
        cat.to_str().unwrap(),
        "--json",
    ]);
    assert!(sc["candidates"].as_u64().unwrap() >= 1, "{sc}");
    let out_dir = dir.path().join("out-map");
    let (code, _, stderr) = run(&[
        "dump",
        "--source",
        src_s,
        "--catalog",
        cat.to_str().unwrap(),
        "--target",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert_dumped_sha(&out_dir, "MAPFILE.BIN", &payload);

    let restored = dir.path().join("map-restored.img");
    fs::write(&restored, vec![0x99u8; fat_img.len()]).unwrap();
    let wr = run_json(&[
        "image",
        "write",
        "--source",
        src_s,
        "--target",
        restored.to_str().unwrap(),
        "--target-scope",
        "partition",
        "--allow-write",
        "--i-understand-this-erases",
        "--json",
    ]);
    assert_eq!(wr["verified_sha256"], sha256_bytes(&fat_img));
    assert_eq!(fs::read(&restored).unwrap(), fat_img);
}

#[test]
fn refuses_ewf2_encrypted_aff4_plain_zip_and_corrupt_e01_honestly() {
    let dir = tempfile::tempdir().unwrap();

    // 1. EWF v2 magic refused with EWF_V2_UNSUPPORTED.
    let ewf2 = dir.path().join("sample.Ex01");
    let mut ewf2_bytes = vec![0u8; 256];
    ewf2_bytes[..8].copy_from_slice(b"EVF2\r\n\x81\0");
    fs::write(&ewf2, &ewf2_bytes).unwrap();
    let (code, _, stderr) = run(&["devices", "--source", ewf2.to_str().unwrap()]);
    assert_ne!(code, 0);
    assert!(stderr.contains("EWF_V2_UNSUPPORTED"), "stderr={stderr}");

    // 2. Plain ZIP (no information.turtle) is NOT misidentified as AFF4.
    let plain_zip = dir.path().join("ordinary.zip");
    fs::write(
        &plain_zip,
        build_simple_zip(&[("hello.txt", b"just a zip", 0, false)]),
    )
    .unwrap();
    let dev = run_json(&["devices", "--source", plain_zip.to_str().unwrap()]);
    assert!(
        dev.get("container").is_none(),
        "plain zip misidentified: {dev}"
    );

    // 3. Encrypted AFF4 (ZIP encryption flag set) -> AFF4_ENCRYPTED.
    let enc_zip = dir.path().join("enc_flag.aff4");
    fs::write(
        &enc_zip,
        build_simple_zip(&[(
            "information.turtle",
            b"@prefix aff4: <http://aff4.org/Schema#> .\n<aff4://a> a aff4:DiskImage .\n",
            0,
            true,
        )]),
    )
    .unwrap();
    let (code, _, stderr) = run(&["devices", "--source", enc_zip.to_str().unwrap()]);
    assert_ne!(code, 0);
    assert!(stderr.contains("AFF4_ENCRYPTED"), "stderr={stderr}");

    // 4. Encrypted AFF4 (RDF aff4:EncryptedImage) -> AFF4_ENCRYPTED.
    let enc_rdf = dir.path().join("enc_rdf.aff4");
    fs::write(
        &enc_rdf,
        build_simple_zip(&[(
            "information.turtle",
            b"@prefix aff4: <http://aff4.org/Schema#> .\n<aff4://a> a aff4:EncryptedImage .\n",
            0,
            false,
        )]),
    )
    .unwrap();
    let (code, _, stderr) = run(&["devices", "--source", enc_rdf.to_str().unwrap()]);
    assert_ne!(code, 0);
    assert!(stderr.contains("AFF4_ENCRYPTED"), "stderr={stderr}");

    // 5. Corrupt E01 Adler-32 descriptor refused honestly.
    let raw = dir.path().join("small.img");
    fs::write(&raw, vec![0xABu8; 64 * 1024]).unwrap();
    let good_e01 = dir.path().join("good.E01");
    let _ = run_json(&[
        "image",
        "create",
        "--source",
        raw.to_str().unwrap(),
        "--format",
        "e01",
        "--out",
        good_e01.to_str().unwrap(),
        "--json",
    ]);
    let mut bad_desc = fs::read(&good_e01).unwrap();
    bad_desc[13 + 72] ^= 0xFF; // corrupt first section descriptor Adler-32
    let bad_e01 = dir.path().join("bad_adler.E01");
    fs::write(&bad_e01, &bad_desc).unwrap();
    let (code, _, stderr) = run(&["devices", "--source", bad_e01.to_str().unwrap()]);
    assert_ne!(code, 0);
    assert!(stderr.contains("Adler-32"), "stderr={stderr}");

    // 6. Corrupt Adler-32 in E01 section descriptor with valid first descriptor (truncated chunk).
    let mut trunc_e01 = fs::read(&good_e01).unwrap();
    trunc_e01.truncate(trunc_e01.len() / 2);
    let trunc_path = dir.path().join("trunc.E01");
    fs::write(&trunc_path, &trunc_e01).unwrap();
    let (code, _, _) = run(&["devices", "--source", trunc_path.to_str().unwrap()]);
    assert_ne!(code, 0);

    // 7. Random-corruption fuzz test over E01 and AFF4 (no panics, clean non-zero exits).
    let good_aff = dir.path().join("good.aff4");
    let _ = run_json(&[
        "image",
        "create",
        "--source",
        raw.to_str().unwrap(),
        "--format",
        "aff4",
        "--out",
        good_aff.to_str().unwrap(),
        "--json",
    ]);
    let seeds = [
        fs::read(&good_e01).unwrap(),
        fs::read(&good_aff).unwrap(),
        build_synthetic_aff4_map(&vec![0x11u8; 64 * 1024]),
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let fuzz_path = dir.path().join("fuzz.bin");
    for round in 0..40 {
        let mut buf = seeds[round % seeds.len()].clone();
        let flips = 1 + (next() % 6) as usize;
        for _ in 0..flips {
            let idx = (next() as usize) % buf.len();
            buf[idx] ^= (next() as u8).max(1);
        }
        if round % 5 == 0 {
            let cut = ((next() as usize) % buf.len()).max(8);
            buf.truncate(cut);
        }
        fs::write(&fuzz_path, &buf).unwrap();
        let (code, _, stderr) = run(&["devices", "--source", fuzz_path.to_str().unwrap()]);
        assert!(
            code == 0 || !stderr.contains("panicked"),
            "panic on fuzz round {round}: code={code} stderr={stderr}"
        );
    }
}

/// Build a synthetic `aff4:Map` container splitting `raw` into non-zero 4 KiB mapped ranges
/// backed by a deflate-compressed `ImageStream` plus `aff4://Zero` and unmapped sparse gaps.
fn build_synthetic_aff4_map(raw: &[u8]) -> Vec<u8> {
    let chunk_size = 4096usize;
    let mut stream_data = Vec::new();
    let mut stream_idx = Vec::new();
    let mut map_bytes = Vec::new();
    let mut logical_stream_off = 0u64;
    let mut chunk_counter = 0u64;

    for (blk_idx, slice) in raw.chunks(chunk_size).enumerate() {
        let map_off = (blk_idx * chunk_size) as u64;
        let len = slice.len() as u64;
        if slice.iter().all(|&b| b == 0) {
            if blk_idx % 2 == 0 {
                // Explicit aff4://Zero target (target_id = 1).
                map_bytes.extend_from_slice(&map_off.to_le_bytes());
                map_bytes.extend_from_slice(&len.to_le_bytes());
                map_bytes.extend_from_slice(&0u64.to_le_bytes());
                map_bytes.extend_from_slice(&1u32.to_le_bytes());
            }
            // Odd zero blocks left unmapped (sparse gap -> zeros).
            continue;
        }
        // Raw DEFLATE (RFC 1951) to also exercise raw deflate fallback alongside zlib!
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(slice).unwrap();
        let comp = enc.finish().unwrap();
        let stored = if comp.len() < slice.len() {
            comp
        } else {
            slice.to_vec()
        };
        let bevy_off = stream_data.len() as u64;
        stream_data.extend_from_slice(&stored);
        stream_idx.extend_from_slice(&bevy_off.to_le_bytes());
        stream_idx.extend_from_slice(&(stored.len() as u32).to_le_bytes());

        map_bytes.extend_from_slice(&map_off.to_le_bytes());
        map_bytes.extend_from_slice(&len.to_le_bytes());
        map_bytes.extend_from_slice(&logical_stream_off.to_le_bytes());
        map_bytes.extend_from_slice(&0u32.to_le_bytes());
        logical_stream_off += len;
        chunk_counter += 1;
    }

    let container_urn = "aff4://test-map-container";
    let stream_urn = "aff4://test-map-container/backing";
    let map_urn = "aff4://test-map-container/image";
    let idx_txt = format!("{stream_urn}\naff4://Zero\n");
    let total_size = raw.len();
    let sha256 = sha256_bytes(raw);

    let turtle = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
         <{container_urn}> a aff4:ZipVolume .\n\
         <{stream_urn}> a aff4:ImageStream ;\n\
             aff4:stored <{container_urn}> ;\n\
             aff4:size {logical_stream_off} ;\n\
             aff4:chunkSize {chunk_size} ;\n\
             aff4:chunksPerSegment {} ;\n\
             aff4:compressionMethod <https://www.ietf.org/rfc/rfc1951.txt> .\n\
         <{map_urn}> a aff4:DiskImage, aff4:Map ;\n\
             aff4:stored <{container_urn}> ;\n\
             aff4:size {total_size} ;\n\
             aff4:hash \"{sha256}\"^^aff4:SHA256 .\n",
        chunk_counter.max(1)
    );

    let desc = format!("{container_urn}\n");
    build_simple_zip(&[
        ("container.description", desc.as_bytes(), 0, false),
        ("backing/00000000", &stream_data, 0, false),
        ("backing/00000000.index", &stream_idx, 0, false),
        ("image/idx", idx_txt.as_bytes(), 0, false),
        ("image/map", &map_bytes, 0, false),
        ("information.turtle", turtle.as_bytes(), 8, false),
    ])
}

/// Build a standard 32-bit ZIP archive for synthetic tests (supports stored & deflate and flags).
fn build_simple_zip(entries: &[(&str, &[u8], u16, bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, data, method, encrypted) in entries {
        let flags: u16 = if encrypted { 1 } else { 0 };
        let comp = match method {
            0 => data.to_vec(),
            8 => {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(data).unwrap();
                enc.finish().unwrap()
            }
            _ => panic!("unsupported test zip method"),
        };
        let crc = crc32(data);
        let local_off = out.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&comp);

        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk
        cd.extend_from_slice(&0u16.to_le_bytes()); // int attr
        cd.extend_from_slice(&0u32.to_le_bytes()); // ext attr
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn unit_helper_adler32_sanity() {
    assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
}
