//! End-to-end integration tests for `necrofs part resize` on full GPT disk images.
//!
//! Never touches real `/dev` devices, `mount`, `losetup`, `mkfs`, `hdiutil`, or `sudo`.

#[path = "common/containers.rs"]
mod containers;
#[path = "common/fat.rs"]
mod fat;
#[path = "common/mac.rs"]
mod mac;
#[path = "common/ntfs.rs"]
mod ntfs;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Command;

const MIB: u64 = 1 << 20;
const LINUX_GUID: [u8; 16] = [
    0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
];
const MSDATA_GUID: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];
const HFS_GUID: [u8; 16] = [
    0x00, 0x53, 0x46, 0x48, 0x00, 0x00, 0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac,
];
const APFS_GUID: [u8; 16] = [
    0xef, 0x57, 0x34, 0x7c, 0x00, 0x00, 0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac,
];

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

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sha256_file(path: &Path) -> String {
    sha256_bytes(&fs::read(path).expect("read file"))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(bytes);
    c.sum()
}

fn write_gpt_disk(path: &Path, disk_size: u64, parts: &[(u64, &[u8], [u8; 16], &str)]) {
    let mut f = File::create(path).expect("create disk");
    f.set_len(disk_size).expect("set disk size");
    for (start, bytes, _, _) in parts {
        f.seek(SeekFrom::Start(*start)).unwrap();
        f.write_all(bytes).unwrap();
    }
    let last_lba = disk_size / 512 - 1;
    let mut mbr = [0u8; 512];
    mbr[510..512].copy_from_slice(&[0x55, 0xaa]);
    mbr[446 + 4] = 0xee;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[446 + 12..446 + 16].copy_from_slice(&(last_lba.min(u32::MAX as u64) as u32).to_le_bytes());
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(&mbr).unwrap();

    let mut entries = vec![0u8; 128 * 128];
    for (i, (start, bytes, type_guid, name)) in parts.iter().enumerate() {
        let e = &mut entries[i * 128..(i + 1) * 128];
        e[0..16].copy_from_slice(type_guid);
        e[16] = (i + 1) as u8;
        let start_lba = start / 512;
        let len_secs = (bytes.len() as u64).div_ceil(512);
        let end_lba = start_lba + len_secs - 1;
        e[32..40].copy_from_slice(&start_lba.to_le_bytes());
        e[40..48].copy_from_slice(&end_lba.to_le_bytes());
        for (j, unit) in name.encode_utf16().take(36).enumerate() {
            e[56 + j * 2..58 + j * 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
    let entries_crc = crc32(&entries);
    for (hdr_lba, alt_lba, table_lba) in [(1u64, last_lba, 2u64), (last_lba, 1u64, last_lba - 32)] {
        let mut h = [0u8; 512];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&hdr_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&(last_lba - 33).to_le_bytes());
        h[56..72].copy_from_slice(&[0x42; 16]);
        h[72..80].copy_from_slice(&table_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let sum = crc32(&h[..92]);
        h[16..20].copy_from_slice(&sum.to_le_bytes());
        f.seek(SeekFrom::Start(hdr_lba * 512)).unwrap();
        f.write_all(&h).unwrap();
        f.seek(SeekFrom::Start(table_lba * 512)).unwrap();
        f.write_all(&entries).unwrap();
    }
    f.sync_all().unwrap();
}

fn read_gpt_part_bounds(path: &Path, part_num: usize) -> (u64, u64) {
    let mut f = File::open(path).unwrap();
    let size = f.metadata().unwrap().len();
    let last_lba = size / 512 - 1;
    // Verify both primary and backup GPT header & entry CRCs.
    let mut entries = vec![0u8; 128 * 128];
    for (hdr_lba, alt_lba) in [(1u64, last_lba), (last_lba, 1u64)] {
        let mut h = [0u8; 512];
        f.seek(SeekFrom::Start(hdr_lba * 512)).unwrap();
        f.read_exact(&mut h).unwrap();
        assert_eq!(&h[0..8], b"EFI PART", "GPT sig at {hdr_lba}");
        assert_eq!(
            u64::from_le_bytes(h[32..40].try_into().unwrap()),
            alt_lba,
            "alt_lba at {hdr_lba}"
        );
        let stored_crc = u32::from_le_bytes(h[16..20].try_into().unwrap());
        let mut zeroed = h[..92].to_vec();
        zeroed[16..20].fill(0);
        assert_eq!(crc32(&zeroed), stored_crc, "GPT hdr CRC at {hdr_lba}");
        let table_lba = u64::from_le_bytes(h[72..80].try_into().unwrap());
        let stored_ecrc = u32::from_le_bytes(h[88..92].try_into().unwrap());
        f.seek(SeekFrom::Start(table_lba * 512)).unwrap();
        f.read_exact(&mut entries).unwrap();
        assert_eq!(crc32(&entries), stored_ecrc, "GPT entries CRC at {hdr_lba}");
    }
    let e = &entries[(part_num - 1) * 128..part_num * 128];
    let start_lba = u64::from_le_bytes(e[32..40].try_into().unwrap());
    let end_lba = u64::from_le_bytes(e[40..48].try_into().unwrap());
    (start_lba * 512, (end_lba - start_lba + 1) * 512)
}

fn live_tree_hashes(disk: &Path, partition: &str) -> BTreeMap<String, (u64, String)> {
    let (code, stdout, stderr) = run(&[
        "inspect",
        "--source",
        disk.to_str().unwrap(),
        "--partition",
        partition,
        "--live-tree",
        "--json",
    ]);
    assert_eq!(code, 0, "inspect failed:\nstdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    let mut out = BTreeMap::new();
    for row in rep["live_tree"].as_array().expect("live_tree array") {
        let kind = row["kind"].as_str().unwrap_or("");
        if kind == "dir" || kind == "directory" {
            continue;
        }
        if let Some(sha) = row["sha256"].as_str() {
            let path = row["path"].as_str().unwrap().to_owned();
            let size = row["size"].as_u64().unwrap_or(0);
            out.insert(path, (size, sha.to_owned()));
        }
    }
    out
}

fn verify_fsck(tool: &str, disk: &Path, part_num: usize, label: &str) {
    if !Path::new(tool).exists() {
        return;
    }
    let (offset, len) = read_gpt_part_bounds(disk, part_num);
    let tmp = tempfile::tempdir().unwrap();
    let slice = tmp.path().join("part.img");
    let mut src = File::open(disk).unwrap();
    src.seek(SeekFrom::Start(offset)).unwrap();
    let mut dst = File::create(&slice).unwrap();
    std::io::copy(&mut src.take(len), &mut dst).unwrap();
    dst.sync_all().unwrap();
    let out = Command::new(tool).arg("-n").arg(&slice).output().unwrap();
    assert!(
        out.status.success(),
        "{tool} -n failed for {label} (status={:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_fat32_gpt_tail_shrink_grow_fsck_and_out_image() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("fat32.img");
    let out_img = dir.path().join("fat32_copy.img");

    let mut f = fat::Fat::new(32);
    let data_start_bytes = (f.reserved + f.fats * f.fat_sectors) * f.sector;
    let head_data = fat::pattern(1200, 11);
    let tail_data = fat::pattern(1500, 22);
    let straddle_data = fat::pattern(1400, 33);
    let nested_data = fat::pattern(900, 44);

    f.file(
        fat::Dir::Root,
        Some("head.txt"),
        b"HEAD    TXT",
        &head_data,
        false,
    );
    // Tail file near rear 99% of FAT32 clusters (total clusters = 65,600).
    let tail_c = [65_580u32, 65_581, 65_582];
    f.chain(&tail_c);
    f.write(&tail_c, &tail_data);
    f.entry(
        fat::Dir::Root,
        Some("tail_data.bin"),
        b"TAIL_D~1BIN",
        0x20,
        tail_c[0],
        tail_data.len() as u32,
    );
    // Straddling fragmented file crossing shrink boundary (new_clusters = 65,532).
    let straddle_c = [10u32, 65_560, 12];
    f.chain(&straddle_c);
    f.write(&straddle_c, &straddle_data);
    f.entry(
        fat::Dir::Root,
        Some("straddle.dat"),
        b"STRADD~1DAT",
        0x20,
        straddle_c[0],
        straddle_data.len() as u32,
    );
    // Tail subdirectory + tail file.
    let sub_c = [65_590u32];
    f.chain(&sub_c);
    f.entry(
        fat::Dir::Root,
        Some("taildir"),
        b"TAILDIR    ",
        0x10,
        sub_c[0],
        0,
    );
    let sub_off = f.cluster_offset(sub_c[0]);
    let mut dot = [0u8; 32];
    dot[0..11].copy_from_slice(b".          ");
    dot[11] = 0x10;
    dot[20..22].copy_from_slice(&((sub_c[0] >> 16) as u16).to_le_bytes());
    dot[26..28].copy_from_slice(&(sub_c[0] as u16).to_le_bytes());
    f.img[sub_off..sub_off + 32].copy_from_slice(&dot);
    let mut dotdot = [0u8; 32];
    dotdot[0..11].copy_from_slice(b"..         ");
    dotdot[11] = 0x10;
    f.img[sub_off + 32..sub_off + 64].copy_from_slice(&dotdot);
    let deep_c = [65_591u32, 65_592];
    f.chain(&deep_c);
    f.write(&deep_c, &nested_data);
    let mut deep = [0u8; 32];
    deep[0..11].copy_from_slice(b"DEEP    BIN");
    deep[11] = 0x20;
    deep[20..22].copy_from_slice(&((deep_c[0] >> 16) as u16).to_le_bytes());
    deep[26..28].copy_from_slice(&(deep_c[0] as u16).to_le_bytes());
    deep[28..32].copy_from_slice(&(nested_data.len() as u32).to_le_bytes());
    f.img[sub_off + 64..sub_off + 96].copy_from_slice(&deep);
    // Add matching volume label entry in root dir and initialize FSInfo accurately so fsck.vfat -n passes.
    f.entry(fat::Dir::Root, None, b"TESTVOL    ", 0x08, 0, 0);
    let s = f.sector;
    f.img[s + 488..s + 492].copy_from_slice(&65_584u32.to_le_bytes());
    f.img[s + 492..s + 496].copy_from_slice(&10u32.to_le_bytes());

    let orig_part_len = f.img.len() as u64;
    let disk_size = 40 * MIB;
    write_gpt_disk(&img, disk_size, &[(MIB, &f.img, MSDATA_GUID, "FAT32")]);
    verify_fsck("/sbin/fsck.vfat", &img, 1, "fat32 original");

    let expected_hashes = live_tree_hashes(&img, "1");
    assert_eq!(expected_hashes.len(), 4);

    let shrunk_bytes = (data_start_bytes as u64) + 65_532u64 * 512;
    let shrunk_s = shrunk_bytes.to_string();
    let img_s = img.to_str().unwrap();
    let out_s = out_img.to_str().unwrap();
    let orig_sha = sha256_file(&img);

    // 1. Default --dry-run reports tail relocation and writes 0 bytes.
    let (code, stdout, stderr) = run(&[
        "part",
        "resize",
        "--source",
        img_s,
        "--partition",
        "1",
        "--size",
        &shrunk_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let dry: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(dry["mode"], "dry_run");
    assert_eq!(dry["written"], false);
    assert_eq!(dry["bytes_written"], 0);
    assert_eq!(dry["kernel_notified"], false);
    assert!(
        dry["resize_plan"]["relocated_units"].as_u64().unwrap() >= 7,
        "{dry}"
    );
    assert_eq!(sha256_file(&img), orig_sha);

    // 2. --out-image keeps --source SHA-256 100% identical.
    let (code, stdout, stderr) = run(&[
        "part",
        "resize",
        "--source",
        img_s,
        "--partition",
        "1",
        "--size",
        &shrunk_s,
        "--out-image",
        out_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let copy_rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(copy_rep["mode"], "out_image");
    assert_eq!(copy_rep["source_modified"], false);
    assert_eq!(copy_rep["kernel_notified"], false);
    assert_eq!(sha256_file(&img), orig_sha);
    let (_, copy_part_len) = read_gpt_part_bounds(&out_img, 1);
    assert_eq!(copy_part_len, shrunk_bytes);
    assert_eq!(live_tree_hashes(&out_img, "1"), expected_hashes);
    verify_fsck("/sbin/fsck.vfat", &out_img, 1, "fat32 out-image shrunk");

    // 3. In-place shrink with double confirmation.
    let (code, stdout, stderr) = run(&[
        "part",
        "resize",
        "--source",
        img_s,
        "--partition",
        "1",
        "--size",
        &shrunk_s,
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["mode"], "written");
    assert_eq!(rep["kernel_notified"], false);
    assert!(
        rep["notice"].as_str().unwrap().contains("not notified"),
        "{rep}"
    );
    let backup_path = rep["backup_path"].as_str().unwrap();
    assert!(Path::new(backup_path).exists());
    let (_, shrunk_part_len) = read_gpt_part_bounds(&img, 1);
    assert_eq!(shrunk_part_len, shrunk_bytes);
    assert_eq!(live_tree_hashes(&img, "1"), expected_hashes);
    verify_fsck("/sbin/fsck.vfat", &img, 1, "fat32 shrunk");

    // Verify full scan + dump reads identical file bytes from the shrunk partition.
    let cat = dir.path().join("fat32.sqlite");
    let dump_dir = dir.path().join("fat32_dump");
    let (code, stdout, stderr) = run(&[
        "scan",
        "--source",
        img_s,
        "--partition",
        "1",
        "--catalog",
        cat.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "scan failed: stdout={stdout}\nstderr={stderr}");
    let (code, stdout, stderr) = run(&[
        "dump",
        "--source",
        img_s,
        "--partition",
        "1",
        "--catalog",
        cat.to_str().unwrap(),
        "--target",
        dump_dir.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "dump failed: stdout={stdout}\nstderr={stderr}");
    let manifest: Value =
        serde_json::from_slice(&fs::read(dump_dir.join("manifest.json")).unwrap()).unwrap();
    let find_dumped = |suffix: &str| {
        let entry = manifest["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| {
                r["output"]
                    .as_str()
                    .is_some_and(|p| p.to_ascii_lowercase().ends_with(suffix))
            })
            .unwrap_or_else(|| panic!("missing {suffix} in {manifest}"));
        dump_dir.join(entry["output"].as_str().unwrap())
    };
    assert_eq!(
        sha256_file(&find_dumped("/tail_data.bin")),
        sha256_bytes(&tail_data)
    );
    assert_eq!(
        sha256_file(&find_dumped("/straddle.dat")),
        sha256_bytes(&straddle_data)
    );
    assert_eq!(
        sha256_file(&find_dumped("/taildir/deep.bin")),
        sha256_bytes(&nested_data)
    );

    // 4. Grow with --size max (capped by FAT table capacity).
    let (code, stdout, stderr) = run(&[
        "part",
        "resize",
        "--source",
        img_s,
        "--partition",
        "1",
        "--size",
        "max",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "grow stdout={stdout}\nstderr={stderr}");
    let (_, grown_part_len) = read_gpt_part_bounds(&img, 1);
    assert!(grown_part_len >= orig_part_len);
    assert_eq!(live_tree_hashes(&img, "1"), expected_hashes);
    verify_fsck("/sbin/fsck.vfat", &img, 1, "fat32 grown max");
}

#[test]
fn cli_exfat_gpt_tail_shrink_grow_and_fsck() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("exfat.img");

    let mut x = fat::ExFat::new(); // 1024 clusters * 4096 B
    let head_a = fat::pattern(4200, 10);
    let tail_nfc = fat::pattern(3 * 4096, 20);
    let straddle = fat::pattern(2 * 4096 + 50, 30);
    let nested = fat::pattern(4096 + 77, 40);

    // Pin alternating head clusters so head free slots are fragmented (NoFatChain conversion!).
    let place_ex_file = |x: &mut fat::ExFat,
                         dir: u32,
                         name: &str,
                         data: &[u8],
                         clusters: &[u32],
                         contiguous: bool| {
        for &c in clusters {
            x.mark(c, true);
        }
        if !contiguous {
            for (i, &c) in clusters.iter().enumerate() {
                let next = clusters.get(i + 1).copied().unwrap_or(0xffff_ffff);
                x.set_fat(c, next);
            }
        }
        for (i, chunk) in data.chunks(x.cluster).enumerate() {
            let at = x.cluster_offset(clusters[i]);
            x.img[at..at + chunk.len()].copy_from_slice(chunk);
        }
        x.set(dir, name, 0x20, clusters, data.len(), contiguous);
    };
    place_ex_file(&mut x, 4, "head_a.bin", &head_a, &[5, 7], false);
    for i in 0..8u32 {
        place_ex_file(
            &mut x,
            4,
            &format!("pin_{i}.dat"),
            &fat::pattern(400, i as u8 + 50),
            &[9 + i * 2],
            true,
        );
    }
    place_ex_file(
        &mut x,
        4,
        "tail_contiguous.bin",
        &tail_nfc,
        &[900, 901, 902],
        true, // NoFatChain!
    );
    place_ex_file(&mut x, 4, "straddle.dat", &straddle, &[24, 910, 911], false);
    x.mark(920, true);
    x.set(4, "TailDir", 0x10, &[920], x.cluster, true);
    place_ex_file(&mut x, 920, "nested.txt", &nested, &[921, 922], true);
    x.seal_boot();

    let orig_part_len = x.img.len() as u64;
    let disk_size = 8 * MIB;
    write_gpt_disk(&img, disk_size, &[(MIB, &x.img, MSDATA_GUID, "EXFAT")]);
    verify_fsck("/sbin/fsck.exfat", &img, 1, "exfat original");

    let expected_hashes = live_tree_hashes(&img, "1");
    let shrunk_bytes = (x.heap as u64) + 128 * 4096;
    let shrunk_s = shrunk_bytes.to_string();
    let img_s = img.to_str().unwrap();

    // Shrink with tail relocation.
    let (code, stdout, stderr) = run(&[
        "part",
        "resize",
        "--source",
        img_s,
        "--partition",
        "1",
        "--size",
        &shrunk_s,
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["kernel_notified"], false);
    assert!(
        rep["resize_plan"]["relocated_units"].as_u64().unwrap() >= 8,
        "{rep}"
    );
    let (_, part_len) = read_gpt_part_bounds(&img, 1);
    assert_eq!(part_len, shrunk_bytes);
    assert_eq!(live_tree_hashes(&img, "1"), expected_hashes);
    verify_fsck("/sbin/fsck.exfat", &img, 1, "exfat shrunk");

    // Grow back to max.
    let (code, stdout, stderr) = run(&[
        "part",
        "resize",
        "--source",
        img_s,
        "--partition",
        "1",
        "--size",
        "max",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "grow stdout={stdout}\nstderr={stderr}");
    let (_, grown_len) = read_gpt_part_bounds(&img, 1);
    assert!(grown_len >= orig_part_len);
    assert_eq!(live_tree_hashes(&img, "1"), expected_hashes);
    verify_fsck("/sbin/fsck.exfat", &img, 1, "exfat grown max");
}

#[test]
fn cli_ext4_gpt_tail_shrink_grow_and_e2fsck() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("ext4_f2.img");
    let packed = File::open(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/images/F2/before.img.zst"),
    )
    .unwrap();
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(packed).unwrap();
    let mut f2_raw = Vec::new();
    decoder.read_to_end(&mut f2_raw).unwrap();
    assert_eq!(f2_raw.len() as u64, 64 * MIB);

    let disk_size = 80 * MIB;
    write_gpt_disk(&img, disk_size, &[(MIB, &f2_raw, LINUX_GUID, "ext4-f2")]);
    verify_fsck("/sbin/e2fsck", &img, 1, "ext4 original");
    let expected_hashes = live_tree_hashes(&img, "1");
    let img_s = img.to_str().unwrap();

    // Shrink 64 MiB -> 32 MiB (drops tail block groups 4..8 and backup superblocks 5 & 7).
    let (code, stdout, stderr) = run(&[
        "part",
        "resize",
        "--source",
        img_s,
        "--partition",
        "1",
        "--size",
        "32MiB",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["kernel_notified"], false);
    assert_eq!(rep["resize_plan"]["direction"], "shrink");
    let (_, part_len) = read_gpt_part_bounds(&img, 1);
    assert_eq!(part_len, 32 * MIB);
    assert_eq!(live_tree_hashes(&img, "1"), expected_hashes);
    verify_fsck("/sbin/e2fsck", &img, 1, "ext4 shrunk 32MiB");

    // Grow 32 MiB -> 48 MiB (adds groups 4 & 5 including backup superblock in group 5).
    let (code, stdout, stderr) = run(&[
        "part",
        "resize",
        "--source",
        img_s,
        "--partition",
        "1",
        "--size",
        "48MiB",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "grow stdout={stdout}\nstderr={stderr}");
    let (_, grown_len) = read_gpt_part_bounds(&img, 1);
    assert_eq!(grown_len, 48 * MIB);
    assert_eq!(live_tree_hashes(&img, "1"), expected_hashes);
    verify_fsck("/sbin/e2fsck", &img, 1, "ext4 grown 48MiB");
}

#[test]
fn cli_ntfs_and_hfs_plus_gpt_shrink_and_grow() {
    let dir = tempfile::tempdir().unwrap();

    // --- NTFS ---
    let ntfs_img = dir.path().join("ntfs.img");
    let mut nb = ntfs::NtfsBuilder::with_layout("RESIZE", 512, 64, false);
    let head_bytes = ntfs::pattern(4096 + 17, 11);
    let tail_bytes = ntfs::pattern(2 * 4096 + 33, 22);
    let ads_main = ntfs::pattern(250, 33);
    let ads_secret = ntfs::pattern(180, 44);
    nb.add_non_resident_file(5, "head.bin", &head_bytes, 1);
    // Place tail.bin in rear 80%+ clusters while keeping $LogFile/$Bitmap in head clusters.
    let saved_cursor = nb.set_next_free_cluster(420);
    let (_, tail_allocs) = nb.add_non_resident_file(5, "tail.bin", &tail_bytes, 2);
    nb.set_next_free_cluster(saved_cursor);
    assert!(
        tail_allocs.iter().all(|&(lcn, _)| lcn >= 256),
        "tail.bin should sit past shrink boundary: {tail_allocs:?}"
    );
    nb.add_file_with_ads(5, "notes.txt", &ads_main, "secret", &ads_secret);
    let ntfs_raw = nb.finish();
    let ntfs_disk_len = 4 * MIB;
    write_gpt_disk(
        &ntfs_img,
        ntfs_disk_len,
        &[(MIB, &ntfs_raw, MSDATA_GUID, "NTFS")],
    );
    let ntfs_expected = live_tree_hashes(&ntfs_img, "1");
    let ntfs_s = ntfs_img.to_str().unwrap();

    // Shrink 2 MiB -> 1 MiB (relocates tail.bin + ADS stream).
    let (code, stdout, stderr) = run(&[
        "part",
        "resize",
        "--source",
        ntfs_s,
        "--partition",
        "1",
        "--size",
        "1MiB",
        "--allow-write",
        "--i-understand-this-erases",
        ntfs_s,
        "--json",
    ]);
    assert_eq!(code, 0, "ntfs shrink stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        rep["resize_plan"]["relocated_units"].as_u64().unwrap() >= 3,
        "{rep}"
    );
    let (ntfs_off, ntfs_len) = read_gpt_part_bounds(&ntfs_img, 1);
    assert_eq!(ntfs_len, MIB);
    // Verify Backup Boot Sector sits at the exact new last sector.
    let raw_after = fs::read(&ntfs_img).unwrap();
    let p_boot = &raw_after[ntfs_off as usize..ntfs_off as usize + 512];
    let b_boot = &raw_after[(ntfs_off + ntfs_len - 512) as usize..(ntfs_off + ntfs_len) as usize];
    assert_eq!(p_boot, b_boot, "NTFS backup boot sector mismatch");
    assert_eq!(live_tree_hashes(&ntfs_img, "1"), ntfs_expected);

    // Grow 1 MiB -> 2 MiB.
    let (code, stdout, stderr) = run(&[
        "part",
        "resize",
        "--source",
        ntfs_s,
        "--partition",
        "1",
        "--size",
        "2MiB",
        "--allow-write",
        "--i-understand-this-erases",
        ntfs_s,
        "--json",
    ]);
    assert_eq!(code, 0, "ntfs grow stdout={stdout}\nstderr={stderr}");
    let (_, ntfs_grown_len) = read_gpt_part_bounds(&ntfs_img, 1);
    assert_eq!(ntfs_grown_len, 2 * MIB);
    assert_eq!(live_tree_hashes(&ntfs_img, "1"), ntfs_expected);

    // --- HFS+ ---
    let hfs_img = dir.path().join("hfs.img");
    let hfs_fx = mac::build_hfs_image(false, false, false, false);
    let hfs_disk_len = 4 * MIB;
    write_gpt_disk(
        &hfs_img,
        hfs_disk_len,
        &[(MIB, &hfs_fx.bytes, HFS_GUID, "HFSPlus")],
    );
    let hfs_expected = live_tree_hashes(&hfs_img, "1");
    let hfs_s = hfs_img.to_str().unwrap();

    // Shrink 512 KiB -> 256 KiB (moves Alternate Volume Header to new_end - 1024).
    let (code, stdout, stderr) = run(&[
        "part",
        "resize",
        "--source",
        hfs_s,
        "--partition",
        "1",
        "--size",
        "256KiB",
        "--allow-write",
        "--i-understand-this-erases",
        hfs_s,
        "--json",
    ]);
    assert_eq!(code, 0, "hfs shrink stdout={stdout}\nstderr={stderr}");
    let (hfs_off, hfs_len) = read_gpt_part_bounds(&hfs_img, 1);
    assert_eq!(hfs_len, 256 * 1024);
    let hfs_bytes = fs::read(&hfs_img).unwrap();
    let avh_at = (hfs_off + hfs_len - 1024) as usize;
    assert_eq!(&hfs_bytes[avh_at..avh_at + 2], b"H+", "HFS+ Alt VH moved");
    assert_eq!(live_tree_hashes(&hfs_img, "1"), hfs_expected);

    // Grow 256 KiB -> 512 KiB.
    let (code, stdout, stderr) = run(&[
        "part",
        "resize",
        "--source",
        hfs_s,
        "--partition",
        "1",
        "--size",
        "512KiB",
        "--allow-write",
        "--i-understand-this-erases",
        hfs_s,
        "--json",
    ]);
    assert_eq!(code, 0, "hfs grow stdout={stdout}\nstderr={stderr}");
    let (_, hfs_grown_len) = read_gpt_part_bounds(&hfs_img, 1);
    assert_eq!(hfs_grown_len, 512 * 1024);
    assert_eq!(live_tree_hashes(&hfs_img, "1"), hfs_expected);
}

#[test]
fn cli_resize_safety_gates_and_honest_refusals() {
    let dir = tempfile::tempdir().unwrap();

    // 1. FAT32 safety gates + overlapping partition + insufficient space.
    let mut f1 = fat::Fat::new(32);
    f1.file(
        fat::Dir::Root,
        Some("keep.txt"),
        b"KEEP    TXT",
        &fat::pattern(2048, 7),
        false,
    );
    let f1_len = f1.img.len() as u64;
    let f2 = fat::Fat::new(16);
    let p1_start = MIB;
    let p2_start = (p1_start + f1_len).next_multiple_of(MIB);
    let disk_path = dir.path().join("safety.img");
    write_gpt_disk(
        &disk_path,
        p2_start + f2.img.len() as u64 + MIB,
        &[
            (p1_start, &f1.img, MSDATA_GUID, "P1"),
            (p2_start, &f2.img, MSDATA_GUID, "P2"),
        ],
    );
    let orig_sha = sha256_file(&disk_path);
    let dp = disk_path.to_str().unwrap();

    // Single flag refused (exit 22, 0 bytes).
    let (code, _, _) = run(&[
        "part",
        "resize",
        "--source",
        dp,
        "--partition",
        "1",
        "--size",
        "32MiB",
        "--allow-write",
    ]);
    assert_eq!(code, 22);
    assert_eq!(sha256_file(&disk_path), orig_sha);

    // Mismatched confirmation refused (exit 22, 0 bytes).
    let (code, _, _) = run(&[
        "part",
        "resize",
        "--source",
        dp,
        "--partition",
        "1",
        "--size",
        "32MiB",
        "--allow-write",
        "--i-understand-this-erases",
        "wrong.img",
    ]);
    assert_eq!(code, 22);
    assert_eq!(sha256_file(&disk_path), orig_sha);

    // --agent write refused (exit 22, HUMAN_REQUIRED, 0 bytes).
    let (code, stdout, _) = run(&[
        "--agent",
        "part",
        "resize",
        "--source",
        dp,
        "--partition",
        "1",
        "--size",
        "32MiB",
        "--allow-write",
        "--i-understand-this-erases",
        dp,
    ]);
    assert_eq!(code, 22);
    assert!(stdout.contains("HUMAN_REQUIRED"), "{stdout}");
    assert_eq!(sha256_file(&disk_path), orig_sha);

    // --agent --dry-run allowed (exit 0, 0 bytes).
    let (code, stdout, _) = run(&[
        "--agent",
        "part",
        "resize",
        "--source",
        dp,
        "--partition",
        "1",
        "--size",
        "min",
        "--dry-run",
    ]);
    assert_eq!(code, 0, "{stdout}");
    assert_eq!(sha256_file(&disk_path), orig_sha);

    // OVERLAPPING_PARTITION (growing past P2).
    let (code, _, stderr) = run(&[
        "part",
        "resize",
        "--source",
        dp,
        "--partition",
        "1",
        "--size",
        "60MiB",
        "--dry-run",
    ]);
    assert_eq!(code, 20, "stderr={stderr}");
    assert!(stderr.contains("OVERLAPPING_PARTITION"), "{stderr}");
    assert_eq!(sha256_file(&disk_path), orig_sha);

    // INSUFFICIENT_SPACE / FAT_TYPE_BOUNDARY (shrinking far below occupied/minimum size).
    let (code, _, stderr) = run(&[
        "part",
        "resize",
        "--source",
        dp,
        "--partition",
        "1",
        "--size",
        "1MiB",
        "--dry-run",
    ]);
    assert_eq!(code, 20, "stderr={stderr}");
    assert!(
        stderr.contains("INSUFFICIENT_SPACE") || stderr.contains("FAT_TYPE_BOUNDARY"),
        "{stderr}"
    );
    assert_eq!(sha256_file(&disk_path), orig_sha);

    // 2. DIRTY_FILESYSTEM refusal (FAT32 FAT[1] clean-shutdown bit cleared).
    let mut dirty = fat::Fat::new(32);
    dirty.set_fat(0, 1, 0x07ff_ffff);
    dirty.set_fat(1, 1, 0x07ff_ffff);
    let dirty_path = dir.path().join("dirty.img");
    write_gpt_disk(
        &dirty_path,
        40 * MIB,
        &[(MIB, &dirty.img, MSDATA_GUID, "DIRTY")],
    );
    let dirty_sha = sha256_file(&dirty_path);
    let (code, _, stderr) = run(&[
        "part",
        "resize",
        "--source",
        dirty_path.to_str().unwrap(),
        "--partition",
        "1",
        "--size",
        "32MiB",
        "--dry-run",
    ]);
    assert_eq!(code, 20, "stderr={stderr}");
    assert!(stderr.contains("DIRTY_FILESYSTEM"), "{stderr}");
    assert_eq!(sha256_file(&dirty_path), dirty_sha);

    // 3. APFS_RESIZE_UNSUPPORTED refusal.
    let apfs_fx = mac::build_apfs_image(false);
    let apfs_path = dir.path().join("apfs.img");
    write_gpt_disk(
        &apfs_path,
        4 * MIB,
        &[(MIB, &apfs_fx.bytes, APFS_GUID, "APFS")],
    );
    let apfs_sha = sha256_file(&apfs_path);
    let (code, _, stderr) = run(&[
        "part",
        "resize",
        "--source",
        apfs_path.to_str().unwrap(),
        "--partition",
        "1",
        "--size",
        "2MiB",
        "--dry-run",
    ]);
    assert_eq!(code, 20, "stderr={stderr}");
    assert!(stderr.contains("APFS_RESIZE_UNSUPPORTED"), "{stderr}");
    assert!(stderr.contains("diskutil apfs resizeContainer"), "{stderr}");
    assert_eq!(sha256_file(&apfs_path), apfs_sha);

    // 4. READONLY_CONTAINER refusal on .qcow2.
    let qcow2 = dir.path().join("disk.qcow2");
    let raw_small = vec![0u8; 2 * MIB as usize];
    fs::write(
        &qcow2,
        containers::build_qcow2(&raw_small, 16, 3, false, false),
    )
    .unwrap();
    let qcow_sha = sha256_file(&qcow2);
    let (code, _, stderr) = run(&[
        "part",
        "resize",
        "--source",
        qcow2.to_str().unwrap(),
        "--partition",
        "1",
        "--size",
        "32KiB",
        "--dry-run",
    ]);
    assert_eq!(code, 20, "stderr={stderr}");
    assert!(stderr.contains("READONLY_CONTAINER"), "{stderr}");
    assert_eq!(sha256_file(&qcow2), qcow_sha);
}
