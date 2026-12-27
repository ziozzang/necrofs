//! End-to-end integration tests for `necrofs fs put / mkdir / rm` across FAT16, FAT32, exFAT,
//! and Ext4 (including a disposable copy of the real kernel `F1/before.img.zst` fixture).
//!
//! Verifies:
//! - `put`, `mkdir`, `rm`, `--overwrite`, `--out-image`, and `--partition`
//! - Korean UTF-16 LFN on FAT32 and exFAT, plus Korean UTF-8 on Ext4
//! - Directory cluster/block expansion and fragmented allocation (exFAT FAT chain, Ext4 depth-1 extent tree)
//! - Round-trip read-back via `necrofs scan` + `necrofs dump` with 100% SHA-256 match
//! - Real OS checkers: `/sbin/fsck.vfat -n`, `/sbin/fsck.exfat -n`, and `/sbin/e2fsck -fn` EXIT 0
//! - All safety gates (`--dry-run`, single-flag, `--agent`, `DIRTY_FILESYSTEM`, `FS_WRITE_UNSUPPORTED`,
//!   `READONLY_CONTAINER`, `INSUFFICIENT_SPACE`, unsupported Ext4 features, htree dir)
//!
//! Never touches real `/dev`, `mount`, `losetup`, `mkfs`, or `sudo`.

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
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

const MIB: u64 = 1 << 20;
const MSDATA_GUID: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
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

fn assert_fsck_ok(tool: &str, args: &[&str], img: &Path, label: &str) {
    assert!(
        Path::new(tool).exists(),
        "required OS checker {tool} is missing for {label}"
    );
    let out = Command::new(tool)
        .args(args)
        .arg(img)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {tool}: {e}"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "{tool} failed on {label} (exit={:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
}

fn decode_f1_before(out_path: &Path) {
    let zst_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/images/F1/before.img.zst");
    let data = fs::read(&zst_path).expect("read F1/before.img.zst");
    let mut decoder =
        ruzstd::decoding::StreamingDecoder::new(data.as_slice()).expect("zstd decoder");
    let mut out = File::create(out_path).expect("create decoded F1");
    std::io::copy(&mut decoder, &mut out).expect("decode F1");
    out.sync_all().expect("sync F1");
}

fn dump_and_collect_hashes(
    img: &Path,
    extra_args: &[&str],
    work: &Path,
    tag: &str,
) -> BTreeMap<String, String> {
    let catalog = work.join(format!("{tag}.sqlite"));
    let out_dir = work.join(format!("{tag}_dump"));
    let mut scan_args = vec![
        "scan",
        "--source",
        img.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--json",
    ];
    scan_args.extend_from_slice(extra_args);
    let (code, stdout, stderr) = run(&scan_args);
    assert_eq!(code, 0, "scan failed ({tag}):\n{stdout}\n{stderr}");

    let mut dump_args = vec![
        "dump",
        "--source",
        img.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        out_dir.to_str().unwrap(),
    ];
    dump_args.extend_from_slice(extra_args);
    let (code, stdout, stderr) = run(&dump_args);
    assert_eq!(code, 0, "dump failed ({tag}):\n{stdout}\n{stderr}");

    let manifest_bytes = fs::read(out_dir.join("manifest.json")).expect("read manifest.json");
    let manifest: Value = serde_json::from_slice(&manifest_bytes).expect("parse manifest.json");
    let mut map = BTreeMap::new();
    let entries = manifest["files"]
        .as_array()
        .or_else(|| manifest.as_array())
        .expect("manifest entries array");
    for entry in entries {
        if entry["kind"].as_str() != Some("LIVE") {
            continue;
        }
        if let (Some(orig), Some(saved)) = (
            entry["path"].as_str(),
            entry["recovered_path"]
                .as_str()
                .or_else(|| entry["output_path"].as_str()),
        ) {
            let full_path = if Path::new(saved).is_absolute() {
                PathBuf::from(saved)
            } else {
                out_dir.join(saved)
            };
            let h = sha256_file(&full_path);
            map.insert(orig.to_owned(), h);
        } else if let (Some(orig), Some(h)) = (
            entry["path"].as_str(),
            entry["output_sha256"]
                .as_str()
                .or_else(|| entry["content_sha256"].as_str()),
        ) {
            map.insert(orig.to_owned(), h.to_owned());
        }
    }
    map
}

fn find_hash_by_suffix(hashes: &BTreeMap<String, String>, expected_name: &str) -> Option<String> {
    if let Some((_, v)) = hashes.iter().find(|(k, _)| k.ends_with(expected_name)) {
        return Some(v.clone());
    }
    // `necrofs` escapes non-ASCII UTF-8 bytes as `%XX`.
    let mut escaped = String::new();
    for b in expected_name.as_bytes() {
        if (0x20..0x7f).contains(b) && *b != b'%' {
            escaped.push(char::from(*b));
        } else {
            escaped.push_str(&format!("%{b:02X}"));
        }
    }
    hashes
        .iter()
        .find(|(k, _)| k.ends_with(&escaped))
        .map(|(_, v)| v.clone())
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
    let mut c = flate2::Crc::new();
    c.update(&entries);
    let entries_crc = c.sum();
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
        let mut hc = flate2::Crc::new();
        hc.update(&h[..92]);
        h[16..20].copy_from_slice(&hc.sum().to_le_bytes());
        f.seek(SeekFrom::Start(hdr_lba * 512)).unwrap();
        f.write_all(&h).unwrap();
        f.seek(SeekFrom::Start(table_lba * 512)).unwrap();
        f.write_all(&entries).unwrap();
    }
    f.sync_all().unwrap();
}

fn make_clean_fat(bits: u8) -> fat::Fat {
    let mut f = fat::Fat::new(bits);
    if bits == 32 {
        f.img[71..82].copy_from_slice(b"NO NAME    ");
        let s = f.sector;
        let boot: Vec<u8> = f.img[..s].to_vec();
        f.img[6 * s..7 * s].copy_from_slice(&boot);
        // Mirror valid FSInfo at primary sector 1 and backup sector 7 so fsck.vfat -n stays clean.
        f.img[s + 488..s + 492].copy_from_slice(&(f.clusters - 4).to_le_bytes());
        f.img[s + 492..s + 496].copy_from_slice(&6u32.to_le_bytes());
        let fsi: Vec<u8> = f.img[s..2 * s].to_vec();
        f.img[7 * s..8 * s].copy_from_slice(&fsi);
    } else {
        f.img[43..54].copy_from_slice(b"NO NAME    ");
    }
    f
}

#[test]
fn fat16_put_mkdir_overwrite_rm_and_out_image() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("fat16.img");
    let fat = make_clean_fat(16);
    fs::write(&img, &fat.img).unwrap();
    assert_fsck_ok("/sbin/fsck.vfat", &["-n"], &img, "fat16 baseline");
    let orig_sha = sha256_file(&img);

    let data_ko = fat::pattern(1500, 0x11);
    let data_v2 = fat::pattern(2400, 0x22);
    let data_nested = fat::pattern(700, 0x33);
    let f_ko = dir.path().join("ko.bin");
    let f_v2 = dir.path().join("v2.bin");
    let f_nested = dir.path().join("nested.bin");
    fs::write(&f_ko, &data_ko).unwrap();
    fs::write(&f_v2, &data_v2).unwrap();
    fs::write(&f_nested, &data_nested).unwrap();

    // --out-image keeps original strictly untouched.
    let copy_img = dir.path().join("fat16_copy.img");
    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_ko.to_str().unwrap(),
        "--dest",
        "/보고서_최종.txt",
        "--out-image",
        copy_img.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "out-image put failed:\n{out}\n{err}");
    assert_eq!(sha256_file(&img), orig_sha);
    assert_fsck_ok("/sbin/fsck.vfat", &["-n"], &copy_img, "fat16 out-image put");

    // In-place: put Korean LFN, mkdir, nested put, verify fsck.vfat -n.
    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_ko.to_str().unwrap(),
        "--dest",
        "/보고서_최종.txt",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "fat16 put failed:\n{out}\n{err}");
    assert_fsck_ok("/sbin/fsck.vfat", &["-n"], &img, "fat16 after put");

    let (code, out, err) = run(&[
        "fs",
        "mkdir",
        "--source",
        img.to_str().unwrap(),
        "--path",
        "/docs",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "fat16 mkdir failed:\n{out}\n{err}");
    assert_fsck_ok("/sbin/fsck.vfat", &["-n"], &img, "fat16 after mkdir");

    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_nested.to_str().unwrap(),
        "--dest",
        "/docs/note.bin",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "fat16 nested put failed:\n{out}\n{err}");
    assert_fsck_ok("/sbin/fsck.vfat", &["-n"], &img, "fat16 after nested put");

    let hashes = dump_and_collect_hashes(&img, &[], dir.path(), "fat16_put");
    assert_eq!(
        find_hash_by_suffix(&hashes, "/보고서_최종.txt").as_deref(),
        Some(sha256_bytes(&data_ko).as_str()),
        "got hashes: {hashes:?}"
    );
    assert_eq!(
        find_hash_by_suffix(&hashes, "/docs/note.bin").as_deref(),
        Some(sha256_bytes(&data_nested).as_str()),
    );

    // Overwrite Korean LFN cleanly.
    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_v2.to_str().unwrap(),
        "--dest",
        "/보고서_최종.txt",
        "--overwrite",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "fat16 overwrite failed:\n{out}\n{err}");
    assert_fsck_ok("/sbin/fsck.vfat", &["-n"], &img, "fat16 after overwrite");
    let hashes2 = dump_and_collect_hashes(&img, &[], dir.path(), "fat16_ovw");
    assert_eq!(
        find_hash_by_suffix(&hashes2, "/보고서_최종.txt").as_deref(),
        Some(sha256_bytes(&data_v2).as_str()),
    );

    // Remove nested file and Korean file.
    for target in ["/docs/note.bin", "/docs", "/보고서_최종.txt"] {
        let (code, out, err) = run(&[
            "fs",
            "rm",
            "--source",
            img.to_str().unwrap(),
            "--path",
            target,
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "fat16 rm {target} failed:\n{out}\n{err}");
    }
    assert_fsck_ok("/sbin/fsck.vfat", &["-n"], &img, "fat16 after rm");
    let hashes3 = dump_and_collect_hashes(&img, &[], dir.path(), "fat16_rm");
    assert!(find_hash_by_suffix(&hashes3, "/보고서_최종.txt").is_none());
    assert!(find_hash_by_suffix(&hashes3, "/docs/note.bin").is_none());
}

#[test]
fn fat32_korean_lfn_dir_expansion_fsinfo_and_partition() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("fat32.img");
    let fat = make_clean_fat(32);
    fs::write(&img, &fat.img).unwrap();
    assert_fsck_ok("/sbin/fsck.vfat", &["-n"], &img, "fat32 baseline");

    let data_ko = fat::pattern(3100, 0x41);
    let data_empty = Vec::new();
    let data_short = b"hello pure 8.3".to_vec();
    let f_ko = dir.path().join("ko.txt");
    let f_empty = dir.path().join("empty.txt");
    let f_short = dir.path().join("README.TXT");
    fs::write(&f_ko, &data_ko).unwrap();
    fs::write(&f_empty, &data_empty).unwrap();
    fs::write(&f_short, &data_short).unwrap();

    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_ko.to_str().unwrap(),
        "--dest",
        "/보고서_최종.txt",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "fat32 put ko failed:\n{out}\n{err}");
    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_empty.to_str().unwrap(),
        "--dest",
        "/empty_file.dat",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "fat32 put empty failed:\n{out}\n{err}");
    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_short.to_str().unwrap(),
        "--dest",
        "/README.TXT",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "fat32 put 8.3 failed:\n{out}\n{err}");
    assert_fsck_ok("/sbin/fsck.vfat", &["-n"], &img, "fat32 initial puts");

    // Create a subdirectory and add enough long-named files to force cluster expansion.
    let (code, out, err) = run(&[
        "fs",
        "mkdir",
        "--source",
        img.to_str().unwrap(),
        "--path",
        "/하위폴더",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "fat32 mkdir failed:\n{out}\n{err}");
    let mut expanded = false;
    for i in 0..8 {
        let p = format!("/하위폴더/very_long_directory_expansion_filename_number_{i:02}.txt");
        let (code, out, err) = run(&[
            "fs",
            "put",
            "--source",
            img.to_str().unwrap(),
            "--file",
            f_short.to_str().unwrap(),
            "--dest",
            &p,
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 0, "fat32 expand put {i} failed:\n{out}\n{err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        if v["dir_expanded"] == true {
            expanded = true;
        }
    }
    assert!(expanded, "expected FAT32 subdirectory cluster expansion");
    assert_fsck_ok(
        "/sbin/fsck.vfat",
        &["-n"],
        &img,
        "fat32 after dir expansion",
    );

    let hashes = dump_and_collect_hashes(&img, &[], dir.path(), "fat32_all");
    assert_eq!(
        find_hash_by_suffix(&hashes, "/보고서_최종.txt").as_deref(),
        Some(sha256_bytes(&data_ko).as_str()),
    );
    assert_eq!(
        find_hash_by_suffix(&hashes, "/README.TXT").as_deref(),
        Some(sha256_bytes(&data_short).as_str()),
    );
    assert_eq!(
        find_hash_by_suffix(&hashes, "/empty_file.dat").as_deref(),
        Some(sha256_bytes(&data_empty).as_str()),
    );

    // Delete Korean file and verify fsck.vfat -n exits 0 + FSInfo primary/backup match.
    let (code, out, err) = run(&[
        "fs",
        "rm",
        "--source",
        img.to_str().unwrap(),
        "--path",
        "/보고서_최종.txt",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "fat32 rm failed:\n{out}\n{err}");
    assert_fsck_ok("/sbin/fsck.vfat", &["-n"], &img, "fat32 after rm");
    let raw_fat32 = fs::read(&img).unwrap();
    let pri_free = u32::from_le_bytes(raw_fat32[512 + 488..512 + 492].try_into().unwrap());
    let bkp_free = u32::from_le_bytes(raw_fat32[7 * 512 + 488..7 * 512 + 492].try_into().unwrap());
    assert_eq!(
        pri_free, bkp_free,
        "primary and backup FSInfo free count diverged"
    );
    assert!(
        pri_free > 0 && pri_free < 65_600,
        "unexpected FSInfo free count {pri_free}"
    );

    // Also verify GPT whole-disk image via --partition 1.
    let gpt_path = dir.path().join("gpt_fat32.img");
    let fat_bytes = fs::read(&img).unwrap();
    let disk_size = (fat_bytes.len() as u64 + 4 * MIB).next_multiple_of(MIB);
    write_gpt_disk(
        &gpt_path,
        disk_size,
        &[(MIB, &fat_bytes, MSDATA_GUID, "DATA")],
    );
    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        gpt_path.to_str().unwrap(),
        "--partition",
        "1",
        "--file",
        f_ko.to_str().unwrap(),
        "--dest",
        "/partition_test.txt",
        "--allow-write",
        "--i-understand-this-erases",
        gpt_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "fat32 --partition 1 failed:\n{out}\n{err}");
    let p_hashes =
        dump_and_collect_hashes(&gpt_path, &["--partition", "1"], dir.path(), "fat32_part");
    assert_eq!(
        find_hash_by_suffix(&p_hashes, "/partition_test.txt").as_deref(),
        Some(sha256_bytes(&data_ko).as_str()),
    );
}

#[test]
fn exfat_korean_fragmented_mkdir_overwrite_and_rm() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("exfat.img");
    let ex = fat::ExFat::new();
    fs::write(&img, &ex.img).unwrap();
    let orig_sha = sha256_file(&img);

    let data_ko = fat::pattern(6000, 0x55);
    let data_frag = fat::pattern(15_000, 0x66); // >3 clusters of 4096 B
    let data_small = fat::pattern(2000, 0x77);
    let data_v2 = fat::pattern(9000, 0x88);
    let f_ko = dir.path().join("ko.bin");
    let f_frag = dir.path().join("frag.bin");
    let f_small = dir.path().join("small.bin");
    let f_v2 = dir.path().join("v2.bin");
    let f_empty = dir.path().join("empty.bin");
    fs::write(&f_ko, &data_ko).unwrap();
    fs::write(&f_frag, &data_frag).unwrap();
    fs::write(&f_small, &data_small).unwrap();
    fs::write(&f_v2, &data_v2).unwrap();
    fs::write(&f_empty, []).unwrap();

    // --out-image keeps original strictly untouched.
    let copy_img = dir.path().join("exfat_copy.img");
    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_ko.to_str().unwrap(),
        "--dest",
        "/보고서_최종.txt",
        "--out-image",
        copy_img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "exfat out-image failed:\n{out}\n{err}");
    assert_eq!(sha256_file(&img), orig_sha);
    assert_fsck_ok("/sbin/fsck.exfat", &["-n"], &copy_img, "exfat out-image");

    // Put Korean UTF-16 file + empty file + mkdir.
    for args in [
        vec![
            "fs",
            "put",
            "--source",
            img.to_str().unwrap(),
            "--file",
            f_ko.to_str().unwrap(),
            "--dest",
            "/보고서_최종.txt",
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
        ],
        vec![
            "fs",
            "put",
            "--source",
            img.to_str().unwrap(),
            "--file",
            f_empty.to_str().unwrap(),
            "--dest",
            "/zero.txt",
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
        ],
        vec![
            "fs",
            "mkdir",
            "--source",
            img.to_str().unwrap(),
            "--path",
            "/폴더",
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
        ],
    ] {
        let (code, out, err) = run(&args);
        assert_eq!(code, 0, "exfat op failed ({args:?}):\n{out}\n{err}");
    }
    assert_fsck_ok("/sbin/fsck.exfat", &["-n"], &img, "exfat after put+mkdir");

    // Punch holes by filling alternating small files and deleting every even one,
    // then fill tail so only non-contiguous single-cluster holes remain.
    for i in 0..8 {
        let p = format!("/h{i}.bin");
        let (code, out, err) = run(&[
            "fs",
            "put",
            "--source",
            img.to_str().unwrap(),
            "--file",
            f_small.to_str().unwrap(),
            "--dest",
            &p,
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "exfat fill {i} failed:\n{out}\n{err}");
    }
    // Occupy the remaining contiguous tail so only the 4 punched single-cluster holes remain free.
    let free_clusters_approx = ex.img.len() / 4096;
    let f_big = dir.path().join("big.bin");
    for k in (1..=free_clusters_approx).rev() {
        let try_bytes = k * 4096;
        fs::write(&f_big, vec![0xaa; try_bytes]).unwrap();
        let (c, _, _) = run(&[
            "fs",
            "put",
            "--source",
            img.to_str().unwrap(),
            "--file",
            f_big.to_str().unwrap(),
            "--dest",
            "/filler.bin",
            "--dry-run",
        ]);
        if c == 0 {
            let (cw, ow, ew) = run(&[
                "fs",
                "put",
                "--source",
                img.to_str().unwrap(),
                "--file",
                f_big.to_str().unwrap(),
                "--dest",
                "/filler.bin",
                "--allow-write",
                "--i-understand-this-erases",
                img.to_str().unwrap(),
            ]);
            assert_eq!(cw, 0, "exfat filler put failed:\n{ow}\n{ew}");
            break;
        }
    }
    for i in [0, 2, 4, 6] {
        let p = format!("/h{i}.bin");
        let (code, out, err) = run(&[
            "fs",
            "rm",
            "--source",
            img.to_str().unwrap(),
            "--path",
            &p,
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "exfat hole rm {i} failed:\n{out}\n{err}");
    }
    // Inject 4-cluster file which MUST use FAT-chained allocation (!NoFatChain)!
    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_frag.to_str().unwrap(),
        "--dest",
        "/폴더/fragmented.bin",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "exfat fragmented put failed:\n{out}\n{err}");
    assert_fsck_ok(
        "/sbin/fsck.exfat",
        &["-n"],
        &img,
        "exfat after fragmented put",
    );
    // Verify fragmented.bin stream extension has NoFatChain bit cleared (0x01).
    {
        let raw_ex = fs::read(&img).unwrap();
        let needle: Vec<u8> = "fragmented.bin"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let pos = raw_ex
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
            .expect("find fragmented.bin UTF-16 entry");
        let stream_flags = raw_ex[pos - 2 - 32 + 1];
        assert_eq!(
            stream_flags & 0x02,
            0,
            "expected fragmented exFAT file to clear NoFatChain bit (got flags={stream_flags:#x})"
        );
    }

    // Free the filler before overwriting Korean file with a larger 3-cluster payload.
    let (code, out, err) = run(&[
        "fs",
        "rm",
        "--source",
        img.to_str().unwrap(),
        "--path",
        "/filler.bin",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "exfat filler rm failed:\n{out}\n{err}");

    // Overwrite Korean file.
    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_v2.to_str().unwrap(),
        "--dest",
        "/보고서_최종.txt",
        "--overwrite",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "exfat overwrite failed:\n{out}\n{err}");
    assert_fsck_ok("/sbin/fsck.exfat", &["-n"], &img, "exfat after overwrite");

    let hashes = dump_and_collect_hashes(&img, &[], dir.path(), "exfat_all");
    assert_eq!(
        find_hash_by_suffix(&hashes, "/보고서_최종.txt").as_deref(),
        Some(sha256_bytes(&data_v2).as_str()),
    );
    assert_eq!(
        find_hash_by_suffix(&hashes, "/폴더/fragmented.bin").as_deref(),
        Some(sha256_bytes(&data_frag).as_str()),
    );
    assert_eq!(
        find_hash_by_suffix(&hashes, "/zero.txt").as_deref(),
        Some(sha256_bytes(&[]).as_str()),
    );

    // Remove fragmented file, folder, and Korean file.
    for target in ["/폴더/fragmented.bin", "/폴더", "/보고서_최종.txt"] {
        let (code, out, err) = run(&[
            "fs",
            "rm",
            "--source",
            img.to_str().unwrap(),
            "--path",
            target,
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "exfat rm {target} failed:\n{out}\n{err}");
    }
    assert_fsck_ok("/sbin/fsck.exfat", &["-n"], &img, "exfat after rm");
}

#[test]
fn ext4_f1_real_kernel_put_fragmented_mkdir_expand_overwrite_rm() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("f1_copy.img");
    decode_f1_before(&img);
    let orig_sha = sha256_file(&img);
    assert_fsck_ok("/sbin/e2fsck", &["-fn"], &img, "F1 baseline");

    let data_ko = fat::pattern(10_000, 0x91);
    let data_v2 = fat::pattern(18_000, 0x92);
    let data_small = fat::pattern(4000, 0x93);
    let data_frag = fat::pattern(6 * 4096, 0x94); // 6 blocks -> depth-1 extent tree when fragmented!
    let f_ko = dir.path().join("ko.bin");
    let f_v2 = dir.path().join("v2.bin");
    let f_small = dir.path().join("small.bin");
    let f_frag = dir.path().join("frag.bin");
    fs::write(&f_ko, &data_ko).unwrap();
    fs::write(&f_v2, &data_v2).unwrap();
    fs::write(&f_small, &data_small).unwrap();
    fs::write(&f_frag, &data_frag).unwrap();

    // --out-image keeps F1 copy untouched.
    let copy_img = dir.path().join("f1_out.img");
    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_ko.to_str().unwrap(),
        "--dest",
        "/보고서_최종.txt",
        "--out-image",
        copy_img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "ext4 out-image failed:\n{out}\n{err}");
    assert_eq!(sha256_file(&img), orig_sha);
    assert_fsck_ok("/sbin/e2fsck", &["-fn"], &copy_img, "ext4 out-image");

    // In-place: put Korean UTF-8 file + mkdir + dir block expansion.
    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_ko.to_str().unwrap(),
        "--dest",
        "/보고서_최종.txt",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "ext4 put ko failed:\n{out}\n{err}");
    assert_fsck_ok("/sbin/e2fsck", &["-fn"], &img, "ext4 after put ko");

    let (code, out, err) = run(&[
        "fs",
        "mkdir",
        "--source",
        img.to_str().unwrap(),
        "--path",
        "/sub_dir",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "ext4 mkdir failed:\n{out}\n{err}");
    assert_fsck_ok("/sbin/e2fsck", &["-fn"], &img, "ext4 after mkdir");

    // Add enough long-named files to /sub_dir to force linear dir block expansion (>4084 B).
    let mut expanded = false;
    for i in 0..25 {
        let name = format!("/sub_dir/{:02}_{}.txt", i, "x".repeat(180));
        let (code, out, err) = run(&[
            "fs",
            "put",
            "--source",
            img.to_str().unwrap(),
            "--file",
            f_small.to_str().unwrap(),
            "--dest",
            &name,
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 0, "ext4 expand put {i} failed:\n{out}\n{err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        if v["dir_expanded"] == true {
            expanded = true;
        }
    }
    assert!(expanded, "expected Ext4 linear directory block expansion");
    assert_fsck_ok("/sbin/e2fsck", &["-fn"], &img, "ext4 after dir expansion");

    // Create fragmented holes (>4 non-contiguous blocks) to exercise depth-1 extent tree.
    for i in (0..12).step_by(2) {
        let name = format!("/sub_dir/{:02}_{}.txt", i, "x".repeat(180));
        let (code, out, err) = run(&[
            "fs",
            "rm",
            "--source",
            img.to_str().unwrap(),
            "--path",
            &name,
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "ext4 rm hole {i} failed:\n{out}\n{err}");
    }
    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_frag.to_str().unwrap(),
        "--dest",
        "/sub_dir/fragmented.bin",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "ext4 fragmented put failed:\n{out}\n{err}");
    let frag_plan: Value = serde_json::from_str(&out).unwrap();
    let frag_ino = frag_plan["allocated_inode"]
        .as_u64()
        .expect("allocated_inode") as usize;
    assert_fsck_ok(
        "/sbin/e2fsck",
        &["-fn"],
        &img,
        "ext4 after fragmented depth-1 extent put",
    );
    // Verify the allocated inode truly built a depth >= 1 extent tree (>4 non-contiguous extents).
    {
        let raw_ext = fs::read(&img).unwrap();
        let inode_table_blk =
            u32::from_le_bytes(raw_ext[4096 + 8..4096 + 12].try_into().unwrap()) as usize;
        let ino_off = inode_table_blk * 4096 + (frag_ino - 1) * 256;
        let eh_depth = u16::from_le_bytes(
            raw_ext[ino_off + 0x28 + 6..ino_off + 0x28 + 8]
                .try_into()
                .unwrap(),
        );
        assert!(
            eh_depth >= 1,
            "expected depth>=1 extent tree on fragmented file, got depth={eh_depth}"
        );
    }

    // Overwrite Korean file.
    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        f_v2.to_str().unwrap(),
        "--dest",
        "/보고서_최종.txt",
        "--overwrite",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "ext4 overwrite failed:\n{out}\n{err}");
    assert_fsck_ok("/sbin/e2fsck", &["-fn"], &img, "ext4 after overwrite");

    // Read back via necrofs scan + dump and verify SHA-256!
    let hashes = dump_and_collect_hashes(&img, &[], dir.path(), "ext4_all");
    assert_eq!(
        find_hash_by_suffix(&hashes, "/보고서_최종.txt").as_deref(),
        Some(sha256_bytes(&data_v2).as_str()),
    );
    assert_eq!(
        find_hash_by_suffix(&hashes, "/sub_dir/fragmented.bin").as_deref(),
        Some(sha256_bytes(&data_frag).as_str()),
    );

    // Cleanly remove fragmented file and Korean file.
    for target in ["/sub_dir/fragmented.bin", "/보고서_최종.txt"] {
        let (code, out, err) = run(&[
            "fs",
            "rm",
            "--source",
            img.to_str().unwrap(),
            "--path",
            target,
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "ext4 rm {target} failed:\n{out}\n{err}");
    }
    assert_fsck_ok("/sbin/e2fsck", &["-fn"], &img, "ext4 after rm");
}

#[test]
fn safety_gates_and_honest_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let payload = dir.path().join("payload.bin");
    fs::write(&payload, b"secret-test-data").unwrap();

    // 1. FAT32 dry-run (default & explicit), single-flag, wrong-spelling, --agent write, --agent --dry-run.
    let fat32_path = dir.path().join("fat32.img");
    fs::write(&fat32_path, &fat::Fat::new(32).img).unwrap();
    let fat_sha = sha256_file(&fat32_path);

    let (code, out, err) = run(&[
        "fs",
        "put",
        "--source",
        fat32_path.to_str().unwrap(),
        "--file",
        payload.to_str().unwrap(),
        "--dest",
        "/a.bin",
        "--json",
    ]);
    assert_eq!(code, 0, "default dry-run failed:\n{out}\n{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["applied"], false);
    assert_eq!(sha256_file(&fat32_path), fat_sha);

    let (code, _, _) = run(&[
        "fs",
        "put",
        "--source",
        fat32_path.to_str().unwrap(),
        "--file",
        payload.to_str().unwrap(),
        "--dest",
        "/a.bin",
        "--allow-write",
    ]);
    assert_eq!(code, 22);
    assert_eq!(sha256_file(&fat32_path), fat_sha);

    let (code, _, _) = run(&[
        "fs",
        "put",
        "--source",
        fat32_path.to_str().unwrap(),
        "--file",
        payload.to_str().unwrap(),
        "--dest",
        "/a.bin",
        "--i-understand-this-erases",
        fat32_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 22);
    assert_eq!(sha256_file(&fat32_path), fat_sha);

    let (code, _, _) = run(&[
        "fs",
        "put",
        "--source",
        fat32_path.to_str().unwrap(),
        "--file",
        payload.to_str().unwrap(),
        "--dest",
        "/a.bin",
        "--allow-write",
        "--i-understand-this-erases",
        "wrong.img",
    ]);
    assert_eq!(code, 22);
    assert_eq!(sha256_file(&fat32_path), fat_sha);

    let (code, out, _) = run(&[
        "--agent",
        "fs",
        "put",
        "--source",
        fat32_path.to_str().unwrap(),
        "--file",
        payload.to_str().unwrap(),
        "--dest",
        "/a.bin",
        "--allow-write",
        "--i-understand-this-erases",
        fat32_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 22);
    assert!(out.contains("HUMAN_REQUIRED"), "{out}");
    assert_eq!(sha256_file(&fat32_path), fat_sha);

    let (code, out, err) = run(&[
        "--agent",
        "fs",
        "put",
        "--source",
        fat32_path.to_str().unwrap(),
        "--file",
        payload.to_str().unwrap(),
        "--dest",
        "/a.bin",
        "--dry-run",
    ]);
    assert_eq!(code, 0, "--agent --dry-run failed:\n{out}\n{err}");
    assert_eq!(sha256_file(&fat32_path), fat_sha);

    // 2. DIRTY_FILESYSTEM on FAT32, exFAT, and Ext4.
    let mut dirty_fat = fat::Fat::new(32);
    dirty_fat.set_fat(0, 1, 0x07ff_ffff);
    dirty_fat.set_fat(1, 1, 0x07ff_ffff);
    let dirty_fat_path = dir.path().join("dirty_fat.img");
    fs::write(&dirty_fat_path, &dirty_fat.img).unwrap();
    let dsha = sha256_file(&dirty_fat_path);
    let (code, _, err) = run(&[
        "fs",
        "put",
        "--source",
        dirty_fat_path.to_str().unwrap(),
        "--file",
        payload.to_str().unwrap(),
        "--dest",
        "/a.bin",
        "--allow-write",
        "--i-understand-this-erases",
        dirty_fat_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 20, "expected exit 20 for dirty FAT32: {err}");
    assert!(err.contains("DIRTY_FILESYSTEM"), "{err}");
    assert_eq!(sha256_file(&dirty_fat_path), dsha);

    let mut dirty_ex = fat::ExFat::new();
    dirty_ex.img[106..108].copy_from_slice(&0x0002u16.to_le_bytes());
    dirty_ex.seal_boot();
    let dirty_ex_path = dir.path().join("dirty_ex.img");
    fs::write(&dirty_ex_path, &dirty_ex.img).unwrap();
    let (code, _, err) = run(&[
        "fs",
        "mkdir",
        "--source",
        dirty_ex_path.to_str().unwrap(),
        "--path",
        "/x",
        "--allow-write",
        "--i-understand-this-erases",
        dirty_ex_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 20);
    assert!(err.contains("DIRTY_FILESYSTEM"), "{err}");

    let dirty_ext = dir.path().join("dirty_ext.img");
    decode_f1_before(&dirty_ext);
    let mut ext_bytes = fs::read(&dirty_ext).unwrap();
    let incompat = u32::from_le_bytes(ext_bytes[1024 + 0x60..1024 + 0x64].try_into().unwrap());
    ext_bytes[1024 + 0x60..1024 + 0x64].copy_from_slice(&(incompat | 0x0004).to_le_bytes()); // INCOMPAT_RECOVER
    fs::write(&dirty_ext, &ext_bytes).unwrap();
    let (code, _, err) = run(&[
        "fs",
        "mkdir",
        "--source",
        dirty_ext.to_str().unwrap(),
        "--path",
        "/x",
        "--allow-write",
        "--i-understand-this-erases",
        dirty_ext.to_str().unwrap(),
    ]);
    assert_eq!(code, 20);
    assert!(err.contains("DIRTY_FILESYSTEM"), "{err}");

    // 3. Ext4 unsupported features (inline_data, encrypt, bigalloc) -> exit 20.
    for (off, bit, label) in [
        (0x60usize, 0x8000u32, "inline_data"),
        (0x60, 0x10000, "encrypt"),
        (0x64, 0x0200, "bigalloc"),
    ] {
        let p = dir.path().join(format!("ext_{label}.img"));
        decode_f1_before(&p);
        let mut b = fs::read(&p).unwrap();
        let cur = u32::from_le_bytes(b[1024 + off..1024 + off + 4].try_into().unwrap());
        b[1024 + off..1024 + off + 4].copy_from_slice(&(cur | bit).to_le_bytes());
        fs::write(&p, &b).unwrap();
        let (code, _, err) = run(&[
            "fs",
            "mkdir",
            "--source",
            p.to_str().unwrap(),
            "--path",
            "/x",
            "--allow-write",
            "--i-understand-this-erases",
            p.to_str().unwrap(),
        ]);
        assert_eq!(code, 20, "expected exit 20 for {label}: {err}");
        assert!(err.contains("UNSUPPORTED_FEATURE"), "{label}: {err}");
    }

    // 4. NTFS and APFS -> FS_WRITE_UNSUPPORTED (exit 20, 0 bytes modified).
    let ntfs_path = dir.path().join("ntfs.img");
    let ntfs_bytes = ntfs::NtfsBuilder::new("TEST").finish();
    fs::write(&ntfs_path, &ntfs_bytes).unwrap();
    let nsha = sha256_file(&ntfs_path);
    let (code, _, err) = run(&[
        "fs",
        "put",
        "--source",
        ntfs_path.to_str().unwrap(),
        "--file",
        payload.to_str().unwrap(),
        "--dest",
        "/a.bin",
        "--allow-write",
        "--i-understand-this-erases",
        ntfs_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 20, "expected exit 20 for NTFS: {err}");
    assert!(err.contains("FS_WRITE_UNSUPPORTED"), "{err}");
    assert_eq!(sha256_file(&ntfs_path), nsha);

    let apfs_path = dir.path().join("apfs.img");
    let apfs_fix = mac::build_apfs_image(false);
    fs::write(&apfs_path, &apfs_fix.bytes).unwrap();
    let asha = sha256_file(&apfs_path);
    let (code, _, err) = run(&[
        "fs",
        "mkdir",
        "--source",
        apfs_path.to_str().unwrap(),
        "--path",
        "/x",
        "--allow-write",
        "--i-understand-this-erases",
        apfs_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 20, "expected exit 20 for APFS: {err}");
    assert!(err.contains("FS_WRITE_UNSUPPORTED"), "{err}");
    assert_eq!(sha256_file(&apfs_path), asha);

    // 5. QCOW2 read-only container -> READONLY_CONTAINER (exit 20).
    let qcow_path = dir.path().join("disk.qcow2");
    let qcow_bytes = containers::build_qcow2(&fat::Fat::new(16).img, 16, 3, false, false);
    fs::write(&qcow_path, &qcow_bytes).unwrap();
    let qsha = sha256_file(&qcow_path);
    let (code, _, err) = run(&[
        "fs",
        "mkdir",
        "--source",
        qcow_path.to_str().unwrap(),
        "--path",
        "/x",
        "--allow-write",
        "--i-understand-this-erases",
        qcow_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 20, "expected exit 20 for QCOW2: {err}");
    assert!(err.contains("READONLY_CONTAINER"), "{err}");
    assert_eq!(sha256_file(&qcow_path), qsha);

    // 5b. Ext4 htree-indexed directory (EXT4_INDEX_FL) -> UNSUPPORTED_FEATURE (exit 20).
    let htree_ext = dir.path().join("htree_ext.img");
    decode_f1_before(&htree_ext);
    {
        let mut b = fs::read(&htree_ext).unwrap();
        let inode_table_blk =
            u32::from_le_bytes(b[4096 + 8..4096 + 12].try_into().unwrap()) as usize;
        let root_off = inode_table_blk * 4096 + 256; // inode 2
        let flags = u32::from_le_bytes(b[root_off + 0x20..root_off + 0x24].try_into().unwrap());
        b[root_off + 0x20..root_off + 0x24].copy_from_slice(&(flags | 0x1000).to_le_bytes());
        fs::write(&htree_ext, &b).unwrap();
    }
    let (code, _, err) = run(&[
        "fs",
        "mkdir",
        "--source",
        htree_ext.to_str().unwrap(),
        "--path",
        "/x",
        "--allow-write",
        "--i-understand-this-erases",
        htree_ext.to_str().unwrap(),
    ]);
    assert_eq!(code, 20, "expected exit 20 for htree dir: {err}");
    assert!(err.contains("UNSUPPORTED_FEATURE"), "{err}");

    // 6. INSUFFICIENT_SPACE -> exit 20 (against ~2 MiB FAT16 image).
    let fat16_small = dir.path().join("fat16_small.img");
    fs::write(&fat16_small, &make_clean_fat(16).img).unwrap();
    let f16_sha = sha256_file(&fat16_small);
    let huge = dir.path().join("huge.bin");
    fs::write(&huge, vec![0x5a; 4 * 1024 * 1024]).unwrap();
    let (code, _, err) = run(&[
        "fs",
        "put",
        "--source",
        fat16_small.to_str().unwrap(),
        "--file",
        huge.to_str().unwrap(),
        "--dest",
        "/too_big.bin",
        "--allow-write",
        "--i-understand-this-erases",
        fat16_small.to_str().unwrap(),
    ]);
    assert_eq!(code, 20, "expected exit 20 for INSUFFICIENT_SPACE: {err}");
    assert!(err.contains("INSUFFICIENT_SPACE"), "{err}");
    assert_eq!(sha256_file(&fat16_small), f16_sha);
}
