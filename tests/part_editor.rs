//! Integration tests for `necrofs part ...` strictly on synthetic raw disk images.
//!
//! Never touches real `/dev` devices, `mount`, `losetup`, `mkfs`, or `sudo`.

#[path = "common/containers.rs"]
mod containers;
#[allow(dead_code)]
#[path = "common/disk.rs"]
mod disk;
#[path = "common/fat.rs"]
mod fat;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Command;

const MIB: u64 = 1 << 20;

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

fn sha256_file(path: &Path) -> String {
    format!("{:x}", Sha256::digest(fs::read(path).expect("read file")))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(bytes);
    c.sum()
}

fn verify_gpt_crcs(path: &Path) {
    let mut f = File::open(path).unwrap();
    let size = f.metadata().unwrap().len();
    let last_lba = size / 512 - 1;
    let mut mbr = [0u8; 512];
    f.read_exact(&mut mbr).unwrap();
    assert_eq!(&mbr[510..512], &[0x55, 0xaa], "Protective MBR signature");
    assert_eq!(mbr[446 + 4], 0xee, "Protective MBR type 0xEE");

    for (hdr_lba, alt_lba) in [(1u64, last_lba), (last_lba, 1u64)] {
        let mut h = [0u8; 512];
        f.seek(SeekFrom::Start(hdr_lba * 512)).unwrap();
        f.read_exact(&mut h).unwrap();
        assert_eq!(&h[0..8], b"EFI PART", "GPT signature at LBA {hdr_lba}");
        assert_eq!(
            u64::from_le_bytes(h[24..32].try_into().unwrap()),
            hdr_lba,
            "my_lba"
        );
        assert_eq!(
            u64::from_le_bytes(h[32..40].try_into().unwrap()),
            alt_lba,
            "alternate_lba"
        );
        let stored_hdr_crc = u32::from_le_bytes(h[16..20].try_into().unwrap());
        let mut zeroed = h[..92].to_vec();
        zeroed[16..20].fill(0);
        assert_eq!(
            crc32(&zeroed),
            stored_hdr_crc,
            "GPT header CRC at LBA {hdr_lba}"
        );

        let entries_lba = u64::from_le_bytes(h[72..80].try_into().unwrap());
        let count = u32::from_le_bytes(h[80..84].try_into().unwrap());
        let entry_size = u32::from_le_bytes(h[84..88].try_into().unwrap());
        let stored_entries_crc = u32::from_le_bytes(h[88..92].try_into().unwrap());
        let mut entries = vec![0u8; (count * entry_size) as usize];
        f.seek(SeekFrom::Start(entries_lba * 512)).unwrap();
        f.read_exact(&mut entries).unwrap();
        assert_eq!(
            crc32(&entries),
            stored_entries_crc,
            "GPT entries CRC at LBA {hdr_lba}"
        );
    }
}

fn blank_disk(path: &Path, size: u64) {
    let f = File::create(path).unwrap();
    f.set_len(size).unwrap();
}

#[test]
fn part_init_safety_gates_gpt_and_mbr_and_stale_gpt_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("disk.img");
    blank_disk(&img, 32 * MIB);
    let img_s = img.to_str().unwrap();
    let before_hash = sha256_file(&img);

    // 1. Dry-run by default writes 0 bytes.
    let (code, stdout, stderr) = run(&[
        "part", "init", "--source", img_s, "--scheme", "gpt", "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["mode"], "dry_run");
    assert_eq!(rep["written"], false);
    assert_eq!(rep["bytes_written"], 0);
    assert_eq!(rep["kernel_notified"], false);
    assert_eq!(sha256_file(&img), before_hash);

    // 2. Single flag (--allow-write without --i-understand-this-erases) fails with 0 bytes written.
    let (code, _, _) = run(&[
        "part",
        "init",
        "--source",
        img_s,
        "--scheme",
        "gpt",
        "--allow-write",
    ]);
    assert_eq!(code, 22);
    assert_eq!(sha256_file(&img), before_hash);

    // 3. Mismatched --i-understand-this-erases spelling fails with 0 bytes written.
    let (code, _, _) = run(&[
        "part",
        "init",
        "--source",
        img_s,
        "--scheme",
        "gpt",
        "--allow-write",
        "--i-understand-this-erases",
        "wrong.img",
    ]);
    assert_eq!(code, 22);
    assert_eq!(sha256_file(&img), before_hash);

    // 4. --agent unconditionally refuses write attempts (exit 22, HUMAN_REQUIRED).
    let (code, stdout, _) = run(&[
        "--agent",
        "part",
        "init",
        "--source",
        img_s,
        "--scheme",
        "gpt",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
    ]);
    assert_eq!(code, 22);
    assert!(stdout.contains("HUMAN_REQUIRED"), "{stdout}");
    assert_eq!(sha256_file(&img), before_hash);

    // --agent allows read-only list and dry-run.
    let (code, stdout, _) = run(&["--agent", "part", "list", "--source", img_s]);
    assert_eq!(code, 0, "{stdout}");
    let (code, stdout, _) = run(&[
        "--agent",
        "part",
        "init",
        "--source",
        img_s,
        "--scheme",
        "gpt",
        "--dry-run",
    ]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"written\":false"), "{stdout}");

    // 5. Double-gated GPT init writes valid Protective MBR + Primary & Backup GPT + disk-only notice.
    let (code, stdout, stderr) = run(&[
        "part",
        "init",
        "--source",
        img_s,
        "--scheme",
        "gpt",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["mode"], "written");
    assert_eq!(rep["written"], true);
    assert_eq!(rep["kernel_notified"], false);
    assert!(
        rep["notice"]
            .as_str()
            .unwrap()
            .contains("OS kernel was not notified")
    );
    assert!(rep["backup_path"].as_str().is_some());
    verify_gpt_crcs(&img);

    // 6. Re-initializing as MBR clears stale GPT headers at LBA 1 and last LBA.
    let (code, stdout, stderr) = run(&[
        "part",
        "init",
        "--source",
        img_s,
        "--scheme",
        "mbr",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let raw = fs::read(&img).unwrap();
    assert_eq!(&raw[510..512], &[0x55, 0xaa]);
    assert_ne!(
        &raw[512..520],
        b"EFI PART",
        "stale primary GPT header cleared"
    );
    assert_ne!(
        &raw[raw.len() - 512..raw.len() - 504],
        b"EFI PART",
        "stale backup GPT header cleared"
    );
}

#[test]
fn part_lifecycle_gpt_and_mbr_with_backup_and_exact_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("lifecycle.img");
    blank_disk(&img, 48 * MIB);
    let img_s = img.to_str().unwrap();
    let orig_backup = dir.path().join("orig.nfpart");
    let orig_hash = sha256_file(&img);

    // Save baseline backup of the untouched blank image.
    let (code, stdout, stderr) = run(&[
        "part",
        "backup",
        "--source",
        img_s,
        "--out",
        orig_backup.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");

    // GPT lifecycle: init -> add 2 -> overlap refused -> edit -> grow (shrink refused) -> delete.
    let (code, _, stderr) = run(&[
        "part",
        "init",
        "--source",
        img_s,
        "--scheme",
        "gpt",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
    ]);
    assert_eq!(code, 0, "{stderr}");

    let (code, stdout, stderr) = run(&[
        "part",
        "add",
        "--source",
        img_s,
        "--size",
        "10MiB",
        "--type",
        "linux",
        "--name",
        "data",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    // 1 MiB default alignment => LBA 2048 for 512 B sectors.
    assert_eq!(rep["after"]["partitions"][0]["start_lba"], 2048);
    assert_eq!(rep["after"]["partitions"][0]["name"], "data");

    // Overlap refused cleanly.
    let (code, _, stderr) = run(&[
        "part",
        "add",
        "--source",
        img_s,
        "--start",
        "lba:4096",
        "--size",
        "4MiB",
        "--type",
        "windows",
        "--dry-run",
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("overlaps"), "{stderr}");

    // Edit name and type without moving boundaries.
    let (code, stdout, stderr) = run(&[
        "part",
        "edit",
        "--source",
        img_s,
        "--partition",
        "1",
        "--name",
        "science",
        "--type",
        "msdata",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["after"]["partitions"][0]["name"], "science");
    assert_eq!(rep["after"]["partitions"][0]["type"], "msdata");
    assert_eq!(rep["after"]["partitions"][0]["start_lba"], 2048);

    // Shrink refused.
    let (code, _, stderr) = run(&[
        "part",
        "grow",
        "--source",
        img_s,
        "--partition",
        "1",
        "--size",
        "4MiB",
        "--dry-run",
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("shrink"), "{stderr}");

    // Grow to 20 MiB and verify resize2fs notice.
    let (code, stdout, stderr) = run(&[
        "part",
        "grow",
        "--source",
        img_s,
        "--partition",
        "1",
        "--size",
        "20MiB",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["after"]["partitions"][0]["size_bytes"], 20 * MIB);
    assert!(
        rep["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("resize2fs"))
    );
    verify_gpt_crcs(&img);

    // Readable by `necrofs devices --source`.
    let (code, stdout, stderr) = run(&["devices", "--source", img_s]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let dev_rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(dev_rep["table"], "gpt");
    assert_eq!(dev_rep["regions"].as_array().unwrap().len(), 1);
    assert_eq!(dev_rep["regions"][0]["label"], "science");

    // Delete removes entry without zeroing payload bytes.
    let (code, stdout, stderr) = run(&[
        "part",
        "delete",
        "--source",
        img_s,
        "--partition",
        "1",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["after"]["partitions"].as_array().unwrap().len(), 0);
    verify_gpt_crcs(&img);

    // MBR lifecycle: init -> add -> edit bootable -> grow max -> devices --source.
    let (code, _, stderr) = run(&[
        "part",
        "init",
        "--source",
        img_s,
        "--scheme",
        "mbr",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
    ]);
    assert_eq!(code, 0, "{stderr}");
    let (code, stdout, stderr) = run(&[
        "part",
        "add",
        "--source",
        img_s,
        "--size",
        "8MiB",
        "--type",
        "fat32",
        "--bootable",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["after"]["partitions"][0]["bootable"], true);
    assert_eq!(rep["after"]["partitions"][0]["mbr_type"], "0x0C");

    let (code, stdout, stderr) = run(&[
        "part",
        "edit",
        "--source",
        img_s,
        "--partition",
        "1",
        "--type",
        "linux",
        "--bootable",
        "false",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["after"]["partitions"][0]["bootable"], false);
    assert_eq!(rep["after"]["partitions"][0]["mbr_type"], "0x83");

    let (code, stdout, stderr) = run(&[
        "part",
        "grow",
        "--source",
        img_s,
        "--partition",
        "1",
        "--max",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["after"]["partitions"][0]["size_bytes"], 47 * MIB);

    let (code, stdout, stderr) = run(&["devices", "--source", img_s]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let dev_rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(dev_rep["table"], "mbr");

    // Restore original backup and verify exact byte-for-byte rollback.
    let (code, stdout, stderr) = run(&[
        "part",
        "restore-backup",
        "--source",
        img_s,
        "--backup",
        orig_backup.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_eq!(sha256_file(&img), orig_hash, "exact byte-for-byte rollback");

    // Tampered backup is rejected with 0 bytes written.
    let bad_backup = dir.path().join("bad.nfpart");
    let mut bad = fs::read(&orig_backup).unwrap();
    let last = bad.len() - 1;
    bad[last] ^= 0xff;
    fs::write(&bad_backup, &bad).unwrap();
    let (code, _, stderr) = run(&[
        "part",
        "restore-backup",
        "--source",
        img_s,
        "--backup",
        bad_backup.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("checksum"), "{stderr}");
}

#[test]
fn part_repair_fixes_corrupted_primary_and_backup_gpt() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("repair.img");
    blank_disk(&img, 32 * MIB);
    let img_s = img.to_str().unwrap();

    assert_eq!(
        run(&[
            "part",
            "init",
            "--source",
            img_s,
            "--scheme",
            "gpt",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
        ])
        .0,
        0
    );
    assert_eq!(
        run(&[
            "part",
            "add",
            "--source",
            img_s,
            "--size",
            "12MiB",
            "--type",
            "linux",
            "--name",
            "keepme",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
        ])
        .0,
        0
    );

    // Corrupt Primary GPT header (LBA 1).
    {
        let mut f = File::options().write(true).open(&img).unwrap();
        f.seek(SeekFrom::Start(512 + 20)).unwrap();
        f.write_all(&[0xde, 0xad, 0xbe, 0xef]).unwrap();
    }
    let (code, stdout, stderr) = run(&[
        "part",
        "repair",
        "--source",
        img_s,
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    verify_gpt_crcs(&img);

    // Corrupt Backup GPT header (last LBA).
    let len = fs::metadata(&img).unwrap().len();
    {
        let mut f = File::options().write(true).open(&img).unwrap();
        f.seek(SeekFrom::Start(len - 512 + 16)).unwrap();
        f.write_all(&[0x11, 0x22, 0x33, 0x44]).unwrap();
    }
    let (code, stdout, stderr) = run(&[
        "part",
        "repair",
        "--source",
        img_s,
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    verify_gpt_crcs(&img);

    let (code, stdout, _) = run(&["part", "list", "--source", img_s, "--json"]);
    assert_eq!(code, 0);
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["primary_ok"], true);
    assert_eq!(rep["backup_ok"], true);
    assert_eq!(rep["partitions"][0]["name"], "keepme");
}

#[test]
fn part_recover_rediscovers_ext4_and_fat32_after_table_wipe() {
    let dir = tempfile::tempdir().unwrap();
    let ext_tmp = dir.path().join("ext.img");
    disk::unpack("images/F1/deleted.img.zst", &ext_tmp);
    let ext_bytes = fs::read(&ext_tmp).unwrap();
    let fat_bytes = fat::Fat::new(32).img;

    let ext_start = MIB;
    let ext_span = (ext_bytes.len() as u64).next_multiple_of(MIB);
    let fat_start = ext_start + ext_span;
    let fat_span = (fat_bytes.len() as u64).next_multiple_of(MIB);
    let total_size = fat_start + fat_span + 4 * MIB;

    let img = dir.path().join("wiped_table.img");
    {
        let f = File::create(&img).unwrap();
        f.set_len(total_size).unwrap();
        disk::put(&f, &ext_bytes, ext_start);
        disk::put(&f, &fat_bytes, fat_start);
    }
    // Note: table sectors at LBA 0..34 and end of disk are completely zeroed!
    let img_s = img.to_str().unwrap();

    let (code, stdout, stderr) = run(&[
        "part",
        "recover",
        "--source",
        img_s,
        "--scheme",
        "gpt",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    verify_gpt_crcs(&img);

    let (code, stdout, stderr) = run(&["devices", "--source", img_s]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let dev_rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(dev_rep["table"], "gpt");
    let regions = dev_rep["regions"].as_array().unwrap();
    assert_eq!(regions.len(), 2, "{dev_rep:#}");
    assert_eq!(regions[0]["fs"], "ext4");
    assert_eq!(regions[1]["fs"], "fat32");

    // Immediately usable by `necrofs scan --quick --partition 1`.
    let (code, stdout, stderr) = run(&[
        "scan",
        "--quick",
        "--source",
        img_s,
        "--partition",
        "1",
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
}

#[test]
fn part_refuses_readonly_containers() {
    let dir = tempfile::tempdir().unwrap();
    let raw = vec![0u8; 2 * MIB as usize];
    let qcow2 = dir.path().join("disk.qcow2");
    fs::write(&qcow2, containers::build_qcow2(&raw, 16, 3, false, false)).unwrap();
    let vhd = dir.path().join("disk.vhd");
    fs::write(&vhd, containers::build_vhd_fixed(&raw)).unwrap();

    for path in [&qcow2, &vhd] {
        let p = path.to_str().unwrap();
        let (code, _, stderr) = run(&["part", "list", "--source", p]);
        assert_ne!(code, 0, "should refuse container {}", path.display());
        assert!(stderr.contains("READONLY_CONTAINER"), "{stderr}");
        let (code, _, stderr) = run(&[
            "part",
            "init",
            "--source",
            p,
            "--scheme",
            "gpt",
            "--dry-run",
        ]);
        assert_ne!(code, 0);
        assert!(stderr.contains("READONLY_CONTAINER"), "{stderr}");
    }
}
