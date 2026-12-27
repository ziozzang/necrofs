//! Integration tests for `necrofs check` and `necrofs check --repair` across GPT/MBR,
//! Ext2/3/4, FAT12/16/32, exFAT, NTFS, HFS+/HFSX, and APFS.
//!
//! Uses only unmounted temp image files and userspace tools (`/sbin/mke2fs`, `/sbin/e2fsck`,
//! `/sbin/mkfs.vfat`, `/sbin/fsck.vfat`, `/sbin/mkfs.exfat`, `/sbin/fsck.exfat`).
//! Never touches `/dev`, never runs `mount`, `losetup`, or `sudo`.

#[path = "common/containers.rs"]
mod containers;
#[path = "common/fat.rs"]
mod fat_fx;
#[path = "common/mac.rs"]
mod mac_fx;
#[path = "common/ntfs.rs"]
mod ntfs_fx;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_necrofs")
}

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).expect("read file for sha256");
    let digest = Sha256::digest(&bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn run_necrofs(args: &[&str]) -> Output {
    Command::new(bin())
        .env("NECROFS_NO_UPDATE_CHECK", "1")
        .args(args)
        .output()
        .expect("run necrofs")
}

fn check_json(path: &Path) -> Value {
    let out = run_necrofs(&["check", "--source", path.to_str().unwrap(), "--json"]);
    assert!(
        out.status.success(),
        "check failed ({}): stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse check json")
}

fn repair_inplace_json(path: &Path) -> Value {
    let p = path.to_str().unwrap();
    let out = run_necrofs(&[
        "check",
        "--source",
        p,
        "--repair",
        "--allow-write",
        "--i-understand-this-erases",
        p,
        "--json",
    ]);
    assert!(
        out.status.success(),
        "repair failed ({}): stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse repair json")
}

fn has_issue(report: &Value, code: &str) -> bool {
    report["issues"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|i| i["code"] == code))
}

fn issue_repairable(report: &Value, code: &str) -> Option<bool> {
    report["issues"]
        .as_array()?
        .iter()
        .find(|i| i["code"] == code)
        .and_then(|i| i["repairable"].as_bool())
}

fn kernel_crc32c(previous: u32, data: &[u8]) -> u32 {
    !crc32c::crc32c_append(!previous, data)
}

fn run_fsck(tool: &str, args: &[&str], img: &Path) {
    let out = Command::new(tool)
        .args(args)
        .arg(img)
        .output()
        .unwrap_or_else(|e| panic!("run {tool}: {e}"));
    assert!(
        out.status.success(),
        "{tool} failed ({}) on {}:\nstdout={}\nstderr={}",
        out.status,
        img.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn make_real_ext4(dir: &Path, name: &str, size_mib: usize) -> std::path::PathBuf {
    let seed_dir = dir.join(format!("{name}-seed"));
    fs::create_dir_all(&seed_dir).unwrap();
    fs::write(seed_dir.join("hello.txt"), b"hello ext4 integrity check\n").unwrap();
    fs::create_dir_all(seed_dir.join("sub")).unwrap();
    fs::write(seed_dir.join("sub/data.bin"), vec![0x42u8; 4096]).unwrap();

    let img = dir.join(format!("{name}.img"));
    let f = fs::File::create(&img).unwrap();
    f.set_len((size_mib * 1024 * 1024) as u64).unwrap();
    drop(f);

    let out = Command::new("/sbin/mke2fs")
        .args(["-t", "ext4", "-F", "-q", "-b", "4096", "-d"])
        .arg(&seed_dir)
        .arg(&img)
        .output()
        .expect("run mke2fs");
    assert!(
        out.status.success(),
        "mke2fs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    img
}

fn make_real_fat32(dir: &Path, name: &str) -> std::path::PathBuf {
    let img = dir.join(format!("{name}.img"));
    let f = fs::File::create(&img).unwrap();
    f.set_len(40 * 1024 * 1024).unwrap(); // >= 33 MiB for valid FAT32 cluster count
    drop(f);

    let out = Command::new("/sbin/mkfs.vfat")
        .args(["-F", "32", "-n", "CHKFAT"])
        .arg(&img)
        .output()
        .expect("run mkfs.vfat");
    assert!(
        out.status.success(),
        "mkfs.vfat failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    img
}

fn make_real_exfat(dir: &Path, name: &str) -> std::path::PathBuf {
    let img = dir.join(format!("{name}.img"));
    let f = fs::File::create(&img).unwrap();
    f.set_len(16 * 1024 * 1024).unwrap();
    drop(f);

    let out = Command::new("/sbin/mkfs.exfat")
        .args(["-L", "CHKEX"])
        .arg(&img)
        .output()
        .expect("run mkfs.exfat");
    assert!(
        out.status.success(),
        "mkfs.exfat failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    img
}

fn write_gpt_disk(path: &Path, size_bytes: u64) {
    let sec = 512u64;
    let total_sectors = size_bytes / sec;
    let last_lba = total_sectors - 1;
    let mut img = vec![0u8; size_bytes as usize];

    // Protective MBR.
    img[446 + 4] = 0xee;
    img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    img[446 + 12..446 + 16].copy_from_slice(&((total_sectors - 1) as u32).to_le_bytes());
    img[510..512].copy_from_slice(&[0x55, 0xaa]);

    // Single Linux partition entry.
    let mut entries = vec![0u8; 128 * 128];
    entries[0..16]
        .copy_from_slice(b"\xaf\x3d\xc6\x0f\x83\x84\x72\x47\x8e\x79\x3d\x69\xd8\x47\x7d\xe4");
    entries[16] = 1;
    entries[32..40].copy_from_slice(&2048u64.to_le_bytes());
    entries[40..48].copy_from_slice(&(last_lba - 64).to_le_bytes());
    let mut crc = flate2::Crc::new();
    crc.update(&entries);
    let entries_crc = crc.sum();

    for (my_lba, alt_lba, tbl_lba) in [(1u64, last_lba, 2u64), (last_lba, 1u64, last_lba - 32)] {
        let mut h = vec![0u8; 512];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&(last_lba - 33).to_le_bytes());
        h[56..72].fill(0x5a);
        h[72..80].copy_from_slice(&tbl_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let mut hc = flate2::Crc::new();
        hc.update(&h[..92]);
        h[16..20].copy_from_slice(&hc.sum().to_le_bytes());
        let off = (my_lba * sec) as usize;
        img[off..off + 512].copy_from_slice(&h);
        let toff = (tbl_lba * sec) as usize;
        img[toff..toff + entries.len()].copy_from_slice(&entries);
    }
    fs::write(path, img).unwrap();
}

#[test]
fn gpt_primary_corrupt_detect_and_repair() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("gpt.img");
    write_gpt_disk(&img, 4 * 1024 * 1024);

    let clean = check_json(&img);
    assert_eq!(clean["ok"], true, "{clean}");
    assert_eq!(clean["filesystem"], "partition_table");

    // Corrupt primary GPT header at LBA 1.
    let mut bytes = fs::read(&img).unwrap();
    bytes[512..1024].fill(0);
    fs::write(&img, &bytes).unwrap();
    let before_hash = sha256_file(&img);

    let bad = check_json(&img);
    assert_eq!(bad["ok"], false, "{bad}");
    assert!(has_issue(&bad, "GPT_PRIMARY_DAMAGED"), "{bad}");
    assert_eq!(issue_repairable(&bad, "GPT_PRIMARY_DAMAGED"), Some(true));
    assert_eq!(
        sha256_file(&img),
        before_hash,
        "read-only check wrote bytes"
    );

    let rep = repair_inplace_json(&img);
    assert_eq!(rep["applied"], true, "{rep}");
    assert_eq!(rep["post_check_ok"], true, "{rep}");
    assert_eq!(rep["ok"], true, "{rep}");
    assert_eq!(check_json(&img)["ok"], true);
}

#[test]
fn gpt_both_copies_corrupt_refuses_repair() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("gpt_both.img");
    write_gpt_disk(&img, 4 * 1024 * 1024);

    let mut bytes = fs::read(&img).unwrap();
    let len = bytes.len();
    bytes[512..1024].fill(0xaa);
    bytes[len - 512..len].fill(0xbb);
    fs::write(&img, &bytes).unwrap();
    let hash = sha256_file(&img);

    // Falls back to UNRECOGNIZED_FORMAT since neither copy has EFI PART, and writes 0 bytes.
    let rep = repair_inplace_json(&img);
    assert_eq!(rep["ok"], false, "{rep}");
    assert_eq!(rep["applied"], false, "{rep}");
    assert_eq!(rep["bytes_written"], 0, "{rep}");
    assert_eq!(sha256_file(&img), hash);
}

#[test]
fn ext4_primary_sb_csum_bgdt_and_orphan_blocks_repair_and_pass_e2fsck() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Corrupt primary superblock (zeroed) -> restored from backup group 1 -> e2fsck -fn exits 0.
    // Use 160 MiB at 4 KiB blocks so mke2fs creates group 1 with a real backup superblock.
    let img_sb = make_real_ext4(dir.path(), "ext4_sb", 160);
    let clean = check_json(&img_sb);
    assert_eq!(clean["ok"], true, "clean ext4 failed check: {clean}");
    assert_eq!(clean["filesystem"], "ext4");

    let mut bytes = fs::read(&img_sb).unwrap();
    bytes[1024..2048].fill(0);
    fs::write(&img_sb, &bytes).unwrap();
    let h0 = sha256_file(&img_sb);
    let det = check_json(&img_sb);
    assert_eq!(det["ok"], false, "{det}");
    assert!(has_issue(&det, "EXT_PRIMARY_SB_CORRUPT"), "{det}");
    assert_eq!(sha256_file(&img_sb), h0);

    let rep = repair_inplace_json(&img_sb);
    assert_eq!(rep["applied"], true, "{rep}");
    assert_eq!(rep["ok"], true, "{rep}");
    run_fsck("/sbin/e2fsck", &["-fn"], &img_sb);

    // 2. Corrupt primary superblock metadata_csum -> repaired -> e2fsck -fn exits 0.
    let img_csum = make_real_ext4(dir.path(), "ext4_csum", 160);
    let mut bytes = fs::read(&img_csum).unwrap();
    bytes[1024 + 0x3fc] ^= 0xff;
    fs::write(&img_csum, &bytes).unwrap();
    let det = check_json(&img_csum);
    assert!(has_issue(&det, "EXT_SB_CHECKSUM_BAD"), "{det}");
    let rep = repair_inplace_json(&img_csum);
    assert_eq!(rep["ok"], true, "{rep}");
    run_fsck("/sbin/e2fsck", &["-fn"], &img_csum);

    // 3. Corrupt BGDT checksum -> repaired -> e2fsck -fn exits 0.
    let img_bg = make_real_ext4(dir.path(), "ext4_bgdt", 160);
    let mut bytes = fs::read(&img_bg).unwrap();
    bytes[4096 + 0x1e] ^= 0xff;
    fs::write(&img_bg, &bytes).unwrap();
    let det = check_json(&img_bg);
    assert!(has_issue(&det, "EXT_BGDT_CHECKSUM_BAD"), "{det}");
    let rep = repair_inplace_json(&img_bg);
    assert_eq!(rep["ok"], true, "{rep}");
    run_fsck("/sbin/e2fsck", &["-fn"], &img_bg);

    // 4. Orphan allocated block bit in group 0 bitmap -> reclaimed + counts/csums updated -> e2fsck -fn exits 0.
    let img_orph = make_real_ext4(dir.path(), "ext4_orphan", 160);
    let mut bytes = fs::read(&img_orph).unwrap();
    let bmap_blk = u32::from_le_bytes(bytes[4096..4100].try_into().unwrap()) as usize;
    let bmap_off = bmap_blk * 4096;
    // Find a free block bit in the second half of group 0 (well away from metadata/journal/files).
    let mut chosen_bit = None;
    for bit in 20000..30000usize {
        if bytes[bmap_off + bit / 8] & (1 << (bit % 8)) == 0 {
            bytes[bmap_off + bit / 8] |= 1 << (bit % 8);
            chosen_bit = Some(bit);
            break;
        }
    }
    assert!(chosen_bit.is_some(), "no free bit found in group 0");
    fs::write(&img_orph, &bytes).unwrap();
    let det = check_json(&img_orph);
    assert!(has_issue(&det, "EXT_ORPHAN_BLOCKS"), "{det}");
    assert_eq!(issue_repairable(&det, "EXT_ORPHAN_BLOCKS"), Some(true));
    let rep = repair_inplace_json(&img_orph);
    assert_eq!(rep["ok"], true, "{rep}");
    run_fsck("/sbin/e2fsck", &["-fn"], &img_orph);

    // 5. Dirty journal (NEEDS_RECOVERY set with valid SB csum) -> refused safely (0 bytes written).
    let img_dirty = make_real_ext4(dir.path(), "ext4_dirty", 160);
    let mut bytes = fs::read(&img_dirty).unwrap();
    let incompat = u32::from_le_bytes(bytes[1024 + 0x60..1024 + 0x64].try_into().unwrap());
    bytes[1024 + 0x60..1024 + 0x64].copy_from_slice(&(incompat | 4).to_le_bytes());
    let new_sum = kernel_crc32c(u32::MAX, &bytes[1024..1024 + 0x3fc]);
    bytes[1024 + 0x3fc..1024 + 0x400].copy_from_slice(&new_sum.to_le_bytes());
    fs::write(&img_dirty, &bytes).unwrap();
    let dirty_hash = sha256_file(&img_dirty);
    let rep = repair_inplace_json(&img_dirty);
    assert_eq!(rep["ok"], false, "{rep}");
    assert_eq!(rep["applied"], false, "{rep}");
    assert_eq!(rep["bytes_written"], 0, "{rep}");
    assert!(has_issue(&rep, "EXT_JOURNAL_DIRTY"), "{rep}");
    assert_eq!(issue_repairable(&rep, "EXT_JOURNAL_DIRTY"), Some(false));
    assert_eq!(sha256_file(&img_dirty), dirty_hash);
}

#[test]
fn ext4_crosslinked_block_detected_and_refused() {
    let dir = tempfile::tempdir().unwrap();
    let img = make_real_ext4(dir.path(), "ext4_xl", 128);
    let mut bytes = fs::read(&img).unwrap();

    // Locate inode table and point root's first file or copy hello.txt extent block into sub/data.bin.
    // Easiest deterministic approach: read inode table block from GDT0 and scan allocated regular file inodes.
    let itable_blk = u32::from_le_bytes(bytes[4096 + 8..4096 + 12].try_into().unwrap()) as usize;
    let inode_size =
        u16::from_le_bytes(bytes[1024 + 0x58..1024 + 0x5a].try_into().unwrap()) as usize;
    let mut reg_inos = Vec::new();
    for ino in 11..64usize {
        let off = itable_blk * 4096 + (ino - 1) * inode_size;
        let mode = u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap());
        let flags = u32::from_le_bytes(bytes[off + 0x20..off + 0x24].try_into().unwrap());
        let entries = u16::from_le_bytes(bytes[off + 0x2a..off + 0x2c].try_into().unwrap());
        if mode & 0xf000 == 0x8000 && flags & 0x80000 != 0 && entries >= 1 {
            let phys_lo = u32::from_le_bytes(bytes[off + 0x3c..off + 0x40].try_into().unwrap());
            if phys_lo != 0 {
                reg_inos.push((ino, off, phys_lo));
            }
        }
    }
    assert!(
        reg_inos.len() >= 2,
        "expected >= 2 regular files in seed ext4"
    );
    let target_blk = reg_inos[0].2;
    let second_off = reg_inos[1].1;
    bytes[second_off + 0x3c..second_off + 0x40].copy_from_slice(&target_blk.to_le_bytes());
    fs::write(&img, &bytes).unwrap();
    let hash = sha256_file(&img);

    let rep = repair_inplace_json(&img);
    assert_eq!(rep["ok"], false, "{rep}");
    assert_eq!(rep["applied"], false, "{rep}");
    assert_eq!(rep["bytes_written"], 0, "{rep}");
    assert!(has_issue(&rep, "EXT_CROSSLINKED_BLOCK"), "{rep}");
    assert_eq!(issue_repairable(&rep, "EXT_CROSSLINKED_BLOCK"), Some(false));
    assert_eq!(sha256_file(&img), hash);
}

#[test]
fn fat32_boot_fat2_fsinfo_orphan_repair_and_pass_fsck_vfat() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Corrupt FAT32 primary boot sector -> restored -> fsck.vfat -n exits 0.
    let img_boot = make_real_fat32(dir.path(), "fat32_boot");
    assert_eq!(check_json(&img_boot)["ok"], true);
    let mut bytes = fs::read(&img_boot).unwrap();
    bytes[0..512].fill(0);
    fs::write(&img_boot, &bytes).unwrap();
    let h0 = sha256_file(&img_boot);
    let det = check_json(&img_boot);
    assert!(has_issue(&det, "FAT_PRIMARY_BOOT_DAMAGED"), "{det}");
    assert_eq!(sha256_file(&img_boot), h0);
    let rep = repair_inplace_json(&img_boot);
    assert_eq!(rep["ok"], true, "{rep}");
    run_fsck("/sbin/fsck.vfat", &["-n"], &img_boot);

    // 2. FAT1 != FAT2 -> synced -> fsck.vfat -n exits 0.
    let img_f2 = make_real_fat32(dir.path(), "fat32_f2");
    let mut bytes = fs::read(&img_f2).unwrap();
    let reserved = u16::from_le_bytes(bytes[14..16].try_into().unwrap()) as usize;
    let fat_sectors = u32::from_le_bytes(bytes[36..40].try_into().unwrap()) as usize;
    let fat2_off = (reserved + fat_sectors) * 512;
    bytes[fat2_off + 20..fat2_off + 24].copy_from_slice(&0x0fff_ffffu32.to_le_bytes());
    fs::write(&img_f2, &bytes).unwrap();
    let det = check_json(&img_f2);
    assert!(has_issue(&det, "FAT_COPIES_DIFFER"), "{det}");
    let rep = repair_inplace_json(&img_f2);
    assert_eq!(rep["ok"], true, "{rep}");
    run_fsck("/sbin/fsck.vfat", &["-n"], &img_f2);

    // 3. Bad FSInfo free count -> fixed -> fsck.vfat -n exits 0.
    let img_fsi = make_real_fat32(dir.path(), "fat32_fsi");
    let mut bytes = fs::read(&img_fsi).unwrap();
    let fsinfo_sec = u16::from_le_bytes(bytes[48..50].try_into().unwrap()) as usize;
    let fsi_off = fsinfo_sec * 512;
    bytes[fsi_off + 488..fsi_off + 492].copy_from_slice(&123u32.to_le_bytes());
    fs::write(&img_fsi, &bytes).unwrap();
    let det = check_json(&img_fsi);
    assert!(has_issue(&det, "FAT_FSINFO_FREE_COUNT_MISMATCH"), "{det}");
    let rep = repair_inplace_json(&img_fsi);
    assert_eq!(rep["ok"], true, "{rep}");
    run_fsck("/sbin/fsck.vfat", &["-n"], &img_fsi);

    // 4. Orphan cluster in FAT1 & FAT2 -> reclaimed + FSInfo updated -> fsck.vfat -n exits 0.
    let img_orph = make_real_fat32(dir.path(), "fat32_orph");
    let mut bytes = fs::read(&img_orph).unwrap();
    let reserved = u16::from_le_bytes(bytes[14..16].try_into().unwrap()) as usize;
    let fat_sectors = u32::from_le_bytes(bytes[36..40].try_into().unwrap()) as usize;
    let fat1_off = reserved * 512;
    let fat2_off = (reserved + fat_sectors) * 512;
    bytes[fat1_off + 50 * 4..fat1_off + 51 * 4].copy_from_slice(&0x0fff_ffffu32.to_le_bytes());
    bytes[fat2_off + 50 * 4..fat2_off + 51 * 4].copy_from_slice(&0x0fff_ffffu32.to_le_bytes());
    fs::write(&img_orph, &bytes).unwrap();
    let det = check_json(&img_orph);
    assert!(has_issue(&det, "FAT_ORPHAN_CLUSTERS"), "{det}");
    let rep = repair_inplace_json(&img_orph);
    assert_eq!(rep["ok"], true, "{rep}");
    run_fsck("/sbin/fsck.vfat", &["-n"], &img_orph);
}

#[test]
fn fat32_crosslinked_cluster_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut fat = fat_fx::Fat::new(32);
    let e1 = fat.file(
        fat_fx::Dir::Root,
        None,
        b"FILE1   TXT",
        b"first file data!",
        false,
    );
    let e2 = fat.file(
        fat_fx::Dir::Root,
        None,
        b"FILE2   TXT",
        b"second file data",
        false,
    );
    // Point FILE2's first cluster to FILE1's first cluster.
    let slot2 = *e2.slots.last().unwrap();
    let fc1 = e1.clusters[0];
    fat.img[slot2 + 20..slot2 + 22].copy_from_slice(&((fc1 >> 16) as u16).to_le_bytes());
    fat.img[slot2 + 26..slot2 + 28].copy_from_slice(&(fc1 as u16).to_le_bytes());

    let img = dir.path().join("fat32_xl.img");
    fs::write(&img, &fat.img).unwrap();
    let hash = sha256_file(&img);

    let rep = repair_inplace_json(&img);
    assert_eq!(rep["ok"], false, "{rep}");
    assert_eq!(rep["applied"], false, "{rep}");
    assert_eq!(rep["bytes_written"], 0, "{rep}");
    assert!(has_issue(&rep, "FAT_CROSSLINKED_CLUSTER"), "{rep}");
    assert_eq!(sha256_file(&img), hash);
}

#[test]
fn exfat_boot_orphan_and_set_checksum_repair_and_pass_fsck_exfat() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Corrupt main boot region -> restored from backup -> fsck.exfat -n exits 0.
    let img_boot = make_real_exfat(dir.path(), "exfat_boot");
    let clean = check_json(&img_boot);
    assert_eq!(clean["ok"], true, "clean exfat failed check: {clean}");
    let mut bytes = fs::read(&img_boot).unwrap();
    bytes[0..512].fill(0);
    fs::write(&img_boot, &bytes).unwrap();
    let det = check_json(&img_boot);
    assert!(has_issue(&det, "EXFAT_MAIN_BOOT_DAMAGED"), "{det}");
    let rep = repair_inplace_json(&img_boot);
    assert_eq!(rep["ok"], true, "{rep}");
    run_fsck("/sbin/fsck.exfat", &["-n"], &img_boot);

    // 2. Orphan bit in exFAT Allocation Bitmap -> reclaimed -> fsck.exfat -n exits 0.
    let img_orph = make_real_exfat(dir.path(), "exfat_orph");
    let mut bytes = fs::read(&img_orph).unwrap();
    let heap_sec = u32::from_le_bytes(bytes[88..92].try_into().unwrap()) as usize;
    let sec_shift = bytes[108] as u32;
    let cl_shift = bytes[109] as u32;
    let sec = 1usize << sec_shift;
    let cb = 1usize << (sec_shift + cl_shift);
    let root_cl = u32::from_le_bytes(bytes[96..100].try_into().unwrap()) as usize;
    let root_off = heap_sec * sec + (root_cl - 2) * cb;
    let mut bm_fc = None;
    for i in 0..(cb / 32) {
        let e = &bytes[root_off + i * 32..root_off + (i + 1) * 32];
        if e[0] == 0x81 {
            bm_fc = Some(u32::from_le_bytes(e[20..24].try_into().unwrap()) as usize);
            break;
        }
    }
    let bm_off = heap_sec * sec + (bm_fc.unwrap() - 2) * cb;
    // Flip bit for cluster 200 (unused).
    bytes[bm_off + (200 - 2) / 8] |= 1 << ((200 - 2) % 8);
    fs::write(&img_orph, &bytes).unwrap();
    let det = check_json(&img_orph);
    assert!(has_issue(&det, "EXFAT_ORPHAN_BITMAP_BITS"), "{det}");
    let rep = repair_inplace_json(&img_orph);
    assert_eq!(rep["ok"], true, "{rep}");
    run_fsck("/sbin/fsck.exfat", &["-n"], &img_orph);

    // 3. Corrupt SetChecksum on synthetic exFAT live file -> repaired cleanly.
    let mut exf = fat_fx::ExFat::new();
    let entry = exf.file(
        exf.root,
        "hello.txt",
        b"hello exfat set checksum",
        true,
        false,
    );
    exf.img[entry.at + 2] ^= 0xff;
    let img_sc = dir.path().join("exfat_setcsum.img");
    fs::write(&img_sc, &exf.img).unwrap();
    let det = check_json(&img_sc);
    assert!(has_issue(&det, "EXFAT_SET_CHECKSUM_BAD"), "{det}");
    let rep = repair_inplace_json(&img_sc);
    assert_eq!(rep["ok"], true, "{rep}");
}

#[test]
fn ntfs_boot_orphan_fixup_and_dirty_checks() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Clean NTFS volume (clear synthetic fixture padding bits LCN 2..4 left unused by $MFTMirr).
    let mut b = ntfs_fx::NtfsBuilder::new("CHKNTFS");
    b.mark_range(2, 2, false);
    b.add_resident_file(5, "hello.txt", b"hello ntfs");
    let clean_bytes = b.finish();
    let img_clean = dir.path().join("ntfs_clean.img");
    fs::write(&img_clean, &clean_bytes).unwrap();
    let clean = check_json(&img_clean);
    assert_eq!(clean["ok"], true, "clean ntfs failed check: {clean}");
    assert_eq!(clean["filesystem"], "ntfs");

    // 2. Corrupt primary boot sector -> restored from backup.
    let img_boot = dir.path().join("ntfs_boot.img");
    let mut corrupted = clean_bytes.clone();
    corrupted[0..512].fill(0);
    fs::write(&img_boot, &corrupted).unwrap();
    let det = check_json(&img_boot);
    assert!(has_issue(&det, "NTFS_PRIMARY_BOOT_DAMAGED"), "{det}");
    let rep = repair_inplace_json(&img_boot);
    assert_eq!(rep["ok"], true, "{rep}");

    // 3. Orphan cluster bit in $Bitmap -> reclaimed cleanly.
    let mut b2 = ntfs_fx::NtfsBuilder::new("CHKNTFS");
    b2.mark_range(2, 2, false);
    b2.add_resident_file(5, "hello.txt", b"hello ntfs");
    b2.mark_range(200, 1, true);
    let img_orph = dir.path().join("ntfs_orph.img");
    fs::write(&img_orph, b2.finish()).unwrap();
    let det = check_json(&img_orph);
    assert!(has_issue(&det, "NTFS_ORPHAN_BITMAP_BITS"), "{det}");
    let rep = repair_inplace_json(&img_orph);
    assert_eq!(rep["ok"], true, "{rep}");

    // 4. Bad USA fixup on in-use MFT record -> detected, refused safely (0 bytes written).
    let mut b3 = ntfs_fx::NtfsBuilder::new("CHKNTFS");
    let rec_id = b3.add_resident_file(5, "badfixup.txt", b"data");
    let rec_off = b3.mft_record_offset(rec_id);
    let mut raw = b3.finish();
    raw[rec_off + 510] ^= 0xff; // break first 512-byte sector USA trailer
    let img_fixup = dir.path().join("ntfs_fixup.img");
    fs::write(&img_fixup, &raw).unwrap();
    let h = sha256_file(&img_fixup);
    let rep = repair_inplace_json(&img_fixup);
    assert_eq!(rep["ok"], false, "{rep}");
    assert_eq!(rep["applied"], false, "{rep}");
    assert_eq!(rep["bytes_written"], 0, "{rep}");
    assert!(has_issue(&rep, "NTFS_MFT_FIXUP_BAD"), "{rep}");
    assert_eq!(sha256_file(&img_fixup), h);

    // 5. Dirty $Volume flag -> detected, refused safely (0 bytes written).
    let mut b4 = ntfs_fx::NtfsBuilder::new("CHKNTFS");
    b4.set_dirty(true);
    let img_dirty = dir.path().join("ntfs_dirty.img");
    fs::write(&img_dirty, b4.finish()).unwrap();
    let h = sha256_file(&img_dirty);
    let rep = repair_inplace_json(&img_dirty);
    assert_eq!(rep["ok"], false, "{rep}");
    assert_eq!(rep["bytes_written"], 0, "{rep}");
    assert!(has_issue(&rep, "NTFS_VOLUME_DIRTY"), "{rep}");
    assert_eq!(sha256_file(&img_dirty), h);
}

fn build_clean_hfs_plus() -> Vec<u8> {
    let bs = 4096usize;
    let total_blocks = 64u32;
    let mut img = vec![0u8; total_blocks as usize * bs];

    let put_be16 =
        |buf: &mut [u8], at: usize, v: u16| buf[at..at + 2].copy_from_slice(&v.to_be_bytes());
    let put_be32 =
        |buf: &mut [u8], at: usize, v: u32| buf[at..at + 4].copy_from_slice(&v.to_be_bytes());
    let put_be64 =
        |buf: &mut [u8], at: usize, v: u64| buf[at..at + 8].copy_from_slice(&v.to_be_bytes());
    let enc_fork = |buf: &mut [u8], at: usize, size: u64, exts: &[(u32, u32)]| {
        let total: u32 = exts.iter().map(|&(_, c)| c).sum();
        put_be64(buf, at, size);
        put_be32(buf, at + 8, bs as u32);
        put_be32(buf, at + 12, total);
        for (i, &(s, c)) in exts.iter().enumerate() {
            put_be32(buf, at + 16 + i * 8, s);
            put_be32(buf, at + 20 + i * 8, c);
        }
    };
    let make_node = |kind: i8, height: u8, recs: &[Vec<u8>]| -> Vec<u8> {
        let mut n = vec![0u8; bs];
        n[8] = kind as u8;
        n[9] = height;
        put_be16(&mut n, 10, recs.len() as u16);
        let mut off = 14usize;
        for (i, r) in recs.iter().enumerate() {
            put_be16(&mut n, bs - 2 * (i + 1), off as u16);
            n[off..off + r.len()].copy_from_slice(r);
            off += r.len();
        }
        put_be16(&mut n, bs - 2 * (recs.len() + 1), off as u16);
        n
    };
    let cat_key = |parent: u32, name: &str| -> Vec<u8> {
        let utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let klen = (6 + utf16.len()) as u16;
        let mut k = Vec::with_capacity(2 + klen as usize);
        k.extend_from_slice(&klen.to_be_bytes());
        k.extend_from_slice(&parent.to_be_bytes());
        k.extend_from_slice(&((utf16.len() / 2) as u16).to_be_bytes());
        k.extend_from_slice(&utf16);
        k
    };

    // Blocks: 0=VH, 1=AllocFile, 2..4=Extents(hdr+empty), 4..6=Catalog(hdr+leaf), 10=hello.txt, 63=AltVH
    let payload = b"clean hfs+ file payload";
    img[10 * bs..10 * bs + payload.len()].copy_from_slice(payload);

    // Allocation bitmap (MSB-first): 0,1,2,3,4,5,10,63 used => 8 used, 56 free.
    let used = [0u32, 1, 2, 3, 4, 5, 10, 63];
    for &blk in &used {
        img[bs + (blk / 8) as usize] |= 1u8 << (7 - (blk % 8));
    }

    // Extents Overflow B-tree (empty).
    let mut ehdr = vec![0u8; 106];
    put_be16(&mut ehdr, 0x12, bs as u16);
    put_be16(&mut ehdr, 0x14, 10);
    put_be32(&mut ehdr, 0x16, 2);
    ehdr[0x25] = 0xBC;
    put_be32(&mut ehdr, 0x26, 2);
    img[2 * bs..3 * bs].copy_from_slice(&make_node(1, 0, &[ehdr]));

    // Catalog B-tree with strictly sorted keys: (1,"CleanVol") then (2,"hello.txt").
    let mut chdr = vec![0u8; 106];
    put_be16(&mut chdr, 0x00, 1);
    put_be32(&mut chdr, 0x02, 1);
    put_be32(&mut chdr, 0x06, 2);
    put_be32(&mut chdr, 0x0A, 1);
    put_be32(&mut chdr, 0x0E, 1);
    put_be16(&mut chdr, 0x12, bs as u16);
    put_be16(&mut chdr, 0x14, 516);
    put_be32(&mut chdr, 0x16, 2);
    chdr[0x25] = 0xCF;
    put_be32(&mut chdr, 0x26, 2);
    img[4 * bs..5 * bs].copy_from_slice(&make_node(1, 0, &[chdr]));

    let mut root_rec = cat_key(1, "CleanVol");
    let mut folder = vec![0u8; 88];
    put_be16(&mut folder, 0, 1);
    put_be32(&mut folder, 8, 2);
    root_rec.extend_from_slice(&folder);

    let mut file_rec = cat_key(2, "hello.txt");
    let mut file = vec![0u8; 248];
    put_be16(&mut file, 0, 2);
    put_be32(&mut file, 8, 16);
    enc_fork(&mut file, 0x58, payload.len() as u64, &[(10, 1)]);
    file_rec.extend_from_slice(&file);

    img[5 * bs..6 * bs].copy_from_slice(&make_node(-1, 1, &[root_rec, file_rec]));

    // Volume Header (primary @ 1024, alternate @ len - 1024).
    let mut vh = [0u8; 512];
    put_be16(&mut vh, 0x00, 0x482B); // "H+"
    put_be16(&mut vh, 0x02, 4);
    put_be32(&mut vh, 0x04, 1 << 8); // kHFSVolumeUnmountedBit
    put_be32(&mut vh, 0x20, 1);
    put_be32(&mut vh, 0x24, 1);
    put_be32(&mut vh, 0x28, bs as u32);
    put_be32(&mut vh, 0x2C, total_blocks);
    put_be32(&mut vh, 0x30, total_blocks - used.len() as u32);
    put_be32(&mut vh, 0x40, 17);
    enc_fork(&mut vh, 0x70, bs as u64, &[(1, 1)]);
    enc_fork(&mut vh, 0xC0, (2 * bs) as u64, &[(2, 2)]);
    enc_fork(&mut vh, 0x110, (2 * bs) as u64, &[(4, 2)]);
    img[1024..1536].copy_from_slice(&vh);
    let alt_off = img.len() - 1024;
    img[alt_off..alt_off + 512].copy_from_slice(&vh);
    img
}

#[test]
fn hfs_vh_orphan_and_dirty_checks() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Clean HFS+ volume.
    let clean_bytes = build_clean_hfs_plus();
    let img_clean = dir.path().join("hfs_clean.img");
    fs::write(&img_clean, &clean_bytes).unwrap();
    let clean = check_json(&img_clean);
    assert_eq!(clean["ok"], true, "clean hfs+ failed check: {clean}");
    assert_eq!(clean["filesystem"], "hfs+");

    // 2. Corrupt primary Volume Header -> restored from alternate.
    let mut vh_bad = clean_bytes.clone();
    vh_bad[1024..1536].fill(0);
    let img_vh = dir.path().join("hfs_vh.img");
    fs::write(&img_vh, &vh_bad).unwrap();
    let det = check_json(&img_vh);
    assert!(has_issue(&det, "HFS_PRIMARY_VH_DAMAGED"), "{det}");
    let rep = repair_inplace_json(&img_vh);
    assert_eq!(rep["ok"], true, "{rep}");

    // 3. Orphan MSB-first Allocation File bit (block 40) -> reclaimed & freeBlocks fixed.
    let mut orph_bytes = clean_bytes.clone();
    let blk: usize = 40;
    orph_bytes[4096 + blk / 8] |= 1 << (7 - (blk % 8));
    let img_orph = dir.path().join("hfs_orph.img");
    fs::write(&img_orph, &orph_bytes).unwrap();
    let det = check_json(&img_orph);
    assert!(has_issue(&det, "HFS_ORPHAN_BITMAP_BITS"), "{det}");
    let rep = repair_inplace_json(&img_orph);
    assert_eq!(rep["ok"], true, "{rep}");

    // 4. Out-of-order catalog B-tree (from synthetic fixture) -> detected, refused (0 bytes written).
    let fx_unsorted = mac_fx::build_hfs_image(false, true, false, false);
    let img_bt = dir.path().join("hfs_btree.img");
    fs::write(&img_bt, &fx_unsorted.bytes).unwrap();
    let h = sha256_file(&img_bt);
    let rep = repair_inplace_json(&img_bt);
    assert_eq!(rep["ok"], false, "{rep}");
    assert_eq!(rep["applied"], false, "{rep}");
    assert_eq!(rep["bytes_written"], 0, "{rep}");
    assert!(has_issue(&rep, "HFS_BTREE_CORRUPT"), "{rep}");
    assert_eq!(sha256_file(&img_bt), h);

    // 5. Dirty flag (kHFSVolumeUnmountedBit cleared) -> detected, refused (0 bytes written).
    let mut dirty = clean_bytes;
    dirty[1024 + 0x04..1024 + 0x08].copy_from_slice(&0u32.to_be_bytes());
    let img_dirty = dir.path().join("hfs_dirty.img");
    fs::write(&img_dirty, &dirty).unwrap();
    let h = sha256_file(&img_dirty);
    let rep = repair_inplace_json(&img_dirty);
    assert_eq!(rep["ok"], false, "{rep}");
    assert_eq!(rep["bytes_written"], 0, "{rep}");
    assert!(has_issue(&rep, "HFS_DIRTY_FLAG"), "{rep}");
    assert_eq!(sha256_file(&img_dirty), h);
}

#[test]
fn apfs_fletcher64_check_and_repair_refused() {
    let dir = tempfile::tempdir().unwrap();
    let fx = mac_fx::build_apfs_image(false);

    // 1. Clean APFS check.
    let img_clean = dir.path().join("apfs_clean.img");
    fs::write(&img_clean, &fx.bytes).unwrap();
    let clean = check_json(&img_clean);
    assert_eq!(clean["ok"], true, "clean apfs failed check: {clean}");
    assert_eq!(clean["filesystem"], "apfs");
    assert_eq!(clean["repair_supported"], false);

    // 2. Corrupt NXSB Fletcher-64 checksum.
    let mut bad = fx.bytes.clone();
    bad[0] ^= 0xff;
    let img_bad = dir.path().join("apfs_bad.img");
    fs::write(&img_bad, &bad).unwrap();
    let h = sha256_file(&img_bad);
    let det = check_json(&img_bad);
    assert_eq!(det["ok"], false, "{det}");
    assert!(has_issue(&det, "APFS_NXSB_CHECKSUM_BAD"), "{det}");
    assert_eq!(
        issue_repairable(&det, "APFS_NXSB_CHECKSUM_BAD"),
        Some(false)
    );
    assert_eq!(sha256_file(&img_bad), h);

    // 3. --repair refused with APFS_REPAIR_UNSUPPORTED (exit 20, 0 bytes written).
    let out = run_necrofs(&[
        "check",
        "--source",
        img_bad.to_str().unwrap(),
        "--repair",
        "--dry-run",
    ]);
    assert_eq!(out.status.code(), Some(20), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("APFS_REPAIR_UNSUPPORTED"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(sha256_file(&img_bad), h);
}

#[test]
fn safety_gates_dry_run_flags_agent_out_image_and_container() {
    let dir = tempfile::tempdir().unwrap();
    let img = make_real_ext4(dir.path(), "gate_ext4", 160);
    let mut bytes = fs::read(&img).unwrap();
    bytes[1024..2048].fill(0);
    fs::write(&img, &bytes).unwrap();
    let orig_hash = sha256_file(&img);
    let p = img.to_str().unwrap();

    // --repair without write flags defaults to --dry-run (0 bytes written).
    let dry = run_necrofs(&["check", "--source", p, "--repair", "--json"]);
    assert!(dry.status.success());
    let dry_v: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_v["mode"], "dry_run");
    assert_eq!(dry_v["applied"], false);
    assert_eq!(dry_v["bytes_written"], 0);
    assert_eq!(sha256_file(&img), orig_hash);

    // Single write flags refused (exit 2).
    assert_eq!(
        run_necrofs(&["check", "--source", p, "--repair", "--allow-write"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run_necrofs(&[
            "check",
            "--source",
            p,
            "--repair",
            "--i-understand-this-erases",
            p,
        ])
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        run_necrofs(&[
            "check",
            "--source",
            p,
            "--repair",
            "--allow-write",
            "--i-understand-this-erases",
            "wrong-source.img",
        ])
        .status
        .code(),
        Some(2)
    );
    assert_eq!(sha256_file(&img), orig_hash);

    // --agent with write flags refused with HUMAN_REQUIRED (exit 22).
    let ag = run_necrofs(&[
        "--agent",
        "check",
        "--source",
        p,
        "--repair",
        "--allow-write",
        "--i-understand-this-erases",
        p,
    ]);
    assert_eq!(ag.status.code(), Some(22));
    assert!(
        String::from_utf8_lossy(&ag.stdout).contains("HUMAN_REQUIRED"),
        "{}",
        String::from_utf8_lossy(&ag.stdout)
    );
    assert_eq!(sha256_file(&img), orig_hash);

    // --out-image repairs copy while preserving source SHA-256.
    let out_copy = dir.path().join("repaired_copy.img");
    let oi = run_necrofs(&[
        "check",
        "--source",
        p,
        "--repair",
        "--out-image",
        out_copy.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        oi.status.success(),
        "{}",
        String::from_utf8_lossy(&oi.stderr)
    );
    let oi_v: Value = serde_json::from_slice(&oi.stdout).unwrap();
    assert_eq!(oi_v["mode"], "out_image");
    assert_eq!(oi_v["applied"], true);
    assert_eq!(oi_v["post_check_ok"], true);
    assert_eq!(oi_v["ok"], true);
    assert_eq!(sha256_file(&img), orig_hash, "source image was modified!");
    run_fsck("/sbin/e2fsck", &["-fn"], &out_copy);

    // READONLY_CONTAINER works for read-only check and refuses --repair (exit 20).
    let raw_fat = make_real_fat32(dir.path(), "cont_fat");
    let qcow_bytes = containers::build_qcow2(&fs::read(&raw_fat).unwrap(), 16, 3, false, false);
    let qcow = dir.path().join("disk.qcow2");
    fs::write(&qcow, qcow_bytes).unwrap();
    let qc_check = check_json(&qcow);
    assert_eq!(qc_check["ok"], true, "{qc_check}");
    assert_eq!(qc_check["filesystem"], "fat32");

    let qc_rep = run_necrofs(&[
        "check",
        "--source",
        qcow.to_str().unwrap(),
        "--repair",
        "--dry-run",
    ]);
    assert_eq!(qc_rep.status.code(), Some(20));
    assert!(
        String::from_utf8_lossy(&qc_rep.stderr).contains("READONLY_CONTAINER"),
        "{}",
        String::from_utf8_lossy(&qc_rep.stderr)
    );
}
