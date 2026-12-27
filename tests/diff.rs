//! End-to-end integration tests for `necrofs diff` and `necrofs::diff::diff_images`.
//!
//! Purely in-memory synthetic Ext4/FAT/GPT/QCOW2 images plus `necrofs image create --format e01`.
//! Zero mounts, zero external tools, zero `/dev` access.

#[path = "common/containers.rs"]
mod containers;
#[path = "common/fat.rs"]
mod fat;

use necrofs::diff::{DiffOptions, diff_images};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Seek, SeekFrom, Write},
    path::Path,
    process::Command,
};

const BS: usize = 4096;
const TOTAL_BLOCKS: u64 = 256;
const INODE_SIZE: u16 = 256;
const INODES_PER_GROUP: u32 = 64;
const ROOT_INO: u32 = 2;
const GDT_BLK: u64 = 1;
const BLOCK_BITMAP_BLK: u64 = 2;
const INODE_BITMAP_BLK: u64 = 3;
const INODE_TABLE_BLK: u64 = 4; // 4 blocks: 4..8
const FIRST_FREE_BLK: u64 = 8;
const S_EXTENTS: u32 = 0x0008_0000;
const S_IFREG: u16 = 0x8000;
const S_IFDIR: u16 = 0x4000;
const UUID: [u8; 16] = [
    0x42, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
];
const GPT_BASIC_DATA_GUID: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];

fn kernel_crc32c(previous: u32, data: &[u8]) -> u32 {
    !crc32c::crc32c_append(!previous, data)
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(bytes);
    c.sum()
}

fn put_le16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_le32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn set_bit(bitmap: &mut [u8], idx: usize) {
    bitmap[idx / 8] |= 1 << (idx % 8);
}

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sha256_file(path: &Path) -> String {
    sha256_bytes(&fs::read(path).expect("read file"))
}

/// Deterministic pseudo-random bytes with Shannon entropy >= 7.9 bits/byte.
fn high_entropy_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state >> 32) as u8);
    }
    out
}

struct InodeSpec {
    mode: u16,
    size: u64,
    links: u16,
    mtime: u32,
    generation: u32,
    phys_start: u64,
    len_blocks: u16,
}

fn write_extent_inode(buf: &mut [u8], spec: InodeSpec) {
    put_le16(buf, 0x00, spec.mode);
    put_le32(buf, 0x04, spec.size as u32);
    put_le32(buf, 0x08, spec.mtime);
    put_le32(buf, 0x0c, spec.mtime);
    put_le32(buf, 0x10, spec.mtime);
    put_le16(buf, 0x1a, spec.links);
    put_le32(buf, 0x1c, u32::from(spec.len_blocks) * (BS as u32 / 512));
    put_le32(buf, 0x20, S_EXTENTS);
    put_le16(buf, 0x28, 0xf30a);
    put_le16(buf, 0x2a, if spec.len_blocks > 0 { 1 } else { 0 });
    put_le16(buf, 0x2c, 4);
    put_le16(buf, 0x2e, 0);
    if spec.len_blocks > 0 {
        put_le32(buf, 0x34, 0);
        put_le16(buf, 0x38, spec.len_blocks);
        put_le16(buf, 0x3a, (spec.phys_start >> 32) as u16);
        put_le32(buf, 0x3c, spec.phys_start as u32);
    }
    put_le32(buf, 0x64, spec.generation);
    put_le32(buf, 0x6c, (spec.size >> 32) as u32);
    put_le16(buf, 0x80, 32);
}

fn dir_block(seed: u32, dir_ino: u32, dir_gen: u32, entries: &[(u32, &str, u8)]) -> Vec<u8> {
    let mut blk = vec![0u8; BS];
    let limit = BS - 12;
    let mut pos = 0usize;
    for (idx, &(ino, name, ftype)) in entries.iter().enumerate() {
        let nb = name.as_bytes();
        let min_len = (8 + nb.len()).next_multiple_of(4);
        let rec_len = if idx + 1 == entries.len() {
            limit - pos
        } else {
            min_len
        };
        put_le32(&mut blk, pos, ino);
        put_le16(&mut blk, pos + 4, rec_len as u16);
        blk[pos + 6] = nb.len() as u8;
        blk[pos + 7] = ftype;
        blk[pos + 8..pos + 8 + nb.len()].copy_from_slice(nb);
        pos += rec_len;
    }
    let tail = BS - 12;
    put_le32(&mut blk, tail, 0);
    put_le16(&mut blk, tail + 4, 12);
    blk[tail + 6] = 0;
    blk[tail + 7] = 0xDE;
    let mut sum = kernel_crc32c(seed, &dir_ino.to_le_bytes());
    sum = kernel_crc32c(sum, &dir_gen.to_le_bytes());
    sum = kernel_crc32c(sum, &blk[..BS - 4]);
    put_le32(&mut blk, BS - 4, sum);
    blk
}

/// Build a valid, clean 1 MiB Ext4 image from a map of absolute paths to `(bytes, mtime)`.
fn build_ext4_tree(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut img = vec![0u8; TOTAL_BLOCKS as usize * BS];
    let seed = kernel_crc32c(u32::MAX, &UUID);

    // Assign deterministic inode numbers and data blocks.
    let mut dir_inos: BTreeMap<String, u32> = BTreeMap::new();
    dir_inos.insert("/".to_owned(), ROOT_INO);
    let mut dir_children: BTreeMap<String, Vec<(u32, String, u8)>> = BTreeMap::new();
    dir_children.insert("/".to_owned(), Vec::new());

    let mut next_ino = 12u32;
    let mut next_blk = FIRST_FREE_BLK;
    let mut allocated_blocks: Vec<u64> = (0..FIRST_FREE_BLK).collect();
    let mut allocated_inos: Vec<u32> = (1..=11).collect();

    // First allocate directories.
    let mut parent_dirs = Vec::new();
    for &(path, _, _) in files {
        let trimmed = path.trim_start_matches('/');
        let parts: Vec<&str> = trimmed.split('/').collect();
        let mut cur = String::new();
        for dir in &parts[..parts.len().saturating_sub(1)] {
            cur.push('/');
            cur.push_str(dir);
            if !dir_inos.contains_key(&cur) {
                parent_dirs.push(cur.clone());
                dir_inos.insert(cur.clone(), next_ino);
                dir_children.insert(cur.clone(), Vec::new());
                allocated_inos.push(next_ino);
                next_ino += 1;
            }
        }
    }
    for dir_path in &parent_dirs {
        let ino = dir_inos[dir_path];
        let (parent, name) = match dir_path.rsplit_once('/') {
            Some(("", n)) => ("/", n),
            Some((p, n)) => (p, n),
            None => ("/", dir_path.as_str()),
        };
        dir_children
            .get_mut(parent)
            .unwrap()
            .push((ino, name.to_owned(), 2));
    }

    // Write file inodes and data blocks.
    let itable_base = INODE_TABLE_BLK as usize * BS;
    for &(path, data, mtime) in files {
        let (parent, name) = match path.rsplit_once('/') {
            Some(("", n)) => ("/", n),
            Some((p, n)) => (p, n),
            None => ("/", path),
        };
        let ino = next_ino;
        next_ino += 1;
        allocated_inos.push(ino);
        dir_children
            .get_mut(parent)
            .unwrap()
            .push((ino, name.to_owned(), 1));

        let nblocks = data.len().div_ceil(BS);
        let phys_start = if nblocks > 0 { next_blk } else { 0 };
        for i in 0..nblocks {
            let blk = next_blk;
            next_blk += 1;
            allocated_blocks.push(blk);
            let start = i * BS;
            let end = (start + BS).min(data.len());
            let dst = blk as usize * BS;
            img[dst..dst + (end - start)].copy_from_slice(&data[start..end]);
        }
        let mut inode = [0u8; INODE_SIZE as usize];
        write_extent_inode(
            &mut inode,
            InodeSpec {
                mode: S_IFREG | 0o644,
                size: data.len() as u64,
                links: 1,
                mtime,
                generation: 100 + ino,
                phys_start,
                len_blocks: nblocks as u16,
            },
        );
        let off = itable_base + (ino as usize - 1) * INODE_SIZE as usize;
        img[off..off + INODE_SIZE as usize].copy_from_slice(&inode);
    }

    // Write directory blocks and inodes.
    for (dir_path, ino) in &dir_inos {
        let blk = next_blk;
        next_blk += 1;
        allocated_blocks.push(blk);
        let parent_path = if dir_path == "/" {
            "/"
        } else {
            match dir_path.rsplit_once('/') {
                Some(("", _)) | None => "/",
                Some((p, _)) => p,
            }
        };
        let parent_ino = dir_inos[parent_path];
        let mut entries_owned = vec![
            (*ino, ".".to_owned(), 2u8),
            (parent_ino, "..".to_owned(), 2u8),
        ];
        entries_owned.extend(dir_children[dir_path].iter().cloned());
        let entries_ref: Vec<(u32, &str, u8)> = entries_owned
            .iter()
            .map(|(i, n, t)| (*i, n.as_str(), *t))
            .collect();
        let dir_gen = 10 + *ino;
        let dblk = dir_block(seed, *ino, dir_gen, &entries_ref);
        let dst = blk as usize * BS;
        img[dst..dst + BS].copy_from_slice(&dblk);

        let mut inode = [0u8; INODE_SIZE as usize];
        write_extent_inode(
            &mut inode,
            InodeSpec {
                mode: S_IFDIR | 0o755,
                size: BS as u64,
                links: 2,
                mtime: 1_700_000_000,
                generation: dir_gen,
                phys_start: blk,
                len_blocks: 1,
            },
        );
        let off = itable_base + (*ino as usize - 1) * INODE_SIZE as usize;
        img[off..off + INODE_SIZE as usize].copy_from_slice(&inode);
    }

    // Bitmaps.
    let bmap = &mut img[BLOCK_BITMAP_BLK as usize * BS..(BLOCK_BITMAP_BLK as usize + 1) * BS];
    for &b in &allocated_blocks {
        set_bit(bmap, b as usize);
    }
    let imap = &mut img[INODE_BITMAP_BLK as usize * BS..(INODE_BITMAP_BLK as usize + 1) * BS];
    for &ino in &allocated_inos {
        set_bit(imap, ino as usize - 1);
    }

    // Group descriptor with checksum.
    let gdt = &mut img[GDT_BLK as usize * BS..(GDT_BLK as usize + 1) * BS];
    put_le32(gdt, 0x00, BLOCK_BITMAP_BLK as u32);
    put_le32(gdt, 0x04, INODE_BITMAP_BLK as u32);
    put_le32(gdt, 0x08, INODE_TABLE_BLK as u32);
    let mut gd_crc = kernel_crc32c(seed, &0u32.to_le_bytes());
    gd_crc = kernel_crc32c(gd_crc, &gdt[..0x1e]);
    gd_crc = kernel_crc32c(gd_crc, &[0, 0]);
    gd_crc = kernel_crc32c(gd_crc, &gdt[0x20..64]);
    put_le16(gdt, 0x1e, gd_crc as u16);

    // Superblock (no journal, Ext4 extent + metadata_csum).
    let sb = &mut img[1024..2048];
    put_le32(sb, 0x00, INODES_PER_GROUP);
    put_le32(sb, 0x04, TOTAL_BLOCKS as u32);
    put_le32(
        sb,
        0x0c,
        (TOTAL_BLOCKS as usize - allocated_blocks.len()) as u32,
    );
    put_le32(sb, 0x10, INODES_PER_GROUP - allocated_inos.len() as u32);
    put_le32(sb, 0x14, 0);
    put_le32(sb, 0x18, 2); // 4096-byte blocks
    put_le32(sb, 0x1c, 2);
    put_le32(sb, 0x20, TOTAL_BLOCKS as u32);
    put_le32(sb, 0x28, INODES_PER_GROUP);
    put_le16(sb, 0x38, 0xef53);
    put_le16(sb, 0x3a, 1);
    put_le32(sb, 0x4c, 1);
    put_le16(sb, 0x58, INODE_SIZE);
    put_le32(sb, 0x5c, 0);
    put_le32(sb, 0x60, 2 | 64 | 128);
    put_le32(sb, 0x64, 0x400 | 64);
    sb[0x68..0x78].copy_from_slice(&UUID);
    put_le16(sb, 0xfe, 64);
    let sb_csum = kernel_crc32c(u32::MAX, &sb[..0x3fc]);
    put_le32(sb, 0x3fc, sb_csum);

    img
}

fn write_gpt_disk(path: &Path, part_start: u64, part_bytes: &[u8], part_name: &str) {
    let part_end_aligned =
        (part_start + part_bytes.len() as u64).div_ceil(1024 * 1024) * 1024 * 1024;
    let disk_size = part_end_aligned + 1024 * 1024;
    let mut f = File::create(path).expect("create GPT disk");
    f.set_len(disk_size).expect("set disk len");
    f.seek(SeekFrom::Start(part_start)).unwrap();
    f.write_all(part_bytes).unwrap();

    let last_lba = disk_size / 512 - 1;
    let mut mbr = [0u8; 512];
    mbr[510..512].copy_from_slice(&[0x55, 0xaa]);
    mbr[446 + 4] = 0xee;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[446 + 12..446 + 16].copy_from_slice(&(last_lba.min(u32::MAX as u64) as u32).to_le_bytes());
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(&mbr).unwrap();

    let mut entries = vec![0u8; 128 * 128];
    let e = &mut entries[..128];
    e[0..16].copy_from_slice(&GPT_BASIC_DATA_GUID);
    e[16] = 1;
    e[17] = 0x42;
    let start_lba = part_start / 512;
    let end_lba = start_lba + (part_bytes.len() as u64).div_ceil(512) - 1;
    e[32..40].copy_from_slice(&start_lba.to_le_bytes());
    e[40..48].copy_from_slice(&end_lba.to_le_bytes());
    for (j, unit) in part_name.encode_utf16().take(36).enumerate() {
        e[56 + j * 2..58 + j * 2].copy_from_slice(&unit.to_le_bytes());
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
        h[56..72].copy_from_slice(&[0x33; 16]);
        h[72..80].copy_from_slice(&table_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let h_crc = crc32(&h[..92]);
        h[16..20].copy_from_slice(&h_crc.to_le_bytes());
        f.seek(SeekFrom::Start(hdr_lba * 512)).unwrap();
        f.write_all(&h).unwrap();
        f.seek(SeekFrom::Start(table_lba * 512)).unwrap();
        f.write_all(&entries).unwrap();
    }
    f.flush().unwrap();
}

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

fn expected_changed_ranges(a: &[u8], b: &[u8], block_size: usize) -> (Vec<[u64; 2]>, u64) {
    let total = a.len().max(b.len());
    let mut ranges: Vec<[u64; 2]> = Vec::new();
    let mut pos = 0usize;
    while pos < total {
        let end = (pos + block_size).min(total);
        let sa = if pos < a.len() {
            &a[pos..end.min(a.len())]
        } else {
            &[]
        };
        let sb = if pos < b.len() {
            &b[pos..end.min(b.len())]
        } else {
            &[]
        };
        if sa != sb {
            if let Some(last) = ranges.last_mut()
                && last[1] == pos as u64
            {
                last[1] = end as u64;
            } else {
                ranges.push([pos as u64, end as u64]);
            }
        }
        pos = end;
    }
    let changed: u64 = ranges.iter().map(|&[s, e]| e - s).sum();
    (ranges, changed)
}

fn build_ext4_ransomware_pair() -> (Vec<u8>, Vec<u8>) {
    let keep = b"Unchanged quarterly summary document.\n".repeat(40);
    let notes_v1 = b"Team meeting notes version 1.\n".repeat(16);
    let notes_v2 = b"Team meeting notes version 2 with extra action items.\n".repeat(16);
    let cfg_v1 = b"host=localhost\nport=8080\nmode=production\n".repeat(100);
    let cfg_enc = high_entropy_bytes(4096, 1001);
    let report_plain = b"Confidential annual financial report line item.\n".repeat(90);
    let report_enc = high_entropy_bytes(4200, 2002);
    let move_data = b"Archived evidence note that moved directories.\n".repeat(20);
    let new_note = b"Ransomware note created during attack (plain text).\n".repeat(8);
    let old_tmp = b"Temporary build artifact removed before snapshot.\n".repeat(4);

    let before = build_ext4_tree(&[
        ("/docs/keep.txt", &keep, 1_700_000_010),
        ("/docs/notes.txt", &notes_v1, 1_700_000_020),
        ("/docs/config.ini", &cfg_v1, 1_700_000_030),
        ("/docs/report.txt", &report_plain, 1_700_000_040),
        ("/archive/move_me.txt", &move_data, 1_700_000_050),
        ("/tmp/old.txt", &old_tmp, 1_700_000_060),
        ("/tmp/empty_a.txt", b"", 1_700_000_070),
    ]);
    let after = build_ext4_tree(&[
        ("/docs/keep.txt", &keep, 1_700_000_010),
        ("/docs/notes.txt", &notes_v2, 1_700_000_120),
        ("/docs/config.ini", &cfg_enc, 1_700_000_130),
        ("/docs/report.txt.locked", &report_enc, 1_700_000_140),
        ("/renamed/moved.txt", &move_data, 1_700_000_150),
        ("/docs/new_note.txt", &new_note, 1_700_000_160),
        ("/tmp/empty_b.txt", b"", 1_700_000_170),
    ]);
    (before, after)
}

fn paths_of(arr: &Value, key: &str) -> Vec<String> {
    arr.as_array()
        .unwrap()
        .iter()
        .map(|v| v[key].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn ext4_ransomware_diff_json_text_agent_and_readonly() {
    let dir = tempfile::tempdir().unwrap();
    let (before_bytes, after_bytes) = build_ext4_ransomware_pair();
    let before_path = dir.path().join("before.img");
    let after_path = dir.path().join("after.img");
    fs::write(&before_path, &before_bytes).unwrap();
    fs::write(&after_path, &after_bytes).unwrap();
    let before_sha = sha256_file(&before_path);
    let after_sha = sha256_file(&after_path);
    let b_s = before_path.to_str().unwrap();
    let a_s = after_path.to_str().unwrap();

    // JSON output
    let rep = run_json(&["diff", "--before", b_s, "--after", a_s, "--json"]);
    assert_eq!(rep["before_file_count"], 7);
    assert_eq!(rep["after_file_count"], 7);
    assert_eq!(rep["unchanged_count"], 1);
    assert_eq!(
        paths_of(&rep["created"], "path"),
        vec![
            "/docs/new_note.txt",
            "/docs/report.txt.locked",
            "/tmp/empty_b.txt"
        ]
    );
    assert_eq!(
        paths_of(&rep["deleted"], "path"),
        vec!["/docs/report.txt", "/tmp/empty_a.txt", "/tmp/old.txt"]
    );
    assert_eq!(
        paths_of(&rep["modified"], "path"),
        vec!["/docs/config.ini", "/docs/notes.txt"]
    );
    assert_eq!(rep["modified"][0]["ransomware_suspect"], true);
    assert_eq!(rep["modified"][1]["ransomware_suspect"], false);
    assert!(rep["modified"][0]["after_entropy"].as_f64().unwrap() >= 7.8);
    assert!(rep["modified"][0]["entropy_delta"].as_f64().unwrap() >= 1.5);
    assert_eq!(rep["renamed"].as_array().unwrap().len(), 1);
    assert_eq!(rep["renamed"][0]["before_path"], "/archive/move_me.txt");
    assert_eq!(rep["renamed"][0]["after_path"], "/renamed/moved.txt");

    let suspects = rep["ransomware_suspect"].as_array().unwrap();
    assert_eq!(suspects.len(), 2);
    assert_eq!(suspects[0]["reason"], "entropy_jump");
    assert_eq!(suspects[0]["before_path"], "/docs/config.ini");
    assert_eq!(suspects[0]["after_path"], "/docs/config.ini");
    assert_eq!(suspects[1]["reason"], "deleted_replaced_by_high_entropy");
    assert_eq!(suspects[1]["before_path"], "/docs/report.txt");
    assert_eq!(suspects[1]["after_path"], "/docs/report.txt.locked");
    assert!(rep.get("block_diff").is_none());

    // Human-readable output
    let (code, stdout, stderr) = run(&["diff", "--before", b_s, "--after", a_s]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(
        stdout.contains(
            "3 created, 3 deleted, 2 modified, 1 renamed, 1 unchanged, 2 ransomware suspect"
        ),
        "{stdout}"
    );
    assert!(stdout.contains("/docs/report.txt.locked"), "{stdout}");
    assert!(
        stdout.contains("/archive/move_me.txt -> /renamed/moved.txt"),
        "{stdout}"
    );

    // --agent mode with --blocks
    let (code, stdout, stderr) = run(&[
        "--agent", "diff", "--before", b_s, "--after", a_s, "--blocks",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.first().unwrap()["event"], "start");
    assert_eq!(lines.first().unwrap()["command"], "diff");
    let final_evt = lines.last().unwrap();
    assert_eq!(final_evt["event"], "result");
    assert_eq!(final_evt["ok"], true);
    assert_eq!(final_evt["exit_code"], 0);
    assert_eq!(
        final_evt["summary"]["ransomware_suspect"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let (exp_ranges, exp_bytes) = expected_changed_ranges(&before_bytes, &after_bytes, 4096);
    assert_eq!(
        final_evt["summary"]["block_diff"]["changed_ranges"],
        serde_json::json!(exp_ranges)
    );
    assert_eq!(
        final_evt["summary"]["block_diff"]["changed_bytes"],
        exp_bytes
    );

    // Strictly read-only verification
    assert_eq!(sha256_file(&before_path), before_sha);
    assert_eq!(sha256_file(&after_path), after_sha);
}

#[test]
fn fat32_ransomware_diff_works_with_long_filenames() {
    let dir = tempfile::tempdir().unwrap();
    let keep = b"Untouched FAT32 baseline file.\n".repeat(10);
    let report_plain = b"Quarterly tax ledger plaintext content.\n".repeat(40);
    let report_enc = high_entropy_bytes(2048, 3003);
    let edit_v1 = b"Draft memo v1.\n".repeat(10);
    let edit_v2 = b"Draft memo v2 updated.\n".repeat(10);
    let moved = b"Unique moved spreadsheet payload.\n".repeat(15);

    let mut fat_before = fat::Fat::new(32);
    fat_before.file(
        fat::Dir::Root,
        Some("keep.txt"),
        b"KEEP    TXT",
        &keep,
        false,
    );
    fat_before.file(
        fat::Dir::Root,
        Some("report.txt"),
        b"REPORT  TXT",
        &report_plain,
        false,
    );
    fat_before.file(
        fat::Dir::Root,
        Some("edit.txt"),
        b"EDIT    TXT",
        &edit_v1,
        false,
    );
    fat_before.file(
        fat::Dir::Root,
        Some("oldname.txt"),
        b"OLDNAM~1TXT",
        &moved,
        false,
    );

    let mut fat_after = fat::Fat::new(32);
    fat_after.file(
        fat::Dir::Root,
        Some("keep.txt"),
        b"KEEP    TXT",
        &keep,
        false,
    );
    fat_after.file(
        fat::Dir::Root,
        Some("report.txt.locked"),
        b"REPORT~1LOC",
        &report_enc,
        false,
    );
    fat_after.file(
        fat::Dir::Root,
        Some("edit.txt"),
        b"EDIT    TXT",
        &edit_v2,
        false,
    );
    fat_after.file(
        fat::Dir::Root,
        Some("newname.txt"),
        b"NEWNAM~1TXT",
        &moved,
        false,
    );

    let b_path = dir.path().join("fat_before.img");
    let a_path = dir.path().join("fat_after.img");
    fs::write(&b_path, &fat_before.img).unwrap();
    fs::write(&a_path, &fat_after.img).unwrap();

    let rep = run_json(&[
        "diff",
        "--before",
        b_path.to_str().unwrap(),
        "--after",
        a_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rep["before_filesystem"], "fat32");
    assert_eq!(rep["after_filesystem"], "fat32");
    assert_eq!(rep["unchanged_count"], 1);
    assert_eq!(
        paths_of(&rep["created"], "path"),
        vec!["/report.txt.locked"]
    );
    assert_eq!(paths_of(&rep["deleted"], "path"), vec!["/report.txt"]);
    assert_eq!(paths_of(&rep["modified"], "path"), vec!["/edit.txt"]);
    assert_eq!(rep["renamed"].as_array().unwrap().len(), 1);
    assert_eq!(rep["renamed"][0]["before_path"], "/oldname.txt");
    assert_eq!(rep["renamed"][0]["after_path"], "/newname.txt");
    assert_eq!(rep["ransomware_suspect"].as_array().unwrap().len(), 1);
    assert_eq!(
        rep["ransomware_suspect"][0]["reason"],
        "deleted_replaced_by_high_entropy"
    );
    assert_eq!(rep["ransomware_suspect"][0]["before_path"], "/report.txt");
    assert_eq!(
        rep["ransomware_suspect"][0]["after_path"],
        "/report.txt.locked"
    );
}

#[test]
fn cross_container_raw_vs_qcow2_and_e01_and_library_api() {
    let dir = tempfile::tempdir().unwrap();
    let (before_bytes, after_bytes) = build_ext4_ransomware_pair();
    let before_raw = dir.path().join("before.img");
    let after_raw = dir.path().join("after.img");
    let before_qcow2 = dir.path().join("before.qcow2");
    let after_qcow2 = dir.path().join("after.qcow2");
    let after_e01 = dir.path().join("after.E01");

    fs::write(&before_raw, &before_bytes).unwrap();
    fs::write(&after_raw, &after_bytes).unwrap();
    fs::write(
        &before_qcow2,
        containers::build_qcow2(&before_bytes, 14, 3, true, false),
    )
    .unwrap();
    fs::write(
        &after_qcow2,
        containers::build_qcow2(&after_bytes, 14, 3, true, false),
    )
    .unwrap();

    // 1. Raw vs identical QCOW2 -> zero file diff, zero block diff.
    let identical = run_json(&[
        "diff",
        "--before",
        before_raw.to_str().unwrap(),
        "--after",
        before_qcow2.to_str().unwrap(),
        "--blocks",
        "--json",
    ]);
    assert!(identical["before_container"].is_null());
    assert_eq!(identical["after_container"], "qcow2-v3");
    assert_eq!(identical["unchanged_count"], 7);
    assert!(identical["created"].as_array().unwrap().is_empty());
    assert!(identical["deleted"].as_array().unwrap().is_empty());
    assert!(identical["modified"].as_array().unwrap().is_empty());
    assert!(identical["renamed"].as_array().unwrap().is_empty());
    assert!(
        identical["ransomware_suspect"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(identical["block_diff"]["changed_bytes"], 0);
    assert_eq!(identical["block_diff"]["changed_ratio"], 0.0);
    assert!(
        identical["block_diff"]["changed_ranges"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 2. Raw before vs modified QCOW2 after with --blocks.
    let qcow_diff = run_json(&[
        "diff",
        "--before",
        before_raw.to_str().unwrap(),
        "--after",
        after_qcow2.to_str().unwrap(),
        "--blocks",
        "--block-size",
        "4096",
        "--json",
    ]);
    let (exp_ranges, exp_bytes) = expected_changed_ranges(&before_bytes, &after_bytes, 4096);
    assert_eq!(qcow_diff["after_container"], "qcow2-v3");
    assert_eq!(qcow_diff["ransomware_suspect"].as_array().unwrap().len(), 2);
    assert_eq!(
        qcow_diff["block_diff"]["changed_ranges"],
        serde_json::json!(exp_ranges)
    );
    assert_eq!(qcow_diff["block_diff"]["changed_bytes"], exp_bytes);

    // 3. Create real E01 via CLI and compare raw vs E01 via public library API (`necrofs::diff`).
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        after_raw.to_str().unwrap(),
        "--format",
        "e01",
        "--out",
        after_e01.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");

    let lib_report = diff_images(
        &before_raw,
        &after_e01,
        &DiffOptions {
            blocks: true,
            block_size: 8192,
            ..Default::default()
        },
    )
    .expect("library diff_images raw vs E01");
    assert_eq!(lib_report.before_container, None);
    assert_eq!(lib_report.after_container.as_deref(), Some("e01"));
    assert_eq!(lib_report.before_file_count, 7);
    assert_eq!(lib_report.after_file_count, 7);
    assert_eq!(lib_report.unchanged_count, 1);
    assert_eq!(lib_report.created.len(), 3);
    assert_eq!(lib_report.deleted.len(), 3);
    assert_eq!(lib_report.modified.len(), 2);
    assert_eq!(lib_report.renamed.len(), 1);
    assert_eq!(lib_report.ransomware_suspect.len(), 2);
    let bdiff = lib_report.block_diff.expect("block diff present");
    assert_eq!(bdiff.block_size, 8192);
    let (exp_8k_ranges, exp_8k_bytes) = expected_changed_ranges(&before_bytes, &after_bytes, 8192);
    assert_eq!(bdiff.changed_ranges, exp_8k_ranges);
    assert_eq!(bdiff.changed_bytes, exp_8k_bytes);
    assert!(bdiff.changed_ratio > 0.0 && bdiff.changed_ratio <= 1.0);
}

#[test]
fn gpt_partition_diff_scopes_files_and_blocks_to_partition_one() {
    let dir = tempfile::tempdir().unwrap();
    let keep = b"Keep inside GPT partition.\n".repeat(10);
    let orig = b"Original report inside GPT partition.\n".repeat(40);
    let locked = high_entropy_bytes(2048, 4004);

    let mut fat_a = fat::Fat::new(16);
    fat_a.file(
        fat::Dir::Root,
        Some("keep.txt"),
        b"KEEP    TXT",
        &keep,
        false,
    );
    fat_a.file(
        fat::Dir::Root,
        Some("doc.txt"),
        b"DOC     TXT",
        &orig,
        false,
    );

    let mut fat_b = fat::Fat::new(16);
    fat_b.file(
        fat::Dir::Root,
        Some("keep.txt"),
        b"KEEP    TXT",
        &keep,
        false,
    );
    fat_b.file(
        fat::Dir::Root,
        Some("doc.txt.locked"),
        b"DOC~1   LOC",
        &locked,
        false,
    );

    let disk_a = dir.path().join("disk_a.img");
    let disk_b = dir.path().join("disk_b.img");
    write_gpt_disk(&disk_a, 1024 * 1024, &fat_a.img, "DATA");
    write_gpt_disk(&disk_b, 1024 * 1024, &fat_b.img, "DATA");

    let rep = run_json(&[
        "diff",
        "--before",
        disk_a.to_str().unwrap(),
        "--after",
        disk_b.to_str().unwrap(),
        "--partition",
        "1",
        "--blocks",
        "--json",
    ]);
    assert_eq!(rep["before_filesystem"], "fat16");
    assert_eq!(rep["after_filesystem"], "fat16");
    assert_eq!(rep["unchanged_count"], 1);
    assert_eq!(paths_of(&rep["deleted"], "path"), vec!["/doc.txt"]);
    assert_eq!(paths_of(&rep["created"], "path"), vec!["/doc.txt.locked"]);
    assert_eq!(rep["ransomware_suspect"].as_array().unwrap().len(), 1);
    let (exp_ranges, exp_bytes) = expected_changed_ranges(&fat_a.img, &fat_b.img, 4096);
    assert_eq!(
        rep["block_diff"]["changed_ranges"],
        serde_json::json!(exp_ranges)
    );
    assert_eq!(rep["block_diff"]["changed_bytes"], exp_bytes);
}
