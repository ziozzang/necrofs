//! End-to-end integration tests for smart used-blocks-only imaging (`image create --used-only`)
//! and Norton Ghost-style direct disk cloning (`necrofs clone`).
//!
//! Never touches real `/dev`, never runs `mount`, `losetup`, `mkfs`, or `sudo`.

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
    sha256_bytes(&fs::read(path).expect("read file for sha256"))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(bytes);
    c.sum()
}

fn pseudo_garbage(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let v = x.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
        for (i, b) in chunk.iter_mut().enumerate() {
            *b = v[i].max(1);
        }
    }
    out
}

fn decompress_fixture(rel: &str) -> Vec<u8> {
    let packed = File::open(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).unwrap();
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(packed).unwrap();
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).unwrap();
    out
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
        e[17] = 0x55;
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

struct GptInfo {
    disk_guid: [u8; 16],
    part_guids: Vec<[u8; 16]>,
    part_bounds: Vec<(u64, u64)>,
}

fn verify_and_read_gpt(path: &Path) -> GptInfo {
    let mut f = File::open(path).unwrap();
    let size = f.metadata().unwrap().len();
    let last_lba = size / 512 - 1;
    let mut entries = vec![0u8; 128 * 128];
    let mut disk_guid = [0u8; 16];
    for (hdr_lba, alt_lba) in [(1u64, last_lba), (last_lba, 1u64)] {
        let mut h = [0u8; 512];
        f.seek(SeekFrom::Start(hdr_lba * 512)).unwrap();
        f.read_exact(&mut h).unwrap();
        assert_eq!(&h[0..8], b"EFI PART", "GPT sig at {hdr_lba}");
        assert_eq!(
            u64::from_le_bytes(h[24..32].try_into().unwrap()),
            hdr_lba,
            "my_lba at {hdr_lba}"
        );
        assert_eq!(
            u64::from_le_bytes(h[32..40].try_into().unwrap()),
            alt_lba,
            "alt_lba at {hdr_lba}"
        );
        let stored_crc = u32::from_le_bytes(h[16..20].try_into().unwrap());
        let mut zeroed = h[..92].to_vec();
        zeroed[16..20].fill(0);
        assert_eq!(crc32(&zeroed), stored_crc, "GPT hdr CRC at {hdr_lba}");
        disk_guid.copy_from_slice(&h[56..72]);
        let table_lba = u64::from_le_bytes(h[72..80].try_into().unwrap());
        let stored_ecrc = u32::from_le_bytes(h[88..92].try_into().unwrap());
        f.seek(SeekFrom::Start(table_lba * 512)).unwrap();
        f.read_exact(&mut entries).unwrap();
        assert_eq!(crc32(&entries), stored_ecrc, "GPT entries CRC at {hdr_lba}");
    }
    let mut part_guids = Vec::new();
    let mut part_bounds = Vec::new();
    for i in 0..128 {
        let e = &entries[i * 128..(i + 1) * 128];
        if e[0..16] == [0u8; 16] {
            continue;
        }
        let mut ug = [0u8; 16];
        ug.copy_from_slice(&e[16..32]);
        let s = u64::from_le_bytes(e[32..40].try_into().unwrap());
        let en = u64::from_le_bytes(e[40..48].try_into().unwrap());
        part_guids.push(ug);
        part_bounds.push((s * 512, (en - s + 1) * 512));
    }
    GptInfo {
        disk_guid,
        part_guids,
        part_bounds,
    }
}

fn live_tree_hashes(disk: &Path, partition: Option<&str>) -> BTreeMap<String, (u64, String)> {
    let mut args = vec!["inspect", "--source", disk.to_str().unwrap()];
    if let Some(p) = partition {
        args.extend(["--partition", p]);
    }
    args.extend(["--live-tree", "--json"]);
    let (code, stdout, stderr) = run(&args);
    assert_eq!(
        code, 0,
        "inspect partition {partition:?} failed:\nstdout={stdout}\nstderr={stderr}"
    );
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
    assert!(
        !out.is_empty(),
        "expected non-empty live_tree for p{partition:?}"
    );
    out
}

fn verify_fsck(tool: &str, disk: &Path, part_idx: usize, label: &str) {
    assert!(Path::new(tool).exists(), "missing required tool {tool}");
    let gpt = verify_and_read_gpt(disk);
    let (offset, len) = gpt.part_bounds[part_idx];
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

fn fill_pseudo_stream(slice: &mut [u8], state: &mut u64) {
    for chunk in slice.chunks_mut(8) {
        let mut x = *state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *state = x;
        let v = x.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
        for (i, b) in chunk.iter_mut().enumerate() {
            *b = v[i].max(1);
        }
    }
}

fn fill_fat_free_garbage(f: &mut fat::Fat, seed: u64) {
    let cb = f.cluster_bytes();
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let fat_off = f.fat_offset(0);
    for c in 2..f.clusters + 2 {
        let used = match f.bits {
            16 => {
                u16::from_le_bytes(
                    f.img[fat_off + c as usize * 2..fat_off + c as usize * 2 + 2]
                        .try_into()
                        .unwrap(),
                ) != 0
            }
            32 => {
                u32::from_le_bytes(
                    f.img[fat_off + c as usize * 4..fat_off + c as usize * 4 + 4]
                        .try_into()
                        .unwrap(),
                ) & 0x0fff_ffff
                    != 0
            }
            _ => true,
        };
        if !used {
            let off = f.cluster_offset(c);
            fill_pseudo_stream(&mut f.img[off..off + cb], &mut state);
        }
    }
}

fn fill_ext_free_garbage(raw: &mut [u8], seed: u64) {
    let sb = &raw[1024..2048];
    let log_bs = u32::from_le_bytes(sb[0x18..0x1c].try_into().unwrap());
    let bs = 1024usize << log_bs;
    let first_data = u32::from_le_bytes(sb[0x14..0x18].try_into().unwrap()) as usize;
    let block_count = u32::from_le_bytes(sb[0x04..0x08].try_into().unwrap()) as usize;
    let bpg = u32::from_le_bytes(sb[0x20..0x24].try_into().unwrap()) as usize;
    let desc_size = {
        let incompat = u32::from_le_bytes(sb[0x60..0x64].try_into().unwrap());
        let raw_ds = u16::from_le_bytes(sb[0xfe..0x100].try_into().unwrap()) as usize;
        if incompat & 0x80 != 0 && raw_ds >= 32 {
            raw_ds
        } else {
            32
        }
    };
    let groups = (block_count - first_data).div_ceil(bpg);
    let gdt_off = (first_data + 1) * bs;
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    for g in 0..groups {
        let gd = &raw[gdt_off + g * desc_size..gdt_off + (g + 1) * desc_size];
        let flags = u16::from_le_bytes(gd[0x12..0x14].try_into().unwrap());
        if flags & 0x0002 != 0 {
            continue;
        }
        let bm_blk = u32::from_le_bytes(gd[0x00..0x04].try_into().unwrap()) as usize;
        let bm = raw[bm_blk * bs..(bm_blk + 1) * bs].to_vec();
        let group_first = first_data + g * bpg;
        let group_end = (group_first + bpg).min(block_count);
        for rel in 0..(group_end - group_first) {
            if (bm[rel / 8] >> (rel % 8)) & 1 == 0 {
                let off = (group_first + rel) * bs;
                fill_pseudo_stream(&mut raw[off..off + bs], &mut state);
            }
        }
    }
}

fn fill_ntfs_free_garbage(raw: &mut [u8], clusters: usize, seed: u64) {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    // Keep boot (0), $MFTMirr (1), $MFT (4..20), user payload + $Bitmap (64..128), and tail backup boot sector.
    for lcn in 128..clusters.saturating_sub(1) {
        let off = lcn * ntfs::CLUSTER_SIZE;
        fill_pseudo_stream(&mut raw[off..off + ntfs::CLUSTER_SIZE], &mut state);
    }
}

fn shrink_raw_ext4(dir: &Path, name: &str, raw: &[u8], target_mib: u64) -> Vec<u8> {
    let tmp_disk = dir.join(format!("{name}_stage.img"));
    let disk_size = (raw.len() as u64) + 4 * MIB;
    write_gpt_disk(&tmp_disk, disk_size, &[(MIB, raw, LINUX_GUID, name)]);
    let s = tmp_disk.to_str().unwrap();
    let size_arg = format!("{target_mib}MiB");
    let (code, stdout, stderr) = run(&[
        "part",
        "resize",
        "--source",
        s,
        "--partition",
        "1",
        "--size",
        &size_arg,
        "--allow-write",
        "--i-understand-this-erases",
        s,
        "--json",
    ]);
    assert_eq!(
        code, 0,
        "stage shrink failed:\nstdout={stdout}\nstderr={stderr}"
    );
    let gpt = verify_and_read_gpt(&tmp_disk);
    let (off, len) = gpt.part_bounds[0];
    let mut f = File::open(&tmp_disk).unwrap();
    f.seek(SeekFrom::Start(off)).unwrap();
    let mut out = vec![0u8; len as usize];
    f.read_exact(&mut out).unwrap();
    let _ = fs::remove_file(&tmp_disk);
    let _ = fs::remove_file(format!("{s}.nfpart"));
    out
}

fn make_fat32_part(seed: u64) -> Vec<u8> {
    let mut f32 = fat::Fat::new(32);
    let a = fat::pattern(64 * 1024, 0x11);
    let b = fat::pattern(12 * 1024, 0x22);
    f32.file(
        fat::Dir::Root,
        Some("report.bin"),
        b"REPORT  BIN",
        &a,
        false,
    );
    f32.file(fat::Dir::Root, Some("notes.txt"), b"NOTES   TXT", &b, false);
    // Align boot label and FSInfo free count so `fsck.vfat -n` exits 0 cleanly.
    let fat_off = f32.fat_offset(0);
    let mut free_count = 0u32;
    let mut next_free = 0xffff_ffffu32;
    for c in 2..f32.clusters + 2 {
        let val = u32::from_le_bytes(
            f32.img[fat_off + c as usize * 4..fat_off + c as usize * 4 + 4]
                .try_into()
                .unwrap(),
        ) & 0x0fff_ffff;
        if val == 0 {
            free_count += 1;
            if next_free == 0xffff_ffff {
                next_free = c;
            }
        }
    }
    f32.img[71..82].copy_from_slice(b"NO NAME    ");
    f32.img[6 * 512 + 71..6 * 512 + 82].copy_from_slice(b"NO NAME    ");
    for fsinfo_sec in [1usize, 7] {
        let base = fsinfo_sec * 512;
        f32.img[base + 488..base + 492].copy_from_slice(&free_count.to_le_bytes());
        f32.img[base + 492..base + 496].copy_from_slice(&next_free.to_le_bytes());
    }
    fill_fat_free_garbage(&mut f32, seed);
    f32.img
}

fn make_ntfs_part(clusters: usize, seed: u64) -> Vec<u8> {
    let mut b = ntfs::NtfsBuilder::with_layout("SMARTNTFS", clusters, 64, false);
    let data = ntfs::pattern(32 * 1024, 0x77);
    b.add_resident_file(5, "readme.txt", b"hello smart ntfs imaging\n");
    b.add_non_resident_file(5, "payload.bin", &data, 2);
    let mut raw = b.finish();
    fill_ntfs_free_garbage(&mut raw, clusters, seed);
    raw
}

fn kcrc32c(prev: u32, data: &[u8]) -> u32 {
    !crc32c::crc32c_append(!prev, data)
}

/// Pure-Rust clean 6 MiB Ext4 filesystem (1 group, 4 KiB blocks, extents, 64bit, metadata_csum)
/// with `/hello.txt` and `/data.bin` that passes `/sbin/e2fsck -fn` without invoking `mkfs`.
fn make_clean_ext4_6m(seed_garbage: u64) -> Vec<u8> {
    make_clean_ext4_6m_blocks(8, seed_garbage)
}

fn make_clean_ext4_6m_blocks(data_len_blks: usize, seed_garbage: u64) -> Vec<u8> {
    const BS: usize = 4096;
    const BLOCKS: usize = 1536; // 6 MiB
    const INODES: usize = 256;
    const INODE_SZ: usize = 256;
    const DESC_SZ: usize = 64;
    const ITABLE_BLKS: usize = (INODES * INODE_SZ) / BS; // 16
    const GDT_BLK: usize = 1;
    const BMAP_BLK: usize = 2;
    const IMAP_BLK: usize = 3;
    const ITABLE_BLK: usize = 4; // 4..20
    const ROOT_DIR_BLK: usize = 20;
    const LOST_DIR_BLK: usize = 21;
    const HELLO_BLK: usize = 22;
    const DATA_BLK: usize = 23;
    let first_free_blk: usize = DATA_BLK + data_len_blks;

    let uuid: [u8; 16] = [
        0x21, 0x43, 0x65, 0x87, 0x09, 0xba, 0x4c, 0xfe, 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77,
    ];
    let csum_seed = kcrc32c(u32::MAX, &uuid);
    let mut img = vec![0u8; BLOCKS * BS];
    let put16 = |b: &mut [u8], at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |b: &mut [u8], at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());

    let hello = b"hello smart clone ext4 6MiB!\n";
    let payload = pseudo_garbage(data_len_blks * BS, 0xCAFE);
    img[HELLO_BLK * BS..HELLO_BLK * BS + hello.len()].copy_from_slice(hello);
    img[DATA_BLK * BS..DATA_BLK * BS + payload.len()].copy_from_slice(&payload);

    // Block bitmap (bits 0..first_free_blk used, first_free_blk..BLOCKS free, BLOCKS..BS*8 padded 1).
    let mut bmap = vec![0u8; BS];
    for b in 0..first_free_blk {
        bmap[b / 8] |= 1 << (b % 8);
    }
    for b in BLOCKS..(BS * 8) {
        bmap[b / 8] |= 1 << (b % 8);
    }
    let free_blocks = (BLOCKS - first_free_blk) as u32;
    let bmap_csum = kcrc32c(csum_seed, &bmap[..BLOCKS.div_ceil(8)]);
    img[BMAP_BLK * BS..(BMAP_BLK + 1) * BS].copy_from_slice(&bmap);

    // Inode bitmap: inodes 1..=13 used (1..=10 reserved, 11 lost+found, 12 hello.txt, 13 data.bin).
    let mut imap = vec![0u8; BS];
    for ino in 1..=13usize {
        let i = ino - 1;
        imap[i / 8] |= 1 << (i % 8);
    }
    for i in INODES..(BS * 8) {
        imap[i / 8] |= 1 << (i % 8);
    }
    let free_inodes = (INODES - 13) as u32;
    let imap_csum = kcrc32c(csum_seed, &imap[..INODES.div_ceil(8)]);
    img[IMAP_BLK * BS..(IMAP_BLK + 1) * BS].copy_from_slice(&imap);

    let seal_inode = |raw: &mut [u8], ino: u32, generation: u32| {
        put16(raw, 0x7c, 0);
        put16(raw, 0x82, 0);
        let mut s = kcrc32c(csum_seed, &ino.to_le_bytes());
        s = kcrc32c(s, &generation.to_le_bytes());
        s = kcrc32c(s, raw);
        put16(raw, 0x7c, (s & 0xffff) as u16);
        put16(raw, 0x82, (s >> 16) as u16);
    };
    let make_inode =
        |ino: u32, mode: u16, size: u64, links: u16, pblk: u64, blk_cnt: u16, generation: u32| {
            let mut raw = [0u8; INODE_SZ];
            put16(&mut raw, 0x00, mode);
            put32(&mut raw, 0x04, size as u32);
            put32(&mut raw, 0x08, 1_700_000_000);
            put32(&mut raw, 0x0c, 1_700_000_000);
            put32(&mut raw, 0x10, 1_700_000_000);
            put16(&mut raw, 0x1a, links);
            put32(&mut raw, 0x1c, u32::from(blk_cnt) * (BS as u32 / 512));
            put32(&mut raw, 0x20, 0x0008_0000); // EXT4_EXTENTS_FL
            put16(&mut raw, 0x28, 0xf30a);
            put16(&mut raw, 0x2a, 1);
            put16(&mut raw, 0x2c, 4);
            put16(&mut raw, 0x2e, 0);
            put32(&mut raw, 0x34, 0);
            put16(&mut raw, 0x38, blk_cnt);
            put16(&mut raw, 0x3a, (pblk >> 32) as u16);
            put32(&mut raw, 0x3c, pblk as u32);
            put32(&mut raw, 0x64, generation);
            put32(&mut raw, 0x6c, (size >> 32) as u32);
            put16(&mut raw, 0x80, 32); // i_extra_isize
            put32(&mut raw, 0x90, 1_700_000_000); // i_crtime
            seal_inode(&mut raw, ino, generation);
            raw
        };
    let build_dir = |dir_ino: u32, dir_gen: u32, entries: &[(u32, &[u8], u8)]| {
        let mut blk = vec![0u8; BS];
        let limit = BS - 12;
        let mut pos = 0usize;
        for (i, &(ino, name, ftype)) in entries.iter().enumerate() {
            let min_len = (8 + name.len()).next_multiple_of(4);
            let rec_len = if i + 1 == entries.len() {
                limit - pos
            } else {
                min_len
            };
            put32(&mut blk, pos, ino);
            put16(&mut blk, pos + 4, rec_len as u16);
            blk[pos + 6] = name.len() as u8;
            blk[pos + 7] = ftype;
            blk[pos + 8..pos + 8 + name.len()].copy_from_slice(name);
            pos += rec_len;
        }
        put32(&mut blk, limit, 0);
        put16(&mut blk, limit + 4, 12);
        blk[limit + 6] = 0;
        blk[limit + 7] = 0xde;
        let mut s = kcrc32c(csum_seed, &dir_ino.to_le_bytes());
        s = kcrc32c(s, &dir_gen.to_le_bytes());
        s = kcrc32c(s, &blk[..BS - 4]);
        put32(&mut blk, BS - 4, s);
        blk
    };

    let root_dir = build_dir(
        2,
        1,
        &[
            (2, b".", 2),
            (2, b"..", 2),
            (11, b"lost+found", 2),
            (12, b"hello.txt", 1),
            (13, b"data.bin", 1),
        ],
    );
    let lost_dir = build_dir(11, 2, &[(11, b".", 2), (2, b"..", 2)]);
    img[ROOT_DIR_BLK * BS..(ROOT_DIR_BLK + 1) * BS].copy_from_slice(&root_dir);
    img[LOST_DIR_BLK * BS..(LOST_DIR_BLK + 1) * BS].copy_from_slice(&lost_dir);

    let write_ino = |img: &mut [u8], ino: usize, raw: [u8; INODE_SZ]| {
        let off = ITABLE_BLK * BS + (ino - 1) * INODE_SZ;
        img[off..off + INODE_SZ].copy_from_slice(&raw);
    };
    write_ino(
        &mut img,
        2,
        make_inode(2, 0x41ed, BS as u64, 3, ROOT_DIR_BLK as u64, 1, 1),
    );
    write_ino(
        &mut img,
        11,
        make_inode(11, 0x41c0, BS as u64, 2, LOST_DIR_BLK as u64, 1, 2),
    );
    write_ino(
        &mut img,
        12,
        make_inode(12, 0x81a4, hello.len() as u64, 1, HELLO_BLK as u64, 1, 3),
    );
    write_ino(
        &mut img,
        13,
        make_inode(
            13,
            0x81a4,
            (data_len_blks * BS) as u64,
            1,
            DATA_BLK as u64,
            data_len_blks as u16,
            4,
        ),
    );

    // Superblock at offset 1024.
    let sb = &mut img[1024..2048];
    put32(sb, 0x00, INODES as u32);
    put32(sb, 0x04, BLOCKS as u32);
    put32(sb, 0x0c, free_blocks);
    put32(sb, 0x10, free_inodes);
    put32(sb, 0x14, 0); // first_data_block
    put32(sb, 0x18, 2); // 4096 B blocks
    put32(sb, 0x1c, 2);
    put32(sb, 0x20, (BS * 8) as u32); // standard 32768 blocks_per_group so grow works cleanly!
    put32(sb, 0x24, (BS * 8) as u32);
    put32(sb, 0x28, INODES as u32);
    put32(sb, 0x2c, 1_700_000_000); // s_mtime
    put32(sb, 0x30, 1_700_000_000); // s_wtime
    put16(sb, 0x34, 0); // s_mnt_count
    put16(sb, 0x36, 0xffff); // s_max_mnt_count
    put16(sb, 0x38, 0xef53);
    put16(sb, 0x3a, 1); // EXT4_VALID_FS
    put16(sb, 0x3c, 1); // s_errors = continue
    put32(sb, 0x40, 1_700_000_000); // s_lastcheck
    put32(sb, 0x4c, 1); // dynamic rev
    put32(sb, 0x54, 11); // s_first_ino
    put16(sb, 0x58, INODE_SZ as u16);
    put32(sb, 0x5c, 0x0010 | 0x0008); // COMPAT_RESIZE_INODE? No, omit resize_inode to avoid reserved ino 7! Use EXT_ATTR only.
    put32(sb, 0x5c, 0x0008);
    put32(sb, 0x60, 0x0002 | 0x0040 | 0x0080); // FILETYPE | EXTENTS | 64BIT
    put32(
        sb,
        0x64,
        0x0001 | 0x0002 | 0x0008 | 0x0020 | 0x0040 | 0x0400,
    ); // SPARSE_SUPER | LARGE_FILE | HUGE_FILE | DIR_NLINK | EXTRA_ISIZE | METADATA_CSUM
    sb[0x68..0x78].copy_from_slice(&uuid);
    put16(sb, 0xfe, DESC_SZ as u16);
    put32(sb, 0x108, 1_700_000_000); // s_mkfs_time
    put16(sb, 0x15c, 32); // s_min_extra_isize
    put16(sb, 0x15e, 32); // s_want_extra_isize
    sb[0x175] = 1; // s_checksum_type = crc32c
    let sb_csum = kcrc32c(u32::MAX, &sb[..0x3fc]);
    put32(sb, 0x3fc, sb_csum);

    // Group descriptor at block 1.
    let gdt = &mut img[GDT_BLK * BS..GDT_BLK * BS + DESC_SZ];
    put32(gdt, 0x00, BMAP_BLK as u32);
    put32(gdt, 0x04, IMAP_BLK as u32);
    put32(gdt, 0x08, ITABLE_BLK as u32);
    put16(gdt, 0x0c, free_blocks as u16);
    put16(gdt, 0x0e, free_inodes as u16);
    put16(gdt, 0x10, 2); // used_dirs (/, lost+found)
    put16(gdt, 0x12, 0x0004); // EXT4_BG_INODE_ZEROED
    put16(gdt, 0x18, (bmap_csum & 0xffff) as u16);
    put16(gdt, 0x1a, (imap_csum & 0xffff) as u16);
    put16(gdt, 0x1c, (INODES - 13) as u16); // bg_itable_unused_lo
    put16(gdt, 0x2c, (free_blocks >> 16) as u16);
    put16(gdt, 0x2e, (free_inodes >> 16) as u16);
    put16(gdt, 0x38, (bmap_csum >> 16) as u16);
    put16(gdt, 0x3a, (imap_csum >> 16) as u16);
    let mut gd_crc = kcrc32c(csum_seed, &0u32.to_le_bytes());
    gd_crc = kcrc32c(gd_crc, &gdt[..0x1e]);
    gd_crc = kcrc32c(gd_crc, &[0, 0]);
    gd_crc = kcrc32c(gd_crc, &gdt[0x20..DESC_SZ]);
    put16(gdt, 0x1e, (gd_crc & 0xffff) as u16);

    let _ = ITABLE_BLKS;
    fill_ext_free_garbage(&mut img, seed_garbage);
    img
}

#[test]
fn smart_used_only_zst_multifs_gpt_ext4_fat32_ntfs() {
    let dir = tempfile::tempdir().unwrap();

    // Build GPT disk with Ext4 (24 MiB real F2 with JBD2 journal) + FAT32 (~32.6 MiB) + NTFS (4 MiB), filled with non-zero free garbage.
    let f2_full = decompress_fixture("tests/fixtures/images/F2/before.img.zst");
    let mut ext4_raw = shrink_raw_ext4(dir.path(), "ext4_24m", &f2_full, 24);
    fill_ext_free_garbage(&mut ext4_raw, 0x1111);
    let fat32_raw = make_fat32_part(0x2222);
    let ntfs_raw = make_ntfs_part(1024, 0x3333);

    let p1_off = MIB;
    let p2_off = (p1_off + ext4_raw.len() as u64).next_multiple_of(MIB);
    let p3_off = (p2_off + fat32_raw.len() as u64).next_multiple_of(MIB);
    let disk_size = (p3_off + ntfs_raw.len() as u64 + MIB).next_multiple_of(MIB);
    let disk = dir.path().join("multifs.img");
    write_gpt_disk(
        &disk,
        disk_size,
        &[
            (p1_off, &ext4_raw, LINUX_GUID, "ext4-root"),
            (p2_off, &fat32_raw, MSDATA_GUID, "fat32-efi"),
            (p3_off, &ntfs_raw, MSDATA_GUID, "ntfs-data"),
        ],
    );

    let src_ext4_hashes = live_tree_hashes(&disk, Some("1"));
    let src_fat32_hashes = live_tree_hashes(&disk, Some("2"));
    let src_ntfs_hashes = live_tree_hashes(&disk, Some("3"));

    let full_zst = dir.path().join("full.img.zst");
    let smart_zst = dir.path().join("smart.img.zst");
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        disk.to_str().unwrap(),
        "--out",
        full_zst.to_str().unwrap(),
        "--compress",
        "zst",
        "--json",
    ]);
    assert_eq!(code, 0, "full zst failed:\n{stdout}\n{stderr}");

    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        disk.to_str().unwrap(),
        "--out",
        smart_zst.to_str().unwrap(),
        "--used-only",
        "--compress",
        "zst",
        "--json",
    ]);
    assert_eq!(code, 0, "smart zst failed:\n{stdout}\n{stderr}");
    let meta: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(meta["used_only"], true);
    assert_eq!(meta["logical_bytes"].as_u64().unwrap(), disk_size);
    let skipped = meta["skipped_free_bytes"].as_u64().unwrap();
    assert!(
        skipped > 20 * MIB,
        "expected skipped_free_bytes > 20 MiB, got {skipped} (meta={meta})"
    );
    assert!(meta["savings_ratio"].as_f64().unwrap() > 0.5);

    let full_len = fs::metadata(&full_zst).unwrap().len();
    let smart_len = fs::metadata(&smart_zst).unwrap().len();
    assert!(
        smart_len * 10 < full_len,
        "expected smart.img.zst ({smart_len} B) << full.img.zst ({full_len} B)"
    );
    assert_eq!(
        meta["compressed_sha256"].as_str().unwrap(),
        sha256_file(&smart_zst)
    );

    // Decompress smart.img.zst and verify raw_sha256, all live files, and fsck!
    let restored = dir.path().join("restored.img");
    let packed = File::open(&smart_zst).unwrap();
    let mut dec = ruzstd::decoding::StreamingDecoder::new(packed).unwrap();
    let mut out_f = File::create(&restored).unwrap();
    std::io::copy(&mut dec, &mut out_f).unwrap();
    out_f.sync_all().unwrap();
    assert_eq!(meta["raw_sha256"].as_str().unwrap(), sha256_file(&restored));

    assert_eq!(live_tree_hashes(&restored, Some("1")), src_ext4_hashes);
    assert_eq!(live_tree_hashes(&restored, Some("2")), src_fat32_hashes);
    assert_eq!(live_tree_hashes(&restored, Some("3")), src_ntfs_hashes);
    verify_fsck("/sbin/e2fsck", &restored, 0, "smart zst ext4");
    verify_fsck("/sbin/fsck.vfat", &restored, 1, "smart zst fat32");
}

#[test]
fn smart_used_only_aff4_gzip_split_and_raw_sparse() {
    let dir = tempfile::tempdir().unwrap();
    let ntfs_raw = make_ntfs_part(1024, 0x4444); // 4 MiB with >3 MiB non-zero free garbage
    let src_img = dir.path().join("ntfs.img");
    fs::write(&src_img, &ntfs_raw).unwrap();
    let src_live = live_tree_hashes(&src_img, None);

    // 1. AFF4
    let aff4_out = dir.path().join("smart.aff4");
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        src_img.to_str().unwrap(),
        "--format",
        "aff4",
        "--compression",
        "deflate",
        "--used-only",
        "--out",
        aff4_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "aff4 smart failed:\n{stdout}\n{stderr}");
    let aff4_meta: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(aff4_meta["used_only"], true);
    assert!(aff4_meta["skipped_free_bytes"].as_u64().unwrap() > 2 * MIB);
    assert_eq!(live_tree_hashes(&aff4_out, None), src_live);

    // 2. gzip + split
    let gz_base = dir.path().join("smart.img.gz");
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        src_img.to_str().unwrap(),
        "--compress",
        "gzip",
        "--split",
        "64KiB",
        "--used-only",
        "--out",
        gz_base.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "gzip split smart failed:\n{stdout}\n{stderr}");
    let gz_meta: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(gz_meta["used_only"], true);
    let mut concat = Vec::new();
    for part in gz_meta["parts"].as_array().unwrap() {
        let p = Path::new(part["path"].as_str().unwrap());
        let bytes = fs::read(p).unwrap();
        assert_eq!(sha256_bytes(&bytes), part["sha256"].as_str().unwrap());
        concat.extend_from_slice(&bytes);
    }
    assert_eq!(
        sha256_bytes(&concat),
        gz_meta["compressed_sha256"].as_str().unwrap()
    );
    let mut dec = flate2::read::GzDecoder::new(&concat[..]);
    let mut ungz = Vec::new();
    dec.read_to_end(&mut ungz).unwrap();
    assert_eq!(sha256_bytes(&ungz), gz_meta["raw_sha256"].as_str().unwrap());

    // 3. Plain raw sparse output
    let raw_out = dir.path().join("smart.raw.img");
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        src_img.to_str().unwrap(),
        "--used-only",
        "--out",
        raw_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "raw smart failed:\n{stdout}\n{stderr}");
    let raw_meta: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(raw_meta["used_only"], true);
    assert_eq!(fs::metadata(&raw_out).unwrap().len(), ntfs_raw.len() as u64);
    assert_eq!(raw_meta["sha256"].as_str().unwrap(), sha256_file(&raw_out));
    assert_eq!(live_tree_hashes(&raw_out, None), src_live);
}

#[test]
fn smart_used_only_fat16_exfat_hfs_and_honest_fallbacks() {
    let dir = tempfile::tempdir().unwrap();

    // FAT16
    let mut f16 = fat::Fat::new(16);
    f16.file(
        fat::Dir::Root,
        Some("hello.txt"),
        b"HELLO   TXT",
        b"hello fat16",
        false,
    );
    fill_fat_free_garbage(&mut f16, 0x5555);
    let f16_path = dir.path().join("fat16.img");
    fs::write(&f16_path, &f16.img).unwrap();
    let f16_out = dir.path().join("fat16.smart.img");
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        f16_path.to_str().unwrap(),
        "--used-only",
        "--out",
        f16_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "fat16 smart failed:\n{stdout}\n{stderr}");
    let m16: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(m16["partitions"][0]["exact_bitmap"], true);
    assert!(m16["skipped_free_bytes"].as_u64().unwrap() > MIB);

    // exFAT
    let mut ex = fat::ExFat::new();
    ex.file(
        ex.root,
        "doc.txt",
        b"hello exfat smart imaging",
        true,
        false,
    );
    let g_ex = pseudo_garbage(ex.cluster, 0x6666);
    for c in 2..ex.clusters + 2 {
        let bm_off = ex.cluster_offset(ex.bitmap_cluster);
        let idx = (c - 2) as usize;
        if (ex.img[bm_off + idx / 8] >> (idx % 8)) & 1 == 0 {
            let off = ex.cluster_offset(c);
            ex.img[off..off + ex.cluster].copy_from_slice(&g_ex);
        }
    }
    let ex_path = dir.path().join("exfat.img");
    fs::write(&ex_path, &ex.img).unwrap();
    let ex_out = dir.path().join("exfat.smart.img");
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        ex_path.to_str().unwrap(),
        "--used-only",
        "--out",
        ex_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "exfat smart failed:\n{stdout}\n{stderr}");
    let mex: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(mex["partitions"][0]["exact_bitmap"], true);
    assert!(mex["skipped_free_bytes"].as_u64().unwrap() > 2 * MIB);

    // HFS+
    let hfs = mac::build_hfs_image(false, true, false, false);
    let hfs_path = dir.path().join("hfs.img");
    fs::write(&hfs_path, &hfs.bytes).unwrap();
    let hfs_out = dir.path().join("hfs.smart.img");
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        hfs_path.to_str().unwrap(),
        "--used-only",
        "--out",
        hfs_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "hfs+ smart failed:\n{stdout}\n{stderr}");
    let mhfs: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(mhfs["partitions"][0]["exact_bitmap"], true);
    assert!(mhfs["skipped_free_bytes"].as_u64().unwrap() > 64 * 1024);

    // APFS honest fallback
    let apfs = mac::build_apfs_image(false);
    let apfs_path = dir.path().join("apfs.img");
    fs::write(&apfs_path, &apfs.bytes).unwrap();
    let apfs_out = dir.path().join("apfs.smart.img");
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        apfs_path.to_str().unwrap(),
        "--used-only",
        "--out",
        apfs_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "apfs fallback failed:\n{stdout}\n{stderr}");
    let mapfs: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(mapfs["partitions"][0]["exact_bitmap"], false);
    assert_eq!(mapfs["skipped_free_bytes"].as_u64().unwrap(), 0);
    assert!(mapfs["warnings"].as_array().unwrap().iter().any(|w| {
        w.as_str()
            .unwrap_or("")
            .starts_with("BITMAP_UNAVAILABLE_FULL_COPY")
    }));

    // Dirty NTFS fallback
    let mut dirty = ntfs::NtfsBuilder::new("DIRTY");
    dirty.set_dirty(true);
    let dirty_path = dir.path().join("dirty.img");
    fs::write(&dirty_path, dirty.finish()).unwrap();
    let dirty_out = dir.path().join("dirty.smart.img");
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        dirty_path.to_str().unwrap(),
        "--used-only",
        "--out",
        dirty_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "dirty ntfs fallback failed:\n{stdout}\n{stderr}");
    let md: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(md["skipped_free_bytes"].as_u64().unwrap(), 0);
    assert!(md["warnings"].as_array().unwrap().iter().any(|w| {
        w.as_str()
            .unwrap_or("")
            .starts_with("BITMAP_UNAVAILABLE_FULL_COPY")
    }));

    // BitLocker fallback
    let bl_path = dir.path().join("bitlocker.img");
    fs::write(&bl_path, ntfs::bitlocker_image()).unwrap();
    let bl_out = dir.path().join("bitlocker.smart.img");
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        bl_path.to_str().unwrap(),
        "--used-only",
        "--out",
        bl_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "bitlocker fallback failed:\n{stdout}\n{stderr}");
    let mbl: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(mbl["skipped_free_bytes"].as_u64().unwrap(), 0);
    assert!(mbl["warnings"].as_array().unwrap().iter().any(|w| {
        w.as_str()
            .unwrap_or("")
            .starts_with("BITMAP_UNAVAILABLE_FULL_COPY")
    }));
}

#[test]
fn clone_smaller_to_larger_ssd_auto_expand_and_new_uuids() {
    let dir = tempfile::tempdir().unwrap();
    let ext4_6m = make_clean_ext4_6m(0x7777);
    let fat32_raw = make_fat32_part(0x8888);

    let p1_off = MIB;
    let p2_off = (p1_off + fat32_raw.len() as u64).next_multiple_of(512);
    let src_disk_size = 40 * MIB;
    assert!(
        p2_off + ext4_6m.len() as u64 + 34 * 512 <= src_disk_size,
        "FAT32 ({}) + Ext4 ({}) must fit in 40 MiB",
        fat32_raw.len(),
        ext4_6m.len()
    );

    let src40 = dir.path().join("src40.img");
    write_gpt_disk(
        &src40,
        src_disk_size,
        &[
            (p1_off, &fat32_raw, MSDATA_GUID, "efi-fat32"),
            (p2_off, &ext4_6m, LINUX_GUID, "root-ext4"),
        ],
    );
    let src_sha = sha256_file(&src40);
    let src_gpt = verify_and_read_gpt(&src40);
    let src_fat32_hashes = live_tree_hashes(&src40, Some("1"));
    let src_ext4_hashes = live_tree_hashes(&src40, Some("2"));

    // Pre-size 80 MiB target with stale non-zero bytes near the front to prove --smart clears gaps.
    let dst80 = dir.path().join("dst80.img");
    {
        let mut f = File::create(&dst80).unwrap();
        f.set_len(80 * MIB).unwrap();
        f.seek(SeekFrom::Start(2 * MIB)).unwrap();
        f.write_all(&vec![0xAAu8; 64 * 1024]).unwrap();
        f.sync_all().unwrap();
    }

    let (code, stdout, stderr) = run(&[
        "clone",
        "--source",
        src40.to_str().unwrap(),
        "--target",
        dst80.to_str().unwrap(),
        "--smart",
        "--auto-expand",
        "--new-uuids",
        "--allow-write",
        "--i-understand-this-erases",
        dst80.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        code, 0,
        "expand clone failed:\nstdout={stdout}\nstderr={stderr}"
    );
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["mode"], "cloned");
    assert_eq!(rep["written"], true);
    assert_eq!(rep["verified"], true);
    assert_eq!(rep["kernel_notified"], false);
    assert_eq!(rep["backup_gpt_relocated"], true);
    assert_eq!(rep["new_uuids"], true);
    assert!(rep["skipped_free_bytes"].as_u64().unwrap() > 15 * MIB);
    assert_eq!(sha256_file(&src40), src_sha, "source must remain untouched");

    let dst_gpt = verify_and_read_gpt(&dst80);
    assert_ne!(
        dst_gpt.disk_guid, src_gpt.disk_guid,
        "disk GUID must change"
    );
    assert_ne!(
        dst_gpt.part_guids[0], src_gpt.part_guids[0],
        "p1 GUID must change"
    );
    assert_ne!(
        dst_gpt.part_guids[1], src_gpt.part_guids[1],
        "p2 GUID must change"
    );
    let (p2_start, p2_len) = dst_gpt.part_bounds[1];
    assert!(
        p2_start + p2_len >= 80 * MIB - 64 * 1024,
        "expected Ext4 partition expanded to fill 80 MiB (end={})",
        p2_start + p2_len
    );

    assert_eq!(live_tree_hashes(&dst80, Some("1")), src_fat32_hashes);
    assert_eq!(live_tree_hashes(&dst80, Some("2")), src_ext4_hashes);
    verify_fsck("/sbin/fsck.vfat", &dst80, 0, "cloned fat32");
    verify_fsck("/sbin/e2fsck", &dst80, 1, "cloned expanded ext4");
}

#[test]
fn clone_larger_to_smaller_ssd_auto_shrink() {
    let dir = tempfile::tempdir().unwrap();
    let f2_full = decompress_fixture("tests/fixtures/images/F2/before.img.zst");
    let ext4_62m = shrink_raw_ext4(dir.path(), "ext4_62m", &f2_full, 62);
    let src64 = dir.path().join("src64.img");
    write_gpt_disk(
        &src64,
        64 * MIB,
        &[(MIB, &ext4_62m, LINUX_GUID, "ext4-big")],
    );
    let src_sha = sha256_file(&src64);
    let src_hashes = live_tree_hashes(&src64, Some("1"));

    let dst36 = dir.path().join("dst36.img");
    File::create(&dst36).unwrap().set_len(36 * MIB).unwrap();

    let (code, stdout, stderr) = run(&[
        "clone",
        "--source",
        src64.to_str().unwrap(),
        "--target",
        dst36.to_str().unwrap(),
        "--smart",
        "--auto-shrink",
        "--allow-write",
        "--i-understand-this-erases",
        dst36.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        code, 0,
        "shrink clone failed:\nstdout={stdout}\nstderr={stderr}"
    );
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["mode"], "cloned");
    assert_eq!(rep["written"], true);
    assert_eq!(rep["verified"], true);
    assert_eq!(rep["kernel_notified"], false);
    assert_eq!(rep["source_modified"], false);
    assert_eq!(rep["backup_gpt_relocated"], true);
    assert_eq!(rep["resize_plan"]["direction"], "shrink");
    assert_eq!(sha256_file(&src64), src_sha, "source must remain untouched");

    let dst_gpt = verify_and_read_gpt(&dst36);
    assert!(dst_gpt.part_bounds[0].0 + dst_gpt.part_bounds[0].1 <= 36 * MIB - 33 * 512);
    assert_eq!(live_tree_hashes(&dst36, Some("1")), src_hashes);
    verify_fsck("/sbin/e2fsck", &dst36, 0, "cloned shrunk ext4");
}

#[test]
fn clone_safety_refusals_write_zero_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let ntfs_raw = make_ntfs_part(1024, 0x9999);
    let src = dir.path().join("src.img");
    write_gpt_disk(&src, 6 * MIB, &[(MIB, &ntfs_raw, MSDATA_GUID, "ntfs")]);
    let src_sha = sha256_file(&src);

    let dst = dir.path().join("dst.img");
    let sentinel = vec![0x5Au8; 6 * MIB as usize];
    fs::write(&dst, &sentinel).unwrap();
    let dst_sha = sha256_file(&dst);

    let src_s = src.to_str().unwrap();
    let dst_s = dst.to_str().unwrap();

    // 1. Default dry-run (no write flags)
    let (code, stdout, stderr) = run(&[
        "clone", "--source", src_s, "--target", dst_s, "--smart", "--json",
    ]);
    assert_eq!(code, 0, "default dry-run failed:\n{stdout}\n{stderr}");
    let dr: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(dr["mode"], "dry_run");
    assert_eq!(dr["written"], false);
    assert_eq!(dr["bytes_written"], 0);
    assert_eq!(sha256_file(&dst), dst_sha);

    // 2. Single --allow-write (exit 22)
    let (code, _, _) = run(&[
        "clone",
        "--source",
        src_s,
        "--target",
        dst_s,
        "--allow-write",
    ]);
    assert_eq!(code, 22);
    assert_eq!(sha256_file(&dst), dst_sha);

    // 3. Single --i-understand-this-erases (exit 22)
    let (code, _, _) = run(&[
        "clone",
        "--source",
        src_s,
        "--target",
        dst_s,
        "--i-understand-this-erases",
        dst_s,
    ]);
    assert_eq!(code, 22);
    assert_eq!(sha256_file(&dst), dst_sha);

    // 4. Mismatched exact path (exit 22)
    let (code, _, _) = run(&[
        "clone",
        "--source",
        src_s,
        "--target",
        dst_s,
        "--allow-write",
        "--i-understand-this-erases",
        "/wrong/path.img",
    ]);
    assert_eq!(code, 22);
    assert_eq!(sha256_file(&dst), dst_sha);

    // 5. --agent unconditionally refused (exit 22, HUMAN_REQUIRED)
    let (code, stdout, _) = run(&[
        "--agent",
        "clone",
        "--source",
        src_s,
        "--target",
        dst_s,
        "--dry-run",
    ]);
    assert_eq!(code, 22);
    assert!(stdout.contains("HUMAN_REQUIRED"), "{stdout}");
    assert_eq!(sha256_file(&dst), dst_sha);

    // 6. source == target refused (exit 20)
    let (code, _, stderr) = run(&[
        "clone",
        "--source",
        src_s,
        "--target",
        src_s,
        "--allow-write",
        "--i-understand-this-erases",
        src_s,
    ]);
    assert_eq!(code, 20);
    assert!(stderr.contains("unsafe output"), "{stderr}");
    assert_eq!(sha256_file(&src), src_sha);

    // 7. Read-only container target refused (READONLY_CONTAINER, exit 20)
    let qcow = dir.path().join("target.vhd");
    let qcow_bytes = containers::build_vhd_fixed(&ntfs_raw);
    fs::write(&qcow, &qcow_bytes).unwrap();
    let qcow_sha = sha256_file(&qcow);
    let (code, _, stderr) = run(&[
        "clone",
        "--source",
        src_s,
        "--target",
        qcow.to_str().unwrap(),
    ]);
    assert_eq!(code, 20);
    assert!(stderr.contains("READONLY_CONTAINER"), "{stderr}");
    assert_eq!(sha256_file(&qcow), qcow_sha);

    // 8. Undersized target without --auto-shrink -> INSUFFICIENT_SPACE (exit 20, 0 bytes written)
    let small = dir.path().join("small.img");
    let small_bytes = vec![0x33u8; 3 * MIB as usize];
    fs::write(&small, &small_bytes).unwrap();
    let small_sha = sha256_file(&small);
    let (code, _, stderr) = run(&[
        "clone",
        "--source",
        src_s,
        "--target",
        small.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
        small.to_str().unwrap(),
    ]);
    assert_eq!(code, 20);
    assert!(stderr.contains("INSUFFICIENT_SPACE"), "{stderr}");
    assert_eq!(sha256_file(&small), small_sha);

    // 9. Undersized target WITH --auto-shrink below minimum used size -> exit 20 (0 bytes written)
    let tiny = dir.path().join("tiny.img");
    let tiny_bytes = vec![0x44u8; 1100 * 1024];
    fs::write(&tiny, &tiny_bytes).unwrap();
    let tiny_sha = sha256_file(&tiny);
    let (code, _, stderr) = run(&[
        "clone",
        "--source",
        src_s,
        "--target",
        tiny.to_str().unwrap(),
        "--auto-shrink",
        "--allow-write",
        "--i-understand-this-erases",
        tiny.to_str().unwrap(),
    ]);
    assert_eq!(code, 20);
    assert!(
        stderr.contains("INSUFFICIENT_SPACE") || stderr.contains("NTFS_FIXED_METADATA_IN_TAIL"),
        "{stderr}"
    );
    assert_eq!(sha256_file(&tiny), tiny_sha);

    // 9b. True INSUFFICIENT_SPACE when used Ext4 file data (~3.5 MiB) exceeds smaller target space (~2 MiB)
    let big_ext4 = make_clean_ext4_6m_blocks(896, 0xAAAA);
    let big_src = dir.path().join("big_src.img");
    write_gpt_disk(
        &big_src,
        8 * MIB,
        &[(MIB, &big_ext4, LINUX_GUID, "ext4-bigused")],
    );
    let big_dst = dir.path().join("big_dst.img");
    let big_dst_bytes = vec![0x66u8; 3 * MIB as usize];
    fs::write(&big_dst, &big_dst_bytes).unwrap();
    let big_dst_sha = sha256_file(&big_dst);
    let (code, _, stderr) = run(&[
        "clone",
        "--source",
        big_src.to_str().unwrap(),
        "--target",
        big_dst.to_str().unwrap(),
        "--auto-shrink",
        "--allow-write",
        "--i-understand-this-erases",
        big_dst.to_str().unwrap(),
    ]);
    assert_eq!(code, 20);
    assert!(stderr.contains("INSUFFICIENT_SPACE"), "{stderr}");
    assert_eq!(sha256_file(&big_dst), big_dst_sha);
}
