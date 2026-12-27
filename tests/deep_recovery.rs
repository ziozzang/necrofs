//! End-to-end integration tests for deep forensic recovery (`v1.1.0`):
//! 1. Wiped primary VBR / Volume Header / Superblock fallback (FAT32, exFAT, NTFS, HFS+, XFS).
//! 2. Btrfs backup root / previous generation automatic rollback.
//! 3. F2FS dual-checkpoint automatic fallback (corrupt CRC32 and corrupt NAT/root pointer).
//! 4. Fragmented file carving (`necrofs carve --fragmented`) for PNG, SQLite, and JPEG.
//!
//! Strictly read-only, zero GPL/CDDL source, zero real `/dev`/`mount`/`losetup`/`sudo`.

#[path = "common/fat.rs"]
mod fat;
#[path = "common/mac.rs"]
mod mac_fx;
#[path = "common/ntfs.rs"]
mod ntfs;

use flate2::{Compression, write::ZlibEncoder};
use rusqlite::Connection;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Seek, SeekFrom, Write},
    path::Path,
    process::Command,
};

const BIN: &str = env!("CARGO_BIN_EXE_necrofs");

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sha256_file(path: &Path) -> String {
    sha256_hex(&fs::read(path).expect("read file"))
}

fn run_ok(args: &[&str]) -> String {
    let out = Command::new(BIN)
        .env("PATH", "")
        .env("NECROFS_NO_UPDATE_CHECK", "1")
        .args(args)
        .output()
        .expect("run necrofs");
    assert!(
        out.status.success(),
        "command failed {:?}\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn run_json(args: &[&str]) -> Value {
    let stdout = run_ok(args);
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("bad JSON ({e}): {stdout}"))
}

fn has_warning(json: &Value, prefix: &str) -> bool {
    json["warnings"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|w| w.as_str().unwrap_or("").starts_with(prefix))
    })
}

fn dump_and_verify_sha(
    img: &str,
    catalog: &str,
    out_dir: &Path,
    expected_rel: &str,
    expected_sha: &str,
) {
    let target = out_dir.to_str().unwrap();
    run_ok(&[
        "dump",
        "--source",
        img,
        "--catalog",
        catalog,
        "--target",
        target,
    ]);
    let manifest_bytes = fs::read(out_dir.join("manifest.json")).expect("read manifest.json");
    let manifest: Value = serde_json::from_slice(&manifest_bytes).expect("parse manifest.json");
    let row = manifest["files"]
        .as_array()
        .expect("manifest files")
        .iter()
        .find(|f| f["path"].as_str() == Some(expected_rel))
        .unwrap_or_else(|| panic!("missing {expected_rel} in manifest: {manifest}"));
    let output_rel = row["output"]
        .as_str()
        .unwrap_or_else(|| expected_rel.trim_start_matches('/'));
    let found = out_dir.join(output_rel);
    assert!(
        found.is_file(),
        "dumped file {} not found under {}",
        found.display(),
        out_dir.display()
    );
    assert_eq!(
        sha256_file(&found),
        expected_sha,
        "SHA-256 mismatch for {expected_rel}"
    );
}

fn verify_fallback_end_to_end(
    img_path: &Path,
    expected_fs: &str,
    expected_warning: &str,
    file_rel: &str,
    expected_bytes: &[u8],
) -> Value {
    let before = sha256_file(img_path);
    let img = img_path.to_str().unwrap();
    let want_sha = sha256_hex(expected_bytes);
    let cat_dir = tempfile::tempdir().unwrap();
    let cat_path = cat_dir.path().join("scan.catalog");
    let cat = cat_path.to_str().unwrap();

    let devices = run_json(&["devices", "--source", img]);
    assert_eq!(
        devices["regions"][0]["fs"].as_str(),
        Some(expected_fs),
        "devices failed to detect {expected_fs}: {devices}"
    );

    let inspect = run_json(&["inspect", "--source", img, "--json"]);
    assert!(
        has_warning(&inspect, expected_warning),
        "missing {expected_warning} in inspect warnings: {inspect}"
    );

    let scan = run_json(&["scan", "--source", img, "--catalog", cat, "--json"]);
    assert!(
        has_warning(&scan, expected_warning),
        "missing {expected_warning} in scan warnings: {scan}"
    );
    let filt = run_json(&["filter", "--source", img, "--catalog", cat, "--json"]);
    let files = filt["files"].as_array().expect("filter files array");
    let matched = files
        .iter()
        .find(|f| f["path"].as_str() == Some(file_rel))
        .unwrap_or_else(|| panic!("missing {file_rel} in filter: {filt}"));
    assert_eq!(matched["content_sha256"].as_str(), Some(want_sha.as_str()));

    let out_dir = tempfile::tempdir().unwrap();
    dump_and_verify_sha(img, cat, out_dir.path(), file_rel, &want_sha);

    assert_eq!(sha256_file(img_path), before, "source image was mutated!");
    inspect
}

// =========================================================================
// 1. Wiped primary VBR / Volume Header / Superblock fallback tests
// =========================================================================

#[test]
fn fat32_wiped_sector0_recovers_via_backup_boot_sector() {
    let mut f = fat::Fat::new(32);
    let data = fat::pattern(2400, 11);
    let entry = f.file(
        fat::Dir::Root,
        Some("deep.txt"),
        b"DEEP    TXT",
        &data,
        false,
    );
    f.delete(&entry);
    f.img[..512].fill(0);

    let tmp = tempfile::tempdir().unwrap();
    let img_path = tmp.path().join("fat32-wiped.img");
    fs::write(&img_path, &f.img).unwrap();

    verify_fallback_end_to_end(
        &img_path,
        "fat32",
        "FALLBACK_BACKUP_BOOT_SECTOR",
        "/deep.txt",
        &data,
    );
}

#[test]
fn exfat_wiped_primary_region_recovers_via_backup_boot_region() {
    let mut x = fat::ExFat::new();
    let data = fat::pattern(6000, 22);
    let entry = x.file(x.root, "deep_exfat.bin", &data, true, false);
    x.delete(&entry);
    // Wipe entire primary boot region (sectors 0..11 = 6144 bytes).
    x.img[..12 * 512].fill(0);

    let tmp = tempfile::tempdir().unwrap();
    let img_path = tmp.path().join("exfat-wiped.img");
    fs::write(&img_path, &x.img).unwrap();

    verify_fallback_end_to_end(
        &img_path,
        "exfat",
        "FALLBACK_BACKUP_BOOT_SECTOR",
        "/deep_exfat.bin",
        &data,
    );
}

#[test]
fn ntfs_wiped_primary_vbr_recovers_via_backup_vbr() {
    let mut b = ntfs::NtfsBuilder::new("DEEPNTFS");
    let data = ntfs::pattern(2048, 33);
    b.add_non_resident_file(5, "rescue.bin", &data, 1);
    let mut img = b.finish();
    // Wipe primary VBR (sector 0).
    img[..512].fill(0);

    let tmp = tempfile::tempdir().unwrap();
    let img_path = tmp.path().join("ntfs-wiped.img");
    fs::write(&img_path, &img).unwrap();

    verify_fallback_end_to_end(
        &img_path,
        "ntfs",
        "FALLBACK_BACKUP_BOOT_SECTOR",
        "/rescue.bin",
        &data,
    );
}

#[test]
fn hfs_wiped_primary_volume_header_recovers_via_alternate_vh() {
    let mut fix = mac_fx::build_hfs_image(false, true, false, false);
    // Explicitly zero the primary volume header at offset 1024..1536.
    fix.bytes[1024..1536].fill(0);

    let tmp = tempfile::tempdir().unwrap();
    let img_path = tmp.path().join("hfs-wiped.img");
    fs::write(&img_path, &fix.bytes).unwrap();

    verify_fallback_end_to_end(
        &img_path,
        "hfs+",
        "FALLBACK_ALTERNATE_VOLUME_HEADER",
        "/docs/deleted.txt",
        &fix.deleted_journal_data,
    );
}

fn xfs_stamp_crc_be(buf: &mut [u8], csum_off: usize) {
    buf[csum_off..csum_off + 4].fill(0);
    let crc = crc32c::crc32c(buf);
    buf[csum_off..csum_off + 4].copy_from_slice(&crc.to_le_bytes());
}

fn xfs_encode_bmbt(startoff: u64, startblock: u64, blockcount: u64) -> [u8; 16] {
    let hi = (startoff << 9) | (startblock >> 43);
    let lo = ((startblock & ((1u64 << 43) - 1)) << 21) | (blockcount & ((1u64 << 21) - 1));
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&hi.to_be_bytes());
    out[8..16].copy_from_slice(&lo.to_be_bytes());
    out
}

fn build_xfs_v5_two_ag(file_name: &str, payload: &[u8]) -> Vec<u8> {
    let bs = 4096u32;
    let sect = 512usize;
    let inosz = 512usize;
    let inopblock = (bs as usize / inosz) as u16;
    let inopblog = inopblock.trailing_zeros() as u8;
    let agblocks = 128u32; // AG1 starts at 128 * 4096 = 524288 (512 KiB).
    let agcount = 2u32;
    let agblklog = (32u32 - (agblocks - 1).leading_zeros()).max(1) as u8;
    let dblocks = u64::from(agcount) * u64::from(agblocks);
    let mut img = vec![0u8; (dblocks as usize) * (bs as usize)];
    let uuid = [
        0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x43, 0x33, 0x84, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
        0x05,
    ];
    let make_ino = |agno: u32, agino: u32| -> u64 {
        (u64::from(agno) << (u32::from(inopblog) + u32::from(agblklog))) | u64::from(agino)
    };
    let fsblock = |agno: u32, agbno: u32| -> u64 {
        (u64::from(agno) << u32::from(agblklog)) | u64::from(agbno)
    };
    let root_ino = make_ino(0, 64);
    let file_ino = make_ino(0, 65);
    let logstart = fsblock(0, 40);

    // Superblocks in AG 0 and AG 1 (v5 with valid CRC32C).
    for agno in 0..agcount {
        let mut sb = vec![0u8; sect];
        let versionnum: u16 = 0x0005 | 0x1000 | 0x0020 | 0x0010 | 0x2000 | 0x8000;
        sb[0x00..0x04].copy_from_slice(b"XFSB");
        sb[0x04..0x08].copy_from_slice(&bs.to_be_bytes());
        sb[0x08..0x10].copy_from_slice(&dblocks.to_be_bytes());
        sb[0x20..0x30].copy_from_slice(&uuid);
        sb[0x30..0x38].copy_from_slice(&logstart.to_be_bytes());
        sb[0x38..0x40].copy_from_slice(&root_ino.to_be_bytes());
        sb[0x54..0x58].copy_from_slice(&agblocks.to_be_bytes());
        sb[0x58..0x5C].copy_from_slice(&agcount.to_be_bytes());
        sb[0x60..0x64].copy_from_slice(&16u32.to_be_bytes());
        sb[0x64..0x66].copy_from_slice(&versionnum.to_be_bytes());
        sb[0x66..0x68].copy_from_slice(&(sect as u16).to_be_bytes());
        sb[0x68..0x6A].copy_from_slice(&(inosz as u16).to_be_bytes());
        sb[0x6A..0x6C].copy_from_slice(&inopblock.to_be_bytes());
        let lbl = b"DEEPXFS";
        sb[0x6C..0x6C + lbl.len()].copy_from_slice(lbl);
        sb[0x78] = bs.trailing_zeros() as u8;
        sb[0x79] = (sect as u32).trailing_zeros() as u8;
        sb[0x7A] = (inosz as u32).trailing_zeros() as u8;
        sb[0x7B] = inopblog;
        sb[0x7C] = agblklog;
        sb[0xC1] = (sect as u32).trailing_zeros() as u8;
        sb[0xC2..0xC4].copy_from_slice(&(sect as u16).to_be_bytes());
        sb[0xC8..0xCC].copy_from_slice(&0x0200u32.to_be_bytes());
        sb[0xD8..0xDC].copy_from_slice(&0x01u32.to_be_bytes()); // FTYPE
        xfs_stamp_crc_be(&mut sb, 0xE0);
        let ag_off = (agno as usize) * (agblocks as usize) * (bs as usize);
        img[ag_off..ag_off + sect].copy_from_slice(&sb);
    }

    // Minimal AGF/AGI in AG 0.
    let mut agf = vec![0u8; sect];
    agf[0x00..0x04].copy_from_slice(b"XAGF");
    agf[0x04..0x08].copy_from_slice(&1u32.to_be_bytes());
    agf[0x08..0x0C].copy_from_slice(&0u32.to_be_bytes());
    agf[0x0C..0x10].copy_from_slice(&agblocks.to_be_bytes());
    agf[0x10..0x14].copy_from_slice(&u32::MAX.to_be_bytes());
    agf[0x14..0x18].copy_from_slice(&u32::MAX.to_be_bytes());
    agf[0x18..0x1C].copy_from_slice(&u32::MAX.to_be_bytes());
    agf[0x40..0x50].copy_from_slice(&uuid);
    xfs_stamp_crc_be(&mut agf, 0xD8);
    img[sect..2 * sect].copy_from_slice(&agf);

    let mut agi = vec![0u8; sect];
    agi[0x00..0x04].copy_from_slice(b"XAGI");
    agi[0x04..0x08].copy_from_slice(&1u32.to_be_bytes());
    agi[0x08..0x0C].copy_from_slice(&0u32.to_be_bytes());
    agi[0x0C..0x10].copy_from_slice(&agblocks.to_be_bytes());
    agi[0x10..0x14].copy_from_slice(&2u32.to_be_bytes());
    agi[0x14..0x18].copy_from_slice(&u32::MAX.to_be_bytes());
    agi[0x20..0x24].copy_from_slice(&u32::MAX.to_be_bytes());
    agi[0x24..0x28].copy_from_slice(&u32::MAX.to_be_bytes());
    for i in 0..64 {
        agi[0x28 + i * 4..0x28 + i * 4 + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    }
    agi[0x128..0x138].copy_from_slice(&uuid);
    agi[0x148..0x14C].copy_from_slice(&u32::MAX.to_be_bytes());
    xfs_stamp_crc_be(&mut agi, 0x138);
    img[2 * sect..3 * sect].copy_from_slice(&agi);

    let build_inode = |ino: u64, mode: u16, format: u8, size: u64, nextents: u32, fork: &[u8]| {
        let mut buf = vec![0u8; inosz];
        buf[0x00..0x02].copy_from_slice(b"IN");
        buf[0x02..0x04].copy_from_slice(&mode.to_be_bytes());
        buf[0x04] = 3; // v3
        buf[0x05] = format;
        buf[0x10..0x14].copy_from_slice(&1u32.to_be_bytes());
        buf[0x20..0x24].copy_from_slice(&1_700_000_000i32.to_be_bytes());
        buf[0x28..0x2C].copy_from_slice(&1_700_000_000i32.to_be_bytes());
        buf[0x30..0x34].copy_from_slice(&1_700_000_000i32.to_be_bytes());
        buf[0x38..0x40].copy_from_slice(&size.to_be_bytes());
        buf[0x40..0x48].copy_from_slice(&size.div_ceil(u64::from(bs)).to_be_bytes());
        buf[0x4C..0x50].copy_from_slice(&nextents.to_be_bytes());
        buf[0x5C..0x60].copy_from_slice(&1u32.to_be_bytes());
        buf[0x60..0x64].copy_from_slice(&u32::MAX.to_be_bytes());
        buf[176..176 + fork.len()].copy_from_slice(fork);
        buf[0x90..0x94].copy_from_slice(&1_700_000_000i32.to_be_bytes());
        buf[0x98..0xA0].copy_from_slice(&ino.to_be_bytes());
        buf[0xA0..0xB0].copy_from_slice(&uuid);
        xfs_stamp_crc_be(&mut buf, 0x64);
        buf
    };

    // Root directory (shortform) at AG 0 block 8 (agino 64).
    let mut sf = Vec::new();
    sf.push(1u8); // count
    sf.push(0u8); // 32-bit ino
    sf.extend_from_slice(&(root_ino as u32).to_be_bytes());
    sf.push(file_name.len() as u8);
    sf.extend_from_slice(&0u16.to_be_bytes());
    sf.extend_from_slice(file_name.as_bytes());
    sf.push(1u8); // FT_REG_FILE
    sf.extend_from_slice(&(file_ino as u32).to_be_bytes());
    let root_buf = build_inode(root_ino, 0o040755, 1, sf.len() as u64, 0, &sf);
    let root_off = 8 * bs as usize;
    img[root_off..root_off + inosz].copy_from_slice(&root_buf);

    // File data at AG 0 block 20.
    let data_blocks = payload.len().div_ceil(bs as usize) as u64;
    let data_off = 20 * bs as usize;
    img[data_off..data_off + payload.len()].copy_from_slice(payload);
    let ext = xfs_encode_bmbt(0, fsblock(0, 20), data_blocks.max(1));
    let file_buf = build_inode(file_ino, 0o100644, 2, payload.len() as u64, 1, &ext);
    let file_off = root_off + inosz;
    img[file_off..file_off + inosz].copy_from_slice(&file_buf);
    img
}

#[test]
fn xfs_wiped_primary_superblock_recovers_via_ag1_backup() {
    let data = b"Recovered XFS v5 payload via AG1 backup superblock!\n".repeat(40);
    let mut img = build_xfs_v5_two_ag("xfs_backup.txt", &data);
    // Wipe primary XFSB at sector 0.
    img[..512].fill(0);

    let tmp = tempfile::tempdir().unwrap();
    let img_path = tmp.path().join("xfs-wiped.img");
    fs::write(&img_path, &img).unwrap();

    let inspect = verify_fallback_end_to_end(
        &img_path,
        "xfs",
        "FALLBACK_BACKUP_SUPERBLOCK",
        "/xfs_backup.txt",
        &data,
    );
    assert_eq!(
        inspect["superblock_source"].as_str(),
        Some("backup_fallback")
    );
}

// =========================================================================
// 2. Btrfs backup root / previous generation automatic rollback
// =========================================================================

fn btrfs_key(obj: u64, ty: u8, off: u64) -> [u8; 17] {
    let mut k = [0u8; 17];
    k[0..8].copy_from_slice(&obj.to_le_bytes());
    k[8] = ty;
    k[9..17].copy_from_slice(&off.to_le_bytes());
    k
}

fn btrfs_fill_crc32c(block: &mut [u8]) {
    let crc = crc32c::crc32c(&block[0x20..]);
    block[..0x20].fill(0);
    block[..4].copy_from_slice(&crc.to_le_bytes());
}

fn btrfs_leaf(
    fsid: [u8; 16],
    bytenr: u64,
    generation: u64,
    owner: u64,
    mut items: Vec<([u8; 17], Vec<u8>)>,
) -> Vec<u8> {
    let node_sz = 16384usize;
    let hdr_sz = 0x65usize;
    items.sort_by(|a, b| {
        let kc = |k: &[u8; 17]| {
            (
                u64::from_le_bytes(k[0..8].try_into().unwrap()),
                k[8],
                u64::from_le_bytes(k[9..17].try_into().unwrap()),
            )
        };
        kc(&a.0).cmp(&kc(&b.0))
    });
    let mut node = vec![0u8; node_sz];
    node[0x20..0x30].copy_from_slice(&fsid);
    node[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes());
    node[0x50..0x58].copy_from_slice(&generation.to_le_bytes());
    node[0x58..0x60].copy_from_slice(&owner.to_le_bytes());
    node[0x60..0x64].copy_from_slice(&(items.len() as u32).to_le_bytes());
    node[0x64] = 0;
    let mut end = node_sz;
    for (i, (key, data)) in items.iter().enumerate() {
        end -= data.len();
        node[end..end + data.len()].copy_from_slice(data);
        let off = hdr_sz + i * 25;
        node[off..off + 17].copy_from_slice(key);
        node[off + 17..off + 21].copy_from_slice(&((end - hdr_sz) as u32).to_le_bytes());
        node[off + 21..off + 25].copy_from_slice(&(data.len() as u32).to_le_bytes());
    }
    btrfs_fill_crc32c(&mut node);
    node
}

fn btrfs_chunk_item(length: u64, ctype: u64, devid: u64, phys: u64) -> Vec<u8> {
    let mut v = vec![0u8; 0x30 + 0x20];
    v[0x00..0x08].copy_from_slice(&length.to_le_bytes());
    v[0x08..0x10].copy_from_slice(&2u64.to_le_bytes());
    v[0x10..0x18].copy_from_slice(&65536u64.to_le_bytes());
    v[0x18..0x20].copy_from_slice(&ctype.to_le_bytes());
    v[0x20..0x24].copy_from_slice(&4096u32.to_le_bytes());
    v[0x24..0x28].copy_from_slice(&4096u32.to_le_bytes());
    v[0x28..0x2C].copy_from_slice(&4096u32.to_le_bytes());
    v[0x2C..0x2E].copy_from_slice(&1u16.to_le_bytes());
    v[0x30..0x38].copy_from_slice(&devid.to_le_bytes());
    v[0x38..0x40].copy_from_slice(&phys.to_le_bytes());
    v
}

fn btrfs_root_item(generation: u64, root_dirid: u64, bytenr: u64) -> Vec<u8> {
    let mut v = vec![0u8; 0x1B7];
    v[0xA0..0xA8].copy_from_slice(&generation.to_le_bytes());
    v[0xA8..0xB0].copy_from_slice(&root_dirid.to_le_bytes());
    v[0xB0..0xB8].copy_from_slice(&bytenr.to_le_bytes());
    v[0xEE] = 0; // level
    v[0xF7..0x107].fill(0x33);
    v
}

fn btrfs_inode(generation: u64, size: u64, mode: u32) -> Vec<u8> {
    let mut b = vec![0u8; 0xA0];
    b[0x00..0x08].copy_from_slice(&generation.to_le_bytes());
    b[0x08..0x10].copy_from_slice(&generation.to_le_bytes());
    b[0x10..0x18].copy_from_slice(&size.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&size.to_le_bytes());
    b[0x28..0x2C].copy_from_slice(&1u32.to_le_bytes());
    b[0x34..0x38].copy_from_slice(&mode.to_le_bytes());
    let ts = |buf: &mut [u8], at: usize| {
        buf[at..at + 8].copy_from_slice(&1_700_000_000i64.to_le_bytes());
    };
    ts(&mut b, 0x70);
    ts(&mut b, 0x7C);
    ts(&mut b, 0x88);
    ts(&mut b, 0x94);
    b
}

fn btrfs_dir_item(ino: u64, name: &str, ft: u8) -> Vec<u8> {
    let mut v = vec![0u8; 0x1E + name.len()];
    v[0x00..0x11].copy_from_slice(&btrfs_key(ino, 1, 0));
    v[0x11..0x19].copy_from_slice(&5u64.to_le_bytes());
    v[0x1B..0x1D].copy_from_slice(&(name.len() as u16).to_le_bytes());
    v[0x1D] = ft;
    v[0x1E..].copy_from_slice(name.as_bytes());
    v
}

fn btrfs_inline_extent(generation: u64, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 0x15 + payload.len()];
    v[0x00..0x08].copy_from_slice(&generation.to_le_bytes());
    v[0x08..0x10].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    v[0x14] = 0; // inline
    v[0x15..].copy_from_slice(payload);
    v
}

fn btrfs_write_backup_slot(
    sb: &mut [u8],
    slot: usize,
    tree_root: u64,
    tree_gen: u64,
    chunk_root: u64,
    fs_root: u64,
) {
    let base = 0xB2B + slot * 0xA8;
    sb[base..base + 8].copy_from_slice(&tree_root.to_le_bytes());
    sb[base + 8..base + 16].copy_from_slice(&tree_gen.to_le_bytes());
    sb[base + 16..base + 24].copy_from_slice(&chunk_root.to_le_bytes());
    sb[base + 24..base + 32].copy_from_slice(&tree_gen.to_le_bytes());
    sb[base + 48..base + 56].copy_from_slice(&fs_root.to_le_bytes());
    sb[base + 56..base + 64].copy_from_slice(&tree_gen.to_le_bytes());
}

#[test]
fn btrfs_corrupted_root_tree_rolls_back_to_valid_backup_root_generation() {
    let tmp = tempfile::tempdir().unwrap();
    let img_path = tmp.path().join("btrfs-rollback.img");
    let mut f = File::create(&img_path).unwrap();
    let total_bytes = 16u64 << 20;
    f.set_len(total_bytes).unwrap();

    let fsid = [0x51u8; 16];
    let chunk_logical = 0x10_0000u64;
    let chunk_phys = 0x10_0000u64;
    let chunk_len = 0x40_0000u64;
    let chunk_root = chunk_logical; // 1:1 mapped
    let bad_root_gen6 = chunk_logical + 0x1_0000;
    let good_root_gen5 = chunk_logical + 0x2_0000;
    let good_fs_gen5 = chunk_logical + 0x3_0000;

    let mut sys_chunk = Vec::new();
    sys_chunk.extend_from_slice(&btrfs_key(256, 228, chunk_logical));
    sys_chunk.extend_from_slice(&btrfs_chunk_item(chunk_len, 2 | 4, 1, chunk_phys));

    // Chunk tree leaf.
    let chunk_leaf = btrfs_leaf(
        fsid,
        chunk_root,
        6,
        3,
        vec![(
            btrfs_key(256, 228, chunk_logical),
            btrfs_chunk_item(chunk_len, 2 | 4, 1, chunk_phys),
        )],
    );
    f.seek(SeekFrom::Start(chunk_root)).unwrap();
    f.write_all(&chunk_leaf).unwrap();

    // Valid FS tree for generation 5 containing `/rollback.txt`.
    let want_data = b"Btrfs generation 5 survived root tree corruption!\n".to_vec();
    let fs_leaf = btrfs_leaf(
        fsid,
        good_fs_gen5,
        5,
        5,
        vec![
            (btrfs_key(256, 1, 0), btrfs_inode(5, 0, 0o040755)),
            (
                btrfs_key(256, 84, 1),
                btrfs_dir_item(257, "rollback.txt", 1),
            ),
            (
                btrfs_key(257, 1, 0),
                btrfs_inode(5, want_data.len() as u64, 0o100644),
            ),
            (btrfs_key(257, 108, 0), btrfs_inline_extent(5, &want_data)),
        ],
    );
    f.seek(SeekFrom::Start(good_fs_gen5)).unwrap();
    f.write_all(&fs_leaf).unwrap();

    // Valid Root tree for generation 5 pointing to `good_fs_gen5`.
    let root_leaf_gen5 = btrfs_leaf(
        fsid,
        good_root_gen5,
        5,
        1,
        vec![(btrfs_key(5, 132, 0), btrfs_root_item(5, 256, good_fs_gen5))],
    );
    f.seek(SeekFrom::Start(good_root_gen5)).unwrap();
    f.write_all(&root_leaf_gen5).unwrap();

    // Corrupted latest Root tree for generation 6.
    let mut bad_root = vec![0xDEu8; 16384];
    bad_root[0x20..0x30].copy_from_slice(&fsid);
    f.seek(SeekFrom::Start(bad_root_gen6)).unwrap();
    f.write_all(&bad_root).unwrap();

    // Build superblock referencing corrupted gen 6 root, with backup root gen 5 in slot 1 (and empty/bad gen 4 in slot 0).
    let mut sb = vec![0u8; 4096];
    sb[0x20..0x30].copy_from_slice(&fsid);
    sb[0x30..0x38].copy_from_slice(&0x1_0000u64.to_le_bytes());
    sb[0x40..0x48].copy_from_slice(b"_BHRfS_M");
    sb[0x48..0x50].copy_from_slice(&6u64.to_le_bytes()); // generation 6
    sb[0x50..0x58].copy_from_slice(&bad_root_gen6.to_le_bytes());
    sb[0x58..0x60].copy_from_slice(&chunk_root.to_le_bytes());
    sb[0x70..0x78].copy_from_slice(&total_bytes.to_le_bytes());
    sb[0x78..0x80].copy_from_slice(&(1u64 << 20).to_le_bytes());
    sb[0x80..0x88].copy_from_slice(&6u64.to_le_bytes());
    sb[0x88..0x90].copy_from_slice(&1u64.to_le_bytes());
    sb[0x90..0x94].copy_from_slice(&4096u32.to_le_bytes());
    sb[0x94..0x98].copy_from_slice(&16384u32.to_le_bytes());
    sb[0x9C..0xA0].copy_from_slice(&65536u32.to_le_bytes());
    sb[0xA0..0xA4].copy_from_slice(&(sys_chunk.len() as u32).to_le_bytes());
    sb[0xC4..0xC6].copy_from_slice(&0u16.to_le_bytes()); // crc32c
    sb[0xC9..0xD1].copy_from_slice(&1u64.to_le_bytes());
    sb[0x32B..0x32B + sys_chunk.len()].copy_from_slice(&sys_chunk);
    // Slot 0: older dead generation 4; Slot 1: valid generation 5 (must be chosen first!).
    btrfs_write_backup_slot(&mut sb, 0, bad_root_gen6 + 0x5_0000, 4, chunk_root, 0);
    btrfs_write_backup_slot(&mut sb, 1, good_root_gen5, 5, chunk_root, good_fs_gen5);
    btrfs_fill_crc32c(&mut sb);
    f.seek(SeekFrom::Start(0x1_0000)).unwrap();
    f.write_all(&sb).unwrap();
    drop(f);

    let before = sha256_file(&img_path);
    let img = img_path.to_str().unwrap();
    let want_sha = sha256_hex(&want_data);

    let inspect = run_json(&["inspect", "--source", img, "--json"]);
    assert!(
        has_warning(&inspect, "BTRFS_BACKUP_ROOT_ROLLBACK"),
        "expected BTRFS_BACKUP_ROOT_ROLLBACK: {inspect}"
    );
    assert_eq!(inspect["backup_root_rollback_generation"].as_u64(), Some(5));

    let cat_path = tmp.path().join("btrfs.catalog");
    let cat = cat_path.to_str().unwrap();
    let scan = run_json(&["scan", "--source", img, "--catalog", cat, "--json"]);
    assert!(
        has_warning(&scan, "BTRFS_BACKUP_ROOT_ROLLBACK"),
        "expected BTRFS_BACKUP_ROOT_ROLLBACK in scan: {scan}"
    );
    let filt = run_json(&["filter", "--source", img, "--catalog", cat, "--json"]);
    let entry = filt["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"].as_str() == Some("/rollback.txt"))
        .unwrap_or_else(|| panic!("missing /rollback.txt in {filt}"));
    assert_eq!(entry["content_sha256"].as_str(), Some(want_sha.as_str()));

    let out_dir = tempfile::tempdir().unwrap();
    dump_and_verify_sha(img, cat, out_dir.path(), "/rollback.txt", &want_sha);
    assert_eq!(sha256_file(&img_path), before);
}

// =========================================================================
// 3. F2FS dual-checkpoint automatic recovery
// =========================================================================

fn f2fs_crc32(data: &[u8]) -> u32 {
    const POLY: u32 = 0xEDB8_8320;
    let mut crc: u32 = 0xF2F5_2010;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ POLY
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn build_f2fs_dual_cp_image(corrupt_cp2_nat_only: bool) -> (Vec<u8>, Vec<u8>) {
    const BLK: usize = 4096;
    const BPS: u32 = 512;
    const SEG0_BLK: u32 = 512;
    const CP_BLK: u32 = 512;
    const SIT_BLK: u32 = 1536;
    const NAT_BLK: u32 = 2560;
    const SSA_BLK: u32 = 3584;
    const MAIN_BLK: u32 = 4608;
    const TOTAL_MAIN_SEGS: u32 = 4;
    const TOTAL_BLKS: usize = 6656;
    const ROOT_INO: u32 = 3;

    let mut img = vec![0u8; TOTAL_BLKS * BLK];
    let put_u16 = |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let put_u32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let put_u64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());

    let mut sb = vec![0u8; 3072];
    put_u32(&mut sb, 0x00, 0xF2F5_2010);
    put_u16(&mut sb, 0x04, 1);
    put_u16(&mut sb, 0x06, 15);
    put_u32(&mut sb, 0x08, 9);
    put_u32(&mut sb, 0x0C, 3);
    put_u32(&mut sb, 0x10, 12);
    put_u32(&mut sb, 0x14, 9);
    put_u32(&mut sb, 0x18, 1);
    put_u32(&mut sb, 0x1C, 1);
    put_u32(&mut sb, 0x20, 0xBFC);
    put_u64(&mut sb, 0x24, TOTAL_BLKS as u64);
    put_u32(&mut sb, 0x2C, 12);
    put_u32(&mut sb, 0x30, 12);
    put_u32(&mut sb, 0x34, 2);
    put_u32(&mut sb, 0x38, 2);
    put_u32(&mut sb, 0x3C, 2);
    put_u32(&mut sb, 0x40, 2);
    put_u32(&mut sb, 0x44, TOTAL_MAIN_SEGS);
    put_u32(&mut sb, 0x48, SEG0_BLK);
    put_u32(&mut sb, 0x4C, CP_BLK);
    put_u32(&mut sb, 0x50, SIT_BLK);
    put_u32(&mut sb, 0x54, NAT_BLK);
    put_u32(&mut sb, 0x58, SSA_BLK);
    put_u32(&mut sb, 0x5C, MAIN_BLK);
    put_u32(&mut sb, 0x60, ROOT_INO);
    put_u32(&mut sb, 0x64, 1);
    put_u32(&mut sb, 0x68, 2);
    sb[0x6C..0x7C].fill(0x77);
    put_u32(&mut sb, 0x884, 0x0808); // FEAT_SB_CHKSUM | FEAT_EXTRA_ATTR
    let sb_crc = f2fs_crc32(&sb[..0xBFC]);
    put_u32(&mut sb, 0xBFC, sb_crc);
    img[1024..1024 + 3072].copy_from_slice(&sb);
    img[5120..5120 + 3072].copy_from_slice(&sb);

    // Inline file at ino 10 (node blk MAIN_BLK + 1).
    let payload = b"F2FS dual-checkpoint fallback recovered this exact file!\n".to_vec();
    let file_blk = MAIN_BLK + 1;
    let mut fnode = vec![0u8; BLK];
    put_u16(&mut fnode, 0x00, 0x81A4);
    fnode[0x03] = 0x02 | 0x08 | 0x20; // INLINE_DATA | DATA_EXIST | EXTRA_ATTR
    put_u64(&mut fnode, 0x10, payload.len() as u64);
    put_u64(&mut fnode, 0x18, 1);
    put_u32(&mut fnode, 0x54, ROOT_INO);
    let fname = b"cp1.txt";
    put_u32(&mut fnode, 0x58, fname.len() as u32);
    fnode[0x5C..0x5C + fname.len()].copy_from_slice(fname);
    put_u16(&mut fnode, 0x168, 36);
    fnode[0x168 + 36 + 4..0x168 + 36 + 4 + payload.len()].copy_from_slice(&payload);
    put_u32(&mut fnode, 4072, 10);
    put_u32(&mut fnode, 4076, 10);
    put_u64(&mut fnode, 4084, 1);
    img[file_blk as usize * BLK..(file_blk as usize + 1) * BLK].copy_from_slice(&fnode);

    // Root dir (inline dentry) at MAIN_BLK + 0.
    let root_blk = MAIN_BLK;
    let mut rnode = vec![0u8; BLK];
    put_u16(&mut rnode, 0x00, 0x41ED);
    rnode[0x03] = 0x04 | 0x20; // INLINE_DENTRY | EXTRA_ATTR
    put_u64(&mut rnode, 0x10, BLK as u64);
    put_u64(&mut rnode, 0x18, 1);
    put_u32(&mut rnode, 0x54, ROOT_INO);
    put_u16(&mut rnode, 0x168, 36);
    let payload_off = 0x168 + 36 + 4;
    let payload_len = 4052 - payload_off;
    let nr = (payload_len * 8) / 153;
    let tail = nr * (11 + 8);
    let array_off = payload_len - tail;
    let names_off = array_off + nr * 11;
    let mut inline_d = vec![0u8; payload_len];
    inline_d[0] |= 1; // slot 0 occupied
    put_u32(&mut inline_d, array_off + 4, 10);
    put_u16(&mut inline_d, array_off + 8, fname.len() as u16);
    inline_d[array_off + 10] = 1; // FT_REG_FILE
    inline_d[names_off..names_off + fname.len()].copy_from_slice(fname);
    rnode[payload_off..payload_off + payload_len].copy_from_slice(&inline_d);
    put_u32(&mut rnode, 4072, ROOT_INO);
    put_u32(&mut rnode, 4076, ROOT_INO);
    put_u64(&mut rnode, 4084, 1);
    img[root_blk as usize * BLK..(root_blk as usize + 1) * BLK].copy_from_slice(&rnode);

    // NAT set 0 (valid for CP1).
    let write_nat = |img: &mut [u8], set: u32, nid: u32, ino: u32, blkaddr: u32| {
        let off = ((NAT_BLK + set * BPS + (nid / 455)) as usize) * BLK + (nid % 455) as usize * 9;
        img[off] = 0;
        put_u32(img, off + 1, ino);
        put_u32(img, off + 5, blkaddr);
    };
    write_nat(&mut img, 0, ROOT_INO, ROOT_INO, root_blk);
    write_nat(&mut img, 0, 10, 10, file_blk);
    // NAT set 1 (corrupted root inode pointer for CP2!).
    write_nat(&mut img, 1, ROOT_INO, ROOT_INO, 0xFFFF_FFF0);
    write_nat(&mut img, 1, 10, 10, file_blk);

    let write_cp = |img: &mut [u8], pack: u32, ver: u64, nat_set: u8, corrupt_crc: bool| {
        let start = CP_BLK + (pack - 1) * BPS;
        let mut hdr = vec![0u8; BLK];
        put_u64(&mut hdr, 0x00, ver);
        put_u64(&mut hdr, 0x08, (TOTAL_MAIN_SEGS * BPS) as u64);
        put_u64(&mut hdr, 0x10, 10);
        put_u32(&mut hdr, 0x84, 0x0001); // CP_UMOUNT_FLAG
        put_u32(&mut hdr, 0x88, 2); // total blocks
        put_u32(&mut hdr, 0x8C, 1);
        put_u32(&mut hdr, 0x9C, 1);
        put_u32(&mut hdr, 0xA0, 1);
        put_u32(&mut hdr, 0xA4, 4092);
        if nat_set != 0 {
            hdr[0xC1] = 1;
        }
        let mut crc = f2fs_crc32(&hdr[..4092]);
        if corrupt_crc {
            crc ^= 0xDEAD_BEEF;
        }
        put_u32(&mut hdr, 4092, crc);
        img[start as usize * BLK..(start as usize + 1) * BLK].copy_from_slice(&hdr);
        img[(start + 1) as usize * BLK..(start + 2) as usize * BLK].copy_from_slice(&hdr);
    };

    write_cp(&mut img, 1, 1, 0, false);
    if corrupt_cp2_nat_only {
        write_cp(&mut img, 2, 2, 1, false);
    } else {
        write_cp(&mut img, 2, 2, 0, true);
    }
    (img, payload)
}

#[test]
fn f2fs_checkpoint_fallback_recovers_on_corrupt_crc_and_bad_nat() {
    for corrupt_nat_only in [false, true] {
        let (img_bytes, want_bytes) = build_f2fs_dual_cp_image(corrupt_nat_only);
        let want_sha = sha256_hex(&want_bytes);
        let tmp = tempfile::tempdir().unwrap();
        let img_path = tmp.path().join(if corrupt_nat_only {
            "f2fs-cp2-bad-nat.img"
        } else {
            "f2fs-cp2-bad-crc.img"
        });
        fs::write(&img_path, &img_bytes).unwrap();
        let before = sha256_file(&img_path);
        let img = img_path.to_str().unwrap();

        let inspect = run_json(&["inspect", "--source", img, "--json"]);
        assert!(
            has_warning(&inspect, "F2FS_CHECKPOINT_FALLBACK"),
            "missing F2FS_CHECKPOINT_FALLBACK (nat_only={corrupt_nat_only}): {inspect}"
        );
        assert_eq!(inspect["checkpoint"]["pack"].as_u64(), Some(1));

        let cat_path = tmp.path().join("f2fs.catalog");
        let cat = cat_path.to_str().unwrap();
        let scan = run_json(&["scan", "--source", img, "--catalog", cat, "--json"]);
        assert!(has_warning(&scan, "F2FS_CHECKPOINT_FALLBACK"));
        let filt = run_json(&["filter", "--source", img, "--catalog", cat, "--json"]);
        let entry = filt["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"].as_str() == Some("/cp1.txt"))
            .unwrap_or_else(|| panic!("missing /cp1.txt: {filt}"));
        assert_eq!(entry["content_sha256"].as_str(), Some(want_sha.as_str()));

        let out_dir = tempfile::tempdir().unwrap();
        dump_and_verify_sha(img, cat, out_dir.path(), "/cp1.txt", &want_sha);
        assert_eq!(sha256_file(&img_path), before);
    }
}

// =========================================================================
// 4. Fragmented carving (`necrofs carve --fragmented`)
// =========================================================================

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn png_chunk(ctype: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(ctype);
    out.extend_from_slice(payload);
    let mut crc_in = Vec::with_capacity(4 + payload.len());
    crc_in.extend_from_slice(ctype);
    crc_in.extend_from_slice(payload);
    out.extend_from_slice(&crc32_ieee(&crc_in).to_be_bytes());
    out
}

fn build_multi_idat_png(num_idats: usize, raw_rows_len: usize) -> (Vec<u8>, Vec<Vec<u8>>) {
    let sig = b"\x89PNG\r\n\x1a\n";
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&64u32.to_be_bytes());
    ihdr.extend_from_slice(&64u32.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(2); // RGB
    ihdr.push(0);
    ihdr.push(0);
    ihdr.push(0);
    let ihdr_chunk = png_chunk(b"IHDR", &ihdr);

    // Build pseudo-random incompressible scanline bytes so zlib chunks stay sizable.
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    let mut raw = vec![0u8; raw_rows_len];
    for b in &mut raw {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (state >> 33) as u8;
    }
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw).unwrap();
    let zdata = enc.finish().unwrap();

    let piece = zdata.len().div_ceil(num_idats);
    let mut chunks = vec![[sig.as_slice(), &ihdr_chunk].concat()];
    for part in zdata.chunks(piece) {
        chunks.push(png_chunk(b"IDAT", part));
    }
    chunks.push(png_chunk(b"IEND", &[]));
    let full = chunks.concat();
    (full, chunks)
}

fn build_synthetic_jpeg(entropy_len: usize) -> Vec<u8> {
    let mut jpg = Vec::new();
    // SOI
    jpg.extend_from_slice(&[0xFF, 0xD8]);
    // APP0 (JFIF)
    jpg.extend_from_slice(&[
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00,
    ]);
    // DQT
    let mut dqt = vec![0xFF, 0xDB, 0x00, 0x43, 0x00];
    dqt.extend((0..64u8).map(|i| 16u8.wrapping_add(i)));
    jpg.extend_from_slice(&dqt);
    // SOF0
    jpg.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00,
    ]);
    // DHT (minimal valid structure)
    jpg.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x14, 0x00]);
    jpg.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00]);
    // SOS
    jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    // Entropy-coded payload with properly escaped 0xFF 0x00 stuffing.
    let mut state = 0xCAFE_BABE_1234_5678u64;
    for _ in 0..entropy_len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let b = (state >> 40) as u8;
        jpg.push(b);
        if b == 0xFF {
            jpg.push(0x00);
        }
    }
    // EOI
    jpg.extend_from_slice(&[0xFF, 0xD9]);
    jpg
}

fn build_multipage_sqlite() -> (Vec<u8>, usize) {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("frag.sqlite");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA page_size = 4096;
         PRAGMA journal_mode = DELETE;
         CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT NOT NULL);",
    )
    .unwrap();
    let row_count = 120usize;
    for i in 0..row_count {
        let body = format!("record-{i:04}-{}", "forensic_payload_".repeat(8));
        conn.execute(
            "INSERT INTO notes(id, body) VALUES (?1, ?2)",
            (i as i64, body),
        )
        .unwrap();
    }
    drop(conn);
    let bytes = fs::read(&db_path).unwrap();
    assert!(
        bytes.len() >= 3 * 4096,
        "expected >= 3 pages, got {}",
        bytes.len()
    );
    (bytes, row_count)
}

fn junk_cluster(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let pattern = b"JUNK_UNRELATED_CLUSTER_FILLER___";
    for (i, b) in out.iter_mut().enumerate() {
        *b = pattern[i % pattern.len()].wrapping_add(seed & 0x03);
    }
    out
}

#[test]
fn fragmented_carving_reassembles_png_sqlite_and_jpeg() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Multi-IDAT PNG split across 3 non-contiguous 4 KiB clusters (chunk-boundary split).
    let (png_full, png_chunks) = build_multi_idat_png(3, 12_000);
    let mut png_img = Vec::new();
    let mut f0 = vec![0x00u8; 4096];
    let c0_len = png_chunks[0].len() + png_chunks[1].len();
    assert!(c0_len <= 4096, "chunk 0+1 exceeds 4096 ({c0_len})");
    f0[..png_chunks[0].len()].copy_from_slice(&png_chunks[0]);
    f0[png_chunks[0].len()..c0_len].copy_from_slice(&png_chunks[1]);
    png_img.extend_from_slice(&f0);
    png_img.extend_from_slice(&junk_cluster(4096, 0));
    let mut f1 = vec![0x00u8; 4096];
    assert!(png_chunks[2].len() <= 4096);
    f1[..png_chunks[2].len()].copy_from_slice(&png_chunks[2]);
    png_img.extend_from_slice(&f1);
    png_img.extend_from_slice(&junk_cluster(4096, 1));
    let mut f2 = vec![0x00u8; 4096];
    let tail_part = [png_chunks[3].as_slice(), png_chunks[4].as_slice()].concat();
    assert!(tail_part.len() <= 4096);
    f2[..tail_part.len()].copy_from_slice(&tail_part);
    png_img.extend_from_slice(&f2);

    let png_img_path = tmp.path().join("frag-png-chunks.img");
    fs::write(&png_img_path, &png_img).unwrap();
    let png_before = sha256_file(&png_img_path);
    let png_out = tmp.path().join("out-png-chunks");
    let png_report = run_json(&[
        "carve",
        "--source",
        png_img_path.to_str().unwrap(),
        "--types",
        "png",
        "--fragmented",
        "--include-allocated",
        "--out",
        png_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(png_report["files_carved"].as_u64(), Some(1), "{png_report}");
    let pf = &png_report["files"][0];
    assert_eq!(pf["file_type"].as_str(), Some("png"));
    assert_eq!(pf["confidence"].as_str(), Some("CARVED"));
    assert_eq!(pf["status"].as_str(), Some("UNVERIFIED"));
    assert_eq!(pf["fragmented"].as_bool(), Some(true));
    assert!(pf["fragments"].as_array().unwrap().len() >= 3, "{pf}");
    assert!(
        pf["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("FRAGMENTED_CARVE"))
    );
    assert_eq!(pf["sha256"].as_str(), Some(sha256_hex(&png_full).as_str()));
    assert_eq!(
        sha256_file(&png_out.join(pf["output"].as_str().unwrap())),
        sha256_hex(&png_full)
    );
    assert_eq!(sha256_file(&png_img_path), png_before);

    // 2. Single-IDAT PNG split mid-chunk across 2 non-contiguous 4 KiB clusters.
    let (png_mid_full, _) = build_multi_idat_png(1, 7000);
    assert!(png_mid_full.len() > 4096 && png_mid_full.len() < 8192);
    let mut png_mid_img = Vec::new();
    png_mid_img.extend_from_slice(&png_mid_full[..4096]);
    png_mid_img.extend_from_slice(&junk_cluster(4096, 2));
    png_mid_img.extend_from_slice(&png_mid_full[4096..]);
    png_mid_img.extend_from_slice(&vec![0u8; 4096]);
    let png_mid_path = tmp.path().join("frag-png-mid.img");
    fs::write(&png_mid_path, &png_mid_img).unwrap();
    let png_mid_out = tmp.path().join("out-png-mid");
    let png_mid_rep = run_json(&[
        "carve",
        "--source",
        png_mid_path.to_str().unwrap(),
        "--types",
        "png",
        "--fragmented",
        "--include-allocated",
        "--out",
        png_mid_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        png_mid_rep["files_carved"].as_u64(),
        Some(1),
        "{png_mid_rep}"
    );
    let pm = &png_mid_rep["files"][0];
    assert_eq!(pm["fragmented"].as_bool(), Some(true));
    assert_eq!(
        pm["sha256"].as_str(),
        Some(sha256_hex(&png_mid_full).as_str())
    );
    assert_eq!(
        sha256_file(&png_mid_out.join(pm["output"].as_str().unwrap())),
        sha256_hex(&png_mid_full)
    );

    // 3. Multi-page SQLite DB split across 3 non-contiguous clusters separated by junk.
    let (db_bytes, row_count) = build_multipage_sqlite();
    let db_pages: Vec<&[u8]> = db_bytes.chunks(4096).collect();
    assert!(db_pages.len() >= 3);
    let mut db_img = Vec::new();
    db_img.extend_from_slice(db_pages[0]);
    db_img.extend_from_slice(&junk_cluster(4096, 3));
    db_img.extend_from_slice(db_pages[1]);
    db_img.extend_from_slice(&junk_cluster(4096, 4));
    for p in &db_pages[2..] {
        db_img.extend_from_slice(p);
    }
    let db_img_path = tmp.path().join("frag-sqlite.img");
    fs::write(&db_img_path, &db_img).unwrap();
    let db_before = sha256_file(&db_img_path);
    let db_out = tmp.path().join("out-sqlite");
    let db_rep = run_json(&[
        "carve",
        "--source",
        db_img_path.to_str().unwrap(),
        "--types",
        "sqlite",
        "--fragmented",
        "--include-allocated",
        "--out",
        db_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(db_rep["files_carved"].as_u64(), Some(1), "{db_rep}");
    let sf = &db_rep["files"][0];
    assert_eq!(sf["file_type"].as_str(), Some("sqlite"));
    assert_eq!(sf["fragmented"].as_bool(), Some(true));
    assert!(sf["fragments"].as_array().unwrap().len() >= 3, "{sf}");
    assert_eq!(sf["confidence"].as_str(), Some("CARVED"));
    assert_eq!(sf["status"].as_str(), Some("UNVERIFIED"));
    assert_eq!(sf["sha256"].as_str(), Some(sha256_hex(&db_bytes).as_str()));
    let recovered_db_path = db_out.join(sf["output"].as_str().unwrap());
    let conn = Connection::open(&recovered_db_path).unwrap();
    let check: String = conn
        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok");
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM notes;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, row_count as i64);
    assert_eq!(sha256_file(&db_img_path), db_before);

    // 4. JPEG split across 2 non-contiguous 4 KiB clusters separated by junk.
    let jpg_full = build_synthetic_jpeg(6000);
    assert!(jpg_full.len() > 4096);
    let mut jpg_img = Vec::new();
    jpg_img.extend_from_slice(&jpg_full[..4096]);
    jpg_img.extend_from_slice(&junk_cluster(4096, 5));
    jpg_img.extend_from_slice(&jpg_full[4096..]);
    let jpg_img_path = tmp.path().join("frag-jpg.img");
    fs::write(&jpg_img_path, &jpg_img).unwrap();
    let jpg_before = sha256_file(&jpg_img_path);
    let jpg_out = tmp.path().join("out-jpg");
    let jpg_rep = run_json(&[
        "carve",
        "--source",
        jpg_img_path.to_str().unwrap(),
        "--types",
        "jpg",
        "--fragmented",
        "--include-allocated",
        "--out",
        jpg_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(jpg_rep["files_carved"].as_u64(), Some(1), "{jpg_rep}");
    let jf = &jpg_rep["files"][0];
    assert_eq!(jf["file_type"].as_str(), Some("jpg"));
    assert_eq!(jf["fragmented"].as_bool(), Some(true));
    assert_eq!(jf["confidence"].as_str(), Some("CARVED"));
    assert_eq!(jf["status"].as_str(), Some("UNVERIFIED"));
    assert!(
        jf["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("FRAGMENTED_CARVE"))
    );
    assert_eq!(jf["sha256"].as_str(), Some(sha256_hex(&jpg_full).as_str()));
    assert_eq!(
        sha256_file(&jpg_out.join(jf["output"].as_str().unwrap())),
        sha256_hex(&jpg_full)
    );
    // 4b. JPEG interrupted by an unescaped invalid marker (0xFF 0xBB) in the gap cluster.
    let mut bad_marker_junk = junk_cluster(4096, 6);
    bad_marker_junk[0] = 0xFF;
    bad_marker_junk[1] = 0xBB;
    let mut jpg2_img = Vec::new();
    jpg2_img.extend_from_slice(&jpg_full[..4096]);
    jpg2_img.extend_from_slice(&bad_marker_junk);
    jpg2_img.extend_from_slice(&jpg_full[4096..]);
    let jpg2_path = tmp.path().join("frag-jpg-marker.img");
    fs::write(&jpg2_path, &jpg2_img).unwrap();
    let jpg2_out = tmp.path().join("out-jpg-marker");
    let jpg2_rep = run_json(&[
        "carve",
        "--source",
        jpg2_path.to_str().unwrap(),
        "--types",
        "jpg",
        "--fragmented",
        "--include-allocated",
        "--out",
        jpg2_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(jpg2_rep["files_carved"].as_u64(), Some(1), "{jpg2_rep}");
    let j2 = &jpg2_rep["files"][0];
    assert_eq!(j2["fragmented"].as_bool(), Some(true));
    assert_eq!(j2["sha256"].as_str(), Some(sha256_hex(&jpg_full).as_str()));
    assert_eq!(
        sha256_file(&jpg2_out.join(j2["output"].as_str().unwrap())),
        sha256_hex(&jpg_full)
    );
    assert_eq!(sha256_file(&jpg_img_path), jpg_before);
}
