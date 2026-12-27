//! Integration tests for `necrofs meta show` and `necrofs meta set` plus `necrofs::api::meta`.
//!
//! Verifies real OS filesystem checkers (`e2fsck -fn`, `fsck.vfat -n`, `fsck.exfat -n`,
//! `ntfsfix -n`) exit 0 after label/UUID/dirty-flag edits, plus synthetic HFS+, XFS v5
//! (`necrofs check` `ok: true`!), GPT/MBR partition table metadata, `--shadow-overlay`,
//! `--out-image`, `--dry-run`, `--agent` write refusal (exit 22), rollback via `overlay rollback`,
//! and the library API.

use necrofs::api::meta::{MetaEditOptions, edit_metadata, inspect_metadata};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
#[cfg(target_os = "linux")]
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Command;

#[path = "common/mac.rs"]
mod mac_fx;

fn bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_necrofs"))
}

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin())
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

fn run_json(args: &[&str]) -> (i32, Value, String) {
    let (code, out, err) = run_cli(args);
    let trimmed = out.trim();
    let val = serde_json::from_str(trimmed).unwrap_or_else(|e| {
        panic!("invalid JSON ({e}) stdout={out:?} stderr={err:?}");
    });
    (code, val, err)
}

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).expect("read file");
    format!("{:x}", Sha256::digest(&bytes))
}

fn make_sparse_file(path: &Path, size: u64) {
    let f = fs::File::create(path).expect("create image");
    f.set_len(size).expect("set_len");
}

fn stamp_xfs_crc(buf: &mut [u8], csum_off: usize) {
    buf[csum_off..csum_off + 4].fill(0);
    let crc = crc32c::crc32c(buf);
    buf[csum_off..csum_off + 4].copy_from_slice(&crc.to_le_bytes());
}

/// Build a minimal valid 2-AG XFS v5 image that passes `necrofs check --json` with `ok: true`.
fn build_minimal_xfs_v5(label: &str, uuid: [u8; 16]) -> Vec<u8> {
    let blocksize = 4096u32;
    let sectsize = 512u16;
    let inodesize = 512u16;
    let inopblock = (blocksize / u32::from(inodesize)) as u16;
    let inopblog = inopblock.trailing_zeros() as u8;
    let agblocks = 128u32;
    let agcount = 2u32;
    let agblklog = (32u32 - (agblocks - 1).leading_zeros()).max(1) as u8;
    let dblocks = u64::from(agcount) * u64::from(agblocks);
    let mut data = vec![0u8; (dblocks * u64::from(blocksize)) as usize];
    let rootino = 64u64; // AG 0, agbno 8, slot 0
    let logstart = 40u64;
    let logblocks = 16u32;

    let write_block = |data: &mut [u8], agno: u32, agbno: u32, blk: &[u8]| {
        let off = (u64::from(agno) * u64::from(agblocks) + u64::from(agbno)) * u64::from(blocksize);
        data[off as usize..off as usize + blk.len()].copy_from_slice(blk);
    };

    for agno in 0..agcount {
        let ag_off = (u64::from(agno) * u64::from(agblocks) * u64::from(blocksize)) as usize;
        // Superblock
        let mut sb = vec![0u8; usize::from(sectsize)];
        let versionnum: u16 = 0x0005 | 0x1000 | 0x0020 | 0x0010 | 0x2000 | 0x8000;
        sb[0x00..0x04].copy_from_slice(b"XFSB");
        sb[0x04..0x08].copy_from_slice(&blocksize.to_be_bytes());
        sb[0x08..0x10].copy_from_slice(&dblocks.to_be_bytes());
        sb[0x20..0x30].copy_from_slice(&uuid);
        sb[0x30..0x38].copy_from_slice(&logstart.to_be_bytes());
        sb[0x38..0x40].copy_from_slice(&rootino.to_be_bytes());
        sb[0x54..0x58].copy_from_slice(&agblocks.to_be_bytes());
        sb[0x58..0x5C].copy_from_slice(&agcount.to_be_bytes());
        sb[0x60..0x64].copy_from_slice(&logblocks.to_be_bytes());
        sb[0x64..0x66].copy_from_slice(&versionnum.to_be_bytes());
        sb[0x66..0x68].copy_from_slice(&sectsize.to_be_bytes());
        sb[0x68..0x6A].copy_from_slice(&inodesize.to_be_bytes());
        sb[0x6A..0x6C].copy_from_slice(&inopblock.to_be_bytes());
        let lb = label.as_bytes();
        sb[0x6C..0x6C + lb.len().min(12)].copy_from_slice(&lb[..lb.len().min(12)]);
        sb[0x78] = blocksize.trailing_zeros() as u8;
        sb[0x79] = sectsize.trailing_zeros() as u8;
        sb[0x7A] = inodesize.trailing_zeros() as u8;
        sb[0x7B] = inopblog;
        sb[0x7C] = agblklog;
        sb[0xC0] = 0;
        sb[0xC1] = sectsize.trailing_zeros() as u8;
        sb[0xC2..0xC4].copy_from_slice(&sectsize.to_be_bytes());
        sb[0xC8..0xCC].copy_from_slice(&0x0200u32.to_be_bytes());
        sb[0xD8..0xDC].copy_from_slice(&0x01u32.to_be_bytes()); // FTYPE
        stamp_xfs_crc(&mut sb, 0xE0);
        data[ag_off..ag_off + usize::from(sectsize)].copy_from_slice(&sb);

        // AGF
        let mut agf = vec![0u8; usize::from(sectsize)];
        agf[0x00..0x04].copy_from_slice(b"XAGF");
        agf[0x04..0x08].copy_from_slice(&1u32.to_be_bytes());
        agf[0x08..0x0C].copy_from_slice(&agno.to_be_bytes());
        agf[0x0C..0x10].copy_from_slice(&agblocks.to_be_bytes());
        agf[0x10..0x14].copy_from_slice(&1u32.to_be_bytes()); // bno_root
        agf[0x14..0x18].copy_from_slice(&2u32.to_be_bytes()); // cnt_root
        agf[0x18..0x1C].copy_from_slice(&u32::MAX.to_be_bytes());
        agf[0x1C..0x20].copy_from_slice(&1u32.to_be_bytes());
        agf[0x20..0x24].copy_from_slice(&1u32.to_be_bytes());
        agf[0x34..0x38].copy_from_slice(&40u32.to_be_bytes());
        agf[0x38..0x3C].copy_from_slice(&40u32.to_be_bytes());
        agf[0x40..0x50].copy_from_slice(&uuid);
        stamp_xfs_crc(&mut agf, 0xD8);
        let agf_off = ag_off + usize::from(sectsize);
        data[agf_off..agf_off + usize::from(sectsize)].copy_from_slice(&agf);

        // AGI
        let mut agi = vec![0u8; usize::from(sectsize)];
        agi[0x00..0x04].copy_from_slice(b"XAGI");
        agi[0x04..0x08].copy_from_slice(&1u32.to_be_bytes());
        agi[0x08..0x0C].copy_from_slice(&agno.to_be_bytes());
        agi[0x0C..0x10].copy_from_slice(&agblocks.to_be_bytes());
        agi[0x10..0x14].copy_from_slice(&(if agno == 0 { 64u32 } else { 0u32 }).to_be_bytes());
        agi[0x14..0x18].copy_from_slice(&3u32.to_be_bytes()); // inobt_root
        agi[0x18..0x1C].copy_from_slice(&1u32.to_be_bytes());
        agi[0x1C..0x20].copy_from_slice(&(if agno == 0 { 63u32 } else { 0u32 }).to_be_bytes());
        agi[0x20..0x24].copy_from_slice(&u32::MAX.to_be_bytes());
        agi[0x24..0x28].copy_from_slice(&u32::MAX.to_be_bytes());
        for i in 0..64 {
            agi[0x28 + i * 4..0x28 + i * 4 + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        }
        agi[0x128..0x138].copy_from_slice(&uuid);
        agi[0x148..0x14C].copy_from_slice(&u32::MAX.to_be_bytes());
        stamp_xfs_crc(&mut agi, 0x138);
        let agi_off = ag_off + usize::from(sectsize) * 2;
        data[agi_off..agi_off + usize::from(sectsize)].copy_from_slice(&agi);

        // AB3B & AB3C leaves (agbno 1 & 2)
        for (agbno, magic) in [(1u32, b"AB3B"), (2u32, b"AB3C")] {
            let mut blk = vec![0u8; blocksize as usize];
            blk[0..4].copy_from_slice(magic);
            blk[6..8].copy_from_slice(&1u16.to_be_bytes());
            blk[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
            blk[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
            let daddr = ((u64::from(agno) * u64::from(agblocks) + u64::from(agbno))
                * u64::from(blocksize))
                / 512;
            blk[0x10..0x18].copy_from_slice(&daddr.to_be_bytes());
            blk[0x20..0x30].copy_from_slice(&uuid);
            blk[0x30..0x34].copy_from_slice(&agno.to_be_bytes());
            blk[56..60].copy_from_slice(&60u32.to_be_bytes());
            blk[60..64].copy_from_slice(&40u32.to_be_bytes());
            stamp_xfs_crc(&mut blk, 0x34);
            write_block(&mut data, agno, agbno, &blk);
        }

        // IAB3 leaf (agbno 3)
        let mut inobt = vec![0u8; blocksize as usize];
        inobt[0..4].copy_from_slice(b"IAB3");
        inobt[6..8].copy_from_slice(&(if agno == 0 { 1u16 } else { 0u16 }).to_be_bytes());
        inobt[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        inobt[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
        let daddr = ((u64::from(agno) * u64::from(agblocks) + 3) * u64::from(blocksize)) / 512;
        inobt[0x10..0x18].copy_from_slice(&daddr.to_be_bytes());
        inobt[0x20..0x30].copy_from_slice(&uuid);
        inobt[0x30..0x34].copy_from_slice(&agno.to_be_bytes());
        if agno == 0 {
            let free_mask: u64 = !1u64;
            inobt[56..60].copy_from_slice(&64u32.to_be_bytes());
            inobt[60..64].copy_from_slice(&free_mask.count_ones().to_be_bytes());
            inobt[64..72].copy_from_slice(&free_mask.to_be_bytes());
        }
        stamp_xfs_crc(&mut inobt, 0x34);
        write_block(&mut data, agno, 3, &inobt);
    }

    // Root directory inode (AG 0, agbno 8, slot 0 -> ino 64)
    let mut ino = vec![0u8; usize::from(inodesize)];
    ino[0x00..0x02].copy_from_slice(b"IN");
    ino[0x02..0x04].copy_from_slice(&0o040755u16.to_be_bytes());
    ino[0x04] = 3; // v3 inode
    ino[0x05] = 1; // local (shortform)
    ino[0x10..0x14].copy_from_slice(&2u32.to_be_bytes()); // nlink
    let sf = [0u8, 0u8, 0, 0, 0, 64]; // empty shortform dir with parent=64
    ino[0x38..0x40].copy_from_slice(&(sf.len() as u64).to_be_bytes());
    ino[176..176 + sf.len()].copy_from_slice(&sf);
    ino[0x98..0xA0].copy_from_slice(&rootino.to_be_bytes());
    ino[0xA0..0xB0].copy_from_slice(&uuid);
    stamp_xfs_crc(&mut ino, 0x64);
    let root_off = (8u64 * u64::from(blocksize)) as usize;
    data[root_off..root_off + usize::from(inodesize)].copy_from_slice(&ino);

    data
}

#[cfg(target_os = "linux")]
#[test]
fn ext4_label_and_uuid_csum_seed_pass_e2fsck() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("ext4.img");
    make_sparse_file(&img, 64 << 20);
    let img_s = img.to_str().unwrap();

    let mk = Command::new("/sbin/mke2fs")
        .args([
            "-t",
            "ext4",
            "-F",
            "-L",
            "OLDEXT",
            "-O",
            "metadata_csum",
            img_s,
        ])
        .output()
        .expect("mke2fs");
    assert!(
        mk.status.success(),
        "{}",
        String::from_utf8_lossy(&mk.stderr)
    );

    let (code, shown, err) = run_json(&["meta", "show", "--source", img_s, "--json"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(shown["filesystem"], "ext4");
    assert_eq!(shown["label"], "OLDEXT");
    let orig_uuid = shown["uuid"].as_str().unwrap().to_owned();

    // Dry-run writes 0 bytes.
    let before_sha = sha256_file(&img);
    let (code, dry, err) = run_json(&[
        "meta",
        "set",
        "--source",
        img_s,
        "--label",
        "NEWEXT4",
        "--uuid",
        "12345678-9abc-4def-8123-456789abcdef",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["applied"], false);
    assert_eq!(dry["kernel_notified"], false);
    assert_eq!(sha256_file(&img), before_sha);

    // First UUID change enables INCOMPAT_CSUM_SEED with old UUID CRC32C seed.
    let (code, res, err) = run_json(&[
        "meta",
        "set",
        "--source",
        img_s,
        "--label",
        "NEWEXT4",
        "--uuid",
        "12345678-9abc-4def-8123-456789abcdef",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(res["applied"], true);
    assert_eq!(res["kernel_notified"], false);
    let backup = res["backup_path"].as_str().unwrap().to_owned();
    assert!(Path::new(&backup).is_file());

    let fsck = Command::new("/sbin/e2fsck")
        .args(["-fn", img_s])
        .output()
        .expect("e2fsck");
    assert_eq!(
        fsck.status.code(),
        Some(0),
        "e2fsck failed: stdout={} stderr={}",
        String::from_utf8_lossy(&fsck.stdout),
        String::from_utf8_lossy(&fsck.stderr)
    );

    let (code, after, err) = run_json(&["meta", "show", "--source", img_s, "--json"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(after["label"], "NEWEXT4");
    assert_eq!(after["uuid"], "12345678-9abc-4def-8123-456789abcdef");

    // Capture s_checksum_seed after first UUID change and verify second UUID change keeps it.
    let raw1 = fs::read(&img).unwrap();
    let incompat1 = u32::from_le_bytes(raw1[1024 + 0x60..1024 + 0x64].try_into().unwrap());
    assert_ne!(incompat1 & 0x2000, 0, "INCOMPAT_CSUM_SEED must be set");
    let seed1 = u32::from_le_bytes(raw1[1024 + 0x270..1024 + 0x274].try_into().unwrap());

    let (code, _, err) = run_json(&[
        "meta",
        "set",
        "--source",
        img_s,
        "--uuid",
        "random",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    let raw2 = fs::read(&img).unwrap();
    let seed2 = u32::from_le_bytes(raw2[1024 + 0x270..1024 + 0x274].try_into().unwrap());
    assert_eq!(
        seed2, seed1,
        "existing s_checksum_seed must remain unchanged"
    );
    let fsck2 = Command::new("/sbin/e2fsck")
        .args(["-fn", img_s])
        .output()
        .expect("e2fsck2");
    assert_eq!(
        fsck2.status.code(),
        Some(0),
        "e2fsck2 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&fsck2.stdout),
        String::from_utf8_lossy(&fsck2.stderr)
    );

    // Dirty INCOMPAT_RECOVER must be refused by --clear-dirty.
    let dirty_img = dir.path().join("ext4_dirty.img");
    fs::copy(&img, &dirty_img).unwrap();
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&dirty_img)
        .unwrap();
    let mut sb = [0u8; 1024];
    f.seek(SeekFrom::Start(1024)).unwrap();
    f.read_exact(&mut sb).unwrap();
    let inc = u32::from_le_bytes(sb[0x60..0x64].try_into().unwrap()) | 0x0004; // INCOMPAT_RECOVER
    sb[0x60..0x64].copy_from_slice(&inc.to_le_bytes());
    let csum = !crc32c::crc32c_append(0, &sb[..0x3FC]);
    sb[0x3FC..0x400].copy_from_slice(&csum.to_le_bytes());
    f.seek(SeekFrom::Start(1024)).unwrap();
    f.write_all(&sb).unwrap();
    drop(f);
    let dirty_s = dirty_img.to_str().unwrap();
    let (code, _, _) = run_cli(&[
        "meta",
        "set",
        "--source",
        dirty_s,
        "--clear-dirty",
        "--allow-write",
        "--i-understand-this-erases",
        dirty_s,
    ]);
    assert_eq!(code, 20, "must refuse clearing dirty journal");

    // Verify rollback backup restores exact original UUID & label!
    // (Use a clean copy where only the first patch was applied.)
    let rb_img = dir.path().join("ext4_rb.img");
    make_sparse_file(&rb_img, 64 << 20);
    let rb_s = rb_img.to_str().unwrap();
    let mk_rb = Command::new("/sbin/mke2fs")
        .args([
            "-t",
            "ext4",
            "-F",
            "-L",
            "RBLBL",
            "-O",
            "metadata_csum",
            rb_s,
        ])
        .output()
        .unwrap();
    assert!(mk_rb.status.success());
    let rb_orig = sha256_file(&rb_img);
    let (code, rb_res, err) = run_json(&[
        "meta",
        "set",
        "--source",
        rb_s,
        "--label",
        "CHANGED",
        "--allow-write",
        "--i-understand-this-erases",
        rb_s,
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    let rb_bak = rb_res["backup_path"].as_str().unwrap();
    let (code, _, err) = run_json(&[
        "overlay",
        "rollback",
        "--source",
        rb_s,
        "--backup",
        rb_bak,
        "--allow-write",
        "--i-understand-this-erases",
        rb_s,
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(sha256_file(&rb_img), rb_orig);
    assert_ne!(orig_uuid, "12345678-9abc-4def-8123-456789abcdef");
}

#[cfg(target_os = "linux")]
#[test]
fn fat32_and_fat16_label_serial_pass_fsck_vfat() {
    let dir = tempfile::tempdir().unwrap();
    for (bits, size_mb, old_lbl, new_lbl, new_ser) in [
        ("32", 40u64, "OLDFAT32", "NEWFAT32", "CAFE-BABE"),
        ("16", 16u64, "OLDFAT16", "NEWFAT16", "1234-5678"),
    ] {
        let img = dir.path().join(format!("fat{bits}.img"));
        make_sparse_file(&img, size_mb << 20);
        let img_s = img.to_str().unwrap();
        let mk = Command::new("/sbin/mkfs.vfat")
            .args(["-F", bits, "-n", old_lbl, img_s])
            .output()
            .expect("mkfs.vfat");
        assert!(
            mk.status.success(),
            "{}",
            String::from_utf8_lossy(&mk.stderr)
        );

        let (code, res, err) = run_json(&[
            "meta",
            "set",
            "--source",
            img_s,
            "--label",
            new_lbl,
            "--uuid",
            new_ser,
            "--no-backup",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ]);
        assert_eq!(code, 0, "{err}");
        assert_eq!(res["applied"], true);

        let fsck = Command::new("/sbin/fsck.vfat")
            .args(["-n", img_s])
            .output()
            .expect("fsck.vfat");
        assert_eq!(
            fsck.status.code(),
            Some(0),
            "fsck.vfat failed on FAT{bits}: stdout={} stderr={}",
            String::from_utf8_lossy(&fsck.stdout),
            String::from_utf8_lossy(&fsck.stderr)
        );

        let (code, shown, err) = run_json(&["meta", "show", "--source", img_s, "--json"]);
        assert_eq!(code, 0, "{err}");
        assert_eq!(shown["label"], new_lbl);
        assert_eq!(shown["uuid"], new_ser);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn exfat_korean_label_serial_dirty_clear_pass_fsck_exfat() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("exfat.img");
    make_sparse_file(&img, 32 << 20);
    let img_s = img.to_str().unwrap();
    let mk = Command::new("/sbin/mkfs.exfat")
        .args(["-L", "OLDEX", img_s])
        .output()
        .expect("mkfs.exfat");
    assert!(
        mk.status.success(),
        "{}",
        String::from_utf8_lossy(&mk.stderr)
    );

    // Set VolumeDirty bit in main boot sector to verify --clear-dirty.
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&img)
        .unwrap();
    f.seek(SeekFrom::Start(0x6A)).unwrap();
    f.write_all(&0x0002u16.to_le_bytes()).unwrap();
    drop(f);

    let (code, pre, err) = run_json(&["meta", "show", "--source", img_s, "--json"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(pre["dirty"], true);

    let (code, res, err) = run_json(&[
        "meta",
        "set",
        "--source",
        img_s,
        "--label",
        "한글볼륨",
        "--uuid",
        "A1B2-C3D4",
        "--clear-dirty",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(res["applied"], true);

    let fsck = Command::new("/sbin/fsck.exfat")
        .args(["-n", img_s])
        .output()
        .expect("fsck.exfat");
    assert_eq!(
        fsck.status.code(),
        Some(0),
        "fsck.exfat failed: stdout={} stderr={}",
        String::from_utf8_lossy(&fsck.stdout),
        String::from_utf8_lossy(&fsck.stderr)
    );

    let (code, shown, err) = run_json(&["meta", "show", "--source", img_s, "--json"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(shown["label"], "한글볼륨");
    assert_eq!(shown["uuid"], "A1B2-C3D4");
    assert_eq!(shown["dirty"], false);
}

#[cfg(target_os = "linux")]
#[test]
fn ntfs_korean_label_and_serial_pass_ntfsfix() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("ntfs.img");
    make_sparse_file(&img, 32 << 20);
    let img_s = img.to_str().unwrap();
    let mk = Command::new("/sbin/mkntfs")
        .args(["-F", "-Q", "-L", "OLDNTFS", img_s])
        .output()
        .expect("mkntfs");
    assert!(
        mk.status.success(),
        "{}",
        String::from_utf8_lossy(&mk.stderr)
    );

    let (code, res, err) = run_json(&[
        "meta",
        "set",
        "--source",
        img_s,
        "--label",
        "테스트볼륨",
        "--uuid",
        "0123456789ABCDEF",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(res["applied"], true);

    let fix = Command::new("/usr/bin/ntfsfix")
        .args(["-n", img_s])
        .output()
        .expect("ntfsfix");
    assert_eq!(
        fix.status.code(),
        Some(0),
        "ntfsfix failed: stdout={} stderr={}",
        String::from_utf8_lossy(&fix.stdout),
        String::from_utf8_lossy(&fix.stderr)
    );

    let (code, shown, err) = run_json(&["meta", "show", "--source", img_s, "--json"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(shown["filesystem"], "ntfs");
    assert_eq!(shown["label"], "테스트볼륨");
    assert_eq!(shown["uuid"], "0123456789ABCDEF");
}

#[test]
fn synthetic_hfs_plus_label_and_finder_id_at_0x68() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("hfs.img");
    let fix = mac_fx::build_hfs_image(false, true, false, false);
    fs::write(&img, &fix.bytes).unwrap();
    let img_s = img.to_str().unwrap();

    // Record original startupFile tail (0x1B0..0x200) to confirm 0x1F8 is NOT touched.
    let orig_startup = fix.bytes[1024 + 0x1B0..1024 + 0x200].to_vec();

    let (code, res, err) = run_json(&[
        "meta",
        "set",
        "--source",
        img_s,
        "--label",
        "MacVolume",
        "--uuid",
        "FEDCBA9876543210",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(res["applied"], true);

    let (code, shown, err) = run_json(&["meta", "show", "--source", img_s, "--json"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(shown["filesystem"], "hfs+");
    assert_eq!(shown["label"], "MacVolume");
    assert_eq!(shown["uuid"], "FEDCBA9876543210");

    let raw = fs::read(&img).unwrap();
    assert_eq!(&raw[1024 + 0x1B0..1024 + 0x200], orig_startup.as_slice());
    assert_eq!(
        u64::from_be_bytes(raw[1024 + 0x68..1024 + 0x70].try_into().unwrap()),
        0xFEDC_BA98_7654_3210
    );
    let alt_off = raw.len() - 1024;
    assert_eq!(
        u64::from_be_bytes(raw[alt_off + 0x68..alt_off + 0x70].try_into().unwrap()),
        0xFEDC_BA98_7654_3210
    );
}

#[test]
fn synthetic_xfs_v5_label_and_meta_uuid_pass_necrofs_check() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("xfs5.img");
    let orig_uuid = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x00,
        0x05,
    ];
    fs::write(&img, build_minimal_xfs_v5("OLDXFS", orig_uuid)).unwrap();
    let img_s = img.to_str().unwrap();

    let (code, res, err) = run_json(&[
        "meta",
        "set",
        "--source",
        img_s,
        "--label",
        "NEWXFS5",
        "--uuid",
        "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(res["applied"], true);

    let (code, shown, err) = run_json(&["meta", "show", "--source", img_s, "--json"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(shown["filesystem"], "xfs");
    assert_eq!(shown["label"], "NEWXFS5");
    assert_eq!(shown["uuid"], "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");

    let (code, chk, err) = run_json(&["check", "--source", img_s, "--json"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(chk["ok"], true, "check report: {chk}");
}

#[test]
fn gpt_metadata_shadow_overlay_out_image_agent_refusal_and_api() {
    let dir = tempfile::tempdir().unwrap();
    let disk = dir.path().join("gpt.img");
    make_sparse_file(&disk, 48 << 20);
    let disk_s = disk.to_str().unwrap();

    let (code, _, err) = run_json(&[
        "part",
        "init",
        "--source",
        disk_s,
        "--scheme",
        "gpt",
        "--allow-write",
        "--i-understand-this-erases",
        disk_s,
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = run_json(&[
        "part",
        "add",
        "--source",
        disk_s,
        "--size",
        "32MiB",
        "--type",
        "msdata",
        "--name",
        "OldPart",
        "--allow-write",
        "--i-understand-this-erases",
        disk_s,
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");

    let orig_sha = sha256_file(&disk);

    // --agent refuses in-place write with exit 22 and 0 bytes changed.
    let (code, _, _) = run_cli(&[
        "--agent",
        "meta",
        "set",
        "--source",
        disk_s,
        "--partition",
        "1",
        "--part-name",
        "AgentFail",
        "--allow-write",
        "--i-understand-this-erases",
        disk_s,
    ]);
    assert_eq!(code, 22);
    assert_eq!(sha256_file(&disk), orig_sha);

    // --shadow-overlay works in --agent mode and leaves --source untouched!
    let ovl = dir.path().join("meta.ovl");
    let ovl_s = ovl.to_str().unwrap();
    let (code, out, err) = run_cli(&[
        "--agent",
        "meta",
        "set",
        "--source",
        disk_s,
        "--partition",
        "1",
        "--part-name",
        "새파티션",
        "--disk-guid",
        "11111111-2222-4333-8444-555555555555",
        "--part-guid",
        "66666666-7777-4888-8999-AAAAAAAAAAAA",
        "--mbr-id",
        "DEADBEEF",
        "--shadow-overlay",
        ovl_s,
    ]);
    assert_eq!(code, 0, "stdout={out} stderr={err}");
    assert_eq!(sha256_file(&disk), orig_sha);

    let (code, shown_ovl, err) = run_json(&[
        "meta",
        "show",
        "--source",
        disk_s,
        "--partition",
        "1",
        "--overlay",
        ovl_s,
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        shown_ovl["disk_guid"],
        "11111111-2222-4333-8444-555555555555"
    );
    assert_eq!(shown_ovl["partition"]["name"], "새파티션");
    assert_eq!(
        shown_ovl["partition"]["unique_guid"],
        "66666666-7777-4888-8999-AAAAAAAAAAAA"
    );
    assert_eq!(shown_ovl["mbr_signature"], "DEAD-BEEF");

    // --out-image writes modified copy while preserving --source.
    let copy = dir.path().join("gpt_copy.img");
    let opts = MetaEditOptions {
        partition: Some(1),
        part_name: Some("ApiPart".into()),
        out_image: Some(copy.clone()),
        ..MetaEditOptions::default()
    };
    let outcome = edit_metadata(&disk, &opts).unwrap();
    assert!(outcome.applied);
    assert_eq!(outcome.bytes_written_to_source, 0);
    assert_eq!(sha256_file(&disk), orig_sha);

    let api_rep = inspect_metadata(&copy, Some(1), None, None, None).unwrap();
    assert_eq!(
        api_rep.partition.as_ref().and_then(|p| p.name.as_deref()),
        Some("ApiPart")
    );
}
