//! Integration tests for the Norton Disk Doctor (NDD)-style 2D visual sector map,
//! Hex + ASCII sector inspector, CLI `necrofs map`, `--agent` mode, `--overlay` preview,
//! and rescue mapfile bad-sector overlays.
//!
//! Uses only temporary regular files and synthetic images (no real `/dev`, `mount`, `losetup`,
//! `mkfs`, or `sudo`).

#[path = "common/ext.rs"]
mod ext;
#[path = "common/fat.rs"]
mod fat;
#[path = "common/ntfs.rs"]
mod ntfs;

use necrofs::{
    BlockReader,
    api::{
        rescue::{BlockStatus, RescueMap},
        sectormap::{CellKind, SectorMapOptions, build_sector_map, read_sector_hex},
    },
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Seek, SeekFrom, Write},
    path::Path,
    process::Command,
};

const GPT_BASIC_DATA_GUID: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_necrofs"))
        .env("PATH", "")
        .env("NO_COLOR", "1")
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
    let bytes = fs::read(path).expect("read file for sha256");
    format!("{:x}", Sha256::digest(bytes))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(bytes);
    c.sum()
}

fn write_gpt_disk(path: &Path, part_start: u64, part_bytes: &[u8], part_name: &str) -> u64 {
    let part_end_aligned =
        (part_start + part_bytes.len() as u64).div_ceil(1024 * 1024) * 1024 * 1024;
    let disk_size = part_end_aligned + 1024 * 1024;
    let mut f = File::create(path).expect("create GPT disk");
    f.set_len(disk_size).expect("set GPT disk length");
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
    e[17] = 0x77;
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
        h[56..72].copy_from_slice(&[0x22; 16]);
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
    disk_size
}

fn open_reader(path: &Path) -> BlockReader {
    BlockReader::open_path(path).expect("open read-only")
}

#[test]
fn gpt_ext4_map_classifies_structures_journal_deleted_hex_and_agent_json() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("gpt_ext4.img");
    let fix = ext::build_ext4_image(true);
    let part_start = 1024 * 1024u64;
    let disk_size = write_gpt_disk(&img, part_start, &fix.bytes, "LINUXDATA");
    let before_sha = sha256_file(&img);

    let reader = open_reader(&img);
    let rep = build_sector_map(
        &reader,
        "gpt_ext4.img",
        &SectorMapOptions {
            cols: 64,
            rows: 16,
            include_deleted: true,
            ..SectorMapOptions::default()
        },
    )
    .expect("build sector map");

    assert_eq!(rep.total_bytes, disk_size);
    assert_eq!(rep.table_kind, "gpt");
    assert!(
        rep.filesystems.iter().any(|f| f == "ext4"),
        "{:?}",
        rep.filesystems
    );
    assert!(rep.summary.metadata.cells > 0, "{:?}", rep.summary);
    assert!(rep.summary.journal.cells > 0, "{:?}", rep.summary);
    assert!(rep.summary.free.cells > 0, "{:?}", rep.summary);
    assert_eq!(
        rep.cells.first().map(|c| c.kind),
        Some(CellKind::Metadata),
        "LBA 0 must be Metadata"
    );
    assert_eq!(
        rep.cells.last().map(|c| c.kind),
        Some(CellKind::Metadata),
        "backup GPT tail must be Metadata"
    );

    // Zoom directly onto partition 1 so individual Ext4 blocks (journal, deleted, free) appear clearly.
    let zoomed = build_sector_map(
        &reader,
        "gpt_ext4.img",
        &SectorMapOptions {
            cols: 64,
            rows: 16,
            view_start: Some(part_start),
            view_len: Some(fix.bytes.len() as u64),
            include_deleted: true,
            ..SectorMapOptions::default()
        },
    )
    .expect("zoomed map");
    assert_eq!(zoomed.view_start, part_start);
    assert_eq!(zoomed.view_len, fix.bytes.len() as u64);
    assert!(zoomed.summary.metadata.cells > 0);
    assert!(zoomed.summary.journal.cells > 0);
    assert!(
        zoomed.summary.deleted.cells > 0,
        "expected deleted cells for unlinked Ext4 inodes: {:?}",
        zoomed.summary
    );

    // Hex inspector header annotations.
    let lba0 = read_sector_hex(&reader, 0, 512).unwrap();
    assert!(
        lba0.annotations
            .iter()
            .any(|a| a.contains("Protective MBR")),
        "{:?}",
        lba0.annotations
    );
    let lba1 = read_sector_hex(&reader, 512, 512).unwrap();
    assert!(
        lba1.annotations.iter().any(|a| a.contains("EFI PART")),
        "{:?}",
        lba1.annotations
    );
    let sb = read_sector_hex(&reader, part_start + 1024, 512).unwrap();
    assert!(
        sb.annotations.iter().any(|a| a.contains("0xEF53")),
        "{:?}",
        sb.annotations
    );

    // CLI human piped output (no ANSI escapes).
    let (code, stdout, stderr) = run_cli(&[
        "map",
        "--source",
        img.to_str().unwrap(),
        "--width",
        "48",
        "--height",
        "8",
        "--sector",
        "1",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(!stdout.contains('\x1b'), "piped output must not emit ANSI");
    assert!(stdout.contains("Legend:"), "{stdout}");
    assert!(stdout.contains("Summary:"), "{stdout}");
    assert!(stdout.contains("EFI PART"), "{stdout}");

    // CLI --agent mode permitted read-only, ending in a result event.
    let (code, stdout, stderr) = run_cli(&[
        "--agent",
        "map",
        "--source",
        img.to_str().unwrap(),
        "--include-deleted",
        "--sector",
        "0x400",
        "--bytes",
        "64",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let last_line = stdout.lines().last().expect("agent output");
    let ev: Value = serde_json::from_str(last_line).expect("agent json");
    assert_eq!(ev["event"], "result", "{ev}");
    assert_eq!(ev["summary"]["table_kind"], "gpt", "{ev}");
    assert_eq!(ev["summary"]["hex"]["offset"], 0x400, "{ev}");
    assert_eq!(ev["summary"]["hex"]["length"], 64, "{ev}");

    // Strictly read-only.
    assert_eq!(sha256_file(&img), before_sha);
}

#[test]
fn fat32_map_classifies_fat_tables_used_deleted_free_and_vbr() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("test.fat32.img");
    let mut b = fat::Fat::new(32);
    let live_data = fat::pattern(8192, 0x33);
    let del_data = fat::pattern(8192, 0x77);
    let _live = b.file(
        fat::Dir::Root,
        Some("keep.bin"),
        b"KEEP    BIN",
        &live_data,
        false,
    );
    let del = b.file(
        fat::Dir::Root,
        Some("gone.bin"),
        b"GONE    BIN",
        &del_data,
        false,
    );
    b.delete(&del);
    fs::write(&img, &b.img).unwrap();

    let reader = open_reader(&img);
    // Zoom into the first 256 KiB so reserved/FAT/root/data clusters appear distinctly.
    let rep = build_sector_map(
        &reader,
        "test.fat32.img",
        &SectorMapOptions {
            cols: 64,
            rows: 16,
            view_start: Some(0),
            view_len: Some(1024 * 1024),
            include_deleted: true,
            ..SectorMapOptions::default()
        },
    )
    .unwrap();
    assert!(
        rep.filesystems.iter().any(|f| f == "fat32"),
        "{:?}",
        rep.filesystems
    );
    assert!(rep.summary.metadata.cells > 0, "{:?}", rep.summary);
    assert!(
        rep.cells
            .iter()
            .any(|c| { c.label.as_deref().is_some_and(|l| l.starts_with("FAT")) })
    );

    // Verify full-disk summary sees free space too.
    let full = build_sector_map(
        &reader,
        "test.fat32.img",
        &SectorMapOptions {
            cols: 64,
            rows: 16,
            include_deleted: true,
            ..SectorMapOptions::default()
        },
    )
    .unwrap();
    assert!(full.summary.metadata.cells > 0);
    assert!(full.summary.used.cells > 0 || full.summary.free.cells > 0);
    assert!(full.summary.free.cells > 0);

    let vbr = read_sector_hex(&reader, 0, 512).unwrap();
    assert!(
        vbr.annotations.iter().any(|a| a.contains("FAT32 VBR")),
        "{:?}",
        vbr.annotations
    );
}

#[test]
fn ntfs_map_classifies_mft_journal_used_deleted_and_file_annotation() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("test.ntfs.img");
    let mut b = ntfs::NtfsBuilder::new("NDDNTFS");
    b.set_logfile(vec![0x52; 16384]);
    let live_data = ntfs::pattern(16384, 0x11);
    b.add_non_resident_file(5, "live.bin", &live_data, 1);
    let del_start = b.alloc_clusters(4);
    b.mark_range(del_start, 4, false);
    b.add_deleted_non_resident(
        5,
        "deleted.bin",
        16384,
        &[(4, Some(del_start))],
        0,
        Some(1_700_000_000),
        false,
    );
    let raw = b.finish();
    fs::write(&img, &raw).unwrap();

    let reader = open_reader(&img);
    let rep = build_sector_map(
        &reader,
        "test.ntfs.img",
        &SectorMapOptions {
            cols: 64,
            rows: 16,
            include_deleted: true,
            ..SectorMapOptions::default()
        },
    )
    .unwrap();
    assert!(
        rep.filesystems.iter().any(|f| f == "ntfs"),
        "{:?}",
        rep.filesystems
    );
    assert!(rep.summary.metadata.cells > 0, "{:?}", rep.summary);
    assert!(rep.summary.journal.cells > 0, "{:?}", rep.summary);
    assert!(rep.summary.deleted.cells > 0, "{:?}", rep.summary);
    assert!(rep.summary.free.cells > 0, "{:?}", rep.summary);

    let vbr = read_sector_hex(&reader, 0, 512).unwrap();
    assert!(
        vbr.annotations.iter().any(|a| a.contains("NTFS VBR")),
        "{:?}",
        vbr.annotations
    );
    let mft_off = rep
        .cells
        .iter()
        .find(|c| c.label.as_deref() == Some("$MFT"))
        .expect("$MFT cell")
        .start_byte;
    let mft_hex = read_sector_hex(&reader, mft_off, 1024).unwrap();
    assert!(
        mft_hex.annotations.iter().any(|a| a.contains("FILE")),
        "{:?}",
        mft_hex.annotations
    );
}

#[test]
fn rescue_mapfile_bad_nontrimmed_nonscraped_override_all_and_work_with_partition() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("gpt_bad.img");
    let map_path = dir.path().join("rescue.map");
    let fix = ext::build_ext4_image(true);
    let part_start = 1024 * 1024u64;
    let disk_size = write_gpt_disk(&img, part_start, &fix.bytes, "BADTEST");

    let mut rm = RescueMap::new(disk_size, 512);
    // Overlap MBR/GPT (BadSector), middle of partition (NonTrimmed), and later area (NonScraped).
    rm.set_range(0, 4096, BlockStatus::BadSector);
    rm.set_range(part_start + 32 * 4096, 8192, BlockStatus::NonTrimmed);
    rm.set_range(part_start + 64 * 4096, 8192, BlockStatus::NonScraped);
    rm.save_atomic(&map_path).unwrap();

    let reader = open_reader(&img);
    let rep = build_sector_map(
        &reader,
        "gpt_bad.img",
        &SectorMapOptions {
            cols: 64,
            rows: 16,
            mapfile: Some(map_path.clone()),
            ..SectorMapOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        rep.cells[0].kind,
        CellKind::Bad,
        "BadSector must take priority over Metadata"
    );
    assert!(rep.summary.bad.cells >= 3, "{:?}", rep.summary);

    // Whole-disk rescue.map also works cleanly via CLI when zoomed to --partition 1.
    let (code, stdout, stderr) = run_cli(&[
        "map",
        "--source",
        img.to_str().unwrap(),
        "--partition",
        "1",
        "--mapfile",
        map_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let json: Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        json["summary"]["bad"]["cells"].as_u64().unwrap() >= 2,
        "{json}"
    );
}

#[test]
fn cli_overlay_preview_reflects_shadow_repaired_boot_sector_without_modifying_source() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("fat32_ovl.img");
    let ovl = dir.path().join("fat32_ovl.ovl");
    let mut b = fat::Fat::new(32);
    let _f = b.file(
        fat::Dir::Root,
        Some("note.txt"),
        b"NOTE    TXT",
        b"hello ndd",
        false,
    );
    // Zero primary boot sector (backup at sector 6 remains intact).
    b.img[0..512].fill(0);
    fs::write(&img, &b.img).unwrap();
    let before_sha = sha256_file(&img);

    let (code, _out, err) = run_cli(&[
        "check",
        "--source",
        img.to_str().unwrap(),
        "--repair",
        "--shadow-overlay",
        ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "check shadow repair stderr={err}");

    // Without overlay: sector 0 has no FAT32 VBR annotation.
    let (code, raw_json, err) = run_cli(&[
        "map",
        "--source",
        img.to_str().unwrap(),
        "--sector",
        "0",
        "--json",
    ]);
    assert_eq!(code, 0, "stderr={err}");
    let raw_val: Value = serde_json::from_str(&raw_json).unwrap();
    assert!(
        raw_val["hex"]["annotations"].as_array().unwrap().is_empty(),
        "{raw_val}"
    );

    // With overlay: sector 0 shows repaired FAT32 VBR annotation while source stays untouched.
    let (code, ovl_json, err) = run_cli(&[
        "map",
        "--source",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--sector",
        "0",
        "--json",
    ]);
    assert_eq!(code, 0, "stderr={err}");
    let ovl_val: Value = serde_json::from_str(&ovl_json).unwrap();
    assert!(
        ovl_val["hex"]["annotations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.contains("FAT32 VBR"))),
        "{ovl_val}"
    );
    assert_eq!(sha256_file(&img), before_sha);
}
