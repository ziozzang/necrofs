//! External-style integration test exercising ONLY public `necrofs::*` library APIs.
//!
//! Covers disk probing, partition listing, live + deleted scanning, targeted `--only` scan,
//! file extraction, read-only integrity checking, single-pass multi-hashing/entropy/MIME,
//! synthetic NVMe/ATA S.M.A.R.T. decoding, offline resize planning, and smart used-only imaging.

#[path = "common/fat.rs"]
mod fat;

use necrofs::{
    BlockReader,
    check::{CheckOptions, check_image},
    disk::{FilesystemKind, PartitionTableKind, probe_disk},
    extract::{ExtractOptions, extract_files},
    forensics::{compute_hashes, compute_reader_hashes, detect_mime, shannon_entropy},
    image::{ImageOptions, create_image},
    part::list_partitions,
    part_resize::plan_resize,
    scan::{ScanOptions, scan_image, scan_targeted},
    smart::{HealthStatus, decode_ata_smart, decode_nvme_smart, read_smart},
};
use std::{
    fs::{self, File},
    io::{Cursor, Seek, SeekFrom, Write},
    path::Path,
};

const GPT_BASIC_DATA_GUID: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(bytes);
    c.sum()
}

fn write_gpt_disk(path: &Path, part_start: u64, part_bytes: &[u8], part_name: &str) -> u64 {
    let part_end_aligned =
        (part_start + part_bytes.len() as u64).div_ceil(1024 * 1024) * 1024 * 1024;
    let disk_size = part_end_aligned + 1024 * 1024;
    let mut f = File::create(path).expect("create synthetic GPT disk");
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
        h[56..72].copy_from_slice(&[0x11; 16]);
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

fn make_fat32_fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut vol = fat::Fat::new(32);
    let live_data = b"%PDF-1.7\nnecrofs public library live fixture payload\n".to_vec();
    let del_data = b"deleted evidence preserved in unallocated cluster\n".to_vec();
    vol.file(
        fat::Dir::Root,
        Some("report.pdf"),
        b"REPORT  PDF",
        &live_data,
        false,
    );
    let secret = vol.file(
        fat::Dir::Root,
        Some("secret.txt"),
        b"SECRET  TXT",
        &del_data,
        false,
    );
    vol.delete(&secret);
    // Keep FSInfo free_count aligned with FAT1 for a clean read-only integrity check.
    let fat_off = vol.fat_offset(0);
    let mut free_count = 0u32;
    let mut next_free = 0xffff_ffffu32;
    for c in 2..vol.clusters + 2 {
        let val = u32::from_le_bytes(
            vol.img[fat_off + c as usize * 4..fat_off + c as usize * 4 + 4]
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
    vol.img[71..82].copy_from_slice(b"NO NAME    ");
    vol.img[6 * 512 + 71..6 * 512 + 82].copy_from_slice(b"NO NAME    ");
    for fsinfo_sec in [1usize, 7] {
        let base = fsinfo_sec * 512;
        vol.img[base + 488..base + 492].copy_from_slice(&free_count.to_le_bytes());
        vol.img[base + 492..base + 496].copy_from_slice(&next_free.to_le_bytes());
    }
    (vol.img, live_data, del_data)
}

#[test]
fn public_library_end_to_end_pipeline() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("sample_gpt.img");
    let part_start = 1024 * 1024;
    let (fat_bytes, live_data, _del_data) = make_fat32_fixture();
    let part_len = fat_bytes.len() as u64;
    let disk_size = write_gpt_disk(&img_path, part_start, &fat_bytes, "LIBTEST");
    let before_hash = compute_hashes(&fs::read(&img_path).unwrap()).sha256;

    // 1. BlockReader direct read-only access
    let reader = BlockReader::open_path(&img_path).unwrap();
    assert_eq!(reader.size(), disk_size);
    assert_eq!(reader.sector_size(), 512);
    let mut sig = [0u8; 8];
    reader.read_at(512, &mut sig).unwrap();
    assert_eq!(&sig, b"EFI PART");
    assert!(reader.bad_ranges().is_empty());

    // 2. Disk probe & partition listing
    let summary = probe_disk(&img_path).unwrap();
    assert_eq!(summary.table, PartitionTableKind::Gpt);
    assert_eq!(summary.regions.len(), 1);
    assert_eq!(summary.regions[0].fs, FilesystemKind::Fat32);
    assert!(summary.regions[0].readable);

    let pt = list_partitions(&img_path).unwrap();
    assert_eq!(pt.scheme, PartitionTableKind::Gpt);
    assert_eq!(pt.partitions.len(), 1);
    assert_eq!(pt.partitions[0].name.as_deref(), Some("LIBTEST"));
    assert_eq!(pt.partitions[0].start_byte, part_start);

    // 3. Full scan (live + deleted)
    let full = scan_image(
        &img_path,
        &ScanOptions {
            partition: Some(1),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(full.filesystem, "fat32");
    assert!(
        full.entries
            .iter()
            .any(|e| e.live && e.path.ends_with("report.pdf")),
        "expected live report.pdf in {:?}",
        full.entries.iter().map(|e| &e.path).collect::<Vec<_>>()
    );
    assert!(
        full.entries
            .iter()
            .any(|e| e.deleted && e.name.to_ascii_lowercase().contains("secret")),
        "expected deleted secret.txt in {:?}",
        full.entries.iter().map(|e| &e.name).collect::<Vec<_>>()
    );

    // 4. Targeted scan
    let targeted = scan_targeted(
        &img_path,
        &["report.pdf"],
        &ScanOptions {
            partition: Some(1),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(targeted.entries.len(), 1);
    assert_eq!(targeted.entries[0].size, live_data.len() as u64);

    // 5. Read-only extraction
    let out_dir = dir.path().join("extracted");
    let ext = extract_files(
        &img_path,
        &out_dir,
        &ExtractOptions {
            partition: Some(1),
            only: vec!["report.pdf".into()],
            include_live: true,
            include_deleted: false,
            preserve_paths: true,
            overwrite: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ext.extracted, 1);
    let recovered = fs::read(out_dir.join("report.pdf")).unwrap();
    assert_eq!(recovered, live_data);

    // 6. Read-only integrity check (whole disk GPT + partition FAT32)
    let gpt_check = check_image(&img_path, &CheckOptions::default()).unwrap();
    assert_eq!(gpt_check.filesystem, "partition_table");
    assert!(
        gpt_check.ok,
        "unexpected GPT issues: {:?}",
        gpt_check.issues
    );
    let fat_check = check_image(
        &img_path,
        &CheckOptions {
            partition: Some(1),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(fat_check.filesystem, "fat32");

    // 7. Resize planning (read-only) — grow within existing FAT32 table capacity
    let plan = plan_resize(&img_path, part_start, part_len, part_len + 16 * 1024).unwrap();
    assert_eq!(plan.filesystem, "fat32");
    assert_eq!(plan.direction, "grow");

    // 8. Smart used-only raw imaging
    let sparse_out = dir.path().join("smart_copy.img");
    let img_rep = create_image(
        &img_path,
        &sparse_out,
        &ImageOptions {
            used_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(img_rep.source_bytes, disk_size);
    assert!(img_rep.sparse_zero_bytes > 0);
    assert_eq!(sparse_out.metadata().unwrap().len(), disk_size);

    // 9. Source stayed completely untouched (0 bytes written)
    let after_hash = compute_hashes(&fs::read(&img_path).unwrap()).sha256;
    assert_eq!(before_hash, after_hash);
}

#[test]
fn public_forensics_and_smart_decoders() {
    let payload = b"%PDF-1.7 test payload";
    let h = compute_hashes(payload);
    let streamed = compute_reader_hashes(Cursor::new(payload)).unwrap();
    assert_eq!(h, streamed);
    assert_eq!(detect_mime(payload), Some("application/pdf"));
    assert_eq!(shannon_entropy(&[0x41; 64]), 0.0);
    assert!(shannon_entropy(payload) > 3.0);

    // Regular image path reports NOT_A_PHYSICAL_DISK
    let dir = tempfile::tempdir().unwrap();
    let fake_img = dir.path().join("regular.img");
    fs::write(&fake_img, vec![0u8; 4096]).unwrap();
    let report = read_smart(&fake_img);
    assert!(!report.supported);
    assert_eq!(report.status, HealthStatus::Unsupported);
    assert_eq!(report.reason_code.as_deref(), Some("NOT_A_PHYSICAL_DISK"));

    // Synthetic NVMe Identify Controller + SMART Log 0x02 (failing drive)
    let mut ctrl = vec![0u8; 4096];
    ctrl[4..24].fill(b' ');
    ctrl[4..12].copy_from_slice(b"SN123456");
    ctrl[24..64].fill(b' ');
    ctrl[24..38].copy_from_slice(b"NECRO-NVME-1TB");
    let mut log = vec![0u8; 512];
    log[0] = 0x04; // reliability degraded
    log[1..3].copy_from_slice(&315u16.to_le_bytes()); // 42 C
    log[3] = 5;
    log[4] = 10;
    log[5] = 98;
    log[160..176].copy_from_slice(&3u128.to_le_bytes()); // media errors
    let nvme = decode_nvme_smart(&log, Some(&ctrl)).unwrap();
    assert!(nvme.supported);
    assert_eq!(nvme.status, HealthStatus::CriticalImagingRecommended);
    assert_eq!(nvme.hardware.model.as_deref(), Some("NECRO-NVME-1TB"));
    assert_eq!(nvme.temperature_celsius, Some(42));

    // Synthetic ATA SMART Data + Thresholds (healthy drive)
    let mut ata_data = vec![0u8; 512];
    ata_data[0..2].copy_from_slice(&16u16.to_le_bytes());
    // Attr 5 (Reallocated) = 0, raw = 0
    ata_data[2] = 5;
    ata_data[5] = 100;
    ata_data[6] = 100;
    let sum = ata_data[..511].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    ata_data[511] = 0u8.wrapping_sub(sum);
    let mut ata_thresh = vec![0u8; 512];
    ata_thresh[0..2].copy_from_slice(&16u16.to_le_bytes());
    ata_thresh[2] = 5;
    ata_thresh[3] = 10;
    let tsum = ata_thresh[..511]
        .iter()
        .fold(0u8, |a, &b| a.wrapping_add(b));
    ata_thresh[511] = 0u8.wrapping_sub(tsum);
    let ata = decode_ata_smart(&ata_data, Some(&ata_thresh), None).unwrap();
    assert!(ata.supported);
    assert_eq!(ata.status, HealthStatus::Healthy);
}

#[test]
fn public_scan_filters_catalog_and_verified_extract() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("filters_gpt.img");
    let (fat_bytes, live_data, del_data) = make_fat32_fixture();
    write_gpt_disk(&img_path, 1024 * 1024, &fat_bytes, "LIBTEST");
    let before_hash = compute_hashes(&fs::read(&img_path).unwrap()).sha256;

    // Filters use the CLI `--filter` grammar and must all match.
    let deleted = scan_image(
        &img_path,
        &ScanOptions {
            partition: Some(1),
            filters: vec!["kind:deleted".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!deleted.entries.is_empty());
    assert!(deleted.entries.iter().all(|e| e.deleted));
    let pdf = scan_image(
        &img_path,
        &ScanOptions {
            partition: Some(1),
            filters: vec!["ext:pdf".into(), format!("size>={}", live_data.len())],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(pdf.entries.len(), 1);
    assert!(pdf.entries[0].path.ends_with("report.pdf"));
    let bad = scan_image(
        &img_path,
        &ScanOptions {
            partition: Some(1),
            filters: vec!["colour:red".into()],
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(bad.key(), "USAGE");

    // A persistent catalog is kept at the requested path and reused.
    let catalog = dir.path().join("kept.sqlite");
    let first = scan_image(
        &img_path,
        &ScanOptions {
            partition: Some(1),
            catalog: Some(catalog.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(catalog.is_file());
    let again = scan_image(
        &img_path,
        &ScanOptions {
            partition: Some(1),
            catalog: Some(catalog.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(first.entries.len(), again.entries.len());
    let quick_with_catalog = scan_image(
        &img_path,
        &ScanOptions {
            partition: Some(1),
            quick: true,
            catalog: Some(catalog),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(quick_with_catalog.key(), "USAGE");

    // Verified extraction lists every written file with its SHA-256.
    let out_dir = dir.path().join("verified");
    let ext = extract_files(
        &img_path,
        &out_dir,
        &ExtractOptions {
            partition: Some(1),
            verify: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ext.verify_failures, 0, "{:?}", ext.warnings);
    assert_eq!(ext.files.len(), ext.extracted);
    for (name, data) in [("report.pdf", &live_data), ("secret.txt", &del_data)] {
        let file = ext
            .files
            .iter()
            .find(|f| f.path.to_ascii_lowercase().ends_with(name))
            .unwrap_or_else(|| panic!("{name} missing in {:?}", ext.files));
        assert_eq!(file.verified, Some(true));
        assert_eq!(file.sha256, compute_hashes(data).sha256);
        assert_eq!(&fs::read(&file.output).unwrap(), data);
    }
    let after_hash = compute_hashes(&fs::read(&img_path).unwrap()).sha256;
    assert_eq!(before_hash, after_hash);
}
