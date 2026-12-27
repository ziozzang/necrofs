//! Deterministic fault-injection, resume, FS-aware priority ordering, and CLI/safety tests
//! for `necrofs image rescue` (`necrofs::rescue`).
//!
//! Uses only temporary regular files and synthetic images (no real `/dev`, `mount`, `losetup`,
//! `mkfs`, or `sudo`).

#[path = "common/ext.rs"]
mod ext;
#[path = "common/fat.rs"]
mod fat;

use necrofs::{
    BlockReader,
    api::rescue::{
        BlockStatus, EngineConfig, PriorityMode, PriorityTier, RescueConfig, RescueMap,
        RescueSource, plan_with_reader, rescue_image, run_engine,
    },
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Seek, SeekFrom, Write},
    path::Path,
    process::Command,
};

const GPT_BASIC_DATA_GUID: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];

fn run_cli(args: &[&str]) -> (i32, String, String) {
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

struct FaultySource {
    data: Vec<u8>,
    sector: u32,
    permanent_bad: Vec<(u64, u64)>,
    transient_bad: Vec<(u64, u64, u32)>,
    reads: Vec<(u64, u64)>,
}

impl FaultySource {
    fn new(data: Vec<u8>, sector: u32) -> Self {
        Self {
            data,
            sector,
            permanent_bad: Vec::new(),
            transient_bad: Vec::new(),
            reads: Vec::new(),
        }
    }
}

impl RescueSource for FaultySource {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }
    fn sector_size(&self) -> u32 {
        self.sector
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset + buf.len() as u64;
        self.reads.push((offset, end));
        for &(bs, be) in &self.permanent_bad {
            if offset < be && end > bs {
                return Err(io::Error::other("permanent bad sector"));
            }
        }
        for &mut (bs, be, ref mut rem) in &mut self.transient_bad {
            if offset < be && end > bs && *rem > 0 {
                *rem -= 1;
                return Err(io::Error::other("transient bad sector"));
            }
        }
        let slice = self
            .data
            .get(offset as usize..end as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "eof"))?;
        buf.copy_from_slice(slice);
        Ok(())
    }
}

fn find_dumped_file(root: &Path, suffix: &str) -> Option<std::path::PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.to_string_lossy().ends_with(suffix) {
                return Some(path);
            }
        }
    }
    None
}

#[test]
fn faulty_source_multipass_ext4_and_fat32_recovery() {
    let dir = tempfile::tempdir().unwrap();

    // --- Ext4 ---
    let ext_fix = ext::build_ext4_image(true);
    let mut faulty_ext = FaultySource::new(ext_fix.bytes.clone(), 512);
    // Inject 4 permanent bad sectors (2048 bytes) in unused tail area (block 96 = 393216).
    let ext_perm = (96 * 4096u64, 96 * 4096u64 + 2048);
    faulty_ext.permanent_bad.push(ext_perm);
    // Inject 2 transient bad sectors inside live.txt (block 30) that fail copy & trim/scrape,
    // then recover on retry.
    let ext_trans = (ext::LIVE_DATA_BLK * 4096, ext::LIVE_DATA_BLK * 4096 + 1024);
    faulty_ext.transient_bad.push((ext_trans.0, ext_trans.1, 2));

    let mut ext_map = RescueMap::new(ext_fix.bytes.len() as u64, 512);
    let ext_out_path = dir.path().join("ext_rescued.img");
    let ext_map_path = dir.path().join("ext_rescue.map");
    let mut ext_out = File::create(&ext_out_path).unwrap();
    ext_out.set_len(ext_fix.bytes.len() as u64).unwrap();

    let cfg = EngineConfig {
        sector_size: 512,
        cluster_size: 64 * 1024,
        skip_size: 64 * 1024,
        max_skip: 128 * 1024,
        retries: 2,
        max_bytes: None,
        ..EngineConfig::default()
    };
    let mut ext_phases = Vec::new();
    let mut hook = |phase: &str, m: &RescueMap| {
        let mut syms: Vec<char> = m.ranges.iter().map(|r| r.status.as_char()).collect();
        syms.sort();
        syms.dedup();
        ext_phases.push((phase.to_owned(), syms));
    };
    let outcome = run_engine(
        &mut faulty_ext,
        &mut ext_out,
        &mut ext_map,
        &[],
        &cfg,
        Some(&ext_map_path),
        Some(&mut hook),
    )
    .unwrap();
    ext_out.sync_all().unwrap();
    assert!(outcome.complete);
    assert_eq!(outcome.bad_bytes, 2048);
    assert_eq!(outcome.bad_areas, 1);
    assert_eq!(outcome.rescued_bytes, ext_fix.bytes.len() as u64 - 2048);
    assert!(
        ext_phases
            .iter()
            .any(|(p, s)| p == "copy" && s.contains(&'*'))
    );
    assert!(
        ext_phases
            .iter()
            .any(|(p, s)| p == "trim" && s.contains(&'/'))
    );
    assert!(
        ext_phases
            .iter()
            .any(|(p, s)| p == "scrape" && s.contains(&'-') && s.contains(&'+'))
    );

    let reloaded = RescueMap::load(&ext_map_path, ext_fix.bytes.len() as u64).unwrap();
    assert_eq!(reloaded, ext_map);
    assert!(ext_map.is_fully_finished(ext_trans.0, ext_trans.1 - ext_trans.0));
    let rescued_ext_bytes = fs::read(&ext_out_path).unwrap();
    assert!(
        rescued_ext_bytes[ext_perm.0 as usize..ext_perm.1 as usize]
            .iter()
            .all(|&b| b == 0)
    );
    assert_eq!(
        &rescued_ext_bytes[ext_trans.0 as usize..ext_trans.1 as usize],
        &ext_fix.bytes[ext_trans.0 as usize..ext_trans.1 as usize]
    );

    // Recover intact live.txt via `necrofs scan` + `necrofs dump` and verify exact SHA-256.
    let ext_dump_dir = dir.path().join("ext_dump");
    let ext_catalog = dir.path().join("ext.sqlite");
    let (code, stdout, stderr) = run_cli(&[
        "dump",
        "--source",
        ext_out_path.to_str().unwrap(),
        "--catalog",
        ext_catalog.to_str().unwrap(),
        "--target",
        ext_dump_dir.to_str().unwrap(),
        "--only",
        "live.txt",
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let dumped = find_dumped_file(&ext_dump_dir, "live.txt").expect("dumped live.txt");
    assert_eq!(sha256_file(&dumped), sha256_bytes(&ext_fix.live_data));

    // --- FAT32 ---
    let mut vol = fat::Fat::new(32);
    let report_data = b"FAT32 intact report rescued after transient sector fault!\n".repeat(40);
    vol.file(
        fat::Dir::Root,
        Some("report.txt"),
        b"REPORT  TXT",
        &report_data,
        false,
    );
    let fat_img = vol.img.clone();
    let fat_perm_off = (fat_img.len() as u64 - 64 * 1024) & !511;
    let mut faulty_fat = FaultySource::new(fat_img.clone(), 512);
    faulty_fat
        .permanent_bad
        .push((fat_perm_off, fat_perm_off + 2048));
    // Transient fault on first data cluster (cluster 2 -> root or file data).
    let c2_off = vol.cluster_offset(2) as u64;
    faulty_fat.transient_bad.push((c2_off, c2_off + 1024, 2));

    let mut fat_map = RescueMap::new(fat_img.len() as u64, 512);
    let fat_out_path = dir.path().join("fat_rescued.img");
    let mut fat_out = File::create(&fat_out_path).unwrap();
    fat_out.set_len(fat_img.len() as u64).unwrap();
    let fat_res = run_engine(
        &mut faulty_fat,
        &mut fat_out,
        &mut fat_map,
        &[],
        &cfg,
        None,
        None,
    )
    .unwrap();
    fat_out.sync_all().unwrap();
    assert!(fat_res.complete);
    assert_eq!(fat_res.bad_bytes, 2048);

    let fat_dump_dir = dir.path().join("fat_dump");
    let fat_catalog = dir.path().join("fat.sqlite");
    let (code, stdout, stderr) = run_cli(&[
        "dump",
        "--source",
        fat_out_path.to_str().unwrap(),
        "--catalog",
        fat_catalog.to_str().unwrap(),
        "--target",
        fat_dump_dir.to_str().unwrap(),
        "--only",
        "report.txt",
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let dumped_fat = find_dumped_file(&fat_dump_dir, "report.txt").expect("dumped fat report.txt");
    assert_eq!(sha256_file(&dumped_fat), sha256_bytes(&report_data));
}

#[test]
fn interrupted_resume_performs_zero_rereads_and_matches_byte_for_byte() {
    let dir = tempfile::tempdir().unwrap();
    let data: Vec<u8> = (0..(512 * 1024usize))
        .map(|i| ((i.wrapping_mul(37)) ^ (i >> 8)) as u8)
        .collect();
    let mut src = FaultySource::new(data.clone(), 512);
    let mut map = RescueMap::new(data.len() as u64, 512);
    let out_path = dir.path().join("partial.img");
    let map_path = dir.path().join("partial.map");
    let mut out = File::create(&out_path).unwrap();
    out.set_len(data.len() as u64).unwrap();

    // Stop halfway at 256 KiB.
    let cfg1 = EngineConfig {
        sector_size: 512,
        cluster_size: 32 * 1024,
        skip_size: 64 * 1024,
        max_skip: 128 * 1024,
        retries: 1,
        max_bytes: Some(256 * 1024),
        ..EngineConfig::default()
    };
    let r1 = run_engine(
        &mut src,
        &mut out,
        &mut map,
        &[],
        &cfg1,
        Some(&map_path),
        None,
    )
    .unwrap();
    out.sync_all().unwrap();
    assert!(!r1.complete);
    assert!(r1.budget_exhausted);
    assert_eq!(r1.rescued_bytes, 256 * 1024);

    // Reload mapfile from disk and resume.
    let mut resumed_map = RescueMap::load(&map_path, data.len() as u64).unwrap();
    let finished_before =
        resumed_map.ranges_matching(0, data.len() as u64, |s| s == BlockStatus::Finished);
    assert!(!finished_before.is_empty());
    src.reads.clear();

    let mut out_rw = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&out_path)
        .unwrap();
    let cfg2 = EngineConfig {
        max_bytes: None,
        ..cfg1
    };
    let r2 = run_engine(
        &mut src,
        &mut out_rw,
        &mut resumed_map,
        &[],
        &cfg2,
        Some(&map_path),
        None,
    )
    .unwrap();
    out_rw.sync_all().unwrap();
    assert!(r2.complete);
    assert_eq!(r2.bad_bytes, 0);

    for &(read_start, read_end) in &src.reads {
        for &(fin_start, fin_len) in &finished_before {
            let fin_end = fin_start + fin_len;
            assert!(
                read_end <= fin_start || read_start >= fin_end,
                "resume re-read finished interval [{fin_start}, {fin_end}) via [{read_start}, {read_end})"
            );
        }
    }
    assert_eq!(fs::read(&out_path).unwrap(), data);
}

#[test]
fn fs_aware_priority_gpt_ext4_rescues_target_file_before_bulk_filler() {
    let dir = tempfile::tempdir().unwrap();
    let disk_path = dir.path().join("gpt_ext4.img");
    let disk_size = 8 * 1024 * 1024u64;
    let f = File::create(&disk_path).unwrap();
    f.set_len(disk_size).unwrap();
    drop(f);

    // Initialize GPT + 6 MiB Linux partition starting at 1 MiB.
    let (code, stdout, stderr) = run_cli(&[
        "part",
        "init",
        "--source",
        disk_path.to_str().unwrap(),
        "--scheme",
        "gpt",
        "--allow-write",
        "--i-understand-this-erases",
        disk_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "part init failed: {stdout}\n{stderr}");
    let (code, stdout, stderr) = run_cli(&[
        "part",
        "add",
        "--source",
        disk_path.to_str().unwrap(),
        "--start",
        "1MiB",
        "--size",
        "6MiB",
        "--type",
        "linux",
        "--name",
        "data",
        "--allow-write",
        "--i-understand-this-erases",
        disk_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "part add failed: {stdout}\n{stderr}");
    let (code, stdout, stderr) = run_cli(&[
        "part",
        "format",
        "--source",
        disk_path.to_str().unwrap(),
        "--partition",
        "1",
        "--fs",
        "ext4",
        "--label",
        "RESCUE",
        "--allow-write",
        "--i-understand-this-erases",
        disk_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "part format failed: {stdout}\n{stderr}");

    // Populate bulk filler near the start of the partition, then /important/report.txt later.
    let filler_path = dir.path().join("filler.bin");
    let filler_bytes = vec![0xCDu8; 512 * 1024];
    fs::write(&filler_path, &filler_bytes).unwrap();
    for i in 0..3 {
        let dest = format!("/filler_{i}.bin");
        let (code, stdout, stderr) = run_cli(&[
            "fs",
            "put",
            "--source",
            disk_path.to_str().unwrap(),
            "--partition",
            "1",
            "--file",
            filler_path.to_str().unwrap(),
            "--dest",
            &dest,
            "--allow-write",
            "--i-understand-this-erases",
            disk_path.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "fs put {dest} failed: {stdout}\n{stderr}");
    }

    let (code, stdout, stderr) = run_cli(&[
        "fs",
        "mkdir",
        "--source",
        disk_path.to_str().unwrap(),
        "--partition",
        "1",
        "--path",
        "/important",
        "--allow-write",
        "--i-understand-this-erases",
        disk_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "fs mkdir failed: {stdout}\n{stderr}");

    let report_path = dir.path().join("report.txt");
    let report_bytes = b"CRITICAL_PRIORITY_REPORT_EXT4_PAYLOAD\n".repeat(120);
    fs::write(&report_path, &report_bytes).unwrap();
    let (code, stdout, stderr) = run_cli(&[
        "fs",
        "put",
        "--source",
        disk_path.to_str().unwrap(),
        "--partition",
        "1",
        "--file",
        report_path.to_str().unwrap(),
        "--dest",
        "/important/report.txt",
        "--allow-write",
        "--i-understand-this-erases",
        disk_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "fs put report.txt failed: {stdout}\n{stderr}");

    // Inspect planner output directly to confirm exact tier ordering and budget sizing.
    let reader = BlockReader::open_path(&disk_path).unwrap();
    let plan = plan_with_reader(
        &reader,
        PriorityMode::Files,
        &["report.txt".to_owned()],
        false,
        512,
    );
    assert_eq!(plan.table_kind, "gpt");
    assert!(
        plan.matched_files
            .iter()
            .any(|p| p == "/important/report.txt")
    );

    let filler_plan = plan_with_reader(
        &reader,
        PriorityMode::Files,
        &["filler_0.bin".to_owned()],
        false,
        512,
    );
    let filler_data_range = filler_plan
        .ranges
        .iter()
        .find(|r| r.tier == PriorityTier::Files && r.label == "file_data")
        .expect("filler_0.bin data range");
    let report_data_range = plan
        .ranges
        .iter()
        .find(|r| r.tier == PriorityTier::Files && r.label == "file_data")
        .expect("report.txt data range");
    assert!(
        report_data_range.offset > filler_data_range.offset,
        "expected report.txt ({}) after filler_0.bin ({})",
        report_data_range.offset,
        filler_data_range.offset
    );

    // Budget just enough for core metadata + /important/report.txt (well before filler is reached).
    let budget: u64 = plan
        .ranges
        .iter()
        .take_while(|r| r.label != "ext_journal" && r.label != "ext_journal_map")
        .map(|r| r.length)
        .sum();
    assert!(
        budget < filler_data_range.length + 512 * 1024,
        "budget {budget} should be smaller than bulk filler"
    );

    let out_path = dir.path().join("rescued_ext4_prio.img");
    let map_path = dir.path().join("rescued_ext4_prio.map");
    let (code, stdout, stderr) = run_cli(&[
        "image",
        "rescue",
        "--source",
        disk_path.to_str().unwrap(),
        "--out",
        out_path.to_str().unwrap(),
        "--mapfile",
        map_path.to_str().unwrap(),
        "--priority",
        "files",
        "--only",
        "report.txt",
        "--max-bytes",
        &budget.to_string(),
        "--json",
    ]);
    assert_eq!(code, 0, "rescue failed: {stdout}\n{stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["table_kind"], "gpt");
    assert_eq!(rep["complete"], false);
    assert_eq!(rep["budget_exhausted"], true);

    let map = RescueMap::load(&map_path, disk_size).unwrap();
    assert!(
        map.is_fully_finished(report_data_range.offset, report_data_range.length),
        "expected report.txt data range [{}, +{}) to be Finished",
        report_data_range.offset,
        report_data_range.length
    );
    let filler_nontried =
        map.ranges_matching(filler_data_range.offset, filler_data_range.length, |s| {
            s == BlockStatus::NonTried
        });
    assert!(
        !filler_nontried.is_empty(),
        "bulk filler region must remain NonTried ('?') after small-budget priority rescue"
    );

    // Dump /important/report.txt from the PARTIAL rescued image and verify 100% SHA-256!
    let dump_dir = dir.path().join("ext4_prio_dump");
    let catalog = dir.path().join("ext4_prio.sqlite");
    let (code, stdout, stderr) = run_cli(&[
        "dump",
        "--source",
        out_path.to_str().unwrap(),
        "--partition",
        "1",
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        dump_dir.to_str().unwrap(),
        "--only",
        "report.txt",
        "--json",
    ]);
    assert_eq!(code, 0, "dump failed: {stdout}\n{stderr}");
    let dumped = find_dumped_file(&dump_dir, "report.txt").expect("dumped priority report.txt");
    assert_eq!(sha256_file(&dumped), sha256_bytes(&report_bytes));
}

#[test]
fn fs_aware_priority_gpt_fat32_rescues_target_file_before_bulk_filler() {
    let dir = tempfile::tempdir().unwrap();
    let mut vol = fat::Fat::new(32);
    // Bulk filler at low cluster numbers near the start of the FAT32 volume.
    let filler = vec![0x7Eu8; 16 * vol.cluster_bytes()];
    vol.file(
        fat::Dir::Root,
        Some("filler.bin"),
        b"FILLER  BIN",
        &filler,
        false,
    );
    // Skip ahead to place /important/report.txt near the end of the partition.
    vol.skip(80);
    let (_entry, imp_dir) = vol.folder(fat::Dir::Root, Some("important"), b"IMPORT~1   ", 1);
    let report_bytes = b"CRITICAL_PRIORITY_REPORT_FAT32_PAYLOAD\n".repeat(120);
    vol.file(
        imp_dir,
        Some("report.txt"),
        b"REPORT  TXT",
        &report_bytes,
        false,
    );

    let disk_path = dir.path().join("gpt_fat32.img");
    let part_start = 1024 * 1024u64;
    let disk_size = write_gpt_disk(&disk_path, part_start, &vol.img, "FATDATA");

    let reader = BlockReader::open_path(&disk_path).unwrap();
    let plan = plan_with_reader(
        &reader,
        PriorityMode::Files,
        &["report.txt".to_owned()],
        false,
        512,
    );
    assert_eq!(plan.table_kind, "gpt");
    assert!(
        plan.matched_files
            .iter()
            .any(|p| p == "/important/report.txt")
    );

    let filler_plan = plan_with_reader(
        &reader,
        PriorityMode::Files,
        &["filler.bin".to_owned()],
        false,
        512,
    );
    let filler_data = filler_plan
        .ranges
        .iter()
        .find(|r| r.tier == PriorityTier::Files && r.label == "file_data")
        .expect("fat32 filler range");
    let report_data = plan
        .ranges
        .iter()
        .find(|r| r.tier == PriorityTier::Files && r.label == "file_data")
        .expect("fat32 report range");
    assert!(report_data.offset > filler_data.offset);

    let budget: u64 = plan.ranges.iter().map(|r| r.length).sum();
    let out_path = dir.path().join("rescued_fat32_prio.img");
    let map_path = dir.path().join("rescued_fat32_prio.map");
    let (code, stdout, stderr) = run_cli(&[
        "image",
        "rescue",
        "--source",
        disk_path.to_str().unwrap(),
        "--out",
        out_path.to_str().unwrap(),
        "--mapfile",
        map_path.to_str().unwrap(),
        "--priority",
        "files",
        "--only",
        "report.txt",
        "--max-bytes",
        &budget.to_string(),
        "--json",
    ]);
    assert_eq!(code, 0, "rescue fat32 failed: {stdout}\n{stderr}");

    let map = RescueMap::load(&map_path, disk_size).unwrap();
    assert!(map.is_fully_finished(report_data.offset, report_data.length));
    let filler_untried = map.ranges_matching(filler_data.offset, filler_data.length, |s| {
        s == BlockStatus::NonTried
    });
    assert!(!filler_untried.is_empty());

    let dump_dir = dir.path().join("fat32_prio_dump");
    let catalog = dir.path().join("fat32_prio.sqlite");
    let (code, stdout, stderr) = run_cli(&[
        "dump",
        "--source",
        out_path.to_str().unwrap(),
        "--partition",
        "1",
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        dump_dir.to_str().unwrap(),
        "--only",
        "report.txt",
        "--json",
    ]);
    assert_eq!(code, 0, "dump fat32 failed: {stdout}\n{stderr}");
    let dumped = find_dumped_file(&dump_dir, "report.txt").expect("dumped fat32 report.txt");
    assert_eq!(sha256_file(&dumped), sha256_bytes(&report_bytes));
}

#[test]
fn cli_agent_resume_library_api_and_safety_guards() {
    let dir = tempfile::tempdir().unwrap();
    let ext_fix = ext::build_ext4_image(true);
    let src_path = dir.path().join("source.img");
    fs::write(&src_path, &ext_fix.bytes).unwrap();

    // 1. Refuse --out == --source (exit 20).
    let map1 = dir.path().join("m1.map");
    let (code, _, stderr) = run_cli(&[
        "image",
        "rescue",
        "--source",
        src_path.to_str().unwrap(),
        "--out",
        src_path.to_str().unwrap(),
        "--mapfile",
        map1.to_str().unwrap(),
    ]);
    assert_eq!(code, 20, "stderr={stderr}");

    // 2. Refuse --mapfile == --source (exit 20).
    let out1 = dir.path().join("o1.img");
    let (code, _, stderr) = run_cli(&[
        "image",
        "rescue",
        "--source",
        src_path.to_str().unwrap(),
        "--out",
        out1.to_str().unwrap(),
        "--mapfile",
        src_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 20, "stderr={stderr}");

    // 3. Refuse --priority files without --only (exit 2).
    let (code, _, stderr) = run_cli(&[
        "image",
        "rescue",
        "--source",
        src_path.to_str().unwrap(),
        "--out",
        out1.to_str().unwrap(),
        "--mapfile",
        map1.to_str().unwrap(),
        "--priority",
        "files",
    ]);
    assert_eq!(code, 2, "stderr={stderr}");

    // 4. Staged rescue in --agent mode + --resume.
    let agent_out = dir.path().join("agent.img");
    let agent_map = dir.path().join("agent.map");
    let (code, stdout, stderr) = run_cli(&[
        "--agent",
        "image",
        "rescue",
        "--source",
        src_path.to_str().unwrap(),
        "--out",
        agent_out.to_str().unwrap(),
        "--mapfile",
        agent_map.to_str().unwrap(),
        "--priority",
        "metadata",
        "--max-bytes",
        "131072",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let last_line = stdout.lines().last().expect("agent result line");
    let ev: Value = serde_json::from_str(last_line).unwrap();
    assert_eq!(ev["ok"], true);
    assert_eq!(ev["summary"]["complete"], false);
    assert_eq!(ev["summary"]["budget_exhausted"], true);
    assert_eq!(ev["summary"]["resumed"], false);

    let (code, stdout, stderr) = run_cli(&[
        "image",
        "rescue",
        "--source",
        src_path.to_str().unwrap(),
        "--out",
        agent_out.to_str().unwrap(),
        "--mapfile",
        agent_map.to_str().unwrap(),
        "--priority",
        "metadata",
        "--resume",
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["resumed"], true);
    assert_eq!(rep["complete"], true);
    assert_eq!(rep["rescued_bytes"], ext_fix.bytes.len() as u64);
    assert_eq!(rep["bad_bytes"], 0);
    assert_eq!(sha256_file(&agent_out), sha256_bytes(&ext_fix.bytes));

    // 5. Refuse mapfile size mismatch on --resume.
    let bad_map = dir.path().join("wrong_size.map");
    RescueMap::new(ext_fix.bytes.len() as u64 + 4096, 512)
        .save_atomic(&bad_map)
        .unwrap();
    let (code, _, stderr) = run_cli(&[
        "image",
        "rescue",
        "--source",
        src_path.to_str().unwrap(),
        "--out",
        agent_out.to_str().unwrap(),
        "--mapfile",
        bad_map.to_str().unwrap(),
        "--resume",
    ]);
    assert_eq!(code, 1, "stderr={stderr}");
    assert!(
        stderr.contains("size mismatch"),
        "expected size mismatch error, got: {stderr}"
    );

    // 6. Public library API smoke test (`necrofs::api::rescue::rescue_image`).
    let api_out = dir.path().join("api.img");
    let api_map = dir.path().join("api.map");
    let cfg = RescueConfig {
        priority: PriorityMode::Allocated,
        ..RescueConfig::default()
    };
    let api_rep = rescue_image(&src_path, &api_out, &api_map, &cfg).unwrap();
    assert!(api_rep.complete);
    assert_eq!(api_rep.rescued_bytes, ext_fix.bytes.len() as u64);
    assert_eq!(sha256_file(&api_out), sha256_bytes(&ext_fix.bytes));
}
