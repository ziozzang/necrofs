//! FAT and exFAT engine tests on images built in memory (tests/common/fat.rs).
#[path = "../../tests/common/fat.rs"]
pub(crate) mod image;

use super::{Kind, Media, Volume, dir, exfat, probe, table::Stop};
use crate::{error::Result, fs_ext::recovery::Candidate, progress::Progress};
use image::{Dir, ExFat, Fat, Rng, pattern};
use sha2::{Digest, Sha256};

struct Mem(Vec<u8>);

impl Media for Mem {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        let start = usize::try_from(at).map_err(|_| super::invalid("offset"))?;
        let bytes = start
            .checked_add(out.len())
            .and_then(|end| self.0.get(start..end))
            .ok_or_else(|| super::invalid("read beyond the test image"))?;
        out.copy_from_slice(bytes);
        Ok(())
    }
    fn impaired(&self) -> bool {
        false
    }
}

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn quiet() -> Progress {
    Progress::new(false)
}

fn open(img: Vec<u8>) -> (Volume, Vec<Candidate>, Mem) {
    let mut m = Mem(img);
    let v = Volume::open(&mut m, &quiet()).expect("open");
    let rows = v.candidates(&mut m, &quiet()).expect("candidates");
    (v, rows, m)
}

fn find<'a>(rows: &'a [Candidate], path: &str) -> &'a Candidate {
    rows.iter()
        .find(|c| c.event.path == path)
        .unwrap_or_else(|| {
            panic!(
                "{path} missing; have {:?}",
                rows.iter().map(|c| &c.event.path).collect::<Vec<_>>()
            )
        })
}

fn has(c: &Candidate, flag: &str) -> bool {
    c.event.evidence.flags.iter().any(|f| f == flag)
}

fn warned(v: &Volume, code: &str) -> bool {
    v.warnings.iter().any(|w| w.starts_with(code))
}

#[test]
fn boot_sectors_are_told_apart_by_cluster_count() {
    for (bits, kind) in [(12, Kind::Fat12), (16, Kind::Fat16), (32, Kind::Fat32)] {
        let f = Fat::new(bits);
        assert_eq!(probe(&f.img[..512]).map(|p| p.0), Some(kind), "FAT{bits}");
        assert_eq!(
            probe(&f.img[..512]).and_then(|p| p.1).as_deref(),
            Some("TESTVOL")
        );
    }
    let x = ExFat::new();
    assert_eq!(probe(&x.img[..512]).map(|p| p.0), Some(Kind::Exfat));
    // The type string is not trusted: a FAT16 volume labeled FAT32 stays FAT16.
    let mut f = Fat::new(16);
    f.img[54..62].copy_from_slice(b"FAT32   ");
    assert_eq!(probe(&f.img[..512]).map(|p| p.0), Some(Kind::Fat16));
    // An NTFS boot sector, an MBR and zeros are not FAT.
    let mut ntfs = vec![0u8; 512];
    ntfs[0..3].copy_from_slice(&[0xeb, 0x52, 0x90]);
    ntfs[3..11].copy_from_slice(b"NTFS    ");
    ntfs[11..13].copy_from_slice(&512u16.to_le_bytes());
    ntfs[13] = 8;
    ntfs[510] = 0x55;
    ntfs[511] = 0xaa;
    assert!(probe(&ntfs).is_none());
    let mut mbr = vec![0u8; 512];
    mbr[446 + 4] = 0x83;
    mbr[510] = 0x55;
    mbr[511] = 0xaa;
    assert!(probe(&mbr).is_none());
    assert!(probe(&[0u8; 512]).is_none());
    assert!(probe(&[0u8; 10]).is_none());
}

#[test]
fn fat32_deleted_long_name_and_contents_come_back_unverified() {
    let mut f = Fat::new(32);
    let (_, docs) = f.folder(Dir::Root, Some("Documents"), b"DOCUME~1   ", 1);
    let keep = pattern(3000, 1);
    f.file(docs, Some("keep me.txt"), b"KEEPME~1TXT", &keep, false);
    let gone = pattern(5000, 2);
    let e = f.file(
        docs,
        Some("Résumé final.docx"),
        b"RSUMFI~1DOC",
        &gone,
        false,
    );
    let small = pattern(300, 3);
    let s = f.file(Dir::Root, None, b"HELLO   TXT", &small, false);
    f.delete(&e);
    f.delete(&s);
    let (v, rows, _) = open(f.img);
    assert_eq!(v.geometry.kind, Kind::Fat32);
    assert_eq!(rows.len(), 3);
    let live = find(&rows, "/Documents/keep me.txt");
    assert_eq!(live.event.kind, "LIVE");
    assert_eq!(live.event.status, "LIVE");
    assert_eq!(
        live.event.evidence.engine,
        crate::fs_ext::history::Engine::Live
    );
    assert_eq!(live.free_block_ratio, 0.0);
    assert_eq!(live.content_sha256, sha(&keep));
    let deleted: Vec<_> = rows.iter().filter(|c| c.event.kind != "LIVE").collect();
    assert_eq!(deleted.len(), 2);
    let long = find(&rows, "/Documents/R%C3%A9sum%C3%A9 final.docx");
    assert_eq!(long.content_sha256, sha(&gone));
    assert_eq!(long.event.status, "UNVERIFIED");
    assert_eq!(long.event.evidence.confidence, "HEURISTIC");
    assert!(has(long, "CONTIG_ASSUMED") && has(long, "LOW_CONFIDENCE"));
    assert!(has(long, "TIME_ZONE_UNKNOWN"));
    assert_eq!(long.event.evidence.name_status.as_str(), "verified");
    assert_eq!(long.event.mtime, Some(image::DOS_UNIX));
    assert!(long.event.deleted_at.is_none() && !long.event.trusted);
    // One cluster: the map is recorded, but the first letter of a short name is lost.
    let short = find(&rows, "/_ELLO.TXT");
    assert_eq!(short.content_sha256, sha(&small));
    assert_eq!(short.event.evidence.confidence, "RECORDED_RUN");
    assert_eq!(short.event.evidence.name_status.as_str(), "estimated");
    assert!(deleted.iter().all(|c| c.event.status != "VERIFIED"));
    assert!(v.live.iter().any(|n| n.path == "/Documents/keep me.txt"));
}

#[test]
fn clusters_reused_by_a_live_file_are_named_and_never_read() {
    // A fragmented file was deleted. Contiguity is assumed, and the gap cluster now
    // belongs to a live file: that range is damaged and the live file is named.
    let mut f = Fat::new(16);
    let data = pattern(4 * 512, 9);
    let e = f.file(
        Dir::Root,
        Some("fragmented.bin"),
        b"FRAGME~1BIN",
        &data,
        true,
    );
    f.delete(&e);
    let gap = e.clusters[0] + 1;
    f.chain(&[gap]);
    f.write(&[gap], &pattern(512, 77));
    f.entry(Dir::Root, Some("new.txt"), b"NEW     TXT", 0x20, gap, 512);
    let (_, rows, _) = open(f.img);
    let c = find(&rows, "/fragmented.bin");
    assert_eq!(c.event.status, "PARTIAL");
    assert_eq!(c.damaged_ranges, vec![[512, 1024]]);
    assert!(has(c, "REUSED_BY_LIVE_FILE"));
    assert_eq!(c.event.evidence.reused_by, vec!["/new.txt".to_string()]);
    assert_ne!(c.content_sha256, sha(&data));
}

#[test]
fn live_fragmented_files_are_read_through_their_chain() {
    let mut f = Fat::new(12);
    let data = pattern(7 * 512 + 3, 5);
    f.file(Dir::Root, Some("chain.dat"), b"CHAIN   DAT", &data, true);
    let mut m = Mem(f.img);
    let v = Volume::open(&mut m, &quiet()).unwrap();
    let n = v.live.iter().find(|n| n.path == "/chain.dat").unwrap();
    let (runs, stop, _) = v.live_runs(n);
    assert!(stop.is_none());
    assert_eq!(runs.len(), 8);
    let mut out = Vec::new();
    for (first, count) in runs {
        let at = v.geometry.cluster_offset(first).unwrap() as usize;
        out.extend_from_slice(&m.0[at..at + count as usize * 512]);
    }
    out.truncate(data.len());
    assert_eq!(out, data);
}

#[test]
fn a_damaged_first_fat_is_repaired_from_the_second() {
    let mut f = Fat::new(32);
    let (_, sub) = f.folder(Dir::Root, Some("photos"), b"PHOTOS     ", 2);
    let (sub_entry, _) = (sub, ());
    let gone = pattern(600, 4);
    // Fill the first cluster of the folder so the deleted file lands in the second.
    for i in 0..14u8 {
        let name = format!("F{i:<7}TXT");
        let short: [u8; 11] = name.as_bytes().try_into().unwrap();
        f.file(sub_entry, None, &short, &pattern(10, i), false);
    }
    let e = f.file(sub_entry, Some("holiday.jpg"), b"HOLIDAY JPG", &gone, false);
    f.delete(&e);
    // FAT1 loses the link from the folder's first cluster to its second.
    let Dir::Cluster(first) = sub_entry else {
        unreachable!()
    };
    f.set_fat(0, first, 0);
    let (v, rows, _) = open(f.img);
    assert!(warned(&v, "FAT_COPIES_DIFFER"), "{:?}", v.warnings);
    let c = find(&rows, "/photos/holiday.jpg");
    assert_eq!(c.content_sha256, sha(&gone));
}

#[test]
fn cycles_and_out_of_range_links_end_the_chain() {
    let mut f = Fat::new(16);
    let a = f.file(
        Dir::Root,
        Some("loop.bin"),
        b"LOOP    BIN",
        &pattern(3 * 512, 1),
        false,
    );
    let b = f.file(
        Dir::Root,
        Some("wild.bin"),
        b"WILD    BIN",
        &pattern(3 * 512, 2),
        false,
    );
    let (_, sub) = f.folder(Dir::Root, Some("loopdir"), b"LOOPDIR    ", 2);
    // loop.bin: third cluster points back to the first.
    f.set_fat(0, a.clusters[2], a.clusters[0]);
    f.set_fat(1, a.clusters[2], a.clusters[0]);
    // wild.bin: second cluster points outside the volume.
    f.set_fat(0, b.clusters[1], 0xfff0);
    f.set_fat(1, b.clusters[1], 0xfff0);
    // loopdir: its second cluster points back to its first.
    let Dir::Cluster(first) = sub else {
        unreachable!()
    };
    f.set_fat(0, first + 1, first);
    f.set_fat(1, first + 1, first);
    let mut m = Mem(f.img);
    let v = Volume::open(&mut m, &quiet()).unwrap();
    let table = &v.table_for_tests();
    assert_eq!(
        table.chain(&v.geometry, a.clusters[0], 100).stop,
        Stop::Cycle
    );
    assert!(matches!(
        table.chain(&v.geometry, b.clusters[0], 100).stop,
        Stop::OutOfRange(_)
    ));
    assert!(warned(&v, "FAT_CHAIN_CYCLE"), "{:?}", v.warnings);
    assert!(warned(&v, "FAT_CHAIN_OUT_OF_RANGE"), "{:?}", v.warnings);
}

#[test]
fn folders_that_point_at_each_other_are_read_once() {
    let mut f = Fat::new(16);
    let (_, a) = f.folder(Dir::Root, Some("a"), b"A          ", 1);
    let Dir::Cluster(ac) = a else { unreachable!() };
    // A subfolder of a that names a itself.
    f.entry(a, Some("again"), b"AGAIN      ", 0x10, ac, 0);
    let (v, _, _) = open(f.img);
    assert!(warned(&v, "FAT_DIRECTORY_LOOP"), "{:?}", v.warnings);
}

#[test]
fn files_of_a_deleted_folder_are_found() {
    let mut f = Fat::new(16);
    let (folder, sub) = f.folder(Dir::Root, Some("project"), b"PROJECT    ", 1);
    let data = pattern(700, 6);
    let e = f.file(sub, Some("notes.md"), b"NOTES   MD ", &data, false);
    f.delete(&e);
    f.delete(&folder);
    let (_, rows, _) = open(f.img);
    let c = find(&rows, "/project/notes.md");
    assert_eq!(c.content_sha256, sha(&data));
    assert!(has(c, "IN_DELETED_FOLDER"));
}

#[test]
fn a_deleted_folder_whose_cluster_was_reused_is_not_trusted() {
    let mut f = Fat::new(16);
    let (folder, sub) = f.folder(Dir::Root, Some("old"), b"OLD        ", 1);
    f.file(sub, Some("x.txt"), b"X       TXT", &pattern(100, 1), false);
    f.delete(&folder);
    let Dir::Cluster(c) = sub else { unreachable!() };
    // The cluster now holds plain data of a live file.
    f.chain(&[c]);
    let at = f.cluster_offset(c);
    f.img[at..at + 512].copy_from_slice(&pattern(512, 8));
    f.entry(Dir::Root, Some("data.bin"), b"DATA    BIN", 0x20, c, 512);
    let (v, rows, _) = open(f.img);
    assert!(rows.iter().all(|r| !r.event.path.starts_with("/old/")));
    assert!(warned(&v, "FAT_DELETED_FOLDER_REUSED"), "{:?}", v.warnings);
}

#[test]
fn fat32_backup_boot_sector_is_used_when_the_primary_is_gone() {
    let mut f = Fat::new(32);
    let data = pattern(1500, 3);
    let e = f.file(Dir::Root, Some("report.pdf"), b"REPORT  PDF", &data, false);
    f.delete(&e);
    f.img[..512].fill(0);
    let (v, rows, _) = open(f.img);
    assert_eq!(v.geometry.boot_source, "backup");
    assert!(warned(&v, "FAT_BACKUP_BOOT_SECTOR"));
    assert_eq!(find(&rows, "/report.pdf").content_sha256, sha(&data));
}

#[test]
fn fat12_and_fat16_recover_deleted_files() {
    for bits in [12u8, 16] {
        let mut f = Fat::new(bits);
        let data = pattern(2000, bits);
        let e = f.file(
            Dir::Root,
            Some("a long file name.txt"),
            b"ALONGF~1TXT",
            &data,
            false,
        );
        f.delete(&e);
        let (v, rows, _) = open(f.img);
        assert_eq!(
            v.geometry.kind,
            if bits == 12 { Kind::Fat12 } else { Kind::Fat16 }
        );
        let c = find(&rows, "/a long file name.txt");
        assert_eq!(c.content_sha256, sha(&data), "FAT{bits}");
        assert_eq!(c.event.evidence.name_status.as_str(), "verified");
    }
}

#[test]
fn exfat_contiguous_deleted_file_has_a_recorded_run() {
    let mut x = ExFat::new();
    let (_, docs) = x.folder(x.root, "문서");
    let data = pattern(3 * 4096 + 100, 1);
    let e = x.file(docs, "보고서 final.pdf", &data, true, false);
    x.delete(&e);
    let (v, rows, _) = open(x.img);
    assert_eq!(v.geometry.kind, Kind::Exfat);
    assert_eq!(v.geometry.label.as_deref(), Some("STICK"));
    assert!(
        !warned(&v, "EXFAT_UPCASE_UNREADABLE") && !warned(&v, "EXFAT_BITMAP_UNREADABLE"),
        "{:?}",
        v.warnings
    );
    let c = find(
        &rows,
        "/%EB%AC%B8%EC%84%9C/%EB%B3%B4%EA%B3%A0%EC%84%9C final.pdf",
    );
    assert_eq!(c.content_sha256, sha(&data));
    assert_eq!(c.event.evidence.confidence, "RECORDED_RUN");
    assert!(has(c, "NO_FAT_CHAIN"));
    assert!(!has(c, "TIME_ZONE_UNKNOWN"));
    assert_eq!(c.event.evidence.name_status.as_str(), "verified");
    // 12:34:56 at UTC+9 is 03:34:56 UTC.
    assert_eq!(c.event.mtime, Some(image::DOS_UNIX - 9 * 3600));
    assert_eq!(c.event.status, "UNVERIFIED");
}

#[test]
fn exfat_fragmented_deleted_file_follows_its_surviving_chain() {
    let mut x = ExFat::new();
    let data = pattern(3 * 4096, 2);
    let e = x.file(x.root, "pieces.bin", &data, false, true);
    x.delete(&e);
    let (_, rows, _) = open(x.img);
    let c = find(&rows, "/pieces.bin");
    assert_eq!(c.content_sha256, sha(&data));
    assert_eq!(c.event.evidence.confidence, "HEURISTIC");
    assert!(has(c, "FAT_CHAIN_UNCONFIRMED"));
}

#[test]
fn exfat_reused_clusters_are_partial_and_name_the_live_file() {
    let mut x = ExFat::new();
    let data = pattern(2 * 4096, 3);
    let e = x.file(x.root, "old.bin", &data, true, false);
    x.delete(&e);
    // A new file takes the second cluster.
    let second = e.clusters[1];
    x.mark(second, true);
    x.set(x.root, "new.bin", 0x20, &[second], 4096, true);
    let (_, rows, _) = open(x.img);
    let c = find(&rows, "/old.bin");
    assert_eq!(c.event.status, "PARTIAL");
    assert_eq!(c.damaged_ranges, vec![[4096, 8192]]);
    assert_eq!(c.event.evidence.reused_by, vec!["/new.bin".to_string()]);
}

#[test]
fn exfat_backup_boot_region_replaces_a_damaged_main_one() {
    let mut x = ExFat::new();
    let data = pattern(5000, 4);
    let e = x.file(x.root, "a.txt", &data, true, false);
    x.delete(&e);
    // Damage the main region only: its checksum no longer matches.
    x.img[300] ^= 0xff;
    let (v, rows, _) = open(x.img);
    assert_eq!(v.geometry.boot_source, "backup");
    assert!(warned(&v, "EXFAT_BACKUP_BOOT_REGION"));
    assert_eq!(find(&rows, "/a.txt").content_sha256, sha(&data));
}

#[test]
fn exfat_damaged_set_keeps_the_file_but_not_the_name_claim() {
    let mut x = ExFat::new();
    let data = pattern(100, 5);
    let e = x.file(x.root, "note.txt", &data, true, false);
    x.delete(&e);
    // Change one name character: the set checksum and the name hash both fail.
    x.img[e.at + 64 + 2] = b'm';
    let (_, rows, _) = open(x.img);
    let c = find(&rows, "/mote.txt");
    assert_eq!(c.event.evidence.name_status.as_str(), "estimated");
    assert_eq!(c.content_sha256, sha(&data));
}

#[test]
fn short_name_checksum_matches_fatgen103() {
    // Checksum of "FOO     BAR" computed by the formula in fatgen103 section 7.
    let name: [u8; 11] = *b"FOO     BAR";
    let mut sum = 0u8;
    for b in name {
        sum = (if sum & 1 != 0 { 0x80u8 } else { 0 })
            .wrapping_add(sum >> 1)
            .wrapping_add(b);
    }
    assert_eq!(dir::short_checksum(&name), sum);
    assert_eq!(
        dir::dos_time(image::DOS_DATE, image::DOS_TIME),
        Some(image::DOS_UNIX)
    );
    assert_eq!(dir::dos_time(0, 0), None); // month 0 does not exist
    let (t, utc) = exfat::timestamp(0, 0, 0x80 | 0x7c); // UTC-1 hour
    assert!(t.is_none() && utc);
}

/// Run `f` on another thread and fail when it does not end in time: a parser loop that
/// never ends would otherwise hang the suite.
fn bounded<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(std::time::Duration::from_secs(60))
        .unwrap_or_else(|_| panic!("{what} did not finish within 60 seconds"))
}

fn corrupt_and_read(base: Vec<u8>, seed: u64, hot: usize, rounds: usize) -> usize {
    let mut rng = Rng(seed);
    let mut opened = 0;
    for _ in 0..rounds {
        let mut img = base.clone();
        let flips = 1 + rng.below(64);
        for _ in 0..flips {
            // Most damage lands in the metadata at the front, some anywhere.
            let at = if rng.below(4) == 0 {
                rng.below(img.len())
            } else {
                rng.below(hot.min(img.len()))
            };
            img[at] = rng.next() as u8;
        }
        if rng.below(8) == 0 {
            // Whole sectors of zeros or ones.
            let at = rng.below(hot.min(img.len())) & !511;
            let fill = if rng.below(2) == 0 { 0 } else { 0xff };
            let end = (at + 512).min(img.len());
            img[at..end].fill(fill);
        }
        let mut m = Mem(img);
        if let Ok(v) = Volume::open(&mut m, &quiet()) {
            opened += 1;
            if let Ok(rows) = v.candidates(&mut m, &quiet()) {
                for c in rows.into_iter().take(16) {
                    let _ = v.stream(&mut m, c.event, &mut std::io::sink());
                }
            }
        }
    }
    opened
}

#[test]
fn random_damage_never_panics_or_hangs() {
    let fat = |bits: u8| {
        let mut f = Fat::new(bits);
        let (_, sub) = f.folder(Dir::Root, Some("dir one"), b"DIRONE     ", 2);
        for i in 0..6u8 {
            let name = format!("FILE{i:<4}BIN");
            let short: [u8; 11] = name.as_bytes().try_into().unwrap();
            let e = f.file(
                sub,
                Some(&format!("file number {i}.bin")),
                &short,
                &pattern(900 * usize::from(i + 1), i),
                i % 2 == 0,
            );
            if i % 3 != 0 {
                f.delete(&e);
            }
        }
        let hot = f.heap() + 64 * f.cluster_bytes();
        (f.img, hot)
    };
    let mut total = 0;
    for (bits, rounds) in [(12u8, 150usize), (16, 150), (32, 40)] {
        let (img, hot) = fat(bits);
        total += bounded("FAT corruption", move || {
            corrupt_and_read(img, 0x9e37_79b9 + u64::from(bits), hot, rounds)
        });
    }
    let mut x = ExFat::new();
    let (_, d) = x.folder(x.root, "folder");
    for i in 0..6u8 {
        let e = x.file(
            d,
            &format!("exfat file {i}.dat"),
            &pattern(5000 * usize::from(i + 1), i),
            i % 2 == 0,
            i == 3,
        );
        if i % 3 != 0 {
            x.delete(&e);
        }
    }
    let hot = x.heap + 16 * x.cluster;
    let img = x.img;
    total += bounded("exFAT corruption", move || {
        corrupt_and_read(img, 0x51ed_270b, hot, 150)
    });
    // Most damaged images still open; the point is that none panicked or hung.
    assert!(total > 0);
}

#[test]
fn hostile_tables_are_bounded() {
    // Every FAT entry points to the next cluster and the last back to the first: one big
    // cycle through the whole volume, with the root folder inside it.
    let mut f = Fat::new(32);
    let n = f.clusters;
    for copy in 0..2 {
        for c in 2..n + 2 {
            f.set_fat(copy, c, if c == n + 1 { 2 } else { c + 1 });
        }
    }
    let img = f.img;
    let warnings = bounded("whole-volume cycle", move || {
        let mut m = Mem(img);
        let v = Volume::open(&mut m, &quiet()).unwrap();
        v.warnings.clone()
    });
    assert!(
        warnings.iter().any(|w| w.starts_with("FAT_CHAIN_CYCLE")
            || w.starts_with("FAT_CHAIN_TOO_LONG")
            || w.starts_with("FAT_DIRECTORY_TRUNCATED")),
        "{warnings:?}"
    );
}
