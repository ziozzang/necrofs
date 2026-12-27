//! Unit tests and deterministic random-corruption fuzzing for `src/fs_ntfs/`.

#[path = "../../tests/common/ntfs.rs"]
pub(crate) mod image;

use super::{
    Media, ProbeKind, Volume, layout, lznt1, mft, probe, probe_backup_at, probe_kind, runs,
};
use crate::{error::Result, progress::Progress};
use sha2::{Digest, Sha256};

/// In-memory `Media` wrapper for unit tests.
pub(crate) struct Mem(pub Vec<u8>);

impl Media for Mem {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        let start = usize::try_from(at).map_err(|_| crate::error::Error::Invalid("oob".into()))?;
        let end = start
            .checked_add(out.len())
            .ok_or_else(|| crate::error::Error::Invalid("oob".into()))?;
        let src = self
            .0
            .get(start..end)
            .ok_or_else(|| crate::error::Error::Invalid("eof".into()))?;
        out.copy_from_slice(src);
        Ok(())
    }
    fn impaired(&self) -> bool {
        false
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[test]
fn boot_probe_distinguishes_valid_ntfs_bitlocker_and_garbage() {
    let img = image::NtfsBuilder::new("DATA").finish();
    assert!(probe(&img[..512]).is_some());
    assert_eq!(probe_kind(&img[..512]), Some(ProbeKind::Ntfs));

    let bl = image::bitlocker_image();
    assert!(probe(&bl[..512]).is_none());
    assert_eq!(probe_kind(&bl[..512]), Some(ProbeKind::BitLocker));

    // Bare "NTFS    " magic without BPB/signature must NOT pass strict probe.
    let mut fake = vec![0u8; 512];
    fake[3..11].copy_from_slice(b"NTFS    ");
    assert!(probe(&fake).is_none());
}

#[test]
fn backup_boot_sector_fallback_recovers_damaged_sector_zero() {
    let mut img = image::NtfsBuilder::new("RESCUE").finish();
    img[0..512].fill(0xCC);
    let found = probe_backup_at(img.len() as u64, |at, buf| {
        let start = at as usize;
        buf.copy_from_slice(&img[start..start + buf.len()]);
        Some(())
    });
    assert!(found.is_some());
    let mut mem = Mem(img);
    let vol = Volume::open(&mut mem, &Progress::new(false)).unwrap();
    assert_eq!(vol.geometry.boot_source, "backup");
    assert_eq!(vol.label.as_deref(), Some("RESCUE"));
    assert!(
        vol.warnings
            .iter()
            .any(|w| w.starts_with("NTFS_BACKUP_BOOT_SECTOR"))
    );
}

#[test]
fn bitlocker_volume_is_refused_honestly() {
    let mut mem = Mem(image::bitlocker_image());
    let err = match Volume::open(&mut mem, &Progress::new(false)) {
        Ok(_) => panic!("BitLocker volume must fail to open"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("BITLOCKER_ENCRYPTED"), "{err}");
}

#[test]
fn data_runs_decode_signed_deltas_sparse_and_reject_bad_headers() {
    let encoded = image::encode_runs(&[(2, Some(100)), (3, None), (4, Some(80))]);
    let decoded = runs::decode(&encoded, 0, 16).unwrap();
    assert_eq!(decoded.len(), 3);
    assert_eq!(
        (decoded[0].vcn, decoded[0].length, decoded[0].lcn),
        (0, 2, Some(100))
    );
    assert_eq!(
        (decoded[1].vcn, decoded[1].length, decoded[1].lcn),
        (2, 3, None)
    );
    assert_eq!(
        (decoded[2].vcn, decoded[2].length, decoded[2].lcn),
        (5, 4, Some(80))
    );
    assert!(runs::decode(&[0x09, 1], 0, 16).is_err());
    assert!(runs::decode(&[0x01, 0], 0, 16).is_err());
    assert!(runs::decode(&[0x11, 1, 0xFF, 0], 0, 16).is_err()); // negative LCN
    assert!(runs::decode(&encoded, 0, 2).is_err()); // run cap
}

#[test]
fn lznt1_roundtrips_compressible_incompressible_and_rejects_corrupt_streams() {
    let mut mixed = Vec::new();
    mixed.extend_from_slice(&b"necrofs-lznt1-repeat-block-".repeat(200)); // > 4 KiB
    mixed.extend_from_slice(&image::pattern(4500, 7)); // incompressible chunk
    mixed.extend_from_slice(&vec![0xAB; 1500]); // RLE overlapping match
    let compressed = lznt1::compress_for_test(&mixed);
    let out = lznt1::decompress(&compressed, mixed.len(), 1 << 20).unwrap();
    assert_eq!(out, mixed);

    // Corrupt back-reference at start of chunk.
    let bad = [0x04, 0xB0, 0x01, 0x00, 0x00, 0x00, 0x00];
    assert!(lznt1::decompress(&bad, 100, 1 << 20).is_err());
    // Output cap enforced.
    assert!(lznt1::decompress(&compressed, 100, 50).is_err());
    // Bad chunk signature.
    assert!(lznt1::decompress(&[0x02, 0xC0, 1, 2, 3], 10, 100).is_err());
}

#[test]
fn filetime_and_fixup_validation() {
    let ft = image::unix_to_filetime(image::SAMPLE_UNIX_TIME);
    assert_eq!(layout::filetime_to_unix(ft), Some(image::SAMPLE_UNIX_TIME));
    assert_eq!(layout::filetime_to_unix(0), None);

    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    image::write_fixups(&mut rec, 0x30, 0x0055);
    assert!(mft::apply_fixups(&mut rec, 0x04, 0x06).is_ok());
    // Damage one sector tail byte -> FIXUP_MISMATCH.
    rec[510] ^= 0xFF;
    assert_eq!(
        mft::apply_fixups(&mut rec, 0x04, 0x06),
        Err("FIXUP_MISMATCH")
    );
}

#[test]
fn live_tree_handles_fragmented_mft_sparse_lznt1_ads_attr_list_dos_alias_and_efs() {
    let mut b = image::NtfsBuilder::with_layout("LAB", 512, 64, true);
    let docs = b.add_dir(5, 5, "Docs");
    let media = b.add_dir(5, 5, "Media");
    let small = b"hello resident NTFS";
    b.add_resident_file(docs, "note.txt", small);
    b.add_file_with_dos_alias(docs, "LONGFI~1.TXT", "LongFileName.txt", b"win32-wins");
    let frag_data = image::pattern(12_000, 3);
    b.add_non_resident_file(docs, "frag.bin", &frag_data, 3);
    let head = image::pattern(1000, 11);
    let tail = image::pattern(500, 12);
    b.add_sparse_file(media, "sparse.bin", &head, 2, &tail);
    let comp_plain = b"repeated NTFS LZNT1 payload line!\n".repeat(400);
    b.add_compressed_file(media, "compressed.txt", &comp_plain);
    let ads_body = b"zone-identifier-data";
    b.add_file_with_ads(
        media,
        "report.pdf",
        b"pdf-bytes",
        "Zone.Identifier",
        ads_body,
    );
    let p1 = image::pattern(image::CLUSTER_SIZE, 21);
    let p2 = image::pattern(image::CLUSTER_SIZE, 22);
    b.add_attr_list_file(media, "extended.dat", &p1, &p2);
    b.add_efs_file(media, "secret.efs", b"opaque-ciphertext");
    // Extra INDX block child entry under root.
    let extra_file = b.add_resident_file(5, "b_tree_hidden.txt", b"from-indx");
    let fn_extra = image::file_name_bytes(
        5,
        5,
        "b_tree_child.txt",
        1,
        9,
        0x20,
        image::SAMPLE_UNIX_TIME,
    );
    b.add_dir_indx_entry(5, extra_file, 1, fn_extra);

    let mut mem = Mem(b.finish());
    let vol = Volume::open(&mut mem, &Progress::new(false)).unwrap();
    assert!(vol.efs_seen);
    assert!(
        vol.warnings
            .iter()
            .any(|w| w.starts_with("NTFS_EFS_ENCRYPTED"))
    );

    let find = |path: &str| {
        vol.live.iter().find(|n| n.path == path).unwrap_or_else(|| {
            panic!(
                "missing {path}; got {:?}",
                vol.live.iter().map(|n| &n.path).collect::<Vec<_>>()
            )
        })
    };

    assert_eq!(
        vol.live_sha256(&mut mem, find("/Docs/note.txt")).unwrap(),
        Ok(sha256_hex(small))
    );
    assert_eq!(
        vol.live_sha256(&mut mem, find("/Docs/LongFileName.txt"))
            .unwrap(),
        Ok(sha256_hex(b"win32-wins"))
    );
    assert!(!vol.live.iter().any(|n| n.path.contains("LONGFI~1")));
    assert_eq!(
        vol.live_sha256(&mut mem, find("/Docs/frag.bin")).unwrap(),
        Ok(sha256_hex(&frag_data))
    );

    let mut expected_sparse = vec![0u8; 3 * image::CLUSTER_SIZE + tail.len()];
    expected_sparse[..head.len()].copy_from_slice(&head);
    expected_sparse[3 * image::CLUSTER_SIZE..].copy_from_slice(&tail);
    assert_eq!(
        vol.live_sha256(&mut mem, find("/Media/sparse.bin"))
            .unwrap(),
        Ok(sha256_hex(&expected_sparse))
    );

    assert_eq!(
        vol.live_sha256(&mut mem, find("/Media/compressed.txt"))
            .unwrap(),
        Ok(sha256_hex(&comp_plain))
    );
    assert_eq!(
        vol.live_sha256(&mut mem, find("/Media/report.pdf:Zone.Identifier"))
            .unwrap(),
        Ok(sha256_hex(ads_body))
    );

    let mut ext_all = p1;
    ext_all.extend_from_slice(&p2);
    assert_eq!(
        vol.live_sha256(&mut mem, find("/Media/extended.dat"))
            .unwrap(),
        Ok(sha256_hex(&ext_all))
    );

    assert_eq!(
        vol.live_sha256(&mut mem, find("/Media/secret.efs"))
            .unwrap(),
        Err("EFS_ENCRYPTED")
    );
    assert!(vol.live.iter().any(|n| n.path == "/b_tree_child.txt"));
}

#[test]
fn mft_mirror_fallback_handles_damaged_mft_record_zero() {
    let mut b = image::NtfsBuilder::new("MIRR");
    b.add_resident_file(5, "hello.txt", b"world");
    let mut img = b.finish();
    // Corrupt $MFT record 0 fixup word at sector tail.
    let mft0 = image::MFT_START_LCN as usize * image::CLUSTER_SIZE;
    img[mft0 + 510] ^= 0xFF;

    let mut mem = Mem(img);
    let vol = Volume::open(&mut mem, &Progress::new(false)).unwrap();
    assert!(vol.mft_source.contains("mirror"));
    assert!(
        vol.warnings
            .iter()
            .any(|w| w.starts_with("NTFS_MFT_MIRROR_USED"))
    );
    assert!(vol.live.iter().any(|n| n.path == "/hello.txt"));
}

#[test]
fn deleted_files_report_honest_confidence_reuse_trim_and_usn() {
    let mut b = image::NtfsBuilder::new("RECOVER");
    let folder = b.add_dir(5, 5, "Work");

    // 1. Deleted resident file with ADS + USN deletion record.
    let res_data = b"saved inside MFT record";
    let res_ads = b"ads-secret";
    b.add_deleted_resident(
        folder,
        "inline.txt",
        res_data,
        Some(("meta", res_ads)),
        Some(1_781_525_000),
    );

    // 2. Deleted non-resident file corroborated by $UsnJrnl:$J (clusters free).
    let intact = image::pattern(6000, 31);
    let lcn_intact = b.alloc_clusters(2);
    b.write_cluster(lcn_intact, &intact[..4096]);
    b.write_cluster(lcn_intact + 1, &intact[4096..]);
    b.mark_range(lcn_intact, 2, false);
    b.add_deleted_non_resident(
        folder,
        "corroborated.bin",
        intact.len() as u64,
        &[(2, Some(lcn_intact))],
        490,
        Some(1_781_525_100),
        true,
    );

    // 3. Deleted non-resident file with NO $UsnJrnl and NO matching $LogFile LSN.
    let uncorrob = image::pattern(4096, 32);
    let lcn_unc = b.alloc_clusters(1);
    b.write_cluster(lcn_unc, &uncorrob);
    b.mark_range(lcn_unc, 1, false);
    b.add_deleted_non_resident(
        folder,
        "uncorroborated.bin",
        4096,
        &[(1, Some(lcn_unc))],
        50, // predates oldest_lsn (100) -> JOURNAL_WRAPPED!
        None,
        false,
    );

    // 4. Deleted non-resident file whose second cluster is now owned by a live file -> PARTIAL.
    let live_data = image::pattern(4096, 44);
    let (_live_rec, live_allocs) = b.add_non_resident_file(folder, "newer.bin", &live_data, 1);
    let reused_lcn = live_allocs[0].0;
    let first_lcn = b.alloc_clusters(1);
    let first_bytes = image::pattern(4096, 45);
    b.write_cluster(first_lcn, &first_bytes);
    b.mark_range(first_lcn, 1, false);
    b.add_deleted_non_resident(
        folder,
        "partial.bin",
        8192,
        &[(1, Some(first_lcn)), (1, Some(reused_lcn))],
        490,
        Some(1_781_525_200),
        false,
    );

    // 5. Deleted non-resident file reading all zeros -> TRIMMED_SUSPECT.
    let zero_lcn = b.alloc_clusters(1);
    b.mark_range(zero_lcn, 1, false);
    b.add_deleted_non_resident(
        folder,
        "trimmed.bin",
        4096,
        &[(1, Some(zero_lcn))],
        490,
        Some(1_781_525_300),
        false,
    );

    let mut mem = Mem(b.finish());
    let vol = Volume::open(&mut mem, &Progress::new(false)).unwrap();
    assert!(vol.logfile.wrapped);
    assert!(
        vol.warnings
            .iter()
            .any(|w| w.starts_with("JOURNAL_WRAPPED"))
    );
    assert_eq!(vol.usn.delete_records, 4);

    let rows = vol.candidates(&mut mem, &Progress::new(false)).unwrap();
    let get = |path: &str| {
        rows.iter()
            .find(|r| r.event.path == path)
            .unwrap_or_else(|| {
                panic!(
                    "missing {path}; got {:?}",
                    rows.iter().map(|r| &r.event.path).collect::<Vec<_>>()
                )
            })
    };

    let inline = get("/Work/inline.txt");
    assert_eq!(inline.event.evidence.confidence, "MFT_RESIDENT");
    assert_eq!(inline.event.status, "UNVERIFIED");
    assert_eq!(inline.content_sha256, sha256_hex(res_data));
    assert_eq!(inline.event.deleted_at, Some(1_781_525_000));

    let ads = get("/Work/inline.txt:meta");
    assert_eq!(ads.event.ino, None); // avoids SQLite PK collision with main stream
    assert_eq!(ads.content_sha256, sha256_hex(res_ads));

    let corr = get("/Work/corroborated.bin");
    assert_eq!(corr.event.evidence.confidence, "RECORDED_RUN");
    assert_eq!(corr.event.status, "UNVERIFIED");
    assert_eq!(corr.content_sha256, sha256_hex(&intact));
    assert!(
        corr.event
            .evidence
            .flags
            .iter()
            .any(|f| f == "USN_CORROBORATED")
    );

    let unc = get("/Work/uncorroborated.bin");
    assert_eq!(unc.event.evidence.confidence, "HEURISTIC");
    assert!(
        unc.event
            .evidence
            .flags
            .iter()
            .any(|f| f == "UNCORROBORATED_RUN")
    );
    assert!(
        unc.event
            .evidence
            .flags
            .iter()
            .any(|f| f == "JOURNAL_WRAPPED")
    );

    let partial = get("/Work/partial.bin");
    assert_eq!(partial.event.status, "PARTIAL");
    assert_eq!(partial.damaged_ranges, vec![[4096, 8192]]);
    assert!(
        partial
            .event
            .evidence
            .reused_by
            .contains(&"/Work/newer.bin".to_owned())
    );
    let mut expected_partial = first_bytes;
    expected_partial.extend_from_slice(&vec![0u8; 4096]);
    assert_eq!(partial.content_sha256, sha256_hex(&expected_partial));

    let trimmed = get("/Work/trimmed.bin");
    assert_eq!(trimmed.event.status, "TRIMMED_SUSPECT");
}

#[test]
fn random_corruption_fuzz_never_panics_or_hangs() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut b = image::NtfsBuilder::new("FUZZ");
        let dir = b.add_dir(5, 5, "D");
        b.add_resident_file(dir, "r.txt", b"hello");
        b.add_non_resident_file(dir, "n.bin", &image::pattern(9000, 1), 2);
        b.add_compressed_file(dir, "c.txt", &b"fuzz-compress-".repeat(200));
        b.add_deleted_resident(
            dir,
            "dr.txt",
            b"deleted",
            Some(("s", b"ads")),
            Some(1_781_525_000),
        );
        let lcn = b.alloc_clusters(1);
        b.mark_range(lcn, 1, false);
        b.add_deleted_non_resident(
            dir,
            "dn.bin",
            4096,
            &[(1, Some(lcn))],
            490,
            Some(1_781_525_100),
            false,
        );
        let base = b.finish();
        let progress = Progress::monitored(std::sync::Arc::default());

        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let next = |s: &mut u64| {
            *s ^= *s << 13;
            *s ^= *s >> 7;
            *s ^= *s << 17;
            *s
        };

        for round in 0..300u32 {
            let mut img = base.clone();
            let flips = 1 + (next(&mut rng) as usize % 24);
            for _ in 0..flips {
                let at = next(&mut rng) as usize % img.len();
                img[at] ^= 1u8.wrapping_shl((next(&mut rng) % 8) as u32);
            }
            if round % 5 == 0 {
                // Wipe a whole sector randomly (including boot sector, MFT, INDX, $LogFile, $UsnJrnl).
                let sec = next(&mut rng) as usize % (img.len() / 512);
                img[sec * 512..(sec + 1) * 512].fill(0xFF);
            }
            let mut mem = Mem(img);
            if let Ok(vol) = Volume::open(&mut mem, &progress) {
                let _ = vol.candidates(&mut mem, &progress);
                for n in vol.live.iter().take(16) {
                    let _ = vol.live_sha256(&mut mem, n);
                }
            }
        }
        let _ = tx.send(());
    });
    rx.recv_timeout(std::time::Duration::from_secs(60))
        .expect("NTFS random corruption fuzz timed out");
}
