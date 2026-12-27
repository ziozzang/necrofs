//! Unit tests and deterministic corruption fuzz tests for HFS+, HFSX and APFS.
use super::{MacKind, Media, apfs, hfs, probe_head};
use crate::{error::Result, progress::Progress};
use std::sync::Arc;

#[path = "../../tests/common/mac.rs"]
mod fx;

struct MemMedia {
    bytes: Vec<u8>,
}

impl Media for MemMedia {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        let start =
            usize::try_from(at).map_err(|_| crate::error::Error::Invalid("offset".into()))?;
        let end = start
            .checked_add(out.len())
            .filter(|&e| e <= self.bytes.len())
            .ok_or_else(|| crate::error::Error::Invalid("past end".into()))?;
        out.copy_from_slice(&self.bytes[start..end]);
        Ok(())
    }
    fn impaired(&self) -> bool {
        false
    }
}

fn silent() -> Progress {
    Progress::monitored(Arc::default())
}

#[test]
fn hfs_plus_journal_recovery_extents_overflow_hard_link_and_reuse() {
    let f = fx::build_hfs_image(false, true, false, false);
    assert_eq!(
        probe_head(&f.bytes[..4096]).map(|(k, _)| k),
        Some(MacKind::HfsPlus)
    );
    let mut media = MemMedia {
        bytes: f.bytes.clone(),
    };
    let vol = hfs::volume::Volume::open(&mut media, &silent()).unwrap();
    assert!(!vol.catalog.case_sensitive);
    assert!(vol.journal.present);
    assert!(!vol.journal.wrapped);

    let live = vol.live_tree(&mut media).unwrap();
    let frag = live.iter().find(|e| e.path == "/docs/frag.bin").unwrap();
    assert_eq!(frag.size, f.frag_data.len() as u64);
    assert!(frag.problem.is_none());
    let link = live.iter().find(|e| e.path == "/docs/link.txt").unwrap();
    assert_eq!(link.hard_link_inode, Some(42));
    assert_eq!(link.size, f.hard_link_data.len() as u64);

    let rows = vol.candidates_filtered(&mut media, &silent(), &[]).unwrap();
    let del = rows
        .iter()
        .find(|c| c.event.path == "/docs/deleted.txt")
        .unwrap();
    assert_eq!(del.event.status, "VERIFIED");
    assert_eq!(del.event.evidence.confidence, "EXACT_EXTENT");

    let rsrc = rows
        .iter()
        .find(|c| c.event.path == "/docs/deleted.txt.rsrc")
        .unwrap();
    assert_eq!(rsrc.event.status, "VERIFIED");
    assert!(
        rsrc.event
            .evidence
            .flags
            .iter()
            .any(|fl| fl == "RESOURCE_FORK")
    );

    let reused = rows
        .iter()
        .find(|c| c.event.path == "/docs/reused.bin")
        .unwrap();
    assert_eq!(reused.event.status, "PARTIAL");
    assert_eq!(reused.damaged_ranges, vec![[0, 4096]]);
    assert!(
        reused
            .event
            .evidence
            .reused_by
            .iter()
            .any(|p| p == "/docs/live.txt")
    );

    let trimmed = rows
        .iter()
        .find(|c| c.event.path == "/docs/trimmed.bin")
        .unwrap();
    assert_eq!(trimmed.event.status, "TRIMMED_SUSPECT");
}

#[test]
fn hfsx_case_sensitive_alternate_vh_and_wrapped_journal() {
    let f = fx::build_hfs_image(true, true, true, true);
    let mut media = MemMedia {
        bytes: f.bytes.clone(),
    };
    let vol = hfs::volume::Volume::open(&mut media, &silent()).unwrap();
    assert_eq!(vol.header.kind, MacKind::HfsX);
    assert_eq!(vol.header.header_source, "alternate");
    assert!(vol.catalog.case_sensitive);
    assert!(vol.journal.wrapped);
    assert!(
        vol.warnings
            .iter()
            .any(|w| w.starts_with("BACKUP_SUPERBLOCK"))
    );
    assert!(
        vol.warnings
            .iter()
            .any(|w| w.starts_with("JOURNAL_WRAPPED"))
    );

    let live = vol.live_tree(&mut media).unwrap();
    let upper = live.iter().find(|e| e.path == "/docs/Case.txt").unwrap();
    let lower = live.iter().find(|e| e.path == "/docs/case.txt").unwrap();
    assert_ne!(upper.sha256, lower.sha256);
}

#[test]
fn apfs_tiers_decmpfs_clones_and_encryption_refusal() {
    let f = fx::build_apfs_image(false);
    assert_eq!(
        probe_head(&f.bytes[..4096]).map(|(k, _)| k),
        Some(MacKind::Apfs)
    );
    let mut media = MemMedia {
        bytes: f.bytes.clone(),
    };
    let c = apfs::volume::Container::open(&mut media, &silent()).unwrap();
    assert!(!c.all_encrypted);
    assert_eq!(c.checkpoints.len(), 2);

    let rows = c.candidates_filtered(&mut media, &silent(), &[]).unwrap();
    let by_path = |p: &str| rows.iter().find(|r| r.event.path == p).unwrap();

    // Tier 1: snapshot
    let snap = by_path("/snap_deleted.txt");
    assert_eq!(snap.event.status, "VERIFIED");
    assert_eq!(snap.event.evidence.confidence, "SNAPSHOT");

    // Clone sharing extent with live_clone.bin
    let clone = by_path("/clone.bin");
    assert!(
        clone
            .event
            .evidence
            .flags
            .iter()
            .any(|fl| fl == "CLONED_EXTENT")
    );

    // All 6 decmpfs codecs
    for (path, expected) in [
        ("/zlib_inline.txt", &f.zlib_inline_data),
        ("/zlib_rsrc.txt", &f.zlib_rsrc_data),
        ("/lzvn_inline.txt", &f.lzvn_inline_data),
        ("/lzvn_rsrc.txt", &f.lzvn_rsrc_data),
        ("/lzfse_inline.txt", &f.lzfse_inline_data),
        ("/lzfse_rsrc.txt", &f.lzfse_rsrc_data),
    ] {
        let r = by_path(path);
        assert_eq!(r.event.status, "VERIFIED", "{path}");
        let mut buf = Vec::new();
        c.stream(&mut media, r.event.clone(), &mut buf).unwrap();
        assert_eq!(&buf, expected, "{path}");
    }

    // Tier 2: checkpoint
    let cp = by_path("/cp_deleted.txt");
    assert_eq!(cp.event.status, "VERIFIED");
    assert_eq!(cp.event.evidence.confidence, "CHECKPOINT");

    let cp_reused = by_path("/cp_reused.bin");
    assert_eq!(cp_reused.event.status, "PARTIAL");
    assert_eq!(cp_reused.damaged_ranges, vec![[0, 4096]]);
    assert!(
        cp_reused
            .event
            .evidence
            .reused_by
            .iter()
            .any(|p| p == "/live.txt")
    );

    let zero = by_path("/zero_file.bin");
    assert_eq!(zero.event.status, "TRIMMED_SUSPECT");

    // Tier 3: orphan leftover B-tree node (never VERIFIED!)
    let orphan = by_path("/lost+found/orphan.txt");
    assert_eq!(orphan.event.evidence.confidence, "MAPPED_ORPHAN");
    assert_eq!(orphan.event.status, "UNVERIFIED");

    // Encrypted APFS container must refuse honestly without guessing.
    let enc = fx::build_apfs_image(true);
    let mut enc_media = MemMedia { bytes: enc.bytes };
    let ec = apfs::volume::Container::open(&mut enc_media, &silent()).unwrap();
    assert!(ec.all_encrypted);
    assert!(ec.warnings.iter().any(|w| w.starts_with("ENCRYPTED_APFS")));
}

#[test]
fn lzvn_and_lzfse_decode_round_trip_and_bounds() {
    let payload = b"Hello world! Repeated bytes AAAAAAAAAA BBBBBBBBBB 1234567890!";
    let lzvn = fx::encode_lzvn_simple(payload);
    assert_eq!(
        apfs::decmpfs::decode_lzvn(&lzvn, payload.len()).unwrap(),
        payload
    );
    assert!(apfs::decmpfs::decode_lzvn(&[0x70, 0x00], 64).is_err()); // udef opcode
    assert!(apfs::decmpfs::decode_lzvn(&[0x00, 0xFF], 64).is_err()); // distance past output

    let mut raw_blk = Vec::new();
    raw_blk.extend_from_slice(b"bvx-");
    raw_blk.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    raw_blk.extend_from_slice(payload);
    raw_blk.extend_from_slice(b"bvx$");
    assert_eq!(
        apfs::decmpfs::decode_lzfse(&raw_blk, payload.len()).unwrap(),
        payload
    );

    let bvxn = fx::encode_lzfse_bvxn(payload);
    assert_eq!(
        apfs::decmpfs::decode_lzfse(&bvxn, payload.len()).unwrap(),
        payload
    );
    assert!(apfs::decmpfs::decode_lzfse(&bvxn, 4).is_err()); // output bound enforced

    // HFS+ case-insensitive vs HFSX case-sensitive UTF-16 name comparison.
    let upper: Vec<u16> = "Report.TXT".encode_utf16().collect();
    let lower: Vec<u16> = "report.txt".encode_utf16().collect();
    assert_eq!(
        hfs::btree::compare_names(&upper, &lower, false),
        std::cmp::Ordering::Equal
    );
    assert_ne!(
        hfs::btree::compare_names(&upper, &lower, true),
        std::cmp::Ordering::Equal
    );
    // TN1150 FastUnicodeCompare: U+0000 maps to 0xFFFF so "\0\0\0\0HFS+ Private Data"
    // sorts after regular filenames, and formatting chars (ZWNJ/BOM) are ignored.
    let sub: Vec<u16> = "sub".encode_utf16().collect();
    let priv_data: Vec<u16> = "\0\0\0\0HFS+ Private Data".encode_utf16().collect();
    assert_eq!(
        hfs::btree::compare_names(&sub, &priv_data, false),
        std::cmp::Ordering::Less
    );
    let with_ignorable: Vec<u16> = "re\u{200C}port\u{FEFF}.txt".encode_utf16().collect();
    assert_eq!(
        hfs::btree::compare_names(&with_ignorable, &lower, false),
        std::cmp::Ordering::Equal
    );

    // LZFSE bvx1 block round-trip with explicit FSE tables (validates build_lit_table/build_val_table).
    // Encode 4 literal bytes "ABCD" using a single symbol 'A'?'B'?'C'?'D' each with freq 256 (sum = 1024).
    let mut bvx1 = Vec::new();
    bvx1.extend_from_slice(b"bvx1");
    bvx1.extend_from_slice(&4u32.to_le_bytes()); // n_raw
    bvx1.extend_from_slice(&4u32.to_le_bytes()); // n_payload (2 lit + 2 lmd)
    bvx1.extend_from_slice(&4u32.to_le_bytes()); // n_literals
    bvx1.extend_from_slice(&0u32.to_le_bytes()); // n_matches
    bvx1.extend_from_slice(&2u32.to_le_bytes()); // n_literal_payload_bytes
    bvx1.extend_from_slice(&2u32.to_le_bytes()); // n_lmd_payload_bytes
    bvx1.extend_from_slice(&0i32.to_le_bytes()); // literal_bits
    // Initial states: slot 0 -> 'A' (0..256), slot 1 -> 'B' (256..512), slot 2 -> 'C' (512..768), slot 3 -> 'D' (768..1024)
    for st in [0u16, 256, 512, 768] {
        bvx1.extend_from_slice(&st.to_le_bytes());
    }
    bvx1.extend_from_slice(&0i32.to_le_bytes()); // lmd_bits
    for st in [0u16, 0, 0] {
        bvx1.extend_from_slice(&st.to_le_bytes());
    }
    let mut l_freq = [0u16; 20];
    l_freq[0] = 64;
    let mut m_freq = [0u16; 20];
    m_freq[0] = 64;
    let mut d_freq = [0u16; 64];
    d_freq[0] = 256;
    let mut lit_freq = [0u16; 256];
    for ch in *b"ABCD" {
        lit_freq[usize::from(ch)] = 256;
    }
    for f in l_freq
        .iter()
        .chain(m_freq.iter())
        .chain(d_freq.iter())
        .chain(lit_freq.iter())
    {
        bvx1.extend_from_slice(&f.to_le_bytes());
    }
    bvx1.extend_from_slice(&[0u8; 4]); // 2-byte lit payload + 2-byte lmd payload
    bvx1.extend_from_slice(b"bvx$");
    assert_eq!(apfs::decmpfs::decode_lzfse(&bvx1, 4).unwrap(), b"ABCD");
}

#[test]
fn random_corruption_never_panics_or_hangs() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let base_hfs = fx::build_hfs_image(false, true, false, false).bytes;
        let base_apfs = fx::build_apfs_image(false).bytes;
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..200 {
            let mut buf = if round % 2 == 0 {
                base_hfs.clone()
            } else {
                base_apfs.clone()
            };
            let flips = (next() % 16) + 1;
            for _ in 0..flips {
                let idx = (next() as usize) % buf.len();
                buf[idx] ^= (next() & 0xFF) as u8;
            }
            let mut media = MemMedia { bytes: buf };
            if round % 2 == 0 {
                if let Ok(v) = hfs::volume::Volume::open(&mut media, &silent()) {
                    let _ = v.live_tree(&mut media);
                    let _ = v.candidates_filtered(&mut media, &silent(), &[]);
                }
            } else if let Ok(c) = apfs::volume::Container::open(&mut media, &silent()) {
                let _ = c.live_tree(&mut media);
                let _ = c.candidates_filtered(&mut media, &silent(), &[]);
            }
        }
        let _ = tx.send(());
    });
    rx.recv_timeout(std::time::Duration::from_secs(60))
        .expect("random corruption fuzz exceeded 60-second bound");
}

#[test]
fn mac_nfd_hangul_and_combining_names_are_composed_on_non_macos() {
    let nfd_hangul = "\u{1112}\u{1161}\u{11AB}\u{1100}\u{1173}\u{11AF}.txt";
    let nfd_report = "\u{1107}\u{1169}\u{1100}\u{1169}\u{1109}\u{1165}.txt";
    let nfd_photo = "\u{1109}\u{1161}\u{110C}\u{1175}\u{11AB}.txt";
    assert_eq!(super::compose_unicode_nfc(nfd_hangul), "한글.txt");
    assert_eq!(super::compose_unicode_nfc(nfd_report), "보고서.txt");
    assert_eq!(super::compose_unicode_nfc(nfd_photo), "사진.txt");
    assert_eq!(super::compose_unicode_nfc("\u{304B}\u{3099}.txt"), "が.txt");
    assert_eq!(super::compose_unicode_nfc("cafe\u{0301}.txt"), "café.txt");
    assert_eq!(super::compose_unicode_nfc("한글.txt"), "한글.txt");

    let expected_live = if cfg!(target_os = "macos") {
        format!("/docs/{nfd_hangul}")
    } else {
        "/docs/한글.txt".to_owned()
    };
    let expected_hfs_del = if cfg!(target_os = "macos") {
        format!("/docs/{nfd_report}")
    } else {
        "/docs/보고서.txt".to_owned()
    };
    let expected_apfs_live = if cfg!(target_os = "macos") {
        format!("/{nfd_hangul}")
    } else {
        "/한글.txt".to_owned()
    };
    let expected_apfs_del = if cfg!(target_os = "macos") {
        format!("/{nfd_photo}")
    } else {
        "/사진.txt".to_owned()
    };

    let hfs_fix = fx::build_hfs_image(false, true, false, false);
    let mut hfs_media = MemMedia {
        bytes: hfs_fix.bytes,
    };
    let hfs_vol = hfs::volume::Volume::open(&mut hfs_media, &silent()).unwrap();
    let hfs_live = hfs_vol.live_tree(&mut hfs_media).unwrap();
    assert!(hfs_live.iter().any(|e| e.path == expected_live));
    let hfs_cands = hfs_vol
        .candidates_filtered(&mut hfs_media, &silent(), &[])
        .unwrap();
    assert!(hfs_cands.iter().any(|c| c.event.path == expected_hfs_del));

    let apfs_fix = fx::build_apfs_image(false);
    let mut apfs_media = MemMedia {
        bytes: apfs_fix.bytes,
    };
    let apfs_con = apfs::volume::Container::open(&mut apfs_media, &silent()).unwrap();
    let apfs_live = apfs_con.live_tree(&mut apfs_media).unwrap();
    assert!(apfs_live.iter().any(|e| e.path == expected_apfs_live));
    let apfs_cands = apfs_con
        .candidates_filtered(&mut apfs_media, &silent(), &[])
        .unwrap();
    assert!(apfs_cands.iter().any(|c| c.event.path == expected_apfs_del));
}
