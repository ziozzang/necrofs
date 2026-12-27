//! Thorough tail-occupied shrink, grow, offset, and honest-refusal tests for NTFS, HFS+/HFSX,
//! and APFS resizers.

use super::{hfs, ntfs};
use crate::{
    error::Result,
    fs_mac::{self, hfs as mac_hfs, layout::hfs as HL},
    fs_ntfs::{self, layout as NL, mft as nmft, runs as nruns, tests::image as ntfs_fx},
    progress::Progress,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::Arc,
};
use tempfile::tempdir;

struct MemNtfs(Vec<u8>);

impl fs_ntfs::Media for MemNtfs {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        let s = usize::try_from(at).map_err(|_| crate::error::Error::Invalid("oob".into()))?;
        let e = s
            .checked_add(out.len())
            .filter(|&x| x <= self.0.len())
            .ok_or_else(|| crate::error::Error::Invalid("eof".into()))?;
        out.copy_from_slice(&self.0[s..e]);
        Ok(())
    }
    fn impaired(&self) -> bool {
        false
    }
}

struct MemMac(Vec<u8>);

impl fs_mac::Media for MemMac {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        let s = usize::try_from(at).map_err(|_| crate::error::Error::Invalid("oob".into()))?;
        let e = s
            .checked_add(out.len())
            .filter(|&x| x <= self.0.len())
            .ok_or_else(|| crate::error::Error::Invalid("eof".into()))?;
        out.copy_from_slice(&self.0[s..e]);
        Ok(())
    }
    fn impaired(&self) -> bool {
        false
    }
}

fn sha256_bytes(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn sha256_file(path: &Path) -> String {
    sha256_bytes(&fs::read(path).unwrap())
}

fn silent() -> Progress {
    Progress::monitored(Arc::default())
}

fn read_slice(path: &Path, offset: u64, len: u64) -> Vec<u8> {
    let mut f = fs::File::open(path).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    let mut buf = vec![0u8; usize::try_from(len).unwrap()];
    f.read_exact(&mut buf).unwrap();
    buf
}

fn verify_ntfs_invariants(slice: &[u8], expected_total_sectors: u64, pre_reserved: &[u64]) {
    let primary = &slice[..512];
    let backup = &slice[slice.len() - 512..];
    assert_eq!(primary, backup, "backup boot sector must match primary");
    let geom = NL::parse_boot_sector(primary).expect("valid NTFS boot sector");
    assert_eq!(geom.total_sectors, expected_total_sectors);
    let new_clusters = geom.total_clusters;
    let backup_geom = fs_ntfs::probe_backup_at(slice.len() as u64, |at, buf| {
        let s = at as usize;
        buf.copy_from_slice(&slice[s..s + buf.len()]);
        Some(())
    })
    .expect("backup boot sector must probe at exact new last sector");
    assert_eq!(backup_geom.total_sectors, expected_total_sectors);

    let mut mem = MemNtfs(slice.to_vec());
    let vol = fs_ntfs::Volume::open(&mut mem, &silent()).expect("Volume::open after resize");
    assert!(
        !vol.warnings.iter().any(|w| w.contains("FIXUP_MISMATCH")),
        "unexpected FIXUP_MISMATCH warnings: {:?}",
        vol.warnings
    );

    // Every non-resident run of every in-use MFT record must stay strictly below `new_clusters`.
    let mft0 = vol.records.get(&0).expect("$MFT record 0");
    let mft_stream = mft0
        .data_streams()
        .into_iter()
        .find(|s| s.name.is_empty() && s.non_resident)
        .unwrap();
    let rec_size = geom.mft_record_size as usize;
    let total_recs = mft_stream.data_size / rec_size as u64;
    let mut claimed: BTreeSet<u64> = pre_reserved.iter().copied().collect();
    claimed.insert(0);
    claimed.insert(geom.mft_lcn);
    claimed.insert(geom.mft_mirr_lcn);

    for idx in 0..total_recs {
        let off = idx * rec_size as u64;
        let cluster = u64::from(geom.cluster_bytes);
        let mut raw = vec![0u8; rec_size];
        let mut filled = 0u64;
        for r in &mft_stream.runs {
            let rs = r.vcn * cluster;
            let re = rs + r.length * cluster;
            let lo = off.max(rs);
            let hi = (off + rec_size as u64).min(re);
            if lo < hi {
                let p = r.lcn.unwrap() * cluster + (lo - rs);
                let ds = (lo - off) as usize;
                let dl = (hi - lo) as usize;
                raw[ds..ds + dl].copy_from_slice(&slice[p as usize..p as usize + dl]);
                filled += hi - lo;
            }
        }
        assert_eq!(filled, rec_size as u64);
        if let nmft::RecordParse::Ok(rec) = nmft::parse_record(&raw, idx)
            && rec.in_use()
        {
            let mut unsealed = raw;
            nmft::apply_fixups(&mut unsealed, NL::REC_USA_OFFSET, NL::REC_USA_COUNT)
                .expect("fixup ok");
            let used = u32::from_le_bytes(unsealed[0x18..0x1C].try_into().unwrap()) as usize;
            let mut pos = u16::from_le_bytes(unsealed[0x14..0x16].try_into().unwrap()) as usize;
            while pos + 8 <= used {
                let atype = u32::from_le_bytes(unsealed[pos..pos + 4].try_into().unwrap());
                if atype == NL::ATTR_END {
                    break;
                }
                let alen =
                    u32::from_le_bytes(unsealed[pos + 4..pos + 8].try_into().unwrap()) as usize;
                let attr = &unsealed[pos..pos + alen];
                if attr[NL::ATTR_NON_RESIDENT] != 0 {
                    let lowest_vcn = u64::from_le_bytes(attr[0x10..0x18].try_into().unwrap());
                    let run_off = u16::from_le_bytes(attr[0x20..0x22].try_into().unwrap()) as usize;
                    let decoded =
                        nruns::decode(&attr[run_off..], lowest_vcn, NL::MAX_RUNS_PER_ATTR).unwrap();
                    for r in decoded {
                        if let Some(lcn) = r.lcn {
                            assert!(
                                lcn + r.length <= new_clusters,
                                "MFT rec {idx} attr 0x{atype:x} run {lcn}+{} exceeds {new_clusters}",
                                r.length
                            );
                            for c in lcn..lcn + r.length {
                                claimed.insert(c);
                            }
                        }
                    }
                }
                pos += alen;
            }
        }
    }

    // Verify $Bitmap matches every cluster claimed by in-use MFT records.
    let bm = vol.bitmap.as_ref().expect("$Bitmap loaded");
    assert_eq!(bm.total_clusters, new_clusters);
    for c in 0..new_clusters {
        assert_eq!(
            bm.is_allocated(c),
            claimed.contains(&c),
            "$Bitmap mismatch at cluster {c}"
        );
    }
}

struct NtfsTailFixture {
    bytes: Vec<u8>,
    resident: Vec<u8>,
    head: Vec<u8>,
    tail: Vec<u8>,
    straddle: Vec<u8>,
    doc_main: Vec<u8>,
    ads_secret: Vec<u8>,
}

/// Build an NTFS image with: resident file, head file, tail-only file (75-95%), straddling
/// fragmented file (head + tail), and a tail-placed named ADS stream (`doc.txt:secret`).
fn build_tail_occupied_ntfs() -> NtfsTailFixture {
    let mut b = ntfs_fx::NtfsBuilder::with_layout("SHRINK", 512, 64, false);
    let docs = b.add_dir(5, 5, "Docs");

    let resident_data = b"tiny resident file inside MFT record".to_vec();
    b.add_resident_file(docs, "resident.txt", &resident_data);

    let head_data = ntfs_fx::pattern(2 * ntfs_fx::CLUSTER_SIZE, 11);
    b.add_non_resident_file(docs, "head.bin", &head_data, 1);

    // Tail-only multi-cluster file placed at LCN 390..396 (76%..77% of 512 clusters).
    let tail_data = ntfs_fx::pattern(6 * ntfs_fx::CLUSTER_SIZE - 137, 22);
    let tail_start = 390u64;
    let tail_clusters = 6usize;
    b.mark_range(tail_start, tail_clusters as u64, true);
    for i in 0..tail_clusters {
        let lo = i * ntfs_fx::CLUSTER_SIZE;
        let hi = (lo + ntfs_fx::CLUSTER_SIZE).min(tail_data.len());
        b.write_cluster(tail_start + i as u64, &tail_data[lo..hi]);
    }
    let tail_rec = b.next_rec();
    let tail_fn = ntfs_fx::file_name_bytes(
        docs,
        1,
        "tail_file.bin",
        1,
        tail_data.len() as u64,
        0x20,
        ntfs_fx::SAMPLE_UNIX_TIME,
    );
    b.write_mft_record(
        tail_rec,
        1,
        0x0001,
        None,
        240,
        &[
            ntfs_fx::attr_resident(
                0x10,
                "",
                0,
                0,
                &ntfs_fx::std_info_bytes(ntfs_fx::SAMPLE_UNIX_TIME, 0x20),
            ),
            ntfs_fx::attr_resident(0x30, "", 0, 1, &tail_fn),
            ntfs_fx::attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                tail_clusters as u64 - 1,
                0,
                (tail_clusters * ntfs_fx::CLUSTER_SIZE) as u64,
                tail_data.len() as u64,
                &[(tail_clusters as u64, Some(tail_start))],
            ),
        ],
    );
    b.add_dir_indx_entry(docs, tail_rec, 1, tail_fn);

    // Straddling fragmented file: 2 clusters in head (~80..82) + 3 clusters in tail (420..423).
    let straddle_head_lcn = b.alloc_clusters(2);
    let straddle_tail_lcn = 420u64;
    b.mark_range(straddle_tail_lcn, 3, true);
    let straddle_data = ntfs_fx::pattern(5 * ntfs_fx::CLUSTER_SIZE - 55, 33);
    for i in 0..2 {
        b.write_cluster(
            straddle_head_lcn + i as u64,
            &straddle_data[i * ntfs_fx::CLUSTER_SIZE..(i + 1) * ntfs_fx::CLUSTER_SIZE],
        );
    }
    for i in 0..3 {
        let lo = (2 + i) * ntfs_fx::CLUSTER_SIZE;
        let hi = (lo + ntfs_fx::CLUSTER_SIZE).min(straddle_data.len());
        b.write_cluster(straddle_tail_lcn + i as u64, &straddle_data[lo..hi]);
    }
    let straddle_rec = b.next_rec();
    let straddle_fn = ntfs_fx::file_name_bytes(
        docs,
        1,
        "straddle.bin",
        1,
        straddle_data.len() as u64,
        0x20,
        ntfs_fx::SAMPLE_UNIX_TIME,
    );
    b.write_mft_record(
        straddle_rec,
        1,
        0x0001,
        None,
        245,
        &[
            ntfs_fx::attr_resident(
                0x10,
                "",
                0,
                0,
                &ntfs_fx::std_info_bytes(ntfs_fx::SAMPLE_UNIX_TIME, 0x20),
            ),
            ntfs_fx::attr_resident(0x30, "", 0, 1, &straddle_fn),
            ntfs_fx::attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                4,
                0,
                (5 * ntfs_fx::CLUSTER_SIZE) as u64,
                straddle_data.len() as u64,
                &[(2, Some(straddle_head_lcn)), (3, Some(straddle_tail_lcn))],
            ),
        ],
    );
    b.add_dir_indx_entry(docs, straddle_rec, 1, straddle_fn);

    // File with resident main stream + tail-placed non-resident named ADS stream (`doc.txt:secret`).
    let doc_main = b"main stream of doc.txt".to_vec();
    let ads_secret = ntfs_fx::pattern(2 * ntfs_fx::CLUSTER_SIZE - 91, 44);
    let ads_lcn = 460u64;
    b.mark_range(ads_lcn, 2, true);
    b.write_cluster(ads_lcn, &ads_secret[..ntfs_fx::CLUSTER_SIZE]);
    b.write_cluster(ads_lcn + 1, &ads_secret[ntfs_fx::CLUSTER_SIZE..]);
    let doc_rec = b.next_rec();
    let doc_fn = ntfs_fx::file_name_bytes(
        docs,
        1,
        "doc.txt",
        1,
        doc_main.len() as u64,
        0x20,
        ntfs_fx::SAMPLE_UNIX_TIME,
    );
    b.write_mft_record(
        doc_rec,
        1,
        0x0001,
        None,
        250,
        &[
            ntfs_fx::attr_resident(
                0x10,
                "",
                0,
                0,
                &ntfs_fx::std_info_bytes(ntfs_fx::SAMPLE_UNIX_TIME, 0x20),
            ),
            ntfs_fx::attr_resident(0x30, "", 0, 1, &doc_fn),
            ntfs_fx::attr_resident(0x80, "", 0, 2, &doc_main),
            ntfs_fx::attr_non_resident(
                0x80,
                "secret",
                0,
                3,
                0,
                1,
                0,
                (2 * ntfs_fx::CLUSTER_SIZE) as u64,
                ads_secret.len() as u64,
                &[(2, Some(ads_lcn))],
            ),
        ],
    );
    b.add_dir_indx_entry(docs, doc_rec, 1, doc_fn);

    // Also add a run directly straddling the exact shrink boundary (cluster 253..257 when target is 255).
    let bnd_data = ntfs_fx::pattern(4 * ntfs_fx::CLUSTER_SIZE, 55);
    let bnd_lcn = 253u64;
    b.mark_range(bnd_lcn, 4, true);
    for i in 0..4 {
        b.write_cluster(
            bnd_lcn + i as u64,
            &bnd_data[i * ntfs_fx::CLUSTER_SIZE..(i + 1) * ntfs_fx::CLUSTER_SIZE],
        );
    }
    let bnd_rec = b.next_rec();
    let bnd_fn = ntfs_fx::file_name_bytes(
        docs,
        1,
        "boundary.bin",
        1,
        bnd_data.len() as u64,
        0x20,
        ntfs_fx::SAMPLE_UNIX_TIME,
    );
    b.write_mft_record(
        bnd_rec,
        1,
        0x0001,
        None,
        255,
        &[
            ntfs_fx::attr_resident(
                0x10,
                "",
                0,
                0,
                &ntfs_fx::std_info_bytes(ntfs_fx::SAMPLE_UNIX_TIME, 0x20),
            ),
            ntfs_fx::attr_resident(0x30, "", 0, 1, &bnd_fn),
            ntfs_fx::attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                3,
                0,
                (4 * ntfs_fx::CLUSTER_SIZE) as u64,
                bnd_data.len() as u64,
                &[(4, Some(bnd_lcn))],
            ),
        ],
    );
    b.add_dir_indx_entry(docs, bnd_rec, 1, bnd_fn);

    NtfsTailFixture {
        bytes: b.finish(),
        resident: resident_data,
        head: head_data,
        tail: tail_data,
        straddle: straddle_data,
        doc_main,
        ads_secret,
    }
}

#[test]
fn ntfs_tail_occupied_shrink_offset_zero_and_nonzero() {
    let dir = tempdir().unwrap();
    let NtfsTailFixture {
        bytes: raw,
        resident,
        head,
        tail,
        straddle,
        doc_main,
        ads_secret,
    } = build_tail_occupied_ntfs();
    let old_len = raw.len() as u64;
    let target_len = 256u64 * ntfs_fx::CLUSTER_SIZE as u64; // new_cluster_count = 255
    let expected_sectors = (target_len / 512) - 1;
    let bnd_expected = ntfs_fx::pattern(4 * ntfs_fx::CLUSTER_SIZE, 55);

    for (label, wrapped, offset) in [
        ("raw", raw.clone(), 0u64),
        ("mbr", ntfs_fx::wrap_mbr(&raw), 2048u64 * 512),
    ] {
        let img_path = dir.path().join(format!("ntfs-shrink-{label}.img"));
        fs::write(&img_path, &wrapped).unwrap();
        let before_sha = sha256_file(&img_path);
        let prefix_before = read_slice(&img_path, 0, offset);

        let plan = ntfs::plan_ntfs(&img_path, offset, old_len, target_len).unwrap();
        assert_eq!(plan.filesystem, "ntfs");
        assert_eq!(plan.direction, "shrink");
        assert!(plan.relocated_units >= 13, "plan={plan:?}");
        assert!(plan.relocated_inodes >= 4, "plan={plan:?}");
        assert!(
            plan.affected_files
                .iter()
                .any(|f| f.contains("doc.txt:secret")),
            "affected={:?}",
            plan.affected_files
        );
        assert_eq!(
            sha256_file(&img_path),
            before_sha,
            "plan must write 0 bytes"
        );

        let applied = ntfs::apply_ntfs(&img_path, offset, old_len, target_len).unwrap();
        assert_eq!(applied.relocated_units, plan.relocated_units);
        if offset > 0 {
            assert_eq!(read_slice(&img_path, 0, offset), prefix_before);
        }

        let shrunk_slice = read_slice(&img_path, offset, target_len);
        verify_ntfs_invariants(&shrunk_slice, expected_sectors, &[0, 1, 2, 3]);

        let mut mem = MemNtfs(shrunk_slice);
        let vol = fs_ntfs::Volume::open(&mut mem, &silent()).unwrap();
        for (p, expected) in [
            ("/Docs/resident.txt", &resident),
            ("/Docs/head.bin", &head),
            ("/Docs/tail_file.bin", &tail),
            ("/Docs/straddle.bin", &straddle),
            ("/Docs/doc.txt", &doc_main),
            ("/Docs/doc.txt:secret", &ads_secret),
            ("/Docs/boundary.bin", &bnd_expected),
        ] {
            let node = vol
                .live
                .iter()
                .find(|n| n.path == p)
                .unwrap_or_else(|| panic!("{label}: missing {p}"));
            assert_eq!(
                vol.live_sha256(&mut mem, node).unwrap(),
                Ok(sha256_bytes(expected)),
                "{label}: SHA-256 mismatch for {p}"
            );
        }
    }
}

/// Build a tiny 512-byte-cluster NTFS image (4096 clusters = 2 MiB) whose `$Bitmap` fills
/// exactly 1 cluster (512 bytes = 4096 bits), so growing to 5120 clusters allocates a 2nd `$Bitmap` cluster.
fn build_512b_cluster_ntfs(clusters: usize) -> (Vec<u8>, Vec<u8>) {
    let cluster_size = 512usize;
    let mft_rec_size = 1024usize;
    let mft_records = 16usize;
    let mft_clusters = (mft_records * mft_rec_size) / cluster_size; // 32 clusters
    let mft_lcn = 16u64;
    let mirr_lcn = 1u64;
    let mut img = vec![0u8; clusters * cluster_size];
    let mut bitmap = vec![0u8; clusters.div_ceil(8)];
    let mark = |bm: &mut [u8], start: u64, count: u64| {
        for c in start..start + count {
            bm[(c / 8) as usize] |= 1u8 << (c % 8);
        }
    };
    mark(&mut bitmap, 0, 1); // boot
    mark(&mut bitmap, mirr_lcn, 8); // $MFTMirr (4096 bytes = 8 clusters: 1..9)
    mark(&mut bitmap, mft_lcn, mft_clusters as u64); // $MFT (16..48)

    let log_lcn = 48u64;
    let log_data = ntfs_fx::rstr_page(500, 100, 4096, 1);
    mark(&mut bitmap, log_lcn, 8);
    img[log_lcn as usize * cluster_size..log_lcn as usize * cluster_size + log_data.len()]
        .copy_from_slice(&log_data);

    let file_lcn = 56u64;
    let file_data = ntfs_fx::pattern(1200, 77);
    let file_clusters = file_data.len().div_ceil(cluster_size) as u64; // 3 clusters
    mark(&mut bitmap, file_lcn, file_clusters);
    img[file_lcn as usize * cluster_size..file_lcn as usize * cluster_size + file_data.len()]
        .copy_from_slice(&file_data);

    let bm_lcn = 60u64;
    let bm_clusters = bitmap.len().div_ceil(cluster_size) as u64;
    mark(&mut bitmap, bm_lcn, bm_clusters);
    img[bm_lcn as usize * cluster_size..bm_lcn as usize * cluster_size + bitmap.len()]
        .copy_from_slice(&bitmap);

    let write_rec = |img: &mut [u8], rec: u64, seq: u16, flags: u16, attrs: &[Vec<u8>]| {
        let mut buf = vec![0u8; mft_rec_size];
        buf[0..4].copy_from_slice(b"FILE");
        buf[0x10..0x12].copy_from_slice(&seq.to_le_bytes());
        buf[0x12..0x14].copy_from_slice(&1u16.to_le_bytes());
        buf[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        buf[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        buf[0x1C..0x20].copy_from_slice(&(mft_rec_size as u32).to_le_bytes());
        let mut pos = 0x38usize;
        for a in attrs {
            buf[pos..pos + a.len()].copy_from_slice(a);
            pos += a.len();
        }
        buf[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        buf[0x18..0x1C].copy_from_slice(&((pos + 8) as u32).to_le_bytes());
        ntfs_fx::write_fixups(&mut buf, 0x30, 0x0020 + rec as u16);
        let off = mft_lcn as usize * cluster_size + rec as usize * mft_rec_size;
        img[off..off + mft_rec_size].copy_from_slice(&buf);
    };

    let t = ntfs_fx::SAMPLE_UNIX_TIME;
    write_rec(
        &mut img,
        0,
        1,
        1,
        &[
            ntfs_fx::attr_resident(0x10, "", 0, 0, &ntfs_fx::std_info_bytes(t, 6)),
            ntfs_fx::attr_resident(
                0x30,
                "",
                0,
                1,
                &ntfs_fx::file_name_bytes(
                    5,
                    5,
                    "$MFT",
                    1,
                    (mft_records * mft_rec_size) as u64,
                    6,
                    t,
                ),
            ),
            ntfs_fx::attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                mft_clusters as u64 - 1,
                0,
                (mft_records * mft_rec_size) as u64,
                (mft_records * mft_rec_size) as u64,
                &[(mft_clusters as u64, Some(mft_lcn))],
            ),
        ],
    );
    write_rec(
        &mut img,
        1,
        1,
        1,
        &[
            ntfs_fx::attr_resident(0x10, "", 0, 0, &ntfs_fx::std_info_bytes(t, 6)),
            ntfs_fx::attr_non_resident(0x80, "", 0, 2, 0, 7, 0, 4096, 4096, &[(8, Some(mirr_lcn))]),
        ],
    );
    write_rec(
        &mut img,
        2,
        2,
        1,
        &[
            ntfs_fx::attr_resident(0x10, "", 0, 0, &ntfs_fx::std_info_bytes(t, 6)),
            ntfs_fx::attr_non_resident(0x80, "", 0, 2, 0, 7, 0, 4096, 4096, &[(8, Some(log_lcn))]),
        ],
    );
    let mut vinfo = vec![0u8; 12];
    vinfo[8] = 3;
    vinfo[9] = 1;
    write_rec(
        &mut img,
        3,
        3,
        1,
        &[
            ntfs_fx::attr_resident(0x10, "", 0, 0, &ntfs_fx::std_info_bytes(t, 6)),
            ntfs_fx::attr_resident(0x60, "", 0, 1, &ntfs_fx::utf16le("SMALL")),
            ntfs_fx::attr_resident(0x70, "", 0, 2, &vinfo),
        ],
    );
    let keep_fn = ntfs_fx::file_name_bytes(5, 5, "keep.bin", 1, file_data.len() as u64, 0x20, t);
    let root_entries = vec![
        ntfs_fx::index_entry(12, 1, &keep_fn, None),
        ntfs_fx::index_last_entry(None),
    ];
    write_rec(
        &mut img,
        5,
        5,
        3,
        &[
            ntfs_fx::attr_resident(0x10, "", 0, 0, &ntfs_fx::std_info_bytes(t, 0x10)),
            ntfs_fx::attr_resident(
                0x30,
                "",
                0,
                1,
                &ntfs_fx::file_name_bytes(5, 5, ".", 1, 0, 0x10, t),
            ),
            ntfs_fx::attr_resident(
                0x90,
                "$I30",
                0,
                2,
                &ntfs_fx::index_root_bytes(&root_entries, false),
            ),
        ],
    );
    write_rec(
        &mut img,
        6,
        6,
        1,
        &[
            ntfs_fx::attr_resident(0x10, "", 0, 0, &ntfs_fx::std_info_bytes(t, 6)),
            ntfs_fx::attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                bm_clusters - 1,
                0,
                bm_clusters * cluster_size as u64,
                bitmap.len() as u64,
                &[(bm_clusters, Some(bm_lcn))],
            ),
        ],
    );
    write_rec(
        &mut img,
        12,
        1,
        1,
        &[
            ntfs_fx::attr_resident(0x10, "", 0, 0, &ntfs_fx::std_info_bytes(t, 0x20)),
            ntfs_fx::attr_resident(0x30, "", 0, 1, &keep_fn),
            ntfs_fx::attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                file_clusters - 1,
                0,
                file_clusters * cluster_size as u64,
                file_data.len() as u64,
                &[(file_clusters, Some(file_lcn))],
            ),
        ],
    );
    for r in 0..4usize {
        let s = mft_lcn as usize * cluster_size + r * mft_rec_size;
        let d = mirr_lcn as usize * cluster_size + r * mft_rec_size;
        img.copy_within(s..s + mft_rec_size, d);
    }

    let mut boot = vec![0u8; 512];
    boot[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    boot[3..11].copy_from_slice(b"NTFS    ");
    boot[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    boot[0x0D] = 1; // 1 sector per cluster = 512-byte clusters
    boot[0x15] = 0xF8;
    boot[0x28..0x30].copy_from_slice(&((clusters as u64) - 1).to_le_bytes());
    boot[0x30..0x38].copy_from_slice(&mft_lcn.to_le_bytes());
    boot[0x38..0x40].copy_from_slice(&mirr_lcn.to_le_bytes());
    boot[0x40] = (-10i8) as u8;
    boot[0x44] = 8; // 8 * 512 = 4096 INDX
    boot[0x48..0x50].copy_from_slice(&0xCAFE_BABEu64.to_le_bytes());
    boot[0x1FE..0x200].copy_from_slice(&0xAA55u16.to_le_bytes());
    img[..512].copy_from_slice(&boot);
    let len = img.len();
    img[len - 512..].copy_from_slice(&boot);
    (img, file_data)
}

#[test]
fn ntfs_grow_byte_and_cluster_boundary_offset_zero_and_nonzero() {
    let dir = tempdir().unwrap();

    // (a) Standard 4 KiB clusters: grow past $Bitmap byte boundary (64 -> 128 bytes).
    let mut b = ntfs_fx::NtfsBuilder::new("GROW");
    let data = ntfs_fx::pattern(10_000, 9);
    b.add_non_resident_file(5, "data.bin", &data, 2);
    let raw = b.finish();
    let old_len = raw.len() as u64;
    let new_len = 1024u64 * ntfs_fx::CLUSTER_SIZE as u64;

    for (label, img, offset) in [
        ("raw", raw.clone(), 0u64),
        ("mbr", ntfs_fx::wrap_mbr(&raw), 2048u64 * 512),
    ] {
        let p = dir.path().join(format!("ntfs-grow-{label}.img"));
        fs::write(&p, &img).unwrap();
        let plan = ntfs::apply_ntfs(&p, offset, old_len, new_len).unwrap();
        assert_eq!(plan.direction, "grow");
        let grown = read_slice(&p, offset, new_len);
        verify_ntfs_invariants(&grown, (new_len / 512) - 1, &[0, 1, 2, 3]);
        let mut mem = MemNtfs(grown);
        let vol = fs_ntfs::Volume::open(&mut mem, &silent()).unwrap();
        let node = vol.live.iter().find(|n| n.path == "/data.bin").unwrap();
        assert_eq!(
            vol.live_sha256(&mut mem, node).unwrap(),
            Ok(sha256_bytes(&data))
        );
    }

    // (b) 512-byte clusters: grow past $Bitmap cluster boundary (1 -> 2 clusters, 512 -> 640 bytes).
    let (small_raw, keep_data) = build_512b_cluster_ntfs(4096);
    let p = dir.path().join("ntfs-grow-bm-cluster.img");
    fs::write(&p, &small_raw).unwrap();
    let old_small = small_raw.len() as u64;
    let new_small = 5120u64 * 512;
    let plan = ntfs::apply_ntfs(&p, 0, old_small, new_small).unwrap();
    assert_eq!(plan.direction, "grow");
    let grown = read_slice(&p, 0, new_small);
    verify_ntfs_invariants(&grown, 5119, &[0]);
    let mut mem = MemNtfs(grown);
    let vol = fs_ntfs::Volume::open(&mut mem, &silent()).unwrap();
    let bm_stream = vol
        .records
        .get(&6)
        .unwrap()
        .data_streams()
        .into_iter()
        .find(|s| s.name.is_empty())
        .unwrap();
    assert_eq!(bm_stream.data_size, 640);
    assert_eq!(bm_stream.runs.iter().map(|r| r.length).sum::<u64>(), 2);
    let node = vol.live.iter().find(|n| n.path == "/keep.bin").unwrap();
    assert_eq!(
        vol.live_sha256(&mut mem, node).unwrap(),
        Ok(sha256_bytes(&keep_data))
    );
}

#[test]
fn ntfs_honest_refusals_write_zero_bytes() {
    let dir = tempdir().unwrap();

    // 1. BitLocker -> ENCRYPTED_FILESYSTEM
    let bl = dir.path().join("bitlocker.img");
    fs::write(&bl, ntfs_fx::bitlocker_image()).unwrap();
    let before = sha256_file(&bl);
    let err = ntfs::apply_ntfs(&bl, 0, 64 * 1024, 32 * 1024).unwrap_err();
    assert!(err.to_string().contains("ENCRYPTED_FILESYSTEM"), "{err}");
    assert_eq!(sha256_file(&bl), before);

    // 2. Dirty $Volume -> DIRTY_FILESYSTEM
    let mut b_dirty = ntfs_fx::NtfsBuilder::new("DIRTY");
    b_dirty.set_dirty(true);
    let dirty_raw = b_dirty.finish();
    let dp = dir.path().join("dirty.img");
    fs::write(&dp, &dirty_raw).unwrap();
    let before = sha256_file(&dp);
    let err =
        ntfs::apply_ntfs(&dp, 0, dirty_raw.len() as u64, dirty_raw.len() as u64 / 2).unwrap_err();
    assert!(err.to_string().contains("DIRTY_FILESYSTEM"), "{err}");
    assert_eq!(sha256_file(&dp), before);

    // 3. $MFT in tail -> NTFS_FIXED_METADATA_IN_TAIL
    let mut b_mft = ntfs_fx::NtfsBuilder::with_layout("MFT_TAIL", 128, 64, true);
    b_mft.add_resident_file(5, "x.txt", b"hi");
    let mft_raw = b_mft.finish();
    let mp = dir.path().join("mft-tail.img");
    fs::write(&mp, &mft_raw).unwrap();
    let before = sha256_file(&mp);
    // Fragmented $MFT second half starts at LCN 40; shrinking to 32 clusters hits $MFT!
    let err = ntfs::apply_ntfs(
        &mp,
        0,
        mft_raw.len() as u64,
        32 * ntfs_fx::CLUSTER_SIZE as u64,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("NTFS_FIXED_METADATA_IN_TAIL"),
        "{err}"
    );
    assert_eq!(sha256_file(&mp), before);

    // 4. INSUFFICIENT_SPACE (all fixed metadata in head; tail allocated clusters exceed free head clusters)
    let mut b_full = ntfs_fx::NtfsBuilder::with_layout("FULL", 256, 64, false);
    // Reserve 20..64 and 69..128 so finish() places $LogFile at 64..68 and $Bitmap at 68, leaving 0 free head clusters.
    b_full.mark_range(20, 44, true);
    b_full.mark_range(69, 59, true);
    let big = ntfs_fx::pattern(16 * ntfs_fx::CLUSTER_SIZE, 88);
    let big_lcn = 180u64;
    b_full.mark_range(big_lcn, 16, true);
    for i in 0..16usize {
        b_full.write_cluster(
            big_lcn + i as u64,
            &big[i * ntfs_fx::CLUSTER_SIZE..(i + 1) * ntfs_fx::CLUSTER_SIZE],
        );
    }
    let big_rec = b_full.next_rec();
    let big_fn = ntfs_fx::file_name_bytes(
        5,
        5,
        "big.bin",
        1,
        big.len() as u64,
        0x20,
        ntfs_fx::SAMPLE_UNIX_TIME,
    );
    b_full.write_mft_record(
        big_rec,
        1,
        0x0001,
        None,
        240,
        &[
            ntfs_fx::attr_resident(
                0x10,
                "",
                0,
                0,
                &ntfs_fx::std_info_bytes(ntfs_fx::SAMPLE_UNIX_TIME, 0x20),
            ),
            ntfs_fx::attr_resident(0x30, "", 0, 1, &big_fn),
            ntfs_fx::attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                15,
                0,
                big.len() as u64,
                big.len() as u64,
                &[(16, Some(big_lcn))],
            ),
        ],
    );
    b_full.add_dir_indx_entry(5, big_rec, 1, big_fn);
    let full_raw = b_full.finish();
    let fp = dir.path().join("ntfs-full.img");
    fs::write(&fp, &full_raw).unwrap();
    let before = sha256_file(&fp);
    let err = ntfs::apply_ntfs(
        &fp,
        0,
        full_raw.len() as u64,
        128 * ntfs_fx::CLUSTER_SIZE as u64,
    )
    .unwrap_err();
    assert!(err.to_string().contains("INSUFFICIENT_SPACE"), "{err}");
    assert_eq!(sha256_file(&fp), before);

    // 5. Modified MFT record lacking slack bytes for expanded runlist -> NTFS_FIXED_METADATA_IN_TAIL
    let mut b_slack = ntfs_fx::NtfsBuilder::with_layout("NOSLACK", 256, 64, false);
    // Leave only three non-contiguous 1-cluster free holes (71, 73, and 75) in head below 127 so a
    // 3-cluster contiguous tail run splits into three runs (10 bytes -> 16 bytes, +8 over original 8).
    // finish() places $LogFile at 64..68, root INDX at 68, and $Bitmap at 69.
    b_slack.mark_range(20, 44, true);
    b_slack.mark_range(70, 1, true);
    b_slack.mark_range(72, 1, true);
    b_slack.mark_range(74, 1, true);
    b_slack.mark_range(76, 51, true);
    let tight_lcn = 180u64;
    b_slack.mark_range(tight_lcn, 3, true);
    let tight_rec = b_slack.next_rec();
    let tight_fn = ntfs_fx::file_name_bytes(
        5,
        5,
        "tight.bin",
        1,
        (3 * ntfs_fx::CLUSTER_SIZE) as u64,
        0x20,
        ntfs_fx::SAMPLE_UNIX_TIME,
    );
    let a_si = ntfs_fx::attr_resident(
        0x10,
        "",
        0,
        0,
        &ntfs_fx::std_info_bytes(ntfs_fx::SAMPLE_UNIX_TIME, 0x20),
    );
    let a_fn = ntfs_fx::attr_resident(0x30, "", 0, 1, &tight_fn);
    let a_nr = ntfs_fx::attr_non_resident(
        0x80,
        "",
        0,
        2,
        0,
        2,
        0,
        (3 * ntfs_fx::CLUSTER_SIZE) as u64,
        (3 * ntfs_fx::CLUSTER_SIZE) as u64,
        &[(3, Some(tight_lcn))],
    );
    // Fill remaining MFT record bytes up to 1024 - 8 (leaving 0 slack bytes!).
    let used_so_far = 0x38 + a_si.len() + a_fn.len() + a_nr.len();
    let pad_total = 1024 - 8 - used_so_far;
    let pad_val_len = pad_total - 0x20; // 0x18 header + 6 UTF-16LE bytes ("pad"), padded to 8 = 0x20
    let a_pad = ntfs_fx::attr_resident(0x80, "pad", 0, 3, &vec![0x42u8; pad_val_len]);
    assert_eq!(used_so_far + a_pad.len() + 8, 1024);
    b_slack.write_mft_record(tight_rec, 1, 0x0001, None, 240, &[a_si, a_fn, a_nr, a_pad]);
    b_slack.add_dir_indx_entry(5, tight_rec, 1, tight_fn);
    let slack_raw = b_slack.finish();
    let sp = dir.path().join("ntfs-noslack.img");
    fs::write(&sp, &slack_raw).unwrap();
    let before = sha256_file(&sp);
    let err = ntfs::apply_ntfs(
        &sp,
        0,
        slack_raw.len() as u64,
        128 * ntfs_fx::CLUSTER_SIZE as u64,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("NTFS_FIXED_METADATA_IN_TAIL"),
        "{err}"
    );
    assert_eq!(sha256_file(&sp), before);
}

#[test]
fn ntfs_and_hfs_noop_and_tail_bitmap_relocation() {
    let dir = tempdir().unwrap();

    // No-op NTFS & HFS+
    let ntfs_raw = ntfs_fx::NtfsBuilder::new("NOOP").finish();
    let np = dir.path().join("ntfs-noop.img");
    fs::write(&np, &ntfs_raw).unwrap();
    let before = sha256_file(&np);
    let p = ntfs::apply_ntfs(&np, 0, ntfs_raw.len() as u64, ntfs_raw.len() as u64).unwrap();
    assert_eq!(p.direction, "noop");
    assert_eq!(p.relocated_units, 0);
    assert_eq!(sha256_file(&np), before);

    let hfs_fx = build_hfs_tail_image(false, false, false, false);
    let hp = dir.path().join("hfs-noop.img");
    fs::write(&hp, &hfs_fx.bytes).unwrap();
    let before = sha256_file(&hp);
    let p = hfs::apply_hfs(&hp, 0, hfs_fx.bytes.len() as u64, hfs_fx.bytes.len() as u64).unwrap();
    assert_eq!(p.direction, "noop");
    assert_eq!(p.relocated_units, 0);
    assert_eq!(sha256_file(&hp), before);

    // NTFS tail-placed $Bitmap relocation (move $Bitmap cluster into tail LCN 400 before shrinking to 256).
    let mut b = ntfs_fx::NtfsBuilder::with_layout("TAILBM", 512, 64, false);
    let data = ntfs_fx::pattern(8192, 17);
    b.add_non_resident_file(5, "ok.bin", &data, 1);
    let mut raw = b.finish();
    // Relocate record 6's $Bitmap cluster manually to LCN 400 in raw image.
    let mft_base = ntfs_fx::MFT_START_LCN as usize * ntfs_fx::CLUSTER_SIZE;
    let rec6_off = mft_base + 6 * ntfs_fx::MFT_REC_SIZE;
    let mut rec6 = raw[rec6_off..rec6_off + ntfs_fx::MFT_REC_SIZE].to_vec();
    nmft::apply_fixups(&mut rec6, NL::REC_USA_OFFSET, NL::REC_USA_COUNT).unwrap();
    let used = u32::from_le_bytes(rec6[0x18..0x1C].try_into().unwrap()) as usize;
    let mut pos = u16::from_le_bytes(rec6[0x14..0x16].try_into().unwrap()) as usize;
    let mut old_bm_lcn = 0u64;
    while pos + 8 <= used {
        let atype = u32::from_le_bytes(rec6[pos..pos + 4].try_into().unwrap());
        if atype == NL::ATTR_END {
            break;
        }
        let alen = u32::from_le_bytes(rec6[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if atype == NL::AT_DATA {
            let run_off =
                u16::from_le_bytes(rec6[pos + 0x20..pos + 0x22].try_into().unwrap()) as usize;
            let decoded = nruns::decode(&rec6[pos + run_off..pos + alen], 0, 16).unwrap();
            old_bm_lcn = decoded[0].lcn.unwrap();
            let enc = ntfs_fx::encode_runs(&[(1, Some(400))]);
            rec6[pos + run_off..pos + alen].fill(0);
            rec6[pos + run_off..pos + run_off + enc.len()].copy_from_slice(&enc);
        }
        pos += alen;
    }
    let cs = ntfs_fx::CLUSTER_SIZE;
    let old_bm_slice = raw[old_bm_lcn as usize * cs..(old_bm_lcn as usize + 1) * cs].to_vec();
    raw[400 * cs..401 * cs].copy_from_slice(&old_bm_slice);
    // Clear old_bm_lcn bit and set bit 400 in the moved bitmap copy.
    raw[400 * cs + (old_bm_lcn / 8) as usize] &= !(1u8 << (old_bm_lcn % 8));
    raw[400 * cs + (400 / 8)] |= 1u8 << (400 % 8);
    nmft::reseal_fixups(&mut rec6, NL::REC_USA_OFFSET, NL::REC_USA_COUNT).unwrap();
    raw[rec6_off..rec6_off + ntfs_fx::MFT_REC_SIZE].copy_from_slice(&rec6);

    let tp = dir.path().join("ntfs-tail-bm.img");
    fs::write(&tp, &raw).unwrap();
    let new_len = 256u64 * cs as u64;
    let plan = ntfs::apply_ntfs(&tp, 0, raw.len() as u64, new_len).unwrap();
    assert_eq!(plan.direction, "shrink");
    assert!(plan.affected_files.iter().any(|f| f == "/$Bitmap"));
    let shrunk = read_slice(&tp, 0, new_len);
    verify_ntfs_invariants(&shrunk, (new_len / 512) - 1, &[0, 1, 2, 3]);
    let mut mem = MemNtfs(shrunk);
    let vol = fs_ntfs::Volume::open(&mut mem, &silent()).unwrap();
    let node = vol.live.iter().find(|n| n.path == "/ok.bin").unwrap();
    assert_eq!(
        vol.live_sha256(&mut mem, node).unwrap(),
        Ok(sha256_bytes(&data))
    );
}

// ===========================================================================
// HFS+ / HFSX Test Builders & Verification Helpers
// ===========================================================================
fn put_be16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}
fn put_be32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}
fn put_be64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_be_bytes());
}
fn set_hfs_bit(bm: &mut [u8], blk: u32) {
    bm[(blk / 8) as usize] |= 1u8 << (7 - (blk % 8));
}
fn encode_hfs_fork(b: &mut [u8], at: usize, bs: u32, logical_size: u64, extents: &[(u32, u32)]) {
    let total_blocks: u32 = extents
        .iter()
        .map(|&(_, c)| c)
        .sum::<u32>()
        .max(logical_size.div_ceil(u64::from(bs)) as u32);
    put_be64(b, at, logical_size);
    put_be32(b, at + 8, bs);
    put_be32(b, at + 12, total_blocks);
    for (i, &(s, c)) in extents.iter().take(8).enumerate() {
        put_be32(b, at + 16 + i * 8, s);
        put_be32(b, at + 20 + i * 8, c);
    }
}
fn hfs_btree_node(kind: i8, height: u8, flink: u32, records: &[Vec<u8>], nsize: usize) -> Vec<u8> {
    let mut buf = vec![0u8; nsize];
    put_be32(&mut buf, 0, flink);
    buf[8] = kind as u8;
    buf[9] = height;
    put_be16(&mut buf, 10, records.len() as u16);
    let mut off = 14usize;
    for (i, rec) in records.iter().enumerate() {
        put_be16(&mut buf, nsize - 2 * (i + 1), off as u16);
        buf[off..off + rec.len()].copy_from_slice(rec);
        off += rec.len();
    }
    put_be16(&mut buf, nsize - 2 * (records.len() + 1), off as u16);
    buf
}
fn hfs_bt_hdr(
    depth: u16,
    root: u32,
    leaf_recs: u32,
    first_leaf: u32,
    nsize: u16,
    total: u32,
    cmp: u8,
) -> Vec<u8> {
    let mut r = vec![0u8; 106];
    put_be16(&mut r, 0x00, depth);
    put_be32(&mut r, 0x02, root);
    put_be32(&mut r, 0x06, leaf_recs);
    put_be32(&mut r, 0x0A, first_leaf);
    put_be32(&mut r, 0x0E, first_leaf);
    put_be16(&mut r, 0x12, nsize);
    put_be16(&mut r, 0x14, 516);
    put_be32(&mut r, 0x16, total);
    r[0x25] = cmp;
    put_be32(&mut r, 0x26, 2);
    r
}
fn hfs_cat_key(parent_id: u32, name: &str) -> Vec<u8> {
    let mut name_b = Vec::new();
    for u in name.encode_utf16() {
        name_b.extend_from_slice(&u.to_be_bytes());
    }
    let key_len = 6 + name_b.len() as u16;
    let mut k = Vec::with_capacity(2 + key_len as usize);
    k.extend_from_slice(&key_len.to_be_bytes());
    k.extend_from_slice(&parent_id.to_be_bytes());
    k.extend_from_slice(&((name_b.len() / 2) as u16).to_be_bytes());
    k.extend_from_slice(&name_b);
    k
}
fn hfs_folder_rec(parent_id: u32, name: &str, folder_id: u32) -> Vec<u8> {
    let mut rec = hfs_cat_key(parent_id, name);
    let mut d = vec![0u8; 88];
    put_be16(&mut d, 0, 1);
    put_be32(&mut d, 8, folder_id);
    rec.extend_from_slice(&d);
    rec
}
#[allow(clippy::too_many_arguments)]
fn hfs_file_rec(
    parent_id: u32,
    name: &str,
    file_id: u32,
    bs: u32,
    data_size: u64,
    data_exts: &[(u32, u32)],
    rsrc_size: u64,
    rsrc_exts: &[(u32, u32)],
) -> Vec<u8> {
    let mut rec = hfs_cat_key(parent_id, name);
    let mut d = vec![0u8; 248];
    put_be16(&mut d, 0, 2);
    put_be32(&mut d, 8, file_id);
    encode_hfs_fork(&mut d, 0x58, bs, data_size, data_exts);
    encode_hfs_fork(&mut d, 0xA8, bs, rsrc_size, rsrc_exts);
    rec.extend_from_slice(&d);
    rec
}
fn hfs_ext_rec(file_id: u32, fork_type: u8, start_block: u32, overflow: &[(u32, u32)]) -> Vec<u8> {
    let mut r = vec![0u8; 12 + 64];
    put_be16(&mut r, 0, 10);
    r[2] = fork_type;
    put_be32(&mut r, 4, file_id);
    put_be32(&mut r, 8, start_block);
    for (i, &(s, c)) in overflow.iter().take(8).enumerate() {
        put_be32(&mut r, 12 + i * 8, s);
        put_be32(&mut r, 16 + i * 8, c);
    }
    r
}
fn hfs_checksum(bytes: &[u8]) -> u32 {
    let mut cksum: u32 = 0;
    for &b in bytes {
        cksum = (cksum << 8) ^ cksum.wrapping_add(u32::from(b));
    }
    !cksum
}

struct HfsTailFixture {
    bytes: Vec<u8>,
    head_data: Vec<u8>,
    tail_data: Vec<u8>,
    rsrc_main: Vec<u8>,
    rsrc_body: Vec<u8>,
    straddle_ov: Vec<u8>,
    straddle_bnd: Vec<u8>,
}

fn build_hfs_tail_image(
    hfsx: bool,
    dirty_journal: bool,
    cat_in_tail: bool,
    fill_head: bool,
) -> HfsTailFixture {
    let bs = 4096usize;
    let total_blocks = 128u32;
    let mut img = vec![0u8; total_blocks as usize * bs];
    let mut bm = vec![0u8; bs];
    set_hfs_bit(&mut bm, 0);
    set_hfs_bit(&mut bm, 1); // alloc bitmap
    set_hfs_bit(&mut bm, 2);
    set_hfs_bit(&mut bm, 3); // extents overflow (2 blocks)
    let cat_start = if cat_in_tail { 100u32 } else { 4u32 };
    set_hfs_bit(&mut bm, cat_start);
    set_hfs_bit(&mut bm, cat_start + 1);
    set_hfs_bit(&mut bm, 6); // JIB
    for b in 7..15 {
        set_hfs_bit(&mut bm, b); // journal
    }
    set_hfs_bit(&mut bm, 127); // alt VH

    // Head file at block 16.
    let head_data = ntfs_fx::pattern(3000, 1);
    img[16 * bs..16 * bs + head_data.len()].copy_from_slice(&head_data);
    set_hfs_bit(&mut bm, 16);

    // Tail user data fork at blocks 96..100 (75%..78%).
    let tail_data = ntfs_fx::pattern(4 * bs - 77, 2);
    for i in 0..4usize {
        let lo = i * bs;
        let hi = (lo + bs).min(tail_data.len());
        img[(96 + i) * bs..(96 + i) * bs + (hi - lo)].copy_from_slice(&tail_data[lo..hi]);
        set_hfs_bit(&mut bm, 96 + i as u32);
    }

    // File with head data fork (block 17) + tail resource fork (blocks 104..107).
    let rsrc_main = ntfs_fx::pattern(500, 3);
    img[17 * bs..17 * bs + rsrc_main.len()].copy_from_slice(&rsrc_main);
    set_hfs_bit(&mut bm, 17);
    let rsrc_body = ntfs_fx::pattern(3 * bs - 19, 4);
    for i in 0..3usize {
        let lo = i * bs;
        let hi = (lo + bs).min(rsrc_body.len());
        img[(104 + i) * bs..(104 + i) * bs + (hi - lo)].copy_from_slice(&rsrc_body[lo..hi]);
        set_hfs_bit(&mut bm, 104 + i as u32);
    }

    // Straddling fragmented file across 8 inline + 2 overflow extents (head + tail 110..119).
    let ov_blocks: [u32; 10] = [18, 20, 22, 24, 26, 28, 30, 32, 110, 112];
    let mut straddle_ov = Vec::new();
    for (i, &blk) in ov_blocks.iter().enumerate() {
        let chunk = ntfs_fx::pattern(bs, 50 + i as u8);
        img[blk as usize * bs..(blk as usize + 1) * bs].copy_from_slice(&chunk);
        set_hfs_bit(&mut bm, blk);
        straddle_ov.extend_from_slice(&chunk);
    }

    // Contiguous extent straddling the exact shrink boundary (blocks 61..65 when target = 64, usable = 63).
    let straddle_bnd = ntfs_fx::pattern(4 * bs, 99);
    for i in 0..4usize {
        img[(61 + i) * bs..(62 + i) * bs].copy_from_slice(&straddle_bnd[i * bs..(i + 1) * bs]);
        set_hfs_bit(&mut bm, 61 + i as u32);
    }

    if fill_head {
        // Fill almost all head blocks so relocating tail fails with INSUFFICIENT_SPACE.
        for b in 33..61 {
            set_hfs_bit(&mut bm, b);
        }
        for b in [19u32, 21, 23, 25, 27, 29, 31] {
            set_hfs_bit(&mut bm, b);
        }
    }

    img[bs..2 * bs].copy_from_slice(&bm);

    // Extents Overflow B-tree (blocks 2, 3).
    let ext_hdr = hfs_btree_node(1, 0, 0, &[hfs_bt_hdr(1, 1, 1, 1, bs as u16, 2, 0xBC)], bs);
    let ext_leaf = hfs_btree_node(
        -1,
        1,
        0,
        &[hfs_ext_rec(23, 0, 8, &[(110, 1), (112, 1)])],
        bs,
    );
    img[2 * bs..3 * bs].copy_from_slice(&ext_hdr);
    img[3 * bs..4 * bs].copy_from_slice(&ext_leaf);

    // Catalog B-tree.
    let cmp = if hfsx { 0xBC } else { 0xCF };
    let mut recs = vec![
        hfs_folder_rec(1, "ResizeMac", 2),
        hfs_folder_rec(2, "docs", 16),
        hfs_file_rec(
            16,
            "head.txt",
            20,
            bs as u32,
            head_data.len() as u64,
            &[(16, 1)],
            0,
            &[],
        ),
        hfs_file_rec(
            16,
            "tail_data.bin",
            21,
            bs as u32,
            tail_data.len() as u64,
            &[(96, 4)],
            0,
            &[],
        ),
        hfs_file_rec(
            16,
            "tail_rsrc.dat",
            22,
            bs as u32,
            rsrc_main.len() as u64,
            &[(17, 1)],
            rsrc_body.len() as u64,
            &[(104, 3)],
        ),
        hfs_file_rec(
            16,
            "straddle_ov.bin",
            23,
            bs as u32,
            straddle_ov.len() as u64,
            &ov_blocks[..8].iter().map(|&b| (b, 1)).collect::<Vec<_>>(),
            0,
            &[],
        ),
        hfs_file_rec(
            16,
            "straddle_bnd.bin",
            24,
            bs as u32,
            straddle_bnd.len() as u64,
            &[(61, 4)],
            0,
            &[],
        ),
    ];
    if hfsx {
        recs.push(hfs_file_rec(
            16,
            "Head.txt",
            25,
            bs as u32,
            head_data.len() as u64,
            &[(16, 1)],
            0,
            &[],
        ));
    }
    let cat_hdr = hfs_btree_node(
        1,
        0,
        0,
        &[hfs_bt_hdr(1, 1, recs.len() as u32, 1, bs as u16, 2, cmp)],
        bs,
    );
    let cat_leaf = hfs_btree_node(-1, 1, 0, &recs, bs);
    img[cat_start as usize * bs..(cat_start as usize + 1) * bs].copy_from_slice(&cat_hdr);
    img[(cat_start as usize + 1) * bs..(cat_start as usize + 2) * bs].copy_from_slice(&cat_leaf);

    // Journal (block 6 = JIB, blocks 7..15 = 32 KiB journal buffer).
    let j_off = 7u64 * bs as u64;
    let j_size = 8u64 * bs as u64;
    put_be32(&mut img, 6 * bs, 1); // in-fs
    put_be64(&mut img, 6 * bs + 0x24, j_off);
    put_be64(&mut img, 6 * bs + 0x2C, j_size);
    let mut jhdr = vec![0u8; 48];
    put_be32(&mut jhdr, 0x00, 0x4A4E_4C78);
    put_be32(&mut jhdr, 0x04, 0x1234_5678);
    put_be64(&mut jhdr, 0x08, 512);
    put_be64(&mut jhdr, 0x10, if dirty_journal { 1024 } else { 512 });
    put_be64(&mut jhdr, 0x18, j_size);
    put_be32(&mut jhdr, 0x20, 512);
    put_be32(&mut jhdr, 0x28, 512);
    let cs = hfs_checksum(&jhdr);
    put_be32(&mut jhdr, 0x24, cs);
    img[j_off as usize..j_off as usize + 48].copy_from_slice(&jhdr);

    // Volume Header (primary + alternate).
    let mut vh = vec![0u8; 512];
    if hfsx {
        put_be16(&mut vh, 0, 0x4858);
        put_be16(&mut vh, 2, 5);
    } else {
        put_be16(&mut vh, 0, 0x482B);
        put_be16(&mut vh, 2, 4);
    }
    put_be32(&mut vh, 4, (1u32 << 8) | (1u32 << 13));
    put_be32(&mut vh, 0x0C, 6);
    put_be32(&mut vh, 0x28, bs as u32);
    put_be32(&mut vh, 0x2C, total_blocks);
    put_be32(&mut vh, 0x30, 80);
    encode_hfs_fork(&mut vh, 0x70, bs as u32, bs as u64, &[(1, 1)]);
    encode_hfs_fork(&mut vh, 0xC0, bs as u32, (2 * bs) as u64, &[(2, 2)]);
    encode_hfs_fork(
        &mut vh,
        0x110,
        bs as u32,
        (2 * bs) as u64,
        &[(cat_start, 2)],
    );
    img[1024..1024 + 512].copy_from_slice(&vh);
    let len = img.len();
    img[len - 1024..len - 1024 + 512].copy_from_slice(&vh);

    HfsTailFixture {
        bytes: img,
        head_data,
        tail_data,
        rsrc_main,
        rsrc_body,
        straddle_ov,
        straddle_bnd,
    }
}

fn read_hfs_fork(slice: &[u8], bs: u32, extents: &[(u32, u32)], size: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(size as usize);
    let bs_u = bs as usize;
    for &(s, c) in extents {
        for i in 0..c as usize {
            let off = (s as usize + i) * bs_u;
            let take = (size as usize - out.len()).min(bs_u);
            if take == 0 {
                return out;
            }
            out.extend_from_slice(&slice[off..off + take]);
        }
    }
    out
}

fn verify_hfs_invariants(slice: &[u8], expected_total_blocks: u32) {
    let pri = &slice[1024..1024 + 512];
    let alt = &slice[slice.len() - 1024..slice.len() - 1024 + 512];
    assert_eq!(pri, alt, "alternate VH at end-1024 must match primary VH");
    let vh = mac_hfs::VolumeHeader::parse(pri, 0, slice.len() as u64, "primary").unwrap();
    assert_eq!(vh.total_blocks, expected_total_blocks);

    let mut mem = MemMac(slice.to_vec());
    let vol = mac_hfs::volume::Volume::open(&mut mem, &silent()).unwrap();
    let (alloc_exts, ok) = vol.extents.resolve(
        HL::CNID_ALLOCATION_FILE,
        HL::FORK_TYPE_DATA,
        &vh.allocation_file,
    );
    assert!(ok);
    let bm = mac_hfs::AllocationBitmap::read(&mut mem, &vh, &alloc_exts).unwrap();
    let mut free_cnt = 0u32;
    for b in 0..expected_total_blocks {
        if !bm.is_allocated(b) {
            free_cnt += 1;
        }
    }
    assert_eq!(vh.free_blocks, free_cnt, "VH freeBlocks must match bitmap");

    let tail_reserved = 1024u64.div_ceil(u64::from(vh.block_size)) as u32;
    let usable = expected_total_blocks - tail_reserved;
    for b in usable..expected_total_blocks {
        assert!(
            bm.is_allocated(b),
            "alternate VH block {b} must stay allocated"
        );
    }

    // Check every file fork (data + resource) stays strictly below `usable`.
    for f in &vol.catalog.files {
        for (ftype, fork) in [
            (HL::FORK_TYPE_DATA, &f.data_fork),
            (HL::FORK_TYPE_RESOURCE, &f.resource_fork),
        ] {
            if fork.is_empty() {
                continue;
            }
            let (exts, ok) = vol.extents.resolve(f.file_id, ftype, fork);
            assert!(ok, "incomplete fork for {}", f.name);
            for &(s, c) in &exts {
                assert!(
                    s + c <= usable,
                    "file {} fork {ftype} extent ({s}, {c}) exceeds usable limit {usable}",
                    f.name
                );
                for b in s..s + c {
                    assert!(
                        bm.is_allocated(b),
                        "block {b} of {} not marked allocated",
                        f.name
                    );
                }
            }
        }
    }
}

#[test]
fn hfs_plus_and_hfsx_tail_occupied_shrink_offset_zero_and_nonzero() {
    let dir = tempdir().unwrap();
    for hfsx in [false, true] {
        let fx = build_hfs_tail_image(hfsx, false, false, false);
        let old_len = fx.bytes.len() as u64;
        let target_len = 64u64 * 4096;
        let tag = if hfsx { "hfsx" } else { "hfsplus" };

        for (olabel, offset) in [("off0", 0u64), ("off1m", 2048u64 * 512)] {
            let p = dir.path().join(format!("{tag}-shrink-{olabel}.img"));
            let mut full = vec![0xAAu8; offset as usize];
            full.extend_from_slice(&fx.bytes);
            fs::write(&p, &full).unwrap();
            let before_sha = sha256_file(&p);
            let prefix_before = read_slice(&p, 0, offset);

            let plan = hfs::plan_hfs(&p, offset, old_len, target_len).unwrap();
            assert_eq!(plan.direction, "shrink");
            assert_eq!(plan.filesystem, if hfsx { "hfsx" } else { "hfs+" });
            assert!(plan.relocated_units >= 11, "plan={plan:?}");
            assert!(
                plan.affected_files
                    .iter()
                    .any(|f| f.contains("tail_rsrc.dat.rsrc")),
                "affected={:?}",
                plan.affected_files
            );
            assert_eq!(sha256_file(&p), before_sha, "plan must write 0 bytes");

            let applied = hfs::apply_hfs(&p, offset, old_len, target_len).unwrap();
            assert_eq!(applied.relocated_units, plan.relocated_units);
            if offset > 0 {
                assert_eq!(read_slice(&p, 0, offset), prefix_before);
            }

            let shrunk = read_slice(&p, offset, target_len);
            verify_hfs_invariants(&shrunk, 64);

            let mut mem = MemMac(shrunk.clone());
            let vol = mac_hfs::volume::Volume::open(&mut mem, &silent()).unwrap();
            let live = vol.live_tree(&mut mem).unwrap();
            for (path, expected) in [
                ("/docs/head.txt", &fx.head_data),
                ("/docs/tail_data.bin", &fx.tail_data),
                ("/docs/tail_rsrc.dat", &fx.rsrc_main),
                ("/docs/straddle_ov.bin", &fx.straddle_ov),
                ("/docs/straddle_bnd.bin", &fx.straddle_bnd),
            ] {
                let entry = live
                    .iter()
                    .find(|e| e.path == path)
                    .unwrap_or_else(|| panic!("{tag}/{olabel}: missing {path}"));
                assert_eq!(
                    entry.sha256.as_deref(),
                    Some(sha256_bytes(expected).as_str()),
                    "{tag}/{olabel}: SHA-256 mismatch for {path}"
                );
            }
            if hfsx {
                assert!(live.iter().any(|e| e.path == "/docs/Head.txt"));
            }
            // Verify resource fork bytes verbatim!
            let rf = vol
                .catalog
                .files
                .iter()
                .find(|f| f.name == "tail_rsrc.dat")
                .unwrap();
            let (r_exts, r_ok) =
                vol.extents
                    .resolve(rf.file_id, HL::FORK_TYPE_RESOURCE, &rf.resource_fork);
            assert!(r_ok);
            let r_bytes = read_hfs_fork(&shrunk, 4096, &r_exts, rf.resource_fork.logical_size);
            assert_eq!(sha256_bytes(&r_bytes), sha256_bytes(&fx.rsrc_body));
        }
    }
}

/// Build a 512-byte-block HFS+ image (4096 blocks = 2 MiB) whose Allocation File fills exactly
/// 1 block (512 bytes = 4096 bits), so growing to 5120 blocks allocates a 2nd Allocation File block.
fn build_512b_block_hfs(total_blocks: u32) -> (Vec<u8>, Vec<u8>) {
    let bs = 512usize;
    let mut img = vec![0u8; total_blocks as usize * bs];
    let mut bm = vec![0u8; (total_blocks as usize).div_ceil(8)];
    for b in [
        0u32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
    ] {
        set_hfs_bit(&mut bm, b);
    }
    set_hfs_bit(&mut bm, total_blocks - 2);
    set_hfs_bit(&mut bm, total_blocks - 1);

    let file_data = ntfs_fx::pattern(1500, 61);
    let file_blocks = file_data.len().div_ceil(bs) as u32; // 3 blocks: 30..33
    for i in 0..file_blocks {
        set_hfs_bit(&mut bm, 30 + i);
    }
    img[30 * bs..30 * bs + file_data.len()].copy_from_slice(&file_data);

    // Allocation file at block 4 (512 bytes = 1 block).
    img[4 * bs..4 * bs + bm.len()].copy_from_slice(&bm);

    // Extents Overflow B-tree at blocks 8..10 (node size 512).
    let ext_hdr = hfs_btree_node(1, 0, 0, &[hfs_bt_hdr(0, 0, 0, 0, 512, 2, 0xBC)], 512);
    img[8 * bs..9 * bs].copy_from_slice(&ext_hdr);

    // Catalog B-tree at blocks 10..12 (node size 512).
    let recs = vec![
        hfs_folder_rec(1, "SmallHfs", 2),
        hfs_file_rec(
            2,
            "keep.bin",
            20,
            512,
            file_data.len() as u64,
            &[(30, file_blocks)],
            0,
            &[],
        ),
    ];
    let cat_hdr = hfs_btree_node(1, 0, 0, &[hfs_bt_hdr(1, 1, 2, 1, 512, 2, 0xCF)], 512);
    let cat_leaf = hfs_btree_node(-1, 1, 0, &recs, 512);
    img[10 * bs..11 * bs].copy_from_slice(&cat_hdr);
    img[11 * bs..12 * bs].copy_from_slice(&cat_leaf);

    // Primary VH at +1024 (block 2) and Alternate VH at end - 1024 (block total_blocks - 2).
    let mut vh = vec![0u8; 512];
    put_be16(&mut vh, 0, 0x482B);
    put_be16(&mut vh, 2, 4);
    put_be32(&mut vh, 4, 1 << 8);
    put_be32(&mut vh, 0x28, 512);
    put_be32(&mut vh, 0x2C, total_blocks);
    put_be32(&mut vh, 0x30, total_blocks - 26);
    encode_hfs_fork(&mut vh, 0x70, 512, bm.len() as u64, &[(4, 1)]);
    encode_hfs_fork(&mut vh, 0xC0, 512, 1024, &[(8, 2)]);
    encode_hfs_fork(&mut vh, 0x110, 512, 1024, &[(10, 2)]);
    img[1024..1024 + 512].copy_from_slice(&vh);
    let len = img.len();
    img[len - 1024..len - 1024 + 512].copy_from_slice(&vh);
    (img, file_data)
}

#[test]
fn hfs_plus_grow_byte_and_block_boundary_offset_zero_and_nonzero() {
    let dir = tempdir().unwrap();

    // (a) 4 KiB blocks: grow 128 -> 512 blocks at offset 0 and non-zero offset.
    let fx = build_hfs_tail_image(false, false, false, false);
    let old_len = fx.bytes.len() as u64;
    let new_len = 512u64 * 4096;
    for (olabel, offset) in [("off0", 0u64), ("off1m", 2048u64 * 512)] {
        let p = dir.path().join(format!("hfs-grow-{olabel}.img"));
        let mut full = vec![0x55u8; offset as usize];
        full.extend_from_slice(&fx.bytes);
        fs::write(&p, &full).unwrap();
        let plan = hfs::apply_hfs(&p, offset, old_len, new_len).unwrap();
        assert_eq!(plan.direction, "grow");
        let grown = read_slice(&p, offset, new_len);
        verify_hfs_invariants(&grown, 512);
        let mut mem = MemMac(grown);
        let vol = mac_hfs::volume::Volume::open(&mut mem, &silent()).unwrap();
        let live = vol.live_tree(&mut mem).unwrap();
        let entry = live
            .iter()
            .find(|e| e.path == "/docs/tail_data.bin")
            .unwrap();
        assert_eq!(
            entry.sha256.as_deref(),
            Some(sha256_bytes(&fx.tail_data).as_str())
        );
    }

    // (b) 512-byte blocks: grow 4096 -> 5120 blocks (Allocation File 1 -> 2 blocks).
    let (small_raw, keep_data) = build_512b_block_hfs(4096);
    let p = dir.path().join("hfs-grow-alloc-block.img");
    fs::write(&p, &small_raw).unwrap();
    let plan = hfs::apply_hfs(&p, 0, small_raw.len() as u64, 5120u64 * 512).unwrap();
    assert_eq!(plan.direction, "grow");
    let grown = read_slice(&p, 0, 5120u64 * 512);
    verify_hfs_invariants(&grown, 5120);
    let vh =
        mac_hfs::VolumeHeader::parse(&grown[1024..1024 + 512], 0, grown.len() as u64, "primary")
            .unwrap();
    assert_eq!(vh.allocation_file.total_blocks, 2);
    assert_eq!(vh.allocation_file.logical_size, 1024);
    let mut mem = MemMac(grown);
    let vol = mac_hfs::volume::Volume::open(&mut mem, &silent()).unwrap();
    let live = vol.live_tree(&mut mem).unwrap();
    let entry = live.iter().find(|e| e.path == "/keep.bin").unwrap();
    assert_eq!(
        entry.sha256.as_deref(),
        Some(sha256_bytes(&keep_data).as_str())
    );
}

#[test]
fn hfs_and_apfs_honest_refusals_write_zero_bytes() {
    let dir = tempdir().unwrap();

    // 1. APFS honest refusal
    let err = hfs::refuse_apfs();
    assert!(err.to_string().contains("APFS_RESIZE_UNSUPPORTED"), "{err}");
    assert!(
        err.to_string().contains("diskutil apfs resizeContainer"),
        "{err}"
    );

    // 2. Dirty journal -> DIRTY_FILESYSTEM
    let fx_dirty = build_hfs_tail_image(false, true, false, false);
    let p = dir.path().join("hfs-dirty.img");
    fs::write(&p, &fx_dirty.bytes).unwrap();
    let before = sha256_file(&p);
    let err = hfs::apply_hfs(&p, 0, fx_dirty.bytes.len() as u64, 64 * 4096).unwrap_err();
    assert!(err.to_string().contains("DIRTY_FILESYSTEM"), "{err}");
    assert_eq!(sha256_file(&p), before);

    // 3. Catalog B-tree in tail -> HFS_METADATA_IN_TAIL
    let fx_cat = build_hfs_tail_image(false, false, true, false);
    let p = dir.path().join("hfs-cat-tail.img");
    fs::write(&p, &fx_cat.bytes).unwrap();
    let before = sha256_file(&p);
    let err = hfs::apply_hfs(&p, 0, fx_cat.bytes.len() as u64, 64 * 4096).unwrap_err();
    assert!(err.to_string().contains("HFS_METADATA_IN_TAIL"), "{err}");
    assert_eq!(sha256_file(&p), before);

    // 4. INSUFFICIENT_SPACE
    let fx_full = build_hfs_tail_image(false, false, false, true);
    let p = dir.path().join("hfs-full.img");
    fs::write(&p, &fx_full.bytes).unwrap();
    let before = sha256_file(&p);
    let err = hfs::apply_hfs(&p, 0, fx_full.bytes.len() as u64, 64 * 4096).unwrap_err();
    assert!(err.to_string().contains("INSUFFICIENT_SPACE"), "{err}");
    assert_eq!(sha256_file(&p), before);
}
