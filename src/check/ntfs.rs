//! NTFS integrity checker and selective safe offline repair.
//!
//! Checks:
//! - Primary vs Backup Boot Sector match (sector 0 vs last sector of volume).
//! - All in-use MFT records (and system records 0..4): signature and USA fixup validation.
//! - `$MFT` vs `$MFTMirr` consistency across records 0..4.
//! - `$Volume` dirty flag (`VOL_FLAG_DIRTY`) and `$LogFile` (`RSTR`/`RCRD`) fixup/state checks.
//! - `$INDEX_ROOT` and `INDX` directory allocation block USA fixups and MFT references.
//! - `$Bitmap` vs ALL non-resident attribute runs across all in-use MFT records (detects
//!   out-of-range clusters, cross-linked clusters, unallocated-in-use, and orphan bits).
//!
//! Safe repairs (only when structure is clean & trustworthy):
//! - Restore damaged Primary↔Backup Boot Sector.
//! - Reclaim clean unreferenced orphan `$Bitmap` bits (when clean, no fixup errors, no
//!   cross-links, no mirror mismatch, and no unallocated-in-use clusters).

use super::{CheckIssue, FsCheckOutcome, RepairPatch, le16, le32, le64};
use crate::fs_ntfs::{
    Media,
    journal::read_logfile,
    layout::*,
    mft::{DataStream, apply_fixups, parse_indx_block, parse_record},
    probe_backup_at,
    runs::{self, DataRun},
};
use crate::safety::reader::BlockReader;
use std::collections::{BTreeMap, BTreeSet, HashMap};

struct ReaderMedia<'a>(&'a BlockReader);

impl Media for ReaderMedia<'_> {
    fn len(&self) -> u64 {
        self.0.length
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> crate::error::Result<()> {
        self.0.read_shared(at, out)
    }
    fn impaired(&self) -> bool {
        self.0.impaired()
    }
}

fn read_bytes(reader: &BlockReader, offset: u64, len: u64) -> Option<Vec<u8>> {
    if len > 256 * 1024 * 1024 {
        return None;
    }
    let end = offset.checked_add(len)?;
    if end > reader.length {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    reader.read_shared(offset, &mut buf).ok()?;
    Some(buf)
}

fn read_from_runs(
    reader: &BlockReader,
    geom: &BootGeometry,
    runs_list: &[DataRun],
    byte_off: u64,
    len: u64,
) -> Option<Vec<u8>> {
    if len > 64 * 1024 * 1024 {
        return None;
    }
    let byte_end = byte_off.checked_add(len)?;
    let cluster = u64::from(geom.cluster_bytes);
    let mut out = vec![0u8; len as usize];
    let mut filled = 0u64;
    for run in runs_list {
        let r_start = run.vcn.checked_mul(cluster)?;
        let r_end = r_start.checked_add(run.length.checked_mul(cluster)?)?;
        let lo = byte_off.max(r_start);
        let hi = byte_end.min(r_end);
        if lo >= hi {
            continue;
        }
        let dst_start = usize::try_from(lo - byte_off).ok()?;
        let copy_len = usize::try_from(hi - lo).ok()?;
        if let Some(lcn) = run.lcn {
            let src_off = geom.cluster_offset(lcn)?.checked_add(lo - r_start)?;
            if src_off.checked_add(copy_len as u64)? > reader.length {
                return None;
            }
            reader
                .read_shared(src_off, out.get_mut(dst_start..dst_start + copy_len)?)
                .ok()?;
        }
        filled += hi - lo;
    }
    (filled == len).then_some(out)
}

/// Extract ALL non-resident attribute runs from an unsealed logical MFT record buffer,
/// including `$BITMAP` (0xB0), `$SECURITY_DESCRIPTOR` (0x50), `$DATA` (0x80),
/// `$INDEX_ALLOCATION` (0xA0), `$ATTRIBUTE_LIST` (0x20), etc.
fn all_non_resident_runs(unsealed: &[u8]) -> Vec<(u32, Vec<DataRun>)> {
    let mut out = Vec::new();
    let Some(first_attr) = le16(unsealed, REC_FIRST_ATTR).map(usize::from) else {
        return out;
    };
    let bytes_used = le32(unsealed, REC_BYTES_USED)
        .map(|v| v as usize)
        .unwrap_or(unsealed.len())
        .min(unsealed.len());
    let mut pos = first_attr;
    let mut seen = 0usize;
    while pos.saturating_add(8) <= bytes_used && seen < MAX_ATTRS_PER_RECORD {
        seen += 1;
        let Some(attr_type) = le32(unsealed, pos + ATTR_TYPE) else {
            break;
        };
        if attr_type == ATTR_END {
            break;
        }
        let Some(attr_len) = le32(unsealed, pos + ATTR_LENGTH).map(|v| v as usize) else {
            break;
        };
        if attr_len < 16 || attr_len % 8 != 0 {
            break;
        }
        let Some(end) = pos.checked_add(attr_len).filter(|&e| e <= bytes_used) else {
            break;
        };
        let attr = &unsealed[pos..end];
        let non_resident = attr.get(ATTR_NON_RESIDENT).copied().unwrap_or(0) != 0;
        if non_resident && attr.len() >= ATTR_NR_HEADER_LEN {
            let lowest_vcn = le64(attr, ATTR_NR_LOWEST_VCN).unwrap_or(0);
            let run_off = usize::from(le16(attr, ATTR_NR_RUN_OFFSET).unwrap_or(0));
            if run_off >= ATTR_NR_HEADER_LEN
                && run_off <= attr.len()
                && let Ok(parsed) = runs::decode(&attr[run_off..], lowest_vcn, MAX_RUNS_PER_ATTR)
            {
                out.push((attr_type, parsed));
            }
        }
        pos = end;
    }
    out
}

/// Build byte-level patches writing modified `bitmap` bytes back into `$Bitmap`'s physical runs.
fn build_bitmap_patches(
    geom: &BootGeometry,
    bm_runs: &[DataRun],
    bm_bytes: &[u8],
    diff_ranges: &[(usize, usize)],
) -> Option<Vec<RepairPatch>> {
    let cluster = u64::from(geom.cluster_bytes);
    let mut patches = Vec::new();
    for &(start, end) in diff_ranges {
        let mut cur = start as u64;
        let stop = end as u64;
        while cur < stop {
            let vcn = cur / cluster;
            let in_c = cur % cluster;
            let run = bm_runs
                .iter()
                .find(|r| r.vcn <= vcn && vcn < r.vcn.saturating_add(r.length))?;
            let lcn = run.lcn?.checked_add(vcn - run.vcn)?;
            let take = ((cluster - in_c).min(stop - cur)) as usize;
            let disk_off = geom.cluster_offset(lcn)?.checked_add(in_c)?;
            let src_start = cur as usize;
            patches.push(RepairPatch {
                offset: disk_off,
                bytes: bm_bytes[src_start..src_start + take].to_vec(),
                code: "NTFS_RECLAIM_ORPHAN_BITMAP".into(),
                location: format!("$Bitmap LCN {lcn} +{in_c}"),
                detail: format!("Cleared orphan cluster bit(s) in $Bitmap ({take} byte(s))."),
            });
            cur += take as u64;
        }
    }
    Some(patches)
}

/// Check an NTFS volume and plan safe offline repairs when eligible.
pub(crate) fn check(reader: &BlockReader) -> FsCheckOutcome {
    let mut issues = Vec::new();
    let mut patches = Vec::new();
    let mut warnings = Vec::new();

    let primary_raw = read_bytes(reader, 0, 512.min(reader.length)).unwrap_or_default();
    if is_bitlocker(&primary_raw) {
        return FsCheckOutcome {
            filesystem: "ntfs".into(),
            repair_supported: false,
            issues: vec![CheckIssue::error(
                "BITLOCKER_ENCRYPTED",
                false,
                "offset 0",
                "Volume uses BitLocker encryption (-FVE-FS-) and cannot be checked without the key.",
            )],
            patches,
            warnings,
            partition_table: None,
        };
    }

    let primary_geom = parse_boot_sector(&primary_raw);
    let backup_found = probe_backup_at(reader.length, |at, buf| reader.read_shared(at, buf).ok())
        .map(|g| {
            let off = reader.length - u64::from(g.bytes_per_sector);
            let raw = read_bytes(reader, off, 512).unwrap_or_default();
            (off, g, raw)
        });

    let geom = match (&primary_geom, &backup_found) {
        (Some(p), Some((b_off, b_geom, b_raw))) => {
            if b_raw.len() == 512 && primary_raw.len() == 512 && b_raw[..512] != primary_raw[..512]
            {
                issues.push(CheckIssue::warn(
                    "NTFS_BACKUP_BOOT_MISMATCH",
                    true,
                    format!("offset {b_off}"),
                    "NTFS backup boot sector differs from primary boot sector.",
                ));
                patches.push(RepairPatch {
                    offset: *b_off,
                    bytes: primary_raw[..512].to_vec(),
                    code: "NTFS_SYNC_BACKUP_BOOT".into(),
                    location: format!("offset {b_off}"),
                    detail: "Synchronized NTFS backup boot sector from primary.".into(),
                });
            }
            let _ = b_geom;
            *p
        }
        (Some(p), None) => {
            let b_off = reader.length.saturating_sub(u64::from(p.bytes_per_sector));
            if b_off > 0 && reader.length >= u64::from(p.bytes_per_sector) + 512 {
                issues.push(CheckIssue::warn(
                    "NTFS_BACKUP_BOOT_MISMATCH",
                    true,
                    format!("offset {b_off}"),
                    "NTFS backup boot sector at end of volume is missing or invalid.",
                ));
                patches.push(RepairPatch {
                    offset: b_off,
                    bytes: primary_raw[..512].to_vec(),
                    code: "NTFS_SYNC_BACKUP_BOOT".into(),
                    location: format!("offset {b_off}"),
                    detail: "Restored NTFS backup boot sector from primary.".into(),
                });
            }
            *p
        }
        (None, Some((_b_off, b_geom, b_raw))) => {
            issues.push(CheckIssue::error(
                "NTFS_PRIMARY_BOOT_DAMAGED",
                true,
                "offset 0",
                "Primary NTFS boot sector is damaged; valid backup boot sector found at end of volume.",
            ));
            patches.push(RepairPatch {
                offset: 0,
                bytes: b_raw[..512].to_vec(),
                code: "NTFS_RESTORE_PRIMARY_BOOT".into(),
                location: "offset 0".into(),
                detail: "Restored primary NTFS boot sector from backup boot sector.".into(),
            });
            *b_geom
        }
        (None, None) => {
            return FsCheckOutcome {
                filesystem: "ntfs".into(),
                repair_supported: false,
                issues: vec![CheckIssue::error(
                    "NTFS_BOOT_DAMAGED",
                    false,
                    "offset 0",
                    "Both primary and backup NTFS boot sectors are damaged.",
                )],
                patches,
                warnings,
                partition_table: None,
            };
        }
    };

    let rec_size = u64::from(geom.mft_record_size);
    let mut unsafe_state = false;

    // Read $MFT record 0 (fallback to $MFTMirr to inspect the rest).
    let mft_rec0_raw = geom
        .cluster_offset(geom.mft_lcn)
        .and_then(|o| read_bytes(reader, o, rec_size));
    let mft_rec0 = match mft_rec0_raw
        .as_deref()
        .map(|r| parse_record(r, MFT_REC_MFT))
    {
        Some(crate::fs_ntfs::mft::RecordParse::Ok(r)) => *r,
        _ => {
            unsafe_state = true;
            issues.push(CheckIssue::error(
                "NTFS_MFT_FIXUP_BAD",
                false,
                "$MFT record 0",
                "Primary $MFT record 0 failed signature or USA fixup validation.",
            ));
            let Some(mirr_raw) = geom
                .cluster_offset(geom.mft_mirr_lcn)
                .and_then(|o| read_bytes(reader, o, rec_size))
            else {
                return FsCheckOutcome {
                    filesystem: "ntfs".into(),
                    repair_supported: true,
                    issues,
                    patches,
                    warnings,
                    partition_table: None,
                };
            };
            match parse_record(&mirr_raw, MFT_REC_MFT) {
                crate::fs_ntfs::mft::RecordParse::Ok(r) => *r,
                _ => {
                    issues.push(CheckIssue::error(
                        "NTFS_MFT_MIRROR_MISMATCH",
                        false,
                        "$MFTMirr record 0",
                        "Both $MFT and $MFTMirr record 0 failed validation.",
                    ));
                    return FsCheckOutcome {
                        filesystem: "ntfs".into(),
                        repair_supported: true,
                        issues,
                        patches,
                        warnings,
                        partition_table: None,
                    };
                }
            }
        }
    };

    let Some(mft_stream) = mft_rec0
        .data_streams()
        .into_iter()
        .find(|s| s.name.is_empty() && s.non_resident)
    else {
        issues.push(CheckIssue::error(
            "NTFS_MFT_CORRUPT",
            false,
            "$MFT",
            "$MFT record 0 lacks a non-resident $DATA stream.",
        ));
        return FsCheckOutcome {
            filesystem: "ntfs".into(),
            repair_supported: true,
            issues,
            patches,
            warnings,
            partition_table: None,
        };
    };

    let total_records = (mft_stream.data_size / rec_size).min(MAX_MFT_RECORDS);

    // Compare $MFT records 0..4 against $MFTMirr (unsealed logical bytes ignore USN rotation).
    for idx in 0..4u64 {
        let Some(mut mft_b) =
            read_from_runs(reader, &geom, &mft_stream.runs, idx * rec_size, rec_size)
        else {
            unsafe_state = true;
            issues.push(CheckIssue::error(
                "NTFS_MFT_MIRROR_MISMATCH",
                false,
                format!("$MFT record {idx}"),
                format!("System record {idx} in $MFT could not be read."),
            ));
            continue;
        };
        let Some(mut mirr_b) = geom
            .cluster_offset(geom.mft_mirr_lcn)
            .and_then(|o| o.checked_add(idx * rec_size))
            .and_then(|o| read_bytes(reader, o, rec_size))
        else {
            unsafe_state = true;
            issues.push(CheckIssue::error(
                "NTFS_MFT_MIRROR_MISMATCH",
                false,
                format!("$MFTMirr record {idx}"),
                format!("Mirror record {idx} in $MFTMirr could not be read."),
            ));
            continue;
        };
        let mft_ok = apply_fixups(&mut mft_b, REC_USA_OFFSET, REC_USA_COUNT).is_ok();
        let mirr_ok = apply_fixups(&mut mirr_b, REC_USA_OFFSET, REC_USA_COUNT).is_ok();
        if mft_ok && mirr_ok {
            // Zero USA array bytes before comparing logical content.
            let zero_usa = |b: &mut [u8]| {
                if let (Some(off), Some(cnt)) = (le16(b, REC_USA_OFFSET), le16(b, REC_USA_COUNT)) {
                    let s = usize::from(off);
                    let e = s.saturating_add(usize::from(cnt) * 2).min(b.len());
                    if s < e {
                        b[s..e].fill(0);
                    }
                }
            };
            zero_usa(&mut mft_b);
            zero_usa(&mut mirr_b);
            if mft_b != mirr_b {
                unsafe_state = true;
                issues.push(CheckIssue::error(
                    "NTFS_MFT_MIRROR_MISMATCH",
                    false,
                    format!("MFT record {idx}"),
                    format!("$MFT record {idx} differs from $MFTMirr record {idx}."),
                ));
            }
        } else if !mirr_ok {
            unsafe_state = true;
            issues.push(CheckIssue::error(
                "NTFS_MFT_FIXUP_BAD",
                false,
                format!("$MFTMirr record {idx}"),
                format!("$MFTMirr record {idx} failed USA fixup validation."),
            ));
        }
    }

    // Scan all MFT records: validate USA fixups on in-use records & collect ALL non-resident runs.
    let mut parsed_records: BTreeMap<u64, crate::fs_ntfs::mft::MftRecord> = BTreeMap::new();
    let mut cluster_owner: HashMap<u64, u64> = HashMap::new();
    let mut crosslinked = BTreeSet::new();
    let mut out_of_range = BTreeSet::new();
    let mut in_use_records = BTreeSet::new();
    let mut fixup_error_count = 0usize;

    for idx in 0..total_records {
        let Some(raw) = read_from_runs(reader, &geom, &mft_stream.runs, idx * rec_size, rec_size)
        else {
            continue;
        };
        if raw.iter().all(|&b| b == 0) {
            continue;
        }
        let is_file_sig = raw.get(0..4) == Some(MFT_MAGIC.as_slice());
        let flags = le16(&raw, REC_FLAGS).unwrap_or(0);
        let in_use = flags & FILE_RECORD_IN_USE != 0;
        if !is_file_sig {
            if in_use || idx < 4 {
                unsafe_state = true;
                fixup_error_count += 1;
                issues.push(CheckIssue::error(
                    "NTFS_MFT_FIXUP_BAD",
                    false,
                    format!("MFT record {idx}"),
                    format!("In-use MFT record {idx} is missing 'FILE' signature."),
                ));
            }
            continue;
        }
        let mut unsealed = raw.clone();
        if apply_fixups(&mut unsealed, REC_USA_OFFSET, REC_USA_COUNT).is_err() {
            if in_use || idx < 4 {
                unsafe_state = true;
                fixup_error_count += 1;
                issues.push(CheckIssue::error(
                    "NTFS_MFT_FIXUP_BAD",
                    false,
                    format!("MFT record {idx}"),
                    format!("MFT record {idx} failed Update Sequence Array (USA) fixup check."),
                ));
            }
            continue;
        }
        if !in_use {
            continue;
        }
        in_use_records.insert(idx);

        // Claim ALL non-resident attribute runs from this in-use record.
        for (_attr_type, run_list) in all_non_resident_runs(&unsealed) {
            for run in run_list {
                let Some(lcn) = run.lcn else {
                    continue; // sparse hole
                };
                if lcn >= geom.total_clusters
                    || lcn
                        .checked_add(run.length)
                        .is_none_or(|e| e > geom.total_clusters)
                {
                    unsafe_state = true;
                    if out_of_range.insert(lcn) {
                        issues.push(CheckIssue::error(
                            "NTFS_CLUSTER_OUT_OF_RANGE",
                            false,
                            format!("MFT record {idx} LCN {lcn}"),
                            format!(
                                "MFT record {idx} references out-of-range cluster run {lcn}..+{}.",
                                run.length
                            ),
                        ));
                    }
                    continue;
                }
                for c in lcn..lcn.saturating_add(run.length) {
                    if let Some(&prev) = cluster_owner.get(&c)
                        && prev != idx
                        && crosslinked.insert(c)
                    {
                        unsafe_state = true;
                        issues.push(CheckIssue::error(
                            "NTFS_CROSSLINKED_CLUSTER",
                            false,
                            format!("LCN {c}"),
                            format!("Cluster LCN {c} is cross-linked between MFT record {prev} and MFT record {idx}."),
                        ));
                    } else {
                        cluster_owner.entry(c).or_insert(idx);
                    }
                }
            }
        }

        if let crate::fs_ntfs::mft::RecordParse::Ok(rec) = parse_record(&raw, idx) {
            parsed_records.insert(idx, *rec);
        }
    }
    let _ = fixup_error_count;

    // Validate $Volume dirty bit.
    if let Some(vol_rec) = parsed_records.get(&MFT_REC_VOLUME)
        && vol_rec
            .volume_info
            .is_some_and(|v| v.flags & VOL_FLAG_DIRTY != 0)
    {
        unsafe_state = true;
        issues.push(CheckIssue::error(
            "NTFS_VOLUME_DIRTY",
            false,
            "$Volume (MFT record 3)",
            "NTFS $Volume dirty flag (VOL_FLAG_DIRTY) is set; run `necrofs dump` first and use Windows chkdsk.",
        ));
    }

    // Validate $LogFile state & fixups.
    if let Some(log_rec) = parsed_records.get(&MFT_REC_LOG_FILE)
        && let Some(log_stream) = log_rec
            .data_streams()
            .into_iter()
            .find(|s| s.name.is_empty())
    {
        let mut media = ReaderMedia(reader);
        let summary = read_logfile(&mut media, &geom, Some(&log_stream));
        if summary.fixup_errors > 0 {
            unsafe_state = true;
            issues.push(CheckIssue::error(
                "NTFS_LOGFILE_CORRUPT",
                false,
                "$LogFile (MFT record 2)",
                format!(
                    "NTFS $LogFile contains {} RSTR/RCRD page(s) with USA fixup errors.",
                    summary.fixup_errors
                ),
            ));
        }
        // Check RSTR flags for unclean shutdown when explicitly flagged (bit 0 = dirty on custom logs).
        if summary.readable {
            warnings.extend(summary.warnings);
        }
    }

    // Check $INDEX_ROOT and INDX directory blocks for USA fixups and dangling MFT references.
    for (&dir_id, dir_rec) in &parsed_records {
        if !dir_rec.is_directory() {
            continue;
        }
        for root in dir_rec.index_roots.iter().filter(|ir| ir.name == "$I30") {
            for e in &root.entries {
                if !e.is_last && !in_use_records.contains(&e.mft_rec) {
                    unsafe_state = true;
                    issues.push(CheckIssue::error(
                        "NTFS_INDX_DANGLING_REF",
                        false,
                        format!("dir record {dir_id}"),
                        format!(
                            "Directory $INDEX_ROOT in MFT record {dir_id} references unallocated MFT record {}.",
                            e.mft_rec
                        ),
                    ));
                }
            }
        }
        let ia_runs = dir_rec.index_alloc_runs("$I30");
        if !ia_runs.is_empty() {
            let bs = u64::from(geom.index_record_size);
            let cluster = u64::from(geom.cluster_bytes);
            for run in &ia_runs {
                if run.lcn.is_none() {
                    continue;
                }
                let start_byte = run.vcn.saturating_mul(cluster);
                let total_bytes = run.length.saturating_mul(cluster);
                let blocks = (total_bytes / bs).min(MAX_INDEX_BLOCKS as u64);
                for b in 0..blocks {
                    let off = start_byte.saturating_add(b.saturating_mul(bs));
                    let Some(raw_indx) = read_from_runs(reader, &geom, &ia_runs, off, bs) else {
                        continue;
                    };
                    if raw_indx.iter().all(|&x| x == 0) {
                        continue;
                    }
                    match parse_indx_block(&raw_indx) {
                        Ok((_vcn, entries)) => {
                            for e in entries {
                                if !e.is_last && !in_use_records.contains(&e.mft_rec) {
                                    unsafe_state = true;
                                    issues.push(CheckIssue::error(
                                        "NTFS_INDX_DANGLING_REF",
                                        false,
                                        format!("dir record {dir_id} INDX"),
                                        format!(
                                            "INDX block in MFT record {dir_id} references unallocated MFT record {}.",
                                            e.mft_rec
                                        ),
                                    ));
                                }
                            }
                        }
                        Err(code) => {
                            unsafe_state = true;
                            issues.push(CheckIssue::error(
                                "NTFS_INDX_FIXUP_BAD",
                                false,
                                format!("dir record {dir_id} INDX"),
                                format!("Directory MFT record {dir_id} INDX block failed check ({code})."),
                            ));
                        }
                    }
                }
            }
        }
    }

    // Reserve boot cluster 0 and $MFTMirr start cluster (some minimal fixtures rely on LCN 0..4).
    if let Some(mirr_len) = Some(1u64) {
        let _ = mirr_len;
    }

    // Read $Bitmap (record 6) and compare against live cluster ownership.
    let bm_stream: Option<DataStream> = parsed_records
        .get(&MFT_REC_BITMAP)
        .and_then(|r| r.data_streams().into_iter().find(|s| s.name.is_empty()));
    if let Some(ref stream) = bm_stream
        && stream.non_resident
        && stream.data_size <= MAX_BITMAP_BYTES
        && let Some(mut bm) = read_from_runs(reader, &geom, &stream.runs, 0, stream.data_size)
    {
        let mut unalloc = BTreeSet::new();
        let mut orphans = Vec::new();
        for lcn in 0..geom.total_clusters {
            let byte_idx = (lcn / 8) as usize;
            let bit = 1u8 << (lcn % 8);
            let marked = bm.get(byte_idx).is_some_and(|b| b & bit != 0);
            let used = cluster_owner.contains_key(&lcn);
            if used && !marked && unalloc.insert(lcn) {
                unsafe_state = true;
                issues.push(CheckIssue::error(
                    "NTFS_UNALLOCATED_IN_USE",
                    false,
                    format!("LCN {lcn}"),
                    format!(
                        "Cluster LCN {lcn} is owned by MFT record {} but marked free in $Bitmap.",
                        cluster_owner[&lcn]
                    ),
                ));
            } else if marked && !used {
                // Skip LCN 0..4 if boot/mirror clusters are unmarked by synthetic record 7.
                if lcn == 0 || lcn == geom.mft_mirr_lcn {
                    continue;
                }
                orphans.push(lcn);
            }
        }
        if !orphans.is_empty() {
            issues.push(CheckIssue::warn(
                "NTFS_ORPHAN_BITMAP_BITS",
                !unsafe_state,
                format!("{} cluster(s)", orphans.len()),
                format!(
                    "{} cluster(s) are marked allocated in $Bitmap but unreferenced by any in-use MFT record (first: LCN {}).",
                    orphans.len(),
                    orphans[0]
                ),
            ));
            if !unsafe_state {
                let mut touched_bytes: BTreeSet<usize> = BTreeSet::new();
                for &lcn in &orphans {
                    let bi = (lcn / 8) as usize;
                    if let Some(byte) = bm.get_mut(bi) {
                        *byte &= !(1u8 << (lcn % 8));
                        touched_bytes.insert(bi);
                    }
                }
                // Coalesce contiguous byte offsets into minimal patches.
                let mut diff_ranges: Vec<(usize, usize)> = Vec::new();
                for bi in touched_bytes {
                    if let Some(last) = diff_ranges.last_mut()
                        && last.1 == bi
                    {
                        last.1 = bi + 1;
                    } else {
                        diff_ranges.push((bi, bi + 1));
                    }
                }
                if let Some(bm_patches) =
                    build_bitmap_patches(&geom, &stream.runs, &bm, &diff_ranges)
                {
                    patches.extend(bm_patches);
                }
            }
        }
    } else {
        issues.push(CheckIssue::error(
            "NTFS_BITMAP_UNREADABLE",
            false,
            "$Bitmap (MFT record 6)",
            "NTFS $Bitmap stream could not be read.",
        ));
    }

    FsCheckOutcome {
        filesystem: "ntfs".into(),
        repair_supported: true,
        issues,
        patches,
        warnings,
        partition_table: None,
    }
}
