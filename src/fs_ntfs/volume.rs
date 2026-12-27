//! NTFS volume reader: boot fallback, `$MFT`/`$MFTMirr`, `$Bitmap`, live B+tree walk,
//! Alternate Data Streams, sparse/LZNT1 decompression, deleted MFT recovery, and streaming.

use super::{
    Media, invalid,
    journal::{LogFileSummary, UsnSummary, read_logfile, read_usn_journal},
    layout::{
        BootGeometry, FILE_RECORD_DIRECTORY, INDX_MAGIC, MAX_ATTR_LIST_EXTENTS, MAX_BITMAP_BYTES,
        MAX_DIR_DEPTH, MAX_DIR_ENTRIES, MAX_FILE_LIST, MAX_INDEX_BLOCKS, MAX_LZNT1_UNIT_BYTES,
        MAX_MFT_RECORDS, MFT_REC_BITMAP, MFT_REC_EXTEND, MFT_REC_LOG_FILE, MFT_REC_MFT,
        MFT_REC_ROOT, MFT_REC_VOLUME, NS_DOS, VOL_FLAG_DIRTY, is_bitlocker, parse_boot_sector,
    },
    lznt1,
    mft::{
        Bitmap, DataStream, MftRecord, RecordParse, parse_attribute_list, parse_indx_block,
        parse_record, read_attr_list_stream,
    },
    probe_backup_at, read_vec,
    runs::{self, DataRun},
};
use crate::{
    error::Result,
    forensics,
    fs_ext::{
        NameStatus, Run,
        history::{Engine, Event, Evidence},
        recovery::Candidate,
    },
    progress::Progress,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    io::Write,
};

/// Confidence levels emitted by NTFS recovery (documented in `docs/DECISIONS.md`).
/// Resident `$DATA` payload stored inside an intact MFT record (no external cluster reuse).
pub(crate) const MFT_RESIDENT: &str = "MFT_RESIDENT";
/// Non-resident `$DATA` runlist intact and corroborated by `$UsnJrnl` or `$LogFile`.
pub(crate) const RECORDED_RUN: &str = "RECORDED_RUN";
/// Non-resident `$DATA` runlist without `$UsnJrnl` or `$LogFile` corroboration.
pub(crate) const HEURISTIC: &str = "HEURISTIC";

const READ_CHUNK: u64 = 4 << 20;
const MAX_OWNERS: usize = 8;
const MAX_WARN_EXAMPLES: usize = 8;

/// One live file, folder, or Alternate Data Stream discovered via the live directory tree.
#[derive(Clone, Debug)]
pub(crate) struct LiveNode {
    pub path: String,
    pub directory: bool,
    pub size: u64,
    pub mtime: Option<i64>,
    pub mft_rec: u64,
    pub stream_name: String,
    pub encrypted: bool,
    pub compressed: bool,
    pub sparse: bool,
}

/// Internal plan for one live or recoverable deleted MFT data stream (default or ADS).
#[derive(Clone)]
pub(crate) struct DeletedPlan {
    pub is_live: bool,
    pub mft_rec: u64,
    pub seq: u16,
    pub name: String,
    pub path: String,
    pub stream_name: String,
    pub size: u64,
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    pub ctime: Option<i64>,
    pub crtime: Option<i64>,
    pub deleted_at: Option<u32>,
    pub non_resident: bool,
    pub compressed: bool,
    pub encrypted: bool,
    pub compression_unit: u16,
    pub runs: Vec<DataRun>,
    pub ext_runs: Vec<Run>,
    pub confidence: &'static str,
    pub flags: Vec<String>,
    pub details: Vec<String>,
    pub reused_by: Vec<String>,
    pub name_status: NameStatus,
    pub incomplete: bool,
    pub all_sparse: bool,
}

/// An opened NTFS volume with parsed MFT metadata, cluster map, logs, live tree, and deleted plans.
pub(crate) struct Volume {
    pub geometry: BootGeometry,
    pub label: Option<String>,
    pub ntfs_version: Option<(u8, u8)>,
    pub dirty: bool,
    pub mft_source: &'static str,
    pub mft_records_total: u64,
    pub mft_records_read: u64,
    pub fixup_errors: usize,
    pub warnings: Vec<String>,
    pub limited: bool,
    pub efs_seen: bool,
    pub usn: UsnSummary,
    pub logfile: LogFileSummary,
    pub live: Vec<LiveNode>,
    pub plans: Vec<DeletedPlan>,
    pub bitmap: Option<Bitmap>,
    owners: HashMap<u64, usize>,
    owner_paths: Vec<String>,
    pub records: BTreeMap<u64, MftRecord>,
    /// Keyed by `(is_live, path, mft_rec, stream_name)` for reliable streaming re-reads.
    plan_index: HashMap<(bool, String, Option<u32>, String), usize>,
}

/// Open the NTFS boot sector, refusing BitLocker and falling back to the volume-tail backup.
fn open_boot(media: &mut impl Media, warnings: &mut Vec<String>) -> Result<BootGeometry> {
    let first = read_vec(media, 0, 512.min(media.len()), 512)?;
    if is_bitlocker(&first) {
        return Err(invalid(
            "BITLOCKER_ENCRYPTED this volume uses BitLocker encryption (-FVE-FS-) and cannot be read without the recovery key.",
        ));
    }
    if let Some(geom) = parse_boot_sector(&first) {
        return Ok(geom);
    }
    if let Some(mut backup) = probe_backup_at(media.len(), |at, buf| media.read(at, buf).ok()) {
        backup.boot_source = "backup";
        warnings.push(
            "NTFS_BACKUP_BOOT_SECTOR the primary boot sector is unreadable or damaged; the backup boot sector at the end of the volume was used."
                .into(),
        );
        warnings.push(
            "FALLBACK_BACKUP_BOOT_SECTOR the primary NTFS VBR is unusable; recovered using the backup VBR at the end of the volume."
                .into(),
        );
        return Ok(backup);
    }
    Err(invalid("not a valid NTFS volume"))
}

/// Read an MFT record by index using `$MFT`'s runlist (with bounds checks).
fn read_mft_record_from_runs(
    media: &mut impl Media,
    geom: &BootGeometry,
    mft_runs: &[DataRun],
    record_size: u64,
    index: u64,
) -> Option<Vec<u8>> {
    let byte_off = index.checked_mul(record_size)?;
    let byte_end = byte_off.checked_add(record_size)?;
    let cluster = u64::from(geom.cluster_bytes);
    let mut out = vec![0u8; usize::try_from(record_size).ok()?];
    let mut filled = 0u64;
    for run in mft_runs {
        let r_start = run.vcn.checked_mul(cluster)?;
        let r_end = r_start.checked_add(run.length.checked_mul(cluster)?)?;
        let lo = byte_off.max(r_start);
        let hi = byte_end.min(r_end);
        if lo >= hi {
            continue;
        }
        let lcn = run.lcn?;
        let src_off = geom.cluster_offset(lcn)?.checked_add(lo - r_start)?;
        if src_off.checked_add(hi - lo)? > media.len() {
            return None;
        }
        let dst_start = usize::try_from(lo - byte_off).ok()?;
        let copy_len = usize::try_from(hi - lo).ok()?;
        if let Some(dst) = out.get_mut(dst_start..dst_start + copy_len) {
            media.read(src_off, dst).ok()?;
            filled += hi - lo;
        }
    }
    (filled == record_size).then_some(out)
}

/// Read an entire uncompressed non-resident stream up to `cap` bytes (zero-filling sparse holes).
fn read_plain_stream(
    media: &mut impl Media,
    geom: &BootGeometry,
    stream: &DataStream,
    cap: u64,
) -> Result<Vec<u8>> {
    if !stream.non_resident {
        return Ok(stream.resident_bytes.clone().unwrap_or_default());
    }
    if stream.data_size > cap {
        return Err(invalid(format!(
            "NTFS stream of {} bytes exceeds the {cap}-byte bound",
            stream.data_size
        )));
    }
    let total =
        usize::try_from(stream.data_size).map_err(|_| invalid("NTFS stream size overflow"))?;
    let mut out = vec![0u8; total];
    let cluster = u64::from(geom.cluster_bytes);
    for run in &stream.runs {
        let r_start = run
            .vcn
            .checked_mul(cluster)
            .ok_or_else(|| invalid("NTFS stream run VCN overflow"))?;
        let r_len = run
            .length
            .checked_mul(cluster)
            .ok_or_else(|| invalid("NTFS stream run length overflow"))?;
        let r_end = r_start.saturating_add(r_len);
        let lo = r_start;
        let hi = r_end.min(stream.data_size);
        if lo >= hi {
            continue;
        }
        let dst_off = usize::try_from(lo).map_err(|_| invalid("NTFS stream offset overflow"))?;
        let copy_len =
            usize::try_from(hi - lo).map_err(|_| invalid("NTFS stream length overflow"))?;
        if let Some(lcn) = run.lcn {
            let src_off = geom
                .cluster_offset(lcn)
                .ok_or_else(|| invalid("NTFS stream cluster out of range"))?;
            if src_off
                .checked_add(copy_len as u64)
                .is_none_or(|e| e > media.len())
            {
                return Err(invalid("NTFS stream extends past volume end"));
            }
            if let Some(dst) = out.get_mut(dst_off..dst_off + copy_len) {
                media.read(src_off, dst)?;
            }
        }
    }
    Ok(out)
}

/// Read a raw range of clusters (concatenated) for an LZNT1 compression unit.
fn read_raw_runs(
    media: &mut impl Media,
    geom: &BootGeometry,
    runs: &[DataRun],
    cap: u64,
) -> Result<Vec<u8>> {
    let cluster = u64::from(geom.cluster_bytes);
    let mut out = Vec::new();
    for run in runs {
        let len = run
            .length
            .checked_mul(cluster)
            .ok_or_else(|| invalid("NTFS compressed unit overflow"))?;
        if (out.len() as u64).saturating_add(len) > cap {
            return Err(invalid("NTFS compressed unit exceeds safety bound"));
        }
        match run.lcn {
            Some(lcn) => {
                let at = geom
                    .cluster_offset(lcn)
                    .ok_or_else(|| invalid("NTFS compressed cluster out of range"))?;
                let bytes = read_vec(media, at, len, cap)?;
                out.extend_from_slice(&bytes);
            }
            None => {
                // Should not occur inside allocated prefix of a compressed unit; stop here.
                break;
            }
        }
    }
    Ok(out)
}

impl Volume {
    /// Open an NTFS volume read-only, parse MFT/`$Bitmap`/`$UsnJrnl`/`$LogFile`, walk the live
    /// directory tree, and prepare deleted file recovery plans.
    pub(crate) fn open(media: &mut impl Media, progress: &Progress) -> Result<Self> {
        let mut warnings = Vec::new();
        let geom = open_boot(media, &mut warnings)?;
        let rec_size = u64::from(geom.mft_record_size);
        let mut mft_source = "mft";

        // Read MFT record 0 ($MFT) to learn its own data runs (supporting fragmented $MFT).
        let mft_off = geom
            .cluster_offset(geom.mft_lcn)
            .ok_or_else(|| invalid("NTFS $MFT starting cluster is out of range"))?;
        let mft_rec0 = read_vec(media, mft_off, rec_size, u64::from(geom.mft_record_size))
            .ok()
            .and_then(|raw| match parse_record(&raw, MFT_REC_MFT) {
                RecordParse::Ok(r) => Some(r),
                _ => None,
            });
        let mft_rec0 = match mft_rec0 {
            Some(r) => r,
            None => {
                // Fall back to $MFTMirr (record 0 copy).
                let mirr_off = geom
                    .cluster_offset(geom.mft_mirr_lcn)
                    .ok_or_else(|| invalid("NTFS $MFTMirr starting cluster is out of range"))?;
                let mirr_raw =
                    read_vec(media, mirr_off, rec_size, u64::from(geom.mft_record_size))?;
                match parse_record(&mirr_raw, MFT_REC_MFT) {
                    RecordParse::Ok(r) => {
                        mft_source = "mft_mirror";
                        warnings.push(
                            "NTFS_MFT_MIRROR_USED $MFT record 0 was damaged; $MFTMirr supplied it."
                                .into(),
                        );
                        r
                    }
                    RecordParse::FixupMismatch => {
                        return Err(invalid(
                            "FIXUP_MISMATCH both $MFT record 0 and $MFTMirr failed fixup validation.",
                        ));
                    }
                    _ => return Err(invalid("both $MFT record 0 and $MFTMirr are unusable")),
                }
            }
        };

        let mft_stream = mft_rec0
            .data_streams()
            .into_iter()
            .find(|s| s.name.is_empty() && s.non_resident)
            .ok_or_else(|| invalid("NTFS $MFT has no non-resident $DATA stream"))?;
        let total_records = mft_stream.data_size / rec_size;
        let records_to_read = total_records.min(MAX_MFT_RECORDS);
        let mut limited = false;
        if total_records > MAX_MFT_RECORDS {
            limited = true;
            warnings.push(format!(
                "NTFS_MFT_LIMIT volume has {total_records} MFT records; only the first {MAX_MFT_RECORDS} were scanned."
            ));
        }

        // Read all MFT records up to the cap.
        let mut scan_phase = progress.phase("ntfs_mft", "Reading MFT records", records_to_read)?;
        let mut records: BTreeMap<u64, MftRecord> = BTreeMap::new();
        let mut fixup_errors = 0usize;
        let mut fixup_examples = Vec::new();
        for idx in 0..records_to_read {
            if idx % 256 == 0 {
                scan_phase.set(idx)?;
            }
            let raw = match read_mft_record_from_runs(media, &geom, &mft_stream.runs, rec_size, idx)
            {
                Some(b) => b,
                None if idx < 4 => {
                    // Fallback to $MFTMirr for the first four critical metadata records.
                    let mirr_off = geom
                        .cluster_offset(geom.mft_mirr_lcn)
                        .and_then(|base| base.checked_add(idx.checked_mul(rec_size)?));
                    match mirr_off.and_then(|o| read_vec(media, o, rec_size, rec_size).ok()) {
                        Some(b) => {
                            if mft_source == "mft" {
                                mft_source = "mft+mirror";
                                warnings.push(
                                    "NTFS_MFT_MIRROR_USED $MFTMirr supplied damaged system metadata records."
                                        .into(),
                                );
                            }
                            b
                        }
                        None => continue,
                    }
                }
                None => continue,
            };
            match parse_record(&raw, idx) {
                RecordParse::Ok(rec) => {
                    records.insert(idx, *rec);
                }
                RecordParse::Empty => {}
                RecordParse::FixupMismatch => {
                    fixup_errors += 1;
                    if fixup_examples.len() < MAX_WARN_EXAMPLES {
                        fixup_examples.push(idx);
                    }
                    // Try $MFTMirr for system records 0..4 if primary fixup failed.
                    if idx < 4
                        && let Some(mirr_off) = geom
                            .cluster_offset(geom.mft_mirr_lcn)
                            .and_then(|base| base.checked_add(idx.checked_mul(rec_size)?))
                        && let Ok(mirr_raw) = read_vec(media, mirr_off, rec_size, rec_size)
                        && let RecordParse::Ok(rec) = parse_record(&mirr_raw, idx)
                    {
                        mft_source = "mft+mirror";
                        records.insert(idx, *rec);
                    }
                }
                RecordParse::BadSignature | RecordParse::Invalid => {
                    fixup_errors += 1;
                    if fixup_examples.len() < MAX_WARN_EXAMPLES {
                        fixup_examples.push(idx);
                    }
                }
            }
        }
        scan_phase.set(records_to_read)?;
        if fixup_errors > 0 {
            let sample = fixup_examples
                .iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            warnings.push(format!(
                "FIXUP_MISMATCH {fixup_errors} MFT record(s) failed validation (examples: {sample}) and were not trusted."
            ));
        }

        // Resolve $ATTRIBUTE_LIST extension records onto their base records (bounded, cycle-safe).
        let base_ids: Vec<u64> = records
            .iter()
            .filter(|(_, r)| {
                r.is_base() && (r.attr_list_resident.is_some() || r.attr_list_raw.is_some())
            })
            .map(|(&id, _)| id)
            .collect();
        for base_id in base_ids {
            let (res_list, nr_list) = match records.get(&base_id) {
                Some(r) => (r.attr_list_resident.clone(), r.attr_list_raw.clone()),
                None => continue,
            };
            let list_bytes = if let Some(b) = res_list {
                b
            } else if let Some(ref stream) = nr_list {
                match read_attr_list_stream(media, &geom, stream) {
                    Ok(b) => b,
                    Err(_) => {
                        warnings.push(format!(
                            "NTFS_ATTR_LIST_UNREADABLE could not read $ATTRIBUTE_LIST for MFT record {base_id}."
                        ));
                        continue;
                    }
                }
            } else {
                continue;
            };
            let entries = parse_attribute_list(&list_bytes);
            let mut visited = HashSet::new();
            visited.insert(base_id);
            let mut ext_ids = Vec::new();
            for entry in entries {
                if entry.mft_rec == base_id || visited.contains(&entry.mft_rec) {
                    continue;
                }
                if visited.len() > MAX_ATTR_LIST_EXTENTS {
                    warnings.push(format!(
                        "NTFS_ATTR_LIST_LIMIT $ATTRIBUTE_LIST for MFT record {base_id} exceeded {MAX_ATTR_LIST_EXTENTS} extension records."
                    ));
                    break;
                }
                // Only follow valid extension records referencing this base record (or matching seq).
                if let Some(ext) = records.get(&entry.mft_rec) {
                    let belongs = ext.base_rec == base_id
                        || (ext.base_rec == 0 && entry.mft_rec != MFT_REC_MFT);
                    if belongs && (entry.mft_seq == 0 || ext.sequence_number == entry.mft_seq) {
                        visited.insert(entry.mft_rec);
                        ext_ids.push(entry.mft_rec);
                    }
                }
            }
            for eid in ext_ids {
                if let Some(ext) = records.get(&eid).cloned()
                    && let Some(base) = records.get_mut(&base_id)
                {
                    base.merge_extension(ext);
                }
            }
        }

        // $Volume (record 3): label, NTFS version, dirty flag.
        let (label, ntfs_version, dirty) = match records.get(&MFT_REC_VOLUME) {
            Some(vol) => (
                vol.volume_name.clone(),
                vol.volume_info.map(|v| (v.major, v.minor)),
                vol.volume_info
                    .is_some_and(|v| v.flags & VOL_FLAG_DIRTY != 0),
            ),
            None => (None, None, false),
        };
        if dirty {
            warnings.push(
                "NTFS_VOLUME_DIRTY the volume was not unmounted cleanly; metadata and free-cluster checks reflect the disk bytes as stored."
                    .into(),
            );
        }

        // $Bitmap (record 6): allocated cluster bitmap.
        let bitmap = match records
            .get(&MFT_REC_BITMAP)
            .and_then(|r| r.data_streams().into_iter().find(|s| s.name.is_empty()))
        {
            Some(bm_stream) => {
                match read_plain_stream(media, &geom, &bm_stream, MAX_BITMAP_BYTES) {
                    Ok(bytes) => Some(Bitmap::new(bytes, geom.total_clusters)),
                    Err(_) => {
                        warnings.push(
                        "NTFS_BITMAP_UNREADABLE $Bitmap could not be read; cluster reuse checks rely on live file ownership only."
                            .into(),
                    );
                        None
                    }
                }
            }
            None => {
                warnings.push(
                    "NTFS_BITMAP_UNREADABLE $Bitmap (MFT record 6) is missing; cluster reuse checks rely on live file ownership only."
                        .into(),
                );
                None
            }
        };

        let efs_seen = records.values().any(|r| r.is_base() && r.is_encrypted());
        if efs_seen {
            warnings.push(
                "NTFS_EFS_ENCRYPTED one or more files carry EFS encryption ($EFS / FILE_ATTRIBUTE_ENCRYPTED). Encrypted payloads cannot be decrypted without the key."
                    .into(),
            );
        }

        let mut vol = Self {
            geometry: geom,
            label,
            ntfs_version,
            dirty,
            mft_source,
            mft_records_total: total_records,
            mft_records_read: records_to_read,
            fixup_errors,
            warnings,
            limited,
            efs_seen,
            usn: UsnSummary::default(),
            logfile: LogFileSummary::default(),
            live: Vec::new(),
            plans: Vec::new(),
            bitmap,
            owners: HashMap::new(),
            owner_paths: Vec::new(),
            records,
            plan_index: HashMap::new(),
        };

        // Walk the live directory tree starting at root (MFT record 5) and record live cluster owners.
        vol.walk_live_tree(media)?;

        // Read $Extend\$UsnJrnl:$J and $LogFile.
        let usn_stream = vol.find_usn_j_stream(media);
        vol.usn = read_usn_journal(media, &vol.geometry, usn_stream.as_ref());
        vol.warnings.extend(vol.usn.warnings.iter().cloned());

        let log_stream = vol
            .records
            .get(&MFT_REC_LOG_FILE)
            .and_then(|r| r.data_streams().into_iter().find(|s| s.name.is_empty()));
        vol.logfile = read_logfile(media, &vol.geometry, log_stream.as_ref());
        vol.warnings.extend(vol.logfile.warnings.iter().cloned());

        // Plan live files/ADS and deleted candidates from MFT records.
        vol.build_live_plans();
        vol.build_deleted_plans(progress)?;
        if vol.logfile.wrapped {
            vol.warnings.push(
                "JOURNAL_WRAPPED $LogFile oldest retained LSN is newer than one or more deleted MFT records."
                    .into(),
            );
        }

        Ok(vol)
    }

    /// List direct child `(name, mft_rec, mft_seq)` entries of a directory MFT record by reading
    /// its `$INDEX_ROOT` (`$I30`) and `$INDEX_ALLOCATION` (`$I30` B+tree `INDX` blocks).
    fn read_directory_entries(
        &mut self,
        media: &mut impl Media,
        dir_rec: u64,
    ) -> Vec<(String, u64, u16)> {
        let Some(rec) = self.records.get(&dir_rec).cloned() else {
            return Vec::new();
        };
        let mut children = Vec::new();
        let mut seen_child = HashSet::new();
        let mut push_entry = |entry: super::mft::IndexEntry| {
            if entry.is_last {
                return;
            }
            if let Some(fn_attr) = entry.file_name {
                // Skip DOS-only 8.3 aliases when iterating so files are listed once under Win32/POSIX names.
                if fn_attr.namespace == NS_DOS || fn_attr.name == "." || fn_attr.name == ".." {
                    return;
                }
                if seen_child.insert((entry.mft_rec, fn_attr.name.clone())) {
                    children.push((fn_attr.name, entry.mft_rec, entry.mft_seq));
                }
            }
        };

        let mut pending_vcns = VecDeque::new();
        let mut block_size = self.geometry.index_record_size;
        for root in rec.index_roots.iter().filter(|ir| ir.name == "$I30") {
            if root.index_block_size >= 512 && root.index_block_size.is_power_of_two() {
                block_size = root.index_block_size;
            }
            for entry in &root.entries {
                if let Some(vcn) = entry.subnode_vcn {
                    pending_vcns.push_back(vcn);
                }
                push_entry(entry.clone());
            }
        }

        let ia_runs = rec.index_alloc_runs("$I30");
        if !ia_runs.is_empty() {
            let mut visited_vcns = HashSet::new();
            let cluster = u64::from(self.geometry.cluster_bytes);
            let bs = u64::from(block_size);
            // If no subnode VCN pointers were seeded from $INDEX_ROOT, scan all INDX blocks sequentially.
            if pending_vcns.is_empty() {
                for run in &ia_runs {
                    if run.lcn.is_none() {
                        continue;
                    }
                    let total_bytes = run.length.saturating_mul(cluster);
                    let blocks = total_bytes / bs;
                    for b in 0..blocks {
                        let vcn = if bs >= cluster {
                            run.vcn.saturating_add(b.saturating_mul(bs / cluster))
                        } else {
                            run.vcn.saturating_add(b / (cluster / bs).max(1))
                        };
                        if pending_vcns.len() < MAX_INDEX_BLOCKS {
                            pending_vcns.push_back(vcn);
                        }
                    }
                }
            }
            let mut blocks_read = 0usize;
            while let Some(vcn) = pending_vcns.pop_front() {
                if !visited_vcns.insert(vcn) {
                    continue;
                }
                if blocks_read >= MAX_INDEX_BLOCKS {
                    self.limited = true;
                    self.warnings.push(
                        "NTFS_WALK_LIMIT directory index block limit reached; some entries may be unlisted."
                            .into(),
                    );
                    break;
                }
                // Translate INDX VCN to byte offset inside the $INDEX_ALLOCATION runlist.
                // NTFS counts VCNs in clusters when block_size >= cluster_bytes, else 512-byte sectors.
                let vcn_unit = if bs >= cluster { cluster } else { 512 };
                let vcn_byte = vcn.saturating_mul(vcn_unit);
                let Some(raw) = read_indx_block_at(media, &self.geometry, &ia_runs, vcn_byte, bs)
                else {
                    continue;
                };
                if raw.get(0..4) != Some(INDX_MAGIC.as_slice()) {
                    continue;
                }
                blocks_read += 1;
                match parse_indx_block(&raw) {
                    Ok((_blk_vcn, entries)) => {
                        for entry in entries {
                            if let Some(sub) = entry.subnode_vcn {
                                pending_vcns.push_back(sub);
                            }
                            push_entry(entry);
                        }
                    }
                    Err(code) => {
                        self.fixup_errors += 1;
                        if self.fixup_errors <= MAX_WARN_EXAMPLES {
                            self.warnings.push(format!(
                                "{code} directory record {dir_rec} INDX block VCN {vcn} failed validation."
                            ));
                        }
                    }
                }
            }
        }
        children
    }

    /// Walk the live directory tree from root record `5`, collecting live files/ADS and cluster owners.
    fn walk_live_tree(&mut self, media: &mut impl Media) -> Result<()> {
        let mut queue = VecDeque::from([(MFT_REC_ROOT, String::new(), 0usize)]);
        let mut visited_dirs = HashSet::new();
        let mut entries_seen = 0usize;
        while let Some((dir_id, dir_path, depth)) = queue.pop_front() {
            if !visited_dirs.insert(dir_id) {
                continue;
            }
            if depth > MAX_DIR_DEPTH {
                self.limited = true;
                self.warnings.push(
                    "NTFS_WALK_LIMIT directory depth limit reached; deeper folders were skipped."
                        .into(),
                );
                continue;
            }
            // Record cluster ownership for directory $INDEX_ALLOCATION blocks too.
            if let Some(dir_rec) = self.records.get(&dir_id).cloned() {
                let owner_path = if dir_path.is_empty() {
                    "/".to_owned()
                } else {
                    dir_path.clone()
                };
                self.claim_clusters(&owner_path, &dir_rec.index_alloc_runs("$I30"));
            }
            let children = self.read_directory_entries(media, dir_id);
            for (name, child_id, child_seq) in children {
                entries_seen += 1;
                if entries_seen > MAX_DIR_ENTRIES || self.live.len() >= MAX_FILE_LIST {
                    self.limited = true;
                    self.warnings.push(
                        "NTFS_WALK_LIMIT live directory entry limit reached; later entries were skipped."
                            .into(),
                    );
                    return Ok(());
                }
                let Some(child) = self.records.get(&child_id).cloned() else {
                    continue;
                };
                if !child.in_use() || (child_seq != 0 && child.sequence_number != child_seq) {
                    continue;
                }
                let full_path = if dir_path.is_empty() {
                    format!("/{name}")
                } else {
                    format!("{dir_path}/{name}")
                };
                let mtime = child
                    .standard_info
                    .as_ref()
                    .and_then(|s| s.modified)
                    .or_else(|| child.best_name().and_then(|f| f.modified));
                if child.is_directory() {
                    self.live.push(LiveNode {
                        path: full_path.clone(),
                        directory: true,
                        size: 0,
                        mtime,
                        mft_rec: child_id,
                        stream_name: String::new(),
                        encrypted: child.is_encrypted(),
                        compressed: false,
                        sparse: false,
                    });
                    // Skip descending infinitely or into bogus self-references.
                    if child_id != MFT_REC_ROOT {
                        queue.push_back((child_id, full_path, depth + 1));
                    }
                } else {
                    let streams = child.data_streams();
                    if streams.is_empty() {
                        self.live.push(LiveNode {
                            path: full_path,
                            directory: false,
                            size: 0,
                            mtime,
                            mft_rec: child_id,
                            stream_name: String::new(),
                            encrypted: child.is_encrypted(),
                            compressed: false,
                            sparse: false,
                        });
                        continue;
                    }
                    for stream in streams {
                        let stream_path = if stream.name.is_empty() {
                            full_path.clone()
                        } else {
                            format!("{full_path}:{}", stream.name)
                        };
                        if stream.non_resident {
                            self.claim_clusters(&stream_path, &stream.runs);
                        }
                        self.live.push(LiveNode {
                            path: stream_path,
                            directory: false,
                            size: stream.data_size,
                            mtime,
                            mft_rec: child_id,
                            stream_name: stream.name,
                            encrypted: stream.encrypted,
                            compressed: stream.compressed,
                            sparse: stream.sparse,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Record live cluster ownership for `reused_by` reporting.
    fn claim_clusters(&mut self, path: &str, runs: &[DataRun]) {
        let owner_idx = self.owner_paths.len();
        self.owner_paths.push(path.to_owned());
        for run in runs {
            let Some(lcn) = run.lcn else {
                continue;
            };
            // Cap per-run ownership tracking only at volume bounds so hostile lengths cannot stall.
            let max_len = self.geometry.total_clusters.saturating_sub(lcn);
            let len = run.length.min(max_len);
            for c in lcn..lcn.saturating_add(len) {
                self.owners.entry(c).or_insert(owner_idx);
            }
        }
    }

    /// Find `$Extend\$UsnJrnl`'s `$J` data stream.
    pub(crate) fn find_usn_j_stream(&mut self, media: &mut impl Media) -> Option<DataStream> {
        let extend_children = self.read_directory_entries(media, MFT_REC_EXTEND);
        let (_, usn_rec_id, usn_seq) = extend_children
            .into_iter()
            .find(|(name, _, _)| name.eq_ignore_ascii_case("$UsnJrnl"))?;
        let rec = self.records.get(&usn_rec_id)?;
        if !rec.in_use() || (usn_seq != 0 && rec.sequence_number != usn_seq) {
            return None;
        }
        rec.data_streams().into_iter().find(|s| s.name == "$J")
    }

    /// Reconstruct the best-effort path of a record using `$FILE_NAME` parent references.
    /// Returns `(full_path, name_status, extra_flags, extra_details)`.
    fn reconstruct_path(&self, rec: &MftRecord) -> (String, NameStatus, Vec<String>, Vec<String>) {
        let Some(best_fn) = rec.best_name() else {
            return (
                format!("/recovered/mft-{}/unnamed", rec.number),
                NameStatus::Fallback,
                vec!["MISSING_FILE_NAME".into()],
                vec![format!(
                    "MFT record {} (seq {}) has no surviving $FILE_NAME attribute.",
                    rec.number, rec.sequence_number
                )],
            );
        };
        let mut parts = vec![best_fn.name.clone()];
        let mut flags = Vec::new();
        let mut details = Vec::new();
        let mut visited = HashSet::new();
        visited.insert(rec.number);
        let mut cur_parent = best_fn.parent_rec;
        let mut cur_seq = best_fn.parent_seq;
        let mut parent_ok = true;
        let mut depth = 0usize;

        while cur_parent != MFT_REC_ROOT && depth < MAX_DIR_DEPTH {
            depth += 1;
            if !visited.insert(cur_parent) {
                parent_ok = false;
                details.push("Parent directory reference forms a cycle; path stopped.".into());
                break;
            }
            let Some(parent) = self.records.get(&cur_parent) else {
                parent_ok = false;
                parts.push(format!("dir-{cur_parent}"));
                details.push(format!(
                    "Parent directory MFT record {cur_parent} was missing or out of range."
                ));
                break;
            };
            if cur_seq != 0 && parent.sequence_number != cur_seq {
                parent_ok = false;
                flags.push("PARENT_REUSED".into());
                parts.push(format!("dir-{cur_parent}"));
                details.push(format!(
                    "Parent directory MFT record {cur_parent} was reused (expected seq {cur_seq}, found seq {}).",
                    parent.sequence_number
                ));
                break;
            }
            if !parent.in_use() && !flags.iter().any(|f| f == "IN_DELETED_FOLDER") {
                flags.push("IN_DELETED_FOLDER".into());
            }
            let Some(pfn) = parent.best_name() else {
                parent_ok = false;
                parts.push(format!("dir-{cur_parent}"));
                break;
            };
            parts.push(pfn.name.clone());
            cur_parent = pfn.parent_rec;
            cur_seq = pfn.parent_seq;
        }
        parts.reverse();
        let full = format!("/{}", parts.join("/"));
        let status = if parent_ok && best_fn.namespace != NS_DOS {
            NameStatus::Verified
        } else {
            NameStatus::Estimated
        };
        (full, status, flags, details)
    }

    /// Build plans for live regular files and Alternate Data Streams discovered in the tree walk.
    fn build_live_plans(&mut self) {
        let live_nodes = self.live.clone();
        for node in live_nodes.into_iter().filter(|n| !n.directory) {
            let Some(rec) = self.records.get(&node.mft_rec).cloned() else {
                continue;
            };
            let is_ads = !node.stream_name.is_empty();
            let base_name = rec
                .best_name()
                .map(|f| f.name.clone())
                .unwrap_or_else(|| node.path.rsplit('/').next().unwrap_or("unnamed").to_owned());
            let name = if is_ads {
                format!("{base_name}:{}", node.stream_name)
            } else {
                base_name
            };
            let stream = rec
                .data_streams()
                .into_iter()
                .find(|s| s.name == node.stream_name);
            let mut flags = Vec::new();
            let mut details = vec![format!(
                "live MFT record {} (seq {}){}",
                rec.number,
                rec.sequence_number,
                if is_ads {
                    format!(", Alternate Data Stream {:?}", node.stream_name)
                } else {
                    String::new()
                }
            )];
            if is_ads {
                flags.push("ALTERNATE_DATA_STREAM".into());
            }
            let (non_resident, compressed, encrypted, compression_unit, data_runs, incomplete) =
                match stream {
                    Some(s) => {
                        if s.encrypted {
                            flags.push("EFS_ENCRYPTED".into());
                            details.push(
                                "EFS-encrypted attribute: plaintext cannot be read without the key."
                                    .into(),
                            );
                        }
                        if s.compressed {
                            flags.push("COMPRESSED_LZNT1".into());
                        }
                        if s.sparse {
                            flags.push("SPARSE".into());
                        }
                        if !s.non_resident {
                            flags.push("RESIDENT_DATA".into());
                        }
                        if s.incomplete {
                            flags.push("ATTR_LIST_INCOMPLETE".into());
                        }
                        (
                            s.non_resident,
                            s.compressed,
                            s.encrypted,
                            s.compression_unit,
                            s.runs,
                            s.incomplete,
                        )
                    }
                    None => (false, false, node.encrypted, 0, Vec::new(), false),
                };
            let all_sparse =
                non_resident && !data_runs.is_empty() && data_runs.iter().all(|r| r.lcn.is_none());
            let ext_runs = if non_resident {
                runs::to_ext_runs(&data_runs)
            } else {
                Vec::new()
            };
            let si = rec.standard_info.as_ref();
            let best_fn = rec.best_name();
            let atime = si
                .and_then(|s| s.accessed)
                .or_else(|| best_fn.and_then(|f| f.accessed));
            let ctime = si
                .and_then(|s| s.mft_changed)
                .or_else(|| best_fn.and_then(|f| f.mft_changed));
            let crtime = si
                .and_then(|s| s.created)
                .or_else(|| best_fn.and_then(|f| f.created));
            if let Some(reason) = forensics::ntfs_timestomp_reason(
                si.and_then(|s| s.created),
                si.and_then(|s| s.modified),
                best_fn.and_then(|f| f.created),
            ) {
                forensics::push_flag(&mut flags, forensics::FLAG_TIMESTOMP_SUSPECT);
                details.push(format!("TIMESTOMP_SUSPECT: {reason}."));
            }
            let ino_key = if is_ads {
                None
            } else {
                u32::try_from(rec.number).ok()
            };
            let idx = self.plans.len();
            self.plan_index.insert(
                (true, node.path.clone(), ino_key, node.stream_name.clone()),
                idx,
            );
            self.plans.push(DeletedPlan {
                is_live: true,
                mft_rec: rec.number,
                seq: rec.sequence_number,
                name,
                path: node.path,
                stream_name: node.stream_name,
                size: node.size,
                atime,
                mtime: node.mtime,
                ctime,
                crtime,
                deleted_at: None,
                non_resident,
                compressed,
                encrypted,
                compression_unit,
                runs: data_runs,
                ext_runs,
                confidence: "LIVE",
                flags,
                details,
                reused_by: Vec::new(),
                name_status: NameStatus::Verified,
                incomplete,
                all_sparse,
            });
        }
    }

    /// Build recovery plans for all deleted non-directory base MFT records.
    fn build_deleted_plans(&mut self, progress: &Progress) -> Result<()> {
        let mut phase = progress.phase(
            "ntfs_candidates",
            "Checking deleted MFT records",
            self.records.len() as u64,
        )?;
        let deleted_ids: Vec<u64> = self
            .records
            .iter()
            .filter(|&(id, r)| {
                *id >= 16
                    && r.is_base()
                    && !r.in_use()
                    && !r.is_directory()
                    && r.flags & FILE_RECORD_DIRECTORY == 0
            })
            .map(|(&id, _)| id)
            .collect();

        for (i, rec_id) in deleted_ids.into_iter().enumerate() {
            if i % 128 == 0 {
                phase.set(i as u64)?;
            }
            if self.plans.len() >= MAX_FILE_LIST {
                self.limited = true;
                self.warnings.push(
                    "NTFS_WALK_LIMIT deleted candidate list reached the safety limit.".into(),
                );
                break;
            }
            let Some(rec) = self.records.get(&rec_id).cloned() else {
                continue;
            };
            let streams = rec.data_streams();
            if streams.is_empty() {
                continue;
            }
            let (base_path, name_status, base_flags, base_details) = self.reconstruct_path(&rec);
            let si = rec.standard_info.as_ref();
            let best_fn = rec.best_name();
            let atime = si
                .and_then(|s| s.accessed)
                .or_else(|| best_fn.and_then(|f| f.accessed));
            let mtime = si
                .and_then(|s| s.modified)
                .or_else(|| best_fn.and_then(|f| f.modified));
            let ctime = si
                .and_then(|s| s.mft_changed)
                .or_else(|| best_fn.and_then(|f| f.mft_changed));
            let crtime = si
                .and_then(|s| s.created)
                .or_else(|| best_fn.and_then(|f| f.created));
            let timestomp_reason = forensics::ntfs_timestomp_reason(
                si.and_then(|s| s.created),
                si.and_then(|s| s.modified),
                best_fn.and_then(|f| f.created),
            );
            let base_name = best_fn
                .map(|f| f.name.clone())
                .unwrap_or_else(|| format!("mft-{rec_id}"));
            let usn_hit = self
                .usn
                .find_delete(rec.number, rec.sequence_number)
                .cloned();
            let records_per_cluster = (u64::from(self.geometry.cluster_bytes)
                / u64::from(self.geometry.mft_record_size))
            .max(1);
            let log_wrapped = self.logfile.is_lsn_wrapped(rec.logfile_seq);
            let log_hit = !log_wrapped
                && rec.logfile_seq > 0
                && self
                    .logfile
                    .mentions_delete_vcn(rec.number / records_per_cluster);
            if log_wrapped {
                self.logfile.wrapped = true;
            }

            for stream in streams {
                if stream.data_size == 0 && !stream.non_resident {
                    continue;
                }
                let is_ads = !stream.name.is_empty();
                let (name, path) = if is_ads {
                    (
                        format!("{base_name}:{}", stream.name),
                        format!("{base_path}:{}", stream.name),
                    )
                } else {
                    (base_name.clone(), base_path.clone())
                };
                let mut flags = base_flags.clone();
                let mut details = base_details.clone();
                if let Some(ref reason) = timestomp_reason {
                    forensics::push_flag(&mut flags, forensics::FLAG_TIMESTOMP_SUSPECT);
                    details.push(format!("TIMESTOMP_SUSPECT: {reason}."));
                }
                details.push(format!(
                    "MFT record {} (seq {}) has IN_USE cleared (USA fixups passed){}.",
                    rec.number,
                    rec.sequence_number,
                    if is_ads {
                        format!(", Alternate Data Stream {:?}", stream.name)
                    } else {
                        String::new()
                    }
                ));
                if is_ads {
                    flags.push("ALTERNATE_DATA_STREAM".into());
                }
                if stream.encrypted {
                    flags.push("ENCRYPT".into());
                    flags.push("EFS_ENCRYPTED".into());
                    details.push(
                        "EFS-encrypted attribute ($EFS / FILE_ATTRIBUTE_ENCRYPTED): plaintext cannot be recovered without the key."
                            .into(),
                    );
                }
                if stream.compressed {
                    flags.push("COMPRESSED_LZNT1".into());
                }
                if stream.sparse {
                    flags.push("SPARSE".into());
                }
                if stream.incomplete {
                    flags.push("ATTR_LIST_INCOMPLETE".into());
                }
                let mut deleted_at = None;
                let mut corroborated = false;
                if let Some(ref u) = usn_hit {
                    corroborated = true;
                    flags.push("USN_CORROBORATED".into());
                    deleted_at = u.timestamp.and_then(|t| u32::try_from(t).ok());
                    details.push(format!(
                        "$UsnJrnl:$J USN {} recorded {:?} for {:?} (parent MFT record {}).",
                        u.usn, u.reason_names, u.name, u.parent_rec
                    ));
                }
                if log_hit {
                    corroborated = true;
                    flags.push("LOGFILE_CORROBORATED".into());
                    details.push(
                        "$LogFile contains a delete operation referencing this MFT cluster VCN."
                            .into(),
                    );
                }
                if log_wrapped {
                    flags.push("JOURNAL_WRAPPED".into());
                    details.push(format!(
                        "MFT LSN {} predates $LogFile oldest retained LSN {:?}.",
                        rec.logfile_seq, self.logfile.oldest_lsn
                    ));
                }

                let all_sparse = stream.non_resident
                    && !stream.runs.is_empty()
                    && stream.runs.iter().all(|r| r.lcn.is_none());

                let (confidence, ext_runs) = if !stream.non_resident {
                    flags.push("RESIDENT_DATA".into());
                    details.push(
                        "Payload bytes live directly inside the MFT record ($DATA resident)."
                            .into(),
                    );
                    (MFT_RESIDENT, Vec::new())
                } else {
                    let conf = if corroborated && !stream.incomplete {
                        RECORDED_RUN
                    } else {
                        flags.push("UNCORROBORATED_RUN".into());
                        flags.push("LOW_CONFIDENCE".into());
                        HEURISTIC
                    };
                    (conf, runs::to_ext_runs(&stream.runs))
                };

                // Pre-check cluster ownership for non-resident streams to populate `reused_by`.
                let mut reused_by = Vec::new();
                let mut unowned_in_use = false;
                let mut past_end = false;
                if stream.non_resident {
                    for run in &stream.runs {
                        let Some(lcn) = run.lcn else {
                            continue;
                        };
                        let max_check = run
                            .length
                            .min(self.geometry.total_clusters.saturating_add(16));
                        for offset in 0..max_check {
                            let c = lcn.saturating_add(offset);
                            if c >= self.geometry.total_clusters {
                                past_end = true;
                                break;
                            }
                            if !self.is_cluster_used(c) {
                                continue;
                            }
                            match self
                                .owners
                                .get(&c)
                                .and_then(|&idx| self.owner_paths.get(idx))
                            {
                                Some(p) if !reused_by.contains(p) => {
                                    if reused_by.len() < MAX_OWNERS {
                                        reused_by.push(p.clone());
                                    }
                                }
                                Some(_) => {}
                                None => unowned_in_use = true,
                            }
                        }
                    }
                    if !reused_by.is_empty() {
                        flags.push("REUSED_BY_LIVE_FILE".into());
                    }
                    if unowned_in_use {
                        flags.push("CLUSTERS_IN_USE".into());
                    }
                    if past_end {
                        flags.push("RUN_PAST_VOLUME_END".into());
                    }
                }

                let ino_key = if is_ads {
                    None
                } else {
                    u32::try_from(rec.number).ok()
                };
                let idx = self.plans.len();
                self.plan_index
                    .insert((false, path.clone(), ino_key, stream.name.clone()), idx);
                self.plans.push(DeletedPlan {
                    is_live: false,
                    mft_rec: rec.number,
                    seq: rec.sequence_number,
                    name,
                    path,
                    stream_name: stream.name,
                    size: stream.data_size,
                    atime,
                    mtime,
                    ctime,
                    crtime,
                    deleted_at,
                    non_resident: stream.non_resident,
                    compressed: stream.compressed,
                    encrypted: stream.encrypted,
                    compression_unit: stream.compression_unit,
                    runs: stream.runs,
                    ext_runs,
                    confidence,
                    flags,
                    details,
                    reused_by,
                    name_status,
                    incomplete: stream.incomplete,
                    all_sparse,
                });
            }
        }
        phase.set(self.records.len() as u64)?;
        Ok(())
    }

    pub(crate) fn is_cluster_used(&self, lcn: u64) -> bool {
        if lcn >= self.geometry.total_clusters {
            return true;
        }
        if self.owners.contains_key(&lcn) {
            return true;
        }
        self.bitmap.as_ref().is_some_and(|bm| bm.is_allocated(lcn))
    }

    /// Evaluate every live and deleted candidate once (used by `scan --quick` and `scan --full`).
    pub(crate) fn candidates(
        &self,
        media: &mut impl Media,
        progress: &Progress,
    ) -> Result<Vec<Candidate>> {
        self.candidates_filtered(media, progress, &[])
    }

    /// Evaluate only live/deleted candidates matching `only` (all candidates when `only` is empty).
    pub(crate) fn candidates_filtered(
        &self,
        media: &mut impl Media,
        progress: &Progress,
        only: &[String],
    ) -> Result<Vec<Candidate>> {
        let plans: Vec<&DeletedPlan> = self
            .plans
            .iter()
            .filter(|p| crate::match_path::only_matches(only, &p.path, true))
            .collect();
        let mut phase =
            progress.phase("ntfs_candidates", "Checking file bytes", plans.len() as u64)?;
        let mut out = Vec::with_capacity(plans.len());
        for (i, plan) in plans.iter().enumerate() {
            phase.set(i as u64)?;
            let is_ads = plan.flags.iter().any(|f| f == "ALTERNATE_DATA_STREAM");
            let event = Event {
                attributes: None,
                ino: if is_ads {
                    None
                } else {
                    u32::try_from(plan.mft_rec).ok()
                },
                generation: if is_ads {
                    None
                } else {
                    Some(u32::from(plan.seq))
                },
                size: plan.size,
                atime: plan.atime,
                mtime: plan.mtime,
                ctime: plan.ctime,
                crtime: plan.crtime,
                uid: None,
                deleted_at: if plan.is_live { None } else { plan.deleted_at },
                deleted_seq: None,
                commit_time: if plan.is_live {
                    None
                } else {
                    plan.deleted_at.map(u64::from)
                },
                name: plan.name.clone(),
                path: plan.path.clone(),
                name_evidence: vec![format!("MFT record {} (seq {})", plan.mft_rec, plan.seq)],
                runs: plan.ext_runs.clone(),
                kind: if plan.is_live { "LIVE" } else { "DELETED" }.into(),
                status: if plan.is_live { "LIVE" } else { "UNVERIFIED" }.into(),
                trusted: plan.is_live && !plan.encrypted && !plan.incomplete,
                evidence: Evidence {
                    engine: if plan.is_live {
                        Engine::Live
                    } else {
                        Engine::Mft
                    },
                    name_status: plan.name_status,
                    git_oid: None,
                    name_hypotheses: Vec::new(),
                    duplicate_group: None,
                    orphan_map: None,
                    confidence: plan.confidence.into(),
                    flags: plan.flags.clone(),
                    size_known: true,
                    size_exact: !plan.incomplete,
                    variables: Vec::new(),
                    details: plan.details.clone(),
                    reused_by: plan.reused_by.clone(),
                },
            };
            let c = self.stream_plan(media, plan, event, &mut std::io::sink())?;
            progress.emit_candidate(&c);
            out.push(c);
            if progress.should_stop() {
                break;
            }
        }
        progress.flush_candidates();
        phase.set(plans.len() as u64)?;
        Ok(out)
    }

    /// Stream one candidate's bytes directly from the volume for `dump` or TUI preview.
    pub(crate) fn stream(
        &self,
        media: &mut impl Media,
        event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let stream_name = event
            .path
            .rsplit_once(':')
            .filter(|_| {
                event
                    .evidence
                    .flags
                    .iter()
                    .any(|f| f == "ALTERNATE_DATA_STREAM")
            })
            .map(|(_, s)| s.to_owned())
            .unwrap_or_default();
        let idx = self
            .plan_index
            .get(&(event.is_live(), event.path.clone(), event.ino, stream_name))
            .copied()
            .ok_or_else(|| invalid("NTFS candidate is not present on this volume"))?;
        let plan = self
            .plans
            .get(idx)
            .ok_or_else(|| invalid("NTFS plan index out of range"))?;
        self.stream_plan(media, plan, event, out)
    }

    fn stream_plan(
        &self,
        media: &mut impl Media,
        plan: &DeletedPlan,
        mut event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let mut hash = forensics::hashes::MultiHasher::new();
        let mut damage: Vec<[u64; 2]> = Vec::new();
        let mut nonzero = false;
        let (mut mapped, mut free) = (0u64, 0u64);

        let max_size = media.len().saturating_mul(2).max(16 << 20);
        let effective_size = plan.size.min(max_size);
        let size_capped = plan.size > max_size;
        if size_capped {
            event.evidence.flags.push("IMPLAUSIBLE_FILE_SIZE".into());
            event.evidence.details.push(format!(
                "Claimed file size ({} bytes) exceeds plausible sparse bound ({max_size} bytes)",
                plan.size
            ));
        }

        // EFS encrypted payloads are never passed off as plaintext.
        if plan.encrypted {
            let mut left = effective_size;
            let zeros = vec![0u8; (effective_size.min(READ_CHUNK)) as usize];
            while left > 0 {
                let n = left.min(zeros.len() as u64) as usize;
                let chunk = zeros.get(..n).unwrap_or_default();
                hash.update(chunk);
                out.write_all(chunk)?;
                left -= n as u64;
            }
            if plan.size > 0 {
                damage.push([0, plan.size]);
            }
            event.status = if plan.is_live {
                "PARTIAL"
            } else {
                "UNVERIFIED"
            }
            .into();
            let digests = hash.finalize();
            let mut candidate = Candidate {
                event,
                free_block_ratio: 0.0,
                damaged_ranges: damage,
                content_sha256: digests.sha256.clone(),
                content_sha1: None,
                content_md5: None,
                entropy: None,
                mime: None,
                yara_matches: Vec::new(),
            };
            forensics::enrich_candidate(&mut candidate, digests);
            return Ok(candidate);
        }

        if !plan.non_resident {
            // Resident $DATA lives directly inside the MFT record.
            let bytes = self
                .records
                .get(&plan.mft_rec)
                .and_then(|r| {
                    r.data_streams()
                        .into_iter()
                        .find(|s| s.name == plan.stream_name && !s.non_resident)
                })
                .and_then(|s| s.resident_bytes)
                .unwrap_or_default();
            let take = bytes
                .len()
                .min(usize::try_from(plan.size).unwrap_or(bytes.len()));
            let payload = bytes.get(..take).unwrap_or_default();
            nonzero = payload.iter().any(|&b| b != 0);
            hash.update(payload);
            out.write_all(payload)?;
            mapped = 1;
            free = 1;
        } else if plan.compressed {
            let shift = if plan.compression_unit == 0 {
                4
            } else {
                plan.compression_unit
            };
            if shift > 6 {
                return Err(invalid("invalid NTFS compression unit shift"));
            }
            let unit_clusters = 1u64 << shift;
            let cluster = u64::from(self.geometry.cluster_bytes);
            let unit_bytes = unit_clusters
                .checked_mul(cluster)
                .ok_or_else(|| invalid("NTFS compression unit size overflow"))?;
            let max_vcn = effective_size.div_ceil(cluster);
            let units = runs::slice_by_unit(&plan.runs, unit_clusters, max_vcn);
            let mut pos = 0u64;
            for (unit_start_vcn, slices) in units {
                let logical_start = unit_start_vcn.saturating_mul(cluster);
                if logical_start >= effective_size {
                    break;
                }
                let expected = (effective_size - logical_start).min(unit_bytes);
                if pos < logical_start {
                    let gap = logical_start - pos;
                    record_damage(&mut damage, pos, pos + gap);
                    write_zeros_multi(&mut hash, out, gap)?;
                    pos = logical_start;
                }
                let all_unit_sparse = slices.iter().all(|s| s.lcn.is_none());
                if all_unit_sparse {
                    write_zeros_multi(&mut hash, out, expected)?;
                    pos += expected;
                    continue;
                }
                // Check every allocated cluster in this compression unit before reading.
                let mut unit_damaged = false;
                let mut allocated_prefix = Vec::new();
                let mut prefix_clusters = 0u64;
                let mut saw_sparse = false;
                for s in &slices {
                    match s.lcn {
                        Some(lcn) => {
                            if saw_sparse {
                                unit_damaged = true;
                            }
                            for c in 0..s.length {
                                mapped += 1;
                                if !plan.is_live && self.is_cluster_used(lcn.saturating_add(c)) {
                                    unit_damaged = true;
                                } else if !plan.is_live {
                                    free += 1;
                                }
                            }
                            prefix_clusters += s.length;
                            allocated_prefix.push(*s);
                        }
                        None => saw_sparse = true,
                    }
                }
                if unit_damaged {
                    record_damage(&mut damage, pos, pos + expected);
                    write_zeros_multi(&mut hash, out, expected)?;
                    pos += expected;
                    continue;
                }
                if prefix_clusters >= unit_clusters {
                    // Full un-compressed unit stored verbatim.
                    let raw = read_raw_runs(
                        media,
                        &self.geometry,
                        &allocated_prefix,
                        MAX_LZNT1_UNIT_BYTES,
                    )?;
                    let take = raw.len().min(expected as usize);
                    let chunk = raw.get(..take).unwrap_or_default();
                    nonzero |= chunk.iter().any(|&b| b != 0);
                    hash.update(chunk);
                    out.write_all(chunk)?;
                    if (take as u64) < expected {
                        write_zeros_multi(&mut hash, out, expected - take as u64)?;
                    }
                } else {
                    // Compressed unit: read prefix clusters and decompress with LZNT1.
                    let raw = read_raw_runs(
                        media,
                        &self.geometry,
                        &allocated_prefix,
                        MAX_LZNT1_UNIT_BYTES,
                    )?;
                    let cap = usize::try_from(MAX_LZNT1_UNIT_BYTES).unwrap_or(32 << 20);
                    let exp_usize = usize::try_from(expected).unwrap_or(cap);
                    match lznt1::decompress(&raw, exp_usize, cap) {
                        Ok(decompressed) => {
                            nonzero |= decompressed.iter().any(|&b| b != 0);
                            hash.update(&decompressed);
                            out.write_all(&decompressed)?;
                            if (decompressed.len() as u64) < expected {
                                record_damage(
                                    &mut damage,
                                    pos + decompressed.len() as u64,
                                    pos + expected,
                                );
                                write_zeros_multi(
                                    &mut hash,
                                    out,
                                    expected - decompressed.len() as u64,
                                )?;
                            }
                        }
                        Err(_) => {
                            record_damage(&mut damage, pos, pos + expected);
                            write_zeros_multi(&mut hash, out, expected)?;
                        }
                    }
                }
                pos += expected;
            }
            if pos < effective_size {
                record_damage(&mut damage, pos, effective_size);
                write_zeros_multi(&mut hash, out, effective_size - pos)?;
            }
            if size_capped {
                record_damage(&mut damage, effective_size, plan.size);
            }
        } else {
            // Standard non-resident stream (may contain sparse runs and fragmented runs).
            let cluster = u64::from(self.geometry.cluster_bytes);
            let mut pos = 0u64;
            let mut buf = Vec::new();
            for run in &plan.runs {
                if pos >= effective_size {
                    break;
                }
                let run_start = run.vcn.saturating_mul(cluster);
                if pos < run_start {
                    let gap = (run_start - pos).min(effective_size - pos);
                    record_damage(&mut damage, pos, pos + gap);
                    write_zeros_multi(&mut hash, out, gap)?;
                    pos += gap;
                }
                let run_bytes = run.length.saturating_mul(cluster);
                let mut left = run_bytes.min(effective_size - pos);
                match run.lcn {
                    None => {
                        // Sparse run: intentionally zero bytes, not damage.
                        write_zeros_multi(&mut hash, out, left)?;
                        pos += left;
                    }
                    Some(lcn) => {
                        let mut c_idx = 0u64;
                        while left > 0 {
                            let step = left.min(cluster);
                            let c = lcn.saturating_add(c_idx);
                            mapped += 1;
                            if !plan.is_live && self.is_cluster_used(c) {
                                record_damage(&mut damage, pos, pos + step);
                                write_zeros_multi(&mut hash, out, step)?;
                            } else if let Some(at) = self.geometry.cluster_offset(c)
                                && at.checked_add(step).is_some_and(|e| e <= media.len())
                            {
                                if !plan.is_live {
                                    free += 1;
                                }
                                buf.resize(step as usize, 0);
                                media.read(at, &mut buf)?;
                                nonzero |= buf.iter().any(|&b| b != 0);
                                hash.update(&buf);
                                out.write_all(&buf)?;
                            } else {
                                record_damage(&mut damage, pos, pos + step);
                                write_zeros_multi(&mut hash, out, step)?;
                            }
                            pos += step;
                            left -= step;
                            c_idx += 1;
                        }
                    }
                }
            }
            if pos < effective_size {
                record_damage(&mut damage, pos, effective_size);
                write_zeros_multi(&mut hash, out, effective_size - pos)?;
            }
            if size_capped {
                record_damage(&mut damage, effective_size, plan.size);
            }
        }

        event.status = if plan.is_live {
            if !damage.is_empty() || media.impaired() || plan.incomplete {
                "PARTIAL"
            } else {
                "LIVE"
            }
        } else if !damage.is_empty() {
            "PARTIAL"
        } else if media.impaired() {
            "UNVERIFIED"
        } else if plan.size > 0 && !plan.all_sparse && !nonzero {
            "TRIMMED_SUSPECT"
        } else {
            // Honest status: Ext's VERIFIED requires JBD2-level verified provenance.
            "UNVERIFIED"
        }
        .into();

        let digests = hash.finalize();
        let mut candidate = Candidate {
            event,
            free_block_ratio: if plan.is_live {
                0.0
            } else if mapped == 0 {
                if plan.all_sparse { 1.0 } else { 0.0 }
            } else {
                free as f64 / mapped as f64
            },
            damaged_ranges: damage,
            content_sha256: digests.sha256.clone(),
            content_sha1: None,
            content_md5: None,
            entropy: None,
            mime: None,
            yara_matches: Vec::new(),
        };
        forensics::enrich_candidate(&mut candidate, digests);
        Ok(candidate)
    }

    /// Compute SHA-256 of a live file or ADS stream (read-only without mounting).
    pub(crate) fn live_sha256(
        &self,
        media: &mut impl Media,
        node: &LiveNode,
    ) -> Result<std::result::Result<String, &'static str>> {
        if node.encrypted {
            return Ok(Err("EFS_ENCRYPTED"));
        }
        let Some(rec) = self.records.get(&node.mft_rec) else {
            return Ok(Err("MFT_RECORD_MISSING"));
        };
        let Some(stream) = rec
            .data_streams()
            .into_iter()
            .find(|s| s.name == node.stream_name)
        else {
            return Ok(Err("STREAM_MISSING"));
        };
        if stream.incomplete {
            return Ok(Err("ATTR_LIST_INCOMPLETE"));
        }
        let mut hash = Sha256::new();
        if !stream.non_resident {
            let bytes = stream.resident_bytes.unwrap_or_default();
            hash.update(&bytes);
            return Ok(Ok(format!("{:x}", hash.finalize())));
        }
        let max_size = media.len().saturating_mul(2).max(16 << 20);
        if stream.data_size > max_size {
            return Ok(Err("IMPLAUSIBLE_FILE_SIZE"));
        }
        let cluster = u64::from(self.geometry.cluster_bytes);
        if stream.compressed {
            let Some(unit_clusters) = stream.unit_clusters() else {
                return Ok(Err("INVALID_COMPRESSION_UNIT"));
            };
            let unit_bytes = unit_clusters
                .checked_mul(cluster)
                .ok_or_else(|| invalid("NTFS compression unit overflow"))?;
            let max_vcn = stream.data_size.div_ceil(cluster);
            let mut pos = 0u64;
            for (unit_start_vcn, slices) in
                runs::slice_by_unit(&stream.runs, unit_clusters, max_vcn)
            {
                let logical_start = unit_start_vcn.saturating_mul(cluster);
                if logical_start >= stream.data_size {
                    break;
                }
                let expected = (stream.data_size - logical_start).min(unit_bytes);
                if pos < logical_start {
                    let gap = logical_start - pos;
                    write_zeros(&mut hash, &mut std::io::sink(), gap)?;
                    pos = logical_start;
                }
                if slices.iter().all(|s| s.lcn.is_none()) {
                    write_zeros(&mut hash, &mut std::io::sink(), expected)?;
                    pos += expected;
                    continue;
                }
                let mut prefix = Vec::new();
                let mut prefix_clusters = 0u64;
                for s in &slices {
                    if s.lcn.is_some() {
                        prefix.push(*s);
                        prefix_clusters += s.length;
                    } else {
                        break;
                    }
                }
                let Ok(raw) = read_raw_runs(media, &self.geometry, &prefix, MAX_LZNT1_UNIT_BYTES)
                else {
                    return Ok(Err("CLUSTER_OUT_OF_RANGE"));
                };
                if prefix_clusters >= unit_clusters {
                    let take = raw.len().min(expected as usize);
                    hash.update(raw.get(..take).unwrap_or_default());
                    if (take as u64) < expected {
                        write_zeros(&mut hash, &mut std::io::sink(), expected - take as u64)?;
                    }
                } else {
                    let cap = usize::try_from(MAX_LZNT1_UNIT_BYTES).unwrap_or(32 << 20);
                    let Ok(decompressed) = lznt1::decompress(&raw, expected as usize, cap) else {
                        return Ok(Err("LZNT1_CORRUPT"));
                    };
                    hash.update(&decompressed);
                    if (decompressed.len() as u64) < expected {
                        write_zeros(
                            &mut hash,
                            &mut std::io::sink(),
                            expected - decompressed.len() as u64,
                        )?;
                    }
                }
                pos += expected;
            }
            if pos < stream.data_size {
                write_zeros(&mut hash, &mut std::io::sink(), stream.data_size - pos)?;
            }
            return Ok(Ok(format!("{:x}", hash.finalize())));
        }

        let mut left = stream.data_size;
        for run in &stream.runs {
            if left == 0 {
                break;
            }
            let len = run.length.saturating_mul(cluster).min(left);
            match run.lcn {
                None => {
                    write_zeros(&mut hash, &mut std::io::sink(), len)?;
                    left -= len;
                }
                Some(lcn) => {
                    let Some(mut pos) = self.geometry.cluster_offset(lcn) else {
                        return Ok(Err("CLUSTER_OUT_OF_RANGE"));
                    };
                    let mut rem = len;
                    while rem > 0 {
                        let step = rem.min(READ_CHUNK);
                        let Ok(bytes) = read_vec(media, pos, step, READ_CHUNK) else {
                            return Ok(Err("CLUSTER_OUT_OF_RANGE"));
                        };
                        hash.update(&bytes);
                        pos += step;
                        rem -= step;
                        left -= step;
                    }
                }
            }
        }
        if left > 0 {
            return Ok(Err("STREAM_TRUNCATED"));
        }
        Ok(Ok(format!("{:x}", hash.finalize())))
    }

    /// Extract all `Zone.Identifier` NTFS Alternate Data Streams across live and deleted files.
    pub(crate) fn extract_zone_identifiers(
        &self,
        media: &mut impl Media,
    ) -> Vec<(String, bool, Vec<u8>)> {
        const MAX_ZONE_BYTES: u64 = 64 * 1024;
        let mut out = Vec::new();
        for plan in &self.plans {
            if !plan.stream_name.eq_ignore_ascii_case("Zone.Identifier") {
                continue;
            }
            let Some(rec) = self.records.get(&plan.mft_rec) else {
                continue;
            };
            let Some(stream) = rec
                .data_streams()
                .into_iter()
                .find(|s| s.name.eq_ignore_ascii_case("Zone.Identifier"))
            else {
                continue;
            };
            if stream.data_size > MAX_ZONE_BYTES || stream.encrypted || stream.compressed {
                continue;
            }
            if let Ok(bytes) = read_plain_stream(media, &self.geometry, &stream, MAX_ZONE_BYTES)
                && !bytes.is_empty()
            {
                out.push((plan.path.clone(), !plan.is_live, bytes));
            }
        }
        out
    }

    /// JSON metadata for `inspect` and agent reports.
    pub(crate) fn report(&self) -> serde_json::Value {
        serde_json::json!({
            "filesystem": "ntfs",
            "label": self.label,
            "ntfs_version": self.ntfs_version.map(|(ma, mi)| format!("{ma}.{mi}")),
            "dirty": self.dirty,
            "geometry": self.geometry,
            "boot_source": self.geometry.boot_source,
            "mft_source": self.mft_source,
            "mft_records_total": self.mft_records_total,
            "mft_records_read": self.mft_records_read,
            "fixup_errors": self.fixup_errors,
            "allocation_bitmap": self.bitmap.is_some(),
            "efs_encrypted_files_present": self.efs_seen,
            "live_entries": self.live.len(),
            "deleted_files": self.plans.len(),
            "journal": self.logfile.present || self.usn.present,
            "logfile": {
                "present": self.logfile.present,
                "readable": self.logfile.readable,
                "restart_pages": self.logfile.restart_pages,
                "record_pages": self.logfile.record_pages,
                "fixup_errors": self.logfile.fixup_errors,
                "current_lsn": self.logfile.current_lsn,
                "oldest_lsn": self.logfile.oldest_lsn,
                "wrapped": self.logfile.wrapped,
                "delete_ops": self.logfile.delete_ops,
            },
            "usn_journal": {
                "present": self.usn.present,
                "records_parsed": self.usn.records_parsed,
                "delete_records": self.usn.delete_records,
                "sparse_skipped_bytes": self.usn.sparse_skipped_bytes,
                "truncated": self.usn.truncated,
                "oldest_timestamp": self.usn.oldest_timestamp,
                "latest_timestamp": self.usn.latest_timestamp,
            },
        })
    }
}

/// Read one `INDX` block at logical byte offset `vcn_byte` inside `$INDEX_ALLOCATION` runs.
fn read_indx_block_at(
    media: &mut impl Media,
    geom: &BootGeometry,
    runs: &[DataRun],
    vcn_byte: u64,
    block_size: u64,
) -> Option<Vec<u8>> {
    let end = vcn_byte.checked_add(block_size)?;
    let cluster = u64::from(geom.cluster_bytes);
    let mut out = vec![0u8; usize::try_from(block_size).ok()?];
    let mut filled = 0u64;
    for run in runs {
        let r_start = run.vcn.checked_mul(cluster)?;
        let r_end = r_start.checked_add(run.length.checked_mul(cluster)?)?;
        let lo = vcn_byte.max(r_start);
        let hi = end.min(r_end);
        if lo >= hi {
            continue;
        }
        let lcn = run.lcn?;
        let src_off = geom.cluster_offset(lcn)?.checked_add(lo - r_start)?;
        if src_off.checked_add(hi - lo)? > media.len() {
            return None;
        }
        let dst_off = usize::try_from(lo - vcn_byte).ok()?;
        let len = usize::try_from(hi - lo).ok()?;
        if let Some(dst) = out.get_mut(dst_off..dst_off + len) {
            media.read(src_off, dst).ok()?;
            filled += hi - lo;
        }
    }
    (filled == block_size).then_some(out)
}

fn record_damage(damage: &mut Vec<[u64; 2]>, start: u64, end: u64) {
    if start >= end {
        return;
    }
    match damage.last_mut() {
        Some(last) if last[1] == start => last[1] = end,
        _ => damage.push([start, end]),
    }
}

fn write_zeros(hash: &mut Sha256, out: &mut dyn Write, mut len: u64) -> Result<()> {
    let zeros = vec![0u8; (len.min(READ_CHUNK)) as usize];
    while len > 0 {
        let n = len.min(zeros.len() as u64) as usize;
        let chunk = zeros.get(..n).unwrap_or_default();
        hash.update(chunk);
        out.write_all(chunk)?;
        len -= n as u64;
    }
    Ok(())
}

fn write_zeros_multi(
    hash: &mut forensics::hashes::MultiHasher,
    out: &mut dyn Write,
    mut len: u64,
) -> Result<()> {
    let zeros = vec![0u8; (len.min(READ_CHUNK)) as usize];
    while len > 0 {
        let n = len.min(zeros.len() as u64) as usize;
        let chunk = zeros.get(..n).unwrap_or_default();
        hash.update(chunk);
        out.write_all(chunk)?;
        len -= n as u64;
    }
    Ok(())
}
