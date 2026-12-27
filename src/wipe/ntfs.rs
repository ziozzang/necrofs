//! Selective zero-fill planner for NTFS volumes.
//!
//! Zeroes unshared non-resident data clusters, scrubs resident `$DATA` / non-resident runlists /
//! `$FILE_NAME` bytes in matched MFT records (preserving valid USA fixup arrays), scrubs matched
//! `$I30` directory index entries when wiping live files, masks matching MFT-reference records in
//! `$UsnJrnl:$J` (preserving 8-byte alignment for subsequent records), and masks matching redo/undo
//! records inside `$LogFile` `RCRD` pages (re-sealing USA fixups).

use super::io::{Patch, PatchData, SkippedRange, WipePlan};
use super::path_matches;
use crate::error::Result;
use crate::fs_ntfs::{
    Volume,
    layout::*,
    mft::{DataStream, apply_fixups, parse_attribute_list, reseal_fixups},
    runs::DataRun,
};
use crate::progress::Progress;
use crate::safety::reader::BlockReader;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Translate an MFT record index into its physical byte offset inside the volume via `$MFT` runs.
fn mft_record_offset(geom: &BootGeometry, mft_runs: &[DataRun], rec_idx: u64) -> Option<u64> {
    let rec_size = u64::from(geom.mft_record_size);
    let target = rec_idx.checked_mul(rec_size)?;
    let target_end = target.checked_add(rec_size)?;
    let cluster = u64::from(geom.cluster_bytes);
    for run in mft_runs {
        let r_start = run.vcn.checked_mul(cluster)?;
        let r_end = r_start.checked_add(run.length.checked_mul(cluster)?)?;
        if target >= r_start && target_end <= r_end {
            let lcn = run.lcn?;
            return geom.cluster_offset(lcn)?.checked_add(target - r_start);
        }
    }
    None
}

/// Scrub resident `$DATA` payloads, non-resident `$DATA` runlists, and `$FILE_NAME` names
/// inside a raw MFT `FILE` record buffer (unsealing and re-sealing USA fixups).
fn scrub_mft_record(
    raw: &mut [u8],
    wipe_all_streams: bool,
    wipe_streams: &HashSet<String>,
    wipe_names: bool,
) -> bool {
    if raw.get(0..4) != Some(MFT_MAGIC.as_slice()) {
        return false;
    }
    if apply_fixups(raw, REC_USA_OFFSET, REC_USA_COUNT).is_err() {
        return false;
    }
    let first_attr = usize::from(u16::from_le_bytes([
        raw[REC_FIRST_ATTR],
        raw[REC_FIRST_ATTR + 1],
    ]));
    let bytes_used = u32::from_le_bytes([
        raw[REC_BYTES_USED],
        raw[REC_BYTES_USED + 1],
        raw[REC_BYTES_USED + 2],
        raw[REC_BYTES_USED + 3],
    ]) as usize;
    let limit = bytes_used.min(raw.len());
    if first_attr < REC_MIN_HEADER || first_attr > limit {
        return false;
    }

    let mut changed = false;
    let mut pos = first_attr;
    let mut seen = 0usize;
    while pos + 8 <= limit && seen < MAX_ATTRS_PER_RECORD {
        seen += 1;
        let attr_type = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = u32::from_le_bytes([
            raw[pos + ATTR_LENGTH],
            raw[pos + ATTR_LENGTH + 1],
            raw[pos + ATTR_LENGTH + 2],
            raw[pos + ATTR_LENGTH + 3],
        ]) as usize;
        if attr_len < 16 || !attr_len.is_multiple_of(8) || pos + attr_len > limit {
            break;
        }
        let attr_end = pos + attr_len;
        let non_resident = raw[pos + ATTR_NON_RESIDENT] != 0;
        let name_len = usize::from(raw[pos + ATTR_NAME_LEN]);
        let name_off = usize::from(u16::from_le_bytes([
            raw[pos + ATTR_NAME_OFFSET],
            raw[pos + ATTR_NAME_OFFSET + 1],
        ]));
        let attr_name = if name_len > 0 && name_off + name_len * 2 <= attr_len {
            decode_utf16le(&raw[pos + name_off..pos + name_off + name_len * 2])
        } else {
            String::new()
        };

        if !non_resident {
            let vlen = u32::from_le_bytes([
                raw[pos + ATTR_RES_VALUE_LEN],
                raw[pos + ATTR_RES_VALUE_LEN + 1],
                raw[pos + ATTR_RES_VALUE_LEN + 2],
                raw[pos + ATTR_RES_VALUE_LEN + 3],
            ]) as usize;
            let voff = usize::from(u16::from_le_bytes([
                raw[pos + ATTR_RES_VALUE_OFFSET],
                raw[pos + ATTR_RES_VALUE_OFFSET + 1],
            ]));
            if voff >= ATTR_RES_HEADER_LEN && pos + voff + vlen <= attr_end {
                let vs = pos + voff;
                let ve = vs + vlen;
                match attr_type {
                    AT_DATA if wipe_all_streams || wipe_streams.contains(&attr_name) => {
                        raw[vs..ve].fill(0);
                        raw[pos + ATTR_RES_VALUE_LEN..pos + ATTR_RES_VALUE_LEN + 4].fill(0);
                        changed = true;
                    }
                    AT_FILE_NAME if wipe_names && vlen >= FN_NAME => {
                        let fn_nlen = usize::from(raw[vs + FN_NAME_LEN]);
                        let fn_end = (vs + FN_NAME + fn_nlen * 2).min(ve);
                        raw[vs + FN_NAME..fn_end].fill(0);
                        raw[vs + FN_NAME_LEN] = 0;
                        // Clear timestamps and size fields inside $FILE_NAME too.
                        raw[vs + FN_CREATED..vs + FN_ACCESSED + 8].fill(0);
                        raw[vs + FN_REAL_SIZE..vs + FN_REAL_SIZE + 8].fill(0);
                        changed = true;
                    }
                    _ => {}
                }
            }
        } else if attr_type == AT_DATA
            && attr_len >= ATTR_NR_HEADER_LEN
            && (wipe_all_streams || wipe_streams.contains(&attr_name))
        {
            let run_off = usize::from(u16::from_le_bytes([
                raw[pos + ATTR_NR_RUN_OFFSET],
                raw[pos + ATTR_NR_RUN_OFFSET + 1],
            ]));
            if run_off >= ATTR_NR_HEADER_LEN && run_off <= attr_len {
                raw[pos + run_off..attr_end].fill(0);
                // Clear allocated/data/initialized size fields at 0x28..0x40.
                raw[pos + 0x28..pos + 0x40].fill(0);
                changed = true;
            }
        }
        pos = attr_end;
    }

    if changed && reseal_fixups(raw, REC_USA_OFFSET, REC_USA_COUNT).is_err() {
        return false;
    }
    changed
}

/// Scrub matching `$I30` index entries inside an `$INDEX_ROOT` or `INDX` node buffer (keeping
/// `entry_len` and `is_last` intact).
fn scrub_index_node(
    buf: &mut [u8],
    node_off: usize,
    node_max: usize,
    matched_refs: &HashSet<(u64, u16)>,
) -> bool {
    if node_off + NODE_HEADER_LEN > buf.len() {
        return false;
    }
    let first_entry = u32::from_le_bytes([
        buf[node_off],
        buf[node_off + 1],
        buf[node_off + 2],
        buf[node_off + 3],
    ]) as usize;
    let total_size = u32::from_le_bytes([
        buf[node_off + 4],
        buf[node_off + 5],
        buf[node_off + 6],
        buf[node_off + 7],
    ]) as usize;
    if first_entry < NODE_HEADER_LEN || total_size > node_max || first_entry > total_size {
        return false;
    }
    let node_end = (node_off + total_size).min(buf.len());
    let mut pos = node_off + first_entry;
    let mut changed = false;
    let mut guard = 0usize;
    while pos + 16 <= node_end && guard < 16_384 {
        guard += 1;
        let mref = u64::from_le_bytes([
            buf[pos],
            buf[pos + 1],
            buf[pos + 2],
            buf[pos + 3],
            buf[pos + 4],
            buf[pos + 5],
            buf[pos + 6],
            buf[pos + 7],
        ]);
        let (rec, seq) = split_mft_ref(mref);
        let elen = usize::from(u16::from_le_bytes([
            buf[pos + IE_LEN],
            buf[pos + IE_LEN + 1],
        ]));
        let klen = usize::from(u16::from_le_bytes([
            buf[pos + IE_KEY_LEN],
            buf[pos + IE_KEY_LEN + 1],
        ]));
        let flags = u16::from_le_bytes([buf[pos + IE_FLAGS], buf[pos + IE_FLAGS + 1]]);
        if elen < 16 || !elen.is_multiple_of(8) || pos + elen > node_end {
            break;
        }
        let is_last = flags & IE_FLAG_LAST != 0;
        if !is_last && matched_refs.contains(&(rec, seq)) && klen >= FN_NAME {
            let ks = pos + IE_KEY;
            let ke = (ks + klen).min(pos + elen);
            if ke >= ks + FN_NAME {
                let nlen = usize::from(buf[ks + FN_NAME_LEN]);
                let name_end = (ks + FN_NAME + nlen * 2).min(ke);
                buf[ks + FN_NAME..name_end].fill(0);
                buf[ks + FN_NAME_LEN] = 0;
                buf[pos..pos + 8].fill(0); // Clear MFT reference.
                changed = true;
            }
        }
        if is_last {
            break;
        }
        pos += elen;
    }
    changed
}

/// Scrub matching `$INDEX_ROOT` entries inside a parent directory's MFT record.
fn scrub_parent_index_root(raw: &mut [u8], matched_refs: &HashSet<(u64, u16)>) -> bool {
    if raw.get(0..4) != Some(MFT_MAGIC.as_slice()) {
        return false;
    }
    if apply_fixups(raw, REC_USA_OFFSET, REC_USA_COUNT).is_err() {
        return false;
    }
    let first_attr = usize::from(u16::from_le_bytes([
        raw[REC_FIRST_ATTR],
        raw[REC_FIRST_ATTR + 1],
    ]));
    let bytes_used = u32::from_le_bytes([
        raw[REC_BYTES_USED],
        raw[REC_BYTES_USED + 1],
        raw[REC_BYTES_USED + 2],
        raw[REC_BYTES_USED + 3],
    ]) as usize;
    let limit = bytes_used.min(raw.len());
    let mut changed = false;
    let mut pos = first_attr;
    while pos + 8 <= limit {
        let attr_type = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = u32::from_le_bytes([
            raw[pos + ATTR_LENGTH],
            raw[pos + ATTR_LENGTH + 1],
            raw[pos + ATTR_LENGTH + 2],
            raw[pos + ATTR_LENGTH + 3],
        ]) as usize;
        if attr_len < 16 || !attr_len.is_multiple_of(8) || pos + attr_len > limit {
            break;
        }
        if attr_type == AT_INDEX_ROOT && raw[pos + ATTR_NON_RESIDENT] == 0 {
            let vlen = u32::from_le_bytes([
                raw[pos + ATTR_RES_VALUE_LEN],
                raw[pos + ATTR_RES_VALUE_LEN + 1],
                raw[pos + ATTR_RES_VALUE_LEN + 2],
                raw[pos + ATTR_RES_VALUE_LEN + 3],
            ]) as usize;
            let voff = usize::from(u16::from_le_bytes([
                raw[pos + ATTR_RES_VALUE_OFFSET],
                raw[pos + ATTR_RES_VALUE_OFFSET + 1],
            ]));
            if voff >= ATTR_RES_HEADER_LEN
                && pos + voff + vlen <= pos + attr_len
                && vlen >= IR_NODE_HEADER + NODE_HEADER_LEN
            {
                let vs = pos + voff;
                if scrub_index_node(
                    &mut raw[vs..vs + vlen],
                    IR_NODE_HEADER,
                    vlen - IR_NODE_HEADER,
                    matched_refs,
                ) {
                    changed = true;
                }
            }
        }
        pos += attr_len;
    }
    if changed && reseal_fixups(raw, REC_USA_OFFSET, REC_USA_COUNT).is_err() {
        return false;
    }
    changed
}

/// Zero all matching `USN_RECORD_V2`/`V3` entries in an allocated `$UsnJrnl:$J` buffer while
/// keeping 8-byte alignment intact for all surviving records.
fn scrub_usn_cluster(buf: &mut [u8], matched_refs: &HashSet<(u64, u16)>) -> usize {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos + 8 <= buf.len() {
        let rec_len =
            u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
        if rec_len == 0 {
            pos += 8;
            continue;
        }
        if !(USN_V2_MIN_LEN..=65_536).contains(&rec_len) || !rec_len.is_multiple_of(8) {
            pos += 8;
            continue;
        }
        if pos + rec_len > buf.len() {
            break;
        }
        let major = u16::from_le_bytes([buf[pos + USN_MAJOR_VER], buf[pos + USN_MAJOR_VER + 1]]);
        let layout = match major {
            2 => Some((
                USN_V2_FILE_REF,
                USN_V2_NAME_LEN,
                USN_V2_NAME_OFF,
                USN_V2_MIN_LEN,
            )),
            3 if rec_len >= USN_V3_MIN_LEN => Some((
                USN_V3_FILE_REF,
                USN_V3_NAME_LEN,
                USN_V3_NAME_OFF,
                USN_V3_MIN_LEN,
            )),
            _ => None,
        };
        if let Some((fref_rel, nlen_rel, noff_rel, min_hdr)) = layout {
            let name_len = usize::from(u16::from_le_bytes([
                buf[pos + nlen_rel],
                buf[pos + nlen_rel + 1],
            ]));
            let name_off = usize::from(u16::from_le_bytes([
                buf[pos + noff_rel],
                buf[pos + noff_rel + 1],
            ]));
            if name_off < min_hdr || !name_len.is_multiple_of(2) || name_off + name_len > rec_len {
                pos += 8;
                continue;
            }
            let off = pos + fref_rel;
            let fref = u64::from_le_bytes([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
                buf[off + 4],
                buf[off + 5],
                buf[off + 6],
                buf[off + 7],
            ]);
            let (rec, seq) = split_mft_ref(fref);
            if matched_refs.contains(&(rec, seq)) {
                buf[pos..pos + rec_len].fill(0);
                count += 1;
            }
            pos += rec_len;
        } else {
            pos += 8;
        }
    }
    count
}

/// Scrub matching redo/undo client records inside one `$LogFile` `RCRD` page while preserving
/// the record chain and re-sealing USA fixups.
fn scrub_logfile_rcrd_page(
    page: &mut [u8],
    matched_lsns: &HashSet<u64>,
    exclusive_vcns: &HashSet<u64>,
) -> bool {
    if page.get(0..4) != Some(RCRD_MAGIC.as_slice()) {
        return false;
    }
    if apply_fixups(page, RCRD_USA_OFFSET, RCRD_USA_COUNT).is_err() {
        return false;
    }
    let next_rec_off = usize::from(u16::from_le_bytes([
        page[RCRD_NEXT_REC_OFF],
        page[RCRD_NEXT_REC_OFF + 1],
    ]));
    let usa_end = usize::from(u16::from_le_bytes([
        page[RCRD_USA_OFFSET],
        page[RCRD_USA_OFFSET + 1],
    ])) + usize::from(u16::from_le_bytes([
        page[RCRD_USA_COUNT],
        page[RCRD_USA_COUNT + 1],
    ])) * 2;
    let mut rec_pos = usa_end.max(0x30).next_multiple_of(8);
    let page_limit = if next_rec_off > rec_pos && next_rec_off <= page.len() {
        next_rec_off
    } else {
        page.len()
    };

    let mut changed = false;
    let mut per_page = 0usize;
    while rec_pos + LREC_HEADER_LEN <= page_limit && per_page < 512 {
        per_page += 1;
        let this_lsn = u64::from_le_bytes([
            page[rec_pos + LREC_THIS_LSN],
            page[rec_pos + LREC_THIS_LSN + 1],
            page[rec_pos + LREC_THIS_LSN + 2],
            page[rec_pos + LREC_THIS_LSN + 3],
            page[rec_pos + LREC_THIS_LSN + 4],
            page[rec_pos + LREC_THIS_LSN + 5],
            page[rec_pos + LREC_THIS_LSN + 6],
            page[rec_pos + LREC_THIS_LSN + 7],
        ]);
        if this_lsn == 0 {
            break;
        }
        let data_len = u32::from_le_bytes([
            page[rec_pos + LREC_CLIENT_DATA_LEN],
            page[rec_pos + LREC_CLIENT_DATA_LEN + 1],
            page[rec_pos + LREC_CLIENT_DATA_LEN + 2],
            page[rec_pos + LREC_CLIENT_DATA_LEN + 3],
        ]) as usize;
        let rec_type = u32::from_le_bytes([
            page[rec_pos + LREC_RECORD_TYPE],
            page[rec_pos + LREC_RECORD_TYPE + 1],
            page[rec_pos + LREC_RECORD_TYPE + 2],
            page[rec_pos + LREC_RECORD_TYPE + 3],
        ]);
        let data_start = rec_pos + LREC_HEADER_LEN;
        let aligned_len = data_len.next_multiple_of(8);
        let Some(data_end) = data_start.checked_add(aligned_len) else {
            break;
        };
        if data_end > page.len() {
            break;
        }
        if rec_type == 1 && data_len >= NTFS_OP_MIN_LEN {
            let vcn_off = data_start + NTFS_OP_TARGET_VCN;
            let target_vcn = u64::from_le_bytes([
                page[vcn_off],
                page[vcn_off + 1],
                page[vcn_off + 2],
                page[vcn_off + 3],
                page[vcn_off + 4],
                page[vcn_off + 5],
                page[vcn_off + 6],
                page[vcn_off + 7],
            ]);
            if matched_lsns.contains(&this_lsn) || exclusive_vcns.contains(&target_vcn) {
                page[data_start..data_start + data_len].fill(0);
                // Mark record type 0 (not a ClientRecord) while keeping LSN/length so later
                // records on the same RCRD page remain intact and parseable.
                page[rec_pos + LREC_RECORD_TYPE..rec_pos + LREC_RECORD_TYPE + 4].fill(0);
                changed = true;
            }
        }
        rec_pos = data_end;
    }

    if changed && reseal_fixups(page, RCRD_USA_OFFSET, RCRD_USA_COUNT).is_err() {
        return false;
    }
    changed
}

fn stream_byte_offset(geom: &BootGeometry, stream: &DataStream, logical: u64) -> Option<u64> {
    let cluster = u64::from(geom.cluster_bytes);
    for run in &stream.runs {
        let r_start = run.vcn.checked_mul(cluster)?;
        let r_end = r_start.checked_add(run.length.checked_mul(cluster)?)?;
        if logical >= r_start && logical < r_end {
            let lcn = run.lcn?;
            return geom.cluster_offset(lcn)?.checked_add(logical - r_start);
        }
    }
    None
}

/// Build the selective wipe plan for an NTFS volume.
pub(crate) fn plan(
    reader: &mut BlockReader,
    patterns: &[String],
    clear_journal: bool,
    progress: &Progress,
) -> Result<WipePlan> {
    let mut vol = Volume::open(reader, progress)?;
    let geom = vol.geometry;
    let mut plan = WipePlan {
        filesystem: "ntfs",
        ..Default::default()
    };
    let Some(mft_stream) = vol.records.get(&MFT_REC_MFT).and_then(|r| {
        r.data_streams()
            .into_iter()
            .find(|s| s.name.is_empty() && s.non_resident)
    }) else {
        return Err(crate::error::Error::Invalid(
            "NTFS $MFT stream is missing".into(),
        ));
    };

    let cluster = u64::from(geom.cluster_bytes);
    let mut protected_clusters: HashSet<u64> = HashSet::new();
    // Protect system metadata clusters ($MFT, $MFTMirr, $LogFile, $Bitmap, $UsnJrnl).
    for sys_id in [
        MFT_REC_MFT,
        MFT_REC_LOG_FILE,
        MFT_REC_BITMAP,
        MFT_REC_EXTEND,
    ] {
        if let Some(r) = vol.records.get(&sys_id) {
            for s in r.data_streams() {
                for run in s.runs {
                    if let Some(lcn) = run.lcn {
                        for c in lcn..lcn.saturating_add(run.length) {
                            protected_clusters.insert(c);
                        }
                    }
                }
            }
            for run in r.index_alloc_runs("$I30") {
                if let Some(lcn) = run.lcn {
                    for c in lcn..lcn.saturating_add(run.length) {
                        protected_clusters.insert(c);
                    }
                }
            }
        }
    }
    protected_clusters.insert(geom.mft_mirr_lcn);

    let mut matched_streams_by_rec: BTreeMap<u64, (u16, HashSet<String>, bool, bool)> =
        BTreeMap::new(); // (seq, stream_names, wipe_all_and_names, is_live)
    let mut protected_live_rec_ids: HashSet<u64> = HashSet::new();
    let mut protected_lsns: HashSet<u64> = HashSet::new();
    let mut matched_refs_full: HashSet<(u64, u16)> = HashSet::new();
    let mut target_clusters: BTreeSet<u64> = BTreeSet::new();
    let mut matched_live_clusters: HashSet<u64> = HashSet::new();

    // Walk live nodes.
    let mut live_by_rec: BTreeMap<u64, Vec<&crate::fs_ntfs::volume::LiveNode>> = BTreeMap::new();
    for node in &vol.live {
        if node.directory {
            if let Some(r) = vol.records.get(&node.mft_rec) {
                for run in r.index_alloc_runs("$I30") {
                    if let Some(lcn) = run.lcn {
                        for c in lcn..lcn.saturating_add(run.length) {
                            protected_clusters.insert(c);
                        }
                    }
                }
            }
            continue;
        }
        live_by_rec.entry(node.mft_rec).or_default().push(node);
    }
    for (rec_id, nodes) in live_by_rec {
        if rec_id < 16 {
            continue;
        }
        let Some(rec) = vol.records.get(&rec_id) else {
            continue;
        };
        let streams = rec.data_streams();
        let mut rec_matched_any = false;
        let mut rec_unmatched_any = false;
        for node in &nodes {
            let is_match = path_matches(patterns, &node.path, true);
            if is_match {
                rec_matched_any = true;
                plan.matched_paths.push(node.path.clone());
                let e = matched_streams_by_rec
                    .entry(rec_id)
                    .or_insert_with(|| (rec.sequence_number, HashSet::new(), false, true));
                e.1.insert(node.stream_name.clone());
                if let Some(st) = streams.iter().find(|s| s.name == node.stream_name) {
                    for run in &st.runs {
                        if let Some(lcn) = run.lcn {
                            for c in lcn..lcn.saturating_add(run.length) {
                                target_clusters.insert(c);
                                matched_live_clusters.insert(c);
                            }
                        }
                    }
                }
            } else {
                rec_unmatched_any = true;
                if let Some(st) = streams.iter().find(|s| s.name == node.stream_name) {
                    for run in &st.runs {
                        if let Some(lcn) = run.lcn {
                            for c in lcn..lcn.saturating_add(run.length) {
                                protected_clusters.insert(c);
                            }
                        }
                    }
                }
            }
        }
        if rec_unmatched_any {
            protected_live_rec_ids.insert(rec_id);
            if rec.logfile_seq > 0 {
                protected_lsns.insert(rec.logfile_seq);
            }
        } else if rec_matched_any {
            if let Some(e) = matched_streams_by_rec.get_mut(&rec_id) {
                e.2 = true;
            }
            matched_refs_full.insert((rec_id, rec.sequence_number));
        }
    }

    let wipe_ads_with_primary = patterns.iter().any(|pat| !pat.contains(':'));
    // Walk deleted plans.
    let mut del_matched_count: BTreeMap<u64, usize> = BTreeMap::new();
    let mut del_unmatched_count: BTreeMap<u64, usize> = BTreeMap::new();
    let mut del_primary_matched_recs: HashSet<u64> = HashSet::new();
    if wipe_ads_with_primary {
        for p in &vol.plans {
            if p.stream_name.is_empty() && path_matches(patterns, &p.path, true) {
                del_primary_matched_recs.insert(p.mft_rec);
            }
        }
    }
    for p in &vol.plans {
        let matched = path_matches(patterns, &p.path, true)
            || (!p.stream_name.is_empty() && del_primary_matched_recs.contains(&p.mft_rec));
        if matched {
            plan.matched_paths.push(p.path.clone());
            *del_matched_count.entry(p.mft_rec).or_default() += 1;
            let e = matched_streams_by_rec
                .entry(p.mft_rec)
                .or_insert_with(|| (p.seq, HashSet::new(), false, false));
            e.1.insert(p.stream_name.clone());
            for run in &p.runs {
                if let Some(lcn) = run.lcn {
                    for c in lcn..lcn.saturating_add(run.length) {
                        target_clusters.insert(c);
                    }
                }
            }
        } else {
            *del_unmatched_count.entry(p.mft_rec).or_default() += 1;
            if let Some(r) = vol.records.get(&p.mft_rec)
                && r.logfile_seq > 0
            {
                protected_lsns.insert(r.logfile_seq);
            }
            for run in &p.runs {
                if let Some(lcn) = run.lcn {
                    for c in lcn..lcn.saturating_add(run.length) {
                        protected_clusters.insert(c);
                    }
                }
            }
        }
    }
    for (rec_id, _) in del_matched_count {
        if !del_unmatched_count.contains_key(&rec_id)
            && !protected_live_rec_ids.contains(&rec_id)
            && let Some(e) = matched_streams_by_rec.get_mut(&rec_id)
        {
            e.2 = true;
            matched_refs_full.insert((rec_id, e.0));
        }
    }

    // Also include unmatched records' LSNs & VCNs for surgical $LogFile safety.
    let recs_per_cluster = (cluster / u64::from(geom.mft_record_size)).max(1);
    let mut matched_lsns: HashSet<u64> = HashSet::new();
    let mut matched_vcns: HashSet<u64> = HashSet::new();
    let mut protected_vcns: HashSet<u64> = HashSet::new();
    for (&rec_id, rec) in &vol.records {
        let vcn = rec_id / recs_per_cluster;
        if matched_refs_full.contains(&(rec_id, rec.sequence_number)) {
            if rec.logfile_seq > 0 {
                matched_lsns.insert(rec.logfile_seq);
            }
            matched_vcns.insert(vcn);
        } else {
            if rec.logfile_seq > 0 {
                protected_lsns.insert(rec.logfile_seq);
            }
            protected_vcns.insert(vcn);
        }
    }
    matched_lsns.retain(|l| !protected_lsns.contains(l));
    let exclusive_vcns: HashSet<u64> = matched_vcns
        .into_iter()
        .filter(|v| !protected_vcns.contains(v))
        .collect();

    // 1. Zero unshared non-resident data clusters.
    for c in target_clusters {
        let Some(off) = geom.cluster_offset(c) else {
            continue;
        };
        if protected_clusters.contains(&c) {
            plan.skipped.push(SkippedRange {
                offset: off,
                length: cluster,
                reason: "shared_with_other_file_or_metadata".into(),
            });
            continue;
        }
        if !matched_live_clusters.contains(&c) && vol.is_cluster_used(c) {
            plan.skipped.push(SkippedRange {
                offset: off,
                length: cluster,
                reason: "cluster_in_use".into(),
            });
            continue;
        }
        plan.patches.push(Patch {
            offset: off,
            data: PatchData::Zeros(cluster),
            kind: "data",
            detail: format!("NTFS data cluster {c}"),
        });
    }

    // 2. Scrub matched MFT records (plus any exclusive $ATTRIBUTE_LIST extension records) and
    //    preserve valid USA fixups.
    let rec_size = geom.mft_record_size as usize;
    let mut rec_ids_to_scrub: BTreeMap<u64, (HashSet<String>, bool)> = BTreeMap::new();
    for (&rec_id, &(_, ref stream_names, wipe_all_and_names, _)) in &matched_streams_by_rec {
        rec_ids_to_scrub.insert(rec_id, (stream_names.clone(), wipe_all_and_names));
        if wipe_all_and_names
            && let Some(rec) = vol.records.get(&rec_id)
            && let Some(ref al_bytes) = rec.attr_list_resident
        {
            for entry in parse_attribute_list(al_bytes) {
                if entry.mft_rec >= 16
                    && entry.mft_rec != rec_id
                    && let Some(ext) = vol.records.get(&entry.mft_rec)
                    && ext.base_rec == rec_id
                {
                    rec_ids_to_scrub.insert(entry.mft_rec, (stream_names.clone(), true));
                }
            }
        }
    }
    for (rec_id, (stream_names, wipe_all_and_names)) in rec_ids_to_scrub {
        let Some(off) = mft_record_offset(&geom, &mft_stream.runs, rec_id) else {
            continue;
        };
        let mut raw = vec![0u8; rec_size];
        if reader.read(off, &mut raw).is_err() {
            continue;
        }
        if scrub_mft_record(
            &mut raw,
            wipe_all_and_names,
            &stream_names,
            wipe_all_and_names,
        ) {
            plan.patches.push(Patch {
                offset: off,
                data: PatchData::Bytes(raw),
                kind: "mft",
                detail: format!("NTFS MFT record {rec_id} scrubbed (USA fixup updated)"),
            });
        }
    }

    // 3. Scrub live directory $INDEX_ROOT and INDX blocks for fully-wiped live files.
    let live_refs: HashSet<(u64, u16)> = matched_streams_by_rec
        .iter()
        .filter(|&(_, &(_, _, wipe_all, is_live))| wipe_all && is_live)
        .map(|(&id, &(seq, _, _, _))| (id, seq))
        .collect();
    if !live_refs.is_empty() {
        let dir_ids: Vec<u64> = vol
            .records
            .iter()
            .filter(|(_, r)| r.in_use() && r.is_directory())
            .map(|(&id, _)| id)
            .collect();
        for dir_id in dir_ids {
            if let Some(off) = mft_record_offset(&geom, &mft_stream.runs, dir_id) {
                let mut raw = vec![0u8; rec_size];
                if reader.read(off, &mut raw).is_ok()
                    && scrub_parent_index_root(&mut raw, &live_refs)
                {
                    plan.patches.push(Patch {
                        offset: off,
                        data: PatchData::Bytes(raw),
                        kind: "directory",
                        detail: format!("NTFS directory MFT {dir_id} $INDEX_ROOT scrubbed"),
                    });
                }
            }
            if let Some(dir_rec) = vol.records.get(&dir_id) {
                let ibs = dir_rec
                    .index_roots
                    .iter()
                    .find(|ir| ir.name == "$I30")
                    .map(|ir| ir.index_block_size)
                    .unwrap_or(geom.index_record_size) as usize;
                for run in dir_rec.index_alloc_runs("$I30") {
                    let Some(lcn) = run.lcn else { continue };
                    let Some(base_off) = geom.cluster_offset(lcn) else {
                        continue;
                    };
                    let total = run.length.saturating_mul(cluster) as usize;
                    let mut pos = 0usize;
                    while pos + ibs <= total && ibs >= 512 {
                        let off = base_off + pos as u64;
                        let mut blk = vec![0u8; ibs];
                        if reader.read(off, &mut blk).is_ok()
                            && blk.get(0..4) == Some(INDX_MAGIC.as_slice())
                            && apply_fixups(&mut blk, INDX_USA_OFFSET, INDX_USA_COUNT).is_ok()
                        {
                            let max_node = blk.len().saturating_sub(INDX_NODE_HEADER);
                            if scrub_index_node(&mut blk, INDX_NODE_HEADER, max_node, &live_refs)
                                && reseal_fixups(&mut blk, INDX_USA_OFFSET, INDX_USA_COUNT).is_ok()
                            {
                                plan.patches.push(Patch {
                                    offset: off,
                                    data: PatchData::Bytes(blk),
                                    kind: "directory",
                                    detail: format!(
                                        "NTFS directory MFT {dir_id} INDX block scrubbed"
                                    ),
                                });
                            }
                        }
                        pos += ibs;
                    }
                }
            }
        }
    }

    // 4. Scrub or clear $Extend\$UsnJrnl:$J and $LogFile.
    let mut journal_scrubbed = 0usize;
    if let Some(usn_stream) = vol.find_usn_j_stream(reader)
        && usn_stream.non_resident
    {
        for run in &usn_stream.runs {
            let Some(lcn) = run.lcn else { continue };
            for i in 0..run.length {
                let Some(off) = geom.cluster_offset(lcn + i) else {
                    continue;
                };
                if clear_journal {
                    plan.patches.push(Patch {
                        offset: off,
                        data: PatchData::Zeros(cluster),
                        kind: "journal",
                        detail: format!("NTFS $UsnJrnl:$J cluster {} cleared", lcn + i),
                    });
                    journal_scrubbed += 1;
                } else if !matched_refs_full.is_empty() {
                    let mut buf = vec![0u8; cluster as usize];
                    if reader.read(off, &mut buf).is_ok()
                        && scrub_usn_cluster(&mut buf, &matched_refs_full) > 0
                    {
                        plan.patches.push(Patch {
                            offset: off,
                            data: PatchData::Bytes(buf),
                            kind: "journal",
                            detail: format!("NTFS $UsnJrnl:$J cluster {} masked", lcn + i),
                        });
                        journal_scrubbed += 1;
                    }
                }
            }
        }
    }

    if let Some(log_stream) = vol
        .records
        .get(&MFT_REC_LOG_FILE)
        .and_then(|r| r.data_streams().into_iter().find(|s| s.name.is_empty()))
        && log_stream.non_resident
    {
        if clear_journal {
            for run in &log_stream.runs {
                let Some(lcn) = run.lcn else { continue };
                if let Some(off) = geom.cluster_offset(lcn) {
                    let len = run.length.saturating_mul(cluster);
                    plan.patches.push(Patch {
                        offset: off,
                        data: PatchData::Zeros(len),
                        kind: "journal",
                        detail: format!(
                            "NTFS $LogFile run LCN {lcn} ({} clusters) cleared",
                            run.length
                        ),
                    });
                    journal_scrubbed += run.length as usize;
                }
            }
            plan.journal_cleared = true;
        } else if !matched_lsns.is_empty() || !exclusive_vcns.is_empty() {
            let psize = vol.logfile.page_size.clamp(512, 65_536) as u64;
            let scan_len = log_stream.data_size.min(MAX_LOGFILE_BYTES);
            let mut logical = psize.saturating_mul(2);
            while logical.saturating_add(psize) <= scan_len {
                if let Some(off) = stream_byte_offset(&geom, &log_stream, logical) {
                    let mut page = vec![0u8; psize as usize];
                    if reader.read(off, &mut page).is_ok()
                        && scrub_logfile_rcrd_page(&mut page, &matched_lsns, &exclusive_vcns)
                    {
                        plan.patches.push(Patch {
                            offset: off,
                            data: PatchData::Bytes(page),
                            kind: "journal",
                            detail: format!(
                                "NTFS $LogFile RCRD page at logical {logical:#x} masked"
                            ),
                        });
                        journal_scrubbed += 1;
                    }
                }
                logical = logical.saturating_add(psize);
            }
        }
    }

    plan.journal_blocks_scrubbed = journal_scrubbed;
    Ok(plan)
}
