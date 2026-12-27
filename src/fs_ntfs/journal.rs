//! Read-only parsers for NTFS `$Extend\$UsnJrnl:$J` and `$LogFile`.
//!
//! `$UsnJrnl:$J` yields structured `USN_RECORD_V2`/`V3` change records (including exact deletion
//! timestamps, parent references, and filenames), skipping leading sparse zero regions cleanly.
//! `$LogFile` yields `RSTR` restart areas, LSN bounds (detecting wrap-around), `RCRD` page
//! counts, fixup verification counts, and a bounded sample of redo/undo record opcodes. Note
//! that Microsoft does not publicly document full `$LogFile` redo/undo replay semantics, so
//! necrofs inspects `$LogFile` honestly for evidence and wrap-around without pretending to
//! replay it.

use super::{
    Media,
    layout::{
        BootGeometry, LCR_LEN, LCR_OLDEST_LSN, LREC_CLIENT_DATA_LEN, LREC_HEADER_LEN,
        LREC_RECORD_TYPE, LREC_THIS_LSN, MAX_LOG_OPS_SAMPLE, MAX_LOGFILE_BYTES, MAX_USN_RECORDS,
        MAX_USN_SCAN_BYTES, NTFS_OP_MIN_LEN, NTFS_OP_REDO, NTFS_OP_TARGET_ATTR, NTFS_OP_TARGET_VCN,
        NTFS_OP_UNDO, OP_DEALLOC_FILE_REC, OP_DELETE_ATTR, OP_DELETE_INDEX_ALLOC,
        OP_DELETE_INDEX_ROOT, RA_CLIENT_ARRAY_OFF, RA_CURRENT_LSN, RA_FILE_SIZE, RA_FLAGS,
        RA_LOG_CLIENTS, RA_MIN_LEN, RCRD_LAST_END_LSN, RCRD_LAST_LSN, RCRD_MAGIC,
        RCRD_NEXT_REC_OFF, RCRD_USA_COUNT, RCRD_USA_OFFSET, RSTR_AREA_OFFSET, RSTR_LOG_PAGE_SIZE,
        RSTR_MAGIC, RSTR_MAJOR_VER, RSTR_MINOR_VER, RSTR_SYS_PAGE_SIZE, RSTR_USA_COUNT,
        RSTR_USA_OFFSET, USN_MAJOR_VER, USN_REASON_FILE_CREATE, USN_REASON_FILE_DELETE,
        USN_REASON_RENAME_NEW, USN_REASON_RENAME_OLD, USN_REC_LEN, USN_V2_FILE_ATTRS,
        USN_V2_FILE_REF, USN_V2_MIN_LEN, USN_V2_NAME_LEN, USN_V2_NAME_OFF, USN_V2_PARENT_REF,
        USN_V2_REASON, USN_V2_TIMESTAMP, USN_V2_USN, USN_V3_FILE_ATTRS, USN_V3_FILE_REF,
        USN_V3_MIN_LEN, USN_V3_NAME_LEN, USN_V3_NAME_OFF, USN_V3_PARENT_REF, USN_V3_REASON,
        USN_V3_TIMESTAMP, USN_V3_USN, decode_utf16le, filetime_to_unix, split_mft_ref,
    },
    le16, le32, le64,
    mft::{DataStream, apply_fixups},
    read_vec,
};
use std::collections::HashMap;

/// Chunk size for scanning allocated `$UsnJrnl:$J` and `$LogFile` extents.
const SCAN_CHUNK: u64 = 1 << 20;
/// Default `$LogFile` page size when no valid `RSTR` restart area states one.
const DEFAULT_LOG_PAGE: usize = 4096;

/// One parsed `USN_RECORD_V2` or `USN_RECORD_V3` entry from `$Extend\$UsnJrnl:$J`.
#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct UsnEntry {
    pub version: u16,
    pub file_rec: u64,
    pub file_seq: u16,
    pub parent_rec: u64,
    pub parent_seq: u16,
    pub usn: u64,
    pub timestamp: Option<i64>,
    pub reason: u32,
    pub reason_names: Vec<&'static str>,
    pub file_attrs: u32,
    pub name: String,
    /// True for a V3 record whose upper 64 bits of file/parent reference were nonzero.
    pub wide_ref_truncated: bool,
}

impl UsnEntry {
    pub(crate) fn is_delete(&self) -> bool {
        self.reason & USN_REASON_FILE_DELETE != 0
    }
}

/// Summary of `$Extend\$UsnJrnl:$J` plus fast lookup tables for deletion corroboration.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub(crate) struct UsnSummary {
    pub present: bool,
    pub sparse_skipped_bytes: u64,
    pub scanned_bytes: u64,
    pub truncated: bool,
    pub records_parsed: usize,
    pub delete_records: usize,
    pub oldest_timestamp: Option<i64>,
    pub latest_timestamp: Option<i64>,
    pub deletions: Vec<UsnEntry>,
    pub warnings: Vec<String>,
    #[serde(skip)]
    by_ref: HashMap<(u64, u16), usize>,
    #[serde(skip)]
    by_rec: HashMap<u64, usize>,
}

impl UsnSummary {
    /// Look up the latest `USN_REASON_FILE_DELETE` record matching an MFT record and sequence.
    pub(crate) fn find_delete(&self, rec: u64, seq: u16) -> Option<&UsnEntry> {
        self.by_ref
            .get(&(rec, seq))
            .or_else(|| self.by_rec.get(&rec))
            .and_then(|&i| self.deletions.get(i))
    }
}

/// Bounded sample of one redo/undo client record inside an `$LogFile` `RCRD` page.
#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct LogOp {
    pub lsn: u64,
    pub redo_op: u16,
    pub undo_op: u16,
    pub op_name: &'static str,
    pub target_attribute: u16,
    pub target_vcn: u64,
}

/// Summary of `$LogFile` (`RSTR` restart areas and `RCRD` log pages).
#[derive(Clone, Debug, Default, serde::Serialize)]
pub(crate) struct LogFileSummary {
    pub present: bool,
    pub readable: bool,
    pub major_version: Option<i16>,
    pub minor_version: Option<i16>,
    pub page_size: usize,
    pub file_size: u64,
    pub restart_pages: usize,
    pub record_pages: usize,
    pub fixup_errors: usize,
    pub current_lsn: Option<u64>,
    pub oldest_lsn: Option<u64>,
    pub highest_record_lsn: Option<u64>,
    pub records_parsed: usize,
    pub delete_ops: usize,
    pub truncated: bool,
    pub wrapped: bool,
    pub ops: Vec<LogOp>,
    pub warnings: Vec<String>,
}

impl LogFileSummary {
    /// Check whether a deleted MFT record's LSN falls strictly before `$LogFile`'s oldest retained LSN.
    pub(crate) fn is_lsn_wrapped(&self, lsn: u64) -> bool {
        matches!(self.oldest_lsn, Some(oldest) if oldest > 0 && lsn > 0 && lsn < oldest)
    }

    /// True if any sampled `$LogFile` delete opcode touches a given target VCN.
    pub(crate) fn mentions_delete_vcn(&self, vcn: u64) -> bool {
        self.ops.iter().any(|op| {
            matches!(
                op.redo_op,
                OP_DEALLOC_FILE_REC | OP_DELETE_ATTR | OP_DELETE_INDEX_ROOT | OP_DELETE_INDEX_ALLOC
            ) && op.target_vcn == vcn
        })
    }
}

fn reason_labels(reason: u32) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (mask, name) in [
        (0x0000_0001u32, "DATA_OVERWRITE"),
        (0x0000_0002, "DATA_EXTEND"),
        (0x0000_0004, "DATA_TRUNCATION"),
        (USN_REASON_FILE_CREATE, "FILE_CREATE"),
        (USN_REASON_FILE_DELETE, "FILE_DELETE"),
        (USN_REASON_RENAME_OLD, "RENAME_OLD_NAME"),
        (USN_REASON_RENAME_NEW, "RENAME_NEW_NAME"),
        (0x8000_0000, "CLOSE"),
    ] {
        if reason & mask != 0 {
            out.push(name);
        }
    }
    out
}

fn op_label(op: u16) -> &'static str {
    match op {
        OP_DEALLOC_FILE_REC => "DEALLOC_FILE_RECORD",
        OP_DELETE_ATTR => "DELETE_ATTRIBUTE",
        OP_DELETE_INDEX_ROOT => "DELETE_INDEX_ROOT",
        OP_DELETE_INDEX_ALLOC => "DELETE_INDEX_ALLOCATION",
        _ => "OTHER",
    }
}

/// Parse one `USN_RECORD_V2` or `USN_RECORD_V3` from `bytes[0..rec_len]`.
fn parse_usn_record(bytes: &[u8]) -> Option<UsnEntry> {
    let rec_len = usize::try_from(le32(bytes, USN_REC_LEN)?).ok()?;
    if rec_len < USN_V2_MIN_LEN || rec_len % 8 != 0 || rec_len > bytes.len() {
        return None;
    }
    let slice = bytes.get(..rec_len)?;
    let major = le16(slice, USN_MAJOR_VER)?;
    let (
        file_ref_lo,
        parent_ref_lo,
        wide_ref_truncated,
        usn,
        ts,
        reason,
        file_attrs,
        name_len,
        name_off,
    ) = match major {
        2 => (
            le64(slice, USN_V2_FILE_REF)?,
            le64(slice, USN_V2_PARENT_REF)?,
            false,
            le64(slice, USN_V2_USN)?,
            le64(slice, USN_V2_TIMESTAMP)?,
            le32(slice, USN_V2_REASON)?,
            le32(slice, USN_V2_FILE_ATTRS)?,
            usize::from(le16(slice, USN_V2_NAME_LEN)?),
            usize::from(le16(slice, USN_V2_NAME_OFF)?),
        ),
        3 if rec_len >= USN_V3_MIN_LEN => {
            let f_hi = le64(slice, USN_V3_FILE_REF + 8)?;
            let p_hi = le64(slice, USN_V3_PARENT_REF + 8)?;
            (
                le64(slice, USN_V3_FILE_REF)?,
                le64(slice, USN_V3_PARENT_REF)?,
                f_hi != 0 || p_hi != 0,
                le64(slice, USN_V3_USN)?,
                le64(slice, USN_V3_TIMESTAMP)?,
                le32(slice, USN_V3_REASON)?,
                le32(slice, USN_V3_FILE_ATTRS)?,
                usize::from(le16(slice, USN_V3_NAME_LEN)?),
                usize::from(le16(slice, USN_V3_NAME_OFF)?),
            )
        }
        _ => return None,
    };
    let min_hdr = if major == 2 {
        USN_V2_MIN_LEN
    } else {
        USN_V3_MIN_LEN
    };
    if name_off < min_hdr || name_len % 2 != 0 {
        return None;
    }
    let name_end = name_off.checked_add(name_len)?;
    let raw_name = slice.get(name_off..name_end)?;
    let (file_rec, file_seq) = split_mft_ref(file_ref_lo);
    let (parent_rec, parent_seq) = split_mft_ref(parent_ref_lo);
    Some(UsnEntry {
        version: major,
        file_rec,
        file_seq,
        parent_rec,
        parent_seq,
        usn,
        timestamp: filetime_to_unix(ts),
        reason,
        reason_names: reason_labels(reason),
        file_attrs,
        name: decode_utf16le(raw_name),
        wide_ref_truncated,
    })
}

/// Scan an allocated buffer of `$UsnJrnl:$J` bytes, skipping zero-filled alignment gaps.
fn scan_usn_buffer(buf: &[u8], out: &mut UsnSummary) {
    let mut pos = 0usize;
    while pos.saturating_add(8) <= buf.len() {
        if out.records_parsed >= MAX_USN_RECORDS {
            out.truncated = true;
            break;
        }
        let Some(rec_len_u32) = le32(buf, pos) else {
            break;
        };
        if rec_len_u32 == 0 {
            // Skip zero padding in 8-byte alignment steps (USN records are 8-byte aligned).
            pos = pos.saturating_add(8);
            continue;
        }
        let Ok(rec_len) = usize::try_from(rec_len_u32) else {
            pos = pos.saturating_add(8);
            continue;
        };
        if !(USN_V2_MIN_LEN..=65_536).contains(&rec_len) || rec_len % 8 != 0 {
            pos = pos.saturating_add(8);
            continue;
        }
        let Some(end) = pos.checked_add(rec_len).filter(|&e| e <= buf.len()) else {
            break;
        };
        if let Some(entry) = buf.get(pos..end).and_then(parse_usn_record) {
            out.records_parsed += 1;
            if let Some(ts) = entry.timestamp {
                out.oldest_timestamp = Some(out.oldest_timestamp.map_or(ts, |o| o.min(ts)));
                out.latest_timestamp = Some(out.latest_timestamp.map_or(ts, |o| o.max(ts)));
            }
            if entry.is_delete() {
                out.delete_records += 1;
                let idx = out.deletions.len();
                out.by_ref.insert((entry.file_rec, entry.file_seq), idx);
                out.by_rec.insert(entry.file_rec, idx);
                out.deletions.push(entry);
            }
            pos = end;
        } else {
            pos = pos.saturating_add(8);
        }
    }
}

/// Read and parse `$Extend\$UsnJrnl:$J`, skipping sparse zero runs and enforcing scan bounds.
pub(crate) fn read_usn_journal(
    media: &mut impl Media,
    geom: &BootGeometry,
    stream: Option<&DataStream>,
) -> UsnSummary {
    let mut out = UsnSummary::default();
    let Some(stream) = stream else {
        return out;
    };
    out.present = true;
    if !stream.non_resident {
        if let Some(bytes) = &stream.resident_bytes {
            out.scanned_bytes = bytes.len() as u64;
            scan_usn_buffer(bytes, &mut out);
        }
        return out;
    }
    let cluster = u64::from(geom.cluster_bytes);
    let mut remaining_stream = stream.data_size;
    for run in &stream.runs {
        if remaining_stream == 0 {
            break;
        }
        let Some(run_bytes) = run.length.checked_mul(cluster) else {
            out.warnings
                .push("NTFS_USN_CORRUPT $UsnJrnl:$J run length overflowed.".into());
            break;
        };
        let span = run_bytes.min(remaining_stream);
        remaining_stream = remaining_stream.saturating_sub(span);
        let Some(lcn) = run.lcn else {
            // Skip sparse zero region directly without reading or allocating it.
            out.sparse_skipped_bytes = out.sparse_skipped_bytes.saturating_add(span);
            continue;
        };
        let Some(base_off) = geom.cluster_offset(lcn) else {
            out.warnings
                .push("NTFS_USN_CORRUPT $UsnJrnl:$J run points past volume end.".into());
            break;
        };
        let mut off = 0u64;
        while off < span {
            if out.scanned_bytes >= MAX_USN_SCAN_BYTES || out.records_parsed >= MAX_USN_RECORDS {
                out.truncated = true;
                break;
            }
            let budget = MAX_USN_SCAN_BYTES - out.scanned_bytes;
            let step = (span - off).min(SCAN_CHUNK).min(budget);
            let Some(read_at) = base_off.checked_add(off) else {
                break;
            };
            let Ok(buf) = read_vec(media, read_at, step, SCAN_CHUNK) else {
                out.warnings
                    .push("NTFS_USN_UNREADABLE could not read part of $UsnJrnl:$J.".into());
                break;
            };
            out.scanned_bytes = out.scanned_bytes.saturating_add(buf.len() as u64);
            scan_usn_buffer(&buf, &mut out);
            off = off.saturating_add(step);
        }
        if out.truncated {
            out.warnings.push(
                "NTFS_USN_LIMITED $UsnJrnl:$J scan reached the safety limit; older entries were skipped."
                    .into(),
            );
            break;
        }
    }
    out
}

/// Read a slice of `$LogFile` logical bytes across its runlist (zero-filling sparse holes).
fn read_logfile_slice(
    media: &mut impl Media,
    geom: &BootGeometry,
    stream: &DataStream,
    offset: u64,
    len: usize,
) -> Option<Vec<u8>> {
    if !stream.non_resident {
        let bytes = stream.resident_bytes.as_ref()?;
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(len)?;
        return bytes.get(start..end).map(|s| s.to_vec());
    }
    let cluster = u64::from(geom.cluster_bytes);
    let mut out = vec![0u8; len];
    let end = offset.checked_add(len as u64)?;
    if end > stream.data_size {
        return None;
    }
    for run in &stream.runs {
        let run_start = run.vcn.checked_mul(cluster)?;
        let run_end = run_start.checked_add(run.length.checked_mul(cluster)?)?;
        let lo = offset.max(run_start);
        let hi = end.min(run_end);
        if lo >= hi {
            continue;
        }
        let dst_off = usize::try_from(lo - offset).ok()?;
        let copy_len = usize::try_from(hi - lo).ok()?;
        if let Some(lcn) = run.lcn {
            let src_off = geom.cluster_offset(lcn)?.checked_add(lo - run_start)?;
            if src_off.checked_add(copy_len as u64)? > media.len() {
                return None;
            }
            if let Some(dst) = out.get_mut(dst_off..dst_off + copy_len) {
                media.read(src_off, dst).ok()?;
            }
        }
    }
    Some(out)
}

/// Parse one `RSTR` restart page after USA fixups.
fn parse_rstr_page(raw: &[u8]) -> Option<(i16, i16, usize, u64, u64, Option<u64>)> {
    if raw.get(0..4) != Some(RSTR_MAGIC.as_slice()) {
        return None;
    }
    let mut buf = raw.to_vec();
    apply_fixups(&mut buf, RSTR_USA_OFFSET, RSTR_USA_COUNT).ok()?;
    let sys_page = usize::try_from(le32(&buf, RSTR_SYS_PAGE_SIZE)?).ok()?;
    let log_page = usize::try_from(le32(&buf, RSTR_LOG_PAGE_SIZE)?).ok()?;
    let page_size = if (512..=65_536).contains(&log_page) && log_page.is_power_of_two() {
        log_page
    } else if (512..=65_536).contains(&sys_page) && sys_page.is_power_of_two() {
        sys_page
    } else {
        DEFAULT_LOG_PAGE
    };
    let area_off = usize::from(le16(&buf, RSTR_AREA_OFFSET)?);
    let minor = le16(&buf, RSTR_MINOR_VER)? as i16;
    let major = le16(&buf, RSTR_MAJOR_VER)? as i16;
    let area_end = area_off.checked_add(RA_MIN_LEN)?;
    if area_end > buf.len() {
        return None;
    }
    let area = buf.get(area_off..)?;
    let current_lsn = le64(area, RA_CURRENT_LSN)?;
    let log_clients = le16(area, RA_LOG_CLIENTS)?;
    let _flags = le16(area, RA_FLAGS)?;
    let client_off = usize::from(le16(area, RA_CLIENT_ARRAY_OFF)?);
    let file_size = le64(area, RA_FILE_SIZE)?;
    let oldest_lsn = if log_clients >= 1 {
        client_off
            .checked_add(LCR_LEN)
            .and_then(|end| {
                if end <= area.len() {
                    Some(client_off)
                } else {
                    None
                }
            })
            .and_then(|co| le64(area, co + LCR_OLDEST_LSN))
    } else {
        None
    };
    Some((major, minor, page_size, current_lsn, file_size, oldest_lsn))
}

/// Inspect `$LogFile` (MFT record 2) for restart areas, LSN bounds, page fixups, and delete ops.
pub(crate) fn read_logfile(
    media: &mut impl Media,
    geom: &BootGeometry,
    stream: Option<&DataStream>,
) -> LogFileSummary {
    let mut out = LogFileSummary {
        page_size: DEFAULT_LOG_PAGE,
        ..LogFileSummary::default()
    };
    let Some(stream) = stream else {
        out.warnings
            .push("NO_JOURNAL $LogFile is missing from this NTFS volume.".into());
        return out;
    };
    if stream.data_size == 0 {
        out.warnings
            .push("NO_JOURNAL $LogFile is empty on this NTFS volume.".into());
        return out;
    }
    out.present = true;
    out.file_size = stream.data_size;
    let scan_len = stream.data_size.min(MAX_LOGFILE_BYTES);
    out.truncated = stream.data_size > MAX_LOGFILE_BYTES;
    if out.truncated {
        out.warnings.push(
            "NTFS_LOGFILE_LIMITED $LogFile exceeds the 64 MiB scan bound; later pages were not inspected."
                .into(),
        );
    }

    // Parse first two restart pages (typically at offsets 0 and 4096).
    let mut best_current = 0u64;
    for copy_idx in 0..2u64 {
        let off = copy_idx * DEFAULT_LOG_PAGE as u64;
        if off.saturating_add(DEFAULT_LOG_PAGE as u64) > scan_len {
            break;
        }
        let Some(page) = read_logfile_slice(media, geom, stream, off, DEFAULT_LOG_PAGE) else {
            out.fixup_errors += 1;
            continue;
        };
        if page.get(0..4) != Some(RSTR_MAGIC.as_slice()) {
            continue;
        }
        match parse_rstr_page(&page) {
            Some((major, minor, page_size, current_lsn, _fsize, oldest_lsn)) => {
                out.restart_pages += 1;
                out.readable = true;
                if out.restart_pages == 1 || current_lsn >= best_current {
                    best_current = current_lsn;
                    out.major_version = Some(major);
                    out.minor_version = Some(minor);
                    out.page_size = page_size;
                    out.current_lsn = Some(current_lsn);
                    out.oldest_lsn = oldest_lsn;
                }
            }
            None => {
                out.fixup_errors += 1;
            }
        }
    }

    if out.restart_pages == 0 {
        // Check if the stream is completely blank / uninitialized.
        let head = read_logfile_slice(
            media,
            geom,
            stream,
            0,
            DEFAULT_LOG_PAGE.min(scan_len as usize),
        );
        if head.is_some_and(|h| h.iter().all(|&b| b == 0)) {
            out.warnings
                .push("NO_JOURNAL $LogFile contains only zeros (no restart area found).".into());
            return out;
        }
        out.warnings.push(
            "NTFS_LOGFILE_NO_RESTART no valid RSTR restart page was found in $LogFile.".into(),
        );
    }

    // Scan RCRD pages starting past the two restart pages.
    let psize = out.page_size.clamp(512, 65_536);
    let mut off = (psize as u64).saturating_mul(2);
    while off.saturating_add(psize as u64) <= scan_len {
        let Some(raw) = read_logfile_slice(media, geom, stream, off, psize) else {
            break;
        };
        off = off.saturating_add(psize as u64);
        if raw.get(0..4) != Some(RCRD_MAGIC.as_slice()) {
            continue;
        }
        let mut page = raw;
        if apply_fixups(&mut page, RCRD_USA_OFFSET, RCRD_USA_COUNT).is_err() {
            out.fixup_errors += 1;
            continue;
        }
        out.record_pages += 1;
        out.readable = true;
        if let Some(last_lsn) = le64(&page, RCRD_LAST_LSN)
            && last_lsn > 0
        {
            out.highest_record_lsn =
                Some(out.highest_record_lsn.map_or(last_lsn, |h| h.max(last_lsn)));
        }
        let _last_end = le64(&page, RCRD_LAST_END_LSN).unwrap_or(0);
        let next_rec_off = usize::from(le16(&page, RCRD_NEXT_REC_OFF).unwrap_or(0));
        let usa_end = usize::from(le16(&page, RCRD_USA_OFFSET).unwrap_or(0)).saturating_add(
            usize::from(le16(&page, RCRD_USA_COUNT).unwrap_or(0)).saturating_mul(2),
        );
        // Log records begin at 8-byte aligned offset past the header & USA.
        let mut rec_pos = usa_end.max(0x30).next_multiple_of(8);
        let page_limit = if next_rec_off > rec_pos && next_rec_off <= page.len() {
            next_rec_off
        } else {
            page.len()
        };
        let mut per_page = 0usize;
        while rec_pos.saturating_add(LREC_HEADER_LEN) <= page_limit && per_page < 512 {
            per_page += 1;
            let Some(this_lsn) = le64(&page, rec_pos + LREC_THIS_LSN) else {
                break;
            };
            let Some(data_len_u32) = le32(&page, rec_pos + LREC_CLIENT_DATA_LEN) else {
                break;
            };
            let Some(rec_type) = le32(&page, rec_pos + LREC_RECORD_TYPE) else {
                break;
            };
            if this_lsn == 0 {
                break;
            }
            let Ok(data_len) = usize::try_from(data_len_u32) else {
                break;
            };
            let aligned_len = data_len.next_multiple_of(8);
            let data_start = rec_pos.saturating_add(LREC_HEADER_LEN);
            let Some(data_end) = data_start.checked_add(aligned_len) else {
                break;
            };
            if data_end > page.len() {
                break;
            }
            out.records_parsed += 1;
            out.highest_record_lsn =
                Some(out.highest_record_lsn.map_or(this_lsn, |h| h.max(this_lsn)));
            if rec_type == 1 && data_len >= NTFS_OP_MIN_LEN {
                let cdata = page
                    .get(data_start..data_start + data_len)
                    .unwrap_or_default();
                let redo_op = le16(cdata, NTFS_OP_REDO).unwrap_or(0);
                let undo_op = le16(cdata, NTFS_OP_UNDO).unwrap_or(0);
                let target_attribute = le16(cdata, NTFS_OP_TARGET_ATTR).unwrap_or(0);
                let target_vcn = le64(cdata, NTFS_OP_TARGET_VCN).unwrap_or(0);
                let is_delete = matches!(
                    redo_op,
                    OP_DEALLOC_FILE_REC
                        | OP_DELETE_ATTR
                        | OP_DELETE_INDEX_ROOT
                        | OP_DELETE_INDEX_ALLOC
                );
                if is_delete {
                    out.delete_ops += 1;
                }
                if is_delete && out.ops.len() < MAX_LOG_OPS_SAMPLE {
                    out.ops.push(LogOp {
                        lsn: this_lsn,
                        redo_op,
                        undo_op,
                        op_name: op_label(redo_op),
                        target_attribute,
                        target_vcn,
                    });
                }
            }
            rec_pos = data_end;
        }
    }

    if out.fixup_errors > 0 {
        out.warnings.push(format!(
            "FIXUP_MISMATCH {} $LogFile page(s) failed Update Sequence Array validation and were skipped.",
            out.fixup_errors
        ));
    }
    out
}
