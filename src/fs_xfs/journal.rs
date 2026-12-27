//! XFS circular journal log scanner (`sb_logstart`..`sb_logblocks`).
//!
//! Scans `0xFEEDBABA` (`xlog_rec_header_t`) log records, verifies v5 `h_crc` (LE CRC32C),
//! restores torn-write `h_cycle_data` words, reassembles transaction `xlog_op_header_t` items
//! (`XFS_LI_INODE` and `XFS_LI_BUF`), and extracts historical `"IN"` inode copies and
//! directory block (`XD2B`/`XDB3`/`XD2D`/`XDD3`) entries for pre-deletion file recovery.

use super::{
    Media, Superblock, be16, be32, be64, dir, inode::Inode, layout as L, le16, le32, le64, u8_at,
    verify_crc32c_le,
};
use serde::Serialize;
use std::collections::BTreeMap;

/// Summary metadata reported by `journal` and `inspect`.
#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct JournalSummary {
    pub present: bool,
    pub records: usize,
    pub committed_records: usize,
    pub crc_ok: usize,
    pub crc_bad: usize,
    pub wrapped: bool,
    pub inode_copies: usize,
    pub dir_entries: usize,
    pub log_start_block: u64,
    pub log_blocks: u32,
}

/// One historical inode snapshot recovered from the XFS journal log.
#[derive(Clone, Debug)]
pub(crate) struct LogInodeCopy {
    pub ino: u64,
    pub inode: Inode,
    pub committed: bool,
    pub lsn: u64,
    pub cycle: u32,
    pub crc_ok: Option<bool>,
}

/// One historical directory entry recovered from a journaled directory buffer copy.
#[derive(Clone, Debug)]
pub(crate) struct LogDirEntry {
    pub dir_ino: Option<u64>,
    pub child_ino: u64,
    pub name: String,
    pub committed: bool,
    pub lsn: u64,
}

/// All historical metadata extracted from the XFS circular log.
#[derive(Clone, Debug, Default)]
pub(crate) struct JournalData {
    pub summary: JournalSummary,
    pub inodes: Vec<LogInodeCopy>,
    pub dir_entries: Vec<LogDirEntry>,
    pub warnings: Vec<String>,
}

/// One parsed `xlog_rec_header_t` summary (used by `necrofs journal`).
#[derive(Clone, Debug, Serialize)]
pub(crate) struct LogRecordInfo {
    pub log_offset: u64,
    pub cycle: u32,
    pub version: u32,
    pub len: u32,
    pub lsn: u64,
    pub tail_lsn: u64,
    pub num_logops: u32,
    pub crc_ok: Option<bool>,
    pub committed: bool,
}

/// Read an arbitrary slice from the circular log buffer starting at `rel_off`.
fn read_ring(ring: &[u8], rel_off: usize, len: usize) -> Option<Vec<u8>> {
    if ring.is_empty() || len > ring.len() {
        return None;
    }
    let start = rel_off % ring.len();
    let mut out = Vec::with_capacity(len);
    let first = (ring.len() - start).min(len);
    out.extend_from_slice(ring.get(start..start + first)?);
    if first < len {
        let rem = len - first;
        out.extend_from_slice(ring.get(..rem)?);
    }
    Some(out)
}

fn read_u16_fmt(b: &[u8], at: usize, is_le: bool) -> Option<u16> {
    if is_le { le16(b, at) } else { be16(b, at) }
}

fn read_u32_fmt(b: &[u8], at: usize, is_le: bool) -> Option<u32> {
    if is_le { le32(b, at) } else { be32(b, at) }
}

fn read_u64_fmt(b: &[u8], at: usize, is_le: bool) -> Option<u64> {
    if is_le { le64(b, at) } else { be64(b, at) }
}

fn detect_format_endian(payload: &[u8], target_type: u16, h_fmt: u32) -> Option<bool> {
    match h_fmt {
        L::XLOG_FMT_LINUX_LE => (le16(payload, 0) == Some(target_type)).then_some(true),
        L::XLOG_FMT_LINUX_BE => (be16(payload, 0) == Some(target_type)).then_some(false),
        _ => {
            if be16(payload, 0) == Some(target_type) {
                Some(false)
            } else if le16(payload, 0) == Some(target_type) {
                Some(true)
            } else {
                None
            }
        }
    }
}

/// Scan the internal XFS journal log (`sb_logstart`..`sb_logblocks`) and extract
/// pre-deletion inode copies, directory buffer entries, and record summaries.
pub(crate) fn scan_log(
    media: &mut impl Media,
    sb: &Superblock,
) -> (JournalData, Vec<LogRecordInfo>) {
    let mut data = JournalData::default();
    let mut records = Vec::new();
    if sb.logblocks == 0 {
        return (data, records);
    }
    if sb.logstart == 0 {
        data.warnings.push(
            "XFS_EXTERNAL_LOG this XFS volume uses an external journal log; log recovery is unavailable without the log device."
                .into(),
        );
        return (data, records);
    }
    let Some(log_off) = sb.fsblock_to_byte(sb.logstart) else {
        data.warnings
            .push("XFS_LOG_OOB sb_logstart lies outside the filesystem.".into());
        return (data, records);
    };
    let log_len = u64::from(sb.logblocks).saturating_mul(u64::from(sb.blocksize));
    if log_len < L::XLOG_REC_HDR_SIZE as u64 {
        return (data, records);
    }
    let capped_len = log_len.min(L::MAX_LOG_BYTES);
    if log_len > L::MAX_LOG_BYTES {
        data.warnings.push(format!(
            "XFS_LOG_TRUNCATED log size {log_len} bytes exceeds {} MiB scan cap.",
            L::MAX_LOG_BYTES >> 20
        ));
    }
    let end = match log_off.checked_add(capped_len) {
        Some(e) if e <= media.len() => e,
        _ => {
            data.warnings
                .push("XFS_LOG_OOB journal region extends past end of source.".into());
            return (data, records);
        }
    };
    let read_size = match usize::try_from(end - log_off) {
        Ok(s) => s,
        Err(_) => return (data, records),
    };
    let mut ring = vec![0u8; read_size];
    if let Err(e) = media.read(log_off, &mut ring) {
        data.warnings.push(format!(
            "XFS_LOG_UNREADABLE failed to read XFS journal: {e}"
        ));
        return (data, records);
    }

    data.summary.present = true;
    data.summary.log_start_block = sb.logstart;
    data.summary.log_blocks = sb.logblocks;

    let step = usize::from(sb.logsectsize).max(L::XLOG_REC_HDR_SIZE);
    let mut pos = 0usize;
    let mut max_cycle: Option<u32> = None;

    while pos + L::XLOG_REC_HDR_SIZE <= ring.len() && records.len() < L::MAX_LOG_RECORDS {
        let Some(magic) = be32(&ring, pos + L::XLOG_HDR_MAGICNO) else {
            break;
        };
        if magic != L::XLOG_HEADER_MAGIC {
            pos += step;
            continue;
        }
        let cycle = be32(&ring, pos + L::XLOG_HDR_CYCLE).unwrap_or(0);
        let version = be32(&ring, pos + L::XLOG_HDR_VERSION).unwrap_or(1);
        let payload_len = be32(&ring, pos + L::XLOG_HDR_LEN).unwrap_or(0) as usize;
        let lsn = be64(&ring, pos + L::XLOG_HDR_LSN).unwrap_or(0);
        let tail_lsn = be64(&ring, pos + L::XLOG_HDR_TAIL_LSN).unwrap_or(0);
        let num_logops = be32(&ring, pos + L::XLOG_HDR_NUM_LOGOPS).unwrap_or(0);
        let h_fmt = be32(&ring, pos + L::XLOG_HDR_FMT).unwrap_or(0);
        let h_size = be32(&ring, pos + L::XLOG_HDR_SIZE).unwrap_or(0) as usize;

        if payload_len > ring.len() || num_logops > L::MAX_LOG_OPS_PER_REC {
            pos += step;
            continue;
        }
        let hdr_len = if version >= 2 && h_size > 32_768 {
            step.max(L::XLOG_REC_HDR_SIZE * 2)
        } else {
            step.max(L::XLOG_REC_HDR_SIZE)
        };
        if hdr_len + payload_len > ring.len() {
            pos += step;
            continue;
        }
        if let Some(prev_max) = max_cycle {
            if cycle != prev_max {
                data.summary.wrapped = true;
            }
            if cycle > prev_max {
                max_cycle = Some(cycle);
            }
        } else {
            max_cycle = Some(cycle);
        }

        let Some(mut full_rec) = read_ring(&ring, pos, hdr_len + payload_len) else {
            pos += step;
            continue;
        };
        let crc_ok = if sb.is_v5() {
            let uuid_ok = full_rec
                .get(L::XLOG_HDR_FS_UUID..L::XLOG_HDR_FS_UUID + 16)
                .is_none_or(|u| u == sb.uuid || u.iter().all(|&b| b == 0));
            let ok = verify_crc32c_le(&full_rec, L::XLOG_HDR_CRC) && uuid_ok;
            if ok {
                data.summary.crc_ok += 1;
            } else {
                data.summary.crc_bad += 1;
            }
            Some(ok)
        } else {
            None
        };

        // Restore torn-write cycle words saved in `h_cycle_data[0..32]` after CRC verification.
        if cycle >= 1 {
            let mut cycle_data = [0u32; L::XLOG_HDR_CYCLE_DATA_COUNT];
            for (i, slot) in cycle_data.iter_mut().enumerate() {
                *slot = be32(&full_rec, L::XLOG_HDR_CYCLE_DATA + i * 4).unwrap_or(0);
            }
            let payload = &mut full_rec[hdr_len..];
            let sectors = payload.len() / 512;
            for (i, &orig) in cycle_data.iter().enumerate().take(sectors) {
                let soff = i * 512;
                if be32(payload, soff) == Some(cycle) && orig != 0 {
                    payload[soff..soff + 4].copy_from_slice(&orig.to_be_bytes());
                }
            }
        }

        let payload = &full_rec[hdr_len..];
        let committed = parse_record_ops(
            payload, num_logops, h_fmt, sb, lsn, cycle, crc_ok, &mut data,
        );
        if committed {
            data.summary.committed_records += 1;
        }
        records.push(LogRecordInfo {
            log_offset: pos as u64,
            cycle,
            version,
            len: payload_len as u32,
            lsn,
            tail_lsn,
            num_logops,
            crc_ok,
            committed,
        });

        let rec_total = (hdr_len + payload_len).next_multiple_of(step);
        pos = pos.saturating_add(rec_total.max(step));
    }

    if data.summary.crc_bad > 0 {
        data.warnings.push(format!(
            "XFS_LOG_CRC_BAD {} journal record(s) failed v5 CRC32C verification.",
            data.summary.crc_bad
        ));
    }
    if data.summary.wrapped {
        data.warnings.push(
            "XFS_LOG_WRAPPED multiple cycle numbers detected in the circular log; older records may be overwritten."
                .into(),
        );
    }
    data.summary.records = records.len();
    data.summary.inode_copies = data.inodes.len();
    data.summary.dir_entries = data.dir_entries.len();
    (data, records)
}

#[allow(clippy::too_many_arguments)]
fn parse_record_ops(
    payload: &[u8],
    num_logops: u32,
    h_fmt: u32,
    sb: &Superblock,
    lsn: u64,
    cycle: u32,
    crc_ok: Option<bool>,
    out: &mut JournalData,
) -> bool {
    let mut off = 0usize;
    let mut tx_ops: BTreeMap<u32, Vec<Vec<u8>>> = BTreeMap::new();
    let mut tx_committed: BTreeMap<u32, bool> = BTreeMap::new();
    let mut tx_cont: BTreeMap<u32, bool> = BTreeMap::new();
    let mut any_commit = false;

    for _ in 0..num_logops {
        if off + L::XLOG_OP_HDR_SIZE > payload.len() {
            break;
        }
        let tid = be32(payload, off + L::XLOG_OP_TID).unwrap_or(0);
        let op_len = be32(payload, off + L::XLOG_OP_LEN).unwrap_or(0) as usize;
        let flags = u8_at(payload, off + L::XLOG_OP_FLAGS).unwrap_or(0);
        off += L::XLOG_OP_HDR_SIZE;
        if off.saturating_add(op_len) > payload.len() {
            break;
        }
        let body = &payload[off..off + op_len];
        off += op_len;

        if flags & (L::XLOG_COMMIT_TRANS | L::XLOG_UNMOUNT_TRANS) != 0 {
            tx_committed.insert(tid, true);
            any_commit = true;
        }
        if flags & L::XLOG_START_TRANS != 0 {
            tx_committed.entry(tid).or_insert(false);
        }
        if !body.is_empty() {
            let list = tx_ops.entry(tid).or_default();
            if flags & L::XLOG_WAS_CONT_TRANS != 0
                && tx_cont.get(&tid).copied().unwrap_or(false)
                && let Some(prev) = list.last_mut()
            {
                prev.extend_from_slice(body);
            } else {
                list.push(body.to_vec());
            }
        }
        tx_cont.insert(tid, flags & L::XLOG_CONTINUE_TRANS != 0);
    }

    for (tid, ops) in tx_ops {
        // Treat records with no explicit START/COMMIT markers as committed only when `h_crc` passed
        // or the log record carries an explicit COMMIT_TRANS / UNMOUNT_TRANS flag.
        let committed = tx_committed.get(&tid).copied().unwrap_or(false);
        extract_tx_items(&ops, h_fmt, sb, lsn, cycle, committed, crc_ok, out);
    }
    any_commit
}

#[allow(clippy::too_many_arguments)]
fn extract_tx_items(
    ops: &[Vec<u8>],
    h_fmt: u32,
    sb: &Superblock,
    lsn: u64,
    cycle: u32,
    committed: bool,
    crc_ok: Option<bool>,
    out: &mut JournalData,
) {
    let mut i = 0usize;
    while i < ops.len() {
        let op = &ops[i];
        // Skip transaction header (`TRAN`).
        if op.len() >= 4 && be32(op, 0) == Some(L::XFS_TRANS_HEADER_MAGIC) {
            i += 1;
            continue;
        }
        // Structured inode log item (`XFS_LI_INODE` = 0x123B).
        if op.len() >= 24
            && let Some(is_le) = detect_format_endian(op, L::XFS_LI_INODE, h_fmt)
        {
            let ilf_size = usize::from(read_u16_fmt(op, 2, is_le).unwrap_or(1));
            let ilf_fields = read_u32_fmt(op, 4, is_le).unwrap_or(0);
            let ilf_dsize = usize::from(read_u16_fmt(op, 10, is_le).unwrap_or(0));
            let ilf_ino = read_u64_fmt(op, 16, is_le).unwrap_or(0);
            let mut next = i + 1;
            let consume_end = i.saturating_add(ilf_size.max(1)).min(ops.len());
            if ilf_fields & L::ILOG_CORE != 0
                && let Some(core_bytes) = ops.get(next)
            {
                let mut combined = core_bytes.clone();
                next += 1;
                if ilf_fields & (L::ILOG_DDATA | L::ILOG_DEXT | L::ILOG_DBROOT) != 0
                    && ilf_dsize > 0
                    && let Some(fork_bytes) = ops.get(next)
                {
                    let core_len = if be16(&combined, L::DI_MAGIC) == Some(L::INODE_MAGIC) {
                        Inode::core_size(u8_at(&combined, L::DI_VERSION).unwrap_or(2))
                    } else {
                        combined.len()
                    };
                    if combined.len() <= core_len {
                        combined.resize(core_len, 0);
                        combined.extend_from_slice(fork_bytes);
                    }
                    next += 1;
                }
                if be16(&combined, L::DI_MAGIC) == Some(L::INODE_MAGIC)
                    && let Ok(parsed) = Inode::parse(&combined, ilf_ino, Some(sb))
                {
                    out.inodes.push(LogInodeCopy {
                        ino: parsed.ino,
                        inode: parsed,
                        committed,
                        lsn,
                        cycle,
                        crc_ok,
                    });
                }
            }
            i = next.max(consume_end).max(i + 1);
            continue;
        }
        // Structured buffer log item (`XFS_LI_BUF` = 0x123C).
        if op.len() >= 16
            && let Some(is_le) = detect_format_endian(op, L::XFS_LI_BUF, h_fmt)
        {
            let blf_size = usize::from(read_u16_fmt(op, 2, is_le).unwrap_or(1));
            let consume_end = i.saturating_add(blf_size.max(1)).min(ops.len());
            for payload in ops.iter().take(consume_end).skip(i + 1) {
                scan_raw_metadata_op(payload, sb, lsn, cycle, committed, crc_ok, out);
            }
            i = consume_end.max(i + 1);
            continue;
        }
        // Fallback: direct `"IN"` inode copy or directory block copy inside an op.
        scan_raw_metadata_op(op, sb, lsn, cycle, committed, crc_ok, out);
        i += 1;
    }
}

fn scan_raw_metadata_op(
    op: &[u8],
    sb: &Superblock,
    lsn: u64,
    cycle: u32,
    committed: bool,
    crc_ok: Option<bool>,
    out: &mut JournalData,
) {
    if dir::is_data_block_magic(op) {
        let owner = dir::block_owner_ino(op);
        if let Ok((entries, dir_crc_ok, _)) = dir::parse_data_block(op, sb.has_ftype(), sb.is_v5())
        {
            let eff_commit = committed && (!sb.is_v5() || dir_crc_ok);
            for e in entries {
                out.dir_entries.push(LogDirEntry {
                    dir_ino: owner,
                    child_ino: e.ino,
                    name: e.name,
                    committed: eff_commit,
                    lsn,
                });
            }
        }
        return;
    }
    let isize_len = usize::from(sb.inodesize);
    if op.len() >= isize_len && op.len().is_multiple_of(isize_len) {
        for chunk in op.chunks_exact(isize_len) {
            if be16(chunk, L::DI_MAGIC) == Some(L::INODE_MAGIC)
                && let Ok(parsed) = Inode::parse(chunk, 0, Some(sb))
                && parsed.ino != 0
            {
                out.inodes.push(LogInodeCopy {
                    ino: parsed.ino,
                    inode: parsed,
                    committed,
                    lsn,
                    cycle,
                    crc_ok,
                });
            }
        }
    } else if be16(op, L::DI_MAGIC) == Some(L::INODE_MAGIC)
        && op.len() >= L::INODE_CORE_V2
        && let Ok(parsed) = Inode::parse(op, 0, Some(sb))
        && parsed.ino != 0
    {
        out.inodes.push(LogInodeCopy {
            ino: parsed.ino,
            inode: parsed,
            committed,
            lsn,
            cycle,
            crc_ok,
        });
    }
}
