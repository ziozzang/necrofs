//! HFS+ journal reader per Apple Technical Note TN1150 ("HFS Plus Volume Format").
//!
//! Reads the `JournalInfoBlock`, `journal_header`, and every valid `block_list_header` across
//! the entire circular journal buffer (not only the active `start..end` window), because
//! committed pre-deletion catalog B-tree records survive in the ring until overwritten.
use super::{
    VolumeHeader, btree,
    catalog::{self, CatalogEntry, ExtentsMap, FileRecord, FolderRecord},
};
use crate::error::Result;
use crate::fs_mac::{
    Media, be16, be32, be64, invalid, layout::hfs as L, le16, le32, le64, read_vec,
};
use serde::Serialize;
use std::collections::BTreeMap;

/// Rolling checksum defined in Apple Technical Note TN1150 (`calc_checksum`).
pub(crate) fn calc_checksum(bytes: &[u8]) -> u32 {
    let mut cksum: u32 = 0;
    for &b in bytes {
        cksum = (cksum << 8) ^ cksum.wrapping_add(u32::from(b));
    }
    !cksum
}

fn verify_checksum(bytes: &[u8], csum_off: usize, expected: u32) -> bool {
    if csum_off + 4 > bytes.len() {
        return false;
    }
    let mut copy = bytes.to_vec();
    copy[csum_off..csum_off + 4].fill(0);
    calc_checksum(&copy) == expected
}

/// One decoded block copy recorded inside a journal `block_list_header`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct JournalBlockCopy {
    /// Physical 512-byte sector number relative to volume start.
    pub sector: u64,
    /// Size of the copied block in bytes.
    pub size: u32,
    /// Classification of the copied block (`"catalog"`, `"extents"`, `"other"`).
    pub class: &'static str,
    /// Offset in the journal buffer where the block's payload began.
    pub journal_offset: u64,
}

/// One `block_list_header` batch parsed from the journal circular buffer.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct JournalBatch {
    pub index: u32,
    pub journal_offset: u64,
    pub bytes_used: u32,
    pub checksum_ok: bool,
    pub active: bool,
    pub next_offset: u32,
    pub copies: Vec<JournalBlockCopy>,
}

/// Outcome of inspecting and scanning an HFS+ volume's journal.
#[derive(Default, Debug)]
pub(crate) struct JournalScan {
    pub present: bool,
    pub dirty: bool,
    pub wrapped: bool,
    pub damaged: bool,
    pub sequence_num: Option<u32>,
    pub journal_size: u64,
    pub start: u64,
    pub end: u64,
    pub batches: Vec<JournalBatch>,
    /// Historical file records recovered from journal catalog leaf nodes, paired with batch index
    /// and whether the enclosing block list passed checksum verification.
    pub file_records: Vec<(u32, bool, FileRecord)>,
    /// Historical folder records recovered from journal catalog leaf nodes.
    pub folder_records: BTreeMap<u32, FolderRecord>,
    /// Historical extents overflow records recovered from journal extents leaf nodes.
    pub extents_map: ExtentsMap,
    pub warnings: Vec<String>,
}

/// Byte spans `(start_byte_in_vol, len_bytes)` for a special file's physical extents.
fn fork_byte_spans(vh: &VolumeHeader, extents: &[(u32, u32)]) -> Vec<(u64, u64)> {
    let bs = u64::from(vh.block_size);
    let mut out = Vec::new();
    for &(start, count) in extents {
        if count == 0 {
            continue;
        }
        let s = u64::from(start).saturating_mul(bs);
        let l = u64::from(count).saturating_mul(bs);
        out.push((s, l));
    }
    out
}

fn spans_contain(spans: &[(u64, u64)], byte_off: u64, len: u64) -> bool {
    let end = byte_off.saturating_add(len);
    spans
        .iter()
        .any(|&(s, l)| byte_off >= s && end <= s.saturating_add(l))
}

/// Read `len` bytes from the circular journal buffer starting at `rel_off` (`jhdr_size..j_size`).
fn read_ring(buf: &[u8], jhdr_size: u64, rel_off: u64, len: usize) -> Option<Vec<u8>> {
    let j_size = buf.len() as u64;
    if jhdr_size >= j_size || rel_off < jhdr_size || rel_off >= j_size {
        return None;
    }
    let data_len = j_size - jhdr_size;
    if len as u64 > data_len {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    let mut pos = rel_off;
    let mut left = len;
    while left > 0 {
        let avail = (j_size - pos) as usize;
        let take = left.min(avail);
        let start = usize::try_from(pos).ok()?;
        let end = start.checked_add(take)?;
        out.extend_from_slice(buf.get(start..end)?);
        pos += take as u64;
        if pos >= j_size {
            pos = jhdr_size;
        }
        left -= take;
    }
    Some(out)
}

fn read_u16_end(b: &[u8], at: usize, big: bool) -> Option<u16> {
    if big { be16(b, at) } else { le16(b, at) }
}
fn read_u32_end(b: &[u8], at: usize, big: bool) -> Option<u32> {
    if big { be32(b, at) } else { le32(b, at) }
}
fn read_u64_end(b: &[u8], at: usize, big: bool) -> Option<u64> {
    if big { be64(b, at) } else { le64(b, at) }
}

/// Check if `offset` sits inside the active circular interval `[start, end)` (modulo wrap).
fn in_active_range(offset: u64, start: u64, end: u64) -> bool {
    if start == end {
        false
    } else if start < end {
        offset >= start && offset < end
    } else {
        offset >= start || offset < end
    }
}

/// Scan the HFS+ journal (if enabled and in-filesystem) for block-list transactions and extract
/// pre-deletion catalog and extents-overflow leaf records.
pub(crate) fn scan(
    media: &mut impl Media,
    vh: &VolumeHeader,
    catalog_extents: &[(u32, u32)],
    catalog_node_size: u16,
) -> Result<JournalScan> {
    let mut out = JournalScan::default();
    if !vh.journaled || vh.journal_info_block == 0 {
        out.warnings.push(
            "NO_JOURNAL this HFS+ volume is not journaled; deleted files leave no journal records."
                .into(),
        );
        return Ok(out);
    }
    let Some(jib_off) = vh.block_byte_offset(vh.journal_info_block) else {
        out.damaged = true;
        out.warnings
            .push("JOURNAL_DAMAGED journalInfoBlock points outside the volume.".into());
        return Ok(out);
    };
    let jib = match read_vec(media, jib_off, L::JIB_SIZE as u64, L::JIB_SIZE as u64) {
        Ok(b) => b,
        Err(e) => {
            out.damaged = true;
            out.warnings.push(format!(
                "JOURNAL_DAMAGED could not read JournalInfoBlock: {e}"
            ));
            return Ok(out);
        }
    };
    let flags = be32(&jib, L::JIB_FLAGS).unwrap_or(0);
    if flags & L::JIB_ON_OTHER_DEVICE != 0 {
        out.warnings.push(
            "EXTERNAL_JOURNAL the HFS+ journal lives on another device and is not present here."
                .into(),
        );
        return Ok(out);
    }
    if flags & L::JIB_IN_FS == 0 || flags & L::JIB_NEED_INIT != 0 {
        out.warnings
            .push("NO_JOURNAL the HFS+ journal is disabled or not yet initialized.".into());
        return Ok(out);
    }
    let j_rel_off = be64(&jib, L::JIB_OFFSET).unwrap_or(0);
    let j_size = be64(&jib, L::JIB_SIZE_FIELD).unwrap_or(0);
    if j_size == 0 || j_size > L::MAX_JOURNAL_BYTES {
        out.damaged = true;
        out.warnings.push(format!(
            "JOURNAL_DAMAGED invalid HFS+ journal size ({j_size} bytes)."
        ));
        return Ok(out);
    }
    let j_abs_off = vh
        .volume_offset
        .checked_add(j_rel_off)
        .ok_or_else(|| invalid("journal offset overflow"))?;
    if j_abs_off.saturating_add(j_size) > vh.volume_offset + vh.volume_len {
        out.damaged = true;
        out.warnings
            .push("JOURNAL_DAMAGED HFS+ journal extends past the end of the volume.".into());
        return Ok(out);
    }
    let jbuf = read_vec(media, j_abs_off, j_size, L::MAX_JOURNAL_BYTES)?;
    if jbuf.len() < L::JHDR_MIN_SIZE {
        out.damaged = true;
        out.warnings
            .push("JOURNAL_DAMAGED HFS+ journal buffer is too small.".into());
        return Ok(out);
    }
    let magic_be = be32(&jbuf, L::JHDR_MAGIC_OFF).unwrap_or(0);
    let magic_le = le32(&jbuf, L::JHDR_MAGIC_OFF).unwrap_or(0);
    let big = if magic_be == L::JHDR_MAGIC
        && be32(&jbuf, L::JHDR_ENDIAN_OFF) == Some(L::JHDR_ENDIAN_MAGIC)
    {
        true
    } else if magic_le == L::JHDR_MAGIC
        && le32(&jbuf, L::JHDR_ENDIAN_OFF) == Some(L::JHDR_ENDIAN_MAGIC)
    {
        false
    } else {
        out.damaged = true;
        out.warnings.push(
            "JOURNAL_DAMAGED HFS+ journal header magic or endianness marker is invalid.".into(),
        );
        return Ok(out);
    };

    let start = read_u64_end(&jbuf, L::JHDR_START_OFF, big).unwrap_or(0);
    let end = read_u64_end(&jbuf, L::JHDR_END_OFF, big).unwrap_or(0);
    let hdr_j_size = read_u64_end(&jbuf, L::JHDR_SIZE_OFF, big).unwrap_or(0);
    let blhdr_size = read_u32_end(&jbuf, L::JHDR_BLHDR_SIZE_OFF, big).unwrap_or(0) as usize;
    let hdr_csum = read_u32_end(&jbuf, L::JHDR_CHECKSUM_OFF, big).unwrap_or(0);
    let jhdr_size = read_u32_end(&jbuf, L::JHDR_JHDR_SIZE_OFF, big).unwrap_or(0) as u64;
    let seq = (jhdr_size >= 48)
        .then(|| read_u32_end(&jbuf, L::JHDR_SEQUENCE_OFF, big))
        .flatten()
        .filter(|&s| s != 0);

    // TN1150: journal header checksum covers 44 bytes (or 48 bytes when sequence_num is included).
    let hdr_csum_ok = (jbuf.len() >= 48
        && verify_checksum(&jbuf[..48], L::JHDR_CHECKSUM_OFF, hdr_csum))
        || verify_checksum(&jbuf[..L::JHDR_MIN_SIZE], L::JHDR_CHECKSUM_OFF, hdr_csum);

    if !hdr_csum_ok {
        out.damaged = true;
        out.warnings.push(
            "JOURNAL_DAMAGED HFS+ journal header checksum failed; journal records are treated as untrusted."
                .into(),
        );
    }
    if jhdr_size < L::JHDR_MIN_SIZE as u64
        || jhdr_size >= j_size
        || !(L::BLHDR_FIXED_SIZE + L::BINFO_SIZE..=1 << 20).contains(&blhdr_size)
        || (hdr_j_size != 0 && hdr_j_size != j_size)
    {
        out.damaged = true;
        out.warnings
            .push("JOURNAL_DAMAGED HFS+ journal header geometry is inconsistent.".into());
        return Ok(out);
    }

    out.present = true;
    out.journal_size = j_size;
    out.start = start;
    out.end = end;
    out.dirty = start != end;
    out.sequence_num = seq;
    if out.dirty {
        out.warnings.push(
            "NEEDS_RECOVERY HFS+ journal has uncommitted or pending transactions (start != end); inspected read-only."
                .into(),
        );
    }

    let cat_spans = fork_byte_spans(vh, catalog_extents);
    let ext_spans = fork_byte_spans(
        vh,
        &vh.extents_file
            .extents
            .iter()
            .copied()
            .filter(|&(_, c)| c > 0)
            .collect::<Vec<_>>(),
    );

    // Walk the entire ring starting at `jhdr_size` looking for valid block_list_headers.
    // Step by `bytes_used` when valid, or by 512 bytes when scanning past overwritten space.
    let step_unit = 512u64.max(blhdr_size.min(512) as u64);
    let mut pos = jhdr_size;
    let mut batch_idx = 0u32;
    let mut invalid_hits = 0usize;
    let mut saw_any_valid = false;
    let mut non_zero_skipped = false;

    let max_iterations = (j_size / 512).saturating_add(16).min(524_288);
    let mut iters = 0u64;
    while pos < j_size && iters < max_iterations {
        iters += 1;
        let Some(blhdr) = read_ring(&jbuf, jhdr_size, pos, blhdr_size) else {
            break;
        };
        if blhdr.iter().all(|&b| b == 0) {
            pos = pos.saturating_add(step_unit);
            continue;
        }
        let max_blocks = read_u16_end(&blhdr, L::BLHDR_MAX_BLOCKS, big).unwrap_or(0) as usize;
        let num_blocks = read_u16_end(&blhdr, L::BLHDR_NUM_BLOCKS, big).unwrap_or(0) as usize;
        let bytes_used = read_u32_end(&blhdr, L::BLHDR_BYTES_USED, big).unwrap_or(0) as u64;
        let bl_csum = read_u32_end(&blhdr, L::BLHDR_CHECKSUM, big).unwrap_or(0);
        let max_binfo = (blhdr_size.saturating_sub(L::BLHDR_BINFO_OFF)) / L::BINFO_SIZE;
        let plausible = num_blocks >= 1
            && num_blocks <= max_blocks
            && num_blocks <= max_binfo
            && bytes_used >= blhdr_size as u64
            && bytes_used <= j_size - jhdr_size;

        let bl_csum_ok = plausible && verify_checksum(&blhdr, L::BLHDR_CHECKSUM, bl_csum);
        // Also allow checksum over just the active portion `16 + num_blocks * 16` for minimal writers.
        let bl_csum_ok = bl_csum_ok
            || (plausible
                && L::BLHDR_BINFO_OFF + num_blocks * L::BINFO_SIZE <= blhdr.len()
                && verify_checksum(
                    &blhdr[..L::BLHDR_BINFO_OFF + num_blocks * L::BINFO_SIZE],
                    L::BLHDR_CHECKSUM,
                    bl_csum,
                ));

        if !plausible || !bl_csum_ok {
            if plausible && !bl_csum_ok {
                invalid_hits += 1;
            } else {
                non_zero_skipped = true;
            }
            pos = pos.saturating_add(step_unit);
            continue;
        }
        saw_any_valid = true;

        let next_off = read_u32_end(&blhdr, L::BLHDR_BINFO_OFF + L::BINFO_NEXT, big).unwrap_or(0);
        let mut data_pos = pos + blhdr_size as u64;
        if data_pos >= j_size {
            data_pos = jhdr_size + (data_pos - j_size);
        }
        let mut copies = Vec::new();
        let mut consumed = blhdr_size as u64;
        let mut ok_payload = true;
        // Track contiguous catalog/extents payload bytes so split nodes can be reassembled.
        let mut cat_chunks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut ext_chunks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();

        for i in 1..num_blocks {
            let entry_off = L::BLHDR_BINFO_OFF + i * L::BINFO_SIZE;
            let bnum = read_u64_end(&blhdr, entry_off + L::BINFO_BNUM, big).unwrap_or(0);
            let bsize = read_u32_end(&blhdr, entry_off + L::BINFO_BSIZE, big).unwrap_or(0);
            if bsize == 0 || consumed.saturating_add(u64::from(bsize)) > bytes_used {
                ok_payload = false;
                break;
            }
            let Some(payload) = read_ring(&jbuf, jhdr_size, data_pos, bsize as usize) else {
                ok_payload = false;
                break;
            };
            let byte_pos_in_vol = bnum.saturating_mul(512);
            let class = if spans_contain(&cat_spans, byte_pos_in_vol, u64::from(bsize)) {
                cat_chunks.insert(byte_pos_in_vol, payload);
                "catalog"
            } else if spans_contain(&ext_spans, byte_pos_in_vol, u64::from(bsize)) {
                ext_chunks.insert(byte_pos_in_vol, payload);
                "extents"
            } else {
                "other"
            };
            copies.push(JournalBlockCopy {
                sector: bnum,
                size: bsize,
                class,
                journal_offset: data_pos,
            });
            data_pos += u64::from(bsize);
            if data_pos >= j_size {
                data_pos = jhdr_size + (data_pos - j_size);
            }
            consumed += u64::from(bsize);
        }

        if !ok_payload {
            invalid_hits += 1;
            pos = pos.saturating_add(step_unit);
            continue;
        }

        let batch_trusted = hdr_csum_ok && bl_csum_ok;
        let node_size = usize::from(catalog_node_size.max(512));
        extract_catalog_nodes(&cat_chunks, node_size, batch_idx, batch_trusted, &mut out);
        extract_extents_nodes(&ext_chunks, node_size, &mut out.extents_map);

        out.batches.push(JournalBatch {
            index: batch_idx,
            journal_offset: pos,
            bytes_used: bytes_used as u32,
            checksum_ok: batch_trusted,
            active: in_active_range(pos, start, end),
            next_offset: next_off,
            copies,
        });
        batch_idx = batch_idx.saturating_add(1);
        pos = pos.saturating_add(bytes_used);
    }

    if invalid_hits > 0 {
        out.damaged = true;
        out.warnings.push(format!(
            "INVALID_TRANSACTION {invalid_hits} HFS+ journal block list(s) failed validation or checksum checks."
        ));
    }
    if non_zero_skipped && (saw_any_valid || invalid_hits > 0) {
        out.wrapped = true;
        out.warnings.push(
            "JOURNAL_WRAPPED parts of the HFS+ journal ring contain overwritten or partial data; older deleted files may already have rolled out of the journal."
                .into(),
        );
    }
    if !saw_any_valid && non_zero_skipped {
        out.wrapped = true;
        out.warnings.push(
            "JOURNAL_WRAPPED no valid HFS+ journal block list survived in the circular buffer."
                .into(),
        );
    }
    // Check if the ring wrapped over its beginning (`start > end` while dirty) — always warn.
    if out.dirty && start > end && !out.wrapped {
        out.wrapped = true;
        out.warnings.push(
            "JOURNAL_WRAPPED the active HFS+ journal window wrapped past the end of the ring buffer."
                .into(),
        );
    }
    Ok(out)
}

fn extract_catalog_nodes(
    chunks: &BTreeMap<u64, Vec<u8>>,
    node_size: usize,
    batch_idx: u32,
    trusted: bool,
    out: &mut JournalScan,
) {
    if chunks.is_empty() {
        return;
    }
    // Merge contiguous chunks into byte buffers so multi-sector nodes parse intact.
    let mut merged: Vec<(u64, Vec<u8>)> = Vec::new();
    for (&off, data) in chunks {
        if let Some((last_off, last_buf)) = merged.last_mut()
            && last_off.saturating_add(last_buf.len() as u64) == off
        {
            last_buf.extend_from_slice(data);
            continue;
        }
        merged.push((off, data.clone()));
    }
    for (_, buf) in merged {
        let mut at = 0usize;
        while at + node_size <= buf.len() {
            let slice = &buf[at..at + node_size];
            if let Ok(node) = btree::parse_node(slice)
                && node.kind == L::BT_KIND_LEAF
            {
                for rec in &node.records {
                    match catalog::parse_catalog_record(rec) {
                        Some(CatalogEntry::File(f)) => {
                            out.file_records.push((batch_idx, trusted, f));
                        }
                        Some(CatalogEntry::Folder(f)) => {
                            out.folder_records.entry(f.folder_id).or_insert(f);
                        }
                        Some(CatalogEntry::Thread { .. }) | None => {}
                    }
                }
            }
            at += node_size;
        }
    }
}

fn extract_extents_nodes(
    chunks: &BTreeMap<u64, Vec<u8>>,
    node_size: usize,
    extents_map: &mut ExtentsMap,
) {
    if chunks.is_empty() {
        return;
    }
    let mut merged: Vec<(u64, Vec<u8>)> = Vec::new();
    for (&off, data) in chunks {
        if let Some((last_off, last_buf)) = merged.last_mut()
            && last_off.saturating_add(last_buf.len() as u64) == off
        {
            last_buf.extend_from_slice(data);
            continue;
        }
        merged.push((off, data.clone()));
    }
    for (_, buf) in merged {
        let mut at = 0usize;
        while at + node_size <= buf.len() {
            let slice = &buf[at..at + node_size];
            if let Ok(node) = btree::parse_node(slice)
                && node.kind == L::BT_KIND_LEAF
            {
                for rec in &node.records {
                    if let Some((k, v)) = catalog::parse_extent_record(rec) {
                        extents_map.records.insert(k, v);
                    }
                }
            }
            at += node_size;
        }
    }
}
