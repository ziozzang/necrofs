//! Pure-Rust offline HFS+/HFSX volume resizer (grow + tail-relocating shrink) and honest APFS
//! refusal.
//!
//! Implemented strictly from Apple Technical Note TN1150 ("HFS Plus Volume Format"), with no GPL
//! source and no external crates. Every refusal path completes read-only validation and in-memory
//! rebuild before opening the target file for writing, guaranteeing zero bytes written on error.

use super::types::ResizePlan;
use crate::{
    error::{Error, Result},
    fs_mac::{
        Media,
        hfs::{
            ForkData, VolumeHeader,
            btree::{self, BTreeHeader, ForkReader},
            catalog::{self, ExtentKey, ExtentsMap, FolderRecord},
        },
        layout::hfs as L,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

const VH_STARTUP_FILE: usize = 0x1B0;
const COPY_BUF_MAX: usize = 1 << 20;
const BT_HDR_FREE_NODES: usize = 0x1A;

fn invalid(msg: impl Into<String>) -> Error {
    Error::Invalid(msg.into())
}

/// Honest refusal for APFS container/volume resizing.
pub(crate) fn refuse_apfs() -> Error {
    invalid(
        "APFS_RESIZE_UNSUPPORTED: APFS container and volume resizing is not supported offline; use `diskutil apfs resizeContainer` on macOS.",
    )
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_be_bytes)
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_be_bytes)
}

fn be64(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(8)?)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_be_bytes)
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(8)?)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_le_bytes)
}

fn put_be16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

fn put_be32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

fn put_be64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_be_bytes());
}

struct SliceReader<'a> {
    file: &'a mut File,
    base: u64,
    len: u64,
}

impl Media for SliceReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        let end = at
            .checked_add(out.len() as u64)
            .ok_or_else(|| invalid("HFS+ read offset overflow"))?;
        if end > self.len {
            return Err(invalid(format!(
                "HFS+ read at {at}..{end} exceeds partition length {}",
                self.len
            )));
        }
        let abs = self
            .base
            .checked_add(at)
            .ok_or_else(|| invalid("HFS+ partition offset overflow"))?;
        self.file.seek(SeekFrom::Start(abs))?;
        self.file.read_exact(out)?;
        Ok(())
    }

    fn impaired(&self) -> bool {
        false
    }
}

fn read_exact_at(file: &mut File, at: u64, len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    file.seek(SeekFrom::Start(at))?;
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_all_at(file: &mut File, at: u64, data: &[u8]) -> Result<()> {
    file.seek(SeekFrom::Start(at))?;
    file.write_all(data)?;
    Ok(())
}

/// MSB-first HFS+ Allocation File bitmap helpers (bit 7 of byte 0 = block 0).
fn bm_get(bytes: &[u8], block: u32) -> bool {
    let idx = (block / 8) as usize;
    let bit = 7 - (block % 8);
    bytes.get(idx).is_none_or(|b| (b & (1u8 << bit)) != 0)
}

fn bm_set(bytes: &mut [u8], block: u32, used: bool) {
    let idx = (block / 8) as usize;
    let bit = 7 - (block % 8);
    if let Some(slot) = bytes.get_mut(idx) {
        if used {
            *slot |= 1u8 << bit;
        } else {
            *slot &= !(1u8 << bit);
        }
    }
}

fn coalesce_extents(extents: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(extents.len());
    for (s, c) in extents {
        if c == 0 {
            continue;
        }
        if let Some(prev) = out.last_mut()
            && prev.0.saturating_add(prev.1) == s
        {
            prev.1 = prev.1.saturating_add(c);
            continue;
        }
        out.push((s, c));
    }
    out
}

fn write_fork_extents(buf: &mut [u8], fork_off: usize, extents: &[(u32, u32)]) {
    for i in 0..L::FORK_INLINE_EXTENT_COUNT {
        let off = fork_off + L::FORK_EXTENTS + i * L::EXTENT_DESC_SIZE;
        let (s, c) = extents.get(i).copied().unwrap_or((0, 0));
        put_be32(buf, off, s);
        put_be32(buf, off + 4, c);
    }
}

fn write_fork_full(
    buf: &mut [u8],
    fork_off: usize,
    logical_size: u64,
    clump_size: u32,
    total_blocks: u32,
    extents: &[(u32, u32)],
) {
    put_be64(buf, fork_off + L::FORK_LOGICAL_SIZE, logical_size);
    put_be32(buf, fork_off + 8, clump_size);
    put_be32(buf, fork_off + L::FORK_TOTAL_BLOCKS, total_blocks);
    write_fork_extents(buf, fork_off, extents);
}

fn encode_extent_record(
    file_id: u32,
    fork_type: u8,
    start_block: u32,
    extents: &[(u32, u32)],
) -> Vec<u8> {
    let mut rec = vec![0u8; 12 + L::FORK_INLINE_EXTENT_COUNT * L::EXTENT_DESC_SIZE];
    put_be16(&mut rec, 0, 10);
    rec[2] = fork_type;
    rec[3] = 0;
    put_be32(&mut rec, 4, file_id);
    put_be32(&mut rec, 8, start_block);
    for (i, &(s, c)) in extents.iter().take(L::FORK_INLINE_EXTENT_COUNT).enumerate() {
        put_be32(&mut rec, 12 + i * 8, s);
        put_be32(&mut rec, 16 + i * 8, c);
    }
    rec
}

struct FreePool {
    runs: Vec<(u32, u32)>,
}

impl FreePool {
    fn from_sorted_blocks(blocks: &[u32]) -> Self {
        let mut runs: Vec<(u32, u32)> = Vec::new();
        for &b in blocks {
            if let Some(last) = runs.last_mut()
                && last.0.saturating_add(last.1) == b
            {
                last.1 += 1;
                continue;
            }
            runs.push((b, 1));
        }
        Self { runs }
    }

    fn total_free(&self) -> u64 {
        self.runs.iter().map(|&(_, c)| u64::from(c)).sum()
    }

    fn alloc(&mut self, mut need: u32) -> Result<Vec<(u32, u32)>> {
        if self.total_free() < u64::from(need) {
            return Err(invalid(
                "INSUFFICIENT_SPACE: not enough free head allocation blocks to relocate tail data",
            ));
        }
        let mut out = Vec::new();
        if let Some(idx) = self.runs.iter().position(|&(_, len)| len >= need) {
            let start = self.runs[idx].0;
            if self.runs[idx].1 == need {
                self.runs.remove(idx);
            } else {
                self.runs[idx].0 += need;
                self.runs[idx].1 -= need;
            }
            out.push((start, need));
            return Ok(out);
        }
        while need > 0 {
            let (start, len) = self.runs[0];
            let take = need.min(len);
            out.push((start, take));
            if take == len {
                self.runs.remove(0);
            } else {
                self.runs[0].0 += take;
                self.runs[0].1 -= take;
            }
            need -= take;
        }
        Ok(out)
    }
}

type ExtentRun = (u32, u32);
type ExtentGroup = [ExtentRun; L::FORK_INLINE_EXTENT_COUNT];
type OverflowEntry = (u32, ExtentGroup);
type OverflowUpdates = BTreeMap<(u32, u8), Vec<OverflowEntry>>;
type BitmapWrite = (Vec<ExtentRun>, Vec<u8>);
type NodeSpans = (i8, u8, u32, u32, Vec<(usize, usize)>);

/// Extract record byte spans `(start, end)` from a raw B-tree node buffer.
fn node_record_spans(buf: &[u8]) -> Result<NodeSpans> {
    let nsize = buf.len();
    let flink = be32(buf, L::BT_NODE_FLINK).ok_or_else(|| invalid("truncated fLink"))?;
    let blink = be32(buf, 4).ok_or_else(|| invalid("truncated bLink"))?;
    let kind = buf
        .get(L::BT_NODE_KIND)
        .map(|&b| b as i8)
        .ok_or_else(|| invalid("truncated kind"))?;
    let height = buf.get(L::BT_NODE_HEIGHT).copied().unwrap_or(0);
    let num_records = usize::from(
        be16(buf, L::BT_NODE_NUM_RECORDS).ok_or_else(|| invalid("truncated numRecords"))?,
    );
    let offsets_bytes = (num_records + 1)
        .checked_mul(2)
        .ok_or_else(|| invalid("B-tree offset table overflow"))?;
    if offsets_bytes + L::BT_NODE_DESC_SIZE > nsize {
        return Err(invalid("B-tree record count exceeds node size"));
    }
    let table_start = nsize - offsets_bytes;
    let mut spans = Vec::with_capacity(num_records);
    let mut prev_off = be16(buf, nsize - 2).ok_or_else(|| invalid("missing record 0 offset"))?;
    for i in 0..num_records {
        let next_off =
            be16(buf, nsize - 2 * (i + 2)).ok_or_else(|| invalid("missing record offset"))?;
        let s = usize::from(prev_off);
        let e = usize::from(next_off);
        if s < L::BT_NODE_DESC_SIZE || e < s || e > table_start {
            return Err(invalid("invalid B-tree record offset order"));
        }
        spans.push((s, e));
        prev_off = next_off;
    }
    Ok((kind, height, flink, blink, spans))
}

fn encode_btree_node(
    kind: i8,
    height: u8,
    flink: u32,
    blink: u32,
    records: &[Vec<u8>],
    node_size: usize,
) -> Result<Vec<u8>> {
    let offsets_bytes = (records.len() + 1)
        .checked_mul(2)
        .ok_or_else(|| invalid("B-tree offset table overflow"))?;
    let data_bytes: usize = records.iter().map(Vec::len).sum();
    if L::BT_NODE_DESC_SIZE + data_bytes + offsets_bytes > node_size {
        return Err(invalid(
            "HFS_METADATA_IN_TAIL: Extents Overflow B-tree leaf node lacks free space for rewritten extents",
        ));
    }
    let mut buf = vec![0u8; node_size];
    put_be32(&mut buf, L::BT_NODE_FLINK, flink);
    put_be32(&mut buf, 4, blink);
    buf[L::BT_NODE_KIND] = kind as u8;
    buf[L::BT_NODE_HEIGHT] = height;
    put_be16(&mut buf, L::BT_NODE_NUM_RECORDS, records.len() as u16);
    let mut off = L::BT_NODE_DESC_SIZE;
    for (i, rec) in records.iter().enumerate() {
        put_be16(&mut buf, node_size - 2 * (i + 1), off as u16);
        buf[off..off + rec.len()].copy_from_slice(rec);
        off += rec.len();
    }
    put_be16(&mut buf, node_size - 2 * (records.len() + 1), off as u16);
    Ok(buf)
}

fn read_all_fork_bytes(
    media: &mut impl Media,
    vh: &VolumeHeader,
    fork: &ForkReader,
) -> Result<Vec<u8>> {
    let len = usize::try_from(fork.logical_size).map_err(|_| invalid("HFS+ fork too large"))?;
    fork.read_at(media, vh, 0, len)
}

fn check_system_fork_in_tail(name: &str, extents: &[(u32, u32)], limit: u32) -> Result<()> {
    for &(start, count) in extents {
        if count > 0 && start.saturating_add(count) > limit {
            return Err(invalid(format!(
                "HFS_METADATA_IN_TAIL: {name} occupies allocation blocks up to {}, >= usable limit {limit}",
                start.saturating_add(count) - 1
            )));
        }
    }
    Ok(())
}

/// Write a contiguous slice of bytes across a fork's physical extent list.
fn write_fork_bytes(
    file: &mut File,
    offset: u64,
    block_size: u64,
    extents: &[(u32, u32)],
    data: &[u8],
) -> Result<()> {
    let mut pos = 0usize;
    for &(start, count) in extents {
        if pos >= data.len() {
            break;
        }
        let span = usize::try_from(u64::from(count).saturating_mul(block_size))
            .map_err(|_| invalid("HFS+ fork extent overflow"))?;
        let end = (pos + span).min(data.len());
        let dst = offset
            .checked_add(u64::from(start).saturating_mul(block_size))
            .ok_or_else(|| invalid("HFS+ write offset overflow"))?;
        write_all_at(file, dst, &data[pos..end])?;
        pos = end;
    }
    if pos < data.len() {
        return Err(invalid("HFS+ fork extents are shorter than payload"));
    }
    Ok(())
}

/// Write a single B-tree node back to its physical block(s) inside the fork.
fn write_btree_node(
    file: &mut File,
    offset: u64,
    block_size: u64,
    fork: &ForkReader,
    node_idx: u32,
    node_bytes: &[u8],
) -> Result<()> {
    let nsize = node_bytes.len() as u64;
    let mut logical_pos = u64::from(node_idx)
        .checked_mul(nsize)
        .ok_or_else(|| invalid("B-tree node offset overflow"))?;
    let mut buf_pos = 0usize;
    let mut left = node_bytes.len();
    while left > 0 {
        let lbn = logical_pos / block_size;
        let in_blk = (logical_pos % block_size) as usize;
        let take = left.min(block_size as usize - in_blk);
        let pbn = fork
            .map_block(lbn)
            .ok_or_else(|| invalid("B-tree logical block is unmapped"))?;
        let abs = offset
            .checked_add(u64::from(pbn).saturating_mul(block_size))
            .and_then(|b| b.checked_add(in_blk as u64))
            .ok_or_else(|| invalid("B-tree physical write offset overflow"))?;
        write_all_at(file, abs, &node_bytes[buf_pos..buf_pos + take])?;
        logical_pos += take as u64;
        buf_pos += take;
        left -= take;
    }
    Ok(())
}

/// Location of a parsed Catalog file fork inside a Catalog leaf node buffer.
struct CatFileFork {
    file_id: u32,
    parent_id: u32,
    name: String,
    node_idx: u32,
    data_fork_off: usize,
    rsrc_fork_off: usize,
    data_fork: ForkData,
    resource_fork: ForkData,
}

/// Check journal cleanliness (rejecting uncommitted transactions or unverifiable external journals).
fn inspect_journal(media: &mut impl Media, vh: &VolumeHeader) -> Result<Option<(u32, u64, u64)>> {
    if !vh.journaled || vh.journal_info_block == 0 {
        return Ok(None);
    }
    let jib_off = vh.block_byte_offset(vh.journal_info_block).ok_or_else(|| {
        invalid("DIRTY_FILESYSTEM: HFS+ journalInfoBlock points outside the volume")
    })?;
    let mut jib = vec![0u8; L::JIB_SIZE];
    media.read(jib_off, &mut jib)?;
    let flags = be32(&jib, L::JIB_FLAGS).unwrap_or(0);
    if flags & L::JIB_ON_OTHER_DEVICE != 0 {
        return Err(invalid(
            "DIRTY_FILESYSTEM: HFS+ journal resides on another device and cannot be verified clean offline",
        ));
    }
    if flags & L::JIB_IN_FS == 0 || flags & L::JIB_NEED_INIT != 0 {
        return Ok(Some((vh.journal_info_block, 0, 0)));
    }
    let j_rel_off = be64(&jib, L::JIB_OFFSET).unwrap_or(0);
    let j_size = be64(&jib, L::JIB_SIZE_FIELD).unwrap_or(0);
    if j_size == 0
        || j_size > L::MAX_JOURNAL_BYTES
        || j_rel_off.saturating_add(j_size) > vh.volume_len
    {
        return Err(invalid(
            "DIRTY_FILESYSTEM: HFS+ journal bounds are invalid; cannot verify journal is clean",
        ));
    }
    let mut jhdr = vec![0u8; L::JHDR_MIN_SIZE];
    media.read(j_rel_off, &mut jhdr)?;
    let big = if be32(&jhdr, L::JHDR_MAGIC_OFF) == Some(L::JHDR_MAGIC)
        && be32(&jhdr, L::JHDR_ENDIAN_OFF) == Some(L::JHDR_ENDIAN_MAGIC)
    {
        true
    } else if le32(&jhdr, L::JHDR_MAGIC_OFF) == Some(L::JHDR_MAGIC)
        && le32(&jhdr, L::JHDR_ENDIAN_OFF) == Some(L::JHDR_ENDIAN_MAGIC)
    {
        false
    } else {
        return Err(invalid(
            "DIRTY_FILESYSTEM: HFS+ journal header magic is invalid; cannot verify journal is clean",
        ));
    };
    let (start, end) = if big {
        (
            be64(&jhdr, L::JHDR_START_OFF).unwrap_or(0),
            be64(&jhdr, L::JHDR_END_OFF).unwrap_or(0),
        )
    } else {
        (
            le64(&jhdr, L::JHDR_START_OFF).unwrap_or(0),
            le64(&jhdr, L::JHDR_END_OFF).unwrap_or(0),
        )
    };
    if start != end {
        return Err(invalid(
            "DIRTY_FILESYSTEM: HFS+ journal has uncommitted transactions (start != end); mount and cleanly unmount before resizing",
        ));
    }
    Ok(Some((vh.journal_info_block, j_rel_off, j_size)))
}

/// Apply updated overflow extent records for a set of modified `(file_id, fork_type)` forks to
/// the Extents Overflow B-tree raw node buffers.
fn apply_ext_overflow_updates(
    ext_nodes: &mut [Vec<u8>],
    ext_hdr: &BTreeHeader,
    existing_locs: &BTreeMap<ExtentKey, (u32, usize, usize)>,
    new_overflow_by_fork: &OverflowUpdates,
) -> Result<BTreeSet<u32>> {
    let mut dirty_nodes = BTreeSet::new();
    // Fast path: check if every modified fork keeps the exact same set of overflow record keys.
    let mut structural = false;
    for (&(fid, ftype), new_recs) in new_overflow_by_fork {
        let old_keys: Vec<u32> = existing_locs
            .keys()
            .filter(|&&(k_fid, k_ft, _)| k_fid == fid && k_ft == ftype)
            .map(|&(_, _, sb)| sb)
            .collect();
        let new_keys: Vec<u32> = new_recs.iter().map(|&(sb, _)| sb).collect();
        if old_keys != new_keys {
            structural = true;
            break;
        }
    }

    if !structural {
        for (&(fid, ftype), new_recs) in new_overflow_by_fork {
            for &(sb, exts) in new_recs {
                let &(node_idx, rec_off, rec_end) = existing_locs
                    .get(&(fid, ftype, sb))
                    .ok_or_else(|| invalid("missing overflow extent location"))?;
                if rec_end - rec_off < 12 + 64 {
                    return Err(invalid("truncated overflow extent record"));
                }
                let node = &mut ext_nodes[node_idx as usize];
                for (i, &(s, c)) in exts.iter().enumerate() {
                    put_be32(node, rec_off + 12 + i * 8, s);
                    put_be32(node, rec_off + 16 + i * 8, c);
                }
                dirty_nodes.insert(node_idx);
            }
        }
        return Ok(dirty_nodes);
    }

    // Structural update (records added, removed, or re-keyed). Supported directly on empty or
    // single-leaf Extents Overflow B-trees; refuse honestly on multi-leaf structural splits.
    let leaf_node_idx = if ext_hdr.root_node == 0 && ext_hdr.first_leaf_node == 0 {
        if ext_hdr.total_nodes < 2 || ext_nodes.len() < 2 {
            return Err(invalid(
                "HFS_METADATA_IN_TAIL: Extents Overflow B-tree has no node available to store split extents",
            ));
        }
        1u32
    } else {
        let mut leaves = Vec::new();
        let mut cur = ext_hdr.first_leaf_node;
        let mut seen = BTreeSet::new();
        while cur != 0 && cur < ext_hdr.total_nodes && seen.insert(cur) {
            leaves.push(cur);
            let flink = be32(&ext_nodes[cur as usize], L::BT_NODE_FLINK).unwrap_or(0);
            cur = flink;
        }
        if leaves.len() != 1 {
            return Err(invalid(
                "HFS_METADATA_IN_TAIL: structural update of multi-leaf HFS+ Extents Overflow B-tree is not supported",
            ));
        }
        leaves[0]
    };

    // Collect all existing overflow records except the forks we are replacing.
    let mut all_recs: BTreeMap<(u8, u32, u32), [(u32, u32); 8]> = BTreeMap::new();
    if ext_hdr.first_leaf_node != 0 {
        let (_, _, _, _, spans) = node_record_spans(&ext_nodes[leaf_node_idx as usize])?;
        for (s, e) in spans {
            if let Some(((fid, ft, sb), exts)) =
                catalog::parse_extent_record(&ext_nodes[leaf_node_idx as usize][s..e])
                && !new_overflow_by_fork.contains_key(&(fid, ft))
            {
                all_recs.insert((ft, fid, sb), exts);
            }
        }
    }
    for (&(fid, ft), new_recs) in new_overflow_by_fork {
        for &(sb, exts) in new_recs {
            all_recs.insert((ft, fid, sb), exts);
        }
    }

    let encoded: Vec<Vec<u8>> = all_recs
        .iter()
        .map(|(&(ft, fid, sb), exts)| encode_extent_record(fid, ft, sb, exts))
        .collect();
    let nsize = usize::from(ext_hdr.node_size);
    let new_leaf = if encoded.is_empty() {
        encode_btree_node(L::BT_KIND_LEAF, 1, 0, 0, &[], nsize)?
    } else {
        encode_btree_node(L::BT_KIND_LEAF, 1, 0, 0, &encoded, nsize)?
    };
    ext_nodes[leaf_node_idx as usize] = new_leaf;
    dirty_nodes.insert(leaf_node_idx);

    // Update Header Node (node 0): leafRecords, and initialize tree pointers if previously empty.
    let (_, _, h_flink, h_blink, h_spans) = node_record_spans(&ext_nodes[0])?;
    let mut hdr_recs: Vec<Vec<u8>> = h_spans
        .iter()
        .map(|&(s, e)| ext_nodes[0][s..e].to_vec())
        .collect();
    if hdr_recs.is_empty() || hdr_recs[0].len() < L::BT_HDR_MIN_SIZE {
        return Err(invalid("HFS+ Extents Overflow header record truncated"));
    }
    let was_empty = ext_hdr.root_node == 0 && ext_hdr.first_leaf_node == 0;
    if was_empty && !encoded.is_empty() {
        put_be16(&mut hdr_recs[0], L::BT_HDR_TREE_DEPTH, 1);
        put_be32(&mut hdr_recs[0], L::BT_HDR_ROOT_NODE, leaf_node_idx);
        put_be32(&mut hdr_recs[0], L::BT_HDR_FIRST_LEAF, leaf_node_idx);
        put_be32(&mut hdr_recs[0], L::BT_HDR_LAST_LEAF, leaf_node_idx);
        let free_n = be32(&hdr_recs[0], BT_HDR_FREE_NODES).unwrap_or(0);
        if free_n > 0 {
            put_be32(&mut hdr_recs[0], BT_HDR_FREE_NODES, free_n - 1);
        }
        // Mark node 1 used in the B-tree map record (record 2) if present.
        if let Some(map_rec) = hdr_recs.get_mut(2)
            && !map_rec.is_empty()
        {
            map_rec[0] |= 1u8 << (7 - (leaf_node_idx % 8));
        }
    }
    put_be32(
        &mut hdr_recs[0],
        L::BT_HDR_LEAF_RECORDS,
        encoded.len() as u32,
    );
    ext_nodes[0] = encode_btree_node(L::BT_KIND_HEADER, 0, h_flink, h_blink, &hdr_recs, nsize)?;
    dirty_nodes.insert(0);
    Ok(dirty_nodes)
}

/// Relocate any tail blocks (`>= usable_limit`) of a single fork's extent list into `free_pool`.
/// Returns `(updated_coalesced_extents, copy_pairs, allocated_head_blocks, moved_block_count)`.
#[allow(clippy::type_complexity)]
fn relocate_fork_extents(
    extents: &[(u32, u32)],
    usable_limit: u32,
    free_pool: &mut FreePool,
) -> Result<(Vec<(u32, u32)>, Vec<(u32, u32, u32)>, Vec<u32>, u64)> {
    let mut out = Vec::with_capacity(extents.len());
    let mut copies = Vec::new();
    let mut new_head = Vec::new();
    let mut moved = 0u64;

    for &(start, count) in extents {
        if count == 0 {
            continue;
        }
        let end = start.saturating_add(count);
        if end <= usable_limit {
            out.push((start, count));
            continue;
        }
        let mut src_cursor = start;
        if start < usable_limit {
            let keep = usable_limit - start;
            out.push((start, keep));
            src_cursor = usable_limit;
        }
        let move_len = end - src_cursor;
        let allocs = free_pool.alloc(move_len)?;
        for (dst, take) in allocs {
            copies.push((src_cursor, dst, take));
            for b in dst..dst + take {
                new_head.push(b);
            }
            out.push((dst, take));
            src_cursor += take;
            moved += u64::from(take);
        }
    }
    Ok((coalesce_extents(out), copies, new_head, moved))
}

fn split_fork_extents(extents: &[ExtentRun]) -> (ExtentGroup, Vec<OverflowEntry>) {
    let mut inline = [(0u32, 0u32); 8];
    let mut overflow = Vec::new();
    let mut logical_blk = 0u32;
    for (i, &e) in extents.iter().take(8).enumerate() {
        inline[i] = e;
        logical_blk = logical_blk.saturating_add(e.1);
    }
    if extents.len() > 8 {
        for chunk in extents[8..].chunks(8) {
            let start_blk = logical_blk;
            let mut slot = [(0u32, 0u32); 8];
            for (i, &e) in chunk.iter().enumerate() {
                slot[i] = e;
                logical_blk = logical_blk.saturating_add(e.1);
            }
            overflow.push((start_blk, slot));
        }
    }
    (inline, overflow)
}

/// Completely validated, ready-to-write HFS+/HFSX resize plan.
struct PreparedHfs {
    plan: ResizePlan,
    block_size: u64,
    vh_updated: Vec<u8>,
    target_len: u64,
    copies: Vec<(u32, u32, u32)>,
    cat_fork: Option<ForkReader>,
    cat_dirty_nodes: Vec<(u32, Vec<u8>)>,
    ext_fork: Option<ForkReader>,
    ext_dirty_nodes: Vec<(u32, Vec<u8>)>,
    bitmap_write: Option<BitmapWrite>,
}

fn prepare_hfs(path: &Path, offset: u64, current_len: u64, target_len: u64) -> Result<PreparedHfs> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let part_end = offset
        .checked_add(current_len)
        .ok_or_else(|| invalid("HFS+ partition offset + current_len overflow"))?;
    if part_end > file_len {
        return Err(invalid(format!(
            "HFS+ partition range {offset}..{part_end} exceeds file length {file_len}"
        )));
    }
    if current_len < L::VH_OFFSET + L::VH_SIZE as u64 {
        return Err(invalid("HFS+ partition is too small for a volume header"));
    }

    let mut vh_buf = read_exact_at(&mut file, offset + L::VH_OFFSET, L::VH_SIZE)?;
    if be16(&vh_buf, L::VH_SIGNATURE) == Some(L::SIG_HFS_WRAPPER) {
        return Err(invalid(
            "HFS_WRAPPER_UNSUPPORTED: resizing HFS-wrapped HFS+ volumes is not supported offline",
        ));
    }
    let vh = VolumeHeader::parse(&vh_buf, 0, current_len, "primary")
        .ok_or_else(|| invalid("not a valid HFS+ or HFSX volume header"))?;
    let bs = u64::from(vh.block_size);
    let max_bytes = Some(u64::from(u32::MAX).saturating_mul(bs));
    let reserved_head_blocks = 1536u64.div_ceil(bs) as u32;
    let reserved_tail_blocks = 1024u64.div_ceil(bs) as u32;
    let old_usable_limit = vh.total_blocks.saturating_sub(reserved_tail_blocks);

    if target_len < 4096 || !target_len.is_multiple_of(bs) {
        return Err(invalid(format!(
            "target length {target_len} must be at least 4096 bytes and aligned to {bs}-byte allocation blocks"
        )));
    }
    let new_total_blocks = u32::try_from(target_len / bs)
        .map_err(|_| invalid("target HFS+ block count exceeds 32-bit maximum"))?;
    if new_total_blocks <= reserved_head_blocks.saturating_add(reserved_tail_blocks) {
        return Err(invalid(
            "INSUFFICIENT_SPACE: target HFS+ volume is too small for primary and alternate volume headers",
        ));
    }
    let new_usable_limit = new_total_blocks - reserved_tail_blocks;
    let fs_name = vh.kind.name();

    let mut media = SliceReader {
        file: &mut file,
        base: offset,
        len: current_len,
    };

    // 1. Verify journal is clean (no uncommitted transactions).
    let journal_info = inspect_journal(&mut media, &vh)?;

    // 2. Read Extents Overflow B-tree nodes + record locations.
    let mut extents_map = ExtentsMap::default();
    let mut ext_locs: BTreeMap<ExtentKey, (u32, usize, usize)> = BTreeMap::new();
    let ext_inline: Vec<(u32, u32)> = vh
        .extents_file
        .extents
        .iter()
        .copied()
        .filter(|&(_, c)| c > 0)
        .collect();
    let mut ext_fork_reader: Option<ForkReader> = None;
    let mut ext_header: Option<BTreeHeader> = None;
    let mut ext_nodes: Vec<Vec<u8>> = Vec::new();
    if !vh.extents_file.is_empty() && !ext_inline.is_empty() {
        let fork = ForkReader::new(
            ext_inline.clone(),
            vh.extents_file.logical_size,
            vh.block_size,
        );
        let hdr = btree::read_header(&fork, &mut media, &vh)?;
        let nsize = usize::from(hdr.node_size);
        for ni in 0..hdr.total_nodes {
            let off = u64::from(ni).saturating_mul(u64::from(hdr.node_size));
            ext_nodes.push(fork.read_at(&mut media, &vh, off, nsize)?);
        }
        let mut cur = hdr.first_leaf_node;
        let mut seen = BTreeSet::new();
        while cur != 0 && cur < hdr.total_nodes && seen.insert(cur) {
            let (kind, _, flink, _, spans) = node_record_spans(&ext_nodes[cur as usize])?;
            if kind != L::BT_KIND_LEAF {
                return Err(invalid("expected leaf node in Extents Overflow B-tree"));
            }
            for (s, e) in spans {
                if let Some((k, v)) = catalog::parse_extent_record(&ext_nodes[cur as usize][s..e]) {
                    extents_map.records.insert(k, v);
                    ext_locs.insert(k, (cur, s, e));
                }
            }
            cur = flink;
        }
        ext_fork_reader = Some(fork);
        ext_header = Some(hdr);
    }

    // 3. Resolve all system forks.
    let (alloc_extents, alloc_ok) = extents_map.resolve(
        L::CNID_ALLOCATION_FILE,
        L::FORK_TYPE_DATA,
        &vh.allocation_file,
    );
    let (cat_extents, cat_ok) =
        extents_map.resolve(L::CNID_CATALOG_FILE, L::FORK_TYPE_DATA, &vh.catalog_file);
    let (attr_extents, attr_ok) = extents_map.resolve(
        L::CNID_ATTRIBUTES_FILE,
        L::FORK_TYPE_DATA,
        &vh.attributes_file,
    );
    let startup_fork = ForkData::parse(&vh_buf, VH_STARTUP_FILE);
    let (startup_extents, startup_ok) = startup_fork.as_ref().map_or((Vec::new(), true), |sf| {
        extents_map.resolve(7, L::FORK_TYPE_DATA, sf)
    });
    if !alloc_ok || !cat_ok || (!vh.attributes_file.is_empty() && !attr_ok) || !startup_ok {
        return Err(invalid("HFS+ system file extents are incomplete"));
    }

    // 4. Read Allocation File bitmap.
    let old_bm_needed = u64::from(vh.total_blocks).div_ceil(8);
    if old_bm_needed > L::MAX_ALLOC_BITMAP_BYTES {
        return Err(invalid("HFS+ allocation bitmap exceeds safety bound"));
    }
    let alloc_fork_reader = ForkReader::new(
        alloc_extents.clone(),
        vh.allocation_file.logical_size,
        vh.block_size,
    );
    let old_bm_raw = read_all_fork_bytes(&mut media, &vh, &alloc_fork_reader)?;
    if (old_bm_raw.len() as u64) < old_bm_needed {
        return Err(invalid("HFS+ allocation bitmap is shorter than volume"));
    }

    // 5. Read Catalog B-tree nodes + collect folders and file fork locations.
    let cat_fork_reader = ForkReader::new(
        cat_extents.clone(),
        vh.catalog_file.logical_size,
        vh.block_size,
    );
    let cat_hdr = btree::read_header(&cat_fork_reader, &mut media, &vh)?;
    let cat_nsize = usize::from(cat_hdr.node_size);
    let mut cat_nodes: Vec<Vec<u8>> = Vec::with_capacity(cat_hdr.total_nodes as usize);
    for ni in 0..cat_hdr.total_nodes {
        let off = u64::from(ni).saturating_mul(u64::from(cat_hdr.node_size));
        cat_nodes.push(cat_fork_reader.read_at(&mut media, &vh, off, cat_nsize)?);
    }

    let mut folders: BTreeMap<u32, FolderRecord> = BTreeMap::new();
    let mut cat_files: Vec<CatFileFork> = Vec::new();
    if cat_hdr.first_leaf_node == 0 && cat_hdr.root_node != 0 {
        return Err(invalid(
            "HFS+ Catalog B-tree has root_node set without first_leaf_node; refusing resize",
        ));
    }
    if cat_hdr.first_leaf_node != 0 {
        let mut cur = cat_hdr.first_leaf_node;
        let mut seen = BTreeSet::new();
        while cur != 0 && cur < cat_hdr.total_nodes && seen.insert(cur) {
            let (kind, _, flink, _, spans) = node_record_spans(&cat_nodes[cur as usize])?;
            if kind != L::BT_KIND_LEAF {
                return Err(invalid("expected leaf node in HFS+ Catalog B-tree"));
            }
            for (s, e) in spans {
                let rec = &cat_nodes[cur as usize][s..e];
                let Some(key_len) = be16(rec, 0).map(usize::from) else {
                    continue;
                };
                let Some(data_off) = 2usize.checked_add(key_len) else {
                    continue;
                };
                if data_off + 2 > rec.len() {
                    continue;
                }
                match catalog::parse_catalog_record(rec) {
                    Some(catalog::CatalogEntry::Folder(f)) => {
                        folders.insert(f.folder_id, f);
                    }
                    Some(catalog::CatalogEntry::File(f))
                        if data_off + L::FILE_REC_SIZE <= rec.len() =>
                    {
                        cat_files.push(CatFileFork {
                            file_id: f.file_id,
                            parent_id: f.parent_id,
                            name: f.name,
                            node_idx: cur,
                            data_fork_off: s + data_off + L::FILE_DATA_FORK,
                            rsrc_fork_off: s + data_off + L::FILE_RESOURCE_FORK,
                            data_fork: f.data_fork,
                            resource_fork: f.resource_fork,
                        });
                    }
                    _ => {}
                }
            }
            cur = flink;
        }
    }

    // 6. On shrink, check system metadata (Allocation, Extents, Catalog, Attributes, Startup, Journal)
    //    AND Attributes B-tree external forks before checking free space.
    if target_len < current_len {
        check_system_fork_in_tail("Allocation File", &alloc_extents, new_usable_limit)?;
        check_system_fork_in_tail("Extents Overflow B-tree", &ext_inline, new_usable_limit)?;
        check_system_fork_in_tail("Catalog B-tree", &cat_extents, new_usable_limit)?;
        check_system_fork_in_tail("Attributes B-tree", &attr_extents, new_usable_limit)?;
        check_system_fork_in_tail("Startup File", &startup_extents, new_usable_limit)?;
        if let Some((jib_blk, j_rel_off, j_size)) = journal_info {
            if jib_blk >= new_usable_limit {
                return Err(invalid(format!(
                    "HFS_METADATA_IN_TAIL: JournalInfoBlock at block {jib_blk} is >= usable limit {new_usable_limit}"
                )));
            }
            if j_size > 0 {
                let j_start_blk = (j_rel_off / bs) as u32;
                let j_end_blk = j_rel_off.saturating_add(j_size).div_ceil(bs) as u32;
                if j_end_blk > new_usable_limit {
                    return Err(invalid(format!(
                        "HFS_METADATA_IN_TAIL: Journal buffer (blocks {j_start_blk}..{j_end_blk}) extends past usable limit {new_usable_limit}"
                    )));
                }
            }
        }
        // Check Attributes B-tree external forks for tail blocks.
        if !vh.attributes_file.is_empty() && !attr_extents.is_empty() {
            let afork = ForkReader::new(
                attr_extents.clone(),
                vh.attributes_file.logical_size,
                vh.block_size,
            );
            let ahdr = btree::read_header(&afork, &mut media, &vh)?;
            let mut attr_tail_hit: Option<String> = None;
            let _ = btree::walk_leaves(&afork, &ahdr, &mut media, &vh, |rec| {
                if attr_tail_hit.is_some() {
                    return Ok(());
                }
                let Some(klen) = be16(rec, 0).map(usize::from) else {
                    return Ok(());
                };
                let Some(doff) = 2usize.checked_add(klen) else {
                    return Ok(());
                };
                let Some(data) = rec.get(doff..) else {
                    return Ok(());
                };
                let rtype = be32(data, 0).unwrap_or(0);
                if rtype == L::ATTR_FORK_DATA && data.len() >= 8 + L::FORK_SIZE {
                    if let Some(fd) = ForkData::parse(data, 8) {
                        for &(s, c) in &fd.extents {
                            if c > 0 && s.saturating_add(c) > new_usable_limit {
                                attr_tail_hit = Some(format!(
                                    "Attributes B-tree fork extent ({s}, {c}) exceeds usable limit {new_usable_limit}"
                                ));
                            }
                        }
                    }
                } else if rtype == L::ATTR_EXTENTS && data.len() >= 8 + 64 {
                    for i in 0..8 {
                        let s = be32(data, 8 + i * 8).unwrap_or(0);
                        let c = be32(data, 12 + i * 8).unwrap_or(0);
                        if c > 0 && s.saturating_add(c) > new_usable_limit {
                            attr_tail_hit = Some(format!(
                                "Attributes B-tree overflow extent ({s}, {c}) exceeds usable limit {new_usable_limit}"
                            ));
                        }
                    }
                }
                Ok(())
            })?;
            if let Some(msg) = attr_tail_hit {
                return Err(invalid(format!("HFS_METADATA_IN_TAIL: {msg}")));
            }
        }
    }

    // 7. Compute claimed blocks & `min_bytes`.
    let mut all_claimed: BTreeSet<u32> = BTreeSet::new();
    for b in 0..reserved_head_blocks {
        all_claimed.insert(b);
    }
    let mut fixed_end_block = reserved_head_blocks;
    for fork_exts in [
        &alloc_extents,
        &ext_inline,
        &cat_extents,
        &attr_extents,
        &startup_extents,
    ] {
        for &(s, c) in fork_exts {
            for b in s..s.saturating_add(c) {
                all_claimed.insert(b);
            }
            if c > 0 {
                fixed_end_block = fixed_end_block.max(s.saturating_add(c));
            }
        }
    }
    if let Some((jib_blk, j_rel_off, j_size)) = journal_info {
        all_claimed.insert(jib_blk);
        fixed_end_block = fixed_end_block.max(jib_blk.saturating_add(1));
        if j_size > 0 {
            let js = (j_rel_off / bs) as u32;
            let je = j_rel_off.saturating_add(j_size).div_ceil(bs) as u32;
            for b in js..je {
                all_claimed.insert(b);
            }
            fixed_end_block = fixed_end_block.max(je);
        }
    }

    // Resolve all user file data & resource forks.
    struct ResolvedUserFork {
        cat_idx: usize,
        is_rsrc: bool,
        fork_off: usize,
        extents: Vec<(u32, u32)>,
    }
    let mut user_forks: Vec<ResolvedUserFork> = Vec::new();
    for (ci, f) in cat_files.iter().enumerate() {
        for (is_rsrc, fd, foff) in [
            (false, &f.data_fork, f.data_fork_off),
            (true, &f.resource_fork, f.rsrc_fork_off),
        ] {
            if fd.total_blocks == 0 && fd.is_empty() {
                continue;
            }
            let ftype = if is_rsrc {
                L::FORK_TYPE_RESOURCE
            } else {
                L::FORK_TYPE_DATA
            };
            let (exts, ok) = extents_map.resolve(f.file_id, ftype, fd);
            if !ok {
                return Err(invalid(format!(
                    "HFS+ fork extents are incomplete for file '{}' (CNID {})",
                    f.name, f.file_id
                )));
            }
            for &(s, c) in &exts {
                for b in s..s.saturating_add(c) {
                    all_claimed.insert(b);
                }
            }
            user_forks.push(ResolvedUserFork {
                cat_idx: ci,
                is_rsrc,
                fork_off: foff,
                extents: exts,
            });
        }
    }

    let mut used_count_bm = 0u64;
    for b in 0..old_usable_limit {
        if bm_get(&old_bm_raw, b) {
            used_count_bm += 1;
        }
    }
    let min_usable_blocks = u64::from(fixed_end_block)
        .max(used_count_bm)
        .max(all_claimed.len() as u64);
    let min_bytes = min_usable_blocks
        .saturating_add(u64::from(reserved_tail_blocks))
        .saturating_mul(bs);

    if new_total_blocks == vh.total_blocks && target_len == current_len {
        return Ok(PreparedHfs {
            plan: ResizePlan {
                filesystem: fs_name,
                direction: "noop",
                current_bytes: current_len,
                target_bytes: target_len,
                min_bytes,
                max_bytes,
                unit_bytes: bs,
                relocated_units: 0,
                relocated_inodes: 0,
                affected_files: Vec::new(),
                warnings: Vec::new(),
            },
            block_size: bs,
            vh_updated: vh_buf,
            target_len,
            copies: Vec::new(),
            cat_fork: None,
            cat_dirty_nodes: Vec::new(),
            ext_fork: None,
            ext_dirty_nodes: Vec::new(),
            bitmap_write: None,
        });
    }

    if target_len > current_len {
        // GROW path.
        let needed_bm_bytes = u64::from(new_total_blocks).div_ceil(8);
        if needed_bm_bytes > L::MAX_ALLOC_BITMAP_BYTES {
            return Err(invalid("HFS+ grown allocation bitmap exceeds safety bound"));
        }
        let old_bm_blocks = vh.allocation_file.total_blocks;
        let needed_bm_blocks = needed_bm_bytes.div_ceil(bs) as u32;
        let final_bm_blocks = old_bm_blocks.max(needed_bm_blocks);
        let final_bm_len = usize::try_from(u64::from(final_bm_blocks).saturating_mul(bs))
            .map_err(|_| invalid("HFS+ bitmap buffer overflow"))?;
        let mut new_bm = vec![0u8; final_bm_len];
        let copy_bytes = old_bm_raw.len().min(old_bm_needed as usize);
        new_bm[..copy_bytes].copy_from_slice(&old_bm_raw[..copy_bytes]);
        // Clear old Alternate Volume Header blocks if unclaimed, and ensure new blocks start free.
        for b in old_usable_limit..vh.total_blocks {
            if !all_claimed.contains(&b) {
                bm_set(&mut new_bm, b, false);
            }
        }
        for b in vh.total_blocks..new_usable_limit {
            bm_set(&mut new_bm, b, false);
        }

        let mut new_alloc_extents = alloc_extents.clone();
        let mut ext_dirty_nodes = Vec::new();
        if needed_bm_blocks > old_bm_blocks {
            let extra = needed_bm_blocks - old_bm_blocks;
            let mut candidates = Vec::new();
            for b in vh.total_blocks..new_usable_limit {
                candidates.push(b);
            }
            for b in reserved_head_blocks..vh.total_blocks {
                if !bm_get(&old_bm_raw, b) && !all_claimed.contains(&b) {
                    candidates.push(b);
                }
            }
            let mut pool = FreePool::from_sorted_blocks(&candidates);
            let allocs = pool.alloc(extra)?;
            for (start, len) in allocs {
                for b in start..start + len {
                    bm_set(&mut new_bm, b, true);
                }
                new_alloc_extents.push((start, len));
            }
            new_alloc_extents = coalesce_extents(new_alloc_extents);
            let (inline, overflow) = split_fork_extents(&new_alloc_extents);
            let clump = be32(&vh_buf, L::VH_ALLOCATION_FILE + 8).unwrap_or(vh.block_size);
            write_fork_full(
                &mut vh_buf,
                L::VH_ALLOCATION_FILE,
                u64::from(final_bm_blocks).saturating_mul(bs),
                clump,
                final_bm_blocks,
                &inline,
            );
            if !overflow.is_empty() {
                let ehdr = ext_header.as_ref().ok_or_else(|| {
                    invalid("HFS_METADATA_IN_TAIL: Extents Overflow B-tree missing for grown Allocation File")
                })?;
                let mut new_ov = BTreeMap::new();
                new_ov.insert((L::CNID_ALLOCATION_FILE, L::FORK_TYPE_DATA), overflow);
                let dirty_ids =
                    apply_ext_overflow_updates(&mut ext_nodes, ehdr, &ext_locs, &new_ov)?;
                for id in dirty_ids {
                    ext_dirty_nodes.push((id, ext_nodes[id as usize].clone()));
                }
            }
        }
        // Reserve new Alternate Volume Header block(s).
        for b in new_usable_limit..new_total_blocks {
            bm_set(&mut new_bm, b, true);
        }
        let mut free_blocks = 0u32;
        for b in 0..new_total_blocks {
            if !bm_get(&new_bm, b) {
                free_blocks += 1;
            }
        }
        put_be32(&mut vh_buf, L::VH_TOTAL_BLOCKS, new_total_blocks);
        put_be32(&mut vh_buf, L::VH_FREE_BLOCKS, free_blocks);

        return Ok(PreparedHfs {
            plan: ResizePlan {
                filesystem: fs_name,
                direction: "grow",
                current_bytes: current_len,
                target_bytes: target_len,
                min_bytes,
                max_bytes,
                unit_bytes: bs,
                relocated_units: 0,
                relocated_inodes: 0,
                affected_files: Vec::new(),
                warnings: Vec::new(),
            },
            block_size: bs,
            vh_updated: vh_buf,
            target_len,
            copies: Vec::new(),
            cat_fork: None,
            cat_dirty_nodes: Vec::new(),
            ext_fork: if ext_dirty_nodes.is_empty() {
                None
            } else {
                ext_fork_reader
            },
            ext_dirty_nodes,
            bitmap_write: Some((new_alloc_extents, new_bm)),
        });
    }

    // SHRINK path.
    let mut free_head_blocks = Vec::new();
    for b in reserved_head_blocks..new_usable_limit {
        if !bm_get(&old_bm_raw, b) && !all_claimed.contains(&b) {
            free_head_blocks.push(b);
        }
    }
    let mut free_pool = FreePool::from_sorted_blocks(&free_head_blocks);

    let mut total_tail_needed = 0u64;
    for uf in &user_forks {
        for &(s, c) in &uf.extents {
            let end = s.saturating_add(c);
            if end > new_usable_limit {
                total_tail_needed += u64::from(end - s.max(new_usable_limit));
            }
        }
    }
    if free_pool.total_free() < total_tail_needed {
        return Err(invalid(format!(
            "INSUFFICIENT_SPACE: need {total_tail_needed} free head blocks to relocate tail data, only {} available below block {new_usable_limit}",
            free_pool.total_free()
        )));
    }

    let mut warnings = Vec::new();
    let mut orphan_tail_bits = 0u64;
    for b in new_usable_limit..old_usable_limit {
        if bm_get(&old_bm_raw, b) && !all_claimed.contains(&b) {
            orphan_tail_bits += 1;
        }
    }
    if orphan_tail_bits > 0 {
        warnings.push(format!(
            "ORPHAN_BITMAP_BITS: {orphan_tail_bits} tail allocation block(s) were marked used without an owning fork and will be cleared."
        ));
    }

    let mut copies = Vec::new();
    let mut new_allocated_head = Vec::new();
    let mut cat_dirty_ids = BTreeSet::new();
    let mut ext_updates: OverflowUpdates = BTreeMap::new();
    let mut affected_file_ids = BTreeSet::new();
    let mut affected_files_set = BTreeSet::new();
    let mut relocated_units = 0u64;
    let empty_folders = BTreeMap::new();

    for uf in &user_forks {
        let touches_tail = uf
            .extents
            .iter()
            .any(|&(s, c)| c > 0 && s.saturating_add(c) > new_usable_limit);
        if !touches_tail {
            continue;
        }
        let f = &cat_files[uf.cat_idx];
        let ftype = if uf.is_rsrc {
            L::FORK_TYPE_RESOURCE
        } else {
            L::FORK_TYPE_DATA
        };
        let (new_exts, fork_copies, fork_new_head, moved) =
            relocate_fork_extents(&uf.extents, new_usable_limit, &mut free_pool)?;
        copies.extend(fork_copies);
        new_allocated_head.extend(fork_new_head);
        relocated_units += moved;

        let (inline, overflow) = split_fork_extents(&new_exts);
        write_fork_extents(&mut cat_nodes[f.node_idx as usize], uf.fork_off, &inline);
        cat_dirty_ids.insert(f.node_idx);

        let had_overflow = ext_locs
            .keys()
            .any(|&(k_fid, k_ft, _)| k_fid == f.file_id && k_ft == ftype);
        if !overflow.is_empty() || had_overflow {
            ext_updates.insert((f.file_id, ftype), overflow);
        }

        affected_file_ids.insert(f.file_id);
        let parent_path = catalog::folder_path(f.parent_id, &folders, &empty_folders)
            .unwrap_or_else(|| format!("/<cnid:{}>", f.parent_id));
        let mut label = catalog::join_path(&parent_path, &f.name);
        if uf.is_rsrc {
            label.push_str(".rsrc");
        }
        affected_files_set.insert(label);
    }

    let mut ext_dirty_nodes = Vec::new();
    if !ext_updates.is_empty() {
        let ehdr = ext_header.as_ref().ok_or_else(|| {
            invalid("HFS_METADATA_IN_TAIL: Extents Overflow B-tree missing for split extents")
        })?;
        let dirty_ids = apply_ext_overflow_updates(&mut ext_nodes, ehdr, &ext_locs, &ext_updates)?;
        for id in dirty_ids {
            ext_dirty_nodes.push((id, ext_nodes[id as usize].clone()));
        }
    }

    let cat_dirty_nodes: Vec<(u32, Vec<u8>)> = cat_dirty_ids
        .into_iter()
        .map(|id| (id, cat_nodes[id as usize].clone()))
        .collect();

    // Build updated Allocation File bitmap (preserving allocation file's existing size/extents).
    let mut new_bm = old_bm_raw.clone();
    for b in new_allocated_head {
        bm_set(&mut new_bm, b, true);
    }
    for b in new_usable_limit..new_total_blocks {
        bm_set(&mut new_bm, b, true);
    }
    for b in new_total_blocks..vh.total_blocks {
        bm_set(&mut new_bm, b, false);
    }
    let mut free_blocks = 0u32;
    for b in 0..new_total_blocks {
        if !bm_get(&new_bm, b) {
            free_blocks += 1;
        }
    }
    put_be32(&mut vh_buf, L::VH_TOTAL_BLOCKS, new_total_blocks);
    put_be32(&mut vh_buf, L::VH_FREE_BLOCKS, free_blocks);

    Ok(PreparedHfs {
        plan: ResizePlan {
            filesystem: fs_name,
            direction: "shrink",
            current_bytes: current_len,
            target_bytes: target_len,
            min_bytes,
            max_bytes,
            unit_bytes: bs,
            relocated_units,
            relocated_inodes: affected_file_ids.len() as u64,
            affected_files: affected_files_set.into_iter().collect(),
            warnings,
        },
        block_size: bs,
        vh_updated: vh_buf,
        target_len,
        copies,
        cat_fork: Some(cat_fork_reader),
        cat_dirty_nodes,
        ext_fork: if ext_dirty_nodes.is_empty() {
            None
        } else {
            ext_fork_reader
        },
        ext_dirty_nodes,
        bitmap_write: Some((alloc_extents, new_bm)),
    })
}

/// Inspect an HFS+/HFSX volume and return a resize plan without modifying a single byte.
pub(crate) fn plan_hfs(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<ResizePlan> {
    Ok(prepare_hfs(path, offset, current_len, target_len)?.plan)
}

/// Resize an HFS+/HFSX volume offline (grow or tail-relocating shrink), writing zero bytes on refusal.
pub(crate) fn apply_hfs(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<ResizePlan> {
    let prep = prepare_hfs(path, offset, current_len, target_len)?;
    if prep.plan.direction == "noop" {
        return Ok(prep.plan);
    }

    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let meta = file.metadata()?;
    let file_len = meta.len();
    let target_end = offset
        .checked_add(prep.target_len)
        .ok_or_else(|| invalid("HFS+ target end offset overflow"))?;
    if prep.plan.direction == "grow" && file_len < target_end {
        if meta.is_file() && (offset == 0 || file_len == offset.saturating_add(current_len)) {
            file.set_len(target_end)?;
        } else {
            return Err(invalid(format!(
                "HFS+ grow target end {target_end} extends past backing file length {file_len}"
            )));
        }
    }

    let bs = prep.block_size;

    // 1. Copy relocated tail allocation blocks into free head destinations.
    if !prep.copies.is_empty() {
        let mut buf = vec![0u8; (COPY_BUF_MAX / bs as usize).max(1) * bs as usize];
        for &(src_blk, dst_blk, count) in &prep.copies {
            let total_bytes = u64::from(count).saturating_mul(bs);
            let mut done = 0u64;
            while done < total_bytes {
                let take = (total_bytes - done).min(buf.len() as u64) as usize;
                let src_off = offset
                    .checked_add(u64::from(src_blk).saturating_mul(bs))
                    .and_then(|b| b.checked_add(done))
                    .ok_or_else(|| invalid("HFS+ copy src offset overflow"))?;
                let dst_off = offset
                    .checked_add(u64::from(dst_blk).saturating_mul(bs))
                    .and_then(|b| b.checked_add(done))
                    .ok_or_else(|| invalid("HFS+ copy dst offset overflow"))?;
                file.seek(SeekFrom::Start(src_off))?;
                file.read_exact(&mut buf[..take])?;
                file.seek(SeekFrom::Start(dst_off))?;
                file.write_all(&buf[..take])?;
                done += take as u64;
            }
        }
        file.sync_all()?;
    }

    // 2. Write updated Catalog B-tree and Extents Overflow B-tree nodes.
    let mut btree_dirty = false;
    if let Some(ref cat_fork) = prep.cat_fork {
        for (node_idx, node_bytes) in &prep.cat_dirty_nodes {
            write_btree_node(&mut file, offset, bs, cat_fork, *node_idx, node_bytes)?;
            btree_dirty = true;
        }
    }
    if let Some(ref ext_fork) = prep.ext_fork {
        for (node_idx, node_bytes) in &prep.ext_dirty_nodes {
            write_btree_node(&mut file, offset, bs, ext_fork, *node_idx, node_bytes)?;
            btree_dirty = true;
        }
    }
    if btree_dirty {
        file.sync_all()?;
    }

    // 3. Write updated Allocation File bitmap.
    if let Some((ref alloc_exts, ref bm_bytes)) = prep.bitmap_write {
        write_fork_bytes(&mut file, offset, bs, alloc_exts, bm_bytes)?;
        file.sync_all()?;
    }

    // 4. Write updated Primary Volume Header (+1024) and Alternate Volume Header (new_end - 1024).
    let primary_off = offset
        .checked_add(L::VH_OFFSET)
        .ok_or_else(|| invalid("HFS+ primary VH offset overflow"))?;
    let alt_off = offset
        .checked_add(prep.target_len)
        .and_then(|end| end.checked_sub(L::ALT_VH_FROM_END))
        .ok_or_else(|| invalid("HFS+ alternate VH offset overflow"))?;
    write_all_at(&mut file, primary_off, &prep.vh_updated)?;
    write_all_at(&mut file, alt_off, &prep.vh_updated)?;
    file.sync_all()?;

    Ok(prep.plan)
}
