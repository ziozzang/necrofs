//! Pure-Rust mount-free writer for HFS+ and HFSX volumes (`put`, `mkdir`, `rm`).
//!
//! Implemented strictly from Apple Technical Note TN1150 ("HFS Plus Volume Format") with no GPL
//! source code and no extra dependencies.
//!
//! Safety model:
//! - Every byte that would be written is prepared in memory first; any refusal leaves the volume
//!   untouched (0 bytes written).
//! - Refuses HFS-wrapped volumes (`UNSUPPORTED_FEATURE`), dirty unmount flag or dirty/damaged
//!   journals (`DIRTY_FILESYSTEM`), hard-linked targets, and files using Extents Overflow records
//!   (`HFS_EXTENTS_OVERFLOW_UNSUPPORTED`).
//! - Stores catalog and thread names in UTF-16BE NFD normalization, ordered by TN1150 case folding
//!   for HFS+ (or case-insensitive HFSX) and strict binary code-unit order for case-sensitive HFSX.
//! - Splits a full Catalog B-tree leaf node cleanly when free nodes exist in the map record and
//!   the parent index node has room (or when promoting a depth-1 root leaf to depth 2); otherwise
//!   refuses honestly with `HFS_BTREE_SPLIT_UNSUPPORTED` (0 bytes written).
//! - Updates `nextCatalogID`, `fileCount`, `folderCount`, `freeBlocks`, timestamps, and both
//!   Primary and Alternate Volume Headers.

use super::{FsOp, FsWritePlan, format_fs_path};
use crate::error::{Error, Result};
use crate::fs_mac::{
    MacKind, Media,
    hfs::{
        ForkData, VolumeHeader,
        btree::{self, ForkReader},
        catalog::{self, ExtentsMap},
        journal,
    },
    layout::hfs as L,
};
use crate::part_resize::SliceIo;
use chrono::Utc;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use unicode_normalization::UnicodeNormalization;

const VH_BACKUP_DATE: usize = 0x18;
const VH_WRITE_COUNT: usize = 0x1C;
const BT_HDR_FREE_NODES: usize = 0x1A;
const BT_ATTR_VAR_INDEX_KEYS: u32 = 1 << 2;
const MAC_EPOCH_DIFF: i64 = 2_082_844_800;
const FIRST_USER_CNID: u32 = 16;
const DEFAULT_FILE_MODE: u16 = 0o100644;
const DEFAULT_DIR_MODE: u16 = 0o040755;

fn inv(msg: impl Into<String>) -> Error {
    Error::Invalid(msg.into())
}

fn trunc() -> Error {
    inv("HFS+/HFSX on-disk structure is truncated or out of bounds")
}

fn be16(b: &[u8], at: usize) -> Result<u16> {
    b.get(at..at.checked_add(2).ok_or_else(trunc)?)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_be_bytes)
        .ok_or_else(trunc)
}

fn be32(b: &[u8], at: usize) -> Result<u32> {
    b.get(at..at.checked_add(4).ok_or_else(trunc)?)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or_else(trunc)
}

fn put_be16(b: &mut [u8], at: usize, v: u16) -> Result<()> {
    let end = at.checked_add(2).ok_or_else(trunc)?;
    b.get_mut(at..end)
        .ok_or_else(trunc)?
        .copy_from_slice(&v.to_be_bytes());
    Ok(())
}

fn put_be32(b: &mut [u8], at: usize, v: u32) -> Result<()> {
    let end = at.checked_add(4).ok_or_else(trunc)?;
    b.get_mut(at..end)
        .ok_or_else(trunc)?
        .copy_from_slice(&v.to_be_bytes());
    Ok(())
}

fn put_be64(b: &mut [u8], at: usize, v: u64) -> Result<()> {
    let end = at.checked_add(8).ok_or_else(trunc)?;
    b.get_mut(at..end)
        .ok_or_else(trunc)?
        .copy_from_slice(&v.to_be_bytes());
    Ok(())
}

fn now_mac_time() -> u32 {
    Utc::now()
        .timestamp()
        .saturating_add(MAC_EPOCH_DIFF)
        .clamp(0, i64::from(u32::MAX)) as u32
}

struct SliceMedia<'a> {
    io: &'a mut SliceIo,
    len: u64,
}

impl Media for SliceMedia<'_> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.io.read_at(at, out)
    }

    fn impaired(&self) -> bool {
        false
    }
}

/// Normalize a single path component to NFD UTF-16 code units, rejecting illegal HFS+ names.
fn normalize_nfd_units(name: &str) -> Result<Vec<u16>> {
    if name.is_empty() {
        return Err(Error::Usage("HFS+ file name must not be empty".into()));
    }
    if name.contains(['\0', '/', ':']) {
        return Err(Error::Usage(format!(
            "HFS+ file name '{name}' contains a forbidden character ('/', ':', or NUL)"
        )));
    }
    let nfd: String = name.nfd().collect();
    let units: Vec<u16> = nfd.encode_utf16().collect();
    if units.is_empty() || units.len() > 255 {
        return Err(Error::Usage(format!(
            "HFS+ file name '{name}' must be 1..255 UTF-16 code units after NFD normalization"
        )));
    }
    Ok(units)
}

fn encode_utf16be_units(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(units.len() * 2);
    for &u in units {
        out.extend_from_slice(&u.to_be_bytes());
    }
    out
}

fn decode_utf16be_units(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect()
}

fn encode_catalog_key(parent_id: u32, name_units: &[u16]) -> Vec<u8> {
    let key_len = (6 + name_units.len() * 2) as u16;
    let mut k = Vec::with_capacity(2 + usize::from(key_len));
    k.extend_from_slice(&key_len.to_be_bytes());
    k.extend_from_slice(&parent_id.to_be_bytes());
    k.extend_from_slice(&(name_units.len() as u16).to_be_bytes());
    k.extend_from_slice(&encode_utf16be_units(name_units));
    k
}

fn parse_catalog_key(rec: &[u8]) -> Result<(u32, Vec<u16>, usize)> {
    let key_len = usize::from(be16(rec, 0)?);
    let data_off = 2usize.checked_add(key_len).ok_or_else(trunc)?;
    if key_len < 6 || data_off > rec.len() {
        return Err(inv("HFS+ catalog key length is invalid"));
    }
    let parent_id = be32(rec, 2)?;
    let nlen = usize::from(be16(rec, 6)?);
    if nlen > 255 {
        return Err(inv("HFS+ catalog key name exceeds 255 UTF-16 code units"));
    }
    let name_end = 8usize
        .checked_add(nlen.checked_mul(2).ok_or_else(trunc)?)
        .ok_or_else(trunc)?;
    if name_end > data_off {
        return Err(inv("HFS+ catalog key name exceeds keyLength"));
    }
    let name = decode_utf16be_units(rec.get(8..name_end).ok_or_else(trunc)?);
    Ok((parent_id, name, data_off))
}

fn cmp_cat_key_parts(ap: u32, an: &[u16], bp: u32, bn: &[u16], binary: bool) -> Ordering {
    ap.cmp(&bp)
        .then_with(|| btree::compare_names(an, bn, binary))
}

fn cmp_cat_records(a: &[u8], b: &[u8], binary: bool) -> Result<Ordering> {
    let (ap, an, _) = parse_catalog_key(a)?;
    let (bp, bn, _) = parse_catalog_key(b)?;
    Ok(cmp_cat_key_parts(ap, &an, bp, &bn, binary))
}

fn encode_fork(
    buf: &mut [u8],
    at: usize,
    logical_size: u64,
    clump: u32,
    extents: &[(u32, u32)],
) -> Result<()> {
    let total_blocks: u32 = extents
        .iter()
        .try_fold(0u32, |acc, &(_, c)| acc.checked_add(c))
        .ok_or_else(|| inv("HFS+ fork totalBlocks overflow"))?;
    put_be64(buf, at + L::FORK_LOGICAL_SIZE, logical_size)?;
    put_be32(buf, at + 8, clump)?;
    put_be32(buf, at + L::FORK_TOTAL_BLOCKS, total_blocks)?;
    for i in 0..L::FORK_INLINE_EXTENT_COUNT {
        let off = at + L::FORK_EXTENTS + i * L::EXTENT_DESC_SIZE;
        let (s, c) = extents.get(i).copied().unwrap_or((0, 0));
        put_be32(buf, off, s)?;
        put_be32(buf, off + 4, c)?;
    }
    Ok(())
}

fn build_folder_record(
    parent_id: u32,
    name_units: &[u16],
    folder_id: u32,
    now: u32,
) -> Result<Vec<u8>> {
    let mut rec = encode_catalog_key(parent_id, name_units);
    let mut d = vec![0u8; L::FOLDER_REC_SIZE];
    put_be16(&mut d, 0x00, L::REC_FOLDER)?;
    put_be32(&mut d, L::FOLDER_ID, folder_id)?;
    put_be32(&mut d, L::FOLDER_CREATE_DATE, now)?;
    put_be32(&mut d, L::FOLDER_CONTENT_MOD_DATE, now)?;
    put_be32(&mut d, 0x14, now)?;
    put_be32(&mut d, 0x18, now)?;
    put_be16(&mut d, 0x2A, DEFAULT_DIR_MODE)?;
    rec.extend_from_slice(&d);
    Ok(rec)
}

fn build_file_record(
    parent_id: u32,
    name_units: &[u16],
    file_id: u32,
    data_size: u64,
    clump: u32,
    extents: &[(u32, u32)],
    now: u32,
) -> Result<Vec<u8>> {
    let mut rec = encode_catalog_key(parent_id, name_units);
    let mut d = vec![0u8; L::FILE_REC_SIZE];
    put_be16(&mut d, 0x00, L::REC_FILE)?;
    put_be32(&mut d, L::FILE_ID, file_id)?;
    put_be32(&mut d, L::FILE_CREATE_DATE, now)?;
    put_be32(&mut d, L::FILE_CONTENT_MOD_DATE, now)?;
    put_be32(&mut d, L::FILE_ATTR_MOD_DATE, now)?;
    put_be32(&mut d, L::FILE_ACCESS_DATE, now)?;
    put_be16(&mut d, L::FILE_MODE, DEFAULT_FILE_MODE)?;
    encode_fork(&mut d, L::FILE_DATA_FORK, data_size, clump, extents)?;
    rec.extend_from_slice(&d);
    Ok(rec)
}

fn build_thread_record(
    is_file: bool,
    cnid: u32,
    parent_id: u32,
    name_units: &[u16],
) -> Result<Vec<u8>> {
    let mut rec = encode_catalog_key(cnid, &[]);
    let name_bytes = encode_utf16be_units(name_units);
    let mut d = vec![0u8; 10 + name_bytes.len()];
    let ty = if is_file {
        L::REC_FILE_THREAD
    } else {
        L::REC_FOLDER_THREAD
    };
    put_be16(&mut d, 0x00, ty)?;
    put_be32(&mut d, 0x04, parent_id)?;
    put_be16(&mut d, 0x08, name_units.len() as u16)?;
    d[10..].copy_from_slice(&name_bytes);
    rec.extend_from_slice(&d);
    Ok(rec)
}

fn msb_get(bytes: &[u8], idx: u32) -> bool {
    let bi = (idx / 8) as usize;
    let bit = 1u8 << (7 - (idx % 8));
    bytes.get(bi).is_none_or(|b| b & bit != 0)
}

fn msb_set(bytes: &mut [u8], idx: u32, used: bool) -> Result<()> {
    let bi = (idx / 8) as usize;
    let bit = 1u8 << (7 - (idx % 8));
    let slot = bytes.get_mut(bi).ok_or_else(trunc)?;
    if used {
        *slot |= bit;
    } else {
        *slot &= !bit;
    }
    Ok(())
}

#[derive(Clone)]
struct RawNode {
    flink: u32,
    blink: u32,
    kind: i8,
    height: u8,
    records: Vec<Vec<u8>>,
    dirty: bool,
}

impl RawNode {
    fn parse(buf: &[u8]) -> Result<Self> {
        let parsed = btree::parse_node(buf)?;
        let height = *buf.get(L::BT_NODE_HEIGHT).ok_or_else(trunc)?;
        Ok(Self {
            flink: parsed.flink,
            blink: parsed.blink,
            kind: parsed.kind,
            height,
            records: parsed.records,
            dirty: false,
        })
    }

    fn encoded_size(records: &[Vec<u8>]) -> usize {
        L::BT_NODE_DESC_SIZE + records.iter().map(Vec::len).sum::<usize>() + (records.len() + 1) * 2
    }

    fn encode(&self, node_size: usize) -> Result<Vec<u8>> {
        if Self::encoded_size(&self.records) > node_size {
            return Err(inv(
                "HFS_BTREE_SPLIT_UNSUPPORTED: Catalog B-tree node overflow (0 bytes written)",
            ));
        }
        let mut buf = vec![0u8; node_size];
        put_be32(&mut buf, L::BT_NODE_FLINK, self.flink)?;
        put_be32(&mut buf, L::BT_NODE_BLINK, self.blink)?;
        buf[L::BT_NODE_KIND] = self.kind as u8;
        buf[L::BT_NODE_HEIGHT] = self.height;
        put_be16(&mut buf, L::BT_NODE_NUM_RECORDS, self.records.len() as u16)?;
        let mut off = L::BT_NODE_DESC_SIZE;
        for (i, rec) in self.records.iter().enumerate() {
            put_be16(&mut buf, node_size - 2 * (i + 1), off as u16)?;
            buf.get_mut(off..off + rec.len())
                .ok_or_else(trunc)?
                .copy_from_slice(rec);
            off += rec.len();
        }
        put_be16(
            &mut buf,
            node_size - 2 * (self.records.len() + 1),
            off as u16,
        )?;
        Ok(buf)
    }
}

/// Editable in-memory view of an HFS+/HFSX Catalog B-tree.
struct CatalogTree {
    extents: Vec<(u32, u32)>,
    logical_size: u64,
    node_size: usize,
    tree_depth: u16,
    root_node: u32,
    leaf_records: u32,
    first_leaf_node: u32,
    last_leaf_node: u32,
    max_key_len: u16,
    total_nodes: u32,
    key_compare_type: u8,
    var_index_keys: bool,
    binary_cmp: bool,
    nodes: BTreeMap<u32, RawNode>,
}

type DescendHit = (Vec<(u32, usize)>, u32, usize, bool);

impl CatalogTree {
    fn load(
        io: &mut SliceIo,
        vh: &VolumeHeader,
        extents_map: &ExtentsMap,
        slice_len: u64,
    ) -> Result<Self> {
        let (extents, complete) =
            extents_map.resolve(L::CNID_CATALOG_FILE, L::FORK_TYPE_DATA, &vh.catalog_file);
        if !complete || extents.is_empty() {
            return Err(inv(
                "UNSUPPORTED_FEATURE: HFS+ Catalog file extents are incomplete or missing",
            ));
        }
        let fork = ForkReader::new(extents.clone(), vh.catalog_file.logical_size, vh.block_size);
        let mut media = SliceMedia { io, len: slice_len };
        let hdr = btree::read_header(&fork, &mut media, vh)?;
        if !hdr.big_keys {
            return Err(inv(
                "UNSUPPORTED_FEATURE: HFS+ Catalog B-tree does not use big keys",
            ));
        }
        let binary_cmp = match (vh.kind, hdr.key_compare_type) {
            (MacKind::HfsX, L::BT_KEY_COMPARE_BINARY) => true,
            (MacKind::HfsPlus | MacKind::HfsX, L::BT_KEY_COMPARE_CASE_FOLDING) => false,
            (_, other) => {
                return Err(inv(format!(
                    "UNSUPPORTED_FEATURE: unsupported Catalog B-tree keyCompareType 0x{other:02X}"
                )));
            }
        };
        let node0_buf = fork.read_at(&mut media, vh, 0, usize::from(hdr.node_size))?;
        let node0 = RawNode::parse(&node0_buf)?;
        if node0.kind != L::BT_KIND_HEADER || node0.records.len() < 3 {
            return Err(inv("HFS+ Catalog B-tree header node is incomplete"));
        }
        let rec0 = &node0.records[0];
        let tree_depth = be16(rec0, L::BT_HDR_TREE_DEPTH)?;
        let leaf_records = be32(rec0, L::BT_HDR_LEAF_RECORDS)?;
        let last_leaf_node = be32(rec0, L::BT_HDR_LAST_LEAF)?;
        let max_key_len = be16(rec0, L::BT_HDR_MAX_KEY_LEN)?;
        let attrs = be32(rec0, L::BT_HDR_ATTRIBUTES)?;
        let var_index_keys = attrs & BT_ATTR_VAR_INDEX_KEYS != 0;
        if hdr.root_node == 0 || tree_depth == 0 {
            return Err(inv("HFS+ Catalog B-tree is empty or missing a root node"));
        }
        let mut nodes = BTreeMap::new();
        nodes.insert(0, node0);
        Ok(Self {
            extents,
            logical_size: vh.catalog_file.logical_size,
            node_size: usize::from(hdr.node_size),
            tree_depth,
            root_node: hdr.root_node,
            leaf_records,
            first_leaf_node: hdr.first_leaf_node,
            last_leaf_node,
            max_key_len,
            total_nodes: hdr.total_nodes,
            key_compare_type: hdr.key_compare_type,
            var_index_keys,
            binary_cmp,
            nodes,
        })
    }

    fn load_node(
        &mut self,
        io: &mut SliceIo,
        vh: &VolumeHeader,
        slice_len: u64,
        id: u32,
    ) -> Result<&RawNode> {
        if !self.nodes.contains_key(&id) {
            if id >= self.total_nodes {
                return Err(inv(format!(
                    "HFS+ Catalog B-tree node {id} exceeds totalNodes {}",
                    self.total_nodes
                )));
            }
            let fork = ForkReader::new(self.extents.clone(), self.logical_size, vh.block_size);
            let mut media = SliceMedia { io, len: slice_len };
            let off = u64::from(id)
                .checked_mul(self.node_size as u64)
                .ok_or_else(trunc)?;
            let raw = fork.read_at(&mut media, vh, off, self.node_size)?;
            let node = RawNode::parse(&raw)?;
            self.nodes.insert(id, node);
        }
        self.nodes.get(&id).ok_or_else(trunc)
    }

    fn index_child(&self, rec: &[u8]) -> Result<u32> {
        let (_, _, data_off) = parse_catalog_key(rec)?;
        be32(rec, data_off)
    }

    fn encode_index_rec(&self, key_source_rec: &[u8], child: u32) -> Result<Vec<u8>> {
        let (parent_id, name, _) = parse_catalog_key(key_source_rec)?;
        let compact = encode_catalog_key(parent_id, &name);
        if self.var_index_keys {
            let mut out = compact;
            out.extend_from_slice(&child.to_be_bytes());
            Ok(out)
        } else {
            let body = &compact[2..];
            let max_len = usize::from(self.max_key_len);
            if body.len() > max_len {
                return Err(inv(
                    "HFS_BTREE_SPLIT_UNSUPPORTED: Catalog key exceeds fixed maxKeyLength (0 bytes written)",
                ));
            }
            let mut out = Vec::with_capacity(2 + max_len + 4);
            out.extend_from_slice(&self.max_key_len.to_be_bytes());
            out.extend_from_slice(body);
            out.resize(2 + max_len, 0);
            out.extend_from_slice(&child.to_be_bytes());
            Ok(out)
        }
    }

    /// Check how many free nodes exist in node 0's map record without mutating it.
    fn free_node_ids(&self, count: usize) -> Result<Vec<u32>> {
        let map = &self.nodes.get(&0).ok_or_else(trunc)?.records[2];
        let mut out = Vec::with_capacity(count);
        for id in 1..self.total_nodes {
            if id == self.root_node || id == self.first_leaf_node {
                continue;
            }
            if (id / 8) as usize >= map.len() {
                break;
            }
            if !msb_get(map, id) {
                out.push(id);
                if out.len() == count {
                    return Ok(out);
                }
            }
        }
        Err(inv(
            "HFS_BTREE_SPLIT_UNSUPPORTED: Catalog B-tree has no free node left in its fork (growing Catalog file is not supported; 0 bytes written)",
        ))
    }

    fn mark_node_used(&mut self, id: u32) -> Result<()> {
        let node0 = self.nodes.get_mut(&0).ok_or_else(trunc)?;
        msb_set(&mut node0.records[2], id, true)?;
        node0.dirty = true;
        Ok(())
    }

    fn free_nodes_count(&self) -> u32 {
        let Some(map) = self.nodes.get(&0).and_then(|n| n.records.get(2)) else {
            return 0;
        };
        let mut free = 0u32;
        for id in 0..self.total_nodes {
            if (id / 8) as usize >= map.len() {
                break;
            }
            if !msb_get(map, id) {
                free += 1;
            }
        }
        free
    }

    /// Descend from root to the leaf owning `key`. Returns `(ancestor_path, leaf_id, pos, matched)`.
    fn descend(
        &mut self,
        io: &mut SliceIo,
        vh: &VolumeHeader,
        slice_len: u64,
        key: &[u8],
    ) -> Result<DescendHit> {
        let mut cur = self.root_node;
        let mut path = Vec::new();
        let mut seen = BTreeSet::new();
        for _ in 0..=L::MAX_BTREE_DEPTH {
            if !seen.insert(cur) {
                return Err(inv("HFS+ Catalog B-tree contains a cycle"));
            }
            let node = self.load_node(io, vh, slice_len, cur)?.clone();
            if node.kind == L::BT_KIND_LEAF {
                let mut pos = node.records.len();
                let mut matched = false;
                for (i, rec) in node.records.iter().enumerate() {
                    match cmp_cat_records(rec, key, self.binary_cmp)? {
                        Ordering::Less => {}
                        Ordering::Equal => {
                            pos = i;
                            matched = true;
                            break;
                        }
                        Ordering::Greater => {
                            pos = i;
                            break;
                        }
                    }
                }
                return Ok((path, cur, pos, matched));
            }
            if node.kind != L::BT_KIND_INDEX {
                return Err(inv(format!(
                    "unexpected Catalog B-tree node kind {} at node {cur}",
                    node.kind
                )));
            }
            if node.records.is_empty() {
                return Err(inv(format!("empty Catalog B-tree index node {cur}")));
            }
            let mut chosen = 0usize;
            for (i, rec) in node.records.iter().enumerate() {
                if cmp_cat_records(rec, key, self.binary_cmp)? != Ordering::Greater {
                    chosen = i;
                } else {
                    break;
                }
            }
            let child = self.index_child(&node.records[chosen])?;
            path.push((cur, chosen));
            cur = child;
        }
        Err(inv("HFS+ Catalog B-tree depth exceeds safety bound"))
    }

    fn lookup(
        &mut self,
        io: &mut SliceIo,
        vh: &VolumeHeader,
        slice_len: u64,
        parent_id: u32,
        name_units: &[u16],
    ) -> Result<Option<Vec<u8>>> {
        let key = encode_catalog_key(parent_id, name_units);
        let (_, leaf_id, pos, matched) = self.descend(io, vh, slice_len, &key)?;
        if !matched {
            return Ok(None);
        }
        let rec = self
            .nodes
            .get(&leaf_id)
            .and_then(|n| n.records.get(pos))
            .cloned()
            .ok_or_else(trunc)?;
        Ok(Some(rec))
    }

    fn update_ancestors(&mut self, path: &[(u32, usize)], new_first_rec: &[u8]) -> Result<()> {
        for &(pid, idx) in path.iter().rev() {
            let child = {
                let pnode = self.nodes.get(&pid).ok_or_else(trunc)?;
                self.index_child(pnode.records.get(idx).ok_or_else(trunc)?)?
            };
            let updated = self.encode_index_rec(new_first_rec, child)?;
            let pnode = self.nodes.get_mut(&pid).ok_or_else(trunc)?;
            let mut trial = pnode.records.clone();
            *trial.get_mut(idx).ok_or_else(trunc)? = updated;
            if RawNode::encoded_size(&trial) > self.node_size {
                return Err(inv(
                    "HFS_BTREE_SPLIT_UNSUPPORTED: updating ancestor Catalog index separator exceeds node size (0 bytes written)",
                ));
            }
            pnode.records = trial;
            pnode.dirty = true;
            if idx != 0 {
                break;
            }
        }
        Ok(())
    }

    fn pick_split(&self, records: &[Vec<u8>]) -> Result<usize> {
        let len = records.len();
        if len < 2 {
            return Err(inv(
                "HFS_BTREE_SPLIT_UNSUPPORTED: Catalog leaf record does not fit in one node (0 bytes written)",
            ));
        }
        let target = len / 2;
        let fits = |mid: usize| {
            RawNode::encoded_size(&records[..mid]) <= self.node_size
                && RawNode::encoded_size(&records[mid..]) <= self.node_size
        };
        if fits(target) {
            return Ok(target);
        }
        for delta in 1..len {
            if target > delta && fits(target - delta) {
                return Ok(target - delta);
            }
            if target + delta < len && fits(target + delta) {
                return Ok(target + delta);
            }
        }
        Err(inv(
            "HFS_BTREE_SPLIT_UNSUPPORTED: Catalog leaf cannot be split evenly within nodeSize (0 bytes written)",
        ))
    }

    /// Insert or replace a Catalog leaf record. Returns `true` when a leaf node was split.
    fn put_record(
        &mut self,
        io: &mut SliceIo,
        vh: &VolumeHeader,
        slice_len: u64,
        rec: Vec<u8>,
    ) -> Result<bool> {
        let (path, leaf_id, pos, matched) = self.descend(io, vh, slice_len, &rec)?;
        let leaf = self.nodes.get_mut(&leaf_id).ok_or_else(trunc)?;
        if matched {
            leaf.records[pos] = rec;
        } else {
            leaf.records.insert(pos, rec);
            self.leaf_records = self.leaf_records.saturating_add(1);
        }
        leaf.dirty = true;

        if RawNode::encoded_size(&leaf.records) <= self.node_size {
            if pos == 0 && !path.is_empty() {
                let first = leaf.records[0].clone();
                self.update_ancestors(&path, &first)?;
            }
            return Ok(false);
        }

        // Leaf overflowed: split it cleanly if free nodes exist and parent has room.
        let records = std::mem::take(&mut self.nodes.get_mut(&leaf_id).ok_or_else(trunc)?.records);
        let mid = self.pick_split(&records)?;
        let left = records[..mid].to_vec();
        let right = records[mid..].to_vec();
        let left_first = left[0].clone();
        let right_first = right[0].clone();

        if path.is_empty() {
            let free = self.free_node_ids(2)?;
            let right_id = free[0];
            let new_root_id = free[1];
            let root_recs = vec![
                self.encode_index_rec(&left_first, leaf_id)?,
                self.encode_index_rec(&right_first, right_id)?,
            ];
            if RawNode::encoded_size(&root_recs) > self.node_size {
                return Err(inv(
                    "HFS_BTREE_SPLIT_UNSUPPORTED: new Catalog root index node overflows nodeSize (0 bytes written)",
                ));
            }
            self.mark_node_used(right_id)?;
            self.mark_node_used(new_root_id)?;
            let left_node = self.nodes.get_mut(&leaf_id).ok_or_else(trunc)?;
            left_node.records = left;
            left_node.flink = right_id;
            left_node.blink = 0;
            left_node.dirty = true;
            self.nodes.insert(
                right_id,
                RawNode {
                    flink: 0,
                    blink: leaf_id,
                    kind: L::BT_KIND_LEAF,
                    height: 1,
                    records: right,
                    dirty: true,
                },
            );
            self.nodes.insert(
                new_root_id,
                RawNode {
                    flink: 0,
                    blink: 0,
                    kind: L::BT_KIND_INDEX,
                    height: self.tree_depth.saturating_add(1).min(u8::MAX as u16) as u8,
                    records: root_recs,
                    dirty: true,
                },
            );
            self.tree_depth = self.tree_depth.saturating_add(1);
            self.root_node = new_root_id;
            self.first_leaf_node = leaf_id;
            self.last_leaf_node = right_id;
        } else {
            let (parent_id, parent_idx) = *path.last().ok_or_else(trunc)?;
            let free = self.free_node_ids(1)?;
            let right_id = free[0];
            let new_parent_rec = self.encode_index_rec(&right_first, right_id)?;
            let updated_left_rec = self.encode_index_rec(&left_first, leaf_id)?;
            {
                let pnode = self.nodes.get(&parent_id).ok_or_else(trunc)?;
                let mut trial = pnode.records.clone();
                if pos == 0 || parent_idx == 0 {
                    trial[parent_idx] = updated_left_rec.clone();
                }
                trial.insert(parent_idx + 1, new_parent_rec.clone());
                if RawNode::encoded_size(&trial) > self.node_size {
                    return Err(inv(
                        "HFS_BTREE_SPLIT_UNSUPPORTED: parent Catalog index node is full; splitting internal index nodes is not supported (0 bytes written)",
                    ));
                }
            }
            let old_flink = self.nodes.get(&leaf_id).ok_or_else(trunc)?.flink;
            if old_flink != 0 {
                self.load_node(io, vh, slice_len, old_flink)?;
            }
            self.mark_node_used(right_id)?;
            {
                let left_node = self.nodes.get_mut(&leaf_id).ok_or_else(trunc)?;
                left_node.records = left;
                left_node.flink = right_id;
                left_node.dirty = true;
            }
            self.nodes.insert(
                right_id,
                RawNode {
                    flink: old_flink,
                    blink: leaf_id,
                    kind: L::BT_KIND_LEAF,
                    height: 1,
                    records: right,
                    dirty: true,
                },
            );
            if old_flink != 0 {
                let next = self.nodes.get_mut(&old_flink).ok_or_else(trunc)?;
                next.blink = right_id;
                next.dirty = true;
            } else {
                self.last_leaf_node = right_id;
            }
            {
                let pnode = self.nodes.get_mut(&parent_id).ok_or_else(trunc)?;
                if pos == 0 || parent_idx == 0 {
                    pnode.records[parent_idx] = updated_left_rec;
                }
                pnode.records.insert(parent_idx + 1, new_parent_rec);
                pnode.dirty = true;
            }
            if pos == 0 && parent_idx == 0 && path.len() > 1 {
                self.update_ancestors(&path[..path.len() - 1], &left_first)?;
            }
        }
        Ok(true)
    }

    fn remove_record(
        &mut self,
        io: &mut SliceIo,
        vh: &VolumeHeader,
        slice_len: u64,
        parent_id: u32,
        name_units: &[u16],
    ) -> Result<Option<Vec<u8>>> {
        let key = encode_catalog_key(parent_id, name_units);
        let (path, leaf_id, pos, matched) = self.descend(io, vh, slice_len, &key)?;
        if !matched {
            return Ok(None);
        }
        let leaf = self.nodes.get_mut(&leaf_id).ok_or_else(trunc)?;
        let removed = leaf.records.remove(pos);
        leaf.dirty = true;
        self.leaf_records = self.leaf_records.saturating_sub(1);
        if leaf.records.is_empty() && !path.is_empty() {
            return Err(inv(
                "HFS_BTREE_SPLIT_UNSUPPORTED: removing this entry would empty a Catalog leaf node (node merging is not supported; 0 bytes written)",
            ));
        }
        if pos == 0 && !path.is_empty() && !leaf.records.is_empty() {
            let first = leaf.records[0].clone();
            self.update_ancestors(&path, &first)?;
        }
        Ok(Some(removed))
    }

    fn folder_has_children(
        &mut self,
        io: &mut SliceIo,
        vh: &VolumeHeader,
        slice_len: u64,
        folder_id: u32,
    ) -> Result<bool> {
        let key = encode_catalog_key(folder_id, &[]);
        let (_, mut cur, mut start_pos, _) = self.descend(io, vh, slice_len, &key)?;
        let mut seen = BTreeSet::new();
        while cur != 0 && seen.insert(cur) {
            let node = self.load_node(io, vh, slice_len, cur)?.clone();
            for rec in node.records.iter().skip(start_pos) {
                let (pid, name, _) = parse_catalog_key(rec)?;
                if pid > folder_id {
                    return Ok(false);
                }
                if pid == folder_id && !name.is_empty() {
                    return Ok(true);
                }
            }
            cur = node.flink;
            start_pos = 0;
        }
        Ok(false)
    }

    fn flush_writes(&mut self, vh: &VolumeHeader) -> Result<Vec<(u64, Vec<u8>)>> {
        let free_nodes = self.free_nodes_count();
        {
            let node0 = self.nodes.get_mut(&0).ok_or_else(trunc)?;
            let r0 = &mut node0.records[0];
            put_be16(r0, L::BT_HDR_TREE_DEPTH, self.tree_depth)?;
            put_be32(r0, L::BT_HDR_ROOT_NODE, self.root_node)?;
            put_be32(r0, L::BT_HDR_LEAF_RECORDS, self.leaf_records)?;
            put_be32(r0, L::BT_HDR_FIRST_LEAF, self.first_leaf_node)?;
            put_be32(r0, L::BT_HDR_LAST_LEAF, self.last_leaf_node)?;
            put_be32(r0, BT_HDR_FREE_NODES, free_nodes)?;
            let _ = self.key_compare_type;
            node0.dirty = true;
        }
        let fork = ForkReader::new(self.extents.clone(), self.logical_size, vh.block_size);
        let bs = u64::from(vh.block_size);
        let mut writes = Vec::new();
        for (&id, node) in &self.nodes {
            if !node.dirty {
                continue;
            }
            let encoded = node.encode(self.node_size)?;
            let mut pos = 0usize;
            let base = u64::from(id)
                .checked_mul(self.node_size as u64)
                .ok_or_else(trunc)?;
            while pos < encoded.len() {
                let logical_off = base.checked_add(pos as u64).ok_or_else(trunc)?;
                let lbn = logical_off / bs;
                let in_blk = (logical_off % bs) as usize;
                let take = (encoded.len() - pos).min(vh.block_size as usize - in_blk);
                let pbn = fork
                    .map_block(lbn)
                    .ok_or_else(|| inv("HFS+ Catalog B-tree logical block is unmapped"))?;
                let abs = vh
                    .block_byte_offset(pbn)
                    .and_then(|o| o.checked_add(in_blk as u64))
                    .ok_or_else(trunc)?;
                writes.push((abs, encoded[pos..pos + take].to_vec()));
                pos += take;
            }
        }
        Ok(writes)
    }
}

/// Editable in-memory HFS+/HFSX Allocation File bitmap (MSB-first).
struct AllocMap {
    bytes: Vec<u8>,
    extents: Vec<(u32, u32)>,
    total_blocks: u32,
    block_size: u32,
    dirty_bytes: BTreeSet<usize>,
    allocated: u64,
    freed: u64,
}

impl AllocMap {
    fn load(
        io: &mut SliceIo,
        vh: &VolumeHeader,
        extents_map: &ExtentsMap,
        slice_len: u64,
    ) -> Result<Self> {
        let (extents, complete) = extents_map.resolve(
            L::CNID_ALLOCATION_FILE,
            L::FORK_TYPE_DATA,
            &vh.allocation_file,
        );
        if !complete || extents.is_empty() {
            return Err(inv(
                "HFS+ Allocation File extents are incomplete or missing",
            ));
        }
        let needed = u64::from(vh.total_blocks).div_ceil(8);
        if needed > L::MAX_ALLOC_BITMAP_BYTES || vh.allocation_file.logical_size < needed {
            return Err(inv(
                "HFS+ Allocation File bitmap is too small or exceeds bound",
            ));
        }
        let fork = ForkReader::new(
            extents.clone(),
            vh.allocation_file.logical_size,
            vh.block_size,
        );
        let mut media = SliceMedia { io, len: slice_len };
        let bytes = fork.read_at(&mut media, vh, 0, needed as usize)?;
        Ok(Self {
            bytes,
            extents,
            total_blocks: vh.total_blocks,
            block_size: vh.block_size,
            dirty_bytes: BTreeSet::new(),
            allocated: 0,
            freed: 0,
        })
    }

    fn is_used(&self, blk: u32) -> bool {
        if blk >= self.total_blocks {
            return true;
        }
        msb_get(&self.bytes, blk)
    }

    fn set(&mut self, blk: u32, used: bool) -> Result<()> {
        if blk >= self.total_blocks {
            return Err(inv("HFS+ allocation block index out of range"));
        }
        msb_set(&mut self.bytes, blk, used)?;
        self.dirty_bytes.insert((blk / 8) as usize);
        Ok(())
    }

    /// Allocate `need` blocks into at most 8 inline extents (contiguous run preferred).
    fn alloc_inline(&mut self, need: u32) -> Result<Vec<(u32, u32)>> {
        if need == 0 {
            return Ok(Vec::new());
        }
        let mut runs: Vec<(u32, u32)> = Vec::new();
        let mut b = 0u32;
        while b < self.total_blocks {
            if self.is_used(b) {
                b += 1;
                continue;
            }
            let start = b;
            while b < self.total_blocks && !self.is_used(b) {
                b += 1;
            }
            runs.push((start, b - start));
        }
        let total_free: u64 = runs.iter().map(|&(_, c)| u64::from(c)).sum();
        if total_free < u64::from(need) {
            return Err(inv(format!(
                "INSUFFICIENT_SPACE: need {need} free HFS+ allocation block(s), only {total_free} available"
            )));
        }
        let chosen = if let Some(&(s, _)) = runs.iter().find(|&&(_, c)| c >= need) {
            vec![(s, need)]
        } else {
            let mut left = need;
            let mut v = Vec::new();
            for &(s, c) in &runs {
                if left == 0 {
                    break;
                }
                let take = c.min(left);
                v.push((s, take));
                left -= take;
            }
            if v.len() > L::FORK_INLINE_EXTENT_COUNT {
                return Err(inv(format!(
                    "HFS_EXTENTS_OVERFLOW_UNSUPPORTED: file requires {} extents (> 8 inline extents; Extents Overflow B-tree writing is not supported; 0 bytes written)",
                    v.len()
                )));
            }
            v
        };
        for &(s, c) in &chosen {
            for blk in s..s + c {
                self.set(blk, true)?;
            }
        }
        self.allocated = self.allocated.saturating_add(u64::from(need));
        Ok(chosen)
    }

    fn free_extents(&mut self, exts: &[(u32, u32)]) -> Result<()> {
        for &(s, c) in exts {
            if c == 0 {
                continue;
            }
            if u64::from(s).saturating_add(u64::from(c)) > u64::from(self.total_blocks) {
                return Err(inv("HFS+ fork extent points past end of volume"));
            }
            for blk in s..s + c {
                if self.is_used(blk) {
                    self.set(blk, false)?;
                    self.freed = self.freed.saturating_add(1);
                }
            }
        }
        Ok(())
    }

    fn free_count(&self) -> u32 {
        (0..self.total_blocks).filter(|&b| !self.is_used(b)).count() as u32
    }

    fn flush_writes(&self, vh: &VolumeHeader) -> Result<Vec<(u64, Vec<u8>)>> {
        if self.dirty_bytes.is_empty() {
            return Ok(Vec::new());
        }
        let fork = ForkReader::new(
            self.extents.clone(),
            vh.allocation_file.logical_size,
            self.block_size,
        );
        let bs = u64::from(self.block_size);
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for &bi in &self.dirty_bytes {
            if let Some(last) = ranges.last_mut()
                && last.1 == bi
            {
                last.1 = bi + 1;
            } else {
                ranges.push((bi, bi + 1));
            }
        }
        let mut out = Vec::new();
        for (start, end) in ranges {
            let mut cur = start as u64;
            let stop = end as u64;
            while cur < stop {
                let lbn = cur / bs;
                let in_blk = cur % bs;
                let pbn = fork
                    .map_block(lbn)
                    .ok_or_else(|| inv("HFS+ Allocation File logical block is unmapped"))?;
                let take = (bs - in_blk).min(stop - cur) as usize;
                let abs = vh
                    .block_byte_offset(pbn)
                    .and_then(|o| o.checked_add(in_blk))
                    .ok_or_else(trunc)?;
                out.push((abs, self.bytes[cur as usize..cur as usize + take].to_vec()));
                cur += take as u64;
            }
        }
        Ok(out)
    }
}

fn check_clean_volume(
    io: &mut SliceIo,
    vh: &VolumeHeader,
    extents_map: &ExtentsMap,
    slice_len: u64,
) -> Result<()> {
    if !vh.unmounted_cleanly {
        return Err(inv(
            "DIRTY_FILESYSTEM: HFS+ kHFSVolumeUnmountedBit is cleared (volume was not unmounted cleanly); run macOS fsck_hfs first",
        ));
    }
    if !vh.journaled {
        return Ok(());
    }
    if vh.journal_info_block == 0 {
        return Err(inv(
            "DIRTY_FILESYSTEM: HFS+ journaled volume has an invalid journalInfoBlock",
        ));
    }
    let jib_off = vh
        .block_byte_offset(vh.journal_info_block)
        .ok_or_else(|| inv("DIRTY_FILESYSTEM: HFS+ journalInfoBlock points outside the volume"))?;
    let jib = io.read_vec(jib_off, L::JIB_SIZE)?;
    let flags = be32(&jib, L::JIB_FLAGS)?;
    if flags & L::JIB_ON_OTHER_DEVICE != 0 {
        return Err(inv(
            "DIRTY_FILESYSTEM: HFS+ journal resides on an external device; mount-free writes are refused",
        ));
    }
    if flags & L::JIB_IN_FS == 0 || flags & L::JIB_NEED_INIT != 0 {
        return Ok(());
    }
    let (cat_extents, _) =
        extents_map.resolve(L::CNID_CATALOG_FILE, L::FORK_TYPE_DATA, &vh.catalog_file);
    let node_size = if !cat_extents.is_empty() {
        let fork = ForkReader::new(
            cat_extents.clone(),
            vh.catalog_file.logical_size,
            vh.block_size,
        );
        let mut media = SliceMedia { io, len: slice_len };
        btree::read_header(&fork, &mut media, vh)
            .map(|h| h.node_size)
            .unwrap_or(4096)
    } else {
        4096
    };
    let mut media = SliceMedia { io, len: slice_len };
    let scan = journal::scan(&mut media, vh, &cat_extents, node_size)?;
    if !scan.present || scan.dirty || scan.damaged {
        return Err(inv(
            "DIRTY_FILESYSTEM: HFS+ journal is dirty or damaged (uncommitted transactions or invalid checksum); mount-free writes are refused",
        ));
    }
    Ok(())
}

fn check_no_overflow(
    file_id: u32,
    fork_type: u8,
    fork: &ForkData,
    extents_map: &ExtentsMap,
    label: &str,
) -> Result<Vec<(u32, u32)>> {
    let inline_blocks: u64 = fork.extents.iter().map(|&(_, c)| u64::from(c)).sum();
    let has_overflow = u64::from(fork.total_blocks) > inline_blocks
        || extents_map
            .records
            .keys()
            .any(|&(fid, ft, _)| fid == file_id && ft == fork_type);
    if has_overflow {
        return Err(inv(format!(
            "HFS_EXTENTS_OVERFLOW_UNSUPPORTED: {label} uses Extents Overflow B-tree records; updating or freeing overflow extents is not supported (0 bytes written)"
        )));
    }
    Ok(fork
        .extents
        .iter()
        .copied()
        .filter(|&(_, c)| c > 0)
        .collect())
}

fn queue_file_data(
    vh: &VolumeHeader,
    extents: &[(u32, u32)],
    data: &[u8],
    writes: &mut Vec<(u64, Vec<u8>)>,
) -> Result<()> {
    let bs = usize::try_from(vh.block_size).map_err(|_| trunc())?;
    let mut pos = 0usize;
    for &(start, count) in extents {
        for i in 0..count {
            let blk = start.checked_add(i).ok_or_else(trunc)?;
            let abs = vh.block_byte_offset(blk).ok_or_else(trunc)?;
            let mut buf = vec![0u8; bs];
            let take = bs.min(data.len().saturating_sub(pos));
            if take > 0 {
                buf[..take].copy_from_slice(&data[pos..pos + take]);
                pos += take;
            }
            writes.push((abs, buf));
        }
    }
    Ok(())
}

fn is_hard_link(data: &[u8]) -> bool {
    if data.len() < L::FILE_REC_SIZE {
        return false;
    }
    let user_type = data.get(L::FILE_USER_TYPE..L::FILE_USER_TYPE + 4);
    let user_creator = data.get(L::FILE_USER_CREATOR..L::FILE_USER_CREATOR + 4);
    let special = be32(data, L::FILE_SPECIAL).unwrap_or(0);
    user_type == Some(L::HARD_LINK_TYPE.as_slice())
        && user_creator == Some(L::HARD_LINK_CREATOR.as_slice())
        && special != 0
}

fn update_parent_folder(
    io: &mut SliceIo,
    vh: &VolumeHeader,
    slice_len: u64,
    tree: &mut CatalogTree,
    parent_id: u32,
    delta: i64,
    now: u32,
) -> Result<()> {
    let Some(thread_rec) = tree.lookup(io, vh, slice_len, parent_id, &[])? else {
        return Ok(());
    };
    let (_, _, t_off) = parse_catalog_key(&thread_rec)?;
    let t_data = thread_rec.get(t_off..).ok_or_else(trunc)?;
    if t_data.len() < 10 || be16(t_data, 0)? != L::REC_FOLDER_THREAD {
        return Ok(());
    }
    let grand_id = be32(t_data, 4)?;
    let nlen = usize::from(be16(t_data, 8)?);
    let name_bytes = t_data.get(10..10 + nlen * 2).ok_or_else(trunc)?;
    let parent_name = decode_utf16be_units(name_bytes);
    let Some(mut p_rec) = tree.lookup(io, vh, slice_len, grand_id, &parent_name)? else {
        return Ok(());
    };
    let (_, _, d_off) = parse_catalog_key(&p_rec)?;
    if p_rec.len() < d_off + L::FOLDER_REC_SIZE || be16(&p_rec, d_off)? != L::REC_FOLDER {
        return Ok(());
    }
    let cur_val = be32(&p_rec, d_off + 4)?;
    let new_val = if delta >= 0 {
        cur_val.saturating_add(delta as u32)
    } else {
        cur_val.saturating_sub((-delta) as u32)
    };
    put_be32(&mut p_rec, d_off + 4, new_val)?;
    put_be32(&mut p_rec, d_off + L::FOLDER_CONTENT_MOD_DATE, now)?;
    put_be32(&mut p_rec, d_off + 0x14, now)?;
    let _ = tree.put_record(io, vh, slice_len, p_rec)?;
    Ok(())
}

/// Execute an HFS+ or HFSX `put`, `mkdir`, or `rm` (dry-run when `apply` is false).
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute(
    path: &Path,
    offset: u64,
    len: u64,
    op: FsOp,
    parts: &[String],
    data: Option<&[u8]>,
    overwrite: bool,
    apply: bool,
) -> Result<FsWritePlan> {
    let mut io = if apply {
        SliceIo::open_rw(path, offset, len)?
    } else {
        SliceIo::open_ro(path, offset, len)?
    };
    if len < L::VH_OFFSET + L::VH_SIZE as u64 {
        return Err(inv("region is too small for an HFS+/HFSX volume header"));
    }
    let mut vh_raw = io.read_vec(L::VH_OFFSET, L::VH_SIZE)?;
    if be16(&vh_raw, 0)? == L::SIG_HFS_WRAPPER {
        return Err(inv(
            "UNSUPPORTED_FEATURE: HFS-wrapped HFS+ volumes are not supported for mount-free writing (0 bytes written)",
        ));
    }
    let vh = VolumeHeader::parse(&vh_raw, 0, len, "primary")
        .ok_or_else(|| inv("invalid primary HFS+/HFSX volume header"))?;
    let vol_bytes = u64::from(vh.total_blocks)
        .checked_mul(u64::from(vh.block_size))
        .ok_or_else(trunc)?;
    let alt_off = len
        .checked_sub(L::ALT_VH_FROM_END)
        .filter(|&o| o >= L::VH_OFFSET + L::VH_SIZE as u64 && vol_bytes <= len)
        .ok_or_else(|| inv("HFS+/HFSX volume is too small for an alternate volume header"))?;
    let alt_raw = io.read_vec(alt_off, L::VH_SIZE)?;
    if VolumeHeader::parse(&alt_raw, 0, len, "alternate").is_none() {
        return Err(inv(
            "DIRTY_FILESYSTEM: HFS+/HFSX alternate volume header is missing or damaged; run `necrofs check --repair` first",
        ));
    }
    let core_eq = vh_raw[0..8] == alt_raw[0..8]
        && vh_raw[0x28..0x30] == alt_raw[0x28..0x30]
        && vh_raw[0x70..0x1B0] == alt_raw[0x70..0x1B0];
    if !core_eq {
        return Err(inv(
            "DIRTY_FILESYSTEM: HFS+/HFSX primary and alternate volume headers disagree; run `necrofs check --repair` first",
        ));
    }

    let extents_map = {
        let mut warnings = Vec::new();
        let mut media = SliceMedia { io: &mut io, len };
        catalog::read_extents_tree(&mut media, &vh, &mut warnings)?
    };
    check_clean_volume(&mut io, &vh, &extents_map, len)?;

    let mut tree = CatalogTree::load(&mut io, &vh, &extents_map, len)?;
    let mut alloc = AllocMap::load(&mut io, &vh, &extents_map, len)?;

    let (parent_parts, leaf_slice) = parts.split_at(parts.len() - 1);
    let leaf_str = leaf_slice
        .first()
        .ok_or_else(|| Error::Usage("empty target path".into()))?;
    let leaf_units = normalize_nfd_units(leaf_str)?;

    // Resolve parent directories starting at root folder (CNID 2).
    let mut parent_id = L::CNID_ROOT_FOLDER;
    for comp in parent_parts {
        let units = normalize_nfd_units(comp)?;
        let rec = tree
            .lookup(&mut io, &vh, len, parent_id, &units)?
            .ok_or_else(|| {
                inv(format!(
                    "parent directory component '{comp}' does not exist"
                ))
            })?;
        let (_, _, d_off) = parse_catalog_key(&rec)?;
        let d = rec.get(d_off..).ok_or_else(trunc)?;
        if d.len() < L::FOLDER_REC_SIZE || be16(d, 0)? != L::REC_FOLDER {
            return Err(inv(format!("path component '{comp}' is not a directory")));
        }
        parent_id = be32(d, L::FOLDER_ID)?;
    }

    let existing = tree.lookup(&mut io, &vh, len, parent_id, &leaf_units)?;
    let now = now_mac_time();
    let mut file_count = vh.file_count;
    let mut folder_count = vh.folder_count;
    let mut next_cnid = vh.next_catalog_id.max(FIRST_USER_CNID);
    let mut data_writes: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut plan = FsWritePlan::blank(op, vh.kind.name(), format_fs_path(parts));
    plan.unit_kind = "block";

    match op {
        FsOp::Put => {
            let bytes = data.ok_or_else(|| Error::Usage("missing input file data".into()))?;
            plan.size_bytes = bytes.len() as u64;
            let need_blocks =
                u32::try_from((bytes.len() as u64).div_ceil(u64::from(vh.block_size)))
                    .map_err(|_| inv("HFS+ file size exceeds 32-bit block count"))?;
            if let Some(old_rec) = existing {
                if !overwrite {
                    return Err(inv(format!(
                        "target '{}' already exists (pass --overwrite to replace)",
                        plan.target_path
                    )));
                }
                let (_, oname, d_off) = parse_catalog_key(&old_rec)?;
                let mut new_rec = old_rec.clone();
                let d = new_rec.get(d_off..).ok_or_else(trunc)?;
                if d.len() < L::FILE_REC_SIZE || be16(d, 0)? != L::REC_FILE {
                    return Err(inv(format!(
                        "target '{}' is a directory or unsupported record; cannot overwrite with a file",
                        plan.target_path
                    )));
                }
                if is_hard_link(d) {
                    return Err(inv(
                        "UNSUPPORTED_FEATURE: target is an HFS+ hard link; mount-free writes are refused",
                    ));
                }
                let file_id = be32(d, L::FILE_ID)?;
                let old_fork = ForkData::parse(d, L::FILE_DATA_FORK).ok_or_else(trunc)?;
                let old_exts = check_no_overflow(
                    file_id,
                    L::FORK_TYPE_DATA,
                    &old_fork,
                    &extents_map,
                    "overwrite target",
                )?;
                alloc.free_extents(&old_exts)?;
                let new_exts = alloc.alloc_inline(need_blocks)?;
                let d_mut = new_rec.get_mut(d_off..).ok_or_else(trunc)?;
                put_be32(d_mut, L::FILE_CONTENT_MOD_DATE, now)?;
                put_be32(d_mut, L::FILE_ATTR_MOD_DATE, now)?;
                put_be32(d_mut, L::FILE_ACCESS_DATE, now)?;
                encode_fork(
                    d_mut,
                    L::FILE_DATA_FORK,
                    bytes.len() as u64,
                    if new_exts.is_empty() {
                        0
                    } else {
                        vh.block_size
                    },
                    &new_exts,
                )?;
                plan.dir_expanded |= tree.put_record(&mut io, &vh, len, new_rec)?;
                queue_file_data(&vh, &new_exts, bytes, &mut data_writes)?;
                plan.overwritten = true;
                plan.allocated_inode = Some(file_id);
                let _ = oname;
            } else {
                let file_id = next_cnid;
                next_cnid = next_cnid
                    .checked_add(1)
                    .ok_or_else(|| inv("HFS+ nextCatalogID overflow"))?;
                let exts = alloc.alloc_inline(need_blocks)?;
                let clump = if exts.is_empty() { 0 } else { vh.block_size };
                let file_rec = build_file_record(
                    parent_id,
                    &leaf_units,
                    file_id,
                    bytes.len() as u64,
                    clump,
                    &exts,
                    now,
                )?;
                let thread_rec = build_thread_record(true, file_id, parent_id, &leaf_units)?;
                plan.dir_expanded |= tree.put_record(&mut io, &vh, len, file_rec)?;
                plan.dir_expanded |= tree.put_record(&mut io, &vh, len, thread_rec)?;
                update_parent_folder(&mut io, &vh, len, &mut tree, parent_id, 1, now)?;
                queue_file_data(&vh, &exts, bytes, &mut data_writes)?;
                file_count = file_count.saturating_add(1);
                plan.allocated_inode = Some(file_id);
            }
        }
        FsOp::Mkdir => {
            if existing.is_some() {
                return Err(inv(format!("target '{}' already exists", plan.target_path)));
            }
            let folder_id = next_cnid;
            next_cnid = next_cnid
                .checked_add(1)
                .ok_or_else(|| inv("HFS+ nextCatalogID overflow"))?;
            let folder_rec = build_folder_record(parent_id, &leaf_units, folder_id, now)?;
            let thread_rec = build_thread_record(false, folder_id, parent_id, &leaf_units)?;
            plan.dir_expanded |= tree.put_record(&mut io, &vh, len, folder_rec)?;
            plan.dir_expanded |= tree.put_record(&mut io, &vh, len, thread_rec)?;
            update_parent_folder(&mut io, &vh, len, &mut tree, parent_id, 1, now)?;
            folder_count = folder_count.saturating_add(1);
            plan.allocated_inode = Some(folder_id);
        }
        FsOp::Rm => {
            let old_rec = existing
                .ok_or_else(|| inv(format!("target '{}' does not exist", plan.target_path)))?;
            let (_, stored_units, d_off) = parse_catalog_key(&old_rec)?;
            let d = old_rec.get(d_off..).ok_or_else(trunc)?;
            let rtype = be16(d, 0)?;
            match rtype {
                L::REC_FILE => {
                    if d.len() < L::FILE_REC_SIZE {
                        return Err(trunc());
                    }
                    if is_hard_link(d) {
                        return Err(inv(
                            "UNSUPPORTED_FEATURE: target is an HFS+ hard link; mount-free writes are refused",
                        ));
                    }
                    let file_id = be32(d, L::FILE_ID)?;
                    if file_id < FIRST_USER_CNID {
                        return Err(inv(format!(
                            "refusing to remove HFS+ system file '{}'",
                            plan.target_path
                        )));
                    }
                    let df = ForkData::parse(d, L::FILE_DATA_FORK).ok_or_else(trunc)?;
                    let rf = ForkData::parse(d, L::FILE_RESOURCE_FORK).ok_or_else(trunc)?;
                    let df_exts = check_no_overflow(
                        file_id,
                        L::FORK_TYPE_DATA,
                        &df,
                        &extents_map,
                        "removal target data fork",
                    )?;
                    let rf_exts = check_no_overflow(
                        file_id,
                        L::FORK_TYPE_RESOURCE,
                        &rf,
                        &extents_map,
                        "removal target resource fork",
                    )?;
                    alloc.free_extents(&df_exts)?;
                    alloc.free_extents(&rf_exts)?;
                    let _ = tree.remove_record(&mut io, &vh, len, parent_id, &stored_units)?;
                    let _ = tree.remove_record(&mut io, &vh, len, file_id, &[])?;
                    update_parent_folder(&mut io, &vh, len, &mut tree, parent_id, -1, now)?;
                    file_count = file_count.saturating_sub(1);
                    plan.freed_inode = Some(file_id);
                }
                L::REC_FOLDER => {
                    if d.len() < L::FOLDER_REC_SIZE {
                        return Err(trunc());
                    }
                    let folder_id = be32(d, L::FOLDER_ID)?;
                    if folder_id < FIRST_USER_CNID {
                        return Err(inv(format!(
                            "refusing to remove HFS+ system folder '{}'",
                            plan.target_path
                        )));
                    }
                    if tree.folder_has_children(&mut io, &vh, len, folder_id)? {
                        return Err(inv(format!(
                            "directory '{}' is not empty",
                            plan.target_path
                        )));
                    }
                    let _ = tree.remove_record(&mut io, &vh, len, parent_id, &stored_units)?;
                    let _ = tree.remove_record(&mut io, &vh, len, folder_id, &[])?;
                    update_parent_folder(&mut io, &vh, len, &mut tree, parent_id, -1, now)?;
                    folder_count = folder_count.saturating_sub(1);
                    plan.freed_inode = Some(folder_id);
                }
                _ => {
                    return Err(inv(format!(
                        "UNSUPPORTED_FEATURE: unrecognized HFS+ catalog record type 0x{rtype:04X}"
                    )));
                }
            }
        }
    }

    let free_blocks = alloc.free_count();
    let write_count = be32(&vh_raw, VH_WRITE_COUNT)?.wrapping_add(1);
    put_be32(&mut vh_raw, L::VH_MODIFY_DATE, now)?;
    let _ = VH_BACKUP_DATE;
    put_be32(&mut vh_raw, VH_WRITE_COUNT, write_count)?;
    put_be32(&mut vh_raw, L::VH_FILE_COUNT, file_count)?;
    put_be32(&mut vh_raw, L::VH_FOLDER_COUNT, folder_count)?;
    put_be32(&mut vh_raw, L::VH_FREE_BLOCKS, free_blocks)?;
    put_be32(&mut vh_raw, L::VH_NEXT_CATALOG_ID, next_cnid)?;

    let mut writes = Vec::new();
    writes.extend(data_writes);
    writes.extend(tree.flush_writes(&vh)?);
    writes.extend(alloc.flush_writes(&vh)?);
    writes.push((L::VH_OFFSET, vh_raw.clone()));
    writes.push((alt_off, vh_raw));

    plan.allocated_units = alloc.allocated;
    plan.freed_units = alloc.freed;
    if apply {
        for (off, chunk) in &writes {
            io.write_at(*off, chunk)?;
        }
        io.sync()?;
        plan.applied = true;
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfd_normalization_decomposes_hangul() {
        let nfc = "보고서.txt";
        let units = normalize_nfd_units(nfc).expect("nfd");
        let nfd_str = String::from_utf16(&units).expect("utf16");
        assert_eq!(
            nfd_str,
            "\u{1107}\u{1169}\u{1100}\u{1169}\u{1109}\u{1165}.txt"
        );
        assert_eq!(normalize_nfd_units(&nfd_str).expect("nfd2"), units);
    }

    #[test]
    fn name_validation_rejects_illegal_hfs_names() {
        assert!(normalize_nfd_units("ok.txt").is_ok());
        assert!(normalize_nfd_units("bad:name").is_err());
        assert!(normalize_nfd_units("bad/name").is_err());
        assert!(normalize_nfd_units("").is_err());
        assert!(normalize_nfd_units(&"a".repeat(256)).is_err());
    }
}
