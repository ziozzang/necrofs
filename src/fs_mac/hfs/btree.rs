//! Bounds-checked HFS+ / HFSX B-tree reader (Apple TN1150).
//!
//! Reads Header Node (node 0), Index Nodes, and Leaf Nodes from a materialized fork buffer or
//! extent list, with strict bounds on node size, tree depth, visited nodes, and record offsets.
use super::VolumeHeader;
use crate::error::Result;
use crate::fs_mac::{Media, be16, be32, invalid, layout::hfs as L, read_vec};
use std::collections::{BTreeMap, BTreeSet};

/// Parsed B-tree header record from node 0, record 0.
#[derive(Clone, Debug)]
pub(crate) struct BTreeHeader {
    pub root_node: u32,
    pub first_leaf_node: u32,
    pub node_size: u16,
    pub total_nodes: u32,
    pub key_compare_type: u8,
    pub big_keys: bool,
}

/// Raw record inside a B-tree node: `(record_bytes_including_key)`.
#[derive(Clone, Debug)]
pub(crate) struct BTreeNode {
    pub kind: i8,
    pub flink: u32,
    pub blink: u32,
    pub records: Vec<Vec<u8>>,
}

/// Reads an HFS+ fork's physical blocks into logical node slices, supporting overlaid blocks
/// (from journal replay) without touching disk.
pub(crate) struct ForkReader {
    /// Logical block -> physical allocation block runs `(start_block, count)`.
    pub extents: Vec<(u32, u32)>,
    pub logical_size: u64,
    pub block_size: u32,
    /// Optional in-memory physical-block overlays (e.g. from journal replay).
    pub overlay: BTreeMap<u64, Vec<u8>>,
}

impl ForkReader {
    pub(crate) fn new(extents: Vec<(u32, u32)>, logical_size: u64, block_size: u32) -> Self {
        Self {
            extents,
            logical_size,
            block_size,
            overlay: BTreeMap::new(),
        }
    }

    /// Translate a logical fork block index to its physical volume allocation block.
    pub(crate) fn map_block(&self, logical_blk: u64) -> Option<u32> {
        let mut cur = 0u64;
        for &(start, count) in &self.extents {
            let end = cur.checked_add(u64::from(count))?;
            if logical_blk < end {
                let offset = u32::try_from(logical_blk - cur).ok()?;
                return start.checked_add(offset);
            }
            cur = end;
        }
        None
    }

    /// Read `len` bytes at logical offset `at` inside the fork.
    pub(crate) fn read_at(
        &self,
        media: &mut impl Media,
        vh: &VolumeHeader,
        at: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let end = at
            .checked_add(len as u64)
            .ok_or_else(|| invalid("B-tree read offset overflow"))?;
        if end > self.logical_size {
            return Err(invalid("B-tree read extends past fork logical size"));
        }
        let bs = u64::from(self.block_size);
        // The logical size is read from disk; refuse ranges the extents cannot hold before
        // reserving memory, and never reserve more than one read chunk up front.
        let mapped = self
            .extents
            .iter()
            .map(|&(_, count)| u64::from(count))
            .sum::<u64>()
            .saturating_mul(bs);
        if end > mapped {
            return Err(invalid("B-tree read extends past the fork's extents"));
        }
        let mut out = Vec::with_capacity(len.min(L::MAX_FILE_READ_CHUNK as usize));
        let mut pos = at;
        let mut left = len;
        while left > 0 {
            let lbn = pos / bs;
            let in_blk = (pos % bs) as usize;
            let take = left.min(self.block_size as usize - in_blk);
            let pbn = self
                .map_block(lbn)
                .ok_or_else(|| invalid("B-tree logical block is unmapped"))?;
            let byte_off = vh
                .block_byte_offset(pbn)
                .ok_or_else(|| invalid("B-tree physical block is out of range"))?;
            if let Some(ov) = self.overlay.get(&byte_off)
                && ov.len() >= in_blk + take
            {
                out.extend_from_slice(&ov[in_blk..in_blk + take]);
            } else {
                let chunk = read_vec(
                    media,
                    byte_off.saturating_add(in_blk as u64),
                    take as u64,
                    L::MAX_FILE_READ_CHUNK,
                )?;
                out.extend_from_slice(&chunk);
            }
            pos = pos.saturating_add(take as u64);
            left -= take;
        }
        Ok(out)
    }
}

/// Parse a raw B-tree node buffer of `node_size` bytes, validating descriptor and record offsets.
pub(crate) fn parse_node(buf: &[u8]) -> Result<BTreeNode> {
    let nsize = buf.len();
    if !(512..=32_768).contains(&nsize) || !nsize.is_power_of_two() {
        return Err(invalid(format!("invalid HFS+ B-tree node size {nsize}")));
    }
    let flink = be32(buf, L::BT_NODE_FLINK).ok_or_else(|| invalid("truncated node fLink"))?;
    let blink = be32(buf, L::BT_NODE_BLINK).ok_or_else(|| invalid("truncated node bLink"))?;
    let kind = buf
        .get(L::BT_NODE_KIND)
        .map(|&b| b as i8)
        .ok_or_else(|| invalid("truncated node kind"))?;
    let num_records = be16(buf, L::BT_NODE_NUM_RECORDS)
        .ok_or_else(|| invalid("truncated node numRecords"))? as usize;

    // Offsets table sits at the end: `num_records + 1` u16 entries growing backwards.
    let offsets_bytes = (num_records + 1)
        .checked_mul(2)
        .ok_or_else(|| invalid("record offset table overflow"))?;
    if offsets_bytes + L::BT_NODE_DESC_SIZE > nsize {
        return Err(invalid("B-tree node record count exceeds node size"));
    }
    let table_start = nsize - offsets_bytes;
    let mut records = Vec::with_capacity(num_records);
    let mut prev_off = be16(buf, nsize - 2).ok_or_else(|| invalid("missing record 0 offset"))?;
    for i in 0..num_records {
        let next_pos = nsize - 2 * (i + 2);
        let next_off = be16(buf, next_pos).ok_or_else(|| invalid("missing record offset"))?;
        let start = prev_off as usize;
        let end = next_off as usize;
        if start < L::BT_NODE_DESC_SIZE || end < start || end > table_start {
            return Err(invalid("invalid HFS+ B-tree record offset ordering"));
        }
        records.push(buf[start..end].to_vec());
        prev_off = next_off;
    }
    Ok(BTreeNode {
        kind,
        flink,
        blink,
        records,
    })
}

/// Read and validate the B-tree Header Node (node 0).
pub(crate) fn read_header(
    fork: &ForkReader,
    media: &mut impl Media,
    vh: &VolumeHeader,
) -> Result<BTreeHeader> {
    if fork.logical_size < 512 {
        return Err(invalid("HFS+ B-tree fork smaller than minimum node"));
    }
    let head = fork.read_at(media, vh, 0, 512)?;
    let node_size = be16(&head, L::BT_NODE_DESC_SIZE + L::BT_HDR_NODE_SIZE)
        .ok_or_else(|| invalid("truncated B-tree header nodeSize"))?;
    if node_size < 512 || !node_size.is_power_of_two() || node_size > 32_768 {
        return Err(invalid(format!(
            "invalid HFS+ B-tree header nodeSize {node_size}"
        )));
    }
    let full = fork.read_at(media, vh, 0, usize::from(node_size))?;
    let node = parse_node(&full)?;
    if node.kind != L::BT_KIND_HEADER {
        return Err(invalid(format!(
            "expected HFS+ B-tree header node kind 1, got {}",
            node.kind
        )));
    }
    let rec0 = node
        .records
        .first()
        .ok_or_else(|| invalid("HFS+ B-tree header node missing record 0"))?;
    if rec0.len() < L::BT_HDR_MIN_SIZE {
        return Err(invalid("HFS+ B-tree header record truncated"));
    }
    let tree_depth = be16(rec0, L::BT_HDR_TREE_DEPTH).ok_or_else(|| invalid("short treeDepth"))?;
    if tree_depth > L::MAX_BTREE_DEPTH {
        return Err(invalid("HFS+ B-tree depth exceeds safety bound"));
    }
    let root_node = be32(rec0, L::BT_HDR_ROOT_NODE).ok_or_else(|| invalid("short rootNode"))?;
    let first_leaf_node =
        be32(rec0, L::BT_HDR_FIRST_LEAF).ok_or_else(|| invalid("short firstLeafNode"))?;
    let total_nodes =
        be32(rec0, L::BT_HDR_TOTAL_NODES).ok_or_else(|| invalid("short totalNodes"))?;
    let key_compare_type = rec0
        .get(L::BT_HDR_KEY_COMPARE_TYPE)
        .copied()
        .unwrap_or(L::BT_KEY_COMPARE_CASE_FOLDING);
    let attrs = be32(rec0, L::BT_HDR_ATTRIBUTES).unwrap_or(L::BT_ATTR_BIG_KEYS);
    let max_possible_nodes = fork.logical_size / u64::from(node_size);
    if u64::from(total_nodes) > max_possible_nodes {
        return Err(invalid("HFS+ B-tree totalNodes exceeds fork size"));
    }
    Ok(BTreeHeader {
        root_node,
        first_leaf_node,
        node_size,
        total_nodes,
        key_compare_type,
        big_keys: attrs & L::BT_ATTR_BIG_KEYS != 0,
    })
}

/// Walk all leaf nodes starting from `first_leaf_node` via `fLink` (falling back to tree descent
/// from `root_node` if `first_leaf_node` is zero on a non-empty tree), calling `visit` on every
/// leaf record. Guards against cycles and node/record limits.
pub(crate) fn walk_leaves(
    fork: &ForkReader,
    hdr: &BTreeHeader,
    media: &mut impl Media,
    vh: &VolumeHeader,
    mut visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<(usize, bool)> {
    if hdr.root_node == 0 && hdr.first_leaf_node == 0 {
        return Ok((0, false));
    }
    let nsize = u64::from(hdr.node_size);
    let mut visited = BTreeSet::new();
    let mut records_seen = 0usize;
    let mut limited = false;

    // Prefer fLink walk from first_leaf_node when plausible; otherwise descend to leftmost leaf.
    let start_leaf = if hdr.first_leaf_node != 0 && hdr.first_leaf_node < hdr.total_nodes {
        hdr.first_leaf_node
    } else {
        find_leftmost_leaf(fork, hdr, media, vh)?
    };

    let mut current = start_leaf;
    while current != 0 {
        if current >= hdr.total_nodes || !visited.insert(current) {
            break;
        }
        if visited.len() > L::MAX_BTREE_NODES {
            limited = true;
            break;
        }
        let off = u64::from(current)
            .checked_mul(nsize)
            .ok_or_else(|| invalid("B-tree node offset overflow"))?;
        let raw = fork.read_at(media, vh, off, usize::from(hdr.node_size))?;
        let node = parse_node(&raw)?;
        if node.kind != L::BT_KIND_LEAF {
            return Err(invalid(format!(
                "expected leaf node {current}, found kind {}",
                node.kind
            )));
        }
        for rec in &node.records {
            if records_seen >= L::MAX_CATALOG_RECORDS {
                limited = true;
                return Ok((records_seen, limited));
            }
            records_seen += 1;
            visit(rec)?;
        }
        current = node.flink;
    }
    Ok((records_seen, limited))
}

fn find_leftmost_leaf(
    fork: &ForkReader,
    hdr: &BTreeHeader,
    media: &mut impl Media,
    vh: &VolumeHeader,
) -> Result<u32> {
    let mut current = hdr.root_node;
    let mut depth = 0u16;
    let mut seen = BTreeSet::new();
    let nsize = u64::from(hdr.node_size);
    while current != 0 {
        if depth > L::MAX_BTREE_DEPTH || current >= hdr.total_nodes || !seen.insert(current) {
            return Err(invalid(
                "HFS+ B-tree root-to-leaf descent invalid or cyclic",
            ));
        }
        let off = u64::from(current)
            .checked_mul(nsize)
            .ok_or_else(|| invalid("B-tree index offset overflow"))?;
        let raw = fork.read_at(media, vh, off, usize::from(hdr.node_size))?;
        let node = parse_node(&raw)?;
        if node.kind == L::BT_KIND_LEAF {
            return Ok(current);
        }
        if node.kind != L::BT_KIND_INDEX {
            return Err(invalid("unexpected node kind during B-tree descent"));
        }
        let first = node
            .records
            .first()
            .ok_or_else(|| invalid("empty HFS+ B-tree index node"))?;
        let klen = if hdr.big_keys {
            usize::from(be16(first, 0).ok_or_else(|| invalid("short index key length"))?) + 2
        } else {
            usize::from(*first.first().ok_or_else(|| invalid("short index key"))?) + 1
        };
        let child = be32(first, klen).ok_or_else(|| invalid("truncated index child pointer"))?;
        current = child;
        depth += 1;
    }
    Ok(0)
}

/// Compare two UTF-16BE HFS+/HFSX filenames.
///
/// For HFSX with `key_compare_type == 0xBC`, performs strict binary code-unit comparison
/// (case-sensitive). Otherwise follows Apple TN1150 `FastUnicodeCompare`:
/// - skips the 16 default-ignorable formatting code units (`0x200C..=0x200F`,
///   `0x202A..=0x202E`, `0x206A..=0x206F`, `0xFEFF`),
/// - maps `U+0000` (NUL) to `0xFFFF` (matching `gLowerCaseTable[0x0000] == 0xFFFF`,
///   so `\0\0\0\0HFS+ Private Data` sorts after regular filenames),
/// - folds uppercase Latin code units to lowercase.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn compare_names(a: &[u16], b: &[u16], binary: bool) -> std::cmp::Ordering {
    if binary {
        return a.cmp(b);
    }
    let is_ignorable = |u: u16| -> bool {
        matches!(
            u,
            0x200C..=0x200F | 0x202A..=0x202E | 0x206A..=0x206F | 0xFEFF
        )
    };
    let fold = |u: u16| -> u16 {
        if u == 0x0000 {
            0xFFFF
        } else if (0x0041..=0x005A).contains(&u)
            || (0x00C0..=0x00D6).contains(&u)
            || (0x00D8..=0x00DE).contains(&u)
        {
            u + 0x0020
        } else {
            u
        }
    };
    let mut ai = a.iter().copied().filter(|&u| !is_ignorable(u)).map(fold);
    let mut bi = b.iter().copied().filter(|&u| !is_ignorable(u)).map(fold);
    loop {
        match (ai.next(), bi.next()) {
            (Some(x), Some(y)) => {
                let ord = x.cmp(&y);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (None, None) => return std::cmp::Ordering::Equal,
        }
    }
}

/// Decode UTF-16BE code units into a Rust String (replacing lone surrogates with U+FFFD).
pub(crate) fn decode_utf16be(bytes: &[u8]) -> (String, Vec<u16>) {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        units.push(u16::from_be_bytes(*pair));
    }
    (String::from_utf16_lossy(&units), units)
}
