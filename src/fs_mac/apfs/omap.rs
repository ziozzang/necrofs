//! Bounds-checked APFS B-tree reader and Object Map (`omap_phys_t`) OID+XID resolver.
//!
//! Supports both fixed-size (`BTNODE_FIXED_KV_SIZE`, e.g. object map B-trees using `kvoff_t`)
//! and variable-size (FS-tree using `kvloc_t`) nodes. Every node read verifies Fletcher-64.
use super::{ObjHeader, read_block, verify_fletcher64};
use crate::error::Result;
use crate::fs_mac::{Media, invalid, layout::apfs as L, le16, le32, le64};
use std::collections::BTreeSet;

/// One raw `(key, value)` entry extracted from a B-tree node.
#[derive(Clone, Debug)]
pub(crate) struct KvEntry {
    pub key: Vec<u8>,
    pub val: Vec<u8>,
}

/// Parsed APFS B-tree node header and entries.
#[derive(Clone, Debug)]
pub(crate) struct BTreeNode {
    pub flags: u16,
    pub level: u16,
    pub entries: Vec<KvEntry>,
    pub fixed_key_size: usize,
    pub fixed_val_size: usize,
}

impl BTreeNode {
    pub(crate) fn is_leaf(&self) -> bool {
        self.flags & L::BTNODE_LEAF != 0 || self.level == 0
    }
}

/// Parse a raw Fletcher-64-verified APFS B-tree node block.
pub(crate) fn parse_node(
    block: &[u8],
    fixed_key_hint: usize,
    fixed_val_hint: usize,
) -> Result<BTreeNode> {
    if block.len() < L::BTN_HDR_SIZE || !verify_fletcher64(block) {
        return Err(invalid("APFS B-tree node failed Fletcher-64 checksum"));
    }
    let flags = le16(block, L::BTN_FLAGS).ok_or_else(|| invalid("short btn_flags"))?;
    let level = le16(block, L::BTN_LEVEL).ok_or_else(|| invalid("short btn_level"))?;
    let nkeys = le32(block, L::BTN_NKEYS).ok_or_else(|| invalid("short btn_nkeys"))? as usize;
    let tbl_off =
        usize::from(le16(block, L::BTN_TABLE_SPACE).ok_or_else(|| invalid("short tbl off"))?);
    let tbl_len =
        usize::from(le16(block, L::BTN_TABLE_SPACE + 2).ok_or_else(|| invalid("short tbl len"))?);
    let free_off =
        usize::from(le16(block, L::BTN_FREE_SPACE).ok_or_else(|| invalid("short free off"))?);
    let free_len =
        usize::from(le16(block, L::BTN_FREE_SPACE + 2).ok_or_else(|| invalid("short free len"))?);

    let is_root = flags & L::BTNODE_ROOT != 0;
    let is_fixed = flags & L::BTNODE_FIXED_KV_SIZE != 0;
    let is_leaf = flags & L::BTNODE_LEAF != 0 || level == 0;

    let end_limit = if is_root {
        block
            .len()
            .checked_sub(L::BTREE_INFO_SIZE)
            .ok_or_else(|| invalid("APFS root node too small for btree_info_t"))?
    } else {
        block.len()
    };

    let (fixed_key_size, fixed_val_size) = if is_root && is_fixed {
        let info = &block[end_limit..];
        let fk = le32(info, L::BTREE_INFO_FIXED_KEY_SIZE).unwrap_or(0) as usize;
        let fv = le32(info, L::BTREE_INFO_FIXED_VAL_SIZE).unwrap_or(0) as usize;
        (fk, fv)
    } else {
        (fixed_key_hint, fixed_val_hint)
    };

    let key_base = L::BTN_DATA
        .checked_add(tbl_off)
        .and_then(|v| v.checked_add(tbl_len))
        .ok_or_else(|| invalid("APFS B-tree table space overflow"))?;
    let val_base = end_limit;
    if key_base > val_base || tbl_off.checked_add(tbl_len).is_none_or(|e| e > block.len()) {
        return Err(invalid("APFS B-tree key/value bounds invalid"));
    }
    let _ = (free_off, free_len);

    let toc_bytes = block
        .get(L::BTN_DATA + tbl_off..key_base)
        .ok_or_else(|| invalid("APFS B-tree TOC out of bounds"))?;
    let entry_width = if is_fixed { 4usize } else { 8usize };
    if nkeys
        .checked_mul(entry_width)
        .is_none_or(|need| need > toc_bytes.len())
    {
        return Err(invalid("APFS B-tree nkeys exceeds TOC space"));
    }

    let mut entries = Vec::with_capacity(nkeys);
    for i in 0..nkeys {
        let t = i * entry_width;
        let (k_off, k_len, v_off, v_len) = if is_fixed {
            let ko = usize::from(le16(toc_bytes, t).ok_or_else(|| invalid("short kvoff k"))?);
            let vo = usize::from(le16(toc_bytes, t + 2).ok_or_else(|| invalid("short kvoff v"))?);
            let kl = fixed_key_size;
            let vl = if is_leaf {
                fixed_val_size
            } else if flags & L::BTNODE_HASHED != 0 {
                40
            } else {
                8
            };
            (ko, kl, vo, vl)
        } else {
            let ko = usize::from(le16(toc_bytes, t).ok_or_else(|| invalid("short kvloc k off"))?);
            let kl =
                usize::from(le16(toc_bytes, t + 2).ok_or_else(|| invalid("short kvloc k len"))?);
            let vo =
                usize::from(le16(toc_bytes, t + 4).ok_or_else(|| invalid("short kvloc v off"))?);
            let vl =
                usize::from(le16(toc_bytes, t + 6).ok_or_else(|| invalid("short kvloc v len"))?);
            (ko, kl, vo, vl)
        };
        if k_off == usize::from(L::BTOFF_INVALID) || v_off == usize::from(L::BTOFF_INVALID) {
            continue;
        }
        let k_start = key_base
            .checked_add(k_off)
            .ok_or_else(|| invalid("key offset overflow"))?;
        let k_end = k_start
            .checked_add(k_len)
            .ok_or_else(|| invalid("key end overflow"))?;
        let v_start = val_base
            .checked_sub(v_off)
            .ok_or_else(|| invalid("value offset underflow"))?;
        let v_end = v_start
            .checked_add(v_len)
            .ok_or_else(|| invalid("value end overflow"))?;
        if k_end > val_base || v_end > val_base || k_start > k_end || v_start > v_end {
            return Err(invalid("APFS B-tree entry out of node bounds"));
        }
        entries.push(KvEntry {
            key: block[k_start..k_end].to_vec(),
            val: block[v_start..v_end].to_vec(),
        });
    }

    Ok(BTreeNode {
        flags,
        level,
        entries,
        fixed_key_size,
        fixed_val_size,
    })
}

/// Walk all leaf entries of an APFS B-tree using `map_child(id) -> Option<paddr>`.
pub(crate) fn collect_leaves_with<F>(
    media: &mut impl Media,
    block_size: u32,
    block_count: u64,
    root_paddr: u64,
    map_child: F,
) -> Result<(Vec<KvEntry>, bool)>
where
    F: Fn(u64) -> Option<u64>,
{
    let mut leaves = Vec::new();
    let mut visited = BTreeSet::new();
    let mut stack = vec![(root_paddr, 0u16, 0usize, 0usize)];
    let mut limited = false;

    while let Some((paddr, depth, fk_hint, fv_hint)) = stack.pop() {
        if depth > L::MAX_BTREE_DEPTH {
            limited = true;
            continue;
        }
        if !visited.insert(paddr) {
            continue;
        }
        if visited.len() > L::MAX_BTREE_NODES {
            limited = true;
            break;
        }
        let raw = read_block(media, block_size, block_count, paddr)?;
        let node = parse_node(&raw, fk_hint, fv_hint)?;
        let fk = if node.fixed_key_size > 0 {
            node.fixed_key_size
        } else {
            fk_hint
        };
        let fv = if node.fixed_val_size > 0 {
            node.fixed_val_size
        } else {
            fv_hint
        };
        if node.is_leaf() {
            for e in node.entries {
                if leaves.len() >= L::MAX_RECORDS {
                    limited = true;
                    return Ok((leaves, limited));
                }
                leaves.push(e);
            }
        } else {
            // Push children in reverse order so leftmost leaf is visited first.
            for e in node.entries.iter().rev() {
                if let Some(child_id) = le64(&e.val, 0)
                    && let Some(child_paddr) = map_child(child_id)
                {
                    stack.push((child_paddr, depth + 1, fk, fv));
                }
            }
        }
    }
    Ok((leaves, limited))
}

/// One entry in an APFS Object Map mapping `(oid, xid)` -> `paddr`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct OmapEntry {
    pub oid: u64,
    pub xid: u64,
    pub flags: u32,
    pub paddr: u64,
}

/// In-memory APFS Object Map resolved from `omap_phys_t` and its physical B-tree.
#[derive(Clone, Debug, Default)]
pub(crate) struct ObjectMap {
    pub entries: Vec<OmapEntry>,
}

impl ObjectMap {
    /// Load an `omap_phys_t` at physical block `omap_paddr` and read all its B-tree entries.
    pub(crate) fn load(
        media: &mut impl Media,
        block_size: u32,
        block_count: u64,
        omap_paddr: u64,
    ) -> Result<Self> {
        let raw = read_block(media, block_size, block_count, omap_paddr)?;
        if raw.len() < L::OMAP_MIN_SIZE || !verify_fletcher64(&raw) {
            return Err(invalid("APFS object map failed Fletcher-64 checksum"));
        }
        let hdr = ObjHeader::parse(&raw).ok_or_else(|| invalid("short omap header"))?;
        if hdr.obj_type != L::OBJ_TYPE_OMAP {
            return Err(invalid(format!(
                "expected omap object type 0x0B, got 0x{:x}",
                hdr.obj_type
            )));
        }
        let tree_oid = le64(&raw, L::OMAP_TREE_OID).ok_or_else(|| invalid("short om_tree_oid"))?;
        if tree_oid == 0 {
            return Ok(Self::default());
        }
        let (kvs, _) = collect_leaves_with(media, block_size, block_count, tree_oid, Some)?;
        let mut entries = Vec::with_capacity(kvs.len());
        for kv in kvs {
            if kv.key.len() < L::OMAP_KEY_SIZE || kv.val.len() < L::OMAP_VAL_SIZE {
                continue;
            }
            let (Some(oid), Some(xid), Some(flags), Some(paddr)) = (
                le64(&kv.key, L::OMAP_KEY_OID),
                le64(&kv.key, L::OMAP_KEY_XID),
                le32(&kv.val, L::OMAP_VAL_FLAGS),
                le64(&kv.val, L::OMAP_VAL_PADDR),
            ) else {
                continue;
            };
            entries.push(OmapEntry {
                oid,
                xid,
                flags,
                paddr,
            });
        }
        entries.sort_by(|a, b| a.oid.cmp(&b.oid).then_with(|| a.xid.cmp(&b.xid)));
        Ok(Self { entries })
    }

    /// Resolve virtual `oid` at transaction `max_xid` (returning the entry with the highest
    /// `xid <= max_xid`).
    pub(crate) fn resolve(&self, oid: u64, max_xid: u64) -> Option<u64> {
        let mut best: Option<(u64, u32, u64)> = None;
        let idx = self.entries.partition_point(|e| e.oid < oid);
        for e in &self.entries[idx..] {
            if e.oid != oid {
                break;
            }
            if e.xid <= max_xid && best.is_none_or(|(bx, _, _)| e.xid >= bx) {
                best = Some((e.xid, e.flags, e.paddr));
            }
        }
        best.and_then(|(_, flags, p)| ((flags & L::OMAP_VAL_DELETED) == 0 && p != 0).then_some(p))
    }

    /// Resolve virtual `oid` to its latest known physical address regardless of `xid`.
    #[allow(dead_code)]
    pub(crate) fn resolve_latest(&self, oid: u64) -> Option<u64> {
        self.resolve(oid, u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_honors_deleted_flag_and_zero_paddr() {
        let omap = ObjectMap {
            entries: vec![
                OmapEntry {
                    oid: 10,
                    xid: 1,
                    flags: 0,
                    paddr: 42,
                },
                OmapEntry {
                    oid: 10,
                    xid: 3,
                    flags: L::OMAP_VAL_DELETED,
                    paddr: 0,
                },
                OmapEntry {
                    oid: 11,
                    xid: 2,
                    flags: 0,
                    paddr: 0,
                },
            ],
        };
        assert_eq!(omap.resolve(10, 2), Some(42));
        assert_eq!(omap.resolve(10, 3), None);
        assert_eq!(omap.resolve_latest(10), None);
        assert_eq!(omap.resolve(11, 5), None);
        assert_eq!(L::APSB_NUM_SNAPSHOTS, 0xD8);
    }
}
