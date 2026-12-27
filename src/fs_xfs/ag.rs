//! XFS Allocation Group headers (`AGF`, `AGI`) and short-form B+trees
//! (`ABTB`/`AB3B`, `ABTC`/`AB3C`, `IABT`/`IAB3`, `FIBT`/`FIB3`).

use super::{Media, Superblock, be16, be32, be64, invalid, layout as L, verify_crc32c};
use crate::error::Result;
use serde::Serialize;
use std::collections::BTreeSet;

/// Parsed Allocation Group Free Space header (`XAGF`, sector 1 of each AG).
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Agf {
    pub seqno: u32,
    pub length: u32,
    pub bno_root: u32,
    pub cnt_root: u32,
    pub rmap_root: u32,
    pub bno_level: u32,
    pub cnt_level: u32,
    pub rmap_level: u32,
    pub freeblks: u32,
    pub longest: u32,
    pub btreeblks: u32,
    pub crc_ok: Option<bool>,
    pub uuid_ok: bool,
}

impl Agf {
    /// Read and parse the `AGF` header in sector 1 of Allocation Group `agno`.
    pub(crate) fn read(media: &mut impl Media, sb: &Superblock, agno: u32) -> Result<Self> {
        let base = sb
            .ag_offset(agno)
            .ok_or_else(|| invalid(format!("AG {agno} offset overflow")))?;
        let off = base
            .checked_add(u64::from(sb.sectsize))
            .ok_or_else(|| invalid("AGF offset overflow"))?;
        let mut buf = vec![0u8; usize::from(sb.sectsize)];
        media.read(off, &mut buf)?;
        Self::parse(&buf, sb, agno)
    }

    /// Parse an `AGF` header from a sector buffer.
    pub(crate) fn parse(buf: &[u8], sb: &Superblock, expected_ag: u32) -> Result<Self> {
        let min_len = if sb.is_v5() {
            L::AGF_MIN_SIZE_V5
        } else {
            L::AGF_MIN_SIZE_V4
        };
        if buf.len() < min_len {
            return Err(invalid("buffer too short for XFS AGF"));
        }
        if be32(buf, L::AGF_MAGICNUM) != Some(L::AGF_MAGIC) {
            return Err(invalid(format!("AG {expected_ag}: missing 'XAGF' magic")));
        }
        let ver = be32(buf, L::AGF_VERSIONNUM).unwrap_or(0);
        if ver != 1 {
            return Err(invalid(format!(
                "AG {expected_ag}: unsupported AGF version {ver}"
            )));
        }
        let seqno = be32(buf, L::AGF_SEQNO).ok_or_else(|| invalid("bad agf_seqno"))?;
        let length = be32(buf, L::AGF_LENGTH).ok_or_else(|| invalid("bad agf_length"))?;
        let bno_root = be32(buf, L::AGF_ROOTS).unwrap_or(L::NULL_AGBLOCK);
        let cnt_root = be32(buf, L::AGF_ROOTS + 4).unwrap_or(L::NULL_AGBLOCK);
        let rmap_root = be32(buf, L::AGF_ROOTS + 8).unwrap_or(L::NULL_AGBLOCK);
        let bno_level = be32(buf, L::AGF_LEVELS).unwrap_or(0);
        let cnt_level = be32(buf, L::AGF_LEVELS + 4).unwrap_or(0);
        let rmap_level = be32(buf, L::AGF_LEVELS + 8).unwrap_or(0);
        let crc_ok = sb.is_v5().then(|| verify_crc32c(buf, L::AGF_CRC));
        let uuid_ok = if sb.is_v5() {
            buf.get(L::AGF_UUID..L::AGF_UUID + 16) == Some(sb.metadata_uuid().as_slice())
        } else {
            true
        };
        Ok(Self {
            seqno,
            length,
            bno_root,
            cnt_root,
            rmap_root,
            bno_level,
            cnt_level,
            rmap_level,
            freeblks: be32(buf, L::AGF_FREEBLKS).unwrap_or(0),
            longest: be32(buf, L::AGF_LONGEST).unwrap_or(0),
            btreeblks: be32(buf, L::AGF_BTREEBLKS).unwrap_or(0),
            crc_ok,
            uuid_ok,
        })
    }
}

/// Parsed Allocation Group Inode header (`XAGI`, sector 2 of each AG).
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Agi {
    pub seqno: u32,
    pub length: u32,
    pub count: u32,
    pub root: u32,
    pub level: u32,
    pub freecount: u32,
    pub newino: u32,
    pub dirino: u32,
    pub free_root: u32,
    pub free_level: u32,
    /// Non-null buckets from `agi_unlinked[0..64]`.
    pub unlinked: Vec<u32>,
    pub crc_ok: Option<bool>,
    pub uuid_ok: bool,
}

impl Agi {
    /// Read and parse the `AGI` header in sector 2 of Allocation Group `agno`.
    pub(crate) fn read(media: &mut impl Media, sb: &Superblock, agno: u32) -> Result<Self> {
        let base = sb
            .ag_offset(agno)
            .ok_or_else(|| invalid(format!("AG {agno} offset overflow")))?;
        let off = base
            .checked_add(
                u64::from(sb.sectsize)
                    .checked_mul(2)
                    .ok_or_else(|| invalid("AGI offset overflow"))?,
            )
            .ok_or_else(|| invalid("AGI offset overflow"))?;
        let mut buf = vec![0u8; usize::from(sb.sectsize)];
        media.read(off, &mut buf)?;
        Self::parse(&buf, sb, agno)
    }

    /// Parse an `AGI` header from a sector buffer.
    pub(crate) fn parse(buf: &[u8], sb: &Superblock, expected_ag: u32) -> Result<Self> {
        let min_len = if sb.is_v5() {
            L::AGI_MIN_SIZE_V5
        } else {
            L::AGI_MIN_SIZE_V4
        };
        if buf.len() < min_len {
            return Err(invalid("buffer too short for XFS AGI"));
        }
        if be32(buf, L::AGI_MAGICNUM) != Some(L::AGI_MAGIC) {
            return Err(invalid(format!("AG {expected_ag}: missing 'XAGI' magic")));
        }
        let ver = be32(buf, L::AGI_VERSIONNUM).unwrap_or(0);
        if ver != 1 {
            return Err(invalid(format!(
                "AG {expected_ag}: unsupported AGI version {ver}"
            )));
        }
        let seqno = be32(buf, L::AGI_SEQNO).ok_or_else(|| invalid("bad agi_seqno"))?;
        let length = be32(buf, L::AGI_LENGTH).ok_or_else(|| invalid("bad agi_length"))?;
        let mut unlinked = Vec::new();
        for i in 0..L::AGI_UNLINKED_COUNT {
            if let Some(agino) = be32(buf, L::AGI_UNLINKED + i * 4)
                && agino != L::NULL_AGINO
            {
                unlinked.push(agino);
            }
        }
        let crc_ok = sb.is_v5().then(|| verify_crc32c(buf, L::AGI_CRC));
        let uuid_ok = if sb.is_v5() {
            buf.get(L::AGI_UUID..L::AGI_UUID + 16) == Some(sb.metadata_uuid().as_slice())
        } else {
            true
        };
        let (free_root, free_level) = if sb.is_v5() {
            (
                be32(buf, L::AGI_FREE_ROOT).unwrap_or(L::NULL_AGBLOCK),
                be32(buf, L::AGI_FREE_LEVEL).unwrap_or(0),
            )
        } else {
            (L::NULL_AGBLOCK, 0)
        };
        Ok(Self {
            seqno,
            length,
            count: be32(buf, L::AGI_COUNT).unwrap_or(0),
            root: be32(buf, L::AGI_ROOT).unwrap_or(L::NULL_AGBLOCK),
            level: be32(buf, L::AGI_LEVEL).unwrap_or(0),
            freecount: be32(buf, L::AGI_FREECOUNT).unwrap_or(0),
            newino: be32(buf, L::AGI_NEWINO).unwrap_or(L::NULL_AGINO),
            dirino: be32(buf, L::AGI_DIRINO).unwrap_or(L::NULL_AGINO),
            free_root,
            free_level,
            unlinked,
            crc_ok,
            uuid_ok,
        })
    }
}

/// One free-space extent record from an AG `ABTB`/`AB3B` or `ABTC`/`AB3C` B+tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FreeExtent {
    pub agno: u32,
    pub startblock: u32,
    pub blockcount: u32,
}

/// One inode chunk record (up to 64 inodes) from an AG `IABT`/`IAB3` or `FIBT`/`FIB3` B+tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InodeChunk {
    pub agno: u32,
    pub startino: u32,
    pub freecount: u32,
    /// Bit `i == 1` means inode `startino + i` is free.
    pub free_mask: u64,
    /// Sparse inode holemask (`0` for dense chunks). Bit `k == 1` means 4-inode sub-cluster `k` is a hole.
    pub hole_mask: u16,
}

impl InodeChunk {
    /// True when slot `i` (`0..64`) is marked free in `ir_free`.
    pub(crate) fn is_free(&self, i: u8) -> bool {
        i < 64 && (self.free_mask & (1u64 << i)) != 0
    }

    /// True when slot `i` (`0..64`) lies in a sparse hole (not allocated on disk).
    pub(crate) fn is_hole(&self, i: u8) -> bool {
        if i >= 64 || self.hole_mask == 0 {
            return false;
        }
        // Each holemask bit covers 4 inodes in a 64-inode chunk (16 bits * 4 = 64).
        let bit = i / 4;
        (self.hole_mask & (1u16 << bit)) != 0
    }
}

/// Diagnostic note from traversing an AG short-form B+tree.
#[derive(Clone, Debug)]
pub(crate) struct BtreeIssue {
    pub agno: u32,
    pub agbno: u32,
    pub code: &'static str,
    pub detail: String,
}

/// Read an AG block and verify its short-form B+tree header (magic, CRC32C on v5, owner).
fn read_sblock(
    media: &mut impl Media,
    sb: &Superblock,
    agno: u32,
    agbno: u32,
    expected_magic: u32,
) -> std::result::Result<(Vec<u8>, u16, u16, usize), BtreeIssue> {
    let Some(lin) = sb.agbno_to_daddr_block(agno, agbno) else {
        return Err(BtreeIssue {
            agno,
            agbno,
            code: "XFS_BTREE_OOB",
            detail: format!("AG {agno} block {agbno} is out of bounds."),
        });
    };
    let Some(off) = sb.lin_block_to_byte(lin) else {
        return Err(BtreeIssue {
            agno,
            agbno,
            code: "XFS_BTREE_OOB",
            detail: format!("AG {agno} block {agbno} byte offset overflow."),
        });
    };
    let mut buf = vec![0u8; sb.blocksize as usize];
    if let Err(e) = media.read(off, &mut buf) {
        return Err(BtreeIssue {
            agno,
            agbno,
            code: "XFS_BTREE_UNREADABLE",
            detail: format!("AG {agno} block {agbno} read error: {e}"),
        });
    }
    let hdr_len = if sb.is_v5() {
        L::SBLOCK_HDR_V5
    } else {
        L::SBLOCK_HDR_V4
    };
    if buf.len() < hdr_len {
        return Err(BtreeIssue {
            agno,
            agbno,
            code: "XFS_BTREE_CORRUPT",
            detail: format!("AG {agno} block {agbno} shorter than B+tree header."),
        });
    }
    let magic = be32(&buf, 0).unwrap_or(0);
    if magic != expected_magic {
        return Err(BtreeIssue {
            agno,
            agbno,
            code: "XFS_BTREE_BAD_MAGIC",
            detail: format!(
                "AG {agno} block {agbno} magic {magic:#010x} != expected {expected_magic:#010x}."
            ),
        });
    }
    if sb.is_v5() {
        if !verify_crc32c(&buf, L::SBLOCK_CRC) {
            return Err(BtreeIssue {
                agno,
                agbno,
                code: "XFS_BTREE_CHECKSUM_BAD",
                detail: format!("AG {agno} B+tree block {agbno} failed v5 CRC32C check."),
            });
        }
        let owner = be32(&buf, L::SBLOCK_OWNER).unwrap_or(u32::MAX);
        if owner != agno {
            return Err(BtreeIssue {
                agno,
                agbno,
                code: "XFS_BTREE_BAD_OWNER",
                detail: format!("AG {agno} B+tree block {agbno} owner {owner} != {agno}."),
            });
        }
        if buf.get(L::SBLOCK_UUID..L::SBLOCK_UUID + 16) != Some(sb.metadata_uuid().as_slice()) {
            return Err(BtreeIssue {
                agno,
                agbno,
                code: "XFS_BTREE_UUID_MISMATCH",
                detail: format!("AG {agno} B+tree block {agbno} UUID does not match superblock."),
            });
        }
    }
    let level = be16(&buf, 4).unwrap_or(0);
    let numrecs = be16(&buf, 6).unwrap_or(0);
    Ok((buf, level, numrecs, hdr_len))
}

/// Walk an AG `IABT`/`IAB3` (or `FIBT`/`FIB3`) inode B+tree and return all chunk records and issues.
pub(crate) fn walk_inobt(
    media: &mut impl Media,
    sb: &Superblock,
    agno: u32,
    root: u32,
    root_level: u32,
    is_free_tree: bool,
) -> (Vec<InodeChunk>, Vec<BtreeIssue>) {
    let mut chunks = Vec::new();
    let mut issues = Vec::new();
    if root == L::NULL_AGBLOCK || root_level == 0 {
        return (chunks, issues);
    }
    let expected_magic = match (sb.is_v5(), is_free_tree) {
        (true, false) => L::IABT_CRC_MAGIC,
        (false, false) => L::IABT_MAGIC,
        (true, true) => L::FIBT_CRC_MAGIC,
        (false, true) => L::FIBT_MAGIC,
    };
    let expected_root_lvl = match u16::try_from(root_level.saturating_sub(1)) {
        Ok(l) if l <= L::MAX_BTREE_DEPTH => l,
        _ => {
            issues.push(BtreeIssue {
                agno,
                agbno: root,
                code: "XFS_BTREE_DEPTH",
                detail: format!("AG {agno} inobt root level {root_level} exceeds limit."),
            });
            return (chunks, issues);
        }
    };
    let mut visited = BTreeSet::new();
    let mut stack = vec![(root, expected_root_lvl)];
    while let Some((agbno, expect_lvl)) = stack.pop() {
        if !visited.insert(agbno) || visited.len() > L::MAX_BTREE_NODES {
            continue;
        }
        let (buf, level, numrecs, hdr_len) =
            match read_sblock(media, sb, agno, agbno, expected_magic) {
                Ok(v) => v,
                Err(issue) => {
                    issues.push(issue);
                    continue;
                }
            };
        if level != expect_lvl {
            issues.push(BtreeIssue {
                agno,
                agbno,
                code: "XFS_BTREE_LEVEL",
                detail: format!(
                    "AG {agno} inobt block {agbno} level {level} != expected {expect_lvl}."
                ),
            });
            continue;
        }
        if level == 0 {
            let max_recs = (buf.len().saturating_sub(hdr_len)) / L::INOBT_REC_SIZE;
            let count = usize::from(numrecs).min(max_recs);
            if usize::from(numrecs) > max_recs {
                issues.push(BtreeIssue {
                    agno,
                    agbno,
                    code: "XFS_BTREE_COUNT",
                    detail: format!(
                        "AG {agno} inobt leaf {agbno} numrecs {numrecs} > max {max_recs}."
                    ),
                });
            }
            for i in 0..count {
                let off = hdr_len + i * L::INOBT_REC_SIZE;
                let Some(startino) = be32(&buf, off) else {
                    break;
                };
                let (hole_mask, freecount) = if sb.has_spinodes() {
                    let hm = be16(&buf, off + 4).unwrap_or(0);
                    let fc = u32::from(buf.get(off + 7).copied().unwrap_or(0));
                    (hm, fc)
                } else {
                    (0, be32(&buf, off + 4).unwrap_or(0))
                };
                let free_mask = be64(&buf, off + 8).unwrap_or(0);
                chunks.push(InodeChunk {
                    agno,
                    startino,
                    freecount,
                    free_mask,
                    hole_mask,
                });
            }
        } else {
            // Internal node: 4-byte key (startino) + 4-byte ptr (agbno).
            let key_size = 4usize;
            let ptr_size = 4usize;
            let max_recs = (buf.len().saturating_sub(hdr_len)) / (key_size + ptr_size);
            let ptrs_off = hdr_len + max_recs * key_size;
            let count = usize::from(numrecs).min(max_recs);
            for i in 0..count {
                if let Some(child) = be32(&buf, ptrs_off + i * ptr_size)
                    && child != L::NULL_AGBLOCK
                {
                    stack.push((child, level - 1));
                }
            }
        }
    }
    (chunks, issues)
}

/// Walk an AG `ABTB`/`AB3B` (or `ABTC`/`AB3C`) free-space B+tree and return all free extents and issues.
pub(crate) fn walk_alloc_btree(
    media: &mut impl Media,
    sb: &Superblock,
    agno: u32,
    root: u32,
    root_level: u32,
    by_count: bool,
) -> (Vec<FreeExtent>, Vec<BtreeIssue>) {
    let mut extents = Vec::new();
    let mut issues = Vec::new();
    if root == L::NULL_AGBLOCK || root_level == 0 {
        return (extents, issues);
    }
    let expected_magic = match (sb.is_v5(), by_count) {
        (true, false) => L::ABTB_CRC_MAGIC,
        (false, false) => L::ABTB_MAGIC,
        (true, true) => L::ABTC_CRC_MAGIC,
        (false, true) => L::ABTC_MAGIC,
    };
    let expected_root_lvl = match u16::try_from(root_level.saturating_sub(1)) {
        Ok(l) if l <= L::MAX_BTREE_DEPTH => l,
        _ => {
            issues.push(BtreeIssue {
                agno,
                agbno: root,
                code: "XFS_BTREE_DEPTH",
                detail: format!("AG {agno} alloc btree root level {root_level} exceeds limit."),
            });
            return (extents, issues);
        }
    };
    let ag_len = sb.ag_len_blocks(agno).unwrap_or(0);
    let mut visited = BTreeSet::new();
    let mut stack = vec![(root, expected_root_lvl)];
    while let Some((agbno, expect_lvl)) = stack.pop() {
        if !visited.insert(agbno) || visited.len() > L::MAX_BTREE_NODES {
            continue;
        }
        let (buf, level, numrecs, hdr_len) =
            match read_sblock(media, sb, agno, agbno, expected_magic) {
                Ok(v) => v,
                Err(issue) => {
                    issues.push(issue);
                    continue;
                }
            };
        if level != expect_lvl {
            issues.push(BtreeIssue {
                agno,
                agbno,
                code: "XFS_BTREE_LEVEL",
                detail: format!(
                    "AG {agno} alloc btree block {agbno} level {level} != expected {expect_lvl}."
                ),
            });
            continue;
        }
        if level == 0 {
            let max_recs = (buf.len().saturating_sub(hdr_len)) / L::ALLOC_REC_SIZE;
            let count = usize::from(numrecs).min(max_recs);
            for i in 0..count {
                let off = hdr_len + i * L::ALLOC_REC_SIZE;
                let Some(startblock) = be32(&buf, off) else {
                    break;
                };
                let blockcount = be32(&buf, off + 4).unwrap_or(0);
                if blockcount == 0
                    || startblock
                        .checked_add(blockcount)
                        .is_none_or(|e| e > ag_len)
                {
                    issues.push(BtreeIssue {
                        agno,
                        agbno,
                        code: "XFS_FREE_EXTENT_OOB",
                        detail: format!(
                            "AG {agno} free extent {startblock}+{blockcount} exceeds AG length {ag_len}."
                        ),
                    });
                    continue;
                }
                extents.push(FreeExtent {
                    agno,
                    startblock,
                    blockcount,
                });
            }
        } else {
            // Internal node: 8-byte key (startblock, blockcount) + 4-byte ptr (agbno).
            let key_size = 8usize;
            let ptr_size = 4usize;
            let max_recs = (buf.len().saturating_sub(hdr_len)) / (key_size + ptr_size);
            let ptrs_off = hdr_len + max_recs * key_size;
            let count = usize::from(numrecs).min(max_recs);
            for i in 0..count {
                if let Some(child) = be32(&buf, ptrs_off + i * ptr_size)
                    && child != L::NULL_AGBLOCK
                {
                    stack.push((child, level - 1));
                }
            }
        }
    }
    (extents, issues)
}
