//! Ext2/Ext3/Ext4 integrity checker and selective safe offline repair.
//!
//! Checks:
//! - Primary vs Backup superblock consistency and `metadata_csum` CRC32C.
//! - Block Group Descriptor Table (BGDT) bounds and CRC32C / CRC16 checksums.
//! - Bitmap checksums (`bg_block_bitmap_csum` / `bg_inode_bitmap_csum`) when `metadata_csum` is set.
//! - JBD2 journal superblock checksum and dirty/recovery state.
//! - Block and inode bitmaps vs live directory tree + system inodes (detects orphan allocated
//!   blocks/inodes, cross-linked blocks, unallocated-but-referenced blocks/inodes).
//! - Directory `.` / `..` links, link counts (`i_links_count`), and inode CRC32C checksums.
//! - Group descriptor and superblock free block, free inode, and used dir counts.
//!
//! Safe repairs (only when structure is trustworthy):
//! - Restore damaged Primary Superblock from valid Backup (or refresh mismatched Backup).
//! - Reclaim orphan allocated blocks (and clean zeroed/deleted orphan inodes) when journal is
//!   clean and no cross-links or unallocated references exist.
//! - Recompute free counts, `bg_used_dirs_count`, bitmap checksums, BGDT checksums, and
//!   superblock `s_checksum`.

use super::{CheckIssue, FsCheckOutcome, RepairPatch, le16, le32};
use crate::fs_ext::{
    dirent, kernel_crc16, kernel_crc32c, layout::*, superblock::BACKUP_PROBE_GROUPS,
};
use crate::safety::reader::BlockReader;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

const SB_R_BLOCKS_LO: usize = 0x08;
const SB_FREE_BLOCKS_LO: usize = 0x0c;
const SB_FREE_INODES: usize = 0x10;
const SB_FIRST_INO: usize = 0x54;
const SB_R_BLOCKS_HI: usize = 0x154;
const SB_FREE_BLOCKS_HI: usize = 0x158;
const SB_CHECKSUM_TYPE: usize = 0x175;
const SB_BACKUP_GROUPS: usize = 0x24c;
const SB_ORPHAN_FILE_INUM: usize = 0x280;
const SB_CHECKSUM: usize = 0x3fc;

const BG_FREE_BLOCKS_LO: usize = 0x0c;
const BG_FREE_INODES_LO: usize = 0x0e;
const BG_USED_DIRS_LO: usize = 0x10;
const BG_BLOCK_BITMAP_CSUM_LO: usize = 0x18;
const BG_INODE_BITMAP_CSUM_LO: usize = 0x1a;
const BG_FREE_BLOCKS_HI: usize = 0x2c;
const BG_FREE_INODES_HI: usize = 0x2e;
const BG_USED_DIRS_HI: usize = 0x30;
const BG_BLOCK_BITMAP_CSUM_HI: usize = 0x38;
const BG_INODE_BITMAP_CSUM_HI: usize = 0x3a;

const I_BLOCKS_LO: usize = 0x1c;
const I_FILE_ACL_LO: usize = 0x68;
const I_FILE_ACL_HI: usize = 0x76;
const I_CHECKSUM_LO: usize = 0x7c;
const I_CHECKSUM_HI: usize = 0x82;

const EXT4_ERROR_FS: u16 = 0x0002;
const EXT4_BG_INODE_UNINIT: u16 = 0x0001;
const EXT4_BG_BLOCK_UNINIT: u16 = 0x0002;

const COMPAT_HAS_JOURNAL: u32 = 0x0004;
const COMPAT_RESIZE_INODE: u32 = 0x0010;
const COMPAT_SPARSE_SUPER2: u32 = 0x0200;
const COMPAT_ORPHAN_FILE: u32 = 0x1000;

const INCOMPAT_FILETYPE: u32 = 0x0002;
const INCOMPAT_RECOVER: u32 = 0x0004;
const INCOMPAT_JOURNAL_DEV: u32 = 0x0008;
const INCOMPAT_EXTENTS: u32 = 0x0040;
const INCOMPAT_64BIT: u32 = 0x0080;
const INCOMPAT_CSUM_SEED: u32 = 0x2000;

const RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
const RO_COMPAT_GDT_CSUM: u32 = 0x0010;
const RO_COMPAT_DIR_NLINK: u32 = 0x0020;
const RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
const RO_COMPAT_ORPHAN_PRESENT: u32 = 0x10000;

const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_INDEX_FL: u32 = 0x0000_1000;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;

const RESIZE_INO: u32 = 7;
const ROOT_INO: u32 = 2;
const MAX_TREE_INODES: usize = 500_000;
const MAX_TREE_DEPTH: usize = 128;

fn put_le16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_le32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn u64_lo_hi(b: &[u8], lo: usize, hi: usize, wide: bool) -> u64 {
    let l = u64::from(le32(b, lo).unwrap_or(0));
    let h = if wide {
        u64::from(le32(b, hi).unwrap_or(0))
    } else {
        0
    };
    (h << 32) | l
}

fn u32_lo_hi(b: &[u8], lo: usize, hi: usize, wide: bool) -> u32 {
    let l = u32::from(le16(b, lo).unwrap_or(0));
    let h = if wide && b.len() >= hi + 2 {
        u32::from(le16(b, hi).unwrap_or(0))
    } else {
        0
    };
    (h << 16) | l
}

fn put_u32_lo_hi(b: &mut [u8], lo: usize, hi: usize, wide: bool, val: u32) {
    put_le16(b, lo, val as u16);
    if wide && b.len() >= hi + 2 {
        put_le16(b, hi, (val >> 16) as u16);
    }
}

fn fs_name(compat: u32, incompat: u32) -> &'static str {
    if incompat & (INCOMPAT_EXTENTS | INCOMPAT_64BIT) != 0 {
        "ext4"
    } else if compat & COMPAT_HAS_JOURNAL != 0 {
        "ext3"
    } else {
        "ext2"
    }
}

fn sb_csum_ok(raw: &[u8]) -> bool {
    let ro = le32(raw, RO_COMPAT).unwrap_or(0);
    if ro & RO_COMPAT_METADATA_CSUM == 0 {
        return true;
    }
    let stored = le32(raw, SB_CHECKSUM).unwrap_or(0);
    let calc = kernel_crc32c(u32::MAX, &raw[..SB_CHECKSUM]);
    stored == calc
}

fn update_sb_csum(raw: &mut [u8]) {
    let ro = le32(raw, RO_COMPAT).unwrap_or(0);
    if ro & RO_COMPAT_METADATA_CSUM != 0 {
        let sum = kernel_crc32c(u32::MAX, &raw[..SB_CHECKSUM]);
        put_le32(raw, SB_CHECKSUM, sum);
    }
}

fn sb_seed(raw: &[u8]) -> u32 {
    let incompat = le32(raw, INCOMPAT).unwrap_or(0);
    if incompat & INCOMPAT_CSUM_SEED != 0 {
        le32(raw, CHECKSUM_SEED).unwrap_or(0)
    } else {
        let uuid = &raw[UUID..UUID + 16];
        kernel_crc32c(u32::MAX, uuid)
    }
}

fn has_backup_group(raw: &[u8], group: u64) -> bool {
    let compat = le32(raw, COMPAT).unwrap_or(0);
    let ro_compat = le32(raw, RO_COMPAT).unwrap_or(0);
    if compat & COMPAT_SPARSE_SUPER2 != 0 {
        let b0 = u64::from(le32(raw, SB_BACKUP_GROUPS).unwrap_or(0));
        let b1 = u64::from(le32(raw, SB_BACKUP_GROUPS + 4).unwrap_or(0));
        return group != 0 && (group == b0 || group == b1);
    }
    if group == 0 {
        return false;
    }
    ro_compat & RO_COMPAT_SPARSE_SUPER == 0
        || group == 1
        || [3u64, 5, 7].iter().any(|&base| {
            let mut n = group;
            while n > 1 && n.is_multiple_of(base) {
                n /= base;
            }
            n == 1
        })
}

fn sb_geometry_matches(a: &[u8], b: &[u8]) -> bool {
    let wide_a = le32(a, INCOMPAT).unwrap_or(0) & INCOMPAT_64BIT != 0;
    let wide_b = le32(b, INCOMPAT).unwrap_or(0) & INCOMPAT_64BIT != 0;
    le16(a, MAGIC) == le16(b, MAGIC)
        && le32(a, LOG_BLOCK_SIZE) == le32(b, LOG_BLOCK_SIZE)
        && u64_lo_hi(a, BLOCKS_LO, BLOCKS_HI, wide_a) == u64_lo_hi(b, BLOCKS_LO, BLOCKS_HI, wide_b)
        && le32(a, FIRST_DATA) == le32(b, FIRST_DATA)
        && le32(a, BLOCKS_PER_GROUP) == le32(b, BLOCKS_PER_GROUP)
        && le32(a, INODES) == le32(b, INODES)
        && le32(a, INODES_PER_GROUP) == le32(b, INODES_PER_GROUP)
        && le16(a, INODE_SIZE) == le16(b, INODE_SIZE)
        && le16(a, DESC_SIZE) == le16(b, DESC_SIZE)
        && a[UUID..UUID + 16] == b[UUID..UUID + 16]
        && le32(a, COMPAT) == le32(b, COMPAT)
        && (le32(a, INCOMPAT).unwrap_or(0) & !INCOMPAT_RECOVER)
            == (le32(b, INCOMPAT).unwrap_or(0) & !INCOMPAT_RECOVER)
        && (le32(a, RO_COMPAT).unwrap_or(0) & !RO_COMPAT_ORPHAN_PRESENT)
            == (le32(b, RO_COMPAT).unwrap_or(0) & !RO_COMPAT_ORPHAN_PRESENT)
}

fn find_valid_backup(reader: &BlockReader) -> Option<(u64, u64, Vec<u8>)> {
    let mut b = vec![0u8; SUPER_SIZE];
    for log in 0..=6u32 {
        let size = 1024u64 << log;
        let first = u64::from(log == 0);
        for group in BACKUP_PROBE_GROUPS {
            let Some(at) = (group * 8 * size + first).checked_mul(size) else {
                continue;
            };
            if at
                .checked_add(SUPER_SIZE as u64)
                .is_none_or(|e| e > reader.length)
            {
                continue;
            }
            if reader.read_shared(at, &mut b).is_err() {
                continue;
            }
            if let Ok(fs) = crate::fs_ext::superblock::Superblock::parse(&b, reader.length)
                && u64::from(le16(&b, BLOCK_GROUP_NR).unwrap_or(u16::MAX)) == group
                && u64::from(fs.block_size) == size
                && u64::from(fs.blocks_per_group) == 8 * size
                && sb_csum_ok(&b)
            {
                return Some((group, at, b));
            }
        }
    }
    None
}

fn compute_gd_csum(sb_raw: &[u8], seed: u32, group_nr: u64, gd: &[u8]) -> Option<u16> {
    let ro = le32(sb_raw, RO_COMPAT).unwrap_or(0);
    let incompat = le32(sb_raw, INCOMPAT).unwrap_or(0);
    let g = (group_nr as u32).to_le_bytes();
    if ro & RO_COMPAT_METADATA_CSUM != 0 {
        let mut sum = kernel_crc32c(seed, &g);
        sum = kernel_crc32c(sum, &gd[..BG_CHECKSUM]);
        sum = kernel_crc32c(sum, &[0, 0]);
        if gd.len() > BG_CHECKSUM + 2 {
            sum = kernel_crc32c(sum, &gd[BG_CHECKSUM + 2..]);
        }
        Some((sum & 0xffff) as u16)
    } else if ro & RO_COMPAT_GDT_CSUM != 0 {
        let mut sum = kernel_crc16(u16::MAX, &sb_raw[UUID..UUID + 16]);
        sum = kernel_crc16(sum, &g);
        sum = kernel_crc16(sum, &gd[..BG_CHECKSUM]);
        if incompat & INCOMPAT_64BIT != 0 && gd.len() > BG_CHECKSUM + 2 {
            sum = kernel_crc16(sum, &gd[BG_CHECKSUM + 2..]);
        }
        Some(sum)
    } else {
        None
    }
}

fn bitmap_csum(seed: u32, bitmap: &[u8], bits: u32) -> u32 {
    let bytes = bits.div_ceil(8) as usize;
    let take = bytes.min(bitmap.len());
    kernel_crc32c(seed, &bitmap[..take])
}

fn inode_csum_ok(seed: u32, ino: u32, inode: &[u8]) -> bool {
    let generation = le32(inode, I_GENERATION).unwrap_or(0);
    let stored_lo = le16(inode, I_CHECKSUM_LO).unwrap_or(0);
    let extra = if inode.len() > I_EXTRA_SIZE {
        usize::from(le16(inode, I_EXTRA_SIZE).unwrap_or(0))
    } else {
        0
    };
    let has_hi = inode.len() >= I_CHECKSUM_HI + 2 && I_CHECKSUM_HI + 2 <= I_EXTRA_SIZE + extra;
    let mut sum = kernel_crc32c(seed, &ino.to_le_bytes());
    sum = kernel_crc32c(sum, &generation.to_le_bytes());
    sum = kernel_crc32c(sum, &inode[..I_CHECKSUM_LO]);
    sum = kernel_crc32c(sum, &[0, 0]);
    if has_hi {
        sum = kernel_crc32c(sum, &inode[I_CHECKSUM_LO + 2..I_CHECKSUM_HI]);
        sum = kernel_crc32c(sum, &[0, 0]);
        sum = kernel_crc32c(sum, &inode[I_CHECKSUM_HI + 2..]);
        let stored =
            u32::from(stored_lo) | (u32::from(le16(inode, I_CHECKSUM_HI).unwrap_or(0)) << 16);
        sum == stored
    } else {
        sum = kernel_crc32c(sum, &inode[I_CHECKSUM_LO + 2..]);
        (sum & 0xffff) as u16 == stored_lo
    }
}

struct GroupDesc {
    number: u64,
    offset: u64,
    raw: Vec<u8>,
    block_bitmap: u64,
    inode_bitmap: u64,
    inode_table: u64,
    flags: u16,
    free_blocks: u32,
    free_inodes: u32,
    used_dirs: u32,
    checksum_bad: bool,
    location_bad: bool,
}

fn read_block(
    reader: &BlockReader,
    block_size: u64,
    block_count: u64,
    block: u64,
) -> Option<Vec<u8>> {
    if block == 0 || block >= block_count {
        return None;
    }
    let at = block.checked_mul(block_size)?;
    let mut buf = vec![0u8; block_size as usize];
    reader.read_shared(at, &mut buf).ok()?;
    Some(buf)
}

#[derive(Default)]
struct InodeBlocks {
    data: Vec<u64>,
    meta: Vec<u64>,
    out_of_range: bool,
    corrupt: bool,
}

fn collect_extent_blocks(
    reader: &BlockReader,
    block_size: u64,
    block_count: u64,
    node: &[u8],
    depth: u16,
    seen: &mut BTreeSet<u64>,
    out: &mut InodeBlocks,
) {
    if depth > 5 || le16(node, EH_MAGIC) != Some(0xf30a) || le16(node, EH_DEPTH) != Some(depth) {
        out.corrupt = true;
        return;
    }
    let count = usize::from(le16(node, EH_ENTRIES).unwrap_or(0));
    let cap = usize::from(le16(node, EH_MAX).unwrap_or(0));
    let Some(entries) = node.get(EH_BYTES..) else {
        out.corrupt = true;
        return;
    };
    if count > cap || cap == 0 || cap > entries.len() / EXTENT_BYTES {
        out.corrupt = true;
        return;
    }
    for e in entries.as_chunks::<EXTENT_BYTES>().0.iter().take(count) {
        if depth == 0 {
            let raw_len = le16(e, EE_LEN).unwrap_or(0);
            let len = u64::from(if raw_len > 32768 {
                raw_len - 32768
            } else {
                raw_len
            });
            let phys = (u64::from(le16(e, EE_HI).unwrap_or(0)) << 32)
                | u64::from(le32(e, EE_LO).unwrap_or(0));
            if len == 0 || phys == 0 || phys.checked_add(len).is_none_or(|end| end > block_count) {
                out.out_of_range = true;
                return;
            }
            for b in phys..phys + len {
                out.data.push(b);
            }
        } else {
            let child_blk = (u64::from(le16(e, EI_HI).unwrap_or(0)) << 32)
                | u64::from(le32(e, EI_LO).unwrap_or(0));
            if child_blk == 0 || child_blk >= block_count || !seen.insert(child_blk) {
                out.corrupt = true;
                return;
            }
            out.meta.push(child_blk);
            let Some(child) = read_block(reader, block_size, block_count, child_blk) else {
                out.corrupt = true;
                return;
            };
            collect_extent_blocks(
                reader,
                block_size,
                block_count,
                &child,
                depth - 1,
                seen,
                out,
            );
        }
    }
}

fn collect_indirect_blocks(
    reader: &BlockReader,
    block_size: u64,
    block_count: u64,
    ptr: u32,
    depth: u32,
    seen: &mut BTreeSet<u64>,
    out: &mut InodeBlocks,
) {
    if ptr == 0 {
        return;
    }
    let blk = u64::from(ptr);
    if blk >= block_count {
        out.out_of_range = true;
        return;
    }
    if depth == 0 {
        out.data.push(blk);
        return;
    }
    if !seen.insert(blk) {
        out.corrupt = true;
        return;
    }
    out.meta.push(blk);
    let Some(buf) = read_block(reader, block_size, block_count, blk) else {
        out.corrupt = true;
        return;
    };
    for chunk in buf.as_chunks::<4>().0 {
        let next = u32::from_le_bytes(*chunk);
        if next != 0 {
            collect_indirect_blocks(reader, block_size, block_count, next, depth - 1, seen, out);
        }
    }
}

fn collect_inode_blocks(
    reader: &BlockReader,
    block_size: u64,
    block_count: u64,
    inode: &[u8],
    is_symlink_fast: bool,
    wide_fs: bool,
) -> InodeBlocks {
    let mut out = InodeBlocks::default();
    let flags = le32(inode, I_FLAGS).unwrap_or(0);
    if flags & EXT4_INLINE_DATA_FL != 0 {
        return out;
    }
    let acl_lo = u64::from(le32(inode, I_FILE_ACL_LO).unwrap_or(0));
    let acl_hi = if wide_fs && inode.len() >= I_FILE_ACL_HI + 2 {
        u64::from(le16(inode, I_FILE_ACL_HI).unwrap_or(0))
    } else {
        0
    };
    let acl = (acl_hi << 32) | acl_lo;
    if acl != 0 {
        if acl >= block_count {
            out.out_of_range = true;
        } else {
            out.meta.push(acl);
        }
    }
    if is_symlink_fast {
        return out;
    }
    let root = &inode[I_BLOCK..I_BLOCK + 60];
    let mut seen = BTreeSet::new();
    if flags & EXT4_EXTENTS_FL != 0 {
        let depth = le16(root, EH_DEPTH).unwrap_or(u16::MAX);
        collect_extent_blocks(
            reader,
            block_size,
            block_count,
            root,
            depth,
            &mut seen,
            &mut out,
        );
    } else {
        for slot in 0..15 {
            let ptr = le32(root, slot * 4).unwrap_or(0);
            let depth = slot.saturating_sub(11) as u32;
            collect_indirect_blocks(
                reader,
                block_size,
                block_count,
                ptr,
                depth,
                &mut seen,
                &mut out,
            );
        }
    }
    out
}

/// Walk directory data block(s) returning `(inode, file_type, name_bytes)`.
fn parse_dir_block(
    block: &[u8],
    is_htree_root: bool,
    metadata_csum: bool,
    filetype: bool,
) -> Option<Vec<(u32, u8, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut limit = block.len();
    if metadata_csum && block.len() >= 12 {
        let tail = block.len() - 12;
        if block[tail..tail + 4] == [0, 0, 0, 0]
            && block[tail + 4..tail + 6] == 12u16.to_le_bytes()
            && block[tail + 7] == 0xde
        {
            limit = tail;
        }
    }
    let mut pos = 0usize;
    while pos + 8 <= limit {
        let ino = le32(block, pos + DE_INODE)?;
        let rec_len = usize::from(le16(block, pos + DE_RECORD)?);
        let name_len = usize::from(block[pos + DE_NAME_LEN]);
        let ftype = if filetype {
            block[pos + DE_FILE_TYPE]
        } else {
            0
        };
        if rec_len < 8 || rec_len % 4 != 0 || pos + rec_len > limit {
            return None;
        }
        // Skip HTree fake tail / index entries.
        if is_htree_root && pos == 24 {
            return Some(out);
        }
        if ftype != 0xde && ino != 0 && name_len > 0 && 8 + name_len <= rec_len {
            let name = block[pos + DE_NAME..pos + DE_NAME + name_len].to_vec();
            out.push((ino, ftype, name));
        }
        pos += rec_len;
    }
    let _ = dirent::escaped;
    Some(out)
}

fn check_jbd2(
    reader: &BlockReader,
    sb_raw: &[u8],
    block_size: u64,
    block_count: u64,
    j_blocks: &[u64],
    issues: &mut Vec<CheckIssue>,
) -> bool {
    let incompat = le32(sb_raw, INCOMPAT).unwrap_or(0);
    let mut dirty = false;
    if incompat & INCOMPAT_RECOVER != 0 {
        dirty = true;
        issues.push(CheckIssue::error(
            "EXT_JOURNAL_DIRTY",
            false,
            "superblock incompat NEEDS_RECOVERY",
            "Ext3/Ext4 filesystem requires JBD2 journal recovery before safe offline repair.",
        ));
    }
    if let Some(&first_jblk) = j_blocks.first()
        && let Some(jsb) = read_block(reader, block_size, block_count, first_jblk)
    {
        if be32_opt(&jsb, 0) != Some(J_MAGIC) {
            dirty = true;
            issues.push(CheckIssue::error(
                "EXT_JOURNAL_CHECKSUM_BAD",
                false,
                format!("journal block {first_jblk}"),
                "JBD2 journal superblock is missing magic 0xc03b3998.",
            ));
            return dirty;
        }
        let j_incompat = be32_opt(&jsb, J_FEATURES).unwrap_or(0);
        let j_start = be32_opt(&jsb, J_START).unwrap_or(0);
        if j_incompat & 16 != 0 {
            // CSUM_V3 journal superblock checksum at offset 252 (with zeroed field, seed = !0).
            let stored = be32_opt(&jsb, J_SUPER_CSUM).unwrap_or(0);
            let mut copy = jsb[..1024.min(jsb.len())].to_vec();
            if copy.len() >= J_SUPER_CSUM + 4 {
                copy[J_SUPER_CSUM..J_SUPER_CSUM + 4].fill(0);
                let calc = kernel_crc32c(u32::MAX, &copy);
                if calc != stored {
                    dirty = true;
                    issues.push(CheckIssue::error(
                        "EXT_JOURNAL_CHECKSUM_BAD",
                        false,
                        format!("journal block {first_jblk}"),
                        format!(
                            "JBD2 journal superblock CRC32C mismatch (stored {stored:#010x}, computed {calc:#010x})."
                        ),
                    ));
                }
            }
        }
        if j_start != 0 && !dirty {
            dirty = true;
            issues.push(CheckIssue::error(
                "EXT_JOURNAL_DIRTY",
                false,
                format!("journal block {first_jblk}"),
                format!(
                    "JBD2 journal has active transactions starting at journal block {j_start}."
                ),
            ));
        }
    }
    dirty
}

fn be32_opt(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*b.get(off..)?.first_chunk()?))
}

fn read_inode_bytes(
    reader: &BlockReader,
    gds: &[GroupDesc],
    inodes_per_group: u32,
    inode_size: u16,
    block_size: u64,
    block_count: u64,
    ino: u32,
) -> Option<Vec<u8>> {
    if ino == 0 {
        return None;
    }
    let idx = ino - 1;
    let grp = (idx / inodes_per_group) as usize;
    let local = idx % inodes_per_group;
    let gd = gds.get(grp)?;
    if gd.location_bad {
        return None;
    }
    let off = gd
        .inode_table
        .checked_mul(block_size)?
        .checked_add(u64::from(local).checked_mul(u64::from(inode_size))?)?;
    if off
        .checked_add(u64::from(inode_size))
        .is_none_or(|e| e > block_count.saturating_mul(block_size))
    {
        return None;
    }
    let mut buf = vec![0u8; usize::from(inode_size)];
    reader.read_shared(off, &mut buf).ok()?;
    Some(buf)
}

fn test_bit(bitmap: &[u8], idx: u64) -> bool {
    bitmap
        .get((idx / 8) as usize)
        .is_some_and(|b| b & (1 << (idx % 8)) != 0)
}

fn clear_bit(bitmap: &mut [u8], idx: u64) {
    if let Some(byte) = bitmap.get_mut((idx / 8) as usize) {
        *byte &= !(1 << (idx % 8));
    }
}

/// Check an Ext2/3/4 filesystem and plan safe offline repairs when eligible.
pub(crate) fn check(reader: &BlockReader) -> FsCheckOutcome {
    let mut issues = Vec::new();
    let mut patches = Vec::new();
    let mut warnings = Vec::new();

    if reader.length < SUPER_OFFSET + SUPER_SIZE as u64 {
        return FsCheckOutcome {
            filesystem: "ext".into(),
            repair_supported: true,
            issues: vec![CheckIssue::error(
                "EXT_TRUNCATED",
                false,
                "offset 0",
                "Source is smaller than the primary Ext superblock.",
            )],
            patches,
            warnings,
            partition_table: None,
        };
    }

    let mut primary_raw = vec![0u8; SUPER_SIZE];
    if reader.read_shared(SUPER_OFFSET, &mut primary_raw).is_err() {
        return FsCheckOutcome {
            filesystem: "ext".into(),
            repair_supported: true,
            issues: vec![CheckIssue::error(
                "EXT_SB_UNREADABLE",
                false,
                "offset 1024",
                "Primary Ext superblock could not be read.",
            )],
            patches,
            warnings,
            partition_table: None,
        };
    }

    let primary_parsed =
        crate::fs_ext::superblock::Superblock::parse(&primary_raw, reader.length).ok();
    let primary_csum_valid = primary_parsed.is_some() && sb_csum_ok(&primary_raw);

    let mut primary_restored_from_backup = false;
    let sb_raw: Vec<u8> = if primary_parsed.is_some() && primary_csum_valid {
        primary_raw.clone()
    } else if primary_parsed.is_some() && !primary_csum_valid {
        // Geometry parses cleanly, only s_checksum is wrong. Check if a backup exists to confirm.
        if let Some((grp, _at, backup_raw)) = find_valid_backup(reader)
            && sb_geometry_matches(&primary_raw, &backup_raw)
        {
            let mut fixed = primary_raw.clone();
            update_sb_csum(&mut fixed);
            issues.push(CheckIssue::error(
                "EXT_SB_CHECKSUM_BAD",
                true,
                "offset 1024 (s_checksum)",
                format!(
                    "Primary superblock CRC32C checksum failed, though geometry matches backup in group {grp}."
                ),
            ));
            patches.push(RepairPatch {
                offset: SUPER_OFFSET,
                bytes: fixed.clone(),
                code: "EXT_REPAIR_SB_CSUM".into(),
                location: "offset 1024".into(),
                detail: "Recomputed primary superblock s_checksum CRC32C.".into(),
            });
            fixed
        } else {
            let mut fixed = primary_raw.clone();
            update_sb_csum(&mut fixed);
            issues.push(CheckIssue::error(
                "EXT_SB_CHECKSUM_BAD",
                true,
                "offset 1024 (s_checksum)",
                "Primary superblock CRC32C checksum failed.",
            ));
            patches.push(RepairPatch {
                offset: SUPER_OFFSET,
                bytes: fixed.clone(),
                code: "EXT_REPAIR_SB_CSUM".into(),
                location: "offset 1024".into(),
                detail: "Recomputed primary superblock s_checksum CRC32C.".into(),
            });
            fixed
        }
    } else if let Some((grp, _at, backup_raw)) = find_valid_backup(reader) {
        let mut restored = backup_raw.clone();
        put_le16(&mut restored, BLOCK_GROUP_NR, 0);
        update_sb_csum(&mut restored);
        issues.push(CheckIssue::error(
            "EXT_PRIMARY_SB_CORRUPT",
            true,
            "offset 1024",
            format!(
                "Primary Ext superblock is damaged; valid backup superblock found in group {grp}."
            ),
        ));
        patches.push(RepairPatch {
            offset: SUPER_OFFSET,
            bytes: restored.clone(),
            code: "EXT_RESTORE_PRIMARY_SB".into(),
            location: "offset 1024".into(),
            detail: format!("Restore primary superblock from valid backup in group {grp}."),
        });
        primary_restored_from_backup = true;
        restored
    } else {
        return FsCheckOutcome {
            filesystem: "ext".into(),
            repair_supported: true,
            issues: vec![CheckIssue::error(
                "EXT_PRIMARY_SB_CORRUPT",
                false,
                "offset 1024",
                "Primary Ext superblock is damaged and no valid backup superblock was found.",
            )],
            patches,
            warnings,
            partition_table: None,
        };
    };

    let Ok(fs) = crate::fs_ext::superblock::Superblock::parse(&sb_raw, reader.length) else {
        return FsCheckOutcome {
            filesystem: "ext".into(),
            repair_supported: true,
            issues: vec![CheckIssue::error(
                "EXT_SB_INVALID",
                false,
                "offset 1024",
                "Ext superblock geometry is inconsistent.",
            )],
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    };

    let compat = fs.compat;
    let incompat = fs.incompat;
    let ro_compat = fs.ro_compat;
    let fs_label = fs_name(compat, incompat).to_string();
    let block_size = u64::from(fs.block_size);
    let block_count = fs.block_count;
    let first_data_block = u64::from(fs.first_data_block);
    let blocks_per_group = u64::from(fs.blocks_per_group);
    let groups = fs.groups;
    let desc_size = usize::from(fs.descriptor_size);
    let inodes_count = fs.inodes;
    let inodes_per_group = fs.inodes_per_group;
    let inode_size = fs.inode_size;
    let wide = incompat & INCOMPAT_64BIT != 0;
    let has_meta_csum = ro_compat & RO_COMPAT_METADATA_CSUM != 0;
    let has_filetype = incompat & INCOMPAT_FILETYPE != 0;
    let has_dir_nlink = ro_compat & RO_COMPAT_DIR_NLINK != 0;
    let seed = sb_seed(&sb_raw);
    let first_ino = le32(&sb_raw, SB_FIRST_INO).unwrap_or(11).max(11);
    let sb_state = le16(&sb_raw, STATE).unwrap_or(1);

    if sb_state & EXT4_ERROR_FS != 0 {
        warnings.push("EXT_ERROR_FLAG: superblock s_state has EXT4_ERROR_FS set.".into());
    }
    if has_meta_csum && sb_raw[SB_CHECKSUM_TYPE] != 1 {
        issues.push(CheckIssue::error(
            "EXT_UNSUPPORTED_CSUM_TYPE",
            false,
            "superblock s_checksum_type",
            format!(
                "Unsupported metadata checksum type {}.",
                sb_raw[SB_CHECKSUM_TYPE]
            ),
        ));
        return FsCheckOutcome {
            filesystem: fs_label,
            repair_supported: false,
            issues,
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    }

    // Check backup superblocks when primary wasn't just restored.
    let mut bad_backup_groups = Vec::new();
    if !primary_restored_from_backup {
        for g in 1..groups {
            if !has_backup_group(&sb_raw, g) {
                continue;
            }
            let at = (g * blocks_per_group + first_data_block) * block_size;
            if at
                .checked_add(SUPER_SIZE as u64)
                .is_none_or(|e| e > reader.length)
            {
                continue;
            }
            let mut bkp = vec![0u8; SUPER_SIZE];
            if reader.read_shared(at, &mut bkp).is_err() {
                continue;
            }
            if !sb_geometry_matches(&sb_raw, &bkp) || !sb_csum_ok(&bkp) {
                bad_backup_groups.push((g, at));
                issues.push(CheckIssue::warn(
                    "EXT_BACKUP_SB_MISMATCH",
                    true,
                    format!("backup superblock group {g} @ {at}"),
                    format!(
                        "Backup superblock in group {g} disagrees with primary or fails checksum."
                    ),
                ));
            }
        }
    }

    // Unsupported advanced features for deep bitmap mutation.
    let deep_repair_supported = !(fs.bigalloc
        || fs.meta_bg
        || fs.external_journal
        || fs.inline_data
        || fs.encrypt
        || incompat & INCOMPAT_JOURNAL_DEV != 0);
    if !deep_repair_supported {
        warnings.push(
            "Deep bitmap check/repair skipped due to unsupported Ext feature (bigalloc/meta_bg/external_journal/inline_data/encrypt)."
                .into(),
        );
        return FsCheckOutcome {
            filesystem: fs_label,
            repair_supported: !patches.is_empty(),
            issues,
            patches,
            warnings,
            partition_table: None,
        };
    }

    // Read BGDT.
    let primary_gdt_block = first_data_block + 1;
    let gdt_bytes = groups.saturating_mul(desc_size as u64);
    let gdt_blocks = gdt_bytes.div_ceil(block_size);
    let reserved_gdt = u64::from(fs.reserved_gdt);
    let mut gds = Vec::with_capacity(groups as usize);
    let mut bgdt_unsafe = false;
    let mut bgdt_csum_bad_groups = Vec::new();
    let table_blocks_per_group =
        (u64::from(inodes_per_group) * u64::from(inode_size)).div_ceil(block_size);

    for g in 0..groups {
        let offset = primary_gdt_block * block_size + g * desc_size as u64;
        let mut raw = vec![0u8; desc_size];
        if reader.read_shared(offset, &mut raw).is_err() {
            bgdt_unsafe = true;
            issues.push(CheckIssue::error(
                "EXT_BGDT_CORRUPT",
                false,
                format!("group {g} descriptor @ {offset}"),
                "Group descriptor could not be read.",
            ));
            continue;
        }
        let bb = u64_lo_hi(&raw, BG_BLOCK_BITMAP, BG_BLOCK_BITMAP + BG_HIGH_DELTA, wide);
        let ib = u64_lo_hi(&raw, BG_INODE_BITMAP, BG_INODE_BITMAP + BG_HIGH_DELTA, wide);
        let it = u64_lo_hi(&raw, BG_INODE_TABLE, BG_INODE_TABLE + BG_HIGH_DELTA, wide);
        let flags = le16(&raw, BG_FLAGS).unwrap_or(0);
        let free_blocks = u32_lo_hi(&raw, BG_FREE_BLOCKS_LO, BG_FREE_BLOCKS_HI, wide);
        let free_inodes = u32_lo_hi(&raw, BG_FREE_INODES_LO, BG_FREE_INODES_HI, wide);
        let used_dirs = u32_lo_hi(&raw, BG_USED_DIRS_LO, BG_USED_DIRS_HI, wide);
        let location_bad = bb == 0
            || bb >= block_count
            || ib == 0
            || ib >= block_count
            || it == 0
            || it
                .checked_add(table_blocks_per_group)
                .is_none_or(|e| e > block_count);
        let stored_csum = le16(&raw, BG_CHECKSUM).unwrap_or(0);
        let checksum_bad =
            compute_gd_csum(&sb_raw, seed, g, &raw).is_some_and(|expected| expected != stored_csum);
        if location_bad {
            bgdt_unsafe = true;
            issues.push(CheckIssue::error(
                "EXT_BGDT_CORRUPT",
                false,
                format!("group {g} descriptor @ {offset}"),
                "Group descriptor metadata block pointers are out of bounds.",
            ));
        } else if checksum_bad {
            bgdt_csum_bad_groups.push(g);
            issues.push(CheckIssue::error(
                "EXT_BGDT_CHECKSUM_BAD",
                true,
                format!("group {g} descriptor @ {offset}"),
                format!("Group {g} descriptor checksum failed validation."),
            ));
        }
        gds.push(GroupDesc {
            number: g,
            offset,
            raw,
            block_bitmap: bb,
            inode_bitmap: ib,
            inode_table: it,
            flags,
            free_blocks,
            free_inodes,
            used_dirs,
            checksum_bad,
            location_bad,
        });
    }

    if bgdt_unsafe {
        return FsCheckOutcome {
            filesystem: fs_label,
            repair_supported: true,
            issues,
            patches: Vec::new(),
            warnings,
            partition_table: None,
        };
    }

    // Read all block and inode bitmaps into memory.
    let mut bmaps: Vec<Vec<u8>> = Vec::with_capacity(gds.len());
    let mut imaps: Vec<Vec<u8>> = Vec::with_capacity(gds.len());
    let mut bmap_csum_bad = vec![false; gds.len()];
    let mut imap_csum_bad = vec![false; gds.len()];

    for (idx, gd) in gds.iter().enumerate() {
        let bm = if gd.flags & EXT4_BG_BLOCK_UNINIT != 0 {
            vec![0u8; block_size as usize]
        } else {
            let Some(b) = read_block(reader, block_size, block_count, gd.block_bitmap) else {
                issues.push(CheckIssue::error(
                    "EXT_BITMAP_UNREADABLE",
                    false,
                    format!("group {} block bitmap {}", gd.number, gd.block_bitmap),
                    "Block bitmap could not be read.",
                ));
                return FsCheckOutcome {
                    filesystem: fs_label,
                    repair_supported: true,
                    issues,
                    patches: Vec::new(),
                    warnings,
                    partition_table: None,
                };
            };
            let _grp_bits = (block_count - (first_data_block + gd.number * blocks_per_group))
                .min(blocks_per_group) as u32;
            if has_meta_csum {
                let expected = bitmap_csum(seed, &b, blocks_per_group as u32);
                let stored = u32_lo_hi(
                    &gd.raw,
                    BG_BLOCK_BITMAP_CSUM_LO,
                    BG_BLOCK_BITMAP_CSUM_HI,
                    wide && desc_size >= 64,
                );
                let mask = if wide && desc_size >= 64 {
                    u32::MAX
                } else {
                    0xffff
                };
                if (expected & mask) != (stored & mask) {
                    bmap_csum_bad[idx] = true;
                    issues.push(CheckIssue::error(
                        "EXT_BITMAP_CHECKSUM_BAD",
                        true,
                        format!("group {} block bitmap", gd.number),
                        format!("Group {} block bitmap checksum mismatch.", gd.number),
                    ));
                }
            }
            b
        };
        bmaps.push(bm);

        let im = if gd.flags & EXT4_BG_INODE_UNINIT != 0 {
            vec![0u8; block_size as usize]
        } else {
            let Some(b) = read_block(reader, block_size, block_count, gd.inode_bitmap) else {
                issues.push(CheckIssue::error(
                    "EXT_BITMAP_UNREADABLE",
                    false,
                    format!("group {} inode bitmap {}", gd.number, gd.inode_bitmap),
                    "Inode bitmap could not be read.",
                ));
                return FsCheckOutcome {
                    filesystem: fs_label,
                    repair_supported: true,
                    issues,
                    patches: Vec::new(),
                    warnings,
                    partition_table: None,
                };
            };
            if has_meta_csum {
                let expected = bitmap_csum(seed, &b, inodes_per_group);
                let stored = u32_lo_hi(
                    &gd.raw,
                    BG_INODE_BITMAP_CSUM_LO,
                    BG_INODE_BITMAP_CSUM_HI,
                    wide && desc_size >= 64,
                );
                let mask = if wide && desc_size >= 64 {
                    u32::MAX
                } else {
                    0xffff
                };
                if (expected & mask) != (stored & mask) {
                    imap_csum_bad[idx] = true;
                    issues.push(CheckIssue::error(
                        "EXT_BITMAP_CHECKSUM_BAD",
                        true,
                        format!("group {} inode bitmap", gd.number),
                        format!("Group {} inode bitmap checksum mismatch.", gd.number),
                    ));
                }
            }
            b
        };
        imaps.push(im);
    }

    let is_block_alloc = |blk: u64, bmaps: &[Vec<u8>]| -> bool {
        let Some(rel) = blk.checked_sub(first_data_block) else {
            return false;
        };
        let grp = (rel / blocks_per_group) as usize;
        let bit = rel % blocks_per_group;
        bmaps.get(grp).is_some_and(|bm| test_bit(bm, bit))
    };

    let is_inode_alloc = |ino: u32, imaps: &[Vec<u8>]| -> bool {
        if ino == 0 || ino > inodes_count {
            return false;
        }
        let idx = ino - 1;
        let grp = (idx / inodes_per_group) as usize;
        let bit = u64::from(idx % inodes_per_group);
        imaps.get(grp).is_some_and(|im| test_bit(im, bit))
    };

    // Mark fixed metadata blocks owned by filesystem layout.
    let mut metadata_blocks: BTreeSet<u64> = BTreeSet::new();
    for g in 0..groups {
        let g_start = first_data_block + g * blocks_per_group;
        if g == 0 || has_backup_group(&sb_raw, g) {
            metadata_blocks.insert(g_start);
            for b in 0..gdt_blocks.saturating_add(reserved_gdt) {
                let blk = g_start + 1 + b;
                if blk < block_count {
                    metadata_blocks.insert(blk);
                }
            }
        }
        let gd = &gds[g as usize];
        metadata_blocks.insert(gd.block_bitmap);
        metadata_blocks.insert(gd.inode_bitmap);
        for t in 0..table_blocks_per_group {
            metadata_blocks.insert(gd.inode_table + t);
        }
    }

    let mut block_owner: HashMap<u64, u32> = HashMap::new();
    let mut unsafe_tree = false;
    let mut crosslinked_blocks = BTreeSet::new();
    let mut unalloc_ref_blocks = BTreeSet::new();
    let mut unalloc_ref_inodes = BTreeSet::new();
    let mut bad_inode_csums = Vec::new();
    let mut dir_dot_errors = Vec::new();

    let mut claim_block = |blk: u64,
                           owner_ino: u32,
                           allow_meta_overlap: bool,
                           issues: &mut Vec<CheckIssue>,
                           unsafe_tree: &mut bool| {
        if blk < first_data_block || blk >= block_count {
            *unsafe_tree = true;
            issues.push(CheckIssue::error(
                "EXT_BLOCK_OUT_OF_RANGE",
                false,
                format!("inode {owner_ino} block {blk}"),
                format!("Inode {owner_ino} references out-of-range block {blk}."),
            ));
            return;
        }
        if !is_block_alloc(blk, &bmaps) && unalloc_ref_blocks.insert(blk) {
            *unsafe_tree = true;
            issues.push(CheckIssue::error(
                "EXT_UNALLOCATED_REFERENCED_BLOCK",
                false,
                format!("inode {owner_ino} block {blk}"),
                format!("Inode {owner_ino} references block {blk} which is marked free in the block bitmap."),
            ));
        }
        if metadata_blocks.contains(&blk) {
            if !allow_meta_overlap && crosslinked_blocks.insert(blk) {
                *unsafe_tree = true;
                issues.push(CheckIssue::error(
                    "EXT_CROSSLINKED_BLOCK",
                    false,
                    format!("block {blk}"),
                    format!("Inode {owner_ino} references filesystem metadata block {blk}."),
                ));
            }
            return;
        }
        if let Some(&prev) = block_owner.get(&blk)
            && prev != owner_ino
            && crosslinked_blocks.insert(blk)
        {
            *unsafe_tree = true;
            issues.push(CheckIssue::error(
                "EXT_CROSSLINKED_BLOCK",
                false,
                format!("block {blk}"),
                format!("Block {blk} is cross-linked between inode {prev} and inode {owner_ino}."),
            ));
        } else {
            block_owner.entry(blk).or_insert(owner_ino);
        }
    };

    // Inspect system inodes (< first_ino, plus orphan_file_inum).
    let mut system_inodes: BTreeSet<u32> = BTreeSet::new();
    let journal_ino = if compat & COMPAT_HAS_JOURNAL != 0 {
        le32(&sb_raw, JOURNAL_INO).unwrap_or(0)
    } else {
        0
    };
    let orphan_file_ino = if compat & COMPAT_ORPHAN_FILE != 0 {
        le32(&sb_raw, SB_ORPHAN_FILE_INUM).unwrap_or(0)
    } else {
        0
    };
    if journal_ino != 0 {
        system_inodes.insert(journal_ino);
    }
    if orphan_file_ino != 0 {
        system_inodes.insert(orphan_file_ino);
    }
    if compat & COMPAT_RESIZE_INODE != 0 {
        system_inodes.insert(RESIZE_INO);
    }

    let mut journal_blocks = Vec::new();
    for &sino in &system_inodes {
        if !is_inode_alloc(sino, &imaps) {
            continue;
        }
        if let Some(raw_ino) = read_inode_bytes(
            reader,
            &gds,
            inodes_per_group,
            inode_size,
            block_size,
            block_count,
            sino,
        ) {
            if has_meta_csum && !inode_csum_ok(seed, sino, &raw_ino) {
                bad_inode_csums.push(sino);
                unsafe_tree = true;
                issues.push(CheckIssue::error(
                    "EXT_INODE_CHECKSUM_BAD",
                    false,
                    format!("inode {sino}"),
                    format!("System inode {sino} failed metadata CRC32C checksum validation."),
                ));
            }
            let collected =
                collect_inode_blocks(reader, block_size, block_count, &raw_ino, false, wide);
            if collected.corrupt || collected.out_of_range {
                unsafe_tree = true;
                issues.push(CheckIssue::error(
                    "EXT_INODE_MAP_CORRUPT",
                    false,
                    format!("inode {sino}"),
                    format!("System inode {sino} has a corrupt or out-of-range block map."),
                ));
            }
            let is_resize = sino == RESIZE_INO;
            for b in &collected.meta {
                claim_block(*b, sino, is_resize, &mut issues, &mut unsafe_tree);
            }
            for b in &collected.data {
                claim_block(*b, sino, is_resize, &mut issues, &mut unsafe_tree);
            }
            if sino == journal_ino {
                journal_blocks = collected.data;
            }
        }
    }

    // Check JBD2 journal state.
    let journal_dirty = if compat & COMPAT_HAS_JOURNAL != 0 {
        check_jbd2(
            reader,
            &sb_raw,
            block_size,
            block_count,
            &journal_blocks,
            &mut issues,
        )
    } else {
        false
    };
    if journal_dirty {
        unsafe_tree = true;
    }

    // Walk live directory tree starting from root inode 2.
    let mut visited_inodes: BTreeSet<u32> = BTreeSet::new();
    let mut dir_inodes: BTreeSet<u32> = BTreeSet::new();
    let mut observed_links: HashMap<u32, u32> = HashMap::new();
    let mut queue: VecDeque<(u32, u32, usize)> = VecDeque::new(); // (ino, parent_ino, depth)
    queue.push_back((ROOT_INO, ROOT_INO, 0));

    while let Some((ino, parent_ino, depth)) = queue.pop_front() {
        if depth > MAX_TREE_DEPTH || visited_inodes.len() >= MAX_TREE_INODES {
            unsafe_tree = true;
            issues.push(CheckIssue::error(
                "EXT_TREE_LIMIT",
                false,
                format!("inode {ino}"),
                "Directory tree traversal reached safety depth or inode limit.",
            ));
            break;
        }
        if !visited_inodes.insert(ino) {
            continue;
        }
        if !is_inode_alloc(ino, &imaps) {
            if unalloc_ref_inodes.insert(ino) {
                unsafe_tree = true;
                issues.push(CheckIssue::error(
                    "EXT_UNALLOCATED_REFERENCED_INODE",
                    false,
                    format!("inode {ino}"),
                    format!("Directory entry references unallocated inode {ino}."),
                ));
            }
            continue;
        }
        let Some(raw_ino) = read_inode_bytes(
            reader,
            &gds,
            inodes_per_group,
            inode_size,
            block_size,
            block_count,
            ino,
        ) else {
            unsafe_tree = true;
            issues.push(CheckIssue::error(
                "EXT_INODE_UNREADABLE",
                false,
                format!("inode {ino}"),
                format!("Inode {ino} could not be read."),
            ));
            continue;
        };
        if has_meta_csum && !inode_csum_ok(seed, ino, &raw_ino) {
            bad_inode_csums.push(ino);
            unsafe_tree = true;
            issues.push(CheckIssue::error(
                "EXT_INODE_CHECKSUM_BAD",
                false,
                format!("inode {ino}"),
                format!("Inode {ino} failed metadata CRC32C checksum validation."),
            ));
        }
        let mode = le16(&raw_ino, I_MODE).unwrap_or(0);
        let size = u64::from(le32(&raw_ino, I_SIZE_LO).unwrap_or(0))
            | if mode & 0xf000 == 0x8000 {
                u64::from(le32(&raw_ino, I_SIZE_HI).unwrap_or(0)) << 32
            } else {
                0
            };
        let i_blocks = le32(&raw_ino, I_BLOCKS_LO).unwrap_or(0);
        let is_fast_symlink = mode & 0xf000 == 0xa000 && size <= 60 && i_blocks == 0;
        let is_dir = mode & 0xf000 == 0x4000;
        let collected = collect_inode_blocks(
            reader,
            block_size,
            block_count,
            &raw_ino,
            is_fast_symlink,
            wide,
        );
        if collected.corrupt || collected.out_of_range {
            unsafe_tree = true;
            issues.push(CheckIssue::error(
                "EXT_INODE_MAP_CORRUPT",
                false,
                format!("inode {ino}"),
                format!("Inode {ino} has a corrupt or out-of-range block map."),
            ));
        }
        for b in &collected.meta {
            claim_block(*b, ino, false, &mut issues, &mut unsafe_tree);
        }
        for b in &collected.data {
            claim_block(*b, ino, false, &mut issues, &mut unsafe_tree);
        }
        if !is_dir {
            continue;
        }
        dir_inodes.insert(ino);
        let is_htree = le32(&raw_ino, I_FLAGS).unwrap_or(0) & EXT4_INDEX_FL != 0;
        let mut saw_dot = false;
        let mut saw_dotdot = false;
        for (bi, &blk) in collected.data.iter().enumerate() {
            let Some(buf) = read_block(reader, block_size, block_count, blk) else {
                continue;
            };
            let Some(entries) =
                parse_dir_block(&buf, is_htree && bi == 0, has_meta_csum, has_filetype)
            else {
                unsafe_tree = true;
                issues.push(CheckIssue::error(
                    "EXT_DIR_CORRUPT",
                    false,
                    format!("dir inode {ino} block {blk}"),
                    format!("Directory block {blk} of inode {ino} has corrupt entry bounds."),
                ));
                continue;
            };
            for (child_ino, ftype, name) in entries {
                if name == b"." {
                    saw_dot = true;
                    if child_ino != ino {
                        dir_dot_errors.push(ino);
                        unsafe_tree = true;
                        issues.push(CheckIssue::error(
                            "EXT_DIR_DOT_INVALID",
                            false,
                            format!("dir inode {ino}"),
                            format!("Directory inode {ino} '.' entry points to {child_ino} instead of {ino}."),
                        ));
                    }
                    *observed_links.entry(child_ino).or_insert(0) += 1;
                } else if name == b".." {
                    saw_dotdot = true;
                    if child_ino != parent_ino {
                        dir_dot_errors.push(ino);
                        unsafe_tree = true;
                        issues.push(CheckIssue::error(
                            "EXT_DIR_DOT_INVALID",
                            false,
                            format!("dir inode {ino}"),
                            format!("Directory inode {ino} '..' entry points to {child_ino} instead of {parent_ino}."),
                        ));
                    }
                    *observed_links.entry(child_ino).or_insert(0) += 1;
                } else {
                    *observed_links.entry(child_ino).or_insert(0) += 1;
                    if child_ino == 0 || child_ino > inodes_count {
                        unsafe_tree = true;
                        issues.push(CheckIssue::error(
                            "EXT_UNALLOCATED_REFERENCED_INODE",
                            false,
                            format!("dir inode {ino}"),
                            format!("Directory entry references out-of-range inode {child_ino}."),
                        ));
                        continue;
                    }
                    if ftype == 2 || !has_filetype {
                        queue.push_back((child_ino, ino, depth + 1));
                    } else if ftype != 0 {
                        // Also check non-directory child inodes (files, symlinks, specials) once.
                        queue.push_back((child_ino, ino, depth + 1));
                    }
                }
            }
        }
        if !saw_dot || !saw_dotdot {
            dir_dot_errors.push(ino);
            unsafe_tree = true;
            issues.push(CheckIssue::error(
                "EXT_DIR_DOT_INVALID",
                false,
                format!("dir inode {ino}"),
                format!("Directory inode {ino} is missing '.' or '..' entry."),
            ));
        }
    }

    // Check link counts on visited live inodes.
    for &ino in &visited_inodes {
        let Some(raw_ino) = read_inode_bytes(
            reader,
            &gds,
            inodes_per_group,
            inode_size,
            block_size,
            block_count,
            ino,
        ) else {
            continue;
        };
        let on_disk_links = le16(&raw_ino, I_LINKS).unwrap_or(0);
        let is_dir = dir_inodes.contains(&ino);
        let mut expected = observed_links.get(&ino).copied().unwrap_or(0);
        if ino == ROOT_INO {
            // Root is referenced by its own '.' and '..' (count == 2 + subdirs).
            // Already counted by walking root's '.' and '..' and children's '..'.
        }
        if is_dir && has_dir_nlink && on_disk_links == 1 && expected >= 65000 {
            continue;
        }
        if u32::from(on_disk_links) != expected {
            // Avoid spurious warning on HTree directories where '..' links inside index leaf blocks were skipped.
            let skip_htree = is_dir && le32(&raw_ino, I_FLAGS).unwrap_or(0) & EXT4_INDEX_FL != 0;
            if !skip_htree {
                let _ = &mut expected;
                issues.push(CheckIssue::warn(
                    "EXT_LINK_COUNT_MISMATCH",
                    false,
                    format!("inode {ino}"),
                    format!("Inode {ino} i_links_count is {on_disk_links}, but directory walk counted {expected}."),
                ));
            }
        }
    }

    // Collect orphan blocks and orphan inodes.
    let mut orphan_blocks: Vec<u64> = Vec::new();
    let mut orphan_inodes: Vec<u32> = Vec::new();

    for (gi, gd) in gds.iter().enumerate() {
        if gd.flags & EXT4_BG_BLOCK_UNINIT == 0 {
            let start = first_data_block + gd.number * blocks_per_group;
            let end = (start + blocks_per_group).min(block_count);
            for blk in start..end {
                let bit = blk - start;
                if test_bit(&bmaps[gi], bit)
                    && !metadata_blocks.contains(&blk)
                    && !block_owner.contains_key(&blk)
                {
                    orphan_blocks.push(blk);
                }
            }
        }
        if gd.flags & EXT4_BG_INODE_UNINIT == 0 {
            let base = gd.number as u32 * inodes_per_group + 1;
            let limit = (base + inodes_per_group).min(inodes_count + 1);
            for ino in base..limit {
                if ino < first_ino || system_inodes.contains(&ino) {
                    continue;
                }
                let bit = u64::from(ino - base);
                if test_bit(&imaps[gi], bit) && !visited_inodes.contains(&ino) {
                    orphan_inodes.push(ino);
                }
            }
        }
    }

    let can_reclaim_orphans = !unsafe_tree && !bgdt_unsafe;
    if !orphan_blocks.is_empty() {
        issues.push(CheckIssue::warn(
            "EXT_ORPHAN_BLOCKS",
            can_reclaim_orphans,
            format!("{} block(s)", orphan_blocks.len()),
            format!(
                "{} block(s) are marked allocated in the block bitmap but not referenced by any live or system inode (first: {}).",
                orphan_blocks.len(),
                orphan_blocks[0]
            ),
        ));
    }

    let mut reclaimable_inodes = Vec::new();
    if !orphan_inodes.is_empty() {
        let mut all_dead = true;
        for &ino in &orphan_inodes {
            let is_dead = read_inode_bytes(
                reader,
                &gds,
                inodes_per_group,
                inode_size,
                block_size,
                block_count,
                ino,
            )
            .is_some_and(|raw| {
                le16(&raw, I_MODE).unwrap_or(0) == 0 || le32(&raw, I_DTIME).unwrap_or(0) != 0
            });
            if is_dead {
                reclaimable_inodes.push(ino);
            } else {
                all_dead = false;
            }
        }
        let repairable = can_reclaim_orphans && all_dead;
        issues.push(CheckIssue::warn(
            "EXT_ORPHAN_INODES",
            repairable,
            format!("{} inode(s)", orphan_inodes.len()),
            format!(
                "{} inode(s) are marked allocated in the inode bitmap but unreachable from '/' (first: {}).",
                orphan_inodes.len(),
                orphan_inodes[0]
            ),
        ));
    }

    // Apply safe bitmap orphan reclamation in memory first, then recompute counts & checksums.
    let mut bmap_dirty = vec![false; gds.len()];
    let mut imap_dirty = vec![false; gds.len()];
    if can_reclaim_orphans {
        for &blk in &orphan_blocks {
            let rel = blk - first_data_block;
            let gi = (rel / blocks_per_group) as usize;
            let bit = rel % blocks_per_group;
            clear_bit(&mut bmaps[gi], bit);
            bmap_dirty[gi] = true;
        }
        if reclaimable_inodes.len() == orphan_inodes.len() {
            for &ino in &reclaimable_inodes {
                let idx = ino - 1;
                let gi = (idx / inodes_per_group) as usize;
                let bit = u64::from(idx % inodes_per_group);
                clear_bit(&mut imaps[gi], bit);
                imap_dirty[gi] = true;
            }
        }
    }

    // Recompute exact free block, free inode, and used dir counts per group.
    let mut total_free_blocks = 0u64;
    let mut total_free_inodes = 0u32;
    let mut sb_counts_bad = false;
    let mut gd_updates: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

    for (gi, gd) in gds.iter().enumerate() {
        let start = first_data_block + gd.number * blocks_per_group;
        let end = (start + blocks_per_group).min(block_count);
        let grp_blocks = end.saturating_sub(start);
        let free_b = if gd.flags & EXT4_BG_BLOCK_UNINIT != 0 {
            grp_blocks as u32
        } else {
            let mut free = 0u32;
            for bit in 0..grp_blocks {
                if !test_bit(&bmaps[gi], bit) {
                    free += 1;
                }
            }
            free
        };
        let free_i = if gd.flags & EXT4_BG_INODE_UNINIT != 0 {
            inodes_per_group
        } else {
            let mut free = 0u32;
            for bit in 0..u64::from(inodes_per_group) {
                if !test_bit(&imaps[gi], bit) {
                    free += 1;
                }
            }
            free
        };
        let dirs_in_group = dir_inodes
            .iter()
            .filter(|&&ino| ((ino - 1) / inodes_per_group) as usize == gi)
            .count() as u32;

        total_free_blocks += u64::from(free_b);
        total_free_inodes = total_free_inodes.saturating_add(free_i);

        let counts_mismatch =
            free_b != gd.free_blocks || free_i != gd.free_inodes || dirs_in_group != gd.used_dirs;
        if counts_mismatch {
            issues.push(CheckIssue::warn(
                "EXT_FREE_COUNT_MISMATCH",
                can_reclaim_orphans,
                format!("group {} descriptor", gd.number),
                format!(
                    "Group {} counts differ (free_blocks {}/{}, free_inodes {}/{}, used_dirs {}/{}).",
                    gd.number, gd.free_blocks, free_b, gd.free_inodes, free_i, gd.used_dirs, dirs_in_group
                ),
            ));
        }

        let need_gd_update = gd.checksum_bad
            || counts_mismatch
            || bmap_dirty[gi]
            || imap_dirty[gi]
            || bmap_csum_bad[gi]
            || imap_csum_bad[gi];
        if need_gd_update
            && (can_reclaim_orphans
                || (gd.checksum_bad
                    && !counts_mismatch
                    && !bmap_csum_bad[gi]
                    && !imap_csum_bad[gi]))
        {
            let mut next_gd = gd.raw.clone();
            if can_reclaim_orphans {
                put_u32_lo_hi(
                    &mut next_gd,
                    BG_FREE_BLOCKS_LO,
                    BG_FREE_BLOCKS_HI,
                    wide,
                    free_b,
                );
                put_u32_lo_hi(
                    &mut next_gd,
                    BG_FREE_INODES_LO,
                    BG_FREE_INODES_HI,
                    wide,
                    free_i,
                );
                put_u32_lo_hi(
                    &mut next_gd,
                    BG_USED_DIRS_LO,
                    BG_USED_DIRS_HI,
                    wide,
                    dirs_in_group,
                );
                if has_meta_csum && gd.flags & EXT4_BG_BLOCK_UNINIT == 0 {
                    let csum = bitmap_csum(seed, &bmaps[gi], blocks_per_group as u32);
                    put_u32_lo_hi(
                        &mut next_gd,
                        BG_BLOCK_BITMAP_CSUM_LO,
                        BG_BLOCK_BITMAP_CSUM_HI,
                        wide && desc_size >= 64,
                        csum,
                    );
                }
                if has_meta_csum && gd.flags & EXT4_BG_INODE_UNINIT == 0 {
                    let csum = bitmap_csum(seed, &imaps[gi], inodes_per_group);
                    put_u32_lo_hi(
                        &mut next_gd,
                        BG_INODE_BITMAP_CSUM_LO,
                        BG_INODE_BITMAP_CSUM_HI,
                        wide && desc_size >= 64,
                        csum,
                    );
                }
            }
            if let Some(csum) = compute_gd_csum(&sb_raw, seed, gd.number, &next_gd) {
                put_le16(&mut next_gd, BG_CHECKSUM, csum);
            }
            gd_updates.insert(gi, next_gd);
        }
    }

    let sb_free_b = u64_lo_hi(&sb_raw, SB_FREE_BLOCKS_LO, SB_FREE_BLOCKS_HI, wide);
    let sb_free_i = le32(&sb_raw, SB_FREE_INODES).unwrap_or(0);
    if sb_free_b != total_free_blocks || sb_free_i != total_free_inodes {
        sb_counts_bad = true;
        issues.push(CheckIssue::warn(
            "EXT_FREE_COUNT_MISMATCH",
            can_reclaim_orphans,
            "superblock free counts",
            format!(
                "Superblock free counts differ (blocks {sb_free_b}/{total_free_blocks}, inodes {sb_free_i}/{total_free_inodes})."
            ),
        ));
    }

    let _ = (SB_R_BLOCKS_LO, SB_R_BLOCKS_HI);

    // Emit bitmap patches (only if safe).
    if can_reclaim_orphans {
        for (gi, gd) in gds.iter().enumerate() {
            if bmap_dirty[gi] {
                patches.push(RepairPatch {
                    offset: gd.block_bitmap * block_size,
                    bytes: bmaps[gi].clone(),
                    code: "EXT_RECLAIM_ORPHAN_BLOCKS".into(),
                    location: format!("group {} block bitmap {}", gd.number, gd.block_bitmap),
                    detail: format!(
                        "Cleared orphan allocated block bit(s) in group {}.",
                        gd.number
                    ),
                });
            }
            if imap_dirty[gi] {
                patches.push(RepairPatch {
                    offset: gd.inode_bitmap * block_size,
                    bytes: imaps[gi].clone(),
                    code: "EXT_RECLAIM_ORPHAN_INODES".into(),
                    location: format!("group {} inode bitmap {}", gd.number, gd.inode_bitmap),
                    detail: format!("Cleared dead orphan inode bit(s) in group {}.", gd.number),
                });
            }
        }
        // Update primary SB free counts + checksum if needed (and coalesce with existing SB patch).
        if sb_counts_bad {
            let mut next_sb = sb_raw.clone();
            put_le32(&mut next_sb, SB_FREE_BLOCKS_LO, total_free_blocks as u32);
            if wide {
                put_le32(
                    &mut next_sb,
                    SB_FREE_BLOCKS_HI,
                    (total_free_blocks >> 32) as u32,
                );
            }
            put_le32(&mut next_sb, SB_FREE_INODES, total_free_inodes);
            update_sb_csum(&mut next_sb);
            patches.retain(|p| p.offset != SUPER_OFFSET);
            patches.push(RepairPatch {
                offset: SUPER_OFFSET,
                bytes: next_sb,
                code: "EXT_FIX_SB_COUNTS".into(),
                location: "offset 1024".into(),
                detail: format!(
                    "Updated superblock free counts (blocks={total_free_blocks}, inodes={total_free_inodes}) and s_checksum."
                ),
            });
        }
    }

    // Emit BGDT patches.
    for (gi, next_gd) in gd_updates {
        let gd = &gds[gi];
        patches.push(RepairPatch {
            offset: gd.offset,
            bytes: next_gd,
            code: "EXT_REPAIR_BGDT".into(),
            location: format!("group {} descriptor", gd.number),
            detail: format!(
                "Updated group {} descriptor counts and metadata_csum.",
                gd.number
            ),
        });
    }

    // Refresh mismatched backup superblocks from repaired primary.
    if !bad_backup_groups.is_empty() && !unsafe_tree {
        let source_sb = patches
            .iter()
            .find(|p| p.offset == SUPER_OFFSET)
            .map(|p| p.bytes.clone())
            .unwrap_or_else(|| sb_raw.clone());
        for (g, at) in bad_backup_groups {
            let mut bkp = source_sb.clone();
            put_le16(&mut bkp, BLOCK_GROUP_NR, g as u16);
            update_sb_csum(&mut bkp);
            patches.push(RepairPatch {
                offset: at,
                bytes: bkp,
                code: "EXT_SYNC_BACKUP_SB".into(),
                location: format!("backup superblock group {g}"),
                detail: format!("Synchronized backup superblock in group {g} from primary."),
            });
        }
    }

    let _ = (bad_inode_csums, dir_dot_errors, bgdt_csum_bad_groups);

    FsCheckOutcome {
        filesystem: fs_label,
        repair_supported: true,
        issues,
        patches,
        warnings,
        partition_table: None,
    }
}
