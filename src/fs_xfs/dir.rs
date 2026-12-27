//! XFS directory v2/v3 parsing: shortform (local), single-block (`XD2B`/`XDB3`),
//! data blocks (`XD2D`/`XDD3`), leaf (`XD2L`/`XDL3`/`XD2N`/`XDN3`), node (`0xFEBE`/`0x3EBE`),
//! and freeindex (`XD2F`/`XDF3`).

use super::{
    Media, Superblock, be16, be32, be64, inode::Inode, invalid, layout as L, u8_at, verify_crc32c,
};
use crate::error::Result;

/// One decoded directory entry pointing to a child inode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DirEntry {
    pub ino: u64,
    pub name: String,
    pub ftype: Option<u8>,
}

/// True when `blk` starts with an XFS directory block/data magic (`XD2B`, `XDB3`, `XD2D`, `XDD3`).
pub(crate) fn is_data_block_magic(blk: &[u8]) -> bool {
    matches!(
        be32(blk, 0),
        Some(L::DIR2_BLOCK_MAGIC | L::DIR3_BLOCK_MAGIC | L::DIR2_DATA_MAGIC | L::DIR3_DATA_MAGIC)
    )
}

/// Check CRC32C on auxiliary directory blocks (leaf, node, freeindex).
/// Returns `Some((kind_name, crc_ok))` when recognized.
pub(crate) fn verify_aux_block(blk: &[u8], is_v5: bool) -> Option<(&'static str, bool)> {
    let magic32 = be32(blk, 0)?;
    match magic32 {
        L::DIR3_LEAF1_MAGIC => Some(("leaf1", !is_v5 || verify_crc32c(blk, 0x0C))),
        L::DIR3_LEAFN_MAGIC => Some(("leafn", !is_v5 || verify_crc32c(blk, 0x0C))),
        L::DIR2_LEAF1_MAGIC => Some(("leaf1", true)),
        L::DIR2_LEAFN_MAGIC => Some(("leafn", true)),
        L::DIR3_FREE_MAGIC => Some(("freeindex", !is_v5 || verify_crc32c(blk, 0x04))),
        L::DIR2_FREE_MAGIC => Some(("freeindex", true)),
        _ => match be16(blk, 8)? {
            L::DA3_NODE_MAGIC => Some(("node", !is_v5 || verify_crc32c(blk, 0x0C))),
            L::DA_NODE_MAGIC => Some(("node", true)),
            _ => None,
        },
    }
}

/// Extract the owner directory inode from a v3 directory data/single block header, if present.
pub(crate) fn block_owner_ino(blk: &[u8]) -> Option<u64> {
    match be32(blk, 0)? {
        L::DIR3_BLOCK_MAGIC | L::DIR3_DATA_MAGIC => be64(blk, L::DIR3_DATA_OWNER),
        _ => None,
    }
}

/// Parse an inline shortform directory stored inside a directory inode's data fork.
pub(crate) fn parse_shortform(fork: &[u8], has_ftype: bool) -> Result<(u64, Vec<DirEntry>)> {
    if fork.len() < 6 {
        return Err(invalid("shortform directory fork too short"));
    }
    let count4 = u8_at(fork, 0).ok_or_else(|| invalid("missing sf count"))?;
    let i8count = u8_at(fork, 1).ok_or_else(|| invalid("missing sf i8count"))?;
    let (count, is_i8) = if i8count != 0 {
        (usize::from(i8count), true)
    } else {
        (usize::from(count4), false)
    };
    let ino_len = if is_i8 { 8usize } else { 4usize };
    let parent = if is_i8 {
        if fork.len() < 10 {
            return Err(invalid("shortform directory parent truncated"));
        }
        be64(fork, 2).ok_or_else(|| invalid("bad sf parent"))?
    } else {
        u64::from(be32(fork, 2).ok_or_else(|| invalid("bad sf parent"))?)
    };
    let mut pos = 2 + ino_len;
    let mut entries = Vec::with_capacity(count.min(256));
    for _ in 0..count.min(L::MAX_DIR_ENTRIES) {
        if pos + 3 > fork.len() {
            break;
        }
        let namelen = usize::from(fork[pos]);
        pos += 3; // namelen (1) + offset hint (2)
        let name_end = match pos.checked_add(namelen) {
            Some(e) if e <= fork.len() => e,
            _ => break,
        };
        let name_bytes = &fork[pos..name_end];
        pos = name_end;
        let ftype = if has_ftype {
            let ft = match u8_at(fork, pos) {
                Some(v) => v,
                None => break,
            };
            pos += 1;
            Some(ft)
        } else {
            None
        };
        let ino = if is_i8 {
            match be64(fork, pos) {
                Some(v) => v,
                None => break,
            }
        } else {
            match be32(fork, pos) {
                Some(v) => u64::from(v),
                None => break,
            }
        };
        pos += ino_len;
        if namelen == 0 || ino == 0 {
            continue;
        }
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        if name == "." || name == ".." {
            continue;
        }
        entries.push(DirEntry { ino, name, ftype });
    }
    Ok((parent, entries))
}

/// Parse entries inside a directory single-block (`XD2B`/`XDB3`) or data block (`XD2D`/`XDD3`).
///
/// Returns `(entries, crc_ok, magic)`.
pub(crate) fn parse_data_block(
    blk: &[u8],
    has_ftype: bool,
    is_v5: bool,
) -> Result<(Vec<DirEntry>, bool, u32)> {
    let magic = be32(blk, 0).ok_or_else(|| invalid("directory block too short"))?;
    let (hdr_len, is_single, crc_ok) = match magic {
        L::DIR2_BLOCK_MAGIC => (L::DIR2_DATA_HDR_SIZE, true, true),
        L::DIR3_BLOCK_MAGIC => {
            if blk.len() < L::DIR3_DATA_HDR_SIZE {
                return Err(invalid("DIR3 single-block header truncated"));
            }
            (
                L::DIR3_DATA_HDR_SIZE,
                true,
                !is_v5 || verify_crc32c(blk, L::DIR3_DATA_CRC),
            )
        }
        L::DIR2_DATA_MAGIC => (L::DIR2_DATA_HDR_SIZE, false, true),
        L::DIR3_DATA_MAGIC => {
            if blk.len() < L::DIR3_DATA_HDR_SIZE {
                return Err(invalid("DIR3 data block header truncated"));
            }
            (
                L::DIR3_DATA_HDR_SIZE,
                false,
                !is_v5 || verify_crc32c(blk, L::DIR3_DATA_CRC),
            )
        }
        other => {
            return Err(invalid(format!(
                "unexpected XFS directory block magic {other:#010x}"
            )));
        }
    };
    if blk.len() < hdr_len {
        return Err(invalid("directory block smaller than header"));
    }
    let end = if is_single {
        // Tail holds (count: u32, stale: u32) at blk.len() - 8, preceded by count * 8 leaf entries.
        let tail_start = blk
            .len()
            .checked_sub(8)
            .ok_or_else(|| invalid("short dir block"))?;
        let leaf_count = usize::try_from(be32(blk, tail_start).unwrap_or(0)).unwrap_or(0);
        let leaf_bytes = leaf_count.saturating_mul(8);
        tail_start
            .checked_sub(leaf_bytes)
            .filter(|&e| e >= hdr_len)
            .unwrap_or(tail_start)
    } else {
        blk.len()
    };

    let mut pos = hdr_len;
    let mut entries = Vec::new();
    let ftype_len = usize::from(has_ftype);
    while pos + 8 <= end && entries.len() < L::MAX_DIR_ENTRIES {
        if be16(blk, pos) == Some(L::DIR2_FREE_TAG) {
            let skip = usize::from(be16(blk, pos + 2).unwrap_or(0));
            if skip < 8 || pos.saturating_add(skip) > end {
                break;
            }
            pos += skip;
            continue;
        }
        let ino = match be64(blk, pos) {
            Some(v) => v,
            None => break,
        };
        let namelen = match u8_at(blk, pos + 8) {
            Some(v) => usize::from(v),
            None => break,
        };
        // Entry size = 8 (ino) + 1 (namelen) + namelen + ftype_len + 2 (tag), rounded up to 8 bytes.
        let raw_len = 9usize
            .saturating_add(namelen)
            .saturating_add(ftype_len)
            .saturating_add(2);
        let aligned = raw_len.next_multiple_of(8);
        if aligned == 0 || pos.saturating_add(aligned) > end {
            break;
        }
        let name_slice = match blk.get(pos + 9..pos + 9 + namelen) {
            Some(s) => s,
            None => break,
        };
        let ftype = has_ftype
            .then(|| blk.get(pos + 9 + namelen).copied())
            .flatten();
        pos += aligned;
        if ino == 0 || namelen == 0 {
            continue;
        }
        let name = String::from_utf8_lossy(name_slice).into_owned();
        if name == "." || name == ".." {
            continue;
        }
        entries.push(DirEntry { ino, name, ftype });
    }
    Ok((entries, crc_ok, magic))
}

/// Read all entries from a directory inode (handles shortform, single-block, leaf, node, and B+tree).
pub(crate) fn read_dir(
    media: &mut impl Media,
    sb: &Superblock,
    inode: &Inode,
) -> (Vec<DirEntry>, Vec<String>) {
    let mut entries = Vec::new();
    let mut issues = Vec::new();
    if !inode.is_dir() {
        return (entries, issues);
    }
    match inode.format {
        L::DINODE_FMT_LOCAL => match parse_shortform(&inode.data_fork, sb.has_ftype()) {
            Ok((_parent, list)) => entries.extend(list),
            Err(e) => issues.push(format!("dir inode {}: {e}", inode.ino)),
        },
        L::DINODE_FMT_EXTENTS | L::DINODE_FMT_BTREE => {
            let (exts, ext_issues) = match inode.data_extents(media, sb) {
                Ok(v) => v,
                Err(e) => {
                    issues.push(format!("dir inode {}: {e}", inode.ino));
                    return (entries, issues);
                }
            };
            issues.extend(ext_issues);
            let Some(dir_blk_size) = sb.dir_block_size() else {
                issues.push(format!("dir inode {}: invalid dir block size", inode.ino));
                return (entries, issues);
            };
            let blocks_per_dirblk = (dir_blk_size / sb.blocksize).max(1) as u64;
            let fs_bs = u64::from(sb.blocksize);
            // Map logical directory blocks across potentially fragmented extents.
            let mut logical_map = std::collections::BTreeMap::<u64, u64>::new();
            for ext in exts {
                for i in 0..ext.blockcount {
                    let logical = ext.startoff.saturating_add(i);
                    let Some(fsbno) = ext.startblock.checked_add(i) else {
                        break;
                    };
                    if logical_map.len() < L::MAX_DIR_ENTRIES {
                        logical_map.insert(logical, fsbno);
                    }
                }
            }
            let dir_blks: Vec<u64> = logical_map
                .keys()
                .map(|l| l / blocks_per_dirblk)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            for dblk in dir_blks {
                let logical_byte = dblk.saturating_mul(blocks_per_dirblk).saturating_mul(fs_bs);
                let mut buf = vec![0u8; dir_blk_size as usize];
                let mut complete = true;
                for sub in 0..blocks_per_dirblk {
                    let logical = dblk * blocks_per_dirblk + sub;
                    let Some(&fsbno) = logical_map.get(&logical) else {
                        complete = false;
                        break;
                    };
                    let Some(byte_off) = sb.fsblock_to_byte(fsbno) else {
                        issues.push(format!(
                            "dir inode {}: block {fsbno} out of bounds",
                            inode.ino
                        ));
                        complete = false;
                        break;
                    };
                    let dst_off = (sub as usize) * (sb.blocksize as usize);
                    if let Err(e) =
                        media.read(byte_off, &mut buf[dst_off..dst_off + sb.blocksize as usize])
                    {
                        issues.push(format!(
                            "dir inode {}: read error at block {fsbno}: {e}",
                            inode.ino
                        ));
                        complete = false;
                        break;
                    }
                }
                if !complete {
                    continue;
                }
                if logical_byte < L::DIR2_LEAF_OFFSET_BYTES {
                    match parse_data_block(&buf, sb.has_ftype(), sb.is_v5()) {
                        Ok((list, crc_ok, _magic)) => {
                            if !crc_ok {
                                issues.push(format!(
                                    "dir inode {}: data block {dblk} failed v5 CRC32C",
                                    inode.ino
                                ));
                            }
                            for e in list {
                                if entries.len() < L::MAX_DIR_ENTRIES {
                                    entries.push(e);
                                }
                            }
                        }
                        Err(e) => {
                            issues.push(format!("dir inode {}: block {dblk}: {e}", inode.ino))
                        }
                    }
                } else if let Some((kind, crc_ok)) = verify_aux_block(&buf, sb.is_v5()) {
                    if !crc_ok {
                        issues.push(format!(
                            "dir inode {}: {kind} block {dblk} failed v5 CRC32C",
                            inode.ino
                        ));
                    }
                } else if logical_byte < L::DIR2_FREE_OFFSET_BYTES {
                    issues.push(format!(
                        "dir inode {}: unrecognized leaf/node block {dblk}",
                        inode.ino
                    ));
                }
            }
        }
        _ => {}
    }
    (entries, issues)
}
