//! XFS inode (`IN` v2/v3) parsing, MACB timestamps, 128-bit extents, BMAP/BMA3 B+trees,
//! and inline/external extended attributes.

use super::{Media, Superblock, be16, be32, be64, invalid, layout as L, u8_at, verify_crc32c};
use crate::error::Result;
use serde::Serialize;
use std::collections::BTreeSet;

/// One decoded 128-bit XFS extent (`xfs_bmbt_rec_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Extent {
    /// Logical file block offset (`br_startoff`).
    pub startoff: u64,
    /// Packed XFS `fsblock` (`br_startblock`).
    pub startblock: u64,
    /// Extent length in filesystem blocks (`br_blockcount`).
    pub blockcount: u64,
    /// True for unwritten/preallocated extents (`XFS_EXT_UNWRITTEN`).
    pub unwritten: bool,
}

impl Extent {
    /// Decode one big-endian 16-byte `xfs_bmbt_rec_t`.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let hi = be64(bytes, 0)?;
        let lo = be64(bytes, 8)?;
        let unwritten = (hi >> 63) != 0;
        let startoff = (hi >> 9) & ((1u64 << 54) - 1);
        let startblock = ((hi & 0x1FF) << 43) | (lo >> 21);
        let blockcount = lo & ((1u64 << 21) - 1);
        if blockcount == 0 {
            return None;
        }
        Some(Self {
            startoff,
            startblock,
            blockcount,
            unwritten,
        })
    }
}

/// One decoded extended attribute entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Xattr {
    /// Namespace prefix (`"user"`, `"trusted"`, `"security"`, `"parent"`, or `"xfs"`).
    pub namespace: &'static str,
    pub name: String,
    #[serde(skip)]
    pub value: Vec<u8>,
    pub value_len: usize,
}

impl Xattr {
    /// Full qualified name (e.g., `"user.comment"`).
    pub(crate) fn full_name(&self) -> String {
        format!("{}.{}", self.namespace, self.name)
    }
}

/// Decoded XFS disk inode (`xfs_dinode_t`).
#[derive(Clone, Debug)]
pub(crate) struct Inode {
    pub ino: u64,
    pub mode: u16,
    pub format: u8,
    pub aformat: u8,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    pub ctime: Option<i64>,
    pub crtime: Option<i64>,
    pub size: u64,
    pub nextents: u32,
    pub anextents: u16,
    pub forkoff: u8,
    pub generation: u32,
    pub next_unlinked: u32,
    pub self_ino: Option<u64>,
    pub crc_ok: Option<bool>,
    pub uuid_ok: bool,
    /// Raw data fork bytes.
    pub data_fork: Vec<u8>,
    /// Raw attribute fork bytes (empty when `di_forkoff == 0`).
    pub attr_fork: Vec<u8>,
}

fn decode_timestamp(buf: &[u8], off: usize, bigtime: bool) -> Option<i64> {
    if bigtime {
        let raw = be64(buf, off)?;
        let secs = i64::try_from(raw / 1_000_000_000).ok()?;
        secs.checked_sub(L::BIGTIME_EPOCH_OFFSET_SECS)
    } else {
        let secs = be32(buf, off)? as i32;
        Some(i64::from(secs))
    }
}

impl Inode {
    /// Core header size in bytes (100 for v1/v2, 176 for v3).
    pub(crate) fn core_size(version: u8) -> usize {
        if version >= 3 {
            L::INODE_CORE_V3
        } else {
            L::INODE_CORE_V2
        }
    }

    /// True when the inode is a regular file (`S_IFREG`).
    pub(crate) fn is_file(&self) -> bool {
        (self.mode & 0xF000) == 0x8000
    }

    /// True when the inode is a directory (`S_IFDIR`).
    pub(crate) fn is_dir(&self) -> bool {
        (self.mode & 0xF000) == 0x4000
    }

    /// True when the inode is a symbolic link (`S_IFLNK`).
    pub(crate) fn is_symlink(&self) -> bool {
        (self.mode & 0xF000) == 0xA000
    }

    /// Read and parse inode `ino` from `media`.
    pub(crate) fn read(media: &mut impl Media, sb: &Superblock, ino: u64) -> Result<Self> {
        let off = sb
            .inode_to_byte(ino)
            .ok_or_else(|| invalid(format!("inode {ino} is out of bounds")))?;
        let mut buf = vec![0u8; usize::from(sb.inodesize)];
        media.read(off, &mut buf)?;
        Self::parse(&buf, ino, Some(sb))
    }

    /// Parse an XFS inode slice (`sb.inodesize` bytes when `sb` is known, or a log core copy).
    pub(crate) fn parse(buf: &[u8], ino: u64, sb: Option<&Superblock>) -> Result<Self> {
        if buf.len() < L::INODE_CORE_V2 {
            return Err(invalid("buffer too short for XFS inode"));
        }
        if be16(buf, L::DI_MAGIC) != Some(L::INODE_MAGIC) {
            return Err(invalid(format!("inode {ino}: missing 'IN' magic")));
        }
        let version = u8_at(buf, L::DI_VERSION).ok_or_else(|| invalid("bad di_version"))?;
        if !(1..=3).contains(&version) {
            return Err(invalid(format!(
                "inode {ino}: unsupported inode version {version}"
            )));
        }
        let core = Self::core_size(version);
        if buf.len() < core {
            return Err(invalid(format!("inode {ino}: truncated v{version} core")));
        }
        let mode = be16(buf, L::DI_MODE).unwrap_or(0);
        let format = u8_at(buf, L::DI_FORMAT).unwrap_or(0);
        let aformat = u8_at(buf, L::DI_AFORMAT).unwrap_or(0);
        let nlink = if version == 1 {
            u32::from(be16(buf, L::DI_ONLINK).unwrap_or(0))
        } else {
            be32(buf, L::DI_NLINK).unwrap_or(0)
        };
        let flags2 = if version >= 3 {
            be64(buf, L::DI_FLAGS2).unwrap_or(0)
        } else {
            0
        };
        let bigtime = flags2 & L::DI_FLAGS2_BIGTIME != 0;
        let atime = decode_timestamp(buf, L::DI_ATIME, bigtime);
        let mtime = decode_timestamp(buf, L::DI_MTIME, bigtime);
        let ctime = decode_timestamp(buf, L::DI_CTIME, bigtime);
        let crtime = if version >= 3 {
            decode_timestamp(buf, L::DI_CRTIME, bigtime)
        } else {
            None
        };
        let self_ino = (version >= 3).then(|| be64(buf, L::DI_INO).unwrap_or(0));
        let crc_ok = if version >= 3 && sb.is_some_and(|s| buf.len() >= usize::from(s.inodesize)) {
            Some(verify_crc32c(buf, L::DI_CRC))
        } else {
            None
        };
        let uuid_ok = match (version >= 3, sb) {
            (true, Some(s)) if s.is_v5() => {
                buf.get(L::DI_UUID..L::DI_UUID + 16) == Some(s.metadata_uuid().as_slice())
            }
            _ => true,
        };
        let forkoff = u8_at(buf, L::DI_FORKOFF).unwrap_or(0);
        let rest = buf.len().saturating_sub(core);
        let (data_fork, attr_fork) = if forkoff != 0 {
            let data_len = usize::from(forkoff).saturating_mul(8);
            if data_len > rest {
                return Err(invalid(format!(
                    "inode {ino}: di_forkoff ({data_len}) exceeds available fork space ({rest})"
                )));
            }
            (
                buf[core..core + data_len].to_vec(),
                buf[core + data_len..].to_vec(),
            )
        } else {
            (buf[core..].to_vec(), Vec::new())
        };
        let nrext64 = version >= 3 && (flags2 & L::DI_FLAGS2_NREXT64 != 0);
        let nextents = if nrext64 {
            u32::try_from(be64(buf, L::DI_BIG_NEXTENTS).unwrap_or(0)).unwrap_or(u32::MAX)
        } else {
            be32(buf, L::DI_NEXTENTS).unwrap_or(0)
        };
        let anextents = if nrext64 {
            u16::try_from(be32(buf, L::DI_NEXTENTS).unwrap_or(0)).unwrap_or(u16::MAX)
        } else {
            be16(buf, L::DI_ANEXTENTS).unwrap_or(0)
        };
        let resolved_ino = if ino != 0 { ino } else { self_ino.unwrap_or(0) };
        Ok(Self {
            ino: resolved_ino,
            mode,
            format,
            aformat,
            uid: be32(buf, L::DI_UID).unwrap_or(0),
            gid: be32(buf, L::DI_GID).unwrap_or(0),
            nlink,
            atime,
            mtime,
            ctime,
            crtime,
            size: be64(buf, L::DI_SIZE).unwrap_or(0),
            nextents,
            anextents,
            forkoff,
            generation: be32(buf, L::DI_GEN).unwrap_or(0),
            next_unlinked: be32(buf, L::DI_NEXT_UNLINKED).unwrap_or(L::NULL_AGINO),
            self_ino,
            crc_ok,
            uuid_ok,
            data_fork,
            attr_fork,
        })
    }

    /// Decode all data-fork extents (handles both inline extent list and `BMAP`/`BMA3` B+tree).
    /// Also returns any v5 B+tree CRC32C / bounds issues encountered (useful for `check`).
    pub(crate) fn data_extents(
        &self,
        media: &mut impl Media,
        sb: &Superblock,
    ) -> Result<(Vec<Extent>, Vec<String>)> {
        read_fork_extents(
            media,
            sb,
            self.ino,
            self.format,
            self.nextents,
            &self.data_fork,
        )
    }

    /// Read inline local data bytes (used by shortform symlinks and shortform directories).
    pub(crate) fn local_data(&self) -> Result<&[u8]> {
        if self.format != L::DINODE_FMT_LOCAL {
            return Err(invalid("inode fork is not shortform/local"));
        }
        let len = usize::try_from(self.size).map_err(|_| invalid("local size overflow"))?;
        self.data_fork
            .get(..len)
            .ok_or_else(|| invalid("local data exceeds inode data fork"))
    }

    /// Read extended attributes from shortform (`local`) or leaf/btree attribute fork.
    pub(crate) fn xattrs(
        &self,
        media: &mut impl Media,
        sb: &Superblock,
    ) -> (Vec<Xattr>, Vec<String>) {
        let mut out = Vec::new();
        let mut issues = Vec::new();
        if self.forkoff == 0 || self.attr_fork.is_empty() {
            return (out, issues);
        }
        match self.aformat {
            L::DINODE_FMT_LOCAL => parse_shortform_xattrs(&self.attr_fork, &mut out),
            L::DINODE_FMT_EXTENTS | L::DINODE_FMT_BTREE => {
                let Ok((exts, ext_issues)) = read_fork_extents(
                    media,
                    sb,
                    self.ino,
                    self.aformat,
                    u32::from(self.anextents),
                    &self.attr_fork,
                ) else {
                    issues.push(format!("inode {}: failed to read xattr extents", self.ino));
                    return (out, issues);
                };
                issues.extend(ext_issues);
                let mut total_bytes = 0usize;
                for ext in exts {
                    for i in 0..ext.blockcount {
                        if out.len() >= L::MAX_XATTRS || total_bytes >= L::MAX_XATTR_BYTES {
                            break;
                        }
                        let Some(fsbno) = ext.startblock.checked_add(i) else {
                            break;
                        };
                        let Some(byte_off) = sb.fsblock_to_byte(fsbno) else {
                            break;
                        };
                        let mut blk = vec![0u8; sb.blocksize as usize];
                        if media.read(byte_off, &mut blk).is_err() {
                            issues.push(format!(
                                "inode {}: unreadable xattr block {fsbno}",
                                self.ino
                            ));
                            break;
                        }
                        parse_leaf_xattrs(
                            &blk,
                            sb,
                            self.ino,
                            &mut out,
                            &mut total_bytes,
                            &mut issues,
                        );
                    }
                }
            }
            _ => {}
        }
        (out, issues)
    }
}

fn read_fork_extents(
    media: &mut impl Media,
    sb: &Superblock,
    ino: u64,
    format: u8,
    expected_count: u32,
    fork: &[u8],
) -> Result<(Vec<Extent>, Vec<String>)> {
    let mut extents = Vec::new();
    let mut issues = Vec::new();
    match format {
        L::DINODE_FMT_EXTENTS => {
            let max_in_fork = fork.len() / L::BMBT_REC_SIZE;
            let count = usize::try_from(expected_count)
                .unwrap_or(max_in_fork)
                .min(L::MAX_EXTENTS);
            if count > max_in_fork {
                return Err(invalid(format!(
                    "inode {ino}: extent count {count} exceeds fork capacity {max_in_fork}"
                )));
            }
            for i in 0..count {
                let off = i * L::BMBT_REC_SIZE;
                let Some(slice) = fork.get(off..off + L::BMBT_REC_SIZE) else {
                    break;
                };
                if let Some(ext) = Extent::decode(slice) {
                    if !extent_in_bounds(sb, ext) {
                        issues.push(format!(
                            "inode {ino}: extent startblock {} count {} out of bounds",
                            ext.startblock, ext.blockcount
                        ));
                    }
                    extents.push(ext);
                } else {
                    issues.push(format!(
                        "inode {ino}: zero-length extent record at index {i}"
                    ));
                }
            }
        }
        L::DINODE_FMT_BTREE => {
            if fork.len() < 4 {
                return Err(invalid(format!("inode {ino}: truncated BMAP root header")));
            }
            let level = be16(fork, 0).unwrap_or(0);
            let numrecs = be16(fork, 2).unwrap_or(0);
            if level == 0 || level > L::MAX_BTREE_DEPTH {
                return Err(invalid(format!(
                    "inode {ino}: invalid BMAP root level {level}"
                )));
            }
            // Root block (`xfs_bmdr_block_t`): 4-byte header, 8-byte keys, 8-byte fsblock ptrs.
            let max_recs = (fork.len() - 4) / 16;
            let ptrs_off = 4 + max_recs * 8;
            let count = usize::from(numrecs).min(max_recs);
            let mut visited = BTreeSet::new();
            let mut stack = Vec::with_capacity(count);
            for i in 0..count {
                if let Some(child_fsbno) = be64(fork, ptrs_off + i * 8)
                    && child_fsbno != L::NULL_FSBLOCK
                {
                    stack.push((child_fsbno, level - 1));
                }
            }
            let expected_magic = if sb.is_v5() {
                L::BMAP_CRC_MAGIC
            } else {
                L::BMAP_MAGIC
            };
            let hdr_len = if sb.is_v5() {
                L::LBLOCK_HDR_V5
            } else {
                L::LBLOCK_HDR_V4
            };
            while let Some((fsbno, expect_lvl)) = stack.pop() {
                if !visited.insert(fsbno) || visited.len() > L::MAX_BTREE_NODES {
                    continue;
                }
                let Some(off) = sb.fsblock_to_byte(fsbno) else {
                    issues.push(format!(
                        "inode {ino}: BMAP node fsblock {fsbno} out of bounds"
                    ));
                    continue;
                };
                let mut buf = vec![0u8; sb.blocksize as usize];
                if let Err(e) = media.read(off, &mut buf) {
                    issues.push(format!("inode {ino}: BMAP node {fsbno} read error: {e}"));
                    continue;
                }
                if buf.len() < hdr_len {
                    issues.push(format!("inode {ino}: BMAP node {fsbno} truncated"));
                    continue;
                }
                if be32(&buf, 0) != Some(expected_magic) {
                    issues.push(format!("inode {ino}: BMAP node {fsbno} bad magic"));
                    continue;
                }
                if sb.is_v5() {
                    if !verify_crc32c(&buf, L::LBLOCK_CRC) {
                        issues.push(format!("inode {ino}: BMAP node {fsbno} failed CRC32C"));
                    }
                    let owner = be64(&buf, L::LBLOCK_OWNER).unwrap_or(u64::MAX);
                    if owner != ino && ino != 0 {
                        issues.push(format!(
                            "inode {ino}: BMAP node {fsbno} owner mismatch ({owner})"
                        ));
                    }
                    if buf.get(L::LBLOCK_UUID..L::LBLOCK_UUID + 16)
                        != Some(sb.metadata_uuid().as_slice())
                    {
                        issues.push(format!("inode {ino}: BMAP node {fsbno} UUID mismatch"));
                    }
                }
                let blk_lvl = be16(&buf, 4).unwrap_or(0);
                let blk_recs = be16(&buf, 6).unwrap_or(0);
                if blk_lvl != expect_lvl {
                    issues.push(format!(
                        "inode {ino}: BMAP node {fsbno} level {blk_lvl} != expected {expect_lvl}"
                    ));
                    continue;
                }
                if blk_lvl == 0 {
                    let max_leaf = (buf.len() - hdr_len) / L::BMBT_REC_SIZE;
                    let cnt = usize::from(blk_recs).min(max_leaf);
                    for i in 0..cnt {
                        if extents.len() >= L::MAX_EXTENTS {
                            break;
                        }
                        let rec_off = hdr_len + i * L::BMBT_REC_SIZE;
                        if let Some(slice) = buf.get(rec_off..rec_off + L::BMBT_REC_SIZE)
                            && let Some(ext) = Extent::decode(slice)
                        {
                            if !extent_in_bounds(sb, ext) {
                                issues.push(format!(
                                    "inode {ino}: extent {}/{} out of bounds",
                                    ext.startblock, ext.blockcount
                                ));
                            }
                            extents.push(ext);
                        }
                    }
                } else {
                    let max_int = (buf.len() - hdr_len) / 16;
                    let p_off = hdr_len + max_int * 8;
                    let cnt = usize::from(blk_recs).min(max_int);
                    for i in 0..cnt {
                        if let Some(child) = be64(&buf, p_off + i * 8)
                            && child != L::NULL_FSBLOCK
                        {
                            stack.push((child, blk_lvl - 1));
                        }
                    }
                }
            }
        }
        _ => {}
    }
    extents.sort_by_key(|e| e.startoff);
    Ok((extents, issues))
}

/// True when every block in `ext` maps to a valid physical block inside `sb`.
pub(crate) fn extent_in_bounds(sb: &Superblock, ext: Extent) -> bool {
    let Some((agno, agbno)) = sb.split_fsblock(ext.startblock) else {
        return false;
    };
    let Some(ag_len) = sb.ag_len_blocks(agno) else {
        return false;
    };
    u64::from(agbno)
        .checked_add(ext.blockcount)
        .is_some_and(|end| end <= u64::from(ag_len))
}

fn attr_namespace(flags: u8) -> &'static str {
    if flags & L::ATTR_ROOT != 0 {
        "trusted"
    } else if flags & L::ATTR_SECURE != 0 {
        "security"
    } else if flags & L::ATTR_PARENT != 0 {
        "parent"
    } else {
        "user"
    }
}

fn parse_shortform_xattrs(fork: &[u8], out: &mut Vec<Xattr>) {
    if fork.len() < 4 {
        return;
    }
    let totsize = usize::from(be16(fork, 0).unwrap_or(0)).min(fork.len());
    let count = usize::from(fork[2]).min(L::MAX_XATTRS);
    let mut pos = 4usize;
    let mut total_bytes = 0usize;
    for _ in 0..count {
        if pos + 3 > totsize || total_bytes >= L::MAX_XATTR_BYTES {
            break;
        }
        let namelen = usize::from(fork[pos]);
        let valuelen = usize::from(fork[pos + 1]);
        let flags = fork[pos + 2];
        pos += 3;
        let Some(name_end) = pos.checked_add(namelen) else {
            break;
        };
        let Some(val_end) = name_end.checked_add(valuelen) else {
            break;
        };
        if val_end > totsize {
            break;
        }
        let name = String::from_utf8_lossy(&fork[pos..name_end]).into_owned();
        let value = fork[name_end..val_end].to_vec();
        total_bytes = total_bytes.saturating_add(value.len());
        out.push(Xattr {
            namespace: attr_namespace(flags),
            name,
            value_len: value.len(),
            value,
        });
        pos = val_end;
    }
}

fn parse_leaf_xattrs(
    blk: &[u8],
    sb: &Superblock,
    ino: u64,
    out: &mut Vec<Xattr>,
    total_bytes: &mut usize,
    issues: &mut Vec<String>,
) {
    // xfs_da_blkinfo: forw(4) back(4) magic(2) pad(2) -> 12B.
    // xfs_da3_blkinfo: adds crc(4@0x0C) blkno(8) lsn(8) uuid(16) owner(8) -> 56B.
    // xfs_attr_leaf_hdr_t: info(12) count(2) usedbytes(2) firstused(2) holes(1) pad1(1) freemap[3](12) = 32B.
    // xfs_attr3_leaf_hdr_t: info(56) count(2) usedbytes(2) firstused(2) holes(1) pad1(1) freemap[3](12) pad2(4) = 80B.
    if blk.len() < 32 {
        return;
    }
    let magic = be16(blk, 8).unwrap_or(0);
    let (hdr_len, is_v3) = if magic == L::ATTR3_LEAF_MAGIC {
        if blk.len() < 80 {
            return;
        }
        if sb.is_v5() && !verify_crc32c(blk, L::ATTR3_CRC_OFF) {
            issues.push(format!("inode {ino}: xattr leaf block failed CRC32C"));
        }
        (80usize, true)
    } else if magic == L::ATTR_LEAF_MAGIC {
        (32usize, false)
    } else {
        return;
    };
    let count = usize::from(be16(blk, if is_v3 { 56 } else { 12 }).unwrap_or(0));
    let max_entries = blk.len().saturating_sub(hdr_len) / 8;
    let take = count
        .min(max_entries)
        .min(L::MAX_XATTRS.saturating_sub(out.len()));
    for i in 0..take {
        let eoff = hdr_len + i * 8;
        let Some(nameidx) = be16(blk, eoff + 4).map(usize::from) else {
            break;
        };
        let flags = blk.get(eoff + 6).copied().unwrap_or(0);
        if flags & L::ATTR_LOCAL == 0 || nameidx >= blk.len() {
            continue;
        }
        let Some(valuelen) = be16(blk, nameidx).map(usize::from) else {
            continue;
        };
        let Some(namelen) = blk.get(nameidx + 2).copied().map(usize::from) else {
            continue;
        };
        let Some(name_start) = nameidx.checked_add(3) else {
            continue;
        };
        let Some(name_end) = name_start.checked_add(namelen) else {
            continue;
        };
        let Some(val_end) = name_end.checked_add(valuelen) else {
            continue;
        };
        if val_end > blk.len() || *total_bytes >= L::MAX_XATTR_BYTES {
            continue;
        }
        let name = String::from_utf8_lossy(&blk[name_start..name_end]).into_owned();
        let value = blk[name_end..val_end].to_vec();
        *total_bytes = total_bytes.saturating_add(value.len());
        out.push(Xattr {
            namespace: attr_namespace(flags),
            name,
            value_len: value.len(),
            value,
        });
    }
}
