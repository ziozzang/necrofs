//! F2FS node blocks (`f2fs_node`, 4 KiB), inodes, inline data, dentries, and cluster decompression.

use super::layout::*;
use std::io::{self, Read};

/// Trailing 24-byte `node_footer` present on every 4 KiB `f2fs_node` block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NodeFooter {
    pub nid: u32,
    pub ino: u32,
    pub flag: u32,
    pub cp_ver: u64,
    pub next_blkaddr: u32,
}

impl NodeFooter {
    /// Parse the 24-byte footer from a 4 KiB node block.
    pub(crate) fn parse(block: &[u8; F2FS_BLKSIZE]) -> Option<Self> {
        Some(Self {
            nid: le32(block, FOOTER_NID)?,
            ino: le32(block, FOOTER_INO)?,
            flag: le32(block, FOOTER_FLAG)?,
            cp_ver: le64(block, FOOTER_CP_VER)?,
            next_blkaddr: le32(block, FOOTER_NEXT_BLKADDR)?,
        })
    }

    /// True if this node block is an inode block (`nid == ino` and non-zero).
    pub(crate) fn is_inode(&self) -> bool {
        self.nid != 0 && self.nid == self.ino
    }
}

/// Parsed `f2fs_inode` metadata and inline/address payloads.
#[derive(Clone, Debug)]
pub(crate) struct F2fsInode {
    pub footer: NodeFooter,
    pub mode: u16,
    pub inline_flags: u8,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime: i64,
    pub ctime: i64,
    pub mtime: i64,
    pub crtime: Option<i64>,
    pub generation: u32,
    pub flags: u32,
    pub name: Option<String>,
    pub compress_algo: Option<u8>,
    pub log_cluster_size: u8,
    pub compress_flag: u16,
    /// Usable direct data block addresses in `i_addr[]` (after `extra_attr` and excluding inline xattr).
    pub addrs: Vec<u32>,
    /// Raw inline data or inline dentry slice when `F2FS_INLINE_DATA` or `F2FS_INLINE_DENTRY` is set.
    pub inline_payload: Vec<u8>,
    /// Five child node IDs: `[direct0, direct1, indirect0, indirect1, double_indirect]`.
    pub nids: [u32; DEF_NIDS_PER_INODE],
}

impl F2fsInode {
    /// True if this inode describes a regular file (`S_IFREG`).
    pub(crate) fn is_file(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }

    /// True if this inode describes a directory (`S_IFDIR`).
    pub(crate) fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    /// True if this inode describes a symbolic link (`S_IFLNK`).
    pub(crate) fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }

    /// True if `F2FS_INLINE_DATA` is set.
    pub(crate) fn has_inline_data(&self) -> bool {
        (self.inline_flags & F2FS_INLINE_DATA) != 0
    }

    /// True if `F2FS_DATA_EXIST` is set (inline data holds written payload bytes).
    pub(crate) fn has_data_exist(&self) -> bool {
        (self.inline_flags & F2FS_DATA_EXIST) != 0
    }

    /// True if `F2FS_INLINE_DENTRY` is set.
    pub(crate) fn has_inline_dentry(&self) -> bool {
        (self.inline_flags & F2FS_INLINE_DENTRY) != 0
    }

    /// True if `F2FS_ENCRYPT_FL` is set (fscrypt encrypted file or directory).
    pub(crate) fn is_encrypted(&self) -> bool {
        (self.flags & F2FS_ENCRYPT_FL) != 0
    }

    /// True if `F2FS_COMPR_FL` is set (transparent cluster compression).
    pub(crate) fn is_compressed(&self) -> bool {
        (self.flags & F2FS_COMPR_FL) != 0
    }

    /// Compression cluster length in 4 KiB blocks when compression is enabled and valid.
    pub(crate) fn cluster_blocks(&self) -> Option<usize> {
        if !self.is_compressed() {
            return None;
        }
        if !(MIN_LOG_CLUSTER_SIZE..=MAX_LOG_CLUSTER_SIZE).contains(&self.log_cluster_size) {
            return None;
        }
        Some(1usize << self.log_cluster_size)
    }

    /// True when the compressed cluster checksum bit (`COMPRESS_FLAG_CHKSUM`) is enabled.
    pub(crate) fn compress_csum_enabled(&self) -> bool {
        (self.compress_flag & COMPRESS_FLAG_CHKSUM) != 0
    }

    /// Parse a 4 KiB node block as an `f2fs_inode`.
    /// Returns `None` if the block footer does not satisfy `nid != 0 && nid == ino` or bounds fail.
    pub(crate) fn parse(block: &[u8; F2FS_BLKSIZE], flex_inline_xattr: bool) -> Option<Self> {
        let footer = NodeFooter::parse(block)?;
        if !footer.is_inode() {
            return None;
        }
        let mode = le16(block, I_MODE)?;
        let inline_flags = *block.get(I_INLINE)?;
        let uid = le32(block, I_UID)?;
        let gid = le32(block, I_GID)?;
        let size = le64(block, I_SIZE)?;
        let atime = i64::try_from(le64(block, I_ATIME)?).unwrap_or(0);
        let ctime = i64::try_from(le64(block, I_CTIME)?).unwrap_or(0);
        let mtime = i64::try_from(le64(block, I_MTIME)?).unwrap_or(0);
        let generation = le32(block, I_GENERATION)?;
        let flags = le32(block, I_FLAGS)?;
        let namelen = le32(block, I_NAMELEN)? as usize;
        let name = if namelen > 0 && namelen <= F2FS_NAME_LEN {
            let raw = block.get(I_NAME..I_NAME + namelen)?;
            let decoded = String::from_utf8_lossy(raw).into_owned();
            (!decoded.is_empty()).then_some(decoded)
        } else {
            None
        };

        // Parse optional extra attributes (`F2FS_EXTRA_ATTR`).
        let total_addr_bytes = INODE_NIDS_OFF.checked_sub(I_ADDR_BASE)?;
        let mut extra_isize = 0usize;
        let mut inline_xattr_addrs = if (inline_flags & F2FS_INLINE_XATTR) != 0 {
            DEF_INLINE_XATTR_ADDRS
        } else {
            0
        };
        let mut crtime = None;
        let mut compress_algo = None;
        let mut log_cluster_size = 0u8;
        let mut compress_flag = 0u16;

        if (inline_flags & F2FS_EXTRA_ATTR) != 0 {
            let raw_extra = usize::from(le16(block, I_ADDR_BASE + EXTRA_ISIZE_OFF)?);
            if raw_extra % 4 != 0 || raw_extra > total_addr_bytes {
                return None;
            }
            extra_isize = raw_extra;
            if flex_inline_xattr
                && (inline_flags & F2FS_INLINE_XATTR) != 0
                && extra_isize >= EXTRA_INLINE_XATTR_SIZE_OFF + 2
                && let Some(sz) = le16(block, I_ADDR_BASE + EXTRA_INLINE_XATTR_SIZE_OFF)
            {
                let sz = usize::from(sz);
                if sz <= DEF_ADDRS_PER_INODE {
                    inline_xattr_addrs = sz;
                }
            }
            if extra_isize >= EXTRA_CRTIME_OFF + 8 {
                let raw_cr = le64(block, I_ADDR_BASE + EXTRA_CRTIME_OFF)?;
                crtime = i64::try_from(raw_cr).ok();
            }
            if extra_isize >= EXTRA_COMPR_FLAG_OFF + 2 {
                compress_algo = block.get(I_ADDR_BASE + EXTRA_COMPR_ALGO_OFF).copied();
                log_cluster_size = block
                    .get(I_ADDR_BASE + EXTRA_LOG_CLUSTER_SIZE_OFF)
                    .copied()
                    .unwrap_or(0);
                compress_flag = le16(block, I_ADDR_BASE + EXTRA_COMPR_FLAG_OFF).unwrap_or(0);
            }
        }

        let extra_slots = extra_isize / 4;
        let addr_end_slot = DEF_ADDRS_PER_INODE.checked_sub(inline_xattr_addrs)?;
        if extra_slots > addr_end_slot {
            return None;
        }
        let usable_slots = addr_end_slot - extra_slots;
        let mut addrs = Vec::with_capacity(usable_slots);
        let addr_start_byte = I_ADDR_BASE.checked_add(extra_isize)?;
        for i in 0..usable_slots {
            let at = addr_start_byte.checked_add(i * 4)?;
            addrs.push(le32(block, at)?);
        }

        // Inline data/dentry payload begins 1 u32 slot after `extra_attr`.
        let inline_payload = if (inline_flags & (F2FS_INLINE_DATA | F2FS_INLINE_DENTRY)) != 0
            && usable_slots > DEF_INLINE_RESERVED_SIZE
        {
            let start = addr_start_byte.checked_add(DEF_INLINE_RESERVED_SIZE * 4)?;
            let end = I_ADDR_BASE.checked_add(addr_end_slot * 4)?;
            block.get(start..end).unwrap_or_default().to_vec()
        } else {
            Vec::new()
        };

        let mut nids = [0u32; DEF_NIDS_PER_INODE];
        for (i, slot) in nids.iter_mut().enumerate() {
            *slot = le32(block, INODE_NIDS_OFF + i * 4)?;
        }

        Some(Self {
            footer,
            mode,
            inline_flags,
            uid,
            gid,
            size,
            atime,
            ctime,
            mtime,
            crtime,
            generation,
            flags,
            name,
            compress_algo,
            log_cluster_size,
            compress_flag,
            addrs,
            inline_payload,
            nids,
        })
    }

    /// True if this node block passes basic structural checks suitable for orphan scanning.
    pub(crate) fn looks_plausible_orphan_file(&self, block_count: u64) -> bool {
        if !self.is_file() || self.footer.nid == 0 || self.footer.nid != self.footer.ino {
            return false;
        }
        if self.size > MAX_FILE_SIZE || self.atime < 0 || self.mtime < 0 || self.ctime < 0 {
            return false;
        }
        // Check that any non-special direct block pointers fall within the volume.
        let mut saw_addr = false;
        for &blk in self.addrs.iter().take(16) {
            if blk == NULL_ADDR || blk == NEW_ADDR || blk == COMPRESS_ADDR {
                continue;
            }
            if u64::from(blk) >= block_count {
                return false;
            }
            saw_addr = true;
        }
        self.has_inline_data() || saw_addr || self.size == 0 || self.nids.iter().any(|&n| n != 0)
    }
}

/// One parsed F2FS directory entry (from either an inline dentry or a regular dentry block).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DirEntry {
    pub ino: u32,
    pub name: String,
    pub file_type: u8,
}

/// Parse entries from a regular 4 KiB `f2fs_dentry_block`.
pub(crate) fn parse_dentry_block(block: &[u8; F2FS_BLKSIZE]) -> Vec<DirEntry> {
    let Some(bitmap) = block.get(0..SIZE_OF_DENTRY_BITMAP) else {
        return Vec::new();
    };
    parse_dentry_table(
        bitmap,
        block.get(DENTRY_ARRAY_OFF..DENTRY_FILENAME_OFF),
        block.get(DENTRY_FILENAME_OFF..F2FS_BLKSIZE),
        NR_DENTRY_IN_BLOCK,
    )
}

/// Parse entries from an inline directory payload (`F2FS_INLINE_DENTRY`).
pub(crate) fn parse_inline_dentries(payload: &[u8]) -> Vec<DirEntry> {
    let len = payload.len();
    // F2FS slot budget: each slot needs 11 B entry + 8 B filename + 1/8 B bitmap.
    let nr = (len.saturating_mul(8)) / ((F2FS_DIR_ENTRY_SIZE + F2FS_SLOT_LEN) * 8 + 1);
    if nr == 0 {
        return Vec::new();
    }
    let bitmap_bytes = nr.div_ceil(8);
    let entries_bytes = nr * F2FS_DIR_ENTRY_SIZE;
    let names_bytes = nr * F2FS_SLOT_LEN;
    let tail = match entries_bytes.checked_add(names_bytes) {
        Some(t) if t + bitmap_bytes <= len => t,
        _ => return Vec::new(),
    };
    let array_off = len - tail;
    let names_off = array_off + entries_bytes;
    let Some(bitmap) = payload.get(0..bitmap_bytes) else {
        return Vec::new();
    };
    parse_dentry_table(
        bitmap,
        payload.get(array_off..names_off),
        payload.get(names_off..len),
        nr,
    )
}

fn parse_dentry_table(
    bitmap: &[u8],
    dentries: Option<&[u8]>,
    filenames: Option<&[u8]>,
    nr: usize,
) -> Vec<DirEntry> {
    let (Some(dentries), Some(filenames)) = (dentries, filenames) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < nr {
        if !test_bit_le(bitmap, i) {
            i += 1;
            continue;
        }
        let d_off = i * F2FS_DIR_ENTRY_SIZE;
        let (Some(ino), Some(name_len), Some(&file_type)) = (
            le32(dentries, d_off + 4),
            le16(dentries, d_off + 8).map(usize::from),
            dentries.get(d_off + 10),
        ) else {
            break;
        };
        if name_len == 0 || name_len > F2FS_NAME_LEN {
            i += 1;
            continue;
        }
        let slots = name_len.div_ceil(F2FS_SLOT_LEN);
        if ino != 0 && i.saturating_add(slots) <= nr {
            let f_off = i * F2FS_SLOT_LEN;
            if let Some(raw_name) = filenames.get(f_off..f_off + name_len) {
                let name = String::from_utf8_lossy(raw_name).into_owned();
                if name != "." && name != ".." && !name.is_empty() && !name.contains('\0') {
                    out.push(DirEntry {
                        ino,
                        name,
                        file_type,
                    });
                }
            }
        }
        i = i.saturating_add(slots.max(1));
    }
    out
}

/// Parse the 1018 `u32` block addresses or child NIDs stored in a direct or indirect node block.
pub(crate) fn parse_node_ptrs(block: &[u8; F2FS_BLKSIZE]) -> Vec<u32> {
    let mut out = Vec::with_capacity(ADDRS_PER_BLOCK);
    for i in 0..ADDRS_PER_BLOCK {
        out.push(le32(block, i * 4).unwrap_or(0));
    }
    out
}

/// Name of an F2FS compression algorithm ID.
pub(crate) fn compress_algo_name(algo: u8) -> &'static str {
    match algo {
        COMPRESS_ALGO_LZO => "lzo",
        COMPRESS_ALGO_LZ4 => "lz4",
        COMPRESS_ALGO_ZSTD => "zstd",
        COMPRESS_ALGO_LZORLE => "lzo-rle",
        _ => "unknown",
    }
}

/// Decompress one F2FS compressed cluster payload (prefixed by `struct compress_data` header).
///
/// Reuses `crate::disk::container::forensic_codecs::lz4_decompress` for LZ4 and the bundled
/// `zstd` crate for Zstd. Output length is strictly bounded by `MAX_CLUSTER_BYTES`.
pub(crate) fn decompress_cluster(
    algo: u8,
    raw_blocks: &[u8],
    expected_len: usize,
    check_csum: bool,
) -> std::result::Result<Vec<u8>, &'static str> {
    if expected_len > MAX_CLUSTER_BYTES {
        return Err("F2FS_COMPRESS_BAD_SIZE");
    }
    let clen = le32(raw_blocks, 0).ok_or("F2FS_COMPRESS_TRUNCATED")? as usize;
    let stored_csum = le32(raw_blocks, 4).ok_or("F2FS_COMPRESS_TRUNCATED")?;
    let payload_end = COMPRESS_HEADER_SIZE
        .checked_add(clen)
        .ok_or("F2FS_COMPRESS_TRUNCATED")?;
    let cdata = raw_blocks
        .get(COMPRESS_HEADER_SIZE..payload_end)
        .ok_or("F2FS_COMPRESS_TRUNCATED")?;
    if check_csum && f2fs_crc32(cdata) != stored_csum {
        return Err("F2FS_COMPRESS_CHECKSUM_BAD");
    }
    match algo {
        COMPRESS_ALGO_LZ4 => crate::disk::container::forensic_codecs::lz4_decompress(
            cdata,
            expected_len,
            MAX_CLUSTER_BYTES,
        )
        .map_err(|_| "F2FS_COMPRESS_DECODE_FAILED"),
        COMPRESS_ALGO_ZSTD => {
            let decoder = zstd::stream::read::Decoder::new(io::Cursor::new(cdata))
                .map_err(|_| "F2FS_COMPRESS_DECODE_FAILED")?;
            let cap = (expected_len as u64).saturating_add(1);
            let mut out = Vec::with_capacity(expected_len.min(MAX_CLUSTER_BYTES));
            decoder
                .take(cap)
                .read_to_end(&mut out)
                .map_err(|_| "F2FS_COMPRESS_DECODE_FAILED")?;
            if out.len() != expected_len {
                return Err("F2FS_COMPRESS_BAD_SIZE");
            }
            Ok(out)
        }
        COMPRESS_ALGO_LZO | COMPRESS_ALGO_LZORLE => Err("F2FS_COMPRESS_UNSUPPORTED"),
        _ => Err("F2FS_COMPRESS_UNSUPPORTED"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompress_cluster_rejects_bad_headers_checksums_and_unsupported_codecs() {
        assert_eq!(
            decompress_cluster(COMPRESS_ALGO_LZ4, &[], 4096, false),
            Err("F2FS_COMPRESS_TRUNCATED")
        );
        let mut bad_csum = vec![0u8; 64];
        bad_csum[0..4].copy_from_slice(&4u32.to_le_bytes());
        bad_csum[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        bad_csum[20..24].copy_from_slice(b"test");
        assert_eq!(
            decompress_cluster(COMPRESS_ALGO_LZ4, &bad_csum, 4096, true),
            Err("F2FS_COMPRESS_CHECKSUM_BAD")
        );
        let mut lzo = vec![0u8; 64];
        lzo[0..4].copy_from_slice(&4u32.to_le_bytes());
        lzo[20..24].copy_from_slice(b"test");
        assert_eq!(
            decompress_cluster(COMPRESS_ALGO_LZO, &lzo, 4096, false),
            Err("F2FS_COMPRESS_UNSUPPORTED")
        );
        assert_eq!(
            decompress_cluster(COMPRESS_ALGO_LZORLE, &lzo, 4096, false),
            Err("F2FS_COMPRESS_UNSUPPORTED")
        );
        assert_eq!(
            decompress_cluster(COMPRESS_ALGO_LZ4, &lzo, MAX_CLUSTER_BYTES + 1, false),
            Err("F2FS_COMPRESS_BAD_SIZE")
        );
    }

    #[test]
    fn f2fs_crc32_matches_seeded_uninverted_spec() {
        // Empty input returns the seed `F2FS_SUPER_MAGIC`.
        assert_eq!(f2fs_crc32(&[]), F2FS_SUPER_MAGIC);
        assert_ne!(f2fs_crc32(b"f2fs"), f2fs_crc32(b"F2FS"));
    }
}
