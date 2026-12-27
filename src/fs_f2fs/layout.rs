//! On-disk byte offsets, constants, checksums, bit helpers, and safety limits for F2FS.
//!
//! Sources: public F2FS on-disk format specification (`Documentation/filesystems/f2fs.rst`) and
//! Lee et al., "F2FS: A New File System for Flash Storage", USENIX FAST '15. Zero GPL source.
#![allow(dead_code)]

use crate::error::{Error, Result};
use crate::safety::reader::BlockReader;

/// F2FS block size in bytes (4 KiB).
pub const F2FS_BLKSIZE: usize = 4096;
pub const F2FS_BLKSIZE_U64: u64 = 4096;
pub const F2FS_LOG_BLKSIZE: u32 = 12;

/// Primary and backup superblock byte offsets from volume start.
pub const SB0_OFFSET: u64 = 1024;
pub const SB1_OFFSET: u64 = 5120;
pub const SB_SIZE: usize = 3072;
pub const F2FS_HEAD_PROBE_LEN: usize = 8192;

/// F2FS superblock magic (`0xF2F52010`, little-endian).
pub const F2FS_SUPER_MAGIC: u32 = 0xF2F5_2010;

/// Special block addresses.
pub const NULL_ADDR: u32 = 0x0000_0000;
pub const NEW_ADDR: u32 = 0xFFFF_FFFF;
pub const COMPRESS_ADDR: u32 = 0xFFFF_FFFE;

// ---------------------------------------------------------------------------
// Superblock offsets (relative to start of `f2fs_super_block` at +1024 / +5120)
// ---------------------------------------------------------------------------
pub const SB_MAGIC: usize = 0x00;
pub const SB_MAJOR_VER: usize = 0x04;
pub const SB_MINOR_VER: usize = 0x06;
pub const SB_LOG_SECTORSIZE: usize = 0x08;
pub const SB_LOG_SECTORS_PER_BLOCK: usize = 0x0C;
pub const SB_LOG_BLOCKSIZE: usize = 0x10;
pub const SB_LOG_BLOCKS_PER_SEG: usize = 0x14;
pub const SB_SEGS_PER_SEC: usize = 0x18;
pub const SB_SECS_PER_ZONE: usize = 0x1C;
pub const SB_CHECKSUM_OFFSET: usize = 0x20;
pub const SB_BLOCK_COUNT: usize = 0x24;
pub const SB_SECTION_COUNT: usize = 0x2C;
pub const SB_SEGMENT_COUNT: usize = 0x30;
pub const SB_SEGMENT_COUNT_CKPT: usize = 0x34;
pub const SB_SEGMENT_COUNT_SIT: usize = 0x38;
pub const SB_SEGMENT_COUNT_NAT: usize = 0x3C;
pub const SB_SEGMENT_COUNT_SSA: usize = 0x40;
pub const SB_SEGMENT_COUNT_MAIN: usize = 0x44;
pub const SB_SEGMENT0_BLKADDR: usize = 0x48;
pub const SB_CP_BLKADDR: usize = 0x4C;
pub const SB_SIT_BLKADDR: usize = 0x50;
pub const SB_NAT_BLKADDR: usize = 0x54;
pub const SB_SSA_BLKADDR: usize = 0x58;
pub const SB_MAIN_BLKADDR: usize = 0x5C;
pub const SB_ROOT_INO: usize = 0x60;
pub const SB_NODE_INO: usize = 0x64;
pub const SB_META_INO: usize = 0x68;
pub const SB_UUID: usize = 0x6C;
pub const SB_VOLUME_NAME: usize = 0x7C;
pub const SB_VOLUME_NAME_BYTES: usize = 1024;
pub const SB_EXTENSION_COUNT: usize = 0x47C;
pub const SB_CP_PAYLOAD: usize = 0x680;
pub const SB_FEATURE: usize = 0x884;
pub const SB_CRC: usize = 0xBFC;

// Superblock feature flags.
pub const F2FS_FEATURE_ENCRYPT: u32 = 0x0001;
pub const F2FS_FEATURE_BLKZONED: u32 = 0x0002;
pub const F2FS_FEATURE_ATOMIC_WRITE: u32 = 0x0004;
pub const F2FS_FEATURE_EXTRA_ATTR: u32 = 0x0008;
pub const F2FS_FEATURE_PRJQUOTA: u32 = 0x0010;
pub const F2FS_FEATURE_INODE_CHKSUM: u32 = 0x0020;
pub const F2FS_FEATURE_FLEXIBLE_INLINE_XATTR: u32 = 0x0040;
pub const F2FS_FEATURE_QUOTA_INO: u32 = 0x0080;
pub const F2FS_FEATURE_INODE_CRTIME: u32 = 0x0100;
pub const F2FS_FEATURE_LOST_FOUND: u32 = 0x0200;
pub const F2FS_FEATURE_VERITY: u32 = 0x0400;
pub const F2FS_FEATURE_SB_CHKSUM: u32 = 0x0800;
pub const F2FS_FEATURE_CASEFOLD: u32 = 0x1000;
pub const F2FS_FEATURE_COMPRESSION: u32 = 0x2000;
pub const F2FS_FEATURE_RO: u32 = 0x4000;

// ---------------------------------------------------------------------------
// Checkpoint offsets (4096-byte block)
// ---------------------------------------------------------------------------
pub const CP_VER: usize = 0x00;
pub const CP_USER_BLOCK_COUNT: usize = 0x08;
pub const CP_VALID_BLOCK_COUNT: usize = 0x10;
pub const CP_RSVD_SEGMENT_COUNT: usize = 0x18;
pub const CP_OVERPROV_SEGMENT_COUNT: usize = 0x1C;
pub const CP_FREE_SEGMENT_COUNT: usize = 0x20;
pub const CP_CUR_NODE_SEGNO: usize = 0x24;
pub const CP_CUR_NODE_BLKOFF: usize = 0x44;
pub const CP_CUR_DATA_SEGNO: usize = 0x54;
pub const CP_CUR_DATA_BLKOFF: usize = 0x74;
pub const CP_FLAGS: usize = 0x84;
pub const CP_PACK_TOTAL_BLOCK_COUNT: usize = 0x88;
pub const CP_PACK_START_SUM: usize = 0x8C;
pub const CP_VALID_NODE_COUNT: usize = 0x90;
pub const CP_VALID_INODE_COUNT: usize = 0x94;
pub const CP_NEXT_FREE_NID: usize = 0x98;
pub const CP_SIT_VER_BITMAP_BYTESIZE: usize = 0x9C;
pub const CP_NAT_VER_BITMAP_BYTESIZE: usize = 0xA0;
pub const CP_CHECKSUM_OFFSET: usize = 0xA4;
pub const CP_ELAPSED_TIME: usize = 0xA8;
pub const CP_SIT_NAT_VERSION_BITMAP: usize = 0xC0;
pub const CP_DEFAULT_CHECKSUM_OFFSET: usize = 4092;

// Checkpoint flags.
pub const CP_UMOUNT_FLAG: u32 = 0x0000_0001;
pub const CP_ORPHAN_PRESENT_FLAG: u32 = 0x0000_0002;
pub const CP_COMPACT_SUM_FLAG: u32 = 0x0000_0004;
pub const CP_ERROR_FLAG: u32 = 0x0000_0008;
pub const CP_FSCK_FLAG: u32 = 0x0000_0010;
pub const CP_FASTBOOT_FLAG: u32 = 0x0000_0020;
pub const CP_NAT_BITS_FLAG: u32 = 0x0000_0080;
pub const CP_LARGE_NAT_BITMAP_FLAG: u32 = 0x0000_0400;

// ---------------------------------------------------------------------------
// NAT, SIT, and SSA structures
// ---------------------------------------------------------------------------
pub const NAT_ENTRY_SIZE: usize = 9;
pub const NAT_ENTRY_PER_BLOCK: usize = F2FS_BLKSIZE / NAT_ENTRY_SIZE; // 455
pub const NAT_JOURNAL_ENTRY_SIZE: usize = 4 + NAT_ENTRY_SIZE; // 13

pub const SIT_ENTRY_SIZE: usize = 74;
pub const SIT_ENTRY_PER_BLOCK: usize = F2FS_BLKSIZE / SIT_ENTRY_SIZE; // 55
pub const SIT_VALID_MAP_BYTES: usize = 64; // 512 bits
pub const SIT_JOURNAL_ENTRY_SIZE: usize = 4 + SIT_ENTRY_SIZE; // 78
pub const SIT_VBLOCKS_MASK: u16 = 0x03FF;
pub const SIT_VBLOCKS_SHIFT: u32 = 10;

pub const SUM_ENTRY_SIZE: usize = 7;
pub const ENTRIES_IN_SUM: usize = 512;
pub const SUM_ENTRIES_BYTES: usize = ENTRIES_IN_SUM * SUM_ENTRY_SIZE; // 3584
pub const SUM_JOURNAL_COUNT_OFF: usize = SUM_ENTRIES_BYTES; // 3584
pub const SUM_JOURNAL_DATA_OFF: usize = SUM_ENTRIES_BYTES + 2; // 3586
pub const SUM_JOURNAL_BYTES: usize = 505;
pub const SUM_FOOTER_OFF: usize = 4091;
pub const SUM_FOOTER_TYPE_OFF: usize = 4091;
pub const SUM_FOOTER_CSUM_OFF: usize = 4092;
pub const SUM_TYPE_DATA: u8 = 0;
pub const SUM_TYPE_NODE: u8 = 1;
pub const NAT_JOURNAL_ENTRIES_MAX: usize = SUM_JOURNAL_BYTES / NAT_JOURNAL_ENTRY_SIZE; // 38
pub const SIT_JOURNAL_ENTRIES_MAX: usize = SUM_JOURNAL_BYTES / SIT_JOURNAL_ENTRY_SIZE; // 6

// ---------------------------------------------------------------------------
// Node and Inode structures (4096-byte `f2fs_node`)
// ---------------------------------------------------------------------------
pub const NODE_FOOTER_SIZE: usize = 24;
pub const NODE_FOOTER_OFF: usize = F2FS_BLKSIZE - NODE_FOOTER_SIZE; // 4072
pub const FOOTER_NID: usize = NODE_FOOTER_OFF;
pub const FOOTER_INO: usize = NODE_FOOTER_OFF + 4;
pub const FOOTER_FLAG: usize = NODE_FOOTER_OFF + 8;
pub const FOOTER_CP_VER: usize = NODE_FOOTER_OFF + 12;
pub const FOOTER_NEXT_BLKADDR: usize = NODE_FOOTER_OFF + 20;

pub const DEF_NIDS_PER_INODE: usize = 5;
pub const INODE_NIDS_OFF: usize = NODE_FOOTER_OFF - DEF_NIDS_PER_INODE * 4; // 4052
pub const NIDS_PER_BLOCK: usize = NODE_FOOTER_OFF / 4; // 1018
pub const ADDRS_PER_BLOCK: usize = NODE_FOOTER_OFF / 4; // 1018

// Fixed `f2fs_inode` fields.
pub const I_MODE: usize = 0x00;
pub const I_ADVISE: usize = 0x02;
pub const I_INLINE: usize = 0x03;
pub const I_UID: usize = 0x04;
pub const I_GID: usize = 0x08;
pub const I_LINKS: usize = 0x0C;
pub const I_SIZE: usize = 0x10;
pub const I_BLOCKS: usize = 0x18;
pub const I_ATIME: usize = 0x20;
pub const I_CTIME: usize = 0x28;
pub const I_MTIME: usize = 0x30;
pub const I_ATIME_NSEC: usize = 0x38;
pub const I_CTIME_NSEC: usize = 0x3C;
pub const I_MTIME_NSEC: usize = 0x40;
pub const I_GENERATION: usize = 0x44;
pub const I_CURRENT_DEPTH: usize = 0x48;
pub const I_XATTR_NID: usize = 0x4C;
pub const I_FLAGS: usize = 0x50;
pub const I_PINO: usize = 0x54;
pub const I_NAMELEN: usize = 0x58;
pub const I_NAME: usize = 0x5C;
pub const F2FS_NAME_LEN: usize = 255;
pub const I_DIR_LEVEL: usize = 0x15B;
pub const I_EXT: usize = 0x15C;
pub const I_ADDR_BASE: usize = 0x168; // 360: OFFSET_OF_END_OF_I_EXT
pub const DEF_ADDRS_PER_INODE: usize = (INODE_NIDS_OFF - I_ADDR_BASE) / 4; // 923
pub const DEF_INLINE_XATTR_ADDRS: usize = 50; // 200 bytes
pub const DEF_INLINE_RESERVED_SIZE: usize = 1; // 1 u32 slot reserved before inline payload

// Extra attribute offsets (relative to `I_ADDR_BASE` when `F2FS_EXTRA_ATTR` is set).
pub const EXTRA_ISIZE_OFF: usize = 0x00;
pub const EXTRA_INLINE_XATTR_SIZE_OFF: usize = 0x02;
pub const EXTRA_PROJID_OFF: usize = 0x04;
pub const EXTRA_INODE_CHKSUM_OFF: usize = 0x08;
pub const EXTRA_CRTIME_OFF: usize = 0x0C;
pub const EXTRA_CRTIME_NSEC_OFF: usize = 0x14;
pub const EXTRA_COMPR_BLOCKS_OFF: usize = 0x18;
pub const EXTRA_COMPR_ALGO_OFF: usize = 0x20;
pub const EXTRA_LOG_CLUSTER_SIZE_OFF: usize = 0x21;
pub const EXTRA_COMPR_FLAG_OFF: usize = 0x22;

// `i_inline` bits.
pub const F2FS_INLINE_XATTR: u8 = 0x01;
pub const F2FS_INLINE_DATA: u8 = 0x02;
pub const F2FS_INLINE_DENTRY: u8 = 0x04;
pub const F2FS_DATA_EXIST: u8 = 0x08;
pub const F2FS_INLINE_DOTS: u8 = 0x10;
pub const F2FS_EXTRA_ATTR: u8 = 0x20;
pub const F2FS_PIN_FILE: u8 = 0x40;
pub const F2FS_COMPRESS_RELEASED: u8 = 0x80;

// `i_flags` bits (matching Linux Ext/F2FS inode flag bits).
pub const F2FS_COMPR_FL: u32 = 0x0000_0004;
pub const F2FS_ENCRYPT_FL: u32 = 0x0000_0800;

// File mode types.
pub const S_IFMT: u16 = 0xF000;
pub const S_IFDIR: u16 = 0x4000;
pub const S_IFREG: u16 = 0x8000;
pub const S_IFLNK: u16 = 0xA000;

// Compression constants.
pub const COMPRESS_ALGO_LZO: u8 = 0;
pub const COMPRESS_ALGO_LZ4: u8 = 1;
pub const COMPRESS_ALGO_ZSTD: u8 = 2;
pub const COMPRESS_ALGO_LZORLE: u8 = 3;
pub const COMPRESS_FLAG_CHKSUM: u16 = 0x0001;
pub const COMPRESS_HEADER_SIZE: usize = 20; // clen(4) + chksum(4) + reserved[3](12)
pub const MIN_LOG_CLUSTER_SIZE: u8 = 2;
pub const MAX_LOG_CLUSTER_SIZE: u8 = 8;
pub const MAX_CLUSTER_BYTES: usize = (1usize << MAX_LOG_CLUSTER_SIZE) * F2FS_BLKSIZE; // 1 MiB

// Directory entry constants.
pub const F2FS_DIR_ENTRY_SIZE: usize = 11;
pub const F2FS_SLOT_LEN: usize = 8;
pub const NR_DENTRY_IN_BLOCK: usize = 214;
pub const SIZE_OF_DENTRY_BITMAP: usize = 27;
pub const SIZE_OF_DENTRY_RESERVED: usize = 3;
pub const DENTRY_ARRAY_OFF: usize = SIZE_OF_DENTRY_BITMAP + SIZE_OF_DENTRY_RESERVED; // 30
pub const DENTRY_FILENAME_OFF: usize = DENTRY_ARRAY_OFF + NR_DENTRY_IN_BLOCK * F2FS_DIR_ENTRY_SIZE; // 2384

// Directory entry file types.
pub const F2FS_FT_REG_FILE: u8 = 1;
pub const F2FS_FT_DIR: u8 = 2;
pub const F2FS_FT_SYMLINK: u8 = 7;

// Safety bounds against malformed or adversarial images.
pub const MAX_DIRS_VISITED: usize = 200_000;
pub const MAX_DIR_DEPTH: usize = 128;
pub const MAX_NODES_PER_FILE: usize = 65_536;
pub const MAX_FILES: usize = 200_000;
pub const MAX_ORPHAN_SCAN_BLOCKS: u64 = 131_072; // 512 MiB of main area blocks
pub const MAX_FILE_SIZE: u64 = 16u64 << 30; // 16 GiB sanity cap for orphan heuristics
pub const READ_CHUNK_BLOCKS: usize = 16;

/// Trait for bounded, read-only byte access to an F2FS volume or partition image.
pub(crate) trait Media {
    /// Total readable bytes in the volume region.
    fn len(&self) -> u64;
    /// Read exact bytes into `out` starting at `at`, failing if out of bounds or unreadable.
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()>;
    /// True if any read hit a bad sector and returned zero-filled bytes.
    fn impaired(&self) -> bool;
}

impl Media for BlockReader {
    fn len(&self) -> u64 {
        self.length
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        BlockReader::read(self, at, out)
    }
    fn impaired(&self) -> bool {
        BlockReader::impaired(self)
    }
}

/// Read one 4 KiB block by block address from `media`.
/// Fails if `blkaddr` overflows or extends past `media.len()`.
pub(crate) fn read_block(media: &mut impl Media, blkaddr: u32) -> Result<[u8; F2FS_BLKSIZE]> {
    let at = u64::from(blkaddr)
        .checked_mul(F2FS_BLKSIZE_U64)
        .ok_or_else(|| invalid("F2FS block offset overflow"))?;
    let end = at
        .checked_add(F2FS_BLKSIZE_U64)
        .ok_or_else(|| invalid("F2FS block end overflow"))?;
    if end > media.len() {
        return Err(invalid(format!(
            "F2FS block {blkaddr} (byte {end}) exceeds source length {}",
            media.len()
        )));
    }
    let mut buf = [0u8; F2FS_BLKSIZE];
    media.read(at, &mut buf)?;
    Ok(buf)
}

/// Construct an `Error::Invalid` for F2FS parsing failures.
pub(crate) fn invalid(msg: impl Into<String>) -> Error {
    Error::Invalid(msg.into())
}

/// Safe little-endian `u16` read from `buf` at `at`.
pub(crate) fn le16(buf: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    let bytes: [u8; 2] = buf.get(at..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

/// Safe little-endian `u32` read from `buf` at `at`.
pub(crate) fn le32(buf: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(at..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Safe little-endian `u64` read from `buf` at `at`.
pub(crate) fn le64(buf: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    let bytes: [u8; 8] = buf.get(at..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Compute F2FS CRC-32 (IEEE 802.3 reversed polynomial `0xEDB88320`, initial value
/// `F2FS_SUPER_MAGIC = 0xF2F52010`, and no final bitwise inversion).
pub(crate) fn f2fs_crc32(data: &[u8]) -> u32 {
    f2fs_crc32_seed(F2FS_SUPER_MAGIC, data)
}

/// Continue an F2FS CRC-32 computation from `seed` with no pre- or post-inversion.
pub(crate) fn f2fs_crc32_seed(mut crc: u32, data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    };
    for &b in data {
        crc = TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// Test a bit using little-endian bit numbering (used in dentry, NAT, and SIT version bitmaps).
pub(crate) fn test_bit_le(bitmap: &[u8], bit: usize) -> bool {
    let byte_idx = bit >> 3;
    let mask = 1u8 << (bit & 7);
    bitmap.get(byte_idx).is_some_and(|b| (b & mask) != 0)
}

/// Test a bit using MSB-first bit numbering (used in `f2fs_sit_entry.valid_map`).
pub(crate) fn test_bit_msb(bitmap: &[u8], bit: usize) -> bool {
    let byte_idx = bit >> 3;
    let mask = 0x80u8 >> (bit & 7);
    bitmap.get(byte_idx).is_some_and(|b| (b & mask) != 0)
}

/// Decode a NUL-terminated UTF-16LE volume label, filtering control characters.
pub(crate) fn decode_utf16le_label(raw: &[u8]) -> Option<String> {
    let mut units = Vec::new();
    for pair in raw.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(*pair);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    if units.is_empty() {
        return None;
    }
    let text: String = String::from_utf16_lossy(&units)
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Format a 16-byte UUID in canonical lowercase hyphenated form.
pub(crate) fn format_uuid(u: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0],
        u[1],
        u[2],
        u[3],
        u[4],
        u[5],
        u[6],
        u[7],
        u[8],
        u[9],
        u[10],
        u[11],
        u[12],
        u[13],
        u[14],
        u[15]
    )
}
