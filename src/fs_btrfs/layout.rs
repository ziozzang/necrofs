//! Public Btrfs on-disk format constants and safe little-endian helpers.
//!
//! Reference: public Btrfs On-Disk Format specification
//! (`https://btrfs.readthedocs.io/en/latest/On-disk-format.html`).
//! All multi-byte integer fields on disk are little-endian.

/// Superblock physical byte offsets: primary (64 KiB), mirror 1 (64 MiB), mirror 2 (256 GiB).
pub(crate) const SB_MIRRORS: [(&str, u64); 3] = [
    ("primary", 0x1_0000),
    ("mirror1", 0x400_0000),
    ("mirror2", 0x40_0000_0000),
];
pub(crate) const SB_PRIMARY_OFF: u64 = 0x1_0000;
pub(crate) const SB_SIZE: usize = 4096;
pub(crate) const SB_MAGIC: &[u8; 8] = b"_BHRfS_M";

// `btrfs_super_block` field offsets (4096 bytes).
pub(crate) const SB_CSUM: usize = 0x000; // 32 B
pub(crate) const SB_CSUM_END: usize = 0x020; // checksum covers 0x020..0x1000
pub(crate) const SB_FSID: usize = 0x020; // 16 B
pub(crate) const SB_BYTENR: usize = 0x030; // u64
pub(crate) const SB_FLAGS: usize = 0x038; // u64
pub(crate) const SB_MAGIC_OFF: usize = 0x040; // 8 B
pub(crate) const SB_GENERATION: usize = 0x048; // u64
pub(crate) const SB_ROOT: usize = 0x050; // u64 logical addr of root tree
pub(crate) const SB_CHUNK_ROOT: usize = 0x058; // u64 logical addr of chunk tree
pub(crate) const SB_LOG_ROOT: usize = 0x060; // u64
pub(crate) const SB_TOTAL_BYTES: usize = 0x070; // u64
pub(crate) const SB_BYTES_USED: usize = 0x078; // u64
pub(crate) const SB_ROOT_DIR_OBJECTID: usize = 0x080; // u64
pub(crate) const SB_NUM_DEVICES: usize = 0x088; // u64
pub(crate) const SB_SECTORSIZE: usize = 0x090; // u32
pub(crate) const SB_NODESIZE: usize = 0x094; // u32
pub(crate) const SB_STRIPESIZE: usize = 0x09C; // u32
pub(crate) const SB_SYS_CHUNK_ARRAY_SIZE: usize = 0x0A0; // u32
pub(crate) const SB_COMPAT_FLAGS: usize = 0x0AC; // u64
pub(crate) const SB_COMPAT_RO_FLAGS: usize = 0x0B4; // u64
pub(crate) const SB_INCOMPAT_FLAGS: usize = 0x0BC; // u64
pub(crate) const SB_CSUM_TYPE: usize = 0x0C4; // u16
pub(crate) const SB_ROOT_LEVEL: usize = 0x0C6; // u8
pub(crate) const SB_CHUNK_ROOT_LEVEL: usize = 0x0C7; // u8
pub(crate) const SB_DEV_ITEM_DEVID: usize = 0x0C9; // u64 (first field of 98-byte dev_item)
pub(crate) const SB_LABEL: usize = 0x12B; // 256 B
pub(crate) const SB_LABEL_LEN: usize = 256;
pub(crate) const SB_SYS_CHUNK_ARRAY: usize = 0x32B; // 2048 B
pub(crate) const SB_SYS_CHUNK_ARRAY_MAX: usize = 2048;
// `super_roots[4]` (`struct btrfs_root_backup`, 168 B = 0xA8 each) follows `sys_chunk_array`.
pub(crate) const SB_SUPER_ROOTS: usize = 0xB2B; // 4 * 0xA8 = 0x2A0 B (ends at 0xDCB)
pub(crate) const NUM_BACKUP_ROOTS: usize = 4;
pub(crate) const ROOT_BACKUP_SIZE: usize = 0xA8; // 168 B
pub(crate) const RB_TREE_ROOT: usize = 0x00; // u64
pub(crate) const RB_TREE_ROOT_GEN: usize = 0x08; // u64
pub(crate) const RB_CHUNK_ROOT: usize = 0x10; // u64
pub(crate) const RB_CHUNK_ROOT_GEN: usize = 0x18; // u64
pub(crate) const RB_EXTENT_ROOT: usize = 0x20; // u64
pub(crate) const RB_EXTENT_ROOT_GEN: usize = 0x28; // u64
pub(crate) const RB_FS_ROOT: usize = 0x30; // u64
pub(crate) const RB_FS_ROOT_GEN: usize = 0x38; // u64
pub(crate) const RB_DEV_ROOT: usize = 0x40; // u64
pub(crate) const RB_DEV_ROOT_GEN: usize = 0x48; // u64
pub(crate) const RB_CSUM_ROOT: usize = 0x50; // u64
pub(crate) const RB_CSUM_ROOT_GEN: usize = 0x58; // u64
pub(crate) const RB_TOTAL_BYTES: usize = 0x60; // u64
pub(crate) const RB_BYTES_USED: usize = 0x68; // u64
pub(crate) const RB_NUM_DEVICES: usize = 0x70; // u64
pub(crate) const RB_TREE_ROOT_LEVEL: usize = 0x98; // u8
pub(crate) const RB_CHUNK_ROOT_LEVEL: usize = 0x99; // u8
pub(crate) const RB_EXTENT_ROOT_LEVEL: usize = 0x9A; // u8
pub(crate) const RB_FS_ROOT_LEVEL: usize = 0x9B; // u8
pub(crate) const RB_DEV_ROOT_LEVEL: usize = 0x9C; // u8
pub(crate) const RB_CSUM_ROOT_LEVEL: usize = 0x9D; // u8

// Checksum algorithm identifiers (`csum_type`).
pub(crate) const CSUM_CRC32C: u16 = 0;
pub(crate) const CSUM_XXHASH64: u16 = 1;
pub(crate) const CSUM_SHA256: u16 = 2;
pub(crate) const CSUM_BLAKE2B: u16 = 3;

// Selected `incompat_flags` bits from public Btrfs documentation.
pub(crate) const INCOMPAT_RAID56: u64 = 1 << 7;

// `btrfs_header` (101 bytes = 0x65).
pub(crate) const NODE_HDR_SIZE: usize = 0x65;
pub(crate) const HDR_CSUM: usize = 0x00; // 32 B
pub(crate) const HDR_CSUM_END: usize = 0x20; // checksum covers 0x20..nodesize
pub(crate) const HDR_FSID: usize = 0x20; // 16 B
pub(crate) const HDR_GENERATION: usize = 0x50; // u64
pub(crate) const HDR_OWNER: usize = 0x58; // u64 tree objectid
pub(crate) const HDR_NRITEMS: usize = 0x60; // u32
pub(crate) const HDR_LEVEL: usize = 0x64; // u8 (0 = leaf, >0 = internal)

// `btrfs_disk_key` (17 bytes = 0x11).
pub(crate) const KEY_SIZE: usize = 17;
pub(crate) const KEY_OBJECTID: usize = 0x00; // u64
pub(crate) const KEY_TYPE: usize = 0x08; // u8
pub(crate) const KEY_OFFSET: usize = 0x09; // u64

// Leaf `btrfs_item` (25 bytes = 0x19), offsets relative to `NODE_HDR_SIZE`.
pub(crate) const ITEM_SIZE: usize = 25;
pub(crate) const ITEM_OFFSET: usize = 0x11; // u32 relative to end of header (0x65)
pub(crate) const ITEM_DATA_SIZE: usize = 0x15; // u32

// Internal node `btrfs_key_ptr` (33 bytes = 0x21).
pub(crate) const KEY_PTR_SIZE: usize = 33;
pub(crate) const KEY_PTR_BLOCKPTR: usize = 0x11; // u64 logical addr
pub(crate) const KEY_PTR_GENERATION: usize = 0x19; // u64

// Well-known tree object IDs.
pub(crate) const FS_TREE_OBJECTID: u64 = 5;
pub(crate) const FIRST_FREE_OBJECTID: u64 = 256;
pub(crate) const LAST_FREE_OBJECTID: u64 = 0xFFFF_FFFF_FFFF_FEFF; // (u64)-256 - 1

// Item key types (`btrfs_disk_key.type`).
pub(crate) const KEY_INODE_ITEM: u8 = 1;
pub(crate) const KEY_XATTR_ITEM: u8 = 24;
pub(crate) const KEY_DIR_ITEM: u8 = 84;
pub(crate) const KEY_DIR_INDEX: u8 = 96;
pub(crate) const KEY_EXTENT_DATA: u8 = 108;
pub(crate) const KEY_ROOT_ITEM: u8 = 132;
pub(crate) const KEY_ROOT_REF: u8 = 156;
pub(crate) const KEY_CHUNK_ITEM: u8 = 228;

// `btrfs_chunk` (48 bytes = 0x30) + `num_stripes` × `btrfs_stripe` (32 bytes = 0x20).
pub(crate) const CHUNK_SIZE: usize = 0x30;
pub(crate) const CHUNK_LENGTH: usize = 0x00; // u64
pub(crate) const CHUNK_OWNER: usize = 0x08; // u64
pub(crate) const CHUNK_STRIPE_LEN: usize = 0x10; // u64
pub(crate) const CHUNK_TYPE: usize = 0x18; // u64
pub(crate) const CHUNK_NUM_STRIPES: usize = 0x2C; // u16
pub(crate) const CHUNK_SUB_STRIPES: usize = 0x2E; // u16
pub(crate) const STRIPE_SIZE: usize = 0x20;
pub(crate) const STRIPE_DEVID: usize = 0x00; // u64
pub(crate) const STRIPE_OFFSET: usize = 0x08; // u64

// Block group profile flags (`btrfs_chunk.type`).
pub(crate) const BG_RAID0: u64 = 1 << 3;
pub(crate) const BG_RAID1: u64 = 1 << 4;
pub(crate) const BG_DUP: u64 = 1 << 5;
pub(crate) const BG_RAID10: u64 = 1 << 6;
pub(crate) const BG_RAID5: u64 = 1 << 7;
pub(crate) const BG_RAID6: u64 = 1 << 8;
pub(crate) const BG_RAID1C3: u64 = 1 << 9;
pub(crate) const BG_RAID1C4: u64 = 1 << 10;
pub(crate) const BG_PROFILE_MASK: u64 =
    BG_RAID0 | BG_RAID1 | BG_DUP | BG_RAID10 | BG_RAID5 | BG_RAID6 | BG_RAID1C3 | BG_RAID1C4;

// `btrfs_inode_item` (160 bytes = 0xA0).
pub(crate) const INODE_ITEM_SIZE: usize = 0xA0;
pub(crate) const INODE_GENERATION: usize = 0x00; // u64
pub(crate) const INODE_TRANSID: usize = 0x08; // u64
pub(crate) const INODE_SIZE: usize = 0x10; // u64
pub(crate) const INODE_UID: usize = 0x2C; // u32
pub(crate) const INODE_GID: usize = 0x30; // u32
pub(crate) const INODE_MODE: usize = 0x34; // u32
pub(crate) const INODE_ATIME: usize = 0x70; // btrfs_timespec (12 B)
pub(crate) const INODE_CTIME: usize = 0x7C; // btrfs_timespec (12 B)
pub(crate) const INODE_MTIME: usize = 0x88; // btrfs_timespec (12 B)
pub(crate) const INODE_OTIME: usize = 0x94; // btrfs_timespec (12 B)

// `btrfs_root_item` (v0 = 239 B = 0xEF, v2 = 439 B = 0x1B7).
pub(crate) const ROOT_ITEM_V0_SIZE: usize = 0xEF;
pub(crate) const ROOT_ITEM_GENERATION: usize = 0xA0; // u64
pub(crate) const ROOT_ITEM_ROOT_DIRID: usize = 0xA8; // u64
pub(crate) const ROOT_ITEM_BYTENR: usize = 0xB0; // u64
pub(crate) const ROOT_ITEM_FLAGS: usize = 0xD0; // u64
pub(crate) const ROOT_ITEM_LEVEL: usize = 0xEE; // u8
pub(crate) const ROOT_ITEM_UUID: usize = 0xF7; // 16 B
pub(crate) const ROOT_ITEM_PARENT_UUID: usize = 0x107; // 16 B
pub(crate) const ROOT_SUBVOL_RDONLY: u64 = 1 << 0;

// `btrfs_root_ref` (18 bytes + name).
pub(crate) const ROOT_REF_HDR_SIZE: usize = 0x12;
pub(crate) const ROOT_REF_NAME_LEN: usize = 0x10; // u16

// `btrfs_dir_item` (30 bytes + name + data), shared by DIR_ITEM, DIR_INDEX, XATTR_ITEM.
pub(crate) const DIR_ITEM_HDR_SIZE: usize = 0x1E;
pub(crate) const DIR_ITEM_LOCATION: usize = 0x00; // 17 B btrfs_disk_key
pub(crate) const DIR_ITEM_DATA_LEN: usize = 0x19; // u16
pub(crate) const DIR_ITEM_NAME_LEN: usize = 0x1B; // u16
pub(crate) const DIR_ITEM_TYPE: usize = 0x1D; // u8

// Directory item file types.
pub(crate) const FT_DIR: u8 = 2;

// `btrfs_file_extent_item`.
pub(crate) const EXTENT_INLINE_HDR_SIZE: usize = 0x15; // 21 B
pub(crate) const EXTENT_REG_HDR_SIZE: usize = 0x35; // 53 B
pub(crate) const EXT_GENERATION: usize = 0x00; // u64
pub(crate) const EXT_RAM_BYTES: usize = 0x08; // u64
pub(crate) const EXT_COMPRESSION: usize = 0x10; // u8
pub(crate) const EXT_ENCRYPTION: usize = 0x11; // u8
pub(crate) const EXT_TYPE: usize = 0x14; // u8
pub(crate) const EXT_DISK_BYTENR: usize = 0x15; // u64
pub(crate) const EXT_DISK_NUM_BYTES: usize = 0x1D; // u64
pub(crate) const EXT_OFFSET: usize = 0x25; // u64
pub(crate) const EXT_NUM_BYTES: usize = 0x2D; // u64

// File extent types.
pub(crate) const EXTENT_TYPE_INLINE: u8 = 0;
pub(crate) const EXTENT_TYPE_REG: u8 = 1;
pub(crate) const EXTENT_TYPE_PREALLOC: u8 = 2;

// Compression types.
pub(crate) const COMPRESS_NONE: u8 = 0;
pub(crate) const COMPRESS_ZLIB: u8 = 1;
pub(crate) const COMPRESS_LZO: u8 = 2;
pub(crate) const COMPRESS_ZSTD: u8 = 3;

// Safety limits preventing unbounded reads or allocations on hostile images.
pub(crate) const MIN_SECTORSIZE: u32 = 4096;
pub(crate) const MAX_SECTORSIZE: u32 = 65536;
pub(crate) const MIN_NODESIZE: u32 = 4096;
pub(crate) const MAX_NODESIZE: u32 = 65536;
pub(crate) const MAX_CHUNKS: usize = 16384;
pub(crate) const MAX_STRIPES: usize = 64;
pub(crate) const MAX_BTREE_DEPTH: u8 = 16;
pub(crate) const MAX_BTREE_NODES: usize = 65536;
pub(crate) const MAX_ORPHAN_SCAN_NODES: usize = 4096;
pub(crate) const MAX_DECOMPRESSED_BYTES: usize = 256 << 20;
pub(crate) const MAX_DIR_DEPTH: usize = 128;

// Safe little-endian readers.
pub(crate) fn le16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
}

pub(crate) fn le32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
}

pub(crate) fn le64(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(8)?)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_le_bytes)
}

pub(crate) fn i64_le(b: &[u8], at: usize) -> Option<i64> {
    b.get(at..at.checked_add(8)?)
        .and_then(|s| s.try_into().ok())
        .map(i64::from_le_bytes)
}

/// Read a 12-byte `btrfs_timespec` as `(unix_seconds, nanoseconds)`.
pub(crate) fn read_timespec(b: &[u8], at: usize) -> Option<(i64, u32)> {
    let sec = i64_le(b, at)?;
    let nsec = le32(b, at.checked_add(8)?)?;
    Some((sec, nsec.min(999_999_999)))
}

/// Format a 16-byte UUID in canonical lowercase hyphenated form.
pub(crate) fn format_uuid(bytes: &[u8; 16]) -> String {
    let hex = |r: std::ops::Range<usize>| -> String {
        bytes[r].iter().map(|b| format!("{b:02x}")).collect()
    };
    format!(
        "{}-{}-{}-{}-{}",
        hex(0..4),
        hex(4..6),
        hex(6..8),
        hex(8..10),
        hex(10..16)
    )
}
