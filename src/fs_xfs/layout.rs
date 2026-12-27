//! On-disk offsets, magics, feature flags, and safety caps for Linux XFS (v4 and v5).
//!
//! Derived exclusively from the public *XFS Algorithms & Data Structures* specification.
//! All on-disk metadata fields are big-endian except `xlog_rec_header.h_crc` (little-endian)
//! and host-endian log-format descriptors when `h_fmt == XLOG_FMT_LINUX_LE`.

// ---- Superblock (`xfs_sb_t`) ----
pub(crate) const SB_MAGIC: u32 = 0x5846_5342; // "XFSB"
pub(crate) const SB_MIN_SIZE_V4: usize = 0xD0; // 208 bytes
pub(crate) const SB_MIN_SIZE_V5: usize = 0x108; // 264 bytes

pub(crate) const SB_MAGICNUM: usize = 0x00;
pub(crate) const SB_BLOCKSIZE: usize = 0x04;
pub(crate) const SB_DBLOCKS: usize = 0x08;
pub(crate) const SB_UUID: usize = 0x20;
pub(crate) const SB_LOGSTART: usize = 0x30;
pub(crate) const SB_ROOTINO: usize = 0x38;
pub(crate) const SB_AGBLOCKS: usize = 0x54;
pub(crate) const SB_AGCOUNT: usize = 0x58;
pub(crate) const SB_LOGBLOCKS: usize = 0x60;
pub(crate) const SB_VERSIONNUM: usize = 0x64;
pub(crate) const SB_SECTSIZE: usize = 0x66;
pub(crate) const SB_INODESIZE: usize = 0x68;
pub(crate) const SB_INOPBLOCK: usize = 0x6A;
pub(crate) const SB_FNAME: usize = 0x6C;
pub(crate) const SB_FNAME_LEN: usize = 12;
pub(crate) const SB_BLOCKLOG: usize = 0x78;
pub(crate) const SB_SECTLOG: usize = 0x79;
pub(crate) const SB_INODELOG: usize = 0x7A;
pub(crate) const SB_INOPBLOG: usize = 0x7B;
pub(crate) const SB_AGBLKLOG: usize = 0x7C;
pub(crate) const SB_INPROGRESS: usize = 0x7E;
pub(crate) const SB_ICOUNT: usize = 0x80;
pub(crate) const SB_IFREE: usize = 0x88;
pub(crate) const SB_FDBLOCKS: usize = 0x90;
pub(crate) const SB_DIRBLKLOG: usize = 0xC0;
pub(crate) const SB_LOGSECTLOG: usize = 0xC1;
pub(crate) const SB_LOGSECTSIZE: usize = 0xC2;
pub(crate) const SB_FEATURES2: usize = 0xC8;
// v5 fields
pub(crate) const SB_FEATURES_COMPAT: usize = 0xD0;
pub(crate) const SB_FEATURES_RO_COMPAT: usize = 0xD4;
pub(crate) const SB_FEATURES_INCOMPAT: usize = 0xD8;
pub(crate) const SB_FEATURES_LOG_INCOMPAT: usize = 0xDC;
pub(crate) const SB_CRC: usize = 0xE0;
pub(crate) const SB_LSN: usize = 0xF0;
pub(crate) const SB_META_UUID: usize = 0xF8;

pub(crate) const SB_VERSION_NUMBITS: u16 = 0x000F;
pub(crate) const SB_VERSION_DIRV2BIT: u16 = 0x1000;
pub(crate) const SB_VERSION_MOREBITSBIT: u16 = 0x8000;
pub(crate) const SB_VERSION2_FTYPE: u32 = 0x0200;

pub(crate) const SB_FEAT_INCOMPAT_FTYPE: u32 = 1 << 0;
pub(crate) const SB_FEAT_INCOMPAT_SPINODES: u32 = 1 << 1;
pub(crate) const SB_FEAT_INCOMPAT_META_UUID: u32 = 1 << 2;
pub(crate) const SB_FEAT_INCOMPAT_BIGTIME: u32 = 1 << 3;
pub(crate) const SB_FEAT_INCOMPAT_NEEDSREPAIR: u32 = 1 << 4;
#[allow(dead_code)]
pub(crate) const SB_FEAT_INCOMPAT_NREXT64: u32 = 1 << 5;

pub(crate) const MIN_BLOCK_SIZE: u32 = 512;
pub(crate) const MAX_BLOCK_SIZE: u32 = 65_536;
pub(crate) const MIN_SECTOR_SIZE: u16 = 512;
pub(crate) const MAX_SECTOR_SIZE: u16 = 32_768;
pub(crate) const MIN_INODE_SIZE: u16 = 256;
pub(crate) const MAX_INODE_SIZE: u16 = 2048;
pub(crate) const MAX_DIRBLKLOG: u8 = 5;

// ---- Allocation Group headers (`AGF`, `AGI`) ----
pub(crate) const AGF_MAGIC: u32 = 0x5841_4746; // "XAGF"
pub(crate) const AGF_MIN_SIZE_V4: usize = 0x40;
pub(crate) const AGF_MIN_SIZE_V5: usize = 0xE0;
pub(crate) const AGF_MAGICNUM: usize = 0x00;
pub(crate) const AGF_VERSIONNUM: usize = 0x04;
pub(crate) const AGF_SEQNO: usize = 0x08;
pub(crate) const AGF_LENGTH: usize = 0x0C;
pub(crate) const AGF_ROOTS: usize = 0x10; // [bno, cnt, rmap]
pub(crate) const AGF_LEVELS: usize = 0x1C; // [bno, cnt, rmap]
pub(crate) const AGF_FREEBLKS: usize = 0x34;
pub(crate) const AGF_LONGEST: usize = 0x38;
pub(crate) const AGF_BTREEBLKS: usize = 0x3C;
pub(crate) const AGF_UUID: usize = 0x40;
pub(crate) const AGF_CRC: usize = 0xD8;

pub(crate) const AGI_MAGIC: u32 = 0x5841_4749; // "XAGI"
pub(crate) const AGI_MIN_SIZE_V4: usize = 0x128;
pub(crate) const AGI_MIN_SIZE_V5: usize = 0x158;
pub(crate) const AGI_MAGICNUM: usize = 0x00;
pub(crate) const AGI_VERSIONNUM: usize = 0x04;
pub(crate) const AGI_SEQNO: usize = 0x08;
pub(crate) const AGI_LENGTH: usize = 0x0C;
pub(crate) const AGI_COUNT: usize = 0x10;
pub(crate) const AGI_ROOT: usize = 0x14;
pub(crate) const AGI_LEVEL: usize = 0x18;
pub(crate) const AGI_FREECOUNT: usize = 0x1C;
pub(crate) const AGI_NEWINO: usize = 0x20;
pub(crate) const AGI_DIRINO: usize = 0x24;
pub(crate) const AGI_UNLINKED: usize = 0x28;
pub(crate) const AGI_UNLINKED_COUNT: usize = 64;
pub(crate) const AGI_UUID: usize = 0x128;
pub(crate) const AGI_CRC: usize = 0x138;
pub(crate) const AGI_FREE_ROOT: usize = 0x148;
pub(crate) const AGI_FREE_LEVEL: usize = 0x14C;

pub(crate) const NULL_AGBLOCK: u32 = u32::MAX;
pub(crate) const NULL_AGINO: u32 = u32::MAX;
pub(crate) const NULL_FSBLOCK: u64 = u64::MAX;

// ---- Short-form B+tree blocks (ABTB/ABTC/IABT/FIBT) ----
pub(crate) const ABTB_MAGIC: u32 = 0x4142_5442; // "ABTB"
pub(crate) const ABTB_CRC_MAGIC: u32 = 0x4142_3342; // "AB3B"
pub(crate) const ABTC_MAGIC: u32 = 0x4142_5443; // "ABTC"
pub(crate) const ABTC_CRC_MAGIC: u32 = 0x4142_3343; // "AB3C"
pub(crate) const IABT_MAGIC: u32 = 0x4941_4254; // "IABT"
pub(crate) const IABT_CRC_MAGIC: u32 = 0x4941_4233; // "IAB3"
pub(crate) const FIBT_MAGIC: u32 = 0x4649_4254; // "FIBT"
pub(crate) const FIBT_CRC_MAGIC: u32 = 0x4649_4233; // "FIB3"

pub(crate) const SBLOCK_HDR_V4: usize = 16;
pub(crate) const SBLOCK_HDR_V5: usize = 56;
pub(crate) const SBLOCK_UUID: usize = 0x20;
pub(crate) const SBLOCK_OWNER: usize = 0x30;
pub(crate) const SBLOCK_CRC: usize = 0x34;

// ---- Long-form B+tree blocks (BMAP/BMA3) ----
pub(crate) const BMAP_MAGIC: u32 = 0x424D_4150; // "BMAP"
pub(crate) const BMAP_CRC_MAGIC: u32 = 0x424D_4133; // "BMA3"
pub(crate) const LBLOCK_HDR_V4: usize = 24;
pub(crate) const LBLOCK_HDR_V5: usize = 72;
pub(crate) const LBLOCK_UUID: usize = 0x28;
pub(crate) const LBLOCK_OWNER: usize = 0x38;
pub(crate) const LBLOCK_CRC: usize = 0x40;

pub(crate) const BMBT_REC_SIZE: usize = 16;
pub(crate) const INOBT_REC_SIZE: usize = 16;
pub(crate) const ALLOC_REC_SIZE: usize = 8;

// ---- Inodes (`xfs_dinode_t`) ----
pub(crate) const INODE_MAGIC: u16 = 0x494E; // "IN"
pub(crate) const INODE_CORE_V2: usize = 100; // 0x64
pub(crate) const INODE_CORE_V3: usize = 176; // 0xB0

pub(crate) const DI_MAGIC: usize = 0x00;
pub(crate) const DI_MODE: usize = 0x02;
pub(crate) const DI_VERSION: usize = 0x04;
pub(crate) const DI_FORMAT: usize = 0x05;
pub(crate) const DI_ONLINK: usize = 0x06;
pub(crate) const DI_UID: usize = 0x08;
pub(crate) const DI_GID: usize = 0x0C;
pub(crate) const DI_NLINK: usize = 0x10;
pub(crate) const DI_BIG_NEXTENTS: usize = 0x18;
pub(crate) const DI_ATIME: usize = 0x20;
pub(crate) const DI_MTIME: usize = 0x28;
pub(crate) const DI_CTIME: usize = 0x30;
pub(crate) const DI_SIZE: usize = 0x38;
pub(crate) const DI_NEXTENTS: usize = 0x4C;
pub(crate) const DI_ANEXTENTS: usize = 0x50;
pub(crate) const DI_FORKOFF: usize = 0x52;
pub(crate) const DI_AFORMAT: usize = 0x53;
pub(crate) const DI_GEN: usize = 0x5C;
pub(crate) const DI_NEXT_UNLINKED: usize = 0x60;
// v3 fields
pub(crate) const DI_CRC: usize = 0x64;
pub(crate) const DI_FLAGS2: usize = 0x78;
pub(crate) const DI_CRTIME: usize = 0x90;
pub(crate) const DI_INO: usize = 0x98;
pub(crate) const DI_UUID: usize = 0xA0;

pub(crate) const DI_FLAGS2_BIGTIME: u64 = 1 << 3;
pub(crate) const DI_FLAGS2_NREXT64: u64 = 1 << 4;

/// Unix seconds offset for XFS `BIGTIME` epoch (1901-12-13 20:45:52 UTC = -(2^31)s).
pub(crate) const BIGTIME_EPOCH_OFFSET_SECS: i64 = 1i64 << 31;

// Fork formats (`di_format` / `di_aformat`)
pub(crate) const DINODE_FMT_LOCAL: u8 = 1;
pub(crate) const DINODE_FMT_EXTENTS: u8 = 2;
pub(crate) const DINODE_FMT_BTREE: u8 = 3;

// ---- Directories (v2 / v3) ----
pub(crate) const DIR2_BLOCK_MAGIC: u32 = 0x5844_3242; // "XD2B"
pub(crate) const DIR3_BLOCK_MAGIC: u32 = 0x5844_4233; // "XDB3"
pub(crate) const DIR2_DATA_MAGIC: u32 = 0x5844_3244; // "XD2D"
pub(crate) const DIR3_DATA_MAGIC: u32 = 0x5844_4433; // "XDD3"
pub(crate) const DIR2_LEAF1_MAGIC: u32 = 0x5844_324C; // "XD2L"
pub(crate) const DIR3_LEAF1_MAGIC: u32 = 0x5844_4C33; // "XDL3"
pub(crate) const DIR2_LEAFN_MAGIC: u32 = 0x5844_324E; // "XD2N"
pub(crate) const DIR3_LEAFN_MAGIC: u32 = 0x5844_4E33; // "XDN3"
pub(crate) const DIR2_FREE_MAGIC: u32 = 0x5844_3246; // "XD2F"
pub(crate) const DIR3_FREE_MAGIC: u32 = 0x5844_4633; // "XDF3"
pub(crate) const DA_NODE_MAGIC: u16 = 0xFEBE;
pub(crate) const DA3_NODE_MAGIC: u16 = 0x3EBE;

pub(crate) const DIR2_DATA_HDR_SIZE: usize = 16;
pub(crate) const DIR3_DATA_HDR_SIZE: usize = 64;
pub(crate) const DIR3_DATA_CRC: usize = 0x04;
pub(crate) const DIR3_DATA_OWNER: usize = 0x28;
pub(crate) const DIR2_FREE_TAG: u16 = 0xFFFF;
pub(crate) const DIR2_LEAF_OFFSET_BYTES: u64 = 1u64 << 35; // 32 GiB
pub(crate) const DIR2_FREE_OFFSET_BYTES: u64 = 2u64 << 35; // 64 GiB

// ---- Extended attributes ----
pub(crate) const ATTR_LEAF_MAGIC: u16 = 0xFBEE;
pub(crate) const ATTR3_LEAF_MAGIC: u16 = 0x3BEE;
pub(crate) const ATTR_ROOT: u8 = 0x02;
pub(crate) const ATTR_SECURE: u8 = 0x04;
pub(crate) const ATTR_PARENT: u8 = 0x08;
pub(crate) const ATTR_LOCAL: u8 = 0x01;
pub(crate) const ATTR3_CRC_OFF: usize = 0x0C; // crc inside xfs_da3_blkinfo_t (forw 4, back 4, magic 2, pad 2, crc 4)

// ---- Circular journal log (`xlog_rec_header_t`, `xlog_op_header_t`) ----
pub(crate) const XLOG_HEADER_MAGIC: u32 = 0xFEED_BABA;
pub(crate) const XLOG_REC_HDR_SIZE: usize = 512;
pub(crate) const XLOG_HDR_MAGICNO: usize = 0x00;
pub(crate) const XLOG_HDR_CYCLE: usize = 0x04;
pub(crate) const XLOG_HDR_VERSION: usize = 0x08;
pub(crate) const XLOG_HDR_LEN: usize = 0x0C;
pub(crate) const XLOG_HDR_LSN: usize = 0x10;
pub(crate) const XLOG_HDR_TAIL_LSN: usize = 0x18;
pub(crate) const XLOG_HDR_CRC: usize = 0x20; // __le32 in public XFS spec
pub(crate) const XLOG_HDR_NUM_LOGOPS: usize = 0x28;
pub(crate) const XLOG_HDR_CYCLE_DATA: usize = 0x2C;
pub(crate) const XLOG_HDR_CYCLE_DATA_COUNT: usize = 32;
pub(crate) const XLOG_HDR_FMT: usize = 0xAC;
pub(crate) const XLOG_HDR_FS_UUID: usize = 0xB0;
pub(crate) const XLOG_HDR_SIZE: usize = 0xC0;

pub(crate) const XLOG_FMT_LINUX_LE: u32 = 2;
pub(crate) const XLOG_FMT_LINUX_BE: u32 = 3;

pub(crate) const XLOG_OP_HDR_SIZE: usize = 12;
pub(crate) const XLOG_OP_TID: usize = 0x00;
pub(crate) const XLOG_OP_LEN: usize = 0x04;
pub(crate) const XLOG_OP_FLAGS: usize = 0x09;

pub(crate) const XLOG_START_TRANS: u8 = 0x01;
pub(crate) const XLOG_COMMIT_TRANS: u8 = 0x02;
pub(crate) const XLOG_CONTINUE_TRANS: u8 = 0x04;
pub(crate) const XLOG_WAS_CONT_TRANS: u8 = 0x08;
pub(crate) const XLOG_UNMOUNT_TRANS: u8 = 0x20;

pub(crate) const XFS_LI_INODE: u16 = 0x123B;
pub(crate) const XFS_LI_BUF: u16 = 0x123C;
pub(crate) const XFS_TRANS_HEADER_MAGIC: u32 = 0x5452_414E; // "TRAN"

pub(crate) const ILOG_CORE: u32 = 0x001;
pub(crate) const ILOG_DDATA: u32 = 0x002;
pub(crate) const ILOG_DEXT: u32 = 0x004;
pub(crate) const ILOG_DBROOT: u32 = 0x008;

// ---- Defensive caps ----
pub(crate) const MAX_AGS: u32 = 65_536;
pub(crate) const MAX_BTREE_DEPTH: u16 = 16;
pub(crate) const MAX_BTREE_NODES: usize = 16_384;
pub(crate) const MAX_EXTENTS: usize = 65_536;
pub(crate) const MAX_DIR_ENTRIES: usize = 100_000;
pub(crate) const MAX_XATTRS: usize = 512;
pub(crate) const MAX_XATTR_BYTES: usize = 1 << 20;
pub(crate) const MAX_LOG_RECORDS: usize = 16_384;
pub(crate) const MAX_LOG_OPS_PER_REC: u32 = 4096;
pub(crate) const MAX_LOG_BYTES: u64 = 128 << 20;
pub(crate) const MAX_UNLINKED_SCAN: usize = 100_000;
