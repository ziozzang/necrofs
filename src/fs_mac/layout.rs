//! On-disk offsets, magic values, flags and safety bounds for HFS+, HFSX, APFS and decmpfs.
//!
//! Sources:
//! - Apple Technical Note TN1150 ("HFS Plus Volume Format") for HFS+/HFSX.
//! - Apple "Apple File System Reference" for APFS.
//! - Apple LZFSE open-source reference format (BSD-3-Clause) for `com.apple.decmpfs`.
#![allow(dead_code)]

// ---------------------------------------------------------------------------
// HFS+ / HFSX (Apple TN1150, big endian)
// ---------------------------------------------------------------------------
pub(crate) mod hfs {
    /// Byte offset of primary Volume Header (or HFS Wrapper MDB) from volume start.
    pub const VH_OFFSET: u64 = 1024;
    /// Size of HFS+ Volume Header in bytes.
    pub const VH_SIZE: usize = 512;
    /// Alternate Volume Header lies this many bytes before the end of the volume.
    pub const ALT_VH_FROM_END: u64 = 1024;

    /// Signatures.
    pub const SIG_HFS_WRAPPER: u16 = 0x4244; // "BD"
    pub const SIG_HFS_PLUS: u16 = 0x482B; // "H+"
    pub const SIG_HFSX: u16 = 0x4858; // "HX"
    pub const VERSION_HFS_PLUS: u16 = 4;
    pub const VERSION_HFSX: u16 = 5;

    /// HFS Wrapper Master Directory Block offsets.
    pub const MDB_AL_BLK_SIZ: usize = 0x14;
    pub const MDB_AL_BL_ST: usize = 0x1C;
    pub const MDB_EMBED_SIG: usize = 0x7C;
    pub const MDB_EMBED_START: usize = 0x7E;
    pub const MDB_EMBED_COUNT: usize = 0x80;

    /// Volume Header offsets.
    pub const VH_SIGNATURE: usize = 0x00;
    pub const VH_VERSION: usize = 0x02;
    pub const VH_ATTRIBUTES: usize = 0x04;
    pub const VH_JOURNAL_INFO_BLOCK: usize = 0x0C;
    pub const VH_CREATE_DATE: usize = 0x10;
    pub const VH_MODIFY_DATE: usize = 0x14;
    pub const VH_FILE_COUNT: usize = 0x20;
    pub const VH_FOLDER_COUNT: usize = 0x24;
    pub const VH_BLOCK_SIZE: usize = 0x28;
    pub const VH_TOTAL_BLOCKS: usize = 0x2C;
    pub const VH_FREE_BLOCKS: usize = 0x30;
    pub const VH_NEXT_CATALOG_ID: usize = 0x40;
    pub const VH_ALLOCATION_FILE: usize = 0x70;
    pub const VH_EXTENTS_FILE: usize = 0xC0;
    pub const VH_CATALOG_FILE: usize = 0x110;
    pub const VH_ATTRIBUTES_FILE: usize = 0x160;

    /// Volume attributes bits (TN1150).
    pub const ATTR_UNMOUNTED: u32 = 1 << 8;
    pub const ATTR_JOURNALED: u32 = 1 << 13;

    /// HFSPlusForkData layout (80 bytes).
    pub const FORK_SIZE: usize = 80;
    pub const FORK_LOGICAL_SIZE: usize = 0x00;
    pub const FORK_TOTAL_BLOCKS: usize = 0x0C;
    pub const FORK_EXTENTS: usize = 0x10;
    pub const FORK_INLINE_EXTENT_COUNT: usize = 8;
    pub const EXTENT_DESC_SIZE: usize = 8;

    /// Special Catalog Node IDs (CNIDs).
    pub const CNID_ROOT_PARENT: u32 = 1;
    pub const CNID_ROOT_FOLDER: u32 = 2;
    pub const CNID_EXTENTS_FILE: u32 = 3;
    pub const CNID_CATALOG_FILE: u32 = 4;
    pub const CNID_ALLOCATION_FILE: u32 = 6;
    pub const CNID_ATTRIBUTES_FILE: u32 = 8;

    /// Fork types used in Extents Overflow keys.
    pub const FORK_TYPE_DATA: u8 = 0x00;
    pub const FORK_TYPE_RESOURCE: u8 = 0xFF;

    /// B-tree node descriptor (14 bytes).
    pub const BT_NODE_DESC_SIZE: usize = 14;
    pub const BT_NODE_FLINK: usize = 0x00;
    pub const BT_NODE_BLINK: usize = 0x04;
    pub const BT_NODE_KIND: usize = 0x08;
    pub const BT_NODE_HEIGHT: usize = 0x09;
    pub const BT_NODE_NUM_RECORDS: usize = 0x0A;

    pub const BT_KIND_LEAF: i8 = -1;
    pub const BT_KIND_INDEX: i8 = 0;
    pub const BT_KIND_HEADER: i8 = 1;
    pub const BT_KIND_MAP: i8 = 2;

    /// B-tree Header Record offsets inside record 0 of node 0 (106 bytes).
    pub const BT_HDR_MIN_SIZE: usize = 106;
    pub const BT_HDR_TREE_DEPTH: usize = 0x00;
    pub const BT_HDR_ROOT_NODE: usize = 0x02;
    pub const BT_HDR_LEAF_RECORDS: usize = 0x06;
    pub const BT_HDR_FIRST_LEAF: usize = 0x0A;
    pub const BT_HDR_LAST_LEAF: usize = 0x0E;
    pub const BT_HDR_NODE_SIZE: usize = 0x12;
    pub const BT_HDR_MAX_KEY_LEN: usize = 0x14;
    pub const BT_HDR_TOTAL_NODES: usize = 0x16;
    pub const BT_HDR_KEY_COMPARE_TYPE: usize = 0x25;
    pub const BT_HDR_ATTRIBUTES: usize = 0x26;

    pub const BT_KEY_COMPARE_BINARY: u8 = 0xBC;
    pub const BT_KEY_COMPARE_CASE_FOLDING: u8 = 0xCF;
    pub const BT_ATTR_BIG_KEYS: u32 = 1 << 1;

    /// Catalog record types.
    pub const REC_FOLDER: u16 = 0x0001;
    pub const REC_FILE: u16 = 0x0002;
    pub const REC_FOLDER_THREAD: u16 = 0x0003;
    pub const REC_FILE_THREAD: u16 = 0x0004;

    /// HFSPlusCatalogFolder offsets (88 bytes).
    pub const FOLDER_REC_SIZE: usize = 88;
    pub const FOLDER_ID: usize = 0x08;
    pub const FOLDER_CREATE_DATE: usize = 0x0C;
    pub const FOLDER_CONTENT_MOD_DATE: usize = 0x10;
    pub const FOLDER_PERMISSIONS: usize = 0x20;

    /// HFSPlusCatalogFile offsets (248 bytes).
    pub const FILE_REC_SIZE: usize = 248;
    pub const FILE_FLAGS: usize = 0x02;
    pub const FILE_ID: usize = 0x08;
    pub const FILE_CREATE_DATE: usize = 0x0C;
    pub const FILE_CONTENT_MOD_DATE: usize = 0x10;
    pub const FILE_ATTR_MOD_DATE: usize = 0x14;
    pub const FILE_ACCESS_DATE: usize = 0x18;
    pub const FILE_OWNER_ID: usize = 0x20;
    pub const FILE_GROUP_ID: usize = 0x24;
    pub const FILE_MODE: usize = 0x2A;
    pub const FILE_SPECIAL: usize = 0x2C;
    pub const FILE_USER_TYPE: usize = 0x30;
    pub const FILE_USER_CREATOR: usize = 0x34;
    pub const FILE_DATA_FORK: usize = 0x58;
    pub const FILE_RESOURCE_FORK: usize = 0xA8;

    /// Hard link Finder type/creator signatures (TN1150).
    pub const HARD_LINK_TYPE: &[u8; 4] = b"hlnk";
    pub const HARD_LINK_CREATOR: &[u8; 4] = b"hfs+";
    pub const PRIVATE_DATA_DIR: &str = "\0\0\0\0HFS+ Private Data";
    pub const PRIVATE_DIR_DATA: &str = ".HFS+ Private Directory Data\r";

    /// Attributes B-tree record types.
    pub const ATTR_INLINE_DATA: u32 = 0x10;
    pub const ATTR_FORK_DATA: u32 = 0x20;
    pub const ATTR_EXTENTS: u32 = 0x30;

    /// JournalInfoBlock offsets (TN1150).
    pub const JIB_SIZE: usize = 180;
    pub const JIB_FLAGS: usize = 0x00;
    pub const JIB_OFFSET: usize = 0x24;
    pub const JIB_SIZE_FIELD: usize = 0x2C;
    pub const JIB_IN_FS: u32 = 0x0000_0001;
    pub const JIB_ON_OTHER_DEVICE: u32 = 0x0000_0002;
    pub const JIB_NEED_INIT: u32 = 0x0000_0004;

    /// Journal Header offsets (TN1150).
    pub const JHDR_MAGIC: u32 = 0x4A4E_4C78; // "JNLx"
    pub const JHDR_ENDIAN_MAGIC: u32 = 0x1234_5678;
    pub const JHDR_MIN_SIZE: usize = 44;
    pub const JHDR_MAGIC_OFF: usize = 0x00;
    pub const JHDR_ENDIAN_OFF: usize = 0x04;
    pub const JHDR_START_OFF: usize = 0x08;
    pub const JHDR_END_OFF: usize = 0x10;
    pub const JHDR_SIZE_OFF: usize = 0x18;
    pub const JHDR_BLHDR_SIZE_OFF: usize = 0x20;
    pub const JHDR_CHECKSUM_OFF: usize = 0x24;
    pub const JHDR_JHDR_SIZE_OFF: usize = 0x28;
    pub const JHDR_SEQUENCE_OFF: usize = 0x2C;

    /// block_list_header offsets (TN1150).
    pub const BLHDR_FIXED_SIZE: usize = 16;
    pub const BLHDR_MAX_BLOCKS: usize = 0x00;
    pub const BLHDR_NUM_BLOCKS: usize = 0x02;
    pub const BLHDR_BYTES_USED: usize = 0x04;
    pub const BLHDR_CHECKSUM: usize = 0x08;
    pub const BLHDR_BINFO_OFF: usize = 0x10;
    pub const BINFO_SIZE: usize = 16;
    pub const BINFO_BNUM: usize = 0x00;
    pub const BINFO_BSIZE: usize = 0x08;
    pub const BINFO_NEXT: usize = 0x0C;

    /// Safety bounds.
    pub const MAX_BTREE_DEPTH: u16 = 32;
    pub const MAX_BTREE_NODES: usize = 262_144;
    pub const MAX_CATALOG_RECORDS: usize = 1_000_000;
    pub const MAX_ALLOC_BITMAP_BYTES: u64 = 64 << 20;
    pub const MAX_JOURNAL_BYTES: u64 = 256 << 20;
    pub const MAX_EXTENTS_PER_FORK: usize = 65_536;
    pub const MAX_DIR_DEPTH: usize = 128;
    pub const MAX_FILE_READ_CHUNK: u64 = 4 << 20;
}

// ---------------------------------------------------------------------------
// APFS (Apple File System Reference, little endian)
// ---------------------------------------------------------------------------
pub(crate) mod apfs {
    /// Common physical object header `obj_phys_t` (32 bytes).
    pub const OBJ_HDR_SIZE: usize = 32;
    pub const OBJ_CKSUM: usize = 0x00;
    pub const OBJ_OID: usize = 0x08;
    pub const OBJ_XID: usize = 0x10;
    pub const OBJ_TYPE: usize = 0x18;
    pub const OBJ_SUBTYPE: usize = 0x1C;

    pub const OBJECT_TYPE_MASK: u32 = 0x0000_FFFF;
    pub const OBJ_TYPE_NX_SUPERBLOCK: u32 = 0x01;
    pub const OBJ_TYPE_BTREE: u32 = 0x02;
    pub const OBJ_TYPE_BTREE_NODE: u32 = 0x03;
    pub const OBJ_TYPE_SPACEMAN: u32 = 0x05;
    pub const OBJ_TYPE_OMAP: u32 = 0x0B;
    pub const OBJ_TYPE_CHECKPOINT_MAP: u32 = 0x0C;
    pub const OBJ_TYPE_FS: u32 = 0x0D;
    pub const OBJ_TYPE_FSTREE: u32 = 0x0E;
    pub const OBJ_TYPE_BLOCKREFTREE: u32 = 0x0F;
    pub const OBJ_TYPE_SNAPMETATREE: u32 = 0x10;
    pub const OBJ_TYPE_OMAP_SNAPSHOT: u32 = 0x14;
    pub const OBJ_TYPE_SNAP_META_EXT: u32 = 0x1D;

    /// Magic numbers.
    pub const NX_MAGIC: u32 = 0x4253_584E; // "NXSB"
    pub const APFS_MAGIC: u32 = 0x4253_5041; // "APSB"

    /// Container superblock `nx_superblock_t` offsets.
    pub const NX_MIN_SIZE: usize = 0xB8 + 8;
    pub const NX_MAGIC_OFF: usize = 0x20;
    pub const NX_BLOCK_SIZE: usize = 0x24;
    pub const NX_BLOCK_COUNT: usize = 0x28;
    pub const NX_FEATURES: usize = 0x30;
    pub const NX_RO_COMPAT: usize = 0x38;
    pub const NX_INCOMPAT: usize = 0x40;
    pub const NX_UUID: usize = 0x48;
    pub const NX_NEXT_OID: usize = 0x58;
    pub const NX_NEXT_XID: usize = 0x60;
    pub const NX_XP_DESC_BLOCKS: usize = 0x68;
    pub const NX_XP_DATA_BLOCKS: usize = 0x6C;
    pub const NX_XP_DESC_BASE: usize = 0x70;
    pub const NX_XP_DATA_BASE: usize = 0x78;
    pub const NX_XP_DESC_NEXT: usize = 0x80;
    pub const NX_XP_DATA_NEXT: usize = 0x84;
    pub const NX_XP_DESC_INDEX: usize = 0x88;
    pub const NX_XP_DESC_LEN: usize = 0x8C;
    pub const NX_XP_DATA_INDEX: usize = 0x90;
    pub const NX_XP_DATA_LEN: usize = 0x94;
    pub const NX_SPACEMAN_OID: usize = 0x98;
    pub const NX_OMAP_OID: usize = 0xA0;
    pub const NX_REAPER_OID: usize = 0xA8;
    pub const NX_MAX_FILE_SYSTEMS: usize = 0xB4;
    pub const NX_FS_OID: usize = 0xB8;
    pub const NX_MAX_FS_LIMIT: usize = 100;

    /// Checkpoint map `checkpoint_map_phys_t` offsets.
    pub const CPM_MIN_SIZE: usize = 0x28;
    pub const CPM_FLAGS: usize = 0x20;
    pub const CPM_COUNT: usize = 0x24;
    pub const CPM_MAP: usize = 0x28;
    pub const CPM_ENTRY_SIZE: usize = 40;
    pub const CPM_ENTRY_TYPE: usize = 0x00;
    pub const CPM_ENTRY_SUBTYPE: usize = 0x04;
    pub const CPM_ENTRY_SIZE_OFF: usize = 0x08;
    pub const CPM_ENTRY_FS_OID: usize = 0x10;
    pub const CPM_ENTRY_OID: usize = 0x18;
    pub const CPM_ENTRY_PADDR: usize = 0x20;

    /// Object map `omap_phys_t` offsets (88 bytes).
    pub const OMAP_MIN_SIZE: usize = 0x58;
    pub const OMAP_FLAGS: usize = 0x20;
    pub const OMAP_SNAP_COUNT: usize = 0x24;
    pub const OMAP_TREE_TYPE: usize = 0x28;
    pub const OMAP_SNAPSHOT_TREE_TYPE: usize = 0x2C;
    pub const OMAP_TREE_OID: usize = 0x30;
    pub const OMAP_SNAPSHOT_TREE_OID: usize = 0x38;
    pub const OMAP_MOST_RECENT_SNAP: usize = 0x40;

    /// `omap_key_t` (16 bytes) and `omap_val_t` (16 bytes).
    pub const OMAP_KEY_SIZE: usize = 16;
    pub const OMAP_VAL_SIZE: usize = 16;
    pub const OMAP_KEY_OID: usize = 0;
    pub const OMAP_KEY_XID: usize = 8;
    pub const OMAP_VAL_FLAGS: usize = 0;
    pub const OMAP_VAL_SIZE_OFF: usize = 4;
    pub const OMAP_VAL_PADDR: usize = 8;
    pub const OMAP_VAL_DELETED: u32 = 0x0000_0001;

    /// Volume superblock `apfs_superblock_t` offsets (Apple File System Reference).
    pub const APSB_MIN_SIZE: usize = 0x3C0;
    pub const APSB_MAGIC_OFF: usize = 0x20;
    pub const APSB_FS_INDEX: usize = 0x24;
    pub const APSB_FEATURES: usize = 0x28;
    pub const APSB_RO_COMPAT: usize = 0x30;
    pub const APSB_INCOMPAT: usize = 0x38;
    pub const APSB_UNMOUNT_TIME: usize = 0x40;
    pub const APSB_RESERVE_BLOCKS: usize = 0x48;
    pub const APSB_QUOTA_BLOCKS: usize = 0x50;
    pub const APSB_ALLOC_COUNT: usize = 0x58;
    /// `wrapped_meta_crypto_state_t` (20 bytes at 0x60..0x74).
    pub const APSB_META_CRYPTO_CPFLAGS: usize = 0x64;
    pub const APSB_ROOT_TREE_TYPE: usize = 0x74;
    pub const APSB_EXTENTREF_TREE_TYPE: usize = 0x78;
    pub const APSB_SNAP_META_TREE_TYPE: usize = 0x7C;
    pub const APSB_OMAP_OID: usize = 0x80;
    pub const APSB_ROOT_TREE_OID: usize = 0x88;
    pub const APSB_EXTENTREF_TREE_OID: usize = 0x90;
    pub const APSB_SNAP_META_TREE_OID: usize = 0x98;
    pub const APSB_REVERT_TO_XID: usize = 0xA0;
    pub const APSB_REVERT_TO_SBLOCK_OID: usize = 0xA8;
    pub const APSB_NUM_FILES: usize = 0xB8;
    pub const APSB_NUM_DIRS: usize = 0xC0;
    pub const APSB_NUM_SYMLINKS: usize = 0xC8;
    pub const APSB_NUM_SNAPSHOTS: usize = 0xD8;
    pub const APSB_VOL_UUID: usize = 0xF0;
    pub const APSB_LAST_MOD_TIME: usize = 0x100;
    pub const APSB_FS_FLAGS: usize = 0x108;
    /// `apfs_volname` (`char[256]`) at 0x2C0.
    pub const APSB_VOLNAME: usize = 0x2C0;
    pub const APSB_VOLNAME_LEN: usize = 256;
    /// `apfs_snap_meta_ext_obj_id` (present in later APFS spec, optional if zero/short).
    pub const APSB_SNAP_META_EXT_OID: usize = 0x3C8;

    /// Volume encryption flags (`apfs_fs_flags`).
    pub const APFS_FS_UNENCRYPTED: u64 = 0x0000_0001;
    pub const APFS_FS_ONEKEY: u64 = 0x0000_0008;
    pub const APFS_FS_SPACES_KEYBAG: u64 = 0x0000_0010;
    pub const APFS_FS_CRYPTOFLAGS: u64 = 0x0000_000F;

    /// B-tree node `btree_node_phys_t` offsets (header is 56 bytes).
    pub const BTN_HDR_SIZE: usize = 56;
    pub const BTN_FLAGS: usize = 0x20;
    pub const BTN_LEVEL: usize = 0x22;
    pub const BTN_NKEYS: usize = 0x24;
    pub const BTN_TABLE_SPACE: usize = 0x28; // nloc_t { off: u16, len: u16 }
    pub const BTN_FREE_SPACE: usize = 0x2C;
    pub const BTN_DATA: usize = 0x38;

    pub const BTNODE_ROOT: u16 = 0x0001;
    pub const BTNODE_LEAF: u16 = 0x0002;
    pub const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;
    pub const BTNODE_HASHED: u16 = 0x0008;
    pub const BTNODE_NOHEADER: u16 = 0x0010;
    pub const BTOFF_INVALID: u16 = 0xFFFF;

    /// `btree_info_t` sits at the end of a `BTNODE_ROOT` node (40 bytes):
    /// `btree_info_fixed_t` (`0x00` flags, `0x04` node_size, `0x08` key_size, `0x0C` val_size),
    /// followed by `0x10` longest_key, `0x14` longest_val, `0x18` key_count, `0x20` node_count.
    pub const BTREE_INFO_SIZE: usize = 40;
    pub const BTREE_INFO_FIXED_KEY_SIZE: usize = 0x08;
    pub const BTREE_INFO_FIXED_VAL_SIZE: usize = 0x0C;
    pub const BTREE_INFO_KEY_COUNT: usize = 0x18;
    pub const BTREE_INFO_NODE_COUNT: usize = 0x20;

    /// File-system B-tree record types (`j_obj_types`, upper 4 bits of `obj_id_and_type`).
    pub const J_OBJ_ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;
    pub const J_OBJ_TYPE_SHIFT: u32 = 60;
    pub const APFS_TYPE_SNAP_METADATA: u8 = 1;
    pub const APFS_TYPE_EXTENT: u8 = 2;
    pub const APFS_TYPE_INODE: u8 = 3;
    pub const APFS_TYPE_XATTR: u8 = 4;
    pub const APFS_TYPE_SIBLING_LINK: u8 = 5;
    pub const APFS_TYPE_DSTREAM_ID: u8 = 6;
    pub const APFS_TYPE_CRYPTO_STATE: u8 = 7;
    pub const APFS_TYPE_FILE_EXTENT: u8 = 8;
    pub const APFS_TYPE_DIR_REC: u8 = 9;
    pub const APFS_TYPE_SNAP_NAME: u8 = 11;

    /// Well-known FS object IDs.
    pub const ROOT_DIR_INO_NUM: u64 = 2;
    pub const PRIV_DIR_INO_NUM: u64 = 3;

    /// `j_inode_val_t` fixed portion (92 bytes before xfields).
    pub const INODE_VAL_MIN_SIZE: usize = 92;
    pub const INODE_PARENT_ID: usize = 0x00;
    pub const INODE_PRIVATE_ID: usize = 0x08;
    pub const INODE_CREATE_TIME: usize = 0x10;
    pub const INODE_MOD_TIME: usize = 0x18;
    pub const INODE_CHANGE_TIME: usize = 0x20;
    pub const INODE_ACCESS_TIME: usize = 0x28;
    pub const INODE_INTERNAL_FLAGS: usize = 0x30;
    pub const INODE_NCHILDREN_OR_NLINK: usize = 0x38;
    pub const INODE_BSD_FLAGS: usize = 0x44;
    pub const INODE_OWNER: usize = 0x48;
    pub const INODE_GROUP: usize = 0x4C;
    pub const INODE_MODE: usize = 0x50;
    pub const INODE_UNCOMPRESSED_SIZE: usize = 0x54;

    pub const INODE_HAS_UNCOMPRESSED_SIZE: u64 = 0x0000_0001;
    pub const UF_COMPRESSED: u32 = 0x0000_0020;

    /// Inode extended field (`xf_blob_t` + `x_field_t`).
    pub const INO_EXT_TYPE_NAME: u8 = 4;
    pub const INO_EXT_TYPE_DSTREAM: u8 = 8;
    pub const INO_EXT_TYPE_DOCUMENT_ID: u8 = 3;
    pub const DSTREAM_SIZE: usize = 40;
    pub const DSTREAM_DATA_LEN: usize = 0x00;
    pub const DSTREAM_ALLOCED_SIZE: usize = 0x08;
    pub const DSTREAM_DEFAULT_CRYPTO_ID: usize = 0x10;

    /// `j_drec_hashed_key_t` (after 8-byte `j_key_t`).
    pub const DREC_NAME_LEN_AND_HASH: usize = 8;
    pub const DREC_NAME_LEN_MASK: u32 = 0x0000_03FF;
    pub const DREC_HASHED_NAME_OFF: usize = 12;
    /// `j_drec_key_t` (unhashed fallback: u16 name_len at 8, name at 10).
    pub const DREC_UNHASHED_NAME_LEN: usize = 8;
    pub const DREC_UNHASHED_NAME_OFF: usize = 10;

    /// `j_drec_val_t` (18 bytes).
    pub const DREC_VAL_MIN_SIZE: usize = 18;
    pub const DREC_VAL_FILE_ID: usize = 0;
    pub const DREC_VAL_DATE_ADDED: usize = 8;
    pub const DREC_VAL_FLAGS: usize = 16;
    pub const DREC_TYPE_MASK: u16 = 0x000F;
    pub const DT_DIR: u16 = 4;
    pub const DT_REG: u16 = 8;
    pub const DT_LNK: u16 = 10;

    /// `j_file_extent_key_t` (16 bytes) and `j_file_extent_val_t` (24 bytes).
    pub const EXT_KEY_MIN_SIZE: usize = 16;
    pub const EXT_KEY_LOGICAL_ADDR: usize = 8;
    pub const EXT_VAL_MIN_SIZE: usize = 24;
    pub const EXT_VAL_LEN_AND_FLAGS: usize = 0;
    pub const EXT_VAL_PHYS_BLOCK: usize = 8;
    pub const EXT_VAL_CRYPTO_ID: usize = 16;
    pub const EXT_LEN_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;

    /// `j_xattr_key_t` (after 8-byte `j_key_t`) and `j_xattr_val_t`.
    pub const XATTR_KEY_NAME_LEN: usize = 8;
    pub const XATTR_KEY_NAME_OFF: usize = 10;
    pub const XATTR_VAL_MIN_SIZE: usize = 4;
    pub const XATTR_VAL_FLAGS: usize = 0;
    pub const XATTR_VAL_DATA_LEN: usize = 2;
    pub const XATTR_VAL_DATA_OFF: usize = 4;
    pub const XATTR_DATA_STREAM: u16 = 0x0001;
    pub const XATTR_DATA_EMBEDDED: u16 = 0x0002;
    pub const XATTR_DSTREAM_OBJ_ID: usize = 0; // inside xdata when XATTR_DATA_STREAM

    /// `j_snap_metadata_val_t` (after 8-byte `j_key_t`, where obj_id is snap_xid).
    pub const SNAP_META_MIN_SIZE: usize = 50;
    pub const SNAP_META_EXTENTREF_OID: usize = 0x00;
    pub const SNAP_META_SBLOCK_OID: usize = 0x08;
    pub const SNAP_META_CREATE_TIME: usize = 0x10;
    pub const SNAP_META_CHANGE_TIME: usize = 0x18;
    pub const SNAP_META_INUM: usize = 0x20;
    pub const SNAP_META_EXTENTREF_TYPE: usize = 0x28;
    pub const SNAP_META_FLAGS: usize = 0x2C;
    pub const SNAP_META_NAME_LEN: usize = 0x30;
    pub const SNAP_META_NAME_OFF: usize = 0x32;

    /// Space manager `spaceman_phys_t` minimal offsets to locate chunk bitmap when available.
    pub const SM_DEV_MAIN: usize = 0x20 + 0x10; // dev[SD_MAIN] starts after sm_flags/block_size/chunks_per_cib/cibs_per_cab? Let's keep explicit constant in mod.rs
    pub const SM_BLOCK_SIZE: usize = 0x20;

    /// Safety bounds.
    pub const MAX_BLOCK_SIZE: u32 = 65_536;
    pub const MAX_CHECKPOINTS: usize = 256;
    pub const MAX_BTREE_DEPTH: u16 = 32;
    pub const MAX_BTREE_NODES: usize = 262_144;
    pub const MAX_RECORDS: usize = 1_000_000;
    pub const MAX_ORPHAN_SCAN_BLOCKS: u64 = 131_072; // 512 MiB at 4 KiB blocks
    pub const MAX_DIR_DEPTH: usize = 128;
    pub const MAX_DECOMP_BYTES: usize = 256 << 20;
}

// ---------------------------------------------------------------------------
// Apple transparent compression (`com.apple.decmpfs`)
// ---------------------------------------------------------------------------
pub(crate) mod decmpfs {
    pub const XATTR_DECMPFS: &str = "com.apple.decmpfs";
    pub const XATTR_RSRC: &str = "com.apple.ResourceFork";

    /// Header magic `"fpmc"` (`0x636D_7066` LE).
    pub const MAGIC: u32 = 0x636D_7066;
    pub const HDR_SIZE: usize = 16;
    pub const HDR_MAGIC: usize = 0x00;
    pub const HDR_TYPE: usize = 0x04;
    pub const HDR_UNCOMPRESSED_SIZE: usize = 0x08;

    /// Compression type codes.
    pub const TYPE_ZLIB_ATTR: u32 = 3;
    pub const TYPE_ZLIB_RSRC: u32 = 4;
    pub const TYPE_LZVN_ATTR: u32 = 7;
    pub const TYPE_LZVN_RSRC: u32 = 8;
    pub const TYPE_LZFSE_ATTR: u32 = 11;
    pub const TYPE_LZFSE_RSRC: u32 = 12;

    /// Default uncompressed chunk size in resource-fork compressed files (64 KiB).
    pub const CHUNK_SIZE: usize = 65_536;
    /// Maximum single resource-fork buffer read into memory.
    pub const MAX_RSRC_BYTES: usize = 128 << 20;
    /// Maximum expanded output size allowed when decompressing a file.
    pub const MAX_OUTPUT_BYTES: usize = 256 << 20;
}
