use crate::error::{Error, Result};

pub(crate) const SUPER_OFFSET: u64 = 1024;
pub(crate) const SUPER_SIZE: usize = 1024;
pub(crate) const BLOCKS_LO: usize = 0x04;
pub(crate) const FIRST_DATA: usize = 0x14;
pub(crate) const LOG_BLOCK_SIZE: usize = 0x18;
pub(crate) const LOG_CLUSTER_SIZE: usize = 0x1c;
pub(crate) const BLOCKS_PER_GROUP: usize = 0x20;
pub(crate) const MAGIC: usize = 0x38;
pub(crate) const REVISION: usize = 0x4c;
pub(crate) const INODE_SIZE: usize = 0x58;
pub(crate) const COMPAT: usize = 0x5c;
pub(crate) const INCOMPAT: usize = 0x60;
pub(crate) const RO_COMPAT: usize = 0x64;
pub(crate) const JOURNAL_UUID: usize = 0xd0;
pub(crate) const JOURNAL_DEV: usize = 0xe4;
pub(crate) const DESC_SIZE: usize = 0xfe;
pub(crate) const BLOCKS_HI: usize = 0x150;

/// Read a fixed-width field or report the offset of a short record.
pub(crate) fn field<const N: usize>(b: &[u8], offset: usize) -> Result<[u8; N]> {
    b.get(offset..)
        .and_then(|s| s.first_chunk::<N>())
        .copied()
        .ok_or_else(|| Error::Invalid(format!("truncated field at {offset:#x}")))
}

/// Decode a bounded little-endian Ext u16.
pub(crate) fn le16(b: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(field(b, offset)?))
}

/// Decode a bounded little-endian Ext u32.
pub(crate) fn le32(b: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(field(b, offset)?))
}

pub(crate) const BLOCK_GROUP_NR: usize = 0x5a;
pub(crate) const UUID: usize = 0x68;
pub(crate) const CHECKSUM_SEED: usize = 0x270;
pub(crate) const BG_CHECKSUM: usize = 0x1e;
pub(crate) const INODES: usize = 0;
pub(crate) const INODES_PER_GROUP: usize = 0x28;
pub(crate) const BG_BLOCK_BITMAP: usize = 0;
pub(crate) const BG_INODE_BITMAP: usize = 4;
pub(crate) const BG_INODE_TABLE: usize = 8;
pub(crate) const BG_FLAGS: usize = 0x12;
pub(crate) const BG_HIGH_DELTA: usize = 0x20;

pub(crate) const I_MODE: usize = 0;
pub(crate) const I_UID: usize = 0x02;
pub(crate) const I_SIZE_LO: usize = 0x04;
pub(crate) const I_ATIME: usize = 0x08;
pub(crate) const I_CTIME: usize = 0x0c;
pub(crate) const I_MTIME: usize = 0x10;
pub(crate) const I_DTIME: usize = 0x14;
pub(crate) const I_GID: usize = 0x18;
pub(crate) const I_GID_HI: usize = 0x7a;
pub(crate) const I_CRTIME: usize = 0x90;
pub(crate) const I_CRTIME_EXTRA: usize = 0x94;
pub(crate) const I_LINKS: usize = 0x1a;
pub(crate) const I_FLAGS: usize = 0x20;
pub(crate) const I_BLOCK: usize = 0x28;
pub(crate) const I_GENERATION: usize = 0x64;
pub(crate) const I_SIZE_HI: usize = 0x6c;
pub(crate) const I_UID_HI: usize = 0x78;
pub(crate) const I_EXTRA_SIZE: usize = 0x80;
pub(crate) const I_CTIME_EXTRA: usize = 0x84;
pub(crate) const I_MTIME_EXTRA: usize = 0x88;
pub(crate) const I_ATIME_EXTRA: usize = 0x8c;

pub(crate) const EH_MAGIC: usize = 0;
pub(crate) const EH_ENTRIES: usize = 2;
pub(crate) const EH_MAX: usize = 4;
pub(crate) const EH_DEPTH: usize = 6;
pub(crate) const EH_BYTES: usize = 12;
pub(crate) const EXTENT_BYTES: usize = 12;
pub(crate) const EE_LOGICAL: usize = 0;
pub(crate) const EE_LEN: usize = 4;
pub(crate) const EE_HI: usize = 6;
pub(crate) const EE_LO: usize = 8;
pub(crate) const EI_LO: usize = 4;
pub(crate) const EI_HI: usize = 8;
pub(crate) const DE_INODE: usize = 0;
pub(crate) const DE_RECORD: usize = 4;
pub(crate) const DE_NAME_LEN: usize = 6;
pub(crate) const DX_DOTDOT_NAME: usize = 20;
pub(crate) const DX_RESERVED: usize = 24;
pub(crate) const DX_INFO_LENGTH: usize = 29;
pub(crate) const DE_FILE_TYPE: usize = 7;
pub(crate) const DE_NAME: usize = 8;

pub(crate) const JOURNAL_INO: usize = 0xe0;
pub(crate) const JOURNAL_BACKUP: usize = 0x10c;
pub(crate) const J_MAGIC: u32 = 0xc03b3998;
pub(crate) const J_KIND: usize = 4;
pub(crate) const J_SEQ: usize = 8;
pub(crate) const J_BLOCK_SIZE: usize = 12;
pub(crate) const J_MAXLEN: usize = 16;
pub(crate) const J_FIRST: usize = 20;
pub(crate) const J_SEQUENCE: usize = 24;
pub(crate) const J_START: usize = 28;
pub(crate) const J_COMPAT: usize = 36;
pub(crate) const J_FEATURES: usize = 40;
pub(crate) const J_UUID: usize = 48;
pub(crate) const J_COMMIT_TIME: usize = 48;
pub(crate) const J_FC_BLOCKS: usize = 84;
pub(crate) const J_HEADER: usize = 12;
pub(crate) const J_REVOKE_COUNT: usize = 12;
pub(crate) const J_COMMIT_CSUM: usize = 16;
pub(crate) const J_SUPER_CSUM: usize = 252;
pub(crate) fn be32(b: &[u8], off: usize) -> Result<u32> {
    Ok(u32::from_be_bytes(field(b, off)?))
}
pub(crate) fn be16(b: &[u8], off: usize) -> Result<u16> {
    Ok(u16::from_be_bytes(field(b, off)?))
}

pub(super) const RESERVED_GDT: usize = 0xce;
pub(super) const BACKUP_GROUPS: usize = 0x24c;

// Superblock identity fields used to locate a filesystem inside a whole disk.
pub(crate) const STATE: usize = 0x3a;
pub(crate) const ERRORS: usize = 0x3c;
pub(crate) const CREATOR_OS: usize = 0x48;
pub(crate) const VOLUME_NAME: usize = 0x78;
