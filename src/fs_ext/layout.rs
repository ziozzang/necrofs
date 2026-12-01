use crate::error::{Error, Result};

pub(crate) const SUPER_OFFSET: u64 = 1024;
pub(crate) const SUPER_SIZE: usize = 1024;
pub(crate) const BLOCKS_LO: usize = 0x04;
pub(crate) const FIRST_DATA: usize = 0x14;
pub(crate) const LOG_BLOCK_SIZE: usize = 0x18;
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

pub(crate) fn field<const N: usize>(b: &[u8], offset: usize) -> Result<[u8; N]> {
    b.get(offset..)
        .and_then(|s| s.first_chunk::<N>())
        .copied()
        .ok_or_else(|| Error::Invalid(format!("truncated field at {offset:#x}")))
}

pub(crate) fn le16(b: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(field(b, offset)?))
}

pub(crate) fn le32(b: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(field(b, offset)?))
}
