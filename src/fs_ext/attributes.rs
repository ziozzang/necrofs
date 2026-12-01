//! Exact historical inode attributes, including ext epoch and subsecond bits.
use super::layout::*;
use crate::error::Result;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub seconds_low: u32,
    pub extra: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Attributes {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub atime: Stamp,
    pub mtime: Stamp,
    pub ctime: Stamp,
    pub crtime: Option<Stamp>,
}

impl Attributes {
    /// Decode available inode fields, reporting truncated or inconsistent lengths.
    pub(crate) fn read(b: &[u8]) -> Result<Self> {
        let end = if b.len() > I_EXTRA_SIZE {
            (I_EXTRA_SIZE + usize::from(le16(b, I_EXTRA_SIZE)?)).min(b.len())
        } else {
            I_EXTRA_SIZE
        };
        let stamp = |base, extra| -> Result<Stamp> {
            Ok(Stamp {
                seconds_low: le32(b, base)?,
                extra: if extra + 4 <= end { le32(b, extra)? } else { 0 },
            })
        };
        Ok(Self {
            mode: le16(b, I_MODE)?,
            uid: u32::from(le16(b, I_UID)?) | u32::from(le16(b, I_UID_HI)?) << 16,
            gid: u32::from(le16(b, I_GID)?) | u32::from(le16(b, I_GID_HI)?) << 16,
            atime: stamp(I_ATIME, I_ATIME_EXTRA)?,
            mtime: stamp(I_MTIME, I_MTIME_EXTRA)?,
            ctime: stamp(I_CTIME, I_CTIME_EXTRA)?,
            crtime: (I_CRTIME + 4 <= end)
                .then(|| stamp(I_CRTIME, I_CRTIME_EXTRA))
                .transpose()?,
        })
    }
}
