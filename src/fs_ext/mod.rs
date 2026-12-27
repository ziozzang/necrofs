pub(crate) mod attributes;
mod content;
pub(crate) mod dirent;
pub(crate) use dirent::escaped;
pub(crate) mod history;
pub(crate) mod jbd2;
pub(crate) mod layout;
pub(crate) mod live;
pub(crate) mod mapping;
pub(crate) use mapping::Run;
pub(crate) mod recovery;
pub(crate) mod superblock;
pub(crate) mod volume;

mod carve;
pub(crate) use carve::{Boundary, Earlier, Limits, QuietBlocks, SweepState};
mod formats;

mod auxiliary;
mod directory_names;
mod naming;
pub(crate) use naming::NameStatus;

/// Continue a CRC32C the way the kernel does: no inversion before or after.
pub(crate) fn kernel_crc32c(previous: u32, data: &[u8]) -> u32 {
    !crc32c::crc32c_append(!previous, data)
}

/// Continue the kernel's CRC-16 (reflected polynomial 0xA001, no final inversion).
pub(crate) fn kernel_crc16(mut crc: u16, data: &[u8]) -> u16 {
    for byte in data {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// How far a history read may go beyond the journal it has located.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Effort {
    /// Journal evidence only. Never search the whole source for a lost journal.
    Quick,
    Full,
}

/// Overlay the committed, not yet checkpointed journal blocks in memory.
/// Every reader sees this replayed state. Home blocks of a crashed filesystem are stale.
fn install_replay(
    vol: &mut volume::Volume<'_>,
    journal: &jbd2::Journal,
) -> crate::error::Result<usize> {
    if !vol.fs.needs_recovery {
        return Ok(0);
    }
    let blocks = journal.overlay(true)?;
    let count = blocks.len();
    vol.install(blocks);
    Ok(count)
}
