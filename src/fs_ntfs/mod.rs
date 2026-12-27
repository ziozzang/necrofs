//! Read NTFS volumes for live files and deleted MFT records, with `$UsnJrnl` and `$LogFile`.
//!
//! Implemented strictly from public NTFS on-disk format documentation (see `docs/ONDISK.md`)
//! with no GPL source code and no extra dependencies. Every offset, length, runlist, fixup
//! array, extension chain, directory walk, log scan, and LZNT1 output buffer is bounds-checked
//! and capped. BitLocker (`-FVE-FS-`) and EFS-encrypted streams are reported honestly rather
//! than guessed.

pub(crate) mod app;
pub(crate) mod journal;
pub(crate) mod layout;
pub(crate) mod lznt1;
pub(crate) mod mft;
pub(crate) mod runs;
#[cfg(test)]
pub(crate) mod tests;
pub(crate) mod volume;

pub(crate) use volume::Volume;

use crate::error::{Error, Result};

/// Positional reads from the selected range of a source.
///
/// Mirrors `fs_fat::Media` so tests can feed synthetic byte images in memory while commands
/// pass `safety::reader::BlockReader`.
pub(crate) trait Media {
    /// Bytes in the selected range.
    fn len(&self) -> u64;
    /// Fill `out` from `at`. Fails past the end.
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()>;
    /// True once any read returned zeros for an unreadable sector.
    fn impaired(&self) -> bool;
}

impl Media for crate::safety::reader::BlockReader {
    fn len(&self) -> u64 {
        self.length
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        crate::safety::reader::BlockReader::read(self, at, out)
    }
    fn impaired(&self) -> bool {
        crate::safety::reader::BlockReader::impaired(self)
    }
}

/// Result of inspecting a candidate NTFS boot sector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeKind {
    /// Valid NTFS boot sector (`"NTFS    "` with consistent geometry and `0x55AA`).
    Ntfs,
    /// BitLocker volume header (`"-FVE-FS-"`). Encrypted and unreadable without a key.
    BitLocker,
}

/// Recognize a valid NTFS boot sector in the first 512 bytes of a region.
///
/// Does not match bare `"NTFS    "` bytes lacking a valid BPB and `0x55AA` signature, and
/// does not match BitLocker headers (use [`probe_kind`] when BitLocker matters).
pub(crate) fn probe(first: &[u8]) -> Option<layout::BootGeometry> {
    layout::parse_boot_sector(first)
}

/// Distinguish valid NTFS from BitLocker in the first 512 bytes of a region.
pub(crate) fn probe_kind(first: &[u8]) -> Option<ProbeKind> {
    if layout::is_bitlocker(first) {
        return Some(ProbeKind::BitLocker);
    }
    layout::parse_boot_sector(first).map(|_| ProbeKind::Ntfs)
}

/// Check the last sector of a region for an NTFS backup boot sector when sector 0 is unusable.
///
/// Tries standard sector sizes (512, 4096, 1024, 2048). Returns the geometry if found.
pub(crate) fn probe_backup_at<F>(len: u64, mut read_at: F) -> Option<layout::BootGeometry>
where
    F: FnMut(u64, &mut [u8]) -> Option<()>,
{
    let mut sector = [0u8; 512];
    for sector_size in [512u64, 4096, 1024, 2048] {
        let Some(at) = len.checked_sub(sector_size) else {
            continue;
        };
        if read_at(at, &mut sector).is_some()
            && let Some(geom) = layout::parse_boot_sector(&sector)
            && u64::from(geom.bytes_per_sector) == sector_size
        {
            return Some(geom);
        }
    }
    None
}

pub(super) fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}

pub(super) fn le16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
}

pub(super) fn le32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
}

pub(super) fn le64(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(8)?)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_le_bytes)
}

pub(super) fn byte(b: &[u8], at: usize) -> Option<u8> {
    b.get(at).copied()
}

/// Read `len` bytes at `at` into a new buffer, refusing lengths above `cap`.
pub(super) fn read_vec(media: &mut impl Media, at: u64, len: u64, cap: u64) -> Result<Vec<u8>> {
    if len > cap {
        return Err(invalid(format!(
            "an NTFS structure of {len} bytes exceeds the {cap}-byte bound"
        )));
    }
    let end = at
        .checked_add(len)
        .ok_or_else(|| invalid("NTFS read offset overflows"))?;
    if end > media.len() {
        return Err(invalid(format!(
            "an NTFS structure at byte {at} of {len} bytes lies past the end of the {}-byte volume",
            media.len()
        )));
    }
    let size = usize::try_from(len).map_err(|_| invalid("NTFS read too large"))?;
    let mut out = vec![0; size];
    media.read(at, &mut out)?;
    Ok(out)
}
