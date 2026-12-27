//! Read exFAT, FAT32, FAT16 and FAT12 volumes for deleted files, without a journal.
//!
//! These formats keep no history. A deleted file leaves its directory entry with one byte
//! changed (FAT: the first name byte becomes 0xE5; exFAT: the InUse bit of each entry is
//! cleared) and its clusters marked free. The name, size, time and first cluster survive;
//! FAT12/16/32 forget the rest of the cluster chain. Where the clusters were is therefore
//! recorded for files of one cluster and for exFAT files written contiguously
//! (NoFatChain), and assumed everywhere else. No result is ever VERIFIED (D97).
//!
//! The volume is opened from its boot sector (FAT32 and exFAT fall back to their backup
//! copies), the FAT copies are compared, the directory tree is walked with bounded work,
//! and each deleted entry becomes a candidate in the same form as the Ext engines produce.
//! Every length and offset taken from the disk is checked before it is used.

pub(crate) mod boot;
pub(crate) mod content;
pub(crate) mod dir;
pub(crate) mod exfat;
pub(crate) mod layout;
pub(crate) mod table;
pub(crate) mod walk;

pub(crate) mod app;
#[cfg(test)]
pub(crate) mod tests;

pub(crate) use content::Volume;

use crate::error::{Error, Result};

/// Which member of the family a volume is. Decided from the boot sector alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    Fat12,
    Fat16,
    Fat32,
    Exfat,
}

impl Kind {
    /// Short lowercase name for reports, the same that `devices` prints.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Fat12 => "fat12",
            Self::Fat16 => "fat16",
            Self::Fat32 => "fat32",
            Self::Exfat => "exfat",
        }
    }
}

/// Positional reads from the selected range of a source.
///
/// `BlockReader` zero-fills sectors that stay unreadable and records them, which makes
/// `impaired` true. The tests read images built in memory.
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

/// Recognize a FAT or exFAT boot sector in the first 512 bytes of a region.
///
/// Requires the 55 AA signature, a jump instruction and a self-consistent BPB, then
/// decides FAT12, FAT16 or FAT32 from the count of clusters as fatgen103 section 4
/// prescribes; the type string at byte 54 or 82 is never trusted. Returns None for an
/// MBR, an NTFS boot sector or anything else.
pub(crate) fn probe(first: &[u8]) -> Option<(Kind, Option<String>)> {
    boot::recognize(first).map(|b| (b.kind, b.label))
}

/// Recognize a FAT or exFAT boot sector and also report its volume length in bytes.
pub(crate) fn probe_geometry(first: &[u8]) -> Option<(Kind, u64, Option<String>)> {
    boot::recognize(first).map(|b| (b.kind, b.geometry.volume_bytes, b.label))
}

/// Like `probe`, but also looks where FAT32 (sector 6) and exFAT (sector 12) keep their
/// backup boot sectors, as far as `head` reaches. Used to list regions.
pub(crate) fn probe_head(head: &[u8]) -> Option<(Kind, Option<String>)> {
    if let Some(found) = probe(head) {
        return Some(found);
    }
    (9..=12u32).find_map(|shift| {
        [(6usize, false), (12, true)]
            .iter()
            .find_map(|&(sector, exfat)| {
                let at = sector << shift;
                let found = probe(head.get(at..at.checked_add(512)?)?)?;
                ((found.0 == Kind::Exfat) == exfat).then_some(found)
            })
    })
}

/// Probe backup boot locations for FAT32 (sector 6) and exFAT (sectors 12..23, checksum-verified)
/// across standard sector sizes (512..=4096 bytes) using positional reads.
pub(crate) fn probe_backup_at<F>(len: u64, mut read_at: F) -> Option<(Kind, Option<String>)>
where
    F: FnMut(u64, &mut [u8]) -> Option<()>,
{
    let mut sector_buf = [0u8; 512];
    for shift in 9..=12u32 {
        let sector = 1u64 << shift;
        let fat32_at = 6 * sector;
        if fat32_at.checked_add(512).is_some_and(|e| e <= len)
            && read_at(fat32_at, &mut sector_buf).is_some()
            && let Some(b) = boot::recognize(&sector_buf)
            && b.kind == Kind::Fat32
            && u64::from(b.geometry.bytes_per_sector) == sector
        {
            return Some((Kind::Fat32, b.label));
        }
        let exfat_at = 12 * sector;
        let exfat_len = 12 * sector;
        if exfat_at.checked_add(exfat_len).is_some_and(|e| e <= len)
            && read_at(exfat_at, &mut sector_buf).is_some()
            && let Some(b) = boot::recognize(&sector_buf)
            && b.kind == Kind::Exfat
            && u64::from(b.geometry.bytes_per_sector) == sector
        {
            let mut region = vec![0u8; exfat_len as usize];
            if read_at(exfat_at, &mut region).is_some()
                && boot::exfat_region_ok(&region, sector as usize)
            {
                return Some((Kind::Exfat, b.label));
            }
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
            "a FAT structure of {len} bytes exceeds the {cap}-byte bound"
        )));
    }
    let end = at
        .checked_add(len)
        .ok_or_else(|| invalid("FAT read offset overflows"))?;
    if end > media.len() {
        return Err(invalid(format!(
            "a FAT structure at byte {at} of {len} bytes lies past the end of the {}-byte volume",
            media.len()
        )));
    }
    let size = usize::try_from(len).map_err(|_| invalid("FAT read too large"))?;
    let mut out = vec![0; size];
    media.read(at, &mut out)?;
    Ok(out)
}
