//! Read macOS volumes (HFS+, HFSX and APFS) directly and read-only.
//!
//! Layout constants are taken exclusively from public specifications:
//! - Apple Technical Note TN1150 ("HFS Plus Volume Format") for HFS+, HFSX and HFS+ journaling.
//! - Apple "Apple File System Reference" for APFS containers, volumes, checkpoints, object maps,
//!   file-system B-trees, snapshots and encryption flags.
//! - Apple open-source LZFSE (BSD-3-Clause, documented in `docs/licenses/lzfse.txt`) for
//!   `com.apple.decmpfs` LZVN and LZFSE payloads.
//!
//! No GPL source was consulted. Every offset, length, tree depth, node count and decompression
//! output size taken from disk is checked before use.

pub(crate) mod apfs;
pub(crate) mod app;
pub(crate) mod hfs;
pub(crate) mod layout;
#[cfg(test)]
pub(crate) mod tests;

use crate::error::{Error, Result};

/// Composes a Unicode string into Normalization Form C (NFC).
///
/// macOS HFS+ always stores filenames in decomposed NFD (for example Korean Hangul jamo
/// sequences) and APFS preserves NFD filenames created on macOS.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn compose_unicode_nfc(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    name.nfc().collect()
}

/// Normalizes macOS decomposed (NFD) filenames to composed (NFC) on non-macOS hosts so
/// Hangul and other combining character sequences display, filter, and extract cleanly on
/// Linux and Windows. On macOS the on-disk form is kept unchanged.
#[cfg(not(target_os = "macos"))]
pub(crate) fn normalize_mac_name(name: String) -> String {
    if name.is_ascii() {
        name
    } else {
        compose_unicode_nfc(&name)
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn normalize_mac_name(name: String) -> String {
    name
}

/// Which macOS filesystem or container family a region holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum MacKind {
    HfsPlus,
    HfsX,
    Apfs,
}

impl MacKind {
    /// Short lowercase name used in reports and `devices --source`.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::HfsPlus => "hfs+",
            Self::HfsX => "hfsx",
            Self::Apfs => "apfs",
        }
    }
}

/// Positional reads from the selected range of a source.
///
/// Mirrors `fs_fat::Media` so tests can run against in-memory images built byte by byte.
pub(crate) trait Media {
    /// Total bytes in the selected range.
    fn len(&self) -> u64;
    /// Fill `out` starting at byte `at`. Fails if out of range or I/O fails.
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()>;
    /// True once any read zero-filled an unreadable sector.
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

/// Recognize HFS+, HFSX (including HFS wrapper) or APFS from the head bytes of a region.
///
/// Returns `(kind, optional_label)`. Does not follow alternate volume headers at the end of the
/// region; use [`probe_reader`] when the full range is readable.
pub(crate) fn probe_head(head: &[u8]) -> Option<(MacKind, Option<String>)> {
    if let Some((kind, _offset)) = hfs::probe_head(head) {
        return Some((kind, None));
    }
    if apfs::probe_head(head) {
        return Some((MacKind::Apfs, None));
    }
    None
}

/// Recognize HFS+, HFSX (including HFS wrapper) or APFS and report its total size in bytes.
pub(crate) fn probe_geometry(head: &[u8]) -> Option<(MacKind, u64)> {
    if let Some((kind, embed_off)) = hfs::probe_head(head) {
        let vh_off = usize::try_from(embed_off.checked_add(layout::hfs::VH_OFFSET)?).ok()?;
        let vh = head.get(vh_off..vh_off.checked_add(layout::hfs::VH_SIZE)?)?;
        let block_size = u64::from(be32(vh, layout::hfs::VH_BLOCK_SIZE)?);
        let total_blocks = u64::from(be32(vh, layout::hfs::VH_TOTAL_BLOCKS)?);
        let bytes = embed_off.checked_add(block_size.checked_mul(total_blocks)?)?;
        return (bytes > 0).then_some((kind, bytes));
    }
    if apfs::probe_head(head) {
        let bs = u64::from(le32(head, layout::apfs::NX_BLOCK_SIZE)?);
        let count = le64(head, layout::apfs::NX_BLOCK_COUNT)?;
        let bytes = bs.checked_mul(count)?;
        return (bytes > 0).then_some((MacKind::Apfs, bytes));
    }
    None
}

/// Recognize HFS+, HFSX or APFS from an opened reader, including the HFS+ alternate volume
/// header 1024 bytes before the end of the region.
pub(crate) fn probe_reader(reader: &crate::safety::reader::BlockReader) -> Option<MacKind> {
    let mut head = [0u8; 4096];
    let n = usize::try_from(reader.length.min(head.len() as u64)).ok()?;
    let slice = head.get_mut(..n)?;
    if reader.read_shared(0, slice).is_ok()
        && let Some((kind, _)) = probe_head(slice)
    {
        return Some(kind);
    }
    if reader.length >= 1536 {
        let mut alt = [0u8; 512];
        let at = reader.length.checked_sub(1024)?;
        if reader.read_shared(at, &mut alt).is_ok()
            && let Some(kind) = hfs::probe_volume_header(&alt)
        {
            return Some(kind);
        }
    }
    None
}

/// Build an `Error::Invalid` describing a malformed or unsupported macOS filesystem structure.
pub(super) fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}

pub(super) fn be16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_be_bytes)
}

pub(super) fn be32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_be_bytes)
}

pub(super) fn be64(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(8)?)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_be_bytes)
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

pub(super) fn u8_at(b: &[u8], at: usize) -> Option<u8> {
    b.get(at).copied()
}

/// Read `len` bytes starting at `at`, rejecting lengths above `cap` or reads past EOF.
pub(super) fn read_vec(media: &mut impl Media, at: u64, len: u64, cap: u64) -> Result<Vec<u8>> {
    if len > cap {
        return Err(invalid(format!(
            "a macOS filesystem structure of {len} bytes exceeds the {cap}-byte bound"
        )));
    }
    let end = at
        .checked_add(len)
        .ok_or_else(|| invalid("read offset overflow"))?;
    if end > media.len() {
        return Err(invalid(format!(
            "a read at byte {at} of {len} bytes lies past the end of the {}-byte region",
            media.len()
        )));
    }
    let size = usize::try_from(len).map_err(|_| invalid("read length does not fit memory"))?;
    let mut out = vec![0u8; size];
    media.read(at, &mut out)?;
    Ok(out)
}

/// Convert HFS+ timestamp (seconds since 1904-01-01 UTC) to Unix timestamp (seconds since 1970-01-01 UTC).
/// Returns `None` for zero (unset).
pub(super) fn hfs_time_to_unix(mac_secs: u32) -> Option<i64> {
    if mac_secs == 0 {
        return None;
    }
    const EPOCH_DIFF: i64 = 2_082_844_800;
    Some(i64::from(mac_secs) - EPOCH_DIFF)
}

/// Convert APFS timestamp (nanoseconds since 1970-01-01 UTC) to Unix seconds.
/// Returns `None` for zero (unset).
pub(super) fn apfs_time_to_unix(nanos: u64) -> Option<i64> {
    if nanos == 0 {
        return None;
    }
    i64::try_from(nanos / 1_000_000_000).ok()
}

/// Escape control bytes and slashes inside a single path component without losing readability.
pub(super) fn sanitize_component(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        match ch {
            '/' | '\0' => out.push('_'),
            c if c.is_control() => {
                for b in c.encode_utf8(&mut [0u8; 4]).as_bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            c => out.push(c),
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        "_".into()
    } else {
        out
    }
}
