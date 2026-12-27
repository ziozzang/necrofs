//! Read Linux XFS (v4 and v5 with CRC32C) filesystems directly and read-only.
//!
//! Layout constants follow the public *XFS Algorithms & Data Structures* specification
//! (see `docs/ONDISK.md`). Zero GPL source was consulted and no external crates were added;
//! v5 CRC32C reuses [`crate::fs_ext::kernel_crc32c`]. Every disk-derived offset, length,
//! count, tree depth, and buffer allocation is bounds-checked and capped.

pub(crate) mod ag;
pub(crate) mod app;
pub(crate) mod dir;
pub(crate) mod inode;
pub(crate) mod journal;
pub(crate) mod layout;
pub(crate) mod superblock;
pub(crate) mod volume;

pub(crate) use superblock::Superblock;
pub(crate) use volume::Volume;

use crate::error::{Error, Result};

/// Positional reads from the selected range of a source.
///
/// Mirrors `fs_fat::Media`, `fs_mac::Media`, and `fs_ntfs::Media` so tests can use
/// in-memory synthetic XFS images while CLI commands pass `safety::reader::BlockReader`.
pub(crate) trait Media {
    /// Total readable bytes in the selected range.
    fn len(&self) -> u64;
    /// Fill `out` starting at byte `at`. Fails on out-of-bounds or I/O error.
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

/// Summary returned by [`probe`] when the head bytes contain a valid XFS superblock header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProbeInfo {
    /// XFS format version (4 or 5).
    pub version: u8,
    /// Block size in bytes.
    pub block_size: u32,
    /// Sector size in bytes.
    pub sector_size: u16,
    /// Total filesystem size in bytes (`sb_dblocks * sb_blocksize`).
    pub total_bytes: u64,
    /// Optional volume label (`sb_fname`).
    pub label: Option<String>,
    /// Filesystem UUID (`sb_uuid`).
    pub uuid: [u8; 16],
    /// True when a v5 superblock failed its CRC32C check (still recognized so `check` reports it).
    pub crc_ok: Option<bool>,
}

/// Probe the first bytes of a region for an XFS superblock (`"XFSB"` at offset 0).
///
/// Validates magic, version (4 or 5), power-of-two geometry, log2 fields, and AG bounds.
/// Does not reject a v5 superblock solely for a bad CRC32C so `necrofs check` can diagnose it.
pub(crate) fn probe(head: &[u8]) -> Option<ProbeInfo> {
    let sb = Superblock::parse(head, u64::MAX).ok()?;
    let crc_ok = if sb.is_v5() && head.len() >= usize::from(sb.sectsize) {
        Some(verify_crc32c(
            &head[..usize::from(sb.sectsize)],
            layout::SB_CRC,
        ))
    } else {
        None
    };
    Some(ProbeInfo {
        version: sb.version,
        block_size: sb.blocksize,
        sector_size: sb.sectsize,
        total_bytes: sb.total_bytes()?,
        label: sb.label.clone(),
        uuid: sb.uuid,
        crc_ok,
    })
}

/// Compute XFS CRC32C (Castagnoli, initial `!0`, final `!0`) over `bytes` with the
/// 4-byte checksum slot at `csum_off..csum_off + 4` treated as zero bytes.
///
/// Reuses [`crate::fs_ext::kernel_crc32c`] with zero heap allocation.
pub(crate) fn crc32c(bytes: &[u8], csum_off: usize) -> Option<u32> {
    let end = csum_off.checked_add(4)?;
    if end > bytes.len() {
        return None;
    }
    let prefix = bytes.get(..csum_off)?;
    let suffix = bytes.get(end..)?;
    let mut c = crate::fs_ext::kernel_crc32c(!0u32, prefix);
    c = crate::fs_ext::kernel_crc32c(c, &[0u8; 4]);
    c = crate::fs_ext::kernel_crc32c(c, suffix);
    Some(!c)
}

/// Verify an XFS v5 CRC32C field (`__le32` on disk per `xfs_end_cksum`) at `csum_off`
/// over the entire slice `bytes`.
pub(crate) fn verify_crc32c(bytes: &[u8], csum_off: usize) -> bool {
    let Some(stored) = le32(bytes, csum_off) else {
        return false;
    };
    crc32c(bytes, csum_off) == Some(stored)
}

/// Verify a little-endian XFS log record header CRC32C (`h_crc` at `0x20`).
pub(crate) fn verify_crc32c_le(bytes: &[u8], csum_off: usize) -> bool {
    let Some(stored) = le32(bytes, csum_off) else {
        return false;
    };
    crc32c(bytes, csum_off) == Some(stored)
}

/// Build an `Error::Invalid` describing a malformed or unsupported XFS structure.
pub(super) fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}

pub(super) fn u8_at(b: &[u8], at: usize) -> Option<u8> {
    b.get(at).copied()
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

/// Format a 16-byte UUID in canonical lowercase hyphenated form.
pub(super) fn format_uuid(uuid: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        uuid[0],
        uuid[1],
        uuid[2],
        uuid[3],
        uuid[4],
        uuid[5],
        uuid[6],
        uuid[7],
        uuid[8],
        uuid[9],
        uuid[10],
        uuid[11],
        uuid[12],
        uuid[13],
        uuid[14],
        uuid[15]
    )
}

/// Escape slashes, NULs, and control bytes inside a single directory path component.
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
