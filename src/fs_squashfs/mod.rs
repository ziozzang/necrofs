//! Pure-Rust, zero-GPL-source read-only reader for SquashFS v4.0 (LE `hsqs`).
//!
//! Supports uncompressed, gzip/zlib (`flate2`), zstd (`zstd`), and raw LZ4
//! (`src/disk/container/forensic_codecs.rs`) data and 8 KiB metadata blocks, fragment
//! tables, and basic & extended file/directory/symlink inodes. Zero new external crates.

pub(crate) mod app;
pub(crate) mod volume;

use crate::{
    error::{Error, Result},
    safety::reader::BlockReader,
};

pub(crate) const SQUASHFS_MAGIC: u32 = 0x7371_7368; // "hsqs" LE
pub(crate) const SQUASHFS_SB_SIZE: usize = 96;

/// Bounded positional read abstraction so SquashFS parsers stay unit-testable.
pub(crate) trait Media {
    fn len(&self) -> u64;
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()>;
    fn impaired(&self) -> bool;
}

impl Media for BlockReader {
    fn len(&self) -> u64 {
        self.length
    }

    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        BlockReader::read(self, at, out)
    }

    fn impaired(&self) -> bool {
        BlockReader::impaired(self)
    }
}

/// Shared media wrapper for read-only `&BlockReader` probes and integrity checks.
pub(crate) struct SharedReader<'a>(pub(crate) &'a BlockReader);

impl Media for SharedReader<'_> {
    fn len(&self) -> u64 {
        self.0.length
    }

    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.0.read_shared(at, out)
    }

    fn impaired(&self) -> bool {
        self.0.impaired()
    }
}

pub(crate) fn invalid(msg: impl Into<String>) -> Error {
    Error::Invalid(msg.into())
}

pub(crate) fn read_vec(media: &mut impl Media, at: u64, len: u64, max_len: u64) -> Result<Vec<u8>> {
    if len > max_len {
        return Err(invalid(format!(
            "SquashFS read {len} exceeds safety bound {max_len}"
        )));
    }
    let end = at
        .checked_add(len)
        .ok_or_else(|| invalid("SquashFS offset overflow"))?;
    if end > media.len() {
        return Err(invalid(format!(
            "SquashFS read [{at}..{end}) exceeds source length {}",
            media.len()
        )));
    }
    let size = usize::try_from(len).map_err(|_| invalid("SquashFS read length overflows usize"))?;
    let mut buf = vec![0u8; size];
    if size > 0 {
        media.read(at, &mut buf)?;
    }
    Ok(buf)
}

/// Sanitize one path component so untrusted names cannot cause path traversal.
pub(crate) fn sanitize_component(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|&c| c != '\0' && c != '/' && c != '\\')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "unnamed".into()
    } else {
        trimmed.to_owned()
    }
}

/// Fast header probe returning `Some(())` for a SquashFS v4.0 little-endian image.
pub(crate) fn probe_head(head: &[u8]) -> Option<()> {
    if head.len() < SQUASHFS_SB_SIZE {
        return None;
    }
    let magic = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let major = u16::from_le_bytes([head[0x1C], head[0x1D]]);
    let minor = u16::from_le_bytes([head[0x1E], head[0x1F]]);
    let block_size = u32::from_le_bytes([head[0x0C], head[0x0D], head[0x0E], head[0x0F]]);
    let block_log = u16::from_le_bytes([head[0x16], head[0x17]]);
    if magic == SQUASHFS_MAGIC
        && major == 4
        && minor == 0
        && block_size.is_power_of_two()
        && (4096..=1_048_576).contains(&block_size)
        && (1u32 << block_log) == block_size
    {
        Some(())
    } else {
        None
    }
}
