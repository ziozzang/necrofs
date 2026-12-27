//! Pure-Rust, zero-GPL-source read-only recovery engine for Linux Btrfs volumes.
//!
//! All on-disk layouts follow the public Btrfs On-Disk Format specification
//! (`https://btrfs.readthedocs.io/en/latest/On-disk-format.html`). Zero GPL source code
//! was consulted. Supports:
//! - Primary superblock at 64 KiB and mirrors at 64 MiB and 256 GiB.
//! - Checksums: CRC32C (`csum_type = 0`), xxHash64 (`csum_type = 1`), SHA-256 (`csum_type = 2`),
//!   and honest notice for BLAKE2b (`csum_type = 3`) or unknown algorithms.
//! - Chunk Tree logical-to-physical mapping (`SINGLE`, `DUP`, `RAID0`, `RAID1`, `RAID1C3`, `RAID1C4`)
//!   with honest diagnostics for incomplete multi-device stripes and unsupported RAID5/6/10.
//! - Subvolumes and snapshots (`ROOT_ITEM` 132, `ROOT_REF` 156); deleted files surviving in
//!   snapshots are emitted with `Engine::Snapshot`.
//! - FS tree (`INODE_ITEM` 1, `DIR_ITEM` 84, `DIR_INDEX` 96, `EXTENT_DATA` 108, `XATTR_ITEM` 24)
//!   with inline, regular, sparse/prealloc, reflink/clone (`CLONED_EXTENT`), and transparent
//!   zlib/LZO/zstd decompression plus full MACB timestamps (`atime`, `mtime`, `ctime`, `otime`).
//! - Bounded orphan CoW leaf recovery (`Engine::Orphan`) for older-generation unreferenced nodes.

pub(crate) mod app;
pub(crate) mod btree;
pub(crate) mod chunk;
pub(crate) mod layout;
pub(crate) mod superblock;
pub(crate) mod volume;

use crate::{
    error::{Error, Result},
    safety::reader::BlockReader,
};

/// Bounded positional read abstraction so core parsers are testable on in-memory images.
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

/// Shared media wrapper for read-only `&BlockReader` inspection paths (`check`, probes).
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

/// Read exactly `len` bytes at `at` from `media`, enforcing `max_len` and bounds.
pub(crate) fn read_vec(media: &mut impl Media, at: u64, len: u64, max_len: u64) -> Result<Vec<u8>> {
    if len > max_len {
        return Err(invalid(format!(
            "Btrfs read size {len} exceeds safety bound {max_len}"
        )));
    }
    let end = at
        .checked_add(len)
        .ok_or_else(|| invalid("Btrfs read offset overflow"))?;
    if end > media.len() {
        return Err(invalid(format!(
            "Btrfs read [{at}..{end}) exceeds source length {}",
            media.len()
        )));
    }
    let size = usize::try_from(len).map_err(|_| invalid("Btrfs read length overflows usize"))?;
    let mut buf = vec![0u8; size];
    if size > 0 {
        media.read(at, &mut buf)?;
    }
    Ok(buf)
}

/// Sanitize a single subvolume or filename component so it cannot inject path traversal.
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
