//! Pure-Rust, zero-CDDL/GPL-source read-only recovery engine for OpenZFS pools.
//!
//! Layout follows the public OpenZFS On-Disk Format specification (vdev labels L0..L3,
//! XDR nvlist, uberblock ring, Fletcher-4 / SHA-256 block pointers, MOS, DSL root dir,
//! snapshots, ZPL dnodes, MicroZAP / FatZAP, SA/znode MACB timestamps, and transparent
//! LZ4 / gzip(zlib) / zstd decompression). No CDDL or GPL source code was consulted, and
//! zero new external crates were added.

pub(crate) mod app;
pub(crate) mod checksum;
pub(crate) mod layout;
pub(crate) mod nvlist;
pub(crate) mod volume;
pub(crate) mod zap;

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

/// Shared media wrapper for read-only `&BlockReader` probes and checks.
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
            "ZFS read size {len} exceeds safety bound {max_len}"
        )));
    }
    let end = at
        .checked_add(len)
        .ok_or_else(|| invalid("ZFS read offset overflow"))?;
    if end > media.len() {
        return Err(invalid(format!(
            "ZFS read [{at}..{end}) exceeds source length {}",
            media.len()
        )));
    }
    let size = usize::try_from(len).map_err(|_| invalid("ZFS read length overflows usize"))?;
    let mut buf = vec![0u8; size];
    if size > 0 {
        media.read(at, &mut buf)?;
    }
    Ok(buf)
}

/// Sanitize one path component so untrusted ZFS names cannot cause path traversal.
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

/// Fast probe returning the pool name if any valid vdev label L0..L3 is present.
pub(crate) fn probe_at(
    media_len: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> Option<()>,
) -> Option<Option<String>> {
    let offsets = layout::label_offsets(media_len);
    let mut hdr = [0u8; 4];
    for &off in &offsets {
        let nv_off = off.checked_add(layout::VDEV_LABEL_NV_OFF)?;
        if nv_off.checked_add(layout::VDEV_LABEL_NV_SIZE as u64)? > media_len {
            continue;
        }
        if read(nv_off, &mut hdr).is_none() {
            continue;
        }
        // XDR encoded nvlist header: encoding == 1, endian in {0, 1}.
        if hdr[0] == 1 && hdr[1] <= 1 {
            let mut nv = vec![0u8; layout::VDEV_LABEL_NV_SIZE];
            if read(nv_off, &mut nv).is_some()
                && let Ok(parsed) = nvlist::parse_packed_nvlist(&nv)
                && parsed.contains_key("pool_guid")
                && parsed.contains_key("vdev_tree")
            {
                let name = parsed
                    .get("name")
                    .and_then(nvlist::NvValue::as_str)
                    .map(str::to_owned);
                return Some(name);
            }
        }
        // Fallback: check uberblock ring magic even when nvlist is damaged.
        let ub_off = off.checked_add(layout::VDEV_LABEL_UB_OFF)?;
        let mut ub_magic = [0u8; 8];
        for slot in 0..8u64 {
            let at = ub_off.saturating_add(slot * 1024);
            if at.checked_add(1024).is_some_and(|e| e <= media_len)
                && read(at, &mut ub_magic).is_some()
                && (u64::from_le_bytes(ub_magic) == layout::UBERBLOCK_MAGIC
                    || u64::from_be_bytes(ub_magic) == layout::UBERBLOCK_MAGIC)
            {
                return Some(None);
            }
        }
    }
    None
}
