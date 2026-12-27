//! Read-only virtual disk container adapters based solely on public format specifications.
//!
//! Supported formats (auto-detected from magic bytes, never from file extensions alone):
//! - VHD (Fixed and Dynamic; Microsoft Virtual Hard Disk Image Format Specification)
//! - VHDX (Fixed and Dynamic; Microsoft `[MS-VHDX]`)
//! - QCOW / QCOW2 (v1, v2, v3 with zlib/deflate compression; QEMU QCOW2 specification)
//! - VMDK (`KDMV` monolithicSparse, streamOptimized, and safe single-extent flat descriptors)
//! - VDI (VirtualBox Fixed and Dynamic)
//! - DMG (Apple UDIF `koly`/`blkx`/`mish` with raw, zero, zlib, and LZFSE chunks)
//! - E01 / EWF v1 (single- and multi-segment `.E01`/`.E02`… with Adler-32 & zlib; EWF v2 refused)
//! - AFF4 v1.0 (ZIP/ZIP64, `information.turtle`, Bevy stored/deflate/snappy/lz4, `aff4:Map`)
//!
//! No GPL source code is used. All header offsets, table lengths, block sizes, XML sizes,
//! and decompressed chunk sizes are strictly bounded, with checked arithmetic throughout.

pub(crate) mod aff4;
mod dmg;
pub(crate) mod e01;
pub(crate) mod forensic_codecs;
mod qcow;
mod vdi;
mod vhd;
mod vhdx;
mod vmdk;

#[cfg(test)]
mod tests;

use crate::{
    error::{Error, Result},
    safety::platform::{Input, ReadOnlyInput},
};
use serde::Serialize;
use std::{io, path::Path};

/// Forensic acquisition metadata and stored digests exposed by E01 and AFF4 containers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct ContainerInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub examiner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acquisition_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub urn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segment_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha512: Option<String>,
}

impl ContainerInfo {
    pub(crate) fn is_empty(&self) -> bool {
        self.case_number.is_none()
            && self.evidence_number.is_none()
            && self.examiner.is_none()
            && self.description.is_none()
            && self.acquisition_date.is_none()
            && self.notes.is_none()
            && self.urn.is_none()
            && self.compression.is_none()
            && self.segment_count.is_none()
            && self.md5.is_none()
            && self.sha1.is_none()
            && self.sha256.is_none()
            && self.sha512.is_none()
    }
}

/// Optional forensic case metadata passed when creating E01 or AFF4 images.
#[derive(Clone, Debug, Default)]
pub(crate) struct ForensicWriteMeta {
    pub case_number: Option<String>,
    pub evidence_number: Option<String>,
    pub examiner: Option<String>,
    pub description: Option<String>,
}

pub(crate) const SECTOR: u64 = 512;
/// Maximum byte size loaded for any single metadata table (BAT, L1, VDI map, GD).
pub(crate) const MAX_TABLE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum virtual block, cluster, grain, or decompressed chunk size accepted.
pub(crate) const MAX_BLOCK_BYTES: u64 = 64 * 1024 * 1024;
/// Upper bound on virtual disk size to reject absurd forged headers (1 PiB).
pub(crate) const MAX_VIRTUAL_BYTES: u64 = 1u64 << 50;

/// Opened read-only virtual disk container exposing a linear byte stream.
pub(crate) enum Container {
    Vhd(vhd::Vhd),
    Vhdx(vhdx::Vhdx),
    Qcow(qcow::Qcow),
    Vmdk(vmdk::Vmdk),
    Vdi(vdi::Vdi),
    Dmg(dmg::Dmg),
    E01(e01::E01),
    Aff4(aff4::Aff4),
}

impl Container {
    /// Short lowercase format identifier (for reports and diagnostics).
    pub(crate) fn format(&self) -> &'static str {
        match self {
            Self::Vhd(c) => c.format(),
            Self::Vhdx(c) => c.format(),
            Self::Qcow(c) => c.format(),
            Self::Vmdk(c) => c.format(),
            Self::Vdi(c) => c.format(),
            Self::Dmg(_) => "dmg",
            Self::E01(c) => c.format(),
            Self::Aff4(c) => c.format(),
        }
    }

    /// Logical size of the linear virtual disk image in bytes.
    pub(crate) fn virtual_size(&self) -> u64 {
        match self {
            Self::Vhd(c) => c.virtual_size(),
            Self::Vhdx(c) => c.virtual_size(),
            Self::Qcow(c) => c.virtual_size(),
            Self::Vmdk(c) => c.virtual_size(),
            Self::Vdi(c) => c.virtual_size(),
            Self::Dmg(c) => c.virtual_size(),
            Self::E01(c) => c.virtual_size(),
            Self::Aff4(c) => c.virtual_size(),
        }
    }

    /// Forensic acquisition metadata and stored digests when supplied by the container.
    pub(crate) fn info(&self) -> Option<&ContainerInfo> {
        let info = match self {
            Self::E01(c) => c.info(),
            Self::Aff4(c) => c.info(),
            _ => return None,
        };
        (!info.is_empty()).then_some(info)
    }

    /// Non-fatal format warnings collected when opening the container.
    pub(crate) fn warnings(&self) -> &[String] {
        match self {
            Self::Qcow(c) => c.warnings(),
            Self::Vhdx(c) => c.warnings(),
            Self::Vmdk(c) => c.warnings(),
            Self::E01(c) => c.warnings(),
            _ => &[],
        }
    }

    /// Read `out.len()` virtual bytes starting at `offset` from the underlying `Input`.
    ///
    /// Returns an `io::Error` (`InvalidData` for container corruption or decompression errors)
    /// without zero-filling corrupt container structures.
    pub(crate) fn read_at(&self, file: &Input, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| invalid_data("container read offset overflow"))?;
        if end > self.virtual_size() {
            return Err(invalid_data("container read beyond virtual disk size"));
        }
        if out.is_empty() {
            return Ok(());
        }
        match self {
            Self::Vhd(c) => c.read_at(file, offset, out),
            Self::Vhdx(c) => c.read_at(file, offset, out),
            Self::Qcow(c) => c.read_at(file, offset, out),
            Self::Vmdk(c) => c.read_at(file, offset, out),
            Self::Vdi(c) => c.read_at(file, offset, out),
            Self::Dmg(c) => c.read_at(file, offset, out),
            Self::E01(c) => c.read_at(file, offset, out),
            Self::Aff4(c) => c.read_at(file, offset, out),
        }
    }
}

/// Return true when `path` carries a well-known virtual disk container extension.
///
/// Auto-detection normally ignores extensions and checks magic bytes directly; this helper
/// is used only when a caller supplies both `--offset` and `--length` so scans on raw
/// `.img` files honor the strict "never read outside the selected byte range" guarantee.
pub(crate) fn has_container_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "vhd"
                    | "vhdx"
                    | "qcow"
                    | "qcow2"
                    | "vmdk"
                    | "vdi"
                    | "dmg"
                    | "e01"
                    | "ex01"
                    | "aff4"
            )
        })
}

/// Auto-detect a virtual disk container strictly from file magic bytes.
///
/// Returns `Ok(None)` for ordinary raw disk or filesystem images. Returns `Err` when a
/// recognized container format is corrupt, truncated, encrypted, uses an unsupported
/// compression codec, or requires a backing file.
pub(crate) fn detect(path: &Path, file: &Input, raw_len: u64) -> Result<Option<Container>> {
    if raw_len >= 8 {
        let head_len = raw_len.min(SECTOR) as usize;
        let mut head = vec![0u8; head_len];
        file.read_exact_at(&mut head, 0)?;

        if head.starts_with(e01::EWF2_MAGIC) {
            return Err(err_invalid(
                "EWF_V2_UNSUPPORTED: EWF v2 (.Ex01) format is not supported",
            ));
        }
        if head.starts_with(e01::EWF1_MAGIC) {
            return e01::open(path, file, raw_len).map(|c| Some(Container::E01(c)));
        }
        if (head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06"))
            && let Some(aff) = aff4::try_open(file, raw_len)?
        {
            return Ok(Some(Container::Aff4(aff)));
        }
        if head.starts_with(b"vhdxfile") {
            return vhdx::open(file, raw_len).map(|c| Some(Container::Vhdx(c)));
        }
        if head.starts_with(b"QFI\xfb") {
            return qcow::open(file, raw_len).map(|c| Some(Container::Qcow(c)));
        }
        if head.starts_with(b"KDMV") {
            return vmdk::open_sparse(file, raw_len).map(|c| Some(Container::Vmdk(c)));
        }
        if head.starts_with(b"encrcdsa") {
            return Err(Error::Invalid(
                "DMG image is encrypted (encrcdsa), which is not supported".into(),
            ));
        }
        if raw_len >= 0x190 && le32(&head, 0x40) == Some(0xbeda_107f) {
            return vdi::open(file, raw_len).map(|c| Some(Container::Vdi(c)));
        }
        if raw_len <= vmdk::MAX_DESCRIPTOR_BYTES && vmdk::looks_like_descriptor(&head) {
            return vmdk::open_descriptor(path, file, raw_len).map(|c| Some(Container::Vmdk(c)));
        }
    }

    if raw_len >= SECTOR {
        let mut tail = [0u8; SECTOR as usize];
        file.read_exact_at(&mut tail, raw_len - SECTOR)?;

        if tail.starts_with(b"conectix") && be32(&tail, 12).is_some_and(|ver| (ver >> 16) == 1) {
            return vhd::open(file, raw_len, &tail).map(|c| Some(Container::Vhd(c)));
        }
        if tail.starts_with(b"koly")
            && be32(&tail, 4) == Some(4)
            && be32(&tail, 8) == Some(SECTOR as u32)
        {
            return dmg::open(file, raw_len, &tail).map(|c| Some(Container::Dmg(c)));
        }
    }

    Ok(None)
}

pub(crate) fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

pub(crate) fn err_invalid(msg: impl Into<String>) -> Error {
    Error::Invalid(msg.into())
}

pub(crate) fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*b.get(at..)?.first_chunk()?))
}

pub(crate) fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(*b.get(at..)?.first_chunk()?))
}

pub(crate) fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

pub(crate) fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

pub(crate) fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

/// Bounds-checked read of `len` bytes at `offset` within `raw_len`.
pub(crate) fn read_bounded(
    file: &Input,
    raw_len: u64,
    offset: u64,
    len: usize,
) -> io::Result<Vec<u8>> {
    let end = offset
        .checked_add(len as u64)
        .ok_or_else(|| invalid_data("container read offset overflow"))?;
    if end > raw_len {
        return Err(invalid_data("container structure extends past end of file"));
    }
    let mut buf = vec![0u8; len];
    file.read_exact_at(&mut buf, offset)?;
    Ok(buf)
}

/// Ones' complement sum used by Microsoft VHD footers and dynamic headers.
pub(crate) fn vhd_checksum(bytes: &[u8], skip_offset: usize) -> u32 {
    let mut sum: u32 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if !(skip_offset..skip_offset + 4).contains(&i) {
            sum = sum.wrapping_add(u32::from(b));
        }
    }
    !sum
}

/// Check that `size` is a non-zero power of two within `[min, max]`.
pub(crate) fn valid_pow2(size: u64, min: u64, max: u64) -> bool {
    size.is_power_of_two() && size >= min && size <= max
}
