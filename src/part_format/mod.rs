//! Pure-Rust, mount-free, disk-only partition filesystem formatters.
//!
//! Formats a bounded `[offset, offset + len)` slice of a raw disk or raw `.img` file as
//! FAT16, FAT32, exFAT, Ext4, or NTFS strictly from public on-disk format specifications.
//! No GPL source code and no external `mkfs` / `mount` / `losetup` tools are ever used.

mod exfat;
mod ext4;
mod fat;
mod ntfs;

use crate::error::{Error, Result};
use crate::part_resize::SliceIo;
use serde::Serialize;
use std::path::Path;

/// Chunk size used when zeroing metadata regions or partition edges.
const ZERO_CHUNK_BYTES: usize = 1 << 20;

/// Filesystem format target supported by `necrofs part format` and the TUI editor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "lowercase")]
pub(crate) enum FsType {
    Fat16,
    Fat32,
    Exfat,
    Ext4,
    Ntfs,
}

impl FsType {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Fat16 => "fat16",
            Self::Fat32 => "fat32",
            Self::Exfat => "exfat",
            Self::Ext4 => "ext4",
            Self::Ntfs => "ntfs",
        }
    }

    pub(crate) fn display_name(self) -> &'static str {
        match self {
            Self::Fat16 => "FAT16",
            Self::Fat32 => "FAT32",
            Self::Exfat => "exFAT",
            Self::Ext4 => "Ext4",
            Self::Ntfs => "NTFS",
        }
    }

    /// GPT type alias passed to `crate::part::gpt::parse_type_alias`.
    pub(crate) fn gpt_type_alias(self) -> &'static str {
        match self {
            Self::Fat16 | Self::Fat32 | Self::Exfat | Self::Ntfs => "msdata",
            Self::Ext4 => "ext4",
        }
    }

    /// Canonical GPT Partition Type GUID string for display and reporting.
    pub(crate) fn gpt_type_guid(self) -> &'static str {
        match self {
            Self::Fat16 | Self::Fat32 | Self::Exfat | Self::Ntfs => {
                crate::part::gpt::GUID_MS_BASIC_DATA
            }
            Self::Ext4 => crate::part::gpt::GUID_LINUX_FS,
        }
    }

    /// MBR type alias passed to `crate::part::mbr::parse_type_alias`.
    pub(crate) fn mbr_type_alias(self) -> &'static str {
        match self {
            Self::Fat16 => "fat16",
            Self::Fat32 => "fat32",
            Self::Exfat => "exfat",
            Self::Ext4 => "ext4",
            Self::Ntfs => "ntfs",
        }
    }

    /// Canonical MBR partition type byte for display and reporting.
    pub(crate) fn mbr_type_byte(self) -> u8 {
        match self {
            Self::Fat16 => 0x06,
            Self::Fat32 => 0x0c,
            Self::Exfat | Self::Ntfs => 0x07,
            Self::Ext4 => 0x83,
        }
    }
}

/// Planned geometry and metadata summary for a partition format operation.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct FormatPlan {
    pub filesystem: String,
    pub sector_size: u32,
    pub partition_bytes: u64,
    pub unit_size: u32,
    pub unit_kind: &'static str,
    pub total_units: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume_label: Option<String>,
    pub volume_id: String,
    pub gpt_type_guid: &'static str,
    pub mbr_type_byte: String,
    pub warnings: Vec<String>,
}

/// Return a `PARTITION_TOO_SMALL` refusal mapped to exit code 20 (`Error::Output`).
pub(crate) fn too_small(msg: impl Into<String>) -> Error {
    Error::Output(format!("PARTITION_TOO_SMALL: {}", msg.into()))
}

/// Compute exact format geometry and validate partition size bounds without writing any bytes.
pub(crate) fn plan_format(
    fs: FsType,
    sector_size: u32,
    part_len: u64,
    label: Option<&str>,
) -> Result<FormatPlan> {
    if !matches!(sector_size, 512 | 4096) {
        return Err(Error::Invalid(format!(
            "unsupported sector size {sector_size} (expected 512 or 4096)"
        )));
    }
    let clean_label = label.map(str::trim).filter(|s| !s.is_empty());
    let entropy = crate::part::gpt::random_v4_guid();
    match fs {
        FsType::Fat16 => fat::plan(false, sector_size, part_len, clean_label, entropy),
        FsType::Fat32 => fat::plan(true, sector_size, part_len, clean_label, entropy),
        FsType::Exfat => exfat::plan(sector_size, part_len, clean_label, entropy),
        FsType::Ext4 => ext4::plan(sector_size, part_len, clean_label, entropy),
        FsType::Ntfs => ntfs::plan(sector_size, part_len, clean_label, entropy),
    }
}

/// Format `[offset, offset + part_len)` of `path` cleanly and call `sync_all()`.
///
/// The caller must already have passed all write-safety gates (`--allow-write`,
/// `--i-understand-this-erases`, mount/system-disk/container checks, and `.nfpart` backup).
pub(crate) fn format_slice(
    path: &Path,
    offset: u64,
    part_len: u64,
    fs: FsType,
    sector_size: u32,
    label: Option<&str>,
) -> Result<FormatPlan> {
    if !matches!(sector_size, 512 | 4096) {
        return Err(Error::Invalid(format!(
            "unsupported sector size {sector_size} (expected 512 or 4096)"
        )));
    }
    let clean_label = label.map(str::trim).filter(|s| !s.is_empty());
    let entropy = crate::part::gpt::random_v4_guid();
    let mut io = SliceIo::open_rw(path, offset, part_len)?;
    let plan = match fs {
        FsType::Fat16 => fat::format(&mut io, false, sector_size, part_len, clean_label, entropy)?,
        FsType::Fat32 => fat::format(&mut io, true, sector_size, part_len, clean_label, entropy)?,
        FsType::Exfat => exfat::format(&mut io, sector_size, part_len, clean_label, entropy)?,
        FsType::Ext4 => ext4::format(&mut io, sector_size, part_len, clean_label, entropy)?,
        FsType::Ntfs => ntfs::format(&mut io, sector_size, part_len, clean_label, entropy)?,
    };
    io.sync()?;
    Ok(plan)
}

/// Zero `[start, start + len)` inside `io` using bounded 1 MiB chunks.
pub(crate) fn zero_range(io: &mut SliceIo, start: u64, len: u64) -> Result<()> {
    if len == 0 {
        return Ok(());
    }
    let chunk_len = usize::try_from(len.min(ZERO_CHUNK_BYTES as u64)).unwrap_or(ZERO_CHUNK_BYTES);
    let zeros = vec![0u8; chunk_len];
    let mut cursor = start;
    let mut left = len;
    while left > 0 {
        let take = usize::try_from(left.min(zeros.len() as u64)).unwrap_or(zeros.len());
        io.write_at(cursor, &zeros[..take])?;
        cursor = cursor
            .checked_add(take as u64)
            .ok_or_else(|| Error::Invalid("zero range offset overflow".into()))?;
        left -= take as u64;
    }
    Ok(())
}

/// Wipe leading and trailing signatures so stale superblocks/backup boot sectors never linger.
pub(crate) fn clear_signatures(io: &mut SliceIo, part_len: u64) -> Result<()> {
    let head = part_len.min(1 << 20);
    zero_range(io, 0, head)?;
    let tail_len = part_len.min(64 << 10);
    let tail_start = part_len.saturating_sub(tail_len);
    if tail_start >= head {
        zero_range(io, tail_start, tail_len)?;
    }
    Ok(())
}

/// Extract a deterministic-width `u32` volume serial from CSPRNG bytes.
pub(crate) fn serial_u32(entropy: &[u8; 16]) -> u32 {
    let v = u32::from_le_bytes([entropy[0], entropy[1], entropy[2], entropy[3]]);
    if v == 0 { 0x1234_5678 } else { v }
}

/// Extract a non-zero `u64` volume serial from CSPRNG bytes.
pub(crate) fn serial_u64(entropy: &[u8; 16]) -> u64 {
    let v = u64::from_le_bytes([
        entropy[0], entropy[1], entropy[2], entropy[3], entropy[4], entropy[5], entropy[6],
        entropy[7],
    ]);
    if v == 0 { 0x1234_5678_9abc_def0 } else { v }
}

/// Format an RFC 4122 big-endian v4 UUID from CSPRNG bytes.
pub(crate) fn uuid_v4_be(entropy: &[u8; 16]) -> ([u8; 16], String) {
    let mut u = *entropy;
    u[6] = (u[6] & 0x0f) | 0x40;
    u[8] = (u[8] & 0x3f) | 0x80;
    let text = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0],
        u[1],
        u[2],
        u[3],
        u[4],
        u[5],
        u[6],
        u[7],
        u[8],
        u[9],
        u[10],
        u[11],
        u[12],
        u[13],
        u[14],
        u[15]
    );
    (u, text)
}
