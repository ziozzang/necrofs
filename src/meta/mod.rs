//! Mount-free, disk-only volume and partition metadata inspector and editor
//! (`necrofs meta show` and `necrofs meta set`).
//!
//! Supports Ext2/3/4, FAT16/32 (FAT12 inspect-only), exFAT, NTFS, HFS+/HFSX, XFS v4/v5,
//! and GPT/MBR partition tables with exact checksum and backup maintenance.
//!
//! Safety guarantees:
//! - `meta show` is strictly read-only (`O_RDONLY`, allowed in `--agent` mode).
//! - `meta set` defaults to `--dry-run` (0 bytes written).
//! - `--shadow-overlay <PATH>` keeps `--source` `O_RDONLY`, writes to an `NFOVL001` overlay,
//!   and is allowed in `--agent` mode.
//! - `--out-image <COPY>` keeps `--source` `O_RDONLY` and writes a modified copy.
//! - In-place writes require BOTH `--allow-write` AND `--i-understand-this-erases <EXACT_SOURCE>`,
//!   refuse `--agent` (`HUMAN_REQUIRED`, exit 22), refuse mounted (`LIVE_SOURCE`, exit 22),
//!   refuse system disks (`SYSTEM_DISK`, exit 22), refuse containers (`READONLY_CONTAINER`, exit 20),
//!   refuse remote sources (`REMOTE_SOURCE_READONLY`, exit 22), write a reversible `NFOVL001` backup
//!   before patching (unless `--no-backup`), call `sync_all()`, and NEVER notify the OS kernel
//!   (`kernel_notified: false`).

pub(crate) mod exfat;
pub(crate) mod ext;
pub(crate) mod fat;
pub(crate) mod hfs;
pub(crate) mod ntfs;
pub(crate) mod table;
pub(crate) mod xfs;

#[cfg(feature = "cli")]
use crate::agent::Output;
use crate::error::{Error, Result};
use crate::overlay::{
    self, FORMAT_VERSION, MAGIC as OVL_MAGIC, OverlayHeader, OverlayRangeMeta, OverlayWriter,
};
use crate::safety::guard::Source;
use crate::safety::reader::BlockReader;
use chrono::Utc;
#[cfg(feature = "cli")]
use clap::{Args, Subcommand};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::hash_map::RandomState;
use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;

const COPY_CHUNK: usize = 1 << 20;
const DISK_ONLY_NOTICE: &str = "Metadata written to disk only. The OS kernel was not notified; re-plug the disk or reload partitions if you want the OS to see the change.";
static RNG_COUNTER: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Public report / option types (re-exported via necrofs::api::meta)
// ---------------------------------------------------------------------------

/// Byte interval covered by one metadata patch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MetaByteRange {
    pub offset: u64,
    pub length: u64,
    pub label: String,
}

/// Before/after diff for one logical metadata field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MetaChange {
    pub field: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub byte_ranges: Vec<MetaByteRange>,
}

/// Selected byte range inside a whole disk or image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MetaRegion {
    pub start: u64,
    pub length: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition: Option<u32>,
}

/// Partition-table entry metadata for GPT or MBR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PartitionMeta {
    pub number: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_guid: Option<String>,
    pub type_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_guid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mbr_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bootable: Option<bool>,
    pub start_lba: u64,
    pub end_lba: u64,
}

/// Report returned by [`inspect_metadata`] and `necrofs meta show`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MetaReport {
    pub source_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fs_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dirty: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dirty_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_label_len: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label_charset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<MetaRegion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition_table: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_guid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mbr_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition: Option<PartitionMeta>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub partitions: Vec<PartitionMeta>,
    pub editable_fields: Vec<String>,
    pub warnings: Vec<String>,
}

/// Options controlling [`edit_metadata`] and `necrofs meta set`.
#[derive(Clone, Debug, Default)]
pub struct MetaEditOptions {
    pub partition: Option<u32>,
    pub offset: Option<u64>,
    pub length: Option<u64>,
    pub label: Option<String>,
    pub uuid: Option<String>,
    pub part_name: Option<String>,
    pub disk_guid: Option<String>,
    pub part_guid: Option<String>,
    pub mbr_id: Option<String>,
    pub clear_dirty: bool,
    pub out_image: Option<PathBuf>,
    pub shadow_overlay: Option<PathBuf>,
    pub backup: Option<PathBuf>,
    pub no_backup: bool,
    pub dry_run: bool,
    pub allow_write: bool,
    pub confirm_source: Option<PathBuf>,
    pub agent: bool,
}

/// Outcome returned by [`edit_metadata`] and `necrofs meta set`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MetaEditOutcome {
    pub mode: String,
    pub applied: bool,
    pub dry_run: bool,
    pub source_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition_table: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition: Option<u32>,
    pub changes: Vec<MetaChange>,
    pub bytes_written: u64,
    pub bytes_written_to_source: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_written_to_overlay: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow_overlay: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    pub kernel_notified: bool,
    pub notice: String,
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Internal helpers shared by filesystem/table handlers
// ---------------------------------------------------------------------------

pub(crate) struct FsMetaInfo {
    pub filesystem: String,
    pub fs_version: Option<String>,
    pub label: Option<String>,
    pub uuid: Option<String>,
    pub uuid_kind: Option<String>,
    pub dirty: Option<bool>,
    pub dirty_reason: Option<String>,
    pub max_label_len: Option<usize>,
    pub label_charset: Option<String>,
    pub warnings: Vec<String>,
    pub editable_fields: Vec<String>,
}

pub(crate) type EditPlan = (String, Vec<FieldEdit>, Vec<Patch>, Vec<String>);

#[derive(Clone, Debug)]
pub(crate) struct Patch {
    pub offset: u64,
    pub bytes: Vec<u8>,
    pub label: String,
}

#[derive(Clone, Debug)]
pub(crate) struct FieldEdit {
    pub field: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub ranges: Vec<(u64, u64, String)>,
}

impl From<FieldEdit> for MetaChange {
    fn from(e: FieldEdit) -> Self {
        Self {
            field: e.field,
            before: e.before,
            after: e.after,
            byte_ranges: e
                .ranges
                .into_iter()
                .map(|(offset, length, label)| MetaByteRange {
                    offset,
                    length,
                    label,
                })
                .collect(),
        }
    }
}

fn entropy_bytes() -> [u8; 16] {
    let mut hasher = Sha256::new();
    for i in 0u64..4 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(i);
        hasher.update(h.finish().to_le_bytes());
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(RNG_COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    #[cfg(unix)]
    {
        let mut buf = [0u8; 16];
        if let Ok(mut f) = File::open("/dev/urandom")
            && f.read_exact(&mut buf).is_ok()
        {
            hasher.update(buf);
        }
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Generate a random RFC 4122 version-4 UUID in big-endian byte order (Ext2/3/4, XFS).
pub(crate) fn random_uuid_rfc4122() -> [u8; 16] {
    let mut b = entropy_bytes();
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    b
}

pub(crate) fn format_uuid_rfc4122(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

pub(crate) fn parse_uuid_rfc4122(input: &str) -> Result<[u8; 16]> {
    let clean: String = input.trim().chars().filter(|&c| c != '-').collect();
    if clean.len() != 32 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Usage(format!(
            "invalid UUID '{input}' (expected xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx or 32 hex digits)"
        )));
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| Error::Usage(format!("invalid UUID hex '{input}'")))?;
    }
    Ok(out)
}

pub(crate) fn random_u32() -> u32 {
    let b = entropy_bytes();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]]).max(1)
}

pub(crate) fn random_u64() -> u64 {
    let b = entropy_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]).max(1)
}

pub(crate) fn format_serial32(val: u32) -> String {
    format!("{:04X}-{:04X}", val >> 16, val & 0xFFFF)
}

pub(crate) fn format_serial64(val: u64) -> String {
    format!("{val:016X}")
}

pub(crate) fn parse_hex_u32(input: &str) -> Result<u32> {
    let trimmed = input.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let clean: String = stripped.chars().filter(|&c| c != '-').collect();
    if clean.len() != 8 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Usage(format!(
            "invalid 32-bit hex serial/signature '{input}' (expected 8 hex digits, e.g. 1A2B-3C4D or 1A2B3C4D)"
        )));
    }
    u32::from_str_radix(&clean, 16)
        .map_err(|_| Error::Usage(format!("invalid 32-bit hex value '{input}'")))
}

pub(crate) fn parse_hex_u64(input: &str) -> Result<u64> {
    let trimmed = input.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let clean: String = stripped.chars().filter(|&c| c != '-').collect();
    if clean.len() != 16 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Usage(format!(
            "invalid 64-bit hex serial/ID '{input}' (expected 16 hex digits)"
        )));
    }
    u64::from_str_radix(&clean, 16)
        .map_err(|_| Error::Usage(format!("invalid 64-bit hex value '{input}'")))
}

// ---------------------------------------------------------------------------
// Inspection and edit engines
// ---------------------------------------------------------------------------

fn resolve_target_region(
    reader: &BlockReader,
    table: Option<&table::DiskTableMeta>,
    partition: Option<u32>,
    offset: Option<u64>,
    length: Option<u64>,
) -> Result<(u64, u64, Option<u32>)> {
    if let Some(pnum) = partition {
        let Some(tbl) = table else {
            return Err(Error::Region(format!(
                "source has no partition table; cannot select --partition {pnum}"
            )));
        };
        let entry = tbl
            .partitions
            .iter()
            .find(|p| p.number == pnum)
            .ok_or_else(|| Error::Region(format!("partition {pnum} does not exist")))?;
        let sec = u64::from(tbl.sector_size);
        let start = entry.start_lba.saturating_mul(sec);
        let len = entry
            .end_lba
            .saturating_sub(entry.start_lba)
            .saturating_add(1)
            .saturating_mul(sec);
        if start.saturating_add(len) > reader.source_length() {
            return Err(Error::Invalid(format!(
                "partition {pnum} range extends beyond source length"
            )));
        }
        return Ok((start, len, Some(pnum)));
    }
    if let Some(start) = offset {
        let rest = reader
            .source_length()
            .checked_sub(start)
            .filter(|&r| r > 0)
            .ok_or_else(|| {
                Error::Region(format!(
                    "--offset {start} is beyond the {}-byte source",
                    reader.source_length()
                ))
            })?;
        let len = match length {
            Some(l) if l > 0 && l <= rest => l,
            Some(l) => {
                return Err(Error::Region(format!(
                    "--length {l} exceeds remaining {rest} bytes from offset {start}"
                )));
            }
            None => rest,
        };
        return Ok((start, len, None));
    }
    Ok((0, reader.source_length(), None))
}

fn inspect_fs(
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Option<Result<FsMetaInfo>> {
    if ext::probe(region_len, read_at) {
        Some(ext::inspect(region_len, read_at))
    } else if exfat::probe(region_len, read_at) {
        Some(exfat::inspect(region_len, read_at))
    } else if fat::probe(region_len, read_at) {
        Some(fat::inspect(region_len, read_at))
    } else if ntfs::probe(region_len, read_at) {
        Some(ntfs::inspect(region_len, read_at))
    } else if xfs::probe(region_len, read_at) {
        Some(xfs::inspect(region_len, read_at))
    } else if hfs::probe(region_len, read_at) {
        Some(hfs::inspect(region_len, read_at))
    } else {
        None
    }
}

fn plan_fs_edit(
    region_start: u64,
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    label: Option<&str>,
    uuid: Option<&str>,
    clear_dirty: bool,
) -> Result<EditPlan> {
    if ext::probe(region_len, read_at) {
        ext::plan_edit(region_start, region_len, read_at, label, uuid, clear_dirty)
    } else if exfat::probe(region_len, read_at) {
        exfat::plan_edit(region_start, region_len, read_at, label, uuid, clear_dirty)
    } else if fat::probe(region_len, read_at) {
        fat::plan_edit(region_start, region_len, read_at, label, uuid, clear_dirty)
    } else if ntfs::probe(region_len, read_at) {
        ntfs::plan_edit(region_start, region_len, read_at, label, uuid, clear_dirty)
    } else if xfs::probe(region_len, read_at) {
        xfs::plan_edit(region_start, region_len, read_at, label, uuid, clear_dirty)
    } else if hfs::probe(region_len, read_at) {
        hfs::plan_edit(region_start, region_len, read_at, label, uuid, clear_dirty)
    } else {
        Err(Error::Output(
            "UNSUPPORTED_FEATURE: no supported filesystem found at target region (supported: Ext2/3/4, FAT16/32, exFAT, NTFS, HFS+/HFSX, XFS)".into(),
        ))
    }
}

/// Inspect volume and partition metadata strictly read-only.
pub fn inspect_metadata(
    source: &Path,
    partition: Option<u32>,
    offset: Option<u64>,
    length: Option<u64>,
    overlay_path: Option<&Path>,
) -> Result<MetaReport> {
    if partition.is_some() && (offset.is_some() || length.is_some()) {
        return Err(Error::Usage(
            "cannot combine --partition with --offset/--length".into(),
        ));
    }
    let src = Source::resolve(source)?;
    let mut reader = BlockReader::open(&src.path, src.local_metadata()?)?;
    if let Some(ovl) = overlay_path {
        reader.attach_overlay(ovl)?;
    }
    let full_len = reader.source_length();
    let read_full = |at: u64, buf: &mut [u8]| reader.read_shared(at, buf);
    let tbl = table::inspect_table(full_len, &read_full);

    let (r_start, r_len, r_part) =
        resolve_target_region(&reader, tbl.as_ref(), partition, offset, length)?;
    let read_reg = |at: u64, buf: &mut [u8]| reader.read_shared(r_start + at, buf);

    let mut warnings = Vec::new();
    let mut editable_fields = Vec::new();

    let (partition_table, disk_guid, mbr_signature, partition_meta, partitions) = match tbl {
        Some(t) => {
            if t.scheme == "gpt" {
                editable_fields.push("disk_guid".into());
                if r_part.is_some() {
                    editable_fields.push("part_name".into());
                    editable_fields.push("part_guid".into());
                }
            }
            editable_fields.push("mbr_signature".into());
            let selected =
                r_part.and_then(|n| t.partitions.iter().find(|p| p.number == n).cloned());
            let all = if r_part.is_none() && offset.is_none() {
                t.partitions.clone()
            } else {
                Vec::new()
            };
            (Some(t.scheme), t.disk_guid, t.mbr_signature, selected, all)
        }
        None => (None, None, None, None, Vec::new()),
    };

    let fs_res = if partition_table.is_some() && r_part.is_none() && offset.is_none() {
        None
    } else {
        inspect_fs(r_len, &read_reg)
    };

    let (
        filesystem,
        fs_version,
        label,
        uuid,
        uuid_kind,
        dirty,
        dirty_reason,
        max_label_len,
        label_charset,
    ) = match fs_res {
        Some(Ok(info)) => {
            warnings.extend(info.warnings);
            editable_fields.extend(info.editable_fields);
            (
                Some(info.filesystem),
                info.fs_version,
                info.label,
                info.uuid,
                info.uuid_kind,
                info.dirty,
                info.dirty_reason,
                info.max_label_len,
                info.label_charset,
            )
        }
        Some(Err(e)) => {
            warnings.push(format!("FS_META_ERROR: {e}"));
            (None, None, None, None, None, None, None, None, None)
        }
        None => (None, None, None, None, None, None, None, None, None),
    };

    let region = if r_part.is_some() || offset.is_some() {
        Some(MetaRegion {
            start: r_start,
            length: r_len,
            partition: r_part,
        })
    } else {
        None
    };

    Ok(MetaReport {
        source_path: source.to_string_lossy().into_owned(),
        filesystem,
        fs_version,
        label,
        uuid,
        uuid_kind,
        dirty,
        dirty_reason,
        max_label_len,
        label_charset,
        region,
        partition_table,
        disk_guid,
        mbr_signature,
        partition: partition_meta,
        partitions,
        editable_fields,
        warnings,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteMode {
    DryRun,
    OutImage,
    ShadowOverlay,
    InPlace,
}

impl WriteMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::DryRun => "dry_run",
            Self::OutImage => "out_image",
            Self::ShadowOverlay => "shadow_overlay",
            Self::InPlace => "in_place",
        }
    }
}

fn resolve_write_mode(source: &Path, opts: &MetaEditOptions) -> Result<WriteMode> {
    if opts.agent && (opts.allow_write || opts.confirm_source.is_some()) {
        return Err(Error::AgentOverride);
    }
    if opts.shadow_overlay.is_some()
        && (opts.allow_write || opts.confirm_source.is_some() || opts.out_image.is_some())
    {
        return Err(Error::Usage(
            "cannot combine --shadow-overlay with --out-image or in-place write flags".into(),
        ));
    }
    if opts.out_image.is_some() && (opts.allow_write || opts.confirm_source.is_some()) {
        return Err(Error::Usage(
            "cannot combine --out-image with in-place write flags".into(),
        ));
    }
    if opts.dry_run {
        return Ok(WriteMode::DryRun);
    }
    if opts.shadow_overlay.is_some() {
        return Ok(WriteMode::ShadowOverlay);
    }
    if opts.out_image.is_some() {
        return Ok(WriteMode::OutImage);
    }
    match (opts.allow_write, opts.confirm_source.as_deref()) {
        (true, Some(ack)) if ack == source => Ok(WriteMode::InPlace),
        (true, Some(_)) => Err(Error::Usage(format!(
            "in-place metadata edit requires --i-understand-this-erases to match exact spelling of --source ({})",
            source.display()
        ))),
        (true, None) | (false, Some(_)) => Err(Error::Usage(
            "in-place metadata edit requires BOTH --allow-write and --i-understand-this-erases <EXACT_SOURCE> (omit both for --dry-run)".into(),
        )),
        (false, None) => Ok(WriteMode::DryRun),
    }
}

fn default_backup_path(target: &Path, is_block: bool) -> PathBuf {
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let base_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "disk".into());
    let (dir, stem) = if is_block {
        (
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            format!("necrofs-meta-backup-{base_name}-{ts}"),
        )
    } else {
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        (
            parent.to_path_buf(),
            format!("{base_name}.meta-backup-{ts}"),
        )
    };
    let candidate = dir.join(format!("{stem}.nfovlbak"));
    if !candidate.exists() {
        return candidate;
    }
    for n in 1u32..10_000 {
        let numbered = dir.join(format!("{stem}-{n}.nfovlbak"));
        if !numbered.exists() {
            return numbered;
        }
    }
    candidate
}

fn write_rollback_backup(
    source_path: &Path,
    reader: &BlockReader,
    patches: &[Patch],
    backup_path: &Path,
) -> Result<()> {
    let base_size = reader.source_length();
    let sector_size = if matches!(reader.sector_size(), 512 | 4096) {
        reader.sector_size()
    } else {
        512
    };
    // Build merged non-overlapping intervals for original bytes.
    let mut intervals: Vec<(u64, u64)> = patches
        .iter()
        .filter_map(|p| {
            if p.offset >= base_size || p.bytes.is_empty() {
                return None;
            }
            let end = p.offset.saturating_add(p.bytes.len() as u64).min(base_size);
            (end > p.offset).then_some((p.offset, end))
        })
        .collect();
    intervals.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in intervals {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
        } else {
            merged.push((s, e));
        }
    }

    let mut ov = OverlayWriter::open_source(source_path, "rollback_temp")?;
    for p in patches {
        ov.write_at(p.offset, &p.bytes)?;
    }
    let post_fp =
        overlay::compute_fingerprint(base_size, sector_size, &mut |at, buf| ov.read_at(at, buf))?;
    drop(ov);

    let mut ranges = Vec::with_capacity(merged.len());
    let mut payloads = Vec::new();
    let mut payload_hasher = Sha256::new();
    let mut cursor = 0u64;
    for (s, e) in merged {
        let len = e - s;
        let mut orig = vec![0u8; len as usize];
        reader.read_shared_raw(s, &mut orig)?;
        payload_hasher.update(&orig);
        ranges.push(OverlayRangeMeta {
            offset: s,
            length: len,
            payload_offset: cursor,
        });
        cursor += len;
        payloads.push(orig);
    }
    let payload_sha256: String = payload_hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let header = OverlayHeader {
        format_version: FORMAT_VERSION,
        created_at: Utc::now().to_rfc3339(),
        operation: "meta_rollback_backup".into(),
        source_name: source_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "disk".into()),
        source_size: base_size,
        virtual_size: base_size,
        sector_size,
        source_fingerprint_sha256: post_fp,
        ranges,
        total_changed_bytes: cursor,
        payload_sha256,
    };
    let header_json = serde_json::to_vec(&header)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let mut file = opts.open(backup_path).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            Error::Output(format!(
                "metadata backup file {} already exists and will not be overwritten",
                backup_path.display()
            ))
        } else {
            Error::Io(e)
        }
    })?;
    file.write_all(OVL_MAGIC)?;
    file.write_all(&(header_json.len() as u32).to_le_bytes())?;
    file.write_all(&header_json)?;
    for chunk in payloads {
        file.write_all(&chunk)?;
    }
    file.sync_all()?;
    Ok(())
}

fn guard_out_image(src: &Source, out_path: &Path) -> Result<PathBuf> {
    let abs_out = std::path::absolute(out_path)?;
    src.assert_not_on_source(&abs_out)?;
    let parent = abs_out
        .parent()
        .ok_or_else(|| Error::Output("missing parent directory for --out-image".into()))?;
    if !parent.is_dir() {
        return Err(Error::Output(
            "parent directory for --out-image must already exist".into(),
        ));
    }
    src.guard_staging_parent(parent)?;
    if fs::symlink_metadata(&abs_out).is_ok() {
        return Err(Error::Output(format!(
            "--out-image target already exists and will not be overwritten: {}",
            abs_out.display()
        )));
    }
    Ok(abs_out)
}

fn copy_and_patch(src_path: &Path, abs_out: &Path, patches: &[Patch]) -> Result<u64> {
    let parent = abs_out
        .parent()
        .ok_or_else(|| Error::Output("missing parent directory for --out-image".into()))?;
    let mut reader = File::open(src_path)?;
    let mut temp = NamedTempFile::new_in(parent)?;
    let mut buf = vec![0u8; COPY_CHUNK];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        temp.write_all(&buf[..n])?;
    }
    let mut written = 0u64;
    for p in patches {
        temp.as_file_mut().seek(SeekFrom::Start(p.offset))?;
        temp.as_file_mut().write_all(&p.bytes)?;
        written += p.bytes.len() as u64;
    }
    temp.as_file_mut().sync_all()?;
    temp.persist_noclobber(abs_out).map_err(|e| {
        if e.error.kind() == io::ErrorKind::AlreadyExists {
            Error::Output(format!(
                "--out-image target already exists and will not be overwritten: {}",
                abs_out.display()
            ))
        } else {
            Error::Io(e.error)
        }
    })?;
    Ok(written)
}

#[cfg(unix)]
fn is_block_device(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    meta.file_type().is_block_device()
}
#[cfg(not(unix))]
fn is_block_device(_meta: &fs::Metadata) -> bool {
    false
}

/// Preview (default dry-run) or safely apply metadata edits on `source`.
pub fn edit_metadata(source: &Path, opts: &MetaEditOptions) -> Result<MetaEditOutcome> {
    if opts.partition.is_some() && (opts.offset.is_some() || opts.length.is_some()) {
        return Err(Error::Usage(
            "cannot combine --partition with --offset/--length".into(),
        ));
    }
    let table_req = table::TableEditRequest {
        partition: opts.partition,
        part_name: opts.part_name.as_deref(),
        disk_guid: opts.disk_guid.as_deref(),
        part_guid: opts.part_guid.as_deref(),
        mbr_id: opts.mbr_id.as_deref(),
    };
    let wants_fs = opts.label.is_some() || opts.uuid.is_some() || opts.clear_dirty;
    if !wants_fs && table_req.is_empty() {
        return Err(Error::Usage(
            "specify at least one metadata field to change (--label, --uuid, --part-name, --disk-guid, --part-guid, --mbr-id, or --clear-dirty)".into(),
        ));
    }

    let mode = resolve_write_mode(source, opts)?;
    if crate::disk::remote::is_remote_url(source) {
        return Err(Error::RemoteReadOnly(
            "REMOTE_SOURCE_READONLY: cannot edit metadata on a remote HTTP/HTTPS source".into(),
        ));
    }
    let src = Source::resolve(source)?;
    if mode != WriteMode::ShadowOverlay && mode != WriteMode::OutImage {
        crate::part::refuse_readonly_container(&src.path)?;
    }

    if mode == WriteMode::InPlace {
        if src.mounted() {
            return Err(Error::Live(format!(
                "LIVE_SOURCE: {} is mounted; unmount it before editing metadata in place",
                src.path.display()
            )));
        }
        #[cfg(target_os = "linux")]
        crate::part::refuse_system_disk(&src.path)?;
    }

    // For `out_image` / `shadow_overlay` on read-only containers: refuse containers cleanly too.
    if mode == WriteMode::OutImage || mode == WriteMode::ShadowOverlay {
        // Container images are read-only; refuse patching virtual containers directly unless raw.
        crate::part::refuse_readonly_container(&src.path)?;
    }
    let reader = BlockReader::open_raw(&src.path, src.local_metadata()?)?;
    let full_len = reader.source_length();
    let read_full = |at: u64, buf: &mut [u8]| reader.read_shared(at, buf);
    let tbl = table::inspect_table(full_len, &read_full);

    let mut all_changes: Vec<MetaChange> = Vec::new();
    let mut all_patches: Vec<Patch> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut filesystem = None;
    let mut partition_table = tbl.as_ref().map(|t| t.scheme.clone());

    if !table_req.is_empty() {
        let (scheme, edits, patches, w) = table::plan_table_edit(full_len, &read_full, &table_req)?;
        partition_table = Some(scheme);
        all_changes.extend(edits.into_iter().map(MetaChange::from));
        all_patches.extend(patches);
        warnings.extend(w);
    }

    if wants_fs {
        if tbl.is_some() && opts.partition.is_none() && opts.offset.is_none() {
            return Err(Error::Region(
                "source has a partition table; specify --partition <NUMBER> or --offset <BYTES> to edit filesystem metadata".into(),
            ));
        }
        let (r_start, r_len, _) = resolve_target_region(
            &reader,
            tbl.as_ref(),
            opts.partition,
            opts.offset,
            opts.length,
        )?;
        let read_reg = |at: u64, buf: &mut [u8]| reader.read_shared(r_start + at, buf);
        let (fs_name, edits, patches, w) = plan_fs_edit(
            r_start,
            r_len,
            &read_reg,
            opts.label.as_deref(),
            opts.uuid.as_deref(),
            opts.clear_dirty,
        )?;
        filesystem = Some(fs_name);
        all_changes.extend(edits.into_iter().map(MetaChange::from));
        all_patches.extend(patches);
        warnings.extend(w);
    }

    match mode {
        WriteMode::DryRun => Ok(MetaEditOutcome {
            mode: mode.as_str().into(),
            applied: false,
            dry_run: true,
            source_path: source.to_string_lossy().into_owned(),
            filesystem,
            partition_table,
            partition: opts.partition,
            changes: all_changes,
            bytes_written: 0,
            bytes_written_to_source: 0,
            bytes_written_to_overlay: None,
            out_image: None,
            shadow_overlay: None,
            backup_path: None,
            kernel_notified: false,
            notice: "Dry run only: 0 bytes written.".into(),
            warnings,
        }),
        WriteMode::ShadowOverlay => {
            let ovl_path = opts
                .shadow_overlay
                .as_deref()
                .ok_or_else(|| Error::Usage("missing --shadow-overlay path".into()))?;
            let abs_out = overlay::guard_overlay_output(&src, ovl_path)?;
            let mut writer = OverlayWriter::open_source(&src.path, "meta_set")?;
            for p in &all_patches {
                writer.write_at(p.offset, &p.bytes)?;
            }
            let stats = writer.finish(&abs_out)?;
            Ok(MetaEditOutcome {
                mode: mode.as_str().into(),
                applied: true,
                dry_run: false,
                source_path: source.to_string_lossy().into_owned(),
                filesystem,
                partition_table,
                partition: opts.partition,
                changes: all_changes,
                bytes_written: stats.file_bytes,
                bytes_written_to_source: 0,
                bytes_written_to_overlay: Some(stats.total_changed_bytes),
                out_image: None,
                shadow_overlay: Some(stats.path),
                backup_path: None,
                kernel_notified: false,
                notice:
                    "Metadata changes written to shadow overlay only; --source was not modified."
                        .into(),
                warnings,
            })
        }
        WriteMode::OutImage => {
            let out_path = opts
                .out_image
                .as_deref()
                .ok_or_else(|| Error::Usage("missing --out-image path".into()))?;
            let abs_out = guard_out_image(&src, out_path)?;
            drop(reader);
            let written = copy_and_patch(&src.path, &abs_out, &all_patches)?;
            Ok(MetaEditOutcome {
                mode: mode.as_str().into(),
                applied: true,
                dry_run: false,
                source_path: source.to_string_lossy().into_owned(),
                filesystem,
                partition_table,
                partition: opts.partition,
                changes: all_changes,
                bytes_written: written,
                bytes_written_to_source: 0,
                bytes_written_to_overlay: None,
                out_image: Some(abs_out.to_string_lossy().into_owned()),
                shadow_overlay: None,
                backup_path: None,
                kernel_notified: false,
                notice:
                    "Metadata changes written to --out-image copy only; --source was not modified."
                        .into(),
                warnings,
            })
        }
        WriteMode::InPlace => {
            let meta = fs::symlink_metadata(&src.path)?;
            let is_block = is_block_device(&meta);
            let backup_path = if opts.no_backup {
                None
            } else {
                let p = opts
                    .backup
                    .clone()
                    .unwrap_or_else(|| default_backup_path(&src.path, is_block));
                write_rollback_backup(&src.path, &reader, &all_patches, &p)?;
                Some(p)
            };
            drop(reader);

            let mut open_opts = OpenOptions::new();
            open_opts.read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let mut flags = libc::O_CLOEXEC | libc::O_NOFOLLOW;
                if is_block {
                    flags |= libc::O_EXCL | libc::O_NONBLOCK;
                }
                open_opts.custom_flags(flags);
            }
            #[cfg(not(unix))]
            let _ = is_block;
            let mut file = open_opts.open(&src.path).map_err(|e| {
                Error::Output(format!(
                    "cannot open {} for in-place metadata write: {e}",
                    src.path.display()
                ))
            })?;
            let mut written = 0u64;
            for p in &all_patches {
                file.seek(SeekFrom::Start(p.offset))?;
                file.write_all(&p.bytes)?;
                written += p.bytes.len() as u64;
            }
            file.sync_all()?;

            Ok(MetaEditOutcome {
                mode: mode.as_str().into(),
                applied: true,
                dry_run: false,
                source_path: source.to_string_lossy().into_owned(),
                filesystem,
                partition_table,
                partition: opts.partition,
                changes: all_changes,
                bytes_written: written,
                bytes_written_to_source: written,
                bytes_written_to_overlay: None,
                out_image: None,
                shadow_overlay: None,
                backup_path: backup_path.map(|p| p.to_string_lossy().into_owned()),
                kernel_notified: false,
                notice: DISK_ONLY_NOTICE.into(),
                warnings,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// CLI entry points (`necrofs meta show | set`)
// ---------------------------------------------------------------------------

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct MetaArgs {
    #[cfg_attr(feature = "cli", command(subcommand))]
    pub command: MetaCmd,
}

#[cfg_attr(feature = "cli", derive(Subcommand))]
pub(crate) enum MetaCmd {
    /// Inspect volume label, UUID/serial, dirty flag, and GPT/MBR identifiers (strictly read-only).
    Show(MetaShowArgs),
    /// Safely edit volume label, UUID/serial, GPT/MBR identifiers, or dirty flag (dry-run by default).
    Set(Box<MetaSetArgs>),
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct MetaShowArgs {
    /// Disk, partition, raw image, or read-only container image.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Select partition number from the disk's GPT/MBR table.
    #[cfg_attr(feature = "cli", arg(long, value_name = "NUMBER", conflicts_with_all = ["offset", "length"]))]
    pub partition: Option<u32>,
    /// Start byte offset inside a whole disk image.
    #[cfg_attr(feature = "cli", arg(long, value_name = "BYTES"))]
    pub offset: Option<u64>,
    /// Byte length starting from --offset.
    #[cfg_attr(feature = "cli", arg(long, value_name = "BYTES", requires = "offset"))]
    pub length: Option<u64>,
    /// Read through an NFOVL001 shadow overlay without modifying --source.
    #[cfg_attr(feature = "cli", arg(long, value_name = "PATH"))]
    pub overlay: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct MetaSetArgs {
    /// Unmounted raw disk, partition, or raw `.img` file (containers are refused).
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Select partition number from the disk's GPT/MBR table.
    #[cfg_attr(feature = "cli", arg(long, value_name = "NUMBER", conflicts_with_all = ["offset", "length"]))]
    pub partition: Option<u32>,
    /// Start byte offset inside a whole disk image.
    #[cfg_attr(feature = "cli", arg(long, value_name = "BYTES"))]
    pub offset: Option<u64>,
    /// Byte length starting from --offset.
    #[cfg_attr(feature = "cli", arg(long, value_name = "BYTES", requires = "offset"))]
    pub length: Option<u64>,
    /// New filesystem volume label.
    #[cfg_attr(feature = "cli", arg(long, value_name = "NAME"))]
    pub label: Option<String>,
    /// New filesystem UUID / volume serial, or "random".
    #[cfg_attr(feature = "cli", arg(long, value_name = "VALUE"))]
    pub uuid: Option<String>,
    /// New GPT partition UTF-16LE name (max 36 code units; requires --partition).
    #[cfg_attr(feature = "cli", arg(long, value_name = "GPT_NAME"))]
    pub part_name: Option<String>,
    /// New GPT Disk GUID, or "random".
    #[cfg_attr(feature = "cli", arg(long, value_name = "GUID"))]
    pub disk_guid: Option<String>,
    /// New GPT Partition Unique GUID, or "random" (requires --partition).
    #[cfg_attr(feature = "cli", arg(long, value_name = "GUID"))]
    pub part_guid: Option<String>,
    /// New MBR 4-byte disk signature (8 hex digits), or "random".
    #[cfg_attr(feature = "cli", arg(long, value_name = "HEX"))]
    pub mbr_id: Option<String>,
    /// Clear the filesystem dirty flag when its journal/$LogFile is verified clean.
    #[cfg_attr(feature = "cli", arg(long))]
    pub clear_dirty: bool,
    /// Keep --source O_RDONLY and write modified copy to this new image file.
    #[cfg_attr(feature = "cli", arg(long, value_name = "NEW_FILE"))]
    pub out_image: Option<PathBuf>,
    /// Keep --source O_RDONLY and write metadata patches into an NFOVL001 shadow overlay.
    #[cfg_attr(feature = "cli", arg(long, value_name = "PATH"))]
    pub shadow_overlay: Option<PathBuf>,
    /// Path for reversible pre-write NFOVL001 rollback backup.
    #[cfg_attr(feature = "cli", arg(long, value_name = "PATH"))]
    pub backup: Option<PathBuf>,
    /// Skip creating a pre-write rollback backup file.
    #[cfg_attr(feature = "cli", arg(long, conflicts_with = "backup"))]
    pub no_backup: bool,
    /// Preview exact before/after field diff and byte ranges without writing (default).
    #[cfg_attr(feature = "cli", arg(long))]
    pub dry_run: bool,
    /// Human mode only: permit writing directly to --source. Requires --i-understand-this-erases.
    #[cfg_attr(feature = "cli", arg(long, hide_short_help = true))]
    pub allow_write: bool,
    /// Human mode only: exact spelling of --source confirming in-place modification.
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "SOURCE", hide_short_help = true)
    )]
    pub i_understand_this_erases: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

#[cfg(feature = "cli")]
pub(crate) fn run(args: MetaArgs, output: Output) -> Result<()> {
    match args.command {
        MetaCmd::Show(s) => {
            let report = inspect_metadata(
                &s.source,
                s.partition,
                s.offset,
                s.length,
                s.overlay.as_deref(),
            )?;
            if s.json || output.agent {
                return output.report(&report);
            }
            let mut out = io::stdout().lock();
            writeln!(out, "Source: {}", report.source_path)?;
            if let Some(pt) = &report.partition_table {
                writeln!(out, "Partition table: {pt}")?;
            }
            if let Some(dg) = &report.disk_guid {
                writeln!(out, "Disk GUID: {dg}")?;
            }
            if let Some(sig) = &report.mbr_signature {
                writeln!(out, "MBR disk signature: {sig}")?;
            }
            if let Some(p) = &report.partition {
                writeln!(
                    out,
                    "Partition {}: {} (LBA {}..={})",
                    p.number,
                    p.name.as_deref().unwrap_or("-"),
                    p.start_lba,
                    p.end_lba
                )?;
                if let Some(ug) = &p.unique_guid {
                    writeln!(out, "  Unique GUID: {ug}")?;
                }
                if let Some(tg) = &p.type_guid {
                    writeln!(out, "  Type GUID: {tg} ({})", p.type_label)?;
                }
                if let Some(attrs) = p.attributes {
                    writeln!(out, "  Attributes: {attrs:#018x}")?;
                }
            }
            if let Some(fs) = &report.filesystem {
                writeln!(out, "Filesystem: {fs}")?;
            }
            if let Some(lbl) = &report.label {
                writeln!(out, "Label: {lbl}")?;
            }
            if let Some(u) = &report.uuid {
                writeln!(out, "UUID/Serial: {u}")?;
            }
            if let Some(d) = report.dirty {
                writeln!(out, "Dirty: {d}")?;
            }
            if let Some(max) = report.max_label_len {
                writeln!(
                    out,
                    "Max label length: {max} ({})",
                    report.label_charset.as_deref().unwrap_or("")
                )?;
            }
            for w in &report.warnings {
                writeln!(out, "Warning: {w}")?;
            }
            Ok(())
        }
        MetaCmd::Set(s) => {
            let opts = MetaEditOptions {
                partition: s.partition,
                offset: s.offset,
                length: s.length,
                label: s.label,
                uuid: s.uuid,
                part_name: s.part_name,
                disk_guid: s.disk_guid,
                part_guid: s.part_guid,
                mbr_id: s.mbr_id,
                clear_dirty: s.clear_dirty,
                out_image: s.out_image,
                shadow_overlay: s.shadow_overlay,
                backup: s.backup,
                no_backup: s.no_backup,
                dry_run: s.dry_run,
                allow_write: s.allow_write,
                confirm_source: s.i_understand_this_erases,
                agent: output.agent,
            };
            let outcome = edit_metadata(&s.source, &opts)?;
            if s.json || output.agent {
                return output.report(&outcome);
            }
            let mut out = io::stdout().lock();
            writeln!(out, "Mode: {} (applied: {})", outcome.mode, outcome.applied)?;
            for ch in &outcome.changes {
                writeln!(
                    out,
                    "  {}: {} -> {}",
                    ch.field,
                    ch.before.as_deref().unwrap_or("-"),
                    ch.after.as_deref().unwrap_or("-")
                )?;
            }
            if let Some(b) = &outcome.backup_path {
                writeln!(out, "Backup: {b}")?;
            }
            if let Some(o) = &outcome.shadow_overlay {
                writeln!(out, "Shadow overlay: {o}")?;
            }
            if let Some(o) = &outcome.out_image {
                writeln!(out, "Output image: {o}")?;
            }
            writeln!(out, "Notice: {}", outcome.notice)?;
            for w in &outcome.warnings {
                writeln!(out, "Warning: {w}")?;
            }
            Ok(())
        }
    }
}
