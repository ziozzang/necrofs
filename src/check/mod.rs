//! Built-in, OS-neutral, pure-Rust integrity checker and selective safe offline repair
//! (`necrofs check` / `necrofs check --repair`) for GPT/MBR partition tables and all 5
//! supported filesystem families: Ext2/3/4, FAT12/16/32 & exFAT, NTFS, HFS+/HFSX, and APFS.
//!
//! Safety guarantees:
//! - Default mode (`Mode::Check`) is strictly read-only (0 bytes written) and supports raw disks,
//!   raw `.img` files, and all read-only virtual disk containers via `BlockReader`.
//! - `--repair` defaults to `--dry-run` (0 bytes written).
//! - In-place repair requires BOTH `--allow-write` AND `--i-understand-this-erases <EXACT_SOURCE>`.
//! - `--out-image <NEW_FILE>` keeps `--source` strictly `O_RDONLY` and writes a repaired copy.
//! - `--agent` mode refuses in-place write flags (`HUMAN_REQUIRED`, exit 22).
//! - Mounted sources (`LIVE_SOURCE`, exit 22), OS system disks (`SYSTEM_DISK`, exit 22), and
//!   read-only virtual disk containers (`READONLY_CONTAINER`, exit 20) are refused for `--repair`.
//! - Disk writes go directly to sectors followed by `sync_all()`; the OS kernel is never notified.
//! - Unsafe repairs (cross-linked blocks, dirty journals/NTFS `$LogFile`, broken B-trees, APFS)
//!   are honestly marked `repairable: false` and refused with explicit recovery guidance.

pub use crate::api::check::{CheckOptions, CheckReport, CheckSeverity, Issue, check_image};

pub(crate) mod apfs;
pub(crate) mod btrfs;
pub(crate) mod ext;
pub(crate) mod f2fs;
pub(crate) mod fat;
pub(crate) mod hfs;
pub(crate) mod iso;
pub(crate) mod ntfs;
pub(crate) mod part;
pub(crate) mod squashfs;
pub(crate) mod xfs;
pub(crate) mod zfs;

use crate::agent::Output;
use crate::disk::Selection;
use crate::error::{Error, Result};
use crate::safety::access::Access;
use crate::safety::guard::Source;
use crate::safety::reader::BlockReader;
#[cfg(feature = "cli")]
use clap::Args;
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

const COPY_CHUNK: usize = 1 << 20;

pub(crate) const UNSAFE_GUIDANCE: &str =
    "Run `necrofs dump` read-only first, then use native OS `fsck`/`chkdsk`/`diskutil`.";
pub(crate) const APFS_REPAIR_UNSUPPORTED: &str = "APFS_REPAIR_UNSUPPORTED: APFS uses copy-on-write checkpoints and chained Fletcher-64 checksums. Offline repair is not supported; run `necrofs dump` read-only first, then use macOS `diskutil verifyVolume` or `fsck_apfs`.";
pub(crate) const XFS_REPAIR_UNSUPPORTED: &str = "XFS_REPAIR_UNSUPPORTED: XFS uses allocation-group B+trees, circular journaling, and v5 CRC32C metadata checksums. Offline repair is not supported; run `necrofs dump` read-only first, then use Linux `xfs_repair`.";
pub(crate) const BTRFS_REPAIR_UNSUPPORTED: &str = "BTRFS_REPAIR_UNSUPPORTED: Btrfs uses copy-on-write B-trees with chained checksums across superblocks, chunks, and subvolumes. Offline repair is not supported; run `necrofs dump` read-only first, then use `btrfs check`.";
pub(crate) const F2FS_REPAIR_UNSUPPORTED: &str = "F2FS_REPAIR_UNSUPPORTED: F2FS uses dual checkpoints, versioned NAT/SIT bitmaps, and segment summaries. Offline repair is not supported; run `necrofs dump` read-only first, then use Linux `fsck.f2fs`.";
pub(crate) const ZFS_REPAIR_UNSUPPORTED: &str = "ZFS_REPAIR_UNSUPPORTED: ZFS uses copy-on-write Merkle block trees, uberblock rings, and end-to-end checksums. Offline repair is not supported; run `necrofs dump` read-only first, then use OpenZFS `zpool scrub`.";
pub(crate) const READONLY_FS_REPAIR_UNSUPPORTED: &str = "READONLY_FS_REPAIR_UNSUPPORTED: ISO 9660, UDF, and SquashFS v4 are read-only filesystems; offline repair is not applicable.";

/// CLI options for `necrofs check`.
#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct CheckArgs {
    /// Disk, partition, raw image, or read-only container image. Opened read-only unless `--repair` is paired with both write flags.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    #[cfg_attr(feature = "cli", command(flatten))]
    pub region: Selection,
    /// Enable selective safe offline repair (defaults to --dry-run unless --allow-write + --i-understand-this-erases or --out-image is given).
    #[cfg_attr(feature = "cli", arg(long))]
    pub repair: bool,
    /// Report planned repairs without writing any bytes (default even with --repair when write flags are omitted).
    #[cfg_attr(feature = "cli", arg(long))]
    pub dry_run: bool,
    /// Keep --source strictly O_RDONLY and write a repaired copy to this new image file.
    #[cfg_attr(feature = "cli", arg(long, value_name = "NEW_FILE"))]
    pub out_image: Option<PathBuf>,
    /// Keep --source strictly O_RDONLY and write repair patches into a disposable NFOVL001 shadow overlay file.
    #[cfg_attr(feature = "cli", arg(long, value_name = "PATH"))]
    pub shadow_overlay: Option<PathBuf>,
    /// Human mode only: allow in-place safe repairs on --source. Requires --i-understand-this-erases <EXACT_SOURCE>.
    #[cfg_attr(feature = "cli", arg(long, hide_short_help = true))]
    pub allow_write: bool,
    /// Human mode only: confirm in-place repair by repeating the exact spelling of --source.
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "SOURCE", hide_short_help = true)
    )]
    pub i_understand_this_erases: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

/// Operating mode selected by CLI flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Check,
    DryRun,
    OutImage,
    ShadowOverlay,
    InPlace,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::DryRun => "dry_run",
            Self::OutImage => "out_image",
            Self::ShadowOverlay => "shadow_overlay",
            Self::InPlace => "in_place",
        }
    }
}

/// Resolve CLI arguments into a safe execution mode, rejecting ambiguous or unsafe combinations.
pub(crate) fn resolve_mode(opts: &CheckArgs, agent: bool) -> Result<Mode> {
    if agent && (opts.allow_write || opts.i_understand_this_erases.is_some()) {
        return Err(Error::AgentOverride);
    }
    if opts.repair && opts.region.overlay.is_some() {
        return Err(Error::Usage(
            "cannot combine --overlay with --repair; inspect with --overlay read-only or write a fresh --shadow-overlay".into(),
        ));
    }
    if !opts.repair {
        if opts.allow_write
            || opts.i_understand_this_erases.is_some()
            || opts.out_image.is_some()
            || opts.shadow_overlay.is_some()
        {
            return Err(Error::Usage(
                "--allow-write, --i-understand-this-erases, --out-image, and --shadow-overlay require --repair"
                    .into(),
            ));
        }
        return Ok(Mode::Check);
    }
    if opts.shadow_overlay.is_some()
        && (opts.allow_write || opts.i_understand_this_erases.is_some() || opts.out_image.is_some())
    {
        return Err(Error::Usage(
            "cannot combine --shadow-overlay with --out-image or in-place write flags (--allow-write / --i-understand-this-erases)".into(),
        ));
    }
    if opts.out_image.is_some() && (opts.allow_write || opts.i_understand_this_erases.is_some()) {
        return Err(Error::Usage(
            "cannot combine --out-image with in-place write flags (--allow-write / --i-understand-this-erases)".into(),
        ));
    }
    if opts.dry_run {
        return Ok(Mode::DryRun);
    }
    if opts.shadow_overlay.is_some() {
        return Ok(Mode::ShadowOverlay);
    }
    if opts.out_image.is_some() {
        return Ok(Mode::OutImage);
    }
    match (opts.allow_write, opts.i_understand_this_erases.as_deref()) {
        (true, Some(ack)) if ack == opts.source.as_path() => Ok(Mode::InPlace),
        (true, Some(_)) => Err(Error::Usage(format!(
            "in-place repair requires --i-understand-this-erases to repeat the exact spelling of --source ({})",
            opts.source.display()
        ))),
        (true, None) | (false, Some(_)) => Err(Error::Usage(
            "in-place repair requires BOTH --allow-write and --i-understand-this-erases <EXACT_SOURCE> (omit both for --dry-run)".into(),
        )),
        (false, None) => Ok(Mode::DryRun),
    }
}

/// Severity of one detected integrity issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Severity {
    Info,
    Warning,
    Error,
}

/// One detected filesystem or partition-table integrity issue.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct CheckIssue {
    pub code: String,
    pub severity: Severity,
    pub repairable: bool,
    pub location: String,
    pub detail: String,
}

impl CheckIssue {
    pub(crate) fn error(
        code: impl Into<String>,
        repairable: bool,
        location: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity: Severity::Error,
            repairable,
            location: location.into(),
            detail: detail.into(),
        }
    }

    pub(crate) fn warn(
        code: impl Into<String>,
        repairable: bool,
        location: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity: Severity::Warning,
            repairable,
            location: location.into(),
            detail: detail.into(),
        }
    }

    pub(crate) fn info(
        code: impl Into<String>,
        location: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity: Severity::Info,
            repairable: false,
            location: location.into(),
            detail: detail.into(),
        }
    }
}

/// One region-relative byte replacement planned for safe repair.
#[derive(Clone, Debug)]
pub(crate) struct RepairPatch {
    pub offset: u64,
    pub bytes: Vec<u8>,
    pub code: String,
    pub location: String,
    pub detail: String,
}

/// Serialized summary of one planned or applied repair action.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct RepairAction {
    pub code: String,
    pub location: String,
    pub detail: String,
    pub bytes: u64,
}

/// Outcome returned by each per-filesystem / partition-table checker.
#[derive(Clone, Debug)]
pub(crate) struct FsCheckOutcome {
    pub filesystem: String,
    pub repair_supported: bool,
    pub issues: Vec<CheckIssue>,
    pub patches: Vec<RepairPatch>,
    pub warnings: Vec<String>,
    pub partition_table: Option<part::PartCheckSummary>,
}

impl FsCheckOutcome {
    pub(crate) fn is_ok(&self) -> bool {
        !self
            .issues
            .iter()
            .any(|i| matches!(i.severity, Severity::Error | Severity::Warning))
    }

    pub(crate) fn has_unsafe_issues(&self) -> bool {
        self.issues
            .iter()
            .any(|i| matches!(i.severity, Severity::Error | Severity::Warning) && !i.repairable)
    }

    pub(crate) fn actions(&self) -> Vec<RepairAction> {
        self.patches
            .iter()
            .map(|p| RepairAction {
                code: p.code.clone(),
                location: p.location.clone(),
                detail: p.detail.clone(),
                bytes: p.bytes.len() as u64,
            })
            .collect()
    }

    pub(crate) fn refused(&self) -> Vec<CheckIssue> {
        self.issues
            .iter()
            .filter(|i| matches!(i.severity, Severity::Error | Severity::Warning) && !i.repairable)
            .cloned()
            .collect()
    }
}

/// Complete JSON / human report emitted by `necrofs check`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct InternalCheckReport {
    pub ok: bool,
    pub mode: &'static str,
    pub filesystem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition_table: Option<part::PartCheckSummary>,
    pub repair_supported: bool,
    pub applied: bool,
    pub bytes_written: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow_overlay: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_modified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_written_to_source: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_written_to_overlay: Option<u64>,
    pub kernel_notified: bool,
    pub source_access: String,
    pub issues: Vec<CheckIssue>,
    pub planned_repairs: Vec<RepairAction>,
    pub applied_repairs: Vec<RepairAction>,
    pub refused_repairs: Vec<CheckIssue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_check_ok: Option<bool>,
    pub recommendation: String,
    pub warnings: Vec<String>,
}

/// Detected target type inside the opened `BlockReader` view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetKind {
    PartTable,
    Ext,
    Fat,
    Ntfs,
    Hfs,
    Apfs,
    Xfs,
    Btrfs,
    F2fs,
    Zfs,
    Iso9660,
    Udf,
    Squashfs,
    Unknown,
}

fn read_prefix(reader: &BlockReader, len: usize) -> Vec<u8> {
    let take = (reader.length.min(len as u64)) as usize;
    let mut buf = vec![0u8; take];
    if reader.read_shared(0, &mut buf).is_err() {
        return Vec::new();
    }
    buf
}

fn has_apfs_signature(head: &[u8]) -> bool {
    head.len() >= crate::fs_mac::layout::apfs::NX_MIN_SIZE
        && head
            .get(
                crate::fs_mac::layout::apfs::NX_MAGIC_OFF
                    ..crate::fs_mac::layout::apfs::NX_MAGIC_OFF + 4,
            )
            .is_some_and(|s| {
                u32::from_le_bytes([s[0], s[1], s[2], s[3]])
                    == crate::fs_mac::layout::apfs::NX_MAGIC
            })
}

fn has_ext_backup(reader: &BlockReader) -> bool {
    use crate::fs_ext::{layout::*, superblock::BACKUP_PROBE_GROUPS};
    let mut sb = [0u8; SUPER_SIZE];
    for log in 0..=6u32 {
        let size = 1024u64 << log;
        let first = u64::from(log == 0);
        for group in BACKUP_PROBE_GROUPS {
            let Some(at) = (group * 8 * size + first).checked_mul(size) else {
                continue;
            };
            if at
                .checked_add(SUPER_SIZE as u64)
                .is_none_or(|e| e > reader.length)
            {
                continue;
            }
            if reader.read_shared(at, &mut sb).is_ok()
                && crate::fs_ext::superblock::Superblock::parse(&sb, reader.length).is_ok()
            {
                return true;
            }
        }
    }
    false
}

fn has_fat_backup(reader: &BlockReader) -> bool {
    let mut buf = [0u8; 512];
    for shift in 9..=12u32 {
        let sec = 1u64 << shift;
        for blk in [12u64, 6u64] {
            let Some(at) = blk.checked_mul(sec) else {
                continue;
            };
            if at.checked_add(512).is_none_or(|e| e > reader.length) {
                continue;
            }
            if reader.read_shared(at, &mut buf).is_ok()
                && let Some(b) = crate::fs_fat::boot::recognize(&buf)
                && u64::from(b.geometry.bytes_per_sector) == sec
                && ((blk == 12 && b.kind == crate::fs_fat::Kind::Exfat)
                    || (blk == 6 && b.kind == crate::fs_fat::Kind::Fat32))
            {
                return true;
            }
        }
    }
    false
}

fn has_hfs_alternate(reader: &BlockReader) -> bool {
    use crate::fs_mac::layout::hfs as L;
    if reader.length < L::ALT_VH_FROM_END + L::VH_SIZE as u64 {
        return false;
    }
    let at = reader.length - L::ALT_VH_FROM_END;
    let mut vh = [0u8; L::VH_SIZE];
    reader.read_shared(at, &mut vh).is_ok()
        && crate::fs_mac::hfs::probe_volume_header(&vh).is_some()
}

fn detect_target(reader: &BlockReader, whole_disk: bool) -> TargetKind {
    let head = read_prefix(reader, 8192);
    // Direct filesystem signatures at their primary offsets.
    if has_apfs_signature(&head) {
        return TargetKind::Apfs;
    }
    if head.len() >= 2048 && crate::disk::probe::ext_super(&head[1024..2048]).is_some() {
        return TargetKind::Ext;
    }
    if head.len() >= 512 && crate::fs_fat::boot::recognize(&head[..512]).is_some() {
        return TargetKind::Fat;
    }
    if head.len() >= 512 && crate::fs_ntfs::probe(&head[..512]).is_some() {
        return TargetKind::Ntfs;
    }
    if crate::fs_mac::hfs::probe_head(&head).is_some() {
        return TargetKind::Hfs;
    }
    if crate::fs_xfs::probe(&head).is_some() {
        return TargetKind::Xfs;
    }
    if crate::fs_btrfs::app::has_primary_magic(reader) {
        return TargetKind::Btrfs;
    }
    if crate::fs_f2fs::probe_head(&head).is_some() {
        return TargetKind::F2fs;
    }
    if crate::fs_squashfs::probe_head(&head).is_some() {
        return TargetKind::Squashfs;
    }
    if crate::fs_iso::probe_udf_at(reader.length, |at, buf| reader.read_shared(at, buf).ok())
        .is_some()
    {
        return TargetKind::Udf;
    }
    if crate::fs_iso::probe_iso_at(reader.length, |at, buf| reader.read_shared(at, buf).ok())
        .is_some()
    {
        return TargetKind::Iso9660;
    }
    if crate::fs_zfs::app::is_zfs(reader) {
        return TargetKind::Zfs;
    }
    // Check partition table when inspecting a whole disk without --partition/--offset.
    if whole_disk && part::has_partition_table(reader) {
        return TargetKind::PartTable;
    }
    // Primary header/boot sector may be corrupted: probe backups across all families.
    if has_ext_backup(reader) {
        return TargetKind::Ext;
    }
    if has_fat_backup(reader) {
        return TargetKind::Fat;
    }
    if crate::fs_ntfs::probe_backup_at(reader.length, |at, buf| reader.read_shared(at, buf).ok())
        .is_some()
    {
        return TargetKind::Ntfs;
    }
    if has_hfs_alternate(reader) {
        return TargetKind::Hfs;
    }
    if crate::fs_btrfs::app::is_btrfs(reader) {
        return TargetKind::Btrfs;
    }
    TargetKind::Unknown
}

pub(crate) fn check_reader(reader: &mut BlockReader, whole_disk: bool) -> FsCheckOutcome {
    run_check(reader, whole_disk)
}

fn run_check(reader: &mut BlockReader, whole_disk: bool) -> FsCheckOutcome {
    match detect_target(reader, whole_disk) {
        TargetKind::PartTable => part::check(reader),
        TargetKind::Ext => ext::check(reader),
        TargetKind::Fat => fat::check(reader),
        TargetKind::Ntfs => ntfs::check(reader),
        TargetKind::Hfs => hfs::check(reader),
        TargetKind::Apfs => apfs::check(reader),
        TargetKind::Xfs => xfs::check(reader),
        TargetKind::Btrfs => btrfs::check(reader),
        TargetKind::F2fs => f2fs::check(reader),
        TargetKind::Zfs => zfs::check(reader),
        TargetKind::Iso9660 => iso::check_iso9660(reader),
        TargetKind::Udf => iso::check_udf(reader),
        TargetKind::Squashfs => squashfs::check(reader),
        TargetKind::Unknown => FsCheckOutcome {
            filesystem: "unknown".into(),
            repair_supported: false,
            issues: vec![CheckIssue::error(
                "UNRECOGNIZED_FORMAT",
                false,
                "offset 0",
                "No recognized partition table or supported filesystem (Ext2/3/4, XFS, Btrfs, F2FS, ZFS, ISO 9660, UDF, SquashFS v4, FAT12/16/32, exFAT, NTFS, HFS+/HFSX, APFS) was found at the primary or backup header offsets.",
            )],
            patches: Vec::new(),
            warnings: Vec::new(),
            partition_table: None,
        },
    }
}

fn validate_patches(
    patches: &[RepairPatch],
    region_base: u64,
    region_len: u64,
    total_len: u64,
) -> Result<()> {
    let region_end = region_base
        .checked_add(region_len)
        .filter(|&e| e <= total_len)
        .ok_or_else(|| Error::Invalid("check repair region exceeds source length".into()))?;
    for p in patches {
        let len = p.bytes.len() as u64;
        if len == 0 {
            continue;
        }
        let abs_start = region_base
            .checked_add(p.offset)
            .ok_or_else(|| Error::Invalid("repair patch start overflow".into()))?;
        let abs_end = abs_start
            .checked_add(len)
            .ok_or_else(|| Error::Invalid("repair patch end overflow".into()))?;
        if abs_end > region_end {
            return Err(Error::Invalid(format!(
                "repair patch [{abs_start}..{abs_end}) escapes selected region [{region_base}..{region_end})"
            )));
        }
    }
    Ok(())
}

fn write_patches(file: &mut File, patches: &[RepairPatch], region_base: u64) -> Result<u64> {
    let mut written = 0u64;
    for p in patches {
        if p.bytes.is_empty() {
            continue;
        }
        let abs = region_base
            .checked_add(p.offset)
            .ok_or_else(|| Error::Invalid("repair patch seek overflow".into()))?;
        file.seek(SeekFrom::Start(abs))?;
        file.write_all(&p.bytes)?;
        written = written.saturating_add(p.bytes.len() as u64);
    }
    Ok(written)
}

fn apply_out_image(
    src: &Source,
    out_path: &Path,
    region_base: u64,
    region_len: u64,
    total_len: u64,
    patches: &[RepairPatch],
) -> Result<u64> {
    validate_patches(patches, region_base, region_len, total_len)?;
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
    if abs_out.try_exists()? {
        return Err(Error::Output(format!(
            "--out-image target already exists and will not be overwritten: {}",
            abs_out.display()
        )));
    }
    let avail = crate::export::available_bytes(parent)?;
    if avail < total_len {
        return Err(Error::Output(format!(
            "insufficient space for --out-image: need {total_len} bytes, only {avail} available"
        )));
    }

    let mut reader = File::open(&src.path)?;
    let mut temp = NamedTempFile::new_in(parent)?;
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut copied = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        temp.write_all(&buf[..n])?;
        copied = copied.saturating_add(n as u64);
    }
    if copied != total_len {
        return Err(Error::Invalid(format!(
            "source length changed while copying ({copied} != {total_len})"
        )));
    }
    let written = write_patches(temp.as_file_mut(), patches, region_base)?;
    temp.as_file_mut().sync_all()?;
    temp.persist_noclobber(&abs_out).map_err(|e| {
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

fn apply_shadow_overlay(
    src: &Source,
    overlay_path: &Path,
    region_base: u64,
    region_len: u64,
    total_len: u64,
    patches: &[RepairPatch],
) -> Result<crate::overlay::OverlayWriteStats> {
    validate_patches(patches, region_base, region_len, total_len)?;
    let abs_out = crate::overlay::guard_overlay_output(src, overlay_path)?;
    let mut writer = crate::overlay::OverlayWriter::open_source(&src.path, "check_repair")?;
    for p in patches {
        if p.bytes.is_empty() {
            continue;
        }
        let abs = region_base
            .checked_add(p.offset)
            .ok_or_else(|| Error::Invalid("repair patch seek overflow".into()))?;
        writer.write_at(abs, &p.bytes)?;
    }
    writer.finish(&abs_out)
}

fn apply_in_place(
    src: &Source,
    region_base: u64,
    region_len: u64,
    total_len: u64,
    patches: &[RepairPatch],
) -> Result<u64> {
    validate_patches(patches, region_base, region_len, total_len)?;
    if patches.is_empty() {
        return Ok(0);
    }
    src.recheck()?;
    let access = src.access()?;
    if access != Access::Unmounted || src.mounted() {
        return Err(Error::Live(
            "refusing to repair a mounted source in-place. Unmount it first or use --out-image."
                .into(),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        let is_block = std::fs::metadata(&src.path)?.file_type().is_block_device();
        let mut flags = libc::O_CLOEXEC | libc::O_NOFOLLOW;
        if is_block {
            flags |= libc::O_EXCL | libc::O_NONBLOCK;
        }
        opts.custom_flags(flags);
    }
    let mut file = opts.open(&src.path)?;
    let written = write_patches(&mut file, patches, region_base)?;
    file.sync_all()?;
    Ok(written)
}

fn build_recommendation(
    outcome: &FsCheckOutcome,
    mode: Mode,
    applied: bool,
    post_ok: Option<bool>,
) -> String {
    if !outcome.repair_supported && outcome.filesystem == "apfs" {
        return "APFS is inspected read-only only. Run `necrofs dump` read-only first, then use macOS `diskutil verifyVolume` or `fsck_apfs`.".into();
    }
    if !outcome.repair_supported && outcome.filesystem == "xfs" {
        return "XFS is inspected read-only only. Run `necrofs dump` read-only first, then use Linux `xfs_repair`.".into();
    }
    if !outcome.repair_supported && outcome.filesystem == "btrfs" {
        return "Btrfs is inspected read-only only. Run `necrofs dump` read-only first, then use `btrfs check`.".into();
    }
    if !outcome.repair_supported && outcome.filesystem == "f2fs" {
        return "F2FS is inspected read-only only. Run `necrofs dump` read-only first, then use Linux `fsck.f2fs`.".into();
    }
    if !outcome.repair_supported && outcome.filesystem == "zfs" {
        return "ZFS is inspected read-only only. Run `necrofs dump` read-only first, then use OpenZFS `zpool scrub`.".into();
    }
    if !outcome.repair_supported
        && matches!(outcome.filesystem.as_str(), "iso9660" | "udf" | "squashfs")
    {
        return "Read-only optical/compressed filesystems cannot be repaired offline.".into();
    }
    if post_ok == Some(true) && mode == Mode::ShadowOverlay {
        return "Shadow repair overlay created and verified clean (0 bytes written to source; OS kernel was not notified). Inspect with `necrofs overlay inspect` or preview with `--overlay`, then commit via `necrofs overlay apply`.".into();
    }
    if post_ok == Some(true) {
        return "Repairs applied and verified clean on disk only (OS kernel was not notified)."
            .into();
    }
    if outcome.is_ok() && post_ok.is_none() {
        return "No integrity issues detected.".into();
    }
    if outcome.has_unsafe_issues() {
        return UNSAFE_GUIDANCE.into();
    }
    if applied && post_ok == Some(false) {
        return UNSAFE_GUIDANCE.into();
    }
    match mode {
        Mode::Check => {
            if !outcome.patches.is_empty() {
                "Repairable issues found. Preview with `necrofs check --repair --dry-run`, or copy with `--out-image NEW_FILE`.".into()
            } else {
                UNSAFE_GUIDANCE.into()
            }
        }
        Mode::DryRun => {
            if !outcome.patches.is_empty() {
                "Dry-run completed (0 bytes written). Re-run with `--shadow-overlay PATH`, `--out-image NEW_FILE`, or both `--allow-write` and `--i-understand-this-erases <EXACT_SOURCE>` to apply safe repairs.".into()
            } else {
                UNSAFE_GUIDANCE.into()
            }
        }
        Mode::OutImage | Mode::ShadowOverlay | Mode::InPlace => UNSAFE_GUIDANCE.into(),
    }
}

/// Check, and with `--repair` plan or apply safe repairs, then return what `necrofs check`
/// reports without printing anything. `agent` refuses the in-place write options.
pub(crate) fn check_report(opts: CheckArgs, agent: bool) -> Result<InternalCheckReport> {
    let mode = resolve_mode(&opts, agent)?;
    if mode == Mode::InPlace && crate::disk::remote::is_remote_url(&opts.source) {
        return Err(Error::RemoteReadOnly(format!(
            "REMOTE_SOURCE_READONLY: check --repair --allow-write cannot modify remote HTTP/HTTPS source {}",
            opts.source.display()
        )));
    }
    if opts.repair {
        crate::part::refuse_readonly_container(&opts.source)?;
    }
    if mode == Mode::InPlace {
        crate::part::refuse_system_disk(&opts.source)?;
    }
    let (src, mut reader) = if opts.region.is_set() {
        opts.region.open(&opts.source)?
    } else {
        Selection::open_all(&opts.source)?
    };
    if mode == Mode::InPlace && reader.volume_format().is_some() {
        return Err(Error::Output(
            "READONLY_CONTAINER: cannot repair an encrypted, LVM2, or mdadm RAID volume in place"
                .into(),
        ));
    }
    let access = src.access()?;
    if mode == Mode::InPlace && (access != Access::Unmounted || src.mounted()) {
        return Err(Error::Live(
            "refusing to repair a mounted source in-place (even read-only). Unmount the volume first or use --out-image.".into(),
        ));
    }
    if mode == Mode::OutImage
        && let Some(ref out_path) = opts.out_image
    {
        let abs_out = std::path::absolute(out_path)?;
        src.assert_not_on_source(&abs_out)?;
        let parent = abs_out
            .parent()
            .ok_or_else(|| Error::Output("missing parent directory for --out-image".into()))?;
        src.guard_staging_parent(parent)?;
        if abs_out.try_exists()? {
            return Err(Error::Output(format!(
                "--out-image target already exists and will not be overwritten: {}",
                abs_out.display()
            )));
        }
    }

    if mode == Mode::ShadowOverlay
        && let Some(ref ov_path) = opts.shadow_overlay
    {
        crate::overlay::guard_overlay_output(&src, ov_path)?;
    }

    let whole_disk = !opts.region.has_region();
    let region_base = reader.base();
    let region_len = reader.length;
    let total_len = reader.source_length();
    let mut warnings = Vec::new();
    warnings.extend(reader.container_warnings().iter().cloned());
    warnings.extend(src.warnings());

    let outcome = run_check(&mut reader, whole_disk);
    drop(reader);

    if opts.repair && outcome.filesystem == "apfs" {
        return Err(Error::Output(APFS_REPAIR_UNSUPPORTED.into()));
    }
    if opts.repair && outcome.filesystem == "xfs" {
        return Err(Error::Output(XFS_REPAIR_UNSUPPORTED.into()));
    }
    if opts.repair && outcome.filesystem == "btrfs" {
        return Err(Error::Output(BTRFS_REPAIR_UNSUPPORTED.into()));
    }
    if opts.repair && outcome.filesystem == "f2fs" {
        return Err(Error::Output(F2FS_REPAIR_UNSUPPORTED.into()));
    }
    if opts.repair && outcome.filesystem == "zfs" {
        return Err(Error::Output(ZFS_REPAIR_UNSUPPORTED.into()));
    }
    if opts.repair && matches!(outcome.filesystem.as_str(), "iso9660" | "udf" | "squashfs") {
        return Err(Error::Output(READONLY_FS_REPAIR_UNSUPPORTED.into()));
    }

    warnings.extend(outcome.warnings.iter().cloned());
    warnings.sort();
    warnings.dedup();

    let planned = outcome.actions();
    let refused = outcome.refused();

    let (
        applied,
        bytes_written,
        applied_repairs,
        post_check_ok,
        final_ok,
        final_issues,
        shadow_stats,
    ) = match mode {
        Mode::Check => (
            false,
            0,
            Vec::new(),
            None,
            outcome.is_ok(),
            outcome.issues.clone(),
            None,
        ),
        Mode::DryRun => (
            false,
            0,
            Vec::new(),
            None,
            outcome.is_ok(),
            outcome.issues.clone(),
            None,
        ),
        Mode::ShadowOverlay => {
            let ov_path = opts
                .shadow_overlay
                .as_deref()
                .ok_or_else(|| Error::Usage("missing --shadow-overlay path".into()))?;
            let stats = apply_shadow_overlay(
                &src,
                ov_path,
                region_base,
                region_len,
                total_len,
                &outcome.patches,
            )?;
            let mut preview_region = opts.region.clone();
            preview_region.overlay = Some(ov_path.to_path_buf());
            let mut re_reader = preview_region.open(&src.path)?.1;
            let post = run_check(&mut re_reader, whole_disk);
            let ok = post.is_ok();
            (
                false,
                0,
                planned.clone(),
                Some(ok),
                ok,
                post.issues,
                Some(stats),
            )
        }
        Mode::OutImage => {
            let out_path = opts
                .out_image
                .as_deref()
                .ok_or_else(|| Error::Usage("missing --out-image path".into()))?;
            let written = apply_out_image(
                &src,
                out_path,
                region_base,
                region_len,
                total_len,
                &outcome.patches,
            )?;
            let mut re_reader = if opts.region.is_set() {
                opts.region.open(out_path)?.1
            } else {
                Selection::open_all(out_path)?.1
            };
            let post = run_check(&mut re_reader, whole_disk);
            let ok = post.is_ok();
            (
                written > 0,
                written,
                planned.clone(),
                Some(ok),
                ok,
                post.issues,
                None,
            )
        }
        Mode::InPlace => {
            if outcome.patches.is_empty() {
                (
                    false,
                    0,
                    Vec::new(),
                    None,
                    outcome.is_ok(),
                    outcome.issues.clone(),
                    None,
                )
            } else {
                let written =
                    apply_in_place(&src, region_base, region_len, total_len, &outcome.patches)?;
                let mut re_reader = if opts.region.is_set() {
                    opts.region.open(&src.path)?.1
                } else {
                    Selection::open_all(&src.path)?.1
                };
                let post = run_check(&mut re_reader, whole_disk);
                let ok = post.is_ok();
                (
                    written > 0,
                    written,
                    planned.clone(),
                    Some(ok),
                    ok,
                    post.issues,
                    None,
                )
            }
        }
    };

    let recommendation = build_recommendation(&outcome, mode, applied, post_check_ok);
    let report = InternalCheckReport {
        ok: final_ok,
        mode: mode.as_str(),
        filesystem: outcome.filesystem,
        partition_table: outcome.partition_table,
        repair_supported: outcome.repair_supported,
        applied,
        bytes_written,
        out_image: opts
            .out_image
            .as_ref()
            .filter(|_| mode == Mode::OutImage)
            .map(|p| p.to_string_lossy().into_owned()),
        shadow_overlay: shadow_stats.as_ref().map(|s| s.path.clone()),
        source_modified: shadow_stats.as_ref().map(|_| false),
        bytes_written_to_source: shadow_stats.as_ref().map(|_| 0),
        bytes_written_to_overlay: shadow_stats.as_ref().map(|s| s.file_bytes),
        kernel_notified: false,
        source_access: access.as_str().into(),
        issues: final_issues,
        planned_repairs: if mode == Mode::Check {
            Vec::new()
        } else {
            planned
        },
        applied_repairs,
        refused_repairs: refused,
        post_check_ok,
        recommendation,
        warnings,
    };
    Ok(report)
}

/// Entry point for `necrofs check`.
pub(crate) fn run(opts: CheckArgs, output: Output) -> Result<()> {
    let json = opts.json;
    let report = check_report(opts, output.agent)?;
    if json || output.agent {
        return output.report(&report);
    }

    let mut out = io::stdout().lock();
    writeln!(
        out,
        "check ({}): filesystem={}, ok={}, issues={}, applied={}, bytes_written={}",
        report.mode,
        report.filesystem,
        report.ok,
        report.issues.len(),
        report.applied,
        report.bytes_written
    )?;
    for issue in &report.issues {
        writeln!(
            out,
            "  [{:?}] {} (repairable={}) @ {}: {}",
            issue.severity, issue.code, issue.repairable, issue.location, issue.detail
        )?;
    }
    for action in &report.planned_repairs {
        let prefix = if report.applied { "applied" } else { "planned" };
        writeln!(
            out,
            "  {prefix}: {} @ {} ({} bytes): {}",
            action.code, action.location, action.bytes, action.detail
        )?;
    }
    for r in &report.refused_repairs {
        writeln!(out, "  refused: {} @ {}: {}", r.code, r.location, r.detail)?;
    }
    if let Some(ref dest) = report.out_image {
        writeln!(out, "Repaired copy written to: {dest}")?;
    }
    if let Some(ref ov) = report.shadow_overlay {
        writeln!(
            out,
            "Shadow overlay written to: {ov} (source_modified=false, bytes_written_to_source=0, bytes_written_to_overlay={}, kernel_notified=false)",
            report.bytes_written_to_overlay.unwrap_or(0)
        )?;
    }
    for w in &report.warnings {
        writeln!(out, "Warning: {w}")?;
    }
    writeln!(out, "Recommendation: {}", report.recommendation)?;
    Ok(())
}

/// Safe little-endian helpers shared by checker modules.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> CheckArgs {
        CheckArgs {
            source: PathBuf::from("disk.img"),
            region: Selection::default(),
            repair: false,
            dry_run: false,
            out_image: None,
            shadow_overlay: None,
            allow_write: false,
            i_understand_this_erases: None,
            json: false,
        }
    }

    #[test]
    fn resolve_mode_enforces_write_gates() {
        let mut a = base_args();
        assert_eq!(resolve_mode(&a, false).unwrap(), Mode::Check);
        assert_eq!(resolve_mode(&a, true).unwrap(), Mode::Check);

        a.allow_write = true;
        assert!(matches!(resolve_mode(&a, false), Err(Error::Usage(_))));
        assert!(matches!(resolve_mode(&a, true), Err(Error::AgentOverride)));

        a.repair = true;
        assert!(matches!(resolve_mode(&a, false), Err(Error::Usage(_))));
        assert!(matches!(resolve_mode(&a, true), Err(Error::AgentOverride)));

        a.i_understand_this_erases = Some(PathBuf::from("wrong.img"));
        assert!(matches!(resolve_mode(&a, false), Err(Error::Usage(_))));

        a.i_understand_this_erases = Some(PathBuf::from("disk.img"));
        assert_eq!(resolve_mode(&a, false).unwrap(), Mode::InPlace);
        assert!(matches!(resolve_mode(&a, true), Err(Error::AgentOverride)));

        a.allow_write = false;
        assert!(matches!(resolve_mode(&a, false), Err(Error::Usage(_))));

        a.i_understand_this_erases = None;
        assert_eq!(resolve_mode(&a, false).unwrap(), Mode::DryRun);
        assert_eq!(resolve_mode(&a, true).unwrap(), Mode::DryRun);

        a.out_image = Some(PathBuf::from("out.img"));
        assert_eq!(resolve_mode(&a, false).unwrap(), Mode::OutImage);
        a.dry_run = true;
        assert_eq!(resolve_mode(&a, false).unwrap(), Mode::DryRun);
        a.allow_write = true;
        assert!(matches!(resolve_mode(&a, false), Err(Error::Usage(_))));
    }
}
