//! Mount-free, disk-only UEFI/BIOS boot diagnostics and safe offline repair
//! (`necrofs boot check` / `necrofs boot repair`).
//!
//! Safety guarantees:
//! - `necrofs boot check` is strictly read-only (0 bytes written), works on raw disks, raw `.img`
//!   files, and read-only virtual/forensic containers, and is allowed in `--agent` mode.
//! - `necrofs boot repair` defaults to `--dry-run` (0 bytes written).
//! - `--out-image <NEW_FILE>` keeps `--source` strictly `O_RDONLY` and writes repairs to the copy.
//! - In-place repair requires BOTH `--allow-write` AND `--i-understand-this-erases <EXACT_SOURCE>`.
//! - `--agent` refuses writes (`HUMAN_REQUIRED`, exit 22).
//! - Mounted sources (`LIVE_SOURCE`, exit 22), system disks (`SYSTEM_DISK`, exit 22), and
//!   read-only containers (`READONLY_CONTAINER`, exit 20) are refused for repair.
//! - Automatic `.nfpart` backup is saved before in-place writes (unless `--no-backup`).
//! - All writes go strictly to disk/image bytes followed by `sync_all()` (`kernel_notified: false`).

pub(crate) mod bcd;
pub(crate) mod esp;
pub(crate) mod linux;
pub(crate) mod mbr;

use crate::agent::Output;
use crate::disk::Selection;
use crate::error::{Error, Result};
use crate::fs_ext::layout as ext_l;
use crate::fs_fat::boot as fat_boot;
use crate::part::{backup, gpt, mbr as part_mbr};
use crate::progress::Progress;
use crate::safety::access::Access;
use crate::safety::reader::BlockReader;
#[cfg(feature = "cli")]
use clap::{Args, Subcommand};
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const COPY_CHUNK: usize = 1 << 20;

/// Explicit notice emitted on every boot repair report.
pub(crate) const DISK_ONLY_NOTICE: &str = "Boot repairs written to disk only. The OS kernel was not notified; re-plug the disk or reboot/remount if you want the OS to see the change.";

/// CLI wrapper for `necrofs boot check | repair`.
#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct BootArgs {
    #[cfg_attr(feature = "cli", command(subcommand))]
    pub command: BootCmd,
}

#[cfg_attr(feature = "cli", derive(Subcommand))]
pub(crate) enum BootCmd {
    /// Inspect UEFI ESP, PE bootloaders, Windows BCD, Linux loader/fstab UUIDs, and MBR flags (strictly read-only).
    Check(BootCheckArgs),
    /// Plan or apply safe offline boot repairs (dry-run by default; disk-only writes).
    Repair(BootRepairArgs),
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct BootCheckArgs {
    /// Disk, raw image, or read-only virtual/forensic container to inspect read-only.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Read through an NFOVL001 shadow repair overlay without modifying --source.
    #[cfg_attr(feature = "cli", arg(long, value_name = "PATH"))]
    pub overlay: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct BootRepairArgs {
    /// Unmounted raw disk or raw `.img` file (virtual disk containers are refused for repair).
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Keep --source strictly O_RDONLY and apply repairs to a brand-new copy.
    #[cfg_attr(feature = "cli", arg(long, value_name = "COPY"))]
    pub out_image: Option<PathBuf>,
    /// Keep --source strictly O_RDONLY and record repairs in an NFOVL001 CoW shadow overlay.
    #[cfg_attr(feature = "cli", arg(long, value_name = "PATH"))]
    pub shadow_overlay: Option<PathBuf>,
    /// Explicit destination path for the pre-write `.nfpart` backup.
    #[cfg_attr(feature = "cli", arg(long, value_name = "PATH"))]
    pub backup: Option<PathBuf>,
    /// Skip writing the automatic pre-write `.nfpart` backup.
    #[cfg_attr(feature = "cli", arg(long))]
    pub no_backup: bool,
    /// Print planned repairs without writing any bytes (default).
    #[cfg_attr(feature = "cli", arg(long))]
    pub dry_run: bool,
    /// Human mode only: authorize writing directly to --source. Requires --i-understand-this-erases.
    #[cfg_attr(feature = "cli", arg(long, hide_short_help = true))]
    pub allow_write: bool,
    /// Human mode only: exact spelling of --source confirming in-place repair.
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "EXACT_SOURCE", hide_short_help = true)
    )]
    pub i_understand_this_erases: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

/// Severity of one boot diagnostic finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BootSeverity {
    Info,
    Warning,
    Error,
}

/// One structured UEFI/BIOS boot diagnostic issue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BootIssue {
    pub code: String,
    pub severity: BootSeverity,
    pub os: String,
    pub location: String,
    pub detail: String,
    pub repairable: bool,
}

impl BootIssue {
    pub(crate) fn error(
        code: impl Into<String>,
        os: impl Into<String>,
        location: impl Into<String>,
        detail: impl Into<String>,
        repairable: bool,
    ) -> Self {
        Self {
            code: code.into(),
            severity: BootSeverity::Error,
            os: os.into(),
            location: location.into(),
            detail: detail.into(),
            repairable,
        }
    }

    pub(crate) fn warn(
        code: impl Into<String>,
        os: impl Into<String>,
        location: impl Into<String>,
        detail: impl Into<String>,
        repairable: bool,
    ) -> Self {
        Self {
            code: code.into(),
            severity: BootSeverity::Warning,
            os: os.into(),
            location: location.into(),
            detail: detail.into(),
            repairable,
        }
    }
}

/// Summary of one discovered UEFI bootloader binary and its PE/COFF check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BootloaderEntry {
    pub path: String,
    pub partition: u32,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subsystem: Option<u16>,
    pub pe_valid: bool,
    pub detail: String,
}

/// Metadata collected for one disk partition during boot inspection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BootPartitionInfo {
    pub number: u32,
    pub start_byte: u64,
    pub len_bytes: u64,
    pub fs: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fs_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part_guid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpt_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mbr_type: Option<u8>,
    pub bootable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Full read-only report emitted by `necrofs boot check` and [`check_boot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BootReport {
    pub ok: bool,
    pub mode: String,
    pub source: String,
    pub table: String,
    pub sector_size: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_guid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mbr_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub esp_partition: Option<u32>,
    pub esp_found: bool,
    pub bootloaders: Vec<BootloaderEntry>,
    pub partitions: Vec<BootPartitionInfo>,
    pub issues: Vec<BootIssue>,
    pub warnings: Vec<String>,
}

/// One planned or applied boot repair step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BootRepairAction {
    pub code: String,
    pub os: String,
    pub location: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_partition: Option<u32>,
    pub bytes: u64,
}

/// Unified dry-run plan or applied summary for `necrofs boot repair`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BootRepairPlan {
    pub mode: String,
    pub applied: bool,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow_overlay: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    pub actions: Vec<BootRepairAction>,
    pub refused: Vec<BootIssue>,
    pub bytes_written: u64,
    pub kernel_notified: bool,
    pub notice: String,
}

/// Complete outcome emitted by `necrofs boot repair`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BootRepairOutcome {
    pub ok: bool,
    pub plan: BootRepairPlan,
    pub pre_check: BootReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_check: Option<BootReport>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct SectorPatch {
    pub offset: u64,
    pub bytes: Vec<u8>,
    pub code: String,
    pub os: String,
    pub location: String,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub(crate) struct FilePatch {
    pub partition: u32,
    pub part_start: u64,
    pub part_len: u64,
    pub path: String,
    pub new_bytes: Vec<u8>,
    pub codes: Vec<String>,
    pub os: String,
    pub detail: String,
}

struct Analysis {
    report: BootReport,
    sector_patches: Vec<SectorPatch>,
    file_patches: Vec<FilePatch>,
    extra_backup_ranges: Vec<(u64, u64)>,
}

/// Bounded read-only sub-range view over an existing [`BlockReader`].
pub(crate) struct SubReader<'a> {
    inner: &'a BlockReader,
    start: u64,
    len: u64,
}

impl<'a> SubReader<'a> {
    pub(crate) fn new(inner: &'a BlockReader, start: u64, len: u64) -> Self {
        Self { inner, start, len }
    }

    fn read_checked(&self, at: u64, out: &mut [u8]) -> Result<()> {
        let end = at
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("partition read offset overflow".into()))?;
        if end > self.len {
            return Err(Error::Invalid("partition read beyond bounds".into()));
        }
        let abs = self
            .start
            .checked_add(at)
            .ok_or_else(|| Error::Invalid("partition base offset overflow".into()))?;
        self.inner.read_shared(abs, out)
    }
}

impl crate::fs_fat::Media for SubReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_checked(at, out)
    }
    fn impaired(&self) -> bool {
        self.inner.impaired()
    }
}

impl crate::fs_ntfs::Media for SubReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_checked(at, out)
    }
    fn impaired(&self) -> bool {
        self.inner.impaired()
    }
}

impl crate::fs_xfs::Media for SubReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_checked(at, out)
    }
    fn impaired(&self) -> bool {
        self.inner.impaired()
    }
}

impl crate::fs_btrfs::Media for SubReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_checked(at, out)
    }
    fn impaired(&self) -> bool {
        self.inner.impaired()
    }
}

pub(crate) fn silent_progress() -> Progress {
    Progress::monitored(std::sync::Arc::new(crate::progress::Monitor::default()))
}

fn format_rfc4122_be(raw: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[0],
        raw[1],
        raw[2],
        raw[3],
        raw[4],
        raw[5],
        raw[6],
        raw[7],
        raw[8],
        raw[9],
        raw[10],
        raw[11],
        raw[12],
        raw[13],
        raw[14],
        raw[15]
    )
}

fn probe_fs_and_uuid(
    reader: &BlockReader,
    start: u64,
    len: u64,
) -> (String, Option<String>, Option<String>) {
    let head_len = usize::try_from(len.min(8192)).unwrap_or(8192);
    let mut head = vec![0u8; head_len];
    if reader.read_shared(start, &mut head).is_err() {
        return ("unknown".into(), None, None);
    }

    if head.len() >= 2048
        && let Some(ext_info) = crate::disk::probe::ext_super(&head[1024..2048])
    {
        let sb = &head[1024..2048];
        let uuid = sb.get(ext_l::UUID..ext_l::UUID + 16).and_then(|s| {
            let arr: [u8; 16] = s.try_into().ok()?;
            Some(format_rfc4122_be(&arr))
        });
        return (ext_info.kind.name().into(), uuid, ext_info.label);
    }

    if let Some(boot) = fat_boot::recognize(&head) {
        let uuid = match boot.kind {
            crate::fs_fat::Kind::Fat12
            | crate::fs_fat::Kind::Fat16
            | crate::fs_fat::Kind::Fat32 => {
                let s = boot.geometry.serial;
                Some(format!("{:04X}-{:04X}", s >> 16, s & 0xFFFF))
            }
            crate::fs_fat::Kind::Exfat => Some(format!("{:08X}", boot.geometry.serial)),
        };
        return (boot.kind.name().into(), uuid, boot.label);
    }

    if head.len() >= 512
        && let Some(ntfs_info) = crate::fs_ntfs::probe(&head[..512])
    {
        let uuid = Some(format!("{:016X}", ntfs_info.volume_serial));
        return ("ntfs".into(), uuid, None);
    }

    if len >= 1024 {
        let mut sub = SubReader::new(reader, start, len);
        if let Ok(sb) =
            crate::fs_xfs::superblock::Superblock::read_primary(&mut sub, &mut Vec::new())
        {
            return ("xfs".into(), Some(sb.uuid_text), sb.label);
        }
    }

    if len >= 0x11000 {
        let mut btrfs_buf = vec![0u8; 4096];
        if reader.read_shared(start + 0x10000, &mut btrfs_buf).is_ok()
            && let Some(sb) =
                crate::fs_btrfs::superblock::Superblock::parse(&btrfs_buf, "primary", 0x10000)
        {
            return ("btrfs".into(), Some(sb.uuid), sb.label);
        }
    }

    if let Some((mac_kind, label)) = crate::fs_mac::probe_head(&head) {
        return (mac_kind.name().into(), None, label);
    }

    ("unknown".into(), None, None)
}

fn analyze(source_path: &Path, overlay: Option<&Path>, reader: &BlockReader) -> Result<Analysis> {
    let disk_size = reader.length;
    let read_at = |off: u64, buf: &mut [u8]| reader.read_shared(off, buf);

    let mut mbr0 = [0u8; 512];
    let has_mbr0 = disk_size >= 512 && read_at(0, &mut mbr0).is_ok();
    let mbr_sig_raw = if has_mbr0 {
        Some(u32::from_le_bytes([
            mbr0[440], mbr0[441], mbr0[442], mbr0[443],
        ]))
    } else {
        None
    };

    let mut issues = Vec::new();
    let mut warnings = reader.container_warnings().to_vec();
    let mut sector_patches = Vec::new();
    let mut extra_backup_ranges = Vec::new();

    let (table_kind, sector_size, disk_guid_raw, mbr_sig_opt, partitions) =
        if let Some((gpt_state, _damaged)) = gpt::read(&read_at, disk_size, &[512, 4096])? {
            let sec = gpt_state.sector_size;
            extra_backup_ranges.extend(gpt_state.extra_backup_ranges.iter().copied());
            let mut parts = Vec::new();
            for e in &gpt_state.entries {
                let start = e.start_byte(sec);
                let len = e.len_bytes(sec);
                if start >= disk_size || start.saturating_add(len) > disk_size {
                    continue;
                }
                let (fs, fs_uuid, label) = probe_fs_and_uuid(reader, start, len);
                parts.push(BootPartitionInfo {
                    number: e.number,
                    start_byte: start,
                    len_bytes: len,
                    fs,
                    fs_uuid,
                    part_guid: Some(gpt::format_guid(&e.unique_guid)),
                    gpt_type: Some(gpt::format_guid(&e.type_guid)),
                    mbr_type: None,
                    bootable: e.bootable,
                    label: label.or_else(|| e.name.clone()),
                });
            }
            let prot = mbr::inspect_protective_mbr(&gpt_state);
            issues.extend(prot.issues);
            sector_patches.extend(prot.sector_patches);
            (
                "gpt".to_owned(),
                sec,
                Some(gpt_state.disk_guid),
                None,
                parts,
            )
        } else if let Some(mbr_state) = part_mbr::read(&read_at, disk_size, 512)? {
            let sec = mbr_state.sector_size;
            let mut parts = Vec::new();
            for e in &mbr_state.entries {
                let start = e.start_byte(sec);
                let len = e.len_bytes(sec);
                if start >= disk_size || start.saturating_add(len) > disk_size {
                    continue;
                }
                let (fs, fs_uuid, label) = probe_fs_and_uuid(reader, start, len);
                let part_guid = mbr_sig_raw.map(|sig| format!("{sig:08x}-{:02x}", e.number));
                parts.push(BootPartitionInfo {
                    number: e.number,
                    start_byte: start,
                    len_bytes: len,
                    fs,
                    fs_uuid,
                    part_guid,
                    gpt_type: None,
                    mbr_type: Some(e.mbr_type),
                    bootable: e.bootable,
                    label,
                });
            }
            let flag_res = mbr::inspect_mbr_flags(&mbr_state, &parts);
            issues.extend(flag_res.issues);
            sector_patches.extend(flag_res.sector_patches);
            ("mbr".to_owned(), sec, None, mbr_sig_raw, parts)
        } else {
            let (fs, fs_uuid, label) = probe_fs_and_uuid(reader, 0, disk_size);
            let parts = if fs == "unknown" {
                Vec::new()
            } else {
                vec![BootPartitionInfo {
                    number: 1,
                    start_byte: 0,
                    len_bytes: disk_size,
                    fs,
                    fs_uuid,
                    part_guid: None,
                    gpt_type: None,
                    mbr_type: None,
                    bootable: false,
                    label,
                }]
            };
            ("none".to_owned(), reader.sector_size(), None, None, parts)
        };

    let esp_res = esp::inspect_esp(reader, &table_kind, &partitions);
    warnings.extend(esp_res.warnings.iter().cloned());
    issues.extend(esp_res.issues.iter().cloned());

    let bcd_res = bcd::inspect_bcd(
        reader,
        &table_kind,
        disk_guid_raw,
        mbr_sig_opt,
        &esp_res,
        &partitions,
    );
    warnings.extend(bcd_res.warnings);
    issues.extend(bcd_res.issues);

    let linux_res = linux::inspect_linux(
        source_path,
        overlay,
        reader,
        &table_kind,
        &esp_res,
        &partitions,
    );
    warnings.extend(linux_res.warnings);
    issues.extend(linux_res.issues);

    let file_patches: Vec<FilePatch> = bcd_res
        .file_patches
        .into_iter()
        .chain(linux_res.file_patches)
        .collect();

    let ok = !issues
        .iter()
        .any(|i| matches!(i.severity, BootSeverity::Error | BootSeverity::Warning));

    let report = BootReport {
        ok,
        mode: "check".into(),
        source: source_path.display().to_string(),
        table: table_kind,
        sector_size,
        disk_guid: disk_guid_raw.as_ref().map(gpt::format_guid),
        mbr_signature: mbr_sig_opt.map(|s| format!("0x{s:08X}")),
        esp_partition: esp_res.esp_partition,
        esp_found: esp_res.esp_found,
        bootloaders: esp_res.bootloaders,
        partitions,
        issues,
        warnings,
    };

    Ok(Analysis {
        report,
        sector_patches,
        file_patches,
        extra_backup_ranges,
    })
}

/// Strictly read-only boot diagnostics on a raw disk, image, or supported container.
pub fn check_boot(path: impl AsRef<Path>) -> Result<BootReport> {
    let reader = BlockReader::open_path(path.as_ref())?;
    Ok(analyze(path.as_ref(), None, &reader)?.report)
}

/// Build a read-only boot repair plan without writing any bytes.
pub fn plan_boot_repair(path: impl AsRef<Path>) -> Result<BootRepairPlan> {
    let path = path.as_ref();
    let reader = BlockReader::open_path(path)?;
    let mut analysis = analyze(path, None, &reader)?;
    let is_container = reader.container_format().is_some();
    drop(reader);

    let mut actions = Vec::new();
    for sp in &analysis.sector_patches {
        actions.push(BootRepairAction {
            code: sp.code.clone(),
            os: sp.os.clone(),
            location: sp.location.clone(),
            detail: sp.detail.clone(),
            target_partition: None,
            bytes: sp.bytes.len() as u64,
        });
    }

    let mut extra_refused = Vec::new();
    if is_container {
        for fp in &analysis.file_patches {
            extra_refused.push(BootIssue::error(
                "READONLY_CONTAINER",
                fp.os.clone(),
                format!("partition:{}:{}", fp.partition, fp.path),
                "Container image is read-only; convert to raw .img before repairing.",
                false,
            ));
        }
        actions.clear();
    } else {
        for fp in &analysis.file_patches {
            match crate::fs_write::put_bytes_on_slice(
                path,
                fp.part_start,
                fp.part_len,
                &fp.path,
                &fp.new_bytes,
                true,
                false,
            ) {
                Ok(_) => {
                    actions.push(BootRepairAction {
                        code: fp.codes.join(","),
                        os: fp.os.clone(),
                        location: format!("partition:{}:{}", fp.partition, fp.path),
                        detail: fp.detail.clone(),
                        target_partition: Some(fp.partition),
                        bytes: fp.new_bytes.len() as u64,
                    });
                }
                Err(e) => {
                    extra_refused.push(BootIssue::error(
                        fp.codes
                            .first()
                            .map_or("BOOT_REPAIR_REFUSED", String::as_str),
                        fp.os.clone(),
                        format!("partition:{}:{}", fp.partition, fp.path),
                        format!("Cannot safely write {}: {e}", fp.path),
                        false,
                    ));
                }
            }
        }
    }

    let mut refused: Vec<BootIssue> = analysis
        .report
        .issues
        .drain(..)
        .filter(|i| {
            matches!(i.severity, BootSeverity::Error | BootSeverity::Warning) && !i.repairable
        })
        .collect();
    refused.extend(extra_refused);

    Ok(BootRepairPlan {
        mode: "dry_run".into(),
        applied: false,
        source: path.display().to_string(),
        out_image: None,
        shadow_overlay: None,
        backup_path: None,
        actions,
        refused,
        bytes_written: 0,
        kernel_notified: false,
        notice: DISK_ONLY_NOTICE.into(),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RepairMode {
    DryRun,
    ShadowOverlay,
    OutImage,
    InPlace,
}

impl RepairMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::DryRun => "dry_run",
            Self::ShadowOverlay => "shadow_overlay",
            Self::OutImage => "out_image",
            Self::InPlace => "in_place",
        }
    }
}

fn resolve_repair_mode(args: &BootRepairArgs, agent: bool) -> Result<RepairMode> {
    if args.backup.is_some() && args.no_backup {
        return Err(Error::Usage(
            "cannot combine --backup with --no-backup".into(),
        ));
    }
    if args.shadow_overlay.is_some() && (args.backup.is_some() || args.no_backup) {
        return Err(Error::Usage(
            "cannot combine --shadow-overlay with --backup or --no-backup".into(),
        ));
    }
    if args.shadow_overlay.is_some()
        && (args.out_image.is_some() || args.allow_write || args.i_understand_this_erases.is_some())
    {
        return Err(Error::Usage(
            "cannot combine --shadow-overlay with --out-image or in-place write flags (--allow-write / --i-understand-this-erases)".into(),
        ));
    }
    if agent && (args.allow_write || args.i_understand_this_erases.is_some()) {
        return Err(Error::AgentOverride);
    }
    if agent && args.out_image.is_some() && !args.dry_run {
        return Err(Error::AgentOverride);
    }
    if args.out_image.is_some() && (args.allow_write || args.i_understand_this_erases.is_some()) {
        return Err(Error::Usage(
            "cannot combine --out-image with in-place write flags (--allow-write / --i-understand-this-erases)".into(),
        ));
    }
    if args.dry_run {
        return Ok(RepairMode::DryRun);
    }
    if args.shadow_overlay.is_some() {
        return Ok(RepairMode::ShadowOverlay);
    }
    if args.out_image.is_some() {
        return Ok(RepairMode::OutImage);
    }
    match (args.allow_write, args.i_understand_this_erases.as_deref()) {
        (false, None) => Ok(RepairMode::DryRun),
        (true, None) | (false, Some(_)) => Err(Error::Live(
            "in-place boot repair requires BOTH --allow-write and --i-understand-this-erases <EXACT_SOURCE>. Omit both for --dry-run."
                .into(),
        )),
        (true, Some(given)) => {
            if given.as_os_str() != args.source.as_os_str() {
                return Err(Error::Live(format!(
                    "--i-understand-this-erases must match the exact spelling of --source ({})",
                    args.source.display()
                )));
            }
            Ok(RepairMode::InPlace)
        }
    }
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

fn open_rw_target(path: &Path, is_block: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = libc::O_CLOEXEC | libc::O_NOFOLLOW;
        if is_block {
            flags |= libc::O_EXCL | libc::O_NONBLOCK;
        }
        opts.custom_flags(flags);
    }
    #[cfg(not(unix))]
    let _ = is_block;
    opts.open(path).map_err(|e| {
        Error::Output(format!(
            "cannot open {} for boot repair writing: {e}",
            path.display()
        ))
    })
}

fn save_boot_backup(
    src_path: &Path,
    total_len: u64,
    sector_size: u32,
    extra_backup_ranges: &[(u64, u64)],
    bpath: &Path,
) -> Result<()> {
    let ro = File::open(src_path)?;
    let read_at = |off: u64, buf: &mut [u8]| -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            ro.read_exact_at(buf, off)?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let mut f = ro.try_clone()?;
            f.seek(SeekFrom::Start(off))?;
            f.read_exact(buf)?;
            Ok(())
        }
    };
    backup::save(
        &read_at,
        src_path,
        total_len,
        sector_size,
        extra_backup_ranges,
        bpath,
    )?;
    Ok(())
}

fn apply_patches(
    target_path: &Path,
    is_block: bool,
    sector_patches: &[SectorPatch],
    file_patches: &[FilePatch],
) -> Result<u64> {
    let mut written = 0u64;
    if !sector_patches.is_empty() {
        let mut file = open_rw_target(target_path, is_block)?;
        for sp in sector_patches {
            file.seek(SeekFrom::Start(sp.offset))?;
            file.write_all(&sp.bytes)?;
            written = written.saturating_add(sp.bytes.len() as u64);
        }
        file.sync_all()?;
    }
    for fp in file_patches {
        crate::fs_write::put_bytes_on_slice(
            target_path,
            fp.part_start,
            fp.part_len,
            &fp.path,
            &fp.new_bytes,
            true,
            true,
        )?;
        written = written.saturating_add(fp.new_bytes.len() as u64);
    }
    let file = open_rw_target(target_path, is_block)?;
    file.sync_all()?;
    Ok(written)
}

fn run_check(args: BootCheckArgs, output: Output) -> Result<()> {
    let (src, reader) =
        Selection::open_all_remote_with_overlay(&args.source, &[], None, args.overlay.as_deref())?;
    let _ = src.access()?;
    let mut report = analyze(&args.source, args.overlay.as_deref(), &reader)?.report;
    report.warnings.extend(src.warnings());
    if args.json || output.agent {
        return output.report(&report);
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "boot check: ok={} table={} sector_size={} esp_found={} bootloaders={} issues={}",
        report.ok,
        report.table,
        report.sector_size,
        report.esp_found,
        report.bootloaders.len(),
        report.issues.len()
    )?;
    if let Some(ref g) = report.disk_guid {
        writeln!(out, "  disk_guid: {g}")?;
    }
    if let Some(ref s) = report.mbr_signature {
        writeln!(out, "  mbr_signature: {s}")?;
    }
    for bl in &report.bootloaders {
        writeln!(
            out,
            "  bootloader p{}: {} ({} B, pe_valid={}) {}",
            bl.partition, bl.path, bl.size, bl.pe_valid, bl.detail
        )?;
    }
    for issue in &report.issues {
        writeln!(
            out,
            "  [{:?}] {} ({}, repairable={}) {}: {}",
            issue.severity, issue.code, issue.os, issue.repairable, issue.location, issue.detail
        )?;
    }
    for w in &report.warnings {
        writeln!(out, "Warning: {w}")?;
    }
    Ok(())
}

fn run_repair(args: BootRepairArgs, output: Output) -> Result<()> {
    let mode = resolve_repair_mode(&args, output.agent)?;
    if mode != RepairMode::ShadowOverlay {
        crate::part::refuse_readonly_container(&args.source)?;
    }

    let (src, reader) = Selection::open_all(&args.source)?;
    let total_len = reader.length;
    let mut warnings = src.warnings();

    match mode {
        RepairMode::ShadowOverlay => {
            let _ = src.access()?;
            let ov_path = args
                .shadow_overlay
                .as_deref()
                .ok_or_else(|| Error::Usage("missing --shadow-overlay path".into()))?;
            crate::overlay::guard_overlay_output(&src, ov_path)?;
        }
        RepairMode::InPlace => {
            let meta = fs::symlink_metadata(&src.path)?;
            if meta.file_type().is_symlink() {
                return Err(Error::Output(format!(
                    "refusing to write through symlink {}",
                    src.path.display()
                )));
            }
            if is_block_device(&meta) {
                crate::part::refuse_system_disk(&src.path)?;
            }
            if src.mounted() || src.access()? != Access::Unmounted {
                return Err(Error::Live(format!(
                    "LIVE_SOURCE: refusing to repair mounted source {} (even read-only). Unmount it first or use --out-image.",
                    src.path.display()
                )));
            }
        }
        RepairMode::OutImage => {
            let _ = src.access()?;
            let out_path = args
                .out_image
                .as_deref()
                .ok_or_else(|| Error::Usage("missing --out-image path".into()))?;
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
                    "INSUFFICIENT_SPACE: --out-image needs {total_len} bytes, only {avail} available"
                )));
            }
        }
        RepairMode::DryRun => {
            let _ = src.access()?;
        }
    }

    let analysis = analyze(&args.source, None, &reader)?;
    let sector_size = analysis.report.sector_size;
    let extra_backup_ranges = analysis.extra_backup_ranges;
    drop(reader);

    // Dry-run validate every planned filesystem write before modifying anything.
    let mut actions = Vec::new();
    let mut valid_file_patches = Vec::new();
    let mut refused: Vec<BootIssue> = analysis
        .report
        .issues
        .iter()
        .filter(|i| {
            matches!(i.severity, BootSeverity::Error | BootSeverity::Warning) && !i.repairable
        })
        .cloned()
        .collect();

    for sp in &analysis.sector_patches {
        actions.push(BootRepairAction {
            code: sp.code.clone(),
            os: sp.os.clone(),
            location: sp.location.clone(),
            detail: sp.detail.clone(),
            target_partition: None,
            bytes: sp.bytes.len() as u64,
        });
    }

    for fp in analysis.file_patches {
        match crate::fs_write::put_bytes_on_slice(
            &src.path,
            fp.part_start,
            fp.part_len,
            &fp.path,
            &fp.new_bytes,
            true,
            false,
        ) {
            Ok(_) => {
                actions.push(BootRepairAction {
                    code: fp.codes.join(","),
                    os: fp.os.clone(),
                    location: format!("partition:{}:{}", fp.partition, fp.path),
                    detail: fp.detail.clone(),
                    target_partition: Some(fp.partition),
                    bytes: fp.new_bytes.len() as u64,
                });
                valid_file_patches.push(fp);
            }
            Err(e) => {
                refused.push(BootIssue::error(
                    fp.codes
                        .first()
                        .map_or("BOOT_REPAIR_REFUSED", String::as_str),
                    fp.os,
                    format!("partition:{}:{}", fp.partition, fp.path),
                    format!("Refused to write {}: {e}", fp.path),
                    false,
                ));
            }
        }
    }

    let mut pre_check = analysis.report;
    pre_check.mode = mode.as_str().to_owned();
    warnings.extend(pre_check.warnings.iter().cloned());

    let mut backup_path_out: Option<String> = None;
    let mut shadow_overlay_out: Option<String> = None;
    let mut bytes_written = 0u64;
    let mut applied = false;
    let mut post_check: Option<BootReport> = None;
    let mut out_image_str: Option<String> = None;

    let has_work = !analysis.sector_patches.is_empty() || !valid_file_patches.is_empty();

    match mode {
        RepairMode::DryRun => {}
        RepairMode::ShadowOverlay => {
            let ov_path = args
                .shadow_overlay
                .as_deref()
                .ok_or_else(|| Error::Usage("missing --shadow-overlay path".into()))?;
            let abs_out = crate::overlay::guard_overlay_output(&src, ov_path)?;
            if has_work {
                let writer = std::rc::Rc::new(std::cell::RefCell::new(
                    crate::overlay::OverlayWriter::open_source(&src.path, "boot_repair")?,
                ));
                for sp in &analysis.sector_patches {
                    writer.borrow_mut().write_at(sp.offset, &sp.bytes)?;
                    bytes_written = bytes_written.saturating_add(sp.bytes.len() as u64);
                }
                crate::overlay::with_active_overlay(writer.clone(), || {
                    for fp in &valid_file_patches {
                        crate::fs_write::put_bytes_on_slice(
                            &src.path,
                            fp.part_start,
                            fp.part_len,
                            &fp.path,
                            &fp.new_bytes,
                            true,
                            true,
                        )?;
                        bytes_written = bytes_written.saturating_add(fp.new_bytes.len() as u64);
                    }
                    Ok(())
                })?;
                let stats = writer.borrow().finish(&abs_out)?;
                shadow_overlay_out = Some(stats.path);
                let (_, post_reader) = Selection::open_all_remote_with_overlay(
                    &args.source,
                    &[],
                    None,
                    Some(abs_out.as_path()),
                )?;
                let mut pc = analyze(&args.source, Some(abs_out.as_path()), &post_reader)?.report;
                pc.mode = mode.as_str().to_owned();
                post_check = Some(pc);
            }
        }
        RepairMode::OutImage => {
            let out_path = args
                .out_image
                .as_deref()
                .ok_or_else(|| Error::Usage("missing --out-image path".into()))?;
            let abs_out = std::path::absolute(out_path)?;
            let parent = abs_out
                .parent()
                .ok_or_else(|| Error::Output("missing parent directory for --out-image".into()))?;

            if let Some(ref bpath) = args.backup {
                save_boot_backup(
                    &src.path,
                    total_len,
                    sector_size,
                    &extra_backup_ranges,
                    bpath,
                )?;
                backup_path_out = Some(bpath.display().to_string());
            }

            let mut ro_src = File::open(&src.path)?;
            let mut temp = tempfile::NamedTempFile::new_in(parent)?;
            let mut buf = vec![0u8; COPY_CHUNK];
            let mut copied = 0u64;
            loop {
                let n = ro_src.read(&mut buf)?;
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
            temp.as_file_mut().sync_all()?;
            let temp_path = temp.path().to_path_buf();
            if has_work {
                bytes_written = apply_patches(
                    &temp_path,
                    false,
                    &analysis.sector_patches,
                    &valid_file_patches,
                )?;
                applied = true;
            }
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
            out_image_str = Some(out_path.display().to_string());
            let mut pc = check_boot(out_path)?;
            pc.mode = mode.as_str().to_owned();
            post_check = Some(pc);
        }
        RepairMode::InPlace => {
            let meta = fs::symlink_metadata(&src.path)?;
            let is_block = is_block_device(&meta);
            if has_work {
                src.recheck()?;
                if !args.no_backup {
                    let bpath = args
                        .backup
                        .clone()
                        .unwrap_or_else(|| backup::default_path(&src.path, is_block));
                    save_boot_backup(
                        &src.path,
                        total_len,
                        sector_size,
                        &extra_backup_ranges,
                        &bpath,
                    )?;
                    backup_path_out = Some(bpath.display().to_string());
                }
                bytes_written = apply_patches(
                    &src.path,
                    is_block,
                    &analysis.sector_patches,
                    &valid_file_patches,
                )?;
                applied = true;
            }
            let mut pc = check_boot(&args.source)?;
            pc.mode = mode.as_str().to_owned();
            post_check = Some(pc);
        }
    }

    let ok = post_check.as_ref().map_or(pre_check.ok, |pc| pc.ok);
    let outcome = BootRepairOutcome {
        ok,
        plan: BootRepairPlan {
            mode: mode.as_str().to_owned(),
            applied,
            source: args.source.display().to_string(),
            out_image: out_image_str,
            shadow_overlay: shadow_overlay_out,
            backup_path: backup_path_out,
            actions,
            refused,
            bytes_written,
            kernel_notified: false,
            notice: DISK_ONLY_NOTICE.into(),
        },
        pre_check,
        post_check,
        warnings,
    };

    if args.json || output.agent {
        return output.report(&outcome);
    }

    let mut out = io::stdout().lock();
    writeln!(
        out,
        "boot repair ({}, applied={}): ok={} actions={} refused={} bytes_written={} kernel_notified={}",
        outcome.plan.mode,
        outcome.plan.applied,
        outcome.ok,
        outcome.plan.actions.len(),
        outcome.plan.refused.len(),
        outcome.plan.bytes_written,
        outcome.plan.kernel_notified
    )?;
    if let Some(ref b) = outcome.plan.backup_path {
        writeln!(out, "  backup saved: {b}")?;
    }
    if let Some(ref o) = outcome.plan.out_image {
        writeln!(out, "  output image: {o}")?;
    }
    if let Some(ref ov) = outcome.plan.shadow_overlay {
        writeln!(out, "  shadow overlay: {ov}")?;
    }
    for act in &outcome.plan.actions {
        writeln!(
            out,
            "  [PLAN/APPLY] {} {} ({} B): {}",
            act.code, act.location, act.bytes, act.detail
        )?;
    }
    for r in &outcome.plan.refused {
        writeln!(out, "  [REFUSED] {} {}: {}", r.code, r.location, r.detail)?;
    }
    if outcome.plan.shadow_overlay.is_some() {
        writeln!(
            out,
            "Shadow overlay written. --source was not modified; preview with `necrofs boot check --source <SOURCE> --overlay <OVERLAY>`."
        )?;
    } else if outcome.plan.applied {
        writeln!(out, "{}", outcome.plan.notice)?;
    } else {
        writeln!(
            out,
            "Dry run: 0 bytes written. Pass --allow-write --i-understand-this-erases <SOURCE> or --out-image <COPY> to apply."
        )?;
    }
    Ok(())
}

/// Entry point for `necrofs boot check | repair`.
pub(crate) fn run(args: BootArgs, output: Output) -> Result<()> {
    match args.command {
        BootCmd::Check(c) => run_check(c, output),
        BootCmd::Repair(r) => run_repair(r, output),
    }
}
