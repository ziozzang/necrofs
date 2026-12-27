//! Safe, staging-first GPT/MBR partition table editor (`necrofs part ...` and TUI editor).
//!
//! All mutating operations construct an in-memory [`PartPlan`] first so both CLI `--dry-run`
//! and the interactive TUI preview exact before/after state before writing a single byte.
//!
//! Safety guarantees:
//! - Partition table writes go **strictly to disk/image sectors only** (plus `sync_all()`).
//!   The OS kernel is NEVER notified (no `BLKPG`, `BLKRRPART`, or `IOCTL_DISK_UPDATE_PROPERTIES`).
//! - CLI mutating subcommands default to `--dry-run` (0 bytes written).
//! - Actual CLI writes require BOTH `--allow-write` AND `--i-understand-this-erases <EXACT_SOURCE>`.
//! - `--agent` mode unconditionally refuses every partition write (`HUMAN_REQUIRED`, exit 22).
//! - Read-only virtual disk containers (`.vhd`/`.vhdx`/`.qcow`/`.qcow2`/`.vmdk`/`.vdi`/`.dmg`)
//!   are honestly refused with `READONLY_CONTAINER`.
//! - Running OS system/boot disks are refused with `SYSTEM_DISK` (exit 22).
//! - Mounted disks/partitions are refused with `LIVE_SOURCE` (exit 22).
//! - Automatic pre-write backup (`.nfpart`) is saved before modifying any sector (unless `--no-backup`).

pub use crate::api::part::{PartitionInfo, PartitionTable, PartitionTableInfo, list_partitions};

pub(crate) mod backup;
pub(crate) mod gpt;
pub(crate) mod mbr;
pub(crate) mod recover;

use crate::agent::Output;
use crate::error::{Error, Result};
use crate::safety::access::Access;
use crate::safety::guard::Source;
use crate::safety::platform::{Identify, Input, ReadOnlyInput};
use crate::safety::reader::BlockReader;
#[cfg(feature = "cli")]
use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// One MiB alignment default for new partitions.
pub(crate) const MIB: u64 = 1 << 20;

/// Clear user notice emitted after every partition table write (English).
pub(crate) const DISK_ONLY_NOTICE_EN: &str = "Partition table written to disk only. The OS kernel was not notified; re-plug the disk or run your OS partition reload tool (e.g. partprobe) if you want the OS to see the new layout.";

/// Notice emitted whenever a partition is grown.
pub(crate) const FS_RESIZE_NOTICE: &str = "Growing a partition only extends its table boundary; resizing the filesystem inside (e.g. resize2fs, ntfsresize) is a separate OS step.";

/// Partition table scheme choice for `init` / `recover`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "cli", derive(ValueEnum))]
#[serde(rename_all = "lowercase")]
pub(crate) enum Scheme {
    Gpt,
    Mbr,
}

impl Scheme {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Gpt => "gpt",
            Self::Mbr => "mbr",
        }
    }
}

/// One staged byte write to the target disk or raw image.
#[derive(Clone, Debug)]
pub(crate) struct SectorWrite {
    pub offset: u64,
    pub bytes: Vec<u8>,
    pub label: String,
}

/// Unified in-memory representation of a GPT or MBR partition entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PartEntry {
    pub number: u32,
    pub start_lba: u64,
    pub end_lba: u64,
    pub type_guid: [u8; 16],
    pub unique_guid: [u8; 16],
    pub mbr_type: u8,
    pub bootable: bool,
    pub attributes: u64,
    pub name: Option<String>,
}

impl PartEntry {
    pub(crate) fn sector_count(&self) -> u64 {
        self.end_lba
            .saturating_sub(self.start_lba)
            .saturating_add(1)
    }

    pub(crate) fn start_byte(&self, sector_size: u32) -> u64 {
        self.start_lba.saturating_mul(u64::from(sector_size))
    }

    pub(crate) fn len_bytes(&self, sector_size: u32) -> u64 {
        self.sector_count().saturating_mul(u64::from(sector_size))
    }

    pub(crate) fn type_display(&self, scheme: Option<Scheme>) -> String {
        match scheme {
            Some(Scheme::Gpt) => gpt::type_label(&self.type_guid),
            Some(Scheme::Mbr) => mbr::type_label(self.mbr_type),
            None => "-".into(),
        }
    }
}

/// Current or staged partition table state.
#[derive(Clone, Debug)]
pub(crate) enum PartTable {
    Empty { sector_size: u32, disk_size: u64 },
    Gpt(gpt::GptState),
    Mbr(mbr::MbrState),
}

impl PartTable {
    pub(crate) fn scheme(&self) -> Option<Scheme> {
        match self {
            Self::Empty { .. } => None,
            Self::Gpt(_) => Some(Scheme::Gpt),
            Self::Mbr(_) => Some(Scheme::Mbr),
        }
    }

    pub(crate) fn scheme_name(&self) -> &'static str {
        self.scheme().map_or("none", Scheme::as_str)
    }

    pub(crate) fn sector_size(&self) -> u32 {
        match self {
            Self::Empty { sector_size, .. } => *sector_size,
            Self::Gpt(g) => g.sector_size,
            Self::Mbr(m) => m.sector_size,
        }
    }

    pub(crate) fn disk_size(&self) -> u64 {
        match self {
            Self::Empty { disk_size, .. } => *disk_size,
            Self::Gpt(g) => g.disk_size,
            Self::Mbr(m) => m.disk_size,
        }
    }

    pub(crate) fn entries(&self) -> &[PartEntry] {
        match self {
            Self::Empty { .. } => &[],
            Self::Gpt(g) => &g.entries,
            Self::Mbr(m) => &m.entries,
        }
    }

    pub(crate) fn entries_mut(&mut self) -> Option<&mut Vec<PartEntry>> {
        match self {
            Self::Empty { .. } => None,
            Self::Gpt(g) => Some(&mut g.entries),
            Self::Mbr(m) => Some(&mut m.entries),
        }
    }

    pub(crate) fn usable_lba_range(&self) -> (u64, u64) {
        let sec = u64::from(self.sector_size().max(512));
        let total = self.disk_size() / sec;
        match self {
            Self::Empty { .. } => (1, total.saturating_sub(1)),
            Self::Gpt(g) => {
                let t_secs =
                    gpt::table_sectors(g.entry_count, g.entry_size, g.sector_size).unwrap_or(32);
                let first = 2 + t_secs;
                let last = total.saturating_sub(2 + t_secs);
                (first, last)
            }
            Self::Mbr(m) => (1, mbr::last_usable_lba(m.disk_size, m.sector_size)),
        }
    }

    pub(crate) fn extra_backup_ranges(&self) -> Vec<(u64, u64)> {
        match self {
            Self::Gpt(g) => g.extra_backup_ranges.clone(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn gpt_needs_repair(&self) -> bool {
        matches!(
            self,
            Self::Gpt(g)
                if !g.primary_ok
                    || !g.backup_ok
                    || !g.protective_mbr_ok
                    || g.copies_differ
                    || g.backup_lba_stale
        )
    }

    pub(crate) fn encode_writes(&self) -> Result<Vec<SectorWrite>> {
        match self {
            Self::Empty { .. } => Ok(Vec::new()),
            Self::Gpt(g) => gpt::encode_writes(g),
            Self::Mbr(m) => mbr::encode_writes(m),
        }
    }

    pub(crate) fn free_gaps(&self) -> Vec<FreeGap> {
        let sec = u64::from(self.sector_size().max(512));
        let (first, last) = self.usable_lba_range();
        if last < first {
            return Vec::new();
        }
        let mut occupied: Vec<(u64, u64)> = self
            .entries()
            .iter()
            .map(|e| (e.start_lba, e.end_lba))
            .collect();
        occupied.sort_unstable();
        let mut gaps = Vec::new();
        let mut cursor = first;
        for (s, e) in occupied {
            if s > cursor {
                let end = s - 1;
                if end >= cursor {
                    let count = end - cursor + 1;
                    gaps.push(FreeGap {
                        start_lba: cursor,
                        end_lba: end,
                        start_byte: cursor * sec,
                        len_bytes: count * sec,
                    });
                }
            }
            cursor = cursor.max(e.saturating_add(1));
        }
        if cursor <= last {
            let count = last - cursor + 1;
            gaps.push(FreeGap {
                start_lba: cursor,
                end_lba: last,
                start_byte: cursor * sec,
                len_bytes: count * sec,
            });
        }
        gaps
    }

    pub(crate) fn max_contiguous_end_lba(&self, number: u32) -> Result<u64> {
        let (_, last_usable) = self.usable_lba_range();
        let target = self
            .entries()
            .iter()
            .find(|e| e.number == number)
            .ok_or_else(|| Error::Usage(format!("partition {number} does not exist")))?;
        let next_start = self
            .entries()
            .iter()
            .filter(|e| e.number != number && e.start_lba > target.end_lba)
            .map(|e| e.start_lba)
            .min();
        Ok(match next_start {
            Some(ns) => ns.saturating_sub(1).min(last_usable),
            None => last_usable,
        })
    }

    fn next_free_number(&self) -> Result<u32> {
        let used: std::collections::BTreeSet<u32> =
            self.entries().iter().map(|e| e.number).collect();
        let limit = match self {
            Self::Gpt(g) => g.entry_count,
            Self::Mbr(_) => mbr::MAX_PRIMARY as u32,
            Self::Empty { .. } => {
                return Err(Error::Usage(
                    "disk has no partition table; run `part init --scheme gpt|mbr` first".into(),
                ));
            }
        };
        (1..=limit)
            .find(|n| !used.contains(n))
            .ok_or_else(|| Error::Invalid(format!("partition table is full (max {limit} entries)")))
    }
}

/// Unallocated contiguous region inside the usable LBA bounds.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct FreeGap {
    pub start_lba: u64,
    pub end_lba: u64,
    pub start_byte: u64,
    pub len_bytes: u64,
}

/// Diff category for staged operations (used by both CLI reports and TUI badges).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DiffKind {
    InitGpt,
    InitMbr,
    Add,
    Delete,
    Edit,
    Grow,
    Resize,
    Format,
    Repair,
    Recover,
}

/// Staged offline filesystem + partition boundary resize operation.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct PendingResize {
    pub partition: u32,
    pub offset: u64,
    pub current_len: u64,
    pub target_len: u64,
    pub old_end_lba: u64,
    pub new_end_lba: u64,
    pub plan: crate::part_resize::ResizePlan,
}

/// Staged offline partition filesystem format operation.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct PendingFormat {
    pub partition: u32,
    pub offset: u64,
    pub len_bytes: u64,
    pub fs: crate::part_format::FsType,
    pub label: Option<String>,
    pub plan: crate::part_format::FormatPlan,
}

/// One staged operation recorded in [`PartPlan`].
#[derive(Clone, Debug, Serialize)]
pub(crate) struct PlanOp {
    pub kind: DiffKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition: Option<u32>,
    pub summary: String,
}

/// Specification for adding a new partition.
#[derive(Clone, Debug)]
pub(crate) struct AddSpec {
    pub start_lba: Option<u64>,
    pub size_bytes: Option<u64>,
    pub type_spec: String,
    pub name: Option<String>,
    pub bootable: bool,
}

/// Specification for editing partition metadata without moving boundaries.
#[derive(Clone, Debug, Default)]
pub(crate) struct EditSpec {
    pub name: Option<String>,
    pub type_spec: Option<String>,
    pub bootable: Option<bool>,
}

/// Result returned after writing and syncing a partition table (disk-only).
#[derive(Clone, Debug, Serialize)]
pub(crate) struct ApplyResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    pub bytes_written: u64,
    pub sectors_written: usize,
    pub kernel_notified: bool,
    pub notice: String,
}

/// Staged snapshot used for undo.
type UndoFrame = (
    PartTable,
    Vec<PlanOp>,
    bool,
    Vec<(u64, u64)>,
    Vec<String>,
    Vec<PartEntry>,
    Vec<PendingResize>,
    Vec<PendingFormat>,
);

/// In-memory staged partition table plan shared by CLI `--dry-run` and the TUI editor.
#[derive(Clone, Debug)]
pub(crate) struct PartPlan {
    pub source_path: PathBuf,
    pub disk_size: u64,
    pub sector_size: u32,
    pub before: PartTable,
    pub after: PartTable,
    pub ops: Vec<PlanOp>,
    pub warnings: Vec<String>,
    pub require_whole_disk_unmounted: bool,
    pub touched_ranges: Vec<(u64, u64)>,
    /// Deleted partitions kept for display diff preview in TUI.
    pub deleted_entries: Vec<PartEntry>,
    /// Per-partition badge for rows in `after.entries()`.
    pub entry_badges: Vec<(u32, DiffKind)>,
    /// Staged offline filesystem + partition resizes.
    pub pending_resizes: Vec<PendingResize>,
    /// Staged offline partition filesystem formats.
    pub pending_formats: Vec<PendingFormat>,
    undo_stack: Vec<UndoFrame>,
}

impl PartPlan {
    /// Open `path` strictly read-only, refuse virtual disk containers, and load the current table.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        refuse_readonly_container(path)?;
        let src = Source::resolve(path)?;
        let reader = BlockReader::open_raw(&src.path, src.local_metadata()?)?;
        let disk_size = reader.length;
        let reported_sector = reader.sector_size();
        let read_at = |offset: u64, buf: &mut [u8]| reader.read_shared(offset, buf);
        let sizes: Vec<u32> = match reported_sector {
            4096 => vec![4096, 512],
            _ => vec![512, 4096],
        };
        let table = read_table(&read_at, disk_size, &sizes, reported_sector)?;
        let sector_size = table.sector_size();
        let mut warnings = Vec::new();
        if let PartTable::Gpt(g) = &table {
            if !g.primary_ok && g.backup_ok {
                warnings.push("GPT_PRIMARY_DAMAGED".into());
            } else if g.primary_ok && !g.backup_ok && !g.backup_lba_stale {
                warnings.push("GPT_BACKUP_DAMAGED".into());
            } else if !g.primary_ok && !g.backup_ok {
                warnings.push("PARTITION_TABLE_DAMAGED".into());
            }
            if g.copies_differ {
                warnings.push("GPT_COPIES_DIFFER".into());
            }
            if !g.protective_mbr_ok {
                warnings.push("GPT_WITHOUT_PROTECTIVE_MBR".into());
            }
        }
        Ok(Self {
            source_path: src.path,
            disk_size,
            sector_size,
            before: table.clone(),
            after: table,
            ops: Vec::new(),
            warnings,
            require_whole_disk_unmounted: false,
            touched_ranges: Vec::new(),
            deleted_entries: Vec::new(),
            entry_badges: Vec::new(),
            pending_resizes: Vec::new(),
            pending_formats: Vec::new(),
            undo_stack: Vec::new(),
        })
    }

    fn push_undo(&mut self) {
        self.undo_stack.push((
            self.after.clone(),
            self.ops.clone(),
            self.require_whole_disk_unmounted,
            self.touched_ranges.clone(),
            self.warnings.clone(),
            self.deleted_entries.clone(),
            self.pending_resizes.clone(),
            self.pending_formats.clone(),
        ));
    }

    fn recompute_badges(&mut self) {
        let mut badges = Vec::new();
        for op in &self.ops {
            if let Some(n) = op.partition {
                badges.retain(|(num, _)| *num != n);
                if op.kind != DiffKind::Delete {
                    badges.push((n, op.kind));
                }
            }
        }
        self.entry_badges = badges;
    }

    pub(crate) fn badge_for(&self, number: u32) -> Option<DiffKind> {
        if let Some((_, k)) = self.entry_badges.iter().find(|(n, _)| *n == number) {
            return Some(*k);
        }
        if self.ops.iter().any(|op| op.kind == DiffKind::InitGpt) {
            return Some(DiffKind::InitGpt);
        }
        if self.ops.iter().any(|op| op.kind == DiffKind::InitMbr) {
            return Some(DiffKind::InitMbr);
        }
        None
    }

    pub(crate) fn pending(&self) -> usize {
        self.ops.len()
    }

    pub(crate) fn undo(&mut self) -> bool {
        if let Some((after, ops, whole, touched, warnings, deleted, resizes, formats)) =
            self.undo_stack.pop()
        {
            self.after = after;
            self.ops = ops;
            self.require_whole_disk_unmounted = whole;
            self.touched_ranges = touched;
            self.warnings = warnings;
            self.deleted_entries = deleted;
            self.pending_resizes = resizes;
            self.pending_formats = formats;
            self.recompute_badges();
            true
        } else {
            false
        }
    }

    pub(crate) fn discard_all(&mut self) {
        self.after = self.before.clone();
        self.ops.clear();
        self.require_whole_disk_unmounted = false;
        self.touched_ranges.clear();
        self.deleted_entries.clear();
        self.entry_badges.clear();
        self.pending_resizes.clear();
        self.pending_formats.clear();
        self.undo_stack.clear();
    }

    pub(crate) fn stage_init(&mut self, scheme: Scheme) -> Result<()> {
        self.push_undo();
        let next = match scheme {
            Scheme::Gpt => {
                let g = gpt::init(self.disk_size, self.sector_size)?;
                PartTable::Gpt(g)
            }
            Scheme::Mbr => {
                let src = Source::resolve(&self.source_path)?;
                let reader = BlockReader::open_raw(&src.path, src.local_metadata()?)?;
                let read_at = |offset: u64, buf: &mut [u8]| reader.read_shared(offset, buf);
                let m = mbr::init(&read_at, self.disk_size, self.sector_size)?;
                PartTable::Mbr(m)
            }
        };
        self.after = next;
        self.require_whole_disk_unmounted = true;
        self.deleted_entries.clear();
        self.pending_resizes.clear();
        self.pending_formats.clear();
        let kind = match scheme {
            Scheme::Gpt => DiffKind::InitGpt,
            Scheme::Mbr => DiffKind::InitMbr,
        };
        self.ops.push(PlanOp {
            kind,
            partition: None,
            summary: format!("Initialize fresh {} partition table", scheme.as_str()),
        });
        self.recompute_badges();
        Ok(())
    }

    pub(crate) fn stage_add(&mut self, spec: &AddSpec) -> Result<u32> {
        let scheme = self.after.scheme().ok_or_else(|| {
            Error::Usage("disk has no partition table; initialize GPT or MBR first".into())
        })?;
        let sec = u64::from(self.after.sector_size());
        let align_lba = (MIB / sec).max(1);
        let (first_usable, last_usable) = self.after.usable_lba_range();
        let gaps = self.after.free_gaps();

        let (start_lba, end_lba) = if let Some(req_start) = spec.start_lba {
            if req_start < first_usable || req_start > last_usable {
                return Err(Error::Invalid(format!(
                    "start LBA {req_start} is outside usable range [{first_usable}..={last_usable}]"
                )));
            }
            let max_end = match self
                .after
                .entries()
                .iter()
                .filter(|e| e.start_lba > req_start)
                .map(|e| e.start_lba)
                .min()
            {
                Some(ns) => ns.saturating_sub(1).min(last_usable),
                None => last_usable,
            };
            let end = match spec.size_bytes {
                Some(bytes) => {
                    let count = bytes.div_ceil(sec).max(1);
                    req_start
                        .checked_add(count - 1)
                        .ok_or_else(|| Error::Invalid("partition end LBA overflow".into()))?
                }
                None => max_end,
            };
            if end > last_usable {
                return Err(Error::Invalid(format!(
                    "partition LBAs [{req_start}..={end}] exceed usable disk end (LBA {last_usable})"
                )));
            }
            // Refuse any overlap with existing entries.
            if let Some(conflict) = self
                .after
                .entries()
                .iter()
                .find(|e| req_start <= e.end_lba && e.start_lba <= end)
            {
                return Err(Error::Invalid(format!(
                    "new partition [{req_start}..={end}] overlaps existing partition {} [{}..={}]",
                    conflict.number, conflict.start_lba, conflict.end_lba
                )));
            }
            (req_start, end)
        } else {
            let need_sectors = spec.size_bytes.map(|b| b.div_ceil(sec).max(1));
            let picked = gaps.iter().find_map(|gap| {
                let aligned_start = gap.start_lba.next_multiple_of(align_lba);
                let start = if aligned_start <= gap.end_lba {
                    aligned_start
                } else {
                    gap.start_lba
                };
                let avail = gap.end_lba.checked_sub(start)?.checked_add(1)?;
                match need_sectors {
                    Some(want) if want <= avail => Some((start, start + want - 1)),
                    Some(_) => None,
                    None => Some((start, gap.end_lba)),
                }
            });
            picked.ok_or_else(|| {
                Error::Invalid("no contiguous free gap large enough for the new partition".into())
            })?
        };

        let number = self.after.next_free_number()?;
        let (type_guid, mbr_type, bootable, name) = match scheme {
            Scheme::Gpt => (
                gpt::parse_type_alias(&spec.type_spec)?,
                0,
                false,
                spec.name.clone().filter(|s| !s.is_empty()),
            ),
            Scheme::Mbr => {
                if spec.name.is_some() {
                    // Ignored gently on MBR rather than failing; record note?
                }
                (
                    [0; 16],
                    mbr::parse_type_alias(&spec.type_spec)?,
                    spec.bootable,
                    None,
                )
            }
        };

        let entry = PartEntry {
            number,
            start_lba,
            end_lba,
            type_guid,
            unique_guid: if scheme == Scheme::Gpt {
                gpt::random_v4_guid()
            } else {
                [0; 16]
            },
            mbr_type,
            bootable,
            attributes: 0,
            name,
        };

        self.push_undo();
        if let Some(entries) = self.after.entries_mut() {
            entries.push(entry.clone());
            entries.sort_by_key(|e| e.start_lba);
        }
        let len_b = entry.len_bytes(self.after.sector_size());
        self.ops.push(PlanOp {
            kind: DiffKind::Add,
            partition: Some(number),
            summary: format!(
                "Add partition {number} ({}, LBA {start_lba}..={end_lba}, {len_b} B)",
                entry.type_display(Some(scheme))
            ),
        });
        self.recompute_badges();
        Ok(number)
    }

    pub(crate) fn stage_delete(&mut self, number: u32) -> Result<()> {
        let sec = u64::from(self.after.sector_size());
        let idx = self
            .after
            .entries()
            .iter()
            .position(|e| e.number == number)
            .ok_or_else(|| Error::Usage(format!("partition {number} does not exist")))?;
        self.push_undo();
        let removed = self.after.entries_mut().unwrap().remove(idx);
        self.pending_formats.retain(|f| f.partition != number);
        self.pending_resizes.retain(|r| r.partition != number);
        let start_byte = removed.start_lba * sec;
        let len_bytes = removed.len_bytes(self.after.sector_size());
        self.touched_ranges.push((start_byte, len_bytes));
        self.deleted_entries.push(removed);
        self.ops.push(PlanOp {
            kind: DiffKind::Delete,
            partition: Some(number),
            summary: format!("Delete partition {number} entry (data bytes left intact)"),
        });
        self.recompute_badges();
        Ok(())
    }

    pub(crate) fn stage_edit(&mut self, number: u32, edit: &EditSpec) -> Result<()> {
        let scheme = self
            .after
            .scheme()
            .ok_or_else(|| Error::Usage("disk has no partition table".into()))?;
        let sec = u64::from(self.after.sector_size());
        let existing = self
            .after
            .entries()
            .iter()
            .find(|e| e.number == number)
            .cloned()
            .ok_or_else(|| Error::Usage(format!("partition {number} does not exist")))?;
        let mut updated = existing.clone();
        let mut changes = Vec::new();
        if let Some(name) = &edit.name {
            if scheme != Scheme::Gpt {
                return Err(Error::Usage(
                    "partition names are only supported on GPT tables".into(),
                ));
            }
            updated.name = (!name.is_empty()).then(|| name.clone());
            changes.push(format!("name='{}'", name));
        }
        if let Some(ts) = &edit.type_spec {
            match scheme {
                Scheme::Gpt => {
                    updated.type_guid = gpt::parse_type_alias(ts)?;
                    changes.push(format!("type={}", gpt::type_label(&updated.type_guid)));
                }
                Scheme::Mbr => {
                    updated.mbr_type = mbr::parse_type_alias(ts)?;
                    changes.push(format!("type={}", mbr::type_label(updated.mbr_type)));
                }
            }
        }
        if let Some(boot) = edit.bootable {
            if scheme != Scheme::Mbr {
                return Err(Error::Usage(
                    "bootable/active flag is only supported on MBR tables".into(),
                ));
            }
            updated.bootable = boot;
            changes.push(format!("bootable={boot}"));
        }
        if changes.is_empty() {
            return Err(Error::Usage(
                "specify at least one of --name, --type, or --bootable".into(),
            ));
        }
        self.push_undo();
        if let Some(entries) = self.after.entries_mut()
            && let Some(slot) = entries.iter_mut().find(|e| e.number == number)
        {
            *slot = updated;
        }
        self.touched_ranges.push((
            existing.start_lba * sec,
            existing.len_bytes(self.after.sector_size()),
        ));
        self.ops.push(PlanOp {
            kind: DiffKind::Edit,
            partition: Some(number),
            summary: format!("Edit partition {number}: {}", changes.join(", ")),
        });
        self.recompute_badges();
        Ok(())
    }

    pub(crate) fn stage_grow(
        &mut self,
        number: u32,
        target_size_bytes: Option<u64>,
        max: bool,
    ) -> Result<()> {
        if !max && target_size_bytes.is_none() {
            return Err(Error::Usage("specify either --size BYTES or --max".into()));
        }
        let sec = u64::from(self.after.sector_size());
        let max_end_lba = self.after.max_contiguous_end_lba(number)?;
        let existing = self
            .after
            .entries()
            .iter()
            .find(|e| e.number == number)
            .cloned()
            .ok_or_else(|| Error::Usage(format!("partition {number} does not exist")))?;
        let new_end_lba = if max {
            max_end_lba
        } else {
            let bytes = target_size_bytes.unwrap();
            let count = bytes.div_ceil(sec).max(1);
            existing
                .start_lba
                .checked_add(count - 1)
                .ok_or_else(|| Error::Invalid("grown partition end LBA overflow".into()))?
        };
        if new_end_lba < existing.end_lba {
            return Err(Error::Invalid(format!(
                "refusing to shrink partition {number}: requested end LBA {new_end_lba} is smaller than current end LBA {}",
                existing.end_lba
            )));
        }
        if new_end_lba > max_end_lba {
            let max_bytes = (max_end_lba - existing.start_lba + 1) * sec;
            return Err(Error::Invalid(format!(
                "cannot grow partition {number} past contiguous trailing free space (max end LBA {max_end_lba}, max size {max_bytes} B)"
            )));
        }
        if new_end_lba == existing.end_lba {
            return Err(Error::Invalid(format!(
                "partition {number} already fills the requested boundary (no trailing free space)"
            )));
        }
        self.push_undo();
        if let Some(entries) = self.after.entries_mut()
            && let Some(slot) = entries.iter_mut().find(|e| e.number == number)
        {
            slot.end_lba = new_end_lba;
        }
        self.touched_ranges.push((
            existing.start_lba * sec,
            existing.len_bytes(self.after.sector_size()),
        ));
        self.warnings.push(FS_RESIZE_NOTICE.into());
        let old_b = existing.len_bytes(self.after.sector_size());
        let new_b = (new_end_lba - existing.start_lba + 1) * sec;
        self.ops.push(PlanOp {
            kind: DiffKind::Grow,
            partition: Some(number),
            summary: format!(
                "Grow partition {number}: {old_b} B -> {new_b} B (LBA {}..={new_end_lba})",
                existing.start_lba
            ),
        });
        self.recompute_badges();
        Ok(())
    }

    /// Inspect partition `number`'s filesystem bounds read-only (`min_bytes`, `max_bytes`, etc.).
    pub(crate) fn probe_resize(
        &self,
        number: u32,
    ) -> Result<(crate::part_resize::ResizePlan, u64)> {
        let sec = u64::from(self.after.sector_size());
        let entry = self
            .after
            .entries()
            .iter()
            .find(|e| e.number == number)
            .ok_or_else(|| Error::Usage(format!("partition {number} does not exist")))?;
        let max_end_lba = self.after.max_contiguous_end_lba(number)?;
        let max_part_bytes = (max_end_lba - entry.start_lba + 1) * sec;
        let offset = entry.start_byte(self.after.sector_size());
        let current_len = entry.len_bytes(self.after.sector_size());
        let probe = crate::part_resize::plan_resize_internal(
            &self.source_path,
            offset,
            current_len,
            current_len,
        )?;
        Ok((probe, max_part_bytes))
    }

    /// Stage an offline filesystem + partition boundary resize (`BYTES|KiB|MiB|GiB|TiB|min|max`).
    pub(crate) fn stage_resize(&mut self, number: u32, size_spec: &str) -> Result<PendingResize> {
        let _ = self
            .after
            .scheme()
            .ok_or_else(|| Error::Usage("disk has no partition table".into()))?;
        if self.pending_resizes.iter().any(|r| r.partition == number) {
            return Err(Error::Invalid(format!(
                "partition {number} already has a staged resize; undo it before staging another"
            )));
        }
        if self.pending_formats.iter().any(|f| f.partition == number) {
            return Err(Error::Invalid(format!(
                "partition {number} has a staged format; undo it before resizing"
            )));
        }
        let sec = u64::from(self.after.sector_size());
        let entry = self
            .after
            .entries()
            .iter()
            .find(|e| e.number == number)
            .cloned()
            .ok_or_else(|| Error::Usage(format!("partition {number} does not exist")))?;
        // Ensure on-disk partition geometry matches `self.before` so filesystem bytes align.
        let before_entry = self
            .before
            .entries()
            .iter()
            .find(|e| e.number == number)
            .ok_or_else(|| {
                Error::Invalid(format!(
                    "partition {number} does not exist on disk yet; write staged table changes before resizing"
                ))
            })?;
        if before_entry.start_lba != entry.start_lba || before_entry.end_lba != entry.end_lba {
            return Err(Error::Invalid(format!(
                "partition {number} boundary has already been modified in staging; undo or write it before resizing the filesystem"
            )));
        }

        let offset = entry.start_byte(self.after.sector_size());
        let current_len = entry.len_bytes(self.after.sector_size());
        let max_end_lba = self.after.max_contiguous_end_lba(number)?;
        let max_part_bytes = (max_end_lba - entry.start_lba + 1) * sec;
        let trimmed = size_spec.trim();
        let mut extra_warnings = Vec::new();

        let target_len = if trimmed.eq_ignore_ascii_case("min") {
            let probe = crate::part_resize::plan_resize_internal(
                &self.source_path,
                offset,
                current_len,
                current_len,
            )?;
            let aligned = probe.min_bytes.next_multiple_of(sec);
            if aligned == 0 {
                return Err(Error::Output(
                    "INSUFFICIENT_SPACE: minimum filesystem size could not be determined".into(),
                ));
            }
            if aligned > current_len {
                current_len
            } else {
                aligned
            }
        } else if trimmed.eq_ignore_ascii_case("max") {
            let probe = crate::part_resize::plan_resize_internal(
                &self.source_path,
                offset,
                current_len,
                current_len,
            )?;
            let cap = match probe.max_bytes {
                Some(fs_max) if fs_max < max_part_bytes => {
                    extra_warnings.push(format!(
                        "Filesystem limit ({fs_max} B) caps grow below contiguous free space ({max_part_bytes} B)."
                    ));
                    fs_max
                }
                _ => max_part_bytes,
            };
            let aligned = (cap / sec) * sec;
            aligned.max(current_len)
        } else {
            let requested = parse_bytes(trimmed).map_err(Error::Usage)?;
            requested.next_multiple_of(sec)
        };

        if target_len > max_part_bytes {
            return Err(Error::Output(format!(
                "OVERLAPPING_PARTITION: target size {target_len} B for partition {number} exceeds contiguous space up to next partition or usable disk end (max end LBA {max_end_lba}, max size {max_part_bytes} B)"
            )));
        }

        let mut fs_plan = crate::part_resize::plan_resize_internal(
            &self.source_path,
            offset,
            current_len,
            target_len,
        )?;
        if fs_plan.target_bytes > target_len {
            let bumped = fs_plan.target_bytes.next_multiple_of(sec);
            if bumped > max_part_bytes {
                return Err(Error::Output(format!(
                    "OVERLAPPING_PARTITION: filesystem requires {bumped} B which exceeds contiguous space ({max_part_bytes} B)"
                )));
            }
        }
        let new_sectors = (target_len / sec).max(1);
        let new_end_lba = entry
            .start_lba
            .checked_add(new_sectors - 1)
            .ok_or_else(|| Error::Invalid("resized partition end LBA overflow".into()))?;
        if new_end_lba > max_end_lba {
            return Err(Error::Output(format!(
                "OVERLAPPING_PARTITION: target end LBA {new_end_lba} exceeds max contiguous end LBA {max_end_lba}"
            )));
        }

        fs_plan.warnings.extend(extra_warnings);

        let pending = PendingResize {
            partition: number,
            offset,
            current_len,
            target_len,
            old_end_lba: entry.end_lba,
            new_end_lba,
            plan: fs_plan.clone(),
        };

        self.push_undo();
        if let Some(entries) = self.after.entries_mut()
            && let Some(slot) = entries.iter_mut().find(|e| e.number == number)
        {
            slot.end_lba = new_end_lba;
        }
        self.touched_ranges.push((offset, current_len));
        for w in &fs_plan.warnings {
            if !self.warnings.contains(w) {
                self.warnings.push(w.clone());
            }
        }
        let summary = format!(
            "Resize partition {number} ({}, {}): {current_len} B -> {target_len} B (relocated {} units, {} inodes)",
            fs_plan.filesystem,
            fs_plan.direction,
            fs_plan.relocated_units,
            fs_plan.relocated_inodes
        );
        self.ops.push(PlanOp {
            kind: DiffKind::Resize,
            partition: Some(number),
            summary,
        });
        self.pending_resizes.push(pending.clone());
        self.recompute_badges();
        Ok(pending)
    }

    /// Stage formatting partition `number` as `fs` (and update its GPT/MBR type to match).
    ///
    /// Unlike `stage_resize`, this works on newly staged partitions that do not exist on disk yet.
    pub(crate) fn stage_format(
        &mut self,
        number: u32,
        fs: crate::part_format::FsType,
        label: Option<&str>,
    ) -> Result<PendingFormat> {
        let scheme = self
            .after
            .scheme()
            .ok_or_else(|| Error::Usage("disk has no partition table".into()))?;
        if self.pending_resizes.iter().any(|r| r.partition == number) {
            return Err(Error::Invalid(format!(
                "partition {number} has a staged resize; undo it before formatting"
            )));
        }
        if self.pending_formats.iter().any(|f| f.partition == number) {
            return Err(Error::Invalid(format!(
                "partition {number} already has a staged format; undo it before staging another"
            )));
        }
        let sec = self.after.sector_size();
        let entry = self
            .after
            .entries()
            .iter()
            .find(|e| e.number == number)
            .cloned()
            .ok_or_else(|| Error::Usage(format!("partition {number} does not exist")))?;
        let offset = entry.start_byte(sec);
        let len_bytes = entry.len_bytes(sec);
        let clean_label = label.map(str::trim).filter(|s| !s.is_empty());
        let fs_plan = crate::part_format::plan_format(fs, sec, len_bytes, clean_label)?;
        let pending = PendingFormat {
            partition: number,
            offset,
            len_bytes,
            fs,
            label: fs_plan.volume_label.clone(),
            plan: fs_plan,
        };
        let (new_guid, new_mbr_type) = match scheme {
            Scheme::Gpt => (Some(gpt::parse_type_alias(fs.gpt_type_alias())?), None),
            Scheme::Mbr => (None, Some(mbr::parse_type_alias(fs.mbr_type_alias())?)),
        };

        self.push_undo();
        if let Some(entries) = self.after.entries_mut()
            && let Some(slot) = entries.iter_mut().find(|e| e.number == number)
        {
            if let Some(g) = new_guid {
                slot.type_guid = g;
            }
            if let Some(m) = new_mbr_type {
                slot.mbr_type = m;
            }
        }
        self.touched_ranges.push((offset, len_bytes));
        let label_note = pending
            .label
            .as_deref()
            .map_or(String::new(), |lbl| format!(", label='{lbl}'"));
        self.ops.push(PlanOp {
            kind: DiffKind::Format,
            partition: Some(number),
            summary: format!(
                "Format partition {number} as {} ({len_bytes} B, {} {} B{label_note})",
                fs.display_name(),
                pending.plan.unit_kind,
                pending.plan.unit_size
            ),
        });
        self.pending_formats.push(pending.clone());
        self.recompute_badges();
        Ok(pending)
    }

    pub(crate) fn stage_repair(&mut self) -> Result<Vec<String>> {
        let PartTable::Gpt(g) = &self.after else {
            return Err(Error::Invalid(
                "table repair applies to GPT tables; if the table is missing or zeroed, run `necrofs part recover`".into(),
            ));
        };
        let (repaired, actions) = gpt::repair(g)?;
        self.push_undo();
        self.after = PartTable::Gpt(repaired);
        self.require_whole_disk_unmounted = true;
        self.ops.push(PlanOp {
            kind: DiffKind::Repair,
            partition: None,
            summary: actions.join(" "),
        });
        self.recompute_badges();
        Ok(actions)
    }

    pub(crate) fn scan_recoverable(&self) -> Result<Vec<recover::RecoveredFs>> {
        let src = Source::resolve(&self.source_path)?;
        let reader = BlockReader::open_raw(&src.path, src.local_metadata()?)?;
        let read_at = |offset: u64, buf: &mut [u8]| reader.read_shared(offset, buf);
        let gaps: Vec<(u64, u64)> = self
            .after
            .free_gaps()
            .into_iter()
            .map(|g| (g.start_byte, g.start_byte.saturating_add(g.len_bytes)))
            .collect();
        Ok(recover::scan_gaps(
            &read_at,
            self.disk_size,
            self.sector_size,
            &gaps,
        ))
    }

    pub(crate) fn stage_recover(
        &mut self,
        scheme: Option<Scheme>,
        candidates: &[recover::RecoveredFs],
    ) -> Result<usize> {
        if candidates.is_empty() {
            return Err(Error::Invalid(
                "no recoverable filesystems found in unallocated regions".into(),
            ));
        }
        self.push_undo();
        if self.after.scheme().is_none() {
            let target_scheme = scheme.unwrap_or(Scheme::Gpt);
            let next = match target_scheme {
                Scheme::Gpt => PartTable::Gpt(gpt::init(self.disk_size, self.sector_size)?),
                Scheme::Mbr => {
                    let src = Source::resolve(&self.source_path)?;
                    let reader = BlockReader::open_raw(&src.path, src.local_metadata()?)?;
                    let read_at = |offset: u64, buf: &mut [u8]| reader.read_shared(offset, buf);
                    PartTable::Mbr(mbr::init(&read_at, self.disk_size, self.sector_size)?)
                }
            };
            self.after = next;
        }
        let target_scheme = self.after.scheme().unwrap();
        let sec = u64::from(self.after.sector_size());
        let (first_usable, last_usable) = self.after.usable_lba_range();
        let mut added = 0usize;
        for c in candidates {
            let start_lba = c.start_byte / sec;
            let count = c.len_bytes.div_ceil(sec).max(1);
            let end_lba = start_lba.saturating_add(count - 1);
            if start_lba < first_usable || end_lba > last_usable {
                continue;
            }
            let overlaps = self
                .after
                .entries()
                .iter()
                .any(|e| start_lba <= e.end_lba && e.start_lba <= end_lba);
            if overlaps {
                continue;
            }
            let Ok(number) = self.after.next_free_number() else {
                break;
            };
            let entry = match target_scheme {
                Scheme::Gpt => PartEntry {
                    number,
                    start_lba,
                    end_lba,
                    type_guid: gpt::parse_type_alias(c.type_alias)?,
                    unique_guid: gpt::random_v4_guid(),
                    mbr_type: 0,
                    bootable: false,
                    attributes: 0,
                    name: c.label.clone(),
                },
                Scheme::Mbr => PartEntry {
                    number,
                    start_lba,
                    end_lba,
                    type_guid: [0; 16],
                    unique_guid: [0; 16],
                    mbr_type: mbr::parse_type_alias(c.type_alias)?,
                    bootable: false,
                    attributes: 0,
                    name: None,
                },
            };
            if let Some(entries) = self.after.entries_mut() {
                entries.push(entry);
                entries.sort_by_key(|e| e.start_lba);
            }
            self.ops.push(PlanOp {
                kind: DiffKind::Recover,
                partition: Some(number),
                summary: format!(
                    "Recover {} partition {number} (LBA {start_lba}..={end_lba}, {} B{})",
                    c.filesystem,
                    c.len_bytes,
                    c.label
                        .as_deref()
                        .map_or(String::new(), |l| format!(", label='{l}'"))
                ),
            });
            added += 1;
        }
        if added == 0 {
            self.undo();
            return Err(Error::Invalid(
                "found filesystems could not fit within usable non-overlapping table bounds".into(),
            ));
        }
        self.require_whole_disk_unmounted = true;
        self.recompute_badges();
        Ok(added)
    }

    pub(crate) fn planned_writes(&self) -> Result<Vec<SectorWrite>> {
        self.after.encode_writes()
    }

    /// Run all write-safety checks WITHOUT opening the disk read-write.
    /// Used by TUI before showing the typed confirmation modal, and by CLI before writing.
    pub(crate) fn check_write_safety(&self) -> Result<(Source, bool)> {
        refuse_readonly_container(&self.source_path)?;
        let meta = fs::symlink_metadata(&self.source_path)?;
        if meta.file_type().is_symlink() {
            return Err(Error::Output(format!(
                "refusing to edit symlink target {}",
                self.source_path.display()
            )));
        }
        let is_block = is_block_device(&meta);
        if is_block {
            refuse_system_disk(&self.source_path)?;
        }
        let src = Source::resolve(&self.source_path)?;
        if self.require_whole_disk_unmounted {
            if src.mounted() || src.access()? != Access::Unmounted {
                return Err(Error::Live(format!(
                    "refusing to modify partition table of {} while a partition on it is mounted. Unmount all partitions first.",
                    src.path.display()
                )));
            }
        } else {
            // Check every touched partition range individually so sibling partitions don't block
            // single-partition delete/edit/grow when they are unmounted.
            if self.touched_ranges.is_empty() {
                if src.mounted() || src.access()? != Access::Unmounted {
                    return Err(Error::Live(format!(
                        "refusing to modify partition table of {} while it is mounted. Unmount it first.",
                        src.path.display()
                    )));
                }
            } else {
                for &(start, len) in &self.touched_ranges {
                    if len == 0 {
                        continue;
                    }
                    let mut psrc = Source::resolve(&self.source_path)?;
                    psrc.select(start, len)?;
                    if psrc.mounted() || psrc.access()? != Access::Unmounted {
                        return Err(Error::Live(format!(
                            "refusing to modify partition at byte {start} ({len} B) on {} while that partition is mounted. Unmount it first.",
                            src.path.display()
                        )));
                    }
                }
            }
        }
        Ok((src, is_block))
    }

    fn has_table_change(&self) -> bool {
        self.ops.iter().any(|op| op.kind != DiffKind::Resize)
            || self
                .pending_resizes
                .iter()
                .any(|r| r.new_end_lba != r.old_end_lba)
    }

    fn has_effective_resize(&self) -> bool {
        self.pending_resizes
            .iter()
            .any(|r| r.plan.direction != "noop")
    }

    fn has_effective_format(&self) -> bool {
        !self.pending_formats.is_empty()
    }

    /// Save automatic backup (unless `no_backup`), execute strict shrink -> table -> grow -> format
    /// order, and `sync_all()`.
    ///
    /// Never notifies the OS kernel (no `BLKPG`, `BLKRRPART`, or `IOCTL_DISK_UPDATE_PROPERTIES`).
    pub(crate) fn apply(
        &self,
        backup_override: Option<&Path>,
        no_backup: bool,
    ) -> Result<ApplyResult> {
        let table_changed = self.has_table_change();
        if !table_changed && !self.has_effective_resize() && !self.has_effective_format() {
            return Ok(ApplyResult {
                backup_path: None,
                bytes_written: 0,
                sectors_written: 0,
                kernel_notified: false,
                notice: DISK_ONLY_NOTICE_EN.into(),
            });
        }
        let writes = if table_changed {
            self.planned_writes()?
        } else {
            Vec::new()
        };
        let (src, is_block) = self.check_write_safety()?;
        validate_sector_writes(&writes, self.disk_size)?;

        // Save automatic pre-write .nfpart backup BEFORE modifying any sector or filesystem byte.
        let backup_path_used = save_prewrite_backup(
            &src,
            is_block,
            self.disk_size,
            self.sector_size,
            &self.before.extra_backup_ranges(),
            backup_override,
            no_backup,
        )?;

        // Re-check mount/identity state immediately before opening read-write.
        src.recheck()?;

        // Strict ordering:
        // 1. Shrink filesystems FIRST (relocate tail blocks/clusters/inodes + sync_all()).
        for r in self
            .pending_resizes
            .iter()
            .filter(|r| r.plan.direction == "shrink")
        {
            crate::part_resize::apply_resize(&src.path, r.offset, r.current_len, r.target_len)?;
        }

        // 2. Write GPT/MBR partition table sectors + sync_all().
        let bytes_written = write_sector_list(&src.path, is_block, &writes)?;

        // 3. Grow filesystems AFTER partition table end LBA is expanded and synced.
        for r in self
            .pending_resizes
            .iter()
            .filter(|r| r.plan.direction == "grow")
        {
            crate::part_resize::apply_resize(&src.path, r.offset, r.current_len, r.target_len)?;
        }

        // 4. Format staged partitions AFTER partition table (and updated type GUID/byte) is synced.
        for f in &self.pending_formats {
            crate::part_format::format_slice(
                &src.path,
                f.offset,
                f.len_bytes,
                f.fs,
                self.sector_size,
                f.label.as_deref(),
            )?;
        }

        Ok(ApplyResult {
            backup_path: backup_path_used.map(|p| p.to_string_lossy().into_owned()),
            bytes_written,
            sectors_written: writes.len(),
            kernel_notified: false,
            notice: DISK_ONLY_NOTICE_EN.into(),
        })
    }

    /// Copy `--source` strictly `O_RDONLY` to a new sibling temp file, execute strict
    /// shrink -> table -> grow order on the copy, `sync_all()`, and `persist_noclobber`.
    pub(crate) fn apply_out_image(
        &self,
        out_path: &Path,
        backup_override: Option<&Path>,
    ) -> Result<ApplyResult> {
        use std::io::Read;
        let table_changed = self.has_table_change();
        let writes = if table_changed {
            self.planned_writes()?
        } else {
            Vec::new()
        };
        validate_sector_writes(&writes, self.disk_size)?;
        let src = Source::resolve(&self.source_path)?;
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
        if avail < self.disk_size {
            return Err(Error::Output(format!(
                "insufficient space for --out-image: need {} bytes, only {avail} available",
                self.disk_size
            )));
        }

        let backup_path_used = if backup_override.is_some() {
            save_prewrite_backup(
                &src,
                false,
                self.disk_size,
                self.sector_size,
                &self.before.extra_backup_ranges(),
                backup_override,
                false,
            )?
        } else {
            None
        };

        // Open source strictly read-only and copy to a temp sibling in target directory.
        let mut reader = File::open(&src.path)?;
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        let mut buf = vec![0u8; MIB as usize];
        let mut copied = 0u64;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            temp.write_all(&buf[..n])?;
            copied = copied.saturating_add(n as u64);
        }
        if copied != self.disk_size {
            return Err(Error::Invalid(format!(
                "source length changed while copying ({copied} != {})",
                self.disk_size
            )));
        }
        temp.as_file_mut().sync_all()?;
        let temp_path = temp.path().to_path_buf();

        // Execute strict shrink -> table -> grow -> format order on the temporary copy only.
        for r in self
            .pending_resizes
            .iter()
            .filter(|r| r.plan.direction == "shrink")
        {
            crate::part_resize::apply_resize(&temp_path, r.offset, r.current_len, r.target_len)?;
        }
        let bytes_written = write_sector_list(&temp_path, false, &writes)?;
        for r in self
            .pending_resizes
            .iter()
            .filter(|r| r.plan.direction == "grow")
        {
            crate::part_resize::apply_resize(&temp_path, r.offset, r.current_len, r.target_len)?;
        }
        for f in &self.pending_formats {
            crate::part_format::format_slice(
                &temp_path,
                f.offset,
                f.len_bytes,
                f.fs,
                self.sector_size,
                f.label.as_deref(),
            )?;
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

        Ok(ApplyResult {
            backup_path: backup_path_used.map(|p| p.to_string_lossy().into_owned()),
            bytes_written,
            sectors_written: writes.len(),
            kernel_notified: false,
            notice: DISK_ONLY_NOTICE_EN.into(),
        })
    }

    /// Execute strict shrink -> table -> grow -> format ordering inside a disposable `NFOVL001`
    /// shadow overlay while keeping `--source` strictly `O_RDONLY` (0 bytes written to source).
    pub(crate) fn apply_shadow_overlay(
        &self,
        overlay_path: &Path,
        operation: &str,
    ) -> Result<(crate::overlay::OverlayWriteStats, usize)> {
        let table_changed = self.has_table_change();
        let writes = if table_changed {
            self.planned_writes()?
        } else {
            Vec::new()
        };
        validate_sector_writes(&writes, self.disk_size)?;
        let src = Source::resolve(&self.source_path)?;
        let abs_out = crate::overlay::guard_overlay_output(&src, overlay_path)?;

        let writer = std::rc::Rc::new(std::cell::RefCell::new(
            crate::overlay::OverlayWriter::open_source(&src.path, operation)?,
        ));
        crate::overlay::with_active_overlay(writer.clone(), || {
            for r in self
                .pending_resizes
                .iter()
                .filter(|r| r.plan.direction == "shrink")
            {
                crate::part_resize::apply_resize(&src.path, r.offset, r.current_len, r.target_len)?;
            }
            {
                let mut ov = writer.borrow_mut();
                for w in &writes {
                    ov.write_at(w.offset, &w.bytes)?;
                }
            }
            for r in self
                .pending_resizes
                .iter()
                .filter(|r| r.plan.direction == "grow")
            {
                crate::part_resize::apply_resize(&src.path, r.offset, r.current_len, r.target_len)?;
            }
            for f in &self.pending_formats {
                crate::part_format::format_slice(
                    &src.path,
                    f.offset,
                    f.len_bytes,
                    f.fs,
                    self.sector_size,
                    f.label.as_deref(),
                )?;
            }
            Ok(())
        })?;
        let stats = writer.borrow().finish(&abs_out)?;
        Ok((stats, writes.len()))
    }
}

fn validate_sector_writes(writes: &[SectorWrite], disk_size: u64) -> Result<()> {
    for w in writes {
        let end = w
            .offset
            .checked_add(w.bytes.len() as u64)
            .ok_or_else(|| Error::Invalid("partition table write offset overflow".into()))?;
        if end > disk_size {
            return Err(Error::Invalid(format!(
                "partition table write '{}' [{}, {end}) exceeds disk size {disk_size}",
                w.label, w.offset
            )));
        }
    }
    Ok(())
}

fn save_prewrite_backup(
    src: &Source,
    is_block: bool,
    disk_size: u64,
    sector_size: u32,
    extra_backup_ranges: &[(u64, u64)],
    backup_override: Option<&Path>,
    no_backup: bool,
) -> Result<Option<PathBuf>> {
    if no_backup {
        return Ok(None);
    }
    let path = match backup_override {
        Some(p) => p.to_path_buf(),
        None => backup::default_path(&src.path, is_block),
    };
    if !is_block
        && let Ok(canon_target) = fs::canonicalize(&src.path)
        && let Ok(abs_backup) = std::path::absolute(&path)
        && abs_backup == canon_target
    {
        return Err(Error::Output(
            "backup file path cannot be the same as the target disk/image".into(),
        ));
    }
    let reader = BlockReader::open_raw(&src.path, src.local_metadata()?)?;
    let read_at = |offset: u64, buf: &mut [u8]| reader.read_shared(offset, buf);
    backup::save(
        &read_at,
        &src.path,
        disk_size,
        sector_size,
        extra_backup_ranges,
        &path,
    )?;
    Ok(Some(path))
}

fn write_sector_list(target_path: &Path, is_block: bool, writes: &[SectorWrite]) -> Result<u64> {
    if writes.is_empty() {
        return Ok(0);
    }
    let mut file = open_rw_existing(target_path, is_block)?;
    let mut bytes_written = 0u64;
    for w in writes {
        file.seek(SeekFrom::Start(w.offset))?;
        file.write_all(&w.bytes)?;
        bytes_written = bytes_written.saturating_add(w.bytes.len() as u64);
    }
    file.sync_all()?;
    Ok(bytes_written)
}

/// Apply validated [`SectorWrite`]s strictly to the disk/image sectors only (plus `sync_all()`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_writes(
    src: &Source,
    is_block: bool,
    disk_size: u64,
    sector_size: u32,
    extra_backup_ranges: &[(u64, u64)],
    writes: &[SectorWrite],
    backup_override: Option<&Path>,
    no_backup: bool,
) -> Result<ApplyResult> {
    if writes.is_empty() {
        return Ok(ApplyResult {
            backup_path: None,
            bytes_written: 0,
            sectors_written: 0,
            kernel_notified: false,
            notice: DISK_ONLY_NOTICE_EN.into(),
        });
    }
    validate_sector_writes(writes, disk_size)?;
    let backup_path_used = save_prewrite_backup(
        src,
        is_block,
        disk_size,
        sector_size,
        extra_backup_ranges,
        backup_override,
        no_backup,
    )?;

    // Re-check mount/identity state immediately before opening read-write.
    src.recheck()?;
    let bytes_written = write_sector_list(&src.path, is_block, writes)?;

    Ok(ApplyResult {
        backup_path: backup_path_used.map(|p| p.to_string_lossy().into_owned()),
        bytes_written,
        sectors_written: writes.len(),
        kernel_notified: false,
        notice: DISK_ONLY_NOTICE_EN.into(),
    })
}

pub(crate) fn read_table(
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    disk_size: u64,
    sector_sizes: &[u32],
    reported_sector: u32,
) -> Result<PartTable> {
    if let Some((gpt_state, _damaged)) = gpt::read(read_at, disk_size, sector_sizes)? {
        return Ok(PartTable::Gpt(gpt_state));
    }
    let mbr_sector = if matches!(reported_sector, 512 | 4096) {
        reported_sector
    } else {
        512
    };
    if let Some(mbr_state) = mbr::read(read_at, disk_size, mbr_sector)? {
        return Ok(PartTable::Mbr(mbr_state));
    }
    Ok(PartTable::Empty {
        sector_size: mbr_sector,
        disk_size,
    })
}

/// Refuse virtual disk container formats (`.vhd`/`.vhdx`/`.qcow`/`.qcow2`/`.vmdk`/`.vdi`/`.dmg`).
/// Detected from magic bytes via `crate::disk::container::detect` (never by extension alone,
/// except to add a helpful `READONLY_CONTAINER` prefix when a corrupt container fails to parse).
pub(crate) fn refuse_readonly_container(path: &Path) -> Result<()> {
    if crate::disk::remote::is_remote_url(path) {
        return Err(Error::RemoteReadOnly(format!(
            "REMOTE_SOURCE_READONLY: {} is a remote HTTP/HTTPS source and cannot be edited in place",
            path.display()
        )));
    }
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Ok(());
    }
    let (file, raw_len) = Input::open(path, meta.identify(path)?.as_ref())?;
    if file.is_device() {
        return Ok(());
    }
    let backing = crate::safety::reader::Backing::Local(file);
    match crate::disk::container::detect(path, &backing, raw_len) {
        Ok(Some(c)) => Err(Error::Output(format!(
            "READONLY_CONTAINER: {} is a virtual disk or forensic container ({}), which necrofs opens read-only. Convert it to a raw .img file with `necrofs image create` before editing partitions.",
            path.display(),
            c.format()
        ))),
        Ok(None) => Ok(()),
        Err(e) if crate::disk::container::has_container_extension(path) => {
            Err(Error::Output(format!(
                "READONLY_CONTAINER: {} appears to be a virtual disk container that cannot be edited directly ({e}).",
                path.display()
            )))
        }
        Err(_) => Ok(()),
    }
}

fn open_rw_existing(path: &Path, is_block: bool) -> Result<File> {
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
            "cannot open {} for partition table writing: {e}",
            path.display()
        ))
    })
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

/// Refuse modifying the partition table of the running OS system/boot disk (`SYSTEM_DISK`, exit 22).
#[cfg(target_os = "linux")]
pub(crate) fn refuse_system_disk(target_path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(target_path)?;
    if !is_block_device(&meta) {
        return Ok(());
    }
    let target_rdev = meta.rdev();
    let target_disk = parent_disk_rdev(target_rdev);
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| Error::Live(format!("cannot check system mounts before write: {e}")))?;
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let mount_point = fields[4];
        if !matches!(
            mount_point,
            "/" | "/boot" | "/boot/efi" | "/usr" | "/var" | "/home"
        ) {
            continue;
        }
        if let Some((maj, min)) = fields[2].split_once(':')
            && let (Ok(maj), Ok(min)) = (maj.parse::<u32>(), min.parse::<u32>())
        {
            let dev = libc::makedev(maj, min);
            if dev == target_rdev || (target_disk.is_some() && parent_disk_rdev(dev) == target_disk)
            {
                return Err(Error::SystemDisk(format!(
                    "SYSTEM_DISK: target {} belongs to the running OS system disk hosting {mount_point}. Refusing to modify its partition table.",
                    target_path.display()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn parent_disk_rdev(dev: u64) -> Option<u64> {
    let link = PathBuf::from(format!(
        "/sys/dev/block/{}:{}",
        libc::major(dev),
        libc::minor(dev)
    ));
    let node = fs::canonicalize(link).ok()?;
    let disk = if node.join("partition").try_exists().ok()? {
        node.parent()?
    } else {
        node.as_path()
    };
    let text = fs::read_to_string(disk.join("dev")).ok()?;
    let (maj, min) = text.trim().split_once(':')?;
    Some(libc::makedev(maj.parse().ok()?, min.parse().ok()?))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn refuse_system_disk(_target_path: &Path) -> Result<()> {
    Ok(())
}

/// Parse a byte size string (`100MiB`, `2GiB`, `4096`) for CLI options.
fn parse_bytes(value: &str) -> std::result::Result<u64, String> {
    for (suffix, factor) in [
        ("TiB", 1u64 << 40),
        ("GiB", 1 << 30),
        ("MiB", 1 << 20),
        ("KiB", 1 << 10),
        ("B", 1),
        ("", 1),
    ] {
        if let Some(number) = value.strip_suffix(suffix)
            && !number.is_empty()
        {
            return number
                .parse::<u64>()
                .ok()
                .and_then(|n| n.checked_mul(factor))
                .filter(|&n| n > 0)
                .ok_or_else(|| {
                    "expected a positive byte count, optionally followed by KiB, MiB, GiB or TiB"
                        .into()
                });
        }
    }
    Err("invalid byte count".into())
}

/// Parse `--start` as either `lba:<N>`, `<N>s` (sectors), or bytes with optional KiB/MiB/GiB/TiB.
fn parse_start(value: &str, sector_size: u32) -> Result<u64> {
    let trimmed = value.trim();
    if let Some(lba_str) = trimmed
        .strip_prefix("lba:")
        .or_else(|| trimmed.strip_prefix("LBA:"))
    {
        return lba_str
            .parse::<u64>()
            .map_err(|_| Error::Usage(format!("invalid LBA value '{value}'")));
    }
    if let Some(sec_str) = trimmed
        .strip_suffix('s')
        .or_else(|| trimmed.strip_suffix('S'))
    {
        return sec_str
            .parse::<u64>()
            .map_err(|_| Error::Usage(format!("invalid sector start '{value}'")));
    }
    let bytes = parse_bytes(trimmed).map_err(Error::Usage)?;
    Ok(bytes / u64::from(sector_size.max(512)))
}

// ---------------------------------------------------------------------------
// CLI definitions & runner
// ---------------------------------------------------------------------------

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct PartArgs {
    #[cfg_attr(feature = "cli", command(subcommand))]
    pub command: PartCmd,
}

#[cfg_attr(feature = "cli", derive(Subcommand))]
pub(crate) enum PartCmd {
    /// Inspect the GPT/MBR partition table, header CRCs, detected filesystems, and free gaps (read-only).
    List(ListArgs),
    /// Initialize a fresh GPT or MBR partition table (dry-run by default; writes to disk only).
    Init(InitArgs),
    /// Add a new partition in a free gap (dry-run by default; 1 MiB aligned by default).
    Add(AddArgs),
    /// Remove a partition table entry without erasing partition data (dry-run by default).
    Delete(DeleteArgs),
    /// Change GPT name, partition type, or MBR bootable flag without moving data (dry-run by default).
    Edit(EditArgs),
    /// Extend a partition into contiguous trailing unallocated space (never shrinks; dry-run by default).
    Grow(GrowArgs),
    /// Resize both the filesystem inside a partition and its GPT/MBR boundary offline (dry-run by default).
    Resize(ResizeArgs),
    /// Format a partition cleanly as FAT16, FAT32, exFAT, Ext4, or NTFS (dry-run by default; disk-only).
    Format(FormatArgs),
    /// Repair a damaged Primary or Backup GPT, stale backup LBA, or missing Protective MBR (dry-run by default).
    Repair(CommonWriteArgs),
    /// Scan unallocated regions for filesystems (Ext, FAT/exFAT, NTFS, HFS+/HFSX, APFS) and propose/write entries.
    Recover(RecoverArgs),
    /// Save a verified `.nfpart` backup of the partition table sectors (read-only on source).
    Backup(BackupArgs),
    /// Restore exact partition table sectors from a verified `.nfpart` backup (dry-run by default).
    RestoreBackup(RestoreBackupArgs),
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct CommonWriteArgs {
    /// Unmounted raw disk or raw `.img` file (virtual disk containers are refused).
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Optional explicit backup file path (defaults to sibling `<target>.part-backup-<timestamp>.nfpart`).
    #[cfg_attr(feature = "cli", arg(long))]
    pub backup: Option<PathBuf>,
    /// Skip automatic pre-write `.nfpart` backup.
    #[cfg_attr(feature = "cli", arg(long))]
    pub no_backup: bool,
    /// Preview exact before/after table and sectors without writing any bytes (default).
    #[cfg_attr(feature = "cli", arg(long))]
    pub dry_run: bool,
    /// Keep --source strictly O_RDONLY and write all changes into a disposable NFOVL001 shadow overlay file.
    #[cfg_attr(feature = "cli", arg(long, value_name = "PATH"))]
    pub shadow_overlay: Option<PathBuf>,
    /// Human mode only: authorize writing partition table sectors to disk. Requires --i-understand-this-erases.
    #[cfg_attr(feature = "cli", arg(long, hide_short_help = true))]
    pub allow_write: bool,
    /// Human mode only: exact spelling of --source confirming the partition table write.
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "EXACT_SOURCE", hide_short_help = true)
    )]
    pub i_understand_this_erases: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct ListArgs {
    /// Raw disk or raw `.img` file to inspect read-only.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct InitArgs {
    #[cfg_attr(feature = "cli", command(flatten))]
    pub write: CommonWriteArgs,
    /// Partition table scheme to initialize.
    #[cfg_attr(feature = "cli", arg(long, value_enum))]
    pub scheme: Scheme,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct AddArgs {
    #[cfg_attr(feature = "cli", command(flatten))]
    pub write: CommonWriteArgs,
    /// Start offset as bytes (e.g. 1MiB), sectors (`2048s`), or `lba:2048`. Defaults to first aligned free gap.
    #[cfg_attr(feature = "cli", arg(long))]
    pub start: Option<String>,
    /// Size as bytes (e.g. 10MiB) or `max` to fill the gap. Defaults to filling the gap.
    #[cfg_attr(feature = "cli", arg(long))]
    pub size: Option<String>,
    /// Friendly type alias (linux, efi, swap, windows/msdata/ntfs/fat/fat16/fat32/exfat, apfs, hfs+) or raw GUID / MBR hex type.
    #[cfg_attr(feature = "cli", arg(long = "type", default_value = "linux"))]
    pub type_spec: String,
    /// Optional GPT partition name (ignored on MBR).
    #[cfg_attr(feature = "cli", arg(long))]
    pub name: Option<String>,
    /// Mark MBR partition active/bootable (MBR only).
    #[cfg_attr(feature = "cli", arg(long))]
    pub bootable: bool,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct DeleteArgs {
    #[cfg_attr(feature = "cli", command(flatten))]
    pub write: CommonWriteArgs,
    /// Partition number (1-based) to remove from the table.
    #[cfg_attr(feature = "cli", arg(long))]
    pub partition: u32,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct EditArgs {
    #[cfg_attr(feature = "cli", command(flatten))]
    pub write: CommonWriteArgs,
    /// Partition number (1-based) to edit.
    #[cfg_attr(feature = "cli", arg(long))]
    pub partition: u32,
    /// New GPT partition name (GPT only).
    #[cfg_attr(feature = "cli", arg(long))]
    pub name: Option<String>,
    /// New type alias, GPT GUID, or MBR hex byte.
    #[cfg_attr(feature = "cli", arg(long = "type"))]
    pub type_spec: Option<String>,
    /// Set MBR bootable/active flag (MBR only).
    #[cfg_attr(feature = "cli", arg(long))]
    pub bootable: Option<bool>,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct GrowArgs {
    #[cfg_attr(feature = "cli", command(flatten))]
    pub write: CommonWriteArgs,
    /// Partition number (1-based) to extend into trailing free space.
    #[cfg_attr(feature = "cli", arg(long))]
    pub partition: u32,
    /// Target total partition size (e.g. 20MiB). Never shrinks.
    #[cfg_attr(feature = "cli", arg(long, value_parser = parse_bytes, conflicts_with = "max"))]
    pub size: Option<u64>,
    /// Extend to fill all contiguous trailing unallocated space.
    #[cfg_attr(feature = "cli", arg(long))]
    pub max: bool,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct ResizeArgs {
    #[cfg_attr(feature = "cli", command(flatten))]
    pub write: CommonWriteArgs,
    /// Partition number (1-based) to resize offline together with its filesystem.
    #[cfg_attr(feature = "cli", arg(long))]
    pub partition: u32,
    /// Target partition size as BYTES, KiB/MiB/GiB/TiB (e.g. 16MiB), `min`, or `max`.
    #[cfg_attr(feature = "cli", arg(long))]
    pub size: String,
    /// Copy --source strictly read-only to a brand-new image file and resize the copy instead.
    #[cfg_attr(feature = "cli", arg(long, value_name = "NEW_FILE"))]
    pub out_image: Option<PathBuf>,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct FormatArgs {
    #[cfg_attr(feature = "cli", command(flatten))]
    pub write: CommonWriteArgs,
    /// Partition number (1-based) to format.
    #[cfg_attr(feature = "cli", arg(long))]
    pub partition: u32,
    /// Target filesystem type to create inside the partition.
    #[cfg_attr(feature = "cli", arg(long, value_enum))]
    pub fs: crate::part_format::FsType,
    /// Optional volume label (validated against the chosen filesystem's limits).
    #[cfg_attr(feature = "cli", arg(long, value_name = "NAME"))]
    pub label: Option<String>,
    /// Copy --source strictly read-only to a brand-new image file and format the copy instead.
    #[cfg_attr(feature = "cli", arg(long, value_name = "NEW_FILE"))]
    pub out_image: Option<PathBuf>,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct RecoverArgs {
    #[cfg_attr(feature = "cli", command(flatten))]
    pub write: CommonWriteArgs,
    /// Target table scheme when the existing table is missing/zeroed (defaults to gpt).
    #[cfg_attr(feature = "cli", arg(long, value_enum))]
    pub scheme: Option<Scheme>,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct BackupArgs {
    /// Raw disk or raw `.img` file to back up read-only.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Destination path for the `.nfpart` backup file (never overwrites an existing file).
    #[cfg_attr(feature = "cli", arg(long))]
    pub out: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct RestoreBackupArgs {
    /// Target raw disk or raw `.img` file to restore.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Path to a verified `.nfpart` backup file created by `necrofs part backup` or an automatic pre-write backup.
    #[cfg_attr(feature = "cli", arg(long))]
    pub backup: PathBuf,
    /// Preview sectors to restore without writing any bytes (default).
    #[cfg_attr(feature = "cli", arg(long))]
    pub dry_run: bool,
    /// Human mode only: authorize restoring sectors to disk. Requires --i-understand-this-erases.
    #[cfg_attr(feature = "cli", arg(long, hide_short_help = true))]
    pub allow_write: bool,
    /// Human mode only: exact spelling of --source confirming the restore.
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "EXACT_SOURCE", hide_short_help = true)
    )]
    pub i_understand_this_erases: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

fn resolve_write_mode(
    source: &Path,
    dry_run: bool,
    allow_write: bool,
    confirm: Option<&Path>,
    agent: bool,
) -> Result<bool> {
    if agent && (allow_write || confirm.is_some()) {
        return Err(Error::AgentOverride);
    }
    if dry_run {
        return Ok(false);
    }
    match (allow_write, confirm) {
        (false, None) => Ok(false),
        (true, None) | (false, Some(_)) => Err(Error::Live(
            "writing a partition table requires BOTH --allow-write and --i-understand-this-erases <EXACT_SOURCE>. Run without write flags for a --dry-run."
                .into(),
        )),
        (true, Some(given)) => {
            if given.as_os_str() != source.as_os_str() {
                return Err(Error::Live(format!(
                    "--i-understand-this-erases must match the exact spelling of --source ({})",
                    source.display()
                )));
            }
            Ok(true)
        }
    }
}

fn serialize_table(table: &PartTable, reader: Option<&BlockReader>) -> serde_json::Value {
    let sec = table.sector_size();
    let entries: Vec<serde_json::Value> = table
        .entries()
        .iter()
        .map(|e| {
            let start_b = e.start_byte(sec);
            let len_b = e.len_bytes(sec);
            let fs = reader.and_then(|r| detect_entry_fs(r, start_b, len_b));
            serde_json::json!({
                "number": e.number,
                "start_lba": e.start_lba,
                "end_lba": e.end_lba,
                "start_byte": start_b,
                "size_bytes": len_b,
                "type": e.type_display(table.scheme()),
                "type_guid": (table.scheme() == Some(Scheme::Gpt)).then(|| gpt::format_guid(&e.type_guid)),
                "mbr_type": (table.scheme() == Some(Scheme::Mbr)).then(|| format!("0x{:02X}", e.mbr_type)),
                "bootable": e.bootable,
                "name": e.name,
                "filesystem": fs,
            })
        })
        .collect();
    let gaps = table.free_gaps();
    let (primary_ok, backup_ok, protective_mbr_ok, copies_differ, backup_lba_stale, disk_guid) =
        match table {
            PartTable::Gpt(g) => (
                Some(g.primary_ok),
                Some(g.backup_ok),
                Some(g.protective_mbr_ok),
                Some(g.copies_differ),
                Some(g.backup_lba_stale),
                Some(gpt::format_guid(&g.disk_guid)),
            ),
            _ => (None, None, None, None, None, None),
        };
    serde_json::json!({
        "scheme": table.scheme_name(),
        "sector_size": sec,
        "disk_size": table.disk_size(),
        "disk_guid": disk_guid,
        "primary_ok": primary_ok,
        "backup_ok": backup_ok,
        "protective_mbr_ok": protective_mbr_ok,
        "copies_differ": copies_differ,
        "backup_lba_stale": backup_lba_stale,
        "partitions": entries,
        "free_gaps": gaps,
    })
}

fn detect_entry_fs(reader: &BlockReader, start: u64, len: u64) -> Option<String> {
    let head_len = len.min(8192) as usize;
    let mut head = vec![0u8; head_len];
    reader.read_shared(start, &mut head).ok()?;
    crate::part_resize::detect_fs_head(&head)
}

fn print_table(out: &mut impl Write, title: &str, table: &PartTable) -> io::Result<()> {
    let sec = table.sector_size();
    writeln!(
        out,
        "{title}: scheme={} sector_size={sec} disk_size={} B",
        table.scheme_name(),
        table.disk_size()
    )?;
    if let PartTable::Gpt(g) = table {
        writeln!(
            out,
            "  disk_guid={} primary_ok={} backup_ok={} protective_mbr_ok={} copies_differ={} backup_lba_stale={}",
            gpt::format_guid(&g.disk_guid),
            g.primary_ok,
            g.backup_ok,
            g.protective_mbr_ok,
            g.copies_differ,
            g.backup_lba_stale
        )?;
    }
    for e in table.entries() {
        let name = e.name.as_deref().unwrap_or("-");
        let boot = if e.bootable { " bootable" } else { "" };
        writeln!(
            out,
            "  #{:<3} LBA {:>10}..={:<10} {:>12} B  {:<18} name={name}{boot}",
            e.number,
            e.start_lba,
            e.end_lba,
            e.len_bytes(sec),
            e.type_display(table.scheme())
        )?;
    }
    for g in table.free_gaps() {
        if g.len_bytes >= u64::from(sec) {
            writeln!(
                out,
                "  free LBA {:>10}..={:<10} {:>12} B",
                g.start_lba, g.end_lba, g.len_bytes
            )?;
        }
    }
    Ok(())
}

/// Dispatch `necrofs part ...`.
pub(crate) fn run(args: PartArgs, output: Output) -> Result<()> {
    match args.command {
        PartCmd::List(a) => cmd_list(a, output),
        PartCmd::Init(a) => {
            let do_write = resolve_write_mode(
                &a.write.source,
                a.write.dry_run,
                a.write.allow_write,
                a.write.i_understand_this_erases.as_deref(),
                output.agent,
            )?;
            let mut plan = PartPlan::load(&a.write.source)?;
            plan.stage_init(a.scheme)?;
            finish_plan(&plan, &a.write, do_write, output, None)
        }
        PartCmd::Add(a) => {
            let do_write = resolve_write_mode(
                &a.write.source,
                a.write.dry_run,
                a.write.allow_write,
                a.write.i_understand_this_erases.as_deref(),
                output.agent,
            )?;
            let mut plan = PartPlan::load(&a.write.source)?;
            let start_lba = a
                .start
                .as_deref()
                .map(|s| parse_start(s, plan.sector_size))
                .transpose()?;
            let size_bytes = match a.size.as_deref().map(str::trim) {
                None => None,
                Some(s) if s.eq_ignore_ascii_case("max") => None,
                Some(s) => Some(parse_bytes(s).map_err(Error::Usage)?),
            };
            plan.stage_add(&AddSpec {
                start_lba,
                size_bytes,
                type_spec: a.type_spec,
                name: a.name,
                bootable: a.bootable,
            })?;
            finish_plan(&plan, &a.write, do_write, output, None)
        }
        PartCmd::Delete(a) => {
            let do_write = resolve_write_mode(
                &a.write.source,
                a.write.dry_run,
                a.write.allow_write,
                a.write.i_understand_this_erases.as_deref(),
                output.agent,
            )?;
            let mut plan = PartPlan::load(&a.write.source)?;
            plan.stage_delete(a.partition)?;
            finish_plan(&plan, &a.write, do_write, output, None)
        }
        PartCmd::Edit(a) => {
            let do_write = resolve_write_mode(
                &a.write.source,
                a.write.dry_run,
                a.write.allow_write,
                a.write.i_understand_this_erases.as_deref(),
                output.agent,
            )?;
            let mut plan = PartPlan::load(&a.write.source)?;
            plan.stage_edit(
                a.partition,
                &EditSpec {
                    name: a.name,
                    type_spec: a.type_spec,
                    bootable: a.bootable,
                },
            )?;
            finish_plan(&plan, &a.write, do_write, output, None)
        }
        PartCmd::Grow(a) => {
            let do_write = resolve_write_mode(
                &a.write.source,
                a.write.dry_run,
                a.write.allow_write,
                a.write.i_understand_this_erases.as_deref(),
                output.agent,
            )?;
            let mut plan = PartPlan::load(&a.write.source)?;
            plan.stage_grow(a.partition, a.size, a.max)?;
            finish_plan(&plan, &a.write, do_write, output, None)
        }
        PartCmd::Resize(a) => cmd_resize(a, output),
        PartCmd::Format(a) => cmd_format(a, output),
        PartCmd::Repair(w) => {
            let do_write = resolve_write_mode(
                &w.source,
                w.dry_run,
                w.allow_write,
                w.i_understand_this_erases.as_deref(),
                output.agent,
            )?;
            let mut plan = PartPlan::load(&w.source)?;
            let actions = plan.stage_repair()?;
            finish_plan(
                &plan,
                &w,
                do_write,
                output,
                Some(serde_json::json!({ "repair_actions": actions })),
            )
        }
        PartCmd::Recover(a) => {
            let do_write = resolve_write_mode(
                &a.write.source,
                a.write.dry_run,
                a.write.allow_write,
                a.write.i_understand_this_erases.as_deref(),
                output.agent,
            )?;
            let mut plan = PartPlan::load(&a.write.source)?;
            let candidates = plan.scan_recoverable()?;
            plan.stage_recover(a.scheme, &candidates)?;
            finish_plan(
                &plan,
                &a.write,
                do_write,
                output,
                Some(serde_json::json!({ "recovered_candidates": candidates })),
            )
        }
        PartCmd::Backup(a) => cmd_backup(a, output),
        PartCmd::RestoreBackup(a) => cmd_restore_backup(a, output),
    }
}

fn cmd_resize(a: ResizeArgs, output: Output) -> Result<()> {
    if output.agent && (a.write.allow_write || a.write.i_understand_this_erases.is_some()) {
        return Err(Error::AgentOverride);
    }
    if a.write.shadow_overlay.is_some()
        && (a.out_image.is_some()
            || a.write.allow_write
            || a.write.i_understand_this_erases.is_some())
    {
        return Err(Error::Usage(
            "cannot combine --shadow-overlay with --out-image or in-place write flags (--allow-write / --i-understand-this-erases)".into(),
        ));
    }
    if a.out_image.is_some() && (a.write.allow_write || a.write.i_understand_this_erases.is_some())
    {
        return Err(Error::Usage(
            "cannot combine --out-image with in-place write flags (--allow-write / --i-understand-this-erases)".into(),
        ));
    }
    let do_in_place = if a.out_image.is_some() || a.write.shadow_overlay.is_some() {
        false
    } else {
        resolve_write_mode(
            &a.write.source,
            a.write.dry_run,
            a.write.allow_write,
            a.write.i_understand_this_erases.as_deref(),
            output.agent,
        )?
    };
    let mut plan = PartPlan::load(&a.write.source)?;
    let pending = plan.stage_resize(a.partition, &a.size)?;
    let extra = serde_json::json!({ "resize_plan": pending.plan });

    if let Some(ref out_path) = a.out_image
        && !a.write.dry_run
    {
        let res = plan.apply_out_image(out_path, a.write.backup.as_deref())?;
        let report = serde_json::json!({
            "mode": "out_image",
            "written": true,
            "source_modified": false,
            "out_image": out_path.to_string_lossy(),
            "bytes_written": res.bytes_written,
            "sectors_written": res.sectors_written,
            "backup_path": res.backup_path,
            "source": plan.source_path.to_string_lossy(),
            "operations": plan.ops,
            "resize_plan": pending.plan,
            "before": serialize_table(&plan.before, None),
            "after": serialize_table(&plan.after, None),
            "kernel_notified": false,
            "notice": res.notice,
            "warnings": plan.warnings,
        });
        if a.write.json || output.agent {
            return output.report(&report);
        }
        let mut out = io::stdout().lock();
        for op in &plan.ops {
            writeln!(out, "Applied (copy): {}", op.summary)?;
        }
        writeln!(out, "Resized copy written to: {}", out_path.display())?;
        writeln!(out, "Source image remained strictly read-only.")?;
        for warn in &plan.warnings {
            writeln!(out, "Warning: {warn}")?;
        }
        writeln!(out, "{}", res.notice)?;
        return Ok(());
    }

    finish_plan(&plan, &a.write, do_in_place, output, Some(extra))
}

fn cmd_format(a: FormatArgs, output: Output) -> Result<()> {
    if output.agent && (a.write.allow_write || a.write.i_understand_this_erases.is_some()) {
        return Err(Error::AgentOverride);
    }
    if a.write.shadow_overlay.is_some()
        && (a.out_image.is_some()
            || a.write.allow_write
            || a.write.i_understand_this_erases.is_some())
    {
        return Err(Error::Usage(
            "cannot combine --shadow-overlay with --out-image or in-place write flags (--allow-write / --i-understand-this-erases)".into(),
        ));
    }
    if a.out_image.is_some() && (a.write.allow_write || a.write.i_understand_this_erases.is_some())
    {
        return Err(Error::Usage(
            "cannot combine --out-image with in-place write flags (--allow-write / --i-understand-this-erases)".into(),
        ));
    }
    let do_in_place = if a.out_image.is_some() || a.write.shadow_overlay.is_some() {
        false
    } else {
        resolve_write_mode(
            &a.write.source,
            a.write.dry_run,
            a.write.allow_write,
            a.write.i_understand_this_erases.as_deref(),
            output.agent,
        )?
    };
    let mut plan = PartPlan::load(&a.write.source)?;
    let pending = plan.stage_format(a.partition, a.fs, a.label.as_deref())?;
    let extra = serde_json::json!({ "format_plan": pending.plan });

    if let Some(ref out_path) = a.out_image
        && !a.write.dry_run
    {
        let res = plan.apply_out_image(out_path, a.write.backup.as_deref())?;
        let report = serde_json::json!({
            "mode": "out_image",
            "written": true,
            "source_modified": false,
            "out_image": out_path.to_string_lossy(),
            "bytes_written": res.bytes_written,
            "sectors_written": res.sectors_written,
            "backup_path": res.backup_path,
            "source": plan.source_path.to_string_lossy(),
            "operations": plan.ops,
            "format_plan": pending.plan,
            "before": serialize_table(&plan.before, None),
            "after": serialize_table(&plan.after, None),
            "kernel_notified": false,
            "notice": res.notice,
            "warnings": plan.warnings,
        });
        if a.write.json || output.agent {
            return output.report(&report);
        }
        let mut out = io::stdout().lock();
        for op in &plan.ops {
            writeln!(out, "Applied (copy): {}", op.summary)?;
        }
        writeln!(out, "Formatted copy written to: {}", out_path.display())?;
        writeln!(out, "Source image remained strictly read-only.")?;
        for warn in &plan.warnings {
            writeln!(out, "Warning: {warn}")?;
        }
        writeln!(out, "{}", res.notice)?;
        return Ok(());
    }

    if !do_in_place
        && (a.write.shadow_overlay.is_none() || a.write.dry_run)
        && !a.write.json
        && !output.agent
    {
        let mut out = io::stdout().lock();
        let fp = &pending.plan;
        writeln!(
            out,
            "Format preview: fs={} sector_size={} B {}_size={} B total_{}s={} label={} volume_id={} gpt_type={} mbr_type={}",
            fp.filesystem,
            fp.sector_size,
            fp.unit_kind,
            fp.unit_size,
            fp.unit_kind,
            fp.total_units,
            fp.volume_label.as_deref().unwrap_or("-"),
            fp.volume_id,
            fp.gpt_type_guid,
            fp.mbr_type_byte,
        )?;
    }
    finish_plan(&plan, &a.write, do_in_place, output, Some(extra))
}

fn cmd_list(args: ListArgs, output: Output) -> Result<()> {
    let plan = PartPlan::load(&args.source)?;
    let src = Source::resolve(&plan.source_path)?;
    let reader = BlockReader::open_raw(&src.path, src.local_metadata()?)?;
    let json_val = serialize_table(&plan.before, Some(&reader));
    if args.json || output.agent {
        let mut val = json_val;
        val["warnings"] = serde_json::json!(plan.warnings);
        return output.report(&val);
    }
    let mut out = io::stdout().lock();
    print_table(
        &mut out,
        &format!("Disk {}", plan.source_path.display()),
        &plan.before,
    )?;
    for w in &plan.warnings {
        writeln!(out, "Warning: {w}")?;
    }
    Ok(())
}

fn cmd_backup(args: BackupArgs, output: Output) -> Result<()> {
    let plan = PartPlan::load(&args.source)?;
    let meta = fs::symlink_metadata(&plan.source_path)?;
    let is_block = is_block_device(&meta);
    let out_path = args
        .out
        .unwrap_or_else(|| backup::default_path(&plan.source_path, is_block));
    if !is_block
        && let Ok(canon_target) = fs::canonicalize(&plan.source_path)
        && let Ok(abs_out) = std::path::absolute(&out_path)
        && abs_out == canon_target
    {
        return Err(Error::Output(
            "backup output path cannot be the same as the source".into(),
        ));
    }
    let src = Source::resolve(&plan.source_path)?;
    let reader = BlockReader::open_raw(&src.path, src.local_metadata()?)?;
    let read_at = |offset: u64, buf: &mut [u8]| reader.read_shared(offset, buf);
    let header = backup::save(
        &read_at,
        &plan.source_path,
        plan.disk_size,
        plan.sector_size,
        &plan.before.extra_backup_ranges(),
        &out_path,
    )?;
    let report = serde_json::json!({
        "backup_path": out_path.to_string_lossy(),
        "disk_size": header.disk_size,
        "sector_size": header.sector_size,
        "ranges": header.ranges,
        "payload_sha256": header.payload_sha256,
    });
    if args.json || output.agent {
        return output.report(&report);
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Saved partition table backup to {} (SHA-256 {})",
        out_path.display(),
        header.payload_sha256
    )?;
    Ok(())
}

fn cmd_restore_backup(args: RestoreBackupArgs, output: Output) -> Result<()> {
    let do_write = resolve_write_mode(
        &args.source,
        args.dry_run,
        args.allow_write,
        args.i_understand_this_erases.as_deref(),
        output.agent,
    )?;
    refuse_readonly_container(&args.source)?;
    let src = Source::resolve(&args.source)?;
    let reader = BlockReader::open_raw(&src.path, src.local_metadata()?)?;
    let disk_size = reader.length;
    drop(reader);
    let loaded = backup::load_and_verify(&args.backup, disk_size)?;
    let write_plan: Vec<serde_json::Value> = loaded
        .writes
        .iter()
        .map(|w| {
            serde_json::json!({
                "offset": w.offset,
                "length": w.bytes.len(),
                "label": w.label,
            })
        })
        .collect();
    if !do_write {
        let report = serde_json::json!({
            "mode": "dry_run",
            "written": false,
            "bytes_written": 0u64,
            "source": src.path.to_string_lossy(),
            "backup_path": args.backup.to_string_lossy(),
            "payload_sha256": loaded.header.payload_sha256,
            "writes": write_plan,
            "kernel_notified": false,
        });
        if args.json || output.agent {
            return output.report(&report);
        }
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "Dry run: would restore {} range(s) from {} to {} (SHA-256 {})",
            loaded.writes.len(),
            args.backup.display(),
            src.path.display(),
            loaded.header.payload_sha256
        )?;
        writeln!(
            out,
            "No bytes were written. Pass --allow-write --i-understand-this-erases {} to restore.",
            args.source.display()
        )?;
        return Ok(());
    }
    let meta = fs::symlink_metadata(&src.path)?;
    if meta.file_type().is_symlink() {
        return Err(Error::Output(format!(
            "refusing to restore onto symlink {}",
            src.path.display()
        )));
    }
    let is_block = is_block_device(&meta);
    if is_block {
        refuse_system_disk(&src.path)?;
    }
    if src.mounted() || src.access()? != Access::Unmounted {
        return Err(Error::Live(format!(
            "refusing to restore partition table on {} while mounted. Unmount all partitions first.",
            src.path.display()
        )));
    }
    // Never overwrite the backup file with another backup during restore-backup.
    let res = apply_writes(
        &src,
        is_block,
        disk_size,
        loaded.header.sector_size,
        &[],
        &loaded.writes,
        None,
        true,
    )?;
    let report = serde_json::json!({
        "mode": "written",
        "written": true,
        "bytes_written": res.bytes_written,
        "sectors_written": res.sectors_written,
        "source": src.path.to_string_lossy(),
        "backup_path": args.backup.to_string_lossy(),
        "payload_sha256": loaded.header.payload_sha256,
        "kernel_notified": false,
        "notice": res.notice,
    });
    if args.json || output.agent {
        return output.report(&report);
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Restored {} bytes ({} ranges) from {} to {}.",
        res.bytes_written,
        res.sectors_written,
        args.backup.display(),
        src.path.display()
    )?;
    writeln!(out, "{}", res.notice)?;
    Ok(())
}

fn finish_plan(
    plan: &PartPlan,
    write: &CommonWriteArgs,
    do_write: bool,
    output: Output,
    extra: Option<serde_json::Value>,
) -> Result<()> {
    if write.shadow_overlay.is_some()
        && (write.allow_write || write.i_understand_this_erases.is_some())
    {
        return Err(Error::Usage(
            "cannot combine --shadow-overlay with in-place write flags (--allow-write / --i-understand-this-erases)".into(),
        ));
    }
    if let Some(ref ov_path) = write.shadow_overlay
        && !write.dry_run
    {
        let op_name = plan
            .ops
            .last()
            .map(|o| format!("part_{:?}", o.kind).to_ascii_lowercase())
            .unwrap_or_else(|| "part_edit".into());
        let (stats, sectors_written) = plan.apply_shadow_overlay(ov_path, &op_name)?;
        let mut report = serde_json::json!({
            "mode": "shadow_overlay",
            "written": false,
            "source_modified": false,
            "shadow_overlay": stats.path,
            "bytes_written": 0u64,
            "bytes_written_to_source": 0u64,
            "bytes_written_to_overlay": stats.file_bytes,
            "total_changed_bytes": stats.total_changed_bytes,
            "overlay_ranges": stats.range_count,
            "overlay_sha256": stats.overlay_sha256,
            "sectors_written": sectors_written,
            "source": plan.source_path.to_string_lossy(),
            "operations": plan.ops,
            "before": serialize_table(&plan.before, None),
            "after": serialize_table(&plan.after, None),
            "kernel_notified": false,
            "notice": "Changes recorded in shadow overlay only; --source was not modified and the OS kernel was not notified.",
            "warnings": plan.warnings,
        });
        if let Some(extra_obj) = extra.and_then(|v| v.as_object().cloned())
            && let Some(map) = report.as_object_mut()
        {
            for (k, v) in extra_obj {
                map.insert(k, v);
            }
        }
        if write.json || output.agent {
            return output.report(&report);
        }
        let mut out = io::stdout().lock();
        for op in &plan.ops {
            writeln!(out, "Staged (shadow overlay): {}", op.summary)?;
        }
        writeln!(
            out,
            "Shadow overlay written to: {} (source_modified=false, bytes_written_to_source=0, bytes_written_to_overlay={}, kernel_notified=false)",
            stats.path, stats.file_bytes
        )?;
        for warn in &plan.warnings {
            writeln!(out, "Warning: {warn}")?;
        }
        return Ok(());
    }

    let planned_writes = plan.planned_writes()?;
    let write_descs: Vec<serde_json::Value> = planned_writes
        .iter()
        .map(|w| {
            serde_json::json!({
                "offset": w.offset,
                "length": w.bytes.len(),
                "label": w.label,
            })
        })
        .collect();
    if !do_write {
        let mut report = serde_json::json!({
            "mode": "dry_run",
            "written": false,
            "bytes_written": 0u64,
            "source": plan.source_path.to_string_lossy(),
            "operations": plan.ops,
            "before": serialize_table(&plan.before, None),
            "after": serialize_table(&plan.after, None),
            "writes": write_descs,
            "kernel_notified": false,
            "warnings": plan.warnings,
        });
        if let Some(extra_obj) = extra.and_then(|v| v.as_object().cloned())
            && let Some(map) = report.as_object_mut()
        {
            for (k, v) in extra_obj {
                map.insert(k, v);
            }
        }
        if write.json || output.agent {
            return output.report(&report);
        }
        let mut out = io::stdout().lock();
        print_table(&mut out, "Before", &plan.before)?;
        print_table(&mut out, "After (staged preview)", &plan.after)?;
        writeln!(out, "Planned writes ({}):", planned_writes.len())?;
        for w in &planned_writes {
            writeln!(
                out,
                "  offset={} len={} ({})",
                w.offset,
                w.bytes.len(),
                w.label
            )?;
        }
        for warn in &plan.warnings {
            writeln!(out, "Warning: {warn}")?;
        }
        writeln!(
            out,
            "Dry run: 0 bytes written. Pass --allow-write --i-understand-this-erases {} to apply to disk.",
            write.source.display()
        )?;
        return Ok(());
    }

    let res = plan.apply(write.backup.as_deref(), write.no_backup)?;
    let mut report = serde_json::json!({
        "mode": "written",
        "written": true,
        "bytes_written": res.bytes_written,
        "sectors_written": res.sectors_written,
        "backup_path": res.backup_path,
        "source": plan.source_path.to_string_lossy(),
        "operations": plan.ops,
        "before": serialize_table(&plan.before, None),
        "after": serialize_table(&plan.after, None),
        "kernel_notified": false,
        "notice": res.notice,
        "warnings": plan.warnings,
    });
    if let Some(extra_obj) = extra.and_then(|v| v.as_object().cloned())
        && let Some(map) = report.as_object_mut()
    {
        for (k, v) in extra_obj {
            map.insert(k, v);
        }
    }
    if write.json || output.agent {
        return output.report(&report);
    }
    let mut out = io::stdout().lock();
    for op in &plan.ops {
        writeln!(out, "Applied: {}", op.summary)?;
    }
    if let Some(bp) = &res.backup_path {
        writeln!(out, "Backup saved: {bp}")?;
    }
    writeln!(
        out,
        "Wrote {} bytes ({} region(s)) to {}.",
        res.bytes_written,
        res.sectors_written,
        plan.source_path.display()
    )?;
    for warn in &plan.warnings {
        writeln!(out, "Warning: {warn}")?;
    }
    writeln!(out, "{}", res.notice)?;
    Ok(())
}
